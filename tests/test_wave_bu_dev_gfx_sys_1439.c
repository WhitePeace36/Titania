/* Wave BU 1439 regression test:
 * Direct2D cross-factory D2DERR_WRONG_FACTORY enforcement on resources sharing the same
 * underlying ID3D11Device/IDXGIDevice across two independent ID2D1Factory1 instances:
 *   1.  ID2D1Bitmap::CopyFromBitmap
 *   2.  ID2D1Bitmap::CopyFromRenderTarget (target set & target NULL; plus same-factory
 *       different-ID2D1Device D2DERR_RECREATE_TARGET / D2DERR_WRONG_RESOURCE_DOMAIN)
 *   3.  ID2D1RenderTarget::DrawBitmap
 *   4.  ID2D1DeviceContext::SetTarget (Bitmap and CommandList; active target preserved)
 *   5.  ID2D1CommandList recording DrawBitmap, BitmapBrush (SetBitmap), and PushLayer
 *   6.  ID2D1DeviceContext1::DrawGeometryRealization
 *   7.  ID2D1RenderTarget::PushLayer with a cross-factory ID2D1Layer (foreign layer stays unused)
 *   8.  CreateBitmapBrush / CreateBitmapBrush1 cross-factory rejection & RT::bitmap_brush
 *       with SetBitmap(bmp2) and zero-sized SetBitmap(bmp2_0x0)
 *   9.  GetImageLocalBounds / GetImageWorldBounds(bmp2)
 *   10. DrawImage(bmp2) with empty/OOB sourceRect & DrawSpriteBatch(sb1, 0, 0, bmp2)
 *   11. Custom-effect passthrough graph with cross-factory Bitmap and CommandList inputs
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct ID2D1Image ID2D1Image;

#ifndef D2DERR_WRONG_FACTORY
#define D2DERR_WRONG_FACTORY         ((HRESULT)0x88990012)
#endif
#ifndef D2DERR_WRONG_RESOURCE_DOMAIN
#define D2DERR_WRONG_RESOURCE_DOMAIN ((HRESULT)0x88990015)
#endif
#ifndef D2DERR_RECREATE_TARGET
#define D2DERR_RECREATE_TARGET       ((HRESULT)0x8899000C)
#endif

static int g_checks, g_fails;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

#define REL(p) do { if (p) { IUnknown_Release((IUnknown *)(p)); (p) = NULL; } } while (0)
#define AS_RT(dc) ((ID2D1RenderTarget *)(dc))
#define SLOT(o, i) ((*(void ***)(o))[i])

typedef HRESULT (WINAPI *fn_D3D11CreateDevice)(
    IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
    const D3D_FEATURE_LEVEL *, UINT, UINT,
    ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);

typedef HRESULT (WINAPI *fn_CreateFilledRealization)(void *, ID2D1Geometry *, FLOAT, IUnknown **);
typedef void    (WINAPI *fn_DrawRealization)(void *, IUnknown *, ID2D1Brush *);
typedef HRESULT (WINAPI *fn_CommandListClose)(void *);
typedef HRESULT (WINAPI *fn_CreateSpriteBatch)(void *, void **);
typedef void    (WINAPI *fn_DrawSpriteBatch)(void *, void *, UINT32, UINT32, ID2D1Bitmap *, UINT32, UINT32);
typedef HRESULT (WINAPI *fn_SetPassthroughGraph)(void *, UINT32);
typedef void    (WINAPI *fn_FxSetInput)(void *, UINT32, ID2D1Image *, BOOL);
typedef void    (WINAPI *fn_FxGetOutput)(void *, ID2D1Image **);

#define DC_SLOTS ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
#define DC2_SLOT(i) (DC_SLOTS + 3 + (i))

static HRESULT dc1_create_filled_realization(ID2D1DeviceContext *dc, ID2D1Geometry *g, FLOAT tol, IUnknown **out)
{
    return ((fn_CreateFilledRealization)SLOT(dc, DC_SLOTS + 0))(dc, g, tol, out);
}

static void dc1_draw_realization(ID2D1DeviceContext *dc, IUnknown *gr, ID2D1Brush *b)
{
    ((fn_DrawRealization)SLOT(dc, DC_SLOTS + 2))(dc, gr, b);
}

static HRESULT cmdlist_close(ID2D1CommandList *cl)
{
    /* ID2D1CommandList: IUnknown (0..2), ID2D1Resource (3), Stream (4), Close (5) */
    return ((fn_CommandListClose)SLOT(cl, 5))(cl);
}

/* Minimal 1-input passthrough custom effect for testing custom_input_rectl cross-factory rejection */
typedef struct PassthroughFx PassthroughFx;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(PassthroughFx *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(PassthroughFx *);
    ULONG   (WINAPI *Release)(PassthroughFx *);
    HRESULT (WINAPI *Initialize)(PassthroughFx *, void *, void *);
    HRESULT (WINAPI *PrepareForRender)(PassthroughFx *, UINT32);
    HRESULT (WINAPI *SetGraph)(PassthroughFx *, void *);
} PassthroughFxVtbl;
struct PassthroughFx {
    PassthroughFxVtbl *v;
    LONG refs;
};
static HRESULT WINAPI pfx_qi(PassthroughFx *s, REFIID iid, void **out) { (void)iid; *out = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI pfx_add(PassthroughFx *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI pfx_rel(PassthroughFx *s) { ULONG n = (ULONG)InterlockedDecrement(&s->refs); if (!n) free(s); return n; }
static HRESULT WINAPI pfx_init(PassthroughFx *s, void *ec, void *graph)
{
    (void)s; (void)ec;
    /* ID2D1TransformGraph::SetPassthroughGraph is slot 11 */
    return graph ? ((fn_SetPassthroughGraph)SLOT(graph, 11))(graph, 0) : S_OK;
}
static HRESULT WINAPI pfx_prep(PassthroughFx *s, UINT32 t) { (void)s; (void)t; return S_OK; }
static HRESULT WINAPI pfx_setg(PassthroughFx *s, void *g) { (void)s; (void)g; return S_OK; }
static PassthroughFxVtbl g_pfx_vtbl = { pfx_qi, pfx_add, pfx_rel, pfx_init, pfx_prep, pfx_setg };
static HRESULT WINAPI pfx_create(IUnknown **out)
{
    PassthroughFx *p = (PassthroughFx *)calloc(1, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->v = &g_pfx_vtbl;
    p->refs = 1;
    *out = (IUnknown *)p;
    return S_OK;
}
DEFINE_GUID(CLSID_WaveBUPassthroughFx, 0x9b5a1439, 0x7102, 0x4b18, 0x91, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99);

static ID2D1Bitmap1 *make_bitmap(ID2D1DeviceContext *dc, UINT32 w, UINT32 h, D2D1_BITMAP_OPTIONS opts)
{
    D2D1_SIZE_U sz = { w, h };
    D2D1_BITMAP_PROPERTIES1 bp;
    ZeroMemory(&bp, sizeof(bp));
    bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    bp.dpiX = 96.0f;
    bp.dpiY = 96.0f;
    bp.bitmapOptions = opts;
    ID2D1Bitmap1 *bm = NULL;
    HRESULT hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &bm);
    CHECK(hr == S_OK && bm != NULL, "CreateBitmap(%ux%u) hr=%#lx", w, h, (unsigned long)hr);
    return bm;
}

static void test_d2d1_cross_factory_same_d3d_device(void)
{
    HMODULE d3d11_mod = LoadLibraryA("d3d11.dll");
    CHECK(d3d11_mod != NULL, "LoadLibrary(d3d11.dll) err=%lu", (unsigned long)GetLastError());
    if (!d3d11_mod) return;
    fn_D3D11CreateDevice pCreate = (fn_D3D11CreateDevice)(void *)GetProcAddress(d3d11_mod, "D3D11CreateDevice");
    CHECK(pCreate != NULL, "GetProcAddress(D3D11CreateDevice)");
    if (!pCreate) return;

    static const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0 };
    ID3D11Device *d3d_dev = NULL;
    D3D_FEATURE_LEVEL fl = 0;
    HRESULT hr = pCreate(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                         levels, 3, D3D11_SDK_VERSION, &d3d_dev, &fl, NULL);
    CHECK(hr == S_OK && d3d_dev != NULL, "D3D11CreateDevice hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !d3d_dev) return;

    IDXGIDevice *dxgi_dev = NULL;
    hr = ID3D11Device_QueryInterface(d3d_dev, &IID_IDXGIDevice, (void **)&dxgi_dev);
    CHECK(hr == S_OK && dxgi_dev != NULL, "QI IDXGIDevice hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !dxgi_dev) { REL(d3d_dev); return; }

    ID2D1Factory1 *f1 = NULL, *f2 = NULL;
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&f1);
    CHECK(hr == S_OK && f1 != NULL, "D2D1CreateFactory f1 hr=%#lx", (unsigned long)hr);
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&f2);
    CHECK(hr == S_OK && f2 != NULL, "D2D1CreateFactory f2 hr=%#lx", (unsigned long)hr);
    if (!f1 || !f2) { REL(f1); REL(f2); REL(dxgi_dev); REL(d3d_dev); return; }

    ID2D1Device *dev1 = NULL, *dev2 = NULL, *dev1_other = NULL;
    ID2D1DeviceContext *dc1 = NULL, *dc2 = NULL, *dc1_other = NULL;
    hr = ID2D1Factory1_CreateDevice(f1, dxgi_dev, &dev1);
    CHECK(hr == S_OK && dev1 != NULL, "f1->CreateDevice hr=%#lx", (unsigned long)hr);
    hr = ID2D1Factory1_CreateDevice(f2, dxgi_dev, &dev2);
    CHECK(hr == S_OK && dev2 != NULL, "f2->CreateDevice hr=%#lx", (unsigned long)hr);
    hr = ID2D1Factory1_CreateDevice(f1, dxgi_dev, &dev1_other);
    CHECK(hr == S_OK && dev1_other != NULL, "f1->CreateDevice(2) hr=%#lx", (unsigned long)hr);
    if (!dev1 || !dev2 || !dev1_other) goto done;

    hr = ID2D1Device_CreateDeviceContext(dev1, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc1);
    CHECK(hr == S_OK && dc1 != NULL, "dev1->CreateDeviceContext hr=%#lx", (unsigned long)hr);
    hr = ID2D1Device_CreateDeviceContext(dev2, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc2);
    CHECK(hr == S_OK && dc2 != NULL, "dev2->CreateDeviceContext hr=%#lx", (unsigned long)hr);
    hr = ID2D1Device_CreateDeviceContext(dev1_other, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc1_other);
    CHECK(hr == S_OK && dc1_other != NULL, "dev1_other->CreateDeviceContext hr=%#lx", (unsigned long)hr);
    if (!dc1 || !dc2 || !dc1_other) goto done;

    ID2D1Bitmap1 *bmp1 = make_bitmap(dc1, 16, 16, D2D1_BITMAP_OPTIONS_TARGET);
    ID2D1Bitmap1 *bmp1b = make_bitmap(dc1, 16, 16, D2D1_BITMAP_OPTIONS_TARGET);
    ID2D1Bitmap1 *bmp2 = make_bitmap(dc2, 16, 16, D2D1_BITMAP_OPTIONS_TARGET);
    ID2D1Bitmap1 *bmp2_zero = make_bitmap(dc2, 0, 0, D2D1_BITMAP_OPTIONS_NONE);
    ID2D1Bitmap1 *bmp1_other = make_bitmap(dc1_other, 16, 16, D2D1_BITMAP_OPTIONS_TARGET);
    if (!bmp1 || !bmp1b || !bmp2 || !bmp2_zero || !bmp1_other) {
        REL(bmp1); REL(bmp1b); REL(bmp2); REL(bmp2_zero); REL(bmp1_other);
        goto done;
    }

    ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)bmp1);
    ID2D1DeviceContext_SetTarget(dc2, (ID2D1Image *)bmp2);

    /* 1. Bitmap::CopyFromBitmap: cross-factory on same ID3D11Device -> D2DERR_WRONG_FACTORY */
    hr = ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)bmp1, NULL, (ID2D1Bitmap *)bmp2, NULL);
    CHECK(hr == D2DERR_WRONG_FACTORY, "CopyFromBitmap cross-factory hr=%#lx", (unsigned long)hr);
    hr = ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)bmp1, NULL, (ID2D1Bitmap *)bmp1b, NULL);
    CHECK(hr == S_OK, "CopyFromBitmap same-factory hr=%#lx", (unsigned long)hr);

    /* 2. Bitmap::CopyFromRenderTarget: cross-factory -> D2DERR_WRONG_FACTORY even if target is NULL */
    hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)bmp1, NULL, AS_RT(dc2), NULL);
    CHECK(hr == D2DERR_WRONG_FACTORY, "CopyFromRenderTarget cross-factory(with target) hr=%#lx", (unsigned long)hr);
    ID2D1DeviceContext_SetTarget(dc2, NULL);
    hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)bmp1, NULL, AS_RT(dc2), NULL);
    CHECK(hr == D2DERR_WRONG_FACTORY, "CopyFromRenderTarget cross-factory(NULL target) hr=%#lx", (unsigned long)hr);
    ID2D1DeviceContext_SetTarget(dc2, (ID2D1Image *)bmp2);

    /* Same-factory different-ID2D1Device CopyFromRenderTarget preserves Win11 parity */
    hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)bmp1, NULL, AS_RT(dc1_other), NULL);
    CHECK(hr == D2DERR_RECREATE_TARGET, "CopyFromRenderTarget same-factory NULL target hr=%#lx", (unsigned long)hr);
    ID2D1DeviceContext_SetTarget(dc1_other, (ID2D1Image *)bmp1_other);
    hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)bmp1, NULL, AS_RT(dc1_other), NULL);
    CHECK(hr == D2DERR_WRONG_RESOURCE_DOMAIN, "CopyFromRenderTarget same-factory diff-device hr=%#lx", (unsigned long)hr);

    /* 3. DrawBitmap with cross-factory bitmap on same ID3D11Device -> D2DERR_WRONG_FACTORY */
    ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
    ID2D1RenderTarget_DrawBitmap(AS_RT(dc1), (ID2D1Bitmap *)bmp2, NULL, 1.0f,
                                 D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, NULL);
    hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
    CHECK(hr == D2DERR_WRONG_FACTORY, "DrawBitmap cross-factory EndDraw hr=%#lx", (unsigned long)hr);

    /* 4. SetTarget with cross-factory Bitmap and cross-factory CommandList (preserving active target) */
    ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
    ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)bmp2);
    hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
    CHECK(hr == D2DERR_WRONG_FACTORY, "SetTarget(bmp2) cross-factory EndDraw hr=%#lx", (unsigned long)hr);
    {
        ID2D1Image *cur = NULL;
        ID2D1DeviceContext_GetTarget(dc1, &cur);
        CHECK(cur == (ID2D1Image *)bmp1, "SetTarget(bmp2) preserved active target bmp1");
        REL(cur);
    }

    ID2D1CommandList *cl2 = NULL;
    hr = ID2D1DeviceContext_CreateCommandList(dc2, &cl2);
    CHECK(hr == S_OK && cl2 != NULL, "dc2->CreateCommandList hr=%#lx", (unsigned long)hr);
    if (cl2) {
        ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
        ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)cl2);
        hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
        CHECK(hr == D2DERR_WRONG_FACTORY, "SetTarget(cl2) cross-factory EndDraw hr=%#lx", (unsigned long)hr);
        ID2D1Image *cur = NULL;
        ID2D1DeviceContext_GetTarget(dc1, &cur);
        CHECK(cur == (ID2D1Image *)bmp1, "SetTarget(cl2) preserved active target bmp1");
        REL(cur);
    }

    /* 5. CreateBitmapBrush / CreateBitmapBrush1 cross-factory rejection & RT::bitmap_brush + CommandList::brush */
    {
        ID2D1BitmapBrush *bb_bad = (ID2D1BitmapBrush *)(ULONG_PTR)0x1;
        hr = AS_RT(dc1)->lpVtbl->CreateBitmapBrush(AS_RT(dc1), (ID2D1Bitmap *)bmp2, NULL, NULL, &bb_bad);
        CHECK(hr == D2DERR_WRONG_FACTORY && bb_bad == NULL, "CreateBitmapBrush(bmp2) hr=%#lx", (unsigned long)hr);

        ID2D1BitmapBrush1 *bb1_bad = (ID2D1BitmapBrush1 *)(ULONG_PTR)0x1;
        hr = dc1->lpVtbl->CreateBitmapBrush(dc1, (ID2D1Bitmap *)bmp2, NULL, NULL, &bb1_bad);
        CHECK(hr == D2DERR_WRONG_FACTORY && bb1_bad == NULL, "CreateBitmapBrush1(bmp2) hr=%#lx", (unsigned long)hr);

        /* Create valid BitmapBrush on dc1, then bind cross-factory bmp2 and 0x0 bmp2_zero via SetBitmap */
        ID2D1BitmapBrush *bb1 = NULL;
        hr = AS_RT(dc1)->lpVtbl->CreateBitmapBrush(AS_RT(dc1), (ID2D1Bitmap *)bmp1b, NULL, NULL, &bb1);
        CHECK(hr == S_OK && bb1 != NULL, "CreateBitmapBrush(bmp1b) hr=%#lx", (unsigned long)hr);
        if (bb1) {
            D2D1_RECT_F fill_rc = { 0.0f, 0.0f, 8.0f, 8.0f };

            /* Non-empty cross-factory bitmap via RT::bitmap_brush */
            ID2D1BitmapBrush_SetBitmap(bb1, (ID2D1Bitmap *)bmp2);
            ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
            ID2D1RenderTarget_FillRectangle(AS_RT(dc1), &fill_rc, (ID2D1Brush *)bb1);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
            CHECK(hr == D2DERR_WRONG_FACTORY, "RT::bitmap_brush SetBitmap(bmp2) EndDraw hr=%#lx", (unsigned long)hr);

            /* Zero-sized cross-factory bitmap via RT::bitmap_brush */
            ID2D1BitmapBrush_SetBitmap(bb1, (ID2D1Bitmap *)bmp2_zero);
            ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
            ID2D1RenderTarget_FillRectangle(AS_RT(dc1), &fill_rc, (ID2D1Brush *)bb1);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
            CHECK(hr == D2DERR_WRONG_FACTORY, "RT::bitmap_brush SetBitmap(bmp2_zero) EndDraw hr=%#lx", (unsigned long)hr);

            /* CommandList::brush with SetBitmap(bmp2) */
            ID2D1BitmapBrush_SetBitmap(bb1, (ID2D1Bitmap *)bmp2);
            ID2D1CommandList *cl_br = NULL;
            hr = ID2D1DeviceContext_CreateCommandList(dc1, &cl_br);
            CHECK(hr == S_OK && cl_br != NULL, "CreateCommandList(brush) hr=%#lx", (unsigned long)hr);
            if (cl_br) {
                ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)cl_br);
                ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
                ID2D1RenderTarget_FillRectangle(AS_RT(dc1), &fill_rc, (ID2D1Brush *)bb1);
                hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
                CHECK(hr == D2DERR_WRONG_FACTORY, "CommandList::brush(bmp2) EndDraw hr=%#lx", (unsigned long)hr);
                hr = cmdlist_close(cl_br);
                CHECK(hr == D2DERR_WRONG_FACTORY, "CommandList::brush(bmp2) Close hr=%#lx", (unsigned long)hr);
                ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)bmp1);
                REL(cl_br);
            }
            REL(bb1);
        }
    }

    /* 6. CommandList recording DrawBitmap of cross-factory bitmap -> Close() returns D2DERR_WRONG_FACTORY */
    {
        ID2D1CommandList *cl = NULL;
        hr = ID2D1DeviceContext_CreateCommandList(dc1, &cl);
        CHECK(hr == S_OK && cl != NULL, "CreateCommandList(DrawBitmap) hr=%#lx", (unsigned long)hr);
        if (cl) {
            ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)cl);
            ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
            ID2D1RenderTarget_DrawBitmap(AS_RT(dc1), (ID2D1Bitmap *)bmp2, NULL, 1.0f,
                                         D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, NULL);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
            CHECK(hr == D2DERR_WRONG_FACTORY, "CommandList DrawBitmap(bmp2) EndDraw hr=%#lx", (unsigned long)hr);
            hr = cmdlist_close(cl);
            CHECK(hr == D2DERR_WRONG_FACTORY, "CommandList DrawBitmap(bmp2) Close hr=%#lx", (unsigned long)hr);
            ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)bmp1);
            REL(cl);
        }
    }

    /* 7. DrawGeometryRealization with cross-factory realization on same ID3D11Device */
    {
        D2D1_RECT_F rc = { 0.0f, 0.0f, 8.0f, 8.0f };
        ID2D1RectangleGeometry *geom2 = NULL;
        hr = ID2D1Factory_CreateRectangleGeometry((ID2D1Factory *)f2, &rc, &geom2);
        CHECK(hr == S_OK && geom2 != NULL, "f2->CreateRectangleGeometry hr=%#lx", (unsigned long)hr);
        D2D1_COLOR_F white = { 1.0f, 1.0f, 1.0f, 1.0f };
        ID2D1SolidColorBrush *brush1 = NULL;
        hr = ID2D1RenderTarget_CreateSolidColorBrush(AS_RT(dc1), &white, NULL, &brush1);
        CHECK(hr == S_OK && brush1 != NULL, "dc1->CreateSolidColorBrush hr=%#lx", (unsigned long)hr);
        if (geom2 && brush1) {
            IUnknown *real2 = NULL;
            hr = dc1_create_filled_realization(dc2, (ID2D1Geometry *)geom2, 0.25f, &real2);
            CHECK(hr == S_OK && real2 != NULL, "dc2->CreateFilledGeometryRealization hr=%#lx", (unsigned long)hr);
            if (real2) {
                ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
                dc1_draw_realization(dc1, real2, (ID2D1Brush *)brush1);
                hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
                CHECK(hr == D2DERR_WRONG_FACTORY, "DrawGeometryRealization cross-factory EndDraw hr=%#lx", (unsigned long)hr);
                REL(real2);
            }
        }
        REL(brush1);
        REL(geom2);
    }

    /* 8. PushLayer (direct & CommandList) with cross-factory ID2D1Layer */
    {
        ID2D1Layer *layer2 = NULL;
        hr = ID2D1RenderTarget_CreateLayer(AS_RT(dc2), NULL, &layer2);
        CHECK(hr == S_OK && layer2 != NULL, "dc2->CreateLayer hr=%#lx", (unsigned long)hr);
        if (layer2) {
            D2D1_LAYER_PARAMETERS lp;
            ZeroMemory(&lp, sizeof(lp));
            lp.contentBounds.left = -1e9f; lp.contentBounds.top = -1e9f;
            lp.contentBounds.right = 1e9f; lp.contentBounds.bottom = 1e9f;
            lp.maskAntialiasMode = D2D1_ANTIALIAS_MODE_PER_PRIMITIVE;
            lp.maskTransform._11 = 1.0f; lp.maskTransform._22 = 1.0f;
            lp.opacity = 1.0f;

            /* Direct RT::push_layer */
            ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
            ID2D1RenderTarget_PushLayer(AS_RT(dc1), &lp, layer2);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
            CHECK(hr == D2DERR_WRONG_FACTORY, "PushLayer cross-factory EndDraw hr=%#lx", (unsigned long)hr);

            /* CommandList::push_layer */
            ID2D1CommandList *cl_ly = NULL;
            hr = ID2D1DeviceContext_CreateCommandList(dc1, &cl_ly);
            CHECK(hr == S_OK && cl_ly != NULL, "CreateCommandList(layer) hr=%#lx", (unsigned long)hr);
            if (cl_ly) {
                ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)cl_ly);
                ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
                ID2D1RenderTarget_PushLayer(AS_RT(dc1), &lp, layer2);
                hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
                CHECK(hr == D2DERR_WRONG_FACTORY, "CommandList::push_layer(layer2) EndDraw hr=%#lx", (unsigned long)hr);
                hr = cmdlist_close(cl_ly);
                CHECK(hr == D2DERR_WRONG_FACTORY, "CommandList::push_layer(layer2) Close hr=%#lx", (unsigned long)hr);
                ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)bmp1);
                REL(cl_ly);
            }

            /* Foreign layer must not have been marked in_use by the rejected PushLayer */
            ID2D1RenderTarget_BeginDraw(AS_RT(dc2));
            ID2D1RenderTarget_PushLayer(AS_RT(dc2), &lp, layer2);
            ID2D1RenderTarget_PopLayer(AS_RT(dc2));
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc2), NULL, NULL);
            CHECK(hr == S_OK, "layer2 still usable on dc2 after cross-factory reject hr=%#lx", (unsigned long)hr);
            REL(layer2);
        }
    }

    /* 9. GetImageLocalBounds / GetImageWorldBounds(bmp2) */
    {
        D2D1_RECT_F bnd;
        hr = ID2D1DeviceContext_GetImageLocalBounds(dc1, (ID2D1Image *)bmp2, &bnd);
        CHECK(hr == D2DERR_WRONG_FACTORY, "GetImageLocalBounds(bmp2) hr=%#lx", (unsigned long)hr);
        hr = ID2D1DeviceContext_GetImageWorldBounds(dc1, (ID2D1Image *)bmp2, &bnd);
        CHECK(hr == D2DERR_WRONG_FACTORY, "GetImageWorldBounds(bmp2) hr=%#lx", (unsigned long)hr);
        hr = ID2D1DeviceContext_GetImageLocalBounds(dc1, (ID2D1Image *)bmp1b, &bnd);
        CHECK(hr == S_OK, "GetImageLocalBounds(bmp1b) hr=%#lx", (unsigned long)hr);
    }

    /* 10. DrawImage(bmp2) with OOB/empty sourceRect & DrawSpriteBatch(sb1, 0, 0, bmp2) */
    {
        D2D1_RECT_F oob = { 100.0f, 100.0f, 110.0f, 110.0f };
        ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
        ID2D1DeviceContext_DrawImage(dc1, (ID2D1Image *)bmp2, NULL, &oob,
                                     D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
        hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
        CHECK(hr == D2DERR_WRONG_FACTORY, "DrawImage(bmp2, OOB srcRect) EndDraw hr=%#lx", (unsigned long)hr);

        void *sb1 = NULL;
        hr = ((fn_CreateSpriteBatch)SLOT(dc1, DC2_SLOT(11)))(dc1, &sb1);
        CHECK(hr == S_OK && sb1 != NULL, "CreateSpriteBatch hr=%#lx", (unsigned long)hr);
        if (sb1) {
            ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
            ID2D1RenderTarget_SetAntialiasMode(AS_RT(dc1), D2D1_ANTIALIAS_MODE_ALIASED);
            ((fn_DrawSpriteBatch)SLOT(dc1, DC2_SLOT(12)))(dc1, sb1, 0, 0, (ID2D1Bitmap *)bmp2,
                                                          D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR, 0);
            hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
            CHECK(hr == D2DERR_WRONG_FACTORY, "DrawSpriteBatch(0, 0, bmp2) EndDraw hr=%#lx", (unsigned long)hr);
            ID2D1RenderTarget_SetAntialiasMode(AS_RT(dc1), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            REL(sb1);
        }
    }

    /* 11. Custom-effect passthrough graph with cross-factory Bitmap and CommandList inputs */
    {
        static const WCHAR xml[] =
            L"<?xml version='1.0'?>"
            L"<Effect>"
            L"  <Property name='DisplayName' type='string' value='WaveBUPassthrough'/>"
            L"  <Property name='Author' type='string' value='Titania'/>"
            L"  <Property name='Category' type='string' value='Test'/>"
            L"  <Property name='Description' type='string' value='Test'/>"
            L"  <Inputs><Input name='Source'/></Inputs>"
            L"</Effect>";
        hr = ID2D1Factory1_RegisterEffectFromString(f1, &CLSID_WaveBUPassthroughFx, xml, NULL, 0, pfx_create);
        CHECK(hr == S_OK, "RegisterEffectFromString hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            ID2D1Effect *fx = NULL;
            hr = ID2D1DeviceContext_CreateEffect(dc1, &CLSID_WaveBUPassthroughFx, &fx);
            CHECK(hr == S_OK && fx != NULL, "CreateEffect(passthrough) hr=%#lx", (unsigned long)hr);
            if (fx) {
                D2D1_RECT_F bnd;
                ID2D1Image *fx_out = NULL;
                ((fn_FxGetOutput)SLOT(fx, 18))(fx, &fx_out);
                CHECK(fx_out != NULL, "CustomEffect GetOutput");
                if (fx_out) {
                    ((fn_FxSetInput)SLOT(fx, 14))(fx, 0, (ID2D1Image *)bmp2, TRUE);
                    hr = ID2D1DeviceContext_GetImageLocalBounds(dc1, fx_out, &bnd);
                    CHECK(hr == D2DERR_WRONG_FACTORY, "CustomEffect GetImageLocalBounds(bmp2 input) hr=%#lx", (unsigned long)hr);

                    if (cl2) {
                        /* Close cl2 on dc2 so list_bounds would otherwise succeed if unchecked */
                        ID2D1DeviceContext_SetTarget(dc2, (ID2D1Image *)cl2);
                        ID2D1RenderTarget_BeginDraw(AS_RT(dc2));
                        ID2D1RenderTarget_EndDraw(AS_RT(dc2), NULL, NULL);
                        cmdlist_close(cl2);
                        ID2D1DeviceContext_SetTarget(dc2, (ID2D1Image *)bmp2);

                        ((fn_FxSetInput)SLOT(fx, 14))(fx, 0, (ID2D1Image *)cl2, TRUE);
                        hr = ID2D1DeviceContext_GetImageLocalBounds(dc1, fx_out, &bnd);
                        CHECK(hr == D2DERR_WRONG_FACTORY, "CustomEffect GetImageLocalBounds(cl2 input) hr=%#lx", (unsigned long)hr);
                    }

                    /* Same-factory valid input succeeds */
                    ((fn_FxSetInput)SLOT(fx, 14))(fx, 0, (ID2D1Image *)bmp1b, TRUE);
                    hr = ID2D1DeviceContext_GetImageLocalBounds(dc1, fx_out, &bnd);
                    CHECK(hr == S_OK, "CustomEffect GetImageLocalBounds(bmp1b input) hr=%#lx", (unsigned long)hr);
                    REL(fx_out);
                }

                REL(fx);
            }
            ID2D1Factory1_UnregisterEffect(f1, &CLSID_WaveBUPassthroughFx);
        }
    }

    REL(cl2);
    ID2D1DeviceContext_SetTarget(dc1, NULL);
    ID2D1DeviceContext_SetTarget(dc2, NULL);
    ID2D1DeviceContext_SetTarget(dc1_other, NULL);
    REL(bmp1);
    REL(bmp1b);
    REL(bmp2);
    REL(bmp2_zero);
    REL(bmp1_other);

done:
    REL(dc1);
    REL(dc2);
    REL(dc1_other);
    REL(dev1);
    REL(dev2);
    REL(dev1_other);
    REL(f1);
    REL(f2);
    REL(dxgi_dev);
    REL(d3d_dev);
}

int main(void)
{
    test_d2d1_cross_factory_same_d3d_device();
    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0) {
        printf("TEST_WAVE_BU_DEV_GFX_SYS_1439 OK\n");
        return 0;
    }
    return 1;
}
