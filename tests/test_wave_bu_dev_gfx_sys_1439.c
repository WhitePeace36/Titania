/* Wave BU 1439 regression test:
 * Direct2D cross-factory D2DERR_WRONG_FACTORY enforcement on resources sharing the same
 * underlying ID3D11Device/IDXGIDevice across two independent ID2D1Factory1 instances:
 *   1. ID2D1Bitmap::CopyFromBitmap
 *   2. ID2D1Bitmap::CopyFromRenderTarget (with target set and with target cleared; plus
 *      same-factory different-ID2D1Device D2DERR_RECREATE_TARGET / D2DERR_WRONG_RESOURCE_DOMAIN)
 *   3. ID2D1RenderTarget::DrawBitmap
 *   4. ID2D1DeviceContext::SetTarget
 *   5. ID2D1CommandList recording DrawBitmap of a cross-factory bitmap
 *   6. ID2D1DeviceContext1::DrawGeometryRealization
 *   7. ID2D1RenderTarget::PushLayer with a cross-factory ID2D1Layer (and verifying the foreign
 *      layer is not marked in_use)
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

typedef HRESULT (WINAPI *fn_D3D11CreateDevice)(
    IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
    const D3D_FEATURE_LEVEL *, UINT, UINT,
    ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);

typedef HRESULT (WINAPI *fn_CreateFilledRealization)(void *, ID2D1Geometry *, FLOAT, IUnknown **);
typedef void    (WINAPI *fn_DrawRealization)(void *, IUnknown *, ID2D1Brush *);
typedef HRESULT (WINAPI *fn_CommandListClose)(void *);

#define DC_SLOTS (sizeof(ID2D1DeviceContextVtbl) / sizeof(void *))

static HRESULT dc1_create_filled_realization(ID2D1DeviceContext *dc, ID2D1Geometry *g, FLOAT tol, IUnknown **out)
{
    void **vt = *(void ***)dc;
    fn_CreateFilledRealization fn = (fn_CreateFilledRealization)vt[DC_SLOTS + 0];
    return fn(dc, g, tol, out);
}

static void dc1_draw_realization(ID2D1DeviceContext *dc, IUnknown *gr, ID2D1Brush *b)
{
    void **vt = *(void ***)dc;
    fn_DrawRealization fn = (fn_DrawRealization)vt[DC_SLOTS + 2];
    fn(dc, gr, b);
}

static HRESULT cmdlist_close(ID2D1CommandList *cl)
{
    /* ID2D1CommandList: IUnknown (0..2), ID2D1Resource (3), ID2D1Image (none), Stream (4), Close (5) */
    void **vt = *(void ***)cl;
    fn_CommandListClose fn = (fn_CommandListClose)vt[5];
    return fn(cl);
}

static ID2D1Bitmap1 *make_target_bitmap(ID2D1DeviceContext *dc, UINT32 w, UINT32 h)
{
    D2D1_SIZE_U sz = { w, h };
    D2D1_BITMAP_PROPERTIES1 bp;
    ZeroMemory(&bp, sizeof(bp));
    bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    bp.dpiX = 96.0f;
    bp.dpiY = 96.0f;
    bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
    ID2D1Bitmap1 *bm = NULL;
    HRESULT hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &bm);
    CHECK(hr == S_OK && bm != NULL, "CreateBitmap target hr=%#lx", (unsigned long)hr);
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

    ID2D1Bitmap1 *bmp1 = make_target_bitmap(dc1, 16, 16);
    ID2D1Bitmap1 *bmp1b = make_target_bitmap(dc1, 16, 16);
    ID2D1Bitmap1 *bmp2 = make_target_bitmap(dc2, 16, 16);
    ID2D1Bitmap1 *bmp1_other = make_target_bitmap(dc1_other, 16, 16);
    if (!bmp1 || !bmp1b || !bmp2 || !bmp1_other) {
        REL(bmp1); REL(bmp1b); REL(bmp2); REL(bmp1_other);
        goto done;
    }

    ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)bmp1);
    ID2D1DeviceContext_SetTarget(dc2, (ID2D1Image *)bmp2);

    /* 1. Bitmap::CopyFromBitmap: cross-factory on same ID3D11Device -> D2DERR_WRONG_FACTORY */
    hr = ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)bmp1, NULL, (ID2D1Bitmap *)bmp2, NULL);
    CHECK(hr == D2DERR_WRONG_FACTORY, "CopyFromBitmap cross-factory hr=%#lx (want %#lx)",
          (unsigned long)hr, (unsigned long)D2DERR_WRONG_FACTORY);
    hr = ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)bmp1, NULL, (ID2D1Bitmap *)bmp1b, NULL);
    CHECK(hr == S_OK, "CopyFromBitmap same-factory hr=%#lx", (unsigned long)hr);

    /* 2. Bitmap::CopyFromRenderTarget: cross-factory -> D2DERR_WRONG_FACTORY even if target is NULL */
    hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)bmp1, NULL, AS_RT(dc2), NULL);
    CHECK(hr == D2DERR_WRONG_FACTORY, "CopyFromRenderTarget cross-factory(with target) hr=%#lx",
          (unsigned long)hr);
    ID2D1DeviceContext_SetTarget(dc2, NULL);
    hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)bmp1, NULL, AS_RT(dc2), NULL);
    CHECK(hr == D2DERR_WRONG_FACTORY, "CopyFromRenderTarget cross-factory(NULL target) hr=%#lx",
          (unsigned long)hr);
    ID2D1DeviceContext_SetTarget(dc2, (ID2D1Image *)bmp2);

    /* Same-factory different-ID2D1Device CopyFromRenderTarget preserves Win11 parity */
    hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)bmp1, NULL, AS_RT(dc1_other), NULL);
    CHECK(hr == D2DERR_RECREATE_TARGET, "CopyFromRenderTarget same-factory NULL target hr=%#lx",
          (unsigned long)hr);
    ID2D1DeviceContext_SetTarget(dc1_other, (ID2D1Image *)bmp1_other);
    hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)bmp1, NULL, AS_RT(dc1_other), NULL);
    CHECK(hr == D2DERR_WRONG_RESOURCE_DOMAIN, "CopyFromRenderTarget same-factory diff-device hr=%#lx",
          (unsigned long)hr);

    /* 3. DrawBitmap with cross-factory bitmap on same ID3D11Device -> D2DERR_WRONG_FACTORY */
    ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
    ID2D1RenderTarget_DrawBitmap(AS_RT(dc1), (ID2D1Bitmap *)bmp2, NULL, 1.0f,
                                 D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, NULL);
    hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
    CHECK(hr == D2DERR_WRONG_FACTORY, "DrawBitmap cross-factory EndDraw hr=%#lx", (unsigned long)hr);

    /* 4. SetTarget with cross-factory bitmap on same ID3D11Device -> D2DERR_WRONG_FACTORY */
    ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
    ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)bmp2);
    hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
    CHECK(hr == D2DERR_WRONG_FACTORY, "SetTarget cross-factory EndDraw hr=%#lx", (unsigned long)hr);
    ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)bmp1);

    /* 5. CommandList recording DrawBitmap of cross-factory bitmap -> Close() returns D2DERR_WRONG_FACTORY */
    ID2D1CommandList *cl = NULL;
    hr = ID2D1DeviceContext_CreateCommandList(dc1, &cl);
    CHECK(hr == S_OK && cl != NULL, "CreateCommandList hr=%#lx", (unsigned long)hr);
    if (cl) {
        ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)cl);
        ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
        ID2D1RenderTarget_DrawBitmap(AS_RT(dc1), (ID2D1Bitmap *)bmp2, NULL, 1.0f,
                                     D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, NULL);
        hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
        CHECK(hr == D2DERR_WRONG_FACTORY, "CommandList cross-factory DrawBitmap EndDraw hr=%#lx",
              (unsigned long)hr);
        hr = cmdlist_close(cl);
        CHECK(hr == D2DERR_WRONG_FACTORY, "CommandList cross-factory Close hr=%#lx", (unsigned long)hr);
        ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)bmp1);
        REL(cl);
    }

    /* 6. DrawGeometryRealization with cross-factory realization on same ID3D11Device */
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
            CHECK(hr == D2DERR_WRONG_FACTORY, "DrawGeometryRealization cross-factory EndDraw hr=%#lx",
                  (unsigned long)hr);
            REL(real2);
        }
    }
    REL(brush1);
    REL(geom2);

    /* 7. PushLayer with cross-factory ID2D1Layer -> D2DERR_WRONG_FACTORY and foreign layer stays unused */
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

        ID2D1RenderTarget_BeginDraw(AS_RT(dc1));
        ID2D1RenderTarget_PushLayer(AS_RT(dc1), &lp, layer2);
        hr = ID2D1RenderTarget_EndDraw(AS_RT(dc1), NULL, NULL);
        CHECK(hr == D2DERR_WRONG_FACTORY, "PushLayer cross-factory EndDraw hr=%#lx", (unsigned long)hr);

        /* Foreign layer must not have been marked in_use by the rejected PushLayer */
        ID2D1RenderTarget_BeginDraw(AS_RT(dc2));
        ID2D1RenderTarget_PushLayer(AS_RT(dc2), &lp, layer2);
        ID2D1RenderTarget_PopLayer(AS_RT(dc2));
        hr = ID2D1RenderTarget_EndDraw(AS_RT(dc2), NULL, NULL);
        CHECK(hr == S_OK, "layer2 still usable on dc2 after cross-factory reject hr=%#lx",
              (unsigned long)hr);
        REL(layer2);
    }

    ID2D1DeviceContext_SetTarget(dc1, NULL);
    ID2D1DeviceContext_SetTarget(dc2, NULL);
    ID2D1DeviceContext_SetTarget(dc1_other, NULL);
    REL(bmp1);
    REL(bmp1b);
    REL(bmp2);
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
