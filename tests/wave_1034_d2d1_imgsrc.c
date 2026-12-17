/* wave_1034_d2d1_imgsrc: Direct2D 1.2 ID2D1DeviceContext2::CreateImageSourceFromDxgi (ID2D1ImageSource over a D3D11
 * texture) and CreateTransformedImageSource (ID2D1TransformedImageSource over DXGI and WIC image sources): argument
 * checks, QueryInterface, GetSource/GetProperties, bounds, the pixels DrawImage and an image brush draw (all eight
 * orientations, scale), and D2DERR_WRONG_FACTORY for another factory's sources (src/d2d1_ink.cpp). Called at their
 * d2d1_3.h slots (mingw's d2d1_3.h is C++ only), drawn into a D3D11 texture and read back. Needs DXVK's d3d11.dll. */
#define COBJMACROS
#define CINTERFACE
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <wincodec.h>

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define REL(o) IUnknown_Release((IUnknown *)(o))
#define QI(o, iid, p) IUnknown_QueryInterface((IUnknown *)(o), iid, (void **)(p))
#define SLOT(o, i) ((*(void ***)(o))[i])
#define GARBAGE ((void *)(ULONG_PTR)0xdeadbeef)
#define AS_RT(c) ((ID2D1RenderTarget *)(c))
#define COUNT(a) ((int)(sizeof(a) / sizeof *(a)))
#define WRONG_FACTORY ((HRESULT)0x88990012)
#define WRONG_RESOURCE_DOMAIN ((HRESULT)0x88990015)

DEFINE_GUID(IID_DC2, 0x394ea6a3, 0x0c34, 0x4321, 0x95, 0x0b, 0x6c, 0xa2, 0x0f, 0x0b, 0xe6, 0xc7);
DEFINE_GUID(IID_ImageSource, 0xc9b664e5, 0x74a1, 0x4378, 0x9a, 0xc2, 0xee, 0xfc, 0x37, 0xa3, 0xf4, 0xd8);
DEFINE_GUID(IID_ImageSourceFromWic, 0x77395441, 0x1c8f, 0x4555, 0x86, 0x83, 0xf5, 0x0d, 0xab, 0x0f, 0xe7, 0x92);
DEFINE_GUID(IID_TransformedImageSource, 0x7f1f79e5, 0x2796, 0x416c, 0x8f, 0x55, 0x70, 0x0f, 0x91, 0x14, 0x45, 0xe5);
DEFINE_GUID(IID_Image, 0x65019f75, 0x8da2, 0x497c, 0xb3, 0x2c, 0xdf, 0xa3, 0x4e, 0x48, 0xed, 0xe6);

typedef struct { UINT32 orientation; FLOAT scaleX, scaleY; UINT32 interp, options; } TIS_PROPS;   /* D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES */

/* ID2D1DeviceContext2 slots: after ID2D1DeviceContext (92) and ID2D1DeviceContext1 (3) */
#define DC2(i) ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)) + 3 + (i))
enum { CREATE_SRC_WIC = DC2(3), CREATE_SRC_DXGI = DC2(5), CREATE_TRANSFORMED = DC2(10) };
typedef HRESULT (WINAPI *from_wic_t)(void *, IWICBitmapSource *, UINT32, UINT32, void **);
typedef HRESULT (WINAPI *from_dxgi_t)(void *, IDXGISurface **, UINT32, UINT32, UINT32, void **);
typedef HRESULT (WINAPI *transformed_t)(void *, void *, const TIS_PROPS *, void **);
/* ID2D1ImageSource: 4 OfferResources, 5 TryReclaimResources; ID2D1TransformedImageSource: 4 GetSource, 5 GetProperties */
typedef HRESULT (WINAPI *offer_t)(void *);
typedef HRESULT (WINAPI *reclaim_t)(void *, BOOL *);
typedef void (WINAPI *get_source_t)(void *, void **);
typedef void (WINAPI *get_props_t)(void *, TIS_PROPS *);

enum { R = 0xffff0000, G = 0xff00ff00, B = 0xff0000ff, WH = 0xffffffff, BLACK = 0xff000000 };
#define SW 8   /* the source: quadrants of 4x2 pixels, red green / blue white */
#define SH 4
#define W 32   /* the target */

static ID3D11Device *dev;
static ID3D11DeviceContext *ctx;
static ID3D11Texture2D *target_tex, *staging;
static ID2D1Factory1 *factory;
static ID2D1Device *device;
static ID2D1DeviceContext *dc;
static IWICImagingFactory *wf;
static DWORD px[W * W];

static DWORD at(int x, int y) { return px[y * W + x]; }
static DWORD quadrant(int x, int y) { return y < SH / 2 ? (x < SW / 2 ? R : G) : (x < SW / 2 ? B : WH); }
static int same_rect(const D2D1_RECT_F *r, float l, float t, float rr, float b)
{
    return fabsf(r->left - l) < 0.01f && fabsf(r->top - t) < 0.01f && fabsf(r->right - rr) < 0.01f && fabsf(r->bottom - b) < 0.01f;
}
static void begin(void)
{
    D2D1_COLOR_F black = { 0, 0, 0, 1 };
    D2D1_MATRIX_3X2_F id = { { { 1, 0, 0, 1, 0, 0 } } };
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    ID2D1RenderTarget_SetTransform(AS_RT(dc), &id);
    ID2D1RenderTarget_Clear(AS_RT(dc), &black);
}
static HRESULT finish(void)
{
    HRESULT hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    D3D11_MAPPED_SUBRESOURCE m;
    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)staging, (ID3D11Resource *)target_tex);
    if (SUCCEEDED(ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)staging, 0, D3D11_MAP_READ, 0, &m))) {
        for (int y = 0; y < W; y++) memcpy(px + y * W, (BYTE *)m.pData + y * m.RowPitch, W * 4);
        ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)staging, 0);
    }
    return hr;
}
static HRESULT draw_image(void *img, float x, float y, UINT32 interp)
{
    D2D1_POINT_2F o = { x, y };
    begin();
    ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)img, &o, NULL, interp, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    return finish();
}
static HRESULT local_bounds(void *img, D2D1_RECT_F *r)
{
    memset(r, 0xcc, sizeof *r);
    return ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)img, r);
}

static ID3D11Texture2D *source_texture(ID3D11Device *d, UINT bind)
{
    static DWORD bits[SW * SH];
    for (int y = 0; y < SH; y++) for (int x = 0; x < SW; x++) bits[y * SW + x] = quadrant(x, y);
    D3D11_TEXTURE2D_DESC td = { SW, SH, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, bind, 0, 0 };
    D3D11_SUBRESOURCE_DATA sd = { bits, SW * 4, 0 };
    ID3D11Texture2D *t = NULL;
    HRESULT hr = ID3D11Device_CreateTexture2D(d, &td, &sd, &t);
    ok(hr == S_OK && t, "CreateTexture2D: %#lx", hr);
    return t;
}
static void *dxgi_source(void *c, ID3D11Texture2D *t, HRESULT *res)
{
    IDXGISurface *s = NULL;
    void *is = GARBAGE;
    ID3D11Texture2D_QueryInterface(t, &IID_IDXGISurface, (void **)&s);
    HRESULT hr = ((from_dxgi_t)SLOT(c, CREATE_SRC_DXGI))(c, &s, 1, 0 /* RGB_FULL_G22_NONE_P709 */, 0, &is);
    if (s) IDXGISurface_Release(s);
    if (res) *res = hr;
    ok(FAILED(hr) ? !is : is && is != GARBAGE, "out pointer %#lx %p", hr, is);
    return SUCCEEDED(hr) ? is : NULL;
}
static void *transformed(void *src, UINT32 orientation, float sx, float sy, UINT32 interp, HRESULT *res)
{
    TIS_PROPS p = { orientation, sx, sy, interp, 0 };
    void *t = GARBAGE;
    HRESULT hr = ((transformed_t)SLOT(dc, CREATE_TRANSFORMED))(dc, src, &p, &t);
    if (res) *res = hr;
    ok(FAILED(hr) ? !t : t && t != GARBAGE, "out pointer %#lx %p", hr, t);
    return SUCCEEDED(hr) ? t : NULL;
}

/* ---- CreateImageSourceFromDxgi ---- */
static void test_dxgi_args(ID3D11Texture2D *tex)
{
    from_dxgi_t create = (from_dxgi_t)SLOT(dc, CREATE_SRC_DXGI);
    IDXGISurface *s = NULL, *two[2], *none[1] = { NULL };
    ID3D11Texture2D_QueryInterface(tex, &IID_IDXGISurface, (void **)&s);
    two[0] = two[1] = s;
    void *is = GARBAGE;
    ok(create(dc, &s, 1, 0, 0, NULL) == E_POINTER, "no out pointer");
    ok(create(dc, NULL, 1, 0, 0, &is) == E_INVALIDARG && !is, "no surfaces");
    is = GARBAGE;
    ok(create(dc, &s, 0, 0, 0, &is) == E_INVALIDARG && !is, "no surface count");
    is = GARBAGE;
    ok(create(dc, two, 4, 0, 0, &is) == E_INVALIDARG && !is, "four surfaces");
    is = GARBAGE;
    ok(create(dc, none, 1, 0, 0, &is) == E_INVALIDARG && !is, "a NULL surface");
    is = GARBAGE;
    ok(create(dc, &s, 1, 0, 2, &is) == E_INVALIDARG && !is, "a bad option");
    is = GARBAGE;
    HRESULT hr = create(dc, two, 2, 0, 0, &is);
    ok(hr == E_INVALIDARG && !is, "two RGB surfaces are no planar image (Win11): %#lx", hr);
    is = GARBAGE;
    hr = create(dc, &s, 1, 1 /* RGB_FULL_G10_NONE_P709 */, 0, &is);
    ok(hr == E_INVALIDARG && !is, "8-bit sRGB pixels in a linear colour space (Win11): %#lx", hr);
    is = GARBAGE;
    hr = create(dc, &s, 1, 0, 1 /* LOW_QUALITY_PRIMARY_CONVERSION */, &is);
    ok(hr == S_OK && is && is != GARBAGE, "LOW_QUALITY_PRIMARY_CONVERSION: %#lx", hr);
    if (hr == S_OK) REL(is);
    if (s) IDXGISurface_Release(s);

    /* a texture shaders cannot read */
    ID3D11Texture2D *rt_only = source_texture(dev, D3D11_BIND_RENDER_TARGET);
    if (rt_only) {
        ok(!dxgi_source(dc, rt_only, &hr) && hr == E_INVALIDARG, "no shader resource: %#lx", hr);
        ID3D11Texture2D_Release(rt_only);
    }
    /* another D3D device's texture */
    PFN_D3D11_CREATE_DEVICE cd = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(GetModuleHandleA("d3d11.dll"), "D3D11CreateDevice");
    ID3D11Device *dev2 = NULL;
    if (cd && SUCCEEDED(cd(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev2, NULL, NULL))) {
        ID3D11Texture2D *other = source_texture(dev2, D3D11_BIND_SHADER_RESOURCE);
        if (other) {
            ok(!dxgi_source(dc, other, &hr) && hr == WRONG_RESOURCE_DOMAIN, "another device's surface: %#lx", hr);
            ID3D11Texture2D_Release(other);
        }
        ID3D11Device_Release(dev2);
    }
}

static void test_dxgi_source(void *is)
{
    void *p = NULL;
    ok(QI(is, &IID_ImageSource, &p) == S_OK && p == is, "QI ID2D1ImageSource");
    if (p) REL(p);
    p = NULL;
    ok(QI(is, &IID_Image, &p) == S_OK && p == is, "QI ID2D1Image");
    if (p) REL(p);
    p = NULL;
    ok(QI(is, &IID_ID2D1Resource, &p) == S_OK && p == is, "QI ID2D1Resource");
    if (p) REL(p);
    p = GARBAGE;
    ok(QI(is, &IID_ImageSourceFromWic, &p) == E_NOINTERFACE && !p, "not an ID2D1ImageSourceFromWic");
    p = GARBAGE;
    ok(QI(is, &IID_ID2D1Bitmap, &p) == E_NOINTERFACE && !p, "not a bitmap");
    ID2D1Factory *f = NULL;
    ID2D1Resource_GetFactory((ID2D1Resource *)is, &f);
    ok(f == (ID2D1Factory *)factory, "GetFactory %p", (void *)f);
    if (f) ID2D1Factory_Release(f);

    D2D1_RECT_F r;
    HRESULT hr = local_bounds(is, &r);
    ok(hr == S_OK && same_rect(&r, 0, 0, SW, SH), "GetImageLocalBounds: %#lx %g %g %g %g", hr, r.left, r.top, r.right, r.bottom);
    D2D1_MATRIX_3X2_F m = { { { 1, 0, 0, 1, 3, 5 } } };
    ID2D1RenderTarget_SetTransform(AS_RT(dc), &m);
    hr = ID2D1DeviceContext_GetImageWorldBounds(dc, (ID2D1Image *)is, &r);
    ok(hr == S_OK && same_rect(&r, 3, 5, 3 + SW, 5 + SH), "GetImageWorldBounds: %#lx %g %g %g %g", hr, r.left, r.top, r.right, r.bottom);
    m._31 = m._32 = 0;
    ID2D1RenderTarget_SetTransform(AS_RT(dc), &m);

    hr = draw_image(is, 2, 3, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR);
    int same = 1;
    for (int y = 0; y < SH; y++) for (int x = 0; x < SW; x++) same &= at(2 + x, 3 + y) == quadrant(x, y);
    ok(hr == S_OK && same && at(1, 3) == BLACK && at(2 + SW, 3) == BLACK && at(2, 2) == BLACK && at(2, 3 + SH) == BLACK,
       "DrawImage: %#lx %08lx %08lx %08lx %08lx", hr, at(2, 3), at(9, 3), at(2, 6), at(9, 6));

    ok(((offer_t)SLOT(is, 4))(is) == S_OK, "OfferResources");
    BOOL lost = TRUE;
    ok(((reclaim_t)SLOT(is, 5))(is, &lost) == S_OK && !lost, "TryReclaimResources");
    ok(((reclaim_t)SLOT(is, 5))(is, NULL) == E_INVALIDARG, "TryReclaimResources(NULL)");
    ok(draw_image(is, 0, 0, D2D1_INTERPOLATION_MODE_LINEAR) == S_OK && at(0, 0) == R && at(SW - 1, SH - 1) == WH, "drawn after reclaiming %08lx", at(0, 0));

    /* through an image brush, repeated */
    D2D1_IMAGE_BRUSH_PROPERTIES ip = { { 0, 0, SW, SH }, D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR };
    ID2D1ImageBrush *ib = NULL;
    hr = ID2D1DeviceContext_CreateImageBrush(dc, (ID2D1Image *)is, &ip, NULL, &ib);
    ok(hr == S_OK && ib, "CreateImageBrush: %#lx", hr);
    if (ib) {
        D2D1_RECT_F fr = { 0, 0, 2 * SW, 2 * SH };
        begin();
        ID2D1RenderTarget_FillRectangle(AS_RT(dc), &fr, (ID2D1Brush *)ib);
        hr = finish();
        ok(hr == S_OK && at(0, 0) == R && at(SW, 0) == R && at(SW + SW / 2, SH) == G && at(SW, SH + SH / 2) == B && at(2 * SW - 1, 2 * SH - 1) == WH &&
           at(2 * SW, 0) == BLACK, "image brush: %#lx %08lx %08lx", hr, at(0, 0), at(2 * SW - 1, 2 * SH - 1));
        REL(ib);
    }
}

/* NV12: one surface converted with the colour space's matrix and range; an RGB space or odd size is E_INVALIDARG */
static void *nv12_source(UINT w, UINT h, UINT32 space, HRESULT *res)
{
    static BYTE bits[SW * SH * 3 / 2];
    memset(bits, 255, SW * SH);   /* Y 255, Cb Cr 128: white */
    memset(bits + SW * SH, 128, SW * SH / 2);
    D3D11_TEXTURE2D_DESC td = { w, h, 1, 1, DXGI_FORMAT_NV12, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE, 0, 0 };
    D3D11_SUBRESOURCE_DATA sd = { bits, SW, 0 };
    ID3D11Texture2D *t = NULL;
    IDXGISurface *s = NULL;
    void *is = GARBAGE;
    *res = ID3D11Device_CreateTexture2D(dev, &td, &sd, &t);
    if (FAILED(*res)) return NULL;   /* Windows refuses odd NV12 sizes already */
    ID3D11Texture2D_QueryInterface(t, &IID_IDXGISurface, (void **)&s);
    *res = ((from_dxgi_t)SLOT(dc, CREATE_SRC_DXGI))(dc, &s, 1, space, 0, &is);
    ok(FAILED(*res) ? !is : is && is != GARBAGE, "NV12 out pointer %#lx %p", *res, is);
    if (s) IDXGISurface_Release(s);
    ID3D11Texture2D_Release(t);
    return SUCCEEDED(*res) ? is : NULL;
}
static void test_nv12(void)
{
    HRESULT hr;
    void *is = nv12_source(SW, SH, 7 /* YCBCR_FULL_G22_LEFT_P601 */, &hr);
    ok(hr == S_OK && is, "NV12 P601: %#lx", hr);
    if (is) {
        D2D1_RECT_F r;
        hr = local_bounds(is, &r);
        ok(hr == S_OK && same_rect(&r, 0, 0, SW, SH), "NV12 bounds: %#lx %g %g %g %g", hr, r.left, r.top, r.right, r.bottom);
        hr = draw_image(is, 2, 3, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR);
        ok(hr == S_OK && at(2, 3) == WH && at(1 + SW, 2 + SH) == WH && at(2 + SW, 3) == BLACK, "NV12 drawn: %#lx %08lx %08lx", hr, at(2, 3), at(2 + SW, 3));
        ok(REL(is) == 0, "the NV12 image source goes");
    }
    is = nv12_source(SW, SH, 0 /* RGB_FULL_G22_NONE_P709 */, &hr);
    ok(hr == E_INVALIDARG && !is, "NV12 with an RGB colour space: %#lx", hr);
    is = nv12_source(SW - 1, SH, 7, &hr);
    ok(hr == E_INVALIDARG && !is, "NV12 of odd width: %#lx", hr);
}

/* ---- CreateTransformedImageSource ---- */
static void test_transformed_args(void *is, ID2D1Bitmap *bmp)
{
    transformed_t create = (transformed_t)SLOT(dc, CREATE_TRANSFORMED);
    TIS_PROPS good = { 1, 1, 1, 0, 0 };
    void *t = GARBAGE;
    ok(create(dc, is, &good, NULL) == E_POINTER, "no out pointer");
    ok(create(dc, NULL, &good, &t) == E_INVALIDARG && !t, "no source");
    t = GARBAGE;
    ok(create(dc, is, NULL, &t) == E_INVALIDARG && !t, "no properties");
    t = GARBAGE;
    ok(create(dc, bmp, &good, &t) == E_INVALIDARG && !t, "a bitmap is no image source");
    static const TIS_PROPS bad[] = {
        { 0, 1, 1, 0, 0 }, { 9, 1, 1, 0, 0 }, { 1, 0, 1, 0, 0 }, { 1, 1, -1, 0, 0 }, { 1, NAN, 1, 0, 0 }, { 1, 1, INFINITY, 0, 0 },
        { 1, 1, 1, 6, 0 }, { 1, 1, 1, 0, 2 },
    };
    for (int i = 0; i < COUNT(bad); i++) {
        t = GARBAGE;
        HRESULT hr = create(dc, is, &bad[i], &t);
        ok(hr == E_INVALIDARG && !t, "bad properties %d: %#lx %p", i, hr, t);
    }
    /* a transformed image source is no image source to transform again */
    void *once = transformed(is, 1, 1, 1, 0, NULL);
    if (once) {
        t = GARBAGE;
        ok(create(dc, once, &good, &t) == E_INVALIDARG && !t, "transforming a transformed image source");
        REL(once);
    }
}

static void test_transformed_api(void *is)
{
    HRESULT hr;
    TIS_PROPS want = { 1, 2.0f, 0.5f, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, 1 /* DISABLE_DPI_SCALE: the same at 96 DPI */ };
    void *t = GARBAGE;
    hr = ((transformed_t)SLOT(dc, CREATE_TRANSFORMED))(dc, is, &want, &t);
    ok(hr == S_OK && t && t != GARBAGE, "CreateTransformedImageSource: %#lx", hr);
    if (hr != S_OK) return;
    void *p = NULL;
    ok(QI(t, &IID_TransformedImageSource, &p) == S_OK && p == t, "QI ID2D1TransformedImageSource");
    if (p) REL(p);
    p = NULL;
    ok(QI(t, &IID_Image, &p) == S_OK && p == t, "QI ID2D1Image");
    if (p) REL(p);
    p = GARBAGE;
    ok(QI(t, &IID_ImageSource, &p) == E_NOINTERFACE && !p, "not an image source");
    p = GARBAGE;
    ok(QI(t, &IID_ID2D1Effect, &p) == E_NOINTERFACE && !p, "not an effect");
    ID2D1Factory *f = NULL;
    ID2D1Resource_GetFactory((ID2D1Resource *)t, &f);
    ok(f == (ID2D1Factory *)factory, "GetFactory %p", (void *)f);
    if (f) ID2D1Factory_Release(f);
    void *got = NULL;
    ((get_source_t)SLOT(t, 4))(t, &got);
    ok(got == is, "GetSource %p", got);
    if (got) REL(got);
    ((get_source_t)SLOT(t, 4))(t, NULL);
    TIS_PROPS props;
    memset(&props, 0xcc, sizeof props);
    ((get_props_t)SLOT(t, 5))(t, &props);
    ok(!memcmp(&props, &want, sizeof props), "GetProperties %u %g %g %u %u", props.orientation, props.scaleX, props.scaleY, props.interp, props.options);
    ((get_props_t)SLOT(t, 5))(t, NULL);

    /* scaleX 2, scaleY 0.5: 16x2 */
    D2D1_RECT_F r;
    hr = local_bounds(t, &r);
    ok(hr == S_OK && same_rect(&r, 0, 0, 2 * SW, SH / 2), "scaled GetImageLocalBounds: %#lx %g %g %g %g", hr, r.left, r.top, r.right, r.bottom);
    D2D1_MATRIX_3X2_F m = { { { 1, 0, 0, 1, 3, 5 } } };
    ID2D1RenderTarget_SetTransform(AS_RT(dc), &m);
    hr = ID2D1DeviceContext_GetImageWorldBounds(dc, (ID2D1Image *)t, &r);
    ok(hr == S_OK && same_rect(&r, 3, 5, 3 + 2 * SW, 5 + SH / 2), "scaled GetImageWorldBounds: %#lx %g %g %g %g", hr, r.left, r.top, r.right, r.bottom);
    m._31 = m._32 = 0;
    ID2D1RenderTarget_SetTransform(AS_RT(dc), &m);
    hr = draw_image(t, 1, 1, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR);
    int same = 1;
    for (int y = 0; y < SH / 2; y++) for (int x = 0; x < 2 * SW; x++) same &= at(1 + x, 1 + y) == quadrant(x / 2, y * 2 + 1);
    ok(hr == S_OK && same && at(0, 1) == BLACK && at(1 + 2 * SW, 1) == BLACK && at(1, 0) == BLACK && at(1, 1 + SH / 2) == BLACK,
       "scaled DrawImage: %#lx %08lx %08lx %08lx %08lx", hr, at(1, 1), at(16, 1), at(1, 2), at(16, 2));

    /* it keeps its source */
    REL(t);
}

/* corners after each orientation (TL, TR, BL, BR) of red green / blue white */
static const DWORD corners[8][4] = {
    { R, G, B, WH }, { G, R, WH, B }, { WH, B, G, R }, { B, WH, R, G },   /* identity, flip, 180, 180 + flip (= vertical flip) */
    { R, B, G, WH }, { G, WH, R, B }, { WH, G, B, R }, { B, R, WH, G },   /* 90 + flip (transpose), 270, 270 + flip, 90 */
};
static void test_orientations(void *is, const char *what)
{
    for (UINT32 o = 1; o <= 8; o++) {
        HRESULT hr;
        UINT32 interp = o == 8 ? D2D1_INTERPOLATION_MODE_LINEAR : D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR;   /* texel centres: exact too */
        void *t = transformed(is, o, 1, 1, interp, &hr);
        ok(hr == S_OK, "%s orientation %u: %#lx", what, o, hr);
        if (!t) continue;
        int w = o >= 5 ? SH : SW, h = o >= 5 ? SW : SH;   /* 90 and 270 degrees swap width and height */
        D2D1_RECT_F r;
        hr = local_bounds(t, &r);
        ok(hr == S_OK && same_rect(&r, 0, 0, w, h), "%s orientation %u bounds: %#lx %g %g %g %g", what, o, hr, r.left, r.top, r.right, r.bottom);
        hr = draw_image(t, 4, 4, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR);
        const DWORD *c = corners[o - 1];
        ok(hr == S_OK && at(4, 4) == c[0] && at(3 + w, 4) == c[1] && at(4, 3 + h) == c[2] && at(3 + w, 3 + h) == c[3] &&
           at(4 + w, 4) == BLACK && at(4, 4 + h) == BLACK && at(3, 4) == BLACK && at(4, 3) == BLACK,
           "%s orientation %u pixels: %#lx %08lx %08lx %08lx %08lx", what, o, hr, at(4, 4), at(3 + w, 4), at(4, 3 + h), at(3 + w, 3 + h));
        if (o == 8) {   /* the 2x2 quadrants: blue red / white green, each 2 wide and 4 tall */
            int same = 1;
            for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) same &= at(4 + x, 4 + y) == quadrant(y, SH - 1 - x);
            ok(same, "%s: every pixel turned 90 degrees clockwise", what);
        }
        REL(t);
    }
}

static void test_transformed_brush(void *is)
{
    void *t = transformed(is, 2 /* FLIP_HORIZONTAL */, 1, 1, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, NULL);
    if (!t) return;
    D2D1_IMAGE_BRUSH_PROPERTIES ip = { { 0, 0, SW, SH }, D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR };
    ID2D1ImageBrush *ib = NULL;
    HRESULT hr = ID2D1DeviceContext_CreateImageBrush(dc, (ID2D1Image *)t, &ip, NULL, &ib);
    ok(hr == S_OK && ib, "CreateImageBrush of a transformed image source: %#lx", hr);
    if (ib) {
        D2D1_RECT_F fr = { 0, 0, 2 * SW, SH };
        begin();
        ID2D1RenderTarget_FillRectangle(AS_RT(dc), &fr, (ID2D1Brush *)ib);
        hr = finish();
        ok(hr == S_OK && at(0, 0) == G && at(SW - 1, 0) == R && at(0, SH - 1) == WH && at(SW - 1, SH - 1) == B && at(SW, 0) == G &&
           at(2 * SW - 1, SH - 1) == B && at(0, SH) == BLACK, "flipped image brush: %#lx %08lx %08lx", hr, at(0, 0), at(SW - 1, SH - 1));
        REL(ib);
    }
    /* the source can go: the transformed image source keeps it */
    void *keep = NULL;
    ((get_source_t)SLOT(t, 4))(t, &keep);
    ok(keep == is, "GetSource");
    REL(t);
    if (keep) REL(keep);
}

static IWICBitmapSource *wic_source(void)
{
    static DWORD bits[SW * SH];
    for (int y = 0; y < SH; y++) for (int x = 0; x < SW; x++) bits[y * SW + x] = quadrant(x, y);
    IWICBitmap *w = NULL;
    HRESULT hr = IWICImagingFactory_CreateBitmapFromMemory(wf, SW, SH, &GUID_WICPixelFormat32bppPBGRA, SW * 4, sizeof bits, (BYTE *)bits, &w);
    ok(hr == S_OK && w, "CreateBitmapFromMemory: %#lx", hr);
    return (IWICBitmapSource *)w;
}

static void test_wic(void)
{
    IWICBitmapSource *w = wic_source();
    if (!w) return;
    for (UINT32 options = 0; options <= 2; options++) {   /* decoded at once, decoded and let go of, decoded when drawn */
        void *is = GARBAGE;
        HRESULT hr = ((from_wic_t)SLOT(dc, CREATE_SRC_WIC))(dc, w, options, 0, &is);
        ok(hr == S_OK && is && is != GARBAGE, "CreateImageSourceFromWic(%u): %#lx", options, hr);
        if (hr != S_OK) continue;
        if (options == 2) test_orientations(is, "WIC");
        else {
            void *t = transformed(is, 8 /* ROTATE_CLOCKWISE90 */, 1, 1, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, &hr);
            D2D1_RECT_F r;
            if (t) {
                hr = local_bounds(t, &r);
                ok(hr == S_OK && same_rect(&r, 0, 0, SH, SW), "WIC (%u) turned: %#lx", options, hr);
                hr = draw_image(t, 0, 0, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR);
                ok(hr == S_OK && at(0, 0) == B && at(SH - 1, 0) == R && at(0, SW - 1) == WH && at(SH - 1, SW - 1) == G, "WIC (%u) turned pixels: %#lx", options, hr);
                REL(t);
            }
        }
        ok(REL(is) == 0, "the WIC image source goes");
    }
    ok(IWICBitmapSource_Release(w) == 0, "nothing keeps the WIC source");
}

/* another factory's sources: drawn and measured only by that factory's contexts */
static void test_other_factory(void *is, ID3D11Texture2D *tex)
{
    ID2D1Factory1 *f2 = NULL;
    ID2D1Device *d2 = NULL;
    ID2D1DeviceContext *c2 = NULL;
    IDXGIDevice *dxgi = NULL;
    void *c2_2 = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&f2);
    if (SUCCEEDED(hr)) hr = ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&dxgi);
    if (SUCCEEDED(hr)) hr = ID2D1Factory1_CreateDevice(f2, dxgi, &d2);
    if (SUCCEEDED(hr)) hr = ID2D1Device_CreateDeviceContext(d2, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &c2);
    if (SUCCEEDED(hr)) hr = QI(c2, &IID_DC2, &c2_2);
    ok(hr == S_OK && c2_2, "another factory's context: %#lx", hr);
    if (c2_2) {
        void *is2 = dxgi_source(c2_2, tex, &hr);
        ok(hr == S_OK && is2, "another factory's DXGI image source: %#lx", hr);
        TIS_PROPS p = { 8, 1, 1, 0, 0 };
        void *t2 = NULL;
        if (is2) {
            ok((hr = draw_image(is2, 0, 0, 0)) == WRONG_FACTORY, "DrawImage of another factory's DXGI image source: %#lx", hr);
            D2D1_RECT_F r;
            ok((hr = local_bounds(is2, &r)) == WRONG_FACTORY, "GetImageLocalBounds of another factory's DXGI image source: %#lx", hr);
            void *t = GARBAGE;
            hr = ((transformed_t)SLOT(dc, CREATE_TRANSFORMED))(dc, is2, &p, &t);
            ok(hr == WRONG_FACTORY && !t, "transforming another factory's image source: %#lx", hr);
            hr = ((transformed_t)SLOT(c2_2, CREATE_TRANSFORMED))(c2_2, is2, &p, &t2);
            ok(hr == S_OK && t2, "its own factory transforms it: %#lx", hr);
            t = GARBAGE;
            hr = ((transformed_t)SLOT(c2_2, CREATE_TRANSFORMED))(c2_2, is, &p, &t);
            ok(hr == WRONG_FACTORY && !t, "and not this factory's: %#lx", hr);
        }
        if (t2) {
            ok((hr = draw_image(t2, 0, 0, 0)) == WRONG_FACTORY, "DrawImage of another factory's transformed image source: %#lx", hr);
            D2D1_RECT_F r;
            ok((hr = local_bounds(t2, &r)) == WRONG_FACTORY, "GetImageLocalBounds of another factory's transformed image source: %#lx", hr);
            REL(t2);
        }
        if (is2) REL(is2);
        REL(c2_2);
    }
    if (c2) REL(c2);
    if (d2) REL(d2);
    if (dxgi) IDXGIDevice_Release(dxgi);
    if (f2) ok(ID2D1Factory1_Release(f2) == 0, "nothing keeps the other factory");

    /* same factory, second D3D11/D2D1 device -> D2DERR_WRONG_RESOURCE_DOMAIN */
    PFN_D3D11_CREATE_DEVICE create_d3d = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(LoadLibraryA("d3d11.dll"), "D3D11CreateDevice");
    ID3D11Device *dev2 = NULL; ID3D11DeviceContext *ctx2 = NULL; IDXGIDevice *dxgi2 = NULL;
    ID2D1Device *dd2 = NULL; ID2D1DeviceContext *dc_a = NULL; void *dc2_2 = NULL;
    hr = create_d3d ? create_d3d(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev2, NULL, &ctx2) : E_FAIL;
    if (SUCCEEDED(hr)) hr = ID3D11Device_QueryInterface(dev2, &IID_IDXGIDevice, (void **)&dxgi2);
    if (SUCCEEDED(hr)) hr = ID2D1Factory1_CreateDevice(factory, dxgi2, &dd2);
    if (SUCCEEDED(hr)) hr = ID2D1Device_CreateDeviceContext(dd2, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc_a);
    if (SUCCEEDED(hr)) hr = QI(dc_a, &IID_DC2, &dc2_2);
    ok(hr == S_OK && dc2_2, "same-factory second device context: %#lx", hr);
    if (dc2_2) {
        TIS_PROPS p = { 1, 1, 1, 0, 0 };
        void *t = GARBAGE;
        hr = ((transformed_t)SLOT(dc2_2, CREATE_TRANSFORMED))(dc2_2, is, &p, &t);
        ok(hr == WRONG_RESOURCE_DOMAIN && !t, "same-factory other-device CreateTransformedImageSource: %#lx %p", hr, t);
        REL(dc2_2);
    }
    if (dc_a) REL(dc_a);
    if (dd2) REL(dd2);
    if (dxgi2) IDXGIDevice_Release(dxgi2);
    if (ctx2) ID3D11DeviceContext_Release(ctx2);
    if (dev2) ID3D11Device_Release(dev2);
}

static void test_command_list(void *is)
{
    ID2D1Image *prev = NULL;
    ID2D1DeviceContext_GetTarget(dc, &prev);
    ID2D1CommandList *cl = NULL;
    HRESULT hr = ID2D1DeviceContext_CreateCommandList(dc, &cl);
    ok(hr == S_OK && cl, "CreateCommandList: %#lx", hr);
    void *t = transformed(is, 3 /* ROTATE_CLOCKWISE180 */, 1, 1, 0, &hr);
    if (cl && t) {
        D2D1_POINT_2F p1 = { 0, 0 }, p2 = { 16, 0 };
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl);
        ID2D1RenderTarget_BeginDraw(AS_RT(dc));
        ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)is, &p1, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
        ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)t, &p2, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
        hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
        ok(hr == S_OK && ((HRESULT (WINAPI *)(void *))SLOT(cl, 5))(cl) == S_OK, "record DXGI + transformed image sources into command list: %#lx", hr);
        ID2D1DeviceContext_SetTarget(dc, prev);
        begin();
        ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)cl, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
        hr = finish();
        ok(hr == S_OK && at(0, 0) == R && at(SW - 1, SH - 1) == WH && at(16, 0) == WH && at(16 + SW - 1, SH - 1) == R,
           "command list replay: %#lx (%08lx,%08lx) (%08lx,%08lx)", hr, at(0, 0), at(SW - 1, SH - 1), at(16, 0), at(16 + SW - 1, SH - 1));
    }
    if (t) REL(t);
    if (cl) REL(cl);
    if (prev) REL(prev);
}

static void test_all(void)
{
    ID3D11Texture2D *tex = source_texture(dev, D3D11_BIND_SHADER_RESOURCE);
    if (!tex) return;
    test_dxgi_args(tex);
    HRESULT hr;
    void *is = dxgi_source(dc, tex, &hr);
    ok(hr == S_OK, "CreateImageSourceFromDxgi: %#lx", hr);
    if (is) {
        test_dxgi_source(is);
        D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, NULL };
        D2D1_SIZE_U s = { 2, 2 };
        ID2D1Bitmap1 *bmp = NULL;
        dc->lpVtbl->CreateBitmap(dc, s, NULL, 0, &bp, &bmp);
        test_transformed_args(is, (ID2D1Bitmap *)bmp);
        if (bmp) REL(bmp);
        test_transformed_api(is);
        test_orientations(is, "DXGI");
        test_transformed_brush(is);
        test_command_list(is);
        test_other_factory(is, tex);
        ok(REL(is) == 0, "the DXGI image source goes");
    }
    test_nv12();
    if (wf) test_wic();
    ID3D11Texture2D_Release(tex);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    PFN_D3D11_CREATE_DEVICE create = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(LoadLibraryA("d3d11.dll"), "D3D11CreateDevice");
    HRESULT hr = !create ? E_FAIL : create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx);
    ok(hr == S_OK, "D3D11CreateDevice: %#lx", hr);
    IDXGIDevice *dxgi = NULL;
    ID2D1DeviceContext *c = NULL;
    if (SUCCEEDED(hr)) hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&factory);
    if (SUCCEEDED(hr)) hr = ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&dxgi);
    if (SUCCEEDED(hr)) hr = ID2D1Factory1_CreateDevice(factory, dxgi, &device);
    if (SUCCEEDED(hr)) hr = ID2D1Device_CreateDeviceContext(device, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &c);
    if (SUCCEEDED(hr)) hr = QI(c, &IID_DC2, &dc);
    ok(hr == S_OK && dc, "ID2D1DeviceContext2: %#lx", hr);
    if (c) REL(c);
    ID2D1Bitmap1 *target = NULL;
    if (dc) {
        D3D11_TEXTURE2D_DESC d = { W, W, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0, 0 };
        ID3D11Device_CreateTexture2D(dev, &d, NULL, &target_tex);
        d.Usage = D3D11_USAGE_STAGING; d.BindFlags = 0; d.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        ID3D11Device_CreateTexture2D(dev, &d, NULL, &staging);
        IDXGISurface *surf = NULL;
        if (target_tex) ID3D11Texture2D_QueryInterface(target_tex, &IID_IDXGISurface, (void **)&surf);
        D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
        hr = surf ? ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, surf, &bp, &target) : E_FAIL;
        ok(hr == S_OK && target && staging, "the target: %#lx", hr);
        if (surf) IDXGISurface_Release(surf);
        if (target) ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
        if (SUCCEEDED(co)) CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wf);
        ok(wf != NULL, "WIC factory");
        if (target && staging) test_all();
        ID2D1DeviceContext_SetTarget(dc, NULL);
        if (target) REL(target);
        ok(REL(dc) == 0, "nothing keeps the context");
    }
    if (wf) IWICImagingFactory_Release(wf);
    if (device) ok(REL(device) == 0, "nothing keeps the device");
    if (factory) ok(ID2D1Factory1_Release(factory) == 0, "nothing keeps the factory");
    if (staging) ID3D11Texture2D_Release(staging);
    if (target_tex) ID3D11Texture2D_Release(target_tex);
    if (dxgi) IDXGIDevice_Release(dxgi);
    if (ctx) ID3D11DeviceContext_Release(ctx);
    if (dev) ID3D11Device_Release(dev);
    if (SUCCEEDED(co)) CoUninitialize();
    printf("%d checks, %d failures\n%s\n", checks, failures, failures ? "D2D1 IMGSRC FAIL" : "D2D1 IMGSRC OK");
    return failures ? 1 : 0;
}
