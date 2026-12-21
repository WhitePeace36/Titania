/* d2d1_factory7: the Direct2D 1.2/1.3 interface versions (ID2D1Factory2..7, ID2D1Device1..6, ID2D1DeviceContext1..6,
 * ID2D1ColorContext1): QueryInterface along each chain, the methods at their Windows SDK slots (d2d1_2.h/d2d1_3.h,
 * called by slot so that the layout is tested too) and what they do. "nogpu": the factory part only. */
#define COBJMACROS
#define CINTERFACE
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
typedef struct ID2D1Image ID2D1Image;   /* the C headers only name the struct */

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define REL(o) IUnknown_Release((IUnknown *)(o))
#define QI(o, iid, p) IUnknown_QueryInterface((IUnknown *)(o), iid, (void **)(p))
#define AS_RT(dc) ((ID2D1RenderTarget *)(dc))
#define COUNT(a) ((int)(sizeof(a) / sizeof *(a)))
#define GARBAGE ((void *)(ULONG_PTR)0xdeadbeef)
#define INVALID_PROPERTY ((HRESULT)0x88990029)
#define INVALID_CALL ((HRESULT)0x8899000A)

/* ID2D1Factory, ID2D1Factory1..7 */
static const GUID factory_iids[] = {
    { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } },
    { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } },
    { 0x94f81a73, 0x9212, 0x4376, { 0x9c, 0x58, 0xb1, 0x6a, 0x3a, 0x0d, 0x39, 0x92 } },
    { 0x0869759f, 0x4f00, 0x413f, { 0xb0, 0x3e, 0x2b, 0xda, 0x45, 0x40, 0x4d, 0x0f } },
    { 0xbd4ec2d2, 0x0662, 0x4bee, { 0xba, 0x8e, 0x6f, 0x29, 0xf0, 0x32, 0xe0, 0x96 } },
    { 0xc4349994, 0x838e, 0x4b0f, { 0x8c, 0xab, 0x44, 0x99, 0x7d, 0x9e, 0xea, 0xcc } },
    { 0xf9976f46, 0xf642, 0x44c1, { 0x97, 0xca, 0xda, 0x32, 0xea, 0x2a, 0x26, 0x35 } },
    { 0xbdc2bdd3, 0xb96c, 0x4de6, { 0xbd, 0xf7, 0x99, 0xd4, 0x74, 0x54, 0x54, 0xde } },
};
/* ID2D1Device, ID2D1Device1..6 */
static const GUID device_iids[] = {
    { 0x47dd575d, 0xac05, 0x4cdd, { 0x80, 0x49, 0x9b, 0x02, 0xcd, 0x16, 0xf4, 0x4c } },
    { 0xd21768e1, 0x23a4, 0x4823, { 0xa1, 0x4b, 0x7c, 0x3e, 0xba, 0x85, 0xd6, 0x58 } },
    { 0xa44472e1, 0x8dfb, 0x4e60, { 0x84, 0x92, 0x6e, 0x28, 0x61, 0xc9, 0xca, 0x8b } },
    { 0x852f2087, 0x802c, 0x4037, { 0xab, 0x60, 0xff, 0x2e, 0x7e, 0xe6, 0xfc, 0x01 } },
    { 0xd7bdb159, 0x5683, 0x4a46, { 0xbc, 0x9c, 0x72, 0xdc, 0x72, 0x0b, 0x85, 0x8b } },
    { 0xd55ba0a4, 0x6405, 0x4694, { 0xae, 0xf5, 0x08, 0xee, 0x1a, 0x43, 0x58, 0xb4 } },
    { 0x7bfef914, 0x2d75, 0x4bad, { 0xbe, 0x87, 0xe1, 0x8d, 0xdb, 0x07, 0x7b, 0x6d } },
};
/* ID2D1DeviceContext, ID2D1DeviceContext1..6 */
static const GUID context_iids[] = {
    { 0xe8f7fe7a, 0x191c, 0x466d, { 0xad, 0x95, 0x97, 0x56, 0x78, 0xbd, 0xa9, 0x98 } },
    { 0xd37f57e4, 0x6908, 0x459f, { 0xa1, 0x99, 0xe7, 0x2f, 0x24, 0xf7, 0x99, 0x87 } },
    { 0x394ea6a3, 0x0c34, 0x4321, { 0x95, 0x0b, 0x6c, 0xa2, 0x0f, 0x0b, 0xe6, 0xc7 } },
    { 0x235a7496, 0x8351, 0x414c, { 0xbc, 0xd4, 0x66, 0x72, 0xab, 0x2d, 0x8e, 0x00 } },
    { 0x8c427831, 0x3d90, 0x4476, { 0xb6, 0x47, 0xc4, 0xfa, 0xe3, 0x49, 0xe4, 0xdb } },
    { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } },
    { 0x985f7e37, 0x4ed0, 0x4a19, { 0x98, 0xa3, 0x15, 0xb0, 0xed, 0xfd, 0xe3, 0x06 } },
};
static const GUID IID_ColorContext1 = { 0x1ab42875, 0xc57f, 0x4be9, { 0xbd, 0x85, 0x9c, 0xd7, 0x8d, 0x6f, 0x55, 0xee } };

/* SDK slots (d2d1_3.h): what the C headers lack is called through the vtable */
#define SLOT(o, i) ((*(void ***)(o))[i])
static const int factory_create_device[] = { 0, 17, 27, 28, 29, 30, 31, 32 };   /* ID2D1Factory1..7::CreateDevice */
static const int device_create_context[] = { 4, 11, 12, 15, 16, 19, 20 };       /* ID2D1Device..6::CreateDeviceContext */
enum { DEV_FLUSH = 13, DEV_GET_DXGI = 14, DEV_SET_GLYPH_CACHE = 17, DEV_GET_GLYPH_CACHE = 18 };
#define DC6_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))   /* 92 */
enum { DC2_CREATE_INK = 3, DC2_MESH_BOUNDS = 9, DC3_CREATE_SPRITE_BATCH = 14, DC4_CREATE_SVG_GLYPH_STYLE = 16, DC4_DRAW_TEXT = 17,
       DC4_COLOR_GLYPH_IMAGE = 21, DC5_CREATE_SVG_DOCUMENT = 23, DC5_FROM_DXGI = 25, DC5_FROM_SIMPLE = 26, DC6_BLEND_IMAGE = 27 };
enum { CC_SPACE = 4, CC_PROFILE_SIZE = 5, CC1_TYPE = 7, CC1_DXGI = 8, CC1_SIMPLE = 9 };   /* ID2D1ColorContext, ID2D1ColorContext1 */
typedef HRESULT (WINAPI *create_t)(void *, void *, void **);
typedef HRESULT (WINAPI *create_ctx_t)(void *, UINT32, void **);
typedef HRESULT (WINAPI *out_t)(void *, void **);
typedef void (WINAPI *flush_t)(void *, ID2D1Bitmap *);
typedef void (WINAPI *set64_t)(void *, UINT64);
typedef UINT64 (WINAPI *get64_t)(void *);
typedef UINT32 (WINAPI *get32_t)(void *);
typedef struct { D2D1_POINT_2F red, green, blue, white_xz; UINT32 gamma; } SIMPLE_PROFILE;
typedef HRESULT (WINAPI *from_dxgi_t)(void *, UINT32, void **);
typedef HRESULT (WINAPI *from_simple_t)(void *, const SIMPLE_PROFILE *, void **);
typedef HRESULT (WINAPI *get_simple_t)(void *, SIMPLE_PROFILE *);
typedef void (WINAPI *blend_t)(void *, ID2D1Image *, UINT32, const D2D1_POINT_2F *, const D2D1_RECT_F *, UINT32);
typedef void (WINAPI *draw_text2_t)(void *, const WCHAR *, UINT32, IDWriteTextFormat *, const D2D1_RECT_F *, ID2D1Brush *, IUnknown *, UINT32, UINT32, UINT32);
typedef HRESULT (WINAPI *svg_doc_t)(void *, IUnknown *, D2D1_SIZE_F, void **);
typedef HRESULT (WINAPI *bounds_t)(void *, IUnknown *, D2D1_RECT_F *);
typedef HRESULT (WINAPI *glyph_image_t)(void *, UINT32, D2D1_POINT_2F, IDWriteFontFace *, FLOAT, UINT16, BOOL, const D2D1_MATRIX_3X2_F *, FLOAT, FLOAT,
                                       D2D1_MATRIX_3X2_F *, ID2D1Image **);

/* every version answers every other, as the same object */
static void check_chain(void *o, const GUID *iids, int n, const char *what)
{
    IUnknown *id = NULL, *u;
    QI(o, &IID_IUnknown, &id);
    for (int i = 0; i < n; i++) {
        void *p = GARBAGE;
        HRESULT hr = QI(o, &iids[i], &p);
        ok(hr == S_OK && p && p != GARBAGE, "%s: version %d: %#lx", what, i, hr);
        if (hr != S_OK) continue;
        u = NULL;
        QI(p, &IID_IUnknown, &u);
        ok(u == id, "%s %d: another object", what, i);
        if (u) REL(u);
        REL(p);
    }
    if (id) REL(id);
}

static void test_factory(void)
{
    for (int v = 0; v < COUNT(factory_iids); v++) {
        void *f = GARBAGE;
        HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &factory_iids[v], NULL, &f);
        ok(hr == S_OK && f && f != GARBAGE, "D2D1CreateFactory(version %d): %#lx", v, hr);
        if (hr != S_OK) continue;
        check_chain(f, factory_iids, COUNT(factory_iids), "factory");
        ok(REL(f) == 0, "factory %d: nothing keeps it", v);
    }
    void *f = GARBAGE;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &factory_iids[7], NULL, &f);
    ok(hr == S_OK, "multi-threaded ID2D1Factory7: %#lx", hr);
    if (hr == S_OK) REL(f);
    f = GARBAGE;
    hr = D2D1CreateFactory(2, &factory_iids[7], NULL, &f);
    ok(hr == E_INVALIDARG && !f, "a bad factory type: %#lx %p", hr, f);
}

static ID3D11Device *dev;
static ID3D11DeviceContext *ctx;
static IDXGIDevice *dxgi;
static void *factory, *device;   /* ID2D1Factory7, ID2D1Device6 */
static ID2D1DeviceContext *dc;   /* an ID2D1DeviceContext6 */
static ID2D1Bitmap1 *target;
#define W 32
static ID3D11Texture2D *tex, *staging;
static DWORD pix[W * W];

static void readback(void)
{
    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)staging, (ID3D11Resource *)tex);
    D3D11_MAPPED_SUBRESOURCE m;
    memset(pix, 0xcc, sizeof pix);
    if (SUCCEEDED(ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)staging, 0, D3D11_MAP_READ, 0, &m))) {
        for (int y = 0; y < W; y++) memcpy(pix + y * W, (BYTE *)m.pData + y * m.RowPitch, W * 4);
        ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)staging, 0);
    }
}
static int near_px(DWORD a, DWORD b, int tol)
{
    for (int s = 0; s < 32; s += 8) if (abs((int)(a >> s & 255) - (int)(b >> s & 255)) > tol) return 0;
    return 1;
}
#define ok_px(x, y, want, what) do { DWORD g_ = pix[(y) * W + (x)], w_ = (want); \
    ok(near_px(g_, w_, 2), "%s: pixel (%d,%d) = %08lx, want %08lx", what, x, y, (unsigned long)g_, (unsigned long)w_); } while (0)

static volatile LONG g_f7_veh_armed;
static volatile DWORD g_f7_veh_code;
static jmp_buf g_f7_veh_jb;
static LONG CALLBACK f7_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_f7_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_f7_veh_armed = 0;
    g_f7_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_f7_veh_jb, 1);
}

static void test_devices(void)
{
    /* every CreateDevice gives a device that is every version */
    for (int v = 1; v < COUNT(factory_iids); v++) {
        void *f = NULL, *d = GARBAGE;
        QI(factory, &factory_iids[v], &f);
        HRESULT hr = ((create_t)SLOT(f, factory_create_device[v]))(f, dxgi, &d);
        ok(hr == S_OK && d && d != GARBAGE, "ID2D1Factory%d::CreateDevice: %#lx", v, hr);
        if (hr == S_OK) { check_chain(d, device_iids, COUNT(device_iids), "device"); REL(d); }
        /* Win11 26100 (sweep101): Factory::CreateDevice*(NULL) raises STATUS_ACCESS_VIOLATION */
        d = GARBAGE;
        {
            PVOID vh = AddVectoredExceptionHandler(1, f7_veh);
            g_f7_veh_code = 0;
            if (setjmp(g_f7_veh_jb) == 0) {
                g_f7_veh_armed = 1;
                ((create_t)SLOT(f, factory_create_device[v]))(f, NULL, &d);
                g_f7_veh_armed = 0;
            }
            if (vh) RemoveVectoredExceptionHandler(vh);
            ok(g_f7_veh_code == EXCEPTION_ACCESS_VIOLATION && !d,
               "ID2D1Factory%d::CreateDevice(NULL) AV: %#lx %p", v, (unsigned long)g_f7_veh_code, d);
        }
        REL(f);
    }
    /* every CreateDeviceContext gives a context that is every version */
    for (int v = 0; v < COUNT(device_iids); v++) {
        void *c = GARBAGE;
        HRESULT hr = ((create_ctx_t)SLOT(device, device_create_context[v]))(device, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &c);
        ok(hr == S_OK && c && c != GARBAGE, "ID2D1Device%d::CreateDeviceContext: %#lx", v, hr);
        if (hr == S_OK) { check_chain(c, context_iids, COUNT(context_iids), "context"); REL(c); }
        c = GARBAGE;
        hr = ((create_ctx_t)SLOT(device, device_create_context[v]))(device, 2, &c);
        ok(hr == E_INVALIDARG && !c, "ID2D1Device%d::CreateDeviceContext(bad options): %#lx %p", v, hr, c);
    }
    /* the application's device, through IDXGIDevice */
    void *x = GARBAGE;
    HRESULT hr = ((out_t)SLOT(device, DEV_GET_DXGI))(device, &x);
    ok(hr == S_OK && x == dxgi, "GetDxgiDevice: %#lx %p, want %p", hr, x, (void *)dxgi);
    if (hr == S_OK) REL(x);
    ok(((out_t)SLOT(device, DEV_GET_DXGI))(device, NULL) == E_POINTER, "GetDxgiDevice(NULL)");
    /* a render target's own device does not hand it out (Windows: D2DERR_INVALID_CALL) */
    D2D1_RENDER_TARGET_PROPERTIES rp = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 0, 0, 0, 0 };
    ID2D1DCRenderTarget *rt = NULL;
    hr = ID2D1Factory_CreateDCRenderTarget((ID2D1Factory *)factory, &rp, &rt);
    ok(hr == S_OK, "CreateDCRenderTarget: %#lx", hr);
    if (rt) {
        ID2D1DeviceContext *c = NULL;
        ID2D1Device *d = NULL;
        void *d2 = NULL;
        QI(rt, &context_iids[6], &c);
        ok(c != NULL, "a DC target is an ID2D1DeviceContext6");
        if (c) { ID2D1DeviceContext_GetDevice(c, &d); REL(c); }
        if (d) { QI(d, &device_iids[2], &d2); REL(d); }
        ok(d2 != NULL, "its device is an ID2D1Device2");
        if (d2) {
            x = GARBAGE;
            hr = ((out_t)SLOT(d2, DEV_GET_DXGI))(d2, &x);
            ok(hr == INVALID_CALL && !x, "GetDxgiDevice of a DC target's device: %#lx %p", hr, x);
            REL(d2);
        }
        REL(rt);
    }
    /* the colour glyph cache's size is kept (64 bits, also on i386) */
    ((set64_t)SLOT(device, DEV_SET_GLYPH_CACHE))(device, 0x123456789abull);
    ok(((get64_t)SLOT(device, DEV_GET_GLYPH_CACHE))(device) == 0x123456789abull, "GetMaximumColorGlyphCacheMemory");
    ((set64_t)SLOT(device, DEV_SET_GLYPH_CACHE))(device, 0);
    ok(((get64_t)SLOT(device, DEV_GET_GLYPH_CACHE))(device) == 0, "GetMaximumColorGlyphCacheMemory 0");
    /* FlushDeviceContexts submits what the contexts drew: the clear is in the texture before EndDraw */
    D2D1_COLOR_F red = { 1, 0, 0, 1 };
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    ID2D1RenderTarget_Clear(AS_RT(dc), &red);
    ((flush_t)SLOT(device, DEV_FLUSH))(device, (ID2D1Bitmap *)target);
    readback();
    ok_px(3, 3, 0xffff0000, "FlushDeviceContexts");
    ((flush_t)SLOT(device, DEV_FLUSH))(device, NULL);
    ok(ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL) == S_OK, "EndDraw after FlushDeviceContexts");
}

static void check_context(void *cc, UINT32 type, UINT32 dxgi_space, UINT32 space, const char *what)
{
    void *c1 = NULL;
    ok(QI(cc, &IID_ColorContext1, &c1) == S_OK && c1, "%s: ID2D1ColorContext1", what);
    if (!c1) return;
    ok(((get32_t)SLOT(c1, CC1_TYPE))(c1) == type, "%s: GetColorContextType %u", what, ((get32_t)SLOT(c1, CC1_TYPE))(c1));
    ok(((get32_t)SLOT(c1, CC1_DXGI))(c1) == dxgi_space, "%s: GetDXGIColorSpace %#x", what, ((get32_t)SLOT(c1, CC1_DXGI))(c1));
    ok(((get32_t)SLOT(c1, CC_SPACE))(c1) == space, "%s: GetColorSpace %u", what, ((get32_t)SLOT(c1, CC_SPACE))(c1));
    if (type != 1) {
        SIMPLE_PROFILE p;
        ok(((get_simple_t)SLOT(c1, CC1_SIMPLE))(c1, &p) == INVALID_PROPERTY, "%s: no simple profile", what);
    }
    REL(c1);
}
static void test_color_contexts(void)
{
    static const struct { UINT32 dxgi, space; } good[] = { { 0, 1 }, { 1, 2 }, { 2, 0 }, { 3, 0 }, { 12, 0 }, { 14, 0 }, { 17, 0 }, { 20, 0 }, { 21, 0 } };
    for (int i = 0; i < COUNT(good); i++) {
        void *c = GARBAGE;
        HRESULT hr = ((from_dxgi_t)SLOT(dc, DC6_BASE + DC5_FROM_DXGI))(dc, good[i].dxgi, &c);
        ok(hr == S_OK && c && c != GARBAGE, "CreateColorContextFromDxgiColorSpace(%u): %#lx", good[i].dxgi, hr);
        if (hr != S_OK) continue;
        check_context(c, 2, good[i].dxgi, good[i].space, "DXGI");
        ok(((get32_t)SLOT(c, CC_PROFILE_SIZE))(c) == 0, "DXGI: no ICC profile");
        REL(c);
    }
    /* YCbCr, reserved and custom ones are refused */
    static const UINT32 bad[] = { 4, 5, 11, 13, 24, 25, 0xffffffff };
    for (int i = 0; i < COUNT(bad); i++) {
        void *c = GARBAGE;
        HRESULT hr = ((from_dxgi_t)SLOT(dc, DC6_BASE + DC5_FROM_DXGI))(dc, bad[i], &c);
        ok(hr == E_INVALIDARG && !c, "CreateColorContextFromDxgiColorSpace(%#x): %#lx %p", bad[i], hr, c);
    }
    ok(((from_dxgi_t)SLOT(dc, DC6_BASE + DC5_FROM_DXGI))(dc, 0, NULL) == E_POINTER, "CreateColorContextFromDxgiColorSpace(NULL)");

    SIMPLE_PROFILE sp = { { 0.64f, 0.33f }, { 0.30f, 0.60f }, { 0.15f, 0.06f }, { 0.3127f, 0.3290f }, 1 /* D2D1_GAMMA1_G10 */ }, got;
    void *c = GARBAGE;
    HRESULT hr = ((from_simple_t)SLOT(dc, DC6_BASE + DC5_FROM_SIMPLE))(dc, &sp, &c);
    ok(hr == S_OK && c && c != GARBAGE, "CreateColorContextFromSimpleColorProfile: %#lx", hr);
    if (hr == S_OK) {
        check_context(c, 1, 0xffffffff, 0, "simple");
        void *c1 = NULL;
        QI(c, &IID_ColorContext1, &c1);
        memset(&got, 0xcc, sizeof got);
        ok(c1 && ((get_simple_t)SLOT(c1, CC1_SIMPLE))(c1, &got) == S_OK && !memcmp(&got, &sp, sizeof sp), "GetSimpleColorProfile");
        if (c1) { ok(((get_simple_t)SLOT(c1, CC1_SIMPLE))(c1, NULL) == E_INVALIDARG, "GetSimpleColorProfile(NULL)"); REL(c1); }
        /* bitmaps take it like any colour context */
        D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, c };
        D2D1_SIZE_U s = { 4, 4 };
        ID2D1Bitmap1 *b = NULL;
        ok(dc->lpVtbl->CreateBitmap(dc, s, NULL, 0, &bp, &b) == S_OK && b, "a bitmap with a simple colour context");
        if (b) REL(b);
        REL(c);
    }
    sp.gamma = 3;
    c = GARBAGE;
    hr = ((from_simple_t)SLOT(dc, DC6_BASE + DC5_FROM_SIMPLE))(dc, &sp, &c);
    ok(hr == E_INVALIDARG && !c, "a bad gamma: %#lx %p", hr, c);
    c = GARBAGE;
    hr = ((from_simple_t)SLOT(dc, DC6_BASE + DC5_FROM_SIMPLE))(dc, NULL, &c);
    ok(hr == E_INVALIDARG && !c, "no profile: %#lx %p", hr, c);
    /* the older colour contexts are ICC ones */
    ID2D1ColorContext *old = NULL;
    ok(ID2D1DeviceContext_CreateColorContext(dc, D2D1_COLOR_SPACE_SRGB, NULL, 0, &old) == S_OK && old, "CreateColorContext");
    if (old) { check_context(old, 0, 0xffffffff, 1, "ICC"); REL(old); }
}

/* objects Titania makes now vs those it still refuses cleanly (out pointer cleared) */
static void test_not_made(void)
{
    D2D1_POINT_2F start = { 0, 0 };   /* ink, sprite batches and WIC image sources: tests/d2d1_ink.c */
    D2D1_SIZE_F vp = { 10, 10 };
    void *o = GARBAGE;
    HRESULT hr = ((out_t)SLOT(dc, DC6_BASE + DC4_CREATE_SVG_GLYPH_STYLE))(dc, &o);   /* made now (tests/wave_1187_d2d1_complete_100.c) */
    ok(hr == S_OK && o && o != GARBAGE, "CreateSvgGlyphStyle: %#lx %p", hr, o);
    if (hr == S_OK && o) REL(o);
    o = GARBAGE;
    hr = ((svg_doc_t)SLOT(dc, DC6_BASE + DC5_CREATE_SVG_DOCUMENT))(dc, NULL, vp, &o);   /* made now (tests/d2d1_svg.c) */
    ok(hr == S_OK && o && o != GARBAGE, "CreateSvgDocument: %#lx %p", hr, o);
    if (hr == S_OK && o) REL(o);
    ID2D1Image *img = GARBAGE;
    D2D1_MATRIX_3X2_F m = { { { 1, 0, 0, 1, 0, 0 } } };
    hr = ((glyph_image_t)SLOT(dc, DC6_BASE + DC4_COLOR_GLYPH_IMAGE))(dc, 1, start, NULL, 12, 1, FALSE, &m, 96, 96, &m, &img);
    ok(FAILED(hr) && !img, "GetColorBitmapGlyphImage: %#lx %p", hr, (void *)img);
    D2D1_RECT_F r;
    ok(((bounds_t)SLOT(dc, DC6_BASE + DC2_MESH_BOUNDS))(dc, NULL, &r) == E_INVALIDARG, "GetGradientMeshWorldBounds(NULL)");
}

static ID2D1Bitmap1 *solid_bitmap(DWORD c)
{
    static DWORD px[8 * 8];
    for (int i = 0; i < 64; i++) px[i] = c;
    D2D1_BITMAP_PROPERTIES1 p = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, NULL };
    D2D1_SIZE_U s = { 8, 8 };
    ID2D1Bitmap1 *b = NULL;
    HRESULT hr = dc->lpVtbl->CreateBitmap(dc, s, px, 32, &p, &b);
    ok(hr == S_OK && b, "CreateBitmap: %#lx", hr);
    return b;
}
static HRESULT blend(ID2D1Image *img, UINT32 mode, float x, float y, const D2D1_RECT_F *r, UINT32 interp, const D2D1_MATRIX_3X2_F *m)
{
    static const D2D1_MATRIX_3X2_F id = { { { 1, 0, 0, 1, 0, 0 } } };
    D2D1_COLOR_F back = { 0x40 / 255.f, 0x80 / 255.f, 0xc0 / 255.f, 1 };
    D2D1_POINT_2F o = { x, y };
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    ID2D1RenderTarget_Clear(AS_RT(dc), &back);
    ID2D1RenderTarget_SetTransform(AS_RT(dc), m ? m : &id);
    ((blend_t)SLOT(dc, DC6_BASE + DC6_BLEND_IMAGE))(dc, img, mode, &o, r, interp);
    ID2D1RenderTarget_SetTransform(AS_RT(dc), &id);
    HRESULT hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    readback();
    return hr;
}
static void test_blend_image(void)
{
    const DWORD back = 0xff4080c0;
    ID2D1Bitmap1 *grey = solid_bitmap(0xff808080);
    if (!grey) return;
    /* multiply: 0x40 * 0x80 / 0xff = 0x20 ... */
    ok(blend((ID2D1Image *)grey, 0 /* MULTIPLY */, 10, 10, NULL, D2D1_INTERPOLATION_MODE_LINEAR, NULL) == S_OK, "BlendImage multiply");
    ok_px(10, 10, 0xff204060, "multiply, corner");
    ok_px(17, 17, 0xff204060, "multiply, other corner");
    ok_px(18, 17, back, "multiply, right of it");
    ok_px(9, 10, back, "multiply, left of it");
    /* screen: a + b - ab */
    ok(blend((ID2D1Image *)grey, 1 /* SCREEN */, 0, 0, NULL, D2D1_INTERPOLATION_MODE_LINEAR, NULL) == S_OK, "BlendImage screen");
    ok_px(4, 4, 0xffa0c0e0, "screen");
    ok_px(8, 4, back, "screen, outside");
    /* a part of the image at the offset, under the world transform */
    D2D1_RECT_F part = { 2, 2, 6, 6 };
    D2D1_MATRIX_3X2_F moved = { { { 1, 0, 0, 1, 5, 5 } } };
    ok(blend((ID2D1Image *)grey, 0, 10, 10, &part, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, &moved) == S_OK, "BlendImage part, moved");
    ok_px(15, 15, 0xff204060, "part, first pixel");
    ok_px(18, 18, 0xff204060, "part, last pixel");
    ok_px(19, 18, back, "part, past its right");
    ok_px(14, 15, back, "part, before its left");
    /* misuse: refused at EndDraw, nothing drawn */
    ok(blend((ID2D1Image *)grey, 26, 0, 0, NULL, D2D1_INTERPOLATION_MODE_LINEAR, NULL) == E_INVALIDARG, "a bad blend mode");
    ok_px(4, 4, back, "a bad blend mode draws nothing");
    ok(blend((ID2D1Image *)grey, 0, 0, 0, NULL, 6, NULL) == E_INVALIDARG, "a bad interpolation mode");
    ok(blend(NULL, 0, 0, 0, NULL, D2D1_INTERPOLATION_MODE_LINEAR, NULL) == E_INVALIDARG, "no image");
    /* outside BeginDraw: nothing */
    D2D1_POINT_2F o = { 0, 0 };
    ((blend_t)SLOT(dc, DC6_BASE + DC6_BLEND_IMAGE))(dc, (ID2D1Image *)grey, 0, &o, NULL, D2D1_INTERPOLATION_MODE_LINEAR);
    REL(grey);
}

/* ID2D1DeviceContext4::DrawText draws what ID2D1RenderTarget::DrawText draws (no SVG glyph style) */
static void test_draw_text(void)
{
    IDWriteFactory *dw = NULL;
    IDWriteTextFormat *fmt = NULL;
    ID2D1SolidColorBrush *b = NULL;
    D2D1_COLOR_F white = { 1, 1, 1, 1 }, black = { 0, 0, 0, 1 };
    D2D1_RECT_F r = { 0, 0, W, W };
    static DWORD first[W * W];
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&dw)) ||
        FAILED(IDWriteFactory_CreateTextFormat(dw, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 20, L"en-us", &fmt))) {
        printf("skip DrawText: no DirectWrite text format\n");
        if (dw) REL(dw);
        return;
    }
    ID2D1RenderTarget_CreateSolidColorBrush(AS_RT(dc), &black, NULL, &b);
    for (int pass = 0; pass < 2; pass++) {
        ID2D1RenderTarget_BeginDraw(AS_RT(dc));
        ID2D1RenderTarget_Clear(AS_RT(dc), &white);
        if (!pass) ID2D1RenderTarget_DrawText(AS_RT(dc), L"Hi", 2, fmt, &r, (ID2D1Brush *)b, D2D1_DRAW_TEXT_OPTIONS_NONE, DWRITE_MEASURING_MODE_NATURAL);
        else ((draw_text2_t)SLOT(dc, DC6_BASE + DC4_DRAW_TEXT))(dc, L"Hi", 2, fmt, &r, (ID2D1Brush *)b, NULL, 0, D2D1_DRAW_TEXT_OPTIONS_NONE, DWRITE_MEASURING_MODE_NATURAL);
        ok(ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL) == S_OK, "EndDraw, DrawText pass %d", pass);
        readback();
        if (!pass) memcpy(first, pix, sizeof pix);
    }
    ok(!memcmp(first, pix, sizeof pix), "ID2D1DeviceContext4::DrawText draws like DrawText");
    REL(b); REL(fmt); REL(dw);
}

static void setup(void)
{
    ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&dxgi);
    HRESULT hr = ((create_t)SLOT(factory, factory_create_device[7]))(factory, dxgi, &device);
    ok(hr == S_OK && device, "ID2D1Factory7::CreateDevice: %#lx", hr);
    if (!device) return;
    hr = ((create_ctx_t)SLOT(device, device_create_context[6]))(device, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, (void **)&dc);
    ok(hr == S_OK && dc, "ID2D1Device6::CreateDeviceContext: %#lx", hr);
    if (!dc) return;
    D3D11_TEXTURE2D_DESC d = { W, W, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0, 0 };
    ID3D11Device_CreateTexture2D(dev, &d, NULL, &tex);
    d.Usage = D3D11_USAGE_STAGING; d.BindFlags = 0; d.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ID3D11Device_CreateTexture2D(dev, &d, NULL, &staging);
    IDXGISurface *surf = NULL;
    ID3D11Texture2D_QueryInterface(tex, &IID_IDXGISurface, (void **)&surf);
    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
    hr = ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, surf, &bp, &target);
    ok(hr == S_OK, "CreateBitmapFromDxgiSurface: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    IDXGISurface_Release(surf);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_factory();
    if (argc < 2 || strcmp(argv[1], "nogpu")) {
        D3D_FEATURE_LEVEL fl;
        /* not linked: "nogpu" has to run without a d3d11.dll */
        PFN_D3D11_CREATE_DEVICE create = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(LoadLibraryA("d3d11.dll"), "D3D11CreateDevice");
        HRESULT hr = !create ? E_FAIL : create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, &fl, &ctx);
        ok(hr == S_OK, "D3D11CreateDevice: %#lx", hr);
        if (SUCCEEDED(hr)) hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &factory_iids[7], NULL, &factory);
        if (SUCCEEDED(hr)) {
            setup();
            if (target) {
                test_devices();
                test_color_contexts();
                test_not_made();
                test_blend_image();
                test_draw_text();
                REL(target);
            }
            if (dc) ok(REL(dc) == 0, "nothing keeps the context");
            if (device) ok(REL(device) == 0, "nothing keeps the device");
            if (tex) ID3D11Texture2D_Release(tex);
            if (staging) ID3D11Texture2D_Release(staging);
            ok(REL(factory) == 0, "nothing keeps the factory");
        }
        if (dxgi) IDXGIDevice_Release(dxgi);
        if (ctx) ID3D11DeviceContext_Release(ctx);
        if (dev) ID3D11Device_Release(dev);
    }
    printf("%d checks, %d failures\n%s\n", checks, failures, failures ? "D2D1 FACTORY7 FAIL" : "D2D1 FACTORY7 OK");
    return failures ? 1 : 0;
}
