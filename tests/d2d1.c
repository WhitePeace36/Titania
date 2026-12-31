/* Direct2D (src/d2d1*.cpp): factory and geometry API, then drawing on DXVK's D3D11 (DXGI surface,
 * device context, compatible, DC, WIC and HWND targets) checked by reading the pixels back.
 * "d2d1.exe nogpu" runs only the parts without a D3D11 device. */
#define COBJMACROS
#define CINTERFACE
#include <stdio.h>
#include <math.h>
#include <setjmp.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <wincodec.h>

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* methods that return a structure: the MSVC convention (result pointer after this) */
typedef D2D1_SIZE_F *(WINAPI *size_f_fn)(void *, D2D1_SIZE_F *);
typedef D2D1_SIZE_U *(WINAPI *size_u_fn)(void *, D2D1_SIZE_U *);
typedef D2D1_PIXEL_FORMAT *(WINAPI *pf_fn)(void *, D2D1_PIXEL_FORMAT *);
typedef D2D1_COLOR_F *(WINAPI *color_fn)(void *, D2D1_COLOR_F *);
static D2D1_SIZE_F rt_size(ID2D1RenderTarget *rt) { D2D1_SIZE_F s; ((size_f_fn)rt->lpVtbl->GetSize)(rt, &s); return s; }
static D2D1_SIZE_U rt_pixel_size(ID2D1RenderTarget *rt) { D2D1_SIZE_U s; ((size_u_fn)rt->lpVtbl->GetPixelSize)(rt, &s); return s; }
static D2D1_PIXEL_FORMAT rt_format(ID2D1RenderTarget *rt) { D2D1_PIXEL_FORMAT f; ((pf_fn)rt->lpVtbl->GetPixelFormat)(rt, &f); return f; }
static D2D1_SIZE_F bmp_size(ID2D1Bitmap *b) { D2D1_SIZE_F s; ((size_f_fn)b->lpVtbl->GetSize)(b, &s); return s; }
static D2D1_SIZE_U bmp_pixel_size(ID2D1Bitmap *b) { D2D1_SIZE_U s; ((size_u_fn)b->lpVtbl->GetPixelSize)(b, &s); return s; }

/* mingw's C macros for overloaded methods are incomplete: call through the vtables */
#define RT_GSC(rt, ...) (rt)->lpVtbl->CreateGradientStopCollection(rt, __VA_ARGS__)
#define RT_BMB(rt, ...) (rt)->lpVtbl->CreateBitmapBrush(rt, __VA_ARGS__)
#define REL(o) IUnknown_Release((IUnknown *)(o))
#define AS_RT(dc) ((ID2D1RenderTarget *)(dc))
#define AS_BMP(b) ((ID2D1Bitmap *)(b))

static ID2D1Factory *factory;
static const D2D1_MATRIX_3X2_F identity = { 1, 0, 0, 1, 0, 0 };

/* ---- factory ---- */
static void test_factory(void)
{
    ID2D1Factory *f = (void *)1;
    HRESULT hr = D2D1CreateFactory(5, &IID_ID2D1Factory, NULL, (void **)&f);
    ok(hr == E_INVALIDARG && !f, "bad factory type: %#lx %p", hr, f);
    f = (void *)1;
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1RenderTarget, NULL, (void **)&f);
    ok(hr == E_NOINTERFACE && !f, "wrong IID: %#lx %p", hr, f);
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&f);
    ok(hr == S_OK && f, "Factory1: %#lx", hr);
    if (f) {
        ID2D1Multithread *mt = NULL;
        hr = ID2D1Factory_QueryInterface(f, &IID_ID2D1Multithread, (void **)&mt);
        ok(hr == S_OK && mt, "Multithread: %#lx", hr);
        if (mt) {
            ok(mt->lpVtbl->GetMultithreadProtected(mt), "multi-threaded factory is protected");
            mt->lpVtbl->Enter(mt); mt->lpVtbl->Leave(mt);
            mt->lpVtbl->Base.Release((IUnknown *)mt);
        }
        ID2D1Factory_Release(f);
    }
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&factory);
    ok(hr == S_OK && factory, "Factory: %#lx", hr);
    FLOAT dx = 0, dy = 0;
    ID2D1Factory_GetDesktopDpi(factory, &dx, &dy);
    ok(dx >= 96 && dx == dy, "desktop dpi %f %f", dx, dy);
    ok(ID2D1Factory_ReloadSystemMetrics(factory) == S_OK, "ReloadSystemMetrics");
    /* D2D1_DRAWING_STATE_DESCRIPTION(1) ABI (8-byte D2D1_TAG alignment on both x64 and i386) */
    _Static_assert(sizeof(D2D1_DRAWING_STATE_DESCRIPTION) == 48 && _Alignof(D2D1_DRAWING_STATE_DESCRIPTION) == 8 &&
                   __builtin_offsetof(D2D1_DRAWING_STATE_DESCRIPTION, tag1) == 8 &&
                   __builtin_offsetof(D2D1_DRAWING_STATE_DESCRIPTION, transform) == 24 &&
                   sizeof(D2D1_DRAWING_STATE_DESCRIPTION1) == 56 && _Alignof(D2D1_DRAWING_STATE_DESCRIPTION1) == 8 &&
                   __builtin_offsetof(D2D1_DRAWING_STATE_DESCRIPTION1, primitiveBlend) == 48, "D2D1 drawing state ABI");
    ID2D1Factory1 *f1 = NULL;
    if (SUCCEEDED(ID2D1Factory_QueryInterface(factory, &IID_ID2D1Factory1, (void **)&f1)) && f1) {
        D2D1_DRAWING_STATE_DESCRIPTION1 in1 = {
            D2D1_ANTIALIAS_MODE_ALIASED, D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE,
            0x1122334455667788ULL, 0x99AABBCCDDEEFF01ULL,
            { 1.5f, 0.25f, -0.5f, 2.0f, 10.0f, 20.0f },
            D2D1_PRIMITIVE_BLEND_COPY, D2D1_UNIT_MODE_PIXELS
        }, out1;
        ID2D1DrawingStateBlock1 *sb1 = NULL;
        hr = ID2D1Factory1_CreateDrawingStateBlock(f1, &in1, NULL, &sb1);
        ok(hr == S_OK && sb1, "CreateDrawingStateBlock1: %#lx", hr);
        if (sb1) {
            memset(&out1, 0xCC, sizeof out1);
            void (**vt)(void *, D2D1_DRAWING_STATE_DESCRIPTION1 *) = *(void (***)(void *, D2D1_DRAWING_STATE_DESCRIPTION1 *))sb1;
            ((void (WINAPI *)(void *, D2D1_DRAWING_STATE_DESCRIPTION1 *))vt[8])(sb1, &out1);
            ok(out1.antialiasMode == in1.antialiasMode && out1.textAntialiasMode == in1.textAntialiasMode &&
               out1.tag1 == in1.tag1 && out1.tag2 == in1.tag2 &&
               out1.transform._11 == 1.5f && out1.transform._32 == 20.0f &&
               out1.primitiveBlend == in1.primitiveBlend && out1.unitMode == in1.unitMode,
               "StateBlock1 round-trip");
            D2D1_DRAWING_STATE_DESCRIPTION out0; memset(&out0, 0xCC, sizeof out0);
            ID2D1DrawingStateBlock_GetDescription((ID2D1DrawingStateBlock *)sb1, &out0);
            ok(out0.tag1 == in1.tag1 && out0.tag2 == in1.tag2 && out0.transform._31 == 10.0f, "StateBlock0 round-trip");
            REL(sb1);
        }
        ID2D1Factory1_Release(f1);
    }
}

/* ---- geometry ---- */
static void test_geometry(void)
{
    D2D1_RECT_F r = { 10, 20, 30, 60 }, b;
    ID2D1RectangleGeometry *rg = NULL;
    HRESULT hr = ID2D1Factory_CreateRectangleGeometry(factory, &r, &rg);
    ok(hr == S_OK && rg, "rect geometry: %#lx", hr);
    ID2D1Geometry *g = (ID2D1Geometry *)rg;
    hr = ID2D1Geometry_GetBounds(g, NULL, &b);
    ok(hr == S_OK && b.left == 10 && b.top == 20 && b.right == 30 && b.bottom == 60, "bounds %f %f %f %f", b.left, b.top, b.right, b.bottom);
    D2D1_MATRIX_3X2_F m = { 2, 0, 0, 2, 5, 5 };
    hr = ID2D1Geometry_GetBounds(g, &m, &b);
    ok(hr == S_OK && b.left == 25 && b.top == 45 && b.right == 65 && b.bottom == 125, "scaled bounds %f %f %f %f", b.left, b.top, b.right, b.bottom);
    BOOL in = FALSE;
    D2D1_POINT_2F p = { 15, 30 }, q = { 5, 30 };
    hr = ID2D1Geometry_FillContainsPoint(g, p, NULL, 0.25f, &in);
    ok(hr == S_OK && in, "contains inside");
    hr = ID2D1Geometry_FillContainsPoint(g, q, NULL, 0.25f, &in);
    ok(hr == S_OK && !in, "contains outside");
    FLOAT area = 0, length = 0;
    hr = ID2D1Geometry_ComputeArea(g, NULL, 0.25f, &area);
    ok(hr == S_OK && fabsf(area - 800) < 0.01f, "area %f", area);
    hr = ID2D1Geometry_ComputeLength(g, NULL, 0.25f, &length);
    ok(hr == S_OK && fabsf(length - 120) < 0.01f, "length %f", length);
    hr = ID2D1Geometry_GetWidenedBounds(g, 4, NULL, NULL, 0.25f, &b);
    ok(hr == S_OK && fabsf(b.left - 8) < 0.01f && fabsf(b.bottom - 62) < 0.01f, "widened %f %f %f %f", b.left, b.top, b.right, b.bottom);
    D2D1_RECT_F back;
    ID2D1RectangleGeometry_GetRect(rg, &back);
    ok(!memcmp(&back, &r, sizeof r), "GetRect");
    hr = ID2D1Geometry_GetBounds(g, NULL, NULL);
    ok(hr == E_INVALIDARG, "GetBounds(NULL): %#lx", hr);

    /* transformed geometry */
    ID2D1TransformedGeometry *tg = NULL;
    hr = ID2D1Factory_CreateTransformedGeometry(factory, g, &m, &tg);
    ok(hr == S_OK && tg, "transformed: %#lx", hr);
    if (tg) {
        hr = ID2D1Geometry_GetBounds((ID2D1Geometry *)tg, NULL, &b);
        ok(hr == S_OK && b.left == 25 && b.bottom == 125, "transformed bounds %f %f", b.left, b.bottom);
        ID2D1TransformedGeometry_Release(tg);
    }
    hr = ID2D1Factory_CreateTransformedGeometry(factory, NULL, &m, &tg);
    ok(hr == E_INVALIDARG, "transformed NULL source: %#lx", hr);

    /* ellipse */
    D2D1_ELLIPSE e = { { 0, 0 }, 10, 10 };
    ID2D1EllipseGeometry *eg = NULL;
    hr = ID2D1Factory_CreateEllipseGeometry(factory, &e, &eg);
    ok(hr == S_OK, "ellipse: %#lx", hr);
    hr = ID2D1Geometry_ComputeArea((ID2D1Geometry *)eg, NULL, 0.01f, &area);
    ok(hr == S_OK && fabsf(area - 314.159f) < 1.5f, "ellipse area %f", area);
    hr = ID2D1Geometry_GetBounds((ID2D1Geometry *)eg, NULL, &b);
    ok(hr == S_OK && fabsf(b.left + 10) < 0.05f && fabsf(b.bottom - 10) < 0.05f, "ellipse bounds %f %f", b.left, b.bottom);

    /* group: two rectangles */
    ID2D1Geometry *two[2] = { g, (ID2D1Geometry *)eg };
    ID2D1GeometryGroup *gg = NULL;
    hr = ID2D1Factory_CreateGeometryGroup(factory, D2D1_FILL_MODE_WINDING, two, 2, &gg);
    ok(hr == S_OK && gg, "group: %#lx", hr);
    if (gg) {
        ok(ID2D1GeometryGroup_GetSourceGeometryCount(gg) == 2, "group count");
        ok(ID2D1GeometryGroup_GetFillMode(gg) == D2D1_FILL_MODE_WINDING, "group fill mode");
        hr = ID2D1Geometry_GetBounds((ID2D1Geometry *)gg, NULL, &b);
        ok(hr == S_OK && fabsf(b.left + 10) < 0.05f && b.bottom == 60, "group bounds %f %f", b.left, b.bottom);
        ID2D1GeometryGroup_Release(gg);
    }
    hr = ID2D1Factory_CreateGeometryGroup(factory, 7, two, 2, &gg);
    ok(hr == E_INVALIDARG, "group bad fill mode: %#lx", hr);
    ID2D1EllipseGeometry_Release(eg);
    ID2D1RectangleGeometry_Release(rg);

    /* path geometry: states and errors */
    ID2D1PathGeometry *pg = NULL;
    ID2D1GeometrySink *sink = NULL;
    UINT32 n = 99;
    hr = ID2D1Factory_CreatePathGeometry(factory, &pg);
    ok(hr == S_OK && pg, "path: %#lx", hr);
    hr = ID2D1PathGeometry_GetFigureCount(pg, &n);
    ok(hr == D2DERR_WRONG_STATE, "figure count before Open: %#lx", hr);
    hr = ID2D1PathGeometry_Open(pg, &sink);
    ok(hr == S_OK && sink, "Open: %#lx", hr);
    ID2D1GeometrySink *sink2 = (void *)1;
    hr = ID2D1PathGeometry_Open(pg, &sink2);
    ok(hr == D2DERR_WRONG_STATE, "Open twice: %#lx", hr);
    D2D1_POINT_2F s = { 0, 0 }, l1 = { 40, 0 }, l2 = { 40, 40 };
    ID2D1GeometrySink_BeginFigure(sink, s, D2D1_FIGURE_BEGIN_FILLED);
    ID2D1GeometrySink_AddLine(sink, l1);
    D2D1_ARC_SEGMENT arc = { { 0, 40 }, { 20, 20 }, 0, D2D1_SWEEP_DIRECTION_CLOCKWISE, D2D1_ARC_SIZE_SMALL };
    ID2D1GeometrySink_AddLine(sink, l2);
    ID2D1GeometrySink_AddArc(sink, &arc);
    ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    hr = ID2D1GeometrySink_Close(sink);
    ok(hr == S_OK, "Close: %#lx", hr);
    hr = ID2D1GeometrySink_Close(sink);
    ok(hr == D2DERR_WRONG_STATE, "Close twice: %#lx", hr);
    ID2D1GeometrySink_Release(sink);
    hr = ID2D1PathGeometry_GetFigureCount(pg, &n);
    ok(hr == S_OK && n == 1, "figure count %#lx %u", hr, n);
    hr = ID2D1PathGeometry_GetSegmentCount(pg, &n);
    ok(hr == S_OK && n == 4, "segment count %#lx %u", hr, n);
    /* the arc bulges down to y = 60 (clockwise from (40,40) to (0,40), radius 20) */
    hr = ID2D1Geometry_GetBounds((ID2D1Geometry *)pg, NULL, &b);
    ok(hr == S_OK && fabsf(b.bottom - 60) < 0.1f && b.right == 40, "arc bounds %f %f %f %f", b.left, b.top, b.right, b.bottom);
    D2D1_POINT_2F in_arc = { 20, 55 };
    hr = ID2D1Geometry_FillContainsPoint((ID2D1Geometry *)pg, in_arc, NULL, 0.25f, &in);
    ok(hr == S_OK && in, "point in the arc's bulge");
    ID2D1PathGeometry_Release(pg);

    /* sink misuse: a figure inside a figure, Close with an open figure */
    ID2D1Factory_CreatePathGeometry(factory, &pg);
    ID2D1PathGeometry_Open(pg, &sink);
    ID2D1GeometrySink_BeginFigure(sink, s, D2D1_FIGURE_BEGIN_FILLED);
    ID2D1GeometrySink_BeginFigure(sink, s, D2D1_FIGURE_BEGIN_FILLED);
    ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    hr = ID2D1GeometrySink_Close(sink);
    ok(hr == D2DERR_WRONG_STATE, "nested BeginFigure: %#lx", hr);
    ID2D1GeometrySink_Release(sink);
    hr = ID2D1PathGeometry_GetFigureCount(pg, &n);
    ok(hr == D2DERR_WRONG_STATE, "failed path is unusable: %#lx", hr);
    ID2D1PathGeometry_Release(pg);
    ID2D1Factory_CreatePathGeometry(factory, &pg);
    ID2D1PathGeometry_Open(pg, &sink);
    ID2D1GeometrySink_BeginFigure(sink, s, D2D1_FIGURE_BEGIN_FILLED);
    ID2D1GeometrySink_AddLine(sink, l1);
    hr = ID2D1GeometrySink_Close(sink);
    ok(hr == D2DERR_WRONG_STATE, "Close inside a figure: %#lx", hr);
    ID2D1GeometrySink_Release(sink);
    ID2D1PathGeometry_Release(pg);

    /* fill modes: two overlapping squares drawn the same way round */
    for (int mode = 0; mode < 2; mode++) {
        ID2D1Factory_CreatePathGeometry(factory, &pg);
        ID2D1PathGeometry_Open(pg, &sink);
        ID2D1GeometrySink_SetFillMode(sink, mode);
        D2D1_POINT_2F sq[2][4] = { { { 0, 0 }, { 20, 0 }, { 20, 20 }, { 0, 20 } }, { { 10, 10 }, { 30, 10 }, { 30, 30 }, { 10, 30 } } };
        for (int k = 0; k < 2; k++) {
            ID2D1GeometrySink_BeginFigure(sink, sq[k][0], D2D1_FIGURE_BEGIN_FILLED);
            ID2D1GeometrySink_AddLines(sink, sq[k] + 1, 3);
            ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
        }
        ok(ID2D1GeometrySink_Close(sink) == S_OK, "close squares");
        ID2D1GeometrySink_Release(sink);
        D2D1_POINT_2F mid = { 15, 15 };
        ID2D1Geometry_FillContainsPoint((ID2D1Geometry *)pg, mid, NULL, 0.25f, &in);
        ok(in == (mode == D2D1_FILL_MODE_WINDING), "overlap with fill mode %d: %d", mode, in);
        ID2D1PathGeometry_Release(pg);
    }

    /* stroke styles */
    D2D1_STROKE_STYLE_PROPERTIES sp = { D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_SQUARE, D2D1_CAP_STYLE_FLAT, D2D1_LINE_JOIN_BEVEL, 4, D2D1_DASH_STYLE_CUSTOM, 0.5f };
    ID2D1StrokeStyle *ss = (void *)1;
    FLOAT dashes[3] = { 1, 2, 3 }, got[4] = { 9, 9, 9, 9 };
    hr = ID2D1Factory_CreateStrokeStyle(factory, &sp, NULL, 0, &ss);
    ok(hr == E_INVALIDARG && !ss, "custom dashes without dashes: %#lx", hr);
    sp.dashStyle = D2D1_DASH_STYLE_DASH;
    hr = ID2D1Factory_CreateStrokeStyle(factory, &sp, dashes, 3, &ss);
    ok(hr == E_INVALIDARG, "dashes with a predefined style: %#lx", hr);
    sp.dashStyle = D2D1_DASH_STYLE_CUSTOM;
    hr = ID2D1Factory_CreateStrokeStyle(factory, &sp, dashes, 3, &ss);
    ok(hr == S_OK && ss, "stroke style: %#lx", hr);
    if (ss) {
        ok(ID2D1StrokeStyle_GetStartCap(ss) == D2D1_CAP_STYLE_ROUND && ID2D1StrokeStyle_GetEndCap(ss) == D2D1_CAP_STYLE_SQUARE, "caps");
        ok(ID2D1StrokeStyle_GetLineJoin(ss) == D2D1_LINE_JOIN_BEVEL && ID2D1StrokeStyle_GetMiterLimit(ss) == 4, "join");
        ok(ID2D1StrokeStyle_GetDashesCount(ss) == 3 && ID2D1StrokeStyle_GetDashOffset(ss) == 0.5f, "dash count/offset");
        ID2D1StrokeStyle_GetDashes(ss, got, 4);
        ok(got[0] == 1 && got[2] == 3 && got[3] == 0, "dashes %f %f %f", got[0], got[2], got[3]);
        ID2D1StrokeStyle_Release(ss);
    }
    sp.lineJoin = 9;
    hr = ID2D1Factory_CreateStrokeStyle(factory, &sp, dashes, 3, &ss);
    ok(hr == E_INVALIDARG, "bad line join: %#lx", hr);
}

/* ---- matrix helpers ---- */
static void test_math(void)
{
    HMODULE d2d = GetModuleHandleA("d2d1.dll");
    void (WINAPI *rot)(FLOAT, D2D1_POINT_2F, D2D1_MATRIX_3X2_F *) = (void *)GetProcAddress(d2d, "D2D1MakeRotateMatrix");
    BOOL (WINAPI *inv)(D2D1_MATRIX_3X2_F *) = (void *)GetProcAddress(d2d, "D2D1InvertMatrix");
    BOOL (WINAPI *isinv)(const D2D1_MATRIX_3X2_F *) = (void *)GetProcAddress(d2d, "D2D1IsMatrixInvertible");
    ok(rot && inv && isinv, "matrix exports");
    if (!rot || !inv || !isinv) return;
    D2D1_MATRIX_3X2_F m;
    D2D1_POINT_2F c = { 10, 0 };
    rot(90, c, &m);
    /* (20, 0) turns about (10, 0) to (10, 10) (clockwise on a y-down screen) */
    float x = 20 * m._11 + 0 * m._21 + m._31, y = 20 * m._12 + 0 * m._22 + m._32;
    ok(fabsf(x - 10) < 1e-4f && fabsf(y - 10) < 1e-4f, "rotate: %f %f", x, y);
    D2D1_MATRIX_3X2_F s = { 2, 0, 0, 4, 1, 1 };
    ok(isinv(&s) && inv(&s) && s._11 == 0.5f && s._22 == 0.25f && s._31 == -0.5f, "invert %f %f %f", s._11, s._22, s._31);
    D2D1_MATRIX_3X2_F z = { 0, 0, 0, 0, 1, 1 };
    ok(!isinv(&z) && !inv(&z) && z._31 == 1, "singular matrix untouched");
}

/* ---- drawing ---- */
static ID3D11Device *dev;
static ID3D11DeviceContext *ctx;
#define W 64
static DWORD pix[W * W];

static ID3D11Texture2D *make_texture(UINT bind, DXGI_FORMAT fmt)
{
    D3D11_TEXTURE2D_DESC d = { W, W, 1, 1, fmt, { 1, 0 }, D3D11_USAGE_DEFAULT, bind, 0, 0 };
    ID3D11Texture2D *t = NULL;
    ID3D11Device_CreateTexture2D(dev, &d, NULL, &t);
    return t;
}
static void readback(ID3D11Texture2D *t)
{
    D3D11_TEXTURE2D_DESC d = { W, W, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ, 0 };
    ID3D11Texture2D *s = NULL;
    ID3D11Device_CreateTexture2D(dev, &d, NULL, &s);
    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)s, (ID3D11Resource *)t);
    D3D11_MAPPED_SUBRESOURCE m;
    memset(pix, 0, sizeof pix);
    if (SUCCEEDED(ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)s, 0, D3D11_MAP_READ, 0, &m))) {
        for (int y = 0; y < W; y++) memcpy(pix + y * W, (BYTE *)m.pData + y * m.RowPitch, W * 4);
        ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)s, 0);
    }
    ID3D11Texture2D_Release(s);
}
static DWORD at(int x, int y) { return pix[y * W + x]; }
static int chan(DWORD c, int shift) { return (c >> shift) & 0xff; }
static int near_color(DWORD a, DWORD b, int tol)
{
    for (int s = 0; s < 32; s += 8) if (abs(chan(a, s) - chan(b, s)) > tol) return 0;
    return 1;
}
#define ok_px(x, y, want, tol) do { DWORD g_ = at(x, y); ok(near_color(g_, want, tol), "pixel (%d,%d) = %08lx, want %08lx", x, y, (unsigned long)g_, (unsigned long)(want)); } while (0)

static ID2D1SolidColorBrush *solid(ID2D1RenderTarget *rt, float r, float g, float b, float a)
{
    D2D1_COLOR_F c = { r, g, b, a };
    ID2D1SolidColorBrush *br = NULL;
    HRESULT hr = ID2D1RenderTarget_CreateSolidColorBrush(rt, &c, NULL, &br);
    ok(hr == S_OK && br, "CreateSolidColorBrush: %#lx", hr);
    return br;
}
static void clear(ID2D1RenderTarget *rt, float r, float g, float b, float a)
{
    D2D1_COLOR_F c = { r, g, b, a };
    ID2D1RenderTarget_Clear(rt, &c);
}
static HRESULT end(ID2D1RenderTarget *rt) { return ID2D1RenderTarget_EndDraw(rt, NULL, NULL); }
static ID2D1RenderTarget *dxgi_rt(ID3D11Texture2D *tex, DXGI_FORMAT fmt, float dpi, HRESULT *res)
{
    IDXGISurface *surf = NULL;
    ID3D11Texture2D_QueryInterface(tex, &IID_IDXGISurface, (void **)&surf);
    D2D1_RENDER_TARGET_PROPERTIES p = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { fmt, D2D1_ALPHA_MODE_PREMULTIPLIED }, dpi, dpi, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_FEATURE_LEVEL_DEFAULT };
    ID2D1RenderTarget *rt = NULL;
    *res = ID2D1Factory_CreateDxgiSurfaceRenderTarget(factory, surf, &p, &rt);
    IDXGISurface_Release(surf);
    return rt;
}

static void test_shapes(ID2D1RenderTarget *rt, ID3D11Texture2D *tex)
{
    ID2D1SolidColorBrush *red = solid(rt, 1, 0, 0, 1), *blue = solid(rt, 0, 0, 1, 1), *green = solid(rt, 0, 1, 0, 1);
    ID2D1Brush *R = (ID2D1Brush *)red, *B = (ID2D1Brush *)blue, *G = (ID2D1Brush *)green;
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 1, 0, 0, 1);
    D2D1_RECT_F r1 = { 10, 10, 20, 20 }, r2 = { 30.5f, 2, 40, 6 };
    ID2D1RenderTarget_FillRectangle(rt, &r1, B);
    ID2D1RenderTarget_FillRectangle(rt, &r2, B);            /* left edge half a pixel in */
    D2D1_ELLIPSE e = { { 45, 45 }, 10, 10 };
    ID2D1RenderTarget_FillEllipse(rt, &e, G);
    D2D1_POINT_2F a = { 2, 30 }, b = { 26, 30 };
    ID2D1RenderTarget_DrawLine(rt, a, b, B, 2, NULL);
    D2D1_ROUNDED_RECT rr = { { 2, 40, 22, 60 }, 5, 5 };
    ID2D1RenderTarget_FillRoundedRectangle(rt, &rr, G);
    D2D1_RECT_F outline = { 50.5f, 4.5f, 60.5f, 14.5f };
    ID2D1RenderTarget_DrawRectangle(rt, &outline, G, 1, NULL);
    HRESULT hr = end(rt);
    ok(hr == S_OK, "EndDraw shapes: %#lx", hr);
    readback(tex);
    ok_px(0, 0, 0xffff0000, 2);           /* Clear */
    ok_px(15, 15, 0xff0000ff, 2);         /* FillRectangle */
    ok_px(9, 15, 0xffff0000, 2);
    ok_px(20, 15, 0xffff0000, 2);
    ok_px(19, 19, 0xff0000ff, 2);
    ok_px(30, 3, 0xff800080, 3);          /* half covered: red and blue mixed */
    ok_px(31, 3, 0xff0000ff, 2);
    ok_px(45, 45, 0xff00ff00, 2);         /* FillEllipse */
    ok_px(45, 36, 0xff00ff00, 2);
    ok_px(45, 33, 0xffff0000, 2);
    ok_px(37, 37, 0xffff0000, 8);         /* outside the circle's corner */
    ok_px(14, 29, 0xff0000ff, 2);         /* DrawLine, 2 wide about y = 30 */
    ok_px(14, 30, 0xff0000ff, 2);
    ok_px(14, 27, 0xffff0000, 2);
    ok_px(14, 32, 0xffff0000, 2);
    ok_px(12, 50, 0xff00ff00, 2);         /* rounded rectangle: inside, corner cut */
    ok_px(2, 40, 0xffff0000, 8);
    ok_px(55, 4, 0xff00ff00, 2);          /* 1-wide outline on pixel centres */
    ok_px(55, 9, 0xffff0000, 2);
    ok_px(50, 9, 0xff00ff00, 2);

    /* antialiasing off: no mixed pixels */
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(ID2D1RenderTarget_GetAntialiasMode(rt) == D2D1_ANTIALIAS_MODE_ALIASED, "GetAntialiasMode");
    ID2D1RenderTarget_FillRectangle(rt, &r2, B);
    ID2D1RenderTarget_FillEllipse(rt, &e, G);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    hr = end(rt);
    ok(hr == S_OK, "EndDraw aliased: %#lx", hr);
    readback(tex);
    ok_px(29, 3, 0xff000000, 0);
    ok_px(30, 3, 0xff0000ff, 0);          /* centre 30.5 on the left edge: in (the top-left rule) */
    ok_px(31, 3, 0xff0000ff, 0);
    int mixed = 0;
    for (int y = 30; y < 60; y++) for (int x = 30; x < 60; x++) { int g = chan(at(x, y), 8); mixed += g > 0 && g < 255; }
    ok(mixed == 0, "aliased ellipse has %d partial pixels", mixed);

    /* transforms, clips, opacity */
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    D2D1_MATRIX_3X2_F t = { 1, 0, 0, 1, 20, 0 }, back;
    ID2D1RenderTarget_SetTransform(rt, &t);
    ID2D1RenderTarget_GetTransform(rt, &back);
    ok(back._31 == 20, "GetTransform");
    D2D1_RECT_F small = { 0, 0, 5, 5 };
    ID2D1RenderTarget_FillRectangle(rt, &small, G);
    D2D1_MATRIX_3X2_F rot = { 0, 1, -1, 0, 40, 40 };   /* 90 degrees about (40,40): a rotated rectangle */
    ID2D1RenderTarget_SetTransform(rt, &rot);
    D2D1_RECT_F bar = { 0, 0, 20, 4 };
    ID2D1RenderTarget_FillRectangle(rt, &bar, B);
    ID2D1RenderTarget_SetTransform(rt, &identity);
    D2D1_RECT_F clip = { 0, 30, 10, 40 }, all = { 0, 0, 64, 64 };
    ID2D1RenderTarget_PushAxisAlignedClip(rt, &clip, D2D1_ANTIALIAS_MODE_ALIASED);
    ID2D1RenderTarget_FillRectangle(rt, &all, R);
    ID2D1RenderTarget_PopAxisAlignedClip(rt);
    ID2D1SolidColorBrush_SetOpacity(red, 0.5f);
    ok(ID2D1SolidColorBrush_GetOpacity(red) == 0.5f, "GetOpacity");
    D2D1_RECT_F half = { 50, 50, 60, 60 };
    ID2D1RenderTarget_FillRectangle(rt, &half, R);
    ID2D1SolidColorBrush_SetOpacity(red, 1);
    hr = end(rt);
    ok(hr == S_OK, "EndDraw transforms: %#lx", hr);
    readback(tex);
    ok_px(22, 2, 0xff00ff00, 2);
    ok_px(2, 2, 0xff000000, 2);
    ok_px(38, 50, 0xff0000ff, 2);         /* the rotated bar runs down from (40,40), 4 wide to the left */
    ok_px(42, 50, 0xff000000, 2);
    ok_px(5, 35, 0xffff0000, 2);          /* inside the clip */
    ok_px(5, 45, 0xff000000, 2);
    ok_px(15, 35, 0xff000000, 2);
    ok_px(55, 55, 0xff800000, 3);         /* opacity 0.5 over black */

    D2D1_COLOR_F col;
    ((color_fn)green->lpVtbl->GetColor)(green, &col);
    ok(col.g == 1 && col.r == 0 && col.a == 1, "GetColor");
    ID2D1SolidColorBrush_Release(red); ID2D1SolidColorBrush_Release(blue); ID2D1SolidColorBrush_Release(green);
}

static void test_brushes(ID2D1RenderTarget *rt, ID3D11Texture2D *tex)
{
    D2D1_GRADIENT_STOP stops[2] = { { 0, { 0, 0, 0, 1 } }, { 1, { 1, 1, 1, 1 } } };
    ID2D1GradientStopCollection *gs = NULL;
    HRESULT hr = RT_GSC(rt, stops, 0, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gs);
    ok(hr == E_INVALIDARG && !gs, "no stops: %#lx", hr);
    hr = RT_GSC(rt, stops, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gs);
    ok(hr == S_OK && gs, "stops: %#lx", hr);
    ok(ID2D1GradientStopCollection_GetGradientStopCount(gs) == 2, "stop count");
    D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lp = { { 0, 0 }, { 64, 0 } };
    ID2D1LinearGradientBrush *lin = NULL;
    hr = ID2D1RenderTarget_CreateLinearGradientBrush(rt, &lp, NULL, gs, &lin);
    ok(hr == S_OK && lin, "linear: %#lx", hr);
    ID2D1LinearGradientBrush *nolin = (void *)1;
    hr = ID2D1RenderTarget_CreateLinearGradientBrush(rt, &lp, NULL, NULL, &nolin);
    ok(hr == E_INVALIDARG && !nolin, "linear without stops: %#lx", hr);
    D2D1_GRADIENT_STOP rs[2] = { { 0, { 1, 0, 0, 1 } }, { 1, { 0, 0, 1, 1 } } };
    ID2D1GradientStopCollection *rgs = NULL;
    RT_GSC(rt, rs, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &rgs);
    D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES rp = { { 32, 40 }, { 0, 0 }, 16, 16 };
    ID2D1RadialGradientBrush *rad = NULL;
    hr = ID2D1RenderTarget_CreateRadialGradientBrush(rt, &rp, NULL, rgs, &rad);
    ok(hr == S_OK && rad, "radial: %#lx", hr);
    ok(ID2D1RadialGradientBrush_GetRadiusX(rad) == 16, "GetRadiusX");

    /* a 2x2 bitmap: red green / blue white */
    DWORD bits[4] = { 0xffff0000, 0xff00ff00, 0xff0000ff, 0xffffffff };
    D2D1_BITMAP_PROPERTIES bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96 };
    D2D1_SIZE_U two = { 2, 2 };
    ID2D1Bitmap *bmp = NULL;
    hr = ID2D1RenderTarget_CreateBitmap(rt, two, bits, 8, &bp, &bmp);
    ok(hr == S_OK && bmp, "CreateBitmap: %#lx", hr);
    D2D1_SIZE_F bs = bmp_size(bmp);
    D2D1_SIZE_U bps = bmp_pixel_size(bmp);
    ok(bs.width == 2 && bs.height == 2 && bps.width == 2, "bitmap size %f %u", bs.width, bps.width);
    D2D1_BITMAP_PROPERTIES bad = { { DXGI_FORMAT_R32G32B32A32_FLOAT, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96 };
    ID2D1Bitmap *b2 = (void *)1;
    hr = ID2D1RenderTarget_CreateBitmap(rt, two, NULL, 0, &bad, &b2);
    ok(hr == D2DERR_UNSUPPORTED_PIXEL_FORMAT && !b2, "unsupported bitmap format: %#lx", hr);
    D2D1_BITMAP_PROPERTIES halfdpi = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 0 };
    hr = ID2D1RenderTarget_CreateBitmap(rt, two, NULL, 0, &halfdpi, &b2);
    ok(hr == E_INVALIDARG, "one dpi of zero: %#lx", hr);
    D2D1_RECT_U outside = { 0, 0, 3, 1 };
    hr = ID2D1Bitmap_CopyFromMemory(bmp, &outside, bits, 8);
    ok(hr == E_INVALIDARG, "CopyFromMemory outside: %#lx", hr);
    hr = ID2D1Bitmap_CopyFromMemory(bmp, NULL, NULL, 8);
    ok(hr == E_INVALIDARG, "CopyFromMemory NULL: %#lx", hr);

    ID2D1BitmapBrush *bb = NULL;
    D2D1_BITMAP_BRUSH_PROPERTIES bbp = { D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP, D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR };
    hr = RT_BMB(rt, bmp, &bbp, NULL, &bb);
    ok(hr == S_OK && bb, "bitmap brush: %#lx", hr);
    ok(ID2D1BitmapBrush_GetExtendModeX(bb) == D2D1_EXTEND_MODE_WRAP, "GetExtendModeX");

    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    D2D1_RECT_F band = { 0, 0, 64, 8 };
    ID2D1RenderTarget_FillRectangle(rt, &band, (ID2D1Brush *)lin);
    D2D1_ELLIPSE e = { { 32, 40 }, 16, 16 };
    ID2D1RenderTarget_FillEllipse(rt, &e, (ID2D1Brush *)rad);
    D2D1_RECT_F dst = { 0, 48, 16, 64 };
    ID2D1RenderTarget_DrawBitmap(rt, bmp, &dst, 1, D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR, NULL);
    D2D1_RECT_F tile = { 56, 56, 64, 64 };
    ID2D1RenderTarget_FillRectangle(rt, &tile, (ID2D1Brush *)bb);
    D2D1_RECT_F dst2 = { 48, 16, 56, 24 }, srcr = { 1, 1, 2, 2 };
    ID2D1RenderTarget_DrawBitmap(rt, bmp, &dst2, 0.5f, D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR, &srcr);
    hr = end(rt);
    ok(hr == S_OK, "EndDraw brushes: %#lx", hr);
    readback(tex);
    ok(chan(at(1, 4), 0) < 12, "linear start %08lx", (unsigned long)at(1, 4));
    ok(chan(at(62, 4), 0) > 243, "linear end %08lx", (unsigned long)at(62, 4));
    ok(abs(chan(at(32, 4), 0) - 128) < 8, "linear middle %08lx", (unsigned long)at(32, 4));
    ok(chan(at(32, 40), 16) > 240 && chan(at(32, 40), 0) < 16, "radial centre %08lx", (unsigned long)at(32, 40));
    ok(chan(at(32, 55), 0) > 200 && chan(at(32, 55), 16) < 56, "radial edge %08lx", (unsigned long)at(32, 55));
    ok(abs(chan(at(40, 40), 16) - chan(at(40, 40), 0)) < 40, "radial half way %08lx", (unsigned long)at(40, 40));
    ok_px(3, 51, 0xffff0000, 2);          /* DrawBitmap: 2x2 scaled to 16x16 */
    ok_px(12, 51, 0xff00ff00, 2);
    ok_px(3, 60, 0xff0000ff, 2);
    ok_px(12, 60, 0xffffffff, 2);
    ok_px(56, 56, 0xffff0000, 2);         /* bitmap brush, wrapping 2x2 tiles */
    ok_px(57, 56, 0xff00ff00, 2);
    ok_px(58, 56, 0xffff0000, 2);
    ok_px(58, 57, 0xff0000ff, 2);
    ok_px(51, 19, 0xff808080, 3);         /* source rectangle (the white texel) at opacity 0.5 */

    ID2D1BitmapBrush_Release(bb);
    ID2D1Bitmap_Release(bmp);
    ID2D1RadialGradientBrush_Release(rad);
    ID2D1GradientStopCollection_Release(rgs);
    ID2D1LinearGradientBrush_Release(lin);
    ID2D1GradientStopCollection_Release(gs);
}

static void test_paths_layers(ID2D1RenderTarget *rt, ID3D11Texture2D *tex)
{
    ID2D1SolidColorBrush *white = solid(rt, 1, 1, 1, 1);
    ID2D1PathGeometry *pg = NULL;
    ID2D1GeometrySink *sink = NULL;
    ID2D1Factory_CreatePathGeometry(factory, &pg);
    ID2D1PathGeometry_Open(pg, &sink);
    ID2D1GeometrySink_SetFillMode(sink, D2D1_FILL_MODE_ALTERNATE);
    D2D1_POINT_2F sq[2][4] = { { { 4, 4 }, { 28, 4 }, { 28, 28 }, { 4, 28 } }, { { 10, 10 }, { 22, 10 }, { 22, 22 }, { 10, 22 } } };
    for (int k = 0; k < 2; k++) {
        ID2D1GeometrySink_BeginFigure(sink, sq[k][0], D2D1_FIGURE_BEGIN_FILLED);
        ID2D1GeometrySink_AddLines(sink, sq[k] + 1, 3);
        ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    }
    D2D1_POINT_2F s = { 36, 30 };
    D2D1_BEZIER_SEGMENT bz = { { 36, 4 }, { 60, 4 }, { 60, 30 } };
    ID2D1GeometrySink_BeginFigure(sink, s, D2D1_FIGURE_BEGIN_FILLED);
    ID2D1GeometrySink_AddBezier(sink, &bz);
    ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    ok(ID2D1GeometrySink_Close(sink) == S_OK, "path close");
    ID2D1GeometrySink_Release(sink);

    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)pg, (ID2D1Brush *)white, NULL);
    /* a dashed stroke: 2-wide dashes of 4 (2 * width) with flat caps */
    D2D1_STROKE_STYLE_PROPERTIES sp = { D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT, D2D1_LINE_JOIN_MITER, 10, D2D1_DASH_STYLE_DASH, 0 };
    ID2D1StrokeStyle *dash = NULL;
    ID2D1Factory_CreateStrokeStyle(factory, &sp, NULL, 0, &dash);
    D2D1_POINT_2F a = { 0, 40 }, b = { 32, 40 };
    ID2D1RenderTarget_DrawLine(rt, a, b, (ID2D1Brush *)white, 2, dash);
    /* a layer at half opacity clipped to a circle */
    ID2D1EllipseGeometry *circle = NULL;
    D2D1_ELLIPSE e = { { 48, 52 }, 8, 8 };
    ID2D1Factory_CreateEllipseGeometry(factory, &e, &circle);
    ID2D1Layer *layer = NULL;
    HRESULT hr = ID2D1RenderTarget_CreateLayer(rt, NULL, &layer);
    ok(hr == S_OK && layer, "CreateLayer: %#lx", hr);
    D2D1_LAYER_PARAMETERS lp = { { -INFINITY, -INFINITY, INFINITY, INFINITY }, (ID2D1Geometry *)circle, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, identity, 0.5f, NULL, D2D1_LAYER_OPTIONS_NONE };
    ID2D1RenderTarget_PushLayer(rt, &lp, layer);
    D2D1_RECT_F all = { 0, 0, 64, 64 };
    ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)white);
    ID2D1RenderTarget_PopLayer(rt);
    hr = end(rt);
    ok(hr == S_OK, "EndDraw paths: %#lx", hr);
    readback(tex);
    ok_px(6, 6, 0xffffffff, 2);           /* outer square */
    ok_px(16, 16, 0xff000000, 2);         /* alternate: the inner square is a hole */
    ok_px(48, 24, 0xffffffff, 2);         /* inside the Bezier's bulge */
    ok_px(37, 6, 0xff000000, 2);          /* outside it */
    ok_px(1, 40, 0xffffffff, 2);          /* dash on [0,4) */
    ok_px(5, 40, 0xff000000, 2);          /* gap on [4,8) */
    ok_px(9, 40, 0xffffffff, 2);
    ok_px(48, 52, 0xff808080, 3);         /* layer: half opacity inside the mask */
    ok_px(38, 52, 0xff000000, 2);         /* nothing outside it */
    ok_px(10, 52, 0xff000000, 2);

    /* errors are reported by EndDraw, with the tags set at the time */
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_SetTags(rt, 7, 8);
    ID2D1RenderTarget_PopAxisAlignedClip(rt);
    ID2D1RenderTarget_SetTags(rt, 9, 10);
    D2D1_TAG t1 = 0, t2 = 0;
    hr = ID2D1RenderTarget_EndDraw(rt, &t1, &t2);
    ok(hr == D2DERR_PUSH_POP_UNBALANCED && t1 == 7 && t2 == 8, "pop without push: %#lx %llu %llu", hr, (unsigned long long)t1, (unsigned long long)t2);
    D2D1_TAG g1, g2;
    ID2D1RenderTarget_GetTags(rt, &g1, &g2);
    ok(g1 == 9 && g2 == 10, "GetTags");
    ID2D1RenderTarget_SetTags(rt, 0, 0);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PushAxisAlignedClip(rt, &all, D2D1_ANTIALIAS_MODE_ALIASED);
    hr = end(rt);
    ok(hr == D2DERR_PUSH_POP_UNBALANCED, "unbalanced push: %#lx", hr);
    hr = end(rt);
    ok(hr == D2DERR_WRONG_STATE, "EndDraw without BeginDraw: %#lx", hr);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_BeginDraw(rt);
    hr = end(rt);
    ok(hr == D2DERR_WRONG_STATE, "BeginDraw twice: %#lx", hr);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PushLayer(rt, &lp, layer);
    ID2D1RenderTarget_PushLayer(rt, &lp, layer);   /* the same layer twice */
    ID2D1RenderTarget_PopLayer(rt);
    hr = end(rt);
    ok(hr == D2DERR_LAYER_ALREADY_IN_USE, "layer in use: %#lx", hr);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PushLayer(rt, &lp, layer);   /* free again after the error */
    ID2D1RenderTarget_PopLayer(rt);
    hr = end(rt);
    ok(hr == S_OK, "layer reusable: %#lx", hr);

    /* a geometry from another factory */
    ID2D1Factory *other = NULL;
    D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&other);
    ID2D1RectangleGeometry *foreign = NULL;
    ID2D1Factory_CreateRectangleGeometry(other, &all, &foreign);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)foreign, (ID2D1Brush *)white, NULL);
    hr = end(rt);
    ok(hr == D2DERR_WRONG_FACTORY, "geometry of another factory: %#lx", hr);
    ID2D1RectangleGeometry_Release(foreign);
    ID2D1Factory_Release(other);

    ID2D1Layer_Release(layer);
    ID2D1EllipseGeometry_Release(circle);
    ID2D1StrokeStyle_Release(dash);
    ID2D1PathGeometry_Release(pg);
    ID2D1SolidColorBrush_Release(white);
}

static IDWriteFontFace *font_face(IDWriteFactory **out)
{
    IDWriteFactory *dw = NULL;
    IDWriteFontFace *face = NULL;
    *out = NULL;
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&dw))) return NULL;
    IDWriteFontCollection *coll = NULL;
    IDWriteFactory_GetSystemFontCollection(dw, &coll, FALSE);
    UINT32 idx = 0;
    BOOL exists = FALSE;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    if (coll) {
        IDWriteFontCollection_FindFamilyName(coll, L"Arial", &idx, &exists);
        if (!exists) idx = 0;
        IDWriteFontCollection_GetFontFamily(coll, idx, &fam);
    }
    if (fam) IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font);
    if (font) IDWriteFont_CreateFontFace(font, &face);
    if (font) IDWriteFont_Release(font);
    if (fam) IDWriteFontFamily_Release(fam);
    if (coll) IDWriteFontCollection_Release(coll);
    *out = dw;
    return face;
}
static void test_text(ID2D1RenderTarget *rt, ID3D11Texture2D *tex)
{
    IDWriteFactory *dw;
    IDWriteFontFace *face = font_face(&dw);
    ok(face != NULL, "a font face");
    if (!face) { if (dw) IDWriteFactory_Release(dw); return; }
    ID2D1SolidColorBrush *white = solid(rt, 1, 1, 1, 1);
    UINT32 cp = 'H';
    UINT16 glyph = 0;
    IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &glyph);
    ok(glyph != 0, "glyph of H");
    DWRITE_GLYPH_RUN run = { face, 40, 1, &glyph, NULL, NULL, FALSE, 0 };
    D2D1_POINT_2F origin = { 10, 50 };
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_DrawGlyphRun(rt, origin, &run, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
    HRESULT hr = end(rt);
    ok(hr == S_OK, "EndDraw glyph run: %#lx", hr);
    readback(tex);
    int above = 0, below = 0, partial = 0;
    for (int y = 0; y < W; y++)
        for (int x = 0; x < W; x++) {
            int v = chan(at(x, y), 16);
            if (v > 128) { if (y < 50) above++; else if (y > 52) below++; }
            partial += v > 20 && v < 235;
        }
    /* an H of 40 px: two stems and a bar above the baseline, nothing below; antialiased edges */
    ok(above > 150 && below == 0, "glyph pixels: %d above the baseline, %d below", above, below);
    ok(partial > 0, "glyph edges are antialiased (%d)", partial);
    ok(chan(at(9, 30), 16) < 30, "left of the glyph is empty");

    /* DrawText goes through DirectWrite's text layouts (skipped while DirectWrite has none) */
    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory_CreateTextFormat(dw, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 32, L"en-us", &fmt);
    if (SUCCEEDED(hr) && fmt) {
        D2D1_RECT_F box = { 0, 0, 64, 64 };
        ID2D1RenderTarget_BeginDraw(rt);
        clear(rt, 0, 0, 0, 1);
        ID2D1RenderTarget_DrawText(rt, L"HH", 2, fmt, &box, (ID2D1Brush *)white, D2D1_DRAW_TEXT_OPTIONS_NONE, DWRITE_MEASURING_MODE_NATURAL);
        hr = end(rt);
        ok(hr == S_OK, "EndDraw DrawText: %#lx", hr);
        readback(tex);
        int lit = 0;
        for (int i = 0; i < W * W; i++) lit += chan(pix[i], 16) > 128;
        ok(lit > 100, "DrawText drew %d pixels", lit);
        IDWriteTextFormat_Release(fmt);
    } else printf("skip DrawText: IDWriteFactory::CreateTextFormat %#lx\n", hr);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_DrawText(rt, L"x", 1, NULL, NULL, (ID2D1Brush *)white, 0, 0);
    hr = end(rt);
    ok(hr == E_INVALIDARG, "DrawText without a format: %#lx", hr);
    ID2D1SolidColorBrush_Release(white);
    IDWriteFontFace_Release(face);
    IDWriteFactory_Release(dw);
}

static int lit_sum(int shift) { int n = 0; for (int i = 0; i < W * W; i++) n += chan(pix[i], shift); return n; }

/* review fixes and the fast paths (analytic shapes, the mask cache, the glyph atlas) */
static void test_regressions(ID2D1RenderTarget *rt, ID3D11Texture2D *tex)
{
    ID2D1SolidColorBrush *white = solid(rt, 1, 1, 1, 1);
    ID2D1Brush *Wb = (ID2D1Brush *)white;
    HRESULT hr;

    /* bug: an edge of denormal height made the rasteriser write at row[INT_MIN] */
    ID2D1PathGeometry *pg = NULL;
    ID2D1GeometrySink *sink = NULL;
    ID2D1Factory_CreatePathGeometry(factory, &pg);
    ID2D1PathGeometry_Open(pg, &sink);
    D2D1_POINT_2F d0 = { 0, 0 }, dn[2] = { { 100, 1e-44f }, { 0, 5 } };
    ID2D1GeometrySink_BeginFigure(sink, d0, D2D1_FIGURE_BEGIN_FILLED);
    ID2D1GeometrySink_AddLines(sink, dn, 2);
    ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    ID2D1GeometrySink_Close(sink);
    ID2D1GeometrySink_Release(sink);
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)pg, Wb, NULL);
    hr = end(rt);
    ok(hr == S_OK, "denormal edge: %#lx", hr);
    readback(tex);
    ok(chan(at(10, 1), 16) > 100 && chan(at(10, 10), 16) == 0, "denormal edge: the triangle %08lx %08lx", (unsigned long)at(10, 1), (unsigned long)at(10, 10));
    ID2D1PathGeometry_Release(pg);

    /* bug: dashing walked in float and hung on long lines (and was unbounded) */
    D2D1_STROKE_STYLE_PROPERTIES sp = { D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT, D2D1_LINE_JOIN_MITER, 10, D2D1_DASH_STYLE_DASH, 0 };
    ID2D1StrokeStyle *dash = NULL;
    ID2D1Factory_CreateStrokeStyle(factory, &sp, NULL, 0, &dash);
    DWORD t0 = GetTickCount();
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    D2D1_POINT_2F a = { 0, 10 }, b = { 1e8f, 10 }, c = { 0, 30 }, e = { 1e6f, 30 }, f = { 0, 50 }, g = { 64, 50 };
    ID2D1RenderTarget_DrawLine(rt, a, b, Wb, 2, dash);
    ID2D1RenderTarget_DrawLine(rt, c, e, Wb, 0.01f, dash);
    ID2D1RenderTarget_DrawLine(rt, f, g, Wb, 1e-6f, dash);   /* millions of dashes: drawn solid */
    hr = end(rt);
    DWORD took = GetTickCount() - t0;
    ok(hr == S_OK && took < 5000, "long dashed lines: %#lx in %lu ms", hr, (unsigned long)took);
    readback(tex);
    ok_px(1, 10, 0xffffffff, 2);   /* dashes of 4 on [0,4), gaps on [4,8) */
    ok_px(5, 10, 0xff000000, 2);
    ok_px(9, 10, 0xffffffff, 2);
    ok_px(61, 10, 0xff000000, 2);
    ok_px(57, 10, 0xffffffff, 2);
    ID2D1StrokeStyle_Release(dash);

    /* analytic ellipses and rounded rectangles: fills and strokes */
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    D2D1_ELLIPSE el = { { 20, 20 }, 15, 10 };
    ID2D1RenderTarget_DrawEllipse(rt, &el, Wb, 2, NULL);
    D2D1_ROUNDED_RECT rr = { { 40.5f, 40.5f, 60.5f, 60.5f }, 4, 4 };
    ID2D1RenderTarget_DrawRoundedRectangle(rt, &rr, Wb, 1, NULL);
    hr = end(rt);
    ok(hr == S_OK, "EndDraw strokes: %#lx", hr);
    readback(tex);
    ok_px(20, 20, 0xff000000, 2);    /* inside the ring */
    ok_px(5, 20, 0xffffffff, 40);    /* on it: x = 5 +- 1 */
    ok_px(20, 10, 0xffffffff, 40);
    ok_px(2, 20, 0xff000000, 2);
    ok_px(50, 40, 0xffffffff, 8);    /* the rounded rectangle's top edge, pixel aligned */
    ok_px(50, 50, 0xff000000, 2);
    ok_px(40, 40, 0xff000000, 8);    /* the corner is round */
    ok_px(41, 41, 0xffc0c0c0, 64);   /* the arc passes here */

    /* bug: the analytic path gave a 0.25 px circle a coverage of 0.75 (true: pi/16 = 0.196) */
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    D2D1_ELLIPSE tiny = { { 10.5f, 10.5f }, 0.25f, 0.25f };
    ID2D1RenderTarget_FillEllipse(rt, &tiny, Wb);
    hr = end(rt);
    readback(tex);
    ok(hr == S_OK && abs(chan(at(10, 10), 16) - 50) <= 8, "a 0.25 px circle: %08lx (sum %d)", (unsigned long)at(10, 10), lit_sum(16));
    /* bug: the rasteriser drew right-to-left edges with the wrong winding sign, so they cancelled
     * left-to-right ones in the same row: the middle row of this ellipse was empty */
    ID2D1PathGeometry *eg = NULL;
    ID2D1Factory_CreatePathGeometry(factory, &eg);
    ID2D1PathGeometry_Open(eg, &sink);
    D2D1_POINT_2F e0 = { 33, 10.5f };
    ID2D1GeometrySink_BeginFigure(sink, e0, D2D1_FIGURE_BEGIN_FILLED);
    D2D1_ARC_SEGMENT arc1 = { { 28, 10.5f }, { 2.5f, 1.5f }, 0, D2D1_SWEEP_DIRECTION_CLOCKWISE, D2D1_ARC_SIZE_SMALL };
    D2D1_ARC_SEGMENT arc2 = { { 33, 10.5f }, { 2.5f, 1.5f }, 0, D2D1_SWEEP_DIRECTION_CLOCKWISE, D2D1_ARC_SIZE_SMALL };
    ID2D1GeometrySink_AddArc(sink, &arc1);
    ID2D1GeometrySink_AddArc(sink, &arc2);
    ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    ID2D1GeometrySink_Close(sink);
    ID2D1GeometrySink_Release(sink);
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)eg, Wb, NULL);
    hr = end(rt);
    readback(tex);
    ok(hr == S_OK && chan(at(30, 10), 16) == 255 && chan(at(29, 10), 16) == 255 && chan(at(30, 9), 16) > 150,
       "a 5x3 ellipse: %08lx %08lx %08lx", (unsigned long)at(30, 10), (unsigned long)at(29, 10), (unsigned long)at(30, 9));
    ID2D1PathGeometry_Release(eg);
    /* bug: aliased strokes under half a pixel vanished on the mask path (coverage >= 0.5); now
     * pixel centres decide, as for the shader's aliased shapes */
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
    D2D1_POINT_2F l0 = { 2, 10.5f }, l1 = { 60, 10.5f };
    ID2D1RenderTarget_DrawLine(rt, l0, l1, Wb, 0.4f, NULL);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    hr = end(rt);
    readback(tex);
    int thin = 0, odd = 0;
    for (int x = 0; x < W; x++)
        for (int y = 0; y < W; y++) {
            int v = chan(at(x, y), 16);
            thin += v == 255;
            odd += v != 0 && v != 255;
        }
    ok(hr == S_OK && thin == 58 && chan(at(30, 10), 16) == 255 && odd == 0, "aliased 0.4 px line: %d pixels, %d not aliased", thin, odd);

    /* the mask cache: one geometry at integer and fractional offsets, and after many others pushed it out */
    ID2D1Factory_CreatePathGeometry(factory, &pg);
    ID2D1PathGeometry_Open(pg, &sink);
    D2D1_POINT_2F tri0 = { 0, 0 }, tri[2] = { { 10, 0 }, { 0, 10 } };
    ID2D1GeometrySink_BeginFigure(sink, tri0, D2D1_FIGURE_BEGIN_FILLED);
    ID2D1GeometrySink_AddLines(sink, tri, 2);
    ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    ID2D1GeometrySink_Close(sink);
    ID2D1GeometrySink_Release(sink);
    D2D1_MATRIX_3X2_F at1 = { 1, 0, 0, 1, 5, 5 }, at2 = { 1, 0, 0, 1, 30, 5 }, at3 = { 1, 0, 0, 1, 5.5f, 30 };
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_SetTransform(rt, &at1);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)pg, Wb, NULL);
    ID2D1RenderTarget_SetTransform(rt, &at2);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)pg, Wb, NULL);
    ID2D1RenderTarget_SetTransform(rt, &at3);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)pg, Wb, NULL);
    ID2D1RenderTarget_SetTransform(rt, &identity);
    hr = end(rt);
    ok(hr == S_OK, "EndDraw cached: %#lx", hr);
    readback(tex);
    for (int y = 0; y < 10; y++)
        for (int x = 0; x < 10; x++)
            ok(at(5 + x, 5 + y) == at(30 + x, 5 + y), "cached mask at another offset: (%d,%d) %08lx %08lx", x, y,
               (unsigned long)at(5 + x, 5 + y), (unsigned long)at(30 + x, 5 + y));
    ok_px(7, 7, 0xffffffff, 2);
    ok_px(5, 30, 0xff808080, 3);     /* half a pixel in: the half-pixel offset is rasterised, not snapped */
    /* 40 big geometries (1 MB masks each) through the 32 MB cache, then the first again */
    ID2D1RenderTarget_BeginDraw(rt);
    for (int i = 0; i < 40; i++) {
        ID2D1EllipseGeometry *big = NULL;
        D2D1_ELLIPSE be = { { 500.f + i, 500 }, 500, 500 };
        ID2D1Factory_CreateEllipseGeometry(factory, &be, &big);
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)big, Wb, NULL);
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)big, Wb, NULL);   /* cached at the second draw */
        ID2D1EllipseGeometry_Release(big);
    }
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_SetTransform(rt, &at1);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)pg, Wb, NULL);
    ID2D1RenderTarget_SetTransform(rt, &identity);
    hr = end(rt);
    ok(hr == S_OK, "EndDraw after evictions: %#lx", hr);
    readback(tex);
    ok_px(7, 7, 0xffffffff, 2);
    ok_px(14, 14, 0xff000000, 2);
    ID2D1PathGeometry_Release(pg);

    /* resources of another factory */
    ID2D1Factory *other = NULL;
    D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&other);
    D2D1_RECT_F all = { 0, 0, 64, 64 };
    ID2D1RectangleGeometry *foreign = NULL;
    ID2D1Factory_CreateRectangleGeometry(other, &all, &foreign);
    ID2D1Geometry *list[1] = { (ID2D1Geometry *)foreign };
    ID2D1GeometryGroup *grp = (void *)1;
    hr = ID2D1Factory_CreateGeometryGroup(factory, D2D1_FILL_MODE_WINDING, list, 1, &grp);
    ok(hr == D2DERR_WRONG_FACTORY && !grp, "group of another factory's geometry: %#lx", hr);
    ID2D1Layer *layer = NULL;
    ID2D1RenderTarget_CreateLayer(rt, NULL, &layer);
    D2D1_LAYER_PARAMETERS lp = { { -INFINITY, -INFINITY, INFINITY, INFINITY }, (ID2D1Geometry *)foreign, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, identity, 1, NULL, 0 };
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PushLayer(rt, &lp, layer);
    hr = end(rt);
    ok(hr == D2DERR_WRONG_FACTORY, "layer mask of another factory: %#lx", hr);
    ID2D1RenderTarget *ort = NULL;
    D2D1_RENDER_TARGET_PROPERTIES rp = { 0, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, 0 };
    IDXGISurface *surf = NULL;
    ID3D11Texture2D_QueryInterface(tex, &IID_IDXGISurface, (void **)&surf);
    ID2D1Factory_CreateDxgiSurfaceRenderTarget(other, surf, &rp, &ort);
    IDXGISurface_Release(surf);
    D2D1_GRADIENT_STOP st[2] = { { 0, { 0, 0, 0, 1 } }, { 1, { 1, 1, 1, 1 } } };
    ID2D1GradientStopCollection *ostops = NULL;
    if (ort) RT_GSC(ort, st, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &ostops);
    D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lgp = { { 0, 0 }, { 64, 0 } };
    ID2D1LinearGradientBrush *lb = (void *)1;
    hr = ID2D1RenderTarget_CreateLinearGradientBrush(rt, &lgp, NULL, ostops, &lb);
    ok(hr == D2DERR_WRONG_FACTORY && !lb, "gradient stops of another factory: %#lx", hr);
    if (ostops) ID2D1GradientStopCollection_Release(ostops);
    if (ort) ID2D1RenderTarget_Release(ort);
    ID2D1Layer_Release(layer);
    ID2D1RectangleGeometry_Release(foreign);
    ID2D1Factory_Release(other);

    /* bug (H3): a compatible target drawn inside the parent's BeginDraw unbound the parent's target */
    ID2D1BitmapRenderTarget *brt = NULL;
    D2D1_SIZE_F sz = { 8, 8 };
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    D2D1_RECT_F r20 = { 20, 20, 30, 30 }, r10 = { 0, 0, 10, 10 };
    ID2D1RenderTarget_FillRectangle(rt, &r20, Wb);
    hr = ID2D1RenderTarget_CreateCompatibleRenderTarget(rt, &sz, NULL, NULL, 0, &brt);
    ok(hr == S_OK, "compatible: %#lx", hr);
    if (brt) {
        ID2D1RenderTarget *b = (ID2D1RenderTarget *)brt;
        ID2D1RenderTarget_BeginDraw(b);
        clear(b, 1, 0, 0, 1);
        ID2D1SolidColorBrush *bw = solid(b, 1, 1, 1, 1);
        ID2D1RenderTarget_FillRectangle(b, &r10, (ID2D1Brush *)bw);
        ok(end(b) == S_OK, "nested EndDraw");
        ID2D1SolidColorBrush_Release(bw);
        ID2D1BitmapRenderTarget_Release(brt);
    }
    ID2D1RenderTarget_FillRectangle(rt, &r10, Wb);
    hr = end(rt);
    ok(hr == S_OK, "parent EndDraw: %#lx", hr);
    readback(tex);
    ok_px(5, 5, 0xffffffff, 2);
    ok_px(25, 25, 0xffffffff, 2);

    /* bug (H3): D3D11 calls of the application between two draws landed in D2D's state */
    ID3D11Texture2D *t2 = make_texture(D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, DXGI_FORMAT_B8G8R8A8_UNORM);
    ID3D11RenderTargetView *v1 = NULL, *v2 = NULL, *got = NULL;
    ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)tex, NULL, &v1);
    ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)t2, NULL, &v2);
    float z[4] = { 0, 0, 0, 1 };
    ID3D11DeviceContext_ClearRenderTargetView(ctx, v2, z);
    ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &v1, NULL);
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_FillRectangle(rt, &r20, Wb);
    ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &v2, NULL);
    ID2D1RenderTarget_FillRectangle(rt, &r10, Wb);
    hr = end(rt);
    ok(hr == S_OK, "interleaved EndDraw: %#lx", hr);
    ID3D11DeviceContext_OMGetRenderTargets(ctx, 1, &got, NULL);
    ok(got == v2, "the application's render target stays its own: %p (v1 %p v2 %p)", got, v1, v2);
    if (got) ID3D11RenderTargetView_Release(got);
    ID3D11DeviceContext_OMSetRenderTargets(ctx, 0, NULL, NULL);
    readback(tex);
    ok_px(5, 5, 0xffffffff, 2);
    ok_px(25, 25, 0xffffffff, 2);
    readback(t2);
    ok_px(5, 5, 0xff000000, 2);
    ID3D11RenderTargetView_Release(v1);
    ID3D11RenderTargetView_Release(v2);
    ID3D11Texture2D_Release(t2);
    ID2D1SolidColorBrush_Release(white);
}

/* the glyph atlas: the same pixels as the outline, at any integer offset, and after it fills up */
static void test_glyph_atlas(ID2D1RenderTarget *rt, ID3D11Texture2D *tex)
{
    IDWriteFactory *dw;
    IDWriteFontFace *face = font_face(&dw);
    if (!face) { if (dw) IDWriteFactory_Release(dw); return; }
    ID2D1SolidColorBrush *white = solid(rt, 1, 1, 1, 1);
    UINT32 cp = 'H';
    UINT16 glyph = 0;
    IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &glyph);
    DWRITE_GLYPH_RUN run = { face, 24, 1, &glyph, NULL, NULL, FALSE, 0 };
    D2D1_POINT_2F o1 = { 4, 26 }, o2 = { 36, 26 };
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_DrawGlyphRun(rt, o1, &run, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
    ID2D1RenderTarget_DrawGlyphRun(rt, o2, &run, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
    /* the outline as a geometry, filled below: the reference */
    ID2D1PathGeometry *pg = NULL;
    ID2D1GeometrySink *sink = NULL;
    ID2D1Factory_CreatePathGeometry(factory, &pg);
    ID2D1PathGeometry_Open(pg, &sink);
    IDWriteFontFace_GetGlyphRunOutline(face, 24, &glyph, NULL, NULL, 1, FALSE, FALSE, (ID2D1SimplifiedGeometrySink *)sink);
    ID2D1GeometrySink_Close(sink);
    ID2D1GeometrySink_Release(sink);
    D2D1_MATRIX_3X2_F down = { 1, 0, 0, 1, 4, 58 };
    ID2D1RenderTarget_SetTransform(rt, &down);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)pg, (ID2D1Brush *)white, NULL);
    ID2D1RenderTarget_SetTransform(rt, &identity);
    HRESULT hr = end(rt);
    ok(hr == S_OK, "EndDraw atlas: %#lx", hr);
    readback(tex);
    int diff = 0, diff_ref = 0, lit = 0;
    for (int y = 0; y < 26; y++)
        for (int x = 0; x < 30; x++) {
            int v = chan(at(4 + x, y), 16);
            lit += v > 128;
            diff = max(diff, abs(v - chan(at(36 + x, y), 16)));
            if (y >= 0 && y + 32 < W) diff_ref = max(diff_ref, abs(v - chan(at(4 + x, y + 32), 16)));
        }
    ok(lit > 40 && diff == 0, "atlas glyph at two offsets: %d lit, differ by %d", lit, diff);
    ok(diff_ref <= 3, "atlas glyph against its outline: differ by %d", diff_ref);
    int before = lit_sum(16);
    /* 400 big glyphs on top of each other: more than the atlas holds, so it starts over mid-run */
    UINT16 many[400];
    FLOAT zero[400];
    UINT16 count = (UINT16)IDWriteFontFace_GetGlyphCount(face);
    for (int i = 0; i < 400; i++) { many[i] = (UINT16)(1 + i % (count > 1 ? count - 1 : 1)); zero[i] = 0; }
    DWRITE_GLYPH_RUN big = { face, 190, 400, many, zero, NULL, FALSE, 0 };
    D2D1_POINT_2F ob = { 0, 60 };
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_DrawGlyphRun(rt, ob, &big, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
    hr = end(rt);
    ok(hr == S_OK, "EndDraw 400 big glyphs: %#lx", hr);
    readback(tex);
    ok(lit_sum(16) > 0, "big glyphs drawn");
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_DrawGlyphRun(rt, o1, &run, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
    ID2D1RenderTarget_DrawGlyphRun(rt, o2, &run, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
    hr = end(rt);
    readback(tex);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_SetTransform(rt, &down);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)pg, (ID2D1Brush *)white, NULL);
    ID2D1RenderTarget_SetTransform(rt, &identity);
    end(rt);
    readback(tex);
    ok(lit_sum(16) == before, "the same glyphs after the atlas started over: %d, was %d", lit_sum(16), before);
    ID2D1PathGeometry_Release(pg);
    ID2D1SolidColorBrush_Release(white);
    IDWriteFontFace_Release(face);
    IDWriteFactory_Release(dw);
}

/* sRGB and half-float targets store linear light: colours are converted, blending is linear */
static ID2D1Bitmap *bitmap_fmt(ID2D1RenderTarget *rt, UINT w, UINT h, const void *bits, UINT pitch, DXGI_FORMAT fmt, D2D1_ALPHA_MODE alpha)
{
    D2D1_BITMAP_PROPERTIES bp = { { fmt, alpha }, 96, 96 };
    D2D1_SIZE_U sz = { w, h };
    ID2D1Bitmap *b = NULL;
    HRESULT hr = ID2D1RenderTarget_CreateBitmap(rt, sz, bits, pitch, &bp, &b);
    ok(hr == S_OK && b, "CreateBitmap: %#lx", hr);
    return b;
}
static ID2D1Bitmap *bitmap(ID2D1RenderTarget *rt, UINT w, UINT h, const DWORD *bits)
{ return bitmap_fmt(rt, w, h, bits, w * 4, DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED); }

/* opacity brushes in FillGeometry and layers, FillOpacityMask */
static void test_opacity(ID2D1RenderTarget *rt, ID3D11Texture2D *tex)
{
    HRESULT hr;
    ID2D1DeviceContext *dc = NULL;
    ID2D1RenderTarget_QueryInterface(rt, &IID_ID2D1DeviceContext, (void **)&dc);
    ID2D1SolidColorBrush *white = solid(rt, 1, 1, 1, 1), *half = solid(rt, 0, 0, 0, 0.5f), *red = solid(rt, 1, 0, 0, 1);
    DWORD green = 0xff00ff00, two_px[2] = { 0xffffffff, 0x40404040 };
    ID2D1Bitmap *gb = bitmap(rt, 1, 1, &green), *ab = bitmap(rt, 2, 1, two_px);
    ID2D1Bitmap *xb = bitmap_fmt(rt, 2, 1, two_px, 8, DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE);
    ID2D1BitmapBrush *gbr = NULL, *abr = NULL, *xbr = NULL;
    D2D1_BITMAP_BRUSH_PROPERTIES near_props = { D2D1_EXTEND_MODE_CLAMP, D2D1_EXTEND_MODE_CLAMP, D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR };
    D2D1_BRUSH_PROPERTIES wide = { 1, { 16, 0, 0, 16, 0, 0 } };
    RT_BMB(rt, gb, &near_props, NULL, &gbr);
    RT_BMB(rt, ab, &near_props, &wide, &abr);
    RT_BMB(rt, xb, &near_props, &wide, &xbr);
    D2D1_GRADIENT_STOP stops[2] = { { 0, { 1, 1, 1, 0 } }, { 1, { 1, 1, 1, 1 } } }, step[4] = { { 0, { 0, 0, 0, 1 } }, { 0.5f, { 0, 0, 0, 1 } }, { 0.5f, { 0, 0, 0, 0 } }, { 1, { 0, 0, 0, 0 } } };
    ID2D1GradientStopCollection *gs = NULL, *ss = NULL;
    RT_GSC(rt, stops, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gs);
    RT_GSC(rt, step, 4, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &ss);
    D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lp = { { 0, 0 }, { 32, 0 } };
    D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES rp = { { 16, 56 }, { 0, 0 }, 16, 16 };
    ID2D1LinearGradientBrush *lin = NULL, *lstep = NULL;
    ID2D1RadialGradientBrush *rad = NULL;
    ID2D1RenderTarget_CreateLinearGradientBrush(rt, &lp, NULL, gs, &lin);
    ID2D1RenderTarget_CreateLinearGradientBrush(rt, &lp, NULL, ss, &lstep);
    ID2D1RenderTarget_CreateRadialGradientBrush(rt, &rp, NULL, gs, &rad);
    ID2D1RectangleGeometry *geo[6];
    for (int i = 0; i < 6; i++) {
        D2D1_RECT_F r = { i == 5 ? 32 : 0, i == 5 ? 0 : i * 12, i == 5 ? 64 : 32, i == 5 ? 12 : i * 12 + (i == 4 ? 16 : 12) };
        ID2D1Factory_CreateRectangleGeometry(factory, &r, &geo[i]);
    }
    /* three frames: drawn directly, from a new cached mask, from the cache */
    for (int pass = 0; pass < 3; pass++) {
        ID2D1RenderTarget_BeginDraw(rt);
        clear(rt, 0, 0, 0, 1);
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)geo[0], (ID2D1Brush *)gbr, (ID2D1Brush *)abr);
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)geo[1], (ID2D1Brush *)gbr, (ID2D1Brush *)half);
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)geo[2], (ID2D1Brush *)gbr, (ID2D1Brush *)lin);
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)geo[3], (ID2D1Brush *)gbr, (ID2D1Brush *)xbr);
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)geo[4], (ID2D1Brush *)gbr, (ID2D1Brush *)rad);
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)geo[5], (ID2D1Brush *)gbr, NULL);   /* the plain shader is back */
        hr = end(rt);
        ok(hr == S_OK, "opacity brushes, pass %d: %#lx", pass, hr);
        readback(tex);
        ok_px(4, 4, 0xff00ff00, 2);       /* bitmap: alpha 1 */
        ok_px(28, 4, 0xff004000, 2);      /* alpha 0x40 */
        ok_px(10, 18, 0xff008000, 2);     /* solid: only its alpha counts */
        ok_px(16, 30, 0xff008400, 4);     /* linear: 16.5/32 */
        ok_px(2, 30, 0xff001400, 4);
        ok_px(4, 42, 0xff00ff00, 2);      /* alpha ignored: opaque */
        ok_px(28, 42, 0xff00ff00, 2);
        ok_px(16, 56, 0xff000b00, 4);     /* radial: 0.7/16 from the centre */
        ok_px(28, 56, 0xff00c700, 4);     /* 12.5/16 */
        ok_px(40, 4, 0xff00ff00, 2);
    }
    /* the opacity brush's opacity counts too; a null bitmap paints nothing */
    ID2D1BitmapBrush *none = NULL;
    RT_BMB(rt, NULL, NULL, NULL, &none);
    ID2D1LinearGradientBrush_SetOpacity(lstep, 0.5f);
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)geo[0], (ID2D1Brush *)gbr, (ID2D1Brush *)lstep);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)geo[1], (ID2D1Brush *)gbr, (ID2D1Brush *)none);
    ok(end(rt) == S_OK, "opacity of the opacity brush");
    readback(tex);
    ok_px(4, 4, 0xff008000, 2);
    ok_px(28, 4, 0xff000000, 2);
    ok_px(4, 18, 0xff000000, 2);
    ID2D1LinearGradientBrush_SetOpacity(lstep, 1);
    /* only bitmap brushes take an opacity brush */
    D2D1_TAG t1 = 0, t2 = 0;
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_SetTags(rt, 3, 4);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)geo[0], (ID2D1Brush *)white, (ID2D1Brush *)abr);
    ID2D1RenderTarget_SetTags(rt, 0, 0);
    hr = ID2D1RenderTarget_EndDraw(rt, &t1, &t2);
    ok(hr == D2DERR_INCOMPATIBLE_BRUSH_TYPES && t1 == 3 && t2 == 4, "solid brush with an opacity brush: %#lx", hr);

    /* FillOpacityMask */
    BYTE mbits[8] = { 0xff, 0, 0, 0, 0x80, 0xff, 0, 0 };   /* 2x2, pitch 4 */
    ID2D1Bitmap *mask = bitmap_fmt(rt, 2, 2, mbits, 4, DXGI_FORMAT_A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED);
    D2D1_RECT_F dst = { 8, 8, 10, 10 }, big = { 32, 32, 64, 64 }, one = { 0, 1, 1, 2 };
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
    ID2D1RenderTarget_FillOpacityMask(rt, mask, (ID2D1Brush *)red, D2D1_OPACITY_MASK_CONTENT_GRAPHICS, &dst, NULL);
    ID2D1RenderTarget_FillOpacityMask(rt, mask, (ID2D1Brush *)lin, D2D1_OPACITY_MASK_CONTENT_TEXT_NATURAL, NULL, NULL);
    ID2D1RenderTarget_FillOpacityMask(rt, mask, (ID2D1Brush *)white, D2D1_OPACITY_MASK_CONTENT_GRAPHICS, &big, &one);
    if (dc) {
        D2D1_RECT_F d2 = { 20, 8, 22, 10 };
        dc->lpVtbl->FillOpacityMask(dc, mask, (ID2D1Brush *)red, &d2, NULL);
    }
    hr = end(rt);
    ok(hr == S_OK, "FillOpacityMask: %#lx", hr);
    readback(tex);
    for (int x = 8; x <= 20; x += 12) {
        if (x == 20 && !dc) break;
        ok_px(x, 8, 0xffff0000, 2);
        ok_px(x + 1, 8, 0xff000000, 2);
        ok_px(x, 9, 0xff800000, 2);
        ok_px(x + 1, 9, 0xffff0000, 2);
        ok_px(x + 2, 9, 0xff000000, 2);
        ok_px(x - 1, 8, 0xff000000, 2);
    }
    ok_px(1, 1, 0xff0c0c0c, 3);           /* gradient brush at 1.5/32 through a full mask pixel */
    ok_px(2, 2, 0xff000000, 2);
    ok_px(48, 60, 0xff808080, 0x30);      /* the stretched lower left mask pixel */
    ok_px(30, 48, 0xff000000, 2);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_FillOpacityMask(rt, mask, (ID2D1Brush *)red, D2D1_OPACITY_MASK_CONTENT_GRAPHICS, &dst, NULL);
    hr = end(rt);
    ok(hr == D2DERR_WRONG_STATE, "FillOpacityMask without the aliased mode: %#lx", hr);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_FillOpacityMask(rt, mask, (ID2D1Brush *)red, 9, &dst, NULL);
    hr = end(rt);
    ok(hr == E_INVALIDARG, "FillOpacityMask with a bad content: %#lx", hr);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_FillOpacityMask(rt, NULL, (ID2D1Brush *)red, D2D1_OPACITY_MASK_CONTENT_GRAPHICS, &dst, NULL);
    hr = end(rt);
    ok(hr == E_INVALIDARG, "FillOpacityMask without a mask: %#lx", hr);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    /* layers: the opacity brush is taken as it is at PushLayer, in the space of its transform */
    ID2D1Layer *layer = NULL;
    ID2D1RenderTarget_CreateLayer(rt, NULL, &layer);
    D2D1_LAYER_PARAMETERS ly = { { -INFINITY, -INFINITY, INFINITY, INFINITY }, NULL, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, identity, 1, (ID2D1Brush *)lstep, D2D1_LAYER_OPTIONS_NONE };
    D2D1_MATRIX_3X2_F shift = { 1, 0, 0, 1, 32, 0 };
    D2D1_RECT_F all = { 0, 0, 64, 64 };
    ID2D1EllipseGeometry *circle = NULL;
    D2D1_ELLIPSE e = { { 48, 48 }, 8, 8 };
    ID2D1Factory_CreateEllipseGeometry(factory, &e, &circle);
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    D2D1_RECT_F top = { 0, 0, 64, 32 };
    ID2D1RenderTarget_PushAxisAlignedClip(rt, &top, D2D1_ANTIALIAS_MODE_ALIASED);
    ID2D1RenderTarget_SetTransform(rt, &shift);
    ID2D1RenderTarget_PushLayer(rt, &ly, layer);
    ID2D1RenderTarget_SetTransform(rt, &identity);
    ID2D1LinearGradientBrush_SetOpacity(lstep, 0);
    ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)white);
    ID2D1RenderTarget_PopLayer(rt);
    ID2D1LinearGradientBrush_SetOpacity(lstep, 1);
    ID2D1RenderTarget_PopAxisAlignedClip(rt);
    ly.geometricMask = (ID2D1Geometry *)circle;   /* with a geometric mask and a solid opacity brush */
    ly.opacityBrush = (ID2D1Brush *)half;
    ly.opacity = 0.5f;
    ID2D1RenderTarget_PushLayer(rt, &ly, layer);
    ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)white);
    ID2D1RenderTarget_PopLayer(rt);
    ly.opacityBrush = (ID2D1Brush *)lstep;        /* and a gradient whose edge (x = 16) is left of it */
    ly.opacity = 1;
    ID2D1RenderTarget_PushLayer(rt, &ly, layer);
    ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)red);
    ID2D1RenderTarget_PopLayer(rt);
    hr = end(rt);
    ok(hr == S_OK, "layers with opacity brushes: %#lx", hr);
    readback(tex);
    ok_px(8, 8, 0xffffffff, 2);           /* clamped left of the shifted gradient */
    ok_px(40, 8, 0xffffffff, 2);          /* 8/32 */
    ok_px(56, 8, 0xff000000, 2);          /* 24/32 */
    ok_px(40, 34, 0xff000000, 2);
    ok_px(48, 48, 0xff404040, 2);
    ok_px(36, 36, 0xff000000, 2);
    ly.opacityBrush = (ID2D1Brush *)circle;       /* not a brush */
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PushLayer(rt, &ly, layer);
    hr = end(rt);
    ok(hr == E_INVALIDARG, "a geometry as the opacity brush: %#lx", hr);
    ly.opacityBrush = NULL;
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PushLayer(rt, &ly, layer);  /* the failed push did not keep the layer */
    ID2D1RenderTarget_PopLayer(rt);
    hr = end(rt);
    ok(hr == S_OK, "layer after the failed push: %#lx", hr);

    /* nobody keeps the brushes or bitmaps */
    ID2D1Bitmap_Release(gb); ID2D1Bitmap_Release(ab); ID2D1Bitmap_Release(xb);
    ok(ID2D1BitmapBrush_Release(gbr) == 0 && ID2D1BitmapBrush_Release(abr) == 0 && ID2D1BitmapBrush_Release(xbr) == 0, "brushes freed");
    ok(ID2D1Bitmap_Release(mask) == 0 && ID2D1LinearGradientBrush_Release(lstep) == 0, "mask and gradient brush freed");
    for (int i = 0; i < 6; i++) ID2D1RectangleGeometry_Release(geo[i]);
    REL(none); REL(lin); REL(rad); REL(gs); REL(ss); REL(layer); REL(circle); REL(white); REL(half); REL(red);
    if (dc) REL(dc);
}

static float half_to_float(WORD h)
{
    int e = (h >> 10) & 31, m = h & 1023;
    float v = e ? ldexpf(1 + m / 1024.f, e - 15) : ldexpf(m / 1024.f, -14);
    return h & 0x8000 ? -v : v;
}
static void test_linear_targets(void)
{
    ID3D11Texture2D *tex = make_texture(D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, DXGI_FORMAT_B8G8R8A8_UNORM_SRGB);
    HRESULT hr;
    ID2D1RenderTarget *rt = dxgi_rt(tex, DXGI_FORMAT_UNKNOWN, 96, &hr);
    ok(hr == S_OK && rt, "sRGB surface target: %#lx", hr);
    if (rt) {
        D2D1_PIXEL_FORMAT pf = rt_format(rt);
        ok(pf.format == DXGI_FORMAT_B8G8R8A8_UNORM_SRGB, "sRGB format %u", pf.format);
        ID2D1SolidColorBrush *gray = solid(rt, 0.5f, 0.5f, 0.5f, 1), *white = solid(rt, 1, 1, 1, 1);
        ID2D1RenderTarget_BeginDraw(rt);
        clear(rt, 0, 0, 0, 1);
        D2D1_RECT_F r = { 0, 0, 10, 10 }, half = { 20, 0, 30.5f, 10 };
        ID2D1RenderTarget_FillRectangle(rt, &r, (ID2D1Brush *)gray);
        ID2D1RenderTarget_FillRectangle(rt, &half, (ID2D1Brush *)white);
        hr = end(rt);
        ok(hr == S_OK, "sRGB EndDraw: %#lx", hr);
        readback(tex);   /* the raw (sRGB-coded) bytes */
        ok_px(5, 5, 0xff808080, 2);      /* sRGB 0.5 in, sRGB 0.5 stored */
        ok_px(30, 5, 0xffbcbcbc, 3);     /* half covered white over black: linear 0.5 */
        ID2D1SolidColorBrush_Release(gray);
        ID2D1SolidColorBrush_Release(white);
        ID2D1RenderTarget_Release(rt);
    }
    ID3D11Texture2D_Release(tex);

    tex = make_texture(D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, DXGI_FORMAT_R16G16B16A16_FLOAT);
    rt = dxgi_rt(tex, DXGI_FORMAT_UNKNOWN, 96, &hr);
    ok(hr == S_OK && rt, "half-float surface target: %#lx", hr);
    if (rt) {
        ID2D1SolidColorBrush *gray = solid(rt, 0.5f, 0.5f, 0.5f, 1);
        ID2D1RenderTarget_BeginDraw(rt);
        clear(rt, 1, 0, 0, 1);
        D2D1_RECT_F r = { 0, 0, 10, 10 };
        ID2D1RenderTarget_FillRectangle(rt, &r, (ID2D1Brush *)gray);
        hr = end(rt);
        ok(hr == S_OK, "FP16 EndDraw: %#lx", hr);
        D3D11_TEXTURE2D_DESC d = { W, W, 1, 1, DXGI_FORMAT_R16G16B16A16_FLOAT, { 1, 0 }, D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ, 0 };
        ID3D11Texture2D *s = NULL;
        ID3D11Device_CreateTexture2D(dev, &d, NULL, &s);
        ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)s, (ID3D11Resource *)tex);
        D3D11_MAPPED_SUBRESOURCE m;
        if (SUCCEEDED(ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)s, 0, D3D11_MAP_READ, 0, &m))) {
            WORD *p5 = (WORD *)((BYTE *)m.pData + 5 * m.RowPitch) + 5 * 4, *p40 = (WORD *)((BYTE *)m.pData + 40 * m.RowPitch) + 40 * 4;
            ok(fabsf(half_to_float(p5[0]) - 0.214f) < 0.01f && half_to_float(p5[3]) == 1, "FP16 gray: %f %f", half_to_float(p5[0]), half_to_float(p5[3]));
            ok(half_to_float(p40[0]) == 1 && half_to_float(p40[1]) == 0, "FP16 clear: %f %f", half_to_float(p40[0]), half_to_float(p40[1]));
            ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)s, 0);
        }
        ID3D11Texture2D_Release(s);
        ID2D1SolidColorBrush_Release(gray);
        ID2D1RenderTarget_Release(rt);
    }
    ID3D11Texture2D_Release(tex);
}

static void test_dxgi_target(void)
{
    ID3D11Texture2D *tex = make_texture(D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, DXGI_FORMAT_B8G8R8A8_UNORM);
    HRESULT hr;
    ID2D1RenderTarget *bad = dxgi_rt(tex, DXGI_FORMAT_R8G8B8A8_UNORM, 96, &hr);
    ok(hr == D2DERR_UNSUPPORTED_PIXEL_FORMAT && !bad, "format mismatch: %#lx", hr);
    IDXGISurface *surf = NULL;
    ID3D11Texture2D_QueryInterface(tex, &IID_IDXGISurface, (void **)&surf);
    hr = ID2D1Factory_CreateDxgiSurfaceRenderTarget(factory, surf, NULL, &bad);
    ok(hr == E_INVALIDARG, "no properties: %#lx", hr);
    IDXGISurface_Release(surf);
    ID3D11Texture2D *srv_only = make_texture(D3D11_BIND_SHADER_RESOURCE, DXGI_FORMAT_B8G8R8A8_UNORM);
    bad = dxgi_rt(srv_only, DXGI_FORMAT_UNKNOWN, 96, &hr);
    ok(hr == E_INVALIDARG && !bad, "surface without render target binding: %#lx", hr);
    ID3D11Texture2D_Release(srv_only);

    ID2D1RenderTarget *rt = dxgi_rt(tex, DXGI_FORMAT_UNKNOWN, 96, &hr);
    ok(hr == S_OK && rt, "DXGI surface render target: %#lx", hr);
    if (!rt) { ID3D11Texture2D_Release(tex); return; }
    D2D1_SIZE_F s = rt_size(rt);
    D2D1_SIZE_U ps = rt_pixel_size(rt);
    D2D1_PIXEL_FORMAT pf = rt_format(rt);
    ok(s.width == 64 && s.height == 64 && ps.width == 64 && pf.format == DXGI_FORMAT_B8G8R8A8_UNORM && pf.alphaMode == D2D1_ALPHA_MODE_PREMULTIPLIED,
       "size %f %u format %u %u", s.width, ps.width, pf.format, pf.alphaMode);
    ok(ID2D1RenderTarget_GetMaximumBitmapSize(rt) >= 8192, "max bitmap size");
    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1RenderTarget_QueryInterface(rt, &IID_ID2D1DeviceContext, (void **)&dc);
    ok(hr == S_OK && dc, "render target as a device context: %#lx", hr);
    if (dc) REL(dc);

    test_shapes(rt, tex);
    test_brushes(rt, tex);
    test_paths_layers(rt, tex);
    test_text(rt, tex);
    test_regressions(rt, tex);
    test_glyph_atlas(rt, tex);
    test_opacity(rt, tex);

    /* DPI: 192 halves the size in DIPs and doubles what is drawn */
    ID2D1RenderTarget_SetDpi(rt, 192, 192);
    s = rt_size(rt);
    ok(s.width == 32 && s.height == 32, "size at 192 dpi: %f", s.width);
    ID2D1SolidColorBrush *g = solid(rt, 0, 1, 0, 1);
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    D2D1_RECT_F r = { 0, 0, 10, 10 };
    ID2D1RenderTarget_FillRectangle(rt, &r, (ID2D1Brush *)g);
    hr = end(rt);
    readback(tex);
    ok_px(19, 19, 0xff00ff00, 2);
    ok_px(21, 21, 0xff000000, 2);
    ID2D1RenderTarget_SetDpi(rt, 0, 0);
    FLOAT dx, dy;
    ID2D1RenderTarget_GetDpi(rt, &dx, &dy);
    ok(dx >= 96 && dx == dy, "SetDpi(0, 0): the system dpi, %f", dx);
    ID2D1RenderTarget_SetDpi(rt, 96, 96);

    /* a compatible (bitmap) render target drawn onto this one */
    ID2D1BitmapRenderTarget *brt = NULL;
    D2D1_SIZE_F want = { 8, 8 };
    hr = ID2D1RenderTarget_CreateCompatibleRenderTarget(rt, &want, NULL, NULL, D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE, &brt);
    ok(hr == S_OK && brt, "CreateCompatibleRenderTarget: %#lx", hr);
    if (brt) {
        ID2D1RenderTarget *b = (ID2D1RenderTarget *)brt;
        ID2D1SolidColorBrush *bb = solid(b, 0, 0, 1, 1);
        ID2D1RenderTarget_BeginDraw(b);
        clear(b, 1, 1, 0, 1);
        D2D1_RECT_F q = { 0, 0, 4, 8 };
        ID2D1RenderTarget_FillRectangle(b, &q, (ID2D1Brush *)bb);
        ok(end(b) == S_OK, "compatible EndDraw");
        ID2D1Bitmap *cb = NULL;
        hr = ID2D1BitmapRenderTarget_GetBitmap(brt, &cb);
        ok(hr == S_OK && cb, "GetBitmap: %#lx", hr);
        ID2D1RenderTarget_BeginDraw(rt);
        clear(rt, 0, 0, 0, 1);
        D2D1_RECT_F d = { 20, 20, 28, 28 };
        ID2D1RenderTarget_DrawBitmap(rt, cb, &d, 1, D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR, NULL);
        ok(end(rt) == S_OK, "draw compatible bitmap");
        readback(tex);
        ok_px(21, 24, 0xff0000ff, 2);
        ok_px(26, 24, 0xffffff00, 2);
        /* CopyFromRenderTarget: the main target's pixels into a bitmap */
        D2D1_POINT_2U at0 = { 0, 0 };
        D2D1_RECT_U from = { 20, 20, 28, 28 };
        hr = ID2D1Bitmap_CopyFromRenderTarget(cb, &at0, rt, &from);
        ok(hr == S_OK, "CopyFromRenderTarget: %#lx", hr);
        D2D1_RECT_U toobig = { 0, 0, 64, 64 };
        hr = ID2D1Bitmap_CopyFromRenderTarget(cb, &at0, rt, &toobig);
        ok(hr == E_INVALIDARG, "CopyFromRenderTarget too big: %#lx", hr);
        ID2D1Bitmap_Release(cb);
        ID2D1SolidColorBrush_Release(bb);
        ID2D1BitmapRenderTarget_Release(brt);
    }
    ID2D1SolidColorBrush_Release(g);
    ID2D1RenderTarget_Release(rt);
    ID3D11Texture2D_Release(tex);
}

/* D2D1.1: a device context on the application's device keeps the application's D3D11 state */
static void test_device_context(void)
{
    HMODULE d2d = GetModuleHandleA("d2d1.dll");
    HRESULT (WINAPI *create_device)(IDXGIDevice *, const D2D1_CREATION_PROPERTIES *, ID2D1Device **) = (void *)GetProcAddress(d2d, "D2D1CreateDevice");
    HRESULT (WINAPI *create_dc)(IDXGISurface *, const D2D1_CREATION_PROPERTIES *, ID2D1DeviceContext **) = (void *)GetProcAddress(d2d, "D2D1CreateDeviceContext");
    ok(create_device && create_dc, "D2D1CreateDevice/DeviceContext exports");
    if (!create_device || !create_dc) return;
    IDXGIDevice *xd = NULL;
    ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&xd);
    ID2D1Device *d2 = NULL;
    HRESULT hr = create_device(NULL, NULL, &d2);
    ok(hr == E_INVALIDARG && !d2, "D2D1CreateDevice(NULL): %#lx", hr);
    hr = create_device(xd, NULL, &d2);
    ok(hr == S_OK && d2, "D2D1CreateDevice: %#lx", hr);
    IDXGIDevice_Release(xd);
    if (!d2) return;
    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Device_CreateDeviceContext(d2, 5, &dc);
    ok(hr == E_INVALIDARG, "bad options: %#lx", hr);
    hr = ID2D1Device_CreateDeviceContext(d2, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    ok(hr == S_OK && dc, "CreateDeviceContext: %#lx", hr);
    ID3D11Texture2D *tex = make_texture(D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, DXGI_FORMAT_B8G8R8A8_UNORM);
    IDXGISurface *surf = NULL;
    ID3D11Texture2D_QueryInterface(tex, &IID_IDXGISurface, (void **)&surf);
    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
    ID2D1Bitmap1 *target = NULL;
    hr = ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, surf, &bp, &target);
    ok(hr == S_OK && target, "CreateBitmapFromDxgiSurface: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    ID2D1Image *got = NULL;
    ID2D1DeviceContext_GetTarget(dc, &got);
    ok(got == (ID2D1Image *)target, "GetTarget");
    if (got) ID2D1Image_Release(got);

    /* the application's viewport survives Direct2D's drawing */
    D3D11_VIEWPORT vp = { 1, 2, 7, 9, 0, 1 }, after = { 0 };
    UINT nvp = 1;
    ID3D11DeviceContext_RSSetViewports(ctx, 1, &vp);
    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;
    ID2D1SolidColorBrush *blue = solid(rt, 0, 0, 1, 1);
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    clear(rt, 0, 1, 0, 1);
    D2D1_RECT_F r = { 8, 8, 16, 16 };
    ID2D1RenderTarget_FillRectangle(rt, &r, (ID2D1Brush *)blue);
    ID2D1DeviceContext_SetPrimitiveBlend(dc, D2D1_PRIMITIVE_BLEND_COPY);
    ok(ID2D1DeviceContext_GetPrimitiveBlend(dc) == D2D1_PRIMITIVE_BLEND_COPY, "GetPrimitiveBlend");
    ID2D1SolidColorBrush_SetOpacity(blue, 0.5f);
    D2D1_RECT_F r2 = { 32, 32, 40, 40 };
    ID2D1RenderTarget_FillRectangle(rt, &r2, (ID2D1Brush *)blue);   /* COPY: replaces, no blending */
    ID2D1DeviceContext_SetPrimitiveBlend(dc, D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
    hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    ok(hr == S_OK, "device context EndDraw: %#lx", hr);
    ID3D11DeviceContext_RSGetViewports(ctx, &nvp, &after);
    ok(nvp == 1 && after.TopLeftX == 1 && after.Width == 7 && after.Height == 9, "application viewport kept: %u %f %f", nvp, after.TopLeftX, after.Width);
    readback(tex);
    ok_px(4, 4, 0xff00ff00, 2);
    ok_px(12, 12, 0xff0000ff, 2);
    ok_px(36, 36, 0x80000080, 3);

    /* a CPU-readable bitmap: a copy of the target, mapped */
    D2D1_BITMAP_PROPERTIES1 rp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, D2D1_BITMAP_OPTIONS_CPU_READ, NULL };
    D2D1_SIZE_U sz = { 64, 64 };
    ID2D1Bitmap1 *cpu = NULL;
    hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &rp, &cpu);
    ok(hr == E_INVALIDARG && !cpu, "CPU_READ without CANNOT_DRAW: %#lx", hr);
    rp.bitmapOptions = D2D1_BITMAP_OPTIONS_CPU_READ | D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
    hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &rp, &cpu);
    ok(hr == S_OK && cpu, "CPU_READ bitmap: %#lx", hr);
    if (cpu) {
        hr = ID2D1Bitmap_CopyFromBitmap(AS_BMP(cpu), NULL, (ID2D1Bitmap *)target, NULL);
        ok(hr == S_OK, "CopyFromBitmap: %#lx", hr);
        D2D1_MAPPED_RECT m = { 0 };
        hr = ID2D1Bitmap1_Map(cpu, D2D1_MAP_OPTIONS_WRITE, &m);
        ok(hr == E_INVALIDARG, "Map for writing: %#lx", hr);
        hr = ID2D1Bitmap1_Map(cpu, D2D1_MAP_OPTIONS_READ, &m);
        ok(hr == S_OK && m.bits && m.pitch >= 256, "Map: %#lx", hr);
        if (SUCCEEDED(hr)) {
            DWORD v = *(DWORD *)(m.bits + 12 * m.pitch + 12 * 4);
            ok(near_color(v, 0xff0000ff, 2), "mapped pixel %08lx", (unsigned long)v);
            ok(ID2D1Bitmap1_Unmap(cpu) == S_OK, "Unmap");
        }
        ok(ID2D1Bitmap1_Unmap(cpu) == D2DERR_WRONG_STATE, "Unmap twice");
        REL(cpu);
    }
    /* no target: drawing fails at EndDraw */
    ID2D1DeviceContext_SetTarget(dc, NULL);
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    clear(rt, 0, 0, 0, 1);
    hr = ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL);
    ok(hr == D2DERR_WRONG_STATE, "drawing without a target: %#lx", hr);

    ID2D1SolidColorBrush_Release(blue);
    REL(target);
    REL(dc);
    REL(d2);

    /* D2D1CreateDeviceContext: straight onto a surface */
    hr = create_dc(surf, NULL, &dc);
    ok(hr == S_OK && dc, "D2D1CreateDeviceContext: %#lx", hr);
    if (dc) {
        ID2D1RenderTarget_BeginDraw(AS_RT(dc));
        clear((ID2D1RenderTarget *)dc, 1, 0, 1, 1);
        ok(ID2D1RenderTarget_EndDraw(AS_RT(dc), NULL, NULL) == S_OK, "EndDraw");
        readback(tex);
        ok_px(30, 30, 0xffff00ff, 2);
        REL(dc);
    }
    IDXGISurface_Release(surf);
    ID3D11Texture2D_Release(tex);
}

/* ---- command lists ---- */
/* mingw has no C declarations for these: methods by vtable slot, and a sink of our own */
#define VT(o, slot, ...) ((HRESULT (WINAPI *)(void *, ##__VA_ARGS__))(*(void ***)(o))[slot])
#define LIST_STREAM(l, sink) VT(l, 4, void *)(l, sink)
#define LIST_CLOSE(l) VT(l, 5)(l)
struct sink;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(struct sink *, REFIID, void **);
    ULONG (WINAPI *AddRef)(struct sink *);
    ULONG (WINAPI *Release)(struct sink *);
    HRESULT (WINAPI *BeginDraw)(struct sink *);
    HRESULT (WINAPI *EndDraw)(struct sink *);
    HRESULT (WINAPI *SetAntialiasMode)(struct sink *, UINT32);
    HRESULT (WINAPI *SetTags)(struct sink *, D2D1_TAG, D2D1_TAG);
    HRESULT (WINAPI *SetTextAntialiasMode)(struct sink *, UINT32);
    HRESULT (WINAPI *SetTextRenderingParams)(struct sink *, void *);
    HRESULT (WINAPI *SetTransform)(struct sink *, const D2D1_MATRIX_3X2_F *);
    HRESULT (WINAPI *SetPrimitiveBlend)(struct sink *, UINT32);
    HRESULT (WINAPI *SetUnitMode)(struct sink *, UINT32);
    HRESULT (WINAPI *Clear)(struct sink *, const D2D1_COLOR_F *);
    HRESULT (WINAPI *DrawGlyphRun)(struct sink *, D2D1_POINT_2F, const DWRITE_GLYPH_RUN *, const DWRITE_GLYPH_RUN_DESCRIPTION *, ID2D1Brush *, UINT32);
    HRESULT (WINAPI *DrawLine)(struct sink *, D2D1_POINT_2F, D2D1_POINT_2F, ID2D1Brush *, FLOAT, ID2D1StrokeStyle *);
    HRESULT (WINAPI *DrawGeometry)(struct sink *, ID2D1Geometry *, ID2D1Brush *, FLOAT, ID2D1StrokeStyle *);
    HRESULT (WINAPI *DrawRectangle)(struct sink *, const D2D1_RECT_F *, ID2D1Brush *, FLOAT, ID2D1StrokeStyle *);
    HRESULT (WINAPI *DrawBitmap)(struct sink *, ID2D1Bitmap *, const D2D1_RECT_F *, FLOAT, UINT32, const D2D1_RECT_F *, const FLOAT *);
    HRESULT (WINAPI *DrawImage)(struct sink *, ID2D1Image *, const D2D1_POINT_2F *, const D2D1_RECT_F *, UINT32, UINT32);
    HRESULT (WINAPI *DrawGdiMetafile)(struct sink *, void *, const D2D1_POINT_2F *);
    HRESULT (WINAPI *FillMesh)(struct sink *, void *, ID2D1Brush *);
    HRESULT (WINAPI *FillOpacityMask)(struct sink *, ID2D1Bitmap *, ID2D1Brush *, const D2D1_RECT_F *, const D2D1_RECT_F *);
    HRESULT (WINAPI *FillGeometry)(struct sink *, ID2D1Geometry *, ID2D1Brush *, ID2D1Brush *);
    HRESULT (WINAPI *FillRectangle)(struct sink *, const D2D1_RECT_F *, ID2D1Brush *);
    HRESULT (WINAPI *PushAxisAlignedClip)(struct sink *, const D2D1_RECT_F *, UINT32);
    HRESULT (WINAPI *PushLayer)(struct sink *, const D2D1_LAYER_PARAMETERS1 *, ID2D1Layer *);
    HRESULT (WINAPI *PopAxisAlignedClip)(struct sink *);
    HRESULT (WINAPI *PopLayer)(struct sink *);
    HRESULT (WINAPI *SetPrimitiveBlend1)(struct sink *, UINT32);
    HRESULT (WINAPI *DrawInk)(struct sink *, void *, ID2D1Brush *, void *);
    HRESULT (WINAPI *DrawGradientMesh)(struct sink *, void *);
    HRESULT (WINAPI *DrawGdiMetafile1)(struct sink *, void *, const D2D1_RECT_F *, const D2D1_RECT_F *);
    HRESULT (WINAPI *DrawSpriteBatch)(struct sink *, void *, UINT32, UINT32, ID2D1Bitmap *, UINT32, UINT32);
    HRESULT (WINAPI *SetPrimitiveBlend2)(struct sink *, UINT32);
} sink_vtbl;
/* log: a letter per call; the letter `fail` makes that call fail */
struct sink { const sink_vtbl *vt; LONG refs; int version; char log[256]; char fail; D2D1_MATRIX_3X2_F xf; D2D1_COLOR_F color; D2D1_TAG tags[2];
              UINT32 glyphs, chars, blends[4]; UINT16 first_glyph; WCHAR text[8]; D2D1_RECT_F layer; FLOAT layer_op; int layer_brush; UINT32 image_mode; };
DEFINE_GUID(IID_Sink0, 0x54d7898a, 0xa061, 0x40a7, 0xbe, 0xc7, 0xe4, 0x65, 0xbc, 0xba, 0x2c, 0x4f);
DEFINE_GUID(IID_Sink1, 0x9eb767fd, 0x4269, 0x4467, 0xb8, 0xc2, 0xeb, 0x30, 0xcb, 0x30, 0x57, 0x43);
DEFINE_GUID(IID_Sink4, 0xc78a6519, 0x40d6, 0x4218, 0xb2, 0xde, 0xbe, 0xee, 0xb7, 0x44, 0xbb, 0x3e);
static HRESULT note(struct sink *s, char c)
{
    size_t n = strlen(s->log);
    if (n + 1 < sizeof s->log) { s->log[n] = c; s->log[n + 1] = 0; }
    return s->fail == c ? E_ABORT : S_OK;
}
static HRESULT WINAPI k_qi(struct sink *s, REFIID iid, void **out)
{
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_Sink0) || (s->version >= 1 && IsEqualGUID(iid, &IID_Sink1)) || (s->version >= 4 && IsEqualGUID(iid, &IID_Sink4))) {
        s->refs++; *out = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI k_addref(struct sink *s) { return ++s->refs; }
static ULONG WINAPI k_release(struct sink *s) { return --s->refs; }
static HRESULT WINAPI k_begin(struct sink *s) { return note(s, '('); }
static HRESULT WINAPI k_end(struct sink *s) { return note(s, ')'); }
static HRESULT WINAPI k_aa(struct sink *s, UINT32 m) { return note(s, 'a'); }
static HRESULT WINAPI k_tags(struct sink *s, D2D1_TAG a, D2D1_TAG b) { s->tags[0] = a; s->tags[1] = b; return note(s, 't'); }
static HRESULT WINAPI k_taa(struct sink *s, UINT32 m) { return note(s, 'x'); }
static HRESULT WINAPI k_params(struct sink *s, void *p) { return note(s, 'p'); }
static HRESULT WINAPI k_xf(struct sink *s, const D2D1_MATRIX_3X2_F *m) { s->xf = *m; return note(s, 'm'); }
static HRESULT WINAPI k_blend(struct sink *s, UINT32 b) { s->blends[0] = b; return note(s, 'b'); }
static HRESULT WINAPI k_unit(struct sink *s, UINT32 u) { return note(s, 'u'); }
static HRESULT WINAPI k_clear(struct sink *s, const D2D1_COLOR_F *c) { s->color = *c; return note(s, 'C'); }
static HRESULT WINAPI k_glyphs(struct sink *s, D2D1_POINT_2F o, const DWRITE_GLYPH_RUN *r, const DWRITE_GLYPH_RUN_DESCRIPTION *d, ID2D1Brush *b, UINT32 m)
{
    s->glyphs = r->glyphCount;
    s->first_glyph = r->glyphIndices[0];
    if (d) { s->chars = d->stringLength; memcpy(s->text, d->string, min(d->stringLength, 7) * 2); }
    return note(s, 'G');
}
static HRESULT WINAPI k_line(struct sink *s, D2D1_POINT_2F a, D2D1_POINT_2F b, ID2D1Brush *br, FLOAT w, ID2D1StrokeStyle *st) { if (!s->fail) ok(a.x == 1 && b.y == 4 && w == 2, "line arguments"); return note(s, 'L'); }
static HRESULT WINAPI k_geom(struct sink *s, ID2D1Geometry *g, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *st) { return note(s, 'g'); }
static HRESULT WINAPI k_rect(struct sink *s, const D2D1_RECT_F *r, ID2D1Brush *b, FLOAT w, ID2D1StrokeStyle *st) { return note(s, 'r'); }
static HRESULT WINAPI k_bitmap(struct sink *s, ID2D1Bitmap *b, const D2D1_RECT_F *d, FLOAT o, UINT32 i, const D2D1_RECT_F *src, const FLOAT *p) { if (!s->fail) ok(!d && src && src->right == 1 && !p && o == 0.25f, "bitmap arguments"); return note(s, 'B'); }
static HRESULT WINAPI k_image(struct sink *s, ID2D1Image *i, const D2D1_POINT_2F *o, const D2D1_RECT_F *r, UINT32 in, UINT32 c) { s->image_mode = c; return note(s, 'I'); }
static HRESULT WINAPI k_meta(struct sink *s, void *m, const D2D1_POINT_2F *o) { return note(s, '?'); }
static HRESULT WINAPI k_mesh(struct sink *s, void *m, ID2D1Brush *b) { return note(s, 'W'); }
static HRESULT WINAPI k_mask(struct sink *s, ID2D1Bitmap *m, ID2D1Brush *b, const D2D1_RECT_F *d, const D2D1_RECT_F *src) { return note(s, 'M'); }
static HRESULT WINAPI k_fgeom(struct sink *s, ID2D1Geometry *g, ID2D1Brush *b, ID2D1Brush *o) { return note(s, o ? 'O' : 'F'); }
static void (*on_fill)(ID2D1Brush *b);   /* does something to the brushes a sink gets */
static HRESULT WINAPI k_frect(struct sink *s, const D2D1_RECT_F *r, ID2D1Brush *b) { if (on_fill) { on_fill(b); return note(s, 'R'); } ((color_fn)((ID2D1SolidColorBrush *)b)->lpVtbl->GetColor)(b, &s->color); return note(s, 'R'); }
static HRESULT WINAPI k_pclip(struct sink *s, const D2D1_RECT_F *r, UINT32 a) { return note(s, '['); }
static HRESULT WINAPI k_player(struct sink *s, const D2D1_LAYER_PARAMETERS1 *p, ID2D1Layer *l) { s->layer = p->contentBounds; s->layer_op = p->opacity; s->layer_brush = p->opacityBrush != NULL; return note(s, '{'); }
static HRESULT WINAPI k_oclip(struct sink *s) { return note(s, ']'); }
static HRESULT WINAPI k_olayer(struct sink *s) { return note(s, '}'); }
static HRESULT WINAPI k_blend1(struct sink *s, UINT32 b) { s->blends[1] = b; return note(s, '1'); }
static HRESULT WINAPI k_ink(struct sink *s, void *i, ID2D1Brush *b, void *st) { return note(s, '?'); }
static HRESULT WINAPI k_gmesh(struct sink *s, void *m) { return note(s, '?'); }
static HRESULT WINAPI k_meta1(struct sink *s, void *m, const D2D1_RECT_F *d, const D2D1_RECT_F *r) { return note(s, '?'); }
static HRESULT WINAPI k_sprites(struct sink *s, void *b, UINT32 a, UINT32 n, ID2D1Bitmap *bm, UINT32 i, UINT32 o) { return note(s, '?'); }
static HRESULT WINAPI k_blend2(struct sink *s, UINT32 b) { s->blends[2] = b; return note(s, '2'); }
static const sink_vtbl k_vt = { k_qi, k_addref, k_release, k_begin, k_end, k_aa, k_tags, k_taa, k_params, k_xf, k_blend, k_unit, k_clear, k_glyphs, k_line, k_geom, k_rect,
    k_bitmap, k_image, k_meta, k_mesh, k_mask, k_fgeom, k_frect, k_pclip, k_player, k_oclip, k_olayer, k_blend1, k_ink, k_gmesh, k_meta1, k_sprites, k_blend2 };
static HRESULT stream(void *list, struct sink *s, int version, char fail)
{
    memset(s, 0, sizeof *s);
    s->vt = &k_vt; s->refs = 1; s->version = version; s->fail = fail;
    HRESULT hr = LIST_STREAM(list, s);
    ok(s->refs == 1, "the sink has %ld references after Stream", s->refs);
    return hr;
}

/* a context on dev that draws into a 64x64 texture */
static ID2D1DeviceContext *make_dc(ID3D11Texture2D **tex, ID2D1Bitmap1 **target)
{
    IDXGIDevice *xd = NULL;
    IDXGISurface *surf = NULL;
    ID2D1Device *d2 = NULL;
    ID2D1DeviceContext *dc = NULL;
    ID2D1Factory1 *f1 = NULL;
    ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&xd);
    ID2D1Factory_QueryInterface(factory, &IID_ID2D1Factory1, (void **)&f1);
    HRESULT hr = ID2D1Factory1_CreateDevice(f1, xd, &d2);
    ok(hr == S_OK, "CreateDevice: %#lx", hr);
    hr = ID2D1Device_CreateDeviceContext(d2, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    ok(hr == S_OK, "CreateDeviceContext: %#lx", hr);
    *tex = make_texture(D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, DXGI_FORMAT_B8G8R8A8_UNORM);
    ID3D11Texture2D_QueryInterface(*tex, &IID_IDXGISurface, (void **)&surf);
    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
    hr = ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, surf, &bp, target);
    ok(hr == S_OK, "CreateBitmapFromDxgiSurface: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)*target);
    IDXGISurface_Release(surf); IDXGIDevice_Release(xd); ID2D1Factory1_Release(f1); REL(d2);
    return dc;
}
static ID2D1Image *list_begin(ID2D1DeviceContext *dc)
{
    ID2D1Image *l = NULL;
    HRESULT hr = ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&l);
    ok(hr == S_OK && l, "CreateCommandList: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, l);
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    return l;
}
static void list_end(ID2D1DeviceContext *dc, ID2D1Image *l, ID2D1Bitmap1 *target)
{
    HRESULT hr = end(AS_RT(dc));
    ok(hr == S_OK, "EndDraw of a recording: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    hr = LIST_CLOSE(l);
    ok(hr == S_OK, "Close: %#lx", hr);
}
static HRESULT draw_image(ID2D1DeviceContext *dc, ID2D1Image *img, const D2D1_POINT_2F *o, const D2D1_RECT_F *r, UINT32 mode, const D2D1_MATRIX_3X2_F *m, float bg_r, float bg_a)
{
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    ID2D1RenderTarget_SetTransform(AS_RT(dc), &identity);
    clear(AS_RT(dc), bg_r, 0, 0, bg_a);
    if (m) ID2D1RenderTarget_SetTransform(AS_RT(dc), m);
    ID2D1DeviceContext_DrawImage(dc, img, o, r, D2D1_INTERPOLATION_MODE_LINEAR, mode);
    D2D1_MATRIX_3X2_F now;
    ID2D1RenderTarget_GetTransform(AS_RT(dc), &now);
    ok(!memcmp(&now, m ? m : &identity, sizeof now), "DrawImage keeps the context's transform");
    ID2D1RenderTarget_SetTransform(AS_RT(dc), &identity);
    return end(AS_RT(dc));
}

static ID2D1Mesh *triangle_mesh(ID2D1RenderTarget *rt, const D2D1_TRIANGLE *t, UINT32 n)
{
    ID2D1Mesh *m = NULL;
    ID2D1TessellationSink *s = NULL;
    HRESULT hr = rt->lpVtbl->CreateMesh(rt, &m);
    ok(hr == S_OK && m, "CreateMesh: %#lx", hr);
    m->lpVtbl->Open(m, &s);
    s->lpVtbl->AddTriangles(s, t, n);
    hr = s->lpVtbl->Close(s);
    ok(hr == S_OK, "mesh: %#lx", hr);
    IUnknown_Release((IUnknown *)s);
    return m;
}
/* one of every drawing call a list records */
static void list_scene(ID2D1DeviceContext *dc, ID2D1Bitmap *bmp, IDWriteTextLayout *text)
{
    ID2D1RenderTarget *rt = AS_RT(dc);
    ID2D1SolidColorBrush *red = solid(rt, 1, 0, 0, 1), *blue = solid(rt, 0, 0, 1, 0.5f);
    ID2D1BitmapBrush *bb = NULL;
    ID2D1RectangleGeometry *g = NULL;
    D2D1_RECT_F a = { 2, 2, 20, 20 }, b = { 30, 4, 50, 18.5f }, c = { 24, 24, 40, 40 }, d = { 44, 24, 60, 40 };
    D2D1_ELLIPSE el = { { 12, 32 }, 8, 6 };
    D2D1_ROUNDED_RECT rr = { { 4, 42, 24, 60 }, 5, 5 };
    D2D1_POINT_2F p0 = { 28, 60 }, p1 = { 60, 44 }, at0 = { 2, 2 };
    ID2D1RenderTarget_FillRectangle(rt, &a, (ID2D1Brush *)red);
    ID2D1RenderTarget_DrawRectangle(rt, &a, (ID2D1Brush *)blue, 3, NULL);
    ID2D1RenderTarget_DrawBitmap(rt, bmp, &b, 0.75f, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, NULL);
    ID2D1RenderTarget_FillEllipse(rt, &el, (ID2D1Brush *)blue);
    ID2D1RenderTarget_DrawEllipse(rt, &el, (ID2D1Brush *)red, 1, NULL);
    ID2D1RenderTarget_FillRoundedRectangle(rt, &rr, (ID2D1Brush *)red);
    ID2D1RenderTarget_DrawRoundedRectangle(rt, &rr, (ID2D1Brush *)blue, 2, NULL);
    ID2D1RenderTarget_DrawLine(rt, p0, p1, (ID2D1Brush *)red, 3, NULL);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
    ID2D1RenderTarget_FillOpacityMask(rt, bmp, (ID2D1Brush *)red, D2D1_OPACITY_MASK_CONTENT_GRAPHICS, &c, NULL);
    /* the two overlap: blended twice there */
    static const D2D1_TRIANGLE tri[2] = { { { 44, 2 }, { 62, 2 }, { 62, 22 } }, { { 48, 2 }, { 62, 2 }, { 48, 22 } } };
    ID2D1Mesh *mesh = triangle_mesh(rt, tri, 2);
    rt->lpVtbl->FillMesh(rt, mesh, (ID2D1Brush *)blue);
    IUnknown_Release((IUnknown *)mesh);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    RT_BMB(rt, bmp, NULL, NULL, &bb);
    ID2D1Factory_CreateRectangleGeometry(factory, &d, &g);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)g, (ID2D1Brush *)bb, (ID2D1Brush *)blue);
    D2D1_LAYER_PARAMETERS lp = { { 0, 0, 64, 64 }, (ID2D1Geometry *)g, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, identity, 0.5f, NULL, D2D1_LAYER_OPTIONS_NONE };
    ID2D1RenderTarget_PushLayer(rt, &lp, NULL);
    ID2D1RenderTarget_DrawLine(rt, p1, at0, (ID2D1Brush *)red, 6, NULL);
    ID2D1RenderTarget_PopLayer(rt);
    if (text) ID2D1RenderTarget_DrawTextLayout(rt, at0, text, (ID2D1Brush *)blue, D2D1_DRAW_TEXT_OPTIONS_NONE);
    ID2D1RectangleGeometry_Release(g);
    REL(bb); REL(red); REL(blue);
}
static void test_list_scene(void)
{
    static DWORD direct[64 * 64];
    ID3D11Texture2D *tex;
    ID2D1Bitmap1 *target = NULL;
    ID2D1DeviceContext *dc = make_dc(&tex, &target);
    ID2D1RenderTarget *rt = AS_RT(dc);
    DWORD bits[4] = { 0xffff0000, 0x80008000, 0xff0000ff, 0x40404040 };
    ID2D1Bitmap *bmp = bitmap(rt, 2, 2, bits);
    IDWriteFactory *dw = NULL;
    IDWriteTextFormat *fmt = NULL;
    IDWriteTextLayout *text = NULL;
    IDWriteFontFace *face = font_face(&dw);
    if (face && SUCCEEDED(IDWriteFactory_CreateTextFormat(dw, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 24, L"en-us", &fmt))) {
        IDWriteFactory_CreateTextLayout(dw, L"Hg", 2, fmt, 60, 60, &text);
        DWRITE_TEXT_RANGE all = { 0, 2 };
        if (text) IDWriteTextLayout_SetUnderline(text, TRUE, all);
    }
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 1, 0, 0, 0.5f);
    list_scene(dc, bmp, text);
    HRESULT hr = end(rt);
    ok(hr == S_OK, "the scene: %#lx", hr);
    readback(tex);
    for (int i = 0; i < 64 * 64; i++) direct[i] = at(i % 64, i / 64);
    ID2D1Image *l = list_begin(dc);
    list_scene(dc, bmp, text);
    list_end(dc, l, target);
    struct sink sk;
    if (text) {
        hr = stream(l, &sk, 4, 'G');
        ok(hr == E_ABORT && sk.glyphs == 2 && sk.chars == 2 && sk.text[0] == 'H', "text of a layout: %#lx, %u glyphs, %u characters", hr, sk.glyphs, sk.chars);
    }
    hr = draw_image(dc, l, NULL, NULL, 0, NULL, 1, 0.5f);
    ok(hr == S_OK, "the scene from a list: %#lx", hr);
    readback(tex);
    int differ = 0, first = -1;
    for (int i = 0; i < 64 * 64; i++) {
        /* the ellipse and the rounded rectangle are geometries in a list: the edge pixels of stroked masks differ from the shader's shapes */
        int x = i % 64, y = i / 64, tol = x < 26 && y > 24 ? 48 : 1;
        if (!near_color(at(x, y), direct[i], tol) && !differ++) first = i;
    }
    ok(!differ, "%d pixels differ from drawing it directly, first (%d,%d): %08lx, directly %08lx", differ, first % 64, first / 64,
       (unsigned long)at(first % 64, first / 64), (unsigned long)direct[first < 0 ? 0 : first]);
    ok(ID2D1Image_Release(l) == 0, "list freed");
    ok(ID2D1Bitmap_Release(bmp) == 0, "bitmap freed");
    if (text) IDWriteTextLayout_Release(text);
    if (fmt) IDWriteTextFormat_Release(fmt);
    if (face) IDWriteFontFace_Release(face);
    if (dw) IDWriteFactory_Release(dw);
    REL(target); REL(dc);
    ID3D11Texture2D_Release(tex);
}
static void test_command_list(void)
{
    ID3D11Texture2D *tex;
    ID2D1Bitmap1 *target = NULL;
    ID2D1DeviceContext *dc = make_dc(&tex, &target);
    ID2D1RenderTarget *rt = AS_RT(dc);
    struct sink sk;
    HRESULT hr;

    /* the target, and what the list keeps */
    ID2D1Image *l = list_begin(dc), *got = NULL;
    D2D1_SIZE_U ps = rt_pixel_size(rt);
    D2D1_PIXEL_FORMAT pf = rt_format(rt);
    ok(!ps.width && !ps.height && pf.format == DXGI_FORMAT_UNKNOWN && pf.alphaMode == D2D1_ALPHA_MODE_UNKNOWN, "a list as the target: %ux%u format %u", ps.width, ps.height, pf.format);
    ID2D1DeviceContext_GetTarget(dc, &got);
    ok(got == l, "GetTarget: the list");
    if (got) ID2D1Image_Release(got);
    DWORD bits[4] = { 0xffff0000, 0xff00ff00, 0xff0000ff, 0xffffffff };
    ID2D1Bitmap *bmp = bitmap(rt, 2, 2, bits);
    D2D1_RECT_F one = { 0, 0, 1, 1 }, eight = { 0, 0, 8, 8 };
    ID2D1RenderTarget_DrawBitmap(rt, bmp, NULL, 0.25f, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, &one);
    ULONG rc = ID2D1Bitmap_Release(bmp);
    ok(rc == 1, "bitmap references in the list: %lu", rc);
    ID2D1SolidColorBrush *br = solid(rt, 1, 0, 0, 1);
    ID2D1RenderTarget_SetTags(rt, 0x100000005ull, 6);
    ID2D1RenderTarget_FillRectangle(rt, &eight, (ID2D1Brush *)br);
    D2D1_COLOR_F blue = { 0, 0, 1, 1 };
    ID2D1SolidColorBrush_SetColor(br, &blue);   /* the list has a copy of the red one */
    D2D1_ELLIPSE el = { { 20, 20 }, 4, 4 };
    ID2D1RenderTarget_FillEllipse(rt, &el, (ID2D1Brush *)br);
    ID2D1RenderTarget_DrawEllipse(rt, &el, (ID2D1Brush *)br, 1, NULL);
    ID2D1RectangleGeometry *rg = NULL;
    ID2D1Factory_CreateRectangleGeometry(factory, &eight, &rg);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)rg, (ID2D1Brush *)br, NULL);
    rc = ID2D1RectangleGeometry_Release(rg);
    ok(rc == 1, "geometry references in the list: %lu", rc);
    D2D1_STROKE_STYLE_PROPERTIES sp = { 0, 0, 0, 0, 10, D2D1_DASH_STYLE_DASH, 0 };
    ID2D1StrokeStyle *st = NULL;
    ID2D1Factory_CreateStrokeStyle(factory, &sp, NULL, 0, &st);
    D2D1_POINT_2F p0 = { 1, 2 }, p1 = { 3, 4 };
    ID2D1RenderTarget_DrawLine(rt, p0, p1, (ID2D1Brush *)br, 2, st);
    rc = ID2D1StrokeStyle_Release(st);
    ok(rc == 1, "stroke style references in the list: %lu", rc);
    D2D1_MATRIX_3X2_F shift = { 1, 0, 0, 1, 4, 5 };
    ID2D1RenderTarget_SetTransform(rt, &shift);
    ID2D1RenderTarget_DrawRectangle(rt, &eight, (ID2D1Brush *)br, 1, NULL);
    ID2D1RenderTarget_PushAxisAlignedClip(rt, &eight, D2D1_ANTIALIAS_MODE_ALIASED);
    D2D1_LAYER_PARAMETERS lp = { { 1, 2, 3, 4 }, NULL, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, identity, 0.5f, (ID2D1Brush *)br, D2D1_LAYER_OPTIONS_NONE };
    ID2D1RenderTarget_PushLayer(rt, &lp, NULL);
    ID2D1RenderTarget_PopLayer(rt);
    ID2D1RenderTarget_PopAxisAlignedClip(rt);
    IDWriteFactory *dw = NULL;
    IDWriteFontFace *face = font_face(&dw);
    UINT16 gi[2] = { 0, 0 };
    if (face) {
        UINT32 cp[2] = { 'A', 'B' };
        WCHAR str[3] = L"AB";
        UINT16 map[2] = { 0, 1 };
        FLOAT adv[2] = { 10, 10 };
        IDWriteFontFace_GetGlyphIndices(face, cp, 2, gi);
        DWRITE_GLYPH_RUN run = { face, 16, 2, gi, adv, NULL, FALSE, 0 };
        DWRITE_GLYPH_RUN_DESCRIPTION rd = { L"en-us", str, 2, map, 0 };
        dc->lpVtbl->DrawGlyphRun(dc, p0, &run, &rd, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
        UINT16 keep0 = gi[0];
        gi[0] = 999; str[0] = 'Z';   /* the list has its own arrays */
        gi[1] = keep0;
    }
    ID2D1RenderTarget_SetTags(rt, 0, 0);
    ID2D1RenderTarget_SetTransform(rt, &identity);
    hr = stream(l, &sk, 4, 0);
    ok(hr == D2DERR_WRONG_STATE && !sk.log[0], "Stream of an open list: %#lx %s", hr, sk.log);
    /* closed while it is the target */
    hr = LIST_CLOSE(l);
    ok(hr == S_OK, "Close of the target: %#lx", hr);
    ID2D1DeviceContext_GetTarget(dc, &got);
    ok(!got, "the closed list is no target any more");
    if (got) ID2D1Image_Release(got);
    ok(LIST_CLOSE(l) == D2DERR_WRONG_STATE, "Close twice");
    hr = end(rt);
    ok(hr == S_OK, "EndDraw after Close: %#lx", hr);
    rc = ID2D1SolidColorBrush_Release(br);
    ok(rc == 0, "brush references in the list: %lu", rc);

    hr = stream(l, &sk, 4, 0);
    ok(hr == S_OK, "Stream: %#lx", hr);
    ok(!strcmp(sk.log, face ? "(abuxtmBtRFgFLmr[{}]G)" : "(abuxtmBtRFgFLmr[{}])"), "the calls: %s", sk.log);
    ok(sk.color.r == 1 && sk.color.b == 0, "the brush as it was when recorded: %f %f", sk.color.r, sk.color.b);
    ok(sk.tags[0] == 0x100000005ull && sk.tags[1] == 6 && sk.xf._31 == 4 && sk.xf._32 == 5, "tags and transform");
    ok(sk.layer.left == 1 && sk.layer.bottom == 4 && sk.layer_op == 0.5f && sk.layer_brush, "layer parameters");
    if (face) {
        ok(sk.glyphs == 2 && sk.first_glyph == gi[1] && sk.chars == 2 && sk.text[0] == 'A' && sk.text[1] == 'B', "glyph run: %u %u %u", sk.glyphs, sk.first_glyph, sk.chars);
        IDWriteFontFace_Release(face);
    }
    if (dw) IDWriteFactory_Release(dw);
    /* a failing sink ends it */
    hr = stream(l, &sk, 4, 'R');
    ok(hr == E_ABORT && !strcmp(sk.log, "(abuxtmBtR"), "failing sink: %#lx %s", hr, sk.log);
    hr = stream(l, &sk, 4, '(');
    ok(hr == E_ABORT && !strcmp(sk.log, "("), "BeginDraw failed: %#lx %s", hr, sk.log);
    hr = stream(l, &sk, 4, ')');
    ok(hr == E_ABORT, "EndDraw failed: %#lx", hr);
    ok(LIST_STREAM(l, NULL) == E_INVALIDARG, "Stream(NULL)");
    ID2D1DeviceContext_SetTarget(dc, l);   /* closed: no target */
    ID2D1DeviceContext_GetTarget(dc, &got);
    ok(!got, "a closed list as the target");
    if (got) ID2D1Image_Release(got);
    IUnknown *unk = NULL;
    ok(IUnknown_QueryInterface((IUnknown *)l, &IID_ID2D1CommandList, (void **)&unk) == S_OK && unk == (IUnknown *)l, "QueryInterface ID2D1CommandList");
    if (unk) IUnknown_Release(unk);
    ok(IUnknown_QueryInterface((IUnknown *)l, &IID_ID2D1Bitmap, (void **)&unk) == E_NOINTERFACE && !unk, "a list is no bitmap");
    rc = ID2D1Image_Release(l);
    ok(rc == 0, "list references: %lu", rc);

    /* blend modes of later sink versions */
    l = list_begin(dc);
    br = solid(rt, 0, 1, 0, 1);
    D2D1_PRIMITIVE_BLEND order[4] = { D2D1_PRIMITIVE_BLEND_COPY, D2D1_PRIMITIVE_BLEND_MIN, D2D1_PRIMITIVE_BLEND_ADD, 4 /* MAX */ };
    for (int i = 0; i < 4; i++) {
        ID2D1DeviceContext_SetPrimitiveBlend(dc, order[i]);
        ID2D1RenderTarget_FillRectangle(rt, &eight, (ID2D1Brush *)br);
    }
    ID2D1DeviceContext_SetPrimitiveBlend(dc, D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
    list_end(dc, l, target);
    stream(l, &sk, 4, 0);
    ok(!strcmp(sk.log, "(abuxtmR1R1R2R)") && sk.blends[0] == 1 && sk.blends[1] == 3 && sk.blends[2] == 4, "blend modes, sink 4: %s", sk.log);
    stream(l, &sk, 1, 0);
    ok(!strcmp(sk.log, "(abuxtmR1R1RbR)") && sk.blends[0] == 0, "blend modes, sink 1: %s", sk.log);
    stream(l, &sk, 0, 0);
    ok(!strcmp(sk.log, "(abuxtmRbRbRbR)") && sk.blends[0] == 0, "blend modes, sink 0: %s", sk.log);
    ID2D1Image_Release(l);

    /* drawn: the transparent Clear at the start leaves the target alone; offset, transform, clip, layer */
    ID2D1SolidColorBrush *blue_br = solid(rt, 0, 0, 1, 1), *half = solid(rt, 0, 0, 0, 0.5f);
    D2D1_RECT_F b1 = { 8, 8, 16, 16 }, clip = { 0, 0, 12, 64 }, all = { 0, 0, 64, 64 };
    D2D1_MATRIX_3X2_F twice = { 2, 0, 0, 2, 0, 0 };
    l = list_begin(dc);
    ID2D1RenderTarget_Clear(rt, NULL);
    ID2D1RenderTarget_PushAxisAlignedClip(rt, &clip, D2D1_ANTIALIAS_MODE_ALIASED);
    ID2D1RenderTarget_FillRectangle(rt, &b1, (ID2D1Brush *)br);
    ID2D1RenderTarget_PopAxisAlignedClip(rt);
    ID2D1RenderTarget_SetTransform(rt, &twice);
    D2D1_RECT_F b2 = { 10, 4, 12, 8 };
    ID2D1RenderTarget_FillRectangle(rt, &b2, (ID2D1Brush *)blue_br);   /* 20,8 - 24,16 */
    ID2D1RenderTarget_SetTransform(rt, &identity);
    list_end(dc, l, target);
    hr = draw_image(dc, l, NULL, NULL, 0, NULL, 1, 1);
    ok(hr == S_OK, "DrawImage of a list: %#lx", hr);
    readback(tex);
    ok_px(2, 2, 0xffff0000, 2);
    ok_px(10, 10, 0xff00ff00, 2);
    ok_px(14, 10, 0xffff0000, 2);   /* clipped in the list */
    ok_px(22, 10, 0xff0000ff, 2);
    ok_px(26, 10, 0xffff0000, 2);
    D2D1_POINT_2F off = { 20, 30 };
    D2D1_RECT_F part = { 10, 10, 22, 14 };
    hr = draw_image(dc, l, &off, &part, 0, NULL, 1, 1);
    ok(hr == S_OK, "DrawImage with an offset and a rectangle: %#lx", hr);
    readback(tex);
    ok_px(21, 31, 0xff00ff00, 2);   /* list 11,11 */
    ok_px(19, 31, 0xffff0000, 2);
    ok_px(21, 35, 0xffff0000, 2);   /* below the rectangle */
    ok_px(31, 31, 0xff0000ff, 2);   /* list 21,11 */
    ok_px(33, 31, 0xffff0000, 2);   /* right of the rectangle */
    D2D1_MATRIX_3X2_F turn = { 0, 1, -1, 0, 40, 0 };   /* (x, y) -> (40 - y, x) */
    hr = draw_image(dc, l, NULL, &part, 0, &turn, 1, 1);
    ok(hr == S_OK, "DrawImage turned: %#lx", hr);
    readback(tex);
    ok_px(38, 1, 0xff00ff00, 2);    /* list 11,11 is 1,1 of the image */
    ok_px(34, 1, 0xffff0000, 2);
    ok_px(38, 11, 0xff0000ff, 2);
    ok_px(38, 13, 0xffff0000, 2);
    /* turned, with modes that also change what is around the image: transparent there */
    for (int i = 0; i < 2; i++) {
        hr = draw_image(dc, l, NULL, &part, i ? 3 /* DESTINATION_IN */ : 10 /* SOURCE_COPY */, &turn, 1, 1);
        ok(hr == S_OK, "DrawImage turned, composite mode: %#lx", hr);
        readback(tex);
        ok_px(38, 1, i ? 0xffff0000 : 0xff00ff00, 2); ok_px(34, 1, 0, 2); ok_px(60, 60, 0, 2); ok_px(2, 2, 0, 2);
    }
    D2D1_RECT_F outside = { 500, 500, 510, 510 };
    D2D1_POINT_2F off_target = { 500, 0 };
    hr = draw_image(dc, l, &off_target, &outside, 10, &turn, 1, 1);
    ok(hr == S_OK, "SOURCE_COPY of nothing: %#lx", hr);
    readback(tex);
    ok_px(30, 30, 0, 2);
    D2D1_RECT_F lb = { 0 };
    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, l, &lb);
    ok(hr == S_OK && lb.left == 8 && lb.top == 8 && lb.right == 24 && lb.bottom == 16, "bounds of the list: %#lx %f %f %f %f", hr, lb.left, lb.top, lb.right, lb.bottom);
    ID2D1RenderTarget_SetTransform(rt, &twice);
    hr = ID2D1DeviceContext_GetImageWorldBounds(dc, l, &lb);
    ok(hr == S_OK && lb.left == 16 && lb.right == 48, "world bounds: %#lx %f %f", hr, lb.left, lb.right);
    ID2D1RenderTarget_SetTransform(rt, &identity);

    /* a list in a list; the state around it stays */
    ID2D1Image *outer = list_begin(dc);
    D2D1_POINT_2F o8 = { 8, 16 };
    ID2D1DeviceContext_DrawImage(dc, l, &o8, NULL, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    ID2D1RenderTarget_FillRectangle(rt, &one, (ID2D1Brush *)br);
    list_end(dc, outer, target);
    ID2D1Image_Release(l);
    hr = draw_image(dc, outer, NULL, NULL, 0, &twice, 1, 1);
    ok(hr == S_OK, "nested lists: %#lx", hr);
    readback(tex);
    ok_px(1, 1, 0xff00ff00, 2);
    ok_px(34, 50, 0xff00ff00, 2);   /* (9 + 8, 9 + 16) * 2 */
    ok_px(58, 50, 0xff0000ff, 2);
    ok_px(4, 4, 0xffff0000, 2);
    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, outer, &lb);
    ok(hr == S_OK && lb.left == 0 && lb.top == 0 && lb.right == 32 && lb.bottom == 32, "nested bounds: %f %f %f %f", lb.left, lb.top, lb.right, lb.bottom);
    ID2D1Image_Release(outer);

    /* Clear and blending inside the list work on its own pixels */
    l = list_begin(dc);
    ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)br);
    ID2D1RenderTarget_Clear(rt, NULL);   /* the green is gone, the target below stays */
    ID2D1RenderTarget_FillRectangle(rt, &b1, (ID2D1Brush *)blue_br);
    ID2D1DeviceContext_SetPrimitiveBlend(dc, D2D1_PRIMITIVE_BLEND_COPY);
    D2D1_RECT_F inner = { 10, 10, 12, 12 };
    ID2D1RenderTarget_FillRectangle(rt, &inner, (ID2D1Brush *)half);
    ID2D1DeviceContext_SetPrimitiveBlend(dc, D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
    list_end(dc, l, target);
    hr = draw_image(dc, l, NULL, NULL, 0, NULL, 1, 1);
    ok(hr == S_OK, "a list with Clear: %#lx", hr);
    readback(tex);
    ok_px(2, 2, 0xffff0000, 2);
    ok_px(9, 9, 0xff0000ff, 2);
    ok_px(11, 11, 0xff800000, 2);   /* half transparent black over the red target */
    /* composite modes: blue (8,8)-(16,16) over half transparent red, and the area outside it */
    static const struct { DWORD in, out; } want[13] = {
        { 0xff0000ff, 0x80800000 }, { 0xff80007f, 0x80800000 }, { 0x80000080, 0 }, { 0x80800000, 0 }, { 0x7f00007f, 0 }, { 0, 0x80800000 }, { 0x80000080, 0x80800000 },
        { 0xff80007f, 0 }, { 0x7f00007f, 0x80800000 }, { 0xff8000ff, 0x80800000 }, { 0xff0000ff, 0 }, { 0xff0000ff, 0x80800000 }, { 0x800000ff, 0x80800000 } };
    DWORD bluepx[64];
    for (int i = 0; i < 64; i++) bluepx[i] = 0xff0000ff;
    ID2D1Bitmap *bb = bitmap(rt, 8, 8, bluepx);
    D2D1_POINT_2F at8 = { 8, 8 };
    for (UINT32 mode = 0; mode < 13; mode++)
        for (int as_bitmap = 0; as_bitmap < 2; as_bitmap++) {
            hr = draw_image(dc, as_bitmap ? (ID2D1Image *)bb : l, as_bitmap ? &at8 : NULL, NULL, mode, NULL, 1, 0.5f);
            ok(hr == S_OK, "composite mode %u: %#lx", mode, hr);
            readback(tex);
            DWORD g = at(9, 14), h = at(40, 40);
            ok(near_color(g, want[mode].in, 3) && near_color(h, want[mode].out, 3), "composite mode %u (bitmap %d): inside %08lx want %08lx, outside %08lx want %08lx", mode, as_bitmap,
               (unsigned long)g, (unsigned long)want[mode].in, (unsigned long)h, (unsigned long)want[mode].out);
        }
    hr = draw_image(dc, l, NULL, NULL, 13, NULL, 0, 1);
    ok(hr == E_INVALIDARG, "composite mode 13: %#lx", hr);
    hr = draw_image(dc, NULL, NULL, NULL, 0, NULL, 0, 1);
    ok(hr == E_INVALIDARG, "DrawImage(NULL): %#lx", hr);
    ID2D1Bitmap_Release(bb);
    ID2D1Image_Release(l);

    /* the pixels of a list are those of the target it is drawn on */
    l = list_begin(dc);
    ID2D1DeviceContext_SetUnitMode(dc, D2D1_UNIT_MODE_PIXELS);
    ID2D1RenderTarget_FillRectangle(rt, &b1, (ID2D1Brush *)br);
    ID2D1DeviceContext_SetUnitMode(dc, D2D1_UNIT_MODE_DIPS);
    ID2D1RenderTarget_FillRectangle(rt, &b1, (ID2D1Brush *)blue_br);
    list_end(dc, l, target);
    ID2D1RenderTarget_SetDpi(rt, 192, 192);
    hr = draw_image(dc, l, NULL, NULL, 0, NULL, 1, 1);
    ok(hr == S_OK, "unit modes: %#lx", hr);
    readback(tex);
    ok_px(10, 10, 0xff00ff00, 2);
    ok_px(20, 20, 0xff0000ff, 2);
    ok_px(34, 34, 0xffff0000, 2);
    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, l, &lb);
    ok(hr == S_OK && lb.left == 4 && lb.right == 16, "bounds in DIPs at 192 dpi: %f %f", lb.left, lb.right);
    ID2D1RenderTarget_SetDpi(rt, 96, 96);
    ID2D1Image_Release(l);

    /* opacity mask, opacity brush, text through a layout-less run and a Clear with a colour: bounds and errors */
    l = list_begin(dc);
    clear(rt, 0, 1, 0, 1);
    list_end(dc, l, target);
    hr = draw_image(dc, l, NULL, &b1, 0, NULL, 1, 1);
    ok(hr == S_OK, "a list that is only Clear: %#lx", hr);
    readback(tex);
    ok_px(4, 4, 0xff00ff00, 2);     /* 8x8 of it at the origin */
    ok_px(10, 4, 0xffff0000, 2);
    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, l, &lb);
    ok(hr == S_OK && lb.left < -1e30f && lb.right > 1e30f, "bounds of Clear: %g %g", lb.left, lb.right);
    ID2D1Image_Release(l);

    /* the bounds hold the corners of square caps */
    D2D1_STROKE_STYLE_PROPERTIES sq = { D2D1_CAP_STYLE_SQUARE, D2D1_CAP_STYLE_SQUARE, 0, 0, 10, D2D1_DASH_STYLE_SOLID, 0 };
    D2D1_POINT_2F d0 = { 20, 20 }, d1 = { 40, 40 };
    ID2D1Factory_CreateStrokeStyle(factory, &sq, NULL, 0, &st);
    l = list_begin(dc);
    ID2D1RenderTarget_DrawLine(rt, d0, d1, (ID2D1Brush *)br, 10, st);
    list_end(dc, l, target);
    ID2D1StrokeStyle_Release(st);
    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, l, &lb);
    ok(hr == S_OK && fabsf(lb.left - 12.929f) < 0.01f && fabsf(lb.bottom - 47.071f) < 0.01f, "bounds of a slanted line: %#lx %f %f", hr, lb.left, lb.bottom);
    ID2D1Image_Release(l);

    /* meshes: recorded with a reference, handed to the sink, measured */
    static const D2D1_TRIANGLE tri = { { 4, 6 }, { 20, 6 }, { 4, 30 } };
    ID2D1Mesh *mesh = triangle_mesh(rt, &tri, 1);
    l = list_begin(dc);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
    rt->lpVtbl->FillMesh(rt, mesh, (ID2D1Brush *)br);
    list_end(dc, l, target);
    rc = IUnknown_Release((IUnknown *)mesh);
    ok(rc == 1, "mesh references in the list: %lu", rc);
    hr = stream(l, &sk, 4, 'W');
    ok(hr == E_ABORT, "the sink gets the mesh: %#lx", hr);
    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, l, &lb);
    ok(hr == S_OK && lb.left == 4 && lb.top == 6 && lb.right == 20 && lb.bottom == 30, "bounds of a mesh: %#lx %f %f %f %f", hr, lb.left, lb.top, lb.right, lb.bottom);
    ID2D1Image_Release(l);
    mesh = triangle_mesh(rt, &tri, 1);
    l = list_begin(dc);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    rt->lpVtbl->FillMesh(rt, mesh, (ID2D1Brush *)br);
    hr = end(rt);
    ok(hr == D2DERR_WRONG_STATE, "an antialiased mesh in a list: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    hr = LIST_CLOSE(l);
    ok(hr == D2DERR_WRONG_STATE, "Close after it: %#lx", hr);
    ID2D1Image_Release(l);
    rc = IUnknown_Release((IUnknown *)mesh);
    ok(rc == 0, "the refused mesh is not kept: %lu", rc);

    /* the bounds of strokes whose pen the transform does not scale: 10 wide and a hairline, a tenth of the size */
    ID2D1Factory1 *f1 = NULL;
    ID2D1Factory_QueryInterface(factory, &IID_ID2D1Factory1, (void **)&f1);
    for (int type = D2D1_STROKE_TRANSFORM_TYPE_FIXED; type <= D2D1_STROKE_TRANSFORM_TYPE_HAIRLINE; type++) {
        D2D1_STROKE_STYLE_PROPERTIES1 fp = { 0, 0, 0, D2D1_LINE_JOIN_MITER, 10, D2D1_DASH_STYLE_SOLID, 0, type };
        D2D1_MATRIX_3X2_F tenth = { .1f, 0, 0, .1f, 0, 0 }, turned = { .07071068f, .07071068f, -.07071068f, .07071068f, 30, 10 };
        D2D1_RECT_F big = { 200, 200, 400, 300 };
        D2D1_POINT_2F f0 = { 200, 200 }, f2 = { 400, 200 };
        ID2D1StrokeStyle1 *fs = NULL;
        float h = type == D2D1_STROKE_TRANSFORM_TYPE_FIXED ? 5 : .5f, c = h * sqrtf(2);
        hr = f1->lpVtbl->CreateStrokeStyle(f1, &fp, NULL, 0, &fs);
        ok(hr == S_OK && fs, "stroke style %d: %#lx", type, hr);
        for (int k = 0; k < 3; k++) {
            static const char *const what[3] = { "line", "rectangle", "turned rectangle" };
            D2D1_RECT_F want[3] = { { 20, 20 - h, 40, 20 + h }, { 20 - h, 20 - h, 40 + h, 30 + h }, { 22.92893f - c, 38.28427f - c, 44.14214f + c, 59.49747f + c } };
            l = list_begin(dc);
            ID2D1RenderTarget_SetTransform(rt, k == 2 ? &turned : &tenth);
            if (!k) ID2D1RenderTarget_DrawLine(rt, f0, f2, (ID2D1Brush *)br, type == D2D1_STROKE_TRANSFORM_TYPE_FIXED ? 10 : 0, (ID2D1StrokeStyle *)fs);
            else ID2D1RenderTarget_DrawRectangle(rt, &big, (ID2D1Brush *)br, type == D2D1_STROKE_TRANSFORM_TYPE_FIXED ? 10 : 0, (ID2D1StrokeStyle *)fs);
            ID2D1RenderTarget_SetTransform(rt, &identity);
            list_end(dc, l, target);
            hr = ID2D1DeviceContext_GetImageLocalBounds(dc, l, &lb);
            /* a line's box may be too big at its ends (room for caps), never too small */
            ok(hr == S_OK && fabsf(lb.top - want[k].top) < .02f && fabsf(lb.bottom - want[k].bottom) < .02f && lb.left < want[k].left + .02f && lb.right > want[k].right - .02f
               && lb.left > want[k].left - h - .02f && lb.right < want[k].right + h + .02f, "type %d, %s: %#lx %f %f %f %f", type, what[k], hr, lb.left, lb.top, lb.right, lb.bottom);
            ID2D1Image_Release(l);
        }
        /* a list recorded in DIPs or pixels, measured in both on a context of 192 DPI: a fixed pen has the list's units, a hairline is one pixel */
        ID2D1RenderTarget_SetDpi(rt, 192, 192);
        for (int rec = 0; rec < 2; rec++) {
            D2D1_RECT_F box = { 20, 20, 40, 30 };
            ID2D1DeviceContext_SetUnitMode(dc, rec ? D2D1_UNIT_MODE_PIXELS : D2D1_UNIT_MODE_DIPS);
            l = list_begin(dc);
            ID2D1RenderTarget_DrawRectangle(rt, &box, (ID2D1Brush *)br, type == D2D1_STROKE_TRANSFORM_TYPE_FIXED ? 10 : 0, (ID2D1StrokeStyle *)fs);
            list_end(dc, l, target);
            float s = rec ? 1 : 2, p = type == D2D1_STROKE_TRANSFORM_TYPE_FIXED ? 5 * s : .5f;   /* in pixels */
            for (int m = 0; m < 2; m++) {
                float u = m ? 1 : .5f;
                ID2D1DeviceContext_SetUnitMode(dc, m ? D2D1_UNIT_MODE_PIXELS : D2D1_UNIT_MODE_DIPS);
                hr = ID2D1DeviceContext_GetImageLocalBounds(dc, l, &lb);
                ok(hr == S_OK && fabsf(lb.left - (20 * s - p) * u) < .01f && fabsf(lb.top - (20 * s - p) * u) < .01f && fabsf(lb.right - (40 * s + p) * u) < .01f && fabsf(lb.bottom - (30 * s + p) * u) < .01f,
                   "type %d at 192 DPI, recorded in mode %d, measured in mode %d: %#lx %f %f %f %f", type, rec, m, hr, lb.left, lb.top, lb.right, lb.bottom);
            }
            ID2D1DeviceContext_SetUnitMode(dc, D2D1_UNIT_MODE_DIPS);
            ID2D1Image_Release(l);
        }
        ID2D1RenderTarget_SetDpi(rt, 96, 96);
        /* the scale around the list does not change the pen: in another list, and what BOUNDED_SOURCE_COPY replaces */
        l = list_begin(dc);
        ID2D1RenderTarget_DrawRectangle(rt, &big, (ID2D1Brush *)br, type == D2D1_STROKE_TRANSFORM_TYPE_FIXED ? 10 : 0, (ID2D1StrokeStyle *)fs);
        list_end(dc, l, target);
        ID2D1Image *outer = list_begin(dc);
        ID2D1RenderTarget_SetTransform(rt, &tenth);
        ID2D1DeviceContext_DrawImage(dc, l, NULL, NULL, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
        ID2D1RenderTarget_SetTransform(rt, &identity);
        list_end(dc, outer, target);
        hr = ID2D1DeviceContext_GetImageLocalBounds(dc, outer, &lb);
        ok(hr == S_OK && fabsf(lb.left - 20 + h) < .02f && fabsf(lb.top - 20 + h) < .02f && fabsf(lb.right - 40 - h) < .02f && fabsf(lb.bottom - 30 - h) < .02f,
           "type %d in a scaled list: %#lx %f %f %f %f", type, hr, lb.left, lb.top, lb.right, lb.bottom);
        ID2D1Image_Release(outer);
        if (type == D2D1_STROKE_TRANSFORM_TYPE_FIXED) {
            hr = draw_image(dc, l, NULL, NULL, D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY, &tenth, 1, 1);
            ok(hr == S_OK, "a fixed pen copied at a tenth: %#lx", hr);
            readback(tex);
            DWORD pen = at(16, 25), far_pen = at(43, 25), around = at(12, 25);
            ok(pen == far_pen && pen != around && around == 0xffff0000, "all of the pen: %#lx %#lx, around it %#lx", pen, far_pen, around);
        }
        ID2D1Image_Release(l);
        IUnknown_Release((IUnknown *)fs);
    }
    IUnknown_Release((IUnknown *)f1);

    /* a context without a bitmap has nothing to copy from */
    bmp = bitmap(rt, 2, 2, bits);
    l = list_begin(dc);
    hr = ID2D1Bitmap_CopyFromRenderTarget(bmp, NULL, rt, NULL);
    ok(hr == D2DERR_RECREATE_TARGET, "CopyFromRenderTarget from a list: %#lx", hr);
    list_end(dc, l, NULL);
    hr = ID2D1Bitmap_CopyFromRenderTarget(bmp, NULL, rt, NULL);
    ok(hr == D2DERR_RECREATE_TARGET, "CopyFromRenderTarget without a target: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    ID2D1Image_Release(l);
    ID2D1Bitmap_Release(bmp);

    /* misuse */
    l = list_begin(dc);
    ID2D1DeviceContext_DrawImage(dc, l, NULL, NULL, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);   /* itself */
    hr = end(rt);
    ok(hr == D2DERR_WRONG_STATE, "a list drawn into itself: %#lx", hr);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PopAxisAlignedClip(rt);
    hr = end(rt);
    ok(hr == D2DERR_PUSH_POP_UNBALANCED, "pop without push: %#lx", hr);   /* Win11 26100 */
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PushAxisAlignedClip(rt, &one, D2D1_ANTIALIAS_MODE_ALIASED);
    ID2D1RenderTarget_PopLayer(rt);
    hr = end(rt);
    ok(hr == D2DERR_POP_CALL_DID_NOT_MATCH_PUSH, "PopLayer for a clip: %#lx", hr);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PushAxisAlignedClip(rt, &one, D2D1_ANTIALIAS_MODE_ALIASED);
    hr = end(rt);
    ok(hr == D2DERR_PUSH_POP_UNBALANCED, "unbalanced: %#lx", hr);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_FillRectangle(rt, &one, NULL);
    hr = end(rt);
    ok(hr == E_INVALIDARG, "no brush: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    ID2D1Image_Release(l);
    ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&l);
    hr = draw_image(dc, l, NULL, NULL, 0, NULL, 0, 1);
    ok(hr == D2DERR_WRONG_STATE, "DrawImage of an open list: %#lx", hr);
    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, l, &lb);
    ok(hr == D2DERR_WRONG_STATE, "bounds of an open list: %#lx", hr);
    ok(LIST_CLOSE(l) == S_OK, "errors on another target are not the list's");
    ID2D1Image_Release(l);
    l = list_begin(dc);
    ID2D1RenderTarget_PushAxisAlignedClip(rt, &one, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(LIST_CLOSE(l) == S_OK, "Close with a clip pushed");
    end(rt);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    stream(l, &sk, 4, 0);
    ok(!strcmp(sk.log, "(abuxtm[])"), "a push that was never popped is: %s", sk.log);
    ID2D1Image_Release(l);
    /* the first error while recording stays in the list */
    l = list_begin(dc);
    ID2D1RenderTarget_FillRectangle(rt, &one, (ID2D1Brush *)br);
    ID2D1RenderTarget_FillRectangle(rt, &one, NULL);
    ID2D1RenderTarget_PopAxisAlignedClip(rt);
    hr = end(rt);
    ok(hr == E_INVALIDARG, "EndDraw: %#lx", hr);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_FillRectangle(rt, &one, (ID2D1Brush *)br);
    hr = end(rt);
    ok(hr == S_OK, "the context goes on: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    hr = LIST_CLOSE(l);
    ok(hr == E_INVALIDARG, "Close after an error: %#lx", hr);
    hr = LIST_CLOSE(l);
    ok(hr == D2DERR_WRONG_STATE, "Close again: %#lx", hr);
    hr = stream(l, &sk, 4, 0);
    ok(hr == E_INVALIDARG && !sk.log[0], "Stream after an error: %#lx, calls %s", hr, sk.log);
    hr = draw_image(dc, l, NULL, NULL, 0, NULL, 0, 1);
    ok(hr == E_INVALIDARG, "DrawImage after an error: %#lx", hr);
    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, l, &lb);
    ok(hr == E_INVALIDARG, "bounds after an error: %#lx", hr);
    ID2D1Image *user = list_begin(dc);
    ID2D1DeviceContext_DrawImage(dc, l, NULL, NULL, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
    hr = end(rt);
    ok(hr == E_INVALIDARG, "recorded into another list: %#lx", hr);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    ID2D1Image_Release(user);
    ID2D1Image_Release(l);
    /* the target becomes a list in the middle of drawing, with a layer open: the earlier drawing arrives */
    ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&l);
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 1, 1);
    D2D1_LAYER_PARAMETERS plain = { { 0, 0, 32, 32 }, NULL, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, identity, 1, NULL, D2D1_LAYER_OPTIONS_NONE };
    ID2D1RenderTarget_PushLayer(rt, &plain, NULL);
    ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)br);
    ID2D1DeviceContext_SetTarget(dc, l);
    ID2D1RenderTarget_FillRectangle(rt, &one, (ID2D1Brush *)br);
    hr = end(rt);
    ok(hr == D2DERR_PUSH_POP_UNBALANCED, "a layer open across SetTarget: %#lx", hr);
    readback(tex);
    ok_px(10, 10, 0xff00ff00, 2);
    ok_px(40, 40, 0xff0000ff, 2);
    ID2D1DeviceContext_GetTarget(dc, &got);
    ok(got == l, "the list is still the target");
    if (got) ID2D1Image_Release(got);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    hr = LIST_CLOSE(l);
    ok(hr == D2DERR_PUSH_POP_UNBALANCED, "Close: %#lx", hr);   /* EndDraw failed while it was the target */
    ID2D1Image_Release(l);
    /* lists in lists in lists: deep nesting works iteratively without artificial depth caps */
    l = list_begin(dc);
    ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)br);
    list_end(dc, l, target);
    int levels = 0;
    for (hr = S_OK; hr == S_OK && levels < 1000; levels++) {
        ID2D1Image *next = list_begin(dc);
        ID2D1DeviceContext_DrawImage(dc, l, NULL, NULL, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
        hr = end(rt);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
        LIST_CLOSE(next);
        if (hr == S_OK) { ID2D1Image_Release(l); l = next; }
        else ID2D1Image_Release(next);
    }
    ok(levels == 1000 && hr == S_OK, "nesting: %#lx after %d levels", hr, levels);
    hr = draw_image(dc, l, NULL, NULL, 0, NULL, 1, 1);
    ok(hr == S_OK, "the deepest list: %#lx", hr);
    readback(tex);
    ok_px(10, 10, 0xff00ff00, 2);
    ok(ID2D1DeviceContext_GetImageLocalBounds(dc, l, &lb) == S_OK && lb.right == 64, "its bounds: %f", lb.right);
    ID2D1Image_Release(l);
    /* never used, and of another context */
    ID2D1DeviceContext_CreateCommandList(dc, (ID2D1CommandList **)&l);
    ID3D11Texture2D *tex2;
    ID2D1Bitmap1 *target2 = NULL;
    ID2D1DeviceContext *dc2 = make_dc(&tex2, &target2);
    ID2D1DeviceContext_SetTarget(dc2, l);
    ID2D1DeviceContext_GetTarget(dc2, &got);
    ok(!got, "a list of another context as the target");
    if (got) ID2D1Image_Release(got);
    hr = LIST_CLOSE(l);
    ok(hr == S_OK, "Close of an empty list: %#lx", hr);
    stream(l, &sk, 4, 0);
    ok(!strcmp(sk.log, "()"), "an empty list: %s", sk.log);
    hr = draw_image(dc, l, NULL, NULL, 0, NULL, 1, 1);
    ok(hr == S_OK, "DrawImage of an empty list: %#lx", hr);
    ok(ID2D1DeviceContext_CreateCommandList(dc, NULL) == E_POINTER, "CreateCommandList(NULL)");
    ID2D1Image_Release(l);
    /* a context destroyed while it records: the list lives on */
    l = list_begin(dc2);
    ID2D1RenderTarget_FillRectangle(AS_RT(dc2), &one, (ID2D1Brush *)br);
    REL(target2); REL(dc2); ID3D11Texture2D_Release(tex2);
    ok(LIST_CLOSE(l) == S_OK, "Close without its context");
    stream(l, &sk, 4, 0);
    ok(!strcmp(sk.log, "(abuxtmR)"), "recorded before the context went: %s", sk.log);
    ok(ID2D1Image_Release(l) == 0, "list freed");

    REL(br); REL(blue_br); REL(half); REL(target); REL(dc);
    ID3D11Texture2D_Release(tex);
}

/* ---- image brushes: no C declarations either; the ID2D1Brush methods are the first eight slots ---- */
#define IB_IMAGE(b, v) VT(b, 8, void *)(b, v)
#define IB_EXX(b, v) VT(b, 9, UINT32)(b, v)
#define IB_EXY(b, v) VT(b, 10, UINT32)(b, v)
#define IB_INTERP(b, v) VT(b, 11, UINT32)(b, v)
#define IB_SRC(b, v) VT(b, 12, const D2D1_RECT_F *)(b, v)
#define IB_GET_IMAGE(b, v) VT(b, 13, ID2D1Image **)(b, v)
#define IB_GET(b, slot) ((UINT32 (WINAPI *)(void *))(*(void ***)(b))[slot])(b)
#define IB_GET_SRC(b, v) VT(b, 17, D2D1_RECT_F *)(b, v)
DEFINE_GUID(IID_ImageBrush, 0xfe9e984d, 0x3f95, 0x407c, 0xb5, 0xdb, 0xcb, 0x94, 0xd4, 0xe8, 0xf8, 0x7c);
static HRESULT fill_brush(ID2D1DeviceContext *dc, ID2D1Brush *b)
{
    D2D1_RECT_F all = { 0, 0, 64, 64 };
    ID2D1RenderTarget_BeginDraw(AS_RT(dc));
    clear(AS_RT(dc), 0, 0, 0, 1);
    ID2D1RenderTarget_FillRectangle(AS_RT(dc), &all, b);
    return end(AS_RT(dc));
}
static void test_image_brush(void)
{
    ID3D11Texture2D *tex;
    ID2D1Bitmap1 *target = NULL;
    ID2D1DeviceContext *dc = make_dc(&tex, &target);
    ID2D1RenderTarget *rt = AS_RT(dc);
    HRESULT hr;
    enum { RED = 0xffff0000, GRN = 0xff00ff00, BLU = 0xff0000ff, WHT = 0xffffffff, BLK = 0xff000000 };
    DWORD px[16] = { RED, RED, GRN, GRN, RED, RED, GRN, GRN, BLU, BLU, WHT, WHT, BLU, BLU, WHT, WHT };
    ID2D1Bitmap *bmp = bitmap(rt, 4, 4, px);
    ID2D1Brush *b = NULL;
    ID2D1Image *got = (ID2D1Image *)1;

    /* properties */
    D2D1_IMAGE_BRUSH_PROPERTIES ip = { { 1, 1, 3, 3 }, D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_CLAMP, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR };
    hr = ID2D1DeviceContext_CreateImageBrush(dc, NULL, &ip, NULL, (ID2D1ImageBrush **)&b);
    ok(hr == S_OK && b, "CreateImageBrush without an image: %#lx", hr);
    IB_GET_IMAGE(b, &got);
    ok(!got, "no image: %p", got);
    ok(IB_GET(b, 14) == D2D1_EXTEND_MODE_WRAP && IB_GET(b, 15) == D2D1_EXTEND_MODE_CLAMP && IB_GET(b, 16) == 0 && ID2D1Brush_GetOpacity(b) == 1, "brush properties");
    D2D1_RECT_F sr = { 0 };
    IB_GET_SRC(b, &sr);
    ok(sr.left == 1 && sr.bottom == 3, "source rectangle");
    IB_EXX(b, 7); IB_INTERP(b, 9);   /* not modes */
    ok(IB_GET(b, 14) == D2D1_EXTEND_MODE_WRAP && IB_GET(b, 16) == 0, "bad modes change nothing");
    hr = fill_brush(dc, b);
    ok(hr == S_OK, "a brush without an image: %#lx", hr);
    readback(tex);
    ok_px(10, 10, BLK, 2);
    IUnknown *unk = NULL;
    ok(ID2D1Brush_QueryInterface(b, &IID_ImageBrush, (void **)&unk) == S_OK && unk == (IUnknown *)b, "QueryInterface ID2D1ImageBrush");
    if (unk) IUnknown_Release(unk);
    ok(ID2D1Brush_QueryInterface(b, &IID_ID2D1BitmapBrush, (void **)&unk) == E_NOINTERFACE, "an image brush is no bitmap brush");
    IB_IMAGE(b, bmp);
    IB_GET_IMAGE(b, &got);
    ok(got == (ID2D1Image *)bmp, "GetImage");
    if (got) ID2D1Image_Release(got);
    IB_IMAGE(b, b);   /* no image: refused */
    IB_GET_IMAGE(b, &got);
    ok(got == (ID2D1Image *)bmp, "SetImage of something else");
    if (got) ID2D1Image_Release(got);
    ok(ID2D1DeviceContext_CreateImageBrush(dc, NULL, NULL, NULL, (ID2D1ImageBrush **)&unk) == E_INVALIDARG && !unk, "CreateImageBrush without properties");
    D2D1_IMAGE_BRUSH_PROPERTIES bad = ip;
    bad.extendModeY = 3;
    ok(ID2D1DeviceContext_CreateImageBrush(dc, (ID2D1Image *)bmp, &bad, NULL, (ID2D1ImageBrush **)&unk) == E_INVALIDARG, "extend mode 3");
    ok(ID2D1DeviceContext_CreateImageBrush(dc, (ID2D1Image *)b, &ip, NULL, (ID2D1ImageBrush **)&unk) == E_INVALIDARG, "a brush is no image");

    /* part of a bitmap, 4 times as big: 4x4 pixels of R G / B W */
    D2D1_MATRIX_3X2_F four = { 4, 0, 0, 4, 0, 0 };
    ID2D1Brush_SetTransform(b, &four);
    hr = fill_brush(dc, b);
    ok(hr == S_OK, "part of a bitmap: %#lx", hr);
    readback(tex);
    ok_px(1, 1, RED, 2); ok_px(3, 3, RED, 2); ok_px(4, 1, GRN, 2); ok_px(1, 5, BLU, 2); ok_px(6, 6, WHT, 2);
    ok_px(9, 1, RED, 2); ok_px(13, 1, GRN, 2); ok_px(57, 60, BLU, 2); ok_px(61, 60, WHT, 2);   /* wrap in x, the last row in y */
    IB_EXX(b, D2D1_EXTEND_MODE_MIRROR);
    IB_EXY(b, D2D1_EXTEND_MODE_WRAP);
    fill_brush(dc, b);
    readback(tex);
    ok_px(5, 1, GRN, 2); ok_px(9, 1, GRN, 2); ok_px(13, 1, RED, 2); ok_px(17, 1, RED, 2); ok_px(1, 9, RED, 2); ok_px(1, 13, BLU, 2);
    /* half outside the bitmap: transparent there, also where it is clamped; the brush moves with its transform */
    D2D1_RECT_F half_out = { 2, 2, 6, 6 };
    D2D1_MATRIX_3X2_F moved = { 4, 0, 0, 4, 16, 8 };
    IB_SRC(b, &half_out);
    IB_EXX(b, D2D1_EXTEND_MODE_CLAMP);
    IB_EXY(b, D2D1_EXTEND_MODE_CLAMP);
    ID2D1Brush_SetTransform(b, &moved);
    ID2D1Brush_SetOpacity(b, 0.5f);
    fill_brush(dc, b);
    readback(tex);
    ok_px(17, 9, 0xff808080, 2); ok_px(23, 15, 0xff808080, 2); ok_px(25, 9, BLK, 2); ok_px(17, 17, BLK, 2); ok_px(60, 60, BLK, 2);
    ok_px(2, 2, 0xff808080, 2);    /* the first pixel, clamped */
    ID2D1Brush_SetOpacity(b, 1);
    /* the whole bitmap, and rectangles that hold nothing */
    D2D1_RECT_F whole = { 0, 0, 4, 4 }, none = { 2, 2, 2, 3 }, turned = { 3, 3, 1, 1 }, nan_rc = { 0, 0, NAN, 4 };
    IB_SRC(b, &whole);
    ID2D1Brush_SetTransform(b, &four);
    fill_brush(dc, b);
    readback(tex);
    ok_px(1, 1, RED, 2); ok_px(9, 1, GRN, 2); ok_px(60, 60, WHT, 2);
    const D2D1_RECT_F *empty[3] = { &none, &turned, &nan_rc };
    for (int i = 0; i < 3; i++) {
        IB_SRC(b, empty[i]);
        hr = fill_brush(dc, b);
        ok(hr == S_OK, "empty source rectangle %d: %#lx", i, hr);
        readback(tex);
        ok_px(1, 1, BLK, 2);
    }
    /* through a geometry's mask (cached from the second time), as a stroke and as an opacity brush */
    ID2D1EllipseGeometry *eg = NULL;
    D2D1_ELLIPSE el = { { 32, 32 }, 20, 20 };
    ID2D1Factory_CreateEllipseGeometry(factory, &el, &eg);
    D2D1_RECT_F mid = { 1, 1, 3, 3 }, right = { 40, 0, 64, 64 };
    IB_SRC(b, &mid);
    IB_EXX(b, D2D1_EXTEND_MODE_WRAP);
    for (int i = 0; i < 3; i++) {
        ID2D1RenderTarget_BeginDraw(rt);
        clear(rt, 0, 0, 0, 1);
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)eg, b, NULL);
        ID2D1RenderTarget_DrawRectangle(rt, &right, b, 4, NULL);
        hr = end(rt);
        ok(hr == S_OK, "image brush in a geometry: %#lx", hr);
        readback(tex);
        ok_px(33, 32, BLU, 2); ok_px(29, 32, WHT, 2); ok_px(2, 2, BLK, 2); ok_px(41, 60, BLU, 2);
    }
    ID2D1EllipseGeometry_Release(eg);

    /* a command list as the image: drawn with the pixels of the target */
    ID2D1SolidColorBrush *green = solid(rt, 0, 1, 0, 1), *red = solid(rt, 1, 0, 0, 1);
    ID2D1Image *l = list_begin(dc);
    D2D1_RECT_F left4 = { 0, 0, 4, 8 };
    ID2D1RenderTarget_FillRectangle(rt, &left4, (ID2D1Brush *)green);
    hr = end(rt);
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
    D2D1_IMAGE_BRUSH_PROPERTIES lp = { { 0, 0, 8, 8 }, D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP, D2D1_INTERPOLATION_MODE_LINEAR };
    ID2D1Brush *lb = NULL;
    D2D1_BRUSH_PROPERTIES twice = { 1, { { { 2, 0, 0, 2, 0, 0 } } } };
    hr = ID2D1DeviceContext_CreateImageBrush(dc, l, &lp, &twice, (ID2D1ImageBrush **)&lb);
    ok(hr == S_OK, "CreateImageBrush of a list: %#lx", hr);
    hr = fill_brush(dc, lb);
    ok(hr == D2DERR_WRONG_STATE, "a brush of an open list: %#lx", hr);
    LIST_CLOSE(l);
    ok(ID2D1Image_Release(l) == 1, "the brush keeps the list");
    hr = fill_brush(dc, lb);
    ok(hr == S_OK, "a brush of a list: %#lx", hr);
    readback(tex);
    ok_px(1, 1, GRN, 2); ok_px(7, 1, GRN, 2); ok_px(8, 1, BLK, 2); ok_px(15, 1, BLK, 2); ok_px(16, 1, GRN, 2); ok_px(55, 40, GRN, 2); ok_px(56, 40, BLK, 2);
    /* an enormous source rectangle: only what can be seen is drawn */
    D2D1_RECT_F huge = { 0, 0, 1e6f, 1e6f }, tail = { 2, 0, 1e30f, 1e30f };
    IB_EXX(lb, D2D1_EXTEND_MODE_CLAMP);
    IB_EXY(lb, D2D1_EXTEND_MODE_CLAMP);
    IB_SRC(lb, &huge);
    hr = fill_brush(dc, lb);
    ok(hr == S_OK, "a brush of 1e6 x 1e6: %#lx", hr);
    readback(tex);
    ok_px(7, 1, GRN, 2); ok_px(9, 1, BLK, 2); ok_px(1, 15, GRN, 2); ok_px(1, 17, BLK, 2); ok_px(60, 60, BLK, 2);
    IB_SRC(lb, &tail);
    hr = fill_brush(dc, lb);
    ok(hr == S_OK, "a brush of 1e30 x 1e30: %#lx", hr);
    readback(tex);
    ok_px(1, 1, GRN, 2); ok_px(5, 1, BLK, 2);
    /* so far out that neighbouring texels are the same number */
    D2D1_MATRIX_3X2_F far_out = { 1, 0, 0, 1, -1e20f, 0 };
    D2D1_RECT_F endless = { 0, 0, 1e30f, 8 };
    IB_SRC(lb, &endless);
    ID2D1Brush_SetTransform(lb, &far_out);
    hr = fill_brush(dc, lb);
    ok(hr == S_OK, "a brush 1e20 away: %#lx", hr);
    ID2D1Brush_SetTransform(lb, &twice.transform);
    /* repeated and enormous: stretched from what memory allows, no failure */
    IB_EXX(lb, D2D1_EXTEND_MODE_WRAP);
    IB_SRC(lb, &huge);
    hr = fill_brush(dc, lb);
    ok(hr == S_OK, "a repeated brush of 1e6: %#lx", hr);

    /* recorded in a list, as the opacity brush of a layer, and while the mask cache is in use */
    D2D1_RECT_F eight = { 0, 0, 8, 8 }, all = { 0, 0, 64, 64 };
    IB_SRC(lb, &eight);
    IB_EXY(lb, D2D1_EXTEND_MODE_WRAP);
    ID2D1Image *l2 = list_begin(dc);
    ID2D1RenderTarget_FillRectangle(rt, &all, lb);
    list_end(dc, l2, target);
    IB_SRC(lb, &none);   /* the list has a copy */
    hr = draw_image(dc, l2, NULL, NULL, 0, NULL, 0, 1);
    ok(hr == S_OK, "an image brush in a list: %#lx", hr);
    readback(tex);
    ok_px(7, 1, GRN, 2); ok_px(8, 1, BLK, 2); ok_px(16, 33, GRN, 2);
    ID2D1Image_Release(l2);
    IB_SRC(lb, &eight);
    D2D1_LAYER_PARAMETERS layer = { { 0, 0, 64, 64 }, NULL, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, identity, 1, lb, D2D1_LAYER_OPTIONS_NONE };
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 0, 0, 0, 1);
    ID2D1RenderTarget_PushLayer(rt, &layer, NULL);
    ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)red);
    ID2D1RenderTarget_PopLayer(rt);
    hr = end(rt);
    ok(hr == S_OK, "an image brush as a layer's opacity: %#lx", hr);
    readback(tex);
    ok_px(7, 1, RED, 2); ok_px(8, 1, BLK, 2); ok_px(17, 33, RED, 2);

    /* the same at 192 DPI, whatever the context's units, transform and DPI are at PopLayer */
    D2D1_MATRIX_3X2_F far_away = { 3, 0, 0, 3, 50, 50 };
    ID2D1Brush_SetTransform(lb, &identity);
    for (int i = 0; i < 3; i++) {
        ID2D1RenderTarget_SetDpi(rt, 192, 192);
        ID2D1RenderTarget_BeginDraw(rt);
        clear(rt, 0, 0, 0, 1);
        ID2D1RenderTarget_PushLayer(rt, &layer, NULL);
        ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)red);
        if (i == 1) ID2D1DeviceContext_SetUnitMode(dc, D2D1_UNIT_MODE_PIXELS);
        if (i == 2) { ID2D1RenderTarget_SetDpi(rt, 96, 96); ID2D1RenderTarget_SetTransform(rt, &far_away); }
        ID2D1RenderTarget_PopLayer(rt);
        ID2D1DeviceContext_SetUnitMode(dc, D2D1_UNIT_MODE_DIPS);
        ID2D1RenderTarget_SetTransform(rt, &identity);
        hr = end(rt);
        ok(hr == S_OK, "a layer's image brush at 192 DPI (%d): %#lx", i, hr);
        readback(tex);
        ok_px(1, 1, RED, 2); ok_px(7, 1, RED, 2); ok_px(8, 1, BLK, 2); ok_px(15, 1, BLK, 2); ok_px(16, 33, RED, 2); ok_px(24, 33, BLK, 2);
    }
    ID2D1RenderTarget_SetDpi(rt, 96, 96);

    /* pixel units of the list at another DPI */
    l = list_begin(dc);
    D2D1_RECT_F p8 = { 8, 8, 16, 16 }, d32 = { 0, 0, 32, 32 };
    ID2D1DeviceContext_SetUnitMode(dc, D2D1_UNIT_MODE_PIXELS);
    ID2D1RenderTarget_FillRectangle(rt, &p8, (ID2D1Brush *)green);
    ID2D1DeviceContext_SetUnitMode(dc, D2D1_UNIT_MODE_DIPS);
    ID2D1RenderTarget_FillRectangle(rt, &p8, (ID2D1Brush *)red);
    list_end(dc, l, target);
    IB_IMAGE(lb, l);
    ID2D1Image_Release(l);
    IB_SRC(lb, &d32);
    ID2D1Brush_SetTransform(lb, &identity);
    ID2D1RenderTarget_SetDpi(rt, 192, 192);
    hr = fill_brush(dc, lb);
    ok(hr == S_OK, "unit modes in a brush: %#lx", hr);
    readback(tex);
    ok_px(7, 10, BLK, 2); ok_px(8, 10, GRN, 2); ok_px(15, 15, GRN, 2); ok_px(16, 16, RED, 2); ok_px(31, 31, RED, 2); ok_px(32, 32, BLK, 2);
    ID2D1RenderTarget_SetDpi(rt, 96, 96);

    ok(ID2D1Brush_Release(lb) == 0, "brush freed");
    ok(ID2D1Brush_Release(b) == 0, "brush freed");
    ok(ID2D1Bitmap_Release(bmp) == 0, "the bitmap is free again");
    REL(green); REL(red); REL(target);
    ok(ID2D1RenderTarget_Release(rt) == 0, "context freed");
    ID3D11Texture2D_Release(tex);
}

/* a sink that changes the brushes it gets: the list stays as it was recorded */
static ID2D1Image *evil_list;
static int evil_fills;
static void evil(ID2D1Brush *b)
{
    ID2D1SolidColorBrush *sb = NULL;
    IUnknown *ib = NULL;
    D2D1_COLOR_F blue = { 0, 0, 1, 1 }, c = { 0 };
    D2D1_MATRIX_3X2_F away = { 1, 0, 0, 1, 1000, 1000 }, m;
    evil_fills++;
    ID2D1Brush_SetOpacity(b, 0.25f);
    ID2D1Brush_SetTransform(b, &away);
    ID2D1Brush_GetTransform(b, &m);
    ok(ID2D1Brush_GetOpacity(b) == 1 && !memcmp(&m, &identity, sizeof m), "opacity and transform of a list's brush do not change");
    if (ID2D1Brush_QueryInterface(b, &IID_ID2D1SolidColorBrush, (void **)&sb) == S_OK) {
        ID2D1SolidColorBrush_SetColor(sb, &blue);
        ((color_fn)sb->lpVtbl->GetColor)((ID2D1Brush *)sb, &c);
        ok(c.g == 1 && c.b == 0, "nor does its colour: %f %f", c.g, c.b);
        REL(sb);
    }
    if (ID2D1Brush_QueryInterface(b, &IID_ImageBrush, (void **)&ib) == S_OK) {
        ID2D1Image *img = NULL;
        IB_IMAGE(ib, evil_list);   /* the list would contain itself */
        IB_EXX(ib, D2D1_EXTEND_MODE_MIRROR);
        IB_GET_IMAGE(ib, &img);
        ok(img && img != evil_list && IB_GET(ib, 14) == D2D1_EXTEND_MODE_WRAP, "nor its image");
        if (img) ID2D1Image_Release(img);
        IUnknown_Release(ib);
    }
}
static void test_frozen_brushes(void)
{
    ID3D11Texture2D *tex;
    ID2D1Bitmap1 *target = NULL;
    ID2D1DeviceContext *dc = make_dc(&tex, &target);
    ID2D1RenderTarget *rt = AS_RT(dc);
    ID2D1SolidColorBrush *green = solid(rt, 0, 1, 0, 1);
    D2D1_RECT_F left = { 0, 0, 32, 64 }, right = { 32, 0, 64, 64 }, all = { 0, 0, 64, 64 };
    D2D1_IMAGE_BRUSH_PROPERTIES ip = { { 0, 0, 8, 8 }, D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP, D2D1_INTERPOLATION_MODE_LINEAR };
    struct sink sk;
    HRESULT hr;
    ID2D1Image *inner = list_begin(dc);
    ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)green);
    list_end(dc, inner, target);
    ID2D1Brush *b = NULL;
    ID2D1DeviceContext_CreateImageBrush(dc, inner, &ip, NULL, (ID2D1ImageBrush **)&b);
    evil_list = list_begin(dc);
    ID2D1RenderTarget_FillRectangle(rt, &left, (ID2D1Brush *)green);
    ID2D1RenderTarget_FillRectangle(rt, &right, b);
    list_end(dc, evil_list, target);
    REL(b);
    ID2D1Image_Release(inner);
    on_fill = evil;
    hr = stream(evil_list, &sk, 4, 0);
    on_fill = NULL;
    ok(hr == S_OK && evil_fills == 2, "Stream into such a sink: %#lx, %d fills", hr, evil_fills);
    hr = draw_image(dc, evil_list, NULL, NULL, 0, NULL, 1, 1);
    ok(hr == S_OK, "the list afterwards: %#lx", hr);
    readback(tex);
    ok_px(10, 10, 0xff00ff00, 2); ok_px(50, 50, 0xff00ff00, 2);
    ok(ID2D1Image_Release(evil_list) == 0, "no reference cycle");
    /* lists inside each other through image brushes: deep nesting works iteratively without artificial depth caps */
    ID2D1Image *l = list_begin(dc);
    ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)green);
    list_end(dc, l, target);
    int levels = 0;
    for (hr = S_OK; hr == S_OK && levels < 1000; levels++) {
        ID2D1DeviceContext_CreateImageBrush(dc, l, &ip, NULL, (ID2D1ImageBrush **)&b);
        ID2D1Image *next = list_begin(dc);
        ID2D1RenderTarget_FillRectangle(rt, &all, b);
        hr = end(rt);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
        LIST_CLOSE(next);
        REL(b);
        if (hr == S_OK) { ID2D1Image_Release(l); l = next; }
        else ID2D1Image_Release(next);
    }
    ok(levels == 1000 && hr == S_OK, "nesting through brushes: %#lx after %d levels", hr, levels);
    hr = draw_image(dc, l, NULL, NULL, 0, NULL, 1, 1);
    ok(hr == S_OK, "the deepest list: %#lx", hr);
    readback(tex);
    ok_px(10, 10, 0xff00ff00, 2);
    ID2D1Image_Release(l);
    REL(green); REL(target); REL(dc);
    ID3D11Texture2D_Release(tex);
}
/* every live texture and view holds a reference to the device */
static ULONG device_refs(void) { ID3D11Device_AddRef(dev); return ID3D11Device_Release(dev); }
static void test_layer_textures(void)
{
    ID3D11Texture2D *tex;
    ID2D1Bitmap1 *target = NULL, *x8 = NULL;
    ID2D1DeviceContext *dc = make_dc(&tex, &target);
    ID2D1RenderTarget *rt = AS_RT(dc);
    ID2D1SolidColorBrush *green = solid(rt, 0, 1, 0, 1);
    D2D1_RECT_F eight = { 0, 0, 8, 8 }, all = { 0, 0, 64, 64 };
    ULONG early = 0, late;
    HRESULT hr;
    /* an image brush with another scale each frame, over a list that needs a layer */
    ID2D1Image *l = list_begin(dc);
    ID2D1DeviceContext_SetPrimitiveBlend(dc, D2D1_PRIMITIVE_BLEND_COPY);
    ID2D1RenderTarget_FillRectangle(rt, &eight, (ID2D1Brush *)green);
    ID2D1DeviceContext_SetPrimitiveBlend(dc, D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
    list_end(dc, l, target);
    D2D1_IMAGE_BRUSH_PROPERTIES ip = { { 0, 0, 16, 16 }, D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP, D2D1_INTERPOLATION_MODE_LINEAR };
    ID2D1Brush *b = NULL;
    ID2D1DeviceContext_CreateImageBrush(dc, l, &ip, NULL, (ID2D1ImageBrush **)&b);
    for (int i = 0; i < 80; i++) {
        D2D1_MATRIX_3X2_F m = { 1 + i * 0.25f, 0, 0, 1 + i * 0.25f, 0, 0 };
        ID2D1Brush_SetTransform(b, &m);
        hr = fill_brush(dc, b);
        if (hr != S_OK) { ok(0, "frame %d: %#lx", i, hr); break; }
        if (i == 19) early = device_refs();
    }
    late = device_refs();
    ok(late <= early, "textures for an animated image brush: %lu device references after 20 frames, %lu after 80", early, late);
    REL(b);
    ID2D1Image_Release(l);
    /* layers on a target without alpha: their textures have alpha, and are used again */
    D2D1_SIZE_U sz = { 64, 64 };
    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8X8_UNORM, D2D1_ALPHA_MODE_IGNORE }, 96, 96, D2D1_BITMAP_OPTIONS_TARGET, NULL };
    early = device_refs();
    hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &x8);
    ok(hr == S_OK && device_refs() > early, "a B8G8R8X8 target: %#lx, %lu device references, %lu before", hr, device_refs(), early);
    if (x8) {
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)x8);
        D2D1_LAYER_PARAMETERS lp = { { 0, 0, 64, 64 }, NULL, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, identity, 0.5f, NULL, D2D1_LAYER_OPTIONS_NONE };
        for (int i = 0; i < 6; i++) {
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_PushLayer(rt, &lp, NULL);
            ID2D1RenderTarget_FillRectangle(rt, &all, (ID2D1Brush *)green);
            ID2D1RenderTarget_PopLayer(rt);
            hr = end(rt);
            ok(hr == S_OK, "a layer on B8G8R8X8: %#lx", hr);
            if (i == 0) early = device_refs();
        }
        late = device_refs();
        ok(late == early, "layers on B8G8R8X8: %lu device references after one frame, %lu after six", early, late);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target);
        REL(x8);
    }
    REL(green); REL(target); REL(dc);
    ID3D11Texture2D_Release(tex);
}

/* ---- colour contexts (by vtable slot: GetColorSpace 4, GetProfileSize 5, GetProfile 6) ---- */
DEFINE_GUID(IID_ColorContext, 0x1c4820bb, 0x5771, 0x4518, 0xa5, 0x81, 0x2f, 0xe4, 0xdd, 0x0e, 0xc6, 0x57);
#define CC_U32(c, slot) ((UINT32 (WINAPI *)(void *))(*(void ***)(c))[slot])(c)
#define CC_PROFILE(c, p, n) VT(c, 6, BYTE *, UINT32)(c, p, n)
static void test_color_context(void)
{
    ID3D11Texture2D *tex;
    ID2D1Bitmap1 *target = NULL;
    ID2D1DeviceContext *dc = make_dc(&tex, &target);
    ID2D1ColorContext *c = NULL, *got = (ID2D1ColorContext *)1;
    BYTE icc[200] = { 0 }, buf[300];
    HRESULT hr;
    for (int i = 128; i < 200; i++) icc[i] = (BYTE)i;
    icc[3] = 200;
    memcpy(icc + 36, "acsp", 4);

    for (UINT32 space = 1; space <= 2; space++) {
        hr = ID2D1DeviceContext_CreateColorContext(dc, space, NULL, 0, &c);
        ok(hr == S_OK && c, "CreateColorContext(%u): %#lx", space, hr);
        ok(CC_U32(c, 4) == space && CC_U32(c, 5) == 0 && CC_PROFILE(c, NULL, 0) == S_OK, "space %u: %u, profile of %u bytes", space, CC_U32(c, 4), CC_U32(c, 5));
        ok(IUnknown_Release((IUnknown *)c) == 0, "freed");
        hr = ID2D1DeviceContext_CreateColorContext(dc, space, icc, sizeof icc, &c);
        ok(hr == S_OK && c && CC_U32(c, 4) == space && CC_U32(c, 5) == 0, "space %u ignores a profile: %#lx", space, hr);
        if (c) IUnknown_Release((IUnknown *)c);
    }
    ok(ID2D1DeviceContext_CreateColorContext(dc, 3, NULL, 0, &c) == E_INVALIDARG, "space 3");
    ok(ID2D1DeviceContext_CreateColorContext(dc, 1, NULL, 0, NULL) == E_POINTER, "no result pointer");
    ok(ID2D1DeviceContext_CreateColorContext(dc, 0, NULL, 0, &c) == E_INVALIDARG, "custom without a profile");
    ok(ID2D1DeviceContext_CreateColorContext(dc, 0, icc, 100, &c) == E_INVALIDARG, "a profile shorter than its header");
    ok(ID2D1DeviceContext_CreateColorContext(dc, 0, icc + 4, 190, &c) == E_INVALIDARG, "no ICC profile");
    hr = ID2D1DeviceContext_CreateColorContext(dc, 0, icc, sizeof icc, &c);
    ok(hr == S_OK && CC_U32(c, 4) == 0 && CC_U32(c, 5) == 200, "custom: %#lx", hr);
    memset(buf, 0, sizeof buf);
    ok(CC_PROFILE(c, buf, 199) == D2DERR_INSUFFICIENT_BUFFER, "GetProfile with a small buffer");
    ok(CC_PROFILE(c, buf, 300) == S_OK && !memcmp(buf, icc, 200) && !buf[200], "GetProfile");
    ok(CC_PROFILE(c, NULL, 300) == E_INVALIDARG, "GetProfile(NULL)");
    IUnknown *unk = NULL;
    ok(IUnknown_QueryInterface((IUnknown *)c, &IID_ColorContext, (void **)&unk) == S_OK && unk == (IUnknown *)c, "QueryInterface ID2D1ColorContext");
    if (unk) IUnknown_Release(unk);

    /* the model field of the header tells an sRGB profile */
    ID2D1ColorContext *s = NULL;
    memcpy(icc + 52, "sRGB", 4);
    hr = ID2D1DeviceContext_CreateColorContext(dc, 0, icc, sizeof icc, &s);
    ok(hr == S_OK && CC_U32(s, 4) == 1 && CC_U32(s, 5) == 200 && CC_PROFILE(s, buf, 300) == S_OK && !memcmp(buf, icc, 200), "an sRGB profile: %#lx", hr);
    if (s) IUnknown_Release((IUnknown *)s);
    memset(icc + 52, 0, 4);

    /* a bitmap keeps it */
    D2D1_SIZE_U four = { 4, 4 };
    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, c };
    ID2D1Bitmap1 *bmp = NULL;
    hr = dc->lpVtbl->CreateBitmap(dc, four, NULL, 0, &bp, &bmp);
    ok(hr == S_OK, "CreateBitmap with a colour context: %#lx", hr);
    bmp->lpVtbl->GetColorContext(bmp, &got);
    ok(got == c, "GetColorContext: %p", got);
    if (got) IUnknown_Release((IUnknown *)got);
    REL(bmp);
    target->lpVtbl->GetColorContext(target, &got);
    ok(!got, "a bitmap without one: %p", got);
    bp.colorContext = (ID2D1ColorContext *)target;
    hr = dc->lpVtbl->CreateBitmap(dc, four, NULL, 0, &bp, &bmp);
    ok(hr == E_INVALIDARG && !bmp, "a bitmap as the colour context: %#lx", hr);
    ok(IUnknown_Release((IUnknown *)c) == 0, "freed");

    /* from a file */
    WCHAR path[MAX_PATH];
    GetTempPathW(MAX_PATH - 16, path);
    wcscat(path, L"d2d1-test.icc");
    DeleteFileW(path);
    hr = ID2D1DeviceContext_CreateColorContextFromFilename(dc, path, &c);
    ok(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !c, "no file: %#lx", hr);
    for (int good = 0; good < 2; good++) {
        HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD n;
        ok(f != INVALID_HANDLE_VALUE, "CreateFileW: %lu", GetLastError());
        WriteFile(f, icc, good ? 200 : 20, &n, NULL);
        CloseHandle(f);
        hr = ID2D1DeviceContext_CreateColorContextFromFilename(dc, path, &c);
        if (!good) { ok(hr == E_INVALIDARG && !c, "20 bytes: %#lx", hr); continue; }
        ok(hr == S_OK && CC_U32(c, 4) == 0 && CC_PROFILE(c, buf, 300) == S_OK && !memcmp(buf, icc, 200), "from a file: %#lx", hr);
        if (c) IUnknown_Release((IUnknown *)c);
    }
    ok(DeleteFileW(path), "the file is closed: %lu", GetLastError());
    ok(ID2D1DeviceContext_CreateColorContextFromFilename(dc, NULL, &c) == E_INVALIDARG, "no name");

    /* from WIC */
    IWICImagingFactory *wf = NULL;
    IWICColorContext *wc = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wf);
    ok(hr == S_OK, "WIC: %#lx", hr);
    if (wf) {
        IWICImagingFactory_CreateColorContext(wf, &wc);
        hr = ID2D1DeviceContext_CreateColorContextFromWicColorContext(dc, wc, &c);
        ok(hr == E_INVALIDARG && !c, "an empty WIC context: %#lx", hr);
        IWICColorContext_InitializeFromMemory(wc, icc, 200);
        hr = ID2D1DeviceContext_CreateColorContextFromWicColorContext(dc, wc, &c);
        ok(hr == S_OK && CC_U32(c, 4) == 0 && CC_U32(c, 5) == 200, "a WIC profile: %#lx", hr);
        if (c) IUnknown_Release((IUnknown *)c);
        IWICColorContext_Release(wc);
        IWICImagingFactory_CreateColorContext(wf, &wc);
        IWICColorContext_InitializeFromExifColorSpace(wc, 1);
        hr = ID2D1DeviceContext_CreateColorContextFromWicColorContext(dc, wc, &c);
        ok(hr == S_OK && CC_U32(c, 4) == 1, "EXIF sRGB: %#lx", hr);
        if (c) IUnknown_Release((IUnknown *)c);
        IWICColorContext_Release(wc);
        IWICImagingFactory_Release(wf);
    }
    ok(ID2D1DeviceContext_CreateColorContextFromWicColorContext(dc, NULL, &c) == E_INVALIDARG, "no WIC context");
    REL(target); REL(dc);
    ID3D11Texture2D_Release(tex);
}

/* ---- ID2D1Factory2, ID2D1Device1, ID2D1DeviceContext1: their methods follow the last of the version before ---- */
DEFINE_GUID(IID_Factory2, 0x94f81a73, 0x9212, 0x4376, 0x9c, 0x58, 0xb1, 0x6a, 0x3a, 0x0d, 0x39, 0x92);
DEFINE_GUID(IID_Factory3, 0x0869759f, 0x4f00, 0x413f, 0xb0, 0x3e, 0x2b, 0xda, 0x45, 0x40, 0x4d, 0x0f);
DEFINE_GUID(IID_Device1, 0xd21768e1, 0x23a4, 0x4823, 0xa1, 0x4b, 0x7c, 0x3e, 0xba, 0x85, 0xd6, 0x58);
DEFINE_GUID(IID_Device2, 0xa44472e1, 0x8dfb, 0x4e60, 0x84, 0x92, 0x6e, 0x28, 0x61, 0xc9, 0xca, 0x8b);
DEFINE_GUID(IID_DeviceContext1, 0xd37f57e4, 0x6908, 0x459f, 0xa1, 0x99, 0xe7, 0x2f, 0x24, 0xf7, 0x99, 0x87);
DEFINE_GUID(IID_DeviceContext2, 0x394ea6a3, 0x0c34, 0x4321, 0x95, 0x0b, 0x6c, 0xa2, 0x0f, 0x0b, 0xe6, 0xc7);
DEFINE_GUID(IID_Realization, 0xa16907d7, 0xbc02, 0x4801, 0x99, 0xe8, 0x8c, 0xf7, 0xf4, 0x85, 0xf7, 0x74);
#define SLOTS(type) (sizeof(type) / sizeof(void *))
#define DC1_FILLED(dc, g, out) VT(dc, SLOTS(ID2D1DeviceContextVtbl), void *, FLOAT, IUnknown **)(dc, g, 0.25f, out)
#define DC1_STROKED(dc, g, w, s, out) VT(dc, SLOTS(ID2D1DeviceContextVtbl) + 1, void *, FLOAT, FLOAT, void *, IUnknown **)(dc, g, 0.25f, w, s, out)
#define DC1_DRAW(dc, gr, b) VT(dc, SLOTS(ID2D1DeviceContextVtbl) + 2, void *, void *)(dc, gr, b)
static volatile LONG g_d2d_veh_armed;
static volatile DWORD g_d2d_veh_code;
static jmp_buf g_d2d_veh_jb;
static LONG CALLBACK d2d_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_d2d_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_d2d_veh_armed = 0;
    g_d2d_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_d2d_veh_jb, 1);
}

static void test_versions(void)
{
    IUnknown *f2 = NULL, *d1 = NULL, *dc1 = NULL, *unk = NULL, *fill = NULL, *stroke = NULL;
    IDXGIDevice *xd = NULL;
    HRESULT hr = ID2D1Factory_QueryInterface(factory, &IID_Factory2, (void **)&f2);
    ok(hr == S_OK && f2, "ID2D1Factory2: %#lx", hr);
    if (!f2) return;
    ok(ID2D1Factory_QueryInterface(factory, &IID_Factory3, (void **)&unk) == S_OK && unk, "ID2D1Factory3");
    if (unk) { IUnknown_Release(unk); unk = NULL; }
    ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&xd);
    hr = VT(f2, SLOTS(ID2D1Factory1Vtbl), void *, IUnknown **)(f2, xd, &d1);
    ok(hr == S_OK && d1, "ID2D1Factory2::CreateDevice: %#lx", hr);
    /* Win11 26100 (sweep101 fuzz.s101_shell_net_com.007): Factory::CreateDevice(NULL) raises STATUS_ACCESS_VIOLATION */
    {
        PVOID vh = AddVectoredExceptionHandler(1, d2d_veh);
        g_d2d_veh_code = 0;
        if (setjmp(g_d2d_veh_jb) == 0) {
            g_d2d_veh_armed = 1;
            VT(f2, SLOTS(ID2D1Factory1Vtbl), void *, IUnknown **)(f2, NULL, &unk);
            g_d2d_veh_armed = 0;
        }
        if (vh) RemoveVectoredExceptionHandler(vh);
        ok(g_d2d_veh_code == EXCEPTION_ACCESS_VIOLATION && !unk, "CreateDevice(NULL) AV: %#lx", (unsigned long)g_d2d_veh_code);
    }
    IDXGIDevice_Release(xd);
    IUnknown_Release(f2);
    if (!d1) return;
    UINT slot = SLOTS(ID2D1DeviceVtbl);
    ok(IUnknown_QueryInterface(d1, &IID_Device1, (void **)&unk) == S_OK && unk == d1, "ID2D1Device1");
    if (unk) { IUnknown_Release(unk); unk = NULL; }
    ok(IUnknown_QueryInterface(d1, &IID_Device2, (void **)&unk) == S_OK && unk == d1, "ID2D1Device2");
    if (unk) { IUnknown_Release(unk); unk = NULL; }
    ok(CC_U32(d1, slot) == 0, "priority: %u", CC_U32(d1, slot));
    VT(d1, slot + 1, UINT32)(d1, 1);
    ok(CC_U32(d1, slot) == 1, "SetRenderingPriority(LOW)");
    VT(d1, slot + 1, UINT32)(d1, 5);
    ok(CC_U32(d1, slot) == 1, "SetRenderingPriority(5)");
    hr = VT(d1, slot + 2, UINT32, IUnknown **)(d1, 0, &dc1);
    ok(hr == S_OK && dc1, "ID2D1Device1::CreateDeviceContext: %#lx", hr);
    ok(VT(d1, slot + 2, UINT32, IUnknown **)(d1, 9, &unk) == E_INVALIDARG && !unk, "device context options 9");
    if (dc1) {
        ok(IUnknown_QueryInterface(dc1, &IID_DeviceContext1, (void **)&unk) == S_OK && unk == dc1, "ID2D1DeviceContext1");
        if (unk) { IUnknown_Release(unk); unk = NULL; }
        ok(IUnknown_QueryInterface(dc1, &IID_DeviceContext2, (void **)&unk) == S_OK && unk == dc1, "ID2D1DeviceContext2");
        if (unk) { IUnknown_Release(unk); unk = NULL; }
        ok(IUnknown_Release(dc1) == 0, "context freed");
    }
    ok(IUnknown_Release(d1) == 0, "device freed");

    /* geometry realisations */
    ID3D11Texture2D *tex;
    ID2D1Bitmap1 *target = NULL;
    ID2D1DeviceContext *dc = make_dc(&tex, &target);
    ID2D1RenderTarget *rt = AS_RT(dc);
    D2D1_RECT_F r = { 8, 8, 24, 24 };
    ID2D1RectangleGeometry *g = NULL;
    ID2D1Factory_CreateRectangleGeometry(factory, &r, &g);
    ID2D1SolidColorBrush *green = solid(rt, 0, 1, 0, 1), *blue = solid(rt, 0, 0, 1, 1);
    hr = DC1_FILLED(dc, g, &fill);
    ok(hr == S_OK && fill, "CreateFilledGeometryRealization: %#lx", hr);
    hr = DC1_STROKED(dc, g, 4.0f, NULL, &stroke);
    ok(hr == S_OK && stroke, "CreateStrokedGeometryRealization: %#lx", hr);
    ok(DC1_FILLED(dc, NULL, &unk) == E_INVALIDARG && !unk, "no geometry");
    ok(DC1_FILLED(dc, g, NULL) == E_POINTER, "no result pointer");
    ok(DC1_STROKED(dc, g, 4.0f, g, &unk) == E_INVALIDARG && !unk, "a geometry as the stroke style");
    ID2D1PathGeometry *open_path = NULL;
    ID2D1Factory_CreatePathGeometry(factory, &open_path);
    hr = DC1_FILLED(dc, open_path, &unk);
    ok(hr == D2DERR_WRONG_STATE && !unk, "a path without figures yet: %#lx", hr);
    ID2D1PathGeometry_Release(open_path);
    ID2D1RectangleGeometry_Release(g);   /* the realisations keep it */
    if (!fill || !stroke) return;
    ok(IUnknown_QueryInterface(fill, &IID_Realization, (void **)&unk) == S_OK && unk == fill, "ID2D1GeometryRealization");
    if (unk) IUnknown_Release(unk);
    D2D1_MATRIX_3X2_F moved = { 1, 0, 0, 1, 16, 16 };
    ID2D1Image *l = NULL;
    for (int i = 0; i < 4; i++) {   /* from the second time with the cached mask; at last through a command list */
        if (i == 3) l = list_begin(dc);
        else { ID2D1RenderTarget_BeginDraw(rt); clear(rt, 1, 0, 0, 1); }
        DC1_DRAW(dc, fill, green);
        ID2D1RenderTarget_SetTransform(rt, &moved);
        DC1_DRAW(dc, stroke, blue);
        ID2D1RenderTarget_SetTransform(rt, &identity);
        if (i == 3) { list_end(dc, l, target); hr = draw_image(dc, l, NULL, NULL, 0, NULL, 1, 1); ID2D1Image_Release(l); }
        else hr = end(rt);
        ok(hr == S_OK, "DrawGeometryRealization: %#lx", hr);
        readback(tex);
        ok_px(7, 10, 0xffff0000, 2); ok_px(8, 10, 0xff00ff00, 2); ok_px(20, 20, 0xff00ff00, 2);
        ok_px(22, 30, 0xff0000ff, 2); ok_px(25, 30, 0xff0000ff, 2); ok_px(30, 30, 0xffff0000, 2); ok_px(41, 41, 0xff0000ff, 2); ok_px(42, 42, 0xffff0000, 2);
    }
    ID2D1RenderTarget_BeginDraw(rt);
    DC1_DRAW(dc, NULL, green);
    hr = end(rt);
    ok(hr == E_INVALIDARG, "DrawGeometryRealization(NULL): %#lx", hr);
    ID2D1RenderTarget_BeginDraw(rt);
    DC1_DRAW(dc, fill, NULL);
    hr = end(rt);
    ok(hr == E_INVALIDARG, "DrawGeometryRealization without a brush: %#lx", hr);
    ok(IUnknown_Release(fill) == 0 && IUnknown_Release(stroke) == 0, "realisations freed");
    REL(green); REL(blue); REL(target); REL(dc);
    ID3D11Texture2D_Release(tex);
}

/* a DC render target composes over the DC's pixels */
static void test_dc_target(void)
{
    D2D1_RENDER_TARGET_PROPERTIES p = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_STRAIGHT }, 0, 0, 0, 0 };
    ID2D1DCRenderTarget *dcrt = (void *)1;
    HRESULT hr = ID2D1Factory_CreateDCRenderTarget(factory, &p, &dcrt);
    ok(hr == D2DERR_UNSUPPORTED_PIXEL_FORMAT && !dcrt, "straight alpha: %#lx", hr);
    p.pixelFormat.alphaMode = D2D1_ALPHA_MODE_IGNORE;
    hr = ID2D1Factory_CreateDCRenderTarget(factory, &p, &dcrt);
    ok(hr == S_OK && dcrt, "CreateDCRenderTarget: %#lx", hr);
    if (!dcrt) return;
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 32, -32, 1, 32, BI_RGB } };
    DWORD *bits = NULL;
    HDC mdc = CreateCompatibleDC(NULL);
    HBITMAP dib = CreateDIBSection(mdc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    HGDIOBJ old = SelectObject(mdc, dib);
    for (int i = 0; i < 32 * 32; i++) bits[i] = 0x0000ff00;
    RECT rc = { 0, 0, 32, 32 };
    hr = ID2D1DCRenderTarget_BindDC(dcrt, NULL, &rc);
    ok(hr == E_INVALIDARG, "BindDC(NULL): %#lx", hr);
    hr = ID2D1DCRenderTarget_BindDC(dcrt, mdc, &rc);
    ok(hr == S_OK, "BindDC: %#lx", hr);
    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dcrt;
    ID2D1SolidColorBrush *red = solid(rt, 1, 0, 0, 1);
    ID2D1RenderTarget_BeginDraw(rt);
    D2D1_RECT_F r = { 0, 0, 16, 32 };
    ID2D1RenderTarget_FillRectangle(rt, &r, (ID2D1Brush *)red);
    hr = end(rt);
    ok(hr == S_OK, "DC EndDraw: %#lx", hr);
    GdiFlush();
    ok((bits[5 * 32 + 4] & 0xffffff) == 0xff0000, "drawn part %08lx", (unsigned long)bits[5 * 32 + 4]);
    ok((bits[5 * 32 + 20] & 0xffffff) == 0x00ff00, "the DC's own pixels stay %08lx", (unsigned long)bits[5 * 32 + 20]);
    ID2D1SolidColorBrush_Release(red);
    ID2D1DCRenderTarget_Release(dcrt);
    SelectObject(mdc, old);
    DeleteObject(dib);
    DeleteDC(mdc);
}

/* An app-implemented IWICBitmap whose lock reports its own stride and buffer size; the buffer ends at a
 * PAGE_NOACCESS page. Bug (Deep Audit #17): BeginDraw uploaded and EndDraw read back w*4*h bytes at the
 * lock's pointer whatever size it gave, a heap over-read / over-write for a short buffer. */
typedef struct MockWic MockWic;
typedef struct { IWICBitmapLock iface; MockWic *owner; } MockWicLock;
struct MockWic { IWICBitmap iface; MockWicLock lock; LONG ref, lock_refs; BYTE *data; UINT stride, size; };
static MockWic *mw_of(IWICBitmap *i) { return (MockWic *)i; }
static HRESULT WINAPI mw_qi(IWICBitmap *i, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IWICBitmapSource) || IsEqualGUID(riid, &IID_IWICBitmap)) {
        *out = i; InterlockedIncrement(&mw_of(i)->ref); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mw_addref(IWICBitmap *i) { return (ULONG)InterlockedIncrement(&mw_of(i)->ref); }
static ULONG WINAPI mw_release(IWICBitmap *i) { return (ULONG)InterlockedDecrement(&mw_of(i)->ref); }
static HRESULT WINAPI mw_getsize(IWICBitmap *i, UINT *w, UINT *h) { *w = 64; *h = 64; return S_OK; }
static HRESULT WINAPI mw_getpf(IWICBitmap *i, WICPixelFormatGUID *pf) { *pf = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static HRESULT WINAPI mw_getres(IWICBitmap *i, double *x, double *y) { *x = 96; *y = 96; return S_OK; }
static HRESULT WINAPI mw_copypal(IWICBitmap *i, IWICPalette *p) { return E_NOTIMPL; }
static HRESULT WINAPI mw_copypix(IWICBitmap *i, const WICRect *r, UINT s, UINT sz, BYTE *b) { return E_NOTIMPL; }
static HRESULT WINAPI mw_lock(IWICBitmap *i, const WICRect *r, DWORD f, IWICBitmapLock **l)
{
    InterlockedIncrement(&mw_of(i)->lock_refs);
    *l = &mw_of(i)->lock.iface;
    return S_OK;
}
static HRESULT WINAPI mw_setpal(IWICBitmap *i, IWICPalette *p) { return E_NOTIMPL; }
static HRESULT WINAPI mw_setres(IWICBitmap *i, double x, double y) { return E_NOTIMPL; }
static IWICBitmapVtbl mw_vtbl = { mw_qi, mw_addref, mw_release, mw_getsize, mw_getpf, mw_getres, mw_copypal, mw_copypix, mw_lock, mw_setpal, mw_setres };
static MockWic *ml_of(IWICBitmapLock *l) { return ((MockWicLock *)l)->owner; }
static HRESULT WINAPI ml_qi(IWICBitmapLock *l, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IWICBitmapLock)) { *out = l; InterlockedIncrement(&ml_of(l)->lock_refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ml_addref(IWICBitmapLock *l) { return (ULONG)InterlockedIncrement(&ml_of(l)->lock_refs); }
static ULONG WINAPI ml_release(IWICBitmapLock *l) { return (ULONG)InterlockedDecrement(&ml_of(l)->lock_refs); }
static HRESULT WINAPI ml_getsize(IWICBitmapLock *l, UINT *w, UINT *h) { *w = 64; *h = 64; return S_OK; }
static HRESULT WINAPI ml_getstride(IWICBitmapLock *l, UINT *s) { *s = ml_of(l)->stride; return S_OK; }
static HRESULT WINAPI ml_getdata(IWICBitmapLock *l, UINT *size, BYTE **data) { *size = ml_of(l)->size; *data = ml_of(l)->data; return S_OK; }
static HRESULT WINAPI ml_getpf(IWICBitmapLock *l, WICPixelFormatGUID *pf) { *pf = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static IWICBitmapLockVtbl ml_vtbl = { ml_qi, ml_addref, ml_release, ml_getsize, ml_getstride, ml_getdata, ml_getpf };

/* one frame cleared to red on a 64x64 target over the mock: the EndDraw result */
static HRESULT wic_lock_frame(BYTE *page_end, UINT stride, UINT size, BOOL null_data)
{
    MockWic mw;
    memset(&mw, 0, sizeof mw);
    mw.iface.lpVtbl = &mw_vtbl;
    mw.lock.iface.lpVtbl = &ml_vtbl;
    mw.lock.owner = &mw;
    mw.ref = 1;
    mw.stride = stride;
    mw.size = size;
    mw.data = null_data ? NULL : page_end - size;   /* the last byte the lock reports is the last readable one */
    D2D1_RENDER_TARGET_PROPERTIES p = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 0, 0, 0, 0 };
    ID2D1RenderTarget *rt = NULL;
    HRESULT hr = ID2D1Factory_CreateWicBitmapRenderTarget(factory, &mw.iface, &p, &rt);
    ok(hr == S_OK && rt, "mock WIC target: %#lx", hr);
    if (!rt) return E_FAIL;
    ID2D1RenderTarget_BeginDraw(rt);
    clear(rt, 1, 0, 0, 1);
    hr = end(rt);
    ok(mw.lock_refs == 0, "WIC lock released after EndDraw (refs %ld)", mw.lock_refs);
    ID2D1RenderTarget_Release(rt);
    ok(mw.ref == 1, "mock WIC bitmap released with the target (refs %ld)", mw.ref);
    return hr;
}

static void test_wic_lock_bounds(void)
{
    const HRESULT insufficient = (HRESULT)0x88982F8C;   /* WINCODEC_ERR_INSUFFICIENTBUFFER */
    SIZE_T span = 64 * 1024;
    BYTE *mem = VirtualAlloc(NULL, span + 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    ok(mem && VirtualProtect(mem + span, 4096, PAGE_NOACCESS, &old), "guard page");
    if (!mem) return;
    BYTE *end_ = mem + span;
    /* fits: stride 256, rows packed; red lands in the first and the last pixel */
    memset(mem, 0xAB, span);
    HRESULT hr = wic_lock_frame(end_, 256, 256 * 64, FALSE);
    BYTE *d = end_ - 256 * 64;
    ok(hr == S_OK && d[0] == 0 && d[1] == 0 && d[2] == 0xff && d[3] == 0xff, "WIC lock fits: %#lx %02x%02x%02x%02x", hr, d[0], d[1], d[2], d[3]);
    ok(end_[-1] == 0xff && end_[-2] == 0xff, "last pixel written");
    /* exact fit with padding rows: stride*(h-1) + w*4, the last row ends at the guard page */
    memset(mem, 0xAB, span);
    hr = wic_lock_frame(end_, 300, 300 * 63 + 256, FALSE);
    d = end_ - (300 * 63 + 256);
    ok(hr == S_OK && d[2] == 0xff && end_[-2] == 0xff && d[256] == 0xAB, "WIC lock exact fit: %#lx", hr);
    /* a buffer shorter than the image: nothing read or written past it */
    memset(mem, 0xAB, span);
    hr = wic_lock_frame(end_, 256, 100, FALSE);
    ok(hr == insufficient, "WIC lock of 100 bytes: %#lx", hr);
    ok(end_[-100] == 0xAB && end_[-1] == 0xAB, "short WIC buffer untouched");
    /* one byte short of the exact fit */
    hr = wic_lock_frame(end_, 300, 300 * 63 + 255, FALSE);
    ok(hr == insufficient, "WIC lock one byte short: %#lx", hr);
    /* a stride below a row of pixels */
    hr = wic_lock_frame(end_, 252, 256 * 64, FALSE);
    ok(hr == insufficient, "WIC lock stride 252 for 64 pixels: %#lx", hr);
    /* no data pointer */
    hr = wic_lock_frame(end_, 256, 256 * 64, TRUE);
    ok(hr == E_POINTER, "WIC lock without data: %#lx", hr);
    VirtualFree(mem, 0, MEM_RELEASE);
}

static void test_wic_target(void)
{
    IWICImagingFactory *wf = NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wf);
    ok(hr == S_OK && wf, "WIC factory: %#lx", hr);
    if (!wf) return;
    IWICBitmap *wb = NULL;
    hr = IWICImagingFactory_CreateBitmap(wf, 16, 16, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb);
    ok(hr == S_OK && wb, "WIC bitmap: %#lx", hr);
    D2D1_RENDER_TARGET_PROPERTIES p = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 0, 0, 0, 0 };
    ID2D1RenderTarget *rt = NULL;
    hr = ID2D1Factory_CreateWicBitmapRenderTarget(factory, wb, &p, &rt);
    ok(hr == S_OK && rt, "CreateWicBitmapRenderTarget: %#lx", hr);
    if (rt) {
        ID2D1SolidColorBrush *b = solid(rt, 0, 0, 1, 1);
        ID2D1RenderTarget_BeginDraw(rt);
        clear(rt, 1, 0, 0, 1);
        D2D1_RECT_F r = { 8, 0, 16, 16 };
        ID2D1RenderTarget_FillRectangle(rt, &r, (ID2D1Brush *)b);
        hr = end(rt);
        ok(hr == S_OK, "WIC EndDraw: %#lx", hr);
        DWORD px[16 * 16] = { 0 };
        hr = IWICBitmap_CopyPixels(wb, NULL, 64, sizeof px, (BYTE *)px);
        ok(hr == S_OK && px[3] == 0xffff0000 && px[12] == 0xff0000ff, "WIC pixels %08lx %08lx", (unsigned long)px[3], (unsigned long)px[12]);
        /* the WIC bitmap as a Direct2D bitmap */
        ID2D1Bitmap *db = NULL;
        hr = ID2D1RenderTarget_CreateBitmapFromWicBitmap(rt, (IWICBitmapSource *)wb, NULL, &db);
        ok(hr == S_OK && db, "CreateBitmapFromWicBitmap: %#lx", hr);
        if (db) {
            D2D1_SIZE_U s = bmp_pixel_size(db);
            ok(s.width == 16 && s.height == 16, "WIC bitmap size %u", s.width);
            ID2D1Bitmap_Release(db);
        }
        ID2D1SolidColorBrush_Release(b);
        ID2D1RenderTarget_Release(rt);
    }
    /* bug: every WIC/DC/HWND target had its own Direct2D device on the factory's one D3D11 device
     * and bound its pipeline only once, so after target B drew, A drew with B's constants (A's
     * blue fill lost). Two WIC targets and an HWND target, drawn interleaved. */
    {
        IWICBitmap *wa = NULL, *wb2 = NULL;
        IWICImagingFactory_CreateBitmap(wf, 16, 16, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wa);
        IWICImagingFactory_CreateBitmap(wf, 16, 16, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb2);
        WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"D2D1Wic" };
        RegisterClassW(&wc);
        HWND hwnd = CreateWindowW(L"D2D1Wic", L"d2d1", WS_POPUP | WS_VISIBLE, 0, 0, 32, 32, NULL, NULL, wc.hInstance, NULL);
        D2D1_RENDER_TARGET_PROPERTIES hp0 = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_UNKNOWN, D2D1_ALPHA_MODE_UNKNOWN }, 0, 0, 0, 0 };
        D2D1_HWND_RENDER_TARGET_PROPERTIES hp = { hwnd, { 32, 32 }, D2D1_PRESENT_OPTIONS_IMMEDIATELY };
        ID2D1RenderTarget *ra = NULL, *rb = NULL;
        ID2D1HwndRenderTarget *rh = NULL;
        ID2D1Factory_CreateWicBitmapRenderTarget(factory, wa, &p, &ra);
        ID2D1Factory_CreateWicBitmapRenderTarget(factory, wb2, &p, &rb);
        hr = ID2D1Factory_CreateHwndRenderTarget(factory, &hp0, &hp, &rh);
        ok(ra && rb && rh, "three targets: %#lx", hr);
        if (ra && rb && rh) {
            ID2D1SolidColorBrush *blue = solid(ra, 0, 0, 1, 1), *red = solid(rb, 1, 0, 0, 1), *green = solid((ID2D1RenderTarget *)rh, 0, 1, 0, 1);
            D2D1_RECT_F left = { 0, 0, 8, 16 }, right = { 8, 0, 16, 16 };
            D2D1_ELLIPSE el = { { 16, 16 }, 10, 10 };
            ID2D1RenderTarget_BeginDraw(ra);
            ID2D1RenderTarget_BeginDraw(rb);
            ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)rh);
            clear(ra, 0, 0, 0, 1);
            clear(rb, 0, 0, 0, 1);
            ID2D1RenderTarget_FillRectangle(rb, &right, (ID2D1Brush *)red);
            ID2D1RenderTarget_FillEllipse((ID2D1RenderTarget *)rh, &el, (ID2D1Brush *)green);
            ID2D1RenderTarget_FillRectangle(ra, &left, (ID2D1Brush *)blue);
            ok(end(rb) == S_OK, "B EndDraw");
            ID2D1RenderTarget_FillRectangle(ra, &right, (ID2D1Brush *)blue);
            ok(end((ID2D1RenderTarget *)rh) == S_OK, "HWND EndDraw");
            ok(end(ra) == S_OK, "A EndDraw");
            DWORD pa[256] = { 0 }, pb[256] = { 0 };
            IWICBitmap_CopyPixels(wa, NULL, 64, sizeof pa, (BYTE *)pa);
            IWICBitmap_CopyPixels(wb2, NULL, 64, sizeof pb, (BYTE *)pb);
            ok(pa[3] == 0xff0000ff && pa[12] == 0xff0000ff, "A: blue on both halves: %08lx %08lx", (unsigned long)pa[3], (unsigned long)pa[12]);
            ok(pb[3] == 0xff000000 && pb[12] == 0xffff0000, "B: black and red: %08lx %08lx", (unsigned long)pb[3], (unsigned long)pb[12]);
            ID2D1SolidColorBrush_Release(blue);
            ID2D1SolidColorBrush_Release(red);
            ID2D1SolidColorBrush_Release(green);
        }
        if (rh) ID2D1HwndRenderTarget_Release(rh);
        if (rb) ID2D1RenderTarget_Release(rb);
        if (ra) ID2D1RenderTarget_Release(ra);
        DestroyWindow(hwnd);
        if (wa) IWICBitmap_Release(wa);
        if (wb2) IWICBitmap_Release(wb2);
    }
    IWICBitmap *gray = NULL;
    IWICImagingFactory_CreateBitmap(wf, 4, 4, &GUID_WICPixelFormat8bppGray, WICBitmapCacheOnLoad, &gray);
    hr = ID2D1Factory_CreateWicBitmapRenderTarget(factory, gray, &p, &rt);
    ok(hr == D2DERR_UNSUPPORTED_PIXEL_FORMAT, "gray WIC target: %#lx", hr);
    if (gray) IWICBitmap_Release(gray);
    IWICBitmap_Release(wb);
    IWICImagingFactory_Release(wf);
}

static void test_hwnd_target(void)
{
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"D2D1Test" };
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowW(L"D2D1Test", L"d2d1", WS_POPUP | WS_VISIBLE, 0, 0, 96, 80, NULL, NULL, wc.hInstance, NULL);
    D2D1_RENDER_TARGET_PROPERTIES p = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_UNKNOWN, D2D1_ALPHA_MODE_UNKNOWN }, 0, 0, 0, 0 };
    D2D1_HWND_RENDER_TARGET_PROPERTIES hp = { (HWND)(ULONG_PTR)0xdead0, { 0, 0 }, D2D1_PRESENT_OPTIONS_NONE };
    ID2D1HwndRenderTarget *rt = NULL;
    HRESULT hr = ID2D1Factory_CreateHwndRenderTarget(factory, &p, &hp, &rt);
    ok(FAILED(hr) && !rt, "invalid window: %#lx", hr);
    hp.hwnd = hwnd;
    hr = ID2D1Factory_CreateHwndRenderTarget(factory, &p, &hp, &rt);
    ok(hr == S_OK && rt, "CreateHwndRenderTarget: %#lx", hr);
    if (rt) {
        ID2D1RenderTarget *r = (ID2D1RenderTarget *)rt;
        D2D1_SIZE_U s = rt_pixel_size(r);
        D2D1_PIXEL_FORMAT pf = rt_format(r);
        ok(s.width == 96 && s.height == 80, "HWND target size %ux%u", s.width, s.height);
        ok(pf.format == DXGI_FORMAT_B8G8R8A8_UNORM && pf.alphaMode == D2D1_ALPHA_MODE_IGNORE, "HWND format %u %u", pf.format, pf.alphaMode);
        ok(ID2D1HwndRenderTarget_GetHwnd(rt) == hwnd, "GetHwnd");
        ok(ID2D1HwndRenderTarget_CheckWindowState(rt) == D2D1_WINDOW_STATE_NONE, "CheckWindowState");
        ID2D1SolidColorBrush *b = solid(r, 0, 0.5f, 1, 1);
        for (int i = 0; i < 3; i++) {
            ID2D1RenderTarget_BeginDraw(r);
            clear(r, 0.2f, 0.2f, 0.2f, 1);
            D2D1_ELLIPSE e = { { 48, 40 }, 20.f + i, 20 };
            ID2D1RenderTarget_FillEllipse(r, &e, (ID2D1Brush *)b);
            hr = end(r);
            ok(hr == S_OK, "HWND EndDraw %d: %#lx", i, hr);
        }
        D2D1_SIZE_U ns = { 40, 30 };
        hr = ID2D1HwndRenderTarget_Resize(rt, &ns);
        ok(hr == S_OK, "Resize: %#lx", hr);
        s = rt_pixel_size(r);
        ok(s.width == 40 && s.height == 30, "resized %ux%u", s.width, s.height);
        ID2D1RenderTarget_BeginDraw(r);
        clear(r, 0, 0, 0, 1);
        ok(end(r) == S_OK, "EndDraw after Resize");
        ok(ID2D1HwndRenderTarget_Resize(rt, NULL) == E_INVALIDARG, "Resize(NULL)");
        ID2D1SolidColorBrush_Release(b);
        ID2D1HwndRenderTarget_Release(rt);
    }
    DestroyWindow(hwnd);

    /* minimised: EndDraw succeeds without presenting (no waiting on a hidden surface), and
     * CheckWindowState says occluded until the window is back */
    hwnd = CreateWindowW(L"D2D1Test", L"d2d1", WS_POPUP | WS_VISIBLE, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    hp.hwnd = hwnd;
    rt = NULL;
    hr = ID2D1Factory_CreateHwndRenderTarget(factory, &p, &hp, &rt);
    ShowWindow(hwnd, SW_MINIMIZE);
    if (rt && IsIconic(hwnd)) {
        ID2D1RenderTarget *r = (ID2D1RenderTarget *)rt;
        ok(ID2D1HwndRenderTarget_CheckWindowState(rt) == D2D1_WINDOW_STATE_OCCLUDED, "minimised: occluded");
        DWORD t0 = GetTickCount();
        for (int i = 0; i < 20; i++) {
            ID2D1RenderTarget_BeginDraw(r);
            clear(r, 0, 0, 1, 1);
            hr = end(r);
        }
        ok(hr == S_OK, "minimised EndDraw: %#lx", hr);
        ok(GetTickCount() - t0 < 2000, "minimised frames do not wait for the display");
        ShowWindow(hwnd, SW_RESTORE);
        ok(ID2D1HwndRenderTarget_CheckWindowState(rt) == D2D1_WINDOW_STATE_NONE, "restored");
    } else printf("skip minimised HWND target: %#lx, no minimise\n", hr);
    if (rt) ID2D1HwndRenderTarget_Release(rt);
    DestroyWindow(hwnd);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_factory();
    if (!factory) { printf("D2D1 FAIL (no factory)\n"); return 1; }
    test_geometry();
    test_math();
    if (argc < 2 || strcmp(argv[1], "nogpu")) {
        D3D_FEATURE_LEVEL fl;
        /* not linked: "nogpu" has to run without a d3d11.dll */
        PFN_D3D11_CREATE_DEVICE create = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(LoadLibraryA("d3d11.dll"), "D3D11CreateDevice");
        HRESULT hr = !create ? E_FAIL : create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, &fl, &ctx);
        ok(hr == S_OK, "D3D11CreateDevice: %#lx", hr);
        if (SUCCEEDED(hr)) {
            test_dxgi_target();
            test_device_context();
            test_command_list();
            test_list_scene();
            test_image_brush();
            test_layer_textures();
            test_frozen_brushes();
            test_color_context();
            test_versions();
            test_linear_targets();
            test_dc_target();
            test_wic_target();
            test_wic_lock_bounds();
            test_hwnd_target();
            ID3D11DeviceContext_Release(ctx);
            ID3D11Device_Release(dev);
        }
    }
    ID2D1Factory_Release(factory);
    if (SUCCEEDED(co_hr)) CoUninitialize();
    printf("%d checks, %d failures\n%s\n", checks, failures, failures ? "D2D1 FAIL" : "D2D1 OK");
    return failures ? 1 : 0;
}
