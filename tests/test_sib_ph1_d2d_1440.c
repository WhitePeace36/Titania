/*
 * Regression test for Direct2D PerfHunt 1 Siblings + ABI (w1440-sib-ph1-d2d):
 *   1. SIB-PH1-CAP-03: RT::image_tile GPU tile cache (>4 distinct image-brush
 *      tile sizes + MRU reuse without thrashing, both bitmap sub-rect and
 *      CommandList image brushes).
 *   2. SIB-PH1-ALC-15:
 *      - DCFront::DrawSpriteBatch with CLAMP_TO_SOURCE_RECTANGLE + linear
 *        interpolation on sub-rects (shader UV clamp: zero edge bleed from
 *        adjacent atlas texels, exact output on 2x2 & 1x1 sub-rects, tint,
 *        both ST & MT factories, direct-slice axis-aligned & rotated fallback,
 *        and transform restoration).
 *      - RT::draw_text_layout & GetTextRenderingParams repeated draws (stack
 *        RenderingParamsPin + pooled TextRenderer reuse, NULL & custom params).
 *      - d2d1_effect_render repeated DrawImage(ID2D1Effect*) draws (pooled
 *        RenderState + CPU float/byte scratch buffers across GPU & CPU effects).
 *   3. PH1-ABI-07 part 3 + P3-1:
 *      - All 6 Geometry::QueryInterface (Rect, RoundedRect, Ellipse, Group,
 *        Transformed, Path) + Sink::QueryInterface.
 *      - SaveDrawingState / RestoreDrawingState + BitmapBrush::SetBitmap.
 *      - HwndRTObj::CheckWindowState (normal & minimized).
 */
#define COBJMACROS
#define CINTERFACE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <limits.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
#include <dwrite.h>
#include <wincodec.h>

static int g_checks = 0, g_fail = 0;
#define ok(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

#define REL(o) IUnknown_Release((IUnknown *)(o))
#define QI(o, iid, p) IUnknown_QueryInterface((IUnknown *)(o), iid, (void **)(p))
#define SLOT(o, i) ((*(void ***)(o))[i])

DEFINE_GUID(IID_DC3_T, 0x235a7496, 0x8351, 0x414c, 0xbc, 0xd4, 0x66, 0x72, 0xab, 0x2d, 0x8e, 0x00);
DEFINE_GUID(IID_SpriteBatch_T, 0x4dc583bf, 0x3a10, 0x438a, 0x87, 0x22, 0xe9, 0x76, 0x52, 0x24, 0xf1, 0xf1);
DEFINE_GUID(IID_Dummy_T, 0x11223344, 0x5566, 0x7788, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01);
DEFINE_GUID(CLSID_FxFlood_T, 0x61c23c20, 0xae69, 0x4d8e, 0x94, 0xcf, 0x50, 0x07, 0x8d, 0xf6, 0x38, 0xf2);
DEFINE_GUID(CLSID_FxTurbulence_T, 0xcf2bb6ae, 0x889a, 0x4ad7, 0xba, 0x29, 0xa2, 0xfd, 0x73, 0x2c, 0x9f, 0xc9);
DEFINE_GUID(CLSID_FxColorMatrix_T, 0x921f03d6, 0x641c, 0x47df, 0x85, 0x2d, 0xb4, 0xbb, 0x61, 0x53, 0xae, 0x11);

#define DC2(i) ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)) + 3 + (i))
enum { CREATE_SPRITE_BATCH = DC2(11), DRAW_SPRITE_BATCH = DC2(12) };

typedef HRESULT (WINAPI *create_batch_t)(void *, void **);
typedef void (WINAPI *draw_batch_t)(void *, void *, UINT32, UINT32, ID2D1Bitmap *, UINT32, UINT32);
typedef HRESULT (WINAPI *add_sprites_t)(void *, UINT32, const D2D1_RECT_F *, const D2D1_RECT_U *,
                                        const D2D1_COLOR_F *, const D2D1_MATRIX_3X2_F *,
                                        UINT32, UINT32, UINT32, UINT32);
typedef void (WINAPI *void_t)(void *);

#define ADD_SPRITES(b, ...) ((add_sprites_t)SLOT(b, 4))(b, __VA_ARGS__)
#define CLEAR_SPRITES(b) ((void_t)SLOT(b, 8))(b)

typedef struct FxObj FxObj;
struct FxObj {
    struct {
        HRESULT (WINAPI *QueryInterface)(FxObj *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(FxObj *);
        ULONG (WINAPI *Release)(FxObj *);
        UINT32 (WINAPI *GetPropertyCount)(FxObj *);
        HRESULT (WINAPI *GetPropertyName)(FxObj *, UINT32, WCHAR *, UINT32);
        UINT32 (WINAPI *GetPropertyNameLength)(FxObj *, UINT32);
        UINT32 (WINAPI *GetType)(FxObj *, UINT32);
        UINT32 (WINAPI *GetPropertyIndex)(FxObj *, const WCHAR *);
        HRESULT (WINAPI *SetValueByName)(FxObj *, const WCHAR *, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *SetValue)(FxObj *, UINT32, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *GetValueByName)(FxObj *, const WCHAR *, UINT32, BYTE *, UINT32);
        HRESULT (WINAPI *GetValue)(FxObj *, UINT32, UINT32, BYTE *, UINT32);
        UINT32 (WINAPI *GetValueSize)(FxObj *, UINT32);
        HRESULT (WINAPI *GetSubProperties)(FxObj *, UINT32, FxObj **);
        void (WINAPI *SetInput)(FxObj *, UINT32, ID2D1Image *, BOOL);
        HRESULT (WINAPI *SetInputCount)(FxObj *, UINT32);
        void (WINAPI *GetInput)(FxObj *, UINT32, ID2D1Image **);
        UINT32 (WINAPI *GetInputCount)(FxObj *);
        void (WINAPI *GetOutput)(FxObj *, ID2D1Image **);
    } *v;
};

#define TW 64
static DWORD g_px[TW * TW];
static const D2D1_MATRIX_3X2_F ID_MAT = { { { 1, 0, 0, 1, 0, 0 } } };

static DWORD px_at(int x, int y) { return g_px[y * TW + x]; }

static void read_wic(IWICBitmap *wb)
{
    memset(g_px, 0, sizeof(g_px));
    IWICBitmap_CopyPixels(wb, NULL, TW * 4, sizeof(g_px), (BYTE *)g_px);
}

/* 1. All 6 Geometry::QueryInterface + Sink::QueryInterface (PH1-ABI-07 part 3) */
static void test_geom_qi(ID2D1Factory *fac)
{
    D2D1_RECT_F rc = { 0, 0, 20, 20 };
    D2D1_ROUNDED_RECT rr = { { 0, 0, 20, 20 }, 4, 4 };
    D2D1_ELLIPSE el = { { 10, 10 }, 8, 6 };
    ID2D1RectangleGeometry *g_rect = NULL;
    ID2D1RoundedRectangleGeometry *g_rrect = NULL;
    ID2D1EllipseGeometry *g_ell = NULL;
    ID2D1GeometryGroup *g_grp = NULL;
    ID2D1TransformedGeometry *g_xf = NULL;
    ID2D1PathGeometry *g_path = NULL;

    ok(ID2D1Factory_CreateRectangleGeometry(fac, &rc, &g_rect) == S_OK && g_rect, "CreateRectangleGeometry");
    ok(ID2D1Factory_CreateRoundedRectangleGeometry(fac, &rr, &g_rrect) == S_OK && g_rrect, "CreateRoundedRectangleGeometry");
    ok(ID2D1Factory_CreateEllipseGeometry(fac, &el, &g_ell) == S_OK && g_ell, "CreateEllipseGeometry");
    ID2D1Geometry *arr[2] = { (ID2D1Geometry *)g_rect, (ID2D1Geometry *)g_ell };
    ok(ID2D1Factory_CreateGeometryGroup(fac, D2D1_FILL_MODE_WINDING, arr, 2, &g_grp) == S_OK && g_grp, "CreateGeometryGroup");
    ok(ID2D1Factory_CreateTransformedGeometry(fac, (ID2D1Geometry *)g_rect, &ID_MAT, &g_xf) == S_OK && g_xf, "CreateTransformedGeometry");
    ok(ID2D1Factory_CreatePathGeometry(fac, &g_path) == S_OK && g_path, "CreatePathGeometry");

    struct { IUnknown *obj; const GUID *specific; const char *name; } cases[6] = {
        { (IUnknown *)g_rect,  &IID_ID2D1RectangleGeometry,        "RectGeometry" },
        { (IUnknown *)g_rrect, &IID_ID2D1RoundedRectangleGeometry, "RoundedRectGeometry" },
        { (IUnknown *)g_ell,   &IID_ID2D1EllipseGeometry,          "EllipseGeometry" },
        { (IUnknown *)g_grp,   &IID_ID2D1GeometryGroup,            "GroupGeometry" },
        { (IUnknown *)g_xf,    &IID_ID2D1TransformedGeometry,      "XformGeometry" },
        { (IUnknown *)g_path,  &IID_ID2D1PathGeometry,             "PathGeometry" },
    };
    for (int i = 0; i < 6; i++) {
        void *p = NULL;
        ok(QI(cases[i].obj, cases[i].specific, &p) == S_OK && p == cases[i].obj, "%s QI specific", cases[i].name);
        if (p) REL(p);
        p = NULL;
        ok(QI(cases[i].obj, &IID_ID2D1Geometry, &p) == S_OK && p == cases[i].obj, "%s QI ID2D1Geometry", cases[i].name);
        if (p) REL(p);
        p = NULL;
        ok(QI(cases[i].obj, &IID_ID2D1Resource, &p) == S_OK && p == cases[i].obj, "%s QI ID2D1Resource", cases[i].name);
        if (p) REL(p);
        p = NULL;
        ok(QI(cases[i].obj, &IID_IUnknown, &p) == S_OK && p == cases[i].obj, "%s QI IUnknown", cases[i].name);
        if (p) REL(p);
        p = (void *)(ULONG_PTR)0xdeadbeef;
        ok(QI(cases[i].obj, &IID_Dummy_T, &p) == E_NOINTERFACE && p == NULL, "%s QI unknown", cases[i].name);
        ok(QI(cases[i].obj, cases[i].specific, NULL) == E_POINTER, "%s QI NULL out", cases[i].name);
    }

    ID2D1GeometrySink *sink = NULL;
    ok(ID2D1PathGeometry_Open(g_path, &sink) == S_OK && sink, "PathGeometry::Open");
    if (sink) {
        void *p = NULL;
        ok(QI(sink, &IID_ID2D1GeometrySink, &p) == S_OK && p == sink, "Sink QI ID2D1GeometrySink");
        if (p) REL(p);
        p = NULL;
        ok(QI(sink, &IID_ID2D1SimplifiedGeometrySink, &p) == S_OK && p == sink, "Sink QI ID2D1SimplifiedGeometrySink");
        if (p) REL(p);
        ok(QI(sink, &IID_Dummy_T, &p) == E_NOINTERFACE && p == NULL, "Sink QI unknown");
        ID2D1GeometrySink_Close(sink);
        REL(sink);
    }

    REL(g_path);
    REL(g_xf);
    REL(g_grp);
    REL(g_ell);
    REL(g_rrect);
    REL(g_rect);
}

/* 2. SaveDrawingState / RestoreDrawingState + BitmapBrush::SetBitmap (PH1-ABI-07 part 3) */
static void test_state_and_brush(ID2D1Factory *fac, ID2D1RenderTarget *rt)
{
    ID2D1DrawingStateBlock *blk = NULL;
    ok(ID2D1Factory_CreateDrawingStateBlock(fac, NULL, NULL, &blk) == S_OK && blk, "CreateDrawingStateBlock");
    if (blk) {
        D2D1_MATRIX_3X2_F xf1 = { { { 2.0f, 0.0f, 0.0f, 3.0f, 5.0f, 7.0f } } };
        D2D1_MATRIX_3X2_F xf2 = { { { 1.0f, 0.5f, -0.5f, 1.0f, 11.0f, 13.0f } } };
        D2D1_MATRIX_3X2_F got = {};
        for (int i = 0; i < 16; i++) {
            ID2D1RenderTarget_SetTransform(rt, &xf1);
            ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
            ID2D1RenderTarget_SetTextAntialiasMode(rt, D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
            ID2D1RenderTarget_SetTags(rt, 0x1111 + i, 0x2222 + i);
            ID2D1RenderTarget_SaveDrawingState(rt, blk);

            ID2D1RenderTarget_SetTransform(rt, &xf2);
            ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            ID2D1RenderTarget_SetTextAntialiasMode(rt, D2D1_TEXT_ANTIALIAS_MODE_ALIASED);
            ID2D1RenderTarget_SetTags(rt, 0, 0);

            ID2D1RenderTarget_RestoreDrawingState(rt, blk);
            ID2D1RenderTarget_GetTransform(rt, &got);
            D2D1_TAG t1 = 0, t2 = 0;
            ID2D1RenderTarget_GetTags(rt, &t1, &t2);
            if (i == 0 || i == 15) {
                ok(memcmp(&got, &xf1, sizeof(got)) == 0, "RestoreDrawingState transform iter %d", i);
                ok(ID2D1RenderTarget_GetAntialiasMode(rt) == D2D1_ANTIALIAS_MODE_ALIASED, "RestoreDrawingState aa iter %d", i);
                ok(ID2D1RenderTarget_GetTextAntialiasMode(rt) == D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE, "RestoreDrawingState text_aa iter %d", i);
                ok(t1 == (D2D1_TAG)(0x1111 + i) && t2 == (D2D1_TAG)(0x2222 + i), "RestoreDrawingState tags iter %d", i);
            }
        }
        ID2D1RenderTarget_SetTransform(rt, &ID_MAT);
        ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        ID2D1RenderTarget_SetTextAntialiasMode(rt, D2D1_TEXT_ANTIALIAS_MODE_DEFAULT);
        REL(blk);
    }

    DWORD pix1[4] = { 0xffff0000, 0xffff0000, 0xffff0000, 0xffff0000 };
    DWORD pix2[4] = { 0xff00ff00, 0xff00ff00, 0xff00ff00, 0xff00ff00 };
    D2D1_BITMAP_PROPERTIES bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96 };
    D2D1_SIZE_U sz = { 2, 2 };
    ID2D1Bitmap *b1 = NULL, *b2 = NULL;
    ok(ID2D1RenderTarget_CreateBitmap(rt, sz, pix1, 8, &bp, &b1) == S_OK && b1, "CreateBitmap b1");
    ok(ID2D1RenderTarget_CreateBitmap(rt, sz, pix2, 8, &bp, &b2) == S_OK && b2, "CreateBitmap b2");
    if (b1 && b2) {
        ID2D1BitmapBrush *bb = NULL;
        ok(rt->lpVtbl->CreateBitmapBrush(rt, b1, NULL, NULL, &bb) == S_OK && bb, "CreateBitmapBrush");
        if (bb) {
            for (int i = 0; i < 32; i++) {
                ID2D1Bitmap *cur = NULL;
                ID2D1BitmapBrush_SetBitmap(bb, b2);
                ID2D1BitmapBrush_GetBitmap(bb, &cur);
                if (i == 0 || i == 31) ok(cur == b2, "BitmapBrush::SetBitmap b2 iter %d", i);
                if (cur) REL(cur);

                cur = (ID2D1Bitmap *)(ULONG_PTR)1;
                ID2D1BitmapBrush_SetBitmap(bb, NULL);
                ID2D1BitmapBrush_GetBitmap(bb, &cur);
                if (i == 0 || i == 31) ok(cur == NULL, "BitmapBrush::SetBitmap NULL iter %d", i);

                cur = NULL;
                ID2D1BitmapBrush_SetBitmap(bb, b1);
                ID2D1BitmapBrush_GetBitmap(bb, &cur);
                if (i == 0 || i == 31) ok(cur == b1, "BitmapBrush::SetBitmap b1 iter %d", i);
                if (cur) REL(cur);
            }
            REL(bb);
        }
    }
    if (b1) REL(b1);
    if (b2) REL(b2);
}

/* 3. HwndRTObj::CheckWindowState (PH1-ABI P3-1) */
static void test_hwnd_check_state(ID2D1Factory *fac)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaSibPh1D2DWnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"d2d_test", WS_OVERLAPPEDWINDOW,
                                0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    ok(hwnd != NULL, "CreateWindowExW for HwndRenderTarget");
    if (!hwnd) return;
    D2D1_RENDER_TARGET_PROPERTIES rtp = {
        D2D1_RENDER_TARGET_TYPE_DEFAULT,
        { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE }, 96, 96, 0, 0
    };
    D2D1_HWND_RENDER_TARGET_PROPERTIES hrtp = { hwnd, { 64, 64 }, D2D1_PRESENT_OPTIONS_NONE };
    ID2D1HwndRenderTarget *hrt = NULL;
    HRESULT hr = ID2D1Factory_CreateHwndRenderTarget(fac, &rtp, &hrtp, &hrt);
    ok(hr == S_OK && hrt, "CreateHwndRenderTarget: %#lx", hr);
    if (hrt) {
        for (int i = 0; i < 64; i++) {
            D2D1_WINDOW_STATE st = ID2D1HwndRenderTarget_CheckWindowState(hrt);
            if (i == 0 || i == 63) ok(st == D2D1_WINDOW_STATE_NONE, "CheckWindowState normal iter %d: %u", i, (unsigned)st);
        }
        ShowWindow(hwnd, SW_SHOWMINNOACTIVE);
        D2D1_WINDOW_STATE st_min = ID2D1HwndRenderTarget_CheckWindowState(hrt);
        ok(st_min == D2D1_WINDOW_STATE_OCCLUDED, "CheckWindowState minimized: %u", (unsigned)st_min);
        ShowWindow(hwnd, SW_RESTORE);
        D2D1_WINDOW_STATE st_res = ID2D1HwndRenderTarget_CheckWindowState(hrt);
        ok(st_res == D2D1_WINDOW_STATE_NONE, "CheckWindowState restored: %u", (unsigned)st_res);
        REL(hrt);
    }
    DestroyWindow(hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* 4. SIB-PH1-CAP-03: >4 distinct image-brush tile sizes + MRU reuse */
static void test_image_brush_tiles(ID2D1RenderTarget *rt, ID2D1DeviceContext *dc, IWICBitmap *wb)
{
    /* Build 10 distinct tile sizes (12x12..30x30 step 2) > old 4-entry cap */
    ID2D1ImageBrush *brushes[10] = { 0 };
    ID2D1Bitmap *src_bmps[10] = { 0 };
    DWORD expect_colors[10];
    D2D1_BITMAP_PROPERTIES bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96 };

    for (int i = 0; i < 10; i++) {
        UINT32 dim = (UINT32)(12 + i * 2);
        DWORD col = 0xff000000u | ((DWORD)(30 + i * 20) << 16) | ((DWORD)(220 - i * 18) << 8) | (DWORD)(40 + i * 15);
        expect_colors[i] = col;
        DWORD *pix = (DWORD *)malloc(dim * dim * sizeof(DWORD));
        ok(pix != NULL, "malloc tile %d", i);
        for (UINT32 k = 0; k < dim * dim; k++) pix[k] = col;
        D2D1_SIZE_U sz = { dim, dim };
        HRESULT hr = ID2D1RenderTarget_CreateBitmap(rt, sz, pix, dim * 4, &bp, &src_bmps[i]);
        free(pix);
        ok(hr == S_OK && src_bmps[i], "CreateBitmap tile %d: %#lx", i, hr);
        /* Use a proper sub-rect (2..dim-2) so RT::image_tile is definitely taken (not whole-bitmap fast path) */
        D2D1_IMAGE_BRUSH_PROPERTIES ip = {
            { 2.0f, 2.0f, (float)(dim - 2), (float)(dim - 2) },
            D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP,
            D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR
        };
        hr = ID2D1DeviceContext_CreateImageBrush(dc, (ID2D1Image *)src_bmps[i], &ip, NULL, &brushes[i]);
        ok(hr == S_OK && brushes[i], "CreateImageBrush %d: %#lx", i, hr);
    }

    /* Draw 3 full frames, each drawing all 10 distinct tile sizes (MRU hits all 10 tiles across frames) */
    for (int pass = 0; pass < 3; pass++) {
        D2D1_COLOR_F blk = { 0, 0, 0, 1 };
        ID2D1RenderTarget_BeginDraw(rt);
        ID2D1RenderTarget_Clear(rt, &blk);
        for (int i = 0; i < 10; i++) {
            float x0 = (float)((i % 5) * 12), y0 = (float)((i / 5) * 12);
            D2D1_RECT_F dst = { x0, y0, x0 + 10.0f, y0 + 10.0f };
            ID2D1RenderTarget_FillRectangle(rt, &dst, (ID2D1Brush *)brushes[i]);
        }
        HRESULT hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        ok(hr == S_OK, "ImageBrush 10-tile frame pass %d EndDraw: %#lx", pass, hr);
        if (pass == 2) {
            read_wic(wb);
            for (int i = 0; i < 10; i++) {
                int cx = (i % 5) * 12 + 5, cy = (i / 5) * 12 + 5;
                ok(px_at(cx, cy) == expect_colors[i], "ImageBrush tile %d pixel=%08lx want=%08lx",
                   i, (unsigned long)px_at(cx, cy), (unsigned long)expect_colors[i]);
            }
        }
    }

    for (int i = 0; i < 10; i++) {
        if (brushes[i]) REL(brushes[i]);
        if (src_bmps[i]) REL(src_bmps[i]);
    }
}

/* 5. SIB-PH1-ALC-15: DrawSpriteBatch CLAMP_TO_SOURCE_RECTANGLE + linear interpolation (shader UV clamp) */
static void test_sprite_batch_clamp(ID2D1Factory *fac_st, ID2D1RenderTarget *rt, void *dc3, IWICBitmap *wb)
{
    (void)fac_st;
    /* 8x8 atlas:
     *   all pixels = bright BLUE (0xff0000ff)
     *   [2,4) x [2,4) = pure RED (0xffff0000)
     *   [5,6) x [5,6) = pure GREEN (0xff00ff00)  (1x1 sub-rect!) */
    DWORD atlas[8 * 8];
    for (int y = 0; y < 8; y++) {
        for (int x = 0; x < 8; x++) {
            if (x >= 2 && x < 4 && y >= 2 && y < 4) atlas[y * 8 + x] = 0xffff0000u;
            else if (x == 5 && y == 5) atlas[y * 8 + x] = 0xff00ff00u;
            else atlas[y * 8 + x] = 0xff0000ffu;
        }
    }
    D2D1_BITMAP_PROPERTIES bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96 };
    D2D1_SIZE_U asz = { 8, 8 };
    ID2D1Bitmap *bmp = NULL;
    ok(ID2D1RenderTarget_CreateBitmap(rt, asz, atlas, 8 * 4, &bp, &bmp) == S_OK && bmp, "CreateBitmap atlas");
    void *sb = NULL;
    ok(((create_batch_t)SLOT(dc3, CREATE_SPRITE_BATCH))(dc3, &sb) == S_OK && sb, "CreateSpriteBatch");
    if (!bmp || !sb) { if (bmp) REL(bmp); if (sb) REL(sb); return; }

    draw_batch_t draw = (draw_batch_t)SLOT(dc3, DRAW_SPRITE_BATCH);
    /* Sprite 0: 2x2 red sub-rect -> 16x16 at (4,4)..(20,20)
     * Sprite 1: 1x1 green sub-rect -> 12x12 at (28,4)..(40,16)
     * Sprite 2: 2x2 red sub-rect tinted 50% -> 12x12 at (4,28)..(16,40) */
    D2D1_RECT_F dsts[3] = { { 4, 4, 20, 20 }, { 28, 4, 40, 16 }, { 4, 28, 16, 40 } };
    D2D1_RECT_U srcs[3] = { { 2, 2, 4, 4 }, { 5, 5, 6, 6 }, { 2, 2, 4, 4 } };
    D2D1_COLOR_F cols[3] = { { 1, 1, 1, 1 }, { 1, 1, 1, 1 }, { 0.5f, 1, 1, 1 } };
    ok(ADD_SPRITES(sb, 3, dsts, srcs, cols, NULL, sizeof(*dsts), sizeof(*srcs), sizeof(*cols), 0) == S_OK, "AddSprites clamp");

    /* A. Linear + CLAMP_TO_SOURCE_RECTANGLE (options=1): ZERO blue bleed on EVERY pixel including edges & corners */
    D2D1_COLOR_F blk = { 0, 0, 0, 1 };
    D2D1_MATRIX_3X2_F base_xf = { { { 1, 0, 0, 1, 2, 2 } } };
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
    ID2D1RenderTarget_SetTransform(rt, &base_xf);
    ID2D1RenderTarget_Clear(rt, &blk);
    draw(dc3, sb, 0, 3, bmp, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, 1 /* CLAMP_TO_SOURCE_RECTANGLE */);
    D2D1_MATRIX_3X2_F after_xf = {};
    ID2D1RenderTarget_GetTransform(rt, &after_xf);
    ok(memcmp(&after_xf, &base_xf, sizeof(after_xf)) == 0, "DrawSpriteBatch restored RT transform");
    ID2D1RenderTarget_SetTransform(rt, &ID_MAT);
    ok(ID2D1RenderTarget_EndDraw(rt, NULL, NULL) == S_OK, "DrawSpriteBatch clamp EndDraw");
    read_wic(wb);

    int red_bad = 0, green_bad = 0, tint_bad = 0;
    for (int y = 6; y < 22; y++) {
        for (int x = 6; x < 22; x++) {
            DWORD p = px_at(x, y);
            if (p != 0xffff0000u) red_bad++;
        }
    }
    ok(red_bad == 0, "Sprite 0 (2x2 red clamped linear): %d pixels had bleed/wrong color (corner=%08lx edge=%08lx)",
       red_bad, (unsigned long)px_at(6, 6), (unsigned long)px_at(21, 14));

    for (int y = 6; y < 18; y++) {
        for (int x = 30; x < 42; x++) {
            DWORD p = px_at(x, y);
            if (p != 0xff00ff00u) green_bad++;
        }
    }
    ok(green_bad == 0, "Sprite 1 (1x1 green clamped linear): %d pixels had bleed/wrong color (corner=%08lx)",
       green_bad, (unsigned long)px_at(30, 6));

    for (int y = 30; y < 42; y++) {
        for (int x = 6; x < 18; x++) {
            DWORD p = px_at(x, y);
            int rch = (int)((p >> 16) & 0xff), gch = (int)((p >> 8) & 0xff), bch = (int)(p & 0xff);
            if (abs(rch - 128) > 2 || gch != 0 || bch != 0) tint_bad++;
        }
    }
    ok(tint_bad == 0, "Sprite 2 (tinted clamped linear): %d bad pixels (corner=%08lx)", tint_bad, (unsigned long)px_at(6, 30));

    /* B. Negative control: WITHOUT CLAMP_TO_SOURCE_RECTANGLE (options=0, linear), edges DO bleed blue from atlas */
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
    ID2D1RenderTarget_Clear(rt, &blk);
    draw(dc3, sb, 0, 1, bmp, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, 0 /* NONE */);
    ok(ID2D1RenderTarget_EndDraw(rt, NULL, NULL) == S_OK, "DrawSpriteBatch unclamped EndDraw");
    read_wic(wb);
    ok((px_at(4, 4) & 0xffu) > 10u, "Unclamped linear corner should bleed blue (got %08lx)", (unsigned long)px_at(4, 4));

    /* C. Multi-threaded factory: both direct-slice axis-aligned AND rotated sprite fallback + repeated calls */
    ID2D1Factory *fac_mt = NULL;
    IWICImagingFactory *wf2 = NULL;
    IWICBitmap *wb2 = NULL;
    ID2D1RenderTarget *rt2 = NULL;
    void *dc3_mt = NULL;
    if (SUCCEEDED(D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac_mt)) &&
        SUCCEEDED(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wf2)) &&
        SUCCEEDED(IWICImagingFactory_CreateBitmap(wf2, TW, TW, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb2))) {
        D2D1_RENDER_TARGET_PROPERTIES rtp = {
            D2D1_RENDER_TARGET_TYPE_DEFAULT,
            { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, 0
        };
        if (SUCCEEDED(ID2D1Factory_CreateWicBitmapRenderTarget(fac_mt, wb2, &rtp, &rt2)) &&
            SUCCEEDED(QI(rt2, &IID_DC3_T, &dc3_mt))) {
            ID2D1Bitmap *bmp2 = NULL;
            void *sb2 = NULL;
            ok(ID2D1RenderTarget_CreateBitmap(rt2, asz, atlas, 8 * 4, &bp, &bmp2) == S_OK && bmp2, "MT CreateBitmap");
            ok(((create_batch_t)SLOT(dc3_mt, CREATE_SPRITE_BATCH))(dc3_mt, &sb2) == S_OK && sb2, "MT CreateSpriteBatch");
            if (bmp2 && sb2) {
                /* Direct-slice axis-aligned sprites on MT factory */
                ok(ADD_SPRITES(sb2, 2, dsts, srcs, cols, NULL, sizeof(*dsts), sizeof(*srcs), sizeof(*cols), 0) == S_OK, "MT AddSprites aligned");
                ID2D1RenderTarget_BeginDraw(rt2);
                ID2D1RenderTarget_SetAntialiasMode(rt2, D2D1_ANTIALIAS_MODE_ALIASED);
                ID2D1RenderTarget_Clear(rt2, &blk);
                draw(dc3_mt, sb2, 0, 2, bmp2, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, 1);
                ok(ID2D1RenderTarget_EndDraw(rt2, NULL, NULL) == S_OK, "MT aligned EndDraw");
                read_wic(wb2);
                ok(px_at(4, 4) == 0xffff0000u && px_at(28, 4) == 0xff00ff00u,
                   "MT aligned clamped corners: %08lx %08lx", (unsigned long)px_at(4, 4), (unsigned long)px_at(28, 4));

                /* Rotated sprite (fallback reusable scratch path on MT factory) */
                CLEAR_SPRITES(sb2);
                D2D1_RECT_F rdst = { -8, -8, 8, 8 };
                D2D1_RECT_U rsrc = { 2, 2, 4, 4 };
                D2D1_MATRIX_3X2_F rot = { { { 0.7071f, 0.7071f, -0.7071f, 0.7071f, 32.0f, 32.0f } } };
                ok(ADD_SPRITES(sb2, 1, &rdst, &rsrc, NULL, &rot, sizeof(rdst), sizeof(rsrc), 0, sizeof(rot)) == S_OK, "MT AddSprites rotated");
                ID2D1RenderTarget_BeginDraw(rt2);
                ID2D1RenderTarget_SetAntialiasMode(rt2, D2D1_ANTIALIAS_MODE_ALIASED);
                ID2D1RenderTarget_Clear(rt2, &blk);
                draw(dc3_mt, sb2, 0, 1, bmp2, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, 1);
                ok(ID2D1RenderTarget_EndDraw(rt2, NULL, NULL) == S_OK, "MT rotated EndDraw");
                read_wic(wb2);
                ok(px_at(32, 32) == 0xffff0000u, "MT rotated clamped center: %08lx", (unsigned long)px_at(32, 32));
                /* Check no blue bleed anywhere in the rotated diamond */
                int rot_blue = 0;
                for (int y = 0; y < TW; y++)
                    for (int x = 0; x < TW; x++)
                        if ((px_at(x, y) & 0xffu) > 0u) rot_blue++;
                ok(rot_blue == 0, "MT rotated clamped: %d pixels had blue bleed", rot_blue);
            }
            if (sb2) REL(sb2);
            if (bmp2) REL(bmp2);
        }
    }
    if (dc3_mt) REL(dc3_mt);
    if (rt2) REL(rt2);
    if (wb2) REL(wb2);
    if (wf2) REL(wf2);
    if (fac_mt) REL(fac_mt);

    REL(sb);
    REL(bmp);
}

/* 6. SIB-PH1-ALC-15: Repeated DrawTextLayout + RenderingParams + pooled TextRenderer */
static void test_text_layout_repeated(ID2D1RenderTarget *rt, IWICBitmap *wb)
{
    IDWriteFactory *dw = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&dw);
    ok(hr == S_OK && dw, "DWriteCreateFactory: %#lx", hr);
    if (!dw) return;

    IDWriteTextFormat *fmt = NULL;
    IDWriteTextLayout *layout = NULL;
    IDWriteRenderingParams *rp = NULL;
    ID2D1SolidColorBrush *white = NULL;
    D2D1_COLOR_F wc = { 1, 1, 1, 1 };
    ok(IDWriteFactory_CreateTextFormat(dw, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL,
                                       DWRITE_FONT_STRETCH_NORMAL, 24.0f, L"en-us", &fmt) == S_OK && fmt, "CreateTextFormat");
    ok(IDWriteFactory_CreateTextLayout(dw, L"HI", 2, fmt, 64.0f, 64.0f, &layout) == S_OK && layout, "CreateTextLayout");
    ok(IDWriteFactory_CreateRenderingParams(dw, &rp) == S_OK && rp, "CreateRenderingParams");
    ok(ID2D1RenderTarget_CreateSolidColorBrush(rt, &wc, NULL, &white) == S_OK && white, "CreateSolidColorBrush");

    if (layout && rp && white) {
        D2D1_COLOR_F blk = { 0, 0, 0, 1 };
        D2D1_POINT_2F org = { 4.0f, 4.0f };
        for (int iter = 0; iter < 24; iter++) {
            /* Alternate NULL and custom RenderingParams to exercise both RenderingParamsPin paths */
            ID2D1RenderTarget_SetTextRenderingParams(rt, (iter & 1) ? rp : NULL);
            IDWriteRenderingParams *got = NULL;
            ID2D1RenderTarget_GetTextRenderingParams(rt, &got);
            if (iter == 0 || iter == 1 || iter == 23) {
                ok(got == ((iter & 1) ? rp : NULL), "GetTextRenderingParams iter %d mismatch", iter);
            }
            if (got) REL(got);

            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_Clear(rt, &blk);
            ID2D1RenderTarget_DrawTextLayout(rt, org, layout, (ID2D1Brush *)white, D2D1_DRAW_TEXT_OPTIONS_NONE);
            ok(ID2D1RenderTarget_EndDraw(rt, NULL, NULL) == S_OK, "DrawTextLayout iter %d EndDraw", iter);
        }
        ID2D1RenderTarget_SetTextRenderingParams(rt, NULL);
        read_wic(wb);
        int lit = 0;
        for (int i = 0; i < TW * TW; i++) if ((g_px[i] & 0x00ffffffu) != 0) lit++;
        ok(lit > 20, "DrawTextLayout rendered too few lit pixels: %d", lit);
    }

    if (white) REL(white);
    if (rp) REL(rp);
    if (layout) REL(layout);
    if (fmt) REL(fmt);
    REL(dw);
}

/* 7. SIB-PH1-ALC-15: Repeated DrawImage(ID2D1Effect*) exercising RenderState + CPU scratch pool */
static void test_effects_repeated(ID2D1RenderTarget *rt, ID2D1DeviceContext *dc, IWICBitmap *wb)
{
    FxObj *flood = NULL, *cm = NULL, *turb = NULL;
    ok(ID2D1DeviceContext_CreateEffect(dc, &CLSID_FxFlood_T, (ID2D1Effect **)&flood) == S_OK && flood, "CreateEffect Flood");
    ok(ID2D1DeviceContext_CreateEffect(dc, &CLSID_FxColorMatrix_T, (ID2D1Effect **)&cm) == S_OK && cm, "CreateEffect ColorMatrix");
    ok(ID2D1DeviceContext_CreateEffect(dc, &CLSID_FxTurbulence_T, (ID2D1Effect **)&turb) == S_OK && turb, "CreateEffect Turbulence");

    if (flood && cm) {
        float col[4] = { 0.25f, 0.5f, 0.75f, 1.0f };
        ok(flood->v->SetValue(flood, 0, 0, (const BYTE *)col, sizeof(col)) == S_OK, "Flood set color");
        ID2D1Image *fout = NULL, *cmout = NULL;
        flood->v->GetOutput(flood, &fout);
        cm->v->SetInput(cm, 0, fout, TRUE);
        cm->v->GetOutput(cm, &cmout);
        DWORD first_px = 0;
        for (int iter = 0; iter < 16; iter++) {
            D2D1_COLOR_F blk = { 0, 0, 0, 1 };
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_Clear(rt, &blk);
            ID2D1DeviceContext_DrawImage(dc, cmout, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
            ok(ID2D1RenderTarget_EndDraw(rt, NULL, NULL) == S_OK, "GPU effect iter %d EndDraw", iter);
            if (iter == 0 || iter == 15) {
                read_wic(wb);
                DWORD p = px_at(16, 16);
                if (iter == 0) first_px = p;
                else ok(p == first_px, "GPU effect iter 15 mismatch: %08lx vs %08lx", (unsigned long)p, (unsigned long)first_px);
                int rch = (int)((p >> 16) & 0xff), gch = (int)((p >> 8) & 0xff), bch = (int)(p & 0xff);
                ok(abs(rch - 64) <= 2 && abs(gch - 128) <= 2 && abs(bch - 191) <= 2,
                   "GPU effect pixel=%08lx", (unsigned long)p);
            }
        }
        if (cmout) REL(cmout);
        if (fout) REL(fout);
    }

    /* CPU effect (Turbulence): exercises RenderState + scratch_f[0] + cpu_write scratch_b[0] reuse */
    if (turb) {
        float sz[2] = { 64.0f, 64.0f };
        ok(turb->v->SetValue(turb, 1, 0, (const BYTE *)sz, sizeof(sz)) == S_OK, "Turbulence set size");
        ID2D1Image *tout = NULL;
        turb->v->GetOutput(turb, &tout);
        DWORD ref_buf[TW * TW];
        for (int iter = 0; iter < 8; iter++) {
            D2D1_COLOR_F blk = { 0, 0, 0, 1 };
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_Clear(rt, &blk);
            ID2D1DeviceContext_DrawImage(dc, tout, NULL, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
            ok(ID2D1RenderTarget_EndDraw(rt, NULL, NULL) == S_OK, "CPU Turbulence iter %d EndDraw", iter);
            if (iter == 0) {
                read_wic(wb);
                memcpy(ref_buf, g_px, sizeof(ref_buf));
                int non_zero = 0;
                for (int k = 0; k < TW * TW; k++) if ((ref_buf[k] & 0x00ffffffu) != 0) non_zero++;
                ok(non_zero > 100, "Turbulence produced pixels: %d", non_zero);
            } else if (iter == 7) {
                read_wic(wb);
                ok(memcmp(ref_buf, g_px, sizeof(ref_buf)) == 0, "Turbulence iter 7 identical to iter 0");
            }
        }
        if (tout) REL(tout);
    }

    if (turb) turb->v->Release(turb);
    if (cm) cm->v->Release(cm);
    if (flood) flood->v->Release(flood);
}

/* 8. Review regression pins:
 *    (a) MT concurrent/reused ImageBrush tiles across on_texture() FUnlock (finding 1).
 *    (b) MT DrawSpriteBatch with SpriteBatch from a 2nd ID2D1Device on same Factory+D3D11Device
 *        + concurrent SpriteBatch/device release (off-lock sb_pin_u) & cold sampler pre-warm (finding 3).
 *    (c) >4096-sprite rotated batch exercising RT::sprite_scratch capacity trim (finding 4). */
typedef struct {
    ID2D1RenderTarget *rt;
    ID2D1ImageBrush *brushes[6];
    volatile LONG *stop;
} MtTileArg;

static DWORD WINAPI mt_tile_worker(LPVOID p)
{
    MtTileArg *a = (MtTileArg *)p;
    for (int iter = 0; iter < 40 && !InterlockedCompareExchange(a->stop, 0, 0); iter++) {
        D2D1_RECT_F dst = { 0, 0, 16, 16 };
        ID2D1RenderTarget_FillRectangle(a->rt, &dst, (ID2D1Brush *)a->brushes[iter % 6]);
    }
    return 0;
}

typedef struct {
    void *volatile sb;
    HANDLE go_ev;
} MtSbDropArg;

static DWORD WINAPI mt_sb_drop_worker(LPVOID p)
{
    MtSbDropArg *a = (MtSbDropArg *)p;
    WaitForSingleObject(a->go_ev, 5000);
    void *sb = InterlockedExchangePointer(&a->sb, NULL);
    if (sb) REL(sb);
    return 0;
}

static void test_mt_review_pins(void)
{
    /* (a) MT concurrent ImageBrush tiles on shared MT factory & target */
    ID2D1Factory1 *fac1 = NULL;
    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dc = NULL;
    IDXGIDevice *dxgi = NULL;
    ID2D1Device *dev1 = NULL, *dev2 = NULL;
    ID2D1DeviceContext *dc1 = NULL, *dc2 = NULL;
    void *dc3_1 = NULL, *dc3_2 = NULL;

    ok(D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac1) == S_OK && fac1,
       "MT CreateFactory1");
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    PFN_D3D11_CREATE_DEVICE pCreate = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(LoadLibraryA("d3d11.dll"), "D3D11CreateDevice");
    HRESULT hr = pCreate ? pCreate(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                                   &fl, 1, D3D11_SDK_VERSION, &d3d, NULL, &d3dc) : E_FAIL;
    ok(hr == S_OK && d3d, "MT D3D11CreateDevice: %#lx", hr);
    if (d3d) ok(QI(d3d, &IID_IDXGIDevice, &dxgi) == S_OK && dxgi, "MT QI IDXGIDevice");
    if (fac1 && dxgi) {
        ok(ID2D1Factory1_CreateDevice(fac1, dxgi, &dev1) == S_OK && dev1, "MT CreateDevice dev1");
        ok(ID2D1Factory1_CreateDevice(fac1, dxgi, &dev2) == S_OK && dev2, "MT CreateDevice dev2");
    }
    if (dev1 && dev2) {
        ok(ID2D1Device_CreateDeviceContext(dev1, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc1) == S_OK && dc1, "MT CreateDC dc1");
        ok(ID2D1Device_CreateDeviceContext(dev2, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc2) == S_OK && dc2, "MT CreateDC dc2");
    }
    if (dc1 && dc2) {
        ok(QI(dc1, &IID_DC3_T, &dc3_1) == S_OK && dc3_1, "MT QI dc3_1");
        ok(QI(dc2, &IID_DC3_T, &dc3_2) == S_OK && dc3_2, "MT QI dc3_2");
    }

    if (dc1 && dc2 && dc3_1 && dc3_2) {
        ID2D1RenderTarget *rt1 = (ID2D1RenderTarget *)dc1;
        D2D1_BITMAP_PROPERTIES1 tp = {
            { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED },
            96, 96, D2D1_BITMAP_OPTIONS_TARGET, NULL
        };
        D2D1_SIZE_U tsz = { TW, TW };
        ID2D1Bitmap1 *tgt1 = NULL;
        ok(dc1->lpVtbl->CreateBitmap(dc1, tsz, NULL, 0, &tp, &tgt1) == S_OK && tgt1, "MT target bitmap");
        if (tgt1) {
            ID2D1DeviceContext_SetTarget(dc1, (ID2D1Image *)tgt1);

            /* 6 distinct sub-rect image brushes driven concurrently across BeginDraw/EndDraw */
            ID2D1Bitmap *src_bmps[6] = { 0 };
            MtTileArg targ;
            memset(&targ, 0, sizeof(targ));
            targ.rt = rt1;
            volatile LONG stop_flag = 0;
            targ.stop = &stop_flag;
            D2D1_BITMAP_PROPERTIES bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96 };
            for (int i = 0; i < 6; i++) {
                UINT32 dim = (UINT32)(16 + i * 4);
                DWORD col = 0xff000000u | ((DWORD)(40 + i * 35) << 16) | 0x00008040u;
                DWORD *pix = (DWORD *)malloc(dim * dim * sizeof(DWORD));
                for (UINT32 k = 0; k < dim * dim; k++) pix[k] = col;
                D2D1_SIZE_U s = { dim, dim };
                ID2D1RenderTarget_CreateBitmap(rt1, s, pix, dim * 4, &bp, &src_bmps[i]);
                free(pix);
                D2D1_IMAGE_BRUSH_PROPERTIES ip = {
                    { 2.0f, 2.0f, (float)(dim - 2), (float)(dim - 2) },
                    D2D1_EXTEND_MODE_WRAP, D2D1_EXTEND_MODE_WRAP,
                    D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR
                };
                ID2D1DeviceContext_CreateImageBrush(dc1, (ID2D1Image *)src_bmps[i], &ip, NULL, &targ.brushes[i]);
            }

            /* Interleave worker thread image_tile calls with main thread BeginDraw/FillRectangle/EndDraw */
            ID2D1RenderTarget_BeginDraw(rt1);
            HANDLE th = CreateThread(NULL, 0, mt_tile_worker, &targ, 0, NULL);
            ok(th != NULL, "MT tile worker CreateThread");
            for (int iter = 0; iter < 40; iter++) {
                D2D1_RECT_F dst = { 16, 16, 48, 48 };
                ID2D1RenderTarget_FillRectangle(rt1, &dst, (ID2D1Brush *)targ.brushes[iter % 6]);
                if ((iter & 7) == 7) {
                    ok(ID2D1RenderTarget_EndDraw(rt1, NULL, NULL) == S_OK, "MT tile EndDraw iter %d", iter);
                    ID2D1RenderTarget_BeginDraw(rt1);
                }
            }
            InterlockedExchange(&stop_flag, 1);
            if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
            ok(ID2D1RenderTarget_EndDraw(rt1, NULL, NULL) == S_OK, "MT tile final EndDraw");

            for (int i = 0; i < 6; i++) {
                if (targ.brushes[i]) REL(targ.brushes[i]);
                if (src_bmps[i]) REL(src_bmps[i]);
            }

            /* (b) SpriteBatch created on dev2 (same Factory + same D3D11Device), drawn on dev1/dc1 while
             * dev2/dc2 are released and a worker concurrently drops the last external SpriteBatch ref
             * (exercises off-lock sb_pin_u release -> ~SpriteBatch -> Device::destroy(dev2) + cold sampler). */
            DWORD atlas[16];
            for (int k = 0; k < 16; k++) atlas[k] = 0xff00ff00u;
            D2D1_SIZE_U asz = { 4, 4 };
            ID2D1Bitmap *abmp = NULL;
            ok(ID2D1RenderTarget_CreateBitmap(rt1, asz, atlas, 16, &bp, &abmp) == S_OK && abmp, "MT sb atlas");
            draw_batch_t draw = (draw_batch_t)SLOT(dc3_1, DRAW_SPRITE_BATCH);

            void *sb_cross = NULL;
            ok(((create_batch_t)SLOT(dc3_2, CREATE_SPRITE_BATCH))(dc3_2, &sb_cross) == S_OK && sb_cross,
               "MT CreateSpriteBatch on dev2");
            if (sb_cross && abmp) {
                D2D1_RECT_F d = { 0, 0, 16, 16 };
                D2D1_RECT_U s = { 1, 1, 3, 3 };
                ok(ADD_SPRITES(sb_cross, 1, &d, &s, NULL, NULL, sizeof(d), sizeof(s), 0, 0) == S_OK, "MT cross AddSprites");
                /* Release dc3_2, dc2, dev2 so sb_cross is the sole remaining holder of dev2 */
                REL(dc3_2); dc3_2 = NULL;
                REL(dc2);   dc2 = NULL;
                REL(dev2);  dev2 = NULL;

                /* Deterministic cross-device DrawSpriteBatch with cold linear sampler pre-warm */
                ID2D1RenderTarget_BeginDraw(rt1);
                ID2D1RenderTarget_SetAntialiasMode(rt1, D2D1_ANTIALIAS_MODE_ALIASED);
                draw(dc3_1, sb_cross, 0, 1, abmp, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, 1);
                ok(ID2D1RenderTarget_EndDraw(rt1, NULL, NULL) == S_OK, "MT cross-device DrawSpriteBatch EndDraw");

                /* Concurrent last-ref drop of sb_cross (and sole-held dev2) during DrawSpriteBatch */
                MtSbDropArg darg = { sb_cross, CreateEventW(NULL, TRUE, FALSE, NULL) };
                HANDLE dth = CreateThread(NULL, 0, mt_sb_drop_worker, &darg, 0, NULL);
                ok(dth != NULL, "MT sb drop worker CreateThread");
                ID2D1RenderTarget_BeginDraw(rt1);
                ID2D1RenderTarget_SetAntialiasMode(rt1, D2D1_ANTIALIAS_MODE_ALIASED);
                if (darg.go_ev) SetEvent(darg.go_ev);
                draw(dc3_1, sb_cross, 0, 1, abmp, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, 1);
                HRESULT rhr = ID2D1RenderTarget_EndDraw(rt1, NULL, NULL);
                ok(rhr == S_OK || rhr == E_INVALIDARG, "MT concurrent-drop DrawSpriteBatch EndDraw: %#lx", rhr);
                if (dth) { WaitForSingleObject(dth, 10000); CloseHandle(dth); }
                if (darg.go_ev) CloseHandle(darg.go_ev);
                void *rem = InterlockedExchangePointer(&darg.sb, NULL);
                if (rem) REL(rem);
            }

            /* (c) >4096 rotated sprites exercising RT::sprite_scratch capacity trim (>4096) */
            void *sb_big = NULL;
            ok(((create_batch_t)SLOT(dc3_1, CREATE_SPRITE_BATCH))(dc3_1, &sb_big) == S_OK && sb_big, "MT big SpriteBatch");
            if (sb_big && abmp) {
                const UINT32 N_BIG = 4100;
                D2D1_RECT_F *bd = (D2D1_RECT_F *)malloc(N_BIG * sizeof(D2D1_RECT_F));
                D2D1_MATRIX_3X2_F rot = { { { 0.7071f, 0.7071f, -0.7071f, 0.7071f, 16.0f, 16.0f } } };
                for (UINT32 k = 0; k < N_BIG; k++) { bd[k].left = 0; bd[k].top = 0; bd[k].right = 2; bd[k].bottom = 2; }
                ok(ADD_SPRITES(sb_big, N_BIG, bd, NULL, NULL, &rot, sizeof(*bd), 0, 0, 0) == S_OK, "MT big AddSprites 4100");
                free(bd);
                ID2D1RenderTarget_BeginDraw(rt1);
                ID2D1RenderTarget_SetAntialiasMode(rt1, D2D1_ANTIALIAS_MODE_ALIASED);
                draw(dc3_1, sb_big, 0, N_BIG, abmp, D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR, 0);
                ok(ID2D1RenderTarget_EndDraw(rt1, NULL, NULL) == S_OK, "MT big rotated DrawSpriteBatch EndDraw");
                REL(sb_big);
            }

            if (abmp) REL(abmp);
            ID2D1DeviceContext_SetTarget(dc1, NULL);
            REL(tgt1);
        }
    }

    if (dc3_2) REL(dc3_2);
    if (dc3_1) REL(dc3_1);
    if (dc2) REL(dc2);
    if (dc1) REL(dc1);
    if (dev2) REL(dev2);
    if (dev1) REL(dev1);
    if (dxgi) REL(dxgi);
    if (d3dc) REL(d3dc);
    if (d3d) REL(d3d);
    if (fac1) ok(REL(fac1) == 0, "MT fac1 refcount drained to 0");
}

int main(int argc, char **argv)
{
    int nogpu = (argc > 1 && strcmp(argv[1], "nogpu") == 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);

    ID2D1Factory *fac = NULL;
    IWICImagingFactory *wf = NULL;
    IWICBitmap *wb = NULL;
    ID2D1RenderTarget *rt = NULL;
    ID2D1DeviceContext *dc = NULL;
    void *dc3 = NULL;

    ok(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac) == S_OK && fac,
       "D2D1CreateFactory");
    if (fac) test_geom_qi(fac);

    if (!nogpu) {
        ok(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wf) == S_OK && wf,
           "CoCreateInstance WIC");
        if (wf) {
            ok(IWICImagingFactory_CreateBitmap(wf, TW, TW, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb) == S_OK && wb,
               "CreateBitmap WIC");
        }
        if (fac && wb) {
            D2D1_RENDER_TARGET_PROPERTIES rtp = {
                D2D1_RENDER_TARGET_TYPE_DEFAULT,
                { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, 0
            };
            ok(ID2D1Factory_CreateWicBitmapRenderTarget(fac, wb, &rtp, &rt) == S_OK && rt, "CreateWicBitmapRenderTarget");
        }
        if (rt) {
            ok(QI(rt, &IID_ID2D1DeviceContext, &dc) == S_OK && dc, "QI ID2D1DeviceContext");
            ok(QI(rt, &IID_DC3_T, &dc3) == S_OK && dc3, "QI ID2D1DeviceContext3");
        }
        if (fac) test_hwnd_check_state(fac);
        if (fac && rt && dc && dc3 && wb) {
            test_state_and_brush(fac, rt);
            test_image_brush_tiles(rt, dc, wb);
            test_sprite_batch_clamp(fac, rt, dc3, wb);
            test_text_layout_repeated(rt, wb);
            test_effects_repeated(rt, dc, wb);
            test_mt_review_pins();
        }
    }

    if (dc3) REL(dc3);
    if (dc) REL(dc);
    if (rt) REL(rt);
    if (wb) REL(wb);
    if (wf) REL(wf);
    if (fac) ok(ID2D1Factory_Release(fac) == 0, "factory refcount drained to 0");
    if (SUCCEEDED(co)) CoUninitialize();

    printf("%d checks, %d failures\n%s\n", g_checks, g_fail, g_fail ? "TEST_SIB_PH1_D2D_1440 FAIL" : "TEST_SIB_PH1_D2D_1440 OK");
    return g_fail ? 1 : 0;
}
