/* Regression tests for Whole-Codebase P0 Stubs Wave 2 + co-located Hunt 21 S2 P2 fixes:
 *  1. src/gdiplus_draw.cpp: rotated/sheared GdipDrawString & GdipDrawDriverString,
 *     non-UnitPixel GdipDrawImage{RectRect,PointRect,PointsRect}, H21-S2-31 GdipSetPenDashArray
 *  2. src/gdi_blit.cpp: rotated/sheared PlgBlt + 1-bpp hbmMask + overlap + degenerate + negative w/h + non-mono error
 *  3. src/opengl.cpp: wglUseFontOutlinesW/A (LINES/POLYGONS, extrusion, GLYPHMETRICSFLOAT, errors)
 *     + cross-thread SwapBuffers without dropping frames / failing
 *  4. src/user32_display.cpp: EnableNonClientDpiScaling at non-96 DPI (e.g. 144 DPI via TITANIA_TEST_MONITORS)
 *  5. src/gdiplus_image.cpp: GdipCreateStreamOnFile (Win11 26100 NotImplemented) + H21-S2-32 GdipSetPropertyItem OOM
 *  6. src/gdiplus_brush.cpp: H21-S2-30 GdipSetLineBlend / GdipSetLinePresetBlend / GdipSetPenCompoundArray
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objidl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " msg "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Minimal GDI+ flat API types & function pointers ---- */
typedef int GpStatus;
typedef float REAL;
typedef DWORD ARGB;
typedef void GpGraphics, GpImage, GpBitmap, GpBrush, GpSolidFill, GpLineGradient, GpPen, GpFontFamily, GpFont, GpStringFormat, GpMatrix;
typedef struct { REAL X, Y; } GpPointF;
typedef struct { REAL X, Y, Width, Height; } GpRectF;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpStartupInput;
typedef struct { UINT id; ULONG length; WORD type; void *value; } GpPropItem;

enum {
    GpOk = 0, GpInvalidParameter = 2, GpOutOfMemory = 3, GpNotImplemented = 6, GpFileNotFound = 10,
    UnitWorld = 0, UnitDisplay = 1, UnitPixel = 2, UnitPoint = 3, UnitInch = 4, UnitDocument = 5, UnitMillimeter = 6,
    MatrixOrderPrepend = 0, MatrixOrderAppend = 1,
    PixelFormat32bppARGB = 0x26200A,
    WrapModeTile = 0,
    DriverStringOptionsCmapLookup = 1,
    DriverStringOptionsRealizedAdvance = 4,
};

typedef GpStatus (WINAPI *fn_GdiplusStartup)(ULONG_PTR *, const GpStartupInput *, void *);
typedef void     (WINAPI *fn_GdiplusShutdown)(ULONG_PTR);
typedef GpStatus (WINAPI *fn_GdipCreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, GpBitmap **);
typedef GpStatus (WINAPI *fn_GdipDisposeImage)(GpImage *);
typedef GpStatus (WINAPI *fn_GdipGetImageGraphicsContext)(GpImage *, GpGraphics **);
typedef GpStatus (WINAPI *fn_GdipDeleteGraphics)(GpGraphics *);
typedef GpStatus (WINAPI *fn_GdipGraphicsClear)(GpGraphics *, ARGB);
typedef GpStatus (WINAPI *fn_GdipBitmapGetPixel)(GpBitmap *, INT, INT, ARGB *);
typedef GpStatus (WINAPI *fn_GdipBitmapSetPixel)(GpBitmap *, INT, INT, ARGB);
typedef GpStatus (WINAPI *fn_GdipBitmapSetResolution)(GpBitmap *, REAL, REAL);
typedef GpStatus (WINAPI *fn_GdipSetInterpolationMode)(GpGraphics *, INT);
typedef GpStatus (WINAPI *fn_GdipSetPixelOffsetMode)(GpGraphics *, INT);
typedef GpStatus (WINAPI *fn_GdipRotateWorldTransform)(GpGraphics *, REAL, INT);
typedef GpStatus (WINAPI *fn_GdipTranslateWorldTransform)(GpGraphics *, REAL, REAL, INT);
typedef GpStatus (WINAPI *fn_GdipResetWorldTransform)(GpGraphics *);
typedef GpStatus (WINAPI *fn_GdipSetClipRect)(GpGraphics *, REAL, REAL, REAL, REAL, INT);
typedef GpStatus (WINAPI *fn_GdipResetClip)(GpGraphics *);
typedef GpStatus (WINAPI *fn_GdipCreateSolidFill)(ARGB, GpSolidFill **);
typedef GpStatus (WINAPI *fn_GdipDeleteBrush)(GpBrush *);
typedef GpStatus (WINAPI *fn_GdipGetGenericFontFamilySansSerif)(GpFontFamily **);
typedef GpStatus (WINAPI *fn_GdipDeleteFontFamily)(GpFontFamily *);
typedef GpStatus (WINAPI *fn_GdipCreateFont)(const GpFontFamily *, REAL, INT, INT, GpFont **);
typedef GpStatus (WINAPI *fn_GdipDeleteFont)(GpFont *);
typedef GpStatus (WINAPI *fn_GdipDrawString)(GpGraphics *, const WCHAR *, INT, const GpFont *, const GpRectF *, const GpStringFormat *, const GpBrush *);
typedef GpStatus (WINAPI *fn_GdipDrawDriverString)(GpGraphics *, const UINT16 *, INT, const GpFont *, const GpBrush *, const GpPointF *, INT, const GpMatrix *);
typedef GpStatus (WINAPI *fn_GdipCreateMatrix2)(REAL, REAL, REAL, REAL, REAL, REAL, GpMatrix **);
typedef GpStatus (WINAPI *fn_GdipDeleteMatrix)(GpMatrix *);
typedef GpStatus (WINAPI *fn_GdipDrawImageRectRect)(GpGraphics *, GpImage *, REAL, REAL, REAL, REAL, REAL, REAL, REAL, REAL, INT, const void *, void *, void *);
typedef GpStatus (WINAPI *fn_GdipDrawImagePointRect)(GpGraphics *, GpImage *, REAL, REAL, REAL, REAL, REAL, REAL, INT);
typedef GpStatus (WINAPI *fn_GdipDrawImagePointsRect)(GpGraphics *, GpImage *, const GpPointF *, INT, REAL, REAL, REAL, REAL, INT, const void *, void *, void *);
typedef GpStatus (WINAPI *fn_GdipCreatePen1)(ARGB, REAL, INT, GpPen **);
typedef GpStatus (WINAPI *fn_GdipDeletePen)(GpPen *);
typedef GpStatus (WINAPI *fn_GdipSetPenDashArray)(GpPen *, const REAL *, INT);
typedef GpStatus (WINAPI *fn_GdipGetPenDashArray)(GpPen *, REAL *, INT);
typedef GpStatus (WINAPI *fn_GdipSetPenCompoundArray)(GpPen *, const REAL *, INT);
typedef GpStatus (WINAPI *fn_GdipGetPenCompoundArray)(GpPen *, REAL *, INT);
typedef GpStatus (WINAPI *fn_GdipCreateLineBrush)(const GpPointF *, const GpPointF *, ARGB, ARGB, INT, GpLineGradient **);
typedef GpStatus (WINAPI *fn_GdipSetLineBlend)(GpLineGradient *, const REAL *, const REAL *, INT);
typedef GpStatus (WINAPI *fn_GdipGetLineBlend)(GpLineGradient *, REAL *, REAL *, INT);
typedef GpStatus (WINAPI *fn_GdipSetLinePresetBlend)(GpLineGradient *, const ARGB *, const REAL *, INT);
typedef GpStatus (WINAPI *fn_GdipGetLinePresetBlend)(GpLineGradient *, ARGB *, REAL *, INT);
typedef GpStatus (WINAPI *fn_GdipCreateStreamOnFile)(const WCHAR *, UINT, IStream **);
typedef GpStatus (WINAPI *fn_GdipSetPropertyItem)(GpImage *, const GpPropItem *);
typedef GpStatus (WINAPI *fn_GdipGetPropertyItemSize)(GpImage *, UINT, UINT *);
typedef GpStatus (WINAPI *fn_GdipGetPropertyItem)(GpImage *, UINT, UINT, GpPropItem *);

static int count_nonblack_gp(fn_GdipBitmapGetPixel pGetPixel, GpBitmap *bmp, int w, int h)
{
    int cnt = 0;
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            ARGB c = 0;
            if (pGetPixel(bmp, x, y, &c) == GpOk && (c & 0x00FFFFFFu) != 0)
                cnt++;
        }
    }
    return cnt;
}

static void test_gdiplus(void)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "LoadLibrary(gdiplus.dll)");
    if (!hgp) return;

#define GP_SYM(name) fn_##name p##name = (fn_##name)GetProcAddress(hgp, #name); CHECK(p##name != NULL, "GetProcAddress(" #name ")")
    GP_SYM(GdiplusStartup);
    GP_SYM(GdiplusShutdown);
    GP_SYM(GdipCreateBitmapFromScan0);
    GP_SYM(GdipDisposeImage);
    GP_SYM(GdipGetImageGraphicsContext);
    GP_SYM(GdipDeleteGraphics);
    GP_SYM(GdipGraphicsClear);
    GP_SYM(GdipBitmapGetPixel);
    GP_SYM(GdipBitmapSetPixel);
    GP_SYM(GdipBitmapSetResolution);
    GP_SYM(GdipSetInterpolationMode);
    GP_SYM(GdipSetPixelOffsetMode);
    GP_SYM(GdipRotateWorldTransform);
    GP_SYM(GdipTranslateWorldTransform);
    GP_SYM(GdipResetWorldTransform);
    GP_SYM(GdipSetClipRect);
    GP_SYM(GdipResetClip);
    GP_SYM(GdipCreateSolidFill);
    GP_SYM(GdipDeleteBrush);
    GP_SYM(GdipGetGenericFontFamilySansSerif);
    GP_SYM(GdipDeleteFontFamily);
    GP_SYM(GdipCreateFont);
    GP_SYM(GdipDeleteFont);
    GP_SYM(GdipDrawString);
    GP_SYM(GdipDrawDriverString);
    GP_SYM(GdipCreateMatrix2);
    GP_SYM(GdipDeleteMatrix);
    GP_SYM(GdipDrawImageRectRect);
    GP_SYM(GdipDrawImagePointRect);
    GP_SYM(GdipDrawImagePointsRect);
    GP_SYM(GdipCreatePen1);
    GP_SYM(GdipDeletePen);
    GP_SYM(GdipSetPenDashArray);
    GP_SYM(GdipGetPenDashArray);
    GP_SYM(GdipSetPenCompoundArray);
    GP_SYM(GdipGetPenCompoundArray);
    GP_SYM(GdipCreateLineBrush);
    GP_SYM(GdipSetLineBlend);
    GP_SYM(GdipGetLineBlend);
    GP_SYM(GdipSetLinePresetBlend);
    GP_SYM(GdipGetLinePresetBlend);
    GP_SYM(GdipCreateStreamOnFile);
    GP_SYM(GdipSetPropertyItem);
    GP_SYM(GdipGetPropertyItemSize);
    GP_SYM(GdipGetPropertyItem);
#undef GP_SYM

    ULONG_PTR tok = 0;
    GpStartupInput in = { 1, NULL, FALSE, FALSE };
    CHECK(pGdiplusStartup(&tok, &in, NULL) == GpOk, "GdiplusStartup");

    /* 1a. Rotated GdipDrawString & GdipDrawDriverString */
    GpBitmap *bmp = NULL;
    GpGraphics *g = NULL;
    GpSolidFill *white = NULL;
    GpFontFamily *fam = NULL;
    GpFont *font = NULL;
    CHECK(pGdipCreateBitmapFromScan0(64, 64, 0, PixelFormat32bppARGB, NULL, &bmp) == GpOk, "CreateBitmap 64x64");
    CHECK(pGdipGetImageGraphicsContext(bmp, &g) == GpOk, "GetImageGraphicsContext");
    CHECK(pGdipCreateSolidFill(0xFFFFFFFFu, &white) == GpOk, "CreateSolidFill");
    CHECK(pGdipGetGenericFontFamilySansSerif(&fam) == GpOk, "GetGenericFontFamilySansSerif");
    CHECK(pGdipCreateFont(fam, 24.0f, 0, UnitPixel, &font) == GpOk, "CreateFont");

    CHECK(pGdipGraphicsClear(g, 0xFF000000u) == GpOk, "Clear");
    CHECK(pGdipRotateWorldTransform(g, 90.0f, MatrixOrderPrepend) == GpOk, "RotateWorldTransform 90");
    CHECK(pGdipTranslateWorldTransform(g, 48.0f, 8.0f, MatrixOrderAppend) == GpOk, "TranslateWorldTransform");
    GpRectF layout = { 0.0f, 0.0f, 48.0f, 48.0f };
    GpStatus st = pGdipDrawString(g, L"H", 1, font, &layout, NULL, white);
    CHECK(st == GpOk, "GdipDrawString rotated 90deg status=%d (want 0)", st);
    int lit = count_nonblack_gp(pGdipBitmapGetPixel, bmp, 64, 64);
    CHECK(lit > 10, "GdipDrawString rotated 90deg rendered %d non-black pixels (want > 10)", lit);

    /* Shear + rotation */
    CHECK(pGdipResetWorldTransform(g) == GpOk, "ResetWorldTransform");
    CHECK(pGdipGraphicsClear(g, 0xFF000000u) == GpOk, "Clear 2");
    CHECK(pGdipRotateWorldTransform(g, 45.0f, MatrixOrderPrepend) == GpOk, "Rotate 45");
    CHECK(pGdipTranslateWorldTransform(g, 32.0f, 4.0f, MatrixOrderAppend) == GpOk, "Translate 45");
    st = pGdipDrawString(g, L"A", 1, font, &layout, NULL, white);
    CHECK(st == GpOk, "GdipDrawString rotated 45deg status=%d", st);
    lit = count_nonblack_gp(pGdipBitmapGetPixel, bmp, 64, 64);
    CHECK(lit > 10, "GdipDrawString rotated 45deg rendered %d pixels", lit);

    /* Rotated GdipDrawString with active narrow clip rect preserves user clip */
    CHECK(pGdipResetWorldTransform(g) == GpOk, "ResetWorldTransform clip");
    CHECK(pGdipGraphicsClear(g, 0xFF000000u) == GpOk, "Clear clip");
    CHECK(pGdipSetClipRect(g, 0.0f, 0.0f, 16.0f, 64.0f, 0 /* CombineModeReplace */) == GpOk, "SetClipRect");
    CHECK(pGdipRotateWorldTransform(g, 90.0f, MatrixOrderPrepend) == GpOk, "Rotate clip");
    CHECK(pGdipTranslateWorldTransform(g, 48.0f, 8.0f, MatrixOrderAppend) == GpOk, "Translate clip");
    st = pGdipDrawString(g, L"HHHH", 4, font, &layout, NULL, white);
    CHECK(st == GpOk, "GdipDrawString rotated clipped status=%d", st);
    int out_clip_lit = 0;
    for (int y = 0; y < 64; y++) {
        for (int x = 20; x < 64; x++) {
            ARGB c = 0;
            if (pGdipBitmapGetPixel(bmp, x, y, &c) == GpOk && (c & 0x00FFFFFFu) != 0) out_clip_lit++;
        }
    }
    CHECK(out_clip_lit == 0, "GdipDrawString rotated violated clip (%d pixels outside)", out_clip_lit);
    CHECK(pGdipResetClip(g) == GpOk, "ResetClip");

    /* GdipDrawDriverString with rotated matrix */
    CHECK(pGdipResetWorldTransform(g) == GpOk, "ResetWorldTransform 2");
    CHECK(pGdipGraphicsClear(g, 0xFF000000u) == GpOk, "Clear 3");
    GpMatrix *rotm = NULL;
    CHECK(pGdipCreateMatrix2(0.0f, 1.0f, -1.0f, 0.0f, 48.0f, 12.0f, &rotm) == GpOk, "CreateMatrix2");
    GpPointF dpos[2] = { { 0.0f, 0.0f }, { 16.0f, 0.0f } };
    UINT16 dtext[2] = { 'H', 'I' };
    st = pGdipDrawDriverString(g, dtext, 2, font, white, dpos, DriverStringOptionsCmapLookup | DriverStringOptionsRealizedAdvance, rotm);
    CHECK(st == GpOk, "GdipDrawDriverString rotated status=%d (want 0)", st);
    lit = count_nonblack_gp(pGdipBitmapGetPixel, bmp, 64, 64);
    CHECK(lit > 10, "GdipDrawDriverString rotated rendered %d non-black pixels (want > 10)", lit);
    pGdipDeleteMatrix(rotm);

    /* 1b. Non-UnitPixel GdipDrawImageRectRect / PointRect / PointsRect */
    GpBitmap *src = NULL;
    CHECK(pGdipCreateBitmapFromScan0(96, 96, 0, PixelFormat32bppARGB, NULL, &src) == GpOk, "CreateBitmap src 96x96");
    CHECK(pGdipBitmapSetResolution(src, 96.0f, 96.0f) == GpOk, "SetResolution 96");
    for (int y = 0; y < 96; y++) {
        for (int x = 0; x < 96; x++) {
            pGdipBitmapSetPixel(src, x, y, x < 48 ? 0xFFFF0000u : 0xFF00FF00u);
        }
    }
    CHECK(pGdipSetInterpolationMode(g, 5 /* NearestNeighbor */) == GpOk, "SetInterp");
    CHECK(pGdipSetPixelOffsetMode(g, 4 /* Half */) == GpOk, "SetPixelOffset");

    /* UnitInch: (0.5 in, 0, 0.5 in, 1.0 in) = right half (green) */
    CHECK(pGdipGraphicsClear(g, 0xFF000000u) == GpOk, "Clear img1");
    st = pGdipDrawImageRectRect(g, src, 0, 0, 16, 16, 0.5f, 0.0f, 0.5f, 1.0f, UnitInch, NULL, NULL, NULL);
    CHECK(st == GpOk, "GdipDrawImageRectRect UnitInch status=%d", st);
    ARGB px = 0;
    CHECK(pGdipBitmapGetPixel(bmp, 8, 8, &px) == GpOk && (px & 0x00FFFFFFu) == 0x0000FF00u,
          "UnitInch pixel=%08x (want green)", px);

    /* UnitMillimeter: 12.7mm = 0.5 in = 48px -> green */
    CHECK(pGdipGraphicsClear(g, 0xFF000000u) == GpOk, "Clear img2");
    st = pGdipDrawImageRectRect(g, src, 0, 0, 16, 16, 12.7f, 0.0f, 12.7f, 25.4f, UnitMillimeter, NULL, NULL, NULL);
    CHECK(st == GpOk, "GdipDrawImageRectRect UnitMillimeter status=%d", st);
    CHECK(pGdipBitmapGetPixel(bmp, 8, 8, &px) == GpOk && (px & 0x00FFFFFFu) == 0x0000FF00u,
          "UnitMillimeter pixel=%08x (want green)", px);

    /* GdipDrawImagePointRect with UnitInch (0.5 in = 48 px) */
    CHECK(pGdipGraphicsClear(g, 0xFF000000u) == GpOk, "Clear img3");
    st = pGdipDrawImagePointRect(g, src, 0, 0, 0.5f, 0.0f, 0.5f, 0.5f, UnitInch);
    CHECK(st == GpOk, "GdipDrawImagePointRect UnitInch status=%d", st);
    CHECK(pGdipBitmapGetPixel(bmp, 10, 10, &px) == GpOk && (px & 0x00FFFFFFu) == 0x0000FF00u,
          "PointRect UnitInch pixel=%08x (want green)", px);

    /* GdipDrawImagePointsRect with UnitPoint (36pt = 0.5 in = 48 px) */
    CHECK(pGdipGraphicsClear(g, 0xFF000000u) == GpOk, "Clear img4");
    GpPointF pts3[3] = { { 0.0f, 0.0f }, { 16.0f, 0.0f }, { 0.0f, 16.0f } };
    st = pGdipDrawImagePointsRect(g, src, pts3, 3, 36.0f, 0.0f, 36.0f, 72.0f, UnitPoint, NULL, NULL, NULL);
    CHECK(st == GpOk, "GdipDrawImagePointsRect UnitPoint status=%d", st);
    CHECK(pGdipBitmapGetPixel(bmp, 8, 8, &px) == GpOk && (px & 0x00FFFFFFu) == 0x0000FF00u,
          "PointsRect UnitPoint pixel=%08x (want green)", px);

    /* Invalid srcUnit */
    CHECK(pGdipDrawImageRectRect(g, src, 0, 0, 8, 8, 0, 0, 8, 8, 99, NULL, NULL, NULL) == GpInvalidParameter,
          "DrawImageRectRect invalid unit");
    CHECK(pGdipDrawImageRectRect(g, src, 0, 0, 8, 8, 0, 0, 8, 8, -1, NULL, NULL, NULL) == GpInvalidParameter,
          "DrawImageRectRect negative unit");

    /* 1c. H21-S2-31 GdipSetPenDashArray & H21-S2-30 GdipSetPenCompoundArray / LineBlend / PresetBlend */
    GpPen *pen = NULL;
    CHECK(pGdipCreatePen1(0xFFFF0000u, 2.0f, UnitPixel, &pen) == GpOk, "CreatePen1");
    REAL dashes[2] = { 3.0f, 1.5f }, got_dashes[2] = { 0, 0 };
    CHECK(pGdipSetPenDashArray(pen, dashes, 2) == GpOk, "SetPenDashArray valid");
    CHECK(pGdipGetPenDashArray(pen, got_dashes, 2) == GpOk && got_dashes[0] == 3.0f && got_dashes[1] == 1.5f,
          "GetPenDashArray round-trip");
    REAL bad_dash[2] = { 2.0f, 0.0f };
    CHECK(pGdipSetPenDashArray(pen, bad_dash, 2) == GpInvalidParameter, "SetPenDashArray zero");
    REAL nan_dash[1] = { NAN };
    CHECK(pGdipSetPenDashArray(pen, nan_dash, 1) == GpInvalidParameter, "SetPenDashArray NaN");
    CHECK(pGdipSetPenDashArray(pen, dashes, 0x40000001) == GpOutOfMemory, "SetPenDashArray overflow OOM");

    REAL comp[4] = { 0.0f, 0.25f, 0.75f, 1.0f }, got_comp[4] = { 0 };
    CHECK(pGdipSetPenCompoundArray(pen, comp, 4) == GpOk, "SetPenCompoundArray valid");
    CHECK(pGdipGetPenCompoundArray(pen, got_comp, 4) == GpOk && got_comp[1] == 0.25f && got_comp[2] == 0.75f,
          "GetPenCompoundArray round-trip");
    REAL bad_comp[4] = { 0.0f, 0.7f, 0.3f, 1.0f };
    CHECK(pGdipSetPenCompoundArray(pen, bad_comp, 4) == GpInvalidParameter, "SetPenCompoundArray non-monotonic");
    CHECK(pGdipSetPenCompoundArray(pen, comp, 0x40000002) == GpOutOfMemory, "SetPenCompoundArray overflow OOM");
    pGdipDeletePen(pen);

    GpPointF lp1 = { 0, 0 }, lp2 = { 10, 0 };
    GpLineGradient *lg = NULL;
    CHECK(pGdipCreateLineBrush(&lp1, &lp2, 0xFFFF0000u, 0xFF0000FFu, WrapModeTile, &lg) == GpOk, "CreateLineBrush");
    REAL bf[3] = { 0.0f, 0.5f, 1.0f }, bp[3] = { 0.0f, 0.4f, 1.0f };
    REAL gbf[3] = { 0 }, gbp[3] = { 0 };
    CHECK(pGdipSetLineBlend(lg, bf, bp, 3) == GpOk, "SetLineBlend valid");
    CHECK(pGdipGetLineBlend(lg, gbf, gbp, 3) == GpOk && gbf[1] == 0.5f && gbp[1] == 0.4f, "GetLineBlend round-trip");
    REAL bad_bp[2] = { 0.1f, 1.0f };
    CHECK(pGdipSetLineBlend(lg, bf, bad_bp, 2) == GpInvalidParameter, "SetLineBlend bad endpoints");
    CHECK(pGdipSetLineBlend(lg, bf, bp, 0x40000001) == GpOutOfMemory, "SetLineBlend overflow OOM");

    ARGB pc[2] = { 0xFFFF0000u, 0xFF00FF00u }, gpc[2] = { 0 };
    REAL pp[2] = { 0.0f, 1.0f }, gpp[2] = { 0 };
    CHECK(pGdipSetLinePresetBlend(lg, pc, pp, 2) == GpOk, "SetLinePresetBlend valid");
    CHECK(pGdipGetLinePresetBlend(lg, gpc, gpp, 2) == GpOk && gpc[0] == 0xFFFF0000u && gpc[1] == 0xFF00FF00u,
          "GetLinePresetBlend round-trip");
    CHECK(pGdipSetLinePresetBlend(lg, pc, bad_bp, 2) == GpInvalidParameter, "SetLinePresetBlend bad endpoints");
    CHECK(pGdipSetLinePresetBlend(lg, pc, pp, 0x40000001) == GpOutOfMemory, "SetLinePresetBlend overflow OOM");
    pGdipDeleteBrush(lg);

    /* 5. GdipCreateStreamOnFile (Win11 26100 returns NotImplemented, wave_874.c:376) & H21-S2-32 GdipSetPropertyItem */
    IStream *rs = NULL;
    CHECK(pGdipCreateStreamOnFile(NULL, 0, NULL) == GpNotImplemented, "CreateStreamOnFile(NULL,0,NULL) -> NotImplemented");
    CHECK(pGdipCreateStreamOnFile(L"C:\\nonexistent.tmp", GENERIC_READ, &rs) == GpNotImplemented && rs == NULL,
          "CreateStreamOnFile -> NotImplemented");

    /* PropertyItem valid + OOM */
    char pval[] = "Titania";
    GpPropItem pi = { 0x0131, (ULONG)sizeof(pval), 2 /* ASCII */, pval };
    CHECK(pGdipSetPropertyItem(src, &pi) == GpOk, "SetPropertyItem valid");
    UINT pisize = 0;
    CHECK(pGdipGetPropertyItemSize(src, 0x0131, &pisize) == GpOk && pisize >= sizeof(GpPropItem) + sizeof(pval),
          "GetPropertyItemSize");
    GpPropItem big_pi = { 0x0132, 0xFFFFFFFFu, 1, pval };
    CHECK(pGdipSetPropertyItem(src, &big_pi) == GpOutOfMemory, "SetPropertyItem huge length -> OutOfMemory");

    pGdipDeleteFont(font);
    pGdipDeleteFontFamily(fam);
    pGdipDeleteBrush(white);
    pGdipDeleteGraphics(g);
    pGdipDisposeImage(src);
    pGdipDisposeImage(bmp);
    pGdiplusShutdown(tok);
}

static HBITMAP make_dib32(int w, int h, uint32_t **out_px)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    *out_px = (uint32_t *)bits;
    return bm;
}

static void test_plgblt(void)
{
    HDC sdc = CreateCompatibleDC(NULL), ddc = CreateCompatibleDC(NULL);
    uint32_t *spx = NULL, *dpx = NULL;
    HBITMAP sbm = make_dib32(16, 16, &spx);
    HBITMAP dbm = make_dib32(48, 48, &dpx);
    CHECK(sdc && ddc && sbm && dbm && spx && dpx, "PlgBlt DC/DIB setup");
    HGDIOBJ os = SelectObject(sdc, sbm), od = SelectObject(ddc, dbm);

    /* 4 distinct quadrants in 16x16 source */
    for (int y = 0; y < 16; y++) {
        for (int x = 0; x < 16; x++) {
            uint32_t c = (y < 8) ? (x < 8 ? 0x00FF0000u : 0x0000FF00u)
                                 : (x < 8 ? 0x000000FFu : 0x00FFFF00u);
            spx[y * 16 + x] = c;
        }
    }

    /* 90-degree clockwise rotation: TL->(32,8), TR->(32,24), BL->(16,8) */
    for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00112233u;
    POINT rot90[3] = { { 32, 8 }, { 32, 24 }, { 16, 8 } };
    CHECK(PlgBlt(ddc, rot90, sdc, 0, 0, 16, 16, NULL, 0, 0), "PlgBlt 90deg rotate");
    CHECK((dpx[12 * 48 + 28] & 0xFFFFFFu) == 0xFF0000u, "rot90 TL->RED got=%06x", dpx[12 * 48 + 28] & 0xFFFFFFu);
    CHECK((dpx[20 * 48 + 28] & 0xFFFFFFu) == 0x00FF00u, "rot90 TR->GREEN got=%06x", dpx[20 * 48 + 28] & 0xFFFFFFu);
    CHECK((dpx[12 * 48 + 20] & 0xFFFFFFu) == 0x0000FFu, "rot90 BL->BLUE got=%06x", dpx[12 * 48 + 20] & 0xFFFFFFu);
    CHECK((dpx[20 * 48 + 20] & 0xFFFFFFu) == 0xFFFF00u, "rot90 BR->YELLOW got=%06x", dpx[20 * 48 + 20] & 0xFFFFFFu);
    CHECK((dpx[2 * 48 + 2] & 0xFFFFFFu) == 0x112233u, "rot90 outside untouched");

    /* 45-degree rotated / sheared parallelogram */
    for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00112233u;
    POINT rot45[3] = { { 24, 4 }, { 36, 16 }, { 12, 16 } };
    CHECK(PlgBlt(ddc, rot45, sdc, 0, 0, 16, 16, NULL, 0, 0), "PlgBlt 45deg diamond");
    CHECK((dpx[16 * 48 + 24] & 0xFFFFFFu) != 0x112233u, "rot45 center painted");
    CHECK((dpx[1 * 48 + 1] & 0xFFFFFFu) == 0x112233u, "rot45 corner untouched");

    /* 1-bpp monochrome hbmMask: left half (x < 8) = 1, right half (x >= 8) = 0 */
    BYTE mask_bits[16 * 2];
    for (int y = 0; y < 16; y++) { mask_bits[y * 2] = 0xFF; mask_bits[y * 2 + 1] = 0x00; }
    HBITMAP mask = CreateBitmap(16, 16, 1, 1, mask_bits);
    CHECK(mask != NULL, "CreateBitmap 1bpp mask");

    /* Axis-aligned with hbmMask */
    for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00445566u;
    POINT aa[3] = { { 4, 4 }, { 20, 4 }, { 4, 20 } };
    CHECK(PlgBlt(ddc, aa, sdc, 0, 0, 16, 16, mask, 0, 0), "PlgBlt axis-aligned with mask");
    CHECK((dpx[8 * 48 + 8] & 0xFFFFFFu) == 0xFF0000u, "aa mask=1 painted RED got=%06x", dpx[8 * 48 + 8] & 0xFFFFFFu);
    CHECK((dpx[8 * 48 + 16] & 0xFFFFFFu) == 0x445566u, "aa mask=0 kept bg got=%06x", dpx[8 * 48 + 16] & 0xFFFFFFu);

    /* Rotated 90deg with hbmMask: left half (RED/BLUE) drawn, right half (GREEN/YELLOW) masked out */
    for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00445566u;
    CHECK(PlgBlt(ddc, rot90, sdc, 0, 0, 16, 16, mask, 0, 0), "PlgBlt rot90 with mask");
    CHECK((dpx[12 * 48 + 28] & 0xFFFFFFu) == 0xFF0000u, "rot90 mask=1 RED got=%06x", dpx[12 * 48 + 28] & 0xFFFFFFu);
    CHECK((dpx[20 * 48 + 28] & 0xFFFFFFu) == 0x445566u, "rot90 mask=0 TR kept bg got=%06x", dpx[20 * 48 + 28] & 0xFFFFFFu);
    CHECK((dpx[12 * 48 + 20] & 0xFFFFFFu) == 0x0000FFu, "rot90 mask=1 BLUE got=%06x", dpx[12 * 48 + 20] & 0xFFFFFFu);
    CHECK((dpx[20 * 48 + 20] & 0xFFFFFFu) == 0x445566u, "rot90 mask=0 BR kept bg got=%06x", dpx[20 * 48 + 20] & 0xFFFFFFu);

    /* Win11 26100 (Pass-1 F2): non-monochrome mask fails with ERROR_INVALID_HANDLE */
    SetLastError(0);
    CHECK(!PlgBlt(ddc, rot90, sdc, 0, 0, 16, 16, sbm, 0, 0) && GetLastError() == ERROR_INVALID_HANDLE,
          "PlgBlt non-mono mask gle=%lu", (unsigned long)GetLastError());

    /* Degenerate collinear parallelogram: returns TRUE without modifying dst */
    for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00778899u;
    POINT degen[3] = { { 10, 10 }, { 20, 10 }, { 30, 10 } };
    CHECK(PlgBlt(ddc, degen, sdc, 0, 0, 16, 16, NULL, 0, 0), "PlgBlt degenerate");
    CHECK((dpx[10 * 48 + 15] & 0xFFFFFFu) == 0x778899u, "PlgBlt degenerate untouched");

    /* Win11 26100 (S136-RP-04): negative src width/height succeeds (axis-aligned, rotated, and masked) */
    CHECK(PlgBlt(ddc, aa, sdc, 0, 0, -4, 4, NULL, 0, 0), "PlgBlt neg w (S136-RP-04)");
    CHECK(PlgBlt(ddc, aa, sdc, 0, 0, 4, -4, NULL, 0, 0), "PlgBlt neg h");
    for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00112233u;
    CHECK(PlgBlt(ddc, rot90, sdc, 16, 0, -16, 16, NULL, 0, 0), "PlgBlt rot90 neg w");
    CHECK((dpx[12 * 48 + 28] & 0xFFFFFFu) == 0x00FF00u, "rot90 neg w TR->GREEN got=%06x", dpx[12 * 48 + 28] & 0xFFFFFFu);
    CHECK((dpx[20 * 48 + 28] & 0xFFFFFFu) == 0xFF0000u, "rot90 neg w TL->RED got=%06x", dpx[20 * 48 + 28] & 0xFFFFFFu);
    /* Win11 26100 (Pass-1 F2): negative src width with 1-bpp mask fails with ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(!PlgBlt(ddc, rot90, sdc, 16, 0, -16, 16, mask, 16, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "PlgBlt rot90 neg w with mask gle=%lu", (unsigned long)GetLastError());

    /* Self-overlap (hd == hs) rotated 90deg in-place */
    POINT self90[3] = { { 16, 0 }, { 16, 16 }, { 0, 0 } };
    CHECK(PlgBlt(sdc, self90, sdc, 0, 0, 16, 16, NULL, 0, 0), "PlgBlt self-overlap rot90");
    CHECK((spx[4 * 16 + 12] & 0xFFFFFFu) == 0xFF0000u, "self-overlap TL->RED got=%06x", spx[4 * 16 + 12] & 0xFFFFFFu);
    CHECK((spx[12 * 16 + 12] & 0xFFFFFFu) == 0x00FF00u, "self-overlap TR->GREEN got=%06x", spx[12 * 16 + 12] & 0xFFFFFFu);
    CHECK((spx[4 * 16 + 4] & 0xFFFFFFu) == 0x0000FFu, "self-overlap BL->BLUE got=%06x", spx[4 * 16 + 4] & 0xFFFFFFu);
    CHECK((spx[12 * 16 + 4] & 0xFFFFFFu) == 0xFFFF00u, "self-overlap BR->YELLOW got=%06x", spx[12 * 16 + 4] & 0xFFFFFFu);

    /* Review R1 #3: large source transform / negative offset (no float-cast-overflow UB) + color-to-1bpp-DDB */
    {
        HDC mdc = CreateCompatibleDC(NULL);
        HBITMAP mono = CreateBitmap(16, 16, 1, 1, NULL);
        HGDIOBJ om = SelectObject(mdc, mono);
        SetBkColor(sdc, RGB(0xFF, 0x00, 0x00)); /* RED pixels become 1 (white), others 0 (black) */
        POINT mono_rot[3] = { { 16, 0 }, { 16, 16 }, { 0, 0 } };
        CHECK(PlgBlt(mdc, mono_rot, sdc, 0, 0, 16, 16, NULL, 0, 0), "PlgBlt color->1bpp DDB");
        /* sdc now has RED at (12,4) after self90 -> rot90 moves (12,4) to (12,12) */
        COLORREF m_white = GetPixel(mdc, 12, 12);
        COLORREF m_black = GetPixel(mdc, 4, 4);
        CHECK(m_white == 0x00FFFFFFu && m_black == 0x00000000u,
              "PlgBlt to_mono white=%06x black=%06x", (unsigned)m_white, (unsigned)m_black);
        SelectObject(mdc, om);
        DeleteObject(mono);
        DeleteDC(mdc);

        SetGraphicsMode(sdc, GM_ADVANCED);
        XFORM xf = { 1000000.0f, 0.0f, 0.0f, 1000000.0f, 0.0f, 0.0f };
        CHECK(SetWorldTransform(sdc, &xf), "SetWorldTransform huge scale");
        CHECK(PlgBlt(ddc, rot90, sdc, -5000, -5000, 10000, 10000, NULL, 0, 0), "PlgBlt huge scaled src");
        ModifyWorldTransform(sdc, NULL, MWT_IDENTITY);
    }

    DeleteObject(mask);
    SelectObject(sdc, os); SelectObject(ddc, od);
    DeleteObject(sbm); DeleteObject(dbm);
    DeleteDC(sdc); DeleteDC(ddc);
}

/* ---- OpenGL: wglUseFontOutlinesW/A & cross-thread SwapBuffers ---- */
typedef struct { float x, y; } POINTFLOAT_;
typedef struct { float gmfBlackBoxX, gmfBlackBoxY; POINTFLOAT_ gmfptGlyphOrigin; float gmfCellIncX, gmfCellIncY; } GLYPHMETRICSFLOAT_;

typedef HGLRC (WINAPI *fn_wglCreateContext)(HDC);
typedef BOOL  (WINAPI *fn_wglDeleteContext)(HGLRC);
typedef BOOL  (WINAPI *fn_wglMakeCurrent)(HDC, HGLRC);
typedef BOOL  (WINAPI *fn_wglUseFontOutlinesW)(HDC, DWORD, DWORD, DWORD, float, float, int, GLYPHMETRICSFLOAT_ *);
typedef BOOL  (WINAPI *fn_wglUseFontOutlinesA)(HDC, DWORD, DWORD, DWORD, float, float, int, GLYPHMETRICSFLOAT_ *);
typedef unsigned int (WINAPI *fn_glGenLists)(int);
typedef void  (WINAPI *fn_glDeleteLists)(unsigned int, int);
typedef unsigned char (WINAPI *fn_glIsList)(unsigned int);
typedef void  (WINAPI *fn_glCallList)(unsigned int);
typedef unsigned int (WINAPI *fn_glGetError)(void);
typedef void  (WINAPI *fn_glFlush)(void);

struct swap_thr_arg { HDC hdc; BOOL ok; DWORD gle; };
static DWORD WINAPI cross_swap_thread(LPVOID p)
{
    struct swap_thr_arg *a = (struct swap_thr_arg *)p;
    SetLastError(0);
    a->ok = SwapBuffers(a->hdc);
    a->gle = GetLastError();
    return 0;
}

static void test_opengl(void)
{
    HMODULE hgl = LoadLibraryA("opengl32.dll");
    CHECK(hgl != NULL, "LoadLibrary(opengl32.dll)");
    if (!hgl) return;

    fn_wglCreateContext pCreate = (fn_wglCreateContext)GetProcAddress(hgl, "wglCreateContext");
    fn_wglDeleteContext pDelete = (fn_wglDeleteContext)GetProcAddress(hgl, "wglDeleteContext");
    fn_wglMakeCurrent pMakeCurrent = (fn_wglMakeCurrent)GetProcAddress(hgl, "wglMakeCurrent");
    fn_wglUseFontOutlinesW pOutW = (fn_wglUseFontOutlinesW)GetProcAddress(hgl, "wglUseFontOutlinesW");
    fn_wglUseFontOutlinesA pOutA = (fn_wglUseFontOutlinesA)GetProcAddress(hgl, "wglUseFontOutlinesA");
    fn_glGenLists pGenLists = (fn_glGenLists)GetProcAddress(hgl, "glGenLists");
    fn_glDeleteLists pDelLists = (fn_glDeleteLists)GetProcAddress(hgl, "glDeleteLists");
    fn_glIsList pIsList = (fn_glIsList)GetProcAddress(hgl, "glIsList");
    fn_glCallList pCallList = (fn_glCallList)GetProcAddress(hgl, "glCallList");
    fn_glGetError pGetError = (fn_glGetError)GetProcAddress(hgl, "glGetError");
    fn_glFlush pFlush = (fn_glFlush)GetProcAddress(hgl, "glFlush");
    CHECK(pCreate && pDelete && pMakeCurrent && pOutW && pOutA && pGenLists && pDelLists && pIsList && pCallList && pGetError && pFlush,
          "opengl32 exports");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"StubsP0W2GL";
    RegisterClassW(&wc);
    HWND hw = CreateWindowW(L"StubsP0W2GL", L"gl", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowW GL");
    ShowWindow(hw, SW_SHOW);
    HWND hw2 = CreateWindowW(L"StubsP0W2GL", L"gl2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw2 != NULL, "CreateWindowW GL2");
    ShowWindow(hw2, SW_SHOW);
    HDC hdc = GetDC(hw), hdc2 = GetDC(hw2);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    pfd.cDepthBits = 24;
    int pf = ChoosePixelFormat(hdc, &pfd);
    CHECK(pf > 0 && SetPixelFormat(hdc, pf, &pfd), "SetPixelFormat pf=%d", pf);
    int pf2 = ChoosePixelFormat(hdc2, &pfd);
    CHECK(pf2 > 0 && SetPixelFormat(hdc2, pf2, &pfd), "SetPixelFormat 2 pf=%d", pf2);
    HGLRC rc = pCreate(hdc);
    CHECK(rc != NULL && pMakeCurrent(hdc, rc), "wglCreateContext/wglMakeCurrent");
    if (!rc) { ReleaseDC(hw2, hdc2); DestroyWindow(hw2); ReleaseDC(hw, hdc); DestroyWindow(hw); return; }

    LOGFONTW lf;
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = -32;
    lf.lfWeight = FW_NORMAL;
    lf.lfCharSet = DEFAULT_CHARSET;
    wcscpy(lf.lfFaceName, L"Arial");
    HFONT hf = CreateFontIndirectW(&lf);
    HGDIOBJ oldf = SelectObject(hdc, hf);

    unsigned int base = pGenLists(16);
    CHECK(base != 0, "glGenLists(16)");

    /* Invalid parameter checks */
    GLYPHMETRICSFLOAT_ gmf[4];
    memset(gmf, 0, sizeof(gmf));
    SetLastError(0);
    CHECK(!pOutW(NULL, 'A', 1, base, 0.0f, 0.0f, 1, gmf), "wglUseFontOutlinesW NULL dc");
    /* Win11 26100 (p8s3 step 26): invalid format & negative extrusion set ERROR_NOT_ENOUGH_MEMORY (8). */
    SetLastError(0);
    CHECK(!pOutW(hdc, 'A', 1, base, 0.0f, 0.0f, 99, gmf) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "wglUseFontOutlinesW bad format gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pOutW(hdc, 'A', 1, base, 0.0f, -1.0f, 1, gmf) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "wglUseFontOutlinesW negative extrusion gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pOutW(hdc, 'A', 1, base, -0.5f, 0.0f, 1, gmf) && GetLastError() == ERROR_INVALID_PARAMETER,
          "wglUseFontOutlinesW negative deviation gle=%lu", (unsigned long)GetLastError());

    /* Valid WGL_FONT_POLYGONS with extrusion (including 'O' which has an inner hole) */
    BOOL ok = pOutW(hdc, 'A', 3, base, 0.01f, 0.1f, 1 /* WGL_FONT_POLYGONS */, gmf);
    CHECK(ok, "wglUseFontOutlinesW POLYGONS failed gle=%lu", (unsigned long)GetLastError());
    CHECK(gmf[0].gmfCellIncX > 0.0f && gmf[0].gmfBlackBoxX > 0.0f && gmf[0].gmfBlackBoxY > 0.0f,
          "gmf['A'] incX=%.3f bb=(%.3f,%.3f)", gmf[0].gmfCellIncX, gmf[0].gmfBlackBoxX, gmf[0].gmfBlackBoxY);
    CHECK(pIsList(base) != 0 && pIsList(base + 2) != 0, "glIsList after POLYGONS");
    while (pGetError() != 0) {}
    pCallList(base);
    CHECK(pGetError() == 0, "glCallList(base) error");

    /* Glyphs with holes / concave notches ('O', 'B', '8', '@', '&') + tiny deviation */
    const WCHAR complex_glyphs[] = { 'O', 'B', '8', '@', '&' };
    for (int gi = 0; gi < 5; gi++) {
        GLYPHMETRICSFLOAT_ gmfC;
        memset(&gmfC, 0, sizeof(gmfC));
        float dev = (gi == 4) ? 1e-4f : 0.01f;
        CHECK(pOutW(hdc, complex_glyphs[gi], 1, base + 4, dev, 0.05f, 1, &gmfC) && gmfC.gmfCellIncX > 0.0f,
              "wglUseFontOutlinesW complex glyph %c", (char)complex_glyphs[gi]);
        pCallList(base + 4);
        CHECK(pGetError() == 0, "glCallList complex glyph %c", (char)complex_glyphs[gi]);
    }

    /* Valid WGL_FONT_LINES via A variant & NULL lpgmf */
    GLYPHMETRICSFLOAT_ gmfA[2];
    memset(gmfA, 0, sizeof(gmfA));
    CHECK(pOutA(hdc, 'A', 2, base + 6, 0.01f, 0.0f, 0 /* WGL_FONT_LINES */, gmfA),
          "wglUseFontOutlinesA LINES failed gle=%lu", (unsigned long)GetLastError());
    CHECK(fabsf(gmfA[0].gmfCellIncX - gmf[0].gmfCellIncX) < 1e-4f, "A vs W cellIncX match");
    CHECK(pOutW(hdc, 'A', 1, base + 8, 0.0f, 0.0f, 0, NULL), "wglUseFontOutlinesW NULL lpgmf");
    CHECK(pOutW(hdc, 'A', 0, base + 9, 0.0f, 0.0f, 1, NULL), "wglUseFontOutlinesW count=0");

    /* Cross-thread SwapBuffers across glFlush, make_current switch (hw -> hw2), drop_current, and delete_context */
    for (int mode = 0; mode < 3; mode++) {
        struct swap_thr_arg arg = { hdc, FALSE, 0 };
        HANDLE th = CreateThread(NULL, 0, cross_swap_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread cross_swap %d", mode);
        if (th) {
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "cross_swap thread %d finished", mode);
            CloseHandle(th);
        }
        CHECK(arg.ok, "cross-thread SwapBuffers mode %d returned %d gle=%lu", mode, arg.ok, (unsigned long)arg.gle);
        if (mode == 0) {
            pFlush();
        } else if (mode == 1) {
            CHECK(pMakeCurrent(hdc2, rc), "switch current hw -> hw2");
            CHECK(pMakeCurrent(hdc, rc), "switch current hw2 -> hw");
        } else {
            CHECK(pMakeCurrent(NULL, NULL), "drop current");
            CHECK(pMakeCurrent(hdc, rc), "rebind current");
        }
    }

    /* Cross-thread SwapBuffers right before wglDeleteContext (tests release_current_locked off-lock handoff) */
    {
        struct swap_thr_arg arg = { hdc, FALSE, 0 };
        HANDLE th = CreateThread(NULL, 0, cross_swap_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread cross_swap delete");
        if (th) {
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "cross_swap delete thread finished");
            CloseHandle(th);
        }
        CHECK(arg.ok, "cross-thread SwapBuffers pre-delete ok=%d", arg.ok);
    }

    pDelLists(base, 16);
    SelectObject(hdc, oldf);
    DeleteObject(hf);
    CHECK(pDelete(rc), "wglDeleteContext while current with pending cross-swap");
    ReleaseDC(hw2, hdc2);
    DestroyWindow(hw2);
    ReleaseDC(hw, hdc);
    DestroyWindow(hw);
}

/* ---- user32_display: EnableNonClientDpiScaling at non-96 DPI ---- */
typedef BOOL (WINAPI *fn_SetProcessDpiAwarenessContext)(HANDLE);
typedef HANDLE (WINAPI *fn_SetThreadDpiAwarenessContext)(HANDLE);
typedef UINT (WINAPI *fn_GetDpiForWindow)(HWND);
typedef BOOL (WINAPI *fn_EnableNonClientDpiScaling)(HWND);

static fn_EnableNonClientDpiScaling g_w2_pEnableNC = NULL;
static BOOL g_w2_nc_res = FALSE;
static DWORD g_w2_nc_gle = 0;

static LRESULT CALLBACK w2_dpi_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NCCREATE && g_w2_pEnableNC) {
        SetLastError(0xdeadbeef);
        g_w2_nc_res = g_w2_pEnableNC(hw);
        g_w2_nc_gle = GetLastError();
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

static void test_dpi_nc_scaling(void)
{
    HMODULE hu = GetModuleHandleA("user32.dll");
    fn_SetProcessDpiAwarenessContext pSetProc = (fn_SetProcessDpiAwarenessContext)GetProcAddress(hu, "SetProcessDpiAwarenessContext");
    fn_SetThreadDpiAwarenessContext pSetThr = (fn_SetThreadDpiAwarenessContext)GetProcAddress(hu, "SetThreadDpiAwarenessContext");
    fn_GetDpiForWindow pGetDpi = (fn_GetDpiForWindow)GetProcAddress(hu, "GetDpiForWindow");
    fn_EnableNonClientDpiScaling pEnableNC = (fn_EnableNonClientDpiScaling)GetProcAddress(hu, "EnableNonClientDpiScaling");
    CHECK(pSetProc && pSetThr && pGetDpi && pEnableNC, "user32 DPI exports");
    if (!pSetProc || !pSetThr || !pGetDpi || !pEnableNC) return;
    g_w2_pEnableNC = pEnableNC;

    /* Process becomes Per-Monitor v1 (-3); TITANIA_TEST_MONITORS=1920x1080@60:150 gives 144 DPI */
    CHECK(pSetProc((HANDLE)(LONG_PTR)-3), "SetProcessDpiAwarenessContext(PMv1)");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = w2_dpi_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"StubsP0W2Dpi";
    RegisterClassW(&wc);

    /* Win11 26100 (p8s5): EnableNonClientDpiScaling succeeds inside WM_NCCREATE for PMv1 @ 144 DPI,
     * and fails without modifying GLE post-creation / for child / for unaware windows. */
    g_w2_nc_res = FALSE; g_w2_nc_gle = 0;
    HWND hw = CreateWindowW(L"StubsP0W2Dpi", L"dpi", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowW PMv1");
    UINT dpi = pGetDpi(hw);
    CHECK(dpi == 144, "GetDpiForWindow=%u (want 144 from TITANIA_TEST_MONITORS)", dpi);
    CHECK(g_w2_nc_res, "EnableNonClientDpiScaling(PMv1 @ %u DPI in WM_NCCREATE) failed", dpi);

    SetLastError(0xdeadbeef);
    CHECK(!pEnableNC(hw) && GetLastError() == 0xdeadbeef, "EnableNC post-create PMv1 fails with GLE untouched");

    /* Child of PMv1 window fails with GLE untouched */
    g_w2_nc_res = TRUE; g_w2_nc_gle = 0;
    HWND child = CreateWindowW(L"StubsP0W2Dpi", L"ch", WS_CHILD, 0, 0, 20, 20, hw, NULL, wc.hInstance, NULL);
    CHECK(!g_w2_nc_res && g_w2_nc_gle == 0xdeadbeef, "EnableNC child WM_NCCREATE");
    SetLastError(0xdeadbeef);
    CHECK(!pEnableNC(child) && GetLastError() == 0xdeadbeef, "EnableNC child post-create");
    DestroyWindow(child);
    DestroyWindow(hw);

    /* Unaware top-level window fails with GLE untouched */
    HANDLE prev = pSetThr((HANDLE)(LONG_PTR)-1);
    g_w2_nc_res = TRUE; g_w2_nc_gle = 0;
    HWND uw = CreateWindowW(L"StubsP0W2Dpi", L"uw", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(!g_w2_nc_res && g_w2_nc_gle == 0xdeadbeef, "EnableNC unaware WM_NCCREATE");
    SetLastError(0xdeadbeef);
    CHECK(!pEnableNC(uw) && GetLastError() == 0xdeadbeef, "EnableNC unaware post-create");
    DestroyWindow(uw);
    pSetThr(prev);

    /* Invalid HWND must fail ERROR_INVALID_WINDOW_HANDLE */
    SetLastError(0xdeadbeef);
    CHECK(!pEnableNC(NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "EnableNC NULL");
}

int main(void)
{
    test_dpi_nc_scaling();
    test_gdiplus();
    test_plgblt();
    test_opengl();
    if (g_fails == 0) {
        printf("TEST_STUBS_P0_W2_1440 OK\n");
        return 0;
    }
    printf("TEST_STUBS_P0_W2_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
