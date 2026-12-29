/*
 * Regression test for Bug Hunt 34 P2 H34-PERF-08 (gdiplus_brush, gdiplus_draw, gdiplus_path):
 * verifies XMM6-15 preservation (x64), GdiplusNotInitialized / ObjectBusy precedence,
 * fault-safe bad/read-only pointer probing via gp_mem_writable/gp_mem_readable/tt_poke,
 * ScopedGpPath-free DrawArc/Pie/Bezier/Curve rendering, locked Draw/FillRectangles,
 * ImageAttributes reset/identity/palette fast path, and PathIterator operations.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int GpStatus;
typedef float REAL;
typedef DWORD ARGB;
typedef struct { INT X, Y; } GpPoint;
typedef struct { REAL X, Y; } GpPointF;
typedef struct { INT X, Y, Width, Height; } GpRect;
typedef struct { REAL X, Y, Width, Height; } GpRectF;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput;
typedef struct { UINT Flags; UINT Count; ARGB Entries[4]; } ColorPalette4;

enum { Ok = 0, InvalidParameter = 2, ObjectBusy = 4, GdiplusNotInitialized = 18 };
enum { PF_32bppARGB = 0x26200A };

static int g_fail = 0;
#define CHK(cond, msg) do { \
    if (!(cond)) { printf("FAIL line %d: %s\n", __LINE__, msg); g_fail++; } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t g_xmm_pat[10] = {
    { 0x1111111122222222ULL, 0x3333333344444444ULL },
    { 0x5555555566666666ULL, 0x7777777788888888ULL },
    { 0x99999999aaaaaaaaULL, 0xbbbbbbbbccccccccULL },
    { 0xddddddddeeeeeeeeULL, 0xffffffff01234567ULL },
    { 0x89abcdef01234567ULL, 0x76543210fedcba98ULL },
    { 0x13579bdf2468ace0ULL, 0x0eca8642fdb97531ULL },
    { 0xdeadbeefcafebabeULL, 0xfeedfacebaadf00dULL },
    { 0x0102030405060708ULL, 0x090a0b0c0d0e0f10ULL },
    { 0xa5a5a5a55a5a5a5aULL, 0xf0f0f0f00f0f0f0fULL },
    { 0x123456789abcdef0ULL, 0x0fedcba987654321ULL },
};
static __attribute__((noinline)) int call_xmm4(void *fn, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, GpStatus *out_st)
{
    xmm128_t got[10];
    uint64_t ret = 0;
    register uintptr_t r_fn __asm__("r10") = (uintptr_t)fn;
    register const xmm128_t *r_pat __asm__("r11") = g_xmm_pat;
    register xmm128_t *r_got __asm__("rsi") = got;
    register uintptr_t r_c __asm__("rcx") = a1;
    register uintptr_t r_d __asm__("rdx") = a2;
    register uintptr_t r_8 __asm__("r8") = a3;
    register uintptr_t r_9 __asm__("r9") = a4;
    __asm__ __volatile__(
        "movups 0x00(%%r11), %%xmm6\n"
        "movups 0x10(%%r11), %%xmm7\n"
        "movups 0x20(%%r11), %%xmm8\n"
        "movups 0x30(%%r11), %%xmm9\n"
        "movups 0x40(%%r11), %%xmm10\n"
        "movups 0x50(%%r11), %%xmm11\n"
        "movups 0x60(%%r11), %%xmm12\n"
        "movups 0x70(%%r11), %%xmm13\n"
        "movups 0x80(%%r11), %%xmm14\n"
        "movups 0x90(%%r11), %%xmm15\n"
        "subq $40, %%rsp\n"
        "call *%%r10\n"
        "addq $40, %%rsp\n"
        "movups %%xmm6,  0x00(%%rsi)\n"
        "movups %%xmm7,  0x10(%%rsi)\n"
        "movups %%xmm8,  0x20(%%rsi)\n"
        "movups %%xmm9,  0x30(%%rsi)\n"
        "movups %%xmm10, 0x40(%%rsi)\n"
        "movups %%xmm11, 0x50(%%rsi)\n"
        "movups %%xmm12, 0x60(%%rsi)\n"
        "movups %%xmm13, 0x70(%%rsi)\n"
        "movups %%xmm14, 0x80(%%rsi)\n"
        "movups %%xmm15, 0x90(%%rsi)\n"
        : "=a"(ret), "+r"(r_fn), "+r"(r_pat), "+r"(r_c), "+r"(r_d), "+r"(r_8), "+r"(r_9)
        : "r"(r_got)
        : "xmm0","xmm1","xmm2","xmm3","xmm4","xmm5",
          "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15",
          "memory","cc");
    *out_st = (GpStatus)(int32_t)ret;
    return memcmp(got, g_xmm_pat, sizeof(got)) == 0;
}
#define XMM_CHK4(fn, a1, a2, a3, a4, expected, label) do { \
    GpStatus _st = -999; \
    int _ok = call_xmm4((void *)(fn), (uintptr_t)(a1), (uintptr_t)(a2), (uintptr_t)(a3), (uintptr_t)(a4), &_st); \
    CHK(_st == (expected), label " status"); \
    CHK(_ok, label " XMM6-15 preserved"); \
} while (0)
#else
#define XMM_CHK4(fn, a1, a2, a3, a4, expected, label) do { \
    (void)(fn); (void)(a1); (void)(a2); (void)(a3); (void)(a4); (void)(expected); \
} while (0)
#endif
#define XMM_CHK(call_expr, expected, label) do { \
    GpStatus _st = (call_expr); \
    CHK(_st == (expected), label " status"); \
} while (0)

#define LOAD_FN(ret, name, args) typedef ret (WINAPI *fn_##name) args; static fn_##name p_##name
LOAD_FN(GpStatus, GdiplusStartup, (ULONG_PTR *, const GdiplusStartupInput *, void *));
LOAD_FN(void, GdiplusShutdown, (ULONG_PTR));
LOAD_FN(GpStatus, GdipCreateBitmapFromScan0, (INT, INT, INT, INT, BYTE *, void **));
LOAD_FN(GpStatus, GdipBitmapGetPixel, (void *, INT, INT, ARGB *));
LOAD_FN(GpStatus, GdipDisposeImage, (void *));
LOAD_FN(GpStatus, GdipGetImageGraphicsContext, (void *, void **));
LOAD_FN(GpStatus, GdipDeleteGraphics, (void *));
LOAD_FN(GpStatus, GdipCreateFromHDC2, (HDC, HANDLE, void **));
LOAD_FN(GpStatus, GdipGetDC, (void *, HDC *));
LOAD_FN(GpStatus, GdipReleaseDC, (void *, HDC));
LOAD_FN(GpStatus, GdipGraphicsClear, (void *, ARGB));
LOAD_FN(GpStatus, GdipSetSmoothingMode, (void *, INT));
LOAD_FN(GpStatus, GdipGetSmoothingMode, (void *, INT *));
LOAD_FN(GpStatus, GdipSetInterpolationMode, (void *, INT));
LOAD_FN(GpStatus, GdipGetInterpolationMode, (void *, INT *));
LOAD_FN(GpStatus, GdipSetCompositingMode, (void *, INT));
LOAD_FN(GpStatus, GdipSetCompositingQuality, (void *, INT));
LOAD_FN(GpStatus, GdipSetPixelOffsetMode, (void *, INT));
LOAD_FN(GpStatus, GdipSetTextRenderingHint, (void *, INT));
LOAD_FN(GpStatus, GdipSetPageUnit, (void *, INT));
LOAD_FN(GpStatus, GdipResetPageTransform, (void *));
LOAD_FN(GpStatus, GdipCreateMatrix, (void **));
LOAD_FN(GpStatus, GdipCreateMatrix2, (REAL, REAL, REAL, REAL, REAL, REAL, void **));
LOAD_FN(GpStatus, GdipCreateMatrix3, (const GpRectF *, const GpPointF *, void **));
LOAD_FN(GpStatus, GdipSetMatrixElements, (void *, REAL, REAL, REAL, REAL, REAL, REAL));
LOAD_FN(GpStatus, GdipGetMatrixElements, (const void *, REAL *));
LOAD_FN(GpStatus, GdipIsMatrixEqual, (const void *, const void *, BOOL *));
LOAD_FN(GpStatus, GdipIsMatrixInvertible, (const void *, BOOL *));
LOAD_FN(GpStatus, GdipIsMatrixIdentity, (const void *, BOOL *));
LOAD_FN(GpStatus, GdipShearMatrix, (void *, REAL, REAL, INT));
LOAD_FN(GpStatus, GdipDeleteMatrix, (void *));
LOAD_FN(GpStatus, GdipCreateSolidFill, (ARGB, void **));
LOAD_FN(GpStatus, GdipCreateLineBrush, (const GpPointF *, const GpPointF *, ARGB, ARGB, INT, void **));
LOAD_FN(GpStatus, GdipGetLineColors, (void *, ARGB *));
LOAD_FN(GpStatus, GdipGetLineRect, (void *, GpRectF *));
LOAD_FN(GpStatus, GdipSetLineWrapMode, (void *, INT));
LOAD_FN(GpStatus, GdipGetLineWrapMode, (void *, INT *));
LOAD_FN(GpStatus, GdipCreatePathGradient, (const GpPointF *, INT, INT, void **));
LOAD_FN(GpStatus, GdipSetPathGradientCenterPointI, (void *, const GpPoint *));
LOAD_FN(GpStatus, GdipGetPathGradientCenterPoint, (void *, GpPointF *));
LOAD_FN(GpStatus, GdipSetPathGradientSurroundColorsWithCount, (void *, const ARGB *, INT *));
LOAD_FN(GpStatus, GdipGetPathGradientSurroundColorsWithCount, (void *, ARGB *, INT *));
LOAD_FN(GpStatus, GdipCreateTexture, (void *, INT, void **));
LOAD_FN(GpStatus, GdipCreateTextureIAI, (void *, const void *, INT, INT, INT, INT, void **));
LOAD_FN(GpStatus, GdipTranslateTextureTransform, (void *, REAL, REAL, INT));
LOAD_FN(GpStatus, GdipScaleTextureTransform, (void *, REAL, REAL, INT));
LOAD_FN(GpStatus, GdipRotateTextureTransform, (void *, REAL, INT));
LOAD_FN(GpStatus, GdipMultiplyTextureTransform, (void *, const void *, INT));
LOAD_FN(GpStatus, GdipDeleteBrush, (void *));
LOAD_FN(GpStatus, GdipCreatePen1, (ARGB, REAL, INT, void **));
LOAD_FN(GpStatus, GdipSetPenMode, (void *, INT));
LOAD_FN(GpStatus, GdipGetPenMode, (void *, INT *));
LOAD_FN(GpStatus, GdipSetPenUnit, (void *, INT));
LOAD_FN(GpStatus, GdipGetPenFillType, (void *, INT *));
LOAD_FN(GpStatus, GdipDeletePen, (void *));
LOAD_FN(GpStatus, GdipCreateCustomLineCap, (void *, void *, INT, REAL, void **));
LOAD_FN(GpStatus, GdipSetCustomLineCapStrokeCaps, (void *, INT, INT));
LOAD_FN(GpStatus, GdipGetCustomLineCapStrokeCaps, (void *, INT *, INT *));
LOAD_FN(GpStatus, GdipDeleteCustomLineCap, (void *));
LOAD_FN(GpStatus, GdipCreateImageAttributes, (void **));
LOAD_FN(GpStatus, GdipSetImageAttributesRemapTable, (void *, INT, BOOL, UINT, const ARGB *));
LOAD_FN(GpStatus, GdipSetImageAttributesToIdentity, (void *, INT));
LOAD_FN(GpStatus, GdipResetImageAttributes, (void *, INT));
LOAD_FN(GpStatus, GdipGetImageAttributesAdjustedPalette, (void *, UINT *, INT));
LOAD_FN(GpStatus, GdipDisposeImageAttributes, (void *));
LOAD_FN(GpStatus, GdipCreatePath, (INT, void **));
LOAD_FN(GpStatus, GdipDeletePath, (void *));
LOAD_FN(GpStatus, GdipStartPathFigure, (void *));
LOAD_FN(GpStatus, GdipAddPathLine, (void *, REAL, REAL, REAL, REAL));
LOAD_FN(GpStatus, GdipAddPathLine2, (void *, const GpPointF *, INT));
LOAD_FN(GpStatus, GdipAddPathRectangles, (void *, const GpRectF *, INT));
LOAD_FN(GpStatus, GdipAddPathRectanglesI, (void *, const GpRect *, INT));
LOAD_FN(GpStatus, GdipAddPathPolygonI, (void *, const GpPoint *, INT));
LOAD_FN(GpStatus, GdipGetPointCount, (void *, INT *));
LOAD_FN(GpStatus, GdipGetPathLastPoint, (void *, GpPointF *));
LOAD_FN(GpStatus, GdipGetPathWorldBounds, (void *, GpRectF *, const void *, const void *));
LOAD_FN(GpStatus, GdipGetPathWorldBoundsI, (void *, GpRect *, const void *, const void *));
LOAD_FN(GpStatus, GdipIsVisiblePathPoint, (void *, REAL, REAL, void *, BOOL *));
LOAD_FN(GpStatus, GdipClosePathFigure, (void *));
LOAD_FN(GpStatus, GdipCreatePathIter, (void **, void *));
LOAD_FN(GpStatus, GdipDeletePathIter, (void *));
LOAD_FN(GpStatus, GdipPathIterNextSubpath, (void *, INT *, INT *, INT *, BOOL *));
LOAD_FN(GpStatus, GdipPathIterNextSubpathPath, (void *, INT *, void *, BOOL *));
LOAD_FN(GpStatus, GdipPathIterEnumerate, (void *, INT *, GpPointF *, BYTE *, INT));
LOAD_FN(GpStatus, GdipFillRectangles, (void *, void *, const GpRectF *, INT));
LOAD_FN(GpStatus, GdipFillRectanglesI, (void *, void *, const GpRect *, INT));
LOAD_FN(GpStatus, GdipDrawRectangles, (void *, void *, const GpRectF *, INT));
LOAD_FN(GpStatus, GdipDrawArc, (void *, void *, REAL, REAL, REAL, REAL, REAL, REAL));
LOAD_FN(GpStatus, GdipFillPie, (void *, void *, REAL, REAL, REAL, REAL, REAL, REAL));
LOAD_FN(GpStatus, GdipDrawBezier, (void *, void *, REAL, REAL, REAL, REAL, REAL, REAL, REAL, REAL));
LOAD_FN(GpStatus, GdipDrawCurve2, (void *, void *, const GpPointF *, INT, REAL));
LOAD_FN(GpStatus, GdipDrawClosedCurve2, (void *, void *, const GpPointF *, INT, REAL));
LOAD_FN(GpStatus, GdipDrawPath, (void *, void *, void *));
LOAD_FN(GpStatus, GdipFillPath, (void *, void *, void *));

#define GET(h, name) do { p_##name = (fn_##name)GetProcAddress(h, #name); CHK(p_##name != NULL, "GetProcAddress " #name); } while (0)

int main(void)
{
    HMODULE h = LoadLibraryA("gdiplus.dll");
    CHK(h != NULL, "LoadLibraryA(gdiplus.dll)");
    if (!h) return 1;

    GET(h, GdiplusStartup); GET(h, GdiplusShutdown);
    GET(h, GdipCreateBitmapFromScan0); GET(h, GdipBitmapGetPixel); GET(h, GdipDisposeImage);
    GET(h, GdipGetImageGraphicsContext); GET(h, GdipDeleteGraphics); GET(h, GdipCreateFromHDC2);
    GET(h, GdipGetDC); GET(h, GdipReleaseDC); GET(h, GdipGraphicsClear);
    GET(h, GdipSetSmoothingMode); GET(h, GdipGetSmoothingMode);
    GET(h, GdipSetInterpolationMode); GET(h, GdipGetInterpolationMode);
    GET(h, GdipSetCompositingMode); GET(h, GdipSetCompositingQuality);
    GET(h, GdipSetPixelOffsetMode); GET(h, GdipSetTextRenderingHint);
    GET(h, GdipSetPageUnit); GET(h, GdipResetPageTransform);
    GET(h, GdipCreateMatrix); GET(h, GdipCreateMatrix2); GET(h, GdipCreateMatrix3);
    GET(h, GdipSetMatrixElements); GET(h, GdipGetMatrixElements);
    GET(h, GdipIsMatrixEqual); GET(h, GdipIsMatrixInvertible); GET(h, GdipIsMatrixIdentity);
    GET(h, GdipShearMatrix); GET(h, GdipDeleteMatrix);
    GET(h, GdipCreateSolidFill); GET(h, GdipCreateLineBrush);
    GET(h, GdipGetLineColors); GET(h, GdipGetLineRect); GET(h, GdipSetLineWrapMode); GET(h, GdipGetLineWrapMode);
    GET(h, GdipCreatePathGradient); GET(h, GdipSetPathGradientCenterPointI); GET(h, GdipGetPathGradientCenterPoint);
    GET(h, GdipSetPathGradientSurroundColorsWithCount); GET(h, GdipGetPathGradientSurroundColorsWithCount);
    GET(h, GdipCreateTexture); GET(h, GdipCreateTextureIAI);
    GET(h, GdipTranslateTextureTransform); GET(h, GdipScaleTextureTransform);
    GET(h, GdipRotateTextureTransform); GET(h, GdipMultiplyTextureTransform); GET(h, GdipDeleteBrush);
    GET(h, GdipCreatePen1); GET(h, GdipSetPenMode); GET(h, GdipGetPenMode);
    GET(h, GdipSetPenUnit); GET(h, GdipGetPenFillType); GET(h, GdipDeletePen);
    GET(h, GdipCreateCustomLineCap); GET(h, GdipSetCustomLineCapStrokeCaps);
    GET(h, GdipGetCustomLineCapStrokeCaps); GET(h, GdipDeleteCustomLineCap);
    GET(h, GdipCreateImageAttributes); GET(h, GdipSetImageAttributesRemapTable);
    GET(h, GdipSetImageAttributesToIdentity); GET(h, GdipResetImageAttributes);
    GET(h, GdipGetImageAttributesAdjustedPalette); GET(h, GdipDisposeImageAttributes);
    GET(h, GdipCreatePath); GET(h, GdipDeletePath); GET(h, GdipStartPathFigure);
    GET(h, GdipAddPathLine); GET(h, GdipAddPathLine2);
    GET(h, GdipAddPathRectangles); GET(h, GdipAddPathRectanglesI); GET(h, GdipAddPathPolygonI);
    GET(h, GdipGetPointCount); GET(h, GdipGetPathLastPoint);
    GET(h, GdipGetPathWorldBounds); GET(h, GdipGetPathWorldBoundsI);
    GET(h, GdipIsVisiblePathPoint); GET(h, GdipClosePathFigure);
    GET(h, GdipCreatePathIter); GET(h, GdipDeletePathIter);
    GET(h, GdipPathIterNextSubpath); GET(h, GdipPathIterNextSubpathPath); GET(h, GdipPathIterEnumerate);
    GET(h, GdipFillRectangles); GET(h, GdipFillRectanglesI); GET(h, GdipDrawRectangles);
    GET(h, GdipDrawArc); GET(h, GdipFillPie); GET(h, GdipDrawBezier);
    GET(h, GdipDrawCurve2); GET(h, GdipDrawClosedCurve2);
    GET(h, GdipDrawPath); GET(h, GdipFillPath);

    /* 1. GdiplusNotInitialized precedence before InvalidParameter */
    XMM_CHK(p_GdipCreateMatrix(NULL), GdiplusNotInitialized, "CreateMatrix uninit");
    XMM_CHK(p_GdipCreateMatrix3(NULL, NULL, NULL), GdiplusNotInitialized, "CreateMatrix3 uninit");
    XMM_CHK(p_GdipCreatePath(0, NULL), GdiplusNotInitialized, "CreatePath uninit");
    XMM_CHK(p_GdipCreatePathGradient(NULL, 0, 0, NULL), GdiplusNotInitialized, "CreatePathGradient uninit");
    XMM_CHK(p_GdipCreateFromHDC2(NULL, NULL, NULL), GdiplusNotInitialized, "CreateFromHDC2 uninit");
    XMM_CHK(p_GdipCreateTextureIAI(NULL, NULL, 0, 0, 0, 0, NULL), GdiplusNotInitialized, "CreateTextureIAI uninit");

    ULONG_PTR token = 0;
    GdiplusStartupInput si = { 1, NULL, FALSE, FALSE };
    CHK(p_GdiplusStartup(&token, &si, NULL) == Ok, "GdiplusStartup");

    /* Allocate a read-only page and an inaccessible guard page to test gp_mem_writable/readable */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *no_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHK(ro_page && no_page, "VirtualAlloc ro/no pages");

    /* 2. Graphics state setters, ObjectBusy precedence, DeleteGraphics */
    void *bmp = NULL, *gfx = NULL;
    CHK(p_GdipCreateBitmapFromScan0(64, 64, 0, PF_32bppARGB, NULL, &bmp) == Ok, "CreateBitmapFromScan0");
    CHK(p_GdipGetImageGraphicsContext(bmp, &gfx) == Ok, "GetImageGraphicsContext");

    XMM_CHK(p_GdipSetSmoothingMode(NULL, 4), InvalidParameter, "SetSmoothingMode NULL");
    XMM_CHK(p_GdipSetSmoothingMode(gfx, 4), Ok, "SetSmoothingMode valid");
    INT mode = -1;
    XMM_CHK(p_GdipGetSmoothingMode(gfx, &mode), Ok, "GetSmoothingMode");
    CHK(mode == 4, "SmoothingMode == 4");
    XMM_CHK(p_GdipSetInterpolationMode(gfx, 2), Ok, "SetInterpolationMode HighQuality->7");
    XMM_CHK(p_GdipGetInterpolationMode(gfx, &mode), Ok, "GetInterpolationMode");
    CHK(mode == 7, "InterpolationMode == 7");
    XMM_CHK(p_GdipSetCompositingMode(gfx, 1), Ok, "SetCompositingMode");
    XMM_CHK(p_GdipSetCompositingMode(gfx, 0), Ok, "SetCompositingMode back to 0");
    XMM_CHK(p_GdipSetCompositingQuality(gfx, 2), Ok, "SetCompositingQuality");
    XMM_CHK(p_GdipSetPixelOffsetMode(gfx, 2), Ok, "SetPixelOffsetMode");
    XMM_CHK(p_GdipSetTextRenderingHint(gfx, 3), Ok, "SetTextRenderingHint");
    XMM_CHK(p_GdipResetPageTransform(NULL), InvalidParameter, "ResetPageTransform NULL");
    XMM_CHK(p_GdipResetPageTransform(gfx), Ok, "ResetPageTransform");

    /* ObjectBusy precedence while HDC is checked out */
    HDC hdc = NULL;
    CHK(p_GdipGetDC(gfx, &hdc) == Ok && hdc != NULL, "GdipGetDC");
    XMM_CHK(p_GdipSetSmoothingMode(gfx, 999), ObjectBusy, "SetSmoothingMode ObjectBusy before range");
    XMM_CHK(p_GdipSetPageUnit(gfx, 999), ObjectBusy, "SetPageUnit ObjectBusy before range");
    XMM_CHK(p_GdipDeleteGraphics(gfx), ObjectBusy, "DeleteGraphics ObjectBusy while DC out");
    CHK(p_GdipReleaseDC(gfx, hdc) == Ok, "GdipReleaseDC");
    XMM_CHK(p_GdipDeleteGraphics(NULL), InvalidParameter, "DeleteGraphics NULL");

    /* 3. Matrix, LineBrush, PathGradient, Texture, Pen, CustomLineCap, ImageAttributes + RO/NOACCESS probes */
    void *m1 = NULL, *m2 = NULL;
    XMM_CHK(p_GdipCreateMatrix(&m1), Ok, "CreateMatrix");
    XMM_CHK(p_GdipCreateMatrix2(2.f, 0.f, 0.f, 3.f, 4.f, 5.f, &m2), Ok, "CreateMatrix2");
    XMM_CHK(p_GdipSetMatrixElements(NULL, 1, 0, 0, 1, 0, 0), InvalidParameter, "SetMatrixElements NULL");
    XMM_CHK(p_GdipSetMatrixElements(m1, 2.f, 0.f, 0.f, 3.f, 4.f, 5.f), Ok, "SetMatrixElements");
    REAL elems[6] = { 0 };
    XMM_CHK(p_GdipGetMatrixElements(m1, (REAL *)ro_page), InvalidParameter, "GetMatrixElements RO");
    XMM_CHK(p_GdipGetMatrixElements(m1, elems), Ok, "GetMatrixElements");
    CHK(elems[0] == 2.f && elems[3] == 3.f && elems[4] == 4.f && elems[5] == 5.f, "Matrix elements");
    BOOL eq = FALSE, inv = FALSE, id = TRUE;
    XMM_CHK(p_GdipIsMatrixEqual(m1, m2, (BOOL *)ro_page), InvalidParameter, "IsMatrixEqual RO");
    XMM_CHK(p_GdipIsMatrixEqual(m1, m2, &eq), Ok, "IsMatrixEqual");
    CHK(eq == TRUE, "m1 == m2");
    XMM_CHK(p_GdipIsMatrixInvertible(m1, &inv), Ok, "IsMatrixInvertible");
    CHK(inv == TRUE, "m1 invertible");
    XMM_CHK(p_GdipIsMatrixIdentity(m1, &id), Ok, "IsMatrixIdentity");
    CHK(id == FALSE, "m1 not identity");
    XMM_CHK(p_GdipShearMatrix(m1, 0.5f, 0.0f, 0), Ok, "ShearMatrix");

    GpPointF p1 = { 0, 0 }, p2 = { 10, 10 };
    void *lb = NULL;
    XMM_CHK(p_GdipCreateLineBrush(&p1, &p2, 0xffff0000u, 0xff00ff00u, 0, &lb), Ok, "CreateLineBrush");
    ARGB cols[2] = { 0, 0 };
    XMM_CHK(p_GdipGetLineColors(lb, (ARGB *)ro_page), InvalidParameter, "GetLineColors RO");
    XMM_CHK(p_GdipGetLineColors(lb, cols), Ok, "GetLineColors");
    CHK(cols[0] == 0xffff0000u && cols[1] == 0xff00ff00u, "LineColors values");
    GpRectF lrc = { 0 };
    XMM_CHK(p_GdipGetLineRect(lb, (GpRectF *)ro_page), InvalidParameter, "GetLineRect RO");
    XMM_CHK(p_GdipGetLineRect(lb, &lrc), Ok, "GetLineRect");
    XMM_CHK(p_GdipSetLineWrapMode(lb, 1), Ok, "SetLineWrapMode");
    INT wrap = -1;
    XMM_CHK(p_GdipGetLineWrapMode(lb, (INT *)ro_page), InvalidParameter, "GetLineWrapMode RO");
    XMM_CHK(p_GdipGetLineWrapMode(lb, &wrap), Ok, "GetLineWrapMode");
    CHK(wrap == 1, "LineWrapMode == 1");

    GpPointF pgpts[3] = { { 0, 0 }, { 20, 0 }, { 10, 20 } };
    void *pg = NULL;
    XMM_CHK(p_GdipCreatePathGradient(pgpts, 3, 0, &pg), Ok, "CreatePathGradient");
    GpPoint ci = { 7, 8 };
    XMM_CHK(p_GdipSetPathGradientCenterPointI(pg, (const GpPoint *)no_page), InvalidParameter, "SetPGCenterI NOACCESS");
    XMM_CHK(p_GdipSetPathGradientCenterPointI(pg, &ci), Ok, "SetPGCenterI");
    GpPointF cf = { 0, 0 };
    XMM_CHK(p_GdipGetPathGradientCenterPoint(pg, &cf), Ok, "GetPGCenter");
    CHK(cf.X == 7.f && cf.Y == 8.f, "PG center == (7,8)");
    ARGB sc[3] = { 0xffff0000u, 0xff00ff00u, 0xff0000ffu };
    INT scn = 3;
    XMM_CHK(p_GdipSetPathGradientSurroundColorsWithCount(pg, sc, &scn), Ok, "SetPGSurround");
    ARGB sco[3] = { 0 };
    scn = 3;
    XMM_CHK(p_GdipGetPathGradientSurroundColorsWithCount(pg, sco, &scn), Ok, "GetPGSurround");
    CHK(scn == 3 && sco[2] == 0xff0000ffu, "PGSurround round-trip");

    void *tex = NULL;
    XMM_CHK(p_GdipCreateTexture(bmp, 0, &tex), Ok, "CreateTexture");
    XMM_CHK(p_GdipTranslateTextureTransform(tex, 3.f, 4.f, 0), Ok, "TranslateTextureTransform");
    XMM_CHK(p_GdipScaleTextureTransform(tex, 2.f, 2.f, 0), Ok, "ScaleTextureTransform");
    XMM_CHK(p_GdipRotateTextureTransform(tex, 45.f, 0), Ok, "RotateTextureTransform");
    XMM_CHK(p_GdipMultiplyTextureTransform(tex, m2, 0), Ok, "MultiplyTextureTransform");

    void *pen = NULL;
    XMM_CHK(p_GdipCreatePen1(0xff112233u, 2.f, 2, &pen), Ok, "CreatePen1");
    XMM_CHK(p_GdipSetPenMode(NULL, 1), InvalidParameter, "SetPenMode NULL");
    XMM_CHK(p_GdipSetPenMode(pen, 1), Ok, "SetPenMode");
    INT pmode = -1, pfill = -1;
    XMM_CHK(p_GdipGetPenMode(pen, (INT *)ro_page), InvalidParameter, "GetPenMode RO");
    XMM_CHK(p_GdipGetPenMode(pen, &pmode), Ok, "GetPenMode");
    CHK(pmode == 1, "PenMode == 1");
    XMM_CHK(p_GdipGetPenFillType(pen, &pfill), Ok, "GetPenFillType");
    CHK(pfill == 0, "PenFillType == SolidColor");

    /* CustomLineCap stroke caps */
    void *cpath = NULL, *cap = NULL;
    CHK(p_GdipCreatePath(0, &cpath) == Ok, "CreatePath for cap");
    CHK(p_GdipAddPathLine(cpath, -1.f, 0.f, 1.f, 0.f) == Ok, "AddPathLine for cap");
    CHK(p_GdipCreateCustomLineCap(NULL, cpath, 0, 0.f, &cap) == Ok, "CreateCustomLineCap");
    CHK(p_GdipSetCustomLineCapStrokeCaps(cap, 1, 2) == Ok, "SetCustomLineCapStrokeCaps");
    INT sc_a = 0, sc_b = 0;
    XMM_CHK(p_GdipGetCustomLineCapStrokeCaps(cap, (INT *)ro_page, &sc_b), InvalidParameter, "GetStrokeCaps RO");
    XMM_CHK(p_GdipGetCustomLineCapStrokeCaps(cap, &sc_a, &sc_b), Ok, "GetStrokeCaps");
    CHK(sc_a == 1 && sc_b == 2, "StrokeCaps == (1,2)");

    /* ImageAttributes reset/identity & AdjustedPalette fast path */
    void *ia = NULL;
    CHK(p_GdipCreateImageAttributes(&ia) == Ok, "CreateImageAttributes");
    ARGB remap[2] = { 0xff112233u, 0xff445566u };
    XMM_CHK(p_GdipSetImageAttributesRemapTable(ia, 1, TRUE, 1, remap), Ok, "SetRemapTable");
    ColorPalette4 pal = { 0, 2, { 0xff112233u, 0xff778899u, 0, 0 } };
    XMM_CHK(p_GdipGetImageAttributesAdjustedPalette(ia, (UINT *)ro_page, 1), InvalidParameter, "AdjustedPalette RO");
    XMM_CHK(p_GdipGetImageAttributesAdjustedPalette(ia, (UINT *)&pal, 1), Ok, "AdjustedPalette active");
    CHK(pal.Entries[0] == 0xff445566u && pal.Entries[1] == 0xff778899u, "AdjustedPalette remapped");
    XMM_CHK(p_GdipSetImageAttributesToIdentity(ia, 1), Ok, "SetImageAttributesToIdentity");
    pal.Entries[0] = 0xff112233u;
    XMM_CHK(p_GdipGetImageAttributesAdjustedPalette(ia, (UINT *)&pal, 1), Ok, "AdjustedPalette after Identity");
    CHK(pal.Entries[0] == 0xff112233u, "Identity did not remap");
    XMM_CHK(p_GdipResetImageAttributes(ia, 1), Ok, "ResetImageAttributes");

    /* 4. Path, PathIterator, bounds, hit-test, and ScopedGpPath-free Draw/Fill rendering */
    void *path = NULL;
    XMM_CHK(p_GdipCreatePath(0, &path), Ok, "CreatePath");
    XMM_CHK(p_GdipStartPathFigure(NULL), InvalidParameter, "StartPathFigure NULL");
    XMM_CHK(p_GdipStartPathFigure(path), Ok, "StartPathFigure");
    XMM_CHK(p_GdipAddPathLine2(path, (const GpPointF *)no_page, 2), InvalidParameter, "AddPathLine2 NOACCESS");
    GpRectF rfs[2] = { { 2, 2, 10, 10 }, { 20, 20, 10, 10 } };
    XMM_CHK(p_GdipAddPathRectangles(path, rfs, 2), Ok, "AddPathRectangles");
    GpRect ris[1] = { { 35, 35, 8, 8 } };
    XMM_CHK(p_GdipAddPathRectanglesI(path, ris, 1), Ok, "AddPathRectanglesI");
    INT pcnt = 0;
    XMM_CHK(p_GdipGetPointCount(path, &pcnt), Ok, "GetPointCount");
    CHK(pcnt == 12, "3 rectangles -> 12 path points");
    GpPointF last = { 0, 0 };
    XMM_CHK(p_GdipGetPathLastPoint(path, (GpPointF *)ro_page), InvalidParameter, "GetPathLastPoint RO");
    XMM_CHK(p_GdipGetPathLastPoint(path, &last), Ok, "GetPathLastPoint");
    CHK(last.X == 35.f && last.Y == 43.f, "LastPoint == (35,43)");
    GpRectF wb = { 0 };
    GpRect wbi = { 0 };
    XMM_CHK(p_GdipGetPathWorldBounds(path, (GpRectF *)ro_page, NULL, NULL), InvalidParameter, "WorldBounds RO");
    XMM_CHK(p_GdipGetPathWorldBounds(path, &wb, NULL, NULL), Ok, "WorldBounds");
    XMM_CHK(p_GdipGetPathWorldBoundsI(path, &wbi, NULL, NULL), Ok, "WorldBoundsI");
    CHK(wbi.X == 2 && wbi.Y == 2 && wbi.Width == 41 && wbi.Height == 41, "WorldBoundsI == (2,2,41,41)");
    BOOL vis = FALSE;
    XMM_CHK(p_GdipIsVisiblePathPoint(path, 5.f, 5.f, NULL, &vis), Ok, "IsVisiblePathPoint");
    CHK(vis == TRUE, "(5,5) inside first rect");

    void *iter = NULL, *subpath = NULL;
    CHK(p_GdipCreatePathIter(&iter, path) == Ok, "CreatePathIter");
    CHK(p_GdipCreatePath(0, &subpath) == Ok, "CreatePath for subpath");
    INT nres = 0;
    BOOL cl = FALSE;
    XMM_CHK(p_GdipPathIterNextSubpathPath(iter, (INT *)ro_page, subpath, &cl), InvalidParameter, "NextSubpathPath RO");
    XMM_CHK(p_GdipPathIterNextSubpathPath(iter, &nres, subpath, &cl), Ok, "NextSubpathPath");
    CHK(nres == 4 && cl == TRUE, "First subpath has 4 closed points");
    GpPointF epts[12];
    BYTE etypes[12];
    XMM_CHK(p_GdipPathIterEnumerate(iter, &nres, epts, etypes, 12), Ok, "PathIterEnumerate");
    CHK(nres == 12, "Enumerate returned 12 points");

    /* Render via locked FillRectangles/DrawRectangles and ScopedGpPath-free FillPie/DrawArc/DrawBezier/DrawCurve */
    void *sb = NULL;
    CHK(p_GdipCreateSolidFill(0xffff0000u, &sb) == Ok, "CreateSolidFill red");
    CHK(p_GdipGraphicsClear(gfx, 0xff000000u) == Ok, "GraphicsClear black");
    GpRect fill_r[2] = { { 4, 4, 8, 8 }, { 40, 40, 8, 8 } };
    XMM_CHK(p_GdipFillRectanglesI(gfx, sb, fill_r, 2), Ok, "FillRectanglesI");
    XMM_CHK(p_GdipFillPie(gfx, sb, 16.f, 16.f, 20.f, 20.f, 0.f, 360.f), Ok, "FillPie");
    XMM_CHK(p_GdipDrawArc(gfx, pen, 2.f, 2.f, 20.f, 20.f, 0.f, 90.f), Ok, "DrawArc");
    XMM_CHK(p_GdipDrawBezier(gfx, pen, 1.f, 1.f, 10.f, 2.f, 20.f, 10.f, 30.f, 30.f), Ok, "DrawBezier");
    GpPointF cpts[3] = { { 5, 50 }, { 25, 45 }, { 45, 55 } };
    XMM_CHK(p_GdipDrawCurve2(gfx, pen, cpts, 3, 0.5f), Ok, "DrawCurve2");
    XMM_CHK(p_GdipDrawClosedCurve2(gfx, pen, cpts, 3, 0.5f), Ok, "DrawClosedCurve2");
    XMM_CHK(p_GdipDrawPath(gfx, pen, path), Ok, "DrawPath");
    XMM_CHK(p_GdipFillPath(gfx, sb, path), Ok, "FillPath");
    ARGB px1 = 0, px2 = 0, px3 = 0;
    CHK(p_GdipBitmapGetPixel(bmp, 6, 6, &px1) == Ok && px1 == 0xffff0000u, "FillRectanglesI rect 0 pixel red");
    CHK(p_GdipBitmapGetPixel(bmp, 44, 44, &px2) == Ok && px2 == 0xffff0000u, "FillRectanglesI rect 1 pixel red");
    CHK(p_GdipBitmapGetPixel(bmp, 26, 26, &px3) == Ok && px3 == 0xffff0000u, "FillPie center pixel red");

    /* 5. Direct Win64 ABI XMM6-15 preservation checks across all 3 TUs (valid, NULL, and RO-faulting paths) */
    XMM_CHK4(p_GdipSetSmoothingMode, NULL, 4, 0, 0, InvalidParameter, "direct SetSmoothingMode NULL");
    XMM_CHK4(p_GdipSetSmoothingMode, gfx, 4, 0, 0, Ok, "direct SetSmoothingMode valid");
    XMM_CHK4(p_GdipSetInterpolationMode, gfx, 2, 0, 0, Ok, "direct SetInterpolationMode valid");
    XMM_CHK4(p_GdipGetLineColors, lb, cols, 0, 0, Ok, "direct GetLineColors valid");
    XMM_CHK4(p_GdipGetLineColors, lb, ro_page, 0, 0, InvalidParameter, "direct GetLineColors RO");
    XMM_CHK4(p_GdipGetCustomLineCapStrokeCaps, cap, &sc_a, &sc_b, 0, Ok, "direct GetStrokeCaps valid");
    XMM_CHK4(p_GdipGetPenMode, pen, &pmode, 0, 0, Ok, "direct GetPenMode valid");
    XMM_CHK4(p_GdipGetPenMode, NULL, &pmode, 0, 0, InvalidParameter, "direct GetPenMode NULL");
    XMM_CHK4(p_GdipGetLineRect, lb, &lrc, 0, 0, Ok, "direct GetLineRect valid");
    XMM_CHK4(p_GdipGetMatrixElements, m1, elems, 0, 0, Ok, "direct GetMatrixElements valid");
    XMM_CHK4(p_GdipSetImageAttributesToIdentity, ia, 1, 0, 0, Ok, "direct SetIAToIdentity valid");
    XMM_CHK4(p_GdipGetImageAttributesAdjustedPalette, ia, &pal, 1, 0, Ok, "direct AdjustedPalette fast");
    XMM_CHK4(p_GdipStartPathFigure, NULL, 0, 0, 0, InvalidParameter, "direct StartPathFigure NULL");
    XMM_CHK4(p_GdipStartPathFigure, path, 0, 0, 0, Ok, "direct StartPathFigure valid");
    XMM_CHK4(p_GdipGetPointCount, path, &pcnt, 0, 0, Ok, "direct GetPointCount valid");
    XMM_CHK4(p_GdipGetPathWorldBounds, path, &wb, NULL, NULL, Ok, "direct WorldBounds valid");
    XMM_CHK4(p_GdipDrawPath, gfx, pen, path, 0, Ok, "direct DrawPath valid");
    XMM_CHK4(p_GdipFillPath, gfx, sb, path, 0, Ok, "direct FillPath valid");

    /* Cleanup */
    p_GdipDeletePathIter(iter);
    p_GdipDeletePath(subpath);
    p_GdipDeletePath(path);
    p_GdipDeletePath(cpath);
    p_GdipDeleteCustomLineCap(cap);
    p_GdipDisposeImageAttributes(ia);
    p_GdipDeletePen(pen);
    p_GdipDeleteBrush(sb);
    p_GdipDeleteBrush(tex);
    p_GdipDeleteBrush(pg);
    p_GdipDeleteBrush(lb);
    p_GdipDeleteMatrix(m2);
    p_GdipDeleteMatrix(m1);
    CHK(p_GdipDeleteGraphics(gfx) == Ok, "DeleteGraphics");
    p_GdipDisposeImage(bmp);
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(no_page, 0, MEM_RELEASE);
    p_GdiplusShutdown(token);

    if (g_fail) {
        printf("TEST_H34_P2_PERF08_GDIP_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H34_P2_PERF08_GDIP_1440 OK\n");
    return 0;
}
