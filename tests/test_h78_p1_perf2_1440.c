/*
 * Focused dual-arch regression test for Bug Hunt 78 Domain-3 Perf Part B:
 *   - H78-PRF-03 + H78-PRF-06 (src/gdiplus_path.cpp, src/gdiplus_brush.cpp):
 *     * All *I integer path APIs (GdipCreatePath2I, GdipAddPath{Line2,Beziers,Polygon,Curve,Curve2,Curve3,
 *       ClosedCurve,ClosedCurve2}I, GdipDraw{Bezier,Beziers,Curve,Curve2,Curve3,ClosedCurve,ClosedCurve2}I,
 *       GdipFillClosedCurve{,2}I) with both stack-SBO (n <= 32) and heap-fallback (n > 32) point counts,
 *       exact Win11 error precedence (n <= 0, invalid args), pixel/point readback, and x64 XMM6-15 preservation.
 *     * GdipGetPathPointsI, GdipGetPathWorldBoundsI, GdipIsVisiblePathPointI, GdipIsOutlineVisiblePathPointI,
 *       GdipWidenPath, GdipCreatePathGradientI (n <= 32 SBO & n > 32 heap), LineSigma/Linear/PresetBlend,
 *       BeginContainerI/EndContainer, TransformPoints/I, VectorTransformMatrixPointsI, SetPenCompoundArray.
 *   - H78-PRF-05 + H78-PRF-06 (atomic-acquire + cold pthread_once, 0 __cxa_guard_acquire, safe TT_NOSP):
 *     * Concurrent multi-thread first-init race across oleaut32/ext/num/var (VarBstrFromR8, VarFormat,
 *       VarDecFromR8/R4, VarBstrFromR4, VarDateFromStr, VarBstrFromDate, VarPow, VarRound, SafeArray),
 *       dwrite_analysis (TextAnalyzer), actctx (live/inherit_map/comctl_wndclass_table),
 *       crypto_ncrypt (BCryptEnumRegisteredProviders), crypto_ssl (SslOpenProvider/SslFreeObject),
 *       wmi (WQL float comparison), webservices_xml (WsWriteType/WsReadType double/float), and xinput.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemcli.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_saved[10]; load_xmm_canary(_xmm_saved);
#define XMM_GUARD_END(name) CHECK(check_xmm_canary(_xmm_saved), "XMM6-15 clobbered by %s", name); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(name) (void)(name); } while (0)
#endif

/* ---- 1. GDI+ Path *I SBO + Heap + Brush tests ---- */
typedef struct { INT X, Y; } GpPoint_;
typedef struct { float X, Y; } GpPointF_;
typedef struct { INT X, Y, Width, Height; } GpRect_;
typedef struct { float X, Y, Width, Height; } GpRectF_;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;

#define GP_OK 0
#define GP_INVALID_PARAM 2
#define GP_OOM 3

static void test_gdiplus_path_and_brush(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus.dll)");
    if (!gp) return;

    typedef INT (WINAPI *fn_Startup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
    typedef void (WINAPI *fn_Shutdown)(ULONG_PTR);
    typedef INT (WINAPI *fn_CreateBitmapScan0)(INT, INT, INT, INT, BYTE *, void **);
    typedef INT (WINAPI *fn_DisposeImage)(void *);
    typedef INT (WINAPI *fn_GetImgGfx)(void *, void **);
    typedef INT (WINAPI *fn_DelGfx)(void *);
    typedef INT (WINAPI *fn_CreatePen)(DWORD, float, INT, void **);
    typedef INT (WINAPI *fn_DelPen)(void *);
    typedef INT (WINAPI *fn_CreateSolid)(DWORD, void **);
    typedef INT (WINAPI *fn_DelBrush)(void *);
    typedef INT (WINAPI *fn_CreatePath)(INT, void **);
    typedef INT (WINAPI *fn_CreatePath2I)(const GpPoint_ *, const BYTE *, INT, INT, void **);
    typedef INT (WINAPI *fn_DelPath)(void *);
    typedef INT (WINAPI *fn_ResetPath)(void *);
    typedef INT (WINAPI *fn_GetPtCnt)(void *, INT *);
    typedef INT (WINAPI *fn_GetPtsI)(void *, GpPoint_ *, INT);
    typedef INT (WINAPI *fn_GetBoundsI)(void *, GpRect_ *, const void *, const void *);
    typedef INT (WINAPI *fn_IsVisI)(void *, INT, INT, void *, BOOL *);
    typedef INT (WINAPI *fn_IsOutVisI)(void *, INT, INT, void *, void *, BOOL *);
    typedef INT (WINAPI *fn_AddLine2I)(void *, const GpPoint_ *, INT);
    typedef INT (WINAPI *fn_AddBeziersI)(void *, const GpPoint_ *, INT);
    typedef INT (WINAPI *fn_AddPolyI)(void *, const GpPoint_ *, INT);
    typedef INT (WINAPI *fn_AddCurveI)(void *, const GpPoint_ *, INT);
    typedef INT (WINAPI *fn_AddCurve2I)(void *, const GpPoint_ *, INT, float);
    typedef INT (WINAPI *fn_AddCurve3I)(void *, const GpPoint_ *, INT, INT, INT, float);
    typedef INT (WINAPI *fn_AddClosedCurveI)(void *, const GpPoint_ *, INT);
    typedef INT (WINAPI *fn_AddClosedCurve2I)(void *, const GpPoint_ *, INT, float);
    typedef INT (WINAPI *fn_DrawBezierI)(void *, void *, INT, INT, INT, INT, INT, INT, INT, INT);
    typedef INT (WINAPI *fn_DrawBeziersI)(void *, void *, const GpPoint_ *, INT);
    typedef INT (WINAPI *fn_DrawCurveI)(void *, void *, const GpPoint_ *, INT);
    typedef INT (WINAPI *fn_DrawCurve2I)(void *, void *, const GpPoint_ *, INT, float);
    typedef INT (WINAPI *fn_DrawCurve3I)(void *, void *, const GpPoint_ *, INT, INT, INT, float);
    typedef INT (WINAPI *fn_DrawClosedCurveI)(void *, void *, const GpPoint_ *, INT);
    typedef INT (WINAPI *fn_DrawClosedCurve2I)(void *, void *, const GpPoint_ *, INT, float);
    typedef INT (WINAPI *fn_FillClosedCurveI)(void *, void *, const GpPoint_ *, INT);
    typedef INT (WINAPI *fn_FillClosedCurve2I)(void *, void *, const GpPoint_ *, INT, float, INT);
    typedef INT (WINAPI *fn_CreatePGI)(const GpPoint_ *, INT, INT, void **);
    typedef INT (WINAPI *fn_GetPGCnt)(void *, INT *);
    typedef INT (WINAPI *fn_SetPGSurround)(void *, const DWORD *, INT *);
    typedef INT (WINAPI *fn_GetPGSurround)(void *, DWORD *, INT *);
    typedef INT (WINAPI *fn_SetPGSigma)(void *, float, float);
    typedef INT (WINAPI *fn_SetPGLinear)(void *, float, float);
    typedef INT (WINAPI *fn_SetPenComp)(void *, const float *, INT);
    typedef INT (WINAPI *fn_BeginContI)(void *, const GpRect_ *, const GpRect_ *, INT, UINT *);
    typedef INT (WINAPI *fn_EndCont)(void *, UINT);
    typedef INT (WINAPI *fn_XformPtsI)(void *, INT, INT, GpPoint_ *, INT);
    typedef INT (WINAPI *fn_CreateMatrix)(void **);
    typedef INT (WINAPI *fn_DelMatrix)(void *);
    typedef INT (WINAPI *fn_VecXformI)(const void *, GpPoint_ *, INT);

#define GP_SYM(var, type, name) type var = (type)GetProcAddress(gp, name); CHECK(var != NULL, "GetProcAddress(%s)", name)
    GP_SYM(pStartup, fn_Startup, "GdiplusStartup");
    GP_SYM(pShutdown, fn_Shutdown, "GdiplusShutdown");
    GP_SYM(pCreateBmp, fn_CreateBitmapScan0, "GdipCreateBitmapFromScan0");
    GP_SYM(pDisposeImg, fn_DisposeImage, "GdipDisposeImage");
    GP_SYM(pGetImgGfx, fn_GetImgGfx, "GdipGetImageGraphicsContext");
    GP_SYM(pDelGfx, fn_DelGfx, "GdipDeleteGraphics");
    GP_SYM(pCreatePen, fn_CreatePen, "GdipCreatePen1");
    GP_SYM(pDelPen, fn_DelPen, "GdipDeletePen");
    GP_SYM(pCreateSolid, fn_CreateSolid, "GdipCreateSolidFill");
    GP_SYM(pDelBrush, fn_DelBrush, "GdipDeleteBrush");
    GP_SYM(pCreatePath, fn_CreatePath, "GdipCreatePath");
    GP_SYM(pCreatePath2I, fn_CreatePath2I, "GdipCreatePath2I");
    GP_SYM(pDelPath, fn_DelPath, "GdipDeletePath");
    GP_SYM(pResetPath, fn_ResetPath, "GdipResetPath");
    GP_SYM(pGetPtCnt, fn_GetPtCnt, "GdipGetPointCount");
    GP_SYM(pGetPtsI, fn_GetPtsI, "GdipGetPathPointsI");
    GP_SYM(pGetBoundsI, fn_GetBoundsI, "GdipGetPathWorldBoundsI");
    GP_SYM(pIsVisI, fn_IsVisI, "GdipIsVisiblePathPointI");
    GP_SYM(pIsOutVisI, fn_IsOutVisI, "GdipIsOutlineVisiblePathPointI");
    GP_SYM(pAddLine2I, fn_AddLine2I, "GdipAddPathLine2I");
    GP_SYM(pAddBeziersI, fn_AddBeziersI, "GdipAddPathBeziersI");
    GP_SYM(pAddPolyI, fn_AddPolyI, "GdipAddPathPolygonI");
    GP_SYM(pAddCurveI, fn_AddCurveI, "GdipAddPathCurveI");
    GP_SYM(pAddCurve2I, fn_AddCurve2I, "GdipAddPathCurve2I");
    GP_SYM(pAddCurve3I, fn_AddCurve3I, "GdipAddPathCurve3I");
    GP_SYM(pAddClosedCurveI, fn_AddClosedCurveI, "GdipAddPathClosedCurveI");
    GP_SYM(pAddClosedCurve2I, fn_AddClosedCurve2I, "GdipAddPathClosedCurve2I");
    GP_SYM(pDrawBezierI, fn_DrawBezierI, "GdipDrawBezierI");
    GP_SYM(pDrawBeziersI, fn_DrawBeziersI, "GdipDrawBeziersI");
    GP_SYM(pDrawCurveI, fn_DrawCurveI, "GdipDrawCurveI");
    GP_SYM(pDrawCurve2I, fn_DrawCurve2I, "GdipDrawCurve2I");
    GP_SYM(pDrawCurve3I, fn_DrawCurve3I, "GdipDrawCurve3I");
    GP_SYM(pDrawClosedCurveI, fn_DrawClosedCurveI, "GdipDrawClosedCurveI");
    GP_SYM(pDrawClosedCurve2I, fn_DrawClosedCurve2I, "GdipDrawClosedCurve2I");
    GP_SYM(pFillClosedCurveI, fn_FillClosedCurveI, "GdipFillClosedCurveI");
    GP_SYM(pFillClosedCurve2I, fn_FillClosedCurve2I, "GdipFillClosedCurve2I");
    GP_SYM(pCreatePGI, fn_CreatePGI, "GdipCreatePathGradientI");
    GP_SYM(pGetPGCnt, fn_GetPGCnt, "GdipGetPathGradientPointCount");
    GP_SYM(pSetPGSurround, fn_SetPGSurround, "GdipSetPathGradientSurroundColorsWithCount");
    GP_SYM(pGetPGSurround, fn_GetPGSurround, "GdipGetPathGradientSurroundColorsWithCount");
    GP_SYM(pSetPGSigma, fn_SetPGSigma, "GdipSetPathGradientSigmaBlend");
    GP_SYM(pSetPGLinear, fn_SetPGLinear, "GdipSetPathGradientLinearBlend");
    GP_SYM(pSetPenComp, fn_SetPenComp, "GdipSetPenCompoundArray");
    GP_SYM(pBeginContI, fn_BeginContI, "GdipBeginContainerI");
    GP_SYM(pEndCont, fn_EndCont, "GdipEndContainer");
    GP_SYM(pXformPtsI, fn_XformPtsI, "GdipTransformPointsI");
    GP_SYM(pCreateMatrix, fn_CreateMatrix, "GdipCreateMatrix");
    GP_SYM(pDelMatrix, fn_DelMatrix, "GdipDeleteMatrix");
    GP_SYM(pVecXformI, fn_VecXformI, "GdipVectorTransformMatrixPointsI");
#undef GP_SYM

    ULONG_PTR token = 0;
    GdiplusStartupInput_ si = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&token, &si, NULL) == GP_OK, "GdiplusStartup");

    BYTE pixels[64 * 64 * 4];
    memset(pixels, 0, sizeof(pixels));
    void *bmp = NULL, *gfx = NULL, *pen = NULL, *brush = NULL;
    CHECK(pCreateBmp(64, 64, 64 * 4, 0x26200A /* PixelFormat32bppARGB */, pixels, &bmp) == GP_OK, "CreateBitmap");
    CHECK(pGetImgGfx(bmp, &gfx) == GP_OK, "GetImageGraphicsContext");
    CHECK(pCreatePen(0xFFFF0000u, 2.0f, 2 /* UnitPixel */, &pen) == GP_OK, "CreatePen1");
    CHECK(pCreateSolid(0xFF00FF00u, &brush) == GP_OK, "CreateSolidFill");

    /* Prepare both SBO (n=4, n=7, n=32) and heap-fallback (n=34, n=40) point arrays */
    GpPoint_ pts_sbo[32], pts_heap[40];
    BYTE types_sbo[32], types_heap[40];
    for (int i = 0; i < 32; i++) {
        pts_sbo[i].X = 4 + (i % 8) * 6;
        pts_sbo[i].Y = 4 + (i / 8) * 12;
        types_sbo[i] = (i == 0) ? 0 : 1;
    }
    for (int i = 0; i < 40; i++) {
        pts_heap[i].X = 4 + (i % 10) * 5;
        pts_heap[i].Y = 4 + (i / 10) * 12;
        types_heap[i] = (i == 0) ? 0 : 1;
    }

    /* GdipCreatePath2I: SBO (n=4, 32), heap (n=40), and edge errors */
    void *p = NULL;
    INT cnt = 0, st = 0;
    XMM_GUARD_BEGIN();
    st = pCreatePath2I(pts_sbo, types_sbo, 4, 0, &p);
    XMM_GUARD_END("GdipCreatePath2I(4)");
    CHECK(st == GP_OK && p != NULL, "CreatePath2I SBO n=4 st=%d", st);
    CHECK(pGetPtCnt(p, &cnt) == GP_OK && cnt == 4, "CreatePath2I n=4 count=%d", cnt);
    GpPoint_ rd[4];
    CHECK(pGetPtsI(p, rd, 4) == GP_OK && rd[3].X == pts_sbo[3].X && rd[3].Y == pts_sbo[3].Y, "GetPathPointsI");
    pDelPath(p); p = NULL;

    CHECK(pCreatePath2I(pts_sbo, types_sbo, 32, 0, &p) == GP_OK && p != NULL, "CreatePath2I SBO n=32");
    CHECK(pGetPtCnt(p, &cnt) == GP_OK && cnt == 32, "CreatePath2I n=32 count=%d", cnt);
    pDelPath(p); p = NULL;

    CHECK(pCreatePath2I(pts_heap, types_heap, 40, 0, &p) == GP_OK && p != NULL, "CreatePath2I heap n=40");
    CHECK(pGetPtCnt(p, &cnt) == GP_OK && cnt == 40, "CreatePath2I n=40 count=%d", cnt);
    pDelPath(p); p = NULL;

    CHECK(pCreatePath2I(pts_sbo, types_sbo, 0, 0, &p) == GP_OOM && p == NULL, "CreatePath2I n=0 -> OOM");
    CHECK(pCreatePath2I(pts_sbo, types_sbo, -5, 0, &p) == GP_OOM && p == NULL, "CreatePath2I n=-5 -> OOM");
    CHECK(pCreatePath2I(NULL, types_sbo, 4, 0, &p) == GP_INVALID_PARAM, "CreatePath2I NULL pts");

    /* AddPath*I: SBO & heap */
    CHECK(pCreatePath(0, &p) == GP_OK, "CreatePath");
    CHECK(pAddLine2I(p, pts_sbo, 5) == GP_OK && pGetPtCnt(p, &cnt) == GP_OK && cnt == 5, "AddPathLine2I SBO");
    pResetPath(p);
    CHECK(pAddLine2I(p, pts_heap, 40) == GP_OK && pGetPtCnt(p, &cnt) == GP_OK && cnt == 40, "AddPathLine2I heap");
    pResetPath(p);

    XMM_GUARD_BEGIN();
    st = pAddBeziersI(p, pts_sbo, 7);
    XMM_GUARD_END("GdipAddPathBeziersI(7)");
    CHECK(st == GP_OK && pGetPtCnt(p, &cnt) == GP_OK && cnt == 7, "AddPathBeziersI SBO n=7");
    pResetPath(p);
    CHECK(pAddBeziersI(p, pts_heap, 34) == GP_OK && pGetPtCnt(p, &cnt) == GP_OK && cnt == 34, "AddPathBeziersI heap n=34");
    CHECK(pAddBeziersI(p, pts_sbo, 5) == GP_INVALID_PARAM, "AddPathBeziersI bad count=5");
    pResetPath(p);

    /* PolygonI: closing duplicate dropped + heap */
    GpPoint_ poly_dup[5] = { {10,10}, {40,10}, {40,40}, {10,40}, {10,10} };
    CHECK(pAddPolyI(p, poly_dup, 5) == GP_OK && pGetPtCnt(p, &cnt) == GP_OK && cnt == 4, "AddPathPolygonI closing dup dropped cnt=%d", cnt);
    GpRect_ wb = {};
    XMM_GUARD_BEGIN();
    st = pGetBoundsI(p, &wb, NULL, NULL);
    XMM_GUARD_END("GdipGetPathWorldBoundsI");
    CHECK(st == GP_OK && wb.X == 10 && wb.Y == 10 && wb.Width == 30 && wb.Height == 30, "GetPathWorldBoundsI (%d,%d,%d,%d)", wb.X, wb.Y, wb.Width, wb.Height);
    BOOL vis = FALSE, ovis = FALSE;
    CHECK(pIsVisI(p, 25, 25, gfx, &vis) == GP_OK && vis == TRUE, "IsVisiblePathPointI inside");
    CHECK(pIsVisI(p, 5, 5, gfx, &vis) == GP_OK && vis == FALSE, "IsVisiblePathPointI outside");
    XMM_GUARD_BEGIN();
    st = pIsOutVisI(p, 10, 25, pen, gfx, &ovis);
    XMM_GUARD_END("GdipIsOutlineVisiblePathPointI");
    CHECK(st == GP_OK && ovis == TRUE, "IsOutlineVisiblePathPointI edge");
    pResetPath(p);
    CHECK(pAddPolyI(p, pts_heap, 40) == GP_OK && pGetPtCnt(p, &cnt) == GP_OK && cnt == 40, "AddPathPolygonI heap");
    pResetPath(p);

    /* Curve*I & ClosedCurve*I */
    CHECK(pAddCurveI(p, pts_sbo, 4) == GP_OK && pGetPtCnt(p, &cnt) == GP_OK && cnt == 10, "AddPathCurveI SBO cnt=%d", cnt);
    pResetPath(p);
    CHECK(pAddCurve2I(p, pts_heap, 40, 0.5f) == GP_OK && pGetPtCnt(p, &cnt) == GP_OK && cnt == 39 * 3 + 1, "AddPathCurve2I heap cnt=%d", cnt);
    pResetPath(p);
    CHECK(pAddCurve3I(p, pts_sbo, 6, 1, 3, 0.5f) == GP_OK && pGetPtCnt(p, &cnt) == GP_OK && cnt == 10, "AddPathCurve3I SBO cnt=%d", cnt);
    CHECK(pAddCurve3I(p, pts_sbo, 6, 1, 10, 0.5f) == GP_INVALID_PARAM, "AddPathCurve3I bad nseg");
    pResetPath(p);
    CHECK(pAddClosedCurveI(p, pts_sbo, 4) == GP_OK && pGetPtCnt(p, &cnt) == GP_OK && cnt == 13, "AddPathClosedCurveI SBO cnt=%d", cnt);
    pResetPath(p);
    CHECK(pAddClosedCurve2I(p, pts_heap, 40, 0.5f) == GP_OK && pGetPtCnt(p, &cnt) == GP_OK && cnt == 40 * 3 + 1, "AddPathClosedCurve2I heap cnt=%d", cnt);
    pDelPath(p);

    /* Draw*I & Fill*I on bitmap: both SBO and heap + error precedence + XMM preservation */
    XMM_GUARD_BEGIN();
    st = pDrawBezierI(gfx, pen, 4, 4, 20, 4, 20, 20, 40, 20);
    XMM_GUARD_END("GdipDrawBezierI");
    CHECK(st == GP_OK, "DrawBezierI");

    XMM_GUARD_BEGIN();
    st = pDrawBeziersI(gfx, pen, pts_sbo, 7);
    XMM_GUARD_END("GdipDrawBeziersI(7)");
    CHECK(st == GP_OK, "DrawBeziersI SBO");
    CHECK(pDrawBeziersI(gfx, pen, pts_heap, 34) == GP_OK, "DrawBeziersI heap");
    CHECK(pDrawBeziersI(gfx, pen, pts_sbo, -1) == GP_OOM, "DrawBeziersI n=-1 -> OOM");
    CHECK(pDrawBeziersI(gfx, pen, pts_sbo, 0) == GP_INVALID_PARAM, "DrawBeziersI n=0 -> InvalidParameter");

    XMM_GUARD_BEGIN();
    st = pDrawCurve3I(gfx, pen, pts_sbo, 6, 0, 5, 0.5f);
    XMM_GUARD_END("GdipDrawCurve3I(6)");
    CHECK(st == GP_OK, "DrawCurve3I SBO");
    CHECK(pDrawCurveI(gfx, pen, pts_heap, 40) == GP_OK, "DrawCurveI heap");
    CHECK(pDrawCurve2I(gfx, pen, pts_sbo, 4, 0.5f) == GP_OK, "DrawCurve2I SBO");
    CHECK(pDrawCurve2I(gfx, pen, pts_sbo, -2, 0.5f) == GP_OOM, "DrawCurve2I n=-2 -> OOM");

    XMM_GUARD_BEGIN();
    st = pDrawClosedCurve2I(gfx, pen, pts_sbo, 4, 0.5f);
    XMM_GUARD_END("GdipDrawClosedCurve2I(4)");
    CHECK(st == GP_OK, "DrawClosedCurve2I SBO");
    CHECK(pDrawClosedCurveI(gfx, pen, pts_heap, 40) == GP_OK, "DrawClosedCurveI heap");

    GpPoint_ fill_sq[4] = { {16, 16}, {48, 16}, {48, 48}, {16, 48} };
    memset(pixels, 0, sizeof(pixels));
    XMM_GUARD_BEGIN();
    st = pFillClosedCurve2I(gfx, brush, fill_sq, 4, 0.5f, 0);
    XMM_GUARD_END("GdipFillClosedCurve2I(4)");
    CHECK(st == GP_OK, "FillClosedCurve2I SBO");
    DWORD center_px = *(DWORD *)(pixels + (32 * 64 + 32) * 4);
    CHECK(center_px == 0xFF00FF00u, "FillClosedCurve2I center pixel=0x%08lx", (unsigned long)center_px);
    CHECK(pFillClosedCurveI(gfx, brush, pts_heap, 40) == GP_OK, "FillClosedCurveI heap");
    CHECK(pFillClosedCurve2I(gfx, brush, fill_sq, 1, 0.5f, 0) == GP_OK, "FillClosedCurve2I n=1 -> Ok");
    CHECK(pFillClosedCurve2I(gfx, brush, fill_sq, 4, 0.5f, 99) == GP_INVALID_PARAM, "FillClosedCurve2I bad fill");
    CHECK(pFillClosedCurve2I(gfx, brush, fill_sq, -3, 0.5f, 0) == GP_OOM, "FillClosedCurve2I n=-3 -> OOM");

    /* gdiplus_brush: PathGradientI SBO & heap, blends, surround, compound, containers, xform */
    void *pg = NULL;
    XMM_GUARD_BEGIN();
    st = pCreatePGI(fill_sq, 4, 4 /* WrapModeClamp */, &pg);
    XMM_GUARD_END("GdipCreatePathGradientI(4)");
    CHECK(st == GP_OK && pg != NULL, "CreatePathGradientI SBO");
    CHECK(pGetPGCnt(pg, &cnt) == GP_OK && cnt == 4, "PathGradientI SBO cnt=%d", cnt);
    DWORD surr[4] = { 0xFFFF0000u, 0xFF00FF00u, 0xFF0000FFu, 0xFFFFFFFFu }, surr_out[4] = {};
    INT scnt = 4;
    CHECK(pSetPGSurround(pg, surr, &scnt) == GP_OK, "SetPathGradientSurroundColorsWithCount");
    CHECK(pGetPGSurround(pg, surr_out, &scnt) == GP_OK && scnt == 4 && surr_out[2] == 0xFF0000FFu, "GetPathGradientSurroundColorsWithCount");
    CHECK(pSetPGSigma(pg, 0.5f, 0.8f) == GP_OK, "SetPathGradientSigmaBlend");
    CHECK(pSetPGLinear(pg, 0.5f, 0.9f) == GP_OK, "SetPathGradientLinearBlend");
    pDelBrush(pg); pg = NULL;

    CHECK(pCreatePGI(pts_heap, 40, 4, &pg) == GP_OK && pg != NULL, "CreatePathGradientI heap");
    CHECK(pGetPGCnt(pg, &cnt) == GP_OK && cnt == 40, "PathGradientI heap cnt=%d", cnt);
    pDelBrush(pg); pg = NULL;
    CHECK(pCreatePGI(fill_sq, 0, 4, &pg) == GP_OOM, "CreatePathGradientI n=0 -> OOM");

    float comp[4] = { 0.0f, 0.25f, 0.75f, 1.0f };
    CHECK(pSetPenComp(pen, comp, 4) == GP_OK, "SetPenCompoundArray");
    GpRect_ cdst = { 0, 0, 32, 32 }, csrc = { 0, 0, 16, 16 };
    UINT cstate = 0;
    CHECK(pBeginContI(gfx, &cdst, &csrc, 2 /* UnitPixel */, &cstate) == GP_OK, "BeginContainerI");
    GpPoint_ tp[2] = { { 4, 5 }, { 8, 10 } };
    CHECK(pXformPtsI(gfx, 2 /* Device */, 0 /* World */, tp, 2) == GP_OK && tp[0].X == 8 && tp[0].Y == 10, "TransformPointsI (%d,%d)", tp[0].X, tp[0].Y);
    CHECK(pEndCont(gfx, cstate) == GP_OK, "EndContainer");

    void *mat = NULL;
    CHECK(pCreateMatrix(&mat) == GP_OK && mat != NULL, "CreateMatrix");
    GpPoint_ vp[2] = { { 3, 4 }, { -5, 6 } };
    CHECK(pVecXformI(mat, vp, 2) == GP_OK && vp[0].X == 3 && vp[0].Y == 4, "VectorTransformMatrixPointsI");
    pDelMatrix(mat);

    pDelBrush(brush);
    pDelPen(pen);
    pDelGfx(gfx);
    pDisposeImg(bmp);
    pShutdown(token);
}

/* ---- 2. Concurrent first-init tests for H78-PRF-05 + oleaut32 TT_NOSP ---- */
static HANDLE g_start_ev = NULL;

static DWORD WINAPI oleaut_worker(LPVOID arg)
{
    int tid = (int)(INT_PTR)arg;
    WaitForSingleObject(g_start_ev, INFINITE);

    /* oleaut32.cpp: oa_c_snprintf (VarBstrFromR8) + sa_ref_state (SafeArray) */
    for (int i = 0; i < 16; i++) {
        BSTR bs = NULL;
        HRESULT hr = VarBstrFromR8(123.5 + tid + i * 0.25, 0x0409, 0, &bs);
        CHECK(hr == S_OK && bs != NULL && bs[0] == L'1', "VarBstrFromR8 tid=%d", tid);
        if (bs) SysFreeString(bs);

        SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 4);
        CHECK(sa != NULL, "SafeArrayCreateVector");
        if (sa) {
            CHECK(SafeArrayLock(sa) == S_OK, "SafeArrayLock");
            CHECK(SafeArrayUnlock(sa) == S_OK, "SafeArrayUnlock");
            CHECK(SafeArrayDestroy(sa) == S_OK, "SafeArrayDestroy");
        }
    }

    /* oleaut32_ext.cpp: oa_ext_c_snprintf (VarFormat) */
    VARIANT vin;
    VariantInit(&vin);
    vin.vt = VT_R8;
    vin.dblVal = 42.75;
    BSTR fmt_out = NULL;
    HRESULT hr = VarFormat(&vin, (LPOLESTR)L"0.00", 0, 0, 0, &fmt_out);
    CHECK(hr == S_OK && fmt_out != NULL && wcscmp(fmt_out, L"42.75") == 0, "VarFormat hr=0x%lx", (unsigned long)hr);
    if (fmt_out) SysFreeString(fmt_out);

    /* oleaut32_num.cpp: oa_num_c_snprintf (VarDecFromR8/R4) + VarDateFromStr + VarBstrFromDate */
    DECIMAL dec = {};
    CHECK(VarDecFromR8(1234.5678, &dec) == S_OK && dec.scale == 4, "VarDecFromR8");
    CHECK(VarDecFromR4(3.25f, &dec) == S_OK, "VarDecFromR4");
    DATE dt = 0.0;
    CHECK(VarDateFromStr((LPOLESTR)L"2026-03-15 14:30:00", 0x0409, 0, &dt) == S_OK && dt > 40000.0, "VarDateFromStr");
    BSTR dstr = NULL;
    CHECK(VarBstrFromDate(dt, 0x0409, 0, &dstr) == S_OK && dstr != NULL && SysStringLen(dstr) > 0, "VarBstrFromDate");
    if (dstr) SysFreeString(dstr);

    /* oleaut32_var.cpp: oa_var_c_num_loc + VarBstrFromR4 + VarPow + VarRound */
    BSTR r4s = NULL;
    CHECK(VarBstrFromR4(1.5f, 0x0409, 0, &r4s) == S_OK && r4s != NULL && wcscmp(r4s, L"1.5") == 0, "VarBstrFromR4");
    if (r4s) SysFreeString(r4s);

    VARIANT vl, vr, vres;
    VariantInit(&vl); VariantInit(&vr); VariantInit(&vres);
    vl.vt = VT_R8; vl.dblVal = 2.0;
    vr.vt = VT_R8; vr.dblVal = 10.0;
    CHECK(VarPow(&vl, &vr, &vres) == S_OK && vres.vt == VT_R8 && fabs(vres.dblVal - 1024.0) < 1e-9, "VarPow");
    VariantClear(&vres);
    vl.dblVal = 3.14159;
    CHECK(VarRound(&vl, 2, &vres) == S_OK && vres.vt == VT_R8 && fabs(vres.dblVal - 3.14) < 1e-9, "VarRound");
    VariantClear(&vres);

    /* ParseNumFromStr -> NumFromParseNum (parse_num_to_dbl_ms / oa_var_c_num_loc) */
    NUMPARSE np = {};
    BYTE digs[64] = {};
    np.cDig = 64;
    np.dwInFlags = NUMPRS_STD;
    CHECK(VarParseNumFromStr((LPOLESTR)L"12345.6789", 0x0409, 0, &np, digs) == S_OK, "VarParseNumFromStr");
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_R8, &vres) == S_OK && vres.vt == VT_R8 && fabs(vres.dblVal - 12345.6789) < 1e-6, "VarNumFromParseNum R8");
    VariantClear(&vres);

    return 0;
}

static DWORD WINAPI actctx_child_thread(LPVOID arg)
{
    (void)arg;
    HANDLE cur = NULL;
    CHECK(GetCurrentActCtx(&cur), "child GetCurrentActCtx");
    if (cur) ReleaseActCtx(cur);
    return 0;
}

static DWORD WINAPI actctx_worker(LPVOID arg)
{
    (void)arg;
    WaitForSingleObject(g_start_ev, INFINITE);

    /* FindActCtxSectionStringW section 3 (comctl_wndclass_table) */
    ACTCTX_SECTION_KEYED_DATA kd = {};
    kd.cbSize = sizeof(kd);
    (void)FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION, L"Button", &kd);

    /* live() + inherit_map() via CreateActCtxW / ActivateActCtx / CreateThread */
    ACTCTXA ac = {};
    ac.cbSize = sizeof(ac);
    HANDLE h = CreateActCtxA(&ac);
    if (h != INVALID_HANDLE_VALUE) {
        ULONG_PTR cookie = 0;
        if (ActivateActCtx(h, &cookie)) {
            HANDLE th = CreateThread(NULL, 0, actctx_child_thread, NULL, 0, NULL);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            DeactivateActCtx(0, cookie);
        }
        ReleaseActCtx(h);
    }
    return 0;
}

static DWORD WINAPI crypto_worker(LPVOID arg)
{
    (void)arg;
    WaitForSingleObject(g_start_ev, INFINITE);

    /* crypto_ncrypt.inc: cng_cfg() */
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    if (bc) {
        typedef LONG (WINAPI *fn_EnumProv)(ULONG *, void **);
        typedef void (WINAPI *fn_FreeBuf)(void *);
        fn_EnumProv pEnum = (fn_EnumProv)GetProcAddress(bc, "BCryptEnumRegisteredProviders");
        fn_FreeBuf pFree = (fn_FreeBuf)GetProcAddress(bc, "BCryptFreeBuffer");
        if (pEnum && pFree) {
            ULONG cb = 0;
            void *buf = NULL;
            LONG st = pEnum(&cb, &buf);
            CHECK(st == 0 && buf != NULL, "BCryptEnumRegisteredProviders st=0x%lx", (unsigned long)st);
            if (buf) pFree(buf);
        }
    }

    /* crypto_ssl.inc: ssl_state() */
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    if (nc) {
        typedef LONG (WINAPI *fn_SslOpen)(ULONG_PTR *, const WCHAR *, DWORD);
        typedef LONG (WINAPI *fn_SslFree)(ULONG_PTR, DWORD);
        fn_SslOpen pOpen = (fn_SslOpen)GetProcAddress(nc, "SslOpenProvider");
        fn_SslFree pFree = (fn_SslFree)GetProcAddress(nc, "SslFreeObject");
        if (pOpen && pFree) {
            ULONG_PTR hprov = 0;
            LONG st = pOpen(&hprov, NULL, 0);
            CHECK(st == 0 && hprov != 0, "SslOpenProvider st=0x%lx", (unsigned long)st);
            if (hprov) CHECK(pFree(hprov, 0) == 0, "SslFreeObject");
        }
    }
    return 0;
}

static void test_dwrite_wmi_ws_xinput(void)
{
    /* dwrite_analysis.cpp: language_tags_n / dwrite_no_hb */
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary(dwrite.dll)");
    if (dw) {
        typedef HRESULT (WINAPI *fn_DWriteCreateFactory)(UINT, REFIID, IUnknown **);
        fn_DWriteCreateFactory pCreate = (fn_DWriteCreateFactory)GetProcAddress(dw, "DWriteCreateFactory");
        static const GUID kIID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
        IUnknown *fac = NULL;
        if (pCreate && SUCCEEDED(pCreate(0, &kIID_IDWriteFactory, &fac)) && fac) {
            /* IDWriteFactory::CreateTextAnalyzer is vtable slot 21 */
            typedef HRESULT (WINAPI *fn_CreateTA)(void *, IUnknown **);
            void **vt = *(void ***)fac;
            IUnknown *ta = NULL;
            HRESULT hr = ((fn_CreateTA)vt[21])(fac, &ta);
            CHECK(SUCCEEDED(hr) && ta != NULL, "IDWriteFactory::CreateTextAnalyzer hr=0x%lx", (unsigned long)hr);
            if (ta) IUnknown_Release(ta);
            IUnknown_Release(fac);
        }
    }

    /* wmi.cpp: wql_parse_f64 / wmi_c_num_loc */
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE) {
        IWbemLocator *loc = NULL;
        if (SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) && loc) {
            BSTR ns = SysAllocString(L"ROOT\\CIMV2");
            IWbemServices *svc = NULL;
            if (SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc)) && svc) {
                BSTR lang = SysAllocString(L"WQL");
                BSTR query = SysAllocString(L"SELECT Caption FROM Win32_OperatingSystem WHERE OSType > 0.5");
                IEnumWbemClassObject *en = NULL;
                HRESULT qhr = IWbemServices_ExecQuery(svc, lang, query, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
                CHECK(SUCCEEDED(qhr) && en != NULL, "WMI WQL float query hr=0x%lx", (unsigned long)qhr);
                if (en) {
                    IWbemClassObject *obj = NULL;
                    ULONG ret = 0;
                    if (SUCCEEDED(IEnumWbemClassObject_Next(en, 5000, 1, &obj, &ret)) && ret == 1 && obj) {
                        IWbemClassObject_Release(obj);
                    }
                    IEnumWbemClassObject_Release(en);
                }
                SysFreeString(query);
                SysFreeString(lang);
                IWbemServices_Release(svc);
            }
            SysFreeString(ns);
            IWbemLocator_Release(loc);
        }
        if (SUCCEEDED(hr)) CoUninitialize();
    }

    /* webservices_xml.cpp: ws_c_snprintf / ws_c_strtod / ws_c_strtof -> ws_c_num_loc */
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL, "LoadLibrary(webservices.dll)");
    if (ws) {
        typedef HRESULT (WINAPI *fn_CreateHeap)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
        typedef void (WINAPI *fn_FreeHeap)(void *);
        typedef HRESULT (WINAPI *fn_CreateXmlBuf)(void *, const void *, ULONG, void **, void *);
        typedef HRESULT (WINAPI *fn_CreateWriter)(const void *, ULONG, void **, void *);
        typedef void (WINAPI *fn_FreeWriter)(void *);
        typedef HRESULT (WINAPI *fn_SetOutBuf)(void *, void *, const void *, ULONG, void *);
        typedef HRESULT (WINAPI *fn_CreateReader)(const void *, ULONG, void **, void *);
        typedef void (WINAPI *fn_FreeReader)(void *);
        typedef HRESULT (WINAPI *fn_SetInBuf)(void *, void *, const void *, ULONG, void *);
        typedef HRESULT (WINAPI *fn_WriteStartEl)(void *, const void *, const void *, const void *, void *);
        typedef HRESULT (WINAPI *fn_WriteEndStartEl)(void *, void *);
        typedef HRESULT (WINAPI *fn_WriteEndEl)(void *, void *);
        typedef HRESULT (WINAPI *fn_WriteType)(void *, INT, INT, const void *, INT, const void *, ULONG, void *);
        typedef HRESULT (WINAPI *fn_ReadToStart)(void *, const void *, const void *, BOOL *, void *);
        typedef HRESULT (WINAPI *fn_ReadStartEl)(void *, void *);
        typedef HRESULT (WINAPI *fn_ReadType)(void *, INT, INT, const void *, INT, void *, void *, ULONG, void *);
        typedef struct { ULONG length; BYTE *chars; } WS_XML_STRING_;

        fn_CreateHeap pCH = (fn_CreateHeap)GetProcAddress(ws, "WsCreateHeap");
        fn_FreeHeap pFH = (fn_FreeHeap)GetProcAddress(ws, "WsFreeHeap");
        fn_CreateXmlBuf pCB = (fn_CreateXmlBuf)GetProcAddress(ws, "WsCreateXmlBuffer");
        fn_CreateWriter pCW = (fn_CreateWriter)GetProcAddress(ws, "WsCreateWriter");
        fn_FreeWriter pFW = (fn_FreeWriter)GetProcAddress(ws, "WsFreeWriter");
        fn_SetOutBuf pSOB = (fn_SetOutBuf)GetProcAddress(ws, "WsSetOutputToBuffer");
        fn_CreateReader pCR = (fn_CreateReader)GetProcAddress(ws, "WsCreateReader");
        fn_FreeReader pFR = (fn_FreeReader)GetProcAddress(ws, "WsFreeReader");
        fn_SetInBuf pSIB = (fn_SetInBuf)GetProcAddress(ws, "WsSetInputToBuffer");
        fn_WriteStartEl pWSE = (fn_WriteStartEl)GetProcAddress(ws, "WsWriteStartElement");
        fn_WriteEndStartEl pWESE = (fn_WriteEndStartEl)GetProcAddress(ws, "WsWriteEndStartElement");
        fn_WriteEndEl pWEE = (fn_WriteEndEl)GetProcAddress(ws, "WsWriteEndElement");
        fn_WriteType pWT = (fn_WriteType)GetProcAddress(ws, "WsWriteType");
        fn_ReadToStart pRTS = (fn_ReadToStart)GetProcAddress(ws, "WsReadToStartElement");
        fn_ReadStartEl pRSE = (fn_ReadStartEl)GetProcAddress(ws, "WsReadStartElement");
        fn_ReadType pRT = (fn_ReadType)GetProcAddress(ws, "WsReadType");

        if (pCH && pFH && pCB && pCW && pFW && pSOB && pCR && pFR && pSIB && pWSE && pWESE && pWEE && pWT && pRTS && pRSE && pRT) {
            void *heap = NULL, *xbuf = NULL, *wr = NULL, *rd = NULL;
            CHECK(pCH(65536, 0, NULL, 0, &heap, NULL) == S_OK, "WsCreateHeap");
            CHECK(pCB(heap, NULL, 0, &xbuf, NULL) == S_OK, "WsCreateXmlBuffer");
            CHECK(pCW(NULL, 0, &wr, NULL) == S_OK, "WsCreateWriter");
            CHECK(pSOB(wr, xbuf, NULL, 0, NULL) == S_OK, "WsSetOutputToBuffer");
            WS_XML_STRING_ loc_name = { 3, (BYTE *)"val" }, ns_empty = { 0, (BYTE *)"" };
            double d_in = 3.14159265358979;
            CHECK(pWSE(wr, NULL, &loc_name, &ns_empty, NULL) == S_OK, "WsWriteStartElement");
            CHECK(pWESE(wr, NULL) == S_OK, "WsWriteEndStartElement");
            /* WS_ELEMENT_CONTENT_TYPE_MAPPING=3, WS_DOUBLE_TYPE=10, WS_WRITE_REQUIRED_VALUE=1 */
            CHECK(pWT(wr, 3, 10, NULL, 1, &d_in, sizeof(d_in), NULL) == S_OK, "WsWriteType(DOUBLE)");
            CHECK(pWEE(wr, NULL) == S_OK, "WsWriteEndElement");

            CHECK(pCR(NULL, 0, &rd, NULL) == S_OK, "WsCreateReader");
            CHECK(pSIB(rd, xbuf, NULL, 0, NULL) == S_OK, "WsSetInputToBuffer");
            BOOL found = FALSE;
            CHECK(pRTS(rd, &loc_name, &ns_empty, &found, NULL) == S_OK && found, "WsReadToStartElement");
            CHECK(pRSE(rd, NULL) == S_OK, "WsReadStartElement");
            double d_out = 0.0;
            /* WS_READ_REQUIRED_VALUE=1 */
            CHECK(pRT(rd, 3, 10, NULL, 1, heap, &d_out, sizeof(d_out), NULL) == S_OK && fabs(d_out - d_in) < 1e-12,
                  "WsReadType(DOUBLE) got=%g", d_out);
            pFR(rd);
            pFW(wr);
            pFH(heap);
        }
    }

    /* xinput.cpp: xinput_sysfs_root / tt_joy_dev_dir */
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    CHECK(xi != NULL, "LoadLibrary(xinput1_4.dll)");
    if (xi) {
        typedef DWORD (WINAPI *fn_GetState)(DWORD, void *);
        fn_GetState pGS = (fn_GetState)GetProcAddress(xi, "XInputGetState");
        if (pGS) {
            BYTE st[32] = {};
            DWORD r = pGS(0, st);
            CHECK(r == ERROR_SUCCESS || r == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState r=%lu", (unsigned long)r);
        }
    }
}

int main(void)
{
    test_gdiplus_path_and_brush();

    g_start_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(g_start_ev != NULL, "CreateEvent");

    HANDLE threads[8];
    int n = 0;
    for (int i = 0; i < 4; i++) threads[n++] = CreateThread(NULL, 0, oleaut_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    for (int i = 0; i < 2; i++) threads[n++] = CreateThread(NULL, 0, actctx_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    for (int i = 0; i < 2; i++) threads[n++] = CreateThread(NULL, 0, crypto_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    Sleep(10);
    SetEvent(g_start_ev);
    for (int i = 0; i < n; i++) {
        CHECK(threads[i] != NULL, "thread %d created", i);
        if (threads[i]) {
            CHECK(WaitForSingleObject(threads[i], 15000) == WAIT_OBJECT_0, "thread %d joined", i);
            CloseHandle(threads[i]);
        }
    }
    CloseHandle(g_start_ev);

    test_dwrite_wmi_ws_xinput();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H78_P1_PERF2_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H78_P1_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
