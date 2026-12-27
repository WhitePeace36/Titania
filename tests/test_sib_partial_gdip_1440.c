/*
 * test_sib_partial_gdip_1440.c: Regression test for SIB-PARTIAL-WRITE across the final 5 gdiplus*.cpp files:
 *   1. src/gdiplus.cpp
 *   2. src/gdiplus_region.cpp
 *   3. src/gdiplus_path.cpp
 *   4. src/gdiplus_draw.cpp
 *   5. src/gdiplus_text.cpp
 *
 * Verifies that multi-byte/struct/array/multi-output GDI+ writers NEVER partially clobber writable
 * guest bytes before a NOACCESS or READONLY page boundary, return InvalidParameter cleanly without
 * raising AV, do not advance iterator state on failed writes, and preserve normal round-trip
 * semantics (including >64 KiB streaming GdipGetRegionData).
 */
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int GpStatus;
enum { Ok = 0, GenericError = 1, InvalidParameter = 2, InsufficientBuffer = 5 };
typedef float REAL;
typedef DWORD ARGB;
typedef INT PixelFormat;
typedef struct { INT X, Y, Width, Height; } GpRect;
typedef struct { REAL X, Y, Width, Height; } GpRectF;
typedef struct { INT X, Y; } GpPoint;
typedef struct { REAL X, Y; } GpPointF;
typedef struct { INT Count; GpPointF *Points; BYTE *Types; } GpPathData_;
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} StartupInput_;
typedef struct {
    void *NotificationHook;
    void *NotificationUnhook;
} StartupOutput_;

static volatile LONG g_fails;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { \
        if (InterlockedIncrement(&g_fails) <= 80) \
            printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static jmp_buf g_jb;
static volatile DWORD g_armed;

static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        g_armed != GetCurrentThreadId())
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define CALL_NO_AV(expr, st_out, label) do { \
    volatile int av_ = 0; \
    GpStatus r_ = -999; \
    if (!setjmp(g_jb)) { g_armed = GetCurrentThreadId(); r_ = (expr); g_armed = 0; } \
    else { av_ = 1; } \
    CHECK(av_ == 0, "%s raised AV", (label)); \
    (st_out) = r_; \
} while (0)

/* Two adjacent-page arenas:
 *   g_na_bad: 64 KiB RW immediately followed by 64 KiB PAGE_NOACCESS
 *   g_ro_bad: 64 KiB RW immediately followed by 64 KiB PAGE_READONLY
 */
static BYTE *g_na_base, *g_na_bad;
static BYTE *g_ro_base, *g_ro_bad;

static void fill_guard(BYTE *bad, size_t n, BYTE seed)
{
    BYTE *p = bad - n;
    for (size_t i = 0; i < n; i++) p[i] = (BYTE)(seed ^ (i * 13 + 7));
}

static int check_guard(BYTE *bad, size_t n, BYTE seed, const char *label)
{
    BYTE *p = bad - n;
    for (size_t i = 0; i < n; i++) {
        BYTE want = (BYTE)(seed ^ (i * 13 + 7));
        if (p[i] != want) {
            CHECK(0, "%s clobbered byte %u/%u (got 0x%02x want 0x%02x)",
                  label, (unsigned)i, (unsigned)n, p[i], want);
            return 0;
        }
    }
    return 1;
}

static void fill_buf(void *buf, size_t n, BYTE seed)
{
    BYTE *p = (BYTE *)buf;
    for (size_t i = 0; i < n; i++) p[i] = (BYTE)(seed ^ (i * 17 + 3));
}

static int check_buf(const void *buf, size_t n, BYTE seed, const char *label)
{
    const BYTE *p = (const BYTE *)buf;
    for (size_t i = 0; i < n; i++) {
        BYTE want = (BYTE)(seed ^ (i * 17 + 3));
        if (p[i] != want) {
            CHECK(0, "%s clobbered secondary buf byte %u/%u (got 0x%02x want 0x%02x)",
                  label, (unsigned)i, (unsigned)n, p[i], want);
            return 0;
        }
    }
    return 1;
}

static HMODULE g_gdip;
static FARPROC gp(const char *name)
{
    FARPROC p = GetProcAddress(g_gdip, name);
    CHECK(p != NULL, "GetProcAddress(%s) failed", name);
    return p;
}

/* Function typedefs */
typedef GpStatus (WINAPI *fn_GdiplusStartup)(ULONG_PTR *, const StartupInput_ *, StartupOutput_ *);
typedef void (WINAPI *fn_GdiplusShutdown)(ULONG_PTR);
typedef GpStatus (WINAPI *fn_GdipCreateBitmapFromScan0)(INT, INT, INT, PixelFormat, BYTE *, void **);
typedef GpStatus (WINAPI *fn_GdipDisposeImage)(void *);
typedef GpStatus (WINAPI *fn_GdipGetImageDimension)(void *, REAL *, REAL *);
typedef GpStatus (WINAPI *fn_GdipGetImageBounds)(void *, GpRectF *, INT *);
typedef GpStatus (WINAPI *fn_GdipGetImageRawFormat)(void *, GUID *);
typedef GpStatus (WINAPI *fn_GdipImageGetFrameDimensionsList)(void *, GUID *, UINT);
typedef GpStatus (WINAPI *fn_GdipGetImagePaletteSize)(void *, INT *);
typedef GpStatus (WINAPI *fn_GdipGetImagePalette)(void *, UINT *, INT);
typedef GpStatus (WINAPI *fn_GdipBitmapSetPixel)(void *, INT, INT, ARGB);
typedef GpStatus (WINAPI *fn_GdipBitmapGetPixel)(void *, INT, INT, ARGB *);
typedef GpStatus (WINAPI *fn_GdipGetImageEncodersSize)(UINT *, UINT *);
typedef GpStatus (WINAPI *fn_GdipGetImageEncoders)(UINT, UINT, void *);
typedef GpStatus (WINAPI *fn_GdipGetImageDecodersSize)(UINT *, UINT *);
typedef GpStatus (WINAPI *fn_GdipGetImageDecoders)(UINT, UINT, void *);
typedef GpStatus (WINAPI *fn_GdipGetImageGraphicsContext)(void *, void **);
typedef GpStatus (WINAPI *fn_GdipDeleteGraphics)(void *);

typedef GpStatus (WINAPI *fn_GdipCreateRegionRect)(const GpRectF *, void **);
typedef GpStatus (WINAPI *fn_GdipCombineRegionRect)(void *, const GpRectF *, INT);
typedef GpStatus (WINAPI *fn_GdipDeleteRegion)(void *);
typedef GpStatus (WINAPI *fn_GdipGetRegionBounds)(void *, void *, GpRectF *);
typedef GpStatus (WINAPI *fn_GdipGetRegionBoundsI)(void *, void *, GpRect *);
typedef GpStatus (WINAPI *fn_GdipGetRegionScansCount)(void *, UINT *, void *);
typedef GpStatus (WINAPI *fn_GdipGetRegionScans)(void *, GpRectF *, INT *, void *);
typedef GpStatus (WINAPI *fn_GdipGetRegionScansI)(void *, GpRect *, INT *, void *);
typedef GpStatus (WINAPI *fn_GdipGetRegionDataSize)(void *, UINT *);
typedef GpStatus (WINAPI *fn_GdipGetRegionData)(void *, BYTE *, UINT, UINT *);
typedef GpStatus (WINAPI *fn_GdipCreateRegionRgnData)(const BYTE *, INT, void **);
typedef GpStatus (WINAPI *fn_GdipGetRegionHRgn)(void *, void *, HANDLE *);
typedef GpStatus (WINAPI *fn_GdipGetClipBounds)(void *, GpRectF *);
typedef GpStatus (WINAPI *fn_GdipGetClipBoundsI)(void *, GpRect *);
typedef GpStatus (WINAPI *fn_GdipGetVisibleClipBounds)(void *, GpRectF *);
typedef GpStatus (WINAPI *fn_GdipGetVisibleClipBoundsI)(void *, GpRect *);

typedef GpStatus (WINAPI *fn_GdipCreatePath)(INT, void **);
typedef GpStatus (WINAPI *fn_GdipDeletePath)(void *);
typedef GpStatus (WINAPI *fn_GdipAddPathRectangle)(void *, REAL, REAL, REAL, REAL);
typedef GpStatus (WINAPI *fn_GdipSetPathMarker)(void *);
typedef GpStatus (WINAPI *fn_GdipGetPathPoints)(void *, GpPointF *, INT);
typedef GpStatus (WINAPI *fn_GdipGetPathPointsI)(void *, GpPoint *, INT);
typedef GpStatus (WINAPI *fn_GdipGetPathTypes)(void *, BYTE *, INT);
typedef GpStatus (WINAPI *fn_GdipGetPathData)(void *, GpPathData_ *);
typedef GpStatus (WINAPI *fn_GdipGetPathLastPoint)(void *, GpPointF *);
typedef GpStatus (WINAPI *fn_GdipGetPathWorldBounds)(void *, GpRectF *, const void *, const void *);
typedef GpStatus (WINAPI *fn_GdipGetPathWorldBoundsI)(void *, GpRect *, const void *, const void *);
typedef GpStatus (WINAPI *fn_GdipCreatePathIter)(void **, void *);
typedef GpStatus (WINAPI *fn_GdipDeletePathIter)(void *);
typedef GpStatus (WINAPI *fn_GdipPathIterRewind)(void *);
typedef GpStatus (WINAPI *fn_GdipPathIterNextSubpath)(void *, INT *, INT *, INT *, BOOL *);
typedef GpStatus (WINAPI *fn_GdipPathIterNextSubpathPath)(void *, INT *, void *, BOOL *);
typedef GpStatus (WINAPI *fn_GdipPathIterNextPathType)(void *, INT *, BYTE *, INT *, INT *);
typedef GpStatus (WINAPI *fn_GdipPathIterNextMarker)(void *, INT *, INT *, INT *);
typedef GpStatus (WINAPI *fn_GdipPathIterCopyData)(void *, INT *, GpPointF *, BYTE *, INT, INT);
typedef GpStatus (WINAPI *fn_GdipPathIterEnumerate)(void *, INT *, GpPointF *, BYTE *, INT);

typedef GpStatus (WINAPI *fn_GdipCreateMatrix)(void **);
typedef GpStatus (WINAPI *fn_GdipCreateMatrix2)(REAL, REAL, REAL, REAL, REAL, REAL, void **);
typedef GpStatus (WINAPI *fn_GdipDeleteMatrix)(void *);
typedef GpStatus (WINAPI *fn_GdipGetMatrixElements)(const void *, REAL *);
typedef GpStatus (WINAPI *fn_GdipGetRenderingOrigin)(void *, INT *, INT *);
typedef GpStatus (WINAPI *fn_GdipCreateLineBrushFromRect)(const GpRectF *, ARGB, ARGB, INT, INT, void **);
typedef GpStatus (WINAPI *fn_GdipDeleteBrush)(void *);
typedef GpStatus (WINAPI *fn_GdipGetLineColors)(void *, ARGB *);
typedef GpStatus (WINAPI *fn_GdipCreatePen1)(ARGB, REAL, INT, void **);
typedef GpStatus (WINAPI *fn_GdipDeletePen)(void *);
typedef GpStatus (WINAPI *fn_GdipSetPenDashArray)(void *, const REAL *, INT);
typedef GpStatus (WINAPI *fn_GdipGetPenDashArray)(void *, REAL *, INT);
typedef GpStatus (WINAPI *fn_GdipCreateCustomLineCap)(void *, void *, INT, REAL, void **);
typedef GpStatus (WINAPI *fn_GdipDeleteCustomLineCap)(void *);
typedef GpStatus (WINAPI *fn_GdipGetCustomLineCapStrokeCaps)(void *, INT *, INT *);
typedef GpStatus (WINAPI *fn_GdipGetGenericFontFamilySansSerif)(void **);
typedef GpStatus (WINAPI *fn_GdipDeleteFontFamily)(void *);
typedef GpStatus (WINAPI *fn_GdipGetFamilyName)(const void *, WCHAR *, WORD);
typedef GpStatus (WINAPI *fn_GdipCreateFont)(const void *, REAL, INT, INT, void **);
typedef GpStatus (WINAPI *fn_GdipDeleteFont)(void *);
typedef GpStatus (WINAPI *fn_GdipGetLogFontW)(void *, void *, LOGFONTW *);

typedef GpStatus (WINAPI *fn_GdipGetLogFontA)(void *, void *, LOGFONTA *);
typedef GpStatus (WINAPI *fn_GdipCreateStringFormat)(INT, WORD, void **);
typedef GpStatus (WINAPI *fn_GdipDeleteStringFormat)(void *);
typedef GpStatus (WINAPI *fn_GdipSetStringFormatDigitSubstitution)(void *, WORD, INT);
typedef GpStatus (WINAPI *fn_GdipGetStringFormatDigitSubstitution)(const void *, WORD *, INT *);
typedef GpStatus (WINAPI *fn_GdipSetStringFormatTabStops)(void *, REAL, INT, const REAL *);
typedef GpStatus (WINAPI *fn_GdipGetStringFormatTabStops)(const void *, INT, REAL *, REAL *);
typedef GpStatus (WINAPI *fn_GdipMeasureDriverString)(void *, const WORD *, INT, const void *, const GpPointF *, INT, const void *, GpRectF *);

static void test_gdiplus_core(void)
{
    fn_GdiplusStartup pStartup = (fn_GdiplusStartup)gp("GdiplusStartup");
    fn_GdipCreateBitmapFromScan0 pCreateBmp = (fn_GdipCreateBitmapFromScan0)gp("GdipCreateBitmapFromScan0");
    fn_GdipDisposeImage pDisposeImg = (fn_GdipDisposeImage)gp("GdipDisposeImage");
    fn_GdipGetImageDimension pGetDim = (fn_GdipGetImageDimension)gp("GdipGetImageDimension");
    fn_GdipGetImageBounds pGetBounds = (fn_GdipGetImageBounds)gp("GdipGetImageBounds");
    fn_GdipGetImageRawFormat pGetRaw = (fn_GdipGetImageRawFormat)gp("GdipGetImageRawFormat");
    fn_GdipImageGetFrameDimensionsList pGetFrameDims = (fn_GdipImageGetFrameDimensionsList)gp("GdipImageGetFrameDimensionsList");
    fn_GdipGetImagePaletteSize pGetPalSize = (fn_GdipGetImagePaletteSize)gp("GdipGetImagePaletteSize");
    fn_GdipGetImagePalette pGetPal = (fn_GdipGetImagePalette)gp("GdipGetImagePalette");
    fn_GdipBitmapSetPixel pSetPx = (fn_GdipBitmapSetPixel)gp("GdipBitmapSetPixel");
    fn_GdipBitmapGetPixel pGetPx = (fn_GdipBitmapGetPixel)gp("GdipBitmapGetPixel");
    fn_GdipGetImageEncodersSize pGetEncSz = (fn_GdipGetImageEncodersSize)gp("GdipGetImageEncodersSize");
    fn_GdipGetImageEncoders pGetEnc = (fn_GdipGetImageEncoders)gp("GdipGetImageEncoders");
    fn_GdipGetImageDecodersSize pGetDecSz = (fn_GdipGetImageDecodersSize)gp("GdipGetImageDecodersSize");
    fn_GdipGetImageDecoders pGetDec = (fn_GdipGetImageDecoders)gp("GdipGetImageDecoders");

    BYTE *bads[2] = { g_na_bad, g_ro_bad };
    const char *names[2] = { "NA", "RO" };
    GpStatus st;

    /* GdiplusStartup with straddling StartupOutput */
    for (int bi = 0; bi < 2; bi++) {
        StartupInput_ si = { 1, NULL, TRUE, FALSE };
        ULONG_PTR tok = 0x55AA55AAu;
        fill_guard(bads[bi], sizeof(void *), 0x11);
        CALL_NO_AV(pStartup(&tok, &si, (StartupOutput_ *)(bads[bi] - sizeof(void *))), st, "GdiplusStartup out");
        CHECK(st == InvalidParameter, "GdiplusStartup(%s) = %d", names[bi], st);
        CHECK(tok == 0x55AA55AAu, "GdiplusStartup(%s) clobbered token", names[bi]);
        check_guard(bads[bi], sizeof(void *), 0x11, "GdiplusStartup out");
    }

    /* 8bpp indexed bitmap (256-entry default palette: 8 + 1024 = 1032 bytes) */
    void *bmp = NULL;
    st = pCreateBmp(16, 12, 0, 0x30803 /* PF_8bppIndexed */, NULL, &bmp);
    CHECK(st == Ok && bmp != NULL, "CreateBitmap 8bpp failed st=%d", st);
    INT pal_sz = 0;
    st = pGetPalSize(bmp, &pal_sz);
    CHECK(st == Ok && pal_sz >= 8 + 4 * 256, "GetImagePaletteSize st=%d sz=%d", st, pal_sz);

    for (int bi = 0; bi < 2; bi++) {
        BYTE *bad = bads[bi];
        /* GdipGetImagePalette: straddling at 4B, 8B, 16B */
        size_t offs[3] = { 4, 8, 16 };
        for (int oi = 0; oi < 3; oi++) {
            fill_guard(bad, offs[oi], (BYTE)(0x21 + oi));
            CALL_NO_AV(pGetPal(bmp, (UINT *)(bad - offs[oi]), pal_sz), st, "GdipGetImagePalette");
            CHECK(st == InvalidParameter, "GdipGetImagePalette(%s,%u) = %d", names[bi], (unsigned)offs[oi], st);
            check_guard(bad, offs[oi], (BYTE)(0x21 + oi), "GdipGetImagePalette");
        }
        /* GdipGetImageDimension: valid w, unwritable h */
        REAL w_sent;
        fill_buf(&w_sent, sizeof(w_sent), 0x25);
        CALL_NO_AV(pGetDim(bmp, &w_sent, (REAL *)bad), st, "GdipGetImageDimension");
        CHECK(st == InvalidParameter, "GdipGetImageDimension(%s) = %d", names[bi], st);
        check_buf(&w_sent, sizeof(w_sent), 0x25, "GdipGetImageDimension w");

        /* GdipGetImageBounds: straddling rect + valid rect with unwritable unit */
        INT unit_sent = 0x12345678;
        fill_guard(bad, 8, 0x26);
        CALL_NO_AV(pGetBounds(bmp, (GpRectF *)(bad - 8), &unit_sent), st, "GdipGetImageBounds rect");
        CHECK(st == InvalidParameter, "GdipGetImageBounds rect(%s) = %d", names[bi], st);
        CHECK(unit_sent == 0x12345678, "GdipGetImageBounds(%s) clobbered unit", names[bi]);
        check_guard(bad, 8, 0x26, "GdipGetImageBounds rect");

        GpRectF rc_sent;
        fill_buf(&rc_sent, sizeof(rc_sent), 0x27);
        CALL_NO_AV(pGetBounds(bmp, &rc_sent, (INT *)bad), st, "GdipGetImageBounds unit");
        CHECK(st == InvalidParameter, "GdipGetImageBounds unit(%s) = %d", names[bi], st);
        check_buf(&rc_sent, sizeof(rc_sent), 0x27, "GdipGetImageBounds rc");

        /* GdipGetImageRawFormat: straddling 16B GUID */
        fill_guard(bad, 8, 0x28);
        CALL_NO_AV(pGetRaw(bmp, (GUID *)(bad - 8)), st, "GdipGetImageRawFormat");
        CHECK(st == InvalidParameter, "GdipGetImageRawFormat(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x28, "GdipGetImageRawFormat");

        /* GdipImageGetFrameDimensionsList: straddling 16B GUID */
        fill_guard(bad, 8, 0x29);
        CALL_NO_AV(pGetFrameDims(bmp, (GUID *)(bad - 8), 1), st, "GdipImageGetFrameDimensionsList");
        CHECK(st == InvalidParameter, "GdipImageGetFrameDimensionsList(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x29, "GdipImageGetFrameDimensionsList");

        /* GdipGetImageEncodersSize / DecodersSize: valid n, unwritable size */
        UINT n_sent = 0xCAFEBABEu;
        CALL_NO_AV(pGetEncSz(&n_sent, (UINT *)bad), st, "GdipGetImageEncodersSize");
        CHECK(st == InvalidParameter, "GdipGetImageEncodersSize(%s) = %d", names[bi], st);
        CHECK(n_sent == 0xCAFEBABEu, "GdipGetImageEncodersSize(%s) clobbered n", names[bi]);

        CALL_NO_AV(pGetDecSz(&n_sent, (UINT *)bad), st, "GdipGetImageDecodersSize");
        CHECK(st == InvalidParameter, "GdipGetImageDecodersSize(%s) = %d", names[bi], st);
        CHECK(n_sent == 0xCAFEBABEu, "GdipGetImageDecodersSize(%s) clobbered n", names[bi]);

        /* GdipGetImageEncoders / Decoders: straddling buffer */
        UINT cn = 0, cs = 0;
        CHECK(pGetEncSz(&cn, &cs) == Ok && cn > 0 && cs > 64, "GetEncSz failed");
        fill_guard(bad, 32, 0x2A);
        CALL_NO_AV(pGetEnc(cn, cs, bad - 32), st, "GdipGetImageEncoders");
        CHECK(st == InvalidParameter, "GdipGetImageEncoders(%s) = %d", names[bi], st);
        check_guard(bad, 32, 0x2A, "GdipGetImageEncoders");

        CHECK(pGetDecSz(&cn, &cs) == Ok && cn > 0 && cs > 64, "GetDecSz failed");
        fill_guard(bad, 32, 0x2B);
        CALL_NO_AV(pGetDec(cn, cs, bad - 32), st, "GdipGetImageDecoders");
        CHECK(st == InvalidParameter, "GdipGetImageDecoders(%s) = %d", names[bi], st);
        check_guard(bad, 32, 0x2B, "GdipGetImageDecoders");
    }

    /* GdipBitmapGetPixel on non-zero-alpha PF_32bppPARGB straddling (ARGB *)(bad - 2) */
    void *pargb = NULL;
    CHECK(pCreateBmp(4, 4, 0, 0xE200B /* PF_32bppPARGB */, NULL, &pargb) == Ok && pargb != NULL, "CreateBitmap PARGB");
    if (pargb) {
        CHECK(pSetPx(pargb, 1, 1, 0x80402010u) == Ok, "SetPixel PARGB");
        for (int bi = 0; bi < 2; bi++) {
            BYTE *bad = bads[bi];
            fill_guard(bad, 2, 0x2C);
            CALL_NO_AV(pGetPx(pargb, 1, 1, (ARGB *)(bad - 2)), st, "GdipBitmapGetPixel PARGB");
            CHECK(st == InvalidParameter, "GdipBitmapGetPixel(%s) = %d", names[bi], st);
            check_guard(bad, 2, 0x2C, "GdipBitmapGetPixel PARGB");
        }
        ARGB got_px = 0;
        CHECK(pGetPx(pargb, 1, 1, &got_px) == Ok && (got_px >> 24) == 0x80u, "positive GdipBitmapGetPixel PARGB got=0x%08x", (unsigned)got_px);
        pDisposeImg(pargb);
    }

    pDisposeImg(bmp);
}

static void test_gdiplus_region(void)
{
    fn_GdipCreateBitmapFromScan0 pCreateBmp = (fn_GdipCreateBitmapFromScan0)gp("GdipCreateBitmapFromScan0");
    fn_GdipDisposeImage pDisposeImg = (fn_GdipDisposeImage)gp("GdipDisposeImage");
    fn_GdipGetImageGraphicsContext pGetGfx = (fn_GdipGetImageGraphicsContext)gp("GdipGetImageGraphicsContext");
    fn_GdipDeleteGraphics pDelGfx = (fn_GdipDeleteGraphics)gp("GdipDeleteGraphics");
    fn_GdipCreateMatrix pCreateMat = (fn_GdipCreateMatrix)gp("GdipCreateMatrix");
    fn_GdipDeleteMatrix pDelMat = (fn_GdipDeleteMatrix)gp("GdipDeleteMatrix");
    fn_GdipCreateRegionRect pCreateRgn = (fn_GdipCreateRegionRect)gp("GdipCreateRegionRect");
    fn_GdipCombineRegionRect pCombineRgn = (fn_GdipCombineRegionRect)gp("GdipCombineRegionRect");
    fn_GdipDeleteRegion pDelRgn = (fn_GdipDeleteRegion)gp("GdipDeleteRegion");
    fn_GdipGetRegionBounds pGetRgnBounds = (fn_GdipGetRegionBounds)gp("GdipGetRegionBounds");
    fn_GdipGetRegionBoundsI pGetRgnBoundsI = (fn_GdipGetRegionBoundsI)gp("GdipGetRegionBoundsI");
    fn_GdipGetRegionScansCount pGetScansCnt = (fn_GdipGetRegionScansCount)gp("GdipGetRegionScansCount");
    fn_GdipGetRegionScans pGetScans = (fn_GdipGetRegionScans)gp("GdipGetRegionScans");
    fn_GdipGetRegionScansI pGetScansI = (fn_GdipGetRegionScansI)gp("GdipGetRegionScansI");
    fn_GdipGetRegionDataSize pGetDataSz = (fn_GdipGetRegionDataSize)gp("GdipGetRegionDataSize");
    fn_GdipGetRegionData pGetData = (fn_GdipGetRegionData)gp("GdipGetRegionData");
    fn_GdipCreateRegionRgnData pCreateFromData = (fn_GdipCreateRegionRgnData)gp("GdipCreateRegionRgnData");
    fn_GdipGetRegionHRgn pGetHRgn = (fn_GdipGetRegionHRgn)gp("GdipGetRegionHRgn");
    fn_GdipGetClipBounds pGetClip = (fn_GdipGetClipBounds)gp("GdipGetClipBounds");
    fn_GdipGetClipBoundsI pGetClipI = (fn_GdipGetClipBoundsI)gp("GdipGetClipBoundsI");
    fn_GdipGetVisibleClipBounds pGetVisClip = (fn_GdipGetVisibleClipBounds)gp("GdipGetVisibleClipBounds");
    fn_GdipGetVisibleClipBoundsI pGetVisClipI = (fn_GdipGetVisibleClipBoundsI)gp("GdipGetVisibleClipBoundsI");

    void *bmp = NULL, *gfx = NULL, *mat = NULL, *rgn = NULL;
    GpStatus st;
    CHECK(pCreateBmp(64, 64, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == Ok, "bmp");
    CHECK(pGetGfx(bmp, &gfx) == Ok, "gfx");
    CHECK(pCreateMat(&mat) == Ok, "mat");
    GpRectF r1 = { 1, 2, 10, 12 }, r2 = { 20, 20, 10, 10 };
    CHECK(pCreateRgn(&r1, &rgn) == Ok, "rgn");
    CHECK(pCombineRgn(rgn, &r2, 2 /* Union */) == Ok, "combine");

    UINT rsz = 0, scnt = 0;
    CHECK(pGetDataSz(rgn, &rsz) == Ok && rsz >= 40, "GetRegionDataSize=%u", rsz);
    CHECK(pGetScansCnt(rgn, &scnt, mat) == Ok && scnt >= 2, "GetRegionScansCount=%u", scnt);

    BYTE *bads[2] = { g_na_bad, g_ro_bad };
    const char *names[2] = { "NA", "RO" };
    for (int bi = 0; bi < 2; bi++) {
        BYTE *bad = bads[bi];

        /* GdipGetRegionData: straddling buf at 8B and rsz-4, plus valid buf + unwritable needed */
        size_t offs[2] = { 8, rsz - 4 };
        for (int oi = 0; oi < 2; oi++) {
            UINT needed = 0x77777777u;
            fill_guard(bad, offs[oi], (BYTE)(0x31 + oi));
            CALL_NO_AV(pGetData(rgn, bad - offs[oi], rsz, &needed), st, "GdipGetRegionData");
            CHECK(st == InvalidParameter, "GdipGetRegionData(%s,%u) = %d", names[bi], (unsigned)offs[oi], st);
            CHECK(needed == 0x77777777u, "GdipGetRegionData(%s) clobbered needed", names[bi]);
            check_guard(bad, offs[oi], (BYTE)(0x31 + oi), "GdipGetRegionData");
        }
        BYTE valid_buf[128];
        fill_buf(valid_buf, rsz, 0x33);
        CALL_NO_AV(pGetData(rgn, valid_buf, rsz, (UINT *)bad), st, "GdipGetRegionData needed");
        CHECK(st == InvalidParameter, "GdipGetRegionData needed(%s) = %d", names[bi], st);
        check_buf(valid_buf, rsz, 0x33, "GdipGetRegionData valid_buf");

        /* GdipGetRegionBounds / BoundsI */
        fill_guard(bad, 8, 0x34);
        CALL_NO_AV(pGetRgnBounds(rgn, gfx, (GpRectF *)(bad - 8)), st, "GdipGetRegionBounds");
        CHECK(st == InvalidParameter, "GdipGetRegionBounds(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x34, "GdipGetRegionBounds");

        fill_guard(bad, 8, 0x35);
        CALL_NO_AV(pGetRgnBoundsI(rgn, gfx, (GpRect *)(bad - 8)), st, "GdipGetRegionBoundsI");
        CHECK(st == InvalidParameter, "GdipGetRegionBoundsI(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x35, "GdipGetRegionBoundsI");

        /* GdipGetRegionScans / ScansI: straddling out + valid out with unwritable n */
        INT n_sent = 0x55555555;
        fill_guard(bad, 20, 0x36);
        CALL_NO_AV(pGetScans(rgn, (GpRectF *)(bad - 20), &n_sent, mat), st, "GdipGetRegionScans");
        CHECK(st == InvalidParameter, "GdipGetRegionScans(%s) = %d", names[bi], st);
        CHECK(n_sent == 0x55555555, "GdipGetRegionScans(%s) clobbered n", names[bi]);
        check_guard(bad, 20, 0x36, "GdipGetRegionScans");

        fill_guard(bad, 20, 0x37);
        CALL_NO_AV(pGetScansI(rgn, (GpRect *)(bad - 20), &n_sent, mat), st, "GdipGetRegionScansI");
        CHECK(st == InvalidParameter, "GdipGetRegionScansI(%s) = %d", names[bi], st);
        CHECK(n_sent == 0x55555555, "GdipGetRegionScansI(%s) clobbered n", names[bi]);
        check_guard(bad, 20, 0x37, "GdipGetRegionScansI");

        GpRectF scans_buf[8];
        fill_buf(scans_buf, sizeof(scans_buf), 0x38);
        CALL_NO_AV(pGetScans(rgn, scans_buf, (INT *)bad, mat), st, "GdipGetRegionScans n");
        CHECK(st == InvalidParameter, "GdipGetRegionScans n(%s) = %d", names[bi], st);
        check_buf(scans_buf, sizeof(scans_buf), 0x38, "GdipGetRegionScans buf");

        /* GdipGetClipBounds / ClipBoundsI / VisibleClipBounds / VisibleClipBoundsI */
        fill_guard(bad, 8, 0x39);
        CALL_NO_AV(pGetClip(gfx, (GpRectF *)(bad - 8)), st, "GdipGetClipBounds");
        CHECK(st == InvalidParameter, "GdipGetClipBounds(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x39, "GdipGetClipBounds");

        fill_guard(bad, 8, 0x3A);
        CALL_NO_AV(pGetClipI(gfx, (GpRect *)(bad - 8)), st, "GdipGetClipBoundsI");
        CHECK(st == InvalidParameter, "GdipGetClipBoundsI(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x3A, "GdipGetClipBoundsI");

        fill_guard(bad, 8, 0x3B);
        CALL_NO_AV(pGetVisClip(gfx, (GpRectF *)(bad - 8)), st, "GdipGetVisibleClipBounds");
        CHECK(st == InvalidParameter, "GdipGetVisibleClipBounds(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x3B, "GdipGetVisibleClipBounds");

        fill_guard(bad, 8, 0x3C);
        CALL_NO_AV(pGetVisClipI(gfx, (GpRect *)(bad - 8)), st, "GdipGetVisibleClipBoundsI");
        CHECK(st == InvalidParameter, "GdipGetVisibleClipBoundsI(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x3C, "GdipGetVisibleClipBoundsI");

        /* GdipGetRegionHRgn: unwritable out */
        fill_guard(bad, 2, 0x3D);
        CALL_NO_AV(pGetHRgn(rgn, gfx, (HANDLE *)(bad - 2)), st, "GdipGetRegionHRgn");
        CHECK(st == InvalidParameter, "GdipGetRegionHRgn(%s) = %d", names[bi], st);
        check_guard(bad, 2, 0x3D, "GdipGetRegionHRgn");
    }

    /* Large (>64 KiB) region data streaming CRC round-trip + straddling check */
    void *big = NULL;
    GpRectF r0 = { 0, 0, 2, 2 };
    CHECK(pCreateRgn(&r0, &big) == Ok, "big rgn");
    for (int i = 1; i <= 3000; i++) {
        GpRectF ri = { (REAL)(i * 3), (REAL)(i % 17), 2, 2 };
        pCombineRgn(big, &ri, 2 /* Union */);
    }
    UINT big_sz = 0;
    CHECK(pGetDataSz(big, &big_sz) == Ok && big_sz > 65536, "big_sz=%u <= 65536", big_sz);
    /* Straddling 64 KiB boundary into NA */
    fill_guard(g_na_bad, 1024, 0x3E);
    CALL_NO_AV(pGetData(big, g_na_bad - 1024, big_sz, NULL), st, "GdipGetRegionData big straddle");
    CHECK(st == InvalidParameter, "GdipGetRegionData big straddle = %d", st);
    check_guard(g_na_bad, 1024, 0x3E, "GdipGetRegionData big straddle");
    /* Full round-trip + CRC check */
    BYTE *big_buf = (BYTE *)malloc(big_sz);
    CHECK(big_buf != NULL, "malloc big_buf");
    if (big_buf) {
        UINT got_sz = 0;
        CHECK(pGetData(big, big_buf, big_sz, &got_sz) == Ok && got_sz == big_sz, "big GetRegionData");
        void *big2 = NULL;
        CHECK(pCreateFromData(big_buf, (INT)big_sz, &big2) == Ok && big2 != NULL, "big CreateRegionRgnData");
        if (big2) {
            GpRectF b1 = {}, b2 = {};
            CHECK(pGetRgnBounds(big, gfx, &b1) == Ok && pGetRgnBounds(big2, gfx, &b2) == Ok, "big bounds");
            CHECK(b1.X == b2.X && b1.Y == b2.Y && b1.Width == b2.Width && b1.Height == b2.Height, "big roundtrip mismatch");
            pDelRgn(big2);
        }
        free(big_buf);
    }

    pDelRgn(big);
    pDelRgn(rgn);
    pDelMat(mat);
    pDelGfx(gfx);
    pDisposeImg(bmp);
}

static void test_gdiplus_path(void)
{
    fn_GdipCreatePath pCreatePath = (fn_GdipCreatePath)gp("GdipCreatePath");
    fn_GdipDeletePath pDelPath = (fn_GdipDeletePath)gp("GdipDeletePath");
    fn_GdipAddPathRectangle pAddRect = (fn_GdipAddPathRectangle)gp("GdipAddPathRectangle");
    fn_GdipSetPathMarker pSetMarker = (fn_GdipSetPathMarker)gp("GdipSetPathMarker");
    fn_GdipGetPathPoints pGetPts = (fn_GdipGetPathPoints)gp("GdipGetPathPoints");
    fn_GdipGetPathPointsI pGetPtsI = (fn_GdipGetPathPointsI)gp("GdipGetPathPointsI");
    fn_GdipGetPathTypes pGetTypes = (fn_GdipGetPathTypes)gp("GdipGetPathTypes");
    fn_GdipGetPathData pGetData = (fn_GdipGetPathData)gp("GdipGetPathData");
    fn_GdipGetPathLastPoint pGetLast = (fn_GdipGetPathLastPoint)gp("GdipGetPathLastPoint");
    fn_GdipGetPathWorldBounds pGetBounds = (fn_GdipGetPathWorldBounds)gp("GdipGetPathWorldBounds");
    fn_GdipGetPathWorldBoundsI pGetBoundsI = (fn_GdipGetPathWorldBoundsI)gp("GdipGetPathWorldBoundsI");
    fn_GdipCreatePathIter pCreateIter = (fn_GdipCreatePathIter)gp("GdipCreatePathIter");
    fn_GdipDeletePathIter pDelIter = (fn_GdipDeletePathIter)gp("GdipDeletePathIter");
    fn_GdipPathIterRewind pRewind = (fn_GdipPathIterRewind)gp("GdipPathIterRewind");
    fn_GdipPathIterNextSubpath pNextSub = (fn_GdipPathIterNextSubpath)gp("GdipPathIterNextSubpath");
    fn_GdipPathIterNextSubpathPath pNextSubPath = (fn_GdipPathIterNextSubpathPath)gp("GdipPathIterNextSubpathPath");
    fn_GdipPathIterNextPathType pNextType = (fn_GdipPathIterNextPathType)gp("GdipPathIterNextPathType");
    fn_GdipPathIterNextMarker pNextMark = (fn_GdipPathIterNextMarker)gp("GdipPathIterNextMarker");
    fn_GdipPathIterCopyData pCopyData = (fn_GdipPathIterCopyData)gp("GdipPathIterCopyData");
    fn_GdipPathIterEnumerate pEnum = (fn_GdipPathIterEnumerate)gp("GdipPathIterEnumerate");

    void *path = NULL, *iter = NULL;
    GpStatus st;
    CHECK(pCreatePath(0, &path) == Ok, "CreatePath");
    CHECK(pAddRect(path, 1, 2, 10, 20) == Ok, "AddRect1");
    CHECK(pSetMarker(path) == Ok, "SetMarker");
    CHECK(pAddRect(path, 30, 40, 15, 25) == Ok, "AddRect2");
    CHECK(pCreateIter(&iter, path) == Ok, "CreatePathIter"); /* 8 points */

    BYTE *bads[2] = { g_na_bad, g_ro_bad };
    const char *names[2] = { "NA", "RO" };
    for (int bi = 0; bi < 2; bi++) {
        BYTE *bad = bads[bi];

        /* GdipGetPathPoints / PointsI / Types */
        fill_guard(bad, 12, 0x41);
        CALL_NO_AV(pGetPts(path, (GpPointF *)(bad - 12), 8), st, "GdipGetPathPoints");
        CHECK(st == InvalidParameter, "GdipGetPathPoints(%s) = %d", names[bi], st);
        check_guard(bad, 12, 0x41, "GdipGetPathPoints");

        fill_guard(bad, 12, 0x42);
        CALL_NO_AV(pGetPtsI(path, (GpPoint *)(bad - 12), 8), st, "GdipGetPathPointsI");
        CHECK(st == InvalidParameter, "GdipGetPathPointsI(%s) = %d", names[bi], st);
        check_guard(bad, 12, 0x42, "GdipGetPathPointsI");

        fill_guard(bad, 4, 0x43);
        CALL_NO_AV(pGetTypes(path, bad - 4, 8), st, "GdipGetPathTypes");
        CHECK(st == InvalidParameter, "GdipGetPathTypes(%s) = %d", names[bi], st);
        check_guard(bad, 4, 0x43, "GdipGetPathTypes");

        /* GdipGetPathData: valid Points, straddling Types -> Points & Count untouched! */
        GpPointF valid_pts[8];
        fill_buf(valid_pts, sizeof(valid_pts), 0x44);
        fill_guard(bad, 4, 0x45);
        GpPathData_ pd = { 8, valid_pts, bad - 4 };
        CALL_NO_AV(pGetData(path, &pd), st, "GdipGetPathData types");
        CHECK(st == InvalidParameter, "GdipGetPathData(%s) = %d", names[bi], st);
        CHECK(pd.Count == 8, "GdipGetPathData(%s) clobbered Count", names[bi]);
        check_buf(valid_pts, sizeof(valid_pts), 0x44, "GdipGetPathData valid_pts");
        check_guard(bad, 4, 0x45, "GdipGetPathData types");

        /* GdipGetPathData: straddling struct d itself */
        fill_guard(bad, 4, 0x46);
        CALL_NO_AV(pGetData(path, (GpPathData_ *)(bad - 4)), st, "GdipGetPathData struct");
        CHECK(st == InvalidParameter, "GdipGetPathData struct(%s) = %d", names[bi], st);
        check_guard(bad, 4, 0x46, "GdipGetPathData struct");

        /* GdipGetPathLastPoint / WorldBounds / WorldBoundsI */
        fill_guard(bad, 4, 0x47);
        CALL_NO_AV(pGetLast(path, (GpPointF *)(bad - 4)), st, "GdipGetPathLastPoint");
        CHECK(st == InvalidParameter, "GdipGetPathLastPoint(%s) = %d", names[bi], st);
        check_guard(bad, 4, 0x47, "GdipGetPathLastPoint");

        fill_guard(bad, 8, 0x48);
        CALL_NO_AV(pGetBounds(path, (GpRectF *)(bad - 8), NULL, NULL), st, "GdipGetPathWorldBounds");
        CHECK(st == InvalidParameter, "GdipGetPathWorldBounds(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x48, "GdipGetPathWorldBounds");

        fill_guard(bad, 8, 0x49);
        CALL_NO_AV(pGetBoundsI(path, (GpRect *)(bad - 8), NULL, NULL), st, "GdipGetPathWorldBoundsI");
        CHECK(st == InvalidParameter, "GdipGetPathWorldBoundsI(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x49, "GdipGetPathWorldBoundsI");

        /* GdipPathIterCopyData: straddling pts, valid pts + straddling types, valid both + unwritable res */
        BYTE valid_types[8];
        INT res_sent = 0x33333333;
        fill_guard(bad, 12, 0x4A);
        fill_buf(valid_types, sizeof(valid_types), 0x4B);
        CALL_NO_AV(pCopyData(iter, &res_sent, (GpPointF *)(bad - 12), valid_types, 0, 7), st, "CopyData pts");
        CHECK(st == InvalidParameter, "CopyData pts(%s) = %d", names[bi], st);
        CHECK(res_sent == 0x33333333, "CopyData pts clobbered res");
        check_guard(bad, 12, 0x4A, "CopyData pts");
        check_buf(valid_types, sizeof(valid_types), 0x4B, "CopyData valid_types");

        fill_buf(valid_pts, sizeof(valid_pts), 0x4C);
        fill_guard(bad, 3, 0x4D);
        CALL_NO_AV(pCopyData(iter, &res_sent, valid_pts, bad - 3, 0, 7), st, "CopyData types");
        CHECK(st == InvalidParameter, "CopyData types(%s) = %d", names[bi], st);
        CHECK(res_sent == 0x33333333, "CopyData types clobbered res");
        check_buf(valid_pts, sizeof(valid_pts), 0x4C, "CopyData valid_pts");
        check_guard(bad, 3, 0x4D, "CopyData types");

        fill_buf(valid_pts, sizeof(valid_pts), 0x4E);
        fill_buf(valid_types, sizeof(valid_types), 0x4F);
        CALL_NO_AV(pCopyData(iter, (INT *)bad, valid_pts, valid_types, 0, 7), st, "CopyData res");
        CHECK(st == InvalidParameter, "CopyData res(%s) = %d", names[bi], st);
        check_buf(valid_pts, sizeof(valid_pts), 0x4E, "CopyData res valid_pts");
        check_buf(valid_types, sizeof(valid_types), 0x4F, "CopyData res valid_types");

        /* GdipPathIterEnumerate: valid pts + straddling types */
        fill_buf(valid_pts, sizeof(valid_pts), 0x50);
        fill_guard(bad, 3, 0x51);
        CALL_NO_AV(pEnum(iter, &res_sent, valid_pts, bad - 3, 8), st, "Enumerate types");
        CHECK(st == InvalidParameter, "Enumerate types(%s) = %d", names[bi], st);
        check_buf(valid_pts, sizeof(valid_pts), 0x50, "Enumerate valid_pts");
        check_guard(bad, 3, 0x51, "Enumerate types");

        /* GdipPathIterNextSubpath / NextSubpathPath / NextPathType / NextMarker: no clobber + no state advance */
        pRewind(iter);
        INT r0 = 0x1111, s0 = 0x2222, e0 = 0x3333;
        CALL_NO_AV(pNextSub(iter, &r0, &s0, &e0, (BOOL *)bad), st, "NextSubpath closed");
        CHECK(st == InvalidParameter, "NextSubpath(%s) = %d", names[bi], st);
        CHECK(r0 == 0x1111 && s0 == 0x2222 && e0 == 0x3333, "NextSubpath(%s) clobbered outs", names[bi]);
        /* Verify iterator did NOT advance: first subpath is still 0..3 */
        BOOL cl = FALSE;
        CHECK(pNextSub(iter, &r0, &s0, &e0, &cl) == Ok && s0 == 0 && e0 == 3 && r0 == 4,
              "NextSubpath(%s) advanced state on failure (s=%d e=%d r=%d)", names[bi], s0, e0, r0);

        BYTE pt_sent = 0xAA;
        r0 = 0x1111; s0 = 0x2222;
        CALL_NO_AV(pNextType(iter, &r0, &pt_sent, &s0, (INT *)bad), st, "NextPathType end");
        CHECK(st == InvalidParameter, "NextPathType(%s) = %d", names[bi], st);
        CHECK(r0 == 0x1111 && pt_sent == 0xAA && s0 == 0x2222, "NextPathType(%s) clobbered outs", names[bi]);

        r0 = 0x1111; s0 = 0x2222;
        CALL_NO_AV(pNextMark(iter, &r0, &s0, (INT *)bad), st, "NextMarker end");
        CHECK(st == InvalidParameter, "NextMarker(%s) = %d", names[bi], st);
        CHECK(r0 == 0x1111 && s0 == 0x2222, "NextMarker(%s) clobbered outs", names[bi]);
        /* Verify marker iterator did NOT advance */
        CHECK(pNextMark(iter, &r0, &s0, &e0) == Ok && s0 == 0 && e0 == 3,
              "NextMarker(%s) advanced state (s=%d e=%d)", names[bi], s0, e0);

        pRewind(iter);
        r0 = 0x1111;
        CALL_NO_AV(pNextSubPath(iter, &r0, NULL, (BOOL *)bad), st, "NextSubpathPath closed");
        CHECK(st == InvalidParameter && r0 == 0x1111, "NextSubpathPath(%s) st=%d r0=%d", names[bi], st, r0);
    }

    pDelIter(iter);
    pDelPath(path);
}

static void test_gdiplus_draw(void)
{
    fn_GdipCreateBitmapFromScan0 pCreateBmp = (fn_GdipCreateBitmapFromScan0)gp("GdipCreateBitmapFromScan0");
    fn_GdipDisposeImage pDisposeImg = (fn_GdipDisposeImage)gp("GdipDisposeImage");
    fn_GdipGetImageGraphicsContext pGetGfx = (fn_GdipGetImageGraphicsContext)gp("GdipGetImageGraphicsContext");
    fn_GdipDeleteGraphics pDelGfx = (fn_GdipDeleteGraphics)gp("GdipDeleteGraphics");
    fn_GdipGetRenderingOrigin pGetOrigin = (fn_GdipGetRenderingOrigin)gp("GdipGetRenderingOrigin");
    fn_GdipCreateMatrix2 pCreateMat2 = (fn_GdipCreateMatrix2)gp("GdipCreateMatrix2");
    fn_GdipDeleteMatrix pDelMat = (fn_GdipDeleteMatrix)gp("GdipDeleteMatrix");
    fn_GdipGetMatrixElements pGetMat = (fn_GdipGetMatrixElements)gp("GdipGetMatrixElements");
    fn_GdipCreateLineBrushFromRect pCreateLine = (fn_GdipCreateLineBrushFromRect)gp("GdipCreateLineBrushFromRect");
    fn_GdipDeleteBrush pDelBrush = (fn_GdipDeleteBrush)gp("GdipDeleteBrush");
    fn_GdipGetLineColors pGetLineColors = (fn_GdipGetLineColors)gp("GdipGetLineColors");
    fn_GdipCreatePen1 pCreatePen = (fn_GdipCreatePen1)gp("GdipCreatePen1");
    fn_GdipDeletePen pDelPen = (fn_GdipDeletePen)gp("GdipDeletePen");
    fn_GdipSetPenDashArray pSetDash = (fn_GdipSetPenDashArray)gp("GdipSetPenDashArray");
    fn_GdipGetPenDashArray pGetDash = (fn_GdipGetPenDashArray)gp("GdipGetPenDashArray");
    fn_GdipCreatePath pCreatePath = (fn_GdipCreatePath)gp("GdipCreatePath");
    fn_GdipDeletePath pDelPath = (fn_GdipDeletePath)gp("GdipDeletePath");
    fn_GdipAddPathRectangle pAddRect = (fn_GdipAddPathRectangle)gp("GdipAddPathRectangle");
    fn_GdipCreateCustomLineCap pCreateCap = (fn_GdipCreateCustomLineCap)gp("GdipCreateCustomLineCap");
    fn_GdipDeleteCustomLineCap pDelCap = (fn_GdipDeleteCustomLineCap)gp("GdipDeleteCustomLineCap");
    fn_GdipGetCustomLineCapStrokeCaps pGetStrokeCaps = (fn_GdipGetCustomLineCapStrokeCaps)gp("GdipGetCustomLineCapStrokeCaps");
    fn_GdipGetGenericFontFamilySansSerif pGetSans = (fn_GdipGetGenericFontFamilySansSerif)gp("GdipGetGenericFontFamilySansSerif");
    fn_GdipDeleteFontFamily pDelFam = (fn_GdipDeleteFontFamily)gp("GdipDeleteFontFamily");
    fn_GdipGetFamilyName pGetFamName = (fn_GdipGetFamilyName)gp("GdipGetFamilyName");
    fn_GdipCreateFont pCreateFont = (fn_GdipCreateFont)gp("GdipCreateFont");
    fn_GdipDeleteFont pDelFont = (fn_GdipDeleteFont)gp("GdipDeleteFont");
    fn_GdipGetLogFontW pGetLogFontW = (fn_GdipGetLogFontW)gp("GdipGetLogFontW");

    void *bmp = NULL, *gfx = NULL, *mat = NULL, *brush = NULL, *pen = NULL, *path = NULL, *cap = NULL, *fam = NULL, *font = NULL;
    GpStatus st;
    CHECK(pCreateBmp(32, 32, 0, 0x26200A, NULL, &bmp) == Ok, "bmp");
    CHECK(pGetGfx(bmp, &gfx) == Ok, "gfx");
    CHECK(pCreateMat2(2, 0, 0, 3, 4, 5, &mat) == Ok, "mat");
    GpRectF lrc = { 0, 0, 10, 10 };
    CHECK(pCreateLine(&lrc, 0xFFFF0000u, 0xFF0000FFu, 0, 0, &brush) == Ok, "linebrush");
    CHECK(pCreatePen(0xFF00FF00u, 2.0f, 0, &pen) == Ok, "pen");
    REAL dashes[4] = { 3.0f, 1.0f, 2.0f, 1.0f };
    CHECK(pSetDash(pen, dashes, 4) == Ok, "setdash");
    CHECK(pCreatePath(0, &path) == Ok && pAddRect(path, -1, -1, 2, 2) == Ok, "cap path");
    CHECK(pCreateCap(NULL, path, 0, 0, &cap) == Ok, "cap");
    CHECK(pGetSans(&fam) == Ok, "fam");
    CHECK(pCreateFont(fam, 12.0f, 1, 3 /* UnitPoint */, &font) == Ok, "font");

    /* Win11: GdipGetFamilyName with NULL name returns Ok */
    CHECK(pGetFamName(fam, NULL, 0) == Ok, "GdipGetFamilyName(NULL) must return Ok");

    BYTE *bads[2] = { g_na_bad, g_ro_bad };
    const char *names[2] = { "NA", "RO" };
    for (int bi = 0; bi < 2; bi++) {
        BYTE *bad = bads[bi];

        /* GdipGetRenderingOrigin */
        INT x_sent = 0x61616161;
        CALL_NO_AV(pGetOrigin(gfx, &x_sent, (INT *)bad), st, "GdipGetRenderingOrigin");
        CHECK(st == InvalidParameter && x_sent == 0x61616161, "GdipGetRenderingOrigin(%s) st=%d x=0x%x", names[bi], st, x_sent);

        /* GdipGetMatrixElements (24 bytes) */
        fill_guard(bad, 12, 0x61);
        CALL_NO_AV(pGetMat(mat, (REAL *)(bad - 12)), st, "GdipGetMatrixElements");
        CHECK(st == InvalidParameter, "GdipGetMatrixElements(%s) = %d", names[bi], st);
        check_guard(bad, 12, 0x61, "GdipGetMatrixElements");

        /* GdipGetLineColors (8 bytes) */
        fill_guard(bad, 4, 0x62);
        CALL_NO_AV(pGetLineColors(brush, (ARGB *)(bad - 4)), st, "GdipGetLineColors");
        CHECK(st == InvalidParameter, "GdipGetLineColors(%s) = %d", names[bi], st);
        check_guard(bad, 4, 0x62, "GdipGetLineColors");

        /* GdipGetPenDashArray (16 bytes) */
        fill_guard(bad, 8, 0x63);
        CALL_NO_AV(pGetDash(pen, (REAL *)(bad - 8), 4), st, "GdipGetPenDashArray");
        CHECK(st == InvalidParameter, "GdipGetPenDashArray(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x63, "GdipGetPenDashArray");

        /* GdipGetCustomLineCapStrokeCaps */
        INT sc_sent = 0x64646464;
        CALL_NO_AV(pGetStrokeCaps(cap, &sc_sent, (INT *)bad), st, "GdipGetCustomLineCapStrokeCaps");
        CHECK(st == InvalidParameter && sc_sent == 0x64646464, "StrokeCaps(%s) st=%d", names[bi], st);

        /* GdipGetFamilyName (64 bytes) */
        fill_guard(bad, 16, 0x65);
        CALL_NO_AV(pGetFamName(fam, (WCHAR *)(bad - 16), 0), st, "GdipGetFamilyName");
        CHECK(st == InvalidParameter, "GdipGetFamilyName(%s) = %d", names[bi], st);
        check_guard(bad, 16, 0x65, "GdipGetFamilyName");

        /* GdipGetLogFontW (92 bytes) */
        fill_guard(bad, 32, 0x66);
        CALL_NO_AV(pGetLogFontW(font, gfx, (LOGFONTW *)(bad - 32)), st, "GdipGetLogFontW");
        CHECK(st == InvalidParameter, "GdipGetLogFontW(%s) = %d", names[bi], st);
        check_guard(bad, 32, 0x66, "GdipGetLogFontW");
    }

    pDelFont(font);
    pDelFam(fam);
    pDelCap(cap);
    pDelPath(path);
    pDelPen(pen);
    pDelBrush(brush);
    pDelMat(mat);
    pDelGfx(gfx);
    pDisposeImg(bmp);
}

static void test_gdiplus_text(void)
{
    fn_GdipCreateBitmapFromScan0 pCreateBmp = (fn_GdipCreateBitmapFromScan0)gp("GdipCreateBitmapFromScan0");
    fn_GdipDisposeImage pDisposeImg = (fn_GdipDisposeImage)gp("GdipDisposeImage");
    fn_GdipGetImageGraphicsContext pGetGfx = (fn_GdipGetImageGraphicsContext)gp("GdipGetImageGraphicsContext");
    fn_GdipDeleteGraphics pDelGfx = (fn_GdipDeleteGraphics)gp("GdipDeleteGraphics");
    fn_GdipGetGenericFontFamilySansSerif pGetSans = (fn_GdipGetGenericFontFamilySansSerif)gp("GdipGetGenericFontFamilySansSerif");
    fn_GdipDeleteFontFamily pDelFam = (fn_GdipDeleteFontFamily)gp("GdipDeleteFontFamily");
    fn_GdipCreateFont pCreateFont = (fn_GdipCreateFont)gp("GdipCreateFont");
    fn_GdipDeleteFont pDelFont = (fn_GdipDeleteFont)gp("GdipDeleteFont");
    fn_GdipGetLogFontA pGetLogFontA = (fn_GdipGetLogFontA)gp("GdipGetLogFontA");
    fn_GdipCreateStringFormat pCreateFmt = (fn_GdipCreateStringFormat)gp("GdipCreateStringFormat");
    fn_GdipDeleteStringFormat pDelFmt = (fn_GdipDeleteStringFormat)gp("GdipDeleteStringFormat");
    fn_GdipSetStringFormatDigitSubstitution pSetDigit = (fn_GdipSetStringFormatDigitSubstitution)gp("GdipSetStringFormatDigitSubstitution");
    fn_GdipGetStringFormatDigitSubstitution pGetDigit = (fn_GdipGetStringFormatDigitSubstitution)gp("GdipGetStringFormatDigitSubstitution");
    fn_GdipSetStringFormatTabStops pSetTabs = (fn_GdipSetStringFormatTabStops)gp("GdipSetStringFormatTabStops");
    fn_GdipGetStringFormatTabStops pGetTabs = (fn_GdipGetStringFormatTabStops)gp("GdipGetStringFormatTabStops");
    fn_GdipMeasureDriverString pMeasDrv = (fn_GdipMeasureDriverString)gp("GdipMeasureDriverString");

    void *bmp = NULL, *gfx = NULL, *fam = NULL, *font = NULL, *fmt = NULL;
    GpStatus st;
    CHECK(pCreateBmp(32, 32, 0, 0x26200A, NULL, &bmp) == Ok, "bmp");
    CHECK(pGetGfx(bmp, &gfx) == Ok, "gfx");
    CHECK(pGetSans(&fam) == Ok, "fam");
    CHECK(pCreateFont(fam, 14.0f, 0, 3, &font) == Ok, "font");
    CHECK(pCreateFmt(0, 0, &fmt) == Ok, "fmt");
    CHECK(pSetDigit(fmt, 0x0409, 2) == Ok, "setdigit");
    REAL tabs_in[3] = { 10.0f, 20.0f, 30.0f };
    CHECK(pSetTabs(fmt, 5.0f, 3, tabs_in) == Ok, "settabs");

    BYTE *bads[2] = { g_na_bad, g_ro_bad };
    const char *names[2] = { "NA", "RO" };
    for (int bi = 0; bi < 2; bi++) {
        BYTE *bad = bads[bi];

        /* GdipGetLogFontA (60 bytes): straddling at 16B and 40B */
        size_t lfoffs[2] = { 16, 40 };
        for (int oi = 0; oi < 2; oi++) {
            fill_guard(bad, lfoffs[oi], (BYTE)(0x71 + oi));
            CALL_NO_AV(pGetLogFontA(font, gfx, (LOGFONTA *)(bad - lfoffs[oi])), st, "GdipGetLogFontA");
            CHECK(st == InvalidParameter, "GdipGetLogFontA(%s,%u) = %d", names[bi], (unsigned)lfoffs[oi], st);
            check_guard(bad, lfoffs[oi], (BYTE)(0x71 + oi), "GdipGetLogFontA");
        }

        /* GdipGetStringFormatDigitSubstitution: valid lang, unwritable sub */
        WORD lang_sent = 0xBEEFu;
        CALL_NO_AV(pGetDigit(fmt, &lang_sent, (INT *)bad), st, "DigitSub sub");
        CHECK(st == InvalidParameter && lang_sent == 0xBEEFu, "DigitSub(%s) st=%d lang=0x%x", names[bi], st, lang_sent);

        /* GdipGetStringFormatTabStops:
         *  (a) straddling inside copied tabs (8B of 12B)
         *  (b) straddling inside zero-fill tail (16B of 24B)
         *  (c) valid tabs, unwritable first -> tabs untouched
         *  (d) huge count overflow (0x40000001 * 4 overflows 32-bit size_t!)
         */
        REAL first_sent;
        fill_buf(&first_sent, sizeof(first_sent), 0x73);
        fill_guard(bad, 8, 0x74);
        CALL_NO_AV(pGetTabs(fmt, 3, &first_sent, (REAL *)(bad - 8)), st, "TabStops copy straddle");
        CHECK(st == InvalidParameter, "TabStops copy(%s) = %d", names[bi], st);
        check_buf(&first_sent, sizeof(first_sent), 0x73, "TabStops copy first");
        check_guard(bad, 8, 0x74, "TabStops copy");

        fill_guard(bad, 16, 0x75);
        CALL_NO_AV(pGetTabs(fmt, 6, &first_sent, (REAL *)(bad - 16)), st, "TabStops tail straddle");
        CHECK(st == InvalidParameter, "TabStops tail(%s) = %d", names[bi], st);
        check_buf(&first_sent, sizeof(first_sent), 0x73, "TabStops tail first");
        check_guard(bad, 16, 0x75, "TabStops tail");

        REAL tabs_sent[6];
        fill_buf(tabs_sent, sizeof(tabs_sent), 0x76);
        CALL_NO_AV(pGetTabs(fmt, 6, (REAL *)bad, tabs_sent), st, "TabStops bad first");
        CHECK(st == InvalidParameter, "TabStops bad first(%s) = %d", names[bi], st);
        check_buf(tabs_sent, sizeof(tabs_sent), 0x76, "TabStops bad first tabs");

        fill_guard(bad, 16, 0x77);
        CALL_NO_AV(pGetTabs(fmt, 0x40000001, &first_sent, (REAL *)(bad - 16)), st, "TabStops ovf");
        CHECK(st == InvalidParameter, "TabStops ovf(%s) = %d", names[bi], st);
        check_guard(bad, 16, 0x77, "TabStops ovf");

        /* GdipMeasureDriverString (16B GpRectF) */
        WORD text[2] = { 'A', 'B' };
        GpPointF pos[2] = { { 0, 10 }, { 10, 10 } };
        fill_guard(bad, 8, 0x78);
        CALL_NO_AV(pMeasDrv(gfx, text, 2, font, pos, 1 /* CmapLookup */, NULL, (GpRectF *)(bad - 8)), st, "MeasureDriverString");
        CHECK(st == InvalidParameter, "MeasureDriverString(%s) = %d", names[bi], st);
        check_guard(bad, 8, 0x78, "MeasureDriverString");
    }

    /* Positive sanity checks for LogFontA and TabStops */
    LOGFONTA lfa = {};
    CHECK(pGetLogFontA(font, gfx, &lfa) == Ok && lfa.lfFaceName[0] != 0, "positive GetLogFontA");
    REAL f_out = 0, t_out[5] = { 9, 9, 9, 9, 9 };
    CHECK(pGetTabs(fmt, 5, &f_out, t_out) == Ok && f_out == 5.0f &&
          t_out[0] == 10.0f && t_out[2] == 30.0f && t_out[3] == 0.0f && t_out[4] == 0.0f,
          "positive GetStringFormatTabStops");

    pDelFmt(fmt);
    pDelFont(font);
    pDelFam(fam);
    pDelGfx(gfx);
    pDisposeImg(bmp);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");

    g_na_base = (BYTE *)VirtualAlloc(NULL, 128 * 1024, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_ro_base = (BYTE *)VirtualAlloc(NULL, 128 * 1024, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_na_base && g_ro_base, "VirtualAlloc failed");
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_na_base + 65536, 65536, PAGE_NOACCESS, &oldp), "VirtualProtect NA");
    CHECK(VirtualProtect(g_ro_base + 65536, 65536, PAGE_READONLY, &oldp), "VirtualProtect RO");
    g_na_bad = g_na_base + 65536;
    g_ro_bad = g_ro_base + 65536;

    g_gdip = LoadLibraryA("gdiplus.dll");
    CHECK(g_gdip != NULL, "LoadLibraryA(gdiplus.dll) failed");
    if (!g_gdip) return 1;

    fn_GdiplusStartup pStartup = (fn_GdiplusStartup)gp("GdiplusStartup");
    fn_GdiplusShutdown pShutdown = (fn_GdiplusShutdown)gp("GdiplusShutdown");
    StartupInput_ si = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok = 0;
    CHECK(pStartup(&tok, &si, NULL) == Ok, "GdiplusStartup failed");

    test_gdiplus_core();
    test_gdiplus_region();
    test_gdiplus_path();
    test_gdiplus_draw();
    test_gdiplus_text();

    pShutdown(tok);
    VirtualFree(g_na_base, 0, MEM_RELEASE);
    VirtualFree(g_ro_base, 0, MEM_RELEASE);
    RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        printf("TEST_SIB_PARTIAL_GDIP_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_SIB_PARTIAL_GDIP_1440 OK\n");
    return 0;
}
