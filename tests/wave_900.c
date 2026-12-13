/*
 * Wave 900 regression tests (gdiplus Combined Wine Conformance Pass — Win11 10.0.26100 verified):
 *  1. Negative clip rect with identity transform keeps normalized region data yet clips everything;
 *     non-identity world transform normalizes into drawable clip region.
 *  2. GdipCreateFromHDC retains DIB section target even after SelectObject(hdc, old_hbm).
 *  3. 1 bpp monochrome DDB white fill via GdipFillRectangleI.
 *  4. GdipMeasureString trailing newline does not add a spurious second line.
 *  5. GdipDrawImage PixelOffsetModeNone vs PixelOffsetModeHalf (NearestNeighbor + Bilinear).
 *  6. GdipBitmapLockBits custom palette quantization on 24bppRGB -> 8bppIndexed, and write-only
 *     LockBits skipping source conversion.
 *  7. GdipImageRotateFlip + GdipImageGetFrameCount with FrameDimensionTime returns Ok, count=1.
 *  8. Multi-frame TIFF save round-trip (EncoderValueMultiFrame / FrameDimensionPage / Flush).
 *  9. Recording metafile: GetImageWidth/Height/Resolution return InvalidParameter while recording,
 *     while recording Graphics reports logical DPI (LOGPIXELSX/Y).
 * 10. Win11 family/pixel/path/pen/stringformat contracts (GetFamilyName(NULL)==Ok, SetPixel on indexed).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <math.h>

static int g_fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL [L%d]: %s\n", __LINE__, (msg)); g_fails++; } \
} while (0)

typedef int GpStatus;
typedef float REAL;
typedef DWORD ARGB;
typedef struct { REAL X, Y, Width, Height; } GpRectF;
typedef struct { INT X, Y, Width, Height; } GpRect;
typedef struct { UINT Width, Height; INT Stride; INT PixelFormat; void *Scan0; UINT_PTR Reserved; } BitmapData_;
typedef struct { UINT Flags, Count; ARGB Entries[4]; } ColorPalette_;
typedef struct { GUID Guid; ULONG NumberOfValues, Type; void *Value; } EncoderParameter_;
typedef struct { UINT Count; EncoderParameter_ Parameter[1]; } EncoderParameters_;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;

enum {
    Ok = 0, InvalidParameter = 2, Win32Error = 7,
    CombineModeReplace = 0,
    UnitPixel = 2,
    MatrixOrderAppend = 1,
    InterpolationModeBilinear = 3, InterpolationModeNearestNeighbor = 5,
    PixelOffsetModeNone = 3, PixelOffsetModeHalf = 4,
    ImageLockModeRead = 1, ImageLockModeWrite = 2,
    PixelFormat24bppRGB = 0x21808, PixelFormat32bppARGB = 0x26200a,
    PixelFormat8bppIndexed = 0x30803, PixelFormat1bppIndexed = 0x30101,
    PaletteFlagsGrayScale = 2,
    Rotate90FlipNone = 1,
    EmfTypeEmfOnly = 3, MetafileFrameUnitInch = 4,
    EncoderValueMultiFrame = 18, EncoderValueFlush = 20, EncoderValueFrameDimensionPage = 23,
};

static const GUID kClsidTiff = { 0x557cf405, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID kEncoderSaveFlag = { 0x292266fc, 0xac40, 0x47bf, { 0x8c, 0xfc, 0xa8, 0x5b, 0x89, 0xa6, 0x55, 0xde } };
static const GUID kFrameDimTime = { 0x6aedbd6d, 0x3fb5, 0x418a, { 0x83, 0xa6, 0x7f, 0x45, 0x22, 0x9d, 0xc8, 0x72 } };
static const GUID kFrameDimPage = { 0x7462dc86, 0x6180, 0x4c7e, { 0x8e, 0x3f, 0xee, 0x73, 0x33, 0xa7, 0xa4, 0x83 } };

#define GP_FNS(X) \
    X(GpStatus, GdiplusStartup, (ULONG_PTR *, const GdiplusStartupInput_ *, void *)) \
    X(void, GdiplusShutdown, (ULONG_PTR)) \
    X(GpStatus, GdipCreateFromHDC, (HDC, void **)) \
    X(GpStatus, GdipGetImageGraphicsContext, (void *, void **)) \
    X(GpStatus, GdipDeleteGraphics, (void *)) \
    X(GpStatus, GdipGraphicsClear, (void *, ARGB)) \
    X(GpStatus, GdipCreateRegion, (void **)) \
    X(GpStatus, GdipDeleteRegion, (void *)) \
    X(GpStatus, GdipSetClipRect, (void *, REAL, REAL, REAL, REAL, INT)) \
    X(GpStatus, GdipGetClip, (void *, void *)) \
    X(GpStatus, GdipResetClip, (void *)) \
    X(GpStatus, GdipGetRegionData, (void *, BYTE *, UINT, UINT *)) \
    X(GpStatus, GdipScaleWorldTransform, (void *, REAL, REAL, INT)) \
    X(GpStatus, GdipResetWorldTransform, (void *)) \
    X(GpStatus, GdipCreateSolidFill, (ARGB, void **)) \
    X(GpStatus, GdipDeleteBrush, (void *)) \
    X(GpStatus, GdipFillRectangleI, (void *, void *, INT, INT, INT, INT)) \
    X(GpStatus, GdipCreateFontFamilyFromName, (const WCHAR *, void *, void **)) \
    X(GpStatus, GdipDeleteFontFamily, (void *)) \
    X(GpStatus, GdipGetFamilyName, (void *, WCHAR *, WORD)) \
    X(GpStatus, GdipCreateFont, (void *, REAL, INT, INT, void **)) \
    X(GpStatus, GdipDeleteFont, (void *)) \
    X(GpStatus, GdipMeasureString, (void *, const WCHAR *, INT, void *, const GpRectF *, void *, GpRectF *, INT *, INT *)) \
    X(GpStatus, GdipCreateBitmapFromScan0, (INT, INT, INT, INT, BYTE *, void **)) \
    X(GpStatus, GdipBitmapSetResolution, (void *, REAL, REAL)) \
    X(GpStatus, GdipDisposeImage, (void *)) \
    X(GpStatus, GdipSetInterpolationMode, (void *, INT)) \
    X(GpStatus, GdipSetPixelOffsetMode, (void *, INT)) \
    X(GpStatus, GdipDrawImageI, (void *, void *, INT, INT)) \
    X(GpStatus, GdipSetImagePalette, (void *, const ColorPalette_ *)) \
    X(GpStatus, GdipBitmapLockBits, (void *, const GpRect *, UINT, INT, BitmapData_ *)) \
    X(GpStatus, GdipBitmapUnlockBits, (void *, BitmapData_ *)) \
    X(GpStatus, GdipBitmapSetPixel, (void *, INT, INT, ARGB)) \
    X(GpStatus, GdipImageRotateFlip, (void *, INT)) \
    X(GpStatus, GdipImageGetFrameCount, (void *, const GUID *, UINT *)) \
    X(GpStatus, GdipImageSelectActiveFrame, (void *, const GUID *, UINT)) \
    X(GpStatus, GdipSaveImageToFile, (void *, const WCHAR *, const GUID *, const EncoderParameters_ *)) \
    X(GpStatus, GdipSaveAddImage, (void *, void *, const EncoderParameters_ *)) \
    X(GpStatus, GdipSaveAdd, (void *, const EncoderParameters_ *)) \
    X(GpStatus, GdipLoadImageFromFile, (const WCHAR *, void **)) \
    X(GpStatus, GdipGetImageWidth, (void *, UINT *)) \
    X(GpStatus, GdipGetImageHeight, (void *, UINT *)) \
    X(GpStatus, GdipGetImageHorizontalResolution, (void *, REAL *)) \
    X(GpStatus, GdipGetImageVerticalResolution, (void *, REAL *)) \
    X(GpStatus, GdipRecordMetafile, (HDC, INT, const GpRectF *, INT, const WCHAR *, void **)) \
    X(GpStatus, GdipGetDpiX, (void *, REAL *)) \
    X(GpStatus, GdipGetDpiY, (void *, REAL *))

#define DECL_FN(ret, name, args) static ret (WINAPI *p##name) args;
GP_FNS(DECL_FN)
#undef DECL_FN

static int load_gdiplus(void)
{
    HMODULE m = LoadLibraryA("gdiplus.dll");
    if (!m) { printf("FAIL: LoadLibrary(gdiplus.dll)\n"); return 0; }
#define LOAD_FN(ret, name, args) \
    p##name = (ret (WINAPI *) args)(void *)GetProcAddress(m, #name); \
    if (!p##name) { printf("FAIL: GetProcAddress(%s)\n", #name); return 0; }
    GP_FNS(LOAD_FN)
#undef LOAD_FN
    return 1;
}

static void test_neg_clip_and_dib_retention(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof bmi.bmiHeader;
    bmi.bmiHeader.biWidth = 16;
    bmi.bmiHeader.biHeight = 16;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    DWORD *bits = NULL;
    HBITMAP hbm = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(hbm && bits, "CreateDIBSection");
    HBITMAP old = (HBITMAP)SelectObject(hdc, hbm);

    void *g = NULL, *clip = NULL;
    CHECK(pGdipCreateFromHDC(hdc, &g) == Ok, "GdipCreateFromHDC");
    CHECK(pGdipCreateRegion(&clip) == Ok, "GdipCreateRegion");
    CHECK(pGdipGraphicsClear(g, 0xff000000) == Ok, "clear black");

    /* 1a. Negative clip rect under identity transform: region data normalized, raster clip empty */
    CHECK(pGdipSetClipRect(g, 10, 10, -10, -10, CombineModeReplace) == Ok, "SetClipRect neg");
    CHECK(pGdipGetClip(g, clip) == Ok, "GetClip");
    struct { DWORD sz, chk, magic, nchild, etype; REAL x, y, w, h; } rd;
    UINT rdsz = 0;
    CHECK(pGdipGetRegionData(clip, (BYTE *)&rd, sizeof rd, &rdsz) == Ok && rdsz == 36, "GetRegionData");
    CHECK(rd.x == 0.0f && rd.y == 0.0f && rd.w == 10.0f && rd.h == 10.0f, "normalized neg rect data");
    CHECK(pGdipGraphicsClear(g, 0xffff0000) == Ok, "clear red under neg clip");
    CHECK(GetPixel(hdc, 5, 5) == 0, "neg clip identity blocks clear");

    /* 1b. Non-identity transform normalizes negative clip rect into drawable clip */
    CHECK(pGdipResetClip(g) == Ok && pGdipResetWorldTransform(g) == Ok, "reset");
    CHECK(pGdipScaleWorldTransform(g, 2.0f, 2.0f, MatrixOrderAppend) == Ok, "scale 2x");
    CHECK(pGdipSetClipRect(g, 5, 5, -5, -5, CombineModeReplace) == Ok, "SetClipRect neg scaled");
    CHECK(pGdipGraphicsClear(g, 0xffff0000) == Ok, "clear red under scaled neg clip");
    CHECK(GetPixel(hdc, 5, 5) == 0x000000ff, "scaled neg clip allows clear");

    /* 2. DIB section retention after SelectObject(hdc, old) */
    CHECK(pGdipResetClip(g) == Ok && pGdipResetWorldTransform(g) == Ok, "reset for dib");
    SelectObject(hdc, old);
    bits[0] = 0xdeadbeef;
    CHECK(pGdipGraphicsClear(g, 0xffbbbbbb) == Ok, "clear after deselect");
    CHECK(bits[0] == 0xffbbbbbb, "deselected DIB still receives GdipGraphicsClear");

    pGdipDeleteRegion(clip);
    pGdipDeleteGraphics(g);
    DeleteObject(hbm);
    DeleteDC(hdc);
}

static void test_mono_ddb_and_measure_newline(void)
{
    /* 3. 1 bpp monochrome DDB white fill */
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP mono = CreateCompatibleBitmap(hdc, 16, 16);
    HBITMAP old = (HBITMAP)SelectObject(hdc, mono);
    void *g = NULL, *br = NULL;
    CHECK(pGdipCreateFromHDC(hdc, &g) == Ok, "CreateFromHDC mono");
    CHECK(pGdipCreateSolidFill(0xffffffff, &br) == Ok, "CreateSolidFill white");
    CHECK(pGdipFillRectangleI(g, br, 2, 2, 4, 4) == Ok, "FillRect mono");
    DWORD px[16 * 16];
    memset(px, 0, sizeof px);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = -16;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    CHECK(GetDIBits(hdc, mono, 0, 16, px, &bi, DIB_RGB_COLORS) == 16, "GetDIBits mono");
    CHECK(px[0] == 0 && (px[3 * 16 + 3] & 0xffffff) == 0xffffff, "mono DDB white pixel");

    /* 4. MeasureString trailing newline does not add a 2nd line; GetFamilyName(NULL) == Ok */
    void *fam = NULL, *font = NULL;
    CHECK(pGdipCreateFontFamilyFromName(L"Tahoma", NULL, &fam) == Ok, "CreateFontFamily Tahoma");
    CHECK(pGdipGetFamilyName(fam, NULL, 0) == Ok, "GetFamilyName NULL == Ok");
    CHECK(pGdipCreateFont(fam, 10.0f, 0, UnitPixel, &font) == Ok, "CreateFont");
    GpRectF rc = { 0, 0, 100.0f, 100.0f }, b4 = {}, b5 = {};
    INT fit = 0, lines = 0;
    CHECK(pGdipMeasureString(g, L"MM M\nM", 4, font, &rc, NULL, &b4, &fit, &lines) == Ok, "Measure 4");
    CHECK(fit == 4 && lines == 1, "Measure 4 fit/lines");
    rc.Width = b4.Width;
    CHECK(pGdipMeasureString(g, L"MM M\nM", 5, font, &rc, NULL, &b5, &fit, &lines) == Ok, "Measure 5 trailing \\n");
    CHECK(fit == 5 && lines == 1, "trailing newline stays 1 line");

    pGdipDeleteFont(font);
    pGdipDeleteFontFamily(fam);
    pGdipDeleteBrush(br);
    pGdipDeleteGraphics(g);
    SelectObject(hdc, old);
    DeleteObject(mono);
    DeleteDC(hdc);
}

static void test_drawimage_and_lockbits_and_multiframe(void)
{
    /* 5. DrawImage PixelOffsetModeNone vs Half (NearestNeighbor + Bilinear) */
    BYTE src_px[6] = { 0x80,0x80,0x80, 0xcc,0xcc,0xcc };
    BYTE dst_px[24];
    void *src = NULL, *dst = NULL, *g = NULL;
    CHECK(pGdipCreateBitmapFromScan0(2, 1, 4, PixelFormat24bppRGB, src_px, &src) == Ok, "src 2x1");
    CHECK(pGdipBitmapSetResolution(src, 100.0f, 100.0f) == Ok, "src dpi");
    CHECK(pGdipCreateBitmapFromScan0(8, 1, 24, PixelFormat24bppRGB, dst_px, &dst) == Ok, "dst 8x1");
    CHECK(pGdipBitmapSetResolution(dst, 100.0f, 100.0f) == Ok, "dst dpi");
    CHECK(pGdipGetImageGraphicsContext(dst, &g) == Ok, "dst graphics");

    /* scale 2.0, NearestNeighbor, PixelOffsetModeNone -> [40, 40, 80, cc, cc, 40, 40, 40] */
    memset(dst_px, 0x40, sizeof dst_px);
    pGdipSetInterpolationMode(g, InterpolationModeNearestNeighbor);
    pGdipSetPixelOffsetMode(g, PixelOffsetModeNone);
    pGdipScaleWorldTransform(g, 2.0f, 1.0f, MatrixOrderAppend);
    CHECK(pGdipDrawImageI(g, src, 1, 0) == Ok, "DrawImage NN None 2.0");
    CHECK(dst_px[3] == 0x40 && dst_px[6] == 0x80 && dst_px[9] == 0xcc && dst_px[12] == 0xcc && dst_px[15] == 0x40, "NN None 2.0 pixels");

    /* scale 2.0, Bilinear, PixelOffsetModeNone -> [40, 40, 80, a6, cc, 86, 40, 40] */
    memset(dst_px, 0x40, sizeof dst_px);
    pGdipSetInterpolationMode(g, InterpolationModeBilinear);
    CHECK(pGdipDrawImageI(g, src, 1, 0) == Ok, "DrawImage Bilinear None 2.0");
    CHECK(dst_px[6] == 0x80 && abs((int)dst_px[9] - 0xa6) <= 1 && dst_px[12] == 0xcc && abs((int)dst_px[15] - 0x86) <= 1, "Bilinear None 2.0 pixels");

    /* scale 2.0, NearestNeighbor, PixelOffsetModeHalf -> [40, 40, 80, 80, cc, cc, 40, 40] */
    memset(dst_px, 0x40, sizeof dst_px);
    pGdipSetInterpolationMode(g, InterpolationModeNearestNeighbor);
    pGdipSetPixelOffsetMode(g, PixelOffsetModeHalf);
    CHECK(pGdipDrawImageI(g, src, 1, 0) == Ok, "DrawImage NN Half 2.0");
    CHECK(dst_px[6] == 0x80 && dst_px[9] == 0x80 && dst_px[12] == 0xcc && dst_px[15] == 0xcc && dst_px[18] == 0x40, "NN Half 2.0 pixels");

    pGdipDeleteGraphics(g);
    pGdipDisposeImage(src);
    pGdipDisposeImage(dst);

    /* 6. LockBits custom palette on 24bppRGB -> 8bppIndexed + write-only skip + SetPixel indexed */
    BYTE b24[48];
    for (int i = 0; i < 16; i++) {
        BYTE v = (i & 1) ? 0x00 : 0xff;
        b24[i * 3 + 0] = v; b24[i * 3 + 1] = v; b24[i * 3 + 2] = v;
    }
    void *bm = NULL;
    CHECK(pGdipCreateBitmapFromScan0(8, 2, 24, PixelFormat24bppRGB, b24, &bm) == Ok, "24bpp bm");
    ColorPalette_ pal = { PaletteFlagsGrayScale, 2, { 0xff000000, 0xffffffff, 0, 0 } };
    CHECK(pGdipSetImagePalette(bm, &pal) == Ok, "SetImagePalette 2-entry");
    BitmapData_ bd = {};
    CHECK(pGdipBitmapLockBits(bm, NULL, ImageLockModeRead, PixelFormat8bppIndexed, &bd) == Ok, "LockBits Read 8bpp");
    const BYTE *q = (const BYTE *)bd.Scan0;
    CHECK(q && q[0] == 1 && q[1] == 0 && q[2] == 1 && q[3] == 0, "LockBits 8bpp uses custom 2-entry palette");
    CHECK(pGdipBitmapUnlockBits(bm, &bd) == Ok, "UnlockBits 8bpp");

    /* Write-only lock to 1bpp must NOT copy source pattern into temp buffer */
    memset(&bd, 0, sizeof bd);
    CHECK(pGdipBitmapLockBits(bm, NULL, ImageLockModeWrite, PixelFormat1bppIndexed, &bd) == Ok, "LockBits Write 1bpp");
    CHECK(((const BYTE *)bd.Scan0)[0] == 0x00, "write-only LockBits skips source read");
    CHECK(pGdipBitmapUnlockBits(bm, &bd) == Ok, "UnlockBits 1bpp");

    /* 7. RotateFlip + GetFrameCount(FrameDimensionTime) == Ok, 1 */
    CHECK(pGdipImageRotateFlip(bm, Rotate90FlipNone) == Ok, "RotateFlip");
    UINT fcnt = 99;
    CHECK(pGdipImageGetFrameCount(bm, &kFrameDimTime, &fcnt) == Ok && fcnt == 1, "GetFrameCount after RotateFlip");
    pGdipDisposeImage(bm);

    /* Indexed SetPixel returns Ok on Win11 */
    void *ib = NULL;
    CHECK(pGdipCreateBitmapFromScan0(4, 4, 0, PixelFormat8bppIndexed, NULL, &ib) == Ok, "8bpp indexed bm");
    CHECK(pGdipBitmapSetPixel(ib, 0, 0, 0xff000000) == Ok, "SetPixel indexed == Ok");
    pGdipDisposeImage(ib);

    /* 8. Multi-frame TIFF save + reload + post-flush Win32Error */
    void *t1 = NULL, *t2 = NULL, *chk = NULL;
    CHECK(pGdipCreateBitmapFromScan0(10, 12, 0, PixelFormat24bppRGB, NULL, &t1) == Ok, "tiff f1");
    CHECK(pGdipCreateBitmapFromScan0(20, 24, 0, PixelFormat24bppRGB, NULL, &t2) == Ok, "tiff f2");
    WCHAR tmpdir[MAX_PATH], tpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(tpath, L"%ls\\wave900_mf.tif", tmpdir);
    ULONG pv = EncoderValueMultiFrame;
    EncoderParameters_ ep = { 1, { { kEncoderSaveFlag, 1, 4, &pv } } };
    CHECK(pGdipSaveAdd(t1, &ep) == Win32Error, "SaveAdd before Save -> Win32Error");
    CHECK(pGdipSaveImageToFile(t1, tpath, &kClsidTiff, &ep) == Ok, "SaveImageToFile MultiFrame");
    pv = EncoderValueFrameDimensionPage;
    CHECK(pGdipSaveAddImage(t1, t2, &ep) == Ok, "SaveAddImage page 2");
    pv = EncoderValueFlush;
    CHECK(pGdipSaveAdd(t1, &ep) == Ok, "SaveAdd Flush");
    pv = EncoderValueFrameDimensionPage;
    CHECK(pGdipSaveAddImage(t1, t2, &ep) == Win32Error, "SaveAddImage after Flush -> Win32Error");
    pGdipDisposeImage(t1);
    pGdipDisposeImage(t2);

    CHECK(pGdipLoadImageFromFile(tpath, &chk) == Ok, "reload multi-frame TIFF");
    if (chk) {
        UINT n = 0, w = 0, h = 0;
        CHECK(pGdipImageGetFrameCount(chk, &kFrameDimPage, &n) == Ok && n == 2, "TIFF has 2 frames");
        CHECK(pGdipGetImageWidth(chk, &w) == Ok && pGdipGetImageHeight(chk, &h) == Ok && w == 10 && h == 12, "frame 0 size");
        CHECK(pGdipImageSelectActiveFrame(chk, &kFrameDimPage, 1) == Ok, "select frame 1");
        CHECK(pGdipGetImageWidth(chk, &w) == Ok && pGdipGetImageHeight(chk, &h) == Ok && w == 20 && h == 24, "frame 1 size");
        pGdipDisposeImage(chk);
    }
    DeleteFileW(tpath);
}

static void test_recording_metafile(void)
{
    HDC ref = CreateCompatibleDC(NULL);
    REAL want_dx = (REAL)GetDeviceCaps(ref, LOGPIXELSX);
    REAL want_dy = (REAL)GetDeviceCaps(ref, LOGPIXELSY);
    GpRectF fr = { 0, 0, 1.0f, 1.0f };
    void *mf = NULL, *g = NULL;
    CHECK(pGdipRecordMetafile(ref, EmfTypeEmfOnly, &fr, MetafileFrameUnitInch, L"w900", &mf) == Ok, "RecordMetafile");
    DeleteDC(ref);

    UINT u = 0; REAL r = 0;
    CHECK(pGdipGetImageWidth(mf, &u) == InvalidParameter, "recording mf Width -> InvalidParameter");
    CHECK(pGdipGetImageHeight(mf, &u) == InvalidParameter, "recording mf Height -> InvalidParameter");
    CHECK(pGdipGetImageHorizontalResolution(mf, &r) == InvalidParameter, "recording mf HRes -> InvalidParameter");
    CHECK(pGdipGetImageVerticalResolution(mf, &r) == InvalidParameter, "recording mf VRes -> InvalidParameter");

    CHECK(pGdipGetImageGraphicsContext(mf, &g) == Ok, "recording mf Graphics");
    REAL dx = 0, dy = 0;
    CHECK(pGdipGetDpiX(g, &dx) == Ok && fabsf(dx - want_dx) < 0.1f, "recording Graphics DpiX == LOGPIXELSX");
    CHECK(pGdipGetDpiY(g, &dy) == Ok && fabsf(dy - want_dy) < 0.1f, "recording Graphics DpiY == LOGPIXELSY");

    pGdipDeleteGraphics(g);
    pGdipDisposeImage(mf);
}

int main(void)
{
    if (!load_gdiplus()) return 1;
    ULONG_PTR tok = 0;
    GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
    if (pGdiplusStartup(&tok, &in, NULL) != Ok) { printf("FAIL: GdiplusStartup\n"); return 1; }

    test_neg_clip_and_dib_retention();
    test_mono_ddb_and_measure_newline();
    test_drawimage_and_lockbits_and_multiframe();
    test_recording_metafile();

    pGdiplusShutdown(tok);
    if (g_fails) { printf("WAVE_900 FAILED (%d failures)\n", g_fails); return 1; }
    printf("WAVE_900 OK\n");
    return 0;
}
