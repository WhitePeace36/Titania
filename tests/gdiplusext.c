/* gdiplus beyond tests/gdiplus.c (topic 261): every Windows 10 export by name and by ordinal (AION 2's protector
 * terminates on a missing one), property items, RotateFlip, thumbnails, effects, line and path gradients, pen
 * transforms and compound arrays, matrices and coordinate spaces, containers, ImageAttributes, font collections and
 * family metrics, string formats, MeasureCharacterRanges, driver strings, AddPathString, WarpPath and metafiles.
 * Expected status codes are Windows' as Wine's conformance tests record them. */
#define COBJMACROS
#include <stdio.h>
#include <math.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <gdiplus.h>
#include "gdiplus_exports.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define EXPECT(e, want) do { int st_ = (int)(e); if (st_ != (int)(want)) { printf("FAIL line %d: %s = %d, want %d\n", __LINE__, #e, st_, (int)(want)); fails++; } } while (0)
#define CLOSE_TO(a, b) (fabs((double)(a) - (double)(b)) < 0.01)
static HMODULE gp;
#define GP(type, name) ((type)(void *)GetProcAddress(gp, name))

/* ------------------------------------------------------------------ exports */
static void test_exports(void)
{
    int missing = 0;
    for (size_t i = 0; i < sizeof gdiplus_exports / sizeof *gdiplus_exports; i++) {
        FARPROC byname = GetProcAddress(gp, gdiplus_exports[i].name);
        FARPROC byord = GetProcAddress(gp, (LPCSTR)(ULONG_PTR)gdiplus_exports[i].ord);
        if (!byname || byord != byname) {
            if (missing++ < 10) printf("FAIL export %s (#%u): name %p ordinal %p\n", gdiplus_exports[i].name, gdiplus_exports[i].ord, byname, byord);
            fails++;
        }
    }
    CHECK(sizeof gdiplus_exports / sizeof *gdiplus_exports == 630);
    /* the AION 2 regression: its protector exits quietly on this NULL */
    CHECK(GetProcAddress(gp, "GdipGetPropertyItemSize") != NULL);
    /* names are case-sensitive, unknown names and ordinals fail with ERROR_PROC_NOT_FOUND */
    SetLastError(0xdeadbeef);
    CHECK(GetProcAddress(gp, "gdipgetpropertyitemsize") == NULL);
    EXPECT(GetLastError(), ERROR_PROC_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(GetProcAddress(gp, "GdipNoSuchFunction") == NULL);
    EXPECT(GetLastError(), ERROR_PROC_NOT_FOUND);
    CHECK(GetProcAddress(gp, (LPCSTR)(ULONG_PTR)9999) == NULL);
}

/* ------------------------------------------------------------------ property items */
static DWORD crc_table[256];
static DWORD crc32_png(const BYTE *p, size_t n)
{
    if (!crc_table[1])
        for (DWORD i = 0; i < 256; i++) { DWORD c = i; for (int k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >> 1) : c >> 1; crc_table[i] = c; }
    DWORD c = 0xffffffff;
    for (size_t i = 0; i < n; i++) c = crc_table[(c ^ p[i]) & 0xff] ^ (c >> 8);
    return c ^ 0xffffffff;
}
static const BYTE png_rgb[] = {0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x02,0x08,0x02,0x00,0x00,0x00,0xfd,0xd4,0x9a,0x73,0x00,0x00,0x00,0x13,0x49,0x44,0x41,0x54,0x78,0x9c,0x63,0xf8,0xcf,0xc0,0xc0,0x00,0xc2,0x0c,0xff,0x05,0x14,0x0c,0x00,0x1a,0x94,0x03,0x5e,0xdc,0x92,0xdb,0xe9,0x00,0x00,0x00,0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82};
static GpImage *load_mem(const BYTE *p, size_t n)
{
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, n);
    memcpy(GlobalLock(h), p, n);
    GlobalUnlock(h);
    IStream *s = NULL;
    CreateStreamOnHGlobal(h, TRUE, &s);
    GpImage *img = NULL;
    EXPECT(GdipLoadImageFromStream(s, &img), Ok);
    IStream_Release(s);
    return img;
}
static void test_properties(void)
{
    /* the PNG with a tEXt Title chunk and a pHYs of 3780 px/m after IHDR */
    BYTE png[256];
    size_t n = 33;
    memcpy(png, png_rgb, 33);
    static const BYTE text[] = "tEXtTitle\0Hello";
    BYTE chunk[64];
    DWORD len = sizeof text - 1 - 4;
    chunk[0] = 0; chunk[1] = 0; chunk[2] = 0; chunk[3] = (BYTE)len;
    memcpy(chunk + 4, text, sizeof text - 1);
    DWORD crc = crc32_png(chunk + 4, len + 4);
    chunk[8 + len] = crc >> 24; chunk[9 + len] = crc >> 16; chunk[10 + len] = crc >> 8; chunk[11 + len] = (BYTE)crc;
    memcpy(png + n, chunk, 12 + len); n += 12 + len;
    BYTE phys[21] = { 0, 0, 0, 9, 'p', 'H', 'Y', 's', 0, 0, 0x0e, 0xc4, 0, 0, 0x0e, 0xc4, 1 };
    crc = crc32_png(phys + 4, 13);
    phys[17] = crc >> 24; phys[18] = crc >> 16; phys[19] = crc >> 8; phys[20] = (BYTE)crc;
    memcpy(png + n, phys, 21); n += 21;
    memcpy(png + n, png_rgb + 33, sizeof png_rgb - 33); n += sizeof png_rgb - 33;
    GpImage *img = load_mem(png, n);
    if (!img) return;
    UINT count = 0, size = 0, total = 0;
    EXPECT(GdipGetPropertyCount(img, &count), Ok);
    EXPECT(count, 4);
    PROPID ids[4] = { 0 };
    EXPECT(GdipGetPropertyIdList(img, 4, ids), Ok);
    CHECK(ids[0] == PropertyTagImageTitle && ids[1] == PropertyTagPixelUnit && ids[2] == PropertyTagPixelPerUnitX && ids[3] == PropertyTagPixelPerUnitY);
    EXPECT(GdipGetPropertyIdList(img, 3, ids), InvalidParameter);   /* the count must match */
    EXPECT(GdipGetPropertyItemSize(img, PropertyTagImageTitle, &size), Ok);
    EXPECT(size, sizeof(PropertyItem) + 6);
    BYTE buf[256];
    PropertyItem *pi = (PropertyItem *)buf;
    EXPECT(GdipGetPropertyItem(img, PropertyTagImageTitle, size, pi), Ok);
    CHECK(pi->id == PropertyTagImageTitle && pi->type == PropertyTagTypeASCII && pi->length == 6 && !strcmp((char *)pi->value, "Hello"));
    EXPECT(GdipGetPropertyItem(img, PropertyTagImageTitle, size - 1, pi), GenericError);
    EXPECT(GdipGetPropertyItem(img, PropertyTagPixelPerUnitX, sizeof(PropertyItem) + 4, pi), Ok);
    CHECK(*(DWORD *)pi->value == 3780);
    EXPECT(GdipGetPropertyItemSize(img, 0x1234, &size), PropertyNotFound);
    EXPECT(GdipGetPropertyItemSize(NULL, PropertyTagImageTitle, &size), InvalidParameter);
    EXPECT(GdipGetPropertyItemSize(img, PropertyTagImageTitle, NULL), InvalidParameter);
    EXPECT(GdipGetPropertySize(img, &total, &count), Ok);
    EXPECT(count, 4);
    EXPECT(total, 4 * sizeof(PropertyItem) + 6 + 1 + 4 + 4);
    BYTE all[512];
    EXPECT(GdipGetAllPropertyItems(img, total, count, (PropertyItem *)all), Ok);
    CHECK(((PropertyItem *)all)[1].id == PropertyTagPixelUnit && *(BYTE *)((PropertyItem *)all)[1].value == 1);
    EXPECT(GdipGetAllPropertyItems(img, total - 1, count, (PropertyItem *)all), InvalidParameter);
    /* set: a new id appends, an existing one is replaced; remove */
    DWORD v = 42;
    PropertyItem item = { 0x9999, 4, PropertyTagTypeLong, &v };
    EXPECT(GdipSetPropertyItem(img, &item), Ok);
    EXPECT(GdipGetPropertyCount(img, &count), Ok);
    EXPECT(count, 5);
    v = 43;
    EXPECT(GdipSetPropertyItem(img, &item), Ok);
    EXPECT(GdipGetPropertyCount(img, &count), Ok);
    EXPECT(count, 5);
    EXPECT(GdipGetPropertyItem(img, 0x9999, sizeof(PropertyItem) + 4, pi), Ok);
    CHECK(*(DWORD *)pi->value == 43);
    EXPECT(GdipRemovePropertyItem(img, 0x9999), Ok);
    EXPECT(GdipRemovePropertyItem(img, 0x9999), PropertyNotFound);
    EXPECT(GdipSetPropertyItem(img, NULL), InvalidParameter);
    GdipDisposeImage(img);
    /* a created bitmap has none: GetAllPropertyItems is GenericError */
    GpBitmap *b = NULL;
    EXPECT(GdipCreateBitmapFromScan0(2, 2, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    EXPECT(GdipGetPropertyCount((GpImage *)b, &count), Ok);
    EXPECT(count, 0);
    EXPECT(GdipGetPropertySize((GpImage *)b, &total, &count), Ok);
    CHECK(total == 0 && count == 0);
    EXPECT(GdipGetAllPropertyItems((GpImage *)b, 0, 0, (PropertyItem *)all), GenericError);
    GdipDisposeImage((GpImage *)b);
}

/* ------------------------------------------------------------------ RotateFlip, thumbnails, effects */
static ARGB px(GpBitmap *b, INT x, INT y) { ARGB c = 0; GdipBitmapGetPixel(b, x, y, &c); return c; }
static void test_rotate_flip(void)
{
    GpBitmap *b = NULL;
    EXPECT(GdipCreateBitmapFromScan0(3, 1, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    GdipBitmapSetPixel(b, 0, 0, 0xffff0000);
    GdipBitmapSetPixel(b, 2, 0, 0xff0000ff);
    GdipBitmapSetResolution(b, 96, 48);
    EXPECT(GdipImageRotateFlip((GpImage *)b, Rotate90FlipNone), Ok);
    UINT w = 0, h = 0;
    GdipGetImageWidth((GpImage *)b, &w); GdipGetImageHeight((GpImage *)b, &h);
    CHECK(w == 1 && h == 3);
    CHECK(px(b, 0, 0) == 0xffff0000 && px(b, 0, 2) == 0xff0000ff);
    REAL rx = 0, ry = 0;
    GdipGetImageHorizontalResolution((GpImage *)b, &rx); GdipGetImageVerticalResolution((GpImage *)b, &ry);
    CHECK(rx == 48 && ry == 96);   /* 90 degrees swap the resolutions */
    EXPECT(GdipImageRotateFlip((GpImage *)b, RotateNoneFlipY), Ok);
    CHECK(px(b, 0, 0) == 0xff0000ff && px(b, 0, 2) == 0xffff0000);
    EXPECT(GdipImageRotateFlip((GpImage *)b, 8), InvalidParameter);
    EXPECT(GdipImageRotateFlip(NULL, RotateNoneFlipNone), InvalidParameter);
    BitmapData bd;
    GpRect r = { 0, 0, 1, 1 };
    EXPECT(GdipBitmapLockBits(b, &r, ImageLockModeRead, PixelFormat32bppARGB, &bd), Ok);
    EXPECT(GdipImageRotateFlip((GpImage *)b, Rotate180FlipNone), WrongState);
    GdipBitmapUnlockBits(b, &bd);
    GpImage *th = NULL;
    EXPECT(GdipGetImageThumbnail((GpImage *)b, 0, 0, &th, NULL, NULL), Ok);
    GdipGetImageWidth(th, &w); GdipGetImageHeight(th, &h);
    CHECK(w == 120 && h == 120);
    GdipDisposeImage(th);
    EXPECT(GdipGetImageThumbnail((GpImage *)b, 4, 4, NULL, NULL, NULL), InvalidParameter);
    GdipDisposeImage((GpImage *)b);

    /* effects (GDI+ 1.1) */
    typedef GpStatus (WINAPI *create_t)(GUID, void **);
    typedef GpStatus (WINAPI *delete_t)(void *);
    typedef GpStatus (WINAPI *setp_t)(void *, const void *, UINT);
    typedef GpStatus (WINAPI *size_t_)(void *, UINT *);
    typedef GpStatus (WINAPI *apply_t)(GpBitmap *, void *, RECT *, BOOL, void **, INT *);
    create_t create = GP(create_t, "GdipCreateEffect");
    static const GUID brightness = { 0xd3a1dbe1, 0x8ec4, 0x4c17, { 0x9f, 0x4c, 0xea, 0x97, 0xad, 0x1c, 0x34, 0x3d } };
    static const GUID bogus = { 0x12345678, 0, 0, { 0 } };
    void *fx = (void *)1;
    EXPECT(create(bogus, &fx), Win32Error);
    CHECK(fx == NULL);
    EXPECT(create(brightness, &fx), Ok);
    UINT psize = 0;
    EXPECT(GP(size_t_, "GdipGetEffectParameterSize")(fx, &psize), Ok);
    EXPECT(psize, 8);
    INT params[2] = { 100, 0 };   /* brightness +100, contrast 0 */
    EXPECT(GP(setp_t, "GdipSetEffectParameters")(fx, params, 4), InvalidParameter);
    EXPECT(GP(setp_t, "GdipSetEffectParameters")(fx, params, 8), Ok);
    EXPECT(GdipCreateBitmapFromScan0(1, 1, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    GdipBitmapSetPixel(b, 0, 0, 0xff404040);
    EXPECT(GP(apply_t, "GdipBitmapApplyEffect")(b, fx, NULL, FALSE, NULL, NULL), Ok);
    ARGB c = px(b, 0, 0);
    CHECK((c & 0xff) > 0x40 && (c >> 24) == 0xff);
    GdipDisposeImage((GpImage *)b);
    EXPECT(GP(delete_t, "GdipDeleteEffect")(fx), Ok);

    /* red-eye: the areas are copied at SetEffectParameters (review 261 L2: the effect read the program's array when
     * applied, after the program could have freed or changed it) */
    static const GUID redeye = { 0x74d29d05, 0x69a4, 0x4266, { 0x95, 0x49, 0x3c, 0xc5, 0x28, 0x36, 0xb6, 0x32 } };
    EXPECT(create(redeye, &fx), Ok);
    RECT area = { 0, 0, 1, 1 };
    struct { UINT n; RECT *areas; } re = { 1, &area };
    EXPECT(GP(size_t_, "GdipGetEffectParameterSize")(fx, &psize), Ok);
    EXPECT(psize, sizeof re);
    EXPECT(GP(setp_t, "GdipSetEffectParameters")(fx, &re, sizeof re), Ok);
    area.right = area.bottom = 0;   /* the program reuses its array */
    EXPECT(GdipCreateBitmapFromScan0(2, 1, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    GdipBitmapSetPixel(b, 0, 0, 0xffff0000);
    GdipBitmapSetPixel(b, 1, 0, 0xffff0000);
    EXPECT(GP(apply_t, "GdipBitmapApplyEffect")(b, fx, NULL, FALSE, NULL, NULL), Ok);
    CHECK(((px(b, 0, 0) >> 16) & 0xff) < 0x80);   /* corrected inside the area given */
    EXPECT(px(b, 1, 0), 0xffff0000);              /* outside it untouched */
    GdipDisposeImage((GpImage *)b);
    EXPECT(GP(delete_t, "GdipDeleteEffect")(fx), Ok);
}

/* encoder parameter lists of GDI+ 1.1 (review 261 M2): JPEG the documented four plus ImageItems, PNG ImageItems alone */
static void test_encoder_params(void)
{
    static const CLSID jpeg = { 0x557cf401, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
    static const CLSID png = { 0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
    static const CLSID bmp = { 0x557cf400, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
    static const GUID items = { 0x63875e13, 0x1f1d, 0x45ab, { 0x91, 0x95, 0xa2, 0x9b, 0x60, 0x66, 0xa6, 0x50 } };
    static const GUID quality = { 0x1d5be4b5, 0xfa4a, 0x452d, { 0x9c, 0xdd, 0x5d, 0xb3, 0x51, 0x05, 0xe7, 0xeb } };
    GpBitmap *b = NULL;
    EXPECT(GdipCreateBitmapFromScan0(1, 1, 0, PixelFormat24bppRGB, NULL, &b), Ok);
    UINT size = 0;
    GpStatus st = GdipGetEncoderParameterListSize((GpImage *)b, &jpeg, &size);
    if (st == FileNotFound) printf("skip: no JPEG encoder (no libjpeg-turbo for this architecture)\n");
    else EXPECT(st, Ok);
    EncoderParameters *ep = st == Ok ? malloc(size) : NULL;
    if (ep) {
        EXPECT(GdipGetEncoderParameterList((GpImage *)b, &jpeg, size - 1, ep), InvalidParameter);
        EXPECT(GdipGetEncoderParameterList((GpImage *)b, &jpeg, size, ep), Ok);
        EXPECT(ep->Count, 5);
        CHECK(IsEqualGUID(&ep->Parameter[1].Guid, &quality) && ep->Parameter[1].NumberOfValues == 1);
        CHECK(IsEqualGUID(&ep->Parameter[4].Guid, &items) && ep->Parameter[4].NumberOfValues == 0);
        CHECK((BYTE *)ep->Parameter[0].Value >= (BYTE *)&ep->Parameter[5] && (BYTE *)ep->Parameter[1].Value + 8 <= (BYTE *)ep + size);
        free(ep);
    }
    EXPECT(GdipGetEncoderParameterListSize((GpImage *)b, &png, &size), Ok);
    EXPECT(size, sizeof(UINT) + (sizeof(void *) == 8 ? 4 : 0) + sizeof(EncoderParameter));
    ep = malloc(size);
    EXPECT(GdipGetEncoderParameterList((GpImage *)b, &png, size, ep), Ok);
    EXPECT(ep->Count, 1);
    CHECK(IsEqualGUID(&ep->Parameter[0].Guid, &items) && ep->Parameter[0].NumberOfValues == 0);
    free(ep);
    EXPECT(GdipGetEncoderParameterListSize((GpImage *)b, &bmp, &size), NotImplemented);
    EXPECT(GdipGetEncoderParameterListSize((GpImage *)b, &items, &size), FileNotFound);
    EXPECT(GdipGetEncoderParameterListSize(NULL, &png, &size), InvalidParameter);
    GdipDisposeImage((GpImage *)b);
}

/* ------------------------------------------------------------------ gradients */
static void test_line_gradient(void)
{
    GpLineGradient *lg = NULL;
    GpPointF p1 = { 0, 0 }, p2 = { 10, 0 };
    EXPECT(GdipCreateLineBrush(&p1, &p2, 0xff000000, 0xffffffff, WrapModeTile, &lg), Ok);
    INT n = 0;
    EXPECT(GdipGetLineBlendCount(lg, &n), Ok);
    EXPECT(n, 1);
    REAL f[40], pos[40];
    pos[0] = 42.0f;
    EXPECT(GdipGetLineBlend(lg, f, pos, 1), Ok);
    CHECK(f[0] == 1 && pos[0] == 42.0f);
    REAL bf[3] = { 0, 1, 0 }, bp[3] = { 0, 0.5f, 1 }, badp[3] = { 0.1f, 0.5f, 1 };
    EXPECT(GdipSetLineBlend(lg, bf, badp, 3), InvalidParameter);
    EXPECT(GdipSetLineBlend(lg, bf, bp, 0), InvalidParameter);
    EXPECT(GdipSetLineBlend(lg, bf, bp, 3), Ok);
    EXPECT(GdipGetLineBlend(lg, f, pos, 2), InsufficientBuffer);
    EXPECT(GdipGetLineBlend(lg, f, pos, 3), Ok);
    CHECK(f[1] == 1 && pos[1] == 0.5f);
    EXPECT(GdipSetLineSigmaBlend(lg, 0.5f, 1), Ok);
    EXPECT(GdipGetLineBlendCount(lg, &n), Ok);
    EXPECT(n, 33);
    EXPECT(GdipSetLineLinearBlend(lg, 0, 1), Ok);
    EXPECT(GdipGetLineBlendCount(lg, &n), Ok);
    EXPECT(n, 2);
    EXPECT(GdipSetLineLinearBlend(lg, 1.5f, 1), InvalidParameter);
    ARGB pc[3] = { 0xffff0000, 0xff00ff00, 0xff0000ff };
    EXPECT(GdipGetLinePresetBlend(lg, pc, pos, 3), GenericError);   /* none yet */
    EXPECT(GdipGetLinePresetBlend(lg, pc, pos, -1), InvalidParameter);
    EXPECT(GdipSetLinePresetBlend(lg, pc, bp, 1), InvalidParameter);
    EXPECT(GdipSetLinePresetBlend(lg, pc, bp, 3), Ok);
    EXPECT(GdipGetLinePresetBlendCount(lg, &n), Ok);
    EXPECT(n, 3);
    EXPECT(GdipGetLinePresetBlend(lg, pc, pos, 2), InsufficientBuffer);
    /* drawn: the preset's green in the middle */
    GpBitmap *b = NULL;
    GpGraphics *g = NULL;
    EXPECT(GdipCreateBitmapFromScan0(10, 1, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    GdipGetImageGraphicsContext((GpImage *)b, &g);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)lg, 0, 0, 10, 1), Ok);
    ARGB mid = px(b, 5, 0);
    CHECK(((mid >> 8) & 0xff) > 0xc0 && ((mid >> 16) & 0xff) < 0x40);
    GpRectF rc;
    EXPECT(GdipGetLineRect(lg, &rc), Ok);
    CHECK(rc.X == 0 && rc.Width == 10);
    BOOL gam = TRUE;
    EXPECT(GdipGetLineGammaCorrection(lg, &gam), Ok);
    CHECK(!gam);
    EXPECT(GdipSetLineWrapMode(lg, WrapModeClamp), InvalidParameter);   /* Windows: no clamp for line brushes */
    GpMatrix *m = NULL;
    GdipCreateMatrix2(0, 0, 0, 0, 0, 0, &m);
    EXPECT(GdipSetLineTransform(lg, m), InvalidParameter);   /* singular */
    GdipDeleteMatrix(m);
    EXPECT(GdipScaleLineTransform(lg, 2, 2, MatrixOrderAppend), Ok);
    EXPECT(GdipScaleLineTransform(lg, 2, 2, 7), InvalidParameter);
    EXPECT(GdipGetLineBlendCount((GpLineGradient *)NULL, &n), InvalidParameter);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    GdipDeleteBrush((GpBrush *)lg);
    GpRectF r = { 0, 0, 10, 10 };
    EXPECT(GdipCreateLineBrushFromRectWithAngle(&r, 0xff000000, 0xffffffff, 45, TRUE, WrapModeTile, &lg), Ok);
    GdipDeleteBrush((GpBrush *)lg);
    EXPECT(GdipCreateLineBrushFromRectWithAngle(NULL, 0xff000000, 0xffffffff, 45, TRUE, WrapModeTile, &lg), InvalidParameter);
}
static void test_path_gradient(void)
{
    GpPointF pts[4] = { { 0, 0 }, { 10, 0 }, { 10, 10 }, { 0, 10 } };
    GpPathGradient *pg = (GpPathGradient *)0xdead;
    EXPECT(GdipCreatePathGradient(NULL, 4, WrapModeClamp, &pg), OutOfMemory);
    EXPECT(GdipCreatePathGradient(pts, 0, WrapModeClamp, &pg), OutOfMemory);
    EXPECT(GdipCreatePathGradient(pts, 1, WrapModeClamp, &pg), OutOfMemory);
    EXPECT(GdipCreatePathGradient(pts, 4, WrapModeClamp, NULL), InvalidParameter);
    EXPECT(GdipCreatePathGradient(pts, 4, WrapModeClamp, &pg), Ok);
    ARGB c = 0;
    EXPECT(GdipGetPathGradientCenterColor(pg, &c), Ok);
    EXPECT(c, 0xff000000);
    GpPointF ctr;
    EXPECT(GdipGetPathGradientCenterPoint(pg, &ctr), Ok);
    CHECK(ctr.X == 5 && ctr.Y == 5);
    INT n = 0;
    EXPECT(GdipGetPathGradientPointCount(pg, &n), Ok);
    EXPECT(n, 4);
    EXPECT(GdipGetPathGradientSurroundColorCount(pg, &n), Ok);
    EXPECT(n, 4);
    ARGB sc[4] = { 0xffff0000, 0xffff0000, 0xffff0000, 0xffff0000 };
    n = 5;
    EXPECT(GdipSetPathGradientSurroundColorsWithCount(pg, sc, &n), InvalidParameter);   /* more than points */
    n = 4;
    EXPECT(GdipSetPathGradientSurroundColorsWithCount(pg, sc, &n), Ok);
    ARGB got[4] = { 0 };
    n = 3;
    EXPECT(GdipGetPathGradientSurroundColorsWithCount(pg, got, &n), InvalidParameter);
    n = 4;
    EXPECT(GdipGetPathGradientSurroundColorsWithCount(pg, got, &n), Ok);
    CHECK(got[3] == 0xffff0000 && n == 1);   /* identical colours are kept as one */
    EXPECT(GdipSetPathGradientCenterColor(pg, 0xff0000ff), Ok);
    GpPath *path = NULL;
    GdipCreatePath(FillModeAlternate, &path);
    EXPECT(GdipGetPathGradientPath(pg, path), NotImplemented);   /* Windows too */
    /* drawn: blue in the centre, red at the edge */
    GpBitmap *b = NULL;
    GpGraphics *g = NULL;
    GdipCreateBitmapFromScan0(10, 10, 0, PixelFormat32bppARGB, NULL, &b);
    GdipGetImageGraphicsContext((GpImage *)b, &g);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)pg, 0, 0, 10, 10), Ok);
    ARGB mid = px(b, 5, 5), edge = px(b, 0, 5);
    CHECK((mid & 0xff) > 0xc0 && ((mid >> 16) & 0xff) < 0x40);
    CHECK(((edge >> 16) & 0xff) > 0xa0);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    REAL f[3] = { 0, 1, 0 }, p[3] = { 0, 0.5f, 1 };
    EXPECT(GdipSetPathGradientBlend(pg, f, p, 3), Ok);
    EXPECT(GdipGetPathGradientBlendCount(pg, &n), Ok);
    EXPECT(n, 3);
    EXPECT(GdipGetPathGradientPresetBlend(pg, sc, p, 2), GenericError);
    EXPECT(GdipSetPathGradientWrapMode(pg, 5), InvalidParameter);
    REAL fx = 0, fy = 0;
    EXPECT(GdipSetPathGradientFocusScales(pg, 0.5f, 0.25f), Ok);
    EXPECT(GdipGetPathGradientFocusScales(pg, &fx, &fy), Ok);
    CHECK(fx == 0.5f && fy == 0.25f);
    GdipDeleteBrush((GpBrush *)pg);
    /* from a path: white centre, clamp */
    GdipAddPathRectangle(path, 0, 0, 10, 10);
    EXPECT(GdipCreatePathGradientFromPath(path, &pg), Ok);
    EXPECT(GdipGetPathGradientCenterColor(pg, &c), Ok);
    EXPECT(c, 0xffffffff);
    WrapMode wm = 0;
    EXPECT(GdipGetPathGradientWrapMode(pg, &wm), Ok);
    EXPECT(wm, WrapModeClamp);
    GdipDeleteBrush((GpBrush *)pg);
    EXPECT(GdipCreatePathGradientFromPath(NULL, &pg), OutOfMemory);
    EXPECT(GdipCreatePathGradientFromPath(path, NULL), InvalidParameter);
    GdipDeletePath(path);
}

/* ------------------------------------------------------------------ pens, matrices, spaces, containers */
static void test_pens_matrices(void)
{
    GpPen *pen = NULL;
    EXPECT(GdipCreatePen1(0xff000000, 10, UnitPixel, &pen), Ok);
    REAL ca[4] = { 0, 0.2f, 0.8f, 1 }, odd[3] = { 0, 0.5f, 1 }, back[4] = { 0, 0.5f, 0.2f, 1 }, got[4];
    EXPECT(GdipSetPenCompoundArray(pen, odd, 3), InvalidParameter);
    EXPECT(GdipSetPenCompoundArray(pen, back, 4), InvalidParameter);
    EXPECT(GdipSetPenCompoundArray(pen, ca, 4), Ok);
    INT n = 0;
    EXPECT(GdipGetPenCompoundCount(pen, &n), Ok);
    EXPECT(n, 4);
    EXPECT(GdipGetPenCompoundArray(pen, got, 4), Ok);
    CHECK(got[1] == 0.2f && got[2] == 0.8f);
    /* a compound line: two bands with a gap between them */
    GpBitmap *b = NULL;
    GpGraphics *g = NULL;
    GdipCreateBitmapFromScan0(20, 20, 0, PixelFormat32bppARGB, NULL, &b);
    GdipGetImageGraphicsContext((GpImage *)b, &g);
    EXPECT(GdipDrawLineI(g, pen, 0, 10, 20, 10), Ok);
    CHECK((px(b, 10, 10) >> 24) < 0x40);    /* the gap */
    CHECK((px(b, 10, 6) >> 24) > 0xc0);     /* the first band */
    GpMatrix *m = NULL;
    GdipCreateMatrix2(2, 0, 0, 2, 0, 0, &m);
    EXPECT(GdipSetPenTransform(pen, m), Ok);
    GpMatrix *m2 = NULL;
    GdipCreateMatrix(&m2);
    EXPECT(GdipGetPenTransform(pen, m2), Ok);
    REAL e[6];
    GdipGetMatrixElements(m2, e);
    CHECK(e[0] == 2 && e[3] == 2);
    EXPECT(GdipResetPenTransform(pen), Ok);
    PenAlignment al = PenAlignmentCenter;
    EXPECT(GdipSetPenMode(pen, PenAlignmentInset), Ok);
    EXPECT(GdipGetPenMode(pen, &al), Ok);
    EXPECT(al, PenAlignmentInset);
    EXPECT(GdipSetPenMode(pen, 5), InvalidParameter);
    PenType pt = 99;
    EXPECT(GdipGetPenFillType(pen, &pt), Ok);
    EXPECT(pt, PenTypeSolidColor);
    GdipDeletePen(pen);

    /* matrices */
    GpRectF r = { 0, 0, 10, 20 };
    GpPointF p3[3] = { { 5, 5 }, { 25, 5 }, { 5, 45 } };
    GpMatrix *m3 = NULL;
    EXPECT(GdipCreateMatrix3(&r, p3, &m3), Ok);
    GdipGetMatrixElements(m3, e);
    CHECK(e[0] == 2 && e[3] == 2 && e[4] == 5 && e[5] == 5);
    BOOL eq = FALSE, inv = TRUE;
    EXPECT(GdipIsMatrixEqual(m3, m, &eq), Ok);
    CHECK(!eq);
    EXPECT(GdipCreateMatrix3(NULL, p3, &m3), InvalidParameter);
    GpMatrix *sing = NULL;
    GdipCreateMatrix2(1, 2, 2, 4, 0, 0, &sing);
    EXPECT(GdipIsMatrixInvertible(sing, &inv), Ok);
    CHECK(!inv);
    EXPECT(GdipShearMatrix(m2, 1, 0, MatrixOrderAppend), Ok);
    GpPointF v = { 0, 1 };
    EXPECT(GdipVectorTransformMatrixPoints(m3, &v, 1), Ok);
    CHECK(v.X == 0 && v.Y == 2);   /* no translation for vectors */
    EXPECT(GdipVectorTransformMatrixPoints(m3, &v, 0), InvalidParameter);
    GdipDeleteMatrix(sing); GdipDeleteMatrix(m3); GdipDeleteMatrix(m2); GdipDeleteMatrix(m);

    /* coordinate spaces */
    GdipResetWorldTransform(g);
    GdipTranslateWorldTransform(g, 3, 4, MatrixOrderPrepend);
    GpPointF q = { 1, 1 };
    EXPECT(GdipTransformPoints(g, CoordinateSpaceDevice, CoordinateSpaceWorld, &q, 1), Ok);
    CHECK(CLOSE_TO(q.X, 4) && CLOSE_TO(q.Y, 5));
    EXPECT(GdipTransformPoints(g, CoordinateSpaceWorld, CoordinateSpaceDevice, &q, 1), Ok);
    CHECK(CLOSE_TO(q.X, 1) && CLOSE_TO(q.Y, 1));
    EXPECT(GdipTransformPoints(g, 3, CoordinateSpaceWorld, &q, 1), InvalidParameter);
    EXPECT(GdipTransformPoints(g, CoordinateSpaceDevice, CoordinateSpaceWorld, &q, 0), InvalidParameter);

    /* containers: identity inside, composed with the outer transform; restored at the end */
    GraphicsContainer st = 0;
    EXPECT(GdipBeginContainer2(g, &st), Ok);
    GpMatrix *w = NULL;
    GdipCreateMatrix(&w);
    GdipGetWorldTransform(g, w);
    BOOL id = FALSE;
    GdipIsMatrixIdentity(w, &id);
    CHECK(id);
    SmoothingMode sm = 99;
    GdipSetSmoothingMode(g, SmoothingModeAntiAlias);
    q.X = 1; q.Y = 1;
    GdipTransformPoints(g, CoordinateSpaceDevice, CoordinateSpaceWorld, &q, 1);
    CHECK(CLOSE_TO(q.X, 4) && CLOSE_TO(q.Y, 5));
    EXPECT(GdipEndContainer(g, st), Ok);
    GdipGetSmoothingMode(g, &sm);
    CHECK(sm != SmoothingModeAntiAlias);
    GdipGetWorldTransform(g, w);
    GdipGetMatrixElements(w, e);
    CHECK(e[4] == 3 && e[5] == 4);
    EXPECT(GdipBeginContainer2(g, NULL), InvalidParameter);
    GpRectF dst = { 0, 0, 10, 10 }, src = { 0, 0, 5, 5 };
    EXPECT(GdipBeginContainer(g, &dst, &src, UnitPixel, &st), Ok);
    GdipResetWorldTransform(g);
    EXPECT(GdipEndContainer(g, st), Ok);
    EXPECT(GdipBeginContainer(g, &dst, &src, UnitWorld, &st), InvalidParameter);
    GdipDeleteMatrix(w);
    BYTE data[4] = { 1, 2, 3, 4 };
    EXPECT(GdipComment(g, 4, data), Ok);
    EXPECT(GdipComment(NULL, 4, data), InvalidParameter);
    ARGB nc = 0xff123456;
    EXPECT(GdipGetNearestColor(g, &nc), Ok);
    EXPECT(nc, 0xff123456);   /* a 32 bpp bitmap has every colour */
    EXPECT(GdipResetPageTransform(g), Ok);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
}

/* ------------------------------------------------------------------ ImageAttributes */
static void test_image_attributes(void)
{
    GpBitmap *src = NULL, *dst = NULL;
    GpGraphics *g = NULL;
    GdipCreateBitmapFromScan0(2, 1, 0, PixelFormat32bppARGB, NULL, &src);
    GdipBitmapSetPixel(src, 0, 0, 0xff102030);
    GdipBitmapSetPixel(src, 1, 0, 0xff808080);
    GdipCreateBitmapFromScan0(2, 1, 0, PixelFormat32bppARGB, NULL, &dst);
    GdipGetImageGraphicsContext((GpImage *)dst, &g);
    GpImageAttributes *ia = NULL;
    EXPECT(GdipCreateImageAttributes(&ia), Ok);
    /* a colour key drops the first pixel */
    EXPECT(GdipSetImageAttributesColorKeys(ia, ColorAdjustTypeDefault, TRUE, 0xff000000, 0xff303030), Ok);
    EXPECT(GdipDrawImageRectRectI(g, (GpImage *)src, 0, 0, 2, 1, 0, 0, 2, 1, UnitPixel, ia, NULL, NULL), Ok);
    CHECK(px(dst, 0, 0) >> 24 == 0);
    CHECK(px(dst, 1, 0) == 0xff808080);
    EXPECT(GdipSetImageAttributesColorKeys(ia, 7, TRUE, 0, 0), InvalidParameter);
    /* a remap table, then NoOp for the bitmap type */
    EXPECT(GdipResetImageAttributes(ia, ColorAdjustTypeDefault), Ok);
    ColorMap map = { { 0xff808080 }, { 0xff00ff00 } };
    EXPECT(GdipSetImageAttributesRemapTable(ia, ColorAdjustTypeDefault, TRUE, 1, &map), Ok);
    EXPECT(GdipSetImageAttributesRemapTable(ia, ColorAdjustTypeDefault, TRUE, 0, &map), InvalidParameter);
    GdipGraphicsClear(g, 0);
    GdipDrawImageRectRectI(g, (GpImage *)src, 0, 0, 2, 1, 0, 0, 2, 1, UnitPixel, ia, NULL, NULL);
    EXPECT(px(dst, 1, 0), 0xff00ff00);
    EXPECT(GdipSetImageAttributesNoOp(ia, ColorAdjustTypeBitmap, TRUE), Ok);
    GdipGraphicsClear(g, 0);
    GdipDrawImageRectRectI(g, (GpImage *)src, 0, 0, 2, 1, 0, 0, 2, 1, UnitPixel, ia, NULL, NULL);
    EXPECT(px(dst, 1, 0), 0xff808080);
    /* gamma and threshold */
    EXPECT(GdipResetImageAttributes(ia, ColorAdjustTypeBitmap), Ok);
    EXPECT(GdipResetImageAttributes(ia, ColorAdjustTypeDefault), Ok);
    EXPECT(GdipSetImageAttributesGamma(ia, ColorAdjustTypeDefault, TRUE, 0), InvalidParameter);
    EXPECT(GdipSetImageAttributesThreshold(ia, ColorAdjustTypeDefault, TRUE, 0.6f), Ok);
    GdipGraphicsClear(g, 0);
    GdipDrawImageRectRectI(g, (GpImage *)src, 0, 0, 2, 1, 0, 0, 2, 1, UnitPixel, ia, NULL, NULL);
    EXPECT(px(dst, 1, 0), 0xff000000);
    EXPECT(GdipSetImageAttributesThreshold(ia, ColorAdjustTypeDefault, TRUE, 0.4f), Ok);
    GdipGraphicsClear(g, 0);
    GdipDrawImageRectRectI(g, (GpImage *)src, 0, 0, 2, 1, 0, 0, 2, 1, UnitPixel, ia, NULL, NULL);
    EXPECT(px(dst, 1, 0), 0xffffffff);
    /* the adjusted palette */
    EXPECT(GdipSetImageAttributesThreshold(ia, ColorAdjustTypeDefault, FALSE, 0), Ok);
    EXPECT(GdipSetImageAttributesOutputChannel(ia, ColorAdjustTypeBitmap, TRUE, ColorChannelFlagsK), Ok);
    struct { UINT flags, count; ARGB e[2]; } pal = { 0, 2, { 0xff000000, 0xffffffff } };
    EXPECT(GdipGetImageAttributesAdjustedPalette(ia, (ColorPalette *)&pal, ColorAdjustTypeBitmap), Ok);
    CHECK(pal.e[0] == 0xff000000 && pal.e[1] == 0xffffffff);   /* black: full K ink, white: none */
    EXPECT(GdipGetImageAttributesAdjustedPalette(ia, (ColorPalette *)&pal, ColorAdjustTypeDefault), InvalidParameter);
    EXPECT(GdipSetImageAttributesOutputChannel(ia, ColorAdjustTypeBitmap, TRUE, 9), InvalidParameter);
    EXPECT(GdipSetImageAttributesToIdentity(ia, ColorAdjustTypeBitmap), Ok);
    EXPECT(GdipSetImageAttributesCachedBackground(ia, TRUE), Ok);
    EXPECT(GdipSetImageAttributesCachedBackground(NULL, TRUE), InvalidParameter);
    EXPECT(GdipSetImageAttributesOutputChannelColorProfile(ia, ColorAdjustTypeDefault, TRUE, L"C:\\no\\such.icc"), Win32Error);
    GdipDisposeImageAttributes(ia);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)src);
    GdipDisposeImage((GpImage *)dst);
}

/* DrawImage at 1:1 and whole pixels (the row-copy fast path): offsets, alpha, clipping, SourceCopy */
static void test_blit_fast_path(void)
{
    GpBitmap *src = NULL, *dst = NULL;
    GpGraphics *g = NULL;
    GdipCreateBitmapFromScan0(3, 1, 0, PixelFormat32bppARGB, NULL, &src);
    GdipBitmapSetPixel(src, 0, 0, 0xffff0000);
    GdipBitmapSetPixel(src, 1, 0, 0x800000ff);
    /* pixel 2 stays transparent */
    GdipCreateBitmapFromScan0(8, 4, 0, PixelFormat32bppARGB, NULL, &dst);
    GdipGetImageGraphicsContext((GpImage *)dst, &g);
    GdipGraphicsClear(g, 0xffffffff);
    EXPECT(GdipDrawImageI(g, (GpImage *)src, 3, 2), Ok);
    EXPECT(px(dst, 3, 2), 0xffff0000);
    ARGB c = px(dst, 4, 2);
    CHECK((c & 0xff) == 0xff && ((c >> 16) & 0xff) >= 0x7e && ((c >> 16) & 0xff) <= 0x80);   /* half blue over white */
    EXPECT(px(dst, 5, 2), 0xffffffff);   /* transparent: untouched */
    EXPECT(px(dst, 2, 2), 0xffffffff);
    /* clipped to x < 4 */
    GdipGraphicsClear(g, 0xffffffff);
    GdipSetClipRectI(g, 0, 0, 4, 4, CombineModeReplace);
    GdipDrawImageI(g, (GpImage *)src, 3, 0);
    CHECK(px(dst, 3, 0) == 0xffff0000 && px(dst, 4, 0) == 0xffffffff);
    GdipResetClip(g);
    /* a source rect inside the image, drawn at the edge of the target */
    GdipGraphicsClear(g, 0xffffffff);
    EXPECT(GdipDrawImagePointRectI(g, (GpImage *)src, 7, 3, 1, 0, 2, 1, UnitPixel), Ok);
    c = px(dst, 7, 3);
    CHECK((c & 0xff) == 0xff && (c >> 24) == 0xff);
    /* SourceCopy copies alpha too */
    GdipSetCompositingMode(g, CompositingModeSourceCopy);
    GdipDrawImageI(g, (GpImage *)src, 0, 1);
    EXPECT(px(dst, 2, 1) >> 24, 0);
    EXPECT(px(dst, 1, 1), 0x800000ff);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)src);
    GdipDisposeImage((GpImage *)dst);
}

/* ------------------------------------------------------------------ fonts and text */
static void test_fonts_text(void)
{
    GpFontCollection *inst = NULL, *inst2 = NULL, *priv = NULL;
    EXPECT(GdipNewInstalledFontCollection(&inst), Ok);
    EXPECT(GdipNewInstalledFontCollection(&inst2), Ok);
    CHECK(inst == inst2);   /* one shared collection */
    INT n = 0, found = 0;
    EXPECT(GdipGetFontCollectionFamilyCount(inst, &n), Ok);
    CHECK(n > 0);
    GpFontFamily *fams[4];
    EXPECT(GdipGetFontCollectionFamilyList(inst, 4, fams, &found), Ok);
    CHECK(found == (n < 4 ? n : 4));
    for (INT i = 0; i < found; i++) GdipDeleteFontFamily(fams[i]);
    EXPECT(GdipNewInstalledFontCollection(NULL), InvalidParameter);
    EXPECT(GdipNewPrivateFontCollection(&priv), Ok);
    EXPECT(GdipGetFontCollectionFamilyCount(priv, &n), Ok);
    EXPECT(n, 0);
    static const BYTE junk[16] = "not a font";
    EXPECT(GdipPrivateAddMemoryFont(priv, junk, sizeof junk), FileNotFound);
    EXPECT(GdipPrivateAddMemoryFont(priv, NULL, 16), InvalidParameter);
    EXPECT(GdipPrivateAddFontFile(priv, L"C:\\no\\such\\font.ttf"), FileNotFound);
    GpFontFamily *ff = NULL;
    EXPECT(GdipCreateFontFamilyFromName(L"Arial", priv, &ff), FontFamilyNotFound);   /* not in the private one */
    EXPECT(GdipDeletePrivateFontCollection(&priv), Ok);
    CHECK(priv == NULL);

    GdipGetGenericFontFamilySansSerif(&ff);
    GpFontFamily *ff_serif = NULL, *ff_mono = NULL;
    EXPECT(GdipGetGenericFontFamilySerif(&ff_serif), Ok);
    EXPECT(GdipGetGenericFontFamilyMonospace(&ff_mono), Ok);
    WCHAR gname[32] = { 0 };
    EXPECT(GdipGetFamilyName(ff, gname, 0), Ok);
    CHECK(gname[0] != 0);
    EXPECT(GdipGetFamilyName(ff_serif, gname, 0), Ok);
    CHECK(gname[0] != 0);
    EXPECT(GdipGetFamilyName(ff_mono, gname, 0), Ok);
    CHECK(gname[0] != 0);
    GdipDeleteFontFamily(ff_serif);
    GdipDeleteFontFamily(ff_mono);
    UINT16 em = 0, asc = 0, desc = 0, ls = 0;
    EXPECT(GdipGetEmHeight(ff, FontStyleRegular, &em), Ok);
    EXPECT(GdipGetCellAscent(ff, FontStyleRegular, &asc), Ok);
    EXPECT(GdipGetCellDescent(ff, FontStyleRegular, &desc), Ok);
    EXPECT(GdipGetLineSpacing(ff, FontStyleRegular, &ls), Ok);
    CHECK(em >= 1000 && asc > 0 && desc > 0 && ls >= asc + desc);
    EXPECT(GdipGetEmHeight(NULL, FontStyleRegular, &em), InvalidParameter);
    BOOL avail = FALSE;
    EXPECT(GdipIsStyleAvailable(ff, FontStyleBold, &avail), Ok);
    CHECK(avail);
    GpFont *font = NULL;
    EXPECT(GdipCreateFont(ff, 20, FontStyleRegular, UnitPixel, &font), Ok);
    REAL h = 0;
    EXPECT(GdipGetFontHeightGivenDPI(font, 96, &h), Ok);
    CHECK(CLOSE_TO(h, 20.0 * ls / em));
    LOGFONTA lfa;
    GpBitmap *b = NULL;
    GpGraphics *g = NULL;
    GdipCreateBitmapFromScan0(200, 60, 0, PixelFormat32bppARGB, NULL, &b);
    GdipGetImageGraphicsContext((GpImage *)b, &g);
    EXPECT(GdipGetLogFontA(font, g, &lfa), Ok);
    CHECK(lfa.lfHeight == -20 && lfa.lfFaceName[0]);
    EXPECT(GdipGetLogFontA(font, NULL, &lfa), InvalidParameter);

    /* string formats */
    GpStringFormat *sf = NULL;
    GdipCreateStringFormat(0, LANG_NEUTRAL, &sf);
    REAL tabs[3] = { 10, 20, 30 }, gt[3], first = -1;
    EXPECT(GdipSetStringFormatTabStops(sf, -1, 3, tabs), NotImplemented);
    EXPECT(GdipSetStringFormatTabStops(sf, 5, 3, tabs), Ok);
    EXPECT(GdipGetStringFormatTabStopCount(sf, &n), Ok);
    EXPECT(n, 3);
    EXPECT(GdipGetStringFormatTabStops(sf, 3, &first, gt), Ok);
    CHECK(first == 5 && gt[2] == 30);
    EXPECT(GdipSetStringFormatTabStops(sf, 0, 3, NULL), InvalidParameter);
    LANGID lang = 0;
    StringDigitSubstitute sub = 0;
    EXPECT(GdipSetStringFormatDigitSubstitution(sf, LANG_ARABIC, StringDigitSubstituteNational), Ok);
    EXPECT(GdipGetStringFormatDigitSubstitution(sf, &lang, &sub), Ok);
    CHECK(lang == LANG_ARABIC && sub == StringDigitSubstituteNational);
    CharacterRange ranges[2] = { { 0, 2 }, { 3, 2 } };
    EXPECT(GdipSetStringFormatMeasurableCharacterRanges(sf, 2, ranges), Ok);
    EXPECT(GdipGetStringFormatMeasurableCharacterRangeCount(sf, &n), Ok);
    EXPECT(n, 2);
    GpRegion *rg[2];
    GdipCreateRegion(&rg[0]); GdipCreateRegion(&rg[1]);
    GpRectF lay = { 0, 0, 200, 60 }, bb0, bb1;
    typedef GpStatus (WINAPI *mcr_t)(GpGraphics *, const WCHAR *, INT, const GpFont *, const GpRectF *, const GpStringFormat *, INT, GpRegion **);
    mcr_t GdipMeasureCharacterRanges = GP(mcr_t, "GdipMeasureCharacterRanges");
    EXPECT(GdipMeasureCharacterRanges(g, L"ab cd", 5, font, &lay, sf, 2, rg), Ok);
    GdipGetRegionBounds(rg[0], g, &bb0);
    GdipGetRegionBounds(rg[1], g, &bb1);
    CHECK(bb0.Width > 0 && bb1.X > bb0.X + bb0.Width - 0.5f && CLOSE_TO(bb0.Y, bb1.Y));
    EXPECT(GdipMeasureCharacterRanges(g, L"ab cd", 5, font, &lay, sf, 1, rg), InvalidParameter);   /* too few regions */
    CharacterRange past = { 3, 9 };
    GdipSetStringFormatMeasurableCharacterRanges(sf, 1, &past);
    EXPECT(GdipMeasureCharacterRanges(g, L"ab cd", 5, font, &lay, sf, 1, rg), InvalidParameter);
    GdipDeleteRegion(rg[0]); GdipDeleteRegion(rg[1]);

    /* driver strings: glyphs at positions */
    PointF pos[2] = { { 10, 30 }, { 30, 30 } };
    RectF box;
    EXPECT(GdipMeasureDriverString(g, (const UINT16 *)L"AB", 2, font, pos, DriverStringOptionsCmapLookup, NULL, &box), Ok);
    CHECK(box.X >= 9 && box.Width > 20 && box.Y < 30 && box.Y + box.Height > 30);
    /* unknown option bits are ignored (Windows: Wine gdiplus:graphics test_GdipMeasureDriverString, flag 0x100) */
    EXPECT(GdipMeasureDriverString(g, (const UINT16 *)L"AB", 2, font, pos, 0x100, NULL, &box), Ok);
    EXPECT(GdipMeasureDriverString(g, (const UINT16 *)L"AB", -2, font, pos, 0, NULL, &box), InvalidParameter);
    GpSolidFill *black = NULL;
    GdipCreateSolidFill(0xff000000, &black);
    EXPECT(GdipDrawDriverString(g, (const UINT16 *)L"AB", 2, font, (GpBrush *)black, pos, DriverStringOptionsCmapLookup, NULL), Ok);
    int ink = 0;
    for (int y = 10; y < 32; y++) for (int x = 10; x < 50; x++) ink += (px(b, x, y) >> 24) > 0x80;
    CHECK(ink > 20);
    EXPECT(GdipDrawDriverString(g, (const UINT16 *)L"AB", 2, font, NULL, pos, 0, NULL), InvalidParameter);

    /* text as outlines */
    GpPath *path = NULL;
    GdipCreatePath(FillModeAlternate, &path);
    RectF pr = { 0, 0, 100, 40 };
    EXPECT(GdipAddPathString(path, L"A", 1, ff, FontStyleRegular, 20, &pr, NULL), Ok);
    INT pc = 0;
    GdipGetPointCount(path, &pc);
    CHECK(pc > 4);
    RectF pb;
    GdipGetPathWorldBounds(path, &pb, NULL, NULL);
    CHECK(pb.Height > 8 && pb.Height < 22 && pb.Y > 0);
    EXPECT(GdipAddPathString(path, L"A", 1, NULL, FontStyleRegular, 20, &pr, NULL), InvalidParameter);
    /* WarpPath: the square onto a doubled parallelogram */
    GdipResetPath(path);
    GdipAddPathLine(path, 10, 10, 10, 10);
    GpPointF dstp[3] = { { 0, 0 }, { 20, 0 }, { 0, 20 } };
    EXPECT(GdipWarpPath(path, NULL, dstp, 3, 0, 0, 10, 10, WarpModePerspective, 0.25f), Ok);
    GpPointF wp[2];
    GdipGetPathPoints(path, wp, 2);
    CHECK(CLOSE_TO(wp[0].X, 20) && CLOSE_TO(wp[0].Y, 20));
    EXPECT(GdipWarpPath(path, NULL, NULL, 3, 0, 0, 10, 10, WarpModePerspective, 0.25f), InvalidParameter);
    EXPECT(GdipWindingModeOutline(path, NULL, 0.25f), Ok);
    FillMode fm = 0;
    GdipGetPathFillMode(path, &fm);
    EXPECT(fm, FillModeWinding);
    GdipDeletePath(path);
    GdipDeleteBrush((GpBrush *)black);
    GdipDeleteStringFormat(sf);
    GdipDeleteFont(font);
    GdipDeleteFontFamily(ff);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
}

/* ------------------------------------------------------------------ metafiles */
typedef BOOL (CALLBACK *enum_proc_t)(EmfPlusRecordType, UINT, UINT, const BYTE *, void *);
static GpMetafile *enum_mf;
static int enum_records, enum_header;
static BOOL CALLBACK enum_cb(EmfPlusRecordType type, UINT flags, UINT size, const BYTE *data, void *user)
{
    /* a size that wrapped the record length overran the heap (review 261 L1) */
    if (!enum_records) EXPECT(GdipPlayMetafileRecord(enum_mf, EmfRecordTypeSetPixelV, 0, 0xfffffff8u, data ? data : (const BYTE *)&size), InvalidParameter);
    enum_records++;
    if (type == EmfRecordTypeHeader) enum_header++;
    EXPECT(GdipPlayMetafileRecord(enum_mf, type, flags, size, data), Ok);
    return TRUE;
}
static void test_metafiles(void)
{
    HDC ref = CreateCompatibleDC(NULL);
    GpMetafile *mf = NULL;
    GpRectF frame = { 0, 0, 20, 10 };
    EXPECT(GdipRecordMetafile(NULL, EmfTypeEmfOnly, &frame, MetafileFrameUnitPixel, NULL, &mf), InvalidParameter);
    EXPECT(GdipRecordMetafile(ref, 2, &frame, MetafileFrameUnitPixel, NULL, &mf), InvalidParameter);
    EXPECT(GdipRecordMetafile(ref, EmfTypeEmfOnly, &frame, 1, NULL, &mf), InvalidParameter);
    EXPECT(GdipRecordMetafile(ref, EmfTypeEmfOnly, &frame, MetafileFrameUnitPixel, L"test", &mf), Ok);
    UINT dpi = 0;
    EXPECT(GdipGetMetafileDownLevelRasterizationLimit(mf, &dpi), Ok);
    EXPECT(dpi, 96);
    EXPECT(GdipSetMetafileDownLevelRasterizationLimit(mf, 5), InvalidParameter);
    EXPECT(GdipSetMetafileDownLevelRasterizationLimit(mf, 0), Ok);
    HENHMETAFILE hemf = NULL;
    EXPECT(GdipGetHemfFromMetafile(mf, &hemf), InvalidParameter);   /* still recording */
    GpGraphics *g = NULL;
    EXPECT(GdipGetImageGraphicsContext((GpImage *)mf, &g), Ok);
    GpSolidFill *red = NULL;
    GdipCreateSolidFill(0xffff0000, &red);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)red, 0, 0, 10, 10), Ok);
    GdipDeleteGraphics(g);   /* ends the recording */
    EXPECT(GdipGetMetafileDownLevelRasterizationLimit(mf, &dpi), WrongState);
    ImageType it = 0;
    EXPECT(GdipGetImageType((GpImage *)mf, &it), Ok);
    EXPECT(it, ImageTypeMetafile);
    MetafileHeader mh;
    EXPECT(GdipGetMetafileHeaderFromMetafile(mf, &mh), Ok);
    EXPECT(mh.Type, MetafileTypeEmf);
    CHECK(abs(mh.Width - 20) <= 1 && abs(mh.Height - 10) <= 1);
    EXPECT(GdipGetMetafileHeaderFromMetafile(NULL, &mh), InvalidParameter);
    EXPECT(GdipGetImageGraphicsContext((GpImage *)mf, &g), OutOfMemory);   /* no longer recording */
    EXPECT(GdipGetHemfFromMetafile(mf, &hemf), Ok);
    CHECK(hemf != NULL);
    EXPECT(GdipGetHemfFromMetafile(mf, &hemf), InvalidParameter);   /* handed out */
    GdipDisposeImage((GpImage *)mf);

    MetafileHeader eh;
    EXPECT(GdipGetMetafileHeaderFromEmf(hemf, &eh), Ok);
    EXPECT(eh.Type, MetafileTypeEmf);
    EXPECT(GdipGetMetafileHeaderFromEmf(NULL, &eh), InvalidParameter);
    UINT wsize = GdipEmfToWmfBits(hemf, 0, NULL, MM_ANISOTROPIC, EmfToWmfBitsFlagsIncludePlaceable);
    CHECK(wsize > 22 + 18);
    BYTE *wb = malloc(wsize);
    EXPECT(GdipEmfToWmfBits(hemf, wsize, wb, MM_ANISOTROPIC, EmfToWmfBitsFlagsIncludePlaceable), wsize);
    CHECK(*(DWORD *)wb == 0x9ac6cdd7);
    free(wb);
    EXPECT(GdipCreateMetafileFromEmf(NULL, FALSE, &mf), InvalidParameter);
    EXPECT(GdipCreateMetafileFromEmf(hemf, TRUE, &mf), Ok);
    /* drawn: red on the left half */
    GpBitmap *b = NULL;
    GdipCreateBitmapFromScan0(20, 10, 0, PixelFormat32bppARGB, NULL, &b);
    GdipGetImageGraphicsContext((GpImage *)b, &g);
    EXPECT(GdipDrawImageRectI(g, (GpImage *)mf, 0, 0, 20, 10), Ok);
    CHECK(px(b, 3, 5) == 0xffff0000);
    CHECK((px(b, 17, 5) >> 24) == 0);
    /* enumeration: every record reaches the callback; played records are drawn */
    GdipGraphicsClear(g, 0);
    enum_mf = mf;
    GpRectF dst = { 0, 0, 20, 10 };
    typedef GpStatus (WINAPI *enum_rect_t)(GpGraphics *, GpMetafile *, const GpRectF *, enum_proc_t, void *, GpImageAttributes *);
    enum_rect_t er = GP(enum_rect_t, "GdipEnumerateMetafileDestRect");
    EXPECT(er(g, mf, &dst, enum_cb, NULL, NULL), Ok);
    CHECK(enum_records >= 3 && enum_header == 1);
    CHECK(px(b, 3, 5) == 0xffff0000);
    EXPECT(er(g, mf, NULL, enum_cb, NULL, NULL), InvalidParameter);
    EXPECT(GdipPlayMetafileRecord(mf, EmfRecordTypeHeader, 0, 0, NULL), InvalidParameter);   /* not enumerating */
    GpImage *clone = NULL;
    EXPECT(GdipCloneImage((GpImage *)mf, &clone), Ok);
    EXPECT(GdipGetImageType(clone, &it), Ok);
    EXPECT(it, ImageTypeMetafile);
    GdipDisposeImage(clone);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    GdipDisposeImage((GpImage *)mf);
    EXPECT(GdipCreateMetafileFromFile(L"C:\\no\\such.emf", &mf), GenericError);

    /* a frame of +-2e9 (0.01 mm): its pixel size is computed without LONG overflow, the header keeps it, the raster
     * is capped at 64 Mpx (review 261 M4: the subtraction overflowed; 32768+ px failed with OutOfMemory) */
    DWORD e[27] = { 1, 88 };
    LONG *fr = (LONG *)&e[6];
    fr[0] = fr[1] = -2000000000; fr[2] = fr[3] = 2000000000;
    e[10] = 0x464d4520; e[11] = 0x10000; e[12] = 108; e[13] = 2; e[14] = 1; /* sHandles >= 1 */
    e[18] = e[19] = 960; e[20] = e[21] = 254;   /* szlDevice, szlMillimeters: 96 dpi */
    DWORD eof[5] = { 14, 20, 0, 16, 20 };
    memcpy(&e[22], eof, sizeof eof);
    HENHMETAFILE big = SetEnhMetaFileBits(sizeof e, (const BYTE *)e);
    CHECK(big != NULL);
    EXPECT(GdipCreateMetafileFromEmf(big, TRUE, &mf), Ok);
    if (mf) {
        EXPECT(GdipGetMetafileHeaderFromMetafile(mf, &mh), Ok);
        CHECK(abs(mh.Width - 151181102) <= 1 && abs(mh.Height - 151181102) <= 1);
        UINT iw = 0, ih = 0;
        GdipGetImageWidth((GpImage *)mf, &iw);
        GdipGetImageHeight((GpImage *)mf, &ih);
        CHECK(iw > 4096 && iw == ih && (unsigned long long)iw * ih <= 64ull << 20);
        GdipDisposeImage((GpImage *)mf);
    }
    /* about 2^31 x 1 px (1300 dpi): the side clamped up to 1 px does not let the other keep 3.7e8 px (review 261 R-M1) */
    fr[0] = -2000000000; fr[2] = 2000000000; fr[1] = fr[3] = 0;
    e[18] = 13000; e[19] = 960;
    mf = NULL;
    big = SetEnhMetaFileBits(sizeof e, (const BYTE *)e);
    CHECK(big != NULL);
    EXPECT(GdipCreateMetafileFromEmf(big, TRUE, &mf), Ok);
    if (mf) {
        EXPECT(GdipGetMetafileHeaderFromMetafile(mf, &mh), Ok);
        CHECK(mh.Width > 2000000000 && mh.Height <= 2);
        UINT iw = 0, ih = 0;
        GdipGetImageWidth((GpImage *)mf, &iw);
        GdipGetImageHeight((GpImage *)mf, &ih);
        CHECK(ih >= 1 && (unsigned long long)iw * ih <= 64ull << 20);
        GdipDisposeImage((GpImage *)mf);
    }
    /* the tall case, 1 x about 2^31 px: no 0 px side, no division by it (review 261 re-check) */
    fr[1] = -2000000000; fr[3] = 2000000000; fr[0] = fr[2] = 0;
    e[18] = 960; e[19] = 13000;
    mf = NULL;
    big = SetEnhMetaFileBits(sizeof e, (const BYTE *)e);
    CHECK(big != NULL);
    EXPECT(GdipCreateMetafileFromEmf(big, TRUE, &mf), Ok);
    if (mf) {
        EXPECT(GdipGetMetafileHeaderFromMetafile(mf, &mh), Ok);
        CHECK(mh.Height > 2000000000 && mh.Width <= 2);
        UINT iw = 0, ih = 0;
        GdipGetImageWidth((GpImage *)mf, &iw);
        GdipGetImageHeight((GpImage *)mf, &ih);
        printf("tall: header %d x %d, raster %u x %u\n", mh.Width, mh.Height, iw, ih);
        CHECK(iw >= 1 && ih >= 1 && (unsigned long long)iw * ih <= 64ull << 20);
        GdipDisposeImage((GpImage *)mf);
    }
    GdipDeleteBrush((GpBrush *)red);
    DeleteDC(ref);
}

/* Wave 831 regressions, each against Windows as Wine's gdiplus conformance tests record it */
static void test_wine_contracts(void)
{
    /* region data keeps the combine tree as called (rect & rect is not merged) and writes paths as 0xdbc01002 */
    GpRegion *rg = NULL;
    GpRectF r1 = { 0, 0, 10, 10 }, r2 = { 5, 5, 10, 10 };
    UINT size = 0;
    EXPECT(GdipCreateRegionRect(&r1, &rg), Ok);
    EXPECT(GdipCombineRegionRect(rg, &r2, CombineModeIntersect), Ok);
    EXPECT(GdipGetRegionDataSize(rg, &size), Ok);
    CHECK(size == 60);   /* header 16, combine op 4, two rect nodes of 20 */
    GdipDeleteRegion(rg);
    GpPath *path = NULL;
    GdipCreatePath(FillModeAlternate, &path);
    GdipAddPathRectangle(path, 1, 2, 3, 4);
    EXPECT(GdipCreateRegionPath(path, &rg), Ok);
    BYTE buf[256] = { 0 };
    UINT got = 0;
    EXPECT(GdipGetRegionData(rg, buf, sizeof buf, &got), Ok);
    DWORD v = 0;
    memcpy(&v, buf + 24, 4);
    CHECK(got > 28 && v == 0xdbc01002);
    GdipDeleteRegion(rg);
    /* an HRGN, even a single rectangle, converts to a path node */
    HRGN h = CreateRectRgn(0, 0, 10, 10);
    EXPECT(GdipCreateRegionHrgn(h, &rg), Ok);
    EXPECT(GdipGetRegionData(rg, buf, sizeof buf, &got), Ok);
    memcpy(&v, buf + 16, 4);
    CHECK(v == 0x10000001 /* RegionDataPath */);
    GdipDeleteRegion(rg);
    DeleteObject(h);
    /* rev-831: a small region excluding a bigger one is stored swapped; a translate kept the swapped op but dropped
     * the flag, so the data then said Complement */
    GpRegion *big = NULL;
    GpRectF r3 = { 20, 20, 5, 5 };
    EXPECT(GdipCreateRegionRect(&r1, &big), Ok);
    EXPECT(GdipCombineRegionRect(big, &r3, CombineModeUnion), Ok);
    EXPECT(GdipCreateRegionRect(&r2, &rg), Ok);
    EXPECT(GdipCombineRegionRegion(rg, big, CombineModeExclude), Ok);
    EXPECT(GdipTranslateRegion(rg, 3, 4), Ok);
    EXPECT(GdipGetRegionData(rg, buf, sizeof buf, &got), Ok);
    memcpy(&v, buf + 16, 4);
    CHECK(got > 20 && v == CombineModeExclude);
    GdipDeleteRegion(rg);
    GdipDeleteRegion(big);

    /* world bounds: fewer than 2 points have none; Win11 26100 expands a 2-point line by pen width w per side */
    GpRectF b;
    GpPen *pen = NULL;
    GdipCreatePen1(0xff000000, 4, UnitPixel, &pen);
    GdipResetPath(path);
    GdipAddPathLine(path, 0, 0, 10, 0);
    EXPECT(GdipGetPathWorldBounds(path, &b, NULL, pen), Ok);
    CHECK(fabsf(b.Y + 4) < 0.01f && fabsf(b.Height - 8) < 0.01f);
    GdipDeletePath(path);

    GpBitmap *bmp = NULL;
    GpGraphics *g = NULL;
    EXPECT(GdipCreateBitmapFromScan0(16, 16, 0, PixelFormat32bppARGB, NULL, &bmp), Ok);
    EXPECT(GdipGetImageGraphicsContext((GpImage *)bmp, &g), Ok);
    /* SaveGraphics and BeginContainer states do not end each other */
    GraphicsContainer c = 0;
    GraphicsState st = 0;
    REAL scale = 0;
    EXPECT(GdipSetPageScale(g, 2), Ok);
    EXPECT(GdipBeginContainer2(g, &c), Ok);
    EXPECT(GdipSetPageScale(g, 3), Ok);
    EXPECT(GdipRestoreGraphics(g, c), Ok);
    GdipGetPageScale(g, &scale);
    CHECK(scale == 3);
    EXPECT(GdipSaveGraphics(g, &st), Ok);
    EXPECT(GdipSetPageScale(g, 4), Ok);
    EXPECT(GdipEndContainer(g, st), Ok);
    GdipGetPageScale(g, &scale);
    CHECK(scale == 4);
    EXPECT(GdipRestoreGraphics(g, st), Ok);
    GdipGetPageScale(g, &scale);
    CHECK(scale == 3);
    EXPECT(GdipEndContainer(g, c), Ok);
    GdipGetPageScale(g, &scale);
    CHECK(scale == 2);
    /* a graphics with its DC out reports ObjectBusy before checking the value */
    HDC hdc = NULL;
    EXPECT(GdipGetDC(g, &hdc), Ok);
    EXPECT(GdipSetPageScale(g, -1), ObjectBusy);
    EXPECT(GdipSetSmoothingMode(g, (SmoothingMode)1000), ObjectBusy);
    EXPECT(GdipReleaseDC(g, hdc), Ok);
    EXPECT(GdipSetPageScale(g, -1), InvalidParameter);
    /* closed curves of 1 and 2 points fill (nothing / a lens); integer wrappers report a negative count as OutOfMemory */
    GpSolidFill *br = NULL;
    GdipCreateSolidFill(0xff00ff00, &br);
    GpPointF pf[2] = { { 1, 1 }, { 10, 10 } };
    GpPoint pi[2] = { { 1, 1 }, { 10, 10 } };
    EXPECT(GdipFillClosedCurve2(g, (GpBrush *)br, pf, 1, 0.5f, FillModeAlternate), Ok);
    EXPECT(GdipFillClosedCurve2(g, (GpBrush *)br, pf, 2, 0.5f, FillModeAlternate), Ok);
    EXPECT(GdipFillClosedCurve2(g, (GpBrush *)br, pf, 0, 0.5f, FillModeAlternate), InvalidParameter);
    EXPECT(GdipFillClosedCurve2I(g, (GpBrush *)br, pi, -1, 0.5f, FillModeAlternate), OutOfMemory);
    EXPECT(GdipDrawBeziersI(g, pen, pi, -1), OutOfMemory);
    EXPECT(GdipDrawCurve2I(g, pen, pi, -1, 0.5f), OutOfMemory);
    EXPECT(GdipDrawClosedCurve2I(g, pen, pi, -1, 0.5f), OutOfMemory);
    EXPECT(GdipDrawBeziersI(g, pen, pi, 0), InvalidParameter);
    EXPECT(GdipDrawBeziersI(g, pen, NULL, 4), InvalidParameter);
    GdipDeleteBrush((GpBrush *)br);
    /* a rotated world: GetLogFontW reports the baseline angle as escapement */
    GpFontFamily *fam = NULL, *fam2 = NULL, *fam3 = NULL;
    GpFont *font = NULL;
    LOGFONTW lf;
    EXPECT(GdipGetGenericFontFamilySansSerif(&fam), Ok);
    EXPECT(GdipCreateFont(fam, 12, FontStyleRegular, UnitPixel, &font), Ok);
    EXPECT(GdipRotateWorldTransform(g, 90, MatrixOrderPrepend), Ok);
    EXPECT(GdipGetLogFontW(font, g, &lf), Ok);
    CHECK(lf.lfEscapement == 2700 && lf.lfOrientation == 2700);
    /* family objects are shared: clones and GetFamily hand out the same one, deleting it keeps it alive */
    EXPECT(GdipCloneFontFamily(fam, &fam2), Ok);
    CHECK(fam2 == fam);
    EXPECT(GdipGetFamily(font, &fam3), Ok);
    CHECK(fam3 == fam);
    EXPECT(GdipDeleteFontFamily(fam2), Ok);
    EXPECT(GdipDeleteFontFamily(fam3), Ok);
    WCHAR fname[LF_FACESIZE] = { 0 };
    EXPECT(GdipGetFamilyName(fam, fname, LANG_NEUTRAL), Ok);   /* the first reference still holds it */
    CHECK(fname[0] != 0);
    EXPECT(GdipDeleteFontFamily(NULL), InvalidParameter);
    EXPECT(GdipCloneFontFamily(NULL, &fam2), InvalidParameter);
    CHECK(fam2 == NULL);
    /* a family of a private collection outlives the collection until its last delete (Wine gdiplus:font) */
    WCHAR fdir[MAX_PATH], fpath[MAX_PATH];
    WIN32_FIND_DATAW fd;
    GetWindowsDirectoryW(fdir, MAX_PATH);
    lstrcatW(fdir, L"\\Fonts\\");
    lstrcpyW(fpath, fdir); lstrcatW(fpath, L"*.ttf");
    HANDLE fh = FindFirstFileW(fpath, &fd);
    if (fh != INVALID_HANDLE_VALUE) {
        FindClose(fh);
        lstrcpyW(fpath, fdir); lstrcatW(fpath, fd.cFileName);
        GpFontCollection *priv = NULL;
        GpFontFamily *pf = NULL, *pc = NULL;
        INT nf = 0;
        EXPECT(GdipNewPrivateFontCollection(&priv), Ok);
        if (GdipPrivateAddFontFile(priv, fpath) == Ok && GdipGetFontCollectionFamilyList(priv, 1, &pf, &nf) == Ok && nf == 1) {
            EXPECT(GdipCloneFontFamily(pf, &pc), Ok);
            CHECK(pc == pf);
            EXPECT(GdipDeleteFontFamily(pf), Ok);
            EXPECT(GdipDeletePrivateFontCollection(&priv), Ok);
            EXPECT(GdipGetFamilyName(pc, fname, LANG_NEUTRAL), Ok);
            EXPECT(GdipDeleteFontFamily(pc), Ok);
        } else EXPECT(GdipDeletePrivateFontCollection(&priv), Ok);
    }
    GdipDeleteFont(font);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)bmp);
    GdipDeletePen(pen);

    /* 16 bpp RGB bitmaps: the nearest colour drops the low channel bits and is opaque */
    static const struct { PixelFormat f; ARGB want; } nc[] = {
        { PixelFormat16bppRGB565, 0xff103450 }, { PixelFormat16bppRGB555, 0xff103050 }, { PixelFormat32bppARGB, 0x80123456 } };
    for (unsigned i = 0; i < sizeof nc / sizeof nc[0]; i++) {
        bmp = NULL; g = NULL;
        EXPECT(GdipCreateBitmapFromScan0(4, 4, 0, nc[i].f, NULL, &bmp), Ok);
        EXPECT(GdipGetImageGraphicsContext((GpImage *)bmp, &g), Ok);
        ARGB col = 0x80123456;
        EXPECT(GdipGetNearestColor(g, &col), Ok);
        CHECK(col == nc[i].want);
        GdipDeleteGraphics(g);
        GdipDisposeImage((GpImage *)bmp);
    }

    /* an 8 bpp DIB section becomes an indexed bitmap with its colour table, opaque */
    struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } bi = { { sizeof(BITMAPINFOHEADER), 4, 4, 1, 8, BI_RGB } };
    bi.pal[1].rgbRed = 0x12; bi.pal[1].rgbGreen = 0x34; bi.pal[1].rgbBlue = 0x56;
    void *bits = NULL;
    HBITMAP hb = CreateDIBSection(NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
    PixelFormat pfmt = 0;
    bmp = NULL;
    EXPECT(GdipCreateBitmapFromHBITMAP(hb, NULL, &bmp), Ok);
    GdipGetImagePixelFormat((GpImage *)bmp, &pfmt);
    CHECK(pfmt == PixelFormat8bppIndexed);
    INT psize = 0;
    EXPECT(GdipGetImagePaletteSize((GpImage *)bmp, &psize), Ok);
    BYTE pbuf[sizeof(ColorPalette) + 256 * sizeof(ARGB)];
    ColorPalette *cp = (ColorPalette *)pbuf;
    if (psize > 0 && psize <= (INT)sizeof pbuf) {
        EXPECT(GdipGetImagePalette((GpImage *)bmp, cp, psize), Ok);
        CHECK(cp->Count >= 2 && cp->Entries[1] == 0xff123456);
    } else CHECK(0);
    GdipDisposeImage((GpImage *)bmp);
    DeleteObject(hb);
    hb = CreateBitmap(4, 4, 1, 1, NULL);
    bmp = NULL;
    EXPECT(GdipCreateBitmapFromHBITMAP(hb, NULL, &bmp), Ok);
    GdipGetImagePixelFormat((GpImage *)bmp, &pfmt);
    CHECK(pfmt == PixelFormat1bppIndexed);
    GdipDisposeImage((GpImage *)bmp);
    DeleteObject(hb);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitialize(NULL);
    GdiplusStartupInput in = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok;
    if (GdiplusStartup(&tok, &in, NULL) != Ok) { printf("FAIL: GdiplusStartup\n"); return 1; }
    gp = GetModuleHandleA("gdiplus.dll");
    if (!gp) { printf("FAIL: no gdiplus module\n"); return 1; }
    test_exports();
    test_properties();
    test_rotate_flip();
    test_line_gradient();
    test_path_gradient();
    test_pens_matrices();
    test_image_attributes();
    test_blit_fast_path();
    test_fonts_text();
    test_metafiles();
    test_encoder_params();
    test_wine_contracts();
    GdiplusShutdown(tok);
    if (!fails) printf("GDIPLUSEXT OK\n");
    return fails != 0;
}
