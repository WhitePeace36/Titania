/* gdiplus: startup, decoding PNG/JPEG/BMP from files and strict streams (no read at or past the end, Guild Wars 2's
 * pattern), LockBits formats, drawing to bitmaps and DIB HDCs with pixel checks, codec lists, saving and round trips,
 * the status codes of invalid calls, and NotImplemented from the exports Titania does not implement. */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <float.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <gdiplus.h>
#include "strict_stream.h"

static int fails;
static BOOL jpeg_enc;   /* the JPEG codecs need libjpeg-turbo of the process' architecture */
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define EXPECT(e, want) do { int st_ = (int)(e); if (st_ != (int)(want)) { printf("FAIL line %d: %s = %d, want %d\n", __LINE__, #e, st_, (int)(want)); fails++; } } while (0)
#define CLOSE(a, b, tol) (abs((int)(a) - (int)(b)) <= (tol))

/* 3x2 RGBA: red, green (alpha 0x80), blue / white, black, transparent */
static const BYTE png_rgba[] = {0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x02,0x08,0x06,0x00,0x00,0x00,0x9d,0x74,0x66,0x1a,0x00,0x00,0x00,0x19,0x49,0x44,0x41,0x54,0x78,0x9c,0x63,0xf8,0xcf,0xc0,0xf0,0x1f,0x08,0x1b,0x80,0x14,0x90,0x06,0x02,0x06,0x90,0x00,0x10,0x00,0x00,0x97,0x8b,0x0a,0x77,0xb6,0x09,0x80,0xd4,0x00,0x00,0x00,0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82};
/* 2x2 RGB: red, green / blue, (16,32,48) */
static const BYTE png_rgb[] = {0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x02,0x08,0x02,0x00,0x00,0x00,0xfd,0xd4,0x9a,0x73,0x00,0x00,0x00,0x13,0x49,0x44,0x41,0x54,0x78,0x9c,0x63,0xf8,0xcf,0xc0,0xc0,0x00,0xc2,0x0c,0xff,0x05,0x14,0x0c,0x00,0x1a,0x94,0x03,0x5e,0xdc,0x92,0xdb,0xe9,0x00,0x00,0x00,0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82};
/* 2x1 8 bit grey: 0x40, 0xc0 */
static const BYTE png_gray8[] = {0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x01,0x08,0x00,0x00,0x00,0x00,0xd1,0x49,0x20,0x56,0x00,0x00,0x00,0x0b,0x49,0x44,0x41,0x54,0x78,0x9c,0x63,0x70,0x38,0x00,0x00,0x01,0x43,0x01,0x01,0x05,0x11,0x77,0x7c,0x00,0x00,0x00,0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82};
/* 2x1 8 bit palette: (10,20,30), (200,100,50) */
static const BYTE png_pal8[] = {0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x01,0x08,0x03,0x00,0x00,0x00,0xc3,0xfc,0x8f,0xb8,0x00,0x00,0x00,0x06,0x50,0x4c,0x54,0x45,0x0a,0x14,0x1e,0xc8,0x64,0x32,0x77,0xa0,0xb3,0x9c,0x00,0x00,0x00,0x0b,0x49,0x44,0x41,0x54,0x78,0x9c,0x63,0x60,0x60,0x04,0x00,0x00,0x04,0x00,0x02,0xbf,0x7a,0x3f,0x4a,0x00,0x00,0x00,0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82};

static const CLSID clsid_bmp = { 0x557cf400, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const CLSID clsid_jpeg = { 0x557cf401, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const CLSID clsid_gif = { 0x557cf402, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const CLSID clsid_png = { 0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID fmt_png = { 0xb96b3caf, 0x0728, 0x11d3, { 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID fmt_bmp = { 0xb96b3cab, 0x0728, 0x11d3, { 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID fmt_jpeg = { 0xb96b3cae, 0x0728, 0x11d3, { 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID fmt_membmp = { 0xb96b3caa, 0x0728, 0x11d3, { 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
static const GUID dim_page = { 0x7462dc86, 0x6180, 0x4c7e, { 0x8e, 0x3f, 0xee, 0x73, 0x33, 0xa7, 0xa4, 0x83 } };

static ARGB pixel(GpBitmap *b, INT x, INT y)
{
    ARGB c = 0xdeadbeef;
    EXPECT(GdipBitmapGetPixel(b, x, y, &c), Ok);
    return c;
}
/* loads data through a strict stream and checks that nothing read at or past its end */
static GpBitmap *load_strict(const BYTE *data, ULONG size, BOOL cross)
{
    strict_stream t;
    strict_stream_init(&t, data, size);
    t.strict_cross = cross;
    GpBitmap *b = NULL;
    EXPECT(GdipCreateBitmapFromStream(&t.iface, &b), Ok);
    CHECK(strict_stream_ok(&t));
    return b;
}
/* the bytes an HGLOBAL stream holds */
static BYTE *stream_bytes(IStream *s, ULONG *n)
{
    STATSTG st;
    CHECK(IStream_Stat(s, &st, STATFLAG_NONAME) == S_OK);
    *n = (ULONG)st.cbSize.QuadPart;
    BYTE *p = malloc(*n ? *n : 1);
    LARGE_INTEGER z = { 0 };
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    ULONG got = 0;
    IStream_Read(s, p, *n, &got);
    CHECK(got == *n);
    return p;
}

static void test_startup(void)
{
    GdiplusStartupInput in = { 1, NULL, FALSE, FALSE };
    GdiplusStartupOutput out;
    ULONG_PTR tok = 0x1234;
    EXPECT(GdiplusStartup(NULL, &in, NULL), InvalidParameter);
    EXPECT(GdiplusStartup(&tok, NULL, NULL), InvalidParameter);
    CHECK(tok == 0x1234);
    in.GdiplusVersion = 0;
    EXPECT(GdiplusStartup(&tok, &in, NULL), UnsupportedGdiplusVersion);
    in.GdiplusVersion = 4;
    EXPECT(GdiplusStartup(&tok, &in, NULL), UnsupportedGdiplusVersion);
    in.GdiplusVersion = 0xffffffff;
    EXPECT(GdiplusStartup(&tok, &in, NULL), UnsupportedGdiplusVersion);
    CHECK(tok == 0x1234);
    in.GdiplusVersion = 1;
    in.SuppressBackgroundThread = TRUE;
    EXPECT(GdiplusStartup(&tok, &in, NULL), InvalidParameter);   /* the hooks need somewhere to go */
    memset(&out, 0xcc, sizeof out);
    EXPECT(GdiplusStartup(&tok, &in, &out), Ok);
    CHECK(tok != 0x1234 && out.NotificationHook && out.NotificationUnhook);
    if (out.NotificationHook) {
        ULONG_PTR ht = 0;
        EXPECT(out.NotificationHook(NULL), InvalidParameter);
        EXPECT(out.NotificationHook(&ht), Ok);
        CHECK(ht != 0);
        out.NotificationUnhook(ht);
    }
    GdiplusShutdown(tok);
    in.SuppressBackgroundThread = FALSE;
    memset(&out, 0xcc, sizeof out);
    EXPECT(GdiplusStartup(&tok, &in, &out), Ok);
    CHECK(!out.NotificationHook && !out.NotificationUnhook);   /* outputs always written */
    in.GdiplusVersion = 2;
    ULONG_PTR tok2;
    EXPECT(GdiplusStartup(&tok2, &in, NULL), Ok);   /* GDI+ 1.1 */
    GdiplusShutdown(tok2);
    void *p = GdipAlloc(16);
    CHECK(p != NULL);
    GdipFree(p);
}

/* an export Titania does not implement answers NotImplemented (STUB_GPSTATUS), never Ok with an unset output */
static void test_unimplemented(void)
{
    GpPath *path = (GpPath *)0xdeadbeef;
    EXPECT(GdipCreatePath(FillModeAlternate, &path), NotImplemented);
    CHECK(path == (GpPath *)0xdeadbeef);
    GpRegion *rgn = (GpRegion *)0xdeadbeef;
    EXPECT(GdipCreateRegion(&rgn), NotImplemented);
    CHECK(rgn == (GpRegion *)0xdeadbeef);
}

static void test_decode_png(void)
{
    GpBitmap *b = load_strict(png_rgba, sizeof png_rgba, FALSE);
    if (!b) return;
    UINT w = 0, h = 0, flags = 0;
    PixelFormat f = 0;
    GUID raw;
    ImageType type;
    EXPECT(GdipGetImageWidth((GpImage *)b, &w), Ok);
    EXPECT(GdipGetImageHeight((GpImage *)b, &h), Ok);
    CHECK(w == 3 && h == 2);
    EXPECT(GdipGetImagePixelFormat((GpImage *)b, &f), Ok);
    CHECK(f == PixelFormat32bppARGB);
    EXPECT(GdipGetImageRawFormat((GpImage *)b, &raw), Ok);
    CHECK(IsEqualGUID(&raw, &fmt_png));
    EXPECT(GdipGetImageType((GpImage *)b, &type), Ok);
    CHECK(type == ImageTypeBitmap);
    EXPECT(GdipGetImageFlags((GpImage *)b, &flags), Ok);
    CHECK((flags & ImageFlagsHasAlpha) && (flags & ImageFlagsColorSpaceRGB) && (flags & ImageFlagsReadOnly));
    CHECK(pixel(b, 0, 0) == 0xffff0000);
    CHECK(pixel(b, 1, 0) == 0x8000ff00);
    CHECK(pixel(b, 2, 0) == 0xff0000ff);
    CHECK(pixel(b, 0, 1) == 0xffffffff);
    CHECK(pixel(b, 1, 1) == 0xff000000);
    CHECK((pixel(b, 2, 1) >> 24) == 0);
    REAL rw, rh;
    EXPECT(GdipGetImageDimension((GpImage *)b, &rw, &rh), Ok);
    CHECK(rw == 3 && rh == 2);
    GpRectF r;
    GpUnit unit;
    EXPECT(GdipGetImageBounds((GpImage *)b, &r, &unit), Ok);
    CHECK(r.X == 0 && r.Y == 0 && r.Width == 3 && r.Height == 2 && unit == UnitPixel);
    UINT n = 0;
    GUID dims[2];
    EXPECT(GdipImageGetFrameDimensionsCount((GpImage *)b, &n), Ok);
    CHECK(n == 1);
    EXPECT(GdipImageGetFrameDimensionsList((GpImage *)b, dims, 1), Ok);
    CHECK(IsEqualGUID(&dims[0], &dim_page));
    EXPECT(GdipImageGetFrameDimensionsList((GpImage *)b, dims, 2), InvalidParameter);
    EXPECT(GdipImageGetFrameCount((GpImage *)b, &dim_page, &n), Ok);
    CHECK(n == 1);
    EXPECT(GdipImageSelectActiveFrame((GpImage *)b, &dim_page, 0), Ok);
    EXPECT(GdipImageSelectActiveFrame((GpImage *)b, &dim_page, 1), InvalidParameter);
    EXPECT(GdipImageSelectActiveFrame((GpImage *)b, &dim_page, 0xffffffff), InvalidParameter);
    EXPECT(GdipBitmapGetPixel(b, 3, 0, (ARGB *)&n), InvalidParameter);
    EXPECT(GdipBitmapGetPixel(b, -1, 0, (ARGB *)&n), InvalidParameter);
    EXPECT(GdipBitmapGetPixel(b, 0, 2, (ARGB *)&n), InvalidParameter);
    EXPECT(GdipBitmapGetPixel(b, 0, 0, NULL), InvalidParameter);
    GdipDisposeImage((GpImage *)b);

    /* a stream that also fails a Read crossing its end */
    b = load_strict(png_rgba, sizeof png_rgba, TRUE);
    if (b) GdipDisposeImage((GpImage *)b);

    b = load_strict(png_rgb, sizeof png_rgb, FALSE);
    if (b) {
        EXPECT(GdipGetImagePixelFormat((GpImage *)b, &f), Ok);
        CHECK(f == PixelFormat24bppRGB);
        EXPECT(GdipGetImageFlags((GpImage *)b, &flags), Ok);
        CHECK(!(flags & ImageFlagsHasAlpha));
        CHECK(pixel(b, 0, 0) == 0xffff0000 && pixel(b, 1, 0) == 0xff00ff00 && pixel(b, 0, 1) == 0xff0000ff && pixel(b, 1, 1) == 0xff102030);
        GdipDisposeImage((GpImage *)b);
    }
    /* Windows 7+: 8 bit grey is 32bppARGB in the grey colour space */
    b = load_strict(png_gray8, sizeof png_gray8, FALSE);
    if (b) {
        EXPECT(GdipGetImagePixelFormat((GpImage *)b, &f), Ok);
        CHECK(f == PixelFormat32bppARGB);
        EXPECT(GdipGetImageFlags((GpImage *)b, &flags), Ok);
        CHECK(flags & ImageFlagsColorSpaceGRAY);
        CHECK(pixel(b, 0, 0) == 0xff404040 && pixel(b, 1, 0) == 0xffc0c0c0);
        GdipDisposeImage((GpImage *)b);
    }
    b = load_strict(png_pal8, sizeof png_pal8, FALSE);
    if (b) {
        EXPECT(GdipGetImagePixelFormat((GpImage *)b, &f), Ok);
        CHECK(f == PixelFormat8bppIndexed);
        INT size = 0;
        EXPECT(GdipGetImagePaletteSize((GpImage *)b, &size), Ok);
        CHECK(size >= (INT)(sizeof(ColorPalette) + sizeof(ARGB)));
        ColorPalette *pal = malloc(size);
        EXPECT(GdipGetImagePalette((GpImage *)b, pal, size), Ok);
        CHECK(pal->Count >= 2 && pal->Entries[0] == 0xff0a141e && pal->Entries[1] == 0xffc86432);
        EXPECT(GdipGetImagePalette((GpImage *)b, pal, 8), InvalidParameter);   /* too small */
        free(pal);
        CHECK(pixel(b, 0, 0) == 0xff0a141e && pixel(b, 1, 0) == 0xffc86432);
        /* Windows: SetPixel on an indexed bitmap fails */
        EXPECT(GdipBitmapSetPixel(b, 0, 0, 0xff000000), InvalidParameter);
        GdipDisposeImage((GpImage *)b);
    }

    /* not an image, an empty stream, a truncated PNG: a failure and a NULL output; nothing read at the end of the first two
     * (a truncated image is read on to the end of the stream, as Windows' decoders read what the format needs) */
    static const BYTE junk[] = "this is not an image at all";
    const struct { const BYTE *p; ULONG n; } bad[] = { { junk, sizeof junk }, { junk, 0 }, { png_rgba, 40 }, { png_rgba, 8 } };
    for (int i = 0; i < 4; i++) {
        strict_stream t;
        strict_stream_init(&t, bad[i].p, bad[i].n);
        GpImage *img = (GpImage *)0xdeadbeef;
        GpStatus st = GdipLoadImageFromStream(&t.iface, &img);
        CHECK(st != Ok);
        CHECK(img == NULL);
        if (i < 2) CHECK(strict_stream_ok(&t));
    }
    EXPECT(GdipLoadImageFromStream(NULL, NULL), InvalidParameter);
    GpImage *img = (GpImage *)0xdeadbeef;
    EXPECT(GdipLoadImageFromStream(NULL, &img), InvalidParameter);
    CHECK(img == (GpImage *)0xdeadbeef);
    strict_stream t;
    strict_stream_init(&t, png_rgba, sizeof png_rgba);
    EXPECT(GdipLoadImageFromStream(&t.iface, NULL), InvalidParameter);
    /* a stream positioned past the start: GDI+ reads the image from the beginning */
    strict_stream_init(&t, png_rgba, sizeof png_rgba);
    t.pos = 20;
    EXPECT(GdipLoadImageFromStreamICM(&t.iface, &img), Ok);
    CHECK(strict_stream_ok(&t));
    GdipDisposeImage(img);
}

/* a bottom-up 24 bpp BMP of 2x2: (1,2,3) (4,5,6) / (7,8,9) (10,11,12) top row first */
static ULONG make_bmp(BYTE *out)
{
    BITMAPFILEHEADER fh = { 0x4d42, 0, 0, 0, sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER) };
    BITMAPINFOHEADER ih = { sizeof ih, 2, 2, 1, 24, BI_RGB, 16, 2835, 2835, 0, 0 };
    BYTE px[16] = { 9, 8, 7, 12, 11, 10, 0, 0,   3, 2, 1, 6, 5, 4, 0, 0 };   /* BGR, bottom row first */
    fh.bfSize = fh.bfOffBits + sizeof px;
    memcpy(out, &fh, sizeof fh);
    memcpy(out + sizeof fh, &ih, sizeof ih);
    memcpy(out + fh.bfOffBits, px, sizeof px);
    return fh.bfSize;
}

static void test_decode_bmp_files(const WCHAR *dir)
{
    BYTE data[128];
    ULONG n = make_bmp(data);
    GpBitmap *b = load_strict(data, n, TRUE);
    if (b) {
        PixelFormat f;
        GUID raw;
        EXPECT(GdipGetImagePixelFormat((GpImage *)b, &f), Ok);
        CHECK(f == PixelFormat24bppRGB);
        EXPECT(GdipGetImageRawFormat((GpImage *)b, &raw), Ok);
        CHECK(IsEqualGUID(&raw, &fmt_bmp));
        CHECK(pixel(b, 0, 0) == 0xff010203 && pixel(b, 1, 0) == 0xff040506 && pixel(b, 0, 1) == 0xff070809 && pixel(b, 1, 1) == 0xff0a0b0c);
        REAL dpi = 0;
        EXPECT(GdipGetImageHorizontalResolution((GpImage *)b, &dpi), Ok);
        CHECK(dpi > 71 && dpi < 73);   /* 2835 pixels per metre */
        GdipDisposeImage((GpImage *)b);
    }
    /* a file in a directory with spaces */
    WCHAR path[MAX_PATH], missing[MAX_PATH], junkpath[MAX_PATH];
    swprintf(path, MAX_PATH, L"%ls\\with space.bmp", dir);
    swprintf(missing, MAX_PATH, L"%ls\\does not exist.png", dir);
    swprintf(junkpath, MAX_PATH, L"%ls\\junk.png", dir);
    HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD wr;
    CHECK(fh != INVALID_HANDLE_VALUE && WriteFile(fh, data, n, &wr, NULL));
    CloseHandle(fh);
    fh = CreateFileW(junkpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE && WriteFile(fh, "junk junk junk", 14, &wr, NULL));
    CloseHandle(fh);
    GpImage *img = NULL;
    EXPECT(GdipLoadImageFromFile(path, &img), Ok);
    if (img) { CHECK(pixel((GpBitmap *)img, 1, 1) == 0xff0a0b0c); GdipDisposeImage(img); }
    b = NULL;
    EXPECT(GdipCreateBitmapFromFile(path, &b), Ok);
    if (b) GdipDisposeImage((GpImage *)b);
    EXPECT(GdipCreateBitmapFromFileICM(path, &b), Ok);
    if (b) GdipDisposeImage((GpImage *)b);
    /* Windows (Wine's tests): a missing file is OutOfMemory for LoadImage, InvalidParameter for CreateBitmap; the output NULL */
    img = (GpImage *)0xdeadbeef;
    EXPECT(GdipLoadImageFromFile(missing, &img), OutOfMemory);
    CHECK(img == NULL);
    img = (GpImage *)0xdeadbeef;
    EXPECT(GdipLoadImageFromFileICM(missing, &img), OutOfMemory);
    CHECK(img == NULL);
    b = (GpBitmap *)0xdeadbeef;
    EXPECT(GdipCreateBitmapFromFile(missing, &b), InvalidParameter);
    CHECK(b == NULL);
    img = (GpImage *)0xdeadbeef;
    EXPECT(GdipLoadImageFromFile(junkpath, &img), OutOfMemory);
    CHECK(img == NULL);
    EXPECT(GdipLoadImageFromFile(NULL, NULL), InvalidParameter);
    img = (GpImage *)0xdeadbeef;
    EXPECT(GdipLoadImageFromFile(NULL, &img), InvalidParameter);
    CHECK(img == (GpImage *)0xdeadbeef);
    EXPECT(GdipLoadImageFromFile(path, NULL), InvalidParameter);
    b = (GpBitmap *)0xdeadbeef;
    EXPECT(GdipCreateBitmapFromFile(NULL, &b), InvalidParameter);
    CHECK(b == (GpBitmap *)0xdeadbeef);
    DeleteFileW(path);
    DeleteFileW(junkpath);
}

static void test_scan0(void)
{
    GpBitmap *b = NULL;
    BYTE buf[2048];
    /* Wine's test_Scan0 (Windows results) */
    EXPECT(GdipCreateBitmapFromScan0(10, 10, 10, PixelFormat24bppRGB, NULL, &b), Ok);   /* the stride is ignored without Scan0 */
    if (b) GdipDisposeImage((GpImage *)b);
    EXPECT(GdipCreateBitmapFromScan0(10, -10, 10, PixelFormat24bppRGB, NULL, &b), InvalidParameter);
    EXPECT(GdipCreateBitmapFromScan0(-10, 10, 10, PixelFormat24bppRGB, NULL, &b), InvalidParameter);
    EXPECT(GdipCreateBitmapFromScan0(10, 0, 10, PixelFormat24bppRGB, NULL, &b), InvalidParameter);
    EXPECT(GdipCreateBitmapFromScan0(0, 10, 10, PixelFormat24bppRGB, NULL, &b), InvalidParameter);
    EXPECT(GdipCreateBitmapFromScan0(10, 10, 12, PixelFormat24bppRGB, buf, &b), Ok);
    if (b) GdipDisposeImage((GpImage *)b);
    EXPECT(GdipCreateBitmapFromScan0(10, 10, 10, PixelFormat24bppRGB, buf, &b), InvalidParameter);
    EXPECT(GdipCreateBitmapFromScan0(10, 10, 0, PixelFormat24bppRGB, buf, &b), InvalidParameter);
    EXPECT(GdipCreateBitmapFromScan0(10, 10, -8, PixelFormat24bppRGB, buf + 1024, &b), Ok);
    if (b) GdipDisposeImage((GpImage *)b);
    EXPECT(GdipCreateBitmapFromScan0(10, 10, -10, PixelFormat24bppRGB, buf, &b), InvalidParameter);
    EXPECT(GdipCreateBitmapFromScan0(10, 10, 0, PixelFormat24bppRGB, NULL, NULL), InvalidParameter);
    EXPECT(GdipCreateBitmapFromScan0(10, 10, 0, 0, NULL, &b), InvalidParameter);
    EXPECT(GdipCreateBitmapFromScan0(10, 10, 0, 0x12345, NULL, &b), InvalidParameter);
    /* sizes that do not fit an INT: Windows' "Parameter is not valid" */
    EXPECT(GdipCreateBitmapFromScan0(0x7fffffff, 0x7fffffff, 0, PixelFormat32bppARGB, NULL, &b), InvalidParameter);
    EXPECT(GdipCreateBitmapFromScan0(0x20000000, 2, 0, PixelFormat32bppARGB, NULL, &b), InvalidParameter);
    /* formats Titania does not convert: an honest NotImplemented */
    EXPECT(GdipCreateBitmapFromScan0(4, 4, 0, PixelFormat64bppARGB, NULL, &b), NotImplemented);
    EXPECT(GdipCreateBitmapFromScan0(4, 4, 0, PixelFormat48bppRGB, NULL, &b), NotImplemented);
    /* a new bitmap is transparent black; the caller's Scan0 is used in place */
    EXPECT(GdipCreateBitmapFromScan0(3, 3, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    if (b) {
        GUID raw;
        UINT flags;
        CHECK(pixel(b, 2, 2) == 0);
        EXPECT(GdipGetImageRawFormat((GpImage *)b, &raw), Ok);
        CHECK(IsEqualGUID(&raw, &fmt_membmp));
        EXPECT(GdipGetImageFlags((GpImage *)b, &flags), Ok);
        CHECK(flags == ImageFlagsHasAlpha);
        GdipDisposeImage((GpImage *)b);
    }
    DWORD px[4] = { 0xff112233, 0x80445566, 0, 0 };
    EXPECT(GdipCreateBitmapFromScan0(2, 2, 8, PixelFormat32bppARGB, (BYTE *)px, &b), Ok);
    if (b) {
        CHECK(pixel(b, 1, 0) == 0x80445566);
        EXPECT(GdipBitmapSetPixel(b, 0, 1, 0xff778899), Ok);
        CHECK(px[2] == 0xff778899);
        EXPECT(GdipBitmapSetPixel(b, 2, 0, 0), InvalidParameter);
        EXPECT(GdipBitmapSetPixel(NULL, 0, 0, 0), InvalidParameter);
        GpBitmap *c = NULL;
        EXPECT(GdipCloneBitmapAreaI(1, 0, 1, 2, PixelFormat24bppRGB, b, &c), Ok);
        if (c) {
            UINT w; PixelFormat f;
            GdipGetImageWidth((GpImage *)c, &w); GdipGetImagePixelFormat((GpImage *)c, &f);
            CHECK(w == 1 && f == PixelFormat24bppRGB);
            ARGB p = pixel(c, 0, 0);
            CHECK(p == 0xff445566 || p == 0xffa2aab3);   /* alpha dropped (as is, or over white) */
            GdipDisposeImage((GpImage *)c);
        }
        EXPECT(GdipCloneBitmapAreaI(1, 0, 2, 2, PixelFormat24bppRGB, b, &c), InvalidParameter);
        EXPECT(GdipCloneBitmapAreaI(-1, 0, 1, 1, PixelFormat24bppRGB, b, &c), InvalidParameter);
        EXPECT(GdipCloneBitmapAreaI(0, 0, 0, 1, PixelFormat24bppRGB, b, &c), InvalidParameter);
        GpImage *cl = NULL;
        EXPECT(GdipCloneImage((GpImage *)b, &cl), Ok);
        if (cl) { CHECK(pixel((GpBitmap *)cl, 0, 1) == 0xff778899); GdipDisposeImage(cl); }
        EXPECT(GdipBitmapSetResolution(b, 0, 96), InvalidParameter);
        EXPECT(GdipBitmapSetResolution(b, 96, -1), InvalidParameter);
        EXPECT(GdipBitmapSetResolution(b, 150, 300), Ok);
        REAL rx, ry;
        GdipGetImageHorizontalResolution((GpImage *)b, &rx); GdipGetImageVerticalResolution((GpImage *)b, &ry);
        CHECK(rx == 150 && ry == 300);
        GdipDisposeImage((GpImage *)b);
    }
    EXPECT(GdipDisposeImage(NULL), InvalidParameter);
    UINT w;
    EXPECT(GdipGetImageWidth(NULL, &w), InvalidParameter);
}

static void test_lockbits(void)
{
    GpBitmap *b = NULL;
    BitmapData bd;
    GpRect rc = { 1, 1, 2, 2 };
    EXPECT(GdipCreateBitmapFromScan0(4, 3, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    if (!b) return;
    GdipBitmapSetPixel(b, 1, 1, 0x80ff0000);
    GdipBitmapSetPixel(b, 2, 2, 0xff00ff00);
    /* the same format: the bitmap's memory, writes land directly */
    memset(&bd, 0xcc, sizeof bd);
    EXPECT(GdipBitmapLockBits(b, &rc, ImageLockModeRead | ImageLockModeWrite, PixelFormat32bppARGB, &bd), Ok);
    CHECK(bd.Width == 2 && bd.Height == 2 && bd.PixelFormat == PixelFormat32bppARGB && bd.Stride >= 8);
    CHECK(((DWORD *)bd.Scan0)[0] == 0x80ff0000);
    CHECK(((DWORD *)((BYTE *)bd.Scan0 + bd.Stride))[1] == 0xff00ff00);
    ((DWORD *)bd.Scan0)[1] = 0xff0000ff;
    /* locked twice, pixels of a locked bitmap: WrongState */
    BitmapData bd2;
    EXPECT(GdipBitmapLockBits(b, &rc, ImageLockModeRead, PixelFormat32bppARGB, &bd2), WrongState);
    ARGB c;
    EXPECT(GdipBitmapGetPixel(b, 0, 0, &c), WrongState);
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    EXPECT(GdipBitmapUnlockBits(b, &bd), WrongState);
    CHECK(pixel(b, 2, 1) == 0xff0000ff);
    /* converted: 24 bpp drops alpha, PARGB premultiplies, 565 packs */
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead, PixelFormat24bppRGB, &bd), Ok);
    CHECK(bd.Width == 4 && bd.Height == 3 && bd.Stride == 12 && bd.PixelFormat == PixelFormat24bppRGB);
    BYTE *p = (BYTE *)bd.Scan0 + bd.Stride + 3;   /* (1,1) */
    CHECK(p[2] == 0xff && p[1] == 0 && p[0] == 0);
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    EXPECT(GdipBitmapLockBits(b, &rc, ImageLockModeRead, PixelFormat32bppPARGB, &bd), Ok);
    DWORD v = ((DWORD *)bd.Scan0)[0];
    CHECK((v >> 24) == 0x80 && CLOSE((v >> 16) & 0xff, 0x80, 1) && (v & 0xffff) == 0);
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    EXPECT(GdipBitmapLockBits(b, &rc, ImageLockModeRead, PixelFormat16bppRGB565, &bd), Ok);
    CHECK(((WORD *)((BYTE *)bd.Scan0 + bd.Stride))[1] == 0x07e0);   /* (2,2) green */
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    /* a converted write lock: Windows fills the buffer first, the unlock converts back */
    EXPECT(GdipBitmapLockBits(b, &rc, ImageLockModeWrite, PixelFormat24bppRGB, &bd), Ok);
    p = (BYTE *)bd.Scan0;
    CHECK(p[2] == 0xff);   /* (1,1) red, filled although write-only */
    p[0] = 0x12; p[1] = 0x34; p[2] = 0x56;
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    CHECK(pixel(b, 1, 1) == 0xff563412);
    CHECK(pixel(b, 2, 2) == 0xff00ff00);
    /* ImageLockModeUserInputBuf: the caller's buffer and stride */
    BYTE user[64];
    memset(user, 0xee, sizeof user);
    bd.Scan0 = user; bd.Stride = 16;
    EXPECT(GdipBitmapLockBits(b, &rc, ImageLockModeRead | ImageLockModeWrite | ImageLockModeUserInputBuf, PixelFormat32bppARGB, &bd), Ok);
    CHECK(bd.Scan0 == user && bd.Stride == 16 && ((DWORD *)user)[0] == 0xff563412);
    ((DWORD *)(user + 16))[0] = 0xff445566;   /* (1,2) */
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    CHECK(pixel(b, 1, 2) == 0xff445566);
    bd.Scan0 = NULL; bd.Stride = 16;
    EXPECT(GdipBitmapLockBits(b, &rc, ImageLockModeRead | ImageLockModeUserInputBuf, PixelFormat32bppARGB, &bd), InvalidParameter);
    /* rectangles outside, empty or negative; formats */
    GpRect bad[] = { { -1, 0, 1, 1 }, { 0, -1, 1, 1 }, { 3, 0, 2, 1 }, { 0, 2, 1, 2 }, { 0, 0, 0, 1 }, { 0, 0, 1, 0 }, { 0, 0, 0x7fffffff, 1 }, { 2, 0, 0x7fffffff, 1 } };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        EXPECT(GdipBitmapLockBits(b, &bad[i], ImageLockModeRead, PixelFormat32bppARGB, &bd), InvalidParameter);
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead, 0, &bd), InvalidParameter);
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead, PixelFormat64bppARGB, &bd), NotImplemented);
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead, PixelFormat8bppIndexed, &bd), NotImplemented);   /* no quantising */
    EXPECT(GdipBitmapLockBits(NULL, NULL, ImageLockModeRead, PixelFormat32bppARGB, &bd), InvalidParameter);
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead, PixelFormat32bppARGB, NULL), InvalidParameter);
    EXPECT(GdipBitmapUnlockBits(NULL, &bd), InvalidParameter);
    EXPECT(GdipBitmapUnlockBits(b, NULL), InvalidParameter);
    GdipDisposeImage((GpImage *)b);

    /* 1 bpp: a lock at a pixel that is not on a byte boundary, read as 8bppIndexed and as 32bppARGB */
    EXPECT(GdipCreateBitmapFromScan0(12, 1, 0, PixelFormat1bppIndexed, NULL, &b), Ok);
    if (!b) return;
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeWrite, PixelFormat1bppIndexed, &bd), Ok);
    ((BYTE *)bd.Scan0)[0] = 0x05; ((BYTE *)bd.Scan0)[1] = 0x80;   /* pixels 5, 7, 8 white */
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    GpRect r1 = { 5, 0, 4, 1 };
    EXPECT(GdipBitmapLockBits(b, &r1, ImageLockModeRead, PixelFormat8bppIndexed, &bd), Ok);
    p = bd.Scan0;
    CHECK(p[0] == 1 && p[1] == 0 && p[2] == 1 && p[3] == 1);
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    EXPECT(GdipBitmapLockBits(b, &r1, ImageLockModeRead, PixelFormat32bppARGB, &bd), Ok);
    CHECK(((DWORD *)bd.Scan0)[0] == 0xffffffff && ((DWORD *)bd.Scan0)[1] == 0xff000000);
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    GdipDisposeImage((GpImage *)b);
}

static GpBitmap *new_bitmap(INT w, INT h, PixelFormat f)
{
    GpBitmap *b = NULL;
    EXPECT(GdipCreateBitmapFromScan0(w, h, 0, f, NULL, &b), Ok);
    return b;
}

static void test_draw_dib(void)
{
    /* an 8x8 32 bpp DIB section filled blue */
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 8, -8, 1, 32, BI_RGB } };
    DWORD *bits = NULL;
    HBITMAP dib = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(dc, dib);
    for (int i = 0; i < 64; i++) bits[i] = 0x000000ff;
    GpGraphics *g = (GpGraphics *)0xdeadbeef;
    EXPECT(GdipCreateFromHDC(NULL, &g), OutOfMemory);   /* Windows */
    EXPECT(GdipCreateFromHDC(dc, NULL), InvalidParameter);
    EXPECT(GdipCreateFromHDC(dc, &g), Ok);
    if (!g) return;
    /* a 2x2 source: opaque red, half-transparent green / opaque white, transparent */
    GpBitmap *src = new_bitmap(2, 2, PixelFormat32bppARGB);
    GdipBitmapSetPixel(src, 0, 0, 0xffff0000);
    GdipBitmapSetPixel(src, 1, 0, 0x8000ff00);
    GdipBitmapSetPixel(src, 0, 1, 0xffffffff);
    EXPECT(GdipSetInterpolationMode(g, InterpolationModeNearestNeighbor), Ok);
    EXPECT(GdipDrawImageRectI(g, (GpImage *)src, 1, 1, 4, 4), Ok);
    GdiFlush();
    CHECK(bits[0] == 0x0000ff);                         /* outside: untouched */
    CHECK((bits[1 * 8 + 1] & 0xffffff) == 0xff0000);    /* red, scaled 2x */
    CHECK((bits[2 * 8 + 2] & 0xffffff) == 0xff0000);
    DWORD m = bits[1 * 8 + 3] & 0xffffff;               /* green at 50% over blue */
    CHECK(CLOSE((m >> 8) & 0xff, 0x80, 2) && CLOSE(m & 0xff, 0x7f, 2) && (m >> 16) == 0);
    CHECK((bits[3 * 8 + 1] & 0xffffff) == 0xffffff);
    CHECK((bits[4 * 8 + 4] & 0xffffff) == 0x0000ff);    /* transparent source: the DC shows through */
    CHECK((bits[5 * 8 + 1] & 0xffffff) == 0x0000ff);    /* below the image */
    /* SourceCopy writes the source as it is (the DC drops alpha: black) */
    EXPECT(GdipSetCompositingMode(g, CompositingModeSourceCopy), Ok);
    EXPECT(GdipDrawImageRectRectI(g, (GpImage *)src, 6, 6, 1, 1, 1, 1, 1, 1, UnitPixel, NULL, NULL, NULL), Ok);
    GdiFlush();
    CHECK((bits[6 * 8 + 6] & 0xffffff) == 0);
    EXPECT(GdipDrawImageRectRectI(g, (GpImage *)src, 6, 6, 1, 1, 0, 0, 1, 1, UnitInch, NULL, NULL, NULL), NotImplemented);
    EXPECT(GdipSetCompositingMode(g, CompositingModeSourceOver), Ok);
    /* DrawImage at a point honours the image DPI: 192 dpi on a 96 dpi DC is half size */
    GpBitmap *big = new_bitmap(4, 4, PixelFormat24bppRGB);
    GpGraphics *bg = NULL;
    EXPECT(GdipGetImageGraphicsContext((GpImage *)big, &bg), Ok);
    EXPECT(GdipGraphicsClear(bg, 0xff00ff00), Ok);
    GdipDeleteGraphics(bg);
    GdipBitmapSetResolution(big, 192, 192);
    for (int i = 0; i < 64; i++) bits[i] = 0;
    EXPECT(GdipDrawImageI(g, (GpImage *)big, 0, 0), Ok);
    GdiFlush();
    CHECK((bits[0] & 0xffffff) == 0x00ff00 && (bits[1 * 8 + 1] & 0xffffff) == 0x00ff00);
    CHECK((bits[2] & 0xffffff) == 0 && (bits[2 * 8] & 0xffffff) == 0);
    /* a world transform moves it */
    for (int i = 0; i < 64; i++) bits[i] = 0;
    EXPECT(GdipTranslateWorldTransform(g, 3, 2, MatrixOrderPrepend), Ok);
    EXPECT(GdipDrawImageRectI(g, (GpImage *)big, 0, 0, 2, 2), Ok);
    GdiFlush();
    CHECK((bits[2 * 8 + 3] & 0xffffff) == 0x00ff00 && (bits[3 * 8 + 4] & 0xffffff) == 0x00ff00 && (bits[2 * 8 + 2] & 0xffffff) == 0);
    EXPECT(GdipResetWorldTransform(g), Ok);
    /* invalid calls */
    EXPECT(GdipDrawImageI(NULL, (GpImage *)src, 0, 0), InvalidParameter);
    EXPECT(GdipDrawImageI(g, NULL, 0, 0), InvalidParameter);
    GpPointF pts4[4] = { { 0, 0 }, { 1, 0 }, { 0, 1 }, { 1, 1 } };
    EXPECT(GdipDrawImagePoints(g, (GpImage *)src, pts4, 2), InvalidParameter);
    EXPECT(GdipDrawImagePoints(g, (GpImage *)src, pts4, 4), NotImplemented);
    EXPECT(GdipDrawImagePoints(g, (GpImage *)src, NULL, 3), InvalidParameter);
    EXPECT(GdipDrawImagePoints(g, (GpImage *)src, pts4, 3), Ok);
    /* extreme sizes draw nothing and do not hang */
    EXPECT(GdipDrawImageRect(g, (GpImage *)src, -1e30f, -1e30f, 2e30f, 2e30f), Ok);
    EXPECT(GdipDrawImageRectI(g, (GpImage *)src, 0, 0, 0, 0), Ok);
    REAL dpi = 0;
    EXPECT(GdipGetDpiX(g, &dpi), Ok);
    CHECK(dpi > 0);
    /* GdipGetDC hands out the HDC; drawing meanwhile is ObjectBusy */
    HDC out = NULL;
    EXPECT(GdipGetDC(g, &out), Ok);
    CHECK(out == dc);
    GpSolidFill *br = NULL;
    GdipCreateSolidFill(0xffffffff, &br);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)br, 0, 0, 1, 1), ObjectBusy);
    EXPECT(GdipGetDC(g, &out), ObjectBusy);
    EXPECT(GdipReleaseDC(g, (HDC)0x1234), InvalidParameter);
    EXPECT(GdipReleaseDC(g, out), Ok);
    EXPECT(GdipReleaseDC(g, out), InvalidParameter);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)br, 0, 0, 1, 1), Ok);
    GdiFlush();
    CHECK((bits[0] & 0xffffff) == 0xffffff);
    GdipDeleteBrush((GpBrush *)br);
    GdipDisposeImage((GpImage *)src);
    GdipDisposeImage((GpImage *)big);
    EXPECT(GdipDeleteGraphics(g), Ok);
    EXPECT(GdipDeleteGraphics(NULL), InvalidParameter);
    SelectObject(dc, old);
    DeleteObject(dib);
    DeleteDC(dc);
}

static void test_fill_bitmap(void)
{
    GpBitmap *b = new_bitmap(10, 10, PixelFormat32bppARGB);
    GpGraphics *g = NULL;
    if (!b) return;
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
    if (!g) return;
    GpSolidFill *red = NULL, *half = NULL;
    EXPECT(GdipCreateSolidFill(0xffff0000, &red), Ok);
    EXPECT(GdipCreateSolidFill(0x800000ff, &half), Ok);
    ARGB c = 0;
    EXPECT(GdipGetSolidFillColor(red, &c), Ok);
    CHECK(c == 0xffff0000);
    /* aliased: exactly the pixels inside */
    EXPECT(GdipFillRectangleI(g, (GpBrush *)red, 2, 3, 4, 2), Ok);
    CHECK(pixel(b, 2, 3) == 0xffff0000 && pixel(b, 5, 4) == 0xffff0000);
    CHECK(pixel(b, 1, 3) == 0 && pixel(b, 6, 3) == 0 && pixel(b, 2, 2) == 0 && pixel(b, 2, 5) == 0);
    /* half-transparent over red and over nothing (unpremultiplied back in a 32bppARGB bitmap) */
    EXPECT(GdipFillRectangleI(g, (GpBrush *)half, 5, 4, 2, 1), Ok);
    ARGB over = pixel(b, 5, 4), alone = pixel(b, 6, 4);
    CHECK((over >> 24) == 0xff && CLOSE((over >> 16) & 0xff, 0x7f, 2) && CLOSE(over & 0xff, 0x80, 2));
    CHECK(CLOSE(alone >> 24, 0x80, 1) && (alone & 0xffffff) == 0x0000ff);
    /* empty and negative rects draw nothing */
    EXPECT(GdipFillRectangleI(g, (GpBrush *)red, 0, 0, 0, 5), Ok);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)red, 0, 0, -3, 5), Ok);
    CHECK(pixel(b, 0, 0) == 0);
    /* antialiased: a rect from 0.5 covers half a pixel at its edge (PixelOffsetModeHalf: centres at .5) */
    EXPECT(GdipSetSmoothingMode(g, SmoothingModeAntiAlias), Ok);
    EXPECT(GdipSetPixelOffsetMode(g, PixelOffsetModeHalf), Ok);
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipFillRectangle(g, (GpBrush *)red, 0.5f, 0, 2, 1), Ok);
    ARGB e0 = pixel(b, 0, 0), e1 = pixel(b, 1, 0), e2 = pixel(b, 2, 0);
    CHECK(CLOSE(e0 >> 24, 0x80, 4) && (e1 >> 24) == 0xff && CLOSE(e2 >> 24, 0x80, 4) && pixel(b, 3, 0) == 0);
    EXPECT(GdipSetSmoothingMode(g, SmoothingModeNone), Ok);
    INT mode;
    EXPECT(GdipGetSmoothingMode(g, &mode), Ok);
    CHECK(mode == SmoothingModeNone);
    EXPECT(GdipSetSmoothingMode(g, SmoothingModeInvalid), InvalidParameter);
    EXPECT(GdipSetSmoothingMode(g, 7), InvalidParameter);
    EXPECT(GdipSetInterpolationMode(g, InterpolationModeDefault), Ok);
    EXPECT(GdipGetInterpolationMode(g, (InterpolationMode *)&mode), Ok);
    CHECK(mode == InterpolationModeBilinear);   /* Windows maps Default */
    EXPECT(GdipSetInterpolationMode(g, InterpolationModeHighQuality), Ok);
    EXPECT(GdipGetInterpolationMode(g, (InterpolationMode *)&mode), Ok);
    CHECK(mode == InterpolationModeHighQualityBicubic);
    EXPECT(GdipSetInterpolationMode(g, InterpolationModeInvalid), InvalidParameter);
    EXPECT(GdipSetInterpolationMode(g, 8), InvalidParameter);
    EXPECT(GdipSetPageUnit(g, UnitWorld), InvalidParameter);
    EXPECT(GdipSetPageScale(g, 0), InvalidParameter);
    EXPECT(GdipSetPageScale(g, -1), InvalidParameter);
    /* a clip rectangle; Clear honours it */
    EXPECT(GdipSetPixelOffsetMode(g, PixelOffsetModeDefault), Ok);
    EXPECT(GdipGraphicsClear(g, 0xff000000), Ok);
    EXPECT(GdipSetClipRectI(g, 1, 1, 3, 3, CombineModeReplace), Ok);
    EXPECT(GdipSetClipRectI(g, 2, 2, 5, 5, CombineModeIntersect), Ok);
    EXPECT(GdipGraphicsClear(g, 0xffffffff), Ok);
    CHECK(pixel(b, 1, 1) == 0xff000000 && pixel(b, 2, 2) == 0xffffffff && pixel(b, 3, 3) == 0xffffffff && pixel(b, 4, 4) == 0xff000000);
    EXPECT(GdipSetClipRectI(g, 0, 0, 1, 1, CombineModeUnion), NotImplemented);
    EXPECT(GdipSetClipRectI(g, 0, 0, 1, 1, 6), InvalidParameter);
    EXPECT(GdipResetClip(g), Ok);
    /* save/restore */
    GraphicsState st;
    EXPECT(GdipSaveGraphics(g, &st), Ok);
    EXPECT(GdipTranslateWorldTransform(g, 100, 100, MatrixOrderAppend), Ok);
    EXPECT(GdipRestoreGraphics(g, st), Ok);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)red, 0, 0, 1, 1), Ok);
    CHECK(pixel(b, 0, 0) == 0xffff0000);
    /* lines, outlines, ellipses, polygons */
    GpPen *pen = NULL;
    EXPECT(GdipCreatePen1(0xff00ff00, 1, UnitPixel, &pen), Ok);
    EXPECT(GdipCreatePen1(0xff00ff00, 1, UnitDisplay, NULL), InvalidParameter);
    EXPECT(GdipGraphicsClear(g, 0xff000000), Ok);
    EXPECT(GdipDrawLineI(g, pen, 0, 5, 9, 5), Ok);
    CHECK(pixel(b, 0, 5) == 0xff00ff00 && pixel(b, 8, 5) == 0xff00ff00 && pixel(b, 4, 4) == 0xff000000 && pixel(b, 4, 6) == 0xff000000);
    EXPECT(GdipGraphicsClear(g, 0xff000000), Ok);
    EXPECT(GdipDrawRectangleI(g, pen, 1, 1, 6, 6), Ok);
    CHECK(pixel(b, 1, 1) == 0xff00ff00 && pixel(b, 7, 7) == 0xff00ff00 && pixel(b, 4, 1) == 0xff00ff00 && pixel(b, 4, 4) == 0xff000000);
    EXPECT(GdipGraphicsClear(g, 0xff000000), Ok);
    EXPECT(GdipFillEllipseI(g, (GpBrush *)red, 0, 0, 10, 10), Ok);
    CHECK(pixel(b, 5, 5) == 0xffff0000 && pixel(b, 0, 0) == 0xff000000 && pixel(b, 9, 9) == 0xff000000);
    GpPoint tri[3] = { { 0, 0 }, { 9, 0 }, { 0, 9 } };
    EXPECT(GdipGraphicsClear(g, 0xff000000), Ok);
    EXPECT(GdipFillPolygonI(g, (GpBrush *)red, tri, 3, FillModeAlternate), Ok);
    CHECK(pixel(b, 1, 1) == 0xffff0000 && pixel(b, 8, 8) == 0xff000000);
    EXPECT(GdipFillPolygonI(g, (GpBrush *)red, tri, 3, 2), InvalidParameter);
    EXPECT(GdipFillPolygonI(g, (GpBrush *)red, NULL, 3, FillModeAlternate), InvalidParameter);
    EXPECT(GdipDrawLinesI(g, pen, tri, 1), InvalidParameter);
    EXPECT(GdipFillRectangleI(g, NULL, 0, 0, 1, 1), InvalidParameter);
    EXPECT(GdipFillRectangleI(NULL, (GpBrush *)red, 0, 0, 1, 1), InvalidParameter);
    /* far outside, huge: nothing drawn, no hang */
    EXPECT(GdipFillRectangle(g, (GpBrush *)red, -1e20f, -1e20f, 1e10f, 1e10f), Ok);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)red, 0x7fffff00, 0x7fffff00, 0xff, 0xff), Ok);
    /* a linear gradient from red to blue across 10 pixels */
    GpLineGradient *lg = NULL;
    GpPointF a = { 0, 0 }, z = { 10, 0 };
    EXPECT(GdipCreateLineBrush(&a, &z, 0xffff0000, 0xff0000ff, WrapModeTile, &lg), Ok);
    EXPECT(GdipCreateLineBrush(&a, &a, 0xffff0000, 0xff0000ff, WrapModeTile, &lg), OutOfMemory);
    EXPECT(GdipCreateLineBrush(&a, &z, 0xffff0000, 0xff0000ff, WrapModeClamp, &lg), InvalidParameter);
    if (lg) {
        EXPECT(GdipFillRectangleI(g, (GpBrush *)lg, 0, 0, 10, 1), Ok);
        ARGB l = pixel(b, 0, 0), r = pixel(b, 9, 0);
        CHECK(((l >> 16) & 0xff) > 0xe0 && (l & 0xff) < 0x20 && ((r >> 16) & 0xff) < 0x20 && (r & 0xff) > 0xe0);
        GdipDeleteBrush((GpBrush *)lg);
    }
    /* GetDC on a bitmap: GDI's drawing comes back opaque */
    HDC dc = NULL;
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipGetDC(g, &dc), Ok);
    if (dc) {
        BitmapData bd;
        EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead, PixelFormat32bppARGB, &bd), WrongState);
        RECT rc = { 2, 2, 4, 4 };
        HBRUSH hb = CreateSolidBrush(RGB(0, 0, 255));
        FillRect(dc, &rc, hb);
        DeleteObject(hb);
        EXPECT(GdipReleaseDC(g, dc), Ok);
        CHECK(pixel(b, 2, 2) == 0xff0000ff && pixel(b, 3, 3) == 0xff0000ff && pixel(b, 1, 1) == 0 && pixel(b, 4, 4) == 0);
    }
    GdipDeletePen(pen);
    GdipDeleteBrush((GpBrush *)red);
    GdipDeleteBrush((GpBrush *)half);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    /* no Graphics on an indexed bitmap (Windows: OutOfMemory) */
    b = new_bitmap(4, 4, PixelFormat8bppIndexed);
    g = (GpGraphics *)0xdeadbeef;
    if (b) { EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), OutOfMemory); GdipDisposeImage((GpImage *)b); }
    CHECK(g == (GpGraphics *)0xdeadbeef);
    /* a 24 bpp bitmap goes through a converted copy */
    b = new_bitmap(4, 4, PixelFormat24bppRGB);
    if (b && GdipGetImageGraphicsContext((GpImage *)b, &g) == Ok) {
        GpSolidFill *s = NULL;
        GdipCreateSolidFill(0xff123456, &s);
        EXPECT(GdipFillRectangleI(g, (GpBrush *)s, 1, 1, 2, 2), Ok);
        CHECK(pixel(b, 1, 1) == 0xff123456 && pixel(b, 0, 0) == 0xff000000);
        GdipDeleteBrush((GpBrush *)s);
        GdipDeleteGraphics(g);
    }
    if (b) GdipDisposeImage((GpImage *)b);
}

static void test_text(void)
{
    GpFontFamily *fam = NULL;
    GpFont *font = NULL;
    EXPECT(GdipCreateFontFamilyFromName(L"Titania No Such Font Family", NULL, &fam), FontFamilyNotFound);
    EXPECT(GdipCreateFontFamilyFromName(NULL, NULL, &fam), InvalidParameter);
    EXPECT(GdipGetGenericFontFamilySansSerif(&fam), Ok);
    if (!fam) return;
    WCHAR name[LF_FACESIZE] = { 0 };
    EXPECT(GdipGetFamilyName(fam, name, 0), Ok);
    CHECK(name[0] != 0);
    EXPECT(GdipCreateFont(fam, 0, FontStyleRegular, UnitPixel, &font), InvalidParameter);
    EXPECT(GdipCreateFont(fam, 12, FontStyleRegular, UnitDisplay, &font), InvalidParameter);
    EXPECT(GdipCreateFont(fam, 16, FontStyleBold, UnitPixel, &font), Ok);
    if (!font) return;
    REAL size = 0;
    INT style = -1;
    EXPECT(GdipGetFontSize(font, &size), Ok);
    EXPECT(GdipGetFontStyle(font, &style), Ok);
    CHECK(size == 16 && style == FontStyleBold);
    GpBitmap *b = new_bitmap(64, 32, PixelFormat32bppARGB);
    GpGraphics *g = NULL;
    GdipGetImageGraphicsContext((GpImage *)b, &g);
    GpSolidFill *br = NULL;
    GdipCreateSolidFill(0xff000000, &br);
    GpStringFormat *fmt = NULL;
    EXPECT(GdipCreateStringFormat(0, 0, &fmt), Ok);
    EXPECT(GdipSetStringFormatAlign(fmt, 3), InvalidParameter);
    EXPECT(GdipSetStringFormatAlign(fmt, StringAlignmentCenter), Ok);
    RectF layout = { 0, 0, 64, 32 }, bounds = { -1, -1, -1, -1 };
    INT fitted = -1, lines = -1;
    EXPECT(GdipMeasureString(g, L"Wi", -1, font, &layout, fmt, &bounds, &fitted, &lines), Ok);
    CHECK(bounds.Width > 4 && bounds.Width <= 64 && bounds.Height > 8 && bounds.Height <= 32 && fitted == 2 && lines == 1);
    EXPECT(GdipMeasureString(g, L"", 0, font, &layout, fmt, &bounds, &fitted, &lines), Ok);
    CHECK(bounds.Width == 0 && fitted == 0 && lines == 0);
    EXPECT(GdipMeasureString(g, L"x", 1, font, &layout, fmt, NULL, NULL, NULL), InvalidParameter);
    EXPECT(GdipDrawString(g, L"Wi", -1, font, &layout, fmt, (GpBrush *)br), Ok);
    int ink = 0;
    for (int y = 0; y < 32; y++) for (int x = 0; x < 64; x++) if (pixel(b, x, y) >> 24) ink++;
    CHECK(ink > 10);   /* glyphs in black with coverage alpha */
    /* clipped to a small layout rect: nothing outside it */
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    RectF small = { 0, 0, 6, 32 };
    EXPECT(GdipDrawString(g, L"WWWW", 4, font, &small, NULL, (GpBrush *)br), Ok);
    ink = 0;
    for (int y = 0; y < 32; y++) for (int x = 7; x < 64; x++) if (pixel(b, x, y) >> 24) ink++;
    CHECK(ink == 0);
    EXPECT(GdipDrawString(g, NULL, 1, font, &layout, fmt, (GpBrush *)br), InvalidParameter);
    EXPECT(GdipDrawString(g, L"x", 1, NULL, &layout, fmt, (GpBrush *)br), InvalidParameter);
    EXPECT(GdipDrawString(g, L"x", 1, font, &layout, fmt, NULL), InvalidParameter);
    REAL h = 0;
    EXPECT(GdipGetFontHeight(font, g, &h), Ok);
    CHECK(h > 12 && h < 32);
    LOGFONTW lf;
    EXPECT(GdipGetLogFontW(font, g, &lf), Ok);
    CHECK(lf.lfHeight == -16 && lf.lfWeight == FW_BOLD);
    GpFont *f2 = NULL;
    HDC sdc = GetDC(NULL);
    EXPECT(GdipCreateFontFromLogfontW(sdc, &lf, &f2), Ok);
    if (f2) { EXPECT(GdipGetFontSize(f2, &size), Ok); CHECK(size == 16); GdipDeleteFont(f2); }
    ReleaseDC(NULL, sdc);
    GdipDeleteStringFormat(fmt);
    GdipDeleteBrush((GpBrush *)br);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    GdipDeleteFont(font);
    GdipDeleteFontFamily(fam);
}

static void test_codecs(void)
{
    UINT n = 0, size = 0;
    EXPECT(GdipGetImageEncodersSize(&n, NULL), InvalidParameter);
    EXPECT(GdipGetImageEncodersSize(&n, &size), Ok);
    CHECK(n >= 2 && size > n * sizeof(ImageCodecInfo));   /* BMP, PNG (+ JPEG) */
    ImageCodecInfo *enc = malloc(size + 64);
    /* Wine's test_encoders: any mismatch is GenericError */
    EXPECT(GdipGetImageEncoders(n, size, NULL), GenericError);
    EXPECT(GdipGetImageEncoders(0, size, enc), GenericError);
    EXPECT(GdipGetImageEncoders(n, size - 1, enc), GenericError);
    EXPECT(GdipGetImageEncoders(n, size + 1, enc), GenericError);
    EXPECT(GdipGetImageEncoders(n, size, enc), Ok);
    BOOL png = FALSE, jpeg = FALSE;
    for (UINT i = 0; i < n; i++) {
        CHECK(enc[i].Flags & ImageCodecFlagsEncoder);
        CHECK(enc[i].MimeType && enc[i].FilenameExtension && enc[i].SigCount >= 1 && enc[i].SigPattern && enc[i].SigMask);
        if (!wcscmp(enc[i].MimeType, L"image/png")) { png = TRUE; CHECK(IsEqualGUID(&enc[i].Clsid, &clsid_png)); CHECK(enc[i].SigPattern[0] == 0x89); }
        if (!wcscmp(enc[i].MimeType, L"image/jpeg")) { jpeg = TRUE; CHECK(IsEqualGUID(&enc[i].FormatID, &fmt_jpeg)); }
        /* strings and signatures inside the buffer */
        CHECK((BYTE *)enc[i].MimeType > (BYTE *)(enc + n) && (BYTE *)enc[i].MimeType < (BYTE *)enc + size);
        CHECK(enc[i].SigMask + enc[i].SigCount * enc[i].SigSize <= (BYTE *)enc + size);
    }
    CHECK(png);
    jpeg_enc = jpeg;
    if (!jpeg) printf("skip: no JPEG encoder (no libjpeg-turbo for this architecture)\n");
    free(enc);
    UINT dn = 0, ds = 0;
    EXPECT(GdipGetImageDecodersSize(&dn, &ds), Ok);
    CHECK(dn > n);   /* ICO only decodes */
    ImageCodecInfo *dec = malloc(ds);
    EXPECT(GdipGetImageDecoders(dn, ds, dec), Ok);
    BOOL ico = FALSE;
    for (UINT i = 0; i < dn; i++) if (!wcscmp(dec[i].MimeType, L"image/x-icon")) ico = !(dec[i].Flags & ImageCodecFlagsEncoder);
    CHECK(ico);
    EXPECT(GdipGetImageDecoders(dn, ds - 2, dec), GenericError);
    free(dec);
}

static void test_save(const WCHAR *dir)
{
    GpBitmap *b = new_bitmap(5, 3, PixelFormat32bppARGB);
    if (!b) return;
    for (int y = 0; y < 3; y++) for (int x = 0; x < 5; x++) GdipBitmapSetPixel(b, x, y, (ARGB)((x * 50) << 16 | (y * 100) << 8 | 0x20 | (x == 4 ? 0x40000000u : 0xff000000u)));
    IStream *s = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK);
    EXPECT(GdipSaveImageToStream(NULL, s, &clsid_png, NULL), InvalidParameter);
    EXPECT(GdipSaveImageToStream((GpImage *)b, NULL, &clsid_png, NULL), InvalidParameter);
    EXPECT(GdipSaveImageToStream((GpImage *)b, s, NULL, NULL), InvalidParameter);
    EXPECT(GdipSaveImageToStream((GpImage *)b, s, &fmt_png, NULL), UnknownImageFormat);   /* a format id is not an encoder */
    EXPECT(GdipSaveImageToStream((GpImage *)b, s, &clsid_png, NULL), Ok);
    ULONG n;
    BYTE *data = stream_bytes(s, &n);
    IStream_Release(s);
    CHECK(n > 8 && data[0] == 0x89 && data[1] == 'P');
    GpBitmap *r = load_strict(data, n, TRUE);
    if (r) {
        PixelFormat f;
        GdipGetImagePixelFormat((GpImage *)r, &f);
        CHECK(f == PixelFormat32bppARGB);
        int diff = 0;
        for (int y = 0; y < 3; y++) for (int x = 0; x < 5; x++) if (pixel(r, x, y) != pixel(b, x, y)) diff++;
        CHECK(diff == 0);   /* PNG is lossless */
        GdipDisposeImage((GpImage *)r);
    }
    free(data);
    /* BMP of a 24 bpp copy, exact; JPEG with a quality parameter, approximate */
    GpBitmap *b24 = NULL;
    EXPECT(GdipCloneBitmapAreaI(0, 0, 5, 3, PixelFormat24bppRGB, b, &b24), Ok);
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    EXPECT(GdipSaveImageToStream((GpImage *)b24, s, &clsid_bmp, NULL), Ok);
    data = stream_bytes(s, &n);
    IStream_Release(s);
    CHECK(data[0] == 'B' && data[1] == 'M');
    r = load_strict(data, n, TRUE);
    if (r) { CHECK(pixel(r, 3, 2) == pixel(b24, 3, 2)); GdipDisposeImage((GpImage *)r); }
    free(data);
    GpBitmap *flat = new_bitmap(16, 16, PixelFormat24bppRGB);
    GpGraphics *g = NULL;
    GdipGetImageGraphicsContext((GpImage *)flat, &g);
    GdipGraphicsClear(g, 0xff3060c0);
    GdipDeleteGraphics(g);
    ULONG lo_n = 0, hi_n = 0;
    for (int q = 0; q < 2; q++) {
        ULONG quality = q ? 100 : 5;
        EncoderParameters ep = { 1, { { { 0x1d5be4b5, 0xfa4a, 0x452d, { 0x9c, 0xdd, 0x5d, 0xb3, 0x51, 0x05, 0xe7, 0xeb } }, 1, EncoderParameterValueTypeLong, &quality } } };
        CreateStreamOnHGlobal(NULL, TRUE, &s);
        if (!jpeg_enc) {   /* not listed, so it fails cleanly */
            EXPECT(GdipSaveImageToStream((GpImage *)flat, s, &clsid_jpeg, &ep), UnknownImageFormat);
            IStream_Release(s);
            continue;
        }
        EXPECT(GdipSaveImageToStream((GpImage *)flat, s, &clsid_jpeg, &ep), Ok);
        data = stream_bytes(s, &n);
        IStream_Release(s);
        CHECK(data[0] == 0xff && data[1] == 0xd8);
        if (q) hi_n = n; else lo_n = n;
        r = load_strict(data, n, TRUE);
        if (r) {
            GUID raw;
            UINT flags;
            ARGB p = pixel(r, 8, 8);
            int tol = q ? 8 : 40;   /* quality 5 shifts flat colours too */
            CHECK(CLOSE((p >> 16) & 0xff, 0x30, tol) && CLOSE((p >> 8) & 0xff, 0x60, tol) && CLOSE(p & 0xff, 0xc0, tol));
            GdipGetImageRawFormat((GpImage *)r, &raw);
            CHECK(IsEqualGUID(&raw, &fmt_jpeg));
            GdipGetImageFlags((GpImage *)r, &flags);
            CHECK(flags & ImageFlagsColorSpaceYCBCR);
            GdipDisposeImage((GpImage *)r);
        }
        free(data);
    }
    CHECK(!jpeg_enc || (lo_n && hi_n && lo_n <= hi_n));
    /* Titania's WIC has no GIF encoder: GIF is listed as a decoder only and saving fails cleanly */
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    EXPECT(GdipSaveImageToStream((GpImage *)flat, s, &clsid_gif, NULL), UnknownImageFormat);
    IStream_Release(s);
    /* an indexed bitmap keeps its palette through PNG */
    GpBitmap *idx = load_strict(png_pal8, sizeof png_pal8, TRUE);
    if (idx) {
        CreateStreamOnHGlobal(NULL, TRUE, &s);
        EXPECT(GdipSaveImageToStream((GpImage *)idx, s, &clsid_png, NULL), Ok);
        data = stream_bytes(s, &n);
        IStream_Release(s);
        r = load_strict(data, n, TRUE);
        if (r) {
            PixelFormat f;
            GdipGetImagePixelFormat((GpImage *)r, &f);
            CHECK(f == PixelFormat8bppIndexed);
            CHECK(pixel(r, 0, 0) == 0xff0a141e && pixel(r, 1, 0) == 0xffc86432);
            GdipDisposeImage((GpImage *)r);
        }
        free(data);
        GdipDisposeImage((GpImage *)idx);
    }
    /* a file whose path has spaces; an unknown encoder; a directory that does not exist */
    WCHAR path[MAX_PATH], bad[MAX_PATH];
    swprintf(path, MAX_PATH, L"%ls\\saved image.png", dir);
    swprintf(bad, MAX_PATH, L"%ls\\no such dir\\x.png", dir);
    EXPECT(GdipSaveImageToFile((GpImage *)b, path, &clsid_png, NULL), Ok);
    GpImage *img = NULL;
    EXPECT(GdipLoadImageFromFile(path, &img), Ok);
    if (img) { CHECK(pixel((GpBitmap *)img, 2, 1) == pixel(b, 2, 1)); GdipDisposeImage(img); }
    DeleteFileW(path);
    EXPECT(GdipSaveImageToFile((GpImage *)b, path, &fmt_png, NULL), UnknownImageFormat);
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
    CHECK(GdipSaveImageToFile((GpImage *)b, bad, &clsid_png, NULL) != Ok);
    EXPECT(GdipSaveImageToFile((GpImage *)b, NULL, &clsid_png, NULL), InvalidParameter);
    /* a locked bitmap is not saved */
    BitmapData bd;
    GdipBitmapLockBits(b, NULL, ImageLockModeRead, PixelFormat32bppARGB, &bd);
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    EXPECT(GdipSaveImageToStream((GpImage *)b, s, &clsid_png, NULL), WrongState);
    IStream_Release(s);
    GdipBitmapUnlockBits(b, &bd);
    GdipDisposeImage((GpImage *)flat);
    GdipDisposeImage((GpImage *)b24);
    GdipDisposeImage((GpImage *)b);
}

static void test_gdi_interop(void)
{
    GpBitmap *b = new_bitmap(2, 2, PixelFormat32bppARGB);
    if (!b) return;
    GdipBitmapSetPixel(b, 0, 0, 0xffff0000);
    GdipBitmapSetPixel(b, 1, 1, 0x80008000);
    HBITMAP hbm = NULL;
    EXPECT(GdipCreateHBITMAPFromBitmap(b, &hbm, 0), Ok);
    EXPECT(GdipCreateHBITMAPFromBitmap(NULL, &hbm, 0), InvalidParameter);
    if (hbm) {
        BITMAP bm;
        CHECK(GetObjectW(hbm, sizeof bm, &bm) == sizeof bm && bm.bmWidth == 2 && bm.bmHeight == 2 && bm.bmBitsPixel == 32);
        DWORD *px = bm.bmBits;
        CHECK(px && px[0] == 0xffff0000 && px[3] == 0x80004000);   /* top-down, premultiplied */
        GpBitmap *back = NULL;
        EXPECT(GdipCreateBitmapFromHBITMAP(hbm, NULL, &back), Ok);
        if (back) {
            PixelFormat f;
            GdipGetImagePixelFormat((GpImage *)back, &f);
            CHECK(f == PixelFormat32bppRGB);
            CHECK(pixel(back, 0, 0) == 0xffff0000);
            GdipDisposeImage((GpImage *)back);
        }
        DeleteObject(hbm);
    }
    /* over an opaque background */
    EXPECT(GdipCreateHBITMAPFromBitmap(b, &hbm, 0xffffffff), Ok);
    if (hbm) {
        BITMAP bm;
        GetObjectW(hbm, sizeof bm, &bm);
        CHECK(((DWORD *)bm.bmBits)[1] == 0xffffffff);
        DeleteObject(hbm);
    }
    GpBitmap *x = (GpBitmap *)0xdeadbeef;
    EXPECT(GdipCreateBitmapFromHBITMAP(NULL, NULL, &x), InvalidParameter);
    CHECK(x == (GpBitmap *)0xdeadbeef);
    HICON icon = NULL;
    EXPECT(GdipCreateHICONFromBitmap(b, &icon), Ok);
    if (icon) {
        ICONINFO ii;
        CHECK(GetIconInfo(icon, &ii));
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        GpBitmap *ib = NULL;
        EXPECT(GdipCreateBitmapFromHICON(icon, &ib), Ok);
        if (ib) { UINT w; GdipGetImageWidth((GpImage *)ib, &w); CHECK(w == 2); CHECK(pixel(ib, 0, 0) == 0xffff0000); GdipDisposeImage((GpImage *)ib); }
        DestroyIcon(icon);
    }
    EXPECT(GdipCreateHICONFromBitmap(b, NULL), InvalidParameter);
    GdipDisposeImage((GpImage *)b);
}

static void test_matrix(void)
{
    GpMatrix *m = NULL;
    REAL e[6];
    EXPECT(GdipCreateMatrix(&m), Ok);
    BOOL id = FALSE;
    EXPECT(GdipIsMatrixIdentity(m, &id), Ok);
    CHECK(id);
    EXPECT(GdipRotateMatrix(m, 90, MatrixOrderAppend), Ok);
    EXPECT(GdipTranslateMatrix(m, 10, 0, MatrixOrderAppend), Ok);
    GpPointF p = { 1, 0 };
    EXPECT(GdipTransformMatrixPoints(m, &p, 1), Ok);
    CHECK(p.X > 9.99f && p.X < 10.01f && p.Y > 0.99f && p.Y < 1.01f);
    EXPECT(GdipTransformMatrixPoints(m, &p, 0), InvalidParameter);
    EXPECT(GdipInvertMatrix(m), Ok);
    p.X = 10; p.Y = 1;
    GdipTransformMatrixPoints(m, &p, 1);
    CHECK(p.X > 0.99f && p.X < 1.01f && p.Y > -0.01f && p.Y < 0.01f);
    EXPECT(GdipSetMatrixElements(m, 1, 2, 2, 4, 0, 0), Ok);
    EXPECT(GdipInvertMatrix(m), InvalidParameter);   /* singular */
    EXPECT(GdipGetMatrixElements(m, e), Ok);
    CHECK(e[0] == 1 && e[1] == 2 && e[2] == 2 && e[3] == 4);   /* untouched */
    EXPECT(GdipScaleMatrix(m, 1, 1, 2), InvalidParameter);
    EXPECT(GdipDeleteMatrix(m), Ok);
    EXPECT(GdipDeleteMatrix(NULL), InvalidParameter);
    EXPECT(GdipCreateMatrix(NULL), InvalidParameter);
}

/* ---- the review 230 edge cases */

/* a Read that reports far more than it was asked for (and gave): the reader must not copy past its own buffer */
static HRESULT STDMETHODCALLTYPE liar_read(IStream *s, void *buf, ULONG n, ULONG *got)
{
    ULONG k = 0;
    HRESULT hr = strict_read_(s, buf, n, &k);
    if (got) *got = k ? k + 0x100000 : 0;
    return hr;
}
/* a Stat that ignores STATFLAG_NONAME: the caller frees the name */
static HRESULT STDMETHODCALLTYPE named_stat(IStream *s, STATSTG *st, DWORD f)
{
    HRESULT hr = strict_stat_(s, st, f);
    if (hr == S_OK) { st->pwcsName = CoTaskMemAlloc(8); memcpy(st->pwcsName, L"img", 8); }
    return hr;
}
static void test_stream_stat(void)
{
    /* Stat fails, says 0 (an unknown length), claims more or less than there is: the end position decides, the
     * image decodes and nothing reads at or past the end (cross: a Read crossing the end fails too) */
    const struct { HRESULT hr; BOOL over; ULONGLONG size; BOOL cross; } cases[] = {
        { E_NOTIMPL, FALSE, 0, TRUE }, { S_OK, TRUE, 0, TRUE }, { S_OK, TRUE, 4096, FALSE }, { S_OK, TRUE, 4, FALSE },
        { S_OK, TRUE, sizeof png_rgba - 1, FALSE }, { S_OK, TRUE, sizeof png_rgba + 1, FALSE },
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        strict_stream t;
        strict_stream_init(&t, png_rgba, sizeof png_rgba);
        t.strict_cross = cases[i].cross;
        t.stat_hr = cases[i].hr; t.stat_override = cases[i].over; t.stat_size = cases[i].size;
        GpBitmap *b = NULL;
        GpStatus st = GdipCreateBitmapFromStream(&t.iface, &b);
        if (st != Ok) printf("FAIL: stat case %u: %d\n", (unsigned)i, st), fails++;
        CHECK(strict_stream_ok(&t));
        if (b) { CHECK(pixel(b, 0, 0) == 0xffff0000); GdipDisposeImage((GpImage *)b); }
    }
    /* an empty stream whose Stat says 0: no Read at its end, not an image */
    strict_stream t;
    strict_stream_init(&t, png_rgba, 0);
    t.stat_override = TRUE;
    GpImage *img = (GpImage *)0xdeadbeef;
    CHECK(GdipLoadImageFromStream(&t.iface, &img) != Ok && img == NULL);
    CHECK(strict_stream_ok(&t) && t.reads == 0);
    /* Read reports more than asked */
    static IStreamVtbl liar_vtbl, named_vtbl;
    liar_vtbl = strict_stream_vtbl; liar_vtbl.Read = liar_read;
    named_vtbl = strict_stream_vtbl; named_vtbl.Stat = named_stat;
    const IStreamVtbl *vt[] = { &liar_vtbl, &named_vtbl };
    for (int i = 0; i < 2; i++) {
        strict_stream_init(&t, png_rgba, sizeof png_rgba);
        t.iface.lpVtbl = (IStreamVtbl *)vt[i];
        GpBitmap *b = NULL;
        EXPECT(GdipCreateBitmapFromStream(&t.iface, &b), Ok);
        CHECK(strict_stream_ok(&t));
        if (b) { CHECK(pixel(b, 2, 0) == 0xff0000ff); GdipDisposeImage((GpImage *)b); }
    }
}

/* an ICO of 32 bpp frames of the given sizes; frame i is filled with colour[i] */
static ULONG make_ico(BYTE *out, const int *sizes, const DWORD *colour, int n)
{
    WORD *dir = (WORD *)out;
    dir[0] = 0; dir[1] = 1; dir[2] = (WORD)n;
    ULONG off = 6 + 16 * n;
    for (int i = 0; i < n; i++) {
        int w = sizes[i], mrow = (w + 31) / 32 * 4;
        ULONG sz = sizeof(BITMAPINFOHEADER) + w * w * 4 + mrow * w;
        BYTE *e = out + 6 + 16 * i;
        e[0] = (BYTE)w; e[1] = (BYTE)w; e[2] = 0; e[3] = 0;
        *(WORD *)(e + 4) = 1; *(WORD *)(e + 6) = 32; memcpy(e + 8, &sz, 4); memcpy(e + 12, &off, 4);
        BITMAPINFOHEADER ih = { sizeof ih, w, 2 * w, 1, 32, BI_RGB, 0, 0, 0, 0, 0 };
        memcpy(out + off, &ih, sizeof ih);
        DWORD *px = (DWORD *)(out + off + sizeof ih);
        for (int k = 0; k < w * w; k++) px[k] = colour[i];
        memset(out + off + sizeof ih + w * w * 4, 0, mrow * w);
        off += sz;
    }
    return off;
}
static void test_frame_busy(void)
{
    static BYTE ico[2 * (40 + 32 * 32 * 4 + 4 * 32) + 64];
    const int sizes[] = { 16, 32 };
    const DWORD colour[] = { 0xffff0000, 0xff00ff00 };
    ULONG n = make_ico(ico, sizes, colour, 2);
    GpBitmap *b = load_strict(ico, n, TRUE);
    if (!b) return;
    UINT frames = 0, w = 0;
    EXPECT(GdipImageGetFrameCount((GpImage *)b, &dim_page, &frames), Ok);
    CHECK(frames == 2);
    GdipGetImageWidth((GpImage *)b, &w);
    CHECK(w == 16);
    GpGraphics *g = NULL;
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
    HDC dc = NULL;
    EXPECT(GdipGetDC(g, &dc), Ok);
    /* the HDC's DIB has frame 0's size: switching to the larger frame meanwhile is ObjectBusy (GdipReleaseDC writes back
     * 16x16, which a 32x32 frame would have overrun) */
    EXPECT(GdipImageSelectActiveFrame((GpImage *)b, &dim_page, 1), ObjectBusy);
    EXPECT(GdipImageSelectActiveFrame((GpImage *)b, &dim_page, 0), ObjectBusy);
    SetPixelV(dc, 3, 3, RGB(0, 0, 255));
    EXPECT(GdipReleaseDC(g, dc), Ok);
    CHECK(pixel(b, 3, 3) == 0xff0000ff && pixel(b, 0, 0) == 0xffff0000);
    EXPECT(GdipImageSelectActiveFrame((GpImage *)b, &dim_page, 1), Ok);
    GdipGetImageWidth((GpImage *)b, &w);
    CHECK(w == 32 && pixel(b, 31, 31) == 0xff00ff00);
    /* the same on the larger frame */
    EXPECT(GdipGetDC(g, &dc), Ok);
    EXPECT(GdipImageSelectActiveFrame((GpImage *)b, &dim_page, 0), ObjectBusy);
    EXPECT(GdipReleaseDC(g, dc), Ok);
    EXPECT(GdipImageSelectActiveFrame((GpImage *)b, &dim_page, 0), Ok);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
}

/* HICON masks: CreateBitmap rows are WORD-aligned (16 and 48 px are the common sizes a DWORD padding garbles) */
static void test_icon_mask(void)
{
    const int widths[] = { 1, 16, 17, 33, 48 };
    for (size_t i = 0; i < sizeof widths / sizeof *widths; i++) {
        int w = widths[i], h = 4;
        GpBitmap *b = new_bitmap(w, h, PixelFormat32bppARGB);
        if (!b) continue;
        /* the left half transparent, the right half opaque, on every row */
        for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) GdipBitmapSetPixel(b, x, y, x < w / 2 ? 0 : 0xff102030);
        HICON icon = NULL;
        EXPECT(GdipCreateHICONFromBitmap(b, &icon), Ok);
        if (icon) {
            ICONINFO ii = { 0 };
            CHECK(GetIconInfo(icon, &ii));
            BITMAP bm = { 0 };
            CHECK(ii.hbmMask && GetObjectW(ii.hbmMask, sizeof bm, &bm) == sizeof bm && bm.bmWidth == w && bm.bmHeight == h);
            int row = (w + 15) / 16 * 2;
            BYTE bits[64] = { 0 };
            CHECK(GetBitmapBits(ii.hbmMask, row * h, bits) == row * h);
            int bad = 0;
            for (int y = 0; y < h; y++)
                for (int x = 0; x < w; x++)
                    if (!!(bits[y * row + x / 8] & (0x80 >> (x % 8))) != (x < w / 2)) bad++;
            if (bad) printf("FAIL: icon width %d: %d mask bits wrong\n", w, bad), fails++;
            if (ii.hbmColor) DeleteObject(ii.hbmColor);
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            DestroyIcon(icon);
        }
        GdipDisposeImage((GpImage *)b);
    }
}

/* float.MaxValue / 1e10 layout rects (.NET's "unbounded"), non-finite ones */
static void test_text_extremes(void)
{
    GpFontFamily *fam = NULL;
    GpFont *font = NULL;
    if (GdipGetGenericFontFamilySansSerif(&fam) != Ok || !fam) return;
    EXPECT(GdipCreateFont(fam, 12, FontStyleRegular, UnitPixel, &font), Ok);
    GpBitmap *b = new_bitmap(200, 40, PixelFormat32bppARGB);
    GpGraphics *g = NULL;
    GdipGetImageGraphicsContext((GpImage *)b, &g);
    GpSolidFill *br = NULL;
    GdipCreateSolidFill(0xff000000, &br);
    if (!font || !g || !br) return;
    const WCHAR *text = L"several words on one line";
    RectF zero = { 2, 2, 0, 0 }, ref = { 0 };
    INT lines0 = 0, lines = 0;
    EXPECT(GdipMeasureString(g, text, -1, font, &zero, NULL, &ref, NULL, &lines0), Ok);
    CHECK(lines0 == 1 && ref.Width > 20 && ref.Height > 8 && ref.Height < 30);
    const REAL big[] = { FLT_MAX, 1e10f, 3e9f, 1e30f };
    for (size_t i = 0; i < sizeof big / sizeof *big; i++) {
        RectF r = { 2, 2, big[i], big[i] }, out = { 0 };
        EXPECT(GdipMeasureString(g, text, -1, font, &r, NULL, &out, NULL, &lines), Ok);
        if (lines != 1 || fabsf(out.Width - ref.Width) > 1 || fabsf(out.Height - ref.Height) > 1 || out.X != 2 || out.Y != 2)
            printf("FAIL: measure %g: %d lines, %g x %g at %g,%g\n", big[i], lines, out.Width, out.Height, out.X, out.Y), fails++;
        EXPECT(GdipGraphicsClear(g, 0), Ok);
        EXPECT(GdipDrawString(g, text, -1, font, &r, NULL, (GpBrush *)br), Ok);
        int ink = 0;
        for (int y = 0; y < 40; y++) for (int x = 0; x < 200; x += 2) if (pixel(b, x, y) >> 24) ink++;
        if (ink < 10) printf("FAIL: draw %g: %d ink\n", big[i], ink), fails++;
        /* centred in an unbounded rect: far away, nothing drawn, no overflow */
        GpStringFormat *fmt = NULL;
        GdipCreateStringFormat(0, 0, &fmt);
        GdipSetStringFormatAlign(fmt, StringAlignmentCenter);
        GdipSetStringFormatLineAlign(fmt, StringAlignmentCenter);
        EXPECT(GdipGraphicsClear(g, 0), Ok);
        EXPECT(GdipDrawString(g, text, -1, font, &r, fmt, (GpBrush *)br), Ok);
        CHECK(pixel(b, 100, 20) == 0);
        EXPECT(GdipMeasureString(g, text, -1, font, &r, fmt, &out, NULL, &lines), Ok);
        CHECK(lines == 1);
        GdipDeleteStringFormat(fmt);
        /* far negative origin with a huge size: no overflow */
        RectF neg = { -big[i], -big[i], big[i], big[i] };
        EXPECT(GdipDrawString(g, text, -1, font, &neg, NULL, (GpBrush *)br), Ok);
    }
    const REAL bad[] = { NAN, INFINITY, -INFINITY };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        RectF rs[4] = { { bad[i], 0, 10, 10 }, { 0, bad[i], 10, 10 }, { 0, 0, bad[i], 10 }, { 0, 0, 10, bad[i] } };
        for (int k = 0; k < 4; k++) {
            RectF out = { -1, -1, -1, -1 };
            EXPECT(GdipMeasureString(g, text, -1, font, &rs[k], NULL, &out, NULL, NULL), InvalidParameter);
            EXPECT(GdipDrawString(g, text, -1, font, &rs[k], NULL, (GpBrush *)br), InvalidParameter);
        }
    }
    GdipDeleteBrush((GpBrush *)br);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    GdipDeleteFont(font);
    GdipDeleteFontFamily(fam);
}

/* a 60000-point anti-aliased chart line on a tall bitmap: an active-edge list keeps the fill near linear in edges plus
 * rows (every scanline walking all 240000 edges of the stroke: rows x edges, about 2 s on both arches) */
static void test_long_polyline(void)
{
    enum { N = 60000, W = 500, H = 4000 };
    GpBitmap *b = new_bitmap(W, H, PixelFormat32bppPARGB);
    GpGraphics *g = NULL;
    GdipGetImageGraphicsContext((GpImage *)b, &g);
    GpPen *pen = NULL;
    GdipCreatePen1(0xff0000ff, 1.5f, UnitPixel, &pen);
    PointF *pts = malloc(N * sizeof *pts);
    if (!g || !pen || !pts) return;
    for (int i = 0; i < N; i++) { pts[i].X = 2 + i * (W - 4.f) / N; pts[i].Y = H / 2 + (H / 2 - 4) * sinf(i * 0.002f) + (i & 1 ? 1.f : -1.f); }
    EXPECT(GdipSetSmoothingMode(g, SmoothingModeAntiAlias), Ok);
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    EXPECT(GdipDrawLines(g, pen, pts, N), Ok);
    QueryPerformanceCounter(&t1);
    double ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
    printf("gdiplus: %d-point AA polyline in %.1f ms\n", N, ms);
    CHECK(ms < 1000);
    CHECK(pixel(b, 2, H / 2) >> 24);   /* the line starts at the middle left */
    free(pts);
    GdipDeletePen(pen);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
}

/* two threads on one bitmap: LockBits is taken atomically (the loser gets WrongState, never the winner's buffer);
 * drawing it as a source from two threads shares one premultiplied cache */
static GpBitmap *shared_bmp;
static volatile LONG inside, overlaps, wins, losses, other;
static DWORD WINAPI lock_thread(void *arg)
{
    (void)arg;
    for (int i = 0; i < 20000; i++) {
        BitmapData bd;
        GpStatus st = GdipBitmapLockBits(shared_bmp, NULL, ImageLockModeRead | ImageLockModeWrite, PixelFormat24bppRGB, &bd);
        if (st == WrongState) { InterlockedIncrement(&losses); continue; }
        if (st != Ok) { InterlockedIncrement(&other); continue; }
        if (InterlockedExchange(&inside, 1)) InterlockedIncrement(&overlaps);
        memset(bd.Scan0, (BYTE)i, (size_t)bd.Stride * bd.Height);   /* the whole converted buffer: freed under us = a crash */
        InterlockedExchange(&inside, 0);
        if (GdipBitmapUnlockBits(shared_bmp, &bd) != Ok) InterlockedIncrement(&other);
        InterlockedIncrement(&wins);
    }
    return 0;
}
static DWORD WINAPI draw_thread(void *arg)
{
    GpBitmap *dst = new_bitmap(16, 16, PixelFormat32bppARGB);
    GpGraphics *g = NULL;
    GdipGetImageGraphicsContext((GpImage *)dst, &g);
    for (int i = 0; i < 2000 && g; i++) {
        if (GdipDrawImageI(g, (GpImage *)arg, 0, 0) != Ok) InterlockedIncrement(&other);
        if (!(i & 15)) GdipBitmapSetPixel((GpBitmap *)arg, 1, 1, 0xff000000 | i);   /* invalidates the cache */
    }
    if (g) { ARGB c = pixel(dst, 5, 5); if (c != 0xff336699) InterlockedIncrement(&other); GdipDeleteGraphics(g); }
    GdipDisposeImage((GpImage *)dst);
    return 0;
}
static void test_threads(void)
{
    shared_bmp = new_bitmap(32, 32, PixelFormat32bppARGB);
    if (!shared_bmp) return;
    HANDLE th[2];
    for (int i = 0; i < 2; i++) th[i] = CreateThread(NULL, 0, lock_thread, NULL, 0, NULL);
    WaitForMultipleObjects(2, th, TRUE, INFINITE);
    for (int i = 0; i < 2; i++) CloseHandle(th[i]);
    CHECK(overlaps == 0 && other == 0 && wins > 0 && wins + losses == 40000);
    printf("gdiplus: LockBits from two threads: %ld won, %ld WrongState\n", (long)wins, (long)losses);
    GdipDisposeImage((GpImage *)shared_bmp);
    /* source_pbgra from two drawing threads (ARGB: converted through the cache) */
    GpBitmap *src = new_bitmap(16, 16, PixelFormat32bppARGB);
    if (!src) return;
    for (int y = 0; y < 16; y++) for (int x = 0; x < 16; x++) GdipBitmapSetPixel(src, x, y, 0xff336699);
    other = 0;
    for (int i = 0; i < 2; i++) th[i] = CreateThread(NULL, 0, draw_thread, src, 0, NULL);
    WaitForMultipleObjects(2, th, TRUE, INFINITE);
    for (int i = 0; i < 2; i++) CloseHandle(th[i]);
    CHECK(other == 0);
    GdipDisposeImage((GpImage *)src);
}

/* LockBits with the caller's buffer: a stride smaller than a row would overlap rows and run past the buffer */
static void test_lock_user_stride(void)
{
    GpBitmap *b = new_bitmap(4, 2, PixelFormat32bppARGB);
    if (!b) return;
    BitmapData bd;
    BYTE user[64];
    const INT strides[] = { 12, -12, 4, 1 };
    for (size_t i = 0; i < sizeof strides / sizeof *strides; i++) {
        bd.Scan0 = user; bd.Stride = strides[i];
        EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead | ImageLockModeUserInputBuf, PixelFormat32bppARGB, &bd), InvalidParameter);
    }
    /* exactly a row, either direction: fine; 24 bpp rows of 12 bytes take 12 */
    bd.Scan0 = user; bd.Stride = 16;
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead | ImageLockModeUserInputBuf, PixelFormat32bppARGB, &bd), Ok);
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    bd.Scan0 = user + 16; bd.Stride = -16;
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead | ImageLockModeUserInputBuf, PixelFormat32bppARGB, &bd), Ok);
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    bd.Scan0 = user; bd.Stride = 12;
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead | ImageLockModeUserInputBuf, PixelFormat24bppRGB, &bd), Ok);
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    /* a refused lock leaves the bitmap unlocked */
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead, PixelFormat32bppARGB, &bd), Ok);
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    GdipDisposeImage((GpImage *)b);
    /* a caller's Scan0 with rows wider than an INT: InvalidParameter (as for bitmaps GDI+ allocates) */
    GpBitmap *x = (GpBitmap *)0xdeadbeef;
    EXPECT(GdipCreateBitmapFromScan0(0x20000000, 1, 4, PixelFormat32bppARGB, user, &x), InvalidParameter);
    /* the halftone palette flag on an 8 bpp Scan0 bitmap, as on an allocated one */
    BYTE px8[8] = { 0 };
    x = NULL;
    EXPECT(GdipCreateBitmapFromScan0(4, 2, 4, PixelFormat8bppIndexed, px8, &x), Ok);
    if (x) {
        INT sz = 0;
        GdipGetImagePaletteSize((GpImage *)x, &sz);
        ColorPalette *pal = malloc(sz);
        EXPECT(GdipGetImagePalette((GpImage *)x, pal, sz), Ok);
        CHECK(pal->Flags == PaletteFlagsHalftone);
        free(pal);
        GdipDisposeImage((GpImage *)x);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* the lines before a crash */
    WCHAR dir[MAX_PATH], tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lsgdiplus test %lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    CoInitialize(NULL);
    GdiplusStartupInput in = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok;
    if (GdiplusStartup(&tok, &in, NULL) != Ok) { printf("FAIL: GdiplusStartup\n"); return 1; }
    test_startup();
    test_unimplemented();
    test_decode_png();
    test_decode_bmp_files(dir);
    test_scan0();
    test_lockbits();
    test_draw_dib();
    test_fill_bitmap();
    test_text();
    test_codecs();
    test_save(dir);
    test_gdi_interop();
    test_matrix();
    test_stream_stat();
    test_frame_busy();
    test_icon_mask();
    test_text_extremes();
    test_long_polyline();
    test_threads();
    test_lock_user_stride();
    GdiplusShutdown(tok);
    RemoveDirectoryW(dir);
    if (!fails) printf("GDIPLUS OK\n");
    return fails != 0;
}
