/* gdiplus: startup, decoding PNG/JPEG/BMP from files and strict streams (no read at or past the end, Guild Wars 2's
 * pattern), LockBits formats, drawing to bitmaps and DIB HDCs with pixel checks, codec lists, saving and round trips,
 * the status codes of invalid calls, and NotImplemented from the exports Titania does not implement. */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <float.h>
#include <string.h>
#include <limits.h>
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
static ULONG STDMETHODCALLTYPE strict_heap_release_(IStream *s)
{
    strict_stream *t = strict_of_(s);
    ULONG r = InterlockedDecrement(&t->ref);
    if (!r) free(t);
    return r;
}
static GpBitmap *load_strict(const BYTE *data, ULONG size, BOOL cross)
{
    static IStreamVtbl heap_vtbl;
    if (!heap_vtbl.Release) {
        heap_vtbl = strict_stream_vtbl;
        heap_vtbl.Release = strict_heap_release_;
    }
    strict_stream *t = (strict_stream *)malloc(sizeof *t);
    strict_stream_init(t, data, size);
    t->iface.lpVtbl = &heap_vtbl;
    t->strict_cross = cross;
    GpBitmap *b = NULL;
    EXPECT(GdipCreateBitmapFromStream(&t->iface, &b), Ok);
    CHECK(strict_stream_ok(t));
    IStream_Release(&t->iface);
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
    GdiplusShutdown(tok);
}

/* NotImplemented where Windows itself answers it (GdipGetPathGradientPath for any brush) */
static void test_unimplemented(void)
{
    GpPathGradient *pg = NULL;
    GpPath *path = NULL;
    GpPointF pts[3] = { { 0, 0 }, { 10, 0 }, { 0, 10 } };
    EXPECT(GdipCreatePathGradient(pts, 3, WrapModeTile, &pg), Ok);
    EXPECT(GdipCreatePath(FillModeAlternate, &path), Ok);
    EXPECT(GdipGetPathGradientPath(pg, path), NotImplemented);
    EXPECT(GdipSetPathGradientPath(pg, path), NotImplemented);
    GdipDeletePath(path);
    GdipDeleteBrush((GpBrush *)pg);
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
        /* Win7+/Win11: SetPixel on an indexed bitmap maps to nearest palette entry */
        EXPECT(GdipBitmapSetPixel(b, 0, 0, 0xff000000), Ok);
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
    /* 48/64bpp: linear, 1.0 at 8192 (WIC's s2.13 fixed point); Windows creates them (oracle p14.gfx.gdip.fmt.64argb) */
    const PixelFormat deep[2] = { PixelFormat64bppARGB, PixelFormat48bppRGB };
    for (int i = 0; i < 2; i++) {
        b = NULL;
        EXPECT(GdipCreateBitmapFromScan0(4, 4, 0, deep[i], NULL, &b), Ok);
        if (!b) continue;
        PixelFormat f = 0;
        EXPECT(GdipGetImagePixelFormat((GpImage *)b, &f), Ok);
        CHECK(f == deep[i]);
        EXPECT(GdipBitmapSetPixel(b, 1, 1, 0xFF00FF00), Ok);
        CHECK(pixel(b, 1, 1) == 0xFF00FF00);
        GdipDisposeImage((GpImage *)b);
    }
    /* Win11: PixelFormat64bppPARGB is supported */
    b = NULL;
    EXPECT(GdipCreateBitmapFromScan0(4, 4, 0, PixelFormat64bppPARGB, NULL, &b), Ok);
    if (b) GdipDisposeImage((GpImage *)b);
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
        EXPECT(GdipCloneBitmapAreaI(1, 0, 2, 2, PixelFormat24bppRGB, b, &c), OutOfMemory);
        EXPECT(GdipCloneBitmapAreaI(-1, 0, 1, 1, PixelFormat24bppRGB, b, &c), OutOfMemory);
        EXPECT(GdipCloneBitmapAreaI(0, 0, 0, 1, PixelFormat24bppRGB, b, &c), OutOfMemory);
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
    EXPECT(GdipBitmapUnlockBits(b, &bd), Win32Error);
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
    /* a converted read+write lock: fills the buffer first, the unlock converts back */
    EXPECT(GdipBitmapLockBits(b, &rc, ImageLockModeRead | ImageLockModeWrite, PixelFormat24bppRGB, &bd), Ok);
    p = (BYTE *)bd.Scan0;
    CHECK(p[2] == 0xff);   /* (1,1) red */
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
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead, PixelFormat64bppPARGB, &bd), Ok);   /* Win11: 64bppPARGB locks */
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead, PixelFormat64bppARGB, &bd), Ok);   /* 64bppARGB locks (Windows) */
    CHECK(bd.PixelFormat == PixelFormat64bppARGB && bd.Scan0 && bd.Stride >= 8 * (INT)bd.Width);
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead, PixelFormat8bppIndexed, &bd), Ok);   /* Win11: quantising lock */
    EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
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
    EXPECT(GdipSetPixelOffsetMode(g, PixelOffsetModeHalf), Ok);   /* Win11: exact 2x2 pixel blocks without None's half-pixel shift */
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
    /* Win11 26100 (own-tests/classified.tsv:4710) converts non-pixel source units (UnitInch -> Ok) */
    EXPECT(GdipDrawImageRectRectI(g, (GpImage *)src, 6, 6, 1, 1, 0, 0, 1, 1, UnitInch, NULL, NULL, NULL), Ok);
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

/* 32-bpp DIBSection preserves destination alpha for transparent layered windows (bug: surf_begin stamped 0xff
 * onto every alpha byte in the drawn rect, turning transparent PNG splash backgrounds opaque black). */
static void test_dib_alpha(void)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 16, -16, 1, 32, BI_RGB } };
    DWORD *bits = NULL;
    HBITMAP dib = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(dc, dib);
    CHECK(dib && bits && dc);
    if (!dib || !bits || !dc) return;
    memset(bits, 0, 16 * 16 * sizeof *bits);

    GpGraphics *g = NULL;
    EXPECT(GdipCreateFromHDC(dc, &g), Ok);
    if (!g) { SelectObject(dc, old); DeleteObject(dib); DeleteDC(dc); return; }

    /* Decode the 3x2 RGBA PNG: row 0 = red, half-green (a=0x80), blue; row 1 = white, black, transparent (0) */
    GpBitmap *png = load_strict(png_rgba, sizeof png_rgba, FALSE);
    CHECK(png != NULL);
    if (png) {
        /* 1:1 fast path onto zero-filled 32-bpp DIB */
        EXPECT(GdipDrawImageRectI(g, (GpImage *)png, 2, 2, 3, 2), Ok);
        GdiFlush();
        CHECK(bits[0] == 0x00000000u);                        /* outside rect: transparent */
        CHECK(bits[2 * 16 + 2] == 0xffff0000u);               /* opaque red */
        CHECK((bits[2 * 16 + 3] >> 24) == 0x80u);             /* semi-transparent green: alpha preserved */
        CHECK(CLOSE((bits[2 * 16 + 3] >> 8) & 0xff, 0x80, 1) && (bits[2 * 16 + 3] & 0xff00ffu) == 0);
        CHECK(bits[2 * 16 + 4] == 0xff0000ffu);               /* opaque blue */
        CHECK(bits[3 * 16 + 2] == 0xffffffffu);               /* opaque white */
        CHECK(bits[3 * 16 + 3] == 0xff000000u);               /* opaque black */
        CHECK(bits[3 * 16 + 4] == 0x00000000u);               /* transparent PNG pixel stays alpha=0, NOT 0xff000000! */

        /* Scaled bilinear path onto zero-filled region: transparent corner stays 0x00000000 */
        EXPECT(GdipSetInterpolationMode(g, InterpolationModeNearestNeighbor), Ok);
        EXPECT(GdipDrawImageRectI(g, (GpImage *)png, 8, 2, 6, 4), Ok);
        GdiFlush();
        CHECK(bits[2 * 16 + 8] == 0xffff0000u);
        CHECK(bits[5 * 16 + 13] == 0x00000000u);              /* scaled transparent corner: alpha=0 */
        GdipDisposeImage((GpImage *)png);
    }

    /* Second semi-transparent draw composites SourceOver in both RGB and alpha */
    GpSolidFill *half_red = NULL;
    EXPECT(GdipCreateSolidFill(0x80ff0000u, &half_red), Ok);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)half_red, 3, 2, 2, 2), Ok);
    GdiFlush();
    /* (3, 2) was premul 0x80008000; over with 0x80800000 -> A ~= 0xc0, R ~= 0x80, G ~= 0x40, B == 0 */
    DWORD over = bits[2 * 16 + 3];
    CHECK(CLOSE(over >> 24, 0xc0, 2) && CLOSE((over >> 16) & 0xff, 0x80, 2) &&
          CLOSE((over >> 8) & 0xff, 0x40, 2) && (over & 0xff) == 0);
    CHECK(bits[3 * 16 + 4] == 0x80800000u);                   /* over transparent 0x00000000 -> premul half red */
    CHECK(bits[0] == 0x00000000u);                            /* outside stays transparent */

    /* GdipGraphicsClear(g, 0) + antialiased FillEllipse onto 32-bpp DIB */
    EXPECT(GdipGraphicsClear(g, 0x00000000u), Ok);
    GdiFlush();
    CHECK(bits[2 * 16 + 2] == 0x00000000u && bits[15 * 16 + 15] == 0x00000000u);
    GpSolidFill *solid_red = NULL;
    EXPECT(GdipCreateSolidFill(0xffff0000u, &solid_red), Ok);
    EXPECT(GdipSetSmoothingMode(g, SmoothingModeAntiAlias), Ok);
    EXPECT(GdipFillEllipseI(g, (GpBrush *)solid_red, 2, 2, 12, 12), Ok);
    GdiFlush();
    CHECK(bits[0] == 0x00000000u && bits[2 * 16 + 2] == 0x00000000u);   /* corners outside circle stay alpha=0 */
    CHECK(bits[8 * 16 + 8] == 0xffff0000u);                              /* center opaque red */
    int partial_alpha = 0;
    for (int i = 0; i < 16 * 16; i++) {
        BYTE a = (BYTE)(bits[i] >> 24);
        if (a > 0 && a < 255) partial_alpha++;
    }
    CHECK(partial_alpha > 0);

    /* UpdateLayeredWindow with ULW_ALPHA | AC_SRC_ALPHA accepts this GDI+-drawn DIB */
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "GdipLayeredSplash";
    RegisterClassA(&wc);
    HWND hw = CreateWindowExA(WS_EX_LAYERED, "GdipLayeredSplash", "", WS_POPUP, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL);
    if (hw) {
        POINT pt = { 0, 0 }, src_pt = { 0, 0 };
        SIZE sz = { 16, 16 };
        BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
        CHECK(UpdateLayeredWindow(hw, NULL, &pt, &sz, dc, &src_pt, 0, &bf, ULW_ALPHA));
        DestroyWindow(hw);
    }

    /* Opaque GDI FillRect (alpha=0, non-zero RGB) + GDI+ semi-transparent draw still blends RGB accurately */
    RECT full = { 0, 0, 16, 16 };
    HBRUSH blue_br = CreateSolidBrush(RGB(0, 0, 255));
    FillRect(dc, &full, blue_br);
    DeleteObject(blue_br);
    GdiFlush();
    GpSolidFill *half_green = NULL;
    EXPECT(GdipCreateSolidFill(0x8000ff00u, &half_green), Ok);
    EXPECT(GdipSetSmoothingMode(g, SmoothingModeNone), Ok);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)half_green, 4, 4, 4, 4), Ok);
    GdiFlush();
    CHECK((bits[0] & 0xffffffu) == 0x0000ffu);
    DWORD blend_px = bits[5 * 16 + 5];
    CHECK(CLOSE((blend_px >> 8) & 0xff, 0x80, 2) && CLOSE(blend_px & 0xff, 0x7f, 2) && ((blend_px >> 16) & 0xff) == 0);

    GdipDeleteBrush((GpBrush *)half_green);
    GdipDeleteBrush((GpBrush *)solid_red);
    GdipDeleteBrush((GpBrush *)half_red);
    EXPECT(GdipDeleteGraphics(g), Ok);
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
    /* Union is a region now (topic 239): the pixel at 0,0 joins the clip */
    EXPECT(GdipSetClipRectI(g, 0, 0, 1, 1, CombineModeUnion), Ok);
    EXPECT(GdipGraphicsClear(g, 0xff00ff00), Ok);
    CHECK(pixel(b, 0, 0) == 0xff00ff00 && pixel(b, 1, 1) == 0xff000000 && pixel(b, 2, 2) == 0xff00ff00);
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
    /* Win7+/Win11: GdipGetImageGraphicsContext succeeds on indexed bitmaps */
    b = new_bitmap(4, 4, PixelFormat8bppIndexed);
    g = NULL;
    if (b) { EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok); if (g) GdipDeleteGraphics(g); GdipDisposeImage((GpImage *)b); }
    CHECK(g != NULL);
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
    /* Win11: GIF encoder saves cleanly as GIF89a */
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    EXPECT(GdipSaveImageToStream((GpImage *)flat, s, &clsid_gif, NULL), Ok);
    data = stream_bytes(s, &n);
    IStream_Release(s);
    CHECK(n >= 6 && memcmp(data, "GIF8", 4) == 0);
    free(data);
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
    /* the file is created before the encoder is looked up: a missing directory is Win32Error, even with an
     * unknown encoder (oracle p14.gfx.gdip.save_bogus_encoder) */
    EXPECT(GdipSaveImageToFile((GpImage *)b, bad, &clsid_png, NULL), Win32Error);
    EXPECT(GdipSaveImageToFile((GpImage *)b, bad, &fmt_png, NULL), Win32Error);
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
        CHECK(px && px[2] == 0xffff0000 && px[1] == 0x80004000);   /* Win11: bottom-up, premultiplied */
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
    /* over an opaque background (Win11: bottom-up, composites RGB over bg, preserves source alpha) */
    EXPECT(GdipCreateHBITMAPFromBitmap(b, &hbm, 0xffffffff), Ok);
    if (hbm) {
        BITMAP bm;
        GetObjectW(hbm, sizeof bm, &bm);
        CHECK(((DWORD *)bm.bmBits)[3] == 0x00ffffff);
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
/* animated GIF, disposal 3 (restore previous): frame 1 paints (0,0) green and is undone before frame 2 paints (1,0) blue */
static void test_gif_restore_previous(void)
{
    static const GUID dim_time = { 0x6aedbd6d, 0x3fb5, 0x418a, { 0x83, 0xa6, 0x7f, 0x45, 0x22, 0x9d, 0xc8, 0x72 } };
    static const BYTE gif[] = {
        'G', 'I', 'F', '8', '9', 'a', 2, 0, 1, 0, 0x91, 0, 0,
        0, 0, 0, 0xff, 0, 0, 0, 0xff, 0, 0, 0, 0xff,                                   /* black red green blue */
        0x21, 0xf9, 4, 0x04, 10, 0, 0, 0, 0x2c, 0, 0, 0, 0, 2, 0, 1, 0, 0, 2, 2, 0x4c, 0x0a, 0,   /* keep: red red */
        0x21, 0xf9, 4, 0x0c, 10, 0, 0, 0, 0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x54, 0x01, 0,   /* restore: green */
        0x21, 0xf9, 4, 0x04, 10, 0, 0, 0, 0x2c, 1, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x5c, 0x01, 0,   /* keep: blue */
        0x3b };
    GpBitmap *b = load_strict(gif, sizeof gif, TRUE);
    if (!b) return;
    UINT frames = 0;
    EXPECT(GdipImageGetFrameCount((GpImage *)b, &dim_time, &frames), Ok);
    CHECK(frames == 3);
    EXPECT(GdipImageSelectActiveFrame((GpImage *)b, &dim_time, 1), Ok);
    CHECK(pixel(b, 0, 0) == 0xff00ff00 && pixel(b, 1, 0) == 0xffff0000);
    EXPECT(GdipImageSelectActiveFrame((GpImage *)b, &dim_time, 2), Ok);
    CHECK(pixel(b, 0, 0) == 0xffff0000 && pixel(b, 1, 0) == 0xff0000ff);
    GdipDisposeImage((GpImage *)b);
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
    /* a smooth 100k-point curve with a wide round-join pen, two thirds of it outside the bitmap: the joins cost points in
     * proportion to their turn and are skipped off the target (a whole disc each made this ~13M points) */
    enum { N2 = 100000 };
    PointF *p2 = malloc(N2 * sizeof *p2);
    if (p2) {
        for (int i = 0; i < N2; i++) { p2[i].X = -W + i * (3.f * W) / N2; p2[i].Y = H / 2 + 300 * sinf(i * 0.0005f); }
        GdipSetPenWidth(pen, 40);
        GdipSetPenLineJoin(pen, LineJoinRound);
        QueryPerformanceCounter(&t0);
        EXPECT(GdipDrawLines(g, pen, p2, N2), Ok);
        QueryPerformanceCounter(&t1);
        ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
        printf("gdiplus: %d-point round-join polyline in %.1f ms\n", N2, ms);
        CHECK(ms < 1500);
        CHECK(pixel(b, W / 2, (INT)(H / 2 + 300 * sinf(N2 / 2 * 0.0005f))) >> 24);
        free(p2);
    }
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

/* review 230 M6: GDI+ locks a Graphics for each call. While GdipGetDC holds the HDC every call on it is ObjectBusy (the
 * state getters, transforms, Save/Restore and DeleteGraphics included, which used to run), from any thread; argument
 * errors still come first; outputs stay untouched; any thread may release the DC. */
static GpGraphics *busy_g;
static volatile LONG busy_ok, busy_busy, busy_other;
static DWORD WINAPI busy_calls(void *arg)
{
    (void)arg;
    REAL r = 7.0f;
    UINT u = 77;
    GraphicsState state = 77;
    INT x = 7, y = 7;
    GpMatrix *m = NULL;
    GdipCreateMatrix(&m);
    GpRegion *rg = NULL;
    GdipCreateRegion(&rg);
    GpRectF rc = { 1, 2, 3, 4 };
    BOOL v = 7;
    HRGN hr = (HRGN)0x77;
    GpBitmap *nb = (GpBitmap *)0x77;
    LOGFONTW lf;
    memset(&lf, 0x77, sizeof lf);
    GpFontFamily *fam = NULL;
    GpFont *font = NULL;
    GdipGetGenericFontFamilySansSerif(&fam);
    if (fam) GdipCreateFont(fam, 12, 0, UnitPixel, &font);
    EXPECT(GdipGetDpiX(busy_g, &r), ObjectBusy);
    EXPECT(GdipGetDpiY(busy_g, &r), ObjectBusy);
    EXPECT(GdipGetDpiX(busy_g, NULL), InvalidParameter);   /* arguments first */
    EXPECT(GdipGetPageScale(busy_g, &r), ObjectBusy);
    CHECK(r == 7.0f);
    EXPECT(GdipGetTextContrast(busy_g, &u), ObjectBusy);
    CHECK(u == 77);
    EXPECT(GdipSetRenderingOrigin(busy_g, 1, 1), ObjectBusy);
    EXPECT(GdipGetRenderingOrigin(busy_g, &x, &y), ObjectBusy);
    CHECK(x == 7 && y == 7);
    EXPECT(GdipSaveGraphics(busy_g, &state), ObjectBusy);
    CHECK(state == 77);
    EXPECT(GdipRestoreGraphics(busy_g, 1), ObjectBusy);
    EXPECT(GdipTranslateWorldTransform(busy_g, 1, 1, MatrixOrderPrepend), ObjectBusy);
    EXPECT(GdipScaleWorldTransform(busy_g, 2, 2, MatrixOrderPrepend), ObjectBusy);
    EXPECT(GdipRotateWorldTransform(busy_g, 90, MatrixOrderPrepend), ObjectBusy);
    EXPECT(GdipMultiplyWorldTransform(busy_g, m, MatrixOrderPrepend), ObjectBusy);
    EXPECT(GdipTranslateWorldTransform(busy_g, 1, 1, 7), InvalidParameter);
    EXPECT(GdipGetWorldTransform(busy_g, m), ObjectBusy);
    EXPECT(GdipCreateBitmapFromGraphics(4, 4, busy_g, &nb), ObjectBusy);
    CHECK(nb == (GpBitmap *)0x77);
    EXPECT(GdipGetRegionBounds(rg, busy_g, &rc), ObjectBusy);
    CHECK(rc.X == 1 && rc.Width == 3);
    EXPECT(GdipIsEmptyRegion(rg, busy_g, &v), ObjectBusy);
    EXPECT(GdipIsInfiniteRegion(rg, busy_g, &v), ObjectBusy);
    EXPECT(GdipIsEqualRegion(rg, rg, busy_g, &v), ObjectBusy);
    EXPECT(GdipIsVisibleRegionPoint(rg, 0, 0, busy_g, &v), ObjectBusy);
    EXPECT(GdipIsVisibleRegionRect(rg, 0, 0, 1, 1, busy_g, &v), ObjectBusy);
    CHECK(v == 7);
    EXPECT(GdipGetRegionHRgn(rg, busy_g, &hr), ObjectBusy);
    CHECK(hr == (HRGN)0x77);
    EXPECT(GdipIsVisibleRegionPoint(rg, 0, 0, NULL, &v), Ok);   /* no Graphics: nothing to lock */
    CHECK(v == TRUE);
    if (font) {
        EXPECT(GdipGetLogFontW(font, busy_g, &lf), ObjectBusy);
        CHECK(lf.lfHeight == 0x77777777);
        EXPECT(GdipGetFontHeight(font, busy_g, &r), ObjectBusy);
        CHECK(r == 7.0f);
    }
    EXPECT(GdipSetClipRect(busy_g, 0, 0, 1, 1, CombineModeReplace), ObjectBusy);
    EXPECT(GdipGraphicsClear(busy_g, 0xff00ff00), ObjectBusy);
    EXPECT(GdipDeleteGraphics(busy_g), ObjectBusy);   /* the Graphics stays usable */
    if (font) GdipDeleteFont(font);
    if (fam) GdipDeleteFontFamily(fam);
    GdipDeleteRegion(rg);
    GdipDeleteMatrix(m);
    return 0;
}
static DWORD WINAPI busy_release(void *arg)
{
    EXPECT(GdipReleaseDC(busy_g, (HDC)arg), Ok);
    return 0;
}
static DWORD WINAPI busy_fill(void *arg)
{
    GpSolidFill *br = NULL;
    GdipCreateSolidFill((ARGB)(UINT_PTR)arg, &br);
    for (int i = 0; i < 3000; i++) {
        GpStatus st = GdipFillRectangleI(busy_g, (GpBrush *)br, 0, 0, 8, 8);
        if (st == Ok) InterlockedIncrement(&busy_ok);
        else if (st == ObjectBusy) InterlockedIncrement(&busy_busy);
        else InterlockedIncrement(&busy_other);
        REAL d;
        st = GdipGetDpiX(busy_g, &d);   /* a short call between the long ones */
        if (st != Ok && st != ObjectBusy) InterlockedIncrement(&busy_other);
    }
    GdipDeleteBrush((GpBrush *)br);
    return 0;
}
static void run_thread(LPTHREAD_START_ROUTINE fn, void *arg)
{
    HANDLE t = CreateThread(NULL, 0, fn, arg, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
}
static void test_graphics_busy(void)
{
    GpBitmap *b = new_bitmap(8, 8, PixelFormat32bppARGB);
    if (!b) return;
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &busy_g), Ok);
    HDC dc = NULL;
    EXPECT(GdipGetDC(busy_g, &dc), Ok);
    busy_calls(NULL);                 /* the thread that holds the DC */
    run_thread(busy_calls, NULL);     /* another thread */
    REAL r = 0;
    run_thread(busy_release, dc);     /* released from a thread that did not get it */
    EXPECT(GdipGetDpiX(busy_g, &r), Ok);
    CHECK(r > 0);
    GraphicsState state = 0;
    EXPECT(GdipSaveGraphics(busy_g, &state), Ok);
    EXPECT(GdipTranslateWorldTransform(busy_g, 2, 2, MatrixOrderPrepend), Ok);
    GpSolidFill *br = NULL;
    GdipCreateSolidFill(0xff0000ff, &br);
    EXPECT(GdipFillRectangleI(busy_g, (GpBrush *)br, 0, 0, 2, 2), Ok);
    EXPECT(GdipRestoreGraphics(busy_g, state), Ok);
    CHECK(pixel(b, 2, 2) == 0xff0000ff && pixel(b, 3, 3) == 0xff0000ff && pixel(b, 1, 1) == 0 && pixel(b, 4, 4) == 0);
    /* an HDC Graphics: GdipGetDC hands out its own HDC, the same lock */
    HDC mdc = CreateCompatibleDC(NULL);
    GpGraphics *hg = NULL;
    EXPECT(GdipCreateFromHDC(mdc, &hg), Ok);
    HDC got = NULL;
    EXPECT(GdipGetDC(hg, &got), Ok);
    CHECK(got == mdc);
    EXPECT(GdipSaveGraphics(hg, &state), ObjectBusy);
    EXPECT(GdipDeleteGraphics(hg), ObjectBusy);
    EXPECT(GdipReleaseDC(hg, got), Ok);
    EXPECT(GdipReleaseDC(hg, got), InvalidParameter);
    EXPECT(GdipDeleteGraphics(hg), Ok);
    DeleteDC(mdc);
    /* two threads drawing on one Graphics: each call runs alone (Ok) or gets ObjectBusy, nothing else */
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, busy_fill, (void *)(UINT_PTR)0xffff0000, 0, NULL);
    th[1] = CreateThread(NULL, 0, busy_fill, (void *)(UINT_PTR)0xff00ff00, 0, NULL);
    WaitForMultipleObjects(2, th, TRUE, INFINITE);
    CloseHandle(th[0]); CloseHandle(th[1]);
    CHECK(busy_other == 0 && busy_ok > 0 && busy_ok + busy_busy == 6000);
    ARGB c = pixel(b, 5, 5);
    CHECK(c == 0xffff0000 || c == 0xff00ff00);
    printf("gdiplus: one Graphics from two threads: %ld Ok, %ld ObjectBusy\n", (long)busy_ok, (long)busy_busy);
    EXPECT(GdipDeleteGraphics(busy_g), Ok);
    GdipDeleteBrush((GpBrush *)br);
    GdipDisposeImage((GpImage *)b);
}

/* LockBits with the caller's buffer: Win11 26100 accepts nonzero |stride| < row_bytes when the span is accessible,
 * while stride == 0 and unmapped spans fail with InvalidParameter */
static void test_lock_user_stride(void)
{
    GpBitmap *b = new_bitmap(4, 2, PixelFormat32bppARGB);
    if (!b) return;
    BitmapData bd;
    BYTE user[64];
    bd.Scan0 = user; bd.Stride = 0;
    EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead | ImageLockModeUserInputBuf, PixelFormat32bppARGB, &bd), InvalidParameter);
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
    if (guard) {
        VirtualAlloc(guard, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        bd.Scan0 = guard + 0x1000 - 16; bd.Stride = 12; /* span 12+16=28 crosses into PAGE_NOACCESS */
        EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead | ImageLockModeUserInputBuf, PixelFormat32bppARGB, &bd), InvalidParameter);
        VirtualFree(guard, 0, MEM_RELEASE);
    }
    const INT strides[] = { 12, -12, 4, 1 };
    for (size_t i = 0; i < sizeof strides / sizeof *strides; i++) {
        bd.Scan0 = strides[i] < 0 ? user + (-strides[i]) : user;
        bd.Stride = strides[i];
        EXPECT(GdipBitmapLockBits(b, NULL, ImageLockModeRead | ImageLockModeUserInputBuf, PixelFormat32bppARGB, &bd), Ok);
        EXPECT(GdipBitmapUnlockBits(b, &bd), Ok);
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

/* ------------------------------------------------------------------ paths (expected values: Windows, from Wine's tests) */
typedef struct { REAL x, y; BYTE t; } pt_t;
#define PS PathPointTypeStart
#define PL PathPointTypeLine
#define PB PathPointTypeBezier
#define PC PathPointTypeCloseSubpath
static void check_path_(GpPath *p, const pt_t *e, INT n, REAL tol, int line)
{
    INT c = -1;
    EXPECT(GdipGetPointCount(p, &c), Ok);
    if (c != n) { printf("FAIL line %d: %d points, want %d\n", line, c, n); fails++; return; }
    if (!n) return;
    GpPointF *pts = malloc(n * sizeof *pts);
    BYTE *t = malloc(n);
    EXPECT(GdipGetPathPoints(p, pts, n), Ok);
    EXPECT(GdipGetPathTypes(p, t, n), Ok);
    for (INT i = 0; i < n; i++)
        if (t[i] != e[i].t || fabsf(pts[i].X - e[i].x) > tol || fabsf(pts[i].Y - e[i].y) > tol) {
            printf("FAIL line %d: point %d = (%.3f,%.3f) type %#x, want (%.3f,%.3f) %#x\n", line, i, pts[i].X, pts[i].Y, t[i], e[i].x, e[i].y, e[i].t);
            fails++;
            break;
        }
    free(pts);
    free(t);
}
#define check_path(p, e, tol) check_path_(p, e, (INT)(sizeof(e) / sizeof(e[0])), tol, __LINE__)

static void test_path_build(void)
{
    GpPath *p = NULL;
    INT n;
    EXPECT(GdipCreatePath(FillModeAlternate, NULL), InvalidParameter);
    EXPECT(GdipCreatePath(FillModeAlternate, &p), Ok);
    if (!p) return;
    EXPECT(GdipDeletePath(NULL), InvalidParameter);
    EXPECT(GdipGetPointCount(p, &n), Ok);
    CHECK(n == 0);
    EXPECT(GdipGetPointCount(NULL, &n), InvalidParameter);
    EXPECT(GdipGetPointCount(p, NULL), InvalidParameter);

    /* lines: an open figure continues, a repeated start point is not added again */
    GpPointF l[9];
    for (int i = 0; i < 9; i++) { l[i].X = i * 5.0f * (i % 2); l[i].Y = 50.0f - i * 5.0f; }
    EXPECT(GdipAddPathLine2(NULL, l, 2), InvalidParameter);
    EXPECT(GdipAddPathLine2(p, NULL, 2), InvalidParameter);
    EXPECT(GdipAddPathLine2(p, l, 0), InvalidParameter);
    EXPECT(GdipAddPathLine2(p, l, -1), InvalidParameter);
    EXPECT(GdipAddPathLine2(p, l, 3), Ok);
    EXPECT(GdipAddPathLine2(p, l + 3, 3), Ok);
    EXPECT(GdipClosePathFigure(p), Ok);
    EXPECT(GdipAddPathLine2(p, l + 6, 3), Ok);
    static const pt_t line2[] = { {0,50,PS}, {5,45,PL}, {0,40,PL}, {15,35,PL}, {0,30,PL}, {25,25,PL|PC}, {0,20,PS}, {35,15,PL}, {0,10,PL} };
    check_path(p, line2, 0.001f);
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathLine2(p, l, 3), Ok);
    EXPECT(GdipAddPathLine2(p, l + 2, 3), Ok);
    EXPECT(GdipGetPointCount(p, &n), Ok);
    CHECK(n == 5);

    /* reverse: figure order and segment types flip, closes stay with their figure */
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipReversePath(NULL), InvalidParameter);
    EXPECT(GdipReversePath(p), Ok);   /* empty */
    EXPECT(GdipAddPathLine2(p, l, 4), Ok);
    EXPECT(GdipClosePathFigure(p), Ok);
    EXPECT(GdipAddPathLine2(p, l + 4, 3), Ok);
    EXPECT(GdipReversePath(p), Ok);
    static const pt_t rev[] = { {0,20,PS}, {25,25,PL}, {0,30,PL}, {15,35,PS}, {0,40,PL}, {5,45,PL}, {0,50,PL|PC} };
    check_path(p, rev, 0.001f);

    /* Beziers: groups of three, a matching start continues the figure */
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathBezier(p, 10, 10, 20, 10, 20, 20, 30, 20), Ok);
    EXPECT(GdipAddPathBezier(p, 30, 20, 40, 20, 40, 30, 50, 30), Ok);
    EXPECT(GdipAddPathBezier(p, 50, 10, 60, 10, 60, 20, 70, 20), Ok);
    static const pt_t bez[] = { {10,10,PS}, {20,10,PB}, {20,20,PB}, {30,20,PB}, {40,20,PB}, {40,30,PB}, {50,30,PB}, {50,10,PL}, {60,10,PB}, {60,20,PB}, {70,20,PB} };
    check_path(p, bez, 0.001f);
    GpPointF b5[5] = { {0,0}, {1,1}, {2,2}, {3,3}, {4,4} };
    EXPECT(GdipAddPathBeziers(p, b5, 5), InvalidParameter);
    EXPECT(GdipAddPathBeziers(p, b5, 3), InvalidParameter);
    EXPECT(GdipAddPathBeziers(p, NULL, 4), InvalidParameter);

    /* arcs: 90 degree pieces from the start angle, angles are directions on the ellipse */
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathArc(p, 100, 100, 1, 0, 0, 90), InvalidParameter);
    EXPECT(GdipAddPathArc(p, 100, 100, 0, 1, 0, 90), InvalidParameter);
    EXPECT(GdipAddPathArc(p, 100, 100, -40, 1, 0, 90), InvalidParameter);
    EXPECT(GdipAddPathArc(p, 100, 100, 500, 700, 0, 90), Ok);
    EXPECT(GdipAddPathArc(p, 100, 100, 500, 700, 0, 100), Ok);
    EXPECT(GdipAddPathArc(p, 100, 100, 500, 700, -80, 100), Ok);
    EXPECT(GdipAddPathArc(p, 100, 100, 500, 700, 80, -100), Ok);
    static const pt_t arc[] = { {600,450,PS}, {600,643.3f,PB}, {488.1f,800,PB}, {350,800,PB}, {600,450,PL}, {600,643.3f,PB}, {488.1f,800,PB},
        {350,800,PB}, {329.8f,800,PB}, {309.7f,796.6f,PB}, {290.1f,789.8f,PB}, {409.9f,110.2f,PL}, {544.0f,156.5f,PB}, {625.8f,346.2f,PB},
        {592.7f,533.9f,PB}, {592.5f,535.3f,PB}, {592.2f,536.7f,PB}, {592.0f,538.1f,PB}, {409.9f,789.8f,PL}, {544.0f,743.5f,PB},
        {625.8f,553.8f,PB}, {592.7f,366.1f,PB}, {592.5f,364.7f,PB}, {592.2f,363.3f,PB}, {592.0f,361.9f,PB} };
    check_path(p, arc, 0.4f);
    EXPECT(GdipAddPathArc(p, 100, 100, 500, 700, 50, 0), Ok);   /* a 0 sweep adds nothing */
    EXPECT(GdipGetPointCount(p, &n), Ok);
    CHECK(n == 25);
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathLine(p, 1, 0, 1, 0.5f), Ok);
    EXPECT(GdipAddPathArc(p, 0, 0, 1, 1, 0, 90), Ok);
    static const pt_t arc2[] = { {1,0,PS}, {1,0.5f,PL}, {1,0.776142f,PB}, {0.776142f,1,PB}, {0.5f,1,PB} };
    check_path(p, arc2, 0.00001f);
    /* more than a turn is one turn (4 pieces), degenerate and huge angles do not hang */
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathArc(p, 0, 0, 10, 10, 50, -400), Ok);
    EXPECT(GdipGetPointCount(p, &n), Ok);
    CHECK(n == 13);
    EXPECT(GdipAddPathArc(p, 0, 0, 10, 10, 1e30f, 1e30f), Ok);
    EXPECT(GdipAddPathArc(p, 0, 0, 10, 10, 0, NAN), InvalidParameter);

    /* ellipses: always their own closed figure, negative and zero sizes kept */
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathEllipse(p, 10, 100, 20, 50.5f), Ok);
    GpPointF two[2] = { {7,11}, {13,17} };
    EXPECT(GdipAddPathLine2(p, two, 2), Ok);
    EXPECT(GdipAddPathEllipse(p, 10, 200, -5, -10), Ok);
    static const pt_t ell[] = { {30,125.25f,PS}, {30,139.2f,PB}, {25.52f,150.5f,PB}, {20,150.5f,PB}, {14.48f,150.5f,PB}, {10,139.2f,PB},
        {10,125.25f,PB}, {10,111.3f,PB}, {14.48f,100,PB}, {20,100,PB}, {25.52f,100,PB}, {30,111.3f,PB}, {30,125.25f,PB|PC},
        {7,11,PS}, {13,17,PL}, {5,195,PS}, {5,192.24f,PB}, {6.12f,190,PB}, {7.5f,190,PB}, {8.88f,190,PB}, {10,192.24f,PB}, {10,195,PB},
        {10,197.76f,PB}, {8.88f,200,PB}, {7.5f,200,PB}, {6.12f,200,PB}, {5,197.76f,PB}, {5,195,PB|PC} };
    check_path(p, ell, 0.02f);

    /* rectangles: empty and negative ones add nothing */
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathRectangle(p, 0, 0, -5, 5), Ok);
    EXPECT(GdipAddPathRectangle(p, 0, 0, 5, 0), Ok);
    EXPECT(GdipGetPointCount(p, &n), Ok);
    CHECK(n == 0);
    GpRectF rs[2] = { { 5, 5, 100, 50 }, { 100, 50, 120, 30 } };
    EXPECT(GdipAddPathRectangles(p, rs, 2), Ok);
    EXPECT(GdipAddPathRectangles(p, rs, 0), InvalidParameter);
    static const pt_t rect[] = { {5,5,PS}, {105,5,PL}, {105,55,PL}, {5,55,PL|PC}, {100,50,PS}, {220,50,PL}, {220,80,PL}, {100,80,PL|PC} };
    check_path(p, rect, 0.001f);
    GpPointF last = { -1, -1 };
    EXPECT(GdipGetPathLastPoint(p, &last), Ok);
    CHECK(last.X == 100 && last.Y == 80);
    EXPECT(GdipGetPathLastPoint(p, NULL), InvalidParameter);

    /* polygons start their own figure */
    EXPECT(GdipResetPath(p), Ok);
    GpPointF poly[5] = { {0,0}, {10,10}, {10,20}, {30,10}, {20,0} };
    EXPECT(GdipAddPathPolygon(p, poly, 2), InvalidParameter);
    EXPECT(GdipAddPathLine(p, 5, 5, 6, 8), Ok);
    EXPECT(GdipAddPathPolygon(p, poly, 5), Ok);
    static const pt_t pp[] = { {5,5,PS}, {6,8,PL}, {0,0,PS}, {10,10,PL}, {10,20,PL}, {30,10,PL}, {20,0,PL|PC} };
    check_path(p, pp, 0.001f);

    /* pies, and a degenerate one keeps its closed centre */
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathPie(NULL, 0, 0, 0, 0, 0, 0), InvalidParameter);
    EXPECT(GdipAddPathPie(p, 0, 0, 100, 50, 10, 50), Ok);
    static const pt_t pie[] = { {50,25,PS}, {97.2f,33.3f,PL}, {91.8f,40.9f,PB}, {79.4f,46.8f,PB}, {63.9f,49.0f,PB|PC} };
    check_path(p, pie, 0.1f);
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathPie(p, 0, 0, 0, 60, -90, 24), InvalidParameter);
    static const pt_t pie0[] = { {0,30,PS|PC} };
    check_path(p, pie0, 0.001f);

    /* cardinal splines */
    GpPointF c4[4] = { {0,0}, {10,10}, {10,20}, {30,10} };
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathCurve2(NULL, NULL, 0, 0), InvalidParameter);
    EXPECT(GdipAddPathCurve2(p, c4, -1, 0), InvalidParameter);
    EXPECT(GdipAddPathCurve2(p, c4, 1, 1), InvalidParameter);
    EXPECT(GdipAddPathCurve2(p, c4, 4, 1), Ok);
    static const pt_t curve[] = { {0,0,PS}, {3.33f,3.33f,PB}, {6.67f,3.33f,PB}, {10,10,PB}, {13.33f,16.67f,PB}, {3.33f,20,PB}, {10,20,PB},
        {16.67f,20,PB}, {23.33f,13.33f,PB}, {30,10,PB} };
    check_path(p, curve, 0.01f);
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathCurve(p, c4, 4), Ok);
    static const pt_t curve_d[] = { {0,0,PS}, {1.67f,1.67f,PB}, {8.33f,6.67f,PB}, {10,10,PB}, {11.67f,13.33f,PB}, {6.67f,20,PB}, {10,20,PB},
        {13.33f,20,PB}, {26.67f,11.67f,PB}, {30,10,PB} };
    check_path(p, curve_d, 0.01f);
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathCurve3(p, c4, 4, 0, 0, 0), InvalidParameter);
    EXPECT(GdipAddPathCurve3(p, c4, 4, 0, 4, 0), InvalidParameter);
    EXPECT(GdipAddPathCurve3(p, c4, 4, 1, 3, 0), InvalidParameter);
    EXPECT(GdipAddPathCurve3(p, c4, 4, 3, 1, 0), InvalidParameter);
    EXPECT(GdipAddPathCurve3(p, c4, 4, -1, 1, 0), InvalidParameter);
    /* review 239: off + nseg overflowed INT and passed the range check (reads far past the points) */
    EXPECT(GdipAddPathCurve3(p, c4, 4, 1, INT_MAX, 0), InvalidParameter);
    EXPECT(GdipAddPathCurve3(p, c4, 4, INT_MAX, 1, 0), InvalidParameter);
    EXPECT(GdipAddPathCurve3(p, c4, 4, INT_MAX, INT_MAX, 0), InvalidParameter);
    EXPECT(GdipAddPathCurve3(p, c4, 4, 1, 1, 1), Ok);
    static const pt_t curve5[] = { {10,10,PS}, {13.33f,16.67f,PB}, {3.33f,20,PB}, {10,20,PB} };
    check_path(p, curve5, 0.01f);
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathClosedCurve2(p, c4, 1, 1), InvalidParameter);
    EXPECT(GdipAddPathClosedCurve2(p, c4, 4, 1), Ok);
    static const pt_t ccurve[] = { {0,0,PS}, {-6.67f,0,PB}, {6.67f,3.33f,PB}, {10,10,PB}, {13.33f,16.67f,PB}, {3.33f,20,PB}, {10,20,PB},
        {16.67f,20,PB}, {33.33f,16.67f,PB}, {30,10,PB}, {26.67f,3.33f,PB}, {6.67f,0,PB}, {0,0,PB|PC} };
    check_path(p, ccurve, 0.01f);

    /* AddPathPath: connect turns the first point into a line, also from the path itself */
    GpPath *q = NULL;
    EXPECT(GdipCreatePath(FillModeAlternate, &q), Ok);
    EXPECT(GdipAddPathLine(q, 1, 1, 2, 2), Ok);
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathLine(p, 0, 0, 0, 5), Ok);
    EXPECT(GdipAddPathPath(p, q, TRUE), Ok);
    EXPECT(GdipAddPathPath(p, q, FALSE), Ok);
    EXPECT(GdipAddPathPath(p, p, TRUE), Ok);
    EXPECT(GdipAddPathPath(p, NULL, TRUE), InvalidParameter);
    static const pt_t pathpath[] = { {0,0,PS}, {0,5,PL}, {1,1,PL}, {2,2,PL}, {1,1,PS}, {2,2,PL}, {0,0,PL}, {0,5,PL}, {1,1,PL}, {2,2,PL}, {1,1,PS}, {2,2,PL} };
    check_path(p, pathpath, 0.001f);
    GdipDeletePath(q);

    /* CreatePath2: count <= 0, Bezier groups, a trailing Start */
    static const GpPointF cp[3] = { {1,1}, {2,1}, {2,2} };
    BYTE ct[3] = { PL, PL, PS };
    q = (GpPath *)0xdeadbeef;
    EXPECT(GdipCreatePath2(cp, ct, 0, FillModeAlternate, &q), OutOfMemory);
    CHECK(q == NULL);
    EXPECT(GdipCreatePath2(NULL, ct, 2, FillModeAlternate, &q), InvalidParameter);
    EXPECT(GdipCreatePath2(cp, ct, 2, FillModeAlternate, &q), Ok);
    static const pt_t cp2[] = { {1,1,PS}, {2,1,PL} };
    if (q) { check_path(q, cp2, 0); GdipDeletePath(q); }
    EXPECT(GdipCreatePath2(cp, ct, 3, FillModeAlternate, &q), Ok);
    if (q) { EXPECT(GdipGetPointCount(q, &n), Ok); CHECK(n == 0); GdipDeletePath(q); }
    BYTE bt[3] = { PS, PB, PB };
    EXPECT(GdipCreatePath2(cp, bt, 3, FillModeWinding, &q), Ok);
    if (q) {
        EXPECT(GdipGetPointCount(q, &n), Ok); CHECK(n == 0);
        INT fm = -1;
        EXPECT(GdipGetPathFillMode(q, (GpFillMode *)&fm), Ok); CHECK(fm == FillModeWinding);
        GdipDeletePath(q);
    }

    /* reading back: buffer sizes */
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathLine(p, 5, 5, 100, 50), Ok);
    GpPointF pts[4];
    BYTE types[4];
    PathData d = { 1, pts, types };
    EXPECT(GdipGetPathData(p, &d), OutOfMemory);
    CHECK(d.Count == 1);
    d.Count = 4;
    EXPECT(GdipGetPathData(p, &d), Ok);
    CHECK(d.Count == 2 && pts[1].X == 100 && types[1] == PL);
    d.Count = -1;   /* a negative count: OutOfMemory before any copy, nothing written */
    pts[0].X = 77;
    EXPECT(GdipGetPathData(p, &d), OutOfMemory);
    CHECK(d.Count == -1 && pts[0].X == 77);
    d.Points = NULL;
    EXPECT(GdipGetPathData(p, &d), InvalidParameter);
    EXPECT(GdipGetPathPoints(p, pts, 1), InsufficientBuffer);
    EXPECT(GdipGetPathPoints(p, pts, 0), InvalidParameter);
    EXPECT(GdipGetPathTypes(p, NULL, 4), InvalidParameter);
    GpPoint pi[2];
    EXPECT(GdipGetPathPointsI(p, pi, 2), Ok);
    CHECK(pi[1].X == 100 && pi[1].Y == 50);
    EXPECT(GdipSetPathFillMode(p, 2), InvalidParameter);
    EXPECT(GdipSetPathMarker(p), Ok);
    EXPECT(GdipGetPathTypes(p, types, 4), Ok);
    CHECK(types[1] == (PL | PathPointTypePathMarker));
    EXPECT(GdipClearPathMarkers(p), Ok);
    EXPECT(GdipGetPathTypes(p, types, 4), Ok);
    CHECK(types[1] == PL);
    GdipDeletePath(p);
}

static void test_path_ops(void)
{
    GpPath *p = NULL;
    GpMatrix *m = NULL;
    INT n;
    EXPECT(GdipCreatePath(FillModeAlternate, &p), Ok);
    EXPECT(GdipCreateMatrix(&m), Ok);
    if (!p || !m) return;
    /* flatten: lines only, end points on the curve, closes kept */
    EXPECT(GdipFlattenPath(NULL, m, 0), InvalidParameter);
    EXPECT(GdipFlattenPath(p, m, 0.25f), Ok);   /* empty */
    EXPECT(GdipAddPathEllipse(p, 0, 0, 100, 50), Ok);
    EXPECT(GdipFlattenPath(p, NULL, 0.25f), Ok);
    EXPECT(GdipGetPointCount(p, &n), Ok);
    CHECK(n > 16 && n < 200);
    if (n > 0 && n < 200) {
        GpPointF pts[200];
        BYTE t[200];
        EXPECT(GdipGetPathPoints(p, pts, n), Ok);
        EXPECT(GdipGetPathTypes(p, t, n), Ok);
        CHECK(t[0] == PS && t[n - 1] == (PL | PC) && pts[0].X == 100 && pts[0].Y == 25);
        int bad = 0;
        for (INT i = 0; i < n; i++) {
            REAL ex = (pts[i].X - 50) / 50, ey = (pts[i].Y - 25) / 25;
            if (fabsf(sqrtf(ex * ex + ey * ey) - 1) > 0.02f || (i && t[i] != PL && t[i] != (PL | PC))) bad++;
        }
        CHECK(bad == 0);
    }
    /* widen: a horizontal line becomes its outline rectangle; the matrix applies first */
    GpPen *pen = NULL;
    EXPECT(GdipCreatePen1(0xffffffff, 10, UnitPixel, &pen), Ok);
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipWidenPath(p, pen, m, 1), OutOfMemory);   /* empty */
    EXPECT(GdipAddPathLine(p, 5, 10, 50, 10), Ok);
    EXPECT(GdipWidenPath(NULL, pen, m, 1), InvalidParameter);
    EXPECT(GdipWidenPath(p, NULL, m, 1), InvalidParameter);
    EXPECT(GdipWidenPath(p, pen, m, 1), Ok);
    static const pt_t wl[] = { {5,5,PS}, {50,5,PL}, {50,15,PL}, {5,15,PL|PC} };
    check_path(p, wl, 0.001f);
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathLine(p, 2.5f, 10, 25, 10), Ok);
    EXPECT(GdipScaleMatrix(m, 2, 1, MatrixOrderAppend), Ok);
    EXPECT(GdipWidenPath(p, pen, m, 1), Ok);
    check_path(p, wl, 0.001f);
    /* outline hit test */
    BOOL res = FALSE;
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathLine(p, 0, 20, 100, 20), Ok);
    EXPECT(GdipIsOutlineVisiblePathPoint(p, 50, 23, pen, NULL, &res), Ok);
    CHECK(res);
    EXPECT(GdipIsOutlineVisiblePathPoint(p, 50, 30, pen, NULL, &res), Ok);
    CHECK(!res);
    EXPECT(GdipIsOutlineVisiblePathPoint(p, 50, 20, NULL, NULL, &res), InvalidParameter);
    GdipDeletePen(pen);

    /* transform; NULL is a no-op */
    EXPECT(GdipTransformPath(p, NULL), Ok);
    EXPECT(GdipTransformPath(NULL, m), InvalidParameter);
    EXPECT(GdipTransformPath(p, m), Ok);
    GpPointF lp;
    EXPECT(GdipGetPathLastPoint(p, &lp), Ok);
    CHECK(lp.X == 200 && lp.Y == 20);

    /* world bounds (control points), through a matrix, empty */
    GpRectF r = { 1, 1, 1, 1 };
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipGetPathWorldBounds(p, &r, NULL, NULL), Ok);
    CHECK(r.X == 0 && r.Y == 0 && r.Width == 0 && r.Height == 0);
    GpPointF lb[10];
    for (int i = 0; i < 10; i++) { lb[i].X = 200 + i * 50.0f * (i % 2); lb[i].Y = 200 + i * 50.0f * !(i % 2); }
    EXPECT(GdipAddPathArc(p, 100, 100, 500, 700, 0, 100), Ok);
    EXPECT(GdipAddPathLine2(p, lb, 10), Ok);
    EXPECT(GdipGetPathWorldBounds(p, &r, NULL, NULL), Ok);
    CHECK(CLOSE(r.X, 200, 1) && CLOSE(r.Y, 200, 1) && CLOSE(r.Width, 450, 1) && CLOSE(r.Height, 600, 1));
    GpMatrix *m2 = NULL;
    EXPECT(GdipCreateMatrix2(1.5f, 0, 1, 1.2f, 10.4f, 10.2f, &m2), Ok);
    EXPECT(GdipGetPathWorldBounds(p, &r, m2, NULL), Ok);
    CHECK(fabsf(r.X - 510.4f) < 2 && fabsf(r.Y - 250.2f) < 2 && fabsf(r.Width - 1275) < 2 && fabsf(r.Height - 720) < 2);
    EXPECT(GdipGetPathWorldBounds(p, NULL, NULL, NULL), InvalidParameter);
    GdipDeleteMatrix(m2);

    /* hit tests: pixel rule of regions, empty, the graphics is ignored */
    EXPECT(GdipResetPath(p), Ok);
    res = TRUE;
    EXPECT(GdipIsVisiblePathPoint(p, 0, 0, NULL, &res), Ok);
    CHECK(!res);
    EXPECT(GdipIsVisiblePathPoint(p, 0, 0, NULL, NULL), InvalidParameter);
    EXPECT(GdipAddPathRectangle(p, 0, 0, 10, 10), Ok);
    EXPECT(GdipIsVisiblePathPoint(p, 0, 0, NULL, &res), Ok);
    CHECK(res);
    EXPECT(GdipIsVisiblePathPoint(p, 9.4f, 9, NULL, &res), Ok);
    CHECK(res);
    EXPECT(GdipIsVisiblePathPoint(p, 9.6f, 9, NULL, &res), Ok);
    CHECK(!res);
    EXPECT(GdipIsVisiblePathPoint(p, 1e30f, 1e30f, NULL, &res), Ok);
    CHECK(!res);
    EXPECT(GdipIsVisiblePathPointI(p, -1, 5, NULL, &res), Ok);
    CHECK(!res);
    /* fill modes: an inner square in the same direction is a hole only for Alternate */
    EXPECT(GdipAddPathRectangle(p, 2, 2, 6, 6), Ok);
    EXPECT(GdipIsVisiblePathPoint(p, 5, 5, NULL, &res), Ok);
    CHECK(!res);
    EXPECT(GdipSetPathFillMode(p, FillModeWinding), Ok);
    EXPECT(GdipIsVisiblePathPoint(p, 5, 5, NULL, &res), Ok);
    CHECK(res);
    /* huge coordinates and NaN do not hang or draw */
    EXPECT(GdipResetPath(p), Ok);
    EXPECT(GdipAddPathEllipse(p, -1e7f, -1e7f, 2e7f, 2e7f), Ok);
    EXPECT(GdipIsVisiblePathPoint(p, 0, 0, NULL, &res), Ok);
    CHECK(res);
    EXPECT(GdipFlattenPath(p, NULL, 0.25f), Ok);
    GdipDeleteMatrix(m);
    GdipDeletePath(p);
}

/* draws on a 20x20 32bppARGB bitmap */
static GpBitmap *draw_bmp(GpGraphics **g)
{
    GpBitmap *b = new_bitmap(20, 20, PixelFormat32bppARGB);
    *g = NULL;
    if (b) EXPECT(GdipGetImageGraphicsContext((GpImage *)b, g), Ok);
    return b;
}
static int count_set(GpBitmap *b, INT w, INT h)
{
    int c = 0;
    for (INT y = 0; y < h; y++) for (INT x = 0; x < w; x++) if (pixel(b, x, y)) c++;
    return c;
}

static void test_path_draw(void)
{
    GpGraphics *g;
    GpBitmap *b = draw_bmp(&g);
    if (!g) return;
    GpSolidFill *red = NULL;
    GpPen *pen = NULL;
    GpPath *p = NULL;
    EXPECT(GdipCreateSolidFill(0xffff0000, &red), Ok);
    EXPECT(GdipCreatePen1(0xff0000ff, 1, UnitPixel, &pen), Ok);
    EXPECT(GdipCreatePath(FillModeAlternate, &p), Ok);
    /* FillPath: a triangle, aliased, pixel centres */
    EXPECT(GdipFillPath(g, (GpBrush *)red, NULL), InvalidParameter);
    EXPECT(GdipFillPath(NULL, (GpBrush *)red, p), InvalidParameter);
    EXPECT(GdipFillPath(g, (GpBrush *)red, p), Ok);   /* empty */
    EXPECT(GdipDrawPath(g, pen, p), Ok);
    CHECK(count_set(b, 20, 20) == 0);
    GpPointF tri[3] = { {0,0}, {10,0}, {0,10} };
    EXPECT(GdipAddPathPolygon(p, tri, 3), Ok);
    EXPECT(GdipFillPath(g, (GpBrush *)red, p), Ok);
    CHECK(pixel(b, 1, 1) == 0xffff0000 && pixel(b, 8, 0) == 0xffff0000 && pixel(b, 8, 8) == 0 && pixel(b, 12, 1) == 0);
    /* FillPie: the quarter from 0 to 90 degrees is the bottom right */
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipFillPie(g, (GpBrush *)red, 0, 0, 20, 20, 0, 90), Ok);
    CHECK(pixel(b, 14, 14) == 0xffff0000 && pixel(b, 5, 5) == 0 && pixel(b, 5, 14) == 0 && pixel(b, 14, 5) == 0);
    EXPECT(GdipFillPie(g, (GpBrush *)red, 0, 0, 0, 20, 0, 90), Ok);   /* degenerate: nothing */
    EXPECT(GdipFillPie(g, NULL, 0, 0, 20, 20, 0, 90), InvalidParameter);
    /* DrawArc: the top half circle only */
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipDrawArc(g, pen, 2, 2, 16, 16, 180, 180), Ok);
    CHECK(pixel(b, 10, 2) == 0xff0000ff && pixel(b, 10, 18) == 0);
    EXPECT(GdipDrawArc(g, pen, 2, 2, 0, 16, 180, 180), InvalidParameter);   /* Windows (Wine gdiplus:graphics test_GdipDrawArc) */
    EXPECT(GdipDrawArc(g, NULL, 2, 2, 16, 16, 180, 180), InvalidParameter);
    /* DrawPie: the two radii */
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipDrawPie(g, pen, 0, 0, 20, 20, 0, 90), Ok);
    CHECK(pixel(b, 15, 10) == 0xff0000ff && pixel(b, 10, 15) == 0xff0000ff && pixel(b, 5, 5) == 0);
    /* Beziers and curves */
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipDrawBezier(g, pen, 0, 10, 5, 10, 15, 10, 19, 10), Ok);
    CHECK(pixel(b, 10, 10) == 0xff0000ff && pixel(b, 10, 5) == 0);
    GpPointF c3[3] = { {0,5}, {10,5}, {19,5} };
    EXPECT(GdipDrawCurve(g, pen, c3, 3), Ok);
    CHECK(pixel(b, 15, 5) == 0xff0000ff);
    EXPECT(GdipDrawCurve(g, pen, c3, 1), InvalidParameter);
    EXPECT(GdipDrawCurve3(g, pen, c3, 3, 1, 2, 0.5f), InvalidParameter);
    EXPECT(GdipDrawBeziers(g, pen, c3, 3), InvalidParameter);
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    GpPointF sq[4] = { {4,4}, {16,4}, {16,16}, {4,16} };
    EXPECT(GdipFillClosedCurve2(g, (GpBrush *)red, sq, 4, 0, FillModeAlternate), Ok);   /* tension 0: the polygon */
    CHECK(pixel(b, 10, 10) == 0xffff0000 && pixel(b, 4, 4) == 0xffff0000 && pixel(b, 2, 10) == 0);
    EXPECT(GdipFillClosedCurve2(g, (GpBrush *)red, sq, 4, 0, 2), InvalidParameter);
    EXPECT(GdipDrawClosedCurve(g, pen, sq, 2), InvalidParameter);
    EXPECT(GdipDrawClosedCurve(g, pen, sq, 4), Ok);
    GdipDeletePath(p);
    GdipDeletePen(pen);
    GdipDeleteBrush((GpBrush *)red);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
}

/* ------------------------------------------------------------------ dashes */
static void row_bits(GpBitmap *b, INT y, INT n, char *out)
{
    for (INT x = 0; x < n; x++) out[x] = pixel(b, x, y) ? '#' : '.';
    out[n] = 0;
}
static void test_dash(void)
{
    GpPen *pen = NULL;
    INT s = -1, n = -1;
    REAL d[8];
    EXPECT(GdipCreatePen1(0xff000000, 1, UnitPixel, &pen), Ok);
    if (!pen) return;
    EXPECT(GdipGetPenDashStyle(pen, (GpDashStyle *)&s), Ok);
    CHECK(s == DashStyleSolid);
    EXPECT(GdipGetPenDashCount(pen, &n), Ok);
    CHECK(n == 0);
    EXPECT(GdipSetPenDashStyle(NULL, DashStyleSolid), InvalidParameter);
    EXPECT(GdipSetPenDashStyle(pen, 6), Ok);
    EXPECT(GdipSetPenDashStyle(pen, -1), Ok);
    EXPECT(GdipSetPenDashStyle(pen, DashStyleDashDot), Ok);
    EXPECT(GdipGetPenDashCount(pen, &n), Ok);
    CHECK(n == 4);
    EXPECT(GdipGetPenDashArray(pen, d, 4), Ok);
    CHECK(d[0] == 3 && d[1] == 1 && d[2] == 1 && d[3] == 1);
    /* the array: fewer entries are copied, more are InvalidParameter (Windows) */
    REAL arr[3] = { 2, 1, 4 }, bad0[2] = { 1, 0 }, badn[2] = { 1, -1 };
    EXPECT(GdipSetPenDashArray(pen, arr, 0), InvalidParameter);
    EXPECT(GdipSetPenDashArray(pen, arr, -1), InvalidParameter);
    EXPECT(GdipSetPenDashArray(pen, NULL, 2), InvalidParameter);
    EXPECT(GdipSetPenDashArray(pen, bad0, 2), InvalidParameter);
    EXPECT(GdipSetPenDashArray(pen, badn, 2), InvalidParameter);
    EXPECT(GdipGetPenDashStyle(pen, (GpDashStyle *)&s), Ok);
    CHECK(s == DashStyleDashDot);
    EXPECT(GdipSetPenDashArray(pen, arr, 3), Ok);
    EXPECT(GdipGetPenDashStyle(pen, (GpDashStyle *)&s), Ok);
    CHECK(s == DashStyleCustom);
    d[1] = -100;
    EXPECT(GdipGetPenDashArray(pen, d, 1), Ok);
    CHECK(d[0] == 2 && d[1] == -100);
    EXPECT(GdipGetPenDashArray(pen, d, 4), InvalidParameter);
    EXPECT(GdipSetPenDashStyle(pen, DashStyleSolid), Ok);
    EXPECT(GdipGetPenDashArray(pen, d, 2), InvalidParameter);
    EXPECT(GdipGetPenDashArray(pen, d, 0), Ok);
    REAL off = -1;
    EXPECT(GdipSetPenDashOffset(pen, 1), Ok);
    EXPECT(GdipGetPenDashOffset(pen, &off), Ok);
    CHECK(off == 1);
    EXPECT(GdipSetPenDashOffset(pen, NAN), InvalidParameter);
    EXPECT(GdipSetPenDashOffset(pen, 0), Ok);
    DashCap cap = 99;
    EXPECT(GdipSetPenDashCap197819(pen, 1), InvalidParameter);
    EXPECT(GdipSetPenDashCap197819(pen, DashCapRound), Ok);
    EXPECT(GdipGetPenDashCap197819(pen, &cap), Ok);
    CHECK(cap == DashCapRound);
    EXPECT(GdipSetPenDashCap197819(pen, DashCapFlat), Ok);

    /* the patterns drawn: a 1 px pen, aliased */
    GpGraphics *g;
    GpBitmap *b = draw_bmp(&g);
    if (!g) { GdipDeletePen(pen); return; }
    char row[21];
    static const struct { INT style; REAL offset; const char *want; } cases[] = {
        { DashStyleSolid, 0, "################...." },
        { DashStyleDash, 0, "###.###.###.###....." },
        { DashStyleDot, 0, "#.#.#.#.#.#.#.#....." },
        { DashStyleDashDot, 0, "###.#.###.#.###....." },
        { DashStyleDashDotDot, 0, "###.#.#.###.#.#....." },
        { DashStyleDash, 1, "##.###.###.###.#...." },
    };
    for (int i = 0; i < (int)(sizeof cases / sizeof cases[0]); i++) {
        EXPECT(GdipGraphicsClear(g, 0), Ok);
        EXPECT(GdipSetPenDashStyle(pen, cases[i].style), Ok);
        EXPECT(GdipSetPenDashOffset(pen, cases[i].offset), Ok);
        EXPECT(GdipDrawLine(g, pen, 0, 2, 16, 2), Ok);
        row_bits(b, 2, 20, row);
        if (strcmp(row, cases[i].want)) { printf("FAIL line %d: dash case %d: %s, want %s\n", __LINE__, i, row, cases[i].want); fails++; }
    }
    /* custom, an odd count repeats with on and off swapped */
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipSetPenDashOffset(pen, 0), Ok);
    REAL odd[1] = { 2 };
    EXPECT(GdipSetPenDashArray(pen, odd, 1), Ok);
    EXPECT(GdipDrawLine(g, pen, 0, 2, 16, 2), Ok);
    row_bits(b, 2, 20, row);
    CHECK(!strcmp(row, "##..##..##..##......"));
    /* a dashed rectangle outline has gaps */
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipSetPenDashStyle(pen, DashStyleDash), Ok);
    EXPECT(GdipDrawRectangle(g, pen, 2, 2, 15, 15), Ok);
    row_bits(b, 2, 20, row);
    CHECK(!strcmp(row, "..###.###.###.###..."));
    /* a microscopic pattern on a long line does not hang */
    EXPECT(GdipSetPenWidth(pen, 1e-6f), Ok);
    EXPECT(GdipDrawLine(g, pen, -1e6f, 5, 1e6f, 5), Ok);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    GdipDeletePen(pen);
}

/* ------------------------------------------------------------------ regions */
static void check_scans_(GpRegion *r, const GpRectF *want, INT n, int line)
{
    GpMatrix *m = NULL;
    GdipCreateMatrix(&m);
    UINT c = 0;
    INT ic = -1;
    GpRectF got[16];
    EXPECT(GdipGetRegionScansCount(r, &c, m), Ok);
    EXPECT(GdipGetRegionScans(r, NULL, &ic, m), Ok);
    if ((INT)c != n || ic != n || n > 16) { printf("FAIL line %d: %u scans, want %d\n", line, c, n); fails++; GdipDeleteMatrix(m); return; }
    EXPECT(GdipGetRegionScans(r, got, &ic, m), Ok);
    for (INT i = 0; i < n; i++)
        if (got[i].X != want[i].X || got[i].Y != want[i].Y || got[i].Width != want[i].Width || got[i].Height != want[i].Height) {
            printf("FAIL line %d: scan %d = %g,%g %gx%g, want %g,%g %gx%g\n", line, i, got[i].X, got[i].Y, got[i].Width, got[i].Height,
                   want[i].X, want[i].Y, want[i].Width, want[i].Height);
            fails++;
        }
    GdipDeleteMatrix(m);
}
#define check_scans(r, w) check_scans_(r, w, (INT)(sizeof(w) / sizeof(w[0])), __LINE__)

static BOOL vis(GpRegion *r, REAL x, REAL y)
{
    BOOL v = 2;
    EXPECT(GdipIsVisibleRegionPoint(r, x, y, NULL, &v), Ok);
    return v;
}

/* strokes pts with pen into a fresh transparent 64x64 bitmap */
static GpBitmap *stroked(GpPen *pen, const GpPointF *pts, INT n)
{
    GpBitmap *b = new_bitmap(64, 64, PixelFormat32bppARGB);
    GpGraphics *g = NULL;
    if (!b) return NULL;
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
    EXPECT(GdipDrawLines(g, pen, pts, n), Ok);
    GdipDeleteGraphics(g);
    return b;
}
static BOOL ink(GpBitmap *b, INT x, INT y) { return b && pixel(b, x, y) == 0xff000000; }
/* the pixels pts stroked with pen covers at each of k points (want[i]), reported per line */
static void stroke_expect_(GpPen *pen, const GpPointF *pts, INT n, const INT (*xy)[3], INT k, int line)
{
    GpBitmap *b = stroked(pen, pts, n);
    if (!b) return;
    for (INT i = 0; i < k; i++)
        if (ink(b, xy[i][0], xy[i][1]) != xy[i][2]) { printf("FAIL line %d: pixel (%d,%d) %s\n", line, xy[i][0], xy[i][1], xy[i][2] ? "not drawn" : "drawn"); fails++; }
    GdipDisposeImage((GpImage *)b);
}
#define stroke_expect(pen, pts, n, xy) stroke_expect_(pen, pts, n, xy, (INT)(sizeof xy / sizeof xy[0]), __LINE__)

static void test_caps_joins(void)
{
    GpPen *pen = NULL;
    EXPECT(GdipCreatePen1(0xff000000, 8, UnitPixel, &pen), Ok);
    if (!pen) return;
    GpLineCap c = 99;
    LineJoin j = 99;
    REAL v = -1;
    EXPECT(GdipGetPenStartCap(pen, &c), Ok);
    CHECK(c == LineCapFlat);
    EXPECT(GdipGetPenLineJoin(pen, &j), Ok);
    CHECK(j == LineJoinMiter);
    EXPECT(GdipGetPenMiterLimit(pen, &v), Ok);
    CHECK(v == 10);
    /* invalid values and arguments (Win11: Pen simple cap/join setters accept out-of-range values) */
    EXPECT(GdipSetPenStartCap(NULL, LineCapRound), InvalidParameter);
    EXPECT(GdipSetPenStartCap(pen, 4), Ok);
    EXPECT(GdipSetPenStartCap(pen, LineCapFlat), Ok);
    EXPECT(GdipSetPenEndCap(pen, 0xf0), Ok);
    EXPECT(GdipSetPenEndCap(pen, 0x15), Ok);
    EXPECT(GdipSetPenEndCap(pen, -1), Ok);
    EXPECT(GdipSetPenEndCap(pen, LineCapFlat), Ok);
    EXPECT(GdipGetPenEndCap(pen, NULL), InvalidParameter);
    EXPECT(GdipSetPenLineJoin(pen, 4), Ok);
    EXPECT(GdipSetPenLineJoin(pen, -1), Ok);
    EXPECT(GdipSetPenLineJoin(pen, LineJoinMiter), Ok);
    EXPECT(GdipGetPenLineJoin(NULL, &j), InvalidParameter);
    EXPECT(GdipSetPenLineCap197819(pen, LineCapRound, LineCapRound, 1), InvalidParameter);
    EXPECT(GdipSetPenLineCap197819(pen, LineCapRound, 7, DashCapFlat), InvalidParameter);
    EXPECT(GdipGetPenStartCap(pen, &c), Ok);
    CHECK(c == LineCapFlat);   /* untouched by the failed calls */
    EXPECT(GdipSetPenMiterLimit(pen, NAN), InvalidParameter);
    EXPECT(GdipSetPenMiterLimit(pen, 0.25f), Ok);
    EXPECT(GdipGetPenMiterLimit(pen, &v), Ok);
    CHECK(v == 1);   /* below 1 is 1 */
    EXPECT(GdipSetPenMiterLimit(pen, -1e30f), Ok);
    EXPECT(GdipGetPenMiterLimit(pen, &v), Ok);
    CHECK(v == 1);
    EXPECT(GdipSetPenMiterLimit(pen, 10), Ok);

    /* caps: a horizontal 8 px line from (16,32) to (48,32) */
    GpPointF hl[2] = { { 16, 32 }, { 48, 32 } };
    static const INT flat[][3] = { { 17, 32, 1 }, { 13, 32, 0 }, { 50, 32, 0 }, { 12, 28, 0 } };
    stroke_expect(pen, hl, 2, flat);
    EXPECT(GdipSetPenLineCap197819(pen, LineCapSquare, LineCapSquare, DashCapFlat), Ok);
    EXPECT(GdipGetPenEndCap(pen, &c), Ok);
    CHECK(c == LineCapSquare);
    static const INT square[][3] = { { 13, 32, 1 }, { 13, 29, 1 }, { 10, 32, 0 }, { 50, 32, 1 }, { 51, 35, 1 }, { 53, 32, 0 } };
    stroke_expect(pen, hl, 2, square);
    EXPECT(GdipSetPenStartCap(pen, LineCapRound), Ok);
    static const INT round[][3] = { { 13, 32, 1 }, { 13, 30, 1 }, { 13, 29, 0 }, { 10, 32, 0 } };
    stroke_expect(pen, hl, 2, round);
    EXPECT(GdipSetPenStartCap(pen, LineCapTriangle), Ok);
    static const INT tri[][3] = { { 13, 32, 1 }, { 14, 31, 1 }, { 13, 30, 0 }, { 10, 32, 0 } };
    stroke_expect(pen, hl, 2, tri);
    /* anchors: centred on the end, larger than the pen */
    EXPECT(GdipSetPenLineCap197819(pen, LineCapNoAnchor, LineCapRoundAnchor, DashCapFlat), Ok);
    static const INT ranchor[][3] = { { 13, 32, 0 }, { 48, 38, 1 }, { 52, 37, 1 }, { 54, 32, 1 }, { 57, 32, 0 }, { 40, 38, 0 } };
    stroke_expect(pen, hl, 2, ranchor);
    EXPECT(GdipSetPenEndCap(pen, LineCapSquareAnchor), Ok);
    static const INT sanchor[][3] = { { 52, 37, 1 }, { 48, 38, 0 }, { 54, 32, 0 }, { 40, 38, 0 } };
    stroke_expect(pen, hl, 2, sanchor);
    EXPECT(GdipSetPenEndCap(pen, LineCapDiamondAnchor), Ok);
    static const INT danchor[][3] = { { 52, 37, 0 }, { 54, 32, 1 }, { 48, 38, 1 }, { 57, 32, 0 } };
    stroke_expect(pen, hl, 2, danchor);
    EXPECT(GdipSetPenEndCap(pen, LineCapArrowAnchor), Ok);
    static const INT aanchor[][3] = { { 34, 39, 1 }, { 40, 38, 0 }, { 49, 32, 0 }, { 47, 32, 1 } };
    stroke_expect(pen, hl, 2, aanchor);

    /* joins: a right angle (16,16)-(48,16)-(48,48) */
    EXPECT(GdipSetPenLineCap197819(pen, LineCapFlat, LineCapFlat, DashCapFlat), Ok);
    GpPointF ra[3] = { { 16, 16 }, { 48, 16 }, { 48, 48 } };
    static const INT jmiter[][3] = { { 51, 13, 1 }, { 50, 13, 1 }, { 49, 14, 1 } };
    stroke_expect(pen, ra, 3, jmiter);
    EXPECT(GdipSetPenLineJoin(pen, LineJoinBevel), Ok);
    EXPECT(GdipGetPenLineJoin(pen, &j), Ok);
    CHECK(j == LineJoinBevel);
    static const INT jbevel[][3] = { { 51, 13, 0 }, { 50, 13, 0 }, { 49, 14, 1 } };
    stroke_expect(pen, ra, 3, jbevel);
    EXPECT(GdipSetPenLineJoin(pen, LineJoinRound), Ok);
    static const INT jround[][3] = { { 51, 13, 0 }, { 50, 13, 1 }, { 49, 14, 1 } };
    stroke_expect(pen, ra, 3, jround);
    /* a spike (10,20)-(40,32)-(10,44): the miter is 2.69 pen widths long, its tip at x 50.8 */
    GpPointF sp[3] = { { 10, 20 }, { 40, 32 }, { 10, 44 } };
    static const INT smiter[][3] = { { 46, 31, 1 }, { 48, 31, 1 }, { 42, 31, 1 }, { 52, 31, 0 } };
    static const INT sbevel[][3] = { { 46, 31, 0 }, { 42, 31, 0 }, { 40, 31, 1 } };
    static const INT sround[][3] = { { 46, 31, 0 }, { 42, 31, 1 } };
    static const INT sclip[][3] = { { 46, 31, 1 }, { 49, 31, 0 } };   /* cut 2 half widths (8 px) from the corner */
    EXPECT(GdipSetPenLineJoin(pen, LineJoinMiter), Ok);
    stroke_expect(pen, sp, 3, smiter);
    EXPECT(GdipSetPenLineJoin(pen, LineJoinBevel), Ok);
    stroke_expect(pen, sp, 3, sbevel);
    EXPECT(GdipSetPenLineJoin(pen, LineJoinRound), Ok);
    stroke_expect(pen, sp, 3, sround);
    EXPECT(GdipSetPenLineJoin(pen, LineJoinMiterClipped), Ok);
    stroke_expect(pen, sp, 3, smiter);   /* within the limit: a full miter */
    EXPECT(GdipSetPenMiterLimit(pen, 2), Ok);
    stroke_expect(pen, sp, 3, sbevel);   /* past it: bevelled */
    EXPECT(GdipSetPenLineJoin(pen, LineJoinMiter), Ok);
    stroke_expect(pen, sp, 3, sclip);    /* past it: the miter cut at the limit */
    /* DrawRectangle uses the join too */
    {
        GpBitmap *b = new_bitmap(64, 64, PixelFormat32bppARGB);
        GpGraphics *g = NULL;
        EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
        EXPECT(GdipSetPenLineJoin(pen, LineJoinBevel), Ok);
        EXPECT(GdipDrawRectangle(g, pen, 16, 16, 32, 32), Ok);
        CHECK(!ink(b, 13, 13) && ink(b, 15, 14) && ink(b, 30, 13) && ink(b, 51, 30));
        EXPECT(GdipSetPenLineJoin(pen, LineJoinMiter), Ok);
        EXPECT(GdipDrawRectangle(g, pen, 16, 16, 32, 32), Ok);
        CHECK(ink(b, 13, 13) && ink(b, 51, 51));
        GdipDeleteGraphics(g);
        GdipDisposeImage((GpImage *)b);
    }
    EXPECT(GdipSetPenMiterLimit(pen, 10), Ok);

    /* dashed: the line's own caps at its ends, the dash cap between dashes (4 px pen, dashes 12 on 4 off) */
    GpPen *dp = NULL;
    EXPECT(GdipCreatePen1(0xff000000, 4, UnitPixel, &dp), Ok);
    EXPECT(GdipSetPenDashStyle(dp, DashStyleDash), Ok);
    EXPECT(GdipSetPenLineCap197819(dp, LineCapRound, LineCapSquare, DashCapFlat), Ok);
    GpPointF dl[2] = { { 8, 32 }, { 50, 32 } };   /* dashes [8,20] [24,36] [40,50]: ends mid-dash */
    static const INT dcaps[][3] = { { 7, 32, 1 }, { 10, 32, 1 }, { 21, 32, 0 }, { 22, 32, 0 }, { 51, 32, 1 }, { 53, 32, 0 } };
    stroke_expect(dp, dl, 2, dcaps);
    EXPECT(GdipSetPenLineCap197819(dp, LineCapFlat, LineCapFlat, DashCapRound), Ok);
    static const INT dround[][3] = { { 7, 32, 0 }, { 21, 32, 1 }, { 23, 32, 1 }, { 22, 30, 0 }, { 51, 32, 0 } };
    stroke_expect(dp, dl, 2, dround);
    GdipDeletePen(dp);

    /* custom caps */
    GpCustomLineCap *cc = (GpCustomLineCap *)0xdeadbeef, *got = NULL;
    GpPath *rp = NULL, *lp = NULL;
    EXPECT(GdipCreatePath(FillModeAlternate, &rp), Ok);
    EXPECT(GdipAddPathRectangle(rp, -1, 0, 2, 2), Ok);   /* across the line +-1 pen width, 0..2 widths past the end */
    EXPECT(GdipCreatePath(FillModeAlternate, &lp), Ok);
    EXPECT(GdipAddPathLine(lp, -1, 1, 1, 1), Ok);         /* a bar across, one width past the end */
    EXPECT(GdipCreateCustomLineCap(NULL, NULL, LineCapFlat, 0, &cc), InvalidParameter);
    CHECK(cc == (GpCustomLineCap *)0xdeadbeef);
    EXPECT(GdipCreateCustomLineCap(rp, NULL, LineCapFlat, 0, NULL), InvalidParameter);
    EXPECT(GdipCreateCustomLineCap(rp, NULL, LineCapRoundAnchor, 0, &cc), InvalidParameter);
    /* Real Windows accepts LineCapCustom in GdipCreateCustomLineCap (Wine gdiplus/tests/metafile.c:4135) */
    EXPECT(GdipCreateCustomLineCap(rp, NULL, LineCapCustom, 0, &cc), Ok);
    EXPECT(GdipDeleteCustomLineCap(cc), Ok);
    cc = (GpCustomLineCap *)0xdeadbeef;
    EXPECT(GdipCreateCustomLineCap(rp, NULL, LineCapFlat, NAN, &cc), InvalidParameter);
    EXPECT(GdipCreateCustomLineCap(rp, NULL, LineCapFlat, 1, &cc), Ok);
    CustomLineCapType ct = 99;
    EXPECT(GdipGetCustomLineCapType(cc, &ct), Ok);
    CHECK(ct == CustomLineCapTypeDefault);
    REAL arrow_v;
    EXPECT(GdipGetAdjustableArrowCapHeight((GpAdjustableArrowCap *)cc, &arrow_v), InvalidParameter);   /* not an arrow */
    EXPECT(GdipSetCustomLineCapBaseCap(cc, LineCapSquareAnchor), InvalidParameter);
    EXPECT(GdipSetCustomLineCapStrokeCaps(cc, LineCapRound, LineCapArrowAnchor), InvalidParameter);
    EXPECT(GdipSetCustomLineCapStrokeJoin(cc, 7), InvalidParameter);
    EXPECT(GdipGetCustomLineCapBaseInset(cc, &v), Ok);
    CHECK(v == 1);
    EXPECT(GdipGetCustomLineCapWidthScale(cc, &v), Ok);
    CHECK(v == 1);
    EXPECT(GdipGetPenCustomEndCap(pen, &got), Ok);
    CHECK(got == NULL);   /* none set */
    EXPECT(GdipSetPenCustomEndCap(pen, NULL), InvalidParameter);
    EXPECT(GdipSetPenCustomEndCap(pen, cc), Ok);
    EXPECT(GdipGetPenEndCap(pen, &c), Ok);
    CHECK(c == LineCapCustom);
    EXPECT(GdipSetCustomLineCapBaseInset(cc, 0), Ok);   /* the pen has its own copy */
    EXPECT(GdipDeleteCustomLineCap(cc), Ok);
    EXPECT(GdipGetPenCustomEndCap(pen, &got), Ok);
    CHECK(got != NULL);
    EXPECT(GdipGetCustomLineCapBaseInset(got, &v), Ok);
    CHECK(v == 1);
    /* the rectangle covers x 48..64 of the line's end (8 px pen) and the line stops 8 px early (inset 1) */
    static const INT cfill[][3] = { { 50, 35, 1 }, { 62, 28, 1 }, { 44, 32, 0 }, { 38, 32, 1 }, { 50, 23, 0 } };
    stroke_expect(pen, hl, 2, cfill);
    EXPECT(GdipSetCustomLineCapWidthScale(got, 0.5f), Ok);
    EXPECT(GdipSetPenCustomEndCap(pen, got), Ok);
    static const INT cscale[][3] = { { 50, 33, 1 }, { 57, 32, 0 }, { 50, 37, 0 }, { 42, 32, 1 }, { 45, 32, 0 } };
    stroke_expect(pen, hl, 2, cscale);
    GdipDeleteCustomLineCap(got);
    got = NULL;
    /* a stroke path: the bar drawn with the pen, 8 px past the end; both paths given: the fill is ignored */
    EXPECT(GdipCreateCustomLineCap(rp, lp, LineCapFlat, 0, &cc), Ok);
    EXPECT(GdipSetPenCustomEndCap(pen, cc), Ok);
    GdipDeleteCustomLineCap(cc);
    static const INT cstroke[][3] = { { 56, 25, 1 }, { 56, 38, 1 }, { 50, 26, 0 }, { 47, 32, 1 } };
    stroke_expect(pen, hl, 2, cstroke);
    /* a cloned pen keeps the custom cap */
    GpPen *pc = NULL;
    EXPECT(GdipClonePen(pen, &pc), Ok);
    stroke_expect(pc, hl, 2, cstroke);
    GdipDeletePen(pc);
    /* an adjustable arrow: tip at the end, 3 x 3 pen widths (4 px pen: 12 px long, 12 px wide), filled */
    GpAdjustableArrowCap *ac = NULL;
    EXPECT(GdipCreateAdjustableArrowCap(3, 3, TRUE, NULL), InvalidParameter);
    EXPECT(GdipCreateAdjustableArrowCap(NAN, 3, TRUE, &ac), InvalidParameter);
    EXPECT(GdipCreateAdjustableArrowCap(3, 3, TRUE, &ac), Ok);
    EXPECT(GdipGetCustomLineCapType((GpCustomLineCap *)ac, &ct), Ok);
    CHECK(ct == CustomLineCapTypeAdjustableArrow);
    BOOL fs = FALSE;
    EXPECT(GdipGetAdjustableArrowCapFillState(ac, &fs), Ok);
    CHECK(fs == TRUE);
    EXPECT(GdipGetAdjustableArrowCapHeight(ac, &v), Ok);
    CHECK(v == 3);
    EXPECT(GdipGetAdjustableArrowCapMiddleInset(ac, &v), Ok);
    CHECK(v == 0);
    EXPECT(GdipGetCustomLineCapBaseCap((GpCustomLineCap *)ac, &c), Ok);
    CHECK(c == LineCapTriangle);
    EXPECT(GdipGetCustomLineCapBaseInset((GpCustomLineCap *)ac, &v), Ok);
    CHECK(fabsf(v - 1) < 1e-6f);   /* height / width */
    EXPECT(GdipSetAdjustableArrowCapWidth(ac, 6), Ok);
    EXPECT(GdipGetCustomLineCapBaseInset((GpCustomLineCap *)ac, &v), Ok);
    CHECK(fabsf(v - 0.5f) < 1e-6f);
    EXPECT(GdipSetAdjustableArrowCapWidth(ac, 3), Ok);
    GpPen *ap = NULL;
    EXPECT(GdipCreatePen1(0xff000000, 4, UnitPixel, &ap), Ok);
    EXPECT(GdipSetPenCustomEndCap(ap, (GpCustomLineCap *)ac), Ok);
    GpPointF al[2] = { { 8, 32 }, { 40, 32 } };
    static const INT carrow[][3] = { { 30, 36, 1 }, { 30, 38, 0 }, { 41, 32, 0 }, { 38, 32, 1 }, { 20, 32, 1 }, { 20, 35, 0 } };
    stroke_expect(ap, al, 2, carrow);
    /* dashed (12 on, 4 off): the arrow and its inset stay, also with the shortened end (38) in a gap (36..40); the
     * dashes before it are still cut */
    EXPECT(GdipSetPenDashStyle(ap, DashStyleDash), Ok);
    GpPointF agap[2] = { { 8, 32 }, { 42, 32 } };
    static const INT darrow[][3] = { { 31, 36, 1 }, { 33, 28, 1 }, { 40, 32, 1 }, { 22, 32, 0 }, { 14, 32, 1 }, { 43, 32, 0 } };
    stroke_expect(ap, agap, 2, darrow);
    /* a custom start cap too, the start shortened by its inset (4 px: the first dash 12..24) */
    EXPECT(GdipSetPenCustomStartCap(ap, (GpCustomLineCap *)ac), Ok);
    static const INT darrow2[][3] = { { 18, 36, 1 }, { 9, 32, 1 }, { 26, 32, 0 }, { 31, 36, 1 } };
    stroke_expect(ap, agap, 2, darrow2);
    GdipDeletePen(ap);
    /* dashed anchors: drawn at the figure ends even where the pattern has a gap; a basic cap there stays flat */
    EXPECT(GdipCreatePen1(0xff000000, 4, UnitPixel, &ap), Ok);
    EXPECT(GdipSetPenDashStyle(ap, DashStyleDash), Ok);
    EXPECT(GdipSetPenLineCap197819(ap, LineCapFlat, LineCapArrowAnchor, DashCapFlat), Ok);
    GpPointF aend[2] = { { 8, 32 }, { 38, 32 } };   /* dashes 8..20, 24..36: the end in the gap */
    static const INT danchor_end[][3] = { { 31, 35, 1 }, { 31, 28, 1 }, { 37, 32, 1 }, { 22, 32, 0 } };
    stroke_expect(ap, aend, 2, danchor_end);
    EXPECT(GdipSetPenDashOffset(ap, 3.5f), Ok);   /* 14 px into the pattern: the start in a gap (8..10) */
    EXPECT(GdipSetPenLineCap197819(ap, LineCapRoundAnchor, LineCapRound, DashCapFlat), Ok);
    GpPointF astart[2] = { { 8, 32 }, { 50, 32 } };   /* dashes 10..22, 26..38, 42..50 */
    static const INT danchor_start[][3] = { { 8, 35, 1 }, { 5, 32, 1 }, { 24, 32, 0 }, { 51, 32, 1 } };
    stroke_expect(ap, astart, 2, danchor_start);
    EXPECT(GdipSetPenLineCap197819(ap, LineCapRound, LineCapRound, DashCapFlat), Ok);
    static const INT dflat_start[][3] = { { 6, 32, 0 }, { 9, 32, 0 }, { 11, 32, 1 } };
    stroke_expect(ap, astart, 2, dflat_start);
    GdipDeletePen(ap);
    GdipDeleteCustomLineCap((GpCustomLineCap *)ac);

    /* extremes: a near reversal with a huge miter limit and a huge pen finish quickly and draw where they should */
    EXPECT(GdipSetPenLineCap197819(pen, LineCapRound, LineCapRoundAnchor, DashCapFlat), Ok);
    EXPECT(GdipSetPenMiterLimit(pen, 1e30f), Ok);
    GpPointF rev[3] = { { 10, 32 }, { 40, 32 }, { 10, 32.001f } };
    DWORD t0 = GetTickCount();
    GpBitmap *b = stroked(pen, rev, 3);
    CHECK(ink(b, 20, 32));
    if (b) GdipDisposeImage((GpImage *)b);
    GdipSetPenWidth(pen, 1e7f);
    b = stroked(pen, hl, 2);
    CHECK(ink(b, 0, 0) && ink(b, 63, 63));
    if (b) GdipDisposeImage((GpImage *)b);
    if (GetTickCount() - t0 > 3000) { printf("FAIL: extreme caps and joins took %lu ms\n", GetTickCount() - t0); fails++; }
    GdipDeletePath(rp);
    GdipDeletePath(lp);
    GdipDeletePen(pen);
}

/* path iterators: subpaths, type runs inside the current subpath, marker sections, copies */
static void test_path_iter(void)
{
    static const GpPointF pts[11] = { { 0, 0 }, { 10, 0 }, { 12, 0 }, { 15, 5 }, { 15, 10 }, { 10, 15 }, { 5, 15 },
                                      { 20, 20 }, { 30, 20 }, { 30, 30 }, { 20, 30 } };
    static const BYTE types[11] = { 0, 1, 0x21, 3, 3, 3, 0x81, 0, 1, 1, 0x81 };
    GpPath *p = NULL, *out = NULL;
    GpPathIterator *it = (GpPathIterator *)0xdeadbeef, *e = NULL;
    EXPECT(GdipCreatePath2(pts, types, 11, FillModeAlternate, &p), Ok);
    EXPECT(GdipCreatePath(FillModeAlternate, &out), Ok);
    EXPECT(GdipCreatePathIter(NULL, p), InvalidParameter);
    EXPECT(GdipCreatePathIter(&it, p), Ok);
    EXPECT(GdipAddPathLine(p, 1, 1, 2, 2), Ok);   /* the iterator has its own copy */
    INT n = -1, r = -1, s = -1, en = -1;
    BOOL b = -1, cl = -1;
    BYTE t = 0xff;
    EXPECT(GdipPathIterGetCount(it, &n), Ok);
    CHECK(n == 11);
    EXPECT(GdipPathIterGetSubpathCount(it, &n), Ok);
    CHECK(n == 2);
    EXPECT(GdipPathIterHasCurve(it, &b), Ok);
    CHECK(b == TRUE);
    EXPECT(GdipPathIterIsValid(it, &b), Ok);
    CHECK(b == TRUE);
    EXPECT(GdipPathIterGetCount(it, NULL), InvalidParameter);
    EXPECT(GdipPathIterGetCount(NULL, &n), InvalidParameter);
    /* type runs need a current subpath */
    EXPECT(GdipPathIterNextPathType(it, &r, &t, &s, &en), Ok);
    CHECK(r == 0);
    /* subpaths */
    EXPECT(GdipPathIterNextSubpath(it, &r, &s, &en, NULL), InvalidParameter);
    EXPECT(GdipPathIterNextSubpath(it, &r, &s, &en, &cl), Ok);
    CHECK(r == 7 && s == 0 && en == 6 && cl == TRUE);
    /* runs of one type, sharing their end points */
    EXPECT(GdipPathIterNextPathType(it, &r, &t, &s, &en), Ok);
    CHECK(r == 3 && t == PathPointTypeLine && s == 0 && en == 2);
    EXPECT(GdipPathIterNextPathType(it, &r, &t, &s, &en), Ok);
    CHECK(r == 4 && t == PathPointTypeBezier && s == 2 && en == 5);
    EXPECT(GdipPathIterNextPathType(it, &r, &t, &s, &en), Ok);
    CHECK(r == 2 && t == PathPointTypeLine && s == 5 && en == 6);
    EXPECT(GdipPathIterNextPathType(it, &r, &t, &s, &en), Ok);
    CHECK(r == 0);
    EXPECT(GdipPathIterNextPathType(it, &r, NULL, &s, &en), InvalidParameter);
    /* the second subpath into a path, filled */
    EXPECT(GdipPathIterNextSubpathPath(it, &r, out, &cl), Ok);
    CHECK(r == 4 && cl == TRUE);
    EXPECT(GdipGetPointCount(out, &n), Ok);
    CHECK(n == 4);
    {
        BYTE ot[4];
        GpPointF op[4];
        EXPECT(GdipGetPathTypes(out, ot, 4), Ok);
        EXPECT(GdipGetPathPoints(out, op, 4), Ok);
        CHECK(ot[0] == 0 && ot[1] == 1 && ot[3] == 0x81 && op[0].X == 20 && op[2].Y == 30);
        GpBitmap *bm = new_bitmap(40, 40, PixelFormat32bppARGB);
        GpGraphics *g = NULL;
        GpSolidFill *br = NULL;
        GdipGetImageGraphicsContext((GpImage *)bm, &g);
        GdipCreateSolidFill(0xff000000, &br);
        EXPECT(GdipFillPath(g, (GpBrush *)br, out), Ok);
        CHECK(pixel(bm, 25, 25) == 0xff000000 && pixel(bm, 5, 5) == 0 && pixel(bm, 31, 25) == 0);
        GdipDeleteBrush((GpBrush *)br);
        GdipDeleteGraphics(g);
        GdipDisposeImage((GpImage *)bm);
    }
    EXPECT(GdipPathIterNextPathType(it, &r, &t, &s, &en), Ok);   /* the second subpath's lines */
    CHECK(r == 4 && t == PathPointTypeLine && s == 7 && en == 10);
    /* past the last subpath: zeros and closed */
    s = en = 77; cl = FALSE;
    EXPECT(GdipPathIterNextSubpath(it, &r, &s, &en, &cl), Ok);
    CHECK(r == 0 && s == 0 && en == 0 && cl == TRUE);
    EXPECT(GdipPathIterNextPathType(it, &r, &t, &s, &en), Ok);
    CHECK(r == 0);
    EXPECT(GdipPathIterNextSubpathPath(it, &r, NULL, &cl), Ok);
    CHECK(r == 0);
    /* markers: up to a marked point, then up to the last point */
    EXPECT(GdipPathIterNextMarker(it, &r, &s, &en), Ok);
    CHECK(r == 3 && s == 0 && en == 2);
    EXPECT(GdipPathIterNextMarker(it, &r, &s, &en), Ok);
    CHECK(r == 8 && s == 3 && en == 10);
    s = en = 77;
    EXPECT(GdipPathIterNextMarker(it, &r, &s, &en), Ok);
    CHECK(r == 0 && s == 77 && en == 77);
    EXPECT(GdipPathIterNextMarker(it, &r, NULL, &en), InvalidParameter);
    /* rewind: every position from the start */
    EXPECT(GdipPathIterRewind(it), Ok);
    EXPECT(GdipPathIterRewind(NULL), InvalidParameter);
    EXPECT(GdipPathIterNextMarkerPath(it, &r, out), Ok);
    CHECK(r == 3);
    EXPECT(GdipGetPointCount(out, &n), Ok);
    CHECK(n == 3);
    EXPECT(GdipPathIterNextMarkerPath(it, &r, NULL), Ok);
    CHECK(r == 8);
    EXPECT(GdipPathIterNextSubpath(it, &r, &s, &en, &cl), Ok);
    CHECK(r == 7 && s == 0);
    /* copies */
    GpPointF cp[12];
    BYTE ct[12];
    memset(ct, 0xee, sizeof ct);
    EXPECT(GdipPathIterCopyData(it, &r, cp, ct, 2, 4), Ok);
    CHECK(r == 3 && ct[0] == 0x21 && ct[2] == 3 && ct[3] == 0xee && cp[0].X == 12 && cp[2].Y == 10);
    EXPECT(GdipPathIterCopyData(it, &r, cp, ct, 5, 11), Ok);   /* past the end */
    CHECK(r == 0);
    EXPECT(GdipPathIterCopyData(it, &r, cp, ct, -1, 2), Ok);
    CHECK(r == 0);
    EXPECT(GdipPathIterCopyData(it, &r, cp, ct, 3, 2), Ok);
    CHECK(r == 0);
    EXPECT(GdipPathIterCopyData(it, &r, cp, ct, 10, 10), Ok);
    CHECK(r == 1 && ct[0] == 0x81);
    EXPECT(GdipPathIterCopyData(it, &r, NULL, ct, 0, 1), InvalidParameter);
    EXPECT(GdipPathIterCopyData(it, NULL, cp, ct, 0, 1), InvalidParameter);
    memset(ct, 0xee, sizeof ct);
    EXPECT(GdipPathIterEnumerate(it, &r, cp, ct, 4), Ok);
    CHECK(r == 4 && ct[3] == 3 && ct[4] == 0xee);
    EXPECT(GdipPathIterEnumerate(it, &r, cp, ct, 12), Ok);
    CHECK(r == 11 && ct[10] == 0x81 && ct[11] == 0xee);
    EXPECT(GdipPathIterEnumerate(it, &r, cp, ct, 0), Ok);
    CHECK(r == 0);
    EXPECT(GdipPathIterEnumerate(it, &r, cp, ct, -1), Ok);
    CHECK(r == 0);
    EXPECT(GdipPathIterEnumerate(it, &r, cp, NULL, 4), InvalidParameter);
    EXPECT(GdipDeletePathIter(it), Ok);
    EXPECT(GdipDeletePathIter(NULL), InvalidParameter);
    /* no path: an empty iterator; NextSubpath only sets the count */
    EXPECT(GdipCreatePathIter(&e, NULL), Ok);
    EXPECT(GdipPathIterGetCount(e, &n), Ok);
    CHECK(n == 0);
    EXPECT(GdipPathIterHasCurve(e, &b), Ok);
    CHECK(b == FALSE);
    r = s = en = 77; cl = 77;
    EXPECT(GdipPathIterNextSubpath(e, &r, &s, &en, &cl), Ok);
    CHECK(r == 0 && s == 77 && en == 77 && cl == 77);
    EXPECT(GdipPathIterNextMarker(e, &r, &s, &en), Ok);
    CHECK(r == 0);
    EXPECT(GdipPathIterEnumerate(e, &r, cp, ct, 4), Ok);
    CHECK(r == 0);
    GdipDeletePathIter(e);
    /* one point: a subpath without runs or markers */
    GpPath *one = NULL;
    EXPECT(GdipCreatePath2(pts, types, 1, FillModeAlternate, &one), Ok);
    EXPECT(GdipCreatePathIter(&e, one), Ok);
    EXPECT(GdipPathIterNextSubpath(e, &r, &s, &en, &cl), Ok);
    CHECK(r == 1 && s == 0 && en == 0 && cl == FALSE);
    EXPECT(GdipPathIterNextPathType(e, &r, &t, &s, &en), Ok);
    CHECK(r == 1 && s == 0 && en == 0);
    EXPECT(GdipPathIterNextMarker(e, &r, &s, &en), Ok);
    CHECK(r == 0);
    GdipDeletePathIter(e);
    GdipDeletePath(one);
    GdipDeletePath(out);
    GdipDeletePath(p);
}

/* fills a w x h transparent bitmap with brush (after setup(g) when given) */
static GpBitmap *brush_fill(GpBrush *br, INT w, INT h, void (*setup)(GpGraphics *))
{
    GpBitmap *b = new_bitmap(w, h, PixelFormat32bppARGB);
    GpGraphics *g = NULL;
    if (!b) return NULL;
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
    if (setup) setup(g);
    EXPECT(GdipFillRectangleI(g, br, 0, 0, w, h), Ok);
    GdipDeleteGraphics(g);
    return b;
}
static void origin_extreme(GpGraphics *g) { EXPECT(GdipSetRenderingOrigin(g, INT_MIN, INT_MAX), Ok); }
static void origin_1_0(GpGraphics *g) { EXPECT(GdipSetRenderingOrigin(g, 1, 0), Ok); }
static void world_shift_3(GpGraphics *g) { EXPECT(GdipTranslateWorldTransform(g, 3, 0, MatrixOrderPrepend), Ok); }
#define F 0xff000000
#define B 0xffffffff
static void test_hatch(void)
{
    GpHatch *h = (GpHatch *)0xdeadbeef;
    EXPECT(GdipCreateHatchBrush(HatchStyleCross, F, B, NULL), InvalidParameter);
    EXPECT(GdipCreateHatchBrush(53, F, B, &h), InvalidParameter);
    EXPECT(GdipCreateHatchBrush(-1, F, B, &h), InvalidParameter);
    CHECK(h == (GpHatch *)0xdeadbeef);
    /* every style: created, its getters, both colours somewhere in a tile */
    for (int st = HatchStyleMin; st <= HatchStyleMax; st++) {
        GpHatch *hb = NULL;
        EXPECT(GdipCreateHatchBrush(st, F, B, &hb), Ok);
        if (!hb) continue;
        HatchStyle got = -1;
        ARGB fc = 0, bc = 0;
        GpBrushType bt = -1;
        EXPECT(GdipGetHatchStyle(hb, &got), Ok);
        EXPECT(GdipGetHatchForegroundColor(hb, &fc), Ok);
        EXPECT(GdipGetHatchBackgroundColor(hb, &bc), Ok);
        EXPECT(GdipGetBrushType((GpBrush *)hb, &bt), Ok);
        CHECK(got == st && fc == F && bc == B && bt == BrushTypeHatchFill);
        GpBitmap *b = brush_fill((GpBrush *)hb, 16, 16, NULL);
        int nf = 0, nb = 0, other = 0, rep = 0;
        for (int y = 0; y < 8; y++)
            for (int x = 0; x < 8; x++) {
                ARGB c = pixel(b, x, y);
                nf += c == F; nb += c == B; other += c != F && c != B;
                rep += c != pixel(b, x + 8, y + 8);   /* an 8x8 tile */
            }
        int aa = (st == HatchStyleForwardDiagonal || st == HatchStyleBackwardDiagonal || st == HatchStyleDiagonalCross);
        if (rep || !nb || (aa ? !other : (!nf || other))) { printf("FAIL: hatch style %d: %d fore, %d back, %d other, %d off the 8x8 tile\n", st, nf, nb, other, rep); fails++; }
        GdipDisposeImage((GpImage *)b);
        GdipDeleteBrush((GpBrush *)hb);
    }
    struct { int style; int x, y; BOOL fore; } px[] = {
        { HatchStyleHorizontal, 3, 0, 1 }, { HatchStyleHorizontal, 3, 1, 0 }, { HatchStyleHorizontal, 3, 8, 1 },
        { HatchStyleVertical, 0, 3, 1 }, { HatchStyleVertical, 1, 3, 0 }, { HatchStyleVertical, 8, 5, 1 },
        { HatchStyleCross, 0, 5, 1 }, { HatchStyleCross, 5, 0, 1 }, { HatchStyleCross, 5, 5, 0 },
        { HatchStyle50Percent, 0, 0, 1 }, { HatchStyle50Percent, 1, 0, 0 }, { HatchStyle50Percent, 1, 1, 1 },
        { HatchStyleLargeCheckerBoard, 0, 0, 1 }, { HatchStyleLargeCheckerBoard, 4, 0, 0 }, { HatchStyleLargeCheckerBoard, 4, 4, 1 },
        { HatchStyleSmallGrid, 4, 1, 1 }, { HatchStyleSmallGrid, 1, 1, 0 }, { HatchStyleNarrowHorizontal, 0, 2, 1 },
        { HatchStyleNarrowHorizontal, 0, 3, 0 }, { HatchStyleDarkVertical, 1, 0, 1 }, { HatchStyleDarkVertical, 2, 0, 0 },
    };
    for (size_t i = 0; i < sizeof px / sizeof px[0]; i++) {
        GpHatch *hb = NULL;
        GdipCreateHatchBrush(px[i].style, F, B, &hb);
        GpBitmap *b = brush_fill((GpBrush *)hb, 16, 16, NULL);
        if (pixel(b, px[i].x, px[i].y) != (px[i].fore ? F : B)) { printf("FAIL: hatch style %d pixel (%d,%d)\n", px[i].style, px[i].x, px[i].y); fails++; }
        GdipDisposeImage((GpImage *)b);
        GdipDeleteBrush((GpBrush *)hb);
    }
    /* the pattern follows the rendering origin, not the world transform */
    GpHatch *v = NULL;
    GdipCreateHatchBrush(HatchStyleVertical, F, B, &v);
    GpBitmap *b = brush_fill((GpBrush *)v, 16, 16, origin_1_0);
    CHECK(pixel(b, 1, 3) == F && pixel(b, 0, 3) == B && pixel(b, 9, 3) == F);
    GdipDisposeImage((GpImage *)b);
    b = brush_fill((GpBrush *)v, 16, 16, world_shift_3);
    CHECK(pixel(b, 8, 3) == F && pixel(b, 11, 3) == B && pixel(b, 2, 3) == 0);
    GdipDisposeImage((GpImage *)b);
    /* an origin at the INT extremes: INT_MIN is 0 modulo 8, INT_MAX 7 */
    b = brush_fill((GpBrush *)v, 16, 16, origin_extreme);
    CHECK(pixel(b, 0, 3) == F && pixel(b, 1, 3) == B && pixel(b, 8, 3) == F);
    GdipDisposeImage((GpImage *)b);
    GpHatch *hz = NULL;
    GdipCreateHatchBrush(HatchStyleHorizontal, F, B, &hz);
    b = brush_fill((GpBrush *)hz, 16, 16, origin_extreme);
    CHECK(pixel(b, 3, 7) == F && pixel(b, 3, 0) == B && pixel(b, 3, 15) == F);
    GdipDisposeImage((GpImage *)b);
    GdipDeleteBrush((GpBrush *)hz);
    /* Windows' bitmaps for styles the pictures alone leave open (rows top down, bit 7 left) */
    static const struct { HatchStyle st; BYTE r0, r1, r7; } rowsw[] = {
        { HatchStyle05Percent, 0x80, 0x00, 0x00 }, { HatchStyle30Percent, 0xAA, 0x44, 0x11 }, { HatchStyle90Percent, 0xFF, 0xFF, 0x7F },
        { HatchStyleOutlinedDiamond, 0x82, 0x44, 0x01 }, { HatchStyleDivot, 0x00, 0x10, 0x80 },
        { HatchStyleWave, 0x00, 0x18, 0xC0 },
    };
    for (size_t i = 0; i < sizeof rowsw / sizeof rowsw[0]; i++) {
        GpHatch *hb = NULL;
        GdipCreateHatchBrush(rowsw[i].st, F, B, &hb);
        b = brush_fill((GpBrush *)hb, 8, 8, NULL);
        BYTE got[8] = { 0 };
        for (INT y = 0; y < 8; y++) for (INT x = 0; x < 8; x++) if (pixel(b, x, y) == F) got[y] |= (BYTE)(0x80 >> x);
        if (got[0] != rowsw[i].r0 || got[1] != rowsw[i].r1 || got[7] != rowsw[i].r7) {
            printf("FAIL: hatch style %d rows %02x %02x %02x\n", rowsw[i].st, got[0], got[1], got[7]); fails++;
        }
        GdipDisposeImage((GpImage *)b);
        GdipDeleteBrush((GpBrush *)hb);
    }
    /* a translucent foreground blends; a pen with a hatch brush */
    GpHatch *t = NULL;
    GdipCreateHatchBrush(HatchStyleHorizontal, 0x80ff0000, 0x00000000, &t);
    b = brush_fill((GpBrush *)t, 8, 8, NULL);
    CHECK(pixel(b, 0, 0) >> 24 == 0x80 && pixel(b, 0, 1) == 0);
    GdipDisposeImage((GpImage *)b);
    GpPen *pen = NULL;
    GdipCreatePen2((GpBrush *)v, 4, UnitPixel, &pen);
    {
        GpBitmap *pb = new_bitmap(16, 16, PixelFormat32bppARGB);
        GpGraphics *g = NULL;
        GdipGetImageGraphicsContext((GpImage *)pb, &g);
        EXPECT(GdipDrawLineI(g, pen, 0, 8, 16, 8), Ok);
        CHECK(pixel(pb, 8, 8) == F && pixel(pb, 9, 8) == B && pixel(pb, 9, 2) == 0);
        GdipDeleteGraphics(g);
        GdipDisposeImage((GpImage *)pb);
    }
    GpBrush *cl = NULL;
    EXPECT(GdipCloneBrush((GpBrush *)v, &cl), Ok);
    HatchStyle hs = -1;
    EXPECT(GdipGetHatchStyle((GpHatch *)cl, &hs), Ok);
    CHECK(hs == HatchStyleVertical);
    /* the hatch getters on other brushes */
    GpSolidFill *sf = NULL;
    GdipCreateSolidFill(F, &sf);
    EXPECT(GdipGetHatchStyle((GpHatch *)sf, &hs), InvalidParameter);
    EXPECT(GdipGetHatchStyle(v, NULL), InvalidParameter);
    GdipDeleteBrush((GpBrush *)sf);
    GdipDeleteBrush(cl);
    GdipDeletePen(pen);
    GdipDeleteBrush((GpBrush *)t);
    GdipDeleteBrush((GpBrush *)v);
}
#undef F
#undef B

/* a 2x2 texture: red, green / blue, white */
#define RD 0xffff0000
#define GR 0xff00ff00
#define BL 0xff0000ff
#define WH 0xffffffff
static GpTexture *tex_brush(GpBitmap *src, WrapMode wrap)
{
    GpTexture *t = NULL;
    EXPECT(GdipCreateTexture((GpImage *)src, wrap, &t), Ok);
    return t;
}
static void interp_nearest(GpGraphics *g) { EXPECT(GdipSetInterpolationMode(g, InterpolationModeNearestNeighbor), Ok); }
static void tex_expect_(GpTexture *t, const ARGB *want, int line)
{
    GpBitmap *b = brush_fill((GpBrush *)t, 4, 4, interp_nearest);
    for (int i = 0; i < 16; i++) {
        ARGB c = pixel(b, i % 4, i / 4);
        if (c != want[i]) { printf("FAIL line %d: texture pixel (%d,%d) %08lx, want %08lx\n", line, i % 4, i / 4, (unsigned long)c, (unsigned long)want[i]); fails++; }
    }
    GdipDisposeImage((GpImage *)b);
}
#define tex_expect(t, ...) do { static const ARGB w_[16] = { __VA_ARGS__ }; tex_expect_(t, w_, __LINE__); } while (0)
static void test_texture(void)
{
    GpBitmap *src = new_bitmap(2, 2, PixelFormat32bppARGB);
    if (!src) return;
    GdipBitmapSetPixel(src, 0, 0, RD); GdipBitmapSetPixel(src, 1, 0, GR);
    GdipBitmapSetPixel(src, 0, 1, BL); GdipBitmapSetPixel(src, 1, 1, WH);
    GpTexture *t = (GpTexture *)0xdeadbeef;
    EXPECT(GdipCreateTexture(NULL, WrapModeTile, &t), InvalidParameter);
    EXPECT(GdipCreateTexture((GpImage *)src, WrapModeTile, NULL), InvalidParameter);
    EXPECT(GdipCreateTexture((GpImage *)src, 5, &t), InvalidParameter);
    EXPECT(GdipCreateTexture2((GpImage *)src, WrapModeTile, 1, 0, 2, 1, &t), InvalidParameter);   /* past the image */
    EXPECT(GdipCreateTexture2((GpImage *)src, WrapModeTile, -1, 0, 1, 1, &t), InvalidParameter);
    EXPECT(GdipCreateTexture2((GpImage *)src, WrapModeTile, 0, 0, 0, 1, &t), InvalidParameter);
    EXPECT(GdipCreateTexture2((GpImage *)src, WrapModeTile, NAN, 0, 1, 1, &t), InvalidParameter);
    EXPECT(GdipCreateTexture2I((GpImage *)src, WrapModeTile, 0, 0, 3, 3, &t), InvalidParameter);
    CHECK(t == (GpTexture *)0xdeadbeef);
    /* the wrap modes */
    t = tex_brush(src, WrapModeTile);
    GpBrushType bt = -1;
    EXPECT(GdipGetBrushType((GpBrush *)t, &bt), Ok);
    CHECK(bt == BrushTypeTextureFill);
    GdipDisposeImage((GpImage *)NULL);
    tex_expect(t, RD, GR, RD, GR, BL, WH, BL, WH, RD, GR, RD, GR, BL, WH, BL, WH);
    WrapMode wm = -1;
    EXPECT(GdipSetTextureWrapMode(t, WrapModeTileFlipX), Ok);
    EXPECT(GdipGetTextureWrapMode(t, &wm), Ok);
    CHECK(wm == WrapModeTileFlipX);
    tex_expect(t, RD, GR, GR, RD, BL, WH, WH, BL, RD, GR, GR, RD, BL, WH, WH, BL);
    EXPECT(GdipSetTextureWrapMode(t, WrapModeTileFlipY), Ok);
    tex_expect(t, RD, GR, RD, GR, BL, WH, BL, WH, BL, WH, BL, WH, RD, GR, RD, GR);
    EXPECT(GdipSetTextureWrapMode(t, WrapModeTileFlipXY), Ok);
    tex_expect(t, RD, GR, GR, RD, BL, WH, WH, BL, BL, WH, WH, BL, RD, GR, GR, RD);
    EXPECT(GdipSetTextureWrapMode(t, WrapModeClamp), Ok);
    tex_expect(t, RD, GR, 0, 0, BL, WH, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    EXPECT(GdipSetTextureWrapMode(t, 5), InvalidParameter);
    EXPECT(GdipSetTextureWrapMode(t, -1), InvalidParameter);
    EXPECT(GdipGetTextureWrapMode(t, &wm), Ok);
    CHECK(wm == WrapModeClamp);
    EXPECT(GdipSetTextureWrapMode(t, WrapModeTile), Ok);
    /* the transform: texture space -> world */
    GpMatrix *m = NULL;
    GdipCreateMatrix(&m);
    EXPECT(GdipScaleTextureTransform(t, 2, 2, MatrixOrderPrepend), Ok);
    tex_expect(t, RD, RD, GR, GR, RD, RD, GR, GR, BL, BL, WH, WH, BL, BL, WH, WH);
    EXPECT(GdipGetTextureTransform(t, m), Ok);
    REAL e[6];
    GdipGetMatrixElements(m, e);
    CHECK(e[0] == 2 && e[3] == 2 && e[4] == 0);
    EXPECT(GdipResetTextureTransform(t), Ok);
    EXPECT(GdipTranslateTextureTransform(t, 1, 0, MatrixOrderAppend), Ok);
    tex_expect(t, GR, RD, GR, RD, WH, BL, WH, BL, GR, RD, GR, RD, WH, BL, WH, BL);
    EXPECT(GdipResetTextureTransform(t), Ok);
    EXPECT(GdipRotateTextureTransform(t, 90, MatrixOrderPrepend), Ok);   /* texel (u, v) at world (-v, u) */
    tex_expect(t, BL, RD, BL, RD, WH, GR, WH, GR, BL, RD, BL, RD, WH, GR, WH, GR);
    /* a transform that cannot be inverted is refused and the old one stays */
    EXPECT(GdipScaleTextureTransform(t, 0, 1, MatrixOrderPrepend), InvalidParameter);
    EXPECT(GdipTranslateTextureTransform(t, NAN, 0, MatrixOrderPrepend), InvalidParameter);
    EXPECT(GdipTranslateTextureTransform(t, 0, 0, 7), InvalidParameter);
    GdipSetMatrixElements(m, 0, 0, 0, 0, 0, 0);
    EXPECT(GdipSetTextureTransform(t, m), InvalidParameter);
    EXPECT(GdipMultiplyTextureTransform(t, m, MatrixOrderPrepend), InvalidParameter);
    EXPECT(GdipSetTextureTransform(t, NULL), InvalidParameter);
    tex_expect(t, BL, RD, BL, RD, WH, GR, WH, GR, BL, RD, BL, RD, WH, GR, WH, GR);
    GdipSetMatrixElements(m, 1, 0, 0, 1, 1, 1);
    EXPECT(GdipSetTextureTransform(t, m), Ok);
    tex_expect(t, WH, BL, WH, BL, GR, RD, GR, RD, WH, BL, WH, BL, GR, RD, GR, RD);
    /* extreme transforms finish and paint texels (nearest: bilinear blends the wrapped neighbours) */
    GdipSetMatrixElements(m, 1e30f, 0, 0, 1e30f, 0, 0);
    EXPECT(GdipSetTextureTransform(t, m), Ok);
    GpBitmap *b = brush_fill((GpBrush *)t, 4, 4, interp_nearest);
    CHECK(pixel(b, 1, 1) == RD);
    GdipDisposeImage((GpImage *)b);
    GdipSetMatrixElements(m, 1e-30f, 0, 0, 1e-30f, 1e-20f, 0);
    EXPECT(GdipSetTextureTransform(t, m), InvalidParameter);   /* a determinant this small counts as singular */
    GdipSetMatrixElements(m, 1e-5f, 0, 0, 1e-5f, 1e-20f, 0);   /* device pixels 1e5 texels apart */
    EXPECT(GdipSetTextureTransform(t, m), Ok);
    b = brush_fill((GpBrush *)t, 4, 4, interp_nearest);
    ARGB c = pixel(b, 1, 1);
    CHECK(c == RD || c == GR || c == BL || c == WH);
    GdipDisposeImage((GpImage *)b);
    EXPECT(GdipResetTextureTransform(t), Ok);
    /* the world transform moves the texture with it */
    b = brush_fill((GpBrush *)t, 4, 4, world_shift_3);
    CHECK(pixel(b, 3, 0) == RD && pixel(b, 0, 0) == 0);
    GdipDisposeImage((GpImage *)b);
    /* the brush keeps its own copy: the source changed or gone, the image it hands out its own */
    GdipBitmapSetPixel(src, 0, 0, 0xff123456);
    tex_expect(t, RD, GR, RD, GR, BL, WH, BL, WH, RD, GR, RD, GR, BL, WH, BL, WH);
    GpImage *img = NULL;
    EXPECT(GdipGetTextureImage(t, &img), Ok);
    UINT iw = 0;
    GdipGetImageWidth(img, &iw);
    CHECK(iw == 2 && pixel((GpBitmap *)img, 1, 1) == WH);
    GdipBitmapSetPixel((GpBitmap *)img, 0, 0, 0xff000000);
    GdipDisposeImage(img);
    tex_expect(t, RD, GR, RD, GR, BL, WH, BL, WH, RD, GR, RD, GR, BL, WH, BL, WH);
    EXPECT(GdipGetTextureImage(t, NULL), InvalidParameter);
    /* a clone shares nothing the caller can change */
    GpBrush *cl = NULL;
    EXPECT(GdipCloneBrush((GpBrush *)t, &cl), Ok);
    EXPECT(GdipSetTextureWrapMode((GpTexture *)cl, WrapModeClamp), Ok);
    tex_expect(t, RD, GR, RD, GR, BL, WH, BL, WH, RD, GR, RD, GR, BL, WH, BL, WH);
    tex_expect((GpTexture *)cl, RD, GR, 0, 0, BL, WH, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    GdipDeleteBrush(cl);
    /* a pen with a texture */
    GpPen *pen = NULL;
    GdipCreatePen2((GpBrush *)t, 2, UnitPixel, &pen);
    {
        GpBitmap *pb = new_bitmap(4, 4, PixelFormat32bppARGB);
        GpGraphics *g = NULL;
        GdipGetImageGraphicsContext((GpImage *)pb, &g);
        EXPECT(GdipDrawLineI(g, pen, 0, 2, 4, 2), Ok);
        CHECK(pixel(pb, 0, 1) == BL && pixel(pb, 1, 2) == GR && pixel(pb, 0, 0) == 0);
        GdipDeleteGraphics(g);
        GdipDisposeImage((GpImage *)pb);
    }
    GdipDeletePen(pen);
    /* texture getters on other brushes */
    GpSolidFill *sf = NULL;
    GdipCreateSolidFill(RD, &sf);
    EXPECT(GdipGetTextureWrapMode((GpTexture *)sf, &wm), InvalidParameter);
    EXPECT(GdipSetTextureTransform((GpTexture *)sf, m), InvalidParameter);
    GdipDeleteBrush((GpBrush *)sf);
    GdipDeleteBrush((GpBrush *)t);
    /* a part of the image */
    EXPECT(GdipCreateTexture2((GpImage *)src, WrapModeTile, 1, 0, 1, 2, &t), Ok);
    tex_expect(t, GR, GR, GR, GR, WH, WH, WH, WH, GR, GR, GR, GR, WH, WH, WH, WH);
    GdipDeleteBrush((GpBrush *)t);
    /* ImageAttributes: their wrap mode (Clamp by default) and color matrix; none: tiled */
    GpImageAttributes *ia = NULL;
    GdipCreateImageAttributes(&ia);
    ColorMatrix cm = { { { 0, 0, 0, 0, 0 }, { 0, 1, 0, 0, 0 }, { 0, 0, 1, 0, 0 }, { 0, 0, 0, 1, 0 }, { 0, 0, 0, 0, 1 } } };   /* no red */
    EXPECT(GdipSetImageAttributesColorMatrix(ia, ColorAdjustTypeDefault, TRUE, &cm, NULL, ColorMatrixFlagsDefault), Ok);
    EXPECT(GdipCreateTextureIA((GpImage *)src, ia, 0, 0, 2, 2, &t), Ok);
    tex_expect(t, 0xff003456, GR, 0, 0, BL, 0xff00ffff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    GdipDeleteBrush((GpBrush *)t);
    EXPECT(GdipCreateTextureIAI((GpImage *)src, NULL, 0, 0, 2, 2, &t), Ok);
    tex_expect(t, 0xff123456, GR, 0xff123456, GR, BL, WH, BL, WH, 0xff123456, GR, 0xff123456, GR, BL, WH, BL, WH);
    GdipDeleteBrush((GpBrush *)t);
    EXPECT(GdipCreateTextureIA((GpImage *)src, ia, 0, 0, 3, 2, &t), InvalidParameter);
    GdipDisposeImageAttributes(ia);
    /* an indexed source */
    GpBitmap *ix = new_bitmap(2, 1, PixelFormat8bppIndexed);
    if (ix) {
        t = NULL;
        EXPECT(GdipCreateTexture((GpImage *)ix, WrapModeTile, &t), Ok);
        GpBitmap *fb = brush_fill((GpBrush *)t, 4, 4, NULL);
        CHECK(pixel(fb, 0, 0) == pixel(fb, 2, 3) && (pixel(fb, 0, 0) >> 24) == 0xff);
        GdipDisposeImage((GpImage *)fb);
        GdipDeleteBrush((GpBrush *)t);
        GdipDisposeImage((GpImage *)ix);
    }
    GdipDeleteMatrix(m);
    GdipDisposeImage((GpImage *)src);
}
#undef RD
#undef GR
#undef BL
#undef WH

/* the texel a device pixel shows: its centre through the inverse transform, floored, wrapped (0: clamped outside) */
static ARGB tex_ref(GpBitmap *src, INT tw, INT th, const REAL *inv, WrapMode wrap, INT x, INT y)
{
    double px = x + 0.5, py = y + 0.5;
    double u = px * inv[0] + py * inv[2] + inv[4], v = px * inv[1] + py * inv[3] + inv[5];
    long long iu = (long long)floor(u), iv = (long long)floor(v);
    if (wrap == WrapModeClamp) {
        if (iu < 0 || iu >= tw || iv < 0 || iv >= th) return 0;
    } else {
        long long qu = ((iu % tw) + tw) % tw, qv = ((iv % th) + th) % th;
        if ((wrap == WrapModeTileFlipX || wrap == WrapModeTileFlipXY) && (((iu - qu) / tw) & 1)) qu = tw - 1 - qu;
        if ((wrap == WrapModeTileFlipY || wrap == WrapModeTileFlipXY) && (((iv - qv) / th) & 1)) qv = th - 1 - qv;
        iu = qu; iv = qv;
    }
    return pixel(src, (INT)iu, (INT)iv);
}
static double qpc_ms(void)
{
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return c.QuadPart * 1000.0 / f.QuadPart;
}
/* texture sampling: the stepped and the integer paths give each pixel the texel its centre maps to, for every wrap mode;
 * bilinear sampling (the default interpolation) blends; a translated tile fill costs about what a solid fill does */
static void test_texture_sampling(void)
{
    static const ARGB cols[6] = { 0xffff0000, 0xff00ff00, 0xff0000ff, 0xffffff00, 0xff00ffff, 0xffff00ff };
    GpBitmap *src = new_bitmap(3, 2, PixelFormat32bppARGB);
    if (!src) return;
    for (int i = 0; i < 6; i++) GdipBitmapSetPixel(src, i % 3, i / 3, cols[i]);
    static const REAL xfs[][6] = {
        { 1, 0, 0, 1, 0, 0 }, { 1, 0, 0, 1, -7, 5 }, { 1, 0, 0, 1, -1000003, 7 }, { 1, 0, 0, 1, 2.5f, -1.25f },
        { 2, 0, 0, 3, 1, 0 }, { -1, 0, 0, 1, 0, 0 }, { 0.8660254f, 0.5f, -0.5f, 0.8660254f, 3, -2 }, { 1.5f, 0.25f, -0.75f, 2, 0, 0 },
    };
    static const WrapMode wraps[] = { WrapModeTile, WrapModeTileFlipX, WrapModeTileFlipY, WrapModeTileFlipXY, WrapModeClamp };
    GpMatrix *m = NULL;
    GdipCreateMatrix(&m);
    for (size_t i = 0; i < sizeof xfs / sizeof xfs[0]; i++) {
        for (size_t k = 0; k < sizeof wraps / sizeof wraps[0]; k++) {
            GpTexture *t = NULL;
            EXPECT(GdipCreateTexture((GpImage *)src, wraps[k], &t), Ok);
            if (!t) continue;
            GdipSetMatrixElements(m, xfs[i][0], xfs[i][1], xfs[i][2], xfs[i][3], xfs[i][4], xfs[i][5]);
            EXPECT(GdipSetTextureTransform(t, m), Ok);
            REAL inv[6];
            EXPECT(GdipInvertMatrix(m), Ok);
            GdipGetMatrixElements(m, inv);
            GpBitmap *b = brush_fill((GpBrush *)t, 23, 17, interp_nearest);
            int bad = 0;
            for (INT y = 0; y < 17 && b; y++)
                for (INT x = 0; x < 23; x++)
                    if (pixel(b, x, y) != tex_ref(src, 3, 2, inv, wraps[k], x, y)) bad++;
            /* a rotation's centres can land on a texel edge within float rounding: a pixel or two may differ */
            BOOL rot = xfs[i][1] != 0 || xfs[i][2] != 0;
            if (bad > (rot ? 2 : 0)) { printf("FAIL: texture transform %u wrap %u: %d pixels differ\n", (unsigned)i, (unsigned)wraps[k], bad); fails++; }
            if (b) GdipDisposeImage((GpImage *)b);
            GdipDeleteBrush((GpBrush *)t);
        }
    }
    GdipDeleteMatrix(m);
    GdipDisposeImage((GpImage *)src);

    /* bilinear: a black and white texel pair stretched 4 times; the pixel centres 0.375 and 0.875 texels in */
    GpBitmap *bw = new_bitmap(2, 1, PixelFormat32bppARGB);
    GdipBitmapSetPixel(bw, 0, 0, 0xff000000); GdipBitmapSetPixel(bw, 1, 0, 0xffffffff);
    GpTexture *t = NULL;
    EXPECT(GdipCreateTexture((GpImage *)bw, WrapModeTile, &t), Ok);
    EXPECT(GdipScaleTextureTransform(t, 4, 1, MatrixOrderPrepend), Ok);
    GpBitmap *b = brush_fill((GpBrush *)t, 8, 2, NULL);
    ARGB c1 = pixel(b, 1, 0), c3 = pixel(b, 3, 0), c5 = pixel(b, 5, 0);
    CHECK((c3 & 0xff) >= 0xbd && (c3 & 0xff) <= 0xc2 && c3 >> 24 == 0xff);   /* Windows integer-origin: 75 % white */
    CHECK((c1 & 0xff) >= 0x3e && (c1 & 0xff) <= 0x42);                      /* 25 % white */
    CHECK((c5 & 0xff) >= 0xbd && (c5 & 0xff) <= 0xc2);                      /* 75 % white (blending toward wrapped black) */
    GdipDisposeImage((GpImage *)b);
    b = brush_fill((GpBrush *)t, 8, 2, interp_nearest);
    CHECK(pixel(b, 1, 0) == 0xff000000 && pixel(b, 3, 0) == 0xff000000 && pixel(b, 5, 0) == 0xffffffff);
    GdipDisposeImage((GpImage *)b);
    /* a whole-texel translation samples exactly with bilinear too */
    EXPECT(GdipResetTextureTransform(t), Ok);
    EXPECT(GdipTranslateTextureTransform(t, 1, 0, MatrixOrderAppend), Ok);
    b = brush_fill((GpBrush *)t, 4, 1, NULL);
    CHECK(pixel(b, 0, 0) == 0xffffffff && pixel(b, 1, 0) == 0xff000000 && pixel(b, 3, 0) == 0xff000000);
    GdipDisposeImage((GpImage *)b);
    GdipDeleteBrush((GpBrush *)t);
    GdipDisposeImage((GpImage *)bw);

    /* timing: a 1920x1080 fill with a 64x64 tile translated by whole pixels (WinForms' tiled background) */
    GpBitmap *tile = new_bitmap(64, 64, PixelFormat32bppARGB);
    for (INT y = 0; y < 64; y++) for (INT x = 0; x < 64; x++) GdipBitmapSetPixel(tile, x, y, 0xff000000 | (x * 4) << 16 | (y * 4));
    EXPECT(GdipCreateTexture((GpImage *)tile, WrapModeTile, &t), Ok);
    EXPECT(GdipTranslateTextureTransform(t, 13, -5, MatrixOrderAppend), Ok);
    GpSolidFill *sf = NULL;
    GdipCreateSolidFill(0xff336699, &sf);
    GpBitmap *big = new_bitmap(1920, 1080, PixelFormat32bppPARGB);
    GpGraphics *g = NULL;
    if (big && t && sf) {
        EXPECT(GdipGetImageGraphicsContext((GpImage *)big, &g), Ok);
        double best_s = 1e9, best_t = 1e9;
        for (int r = 0; r < 3; r++) {
            double a = qpc_ms();
            GdipFillRectangleI(g, (GpBrush *)sf, 0, 0, 1920, 1080);
            double m1 = qpc_ms();
            GdipFillRectangleI(g, (GpBrush *)t, 0, 0, 1920, 1080);
            double m2 = qpc_ms();
            if (m1 - a < best_s) best_s = m1 - a;
            if (m2 - m1 < best_t) best_t = m2 - m1;
        }
        GdipDeleteGraphics(g);
        if (best_t > 2 * best_s + 15) { printf("FAIL: tiled texture fill %.1f ms, solid %.1f ms\n", best_t, best_s); fails++; }
        /* the fill is right too: the texel at (x - 13, y + 5) */
        ARGB want = 0xff000000 | (((100 - 13) & 63) * 4) << 16 | (((50 + 5) & 63) * 4);
        CHECK(pixel(big, 100, 50) == want && pixel(big, 1919, 1079) == (0xff000000 | (((1919 - 13) & 63) * 4) << 16 | (((1079 + 5) & 63) * 4)));
    }
    if (big) GdipDisposeImage((GpImage *)big);
    GdipDeleteBrush((GpBrush *)sf);
    if (t) GdipDeleteBrush((GpBrush *)t);
    GdipDisposeImage((GpImage *)tile);
}

static void test_regions(void)
{
    GpRegion *r = NULL, *r2 = NULL;
    GpMatrix *m = NULL;
    UINT c;
    INT ic;
    EXPECT(GdipCreateRegion(NULL), InvalidParameter);
    EXPECT(GdipCreateRegion(&r), Ok);
    EXPECT(GdipCreateMatrix(&m), Ok);
    if (!r || !m) return;
    EXPECT(GdipGetRegionScansCount(NULL, &c, m), InvalidParameter);
    EXPECT(GdipGetRegionScansCount(r, NULL, m), InvalidParameter);
    EXPECT(GdipGetRegionScansCount(r, &c, NULL), InvalidParameter);
    EXPECT(GdipGetRegionScans(r, NULL, NULL, m), InvalidParameter);
    /* infinite */
    static const GpRectF inf[] = { { -4194304, -4194304, 8388608, 8388608 } };
    check_scans(r, inf);
    GpRect si[1];
    EXPECT(GdipGetRegionScansI(r, si, &ic, m), Ok);
    CHECK(ic == 1 && si[0].X == -0x400000 && si[0].Width == 0x800000);
    /* empty */
    EXPECT(GdipSetEmpty(r), Ok);
    EXPECT(GdipGetRegionScansCount(r, &c, m), Ok);
    CHECK(c == 0);
    /* union of two touching squares: one scan per band */
    GpRectF a = { 0, 0, 5, 5 }, bb = { 5, 5, 5, 5 };
    EXPECT(GdipCombineRegionRect(r, &a, CombineModeReplace), Ok);
    EXPECT(GdipCombineRegionRect(r, &bb, CombineModeUnion), Ok);
    static const GpRectF uni[] = { { 0, 0, 5, 5 }, { 5, 5, 5, 5 } };
    check_scans(r, uni);
    EXPECT(GdipCombineRegionRect(r, &bb, 6), InvalidParameter);
    EXPECT(GdipCombineRegionRect(r, &bb, -1), InvalidParameter);
    EXPECT(GdipCombineRegionRect(r, NULL, CombineModeUnion), InvalidParameter);
    /* infinite minus a pixel: four scans (Windows) */
    EXPECT(GdipSetInfinite(r), Ok);
    GpRectF px = { 0, 0, 1, 1 };
    EXPECT(GdipCombineRegionRect(r, &px, CombineModeExclude), Ok);
    static const GpRectF exinf[] = { { -4194304, -4194304, 8388608, 4194304 }, { -4194304, 0, 4194304, 1 }, { 1, 0, 4194303, 1 }, { -4194304, 1, 8388608, 4194303 } };
    check_scans(r, exinf);
    /* rounding: pixels whose top left corner is inside, coordinates to 1/16 */
    static const struct { GpRectF in, scan; } rnd[] = {
        { { 1.1f, 2.1f, 3.85f, 4.85f }, { 2, 3, 3, 4 } },
        { { 1, 1, 1.5f, 1.5f }, { 1, 1, 2, 2 } },
        { { 1.01f, 1.01f, 1.5f, 1.5f }, { 1, 1, 2, 2 } },
        { { 1.5f, 1.5f, 1.5f, 1.5f }, { 2, 2, 1, 1 } },
    };
    for (int i = 0; i < 4; i++) {
        EXPECT(GdipCombineRegionRect(r, &rnd[i].in, CombineModeReplace), Ok);
        check_scans_(r, &rnd[i].scan, 1, __LINE__);
    }

    /* the combine truth table: A = (0,0)-(4,4), B = (2,2)-(6,6); points only in A, in both, only in B, in neither */
    GpRectF ra = { 0, 0, 4, 4 }, rb = { 2, 2, 4, 4 };
    static const BOOL truth[6][4] = {
        { 0, 1, 1, 0 },   /* Replace */
        { 0, 1, 0, 0 },   /* Intersect */
        { 1, 1, 1, 0 },   /* Union */
        { 1, 0, 1, 0 },   /* Xor */
        { 1, 0, 0, 0 },   /* Exclude */
        { 0, 0, 1, 0 },   /* Complement */
    };
    static const UINT nscans[6] = { 1, 1, 3, 4, 2, 2 };
    GpPath *pb = NULL;
    EXPECT(GdipCreatePath(FillModeAlternate, &pb), Ok);
    EXPECT(GdipAddPathRectangle(pb, 2, 2, 4, 4), Ok);
    for (int mode = 0; mode < 6; mode++) {
        for (int kind = 0; kind < 3; kind++) {   /* B as a rect, a path, a region */
            EXPECT(GdipCombineRegionRect(r, &ra, CombineModeReplace), Ok);
            if (kind == 0) EXPECT(GdipCombineRegionRect(r, &rb, mode), Ok);
            else if (kind == 1) EXPECT(GdipCombineRegionPath(r, pb, mode), Ok);
            else {
                GpRegion *t = NULL;
                EXPECT(GdipCreateRegionRect(&rb, &t), Ok);
                EXPECT(GdipCombineRegionRegion(r, t, mode), Ok);
                GdipDeleteRegion(t);
            }
            BOOL got[4] = { vis(r, 1, 1), vis(r, 3, 3), vis(r, 5, 5), vis(r, 7, 1) };
            if (memcmp(got, truth[mode], sizeof got)) { printf("FAIL line %d: mode %d kind %d: %d%d%d%d\n", __LINE__, mode, kind, got[0], got[1], got[2], got[3]); fails++; }
            EXPECT(GdipGetRegionScansCount(r, &c, m), Ok);
            if (c != nscans[mode]) { printf("FAIL line %d: mode %d kind %d: %u scans, want %u\n", __LINE__, mode, kind, c, nscans[mode]); fails++; }
        }
    }
    /* the infinite region combined */
    EXPECT(GdipSetInfinite(r), Ok);
    EXPECT(GdipCombineRegionRect(r, &ra, CombineModeComplement), Ok);
    EXPECT(GdipGetRegionScansCount(r, &c, m), Ok);
    CHECK(c == 0);
    EXPECT(GdipSetInfinite(r), Ok);
    EXPECT(GdipCombineRegionRect(r, &ra, CombineModeXor), Ok);
    CHECK(!vis(r, 1, 1) && vis(r, 100, 100) && vis(r, -1e6f, 5));

    /* bounds: exact floats, transforms of the graphics ignored, empty is zero */
    GpGraphics *g;
    GpBitmap *bmp = draw_bmp(&g);
    GpRectF bd;
    GpRectF fr = { 0.125f, 1.125f, 2.125f, 3.125f };
    EXPECT(GdipCombineRegionRect(r, &fr, CombineModeReplace), Ok);
    EXPECT(GdipGetRegionBounds(r, NULL, &bd), InvalidParameter);
    EXPECT(GdipGetRegionBounds(r, g, NULL), InvalidParameter);
    EXPECT(GdipScaleWorldTransform(g, 2, 2, MatrixOrderPrepend), Ok);
    EXPECT(GdipGetRegionBounds(r, g, &bd), Ok);
    CHECK(bd.X == 0.125f && bd.Y == 1.125f && bd.Width == 2.125f && bd.Height == 3.125f);
    EXPECT(GdipResetWorldTransform(g), Ok);
    EXPECT(GdipSetInfinite(r), Ok);
    EXPECT(GdipGetRegionBounds(r, g, &bd), Ok);
    CHECK(bd.X == -4194304 && bd.Width == 8388608);
    EXPECT(GdipSetEmpty(r), Ok);
    bd.X = 5;
    EXPECT(GdipGetRegionBounds(r, g, &bd), Ok);
    CHECK(bd.X == 0 && bd.Y == 0 && bd.Width == 0 && bd.Height == 0);

    /* IsEmpty / IsInfinite need a graphics */
    BOOL res = 2;
    EXPECT(GdipIsEmptyRegion(r, NULL, &res), InvalidParameter);
    EXPECT(GdipIsInfiniteRegion(r, NULL, &res), InvalidParameter);
    EXPECT(GdipIsEmptyRegion(r, g, &res), Ok);
    CHECK(res == TRUE);
    EXPECT(GdipSetInfinite(r), Ok);
    EXPECT(GdipIsInfiniteRegion(r, g, &res), Ok);
    CHECK(res == TRUE);
    EXPECT(GdipIsEmptyRegion(r, g, &res), Ok);
    CHECK(res == FALSE);
    GpRectF d1 = { 0, 0, 2, 2 }, d2 = { 5, 5, 2, 2 };
    EXPECT(GdipCombineRegionRect(r, &d1, CombineModeReplace), Ok);
    EXPECT(GdipCombineRegionRect(r, &d2, CombineModeIntersect), Ok);
    EXPECT(GdipIsEmptyRegion(r, g, &res), Ok);
    CHECK(res == TRUE);

    /* points round to pixels; through the graphics' transform */
    GpRectF vr = { 10, 20, 30, 40 };
    EXPECT(GdipCombineRegionRect(r, &vr, CombineModeReplace), Ok);
    CHECK(!vis(r, 9.25f, 19.25f) && vis(r, 9.5f, 19.5f) && vis(r, 10, 20) && vis(r, 39.4f, 59.4f) && !vis(r, 40, 60));
    CHECK(!vis(r, NAN, 30) && !vis(r, 1e30f, 30));
    EXPECT(GdipIsVisibleRegionPoint(NULL, 0, 0, NULL, &res), InvalidParameter);
    EXPECT(GdipIsVisibleRegionPoint(r, 0, 0, NULL, NULL), InvalidParameter);
    EXPECT(GdipIsVisibleRegionRect(r, 0, 0, 10.4f, 10, NULL, &res), Ok);
    CHECK(!res);
    EXPECT(GdipIsVisibleRegionRect(r, 0, 0, 11, 21, NULL, &res), Ok);
    CHECK(res);
    EXPECT(GdipIsVisibleRegionRect(r, 15, 25, 0, 5, NULL, &res), Ok);
    CHECK(!res);

    /* transforms keep shapes exact: a square rotated 45 degrees about its centre is a diamond */
    GpRectF sq = { -10, -10, 20, 20 };
    EXPECT(GdipCombineRegionRect(r, &sq, CombineModeReplace), Ok);
    GpMatrix *rot = NULL;
    EXPECT(GdipCreateMatrix(&rot), Ok);
    EXPECT(GdipRotateMatrix(rot, 45, MatrixOrderAppend), Ok);
    EXPECT(GdipTransformRegion(r, NULL), InvalidParameter);
    EXPECT(GdipTransformRegion(r, rot), Ok);
    CHECK(vis(r, 0, 13) && !vis(r, 9, 9) && vis(r, 13, 0));
    EXPECT(GdipTranslateRegion(r, 100, 0), Ok);
    CHECK(vis(r, 113, 0) && !vis(r, 13, 0));
    EXPECT(GdipTranslateRegionI(NULL, 1, 1), InvalidParameter);
    GdipDeleteMatrix(rot);

    /* equality, clones */
    EXPECT(GdipCloneRegion(r, &r2), Ok);
    EXPECT(GdipIsEqualRegion(r, r2, g, &res), Ok);
    CHECK(res);
    EXPECT(GdipTranslateRegion(r2, 1, 0), Ok);
    EXPECT(GdipIsEqualRegion(r, r2, g, &res), Ok);
    CHECK(!res);
    CHECK(vis(r, 113, 0) && vis(r2, 114, 0));   /* the clone is independent */

    /* HRGNs: an infinite region has none, rect regions round-trip */
    HRGN h = (HRGN)0xdeadbeef;
    EXPECT(GdipSetInfinite(r), Ok);
    EXPECT(GdipGetRegionHRgn(r, NULL, &h), Ok);
    CHECK(h == NULL);
    EXPECT(GdipGetRegionHRgn(r, NULL, NULL), InvalidParameter);
    GpRectF hr = { 10, 11, 10, 10 };
    EXPECT(GdipCombineRegionRect(r, &hr, CombineModeReplace), Ok);
    EXPECT(GdipGetRegionHRgn(r, NULL, &h), Ok);
    RECT box = { 0 };
    if (h) { CHECK(GetRgnBox(h, &box) == SIMPLEREGION && box.left == 10 && box.top == 11 && box.right == 20 && box.bottom == 21); }
    EXPECT(GdipScaleWorldTransform(g, 2, 2, MatrixOrderPrepend), Ok);
    HRGN h2 = NULL;
    EXPECT(GdipGetRegionHRgn(r, g, &h2), Ok);
    if (h2) { CHECK(GetRgnBox(h2, &box) == SIMPLEREGION && box.left == 20 && box.top == 22 && box.right == 40 && box.bottom == 42); DeleteObject(h2); }
    EXPECT(GdipResetWorldTransform(g), Ok);
    GpRegion *fromh = NULL;
    HRGN two = CreateRectRgn(0, 0, 5, 5), other = CreateRectRgn(10, 0, 15, 5);
    CombineRgn(two, two, other, RGN_OR);
    EXPECT(GdipCreateRegionHrgn(two, &fromh), Ok);
    if (fromh) { CHECK(vis(fromh, 2, 2) && !vis(fromh, 7, 2) && vis(fromh, 12, 2)); GdipDeleteRegion(fromh); }
    EXPECT(GdipCreateRegionHrgn(NULL, &fromh), InvalidParameter);
    EXPECT(GdipCreateRegionHrgn((HRGN)0x1234, &fromh), InvalidParameter);
    DeleteObject(two);
    DeleteObject(other);
    EXPECT(GdipSetEmpty(r), Ok);
    HRGN he = NULL;
    EXPECT(GdipGetRegionHRgn(r, NULL, &he), Ok);
    if (he) { CHECK(GetRgnBox(he, &box) == NULLREGION); DeleteObject(he); }
    if (h) DeleteObject(h);

    /* FillRegion: the same pixels as the scans (Windows: no antialiasing) */
    GpSolidFill *white = NULL;
    EXPECT(GdipCreateSolidFill(0xffffffff, &white), Ok);
    EXPECT(GdipSetSmoothingMode(g, SmoothingModeAntiAlias), Ok);
    GpRectF fill = { 1.1f, 2.1f, 3.85f, 4.85f };
    EXPECT(GdipCombineRegionRect(r, &fill, CombineModeReplace), Ok);
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipFillRegion(g, (GpBrush *)white, r), Ok);
    CHECK(pixel(bmp, 2, 3) == 0xffffffff && pixel(bmp, 4, 6) == 0xffffffff && pixel(bmp, 1, 3) == 0 && pixel(bmp, 5, 3) == 0 && pixel(bmp, 2, 2) == 0 && pixel(bmp, 2, 7) == 0);
    CHECK(count_set(bmp, 20, 20) == 12);
    EXPECT(GdipFillRegion(g, NULL, r), InvalidParameter);
    EXPECT(GdipFillRegion(g, (GpBrush *)white, NULL), InvalidParameter);
    EXPECT(GdipSetInfinite(r), Ok);
    EXPECT(GdipFillRegion(g, (GpBrush *)white, r), Ok);
    CHECK(count_set(bmp, 20, 20) == 400);
    GdipDeleteBrush((GpBrush *)white);
    GdipDeleteRegion(r2);
    GdipDeletePath(pb);
    GdipDeleteRegion(r);
    EXPECT(GdipDeleteRegion(NULL), InvalidParameter);
    GdipDeleteMatrix(m);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)bmp);
}

/* ------------------------------------------------------------------ clipping */
static void test_clip(void)
{
    GpGraphics *g;
    GpBitmap *b = draw_bmp(&g);
    if (!g) return;
    BOOL res;
    /* every combine mode, checked by Clear: A = (2,2)-(8,8), B = (5,5)-(11,11) */
    static const struct { INT mode; BOOL a, ab, bb, none; } modes[] = {
        { CombineModeReplace, 0, 1, 1, 0 }, { CombineModeIntersect, 0, 1, 0, 0 }, { CombineModeUnion, 1, 1, 1, 0 },
        { CombineModeXor, 1, 0, 1, 0 }, { CombineModeExclude, 1, 0, 0, 0 }, { CombineModeComplement, 0, 0, 1, 0 },
    };
    for (int i = 0; i < 6; i++) {
        EXPECT(GdipResetClip(g), Ok);
        EXPECT(GdipGraphicsClear(g, 0), Ok);
        EXPECT(GdipSetClipRectI(g, 2, 2, 6, 6, CombineModeReplace), Ok);
        EXPECT(GdipSetClipRectI(g, 5, 5, 6, 6, modes[i].mode), Ok);
        EXPECT(GdipGraphicsClear(g, 0xffffffff), Ok);
        BOOL got[4] = { pixel(b, 3, 3) != 0, pixel(b, 6, 6) != 0, pixel(b, 9, 9) != 0, pixel(b, 15, 2) != 0 };
        if (got[0] != modes[i].a || got[1] != modes[i].ab || got[2] != modes[i].bb || got[3] != modes[i].none) {
            printf("FAIL line %d: clip mode %d: %d%d%d%d\n", __LINE__, modes[i].mode, got[0], got[1], got[2], got[3]);
            fails++;
        }
    }
    EXPECT(GdipSetClipRectI(g, 0, 0, 1, 1, 6), InvalidParameter);
    EXPECT(GdipSetClipRectI(NULL, 0, 0, 1, 1, 0), InvalidParameter);
    /* exclude from the infinite clip: everything but the rect */
    EXPECT(GdipResetClip(g), Ok);
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipSetClipRectI(g, 5, 5, 10, 10, CombineModeExclude), Ok);
    GpSolidFill *red = NULL;
    EXPECT(GdipCreateSolidFill(0xffff0000, &red), Ok);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)red, 0, 0, 20, 20), Ok);
    CHECK(pixel(b, 4, 4) == 0xffff0000 && pixel(b, 5, 5) == 0 && pixel(b, 14, 14) == 0 && pixel(b, 15, 15) == 0xffff0000);
    CHECK(count_set(b, 20, 20) == 300);

    /* a rotated clip (world transform at SetClipRect time) is the rotated square, also for DrawImage and fills */
    EXPECT(GdipResetClip(g), Ok);
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipTranslateWorldTransform(g, 10, 10, MatrixOrderAppend), Ok);
    EXPECT(GdipRotateWorldTransform(g, 45, MatrixOrderPrepend), Ok);
    EXPECT(GdipSetClipRect(g, -5, -5, 10, 10, CombineModeReplace), Ok);
    EXPECT(GdipResetWorldTransform(g), Ok);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)red, 0, 0, 20, 20), Ok);
    CHECK(pixel(b, 10, 10) == 0xffff0000 && pixel(b, 10, 16) == 0xffff0000 && pixel(b, 5, 5) == 0 && pixel(b, 15, 15) == 0 && pixel(b, 10, 18) == 0);
    /* the clip stays in device space: GetClip reports it in world coordinates */
    GpRegion *r = NULL;
    EXPECT(GdipCreateRegion(&r), Ok);
    EXPECT(GdipTranslateWorldTransform(g, 100, 0, MatrixOrderAppend), Ok);
    EXPECT(GdipGetClip(g, r), Ok);
    CHECK(vis(r, -90, 10) && !vis(r, 10, 10));
    EXPECT(GdipGetClip(g, NULL), InvalidParameter);
    EXPECT(GdipResetWorldTransform(g), Ok);

    /* bounds */
    GpRectF bd;
    EXPECT(GdipResetClip(g), Ok);
    EXPECT(GdipGetClipBounds(g, &bd), Ok);
    CHECK(bd.X == -4194304 && bd.Width == 8388608);
    EXPECT(GdipSetClipRect(g, 2.5f, 3, 4, 5, CombineModeReplace), Ok);
    EXPECT(GdipGetClipBounds(g, &bd), Ok);
    CHECK(bd.X == 2.5f && bd.Y == 3 && bd.Width == 4 && bd.Height == 5);
    EXPECT(GdipScaleWorldTransform(g, 2, 2, MatrixOrderAppend), Ok);
    EXPECT(GdipGetClipBounds(g, &bd), Ok);
    CHECK(bd.X == 1.25f && bd.Width == 2);
    EXPECT(GdipResetWorldTransform(g), Ok);
    EXPECT(GdipSetClipRectI(g, -5, -5, 10, 10, CombineModeReplace), Ok);
    EXPECT(GdipGetVisibleClipBounds(g, &bd), Ok);
    CHECK(bd.X == 0 && bd.Y == 0 && bd.Width == 5 && bd.Height == 5);
    GpRect bi;
    EXPECT(GdipGetVisibleClipBoundsI(g, &bi), Ok);
    CHECK(bi.X == 0 && bi.Width == 5);
    EXPECT(GdipGetClipBounds(g, NULL), InvalidParameter);

    /* empty clips, visibility */
    EXPECT(GdipIsClipEmpty(g, &res), Ok);
    CHECK(!res);
    EXPECT(GdipIsVisibleClipEmpty(g, &res), Ok);
    CHECK(!res);
    EXPECT(GdipIsVisiblePoint(g, 2, 2, &res), Ok);
    CHECK(res);
    EXPECT(GdipIsVisiblePoint(g, 6, 2, &res), Ok);
    CHECK(!res);
    EXPECT(GdipIsVisiblePoint(g, -2, -2, &res), Ok);   /* in the clip, outside the bitmap */
    CHECK(!res);
    EXPECT(GdipIsVisibleRect(g, 4, 4, 5, 5, &res), Ok);
    CHECK(res);
    EXPECT(GdipIsVisibleRect(g, 6, 6, 5, 5, &res), Ok);
    CHECK(!res);
    EXPECT(GdipIsVisiblePoint(g, 0, 0, NULL), InvalidParameter);
    EXPECT(GdipSetClipRectI(g, 30, 30, 5, 5, CombineModeReplace), Ok);
    EXPECT(GdipIsClipEmpty(g, &res), Ok);
    CHECK(!res);
    EXPECT(GdipIsVisibleClipEmpty(g, &res), Ok);
    CHECK(res);
    EXPECT(GdipSetClipRectI(g, 0, 0, 5, 5, CombineModeIntersect), Ok);
    EXPECT(GdipIsClipEmpty(g, &res), Ok);
    CHECK(res);
    EXPECT(GdipGraphicsClear(g, 0xffffffff), Ok);   /* draws nothing */

    /* TranslateClip in world units; Save/Restore keeps the clip */
    EXPECT(GdipSetClipRectI(g, 0, 0, 2, 2, CombineModeReplace), Ok);
    EXPECT(GdipScaleWorldTransform(g, 2, 2, MatrixOrderAppend), Ok);
    EXPECT(GdipTranslateClip(g, 5, 0), Ok);
    EXPECT(GdipResetWorldTransform(g), Ok);
    EXPECT(GdipIsVisiblePoint(g, 10, 1, &res), Ok);
    CHECK(res);
    EXPECT(GdipIsVisiblePoint(g, 1, 1, &res), Ok);
    CHECK(!res);
    GraphicsState state;
    EXPECT(GdipSaveGraphics(g, &state), Ok);
    EXPECT(GdipResetClip(g), Ok);
    EXPECT(GdipRestoreGraphics(g, state), Ok);
    EXPECT(GdipIsVisiblePoint(g, 1, 1, &res), Ok);
    CHECK(!res);

    /* path, region and HRGN clips */
    GpPath *p = NULL;
    EXPECT(GdipCreatePath(FillModeAlternate, &p), Ok);
    EXPECT(GdipAddPathEllipse(p, 0, 0, 20, 20), Ok);
    EXPECT(GdipSetClipPath(g, p, CombineModeReplace), Ok);
    EXPECT(GdipSetClipPath(g, NULL, CombineModeReplace), InvalidParameter);
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)red, 0, 0, 20, 20), Ok);
    CHECK(pixel(b, 10, 10) == 0xffff0000 && pixel(b, 0, 0) == 0 && pixel(b, 19, 19) == 0 && pixel(b, 0, 10) == 0xffff0000);
    GpRectF rr = { 0, 0, 3, 3 };
    EXPECT(GdipCombineRegionRect(r, &rr, CombineModeReplace), Ok);
    EXPECT(GdipSetClipRegion(g, r, CombineModeUnion), Ok);
    EXPECT(GdipIsVisiblePoint(g, 0, 0, &res), Ok);
    CHECK(res);
    HRGN h = CreateRectRgn(15, 15, 20, 20);
    EXPECT(GdipSetClipHrgn(g, h, CombineModeReplace), Ok);
    EXPECT(GdipSetClipHrgn(g, NULL, CombineModeReplace), InvalidParameter);
    DeleteObject(h);
    EXPECT(GdipIsVisiblePoint(g, 16, 16, &res), Ok);
    CHECK(res);
    EXPECT(GdipIsVisiblePoint(g, 10, 10, &res), Ok);
    CHECK(!res);
    GpGraphics *g2;
    GpBitmap *b2 = draw_bmp(&g2);
    if (g2) {
        EXPECT(GdipSetClipGraphics(g2, g, CombineModeReplace), Ok);
        EXPECT(GdipIsVisiblePoint(g2, 10, 10, &res), Ok);
        CHECK(!res);
        GdipDeleteGraphics(g2);
    }
    if (b2) GdipDisposeImage((GpImage *)b2);
    /* text and images are clipped too */
    EXPECT(GdipResetClip(g), Ok);
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipSetClipRectI(g, 0, 0, 5, 20, CombineModeReplace), Ok);
    GpBitmap *src = new_bitmap(20, 20, PixelFormat32bppARGB);
    GpGraphics *gs = NULL;
    if (src && GdipGetImageGraphicsContext((GpImage *)src, &gs) == Ok) { GdipGraphicsClear(gs, 0xff00ff00); GdipDeleteGraphics(gs); }
    EXPECT(GdipDrawImageI(g, (GpImage *)src, 0, 0), Ok);
    CHECK(pixel(b, 4, 4) == 0xff00ff00 && pixel(b, 5, 4) == 0);
    if (src) GdipDisposeImage((GpImage *)src);
    GdipDeletePath(p);
    GdipDeleteRegion(r);
    GdipDeleteBrush((GpBrush *)red);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
}

/* ------------------------------------------------------------------ bounded work (review 239) */
typedef struct { DWORD cb, PageFaultCount; SIZE_T PeakWorkingSetSize, WorkingSetSize, a, b, c, d, e, f; } pmc_t;
static SIZE_T rss(void)
{
    static BOOL (WINAPI *get)(HANDLE, pmc_t *, DWORD);
    if (!get) get = (BOOL (WINAPI *)(HANDLE, pmc_t *, DWORD))(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32GetProcessMemoryInfo");
    pmc_t m = { sizeof m };
    return get && get(GetCurrentProcess(), &m, sizeof m) ? m.WorkingSetSize : 0;
}
/* runs fn on a thread with a stack of stack bytes. A watchdog: a call still running after ms is a hang (the process
 * exits with a FAIL line, a stuck loop cannot be stopped). Returns the peak working-set growth seen meanwhile. */
static SIZE_T run_bounded_(LPTHREAD_START_ROUTINE fn, void *arg, SIZE_T stack, DWORD ms, int line)
{
    SIZE_T base = rss(), peak = base;
    DWORD start = GetTickCount(), code = 1;
    HANDLE t = CreateThread(NULL, stack, fn, arg, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!t) { printf("FAIL line %d: CreateThread %lu\n", line, GetLastError()); fails++; return 0; }
    while (WaitForSingleObject(t, 10) == WAIT_TIMEOUT) {
        SIZE_T r = rss();
        if (r > peak) peak = r;
        if (GetTickCount() - start > ms) { printf("FAIL line %d: still running after %lu ms (a hang)\n", line, ms); ExitProcess(1); }
    }
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    printf("gdiplus: bounded run (line %d): %lu ms, +%lu MB\n", line, GetTickCount() - start, (unsigned long)((peak - base) >> 20));
    if (code) { printf("FAIL line %d: thread exit code %lu\n", line, code); fails++; }
    return peak - base;
}
#define run_bounded(fn, arg, stack, ms) run_bounded_(fn, arg, stack, ms, __LINE__)

/* H1: huge finite start angles hung arc_beziers (the double parameter stopped advancing near 1e18 degrees) */
static DWORD WINAPI huge_arcs(void *arg)
{
    static const REAL starts[] = { 1.2e18f, 1.5e18f, 2e18f, 4.4e18f, -2e18f, FLT_MAX, -FLT_MAX };
    static const REAL sweeps[] = { 360, -360, 300, 1e30f };
    GpPath *p = NULL, *ref = NULL;
    GpBitmap *b = NULL;
    GpGraphics *g = NULL;
    GpPen *pen = NULL;
    GpSolidFill *br = NULL;
    INT n, nref;
    (void)arg;
    EXPECT(GdipCreatePath(FillModeAlternate, &p), Ok);
    EXPECT(GdipCreatePath(FillModeAlternate, &ref), Ok);
    EXPECT(GdipCreateBitmapFromScan0(16, 16, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
    EXPECT(GdipCreatePen1(0xff000000, 1, UnitPixel, &pen), Ok);
    EXPECT(GdipCreateSolidFill(0xff000000, &br), Ok);
    if (!p || !ref || !g || !pen || !br) return 1;
    for (size_t i = 0; i < sizeof(starts) / sizeof(starts[0]); i++)
        for (size_t j = 0; j < sizeof(sweeps) / sizeof(sweeps[0]); j++) {
            REAL st = starts[i], sw = sweeps[j];
            EXPECT(GdipResetPath(p), Ok);
            EXPECT(GdipAddPathArc(p, 0, 0, 10, 10, st, sw), Ok);
            EXPECT(GdipGetPointCount(p, &n), Ok);
            /* the same arc as from the start reduced to one turn */
            EXPECT(GdipResetPath(ref), Ok);
            EXPECT(GdipAddPathArc(ref, 0, 0, 10, 10, fmodf(st, 360), sw), Ok);
            EXPECT(GdipGetPointCount(ref, &nref), Ok);
            CHECK(n == nref);
            if (fabsf(sw) >= 360) CHECK(n == 13);
            EXPECT(GdipResetPath(p), Ok);
            EXPECT(GdipAddPathPie(p, 0, 0, 10, 10, st, sw), Ok);
            EXPECT(GdipGetPointCount(p, &n), Ok);
            CHECK(n > 0 && n <= 14);
            EXPECT(GdipDrawArc(g, pen, 1, 1, 12, 12, st, sw), Ok);
            EXPECT(GdipDrawPie(g, pen, 1, 1, 12, 12, st, sw), Ok);
            EXPECT(GdipFillPie(g, (GpBrush *)br, 1, 1, 12, 12, st, sw), Ok);
        }
    /* the full ellipse from a huge start still fills its middle */
    EXPECT(GdipGraphicsClear(g, 0), Ok);
    EXPECT(GdipFillPie(g, (GpBrush *)br, 0, 0, 16, 16, 2e18f, 360), Ok);
    CHECK(pixel(b, 8, 8) == 0xff000000);
    GdipDeleteBrush((GpBrush *)br);
    GdipDeletePen(pen);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    GdipDeletePath(ref);
    GdipDeletePath(p);
    return 0;
}

/* H2: every CombineRegion added a level to a left-deep tree and rasterising, transforming, bounding and deleting
 * recursed once per level: a stack overflow after a few thousand combines (the region-from-bitmap loop) */
static DWORD WINAPI deep_region(void *arg)
{
    GpRegion *r = NULL, *c = NULL;
    GpRect rc = { 0, 0, 1, 1 };
    GpRectF bounds;
    GpBitmap *b = NULL;
    GpGraphics *g = NULL;
    GpSolidFill *br = NULL;
    GpMatrix *m = NULL;
    BOOL v;
    UINT count = 0;
    HRGN h = NULL;
    (void)arg;
    EXPECT(GdipCreateRegionRectI(&rc, &r), Ok);
    EXPECT(GdipCreateBitmapFromScan0(8, 8, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
    EXPECT(GdipCreateSolidFill(0xff000000, &br), Ok);
    if (!r || !g || !br) return 1;
    /* 1000 rows of 100 one-pixel runs, odd rows shifted by one: 100000 combines, 100000 scans */
    for (INT y = 0; y < 1000; y++)
        for (INT x = 0; x < 100; x++) {
            GpRect q = { 2 * x + (y & 1), y, 1, 1 };
            if (GdipCombineRegionRectI(r, &q, CombineModeUnion) != Ok) { printf("FAIL: combine %d %d\n", x, y); fails++; return 1; }
        }
    EXPECT(GdipIsVisibleRegionPointI(r, 2, 0, g, &v), Ok);
    CHECK(v);
    EXPECT(GdipIsVisibleRegionPointI(r, 1, 0, g, &v), Ok);
    CHECK(!v);
    EXPECT(GdipIsVisibleRegionPointI(r, 1, 1, g, &v), Ok);
    CHECK(v);
    EXPECT(GdipIsVisibleRegionPointI(r, 199, 999, g, &v), Ok);
    CHECK(v);
    EXPECT(GdipIsEmptyRegion(r, g, &v), Ok);
    CHECK(!v);
    GpMatrix *id = NULL;
    EXPECT(GdipCreateMatrix(&id), Ok);
    EXPECT(GdipGetRegionScansCount(r, &count, id), Ok);
    CHECK(count == 100000);
    GdipDeleteMatrix(id);
    EXPECT(GdipGetRegionBounds(r, g, &bounds), Ok);
    CHECK(bounds.X == 0 && bounds.Y == 0 && bounds.Width == 200 && bounds.Height == 1000);
    /* GetRegionHRgn walks the whole 100001-deep tree; the corner keeps the HRGN small (gdi32's ExtCreateRegion is
     * quadratic in the rectangle count, a separate issue) */
    GpRect corner = { 0, 0, 8, 2 };
    EXPECT(GdipCloneRegion(r, &c), Ok);
    EXPECT(GdipCombineRegionRectI(c, &corner, CombineModeIntersect), Ok);
    EXPECT(GdipGetRegionHRgn(c, g, &h), Ok);
    CHECK(h != NULL);
    if (h) {
        RECT rb = { 0 };
        CHECK(GetRgnBox(h, &rb) == COMPLEXREGION && rb.left == 0 && rb.top == 0 && rb.right == 8 && rb.bottom == 2);
        CHECK(PtInRegion(h, 2, 0) && !PtInRegion(h, 1, 0) && PtInRegion(h, 1, 1));
        DeleteObject(h);
    }
    EXPECT(GdipDeleteRegion(c), Ok);
    EXPECT(GdipCloneRegion(r, &c), Ok);
    EXPECT(GdipIsEqualRegion(r, c, g, &v), Ok);
    CHECK(v);
    EXPECT(GdipTranslateRegionI(r, 1, 0), Ok);
    EXPECT(GdipIsVisibleRegionPointI(r, 3, 0, g, &v), Ok);
    CHECK(v);
    EXPECT(GdipIsVisibleRegionPointI(r, 2, 0, g, &v), Ok);
    CHECK(!v);
    EXPECT(GdipIsEqualRegion(r, c, g, &v), Ok);
    CHECK(!v);
    EXPECT(GdipCreateMatrix2(1, 0, 0, 1, -1, 0, &m), Ok);
    EXPECT(GdipTransformRegion(r, m), Ok);
    EXPECT(GdipIsEqualRegion(r, c, g, &v), Ok);
    CHECK(v);
    /* as the clip: row 0 has pixels 0, 2, 4, 6 */
    EXPECT(GdipSetClipRegion(g, r, CombineModeReplace), Ok);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)br, 0, 0, 8, 8), Ok);
    CHECK(pixel(b, 0, 0) == 0xff000000 && pixel(b, 1, 0) == 0 && pixel(b, 2, 0) == 0xff000000 && pixel(b, 1, 1) == 0xff000000);
    EXPECT(GdipResetClip(g), Ok);
    EXPECT(GdipDeleteRegion(r), Ok);   /* the clone still holds part of the tree */
    EXPECT(GdipIsVisibleRegionPointI(c, 2, 0, g, &v), Ok);
    CHECK(v);
    EXPECT(GdipDeleteRegion(c), Ok);
    GdipDeleteMatrix(m);
    GdipDeleteBrush((GpBrush *)br);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    return 0;
}

/* review 239 R-M1: a mixed 100000-step chain, left-deep (acc.Combine(pixel, mode)) or right-deep (.NET's
 * `r = new Region(pixel); r.Combine(acc); acc = r`, which once recursed per level), checked pixel by pixel against
 * a per-step evaluation. Pins the re-association of runs and the operand swaps (Exclude <-> Complement). */
enum { MW = 200, MH = 1000 };
static DWORD WINAPI mixed_chain(void *arg)
{
    BOOL right = arg != NULL;
    static BYTE model[MH][MW];
    GpRegion *acc = NULL;
    GpRect px = { 0, 0, 1, 1 };
    GpBitmap *b = NULL;
    GpGraphics *g = NULL;
    GpSolidFill *br = NULL;
    unsigned seed = right ? 7 : 3;
    memset(model, 0, sizeof model);
    model[0][0] = 1;
    EXPECT(GdipCreateRegionRectI(&px, &acc), Ok);
    EXPECT(GdipCreateBitmapFromScan0(MW, MH, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
    EXPECT(GdipCreateSolidFill(0xff000000, &br), Ok);
    if (!acc || !g || !br) return 1;
    /* combine(q, mode): the new pixel set after "acc mode q" (left) or "q mode acc" (right) */
    for (int i = 0; i < 100002; i++) {
        GpRect q;
        int mode;
        if (i < 100000) {
            seed = seed * 1103515245u + 12345u;
            q.X = (INT)((seed >> 8) % MW); seed = seed * 1103515245u + 12345u; q.Y = (INT)((seed >> 8) % MH); q.Width = q.Height = 1;
            if (i < 60000 || i >= 95000) mode = CombineModeUnion;
            else if (i < 80000) mode = right ? CombineModeComplement : CombineModeExclude;   /* acc less the pixel */
            else mode = CombineModeXor;
        } else if (i == 100000) {   /* the whole area less acc */
            q.X = 0; q.Y = 0; q.Width = MW; q.Height = MH;
            mode = right ? CombineModeExclude : CombineModeComplement;
        } else {
            q.X = 10; q.Y = 10; q.Width = 150; q.Height = 900;
            mode = CombineModeIntersect;
        }
        GpStatus st;
        if (right) {
            GpRegion *fresh = NULL;
            EXPECT(GdipCreateRegionRectI(&q, &fresh), Ok);
            if (!fresh) return 1;
            st = GdipCombineRegionRegion(fresh, acc, mode);
            GdipDeleteRegion(acc);
            acc = fresh;
        } else st = GdipCombineRegionRectI(acc, &q, mode);
        if (st != Ok) { printf("FAIL: combine %d = %d\n", i, st); fails++; return 1; }
        if (i < 100000) {
            BYTE *m = &model[q.Y][q.X];
            if (mode == CombineModeUnion) *m = 1;
            else if (mode == CombineModeXor) *m ^= 1;
            else *m = 0;
        } else {
            for (INT y = 0; y < MH; y++)
                for (INT x = 0; x < MW; x++) {
                    BOOL inq = x >= q.X && x < q.X + q.Width && y >= q.Y && y < q.Y + q.Height;
                    model[y][x] = i == 100000 ? inq && !model[y][x] : inq && model[y][x];
                }
        }
    }
    BOOL v = FALSE;
    INT probe = 0;
    for (INT y = 0; y < MH && !probe; y++) for (INT x = 0; x < MW && !probe; x++) if (model[y][x]) probe = y * MW + x + 1;
    CHECK(probe != 0);
    if (probe) {
        EXPECT(GdipIsVisibleRegionPointI(acc, (probe - 1) % MW, (probe - 1) / MW, g, &v), Ok);
        CHECK(v);
    }
    EXPECT(GdipIsVisibleRegionPointI(acc, 5, 5, g, &v), Ok);
    CHECK(!v);
    EXPECT(GdipSetClipRegion(g, acc, CombineModeReplace), Ok);
    EXPECT(GdipFillRectangleI(g, (GpBrush *)br, 0, 0, MW, MH), Ok);
    EXPECT(GdipResetClip(g), Ok);
    BitmapData bd;
    GpRect all = { 0, 0, MW, MH };
    EXPECT(GdipBitmapLockBits(b, &all, ImageLockModeRead, PixelFormat32bppARGB, &bd), Ok);
    int bad = 0, first = -1;
    for (INT y = 0; y < MH; y++)
        for (INT x = 0; x < MW; x++) {
            BOOL on = ((const DWORD *)((const BYTE *)bd.Scan0 + (size_t)y * bd.Stride))[x] == 0xff000000;
            if (on != model[y][x]) { if (first < 0) first = y * MW + x; bad++; }
        }
    GdipBitmapUnlockBits(b, &bd);
    if (bad) { printf("FAIL: %s chain: %d pixels differ, first at %d,%d\n", right ? "right-deep" : "left-deep", bad, first % MW, first / MW); fails++; }
    EXPECT(GdipDeleteRegion(acc), Ok);
    GdipDeleteBrush((GpBrush *)br);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    return 0;
}

/* review 239 L: a region combined with itself (or its clone, which shares the tree) k times was a DAG walked 2^k times */
static DWORD WINAPI self_combine(void *arg)
{
    GpRegion *r = NULL, *c = NULL;
    GpRect rc = { 2, 3, 4, 5 };
    GpBitmap *b = NULL;
    GpGraphics *g = NULL;
    BOOL v;
    GpRectF bounds;
    (void)arg;
    EXPECT(GdipCreateRegionRectI(&rc, &r), Ok);
    EXPECT(GdipCreateBitmapFromScan0(8, 8, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
    if (!r || !g) return 1;
    GpRect q = { 0, 0, 4, 4 };
    EXPECT(GdipCombineRegionRectI(r, &q, CombineModeXor), Ok);   /* not a plain rectangle */
    for (int i = 0; i < 64; i++) EXPECT(GdipCombineRegionRegion(r, r, i & 1 ? CombineModeIntersect : CombineModeUnion), Ok);
    EXPECT(GdipGetRegionBounds(r, g, &bounds), Ok);
    CHECK(bounds.X == 0 && bounds.Y == 0 && bounds.Width == 6 && bounds.Height == 8);
    EXPECT(GdipIsVisibleRegionPointI(r, 0, 0, g, &v), Ok);
    CHECK(v);
    EXPECT(GdipIsVisibleRegionPointI(r, 2, 3, g, &v), Ok);
    CHECK(!v);   /* the xor hole */
    EXPECT(GdipCloneRegion(r, &c), Ok);
    EXPECT(GdipCombineRegionRegion(c, r, CombineModeExclude), Ok);
    EXPECT(GdipIsEmptyRegion(c, g, &v), Ok);
    CHECK(v);
    GdipDeleteRegion(c);
    EXPECT(GdipCloneRegion(r, &c), Ok);
    EXPECT(GdipCombineRegionRegion(c, r, CombineModeXor), Ok);
    EXPECT(GdipIsEmptyRegion(c, g, &v), Ok);
    CHECK(v);
    GdipDeleteRegion(c);
    EXPECT(GdipCombineRegionRegion(r, r, CombineModeComplement), Ok);
    EXPECT(GdipIsEmptyRegion(r, g, &v), Ok);
    CHECK(v);
    GdipDeleteRegion(r);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    return 0;
}

/* M1: a microscopic custom dash on a huge line built millions of quads (hundreds of MB, i386 aborted) */
static DWORD WINAPI micro_dashes(void *arg)
{
    GpBitmap *b = NULL;
    GpGraphics *g = NULL;
    GpPen *pen = NULL;
    GpPath *p = NULL;
    INT n = 0;
    REAL pat[2] = { 6e-4f, 6e-4f };
    (void)arg;
    EXPECT(GdipCreateBitmapFromScan0(64, 64, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
    EXPECT(GdipCreatePen1(0xff000000, 1, UnitPixel, &pen), Ok);
    EXPECT(GdipCreatePath(FillModeAlternate, &p), Ok);
    if (!g || !pen || !p) return 1;
    EXPECT(GdipSetPenDashArray(pen, pat, 2), Ok);
    EXPECT(GdipDrawLine(g, pen, -1e6f, 5, 1e6f, 5), Ok);
    EXPECT(GdipDrawLine(g, pen, -1e6f, -1e6f, 1e6f, 1e6f), Ok);
    EXPECT(GdipDrawLine(g, pen, -1e6f, -3e6f, 1e6f, -3e6f), Ok);   /* entirely off the target */
    /* a wide pen with round caps: every dash also gets two caps */
    EXPECT(GdipSetPenWidth(pen, 20), Ok);
    REAL pat2[2] = { 6e-5f, 6e-5f };   /* times the width: 1.2e-3 px per period */
    EXPECT(GdipSetPenDashArray(pen, pat2, 2), Ok);
    EXPECT(GdipSetPenDashCap197819(pen, DashCapRound), Ok);
    EXPECT(GdipDrawLine(g, pen, -1e6f, 30, 1e6f, 30), Ok);
    /* 50 figures: the budget is per call, not per figure */
    for (int i = 0; i < 50; i++) {
        EXPECT(GdipStartPathFigure(p), Ok);
        EXPECT(GdipAddPathLine(p, -1e6f, (REAL)i, 1e6f, (REAL)i), Ok);
    }
    EXPECT(GdipSetPenWidth(pen, 1), Ok);
    EXPECT(GdipSetPenDashArray(pen, pat, 2), Ok);
    EXPECT(GdipDrawPath(g, pen, p), Ok);
    /* WidenPath has no target: the dashes stay bounded, the rest solid */
    EXPECT(GdipWidenPath(p, pen, NULL, 0.25f), Ok);
    EXPECT(GdipGetPointCount(p, &n), Ok);
    CHECK(n > 0 && n < 8000000);
    GdipDeletePath(p);
    GdipDeletePen(pen);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    return 0;
}

/* M2: a NaN, inf or 1e30 Bezier end point never met the flatness and subdivided to 65536 points per Bezier */
static DWORD WINAPI wild_beziers(void *arg)
{
    GpPath *p = NULL;
    GpBitmap *b = NULL;
    GpGraphics *g = NULL;
    GpSolidFill *br = NULL;
    static GpPointF pts[3001];
    INT n = 0;
    BOOL v;
    (void)arg;
    for (int i = 0; i < 3001; i++) {
        REAL c = (i % 3 == 0) ? (i % 2 ? 1e30f : NAN) : (i % 3 == 1 ? INFINITY : -1e30f);
        pts[i].X = c; pts[i].Y = (i & 4) ? 1e20f : c;
    }
    EXPECT(GdipCreatePath(FillModeAlternate, &p), Ok);
    EXPECT(GdipCreateBitmapFromScan0(8, 8, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
    EXPECT(GdipCreateSolidFill(0xff000000, &br), Ok);
    if (!p || !g || !br) return 1;
    EXPECT(GdipAddPathBeziers(p, pts, 3001), Ok);
    GpStatus st = GdipIsVisiblePathPoint(p, 1, 1, g, &v);
    CHECK(st == Ok || st == InvalidParameter);
    st = GdipFillPath(g, (GpBrush *)br, p);
    CHECK(st == Ok || st == InvalidParameter);
    CHECK(pixel(b, 4, 4) == 0);
    EXPECT(GdipFlattenPath(p, NULL, 0.25f), Ok);
    EXPECT(GdipGetPointCount(p, &n), Ok);
    CHECK(n > 0 && n <= 3001);   /* one point per Bezier plus the start */
    /* finite but far-off control points with a sane chord stay bounded too */
    EXPECT(GdipResetPath(p), Ok);
    GpPointF farpts[4] = { { 0, 0 }, { 1e30f, -1e30f }, { -1e30f, 1e30f }, { 10, 0 } };
    EXPECT(GdipAddPathBeziers(p, farpts, 4), Ok);
    EXPECT(GdipFlattenPath(p, NULL, 0.25f), Ok);
    EXPECT(GdipGetPointCount(p, &n), Ok);
    CHECK(n > 0 && n <= 2);
    GdipDeleteBrush((GpBrush *)br);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    GdipDeletePath(p);
    return 0;
}

/* M3: the emptiness and equality checks rasterised every row of a plane-sized rotated region (8.4M rows, ~200 MB) */
static DWORD WINAPI rotated_plane(void *arg)
{
    GpBitmap *b = NULL;
    GpGraphics *g = NULL;
    GpRegion *r = NULL, *r2 = NULL, *e = NULL;
    GpMatrix *rot = NULL;
    GpRectF big = { -1e7f, -1e7f, 2e7f, 2e7f };
    BOOL v;
    (void)arg;
    EXPECT(GdipCreateBitmapFromScan0(16, 16, 0, PixelFormat32bppARGB, NULL, &b), Ok);
    EXPECT(GdipGetImageGraphicsContext((GpImage *)b, &g), Ok);
    EXPECT(GdipCreateMatrix(&rot), Ok);
    if (!g || !rot) return 1;
    EXPECT(GdipRotateMatrix(rot, 30, MatrixOrderAppend), Ok);
    EXPECT(GdipRotateWorldTransform(g, 30, MatrixOrderPrepend), Ok);
    EXPECT(GdipSetClipRect(g, big.X, big.Y, big.Width, big.Height, CombineModeReplace), Ok);
    EXPECT(GdipResetWorldTransform(g), Ok);
    EXPECT(GdipCreateRegionRect(&big, &r), Ok);
    EXPECT(GdipTransformRegion(r, rot), Ok);
    /* the same plane less a corner of Windows' infinite window: differs in the first rows */
    GpRectF corner = { -4194300, -4194300, 100, 100 };
    EXPECT(GdipCloneRegion(r, &r2), Ok);
    EXPECT(GdipCombineRegionRect(r2, &corner, CombineModeExclude), Ok);
    DWORD t0 = GetTickCount();
    for (int i = 0; i < 10; i++) {
        v = TRUE;
        EXPECT(GdipIsClipEmpty(g, &v), Ok);
        CHECK(!v);
        v = TRUE;
        EXPECT(GdipIsEmptyRegion(r, g, &v), Ok);
        CHECK(!v);
        v = TRUE;
        EXPECT(GdipIsEqualRegion(r, r2, g, &v), Ok);
        CHECK(!v);
    }
    DWORD dt = GetTickCount() - t0;
    if (dt > 3000) { printf("FAIL: 30 emptiness checks of a rotated plane took %lu ms\n", dt); fails++; }
    /* the answers themselves: an emptied region, equal pixels from different trees, an empty clip */
    GpRectF a = { 0, 0, 10, 10 }, l = { 0, 0, 5, 10 }, rr = { 5, 0, 5, 10 };
    EXPECT(GdipCreateRegionRect(&a, &e), Ok);
    EXPECT(GdipCombineRegionRect(e, &a, CombineModeExclude), Ok);
    EXPECT(GdipIsEmptyRegion(e, g, &v), Ok);
    CHECK(v);
    EXPECT(GdipSetEmpty(e), Ok);
    EXPECT(GdipIsEmptyRegion(e, g, &v), Ok);
    CHECK(v);
    EXPECT(GdipCombineRegionRect(e, &l, CombineModeUnion), Ok);
    EXPECT(GdipCombineRegionRect(e, &rr, CombineModeUnion), Ok);
    GdipDeleteRegion(r2);
    EXPECT(GdipCreateRegionRect(&a, &r2), Ok);
    EXPECT(GdipIsEqualRegion(e, r2, g, &v), Ok);
    CHECK(v);
    EXPECT(GdipSetClipRect(g, 0, 0, 4, 4, CombineModeReplace), Ok);
    EXPECT(GdipSetClipRect(g, 8, 8, 4, 4, CombineModeIntersect), Ok);
    EXPECT(GdipIsClipEmpty(g, &v), Ok);
    CHECK(v);
    EXPECT(GdipResetClip(g), Ok);
    EXPECT(GdipIsClipEmpty(g, &v), Ok);
    CHECK(!v);
    GdipDeleteRegion(e);
    GdipDeleteRegion(r2);
    GdipDeleteRegion(r);
    GdipDeleteMatrix(rot);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    return 0;
}

/* region data: Windows' format (header, prefix-order nodes, EMF+ paths) and a round trip through CreateRegionRgnData */
static DWORD test_crc32(const BYTE *p, size_t n)
{
    DWORD c = 0xffffffff;
    for (size_t i = 0; i < n; i++) { c ^= p[i]; for (int k = 0; k < 8; k++) c = c & 1 ? (c >> 1) ^ 0xedb88320 : c >> 1; }
    return ~c;
}
static BYTE *region_data(GpRegion *r, UINT *n)
{
    *n = 0;
    EXPECT(GdipGetRegionDataSize(r, n), Ok);
    BYTE *d = calloc(1, *n + 16);
    UINT got = 0xdead;
    EXPECT(GdipGetRegionData(r, d, *n, &got), Ok);
    CHECK(got == *n);
    DWORD h[4];
    memcpy(h, d, 16);
    CHECK(h[0] == *n - 8 && h[2] == 0xdbc01002);
    CHECK(h[1] == test_crc32(d + 8, *n - 8));
    CHECK(d[*n] == 0);   /* nothing written past it */
    return d;
}
static DWORD dw(const BYTE *d, UINT i) { DWORD v; memcpy(&v, d + 4 * i, 4); return v; }
static REAL fl(const BYTE *d, UINT i) { REAL v; memcpy(&v, d + 4 * i, 4); return v; }
/* fills r into a 64x64 bitmap; the pixels as a fresh array */
static ARGB *region_pixels(GpRegion *r)
{
    GpBitmap *b = new_bitmap(64, 64, PixelFormat32bppARGB);
    GpGraphics *g = NULL;
    GpSolidFill *br = NULL;
    ARGB *px = calloc(64 * 64, sizeof *px);
    if (!b) return px;
    GdipGetImageGraphicsContext((GpImage *)b, &g);
    GdipCreateSolidFill(0xff000000, &br);
    EXPECT(GdipFillRegion(g, (GpBrush *)br, r), Ok);
    for (int i = 0; i < 64 * 64; i++) GdipBitmapGetPixel(b, i % 64, i / 64, &px[i]);
    GdipDeleteBrush((GpBrush *)br);
    GdipDeleteGraphics(g);
    GdipDisposeImage((GpImage *)b);
    return px;
}
/* data -> region -> same pixels and data as r */
static void round_trip_(GpRegion *r, int line)
{
    UINT n, n2;
    BYTE *d = region_data(r, &n);
    GpRegion *r2 = NULL;
    GpStatus st = GdipCreateRegionRgnData(d, (INT)n, &r2);
    if (st != Ok || !r2) { printf("FAIL line %d: CreateRegionRgnData %d\n", line, st); fails++; free(d); return; }
    ARGB *a = region_pixels(r), *b = region_pixels(r2);
    int bad = 0, ink = 0;
    for (int i = 0; i < 64 * 64; i++) { bad += a[i] != b[i]; ink += a[i] != 0; }
    if (bad) { printf("FAIL line %d: %d pixels differ after the round trip\n", line, bad); fails++; }
    BYTE *d2 = region_data(r2, &n2);
    if (n2 != n || memcmp(d, d2, n)) { printf("FAIL line %d: the data changed in the round trip\n", line); fails++; }
    free(a); free(b); free(d); free(d2);
    GdipDeleteRegion(r2);
    (void)ink;
}
#define round_trip(r) round_trip_(r, __LINE__)
static DWORD WINAPI deep_rgn_data(void *arg)
{
    /* 200000 nested combines straight from data, left-deep (all ops first) or right-deep (op, rect, op, rect ...) */
    const UINT k = 200000;
    UINT n = 16 + k * 4 + (k + 1) * 20;
    BYTE *d = malloc(n), *w = d + 16;
    DWORD h[4] = { n - 8, 0, 0xdbc01002, 2 * k };
    memcpy(d, h, 16);
    for (UINT i = 0; i <= k; i++) {
        if (arg && i < k) { DWORD op = (i & 1) ? CombineModeXor : CombineModeUnion; memcpy(w, &op, 4); w += 4; }
        if (!arg && i == 0) for (UINT j = 0; j < k; j++) { DWORD op = (j & 1) ? CombineModeXor : CombineModeUnion; memcpy(w, &op, 4); w += 4; }
        DWORD t = 0x10000000;
        REAL rc[4] = { (REAL)(i % 50), 2, 1, 1 };
        memcpy(w, &t, 4); memcpy(w + 4, rc, 16); w += 20;
    }
    GpRegion *r = NULL;
    EXPECT(GdipCreateRegionRgnData(d, (INT)n, &r), Ok);
    if (r) {
        GpRectF b;
        GpGraphics *g = NULL;
        GpBitmap *bm = new_bitmap(4, 4, PixelFormat32bppARGB);
        GdipGetImageGraphicsContext((GpImage *)bm, &g);
        EXPECT(GdipGetRegionBounds(r, g, &b), Ok);
        UINT n2 = 0;
        EXPECT(GdipGetRegionDataSize(r, &n2), Ok);
        CHECK(n2 > 16);
        BYTE *d2 = malloc(n2);
        EXPECT(GdipGetRegionData(r, d2, n2, NULL), Ok);
        GpRegion *r2 = NULL;
        EXPECT(GdipCreateRegionRgnData(d2, (INT)n2, &r2), Ok);
        BOOL eq = FALSE;
        EXPECT(GdipIsEqualRegion(r, r2, g, &eq), Ok);
        CHECK(eq);
        GdipDeleteRegion(r2);
        free(d2);
        GdipDeleteGraphics(g);
        GdipDisposeImage((GpImage *)bm);
        GdipDeleteRegion(r);
    }
    free(d);
    return 0;
}
static void test_region_data(void)
{
    GpRegion *r = NULL;
    UINT n = 0;
    BYTE *d;
    EXPECT(GdipCreateRegion(&r), Ok);
    d = region_data(r, &n);
    CHECK(n == 20 && dw(d, 3) == 0 && dw(d, 4) == 0x10000003);
    free(d);
    round_trip(r);
    EXPECT(GdipSetEmpty(r), Ok);
    d = region_data(r, &n);
    CHECK(n == 20 && dw(d, 4) == 0x10000002);
    free(d);
    round_trip(r);
    GdipDeleteRegion(r);
    GpRectF rc = { 10, 20, 30, 40 }, rc2 = { 45, 5, 10, 10 };
    EXPECT(GdipCreateRegionRect(&rc, &r), Ok);
    d = region_data(r, &n);
    CHECK(n == 36 && dw(d, 3) == 0 && dw(d, 4) == 0x10000000 && fl(d, 5) == 10 && fl(d, 6) == 20 && fl(d, 7) == 30 && fl(d, 8) == 40);
    /* errors: the size given is reported back when it is too small */
    UINT got = 0xdead;
    EXPECT(GdipGetRegionData(r, d, n - 1, &got), InsufficientBuffer);
    CHECK(got == n - 1);
    EXPECT(GdipGetRegionData(r, d, n - 1, NULL), InsufficientBuffer);
    EXPECT(GdipGetRegionData(r, d, 0, &got), InvalidParameter);
    EXPECT(GdipGetRegionData(r, NULL, n, &got), InvalidParameter);
    EXPECT(GdipGetRegionData(NULL, d, n, &got), InvalidParameter);
    EXPECT(GdipGetRegionDataSize(r, NULL), InvalidParameter);
    EXPECT(GdipGetRegionDataSize(NULL, &got), InvalidParameter);
    EXPECT(GdipGetRegionData(r, d, n + 100, &got), Ok);
    CHECK(got == n);
    free(d);
    /* a combine: its mode, then the left and the right operand */
    EXPECT(GdipCombineRegionRect(r, &rc2, CombineModeUnion), Ok);
    d = region_data(r, &n);
    CHECK(n == 60 && dw(d, 3) == 2 && dw(d, 4) == CombineModeUnion && dw(d, 5) == 0x10000000 && fl(d, 6) == 10 && dw(d, 10) == 0x10000000 && fl(d, 11) == 45);
    free(d);
    round_trip(r);
    /* paths: integer points as INT16 pairs (flag 0x4000), others as REAL */
    GpPath *p = NULL;
    EXPECT(GdipCreatePath(FillModeAlternate, &p), Ok);
    GpPointF tri[3] = { { 0, 0 }, { 40, 0 }, { 0, 40 } };
    EXPECT(GdipAddPathPolygon(p, tri, 3), Ok);
    GpRegion *pr = NULL;
    EXPECT(GdipCreateRegionPath(p, &pr), Ok);
    d = region_data(pr, &n);
    /* the path's version is the region's 0xdbc01002 (Windows 10; 0xdbc01001 only on old versions, Wine gdiplus:region) */
    CHECK(n == 16 + 8 + 28 && dw(d, 4) == 0x10000001 && dw(d, 5) == 28 && dw(d, 6) == 0xdbc01002 && dw(d, 7) == 3 && dw(d, 8) == 0x4000);
    if (n == 52) {
        SHORT xy[6];
        memcpy(xy, d + 36, 12);
        CHECK(xy[0] == 0 && xy[1] == 0 && xy[2] == 40 && xy[3] == 0 && xy[4] == 0 && xy[5] == 40);
        CHECK(d[48] == 0 && d[49] == 1 && d[50] == 0x81 && d[51] == 0);
    }
    free(d);
    round_trip(pr);
    GdipResetPath(p);
    GpPointF trf[3] = { { 0.5f, 0 }, { 40000, 0 }, { 0, 40 } };
    EXPECT(GdipAddPathPolygon(p, trf, 3), Ok);
    GpRegion *pr2 = NULL;
    EXPECT(GdipCreateRegionPath(p, &pr2), Ok);
    d = region_data(pr2, &n);
    CHECK(n == 16 + 8 + 40 && dw(d, 8) == 0 && fl(d, 9) == 0.5f && fl(d, 11) == 40000);
    free(d);
    round_trip(pr2);
    /* every mode, paths and rects mixed */
    EXPECT(GdipCombineRegionRegion(r, pr, CombineModeXor), Ok);
    EXPECT(GdipCombineRegionRect(r, &rc2, CombineModeExclude), Ok);
    GpRectF rc3 = { 5, 5, 50, 20 };
    EXPECT(GdipCombineRegionRect(r, &rc3, CombineModeComplement), Ok);
    EXPECT(GdipCombineRegionRegion(r, pr2, CombineModeIntersect), Ok);
    round_trip(r);
    /* malformed data: InvalidParameter, never a read past the size given */
    d = region_data(r, &n);
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    SIZE_T span = ((n + si.dwPageSize - 1) / si.dwPageSize + 1) * si.dwPageSize;
    BYTE *pg = VirtualAlloc(NULL, span, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    GpRegion *bad = (GpRegion *)0xdeadbeef;
    if (pg) {
        VirtualProtect(pg + span - si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &old);
        BYTE *end = pg + span - si.dwPageSize;
        int wrong = 0;
        for (UINT k = 0; k < n; k++) {   /* every truncation, the data ending right at the guard page */
            memcpy(end - k, d, k);
            if (GdipCreateRegionRgnData(end - k, (INT)k, &bad) != InvalidParameter) wrong++;
        }
        CHECK(wrong == 0 && bad == (GpRegion *)0xdeadbeef);
        memcpy(end - n, d, n);
        GpRegion *ok = NULL;
        EXPECT(GdipCreateRegionRgnData(end - n, (INT)n, &ok), Ok);
        if (ok) GdipDeleteRegion(ok);
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    EXPECT(GdipCreateRegionRgnData(NULL, (INT)n, &bad), InvalidParameter);
    EXPECT(GdipCreateRegionRgnData(d, (INT)n, NULL), InvalidParameter);
    EXPECT(GdipCreateRegionRgnData(d, 0, &bad), InvalidParameter);
    EXPECT(GdipCreateRegionRgnData(d, -1, &bad), InvalidParameter);
    BYTE *m = malloc(n);
    memcpy(m, d, n); m[11] ^= 0x01;   /* the version (0xdac01002) */
    EXPECT(GdipCreateRegionRgnData(m, (INT)n, &bad), InvalidParameter);
    memcpy(m, d, n); m[16] = 9;      /* an unknown node */
    EXPECT(GdipCreateRegionRgnData(m, (INT)n, &bad), InvalidParameter);
    free(m);
    /* a size field below the header's 8 bytes (an otherwise valid EMPTY region follows):
       InvalidParameter, not a read 4 GiB past the data */
    static const BYTE tiny[20] = { 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x10, 0xc0, 0xdb, 0, 0, 0, 0, 0x02, 0, 0, 0x10 };
    EXPECT(GdipCreateRegionRgnData(tiny, 20, &bad), InvalidParameter);
    CHECK(bad == (GpRegion *)0xdeadbeef);
    free(d);
    /* a rect with NaN, a path claiming more points than it has, a relative path */
    BYTE nr[36] = { 0 };
    DWORD hh[5] = { 28, 0, 0xdbc01002, 0, 0x10000000 };
    REAL nv[4] = { NAN, 0, 1, 1 };
    memcpy(nr, hh, 20); memcpy(nr + 20, nv, 16);
    EXPECT(GdipCreateRegionRgnData(nr, 36, &bad), InvalidParameter);
    BYTE np[44] = { 0 };
    DWORD ph[8] = { 36, 0, 0xdbc01002, 0, 0x10000001, 20, 0xdbc01001, 0x10000000 };
    memcpy(np, ph, 32);
    EXPECT(GdipCreateRegionRgnData(np, 44, &bad), InvalidParameter);
    ph[7] = 1; ph[5] = 20;
    DWORD fl8 = 0x0800;
    memcpy(np, ph, 32); memcpy(np + 32, &fl8, 4);
    EXPECT(GdipCreateRegionRgnData(np, 44, &bad), InvalidParameter);
    CHECK(bad == (GpRegion *)0xdeadbeef);
    /* the data's own size wins over a larger buffer */
    d = region_data(pr, &n);
    BYTE *big = calloc(1, n + 64);
    memcpy(big, d, n);
    GpRegion *ok = NULL;
    EXPECT(GdipCreateRegionRgnData(big, (INT)n + 64, &ok), Ok);
    if (ok) GdipDeleteRegion(ok);
    free(big); free(d);
    /* a deep chain built by the API: written and read back without recursion */
    run_bounded(deep_rgn_data, NULL, 256 * 1024, 30000);
    run_bounded(deep_rgn_data, (void *)1, 256 * 1024, 30000);
    /* two regions absorbing each other: a shared tree that expands exponentially is refused, quickly */
    GpRegion *a = NULL, *b = NULL;
    GpRectF ra = { 0, 0, 10, 10 }, rb = { 5, 5, 10, 10 };
    GdipCreateRegionRect(&ra, &a);
    GdipCreateRegionRect(&rb, &b);
    for (int i = 0; i < 60; i++) { GdipCombineRegionRegion(a, b, CombineModeUnion); GdipCombineRegionRegion(b, a, CombineModeUnion); }
    DWORD t0 = GetTickCount();
    EXPECT(GdipGetRegionDataSize(a, &n), OutOfMemory);
    if (GetTickCount() - t0 > 5000) { printf("FAIL: GetRegionDataSize of a shared tree took %lu ms\n", GetTickCount() - t0); fails++; }
    GdipDeleteRegion(a);
    GdipDeleteRegion(b);
    GdipDeletePath(p);
    GdipDeleteRegion(pr);
    GdipDeleteRegion(pr2);
    GdipDeleteRegion(r);
}

static void test_bounded(void)
{
    run_bounded(huge_arcs, NULL, 0, 20000);
    run_bounded(deep_region, NULL, 256 * 1024, 30000);   /* a small stack: the tree walks must not recurse per level */
    run_bounded(mixed_chain, NULL, 256 * 1024, 30000);
    run_bounded(mixed_chain, (void *)1, 256 * 1024, 30000);
    run_bounded(self_combine, NULL, 0, 10000);
    SIZE_T grow = run_bounded(micro_dashes, NULL, 0, 30000);
    if (grow > 200u << 20) { printf("FAIL: microscopic dashes grew the working set by %lu MB\n", (unsigned long)(grow >> 20)); fails++; }
    grow = run_bounded(wild_beziers, NULL, 0, 20000);
    if (grow > 200u << 20) { printf("FAIL: wild Beziers grew the working set by %lu MB\n", (unsigned long)(grow >> 20)); fails++; }
    run_bounded(rotated_plane, NULL, 0, 30000);
}


static void test_parser_and_bounds_safety(void)
{
    /* C1: TrueType/OpenType 32-bit offset wraparound in GdipPrivateAddMemoryFont */
    GpFontCollection *fc = NULL;
    EXPECT(GdipNewPrivateFontCollection(&fc), Ok);
    if (fc) {
        /* TTC with face offset 0xFFFFFFFC (wraps off + 12 on i386) */
        BYTE ttc1[16] = { 't','t','c','f', 0,1,0,0, 0,0,0,1, 0xFF,0xFF,0xFF,0xFC };
        EXPECT(GdipPrivateAddMemoryFont(fc, ttc1, sizeof ttc1), FileNotFound);
        /* TTC with huge face count 0x40000001 (wraps 4 * i on i386) */
        BYTE ttc2[16] = { 't','t','c','f', 0,1,0,0, 0x40,0,0,1, 0,0,0,0 };
        EXPECT(GdipPrivateAddMemoryFont(fc, ttc2, sizeof ttc2), FileNotFound);
        /* OTF with name table no = 0xFFFFFFFC, nl = 8 (wraps no + 6 / no + nl on i386) */
        BYTE ttf1[32] = { 0,1,0,0, 0,1, 0,0,0,0,0,0,
                          'n','a','m','e', 0,0,0,0, 0xFF,0xFF,0xFF,0xFC, 0,0,0,8, 0,0,0,0 };
        EXPECT(GdipPrivateAddMemoryFont(fc, ttf1, sizeof ttf1), FileNotFound);
        /* OTF with name table nl = 4 (< 6) */
        BYTE ttf2[36] = { 0,1,0,0, 0,1, 0,0,0,0,0,0,
                          'n','a','m','e', 0,0,0,0, 0,0,0,28, 0,0,0,4, 0,0,0,1, 0,0,0,0 };
        EXPECT(GdipPrivateAddMemoryFont(fc, ttf2, sizeof ttf2), FileNotFound);
        /* OTF with name record so + o + len overflowing nl */
        BYTE ttf3[48] = { 0,1,0,0, 0,1, 0,0,0,0,0,0,
                          'n','a','m','e', 0,0,0,0, 0,0,0,28, 0,0,0,20,
                          0,0, 0,1, 0xFF,0xFF,
                          0,3, 0,1, 4,9, 0,1, 0,8, 0xFF,0xFF };
        EXPECT(GdipPrivateAddMemoryFont(fc, ttf3, sizeof ttf3), FileNotFound);
        GdipDeletePrivateFontCollection(&fc);
    }

    /* H9: deep right-leaning region tree in GdipCreateRegionRgnData -> rn_bounds / rn_transform */
    {
        const UINT depth = 6000;
        /* header (16) + depth * (CombineModeUnion (4) + RGNDATA_RECT (20)) + final RGNDATA_RECT (20) */
        UINT sz = 16 + depth * 24 + 20;
        BYTE *blob = (BYTE *)calloc(1, sz);
        CHECK(blob != NULL);
        if (blob) {
            DWORD *p = (DWORD *)blob;
            p[0] = sz - 8;
            p[1] = 0;
            p[2] = 0xdbc01002;
            p[3] = depth * 2;
            DWORD *w = p + 4;
            for (UINT i = 0; i < depth; i++) {
                *w++ = CombineModeUnion;
                *w++ = 0x10000000; /* RGNDATA_RECT */
                float rc[4] = { (float)i, 0.0f, 1.0f, 1.0f };
                memcpy(w, rc, 16); w += 4;
            }
            *w++ = 0x10000000;
            float rc_last[4] = { (float)depth, 0.0f, 1.0f, 1.0f };
            memcpy(w, rc_last, 16);
            GpRegion *r = NULL;
            EXPECT(GdipCreateRegionRgnData(blob, (INT)sz, &r), Ok);
            if (r) {
                GpBitmap *bm = NULL; GpGraphics *g = NULL;
                EXPECT(GdipCreateBitmapFromScan0(16, 16, 0, PixelFormat32bppARGB, NULL, &bm), Ok);
                EXPECT(GdipGetImageGraphicsContext(bm, &g), Ok);
                GpRectF b = { 0 };
                BOOL empty = TRUE;
                EXPECT(GdipGetRegionBounds(r, g, &b), Ok);
                CHECK(b.X == 0.0f && b.Y == 0.0f && b.Width == (float)(depth + 1) && b.Height == 1.0f);
                EXPECT(GdipIsEmptyRegion(r, g, &empty), Ok);
                CHECK(!empty);
                GpMatrix *m = NULL;
                EXPECT(GdipCreateMatrix2(2.0f, 0.0f, 0.0f, 3.0f, 5.0f, 7.0f, &m), Ok);
                EXPECT(GdipTransformRegion(r, m), Ok);
                EXPECT(GdipGetRegionBounds(r, g, &b), Ok);
                CHECK(b.X == 5.0f && b.Y == 7.0f && b.Width == (float)(depth + 1) * 2.0f && b.Height == 3.0f);
                GdipDeleteMatrix(m);
                GdipDeleteGraphics(g);
                GdipDisposeImage(bm);
                GdipDeleteRegion(r);
            }
            free(blob);
        }
    }

    /* M5: GdipMeasureCharacterRanges with -INT_MIN and signed addition overflow */
    {
        typedef GpStatus (WINGDIPAPI *mcr_fn)(GpGraphics *, const WCHAR *, INT, const GpFont *, const GpRectF *, const GpStringFormat *, INT, GpRegion **);
        mcr_fn pMeasureRanges = (mcr_fn)GetProcAddress(GetModuleHandleA("gdiplus.dll"), "GdipMeasureCharacterRanges");
        CHECK(pMeasureRanges != NULL);
        GpBitmap *bm = NULL; GpGraphics *g = NULL;
        GpFontFamily *fam = NULL; GpFont *font = NULL; GpStringFormat *fmt = NULL;
        GpRegion *rgns[1] = { NULL };
        EXPECT(GdipCreateBitmapFromScan0(64, 32, 0, PixelFormat32bppARGB, NULL, &bm), Ok);
        EXPECT(GdipGetImageGraphicsContext(bm, &g), Ok);
        EXPECT(GdipGetGenericFontFamilySansSerif(&fam), Ok);
        EXPECT(GdipCreateFont(fam, 12.0f, FontStyleRegular, UnitPixel, &font), Ok);
        EXPECT(GdipCreateStringFormat(0, 0, &fmt), Ok);
        EXPECT(GdipCreateRegion(&rgns[0]), Ok);
        GpRectF layout = { 0, 0, 64, 32 };
        CharacterRange bad_cases[4] = {
            { 0, INT_MIN },
            { 5, INT_MIN },
            { INT_MAX, 1 },
            { INT_MAX, INT_MAX },
        };
        if (pMeasureRanges) {
            for (int i = 0; i < 4; i++) {
                EXPECT(GdipSetStringFormatMeasurableCharacterRanges(fmt, 1, &bad_cases[i]), Ok);
                EXPECT(pMeasureRanges(g, L"hello", 5, font, &layout, fmt, 1, rgns), InvalidParameter);
            }
            CharacterRange ok_r = { 1, 2 };
            EXPECT(GdipSetStringFormatMeasurableCharacterRanges(fmt, 1, &ok_r), Ok);
            EXPECT(pMeasureRanges(g, L"hello", 5, font, &layout, fmt, 1, rgns), Ok);
        }
        GdipDeleteRegion(rgns[0]);
        GdipDeleteStringFormat(fmt);
        GdipDeleteFont(font);
        GdipDeleteFontFamily(fam);
        GdipDeleteGraphics(g);
        GdipDisposeImage(bm);
    }
}

static void test_perf_b2_text_and_dc(void)
{
    /* Verify GdipDrawString, GdipDrawDriverString, and GdipGetDC/GdipReleaseDC render cleanly
     * onto both offscreen DIB HDCs and GpBitmaps without internal per-call GdiFlush() calls. */
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = -32;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    DWORD *bits = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP dib = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(dc && dib && bits);
    if (!dc || !dib || !bits) { if (dib) DeleteObject(dib); if (dc) DeleteDC(dc); return; }
    HGDIOBJ old = SelectObject(dc, dib);
    memset(bits, 0, 64 * 32 * 4);

    GpGraphics *g = NULL;
    GpFontFamily *fam = NULL;
    GpFont *font = NULL;
    GpSolidFill *br = NULL;
    EXPECT(GdipCreateFromHDC(dc, &g), Ok);
    EXPECT(GdipGetGenericFontFamilySansSerif(&fam), Ok);
    EXPECT(GdipCreateFont(fam, 16.0f, FontStyleRegular, UnitPixel, &font), Ok);
    EXPECT(GdipCreateSolidFill(0xffff0000u, &br), Ok);
    if (g && font && br) {
        RectF layout = { 0, 0, 64, 32 };
        for (int i = 0; i < 8; i++)
            EXPECT(GdipDrawString(g, L"Hi", 2, font, &layout, NULL, (GpBrush *)br), Ok);
        int ink = 0;
        for (int i = 0; i < 64 * 32; i++) if (bits[i]) ink++;
        CHECK(ink > 10);

        /* GdipDrawDriverString (CmapLookup | RealizedAdvance) */
        typedef GpStatus (WINGDIPAPI *dds_fn)(GpGraphics *, const WORD *, INT, const GpFont *, const GpBrush *, const GpPointF *, INT, const GpMatrix *);
        dds_fn pDrawDriverString = (dds_fn)GetProcAddress(GetModuleHandleA("gdiplus.dll"), "GdipDrawDriverString");
        if (pDrawDriverString) {
            memset(bits, 0, 64 * 32 * 4);
            WORD txt[3] = { 'A', 'B', 0 };
            GpPointF pos = { 4.0f, 22.0f };
            EXPECT(pDrawDriverString(g, txt, 2, font, (GpBrush *)br, &pos, 1 | 4, NULL), Ok);
            ink = 0;
            for (int i = 0; i < 64 * 32; i++) if (bits[i]) ink++;
            CHECK(ink > 10);
        }
        EXPECT(GdipFlush(g, FlushIntentionFlush), Ok);
    }
    if (br) GdipDeleteBrush((GpBrush *)br);
    if (font) GdipDeleteFont(font);
    if (fam) GdipDeleteFontFamily(fam);
    if (g) GdipDeleteGraphics(g);
    SelectObject(dc, old);
    DeleteObject(dib);
    DeleteDC(dc);

    /* GdipGetDC / GdipReleaseDC on a GpBitmap writes back GDI pixels cleanly */
    GpBitmap *bm = new_bitmap(16, 16, PixelFormat32bppARGB);
    GpGraphics *bg = NULL;
    if (bm && GdipGetImageGraphicsContext((GpImage *)bm, &bg) == Ok) {
        EXPECT(GdipGraphicsClear(bg, 0), Ok);
        HDC bdc = NULL;
        EXPECT(GdipGetDC(bg, &bdc), Ok);
        if (bdc) {
            RECT rc = { 3, 3, 7, 7 };
            HBRUSH hb = CreateSolidBrush(RGB(0, 255, 0));
            FillRect(bdc, &rc, hb);
            DeleteObject(hb);
            EXPECT(GdipReleaseDC(bg, bdc), Ok);
            CHECK(pixel(bm, 4, 4) == 0xff00ff00u && pixel(bm, 0, 0) == 0);
        }
        GdipDeleteGraphics(bg);
    }
    if (bm) GdipDisposeImage((GpImage *)bm);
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
    /* every constructor before GdiplusStartup and after the last GdiplusShutdown: GdiplusNotInitialized */
    GpSolidFill *pre = NULL;
    GpPath *pre_path = NULL;
    EXPECT(GdipCreateSolidFill(0xFF000000, &pre), GdiplusNotInitialized);
    EXPECT(GdipCreatePath(FillModeAlternate, &pre_path), GdiplusNotInitialized);
    CHECK(!pre && !pre_path);
    GpFontFamily *pre_ff = NULL;
    GpStringFormat *pre_sf = NULL;
    GpMetafile *pre_mf = NULL;
    HDC pre_dc = CreateCompatibleDC(NULL);
    EXPECT(GdipGetGenericFontFamilySansSerif(&pre_ff), GdiplusNotInitialized);
    EXPECT(GdipGetGenericFontFamilyMonospace(&pre_ff), GdiplusNotInitialized);
    EXPECT(GdipStringFormatGetGenericDefault(&pre_sf), GdiplusNotInitialized);
    EXPECT(GdipStringFormatGetGenericTypographic(&pre_sf), GdiplusNotInitialized);
    EXPECT(GdipRecordMetafile(pre_dc, EmfTypeEmfPlusDual, NULL, MetafileFrameUnitGdi, NULL, &pre_mf), GdiplusNotInitialized);
    CHECK(!pre_ff && !pre_sf && !pre_mf);
    DeleteDC(pre_dc);
    if (GdiplusStartup(&tok, &in, NULL) != Ok) { printf("FAIL: GdiplusStartup\n"); return 1; }
    test_startup();
    test_unimplemented();
    test_decode_png();
    test_decode_bmp_files(dir);
    test_scan0();
    test_lockbits();
    test_draw_dib();
    test_dib_alpha();
    test_fill_bitmap();
    test_text();
    test_codecs();
    test_save(dir);
    test_gdi_interop();
    test_matrix();
    test_stream_stat();
    test_frame_busy();
    test_gif_restore_previous();
    test_icon_mask();
    test_text_extremes();
    test_long_polyline();
    test_threads();
    test_graphics_busy();
    test_lock_user_stride();
    test_path_build();
    test_path_ops();
    test_path_draw();
    test_dash();
    test_caps_joins();
    test_path_iter();
    test_hatch();
    test_texture();
    test_texture_sampling();
    test_regions();
    test_clip();
    test_bounded();
    test_region_data();
    test_parser_and_bounds_safety();
    test_perf_b2_text_and_dc();
    GdiplusShutdown(tok);
    RemoveDirectoryW(dir);
    if (!fails) printf("GDIPLUS OK\n");
    return fails != 0;
}
