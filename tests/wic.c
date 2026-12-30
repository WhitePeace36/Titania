/* Windows Imaging Component (windowscodecs.dll): factory, streams, palettes, bitmaps and locks,
 * format converter exactness, scaler/clipper/flip-rotator, PNG/BMP/JPEG encode-decode round trips,
 * GIF/ICO/TIFF/DDS decoding from fixtures built here, metadata queries, component infos and the
 * error HRESULTs. Uses the SDK headers. `wic.exe bench [n]` times decoding a large PNG/JPEG. */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <wincodec.h>
#include <initguid.h>   /* wincodecsdk.h GUIDs are not in libuuid */
#include <wincodecsdk.h>
#include "strict_stream.h"

static int fails, jpeg_ok;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKHR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

static IWICImagingFactory *fac;

/* ---- helpers ---- */
static IStream *mem_stream(void) { IStream *s = NULL; CreateStreamOnHGlobal(NULL, TRUE, &s); return s; }
static IStream *stream_of(const void *data, size_t n)
{
    IStream *s = mem_stream(); ULONG w; LARGE_INTEGER z = { 0 };
    IStream_Write(s, data, (ULONG)n, &w); IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    return s;
}
static BYTE *stream_bytes(IStream *s, size_t *n)
{
    STATSTG st; LARGE_INTEGER z = { 0 }; ULONG got;
    IStream_Stat(s, &st, STATFLAG_NONAME);
    BYTE *b = malloc((size_t)st.cbSize.QuadPart + 1);
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    IStream_Read(s, b, (ULONG)st.cbSize.QuadPart, &got);
    *n = got;
    return b;
}
static IWICBitmap *bitmap_of(UINT w, UINT h, REFGUID fmt, UINT stride, const void *px)
{
    IWICBitmap *b = NULL;
    HRESULT hr = IWICImagingFactory_CreateBitmapFromMemory(fac, w, h, fmt, stride, stride * h, (BYTE *)px, &b);
    if (hr != S_OK) printf("CreateBitmapFromMemory: 0x%08lx\n", (unsigned long)hr);
    return b;
}
/* converts a w x h source of `sf` to `df` and returns the first `n` bytes of the result */
static HRESULT convert(REFGUID sf, const void *src, UINT w, UINT h, UINT sstride, REFGUID df, void *out, UINT ostride, IWICPalette *pal)
{
    IWICBitmap *b = bitmap_of(w, h, sf, sstride, src);
    if (!b) return E_FAIL;
    if (pal) IWICBitmap_SetPalette(b, pal);
    IWICFormatConverter *c;
    IWICImagingFactory_CreateFormatConverter(fac, &c);
    HRESULT hr = IWICFormatConverter_Initialize(c, (IWICBitmapSource *)b, df, WICBitmapDitherTypeNone, pal, 0.0, WICBitmapPaletteTypeCustom);
    if (hr == S_OK) hr = IWICFormatConverter_CopyPixels(c, NULL, ostride, ostride * h, out);
    IWICFormatConverter_Release(c);
    IWICBitmap_Release(b);
    return hr;
}
/* every small file a test decodes, kept for test_truncated (each prefix and each corrupted byte of it decoded) */
static struct { BYTE *p; size_t n; } kept[96];
static unsigned nkept;
static IWICBitmapDecoder *decode_bytes(const void *data, size_t n, HRESULT *phr)
{
    if (n && n <= 2048 && nkept < sizeof kept / sizeof kept[0]) {
        unsigned i;
        for (i = 0; i < nkept && (kept[i].n != n || memcmp(kept[i].p, data, n)); i++) ;
        if (i == nkept && (kept[nkept].p = malloc(n))) { memcpy(kept[nkept].p, data, n); kept[nkept++].n = n; }
    }
    IStream *s = stream_of(data, n);
    IWICBitmapDecoder *d = NULL;
    HRESULT hr = IWICImagingFactory_CreateDecoderFromStream(fac, s, NULL, WICDecodeMetadataCacheOnLoad, &d);
    IStream_Release(s);
    if (phr) *phr = hr;
    return d;
}
/* encodes a source with an encoder; returns the bytes */
static BYTE *encode(REFGUID container, IWICBitmapSource *src, REFGUID want_fmt, const char *opt, float optval, size_t *n,
                    const WCHAR *meta_name, const char *meta_val, double dpi)
{
    IWICBitmapEncoder *e = NULL; IWICBitmapFrameEncode *f = NULL; IPropertyBag2 *bag = NULL;
    IStream *s = mem_stream();
    HRESULT hr = IWICImagingFactory_CreateEncoder(fac, container, NULL, &e);
    if (hr != S_OK) { printf("CreateEncoder 0x%08lx\n", (unsigned long)hr); fails++; return NULL; }
    CHECKHR(IWICBitmapEncoder_Initialize(e, s, WICBitmapEncoderNoCache), S_OK);
    CHECKHR(IWICBitmapEncoder_CreateNewFrame(e, &f, &bag), S_OK);
    if (opt) {
        PROPBAG2 pb = { 0 }; VARIANT v; WCHAR name[64];
        MultiByteToWideChar(CP_ACP, 0, opt, -1, name, 64);
        pb.pstrName = name;
        VariantInit(&v);
        if (!strcmp(opt, "ImageQuality")) { V_VT(&v) = VT_R4; V_R4(&v) = optval; }
        else if (!strcmp(opt, "FilterOption")) { V_VT(&v) = VT_UI1; V_UI1(&v) = (BYTE)optval; }
        else { V_VT(&v) = VT_BOOL; V_BOOL(&v) = optval ? VARIANT_TRUE : VARIANT_FALSE; }
        CHECKHR(IPropertyBag2_Write(bag, 1, &pb, &v), S_OK);
    }
    CHECKHR(IWICBitmapFrameEncode_Initialize(f, bag), S_OK);
    if (dpi) CHECKHR(IWICBitmapFrameEncode_SetResolution(f, dpi, dpi), S_OK);
    GUID g = *want_fmt;
    CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(f, &g), S_OK);
    if (meta_name) {
        IWICMetadataQueryWriter *qw = NULL;
        CHECKHR(IWICBitmapFrameEncode_GetMetadataQueryWriter(f, &qw), S_OK);
        if (qw) {
            PROPVARIANT pv; PropVariantInit(&pv); pv.vt = VT_LPSTR; pv.pszVal = (char *)meta_val;
            CHECKHR(IWICMetadataQueryWriter_SetMetadataByName(qw, meta_name, &pv), S_OK);
            IWICMetadataQueryWriter_Release(qw);
        }
    }
    CHECKHR(IWICBitmapFrameEncode_WriteSource(f, src, NULL), S_OK);
    CHECKHR(IWICBitmapFrameEncode_Commit(f), S_OK);
    CHECKHR(IWICBitmapEncoder_Commit(e), S_OK);
    IWICBitmapFrameEncode_Release(f); IPropertyBag2_Release(bag); IWICBitmapEncoder_Release(e);
    BYTE *b = stream_bytes(s, n);
    IStream_Release(s);
    return b;
}
static void frame_pixels(IWICBitmapDecoder *d, UINT i, GUID *fmt, UINT *w, UINT *h, BYTE *buf, UINT stride, UINT size)
{
    IWICBitmapFrameDecode *fr = NULL;
    CHECKHR(IWICBitmapDecoder_GetFrame(d, i, &fr), S_OK);
    if (!fr) return;
    IWICBitmapFrameDecode_GetPixelFormat(fr, fmt);
    IWICBitmapFrameDecode_GetSize(fr, w, h);
    if (buf) CHECKHR(IWICBitmapFrameDecode_CopyPixels(fr, NULL, stride, size, buf), S_OK);
    IWICBitmapFrameDecode_Release(fr);
}

/* ---- factory ---- */
static void test_factory(void)
{
    IWICImagingFactory2 *f2 = NULL;
    CHECKHR(CoCreateInstance(&CLSID_WICImagingFactory2, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory2, (void **)&f2), S_OK);
    if (f2) IWICImagingFactory2_Release(f2);
    IWICImagingFactory *f1 = NULL;
    CHECKHR(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&f1), S_OK);
    if (f1) IWICImagingFactory_Release(f1);
    HMODULE m = LoadLibraryA("windowscodecs.dll");
    CHECK(m != NULL);
    HRESULT (WINAPI *proxy)(UINT, IWICImagingFactory **) = (void *)GetProcAddress(m, "WICCreateImagingFactory_Proxy");
    CHECK(proxy != NULL);
    if (proxy) { CHECKHR(proxy(WINCODEC_SDK_VERSION, NULL), E_INVALIDARG); CHECKHR(proxy(WINCODEC_SDK_VERSION, &fac), S_OK); }
    /* the MIDL proxy exports call through the vtable */
    HRESULT (WINAPI *getsize)(IWICBitmapSource *, UINT *, UINT *) = (void *)GetProcAddress(m, "IWICBitmapSource_GetSize_Proxy");
    CHECK(getsize != NULL);
    if (getsize && fac) {
        IWICBitmap *b = NULL; UINT w = 0, h = 0;
        IWICImagingFactory_CreateBitmap(fac, 7, 5, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &b);
        CHECKHR(getsize((IWICBitmapSource *)b, &w, &h), S_OK);
        CHECK(w == 7 && h == 5);
        IWICBitmap_Release(b);
    }
    /* DllGetClassObject */
    HRESULT (WINAPI *gco)(REFCLSID, REFIID, void **) = (void *)GetProcAddress(m, "DllGetClassObject");
    IClassFactory *cf = NULL;
    CHECK(gco && gco(&CLSID_WICImagingFactory, &IID_IClassFactory, (void **)&cf) == S_OK && cf);
    if (cf) IClassFactory_Release(cf);
}

/* ---- streams ---- */
static void test_stream(void)
{
    IWICStream *s = NULL; BYTE buf[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }, rd[32]; ULONG n;
    LARGE_INTEGER li; ULARGE_INTEGER pos;
    CHECKHR(IWICImagingFactory_CreateStream(fac, &s), S_OK);
    CHECKHR(IWICStream_Read(s, rd, 4, &n), WINCODEC_ERR_NOTINITIALIZED);
    CHECKHR(IWICStream_InitializeFromMemory(s, NULL, 4), E_INVALIDARG);
    CHECKHR(IWICStream_InitializeFromMemory(s, buf, sizeof buf), S_OK);
    CHECKHR(IWICStream_InitializeFromMemory(s, buf, sizeof buf), WINCODEC_ERR_WRONGSTATE);
    CHECKHR(IWICStream_Read(s, rd, 32, &n), S_OK);
    CHECK(n == 16 && rd[15] == 16);
    li.QuadPart = 17;
    CHECKHR(IWICStream_Seek(s, li, STREAM_SEEK_SET, &pos), E_INVALIDARG);
    li.QuadPart = -2;
    CHECKHR(IWICStream_Seek(s, li, STREAM_SEEK_END, &pos), S_OK);
    CHECK(pos.QuadPart == 14);
    CHECKHR(IWICStream_Write(s, rd, 4, &n), STG_E_MEDIUMFULL);
    CHECKHR(IWICStream_Write(s, "ab", 2, &n), S_OK);
    CHECK(buf[14] == 'a' && buf[15] == 'b');
    STATSTG st;
    CHECKHR(IWICStream_Stat(s, &st, STATFLAG_NONAME), S_OK);
    CHECK(st.cbSize.QuadPart == 16);
    IWICStream_Release(s);
    /* a region of another stream */
    IStream *base = stream_of("0123456789", 10);
    IWICImagingFactory_CreateStream(fac, &s);
    ULARGE_INTEGER off = { .QuadPart = 3 }, max = { .QuadPart = 4 };
    CHECKHR(IWICStream_InitializeFromIStreamRegion(s, base, off, max), S_OK);
    memset(rd, 0, sizeof rd);
    CHECKHR(IWICStream_Read(s, rd, 10, &n), S_OK);
    CHECK(n == 4 && !memcmp(rd, "3456", 4));
    IWICStream_Release(s); IStream_Release(base);
    /* files */
    IWICImagingFactory_CreateStream(fac, &s);
    CHECKHR(IWICStream_InitializeFromFilename(s, L"C:\\no\\such\\titania.png", GENERIC_READ), HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND));
    IWICStream_Release(s);
    IWICImagingFactory_CreateStream(fac, &s);
    CHECKHR(IWICStream_InitializeFromFilename(s, L"titania_wic_missing.png", GENERIC_READ), HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    IWICStream_Release(s);
    IWICImagingFactory_CreateStream(fac, &s);
    CHECKHR(IWICStream_InitializeFromFilename(s, L"titania_wic_stream.bin", GENERIC_WRITE), S_OK);
    CHECKHR(IWICStream_Write(s, "hello", 5, &n), S_OK);
    IWICStream_Release(s);
    IWICImagingFactory_CreateStream(fac, &s);
    CHECKHR(IWICStream_InitializeFromFilename(s, L"titania_wic_stream.bin", GENERIC_READ), S_OK);
    memset(rd, 0, sizeof rd);
    CHECKHR(IWICStream_Read(s, rd, 10, &n), S_OK);
    CHECK(n == 5 && !memcmp(rd, "hello", 5));
    IWICStream_Release(s);
    DeleteFileA("titania_wic_stream.bin");
}

/* ---- palettes ---- */
static void test_palette(void)
{
    IWICPalette *p = NULL; UINT n = 0; WICColor c[260]; BOOL b; WICBitmapPaletteType t;
    CHECKHR(IWICImagingFactory_CreatePalette(fac, &p), S_OK);
    CHECKHR(IWICPalette_GetColorCount(p, &n), S_OK);
    CHECK(n == 0);
    CHECKHR(IWICPalette_InitializePredefined(p, WICBitmapPaletteTypeCustom, FALSE), E_INVALIDARG);
    CHECKHR(IWICPalette_InitializePredefined(p, WICBitmapPaletteTypeMedianCut, FALSE), E_INVALIDARG);
    CHECKHR(IWICPalette_InitializePredefined(p, WICBitmapPaletteTypeFixedBW, FALSE), S_OK);
    CHECKHR(IWICPalette_GetColors(p, 260, c, &n), S_OK);
    CHECK(n == 2 && c[0] == 0xff000000 && c[1] == 0xffffffff);
    CHECKHR(IWICPalette_GetColors(p, 1, c, &n), S_OK);
    CHECK(n == 1 && c[0] == 0xff000000);
    CHECKHR(IWICPalette_IsBlackWhite(p, &b), S_OK); CHECK(b);
    CHECKHR(IWICPalette_IsGrayscale(p, &b), S_OK); CHECK(b);
    CHECKHR(IWICPalette_GetType(p, &t), S_OK); CHECK(t == WICBitmapPaletteTypeFixedBW);
    static const struct { WICBitmapPaletteType t; UINT n, nt; BOOL has_t; } sizes[] = {
        { WICBitmapPaletteTypeFixedHalftone8, 16, 17, TRUE }, { WICBitmapPaletteTypeFixedHalftone27, 28, 29, TRUE }, { WICBitmapPaletteTypeFixedHalftone64, 72, 73, TRUE },
        { WICBitmapPaletteTypeFixedHalftone125, 126, 127, TRUE }, { WICBitmapPaletteTypeFixedHalftone216, 224, 225, TRUE },
        { WICBitmapPaletteTypeFixedHalftone252, 252, 253, TRUE }, { WICBitmapPaletteTypeFixedHalftone256, 256, 256, TRUE },
        { WICBitmapPaletteTypeFixedGray4, 4, 4, FALSE }, { WICBitmapPaletteTypeFixedGray16, 16, 16, FALSE }, { WICBitmapPaletteTypeFixedGray256, 256, 256, FALSE } };
    for (int i = 0; i < 10; i++) {
        CHECKHR(IWICPalette_InitializePredefined(p, sizes[i].t, FALSE), S_OK);
        IWICPalette_GetColorCount(p, &n); CHECK(n == sizes[i].n);
        CHECKHR(IWICPalette_HasAlpha(p, &b), S_OK); CHECK(!b);
        CHECKHR(IWICPalette_InitializePredefined(p, sizes[i].t, TRUE), S_OK);
        IWICPalette_GetColorCount(p, &n); CHECK(n == sizes[i].nt);
        IWICPalette_GetColors(p, 260, c, &n);
        if (sizes[i].has_t) {
            CHECK(c[n - 1] == 0);
            CHECKHR(IWICPalette_HasAlpha(p, &b), S_OK); CHECK(b);
        } else {
            CHECK(c[n - 1] == 0xffffffff);
            CHECKHR(IWICPalette_HasAlpha(p, &b), S_OK); CHECK(!b);
        }
    }
    IWICPalette_InitializePredefined(p, WICBitmapPaletteTypeFixedGray16, FALSE);
    IWICPalette_GetColors(p, 260, c, &n);
    CHECK(c[1] == 0xff111111 && c[15] == 0xffffffff);
    IWICPalette_InitializePredefined(p, WICBitmapPaletteTypeFixedHalftone27, FALSE);
    IWICPalette_GetColors(p, 260, c, &n);
    CHECK(c[1] == 0xff000080 && c[3] == 0xff008000 && c[9] == 0xff800000);   /* blue varies fastest */
    WICColor cust[3] = { 0xff102030, 0x80405060, 0xff708090 };
    CHECKHR(IWICPalette_InitializeCustom(p, NULL, 3), E_INVALIDARG);
    CHECKHR(IWICPalette_InitializeCustom(p, cust, 3), S_OK);
    IWICPalette_GetType(p, &t); CHECK(t == WICBitmapPaletteTypeCustom);
    IWICPalette_HasAlpha(p, &b); CHECK(b);
    IWICPalette_IsGrayscale(p, &b); CHECK(!b);
    /* median cut from a bitmap */
    BYTE px[4 * 4] = { 0, 0, 255, 255, 0, 0, 255, 255, 255, 0, 0, 255, 255, 0, 0, 255 };
    IWICBitmap *bm = bitmap_of(4, 1, &GUID_WICPixelFormat32bppBGRA, 16, px);
    CHECKHR(IWICPalette_InitializeFromBitmap(p, (IWICBitmapSource *)bm, 1, FALSE), E_INVALIDARG);
    CHECKHR(IWICPalette_InitializeFromBitmap(p, (IWICBitmapSource *)bm, 2, FALSE), S_OK);
    IWICPalette_GetColors(p, 260, c, &n);
    CHECK(n == 2 && ((c[0] == 0xffff0000 && c[1] == 0xff0000ff) || (c[1] == 0xffff0000 && c[0] == 0xff0000ff)));
    IWICBitmap_Release(bm);
    IWICPalette_Release(p);
}

/* ---- bitmaps and locks ---- */
static void test_bitmap(void)
{
    IWICBitmap *b = NULL; IWICBitmapLock *l1 = NULL, *l2 = NULL; UINT stride, size, w, h; BYTE *data; GUID g;
    CHECKHR(IWICImagingFactory_CreateBitmap(fac, 3, 2, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &b), S_OK);
    CHECKHR(IWICImagingFactory_CreateBitmap(fac, 0, 2, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, (IWICBitmap **)&l1 /* unused */), E_INVALIDARG);
    CHECKHR(IWICImagingFactory_CreateBitmap(fac, 3, 2, &GUID_WICPixelFormatDontCare, WICBitmapCacheOnLoad, (IWICBitmap **)&l1), WINCODEC_ERR_COMPONENTNOTFOUND);
    l1 = NULL;
    WICRect all = { 0, 0, 3, 2 }, bad = { 1, 1, 3, 2 };
    CHECKHR(IWICBitmap_Lock(b, &bad, WICBitmapLockRead, &l1), E_INVALIDARG);
    CHECKHR(IWICBitmap_Lock(b, &all, 0, &l1), E_INVALIDARG);
    CHECKHR(IWICBitmap_Lock(b, NULL, WICBitmapLockWrite, &l1), S_OK);
    CHECKHR(IWICBitmap_Lock(b, NULL, WICBitmapLockRead, &l2), WINCODEC_ERR_ALREADYLOCKED);
    CHECKHR(IWICBitmapLock_GetStride(l1, &stride), S_OK);
    CHECK(stride == 12);
    CHECKHR(IWICBitmapLock_GetDataPointer(l1, &size, &data), S_OK);
    CHECK(size == 24);
    for (int i = 0; i < 24; i++) data[i] = (BYTE)i;
    CHECKHR(IWICBitmapLock_GetPixelFormat(l1, &g), S_OK);
    CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat32bppBGRA));
    IWICBitmapLock_Release(l1);
    /* two read locks at once, a sub-rectangle */
    WICRect sub = { 1, 1, 2, 1 };
    CHECKHR(IWICBitmap_Lock(b, &sub, WICBitmapLockRead, &l1), S_OK);
    CHECKHR(IWICBitmap_Lock(b, NULL, WICBitmapLockRead, &l2), S_OK);
    IWICBitmapLock_GetDataPointer(l1, &size, &data);
    CHECK(size == 8 && data[0] == 16);
    IWICBitmapLock_GetSize(l1, &w, &h); CHECK(w == 2 && h == 1);
    IWICBitmapLock_Release(l1); IWICBitmapLock_Release(l2);
    BYTE out[24];
    CHECKHR(IWICBitmap_CopyPixels(b, &sub, 8, 8, out), S_OK);
    CHECK(out[0] == 16 && out[7] == 23);
    CHECKHR(IWICBitmap_CopyPixels(b, &bad, 12, 24, out), E_INVALIDARG);
    CHECKHR(IWICBitmap_CopyPixels(b, NULL, 11, 24, out), E_INVALIDARG);
    CHECKHR(IWICBitmap_CopyPixels(b, NULL, 12, 23, out), WINCODEC_ERR_INSUFFICIENTBUFFER);
    CHECKHR(IWICBitmap_CopyPixels(b, NULL, 12, 24, NULL), E_INVALIDARG);
    IWICPalette *p; IWICImagingFactory_CreatePalette(fac, &p);
    CHECKHR(IWICBitmap_CopyPalette(b, p), WINCODEC_ERR_PALETTEUNAVAILABLE);
    double dx, dy;
    CHECKHR(IWICBitmap_SetResolution(b, 72.0, 150.0), S_OK);
    CHECKHR(IWICBitmap_GetResolution(b, &dx, &dy), S_OK);
    CHECK(dx == 72.0 && dy == 150.0);
    /* from memory */
    BYTE src[2 * 3] = { 1, 2, 3, 4, 5, 6 }; IWICBitmap *m = NULL;
    CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, 2, 1, &GUID_WICPixelFormat24bppBGR, 5, 6, src, &m), E_INVALIDARG);
    CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, 2, 1, &GUID_WICPixelFormat24bppBGR, 6, 5, src, &m), WINCODEC_ERR_INSUFFICIENTBUFFER);
    CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, 2, 1, &GUID_WICPixelFormat24bppBGR, 6, 6, src, &m), S_OK);
    if (m) { CHECKHR(IWICBitmap_CopyPixels(m, NULL, 6, 6, out), S_OK); CHECK(!memcmp(out, src, 6)); IWICBitmap_Release(m); }
    /* sub-byte CopyPixels at an unaligned X */
    BYTE bits[1] = { 0xb5 };   /* 1011 0101 */
    m = bitmap_of(8, 1, &GUID_WICPixelFormatBlackWhite, 1, bits);
    WICRect r3 = { 3, 0, 4, 1 };
    out[0] = 0;
    CHECKHR(IWICBitmap_CopyPixels(m, &r3, 1, 1, out), S_OK);
    CHECK((out[0] & 0xf0) == 0xa0);   /* pixels 3..6: 1 0 1 0 */
    IWICBitmap_Release(m);
    /* from source / rect, keeping the palette */
    WICColor cols[2] = { 0xff000000, 0xffff0000 };
    IWICPalette_InitializeCustom(p, cols, 2);
    BYTE idx[4] = { 0, 1, 1, 0 };
    m = bitmap_of(4, 1, &GUID_WICPixelFormat8bppIndexed, 4, idx);
    IWICBitmap_SetPalette(m, p);
    IWICBitmap *c2 = NULL;
    CHECKHR(IWICImagingFactory_CreateBitmapFromSourceRect(fac, (IWICBitmapSource *)m, 1, 0, 10, 1, &c2), S_OK);
    if (c2) {
        IWICBitmap_GetSize(c2, &w, &h); CHECK(w == 3 && h == 1);
        IWICPalette *p2; UINT n; WICColor got[4];
        IWICImagingFactory_CreatePalette(fac, &p2);
        CHECKHR(IWICBitmap_CopyPalette(c2, p2), S_OK);
        IWICPalette_GetColors(p2, 4, got, &n); CHECK(n == 2 && got[1] == 0xffff0000);
        IWICPalette_Release(p2); IWICBitmap_Release(c2);
    }
    CHECKHR(IWICImagingFactory_CreateBitmapFromSourceRect(fac, (IWICBitmapSource *)m, 4, 0, 1, 1, &c2), E_INVALIDARG);
    IWICBitmap_Release(m);
    IWICPalette_Release(p);
    IWICBitmap_Release(b);
}

/* ---- GDI interop ---- */
static void test_gdi(void)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 2, -2, 1, 32, BI_RGB } };
    BYTE *bits = NULL;
    HBITMAP hbm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(hbm && bits);
    if (!hbm) return;
    DWORD px[4] = { 0x80102030, 0xff405060, 0x00000000, 0xffffffff };
    memcpy(bits, px, 16);
    IWICBitmap *b = NULL; GUID g; UINT w, h; DWORD out[4];
    CHECKHR(IWICImagingFactory_CreateBitmapFromHBITMAP(fac, NULL, NULL, WICBitmapUseAlpha, &b), WINCODEC_ERR_WIN32ERROR);
    CHECKHR(IWICImagingFactory_CreateBitmapFromHBITMAP(fac, hbm, NULL, WICBitmapUseAlpha, &b), S_OK);
    if (b) {
        IWICBitmap_GetPixelFormat(b, &g); CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat32bppBGRA));
        IWICBitmap_GetSize(b, &w, &h); CHECK(w == 2 && h == 2);
        CHECKHR(IWICBitmap_CopyPixels(b, NULL, 8, 16, (BYTE *)out), S_OK);
        CHECK(out[0] == 0x80102030 && out[3] == 0xffffffff);
        IWICBitmap_Release(b);
    }
    CHECKHR(IWICImagingFactory_CreateBitmapFromHBITMAP(fac, hbm, NULL, WICBitmapIgnoreAlpha, &b), S_OK);
    if (b) { IWICBitmap_GetPixelFormat(b, &g); CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat32bppBGR)); IWICBitmap_Release(b); }
    /* an icon from a colour bitmap with alpha */
    ICONINFO ii = { TRUE, 0, 0, CreateBitmap(2, 2, 1, 1, NULL), hbm };
    HICON icon = CreateIconIndirect(&ii);
    CHECK(icon != NULL);
    if (icon) {
        CHECKHR(IWICImagingFactory_CreateBitmapFromHICON(fac, icon, &b), S_OK);
        if (b) {
            IWICBitmap_GetPixelFormat(b, &g); CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat32bppBGRA));
            CHECKHR(IWICBitmap_CopyPixels(b, NULL, 8, 16, (BYTE *)out), S_OK);
            CHECK(out[0] == 0x80102030 && out[1] == 0xff405060);
            IWICBitmap_Release(b);
        }
        DestroyIcon(icon);
    }
    CHECKHR(IWICImagingFactory_CreateBitmapFromHICON(fac, NULL, &b), HRESULT_FROM_WIN32(ERROR_INVALID_CURSOR_HANDLE));
    DeleteObject(ii.hbmMask);
    DeleteObject(hbm);
}

/* ---- converter exactness ---- */
static void test_converter(void)
{
    BYTE out[64]; float fo[16];
    /* straight -> premultiplied: c * a / 255 rounded */
    BYTE bgra[8] = { 200, 100, 50, 128, 10, 20, 30, 255 };
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, bgra, 2, 1, 8, &GUID_WICPixelFormat32bppPBGRA, out, 8, NULL), S_OK);
    CHECK(out[0] == 100 && out[1] == 50 && out[2] == 25 && out[3] == 128 && out[4] == 10 && out[7] == 255);
    /* premultiplied -> straight: c * 255 / a rounded */
    BYTE pbgra[4] = { 100, 50, 25, 128 };
    CHECKHR(convert(&GUID_WICPixelFormat32bppPBGRA, pbgra, 1, 1, 4, &GUID_WICPixelFormat32bppBGRA, out, 4, NULL), S_OK);
    CHECK(out[0] == 199 && out[1] == 100 && out[2] == 50 && out[3] == 128);
    BYTE zero[4] = { 0, 0, 0, 0 };
    CHECKHR(convert(&GUID_WICPixelFormat32bppPBGRA, zero, 1, 1, 4, &GUID_WICPixelFormat32bppBGRA, out, 4, NULL), S_OK);
    CHECK(!out[0] && !out[3]);
    /* premultiplied with SSE (several pixels): the same rounding as the scalar tail */
    BYTE many[4 * 9];
    for (int i = 0; i < 9; i++) { many[4 * i] = (BYTE)(i * 30); many[4 * i + 1] = 255; many[4 * i + 2] = 7; many[4 * i + 3] = (BYTE)(i * 31); }
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, many, 9, 1, 36, &GUID_WICPixelFormat32bppPRGBA, out, 36, NULL), S_OK);
    for (int i = 0; i < 9; i++) {
        unsigned a = i * 31;
        CHECK(out[4 * i + 2] == (BYTE)((i * 30 * a + 127) / 255) && out[4 * i + 1] == (BYTE)((255 * a + 127) / 255) && out[4 * i] == (BYTE)((7 * a + 127) / 255) && out[4 * i + 3] == a);
    }
    /* BGRA -> RGBA swaps, BGR -> BGRA adds opaque alpha, BGRA -> BGR drops it */
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, bgra, 1, 1, 4, &GUID_WICPixelFormat32bppRGBA, out, 4, NULL), S_OK);
    CHECK(out[0] == 50 && out[1] == 100 && out[2] == 200 && out[3] == 128);
    BYTE bgr[6] = { 1, 2, 3, 4, 5, 6 };
    CHECKHR(convert(&GUID_WICPixelFormat24bppBGR, bgr, 2, 1, 8, &GUID_WICPixelFormat32bppBGRA, out, 8, NULL), S_OK);
    CHECK(out[0] == 1 && out[2] == 3 && out[3] == 255 && out[4] == 4 && out[7] == 255);
    CHECKHR(convert(&GUID_WICPixelFormat24bppBGR, bgr, 2, 1, 8, &GUID_WICPixelFormat24bppRGB, out, 8, NULL), S_OK);
    CHECK(out[0] == 3 && out[2] == 1 && out[3] == 6);
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, bgra, 1, 1, 4, &GUID_WICPixelFormat24bppBGR, out, 4, NULL), S_OK);
    CHECK(out[0] == 200 && out[1] == 100 && out[2] == 50);
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, bgra, 1, 1, 4, &GUID_WICPixelFormat32bppBGR, out, 4, NULL), S_OK);
    CHECK(out[0] == 200 && out[3] == 128);   /* the alpha byte stays (Win11 26100) */
    /* colour -> gray: Y on the stored values as linear, then sRGB-encoded */
    BYTE rgbw[16] = { 0, 0, 255, 255, 0, 255, 0, 255, 255, 0, 0, 255, 255, 255, 255, 255 };
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, rgbw, 4, 1, 16, &GUID_WICPixelFormat8bppGray, out, 4, NULL), S_OK);
    CHECK(out[0] == 127 && out[1] == 220 && out[2] == 76 && out[3] == 255);
    BYTE gray[2] = { 0x40, 0xc0 };
    CHECKHR(convert(&GUID_WICPixelFormat8bppGray, gray, 2, 1, 4, &GUID_WICPixelFormat32bppBGRA, out, 8, NULL), S_OK);
    CHECK(out[0] == 0x40 && out[1] == 0x40 && out[2] == 0x40 && out[3] == 255 && out[4] == 0xc0);
    CHECKHR(convert(&GUID_WICPixelFormat8bppGray, gray, 2, 1, 4, &GUID_WICPixelFormat16bppGray, out, 4, NULL), S_OK);
    CHECK(out[0] == 0x40 && out[1] == 0x40 && out[2] == 0xc0 && out[3] == 0xc0);
    /* 8-bit sRGB <-> linear float */
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, bgra, 2, 1, 8, &GUID_WICPixelFormat128bppRGBAFloat, fo, 32, NULL), S_OK);
    CHECK(fabsf(fo[0] - 0.0319f) < 0.001f && fabsf(fo[1] - 0.1274f) < 0.001f && fabsf(fo[2] - 0.5776f) < 0.001f && fabsf(fo[3] - 128 / 255.0f) < 1e-6f);
    CHECKHR(convert(&GUID_WICPixelFormat128bppRGBAFloat, fo, 2, 1, 32, &GUID_WICPixelFormat32bppBGRA, out, 8, NULL), S_OK);
    CHECK(!memcmp(out, bgra, 8));
    /* 128bppPRGBAFloat: linear, then premultiplied */
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, bgra, 1, 1, 4, &GUID_WICPixelFormat128bppPRGBAFloat, fo, 16, NULL), S_OK);
    CHECK(fabsf(fo[0] - 0.0319f * 128 / 255) < 0.001f && fabsf(fo[2] - 0.5776f * 128 / 255) < 0.001f);
    /* 16-bit: 0x8080 -> 0x80, 8 -> 16 bit by 257 */
    WORD rgba64[4] = { 0x8080, 0xffff, 0, 0xffff };
    CHECKHR(convert(&GUID_WICPixelFormat64bppRGBA, rgba64, 1, 1, 8, &GUID_WICPixelFormat32bppBGRA, out, 4, NULL), S_OK);
    CHECK(out[0] == 0 && out[1] == 255 && out[2] == 0x80 && out[3] == 255);
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, bgra, 1, 1, 4, &GUID_WICPixelFormat64bppRGBA, out, 8, NULL), S_OK);
    CHECK(((WORD *)out)[0] == 50 * 257 && ((WORD *)out)[2] == 200 * 257 && ((WORD *)out)[3] == 128 * 257);
    /* half floats */
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, rgbw + 12, 1, 1, 4, &GUID_WICPixelFormat64bppRGBAHalf, out, 8, NULL), S_OK);
    CHECK(((WORD *)out)[0] == 0x3c00 && ((WORD *)out)[3] == 0x3c00);
    /* 565 / 555 expand by bit replication, compress by truncation */
    WORD p565[2] = { 0xffff, 0x8410 };
    CHECKHR(convert(&GUID_WICPixelFormat16bppBGR565, p565, 2, 1, 4, &GUID_WICPixelFormat24bppBGR, out, 8, NULL), S_OK);
    CHECK(out[0] == 255 && out[1] == 255 && out[2] == 255 && out[3] == 132 && out[4] == 130 && out[5] == 132);
    CHECKHR(convert(&GUID_WICPixelFormat24bppBGR, out, 2, 1, 8, &GUID_WICPixelFormat16bppBGR555, out + 32, 4, NULL), S_OK);
    CHECK(((WORD *)(out + 32))[0] == 0x7fff && ((WORD *)(out + 32))[1] == 0x4210);
    /* indexed -> BGRA and BGRA -> indexed (nearest entry) */
    IWICPalette *p; IWICImagingFactory_CreatePalette(fac, &p);
    WICColor cols[4] = { 0xff000000, 0xffff0000, 0x8000ff00, 0xffffffff };
    IWICPalette_InitializeCustom(p, cols, 4);
    BYTE i2[1] = { 0x1b };   /* 2bpp: 0 1 2 3 */
    CHECKHR(convert(&GUID_WICPixelFormat2bppIndexed, i2, 4, 1, 1, &GUID_WICPixelFormat32bppBGRA, out, 16, p), S_OK);
    CHECK(((DWORD *)out)[0] == 0xff000000 && ((DWORD *)out)[1] == 0xffff0000 && ((DWORD *)out)[2] == 0x8000ff00 && ((DWORD *)out)[3] == 0xffffffff);
    CHECKHR(convert(&GUID_WICPixelFormat2bppIndexed, i2, 4, 1, 1, &GUID_WICPixelFormat32bppPBGRA, out, 16, p), S_OK);
    CHECK(((DWORD *)out)[2] == 0x80008000);
    DWORD nearc[3] = { 0xfff00505, 0xff101010, 0xffeeeeee };
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, nearc, 3, 1, 12, &GUID_WICPixelFormat8bppIndexed, out, 4, p), S_OK);
    CHECK(out[0] == 1 && out[1] == 0 && out[2] == 3);
    /* BGRA -> BlackWhite */
    DWORD bw[3] = { 0xff800000, 0xff101010, 0xffeeeeee };
    CHECKHR(convert(&GUID_WICPixelFormat32bppBGRA, bw, 3, 1, 12, &GUID_WICPixelFormatBlackWhite, out, 4, NULL), S_OK);
    CHECK((out[0] & 0xe0) == 0x20);   /* dark red and near-black are black, near-white is white */
    /* errors */
    IWICFormatConverter *c; BOOL can; UINT w, h; GUID g;
    IWICImagingFactory_CreateFormatConverter(fac, &c);
    CHECKHR(IWICFormatConverter_GetSize(c, &w, &h), WINCODEC_ERR_NOTINITIALIZED);
    CHECKHR(IWICFormatConverter_CanConvert(c, &GUID_WICPixelFormat32bppBGRA, &GUID_WICPixelFormat24bppBGR, &can), S_OK); CHECK(can);
    CHECKHR(IWICFormatConverter_CanConvert(c, &GUID_WICPixelFormat32bppBGRA, &GUID_WICPixelFormat24bpp3Channels, &can), S_OK); CHECK(!can);
    IWICBitmap *b = bitmap_of(2, 1, &GUID_WICPixelFormat32bppBGRA, 8, bgra);
    CHECKHR(IWICFormatConverter_Initialize(c, NULL, &GUID_WICPixelFormat24bppBGR, WICBitmapDitherTypeNone, NULL, 0, WICBitmapPaletteTypeCustom), E_INVALIDARG);
    CHECKHR(IWICFormatConverter_Initialize(c, (IWICBitmapSource *)b, &GUID_WICPixelFormat24bpp3Channels, WICBitmapDitherTypeNone, NULL, 0, WICBitmapPaletteTypeCustom), WINCODEC_ERR_UNSUPPORTEDOPERATION);
    CHECKHR(IWICFormatConverter_Initialize(c, (IWICBitmapSource *)b, &GUID_WICPixelFormat8bppIndexed, WICBitmapDitherTypeNone, NULL, 0, WICBitmapPaletteTypeFixedHalftone256), WINCODEC_ERR_WRONGSTATE);
    IWICFormatConverter_Release(c);
    IWICImagingFactory_CreateFormatConverter(fac, &c);
    CHECKHR(IWICFormatConverter_Initialize(c, (IWICBitmapSource *)b, &GUID_WICPixelFormat8bppIndexed, WICBitmapDitherTypeNone, NULL, 0, WICBitmapPaletteTypeCustom), E_INVALIDARG);
    IWICFormatConverter_Release(c);
    IWICImagingFactory_CreateFormatConverter(fac, &c);
    CHECKHR(IWICFormatConverter_Initialize(c, (IWICBitmapSource *)b, &GUID_WICPixelFormat8bppIndexed, WICBitmapDitherTypeNone, NULL, 0, WICBitmapPaletteTypeFixedHalftone256), S_OK);
    CHECKHR(IWICFormatConverter_Initialize(c, (IWICBitmapSource *)b, &GUID_WICPixelFormat24bppBGR, WICBitmapDitherTypeNone, NULL, 0, WICBitmapPaletteTypeCustom), WINCODEC_ERR_WRONGSTATE);
    CHECKHR(IWICFormatConverter_GetPixelFormat(c, &g), S_OK); CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat8bppIndexed));
    IWICPalette *p2; UINT n; IWICImagingFactory_CreatePalette(fac, &p2);
    CHECKHR(IWICFormatConverter_CopyPalette(c, p2), S_OK);
    IWICPalette_GetColorCount(p2, &n); CHECK(n == 256);
    WICRect big = { 0, 0, 3, 1 };
    CHECKHR(IWICFormatConverter_CopyPixels(c, &big, 4, 4, out), E_INVALIDARG);
    IWICPalette_Release(p2);
    IWICFormatConverter_Release(c);
    /* WICConvertBitmapSource hands back the source when the format already matches */
    IWICBitmapSource *same = NULL, *conv = NULL;
    CHECKHR(WICConvertBitmapSource(&GUID_WICPixelFormat32bppBGRA, (IWICBitmapSource *)b, &same), S_OK);
    CHECK(same == (IWICBitmapSource *)b);
    if (same) IWICBitmapSource_Release(same);
    CHECKHR(WICConvertBitmapSource(&GUID_WICPixelFormat32bppPBGRA, (IWICBitmapSource *)b, &conv), S_OK);
    if (conv) { CHECKHR(IWICBitmapSource_CopyPixels(conv, NULL, 8, 8, out), S_OK); CHECK(out[0] == 100); IWICBitmapSource_Release(conv); }
    CHECKHR(WICConvertBitmapSource(&GUID_WICPixelFormat24bpp3Channels, (IWICBitmapSource *)b, &conv), WINCODEC_ERR_COMPONENTNOTFOUND);
    IWICBitmap_Release(b);
    IWICPalette_Release(p);
}

/* ---- an application's own IWICBitmapSource: 128bppRGBAFloat, every pixel white, of any size. Counts the
 * CopyPixels calls whose stride is too small for the rectangle (a 32-bit overflow in the caller). */
typedef struct { IWICBitmapSource iface; UINT w, h; LONG calls, bad; HRESULT fail; } wide_src;
static HRESULT WINAPI ws_qi(IWICBitmapSource *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IWICBitmapSource)) { *out = s; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ws_addref(IWICBitmapSource *s) { (void)s; return 2; }
static ULONG WINAPI ws_release(IWICBitmapSource *s) { (void)s; return 1; }
static HRESULT WINAPI ws_size(IWICBitmapSource *s, UINT *w, UINT *h) { wide_src *t = (wide_src *)s; *w = t->w; *h = t->h; return S_OK; }
static HRESULT WINAPI ws_format(IWICBitmapSource *s, WICPixelFormatGUID *f) { (void)s; *f = GUID_WICPixelFormat128bppRGBAFloat; return S_OK; }
static HRESULT WINAPI ws_res(IWICBitmapSource *s, double *x, double *y) { (void)s; *x = *y = 96; return S_OK; }
static HRESULT WINAPI ws_pal(IWICBitmapSource *s, IWICPalette *p) { (void)s; (void)p; return WINCODEC_ERR_PALETTEUNAVAILABLE; }
static HRESULT WINAPI ws_copy(IWICBitmapSource *s, const WICRect *rc, UINT stride, UINT size, BYTE *buf)
{
    wide_src *t = (wide_src *)s;
    t->calls++;
    if (t->fail) return t->fail;   /* a source that cannot deliver its pixels */
    WICRect r = rc ? *rc : (WICRect){ 0, 0, (INT)t->w, (INT)t->h };
    unsigned long long rb = (unsigned long long)r.Width * 16;
    if (rb > stride || (unsigned long long)stride * (r.Height - 1) + rb > size) { t->bad++; return E_INVALIDARG; }
    for (INT y = 0; y < r.Height; y++) { float *f = (float *)(buf + (size_t)y * stride); for (INT x = 0; x < r.Width * 4; x++) f[x] = 1.0f; }
    return S_OK;
}
static IWICBitmapSourceVtbl ws_vtbl = { ws_qi, ws_addref, ws_release, ws_size, ws_format, ws_res, ws_pal, ws_copy };
/* Bug: the converter and the source reader computed the source stride in 32 bits: a 128 bpp source
 * 2^28 + 1 pixels wide (a 4 GiB + 16 byte row) was asked for its pixels with a 16-byte stride */
static void test_wide_source(void)
{
    wide_src s = { { &ws_vtbl }, (1u << 28) + 1, 1, 0, 0 };
    /* the converter: 1 bpp black and white out (32 MiB), the source read in tiles */
    UINT ostride = (((1u << 28) + 1 + 31) / 32) * 4;
    BYTE *out = malloc(ostride);
    IWICFormatConverter *c = NULL;
    IWICImagingFactory_CreateFormatConverter(fac, &c);
    CHECKHR(IWICFormatConverter_Initialize(c, &s.iface, &GUID_WICPixelFormatBlackWhite, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom), S_OK);
    if (out) {
        memset(out, 0, ostride);
        CHECKHR(IWICFormatConverter_CopyPixels(c, NULL, ostride, ostride, out), S_OK);
        CHECK(s.bad == 0 && s.calls > 1);
        int white = out[0] == 0xFF && out[ostride / 2] == 0xFF && out[(1u << 28) / 8 - 1] == 0xFF && (out[(1u << 28) / 8] & 0x80);
        CHECK(white);
        /* a sub-rectangle off the tile grid */
        WICRect rc = { 3, 0, 70001, 1 };
        memset(out, 0, 8800);
        CHECKHR(IWICFormatConverter_CopyPixels(c, &rc, 8800, 8800, out), S_OK);
        CHECK(out[0] == 0xFF && out[8749] == 0xFF && out[8750] == 0x80 && s.bad == 0);
        free(out);
    }
    IWICFormatConverter_Release(c);
    /* reading the whole source (here for a palette): too big, a clean E_OUTOFMEMORY and no short stride */
    IWICPalette *p = NULL;
    IWICImagingFactory_CreatePalette(fac, &p);
    s.calls = s.bad = 0;
    CHECKHR(IWICPalette_InitializeFromBitmap(p, &s.iface, 16, FALSE), E_OUTOFMEMORY);
    CHECK(s.bad == 0);
    /* review 116 F3 follow-up: every reader of a whole source gets its buffers from wic_buf (no std::vector that ends
     * the process when it cannot allocate). The encoder's WriteSource, converting (128bppRGBAFloat -> PNG's 64bppRGBA):
     * a 2-row image is >4 GiB (WIC_ALLOC_MAX) -> a clean E_OUTOFMEMORY, the source never asked with a short stride */
    wide_src s2 = { { &ws_vtbl }, (1u << 28) + 1, 2, 0, 0 };
    IWICBitmapEncoder *e = NULL; IWICBitmapFrameEncode *f = NULL; IStream *st = mem_stream();
    CHECKHR(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &e), S_OK);
    CHECKHR(IWICBitmapEncoder_Initialize(e, st, WICBitmapEncoderNoCache), S_OK);
    CHECKHR(IWICBitmapEncoder_CreateNewFrame(e, &f, NULL), S_OK);
    CHECKHR(IWICBitmapFrameEncode_Initialize(f, NULL), S_OK);
    s2.calls = s2.bad = 0;
    if (f) CHECKHR(IWICBitmapFrameEncode_WriteSource(f, &s2.iface, NULL), E_OUTOFMEMORY);
    CHECK(s2.bad == 0);
    if (f) IWICBitmapFrameEncode_Release(f);
    IWICBitmapEncoder_Release(e); IStream_Release(st);
    /* a small source whose CopyPixels fails: its error comes back (the buffers already allocated are freed), for
     * the palette (converted read) and the encoder (same format, then the median-cut palette of an indexed frame) */
    wide_src bad = { { &ws_vtbl }, 4, 4, 0, 0, E_ACCESSDENIED };
    CHECKHR(IWICPalette_InitializeFromBitmap(p, &bad.iface, 16, FALSE), E_ACCESSDENIED);
    CHECK(bad.calls == 1);
    e = NULL; f = NULL; st = mem_stream();
    CHECKHR(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &e), S_OK);
    CHECKHR(IWICBitmapEncoder_Initialize(e, st, WICBitmapEncoderNoCache), S_OK);
    CHECKHR(IWICBitmapEncoder_CreateNewFrame(e, &f, NULL), S_OK);
    CHECKHR(IWICBitmapFrameEncode_Initialize(f, NULL), S_OK);
    if (f) {
        GUID g = GUID_WICPixelFormat8bppIndexed;   /* no palette yet: the source is read as BGRA for one first */
        CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(f, &g), S_OK);
        bad.calls = 0;
        CHECK(FAILED(IWICBitmapFrameEncode_WriteSource(f, &bad.iface, NULL)) && bad.calls >= 1);
        g = GUID_WICPixelFormat64bppRGBA;          /* converted */
        CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(f, &g), S_OK);
        bad.calls = 0;
        CHECK(FAILED(IWICBitmapFrameEncode_WriteSource(f, &bad.iface, NULL)) && bad.calls >= 1);
        IWICBitmapFrameEncode_Release(f);
    }
    IWICBitmapEncoder_Release(e); IStream_Release(st);
    /* the scaler's cache of the whole source (same format) */
    IWICBitmapScaler *sc = NULL;
    CHECKHR(IWICImagingFactory_CreateBitmapScaler(fac, &sc), S_OK);
    if (sc) {
        CHECKHR(IWICBitmapScaler_Initialize(sc, &bad.iface, 2, 2, WICBitmapInterpolationModeFant), S_OK);
        float out[2 * 2 * 4];
        bad.calls = 0;
        CHECKHR(IWICBitmapScaler_CopyPixels(sc, NULL, 2 * 16, sizeof out, (BYTE *)out), E_ACCESSDENIED);
        CHECK(bad.calls == 1);
        IWICBitmapScaler_Release(sc);
    }
    IWICPalette_Release(p);
}

/* ---- scaler, clipper, flip/rotator ---- */
static void test_transforms(void)
{
    /* 4x4 of four 2x2 solid blocks */
    DWORD px[16], out[16];
    for (int y = 0; y < 4; y++) for (int x = 0; x < 4; x++) px[y * 4 + x] = (y < 2 ? (x < 2 ? 0xff102030 : 0xff405060) : (x < 2 ? 0xff708090 : 0x80a0b0c0));
    IWICBitmap *b = bitmap_of(4, 4, &GUID_WICPixelFormat32bppBGRA, 16, px);
    IWICBitmapScaler *s; UINT w, h; GUID g;
    IWICImagingFactory_CreateBitmapScaler(fac, &s);
    CHECKHR(IWICBitmapScaler_GetSize(s, &w, &h), WINCODEC_ERR_NOTINITIALIZED);
    CHECKHR(IWICBitmapScaler_Initialize(s, (IWICBitmapSource *)b, 0, 2, WICBitmapInterpolationModeFant), E_INVALIDARG);
    CHECKHR(IWICBitmapScaler_Initialize(s, (IWICBitmapSource *)b, 2, 2, WICBitmapInterpolationModeFant), S_OK);
    CHECKHR(IWICBitmapScaler_Initialize(s, (IWICBitmapSource *)b, 2, 2, WICBitmapInterpolationModeFant), WINCODEC_ERR_WRONGSTATE);
    IWICBitmapScaler_GetSize(s, &w, &h); CHECK(w == 2 && h == 2);
    IWICBitmapScaler_GetPixelFormat(s, &g); CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat32bppBGRA));
    CHECKHR(IWICBitmapScaler_CopyPixels(s, NULL, 8, 16, (BYTE *)out), S_OK);
    CHECK(out[0] == 0xff102030 && out[1] == 0xff405060 && out[2] == 0xff708090 && out[3] == 0x80a0b0c0);
    IWICBitmapScaler_Release(s);
    static const WICBitmapInterpolationMode modes[] = { WICBitmapInterpolationModeNearestNeighbor, WICBitmapInterpolationModeLinear,
        WICBitmapInterpolationModeCubic, (WICBitmapInterpolationMode)4, WICBitmapInterpolationModeFant };
    for (int m = 0; m < 5; m++) {
        IWICImagingFactory_CreateBitmapScaler(fac, &s);
        CHECKHR(IWICBitmapScaler_Initialize(s, (IWICBitmapSource *)b, 8, 6, modes[m]), S_OK);
        IWICBitmapScaler_GetSize(s, &w, &h); CHECK(w == 8 && h == 6);
        DWORD big[48];
        CHECKHR(IWICBitmapScaler_CopyPixels(s, NULL, 32, sizeof big, (BYTE *)big), S_OK);
        /* corners keep their colour; nearest neighbour goes through 32bppPBGRA like Windows (Win11 26100) */
        CHECK(big[0] == 0xff102030 && big[47] == (m ? 0x80a0b0c0 : 0x809fafbf));
        IWICBitmapScaler_Release(s);
    }
    /* clipper */
    IWICBitmapClipper *c;
    IWICImagingFactory_CreateBitmapClipper(fac, &c);
    WICRect bad = { 3, 3, 2, 2 }, r = { 1, 1, 2, 2 };
    CHECKHR(IWICBitmapClipper_Initialize(c, (IWICBitmapSource *)b, &bad), E_INVALIDARG);
    CHECKHR(IWICBitmapClipper_Initialize(c, (IWICBitmapSource *)b, &r), S_OK);
    IWICBitmapClipper_GetSize(c, &w, &h); CHECK(w == 2 && h == 2);
    CHECKHR(IWICBitmapClipper_CopyPixels(c, NULL, 8, 16, (BYTE *)out), S_OK);
    CHECK(out[0] == 0xff102030 && out[1] == 0xff405060 && out[2] == 0xff708090 && out[3] == 0x80a0b0c0);
    WICRect outside = { 1, 0, 2, 1 };
    CHECKHR(IWICBitmapClipper_CopyPixels(c, &outside, 8, 16, (BYTE *)out), E_INVALIDARG);
    IWICBitmapClipper_Release(c);
    IWICBitmap_Release(b);
    /* flip/rotate: 3x2 -> 2x3 */
    DWORD q[6] = { 1, 2, 3, 4, 5, 6 };
    b = bitmap_of(3, 2, &GUID_WICPixelFormat32bppBGRA, 12, q);
    IWICBitmapFlipRotator *f;
    IWICImagingFactory_CreateBitmapFlipRotator(fac, &f);
    CHECKHR(IWICBitmapFlipRotator_GetSize(f, &w, &h), WINCODEC_ERR_NOTINITIALIZED);
    CHECKHR(IWICBitmapFlipRotator_Initialize(f, (IWICBitmapSource *)b, WICBitmapTransformRotate90), S_OK);
    IWICBitmapFlipRotator_GetSize(f, &w, &h); CHECK(w == 2 && h == 3);
    CHECKHR(IWICBitmapFlipRotator_CopyPixels(f, NULL, 8, 24, (BYTE *)out), S_OK);
    CHECK(out[0] == 4 && out[1] == 1 && out[2] == 5 && out[3] == 2 && out[4] == 6 && out[5] == 3);
    IWICBitmapFlipRotator_Release(f);
    IWICImagingFactory_CreateBitmapFlipRotator(fac, &f);
    IWICBitmapFlipRotator_Initialize(f, (IWICBitmapSource *)b, WICBitmapTransformFlipHorizontal);
    CHECKHR(IWICBitmapFlipRotator_CopyPixels(f, NULL, 12, 24, (BYTE *)out), S_OK);
    CHECK(out[0] == 3 && out[2] == 1 && out[3] == 6);
    IWICBitmapFlipRotator_Release(f);
    IWICImagingFactory_CreateBitmapFlipRotator(fac, &f);
    IWICBitmapFlipRotator_Initialize(f, (IWICBitmapSource *)b, WICBitmapTransformRotate180);
    CHECKHR(IWICBitmapFlipRotator_CopyPixels(f, NULL, 12, 24, (BYTE *)out), S_OK);
    CHECK(out[0] == 6 && out[5] == 1);
    IWICBitmapFlipRotator_Release(f);
    IWICBitmap_Release(b);
}

/* ---- PNG / BMP / JPEG round trips ---- */
static void test_roundtrip(void)
{
    DWORD px[5 * 4]; BYTE out[256]; GUID g; UINT w, h; size_t n; HRESULT hr;
    for (int i = 0; i < 20; i++) px[i] = 0x01000000u * (i * 12 + 7) | (i * 0x0a0b0c);
    IWICBitmap *b = bitmap_of(5, 4, &GUID_WICPixelFormat32bppBGRA, 20, px);
    /* PNG 32bppBGRA with a tEXt chunk and 72 dpi */
    BYTE *png = encode(&GUID_ContainerFormatPng, (IWICBitmapSource *)b, &GUID_WICPixelFormat32bppBGRA, "FilterOption", WICPngFilterPaeth, &n,
                       L"/tEXt/{str=Title}", "Titania", 72.0);
    CHECK(png && n > 8 && png[1] == 'P');
    IWICBitmapDecoder *d = decode_bytes(png, n, &hr);
    CHECKHR(hr, S_OK);
    if (d) {
        GUID cf; UINT fc;
        IWICBitmapDecoder_GetContainerFormat(d, &cf); CHECK(IsEqualGUID(&cf, &GUID_ContainerFormatPng));
        CHECKHR(IWICBitmapDecoder_GetFrameCount(d, &fc), S_OK); CHECK(fc == 1);
        frame_pixels(d, 0, &g, &w, &h, out, 20, 80);
        CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat32bppBGRA) && w == 5 && h == 4 && !memcmp(out, px, 80));
        IWICBitmapFrameDecode *fr = NULL; double dx, dy;
        IWICBitmapDecoder_GetFrame(d, 0, &fr);
        CHECKHR(IWICBitmapFrameDecode_GetResolution(fr, &dx, &dy), S_OK);
        CHECK(fabs(dx - 72.0) < 0.05 && fabs(dy - 72.0) < 0.05);
        /* a sub-rectangle after the full decode */
        WICRect r = { 1, 2, 2, 2 };
        CHECKHR(IWICBitmapFrameDecode_CopyPixels(fr, &r, 8, 16, out), S_OK);
        CHECK(((DWORD *)out)[0] == px[11] && ((DWORD *)out)[3] == px[17]);
        IWICMetadataQueryReader *q = NULL; PROPVARIANT v; PropVariantInit(&v);
        CHECKHR(IWICBitmapFrameDecode_GetMetadataQueryReader(fr, &q), S_OK);
        if (q) {
            CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/tEXt/{str=Title}", &v), S_OK);
            CHECK(v.vt == VT_LPSTR && !strcmp(v.pszVal, "Titania"));
            PropVariantClear(&v);
            CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/tEXt/{str=Nope}", &v), WINCODEC_ERR_PROPERTYNOTFOUND);
            CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/gAMA/ImageGamma", &v), S_OK);
            CHECK(v.vt == VT_UI4 && v.ulVal == 45455);
            PropVariantClear(&v);
            IWICMetadataQueryReader_Release(q);
        }
        IWICMetadataBlockReader *br = NULL; UINT cnt = 0;
        CHECKHR(IWICBitmapFrameDecode_QueryInterface(fr, &IID_IWICMetadataBlockReader, (void **)&br), S_OK);
        if (br) { IWICMetadataBlockReader_GetCount(br, &cnt); CHECK(cnt == 3); IWICMetadataBlockReader_Release(br); }
        IWICBitmapFrameDecode_Release(fr);
        IWICPalette *p; IWICImagingFactory_CreatePalette(fac, &p);
        CHECKHR(IWICBitmapDecoder_CopyPalette(d, p), WINCODEC_ERR_PALETTEUNAVAILABLE);
        IWICPalette_Release(p);
        IWICBitmapFrameDecode *bad = NULL;
        CHECKHR(IWICBitmapDecoder_GetFrame(d, 1, &bad), WINCODEC_ERR_FRAMEMISSING);
        IWICBitmapDecoder_Release(d);
    }
    free(png);
    /* PNG 24bppBGR, 8bppGray, 64bppRGBA, 8bppIndexed */
    static const GUID *const fmts[] = { &GUID_WICPixelFormat24bppBGR, &GUID_WICPixelFormat8bppGray, &GUID_WICPixelFormat64bppRGBA, &GUID_WICPixelFormat48bppRGB };
    for (int k = 0; k < 4; k++) {
        IWICFormatConverter *c; IWICImagingFactory_CreateFormatConverter(fac, &c);
        IWICFormatConverter_Initialize(c, (IWICBitmapSource *)b, fmts[k], WICBitmapDitherTypeNone, NULL, 0, WICBitmapPaletteTypeCustom);
        BYTE ref[256]; UINT bpp = k == 0 ? 3 : k == 1 ? 1 : k == 2 ? 8 : 6;
        IWICFormatConverter_CopyPixels(c, NULL, 5 * bpp, 20 * bpp, ref);
        png = encode(&GUID_ContainerFormatPng, (IWICBitmapSource *)c, fmts[k], NULL, 0, &n, NULL, NULL, 0);
        d = decode_bytes(png, n, &hr);
        CHECKHR(hr, S_OK);
        if (d) {
            frame_pixels(d, 0, &g, &w, &h, out, 5 * bpp, 20 * bpp);
            CHECK(IsEqualGUID(&g, fmts[k]) && !memcmp(out, ref, 20 * bpp));
            IWICBitmapDecoder_Release(d);
        }
        free(png); IWICFormatConverter_Release(c);
    }
    {
        WICColor cols[4] = { 0xff000000, 0xffff0000, 0x8000ff00, 0x00000000 };
        IWICPalette *p; IWICImagingFactory_CreatePalette(fac, &p); IWICPalette_InitializeCustom(p, cols, 4);
        BYTE idx[8] = { 0, 1, 2, 3, 3, 2, 1, 0 };
        IWICBitmap *ib = bitmap_of(8, 1, &GUID_WICPixelFormat8bppIndexed, 8, idx);
        IWICBitmap_SetPalette(ib, p);
        png = encode(&GUID_ContainerFormatPng, (IWICBitmapSource *)ib, &GUID_WICPixelFormat8bppIndexed, NULL, 0, &n, NULL, NULL, 0);
        d = decode_bytes(png, n, &hr);
        if (d) {
            frame_pixels(d, 0, &g, &w, &h, out, 8, 8);
            CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat8bppIndexed) && !memcmp(out, idx, 8));
            IWICBitmapFrameDecode *fr; IWICBitmapDecoder_GetFrame(d, 0, &fr);
            WICColor got[8]; UINT nc;
            CHECKHR(IWICBitmapFrameDecode_CopyPalette(fr, p), S_OK);
            IWICPalette_GetColors(p, 8, got, &nc);
            CHECK(nc == 4 && got[2] == 0x8000ff00 && got[3] == 0);
            IWICBitmapFrameDecode_Release(fr); IWICBitmapDecoder_Release(d);
        }
        free(png); IWICBitmap_Release(ib); IWICPalette_Release(p);
    }
    /* BMP: odd row padding, 32bppBGRA with the V5 option, 32bppBGR without */
    BYTE odd[3 * 3 * 2]; for (int i = 0; i < 18; i++) odd[i] = (BYTE)(i * 13);
    IWICBitmap *ob = bitmap_of(3, 2, &GUID_WICPixelFormat24bppBGR, 9, odd);
    BYTE *bmp = encode(&GUID_ContainerFormatBmp, (IWICBitmapSource *)ob, &GUID_WICPixelFormat24bppBGR, NULL, 0, &n, NULL, NULL, 0);
    CHECK(bmp && bmp[0] == 'B' && n == 14 + 40 + 12 * 2);
    d = decode_bytes(bmp, n, &hr);
    if (d) { frame_pixels(d, 0, &g, &w, &h, out, 9, 18); CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat24bppBGR) && !memcmp(out, odd, 18)); IWICBitmapDecoder_Release(d); }
    free(bmp); IWICBitmap_Release(ob);
    bmp = encode(&GUID_ContainerFormatBmp, (IWICBitmapSource *)b, &GUID_WICPixelFormat32bppBGRA, "EnableV5Header32bppBGRA", 1, &n, NULL, NULL, 0);
    d = decode_bytes(bmp, n, &hr);
    if (d) { frame_pixels(d, 0, &g, &w, &h, out, 20, 80); CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat32bppBGRA) && !memcmp(out, px, 80)); IWICBitmapDecoder_Release(d); }
    free(bmp);
    bmp = encode(&GUID_ContainerFormatBmp, (IWICBitmapSource *)b, &GUID_WICPixelFormat32bppBGRA, NULL, 0, &n, NULL, NULL, 0);
    d = decode_bytes(bmp, n, &hr);
    if (d) { frame_pixels(d, 0, &g, &w, &h, NULL, 0, 0); CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat32bppBGR)); IWICBitmapDecoder_Release(d); }
    free(bmp);
    /* JPEG */
    IWICBitmapEncoder *je = NULL;
    hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatJpeg, NULL, &je);
    jpeg_ok = hr == S_OK;
    if (!jpeg_ok) printf("note: JPEG unavailable (0x%08lx): libturbojpeg missing for this architecture\n", (unsigned long)hr);
    else {
        IWICBitmapEncoder_Release(je);
        BYTE grad[16 * 16 * 3];
        for (int y = 0; y < 16; y++) for (int x = 0; x < 16; x++) { grad[(y * 16 + x) * 3] = (BYTE)(x * 16); grad[(y * 16 + x) * 3 + 1] = (BYTE)(y * 16); grad[(y * 16 + x) * 3 + 2] = 128; }
        IWICBitmap *gb = bitmap_of(16, 16, &GUID_WICPixelFormat24bppBGR, 48, grad);
        BYTE *jpg = encode(&GUID_ContainerFormatJpeg, (IWICBitmapSource *)gb, &GUID_WICPixelFormat24bppBGR, "ImageQuality", 1.0f, &n, NULL, NULL, 120.0);
        CHECK(jpg && jpg[0] == 0xff && jpg[1] == 0xd8);
        /* add an EXIF orientation: APP1 after SOI */
        static const BYTE app1[] = { 0xff, 0xe1, 0, 34, 'E', 'x', 'i', 'f', 0, 0, 'I', 'I', 42, 0, 8, 0, 0, 0, 1, 0,
                                     0x12, 0x01, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0 };
        BYTE *jx = malloc(n + sizeof app1);
        memcpy(jx, jpg, 2); memcpy(jx + 2, app1, sizeof app1); memcpy(jx + 2 + sizeof app1, jpg + 2, n - 2);
        d = decode_bytes(jx, n + sizeof app1, &hr);
        CHECKHR(hr, S_OK);
        if (d) {
            BYTE dec[16 * 16 * 3];
            frame_pixels(d, 0, &g, &w, &h, dec, 48, sizeof dec);
            CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat24bppBGR) && w == 16 && h == 16);
            int maxd = 0; for (int i = 0; i < (int)sizeof dec; i++) { int dd = abs(dec[i] - grad[i]); if (dd > maxd) maxd = dd; }
            CHECK(maxd <= 12);
            IWICBitmapFrameDecode *fr; IWICBitmapDecoder_GetFrame(d, 0, &fr);
            double dx, dy; IWICBitmapFrameDecode_GetResolution(fr, &dx, &dy); CHECK(dx == 120.0 && dy == 120.0);
            IWICMetadataQueryReader *q = NULL; PROPVARIANT v; PropVariantInit(&v);
            CHECKHR(IWICBitmapFrameDecode_GetMetadataQueryReader(fr, &q), S_OK);
            if (q) {
                CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/app1/ifd/{ushort=274}", &v), S_OK);
                CHECK(v.vt == VT_UI2 && v.uiVal == 6);
                CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/app1/ifd/exif/{ushort=40961}", &v), WINCODEC_ERR_PROPERTYNOTFOUND);
                CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"app1", &v), WINCODEC_ERR_PROPERTYNOTSUPPORTED);
                /* a sub-block comes back as a query reader with its location */
                CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/app1/ifd", &v), S_OK);
                CHECK(v.vt == VT_UNKNOWN);
                if (v.vt == VT_UNKNOWN) {
                    IWICMetadataQueryReader *sub = NULL; WCHAR loc[64]; UINT len;
                    IUnknown_QueryInterface(v.punkVal, &IID_IWICMetadataQueryReader, (void **)&sub);
                    CHECK(sub && IWICMetadataQueryReader_GetLocation(sub, 64, loc, &len) == S_OK && !wcscmp(loc, L"/app1/ifd"));
                    PROPVARIANT v2; PropVariantInit(&v2);
                    CHECK(sub && IWICMetadataQueryReader_GetMetadataByName(sub, L"/{ushort=274}", &v2) == S_OK && v2.uiVal == 6);
                    if (sub) IWICMetadataQueryReader_Release(sub);
                }
                PropVariantClear(&v);
                IWICMetadataQueryReader_Release(q);
            }
            IWICBitmapFrameDecode_Release(fr);
            IWICBitmapDecoder_Release(d);
        }
        free(jx); free(jpg);
        /* gray JPEG */
        jpg = encode(&GUID_ContainerFormatJpeg, (IWICBitmapSource *)b, &GUID_WICPixelFormat8bppGray, NULL, 0, &n, NULL, NULL, 0);
        d = decode_bytes(jpg, n, &hr);
        if (d) { frame_pixels(d, 0, &g, &w, &h, NULL, 0, 0); CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat8bppGray) && w == 5); IWICBitmapDecoder_Release(d); }
        free(jpg);
        IWICBitmap_Release(gb);
    }
    IWICBitmap_Release(b);
}

/* ---- encoder state machine and property bags ---- */
static void test_encoder_errors(void)
{
    IWICBitmapEncoder *e = NULL; IWICBitmapFrameEncode *f = NULL, *f2 = NULL; IPropertyBag2 *bag = NULL;
    CHECKHR(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatIco, NULL, &e), WINCODEC_ERR_COMPONENTNOTFOUND);
    CHECKHR(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &e), S_OK);
    CHECKHR(IWICBitmapEncoder_CreateNewFrame(e, &f, &bag), WINCODEC_ERR_NOTINITIALIZED);
    CHECKHR(IWICBitmapEncoder_Commit(e), WINCODEC_ERR_NOTINITIALIZED);
    IStream *s = mem_stream();
    CHECKHR(IWICBitmapEncoder_Initialize(e, NULL, WICBitmapEncoderNoCache), E_INVALIDARG);
    CHECKHR(IWICBitmapEncoder_Initialize(e, s, WICBitmapEncoderNoCache), S_OK);
    CHECKHR(IWICBitmapEncoder_Initialize(e, s, WICBitmapEncoderNoCache), WINCODEC_ERR_WRONGSTATE);
    CHECKHR(IWICBitmapEncoder_Commit(e), WINCODEC_ERR_FRAMEMISSING);
    CHECKHR(IWICBitmapEncoder_CreateNewFrame(e, &f, &bag), S_OK);
    CHECKHR(IWICBitmapEncoder_CreateNewFrame(e, &f2, NULL), WINCODEC_ERR_UNSUPPORTEDOPERATION);
    /* the PNG options */
    ULONG cnt = 0; PROPBAG2 info[4]; ULONG got;
    CHECKHR(IPropertyBag2_CountProperties(bag, &cnt), S_OK);
    CHECK(cnt == 2);
    CHECKHR(IPropertyBag2_GetPropertyInfo(bag, 0, 2, info, &got), S_OK);
    CHECK(got == 2 && !wcscmp(info[0].pstrName, L"InterlaceOption") && info[0].vt == VT_BOOL && !wcscmp(info[1].pstrName, L"FilterOption") && info[1].vt == VT_UI1);
    CoTaskMemFree(info[0].pstrName); CoTaskMemFree(info[1].pstrName);
    CHECKHR(IPropertyBag2_GetPropertyInfo(bag, 2, 1, info, &got), WINCODEC_ERR_VALUEOUTOFRANGE);
    PROPBAG2 pb = { 0 }; VARIANT v; HRESULT err;
    pb.pstrName = (LPOLESTR)L"NoSuchOption"; VariantInit(&v); V_VT(&v) = VT_BOOL; V_BOOL(&v) = VARIANT_TRUE;
    CHECKHR(IPropertyBag2_Write(bag, 1, &pb, &v), E_FAIL);
    pb.pstrName = (LPOLESTR)L"InterlaceOption";
    CHECKHR(IPropertyBag2_Write(bag, 1, &pb, &v), S_OK);
    VariantInit(&v);
    CHECKHR(IPropertyBag2_Read(bag, 1, &pb, NULL, &v, &err), S_OK);
    CHECK(V_VT(&v) == VT_BOOL && V_BOOL(&v) == VARIANT_TRUE);
    CHECKHR(IWICBitmapFrameEncode_SetSize(f, 2, 2), WINCODEC_ERR_WRONGSTATE);
    CHECKHR(IWICBitmapFrameEncode_Initialize(f, bag), S_OK);
    CHECKHR(IWICBitmapFrameEncode_Initialize(f, bag), WINCODEC_ERR_WRONGSTATE);
    BYTE px[16] = { 0 };
    CHECKHR(IWICBitmapFrameEncode_WritePixels(f, 1, 8, 8, px), WINCODEC_ERR_NOTINITIALIZED);   /* no size yet (Win11 26100) */
    CHECKHR(IWICBitmapFrameEncode_SetSize(f, 0, 2), E_INVALIDARG);
    CHECKHR(IWICBitmapFrameEncode_SetSize(f, 2, 2), S_OK);
    GUID g = GUID_WICPixelFormat32bppPBGRA;
    CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(f, &g), S_OK);
    CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat32bppBGRA));
    g = GUID_WICPixelFormat32bppBGR;
    CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(f, &g), S_OK);
    CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat24bppBGR));
    g = GUID_WICPixelFormat32bppBGRA;
    IWICBitmapFrameEncode_SetPixelFormat(f, &g);
    CHECKHR(IWICBitmapFrameEncode_WritePixels(f, 1, 7, 8, px), E_INVALIDARG);
    CHECKHR(IWICBitmapFrameEncode_WritePixels(f, 3, 8, 24, px), WINCODEC_ERR_CODECTOOMANYSCANLINES);
    CHECKHR(IWICBitmapFrameEncode_WritePixels(f, 1, 8, 8, px), S_OK);
    CHECKHR(IWICBitmapFrameEncode_Commit(f), (HRESULT)0x88982f8fu /* WINCODEC_ERR_UNEXPECTEDSIZE */);
    CHECKHR(IWICBitmapFrameEncode_WritePixels(f, 1, 8, 8, px), S_OK);
    CHECKHR(IWICBitmapFrameEncode_Commit(f), S_OK);
    CHECKHR(IWICBitmapFrameEncode_Commit(f), WINCODEC_ERR_WRONGSTATE);
    CHECKHR(IWICBitmapEncoder_Commit(e), S_OK);
    CHECKHR(IWICBitmapEncoder_Commit(e), WINCODEC_ERR_WRONGSTATE);
    size_t n; BYTE *b = stream_bytes(s, &n);
    HRESULT hr; IWICBitmapDecoder *d = decode_bytes(b, n, &hr);
    CHECKHR(hr, S_OK);
    if (d) IWICBitmapDecoder_Release(d);
    free(b);
    IWICBitmapFrameEncode_Release(f); IPropertyBag2_Release(bag); IWICBitmapEncoder_Release(e); IStream_Release(s);
    /* JPEG quality out of range */
    if (jpeg_ok) {
        IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatJpeg, NULL, &e);
        s = mem_stream();
        IWICBitmapEncoder_Initialize(e, s, WICBitmapEncoderNoCache);
        IWICBitmapEncoder_CreateNewFrame(e, &f, &bag);
        pb.pstrName = (LPOLESTR)L"ImageQuality"; VariantInit(&v); V_VT(&v) = VT_R4; V_R4(&v) = 1.5f;
        CHECKHR(IPropertyBag2_Write(bag, 1, &pb, &v), S_OK);
        CHECKHR(IWICBitmapFrameEncode_Initialize(f, bag), E_INVALIDARG);
        IWICBitmapFrameEncode_Release(f); IPropertyBag2_Release(bag); IWICBitmapEncoder_Release(e); IStream_Release(s);
    }
}

/* ---- decoder errors ---- */
static void test_decoder_errors(void)
{
    IWICBitmapDecoder *d = NULL; HRESULT hr; UINT n;
    static const BYTE junk[] = "this is not an image at all";
    d = decode_bytes(junk, sizeof junk, &hr);
    CHECKHR(hr, WINCODEC_ERR_COMPONENTNOTFOUND);
    CHECK(!d);
    CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatWmp, NULL, &d), WINCODEC_ERR_COMPONENTNOTFOUND);
    CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatPng, NULL, &d), S_OK);
    CHECKHR(IWICBitmapDecoder_GetFrameCount(d, &n), S_OK);
    CHECK(n == 0);
    IStream *s = stream_of(junk, sizeof junk);
    DWORD caps = 99;
    CHECKHR(IWICBitmapDecoder_QueryCapability(d, s, &caps), S_OK);
    CHECK(caps == 0);
    CHECKHR(IWICBitmapDecoder_Initialize(d, s, WICDecodeMetadataCacheOnDemand), WINCODEC_ERR_UNKNOWNIMAGEFORMAT);
    IStream_Release(s);
    IWICBitmapDecoder_Release(d);
    CHECKHR(IWICImagingFactory_CreateDecoderFromFilename(fac, L"titania_no_such_image.png", NULL, GENERIC_READ, WICDecodeMetadataCacheOnDemand, &d), HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    /* a truncated PNG header */
    static const BYTE trunc[] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 'I', 'H' };
    d = decode_bytes(trunc, sizeof trunc, &hr);
    CHECKHR(hr, WINCODEC_ERR_UNKNOWNIMAGEFORMAT);
    /* from a file, by filename and by handle */
    BYTE px[4] = { 1, 2, 3, 255 };
    IWICBitmap *b = bitmap_of(1, 1, &GUID_WICPixelFormat32bppBGRA, 4, px);
    size_t len; BYTE *png = encode(&GUID_ContainerFormatPng, (IWICBitmapSource *)b, &GUID_WICPixelFormat32bppBGRA, NULL, 0, &len, NULL, NULL, 0);
    HANDLE fh = CreateFileA("titania_wic_test.png", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD wr; WriteFile(fh, png, (DWORD)len, &wr, NULL); CloseHandle(fh);
    CHECKHR(IWICImagingFactory_CreateDecoderFromFilename(fac, L"titania_wic_test.png", NULL, GENERIC_READ, WICDecodeMetadataCacheOnDemand, &d), S_OK);
    if (d) { BYTE o[4]; GUID g; UINT w, h; frame_pixels(d, 0, &g, &w, &h, o, 4, 4); CHECK(!memcmp(o, px, 4)); IWICBitmapDecoder_Release(d); d = NULL; }
    fh = CreateFileA("titania_wic_test.png", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECKHR(IWICImagingFactory_CreateDecoderFromFileHandle(fac, (ULONG_PTR)fh, NULL, WICDecodeMetadataCacheOnDemand, &d), S_OK);
    if (d) IWICBitmapDecoder_Release(d);
    CloseHandle(fh);
    DeleteFileA("titania_wic_test.png");
    free(png); IWICBitmap_Release(b);
}

/* ---- GIF ---- */
static size_t gif_lzw(BYTE *o, const BYTE *px, int n)
{
    /* minimum code size 2, 3-bit codes, a clear code before every pixel so the table never grows */
    size_t len = 0; unsigned bits = 0; int nb = 0;
    BYTE data[256]; size_t dl = 0;
    #define EMIT(c) do { bits |= (unsigned)(c) << nb; nb += 3; while (nb >= 8) { data[dl++] = (BYTE)bits; bits >>= 8; nb -= 8; } } while (0)
    for (int i = 0; i < n; i++) { EMIT(4); EMIT(px[i]); }
    EMIT(5);
    if (nb) data[dl++] = (BYTE)bits;
    #undef EMIT
    o[len++] = 2;
    o[len++] = (BYTE)dl; memcpy(o + len, data, dl); len += dl;
    o[len++] = 0;
    return len;
}
#ifndef _WIN64
/* review 116 F2: a GIF frame of 33000 x 33000 (1.09 GB of indices, past the 1 GiB one buffer may take in a 32-bit
 * process) decoded into the caller's buffer. Bug: the indices went into a std::vector, whose failed allocation
 * terminated the process */
static void test_gif_huge(void)
{
    BYTE gif[64]; size_t n = 0; HRESULT hr;
    memcpy(gif, "GIF89a", 6); n = 6;
    gif[n++] = 0xe8; gif[n++] = 0x80; gif[n++] = 0xe8; gif[n++] = 0x80;   /* 33000 x 33000 */
    gif[n++] = 0x80; gif[n++] = 0; gif[n++] = 0;                         /* global table of 2 */
    memset(gif + n, 0, 6); n += 6;
    static const BYTE imd[] = { 0x2c, 0, 0, 0, 0, 0xe8, 0x80, 0xe8, 0x80, 0 };
    memcpy(gif + n, imd, sizeof imd); n += sizeof imd;
    static const BYTE px[1] = { 1 };
    n += gif_lzw(gif + n, px, 1);
    gif[n++] = 0x3b;
    IWICBitmapDecoder *d = decode_bytes(gif, n, &hr);
    CHECKHR(hr, S_OK);
    if (!d) return;
    IWICBitmapFrameDecode *f = NULL;
    IWICBitmapDecoder_GetFrame(d, 0, &f);
    BYTE *buf = VirtualAlloc(NULL, 33000u * 33000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (f && buf) CHECKHR(IWICBitmapFrameDecode_CopyPixels(f, NULL, 33000, 33000u * 33000u, buf), E_OUTOFMEMORY);
    else if (!buf) printf("note: no 1.09 GB buffer for the GIF test\n");
    if (buf) VirtualFree(buf, 0, MEM_RELEASE);
    if (f) IWICBitmapFrameDecode_Release(f);
    IWICBitmapDecoder_Release(d);
}
#endif
static void test_gif(void)
{
    BYTE gif[512]; size_t n = 0; HRESULT hr;
    memcpy(gif, "GIF89a", 6); n = 6;
    gif[n++] = 4; gif[n++] = 0; gif[n++] = 3; gif[n++] = 0;   /* 4x3 */
    gif[n++] = 0x81; gif[n++] = 2; gif[n++] = 0;               /* global table of 4 */
    static const BYTE gpal[12] = { 0, 0, 0, 255, 0, 0, 0, 255, 0, 255, 255, 255 };
    memcpy(gif + n, gpal, 12); n += 12;
    static const BYTE netscape[] = { 0x21, 0xff, 11, 'N', 'E', 'T', 'S', 'C', 'A', 'P', 'E', '2', '.', '0', 3, 1, 5, 0, 0 };
    memcpy(gif + n, netscape, sizeof netscape); n += sizeof netscape;
    static const BYTE comment[] = { 0x21, 0xfe, 5, 'h', 'e', 'l', 'l', 'o', 0 };
    memcpy(gif + n, comment, sizeof comment); n += sizeof comment;
    /* frame 1: GCE delay 10, transparent index 3 */
    static const BYTE gce1[] = { 0x21, 0xf9, 4, 0x05, 10, 0, 3, 0 };
    memcpy(gif + n, gce1, sizeof gce1); n += sizeof gce1;
    static const BYTE imd1[] = { 0x2c, 0, 0, 0, 0, 4, 0, 3, 0, 0 };
    memcpy(gif + n, imd1, sizeof imd1); n += sizeof imd1;
    static const BYTE f1[12] = { 0, 1, 2, 3, 1, 1, 1, 1, 3, 2, 1, 0 };
    n += gif_lzw(gif + n, f1, 12);
    /* frame 2: delay 20, disposal 2, at (1,0), 2x4... interlaced, own palette */
    static const BYTE gce2[] = { 0x21, 0xf9, 4, 0x08, 20, 0, 0, 0 };
    memcpy(gif + n, gce2, sizeof gce2); n += sizeof gce2;
    static const BYTE imd2[] = { 0x2c, 1, 0, 0, 0, 2, 0, 3, 0, 0xc1 };
    memcpy(gif + n, imd2, sizeof imd2); n += sizeof imd2;
    static const BYTE lpal[12] = { 9, 9, 9, 8, 8, 8, 7, 7, 7, 6, 6, 6 };
    memcpy(gif + n, lpal, 12); n += 12;
    static const BYTE f2_stored[6] = { 0, 0, 2, 2, 1, 1 };   /* interlaced rows 0, 2, 1 */
    n += gif_lzw(gif + n, f2_stored, 6);
    gif[n++] = 0x3b;

    IWICBitmapDecoder *d = decode_bytes(gif, n, &hr);
    CHECKHR(hr, S_OK);
    if (!d) return;
    UINT fc = 0, w, h; GUID g; BYTE out[16];
    CHECKHR(IWICBitmapDecoder_GetFrameCount(d, &fc), S_OK);
    CHECK(fc == 2);
    frame_pixels(d, 0, &g, &w, &h, out, 4, 12);
    CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat8bppIndexed) && w == 4 && h == 3 && !memcmp(out, f1, 12));
    frame_pixels(d, 1, &g, &w, &h, out, 2, 6);
    CHECK(w == 2 && h == 3 && out[0] == 0 && out[2] == 1 && out[4] == 2);
    IWICBitmapFrameDecode *fr; IWICPalette *p; WICColor c[8]; UINT nc;
    IWICImagingFactory_CreatePalette(fac, &p);
    IWICBitmapDecoder_GetFrame(d, 0, &fr);
    CHECKHR(IWICBitmapFrameDecode_CopyPalette(fr, p), S_OK);
    IWICPalette_GetColors(p, 8, c, &nc);
    CHECK(nc == 4 && c[1] == 0xffff0000 && c[3] == 0x00ffffff);   /* the transparent entry */
    IWICMetadataQueryReader *q = NULL; PROPVARIANT v; PropVariantInit(&v);
    CHECKHR(IWICBitmapFrameDecode_GetMetadataQueryReader(fr, &q), S_OK);
    if (q) {
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/grctlext/Delay", &v), S_OK);
        CHECK(v.vt == VT_UI2 && v.uiVal == 10);
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/grctlext/TransparencyFlag", &v), S_OK);
        CHECK(v.vt == VT_BOOL && v.boolVal);
        IWICMetadataQueryReader_Release(q);
    }
    IWICBitmapFrameDecode_Release(fr);
    IWICBitmapDecoder_GetFrame(d, 1, &fr);
    IWICBitmapFrameDecode_GetMetadataQueryReader(fr, &q);
    if (q) {
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/grctlext/Delay", &v), S_OK); CHECK(v.uiVal == 20);
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/grctlext/Disposal", &v), S_OK); CHECK(v.vt == VT_UI1 && v.bVal == 2);
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/imgdesc/Left", &v), S_OK); CHECK(v.vt == VT_UI2 && v.uiVal == 1);
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/imgdesc/InterlaceFlag", &v), S_OK); CHECK(v.boolVal);
        IWICMetadataQueryReader_Release(q);
    }
    CHECKHR(IWICBitmapFrameDecode_CopyPalette(fr, p), S_OK);
    IWICPalette_GetColors(p, 8, c, &nc); CHECK(nc == 4 && c[0] == 0xff090909);
    /* the block reader GDI+ walks */
    IWICMetadataBlockReader *br = NULL; UINT bc;
    CHECKHR(IWICBitmapFrameDecode_QueryInterface(fr, &IID_IWICMetadataBlockReader, (void **)&br), S_OK);
    if (br) {
        IWICMetadataReader *r = NULL; GUID mf;
        IWICMetadataBlockReader_GetCount(br, &bc); CHECK(bc == 2);
        CHECKHR(IWICMetadataBlockReader_GetReaderByIndex(br, 1, &r), S_OK);
        if (r) {
            IWICMetadataReader_GetMetadataFormat(r, &mf); CHECK(IsEqualGUID(&mf, &GUID_MetadataFormatGCE));
            PROPVARIANT id; PropVariantInit(&id); id.vt = VT_LPWSTR; id.pwszVal = (LPWSTR)L"Delay";
            CHECKHR(IWICMetadataReader_GetValue(r, NULL, &id, &v), S_OK); CHECK(v.uiVal == 20);
            id.pwszVal = (LPWSTR)L"Nope";
            CHECKHR(IWICMetadataReader_GetValue(r, NULL, &id, &v), WINCODEC_ERR_PROPERTYNOTFOUND);
            IWICMetadataReader_Release(r);
        }
        CHECKHR(IWICMetadataBlockReader_GetReaderByIndex(br, 5, &r), E_INVALIDARG);
        IWICMetadataBlockReader_Release(br);
    }
    IWICBitmapFrameDecode_Release(fr);
    /* decoder-level metadata: logical screen, NETSCAPE loop count, comment */
    CHECKHR(IWICBitmapDecoder_GetMetadataQueryReader(d, &q), S_OK);
    if (q) {
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/logscrdesc/Width", &v), S_OK); CHECK(v.uiVal == 4);
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/appext/Application", &v), S_OK);
        CHECK(v.vt == (VT_VECTOR | VT_UI1) && v.caub.cElems == 11 && !memcmp(v.caub.pElems, "NETSCAPE2.0", 11));
        PropVariantClear(&v);
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/appext/Data", &v), S_OK);
        CHECK(v.vt == (VT_VECTOR | VT_UI1) && v.caub.cElems == 4 && v.caub.pElems[0] == 3 && v.caub.pElems[1] == 1 && v.caub.pElems[2] == 5);
        PropVariantClear(&v);
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/commentext/TextEntry", &v), S_OK);
        CHECK(v.vt == VT_LPSTR && !strcmp(v.pszVal, "hello"));
        PropVariantClear(&v);
        IEnumString *es = NULL; LPOLESTR name; ULONG got; int count = 0;
        CHECKHR(IWICMetadataQueryReader_GetEnumerator(q, &es), S_OK);
        while (es && IEnumString_Next(es, 1, &name, &got) == S_OK) { if (count == 0) CHECK(!wcscmp(name, L"/logscrdesc")); count++; CoTaskMemFree(name); }
        CHECK(count == 3);
        if (es) IEnumString_Release(es);
        GUID cf; IWICMetadataQueryReader_GetContainerFormat(q, &cf); CHECK(IsEqualGUID(&cf, &GUID_ContainerFormatGif));
        IWICMetadataQueryReader_Release(q);
    }
    CHECKHR(IWICBitmapDecoder_CopyPalette(d, p), S_OK);
    IWICPalette_GetColors(p, 8, c, &nc); CHECK(nc == 4 && c[2] == 0xff00ff00 && c[3] == 0xffffffff);   /* no transparency in the global table */
    IWICPalette_Release(p);
    IWICBitmapDecoder_Release(d);
}

/* ---- ICO ---- */
static void test_ico(void)
{
    BYTE ico[1024]; size_t n = 0; HRESULT hr;
    /* entry 0: 2x2 32bpp with alpha; entry 1: 2x2 24bpp with an AND mask; entry 2: PNG */
    BYTE px[4] = { 10, 20, 30, 255 };
    IWICBitmap *b = bitmap_of(1, 1, &GUID_WICPixelFormat32bppBGRA, 4, px);
    size_t plen; BYTE *png = encode(&GUID_ContainerFormatPng, (IWICBitmapSource *)b, &GUID_WICPixelFormat32bppBGRA, NULL, 0, &plen, NULL, NULL, 0);
    IWICBitmap_Release(b);
    UINT size0 = 40 + 16 + 8, size1 = 40 + 16 + 8;
    UINT off0 = 6 + 48, off1 = off0 + size0, off2 = off1 + size1;
    BYTE hdr[6] = { 0, 0, 1, 0, 3, 0 };
    memcpy(ico, hdr, 6); n = 6;
    BYTE e0[16] = { 2, 2, 0, 0, 1, 0, 32, 0 }; memcpy(e0 + 8, &size0, 4); memcpy(e0 + 12, &off0, 4);
    BYTE e1[16] = { 2, 2, 0, 0, 1, 0, 24, 0 }; memcpy(e1 + 8, &size1, 4); memcpy(e1 + 12, &off1, 4);
    BYTE e2[16] = { 1, 1, 0, 0, 1, 0, 32, 0 }; UINT pl = (UINT)plen; memcpy(e2 + 8, &pl, 4); memcpy(e2 + 12, &off2, 4);
    memcpy(ico + n, e0, 16); n += 16; memcpy(ico + n, e1, 16); n += 16; memcpy(ico + n, e2, 16); n += 16;
    BITMAPINFOHEADER bih = { sizeof bih, 2, 4, 1, 32, BI_RGB };
    memcpy(ico + n, &bih, 40); n += 40;
    DWORD xor0[4] = { 0x80010203, 0xff040506, 0x00000000, 0xffffffff };   /* bottom-up */
    memcpy(ico + n, xor0, 16); n += 16;
    memset(ico + n, 0, 8); n += 8;
    bih.biBitCount = 24;
    memcpy(ico + n, &bih, 40); n += 40;
    BYTE xor1[16] = { 1, 2, 3, 4, 5, 6, 0, 0, 7, 8, 9, 10, 11, 12, 0, 0 };   /* rows of 6 bytes padded to 8 */
    memcpy(ico + n, xor1, 16); n += 16;
    BYTE and1[8] = { 0x40, 0, 0, 0, 0x80, 0, 0, 0 };   /* bottom row: pixel 1 transparent; top row: pixel 0 */
    memcpy(ico + n, and1, 8); n += 8;
    memcpy(ico + n, png, plen); n += plen;
    free(png);
    IWICBitmapDecoder *d = decode_bytes(ico, n, &hr);
    CHECKHR(hr, S_OK);
    if (!d) return;
    UINT fc, w, h; GUID g; DWORD out[4];
    IWICBitmapDecoder_GetFrameCount(d, &fc); CHECK(fc == 3);
    frame_pixels(d, 0, &g, &w, &h, (BYTE *)out, 8, 16);
    CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat32bppBGRA) && w == 2 && h == 2);
    CHECK(out[0] == 0x00000000 && out[1] == 0xffffffff && out[2] == 0x80010203 && out[3] == 0xff040506);
    frame_pixels(d, 1, &g, &w, &h, (BYTE *)out, 8, 16);
    CHECK(out[0] == 0 && out[1] == 0xff0c0b0a && out[2] == 0xff030201 && out[3] == 0);
    frame_pixels(d, 2, &g, &w, &h, (BYTE *)out, 4, 4);
    CHECK(w == 1 && h == 1 && out[0] == 0xff1e140a);
    IWICBitmapDecoder_Release(d);

    /* Audit 1.17: malformed ICO with biSize = 0xFFFFFFFC (32-bit wrap in pal_off = biSize + ncol*4) */
    {
        BYTE bad[6 + 16 + 64];
        memset(bad, 0, sizeof bad);
        BYTE bhdr[6] = { 0, 0, 1, 0, 1, 0 };
        memcpy(bad, bhdr, 6);
        UINT bsz = 64, boff = 22;
        BYTE be[16] = { 2, 2, 0, 0, 1, 0, 8, 0 };
        memcpy(be + 8, &bsz, 4); memcpy(be + 12, &boff, 4);
        memcpy(bad + 6, be, 16);
        BITMAPINFOHEADER bbih = { 0xFFFFFFFCu, 2, 4, 1, 8, BI_RGB };
        bbih.biClrUsed = 1;
        memcpy(bad + 22, &bbih, 40);
        IWICBitmapDecoder *bd = decode_bytes(bad, sizeof bad, &hr);
        if (bd) {
            IWICBitmapFrameDecode *bfr = NULL;
            HRESULT fhr = IWICBitmapDecoder_GetFrame(bd, 0, &bfr);
            if (SUCCEEDED(fhr) && bfr) {
                BYTE bout[16];
                fhr = IWICBitmapFrameDecode_CopyPixels(bfr, NULL, 8, sizeof bout, bout);
                IWICBitmapFrameDecode_Release(bfr);
            }
            CHECK(fhr == WINCODEC_ERR_BADIMAGE);
            IWICBitmapDecoder_Release(bd);
        } else {
            CHECK(hr == WINCODEC_ERR_BADIMAGE);
        }
    }
}

/* ---- TIFF ---- */
static void put16(BYTE *p, WORD v) { memcpy(p, &v, 2); }
static void put32(BYTE *p, DWORD v) { memcpy(p, &v, 4); }
static size_t tiff_entry(BYTE *p, WORD tag, WORD type, DWORD count, DWORD val)
{
    put16(p, tag); put16(p + 2, type); put32(p + 4, count);
    if (type == 3 && count == 1) { put32(p + 8, 0); put16(p + 8, (WORD)val); } else put32(p + 8, val);
    return 12;
}
static void test_tiff(void)
{
    BYTE t[512]; HRESULT hr;
    memset(t, 0, sizeof t);
    t[0] = 'I'; t[1] = 'I'; put16(t + 2, 42); put32(t + 4, 8);
    /* IFD0: 2x2 RGB uncompressed, pixels at 200; IFD1: 4x1 gray PackBits at 300 */
    size_t o = 8; put16(t + o, 9); o += 2;
    o += tiff_entry(t + o, 256, 3, 1, 2); o += tiff_entry(t + o, 257, 3, 1, 2); o += tiff_entry(t + o, 258, 3, 1, 8);
    o += tiff_entry(t + o, 259, 3, 1, 1); o += tiff_entry(t + o, 262, 3, 1, 2); o += tiff_entry(t + o, 273, 4, 1, 200);
    o += tiff_entry(t + o, 277, 3, 1, 3); o += tiff_entry(t + o, 278, 3, 1, 2); o += tiff_entry(t + o, 279, 4, 1, 12);
    put32(t + o, 124); o += 4;
    o = 124; put16(t + o, 8); o += 2;
    o += tiff_entry(t + o, 256, 3, 1, 4); o += tiff_entry(t + o, 257, 3, 1, 1); o += tiff_entry(t + o, 258, 3, 1, 8);
    o += tiff_entry(t + o, 259, 3, 1, 32773); o += tiff_entry(t + o, 262, 3, 1, 1); o += tiff_entry(t + o, 273, 4, 1, 300);
    o += tiff_entry(t + o, 278, 3, 1, 1); o += tiff_entry(t + o, 279, 4, 1, 4);
    put32(t + o, 0);
    static const BYTE rgb[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    memcpy(t + 200, rgb, 12);
    static const BYTE pb[4] = { 0xfd, 0x55, 0x00, 0xaa };   /* run of 4 x 0x55... then literal: decoded 0x55 x4 */
    memcpy(t + 300, pb, 4);
    IWICBitmapDecoder *d = decode_bytes(t, 320, &hr);
    CHECKHR(hr, S_OK);
    if (!d) return;
    UINT fc, w, h; GUID g; BYTE out[16];
    IWICBitmapDecoder_GetFrameCount(d, &fc); CHECK(fc == 2);
    frame_pixels(d, 0, &g, &w, &h, out, 6, 12);
    CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat24bppBGR) && w == 2 && h == 2 && out[0] == 3 && out[1] == 2 && out[2] == 1 && out[11] == 10);
    frame_pixels(d, 1, &g, &w, &h, out, 4, 4);
    CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat8bppGray) && w == 4 && out[0] == 0x55 && out[3] == 0x55);
    IWICBitmapFrameDecode *fr; IWICMetadataQueryReader *q = NULL; PROPVARIANT v; PropVariantInit(&v);
    IWICBitmapDecoder_GetFrame(d, 0, &fr);
    CHECKHR(IWICBitmapFrameDecode_GetMetadataQueryReader(fr, &q), S_OK);
    if (q) {
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(q, L"/ifd/{ushort=277}", &v), S_OK);
        CHECK(v.vt == VT_UI2 && v.uiVal == 3);
        IWICMetadataQueryReader_Release(q);
    }
    IWICBitmapFrameDecode_Release(fr);
    IWICBitmapDecoder_Release(d);
}

/* ---- DDS ---- */
static void test_dds(void)
{
    BYTE dds[256]; HRESULT hr;
    memset(dds, 0, sizeof dds);
    memcpy(dds, "DDS ", 4); put32(dds + 4, 124); put32(dds + 8, 0x1007 | 0x20000);
    put32(dds + 12, 4); put32(dds + 16, 4); put32(dds + 28, 1);
    put32(dds + 76, 32); put32(dds + 80, 4); memcpy(dds + 84, "DXT1", 4);
    /* one BC1 block: c0 = white (0xffff), c1 = black, indices: row0 all 0, row1 all 1, row2 all 2, row3 all 3 */
    BYTE blk[8] = { 0xff, 0xff, 0, 0, 0x00, 0x55, 0xaa, 0xff };
    memcpy(dds + 128, blk, 8);
    IWICBitmapDecoder *d = decode_bytes(dds, 136, &hr);
    CHECKHR(hr, S_OK);
    if (d) {
        UINT fc, w, h; GUID g; DWORD out[16];
        IWICBitmapDecoder_GetFrameCount(d, &fc); CHECK(fc == 1);
        frame_pixels(d, 0, &g, &w, &h, (BYTE *)out, 16, 64);
        CHECK(IsEqualGUID(&g, &GUID_WICPixelFormat32bppPBGRA) && w == 4 && h == 4);
        CHECK(out[0] == 0xffffffff && out[4] == 0xff000000 && out[8] == 0xffaaaaaa && out[12] == 0xff555555);
        IWICDdsDecoder *dd = NULL; WICDdsParameters prm;
        CHECKHR(IWICBitmapDecoder_QueryInterface(d, &IID_IWICDdsDecoder, (void **)&dd), S_OK);
        if (dd) {
            CHECKHR(IWICDdsDecoder_GetParameters(dd, &prm), S_OK);
            CHECK(prm.Width == 4 && prm.Height == 4 && prm.MipLevels == 1 && prm.ArraySize == 1 && prm.DxgiFormat == DXGI_FORMAT_BC1_UNORM && prm.Dimension == WICDdsTexture2D);
            IWICBitmapFrameDecode *fr = NULL;
            CHECKHR(IWICDdsDecoder_GetFrame(dd, 0, 1, 0, &fr), E_INVALIDARG);
            CHECKHR(IWICDdsDecoder_GetFrame(dd, 0, 0, 0, &fr), S_OK);
            if (fr) {
                IWICDdsFrameDecode *df = NULL; WICDdsFormatInfo fi; BYTE raw[8];
                CHECKHR(IWICBitmapFrameDecode_QueryInterface(fr, &IID_IWICDdsFrameDecode, (void **)&df), S_OK);
                if (df) {
                    CHECKHR(IWICDdsFrameDecode_GetFormatInfo(df, &fi), S_OK);
                    CHECK(fi.BytesPerBlock == 8 && fi.BlockWidth == 4 && fi.BlockHeight == 4);
                    CHECKHR(IWICDdsFrameDecode_GetSizeInBlocks(df, &w, &h), S_OK); CHECK(w == 1 && h == 1);
                    CHECKHR(IWICDdsFrameDecode_CopyBlocks(df, NULL, 8, 8, raw), S_OK);
                    CHECK(!memcmp(raw, blk, 8));
                    IWICDdsFrameDecode_Release(df);
                }
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICDdsDecoder_Release(dd);
        }
        IWICBitmapDecoder_Release(d);
    }
    /* uncompressed A8R8G8B8 DDS is rejected with WINCODEC_ERR_BADHEADER on Win11 WIC DDS decoder */
    memset(dds, 0, sizeof dds);
    memcpy(dds, "DDS ", 4); put32(dds + 4, 124); put32(dds + 8, 0x1007 | 0x20000);
    put32(dds + 12, 2); put32(dds + 16, 2); put32(dds + 28, 2);
    put32(dds + 76, 32); put32(dds + 80, 0x41); put32(dds + 88, 32);
    put32(dds + 92, 0xff0000); put32(dds + 96, 0xff00); put32(dds + 100, 0xff); put32(dds + 104, 0xff000000);
    DWORD pix[5] = { 0x80112233, 0xff445566, 0x00000000, 0xffffffff, 0x7f010203 };
    memcpy(dds + 128, pix, 20);
    d = decode_bytes(dds, 148, &hr);
    CHECKHR(hr, WINCODEC_ERR_BADHEADER);
    if (d) IWICBitmapDecoder_Release(d);
}

/* ---- malformed files: sizes and lengths taken from the file must never reach memory unchecked ---- */
/* decodes from memory that ends right before a PAGE_NOACCESS page, so any over-read faults */
static IWICBitmapDecoder *decode_guarded(const void *data, size_t n, HRESULT *phr, BYTE **base)
{
    size_t span = (n + 4095) & ~(size_t)4095;
    BYTE *m = VirtualAlloc(NULL, span + 4096, MEM_RESERVE, PAGE_NOACCESS);
    VirtualAlloc(m, span, MEM_COMMIT, PAGE_READWRITE);
    BYTE *p = m + span - n;
    memcpy(p, data, n);
    IWICStream *s = NULL; IWICBitmapDecoder *d = NULL;
    IWICImagingFactory_CreateStream(fac, &s);
    IWICStream_InitializeFromMemory(s, p, (DWORD)n);
    *phr = IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)s, NULL, WICDecodeMetadataCacheOnDemand, &d);
    IWICStream_Release(s);
    *base = m;
    return d;
}
static void test_malformed(void)
{
    HRESULT hr; IWICBitmapDecoder *d; IWICBitmapFrameDecode *fr; BYTE *base;
    /* BMP RLE8, width 0x40000001: the 32bppBGR row is 0x100000004 bytes. Bug: CopyPixels truncated the
     * row size to 32 bits (4), accepted stride 4 and the decoder cleared 16 GiB of the caller's buffer. */
    BYTE bmp[14 + 40 + 4 + 2]; memset(bmp, 0, sizeof bmp);
    bmp[0] = 'B'; bmp[1] = 'M'; put32(bmp + 2, sizeof bmp); put32(bmp + 10, 14 + 40 + 4);
    put32(bmp + 14, 40); put32(bmp + 18, 0x40000001); put32(bmp + 22, 1); put16(bmp + 26, 1); put16(bmp + 28, 8);
    put32(bmp + 30, BI_RLE8); put32(bmp + 46, 1);
    bmp[58] = 0; bmp[59] = 1;   /* end of bitmap */
    d = decode_bytes(bmp, sizeof bmp, &hr);
    CHECKHR(hr, S_OK);
    if (d) {
        BYTE px[4];
        fr = NULL; IWICBitmapDecoder_GetFrame(d, 0, &fr);
        if (fr) { CHECKHR(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 4, 4, px), E_INVALIDARG); IWICBitmapFrameDecode_Release(fr); }
        IWICBitmapDecoder_Release(d);
    }
    /* BMP with biSize 0xfffffff8. Bug: on i386 the header size check wrapped and the decoder read the
     * 40-byte header fields past the end of a 26-byte file. */
    BYTE bmp2[26]; memset(bmp2, 0, sizeof bmp2);
    bmp2[0] = 'B'; bmp2[1] = 'M'; put32(bmp2 + 14, 0xfffffff8);
    d = decode_guarded(bmp2, sizeof bmp2, &hr, &base);
    CHECKHR(hr, WINCODEC_ERR_UNKNOWNIMAGEFORMAT);   /* no known header size (Win11 26100) */
    if (d) IWICBitmapDecoder_Release(d);
    VirtualFree(base, 0, MEM_RELEASE);
    /* 8bpp 32x1 BMP whose pixel data offset is 0xfffffff0. Bug: on i386 offset + row size wrapped, passed
     * the "row inside the file" check and the row was copied from 16 bytes before the file. */
    BYTE bmp3[14 + 40 + 4]; memset(bmp3, 0, sizeof bmp3);
    bmp3[0] = 'B'; bmp3[1] = 'M'; put32(bmp3 + 10, 0xfffffff0);
    put32(bmp3 + 14, 40); put32(bmp3 + 18, 32); put32(bmp3 + 22, 1); put16(bmp3 + 26, 1); put16(bmp3 + 28, 8); put32(bmp3 + 46, 1);
    d = decode_bytes(bmp3, sizeof bmp3, &hr);
    CHECKHR(hr, S_OK);
    if (d) {
        BYTE px[32]; memset(px, 0xcc, sizeof px);
        fr = NULL; IWICBitmapDecoder_GetFrame(d, 0, &fr);
        if (fr) { CHECKHR(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 32, 32, px), S_OK); IWICBitmapFrameDecode_Release(fr); }
        CHECK(px[0] == 0 && px[31] == 0);   /* a row outside the file reads as zeros */
        IWICBitmapDecoder_Release(d);
    }
#ifndef _WIN64
    /* 8bpp 65536 x 65536 BMP, a 1x1 sub-rectangle. Bug: the full-frame cache size (4 GiB) wrapped to 0
     * in 32-bit size_t and the decoder wrote rows into an empty buffer. */
    BYTE big[14 + 40 + 4]; memset(big, 0, sizeof big);
    big[0] = 'B'; big[1] = 'M'; put32(big + 10, sizeof big);
    put32(big + 14, 40); put32(big + 18, 65536); put32(big + 22, 65536); put16(big + 26, 1); put16(big + 28, 8); put32(big + 46, 1);
    d = decode_bytes(big, sizeof big, &hr);
    CHECKHR(hr, S_OK);
    if (d) {
        BYTE px[1]; WICRect rc = { 0, 0, 1, 1 };
        fr = NULL; IWICBitmapDecoder_GetFrame(d, 0, &fr);
        if (fr) { CHECKHR(IWICBitmapFrameDecode_CopyPixels(fr, &rc, 1, 1, px), E_OUTOFMEMORY); IWICBitmapFrameDecode_Release(fr); }
        IWICBitmapDecoder_Release(d);
    }
#endif
    /* ICO DIB entry with biBitCount 0, 1M pixels wide. Bug: the XOR row size was 0, so the bounds check
     * passed and the 1bpp unpacking read 128 KiB past the entry. */
    BYTE ico[6 + 16 + 44]; memset(ico, 0, sizeof ico);
    put16(ico + 2, 1); put16(ico + 4, 1);
    put32(ico + 6 + 8, 44); put32(ico + 6 + 12, 22);
    put32(ico + 22, 40); put32(ico + 26, 1 << 20); put32(ico + 30, 2); put16(ico + 34, 1); put16(ico + 36, 0);
    d = decode_guarded(ico, sizeof ico, &hr, &base);
    CHECKHR(hr, S_OK);
    if (d) {
        BYTE *px = malloc(4 << 20);
        fr = NULL; IWICBitmapDecoder_GetFrame(d, 0, &fr);
        if (fr) { CHECKHR(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 4 << 20, 4 << 20, px), WINCODEC_ERR_BADIMAGE); IWICBitmapFrameDecode_Release(fr); }
        free(px);
        IWICBitmapDecoder_Release(d);
    }
    VirtualFree(base, 0, MEM_RELEASE);
    /* TIFF RGB, 4096 x 1, SamplesPerPixel 0x100000, predictor 2. Bug: the 2^32-byte sample row wrapped to
     * 0 in 32 bits and the predictor wrote 4 GiB into an empty strip buffer. */
    BYTE t[256]; memset(t, 0, sizeof t);
    t[0] = 'I'; t[1] = 'I'; put16(t + 2, 42); put32(t + 4, 8);
    size_t o = 8; put16(t + o, 9); o += 2;
    o += tiff_entry(t + o, 256, 3, 1, 4096); o += tiff_entry(t + o, 257, 3, 1, 1); o += tiff_entry(t + o, 258, 3, 1, 8);
    o += tiff_entry(t + o, 259, 3, 1, 1); o += tiff_entry(t + o, 262, 3, 1, 2); o += tiff_entry(t + o, 273, 4, 1, 200);
    o += tiff_entry(t + o, 277, 4, 1, 0x100000); o += tiff_entry(t + o, 279, 4, 1, 16); o += tiff_entry(t + o, 317, 3, 1, 2);
    put32(t + o, 0);
    d = decode_bytes(t, sizeof t, &hr);
    CHECKHR(hr, S_OK);
    if (d) {
        BYTE *px = malloc(4096 * 4);
        fr = NULL; IWICBitmapDecoder_GetFrame(d, 0, &fr);
        if (fr) { CHECKHR(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 4096 * 4, 4096 * 4, px), WINCODEC_ERR_BADIMAGE); IWICBitmapFrameDecode_Release(fr); }
        free(px);
        IWICBitmapDecoder_Release(d);
    }
    /* review R2: TIFF RGBA, 4096 x 4096, SamplesPerPixel 65535: a 64 MiB frame whose samples need 1 TiB. Bug: the
     * sample buffer was reserved in a std::vector, and the failed allocation terminated the process (32-bit:
     * WINCODEC_ERR_BADIMAGE); now E_OUTOFMEMORY */
    memset(t, 0, sizeof t);
    t[0] = 'I'; t[1] = 'I'; put16(t + 2, 42); put32(t + 4, 8);
    o = 8; put16(t + o, 8); o += 2;
    o += tiff_entry(t + o, 256, 3, 1, 4096); o += tiff_entry(t + o, 257, 3, 1, 4096); o += tiff_entry(t + o, 258, 3, 1, 8);
    o += tiff_entry(t + o, 259, 3, 1, 1); o += tiff_entry(t + o, 262, 3, 1, 2); o += tiff_entry(t + o, 273, 4, 1, 200);
    o += tiff_entry(t + o, 277, 3, 1, 65535); o += tiff_entry(t + o, 279, 4, 1, 16);
    put32(t + o, 0);
    d = decode_bytes(t, sizeof t, &hr);
    CHECKHR(hr, S_OK);
    if (d) {
        BYTE *px = malloc((size_t)4096 * 4096 * 4);
        fr = NULL; IWICBitmapDecoder_GetFrame(d, 0, &fr);
        if (fr && px) { CHECKHR(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 4096 * 4, 4096 * 4096 * 4, px), E_OUTOFMEMORY); }
        if (fr) IWICBitmapFrameDecode_Release(fr);
        free(px);
        IWICBitmapDecoder_Release(d);
    }
    /* DDS DX10 R32G32B32A32_FLOAT, 2^30 x 2^30. Bug: the 2^64-byte surface size wrapped to 0, the
     * "fits in the file" check passed and CopyBlocks read 8 GiB past the data. */
    BYTE dds[148 + 16]; memset(dds, 0, sizeof dds);
    memcpy(dds, "DDS ", 4); put32(dds + 4, 124); put32(dds + 8, 0x1007);
    put32(dds + 12, 1u << 30); put32(dds + 16, 1u << 30);
    put32(dds + 76, 32); put32(dds + 80, 4); memcpy(dds + 84, "DX10", 4);
    put32(dds + 128, DXGI_FORMAT_R32G32B32A32_FLOAT); put32(dds + 132, 3); put32(dds + 140, 1);
    d = decode_bytes(dds, sizeof dds, &hr);
    CHECKHR(hr, WINCODEC_ERR_BADHEADER);
    if (d) {
        IWICDdsDecoder *dd = NULL;
        IWICBitmapDecoder_QueryInterface(d, &IID_IWICDdsDecoder, (void **)&dd);
        fr = NULL; if (dd) IWICDdsDecoder_GetFrame(dd, 0, 0, 0, &fr);
        if (fr) {
            IWICDdsFrameDecode *df = NULL; BYTE blk[16]; WICRect rc = { 1 << 29, 0, 1, 1 };
            IWICBitmapFrameDecode_QueryInterface(fr, &IID_IWICDdsFrameDecode, (void **)&df);
            if (df) { IWICDdsFrameDecode_CopyBlocks(df, &rc, 16, 16, blk); IWICDdsFrameDecode_Release(df); }
            IWICBitmapFrameDecode_Release(fr);
        }
        if (dd) IWICDdsDecoder_Release(dd);
        IWICBitmapDecoder_Release(d);
    }
    /* DDS DX10 B8G8R8A8 1x1 with ArraySize 0xffffffff and one texel of data. Bug: the parser built all
     * 4 billion frames before checking the file size (minutes of work, then out of memory). */
    put32(dds + 12, 1); put32(dds + 16, 1);
    put32(dds + 128, DXGI_FORMAT_B8G8R8A8_UNORM); put32(dds + 140, 0xffffffff);
    d = decode_bytes(dds, 152, &hr);
    CHECKHR(hr, WINCODEC_ERR_BADHEADER);
    if (d) IWICBitmapDecoder_Release(d);
    /* JPEG with a COM segment of length 0. Bug: the comment reader took len - 2 = SIZE_MAX - 1 bytes. */
    if (jpeg_ok) {
        BYTE gray[64]; for (int i = 0; i < 64; i++) gray[i] = (BYTE)(i * 4);
        IWICBitmap *gb = bitmap_of(8, 8, &GUID_WICPixelFormat8bppGray, 8, gray);
        size_t n; BYTE *jpg = encode(&GUID_ContainerFormatJpeg, (IWICBitmapSource *)gb, &GUID_WICPixelFormat8bppGray, NULL, 0, &n, NULL, NULL, 0);
        IWICBitmap_Release(gb);
        BYTE *bad = malloc(n + 4);
        bad[0] = 0xff; bad[1] = 0xd8; bad[2] = 0xff; bad[3] = 0xfe; bad[4] = 0; bad[5] = 0;
        memcpy(bad + 6, jpg + 2, n - 2);
        d = decode_bytes(bad, n + 4, &hr);
        CHECKHR(hr, S_OK);
        if (d) {
            IWICMetadataQueryReader *q = NULL;
            fr = NULL; IWICBitmapDecoder_GetFrame(d, 0, &fr);
            if (fr) {
                CHECKHR(IWICBitmapFrameDecode_GetMetadataQueryReader(fr, &q), S_OK);
                if (q) IWICMetadataQueryReader_Release(q);
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(d);
        }
        free(bad); free(jpg);
    }
}

/* ---- a real PNG declaring a huge image: 65536 x (2^31 - 1) RGBA, 512 TiB decoded, with data for its first
 * two rows only. Bug: CopyPixels of a sub-rectangle decoded the whole frame into a cache; the build has no
 * exceptions, so the failed std::vector allocation aborted the process. Now the rows asked for are
 * decoded on their own (non-interlaced PNG), and a frame that can only be decoded whole fails with
 * E_OUTOFMEMORY when its cache cannot be allocated. */
static DWORD png_crc(const BYTE *p, size_t n)
{
    DWORD c = 0xffffffff;
    for (size_t i = 0; i < n; i++) { c ^= p[i]; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1))); }
    return ~c;
}
static void put_be32(BYTE *p, DWORD v) { p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v; }
static size_t png_chunk(BYTE *out, const char *type, const BYTE *d, DWORD len)
{
    put_be32(out, len); memcpy(out + 4, type, 4); if (len) memcpy(out + 8, d, len);
    put_be32(out + 8 + len, png_crc(out + 4, len + 4));
    return 12 + len;
}
static BYTE *huge_png(BOOL interlaced, size_t *n)
{
    const DWORD w = 65536, rows = 2, row = 1 + w * 4, raw = rows * row;
    BYTE *z = malloc(raw + raw / 65535 * 5 + 64), *png = malloc(raw + raw / 65535 * 5 + 256);
    size_t zl = 0;
    z[zl++] = 0x78; z[zl++] = 0x01;
    BYTE *data = malloc(raw);
    for (DWORD y = 0; y < rows; y++) {
        BYTE *r = data + (size_t)y * row; r[0] = 0;   /* filter none */
        for (DWORD x = 0; x < w; x++) { r[1 + 4 * x] = 0x11; r[2 + 4 * x] = (BYTE)(0x22 + y); r[3 + 4 * x] = 0x33; r[4 + 4 * x] = 0x44; }
    }
    for (DWORD o = 0; o < raw;) {   /* stored deflate blocks, none final: the stream goes on past these rows */
        DWORD k = raw - o < 65535 ? raw - o : 65535;
        z[zl++] = 0; z[zl++] = (BYTE)k; z[zl++] = (BYTE)(k >> 8); z[zl++] = (BYTE)~k; z[zl++] = (BYTE)(~k >> 8);
        memcpy(z + zl, data + o, k); zl += k; o += k;
    }
    free(data);
    static const BYTE sig[8] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };
    BYTE ihdr[13];
    put_be32(ihdr, w); put_be32(ihdr + 4, 0x7fffffff); ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = (BYTE)interlaced;
    size_t pl = 0;
    memcpy(png, sig, 8); pl = 8;
    pl += png_chunk(png + pl, "IHDR", ihdr, 13);
    pl += png_chunk(png + pl, "IDAT", z, (DWORD)zl);
    pl += png_chunk(png + pl, "IEND", NULL, 0);
    free(z);
    *n = pl;
    return png;
}
static void test_huge_png(void)
{
    size_t n; HRESULT hr;
    BYTE *png = huge_png(FALSE, &n);
    IWICBitmapDecoder *d = decode_bytes(png, n, &hr);
    CHECKHR(hr, S_OK);
    if (d) {
        IWICBitmapFrameDecode *f = NULL;
        CHECKHR(IWICBitmapDecoder_GetFrame(d, 0, &f), S_OK);
        UINT w = 0, h = 0;
        IWICBitmapFrameDecode_GetSize(f, &w, &h);
        CHECK(w == 65536 && h == 0x7fffffff);
        BYTE px[12] = { 0 };
        WICRect rc = { 5, 1, 3, 1 };   /* in the second row */
        CHECKHR(IWICBitmapFrameDecode_CopyPixels(f, &rc, 12, 12, px), S_OK);
        CHECK(px[0] == 0x33 && px[1] == 0x23 && px[2] == 0x11 && px[3] == 0x44 && px[8] == 0x33 && px[11] == 0x44);
        /* rows past the data: the PNG is truncated there */
        WICRect deep = { 0, 1000, 1, 1 };
        CHECKHR(IWICBitmapFrameDecode_CopyPixels(f, &deep, 4, 4, px), WINCODEC_ERR_BADIMAGE);
        IWICBitmapFrameDecode_Release(f);
        IWICBitmapDecoder_Release(d);
    }
    free(png);
    /* review R2: an ICO whose PNG entry declares 65536 x 32768 at 16 bits per channel: the frame (32bppBGRA, 8 GiB)
     * is decoded whole, and the PNG's own rows (16 GiB) are past what one buffer may take. Bug: the sizes were
     * multiplied in size_t (a 32-bit process wrapped them to a small buffer the decode overran) and allocated in
     * a std::vector (a 64-bit process terminated or zero-filled 16 GiB) */
    {
        static const BYTE sig[8] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };
        BYTE ico[6 + 16 + 8 + 25 + 12]; memset(ico, 0, sizeof ico);
        BYTE ihdr[13];
        put_be32(ihdr, 65536); put_be32(ihdr + 4, 32768); ihdr[8] = 16; ihdr[9] = 6; ihdr[10] = ihdr[11] = ihdr[12] = 0;
        size_t pl = 22;
        memcpy(ico + pl, sig, 8); pl += 8;
        pl += png_chunk(ico + pl, "IHDR", ihdr, 13);
        pl += png_chunk(ico + pl, "IEND", NULL, 0);
        ico[2] = 1; ico[4] = 1;                                       /* type icon, one image */
        ico[6 + 4] = 1; ico[6 + 6] = 32;                              /* planes, bit count */
        ico[6 + 8] = (BYTE)(pl - 22); ico[6 + 12] = 22;               /* bytes, offset */
        d = decode_bytes(ico, pl, &hr);
        CHECKHR(hr, S_OK);
        if (d) {
            IWICBitmapFrameDecode *f = NULL;
            CHECKHR(IWICBitmapDecoder_GetFrame(d, 0, &f), S_OK);
            if (f) {
                UINT w = 0, h = 0;
                IWICBitmapFrameDecode_GetSize(f, &w, &h);
                CHECK(w == 65536 && h == 32768);
                BYTE px[4];
                WICRect rc = { 0, 0, 1, 1 };
                CHECKHR(IWICBitmapFrameDecode_CopyPixels(f, &rc, 4, 4, px), E_OUTOFMEMORY);
                IWICBitmapFrameDecode_Release(f);
            }
            IWICBitmapDecoder_Release(d);
        }
    }
    /* interlaced: only whole frames decode, and 512 TiB cannot be allocated */
    png = huge_png(TRUE, &n);
    d = decode_bytes(png, n, &hr);
    CHECKHR(hr, S_OK);
    if (d) {
        IWICBitmapFrameDecode *f = NULL;
        CHECKHR(IWICBitmapDecoder_GetFrame(d, 0, &f), S_OK);
        BYTE px[4];
        WICRect rc = { 0, 0, 1, 1 };
        CHECKHR(IWICBitmapFrameDecode_CopyPixels(f, &rc, 4, 4, px), E_OUTOFMEMORY);
        IWICBitmapFrameDecode_Release(f);
        IWICBitmapDecoder_Release(d);
    }
    free(png);
}

/* ---- component infos ---- */
static void test_info(void)
{
    IWICComponentInfo *ci = NULL; IWICBitmapDecoderInfo *di = NULL; WCHAR s[128]; UINT n; GUID g; WICComponentType t; BOOL b;
    CHECKHR(IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICPngDecoder, &ci), S_OK);
    if (ci) {
        CHECKHR(IWICComponentInfo_GetComponentType(ci, &t), S_OK); CHECK(t == WICDecoder);
        CHECKHR(IWICComponentInfo_QueryInterface(ci, &IID_IWICBitmapDecoderInfo, (void **)&di), S_OK);
        CHECKHR(IWICComponentInfo_GetFriendlyName(ci, 0, NULL, &n), S_OK); CHECK(n == 12);
        CHECKHR(IWICComponentInfo_GetFriendlyName(ci, 4, s, &n), WINCODEC_ERR_INSUFFICIENTBUFFER);
        CHECKHR(IWICComponentInfo_GetFriendlyName(ci, 128, s, &n), S_OK); CHECK(!wcscmp(s, L"PNG Decoder"));
        IWICComponentInfo_Release(ci);
    }
    if (di) {
        CHECKHR(IWICBitmapDecoderInfo_GetMimeTypes(di, 128, s, &n), S_OK); CHECK(!wcscmp(s, L"image/png"));
        CHECKHR(IWICBitmapDecoderInfo_GetContainerFormat(di, &g), S_OK); CHECK(IsEqualGUID(&g, &GUID_ContainerFormatPng));
        CHECKHR(IWICBitmapDecoderInfo_MatchesMimeType(di, L"IMAGE/PNG", &b), S_OK); CHECK(b);
        CHECKHR(IWICBitmapDecoderInfo_MatchesMimeType(di, L"image/gif", &b), S_OK); CHECK(!b);
        GUID fmts[32];
        CHECKHR(IWICBitmapDecoderInfo_GetPixelFormats(di, 0, NULL, &n), S_OK); CHECK(n == 13);
        CHECKHR(IWICBitmapDecoderInfo_GetPixelFormats(di, 2, fmts, &n), S_OK); CHECK(n == 2);
        UINT pc, pb; BYTE buf[512];
        CHECKHR(IWICBitmapDecoderInfo_GetPatterns(di, 0, NULL, &pc, &pb), S_OK);
        CHECK(pc == 1 && pb == sizeof(WICBitmapPattern) + 16);
        CHECKHR(IWICBitmapDecoderInfo_GetPatterns(di, sizeof buf, (WICBitmapPattern *)buf, &pc, &pb), S_OK);
        CHECK(((WICBitmapPattern *)buf)->Length == 8 && ((WICBitmapPattern *)buf)->Pattern[1] == 'P');
        IWICBitmapDecoder *d = NULL;
        CHECKHR(IWICBitmapDecoderInfo_CreateInstance(di, &d), S_OK);
        if (d) IWICBitmapDecoder_Release(d);
        IWICBitmapDecoderInfo_Release(di);
    }
    IWICPixelFormatInfo2 *pi = NULL; BYTE mask[16];
    CHECKHR(IWICImagingFactory_CreateComponentInfo(fac, &GUID_WICPixelFormat32bppBGRA, &ci), S_OK);
    if (ci) {
        CHECKHR(IWICComponentInfo_QueryInterface(ci, &IID_IWICPixelFormatInfo2, (void **)&pi), S_OK);
        IWICComponentInfo_Release(ci);
    }
    if (pi) {
        CHECKHR(IWICPixelFormatInfo2_GetBitsPerPixel(pi, &n), S_OK); CHECK(n == 32);
        CHECKHR(IWICPixelFormatInfo2_GetChannelCount(pi, &n), S_OK); CHECK(n == 4);
        CHECKHR(IWICPixelFormatInfo2_GetChannelMask(pi, 3, sizeof mask, mask, &n), S_OK);
        CHECK(n == 4 && !mask[0] && !mask[2] && mask[3] == 0xff);
        CHECKHR(IWICPixelFormatInfo2_GetChannelMask(pi, 4, sizeof mask, mask, &n), E_INVALIDARG);
        CHECKHR(IWICPixelFormatInfo2_SupportsTransparency(pi, &b), S_OK); CHECK(b);
        WICPixelFormatNumericRepresentation nr;
        CHECKHR(IWICPixelFormatInfo2_GetNumericRepresentation(pi, &nr), S_OK); CHECK(nr == WICPixelFormatNumericRepresentationUnsignedInteger);
        IWICPixelFormatInfo2_Release(pi);
    }
    CHECKHR(IWICImagingFactory_CreateComponentInfo(fac, &IID_IUnknown, &ci), WINCODEC_ERR_COMPONENTNOTFOUND);
    IEnumUnknown *e = NULL; IUnknown *u; ULONG got; int decs = 0;
    CHECKHR(IWICImagingFactory_CreateComponentEnumerator(fac, WICDecoder, WICComponentEnumerateDefault, &e), S_OK);
    while (e && IEnumUnknown_Next(e, 1, &u, &got) == S_OK) { decs++; IUnknown_Release(u); }
    CHECK(decs >= 6);
    if (e) IEnumUnknown_Release(e);
    /* short names */
    CHECKHR(WICMapGuidToShortName(&GUID_MetadataFormatGCE, 0, NULL, &n), S_OK); CHECK(n == 9);
    CHECKHR(WICMapGuidToShortName(&GUID_MetadataFormatGCE, 128, s, &n), S_OK); CHECK(!wcscmp(s, L"grctlext"));
    CHECKHR(WICMapGuidToShortName(&GUID_MetadataFormatGCE, 3, s, &n), HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECKHR(WICMapGuidToShortName(&IID_IUnknown, 128, s, &n), WINCODEC_ERR_PROPERTYNOTFOUND);
    CHECKHR(WICMapShortNameToGuid(L"app1", &g), S_OK); CHECK(IsEqualGUID(&g, &GUID_MetadataFormatApp1));
    CHECKHR(WICMapShortNameToGuid(L"nope", &g), WINCODEC_ERR_PROPERTYNOTFOUND);
}

/* ---- benchmark: decode a large PNG and JPEG to 32bppPBGRA ---- */
static void bench(int iters)
{
    const UINT W = 4096, H = 4096;
    BYTE *px = malloc((size_t)W * H * 4);
    for (UINT y = 0; y < H; y++) for (UINT x = 0; x < W; x++) {
        BYTE *p = px + ((size_t)y * W + x) * 4;
        p[0] = (BYTE)(x ^ y); p[1] = (BYTE)(x * 3 + y); p[2] = (BYTE)((x * y) >> 7); p[3] = (BYTE)(255 - ((x + y) & 63));
    }
    IWICBitmap *b = bitmap_of(W, H, &GUID_WICPixelFormat32bppBGRA, W * 4, px);
    size_t pn, jn;
    BYTE *png = encode(&GUID_ContainerFormatPng, (IWICBitmapSource *)b, &GUID_WICPixelFormat32bppBGRA, NULL, 0, &pn, NULL, NULL, 0);
    BYTE *jpg = encode(&GUID_ContainerFormatJpeg, (IWICBitmapSource *)b, &GUID_WICPixelFormat24bppBGR, NULL, 0, &jn, NULL, NULL, 0);
    IWICBitmap_Release(b);
    LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f);
    const char *names[2] = { "PNG 4096x4096 RGBA", "JPEG 4096x4096" };
    BYTE *data[2] = { png, jpg }; size_t lens[2] = { pn, jn };
    for (int k = 0; k < 2; k++) {
        if (!data[k]) continue;
        double best = 1e9, sum = 0;
        for (int i = 0; i < iters; i++) {
            QueryPerformanceCounter(&t0);
            HRESULT hr; IWICBitmapDecoder *d = decode_bytes(data[k], lens[k], &hr);
            IWICBitmapFrameDecode *fr; IWICBitmapDecoder_GetFrame(d, 0, &fr);
            IWICFormatConverter *c; IWICImagingFactory_CreateFormatConverter(fac, &c);
            IWICFormatConverter_Initialize(c, (IWICBitmapSource *)fr, &GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone, NULL, 0, WICBitmapPaletteTypeCustom);
            IWICFormatConverter_CopyPixels(c, NULL, W * 4, W * H * 4, px);
            IWICFormatConverter_Release(c); IWICBitmapFrameDecode_Release(fr); IWICBitmapDecoder_Release(d);
            QueryPerformanceCounter(&t1);
            double ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
            sum += ms; if (ms < best) best = ms;
        }
        printf("%s (%u KiB) -> 32bppPBGRA: best %.1f ms, mean %.1f ms over %d\n", names[k], (unsigned)(lens[k] / 1024), best, sum / iters, iters);
    }
    free(png); free(jpg); free(px);
}

/* ---- a program's own IStream over an array that asserts on an index at its end, as Guild Wars 2's (Arena's
 * Array.h: "Index: 332324, Count: 332324" decoding its splash image from a resource through WIC). Windows' decoders
 * never Read at or past the end of the stream; Titania's read the whole stream in 64 KiB parts until a Read returned
 * nothing, which is a Read at the end (bug). This stream counts every Read that starts at or beyond the end. */
typedef struct { IStream iface; LONG ref; const BYTE *data; ULONG size, pos; int bad_reads, reads; ULONG stat_size; } wic_strict_stream;
static wic_strict_stream *ss_of(IStream *s) { return (wic_strict_stream *)s; }
static HRESULT STDMETHODCALLTYPE ss_qi(IStream *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStream) || IsEqualIID(iid, &IID_ISequentialStream)) { *o = s; IStream_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ss_addref(IStream *s) { return InterlockedIncrement(&ss_of(s)->ref); }
static ULONG STDMETHODCALLTYPE ss_release(IStream *s) { return InterlockedDecrement(&ss_of(s)->ref); }   /* on the stack */
static HRESULT STDMETHODCALLTYPE ss_read(IStream *s, void *buf, ULONG n, ULONG *got)
{
    wic_strict_stream *t = ss_of(s);
    t->reads++;
    if (t->pos >= t->size) { t->bad_reads++; if (got) *got = 0; return E_FAIL; }   /* the program's assertion */
    ULONG k = n < t->size - t->pos ? n : t->size - t->pos;
    memcpy(buf, t->data + t->pos, k); t->pos += k;
    if (got) *got = k;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ss_write(IStream *s, const void *b, ULONG n, ULONG *w) { return STG_E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE ss_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    wic_strict_stream *t = ss_of(s);
    LONGLONG base = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? t->pos : origin == STREAM_SEEK_END ? t->size : -1;
    if (base < 0) return STG_E_INVALIDFUNCTION;
    LONGLONG p = base + move.QuadPart;
    if (p < 0 || p > (LONGLONG)t->size) return STG_E_INVALIDFUNCTION;
    t->pos = (ULONG)p;
    if (np) np->QuadPart = (ULONGLONG)p;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ss_setsize(IStream *s, ULARGE_INTEGER n) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_commit(IStream *s, DWORD f) { return S_OK; }
static HRESULT STDMETHODCALLTYPE ss_revert(IStream *s) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ss_stat(IStream *s, STATSTG *st, DWORD f)
{
    memset(st, 0, sizeof *st); st->type = STGTY_STREAM; st->cbSize.QuadPart = ss_of(s)->stat_size ? ss_of(s)->stat_size : ss_of(s)->size;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ss_clone(IStream *s, IStream **o) { *o = NULL; return E_NOTIMPL; }
static IStreamVtbl ss_vtbl = { ss_qi, ss_addref, ss_release, ss_read, ss_write, ss_seek, ss_setsize, ss_copyto, ss_commit, ss_revert,
                               ss_lock, ss_lock, ss_stat, ss_clone };
/* Decodes everything a decoder offers (frames, pixels, palette, metadata) from data ending exactly at a no-access page:
 * a decoder that reads past the end of the program's memory faults here. */
static void decode_all_guarded(const BYTE *data, size_t n)
{
    HRESULT hr; BYTE *base;
    IWICBitmapDecoder *d = decode_guarded(data, n, &hr, &base);
    if (d) {
        UINT fc = 0;
        IWICBitmapDecoder_GetFrameCount(d, &fc);
        IWICPalette *pal = NULL;
        IWICImagingFactory_CreatePalette(fac, &pal);
        if (pal) { IWICBitmapDecoder_CopyPalette(d, pal); }
        for (UINT i = 0; i < fc && i < 4; i++) {
            IWICBitmapFrameDecode *fr = NULL;
            if (IWICBitmapDecoder_GetFrame(d, i, &fr) != S_OK || !fr) continue;
            UINT w = 0, h = 0;
            IWICBitmapFrameDecode_GetSize(fr, &w, &h);
            if (pal) IWICBitmapFrameDecode_CopyPalette(fr, pal);
            IWICMetadataQueryReader *q = NULL;
            if (IWICBitmapFrameDecode_GetMetadataQueryReader(fr, &q) == S_OK && q) {
                IEnumString *en = NULL;
                if (IWICMetadataQueryReader_GetEnumerator(q, &en) == S_OK && en) {
                    LPOLESTR name; ULONG k;
                    for (int j = 0; j < 64 && IEnumString_Next(en, 1, &name, &k) == S_OK; j++) {
                        PROPVARIANT v; PropVariantInit(&v);
                        IWICMetadataQueryReader_GetMetadataByName(q, name, &v);
                        PropVariantClear(&v); CoTaskMemFree(name);
                    }
                    IEnumString_Release(en);
                }
                IWICMetadataQueryReader_Release(q);
            }
            IWICBitmapSource *c = NULL;
            if (w && h && w <= 4096 && h <= 4096 && WICConvertBitmapSource(&GUID_WICPixelFormat32bppBGRA, (IWICBitmapSource *)fr, &c) == S_OK && c) {
                BYTE *px = malloc((size_t)w * h * 4);
                if (px) IWICBitmapSource_CopyPixels(c, NULL, w * 4, w * h * 4, px);
                free(px);
                IWICBitmapSource_Release(c);
            }
            IWICBitmapFrameDecode_Release(fr);
        }
        if (pal) IWICPalette_Release(pal);
        IWICBitmapDecoder_Release(d);
    }
    VirtualFree(base, 0, MEM_RELEASE);
}
/* Every file the tests decoded, cut at every length and with each byte set to 0x00, 0x7f, 0xff in turn (size and
 * offset fields inside the data), the data ending at a no-access page: no decoder reads past the end or crashes. */
static void test_truncated(void)
{
    unsigned runs = 0;
    for (unsigned i = 0; i < nkept; i++) {
        const BYTE *p = kept[i].p; size_t n = kept[i].n;
        for (size_t len = 0; len < n; len++, runs++) decode_all_guarded(p, len);
        BYTE *c = malloc(n);
        static const BYTE vals[] = { 0x00, 0x7f, 0xff };
        for (size_t at = 0; at < n && n <= 1024; at++)
            for (unsigned v = 0; v < sizeof vals; v++) {
                if (p[at] == vals[v]) continue;
                memcpy(c, p, n); c[at] = vals[v];
                decode_all_guarded(c, n); runs++;
            }
        free(c); free(kept[i].p);
    }
    printf("truncated/corrupted decodes: %u of %u files\n", runs, nkept);
    CHECK(nkept >= 10);
}
/* QueryCapability and IWICBitmapDecoderInfo::MatchesPattern on a stream shorter than their signature buffers (128 and
 * 16 bytes): bug: one Read of the whole buffer crossed the end of the program's stream (Guild Wars 2's asserts); now
 * the signature bytes the stream has. Also a 1-byte, an empty and a forward-only stream, Stat failing or saying 0. */
static void test_sniff_short_streams(void)
{
    BYTE px[4] = { 1, 2, 3, 255 };
    IWICBitmap *b = bitmap_of(1, 1, &GUID_WICPixelFormat32bppBGRA, 4, px);
    size_t n = 0;
    BYTE *png = encode(&GUID_ContainerFormatPng, (IWICBitmapSource *)b, &GUID_WICPixelFormat32bppBGRA, NULL, 0, &n, NULL, NULL, 0);
    IWICBitmap_Release(b);
    CHECK(png && n > 16 && n < 128);
    if (!png) return;
    IWICComponentInfo *ci = NULL; IWICBitmapDecoderInfo *di = NULL;
    CHECKHR(IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICPngDecoder, &ci), S_OK);
    if (ci) { CHECKHR(IWICComponentInfo_QueryInterface(ci, &IID_IWICBitmapDecoderInfo, (void **)&di), S_OK); IWICComponentInfo_Release(ci); }
    for (int how = 0; how < 6; how++) {
        /* 0: whole (shorter than 128), 1: 12 bytes (shorter than 16), 2: 1 byte, 3: empty, 4: Stat fails, 5: Stat says 0 */
        ULONG len = how == 1 ? 12 : how == 2 ? 1 : how == 3 ? 0 : (ULONG)n;
        strict_stream t; strict_stream_init(&t, png, len);
        if (how == 4) t.stat_hr = E_NOTIMPL;
        if (how == 5) { t.stat_override = TRUE; t.stat_size = 0; }
        LARGE_INTEGER z = { { 0 } }; ULARGE_INTEGER np;
        IStream_Seek(&t.iface, z, STREAM_SEEK_SET, &np);
        IWICBitmapDecoder *d = NULL;
        CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatPng, NULL, &d), S_OK);
        if (d) {
            DWORD caps = 0xdeadbeef;
            CHECKHR(IWICBitmapDecoder_QueryCapability(d, &t.iface, &caps), S_OK);
            CHECK(how == 1 || how == 2 || how == 3 ? caps == 0 : caps != 0 && caps != 0xdeadbeef);
            CHECK(t.pos == 0);   /* put back where it was */
            IWICBitmapDecoder_Release(d);
        }
        if (di) {
            BOOL m = 2;
            CHECKHR(IWICBitmapDecoderInfo_MatchesPattern(di, &t.iface, &m), S_OK);
            CHECK(m == !(how == 2 || how == 3));
        }
        if (!strict_stream_ok(&t)) printf("sniff %d: %d bad reads, %d bad seeks\n", how, t.bad_reads, t.bad_seeks);
        CHECK(strict_stream_ok(&t) && t.ref == 1);
    }
    if (di) IWICBitmapDecoderInfo_Release(di);
    free(png);
}
static void test_stream_end_reads(void)
{
    /* noise compresses badly: the files are several 64 KiB parts long */
    enum { W = 160, H = 160 };
    static DWORD px[W * H];
    DWORD x = 12345;
    for (int i = 0; i < W * H; i++) { x = x * 1103515245u + 12345u; px[i] = x | 0xff000000u; }
    IWICBitmap *b = bitmap_of(W, H, &GUID_WICPixelFormat32bppBGRA, W * 4, px);
    static const struct { const GUID *c; const GUID *f; const char *name; } fmts[] = {
        { &GUID_ContainerFormatPng, &GUID_WICPixelFormat32bppBGRA, "png" }, { &GUID_ContainerFormatJpeg, &GUID_WICPixelFormat24bppBGR, "jpeg" },
        { &GUID_ContainerFormatBmp, &GUID_WICPixelFormat32bppBGRA, "bmp" } };
    for (unsigned k = 0; k < sizeof fmts / sizeof fmts[0]; k++) {
        if (fmts[k].c == &GUID_ContainerFormatJpeg && !jpeg_ok) continue;   /* no libturbojpeg for this architecture */
        size_t n = 0;
        BYTE *file = encode(fmts[k].c, (IWICBitmapSource *)b, fmts[k].f, NULL, 0, &n, NULL, NULL, 0);
        CHECK(file && n > 0);
        if (!file) continue;
        /* the program's stream directly, then wrapped in an IWICStream (InitializeFromIStream) and in a region over it;
         * then one whose Stat claims half its data (a growing or lazily sized stream): decoded whole, as Windows'
         * decoders read what the format needs (the Read at the end that finds the end is unavoidable there) */
        for (int how = 0; how < 4; how++) {
            wic_strict_stream t = { { &ss_vtbl }, 1, file, (ULONG)n, 0, 0, 0, how == 3 ? (ULONG)n / 2 : 0 };
            IStream *in = &t.iface;
            IWICStream *ws = NULL;
            if (how == 1 || how == 2) {
                CHECKHR(IWICImagingFactory_CreateStream(fac, &ws), S_OK);
                if (how == 1) CHECKHR(IWICStream_InitializeFromIStream(ws, &t.iface), S_OK);
                else { ULARGE_INTEGER o = { { 0 } }, sz; sz.QuadPart = n; CHECKHR(IWICStream_InitializeFromIStreamRegion(ws, &t.iface, o, sz), S_OK); }
                in = (IStream *)ws;
            }
            IWICBitmapDecoder *d = NULL;
            HRESULT hr = IWICImagingFactory_CreateDecoderFromStream(fac, in, NULL, WICDecodeMetadataCacheOnDemand, &d);
            CHECKHR(hr, S_OK);
            if (d) {
                UINT fc = 0, w = 0, h = 0; GUID g;
                CHECKHR(IWICBitmapDecoder_GetFrameCount(d, &fc), S_OK); CHECK(fc == 1);
                static BYTE out[W * H * 4];
                IWICBitmapFrameDecode *fr = NULL;
                CHECKHR(IWICBitmapDecoder_GetFrame(d, 0, &fr), S_OK);
                if (fr) {
                    IWICBitmapFrameDecode_GetPixelFormat(fr, &g); IWICBitmapFrameDecode_GetSize(fr, &w, &h);
                    CHECK(w == W && h == H);
                    CHECKHR(IWICBitmapFrameDecode_CopyPixels(fr, NULL, W * 4, sizeof out, out), S_OK);
                    IWICBitmapFrameDecode_Release(fr);
                }
                IWICBitmapDecoder_Release(d);
            }
            if (ws) IWICStream_Release(ws);
            if (t.bad_reads) printf("%s (%d): %d of %d reads at or past the end of a %u-byte stream\n", fmts[k].name, how, t.bad_reads, t.reads, (unsigned)n);
            CHECK(t.reads > 0 && (how == 3 || t.bad_reads == 0));
        }
        free(file);
    }
    IWICBitmap_Release(b);
}

static void put_le16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put_le32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static void test_parser_and_arith_safety(void)
{
    /* C3: IWICStream::Write 32-bit pos + n wraparound & Seek signed 64-bit overflow */
    {
        IWICStream *s = NULL;
        BYTE buf[16] = { 0 };
        ULONG done = 0;
        LARGE_INTEGER li;
        ULARGE_INTEGER pos;
        CHECKHR(IWICImagingFactory_CreateStream(fac, &s), S_OK);
        CHECKHR(IWICStream_InitializeFromMemory(s, buf, sizeof buf), S_OK);
        li.QuadPart = 4;
        CHECKHR(IWICStream_Seek(s, li, STREAM_SEEK_SET, &pos), S_OK);
        CHECK(pos.QuadPart == 4);
        CHECKHR(IWICStream_Write(s, buf, 0xFFFFFFFFu, &done), HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW));   /* Windows 11, wic:1934 */
        li.QuadPart = 0x7FFFFFFFFFFFFFFFLL;
        CHECKHR(IWICStream_Seek(s, li, STREAM_SEEK_CUR, &pos), HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW));
        li.QuadPart = (-0x7FFFFFFFFFFFFFFFLL - 1LL);
        CHECKHR(IWICStream_Seek(s, li, STREAM_SEEK_CUR, &pos), HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW));
        IWICStream_Release(s);

        IStream *base = stream_of("0123456789", 10);
        CHECKHR(IWICImagingFactory_CreateStream(fac, &s), S_OK);
        ULARGE_INTEGER off = { .QuadPart = 3 }, max = { .QuadPart = 4 };
        CHECKHR(IWICStream_InitializeFromIStreamRegion(s, base, off, max), S_OK);
        li.QuadPart = 1;
        CHECKHR(IWICStream_Seek(s, li, STREAM_SEEK_SET, &pos), S_OK);
        CHECKHR(IWICStream_Write(s, buf, 0xFFFFFFFFu, &done), S_OK);
        CHECK(done == 3);
        li.QuadPart = 0x7FFFFFFFFFFFFFFFLL;
        CHECKHR(IWICStream_Seek(s, li, STREAM_SEEK_CUR, &pos), WINCODEC_ERR_VALUEOUTOFRANGE);
        li.QuadPart = (-0x7FFFFFFFFFFFFFFFLL - 1LL);
        CHECKHR(IWICStream_Seek(s, li, STREAM_SEEK_CUR, &pos), WINCODEC_ERR_VALUEOUTOFRANGE);
        IWICStream_Release(s);
        IStream_Release(base);
    }

    /* C4: 32-bit stride truncation in CreateBitmap / CreateBitmapFromMemory & Scaler OOM */
    {
        IWICBitmap *bm = NULL;
        BYTE px[16] = { 0 };
        CHECKHR(IWICImagingFactory_CreateBitmap(fac, 0x40000001u, 1, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnDemand, &bm),
                HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW));
        CHECK(bm == NULL);
        CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, 0x40000001u, 1, &GUID_WICPixelFormat32bppBGRA, 4, 4, px, &bm),
                E_INVALIDARG);
        CHECK(bm == NULL);
        /* Scaler to 65536x65536 (16 GiB at 32bpp, wraps to 0 on i386): must return E_OUTOFMEMORY, not crash/abort */
        CHECKHR(IWICImagingFactory_CreateBitmap(fac, 2, 2, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bm), S_OK);
        if (bm) {
            IWICBitmapScaler *sc = NULL;
            CHECKHR(IWICImagingFactory_CreateBitmapScaler(fac, &sc), S_OK);
            if (sc) {
                CHECKHR(IWICBitmapScaler_Initialize(sc, (IWICBitmapSource *)bm, 65536, 65536, WICBitmapInterpolationModeNearestNeighbor), S_OK);
                WICRect rc = { 0, 0, 1, 1 };
                CHECKHR(IWICBitmapScaler_CopyPixels(sc, &rc, 4, 4, px), E_OUTOFMEMORY);
                IWICBitmapScaler_Release(sc);
            }
            IWICBitmap_Release(bm);
        }
    }

    /* C2: TIFF/EXIF IFD 32-bit off + 2 wraparound & IFD aliasing zip-bomb */
    {
        /* Minimal valid 1x1 8-bit greyscale TIFF with EXIF sub-IFD pointing to 0xFFFFFFFE (wraps off + 2 on i386) */
        BYTE tiff[256];
        memset(tiff, 0, sizeof tiff);
        tiff[0] = 'I'; tiff[1] = 'I'; put_le16(tiff + 2, 42); put_le32(tiff + 4, 8);
        put_le16(tiff + 8, 8); /* 8 IFD entries */
        BYTE *e = tiff + 10;
        /* 256 ImageWidth = 1 */       put_le16(e, 256); put_le16(e + 2, 4); put_le32(e + 4, 1); put_le32(e + 8, 1); e += 12;
        /* 257 ImageLength = 1 */      put_le16(e, 257); put_le16(e + 2, 4); put_le32(e + 4, 1); put_le32(e + 8, 1); e += 12;
        /* 258 BitsPerSample = 8 */    put_le16(e, 258); put_le16(e + 2, 3); put_le32(e + 4, 1); put_le32(e + 8, 8); e += 12;
        /* 259 Compression = 1 */      put_le16(e, 259); put_le16(e + 2, 3); put_le32(e + 4, 1); put_le32(e + 8, 1); e += 12;
        /* 262 Photometric = 1 */      put_le16(e, 262); put_le16(e + 2, 3); put_le32(e + 4, 1); put_le32(e + 8, 1); e += 12;
        /* 273 StripOffsets = 200 */   put_le16(e, 273); put_le16(e + 2, 4); put_le32(e + 4, 1); put_le32(e + 8, 200); e += 12;
        /* 279 StripByteCounts = 1 */  put_le16(e, 279); put_le16(e + 2, 4); put_le32(e + 4, 1); put_le32(e + 8, 1); e += 12;
        /* 34665 EXIF IFD = 0xFFFFFFFE */
        put_le16(e, 34665); put_le16(e + 2, 4); put_le32(e + 4, 1); put_le32(e + 8, 0xFFFFFFFEu); e += 12;
        tiff[200] = 0x7F;
        IStream *st = stream_of(tiff, sizeof tiff);
        IWICBitmapDecoder *dec = NULL;
        CHECKHR(IWICImagingFactory_CreateDecoderFromStream(fac, st, NULL, WICDecodeMetadataCacheOnDemand, &dec), S_OK);
        if (dec) {
            IWICBitmapFrameDecode *fr = NULL;
            CHECKHR(IWICBitmapDecoder_GetFrame(dec, 0, &fr), S_OK);
            if (fr) {
                IWICMetadataQueryReader *qr = NULL;
                CHECKHR(IWICBitmapFrameDecode_GetMetadataQueryReader(fr, &qr), S_OK);
                if (qr) IWICMetadataQueryReader_Release(qr);
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
        IStream_Release(st);

        /* IFD aliasing zip-bomb: 1500 entries each aliasing 64 KiB of the same ~84 KiB TIFF (~96 MiB uncompressed) */
        const UINT nentries = 1500;
        const UINT blob_off = 256;
        const UINT blob_len = 65536;
        const UINT sub_off = blob_off + blob_len;
        const UINT total = sub_off + 2 + nentries * 12 + 4;
        BYTE *bomb = (BYTE *)calloc(1, total);
        CHECK(bomb != NULL);
        if (bomb) {
            memcpy(bomb, tiff, sizeof tiff);
            /* point EXIF IFD tag (8th entry, offset 10 + 7*12 + 8) to sub_off */
            put_le32(bomb + 10 + 7 * 12 + 8, sub_off);
            put_le16(bomb + sub_off, (WORD)nentries);
            for (UINT i = 0; i < nentries; i++) {
                BYTE *se = bomb + sub_off + 2 + i * 12;
                put_le16(se, (WORD)(1000 + i));
                put_le16(se + 2, 7); /* UNDEFINED -> VT_BLOB */
                put_le32(se + 4, blob_len);
                put_le32(se + 8, blob_off);
            }
            IStream *bst = stream_of(bomb, total);
            dec = NULL;
            CHECKHR(IWICImagingFactory_CreateDecoderFromStream(fac, bst, NULL, WICDecodeMetadataCacheOnDemand, &dec), S_OK);
            if (dec) {
                IWICBitmapFrameDecode *fr = NULL;
                CHECKHR(IWICBitmapDecoder_GetFrame(dec, 0, &fr), S_OK);
                if (fr) {
                    IWICMetadataQueryReader *qr = NULL;
                    CHECKHR(IWICBitmapFrameDecode_GetMetadataQueryReader(fr, &qr), S_OK);
                    if (qr) IWICMetadataQueryReader_Release(qr);
                    IWICBitmapFrameDecode_Release(fr);
                }
                IWICBitmapDecoder_Release(dec);
            }
            IStream_Release(bst);
            free(bomb);
        }
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (argc > 1 && !strcmp(argv[1], "bench")) {   /* also runs on Wine for comparison */
        CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
        bench(argc > 2 ? atoi(argv[2]) : 10);
        return 0;
    }
    test_factory();
    if (!fac) { printf("no factory\n"); return 1; }
    test_stream();
    test_palette();
    test_bitmap();
    test_gdi();
    test_converter();
    test_wide_source();
    test_transforms();
    test_roundtrip();
    test_encoder_errors();
    test_decoder_errors();
    test_gif();
#ifndef _WIN64
    test_gif_huge();
#endif
    test_ico();
    test_tiff();
    test_dds();
    test_malformed();
    test_huge_png();
    test_stream_end_reads();
    test_sniff_short_streams();
    test_truncated();
    test_info();
    test_parser_and_arith_safety();
    IWICImagingFactory_Release(fac);
    if (!fails) printf("WIC OK\n");
    return fails;
}
