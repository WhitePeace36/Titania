/*
 * GDI+ (gdiplus.dll): startup, bitmaps, decoding and encoding (through Titania's WIC), LockBits, codec lists.
 * Drawing is in src/gdiplus_draw.cpp; the overview is in src/gdiplus.h.
 *
 * Status codes follow Windows (Wine's tests as the reference): NULL arguments are InvalidParameter with the outputs
 * untouched; a file that does not exist or does not decode is OutOfMemory for GdipLoadImageFromFile and
 * InvalidParameter for GdipCreateBitmapFromFile; a stream that does not decode is InvalidParameter. Formats Titania
 * does not convert (48/64 bpp scRGB, CMYK, 16 bpp grey) and metafiles fail with NotImplemented / UnknownImageFormat,
 * never with a fake success.
 */
#include "gdiplus.h"
#include <math.h>
#include <unordered_map>
#include <unordered_set>
#include <new>

static pthread_mutex_t g_gp_live_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, uint8_t> *g_gp_live;
void gp_obj_reg(const void *p, uint8_t kind)
{
    if (!p) return;
    pthread_mutex_lock(&g_gp_live_lock);
    if (!g_gp_live) g_gp_live = new std::unordered_map<const void *, uint8_t>();
    (*g_gp_live)[p] = kind;
    pthread_mutex_unlock(&g_gp_live_lock);
}
bool gp_obj_unreg(const void *p, uint8_t kind)
{
    if (!p) return false;
    pthread_mutex_lock(&g_gp_live_lock);
    bool ok = false;
    if (g_gp_live) {
        auto it = g_gp_live->find(p);
        if (it != g_gp_live->end() && it->second == kind) { g_gp_live->erase(it); ok = true; }
    }
    pthread_mutex_unlock(&g_gp_live_lock);
    return ok;
}
bool gp_obj_valid(const void *p, uint8_t kind)
{
    if (!p) return false;
    pthread_mutex_lock(&g_gp_live_lock);
    bool ok = false;
    if (g_gp_live) {
        auto it = g_gp_live->find(p);
        ok = (it != g_gp_live->end() && it->second == kind);
    }
    pthread_mutex_unlock(&g_gp_live_lock);
    return ok;
}

void *gp_api(const char *dll, const char *name) { return tt_builtin_lookup(dll, name); }

namespace {
TT_GUID(FrameDimensionTime, 0x6aedbd6d, 0x3fb5, 0x418a, 0x83, 0xa6, 0x7f, 0x45, 0x22, 0x9d, 0xc8, 0x72);
TT_GUID(FrameDimensionPage, 0x7462dc86, 0x6180, 0x4c7e, 0x8e, 0x3f, 0xee, 0x73, 0x33, 0xa7, 0xa4, 0x83);
TT_GUID(EncoderQuality, 0x1d5be4b5, 0xfa4a, 0x452d, 0x9c, 0xdd, 0x5d, 0xb3, 0x51, 0x05, 0xe7, 0xeb);

enum { ImageFlagsHasAlpha = 2, ImageFlagsColorSpaceRGB = 0x10, ImageFlagsColorSpaceGRAY = 0x40,
       ImageFlagsColorSpaceYCBCR = 0x80, ImageFlagsHasRealDPI = 0x1000, ImageFlagsHasRealPixelSize = 0x2000,
       ImageFlagsReadOnly = 0x10000 };
enum { ImageLockModeRead = 1, ImageLockModeWrite = 2, ImageLockModeUserInputBuf = 4 };

struct gp_codec {
    GUID clsid; const GUID *format; const char16_t *name, *desc, *ext, *mime; DWORD flags; const GUID *container;
    UINT sigcount, sigsize; const BYTE *sig;
};
const BYTE sig_bmp[] = { 'B', 'M' }, sig_jpg[] = { 0xff, 0xd8 }, sig_gif[] = { 'G', 'I', 'F', '8', '9', 'a', 'G', 'I', 'F', '8', '7', 'a' },
           sig_tif[] = { 'I', 'I', 0x2a, 0, 'M', 'M', 0, 0x2a }, sig_png[] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a },
           sig_ico[] = { 0, 0, 1, 0 };
#define GP_CLSID(n) { 0x557cf400 + n, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } }
/* ImageCodecFlagsEncoder 1, Decoder 2, SupportBitmap 4, Builtin 0x10000. GIF and TIFF only decode: Titania's WIC has no
 * encoder for them (Windows lists both as encoders; a program looking one up by MIME type then fails cleanly) */
const gp_codec codecs[] = {
    { GP_CLSID(0), &ImageFormatBMP, u"Built-in BMP Codec", u"BMP", u"*.BMP;*.DIB;*.RLE", u"image/bmp", 0x10007, &GUID_ContainerFormatBmp, 1, 2, sig_bmp },
    { GP_CLSID(1), &ImageFormatJPEG, u"Built-in JPEG Codec", u"JPEG", u"*.JPG;*.JPEG;*.JPE;*.JFIF", u"image/jpeg", 0x10007, &GUID_ContainerFormatJpeg, 1, 2, sig_jpg },
    { GP_CLSID(2), &ImageFormatGIF, u"Built-in GIF Codec", u"GIF", u"*.GIF", u"image/gif", 0x10006, &GUID_ContainerFormatGif, 2, 6, sig_gif },
    { GP_CLSID(5), &ImageFormatTIFF, u"Built-in TIFF Codec", u"TIFF", u"*.TIF;*.TIFF", u"image/tiff", 0x10006, &GUID_ContainerFormatTiff, 2, 4, sig_tif },
    { GP_CLSID(6), &ImageFormatPNG, u"Built-in PNG Codec", u"PNG", u"*.PNG", u"image/png", 0x10007, &GUID_ContainerFormatPng, 1, 8, sig_png },
    { GP_CLSID(7), &ImageFormatIcon, u"Built-in ICO Codec", u"ICO", u"*.ICO", u"image/x-icon", 0x10006, &GUID_ContainerFormatIco, 1, 4, sig_ico },
};
struct ImageCodecInfo_ {
    GUID Clsid, FormatID; const WCHAR *CodecName, *DllName, *FormatDescription, *FilenameExtension, *MimeType;
    DWORD Flags, Version, SigCount, SigSize; const BYTE *SigPattern, *SigMask;
};

}
IWICImagingFactory2_ *gp_factory()
{
    static IWICImagingFactory2_ *f;
    IWICImagingFactory2_ *cur = __atomic_load_n(&f, __ATOMIC_ACQUIRE);
    if (cur) return cur;
    IWICImagingFactory2_ *n = nullptr;
    if (FAILED(wic_create_factory(&n)) || !n) return nullptr;
    if (!__atomic_compare_exchange_n(&f, &cur, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { n->Release(); return cur; }
    return n;
}

namespace {
IWICImagingFactory2_ *factory() { return gp_factory(); }
struct fmt_map { PixelFormat gp; const GUID *wic; };
const fmt_map fmts[] = {
    { PF_1bppIndexed, &GUID_WICPixelFormat1bppIndexed }, { PF_4bppIndexed, &GUID_WICPixelFormat4bppIndexed },
    { PF_8bppIndexed, &GUID_WICPixelFormat8bppIndexed }, { PF_16bppGrayScale, &GUID_WICPixelFormat16bppGray },
    { PF_16bppRGB555, &GUID_WICPixelFormat16bppBGR555 },
    { PF_16bppRGB565, &GUID_WICPixelFormat16bppBGR565 }, { PF_16bppARGB1555, &GUID_WICPixelFormat16bppBGRA5551 },
    { PF_24bppRGB, &GUID_WICPixelFormat24bppBGR }, { PF_32bppRGB, &GUID_WICPixelFormat32bppBGR },
    { PF_32bppARGB, &GUID_WICPixelFormat32bppBGRA }, { PF_32bppPARGB, &GUID_WICPixelFormat32bppPBGRA },
    /* GDI+'s 48/64bpp formats are linear with 1.0 at 8192: WIC's s2.13 fixed point (no premultiplied one) */
    { PF_48bppRGB, &GUID_WICPixelFormat48bppBGRFixedPoint }, { PF_64bppARGB, &GUID_WICPixelFormat64bppBGRAFixedPoint },
};
bool known_format(PixelFormat f)
{
    switch (f) {
    case PF_64bppPARGB: case PF_32bppCMYK: return true;
    }
    return gp_wic_format(f) != nullptr;
}
bool is_indexed(PixelFormat f) { return (f & 0x10000) != 0; }
bool has_alpha(PixelFormat f) { return (f & 0x40000) != 0; }
}

const wic_pf *gp_wic_format(PixelFormat f)
{
    for (const fmt_map &m : fmts) if (m.gp == f) return wic_pf_find(*m.wic);
    return nullptr;
}

GpStatus gp_status(HRESULT hr)
{
    if (SUCCEEDED(hr)) return Ok;
    switch ((uint32_t)hr) {
    case 0x8007000e: return OutOfMemory;
    case 0x80070057: return InvalidParameter;
    case 0x80004001: return NotImplemented;
    case 0x80070002: case 0x80070003: return FileNotFound;
    case 0x80070005: return AccessDenied;
    case (uint32_t)WINCODEC_ERR_COMPONENTNOTFOUND: case (uint32_t)WINCODEC_ERR_UNKNOWNIMAGEFORMAT: return UnknownImageFormat;
    case (uint32_t)WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT: case (uint32_t)WINCODEC_ERR_UNSUPPORTEDOPERATION: return NotImplemented;
    case (uint32_t)WINCODEC_ERR_WRONGSTATE: return WrongState;
    }
    return GenericError;
}

static pthread_mutex_t g_live_img_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<GpImage *> *g_live_imgs;

GpImage::GpImage()
{
    {
        tt::ScopedLock l(g_live_img_mu);
        if (!g_live_imgs) g_live_imgs = new (std::nothrow) std::unordered_set<GpImage *>();
        if (g_live_imgs) g_live_imgs->insert(this);
    }
    gp_obj_reg(this, GP_KIND_IMAGE);
}
GpImage::~GpImage()
{
    gp_obj_unreg(this, GP_KIND_IMAGE);
    tt::ScopedLock l(g_live_img_mu);
    if (g_live_imgs) g_live_imgs->erase(this);
}

GpBitmap::~GpBitmap()
{
    free(own); free(lock_tmp); free(pbgra);
    if (dec) dec->Release();
    if (src_stream) src_stream->Release();
    gp_meta_free(meta);
}

/* ================================================================== pixel access */
namespace {
/* a row of a 1/2/4 bpp image from pixel x as one byte per pixel */
void unpack_row(const BYTE *s, UINT bpp, UINT x, UINT w, BYTE *d)
{
    UINT per = 8 / bpp, mask = (1u << bpp) - 1;
    for (UINT i = 0; i < w; i++) {
        UINT p = x + i;
        d[i] = (BYTE)((s[p / per] >> ((per - 1 - p % per) * bpp)) & mask);
    }
}
void pack_row(const BYTE *s, UINT bpp, UINT x, UINT w, BYTE *d)
{
    UINT per = 8 / bpp, mask = (1u << bpp) - 1;
    for (UINT i = 0; i < w; i++) {
        UINT p = x + i, sh = (per - 1 - p % per) * bpp;
        d[p / per] = (BYTE)((d[p / per] & ~(mask << sh)) | ((s[i] & mask) << sh));
    }
}
const wic_pf *pf_i8() { return wic_pf_find(GUID_WICPixelFormat8bppIndexed); }
}

/* rc must lie inside b; dst a WIC format: the bitmap's own, a wider indexed one, or one wic_convert writes */
GpStatus gp_bitmap_read(GpBitmap *b, const GpRect &rc, const wic_pf *dst, BYTE *d, INT dstride, const WICColor *dpal, UINT ndpal)
{
    const wic_pf *spf = b->pf;
    UINT sbpp = spf->bpp, w = (UINT)rc.Width;
    bool sidx = spf->flags & PF_INDEXED, didx = dst->flags & PF_INDEXED;
    bool quant = didx && (!sidx || dst->bpp < sbpp);
    if (quant && (!dpal || !ndpal)) return NotImplemented;
    if ((!didx || quant) && !wic_can_convert(sidx ? pf_i8() : spf, dst)) return NotImplemented;
    std::vector<BYTE> row;
    if (sbpp < 8) row.resize(w);
    for (INT y = 0; y < rc.Height; y++) {
        const BYTE *s = b->bits + (intptr_t)(rc.Y + y) * b->stride;
        BYTE *o = d + (intptr_t)y * dstride;
        const BYTE *src = s + (size_t)rc.X * sbpp / 8;
        const wic_pf *from = spf;
        if (sbpp < 8) { unpack_row(s, sbpp, rc.X, w, row.data()); src = row.data(); from = pf_i8(); }
        if (quant) {
            wic_convert(from, src, 0, dst, o, 0, w, 1, b->pal.data(), (UINT)b->pal.size(), dpal, ndpal, 0);
        } else if (didx) {
            if (dst->bpp == 8) memcpy(o, src, w);
            else if (dst == spf && !(rc.X * sbpp % 8)) memcpy(o, s + (size_t)rc.X * sbpp / 8, wic_row_bytes(sbpp, w));
            else { memset(o, 0, wic_row_bytes(dst->bpp, w)); pack_row(src, dst->bpp, 0, w, o); }
        } else if (from == dst) memcpy(o, src, wic_row_bytes(dst->bpp, w));
        else wic_convert(from, src, 0, dst, o, 0, w, 1, b->pal.data(), (UINT)b->pal.size(), nullptr, 0, 0);
    }
    return Ok;
}

GpStatus gp_bitmap_write(GpBitmap *b, const GpRect &rc, const wic_pf *src, const BYTE *s, INT sstride)
{
    const wic_pf *dpf = b->pf;
    UINT w = (UINT)rc.Width;
    bool didx = dpf->flags & PF_INDEXED, sidx = src->flags & PF_INDEXED;
    if (didx && (!sidx || src->bpp > dpf->bpp)) return NotImplemented;
    if (!didx && !wic_can_convert(sidx ? pf_i8() : src, dpf)) return NotImplemented;
    std::vector<BYTE> row;
    if (src->bpp < 8) row.resize(w);
    for (INT y = 0; y < rc.Height; y++) {
        BYTE *o = b->bits + (intptr_t)(rc.Y + y) * b->stride;
        const BYTE *in = s + (intptr_t)y * sstride;
        const BYTE *px = in;
        const wic_pf *from = src;
        if (src->bpp < 8) { unpack_row(in, src->bpp, 0, w, row.data()); px = row.data(); from = pf_i8(); }
        if (didx) {
            if (dpf->bpp == 8) memcpy(o + rc.X, px, w);
            else pack_row(px, dpf->bpp, rc.X, w, o);
        } else if (from == dpf) memcpy(o + (size_t)rc.X * dpf->bpp / 8, px, wic_row_bytes(dpf->bpp, w));
        else wic_convert(from, px, 0, dpf, o + (size_t)rc.X * dpf->bpp / 8, 0, w, 1, b->pal.data(), (UINT)b->pal.size(), nullptr, 0, 0);
    }
    b->dirty();
    return Ok;
}

const BYTE *GpBitmap::source_pbgra(INT *out_stride)
{
    if (fmt == PF_32bppPARGB) { *out_stride = stride; return bits; }
    *out_stride = (INT)w * 4;
    tt::ScopedLock lk(pbgra_mu);
    if (__atomic_load_n(&pbgra_valid, __ATOMIC_ACQUIRE)) return pbgra;
    if (!pbgra) {
        size_t n;
        if (!wic_alloc_size(w, h, 4, &n) || !(pbgra = (BYTE *)malloc(n))) return nullptr;
    }
    if (gp_bitmap_read(this, GpRect{ 0, 0, (INT)w, (INT)h }, wic_pf_find(GUID_WICPixelFormat32bppPBGRA), pbgra, (INT)w * 4) != Ok) return nullptr;
    __atomic_store_n(&pbgra_valid, true, __ATOMIC_RELEASE);
    return pbgra;
}

static void gp_default_palette(PixelFormat fmt, std::vector<ARGB> &pal, UINT &palflags)
{
    if (fmt == PF_1bppIndexed) {
        pal = { 0xff000000u, 0xffffffffu };
        palflags = 0;
        return;
    }
    static const BYTE ht[6] = { 0x00, 0x33, 0x66, 0x99, 0xcc, 0xff };
    UINT count = (fmt == PF_4bppIndexed) ? 16u : 256u;
    pal.resize(count);
    for (UINT i = 0; i < count; i++) {
        if (i < 8) {
            pal[i] = 0xff000000u | ((i & 1) ? 0x800000u : 0u) | ((i & 2) ? 0x8000u : 0u) | ((i & 4) ? 0x80u : 0u);
        } else if (i == 8) {
            pal[i] = 0xffc0c0c0u;
        } else if (i < 16) {
            pal[i] = 0xff000000u | ((i & 1) ? 0xff0000u : 0u) | ((i & 2) ? 0xff00u : 0u) | ((i & 4) ? 0xffu : 0u);
        } else if (i < 40) {
            pal[i] = 0x00000000u;
        } else {
            UINT k = i - 40;
            pal[i] = 0xff000000u | ((UINT)ht[(k / 36) % 6] << 16) | ((UINT)ht[(k / 6) % 6] << 8) | (UINT)ht[k % 6];
        }
    }
    palflags = PaletteFlagsHalftone;
}

GpStatus gp_bitmap_new(UINT w, UINT h, PixelFormat fmt, GpBitmap **out)
{
    const wic_pf *pf = gp_wic_format(fmt);
    if (!pf) return NotImplemented;
    uint64_t stride = wic_default_stride(pf->bpp, w);
    size_t n;
    /* Windows: a bitmap whose stride or size does not fit an INT is InvalidParameter (.NET's "Parameter is not valid") */
    if (stride > 0x7fffffff || !wic_alloc_size(stride, h, 1, &n) || n > 0x7fffffff) return InvalidParameter;
    BYTE *p = (BYTE *)calloc(1, n ? n : 1);
    if (!p) return OutOfMemory;
    GpBitmap *b = new (std::nothrow) GpBitmap();
    if (!b) { free(p); return OutOfMemory; }
    b->raw = ImageFormatMemoryBMP;
    b->w = w; b->h = h; b->fmt = fmt; b->pf = pf; b->stride = (INT)stride; b->bits = b->own = p;
    b->flags = has_alpha(fmt) ? ImageFlagsHasAlpha : 0;
    if (is_indexed(fmt)) {
        /* Windows: a black and white palette for 1 bpp, GDI+ halftone palette for 4 and 8 bpp */
        gp_default_palette(fmt, b->pal, b->palflags);
    }
    *out = b;
    return Ok;
}

/* ================================================================== decoding */
GpStatus gp_decode_frame(IWICBitmapDecoder_ *dec, UINT index, GpBitmap *b)
{
    IWICBitmapFrameDecode_ *f = nullptr;
    HRESULT hr = dec->GetFrame(index, &f);
    if (FAILED(hr)) return gp_status(hr);
    GUID g;
    UINT w = 0, h = 0;
    double dx = 96, dy = 96;
    if (FAILED(hr = f->GetSize(&w, &h)) || FAILED(hr = f->GetPixelFormat(&g))) { f->Release(); return gp_status(hr); }
    if (FAILED(f->GetResolution(&dx, &dy)) || dx <= 0 || dy <= 0) dx = dy = 96;
    const wic_pf *spf = wic_pf_find(g);
    PixelFormat fmt = PF_32bppARGB;
    const wic_pf *want = nullptr;
    /* Windows 7+ (Wine's test_png_color_formats): 1 bpp grey is 1bppIndexed, other grey 32bppARGB (GRAY colour space),
     * 2 bpp palettes and 16 bit channels 32bppARGB, the GDI+ layouts as they are */
    bool bw = false, gray = false;
    if (spf) {
        for (const fmt_map &m : fmts) if (*m.wic == g) fmt = m.gp;
        if (fmt != PF_32bppARGB || g == GUID_WICPixelFormat32bppBGRA) want = spf;
        else if (spf->id == PFI_BW) { want = spf; bw = true; fmt = PF_1bppIndexed; }
        else if (spf->id == PFI_RGB24) fmt = PF_24bppRGB;
        else gray = (spf->flags & PF_GRAY) != 0;
    }
    const wic_pf *dpf = gp_wic_format(fmt);
    wic_buf buf;
    UINT stride = 0;
    std::vector<WICColor> pal;
    hr = wic_read_source(f, want ? want : dpf, buf, w, h, stride, &pal);
    if (SUCCEEDED(hr) && dpf->flags & PF_INDEXED && !bw && pal.empty()) {
        IWICPalette_ *p = nullptr;
        wic_create_palette(&p);
        if (p && dec->CopyPalette(p) == S_OK) pal = wic_palette_get(p);
        if (p) p->Release();
    }
    f->Release();
    if (FAILED(hr)) return gp_status(hr);
    if (bw) pal = { 0xff000000u, 0xffffffffu };
    free(b->own); free(b->pbgra); b->pbgra = nullptr; b->pbgra_valid = false;
    b->own = b->bits = buf.p; buf.p = nullptr;
    b->w = w; b->h = h; b->fmt = fmt; b->pf = dpf; b->stride = (INT)stride;
    b->pal.assign(pal.begin(), pal.end());
    b->palflags = bw ? PaletteFlagsGrayScale : 0;
    for (ARGB c : b->pal) if ((c >> 24) != 0xff) b->palflags |= PaletteFlagsHasAlpha;
    b->dpix = (REAL)dx; b->dpiy = (REAL)dy;
    b->flags = ImageFlagsHasRealPixelSize | ImageFlagsReadOnly | ImageFlagsHasRealDPI
             | (b->raw == ImageFormatJPEG ? ImageFlagsColorSpaceYCBCR : gray ? ImageFlagsColorSpaceGRAY : ImageFlagsColorSpaceRGB)
             | (has_alpha(fmt) || (b->palflags & PaletteFlagsHasAlpha) ? ImageFlagsHasAlpha : 0);
    return Ok;
}

namespace {
GpStatus decode_frame(IWICBitmapDecoder_ *dec, UINT index, GpBitmap *b) { return gp_decode_frame(dec, index, b); }
GpStatus image_from_decoder(IWICBitmapDecoder_ *dec, GpBitmap **out)
{
    GUID container;
    UINT n = 0;
    HRESULT hr = dec->GetContainerFormat(&container);
    if (SUCCEEDED(hr)) hr = dec->GetFrameCount(&n);
    if (FAILED(hr)) { dec->Release(); return gp_status(hr); }
    if (!n) { dec->Release(); return UnknownImageFormat; }
    GpBitmap *b = new (std::nothrow) GpBitmap();
    if (!b) { dec->Release(); return OutOfMemory; }
    b->raw = ImageFormatMemoryBMP;
    for (const gp_codec &c : codecs) if (*c.container == container) b->raw = *c.format;
    GpStatus st = decode_frame(dec, 0, b);
    if (st != Ok) { dec->Release(); delete b; return st; }
    gp_read_props(dec, 0, b);
    b->frames = n;
    if (n > 1) b->dec = dec;   /* for GdipImageSelectActiveFrame */
    else dec->Release();
    *out = b;
    return Ok;
}

GpStatus load_stream(IStream_ *s, GpBitmap **out)
{
    /* from the start of the stream (as Wine's, which programs run with today); the decoders never read at or past
     * its end (topic 215: Guild Wars 2's stream asserts on that) */
    HRESULT hr = s->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr);
    if (FAILED(hr)) return gp_status(hr);
    IWICImagingFactory2_ *f = factory();
    if (!f) return OutOfMemory;
    IWICBitmapDecoder_ *dec = nullptr;
    if (FAILED(hr = f->CreateDecoderFromStream(s, nullptr, WICDecodeMetadataCacheOnDemand, &dec)))
        return hr == E_OUTOFMEMORY ? OutOfMemory : InvalidParameter;   /* Windows: not an image -> InvalidParameter */
    GpStatus st = image_from_decoder(dec, out);
    return st == Ok || st == OutOfMemory ? st : InvalidParameter;
}

GpStatus load_file(const WCHAR *name, GpBitmap **out)
{
    IWICImagingFactory2_ *f = factory();
    if (!f) return OutOfMemory;
    IWICBitmapDecoder_ *dec = nullptr;
    HRESULT hr = f->CreateDecoderFromFilename(name, nullptr, 0x80000000 /* GENERIC_READ */, WICDecodeMetadataCacheOnDemand, &dec);
    if (FAILED(hr)) return gp_status(hr);
    return image_from_decoder(dec, out);
}
}

/* ================================================================== startup */
namespace {
struct StartupInput { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread, SuppressExternalCodecs; };
struct StartupOutput { void *NotificationHook, *NotificationUnhook; };
ULONG_PTR startup_tokens;
WINAPI GpStatus notification_hook(ULONG_PTR *token)
{
    if (!token) return InvalidParameter;
    *token = __atomic_add_fetch(&startup_tokens, 1, __ATOMIC_RELAXED);
    return Ok;
}
WINAPI void notification_unhook(ULONG_PTR) {}
}

static int startup_refs = 0;
bool gp_initialized() { return __atomic_load_n(&startup_refs, __ATOMIC_ACQUIRE) > 0; }

static WINAPI GpStatus tt_GdiplusStartup(ULONG_PTR *token, const StartupInput *in, StartupOutput *out)
{
    if (!token || !in) return InvalidParameter;
    if (in->GdiplusVersion < 1 || in->GdiplusVersion > 2) return UnsupportedGdiplusVersion;
    if (in->SuppressBackgroundThread && !out) return InvalidParameter;
    if (out) {
        out->NotificationHook = in->SuppressBackgroundThread ? (void *)notification_hook : nullptr;
        out->NotificationUnhook = in->SuppressBackgroundThread ? (void *)notification_unhook : nullptr;
    }
    __atomic_add_fetch(&startup_refs, 1, __ATOMIC_RELEASE);
    *token = __atomic_add_fetch(&startup_tokens, 1, __ATOMIC_RELAXED);
    return Ok;
}
static WINAPI void tt_GdiplusShutdown(ULONG_PTR)
{
    int cur = __atomic_load_n(&startup_refs, __ATOMIC_ACQUIRE);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(&startup_refs, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
    }
}
static WINAPI GpStatus tt_GdiplusNotificationHook(ULONG_PTR *token) { return notification_hook(token); }
static WINAPI void tt_GdiplusNotificationUnhook(ULONG_PTR) {}
static WINAPI void *tt_GdipAlloc(SIZE_T n) { if (!gp_initialized()) return nullptr; return tt_heap_alloc(n ? n : 1, false); }
static WINAPI void tt_GdipFree(void *p) { tt_heap_free(p); }

/* ================================================================== creating and loading */
static WINAPI GpStatus tt_GdipCreateBitmapFromScan0(INT w, INT h, INT stride, PixelFormat fmt, BYTE *scan0, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out) return InvalidParameter;
    *out = nullptr;
    if (w <= 0 || h <= 0) return InvalidParameter;
    if (scan0 && (!stride || stride % 4)) return InvalidParameter;
    if (!known_format(fmt)) return InvalidParameter;
    if (!gp_wic_format(fmt)) return NotImplemented;
    if (!scan0) return gp_bitmap_new((UINT)w, (UINT)h, fmt, out);
    /* a row that does not fit an INT (gp_bitmap_new's limit, the stride type of LockBits) */
    if (wic_default_stride(gp_wic_format(fmt)->bpp, (UINT)w) > 0x7fffffff) return InvalidParameter;
    GpBitmap *b = new (std::nothrow) GpBitmap();
    if (!b) return OutOfMemory;
    b->raw = ImageFormatMemoryBMP;
    b->w = (UINT)w; b->h = (UINT)h; b->fmt = fmt; b->pf = gp_wic_format(fmt); b->stride = stride; b->bits = scan0;
    b->flags = has_alpha(fmt) ? ImageFlagsHasAlpha : 0;
    if (is_indexed(fmt)) {
        gp_default_palette(fmt, b->pal, b->palflags);
    }
    *out = b;
    return Ok;
}

static WINAPI GpStatus tt_GdipLoadImageFromStream(IStream_ *s, GpImage **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!s || !out) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = load_stream(s, &b);
    if (st == Ok) {
        s->AddRef();
        b->src_stream = s;
    } else if (((GpStatus (WINAPI *)(IStream_ *, GpBitmap **))gp_api("gdiplus", "GdipCreateMetafileFromStream"))(s, &b) == Ok) {
        st = Ok;   /* EMF/WMF */
    }
    *out = st == Ok ? b : nullptr;
    return st;
}
static WINAPI GpStatus tt_GdipCreateBitmapFromStream(IStream_ *s, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!s || !out) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = load_stream(s, &b);
    if (st == Ok) {
        s->AddRef();
        b->src_stream = s;
    }
    *out = st == Ok ? b : nullptr;
    return st;
}
static WINAPI GpStatus tt_GdipLoadImageFromFile(const WCHAR *name, GpImage **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!name || !out) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = load_file(name, &b);
    if (st != Ok && ((GpStatus (WINAPI *)(const WCHAR *, GpBitmap **))gp_api("gdiplus", "GdipCreateMetafileFromFile"))(name, &b) == Ok) st = Ok;   /* EMF/WMF */
    if (st != Ok && st != NotImplemented) st = OutOfMemory;   /* Windows: a missing or undecodable file is OutOfMemory */
    *out = st == Ok ? b : nullptr;
    return st;
}
static WINAPI GpStatus tt_GdipCreateBitmapFromFile(const WCHAR *name, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!name || !out) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = load_file(name, &b);
    if (st != Ok && st != OutOfMemory) st = InvalidParameter;   /* Windows: a missing file is InvalidParameter here */
    *out = st == Ok ? b : nullptr;
    return st;
}

static GpBitmap *clone_bitmap(GpBitmap *s)
{
    GpBitmap *b = nullptr;
    if (gp_bitmap_new(s->w, s->h, s->fmt, &b) != Ok) return nullptr;
    if (s->h) for (UINT y = 0; y < s->h; y++) memcpy(b->bits + (size_t)y * b->stride, s->bits + (intptr_t)y * s->stride, wic_row_bytes(s->pf->bpp, s->w));
    b->raw = s->raw; b->flags = s->flags; b->dpix = s->dpix; b->dpiy = s->dpiy; b->pal = s->pal; b->palflags = s->palflags;
    b->props = s->props;
    if (s->meta) { b->type = s->type; b->meta = gp_meta_clone(s->meta); }
    return b;
}
static WINAPI GpStatus tt_GdipCloneImage(GpImage *img, GpImage **out)
{
    if (!out) return InvalidParameter;
    *out = nullptr;
    if (!img) return InvalidParameter;
    GpBitmap *b = clone_bitmap((GpBitmap *)img);
    if (!b) return OutOfMemory;
    *out = b;
    return Ok;
}
static WINAPI GpStatus tt_GdipCloneBitmapAreaI(INT x, INT y, INT w, INT h, PixelFormat fmt, GpBitmap *src, GpBitmap **out)
{
    if (!out) return InvalidParameter;
    *out = nullptr;
    if (!src || x < 0 || y < 0 || w <= 0 || h <= 0 || (UINT)x + (uint64_t)w > src->w || (UINT)y + (uint64_t)h > src->h) return InvalidParameter;
    if (!known_format(fmt)) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_new((UINT)w, (UINT)h, fmt, &b);
    if (st != Ok) return st;
    if (is_indexed(fmt) && is_indexed(src->fmt) && src->pf->bpp <= b->pf->bpp && !src->pal.empty()) {
        b->pal = src->pal; b->palflags = src->palflags;
    }
    st = gp_bitmap_read(src, GpRect{ x, y, w, h }, b->pf, b->bits, b->stride,
                        is_indexed(fmt) ? b->pal.data() : nullptr, is_indexed(fmt) ? (UINT)b->pal.size() : 0);
    if (st != Ok) { delete b; return st; }
    b->dpix = src->dpix; b->dpiy = src->dpiy;
    *out = b;
    return Ok;
}
GpStatus gp_bitmap_clone_area(GpBitmap *src, const GpRect &rc, GpBitmap **out) { return tt_GdipCloneBitmapAreaI(rc.X, rc.Y, rc.Width, rc.Height, src->fmt, src, out); }
static WINAPI GpStatus tt_GdipCloneBitmapArea(REAL x, REAL y, REAL w, REAL h, PixelFormat fmt, GpBitmap *src, GpBitmap **out)
{
    return tt_GdipCloneBitmapAreaI((INT)lrintf(x), (INT)lrintf(y), (INT)lrintf(w), (INT)lrintf(h), fmt, src, out);
}
static WINAPI GpStatus tt_GdipDisposeImage(GpImage *img)
{
    if (!img) return InvalidParameter;
    {
        tt::ScopedLock l(g_live_img_mu);
        if (!g_live_imgs || g_live_imgs->find(img) == g_live_imgs->end()) return ObjectBusy;
        if (__atomic_load_n(&((GpBitmap *)img)->busy, __ATOMIC_ACQUIRE)) return ObjectBusy;
        g_live_imgs->erase(img);
    }
    delete (GpBitmap *)img;
    return Ok;
}

/* ================================================================== image information */
static WINAPI GpStatus tt_GdipGetImageWidth(GpImage *img, UINT *w) { if (!img || !w) return InvalidParameter; *w = ((GpBitmap *)img)->w; return Ok; }
static WINAPI GpStatus tt_GdipGetImageHeight(GpImage *img, UINT *h) { if (!img || !h) return InvalidParameter; *h = ((GpBitmap *)img)->h; return Ok; }
static WINAPI GpStatus tt_GdipGetImageDimension(GpImage *img, REAL *w, REAL *h)
{
    if (!img || !w || !h) return InvalidParameter;
    *w = (REAL)((GpBitmap *)img)->w; *h = (REAL)((GpBitmap *)img)->h;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetImageBounds(GpImage *img, GpRectF *r, INT *unit)
{
    if (!img || !r || !unit) return InvalidParameter;
    *r = GpRectF{ 0, 0, (REAL)((GpBitmap *)img)->w, (REAL)((GpBitmap *)img)->h };
    *unit = 2;   /* UnitPixel */
    return Ok;
}
static WINAPI GpStatus tt_GdipGetImagePixelFormat(GpImage *img, PixelFormat *f) { if (!img || !f) return InvalidParameter; *f = ((GpBitmap *)img)->fmt; return Ok; }
static WINAPI GpStatus tt_GdipGetImageType(GpImage *img, INT *t) { if (!img || !t) return InvalidParameter; *t = img->type; return Ok; }
static WINAPI GpStatus tt_GdipGetImageRawFormat(GpImage *img, GUID *g) { if (!img || !g) return InvalidParameter; *g = img->raw; return Ok; }
static WINAPI GpStatus tt_GdipGetImageFlags(GpImage *img, UINT *f) { if (!img || !f) return InvalidParameter; *f = img->flags; return Ok; }
static WINAPI GpStatus tt_GdipGetImageHorizontalResolution(GpImage *img, REAL *r) { if (!img || !r) return InvalidParameter; *r = img->dpix; return Ok; }
static WINAPI GpStatus tt_GdipGetImageVerticalResolution(GpImage *img, REAL *r) { if (!img || !r) return InvalidParameter; *r = img->dpiy; return Ok; }
static WINAPI GpStatus tt_GdipBitmapSetResolution(GpBitmap *b, REAL x, REAL y)
{
    if (!b || !(x > 0) || !(y > 0)) return InvalidParameter;
    b->dpix = x; b->dpiy = y;
    return Ok;
}
static WINAPI GpStatus tt_GdipImageGetFrameDimensionsCount(GpImage *img, UINT *n) { if (!img || !n) return InvalidParameter; *n = 1; return Ok; }
static const GUID &frame_dimension(GpImage *img) { return img->raw == ImageFormatGIF ? FrameDimensionTime : FrameDimensionPage; }
static WINAPI GpStatus tt_GdipImageGetFrameDimensionsList(GpImage *img, GUID *list, UINT n)
{
    if (!img || !list || n != 1) return InvalidParameter;
    list[0] = frame_dimension(img);
    return Ok;
}
static WINAPI GpStatus tt_GdipImageGetFrameCount(GpImage *img, const GUID *dim, UINT *n)
{
    if (!img || !n) return InvalidParameter;
    if (dim && *dim != frame_dimension(img)) return InvalidParameter;
    *n = ((GpBitmap *)img)->frames;
    return Ok;
}
static WINAPI GpStatus tt_GdipImageSelectActiveFrame(GpImage *img, const GUID *dim, UINT index)
{
    GpBitmap *b = (GpBitmap *)img;
    if (!b || (dim && *dim != frame_dimension(img)) || index >= b->frames) return InvalidParameter;
    if (b->locked) return WrongState;
    /* a Graphics on it handed out its HDC: the DIB has this frame's size (GdipReleaseDC writes it back) */
    if (__atomic_load_n(&b->busy, __ATOMIC_ACQUIRE)) return ObjectBusy;
    if (index == b->active) return Ok;
    if (!b->dec) return InvalidParameter;
    GpStatus st = decode_frame(b->dec, index, b);
    if (st == Ok) {
        b->active = index;
        if (b->raw != ImageFormatGIF) gp_read_props(b->dec, index, b);   /* Windows: a GIF's properties are the file's */
    }
    return st;
}

/* palettes: ColorPalette { UINT Flags, Count; ARGB Entries[] } */
static WINAPI GpStatus tt_GdipGetImagePaletteSize(GpImage *img, INT *size)
{
    if (!img || !size) return InvalidParameter;
    size_t n = ((GpBitmap *)img)->pal.size();
    *size = (INT)(8 + 4 * (n ? n : 1));
    return Ok;
}
static WINAPI GpStatus tt_GdipGetImagePalette(GpImage *img, UINT *pal, INT size)
{
    GpBitmap *b = (GpBitmap *)img;
    if (!b || !pal) return InvalidParameter;
    size_t n = b->pal.size();
    if (size < (INT)(8 + 4 * n)) return InvalidParameter;
    pal[0] = b->palflags; pal[1] = (UINT)n;
    if (n) memcpy(pal + 2, b->pal.data(), 4 * n);
    return Ok;
}
static WINAPI GpStatus tt_GdipSetImagePalette(GpImage *img, const UINT *pal)
{
    if (!gp_obj_valid(img, GP_KIND_IMAGE) || !pal || !tt_mem_readable(pal, 8) || pal[1] > 256 ||
        !tt_mem_readable(pal, 8 + 4 * (size_t)pal[1])) return InvalidParameter;
    GpBitmap *b = (GpBitmap *)img;
    b->pal.assign(pal + 2, pal + 2 + pal[1]);
    b->palflags = pal[0];
    b->dirty();
    return Ok;
}

/* ================================================================== pixels */
static WINAPI GpStatus tt_GdipBitmapGetPixel(GpBitmap *b, INT x, INT y, ARGB *c)
{
    if (!b || !c || x < 0 || y < 0 || (UINT)x >= b->w || (UINT)y >= b->h) return InvalidParameter;
    if (b->locked) return WrongState;
    return gp_bitmap_read(b, GpRect{ x, y, 1, 1 }, wic_pf_find(GUID_WICPixelFormat32bppBGRA), (BYTE *)c, 4);
}
static WINAPI GpStatus tt_GdipBitmapSetPixel(GpBitmap *b, INT x, INT y, ARGB c)
{
    if (!b || x < 0 || y < 0 || (UINT)x >= b->w || (UINT)y >= b->h || is_indexed(b->fmt)) return InvalidParameter;
    if (b->locked) return WrongState;
    return gp_bitmap_write(b, GpRect{ x, y, 1, 1 }, wic_pf_find(GUID_WICPixelFormat32bppBGRA), (const BYTE *)&c, 4);
}

static GpStatus lock_bits(GpBitmap *b, const GpRect &r, UINT mode, PixelFormat fmt, const wic_pf *pf, GpBitmapData *d);
static WINAPI GpStatus tt_GdipBitmapLockBits(GpBitmap *b, const GpRect *rc, UINT mode, PixelFormat fmt, GpBitmapData *d)
{
    if (!b || !d) return InvalidParameter;
    GpRect r = rc ? *rc : GpRect{ 0, 0, (INT)b->w, (INT)b->h };
    if (r.X < 0 || r.Y < 0 || r.Width <= 0 || r.Height <= 0 || (uint64_t)r.X + r.Width > b->w || (uint64_t)r.Y + r.Height > b->h) return InvalidParameter;
    if (!known_format(fmt)) return InvalidParameter;
    const wic_pf *pf = gp_wic_format(fmt);
    if (!pf) return NotImplemented;
    int unlocked = 0;
    if (__atomic_load_n(&b->busy, __ATOMIC_ACQUIRE) || !__atomic_compare_exchange_n(&b->locked, &unlocked, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return WrongState;
    GpStatus st = lock_bits(b, r, mode, fmt, pf, d);
    __atomic_store_n(&b->locked, st == Ok ? 2 : 0, __ATOMIC_RELEASE);
    return st;
}
/* LockBits with b->locked held at 1 */
static GpStatus lock_bits(GpBitmap *b, const GpRect &r, UINT mode, PixelFormat fmt, const wic_pf *pf, GpBitmapData *d)
{
    bool user = mode & ImageLockModeUserInputBuf;
    if (user && (!d->Scan0 || !d->Stride)) return InvalidParameter;
    /* rows of a too-small stride would overlap and the last one run past the caller's |stride| x height buffer */
    if (user && (uint64_t)(d->Stride < 0 ? -(int64_t)d->Stride : d->Stride) < wic_row_bytes(pf->bpp, (UINT)r.Width)) return InvalidParameter;
    INT stride;
    BYTE *buf;
    if (!user && fmt == b->fmt && !((size_t)r.X * pf->bpp % 8)) {
        /* the bitmap's own memory, as Windows hands out */
        buf = b->bits + (intptr_t)r.Y * b->stride + (size_t)r.X * pf->bpp / 8;
        stride = b->stride;
        b->lock_tmp = nullptr;
    } else if (user) {
        buf = (BYTE *)d->Scan0; stride = d->Stride;
        b->lock_tmp = nullptr;
    } else {
        size_t n;
        stride = (INT)wic_default_stride(pf->bpp, (UINT)r.Width);
        if (!wic_alloc_size((UINT)stride, (UINT)r.Height, 1, &n) || !(buf = (BYTE *)malloc(n))) return OutOfMemory;
        b->lock_tmp = buf;
    }
    if (buf != b->bits + (intptr_t)r.Y * b->stride + (size_t)r.X * pf->bpp / 8 || fmt != b->fmt) {
        /* Windows fills the buffer for write-only locks too */
        GpStatus st = gp_bitmap_read(b, r, pf, buf, stride);
        if (st != Ok) { free(b->lock_tmp); b->lock_tmp = nullptr; return st; }
    }
    b->lock_mode = mode; b->lock_rc = r; b->lock_fmt = fmt; b->lock_stride = stride;
    b->lock_user = user ? buf : nullptr;
    d->Width = (UINT)r.Width; d->Height = (UINT)r.Height; d->Stride = stride; d->PixelFormat = fmt; d->Scan0 = buf; d->Reserved = 0;
    if (mode & ImageLockModeWrite) b->dirty();
    return Ok;
}
static WINAPI GpStatus tt_GdipBitmapUnlockBits(GpBitmap *b, GpBitmapData *d)
{
    if (!b || !d) return InvalidParameter;
    int was = 2;
    if (!__atomic_compare_exchange_n(&b->locked, &was, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return WrongState;
    GpStatus st = Ok;
    BYTE *src = b->lock_tmp ? b->lock_tmp : (BYTE *)b->lock_user;
    if ((b->lock_mode & ImageLockModeWrite) && src) st = gp_bitmap_write(b, b->lock_rc, gp_wic_format(b->lock_fmt), src, b->lock_stride);
    if (b->lock_mode & ImageLockModeWrite) b->dirty();
    free(b->lock_tmp); b->lock_tmp = nullptr; b->lock_user = nullptr;
    __atomic_store_n(&b->locked, 0, __ATOMIC_RELEASE);
    return st;
}

/* ================================================================== GDI interop */
namespace {
struct BIH { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG xppm, yppm; DWORD biClrUsed, biClrImportant; };
struct BITMAP_ { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; };
struct ICONINFO_ { BOOL fIcon; DWORD xHotspot, yHotspot; HANDLE hbmMask, hbmColor; };
template <class F> F api(const char *dll, const char *n) { return (F)gp_api(dll, n); }
HANDLE dib32(INT w, INT h, void **bits)
{
    BIH bi = { sizeof bi, w, -h, 1, 32, 0, 0, 0, 0, 0, 0 };
    return api<HANDLE (WINAPI *)(HDC, const void *, UINT, void **, HANDLE, DWORD)>("gdi32", "CreateDIBSection")(nullptr, &bi, 0, bits, nullptr, 0);
}
/* the bitmap as 32 bpp top-down rows: premultiplied, composited over bg when bg has alpha */
bool bitmap_bgra(GpBitmap *b, ARGB bg, BYTE *d)
{
    INT ss;
    const BYTE *s = b->source_pbgra(&ss);
    if (!s) return false;
    UINT ba = bg >> 24, bb = bg & 0xff, bgg = (bg >> 8) & 0xff, br = (bg >> 16) & 0xff;
    for (UINT y = 0; y < b->h; y++) {
        const BYTE *p = s + (intptr_t)y * ss;
        BYTE *o = d + (size_t)y * b->w * 4;
        if (!ba) { memcpy(o, p, (size_t)b->w * 4); continue; }
        for (UINT x = 0; x < b->w; x++, p += 4, o += 4) {
            UINT ia = 255 - p[3];
            o[0] = (BYTE)(p[0] + (bb * ba / 255 * ia + 127) / 255);
            o[1] = (BYTE)(p[1] + (bgg * ba / 255 * ia + 127) / 255);
            o[2] = (BYTE)(p[2] + (br * ba / 255 * ia + 127) / 255);
            o[3] = (BYTE)(p[3] + (ba * ia + 127) / 255);
        }
    }
    return true;
}
}
static WINAPI GpStatus tt_GdipCreateHBITMAPFromBitmap(GpBitmap *b, HANDLE *out, ARGB bg)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out) return InvalidParameter;
    *out = nullptr;
    if (!b) return InvalidParameter;
    void *bits = nullptr;
    HANDLE h = dib32((INT)b->w, (INT)b->h, &bits);
    if (!h || !bits) return GenericError;
    if (!bitmap_bgra(b, bg, (BYTE *)bits)) { api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteObject")(h); return OutOfMemory; }
    *out = h;
    return Ok;
}
static WINAPI GpStatus tt_GdipCreateBitmapFromHBITMAP(HANDLE hbm, HANDLE hpal, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    (void)hpal;
    if (!hbm || !out) return InvalidParameter;
    BITMAP_ bm;
    if (api<int (WINAPI *)(HANDLE, int, void *)>("gdi32", "GetObjectW")(hbm, sizeof bm, &bm) < (int)sizeof bm || bm.bmWidth <= 0 || !bm.bmHeight)
        return InvalidParameter;
    *out = nullptr;
    INT w = bm.bmWidth, h = bm.bmHeight < 0 ? -bm.bmHeight : bm.bmHeight;
    /* Windows keeps 1, 4 and 8 bpp bitmaps indexed, with the bitmap's colour table as the palette */
    WORD bpp = bm.bmBitsPixel;
    PixelFormat fmt = bpp == 1 ? PF_1bppIndexed : bpp == 4 ? PF_4bppIndexed : bpp == 8 ? PF_8bppIndexed :
                      bpp == 32 ? PF_32bppRGB : bpp == 16 ? PF_16bppRGB555 : PF_24bppRGB;
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_new((UINT)w, (UINT)h, fmt, &b);
    if (st != Ok) return st;
    struct { BIH h; DWORD colors[256]; } bi = { { sizeof(BIH), w, -h, 1, (WORD)gp_bpp(fmt), 0, 0, 0, 0, 0, 0 }, {} };
    HDC dc = api<HDC (WINAPI *)(HDC)>("gdi32", "CreateCompatibleDC")(nullptr);
    int got = api<int (WINAPI *)(HDC, HANDLE, UINT, UINT, void *, void *, UINT)>("gdi32", "GetDIBits")(dc, hbm, 0, (UINT)h, b->bits, &bi, 0);
    api<BOOL (WINAPI *)(HDC)>("gdi32", "DeleteDC")(dc);
    if (got != h) { delete b; return GenericError; }
    if (gp_bpp(fmt) <= 8) {
        b->pal.resize(1u << gp_bpp(fmt));
        for (size_t i = 0; i < b->pal.size(); i++) b->pal[i] = 0xff000000 | (bi.colors[i] & 0xffffff);   /* RGBQUAD: B, G, R */
        b->palflags = 0;
    }
    *out = b;
    return Ok;
}
static WINAPI GpStatus tt_GdipCreateHICONFromBitmap(GpBitmap *b, HICON *out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out) return InvalidParameter;
    *out = nullptr;
    if (!b) return InvalidParameter;
    void *bits = nullptr;
    HANDLE color = dib32((INT)b->w, (INT)b->h, &bits);
    if (!color || !bits) return GenericError;
    auto del = api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteObject");
    if (!bitmap_bgra(b, 0, (BYTE *)bits)) { del(color); return OutOfMemory; }
    /* 1 bpp mask: set where the pixel is fully transparent */
    UINT ms = ((b->w + 15) / 16) * 2;   /* CreateBitmap rows are WORD-aligned */
    std::vector<BYTE> mask((size_t)ms * b->h);
    for (UINT y = 0; y < b->h; y++)
        for (UINT x = 0; x < b->w; x++)
            if (!((BYTE *)bits)[((size_t)y * b->w + x) * 4 + 3]) mask[(size_t)y * ms + x / 8] |= (BYTE)(0x80 >> (x % 8));
    HANDLE hm = api<HANDLE (WINAPI *)(int, int, UINT, UINT, const void *)>("gdi32", "CreateBitmap")((int)b->w, (int)b->h, 1, 1, mask.data());
    ICONINFO_ ii = { TRUE, 0, 0, hm, color };
    HICON ic = api<HICON (WINAPI *)(ICONINFO_ *)>("user32", "CreateIconIndirect")(&ii);
    del(color); if (hm) del(hm);
    if (!ic) return GenericError;
    *out = ic;
    return Ok;
}
static WINAPI GpStatus tt_GdipCreateBitmapFromHICON(HICON icon, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out) return InvalidParameter;
    *out = nullptr;
    if (!icon) return InvalidParameter;
    IWICImagingFactory2_ *f = factory();
    if (!f) return OutOfMemory;
    IWICBitmap_ *wb = nullptr;
    HRESULT hr = f->CreateBitmapFromHICON(icon, &wb);
    if (FAILED(hr)) return InvalidParameter;
    UINT w = 0, h = 0;
    wb->GetSize(&w, &h);
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_new(w, h, PF_32bppARGB, &b);
    if (st == Ok) {
        WICRect rc = { 0, 0, (INT)w, (INT)h };
        IWICFormatConverter_ *c = nullptr;
        wic_create_converter(&c);
        hr = c ? c->Initialize(wb, &GUID_WICPixelFormat32bppBGRA, 0, nullptr, 0, 0) : E_OUTOFMEMORY;
        if (SUCCEEDED(hr)) hr = c->CopyPixels(&rc, (UINT)b->stride, (UINT)b->stride * h, b->bits);
        if (c) c->Release();
        if (FAILED(hr)) { delete b; st = gp_status(hr); }
    }
    wb->Release();
    if (st == Ok) *out = b;
    return st;
}

/* ================================================================== codecs */
namespace {
/* what Titania's WIC can do here: the flags without Encoder / Decoder where it has no such codec (the JPEG codecs need
 * libjpeg-turbo of the process' architecture) */
DWORD codec_flags(const gp_codec &c)
{
    DWORD f = c.flags;
    for (int enc = 0; enc < 2; enc++) {
        const wic_codec *w = wic_find_codec(*c.container, enc);
        if (!w || (w->available && !w->available())) f &= enc ? ~1u : ~2u;
    }
    return f;
}
UINT codec_size(const gp_codec &c, bool enc)
{
    (void)enc;
    auto len = [](const char16_t *s) { UINT n = 0; while (s[n]) n++; return (n + 1) * 2; };
    return (UINT)sizeof(ImageCodecInfo_) + len(c.name) + len(c.desc) + len(c.ext) + len(c.mime) + 2 * c.sigcount * c.sigsize;
}
void codec_list(bool enc, UINT *n, UINT *size)
{
    *n = 0; *size = 0;
    for (const gp_codec &c : codecs) if (codec_flags(c) & (enc ? 1 : 2)) { (*n)++; *size += codec_size(c, enc); }
}
GpStatus codec_fill(bool enc, UINT n, UINT size, ImageCodecInfo_ *out)
{
    UINT cn, cs;
    codec_list(enc, &cn, &cs);
    if (!out || n != cn || size != cs) return GenericError;
    BYTE *extra = (BYTE *)(out + cn);
    auto put = [&](const char16_t *s) { UINT k = 0; while (s[k]) k++; WCHAR *d = (WCHAR *)extra; memcpy(d, s, (k + 1) * 2); extra += (k + 1) * 2; return (const WCHAR *)d; };
    ImageCodecInfo_ *o = out;
    for (const gp_codec &c : codecs) {
        DWORD flags = codec_flags(c);
        if (!(flags & (enc ? 1 : 2))) continue;
        o->Clsid = c.clsid; o->FormatID = *c.format;
        o->CodecName = put(c.name); o->DllName = nullptr; o->FormatDescription = put(c.desc);
        o->FilenameExtension = put(c.ext); o->MimeType = put(c.mime);
        o->Flags = flags; o->Version = 1; o->SigCount = c.sigcount; o->SigSize = c.sigsize;
        UINT sb = c.sigcount * c.sigsize;
        o->SigPattern = extra; memcpy(extra, c.sig, sb); extra += sb;
        o->SigMask = extra; memset(extra, 0xff, sb); extra += sb;
        o++;
    }
    return Ok;
}
}
static WINAPI GpStatus tt_GdipGetImageEncodersSize(UINT *n, UINT *size)
{
    if (!n || !size) return InvalidParameter;
    codec_list(true, n, size);
    return Ok;
}
static WINAPI GpStatus tt_GdipGetImageEncoders(UINT n, UINT size, ImageCodecInfo_ *out) { return codec_fill(true, n, size, out); }
static WINAPI GpStatus tt_GdipGetImageDecodersSize(UINT *n, UINT *size)
{
    if (!n || !size) return InvalidParameter;
    codec_list(false, n, size);
    return Ok;
}
static WINAPI GpStatus tt_GdipGetImageDecoders(UINT n, UINT size, ImageCodecInfo_ *out) { return codec_fill(false, n, size, out); }

const GUID *gp_encoder_container(const GUID &clsid)
{
    for (const gp_codec &c : codecs) if (c.clsid == clsid && (codec_flags(c) & 1)) return c.container;
    return nullptr;
}
namespace {
struct EncoderParameter_ { GUID Guid; ULONG NumberOfValues, Type; void *Value; };
struct EncoderParameters_ { UINT Count; EncoderParameter_ Parameter[1]; };

GpStatus encode(GpBitmap *b, IStream_ *s, const GUID *clsid, const EncoderParameters_ *params)
{
    const gp_codec *codec = nullptr;
    for (const gp_codec &c : codecs) if (c.clsid == *clsid && (codec_flags(c) & 1)) codec = &c;
    if (!codec) return UnknownImageFormat;
    if (b->locked) return WrongState;
    IWICImagingFactory2_ *f = factory();
    if (!f) return OutOfMemory;
    /* the pixel format written: the bitmap's where the codec has it, else 32 bpp with alpha or 24 bpp */
    bool alpha = has_alpha(b->fmt) || (b->palflags & PaletteFlagsHasAlpha);
    const wic_pf *want;
    if (*codec->container == GUID_ContainerFormatJpeg) want = wic_pf_find(GUID_WICPixelFormat24bppBGR);
    else if (is_indexed(b->fmt)) want = b->pf;
    else want = wic_pf_find(alpha ? GUID_WICPixelFormat32bppBGRA : GUID_WICPixelFormat24bppBGR);
    IWICBitmapEncoder_ *e = nullptr;
    IWICBitmapFrameEncode_ *fr = nullptr;
    IPropertyBag2_ *bag = nullptr;
    HRESULT hr = f->CreateEncoder(codec->container, nullptr, &e);
    if (SUCCEEDED(hr)) hr = e->Initialize(s, WICBitmapNoCache);
    if (SUCCEEDED(hr)) hr = e->CreateNewFrame(&fr, &bag);
    if (SUCCEEDED(hr) && bag && params && *codec->container == GUID_ContainerFormatJpeg)
        for (UINT i = 0; i < params->Count; i++) {
            const EncoderParameter_ &p = params->Parameter[i];
            if (p.Guid != EncoderQuality || p.NumberOfValues < 1 || p.Type != 4 /* EncoderParameterValueTypeLong */ || !p.Value) continue;
            ULONG q = *(const ULONG *)p.Value;
            PROPBAG2_ pb = {};
            static const char16_t quality[] = u"ImageQuality";
            pb.pstrName = (WCHAR *)quality;
            PROPVARIANT v = {};
            v.vt = 4 /* VT_R4 */; v.fltVal = (q > 100 ? 100 : q) / 100.0f;
            bag->Write(1, &pb, &v);
        }
    if (SUCCEEDED(hr)) hr = fr->Initialize(bag);
    if (SUCCEEDED(hr)) hr = fr->SetSize(b->w, b->h);
    if (SUCCEEDED(hr)) hr = fr->SetResolution(b->dpix, b->dpiy);
    GUID g = *want->guid;
    if (SUCCEEDED(hr)) hr = fr->SetPixelFormat(&g);
    if (SUCCEEDED(hr) && g != *want->guid) {
        /* the encoder chose another format: write that one (an indexed one only from the same palette) */
        const wic_pf *got = wic_pf_find(g);
        if (!got || ((got->flags & PF_INDEXED) && !is_indexed(b->fmt))) hr = WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT;
        else want = got;
    }
    if (SUCCEEDED(hr) && (want->flags & PF_INDEXED)) {
        IWICPalette_ *p = nullptr;
        wic_create_palette(&p);
        if (p) { wic_palette_set(p, b->pal.data(), (UINT)b->pal.size(), WICBitmapPaletteTypeCustom); hr = fr->SetPalette(p); p->Release(); }
    }
    uint64_t stride = wic_default_stride(want->bpp, b->w);   /* a caller's Scan0 bitmap may be wider than INT rows */
    size_t n = 0;
    wic_buf px;
    if (SUCCEEDED(hr) && stride > 0x7fffffff) hr = E_INVALIDARG;
    if (SUCCEEDED(hr) && (!wic_alloc_size(stride, b->h, 1, &n) || n > 0x7fffffff || !px.alloc(n))) hr = E_OUTOFMEMORY;
    if (SUCCEEDED(hr)) {
        GpStatus st = gp_bitmap_read(b, GpRect{ 0, 0, (INT)b->w, (INT)b->h }, want, px.p, (INT)stride);
        if (st != Ok) hr = st == OutOfMemory ? E_OUTOFMEMORY : WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT;
    }
    if (SUCCEEDED(hr)) hr = fr->WritePixels(b->h, (UINT)stride, (UINT)n, px.p);
    if (SUCCEEDED(hr)) hr = fr->Commit();
    if (SUCCEEDED(hr)) hr = e->Commit();
    if (bag) bag->Release();
    if (fr) fr->Release();
    if (e) e->Release();
    return gp_status(hr);
}
}
GpStatus gp_encode(GpBitmap *b, IStream_ *s, const GUID *clsid, const void *params) { return encode(b, s, clsid, (const EncoderParameters_ *)params); }
static WINAPI GpStatus tt_GdipSaveImageToStream(GpImage *img, IStream_ *s, const GUID *clsid, const EncoderParameters_ *params)
{
    if (!img || !s || !clsid) return InvalidParameter;
    return encode((GpBitmap *)img, s, clsid, params);
}
static WINAPI GpStatus tt_GdipSaveImageToFile(GpImage *img, const WCHAR *name, const GUID *clsid, const EncoderParameters_ *params)
{
    if (!img || !name || !clsid) return InvalidParameter;
    /* the file first, as Windows: a path that cannot be created is Win32Error whatever the encoder (oracle
     * p14.gfx.gdip.save_bogus_encoder); an unknown encoder is then UnknownImageFormat from encode() */
    IWICImagingFactory2_ *f = factory();
    if (!f) return OutOfMemory;
    IWICStream_ *s = nullptr;
    HRESULT hr = f->CreateStream(&s);
    if (SUCCEEDED(hr)) hr = s->InitializeFromFilename(name, 0x40000000 /* GENERIC_WRITE */);
    if (FAILED(hr)) { if (s) s->Release(); return gp_status(hr) == AccessDenied ? AccessDenied : Win32Error; }
    GpStatus st = encode((GpBitmap *)img, s, clsid, params);
    s->Release();
    if (st != Ok) ((BOOL (WINAPI *)(const WCHAR *))gp_api("kernel32", "DeleteFileW"))(name);   /* no half-written file */
    return st;
}

static WINAPI GpStatus tt_gdiplus_ord_stub(void) { return NotImplemented; }

TT_EXPORTS("gdiplus", gdiplus_image,
    TT_X(GdiplusStartup), TT_X(GdiplusShutdown), TT_X(GdiplusNotificationHook), TT_X(GdiplusNotificationUnhook),
    TT_X(GdipAlloc), TT_X(GdipFree),
    TT_X(GdipCreateBitmapFromScan0), TT_X(GdipLoadImageFromStream), { "GdipLoadImageFromStreamICM", (void *)tt_GdipLoadImageFromStream },
    TT_X(GdipCreateBitmapFromStream), { "GdipCreateBitmapFromStreamICM", (void *)tt_GdipCreateBitmapFromStream },
    TT_X(GdipLoadImageFromFile), { "GdipLoadImageFromFileICM", (void *)tt_GdipLoadImageFromFile },
    TT_X(GdipCreateBitmapFromFile), { "GdipCreateBitmapFromFileICM", (void *)tt_GdipCreateBitmapFromFile },
    TT_X(GdipCloneImage), TT_X(GdipCloneBitmapAreaI), TT_X(GdipCloneBitmapArea), TT_X(GdipDisposeImage),
    TT_X(GdipGetImageWidth), TT_X(GdipGetImageHeight), TT_X(GdipGetImageDimension), TT_X(GdipGetImageBounds),
    TT_X(GdipGetImagePixelFormat), TT_X(GdipGetImageType), TT_X(GdipGetImageRawFormat), TT_X(GdipGetImageFlags),
    TT_X(GdipGetImageHorizontalResolution), TT_X(GdipGetImageVerticalResolution), TT_X(GdipBitmapSetResolution),
    TT_X(GdipImageGetFrameDimensionsCount), TT_X(GdipImageGetFrameDimensionsList), TT_X(GdipImageGetFrameCount),
    TT_X(GdipImageSelectActiveFrame), TT_X(GdipGetImagePaletteSize), TT_X(GdipGetImagePalette), TT_X(GdipSetImagePalette),
    TT_X(GdipBitmapGetPixel), TT_X(GdipBitmapSetPixel), TT_X(GdipBitmapLockBits), TT_X(GdipBitmapUnlockBits),
    TT_X(GdipCreateHBITMAPFromBitmap), TT_X(GdipCreateBitmapFromHBITMAP), TT_X(GdipCreateHICONFromBitmap), TT_X(GdipCreateBitmapFromHICON),
    TT_X(GdipGetImageEncodersSize), TT_X(GdipGetImageEncoders), TT_X(GdipGetImageDecodersSize), TT_X(GdipGetImageDecoders),
    TT_X(GdipSaveImageToStream), TT_X(GdipSaveImageToFile),
    { "#631", (void *)tt_gdiplus_ord_stub })
