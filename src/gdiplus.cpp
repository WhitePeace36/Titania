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
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/dib.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/read_once.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <limits.h>
#include <math.h>
#include <unordered_map>
#include <unordered_set>
#include <new>
#define TT_NOSP __attribute__((no_stack_protector))

/* 64-stripe live object table + lock-free per-stripe seqlock cache so gp_obj_valid_ms stays
 * 0-lock / 0-XMM-spill on the hot path with zero artificial object cap (H34-PERF-08). */
static constexpr unsigned GP_LIVE_STRIPES = 64u;
static constexpr unsigned GP_LIVE_CACHE_SLOTS = 16u;
struct GpLiveCacheSlot {
    uint32_t seq;
    uint8_t kind;
    uintptr_t ptr;
};
struct alignas(64) GpLiveStripe {
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    std::unordered_map<const void *, uint8_t> *map = nullptr;
    alignas(64) GpLiveCacheSlot cache[GP_LIVE_CACHE_SLOTS] = {};
};
static GpLiveStripe g_gp_live[GP_LIVE_STRIPES];

static inline unsigned gp_live_hash(const void *p)
{
#if TT_64
    uint64_t h = ((uint64_t)(uintptr_t)p >> 3) * 0x9e3779b97f4a7c15ull;
    return (unsigned)(h >> 54);   /* 10 bits: 64 stripes * 16 slots */
#else
    uint32_t h = ((uint32_t)(uintptr_t)p >> 2) * 0x9e3779b9u;
    return (unsigned)(h >> 22);   /* 10 bits: 64 stripes * 16 slots */
#endif
}

WINAPI void gp_obj_reg(const void *p, uint8_t kind)
{
    if (!p) return;
    unsigned h = gp_live_hash(p);
    GpLiveStripe &st = g_gp_live[h & (GP_LIVE_STRIPES - 1u)];
    GpLiveCacheSlot &cs = st.cache[(h >> 6) & (GP_LIVE_CACHE_SLOTS - 1u)];
    tt::SysvScopedWrLock l(st.lock);
    if (!st.map) st.map = new (std::nothrow) std::unordered_map<const void *, uint8_t>();
    if (!st.map || !tt::try_hash_insert_probe(*st.map)) return;
    (*st.map)[p] = kind;
    uint32_t s = __atomic_load_n(&cs.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&cs.seq, s + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&cs.ptr, (uintptr_t)p, __ATOMIC_RELAXED);
    __atomic_store_n(&cs.kind, kind, __ATOMIC_RELAXED);
    __atomic_store_n(&cs.seq, s + 2u, __ATOMIC_RELEASE);
}
WINAPI bool gp_obj_unreg(const void *p, uint8_t kind)
{
    if (!p) return false;
    unsigned h = gp_live_hash(p);
    GpLiveStripe &st = g_gp_live[h & (GP_LIVE_STRIPES - 1u)];
    GpLiveCacheSlot &cs = st.cache[(h >> 6) & (GP_LIVE_CACHE_SLOTS - 1u)];
    tt::SysvScopedWrLock l(st.lock);
    if (!st.map) return false;
    auto it = st.map->find(p);
    if (it == st.map->end() || it->second != kind) return false;
    st.map->erase(it);
    if (__atomic_load_n(&cs.ptr, __ATOMIC_RELAXED) == (uintptr_t)p) {
        uint32_t s = __atomic_load_n(&cs.seq, __ATOMIC_RELAXED);
        __atomic_store_n(&cs.seq, s + 1u, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&cs.ptr, (uintptr_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&cs.kind, (uint8_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&cs.seq, s + 2u, __ATOMIC_RELEASE);
    }
    return true;
}
static WINAPI __attribute__((noinline, cold)) bool gp_obj_valid_slow(const void *p, uint8_t kind)
{
    unsigned h = gp_live_hash(p);
    GpLiveStripe &st = g_gp_live[h & (GP_LIVE_STRIPES - 1u)];
    tt::ScopedRdLock l(st.lock);
    if (!st.map) return false;
    auto it = st.map->find(p);
    return it != st.map->end() && it->second == kind;
}
WINAPI TT_NOSP bool gp_obj_valid_ms(const void *p, uint8_t kind)
{
    unsigned h = gp_live_hash(p);
    const GpLiveStripe &st = g_gp_live[h & (GP_LIVE_STRIPES - 1u)];
    const GpLiveCacheSlot &cs = st.cache[(h >> 6) & (GP_LIVE_CACHE_SLOTS - 1u)];
    uint32_t s1 = __atomic_load_n(&cs.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect((s1 & 1u) == 0u, 1)) {
        uintptr_t cp = __atomic_load_n(&cs.ptr, __ATOMIC_RELAXED);
        uint8_t ck = __atomic_load_n(&cs.kind, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(&cs.seq, __ATOMIC_RELAXED);
        if (__builtin_expect(s1 == s2 && cp == (uintptr_t)p && ck == kind, 1))
            return true;
    }
    return gp_obj_valid_slow(p, kind);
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
/* ImageCodecFlagsEncoder 1, Decoder 2, SupportBitmap 4, Builtin 0x10000. ICO is decode-only; BMP/JPEG/GIF/TIFF/PNG
 * encode and decode (JPEG requires host libjpeg-turbo, checked dynamically in codec_flags). */
const gp_codec codecs[] = {
    { GP_CLSID(0), &ImageFormatBMP, u"Built-in BMP Codec", u"BMP", u"*.BMP;*.DIB;*.RLE", u"image/bmp", 0x10007, &GUID_ContainerFormatBmp, 1, 2, sig_bmp },
    { GP_CLSID(1), &ImageFormatJPEG, u"Built-in JPEG Codec", u"JPEG", u"*.JPG;*.JPEG;*.JPE;*.JFIF", u"image/jpeg", 0x10007, &GUID_ContainerFormatJpeg, 1, 2, sig_jpg },
    { GP_CLSID(2), &ImageFormatGIF, u"Built-in GIF Codec", u"GIF", u"*.GIF", u"image/gif", 0x10007, &GUID_ContainerFormatGif, 2, 6, sig_gif },
    { GP_CLSID(5), &ImageFormatTIFF, u"Built-in TIFF Codec", u"TIFF", u"*.TIF;*.TIFF", u"image/tiff", 0x10007, &GUID_ContainerFormatTiff, 2, 4, sig_tif },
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
    /* GDI+'s 48/64bpp formats are linear with 1.0 at 8192: WIC's s2.13 fixed point */
    { PF_48bppRGB, &GUID_WICPixelFormat48bppBGRFixedPoint }, { PF_64bppARGB, &GUID_WICPixelFormat64bppBGRAFixedPoint },
    { PF_64bppPARGB, &GUID_WICPixelFormat64bppPBGRA }, { PF_32bppCMYK, &GUID_WICPixelFormat32bppCMYK },
};
bool known_format(PixelFormat f)
{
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

static pthread_rwlock_t g_live_img_mu = PTHREAD_RWLOCK_INITIALIZER;
static std::unordered_set<GpImage *> *g_live_imgs;

GpImage::GpImage()
{
    {
        tt::SysvScopedWrLock l(g_live_img_mu);
        if (!g_live_imgs) g_live_imgs = new (std::nothrow) std::unordered_set<GpImage *>();
        if (g_live_imgs && tt::try_hash_insert_probe(*g_live_imgs)) g_live_imgs->insert(this);
    }
    gp_obj_reg(this, GP_KIND_IMAGE);
}
GpImage::~GpImage()
{
    gp_obj_unreg(this, GP_KIND_IMAGE);
    tt::SysvScopedWrLock l(g_live_img_mu);
    if (g_live_imgs) g_live_imgs->erase(this);
}

void GpEncHold::release()
{
    if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
        IWICBitmapEncoder_ *enc = e; e = nullptr;
        IStream_ *stream = es; es = nullptr;
        delete this;
        tt::UnwindUndo es_undo(stream, [](void *p) { if (p) tt::com_release_safe((IStream_ *)p); });
        if (enc) enc->Release();
        es_undo.end();
        if (stream) tt::com_release_safe(stream);
    }
}

GpBitmap::~GpBitmap()
{
    if (own_buf) own_buf->release();
    free(lock_tmp);
    if (pbgra_buf) pbgra_buf->release();
    pthread_mutex_destroy(&pbgra_mu);
}

void gp_bitmap_destroy(GpBitmap *b)
{
    if (!b) return;
    GpMeta *m = b->meta; b->meta = nullptr;
    IWICBitmapDecoder_ *d = b->dec; b->dec = nullptr;
    IStream_ *ss = b->src_stream; b->src_stream = nullptr;
    GpEncHold *eh = b->enc_hold; b->enc_hold = nullptr;
    delete b;
    if (m || d || ss || eh) {
        tt::UnwindUndo eh_undo(eh, [](void *p) { if (p) static_cast<GpEncHold *>(p)->release(); });
        tt::UnwindUndo ss_undo(ss, [](void *p) { if (p) tt::com_release_safe((IStream_ *)p); });
        tt::UnwindUndo dec_undo(d, [](void *p) { if (p) tt::com_release_safe((IWICBitmapDecoder_ *)p); });
        if (m) gp_meta_free(m);
        dec_undo.end();
        if (d) d->Release();
        ss_undo.end();
        if (ss) tt::com_release_safe(ss);
        eh_undo.end();
        if (eh) eh->release();
    }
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

/* GDI+'s own PARGB -> ARGB: a 16.16 reciprocal of alpha, truncating (WIC rounds; Win11 26100 LockBits) */
static void unpremul_row(const BYTE *s, BYTE *o, UINT w)
{
    for (UINT x = 0; x < w; x++, s += 4, o += 4) {
        BYTE a = s[3];
        if (!a) { memcpy(o, s, 4); continue; }
        uint32_t inv = (255u << 16) / a;
        o[0] = (BYTE)std::min<uint32_t>(255u, (s[0] * inv) >> 16);
        o[1] = (BYTE)std::min<uint32_t>(255u, (s[1] * inv) >> 16);
        o[2] = (BYTE)std::min<uint32_t>(255u, (s[2] * inv) >> 16);
        o[3] = a;
    }
}

/* rc must lie inside b; dst a WIC format: the bitmap's own, a wider indexed one, or one wic_convert writes */
GpStatus gp_bitmap_read(GpBitmap *b, const GpRect &rc, const wic_pf *dst, BYTE *d, INT dstride, const WICColor *dpal, UINT ndpal)
{
    if (b->fmt == PF_32bppPARGB && *dst->guid == GUID_WICPixelFormat32bppBGRA) {
        for (INT y = 0; y < rc.Height; y++)
            unpremul_row(b->bits + (intptr_t)(rc.Y + y) * b->stride + (size_t)rc.X * 4, d + (intptr_t)y * dstride, (UINT)rc.Width);
        return Ok;
    }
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

GpPxSnap GpBitmap::source_pbgra()
{
    GpPxSnap snap;
    tt::SysvScopedLock lk(pbgra_mu);
    if (fmt == PF_32bppPARGB) {
        if (own_buf) own_buf->addref();
        snap.keep = own_buf; snap.p = bits; snap.stride = stride; snap.w = w; snap.h = h;
        return snap;
    }
    if (w > 0x1fffffff) return snap;   /* a 32bpp row that does not fit an INT stride */
    if (!__atomic_load_n(&pbgra_valid, __ATOMIC_ACQUIRE) || !pbgra_buf) {
        size_t n;
        if (!wic_alloc_size(w, h, 4, &n)) return snap;
        if (!pbgra_buf || __atomic_load_n(&pbgra_buf->refs, __ATOMIC_ACQUIRE) > 1) {
            BYTE *raw = (BYTE *)malloc(n ? n : 1);
            GpPxBuf *nb = GpPxBuf::wrap(raw);
            if (!nb) return snap;
            if (pbgra_buf) pbgra_buf->release();
            pbgra_buf = nb;
        }
        if (gp_bitmap_read(this, GpRect{ 0, 0, (INT)w, (INT)h }, wic_pf_find(GUID_WICPixelFormat32bppPBGRA), pbgra_buf->data, (INT)w * 4) != Ok)
            return snap;
        __atomic_store_n(&pbgra_valid, true, __ATOMIC_RELEASE);
    }
    pbgra_buf->addref();
    snap.keep = pbgra_buf; snap.p = pbgra_buf->data; snap.stride = (INT)w * 4; snap.w = w; snap.h = h;
    return snap;
}

static void gp_default_palette(PixelFormat fmt, std::vector<ARGB> &pal, UINT &palflags)
{
    if (fmt == PF_1bppIndexed) {
        pal = { 0xff000000u, 0xffffffffu };
        palflags = PaletteFlagsGrayScale;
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
    palflags = (fmt == PF_8bppIndexed) ? PaletteFlagsHalftone : 0;
}

GpStatus gp_bitmap_new(UINT w, UINT h, PixelFormat fmt, GpBitmap **out)
{
    const wic_pf *pf = gp_wic_format(fmt);
    if (!pf) return NotImplemented;
    uint64_t stride = 0, n64 = 0;
    /* Windows: a bitmap whose stride or size does not fit an INT is InvalidParameter (.NET's "Parameter is not valid") */
    if (!tt_dib_size(w, h, pf->bpp, &stride, &n64, 0x7fffffff)) return InvalidParameter;
    size_t n = (size_t)n64;
    BYTE *p = (BYTE *)calloc(1, n ? n : 1);
    GpPxBuf *ob = GpPxBuf::wrap(p);
    if (!ob) return OutOfMemory;
    GpBitmap *b = new (std::nothrow) GpBitmap();
    if (!b) { ob->release(); return OutOfMemory; }
    b->raw = ImageFormatMemoryBMP;
    b->w = w; b->h = h; b->fmt = fmt; b->pf = pf; b->stride = (INT)stride; b->own_buf = ob; b->bits = ob->data;
    b->flags = (has_alpha(fmt) || is_indexed(fmt)) ? ImageFlagsHasAlpha : 0;
    if (is_indexed(fmt)) {
        /* Windows: a black and white palette for 1 bpp, GDI+ halftone palette for 4 and 8 bpp */
        gp_default_palette(fmt, b->pal, b->palflags);
    }
    if (!out || !tt_probe_poke_copy(out, &b, sizeof b)) { gp_bitmap_destroy(b); return InvalidParameter; }
    return Ok;
}

static bool meta_small_int(tt::IUnknown *u, const GUID &fmt_guid, const char16_t *name, LONG *out)
{
    IWICMetadataBlockReader_ *br = nullptr;
    if (!u || u->QueryInterface(IID_IWICMetadataBlockReader, (void **)&br) != S_OK || !br) return false;
    UINT cnt = 0;
    br->GetCount(&cnt);
    bool found = false;
    for (UINT i = 0; i < cnt && !found; i++) {
        IWICMetadataReader_ *m = nullptr;
        if (br->GetReaderByIndex(i, &m) != S_OK || !m) continue;
        GUID g{};
        m->GetMetadataFormat(&g);
        if (g == fmt_guid) {
            PROPVARIANT id{}, v{};
            id.vt = VT_LPWSTR; id.pwszVal = (WCHAR *)name;
            if (m->GetValue(nullptr, &id, &v) == S_OK) {
                if (v.vt == VT_UI1 || v.vt == VT_UI2 || v.vt == VT_BOOL) {
                    *out = v.vt == VT_UI1 ? (BYTE)v.uhVal : v.vt == VT_BOOL ? (v.boolVal != 0) : (USHORT)v.uhVal;
                    found = true;
                }
                wic_pv_clear(&v);
            }
        }
        m->Release();
    }
    br->Release();
    return found;
}

static bool png_has_trns(IWICBitmapDecoder_ *dec)
{
    std::shared_ptr<wic_bytes> raw = wic_decoder_bytes(dec);
    if (!raw || raw->n < 20) return false;
    const BYTE *p = raw->p;
    for (size_t o = 8; o + 12 <= raw->n;) {
        uint32_t len = (uint32_t)p[o] << 24 | (uint32_t)p[o + 1] << 16 | (uint32_t)p[o + 2] << 8 | p[o + 3];
        if (o + 12 + (uint64_t)len > raw->n) break;
        if (!memcmp(p + o + 4, "tRNS", 4)) return true;
        if (!memcmp(p + o + 4, "IEND", 4)) break;
        o += 12 + len;
    }
    return false;
}

static GpStatus decode_animated_gif(IWICBitmapDecoder_ *dec, UINT index, GpBitmap *b)
{
    LONG cw_l = 0, ch_l = 0, gct_flag = 0, bg_idx = 0;
    meta_small_int(dec, GUID_MetadataFormatLSD, u"Width", &cw_l);
    meta_small_int(dec, GUID_MetadataFormatLSD, u"Height", &ch_l);
    meta_small_int(dec, GUID_MetadataFormatLSD, u"GlobalColorTableFlag", &gct_flag);
    meta_small_int(dec, GUID_MetadataFormatLSD, u"BackgroundColorIndex", &bg_idx);
    std::vector<WICColor> gct;
    if (gct_flag) {
        IWICPalette_ *p = nullptr;
        if (wic_create_palette(&p) == S_OK && p) {
            if (dec->CopyPalette(p) == S_OK) gct = wic_palette_get(p);
            p->Release();
        }
    }
    IWICBitmapFrameDecode_ *f0 = nullptr;
    if (FAILED(dec->GetFrame(0, &f0)) || !f0) return GenericError;
    UINT f0w = 0, f0h = 0;
    double dx = 96, dy = 96;
    f0->GetSize(&f0w, &f0h);
    if (FAILED(f0->GetResolution(&dx, &dy)) || dx <= 0 || dy <= 0) dx = dy = 96;
    LONG f0_trans = 0;
    meta_small_int(f0, GUID_MetadataFormatGCE, u"TransparencyFlag", &f0_trans);
    f0->Release();
    UINT cw = cw_l > 0 ? (UINT)cw_l : f0w, ch = ch_l > 0 ? (UINT)ch_l : f0h;
    if (!cw || !ch) return GenericError;
    ARGB bg = (!f0_trans && gct_flag && bg_idx >= 0 && (size_t)bg_idx < gct.size()) ? (gct[bg_idx] | 0xff000000u) : 0u;
    const wic_pf *bgra = wic_pf_find(GUID_WICPixelFormat32bppBGRA);
    size_t stride = (size_t)cw * 4, total = 0;
    if (!wic_alloc_size(stride, ch, 1, &total)) return OutOfMemory;
    BYTE *canvas = (BYTE *)malloc(total);
    if (!canvas) return OutOfMemory;
    ARGB *cp = (ARGB *)canvas;
    for (size_t i = 0; i < (size_t)cw * ch; i++) cp[i] = bg;
    wic_buf prev;   /* disposal 3 snapshot: checked malloc, a vector would abort on OOM under -fno-exceptions */
    LONG prev_disp = 0, prev_l = 0, prev_t = 0;
    UINT prev_w = 0, prev_h = 0;
    for (UINT fi = 0; fi <= index; fi++) {
        if (fi > 0) {
            if (prev_disp == 2) {
                for (UINT y = 0; y < prev_h; y++) {
                    LONG cy = prev_t + (LONG)y;
                    if (cy < 0 || (UINT)cy >= ch) continue;
                    for (UINT x = 0; x < prev_w; x++) {
                        LONG cx = prev_l + (LONG)x;
                        if (cx >= 0 && (UINT)cx < cw) cp[(size_t)cy * cw + cx] = bg;
                    }
                }
            } else if (prev_disp == 3 && prev.p) {
                memcpy(cp, prev.p, total);
            }
        }
        IWICBitmapFrameDecode_ *f = nullptr;
        HRESULT hr = dec->GetFrame(fi, &f);
        if (FAILED(hr) || !f) { free(canvas); return gp_status(hr); }
        UINT fw = 0, fh = 0;
        f->GetSize(&fw, &fh);
        LONG fl = 0, ft = 0, disp = 0;
        meta_small_int(f, GUID_MetadataFormatIMD, u"Left", &fl);
        meta_small_int(f, GUID_MetadataFormatIMD, u"Top", &ft);
        meta_small_int(f, GUID_MetadataFormatGCE, u"Disposal", &disp);
        if (disp == 3) {
            if (!prev.p && !prev.alloc(total)) { f->Release(); free(canvas); return OutOfMemory; }
            memcpy(prev.p, cp, total);
        }
        wic_buf fbuf;
        UINT fstride = 0;
        hr = wic_read_source(f, bgra, fbuf, fw, fh, fstride, nullptr);
        f->Release();
        if (FAILED(hr)) { free(canvas); return gp_status(hr); }
        for (UINT y = 0; y < fh; y++) {
            LONG cy = ft + (LONG)y;
            if (cy < 0 || (UINT)cy >= ch) continue;
            const ARGB *src = (const ARGB *)(fbuf.p + (size_t)y * fstride);
            for (UINT x = 0; x < fw; x++) {
                LONG cx = fl + (LONG)x;
                if (cx >= 0 && (UINT)cx < cw) {
                    ARGB px = src[x];
                    if (px >> 24) cp[(size_t)cy * cw + cx] = px;
                }
            }
        }
        prev_disp = disp; prev_l = fl; prev_t = ft; prev_w = fw; prev_h = fh;
    }
    GpPxBuf *new_own = GpPxBuf::wrap(canvas);
    if (!new_own) return OutOfMemory;
    GpPxBuf *old_own = nullptr, *old_pbgra = nullptr;
    {
        tt::SysvScopedLock lk(b->pbgra_mu);
        old_own = b->own_buf; old_pbgra = b->pbgra_buf;
        b->pbgra_buf = nullptr;
        __atomic_store_n(&b->pbgra_valid, false, __ATOMIC_RELEASE);
        b->own_buf = new_own; b->bits = new_own->data;
        b->w = cw; b->h = ch; b->fmt = PF_32bppARGB; b->pf = bgra; b->stride = (INT)stride;
        b->pal.clear(); b->palflags = 0;
    }
    if (old_own) old_own->release();
    if (old_pbgra) old_pbgra->release();
    b->dpix = (REAL)dx; b->dpiy = (REAL)dy;
    b->flags = ImageFlagsHasRealPixelSize | ImageFlagsReadOnly | ImageFlagsHasRealDPI | ImageFlagsColorSpaceRGB | ImageFlagsHasAlpha;
    return Ok;
}

/* ================================================================== decoding */
GpStatus gp_decode_frame(IWICBitmapDecoder_ *dec, UINT index, GpBitmap *b)
{
    if (b->raw == ImageFormatGIF && b->frames > 1) return decode_animated_gif(dec, index, b);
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
    /* Windows 7+ (Wine's test_png_color_formats / test_tiff_color_formats): 1 bpp grey is 1bppIndexed,
     * other PNG grey is 32bppARGB (GRAY colour space); PNG with tRNS is 32bppARGB (RGB); TIFF 8-bit grey is 8bppIndexed. */
    bool bw = false, gray = false, gray8_idx = false;
    bool trns = b->raw == ImageFormatPNG && png_has_trns(dec);
    if (spf) {
        for (const fmt_map &m : fmts)
            if (*m.wic == g && m.gp != PF_16bppGrayScale) fmt = m.gp;
        if (trns && ((spf->flags & PF_INDEXED) || (spf->flags & PF_GRAY) || spf->id == PFI_RGB24 || spf->id == PFI_BGR24)) {
            fmt = PF_32bppARGB; want = nullptr;
        } else if (b->raw == ImageFormatTIFF && g == GUID_WICPixelFormat8bppGray) {
            fmt = PF_8bppIndexed; want = spf; gray8_idx = true;
        } else if (b->raw == ImageFormatTIFF && (g == GUID_WICPixelFormat48bppRGB || g == GUID_WICPixelFormat64bppRGBA || g == GUID_WICPixelFormat64bppCMYK)) {
            fmt = PF_48bppRGB;
        } else if (fmt != PF_32bppARGB || g == GUID_WICPixelFormat32bppBGRA) {
            want = spf;
        } else if (spf->id == PFI_BW) { want = spf; bw = true; fmt = PF_1bppIndexed; }
        else if (spf->id == PFI_RGB24) fmt = PF_24bppRGB;
        else gray = (spf->flags & PF_GRAY) != 0;
    }
    const wic_pf *dpf = gp_wic_format(fmt);
    wic_buf buf;
    UINT stride = 0;
    std::vector<WICColor> pal;
    hr = wic_read_source(f, want ? want : dpf, buf, w, h, stride, &pal);
    if (SUCCEEDED(hr) && dpf->flags & PF_INDEXED && !bw && !gray8_idx && pal.empty()) {
        IWICPalette_ *p = nullptr;
        wic_create_palette(&p);
        if (p && dec->CopyPalette(p) == S_OK) pal = wic_palette_get(p);
        if (p) p->Release();
    }
    f->Release();
    if (FAILED(hr)) return gp_status(hr);
    if (bw) {
        if (!tt::try_vec_grow(pal, 2)) return OutOfMemory;
        pal.assign({ 0xff000000u, 0xffffffffu });
    } else if (gray8_idx) {
        if (!tt::try_vec_grow(pal, 256)) return OutOfMemory;
        pal.resize(256);
        for (UINT i = 0; i < 256; i++) pal[i] = 0xff000000u | (i * 0x010101u);
    }
    std::vector<ARGB> new_pal;
    if (!pal.empty()) {
        if (!tt::try_vec_grow(new_pal, pal.size())) return OutOfMemory;
        new_pal.assign(pal.begin(), pal.end());
    }
    GpPxBuf *new_own = GpPxBuf::wrap(buf.p);
    if (!new_own) { buf.p = nullptr; return OutOfMemory; }
    buf.p = nullptr;
    GpPxBuf *old_own = nullptr, *old_pbgra = nullptr;
    {
        tt::SysvScopedLock lk(b->pbgra_mu);
        old_own = b->own_buf; old_pbgra = b->pbgra_buf;
        b->pbgra_buf = nullptr;
        __atomic_store_n(&b->pbgra_valid, false, __ATOMIC_RELEASE);
        b->own_buf = new_own; b->bits = new_own->data;
        b->w = w; b->h = h; b->fmt = fmt; b->pf = dpf; b->stride = (INT)stride;
        b->pal.swap(new_pal);
        b->palflags = gray8_idx ? PaletteFlagsGrayScale : 0;
        for (ARGB c : b->pal) if ((c >> 24) != 0xff) b->palflags |= PaletteFlagsHasAlpha;
    }
    if (old_own) old_own->release();
    if (old_pbgra) old_pbgra->release();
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
    b->frames = n;
    GpStatus st = decode_frame(dec, 0, b);
    if (st != Ok) { dec->Release(); gp_bitmap_destroy(b); return st; }
    gp_read_props(dec, 0, b);
    if (n > 1) b->dec = dec;   /* for GdipImageSelectActiveFrame */
    else dec->Release();
    if (!out || !tt_probe_poke_copy(out, &b, sizeof b)) { gp_bitmap_destroy(b); return InvalidParameter; }
    return Ok;
}

GpStatus load_stream(IStream_ *s, GpBitmap **out)
{
    if (!tt_probe_com_iface(s, 14, true)) return InvalidParameter;
    /* from the start of the stream (as Wine's, which programs run with today); the decoders never read at or past
     * its end (topic 215: Guild Wars 2's stream asserts on that) */
    HRESULT hr = tt_istream_seek(s, 0, 0 /* STREAM_SEEK_SET */, nullptr, true);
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

static pthread_mutex_t startup_lock = PTHREAD_MUTEX_INITIALIZER;
static ULONG_PTR *active_startup_tokens;
static size_t active_startup_tokens_len, active_startup_tokens_cap;
int g_gp_startup_refs = 0;

static bool active_startup_token_has(ULONG_PTR tok)
{
    for (size_t i = 0; i < active_startup_tokens_len; i++)
        if (active_startup_tokens[i] == tok) return true;
    return false;
}
static bool active_startup_token_add(ULONG_PTR tok)
{
    if (active_startup_tokens_len == active_startup_tokens_cap) {
        size_t need = active_startup_tokens_len + 1;
        if (!need) return false;
        size_t ncap = active_startup_tokens_cap
            ? (active_startup_tokens_cap <= SIZE_MAX / 2 ? active_startup_tokens_cap * 2 : need)
            : 16;
        if (ncap < need) ncap = need;
        size_t bytes = 0;
        ULONG_PTR *nb = nullptr;
        if (!__builtin_mul_overflow(ncap, sizeof(ULONG_PTR), &bytes))
            nb = (ULONG_PTR *)realloc(active_startup_tokens, bytes);
        if (!nb && ncap > need && !__builtin_mul_overflow(need, sizeof(ULONG_PTR), &bytes)) {
            ncap = need;
            nb = (ULONG_PTR *)realloc(active_startup_tokens, bytes);
        }
        if (!nb) return false;
        active_startup_tokens = nb;
        active_startup_tokens_cap = ncap;
    }
    active_startup_tokens[active_startup_tokens_len++] = tok;
    return true;
}
static bool active_startup_token_erase(ULONG_PTR tok)
{
    for (size_t i = 0; i < active_startup_tokens_len; i++) {
        if (active_startup_tokens[i] == tok) {
            active_startup_tokens[i] = active_startup_tokens[--active_startup_tokens_len];
            if (!active_startup_tokens_len) {
                free(active_startup_tokens);
                active_startup_tokens = nullptr;
                active_startup_tokens_cap = 0;
            }
            return true;
        }
    }
    return false;
}

static WINAPI GpStatus tt_GdiplusStartup(ULONG_PTR *token, const StartupInput *in, StartupOutput *out)
{
    if (!token || !in || !tt_mem_readable(in, sizeof(*in))) return InvalidParameter;
    StartupInput inp{};
    memcpy(&inp, in, sizeof(inp));
    if (inp.GdiplusVersion < 1 || inp.GdiplusVersion > 2) return UnsupportedGdiplusVersion;
    if (inp.SuppressBackgroundThread && !out) return InvalidParameter;
    if (!tt_mem_writable(token, sizeof(*token)) || (out && !tt_mem_writable(out, sizeof(*out)))) return InvalidParameter;
    if (out) {
        StartupOutput so = {
            inp.SuppressBackgroundThread ? (void *)notification_hook : nullptr,
            inp.SuppressBackgroundThread ? (void *)notification_unhook : nullptr,
        };
        if (!tt_poke_copy(out, &so, sizeof(so))) return InvalidParameter;
    }
    ULONG_PTR tok = 0;
    {
        tt::SysvScopedLock l(startup_lock);
        do {
            tok = __atomic_add_fetch(&startup_tokens, 1, __ATOMIC_RELAXED);
        } while (!tok || active_startup_token_has(tok));
        if (!active_startup_token_add(tok)) return OutOfMemory;
        __atomic_add_fetch(&g_gp_startup_refs, 1, __ATOMIC_RELEASE);
    }
    if (!tt_poke(token, tok)) {
        tt::SysvScopedLock l(startup_lock);
        if (active_startup_token_erase(tok))
            __atomic_sub_fetch(&g_gp_startup_refs, 1, __ATOMIC_RELEASE);
        return InvalidParameter;
    }
    tt_set_last_error(0);
    return Ok;
}
static WINAPI void tt_GdiplusShutdown(ULONG_PTR token)
{
    if (!token) return;
    tt::SysvScopedLock l(startup_lock);
    if (active_startup_token_erase(token))
        __atomic_sub_fetch(&g_gp_startup_refs, 1, __ATOMIC_RELEASE);
}
static WINAPI GpStatus tt_GdiplusNotificationHook(ULONG_PTR *token) { return notification_hook(token); }
static WINAPI void tt_GdiplusNotificationUnhook(ULONG_PTR) {}
extern WINAPI void *tt_heap_alloc_ms(size_t n, bool zero);
extern WINAPI void tt_heap_free_ms(void *p);
static WINAPI TT_NOSP void *tt_GdipAlloc(SIZE_T n) { if (!gp_initialized()) return nullptr; return tt_heap_alloc_ms(n ? n : 1, false); }
static WINAPI TT_NOSP void tt_GdipFree(void *p) { tt_heap_free_ms(p); }

/* ================================================================== creating and loading */
static WINAPI GpStatus tt_GdipCreateBitmapFromScan0(INT w, INT h, INT stride, PixelFormat fmt, BYTE *scan0, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof *out)) return InvalidParameter;
    if (scan0 && !stride) return InvalidParameter;   /* Win11: zero stride with non-NULL scan0 leaves *out untouched */
    if (!gp_zero_out(out)) return InvalidParameter;
    if (w <= 0 || h <= 0) return InvalidParameter;
    if (scan0 && stride % 4) return InvalidParameter;
    if (scan0 && fmt == 0) fmt = PF_32bppARGB;   /* Win11 26100 (S127-WO-58): PixelFormatUndefined succeeds with caller scan0 */
    if (!known_format(fmt)) return InvalidParameter;
    if (!gp_wic_format(fmt)) return NotImplemented;
    if (!scan0) return gp_bitmap_new((UINT)w, (UINT)h, fmt, out);
    /* a row that does not fit an INT (gp_bitmap_new's limit, the stride type of LockBits) */
    uint64_t min_stride = 0;
    if (!tt_dib_stride((UINT)w, gp_wic_format(fmt)->bpp, &min_stride) || min_stride > 0x7fffffff) return InvalidParameter;
    GpBitmap *b = new (std::nothrow) GpBitmap();
    if (!b) return OutOfMemory;
    b->raw = ImageFormatMemoryBMP;
    b->w = (UINT)w; b->h = (UINT)h; b->fmt = fmt; b->pf = gp_wic_format(fmt); b->stride = stride; b->bits = scan0;
    b->flags = (has_alpha(fmt) || is_indexed(fmt)) ? ImageFlagsHasAlpha : 0;
    if (is_indexed(fmt)) {
        gp_default_palette(fmt, b->pal, b->palflags);
    }
    if (!tt_probe_poke_copy(out, &b, sizeof b)) { gp_bitmap_destroy(b); return InvalidParameter; }
    return Ok;
}

static WINAPI GpStatus tt_GdipDisposeImage(GpImage *img);

static WINAPI GpStatus tt_GdipLoadImageFromStream(IStream_ *s, GpImage **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!s || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = load_stream(s, &b);
    if (st == Ok) {
        tt::UnwindUndo b_undo(b, [](void *p) { tt_GdipDisposeImage((GpImage *)p); });
        { tt::AppCall app; s->AddRef(); }
        b->src_stream = s;
        b_undo.end();
    } else if ([&]() { static void *s_mf = nullptr; return ((GpStatus (WINAPI *)(IStream_ *, GpBitmap **))tt_cached_builtin(&s_mf, "gdiplus", "GdipCreateMetafileFromStream"))(s, &b); }() == Ok) {
        st = Ok;   /* EMF/WMF */
    }
    GpImage *res = st == Ok ? static_cast<GpImage *>(b) : nullptr;
    if (!tt_poke(out, res)) {
        if (res) tt_GdipDisposeImage(res);
        return InvalidParameter;
    }
    return st;
}
static WINAPI GpStatus tt_GdipCreateBitmapFromStream(IStream_ *s, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!s || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = load_stream(s, &b);
    if (st == Ok) {
        tt::UnwindUndo b_undo(b, [](void *p) { tt_GdipDisposeImage((GpImage *)p); });
        { tt::AppCall app; s->AddRef(); }
        b->src_stream = s;
        b_undo.end();
    }
    GpBitmap *res = st == Ok ? b : nullptr;
    if (!tt_poke(out, res)) {
        if (res) tt_GdipDisposeImage(res);
        return InvalidParameter;
    }
    return st;
}
static WINAPI GpStatus tt_GdipLoadImageFromFile(const WCHAR *name, GpImage **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!name || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = load_file(name, &b);
    if (st != Ok) {
        static void *s_mf = nullptr;
        if (((GpStatus (WINAPI *)(const WCHAR *, GpBitmap **))tt_cached_builtin(&s_mf, "gdiplus", "GdipCreateMetafileFromFile"))(name, &b) == Ok) st = Ok;   /* EMF/WMF */
    }
    if (st != Ok && st != NotImplemented) st = OutOfMemory;   /* Windows: a missing or undecodable file is OutOfMemory */
    GpImage *res = st == Ok ? static_cast<GpImage *>(b) : nullptr;
    if (!tt_poke(out, res)) {
        if (res) tt_GdipDisposeImage(res);
        return InvalidParameter;
    }
    return st;
}
static WINAPI GpStatus tt_GdipCreateBitmapFromFile(const WCHAR *name, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!name || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = load_file(name, &b);
    if (st != Ok && st != OutOfMemory) st = InvalidParameter;   /* Windows: a missing file is InvalidParameter here */
    GpBitmap *res = st == Ok ? b : nullptr;
    if (!tt_poke(out, res)) {
        if (res) tt_GdipDisposeImage(res);
        return InvalidParameter;
    }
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
    if (!out || !tt_mem_writable(out, sizeof *out)) return InvalidParameter;
    *out = nullptr;
    if (!img) return InvalidParameter;
    GpBitmap *b = clone_bitmap((GpBitmap *)img);
    if (!b) return OutOfMemory;
    *out = b;
    return Ok;
}
static WINAPI GpStatus tt_GdipCloneBitmapAreaI(INT x, INT y, INT w, INT h, PixelFormat fmt, GpBitmap *src, GpBitmap **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return InvalidParameter;
    *out = nullptr;
    if (!src) return InvalidParameter;
    if (x < 0 || y < 0 || w <= 0 || h <= 0 || (UINT)x + (uint64_t)w > src->w || (UINT)y + (uint64_t)h > src->h || !known_format(fmt))
        return OutOfMemory;
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_new((UINT)w, (UINT)h, fmt, &b);
    if (st != Ok) return st;
    if (is_indexed(fmt) && is_indexed(src->fmt) && src->pf->bpp <= b->pf->bpp && !src->pal.empty()) {
        b->pal = src->pal; b->palflags = src->palflags;
    }
    st = gp_bitmap_read(src, GpRect{ x, y, w, h }, b->pf, b->bits, b->stride,
                        is_indexed(fmt) ? b->pal.data() : nullptr, is_indexed(fmt) ? (UINT)b->pal.size() : 0);
    if (st != Ok) { gp_bitmap_destroy(b); return st; }
    b->dpix = src->dpix; b->dpiy = src->dpiy;
    *out = b;
    return Ok;
}
GpStatus gp_bitmap_clone_area(GpBitmap *src, const GpRect &rc, GpBitmap **out)
{
    if (!src || rc.X < 0 || rc.Y < 0 || rc.Width <= 0 || rc.Height <= 0 ||
        (UINT)rc.X + (uint64_t)rc.Width > src->w || (UINT)rc.Y + (uint64_t)rc.Height > src->h)
        return InvalidParameter;
    return tt_GdipCloneBitmapAreaI(rc.X, rc.Y, rc.Width, rc.Height, src->fmt, src, out);
}
static INT safe_lrintf(REAL v)
{
    if (isnan(v)) return -1;
    if (v <= -2147483520.0f) return INT_MIN;
    if (v >= 2147483520.0f) return INT_MAX;
    return (INT)lrintf(v);
}
static WINAPI GpStatus tt_GdipCloneBitmapArea(REAL x, REAL y, REAL w, REAL h, PixelFormat fmt, GpBitmap *src, GpBitmap **out)
{
    return tt_GdipCloneBitmapAreaI(safe_lrintf(x), safe_lrintf(y), safe_lrintf(w), safe_lrintf(h), fmt, src, out);
}
static WINAPI GpStatus tt_GdipDisposeImage(GpImage *img)
{
    if (!img) return InvalidParameter;
    {
        tt::SysvScopedWrLock l(g_live_img_mu);
        if (!g_live_imgs || g_live_imgs->find(img) == g_live_imgs->end()) return ObjectBusy;
        if (__atomic_load_n(&((GpBitmap *)img)->busy, __ATOMIC_ACQUIRE)) return ObjectBusy;
        g_live_imgs->erase(img);
    }
    gp_bitmap_destroy((GpBitmap *)img);
    return Ok;
}

/* ================================================================== image information */
static WINAPI __attribute__((noinline, cold)) bool gp_meta_recording_ms(const GpBitmap *b) { return gp_meta_recording(b); }
static inline bool gp_is_meta_recording(const GpBitmap *b) { return __builtin_expect(b->meta != nullptr, 0) && gp_meta_recording_ms(b); }
static WINAPI TT_NOSP GpStatus tt_GdipGetImageWidth(GpImage *img, UINT *w)
{
    if (!img || !w || gp_is_meta_recording((GpBitmap *)img)) return InvalidParameter;
    return tt_poke(w, ((GpBitmap *)img)->w) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetImageHeight(GpImage *img, UINT *h)
{
    if (!img || !h || gp_is_meta_recording((GpBitmap *)img)) return InvalidParameter;
    return tt_poke(h, ((GpBitmap *)img)->h) ? Ok : InvalidParameter;
}
static WINAPI __attribute__((noinline, cold)) GpStatus get_image_dim_slow(GpImage *img, REAL *w, REAL *h)
{
    if (!tt_mem_writable(w, sizeof(*w)) || !tt_mem_writable(h, sizeof(*h))) return InvalidParameter;
    REAL vw = (REAL)((GpBitmap *)img)->w, vh = (REAL)((GpBitmap *)img)->h;
    if (!tt_poke_copy(w, &vw, sizeof(vw)) || !tt_poke_copy(h, &vh, sizeof(vh))) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetImageDimension(GpImage *img, REAL *w, REAL *h)
{
    if (!img || !w || !h) return InvalidParameter;
    uintptr_t wa = (uintptr_t)w, ha = (uintptr_t)h;
    if (__builtin_expect(((wa ^ ha) & ~(uintptr_t)0xFFFu) == 0 &&
                         (wa & 0xFFFu) <= 0x1000u - sizeof(*w) &&
                         (ha & 0xFFFu) <= 0x1000u - sizeof(*h), 1)) {
        REAL vw = (REAL)((GpBitmap *)img)->w, vh = (REAL)((GpBitmap *)img)->h;
        if (!tt_poke(w, vw) || !tt_poke(h, vh)) return InvalidParameter;
        return Ok;
    }
    return get_image_dim_slow(img, w, h);
}
static WINAPI GpStatus tt_GdipGetImageBounds(GpImage *img, GpRectF *r, INT *unit)
{
    if (!img || !r || !unit || !tt_mem_writable(r, sizeof(*r)) || !tt_mem_writable(unit, sizeof(*unit))) return InvalidParameter;
    GpRectF rc;
    if (!(img->type == ImageTypeMetafile && gp_meta_bounds(img, &rc)))
        rc = GpRectF{ 0, 0, (REAL)((GpBitmap *)img)->w, (REAL)((GpBitmap *)img)->h };
    if (!tt_poke_copy(r, &rc, sizeof(rc)) || !tt_poke(unit, (INT)2 /* UnitPixel */)) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetImagePixelFormat(GpImage *img, PixelFormat *f) { if (!img || !f) return InvalidParameter; return tt_poke(f, ((GpBitmap *)img)->fmt) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGetImageType(GpImage *img, INT *t) { if (!img || !t) return InvalidParameter; return tt_poke(t, img->type) ? Ok : InvalidParameter; }
static WINAPI __attribute__((noinline, cold)) GpStatus poke_guid_slow(GUID *dst, const GUID *src)
{
    if (!tt_mem_writable(dst, sizeof(*dst)) || !tt_poke_copy(dst, src, sizeof(*dst))) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetImageRawFormat(GpImage *img, GUID *g)
{
    if (!img || !g) return InvalidParameter;
    if (__builtin_expect(((uintptr_t)g & 0xFFFu) <= 0x1000u - sizeof(*g), 1))
        return tt_poke_copy(g, &img->raw, sizeof(*g)) ? Ok : InvalidParameter;
    return poke_guid_slow(g, &img->raw);
}
static WINAPI GpStatus tt_GdipGetImageFlags(GpImage *img, UINT *f) { if (!img || !f) return InvalidParameter; return tt_poke(f, img->flags) ? Ok : InvalidParameter; }
static WINAPI TT_NOSP GpStatus tt_GdipGetImageHorizontalResolution(GpImage *img, REAL *r)
{
    if (!img || !r || gp_is_meta_recording((GpBitmap *)img)) return InvalidParameter;
    return tt_poke(r, img->dpix) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetImageVerticalResolution(GpImage *img, REAL *r)
{
    if (!img || !r || gp_is_meta_recording((GpBitmap *)img)) return InvalidParameter;
    return tt_poke(r, img->dpiy) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipBitmapSetResolution(GpBitmap *b, REAL x, REAL y)
{
    if (!b || !(x > 0) || !(y > 0)) return InvalidParameter;
    b->dpix = x; b->dpiy = y;
    return Ok;
}
static WINAPI GpStatus tt_GdipImageGetFrameDimensionsCount(GpImage *img, UINT *n) { if (!img || !n) return InvalidParameter; return tt_poke(n, (UINT)1) ? Ok : InvalidParameter; }
static const GUID &frame_dimension(GpImage *img) { return img->raw == ImageFormatGIF ? FrameDimensionTime : FrameDimensionPage; }
static WINAPI TT_NOSP GpStatus tt_GdipImageGetFrameDimensionsList(GpImage *img, GUID *list, UINT n)
{
    if (!img || !list || n != 1) return InvalidParameter;
    const GUID &dim = frame_dimension(img);
    if (__builtin_expect(((uintptr_t)list & 0xFFFu) <= 0x1000u - sizeof(dim), 1))
        return tt_poke_copy(list, &dim, sizeof(dim)) ? Ok : InvalidParameter;
    return poke_guid_slow(list, &dim);
}
static WINAPI GpStatus tt_GdipImageGetFrameCount(GpImage *img, const GUID *dim, UINT *n)
{
    (void)dim;
    if (!gp_obj_valid(img, GP_KIND_IMAGE) || !n) return InvalidParameter;
    return tt_poke(n, ((GpBitmap *)img)->frames) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipImageSelectActiveFrame(GpImage *img, const GUID *dim, UINT index)
{
    if (!gp_obj_valid(img, GP_KIND_IMAGE)) return InvalidParameter;
    if (dim) {
        uint32_t d0 = 0, d1 = 0, d2 = 0, d3 = 0;
        const uint32_t *dp = reinterpret_cast<const uint32_t *>(dim);
        if ((uintptr_t)dim + sizeof(GUID) - 1u < (uintptr_t)dim ||
            !tt_peek_u32(dp, &d0) || !tt_peek_u32(dp + 1, &d1) ||
            !tt_peek_u32(dp + 2, &d2) || !tt_peek_u32(dp + 3, &d3))
            return InvalidParameter;
        const uint32_t *ep = reinterpret_cast<const uint32_t *>(&frame_dimension(img));
        if (d0 != ep[0] || d1 != ep[1] || d2 != ep[2] || d3 != ep[3]) return InvalidParameter;
    }
    GpBitmap *b = (GpBitmap *)img;
    if (!b->dec && b->raw == ImageFormatMemoryBMP) return Ok;   /* Win11: no-op on memory bitmaps */
    if (index >= b->frames) return InvalidParameter;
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
    if (!gp_obj_valid(img, GP_KIND_IMAGE) || !size) return InvalidParameter;
    if (img->type == ImageTypeMetafile) {
        if (!tt_poke(size, (INT)0)) return InvalidParameter;
        return GenericError;
    }
    size_t n = ((GpBitmap *)img)->pal.size();
    return tt_poke(size, (INT)(8 + 4 * (n ? n : 1))) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetImagePalette(GpImage *img, UINT *pal, INT size)
{
    if (!img || !pal || size < 0) return InvalidParameter;
    if (img->type == ImageTypeMetafile) return GenericError;
    GpBitmap *b = (GpBitmap *)img;
    size_t n = b->pal.size(), eb = 0, need = 0;
    if (!tt::checked_mul(n, (size_t)4, &eb) || !tt::checked_add((size_t)8, eb, &need) || (size_t)size < need) return InvalidParameter;
    if (!tt_mem_writable(pal, need)) return InvalidParameter;
    UINT hdr[2] = { b->palflags, (UINT)n };
    if (!tt_poke_copy(pal, hdr, sizeof(hdr)) || (eb && !tt_poke_copy(pal + 2, b->pal.data(), eb))) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetImagePalette(GpImage *img, const UINT *pal)
{
    uint32_t flags = 0, cnt = 0;
    if (!gp_obj_valid(img, GP_KIND_IMAGE) || !pal || (uintptr_t)pal + 7u < (uintptr_t)pal ||
        !tt_peek_u32(pal, &flags) || !tt_peek_u32(pal + 1, &cnt))
        return InvalidParameter;
    if (img->type == ImageTypeMetafile) return GenericError;
    if (cnt > 256 || (cnt && !tt_mem_readable(pal + 2, 4 * (size_t)cnt))) return InvalidParameter;
    GpBitmap *b = (GpBitmap *)img;
    decltype(b->pal) entries;
    if (cnt) {
        if (!tt::try_vec_grow(entries, cnt)) return OutOfMemory;
        entries.resize(cnt);
        if (!tt_peek_copy(entries.data(), pal + 2, 4 * (size_t)cnt)) return InvalidParameter;
    }
    b->pal = std::move(entries);
    b->palflags = flags;
    b->dirty();
    return Ok;
}

/* ================================================================== pixels */
static WINAPI __attribute__((noinline, cold)) GpStatus bitmap_get_pixel_slow(GpBitmap *b, INT x, INT y, ARGB *c)
{
    if (!tt_mem_writable(c, sizeof(*c))) return InvalidParameter;
    if (b->locked) return WrongState;
    ARGB px = 0;
    GpStatus st = gp_bitmap_read(b, GpRect{ x, y, 1, 1 }, wic_pf_find(GUID_WICPixelFormat32bppBGRA), (BYTE *)&px, 4);
    if (st == Ok && !tt_poke(c, px)) return InvalidParameter;
    return st;
}
static WINAPI TT_NOSP GpStatus tt_GdipBitmapGetPixel(GpBitmap *b, INT x, INT y, ARGB *c)
{
    if (!b || !c || x < 0 || y < 0 || (UINT)x >= b->w || (UINT)y >= b->h) return InvalidParameter;
    if (__builtin_expect(!b->locked && (b->fmt == PF_32bppARGB || b->fmt == PF_32bppRGB), 1)) {
        ARGB px;
        memcpy(&px, b->bits + (intptr_t)y * b->stride + (size_t)x * 4, 4);
        if (b->fmt == PF_32bppRGB) px |= 0xff000000u;
        return tt_poke(c, px) ? Ok : InvalidParameter;
    }
    return bitmap_get_pixel_slow(b, x, y, c);
}
static WINAPI __attribute__((noinline, cold)) GpStatus bitmap_set_pixel_slow(GpBitmap *b, INT x, INT y, ARGB c)
{
    if (b->locked) return WrongState;
    if (is_indexed(b->fmt)) {
        if (b->pal.empty()) return InvalidParameter;
        INT r = (c >> 16) & 0xff, g = (c >> 8) & 0xff, bl = c & 0xff;
        UINT best = 0;
        INT best_d = INT_MAX;
        for (UINT i = 0; i < b->pal.size(); i++) {
            ARGB p = b->pal[i];
            INT dr = r - (INT)((p >> 16) & 0xff), dg = g - (INT)((p >> 8) & 0xff), db = bl - (INT)(p & 0xff);
            INT d = dr * dr + dg * dg + db * db;
            if (d < best_d) { best_d = d; best = i; if (!d) break; }
        }
        BYTE idx = (BYTE)best;
        BYTE *row = b->bits + (intptr_t)y * b->stride;
        if (b->pf->bpp == 8) row[x] = idx;
        else pack_row(&idx, b->pf->bpp, (UINT)x, 1, row);
        b->dirty();
        return Ok;
    }
    return gp_bitmap_write(b, GpRect{ x, y, 1, 1 }, wic_pf_find(GUID_WICPixelFormat32bppBGRA), (const BYTE *)&c, 4);
}
static WINAPI TT_NOSP GpStatus tt_GdipBitmapSetPixel(GpBitmap *b, INT x, INT y, ARGB c)
{
    if (!b || x < 0 || y < 0 || (UINT)x >= b->w || (UINT)y >= b->h) return InvalidParameter;
    if (__builtin_expect(!b->locked && (b->fmt == PF_32bppARGB || b->fmt == PF_32bppRGB), 1)) {
        if (b->fmt == PF_32bppRGB) c |= 0xff000000u;
        memcpy(b->bits + (intptr_t)y * b->stride + (size_t)x * 4, &c, 4);
        b->dirty();
        return Ok;
    }
    return bitmap_set_pixel_slow(b, x, y, c);
}

static bool probe_user_scan0(const void *scan0, INT stride, UINT width, UINT height, UINT bpp, bool need_write, bool need_read)
{
    if (!scan0 || !stride) return false;
    uint64_t row_bytes = wic_row_bytes(bpp, width);
    uint64_t abs_stride = stride < 0 ? (uint64_t)(-(int64_t)stride) : (uint64_t)stride;
    uint64_t span_rows = height ? (uint64_t)(height - 1) : 0;
    if (span_rows && abs_stride > (UINT64_MAX - row_bytes) / span_rows) return false;
    uint64_t off_span = span_rows * abs_stride;
    uint64_t total_span = off_span + row_bytes;
    if (total_span > SIZE_MAX) return false;
    const BYTE *lo = (const BYTE *)scan0;
    if (stride < 0) {
        if ((uintptr_t)lo < (uintptr_t)off_span || (uintptr_t)lo > UINTPTR_MAX - (uintptr_t)row_bytes) return false;
        lo -= (size_t)off_span;
    } else {
        if ((uintptr_t)lo > UINTPTR_MAX - (uintptr_t)total_span) return false;
    }
    if (need_write && !tt_mem_writable(const_cast<BYTE *>(lo), (size_t)total_span)) return false;
    if ((need_read || !need_write) && !tt_mem_readable(lo, (size_t)total_span)) return false;
    return true;
}
static GpStatus lock_bits(GpBitmap *b, const GpRect &r, UINT mode, PixelFormat fmt, const wic_pf *pf, GpBitmapData *d, void *user_scan0, INT user_stride);
static WINAPI GpStatus tt_GdipBitmapLockBits(GpBitmap *b, const GpRect *rc, UINT mode, PixelFormat fmt, GpBitmapData *d)
{
    if (!b || !d || !tt_mem_readable(d, sizeof(*d)) || !tt_mem_writable(d, sizeof(*d))) return InvalidParameter;
    if (rc && !tt_mem_readable(rc, sizeof(*rc))) return InvalidParameter;
    GpRect r = rc ? *rc : GpRect{ 0, 0, (INT)b->w, (INT)b->h };
    if (r.X < 0 || r.Y < 0 || r.Width <= 0 || r.Height <= 0 || (uint64_t)r.X + r.Width > b->w || (uint64_t)r.Y + r.Height > b->h) return InvalidParameter;
    if (!known_format(fmt)) return InvalidParameter;
    if ((b->fmt == PF_16bppGrayScale || b->fmt == PF_32bppCMYK) && fmt != b->fmt) return InvalidParameter;
    const wic_pf *pf = gp_wic_format(fmt);
    if (!pf) return NotImplemented;
    void *user_scan0 = nullptr;
    INT user_stride = 0;
    if (mode & ImageLockModeUserInputBuf) {
        user_scan0 = d->Scan0;
        user_stride = d->Stride;
        if (!probe_user_scan0(user_scan0, user_stride, (UINT)r.Width, (UINT)r.Height, pf->bpp,
                              (mode & ImageLockModeRead) != 0, (mode & ImageLockModeWrite) != 0))
            return InvalidParameter;
    }
    if (__atomic_load_n(&b->busy, __ATOMIC_ACQUIRE)) return WrongState;
    int unlocked = 0;
    if (!__atomic_compare_exchange_n(&b->locked, &unlocked, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        return (unlocked == 2 && !(mode & ImageLockModeWrite)) ? Win32Error : WrongState;
    GpStatus st = lock_bits(b, r, mode, fmt, pf, d, user_scan0, user_stride);
    __atomic_store_n(&b->locked, st == Ok ? ((mode & ImageLockModeWrite) ? 3 : 2) : 0, __ATOMIC_RELEASE);
    return st;
}
/* LockBits with b->locked held at 1 */
static GpStatus lock_bits(GpBitmap *b, const GpRect &r, UINT mode, PixelFormat fmt, const wic_pf *pf, GpBitmapData *d, void *user_scan0, INT user_stride)
{
    bool user = mode & ImageLockModeUserInputBuf;
    INT stride;
    BYTE *buf;
    if (!user && fmt == b->fmt && !((size_t)r.X * pf->bpp % 8)) {
        /* the bitmap's own memory, as Windows hands out */
        buf = b->bits + (intptr_t)r.Y * b->stride + (size_t)r.X * pf->bpp / 8;
        stride = b->stride;
        b->lock_tmp = nullptr;
    } else if (user) {
        buf = (BYTE *)user_scan0; stride = user_stride;
        b->lock_tmp = nullptr;
    } else {
        uint64_t s64 = 0, n64 = 0;   /* a 1 bpp bitmap's 32 bpp lock can outgrow an INT */
        if (!tt_dib_size((UINT)r.Width, (UINT)r.Height, pf->bpp, &s64, &n64, SIZE_MAX) || s64 > 0x7fffffff || !(buf = (BYTE *)calloc(1, n64 ? (size_t)n64 : 1))) return OutOfMemory;
        stride = (INT)s64;
        b->lock_tmp = buf;
    }
    bool need_read = (mode & ImageLockModeRead) &&
                     (buf != b->bits + (intptr_t)r.Y * b->stride + (size_t)r.X * pf->bpp / 8 || fmt != b->fmt);
    if (need_read) {
        std::vector<ARGB> def_pal;
        const WICColor *dpal = nullptr;
        UINT ndpal = 0;
        if (is_indexed(fmt)) {
            if (!b->pal.empty() && b->pal.size() <= (1u << pf->bpp)) {
                dpal = b->pal.data(); ndpal = (UINT)b->pal.size();
            } else {
                UINT pf_unused = 0;
                gp_default_palette(fmt, def_pal, pf_unused);
                dpal = def_pal.data(); ndpal = (UINT)def_pal.size();
            }
        }
        GpStatus st = gp_bitmap_read(b, r, pf, buf, stride, dpal, ndpal);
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
    int was = __atomic_load_n(&b->locked, __ATOMIC_RELAXED);
    while (was == 2 || was == 3) {
        if (__atomic_compare_exchange_n(&b->locked, &was, 1, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            goto got_unlock;
    }
    return Win32Error;
got_unlock:
    GpStatus st = Ok;
    BYTE *src = b->lock_tmp ? b->lock_tmp : (BYTE *)b->lock_user;
    const GpRect &rc = b->lock_rc;
    bool write = (b->lock_mode & ImageLockModeWrite) && src;
    if (write && !b->lock_tmp) {
        const wic_pf *lpf = gp_wic_format(b->lock_fmt);
        if (!lpf || !probe_user_scan0(src, b->lock_stride, (UINT)rc.Width, (UINT)rc.Height, lpf->bpp, false, true)) {
            st = InvalidParameter;
            write = false;
        }
    }
    if (write && b->fmt == PF_32bppARGB && b->lock_fmt == PF_32bppPARGB) {
        /* Win11 26100 LockBits truncates here; draws keep WIC's rounding trip (a truncating one darkens per draw) */
        for (INT y = 0; y < rc.Height; y++)
            unpremul_row(src + (intptr_t)y * b->lock_stride, b->bits + (intptr_t)(rc.Y + y) * b->stride + (size_t)rc.X * 4, (UINT)rc.Width);
    } else if (write) st = gp_bitmap_write(b, rc, gp_wic_format(b->lock_fmt), src, b->lock_stride);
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
struct DIBSECTION_ { BITMAP_ dsBm; BIH dsBmih; DWORD dsBitfields[3]; HANDLE dshSection; DWORD dsOffset; };
template <size_t N> struct ApiLit {
    char s[N];
    constexpr ApiLit(const char (&p)[N]) { for (size_t i = 0; i < N; i++) s[i] = p[i]; }
};
template <ApiLit Dll, ApiLit Name> inline void *api_slot_raw()
{
    static void *slot = nullptr;
    return tt_cached_builtin(&slot, Dll.s, Name.s);
}
template <class F, ApiLit Dll, ApiLit Name> inline F api() { return (F)api_slot_raw<Dll, Name>(); }
HANDLE dib32(INT w, INT h, void **bits)
{
    BIH bi = { sizeof bi, w, h, 1, 32, 0, 0, 0, 0, 0, 0 };   /* Win11: bottom-up 32bpp DIB */
    return api<HANDLE (WINAPI *)(HDC, const void *, UINT, void **, HANDLE, DWORD), "gdi32", "CreateDIBSection">()(nullptr, &bi, 0, bits, nullptr, 0);
}
/* the bitmap as 32 bpp bottom-up rows: premultiplied, composited over bg RGB (ignoring bg alpha), preserving source alpha */
void bitmap_bgra(const GpPxSnap &snap, ARGB bg, BYTE *d)
{
    const BYTE *s = snap.p;
    INT ss = snap.stride;
    UINT bw = snap.w, bh = snap.h;
    UINT bb = bg & 0xff, bgg = (bg >> 8) & 0xff, br = (bg >> 16) & 0xff;
    bool blend_bg = (bg & 0x00ffffffu) != 0;
    for (UINT y = 0; y < bh; y++) {
        const BYTE *p = s + (intptr_t)y * ss;
        BYTE *o = d + (size_t)(bh - 1 - y) * bw * 4;
        if (!blend_bg) { memcpy(o, p, (size_t)bw * 4); continue; }
        for (UINT x = 0; x < bw; x++, p += 4, o += 4) {
            UINT ia = 255 - p[3];
            o[0] = (BYTE)std::min<UINT>(p[0] + (bb * ia + 127) / 255, 255u);
            o[1] = (BYTE)std::min<UINT>(p[1] + (bgg * ia + 127) / 255, 255u);
            o[2] = (BYTE)std::min<UINT>(p[2] + (br * ia + 127) / 255, 255u);
            o[3] = p[3];
        }
    }
}
}
static WINAPI GpStatus tt_GdipCreateHBITMAPFromBitmap(GpBitmap *b, HANDLE *out, ARGB bg)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof *out)) return InvalidParameter;
    *out = nullptr;
    if (!b || b->fmt == PF_16bppGrayScale || b->fmt == PF_32bppCMYK) return InvalidParameter;
    GpPxSnap snap = b->source_pbgra();
    if (!snap.p) return OutOfMemory;
    void *bits = nullptr;
    HANDLE h = dib32((INT)snap.w, (INT)snap.h, &bits);
    if (!h || !bits) return GenericError;
    bitmap_bgra(snap, bg, (BYTE *)bits);
    *out = h;
    return Ok;
}
static WINAPI GpStatus tt_GdipCreateBitmapFromHBITMAP(HANDLE hbm, HANDLE hpal, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    (void)hpal;
    if (!hbm || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    DIBSECTION_ ds = {};
    int got_obj = api<int (WINAPI *)(HANDLE, int, void *), "gdi32", "GetObjectW">()(hbm, sizeof ds, &ds);
    if (got_obj < (int)sizeof(BITMAP_) || ds.dsBm.bmWidth <= 0 || !ds.dsBm.bmHeight)
        return InvalidParameter;
    if (!tt_poke(out, (GpBitmap *)nullptr)) return InvalidParameter;
    INT w = ds.dsBm.bmWidth, h = ds.dsBm.bmHeight < 0 ? -ds.dsBm.bmHeight : ds.dsBm.bmHeight;
    /* Windows keeps 1, 4 and 8 bpp bitmaps indexed, with the bitmap's colour table as the palette */
    WORD bpp = ds.dsBm.bmBitsPixel;
    bool is565 = bpp == 16 && got_obj >= (int)sizeof(DIBSECTION_) && ds.dsBmih.biCompression == 3 /* BI_BITFIELDS */ && ds.dsBitfields[1] == 0x07e0;
    PixelFormat fmt = bpp == 1 ? PF_1bppIndexed : bpp == 4 ? PF_4bppIndexed : bpp == 8 ? PF_8bppIndexed :
                      bpp == 32 ? PF_32bppRGB : bpp == 16 ? (is565 ? PF_16bppRGB565 : PF_16bppRGB555) : PF_24bppRGB;
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_new((UINT)w, (UINT)h, fmt, &b);
    if (st != Ok) return st;
    struct { BIH h; DWORD colors[256]; } bi = { { sizeof(BIH), w, -h, 1, (WORD)gp_bpp(fmt), is565 ? 3u : 0u, 0, 0, 0, 0, 0 }, {} };
    if (is565) { bi.colors[0] = 0xf800; bi.colors[1] = 0x07e0; bi.colors[2] = 0x001f; }
    HDC dc = api<HDC (WINAPI *)(HDC), "gdi32", "CreateCompatibleDC">()(nullptr);
    int got = api<int (WINAPI *)(HDC, HANDLE, UINT, UINT, void *, void *, UINT), "gdi32", "GetDIBits">()(dc, hbm, 0, (UINT)h, b->bits, &bi, 0);
    api<BOOL (WINAPI *)(HDC), "gdi32", "DeleteDC">()(dc);
    if (got != h) { gp_bitmap_destroy(b); return GenericError; }
    if (gp_bpp(fmt) <= 8) {
        b->pal.resize(1u << gp_bpp(fmt));
        for (size_t i = 0; i < b->pal.size(); i++) b->pal[i] = 0xff000000 | (bi.colors[i] & 0xffffff);   /* RGBQUAD: B, G, R */
        b->palflags = 0;
    }
    if (!tt_poke(out, b)) { gp_bitmap_destroy(b); return InvalidParameter; }
    return Ok;
}
static WINAPI GpStatus tt_GdipCreateHICONFromBitmap(GpBitmap *b, HICON *out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof *out) || !tt_poke(out, (HICON)nullptr)) return InvalidParameter;
    if (!b) return InvalidParameter;
    GpPxSnap snap = b->source_pbgra();
    if (!snap.p) return OutOfMemory;
    void *bits = nullptr;
    HANDLE color = dib32((INT)snap.w, (INT)snap.h, &bits);
    if (!color || !bits) return GenericError;
    auto del = api<BOOL (WINAPI *)(HANDLE), "gdi32", "DeleteObject">();
    bitmap_bgra(snap, 0, (BYTE *)bits);
    /* 1 bpp mask: set where the pixel is fully transparent (dib32 is bottom-up) */
    size_t ms = (((size_t)snap.w + 15) / 16) * 2;   /* CreateBitmap rows are WORD-aligned */
    size_t mbytes = 0;
    if (!tt::checked_mul(ms, (size_t)snap.h, &mbytes) || !tt::try_alloc_probe(mbytes)) {
        del(color);
        return OutOfMemory;
    }
    std::vector<BYTE> mask(mbytes);
    for (UINT y = 0; y < snap.h; y++)
        for (UINT x = 0; x < snap.w; x++)
            if (!((BYTE *)bits)[((size_t)(snap.h - 1 - y) * snap.w + x) * 4 + 3]) mask[(size_t)y * ms + x / 8] |= (BYTE)(0x80 >> (x % 8));
    HANDLE hm = api<HANDLE (WINAPI *)(int, int, UINT, UINT, const void *), "gdi32", "CreateBitmap">()((int)snap.w, (int)snap.h, 1, 1, mask.data());
    ICONINFO_ ii = { TRUE, 0, 0, hm, color };
    HICON ic = api<HICON (WINAPI *)(ICONINFO_ *), "user32", "CreateIconIndirect">()(&ii);
    del(color); if (hm) del(hm);
    if (!ic) return GenericError;
    if (!tt_poke(out, ic)) {
        api<BOOL (WINAPI *)(HICON), "user32", "DestroyIcon">()(ic);
        return InvalidParameter;
    }
    return Ok;
}
static WINAPI GpStatus tt_GdipCreateBitmapFromHICON(HICON icon, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof *out) || !tt_poke(out, (GpBitmap *)nullptr)) return InvalidParameter;
    if (!icon) return InvalidParameter;
    ICONINFO_ ii = {};
    if (!api<BOOL (WINAPI *)(HICON, ICONINFO_ *), "user32", "GetIconInfo">()(icon, &ii)) return InvalidParameter;
    auto del = api<BOOL (WINAPI *)(HANDLE), "gdi32", "DeleteObject">();
    if (!ii.fIcon || !ii.hbmColor) {
        if (ii.hbmColor) del(ii.hbmColor);
        if (ii.hbmMask) del(ii.hbmMask);
        return InvalidParameter;
    }
    BITMAP_ bm = {};
    if (api<int (WINAPI *)(HANDLE, int, void *), "gdi32", "GetObjectW">()(ii.hbmColor, sizeof bm, &bm) < (int)sizeof bm ||
        bm.bmWidth <= 0 || !bm.bmHeight) {
        del(ii.hbmColor); if (ii.hbmMask) del(ii.hbmMask);
        return InvalidParameter;
    }
    UINT w = (UINT)bm.bmWidth, h = (UINT)(bm.bmHeight < 0 ? -bm.bmHeight : bm.bmHeight);
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_new(w, h, PF_32bppARGB, &b);
    if (st == Ok) {
        HDC dc = api<HDC (WINAPI *)(HDC), "gdi32", "CreateCompatibleDC">()(nullptr);
        if (!dc) {
            gp_bitmap_destroy(b); b = nullptr; st = OutOfMemory;
        } else {
            auto get_di = api<int (WINAPI *)(HDC, HANDLE, UINT, UINT, void *, void *, UINT), "gdi32", "GetDIBits">();
            BIH bi = { sizeof bi, (LONG)w, -(LONG)h, 1, 32, 0, 0, 0, 0, 0, 0 };
            if (get_di(dc, ii.hbmColor, 0, h, b->bits, &bi, 0) != (int)h) {
                gp_bitmap_destroy(b); b = nullptr; st = GenericError;
            } else if (ii.hbmMask) {
                uint64_t mstride64 = 0, mbytes64 = 0;
                if (tt_dib_size(w, h, 1, &mstride64, &mbytes64, 0x7fffffff)) {
                    if (!tt::try_alloc_probe((size_t)mbytes64)) {
                        gp_bitmap_destroy(b); b = nullptr; st = OutOfMemory;
                    } else {
                        UINT mstride = (UINT)mstride64;
                        std::vector<BYTE> mbits((size_t)mbytes64);
                        struct { BIH h; DWORD colors[2]; } mbi = { { sizeof(BIH), (LONG)w, -(LONG)h, 1, 1, 0, 0, 0, 0, 0, 0 }, { 0, 0x00ffffffu } };
                        if (get_di(dc, ii.hbmMask, 0, h, mbits.data(), &mbi, 0) == (int)h) {
                            for (UINT y = 0; y < h; y++) {
                                ARGB *row = (ARGB *)(b->bits + (size_t)y * b->stride);
                                const BYTE *mr = mbits.data() + (size_t)y * mstride;
                                for (UINT x = 0; x < w; x++) {
                                    bool masked = (mr[x >> 3] & (0x80 >> (x & 7))) != 0;
                                    row[x] = masked ? 0u : (row[x] | 0xff000000u);
                                }
                            }
                        }
                    }
                }
            }
            api<BOOL (WINAPI *)(HDC), "gdi32", "DeleteDC">()(dc);
        }
    }
    del(ii.hbmColor);
    if (ii.hbmMask) del(ii.hbmMask);
    if (st == Ok && !tt_poke(out, b)) { gp_bitmap_destroy(b); return InvalidParameter; }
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
    if (cs && !tt_mem_writable(out, cs)) return InvalidParameter;
    std::vector<BYTE> tmp(cs);
    BYTE *base = (BYTE *)out;
    size_t off = (size_t)cn * sizeof(ImageCodecInfo_);
    auto put = [&](const char16_t *s) {
        UINT k = 0; while (s[k]) k++;
        size_t nb = (size_t)(k + 1) * 2;
        const WCHAR *gp = (const WCHAR *)(base + off);
        memcpy(tmp.data() + off, s, nb);
        off += nb;
        return gp;
    };
    ImageCodecInfo_ *o = (ImageCodecInfo_ *)tmp.data();
    for (const gp_codec &c : codecs) {
        DWORD flags = codec_flags(c);
        if (!(flags & (enc ? 1 : 2))) continue;
        o->Clsid = c.clsid; o->FormatID = *c.format;
        o->CodecName = put(c.name); o->DllName = nullptr; o->FormatDescription = put(c.desc);
        o->FilenameExtension = put(c.ext); o->MimeType = put(c.mime);
        o->Flags = flags; o->Version = 1; o->SigCount = c.sigcount; o->SigSize = c.sigsize;
        UINT sb = c.sigcount * c.sigsize;
        o->SigPattern = base + off; memcpy(tmp.data() + off, c.sig, sb); off += sb;
        o->SigMask = base + off; memset(tmp.data() + off, 0xff, sb); off += sb;
        o++;
    }
    if (cs && !tt_poke_copy(out, tmp.data(), cs)) return InvalidParameter;
    return Ok;
}
}
static WINAPI GpStatus tt_GdipGetImageEncodersSize(UINT *n, UINT *size)
{
    if (!n || !size || !tt_mem_writable(n, sizeof(*n)) || !tt_mem_writable(size, sizeof(*size))) return InvalidParameter;
    UINT cn = 0, cs = 0;
    codec_list(true, &cn, &cs);
    if (!tt_poke(n, cn) || !tt_poke(size, cs)) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetImageEncoders(UINT n, UINT size, ImageCodecInfo_ *out) { return codec_fill(true, n, size, out); }
static WINAPI GpStatus tt_GdipGetImageDecodersSize(UINT *n, UINT *size)
{
    if (!n || !size || !tt_mem_writable(n, sizeof(*n)) || !tt_mem_writable(size, sizeof(*size))) return InvalidParameter;
    UINT cn = 0, cs = 0;
    codec_list(false, &cn, &cs);
    if (!tt_poke(n, cn) || !tt_poke(size, cs)) return InvalidParameter;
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
TT_GUID(EncoderSaveFlag, 0x292266fc, 0xac40, 0x47bf, 0x8c, 0xfc, 0xa8, 0x5b, 0x89, 0xa6, 0x55, 0xde);
enum { EncValMultiFrame = 18, EncValFlush = 20, EncValFrameDimTime = 21, EncValFrameDimRes = 22, EncValFrameDimPage = 23 };

ULONG find_save_flag(const EncoderParameters_ *params)
{
    UINT cnt = 0;
    if (!params || !tt_peek_copy(&cnt, &params->Count, sizeof(cnt))) return 0;
    size_t bytes = 0;
    if (cnt == 0 || !tt::checked_mul((size_t)cnt, sizeof(EncoderParameter_), &bytes) || !tt_mem_readable(params->Parameter, bytes)) return 0;
    for (UINT i = 0; i < cnt; i++) {
        EncoderParameter_ p{};
        if (!tt_peek_copy(&p, &params->Parameter[i], sizeof(p))) return 0;
        if (p.Guid == EncoderSaveFlag && p.NumberOfValues >= 1 && p.Type == 4 && p.Value) {
            ULONG v = 0;
            if (tt_peek_copy(&v, p.Value, sizeof(v))) return v;
        }
    }
    return 0;
}
struct GpImgBusyPin {
    GpBitmap *b = nullptr;
    tt::UnwindUndo undo;
    static void unpin(void *p)
    {
        auto *bmp = static_cast<GpBitmap *>(p);
        if (!bmp) return;
        tt::SysvScopedRdLock l(g_live_img_mu);
        __atomic_sub_fetch(&bmp->busy, 1, __ATOMIC_ACQ_REL);
    }
    static GpBitmap *acquire(GpBitmap *img)
    {
        if (!img) return nullptr;
        tt::SysvScopedRdLock l(g_live_img_mu);
        if (!g_live_imgs || g_live_imgs->find(img) == g_live_imgs->end()) return nullptr;
        __atomic_add_fetch(&img->busy, 1, __ATOMIC_ACQ_REL);
        return img;
    }
    __attribute__((always_inline)) explicit GpImgBusyPin(GpBitmap *img)
        : b(acquire(img)), undo(b, unpin) {}
    __attribute__((always_inline)) ~GpImgBusyPin()
    {
        if (b) { undo.end(); unpin(b); }
    }
    explicit operator bool() const { return b != nullptr; }
    GpImgBusyPin(const GpImgBusyPin &) = delete;
    GpImgBusyPin &operator=(const GpImgBusyPin &) = delete;
};

void close_enc(GpBitmap *b)
{
    if (!__atomic_load_n(&b->enc_hold, __ATOMIC_ACQUIRE)) return;
    GpEncHold *h = nullptr;
    {
        tt::SysvScopedWrLock l(g_live_img_mu);
        h = b->enc_hold;
        __atomic_store_n(&b->enc_hold, (GpEncHold *)nullptr, __ATOMIC_RELEASE);
    }
    if (h) h->release();
}
HRESULT encode_one_frame(GpBitmap *b, IWICBitmapEncoder_ *e, const GUID &container, const EncoderParameters_ *params)
{
    if (b->locked) return WINCODEC_ERR_WRONGSTATE;
    if (b->fmt == PF_16bppGrayScale) return E_FAIL;
    bool alpha = has_alpha(b->fmt) || (b->palflags & PaletteFlagsHasAlpha);
    const wic_pf *want;
    if (container == GUID_ContainerFormatJpeg) want = wic_pf_find(GUID_WICPixelFormat24bppBGR);
    else if (container == GUID_ContainerFormatGif) want = wic_pf_find(GUID_WICPixelFormat8bppIndexed);
    else if (is_indexed(b->fmt)) want = b->pf;
    else want = wic_pf_find(alpha ? GUID_WICPixelFormat32bppBGRA : GUID_WICPixelFormat24bppBGR);
    tt::CallRefs refs;
    IWICBitmapFrameEncode_ *fr = nullptr;
    IPropertyBag2_ *bag = nullptr;
    HRESULT hr = e->CreateNewFrame(&fr, &bag);
    if (fr) refs.hold(fr);
    if (bag) refs.hold(bag);
    if (SUCCEEDED(hr) && bag && params && container == GUID_ContainerFormatJpeg) {
        UINT count = 0;
        size_t bytes = 0;
        if (tt_peek_copy(&count, &params->Count, sizeof(count)) && count &&
            tt::checked_mul((size_t)count, sizeof(EncoderParameter_), &bytes) && tt_mem_readable(params->Parameter, bytes))
            for (UINT i = 0; i < count; i++) {
                EncoderParameter_ p{};
                if (!tt_peek_copy(&p, &params->Parameter[i], sizeof(p))) break;
                if (p.Guid != EncoderQuality || p.NumberOfValues < 1 || p.Type != 4 /* EncoderParameterValueTypeLong */ ||
                    !p.Value) continue;
                ULONG q = 0;
                if (!tt_peek_copy(&q, p.Value, sizeof(q))) continue;
                struct JpegQualityScratch {
                    PROPBAG2_ pb;
                    PROPVARIANT v;
                    char16_t name[13];
                };
                tt::GuestScratch<JpegQualityScratch> qs;
                if (!qs) { hr = E_OUTOFMEMORY; break; }
                static constexpr char16_t kQuality[13] = u"ImageQuality";
                memset(qs.get(), 0, sizeof(*qs.get()));
                memcpy(qs->name, kQuality, sizeof(kQuality));
                qs->pb.pstrName = (WCHAR *)qs->name;
                qs->v.vt = 4 /* VT_R4 */;
                qs->v.fltVal = (q > 100 ? 100 : q) / 100.0f;
                tt::UnwindUndo qs_undo(qs.heap ? (void *)qs.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
                bag->Write(1, &qs->pb, &qs->v);
            }
    }
    if (SUCCEEDED(hr)) hr = fr->Initialize(bag);
    if (SUCCEEDED(hr)) hr = fr->SetSize(b->w, b->h);
    if (SUCCEEDED(hr)) hr = fr->SetResolution(b->dpix, b->dpiy);
    GUID g = *want->guid;
    if (SUCCEEDED(hr)) hr = fr->SetPixelFormat(&g);
    if (SUCCEEDED(hr) && g != *want->guid) {
        const wic_pf *got = wic_pf_find(g);
        if (!got || ((got->flags & PF_INDEXED) && !is_indexed(b->fmt))) hr = WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT;
        else want = got;
    }
    std::vector<ARGB> enc_pal;
    const WICColor *epal = nullptr;
    UINT nepal = 0;
    if (SUCCEEDED(hr) && (want->flags & PF_INDEXED)) {
        if (is_indexed(b->fmt) && !b->pal.empty()) {
            epal = b->pal.data(); nepal = (UINT)b->pal.size();
        } else {
            UINT pf_unused = 0;
            gp_default_palette(PF_8bppIndexed, enc_pal, pf_unused);
            epal = enc_pal.data(); nepal = (UINT)enc_pal.size();
        }
        IWICPalette_ *p = nullptr;
        wic_create_palette(&p);
        if (p) { wic_palette_set(p, epal, nepal, WICBitmapPaletteTypeCustom); hr = fr->SetPalette(p); p->Release(); }
    }
    uint64_t stride = 0, n64 = 0;
    BYTE *px = nullptr;
    if (SUCCEEDED(hr) && (!tt_dib_stride(b->w, want->bpp, &stride) || stride > 0x7fffffff)) hr = E_INVALIDARG;
    if (SUCCEEDED(hr)) {
        if (!tt_dib_bytes(stride, b->h, &n64, 0x7fffffff)) hr = E_OUTOFMEMORY;
        else if (!(px = (BYTE *)calloc(1, n64 ? (size_t)n64 : 1))) hr = E_OUTOFMEMORY;
        else refs.hold(px, free);
    }
    size_t n = (size_t)n64;
    if (SUCCEEDED(hr)) {
        GpStatus st = gp_bitmap_read(b, GpRect{ 0, 0, (INT)b->w, (INT)b->h }, want, px, (INT)stride, epal, nepal);
        if (st != Ok) hr = st == OutOfMemory ? E_OUTOFMEMORY : WINCODEC_ERR_UNSUPPORTEDPIXELFORMAT;
    }
    enc_pal.clear();
    enc_pal.shrink_to_fit();
    if (SUCCEEDED(hr)) hr = fr->WritePixels(b->h, (UINT)stride, (UINT)n, px);
    if (SUCCEEDED(hr)) hr = fr->Commit();
    return hr;
}

GpStatus encode(GpBitmap *b, IStream_ *s, const GUID *clsid, const EncoderParameters_ *params)
{
    if (!clsid || !tt_mem_readable(clsid, sizeof(*clsid)) || !tt_probe_com_iface(s, 14, true)) return InvalidParameter;
    GUID clsid_snap;
    memcpy(&clsid_snap, clsid, sizeof(clsid_snap));
    close_enc(b);
    const gp_codec *codec = nullptr;
    for (const gp_codec &c : codecs) if (c.clsid == clsid_snap && (codec_flags(c) & 1)) codec = &c;
    if (!codec) return UnknownImageFormat;
    if (b->locked) return WrongState;
    if (b->fmt == PF_16bppGrayScale) return GenericError;   /* Win11: 16bppGrayScale cannot be encoded */
    IWICImagingFactory2_ *f = factory();
    if (!f) return OutOfMemory;
    tt::CallRefs refs;
    IWICBitmapEncoder_ *e = nullptr;
    HRESULT hr = f->CreateEncoder(codec->container, nullptr, &e);
    if (e) refs.hold(e);
    if (SUCCEEDED(hr)) hr = e->Initialize(s, WICBitmapNoCache);
    if (SUCCEEDED(hr)) hr = encode_one_frame(b, e, *codec->container, params);
    bool multi = find_save_flag(params) == EncValMultiFrame &&
                 (*codec->container == GUID_ContainerFormatTiff || *codec->container == GUID_ContainerFormatGif);
    if (SUCCEEDED(hr) && multi) {
        if (!tt::com_addref_safe(s)) return InvalidParameter;
        GpEncHold *h = new (std::nothrow) GpEncHold{ 1, e, s, *codec->container };
        if (!h) { tt::com_release_safe(s); return OutOfMemory; }
        GpEncHold *old_h = nullptr;
        {
            tt::SysvScopedWrLock l(g_live_img_mu);
            old_h = b->enc_hold;
            __atomic_store_n(&b->enc_hold, h, __ATOMIC_RELEASE);
        }
        refs.give(e);
        if (old_h) old_h->release();
        return Ok;
    }
    if (SUCCEEDED(hr)) hr = e->Commit();
    return gp_status(hr);
}
}
GpStatus gp_encode(GpBitmap *b, IStream_ *s, const GUID *clsid, const void *params)
{
    if (!gp_obj_valid(b, GP_KIND_IMAGE)) return InvalidParameter;
    GpImgBusyPin pin(b);
    if (!pin) return InvalidParameter;
    return encode(b, s, clsid, (const EncoderParameters_ *)params);
}
GpStatus gp_save_add(GpBitmap *b, GpBitmap *add, const void *params)
{
    if (!gp_obj_valid(b, GP_KIND_IMAGE) || !gp_obj_valid(add, GP_KIND_IMAGE) || !params) return InvalidParameter;
    GpImgBusyPin pin_b(b);
    if (!pin_b) return InvalidParameter;
    GpImgBusyPin pin_add(add != b ? add : nullptr);
    if (add != b && !pin_add) return InvalidParameter;
    const EncoderParameters_ *ep = (const EncoderParameters_ *)params;
    ULONG sf = find_save_flag(ep);
    if (sf == EncValFlush) {
        GpEncHold *h = nullptr;
        {
            tt::SysvScopedWrLock l(g_live_img_mu);
            h = b->enc_hold;
            __atomic_store_n(&b->enc_hold, (GpEncHold *)nullptr, __ATOMIC_RELEASE);
        }
        if (!h) return Win32Error;
        tt::CallRefs refs;
        refs.hold(h, [](void *p) { static_cast<GpEncHold *>(p)->release(); });
        HRESULT hr = h->e->Commit();
        return gp_status(hr);
    }
    if (sf == EncValFrameDimPage || sf == EncValFrameDimTime || sf == EncValFrameDimRes) {
        GpEncHold *h = nullptr;
        {
            tt::SysvScopedRdLock l(g_live_img_mu);
            h = __atomic_load_n(&b->enc_hold, __ATOMIC_RELAXED);
            if (h) h->addref();
        }
        if (!h) return Win32Error;
        tt::CallRefs refs;
        refs.hold(h, [](void *p) { static_cast<GpEncHold *>(p)->release(); });
        return gp_status(encode_one_frame(add, h->e, h->cont, ep));
    }
    return Win32Error;
}
static WINAPI GpStatus tt_GdipSaveImageToStream(GpImage *img, IStream_ *s, const GUID *clsid, const EncoderParameters_ *params)
{
    if (!gp_obj_valid(img, GP_KIND_IMAGE) || !s || !clsid) return InvalidParameter;
    GpImgBusyPin pin((GpBitmap *)img);
    if (!pin) return InvalidParameter;
    return encode((GpBitmap *)img, s, clsid, params);
}
static WINAPI GpStatus tt_GdipSaveImageToFile(GpImage *img, const WCHAR *name, const GUID *clsid, const EncoderParameters_ *params)
{
    if (!gp_obj_valid(img, GP_KIND_IMAGE) || !name || !clsid || !tt_mem_readable(clsid, sizeof(*clsid))) return InvalidParameter;
    GpImgBusyPin pin((GpBitmap *)img);
    if (!pin) return InvalidParameter;
    close_enc((GpBitmap *)img);
    /* the file first, as Windows: a path that cannot be created is Win32Error whatever the encoder (oracle
     * p14.gfx.gdip.save_bogus_encoder); an unknown encoder is then UnknownImageFormat from encode() */
    IWICImagingFactory2_ *f = factory();
    if (!f) return OutOfMemory;
    IWICStream_ *s = nullptr;
    HRESULT hr = f->CreateStream(&s);
    if (SUCCEEDED(hr)) hr = s->InitializeFromFilename(name, 0x40000000 /* GENERIC_WRITE */);
    if (FAILED(hr)) { if (s) s->Release(); return gp_status(hr) == AccessDenied ? AccessDenied : Win32Error; }
    tt::CallRefs refs;
    refs.hold(s);
    GpStatus st = encode((GpBitmap *)img, s, clsid, params);
    refs.undo(s);
    if (st != Ok) {
        static void *s_df = nullptr;
        ((BOOL (WINAPI *)(const WCHAR *))tt_cached_builtin(&s_df, "kernel32", "DeleteFileW"))(name);   /* no half-written file */
    }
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
