/*
 * GDI+ (gdiplus.dll), shared between src/gdiplus*.cpp.
 *
 * GDI+ is part of Windows (no redistributable for 1.1), so Titania provides it as an OS component: images decode and
 * encode through Titania's WIC (src/wic*.cpp), drawing is a premultiplied-BGRA software rasteriser (src/gdiplus_draw.cpp)
 * that writes into bitmaps directly and into HDCs through a 32 bpp DIB (read back, composite, blit back, so the DC's
 * own clipping and mapping apply). All 630 exports of Windows 10's gdiplus.dll exist (src/ordinals.inc has their
 * ordinals): images (src/gdiplus.cpp, src/gdiplus_image.cpp), drawing, brushes and text (src/gdiplus_draw.cpp,
 * src/gdiplus_brush.cpp, src/gdiplus_text.cpp), paths and regions (src/gdiplus_path.cpp, src/gdiplus_region.cpp),
 * metafiles (src/gdiplus_metafile.cpp). The loader picks this builtin by default (TITANIA_GDIPLUS=proton: Wine's).
 */
#pragma once
#include "wic.h"

typedef int GpStatus;
enum {
    Ok = 0, GenericError = 1, InvalidParameter = 2, OutOfMemory = 3, ObjectBusy = 4, InsufficientBuffer = 5,
    NotImplemented = 6, Win32Error = 7, WrongState = 8, Aborted = 9, FileNotFound = 10, ValueOverflow = 11,
    AccessDenied = 12, UnknownImageFormat = 13, FontFamilyNotFound = 14, FontStyleNotFound = 15, NotTrueTypeFont = 16,
    UnsupportedGdiplusVersion = 17, GdiplusNotInitialized = 18, PropertyNotFound = 19, PropertyNotSupported = 20,
};
typedef float REAL;
typedef DWORD ARGB;
typedef INT PixelFormat;
struct GpRect { INT X, Y, Width, Height; };
struct GpRectF { REAL X, Y, Width, Height; };
struct GpPoint { INT X, Y; };
struct GpPointF { REAL X, Y; };
struct GpBitmapData { UINT Width, Height; INT Stride; INT PixelFormat; void *Scan0; UINT_PTR Reserved; };

enum : PixelFormat {
    PF_1bppIndexed = 0x30101, PF_4bppIndexed = 0x30402, PF_8bppIndexed = 0x30803, PF_16bppGrayScale = 0x101004,
    PF_16bppRGB555 = 0x21005, PF_16bppRGB565 = 0x21006, PF_16bppARGB1555 = 0x61007, PF_24bppRGB = 0x21808,
    PF_32bppRGB = 0x22009, PF_32bppARGB = 0x26200A, PF_32bppPARGB = 0xE200B, PF_48bppRGB = 0x10300C,
    PF_64bppARGB = 0x34400D, PF_64bppPARGB = 0x1C400E, PF_32bppCMYK = 0x200F,
};
enum { PaletteFlagsHasAlpha = 1, PaletteFlagsGrayScale = 2, PaletteFlagsHalftone = 4 };
enum { ImageTypeUnknown = 0, ImageTypeBitmap = 1, ImageTypeMetafile = 2 };

/* the WIC pixel format of a GDI+ one (the same memory layout), NULL when Titania does not support it */
const wic_pf *gp_wic_format(PixelFormat f);
static inline UINT gp_bpp(PixelFormat f) { return (f >> 8) & 0xff; }

/* a property item (EXIF/TIFF tag, PNG chunk, GIF extension): PropertyTagType* and the raw value bytes */
struct GpProp { UINT id; WORD type; std::vector<BYTE> v; };
enum { PropertyTagTypeByte = 1, PropertyTagTypeASCII = 2, PropertyTagTypeShort = 3, PropertyTagTypeLong = 4,
       PropertyTagTypeRational = 5, PropertyTagTypeSByte = 6, PropertyTagTypeUndefined = 7, PropertyTagTypeSShort = 8,
       PropertyTagTypeSLONG = 9, PropertyTagTypeSRational = 10, PropertyTagTypeFloat = 11, PropertyTagTypeDouble = 12 };
struct GpImage {
    int type = ImageTypeBitmap;
    GUID raw{};               /* ImageFormat* of the source file (MemoryBMP for created bitmaps) */
    UINT flags = 0;           /* ImageFlags* */
    REAL dpix = 96, dpiy = 96;
    std::vector<GpProp> props;   /* in Windows' order (src/gdiplus_image.cpp gp_read_props) */
    GpImage();
    ~GpImage();
    GpImage(const GpImage &) = delete;
    GpImage &operator=(const GpImage &) = delete;
};
/* refcounted pixel buffer so concurrent draws keep the old pixels alive across frame switch / RotateFlip */
struct GpPxBuf {
    LONG refs = 1;
    BYTE *data = nullptr;
    static GpPxBuf *wrap(BYTE *p)
    {
        if (!p) return nullptr;
        GpPxBuf *b = new (std::nothrow) GpPxBuf{ 1, p };
        if (!b) { free(p); return nullptr; }
        return b;
    }
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            free(data);
            delete this;
        }
    }
};
struct GpPxSnap {
    GpPxBuf *keep = nullptr;
    const BYTE *p = nullptr;
    INT stride = 0;
    UINT w = 0, h = 0;
    GpPxSnap() = default;
    ~GpPxSnap() { if (keep) keep->release(); }
    GpPxSnap(const GpPxSnap &) = delete;
    GpPxSnap &operator=(const GpPxSnap &) = delete;
    GpPxSnap(GpPxSnap &&o) noexcept : keep(o.keep), p(o.p), stride(o.stride), w(o.w), h(o.h) { o.keep = nullptr; o.p = nullptr; }
    GpPxSnap &operator=(GpPxSnap &&o) noexcept
    {
        if (this != &o) {
            if (keep) keep->release();
            keep = o.keep; p = o.p; stride = o.stride; w = o.w; h = o.h;
            o.keep = nullptr; o.p = nullptr;
        }
        return *this;
    }
};
/* refcounted multi-frame encoder session so gp_save_add pins e+es without calling COM AddRef under g_live_img_mu */
struct GpEncHold {
    LONG refs = 1;
    IWICBitmapEncoder_ *e = nullptr;
    IStream_ *es = nullptr;
    GUID cont{};
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void release();
};

struct GpBitmap : GpImage {
    UINT w = 0, h = 0;
    PixelFormat fmt = 0;
    const wic_pf *pf = nullptr;
    INT stride = 0;
    BYTE *bits = nullptr;     /* the first row (stride < 0: bottom-up memory of the caller) */
    GpPxBuf *own_buf = nullptr;  /* what the bitmap allocated (NULL: the caller's Scan0) */
    std::vector<ARGB> pal;
    UINT palflags = 0;
    /* LockBits: 0 unlocked, 1 a LockBits/UnlockBits is setting up or tearing down, 2 locked. Taken with a CAS, so a
     * second thread's LockBits gets WrongState instead of replacing lock_tmp under the first (non-zero = locked). */
    int locked = 0;
    UINT lock_mode = 0;
    GpRect lock_rc{};
    PixelFormat lock_fmt = 0;
    BYTE *lock_tmp = nullptr; /* the converted copy (NULL: the caller got the bitmap's memory) */
    INT lock_stride = 0;
    void *lock_user = nullptr;   /* ImageLockModeUserInputBuf: the caller's buffer */
    /* frames of a multi-frame file (GIF, TIFF, ICO): the decoder stays alive for ImageSelectActiveFrame */
    IWICBitmapDecoder_ *dec = nullptr;
    IStream_ *src_stream = nullptr;
    UINT frames = 1, active = 0;
    /* active multi-frame save session (GdipSaveImageToFile/Stream with EncoderValueMultiFrame) */
    GpEncHold *enc_hold = nullptr;
    /* drawing source cache: the pixels as premultiplied BGRA (invalid after a write) */
    GpPxBuf *pbgra_buf = nullptr;
    bool pbgra_valid = false;
    pthread_mutex_t pbgra_mu = PTHREAD_MUTEX_INITIALIZER;   /* pbgra/own replacement and refill */
    int busy = 0;             /* a Graphics on it handed out its HDC (GdipGetDC) */
    struct GpMeta *meta = nullptr;   /* ImageTypeMetafile: the EMF (src/gdiplus_metafile.cpp) */
    void dirty() { __atomic_store_n(&pbgra_valid, false, __ATOMIC_RELEASE); }
    GpPxSnap source_pbgra();   /* snap.p == NULL: out of memory */
private:
    ~GpBitmap();
    friend void gp_bitmap_destroy(GpBitmap *b);
};

GpStatus gp_status(HRESULT hr);
extern int g_gp_startup_refs;
static inline bool gp_initialized() { return __atomic_load_n(&g_gp_startup_refs, __ATOMIC_ACQUIRE) > 0; }
enum : uint8_t {
    GP_KIND_BRUSH = 1, GP_KIND_CAP = 2, GP_KIND_CACHEDBMP = 3, GP_KIND_PATH = 4, GP_KIND_FAMILY = 5,
    GP_KIND_GRAPHICS = 6, GP_KIND_MATRIX = 7, GP_KIND_FONT = 8, GP_KIND_EFFECT = 9, GP_KIND_PATHITER = 10,
    GP_KIND_PEN = 11, GP_KIND_REGION = 12, GP_KIND_STRFMT = 13, GP_KIND_IMGATTR = 14, GP_KIND_IMAGE = 15
};
WINAPI void gp_obj_reg(const void *p, uint8_t kind);
WINAPI bool gp_obj_unreg(const void *p, uint8_t kind);
WINAPI bool gp_obj_valid_ms(const void *p, uint8_t kind);
static inline bool gp_obj_valid(const void *p, uint8_t kind) { return p && gp_obj_valid_ms(p, kind); }
template <class T>
static inline bool gp_zero_out(T **out)
{
    T *z = nullptr;
    return out && tt_probe_poke_copy(out, &z, sizeof z);
}
template <class T>
static inline GpStatus gp_publish_obj(T **out, T *obj, uint8_t kind)
{
    gp_obj_reg(obj, kind);
    if (!tt_probe_poke_copy(out, &obj, sizeof obj)) {
        gp_obj_unreg(obj, kind);
        delete obj;
        return InvalidParameter;
    }
    return Ok;
}
/* metafiles (src/gdiplus_metafile.cpp) */
GpMeta *gp_meta_clone(const GpMeta *m);
void gp_meta_free(GpMeta *m);
void gp_bitmap_destroy(GpBitmap *b);
void gp_meta_end_recording(GpBitmap *b);
bool gp_meta_recording(const GpBitmap *b);
REAL gp_meta_rec_dpix(const GpBitmap *b);
REAL gp_meta_rec_dpiy(const GpBitmap *b);
bool gp_meta_bounds(const GpImage *img, GpRectF *r);
/* a bitmap of w x h in fmt with zeroed pixels (Windows: transparent black) */
GpStatus gp_bitmap_new(UINT w, UINT h, PixelFormat fmt, GpBitmap **out);
/* copies rc of b converted to dst (a WIC format) into d */
GpStatus gp_bitmap_read(GpBitmap *b, const GpRect &rc, const wic_pf *dst, BYTE *d, INT dstride, const WICColor *dpal = nullptr, UINT ndpal = 0);
/* a new bitmap with the pixels of rc of src in src's format (GdipCloneBitmapAreaI with PixelFormatDontCare) */
GpStatus gp_bitmap_clone_area(GpBitmap *src, const GpRect &rc, GpBitmap **out);
GpStatus gp_bitmap_write(GpBitmap *b, const GpRect &rc, const wic_pf *src, const BYTE *s, INT sstride);
void *gp_api(const char *dll, const char *name);
#define GP_API(dll, name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
IWICImagingFactory2_ *gp_factory();
/* decodes frame index of dec into b (pixels, format, palette, resolution, flags) */
GpStatus gp_decode_frame(IWICBitmapDecoder_ *dec, UINT index, GpBitmap *b);
/* the property items of frame index (src/gdiplus_image.cpp): replaces b->props */
void gp_read_props(IWICBitmapDecoder_ *dec, UINT index, GpBitmap *b);
GpStatus gp_encode(GpBitmap *b, IStream_ *s, const GUID *clsid, const void *params);
GpStatus gp_save_add(GpBitmap *b, GpBitmap *add, const void *params);
/* a codec CLSID GDI+ can encode with: its WIC container (NULL: none) */
const GUID *gp_encoder_container(const GUID &clsid);
TT_GUID(ImageFormatMemoryBMP, 0xb96b3caa, 0x0728, 0x11d3, 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e);
TT_GUID(ImageFormatBMP, 0xb96b3cab, 0x0728, 0x11d3, 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e);
TT_GUID(ImageFormatEMF, 0xb96b3cac, 0x0728, 0x11d3, 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e);
TT_GUID(ImageFormatWMF, 0xb96b3cad, 0x0728, 0x11d3, 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e);
TT_GUID(ImageFormatJPEG, 0xb96b3cae, 0x0728, 0x11d3, 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e);
TT_GUID(ImageFormatPNG, 0xb96b3caf, 0x0728, 0x11d3, 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e);
TT_GUID(ImageFormatGIF, 0xb96b3cb0, 0x0728, 0x11d3, 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e);
TT_GUID(ImageFormatTIFF, 0xb96b3cb1, 0x0728, 0x11d3, 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e);
TT_GUID(ImageFormatIcon, 0xb96b3cb5, 0x0728, 0x11d3, 0x9d, 0x7b, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e);
