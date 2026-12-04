/*
 * GDI+ (gdiplus.dll), shared between src/gdiplus*.cpp.
 *
 * GDI+ is part of Windows (no redistributable for 1.1), so Titania provides it as an OS component: images decode and
 * encode through Titania's WIC (src/wic*.cpp), drawing is a premultiplied-BGRA software rasteriser (src/gdiplus_draw.cpp)
 * that writes into bitmaps directly and into HDCs through a 32 bpp DIB (read back, composite, blit back, so the DC's
 * own clipping and mapping apply). The flat API subset games and launchers use is implemented; every other export is
 * the loader's unimplemented-import stub, which returns NotImplemented (STUB_GPSTATUS, src/loader_builtin.cpp).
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
    PF_64bppARGB = 0x34400D, PF_64bppPARGB = 0x1A400E, PF_32bppCMYK = 0x200F,
};
enum { PaletteFlagsHasAlpha = 1, PaletteFlagsGrayScale = 2, PaletteFlagsHalftone = 4 };
enum { ImageTypeUnknown = 0, ImageTypeBitmap = 1, ImageTypeMetafile = 2 };

/* the WIC pixel format of a GDI+ one (the same memory layout), NULL when Titania does not support it */
const wic_pf *gp_wic_format(PixelFormat f);
static inline UINT gp_bpp(PixelFormat f) { return (f >> 8) & 0xff; }

struct GpImage {
    int type = ImageTypeBitmap;
    GUID raw;                 /* ImageFormat* of the source file (MemoryBMP for created bitmaps) */
    UINT flags = 0;           /* ImageFlags* */
    REAL dpix = 96, dpiy = 96;
};
struct GpBitmap : GpImage {
    UINT w = 0, h = 0;
    PixelFormat fmt = 0;
    const wic_pf *pf = nullptr;
    INT stride = 0;
    BYTE *bits = nullptr;     /* the first row (stride < 0: bottom-up memory of the caller) */
    BYTE *own = nullptr;      /* what the bitmap allocated (NULL: the caller's Scan0) */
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
    UINT frames = 1, active = 0;
    /* drawing source cache: the pixels as premultiplied BGRA (invalid after a write) */
    BYTE *pbgra = nullptr;
    bool pbgra_valid = false;
    pthread_mutex_t pbgra_mu = PTHREAD_MUTEX_INITIALIZER;   /* pbgra's allocation and refill (two drawing threads) */
    int busy = 0;             /* a Graphics on it handed out its HDC (GdipGetDC) */
    ~GpBitmap();
    void dirty() { __atomic_store_n(&pbgra_valid, false, __ATOMIC_RELEASE); }
    const BYTE *source_pbgra(INT *stride);   /* NULL: out of memory */
};

GpStatus gp_status(HRESULT hr);
/* a bitmap of w x h in fmt with zeroed pixels (Windows: transparent black) */
GpStatus gp_bitmap_new(UINT w, UINT h, PixelFormat fmt, GpBitmap **out);
/* copies rc of b converted to dst (a WIC format) into d */
GpStatus gp_bitmap_read(GpBitmap *b, const GpRect &rc, const wic_pf *dst, BYTE *d, INT dstride);
/* a new bitmap with the pixels of rc of src in src's format (GdipCloneBitmapAreaI with PixelFormatDontCare) */
GpStatus gp_bitmap_clone_area(GpBitmap *src, const GpRect &rc, GpBitmap **out);
GpStatus gp_bitmap_write(GpBitmap *b, const GpRect &rc, const wic_pf *src, const BYTE *s, INT sstride);
void *gp_api(const char *dll, const char *name);
