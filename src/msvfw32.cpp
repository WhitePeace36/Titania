/*
 * msvfw32.dll: Video for Windows (VFW) — Installable Compressor Manager (IC*),
 * DrawDib* GDI DIB blitting/palette suite, MCIWnd window class, and preview
 * file-dialog wrappers (vfw.h).
 *
 * Design:
 *   - All HIC and HDRAWDIB handles use monotonic non-pointer handle IDs backed
 *     by mutex-protected tables; closed or forged handles are always rejected.
 *   - DRIVERPROC callbacks (user-installed via ICInstall/ICOpenFunction, external
 *     DLLs, or builtin codecs) are ALWAYS invoked with internal locks dropped,
 *     with inflight refcounting so concurrent ICClose defers teardown safely.
 *   - Builtin codecs provide uncompressed DIB conversion/passthrough ('dib '),
 *     Microsoft RLE8/RLE4 decode & RLE8 encode ('mrle'), raw YUV software decode
 *     ('i420'/'iyuv'/'yv12'/'yuy2'), and optional FFmpeg-backed AVI codecs
 *     ('cvid', 'msvc', 'cram', 'mjpg', 'xvid', 'divx', 'dx50', 'mp4v', 'h264',
 *     'avc1', 'iv31', 'iv32', 'iv41', 'iv50') via tt_av_load() when enabled.
 *   - DrawDib* blits directly onto the caller's GDI HDC using gdi32!StretchDIBits
 *     with proper top-left -> bottom-up Y coordinate conversion, palette realization,
 *     offscreen frame buffering (DDF_UPDATE / DDF_BUFFER / DrawDibGetBuffer), and
 *     automatic ICM decompression for compressed DIBs.
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/dib.h"
#include "util/str_conv.h"
#include "util/k32_alloc.h"
#include "util/call_refs.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/nosuspend.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include "util/plain_lock.h"
#include "util/sysv_lock.h"
#ifdef TT_HAVE_FFMPEG
#include "mf_ffmpeg.h"
#endif
#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <string>
#include <vector>

namespace {

/* ================================================================== VFW constants & structs */

constexpr DWORD VFW_VERSION = 0x010A00BEu;   /* Win11 26100 VideoForWindowsVersion() */
constexpr DWORD ICVERSION_  = 0x0104u;

constexpr DWORD mk_fourcc(char a, char b, char c, char d)
{
    return (DWORD)(uint8_t)a | ((DWORD)(uint8_t)b << 8) | ((DWORD)(uint8_t)c << 16) | ((DWORD)(uint8_t)d << 24);
}

constexpr DWORD fourcc_lower(DWORD fcc)
{
    DWORD r = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t b = (uint8_t)((fcc >> (i * 8)) & 0xFFu);
        if (b >= 'A' && b <= 'Z') b = (uint8_t)(b - 'A' + 'a');
        r |= (DWORD)b << (i * 8);
    }
    return r;
}

constexpr DWORD ICTYPE_VIDEO_ = mk_fourcc('v', 'i', 'd', 'c');
constexpr DWORD FCC_MRLE      = mk_fourcc('m', 'r', 'l', 'e');
constexpr DWORD FCC_DIB       = mk_fourcc('d', 'i', 'b', ' ');
constexpr DWORD FCC_I420      = mk_fourcc('i', '4', '2', '0');
constexpr DWORD FCC_IYUV      = mk_fourcc('i', 'y', 'u', 'v');
constexpr DWORD FCC_YV12      = mk_fourcc('y', 'v', '1', '2');
constexpr DWORD FCC_YUY2      = mk_fourcc('y', 'u', 'y', '2');

constexpr DWORD BI_RGB_       = 0;
constexpr DWORD BI_RLE8_      = 1;
constexpr DWORD BI_RLE4_      = 2;
constexpr DWORD BI_BITFIELDS_ = 3;

constexpr LRESULT ICERR_OK_          = 0;
constexpr LRESULT ICERR_DONTDRAW_    = 1;
constexpr LRESULT ICERR_UNSUPPORTED_ = -1;
constexpr LRESULT ICERR_BADFORMAT_   = -2;
constexpr LRESULT ICERR_MEMORY_      = -3;
constexpr LRESULT ICERR_INTERNAL_    = -4;
constexpr LRESULT ICERR_BADFLAGS_    = -5;
constexpr LRESULT ICERR_BADPARAM_    = -6;
constexpr LRESULT ICERR_BADSIZE_     = -7;
constexpr LRESULT ICERR_BADHANDLE_   = -8;
constexpr LRESULT ICERR_ERROR_       = -100;

constexpr UINT ICMODE_COMPRESS_       = 1;
constexpr UINT ICMODE_DECOMPRESS_     = 2;
constexpr UINT ICMODE_FASTDECOMPRESS_ = 3;
constexpr UINT ICMODE_QUERY_          = 4;
constexpr UINT ICMODE_FASTCOMPRESS_   = 5;
constexpr UINT ICMODE_DRAW_           = 8;

constexpr UINT ICINSTALL_FUNCTION_ = 0x0001;
constexpr UINT ICINSTALL_DRIVER_   = 0x0002;
constexpr UINT ICINSTALL_HDRV_     = 0x0004;
constexpr UINT ICINSTALL_UNICODE_  = 0x8000;

constexpr DWORD AVIIF_KEYFRAME_      = 0x00000010u;
constexpr DWORD ICCOMPRESS_KEYFRAME_ = 0x00000001u;
constexpr DWORD ICMF_COMPVARS_VALID_ = 0x00000001u;

constexpr DWORD VIDCF_QUALITY_  = 0x0001u;
constexpr DWORD VIDCF_CRUNCH_   = 0x0002u;
constexpr DWORD VIDCF_TEMPORAL_ = 0x0004u;

constexpr UINT DRV_LOAD_    = 1;
constexpr UINT DRV_ENABLE_  = 2;
constexpr UINT DRV_OPEN_    = 3;
constexpr UINT DRV_CLOSE_   = 4;
constexpr UINT DRV_DISABLE_ = 5;
constexpr UINT DRV_FREE_    = 6;
constexpr UINT DRV_USER_    = 0x4000;

constexpr UINT ICM_USER_                  = DRV_USER_;
constexpr UINT ICM_RESERVED_LOW_          = DRV_USER_ + 0x1000;
constexpr UINT ICM_GETSTATE_              = ICM_RESERVED_LOW_ + 0;
constexpr UINT ICM_SETSTATE_              = ICM_RESERVED_LOW_ + 1;
constexpr UINT ICM_GETINFO_               = ICM_RESERVED_LOW_ + 2;
constexpr UINT ICM_CONFIGURE_             = ICM_RESERVED_LOW_ + 10;
constexpr UINT ICM_ABOUT_                 = ICM_RESERVED_LOW_ + 11;
constexpr UINT ICM_GETDEFAULTQUALITY_     = ICM_RESERVED_LOW_ + 30;
constexpr UINT ICM_GETQUALITY_            = ICM_RESERVED_LOW_ + 31;
constexpr UINT ICM_SETQUALITY_            = ICM_RESERVED_LOW_ + 32;
constexpr UINT ICM_COMPRESS_GET_FORMAT_   = ICM_USER_ + 4;
constexpr UINT ICM_COMPRESS_GET_SIZE_     = ICM_USER_ + 5;
constexpr UINT ICM_COMPRESS_QUERY_        = ICM_USER_ + 6;
constexpr UINT ICM_COMPRESS_BEGIN_        = ICM_USER_ + 7;
constexpr UINT ICM_COMPRESS_              = ICM_USER_ + 8;
constexpr UINT ICM_COMPRESS_END_          = ICM_USER_ + 9;
constexpr UINT ICM_DECOMPRESS_GET_FORMAT_ = ICM_USER_ + 10;
constexpr UINT ICM_DECOMPRESS_QUERY_      = ICM_USER_ + 11;
constexpr UINT ICM_DECOMPRESS_BEGIN_      = ICM_USER_ + 12;
constexpr UINT ICM_DECOMPRESS_            = ICM_USER_ + 13;
constexpr UINT ICM_DECOMPRESS_END_        = ICM_USER_ + 14;
constexpr UINT ICM_DRAW_BEGIN_            = ICM_USER_ + 15;
constexpr UINT ICM_DRAW_END_              = ICM_USER_ + 21;
constexpr UINT ICM_DECOMPRESS_GET_PALETTE_ = ICM_USER_ + 30;
constexpr UINT ICM_DRAW_QUERY_            = ICM_USER_ + 31;
constexpr UINT ICM_DRAW_                  = ICM_USER_ + 33;
constexpr UINT ICM_GETDEFAULTKEYFRAMERATE_ = ICM_USER_ + 42;

constexpr UINT DDF_UPDATE_        = 0x0002;
constexpr UINT DDF_SAME_HDC_      = 0x0004;
constexpr UINT DDF_SAME_DRAW_     = 0x0008;
constexpr UINT DDF_DONTDRAW_      = 0x0010;
constexpr UINT DDF_BUFFER_        = 0x0040;
constexpr UINT DDF_BACKGROUNDPAL_ = 0x0200;
constexpr UINT DDF_NOTKEYFRAME_   = 0x0400;
constexpr UINT DDF_HURRYUP_       = 0x0800;
constexpr UINT DDF_HALFTONE_      = 0x1000;

constexpr DWORD ICDECOMPRESS_HURRYUP_     = 0x80000000u;
constexpr DWORD ICDECOMPRESS_NOTKEYFRAME_ = 0x08000000u;

constexpr LRESULT PD_CAN_DRAW_DIB_        = 0x0001;
constexpr LRESULT PD_CAN_STRETCHDIB_      = 0x0002;
constexpr LRESULT PD_STRETCHDIB_1_1_OK_   = 0x0004;
constexpr LRESULT PD_STRETCHDIB_1_2_OK_   = 0x0008;
constexpr LRESULT PD_STRETCHDIB_1_N_OK_   = 0x0010;

constexpr UINT DIB_RGB_COLORS_ = 0;
constexpr DWORD SRCCOPY_       = 0x00CC0020u;
constexpr int HALFTONE_        = 4;
constexpr UINT GMEM_MOVEABLE_  = 0x0002;
constexpr UINT GMEM_ZEROINIT_  = 0x0040;
constexpr UINT GPTR_           = 0x0040;

typedef LRESULT (WINAPI *DRIVERPROC_)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);

struct BITMAPINFOHEADER_ {
    DWORD biSize;
    LONG  biWidth;
    LONG  biHeight;
    WORD  biPlanes;
    WORD  biBitCount;
    DWORD biCompression;
    DWORD biSizeImage;
    LONG  biXPelsPerMeter;
    LONG  biYPelsPerMeter;
    DWORD biClrUsed;
    DWORD biClrImportant;
};
static_assert(sizeof(BITMAPINFOHEADER_) == 40, "BITMAPINFOHEADER size");

struct RGBQUAD_ {
    BYTE rgbBlue;
    BYTE rgbGreen;
    BYTE rgbRed;
    BYTE rgbReserved;
};
static_assert(sizeof(RGBQUAD_) == 4, "RGBQUAD size");

struct PALETTEENTRY_ {
    BYTE peRed;
    BYTE peGreen;
    BYTE peBlue;
    BYTE peFlags;
};
static_assert(sizeof(PALETTEENTRY_) == 4, "PALETTEENTRY size");

struct LOGPALETTE_ {
    WORD          palVersion;
    WORD          palNumEntries;
    PALETTEENTRY_ palPalEntry[1];
};

struct BITMAPINFO_ {
    BITMAPINFOHEADER_ bmiHeader;
    RGBQUAD_          bmiColors[1];
};

struct ICOPEN_ {
    DWORD   dwSize;
    DWORD   fccType;
    DWORD   fccHandler;
    DWORD   dwVersion;
    DWORD   dwFlags;
    LRESULT dwError;
    void   *pV1Reserved;
    void   *pV2Reserved;
    DWORD   dnDevNode;
};

struct ICINFO_ {
    DWORD dwSize;
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwFlags;
    DWORD dwVersion;
    DWORD dwVersionICM;
    WCHAR szName[16];
    WCHAR szDescription[128];
    WCHAR szDriver[128];
};
static_assert(sizeof(ICINFO_) == 568, "ICINFO size");

struct ICCOMPRESS_ {
    DWORD              dwFlags;
    BITMAPINFOHEADER_ *lpbiOutput;
    void              *lpOutput;
    BITMAPINFOHEADER_ *lpbiInput;
    void              *lpInput;
    DWORD             *lpckid;
    DWORD             *lpdwFlags;
    LONG               lFrameNum;
    DWORD              dwFrameSize;
    DWORD              dwQuality;
    BITMAPINFOHEADER_ *lpbiPrev;
    void              *lpPrev;
};

struct ICDECOMPRESS_ {
    DWORD              dwFlags;
    BITMAPINFOHEADER_ *lpbiInput;
    void              *lpInput;
    BITMAPINFOHEADER_ *lpbiOutput;
    void              *lpOutput;
    DWORD              ckid;
};

struct ICDRAWBEGIN_ {
    DWORD              dwFlags;
    HANDLE             hpal;
    HWND               hwnd;
    HDC                hdc;
    int                xDst;
    int                yDst;
    int                dxDst;
    int                dyDst;
    BITMAPINFOHEADER_ *lpbi;
    int                xSrc;
    int                ySrc;
    int                dxSrc;
    int                dySrc;
    DWORD              dwRate;
    DWORD              dwScale;
};

struct ICDRAW_ {
    DWORD dwFlags;
    void *lpFormat;
    void *lpData;
    DWORD cbData;
    LONG  lTime;
};

struct COMPVARS_ {
    LONG         cbSize;
    DWORD        dwFlags;
    HANDLE       hic;
    DWORD        fccType;
    DWORD        fccHandler;
    BITMAPINFO_ *lpbiIn;
    BITMAPINFO_ *lpbiOut;
    void        *lpBitsOut;
    void        *lpBitsPrev;
    LONG         lFrame;
    LONG         lKey;
    LONG         lDataRate;
    LONG         lQ;
    LONG         lKeyCount;
    void        *lpState;
    LONG         cbState;
};

struct DRAWDIBTIME_ {
    LONG timeCount;
    LONG timeDraw;
    LONG timeDecompress;
    LONG timeDither;
    LONG timeStretch;
    LONG timeBlt;
    LONG timeSetDIBits;
};
static_assert(sizeof(DRAWDIBTIME_) == 28, "DRAWDIBTIME size");

/* ================================================================== Dynamic builtin API lookup */

#define VFW_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

static inline int64_t monotonic_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void copy_wstr_n(WCHAR *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        for (; src[i] && i + 1 < cap; i++) dst[i] = (WCHAR)(unsigned char)src[i];
    }
    dst[i] = 0;
}

static void copy_wstr_w(WCHAR *dst, size_t cap, const WCHAR *src)
{
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) {
        for (; src[i] && i + 1 < cap; i++) dst[i] = src[i];
    }
    dst[i] = 0;
}

static std::u16string mb_to_u16(const char *s)
{
    if (!s || !*s) return {};
    auto mb = VFW_API("kernel32", "MultiByteToWideChar", int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int));
    if (!mb) return tt_ascii_to_u16(s);
    int n = mb(0, 0, s, -1, nullptr, 0);
    if (n <= 1) return {};
    std::u16string out;
    if (!tt::try_str_reset_resize(out, (size_t)(n - 1))) return {};
    mb(0, 0, s, -1, (WCHAR *)out.data(), n);
    return out;
}

/* ================================================================== Overflow-safe DIB helpers */

static bool dib_stride(int32_t width, uint16_t bpp, size_t *out_stride)
{
    if (width <= 0) return false;
    if (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32) return false;
    uint64_t stride = 0;
    if (!tt_dib_stride((uint64_t)(uint32_t)width, bpp, &stride) || stride == 0 || stride > SIZE_MAX) return false;
    *out_stride = (size_t)stride;
    return true;
}

static bool dib_dims(const BITMAPINFOHEADER_ *bi, uint32_t *out_w, uint32_t *out_h, bool *out_topdown = nullptr,
                     BITMAPINFOHEADER_ *out_hdr = nullptr)
{
    BITMAPINFOHEADER_ h = {};
    if (!bi || !tt_peek_copy(&h, bi, sizeof h) || h.biSize < sizeof(BITMAPINFOHEADER_)) return false;
    /* codecs read extradata up to biSize (ffmpeg extradata, palettes): a direct ICSendMessage caller may lie */
    if (h.biSize > sizeof(BITMAPINFOHEADER_) && !tt_mem_readable(bi, h.biSize)) return false;
    if (h.biWidth <= 0) return false;
    int64_t h64 = h.biHeight;
    if (h64 == 0) return false;
    bool td = h64 < 0;
    uint64_t ah = td ? (uint64_t)(-h64) : (uint64_t)h64;
    if (ah == 0 || ah > (uint64_t)INT32_MAX) return false;
    *out_w = (uint32_t)h.biWidth;
    *out_h = (uint32_t)ah;
    if (out_topdown) *out_topdown = td;
    if (out_hdr) *out_hdr = h;
    return true;
}

static bool dib_image_bytes(const BITMAPINFOHEADER_ *bi, size_t *out_bytes, size_t *out_stride = nullptr,
                            uint32_t *out_w = nullptr, uint32_t *out_h = nullptr)
{
    uint32_t w = 0, h = 0;
    BITMAPINFOHEADER_ hdr = {};
    if (!dib_dims(bi, &w, &h, nullptr, &hdr)) return false;
    size_t stride = 0;
    if (!dib_stride((int32_t)w, hdr.biBitCount, &stride)) return false;
    uint64_t total = 0;
    if (!tt_dib_bytes(stride, h, &total, UINT32_MAX) || total == 0) return false;
    *out_bytes = (size_t)total;
    if (out_stride) *out_stride = stride;
    if (out_w) *out_w = w;
    if (out_h) *out_h = h;
    return true;
}

static uint32_t dib_color_count(const BITMAPINFOHEADER_ *bi)
{
    if (!bi || bi->biSize < sizeof(BITMAPINFOHEADER_)) return 0;
    if (bi->biBitCount <= 8) {
        if (bi->biBitCount == 0) return 0;
        uint32_t max_c = 1u << bi->biBitCount;
        if (bi->biClrUsed == 0) return max_c;
        return bi->biClrUsed > max_c ? max_c : bi->biClrUsed;
    }
    if (bi->biClrUsed > 0 && bi->biClrUsed <= 256u) return bi->biClrUsed;
    return 0;
}

static bool dib_bitfields_ok(const BITMAPINFOHEADER_ *bi)
{
    if (!bi || bi->biCompression != BI_BITFIELDS_) return true;
    if (bi->biBitCount != 16 && bi->biBitCount != 32) return false;
    return bi->biSize == sizeof(BITMAPINFOHEADER_) ||
           bi->biSize >= sizeof(BITMAPINFOHEADER_) + 3u * sizeof(DWORD);
}

static size_t dib_header_bytes(const BITMAPINFOHEADER_ *bi)
{
    if (!bi || bi->biSize < sizeof(BITMAPINFOHEADER_)) return 0;
    if (!dib_bitfields_ok(bi)) return 0;
    size_t extra = 0;
    if (bi->biBitCount <= 8) {
        extra = (size_t)dib_color_count(bi) * sizeof(RGBQUAD_);
    } else if (bi->biCompression == BI_BITFIELDS_ && bi->biSize == sizeof(BITMAPINFOHEADER_)) {
        extra = 3u * sizeof(DWORD);
    } else if (bi->biClrUsed > 0 && bi->biClrUsed <= 256u) {
        extra = (size_t)bi->biClrUsed * sizeof(RGBQUAD_);
    }
    size_t total = 0;
    if (!tt::checked_add((size_t)bi->biSize, extra, &total)) return 0;
    return total;
}

static uint32_t dib_colors(const BITMAPINFOHEADER_ &h, const void *table, RGBQUAD_ *pal)   /* 0 without a readable colour table */
{
    const uint32_t n = h.biBitCount <= 8 ? dib_color_count(&h) : 0;
    if (!n || !tt_mem_readable(table, n * sizeof(RGBQUAD_))) return 0;
    memcpy(pal, table, n * sizeof(RGBQUAD_));
    return n;
}

/* One reading of a DIB header with its colours or masks. The program can change its own while a frame is converted, and each
 * dib_* helper reads the header again: a conversion works on this. */
struct DibSnap {
    BITMAPINFOHEADER_ h;   /* (biSize: this struct's part, not the program's) */
    RGBQUAD_ pal[256];
    DWORD masks[3];
    uint32_t ncolors;      /* 0 without a readable colour table */
};
static bool dib_snapshot(const BITMAPINFOHEADER_ *bi, DibSnap &s)
{
    if (!bi || !tt_peek_copy(&s.h, bi, sizeof s.h)) return false;
    const DWORD size = s.h.biSize;
    if (size < sizeof s.h || (size > sizeof s.h && !tt_mem_readable(bi, size)) || !dib_bitfields_ok(&s.h)) return false;
    if (s.h.biCompression == BI_BITFIELDS_) {
        if (!tt_peek_copy(s.masks, bi + 1, sizeof s.masks)) return false;
    }
    s.ncolors = dib_colors(s.h, (const uint8_t *)bi + size, s.pal);
    s.h.biSize = sizeof s.h;
    return true;
}

static uint32_t mask_extract_8(uint32_t val, uint32_t mask)
{
    if (!mask) return 0;
    int shift = __builtin_ctz(mask);
    uint32_t m = mask >> shift;
    uint32_t bits = (val & mask) >> shift;
    if (m == 0) return 0;
    if (m == 255u) return bits;
    return (uint32_t)(((uint64_t)bits * 255ull + (uint64_t)m / 2ull) / (uint64_t)m);
}

static bool convert_uncompressed_dib(const DibSnap &src, const void *lpSrc, const DibSnap &dst, void *lpDst)
{
    const BITMAPINFOHEADER_ *biSrc = &src.h, *biDst = &dst.h;
    if (!lpSrc || !lpDst) return false;
    if (biSrc->biCompression != BI_RGB_ && biSrc->biCompression != BI_BITFIELDS_) return false;
    if (!dib_bitfields_ok(biSrc)) return false;
    if (biDst->biCompression != BI_RGB_) return false;

    uint32_t sw = 0, sh = 0, dw = 0, dh = 0;
    bool src_td = false, dst_td = false;
    if (!dib_dims(biSrc, &sw, &sh, &src_td) || !dib_dims(biDst, &dw, &dh, &dst_td)) return false;
    if (sw != dw || sh != dh) return false;

    size_t src_stride = 0, dst_stride = 0, src_bytes = 0, dst_bytes = 0;
    if (!dib_image_bytes(biSrc, &src_bytes, &src_stride) || !dib_image_bytes(biDst, &dst_bytes, &dst_stride))
        return false;
    std::vector<uint8_t> src_snap, dst_snap;
    if (!tt::try_vec_grow(src_snap, src_bytes) || !tt::try_vec_grow(dst_snap, dst_bytes)) return false;
    src_snap.resize(src_bytes);
    dst_snap.resize(dst_bytes);
    if (!tt_probe_peek_copy(src_snap.data(), lpSrc, src_bytes)) return false;

    /* Fast path: identical uncompressed format and orientation */
    if (biSrc->biCompression == biDst->biCompression && biSrc->biBitCount == biDst->biBitCount && src_td == dst_td) {
        return tt_probe_poke_copy(lpDst, src_snap.data(), dst_bytes);
    }
    /* 8bpp -> 8bpp orientation flip */
    if (biSrc->biBitCount == 8 && biDst->biBitCount == 8 && biSrc->biCompression == BI_RGB_) {
        const uint8_t *sbase = src_snap.data();
        uint8_t *dbase = dst_snap.data();
        for (uint32_t y = 0; y < sh; y++) {
            uint32_t sy = src_td ? y : (sh - 1u - y);
            uint32_t dy = dst_td ? y : (dh - 1u - y);
            memcpy(dbase + (size_t)dy * dst_stride, sbase + (size_t)sy * src_stride, dst_stride);
        }
        return tt_probe_poke_copy(lpDst, dst_snap.data(), dst_bytes);
    }

    if (biDst->biBitCount != 16 && biDst->biBitCount != 24 && biDst->biBitCount != 32) return false;

    uint32_t rmask = 0x7C00u, gmask = 0x03E0u, bmask = 0x001Fu;
    if (biSrc->biCompression == BI_BITFIELDS_) {
        rmask = src.masks[0]; gmask = src.masks[1]; bmask = src.masks[2];
    } else if (biSrc->biBitCount == 32) {
        rmask = 0x00FF0000u; gmask = 0x0000FF00u; bmask = 0x000000FFu;
    }

    const RGBQUAD_ *pal = src.pal;
    const uint32_t ncolors = src.ncolors;

    const uint8_t *sbase = src_snap.data();
    uint8_t *dbase = dst_snap.data();

    for (uint32_t y = 0; y < sh; y++) {
        uint32_t sy = src_td ? y : (sh - 1u - y);
        uint32_t dy = dst_td ? y : (dh - 1u - y);
        const uint8_t *srow = sbase + (size_t)sy * src_stride;
        uint8_t *drow = dbase + (size_t)dy * dst_stride;

        for (uint32_t x = 0; x < sw; x++) {
            uint8_t r = 0, g = 0, b = 0, a = 0;
            switch (biSrc->biBitCount) {
            case 1: {
                uint32_t idx = (srow[x >> 3] >> (7u - (x & 7u))) & 1u;
                if (idx < ncolors) { r = pal[idx].rgbRed; g = pal[idx].rgbGreen; b = pal[idx].rgbBlue; }
                break;
            }
            case 4: {
                uint32_t idx = (x & 1u) ? (srow[x >> 1] & 0x0Fu) : (srow[x >> 1] >> 4);
                if (idx < ncolors) { r = pal[idx].rgbRed; g = pal[idx].rgbGreen; b = pal[idx].rgbBlue; }
                break;
            }
            case 8: {
                uint32_t idx = srow[x];
                if (idx < ncolors) { r = pal[idx].rgbRed; g = pal[idx].rgbGreen; b = pal[idx].rgbBlue; }
                break;
            }
            case 16: {
                uint16_t px;
                memcpy(&px, srow + (size_t)x * 2u, 2);
                r = (uint8_t)mask_extract_8(px, rmask);
                g = (uint8_t)mask_extract_8(px, gmask);
                b = (uint8_t)mask_extract_8(px, bmask);
                break;
            }
            case 24:
                b = srow[(size_t)x * 3u + 0];
                g = srow[(size_t)x * 3u + 1];
                r = srow[(size_t)x * 3u + 2];
                break;
            case 32: {
                if (biSrc->biCompression == BI_BITFIELDS_) {
                    uint32_t px;
                    memcpy(&px, srow + (size_t)x * 4u, 4);
                    r = (uint8_t)mask_extract_8(px, rmask);
                    g = (uint8_t)mask_extract_8(px, gmask);
                    b = (uint8_t)mask_extract_8(px, bmask);
                } else {
                    b = srow[(size_t)x * 4u + 0];
                    g = srow[(size_t)x * 4u + 1];
                    r = srow[(size_t)x * 4u + 2];
                    a = srow[(size_t)x * 4u + 3];
                }
                break;
            }
            default:
                return false;
            }

            if (biDst->biBitCount == 32) {
                drow[(size_t)x * 4u + 0] = b;
                drow[(size_t)x * 4u + 1] = g;
                drow[(size_t)x * 4u + 2] = r;
                drow[(size_t)x * 4u + 3] = a;
            } else if (biDst->biBitCount == 24) {
                drow[(size_t)x * 3u + 0] = b;
                drow[(size_t)x * 3u + 1] = g;
                drow[(size_t)x * 3u + 2] = r;
            } else { /* 16bpp RGB555 */
                uint16_t px = (uint16_t)(((uint32_t)(r >> 3) << 10) | ((uint32_t)(g >> 3) << 5) | (uint32_t)(b >> 3));
                memcpy(drow + (size_t)x * 2u, &px, 2);
            }
        }
    }
    return tt_probe_poke_copy(lpDst, dst_snap.data(), dst_bytes);
}

/* ================================================================== RLE8 / RLE4 software codec */

static bool decode_rle8(const uint8_t *src, size_t src_len, uint32_t w, uint32_t h, std::vector<uint8_t> &idx_buf)
{
    uint64_t npx = 0;
    if (!tt::checked_mul((uint64_t)w, (uint64_t)h, &npx) || npx == 0 || npx > SIZE_MAX) return false;
    idx_buf.clear();
    if (!tt::try_vec_grow(idx_buf, (size_t)npx)) return false;
    idx_buf.assign((size_t)npx, 0);

    size_t pos = 0;
    uint32_t x = 0, y = 0;   /* bottom-up scanline y=0 is bottom row */

    while (src_len - pos >= 2u && y < h) {
        uint8_t count = src[pos++];
        uint8_t val = src[pos++];
        if (count > 0) {
            uint32_t n = std::min<uint32_t>(count, x < w ? (w - x) : 0u);
            if (n > 0) {
                memset(idx_buf.data() + (size_t)y * w + x, val, n);
                x += n;
            }
        } else {
            if (val == 0) {          /* End of line */
                x = 0;
                y++;
            } else if (val == 1) {   /* End of bitmap */
                break;
            } else if (val == 2) {   /* Delta */
                if (src_len - pos < 2u) break;
                uint8_t dx = src[pos++];
                uint8_t dy = src[pos++];
                x = (dx <= w - x) ? (x + dx) : w;
                y = (dy <= h - y) ? (y + dy) : h;
            } else {                 /* Absolute mode: val literal bytes, padded to 16-bit boundary */
                size_t lit = val;
                size_t avail = std::min<size_t>(lit, src_len - pos);
                for (size_t i = 0; i < avail; i++) {
                    if (x < w && y < h) idx_buf[(size_t)y * w + x++] = src[pos + i];
                }
                if (lit > src_len - pos) break;
                pos += lit;
                if (lit & 1u) {
                    if (pos < src_len) pos++;
                }
            }
        }
    }
    return true;
}

static bool decode_rle4(const uint8_t *src, size_t src_len, uint32_t w, uint32_t h, std::vector<uint8_t> &idx_buf)
{
    uint64_t npx = 0;
    if (!tt::checked_mul((uint64_t)w, (uint64_t)h, &npx) || npx == 0 || npx > SIZE_MAX) return false;
    idx_buf.clear();
    if (!tt::try_vec_grow(idx_buf, (size_t)npx)) return false;
    idx_buf.assign((size_t)npx, 0);

    size_t pos = 0;
    uint32_t x = 0, y = 0;

    while (src_len - pos >= 2u && y < h) {
        uint8_t count = src[pos++];
        uint8_t val = src[pos++];
        if (count > 0) {
            uint8_t hi = (uint8_t)(val >> 4);
            uint8_t lo = (uint8_t)(val & 0x0Fu);
            for (uint32_t i = 0; i < count && x < w; i++) {
                idx_buf[(size_t)y * w + x++] = (i & 1u) ? lo : hi;
            }
        } else {
            if (val == 0) {
                x = 0;
                y++;
            } else if (val == 1) {
                break;
            } else if (val == 2) {
                if (src_len - pos < 2u) break;
                uint8_t dx = src[pos++];
                uint8_t dy = src[pos++];
                x = (dx <= w - x) ? (x + dx) : w;
                y = (dy <= h - y) ? (y + dy) : h;
            } else {
                size_t bytes = (size_t)(val + 1u) / 2u;
                size_t avail_bytes = std::min<size_t>(bytes, src_len - pos);
                size_t avail_px = std::min<size_t>(val, avail_bytes * 2u);
                for (size_t i = 0; i < avail_px && x < w; i++) {
                    uint8_t b = src[pos + (i >> 1)];
                    idx_buf[(size_t)y * w + x++] = (i & 1u) ? (b & 0x0Fu) : (b >> 4);
                }
                if (bytes > src_len - pos) break;
                pos += bytes;
                if (bytes & 1u) {
                    if (pos < src_len) pos++;
                }
            }
        }
    }
    return true;
}

static bool write_indexed_to_dib(const uint8_t *idx_buf, uint32_t w, uint32_t h,
                                 const DibSnap &src, const BITMAPINFOHEADER_ *biDst, void *lpDst)
{
    const RGBQUAD_ *pal = src.pal;
    const uint32_t ncolors = src.ncolors;
    size_t dst_stride = 0, dst_bytes = 0;
    if (!dib_image_bytes(biDst, &dst_bytes, &dst_stride)) return false;
    bool dst_td = biDst->biHeight < 0;
    uint8_t *dbase = (uint8_t *)lpDst;

    for (uint32_t y = 0; y < h; y++) {
        /* idx_buf is bottom-up (row 0 = bottom) */
        const uint8_t *srow = idx_buf + (size_t)y * w;
        uint32_t dy = dst_td ? (h - 1u - y) : y;
        uint8_t *drow = dbase + (size_t)dy * dst_stride;

        if (biDst->biBitCount == 8) {
            memcpy(drow, srow, w);
            if (dst_stride > w) memset(drow + w, 0, dst_stride - w);
        } else if (biDst->biBitCount == 4) {
            memset(drow, 0, dst_stride);
            for (uint32_t x = 0; x < w; x++) {
                uint8_t nib = srow[x] & 0x0Fu;
                if (x & 1u) drow[x >> 1] |= nib;
                else drow[x >> 1] |= (uint8_t)(nib << 4);
            }
        } else if (biDst->biBitCount == 24) {
            for (uint32_t x = 0; x < w; x++) {
                uint32_t idx = srow[x];
                if (idx < ncolors) {
                    drow[(size_t)x * 3u + 0] = pal[idx].rgbBlue;
                    drow[(size_t)x * 3u + 1] = pal[idx].rgbGreen;
                    drow[(size_t)x * 3u + 2] = pal[idx].rgbRed;
                } else {
                    drow[(size_t)x * 3u + 0] = (uint8_t)idx;
                    drow[(size_t)x * 3u + 1] = (uint8_t)idx;
                    drow[(size_t)x * 3u + 2] = (uint8_t)idx;
                }
            }
        } else if (biDst->biBitCount == 32) {
            for (uint32_t x = 0; x < w; x++) {
                uint32_t idx = srow[x];
                if (idx < ncolors) {
                    drow[(size_t)x * 4u + 0] = pal[idx].rgbBlue;
                    drow[(size_t)x * 4u + 1] = pal[idx].rgbGreen;
                    drow[(size_t)x * 4u + 2] = pal[idx].rgbRed;
                    drow[(size_t)x * 4u + 3] = 0;
                } else {
                    drow[(size_t)x * 4u + 0] = (uint8_t)idx;
                    drow[(size_t)x * 4u + 1] = (uint8_t)idx;
                    drow[(size_t)x * 4u + 2] = (uint8_t)idx;
                    drow[(size_t)x * 4u + 3] = 0;
                }
            }
        } else {
            return false;
        }
    }
    return true;
}

static size_t encode_rle8(const uint8_t *src, uint32_t w, uint32_t h, size_t src_stride, bool src_td, uint8_t *dst)
{
    size_t out = 0;
    for (uint32_t y = 0; y < h; y++) {
        uint32_t sy = src_td ? (h - 1u - y) : y;
        const uint8_t *row = src + (size_t)sy * src_stride;
        uint32_t x = 0;
        while (x < w) {
            uint8_t val = row[x];
            uint32_t run = 1;
            while (x + run < w && run < 255u && row[x + run] == val) run++;
            if (run == 1) {
                uint32_t abs_n = 1;
                while (x + abs_n < w && abs_n < 255u) {
                    if (x + abs_n + 1 < w && row[x + abs_n] == row[x + abs_n + 1]) break;
                    abs_n++;
                }
                if (abs_n >= 3) {
                    dst[out++] = 0;
                    dst[out++] = (uint8_t)abs_n;
                    memcpy(dst + out, row + x, abs_n);
                    out += abs_n;
                    if (abs_n & 1u) dst[out++] = 0;
                    x += abs_n;
                    continue;
                }
            }
            dst[out++] = (uint8_t)run;
            dst[out++] = val;
            x += run;
        }
        dst[out++] = 0;
        dst[out++] = 0;   /* EOL */
    }
    dst[out++] = 0;
    dst[out++] = 1;       /* EOB */
    return out;
}

/* ================================================================== Builtin DRIVERPROC codecs */

struct MrleState {
    DWORD quality = 8500;
};

/* ICM_COMPRESS and ICM_DECOMPRESS: ic (the driver's copy of the program's structure) points to snapshots of both headers after this */
template <class IC> static LRESULT ic_snapshot(IC &ic, DibSnap &in, DibSnap &out)
{
    if (!ic.lpbiInput || !ic.lpInput || !ic.lpbiOutput || !ic.lpOutput) return ICERR_BADPARAM_;
    if (!dib_snapshot(ic.lpbiInput, in) || !dib_snapshot(ic.lpbiOutput, out)) return ICERR_BADFORMAT_;
    ic.lpbiInput = &in.h;
    ic.lpbiOutput = &out.h;
    return ICERR_OK_;
}

static WINAPI LRESULT mrle_driver_proc(DWORD_PTR id, HANDLE, UINT msg, LPARAM lp1, LPARAM lp2)
{
    auto *st = (MrleState *)id;
    switch (msg) {
    case DRV_LOAD_:
    case DRV_ENABLE_:
    case DRV_DISABLE_:
    case DRV_FREE_:
        return 1;
    case DRV_OPEN_:
        return (LRESULT)(DWORD_PTR)(new (std::nothrow) MrleState());
    case DRV_CLOSE_:
        delete st;
        return 1;
    case ICM_GETINFO_: {
        auto *info = (ICINFO_ *)lp1;
        DWORD cb = (DWORD)lp2;
        if (!info || cb < sizeof(ICINFO_) || !tt_mem_writable(info, sizeof(ICINFO_))) return 0;
        info->dwSize = sizeof(ICINFO_);
        info->fccType = ICTYPE_VIDEO_;
        info->fccHandler = mk_fourcc('M', 'R', 'L', 'E');
        info->dwFlags = VIDCF_QUALITY_ | VIDCF_CRUNCH_ | VIDCF_TEMPORAL_;
        info->dwVersion = 0x00010000u;
        info->dwVersionICM = ICVERSION_;
        copy_wstr_n(info->szName, 16, "MRLE");
        copy_wstr_n(info->szDescription, 128, "Microsoft RLE");
        copy_wstr_n(info->szDriver, 128, "msrle32.dll");
        return (LRESULT)sizeof(ICINFO_);
    }
    case ICM_GETDEFAULTQUALITY_:
        if (lp1) {
            if (!tt_mem_writable((void *)lp1, sizeof(DWORD))) return ICERR_BADPARAM_;
            *(DWORD *)lp1 = 8500;
        }
        return ICERR_OK_;
    case ICM_GETQUALITY_:
    case ICM_SETQUALITY_:
        return ICERR_UNSUPPORTED_;
    case ICM_GETDEFAULTKEYFRAMERATE_:
        if (lp1) {
            if (!tt_mem_writable((void *)lp1, sizeof(DWORD))) return ICERR_BADPARAM_;
            *(DWORD *)lp1 = 15;
        }
        return ICERR_OK_;
    case ICM_DECOMPRESS_QUERY_: {
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        auto *biOut = (const BITMAPINFOHEADER_ *)lp2;
        uint32_t iw = 0, ih = 0;
        bool in_td = false;
        if (!dib_dims(biIn, &iw, &ih, &in_td)) return ICERR_BADFORMAT_;
        if (biIn->biCompression == BI_RGB_) {
            size_t in_bytes = 0;
            if (!dib_image_bytes(biIn, &in_bytes)) return ICERR_BADFORMAT_;
            if (!biOut) return ICERR_OK_;
            uint32_t ow = 0, oh = 0;
            bool out_td = false;
            size_t out_bytes = 0;
            if (!dib_dims(biOut, &ow, &oh, &out_td) || !dib_image_bytes(biOut, &out_bytes)) return ICERR_BADFORMAT_;
            if (ow != iw || oh != ih || biOut->biCompression != BI_RGB_ || biOut->biBitCount != biIn->biBitCount)
                return ICERR_BADFORMAT_;
            if (biIn->biBitCount < 8 && in_td != out_td) return ICERR_BADFORMAT_;
            return ICERR_OK_;
        }
        if (in_td) return ICERR_BADFORMAT_;
        bool in_ok = (biIn->biCompression == BI_RLE8_ && biIn->biBitCount == 8) ||
                     (biIn->biCompression == BI_RLE4_ && biIn->biBitCount == 4);
        if (!in_ok) return ICERR_BADFORMAT_;
        if (!biOut) return ICERR_OK_;
        uint32_t ow = 0, oh = 0;
        bool out_td = false;
        if (!dib_dims(biOut, &ow, &oh, &out_td) || out_td) return ICERR_BADFORMAT_;
        if (ow != iw || oh != ih || biOut->biCompression != BI_RGB_) return ICERR_BADFORMAT_;
        if (biOut->biBitCount != biIn->biBitCount) return ICERR_BADFORMAT_;
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_GET_FORMAT_: {
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        auto *biOut = (BITMAPINFOHEADER_ *)lp2;
        uint32_t iw = 0, ih = 0;
        bool in_td = false;
        if (!dib_dims(biIn, &iw, &ih, &in_td)) return ICERR_BADFORMAT_;
        if (biIn->biCompression == BI_RGB_) {
            size_t img_sz = 0;
            if (!dib_image_bytes(biIn, &img_sz)) return ICERR_BADFORMAT_;
            size_t hdr_sz = dib_header_bytes(biIn);
            if (!hdr_sz) return ICERR_BADFORMAT_;
            if (!biOut) return (LRESULT)hdr_sz;
            if (!tt_mem_readable(biIn, hdr_sz) || !tt_mem_writable(biOut, hdr_sz)) return ICERR_BADPARAM_;
            memmove(biOut, biIn, hdr_sz);
            if (biIn->biBitCount >= 8) biOut->biHeight = (LONG)ih;
            biOut->biSizeImage = (DWORD)img_sz;
            return ICERR_OK_;
        }
        DibSnap snap;
        if (!dib_snapshot(biIn, snap)) return ICERR_BADFORMAT_;
        bool in_ok = !in_td && ((snap.h.biCompression == BI_RLE8_ && snap.h.biBitCount == 8) ||
                                (snap.h.biCompression == BI_RLE4_ && snap.h.biBitCount == 4));
        if (!in_ok) return ICERR_BADFORMAT_;
        DWORD max_colors = 1u << snap.h.biBitCount;
        DWORD colors = snap.h.biClrUsed ? std::min<DWORD>(snap.h.biClrUsed, max_colors) : max_colors;
        size_t total_hdr = sizeof(BITMAPINFOHEADER_) + (size_t)colors * sizeof(RGBQUAD_);
        if (!biOut) return (LRESULT)total_hdr;
        if (!tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_))) return ICERR_BADPARAM_;
        size_t stride = 0;
        uint64_t img_sz = 0;
        if (!dib_stride((int32_t)iw, snap.h.biBitCount, &stride) || !tt_dib_bytes(stride, ih, &img_sz, UINT32_MAX) || img_sz == 0)
            return ICERR_BADFORMAT_;
        BITMAPINFOHEADER_ out = {};
        out.biSize = sizeof(BITMAPINFOHEADER_);
        out.biWidth = (LONG)iw;
        out.biHeight = (LONG)ih;
        out.biPlanes = 1;
        out.biBitCount = snap.h.biBitCount;
        out.biCompression = BI_RGB_;
        out.biSizeImage = (DWORD)img_sz;
        out.biClrUsed = snap.h.biClrUsed > max_colors ? max_colors : snap.h.biClrUsed;
        if (snap.ncolors &&
            tt_mem_writable((uint8_t *)biOut + sizeof(BITMAPINFOHEADER_), snap.ncolors * sizeof(RGBQUAD_))) {
            memcpy((uint8_t *)biOut + sizeof(BITMAPINFOHEADER_), snap.pal, snap.ncolors * sizeof(RGBQUAD_));
        }
        memcpy(biOut, &out, sizeof(out));
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_GET_PALETTE_: {
        DibSnap in;
        if (!dib_snapshot((const BITMAPINFOHEADER_ *)lp1, in) || !in.ncolors) return ICERR_UNSUPPORTED_;
        if (!lp2) return (LRESULT)(sizeof(BITMAPINFOHEADER_) + sizeof in.pal);
        const size_t n = in.ncolors * sizeof(RGBQUAD_);
        if (!tt_mem_writable((void *)lp2, sizeof(BITMAPINFOHEADER_) + n)) return ICERR_BADPARAM_;
        memcpy((BITMAPINFOHEADER_ *)lp2 + 1, in.pal, n);
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_BEGIN_:
        return mrle_driver_proc(id, nullptr, ICM_DECOMPRESS_QUERY_, lp1, lp2);
    case ICM_DECOMPRESS_END_:
        return ICERR_OK_;
    case ICM_DECOMPRESS_: {
        ICDECOMPRESS_ ic{};
        if (!lp1 || !tt_peek_copy(&ic, (const void *)lp1, sizeof ic)) return ICERR_BADPARAM_;
        DibSnap in, out;
        BITMAPINFOHEADER_ *biOut = ic.lpbiOutput;
        if (LRESULT sr = ic_snapshot(ic, in, out)) return sr;
        if (mrle_driver_proc(id, nullptr, ICM_DECOMPRESS_QUERY_, (LPARAM)&in.h, (LPARAM)&out.h) != ICERR_OK_)
            return ICERR_BADFORMAT_;
        if (in.h.biCompression == BI_RGB_) {
            size_t dst_bytes = 0;
            if (!dib_image_bytes(&out.h, &dst_bytes)) return ICERR_BADFORMAT_;
            if (!convert_uncompressed_dib(in, ic.lpInput, out, ic.lpOutput))
                return ICERR_BADFORMAT_;
            if (tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_))) tt_poke(&biOut->biSizeImage, (DWORD)dst_bytes);
            return ICERR_OK_;
        }
        uint32_t iw = 0, ih = 0;
        if (!dib_dims(&in.h, &iw, &ih)) return ICERR_BADFORMAT_;
        DWORD src_len = in.h.biSizeImage;
        if (src_len == 0) return ICERR_BADPARAM_;
        size_t dst_bytes = 0;
        if (!dib_image_bytes(&out.h, &dst_bytes)) return ICERR_BADFORMAT_;
        std::vector<uint8_t> src_snap, dst_snap;
        if (!tt::try_vec_grow(src_snap, src_len) || !tt::try_vec_grow(dst_snap, dst_bytes)) return ICERR_MEMORY_;
        src_snap.resize(src_len);
        dst_snap.resize(dst_bytes);
        if (!tt_probe_peek_copy(src_snap.data(), ic.lpInput, src_len)) return ICERR_BADPARAM_;
        std::vector<uint8_t> idx;
        bool ok = (in.h.biCompression == BI_RLE8_)
                      ? decode_rle8(src_snap.data(), src_len, iw, ih, idx)
                      : decode_rle4(src_snap.data(), src_len, iw, ih, idx);
        if (!ok) return ICERR_ERROR_;
        if (!write_indexed_to_dib(idx.data(), iw, ih, in, &out.h, dst_snap.data()))
            return ICERR_BADFORMAT_;
        if (!tt_probe_poke_copy(ic.lpOutput, dst_snap.data(), dst_bytes)) return ICERR_BADPARAM_;
        if (tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_))) tt_poke(&biOut->biSizeImage, (DWORD)dst_bytes);
        return ICERR_OK_;
    }
    case ICM_COMPRESS_QUERY_: {
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        auto *biOut = (const BITMAPINFOHEADER_ *)lp2;
        uint32_t iw = 0, ih = 0;
        if (!dib_dims(biIn, &iw, &ih)) return ICERR_BADFORMAT_;
        if (biIn->biCompression != BI_RGB_ || biIn->biBitCount != 8) return ICERR_BADFORMAT_;
        if (!biOut) return ICERR_OK_;
        uint32_t ow = 0, oh = 0;
        bool out_td = false;
        if (!dib_dims(biOut, &ow, &oh, &out_td) || out_td) return ICERR_BADFORMAT_;
        if (ow != iw || oh != ih || biOut->biCompression != BI_RLE8_ || biOut->biBitCount != 8)
            return ICERR_BADFORMAT_;
        return ICERR_OK_;
    }
    case ICM_COMPRESS_GET_FORMAT_: {
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        auto *biOut = (BITMAPINFOHEADER_ *)lp2;
        uint32_t iw = 0, ih = 0;
        if (!dib_dims(biIn, &iw, &ih) || biIn->biCompression != BI_RGB_ || biIn->biBitCount != 8)
            return ICERR_BADFORMAT_;
        size_t hdr_sz = dib_header_bytes(biIn);
        uint64_t px = 0, rle_body = 0, rle_eol = 0, max_rle = 0;
        if (!hdr_sz || !tt::checked_mul((uint64_t)iw, (uint64_t)ih, &px) ||
            !tt::checked_mul(px, 2ull, &rle_body) || !tt::checked_mul((uint64_t)ih, 2ull, &rle_eol) ||
            !tt::checked_add(rle_body, rle_eol, &max_rle) || !tt::checked_add(max_rle, 4ull, &max_rle) ||
            max_rle > UINT32_MAX)
            return ICERR_BADFORMAT_;
        if (!biOut) return (LRESULT)hdr_sz;
        if (!tt_mem_readable(biIn, hdr_sz) || !tt_mem_writable(biOut, hdr_sz)) return ICERR_BADPARAM_;
        memmove(biOut, biIn, hdr_sz);
        biOut->biHeight = (LONG)ih;
        biOut->biCompression = BI_RLE8_;
        biOut->biSizeImage = (DWORD)max_rle;
        return ICERR_OK_;
    }
    case ICM_COMPRESS_GET_SIZE_: {
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        uint32_t iw = 0, ih = 0;
        if (!dib_dims(biIn, &iw, &ih)) return 0;
        uint64_t px = 0, rle_body = 0, rle_eol = 0, sz = 0;
        if (!tt::checked_mul((uint64_t)iw, (uint64_t)ih, &px) ||
            !tt::checked_mul(px, 2ull, &rle_body) || !tt::checked_mul((uint64_t)ih, 2ull, &rle_eol) ||
            !tt::checked_add(rle_body, rle_eol, &sz) || !tt::checked_add(sz, 4ull, &sz))
            return 0;
        return (sz > (uint64_t)std::numeric_limits<LRESULT>::max() || sz > UINT32_MAX) ? 0 : (LRESULT)sz;
    }
    case ICM_COMPRESS_BEGIN_:
        return mrle_driver_proc(id, nullptr, ICM_COMPRESS_QUERY_, lp1, lp2);
    case ICM_COMPRESS_END_:
        return ICERR_OK_;
    case ICM_COMPRESS_: {
        if (!lp1 || !tt_mem_readable((const void *)lp1, sizeof(ICCOMPRESS_))) return ICERR_BADPARAM_;
        ICCOMPRESS_ ic = *(const ICCOMPRESS_ *)lp1;
        DibSnap in, out;
        BITMAPINFOHEADER_ *biOut = ic.lpbiOutput;
        if (LRESULT sr = ic_snapshot(ic, in, out)) return sr;
        const ICCOMPRESS_ *icc = &ic;
        if (icc->lpdwFlags && !tt_mem_writable(icc->lpdwFlags, sizeof(DWORD))) return ICERR_BADPARAM_;
        if (icc->lpckid && !tt_mem_writable(icc->lpckid, sizeof(DWORD))) return ICERR_BADPARAM_;
        if (mrle_driver_proc(id, nullptr, ICM_COMPRESS_QUERY_, (LPARAM)icc->lpbiInput, (LPARAM)icc->lpbiOutput) != ICERR_OK_)
            return ICERR_BADFORMAT_;
        size_t in_bytes = 0, in_stride = 0;
        uint32_t iw = 0, ih = 0;
        if (!dib_image_bytes(icc->lpbiInput, &in_bytes, &in_stride, &iw, &ih)) return ICERR_BADFORMAT_;
        uint64_t px = 0, rle_body = 0, rle_eol = 0, max_rle = 0;
        if (!tt::checked_mul((uint64_t)iw, (uint64_t)ih, &px) ||
            !tt::checked_mul(px, 2ull, &rle_body) || !tt::checked_mul((uint64_t)ih, 2ull, &rle_eol) ||
            !tt::checked_add(rle_body, rle_eol, &max_rle) || !tt::checked_add(max_rle, 4ull, &max_rle) ||
            max_rle > UINT32_MAX || max_rle > SIZE_MAX)
            return ICERR_BADFORMAT_;
        if (!icc->lpOutput || !tt_mem_readable(icc->lpInput, in_bytes))
            return ICERR_BADPARAM_;
        uint8_t *tmp = (uint8_t *)malloc((size_t)max_rle);
        if (!tmp) return ICERR_MEMORY_;
        bool in_td = icc->lpbiInput->biHeight < 0;
        size_t written = encode_rle8((const uint8_t *)icc->lpInput, iw, ih, in_stride, in_td, tmp);
        bool ok = tt_poke_copy(icc->lpOutput, tmp, written);
        free(tmp);
        if (!ok) return ICERR_BADPARAM_;
        if (tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_))) tt_poke(&biOut->biSizeImage, (DWORD)written);
        if (icc->lpdwFlags) (void)tt_poke(icc->lpdwFlags, (DWORD)(AVIIF_KEYFRAME_ | 0x00000002u /* AVIIF_TWOCC */));
        if (icc->lpckid) (void)tt_poke(icc->lpckid, mk_fourcc('0', '0', 'd', 'c'));
        return ICERR_OK_;
    }
    default:
        return ICERR_UNSUPPORTED_;
    }
}

static WINAPI LRESULT dib_driver_proc(DWORD_PTR, HANDLE, UINT msg, LPARAM lp1, LPARAM lp2)
{
    switch (msg) {
    case DRV_LOAD_:
    case DRV_ENABLE_:
    case DRV_OPEN_:
    case DRV_CLOSE_:
    case DRV_DISABLE_:
    case DRV_FREE_:
        return 1;
    case ICM_GETINFO_: {
        auto *info = (ICINFO_ *)lp1;
        DWORD cb = (DWORD)lp2;
        if (!info || cb < sizeof(ICINFO_) || !tt_mem_writable(info, sizeof(ICINFO_))) return 0;
        info->dwSize = sizeof(ICINFO_);
        info->fccType = ICTYPE_VIDEO_;
        info->fccHandler = FCC_DIB;
        info->dwFlags = 0;
        info->dwVersion = 0x00010000u;
        info->dwVersionICM = ICVERSION_;
        copy_wstr_n(info->szName, 16, "DIB ");
        copy_wstr_n(info->szDescription, 128, "Full Frames (Uncompressed)");
        copy_wstr_n(info->szDriver, 128, "msvfw32.dll");
        return (LRESULT)sizeof(ICINFO_);
    }
    case ICM_DECOMPRESS_QUERY_:
    case ICM_COMPRESS_QUERY_: {
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        auto *biOut = (const BITMAPINFOHEADER_ *)lp2;
        size_t in_bytes = 0;
        uint32_t iw = 0, ih = 0;
        if (!dib_image_bytes(biIn, &in_bytes, nullptr, &iw, &ih)) return ICERR_BADFORMAT_;
        if (biIn->biCompression != BI_RGB_ && biIn->biCompression != BI_BITFIELDS_) return ICERR_BADFORMAT_;
        if (!dib_bitfields_ok(biIn)) return ICERR_BADFORMAT_;
        if (!biOut) return ICERR_OK_;
        size_t out_bytes = 0;
        uint32_t ow = 0, oh = 0;
        if (!dib_image_bytes(biOut, &out_bytes, nullptr, &ow, &oh)) return ICERR_BADFORMAT_;
        if (ow != iw || oh != ih || biOut->biCompression != BI_RGB_) return ICERR_BADFORMAT_;
        if (biOut->biBitCount != 16 && biOut->biBitCount != 24 && biOut->biBitCount != 32) {
            if (biOut->biBitCount != biIn->biBitCount || biIn->biCompression != BI_RGB_)
                return ICERR_BADFORMAT_;
            if (biOut->biBitCount < 8 && (biIn->biHeight < 0) != (biOut->biHeight < 0))
                return ICERR_BADFORMAT_;
        }
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_GET_FORMAT_:
    case ICM_COMPRESS_GET_FORMAT_: {
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        auto *biOut = (BITMAPINFOHEADER_ *)lp2;
        size_t in_bytes = 0;
        uint32_t iw = 0, ih = 0;
        if (!dib_image_bytes(biIn, &in_bytes, nullptr, &iw, &ih)) return ICERR_BADFORMAT_;
        if (biIn->biCompression != BI_RGB_ && biIn->biCompression != BI_BITFIELDS_) return ICERR_BADFORMAT_;
        if (!dib_bitfields_ok(biIn)) return ICERR_BADFORMAT_;
        if (!biOut) return (LRESULT)sizeof(BITMAPINFOHEADER_);
        if (!tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_))) return ICERR_BADPARAM_;
        WORD out_bpp = (biIn->biBitCount == 32) ? 32 : 24;
        size_t stride = 0;
        if (!dib_stride((int32_t)iw, out_bpp, &stride)) return ICERR_BADFORMAT_;
        uint64_t img_sz = 0;
        if (!tt_dib_bytes(stride, ih, &img_sz, UINT32_MAX) || img_sz == 0) return ICERR_BADFORMAT_;
        memset(biOut, 0, sizeof(BITMAPINFOHEADER_));
        biOut->biSize = sizeof(BITMAPINFOHEADER_);
        biOut->biWidth = (LONG)iw;
        biOut->biHeight = (LONG)ih;
        biOut->biPlanes = 1;
        biOut->biBitCount = out_bpp;
        biOut->biCompression = BI_RGB_;
        biOut->biSizeImage = (DWORD)img_sz;
        return ICERR_OK_;
    }
    case ICM_COMPRESS_GET_SIZE_: {
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        auto *biOut = (const BITMAPINFOHEADER_ *)lp2;
        size_t bytes = 0;
        if (biOut && dib_image_bytes(biOut, &bytes)) return (LRESULT)bytes;
        if (biIn && dib_image_bytes(biIn, &bytes)) return (LRESULT)bytes;
        return 0;
    }
    case ICM_DECOMPRESS_BEGIN_:
    case ICM_COMPRESS_BEGIN_:
        return dib_driver_proc(0, nullptr, msg == ICM_DECOMPRESS_BEGIN_ ? ICM_DECOMPRESS_QUERY_ : ICM_COMPRESS_QUERY_, lp1, lp2);
    case ICM_DECOMPRESS_END_:
    case ICM_COMPRESS_END_:
        return ICERR_OK_;
    case ICM_DECOMPRESS_: {
        if (!lp1 || !tt_mem_readable((const void *)lp1, sizeof(ICDECOMPRESS_))) return ICERR_BADPARAM_;
        ICDECOMPRESS_ ic = *(const ICDECOMPRESS_ *)lp1;
        DibSnap in, out;
        BITMAPINFOHEADER_ *biOut = ic.lpbiOutput;
        if (LRESULT sr = ic_snapshot(ic, in, out)) return sr;
        const ICDECOMPRESS_ *icd = &ic;
        if (!convert_uncompressed_dib(in, icd->lpInput, out, icd->lpOutput))
            return ICERR_BADFORMAT_;
        size_t dst_bytes = 0;
        if (dib_image_bytes(icd->lpbiOutput, &dst_bytes) && tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_)))
            tt_poke(&biOut->biSizeImage, (DWORD)dst_bytes);
        return ICERR_OK_;
    }
    case ICM_COMPRESS_: {
        if (!lp1 || !tt_mem_readable((const void *)lp1, sizeof(ICCOMPRESS_))) return ICERR_BADPARAM_;
        ICCOMPRESS_ ic = *(const ICCOMPRESS_ *)lp1;
        DibSnap in, out;
        BITMAPINFOHEADER_ *biOut = ic.lpbiOutput;
        if (LRESULT sr = ic_snapshot(ic, in, out)) return sr;
        const ICCOMPRESS_ *icc = &ic;
        if (icc->lpdwFlags && !tt_mem_writable(icc->lpdwFlags, sizeof(DWORD))) return ICERR_BADPARAM_;
        if (icc->lpckid && !tt_mem_writable(icc->lpckid, sizeof(DWORD))) return ICERR_BADPARAM_;
        if (!convert_uncompressed_dib(in, icc->lpInput, out, icc->lpOutput))
            return ICERR_BADFORMAT_;
        size_t dst_bytes = 0;
        if (dib_image_bytes(icc->lpbiOutput, &dst_bytes) && tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_)))
            tt_poke(&biOut->biSizeImage, (DWORD)dst_bytes);
        if (icc->lpdwFlags) *icc->lpdwFlags = AVIIF_KEYFRAME_ | 0x00000002u /* AVIIF_TWOCC */;
        if (icc->lpckid) *icc->lpckid = mk_fourcc('0', '0', 'd', 'b');
        return ICERR_OK_;
    }
    default:
        return ICERR_UNSUPPORTED_;
    }
}

/* ---- Raw YUV (I420/IYUV/YV12/YUY2) pure-C++ software decoder ---- */

static inline uint8_t clamp_u8(int v) { return (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v)); }

static inline void yuv_to_bgr(int y, int u, int v, uint8_t &b, uint8_t &g, uint8_t &r)
{
    int c = y - 16;
    int d = u - 128;
    int e = v - 128;
    r = clamp_u8((298 * c + 409 * e + 128) >> 8);
    g = clamp_u8((298 * c - 100 * d - 208 * e + 128) >> 8);
    b = clamp_u8((298 * c + 516 * d + 128) >> 8);
}

struct YuvState {
    DWORD fcc = 0;
};

static bool is_yuv_fourcc(DWORD fcc)
{
    DWORD l = fourcc_lower(fcc);
    return l == FCC_I420 || l == FCC_IYUV || l == FCC_YV12 || l == FCC_YUY2;
}

[[gnu::noinline]] static bool safe_guest_memmove(void *dst, const void *src, size_t n)
{
    if (!n) return true;
    if (!tt_mem_readable(src, n) || !tt_mem_writable(dst, n)) return false;
    if (dst == src) return true;
    uint8_t chunk[1024];
    auto *d = static_cast<uint8_t *>(dst);
    auto *s = static_cast<const uint8_t *>(src);
    uintptr_t da = (uintptr_t)d, sa = (uintptr_t)s;
    if (da > sa && da - sa < n) {
        size_t rem = n;
        while (rem) {
            size_t step = rem < sizeof(chunk) ? rem : sizeof(chunk);
            rem -= step;
            if (!tt_peek_copy(chunk, s + rem, step) || !tt_poke_copy(d + rem, chunk, step))
                return false;
        }
    } else {
        size_t off = 0;
        while (off < n) {
            size_t step = (n - off) < sizeof(chunk) ? (n - off) : sizeof(chunk);
            if (!tt_peek_copy(chunk, s + off, step) || !tt_poke_copy(d + off, chunk, step))
                return false;
            off += step;
        }
    }
    return true;
}

static WINAPI LRESULT yuv_driver_proc(DWORD_PTR id, HANDLE, UINT msg, LPARAM lp1, LPARAM lp2)
{
    auto *st = (YuvState *)id;
    switch (msg) {
    case DRV_LOAD_:
    case DRV_ENABLE_:
    case DRV_DISABLE_:
    case DRV_FREE_:
        return 1;
    case DRV_OPEN_: {
        auto *ico = (const ICOPEN_ *)lp2;
        if (ico && !tt_mem_readable(ico, sizeof(ICOPEN_))) return 0;
        auto *s = new (std::nothrow) YuvState();
        if (!s) return 0;
        s->fcc = ico ? fourcc_lower(ico->fccHandler) : FCC_I420;
        return (LRESULT)(DWORD_PTR)s;
    }
    case DRV_CLOSE_:
        delete st;
        return 1;
    case ICM_GETINFO_: {
        auto *info = (ICINFO_ *)lp1;
        DWORD cb = (DWORD)lp2;
        if (!info || cb < sizeof(ICINFO_) || !tt_mem_writable(info, sizeof(ICINFO_))) return 0;
        DWORD fcc = st ? st->fcc : FCC_I420;
        DWORD out_fcc = (fcc == FCC_IYUV || fcc == FCC_I420) ? mk_fourcc('I', 'Y', 'U', 'V') : fcc;
        info->dwSize = sizeof(ICINFO_);
        info->fccType = ICTYPE_VIDEO_;
        info->fccHandler = out_fcc;
        info->dwFlags = 0;
        info->dwVersion = (fcc == FCC_IYUV || fcc == FCC_I420) ? 0u : 0x00010000u;
        info->dwVersionICM = ICVERSION_;
        char name[5] = { (char)(out_fcc & 0xFF), (char)((out_fcc >> 8) & 0xFF), (char)((out_fcc >> 16) & 0xFF), (char)((out_fcc >> 24) & 0xFF), 0 };
        copy_wstr_n(info->szName, 16, name);
        copy_wstr_n(info->szDescription, 128, "Microsoft YUV Video Decoder");
        copy_wstr_n(info->szDriver, 128, "msvfw32.dll");
        return (LRESULT)sizeof(ICINFO_);
    }
    case ICM_DECOMPRESS_QUERY_: {
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        auto *biOut = (const BITMAPINFOHEADER_ *)lp2;
        uint32_t iw = 0, ih = 0;
        if (!dib_dims(biIn, &iw, &ih) || !is_yuv_fourcc(biIn->biCompression)) return ICERR_BADFORMAT_;
        if (st && st->fcc && fourcc_lower(biIn->biCompression) != st->fcc) return ICERR_BADFORMAT_;
        if ((iw & 1u) != 0) return ICERR_BADFORMAT_;
        DWORD l = fourcc_lower(biIn->biCompression);
        if (l != FCC_YUY2 && (ih & 1u) != 0) return ICERR_BADFORMAT_;
        if (!biOut) return ICERR_OK_;
        uint32_t ow = 0, oh = 0;
        bool out_td = false;
        if (!dib_dims(biOut, &ow, &oh, &out_td)) return ICERR_BADFORMAT_;
        if (ow != iw || oh != ih || biOut->biCompression != BI_RGB_) return ICERR_BADFORMAT_;
        if (l == FCC_IYUV || l == FCC_I420) {
            if (out_td) return ICERR_BADFORMAT_;
            if (biOut->biBitCount != 8 && biOut->biBitCount != 16 && biOut->biBitCount != 24) return ICERR_BADFORMAT_;
        } else {
            if (biOut->biBitCount != 24 && biOut->biBitCount != 32) return ICERR_BADFORMAT_;
        }
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_GET_FORMAT_: {
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        auto *biOut = (BITMAPINFOHEADER_ *)lp2;
        uint32_t iw = 0, ih = 0;
        if (!dib_dims(biIn, &iw, &ih) || !is_yuv_fourcc(biIn->biCompression)) return ICERR_BADFORMAT_;
        if (st && st->fcc && fourcc_lower(biIn->biCompression) != st->fcc) return ICERR_BADFORMAT_;
        if ((iw & 1u) != 0) return ICERR_BADFORMAT_;
        if (fourcc_lower(biIn->biCompression) != FCC_YUY2 && (ih & 1u) != 0) return ICERR_BADFORMAT_;
        if (!biOut) return (LRESULT)sizeof(BITMAPINFOHEADER_);
        if (!tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_))) return ICERR_BADPARAM_;
        size_t stride = 0;
        uint64_t img_sz = 0;
        if (!dib_stride((int32_t)iw, 24, &stride) || !tt_dib_bytes(stride, ih, &img_sz, UINT32_MAX) || img_sz == 0)
            return ICERR_BADFORMAT_;
        memset(biOut, 0, sizeof(BITMAPINFOHEADER_));
        biOut->biSize = sizeof(BITMAPINFOHEADER_);
        biOut->biWidth = (LONG)iw;
        biOut->biHeight = (LONG)ih;
        biOut->biPlanes = 1;
        biOut->biBitCount = 24;
        biOut->biCompression = BI_RGB_;
        biOut->biSizeImage = (DWORD)img_sz;
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_BEGIN_:
        return yuv_driver_proc(id, nullptr, ICM_DECOMPRESS_QUERY_, lp1, lp2);
    case ICM_DECOMPRESS_END_:
        return ICERR_OK_;
    case ICM_DECOMPRESS_: {
        if (!lp1 || !tt_mem_readable((const void *)lp1, sizeof(ICDECOMPRESS_))) return ICERR_BADPARAM_;
        ICDECOMPRESS_ ic = *(const ICDECOMPRESS_ *)lp1;
        DibSnap in, out;
        BITMAPINFOHEADER_ *biOut = ic.lpbiOutput;
        if (LRESULT sr = ic_snapshot(ic, in, out)) return sr;
        const ICDECOMPRESS_ *icd = &ic;
        if (yuv_driver_proc(id, nullptr, ICM_DECOMPRESS_QUERY_, (LPARAM)icd->lpbiInput, (LPARAM)icd->lpbiOutput) != ICERR_OK_)
            return ICERR_BADFORMAT_;
        WORD out_bpp = icd->lpbiOutput->biBitCount;
        if (out_bpp != 8 && out_bpp != 16 && out_bpp != 24 && out_bpp != 32)
            return ICERR_BADFORMAT_;
        uint32_t w = 0, h = 0;
        if (!dib_dims(icd->lpbiInput, &w, &h)) return ICERR_BADFORMAT_;
        size_t dst_stride = 0, dst_bytes = 0;
        if (!dib_image_bytes(icd->lpbiOutput, &dst_bytes, &dst_stride)) return ICERR_BADFORMAT_;
        bool dst_td = icd->lpbiOutput->biHeight < 0;
        DWORD fcc = fourcc_lower(icd->lpbiInput->biCompression);
        uint64_t npx = 0, need = 0;
        if (!tt::checked_mul((uint64_t)w, (uint64_t)h, &npx)) return ICERR_BADFORMAT_;
        if (fcc == FCC_YUY2) {
            if (!tt::checked_mul(npx, 2ull, &need)) return ICERR_BADFORMAT_;
        } else {
            if (!tt::checked_mul(npx, 3ull, &need)) return ICERR_BADFORMAT_;
            need /= 2ull;
        }
        if (need == 0 || need > SIZE_MAX) return ICERR_BADFORMAT_;
        if (icd->lpbiInput->biSizeImage != 0 && (uint64_t)icd->lpbiInput->biSizeImage < need)
            return ICERR_BADPARAM_;
        if (!tt_mem_readable(icd->lpInput, (size_t)need) || !tt_mem_writable(icd->lpOutput, dst_bytes))
            return ICERR_BADPARAM_;

        const uint8_t *src = (const uint8_t *)icd->lpInput;
        uint8_t *dst = (uint8_t *)icd->lpOutput;
        const uint8_t *pal = nullptr;
        uint32_t pal_n = 0;
        if (out_bpp == 8 && out.h.biClrUsed > 0 && out.h.biClrUsed <= 256) { pal = (const uint8_t *)out.pal; pal_n = out.ncolors; }
        auto write_px = [&](uint8_t *drow, uint32_t x, uint8_t yv, uint8_t b, uint8_t g, uint8_t r) {
            if (out_bpp == 32) {
                drow[(size_t)x * 4u + 0] = b;
                drow[(size_t)x * 4u + 1] = g;
                drow[(size_t)x * 4u + 2] = r;
                drow[(size_t)x * 4u + 3] = 0;
            } else if (out_bpp == 24) {
                drow[(size_t)x * 3u + 0] = b;
                drow[(size_t)x * 3u + 1] = g;
                drow[(size_t)x * 3u + 2] = r;
            } else if (out_bpp == 16) {
                uint16_t v = (uint16_t)((((uint16_t)(r >> 3)) << 10) | (((uint16_t)(g >> 3)) << 5) | (uint16_t)(b >> 3));
                drow[(size_t)x * 2u + 0] = (uint8_t)(v & 0xFFu);
                drow[(size_t)x * 2u + 1] = (uint8_t)(v >> 8);
            } else if (pal && pal_n) {
                uint32_t best = 0, best_d = 0xFFFFFFFFu;
                for (uint32_t i = 0; i < pal_n; i++) {
                    int db = (int)b - (int)pal[i * 4u + 0];
                    int dg = (int)g - (int)pal[i * 4u + 1];
                    int dr = (int)r - (int)pal[i * 4u + 2];
                    uint32_t d = (uint32_t)(db * db + dg * dg + dr * dr);
                    if (d < best_d) { best_d = d; best = i; if (!d) break; }
                }
                drow[x] = (uint8_t)best;
            } else {
                drow[x] = yv;
            }
        };

        if (fcc == FCC_YUY2) {
            for (uint32_t y = 0; y < h; y++) {
                uint32_t dy = dst_td ? y : (h - 1u - y);
                const uint8_t *srow = src + (size_t)y * w * 2u;
                uint8_t *drow = dst + (size_t)dy * dst_stride;
                for (uint32_t x = 0; x < w; x += 2) {
                    int y0 = srow[(size_t)x * 2u + 0];
                    int u  = srow[(size_t)x * 2u + 1];
                    int y1 = srow[(size_t)x * 2u + 2];
                    int v  = srow[(size_t)x * 2u + 3];
                    uint8_t b0, g0, r0, b1, g1, r1;
                    yuv_to_bgr(y0, u, v, b0, g0, r0);
                    yuv_to_bgr(y1, u, v, b1, g1, r1);
                    write_px(drow, x, (uint8_t)y0, b0, g0, r0);
                    write_px(drow, x + 1u, (uint8_t)y1, b1, g1, r1);
                }
            }
        } else {
            const uint8_t *yplane = src;
            const uint8_t *p1 = src + (size_t)w * h;
            const uint8_t *p2 = p1 + (size_t)(w / 2u) * (h / 2u);
            const uint8_t *uplane = (fcc == FCC_YV12) ? p2 : p1;
            const uint8_t *vplane = (fcc == FCC_YV12) ? p1 : p2;
            uint32_t cw = w / 2u;
            for (uint32_t y = 0; y < h; y++) {
                uint32_t dy = dst_td ? y : (h - 1u - y);
                uint8_t *drow = dst + (size_t)dy * dst_stride;
                const uint8_t *yrow = yplane + (size_t)y * w;
                const uint8_t *urow = uplane + (size_t)(y / 2u) * cw;
                const uint8_t *vrow = vplane + (size_t)(y / 2u) * cw;
                for (uint32_t x = 0; x < w; x++) {
                    uint8_t b, g, r;
                    yuv_to_bgr(yrow[x], urow[x >> 1], vrow[x >> 1], b, g, r);
                    write_px(drow, x, yrow[x], b, g, r);
                }
            }
        }
        if (tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_))) tt_poke(&biOut->biSizeImage, (DWORD)dst_bytes);
        return ICERR_OK_;
    }
    case ICM_COMPRESS_QUERY_: {
        DWORD fcc = (st && st->fcc) ? st->fcc : FCC_I420;
        if (fcc != FCC_IYUV && fcc != FCC_I420) return ICERR_BADFORMAT_;
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        auto *biOut = (const BITMAPINFOHEADER_ *)lp2;
        uint32_t iw = 0, ih = 0;
        if (!dib_dims(biIn, &iw, &ih)) return ICERR_BADFORMAT_;
        DWORD il = fourcc_lower(biIn->biCompression);
        bool in_rgb = (biIn->biCompression == BI_RGB_ && biIn->biBitCount == 24);
        bool in_yuv = ((il == FCC_IYUV || il == FCC_I420) && biIn->biBitCount == 12);
        if (!in_rgb && !in_yuv) return ICERR_BADFORMAT_;
        if ((iw & 1u) != 0 || (ih & 1u) != 0) return ICERR_BADFORMAT_;
        if (!biOut) return ICERR_OK_;
        uint32_t ow = 0, oh = 0;
        if (!dib_dims(biOut, &ow, &oh)) return ICERR_BADFORMAT_;
        DWORD ol = fourcc_lower(biOut->biCompression);
        if (ow != iw || oh != ih || (ol != FCC_IYUV && ol != FCC_I420)) return ICERR_BADFORMAT_;
        return ICERR_OK_;
    }
    case ICM_COMPRESS_GET_SIZE_: {
        if (yuv_driver_proc(id, nullptr, ICM_COMPRESS_QUERY_, lp1, 0) != ICERR_OK_) return 0;
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        uint32_t iw = 0, ih = 0;
        if (!dib_dims(biIn, &iw, &ih)) return 0;
        uint64_t npx = 0, sz = 0;
        if (!tt::checked_mul((uint64_t)iw, (uint64_t)ih, &npx) || !tt::checked_mul(npx, 3ull, &sz)) return 0;
        return (sz > 0 && sz <= (uint64_t)std::numeric_limits<LRESULT>::max() && sz <= UINT32_MAX) ? (LRESULT)sz : 0;
    }
    case ICM_COMPRESS_GET_FORMAT_: {
        if (yuv_driver_proc(id, nullptr, ICM_COMPRESS_QUERY_, lp1, 0) != ICERR_OK_) return ICERR_BADFORMAT_;
        auto *biIn = (const BITMAPINFOHEADER_ *)lp1;
        auto *biOut = (BITMAPINFOHEADER_ *)lp2;
        if (!biOut) return (LRESULT)sizeof(BITMAPINFOHEADER_);
        if (!tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_))) return ICERR_BADPARAM_;
        uint32_t iw = 0, ih = 0;
        if (!dib_dims(biIn, &iw, &ih)) return ICERR_BADFORMAT_;
        uint64_t npx = 0, sz = 0;
        if (!tt::checked_mul((uint64_t)iw, (uint64_t)ih, &npx) || !tt::checked_mul(npx, 3ull, &sz) ||
            sz == 0 || sz > UINT32_MAX) return ICERR_BADFORMAT_;
        memset(biOut, 0, sizeof(BITMAPINFOHEADER_));
        biOut->biSize = sizeof(BITMAPINFOHEADER_);
        biOut->biWidth = (LONG)iw;
        biOut->biHeight = (LONG)ih;
        biOut->biPlanes = 1;
        biOut->biBitCount = 24;
        biOut->biCompression = mk_fourcc('I', 'Y', 'U', 'V');
        biOut->biSizeImage = (DWORD)sz;
        return ICERR_OK_;
    }
    case ICM_COMPRESS_BEGIN_:
        return yuv_driver_proc(id, nullptr, ICM_COMPRESS_QUERY_, lp1, lp2);
    case ICM_COMPRESS_END_:
        return ICERR_OK_;
    case ICM_COMPRESS_: {
        ICCOMPRESS_ ic{};
        if (!lp1 || !tt_peek_copy(&ic, (const void *)lp1, sizeof(ic))) return ICERR_BADPARAM_;
        DibSnap in, out;
        BITMAPINFOHEADER_ *biOut = ic.lpbiOutput;
        if (ic.lpbiInput && biOut && (!tt_mem_readable(ic.lpbiInput, sizeof(BITMAPINFOHEADER_)) || !tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_))))
            return ICERR_BADPARAM_;
        if (LRESULT sr = ic_snapshot(ic, in, out)) return sr;
        const ICCOMPRESS_ *icc = &ic;
        if (icc->lpdwFlags && !tt_mem_writable(icc->lpdwFlags, sizeof(DWORD))) return ICERR_BADPARAM_;
        if (yuv_driver_proc(id, nullptr, ICM_COMPRESS_QUERY_, (LPARAM)icc->lpbiInput, (LPARAM)icc->lpbiOutput) != ICERR_OK_)
            return ICERR_BADFORMAT_;
        uint32_t w = 0, h = 0;
        bool in_td = false;
        if (!dib_dims(icc->lpbiInput, &w, &h, &in_td)) return ICERR_BADFORMAT_;
        uint64_t npx = 0, out_bytes = 0;
        if (!tt::checked_mul((uint64_t)w, (uint64_t)h, &npx) || !tt::checked_mul(npx, 3ull, &out_bytes))
            return ICERR_BADFORMAT_;
        out_bytes /= 2ull;
        if (out_bytes == 0 || out_bytes > SIZE_MAX || out_bytes > UINT32_MAX) return ICERR_BADFORMAT_;
        DWORD il = fourcc_lower(icc->lpbiInput->biCompression);
        if (il == FCC_IYUV || il == FCC_I420) {
            if (icc->lpbiInput->biSizeImage != 0 && (uint64_t)icc->lpbiInput->biSizeImage < out_bytes)
                return ICERR_BADPARAM_;
            if (!safe_guest_memmove(icc->lpOutput, icc->lpInput, (size_t)out_bytes))
                return ICERR_BADPARAM_;
            DWORD kf = AVIIF_KEYFRAME_;
            if (icc->lpdwFlags && !tt_poke_copy(icc->lpdwFlags, &kf, sizeof(kf)))
                return ICERR_BADPARAM_;
            DWORD sz_out = (DWORD)out_bytes;
            if (!tt_poke_copy(&biOut->biSizeImage, &sz_out, sizeof(sz_out)))
                return ICERR_BADPARAM_;
            return ICERR_OK_;
        }
        size_t src_stride = 0, src_bytes = 0;
        if (!dib_image_bytes(icc->lpbiInput, &src_bytes, &src_stride)) return ICERR_BADFORMAT_;
        if (!tt_mem_readable(icc->lpInput, src_bytes) || !tt_mem_writable(icc->lpOutput, (size_t)out_bytes))
            return ICERR_BADPARAM_;
        const uint8_t *src = (const uint8_t *)icc->lpInput;
        uint8_t *dst = (uint8_t *)icc->lpOutput;
        uint8_t *yplane = dst;
        uint8_t *uplane = dst + (size_t)w * h;
        uint8_t *vplane = uplane + (size_t)(w / 2u) * (h / 2u);
        uint32_t cw = w / 2u;
        for (uint32_t y = 0; y < h; y++) {
            uint32_t sy = in_td ? y : (h - 1u - y);
            const uint8_t *srow = src + (size_t)sy * src_stride;
            uint8_t *yrow = yplane + (size_t)y * w;
            for (uint32_t x = 0; x < w; x++) {
                int b = srow[(size_t)x * 3u + 0];
                int g = srow[(size_t)x * 3u + 1];
                int r = srow[(size_t)x * 3u + 2];
                yrow[x] = clamp_u8(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
            }
        }
        for (uint32_t by = 0; by < h / 2u; by++) {
            uint32_t y0 = by * 2u, y1 = y0 + 1u;
            uint32_t sy0 = in_td ? y0 : (h - 1u - y0);
            uint32_t sy1 = in_td ? y1 : (h - 1u - y1);
            const uint8_t *r0 = src + (size_t)sy0 * src_stride;
            const uint8_t *r1 = src + (size_t)sy1 * src_stride;
            uint8_t *urow = uplane + (size_t)by * cw;
            uint8_t *vrow = vplane + (size_t)by * cw;
            for (uint32_t bx = 0; bx < cw; bx++) {
                size_t x0 = (size_t)(bx * 2u) * 3u, x1 = x0 + 3u;
                int b = (r0[x0 + 0] + r0[x1 + 0] + r1[x0 + 0] + r1[x1 + 0] + 2) >> 2;
                int g = (r0[x0 + 1] + r0[x1 + 1] + r1[x0 + 1] + r1[x1 + 1] + 2) >> 2;
                int r = (r0[x0 + 2] + r0[x1 + 2] + r1[x0 + 2] + r1[x1 + 2] + 2) >> 2;
                urow[bx] = clamp_u8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
                vrow[bx] = clamp_u8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
            }
        }
        if (icc->lpdwFlags) *icc->lpdwFlags = AVIIF_KEYFRAME_;
        biOut->biSizeImage = (DWORD)out_bytes;
        return ICERR_OK_;
    }
    default:
        return ICERR_UNSUPPORTED_;
    }
}

/* ---- Optional FFmpeg-backed AVI codec driver (degrades cleanly when FFmpeg absent) ---- */

#ifdef TT_HAVE_FFMPEG
struct FfmpegCodecDesc {
    DWORD      fcc;
    AVCodecID  codec_id;
    const char *name;
    const char *desc;
};

static const FfmpegCodecDesc k_ffmpeg_codecs[] = {
    { mk_fourcc('c', 'v', 'i', 'd'), AV_CODEC_ID_CINEPAK,  "CVID", "Cinepak Codec (FFmpeg)" },
    { mk_fourcc('m', 's', 'v', 'c'), AV_CODEC_ID_MSVIDEO1, "MSVC", "Microsoft Video 1 (FFmpeg)" },
    { mk_fourcc('c', 'r', 'a', 'm'), AV_CODEC_ID_MSVIDEO1, "CRAM", "Microsoft Video 1 (FFmpeg)" },
    { mk_fourcc('w', 'h', 'a', 'm'), AV_CODEC_ID_MSVIDEO1, "WHAM", "Microsoft Video 1 (FFmpeg)" },
    { mk_fourcc('m', 'j', 'p', 'g'), AV_CODEC_ID_MJPEG,    "MJPG", "Motion JPEG (FFmpeg)" },
    { mk_fourcc('x', 'v', 'i', 'd'), AV_CODEC_ID_MPEG4,    "XVID", "MPEG-4 / Xvid (FFmpeg)" },
    { mk_fourcc('d', 'i', 'v', 'x'), AV_CODEC_ID_MPEG4,    "DIVX", "MPEG-4 / DivX (FFmpeg)" },
    { mk_fourcc('d', 'x', '5', '0'), AV_CODEC_ID_MPEG4,    "DX50", "MPEG-4 / DivX 5 (FFmpeg)" },
    { mk_fourcc('m', 'p', '4', 'v'), AV_CODEC_ID_MPEG4,    "MP4V", "MPEG-4 Video (FFmpeg)" },
    { mk_fourcc('f', 'm', 'p', '4'), AV_CODEC_ID_MPEG4,    "FMP4", "MPEG-4 Video (FFmpeg)" },
    { mk_fourcc('h', '2', '6', '4'), AV_CODEC_ID_H264,     "H264", "H.264 / AVC (FFmpeg)" },
    { mk_fourcc('a', 'v', 'c', '1'), AV_CODEC_ID_H264,     "AVC1", "H.264 / AVC (FFmpeg)" },
    { mk_fourcc('x', '2', '6', '4'), AV_CODEC_ID_H264,     "X264", "H.264 / AVC (FFmpeg)" },
    { mk_fourcc('i', 'v', '3', '1'), AV_CODEC_ID_INDEO3,   "IV31", "Indeo 3 (FFmpeg)" },
    { mk_fourcc('i', 'v', '3', '2'), AV_CODEC_ID_INDEO3,   "IV32", "Indeo 3 (FFmpeg)" },
    { mk_fourcc('i', 'v', '4', '1'), AV_CODEC_ID_INDEO4,   "IV41", "Indeo 4 (FFmpeg)" },
    { mk_fourcc('i', 'v', '5', '0'), AV_CODEC_ID_INDEO5,   "IV50", "Indeo 5 (FFmpeg)" },
};

static const FfmpegCodecDesc *find_ffmpeg_desc(DWORD fcc)
{
    DWORD l = fourcc_lower(fcc);
    for (const auto &c : k_ffmpeg_codecs) {
        if (c.fcc == l) return &c;
    }
    return nullptr;
}

/* The picture of one call and what turns it into the program's format. The call takes it out of the state while it writes the
 * program's memory, which can raise an exception: no lock is held there. */
struct FfmpegPic {
    AVFrame    *frame = av.av_frame_alloc();
    SwsContext *sws = nullptr;
    int         w = 0, h = 0, dst_w = 0, dst_h = 0, src_fmt = -1, dst_fmt = -1;
    ~FfmpegPic() { if (sws) av.sws_freeContext(sws); if (frame) av.av_frame_free(&frame); }
};
struct FfmpegState {
    pthread_mutex_t             mtx = PTHREAD_MUTEX_INITIALIZER;   /* ctx, pic; not held while the program's memory is used */
    const FfmpegCodecDesc *desc = nullptr;
    AVCodecContext        *ctx = nullptr;
    FfmpegPic             *pic = nullptr;   /* kept for the next call */

    void reset_decoder()
    {
        delete pic; pic = nullptr;
        if (ctx) { av.avcodec_free_context(&ctx); ctx = nullptr; }
    }
    ~FfmpegState() { reset_decoder(); pthread_mutex_destroy(&mtx); }
};
/* the program's input header, read once, with the decoder's data behind it */
struct FfmpegIn {
    BITMAPINFOHEADER_ h;   /* (biSize: this struct's part, not the program's) */
    uint8_t *extra = nullptr;
    uint32_t extra_n = 0;
    RGBQUAD_ pal[256];
    uint32_t ncolors = 0;
    LRESULT read(const BITMAPINFOHEADER_ *bi, tt::CallRefs &refs)
    {
        if (!bi || !tt_mem_readable(bi, sizeof h)) return ICERR_BADFORMAT_;
        memcpy(&h, bi, sizeof h);
        const DWORD size = h.biSize;
        if (size < sizeof h) return ICERR_BADFORMAT_;
        h.biSize = sizeof h;
        if (size > sizeof h && !tt_mem_readable(bi, size)) return ICERR_BADFORMAT_;
        ncolors = dib_colors(h, (const uint8_t *)bi + size, pal);
        if (size == sizeof h) return ICERR_OK_;
        extra_n = size - (uint32_t)sizeof h;
        if (!tt::can_alloc_hw(extra_n) || !(extra = (uint8_t *)malloc(extra_n))) return ICERR_MEMORY_;
        refs.hold(extra, free);
        if (!tt_peek_copy(extra, bi + 1, extra_n)) return ICERR_BADFORMAT_;
        return ICERR_OK_;
    }
};

static bool ffmpeg_fcc_matches(const FfmpegCodecDesc *d, DWORD comp)
{
    if (d->codec_id == AV_CODEC_ID_CINEPAK) return comp == mk_fourcc('c', 'v', 'i', 'd');
    if (d->codec_id == AV_CODEC_ID_MSVIDEO1)
        return comp == mk_fourcc('M', 'S', 'V', 'C') || comp == mk_fourcc('C', 'R', 'A', 'M') || comp == mk_fourcc('W', 'H', 'A', 'M');
    return fourcc_lower(comp) == d->fcc;
}

static LRESULT ffmpeg_query_ok(const FfmpegState *st, const BITMAPINFOHEADER_ *biIn, const BITMAPINFOHEADER_ *biOut)
{
    if (!st || !st->desc) return ICERR_BADHANDLE_;
    uint32_t iw = 0, ih = 0;
    if (!dib_dims(biIn, &iw, &ih)) return ICERR_BADFORMAT_;
    if (!ffmpeg_fcc_matches(st->desc, biIn->biCompression)) return ICERR_BADFORMAT_;
    /* Cinepak bitstream frame/strip headers encode dimensions as 16-bit unsigned integers. */
    if (st->desc->codec_id == AV_CODEC_ID_CINEPAK && (iw > 65535u || ih > 65535u))
        return ICERR_BADFORMAT_;
    if (st->desc->codec_id == AV_CODEC_ID_MSVIDEO1 && biIn->biBitCount != 8 && biIn->biBitCount != 16)
        return ICERR_BADFORMAT_;
    if (!biOut) {
        /* Decompressed DIB must fit in 32-bit BITMAPINFOHEADER::biSizeImage at codec's narrowest output depth. */
        const uint16_t min_bpp = (st->desc->codec_id == AV_CODEC_ID_CINEPAK || st->desc->codec_id == AV_CODEC_ID_MSVIDEO1) ? 8u : 16u;
        size_t min_stride = 0;
        uint64_t min_bytes = 0;
        if (!dib_stride((int32_t)iw, min_bpp, &min_stride) || !tt_dib_bytes(min_stride, ih, &min_bytes, UINT32_MAX) || min_bytes == 0)
            return ICERR_BADFORMAT_;
        return ICERR_OK_;
    }
    uint32_t ow = 0, oh = 0;
    size_t out_bytes = 0;
    if (!dib_image_bytes(biOut, &out_bytes, nullptr, &ow, &oh)) return ICERR_BADFORMAT_;
    if (ow != iw || oh != ih || biOut->biCompression != BI_RGB_) return ICERR_BADFORMAT_;
    if (biOut->biBitCount == 8 && (st->desc->codec_id == AV_CODEC_ID_CINEPAK || st->desc->codec_id == AV_CODEC_ID_MSVIDEO1))
        return ICERR_OK_;
    if (biOut->biBitCount != 16 && biOut->biBitCount != 24 && biOut->biBitCount != 32) return ICERR_BADFORMAT_;
    return ICERR_OK_;
}

static LRESULT ffmpeg_begin_locked(FfmpegState *st, const FfmpegIn &in)
{
    uint32_t iw = 0, ih = 0;
    if (!dib_dims(&in.h, &iw, &ih)) return ICERR_BADFORMAT_;
    st->reset_decoder();
    const AVCodec *codec = av.avcodec_find_decoder(st->desc->codec_id);
    if (!codec) return ICERR_UNSUPPORTED_;
    st->ctx = av.avcodec_alloc_context3(codec);
    if (!st->ctx) return ICERR_MEMORY_;
    st->ctx->width = (int)iw;
    st->ctx->height = (int)ih;
    st->ctx->bits_per_coded_sample = in.h.biBitCount;
    if (in.extra_n) {
        st->ctx->extradata = (uint8_t *)av.av_mallocz(in.extra_n + AV_INPUT_BUFFER_PADDING_SIZE);
        if (!st->ctx->extradata) { st->reset_decoder(); return ICERR_MEMORY_; }
        memcpy(st->ctx->extradata, in.extra, in.extra_n);
        st->ctx->extradata_size = (int)in.extra_n;
    }
    if (av.avcodec_open2(st->ctx, codec, nullptr) < 0) {
        st->reset_decoder();
        return ICERR_ERROR_;
    }
    return ICERR_OK_;
}

/* ICM_DECOMPRESS. The program's memory is read before st->mtx is taken and written after it is given back. */
static LRESULT ffmpeg_decompress(FfmpegState *st, const ICDECOMPRESS_ &ic)
{
    if (!ic.lpbiInput || !ic.lpInput || !ic.lpbiOutput || !ic.lpOutput) return ICERR_BADPARAM_;
    tt::CallRefs refs;   /* freed also when an access violation ends the call */
    DibSnap out;
    FfmpegIn in;
    if (!dib_snapshot(ic.lpbiOutput, out)) return ICERR_BADFORMAT_;
    if (LRESULT r = in.read(ic.lpbiInput, refs)) return r;
    /* Always validate input and output formats (even when ctx already exists) */
    if (LRESULT r = ffmpeg_query_ok(st, &in.h, &out.h)) return r;
    const DWORD src_len = in.h.biSizeImage;
    if (src_len == 0 || src_len > (DWORD)INT_MAX || !tt_mem_readable(ic.lpInput, src_len)) return ICERR_BADPARAM_;
    size_t dst_stride = 0, dst_bytes = 0;
    uint32_t dw = 0, dh = 0;
    if (!dib_image_bytes(&out.h, &dst_bytes, &dst_stride, &dw, &dh)) return ICERR_BADFORMAT_;
    if (!tt_mem_writable(ic.lpOutput, dst_bytes)) return ICERR_BADPARAM_;
    AVPacket *pkt = av.av_packet_alloc();
    if (!pkt) return ICERR_MEMORY_;
    refs.hold(pkt, [](void *p) { AVPacket *k = (AVPacket *)p; av.av_packet_free(&k); });
    if (av.av_new_packet(pkt, (int)src_len) < 0) return ICERR_MEMORY_;
    memcpy(pkt->data, ic.lpInput, src_len);
    if (in.ncolors && !tt_av_packet_palette(av, pkt, in.pal, in.ncolors)) return ICERR_MEMORY_;

    FfmpegPic *pic;
    {
        tt::SysvScopedLock l(st->mtx);
        if (!st->ctx)
            if (LRESULT r = ffmpeg_begin_locked(st, in)) return r;
        if (!st->pic) st->pic = new (std::nothrow) FfmpegPic;
        if (!st->pic) return ICERR_MEMORY_;
        if (!st->pic->frame) { delete st->pic; st->pic = nullptr; return ICERR_MEMORY_; }
        if (av.avcodec_send_packet(st->ctx, pkt) < 0) return ICERR_ERROR_;
        av.av_frame_unref(st->pic->frame);
        if (av.avcodec_receive_frame(st->ctx, st->pic->frame) < 0 || st->pic->frame->width <= 0 || st->pic->frame->height <= 0) return ICERR_DONTDRAW_;
        pic = st->pic; st->pic = nullptr;
    }
    refs.hold(pic, [](void *p) { delete (FfmpegPic *)p; });
    const AVFrame *f = pic->frame;
    const bool dst_td = out.h.biHeight < 0;
    uint8_t *const dst = (uint8_t *)ic.lpOutput;
    if (out.h.biBitCount == 8 && f->format == AV_PIX_FMT_PAL8 && f->width == (int)dw && f->height == (int)dh && f->data[0]) {
        for (uint32_t y = 0; y < dh; y++) {
            uint8_t *dst_row = dst + (size_t)(dst_td ? y : (dh - 1u - y)) * dst_stride;
            memcpy(dst_row, f->data[0] + (ptrdiff_t)y * f->linesize[0], dw);
            if (dst_stride > dw) memset(dst_row + dw, 0, dst_stride - dw);
        }
    } else {
        const AVPixelFormat fmt = out.h.biBitCount == 32 ? AV_PIX_FMT_BGRA : out.h.biBitCount == 24 ? AV_PIX_FMT_BGR24
                                : out.h.biBitCount == 8 ? AV_PIX_FMT_RGB8 : AV_PIX_FMT_RGB555LE;
        if (!pic->sws || pic->w != f->width || pic->h != f->height || pic->dst_w != (int)dw || pic->dst_h != (int)dh ||
            pic->src_fmt != f->format || pic->dst_fmt != (int)fmt) {
            if (pic->sws) av.sws_freeContext(pic->sws);
            pic->sws = av.sws_getContext(f->width, f->height, (AVPixelFormat)f->format, (int)dw, (int)dh, fmt, SWS_BILINEAR, nullptr, nullptr, nullptr);
            if (!pic->sws) return out.h.biBitCount == 8 ? ICERR_UNSUPPORTED_ : ICERR_ERROR_;
            pic->w = f->width; pic->h = f->height; pic->dst_w = (int)dw; pic->dst_h = (int)dh; pic->src_fmt = f->format; pic->dst_fmt = (int)fmt;
        }
        uint8_t *dst_ptrs[4] = { dst_td ? dst : dst + (size_t)(dh - 1u) * dst_stride };
        int dst_lines[4] = { dst_td ? (int)dst_stride : -(int)dst_stride };
        av.sws_scale(pic->sws, f->data, f->linesize, 0, f->height, dst_ptrs, dst_lines);
    }
    {
        tt::SysvScopedLock l(st->mtx);
        if (!st->pic) { st->pic = pic; refs.give(pic); }
    }
    /* a header that cannot be written is only the program's description of the picture (bug: it ended the process) */
    if (ic.lpbiOutput->biSizeImage != (DWORD)dst_bytes && tt_mem_writable(ic.lpbiOutput, sizeof(BITMAPINFOHEADER_))) ic.lpbiOutput->biSizeImage = (DWORD)dst_bytes;
    return ICERR_OK_;
}
static WINAPI LRESULT ffmpeg_driver_proc(DWORD_PTR id, HANDLE, UINT msg, LPARAM lp1, LPARAM lp2)
{
    auto *st = (FfmpegState *)id;
    switch (msg) {
    case DRV_LOAD_:
    case DRV_ENABLE_:
    case DRV_DISABLE_:
    case DRV_FREE_:
        return 1;
    case DRV_OPEN_: {
        if (!tt_av_load()) return 0;
        auto *ico = (const ICOPEN_ *)lp2;
        if (!ico || !tt_mem_readable(ico, sizeof(ICOPEN_))) return 0;
        if (ico->dwFlags == ICMODE_COMPRESS_ || ico->dwFlags == ICMODE_FASTCOMPRESS_) return 0;
        const FfmpegCodecDesc *d = find_ffmpeg_desc(ico->fccHandler);
        if (!d || !av.avcodec_find_decoder(d->codec_id)) return 0;
        auto *s = new (std::nothrow) FfmpegState();
        if (!s) return 0;
        s->desc = d;
        return (LRESULT)(DWORD_PTR)s;
    }
    case DRV_CLOSE_:
        delete st;
        return 1;
    case ICM_GETINFO_: {
        auto *info = (ICINFO_ *)lp1;
        DWORD cb = (DWORD)lp2;
        if (!st || !st->desc || !info || cb < sizeof(ICINFO_) || !tt_mem_writable(info, sizeof(ICINFO_))) return 0;
        info->dwSize = sizeof(ICINFO_);
        info->fccType = ICTYPE_VIDEO_;
        info->fccHandler = st->desc->fcc;
        info->dwFlags = 0;
        info->dwVersion = 0x00010000u;
        info->dwVersionICM = ICVERSION_;
        copy_wstr_n(info->szName, 16, st->desc->name);
        copy_wstr_n(info->szDescription, 128, st->desc->desc);
        copy_wstr_n(info->szDriver, 128, "msvfw32.dll");
        return (LRESULT)sizeof(ICINFO_);
    }
    case ICM_DECOMPRESS_QUERY_:
        return ffmpeg_query_ok(st, (const BITMAPINFOHEADER_ *)lp1, (const BITMAPINFOHEADER_ *)lp2);
    case ICM_DECOMPRESS_GET_FORMAT_: {
        if (!st || !st->desc) return ICERR_BADHANDLE_;
        DibSnap in;
        if (!dib_snapshot((const BITMAPINFOHEADER_ *)lp1, in)) return ICERR_BADFORMAT_;
        const auto *biIn = &in.h;
        auto *biOut = (BITMAPINFOHEADER_ *)lp2;
        uint32_t iw = 0, ih = 0;
        if (!dib_dims(biIn, &iw, &ih)) return ICERR_BADFORMAT_;
        if (!ffmpeg_fcc_matches(st->desc, biIn->biCompression)) return ICERR_BADFORMAT_;
        if (st->desc->codec_id == AV_CODEC_ID_CINEPAK && (iw > 65535u || ih > 65535u))
            return ICERR_BADFORMAT_;
        uint32_t ow = iw, oh = ih;
        WORD obpp = 24;
        if (st->desc->codec_id == AV_CODEC_ID_MSVIDEO1) {
            if (biIn->biBitCount != 8 && biIn->biBitCount != 16) return ICERR_BADFORMAT_;
            ow = iw & ~3u;
            oh = ih & ~3u;
            if (ow == 0 || oh == 0) return ICERR_BADFORMAT_;
            obpp = biIn->biBitCount;
        }
        size_t stride = 0;
        uint64_t img_sz = 0;
        if (!dib_stride((int32_t)ow, obpp, &stride) || !tt_dib_bytes(stride, oh, &img_sz, UINT32_MAX) || img_sz == 0)
            return ICERR_BADFORMAT_;
        if (!biOut) return (LRESULT)(sizeof(BITMAPINFOHEADER_) + (obpp == 8 ? 256u * 4u : 0u));
        const size_t pal_size = obpp == 8 ? in.ncolors * sizeof(RGBQUAD_) : 0;
        if (!tt_mem_writable(biOut, sizeof(BITMAPINFOHEADER_) + pal_size)) return ICERR_BADPARAM_;
        memset(biOut, 0, sizeof(BITMAPINFOHEADER_));
        biOut->biSize = sizeof(BITMAPINFOHEADER_);
        biOut->biWidth = (LONG)ow;
        biOut->biHeight = (LONG)oh;
        biOut->biPlanes = 1;
        biOut->biBitCount = obpp;
        biOut->biCompression = BI_RGB_;
        biOut->biSizeImage = (DWORD)img_sz;
        if (pal_size && in.ncolors < 256) biOut->biClrUsed = in.ncolors;
        memcpy(biOut + 1, in.pal, pal_size);
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_GET_PALETTE_: {   /* the colours of an 8-bit output are those of the input */
        DibSnap in;
        if (!dib_snapshot((const BITMAPINFOHEADER_ *)lp1, in) || !in.ncolors) return ICERR_UNSUPPORTED_;
        if (!lp2) return (LRESULT)(sizeof(BITMAPINFOHEADER_) + sizeof in.pal);
        const size_t n = in.ncolors * sizeof(RGBQUAD_);
        if (!tt_mem_writable((void *)lp2, sizeof(BITMAPINFOHEADER_) + n)) return ICERR_BADPARAM_;
        memcpy((BITMAPINFOHEADER_ *)lp2 + 1, in.pal, n);
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_BEGIN_: {
        if (!st || !st->desc) return ICERR_BADHANDLE_;
        tt::CallRefs refs;
        FfmpegIn in;
        DibSnap out;
        if (LRESULT r = in.read((const BITMAPINFOHEADER_ *)lp1, refs)) return r;
        if (lp2 && !dib_snapshot((const BITMAPINFOHEADER_ *)lp2, out)) return ICERR_BADFORMAT_;
        if (LRESULT r = ffmpeg_query_ok(st, &in.h, lp2 ? &out.h : nullptr)) return r;
        tt::SysvScopedLock l(st->mtx);
        return ffmpeg_begin_locked(st, in);
    }
    case ICM_DECOMPRESS_END_:
        if (st) {
            tt::SysvScopedLock l(st->mtx);
            st->reset_decoder();
        }
        return ICERR_OK_;
    case ICM_DECOMPRESS_:
        if (!st || !st->desc) return ICERR_BADHANDLE_;
        if (!lp1 || !tt_mem_readable((const void *)lp1, sizeof(ICDECOMPRESS_))) return ICERR_BADPARAM_;
        return ffmpeg_decompress(st, *(const ICDECOMPRESS_ *)lp1);
    default:
        return ICERR_UNSUPPORTED_;
    }
}
#endif /* TT_HAVE_FFMPEG */

/* ================================================================== ICM registry & HIC table */

struct InstalledCodec {
    DWORD          fccType;
    DWORD          fccHandler;
    UINT           flags;         /* ICINSTALL_FUNCTION_ / DRIVER_ / HDRV_ */
    DRIVERPROC_    proc = nullptr;
    HANDLE         hdrv = nullptr;
    std::u16string driver_path;
    std::u16string desc;
};

struct BuiltinCodec {
    DWORD       fccType;
    DWORD       fccHandler;
    DRIVERPROC_ proc;
    const char *name;
    const char *desc;
    const char *driver;
    DWORD       flags;
    bool        needs_ffmpeg;
};

struct HicEntry {
    HANDLE         h = nullptr;
    DWORD          fccType = 0;
    DWORD          fccHandler = 0;
    DRIVERPROC_    proc = nullptr;
    HMODULE        mod = nullptr;
    HANDLE         hdrv = nullptr;   /* non-null if wrapping winmm HDRVR */
    bool           owns_hdrv = false;
    DWORD_PTR      drv_id = 0;
    bool           ready = false;
    bool           closing = false;
    int            inflight = 0;
    std::u16string driver_name;
    HicEntry      *next_retired = nullptr;
};

static pthread_mutex_t g_ic_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<InstalledCodec> g_installed;
static std::vector<HicEntry *> g_hics;
static HicEntry *g_hic_retired = nullptr;
static ULONG_PTR g_next_hic = 0x40410000u;
static void msvfw32_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_msvfw32_drain_hook, msvfw32_drain_retired)

static void repush_retired_hics(void *p)
{
    auto *rem = static_cast<HicEntry *>(p);
    if (!rem) return;
    HicEntry *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(g_ic_lock);
        tail->next_retired = g_hic_retired;
        __atomic_store_n(&g_hic_retired, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_msvfw32_drain_hook);
}

static void drain_retired_hics()
{
    if (__builtin_expect(!__atomic_load_n(&g_hic_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_msvfw32_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_hics, /*at_end=*/true);
    HicEntry *list = nullptr;
    {
        tt::SysvScopedLock l(g_ic_lock);
        list = g_hic_retired;
        __atomic_store_n(&g_hic_retired, (HicEntry *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        HicEntry *next = nullptr;
        {
            tt::NoStop ns;
            next = list->next_retired;
            repush.held(next);
            list->next_retired = nullptr;
        }
        delete list;
        list = next;
    }
    repush.end();
}

static const std::vector<BuiltinCodec> *g_builtin_codecs = nullptr;
static WINAPI __attribute__((noinline, cold)) const std::vector<BuiltinCodec> *builtin_codecs_init_slow()
{
    alignas(std::vector<BuiltinCodec>) static unsigned char storage[sizeof(std::vector<BuiltinCodec>)];
    static const std::vector<BuiltinCodec> *s = [&] {
        auto *v = new (storage) std::vector<BuiltinCodec>();
        v->push_back({ ICTYPE_VIDEO_, FCC_MRLE, mrle_driver_proc, "MRLE", "Microsoft RLE", "msrle32.dll",
                       VIDCF_QUALITY_ | VIDCF_CRUNCH_ | VIDCF_TEMPORAL_, false });
        v->push_back({ ICTYPE_VIDEO_, FCC_DIB, dib_driver_proc, "DIB ", "Full Frames (Uncompressed)", "msvfw32.dll",
                       0, false });
        v->push_back({ ICTYPE_VIDEO_, FCC_I420, yuv_driver_proc, "I420", "YUV 4:2:0 Planar", "msvfw32.dll", 0, false });
        v->push_back({ ICTYPE_VIDEO_, FCC_IYUV, yuv_driver_proc, "IYUV", "YUV 4:2:0 Planar", "msvfw32.dll", 0, false });
        v->push_back({ ICTYPE_VIDEO_, FCC_YV12, yuv_driver_proc, "YV12", "YUV 4:2:0 Planar (YV12)", "msvfw32.dll", 0, false });
        v->push_back({ ICTYPE_VIDEO_, FCC_YUY2, yuv_driver_proc, "YUY2", "YUV 4:2:2 Packed (YUY2)", "msvfw32.dll", 0, false });
#ifdef TT_HAVE_FFMPEG
        for (const auto &c : k_ffmpeg_codecs) {
            v->push_back({ ICTYPE_VIDEO_, c.fcc, ffmpeg_driver_proc, c.name, c.desc, "msvfw32.dll", 0, true });
        }
#endif
        return v;
    }();
    __atomic_store_n(&g_builtin_codecs, s, __ATOMIC_RELEASE);
    return s;
}
static const std::vector<BuiltinCodec> &builtin_codecs()
{
    const std::vector<BuiltinCodec> *p = __atomic_load_n(&g_builtin_codecs, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *builtin_codecs_init_slow();
}

static bool builtin_available(const BuiltinCodec &b)
{
#ifdef TT_HAVE_FFMPEG
    if (b.needs_ffmpeg) {
        if (!tt_av_load()) return false;
        const FfmpegCodecDesc *d = find_ffmpeg_desc(b.fccHandler);
        return d && av.avcodec_find_decoder(d->codec_id) != nullptr;
    }
#else
    (void)b;
#endif
    return true;
}

static HicEntry *find_hic_locked(HANDLE h)
{
    if (!h) return nullptr;
    for (auto *e : g_hics) {
        if (e->h == h && e->ready && !e->closing) return e;
    }
    return nullptr;
}

static void free_hic_entry_locked(HicEntry *e)
{
    auto it = std::find(g_hics.begin(), g_hics.end(), e);
    if (it != g_hics.end()) g_hics.erase(it);
}

static void free_hic_entry_unguard(HicEntry *e, tt::UnwindUndo &undo)
{
    {
        tt::SysvScopedLock l(g_ic_lock);
        free_hic_entry_locked(e);
        delete e;
        undo.end();
    }
    drain_retired_hics();
}

static void free_hic_entry_plain(HicEntry *e)
{
    tt::PlainLock l(g_ic_lock);
    free_hic_entry_locked(e);
    e->next_retired = g_hic_retired;
    __atomic_store_n(&g_hic_retired, e, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_msvfw32_drain_hook);
}

static void free_hic_mod(void *p)
{
    HMODULE mod = (HMODULE)p;
    if (!mod) return;
    auto free_lib = VFW_API("kernel32", "FreeLibrary", BOOL (WINAPI *)(HMODULE));
    if (free_lib) free_lib(mod);
}

static void teardown_hic(HicEntry *e, tt::UnwindUndo *handoff = nullptr)
{
    HMODULE mod = e->mod;
    /* at_end=false for FreeLibrary (calls guest DllMain); at_end=true for host g_hics/HicEntry cleanup */
    tt::UnwindUndo undo_mod(mod, free_hic_mod);
    tt::UnwindUndo undo_entry(nullptr, [](void *p) { if (p) free_hic_entry_plain(static_cast<HicEntry *>(p)); }, true);
    {
        tt::NoStop ns;
        undo_entry.held(e);
        if (handoff) handoff->end();
    }

    if (e->hdrv) {
        if (e->owns_hdrv) {
            auto close_drv = VFW_API("winmm", "CloseDriver", LRESULT (WINAPI *)(HANDLE, LPARAM, LPARAM));
            if (close_drv) close_drv(e->hdrv, 0, 0);
        }
    } else if (e->proc && tt_code_callable((const void *)e->proc)) {
        { tt::AppCall app; e->proc(e->drv_id, e->h, DRV_CLOSE_, 0, 0); }
        if (tt_code_callable((const void *)e->proc)) { tt::AppCall app; e->proc(0, e->h, DRV_DISABLE_, 0, 0); }
        if (tt_code_callable((const void *)e->proc)) { tt::AppCall app; e->proc(0, e->h, DRV_FREE_, 0, 0); }
    }
    free_hic_entry_unguard(e, undo_entry);
    undo_mod.end();
    free_hic_mod(mod);
}

static HANDLE open_with_proc(DWORD fccType, DWORD fccHandler, UINT wMode, DRIVERPROC_ proc,
                             HMODULE mod, const std::u16string &drv_name)
{
    if (!tt_code_callable((const void *)proc)) return nullptr;
    HANDLE h = nullptr;
    HicEntry *e = nullptr;
    tt::UnwindUndo undo_entry(nullptr, [](void *p) {
        if (p) free_hic_entry_plain(static_cast<HicEntry *>(p));
    }, true);
    {
        tt::SysvScopedLock l(g_ic_lock);
        if (!tt::try_vec_grow(g_hics, g_hics.size() + 1)) return nullptr;
        e = new (std::nothrow) HicEntry();
        if (!e) return nullptr;
        e->fccType = fccType;
        e->fccHandler = fccHandler;
        e->proc = proc;
        e->mod = mod;
        if (!tt::try_str_reserve(e->driver_name, drv_name.size())) { delete e; return nullptr; }
        e->driver_name.assign(drv_name);
        if ((g_next_hic += 4) == 0) g_next_hic = 0x40410000u;
        h = (HANDLE)g_next_hic;
        e->h = h;
        g_hics.push_back(e);
        undo_entry.held(e);
    }

    /* Call driver lifecycle callbacks with g_ic_lock DROPPED */
    LRESULT loaded = 0;
    { tt::AppCall app; loaded = proc(0, h, DRV_LOAD_, 0, 0); }
    if (!loaded || !tt_code_callable((const void *)proc)) {
        free_hic_entry_unguard(e, undo_entry);
        return nullptr;
    }
    { tt::AppCall app; proc(0, h, DRV_ENABLE_, 0, 0); }

    ICOPEN_ ico{};
    ico.dwSize = sizeof(ico);
    ico.fccType = fccType;
    ico.fccHandler = fccHandler;
    ico.dwVersion = ICVERSION_;
    ico.dwFlags = wMode;
    DWORD_PTR drv_id = 0;
    if (tt_code_callable((const void *)proc)) {
        tt::AppCall app;
        drv_id = (DWORD_PTR)proc(0, h, DRV_OPEN_, 0, (LPARAM)&ico);
    }
    if (!drv_id) {
        if (tt_code_callable((const void *)proc)) { tt::AppCall app; proc(0, h, DRV_DISABLE_, 0, 0); }
        if (tt_code_callable((const void *)proc)) { tt::AppCall app; proc(0, h, DRV_FREE_, 0, 0); }
        free_hic_entry_unguard(e, undo_entry);
        return nullptr;
    }

    {
        tt::SysvScopedLock l(g_ic_lock);
        e->drv_id = drv_id;
        e->ready = true;
        undo_entry.end();
    }
    return h;
}

static HANDLE open_dll_driver(DWORD fccType, DWORD fccHandler, UINT wMode, const std::u16string &path)
{
    if (path.empty()) return nullptr;
    auto load_lib = VFW_API("kernel32", "LoadLibraryW", HMODULE (WINAPI *)(const WCHAR *));
    auto get_proc = VFW_API("kernel32", "GetProcAddress", void *(WINAPI *)(HMODULE, const char *));
    if (!load_lib || !get_proc) return nullptr;
    HMODULE mod = load_lib((const WCHAR *)path.c_str());
    if (!mod) return nullptr;
    tt::UnwindUndo undo_mod(mod, free_hic_mod);   /* at_end=false: FreeLibrary runs guest DllMain */
    auto proc = (DRIVERPROC_)get_proc(mod, "DriverProc");
    if (!proc) {
        undo_mod.end();
        free_hic_mod(mod);
        return nullptr;
    }
    HANDLE h = open_with_proc(fccType, fccHandler, wMode, proc, mod, path);
    if (!h) {
        undo_mod.end();
        free_hic_mod(mod);
        return nullptr;
    }
    undo_mod.end();
    return h;
}

static bool lookup_drivers32_registry(DWORD fccType, DWORD fccHandler, std::u16string &out_path)
{
    DWORD saved_gle = tt_get_last_error();
    auto reg_get = VFW_API("advapi32", "RegGetValueW", LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *));
    char val_a[10];
    val_a[0] = (char)(fccType & 0xFF);
    val_a[1] = (char)((fccType >> 8) & 0xFF);
    val_a[2] = (char)((fccType >> 16) & 0xFF);
    val_a[3] = (char)((fccType >> 24) & 0xFF);
    val_a[4] = '.';
    val_a[5] = (char)(fccHandler & 0xFF);
    val_a[6] = (char)((fccHandler >> 8) & 0xFF);
    val_a[7] = (char)((fccHandler >> 16) & 0xFF);
    val_a[8] = (char)((fccHandler >> 24) & 0xFF);
    val_a[9] = 0;
    std::u16string val_w = tt_ascii_to_u16(val_a);
    WCHAR buf[MAX_PATH] = {};
    if (reg_get) {
        DWORD sz = sizeof(buf);
        LONG rc = reg_get((HANDLE)(ULONG_PTR)0x80000002u /* HKLM */,
                          (const WCHAR *)u"Software\\Microsoft\\Windows NT\\CurrentVersion\\Drivers32",
                          (const WCHAR *)val_w.c_str(), 2 /* RRF_RT_REG_SZ */, nullptr, buf, &sz);
        if (rc == 0 && buf[0]) {
            out_path = (const char16_t *)buf;
            tt_set_last_error(saved_gle);
            return true;
        }
    }
    auto get_ini = VFW_API("kernel32", "GetPrivateProfileStringW", DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *));
    if (get_ini && get_ini((const WCHAR *)u"Drivers32", (const WCHAR *)val_w.c_str(), (const WCHAR *)u"", buf, MAX_PATH, (const WCHAR *)u"system.ini") > 0 && buf[0]) {
        out_path = (const char16_t *)buf;
        tt_set_last_error(saved_gle);
        return true;
    }
    tt_set_last_error(saved_gle);
    return false;
}

/* Forward declarations of core IC exports used internally */
static WINAPI HANDLE tt_ICOpen(DWORD fccType, DWORD fccHandler, UINT wMode);
static WINAPI HANDLE tt_ICOpenFunction(DWORD fccType, DWORD fccHandler, UINT wMode, DRIVERPROC_ lpfnHandler);
static WINAPI LRESULT tt_ICClose(HANDLE hic);
static WINAPI LRESULT tt_ICSendMessage(HANDLE hic, UINT msg, DWORD_PTR dw1, DWORD_PTR dw2);

static WINAPI BOOL tt_ICInfo(DWORD fccType, DWORD fccHandler, ICINFO_ *lpicinfo);
static WINAPI HANDLE tt_ICLocate(DWORD fccType, DWORD fccHandler, BITMAPINFOHEADER_ *lpbiIn, BITMAPINFOHEADER_ *lpbiOut, WORD wFlags);
static CDECL DWORD tt_ICDecompress(HANDLE hic, DWORD dwFlags, BITMAPINFOHEADER_ *lpbiFormat, void *lpData, BITMAPINFOHEADER_ *lpbi, void *lpBits);
static CDECL DWORD tt_ICCompress(HANDLE hic, DWORD dwFlags, BITMAPINFOHEADER_ *lpbiOutput, void *lpData, BITMAPINFOHEADER_ *lpbiInput, void *lpBits,
                                 DWORD *lpckid, DWORD *lpdwFlags, LONG lFrameNum, DWORD dwFrameSize, DWORD dwQuality,
                                 BITMAPINFOHEADER_ *lpbiPrev, void *lpPrev);

/* ================================================================== DrawDib state & table */

/* Guest-visible (< 2 GiB on non-LAA i386) DrawDib buffer backed by tt_heap_alloc. */
struct DdGuestBuf {
    uint8_t *p = nullptr;
    size_t   len = 0;
    size_t   cap = 0;
    DdGuestBuf() = default;
    ~DdGuestBuf() { reset(); }
    DdGuestBuf(const DdGuestBuf &) = delete;
    DdGuestBuf &operator=(const DdGuestBuf &) = delete;
    void reset() { if (p) { tt_heap_free(p); p = nullptr; } len = cap = 0; }
    bool assign(const void *src, size_t n)
    {
        if (!n) { len = 0; return true; }
        if (n > cap) {
            uint8_t *np = (uint8_t *)tt_heap_alloc(n, false);
            if (!np) return false;
            if (p) tt_heap_free(p);
            p = np;
            cap = n;
        }
        memcpy(p, src, n);
        len = n;
        return true;
    }
    void adopt(uint8_t *np, size_t n)
    {
        if (p) tt_heap_free(p);
        p = np;
        len = n;
        cap = n;
    }
    uint8_t *data() { return p; }
    const uint8_t *data() const { return p; }
    size_t size() const { return len; }
    bool empty() const { return len == 0; }
};

struct DdHic {
    HANDLE hic = nullptr;
    bool begun = false;
    std::atomic<int> refs{ 1 };
    void addref() { refs.fetch_add(1, std::memory_order_acq_rel); }
    void release();
};

struct DrawDibState {
    tt::CallMutex        op_mtx;
    HANDLE               h = nullptr;
    bool                 closing = false;
    int                  inflight = 0;
    bool                 begun = false;
    bool                 started = false;
    DWORD                rate = 0;
    HDC                  hdc = nullptr;
    int                  dxDst = 0, dyDst = 0;
    int                  dxSrc = 0, dySrc = 0;
    UINT                 begin_flags = 0;
    std::vector<uint8_t> bi_in_buf;
    DdGuestBuf           bi_out_buf;
    DdGuestBuf           frame_buf;
    bool                 has_frame = false;
    DdHic               *hic_obj = nullptr;
    HANDLE               hpal = nullptr;
    bool                 own_pal = false;
    DRAWDIBTIME_         timing{};
    DrawDibState        *next_retired = nullptr;

    DrawDibState() = default;
    ~DrawDibState() = default;
    DrawDibState(const DrawDibState &) = delete;
    DrawDibState &operator=(const DrawDibState &) = delete;
};

static pthread_mutex_t g_dd_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<DrawDibState *> g_dds;
static ULONG_PTR g_next_dd = 0x40420000u;

static DrawDibState *find_dd_locked(HANDLE h)
{
    if (!h) return nullptr;
    for (auto *d : g_dds) {
        if (d->h == h && !d->closing) return d;
    }
    return nullptr;
}

static void close_dd_hic(HANDLE hic, bool begun)
{
    if (!hic) return;
    if (begun) tt_ICSendMessage(hic, ICM_DECOMPRESS_END_, 0, 0);
    tt_ICClose(hic);
}

void DdHic::release()
{
    if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        close_dd_hic(hic, begun);
        delete this;
    }
}

static DrawDibState *g_dd_retired = nullptr;
static void repush_retired_dds(void *p)
{
    auto *rem = static_cast<DrawDibState *>(p);
    if (!rem) return;
    DrawDibState *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(g_dd_lock);
        tail->next_retired = g_dd_retired;
        __atomic_store_n(&g_dd_retired, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_msvfw32_drain_hook);
}
static void drain_retired_dds()
{
    if (__builtin_expect(!__atomic_load_n(&g_dd_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_msvfw32_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_dds, /*at_end=*/true);
    DrawDibState *list = nullptr;
    {
        tt::SysvScopedLock l(g_dd_lock);
        list = g_dd_retired;
        __atomic_store_n(&g_dd_retired, (DrawDibState *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        DrawDibState *next = nullptr;
        {
            tt::NoStop ns;
            next = list->next_retired;
            repush.held(next);
            list->next_retired = nullptr;
        }
        delete list;
        list = next;
    }
    repush.end();
}

static void msvfw32_drain_retired(void)
{
    drain_retired_hics();
    drain_retired_dds();
}

static void retire_dd_plain(DrawDibState *d)
{
    if (!d) return;
    tt::PlainLock l(g_dd_lock);
    auto it = std::find(g_dds.begin(), g_dds.end(), d);
    if (it != g_dds.end()) g_dds.erase(it);
    d->next_retired = g_dd_retired;
    __atomic_store_n(&g_dd_retired, d, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_msvfw32_drain_hook);
}

static void teardown_dd(DrawDibState *dd, tt::UnwindUndo *handoff = nullptr)
{
    if (!dd) return;
    tt::UnwindUndo undo_dd(nullptr, [](void *p) { retire_dd_plain(static_cast<DrawDibState *>(p)); }, true);
    {
        tt::NoStop ns;
        undo_dd.held(dd);
        if (handoff) handoff->end();
    }
    if (dd->hic_obj) {
        DdHic *h = dd->hic_obj;
        dd->hic_obj = nullptr;
        h->release();
    }
    if (dd->own_pal && dd->hpal) {
        auto del_obj = VFW_API("gdi32", "DeleteObject", BOOL (WINAPI *)(HANDLE));
        if (del_obj) del_obj(dd->hpal);
    }
    {
        tt::NoStop ns;
        retire_dd_plain(dd);
        undo_dd.end();
    }
    drain_retired_dds();
}

struct DdRef {
    DrawDibState *ptr = nullptr;
    tt::UnwindUndo undo_;
    static void unwind_release(void *p)
    {
        if (!p) return;
        auto *d = static_cast<DrawDibState *>(p);
        tt::PlainLock l(g_dd_lock);
        if (d->inflight > 0) d->inflight--;
        if (d->inflight == 0 && d->closing) {
            auto it = std::find(g_dds.begin(), g_dds.end(), d);
            if (it != g_dds.end()) g_dds.erase(it);
            d->next_retired = g_dd_retired;
            __atomic_store_n(&g_dd_retired, d, __ATOMIC_RELEASE);
            tt_retire_drain_mark(&g_msvfw32_drain_hook);
        }
    }
    __attribute__((always_inline)) explicit DdRef(HANDLE h)
        : undo_(nullptr, unwind_release, true)
    {
        drain_retired_dds();
        tt::SysvScopedLock l(g_dd_lock);
        DrawDibState *d = find_dd_locked(h);
        if (d) {
            d->inflight++;
            ptr = d;
            undo_.held(d);
        }
    }
    __attribute__((always_inline)) ~DdRef()
    {
        if (!ptr) return;
        bool destroy = false;
        {
            tt::SysvScopedLock l(g_dd_lock);
            if (--ptr->inflight == 0 && ptr->closing) {
                auto it = std::find(g_dds.begin(), g_dds.end(), ptr);
                if (it != g_dds.end()) g_dds.erase(it);
                destroy = true;
            }
            if (!destroy) undo_.end();
        }
        if (destroy) teardown_dd(ptr, &undo_);
    }
    DdRef(const DdRef &) = delete;
    DdRef &operator=(const DdRef &) = delete;
};

static HANDLE create_palette_from_dib(const BITMAPINFOHEADER_ *bi)
{
    DibSnap s;
    if (!dib_snapshot(bi, s) || !s.ncolors) return nullptr;
    const uint32_t n = s.ncolors;
    const RGBQUAD_ *q = s.pal;
    std::vector<uint8_t> buf(sizeof(LOGPALETTE_) + (size_t)(n - 1u) * sizeof(PALETTEENTRY_));
    auto *lp = (LOGPALETTE_ *)buf.data();
    lp->palVersion = 0x0300;
    lp->palNumEntries = (WORD)n;
    for (uint32_t i = 0; i < n; i++) {
        lp->palPalEntry[i].peRed = q[i].rgbRed;
        lp->palPalEntry[i].peGreen = q[i].rgbGreen;
        lp->palPalEntry[i].peBlue = q[i].rgbBlue;
        lp->palPalEntry[i].peFlags = 0;
    }
    auto create_pal = VFW_API("gdi32", "CreatePalette", HANDLE (WINAPI *)(const LOGPALETTE_ *));
    return create_pal ? create_pal(lp) : nullptr;
}

/* ================================================================== MCIWnd window class */

constexpr UINT WM_CREATE_  = 0x0001;
constexpr UINT WM_DESTROY_ = 0x0002;
constexpr UINT WM_PAINT_   = 0x000F;
constexpr UINT WM_USER__   = 0x0400;

constexpr UINT MCI_OPEN_     = 0x0803;
constexpr UINT MCI_CLOSE_    = 0x0804;
constexpr UINT MCI_PLAY_     = 0x0806;
constexpr UINT MCI_SEEK_     = 0x0807;
constexpr UINT MCI_STOP_     = 0x0808;
constexpr UINT MCI_PAUSE_    = 0x0809;
constexpr UINT MCI_GETDEVCAPS_ = 0x080B;
constexpr UINT MCI_STEP_     = 0x080E;
constexpr UINT MCI_STATUS_   = 0x0814;
constexpr UINT MCI_RESUME_   = 0x0855;
constexpr UINT MCI_SETAUDIO_ = 0x0873;

constexpr DWORD MCI_NOTIFY_           = 0x00000001u;
constexpr DWORD MCI_WAIT_             = 0x00000002u;
constexpr DWORD MCI_TO_               = 0x00000008u;
constexpr DWORD MCI_OPEN_ELEMENT_     = 0x00000200u;
constexpr DWORD MCI_OPEN_ALIAS_       = 0x00000400u;
constexpr DWORD MCI_OPEN_TYPE_        = 0x00002000u;
constexpr DWORD MCI_SEEK_TO_START_    = 0x00000100u;
constexpr DWORD MCI_SEEK_TO_END_      = 0x00000200u;
constexpr DWORD MCI_STATUS_ITEM_      = 0x00000100u;
constexpr DWORD MCI_STATUS_START_     = 0x00000200u;
constexpr DWORD MCI_GETDEVCAPS_ITEM_  = 0x00000100u;
constexpr DWORD MCI_DGV_PLAY_REPEAT_  = 0x00010000u;
constexpr DWORD MCI_DGV_STEP_REVERSE_ = 0x00010000u;
constexpr DWORD MCI_DGV_STEP_FRAMES_  = 0x00020000u;
constexpr DWORD MCI_DGV_SETAUDIO_ITEM_   = 0x00800000u;
constexpr DWORD MCI_DGV_SETAUDIO_VALUE_  = 0x01000000u;
constexpr DWORD MCI_DGV_SETAUDIO_VOLUME_ = 0x00004002u;

constexpr DWORD MCI_STATUS_LENGTH_      = 1u;
constexpr DWORD MCI_STATUS_POSITION_    = 2u;
constexpr DWORD MCI_STATUS_MODE_        = 4u;
constexpr DWORD MCI_STATUS_TIME_FORMAT_ = 6u;
constexpr DWORD MCI_GETDEVCAPS_CAN_PLAY_ = 8u;

constexpr DWORD MCI_MODE_NOT_READY_ = 524u;
constexpr DWORD MCI_MODE_STOP_      = 525u;
constexpr DWORD MCI_MODE_PLAY_      = 526u;
constexpr DWORD MCI_MODE_RECORD_    = 527u;
constexpr DWORD MCI_MODE_SEEK_      = 528u;
constexpr DWORD MCI_MODE_PAUSE_     = 529u;
constexpr DWORD MCI_MODE_OPEN_      = 530u;

constexpr DWORD MCIERR_INVALID_DEVICE_ID_      = 257u;
constexpr DWORD MCIERR_MISSING_COMMAND_STRING_ = 267u;
constexpr DWORD MCIERR_DRIVER_                 = 278u;
constexpr DWORD MCIERR_FILENAME_REQUIRED_      = 304u;

constexpr UINT MCIWNDM_GETDEVICEID_     = WM_USER__ + 100;
constexpr UINT MCIWNDM_SENDSTRINGA_     = WM_USER__ + 101;
constexpr UINT MCIWNDM_GETPOSITIONA_    = WM_USER__ + 102;
constexpr UINT MCIWNDM_GETSTART_        = WM_USER__ + 103;
constexpr UINT MCIWNDM_GETLENGTH_       = WM_USER__ + 104;
constexpr UINT MCIWNDM_GETEND_          = WM_USER__ + 105;
constexpr UINT MCIWNDM_GETMODEA_        = WM_USER__ + 106;
constexpr UINT MCIWNDM_SETZOOM_         = WM_USER__ + 108;
constexpr UINT MCIWNDM_GETZOOM_         = WM_USER__ + 109;
constexpr UINT MCIWNDM_SETVOLUME_       = WM_USER__ + 110;
constexpr UINT MCIWNDM_GETVOLUME_       = WM_USER__ + 111;
constexpr UINT MCIWNDM_SETSPEED_        = WM_USER__ + 112;
constexpr UINT MCIWNDM_GETSPEED_        = WM_USER__ + 113;
constexpr UINT MCIWNDM_SETREPEAT_       = WM_USER__ + 114;
constexpr UINT MCIWNDM_GETREPEAT_       = WM_USER__ + 115;
constexpr UINT MCIWNDM_SETTIMEFORMATA_  = WM_USER__ + 119;
constexpr UINT MCIWNDM_GETTIMEFORMATA_  = WM_USER__ + 120;
constexpr UINT MCIWNDM_GETFILENAMEA_    = WM_USER__ + 124;
constexpr UINT MCIWNDM_GETERRORA_       = WM_USER__ + 128;
constexpr UINT MCIWNDM_CHANGESTYLES_    = WM_USER__ + 135;
constexpr UINT MCIWNDM_GETSTYLES_       = WM_USER__ + 136;
constexpr UINT MCIWNDM_RETURNSTRINGA_   = WM_USER__ + 138;
constexpr UINT MCIWNDM_CAN_PLAY_        = WM_USER__ + 144;
constexpr UINT MCIWNDM_SETOWNER_        = WM_USER__ + 152;
constexpr UINT MCIWNDM_OPENA_           = WM_USER__ + 153;
constexpr UINT MCIWNDM_SENDSTRINGW_     = WM_USER__ + 201;
constexpr UINT MCIWNDM_GETPOSITIONW_    = WM_USER__ + 202;
constexpr UINT MCIWNDM_GETMODEW_        = WM_USER__ + 206;
constexpr UINT MCIWNDM_SETTIMEFORMATW_  = WM_USER__ + 219;
constexpr UINT MCIWNDM_GETTIMEFORMATW_  = WM_USER__ + 220;
constexpr UINT MCIWNDM_GETFILENAMEW_    = WM_USER__ + 224;
constexpr UINT MCIWNDM_GETERRORW_       = WM_USER__ + 228;
constexpr UINT MCIWNDM_RETURNSTRINGW_   = WM_USER__ + 238;
constexpr UINT MCIWNDM_OPENW_           = WM_USER__ + 252;

#pragma pack(push, 1)
struct MCI_OPEN_PARMS_W_ {
    DWORD_PTR    dwCallback;
    UINT         wDeviceID;
    const WCHAR *lpstrDeviceType;
    const WCHAR *lpstrElementName;
    const WCHAR *lpstrAlias;
};
struct MCI_PLAY_PARMS_ { DWORD_PTR dwCallback; DWORD dwFrom, dwTo; };
struct MCI_SEEK_PARMS_ { DWORD_PTR dwCallback; DWORD dwTo; };
struct MCI_STEP_PARMS_ { DWORD_PTR dwCallback; DWORD dwFrames; };
struct MCI_STATUS_PARMS_ { DWORD_PTR dwCallback, dwReturn; DWORD dwItem, dwTrack; };
struct MCI_GETDEVCAPS_PARMS_ { DWORD_PTR dwCallback; DWORD dwReturn, dwItem; };
struct MCI_SETAUDIO_PARMS_ { DWORD_PTR dwCallback; DWORD dwItem, dwValue, dwOver; const void *lpstrAlgorithm, *lpstrQuality; };
#pragma pack(pop)

struct MciWndCreateParam {
    DWORD          styles;
    std::u16string file;
};

static tt::FiberVal<const MciWndCreateParam *> t_mciwnd_create_param;

struct MciWndState {
    HWND           hwnd = nullptr;
    HWND           owner = nullptr;
    DWORD          styles = 0;
    UINT           zoom = 100;
    LONG           volume = 1000;
    LONG           speed = 1000;
    BOOL           repeat = FALSE;
    UINT           device_id = 0;
    DWORD          last_error = 0;
    std::u16string alias;
    std::u16string filename;
    std::u16string last_return;
};

static pthread_mutex_t g_mciwnd_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_mciwnd_registered = false;
static std::vector<MciWndState *> g_mciwnds;
static uint64_t g_mciwnd_alias_seq = 0;

static MciWndState *find_mciwnd_locked(HWND h)
{
    for (auto *s : g_mciwnds) if (s->hwnd == h) return s;
    return nullptr;
}

static DWORD mci_send_cmd_w(UINT id, UINT msg, DWORD_PTR flags, DWORD_PTR param)
{
    auto fn = VFW_API("winmm", "mciSendCommandW", DWORD (WINAPI *)(UINT, UINT, DWORD_PTR, DWORD_PTR));
    return fn ? fn(id, msg, flags, param) : MCIERR_DRIVER_;
}

static DWORD mci_send_str_w(const WCHAR *cmd, WCHAR *ret, UINT ret_len, HWND cb)
{
    auto fn = VFW_API("winmm", "mciSendStringW", DWORD (WINAPI *)(const WCHAR *, WCHAR *, UINT, HWND));
    return fn ? fn(cmd, ret, ret_len, cb) : MCIERR_DRIVER_;
}

static UINT mci_get_dev_id_w(const WCHAR *name)
{
    auto fn = VFW_API("winmm", "mciGetDeviceIDW", UINT (WINAPI *)(const WCHAR *));
    return fn ? fn(name) : 0;
}

static std::u16string mciwnd_next_alias()
{
    uint64_t seq = __atomic_add_fetch(&g_mciwnd_alias_seq, 1u, __ATOMIC_RELAXED);
    char buf[32];
    snprintf(buf, sizeof(buf), "mciwnd_%llu", (unsigned long long)seq);
    return tt_ascii_to_u16(buf);
}

static const char *mciwnd_mode_name(DWORD mode)
{
    switch (mode) {
    case MCI_MODE_STOP_:   return "stopped";
    case MCI_MODE_PLAY_:   return "playing";
    case MCI_MODE_PAUSE_:  return "paused";
    case MCI_MODE_RECORD_: return "recording";
    case MCI_MODE_SEEK_:   return "seeking";
    case MCI_MODE_OPEN_:   return "open";
    default:               return "not ready";
    }
}

static void mciwnd_write_out_str(LPARAM lp, WPARAM wp, const std::u16string &s, bool wide)
{
    if (!lp || wp == 0) return;
    size_t cap = (size_t)wp;
    if (wide) {
        size_t n = std::min<size_t>(s.size(), cap - 1);
        size_t bytes = 0;
        if (tt::checked_mul(n + 1, sizeof(WCHAR), &bytes) && tt_mem_writable((void *)lp, bytes)) {
            if (n) memcpy((WCHAR *)lp, s.data(), n * sizeof(WCHAR));
            ((WCHAR *)lp)[n] = 0;
        }
        return;
    }
    std::string a = tt_u16_to_utf8(s);
    size_t n = std::min<size_t>(a.size(), cap - 1);
    if (tt_mem_writable((void *)lp, n + 1)) {
        if (n) memcpy((char *)lp, a.data(), n);
        ((char *)lp)[n] = 0;
    }
}

static void mciwnd_write_out_ascii(LPARAM lp, WPARAM wp, const char *s, bool wide)
{
    if (!lp || wp == 0 || !s) return;
    size_t cap = (size_t)wp;
    size_t slen = strlen(s);
    size_t n = std::min<size_t>(slen, cap - 1);
    if (wide) {
        size_t bytes = 0;
        if (tt::checked_mul(n + 1, sizeof(WCHAR), &bytes) && tt_mem_writable((void *)lp, bytes))
            copy_wstr_n((WCHAR *)lp, n + 1, s);
    } else if (tt_mem_writable((void *)lp, n + 1)) {
        if (n) memcpy((char *)lp, s, n);
        ((char *)lp)[n] = 0;
    }
}

static DWORD mciwnd_close_current(HWND hwnd)
{
    UINT old_id = 0;
    {
        tt::SysvScopedLock l(g_mciwnd_lock);
        if (MciWndState *st = find_mciwnd_locked(hwnd)) {
            old_id = st->device_id;
            st->device_id = 0;
            st->alias.clear();
            st->filename.clear();
        }
    }
    return old_id ? mci_send_cmd_w(old_id, MCI_CLOSE_, MCI_WAIT_, 0) : 0;
}

static DWORD mciwnd_open_file(HWND hwnd, const std::u16string &file, DWORD open_flags)
{
    mciwnd_close_current(hwnd);
    if (file.empty()) {
        tt::SysvScopedLock l(g_mciwnd_lock);
        if (MciWndState *st = find_mciwnd_locked(hwnd)) st->last_error = MCIERR_FILENAME_REQUIRED_;
        return MCIERR_FILENAME_REQUIRED_;
    }
    std::u16string alias = mciwnd_next_alias();
    MCI_OPEN_PARMS_W_ op{};
    op.lpstrAlias = (const WCHAR *)alias.c_str();
    DWORD flags = MCI_OPEN_ALIAS_ | MCI_WAIT_;
    if (open_flags & 1u /* MCIWNDOPENF_NEW */) {
        op.lpstrDeviceType = (const WCHAR *)file.c_str();
        op.lpstrElementName = (const WCHAR *)u"new";
        flags |= MCI_OPEN_TYPE_ | MCI_OPEN_ELEMENT_;
    } else {
        op.lpstrElementName = (const WCHAR *)file.c_str();
        flags |= MCI_OPEN_ELEMENT_;
    }
    DWORD err = mci_send_cmd_w(0, MCI_OPEN_, flags, (DWORD_PTR)&op);
    if (err != 0) {
        tt::SysvScopedLock l(g_mciwnd_lock);
        if (MciWndState *st = find_mciwnd_locked(hwnd)) st->last_error = err;
        return err;
    }
    UINT prev_id = 0;
    bool alive = false;
    {
        tt::SysvScopedLock l(g_mciwnd_lock);
        if (MciWndState *st = find_mciwnd_locked(hwnd)) {
            prev_id = st->device_id;
            st->device_id = op.wDeviceID;
            st->alias = std::move(alias);
            st->filename = file;
            st->last_error = 0;
            alive = true;
        }
    }
    if (!alive) {
        mci_send_cmd_w(op.wDeviceID, MCI_CLOSE_, MCI_WAIT_, 0);
        return MCIERR_INVALID_DEVICE_ID_;
    }
    if (prev_id) mci_send_cmd_w(prev_id, MCI_CLOSE_, MCI_WAIT_, 0);
    return 0;
}

static bool mciwnd_status_dw(UINT dev_id, DWORD item, DWORD extra_flags, DWORD_PTR *out)
{
    if (!dev_id) return false;
    MCI_STATUS_PARMS_ sp{};
    sp.dwItem = item;
    if (mci_send_cmd_w(dev_id, MCI_STATUS_, MCI_STATUS_ITEM_ | MCI_WAIT_ | extra_flags, (DWORD_PTR)&sp) != 0)
        return false;
    if (out) *out = sp.dwReturn;
    return true;
}

static DWORD mciwnd_send_string(HWND hwnd, const std::u16string &cmd_in)
{
    size_t i = 0, n = cmd_in.size();
    while (i < n && (cmd_in[i] == u' ' || cmd_in[i] == u'\t' || cmd_in[i] == u'\r' || cmd_in[i] == u'\n')) i++;
    if (i >= n) {
        tt::SysvScopedLock l(g_mciwnd_lock);
        if (MciWndState *st = find_mciwnd_locked(hwnd)) st->last_error = MCIERR_MISSING_COMMAND_STRING_;
        return MCIERR_MISSING_COMMAND_STRING_;
    }
    size_t v0 = i;
    while (i < n && cmd_in[i] != u' ' && cmd_in[i] != u'\t' && cmd_in[i] != u'\r' && cmd_in[i] != u'\n') i++;
    std::u16string verb_w = cmd_in.substr(v0, i - v0);
    std::string verb_l;
    verb_l.reserve(verb_w.size());
    for (char16_t c : verb_w) verb_l.push_back((c >= u'A' && c <= u'Z') ? (char)(c + 32) : (c < 128 ? (char)c : '?'));
    while (i < n && (cmd_in[i] == u' ' || cmd_in[i] == u'\t' || cmd_in[i] == u'\r' || cmd_in[i] == u'\n')) i++;
    std::u16string rest = cmd_in.substr(i);

    WCHAR ret_buf[256] = {};
    if (verb_l == "open") {
        mciwnd_close_current(hwnd);
        /* Check if caller supplied an explicit alias token; otherwise bind a unique window alias. */
        std::u16string use_alias;
        bool has_alias = false;
        {
            bool in_q = false;
            size_t j = 0, rn = rest.size();
            while (j < rn) {
                while (j < rn && (rest[j] == u' ' || rest[j] == u'\t')) j++;
                if (j >= rn) break;
                size_t ts = j;
                if (rest[j] == u'"') {
                    in_q = true; j++;
                    while (j < rn && rest[j] != u'"') j++;
                    if (j < rn) j++;
                    in_q = false;
                } else {
                    while (j < rn && rest[j] != u' ' && rest[j] != u'\t') j++;
                }
                if (!in_q && j - ts == 5) {
                    char tmp[6];
                    for (size_t k = 0; k < 5; k++) {
                        char16_t c = rest[ts + k];
                        tmp[k] = (c >= u'A' && c <= u'Z') ? (char)(c + 32) : (c < 128 ? (char)c : 0);
                    }
                    tmp[5] = 0;
                    if (strcmp(tmp, "alias") == 0) {
                        while (j < rn && (rest[j] == u' ' || rest[j] == u'\t')) j++;
                        size_t as = j;
                        if (j < rn && rest[j] == u'"') {
                            as = ++j;
                            while (j < rn && rest[j] != u'"') j++;
                            use_alias = rest.substr(as, j - as);
                        } else {
                            while (j < rn && rest[j] != u' ' && rest[j] != u'\t') j++;
                            use_alias = rest.substr(as, j - as);
                        }
                        has_alias = true;
                        break;
                    }
                }
            }
        }
        std::u16string full = cmd_in;
        if (!has_alias) {
            use_alias = mciwnd_next_alias();
            full += u" alias ";
            full += use_alias;
        }
        DWORD err = mci_send_str_w((const WCHAR *)full.c_str(), ret_buf, 256, hwnd);
        UINT new_id = (err == 0 && !use_alias.empty()) ? mci_get_dev_id_w((const WCHAR *)use_alias.c_str()) : 0;
        UINT prev_id = 0;
        bool alive = false;
        {
            tt::SysvScopedLock l(g_mciwnd_lock);
            if (MciWndState *st = find_mciwnd_locked(hwnd)) {
                st->last_error = err;
                st->last_return = (const char16_t *)ret_buf;
                if (err == 0 && new_id != 0) {
                    prev_id = st->device_id;
                    st->device_id = new_id;
                    st->alias = std::move(use_alias);
                }
                alive = true;
            }
        }
        if (!alive && new_id) mci_send_cmd_w(new_id, MCI_CLOSE_, MCI_WAIT_, 0);
        if (prev_id) mci_send_cmd_w(prev_id, MCI_CLOSE_, MCI_WAIT_, 0);
        return err;
    }

    UINT dev_id = 0;
    std::u16string alias;
    {
        tt::SysvScopedLock l(g_mciwnd_lock);
        if (MciWndState *st = find_mciwnd_locked(hwnd)) {
            dev_id = st->device_id;
            alias = st->alias;
        }
    }
    if (!dev_id || alias.empty()) {
        tt::SysvScopedLock l(g_mciwnd_lock);
        if (MciWndState *st = find_mciwnd_locked(hwnd)) st->last_error = MCIERR_INVALID_DEVICE_ID_;
        return MCIERR_INVALID_DEVICE_ID_;
    }
    std::u16string full = verb_w + u" " + alias;
    if (!rest.empty()) { full += u" "; full += rest; }
    DWORD err = mci_send_str_w((const WCHAR *)full.c_str(), ret_buf, 256, hwnd);
    {
        tt::SysvScopedLock l(g_mciwnd_lock);
        if (MciWndState *st = find_mciwnd_locked(hwnd)) {
            st->last_error = err;
            st->last_return = (const char16_t *)ret_buf;
            if (err == 0 && verb_l == "close" && st->device_id == dev_id) {
                st->device_id = 0;
                st->alias.clear();
                st->filename.clear();
            }
        }
    }
    return err;
}

static WINAPI LRESULT mciwnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_CREATE_) {
        struct CreateStructHead { void *lpCreateParams; HINSTANCE hInstance; HANDLE hMenu; HWND hwndParent; };
        CreateStructHead cs_snap{};
        bool has_cs = lp && tt_probe_peek_copy(&cs_snap, (const void *)lp, sizeof(cs_snap));
        if (lp && !has_cs) return -1;
        auto *st = new (std::nothrow) MciWndState();
        if (!st) return -1;
        st->hwnd = hwnd;
        st->owner = has_cs ? cs_snap.hwndParent : nullptr;
        std::u16string init_file;
        const MciWndCreateParam *cur_param = t_mciwnd_create_param.get();
        if (has_cs && cs_snap.lpCreateParams && cs_snap.lpCreateParams == cur_param) {
            st->styles = cur_param->styles;
            init_file = cur_param->file;
        }
        bool inserted = false;
        {
            tt::SysvScopedLock l(g_mciwnd_lock);
            if (!find_mciwnd_locked(hwnd) && tt::try_vec_grow(g_mciwnds, g_mciwnds.size() + 1)) {
                g_mciwnds.push_back(st);
                inserted = true;
            }
        }
        if (!inserted) {
            delete st;
            return -1;
        }
        if (!init_file.empty()) mciwnd_open_file(hwnd, init_file, 0);
        return 0;
    }
    if (msg == WM_DESTROY_) {
        MciWndState *st = nullptr;
        UINT close_id = 0;
        {
            tt::SysvScopedLock l(g_mciwnd_lock);
            for (auto it = g_mciwnds.begin(); it != g_mciwnds.end(); ++it) {
                if ((*it)->hwnd == hwnd) { st = *it; close_id = st->device_id; g_mciwnds.erase(it); break; }
            }
        }
        if (close_id) mci_send_cmd_w(close_id, MCI_CLOSE_, MCI_WAIT_, 0);
        delete st;
        return 0;
    }
    if (msg == WM_PAINT_) {
        struct RECT_ { LONG left, top, right, bottom; };
        struct { HDC hdc; BOOL fErase; RECT_ rcPaint; BOOL fRestore; BOOL fIncUpdate; BYTE rgbReserved[32]; } ps{};
        auto begin_paint = VFW_API("user32", "BeginPaint", HDC (WINAPI *)(HWND, void *));
        auto end_paint = VFW_API("user32", "EndPaint", BOOL (WINAPI *)(HWND, const void *));
        if (begin_paint && end_paint) {
            begin_paint(hwnd, &ps);
            end_paint(hwnd, &ps);
            return 0;
        }
    }

    if (msg == MCI_CLOSE_ || msg == MCI_PLAY_ || msg == MCI_STOP_ || msg == MCI_PAUSE_ ||
        msg == MCI_RESUME_ || msg == MCI_SEEK_ || msg == MCI_STEP_) {
        UINT dev_id = 0;
        BOOL repeat = FALSE;
        bool found = false;
        {
            tt::SysvScopedLock l(g_mciwnd_lock);
            if (MciWndState *st = find_mciwnd_locked(hwnd)) {
                dev_id = st->device_id;
                repeat = st->repeat;
                found = true;
            }
        }
        if (!found) return 0;
        if (msg == MCI_CLOSE_) return (LRESULT)mciwnd_close_current(hwnd);
        if (!dev_id) {
            tt::SysvScopedLock l(g_mciwnd_lock);
            if (MciWndState *st = find_mciwnd_locked(hwnd)) st->last_error = MCIERR_INVALID_DEVICE_ID_;
            return (LRESULT)MCIERR_INVALID_DEVICE_ID_;
        }
        DWORD err = 0;
        if (msg == MCI_PLAY_) {
            MCI_PLAY_PARMS_ pp{};
            pp.dwCallback = (DWORD_PTR)hwnd;
            DWORD flags = MCI_NOTIFY_ | (repeat ? MCI_DGV_PLAY_REPEAT_ : 0u);
            err = mci_send_cmd_w(dev_id, MCI_PLAY_, flags, (DWORD_PTR)&pp);
        } else if (msg == MCI_STOP_) {
            err = mci_send_cmd_w(dev_id, MCI_STOP_, MCI_WAIT_, 0);
        } else if (msg == MCI_PAUSE_) {
            err = mci_send_cmd_w(dev_id, MCI_PAUSE_, MCI_WAIT_, 0);
        } else if (msg == MCI_RESUME_) {
            err = mci_send_cmd_w(dev_id, MCI_RESUME_, MCI_WAIT_, 0);
        } else if (msg == MCI_SEEK_) {
            LONG pos = (LONG)lp;
            if (pos == -1 /* MCIWND_START */) {
                err = mci_send_cmd_w(dev_id, MCI_SEEK_, MCI_SEEK_TO_START_ | MCI_WAIT_, 0);
            } else if (pos == -2 /* MCIWND_END */) {
                err = mci_send_cmd_w(dev_id, MCI_SEEK_, MCI_SEEK_TO_END_ | MCI_WAIT_, 0);
            } else {
                MCI_SEEK_PARMS_ sk{};
                sk.dwTo = (DWORD)pos;
                err = mci_send_cmd_w(dev_id, MCI_SEEK_, MCI_TO_ | MCI_WAIT_, (DWORD_PTR)&sk);
            }
        } else if (msg == MCI_STEP_) {
            LONG n = (LONG)lp;
            MCI_STEP_PARMS_ sp{};
            DWORD flags = MCI_WAIT_ | MCI_DGV_STEP_FRAMES_;
            if (n < 0) { flags |= MCI_DGV_STEP_REVERSE_; sp.dwFrames = (DWORD)(-(int64_t)n); }
            else { sp.dwFrames = (DWORD)n; }
            err = mci_send_cmd_w(dev_id, MCI_STEP_, flags, (DWORD_PTR)&sp);
        }
        {
            tt::SysvScopedLock l(g_mciwnd_lock);
            if (MciWndState *st = find_mciwnd_locked(hwnd)) st->last_error = err;
        }
        return (LRESULT)err;
    }

    if (msg >= WM_USER__ && msg <= WM_USER__ + 300) {
        tt::SysvScopedLock l(g_mciwnd_lock);
        MciWndState *st = find_mciwnd_locked(hwnd);
        if (!st) return 0;
        switch (msg) {
        case MCIWNDM_GETDEVICEID_: return st->device_id;
        case MCIWNDM_GETSTYLES_:   return st->styles;
        case MCIWNDM_CHANGESTYLES_:
            st->styles = (st->styles & ~(DWORD)wp) | ((DWORD)lp & (DWORD)wp);
            return 0;
        case MCIWNDM_SETZOOM_:     st->zoom = (UINT)lp; return 0;
        case MCIWNDM_GETZOOM_:     return st->zoom;
        case MCIWNDM_SETVOLUME_: {
            st->volume = (LONG)lp;
            UINT dev_id = st->device_id;
            l.unlock();
            if (dev_id) {
                MCI_SETAUDIO_PARMS_ sa{};
                sa.dwItem = MCI_DGV_SETAUDIO_VOLUME_;
                sa.dwValue = (DWORD)lp;
                mci_send_cmd_w(dev_id, MCI_SETAUDIO_, MCI_DGV_SETAUDIO_ITEM_ | MCI_DGV_SETAUDIO_VALUE_ | MCI_WAIT_, (DWORD_PTR)&sa);
            }
            return 0;
        }
        case MCIWNDM_GETVOLUME_:   return st->volume;
        case MCIWNDM_SETSPEED_:    st->speed = (LONG)lp; return 0;
        case MCIWNDM_GETSPEED_:    return st->speed;
        case MCIWNDM_SETREPEAT_:   st->repeat = (BOOL)lp; return 0;
        case MCIWNDM_GETREPEAT_:   return st->repeat;
        case MCIWNDM_SETOWNER_:    st->owner = (HWND)wp; return 0;
        case MCIWNDM_GETSTART_: {
            UINT dev_id = st->device_id;
            l.unlock();
            DWORD_PTR val = 0;
            return mciwnd_status_dw(dev_id, MCI_STATUS_POSITION_, MCI_STATUS_START_, &val) ? (LRESULT)val : 0;
        }
        case MCIWNDM_GETLENGTH_: {
            UINT dev_id = st->device_id;
            l.unlock();
            DWORD_PTR val = 0;
            return mciwnd_status_dw(dev_id, MCI_STATUS_LENGTH_, 0, &val) ? (LRESULT)val : 0;
        }
        case MCIWNDM_GETEND_: {
            UINT dev_id = st->device_id;
            l.unlock();
            DWORD_PTR start = 0, len = 0;
            mciwnd_status_dw(dev_id, MCI_STATUS_POSITION_, MCI_STATUS_START_, &start);
            mciwnd_status_dw(dev_id, MCI_STATUS_LENGTH_, 0, &len);
            return (LRESULT)(start + len);
        }
        case MCIWNDM_GETPOSITIONA_:
        case MCIWNDM_GETPOSITIONW_: {
            UINT dev_id = st->device_id;
            l.unlock();
            DWORD_PTR val = 0;
            if (!mciwnd_status_dw(dev_id, MCI_STATUS_POSITION_, 0, &val)) val = 0;
            if (lp && wp > 0) {
                char buf[32];
                snprintf(buf, sizeof(buf), "%lu", (unsigned long)val);
                mciwnd_write_out_ascii(lp, wp, buf, msg == MCIWNDM_GETPOSITIONW_);
            }
            return (LRESULT)val;
        }
        case MCIWNDM_GETMODEA_:
        case MCIWNDM_GETMODEW_: {
            UINT dev_id = st->device_id;
            l.unlock();
            DWORD_PTR mode = MCI_MODE_NOT_READY_;
            if (dev_id) mciwnd_status_dw(dev_id, MCI_STATUS_MODE_, 0, &mode);
            mciwnd_write_out_ascii(lp, wp, mciwnd_mode_name((DWORD)mode), msg == MCIWNDM_GETMODEW_);
            return (LRESULT)mode;
        }
        case MCIWNDM_GETERRORA_:
        case MCIWNDM_GETERRORW_: {
            DWORD err = st->last_error;
            l.unlock();
            if (lp && wp > 0) {
                if (msg == MCIWNDM_GETERRORW_) {
                    auto fn = VFW_API("winmm", "mciGetErrorStringW", BOOL (WINAPI *)(DWORD, WCHAR *, UINT));
                    WCHAR tmp[256] = {};
                    if (fn && fn(err, tmp, 256))
                        mciwnd_write_out_str(lp, wp, std::u16string((const char16_t *)tmp), true);
                    else if (tt_mem_writable((void *)lp, sizeof(WCHAR)))
                        *(WCHAR *)lp = 0;
                } else {
                    auto fn = VFW_API("winmm", "mciGetErrorStringA", BOOL (WINAPI *)(DWORD, char *, UINT));
                    char tmp[256] = {};
                    if (fn && fn(err, tmp, 256))
                        mciwnd_write_out_ascii(lp, wp, tmp, false);
                    else if (tt_mem_writable((void *)lp, 1))
                        *(char *)lp = 0;
                }
            }
            return (LRESULT)err;
        }
        case MCIWNDM_RETURNSTRINGA_:
        case MCIWNDM_RETURNSTRINGW_: {
            std::u16string ret = st->last_return;
            DWORD err = st->last_error;
            l.unlock();
            mciwnd_write_out_str(lp, wp, ret, msg == MCIWNDM_RETURNSTRINGW_);
            return (LRESULT)err;
        }
        case MCIWNDM_GETFILENAMEA_:
        case MCIWNDM_GETFILENAMEW_: {
            std::u16string fn = st->filename;
            UINT dev_id = st->device_id;
            l.unlock();
            if (!dev_id) return -1;
            mciwnd_write_out_str(lp, wp, fn, msg == MCIWNDM_GETFILENAMEW_);
            return 0;
        }
        case MCIWNDM_CAN_PLAY_: {
            UINT dev_id = st->device_id;
            l.unlock();
            if (!dev_id) return FALSE;
            MCI_GETDEVCAPS_PARMS_ dc{};
            dc.dwItem = MCI_GETDEVCAPS_CAN_PLAY_;
            return mci_send_cmd_w(dev_id, MCI_GETDEVCAPS_, MCI_GETDEVCAPS_ITEM_ | MCI_WAIT_, (DWORD_PTR)&dc) == 0
                ? (LRESULT)(dc.dwReturn ? TRUE : FALSE) : FALSE;
        }
        case MCIWNDM_SETTIMEFORMATA_:
        case MCIWNDM_SETTIMEFORMATW_: {
            l.unlock();
            std::u16string fmt;
            if (msg == MCIWNDM_SETTIMEFORMATW_) {
                if (!lp || !tt_peek_guest_wstr((const WCHAR *)lp, fmt) || fmt.empty()) return (LRESULT)MCIERR_MISSING_COMMAND_STRING_;
            } else {
                std::string fmta;
                if (!lp || !tt_peek_guest_astr((const char *)lp, fmta) || fmta.empty()) return (LRESULT)MCIERR_MISSING_COMMAND_STRING_;
                fmt = mb_to_u16(fmta.c_str());
            }
            return (LRESULT)mciwnd_send_string(hwnd, u"set time format " + fmt);
        }
        case MCIWNDM_GETTIMEFORMATA_:
        case MCIWNDM_GETTIMEFORMATW_: {
            UINT dev_id = st->device_id;
            l.unlock();
            DWORD_PTR tf = 0;
            if (!mciwnd_status_dw(dev_id, MCI_STATUS_TIME_FORMAT_, 0, &tf)) return 0;
            const char *name = (tf == 3u) ? "frames" : (tf == 8u) ? "bytes" : (tf == 9u) ? "samples" : "milliseconds";
            mciwnd_write_out_ascii(lp, wp, name, msg == MCIWNDM_GETTIMEFORMATW_);
            return (LRESULT)tf;
        }
        case MCIWNDM_OPENA_: {
            l.unlock();
            std::string fa;
            if (!lp || !tt_peek_guest_astr((const char *)lp, fa) || fa.empty()) {
                tt::SysvScopedLock l2(g_mciwnd_lock);
                if (MciWndState *s2 = find_mciwnd_locked(hwnd)) s2->last_error = MCIERR_FILENAME_REQUIRED_;
                return (LRESULT)MCIERR_FILENAME_REQUIRED_;
            }
            return (LRESULT)mciwnd_open_file(hwnd, mb_to_u16(fa.c_str()), (DWORD)wp);
        }
        case MCIWNDM_OPENW_: {
            l.unlock();
            std::u16string fw;
            if (!lp || !tt_peek_guest_wstr((const WCHAR *)lp, fw) || fw.empty()) {
                tt::SysvScopedLock l2(g_mciwnd_lock);
                if (MciWndState *s2 = find_mciwnd_locked(hwnd)) s2->last_error = MCIERR_FILENAME_REQUIRED_;
                return (LRESULT)MCIERR_FILENAME_REQUIRED_;
            }
            return (LRESULT)mciwnd_open_file(hwnd, fw, (DWORD)wp);
        }
        case MCIWNDM_SENDSTRINGA_: {
            l.unlock();
            std::string ca;
            if (!lp || !tt_peek_guest_astr((const char *)lp, ca) || ca.empty()) {
                tt::SysvScopedLock l2(g_mciwnd_lock);
                if (MciWndState *s2 = find_mciwnd_locked(hwnd)) s2->last_error = MCIERR_MISSING_COMMAND_STRING_;
                return (LRESULT)MCIERR_MISSING_COMMAND_STRING_;
            }
            return (LRESULT)mciwnd_send_string(hwnd, mb_to_u16(ca.c_str()));
        }
        case MCIWNDM_SENDSTRINGW_: {
            l.unlock();
            std::u16string cw;
            if (!lp || !tt_peek_guest_wstr((const WCHAR *)lp, cw) || cw.empty()) {
                tt::SysvScopedLock l2(g_mciwnd_lock);
                if (MciWndState *s2 = find_mciwnd_locked(hwnd)) s2->last_error = MCIERR_MISSING_COMMAND_STRING_;
                return (LRESULT)MCIERR_MISSING_COMMAND_STRING_;
            }
            return (LRESULT)mciwnd_send_string(hwnd, cw);
        }
        default:
            break;
        }
    }

    auto def_proc = VFW_API("user32", "DefWindowProcW", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    return def_proc ? def_proc(hwnd, msg, wp, lp) : 0;
}
/* this helper window's procedure as a program reads it (GetWindowLongPtr): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("msvfw32", wndproc_mciwnd, (void *)mciwnd_proc)

/* ================================================================== Exported VFW functions */

static WINAPI DWORD tt_VideoForWindowsVersion(void)
{
    return VFW_VERSION;
}

/* ------------------------------------------------------------------ IC* APIs */

static WINAPI BOOL tt_ICInstall(DWORD fccType, DWORD fccHandler, LPARAM lParam, char *szDesc, UINT wFlags)
{
    DWORD ft = fourcc_lower(fccType);
    DWORD fh = fourcc_lower(fccHandler);
    if (!ft || !fh) return FALSE;

    InstalledCodec entry{};
    entry.fccType = ft;
    entry.fccHandler = fh;
    entry.flags = wFlags;

    if (wFlags & ICINSTALL_FUNCTION_) {
        if (!lParam) return FALSE;
        entry.proc = (DRIVERPROC_)lParam;
    } else if (wFlags & ICINSTALL_DRIVER_) {
        if (!lParam) return FALSE;
        if (wFlags & ICINSTALL_UNICODE_) {
            if (!tt_peek_guest_wstr((const WCHAR *)lParam, entry.driver_path) || entry.driver_path.empty()) return FALSE;
        } else {
            std::string as;
            if (!tt_peek_guest_astr((const char *)lParam, as) || as.empty()) return FALSE;
            entry.driver_path = mb_to_u16(as.c_str());
            if (entry.driver_path.empty()) return FALSE;
        }
    } else if (wFlags & ICINSTALL_HDRV_) {
        if (!lParam) return FALSE;
        entry.hdrv = (HANDLE)lParam;
    } else {
        return FALSE;
    }

    if (szDesc) {
        if (wFlags & ICINSTALL_UNICODE_) {
            if (!tt_peek_guest_wstr((const WCHAR *)szDesc, entry.desc)) entry.desc.clear();
        } else {
            std::string as;
            if (tt_peek_guest_astr(szDesc, as)) entry.desc = mb_to_u16(as.c_str());
        }
    }

    tt::SysvScopedLock l(g_ic_lock);
    for (auto it = g_installed.begin(); it != g_installed.end(); ++it) {
        if (it->fccType == ft && it->fccHandler == fh) {
            *it = std::move(entry);
            return TRUE;
        }
    }
    if (!tt::try_vec_grow(g_installed, g_installed.size() + 1u)) return FALSE;
    g_installed.insert(g_installed.begin(), std::move(entry));
    return TRUE;
}

static WINAPI BOOL tt_ICRemove(DWORD fccType, DWORD fccHandler, UINT wFlags)
{
    (void)wFlags;
    DWORD ft = fourcc_lower(fccType);
    DWORD fh = fourcc_lower(fccHandler);
    tt::SysvScopedLock l(g_ic_lock);
    for (auto it = g_installed.begin(); it != g_installed.end(); ++it) {
        if (it->fccType == ft && it->fccHandler == fh) {
            g_installed.erase(it);
            break;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_ICInfo(DWORD fccType, DWORD fccHandler, ICINFO_ *lpicinfo)
{
    if (!lpicinfo || !tt_mem_writable(lpicinfo, sizeof(*lpicinfo))) return FALSE;
    memset(lpicinfo, 0, sizeof(*lpicinfo));
    lpicinfo->dwSize = sizeof(*lpicinfo);
    lpicinfo->dwVersionICM = ICVERSION_;
    DWORD ft = fourcc_lower(fccType);
    bool by_index = (fccHandler < 0x10000u);

    struct InfoItem {
        ICINFO_ info{};
        DRIVERPROC_ fn = nullptr;
        DWORD match_type = 0, match_handler = 0;
        bool enumerable = true;
    };
    std::vector<InfoItem> snap;
    {
        tt::SysvScopedLock l(g_ic_lock);
        for (const auto &ic : g_installed) {
            if (ft && ic.fccType != ft) continue;
            InfoItem it{};
            it.match_type = ic.fccType;
            it.match_handler = ic.fccHandler;
            it.info.dwSize = sizeof(it.info);
            it.info.dwVersionICM = ICVERSION_;
            if (ic.flags & ICINSTALL_FUNCTION_) {
                it.fn = ic.proc;
                it.enumerable = true;
            } else {
                it.info.fccType = ic.fccType;
                it.info.fccHandler = ic.fccHandler;
                if (!ic.driver_path.empty()) copy_wstr_w(it.info.szDriver, 128, (const WCHAR *)ic.driver_path.c_str());
                it.enumerable = !(ic.flags & ICINSTALL_DRIVER_);
            }
            if (!tt::try_vec_grow(snap, snap.size() + 1)) return FALSE;
            snap.push_back(it);
        }
    }

    for (const auto &b : builtin_codecs()) {
        if (ft && b.fccType != ft) continue;
        if (!builtin_available(b)) continue;
        bool shadowed = false;
        for (const auto &s : snap) {
            if (s.match_type == b.fccType && s.match_handler == b.fccHandler) { shadowed = true; break; }
        }
        if (shadowed) continue;
        InfoItem it{};
        it.match_type = b.fccType;
        it.match_handler = b.fccHandler;
        it.info.dwSize = sizeof(it.info);
        it.info.fccType = b.fccType;
        it.info.fccHandler = b.fccHandler;
        it.info.dwVersionICM = ICVERSION_;
        copy_wstr_n(it.info.szDriver, 128, b.driver);
        if (!tt::try_vec_grow(snap, snap.size() + 1)) return FALSE;
        snap.push_back(it);
    }

    auto emit_item = [&](const InfoItem &it) -> BOOL {
        if (it.fn) {
            if (!tt_code_callable((const void *)it.fn)) return FALSE;
            LRESULT r = 0;
            { tt::AppCall app; r = it.fn(0, nullptr, ICM_GETINFO_, (LPARAM)lpicinfo, (LPARAM)sizeof(*lpicinfo)); }
            if (r <= 0) return FALSE;
            uint32_t ft_cur = 0, fh_cur = 0;
            if (!tt_peek_u32(&lpicinfo->fccType, &ft_cur)) return FALSE;
            if (!ft_cur && !tt_poke(&lpicinfo->fccType, it.match_type)) return FALSE;
            if (!tt_peek_u32(&lpicinfo->fccHandler, &fh_cur)) return FALSE;
            if (!fh_cur && !tt_poke(&lpicinfo->fccHandler, it.match_handler)) return FALSE;
            return TRUE;
        }
        *lpicinfo = it.info;
        return TRUE;
    };

    InfoItem chosen{};
    bool found = false;
    if (by_index) {
        DWORD idx = 0;
        for (const auto &s : snap) {
            if (!s.enumerable) continue;
            if (idx++ == fccHandler) { chosen = s; found = true; break; }
        }
        snap.clear();
        snap.shrink_to_fit();
        return found ? emit_item(chosen) : FALSE;
    }

    DWORD fh = fourcc_lower(fccHandler);
    for (const auto &s : snap) {
        if (s.match_handler == fh) { chosen = s; found = true; break; }
    }
    snap.clear();
    snap.shrink_to_fit();
    if (found) return emit_item(chosen);

    /* Check registry / system.ini Drivers32 for direct FourCC lookup */
    std::u16string path;
    if (ft && lookup_drivers32_registry(ft, fh, path)) {
        lpicinfo->fccType = ft;
        lpicinfo->fccHandler = fh;
        copy_wstr_w(lpicinfo->szDriver, 128, (const WCHAR *)path.c_str());
        return TRUE;
    }
    lpicinfo->fccType = fccType;
    lpicinfo->fccHandler = fccHandler;
    return FALSE;
}

static WINAPI HANDLE tt_ICOpenFunction(DWORD fccType, DWORD fccHandler, UINT wMode, DRIVERPROC_ lpfnHandler)
{
    if (!tt_code_callable((const void *)lpfnHandler)) return nullptr;
    return open_with_proc(fourcc_lower(fccType), fourcc_lower(fccHandler), wMode, lpfnHandler, nullptr, {});
}

static WINAPI HANDLE tt_ICOpen(DWORD fccType, DWORD fccHandler, UINT wMode)
{
    DWORD ft = fourcc_lower(fccType);
    DWORD fh = fourcc_lower(fccHandler);
    if (!ft) return nullptr;

    /* Wildcard fccHandler == 0: open the first available codec of fccType that supports wMode */
    if (fh == 0) {
        for (DWORD idx = 0; ; idx++) {
            ICINFO_ info{};
            if (!tt_ICInfo(ft, idx, &info)) break;
            if (!info.fccHandler) continue;
            HANDLE h = tt_ICOpen(ft, info.fccHandler, wMode);
            if (h) return h;
        }
        return nullptr;
    }

    /* 1. User-installed codecs take precedence */
    InstalledCodec found{};
    bool has_inst = false;
    {
        tt::SysvScopedLock l(g_ic_lock);
        for (const auto &ic : g_installed) {
            if (ic.fccType == ft && ic.fccHandler == fh) {
                if ((ic.flags & ICINSTALL_DRIVER_) && !tt::try_str_reserve(found.driver_path, ic.driver_path.size()))
                    return nullptr;
                found.fccType = ic.fccType;
                found.fccHandler = ic.fccHandler;
                found.flags = ic.flags;
                found.proc = ic.proc;
                found.hdrv = ic.hdrv;
                if (ic.flags & ICINSTALL_DRIVER_) found.driver_path = ic.driver_path;
                has_inst = true;
                break;
            }
        }
    }
    if (has_inst) {
        if (found.flags & ICINSTALL_FUNCTION_) {
            if (!tt_code_callable((const void *)found.proc)) return nullptr;
            return open_with_proc(ft, fh, wMode, found.proc, nullptr, {});
        }
        if (found.flags & ICINSTALL_DRIVER_) {
            return open_dll_driver(ft, fh, wMode, found.driver_path);
        }
        if (found.flags & ICINSTALL_HDRV_) {
            auto *e = new (std::nothrow) HicEntry();
            if (!e) return nullptr;
            e->fccType = ft;
            e->fccHandler = fh;
            e->hdrv = found.hdrv;
            e->owns_hdrv = false;
            e->ready = true;
            tt::SysvScopedLock l(g_ic_lock);
            if (!tt::try_vec_grow(g_hics, g_hics.size() + 1)) {
                l.unlock();
                delete e;
                return nullptr;
            }
            if ((g_next_hic += 4) == 0) g_next_hic = 0x40410000u;
            HANDLE h = (HANDLE)g_next_hic;
            e->h = h;
            g_hics.push_back(e);
            return h;
        }
    }

    /* 2. Builtin codecs */
    DWORD match_fh = fh;
    if (fh == BI_RLE8_ || fh == BI_RLE4_) match_fh = FCC_MRLE;
    else if (fh == BI_BITFIELDS_) match_fh = FCC_DIB;
    for (const auto &b : builtin_codecs()) {
        if (b.fccType == ft && b.fccHandler == match_fh) {
            if (!builtin_available(b)) continue;
            return open_with_proc(ft, b.fccHandler, wMode, b.proc, nullptr, tt_ascii_to_u16(b.driver));
        }
    }

    /* 3. Registry / system.ini Drivers32 */
    std::u16string drv_path;
    if (lookup_drivers32_registry(ft, fh, drv_path)) {
        return open_dll_driver(ft, fh, wMode, drv_path);
    }

    return nullptr;
}

static WINAPI LRESULT tt_ICClose(HANDLE hic)
{
    drain_retired_hics();
    HicEntry *e = nullptr;
    bool now = false;
    tt::UnwindUndo undo_td(nullptr, [](void *p) { if (p) free_hic_entry_plain(static_cast<HicEntry *>(p)); }, true);
    {
        tt::SysvScopedLock l(g_ic_lock);
        e = find_hic_locked(hic);
        if (!e) return ICERR_BADHANDLE_;
        e->closing = true;
        now = (e->inflight == 0);
        if (now) undo_td.held(e);
    }
    if (now) teardown_hic(e, &undo_td);
    return ICERR_OK_;
}

static WINAPI LRESULT tt_ICSendMessage(HANDLE hic, UINT msg, DWORD_PTR dw1, DWORD_PTR dw2)
{
    drain_retired_hics();
    HicEntry *e = nullptr;
    DRIVERPROC_ proc = nullptr;
    DWORD_PTR drv_id = 0;
    HANDLE hdrv = nullptr;
    tt::UnwindUndo undo_inflight(nullptr, [](void *p) {
        if (!p) return;
        auto *he = static_cast<HicEntry *>(p);
        tt::PlainLock l(g_ic_lock);
        if (he->inflight > 0) he->inflight--;
        if (he->inflight == 0 && he->closing) {
            free_hic_entry_locked(he);
            he->next_retired = g_hic_retired;
            __atomic_store_n(&g_hic_retired, he, __ATOMIC_RELEASE);
            tt_retire_drain_mark(&g_msvfw32_drain_hook);
        }
    }, true);
    {
        tt::SysvScopedLock l(g_ic_lock);
        e = find_hic_locked(hic);
        if (!e) return ICERR_BADHANDLE_;
        e->inflight++;
        undo_inflight.held(e);
        proc = e->proc;
        drv_id = e->drv_id;
        hdrv = e->hdrv;
    }

    LRESULT r = ICERR_UNSUPPORTED_;
    if (hdrv) {
        auto send_drv = VFW_API("winmm", "SendDriverMessage", LRESULT (WINAPI *)(HANDLE, UINT, LPARAM, LPARAM));
        if (send_drv) r = send_drv(hdrv, msg, (LPARAM)dw1, (LPARAM)dw2);
    } else if (proc && tt_code_callable((const void *)proc)) {
        tt::AppCall app;
        r = proc(drv_id, hic, msg, (LPARAM)dw1, (LPARAM)dw2);
    }

    bool finish = false;
    {
        tt::SysvScopedLock l(g_ic_lock);
        e->inflight--;
        finish = (e->inflight == 0 && e->closing);
        if (!finish) undo_inflight.end();
    }
    if (finish) teardown_hic(e, &undo_inflight);
    return r;
}

static WINAPI LRESULT tt_ICGetInfo(HANDLE hic, ICINFO_ *picinfo, DWORD cb)
{
    if (!picinfo || cb < sizeof(DWORD) || !tt_mem_writable(picinfo, std::min<size_t>(cb, sizeof(ICINFO_)))) return 0;
    DWORD ft = 0, fh = 0;
    std::u16string drv_name;
    {
        tt::SysvScopedLock l(g_ic_lock);
        HicEntry *e = find_hic_locked(hic);
        if (!e) return (hic && cb >= sizeof(ICINFO_)) ? ICERR_BADHANDLE_ : 0;
        ft = e->fccType;
        fh = e->fccHandler;
        drv_name = e->driver_name;
    }

    size_t zero_n = std::min<size_t>(cb, sizeof(ICINFO_));
    memset(picinfo, 0, zero_n);
    picinfo->dwSize = (DWORD)zero_n;
    LRESULT r = tt_ICSendMessage(hic, ICM_GETINFO_, (DWORD_PTR)picinfo, (DWORD_PTR)cb);
    if (r <= 0) return 0;
    if (cb >= sizeof(ICINFO_)) {
        if (!picinfo->dwSize) picinfo->dwSize = sizeof(ICINFO_);
        if (!picinfo->fccType) picinfo->fccType = ft;
        if (!picinfo->fccHandler) picinfo->fccHandler = fh;
        if (!picinfo->dwVersionICM) picinfo->dwVersionICM = ICVERSION_;
        if (!picinfo->szDriver[0] && !drv_name.empty())
            copy_wstr_w(picinfo->szDriver, 128, (const WCHAR *)drv_name.c_str());
    }
    return r;
}

static HANDLE try_locate_handler(DWORD fccType, DWORD fccHandler, WORD wFlags,
                                 BITMAPINFOHEADER_ *lpbiIn, BITMAPINFOHEADER_ *lpbiOut)
{
    HANDLE hic = tt_ICOpen(fccType, fccHandler, wFlags);
    if (!hic) return nullptr;

    LRESULT qr = ICERR_OK_;
    switch (wFlags) {
    case ICMODE_COMPRESS_:
    case ICMODE_FASTCOMPRESS_:
        qr = tt_ICSendMessage(hic, ICM_COMPRESS_QUERY_, (DWORD_PTR)lpbiIn, (DWORD_PTR)lpbiOut);
        break;
    case ICMODE_DECOMPRESS_:
    case ICMODE_FASTDECOMPRESS_:
        qr = tt_ICSendMessage(hic, ICM_DECOMPRESS_QUERY_, (DWORD_PTR)lpbiIn, (DWORD_PTR)lpbiOut);
        break;
    case ICMODE_DRAW_:
        qr = tt_ICSendMessage(hic, ICM_DRAW_QUERY_, (DWORD_PTR)lpbiIn, 0);
        break;
    case ICMODE_QUERY_:
        qr = ICERR_OK_;
        break;
    default:
        qr = tt_ICSendMessage(hic, ICM_DECOMPRESS_QUERY_, (DWORD_PTR)lpbiIn, (DWORD_PTR)lpbiOut);
        break;
    }
    if (qr == ICERR_OK_) return hic;
    tt_ICClose(hic);
    return nullptr;
}

static WINAPI HANDLE tt_ICLocate(DWORD fccType, DWORD fccHandler, BITMAPINFOHEADER_ *lpbiIn,
                                 BITMAPINFOHEADER_ *lpbiOut, WORD wFlags)
{
    if (lpbiIn && !tt_mem_readable(lpbiIn, sizeof(BITMAPINFOHEADER_))) return nullptr;
    if (lpbiOut && !tt_mem_readable(lpbiOut, sizeof(BITMAPINFOHEADER_))) return nullptr;
    DWORD ft = fourcc_lower(fccType);
    if (!ft) ft = ICTYPE_VIDEO_;

    /* 1. Direct handler request (for BI_RGB decompress with FCC_DIB, let step 2 try FCC_MRLE first per msrle.c:146) */
    bool defer_dib_rgb = (wFlags != ICMODE_COMPRESS_ && wFlags != ICMODE_FASTCOMPRESS_) &&
                         fourcc_lower(fccHandler) == FCC_DIB &&
                         lpbiIn && lpbiIn->biSize >= sizeof(BITMAPINFOHEADER_) &&
                         lpbiIn->biCompression == BI_RGB_;
    if (fccHandler && !defer_dib_rgb) {
        if (HANDLE h = try_locate_handler(ft, fccHandler, wFlags, lpbiIn, lpbiOut)) return h;
    }

    /* 2. Infer handler from input/output biCompression */
    if (lpbiIn && lpbiIn->biSize >= sizeof(BITMAPINFOHEADER_)) {
        DWORD comp = lpbiIn->biCompression;
        DWORD cand = 0;
        if (wFlags == ICMODE_COMPRESS_ || wFlags == ICMODE_FASTCOMPRESS_) {
            if (lpbiOut && lpbiOut->biSize >= sizeof(BITMAPINFOHEADER_)) {
                DWORD ocomp = lpbiOut->biCompression;
                if (ocomp == BI_RLE8_ || ocomp == BI_RLE4_) cand = FCC_MRLE;
                else if (ocomp == BI_RGB_) cand = FCC_DIB;
                else cand = ocomp;
            }
        } else {
            if (comp == BI_RLE8_ || comp == BI_RLE4_ || comp == BI_RGB_) cand = FCC_MRLE;
            else if (comp == BI_BITFIELDS_) cand = FCC_DIB;
            else cand = comp;
        }
        if (cand && fourcc_lower(cand) != fourcc_lower(fccHandler)) {
            if (HANDLE h = try_locate_handler(ft, cand, wFlags, lpbiIn, lpbiOut)) return h;
        }
    }

    /* 3. Enumerate installed & builtin codecs */
    for (DWORD idx = 0; ; idx++) {
        ICINFO_ info{};
        if (!tt_ICInfo(ft, idx, &info)) break;
        if (!info.fccHandler) continue;
        if (HANDLE h = try_locate_handler(ft, info.fccHandler, wFlags, lpbiIn, lpbiOut)) return h;
    }
    return nullptr;
}

static WINAPI HANDLE tt_ICGetDisplayFormat(HANDLE hic, BITMAPINFOHEADER_ *lpbiIn, BITMAPINFOHEADER_ *lpbiOut,
                                           int BitDepth, int dx, int dy)
{
    if (!lpbiIn || !lpbiOut || !tt_mem_writable(lpbiOut, sizeof(BITMAPINFOHEADER_))) return nullptr;
    uint32_t iw = 0, ih = 0;
    if (!dib_dims(lpbiIn, &iw, &ih)) return nullptr;

    bool opened_here = false;
    if (!hic) {
        hic = tt_ICLocate(ICTYPE_VIDEO_, 0, lpbiIn, nullptr, ICMODE_DECOMPRESS_);
        if (!hic) return nullptr;
        opened_here = true;
    }

    int target_w = (dx > 0 && dy > 0) ? dx : lpbiIn->biWidth;
    int target_h = (dx > 0 && dy > 0) ? dy : lpbiIn->biHeight;
    uint64_t abs_tw = target_w < 0 ? (uint64_t)(-(int64_t)target_w) : (uint64_t)target_w;
    uint64_t abs_th = target_h < 0 ? (uint64_t)(-(int64_t)target_h) : (uint64_t)target_h;
    if (abs_tw == 0 || abs_tw > (uint64_t)INT32_MAX || abs_th == 0 || abs_th > (uint64_t)INT32_MAX) {
        if (opened_here) tt_ICClose(hic);
        return nullptr;
    }

    /* Windows ICGetDisplayFormat copies *lpbiIn into *lpbiOut (preserving biPlanes, pels, clr*)
     * and passes lpbiOut directly to ICM_DECOMPRESS_QUERY / GET_FORMAT / GET_PALETTE. */
    *lpbiOut = *lpbiIn;
    lpbiOut->biSize = sizeof(BITMAPINFOHEADER_);

    auto try_one = [&](int w, int h, WORD bpp, DWORD comp) -> bool {
        uint64_t aw = w < 0 ? (uint64_t)(-(int64_t)w) : (uint64_t)w;
        uint64_t ah = h < 0 ? (uint64_t)(-(int64_t)h) : (uint64_t)h;
        if (aw == 0 || aw > (uint64_t)INT32_MAX || ah == 0 || ah > (uint64_t)INT32_MAX) return false;
        size_t stride = 0;
        if (!dib_stride((int32_t)aw, bpp, &stride)) return false;
        uint64_t img_sz = 0;
        if (!tt_dib_bytes(stride, ah, &img_sz, UINT32_MAX) || img_sz == 0) return false;
        lpbiOut->biWidth = w;
        lpbiOut->biHeight = h;
        lpbiOut->biBitCount = bpp;
        lpbiOut->biCompression = comp;
        lpbiOut->biSizeImage = (DWORD)img_sz;
        return tt_ICSendMessage(hic, ICM_DECOMPRESS_QUERY_, (DWORD_PTR)lpbiIn, (DWORD_PTR)lpbiOut) == ICERR_OK_;
    };

    auto try_depths = [&](int w, int h, int min_bpp) -> bool {
        int bpp = min_bpp ? min_bpp : 32;
        if (try_one(w, h, (WORD)bpp, BI_RGB_)) return true;
        if (bpp <= 16) {
            if (bpp != 16 && try_one(w, h, 16, BI_RGB_)) return true;
            if (try_one(w, h, 16, BI_BITFIELDS_)) return true;
        }
        if (bpp <= 24 && bpp != 24 && try_one(w, h, 24, BI_RGB_)) return true;
        if (bpp <= 32 && bpp != 32 && try_one(w, h, 32, BI_RGB_)) return true;
        return false;
    };

    bool found = try_depths(target_w, target_h, BitDepth);
    if (!found && (target_w != lpbiIn->biWidth || target_h != lpbiIn->biHeight)) {
        found = try_depths(lpbiIn->biWidth, lpbiIn->biHeight, BitDepth);
    }
    if (!found) {
        if (tt_ICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT_, (DWORD_PTR)lpbiIn, (DWORD_PTR)lpbiOut) == ICERR_OK_) {
            found = true;
        }
    }
    if (found) {
        if (lpbiOut->biBitCount == 8)
            tt_ICSendMessage(hic, ICM_DECOMPRESS_GET_PALETTE_, (DWORD_PTR)lpbiIn, (DWORD_PTR)lpbiOut);
        return hic;
    }

    if (opened_here) tt_ICClose(hic);
    return nullptr;
}

static CDECL DWORD tt_ICCompress(HANDLE hic, DWORD dwFlags, BITMAPINFOHEADER_ *lpbiOutput, void *lpData,
                                 BITMAPINFOHEADER_ *lpbiInput, void *lpBits, DWORD *lpckid, DWORD *lpdwFlags,
                                 LONG lFrameNum, DWORD dwFrameSize, DWORD dwQuality,
                                 BITMAPINFOHEADER_ *lpbiPrev, void *lpPrev)
{
    ICCOMPRESS_ icc{};
    icc.dwFlags = dwFlags;
    icc.lpbiOutput = lpbiOutput;
    icc.lpOutput = lpData;
    icc.lpbiInput = lpbiInput;
    icc.lpInput = lpBits;
    icc.lpckid = lpckid;
    icc.lpdwFlags = lpdwFlags;
    icc.lFrameNum = lFrameNum;
    icc.dwFrameSize = dwFrameSize;
    icc.dwQuality = dwQuality;
    icc.lpbiPrev = lpbiPrev;
    icc.lpPrev = lpPrev;
    return (DWORD)tt_ICSendMessage(hic, ICM_COMPRESS_, (DWORD_PTR)&icc, sizeof(icc));
}

static CDECL DWORD tt_ICDecompress(HANDLE hic, DWORD dwFlags, BITMAPINFOHEADER_ *lpbiFormat, void *lpData,
                                   BITMAPINFOHEADER_ *lpbi, void *lpBits)
{
    ICDECOMPRESS_ icd{};
    icd.dwFlags = dwFlags;
    icd.lpbiInput = lpbiFormat;
    icd.lpInput = lpData;
    icd.lpbiOutput = lpbi;
    icd.lpOutput = lpBits;
    icd.ckid = 0;
    return (DWORD)tt_ICSendMessage(hic, ICM_DECOMPRESS_, (DWORD_PTR)&icd, sizeof(icd));
}

static CDECL DWORD tt_ICDrawBegin(HANDLE hic, DWORD dwFlags, HANDLE hpal, HWND hwnd, HDC hdc,
                                  int xDst, int yDst, int dxDst, int dyDst, BITMAPINFOHEADER_ *lpbi,
                                  int xSrc, int ySrc, int dxSrc, int dySrc, DWORD dwRate, DWORD dwScale)
{
    ICDRAWBEGIN_ icdb{};
    icdb.dwFlags = dwFlags;
    icdb.hpal = hpal;
    icdb.hwnd = hwnd;
    icdb.hdc = hdc;
    icdb.xDst = xDst;
    icdb.yDst = yDst;
    icdb.dxDst = dxDst;
    icdb.dyDst = dyDst;
    icdb.lpbi = lpbi;
    icdb.xSrc = xSrc;
    icdb.ySrc = ySrc;
    icdb.dxSrc = dxSrc;
    icdb.dySrc = dySrc;
    icdb.dwRate = dwRate;
    icdb.dwScale = dwScale;
    return (DWORD)tt_ICSendMessage(hic, ICM_DRAW_BEGIN_, (DWORD_PTR)&icdb, sizeof(icdb));
}

static CDECL DWORD tt_ICDraw(HANDLE hic, DWORD dwFlags, void *lpFormat, void *lpData, DWORD cbData, LONG lTime)
{
    ICDRAW_ icd{};
    icd.dwFlags = dwFlags;
    icd.lpFormat = lpFormat;
    icd.lpData = lpData;
    icd.cbData = cbData;
    icd.lTime = lTime;
    return (DWORD)tt_ICSendMessage(hic, ICM_DRAW_, (DWORD_PTR)&icd, sizeof(icd));
}

/* The program's header with its masks and colours, read once: every message of a call gets the same one. Empty: not one. */
static std::vector<uint8_t> dib_header_copy(const BITMAPINFO_ *bi)
{
    BITMAPINFOHEADER_ h = {};
    if (!bi || !tt_peek_copy(&h, bi, sizeof h)) return {};
    size_t need = dib_header_bytes(&h);
    if (!need || !tt_mem_readable(bi, need)) return {};
    std::vector<uint8_t> v;
    if (!tt::try_vec_grow(v, need)) return {};
    v.resize(need);
    if (!tt_peek_copy(v.data(), bi, v.size())) v.clear();
    if (v.size()) memcpy(v.data(), &h, sizeof h);
    return v;
}
static WINAPI HANDLE tt_ICImageDecompress(HANDLE hic, UINT uiFlags, BITMAPINFO_ *lpbiIn, void *lpBits, BITMAPINFO_ *lpbiOut)
{
    (void)uiFlags;
    if (!lpbiIn) return nullptr;
    tt::CallRefs refs;
    uint8_t *in_hdr = nullptr;
    size_t in_hdr_sz = 0;
    {
        std::vector<uint8_t> tmp = dib_header_copy(lpbiIn);
        if (tmp.empty()) return nullptr;
        in_hdr_sz = tmp.size();
        in_hdr = (uint8_t *)tt_heap_alloc(in_hdr_sz, false);
        if (!in_hdr) return nullptr;
        memcpy(in_hdr, tmp.data(), in_hdr_sz);
        refs.hold(in_hdr, [](void *p) { tt_heap_free(p); });
    }
    if (!lpBits) lpBits = (uint8_t *)lpbiIn + in_hdr_sz;
    auto *in_bi = (BITMAPINFOHEADER_ *)in_hdr;

    uint8_t *out_hdr_buf = nullptr;
    size_t out_hdr_sz = 0;
    if (lpbiOut) {
        std::vector<uint8_t> tmp = dib_header_copy(lpbiOut);
        if (tmp.empty()) return nullptr;
        out_hdr_sz = tmp.size();
        out_hdr_buf = (uint8_t *)tt_heap_alloc(out_hdr_sz, false);
        if (!out_hdr_buf) return nullptr;
        memcpy(out_hdr_buf, tmp.data(), out_hdr_sz);
        refs.hold(out_hdr_buf, [](void *p) { tt_heap_free(p); });
    }
    bool opened_here = false;
    if (!hic) {
        hic = tt_ICLocate(ICTYPE_VIDEO_, 0, in_bi, out_hdr_buf ? (BITMAPINFOHEADER_ *)out_hdr_buf : nullptr, ICMODE_DECOMPRESS_);
        if (!hic) return nullptr;
        opened_here = true;
        refs.hold(hic, [](void *p) { tt_ICClose((HANDLE)p); });
    }

    if (!lpbiOut) {
        LRESULT sz = tt_ICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT_, (DWORD_PTR)in_bi, 0);
        if (sz < (LRESULT)sizeof(BITMAPINFOHEADER_) || !tt::can_alloc_hw((size_t)sz)) return nullptr;
        out_hdr_sz = (size_t)sz;
        out_hdr_buf = (uint8_t *)tt_heap_alloc(out_hdr_sz, true);
        if (!out_hdr_buf) return nullptr;
        refs.hold(out_hdr_buf, [](void *p) { tt_heap_free(p); });
        if (tt_ICSendMessage(hic, ICM_DECOMPRESS_GET_FORMAT_, (DWORD_PTR)in_bi, (DWORD_PTR)out_hdr_buf) != ICERR_OK_)
            return nullptr;
    }

    auto *out_bi = (BITMAPINFOHEADER_ *)out_hdr_buf;
    size_t img_bytes = 0;
    if (!dib_image_bytes(out_bi, &img_bytes)) return nullptr;
    out_bi->biSizeImage = (DWORD)img_bytes;
    size_t total_sz = 0;
    if (!tt::checked_add(out_hdr_sz, img_bytes, &total_sz)) return nullptr;

    HANDLE hmem = tt_GlobalAlloc(GMEM_MOVEABLE_ | GMEM_ZEROINIT_, (SIZE_T)total_sz);
    if (!hmem) return nullptr;
    refs.hold(hmem, [](void *p) { tt_GlobalFree((HANDLE)p); });
    uint8_t *dst = (uint8_t *)tt_GlobalLock(hmem);
    if (!dst) return nullptr;
    refs.hold(hmem, [](void *p) { tt_GlobalUnlock((HANDLE)p); });
    memcpy(dst, out_hdr_buf, out_hdr_sz);
    auto *dst_bi = (BITMAPINFOHEADER_ *)dst;
    void *dst_bits = dst + out_hdr_sz;

    LRESULT br = tt_ICSendMessage(hic, ICM_DECOMPRESS_BEGIN_, (DWORD_PTR)in_bi, (DWORD_PTR)dst_bi);
    DWORD dr = (DWORD)br;
    if (br == ICERR_OK_) {
        refs.hold(hic, [](void *p) { tt_ICSendMessage((HANDLE)p, ICM_DECOMPRESS_END_, 0, 0); });
        dr = tt_ICDecompress(hic, 0, in_bi, lpBits, dst_bi, dst_bits);
        refs.undo(hic); /* ICM_DECOMPRESS_END_ */
    }
    refs.undo(hmem); /* tt_GlobalUnlock */
    if (opened_here) refs.undo(hic); /* tt_ICClose */
    if (dr != ICERR_OK_) return nullptr;
    refs.give(hmem);
    return hmem;
}

static WINAPI HANDLE tt_ICImageCompress(HANDLE hic, UINT uiFlags, BITMAPINFO_ *lpbiIn, void *lpBits,
                                        BITMAPINFO_ *lpbiOut, LONG lQuality, LONG *plSize)
{
    (void)uiFlags;
    if (!hic || !lpbiIn) return nullptr;
    if (plSize && !tt_mem_writable(plSize, sizeof(LONG))) return nullptr;
    LONG in_pl_size = 0;
    if (plSize && !tt_peek_copy(&in_pl_size, plSize, sizeof(LONG))) return nullptr;

    tt::CallRefs refs;
    uint8_t *in_hdr = nullptr;
    size_t in_hdr_sz = 0;
    {
        std::vector<uint8_t> tmp = dib_header_copy(lpbiIn);
        if (tmp.empty()) return nullptr;
        in_hdr_sz = tmp.size();
        in_hdr = (uint8_t *)tt_heap_alloc(in_hdr_sz, false);
        if (!in_hdr) return nullptr;
        memcpy(in_hdr, tmp.data(), in_hdr_sz);
        refs.hold(in_hdr, [](void *p) { tt_heap_free(p); });
    }
    if (!lpBits) lpBits = (uint8_t *)lpbiIn + in_hdr_sz;
    auto *in_bi = (BITMAPINFOHEADER_ *)in_hdr;

    uint8_t *out_hdr_buf = nullptr;
    size_t out_hdr_sz = 0;
    if (lpbiOut) {
        std::vector<uint8_t> tmp = dib_header_copy(lpbiOut);
        if (tmp.empty()) return nullptr;
        out_hdr_sz = tmp.size();
        out_hdr_buf = (uint8_t *)tt_heap_alloc(out_hdr_sz, false);
        if (!out_hdr_buf) return nullptr;
        memcpy(out_hdr_buf, tmp.data(), out_hdr_sz);
        refs.hold(out_hdr_buf, [](void *p) { tt_heap_free(p); });
    } else {
        LRESULT sz = tt_ICSendMessage(hic, ICM_COMPRESS_GET_FORMAT_, (DWORD_PTR)in_bi, 0);
        if (sz < (LRESULT)sizeof(BITMAPINFOHEADER_) || !tt::can_alloc_hw((size_t)sz)) return nullptr;
        out_hdr_sz = (size_t)sz;
        out_hdr_buf = (uint8_t *)tt_heap_alloc(out_hdr_sz, true);
        if (!out_hdr_buf) return nullptr;
        refs.hold(out_hdr_buf, [](void *p) { tt_heap_free(p); });
        if (tt_ICSendMessage(hic, ICM_COMPRESS_GET_FORMAT_, (DWORD_PTR)in_bi, (DWORD_PTR)out_hdr_buf) != ICERR_OK_)
            return nullptr;
    }

    auto *out_bi = (BITMAPINFOHEADER_ *)out_hdr_buf;
    LRESULT max_sz = tt_ICSendMessage(hic, ICM_COMPRESS_GET_SIZE_, (DWORD_PTR)in_bi, (DWORD_PTR)out_bi);
    if (max_sz <= 0) return nullptr;

    size_t total_sz = 0;
    if (!tt::checked_add(out_hdr_sz, (size_t)max_sz, &total_sz)) return nullptr;

    HANDLE hmem = tt_GlobalAlloc(GMEM_MOVEABLE_ | GMEM_ZEROINIT_, (SIZE_T)total_sz);
    if (!hmem) return nullptr;
    refs.hold(hmem, [](void *p) { tt_GlobalFree((HANDLE)p); });
    uint8_t *dst = (uint8_t *)tt_GlobalLock(hmem);
    if (!dst) return nullptr;
    refs.hold(hmem, [](void *p) { tt_GlobalUnlock((HANDLE)p); });
    memcpy(dst, out_hdr_buf, out_hdr_sz);
    auto *dst_bi = (BITMAPINFOHEADER_ *)dst;
    void *dst_bits = dst + out_hdr_sz;

    DWORD ckid = 0, flags = 0;
    DWORD frame_sz = in_pl_size > 0 ? (DWORD)in_pl_size : 0;
    DWORD qual = (lQuality < 0) ? 7500u : (DWORD)lQuality;

    LRESULT br = tt_ICSendMessage(hic, ICM_COMPRESS_BEGIN_, (DWORD_PTR)in_bi, (DWORD_PTR)dst_bi);
    DWORD cr = (DWORD)br;
    if (br == ICERR_OK_) {
        refs.hold(hic, [](void *p) { tt_ICSendMessage((HANDLE)p, ICM_COMPRESS_END_, 0, 0); });
        cr = tt_ICCompress(hic, ICCOMPRESS_KEYFRAME_, dst_bi, dst_bits, in_bi, lpBits,
                           &ckid, &flags, 0, frame_sz, qual, nullptr, nullptr);
        refs.undo(hic); /* ICM_COMPRESS_END_ */
    }

    DWORD final_sz = dst_bi->biSizeImage;
    refs.undo(hmem); /* tt_GlobalUnlock */
    if (cr != ICERR_OK_) return nullptr;
    if (plSize) (void)tt_poke(plSize, (LONG)final_sz);
    refs.give(hmem);
    return hmem;
}

static WINAPI BOOL tt_ICCompressorChoose(HWND hwnd, UINT uiFlags, void *pvIn, void *lpData, COMPVARS_ *pc, char *lpszTitle)
{
    (void)hwnd; (void)uiFlags; (void)pvIn; (void)lpData; (void)lpszTitle;
    COMPVARS_ snap = {};
    if (!pc || !tt_peek_copy(&snap, pc, sizeof(COMPVARS_)) || snap.cbSize < (LONG)sizeof(COMPVARS_)) return FALSE;
    /* No interactive Win95 codec dialog in headless mode; report cancel cleanly */
    return FALSE;
}

static WINAPI void tt_ICSeqCompressFrameEnd(COMPVARS_ *pc);

static WINAPI BOOL tt_ICSeqCompressFrameStart(COMPVARS_ *pc, BITMAPINFO_ *lpbiIn)
{
    COMPVARS_ snap = {};
    if (!pc || !tt_mem_writable(pc, sizeof(COMPVARS_)) || !tt_peek_copy(&snap, pc, sizeof(COMPVARS_))) return FALSE;
    if (snap.cbSize < (LONG)sizeof(COMPVARS_) || !snap.hic || !lpbiIn) return FALSE;
    const std::vector<uint8_t> in_hdr = dib_header_copy(lpbiIn);
    if (in_hdr.empty()) return FALSE;

    if (snap.lpbiIn || snap.lpBitsOut || snap.lpBitsPrev) {
        tt_ICSeqCompressFrameEnd(pc);
        if (!tt_peek_copy(&snap, pc, sizeof(COMPVARS_))) return FALSE;
    }

    tt::CallRefs refs;
    auto *bi_in = (BITMAPINFO_ *)tt_GlobalAlloc(GPTR_, in_hdr.size());
    if (!bi_in) return FALSE;
    refs.hold(bi_in, [](void *p) { tt_GlobalFree((HANDLE)p); });
    memcpy(bi_in, in_hdr.data(), in_hdr.size());

    BITMAPINFO_ *bi_out = snap.lpbiOut;
    bool alloc_out = false;
    if (!bi_out) {
        LRESULT sz = tt_ICSendMessage(snap.hic, ICM_COMPRESS_GET_FORMAT_, (DWORD_PTR)&bi_in->bmiHeader, 0);
        if (sz < (LRESULT)sizeof(BITMAPINFOHEADER_) || !tt::can_alloc_hw((size_t)sz)) return FALSE;
        bi_out = (BITMAPINFO_ *)tt_GlobalAlloc(GPTR_, (SIZE_T)sz);
        if (!bi_out) return FALSE;
        alloc_out = true;
        refs.hold(bi_out, [](void *p) { tt_GlobalFree((HANDLE)p); });
        if (tt_ICSendMessage(snap.hic, ICM_COMPRESS_GET_FORMAT_, (DWORD_PTR)&bi_in->bmiHeader, (DWORD_PTR)&bi_out->bmiHeader) != ICERR_OK_)
            return FALSE;
    } else if (!tt_mem_readable(bi_out, sizeof(BITMAPINFOHEADER_))) {
        return FALSE;
    }

    LRESULT max_sz = tt_ICSendMessage(snap.hic, ICM_COMPRESS_GET_SIZE_, (DWORD_PTR)&bi_in->bmiHeader, (DWORD_PTR)&bi_out->bmiHeader);
    if (max_sz <= 0) return FALSE;

    void *bits_out = (void *)tt_GlobalAlloc(GPTR_, (SIZE_T)max_sz);
    if (!bits_out) return FALSE;
    refs.hold(bits_out, [](void *p) { tt_GlobalFree((HANDLE)p); });

    if (tt_ICSendMessage(snap.hic, ICM_COMPRESS_BEGIN_, (DWORD_PTR)&bi_in->bmiHeader, (DWORD_PTR)&bi_out->bmiHeader) != ICERR_OK_)
        return FALSE;

    snap.lpbiIn = bi_in;
    snap.lpbiOut = bi_out;
    snap.lpBitsOut = bits_out;
    snap.lpBitsPrev = nullptr;
    snap.lFrame = 0;
    snap.lKeyCount = 0;
    snap.dwFlags |= ICMF_COMPVARS_VALID_;
    if (!tt_poke_copy(pc, &snap, sizeof(COMPVARS_))) {
        tt_ICSendMessage(snap.hic, ICM_COMPRESS_END_, 0, 0);
        return FALSE;
    }
    refs.give(bits_out);
    if (alloc_out) refs.give(bi_out);
    refs.give(bi_in);
    return TRUE;
}

static WINAPI void *tt_ICSeqCompressFrame(COMPVARS_ *pc, UINT uiFlags, void *lpBits, BOOL *pfKey, LONG *plSize)
{
    (void)uiFlags;
    COMPVARS_ snap = {};
    if (!pc || !tt_mem_writable(pc, sizeof(COMPVARS_)) || !tt_peek_copy(&snap, pc, sizeof(COMPVARS_))) return nullptr;
    if (!snap.hic || !snap.lpbiIn || !snap.lpbiOut || !snap.lpBitsOut || !lpBits) return nullptr;
    if (!tt_mem_readable(snap.lpbiIn, sizeof(BITMAPINFOHEADER_)) || !tt_mem_writable(snap.lpbiOut, sizeof(BITMAPINFOHEADER_))) return nullptr;
    if (pfKey && !tt_mem_writable(pfKey, sizeof(BOOL))) return nullptr;
    if (plSize && !tt_mem_writable(plSize, sizeof(LONG))) return nullptr;
    LONG in_pl_size = 0;
    if (plSize && !tt_peek_copy(&in_pl_size, plSize, sizeof(LONG))) return nullptr;

    BOOL want_key = (snap.lFrame == 0) || (snap.lKey > 0 && (snap.lFrame % snap.lKey) == 0);
    DWORD ckid = 0, flags = 0;
    DWORD frame_sz = in_pl_size > 0 ? (DWORD)in_pl_size : 0;
    DWORD qual = (snap.lQ < 0) ? 7500u : (DWORD)snap.lQ;

    DWORD r = tt_ICCompress(snap.hic, want_key ? ICCOMPRESS_KEYFRAME_ : 0,
                            &snap.lpbiOut->bmiHeader, snap.lpBitsOut,
                            &snap.lpbiIn->bmiHeader, lpBits,
                            &ckid, &flags, snap.lFrame, frame_sz, qual,
                            nullptr, nullptr);
    if (r != ICERR_OK_) return nullptr;

    LONG next_frame = snap.lFrame + 1;
    (void)tt_poke(&pc->lFrame, next_frame);
    if (pfKey) (void)tt_poke(pfKey, (BOOL)((flags & AVIIF_KEYFRAME_) ? TRUE : FALSE));
    DWORD out_sz = 0;
    if (plSize && tt_peek_copy(&out_sz, &snap.lpbiOut->bmiHeader.biSizeImage, sizeof(DWORD)))
        (void)tt_poke(plSize, (LONG)out_sz);
    return snap.lpBitsOut;
}

static WINAPI void tt_ICSeqCompressFrameEnd(COMPVARS_ *pc)
{
    COMPVARS_ snap = {};
    if (!pc || !tt_mem_writable(pc, sizeof(COMPVARS_)) || !tt_peek_copy(&snap, pc, sizeof(COMPVARS_))) return;
    if (snap.hic && (snap.lpbiIn || snap.lpBitsOut)) tt_ICSendMessage(snap.hic, ICM_COMPRESS_END_, 0, 0);
    if (snap.lpbiIn) { tt_GlobalFree(snap.lpbiIn); (void)tt_poke(&pc->lpbiIn, (BITMAPINFO_ *)nullptr); }
    if (snap.lpBitsOut) { tt_GlobalFree(snap.lpBitsOut); (void)tt_poke(&pc->lpBitsOut, (void *)nullptr); }
    if (snap.lpBitsPrev) { tt_GlobalFree(snap.lpBitsPrev); (void)tt_poke(&pc->lpBitsPrev, (void *)nullptr); }
}

static WINAPI void tt_ICCompressorFree(COMPVARS_ *pc)
{
    COMPVARS_ snap = {};
    if (!pc || !tt_mem_writable(pc, sizeof(COMPVARS_)) || !tt_peek_copy(&snap, pc, sizeof(COMPVARS_))) return;
    tt_ICSeqCompressFrameEnd(pc);
    if (!tt_peek_copy(&snap, pc, sizeof(COMPVARS_))) return;
    if (snap.hic) { tt_ICClose(snap.hic); (void)tt_poke(&pc->hic, (HANDLE)nullptr); }
    if (snap.lpbiOut) { tt_GlobalFree(snap.lpbiOut); (void)tt_poke(&pc->lpbiOut, (BITMAPINFO_ *)nullptr); }
    if (snap.lpState) { tt_GlobalFree(snap.lpState); (void)tt_poke(&pc->lpState, (void *)nullptr); (void)tt_poke(&pc->cbState, (LONG)0); }
    DWORD fl = snap.dwFlags & ~ICMF_COMPVARS_VALID_;
    (void)tt_poke(&pc->dwFlags, fl);
}

/* ------------------------------------------------------------------ DrawDib* APIs */

static WINAPI HANDLE tt_DrawDibOpen(void)
{
    auto *dd = new (std::nothrow) DrawDibState();
    if (!dd) return nullptr;
    HANDLE h = nullptr;
    {
        tt::SysvScopedLock l(g_dd_lock);
        if (!tt::try_vec_grow(g_dds, g_dds.size() + 1)) {
            l.unlock();
            delete dd;
            return nullptr;
        }
        if ((g_next_dd += 4) == 0) g_next_dd = 0x40420000u;
        h = (HANDLE)g_next_dd;
        dd->h = h;
        g_dds.push_back(dd);
    }
    return h;
}

static WINAPI BOOL tt_DrawDibClose(HANDLE hdd)
{
    DrawDibState *dd = nullptr;
    bool now = false;
    tt::UnwindUndo undo_dd(nullptr, [](void *p) { retire_dd_plain(static_cast<DrawDibState *>(p)); }, true);
    {
        tt::SysvScopedLock l(g_dd_lock);
        for (auto it = g_dds.begin(); it != g_dds.end(); ++it) {
            if ((*it)->h == hdd && !(*it)->closing) {
                dd = *it;
                dd->closing = true;
                now = (dd->inflight == 0);
                if (now) { g_dds.erase(it); undo_dd.held(dd); }
                break;
            }
        }
    }
    if (!dd) return FALSE;
    if (now) teardown_dd(dd, &undo_dd);
    return TRUE;
}

static WINAPI BOOL tt_DrawDibEnd(HANDLE hdd)
{
    DdRef ref(hdd);
    if (!ref.ptr) return FALSE;
    DdHic *old_hic = nullptr;
    HANDLE old_pal = nullptr;
    {
        tt::UnwindLock op(ref.ptr->op_mtx);
        DrawDibState *dd = ref.ptr;
        old_hic = dd->hic_obj;
        dd->hic_obj = nullptr;
        if (dd->own_pal && dd->hpal) { old_pal = dd->hpal; dd->hpal = nullptr; dd->own_pal = false; }
        dd->begun = false;
        dd->has_frame = false;
        dd->frame_buf.reset();
        dd->bi_in_buf.clear();
        dd->bi_out_buf.reset();
    }
    if (old_hic) old_hic->release();
    if (old_pal) {
        auto del_obj = VFW_API("gdi32", "DeleteObject", BOOL (WINAPI *)(HANDLE));
        if (del_obj) del_obj(old_pal);
    }
    return TRUE;
}

/* Copy and validate a guest BITMAPINFOHEADER + palette/bitfields outside op_mtx so an SEH fault can never leak op_mtx. */
static bool copy_guest_dib_header(const BITMAPINFOHEADER_ *lpbi, std::vector<uint8_t> &out)
{
    if (!lpbi) return false;
    uint32_t iw = 0, ih = 0;
    bool in_td = false;
    /* Windows DrawDib rejects negative or zero biWidth / biHeight (top-down DIBs fail) */
    if (!dib_dims(lpbi, &iw, &ih, &in_td) || in_td) return false;
    size_t in_hdr_sz = dib_header_bytes(lpbi);
    if (!in_hdr_sz || !tt_mem_readable(lpbi, in_hdr_sz)) return false;
    if (!tt::try_vec_grow(out, in_hdr_sz)) return false;
    out.resize(in_hdr_sz);
    if (!tt_probe_peek_copy(out.data(), lpbi, in_hdr_sz)) return false;
    const auto *snap = (const BITMAPINFOHEADER_ *)out.data();
    if (!dib_dims(snap, &iw, &ih, &in_td) || in_td) return false;
    size_t snap_sz = dib_header_bytes(snap);
    if (!snap_sz || snap_sz > out.size()) return false;
    out.resize(snap_sz);
    return true;
}

struct DrawDibBeginPrep {
    int dxDst = 0, dyDst = 0;
    int dxSrc = 0, dySrc = 0;
    DdHic *new_hic = nullptr;
    HANDLE new_pal = nullptr;
    std::vector<uint8_t> new_bi_in;
    uint8_t *g_bi_out = nullptr;
    size_t g_bi_out_sz = 0;
};

/* Prepare DrawDibBegin state strictly OFF op_mtx (guest codec calls, BoxVec/CallRefs, allocations). */
static BOOL drawdib_prepare_begin(int dxDst, int dyDst,
                                  const std::vector<uint8_t> &bi_snap,
                                  int dxSrc, int dySrc,
                                  DrawDibBeginPrep &prep,
                                  tt::CallRefs &prep_refs)
{
    if (bi_snap.size() < sizeof(BITMAPINFOHEADER_)) return FALSE;
    auto *lpbi = (BITMAPINFOHEADER_ *)const_cast<uint8_t *>(bi_snap.data());
    uint32_t iw = 0, ih = 0;
    bool in_td = false;
    if (!dib_dims(lpbi, &iw, &ih, &in_td) || in_td) return FALSE;
    size_t in_hdr_sz = dib_header_bytes(lpbi);
    if (!in_hdr_sz || in_hdr_sz > bi_snap.size()) return FALSE;

    if (dxSrc == -1 || dxSrc == 0) dxSrc = (int)iw;
    if (dySrc == -1 || dySrc == 0) dySrc = (int)ih;
    if (dxDst == -1) dxDst = dxSrc;
    if (dyDst == -1) dyDst = dySrc;
    if (dxSrc < 0 || dySrc < 0 || dxDst < 0 || dyDst < 0) return FALSE;

    tt::BoxVec<uint8_t> new_bi_out_box;
    if (!new_bi_out_box.v) return FALSE;
    std::vector<uint8_t> &new_bi_out = *new_bi_out_box.v;
    DdHic *new_hic = nullptr;
    HANDLE new_pal = nullptr;

    if (lpbi->biCompression == BI_RGB_ || lpbi->biCompression == BI_BITFIELDS_) {
        size_t img_bytes = 0;
        if (!dib_image_bytes(lpbi, &img_bytes)) return FALSE;
        if (!tt::try_vec_grow(new_bi_out, in_hdr_sz)) return FALSE;
        new_bi_out.assign(bi_snap.begin(), bi_snap.begin() + (ptrdiff_t)in_hdr_sz);
        if (lpbi->biBitCount <= 8) {
            new_pal = create_palette_from_dib(lpbi);
            if (new_pal) {
                prep_refs.hold(new_pal, [](void *p) {
                    auto del_obj = VFW_API("gdi32", "DeleteObject", BOOL (WINAPI *)(HANDLE));
                    if (del_obj) del_obj((HANDLE)p);
                });
            }
        }
    } else {
        /* a codec whose only output has 8 bits writes its colours too (bug: behind a bare header on our stack) */
        tt::CallRefs hic_refs;
        size_t out_cap = sizeof(BITMAPINFOHEADER_) + 256 * sizeof(RGBQUAD_);
        size_t in_aligned = 0, total_hdrs = 0;
        if (!tt::checked_add(in_hdr_sz, (size_t)7u, &in_aligned)) return FALSE;
        in_aligned &= ~size_t(7u);
        if (!tt::checked_add(in_aligned, out_cap, &total_hdrs)) return FALSE;
        uint8_t *g_hdrs = (uint8_t *)tt_heap_alloc(total_hdrs, true);
        if (!g_hdrs) return FALSE;
        hic_refs.hold(g_hdrs, [](void *p) { tt_heap_free(p); });
        memcpy(g_hdrs, lpbi, in_hdr_sz);
        auto *g_in_bi = (BITMAPINFOHEADER_ *)g_hdrs;
        uint8_t *out_raw = g_hdrs + in_aligned;
        auto *out_bi = (BITMAPINFOHEADER_ *)out_raw;
        HANDLE raw_hic = nullptr;
        { tt::CallOut app; raw_hic = tt_ICGetDisplayFormat(nullptr, g_in_bi, out_bi, 32, 0, 0); }
        if (!raw_hic) return FALSE;
        hic_refs.hold(raw_hic, [](void *p) { tt_ICClose((HANDLE)p); });
        out_bi->biSize = sizeof(BITMAPINFOHEADER_);
        LRESULT begun;
        { tt::CallOut app; begun = tt_ICSendMessage(raw_hic, ICM_DECOMPRESS_BEGIN_, (DWORD_PTR)g_in_bi, (DWORD_PTR)out_bi); }
        if (begun != ICERR_OK_) return FALSE;
        const size_t n = dib_header_bytes(out_bi);
        size_t copy_n = (n && n <= out_cap) ? n : out_cap;
        if (!tt::try_vec_grow(new_bi_out, copy_n)) {
            hic_refs.give(raw_hic);
            close_dd_hic(raw_hic, true);
            return FALSE;
        }
        new_bi_out.assign(out_raw, out_raw + copy_n);
        new_hic = new (std::nothrow) DdHic();
        if (!new_hic) {
            hic_refs.give(raw_hic);
            close_dd_hic(raw_hic, true);
            return FALSE;
        }
        new_hic->hic = raw_hic;
        new_hic->begun = true;
        hic_refs.give(raw_hic);
        prep_refs.hold(new_hic, [](void *p) { static_cast<DdHic *>(p)->release(); });
    }

    if (!tt::try_vec_grow(prep.new_bi_in, in_hdr_sz)) return FALSE;
    uint8_t *g_bi_out = (uint8_t *)tt_heap_alloc(new_bi_out.size(), false);
    if (!g_bi_out) return FALSE;
    prep_refs.hold(g_bi_out, [](void *p) { tt_heap_free(p); });
    memcpy(g_bi_out, new_bi_out.data(), new_bi_out.size());
    prep.new_bi_in.assign(bi_snap.begin(), bi_snap.begin() + (ptrdiff_t)in_hdr_sz);
    prep.dxDst = dxDst; prep.dyDst = dyDst;
    prep.dxSrc = dxSrc; prep.dySrc = dySrc;
    prep.new_hic = new_hic;
    prep.new_pal = new_pal;
    prep.g_bi_out = g_bi_out;
    prep.g_bi_out_sz = new_bi_out.size();
    return TRUE;
}

static void drawdib_commit_begin_locked(DrawDibState *dd, HDC hdc, UINT wFlags,
                                        DrawDibBeginPrep &prep, tt::CallRefs &prep_refs,
                                        DdHic **out_old_hic, HANDLE *out_old_pal)
{
    *out_old_hic = dd->hic_obj;
    dd->hic_obj = prep.new_hic;
    if (prep.new_hic) prep_refs.give(prep.new_hic);
    if (prep.new_pal) {
        if (dd->own_pal && dd->hpal) *out_old_pal = dd->hpal;
        if (!dd->hpal || dd->own_pal) {
            dd->hpal = prep.new_pal;
            dd->own_pal = true;
            prep_refs.give(prep.new_pal);
        }
    }
    dd->hdc = hdc;
    dd->dxDst = prep.dxDst; dd->dyDst = prep.dyDst;
    dd->dxSrc = prep.dxSrc; dd->dySrc = prep.dySrc;
    dd->begin_flags = wFlags;
    dd->bi_in_buf = std::move(prep.new_bi_in);
    prep_refs.give(prep.g_bi_out);
    dd->bi_out_buf.adopt(prep.g_bi_out, prep.g_bi_out_sz);
    dd->has_frame = false;
    dd->begun = true;
}

static WINAPI BOOL tt_DrawDibBegin(HANDLE hdd, HDC hdc, int dxDst, int dyDst, BITMAPINFOHEADER_ *lpbi,
                                   int dxSrc, int dySrc, UINT wFlags)
{
    tt::BoxVec<uint8_t> bi_snap_box;
    if (!bi_snap_box.v || !copy_guest_dib_header(lpbi, *bi_snap_box.v)) return FALSE;
    DdRef ref(hdd);
    if (!ref.ptr) return FALSE;
    tt::CallRefs prep_refs;
    DrawDibBeginPrep prep;
    if (!drawdib_prepare_begin(dxDst, dyDst, *bi_snap_box.v, dxSrc, dySrc, prep, prep_refs))
        return FALSE;
    DdHic *old_hic = nullptr;
    HANDLE old_pal = nullptr;
    {
        tt::UnwindLock op(ref.ptr->op_mtx);
        drawdib_commit_begin_locked(ref.ptr, hdc, wFlags, prep, prep_refs, &old_hic, &old_pal);
    }
    if (old_hic) old_hic->release();
    if (old_pal) {
        auto del_obj = VFW_API("gdi32", "DeleteObject", BOOL (WINAPI *)(HANDLE));
        if (del_obj) del_obj(old_pal);
    }
    return TRUE;
}

static bool dib_headers_differ(const std::vector<uint8_t> &saved, const BITMAPINFOHEADER_ *cur)
{
    if (saved.size() < sizeof(BITMAPINFOHEADER_)) return true;
    const auto *s = (const BITMAPINFOHEADER_ *)saved.data();
    return s->biWidth != cur->biWidth || s->biHeight != cur->biHeight ||
           s->biBitCount != cur->biBitCount || s->biCompression != cur->biCompression ||
           s->biClrUsed != cur->biClrUsed;
}

static WINAPI BOOL tt_DrawDibDraw(HANDLE hdd, HDC hdc, int xDst, int yDst, int dxDst, int dyDst,
                                  BITMAPINFOHEADER_ *lpbi, void *lpBits, int xSrc, int ySrc,
                                  int dxSrc, int dySrc, UINT wFlags)
{
    tt::BoxVec<uint8_t> bi_snap_box;
    if (!bi_snap_box.v) return FALSE;
    std::vector<uint8_t> &bi_snap = *bi_snap_box.v;
    if (!(wFlags & DDF_UPDATE_) && lpbi) {
        if (!copy_guest_dib_header(lpbi, bi_snap)) return FALSE;
    }
    DdRef ref(hdd);
    if (!ref.ptr) return FALSE;
    int64_t t_start = monotonic_ms();

    BOOL result = FALSE;
    tt::BoxVec<uint8_t> in_hdr_box, out_hdr_box;   /* copies: the codec can call DrawDibBegin or DrawDibEnd with the same handle */
    tt::CallRefs draw_refs;

    {
        tt::UnwindLock op(ref.ptr->op_mtx);   /* (a codec of the program can fail in it, or at the program's picture) */
        DrawDibState *dd = ref.ptr;

        auto sel_pal = VFW_API("gdi32", "SelectPalette", HANDLE (WINAPI *)(HDC, HANDLE, BOOL));
        auto real_pal = VFW_API("gdi32", "RealizePalette", UINT (WINAPI *)(HDC));
        auto stretch_dib = VFW_API("gdi32", "StretchDIBits", int (WINAPI *)(HDC, int, int, int, int, int, int, int, int, const void *, const void *, UINT, DWORD));
        auto set_stretch = VFW_API("gdi32", "SetStretchBltMode", int (WINAPI *)(HDC, int));

        /* DDF_UPDATE: redraw the cached frame onto hdc */
        if (wFlags & DDF_UPDATE_) {
            if (!dd->has_frame || dd->frame_buf.empty() || dd->bi_out_buf.size() < sizeof(BITMAPINFOHEADER_))
                return FALSE;
            if (!hdc) hdc = dd->hdc;
            if (!hdc || !stretch_dib) return FALSE;
            int eff_dxDst = dxDst > 0 ? dxDst : dd->dxDst;
            int eff_dyDst = dyDst > 0 ? dyDst : dd->dyDst;
            int eff_dxSrc = dxSrc > 0 ? dxSrc : dd->dxSrc;
            int eff_dySrc = dySrc > 0 ? dySrc : dd->dySrc;
            auto *out_bi = (const BITMAPINFOHEADER_ *)dd->bi_out_buf.data();
            if (eff_dxSrc <= 0) eff_dxSrc = out_bi->biWidth;
            if (eff_dySrc <= 0) eff_dySrc = out_bi->biHeight;
            if (eff_dxDst <= 0) eff_dxDst = eff_dxSrc;
            if (eff_dyDst <= 0) eff_dyDst = eff_dySrc;
            int64_t gdi_y64 = (int64_t)out_bi->biHeight - (int64_t)ySrc - (int64_t)eff_dySrc;
            if (gdi_y64 < INT_MIN || gdi_y64 > INT_MAX) return FALSE;

            HANDLE prev_dc_pal = nullptr;
            if (dd->hpal && sel_pal) {
                prev_dc_pal = sel_pal(hdc, dd->hpal, (wFlags & DDF_BACKGROUNDPAL_) != 0);
                if (real_pal) real_pal(hdc);
            }
            int lines = stretch_dib(hdc, xDst, yDst, eff_dxDst, eff_dyDst, xSrc, (int)gdi_y64, eff_dxSrc, eff_dySrc,
                                    dd->frame_buf.data(), out_bi, DIB_RGB_COLORS_, SRCCOPY_);
            if (prev_dc_pal && sel_pal) sel_pal(hdc, prev_dc_pal, TRUE);
            return lines > 0 ? TRUE : FALSE;
        }

        if (!hdc && (wFlags & DDF_SAME_HDC_)) hdc = dd->hdc;

        bool need_begin = false;
        if (!in_hdr_box.v || !out_hdr_box.v) return FALSE;
        std::vector<uint8_t> &in_hdr = *in_hdr_box.v, &out_hdr = *out_hdr_box.v;
        BITMAPINFOHEADER_ *eff_bi = !bi_snap.empty() ? (BITMAPINFOHEADER_ *)bi_snap.data() : nullptr;
        if (!eff_bi) {
            if (!dd->begun || dd->bi_in_buf.size() < sizeof(BITMAPINFOHEADER_)) return FALSE;
            if (!tt::try_vec_grow(in_hdr, dd->bi_in_buf.size())) return FALSE;
            in_hdr.assign(dd->bi_in_buf.begin(), dd->bi_in_buf.end());
            eff_bi = (BITMAPINFOHEADER_ *)in_hdr.data();
        } else if (!dd->begun || !(wFlags & DDF_SAME_DRAW_) || dib_headers_differ(dd->bi_in_buf, eff_bi)) {
            need_begin = true;
        }

        uint32_t iw = 0, ih = 0;
        bool in_td = false;
        if (!dib_dims(eff_bi, &iw, &ih, &in_td) || in_td) return FALSE;

        if (dxSrc == -1 || dxSrc == 0) dxSrc = (int)iw;
        if (dySrc == -1 || dySrc == 0) dySrc = (int)ih;
        if (dxDst == -1) dxDst = dxSrc;
        if (dyDst == -1) dyDst = dySrc;
        if (dxSrc < 0 || dySrc < 0 || dxDst < 0 || dyDst < 0) return FALSE;

        if (!lpBits) {
            /* Packed DIB convention applies ONLY when caller passed lpbi; never read past header-only dd->bi_in_buf! */
            if (!lpbi || bi_snap.empty()) return FALSE;
            lpBits = (uint8_t *)lpbi + bi_snap.size();
        }

        if (need_begin) {
            DrawDibBeginPrep prep;
            BOOL prep_ok = FALSE;
            {
                tt::CallMutexTempUnlock unl;
                unl.unlock(&dd->op_mtx);
                prep_ok = drawdib_prepare_begin(dxDst, dyDst, bi_snap, dxSrc, dySrc, prep, draw_refs);
                unl.relock();
            }
            if (!prep_ok) return FALSE;
            DdHic *old_hic = nullptr;
            HANDLE old_pal = nullptr;
            drawdib_commit_begin_locked(dd, hdc, wFlags, prep, draw_refs, &old_hic, &old_pal);
            if (old_hic || old_pal) {
                tt::CallMutexTempUnlock unl;
                unl.unlock(&dd->op_mtx);
                if (old_hic) draw_refs.hold(old_hic, [](void *p) { static_cast<DdHic *>(p)->release(); });
                if (old_pal) draw_refs.hold(old_pal, [](void *p) {
                    auto del_obj = VFW_API("gdi32", "DeleteObject", BOOL (WINAPI *)(HANDLE));
                    if (del_obj) del_obj(p);
                });
                unl.relock();
            }
        }

        do {
            if (dd->bi_out_buf.size() < sizeof(BITMAPINFOHEADER_)) break;
            if (!hdc) hdc = dd->hdc;
            if (!dd->hic_obj && !bi_snap.empty()) {
                if (!dd->bi_out_buf.assign(bi_snap.data(), bi_snap.size())) break;
            }
            dd->dxDst = dxDst; dd->dyDst = dyDst;
            dd->dxSrc = dxSrc; dd->dySrc = dySrc;
            if (hdc) dd->hdc = hdc;

            if (!tt::try_vec_grow(out_hdr, dd->bi_out_buf.size())) break;
            out_hdr.assign(dd->bi_out_buf.data(), dd->bi_out_buf.data() + dd->bi_out_buf.size());
            auto *out_bi = (BITMAPINFOHEADER_ *)out_hdr.data();
            size_t out_img_bytes = 0;
            if (!dib_image_bytes(out_bi, &out_img_bytes)) break;

            DdHic *cur_hic = dd->hic_obj;
            if (cur_hic) cur_hic->addref();
            const size_t in_size = eff_bi->biSizeImage;
            const size_t eff_hdr_sz = !bi_snap.empty() ? bi_snap.size() : in_hdr.size();
            uint8_t *frame_raw = nullptr;
            int64_t t_decomp = 0;
            DWORD dr = (DWORD)ICERR_OK_;
            bool work_ok = false;
            {
                tt::CallMutexTempUnlock unl;
                unl.unlock(&dd->op_mtx);
                if (cur_hic) draw_refs.hold(cur_hic, [](void *p) { static_cast<DdHic *>(p)->release(); });
                frame_raw = (uint8_t *)tt_heap_alloc(out_img_bytes, true);
                if (frame_raw) {
                    draw_refs.hold(frame_raw, [](void *p) { tt_heap_free(p); });
                    if (cur_hic) {
                        /* the codec works on a copy; without a size (0) on the program's picture itself */
                        if (tt_mem_readable(lpBits, in_size ? in_size : 1u)) {
                            uint8_t *data_raw = in_size ? (uint8_t *)tt_heap_alloc(in_size, false) : nullptr;
                            if (!in_size || data_raw) {
                                if (data_raw) draw_refs.hold(data_raw, [](void *p) { tt_heap_free(p); });
                                if (!in_size || tt_peek_copy(data_raw, lpBits, in_size)) {
                                    size_t eff_aligned = (eff_hdr_sz + 7u) & ~size_t(7u);
                                    uint8_t *g_hdrs = (uint8_t *)tt_heap_alloc(eff_aligned + out_hdr.size(), false);
                                    if (g_hdrs) {
                                        draw_refs.hold(g_hdrs, [](void *p) { tt_heap_free(p); });
                                        memcpy(g_hdrs, eff_bi, eff_hdr_sz);
                                        memcpy(g_hdrs + eff_aligned, out_bi, out_hdr.size());
                                        auto *g_in_bi = (BITMAPINFOHEADER_ *)g_hdrs;
                                        auto *g_out_bi = (BITMAPINFOHEADER_ *)(g_hdrs + eff_aligned);
                                        int64_t td0 = monotonic_ms();
                                        DWORD ic_flags = 0;
                                        if (wFlags & DDF_HURRYUP_) ic_flags |= ICDECOMPRESS_HURRYUP_;
                                        if (wFlags & DDF_NOTKEYFRAME_) ic_flags |= ICDECOMPRESS_NOTKEYFRAME_;
                                        { tt::CallOut app; dr = tt_ICDecompress(cur_hic->hic, ic_flags, g_in_bi, in_size ? data_raw : lpBits, g_out_bi, frame_raw); }
                                        t_decomp = monotonic_ms() - td0;
                                        work_ok = true;
                                    }
                                }
                            }
                        }
                    } else {
                        work_ok = tt_peek_copy(frame_raw, lpBits, out_img_bytes);
                    }
                }
                unl.relock();
            }
            if (!work_ok) break;
            if (cur_hic) {
                if (dr == (DWORD)ICERR_DONTDRAW_) {
                    dd->timing.timeCount++;
                    dd->timing.timeDecompress += (LONG)t_decomp;
                    dd->timing.timeDraw += (LONG)(monotonic_ms() - t_start);
                    result = TRUE;
                    break;
                }
                if (dr != ICERR_OK_) break;
            }

            if (!dd->bi_out_buf.assign(out_hdr.data(), out_hdr.size())) break;
            draw_refs.give(frame_raw);
            dd->frame_buf.adopt(frame_raw, out_img_bytes);
            dd->has_frame = true;

            if (wFlags & DDF_DONTDRAW_) {
                dd->timing.timeCount++;
                dd->timing.timeDecompress += (LONG)t_decomp;
                dd->timing.timeDraw += (LONG)(monotonic_ms() - t_start);
                result = TRUE;
                break;
            }

            if (!hdc) break;
            if (dxDst == 0 || dyDst == 0) { result = TRUE; break; }
            if (!stretch_dib) break;

            int64_t gdi_y64 = (int64_t)out_bi->biHeight - (int64_t)ySrc - (int64_t)dySrc;
            if (gdi_y64 < INT_MIN || gdi_y64 > INT_MAX) break;

            HANDLE prev_dc_pal = nullptr;
            if (dd->hpal && sel_pal) {
                prev_dc_pal = sel_pal(hdc, dd->hpal, (wFlags & DDF_BACKGROUNDPAL_) != 0);
                if (real_pal) real_pal(hdc);
            }
            int old_stretch = 0;
            if ((wFlags & DDF_HALFTONE_) && set_stretch) old_stretch = set_stretch(hdc, HALFTONE_);

            int64_t tb0 = monotonic_ms();
            int lines = stretch_dib(hdc, xDst, yDst, dxDst, dyDst, xSrc, (int)gdi_y64, dxSrc, dySrc,
                                    dd->frame_buf.data(), dd->bi_out_buf.data(), DIB_RGB_COLORS_, SRCCOPY_);
            int64_t t_blt = monotonic_ms() - tb0;

            if ((wFlags & DDF_HALFTONE_) && set_stretch && old_stretch) set_stretch(hdc, old_stretch);
            if (prev_dc_pal && sel_pal) sel_pal(hdc, prev_dc_pal, TRUE);

            if (lines > 0) {
                dd->timing.timeCount++;
                dd->timing.timeDecompress += (LONG)t_decomp;
                dd->timing.timeBlt += (LONG)t_blt;
                dd->timing.timeDraw += (LONG)(monotonic_ms() - t_start);
                result = TRUE;
            }
        } while (0);
    }

    return result;
}

static WINAPI void *tt_DrawDibGetBuffer(HANDLE hdd, BITMAPINFOHEADER_ *lpbi, DWORD dwSize, DWORD dwFlags)
{
    (void)dwFlags;
    DdRef ref(hdd);
    if (!ref.ptr) return nullptr;
    void *frame_ptr = nullptr;
    std::vector<uint8_t> bi_copy;
    {
        tt::UnwindLock op(ref.ptr->op_mtx);
        DrawDibState *dd = ref.ptr;
        if (!dd->has_frame || dd->frame_buf.empty()) return nullptr;
        frame_ptr = dd->frame_buf.data();
        if (lpbi && dwSize >= sizeof(BITMAPINFOHEADER_) && !dd->bi_out_buf.empty()) {
            size_t n = std::min<size_t>(dwSize, dd->bi_out_buf.size());
            if (!tt::try_vec_grow(bi_copy, n)) return nullptr;
            bi_copy.assign(dd->bi_out_buf.data(), dd->bi_out_buf.data() + n);
        }
    }
    if (!bi_copy.empty()) {
        if (!tt_probe_poke_copy(lpbi, bi_copy.data(), bi_copy.size())) return nullptr;
    }
    return frame_ptr;
}

static WINAPI HANDLE tt_DrawDibGetPalette(HANDLE hdd)
{
    DdRef ref(hdd);
    if (!ref.ptr) return nullptr;
    tt::UnwindLock op(ref.ptr->op_mtx);
    return ref.ptr->hpal;
}

static WINAPI BOOL tt_DrawDibSetPalette(HANDLE hdd, HANDLE hpal)
{
    DdRef ref(hdd);
    if (!ref.ptr) return FALSE;
    HANDLE old_pal = nullptr;
    {
        tt::UnwindLock op(ref.ptr->op_mtx);
        DrawDibState *dd = ref.ptr;
        if (dd->own_pal && dd->hpal && dd->hpal != hpal) old_pal = dd->hpal;
        dd->hpal = hpal;
        dd->own_pal = false;
    }
    if (old_pal) {
        auto del_obj = VFW_API("gdi32", "DeleteObject", BOOL (WINAPI *)(HANDLE));
        if (del_obj) del_obj(old_pal);
    }
    return TRUE;
}

static WINAPI BOOL tt_DrawDibChangePalette(HANDLE hdd, int iStart, int iLen, PALETTEENTRY_ *lppe)
{
    if (!hdd || !lppe || iStart < 0 || iLen < 0 || iStart > 256 || iLen > 256 - iStart) return FALSE;
    PALETTEENTRY_ entries[256] = {};
    if (iLen > 0) {
        if (!tt_mem_readable(lppe, (size_t)iLen * sizeof(PALETTEENTRY_))) return FALSE;
        memcpy(entries, lppe, (size_t)iLen * sizeof(PALETTEENTRY_));
    }
    DdRef ref(hdd);
    if (!ref.ptr) return FALSE;
    HANDLE hpal = nullptr;
    {
        tt::UnwindLock op(ref.ptr->op_mtx);
        DrawDibState *dd = ref.ptr;
        if (dd->bi_out_buf.size() >= sizeof(BITMAPINFOHEADER_)) {
            auto *bi = (BITMAPINFOHEADER_ *)dd->bi_out_buf.data();
            if (bi->biBitCount <= 8 && bi->biSize >= sizeof(BITMAPINFOHEADER_) && bi->biSize <= dd->bi_out_buf.size()) {
                size_t avail = (dd->bi_out_buf.size() - bi->biSize) / sizeof(RGBQUAD_);
                auto *q = (RGBQUAD_ *)(dd->bi_out_buf.data() + bi->biSize);
                for (int i = 0; i < iLen && (size_t)(iStart + i) < avail; i++) {
                    q[iStart + i].rgbRed = entries[i].peRed;
                    q[iStart + i].rgbGreen = entries[i].peGreen;
                    q[iStart + i].rgbBlue = entries[i].peBlue;
                    q[iStart + i].rgbReserved = 0;
                }
            }
        }
        hpal = dd->hpal;
    }
    if (hpal && iLen > 0) {
        auto set_pal = VFW_API("gdi32", "SetPaletteEntries", UINT (WINAPI *)(HANDLE, UINT, UINT, const void *));
        if (set_pal) set_pal(hpal, (UINT)iStart, (UINT)iLen, entries);
    }
    return TRUE;
}

static WINAPI UINT tt_DrawDibRealize(HANDLE hdd, HDC hdc, BOOL fBackground)
{
    if (!hdd || !hdc) return 0;
    DdRef ref(hdd);
    if (!ref.ptr) return 0;
    tt::UnwindLock op(ref.ptr->op_mtx);
    if (!ref.ptr->hpal) return 0;
    auto sel_pal = VFW_API("gdi32", "SelectPalette", HANDLE (WINAPI *)(HDC, HANDLE, BOOL));
    auto real_pal = VFW_API("gdi32", "RealizePalette", UINT (WINAPI *)(HDC));
    if (sel_pal) sel_pal(hdc, ref.ptr->hpal, fBackground);
    return real_pal ? real_pal(hdc) : 0;
}

static WINAPI BOOL tt_DrawDibStart(HANDLE hdd, DWORD rate)
{
    DdRef ref(hdd);
    if (!ref.ptr) return FALSE;
    tt::UnwindLock op(ref.ptr->op_mtx);
    ref.ptr->started = true;
    ref.ptr->rate = rate;
    return TRUE;
}

static WINAPI BOOL tt_DrawDibStop(HANDLE hdd)
{
    DdRef ref(hdd);
    if (!ref.ptr) return FALSE;
    tt::UnwindLock op(ref.ptr->op_mtx);
    ref.ptr->started = false;
    return TRUE;
}

static WINAPI BOOL tt_DrawDibTime(HANDLE hdd, DRAWDIBTIME_ *lpddtime)
{
    if (!lpddtime || !tt_mem_writable(lpddtime, sizeof(*lpddtime))) return FALSE;
    DdRef ref(hdd);
    if (!ref.ptr) return FALSE;
    DRAWDIBTIME_ t = {};
    {
        tt::UnwindLock op(ref.ptr->op_mtx);
        t = ref.ptr->timing;
        ref.ptr->timing = {};
    }
    *lpddtime = t;
    return TRUE;
}

static WINAPI LRESULT tt_DrawDibProfileDisplay(BITMAPINFOHEADER_ *lpbi)
{
    if (lpbi) {
        uint32_t w = 0, h = 0;
        if (!dib_dims(lpbi, &w, &h)) return (LRESULT)-1;
    }
    return PD_CAN_DRAW_DIB_ | PD_CAN_STRETCHDIB_ | PD_STRETCHDIB_1_1_OK_ | PD_STRETCHDIB_1_2_OK_ | PD_STRETCHDIB_1_N_OK_;
}

static WINAPI void tt_StretchDIB(BITMAPINFOHEADER_ *biDst, void *lpDst, int DstX, int DstY, int DstXE, int DstYE,
                                 BITMAPINFOHEADER_ *biSrc, void *lpSrc, int SrcX, int SrcY, int SrcXE, int SrcYE)
{
    if (!biDst || !lpDst || !biSrc || !lpSrc) return;
    DibSnap src_h, dst_h;
    if (!dib_snapshot(biDst, dst_h) || !dib_snapshot(biSrc, src_h)) return;
    biDst = &dst_h.h;
    biSrc = &src_h.h;
    if (biDst->biCompression != BI_RGB_ || biSrc->biCompression != BI_RGB_) return;
    if (biDst->biBitCount != biSrc->biBitCount) return;
    if (biDst->biBitCount != 8 && biDst->biBitCount != 16 && biDst->biBitCount != 24 && biDst->biBitCount != 32) return;
    if (DstXE <= 0 || DstYE <= 0 || SrcXE <= 0 || SrcYE <= 0) return;

    size_t src_bytes = 0, dst_bytes = 0, src_stride = 0, dst_stride = 0;
    uint32_t sw = 0, sh = 0, dw = 0, dh = 0;
    if (!dib_image_bytes(biSrc, &src_bytes, &src_stride, &sw, &sh)) return;
    if (!dib_image_bytes(biDst, &dst_bytes, &dst_stride, &dw, &dh)) return;
    if (!tt_mem_readable(lpSrc, src_bytes) || !tt_mem_writable(lpDst, dst_bytes)) return;

    bool src_td = biSrc->biHeight < 0;
    bool dst_td = biDst->biHeight < 0;
    size_t bpp = biDst->biBitCount / 8u;
    const uint8_t *sbase = (const uint8_t *)lpSrc;
    uint8_t *dbase = (uint8_t *)lpDst;

    /* Clamp destination loops to visible [0, dw) x [0, dh) so huge extents cannot hang */
    int64_t dy_start = std::max<int64_t>(0, -(int64_t)DstY);
    int64_t dy_end   = std::min<int64_t>(DstYE, (int64_t)dh - (int64_t)DstY);
    int64_t dx_start = std::max<int64_t>(0, -(int64_t)DstX);
    int64_t dx_end   = std::min<int64_t>(DstXE, (int64_t)dw - (int64_t)DstX);
    if (dy_start >= dy_end || dx_start >= dx_end) return;

    for (int64_t dy = dy_start; dy < dy_end; dy++) {
        uint32_t out_y = (uint32_t)((int64_t)DstY + dy);
        int64_t sy = (int64_t)SrcY + (dy * (int64_t)SrcYE) / (int64_t)DstYE;
        if (sy < 0 || (uint64_t)sy >= sh) continue;
        uint32_t src_row_idx = src_td ? (uint32_t)sy : (sh - 1u - (uint32_t)sy);
        uint32_t dst_row_idx = dst_td ? out_y : (dh - 1u - out_y);
        const uint8_t *srow = sbase + (size_t)src_row_idx * src_stride;
        uint8_t *drow = dbase + (size_t)dst_row_idx * dst_stride;

        for (int64_t dx = dx_start; dx < dx_end; dx++) {
            uint32_t out_x = (uint32_t)((int64_t)DstX + dx);
            int64_t sx = (int64_t)SrcX + (dx * (int64_t)SrcXE) / (int64_t)DstXE;
            if (sx < 0 || (uint64_t)sx >= sw) continue;
            memcpy(drow + (size_t)out_x * bpp, srow + (size_t)sx * bpp, bpp);
        }
    }
}

/* Legacy 16-to-32-bit Installable Compression Manager thunk entry point (undocumented):
 * validates handle/message combinations without dereferencing slots; (0,0,0,0) returns ICERR_UNSUPPORTED. */
static WINAPI LRESULT tt_ICMThunk(DWORD arg1, DWORD arg2, DWORD arg3, DWORD arg4)
{
    if (arg1 == 0 && arg2 == 0 && arg3 == 0 && arg4 == 0) return ICERR_UNSUPPORTED_;
    if (arg1 != 0 && arg2 == 0) return ICERR_BADPARAM_;
    if (arg1 == 0 && arg2 != 0) return ICERR_BADHANDLE_;
    return ICERR_UNSUPPORTED_;
}

static WINAPI LRESULT tt_ICMThunk32(DWORD a1, DWORD a2, DWORD a3, DWORD a4, DWORD a5)
{
    (void)a5;
    return tt_ICMThunk(a1, a2, a3, a4);
}

/* ------------------------------------------------------------------ Preview File Dialogs */

static WINAPI BOOL tt_GetOpenFileNamePreviewA(void *lpofn)
{
    if (!lpofn) return FALSE;
    auto fn = VFW_API("comdlg32", "GetOpenFileNameA", BOOL (WINAPI *)(void *));
    return fn ? fn(lpofn) : FALSE;
}

static WINAPI BOOL tt_GetOpenFileNamePreviewW(void *lpofn)
{
    if (!lpofn) return FALSE;
    auto fn = VFW_API("comdlg32", "GetOpenFileNameW", BOOL (WINAPI *)(void *));
    return fn ? fn(lpofn) : FALSE;
}

static WINAPI BOOL tt_GetSaveFileNamePreviewA(void *lpofn)
{
    if (!lpofn) return FALSE;
    auto fn = VFW_API("comdlg32", "GetSaveFileNameA", BOOL (WINAPI *)(void *));
    return fn ? fn(lpofn) : FALSE;
}

static WINAPI BOOL tt_GetSaveFileNamePreviewW(void *lpofn)
{
    if (!lpofn) return FALSE;
    auto fn = VFW_API("comdlg32", "GetSaveFileNameW", BOOL (WINAPI *)(void *));
    return fn ? fn(lpofn) : FALSE;
}

/* ------------------------------------------------------------------ MCIWnd APIs (cdecl!) */

static CDECL BOOL tt_MCIWndRegisterClass(void)
{
    {
        tt::SysvScopedLock l(g_mciwnd_lock);
        if (g_mciwnd_registered) return TRUE;
    }
    struct WNDCLASSW_ {
        UINT      style;
        LRESULT (WINAPI *lpfnWndProc)(HWND, UINT, WPARAM, LPARAM);
        int       cbClsExtra;
        int       cbWndExtra;
        HINSTANCE hInstance;
        HANDLE    hIcon;
        HANDLE    hCursor;
        HANDLE    hbrBackground;
        LPCWSTR   lpszMenuName;
        LPCWSTR   lpszClassName;
    } wc{};
    auto get_mod = VFW_API("kernel32", "GetModuleHandleW", HINSTANCE (WINAPI *)(LPCWSTR));
    auto reg_cls = VFW_API("user32", "RegisterClassW", WORD (WINAPI *)(const void *));
    if (!reg_cls) return FALSE;
    wc.style = 0x4000 /* CS_GLOBALCLASS */ | 0x0008 /* CS_DBLCLKS */ | 0x0020 /* CS_OWNDC */;
    wc.lpfnWndProc = mciwnd_proc;
    wc.hInstance = get_mod ? get_mod(nullptr) : nullptr;
    wc.lpszClassName = (LPCWSTR)u"MCIWndClass";
    WORD atom = reg_cls(&wc);
    if (!atom) {
        /* ERROR_CLASS_ALREADY_EXISTS = 1410 */
        if (tt_get_last_error() != 1410) return FALSE;
    }
    tt::SysvScopedLock l(g_mciwnd_lock);
    g_mciwnd_registered = true;
    return TRUE;
}

static CDECL HWND tt_MCIWndCreateW(HWND hwndParent, HINSTANCE hInstance, DWORD dwStyle, const WCHAR *szFile)
{
    if (!tt_MCIWndRegisterClass()) return nullptr;
    auto create_wnd = VFW_API("user32", "CreateWindowExW", HWND (WINAPI *)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *));
    if (!create_wnd) return nullptr;

    DWORD win_style = dwStyle & 0xFFFF0000u;
    if (win_style == 0) {
        if (hwndParent) win_style = 0x40000000u /* WS_CHILD */ | 0x10000000u /* WS_VISIBLE */ | 0x00800000u /* WS_BORDER */;
        else win_style = 0x00CF0000u /* WS_OVERLAPPEDWINDOW */ | 0x10000000u /* WS_VISIBLE */;
    }
    MciWndCreateParam param{};
    param.styles = dwStyle & 0x0000FFFFu;
    if (szFile) {
        std::u16string tmp;
        if (tt_peek_guest_wstr(szFile, tmp) && !tmp.empty())
            param.file = std::move(tmp);
    }
    if (!hInstance) {
        auto get_mod = VFW_API("kernel32", "GetModuleHandleW", HINSTANCE (WINAPI *)(LPCWSTR));
        if (get_mod) hInstance = get_mod(nullptr);
    }
    const MciWndCreateParam *prev_param = nullptr;
    tt::UnwindUndo undo_param(
        [&]() -> void * { prev_param = t_mciwnd_create_param.get(); return const_cast<MciWndCreateParam *>(prev_param); },
        [](void *p) { t_mciwnd_create_param.set(static_cast<const MciWndCreateParam *>(p)); });
    bool set_ok = t_mciwnd_create_param.set(&param);
    if (!set_ok) undo_param.end();
    HWND hw = create_wnd(0, (LPCWSTR)u"MCIWndClass", (LPCWSTR)u"", win_style,
                         0, 0, 300, 40, hwndParent, nullptr, hInstance, set_ok ? &param : nullptr);
    if (set_ok) {
        undo_param.back();
        t_mciwnd_create_param.set(prev_param);
        undo_param.end();
    }
    return hw;
}

static CDECL HWND tt_MCIWndCreateA(HWND hwndParent, HINSTANCE hInstance, DWORD dwStyle, const char *szFile)
{
    std::u16string wfile;
    if (szFile) {
        std::string s;
        if (!tt_peek_guest_astr(szFile, s)) return nullptr;
        wfile = mb_to_u16(s.c_str());
    }
    return tt_MCIWndCreateW(hwndParent, hInstance, dwStyle, szFile ? (const WCHAR *)wfile.c_str() : nullptr);
}

} // namespace

TT_EXPORTS("msvfw32", msvfw32,
    TT_X(VideoForWindowsVersion),
    { "#2", (void *)tt_VideoForWindowsVersion },
    TT_X(DrawDibBegin),
    TT_X(DrawDibChangePalette),
    TT_X(DrawDibClose),
    TT_X(DrawDibDraw),
    TT_X(DrawDibEnd),
    TT_X(DrawDibGetBuffer),
    TT_X(DrawDibGetPalette),
    TT_X(DrawDibOpen),
    TT_X(DrawDibProfileDisplay),
    TT_X(DrawDibRealize),
    TT_X(DrawDibSetPalette),
    TT_X(DrawDibStart),
    TT_X(DrawDibStop),
    TT_X(DrawDibTime),
    { "GetOpenFileNamePreview", (void *)tt_GetOpenFileNamePreviewA },
    TT_X(GetOpenFileNamePreviewA),
    TT_X(GetOpenFileNamePreviewW),
    TT_X(GetSaveFileNamePreviewA),
    TT_X(GetSaveFileNamePreviewW),
    TT_X(ICClose),
    TT_X(ICCompress),
    TT_X(ICCompressorChoose),
    TT_X(ICCompressorFree),
    TT_X(ICDecompress),
    TT_X(ICDraw),
    TT_X(ICDrawBegin),
    TT_X(ICGetDisplayFormat),
    TT_X(ICGetInfo),
    TT_X(ICImageCompress),
    TT_X(ICImageDecompress),
    TT_X(ICInfo),
    TT_X(ICInstall),
    TT_X(ICLocate),
    TT_X(ICMThunk),
    TT_X(ICMThunk32),
    TT_X(ICOpen),
    TT_X(ICOpenFunction),
    TT_X(ICRemove),
    TT_X(ICSendMessage),
    TT_X(ICSeqCompressFrame),
    TT_X(ICSeqCompressFrameEnd),
    TT_X(ICSeqCompressFrameStart),
    { "MCIWndCreate", (void *)tt_MCIWndCreateA },
    TT_X(MCIWndCreateA),
    TT_X(MCIWndCreateW),
    TT_X(MCIWndRegisterClass),
    TT_X(StretchDIB))
