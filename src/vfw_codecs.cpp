/*
 * VFW video codec & MCI digital-video drivers:
 *   - msrle32.dll  : DriverProc (Microsoft RLE8 / RLE4 software codec: encode + decode)
 *   - iyuv_32.dll  : DriverProc (Intel IYUV / I420 / YV12 / YUY2 software codec: encode + decode)
 *   - iccvid.dll   : DriverProc (Cinepak 'cvid' codec via FFmpeg tt_av_load)
 *   - msvidc32.dll : DriverProc (Microsoft Video 1 'msvc'/'cram' codec: FFmpeg + software CRAM fallback)
 *   - ir50_32.dll  : DriverProc, DllRegisterServer, DllUnregisterServer (Indeo 5 'iv50' codec via FFmpeg)
 *   - mciavi32.dll : DriverProc (MCI AVI Digital Video driver)
 *   - mciqtz32.dll : DriverProc (MCI DirectShow/Quartz Digital Video driver)
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#include "util/dib.h"
#include "util/call_refs.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_shared.h"
#include "com.h"
#ifdef TT_HAVE_FFMPEG
#include "mf_ffmpeg.h"
#endif
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <vector>

namespace {

/* ================================================================== VFW constants & structs */

constexpr DWORD mk_fcc(char a, char b, char c, char d)
{
    return (DWORD)(uint8_t)a | ((DWORD)(uint8_t)b << 8) | ((DWORD)(uint8_t)c << 16) | ((DWORD)(uint8_t)d << 24);
}

constexpr DWORD fcc_lower(DWORD fcc)
{
    DWORD r = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t b = (uint8_t)((fcc >> (i * 8)) & 0xFFu);
        if (b >= 'A' && b <= 'Z') b = (uint8_t)(b - 'A' + 'a');
        r |= (DWORD)b << (i * 8);
    }
    return r;
}

static inline void copy_wstr_n(WCHAR *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    size_t i = 0;
    if (src) for (; src[i] && i + 1 < cap; i++) dst[i] = (WCHAR)(uint8_t)src[i];
    dst[i] = 0;
}

static inline uint8_t clamp_u8(int v) { return (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v)); }

constexpr DWORD ICTYPE_VIDEO_ = mk_fcc('v', 'i', 'd', 'c');
constexpr DWORD FCC_MRLE_     = mk_fcc('m', 'r', 'l', 'e');
constexpr DWORD FCC_IYUV_     = mk_fcc('i', 'y', 'u', 'v');
constexpr DWORD FCC_I420_     = mk_fcc('i', '4', '2', '0');
constexpr DWORD FCC_YV12_     = mk_fcc('y', 'v', '1', '2');
constexpr DWORD FCC_YUY2_     = mk_fcc('y', 'u', 'y', '2');
constexpr DWORD FCC_CVID_     = mk_fcc('c', 'v', 'i', 'd');
constexpr DWORD FCC_MSVC_     = mk_fcc('m', 's', 'v', 'c');
constexpr DWORD FCC_CRAM_     = mk_fcc('c', 'r', 'a', 'm');
constexpr DWORD FCC_WHAM_     = mk_fcc('w', 'h', 'a', 'm');
constexpr DWORD FCC_IV50_     = mk_fcc('i', 'v', '5', '0');

constexpr DWORD BI_RGB_  = 0;
constexpr DWORD BI_RLE8_ = 1;
constexpr DWORD BI_RLE4_ = 2;

constexpr DWORD ICVERSION_ = 0x0104u;
constexpr DWORD AVIIF_KEYFRAME_ = 0x00000010u;

constexpr LRESULT ICERR_OK_          = 0;
constexpr LRESULT ICERR_DONTDRAW_    = 1;
constexpr LRESULT ICERR_UNSUPPORTED_ = -1;
constexpr LRESULT ICERR_BADFORMAT_   = -2;
constexpr LRESULT ICERR_MEMORY_      = -3;
constexpr LRESULT ICERR_BADPARAM_    = -6;
constexpr LRESULT ICERR_BADHANDLE_   = -8;
constexpr LRESULT ICERR_ERROR_       = -100;

constexpr UINT DRV_LOAD_           = 0x0001;
constexpr UINT DRV_ENABLE_         = 0x0002;
constexpr UINT DRV_OPEN_           = 0x0003;
constexpr UINT DRV_CLOSE_          = 0x0004;
constexpr UINT DRV_DISABLE_        = 0x0005;
constexpr UINT DRV_FREE_           = 0x0006;
constexpr UINT DRV_CONFIGURE_      = 0x0007;
constexpr UINT DRV_QUERYCONFIGURE_ = 0x0008;
constexpr UINT DRV_INSTALL_        = 0x0009;
constexpr UINT DRV_REMOVE_         = 0x000A;

constexpr UINT ICM_USER_                  = 0x4000;
constexpr UINT ICM_RESERVED_LOW_          = 0x5000;
constexpr UINT ICM_GETSTATE_              = ICM_RESERVED_LOW_ + 0;
constexpr UINT ICM_SETSTATE_              = ICM_RESERVED_LOW_ + 1;
constexpr UINT ICM_GETINFO_               = ICM_RESERVED_LOW_ + 2;
constexpr UINT ICM_CONFIGURE_             = ICM_RESERVED_LOW_ + 10;
constexpr UINT ICM_ABOUT_                 = ICM_RESERVED_LOW_ + 11;
constexpr UINT ICM_GETDEFAULTQUALITY_     = ICM_RESERVED_LOW_ + 30;
constexpr UINT ICM_GETDEFAULTKEYFRAMERATE_= ICM_USER_ + 42;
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
constexpr UINT ICM_DECOMPRESS_GET_PALETTE_= ICM_USER_ + 30;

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

struct ICOPEN_ {
    DWORD dwSize;
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwVersion;
    DWORD dwFlags;
    LRESULT dwError;
    void *pV1Reserved;
    void *pV2Reserved;
    DWORD dnDevNode;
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

static bool read_bih(const BITMAPINFOHEADER_ *p, BITMAPINFOHEADER_ *out)
{
    if (!p || !tt_mem_readable(p, sizeof(BITMAPINFOHEADER_))) return false;
    BITMAPINFOHEADER_ tmp = {};
    if (!tt_probe_peek_copy(&tmp, p, sizeof(tmp))) return false;
    if (tmp.biSize < sizeof(BITMAPINFOHEADER_)) return false;
    *out = tmp;
    return true;
}

static bool dib_dims(const BITMAPINFOHEADER_ &bi, uint32_t *w, uint32_t *h)
{
    if (bi.biWidth <= 0 || bi.biHeight == 0 || bi.biHeight == INT32_MIN) return false;
    uint32_t iw = (uint32_t)bi.biWidth;
    uint32_t ih = (uint32_t)(bi.biHeight < 0 ? -bi.biHeight : bi.biHeight);
    if (w) *w = iw;
    if (h) *h = ih;
    return true;
}

static bool dib_image_bytes(const BITMAPINFOHEADER_ &bi, size_t *bytes_out, size_t *stride_out = nullptr,
                            uint32_t *w_out = nullptr, uint32_t *h_out = nullptr)
{
    uint32_t w = 0, h = 0;
    if (!dib_dims(bi, &w, &h)) return false;
    if (bi.biBitCount == 0 || bi.biBitCount > 32) return false;
    uint64_t st = 0, total = 0;
    if (!tt_dib_size(w, h, bi.biBitCount, &st, &total, UINT32_MAX) || st == 0 || total == 0) return false;
    if (bytes_out) *bytes_out = (size_t)total;
    if (stride_out) *stride_out = (size_t)st;
    if (w_out) *w_out = w;
    if (h_out) *h_out = h;
    return true;
}

static bool iyuv_frame_bytes(uint32_t w, uint32_t h, uint64_t *out)
{
    uint64_t pixels = 0, bytes3 = 0;
    if (!tt::checked_mul<uint64_t>(w, h, &pixels) || !tt::checked_mul<uint64_t>(pixels, 3ull, &bytes3))
        return false;
    uint64_t sz = bytes3 / 2ull;
    if (sz > UINT32_MAX || sz > (uint64_t)SIZE_MAX) return false;
    *out = sz;
    return true;
}

static LRESULT fill_icinfo(LPARAM lp1, LPARAM lp2, DWORD fcc, DWORD flags,
                           const char *name, const char *desc, const char *drv)
{
    auto *info = (ICINFO_ *)lp1;
    DWORD cb = (DWORD)lp2;
    if (!info) return (LRESULT)sizeof(ICINFO_);
    if (cb < sizeof(ICINFO_) || !tt_mem_writable(info, sizeof(ICINFO_))) return 0;
    ICINFO_ tmp = {};
    tmp.dwSize = sizeof(ICINFO_);
    tmp.fccType = ICTYPE_VIDEO_;
    tmp.fccHandler = fcc;
    tmp.dwFlags = flags;
    tmp.dwVersion = 0x00010000u;
    tmp.dwVersionICM = ICVERSION_;
    copy_wstr_n(tmp.szName, 16, name);
    copy_wstr_n(tmp.szDescription, 128, desc);
    copy_wstr_n(tmp.szDriver, 128, drv);
    if (!tt_probe_poke_copy(info, &tmp, sizeof(tmp))) return 0;
    return (LRESULT)sizeof(ICINFO_);
}

/* ================================================================== msrle32.dll */

static bool rle8_decode(const uint8_t *src, size_t src_len, uint8_t *dst, uint32_t w, uint32_t h, size_t dst_stride)
{
    if (dst_stride < (size_t)w) return false;
    memset(dst, 0, dst_stride * h);
    uint32_t x = 0, y = 0;
    size_t pos = 0;
    while (pos + 2 <= src_len) {
        uint8_t c0 = src[pos++];
        uint8_t c1 = src[pos++];
        if (c0 > 0) {
            if (y >= h) break;
            uint8_t *row = dst + (size_t)y * dst_stride;
            for (uint32_t i = 0; i < c0 && x < w; i++, x++) row[x] = c1;
        } else if (c1 == 0) {
            x = 0;
            if (y < h) y++;
        } else if (c1 == 1) {
            break;
        } else if (c1 == 2) {
            if (pos + 2 > src_len) break;
            uint32_t dx = src[pos++], dy = src[pos++];
            x = (dx <= w && x <= w - dx) ? (x + dx) : w;
            y = (dy <= h && y <= h - dy) ? (y + dy) : h;
        } else {
            uint32_t count = c1;
            size_t padded = (count + 1u) & ~(size_t)1u;
            size_t avail = std::min<size_t>(count, src_len - pos);
            if (y < h) {
                uint8_t *row = dst + (size_t)y * dst_stride;
                for (size_t i = 0; i < avail && x < w; i++, x++) row[x] = src[pos + i];
            }
            if (padded > src_len - pos) break;
            pos += padded;
        }
    }
    return true;
}

static bool rle4_decode(const uint8_t *src, size_t src_len, uint8_t *dst, uint32_t w, uint32_t h, size_t dst_stride)
{
    if (dst_stride < ((size_t)w + 1u) / 2u) return false;
    memset(dst, 0, dst_stride * h);
    uint32_t x = 0, y = 0;
    size_t pos = 0;
    auto put4 = [&](uint32_t px, uint32_t py, uint8_t nib) {
        if (px >= w || py >= h) return;
        uint8_t &b = dst[(size_t)py * dst_stride + (px >> 1)];
        if ((px & 1u) == 0) b = (uint8_t)((b & 0x0Fu) | ((nib & 0x0Fu) << 4));
        else                b = (uint8_t)((b & 0xF0u) | (nib & 0x0Fu));
    };
    while (pos + 2 <= src_len) {
        uint8_t c0 = src[pos++];
        uint8_t c1 = src[pos++];
        if (c0 > 0) {
            uint8_t hi = (uint8_t)(c1 >> 4), lo = (uint8_t)(c1 & 0x0Fu);
            for (uint32_t i = 0; i < c0; i++, x++) put4(x, y, (i & 1u) ? lo : hi);
        } else if (c1 == 0) {
            x = 0; if (y < h) y++;
        } else if (c1 == 1) {
            break;
        } else if (c1 == 2) {
            if (pos + 2 > src_len) break;
            uint32_t dx = src[pos++], dy = src[pos++];
            x = (dx <= w && x <= w - dx) ? (x + dx) : w;
            y = (dy <= h && y <= h - dy) ? (y + dy) : h;
        } else {
            uint32_t count = c1;
            size_t bytes = (count + 1u) / 2u;
            size_t padded = (bytes + 1u) & ~(size_t)1u;
            size_t avail_bytes = std::min<size_t>(bytes, src_len - pos);
            size_t avail_px = std::min<size_t>(count, avail_bytes * 2u);
            for (size_t i = 0; i < avail_px; i++, x++) {
                uint8_t b = src[pos + (i >> 1)];
                put4(x, y, (i & 1u) ? (uint8_t)(b & 0x0Fu) : (uint8_t)(b >> 4));
            }
            if (padded > src_len - pos) break;
            pos += padded;
        }
    }
    return true;
}

static size_t rle8_encode(const uint8_t *src, uint32_t w, uint32_t h, size_t src_stride, uint8_t *dst, size_t dst_cap)
{
    size_t out = 0;
    auto emit = [&](uint8_t b) -> bool { if (out >= dst_cap) return false; dst[out++] = b; return true; };
    for (uint32_t y = 0; y < h; y++) {
        const uint8_t *row = src + (size_t)y * src_stride;
        uint32_t x = 0;
        while (x < w) {
            uint8_t val = row[x];
            uint32_t run = 1;
            while (x + run < w && run < 255u && row[x + run] == val) run++;
            if (!emit((uint8_t)run) || !emit(val)) return 0;
            x += run;
        }
        if (!emit(0) || !emit(0)) return 0; /* EOL */
    }
    if (!emit(0) || !emit(1)) return 0; /* EOB */
    return out;
}

static LRESULT msrle_decompress_ok(const BITMAPINFOHEADER_ &in, const BITMAPINFOHEADER_ *out)
{
    uint32_t iw = 0, ih = 0;
    if (!dib_dims(in, &iw, &ih)) return ICERR_BADFORMAT_;
    if (in.biCompression == BI_RLE8_) {
        if (in.biBitCount != 8) return ICERR_BADFORMAT_;
    } else if (in.biCompression == BI_RLE4_) {
        if (in.biBitCount != 4) return ICERR_BADFORMAT_;
    } else if (in.biCompression == BI_RGB_) {
        if (in.biBitCount != 8 && in.biBitCount != 4) return ICERR_BADFORMAT_;
    } else {
        return ICERR_BADFORMAT_;
    }
    if (!out) return ICERR_OK_;
    uint32_t ow = 0, oh = 0;
    if (!dib_dims(*out, &ow, &oh)) return ICERR_BADFORMAT_;
    if (ow != iw || oh != ih || out->biCompression != BI_RGB_ || out->biBitCount != in.biBitCount)
        return ICERR_BADFORMAT_;
    return ICERR_OK_;
}

static LRESULT msrle_compress_ok(const BITMAPINFOHEADER_ &in, const BITMAPINFOHEADER_ *out)
{
    uint32_t iw = 0, ih = 0;
    if (!dib_dims(in, &iw, &ih)) return ICERR_BADFORMAT_;
    if (in.biCompression != BI_RGB_ || in.biBitCount != 8) return ICERR_BADFORMAT_;
    if (!out) return ICERR_OK_;
    uint32_t ow = 0, oh = 0;
    if (!dib_dims(*out, &ow, &oh)) return ICERR_BADFORMAT_;
    if (ow != iw || oh != ih || out->biBitCount != 8 ||
        (out->biCompression != BI_RLE8_ && out->biCompression != BI_RGB_))
        return ICERR_BADFORMAT_;
    return ICERR_OK_;
}

static LRESULT WINAPI tt_msrle32_DriverProc(DWORD_PTR id, HANDLE, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id;
    switch (msg) {
    case DRV_LOAD_: case DRV_ENABLE_: case DRV_DISABLE_: case DRV_FREE_:
    case DRV_CLOSE_: case DRV_CONFIGURE_: case DRV_INSTALL_: case DRV_REMOVE_:
        return 1;
    case DRV_QUERYCONFIGURE_:
        return 0;
    case DRV_OPEN_:
        return 0x524C4501;
    case ICM_GETINFO_:
        return fill_icinfo(lp1, lp2, FCC_MRLE_, 0x00000001u /* VIDCF_QUALITY */,
                           "MRLE", "Microsoft RLE", "msrle32.dll");
    case ICM_GETDEFAULTQUALITY_:
        if (lp1 && tt_mem_writable((void *)lp1, sizeof(DWORD))) { DWORD q = 8500; tt_probe_poke_copy((void *)lp1, &q, 4); }
        return ICERR_OK_;
    case ICM_GETDEFAULTKEYFRAMERATE_:
        if (lp1 && tt_mem_writable((void *)lp1, sizeof(DWORD))) { DWORD k = 15; tt_probe_poke_copy((void *)lp1, &k, 4); }
        return ICERR_OK_;
    case ICM_DECOMPRESS_QUERY_: {
        BITMAPINFOHEADER_ in = {}, out = {};
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in)) return ICERR_BADFORMAT_;
        if (!lp2) return msrle_decompress_ok(in, nullptr);
        if (!read_bih((const BITMAPINFOHEADER_ *)lp2, &out)) return ICERR_BADFORMAT_;
        return msrle_decompress_ok(in, &out);
    }
    case ICM_DECOMPRESS_GET_FORMAT_: {
        BITMAPINFOHEADER_ in = {};
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in)) return ICERR_BADFORMAT_;
        if (msrle_decompress_ok(in, nullptr) != ICERR_OK_) return ICERR_BADFORMAT_;
        DWORD max_colors = 1u << in.biBitCount;
        DWORD colors = in.biClrUsed ? std::min<DWORD>(in.biClrUsed, max_colors) : max_colors;
        size_t total_hdr = sizeof(BITMAPINFOHEADER_) + (size_t)colors * 4u;
        if (!lp2) return (LRESULT)total_hdr;
        if (!tt_mem_writable((void *)lp2, sizeof(BITMAPINFOHEADER_))) return ICERR_BADPARAM_;
        BITMAPINFOHEADER_ out = in;
        out.biSize = sizeof(BITMAPINFOHEADER_);
        out.biCompression = BI_RGB_;
        if (out.biClrUsed > max_colors) out.biClrUsed = max_colors;
        size_t img_bytes = 0;
        if (!dib_image_bytes(out, &img_bytes)) return ICERR_BADFORMAT_;
        out.biSizeImage = (DWORD)img_bytes;
        bool valid_pal_hdr = (in.biSize == sizeof(BITMAPINFOHEADER_) || in.biSize == 52u ||
                              in.biSize == 56u || in.biSize == 108u || in.biSize == 124u);
        if (valid_pal_hdr &&
            tt_mem_readable((const uint8_t *)lp1 + in.biSize, (size_t)colors * 4u) &&
            tt_mem_writable((uint8_t *)lp2 + sizeof(out), (size_t)colors * 4u)) {
            DWORD pal[256];
            if (tt_probe_peek_copy(pal, (const uint8_t *)lp1 + in.biSize, (size_t)colors * 4u))
                tt_probe_poke_copy((uint8_t *)lp2 + sizeof(out), pal, (size_t)colors * 4u);
        }
        if (!tt_probe_poke_copy((void *)lp2, &out, sizeof(out))) return ICERR_BADPARAM_;
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_BEGIN_:
        return tt_msrle32_DriverProc(id, nullptr, ICM_DECOMPRESS_QUERY_, lp1, lp2);
    case ICM_DECOMPRESS_END_:
        return ICERR_OK_;
    case ICM_DECOMPRESS_: {
        if (!lp1 || !tt_mem_readable((const void *)lp1, sizeof(ICDECOMPRESS_))) return ICERR_BADPARAM_;
        ICDECOMPRESS_ icd = {};
        if (!tt_probe_peek_copy(&icd, (const void *)lp1, sizeof(icd))) return ICERR_BADPARAM_;
        if (!icd.lpbiInput || !icd.lpInput || !icd.lpbiOutput || !icd.lpOutput) return ICERR_BADPARAM_;
        BITMAPINFOHEADER_ in = {}, out = {};
        if (!read_bih(icd.lpbiInput, &in) || !read_bih(icd.lpbiOutput, &out)) return ICERR_BADFORMAT_;
        if (msrle_decompress_ok(in, &out) != ICERR_OK_) return ICERR_BADFORMAT_;
        size_t dst_bytes = 0, dst_stride = 0;
        uint32_t w = 0, h = 0;
        if (!dib_image_bytes(out, &dst_bytes, &dst_stride, &w, &h)) return ICERR_BADFORMAT_;
        size_t src_bytes = in.biSizeImage ? (size_t)in.biSizeImage : dst_bytes;
        if (src_bytes == 0) return ICERR_BADPARAM_;
        if (!tt_mem_readable(icd.lpInput, src_bytes) || !tt_mem_writable(icd.lpOutput, dst_bytes))
            return ICERR_BADPARAM_;
        bool ok = false;
        if (in.biCompression == BI_RGB_) {
            size_t cp = std::min(src_bytes, dst_bytes);
            memcpy(icd.lpOutput, icd.lpInput, cp);
            ok = true;
        } else if (in.biCompression == BI_RLE8_) {
            ok = rle8_decode((const uint8_t *)icd.lpInput, src_bytes, (uint8_t *)icd.lpOutput, w, h, dst_stride);
        } else {
            ok = rle4_decode((const uint8_t *)icd.lpInput, src_bytes, (uint8_t *)icd.lpOutput, w, h, dst_stride);
        }
        if (!ok) return ICERR_ERROR_;
        if (tt_mem_writable(icd.lpbiOutput, sizeof(BITMAPINFOHEADER_))) {
            DWORD img_sz = (DWORD)dst_bytes;
            tt_probe_poke_copy((BYTE *)icd.lpbiOutput + offsetof(BITMAPINFOHEADER_, biSizeImage), &img_sz, sizeof(DWORD));
        }
        return ICERR_OK_;
    }
    case ICM_COMPRESS_QUERY_: {
        BITMAPINFOHEADER_ in = {}, out = {};
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in)) return ICERR_BADFORMAT_;
        if (!lp2) return msrle_compress_ok(in, nullptr);
        if (!read_bih((const BITMAPINFOHEADER_ *)lp2, &out)) return ICERR_BADFORMAT_;
        return msrle_compress_ok(in, &out);
    }
    case ICM_COMPRESS_GET_FORMAT_: {
        BITMAPINFOHEADER_ in = {};
        uint32_t iw = 0, ih = 0;
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in) || !dib_dims(in, &iw, &ih)) return ICERR_BADFORMAT_;
        if (msrle_compress_ok(in, nullptr) != ICERR_OK_) return ICERR_BADFORMAT_;
        DWORD colors = in.biClrUsed ? std::min<DWORD>(in.biClrUsed, 256u) : 256u;
        size_t total_hdr = sizeof(BITMAPINFOHEADER_) + (size_t)colors * 4u;
        if (!lp2) return (LRESULT)total_hdr;
        if (!tt_mem_writable((void *)lp2, sizeof(BITMAPINFOHEADER_))) return ICERR_BADPARAM_;
        BITMAPINFOHEADER_ out = in;
        out.biSize = sizeof(BITMAPINFOHEADER_);
        out.biCompression = BI_RLE8_;
        if (out.biClrUsed > 256u) out.biClrUsed = 256u;
        size_t img_bytes = 0;
        if (!dib_image_bytes(in, &img_bytes)) return ICERR_BADFORMAT_;
        uint64_t sz = (uint64_t)img_bytes * 2ull + (uint64_t)ih * 2ull + 4ull;
        if (sz > UINT32_MAX || sz > (uint64_t)SIZE_MAX) return ICERR_BADFORMAT_;
        out.biSizeImage = (DWORD)sz;
        if (!tt_probe_poke_copy((void *)lp2, &out, sizeof(out))) return ICERR_BADPARAM_;
        return ICERR_OK_;
    }
    case ICM_COMPRESS_GET_SIZE_: {
        BITMAPINFOHEADER_ in = {};
        size_t img_bytes = 0;
        uint32_t w = 0, h = 0;
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in) || !dib_image_bytes(in, &img_bytes, nullptr, &w, &h))
            return 0;
        uint64_t sz = (uint64_t)img_bytes * 2ull + (uint64_t)h * 2ull + 4ull;
        return (sz > UINT32_MAX || sz > (uint64_t)SIZE_MAX) ? 0 : (LRESULT)sz;
    }
    case ICM_COMPRESS_BEGIN_:
        return tt_msrle32_DriverProc(id, nullptr, ICM_COMPRESS_QUERY_, lp1, lp2);
    case ICM_COMPRESS_END_:
        return ICERR_OK_;
    case ICM_COMPRESS_: {
        if (!lp1 || !tt_mem_readable((const void *)lp1, sizeof(ICCOMPRESS_))) return ICERR_BADPARAM_;
        ICCOMPRESS_ icc = {};
        if (!tt_probe_peek_copy(&icc, (const void *)lp1, sizeof(icc))) return ICERR_BADPARAM_;
        if (!icc.lpbiInput || !icc.lpInput || !icc.lpbiOutput || !icc.lpOutput) return ICERR_BADPARAM_;
        BITMAPINFOHEADER_ in = {}, out = {};
        if (!read_bih(icc.lpbiInput, &in) || !read_bih(icc.lpbiOutput, &out)) return ICERR_BADFORMAT_;
        if (msrle_compress_ok(in, &out) != ICERR_OK_) return ICERR_BADFORMAT_;
        size_t src_bytes = 0, src_stride = 0;
        uint32_t w = 0, h = 0;
        if (!dib_image_bytes(in, &src_bytes, &src_stride, &w, &h)) return ICERR_BADFORMAT_;
        size_t written = 0;
        if (out.biCompression == BI_RGB_) {
            if (!tt_mem_readable(icc.lpInput, src_bytes) || !tt_mem_writable(icc.lpOutput, src_bytes))
                return ICERR_BADPARAM_;
            memcpy(icc.lpOutput, icc.lpInput, src_bytes);
            written = src_bytes;
        } else {
            uint64_t def_cap = (uint64_t)src_bytes * 2ull + (uint64_t)h * 2ull + 4ull;
            uint64_t dst_cap64 = out.biSizeImage ? (uint64_t)out.biSizeImage : def_cap;
            if (dst_cap64 > UINT32_MAX || dst_cap64 > (uint64_t)SIZE_MAX) return ICERR_BADPARAM_;
            size_t dst_cap = (size_t)dst_cap64;
            if (!tt_mem_readable(icc.lpInput, src_bytes) || !tt_mem_writable(icc.lpOutput, dst_cap))
                return ICERR_BADPARAM_;
            written = rle8_encode((const uint8_t *)icc.lpInput, w, h, src_stride, (uint8_t *)icc.lpOutput, dst_cap);
            if (written == 0) return ICERR_MEMORY_;
        }
        if (tt_mem_writable(icc.lpbiOutput, sizeof(BITMAPINFOHEADER_))) {
            DWORD img_sz = (DWORD)written;
            tt_probe_poke_copy((BYTE *)icc.lpbiOutput + offsetof(BITMAPINFOHEADER_, biSizeImage), &img_sz, sizeof(DWORD));
        }
        if (icc.lpdwFlags && tt_mem_writable(icc.lpdwFlags, sizeof(DWORD))) {
            DWORD fl = AVIIF_KEYFRAME_;
            tt_probe_poke_copy(icc.lpdwFlags, &fl, sizeof(DWORD));
        }
        if (icc.lpckid && tt_mem_writable(icc.lpckid, sizeof(DWORD))) {
            DWORD ck = mk_fcc('0', '0', 'd', 'c');
            tt_probe_poke_copy(icc.lpckid, &ck, sizeof(DWORD));
        }
        return ICERR_OK_;
    }
    default:
        return ICERR_UNSUPPORTED_;
    }
}

/* ================================================================== iyuv_32.dll */

static inline void yuv_to_bgr(int y, int u, int v, uint8_t &b, uint8_t &g, uint8_t &r)
{
    int c = y - 16, d = u - 128, e = v - 128;
    r = clamp_u8((298 * c + 409 * e + 128) >> 8);
    g = clamp_u8((298 * c - 100 * d - 208 * e + 128) >> 8);
    b = clamp_u8((298 * c + 516 * d + 128) >> 8);
}

static inline void bgr_to_yuv(uint8_t b, uint8_t g, uint8_t r, uint8_t &y, uint8_t &u, uint8_t &v)
{
    y = clamp_u8(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
    u = clamp_u8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
    v = clamp_u8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
}

static bool is_iyuv_fcc(DWORD fcc)
{
    DWORD l = fcc_lower(fcc);
    return l == FCC_IYUV_ || l == FCC_I420_ || l == FCC_YV12_;
}

static LRESULT iyuv_decompress_ok(const BITMAPINFOHEADER_ &in, const BITMAPINFOHEADER_ *out)
{
    uint32_t iw = 0, ih = 0;
    if (!dib_dims(in, &iw, &ih)) return ICERR_BADFORMAT_;
    if (!is_iyuv_fcc(in.biCompression) || (iw & 1u) || (ih & 1u)) return ICERR_BADFORMAT_;
    if (!out) return ICERR_OK_;
    uint32_t ow = 0, oh = 0;
    if (!dib_dims(*out, &ow, &oh)) return ICERR_BADFORMAT_;
    if (ow != iw || oh != ih || out->biCompression != BI_RGB_) return ICERR_BADFORMAT_;
    if (out->biBitCount != 24 && out->biBitCount != 32) return ICERR_BADFORMAT_;
    return ICERR_OK_;
}

static LRESULT iyuv_compress_ok(const BITMAPINFOHEADER_ &in, const BITMAPINFOHEADER_ *out)
{
    uint32_t iw = 0, ih = 0;
    if (!dib_dims(in, &iw, &ih)) return ICERR_BADFORMAT_;
    bool in_yuv = is_iyuv_fcc(in.biCompression) && in.biBitCount == 12;
    bool in_rgb = (in.biCompression == BI_RGB_ && (in.biBitCount == 24 || in.biBitCount == 32));
    if (!in_yuv && !in_rgb) return ICERR_BADFORMAT_;
    if ((iw & 1u) || (ih & 1u)) return ICERR_BADFORMAT_;
    if (!out) return ICERR_OK_;
    uint32_t ow = 0, oh = 0;
    if (!dib_dims(*out, &ow, &oh)) return ICERR_BADFORMAT_;
    if (ow != iw || oh != ih || !is_iyuv_fcc(out->biCompression)) return ICERR_BADFORMAT_;
    return ICERR_OK_;
}

struct IyuvInst {
    std::atomic<bool> decomp_begun{ false };
};
static pthread_mutex_t g_iyuv_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::map<DWORD_PTR, std::shared_ptr<IyuvInst>> g_iyuv_insts;
static std::atomic<uint32_t> g_iyuv_next_id{ 0x49595501u };

static std::shared_ptr<IyuvInst> iyuv_lookup(DWORD_PTR id)
{
    tt::SysvScopedLock l(g_iyuv_mtx);
    auto it = g_iyuv_insts.find(id);
    return it == g_iyuv_insts.end() ? nullptr : it->second;
}

static LRESULT WINAPI tt_iyuv32_DriverProc(DWORD_PTR id, HANDLE, UINT msg, LPARAM lp1, LPARAM lp2)
{
    switch (msg) {
    case DRV_LOAD_: case DRV_ENABLE_: case DRV_DISABLE_: case DRV_FREE_:
    case DRV_CONFIGURE_: case DRV_INSTALL_: case DRV_REMOVE_:
        return 1;
    case DRV_QUERYCONFIGURE_:
        return 0;
    case DRV_OPEN_: {
        auto inst = tt::try_make_shared<IyuvInst>();
        if (!inst) return 0;
        DWORD_PTR new_id = (DWORD_PTR)g_iyuv_next_id.fetch_add(1, std::memory_order_relaxed);
        tt::SysvScopedLock l(g_iyuv_mtx);
        if (g_iyuv_insts.find(new_id) == g_iyuv_insts.end() &&
            !tt::try_alloc_probe(sizeof(decltype(g_iyuv_insts)::value_type) + 64u))
            return 0;
        g_iyuv_insts[new_id] = std::move(inst);
        return (LRESULT)new_id;
    }
    case DRV_CLOSE_: {
        std::shared_ptr<IyuvInst> inst;
        {
            tt::SysvScopedLock l(g_iyuv_mtx);
            auto it = g_iyuv_insts.find(id);
            if (it != g_iyuv_insts.end()) { inst = std::move(it->second); g_iyuv_insts.erase(it); }
        }
        return 1;
    }
    case ICM_GETINFO_:
        return fill_icinfo(lp1, lp2, FCC_IYUV_, 0, "IYUV", "Intel IYUV codec", "iyuv_32.dll");
    case ICM_DECOMPRESS_QUERY_: {
        BITMAPINFOHEADER_ in = {}, out = {};
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in)) return ICERR_BADFORMAT_;
        if (!lp2) return iyuv_decompress_ok(in, nullptr);
        if (!read_bih((const BITMAPINFOHEADER_ *)lp2, &out)) return ICERR_BADFORMAT_;
        return iyuv_decompress_ok(in, &out);
    }
    case ICM_DECOMPRESS_GET_FORMAT_: {
        BITMAPINFOHEADER_ in = {};
        uint32_t iw = 0, ih = 0;
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in) || !dib_dims(in, &iw, &ih)) return ICERR_BADFORMAT_;
        if (iyuv_decompress_ok(in, nullptr) != ICERR_OK_) return ICERR_BADFORMAT_;
        if (!lp2) return (LRESULT)sizeof(BITMAPINFOHEADER_);
        if (!tt_mem_writable((void *)lp2, sizeof(BITMAPINFOHEADER_))) return ICERR_BADPARAM_;
        BITMAPINFOHEADER_ out = {};
        out.biSize = sizeof(BITMAPINFOHEADER_);
        out.biWidth = (LONG)iw;
        out.biHeight = (LONG)ih;
        out.biPlanes = 1;
        out.biBitCount = 24;
        out.biCompression = BI_RGB_;
        size_t img_bytes = 0;
        if (!dib_image_bytes(out, &img_bytes)) return ICERR_BADFORMAT_;
        out.biSizeImage = (DWORD)img_bytes;
        if (!tt_probe_poke_copy((void *)lp2, &out, sizeof(out))) return ICERR_BADPARAM_;
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_BEGIN_: {
        LRESULT qr = tt_iyuv32_DriverProc(id, nullptr, ICM_DECOMPRESS_QUERY_, lp1, lp2);
        if (qr == ICERR_OK_) {
            if (auto inst = iyuv_lookup(id)) inst->decomp_begun.store(true, std::memory_order_release);
        }
        return qr;
    }
    case ICM_DECOMPRESS_END_:
        if (auto inst = iyuv_lookup(id)) inst->decomp_begun.store(false, std::memory_order_release);
        return ICERR_OK_;
    case ICM_DECOMPRESS_: {
        /* Win11 26100 iyuv_32.dll requires ICM_DECOMPRESS_BEGIN before ICM_DECOMPRESS (returns (DWORD)-100). */
        auto inst = iyuv_lookup(id);
        if (!inst || !inst->decomp_begun.load(std::memory_order_acquire))
            return (LRESULT)(DWORD)ICERR_ERROR_;
        if (!lp1 || !tt_mem_readable((const void *)lp1, sizeof(ICDECOMPRESS_))) return ICERR_BADPARAM_;
        ICDECOMPRESS_ icd = {};
        if (!tt_probe_peek_copy(&icd, (const void *)lp1, sizeof(icd))) return ICERR_BADPARAM_;
        if (!icd.lpbiInput || !icd.lpInput || !icd.lpbiOutput || !icd.lpOutput) return ICERR_BADPARAM_;
        BITMAPINFOHEADER_ in = {}, out = {};
        if (!read_bih(icd.lpbiInput, &in) || !read_bih(icd.lpbiOutput, &out)) return ICERR_BADFORMAT_;
        if (iyuv_decompress_ok(in, &out) != ICERR_OK_) return ICERR_BADFORMAT_;
        size_t dst_bytes = 0, dst_stride = 0;
        uint32_t w = 0, h = 0;
        if (!dib_image_bytes(out, &dst_bytes, &dst_stride, &w, &h)) return ICERR_BADFORMAT_;
        uint64_t need = 0;
        if (!iyuv_frame_bytes(w, h, &need) || (in.biSizeImage != 0 && in.biSizeImage < need)) return ICERR_BADPARAM_;
        if (!tt_mem_readable(icd.lpInput, (size_t)need) || !tt_mem_writable(icd.lpOutput, dst_bytes))
            return ICERR_BADPARAM_;

        const uint8_t *src = (const uint8_t *)icd.lpInput;
        uint8_t *dst = (uint8_t *)icd.lpOutput;
        const uint8_t *ypl = src;
        const uint8_t *p1  = src + (size_t)w * h;
        const uint8_t *p2  = p1 + (size_t)(w / 2u) * (h / 2u);
        bool yv12 = (fcc_lower(in.biCompression) == FCC_YV12_);
        const uint8_t *upl = yv12 ? p2 : p1;
        const uint8_t *vpl = yv12 ? p1 : p2;
        uint32_t cw = w / 2u;
        bool dst_td = out.biHeight < 0;
        int bpp = out.biBitCount / 8;
        for (uint32_t y = 0; y < h; y++) {
            uint32_t dy = dst_td ? y : (h - 1u - y);
            uint8_t *drow = dst + (size_t)dy * dst_stride;
            const uint8_t *yr = ypl + (size_t)y * w;
            const uint8_t *ur = upl + (size_t)(y / 2u) * cw;
            const uint8_t *vr = vpl + (size_t)(y / 2u) * cw;
            for (uint32_t x = 0; x < w; x++) {
                uint8_t b, g, r;
                yuv_to_bgr(yr[x], ur[x >> 1], vr[x >> 1], b, g, r);
                drow[(size_t)x * bpp + 0] = b;
                drow[(size_t)x * bpp + 1] = g;
                drow[(size_t)x * bpp + 2] = r;
                if (bpp == 4) drow[(size_t)x * 4u + 3] = 0;
            }
        }
        if (tt_mem_writable(icd.lpbiOutput, sizeof(BITMAPINFOHEADER_))) {
            DWORD img_sz = (DWORD)dst_bytes;
            tt_probe_poke_copy((BYTE *)icd.lpbiOutput + offsetof(BITMAPINFOHEADER_, biSizeImage), &img_sz, sizeof(DWORD));
        }
        return ICERR_OK_;
    }
    case ICM_COMPRESS_QUERY_: {
        BITMAPINFOHEADER_ in = {}, out = {};
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in)) return ICERR_BADFORMAT_;
        if (!lp2) return iyuv_compress_ok(in, nullptr);
        if (!read_bih((const BITMAPINFOHEADER_ *)lp2, &out)) return ICERR_BADFORMAT_;
        return iyuv_compress_ok(in, &out);
    }
    case ICM_COMPRESS_GET_FORMAT_: {
        BITMAPINFOHEADER_ in = {};
        uint32_t iw = 0, ih = 0;
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in) || !dib_dims(in, &iw, &ih)) return ICERR_BADFORMAT_;
        if (iyuv_compress_ok(in, nullptr) != ICERR_OK_) return ICERR_BADFORMAT_;
        if (!lp2) return (LRESULT)sizeof(BITMAPINFOHEADER_);
        if (!tt_mem_writable((void *)lp2, sizeof(BITMAPINFOHEADER_))) return ICERR_BADPARAM_;
        uint64_t sz = 0;
        if (!iyuv_frame_bytes(iw, ih, &sz)) return ICERR_BADFORMAT_;
        BITMAPINFOHEADER_ out = {};
        out.biSize = sizeof(BITMAPINFOHEADER_);
        out.biWidth = (LONG)iw;
        out.biHeight = (LONG)ih;
        out.biPlanes = 1;
        out.biBitCount = 12;
        out.biCompression = FCC_IYUV_;
        out.biSizeImage = (DWORD)sz;
        if (!tt_probe_poke_copy((void *)lp2, &out, sizeof(out))) return ICERR_BADPARAM_;
        return ICERR_OK_;
    }
    case ICM_COMPRESS_GET_SIZE_: {
        BITMAPINFOHEADER_ in = {};
        uint32_t iw = 0, ih = 0;
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in) || !dib_dims(in, &iw, &ih)) return 0;
        uint64_t sz = 0;
        return iyuv_frame_bytes(iw, ih, &sz) ? (LRESULT)sz : 0;
    }
    case ICM_COMPRESS_BEGIN_:
        return tt_iyuv32_DriverProc(id, nullptr, ICM_COMPRESS_QUERY_, lp1, lp2);
    case ICM_COMPRESS_END_:
        return ICERR_OK_;
    case ICM_COMPRESS_: {
        if (!lp1 || !tt_mem_readable((const void *)lp1, sizeof(ICCOMPRESS_))) return ICERR_BADPARAM_;
        ICCOMPRESS_ icc = {};
        if (!tt_probe_peek_copy(&icc, (const void *)lp1, sizeof(icc))) return ICERR_BADPARAM_;
        if (!icc.lpbiInput || !icc.lpInput || !icc.lpbiOutput || !icc.lpOutput) return ICERR_BADPARAM_;
        BITMAPINFOHEADER_ in = {}, out = {};
        if (!read_bih(icc.lpbiInput, &in) || !read_bih(icc.lpbiOutput, &out)) return ICERR_BADFORMAT_;
        if (iyuv_compress_ok(in, &out) != ICERR_OK_) return ICERR_BADFORMAT_;
        uint32_t w = 0, h = 0;
        if (!dib_dims(in, &w, &h)) return ICERR_BADFORMAT_;
        uint64_t dst_bytes = 0;
        if (!iyuv_frame_bytes(w, h, &dst_bytes)) return ICERR_BADFORMAT_;
        if (is_iyuv_fcc(in.biCompression)) {
            if (in.biSizeImage != 0 && in.biSizeImage < dst_bytes) return ICERR_BADPARAM_;
            if (!tt_mem_readable(icc.lpInput, (size_t)dst_bytes) || !tt_mem_writable(icc.lpOutput, (size_t)dst_bytes))
                return ICERR_BADPARAM_;
            const uint8_t *src = (const uint8_t *)icc.lpInput;
            uint8_t *dst = (uint8_t *)icc.lpOutput;
            bool swap_uv = (fcc_lower(in.biCompression) == FCC_YV12_) != (fcc_lower(out.biCompression) == FCC_YV12_);
            if (!swap_uv) {
                memmove(dst, src, (size_t)dst_bytes);
            } else {
                size_t y_sz = (size_t)w * h;
                size_t uv_sz = (size_t)(w / 2u) * (h / 2u);
                bool overlap = (uintptr_t)src < (uintptr_t)dst + (size_t)dst_bytes &&
                               (uintptr_t)dst < (uintptr_t)src + (size_t)dst_bytes;
                if (overlap) {
                    uint8_t *tmp = (uint8_t *)malloc((size_t)dst_bytes);
                    if (!tmp) return ICERR_MEMORY_;
                    memcpy(tmp, src, y_sz);
                    memcpy(tmp + y_sz, src + y_sz + uv_sz, uv_sz);
                    memcpy(tmp + y_sz + uv_sz, src + y_sz, uv_sz);
                    memcpy(dst, tmp, (size_t)dst_bytes);
                    free(tmp);
                } else {
                    memcpy(dst, src, y_sz);
                    memcpy(dst + y_sz, src + y_sz + uv_sz, uv_sz);
                    memcpy(dst + y_sz + uv_sz, src + y_sz, uv_sz);
                }
            }
        } else {
            size_t src_bytes = 0, src_stride = 0;
            if (!dib_image_bytes(in, &src_bytes, &src_stride, &w, &h)) return ICERR_BADFORMAT_;
            if (!tt_mem_readable(icc.lpInput, src_bytes) || !tt_mem_writable(icc.lpOutput, (size_t)dst_bytes))
                return ICERR_BADPARAM_;

            const uint8_t *src = (const uint8_t *)icc.lpInput;
            uint8_t *dst = (uint8_t *)icc.lpOutput;
            uint8_t *ypl = dst;
            uint8_t *p1  = dst + (size_t)w * h;
            uint8_t *p2  = p1 + (size_t)(w / 2u) * (h / 2u);
            bool yv12 = (fcc_lower(out.biCompression) == FCC_YV12_);
            uint8_t *upl = yv12 ? p2 : p1;
            uint8_t *vpl = yv12 ? p1 : p2;
            bool src_td = in.biHeight < 0;
            int bpp = in.biBitCount / 8;
            uint32_t cw = w / 2u;
            for (uint32_t y = 0; y < h; y++) {
                uint32_t sy = src_td ? y : (h - 1u - y);
                const uint8_t *srow = src + (size_t)sy * src_stride;
                uint8_t *yr = ypl + (size_t)y * w;
                for (uint32_t x = 0; x < w; x++) {
                    uint8_t yv, uv, vv;
                    bgr_to_yuv(srow[(size_t)x * bpp + 0], srow[(size_t)x * bpp + 1], srow[(size_t)x * bpp + 2], yv, uv, vv);
                    yr[x] = yv;
                    if ((y & 1u) == 0 && (x & 1u) == 0) {
                        upl[(size_t)(y / 2u) * cw + (x / 2u)] = uv;
                        vpl[(size_t)(y / 2u) * cw + (x / 2u)] = vv;
                    }
                }
            }
        }
        if (tt_mem_writable(icc.lpbiOutput, sizeof(BITMAPINFOHEADER_))) {
            DWORD img_sz = (DWORD)dst_bytes;
            tt_probe_poke_copy((BYTE *)icc.lpbiOutput + offsetof(BITMAPINFOHEADER_, biSizeImage), &img_sz, sizeof(DWORD));
        }
        if (icc.lpdwFlags && tt_mem_writable(icc.lpdwFlags, sizeof(DWORD))) {
            DWORD fl = AVIIF_KEYFRAME_;
            tt_probe_poke_copy(icc.lpdwFlags, &fl, sizeof(DWORD));
        }
        if (icc.lpckid && tt_mem_writable(icc.lpckid, sizeof(DWORD))) {
            DWORD ck = mk_fcc('0', '0', 'd', 'c');
            tt_probe_poke_copy(icc.lpckid, &ck, sizeof(DWORD));
        }
        return ICERR_OK_;
    }
    default:
        return ICERR_UNSUPPORTED_;
    }
}

/* ================================================================== iccvid / msvidc32 / ir50_32 (FFmpeg + fallback) */

enum class AvVfwKind { CVID, MSVC, IV50 };

struct AvVfwMeta {
    AvVfwKind   kind;
    DWORD       fcc;
    const char *name;
    const char *desc;
    const char *drv;
#ifdef TT_HAVE_FFMPEG
    AVCodecID   codec_id;
#endif
};

static const AvVfwMeta k_av_vfw[] = {
    { AvVfwKind::CVID, FCC_CVID_, "CVID", "Cinepak Codec by Radius", "iccvid.dll"
#ifdef TT_HAVE_FFMPEG
      , AV_CODEC_ID_CINEPAK
#endif
    },
    { AvVfwKind::MSVC, FCC_MSVC_, "MSVC", "Microsoft Video 1", "msvidc32.dll"
#ifdef TT_HAVE_FFMPEG
      , AV_CODEC_ID_MSVIDEO1
#endif
    },
    { AvVfwKind::IV50, FCC_IV50_, "IV50", "Indeo video 5.10", "ir50_32.dll"
#ifdef TT_HAVE_FFMPEG
      , AV_CODEC_ID_INDEO5
#endif
    },
};

static bool vfw_fcc_matches(AvVfwKind kind, DWORD comp)
{
    if (kind == AvVfwKind::CVID) return comp == FCC_CVID_; /* Win11 iccvid.dll requires lowercase 'cvid' */
    DWORD l = fcc_lower(comp);
    if (kind == AvVfwKind::IV50) return l == FCC_IV50_;
    return l == FCC_MSVC_ || l == FCC_CRAM_ || l == FCC_WHAM_;
}

struct AvVfwInst {
    AvVfwKind  kind;
    pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
#ifdef TT_HAVE_FFMPEG
    AVCodecContext *ctx = nullptr;
    AVFrame        *frm = nullptr;
    SwsContext     *sws = nullptr;
    int sws_w = 0, sws_h = 0, sws_dw = 0, sws_dh = 0, sws_sf = -1, sws_df = -1;
    void reset()
    {
        if (sws) { av.sws_freeContext(sws); sws = nullptr; }
        sws_w = sws_h = sws_dw = sws_dh = 0; sws_sf = sws_df = -1;
        if (frm) { av.av_frame_free(&frm); frm = nullptr; }
        if (ctx) { av.avcodec_free_context(&ctx); ctx = nullptr; }
    }
#endif
    ~AvVfwInst()
    {
#ifdef TT_HAVE_FFMPEG
        reset();
#endif
        pthread_mutex_destroy(&mtx);
    }
};

static pthread_mutex_t g_av_vfw_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::map<DWORD_PTR, std::shared_ptr<AvVfwInst>> g_av_vfw_insts;
static std::atomic<uint32_t> g_av_vfw_next_id{ 0x5000 };

static std::shared_ptr<AvVfwInst> av_vfw_lookup(DWORD_PTR id)
{
    tt::SysvScopedLock l(g_av_vfw_mtx);
    auto it = g_av_vfw_insts.find(id);
    return it == g_av_vfw_insts.end() ? nullptr : it->second;
}

#ifdef TT_HAVE_FFMPEG
static LRESULT av_vfw_begin_locked(AvVfwInst *inst, const AvVfwMeta &meta, const BITMAPINFOHEADER_ &in)
{
    if (!tt_av_load()) return ICERR_UNSUPPORTED_;
    uint32_t iw = 0, ih = 0;
    if (!dib_dims(in, &iw, &ih)) return ICERR_BADFORMAT_;
    inst->reset();
    const AVCodec *codec = av.avcodec_find_decoder(meta.codec_id);
    if (!codec) return ICERR_UNSUPPORTED_;
    inst->ctx = av.avcodec_alloc_context3(codec);
    inst->frm = av.av_frame_alloc();
    if (!inst->ctx || !inst->frm) { inst->reset(); return ICERR_MEMORY_; }
    inst->ctx->width = (int)iw;
    inst->ctx->height = (int)ih;
    inst->ctx->bits_per_coded_sample = in.biBitCount;
    if (av.avcodec_open2(inst->ctx, codec, nullptr) < 0) { inst->reset(); return ICERR_ERROR_; }
    return ICERR_OK_;
}
#endif

static LRESULT av_vfw_decompress_ok(AvVfwKind kind, const BITMAPINFOHEADER_ &in, const BITMAPINFOHEADER_ *out)
{
    uint32_t iw = 0, ih = 0;
    if (!dib_dims(in, &iw, &ih)) return ICERR_BADFORMAT_;
    if (!vfw_fcc_matches(kind, in.biCompression)) return ICERR_BADFORMAT_;
    if (!out) return ICERR_OK_;
    uint32_t ow = 0, oh = 0;
    if (!dib_dims(*out, &ow, &oh)) return ICERR_BADFORMAT_;
    if (ow != iw || oh != ih || out->biCompression != BI_RGB_) return ICERR_BADFORMAT_;
    if (out->biBitCount != 16 && out->biBitCount != 24 && out->biBitCount != 32) return ICERR_BADFORMAT_;
    return ICERR_OK_;
}

static LRESULT av_vfw_driver_proc(AvVfwKind kind, DWORD_PTR id, HANDLE, UINT msg, LPARAM lp1, LPARAM lp2)
{
    const AvVfwMeta &meta = k_av_vfw[(int)kind];
    switch (msg) {
    case DRV_LOAD_: case DRV_ENABLE_: case DRV_DISABLE_: case DRV_FREE_:
    case DRV_CONFIGURE_: case DRV_INSTALL_: case DRV_REMOVE_:
        return 1;
    case DRV_QUERYCONFIGURE_:
        return 0;
    case DRV_OPEN_: {
        auto inst = tt::try_make_shared<AvVfwInst>();
        if (!inst) return 0;
        inst->kind = kind;
        DWORD_PTR new_id = (DWORD_PTR)g_av_vfw_next_id.fetch_add(1, std::memory_order_relaxed);
        tt::SysvScopedLock l(g_av_vfw_mtx);
        if (g_av_vfw_insts.find(new_id) == g_av_vfw_insts.end() &&
            !tt::try_alloc_probe(sizeof(decltype(g_av_vfw_insts)::value_type) + 64u))
            return 0;
        g_av_vfw_insts[new_id] = std::move(inst);
        return (LRESULT)new_id;
    }
    case DRV_CLOSE_: {
        std::shared_ptr<AvVfwInst> inst;
        {
            tt::SysvScopedLock l(g_av_vfw_mtx);
            auto it = g_av_vfw_insts.find(id);
            if (it != g_av_vfw_insts.end()) { inst = std::move(it->second); g_av_vfw_insts.erase(it); }
        }
        return 1;
    }
    case ICM_GETINFO_:
        return fill_icinfo(lp1, lp2, meta.fcc, 0, meta.name, meta.desc, meta.drv);
    case ICM_DECOMPRESS_QUERY_: {
        BITMAPINFOHEADER_ in = {}, out = {};
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in)) return ICERR_BADFORMAT_;
        if (!lp2) return av_vfw_decompress_ok(kind, in, nullptr);
        if (!read_bih((const BITMAPINFOHEADER_ *)lp2, &out)) return ICERR_BADFORMAT_;
        return av_vfw_decompress_ok(kind, in, &out);
    }
    case ICM_DECOMPRESS_GET_FORMAT_: {
        BITMAPINFOHEADER_ in = {};
        uint32_t iw = 0, ih = 0;
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in) || !dib_dims(in, &iw, &ih)) return ICERR_BADFORMAT_;
        if (av_vfw_decompress_ok(kind, in, nullptr) != ICERR_OK_) return ICERR_BADFORMAT_;
        if (!lp2) return (LRESULT)sizeof(BITMAPINFOHEADER_);
        if (!tt_mem_writable((void *)lp2, sizeof(BITMAPINFOHEADER_))) return ICERR_BADPARAM_;
        BITMAPINFOHEADER_ out = {};
        out.biSize = sizeof(BITMAPINFOHEADER_);
        out.biWidth = (LONG)iw;
        out.biHeight = (LONG)ih;
        out.biPlanes = 1;
        out.biBitCount = 24;
        out.biCompression = BI_RGB_;
        size_t bytes = 0;
        if (!dib_image_bytes(out, &bytes)) return ICERR_BADFORMAT_;
        out.biSizeImage = (DWORD)bytes;
        if (!tt_probe_poke_copy((void *)lp2, &out, sizeof(out))) return ICERR_BADPARAM_;
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_BEGIN_: {
        BITMAPINFOHEADER_ in = {}, out = {};
        if (!read_bih((const BITMAPINFOHEADER_ *)lp1, &in)) return ICERR_BADFORMAT_;
        LRESULT qr = ICERR_OK_;
        if (lp2) {
            if (!read_bih((const BITMAPINFOHEADER_ *)lp2, &out)) return ICERR_BADFORMAT_;
            qr = av_vfw_decompress_ok(kind, in, &out);
        } else {
            qr = av_vfw_decompress_ok(kind, in, nullptr);
        }
        if (qr != ICERR_OK_) return qr;
#ifdef TT_HAVE_FFMPEG
        auto inst = av_vfw_lookup(id);
        if (!inst) return ICERR_BADHANDLE_;
        tt::SysvScopedLock il(inst->mtx);
        return av_vfw_begin_locked(inst.get(), meta, in);
#else
        return ICERR_UNSUPPORTED_;
#endif
    }
    case ICM_DECOMPRESS_END_: {
#ifdef TT_HAVE_FFMPEG
        auto inst = av_vfw_lookup(id);
        if (inst) { tt::SysvScopedLock il(inst->mtx); inst->reset(); }
#endif
        return ICERR_OK_;
    }
    case ICM_DECOMPRESS_: {
#ifdef TT_HAVE_FFMPEG
        if (!lp1 || !tt_mem_readable((const void *)lp1, sizeof(ICDECOMPRESS_))) return ICERR_BADPARAM_;
        ICDECOMPRESS_ icd = {};
        if (!tt_probe_peek_copy(&icd, (const void *)lp1, sizeof(icd))) return ICERR_BADPARAM_;
        if (!icd.lpbiInput || !icd.lpInput || !icd.lpbiOutput || !icd.lpOutput) return ICERR_BADPARAM_;
        BITMAPINFOHEADER_ in = {}, out = {};
        if (!read_bih(icd.lpbiInput, &in) || !read_bih(icd.lpbiOutput, &out)) return ICERR_BADFORMAT_;
        if (av_vfw_decompress_ok(kind, in, &out) != ICERR_OK_) return ICERR_BADFORMAT_;
        if (!av_vfw_lookup(id)) return ICERR_BADHANDLE_;
        if (in.biSizeImage == 0) return ICERR_BADPARAM_;
        size_t dst_bytes = 0, dst_stride = 0;
        uint32_t dw = 0, dh = 0;
        if (!dib_image_bytes(out, &dst_bytes, &dst_stride, &dw, &dh)) return ICERR_BADFORMAT_;
        if (!tt_mem_readable(icd.lpInput, in.biSizeImage) || !tt_mem_writable(icd.lpOutput, dst_bytes))
            return ICERR_BADPARAM_;
        if (!tt_av_load()) return ICERR_UNSUPPORTED_;
        if (in.biSizeImage > (DWORD)INT_MAX) return ICERR_MEMORY_;

        /* The program's memory is read before inst->mtx is taken and written after it is given back (bug: an access violation under
         * the lock ended the process). refs: freed also when one ends the call */
        tt::CallRefs refs;
        AVPacket *pkt = av.av_packet_alloc();
        if (!pkt) return ICERR_MEMORY_;
        refs.hold(pkt, [](void *p) { AVPacket *k = (AVPacket *)p; av.av_packet_free(&k); });
        if (av.av_new_packet(pkt, (int)in.biSizeImage) < 0) return ICERR_MEMORY_;
        if (!tt_probe_peek_copy(pkt->data, icd.lpInput, in.biSizeImage)) return ICERR_BADPARAM_;
        if (in.biBitCount && in.biBitCount <= 8) {
            DWORD colors[256];
            const DWORD all = 1u << in.biBitCount, n = in.biClrUsed && in.biClrUsed < all ? in.biClrUsed : all;
            const uint8_t *table = (const uint8_t *)icd.lpbiInput + in.biSize;
            if (tt_mem_readable(table, n * 4u) && tt_probe_peek_copy(colors, table, n * 4u)) {
                if (!tt_av_packet_palette(av, pkt, colors, n)) return ICERR_MEMORY_;
            }
        }
        size_t pic_sz = 0;
        if (!tt::checked_add(dst_bytes, (size_t)TT_OVERREAD, &pic_sz)) return ICERR_MEMORY_;
        uint8_t *pic = (uint8_t *)calloc(1, pic_sz);   /* (the scaler can write whole vectors) */
        if (!pic) return ICERR_MEMORY_;
        refs.hold(pic, free);
        {
            auto inst = av_vfw_lookup(id);
            if (!inst) return ICERR_BADHANDLE_;
            tt::SysvScopedLock il(inst->mtx);
            if (!inst->ctx) {
                LRESULT br = av_vfw_begin_locked(inst.get(), meta, in);
                if (br != ICERR_OK_) return br;
            }
            if (av.avcodec_send_packet(inst->ctx, pkt) < 0) return ICERR_ERROR_;
            av.av_frame_unref(inst->frm);
            if (av.avcodec_receive_frame(inst->ctx, inst->frm) < 0 || inst->frm->width <= 0 || inst->frm->height <= 0)
                return ICERR_DONTDRAW_;

            AVPixelFormat df = (out.biBitCount == 32) ? AV_PIX_FMT_BGRA : (out.biBitCount == 24 ? AV_PIX_FMT_BGR24 : AV_PIX_FMT_RGB555LE);
            if (!inst->sws || inst->sws_w != inst->frm->width || inst->sws_h != inst->frm->height ||
                inst->sws_dw != (int)dw || inst->sws_dh != (int)dh || inst->sws_sf != inst->frm->format || inst->sws_df != (int)df) {
                if (inst->sws) av.sws_freeContext(inst->sws);
                inst->sws = av.sws_getContext(inst->frm->width, inst->frm->height, (AVPixelFormat)inst->frm->format,
                                              (int)dw, (int)dh, df, SWS_BILINEAR, nullptr, nullptr, nullptr);
                if (!inst->sws) return ICERR_ERROR_;
                inst->sws_w = inst->frm->width; inst->sws_h = inst->frm->height;
                inst->sws_dw = (int)dw; inst->sws_dh = (int)dh;
                inst->sws_sf = inst->frm->format; inst->sws_df = (int)df;
            }
            bool td = out.biHeight < 0;
            uint8_t *dp[4] = { td ? pic : pic + (size_t)(dh - 1u) * dst_stride, nullptr, nullptr, nullptr };
            int dl[4] = { td ? (int)dst_stride : -(int)dst_stride, 0, 0, 0 };
            av.sws_scale(inst->sws, inst->frm->data, inst->frm->linesize, 0, inst->frm->height, dp, dl);
        }
        if (!tt_probe_poke_copy(icd.lpOutput, pic, dst_bytes)) return ICERR_BADPARAM_;
        if (tt_mem_writable(icd.lpbiOutput, sizeof(BITMAPINFOHEADER_))) {
            DWORD img_sz = (DWORD)dst_bytes;
            tt_probe_poke_copy((BYTE *)icd.lpbiOutput + offsetof(BITMAPINFOHEADER_, biSizeImage), &img_sz, sizeof(DWORD));
        }
        return ICERR_OK_;
#else
        return ICERR_UNSUPPORTED_;
#endif
    }
    default:
        return ICERR_UNSUPPORTED_;
    }
}

static LRESULT WINAPI tt_iccvid_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return av_vfw_driver_proc(AvVfwKind::CVID, id, h, m, p1, p2);
}
static LRESULT WINAPI tt_msvidc32_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return av_vfw_driver_proc(AvVfwKind::MSVC, id, h, m, p1, p2);
}
static LRESULT WINAPI tt_ir50_32_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return av_vfw_driver_proc(AvVfwKind::IV50, id, h, m, p1, p2);
}
static HRESULT WINAPI tt_ir50_32_DllRegisterServer(void)   { return S_OK; }
static HRESULT WINAPI tt_ir50_32_DllUnregisterServer(void) { return S_OK; }

/* ================================================================== mciavi32 / mciqtz32 */

constexpr UINT MCI_OPEN_DRIVER_     = 0x0801;
constexpr UINT MCI_CLOSE_DRIVER_    = 0x0802;
constexpr UINT MCI_PLAY_            = 0x0806;
constexpr UINT MCI_SEEK_            = 0x0807;
constexpr UINT MCI_STOP_            = 0x0808;
constexpr UINT MCI_PAUSE_           = 0x0809;
constexpr UINT MCI_INFO_            = 0x080A;
constexpr UINT MCI_GETDEVCAPS_      = 0x080B;
constexpr UINT MCI_SET_             = 0x080D;
constexpr UINT MCI_STATUS_          = 0x0814;
constexpr UINT MCI_REALIZE_         = 0x0840;
constexpr UINT MCI_WINDOW_          = 0x0841;
constexpr UINT MCI_PUT_             = 0x0842;
constexpr UINT MCI_WHERE_           = 0x0843;
constexpr UINT MCI_UPDATE_          = 0x0854;
constexpr UINT MCI_RESUME_          = 0x0855;

constexpr UINT MCI_DEVTYPE_DIGITAL_VIDEO_ = 520;
constexpr UINT MCI_NO_COMMAND_TABLE_      = (UINT)-1;
constexpr DWORD MCI_GETDEVCAPS_ITEM_      = 0x00000100u;
constexpr DWORD MCI_GETDEVCAPS_CAN_RECORD_      = 0x0001u;
constexpr DWORD MCI_GETDEVCAPS_HAS_AUDIO_       = 0x0002u;
constexpr DWORD MCI_GETDEVCAPS_HAS_VIDEO_       = 0x0003u;
constexpr DWORD MCI_GETDEVCAPS_DEVICE_TYPE_     = 0x0004u;
constexpr DWORD MCI_GETDEVCAPS_USES_FILES_      = 0x0005u;
constexpr DWORD MCI_GETDEVCAPS_COMPOUND_DEVICE_ = 0x0006u;
constexpr DWORD MCI_GETDEVCAPS_CAN_EJECT_       = 0x0007u;
constexpr DWORD MCI_GETDEVCAPS_CAN_PLAY_        = 0x0008u;
constexpr DWORD MCI_GETDEVCAPS_CAN_SAVE_        = 0x0009u;
constexpr DWORD MCI_STATUS_ITEM_        = 0x00000100u;
constexpr DWORD MCI_STATUS_LENGTH_      = 0x00000001u;
constexpr DWORD MCI_STATUS_POSITION_    = 0x00000002u;
constexpr DWORD MCI_STATUS_MODE_        = 0x00000004u;
constexpr DWORD MCI_STATUS_MEDIA_PRESENT_ = 0x00000005u;
constexpr DWORD MCI_STATUS_TIME_FORMAT_ = 0x00000006u;
constexpr DWORD MCI_STATUS_READY_       = 0x00000007u;
constexpr DWORD MCI_MODE_STOP_          = 525;
constexpr DWORD MCI_MODE_PLAY_          = 526;
constexpr DWORD MCI_MODE_PAUSE_         = 529;
constexpr DWORD MCI_INFO_PRODUCT_       = 0x00000100u;
constexpr DWORD MCI_RESOURCE_RETURNED_  = 0x00010000u;
constexpr DWORD MCIERR_INVALID_DEVICE_ID_    = 257;
constexpr DWORD MCIERR_MISSING_PARAMETER_    = 273;
constexpr DWORD MCIERR_UNSUPPORTED_FUNCTION_ = 274;
constexpr DWORD MCIERR_OUTOFRANGE_           = 282;
constexpr DWORD MCIERR_NULL_PARAMETER_BLOCK_ = 297;

#pragma pack(push, 1)
struct MCI_OPEN_DRV_W_ { UINT wDeviceID; WCHAR *lpstrParams; UINT wCustomCommandTable; UINT wType; };
struct MCI_DEVCAPS_P_  { DWORD_PTR dwCallback; DWORD dwReturn; DWORD dwItem; };
struct MCI_STATUS_P_   { DWORD_PTR dwCallback; DWORD_PTR dwReturn; DWORD dwItem; DWORD dwTrack; };
struct MCI_INFO_W_     { DWORD_PTR dwCallback; WCHAR *lpstrReturn; DWORD dwRetSize; };
struct MCI_SET_P_      { DWORD_PTR dwCallback; DWORD dwTimeFormat; DWORD dwAudio; };
struct MCI_SEEK_P_     { DWORD_PTR dwCallback; DWORD dwTo; };
struct MCI_RECT_P_     { DWORD_PTR dwCallback; LONG left, top, right, bottom; };
#pragma pack(pop)

struct MciVideoInst {
    bool  is_quartz = false;
    DWORD mode = MCI_MODE_STOP_;
    DWORD time_format = 3; /* MCI_FORMAT_FRAMES */
    DWORD position = 0;
    LONG  rc[4] = { 0, 0, 320, 240 };
};

static pthread_mutex_t g_mci_vid_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::map<DWORD_PTR, MciVideoInst> g_mci_vid_insts;
static std::atomic<uint32_t> g_mci_vid_next_id{ 0x6000 };

static LRESULT mci_video_driver_proc(bool is_quartz, DWORD_PTR id, HANDLE hDrv, UINT msg, LPARAM lp1, LPARAM lp2)
{
    const char *product = is_quartz ? "Microsoft DirectShow MCI Video" : "Microsoft AVI Video";
    switch (msg) {
    case DRV_LOAD_: case DRV_FREE_: case DRV_ENABLE_: case DRV_DISABLE_:
        return 1;
    case DRV_QUERYCONFIGURE_:
        return 0;
    case DRV_CONFIGURE_:
        return 1;
    case DRV_INSTALL_: case DRV_REMOVE_:
        return 2;
    case DRV_OPEN_: {
        if (lp2 && tt_mem_writable((void *)lp2, sizeof(MCI_OPEN_DRV_W_))) {
            MCI_OPEN_DRV_W_ p = {};
            if (tt_probe_peek_copy(&p, (const void *)lp2, sizeof(p))) {
                p.wCustomCommandTable = MCI_NO_COMMAND_TABLE_;
                p.wType = MCI_DEVTYPE_DIGITAL_VIDEO_;
                tt_probe_poke_copy((void *)lp2, &p, sizeof(p));
            }
        }
        DWORD_PTR nid = (DWORD_PTR)g_mci_vid_next_id.fetch_add(1, std::memory_order_relaxed);
        MciVideoInst inst = {};
        inst.is_quartz = is_quartz;
        tt::SysvScopedLock l(g_mci_vid_mtx);
        if (g_mci_vid_insts.find(nid) == g_mci_vid_insts.end() &&
            !tt::try_alloc_probe(sizeof(decltype(g_mci_vid_insts)::value_type) + 64u))
            return 0;
        g_mci_vid_insts[nid] = inst;
        return (LRESULT)nid;
    }
    case DRV_CLOSE_: {
        tt::SysvScopedLock l(g_mci_vid_mtx);
        g_mci_vid_insts.erase(id);
        return 1;
    }
    case MCI_OPEN_DRIVER_:
        return 0;
    case MCI_CLOSE_DRIVER_: {
        tt::SysvScopedLock l(g_mci_vid_mtx);
        auto it = g_mci_vid_insts.find(id);
        if (it != g_mci_vid_insts.end()) it->second.mode = MCI_MODE_STOP_;
        return 0;
    }
    case MCI_GETDEVCAPS_: {
        if (!lp2 || !tt_mem_writable((void *)lp2, sizeof(MCI_DEVCAPS_P_))) return MCIERR_NULL_PARAMETER_BLOCK_;
        if (!((DWORD)lp1 & MCI_GETDEVCAPS_ITEM_)) return MCIERR_MISSING_PARAMETER_;
        MCI_DEVCAPS_P_ p = {};
        if (!tt_probe_peek_copy(&p, (const void *)lp2, sizeof(p))) return MCIERR_NULL_PARAMETER_BLOCK_;
        LRESULT ret = 0;
        switch (p.dwItem) {
        case MCI_GETDEVCAPS_CAN_PLAY_:
        case MCI_GETDEVCAPS_HAS_AUDIO_:
        case MCI_GETDEVCAPS_HAS_VIDEO_:
        case MCI_GETDEVCAPS_USES_FILES_:
        case MCI_GETDEVCAPS_COMPOUND_DEVICE_: p.dwReturn = 1; break;
        case MCI_GETDEVCAPS_CAN_RECORD_:
        case MCI_GETDEVCAPS_CAN_EJECT_:
        case MCI_GETDEVCAPS_CAN_SAVE_:        p.dwReturn = 0; break;
        case MCI_GETDEVCAPS_DEVICE_TYPE_:
            p.dwReturn = MCI_DEVTYPE_DIGITAL_VIDEO_;
            ret = (LRESULT)MCI_RESOURCE_RETURNED_;
            break;
        default:
            return MCIERR_UNSUPPORTED_FUNCTION_;
        }
        return tt_probe_poke_copy((void *)lp2, &p, sizeof(p)) ? ret : MCIERR_NULL_PARAMETER_BLOCK_;
    }
    case MCI_INFO_: {
        if (!lp2 || !tt_mem_writable((void *)lp2, sizeof(MCI_INFO_W_))) return MCIERR_NULL_PARAMETER_BLOCK_;
        if (!((DWORD)lp1 & MCI_INFO_PRODUCT_)) return MCIERR_MISSING_PARAMETER_;
        MCI_INFO_W_ p = {};
        if (!tt_probe_peek_copy(&p, (const void *)lp2, sizeof(p))) return MCIERR_NULL_PARAMETER_BLOCK_;
        size_t bytes = 0;
        if (!p.lpstrReturn || p.dwRetSize == 0 ||
            !tt::checked_mul((size_t)p.dwRetSize, sizeof(WCHAR), &bytes) ||
            !tt_mem_writable(p.lpstrReturn, bytes))
            return MCIERR_OUTOFRANGE_;
        WCHAR tmp[64];
        size_t cap = std::min<size_t>((size_t)p.dwRetSize, sizeof(tmp) / sizeof(tmp[0]));
        copy_wstr_n(tmp, cap, product);
        size_t out_n = 0;
        while (out_n + 1 < cap && tmp[out_n]) out_n++;
        if (!tt_probe_poke_copy(p.lpstrReturn, tmp, (out_n + 1) * sizeof(WCHAR))) return MCIERR_OUTOFRANGE_;
        return 0;
    }
    case MCI_STATUS_: {
        if (!lp2 || !tt_mem_writable((void *)lp2, sizeof(MCI_STATUS_P_))) return MCIERR_NULL_PARAMETER_BLOCK_;
        if (!((DWORD)lp1 & MCI_STATUS_ITEM_)) return MCIERR_MISSING_PARAMETER_;
        MCI_STATUS_P_ p = {};
        if (!tt_probe_peek_copy(&p, (const void *)lp2, sizeof(p))) return MCIERR_NULL_PARAMETER_BLOCK_;
        {
            tt::SysvScopedLock l(g_mci_vid_mtx);
            auto it = g_mci_vid_insts.find(id);
            if (it == g_mci_vid_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
            switch (p.dwItem) {
            case MCI_STATUS_MODE_:          p.dwReturn = it->second.mode; break;
            case MCI_STATUS_READY_:         p.dwReturn = 1; break;
            case MCI_STATUS_MEDIA_PRESENT_: p.dwReturn = 1; break;
            case MCI_STATUS_TIME_FORMAT_:   p.dwReturn = it->second.time_format; break;
            case MCI_STATUS_POSITION_:      p.dwReturn = it->second.position; break;
            case MCI_STATUS_LENGTH_:        p.dwReturn = 0; break;
            default:                        return MCIERR_UNSUPPORTED_FUNCTION_;
            }
        }
        return tt_probe_poke_copy((void *)lp2, &p, sizeof(p)) ? 0 : MCIERR_NULL_PARAMETER_BLOCK_;
    }
    case MCI_PLAY_: {
        tt::SysvScopedLock l(g_mci_vid_mtx);
        auto it = g_mci_vid_insts.find(id);
        if (it == g_mci_vid_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        it->second.mode = MCI_MODE_PLAY_;
        return 0;
    }
    case MCI_STOP_: {
        tt::SysvScopedLock l(g_mci_vid_mtx);
        auto it = g_mci_vid_insts.find(id);
        if (it == g_mci_vid_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        it->second.mode = MCI_MODE_STOP_;
        return 0;
    }
    case MCI_PAUSE_: {
        tt::SysvScopedLock l(g_mci_vid_mtx);
        auto it = g_mci_vid_insts.find(id);
        if (it == g_mci_vid_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        if (it->second.mode == MCI_MODE_PLAY_) it->second.mode = MCI_MODE_PAUSE_;
        return 0;
    }
    case MCI_RESUME_: {
        tt::SysvScopedLock l(g_mci_vid_mtx);
        auto it = g_mci_vid_insts.find(id);
        if (it == g_mci_vid_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        if (it->second.mode == MCI_MODE_PAUSE_) it->second.mode = MCI_MODE_PLAY_;
        return 0;
    }
    case MCI_SEEK_: {
        MCI_SEEK_P_ p = {};
        bool has_p = lp2 && tt_probe_peek_copy(&p, (const void *)lp2, sizeof(p));
        tt::SysvScopedLock l(g_mci_vid_mtx);
        auto it = g_mci_vid_insts.find(id);
        if (it == g_mci_vid_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        if (has_p) it->second.position = p.dwTo;
        it->second.mode = MCI_MODE_STOP_;
        return 0;
    }
    case MCI_SET_: {
        MCI_SET_P_ p = {};
        bool has_p = lp2 && tt_probe_peek_copy(&p, (const void *)lp2, sizeof(p));
        tt::SysvScopedLock l(g_mci_vid_mtx);
        auto it = g_mci_vid_insts.find(id);
        if (it == g_mci_vid_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
        if (has_p && ((DWORD)lp1 & 0x00000400u)) it->second.time_format = p.dwTimeFormat;
        return 0;
    }
    case MCI_WHERE_: {
        if (!lp2 || !tt_mem_writable((void *)lp2, sizeof(MCI_RECT_P_))) return MCIERR_NULL_PARAMETER_BLOCK_;
        MCI_RECT_P_ p = {};
        if (!tt_probe_peek_copy(&p, (const void *)lp2, sizeof(p))) return MCIERR_NULL_PARAMETER_BLOCK_;
        {
            tt::SysvScopedLock l(g_mci_vid_mtx);
            auto it = g_mci_vid_insts.find(id);
            if (it == g_mci_vid_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
            p.left = it->second.rc[0]; p.top = it->second.rc[1];
            p.right = it->second.rc[2]; p.bottom = it->second.rc[3];
        }
        return tt_probe_poke_copy((void *)lp2, &p, sizeof(p)) ? 0 : MCIERR_NULL_PARAMETER_BLOCK_;
    }
    case MCI_PUT_: {
        MCI_RECT_P_ p;
        if (lp2 && tt_probe_peek_copy(&p, (const void *)lp2, sizeof(p))) {
            tt::SysvScopedLock l(g_mci_vid_mtx);
            auto it = g_mci_vid_insts.find(id);
            if (it == g_mci_vid_insts.end()) return MCIERR_INVALID_DEVICE_ID_;
            it->second.rc[0] = p.left; it->second.rc[1] = p.top;
            it->second.rc[2] = p.right; it->second.rc[3] = p.bottom;
        }
        return 0;
    }
    case MCI_WINDOW_: case MCI_REALIZE_: case MCI_UPDATE_:
        return 0;
    default: {
        auto def_proc = (LRESULT (WINAPI *)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM))TT_CACHED_FN("winmm", "DefDriverProc");
        return def_proc ? def_proc(id, hDrv, msg, lp1, lp2) : 0;
    }
    }
}

static LRESULT WINAPI tt_mciavi32_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return mci_video_driver_proc(false, id, h, m, p1, p2);
}
static LRESULT WINAPI tt_mciqtz32_DriverProc(DWORD_PTR id, HANDLE h, UINT m, LPARAM p1, LPARAM p2)
{
    return mci_video_driver_proc(true, id, h, m, p1, p2);
}

}   // namespace

/* ================================================================== Exports */

TT_EXPORTS("msrle32", msrle32,
    { "DriverProc", (void *)tt_msrle32_DriverProc }
)

TT_EXPORTS("iyuv_32", iyuv_32,
    { "DriverProc", (void *)tt_iyuv32_DriverProc }
)

TT_EXPORTS("iccvid", iccvid,
    { "DriverProc", (void *)tt_iccvid_DriverProc }
)

TT_EXPORTS("msvidc32", msvidc32,
    { "DriverProc", (void *)tt_msvidc32_DriverProc }
)

TT_EXPORTS("ir50_32", ir50_32,
    { "DriverProc", (void *)tt_ir50_32_DriverProc },
    { "DllRegisterServer", (void *)tt_ir50_32_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_ir50_32_DllUnregisterServer }
)

TT_EXPORTS("mciavi32", mciavi32,
    { "DriverProc", (void *)tt_mciavi32_DriverProc }
)

TT_EXPORTS("mciqtz32", mciqtz32,
    { "DriverProc", (void *)tt_mciqtz32_DriverProc }
)
