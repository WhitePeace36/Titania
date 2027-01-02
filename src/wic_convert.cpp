/*
 * WIC pixel formats and conversions (IWICFormatConverter, WICConvertBitmapSource, the encoders).
 *
 * Rules (Windows'):
 *   - 8/16-bit integer formats are gamma (sRGB) encoded; float, half, fixed-point and RGBE formats are
 *     linear (scRGB). Converting between the two applies the sRGB transfer function to colour, never alpha.
 *   - straight -> premultiplied: c * a / 255 rounded; premultiplied -> straight: c * 255 / a rounded
 *     (clamped), 0 for a == 0. Premultiplied -> a format without alpha drops alpha (the colour as
 *     composited on black); premultiplied -> premultiplied keeps the values.
 *   - colour -> gray: Y = 0.2125 R + 0.7154 G + 0.0721 B (Microsoft's Rec.709 rounding, as D2D) on linear
 *     values (8/16-bit sources are linearised first), then sRGB-encoded and rounded for integer gray formats
 *     (red 255 -> 127, green -> 220, blue -> 76, cyan -> 230; RGB 7,37,20 -> 32 on Win11 26100).
 *   - formats without alpha read as opaque; 32bppBGR/RGB are written with 0xFF in the unused byte.
 *   - indexed destinations take the nearest palette entry; pixels at or below the alpha threshold
 *     (percent) take the palette's first transparent entry.
 *
 * Fast paths cover the 8-bit formats games and GDI+ use (palette/gray lookups to 32 bpp, BGR(A)/RGB(A)
 * swizzles, premultiply/unpremultiply with SSE2); everything else goes through a float RGBA row.
 */
#include "wic.h"
#include "util/endian.h"
#include "util/guest_probe.h"
#include <math.h>
#include <pthread.h>
#include <emmintrin.h>
#include <algorithm>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

#define PF(g, n, bpp, ch, num, fl, id) { &GUID_WICPixelFormat##g, n, bpp, ch, num, fl, id }
static const wic_pf pfs[] = {
    PF(DontCare, "Undefined", 0, 0, NUM_UNSPEC, 0, PFI_NONE),
    PF(1bppIndexed, "1bpp Indexed", 1, 1, NUM_INDEXED, PF_INDEXED | PF_CONVERT, PFI_I1),
    PF(2bppIndexed, "2bpp Indexed", 2, 1, NUM_INDEXED, PF_INDEXED | PF_CONVERT, PFI_I2),
    PF(4bppIndexed, "4bpp Indexed", 4, 1, NUM_INDEXED, PF_INDEXED | PF_CONVERT, PFI_I4),
    PF(8bppIndexed, "8bpp Indexed", 8, 1, NUM_INDEXED, PF_INDEXED | PF_CONVERT, PFI_I8),
    PF(BlackWhite, "Black and White", 1, 1, NUM_UINT, PF_GRAY | PF_CONVERT, PFI_BW),
    PF(2bppGray, "2bpp Gray", 2, 1, NUM_UINT, PF_GRAY | PF_CONVERT, PFI_G2),
    PF(4bppGray, "4bpp Gray", 4, 1, NUM_UINT, PF_GRAY | PF_CONVERT, PFI_G4),
    PF(8bppGray, "8bpp Gray", 8, 1, NUM_UINT, PF_GRAY | PF_CONVERT, PFI_G8),
    PF(8bppAlpha, "8bpp Alpha", 8, 1, NUM_UINT, PF_ALPHA | PF_CONVERT, PFI_A8),
    PF(16bppBGR555, "16bpp BGR555", 16, 3, NUM_UINT, PF_CONVERT, PFI_555),
    PF(16bppBGR565, "16bpp BGR565", 16, 3, NUM_UINT, PF_CONVERT, PFI_565),
    PF(16bppBGRA5551, "16bpp BGRA5551", 16, 4, NUM_UINT, PF_ALPHA | PF_CONVERT, PFI_5551),
    PF(16bppGray, "16bpp Gray", 16, 1, NUM_UINT, PF_GRAY | PF_CONVERT, PFI_G16),
    PF(24bppBGR, "24bpp BGR", 24, 3, NUM_UINT, PF_CONVERT, PFI_BGR24),
    PF(24bppRGB, "24bpp RGB", 24, 3, NUM_UINT, PF_CONVERT, PFI_RGB24),
    PF(32bppBGR, "32bpp BGR", 32, 3, NUM_UINT, PF_CONVERT, PFI_BGR32),
    PF(32bppBGRA, "32bpp BGRA", 32, 4, NUM_UINT, PF_ALPHA | PF_CONVERT, PFI_BGRA),
    PF(32bppPBGRA, "32bpp PBGRA", 32, 4, NUM_UINT, PF_ALPHA | PF_PREMUL | PF_CONVERT, PFI_PBGRA),
    PF(32bppRGB, "32bpp RGB", 32, 3, NUM_UINT, PF_CONVERT, PFI_RGB32),
    PF(32bppRGBA, "32bpp RGBA", 32, 4, NUM_UINT, PF_ALPHA | PF_CONVERT, PFI_RGBA),
    PF(32bppPRGBA, "32bpp PRGBA", 32, 4, NUM_UINT, PF_ALPHA | PF_PREMUL | PF_CONVERT, PFI_PRGBA),
    PF(32bppGrayFloat, "32bpp GrayFloat", 32, 1, NUM_FLOAT, PF_GRAY | PF_LINEAR | PF_CONVERT, PFI_GF32),
    PF(48bppRGB, "48bpp RGB", 48, 3, NUM_UINT, PF_CONVERT, PFI_RGB48),
    PF(48bppBGR, "48bpp BGR", 48, 3, NUM_UINT, PF_CONVERT, PFI_BGR48),
    PF(64bppRGB, "64bpp RGB", 64, 3, NUM_UINT, PF_CONVERT, PFI_RGB64),
    PF(64bppRGBA, "64bpp RGBA", 64, 4, NUM_UINT, PF_ALPHA | PF_CONVERT, PFI_RGBA64),
    PF(64bppBGRA, "64bpp BGRA", 64, 4, NUM_UINT, PF_ALPHA | PF_CONVERT, PFI_BGRA64),
    PF(64bppPRGBA, "64bpp PRGBA", 64, 4, NUM_UINT, PF_ALPHA | PF_PREMUL | PF_CONVERT, PFI_PRGBA64),
    PF(64bppPBGRA, "64bpp PBGRA", 64, 4, NUM_UINT, PF_ALPHA | PF_PREMUL | PF_CONVERT, PFI_PBGRA64),
    PF(16bppGrayFixedPoint, "16bpp GrayFixedPoint", 16, 1, NUM_FIXED, PF_GRAY | PF_LINEAR | PF_CONVERT, PFI_G16FIX),
    PF(32bppBGR101010, "32bpp BGR101010", 32, 3, NUM_UINT, PF_CONVERT, PFI_BGR101010),
    PF(48bppRGBFixedPoint, "48bpp RGBFixedPoint", 48, 3, NUM_FIXED, PF_LINEAR | PF_CONVERT, PFI_RGB48FIX),
    PF(48bppBGRFixedPoint, "48bpp BGRFixedPoint", 48, 3, NUM_FIXED, PF_LINEAR | PF_CONVERT, PFI_BGR48FIX),
    PF(96bppRGBFixedPoint, "96bpp RGBFixedPoint", 96, 3, NUM_FIXED, PF_LINEAR | PF_CONVERT, PFI_RGB96FIX),
    PF(96bppRGBFloat, "96bpp RGBFloat", 96, 3, NUM_FLOAT, PF_LINEAR | PF_CONVERT, PFI_RGB96F),
    PF(128bppRGBAFloat, "128bpp RGBAFloat", 128, 4, NUM_FLOAT, PF_ALPHA | PF_LINEAR | PF_CONVERT, PFI_RGBA128F),
    PF(128bppPRGBAFloat, "128bpp PRGBAFloat", 128, 4, NUM_FLOAT, PF_ALPHA | PF_PREMUL | PF_LINEAR | PF_CONVERT, PFI_PRGBA128F),
    PF(128bppRGBFloat, "128bpp RGBFloat", 128, 3, NUM_FLOAT, PF_LINEAR | PF_CONVERT, PFI_RGB128F),
    PF(32bppCMYK, "32bpp CMYK", 32, 4, NUM_UINT, PF_CMYK | PF_CONVERT, PFI_CMYK32),
    PF(64bppRGBAFixedPoint, "64bpp RGBAFixedPoint", 64, 4, NUM_FIXED, PF_ALPHA | PF_LINEAR | PF_CONVERT, PFI_RGBA64FIX),
    PF(64bppBGRAFixedPoint, "64bpp BGRAFixedPoint", 64, 4, NUM_FIXED, PF_ALPHA | PF_LINEAR | PF_CONVERT, PFI_BGRA64FIX),
    PF(64bppRGBFixedPoint, "64bpp RGBFixedPoint", 64, 3, NUM_FIXED, PF_LINEAR | PF_CONVERT, PFI_RGB64FIX),
    PF(128bppRGBAFixedPoint, "128bpp RGBAFixedPoint", 128, 4, NUM_FIXED, PF_ALPHA | PF_LINEAR | PF_CONVERT, PFI_RGBA128FIX),
    PF(128bppRGBFixedPoint, "128bpp RGBFixedPoint", 128, 3, NUM_FIXED, PF_LINEAR | PF_CONVERT, PFI_RGB128FIX),
    PF(64bppRGBAHalf, "64bpp RGBAHalf", 64, 4, NUM_FLOAT, PF_ALPHA | PF_LINEAR | PF_CONVERT, PFI_RGBA64H),
    PF(64bppPRGBAHalf, "64bpp PRGBAHalf", 64, 4, NUM_FLOAT, PF_ALPHA | PF_PREMUL | PF_LINEAR | PF_CONVERT, PFI_PRGBA64H),
    PF(64bppRGBHalf, "64bpp RGBHalf", 64, 3, NUM_FLOAT, PF_LINEAR | PF_CONVERT, PFI_RGB64H),
    PF(48bppRGBHalf, "48bpp RGBHalf", 48, 3, NUM_FLOAT, PF_LINEAR | PF_CONVERT, PFI_RGB48H),
    PF(32bppRGBE, "32bpp RGBE", 32, 4, NUM_FLOAT, PF_LINEAR | PF_CONVERT, PFI_RGBE),
    PF(16bppGrayHalf, "16bpp GrayHalf", 16, 1, NUM_FLOAT, PF_GRAY | PF_LINEAR | PF_CONVERT, PFI_G16H),
    PF(32bppGrayFixedPoint, "32bpp GrayFixedPoint", 32, 1, NUM_FIXED, PF_GRAY | PF_LINEAR | PF_CONVERT, PFI_G32FIX),
    PF(32bppRGBA1010102, "32bpp RGBA1010102", 32, 4, NUM_UINT, PF_ALPHA | PF_CONVERT, PFI_RGBA1010102),
    PF(32bppRGBA1010102XR, "32bpp RGBA1010102XR", 32, 4, NUM_FIXED, PF_ALPHA | PF_LINEAR | PF_CONVERT, PFI_RGBA1010102XR),
    PF(32bppR10G10B10A2, "32bpp R10G10B10A2", 32, 4, NUM_UINT, PF_ALPHA | PF_CONVERT, PFI_R10G10B10A2),
    PF(32bppR10G10B10A2HDR10, "32bpp R10G10B10A2HDR10", 32, 4, NUM_UINT, PF_ALPHA, PFI_NONE),
    PF(64bppCMYK, "64bpp CMYK", 64, 4, NUM_UINT, PF_CMYK | PF_CONVERT, PFI_CMYK64),
    PF(24bpp3Channels, "24bpp 3Channels", 24, 3, NUM_UINT, 0, PFI_NONE),
    PF(32bpp4Channels, "32bpp 4Channels", 32, 4, NUM_UINT, 0, PFI_NONE),
    PF(40bpp5Channels, "40bpp 5Channels", 40, 5, NUM_UINT, 0, PFI_NONE),
    PF(48bpp6Channels, "48bpp 6Channels", 48, 6, NUM_UINT, 0, PFI_NONE),
    PF(56bpp7Channels, "56bpp 7Channels", 56, 7, NUM_UINT, 0, PFI_NONE),
    PF(64bpp8Channels, "64bpp 8Channels", 64, 8, NUM_UINT, 0, PFI_NONE),
    PF(48bpp3Channels, "48bpp 3Channels", 48, 3, NUM_UINT, 0, PFI_NONE),
    PF(64bpp4Channels, "64bpp 4Channels", 64, 4, NUM_UINT, 0, PFI_NONE),
    PF(40bppCMYKAlpha, "40bpp CMYKAlpha", 40, 5, NUM_UINT, PF_ALPHA, PFI_NONE),
    PF(80bppCMYKAlpha, "80bpp CMYKAlpha", 80, 5, NUM_UINT, PF_ALPHA, PFI_NONE),
    PF(8bppY, "8bpp Y", 8, 1, NUM_UINT, 0, PFI_NONE),
    PF(8bppCb, "8bpp Cb", 8, 1, NUM_UINT, 0, PFI_NONE),
    PF(8bppCr, "8bpp Cr", 8, 1, NUM_UINT, 0, PFI_NONE),
    PF(16bppCbCr, "16bpp CbCr", 16, 2, NUM_UINT, 0, PFI_NONE),
};
#undef PF

WINAPI TT_NOSP const wic_pf *wic_pf_find(const GUID &g)
{
    GUID gv{};
    if (!tt_probe_guid_ref(g, &gv)) return nullptr;
    for (const wic_pf &p : pfs) if (*p.guid == gv) return &p;
    return nullptr;
}
const wic_pf *wic_pf_by_id(int id)
{
    for (const wic_pf &p : pfs) if (p.id == id && id) return &p;
    return nullptr;
}
const wic_pf *wic_pf_list(size_t *n) { if (n) *n = sizeof pfs / sizeof pfs[0]; return pfs; }

bool wic_can_convert(const wic_pf *s, const wic_pf *d)
{
    return s && d && (s->flags & PF_CONVERT) && (d->flags & PF_CONVERT);
}

/* Windows CLSID_WICDefaultFormatConverter supported src/dst format matrix (converter.c:911-1022) */
static bool wic_default_conv_fmt(int id, bool as_dst)
{
    switch (id) {
    case PFI_I1: case PFI_I2: case PFI_I4: case PFI_I8:
    case PFI_BW: case PFI_G2: case PFI_G4: case PFI_G8: case PFI_G16: case PFI_A8:
    case PFI_555: case PFI_565: case PFI_5551:
    case PFI_BGR24: case PFI_RGB24:
    case PFI_BGR32: case PFI_BGRA: case PFI_PBGRA:
    case PFI_RGB32: case PFI_RGBA: case PFI_PRGBA:
    case PFI_GF32:
    case PFI_RGB48: case PFI_BGR48:
    case PFI_RGB64: case PFI_RGBA64: case PFI_BGRA64: case PFI_PRGBA64: case PFI_PBGRA64:
    case PFI_BGR101010:
    case PFI_RGB96F: case PFI_RGBA128F: case PFI_PRGBA128F: case PFI_RGB128F:
        return true;
    case PFI_R10G10B10A2:
        return !as_dst;
    default:
        return false;
    }
}

bool wic_default_can_convert(const wic_pf *s, const wic_pf *d)
{
    return s && d && wic_default_conv_fmt(s->id, false) && wic_default_conv_fmt(d->id, true);
}

/* ---- scalar helpers ---- */
static inline float srgb_to_linear(float c)
{
    if (c <= 0.04045f) return c / 12.92f;
    return powf((c + 0.055f) / 1.055f, 2.4f);
}
static inline float linear_to_srgb(float c)
{
    if (c <= 0.0031308f) return c * 12.92f;
    return 1.055f * powf(c, 1.0f / 2.4f) - 0.055f;
}
static inline float half_to_float(uint16_t h)
{
    uint32_t s = (uint32_t)(h & 0x8000) << 16, e = (h >> 10) & 0x1f, m = h & 0x3ff, f;
    if (!e) {
        if (!m) f = s;
        else { e = 127 - 15 + 1; while (!(m & 0x400)) { m <<= 1; e--; } m &= 0x3ff; f = s | (e << 23) | (m << 13); }
    } else if (e == 31) f = s | 0x7f800000 | (m << 13);
    else f = s | ((e + 127 - 15) << 23) | (m << 13);
    float r; memcpy(&r, &f, 4); return r;
}
static inline uint16_t float_to_half(float v)
{
    uint32_t f; memcpy(&f, &v, 4);
    uint32_t s = (f >> 16) & 0x8000; int e = (int)((f >> 23) & 0xff) - 127 + 15; uint32_t m = f & 0x7fffff;
    if (((f >> 23) & 0xff) == 0xff) return (uint16_t)(s | 0x7c00 | (m ? 0x200 : 0));
    if (e >= 31) return (uint16_t)(s | 0x7c00);
    if (e <= 0) {
        if (e < -10) return (uint16_t)s;
        m |= 0x800000; int shift = 14 - e;
        uint32_t r = m >> shift; if ((m >> (shift - 1)) & 1) r++;
        return (uint16_t)(s | r);
    }
    uint32_t r = s | ((uint32_t)e << 10) | (m >> 13);
    if (m & 0x1000) r++;   /* round half up */
    return (uint16_t)r;
}
static inline BYTE u8(float v) { v = v * 255.0f + 0.5f; return !(v > 0.0f) ? 0 : v >= 255.0f ? 255 : (BYTE)v; }
static inline uint16_t u16(float v) { v = v * 65535.0f + 0.5f; return !(v > 0.0f) ? 0 : v >= 65535.0f ? 65535 : (uint16_t)v; }
static inline uint32_t un(float v, int bits) { float mx = (float)((1u << bits) - 1); v = v * mx + 0.5f; return !(v > 0.0f) ? 0 : v >= mx ? (uint32_t)mx : (uint32_t)v; }
static inline int16_t fix13(float v)
{
    if (!isfinite(v)) return v > 0 ? 32767 : v < 0 ? -32768 : 0;
    v = v * 8192.0f; v += v < 0 ? -0.5f : 0.5f;
    return v <= -32768.0f ? -32768 : v >= 32767.0f ? 32767 : (int16_t)v;
}
static inline int32_t fix24(float v)
{
    if (!isfinite(v)) return v > 0 ? INT32_MAX : v < 0 ? INT32_MIN : 0;
    double d = (double)v * 16777216.0; d += d < 0 ? -0.5 : 0.5;
    return d <= -2147483648.0 ? INT32_MIN : d >= 2147483647.0 ? INT32_MAX : (int32_t)d;
}
static inline uint16_t rd16(const BYTE *p) { return tt_rd16_le(p); }
static inline uint32_t rd32(const BYTE *p) { return tt_rd32_le(p); }
static inline float rdf(const BYTE *p) { float v; memcpy(&v, p, 4); return v; }
static inline void wr16(BYTE *p, uint16_t v) { tt_wr16_le(p, v); }
static inline void wr32(BYTE *p, uint32_t v) { tt_wr32_le(p, v); }
static inline void wrf(BYTE *p, float v) { memcpy(p, &v, 4); }
static inline unsigned div255(unsigned x) { x += 128; return (x + (x >> 8)) >> 8; }   /* round(x / 255) for x <= 65025 */

/* unpremultiply table: unp[a][c] = round(c * 255 / a) clamped; static storage, so it cannot fail to allocate */
static BYTE g_unpremul_tbl[256][256];
static uint8_t g_unpremul_ready = 0;
static pthread_once_t g_unpremul_once = PTHREAD_ONCE_INIT;
static __attribute__((noinline, cold)) void unpremul_table_init(void)
{
    for (unsigned a = 0; a < 256; a++)
        for (unsigned c = 0; c < 256; c++)
            g_unpremul_tbl[a][c] = !a ? 0 : (BYTE)std::min(255u, (c * 255 + a / 2) / a);
    __atomic_store_n(&g_unpremul_ready, (uint8_t)1, __ATOMIC_RELEASE);
}
static const BYTE (*unpremul_table(void))[256]
{
    if (__builtin_expect(!__atomic_load_n(&g_unpremul_ready, __ATOMIC_ACQUIRE), 0))
        pthread_once(&g_unpremul_once, unpremul_table_init);
    return g_unpremul_tbl;
}

/* Precomputed sRGB LUTs: exact bit-for-bit parity with powf() for 8-bit sRGB->linear, l2s_u8, and y_to_gray8 */
struct SrgbLut {
    float s2l[256];
    BYTE l2s_approx[4096], y8_approx[4096];
    float l2s_thresh[257], y8_thresh[257];
    static inline float bits_to_f(uint32_t u) { float f; memcpy(&f, &u, 4); return f; }
    static inline uint32_t f_to_bits(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
    static inline BYTE ref_l2s(float c) { float s = linear_to_srgb(c); int v = (int)(s * 256.0f); return v <= 0 ? 0 : v >= 255 ? 255 : (BYTE)v; }
    static inline BYTE ref_y8(float c) { return u8(linear_to_srgb(c)); }
    template <class Fn> static void build_thresh(float th[257], Fn fn)
    {
        th[0] = 0.0f; th[256] = 2.0f;
        uint32_t lo_all = f_to_bits(0.0f), hi_all = f_to_bits(1.0f);
        for (unsigned k = 1; k < 256; k++) {
            uint32_t lo = lo_all, hi = hi_all;
            while (lo < hi) {
                uint32_t mid = lo + ((hi - lo) >> 1);
                if (fn(bits_to_f(mid)) >= k) hi = mid; else lo = mid + 1;
            }
            th[k] = bits_to_f(lo);
            lo_all = lo;
        }
    }
    void init()
    {
        for (unsigned i = 0; i < 256; i++) s2l[i] = srgb_to_linear(i / 255.0f);
        for (unsigned i = 0; i < 4096; i++) {
            float c = (float)i / 4095.0f;
            l2s_approx[i] = ref_l2s(c);
            y8_approx[i] = ref_y8(c);
        }
        build_thresh(l2s_thresh, ref_l2s);
        build_thresh(y8_thresh, ref_y8);
    }
};
static SrgbLut g_srgb_lut;
static uint8_t g_srgb_lut_ready = 0;
static pthread_once_t g_srgb_lut_once = PTHREAD_ONCE_INIT;
static __attribute__((noinline, cold)) void srgb_lut_init(void)
{
    g_srgb_lut.init();
    __atomic_store_n(&g_srgb_lut_ready, (uint8_t)1, __ATOMIC_RELEASE);
}
static inline const SrgbLut &srgb_lut(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_srgb_lut_ready, __ATOMIC_ACQUIRE), 0))
        pthread_once(&g_srgb_lut_once, srgb_lut_init);
    return g_srgb_lut;
}

static inline BYTE l2s_u8(float c)
{
    if (!(c > 0.0f)) return 0;
    if (c >= 1.0f) return 255;
    if (c <= 0.0031308f) {
        int v = (int)((c * 12.92f) * 256.0f);
        return v <= 0 ? 0 : v >= 255 ? 255 : (BYTE)v;
    }
    const SrgbLut &lut = srgb_lut();
    BYTE v = lut.l2s_approx[(unsigned)(c * 4095.0f)];
    if (c >= lut.l2s_thresh[v + 1]) v++;
    else if (c < lut.l2s_thresh[v]) v--;
    return v;
}
static inline BYTE y_to_gray8(float y)
{
    if (!(y > 0.0f)) return 0;
    if (y >= 1.0f) return 255;
    if (y <= 0.0031308f) return u8(y * 12.92f);
    const SrgbLut &lut = srgb_lut();
    BYTE v = lut.y8_approx[(unsigned)(y * 4095.0f)];
    if (y >= lut.y8_thresh[v + 1]) v++;
    else if (y < lut.y8_thresh[v]) v--;
    return v;
}
static inline bool is_srgb8_src(int id)
{
    switch (id) {
    case PFI_I1: case PFI_I2: case PFI_I4: case PFI_I8:
    case PFI_BW: case PFI_G2: case PFI_G4: case PFI_G8:
    case PFI_555: case PFI_5551: case PFI_565:
    case PFI_BGR24: case PFI_RGB24: case PFI_BGR32: case PFI_RGB32:
    case PFI_BGRA: case PFI_RGBA: case PFI_PBGRA: case PFI_PRGBA:
        return true;
    default: return false;
    }
}

/* ---- generic path: rows of float RGBA ---- */
struct px { float r, g, b, a; };

static inline unsigned sub_index(const BYTE *s, UINT x, UINT bpp)
{
    switch (bpp) {
    case 1: return (s[x >> 3] >> (7 - (x & 7))) & 1;
    case 2: return (s[x >> 2] >> (6 - 2 * (x & 3))) & 3;
    case 4: return (s[x >> 1] >> (4 - 4 * (x & 1))) & 15;
    default: return s[x];
    }
}
static inline void put_index(BYTE *d, UINT x, UINT bpp, unsigned v)
{
    switch (bpp) {
    case 1: { BYTE m = (BYTE)(0x80 >> (x & 7)); d[x >> 3] = (BYTE)((d[x >> 3] & ~m) | (v ? m : 0)); break; }
    case 2: { int sh = 6 - 2 * (x & 3); d[x >> 2] = (BYTE)((d[x >> 2] & ~(3 << sh)) | ((v & 3) << sh)); break; }
    case 4: { int sh = 4 - 4 * (x & 1); d[x >> 1] = (BYTE)((d[x >> 1] & ~(15 << sh)) | ((v & 15) << sh)); break; }
    default: d[x] = (BYTE)v;
    }
}
static inline px from_color(WICColor c) { return { ((c >> 16) & 255) / 255.0f, ((c >> 8) & 255) / 255.0f, (c & 255) / 255.0f, (c >> 24) / 255.0f }; }

static void load_row(const wic_pf *f, const BYTE *s, UINT w, px *o, const WICColor *pal, UINT npal)
{
    const float k8 = 1 / 255.0f, k16 = 1 / 65535.0f;
    switch (f->id) {
    case PFI_I1: case PFI_I2: case PFI_I4: case PFI_I8:
        for (UINT x = 0; x < w; x++) { unsigned i = sub_index(s, x, f->bpp); o[x] = i < npal ? from_color(pal[i]) : px{ 0, 0, 0, 1 }; }
        break;
    case PFI_BW: case PFI_G2: case PFI_G4: {
        float mx = (float)((1u << f->bpp) - 1);
        for (UINT x = 0; x < w; x++) { float g = sub_index(s, x, f->bpp) / mx; o[x] = { g, g, g, 1 }; }
        break;
    }
    case PFI_G8: for (UINT x = 0; x < w; x++) { float g = s[x] * k8; o[x] = { g, g, g, 1 }; } break;
    case PFI_G16: for (UINT x = 0; x < w; x++) { float g = rd16(s + 2 * x) * k16; o[x] = { g, g, g, 1 }; } break;
    case PFI_A8: for (UINT x = 0; x < w; x++) o[x] = { 0, 0, 0, s[x] * k8 }; break;
    case PFI_555: case PFI_5551:
        for (UINT x = 0; x < w; x++) {
            unsigned v = rd16(s + 2 * x), b = v & 31, g = (v >> 5) & 31, r = (v >> 10) & 31;
            o[x] = { ((r << 3) | (r >> 2)) * k8, ((g << 3) | (g >> 2)) * k8, ((b << 3) | (b >> 2)) * k8, f->id == PFI_5551 ? (float)(v >> 15) : 1.0f };
        }
        break;
    case PFI_565:
        for (UINT x = 0; x < w; x++) {
            unsigned v = rd16(s + 2 * x), b = v & 31, g = (v >> 5) & 63, r = v >> 11;
            o[x] = { ((r << 3) | (r >> 2)) * k8, ((g << 2) | (g >> 4)) * k8, ((b << 3) | (b >> 2)) * k8, 1 };
        }
        break;
    case PFI_BGR24: for (UINT x = 0; x < w; x++, s += 3) o[x] = { s[2] * k8, s[1] * k8, s[0] * k8, 1 }; break;
    case PFI_RGB24: for (UINT x = 0; x < w; x++, s += 3) o[x] = { s[0] * k8, s[1] * k8, s[2] * k8, 1 }; break;
    case PFI_BGR32: for (UINT x = 0; x < w; x++, s += 4) o[x] = { s[2] * k8, s[1] * k8, s[0] * k8, 1 }; break;
    case PFI_RGB32: for (UINT x = 0; x < w; x++, s += 4) o[x] = { s[0] * k8, s[1] * k8, s[2] * k8, 1 }; break;
    case PFI_BGRA: case PFI_PBGRA: for (UINT x = 0; x < w; x++, s += 4) o[x] = { s[2] * k8, s[1] * k8, s[0] * k8, s[3] * k8 }; break;
    case PFI_RGBA: case PFI_PRGBA: for (UINT x = 0; x < w; x++, s += 4) o[x] = { s[0] * k8, s[1] * k8, s[2] * k8, s[3] * k8 }; break;
    case PFI_GF32: for (UINT x = 0; x < w; x++) { float g = rdf(s + 4 * x); o[x] = { g, g, g, 1 }; } break;
    case PFI_RGB48: for (UINT x = 0; x < w; x++, s += 6) o[x] = { rd16(s) * k16, rd16(s + 2) * k16, rd16(s + 4) * k16, 1 }; break;
    case PFI_BGR48: for (UINT x = 0; x < w; x++, s += 6) o[x] = { rd16(s + 4) * k16, rd16(s + 2) * k16, rd16(s) * k16, 1 }; break;
    case PFI_RGB64: for (UINT x = 0; x < w; x++, s += 8) o[x] = { rd16(s) * k16, rd16(s + 2) * k16, rd16(s + 4) * k16, 1 }; break;
    case PFI_RGBA64: case PFI_PRGBA64: for (UINT x = 0; x < w; x++, s += 8) o[x] = { rd16(s) * k16, rd16(s + 2) * k16, rd16(s + 4) * k16, rd16(s + 6) * k16 }; break;
    case PFI_BGRA64: case PFI_PBGRA64: for (UINT x = 0; x < w; x++, s += 8) o[x] = { rd16(s + 4) * k16, rd16(s + 2) * k16, rd16(s) * k16, rd16(s + 6) * k16 }; break;
    case PFI_G16FIX: for (UINT x = 0; x < w; x++) { float g = (int16_t)rd16(s + 2 * x) / 8192.0f; o[x] = { g, g, g, 1 }; } break;
    case PFI_BGR101010:
        for (UINT x = 0; x < w; x++) { uint32_t v = rd32(s + 4 * x); o[x] = { ((v >> 20) & 1023) / 1023.0f, ((v >> 10) & 1023) / 1023.0f, (v & 1023) / 1023.0f, 1 }; }
        break;
    case PFI_RGB48FIX: for (UINT x = 0; x < w; x++, s += 6) o[x] = { (int16_t)rd16(s) / 8192.0f, (int16_t)rd16(s + 2) / 8192.0f, (int16_t)rd16(s + 4) / 8192.0f, 1 }; break;
    case PFI_BGR48FIX: for (UINT x = 0; x < w; x++, s += 6) o[x] = { (int16_t)rd16(s + 4) / 8192.0f, (int16_t)rd16(s + 2) / 8192.0f, (int16_t)rd16(s) / 8192.0f, 1 }; break;
    case PFI_RGB64FIX: for (UINT x = 0; x < w; x++, s += 8) o[x] = { (int16_t)rd16(s) / 8192.0f, (int16_t)rd16(s + 2) / 8192.0f, (int16_t)rd16(s + 4) / 8192.0f, 1 }; break;
    case PFI_RGBA64FIX: for (UINT x = 0; x < w; x++, s += 8) o[x] = { (int16_t)rd16(s) / 8192.0f, (int16_t)rd16(s + 2) / 8192.0f, (int16_t)rd16(s + 4) / 8192.0f, (int16_t)rd16(s + 6) / 8192.0f }; break;
    case PFI_BGRA64FIX: for (UINT x = 0; x < w; x++, s += 8) o[x] = { (int16_t)rd16(s + 4) / 8192.0f, (int16_t)rd16(s + 2) / 8192.0f, (int16_t)rd16(s) / 8192.0f, (int16_t)rd16(s + 6) / 8192.0f }; break;
    case PFI_RGB96FIX: case PFI_RGB128FIX: {
        UINT step = f->bpp / 8;
        for (UINT x = 0; x < w; x++, s += step) o[x] = { (int32_t)rd32(s) / 16777216.0f, (int32_t)rd32(s + 4) / 16777216.0f, (int32_t)rd32(s + 8) / 16777216.0f, 1 };
        break;
    }
    case PFI_RGBA128FIX: for (UINT x = 0; x < w; x++, s += 16) o[x] = { (int32_t)rd32(s) / 16777216.0f, (int32_t)rd32(s + 4) / 16777216.0f, (int32_t)rd32(s + 8) / 16777216.0f, (int32_t)rd32(s + 12) / 16777216.0f }; break;
    case PFI_G32FIX: for (UINT x = 0; x < w; x++) { float g = (int32_t)rd32(s + 4 * x) / 16777216.0f; o[x] = { g, g, g, 1 }; } break;
    case PFI_RGB96F: for (UINT x = 0; x < w; x++, s += 12) o[x] = { rdf(s), rdf(s + 4), rdf(s + 8), 1 }; break;
    case PFI_RGB128F: for (UINT x = 0; x < w; x++, s += 16) o[x] = { rdf(s), rdf(s + 4), rdf(s + 8), 1 }; break;
    case PFI_RGBA128F: case PFI_PRGBA128F: for (UINT x = 0; x < w; x++, s += 16) o[x] = { rdf(s), rdf(s + 4), rdf(s + 8), rdf(s + 12) }; break;
    case PFI_RGBA64H: case PFI_PRGBA64H: for (UINT x = 0; x < w; x++, s += 8) o[x] = { half_to_float(rd16(s)), half_to_float(rd16(s + 2)), half_to_float(rd16(s + 4)), half_to_float(rd16(s + 6)) }; break;
    case PFI_RGB64H: for (UINT x = 0; x < w; x++, s += 8) o[x] = { half_to_float(rd16(s)), half_to_float(rd16(s + 2)), half_to_float(rd16(s + 4)), 1 }; break;
    case PFI_RGB48H: for (UINT x = 0; x < w; x++, s += 6) o[x] = { half_to_float(rd16(s)), half_to_float(rd16(s + 2)), half_to_float(rd16(s + 4)), 1 }; break;
    case PFI_G16H: for (UINT x = 0; x < w; x++) { float g = half_to_float(rd16(s + 2 * x)); o[x] = { g, g, g, 1 }; } break;
    case PFI_RGBE:
        for (UINT x = 0; x < w; x++, s += 4) {
            if (!s[3]) { o[x] = { 0, 0, 0, 1 }; continue; }
            float k = ldexpf(1.0f, (int)s[3] - (128 + 8));
            o[x] = { s[0] * k, s[1] * k, s[2] * k, 1 };
        }
        break;
    case PFI_RGBA1010102: case PFI_R10G10B10A2:
        for (UINT x = 0; x < w; x++) { uint32_t v = rd32(s + 4 * x); o[x] = { (v & 1023) / 1023.0f, ((v >> 10) & 1023) / 1023.0f, ((v >> 20) & 1023) / 1023.0f, (v >> 30) / 3.0f }; }
        break;
    case PFI_RGBA1010102XR:
        for (UINT x = 0; x < w; x++) {
            uint32_t v = rd32(s + 4 * x);
            o[x] = { ((int)(v & 1023) - 384) / 510.0f, ((int)((v >> 10) & 1023) - 384) / 510.0f, ((int)((v >> 20) & 1023) - 384) / 510.0f, (v >> 30) / 3.0f };
        }
        break;
    case PFI_CMYK32:
        for (UINT x = 0; x < w; x++, s += 4) {
            float kk = 1 - s[3] * k8;
            o[x] = { (1 - s[0] * k8) * kk, (1 - s[1] * k8) * kk, (1 - s[2] * k8) * kk, 1 };
        }
        break;
    case PFI_CMYK64:
        for (UINT x = 0; x < w; x++, s += 8) {
            float kk = 1 - rd16(s + 6) * k16;
            o[x] = { (1 - rd16(s) * k16) * kk, (1 - rd16(s + 2) * k16) * kk, (1 - rd16(s + 4) * k16) * kk, 1 };
        }
        break;
    default: for (UINT x = 0; x < w; x++) o[x] = { 0, 0, 0, 1 };
    }
}

static unsigned nearest(const WICColor *pal, UINT n, const px &p, int transparent, float thr)
{
    if (transparent >= 0 && p.a <= thr) return (unsigned)transparent;
    int r = u8(p.r), g = u8(p.g), b = u8(p.b);
    unsigned best = 0; int bd = 1 << 30;
    for (UINT i = 0; i < n; i++) {
        if ((int)i == transparent && transparent >= 0 && (pal[i] >> 24) == 0) continue;
        int dr = (int)((pal[i] >> 16) & 255) - r, dg = (int)((pal[i] >> 8) & 255) - g, db = (int)(pal[i] & 255) - b;
        int d = dr * dr + dg * dg + db * db;
        if (d < bd) { bd = d; best = i; if (!d) break; }
    }
    return best;
}

static void store_row(const wic_pf *f, const px *in, UINT w, BYTE *d, const WICColor *pal, UINT npal, double thr_pct)
{
    switch (f->id) {
    case PFI_I1: case PFI_I2: case PFI_I4: case PFI_I8: {
        int tr = -1;
        for (UINT i = 0; i < npal; i++) if (!(pal[i] >> 24)) { tr = (int)i; break; }
        float thr = (float)(thr_pct / 100.0);
        unsigned last_i = 0; px last = { -1, -1, -1, -1 };
        if (f->bpp < 8) memset(d, 0, wic_row_bytes(f->bpp, w));
        for (UINT x = 0; x < w; x++) {
            if (in[x].r != last.r || in[x].g != last.g || in[x].b != last.b || in[x].a != last.a)
                { last = in[x]; last_i = npal ? nearest(pal, npal, in[x], tr, thr) : 0; }
            put_index(d, x, f->bpp, last_i);
        }
        break;
    }
    case PFI_BW: case PFI_G2: case PFI_G4: {
        unsigned mx = (1u << f->bpp) - 1;
        memset(d, 0, wic_row_bytes(f->bpp, w));
        for (UINT x = 0; x < w; x++) {
            float g = !(in[x].r > 0.0f) ? 0.0f : in[x].r >= 1.0f ? 1.0f : in[x].r;
            put_index(d, x, f->bpp, f->id == PFI_BW ? (g >= 0.5f ? 1u : 0u) : (unsigned)(g * mx + 0.5f));
        }
        break;
    }
    case PFI_G8: for (UINT x = 0; x < w; x++) d[x] = u8(in[x].r); break;
    case PFI_G16: for (UINT x = 0; x < w; x++) wr16(d + 2 * x, u16(in[x].r)); break;
    case PFI_A8: for (UINT x = 0; x < w; x++) d[x] = u8(in[x].a); break;
    case PFI_555: case PFI_5551:
        for (UINT x = 0; x < w; x++)
            wr16(d + 2 * x, (uint16_t)((u8(in[x].b) >> 3) | ((u8(in[x].g) >> 3) << 5) | ((u8(in[x].r) >> 3) << 10) |
                                       (f->id == PFI_5551 && in[x].a >= 0.5f ? 0x8000 : 0)));
        break;
    case PFI_565: for (UINT x = 0; x < w; x++) wr16(d + 2 * x, (uint16_t)((u8(in[x].b) >> 3) | ((u8(in[x].g) >> 2) << 5) | ((u8(in[x].r) >> 3) << 11))); break;
    case PFI_BGR24: for (UINT x = 0; x < w; x++, d += 3) { d[0] = u8(in[x].b); d[1] = u8(in[x].g); d[2] = u8(in[x].r); } break;
    case PFI_RGB24: for (UINT x = 0; x < w; x++, d += 3) { d[0] = u8(in[x].r); d[1] = u8(in[x].g); d[2] = u8(in[x].b); } break;
    case PFI_BGR32: for (UINT x = 0; x < w; x++, d += 4) { d[0] = u8(in[x].b); d[1] = u8(in[x].g); d[2] = u8(in[x].r); d[3] = 255; } break;
    case PFI_RGB32: for (UINT x = 0; x < w; x++, d += 4) { d[0] = u8(in[x].r); d[1] = u8(in[x].g); d[2] = u8(in[x].b); d[3] = 255; } break;
    case PFI_BGRA: case PFI_PBGRA: for (UINT x = 0; x < w; x++, d += 4) { d[0] = u8(in[x].b); d[1] = u8(in[x].g); d[2] = u8(in[x].r); d[3] = u8(in[x].a); } break;
    case PFI_RGBA: case PFI_PRGBA: for (UINT x = 0; x < w; x++, d += 4) { d[0] = u8(in[x].r); d[1] = u8(in[x].g); d[2] = u8(in[x].b); d[3] = u8(in[x].a); } break;
    case PFI_GF32: for (UINT x = 0; x < w; x++) wrf(d + 4 * x, in[x].r); break;
    case PFI_RGB48: for (UINT x = 0; x < w; x++, d += 6) { wr16(d, u16(in[x].r)); wr16(d + 2, u16(in[x].g)); wr16(d + 4, u16(in[x].b)); } break;
    case PFI_BGR48: for (UINT x = 0; x < w; x++, d += 6) { wr16(d, u16(in[x].b)); wr16(d + 2, u16(in[x].g)); wr16(d + 4, u16(in[x].r)); } break;
    case PFI_RGB64: for (UINT x = 0; x < w; x++, d += 8) { wr16(d, u16(in[x].r)); wr16(d + 2, u16(in[x].g)); wr16(d + 4, u16(in[x].b)); wr16(d + 6, 65535); } break;
    case PFI_RGBA64: case PFI_PRGBA64: for (UINT x = 0; x < w; x++, d += 8) { wr16(d, u16(in[x].r)); wr16(d + 2, u16(in[x].g)); wr16(d + 4, u16(in[x].b)); wr16(d + 6, u16(in[x].a)); } break;
    case PFI_BGRA64: case PFI_PBGRA64: for (UINT x = 0; x < w; x++, d += 8) { wr16(d, u16(in[x].b)); wr16(d + 2, u16(in[x].g)); wr16(d + 4, u16(in[x].r)); wr16(d + 6, u16(in[x].a)); } break;
    case PFI_G16FIX: for (UINT x = 0; x < w; x++) wr16(d + 2 * x, (uint16_t)fix13(in[x].r)); break;
    case PFI_BGR101010: for (UINT x = 0; x < w; x++) wr32(d + 4 * x, un(in[x].b, 10) | (un(in[x].g, 10) << 10) | (un(in[x].r, 10) << 20)); break;
    case PFI_RGB48FIX: for (UINT x = 0; x < w; x++, d += 6) { wr16(d, (uint16_t)fix13(in[x].r)); wr16(d + 2, (uint16_t)fix13(in[x].g)); wr16(d + 4, (uint16_t)fix13(in[x].b)); } break;
    case PFI_BGR48FIX: for (UINT x = 0; x < w; x++, d += 6) { wr16(d, (uint16_t)fix13(in[x].b)); wr16(d + 2, (uint16_t)fix13(in[x].g)); wr16(d + 4, (uint16_t)fix13(in[x].r)); } break;
    case PFI_RGB64FIX: for (UINT x = 0; x < w; x++, d += 8) { wr16(d, (uint16_t)fix13(in[x].r)); wr16(d + 2, (uint16_t)fix13(in[x].g)); wr16(d + 4, (uint16_t)fix13(in[x].b)); wr16(d + 6, 8192); } break;
    case PFI_RGBA64FIX: for (UINT x = 0; x < w; x++, d += 8) { wr16(d, (uint16_t)fix13(in[x].r)); wr16(d + 2, (uint16_t)fix13(in[x].g)); wr16(d + 4, (uint16_t)fix13(in[x].b)); wr16(d + 6, (uint16_t)fix13(in[x].a)); } break;
    case PFI_BGRA64FIX: for (UINT x = 0; x < w; x++, d += 8) { wr16(d, (uint16_t)fix13(in[x].b)); wr16(d + 2, (uint16_t)fix13(in[x].g)); wr16(d + 4, (uint16_t)fix13(in[x].r)); wr16(d + 6, (uint16_t)fix13(in[x].a)); } break;
    case PFI_RGB96FIX: for (UINT x = 0; x < w; x++, d += 12) { wr32(d, (uint32_t)fix24(in[x].r)); wr32(d + 4, (uint32_t)fix24(in[x].g)); wr32(d + 8, (uint32_t)fix24(in[x].b)); } break;
    case PFI_RGB128FIX: for (UINT x = 0; x < w; x++, d += 16) { wr32(d, (uint32_t)fix24(in[x].r)); wr32(d + 4, (uint32_t)fix24(in[x].g)); wr32(d + 8, (uint32_t)fix24(in[x].b)); wr32(d + 12, 1u << 24); } break;
    case PFI_RGBA128FIX: for (UINT x = 0; x < w; x++, d += 16) { wr32(d, (uint32_t)fix24(in[x].r)); wr32(d + 4, (uint32_t)fix24(in[x].g)); wr32(d + 8, (uint32_t)fix24(in[x].b)); wr32(d + 12, (uint32_t)fix24(in[x].a)); } break;
    case PFI_G32FIX: for (UINT x = 0; x < w; x++) wr32(d + 4 * x, (uint32_t)fix24(in[x].r)); break;
    case PFI_RGB96F: for (UINT x = 0; x < w; x++, d += 12) { wrf(d, in[x].r); wrf(d + 4, in[x].g); wrf(d + 8, in[x].b); } break;
    case PFI_RGB128F: for (UINT x = 0; x < w; x++, d += 16) { wrf(d, in[x].r); wrf(d + 4, in[x].g); wrf(d + 8, in[x].b); wrf(d + 12, 1.0f); } break;
    case PFI_RGBA128F: case PFI_PRGBA128F: for (UINT x = 0; x < w; x++, d += 16) { wrf(d, in[x].r); wrf(d + 4, in[x].g); wrf(d + 8, in[x].b); wrf(d + 12, in[x].a); } break;
    case PFI_RGBA64H: case PFI_PRGBA64H: for (UINT x = 0; x < w; x++, d += 8) { wr16(d, float_to_half(in[x].r)); wr16(d + 2, float_to_half(in[x].g)); wr16(d + 4, float_to_half(in[x].b)); wr16(d + 6, float_to_half(in[x].a)); } break;
    case PFI_RGB64H: for (UINT x = 0; x < w; x++, d += 8) { wr16(d, float_to_half(in[x].r)); wr16(d + 2, float_to_half(in[x].g)); wr16(d + 4, float_to_half(in[x].b)); wr16(d + 6, 0x3c00); } break;
    case PFI_RGB48H: for (UINT x = 0; x < w; x++, d += 6) { wr16(d, float_to_half(in[x].r)); wr16(d + 2, float_to_half(in[x].g)); wr16(d + 4, float_to_half(in[x].b)); } break;
    case PFI_G16H: for (UINT x = 0; x < w; x++) wr16(d + 2 * x, float_to_half(in[x].r)); break;
    case PFI_RGBE:
        for (UINT x = 0; x < w; x++, d += 4) {
            float r = in[x].r > 0.0f ? in[x].r : 0.0f, g = in[x].g > 0.0f ? in[x].g : 0.0f, b = in[x].b > 0.0f ? in[x].b : 0.0f;
            float m = std::max(r, std::max(g, b));
            if (!(m >= 1e-32f) || !isfinite(m)) { wr32(d, 0); continue; }
            int e; float mant = frexpf(m, &e), k = mant * 256.0f / m;
            if (e < -128) { wr32(d, 0); continue; }
            if (e > 127) { d[0] = d[1] = d[2] = 255; d[3] = 255; continue; }
            auto c8 = [](float v) -> BYTE { return !(v > 0.0f) ? 0 : v >= 255.0f ? 255 : (BYTE)v; };
            d[0] = c8(r * k); d[1] = c8(g * k); d[2] = c8(b * k); d[3] = (BYTE)(e + 128);
        }
        break;
    case PFI_RGBA1010102: case PFI_R10G10B10A2:
        for (UINT x = 0; x < w; x++) wr32(d + 4 * x, un(in[x].r, 10) | (un(in[x].g, 10) << 10) | (un(in[x].b, 10) << 20) | (un(in[x].a, 2) << 30));
        break;
    case PFI_RGBA1010102XR: {
        auto xr = [](float v) -> uint32_t { float t = v * 510.0f + 384.0f + 0.5f; return !(t > 0.0f) ? 0u : t >= 1023.0f ? 1023u : (uint32_t)t; };
        for (UINT x = 0; x < w; x++) wr32(d + 4 * x, xr(in[x].r) | (xr(in[x].g) << 10) | (xr(in[x].b) << 20) | (un(in[x].a, 2) << 30));
        break;
    }
    case PFI_CMYK32: case PFI_CMYK64:
        for (UINT x = 0; x < w; x++) {
            auto c01 = [](float v) -> float { return !(v > 0.0f) ? 0.0f : v >= 1.0f ? 1.0f : v; };
            float r = c01(in[x].r), g = c01(in[x].g), b = c01(in[x].b);
            float k = 1 - std::max(r, std::max(g, b)), c = 0, m = 0, y = 0;
            if (k < 1) { c = (1 - r - k) / (1 - k); m = (1 - g - k) / (1 - k); y = (1 - b - k) / (1 - k); }
            if (f->id == PFI_CMYK32) { d[4 * x] = u8(c); d[4 * x + 1] = u8(m); d[4 * x + 2] = u8(y); d[4 * x + 3] = u8(k); }
            else { wr16(d + 8 * x, u16(c)); wr16(d + 8 * x + 2, u16(m)); wr16(d + 8 * x + 4, u16(y)); wr16(d + 8 * x + 6, u16(k)); }
        }
        break;
    default: break;
    }
}

/* the float pipeline between load and store (see the rules at the top) */
static void transform_row(const wic_pf *s, const wic_pf *d, px *p, UINT w)
{
    bool s_lin = s->flags & PF_LINEAR, d_lin = d->flags & PF_LINEAR;
    bool s_pm = s->flags & PF_PREMUL, d_pm = d->flags & PF_PREMUL, d_alpha = d->flags & PF_ALPHA;
    bool s_gray = (s->flags & PF_GRAY) != 0, d_gray = (d->flags & PF_GRAY) != 0;
    if (s->id == PFI_A8 || d->id == PFI_A8) {   /* alpha only */
        if (d->id == PFI_A8 && s_pm) return;
        if (s->id == PFI_A8 && d_pm) return;
        return;
    }
    bool gray_conv = d_gray && !s_gray;
    bool cur_lin = s_lin;
    bool keep_pm = s_pm && ((d_pm && s_lin == d_lin && !gray_conv) || (!d_alpha && (s_lin == d_lin || gray_conv)));
    bool straight = !s_pm || !keep_pm;
    bool s_u8 = !s_lin && !(s_pm && !keep_pm) && is_srgb8_src(s->id);
    if (s_pm && !keep_pm)
        for (UINT x = 0; x < w; x++) { float a = p[x].a; if (a > 0) { p[x].r /= a; p[x].g /= a; p[x].b /= a; } else p[x].r = p[x].g = p[x].b = 0; }
    if (gray_conv) {
        if (!s_lin) {
            if (s_u8) {
                const float *lut = srgb_lut().s2l;
                for (UINT x = 0; x < w; x++) {
                    p[x].r = lut[(unsigned)(p[x].r * 255.0f + 0.5f)];
                    p[x].g = lut[(unsigned)(p[x].g * 255.0f + 0.5f)];
                    p[x].b = lut[(unsigned)(p[x].b * 255.0f + 0.5f)];
                }
            } else {
                for (UINT x = 0; x < w; x++) { p[x].r = srgb_to_linear(p[x].r); p[x].g = srgb_to_linear(p[x].g); p[x].b = srgb_to_linear(p[x].b); }
            }
        }
        for (UINT x = 0; x < w; x++) { float y = 0.2125f * p[x].r + 0.7154f * p[x].g + 0.0721f * p[x].b; p[x].r = p[x].g = p[x].b = y; }
        cur_lin = true;
    }
    if (cur_lin != d_lin) {
        if (d_lin) {
            if (s_u8) {
                const float *lut = srgb_lut().s2l;
                for (UINT x = 0; x < w; x++) {
                    p[x].r = lut[(unsigned)(p[x].r * 255.0f + 0.5f)];
                    p[x].g = lut[(unsigned)(p[x].g * 255.0f + 0.5f)];
                    p[x].b = lut[(unsigned)(p[x].b * 255.0f + 0.5f)];
                }
            } else {
                for (UINT x = 0; x < w; x++) { p[x].r = srgb_to_linear(p[x].r); p[x].g = srgb_to_linear(p[x].g); p[x].b = srgb_to_linear(p[x].b); }
            }
        }
        else if (gray_conv && d->id == PFI_G8) { /* stored through y_to_gray8 by the caller */ }
        else if (d->bpp <= 32 && d->id != PFI_G16 && d->id != PFI_BGR101010 &&
                 d->id != PFI_RGBA1010102 && d->id != PFI_R10G10B10A2) for (UINT x = 0; x < w; x++) {
            p[x].r = l2s_u8(p[x].r) / 255.0f; p[x].g = l2s_u8(p[x].g) / 255.0f; p[x].b = l2s_u8(p[x].b) / 255.0f;
        } else for (UINT x = 0; x < w; x++) {
            p[x].r = linear_to_srgb(std::clamp(p[x].r, 0.0f, 1.0f)); p[x].g = linear_to_srgb(std::clamp(p[x].g, 0.0f, 1.0f));
            p[x].b = linear_to_srgb(std::clamp(p[x].b, 0.0f, 1.0f));
        }
    }
    if (d_pm && straight)
        for (UINT x = 0; x < w; x++) { float a = p[x].a; p[x].r *= a; p[x].g *= a; p[x].b *= a; }
    if (!d_alpha) for (UINT x = 0; x < w; x++) p[x].a = 1;
}

/* ---- 8-bit fast paths ---- */
static bool is32(int id) { return id == PFI_BGRA || id == PFI_PBGRA || id == PFI_BGR32 || id == PFI_RGBA || id == PFI_PRGBA || id == PFI_RGB32; }
static bool rgb_order(int id) { return id == PFI_RGBA || id == PFI_PRGBA || id == PFI_RGB32 || id == PFI_RGB24; }
static bool lut_src(int id) { return id == PFI_I1 || id == PFI_I2 || id == PFI_I4 || id == PFI_I8 || id == PFI_BW || id == PFI_G2 || id == PFI_G4 || id == PFI_G8; }

/* a BGRA-layout pixel (straight or premultiplied) into a 32-bit destination layout */
static inline uint32_t pack32(BYTE b, BYTE g, BYTE r, BYTE a, int did, bool src_pm)
{
    bool d_pm = did == PFI_PBGRA || did == PFI_PRGBA, d_alpha = d_pm || did == PFI_BGRA || did == PFI_RGBA;
    if (!d_alpha) a = 255;
    else if (d_pm && !src_pm) { b = (BYTE)div255(b * a); g = (BYTE)div255(g * a); r = (BYTE)div255(r * a); }
    else if (!d_pm && src_pm) { const BYTE *u = unpremul_table()[a]; b = u[b]; g = u[g]; r = u[r]; }
    if (rgb_order(did)) std::swap(b, r);
    return (uint32_t)b | (uint32_t)g << 8 | (uint32_t)r << 16 | (uint32_t)a << 24;
}

static void lut_rows(const wic_pf *s, const BYTE *src, size_t ss, const wic_pf *d, BYTE *dst, size_t ds, UINT w, UINT h,
                     const WICColor *pal, UINT npal)
{
    uint32_t lut[256];
    unsigned n = 1u << s->bpp;
    for (unsigned i = 0; i < n; i++) {
        WICColor c;
        if (s->flags & PF_INDEXED) c = i < npal ? pal[i] : 0xff000000;
        else { unsigned g = s->id == PFI_BW ? i * 255 : s->id == PFI_G2 ? i * 85 : s->id == PFI_G4 ? i * 17 : i; c = 0xff000000 | g * 0x010101; }
        lut[i] = pack32((BYTE)c, (BYTE)(c >> 8), (BYTE)(c >> 16), (BYTE)(c >> 24), d->id, false);
    }
    for (UINT y = 0; y < h; y++, src += ss, dst += ds) {
        uint32_t *o = (uint32_t *)(void *)dst;
        if (s->bpp == 8) for (UINT x = 0; x < w; x++) memcpy(o + x, &lut[src[x]], 4);
        else for (UINT x = 0; x < w; x++) { uint32_t v = lut[sub_index(src, x, s->bpp)]; memcpy(o + x, &v, 4); }
    }
}

/* 32 -> 32 bpp among BGRA/PBGRA/BGR/RGBA/PRGBA/RGB */
static void swz32_rows(int sid, const BYTE *src, size_t ss, int did, BYTE *dst, size_t ds, UINT w, UINT h)
{
    bool swap = rgb_order(sid) != rgb_order(did);
    bool s_pm = sid == PFI_PBGRA || sid == PFI_PRGBA, s_alpha = s_pm || sid == PFI_BGRA || sid == PFI_RGBA;
    bool d_pm = did == PFI_PBGRA || did == PFI_PRGBA, d_alpha = d_pm || did == PFI_BGRA || did == PFI_RGBA;
    bool premul = d_pm && !s_pm && s_alpha, unpremul = s_pm && d_alpha && !d_pm;
    /* straight alpha into BGR/RGB keeps the fourth byte as it is (Win11 26100); premultiplied or no alpha: 255 */
    bool force_a = !s_alpha || (!d_alpha && s_pm);
    for (UINT y = 0; y < h; y++, src += ss, dst += ds) {
        const BYTE *s = src; BYTE *d = dst; UINT x = 0;
        if (premul) {
            /* SSE2: c * a / 255 rounded, 4 pixels at a time */
            const __m128i zero = _mm_setzero_si128(), r128 = _mm_set1_epi16(128), amask = _mm_set1_epi32((int)0xff000000);
            for (; x + 4 <= w; x += 4, s += 16, d += 16) {
                __m128i v = _mm_loadu_si128((const __m128i *)(const void *)s);
                if (swap) {
                    __m128i ag = _mm_and_si128(v, _mm_set1_epi32((int)0xff00ff00));
                    __m128i rb = _mm_and_si128(v, _mm_set1_epi32(0x00ff00ff));
                    rb = _mm_or_si128(_mm_slli_epi32(rb, 16), _mm_srli_epi32(rb, 16));
                    v = _mm_or_si128(ag, _mm_and_si128(rb, _mm_set1_epi32(0x00ff00ff)));
                }
                __m128i lo = _mm_unpacklo_epi8(v, zero), hi = _mm_unpackhi_epi8(v, zero);
                __m128i alo = _mm_shufflehi_epi16(_mm_shufflelo_epi16(lo, 0xff), 0xff);
                __m128i ahi = _mm_shufflehi_epi16(_mm_shufflelo_epi16(hi, 0xff), 0xff);
                __m128i ml = _mm_add_epi16(_mm_mullo_epi16(lo, alo), r128), mh = _mm_add_epi16(_mm_mullo_epi16(hi, ahi), r128);
                ml = _mm_srli_epi16(_mm_add_epi16(ml, _mm_srli_epi16(ml, 8)), 8);
                mh = _mm_srli_epi16(_mm_add_epi16(mh, _mm_srli_epi16(mh, 8)), 8);
                __m128i r = _mm_packus_epi16(ml, mh);
                r = _mm_or_si128(_mm_andnot_si128(amask, r), _mm_and_si128(v, amask));
                _mm_storeu_si128((__m128i *)(void *)d, r);
            }
            for (; x < w; x++, s += 4, d += 4) {
                BYTE a = s[3], c0 = s[swap ? 2 : 0], c2 = s[swap ? 0 : 2];
                d[0] = (BYTE)div255(c0 * a); d[1] = (BYTE)div255(s[1] * a); d[2] = (BYTE)div255(c2 * a); d[3] = a;
            }
        } else if (unpremul) {
            const BYTE (*u)[256] = unpremul_table();
            for (; x < w; x++, s += 4, d += 4) {
                BYTE a = s[3];
                if (a == 255) { d[0] = s[swap ? 2 : 0]; d[1] = s[1]; d[2] = s[swap ? 0 : 2]; d[3] = 255; continue; }
                d[0] = u[a][s[swap ? 2 : 0]]; d[1] = u[a][s[1]]; d[2] = u[a][s[swap ? 0 : 2]]; d[3] = a;
            }
        } else {
            uint32_t or_a = force_a ? 0xff000000u : 0;
            const uint32_t *si = (const uint32_t *)(const void *)s; uint32_t *di = (uint32_t *)(void *)d;
            if (swap) for (; x < w; x++) { uint32_t v = si[x]; di[x] = ((v & 0xff00ff00u) | ((v >> 16) & 0xff) | ((v & 0xff) << 16)) | or_a; }
            else for (; x < w; x++) di[x] = si[x] | or_a;
        }
    }
}

void wic_convert(const wic_pf *s, const BYTE *src, size_t ss, const wic_pf *d, BYTE *dst, size_t ds, UINT w, UINT h,
                 const WICColor *spal, UINT nspal, const WICColor *dpal, UINT ndpal, double thr)
{
    if (!w || !h) return;
    if (s == d && !(s->flags & PF_INDEXED && dpal && (ndpal != nspal || memcmp(spal, dpal, nspal * 4)))) {
        UINT rb = wic_row_bytes(s->bpp, w);
        for (UINT y = 0; y < h; y++) memcpy(dst + y * ds, src + y * ss, rb);
        return;
    }
    int sid = s->id, did = d->id;
    if (lut_src(sid) && is32(did)) { lut_rows(s, src, ss, d, dst, ds, w, h, spal, nspal); return; }
    if (is32(sid) && (did == PFI_PRGBA64 || did == PFI_PBGRA64)) {
        /* exact truncating reciprocal for (c * 255u) / a across all c,a in [0,255]: 0 divisions */
        struct Pm8Recip {
            uint32_t t[256] = {};
            constexpr Pm8Recip() {
                t[0] = 0;
                for (unsigned a = 1; a < 256; a++) t[a] = ((255u << 16) + a - 1u) / a;
            }
        };
        static constexpr Pm8Recip pm_recip{};
        const bool s_pm = sid == PFI_PBGRA || sid == PFI_PRGBA;
        const bool s_alpha = s_pm || sid == PFI_BGRA || sid == PFI_RGBA;
        const bool s_rgb = rgb_order(sid), d_rgb = did == PFI_PRGBA64;
        const int r_idx = s_rgb ? 0 : 2, b_idx = s_rgb ? 2 : 0;
        for (UINT y = 0; y < h; y++) {
            const BYTE *p = src + y * ss; BYTE *o = dst + y * ds;
            if (s_pm) {
                for (UINT x = 0; x < w; x++, p += 4, o += 8) {
                    UINT a = p[3], m = pm_recip.t[a];
                    UINT r = std::min(255u, (p[r_idx] * m) >> 16);
                    UINT g = std::min(255u, (p[1] * m) >> 16);
                    UINT b = std::min(255u, (p[b_idx] * m) >> 16);
                    UINT a16 = a * 257u, ka = 257u * a16;
                    uint16_t r16 = (uint16_t)((r * ka) >> 16);
                    uint16_t g16 = (uint16_t)((g * ka) >> 16);
                    uint16_t b16 = (uint16_t)((b * ka) >> 16);
                    wr16(o, d_rgb ? r16 : b16); wr16(o + 2, g16); wr16(o + 4, d_rgb ? b16 : r16); wr16(o + 6, (uint16_t)a16);
                }
            } else {
                for (UINT x = 0; x < w; x++, p += 4, o += 8) {
                    UINT a = s_alpha ? p[3] : 255u;
                    UINT a16 = a * 257u, ka = 257u * a16;
                    uint16_t r16 = (uint16_t)((p[r_idx] * ka) >> 16);
                    uint16_t g16 = (uint16_t)((p[1] * ka) >> 16);
                    uint16_t b16 = (uint16_t)((p[b_idx] * ka) >> 16);
                    wr16(o, d_rgb ? r16 : b16); wr16(o + 2, g16); wr16(o + 4, d_rgb ? b16 : r16); wr16(o + 6, (uint16_t)a16);
                }
            }
        }
        return;
    }
    if (is32(sid) && is32(did)) { swz32_rows(sid, src, ss, did, dst, ds, w, h); return; }
    if ((sid == PFI_BGR24 || sid == PFI_RGB24) && is32(did)) {
        bool swap = rgb_order(sid) != rgb_order(did);
        for (UINT y = 0; y < h; y++) {
            const BYTE *p = src + y * ss; BYTE *o = dst + y * ds;
            for (UINT x = 0; x < w; x++, p += 3, o += 4) { o[0] = p[swap ? 2 : 0]; o[1] = p[1]; o[2] = p[swap ? 0 : 2]; o[3] = 255; }
        }
        return;
    }
    if (is32(sid) && (did == PFI_BGR24 || did == PFI_RGB24) && !(sid == PFI_PBGRA || sid == PFI_PRGBA ? false : false)) {
        bool swap = rgb_order(sid) != rgb_order(did);
        for (UINT y = 0; y < h; y++) {
            const BYTE *p = src + y * ss; BYTE *o = dst + y * ds;
            for (UINT x = 0; x < w; x++, p += 4, o += 3) { o[0] = p[swap ? 2 : 0]; o[1] = p[1]; o[2] = p[swap ? 0 : 2]; }
        }
        return;
    }
    if ((sid == PFI_BGR24 && did == PFI_RGB24) || (sid == PFI_RGB24 && did == PFI_BGR24)) {
        for (UINT y = 0; y < h; y++) {
            const BYTE *p = src + y * ss; BYTE *o = dst + y * ds;
            for (UINT x = 0; x < w; x++, p += 3, o += 3) { o[0] = p[2]; o[1] = p[1]; o[2] = p[0]; }
        }
        return;
    }
    constexpr UINT STRIP = 128;   /* multiple of 8 pixels -> byte-aligned offsets for 1/2/4-bpp formats, < 4 KiB frame, zero heap alloc */
    px row[STRIP];
    bool gray8_lut = did == PFI_G8 && !(s->flags & PF_GRAY) && !(s->id == PFI_A8);
    for (UINT y = 0; y < h; y++) {
        const BYTE *srow = src + y * ss;
        BYTE *drow = dst + y * ds;
        for (UINT x0 = 0; x0 < w; ) {
            UINT n = std::min(STRIP, w - x0);
            const BYTE *sp = srow + (size_t)(((uint64_t)x0 * s->bpp) / 8u);
            BYTE *dp = drow + (size_t)(((uint64_t)x0 * d->bpp) / 8u);
            load_row(s, sp, n, row, spal, nspal);
            transform_row(s, d, row, n);
            if (gray8_lut) { for (UINT x = 0; x < n; x++) dp[x] = y_to_gray8(row[x].r); }
            else store_row(d, row, n, dp, dpal, ndpal, thr);
            x0 += n;
        }
    }
}

/* ---- median cut ---- */
std::vector<WICColor> wic_median_cut(const BYTE *bgra, size_t stride, UINT w, UINT h, UINT count, bool transparent)
{
    std::vector<WICColor> out;
    if (!count) return out;
    UINT want = transparent ? count - 1 : count;
    if (!w || !h) { out.assign(count, 0xff000000u); if (transparent) out[count - 1] = 0; return out; }
    uint64_t total64 = 0, nbytes64 = 0;
    wic_buf px_buf;
    if (!tt::checked_mul((uint64_t)w, (uint64_t)h, &total64) || !tt::checked_mul(total64, (uint64_t)sizeof(uint32_t), &nbytes64) ||
        nbytes64 > UINT32_MAX || !px_buf.alloc((size_t)nbytes64))
        return out;   /* empty signals E_OUTOFMEMORY to callers */
    size_t total = (size_t)total64;
    uint32_t *px = (uint32_t *)(void *)px_buf.p;
    for (UINT y = 0; y < h; y++) {
        const BYTE *row = bgra + (size_t)y * stride;
        uint32_t *dst_row = px + (size_t)y * w;
        for (UINT x = 0; x < w; x++) { uint32_t v; memcpy(&v, row + (size_t)x * 4u, 4); dst_row[x] = v | 0xff000000u; }
    }
    if (want) {
        struct mc_box { size_t off, len; uint8_t bch, range; };
        auto mc_fit = [px](mc_box &b) {
            if (b.len < 2) { b.bch = 0; b.range = 0; return; }
            unsigned mn0 = 255, mx0 = 0, mn1 = 255, mx1 = 0, mn2 = 255, mx2 = 0;
            const uint32_t *p = px + b.off;
            for (size_t j = 0; j < b.len; j++) {
                uint32_t v = p[j];
                unsigned c0 = v & 255u, c1 = (v >> 8) & 255u, c2 = (v >> 16) & 255u;
                if (c0 < mn0) mn0 = c0; if (c0 > mx0) mx0 = c0;
                if (c1 < mn1) mn1 = c1; if (c1 > mx1) mx1 = c1;
                if (c2 < mn2) mn2 = c2; if (c2 > mx2) mx2 = c2;
            }
            unsigned r0 = mx0 - mn0, r1 = mx1 - mn1, r2 = mx2 - mn2;
            unsigned br = r0; uint8_t bc = 0;
            if (r1 > br) { br = r1; bc = 1; }
            if (r2 > br) { br = r2; bc = 2; }
            b.bch = bc; b.range = (uint8_t)br;
        };
        std::vector<mc_box> boxes;
        boxes.reserve(std::min<size_t>(want, 256u));
        boxes.push_back({ 0, total, 0, 0 });
        mc_fit(boxes[0]);
        while (boxes.size() < want) {
            /* split the box with the largest cached channel range in O(K) + O(len) 256-bin partition */
            int best = -1; unsigned brange = 0;
            for (size_t i = 0; i < boxes.size(); i++) {
                if (boxes[i].range > brange) { brange = boxes[i].range; best = (int)i; }
            }
            if (best < 0) break;
            size_t off = boxes[best].off, len = boxes[best].len, mid = len / 2;
            int sh = 8 * (int)boxes[best].bch;
            size_t hist[256] = {};
            for (size_t j = 0; j < len; j++) hist[(px[off + j] >> sh) & 255u]++;
            size_t acc = 0;
            unsigned pivot = 0;
            for (; pivot < 255; pivot++) {
                acc += hist[pivot];
                if (acc > mid) break;
            }
            /* 3-way Dutch-flag in-place partition: [off,lo) < pivot, [lo,hi) == pivot, [hi,off+len) > pivot */
            size_t lo = off, idx = off, hi = off + len;
            while (idx < hi) {
                uint32_t v = px[idx];
                unsigned k = (v >> sh) & 255u;
                if (k < pivot) { px[idx] = px[lo]; px[lo] = v; lo++; idx++; }
                else if (k > pivot) { hi--; px[idx] = px[hi]; px[hi] = v; }
                else idx++;
            }
            boxes[best].len = mid;
            mc_fit(boxes[best]);
            mc_box right = { off + mid, len - mid, 0, 0 };
            mc_fit(right);
            boxes.push_back(right);
        }
        for (const auto &b : boxes) {
            uint64_t s[3] = { 0, 0, 0 };
            size_t off = b.off, n = b.len;
            for (size_t j = 0; j < n; j++) {
                uint32_t v = px[off + j];
                s[0] += v & 255u; s[1] += (v >> 8) & 255u; s[2] += (v >> 16) & 255u;
            }
            out.push_back(0xff000000u | (uint32_t)((s[2] + n / 2) / n) << 16 | (uint32_t)((s[1] + n / 2) / n) << 8 | (uint32_t)((s[0] + n / 2) / n));
        }
    }
    if (transparent) out.push_back(0);
    return out;
}
