/* Drawing Direct2D's effects (d2d1.dll; the effects themselves: src/d2d1_effect.cpp, shaders: src/d2d1_effects.hlsl).
 * A graph is evaluated in pixels of the target, without the context's transform: every effect's bounds from its
 * inputs to its output, then the part of each that is needed from the output back, then each once into a
 * texture of that part. The device context draws the last texture like a bitmap. */
#include "d2d1_effect.h"
#define D2DFX_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include "d2d1_effect_shaders.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <array>
#include <float.h>

namespace d2d {
extern int ext_effect_kind(const Effect &e);
extern bool lut3d_check_and_addref(tt::IUnknown *u, Factory *f, tt::IUnknown **out);
extern bool lut3d_sample_pinned(const tt::IUnknown *u, float r, float g, float b, float out_rgb[3]);
extern Bitmap *ext_bitmap_source_pin(const Effect &e);
namespace {
/* Extended built-in effect indices in effects[] (d2d1_effect.cpp) */
enum {
    FX_EXT_BITMAP_SOURCE = 30,
    FX_EXT_DPI_COMPENSATION = 31,
    FX_EXT_TABLE_TRANSFER = 32,
    FX_EXT_DISCRETE_TRANSFER = 33,
    FX_EXT_CONVOLVE_MATRIX = 34,
    FX_EXT_DISPLACEMENT_MAP = 35,
    FX_EXT_TURBULENCE = 36,
    FX_EXT_CONTRAST = 37,
    FX_EXT_SEPIA = 38,
    FX_EXT_SHARPEN = 39,
    FX_EXT_EXPOSURE = 40,
    FX_EXT_TEMPERATURE_TINT = 41,
    FX_EXT_CHROMA_KEY = 42,
    FX_EXT_LUT3D = 43,
    FX_EXT_WHITE_LEVEL = 44,
    FX_EXT_HDR_TONE_MAP = 45,
    FX_EXT_CROSS_FADE = 46,
    FX_EXT_EDGE_DETECTION = 47,
    FX_EXT_EMBOSS = 48,
    FX_EXT_POSTERIZE = 49,
    FX_EXT_VIGNETTE = 50,
};

/* ICC v2/v4 RGB matrix+TRC parser (+ mscms CLUT fallback for non-matrix/CMYK/Lab profiles) */
struct IccRgbModel {
    bool valid = false;
    float m[3][3] = {};
    float inv[3][3] = {};
    float gamma[3] = { 2.2f, 2.2f, 2.2f };
    bool is_srgb_trc[3] = {};
    std::vector<float> lut[3];
    static constexpr size_t LUT_N = 1024;
    std::vector<float> fwd_lut[3];
    std::vector<float> inv_lut[3];
    static float s15f16(const BYTE *p) { return (float)(int32_t)(((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]) / 65536.0f; }
    static uint32_t be32(const BYTE *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
    static uint16_t be16(const BYTE *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
    static bool invert3(const float a[3][3], float o[3][3])
    {
        double det = a[0][0] * ((double)a[1][1] * a[2][2] - (double)a[1][2] * a[2][1])
                   - a[0][1] * ((double)a[1][0] * a[2][2] - (double)a[1][2] * a[2][0])
                   + a[0][2] * ((double)a[1][0] * a[2][1] - (double)a[1][1] * a[2][0]);
        if (fabs(det) < 1e-10) return false;
        double id = 1.0 / det;
        o[0][0] = (float)(((double)a[1][1] * a[2][2] - (double)a[1][2] * a[2][1]) * id);
        o[0][1] = (float)(((double)a[0][2] * a[2][1] - (double)a[0][1] * a[2][2]) * id);
        o[0][2] = (float)(((double)a[0][1] * a[1][2] - (double)a[0][2] * a[1][1]) * id);
        o[1][0] = (float)(((double)a[1][2] * a[2][0] - (double)a[1][0] * a[2][2]) * id);
        o[1][1] = (float)(((double)a[0][0] * a[2][2] - (double)a[0][2] * a[2][0]) * id);
        o[1][2] = (float)(((double)a[0][2] * a[1][0] - (double)a[0][0] * a[1][2]) * id);
        o[2][0] = (float)(((double)a[1][0] * a[2][1] - (double)a[1][1] * a[2][0]) * id);
        o[2][1] = (float)(((double)a[0][1] * a[2][0] - (double)a[0][0] * a[2][1]) * id);
        o[2][2] = (float)(((double)a[0][0] * a[1][1] - (double)a[0][1] * a[1][0]) * id);
        return true;
    }
    static IccRgbModel make_srgb(bool linear)
    {
        IccRgbModel r;
        r.valid = true;
        r.m[0][0] = 0.4360747f; r.m[0][1] = 0.3850649f; r.m[0][2] = 0.1430804f;
        r.m[1][0] = 0.2225045f; r.m[1][1] = 0.7168786f; r.m[1][2] = 0.0606169f;
        r.m[2][0] = 0.0139322f; r.m[2][1] = 0.0971045f; r.m[2][2] = 0.7141733f;
        invert3(r.m, r.inv);
        for (int i = 0; i < 3; i++) { r.gamma[i] = 1.0f; r.is_srgb_trc[i] = !linear; }
        return r;
    }
    static IccRgbModel parse(const BYTE *p, size_t n)
    {
        IccRgbModel r;
        if (!p || n < 132 || memcmp(p + 36, "acsp", 4) != 0 || memcmp(p + 16, "RGB ", 4) != 0) return r;
        uint32_t cnt = be32(p + 128);
        if (cnt > (n - 132) / 12) return r;
        bool has_xyz[3] = {};
        for (uint32_t i = 0; i < cnt; i++) {
            const BYTE *e = p + 132 + (size_t)i * 12;
            uint32_t off = be32(e + 4), sz = be32(e + 8);
            if (off > n || sz > n - off) continue;
            const BYTE *td = p + off;
            int col = !memcmp(e, "rXYZ", 4) ? 0 : !memcmp(e, "gXYZ", 4) ? 1 : !memcmp(e, "bXYZ", 4) ? 2 : -1;
            if (col >= 0 && sz >= 20 && !memcmp(td, "XYZ ", 4)) {
                r.m[0][col] = s15f16(td + 8); r.m[1][col] = s15f16(td + 12); r.m[2][col] = s15f16(td + 16);
                has_xyz[col] = true;
            }
            int trc = !memcmp(e, "rTRC", 4) ? 0 : !memcmp(e, "gTRC", 4) ? 1 : !memcmp(e, "bTRC", 4) ? 2 : -1;
            if (trc >= 0 && sz >= 12) {
                if (!memcmp(td, "curv", 4)) {
                    uint32_t nc = be32(td + 8);
                    if (nc == 0) r.gamma[trc] = 1.0f;
                    else if (nc == 1 && sz >= 14) r.gamma[trc] = (float)be16(td + 12) / 256.0f;
                    else if (nc >= 2 && (size_t)nc * 2 <= sz - 12) {
                        if (!tt::try_vec_grow(r.lut[trc], nc)) return IccRgbModel{};
                        r.lut[trc].resize(nc);
                        for (uint32_t k = 0; k < nc; k++) r.lut[trc][k] = (float)be16(td + 12 + k * 2) / 65535.0f;
                    }
                } else if (!memcmp(td, "para", 4) && sz >= 16) {
                    r.gamma[trc] = s15f16(td + 12);
                }
            }
        }
        if (has_xyz[0] && has_xyz[1] && has_xyz[2] && invert3(r.m, r.inv)) r.valid = true;
        return r;
    }
    float to_lin_exact(int c, float v) const
    {
        if (is_srgb_trc[c]) return srgb_to_linear(v);
        if (!lut[c].empty()) {
            float f = std::clamp(v, 0.f, 1.f) * (float)(lut[c].size() - 1);
            size_t i = std::min((size_t)f, lut[c].size() - 1), j = std::min(i + 1, lut[c].size() - 1);
            float t = f - (float)i;
            return lut[c][i] * (1 - t) + lut[c][j] * t;
        }
        if (gamma[c] == 1.0f) return v;
        return v >= 0.f ? powf(v, gamma[c]) : -powf(-v, gamma[c]);
    }
    float from_lin_exact(int c, float v) const
    {
        if (is_srgb_trc[c]) return linear_to_srgb(v);
        if (!lut[c].empty()) {
            const auto &tb = lut[c];
            auto it = std::lower_bound(tb.begin(), tb.end(), v);
            if (it == tb.begin()) return 0.f;
            if (it == tb.end()) return 1.f;
            size_t j = (size_t)(it - tb.begin()), i = j - 1;
            float span = tb[j] - tb[i], t = span > 1e-6f ? (v - tb[i]) / span : 0.f;
            return ((float)i + t) / (float)(tb.size() - 1);
        }
        if (gamma[c] == 1.0f) return v;
        float ig = gamma[c] > 1e-4f ? (1.0f / gamma[c]) : 1.0f;
        return v >= 0.f ? powf(v, ig) : -powf(-v, ig);
    }
    void prepare_fwd_lut()
    {
        for (int c = 0; c < 3; c++) {
            if (!fwd_lut[c].empty()) continue;
            if (!is_srgb_trc[c] && lut[c].empty() && gamma[c] == 1.0f) continue;
            if (!tt::try_vec_grow(fwd_lut[c], LUT_N + 1u)) continue;
            fwd_lut[c].resize(LUT_N + 1u);
            for (size_t i = 0; i <= LUT_N; i++)
                fwd_lut[c][i] = to_lin_exact(c, (float)i / (float)LUT_N);
        }
    }
    void prepare_inv_lut()
    {
        for (int c = 0; c < 3; c++) {
            if (!inv_lut[c].empty()) continue;
            if (!is_srgb_trc[c] && lut[c].empty() && gamma[c] == 1.0f) continue;
            if (!tt::try_vec_grow(inv_lut[c], LUT_N + 1u)) continue;
            inv_lut[c].resize(LUT_N + 1u);
            for (size_t i = 0; i <= LUT_N; i++) {
                float u = (float)i / (float)LUT_N;
                inv_lut[c][i] = from_lin_exact(c, u * u);
            }
        }
    }
    float to_lin(int c, float v) const
    {
        if (__builtin_expect(!fwd_lut[c].empty() && v >= 0.f && v <= 1.f, 1)) {
            float pos = v * (float)LUT_N;
            size_t i = (size_t)pos;
            size_t j = i < LUT_N ? i + 1 : LUT_N;
            float t = pos - (float)i;
            const float *L = fwd_lut[c].data();
            return L[i] + (L[j] - L[i]) * t;
        }
        return to_lin_exact(c, v);
    }
    float from_lin(int c, float v) const
    {
        if (__builtin_expect(!inv_lut[c].empty() && v >= 0.f && v <= 1.f, 1)) {
            if (is_srgb_trc[c] && lut[c].empty() && v <= 0.0031308f) return v * 12.92f;
            float pos = sqrtf(v) * (float)LUT_N;
            size_t i = (size_t)pos;
            size_t j = i < LUT_N ? i + 1 : LUT_N;
            float t = pos - (float)i;
            const float *L = inv_lut[c].data();
            return L[i] + (L[j] - L[i]) * t;
        }
        return from_lin_exact(c, v);
    }
    void to_xyz(const float rgb[3], float xyz[3]) const
    {
        float l[3] = { to_lin(0, rgb[0]), to_lin(1, rgb[1]), to_lin(2, rgb[2]) };
        for (int r = 0; r < 3; r++) xyz[r] = m[r][0] * l[0] + m[r][1] * l[1] + m[r][2] * l[2];
    }
    void from_xyz(const float xyz[3], float rgb[3]) const
    {
        for (int r = 0; r < 3; r++) {
            float lv = inv[r][0] * xyz[0] + inv[r][1] * xyz[1] + inv[r][2] * xyz[2];
            rgb[r] = from_lin(r, lv);
        }
    }
};

/* Standard sRGB ICC v2.1 profile for mscms custom<->sRGB CLUT conversion */
static const BYTE *srgb_icc_v2_profile(UINT32 *out_sz)
{
    static constexpr std::array<BYTE, 468> prof = []() constexpr {
        std::array<BYTE, 468> p{};
        auto w32 = [&](size_t o, uint32_t v) { p[o]=(BYTE)(v>>24); p[o+1]=(BYTE)(v>>16); p[o+2]=(BYTE)(v>>8); p[o+3]=(BYTE)v; };
        auto w16 = [&](size_t o, uint16_t v) { p[o]=(BYTE)(v>>8); p[o+1]=(BYTE)v; };
        auto wbytes = [&](size_t o, const char *s, size_t n) { for (size_t k = 0; k < n; k++) p[o + k] = (BYTE)s[k]; };
        w32(0, (uint32_t)p.size());
        wbytes(8, "\x02\x10\x00\x00mntrRGB XYZ ", 16);
        wbytes(36, "acsp", 4);
        w32(68, 0x0000F6D6u); w32(72, 0x00010000u); w32(76, 0x0000D32Du);
        w32(128, 7);
        const char *tags[7] = { "wtpt", "rXYZ", "gXYZ", "bXYZ", "rTRC", "gTRC", "bTRC" };
        const uint32_t offs[7] = { 216, 236, 256, 276, 296, 312, 328 };
        const uint32_t szs[7]  = { 20,  20,  20,  20,  14,  14,  14 };
        for (int i = 0; i < 7; i++) {
            size_t t = 132 + (size_t)i * 12;
            wbytes(t, tags[i], 4); w32(t + 4, offs[i]); w32(t + 8, szs[i]);
        }
        auto wxyz = [&](size_t o, uint32_t x, uint32_t y, uint32_t z) { wbytes(o, "XYZ ", 4); w32(o + 8, x); w32(o + 12, y); w32(o + 16, z); };
        wxyz(216, 0x0000F351u, 0x00010000u, 0x000116CCu); /* D65 wtpt */
        wxyz(236, 0x00006FA2u, 0x000038F5u, 0x00000390u); /* sRGB D50 rXYZ */
        wxyz(256, 0x00006299u, 0x0000B785u, 0x000018DAu); /* sRGB D50 gXYZ */
        wxyz(276, 0x000024A0u, 0x00000F84u, 0x0000B6CFu); /* sRGB D50 bXYZ */
        for (int i = 0; i < 3; i++) {
            size_t o = 296 + (size_t)i * 16;
            wbytes(o, "curv", 4); w32(o + 8, 1); w16(o + 12, 0x0233u);
        }
        return p;
    }();
    *out_sz = (UINT32)prof.size();
    return prof.data();
}

/* mscms fallback for ICC profiles using CLUT (A2B0/B2A0) or non-RGB spaces */
static bool mscms_transform_rgb(const BYTE *src_prof, UINT32 src_sz, const BYTE *dst_prof, UINT32 dst_sz,
                                UINT32 intent, std::vector<BYTE> &rgb_bytes, UINT32 w, UINT32 h)
{
    if (!src_prof || !src_sz || !dst_prof || !dst_sz || !w || !h) return false;
    struct ProfDesc { DWORD type; void *data; DWORD size; };
    typedef HANDLE (WINAPI *open_fn)(const ProfDesc *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *close_fn)(HANDLE);
    typedef HANDLE (WINAPI *xform_fn)(HANDLE *, DWORD, DWORD *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *del_fn)(HANDLE);
    typedef BOOL (WINAPI *xlate_fn)(HANDLE, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD, DWORD, void *, LPARAM);
    auto fn_open = D2DFX_API("mscms", "OpenColorProfileW", open_fn);
    auto fn_close = D2DFX_API("mscms", "CloseColorProfile", close_fn);
    auto fn_xform = D2DFX_API("mscms", "CreateMultiProfileTransform", xform_fn);
    auto fn_del = D2DFX_API("mscms", "DeleteColorTransform", del_fn);
    auto fn_xlate = D2DFX_API("mscms", "TranslateBitmapBits", xlate_fn);
    if (!fn_open || !fn_close || !fn_xform || !fn_del || !fn_xlate) return false;
    ProfDesc sp = { 2 /* PROFILE_MEMBUFFER */, (void *)src_prof, src_sz };
    ProfDesc dp = { 2 /* PROFILE_MEMBUFFER */, (void *)dst_prof, dst_sz };
    HANDLE hs = fn_open(&sp, 1 /* PROFILE_READ */, 1, 3 /* OPEN_EXISTING */);
    HANDLE hd = fn_open(&dp, 1, 1, 3);
    bool ok = false;
    if (hs && hd) {
        HANDLE ps[2] = { hs, hd };
        DWORD in = intent <= 3 ? intent : 0;
        HANDLE xf = fn_xform(ps, 2, &in, 1, 2 /* NORMAL_MODE */, 0);
        if (xf) {
            std::vector<BYTE> out;
            if (tt::try_vec_grow(out, rgb_bytes.size())) {
                out.resize(rgb_bytes.size());
                /* Windows BM_BGRTRIPLETS (0x0004) is R,G,B byte order in memory (src/mscms.cpp:1302) */
                ok = fn_xlate(xf, rgb_bytes.data(), 0x0004 /* BM_BGRTRIPLETS */, w, h, w * 3, out.data(), 0x0004, w * 3, nullptr, 0) != FALSE;
                if (ok) rgb_bytes.swap(out);
            }
            fn_del(xf);
        }
    }
    if (hs) fn_close(hs);
    if (hd) fn_close(hd);
    return ok;
}

static float f16_unpack(uint16_t h)
{
    uint32_t s = (uint32_t)(h & 0x8000u) << 16, e = (h >> 10) & 0x1Fu, m = h & 0x3FFu, f;
    if (e == 0) {
        if (!m) f = s;
        else { e = 1; while (!(m & 0x400u)) { m <<= 1; e--; } f = s | ((e + 112u) << 23) | ((m & 0x3FFu) << 13); }
    } else if (e == 31) f = s | 0x7F800000u | (m << 13);
    else f = s | ((e + 112u) << 23) | (m << 13);
    float out; memcpy(&out, &f, 4); return out;
}
static uint16_t f32_pack_f16(float v)
{
    uint32_t f; memcpy(&f, &v, 4);
    uint32_t s = (f >> 16) & 0x8000u;
    int e = (int)((f >> 23) & 0xFFu) - 112;
    uint32_t m = f & 0x7FFFFFu;
    if (e <= 0) return (uint16_t)s;
    if (e >= 31) return (uint16_t)(s | 0x7C00u);
    return (uint16_t)(s | ((uint32_t)e << 10) | (m >> 13));
}
static float hash2d(int x, int y, int seed)
{
    uint32_t h = (uint32_t)x * 374761393u + (uint32_t)y * 668265263u + (uint32_t)seed * 1442695041u;
    h = (h ^ (h >> 13)) * 1274126177u;
    return (float)((h ^ (h >> 16)) & 0xFFFFu) / 32768.0f - 1.0f;
}
static float vnoise(float x, float y, int seed)
{
    int xi = (int)floorf(x), yi = (int)floorf(y);
    float fx = x - xi, fy = y - yi;
    float u = fx * fx * (3 - 2 * fx), v = fy * fy * (3 - 2 * fy);
    float a = hash2d(xi, yi, seed), b = hash2d(xi + 1, yi, seed);
    float c = hash2d(xi, yi + 1, seed), d = hash2d(xi + 1, yi + 1, seed);
    return (a * (1 - u) + b * u) * (1 - v) + (c * (1 - u) + d * u) * v;
}
/* pixels; sides may be infinite */
struct Box {
    double l, t, r, b;
    bool empty() const { return !(l < r && t < b); }
    double w() const { return r - l; }
    double h() const { return b - t; }
};
const Box NOTHING = { 0, 0, 0, 0 }, EVERYTHING = { -INFINITY, -INFINITY, INFINITY, INFINITY };
Box cut(const Box &a, const Box &b)
{
    Box r = { fmax(a.l, b.l), fmax(a.t, b.t), fmin(a.r, b.r), fmin(a.b, b.b) };
    return r.empty() ? NOTHING : r;
}
Box join(const Box &a, const Box &b)
{
    if (a.empty()) return b;
    if (b.empty()) return a;
    return { fmin(a.l, b.l), fmin(a.t, b.t), fmax(a.r, b.r), fmax(a.b, b.b) };
}
Box grow(const Box &a, double x, double y) { return a.empty() ? NOTHING : Box{ a.l - x, a.t - y, a.r + x, a.b + y }; }
/* what is ever drawn: +-2^31 pixels, Windows' infinity. Finite sides whose width is finite too (a side that is no
 * number: nothing) */
const double LIMIT = 2147483648.0;
Box limited(const Box &a)
{
    auto side = [](double v) { return fmin(fmax(v, -LIMIT), LIMIT); };
    Box r = { side(a.l), side(a.t), side(a.r), side(a.b) };
    return r.empty() ? NOTHING : r;
}
Box outward(const Box &a, double grid = 1) { return { floor(a.l / grid) * grid, floor(a.t / grid) * grid, ceil(a.r / grid) * grid, ceil(a.b / grid) * grid }; }
/* the pixels whose centres are inside */
Box centres(const Box &a)
{
    Box r = { floor(a.l + 0.5), floor(a.t + 0.5), ceil(a.r - 0.5), ceil(a.b - 0.5) };
    return r.empty() ? NOTHING : r;
}

/* [x y 1] * m = [x' y' w'] */
struct Hom {
    double m[3][3] = { { 1, 0, 0 }, { 0, 1, 0 }, { 0, 0, 1 } };
    bool affine() const { return m[0][2] == 0 && m[1][2] == 0 && m[2][2] == 1; }
    void apply(double x, double y, double out[3]) const { for (int c = 0; c < 3; c++) out[c] = x * m[0][c] + y * m[1][c] + m[2][c]; }
    bool invert(Hom *o) const
    {
        double det = 0;
        for (int i = 0; i < 3; i++) det += m[0][i] * (m[1][(i + 1) % 3] * m[2][(i + 2) % 3] - m[1][(i + 2) % 3] * m[2][(i + 1) % 3]);
        if (!isfinite(det) || fabs(det) < 1e-12) return false;
        for (int r = 0; r < 3; r++)
            for (int c = 0; c < 3; c++)
                o->m[c][r] = (m[(r + 1) % 3][(c + 1) % 3] * m[(r + 2) % 3][(c + 2) % 3] - m[(r + 1) % 3][(c + 2) % 3] * m[(r + 2) % 3][(c + 1) % 3]) / det;
        return true;
    }
    /* the box of what is in front of the viewer; *behind: something is not */
    Box bounds(const Box &b, bool *behind = nullptr) const
    {
        const double MIN_W = 1e-4;
        if (behind) *behind = false;
        if (b.empty()) return NOTHING;
        if (!isfinite(b.l) || !isfinite(b.t) || !isfinite(b.r) || !isfinite(b.b)) {
            if (!affine() || m[0][1] != 0 || m[1][0] != 0) return EVERYTHING;
            double x0 = b.l * m[0][0] + m[2][0], x1 = b.r * m[0][0] + m[2][0], y0 = b.t * m[1][1] + m[2][1], y1 = b.b * m[1][1] + m[2][1];
            return { fmin(x0, x1), fmin(y0, y1), fmax(x0, x1), fmax(y0, y1) };
        }
        double p[4][3];
        apply(b.l, b.t, p[0]); apply(b.r, b.t, p[1]); apply(b.r, b.b, p[2]); apply(b.l, b.b, p[3]);
        Box o = { INFINITY, INFINITY, -INFINITY, -INFINITY };
        auto add = [&](double x, double y, double w) { o = { fmin(o.l, x / w), fmin(o.t, y / w), fmax(o.r, x / w), fmax(o.b, y / w) }; };
        for (int i = 0; i < 4; i++) {
            const double *a = p[i], *c = p[(i + 1) % 4];
            if (a[2] >= MIN_W) add(a[0], a[1], a[2]);
            else if (behind) *behind = true;
            if ((a[2] >= MIN_W) != (c[2] >= MIN_W)) {
                double t = (MIN_W - a[2]) / (c[2] - a[2]);
                add(a[0] + (c[0] - a[0]) * t, a[1] + (c[1] - a[1]) * t, MIN_W);
            }
        }
        return o;
    }
};

/* ---- what the effects' properties mean in pixels ---- */
struct M44 { double m[4][4]; };
M44 mul44(const M44 &a, const M44 &b)
{
    M44 r = {};
    for (int i = 0; i < 4; i++) for (int j = 0; j < 4; j++) for (int k = 0; k < 4; k++) r.m[i][j] += a.m[i][k] * b.m[k][j];
    return r;
}
M44 move44(double x, double y, double z) { return { { { 1, 0, 0, 0 }, { 0, 1, 0, 0 }, { 0, 0, 1, 0 }, { x, y, z, 1 } } }; }
/* like Matrix4x4F::RotationX, -Y and -Z: degrees about one axis */
M44 turn44(int axis, double degrees)
{
    double a = degrees * M_PI / 180, s = sin(a), c = cos(a);
    int i = (axis + 1) % 3, j = (axis + 2) % 3;
    M44 r = move44(0, 0, 0);
    r.m[i][i] = c; r.m[i][j] = s; r.m[j][i] = -s; r.m[j][j] = c;
    return r;
}
M44 perspective44(const Effect &e)
{
    const float depth = e.f(2)[0], *po = e.f(3), *lo = e.f(4), *go = e.f(5), *ro = e.f(6), *rot = e.f(7);
    M44 m = mul44(move44(lo[0], lo[1], lo[2]), move44(-ro[0], -ro[1], -ro[2]));
    for (int i = 0; i < 3; i++) m = mul44(m, turn44(i, rot[i]));
    m = mul44(m, move44(ro[0] + go[0] - po[0], ro[1] + go[1] - po[1], ro[2] + go[2]));
    M44 p = move44(0, 0, 0);
    if (depth > 0) p.m[2][3] = -1.0 / depth;
    return mul44(mul44(m, p), move44(po[0], po[1], 0));
}

Hom transform_of(const EffectHost &h, const Effect &e)
{
    Hom r;
    if (e.desc.kind == FX_AFFINE) {
        const float *m = e.f(2);
        for (int i = 0; i < 3; i++) for (int j = 0; j < 2; j++) r.m[i][j] = m[i * 2 + j];
    } else if (e.desc.kind == FX_SCALE) {
        const float *s = e.f(0), *c = e.f(1);
        for (int i = 0; i < 2; i++) { r.m[i][i] = s[i]; r.m[2][i] = c[i] * (1.0 - s[i]); }
    } else {
        M44 m;
        if (e.desc.kind == FX_3D) for (int i = 0; i < 16; i++) m.m[i / 4][i % 4] = e.f(2)[i];
        else m = perspective44(e);
        static const int row[3] = { 0, 1, 3 };   /* z is 0 before the transform and not used after it */
        for (int i = 0; i < 3; i++) for (int j = 0; j < 3; j++) r.m[i][j] = m.m[row[i]][row[j]];
    }
    const double s[3] = { h.sx(), h.sy(), 1 };
    for (int i = 0; i < 3; i++) for (int j = 0; j < 3; j++) r.m[i][j] *= s[j] / s[i];
    return r;
}
bool hard_edges(const Effect &e)
{
    switch (e.desc.kind) {
    case FX_AFFINE: case FX_PERSPECTIVE: case FX_3D: case FX_CROP: return e.u(1) == 1;
    case FX_BLUR: return e.u(2) == 1;
    case FX_SCALE: case FX_DIRECTIONAL_BLUR: return e.u(3) == 1;
    default: return false;
    }
}
Box rect_of(const EffectHost &h, const Effect &e)   /* of crop and tile */
{
    const float *r = e.f(0);
    return { r[0] * h.sx(), r[1] * h.sy(), r[2] * h.sx(), r[3] * h.sy() };
}
/* the Gaussian's standard deviation along the pixels' axes; directional: along dir, which is as long as it is in pixels */
struct Sigma { double x, y; };
Sigma sigma_of(const EffectHost &h, const Effect &e) { return { e.f(0)[0] * h.sx(), e.f(0)[0] * h.sy() }; }
Sigma directional_sigma(const EffectHost &h, const Effect &e)   /* a vector: counterclockwise from the x axis */
{
    double a = fmod(e.f(1)[0], 360) * M_PI / 180;
    return { e.f(0)[0] * cos(a) * h.sx(), -e.f(0)[0] * sin(a) * h.sy() };
}
/* how far a Gaussian reaches */
double reach(double sigma) { return ceil(3 * fabs(sigma) - 1e-6); }
/* the D2D1_GAUSSIANBLUR_OPTIMIZATION: a wide blur is drawn with pixels this many times as big, so that the deviation
 * is still 2, 4 or 8 of them or more */
double reduction(double sigma, UINT32 optimization)
{
    double f = 1, least = optimization == 0 ? 2 : optimization == 1 ? 4 : 8;
    while (f < 0x1p40 && sigma / (f * 2) >= least) f *= 2;
    return f;
}
double blur_reduction(const Effect &e, Sigma s) { return reduction(fmin(s.x, s.y), e.u(e.desc.kind == FX_SHADOW ? 2 : 1)); }
struct Kernel { int n, before; };   /* morphology: samples, how many of them are left of the pixel */
Kernel morphology_of(double size, double scale)
{
    int n = (int)fmin(fmax(1, round(size * scale)), MAX_BITMAP);
    return { n, n / 2 };
}

/* the output's bounds from the inputs' */
Box output_bounds(const EffectHost &h, const Effect &e, const std::vector<Box> &in)
{
    int ext = ext_effect_kind(e);
    if (ext == FX_EXT_BITMAP_SOURCE) {
        Bitmap *bm = ext_bitmap_source_pin(e);
        if (!bm || !bm->w || !bm->h) { if (bm) bm->Release(); return NOTHING; }
        UINT bw = bm->w, bh = bm->h;
        bm->Release();
        const float *sc = e.f(1);
        double sw = fabs((double)sc[0]), sh = fabs((double)sc[1]);
        if (!(sw > 0 && sh > 0)) return NOTHING;
        return { 0, 0, bw * sw * h.sx(), bh * sh * h.sy() };
    }
    if (ext == FX_EXT_TURBULENCE) {
        const float *sz = e.f(1), *off = e.f(0);
        if (sz[0] > 0 && sz[1] > 0) return { off[0] * h.sx(), off[1] * h.sy(), (off[0] + sz[0]) * h.sx(), (off[1] + sz[1]) * h.sy() };
        return EVERYTHING;
    }
    if (ext == FX_EXT_DPI_COMPENSATION) {
        if (in.empty() || in[0].empty()) return NOTHING;
        const float *idpi = e.f(2);
        double sx = idpi[0] > 0 ? h.dpix / idpi[0] : 1.0, sy = idpi[1] > 0 ? h.dpiy / idpi[1] : 1.0;
        return { in[0].l * sx, in[0].t * sy, in[0].r * sx, in[0].b * sy };
    }
    if (ext == FX_EXT_CROSS_FADE) return in.size() >= 2 ? join(in[0], in[1]) : (in.empty() ? NOTHING : in[0]);
    if (ext == FX_EXT_DISPLACEMENT_MAP) return in.empty() ? NOTHING : in[0];
    switch (e.desc.kind) {
    case FX_FLOOD: return EVERYTHING;
    case FX_AFFINE: case FX_SCALE: case FX_PERSPECTIVE: case FX_3D: {
        Hom t = transform_of(h, e), inv;
        if (!t.invert(&inv)) return NOTHING;
        return centres(t.bounds(hard_edges(e) ? in[0] : grow(in[0], 0.5, 0.5)));
    }
    case FX_CROP: {
        Box r = rect_of(h, e);
        return cut(in[0], hard_edges(e) ? outward(r) : r);
    }
    case FX_BORDER: return in[0].empty() ? NOTHING : EVERYTHING;
    case FX_TILE: {
        Box r = rect_of(h, e);
        return isfinite(r.w()) && isfinite(r.h()) && r.w() > 0 && r.h() > 0 && !in[0].empty() ? EVERYTHING : NOTHING;
    }
    case FX_BLUR: case FX_SHADOW: {
        if (hard_edges(e)) return in[0];
        Sigma s = sigma_of(h, e);
        return grow(in[0], reach(s.x), reach(s.y));
    }
    case FX_DIRECTIONAL_BLUR: {
        if (hard_edges(e)) return in[0];
        Sigma s = directional_sigma(h, e);
        return grow(in[0], reach(s.x), reach(s.y));
    }
    case FX_MORPHOLOGY: {
        if (e.u(0) == 0 || in[0].empty()) return in[0];
        Kernel x = morphology_of(e.u(1), h.sx()), y = morphology_of(e.u(2), h.sy());
        return { in[0].l - (x.n - 1 - x.before), in[0].t - (y.n - 1 - y.before), in[0].r + x.before, in[0].b + y.before };
    }
    case FX_ALPHA_MASK: return cut(in[0], in[1]);
    case FX_BLEND: return join(in[0], in[1]);
    case FX_ARITHMETIC: {
        const float *c = e.f(0);
        if (c[3] != 0) return EVERYTHING;
        Box r = c[0] != 0 ? cut(in[0], in[1]) : NOTHING;
        if (c[1] != 0) r = join(r, in[0]);
        return c[2] != 0 ? join(r, in[1]) : r;
    }
    case FX_COMPOSITE: {
        Box r = in[0];
        for (size_t i = 1; i < in.size(); i++)
            switch (e.u(0)) {
            case D2D1_COMPOSITE_MODE_SOURCE_IN: case D2D1_COMPOSITE_MODE_DESTINATION_IN: r = cut(r, in[i]); break;
            case D2D1_COMPOSITE_MODE_SOURCE_OUT: case D2D1_COMPOSITE_MODE_DESTINATION_ATOP: case D2D1_COMPOSITE_MODE_SOURCE_COPY: r = in[i]; break;
            case D2D1_COMPOSITE_MODE_DESTINATION_OUT: case D2D1_COMPOSITE_MODE_SOURCE_ATOP: break;
            default: r = join(r, in[i]);
            }
        return r;
    }
    default: return in.empty() ? NOTHING : in[0];   /* also when a colour matrix or a transfer function would make the transparent pixels around it visible */
    }
}
/* the part of an input (with the bounds ib) that `out` of the output is made of; cut to ib by the caller */
Box input_part(const EffectHost &h, const Effect &e, const Box &out, const Box &ib)
{
    int ext = ext_effect_kind(e);
    if (ext == FX_EXT_CONVOLVE_MATRIX) {
        UINT32 kw = std::max(e.u(2), 1u), kh = std::max(e.u(3), 1u);
        return grow(out, kw / 2 + 1, kh / 2 + 1);
    }
    if (ext == FX_EXT_SHARPEN || ext == FX_EXT_EDGE_DETECTION || ext == FX_EXT_EMBOSS) return grow(out, 1, 1);
    if (ext == FX_EXT_DISPLACEMENT_MAP) {
        double pad = ceil(fabs((double)e.f(0)[0]) * 0.5) + 1.0;
        return grow(out, pad, pad);
    }
    if (ext == FX_EXT_DPI_COMPENSATION) {
        const float *idpi = e.f(2);
        double sx = idpi[0] > 0 ? h.dpix / idpi[0] : 1.0, sy = idpi[1] > 0 ? h.dpiy / idpi[1] : 1.0;
        return grow({ out.l / sx, out.t / sy, out.r / sx, out.b / sy }, 2, 2);
    }
    switch (e.desc.kind) {
    case FX_AFFINE: case FX_SCALE: case FX_PERSPECTIVE: case FX_3D: {
        Hom inv;
        bool behind;
        if (!transform_of(h, e).invert(&inv)) return NOTHING;
        Box r = inv.bounds(out, &behind);
        return behind ? ib : grow(r, 2, 2);   /* what the linear and cubic filters read around a place */
    }
    case FX_BORDER: {
        auto axis = [](double &l, double &r, double lo, double hi, UINT32 mode) {
            if (mode && isfinite(lo) && isfinite(hi)) { l = lo; r = hi; return; }   /* repeated: all of it */
            l = fmin(fmax(l, lo), hi - 1);
            r = fmax(fmin(r, hi), lo + 1);
        };
        Box r = out;
        axis(r.l, r.r, ib.l, ib.r, e.u(0));
        axis(r.t, r.b, ib.t, ib.b, e.u(1));
        return r;
    }
    case FX_TILE: return rect_of(h, e);
    case FX_BLUR: case FX_SHADOW: {
        Sigma s = sigma_of(h, e);
        double f = blur_reduction(e, s), more = f > 1 ? 3 * f : 0;   /* the bigger pixels around it */
        return grow(out, reach(s.x) + more, reach(s.y) + more);
    }
    case FX_DIRECTIONAL_BLUR: {
        Sigma s = directional_sigma(h, e);
        return grow(out, 2 * reach(s.x) + 1, 2 * reach(s.y) + 1);   /* a big one is drawn in two steps */
    }
    case FX_MORPHOLOGY: {
        Kernel x = morphology_of(e.u(1), h.sx()), y = morphology_of(e.u(2), h.sy());
        return grow(out, x.n, y.n);
    }
    default: return out;
    }
}

/* ---- the graph ---- */
struct Override { const Effect *e; UINT32 index; Box bounds; int node; };
struct Node {
    Effect *e = nullptr;          /* or a leaf: */
    Bitmap *bmp = nullptr;
    CommandList *list = nullptr;
    std::vector<int> in;
    Box bounds = NOTHING, need = NOTHING;
    int users = 0;                /* that have not been drawn yet */
    EffectResult res;
    bool deep = false;
    bool raw = false;             /* below a colour management effect: bitmaps keep their own encoding, it converts */
    bool leaf() const { return !e; }
};
struct PinRef {
    tt::IUnknown *ref_obj = nullptr;
    PinRef() = default;
    explicit PinRef(tt::IUnknown *r) : ref_obj(r) {}
    PinRef(PinRef &&o) noexcept : ref_obj(o.ref_obj) { o.ref_obj = nullptr; }
    PinRef &operator=(PinRef &&o) noexcept
    {
        if (this != &o) { if (ref_obj) pin_release(ref_obj); ref_obj = o.ref_obj; o.ref_obj = nullptr; }
        return *this;
    }
    ~PinRef() { if (ref_obj) pin_release(ref_obj); }
    PinRef(const PinRef &) = delete;
    PinRef &operator=(const PinRef &) = delete;
};
struct Graph {
    std::vector<Node> nodes;      /* inputs before their users: the output is the last one */
    std::vector<PinRef> pins;
    HRESULT build(Effect *root, Device *dev, std::vector<Override> *given = nullptr)
    {
        /* with a stack of its own: graphs can be deeper than the thread's */
        struct Step { Effect *e; std::vector<int> in; bool raw; };
        std::vector<Step> stack;
        /* an object below a colour management effect is another node than the same one elsewhere (Node::raw): the
         * key is its address with that in the lowest bit, which is 0 in the address of a C++ object */
        std::unordered_map<uintptr_t, int> seen;   /* -1: on the stack */
        auto key_of = [](const void *p, bool raw) { return (uintptr_t)p | raw; };
        /* objects of another factory are under another lock, even on the same D3D device */
        auto domain = [&](const Device *d) { return d->factory != dev->factory ? D2DERR_WRONG_FACTORY : d->dev != dev->dev ? D2DERR_WRONG_RESOURCE_DOMAIN : S_OK; };
        auto enter = [&](Effect *e, bool raw) -> HRESULT {
            if (HRESULT bad = domain(e->dev)) return bad;
            seen[key_of(e, raw)] = -1;
            stack.push_back({ e, {}, raw });
            return S_OK;
        };
        HRESULT hr = enter(root, false);
        while (SUCCEEDED(hr) && !stack.empty()) {
            Step &s = stack.back();
            UINT32 i = (UINT32)s.in.size();
            if (i == s.e->inputs.size()) {
                Node n;
                n.e = s.e;
                n.in = std::move(s.in);
                n.raw = s.raw;
                seen[key_of(s.e, s.raw)] = (int)nodes.size();
                nodes.push_back(std::move(n));
                stack.pop_back();
                continue;
            }
            Node n;
            if (given) {
                Override *o = nullptr;
                for (Override &x : *given) if (x.e == s.e && x.index == i) { o = &x; break; }
                if (o) {
                    if (o->node < 0) { o->node = (int)nodes.size(); n.bounds = o->bounds; nodes.push_back(n); }
                    s.in.push_back(o->node);
                    continue;
                }
            }
            ID2D1Image *img = s.e->inputs[i];
            if (!img) return D2DERR_INVALID_GRAPH_CONFIGURATION;
            auto child_pin = effect_of(img);
            Effect *child = child_pin.get();
            bool raw = s.raw || s.e->desc.kind == FX_COLOR_MANAGEMENT;
            const void *obj = child;
            Pin<Bitmap> bpin;
            Pin<CommandList> lpin;
            if (!child) {
                if ((bpin = bitmap_of(img, dev->factory))) { n.bmp = bpin.get(); obj = n.bmp; }
                else if ((lpin = list_of(img))) { n.list = lpin.get(); obj = n.list; }
                else return not_image(img, dev->factory);
            }
            uintptr_t key = key_of(obj, raw);
            auto it = seen.find(key);
            if (it != seen.end()) {
                if (it->second < 0) return D2DERR_CYCLIC_GRAPH;
                s.in.push_back(it->second);
            } else if (child) {
                pins.emplace_back(child_pin.detach_ref());
                hr = enter(child, raw);
            } else {
                if (bpin) pins.emplace_back(bpin.detach_ref());
                if (lpin) pins.emplace_back(lpin.detach_ref());
                n.raw = raw;
                if (HRESULT bad = domain(n.bmp ? n.bmp->dev : n.list->dev)) return bad;
                if (n.list) hr = n.list->usable();
                seen[key] = (int)nodes.size();
                s.in.push_back((int)nodes.size());
                nodes.push_back(std::move(n));
            }
        }
        return hr;
    }
    HRESULT measure(const EffectHost &h)
    {
        std::vector<Box> in;
        for (Node &n : nodes) {
            n.deep = h.linear;
            if (n.e) {
                in.clear();
                for (int i : n.in) { in.push_back(nodes[i].bounds); n.deep |= nodes[i].deep; }
                if (UINT32 p = n.e->precision()) n.deep = p >= 3;   /* more than 8 bits per channel */
                n.bounds = output_bounds(h, *n.e, in);
            } else if (n.bmp) {
                /* 16 bits per channel stay so (also linear light that is not converted) */
                n.deep |= n.bmp->pf.format == FMT_RGBA16F || (n.raw && fmt_linear(n.bmp->pf.format));
                n.bounds = h.pixels ? Box{ 0, 0, (double)n.bmp->w, (double)n.bmp->h }
                                    : Box{ 0, 0, (double)n.bmp->w * h.dpix / n.bmp->dpix, (double)n.bmp->h * h.dpiy / n.bmp->dpiy };
            } else if (n.list) {
                D2D1_RECT_F r;
                HRESULT hr = list_bounds(n.list, Mat{ h.dpix / 96, 0, 0, h.dpiy / 96, 0, 0 }, h.dpix, h.dpiy, &r);
                if (FAILED(hr)) return hr;
                auto side = [](float v) -> double { return fabsf(v) >= FLT_MAX ? copysign(INFINITY, v) : v; };
                n.bounds = { side(r.left), side(r.top), side(r.right), side(r.bottom) };
            }
            if (n.bounds.empty()) n.bounds = NOTHING;   /* also one that is not a number */
        }
        return S_OK;
    }
    /* what each node has to have for `region` of the output */
    void request(const EffectHost &h, const Box &region)
    {
        /* an infinite side: a perspective shows everything up to the horizon. Far enough, then */
        nodes.back().need = outward(limited(cut(region, nodes.back().bounds)));
        for (size_t k = nodes.size(); k-- > 0;) {
            Node &n = nodes[k];
            for (int i : n.in) {
                nodes[i].users++;
                if (n.need.empty()) continue;
                Box p = cut(input_part(h, *n.e, n.need, nodes[i].bounds), nodes[i].bounds);
                if (!p.empty()) nodes[i].need = join(nodes[i].need, outward(limited(p)));
            }
        }
    }
};

/* ---- drawing ---- */
enum FxOp : UINT32 { OP_COPY, OP_FLOOD, OP_MATRIX, OP_TRANSFER, OP_BRIGHTNESS, OP_CROP, OP_TILE, OP_SHADOW, OP_SCALE, OP_PREMULTIPLY, OP_UNPREMULTIPLY,
                     OP_MASK, OP_BLEND, OP_ARITHMETIC, OP_GAMMA };
enum KernelOp : UINT32 { K_GAUSS, K_GAUSS_SHADOW, K_AVERAGE, K_MIN, K_MAX };
enum : UINT32 { F_PERSPECTIVE = 1, F_HARD = 2, F_CUBIC = 4, F_STRAIGHT = 8, F_CLAMP = 16 };
struct Fx {   /* the constants of src/d2d1_effects.hlsl */
    float a[3][4], b[2][4], c[5][4], rect[4];
    UINT32 op, mode, flags, samples;
};
static_assert(sizeof(Fx) == sizeof(Params));   /* they share cb_op */
enum { CLAMP = 0, BORDER = 3 };                /* of Device::sampler */
const double MAX_SIDE = 16384, MAX_AREA = 1 << 24;   /* D3D11_REQ_TEXTURE2D_U_OR_V_DIMENSION; coarse scale cap for far-away infinite rects */
/* GPU work, in texel fetches. Cape Verde (GCN1, the slowest GPU this is tested on) does about 2^33 a second: a pass
 * of at most BAND is about 15 ms, a submission of at most WORK_PER_SUBMIT 30 ms, far below amdgpu's 2 s timeout
 * even when fetches are ten times as slow (16-bit textures, scattered reads). One top-level draw may take
 * MAX_WORK (about 2 s in submissions of 30 ms) and MAX_PASSES; more fails with E_OUTOFMEMORY instead of
 * hanging, also when command lists and effects nest. Textures recorded commands keep alive: MAX_PENDING. */
const double BAND = 1u << 27, WORK_PER_SUBMIT = 1u << 28, MAX_WORK = 0x1p34;
const UINT32 MAX_PASSES = 8192;
const size_t MAX_PENDING = 256u << 20;

bool effect_pipeline(Device *d)
{
    if (!d->opacity_pipeline()) return false;
    if (d->ps_fx && d->ps_kernel) return true;
    bool need_fx = !d->ps_fx, need_k = !d->ps_kernel;
    void *nfx = nullptr, *nk = nullptr;
    d->AddRef();
    {
        FUnlock unl(d->factory, /*defer_drain=*/true);
        tt::UnwindUndo dev_u(static_cast<ID2D1Device7 *>(d), [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
        tt::UnwindUndo fx_u(nullptr, d3d::rel_unwind), k_u(nullptr, d3d::rel_unwind);
        unl.drain();
        if (need_fx) {
            if (SUCCEEDED(d3d::create_ps(d->dev, d2d1_ps_fx, sizeof d2d1_ps_fx, &nfx)) && nfx) fx_u.held(nfx);
            else nfx = nullptr;
        }
        if (need_k) {
            if (SUCCEEDED(d3d::create_ps(d->dev, d2d1_ps_kernel, sizeof d2d1_ps_kernel, &nk)) && nk) k_u.held(nk);
            else nk = nullptr;
        }
        k_u.end();
        fx_u.end();
        dev_u.end();
    }
    void *drop_fx = nullptr, *drop_k = nullptr;
    if (nfx) { if (!d->ps_fx) d->ps_fx = nfx; else drop_fx = nfx; }
    if (nk) { if (!d->ps_kernel) d->ps_kernel = nk; else drop_k = nk; }
    bool ok = d->ps_fx && d->ps_kernel;
    {
        FUnlock unl(d->factory, /*defer_drain=*/true);
        tt::UnwindUndo dev_u(static_cast<ID2D1Device7 *>(d), [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
        tt::UnwindUndo fx_ru(drop_fx, d3d::rel_unwind), k_ru(drop_k, d3d::rel_unwind);
        unl.drain();
        if (drop_fx) { fx_ru.end(); d3d::release(drop_fx); }
        if (drop_k) { k_ru.end(); d3d::release(drop_k); }
        dev_u.end();
        d->Release();
    }
    return ok;
}
/* rect's coordinates in the result's texels */
void to_texels(const EffectResult &o, const Box &r, float out[4])
{
    auto at = [](double v, double first, double k) { return (float)fmin(fmax((v - first) * k, -1e7), 1e7); };
    out[0] = at(r.l, o.x, o.kx); out[1] = at(r.t, o.y, o.ky); out[2] = at(r.r, o.x, o.kx); out[3] = at(r.b, o.y, o.ky);
}

    static constexpr size_t SCRATCH_TRIM_BYTES = 64u << 20;
    struct RenderState {
        Device *dev = nullptr;
        Graph g;
        bool depth_inc = false;
        Bitmap *ext_tmp = nullptr;
        std::vector<IccRgbModel> icc_models;
        std::vector<float> scratch_f[4]; /* reusable CPU pixel buffers: out, in0, in1, alpha */
        std::vector<BYTE> scratch_b[2];  /* reusable CPU byte buffers: cpu_write, color-mgmt rgb */
        void trim_scratch()
        {
            icc_models.clear();
            for (auto &v : scratch_f) {
                v.clear();
                if (v.capacity() * sizeof(float) > SCRATCH_TRIM_BYTES) std::vector<float>().swap(v);
            }
            for (auto &v : scratch_b) {
                v.clear();
                if (v.capacity() > SCRATCH_TRIM_BYTES) std::vector<BYTE>().swap(v);
            }
        }
    };
    struct CpuStagingCache final : tt::IUnknown {
        static constexpr UINT32 kSlots = 8u;
        struct Entry {
            void *stg = nullptr;
            UINT32 w = 0, h = 0, fmt = 0;
            uint64_t lru = 0;
        };
        LONG refs = 1;
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        Entry slots[kSlots] = {};
        uint64_t tick = 0;
        RenderState *free_rs[4] = {};
        size_t free_rs_n = 0;
        ~CpuStagingCache()
        {
            for (size_t i = 0; i < free_rs_n; i++) delete free_rs[i];
            pthread_mutex_destroy(&mu);
        }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            (void)iid;
            if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
            return E_NOINTERFACE;
        }
        [[gnu::noinline, gnu::cold]] static void WINAPI destroy_slow(CpuStagingCache *self)
        {
            void *rel[kSlots] = {};
            for (UINT32 i = 0; i < kSlots; i++) {
                rel[i] = self->slots[i].stg;
                self->slots[i].stg = nullptr;
            }
            delete self;
            if (!tt_unwind_ending) {
                for (UINT32 i = 0; i < kSlots; i++)
                    if (rel[i]) d3d::release(rel[i]);
            }
        }
        ULONG WINAPI TT_NOSP AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI TT_NOSP Release() override
        {
            LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
            if (__builtin_expect(!r, 0)) destroy_slow(this);
            return (ULONG)r;
        }
    };
    static CpuStagingCache *get_cpu_staging_cache_locked(Device *d)
    {
        auto *c = static_cast<CpuStagingCache *>(d->cpu_stg_cache);
        if (!c) {
            c = new (std::nothrow) CpuStagingCache();
            if (!c) return nullptr;
            d->cpu_stg_cache = c;   /* Device keeps initial ref; released in ~Device() */
        }
        c->AddRef();
        return c;
    }
    static RenderState *rs_acquire_locked(Device *d)
    {
        if (auto *c = static_cast<CpuStagingCache *>(d->cpu_stg_cache)) {
            tt::SysvScopedLock l(c->mu);
            if (c->free_rs_n > 0) {
                RenderState *rs = c->free_rs[--c->free_rs_n];
                c->free_rs[c->free_rs_n] = nullptr;
                return rs;
            }
        }
        return new (std::nothrow) RenderState();
    }
    static void rs_recycle_locked(Device *d, RenderState *rs)
    {
        if (!rs) return;
        for (Node &n : rs->g.nodes) {
            Bitmap *b = n.res.b;
            n.res.b = nullptr;
            if (b && b != n.bmp) pin_release(static_cast<ID2D1Bitmap1 *>(b));
        }
        if (rs->ext_tmp) {
            Bitmap *tmp = rs->ext_tmp;
            rs->ext_tmp = nullptr;
            pin_release(static_cast<ID2D1Bitmap1 *>(tmp));
        }
        rs->g.nodes.clear();
        rs->g.pins.clear();
        rs->trim_scratch();
        rs->dev = nullptr;
        rs->depth_inc = false;
        auto *c = static_cast<CpuStagingCache *>(d->cpu_stg_cache);
        if (!c) {
            c = new (std::nothrow) CpuStagingCache();
            if (c) d->cpu_stg_cache = c;
        }
        if (c) {
            tt::SysvScopedLock l(c->mu);
            if (c->free_rs_n < 4) {
                c->free_rs[c->free_rs_n++] = rs;
                return;
            }
        }
        delete rs;
    }

struct Renderer {
    EffectHost &h;
    Device *dev;
    RenderState &rs;
    Graph &g;
    HRESULT hr = S_OK;
    Renderer(EffectHost &host, RenderState &state) : h(host), dev(host.dev), rs(state), g(state.g) {}

    /* a texture for that part, whole texels of 1/kx by 1/ky pixels */
    EffectResult texture(const Box &whole, double kx, double ky, bool deep)
    {
        Box part = limited(whole);
        EffectResult r;
        r.deep = deep; r.x = part.l; r.y = part.t;
        auto side = [](double v) { return (UINT32)fmin(fmax(1, ceil(v - 1e-6)), 1 << 30); };   /* too big: no texture, an error */
        UINT32 w = side(part.w() * kx), ht = side(part.h() * ky);
        r.kx = kx; r.ky = ky;
        if (FAILED(hr)) return r;
        r.b = h.pool->take(dev, w, ht, deep, &hr);
        /* the texture's colours are as the target's, whatever its format: what is drawn from and into it must not convert them */
        if (r.b) r.b->pf.format = h.linear ? (UINT32)FMT_RGBA16F : (UINT32)DXGI_FORMAT_B8G8R8A8_UNORM_;
        return r;
    }
    /* one that covers the part, coarser when it would be too big */
    EffectResult texture_for(const Box &whole, bool deep)
    {
        Box part = limited(whole);
        if (part.empty()) part = { 0, 0, 1, 1 };
        double k = fmin(1, fmin(fmin(MAX_SIDE / part.w(), MAX_SIDE / part.h()), sqrt(MAX_AREA / (part.w() * part.h()))));
        if (k >= 1) return texture(part, 1, 1, deep);
        return texture(part, fmax(1, floor(part.w() * k)) / part.w(), fmax(1, floor(part.h() * k)) / part.h(), deep);
    }
    void done(EffectResult &r) { if (r.b) h.pool->give(r.b, r.deep); r.b = nullptr; }

    /* output texel to texture coordinate of `in`; inv: output pixel to input pixel */
    static void coords(const EffectResult &o, const EffectResult &in, const Hom &inv, float a[3][4], bool third)
    {
        double W = in.b ? in.b->w : 1, H = in.b ? in.b->h : 1, v[3][3];   /* [x y 1] of the texel to x', y', w' */
        for (int c = 0; c < 3; c++) {
            v[c][0] = inv.m[0][c] / o.kx;
            v[c][1] = inv.m[1][c] / o.ky;
            v[c][2] = inv.m[0][c] * o.x + inv.m[1][c] * o.y + inv.m[2][c];
        }
        for (int i = 0; i < 3; i++) {
            a[0][i] = (float)((v[0][i] - in.x * v[2][i]) * in.kx / W);
            a[1][i] = (float)((v[1][i] - in.y * v[2][i]) * in.ky / H);
            if (third) a[2][i] = (float)v[2][i];
        }
        a[0][3] = (float)W; a[1][3] = (float)H;
    }
    static bool same_grid(const EffectResult &a, const EffectResult &b) { return a.kx == b.kx && a.ky == b.ky; }
    void *sampler(const EffectResult &o, const EffectResult &in, UINT address) { return dev->sampler(!same_grid(o, in), address, address); }

    /* fx over all of o (or scissor: texels) */
    /* the texels the shader reads for one it writes, from the same constants it gets */
    double fetches(void *ps, const Fx &fx, bool second) const
    {
        if (ps == dev->ps_kernel) return 2 + (fx.op == K_MIN || fx.op == K_MAX ? fx.c[0][3] : fx.c[0][2]);
        UINT32 n = std::min(fx.samples, 8u);
        return (n > 1 ? n * n : fx.flags & F_CUBIC ? 16 : 1) + second;
    }
    /* fx over all of o (or scissor: texels); in horizontal bands when it is a lot of work */
    void pass(const EffectResult &o, void *ps, const Fx &fx, const EffectResult *in0, void *samp0, const EffectResult *in1 = nullptr, void *samp1 = nullptr,
              UINT blend = D2D1_PRIMITIVE_BLEND_COPY, const IRect *scissor = nullptr)
    {
        if (FAILED(hr) || !o.b) return;
        int w = (int)o.b->w, ht = (int)o.b->h;
        IRect q = scissor ? IRect{ std::max(scissor->l, 0), std::max(scissor->t, 0), std::min(scissor->r, w), std::min(scissor->b, ht) } : IRect{ 0, 0, w, ht };
        if (q.l >= q.r || q.t >= q.b) return;
        double per_texel = fetches(ps, fx, in1 && in1->b), work = per_texel * (q.r - q.l) * (q.b - q.t);
        dev->fx_spent += work;
        if (++dev->fx_passes > MAX_PASSES || dev->fx_spent > MAX_WORK) {
            TT_FIXME("d2d1: an effect graph needs more than %u passes or 2^34 texel reads of the GPU: not drawn\n", MAX_PASSES);
            hr = E_OUTOFMEMORY;
            return;
        }
        int rows = (int)fmax(1, floor(BAND / (per_texel * (q.r - q.l))));
        for (int y = q.t; y < q.b; y += rows)
            band(o, ps, fx, in0, samp0, in1, samp1, blend, { q.l, y, q.r, std::min(y + rows, q.b) }, per_texel);
    }
    void band(const EffectResult &o, void *ps, const Fx &fx, const EffectResult *in0, void *samp0, const EffectResult *in1, void *samp1,
              UINT blend, IRect q, double per_texel)
    {
        int w = (int)o.b->w, ht = (int)o.b->h;
        if (!samp0) samp0 = dev->sampler(false, CLAMP, CLAMP);
        dev->fx_charge(per_texel * (q.r - q.l) * (q.b - q.t), 0);
        if (dev->full()) dev->submit();
        dev->keep_owner(o.b);
        auto &t = dev->record(Device::C_TARGET, o.b->rtv);
        t.x1 = w; t.y1 = ht;
        dev->bound = nullptr;   /* whoever draws next sets its own target again */
        size_t off = dev->push_data(&fx, sizeof fx);
        if (in1 && in1->b) dev->keep_owner(in1->b);
        dev->record(Device::C_OPACITY, ps, in1 && in1->b ? in1->b->srv : nullptr, samp1).off = off;
        Params p = {};
        p.vp[0] = 2.f / w; p.vp[1] = -2.f / ht;
        p.quad[0] = (float)q.l; p.quad[1] = (float)q.t; p.quad[2] = (float)q.r; p.quad[3] = (float)q.b;
        off = dev->push_data(&p, sizeof p);
        if (in0 && in0->b) dev->keep_owner(in0->b);
        auto &c = dev->record(Device::C_DRAW, nullptr, in0 && in0->b ? in0->b->srv : nullptr, samp0);
        c.off = off;
        c.blend = blend;
        c.x0 = q.l; c.y0 = q.t; c.x1 = q.r; c.y1 = q.b;
        dev->record(Device::C_OPACITY_END);
    }
    /* an operation on the same pixels of one or two inputs */
    void simple(const EffectResult &o, Fx &fx, UINT32 op, const EffectResult &a, const EffectResult *b = nullptr)
    {
        fx.op = op;
        coords(o, a, Hom(), fx.a, true);
        if (b) coords(o, *b, Hom(), fx.b, false);
        pass(o, dev->ps_fx, fx, &a, sampler(o, a, BORDER), b, b ? sampler(o, *b, BORDER) : nullptr);
    }

    void transform(const Node &n, const EffectResult &o, const EffectResult &in)
    {
        const Effect &e = *n.e;
        UINT32 interp = e.u(e.desc.kind == FX_SCALE ? 2 : 0);
        Hom t = transform_of(h, e), inv;
        t.invert(&inv);   /* it can: the bounds are not empty */
        Fx fx = {};
        bool hard = hard_edges(e);
        if (!t.affine()) fx.flags |= F_PERSPECTIVE;
        if (hard) fx.flags |= F_HARD;
        if (interp == 2 || interp == 5) fx.flags |= F_CUBIC;
        /* smaller than the input: the better filters take the average of more samples */
        double shrink = t.affine() ? fmax(hypot(inv.m[0][0], inv.m[0][1]), hypot(inv.m[1][0], inv.m[1][1])) : 2;
        if (interp >= 3 && shrink > 1) fx.samples = interp == 3 ? 2 : (UINT32)fmin(ceil(shrink), 8);
        if (fx.samples > 1) fx.flags &= ~F_CUBIC;   /* many bilinear samples instead of 16 each */
        coords(o, in, inv, fx.a, true);
        UINT address = hard ? CLAMP : BORDER;
        pass(o, dev->ps_fx, fx, &in, dev->sampler(interp != 0 && !(fx.flags & F_CUBIC), address, address));
    }

    /* the kernel along the line (dx, dy), in pixels from sample to sample */
    void kernel(const EffectResult &o, const EffectResult &in, KernelOp op, double dx, double dy, double n, double w, bool linear, UINT address, const float *color = nullptr)
    {
        Fx fx = {};
        fx.op = op;
        coords(o, in, Hom(), fx.a, true);
        fx.c[0][0] = (float)(dx * in.kx / (in.b ? in.b->w : 1)); fx.c[0][1] = (float)(dy * in.ky / (in.b ? in.b->h : 1));
        /* the shader's loops end with these: an endless one hangs the GPU for the whole desktop */
        auto limit = [](double v) { return (float)fmin(fmax(v, 0), 256); };
        fx.c[0][2] = limit(n); fx.c[0][3] = op == K_MIN || op == K_MAX ? limit(w) : (float)fmax(w, -50);   /* a narrower Gaussian's weights are 0: no place between two */
        if (color) memcpy(fx.c[1], color, sizeof fx.c[1]);
        pass(o, dev->ps_kernel, fx, &in, dev->sampler(linear, address, address));
    }
    /* a Gaussian along one axis of the texels; s: the deviation in them */
    void gauss(const EffectResult &o, const EffectResult &in, bool x, double s, UINT address, const float *color = nullptr)
    {
        /* more than 48 samples on each side only when the DPI values differ a lot: then further apart */
        double step = fmax(1, ceil(reach(s) / 96)), t = s / step;
        kernel(o, in, color ? K_GAUSS_SHADOW : K_GAUSS, x ? step / in.kx : 0, x ? 0 : step / in.ky, reach(t), -0.5 / (t * t), true, address, color);
    }
    /* A Gaussian in two directions; color: of a shadow. A wide one is drawn at a fraction of the size, so that the
     * cost has a limit; reducing and enlarging blur too, and the kernel is narrower by that. */
    void blur(const Node &n, const EffectResult &o, const EffectResult &in, const float *color)
    {
        Sigma s = sigma_of(h, *n.e);
        bool hard = hard_edges(*n.e);
        const Box &need = n.need, &ib = g.nodes[n.in[0]].bounds;
        UINT address = hard ? CLAMP : BORDER;
        Fx fx = {};
        if (fmax(s.x, s.y) < 0.02) {
            if (color) memcpy(fx.c[0], color, sizeof fx.c[0]);
            simple(o, fx, color ? OP_SHADOW : OP_COPY, in);
            return;
        }
        double f = blur_reduction(*n.e, s);
        while (f < 0x1p40 && f * fmin(o.kx, o.ky) < 0.999) f *= 2;
        Box part = outward(cut(grow(need, reach(s.x) + f, reach(s.y) + f), ib), f), target = outward(f > 1 ? grow(need, f, f) : need, f);
        EffectResult cur = in;
        bool own = false;
        int steps = 0;
        for (double k = 1; k < f || cur.kx * f != 1 || cur.ky * f != 1;) {
            if (++steps > 64) { hr = D2DERR_INTERNAL_ERROR; break; }   /* a size that is no number: never the right one */
            if (k < f) k = fmin(fmax(k * 8, 1 / fmin(cur.kx, cur.ky)), f);   /* never finer than the input: a huge part has a coarse one */
            EffectResult d = texture(part, 1 / k, 1 / k, o.deep);
            fx = {};
            fx.samples = (UINT32)fmin(fmax(1, ceil(k * fmax(cur.kx, cur.ky) / 2 - 1e-6)), 8);
            coords(d, cur, Hom(), fx.a, true);
            pass(d, dev->ps_fx, fx, &cur, dev->sampler(true, address, address));
            if (own) done(cur);
            cur = d;
            own = true;
            if (FAILED(hr)) break;
        }
        double more = f > 1 ? (f * f - 1) / 12 + f * f / 6 : 0;
        double sx = sqrt(fmax(s.x * s.x - more, 1e-4)) / f, sy = sqrt(fmax(s.y * s.y - more, 1e-4)) / f;
        EffectResult x = texture({ target.l, part.t, target.r, part.b }, 1 / f, 1 / f, o.deep);
        gauss(x, cur, true, sx, address);
        if (own) done(cur);
        if (f == 1) {
            gauss(o, x, false, sy, address, color);
            done(x);
            return;
        }
        EffectResult y = texture(target, 1 / f, 1 / f, o.deep);
        gauss(y, x, false, sy, address);
        done(x);
        fx = {};
        fx.op = color ? OP_SHADOW : OP_COPY;
        if (color) memcpy(fx.c[0], color, sizeof fx.c[0]);
        coords(o, y, Hom(), fx.a, true);
        pass(o, dev->ps_fx, fx, &y, dev->sampler(true, CLAMP, CLAMP));
        done(y);
    }
    /* along one line; a long one first as the average of the pixels between the samples of the second step */
    void directional_blur(const Node &n, const EffectResult &o, const EffectResult &in)
    {
        const Effect &e = *n.e;
        Sigma v = directional_sigma(h, e);
        double s = hypot(v.x, v.y);
        Fx fx = {};
        if (s < 0.02) { simple(o, fx, OP_COPY, in); return; }
        double dx = v.x / s, dy = v.y / s, f = reduction(s, e.u(2));
        UINT address = hard_edges(e) ? CLAMP : BORDER;
        if (f == 1) { kernel(o, in, K_GAUSS, dx, dy, reach(s), -0.5 / (s * s), true, address); return; }
        double len = 2 * f, count = fmin(len, 128);
        const Box &ib = g.nodes[n.in[0]].bounds;
        Box part = outward(cut(grow(n.need, reach(v.x) + 1, reach(v.y) + 1), hard_edges(e) ? ib : grow(ib, f + 1, f + 1)));
        EffectResult a = texture_for(part, o.deep);
        kernel(a, in, K_AVERAGE, dx * len / count, dy * len / count, count, 0, true, address);
        double rest = sqrt(fmax(s * s - (len * len - 1) / 12, 1e-4)) / f;
        kernel(o, a, K_GAUSS, dx * f, dy * f, reach(rest), -0.5 / (rest * rest), true, address);
        done(a);
    }
    void morphology(const Node &n, const EffectResult &o, const EffectResult &in)
    {
        const Effect &e = *n.e;
        KernelOp op = e.u(0) ? K_MAX : K_MIN;
        Kernel kx = morphology_of(e.u(1), h.sx()), ky = morphology_of(e.u(2), h.sy());
        /* shortcut: at most 256 samples, further apart above that; a kernel is so long only at more than 200 DPI */
        auto line = [&](const EffectResult &to, const EffectResult &from, Kernel k, bool x) {
            double step = ceil(k.n / 256.0);
            kernel(to, from, op, x ? step : 0, x ? 0 : step, floor(k.before / step), ceil(k.n / step), false, BORDER);
        };
        EffectResult a = texture_for(grow(n.need, 0, ky.n), o.deep);
        line(a, in, kx, true);
        line(o, a, ky, false);
        done(a);
    }
    void composite(const Node &n, const EffectResult &o)
    {
        Fx fx = {};
        simple(o, fx, OP_COPY, g.nodes[n.in[0]].res);
        UINT32 mode = n.e->u(0);
        for (size_t i = 1; i < n.in.size(); i++) {
            const Node &s = g.nodes[n.in[i]];
            IRect only = {};
            if (mode == D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY) {
                float r[4];
                to_texels(o, s.bounds, r);
                only = { (int)floorf(r[0] + 0.5f), (int)floorf(r[1] + 0.5f), (int)ceilf(r[2] - 0.5f), (int)ceilf(r[3] - 0.5f) };
            }
            coords(o, s.res, Hom(), fx.a, true);
            pass(o, dev->ps_fx, fx, &s.res, sampler(o, s.res, BORDER), nullptr, nullptr, dev->composite_blend(mode),
                 mode == D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY ? &only : nullptr);
        }
    }
    /* [r g b a 1] times the rows of fx.c; on colours that are not premultiplied */
    static void color_rows(const Effect &e, Fx &fx)
    {
        auto row = [&](int i, double r, double gr, double b, double a) { fx.c[i][0] = (float)r; fx.c[i][1] = (float)gr; fx.c[i][2] = (float)b; fx.c[i][3] = (float)a; };
        if (e.desc.kind == FX_SATURATION) {
            double s = e.f(0)[0];
            row(0, 0.213 + 0.787 * s, 0.213 - 0.213 * s, 0.213 - 0.213 * s, 0);
            row(1, 0.715 - 0.715 * s, 0.715 + 0.285 * s, 0.715 - 0.715 * s, 0);
            row(2, 0.072 - 0.072 * s, 0.072 - 0.072 * s, 0.072 + 0.928 * s, 0);
            row(3, 0, 0, 0, 1);
        } else if (e.desc.kind == FX_HUE) {
            double a = e.f(0)[0] * M_PI / 180, c = cos(a), s = sin(a);
            row(0, 0.213 + c * 0.787 - s * 0.213, 0.213 - c * 0.213 + s * 0.143, 0.213 - c * 0.213 - s * 0.787, 0);
            row(1, 0.715 - c * 0.715 - s * 0.715, 0.715 + c * 0.285 + s * 0.140, 0.715 - c * 0.715 + s * 0.715, 0);
            row(2, 0.072 - c * 0.072 + s * 0.928, 0.072 - c * 0.072 - s * 0.283, 0.072 + c * 0.928 + s * 0.072, 0);
            row(3, 0, 0, 0, 1);
        } else if (e.desc.kind == FX_GRAYSCALE) {
            row(0, 0.299, 0.299, 0.299, 0);
            row(1, 0.587, 0.587, 0.587, 0);
            row(2, 0.114, 0.114, 0.114, 0);
            row(3, 0, 0, 0, 1);
        } else {   /* the luminance becomes the alpha, the colour black */
            row(0, 0, 0, 0, 0.2125);
            row(1, 0, 0, 0, 0.7154);
            row(2, 0, 0, 0, 0.0721);
        }
    }
    static UINT32 color_space(const Effect &e, UINT32 i)
    {
        ColorContext *c = e.entries[i].color;
        if (!c) return D2D1_COLOR_SPACE_SRGB;
        return c->space;
    }
    struct CpuReadState {
        Device *dev = nullptr;
        Bitmap *src = nullptr;
        CpuStagingCache *cache = nullptr;
        void *stg = nullptr;
        UINT32 stg_w = 0, stg_h = 0;
        void *old_stg = nullptr;
        bool mapped = false;
    };
    static void cpu_read_cleanup(void *p)
    {
        auto *cs = static_cast<CpuReadState *>(p);
        if (!cs) return;
        tt::UnwindUndo again(cs, cpu_read_cleanup);
        if (cs->mapped) {
            cs->mapped = false;
            if (!tt_unwind_ending && cs->dev && cs->stg) { OwnCtxLock cl(cs->dev); d3d::unmap(cs->dev->ctx, cs->stg); }
        }
        if (cs->old_stg) {
            void *s = cs->old_stg;
            cs->old_stg = nullptr;
            if (!tt_unwind_ending) d3d::release(s);
        }
        if (cs->stg) {
            void *s = cs->stg;
            cs->stg = nullptr;
            if (!tt_unwind_ending) d3d::release(s);
        }
        if (cs->cache) {
            CpuStagingCache *c = cs->cache;
            cs->cache = nullptr;
            if (!tt_unwind_ending) c->Release();
        }
        if (cs->src) {
            Bitmap *b = cs->src;
            cs->src = nullptr;
            if (!tt_unwind_ending) b->Release();
        }
        if (cs->dev) {
            Device *d = cs->dev;
            cs->dev = nullptr;
            if (!tt_unwind_ending) d->Release();
        }
        again.end();
        delete cs;
    }
    bool cpu_read(const EffectResult &src, std::vector<float> &rgba)
    {
        if (!src.b || !src.b->tex || !src.b->w || !src.b->h) return false;
        UINT32 w = src.b->w, h0 = src.b->h, fmt = src.b->pf.format;
        size_t px = 0, nfloats = 0;
        if (!tt::checked_mul((size_t)w, (size_t)h0, &px) || !tt::checked_mul(px, (size_t)4, &nfloats) || !tt::try_vec_grow(rgba, nfloats)) return false;
        rgba.assign(nfloats, 0.f);
        auto *cs = new (std::nothrow) CpuReadState();
        if (!cs) return false;
        cs->dev = dev; dev->AddRef();
        cs->src = src.b; src.b->AddRef();
        cs->cache = get_cpu_staging_cache_locked(dev);
        HRESULT mhr = E_FAIL;
        {
            FUnlock unl(dev->factory, /*defer_drain=*/true);
            tt::UnwindUndo csu(cs, cpu_read_cleanup);
            unl.drain();
            if (cs->cache) {
                tt::SysvScopedLock cl(cs->cache->mu);
                int best = -1;
                uint64_t best_area = UINT64_MAX;
                const uint64_t need_area = (uint64_t)w * (uint64_t)h0;
                for (UINT32 i = 0; i < CpuStagingCache::kSlots; i++) {
                    auto &e = cs->cache->slots[i];
                    if (!e.stg || e.fmt != fmt) continue;
                    if (e.w == w && e.h == h0) { best = (int)i; break; }
                    if (e.w >= w && e.h >= h0) {
                        uint64_t area = (uint64_t)e.w * (uint64_t)e.h;
                        if (area <= need_area * 4ull && area < best_area) {
                            best = (int)i;
                            best_area = area;
                        }
                    }
                }
                if (best >= 0) {
                    auto &e = cs->cache->slots[best];
                    cs->stg = e.stg;
                    cs->stg_w = e.w;
                    cs->stg_h = e.h;
                    e.stg = nullptr;
                }
            }
            if (!cs->stg) {
                d3d::TEX2D_DESC td = { w, h0, 1, 1, fmt, 1, 0, d3d::USAGE_STAGING, 0, d3d::CPU_READ, 0 };
                if (SUCCEEDED(d3d::create_tex2d(cs->dev->dev, &td, nullptr, &cs->stg))) {
                    cs->stg_w = w;
                    cs->stg_h = h0;
                } else {
                    cs->stg = nullptr;
                }
            }
            if (cs->stg) {
                cs->dev->submit();
                d3d::MAPPED m = {};
                OwnCtxLock cl(cs->dev);
                if (cs->stg_w == w && cs->stg_h == h0) {
                    d3d::copy_resource(cs->dev->ctx, cs->stg, cs->src->tex);
                } else {
                    d3d::BOX box = { 0, 0, 0, w, h0, 1 };
                    d3d::copy_region(cs->dev->ctx, cs->stg, 0, 0, cs->src->tex, &box);
                }
                mhr = d3d::map(cs->dev->ctx, cs->stg, d3d::MAP_READ, &m);
                if (SUCCEEDED(mhr)) {
                    cs->mapped = true;
                    bool is_f16 = (fmt == (UINT32)FMT_RGBA16F);
                    bool is_bgra = (fmt == (UINT32)DXGI_FORMAT_B8G8R8A8_UNORM_ || fmt == (UINT32)DXGI_FORMAT_B8G8R8X8_UNORM_);
                    for (UINT32 y = 0; y < h0; y++) {
                        const BYTE *row = (const BYTE *)m.pData + (size_t)y * m.RowPitch;
                        float *dst = &rgba[(size_t)y * w * 4u];
                        for (UINT32 x = 0; x < w; x++) {
                            if (is_f16) {
                                uint16_t q[4]; memcpy(q, row + (size_t)x * 8, 8);
                                dst[x * 4 + 0] = f16_unpack(q[0]); dst[x * 4 + 1] = f16_unpack(q[1]);
                                dst[x * 4 + 2] = f16_unpack(q[2]); dst[x * 4 + 3] = f16_unpack(q[3]);
                            } else {
                                const BYTE *pxp = row + (size_t)x * 4;
                                dst[x * 4 + 0] = pxp[is_bgra ? 2 : 0] / 255.f;
                                dst[x * 4 + 1] = pxp[1] / 255.f;
                                dst[x * 4 + 2] = pxp[is_bgra ? 0 : 2] / 255.f;
                                dst[x * 4 + 3] = pxp[3] / 255.f;
                            }
                        }
                    }
                    cs->mapped = false;
                    d3d::unmap(cs->dev->ctx, cs->stg);
                }
                if (cs->cache && SUCCEEDED(mhr)) {
                    tt::SysvScopedLock cml(cs->cache->mu);
                    UINT32 put = CpuStagingCache::kSlots;
                    uint64_t oldest = UINT64_MAX;
                    UINT32 lru_idx = 0;
                    for (UINT32 i = 0; i < CpuStagingCache::kSlots; i++) {
                        if (!cs->cache->slots[i].stg) { put = i; break; }
                        if (cs->cache->slots[i].lru < oldest) { oldest = cs->cache->slots[i].lru; lru_idx = i; }
                    }
                    if (put == CpuStagingCache::kSlots) {
                        put = lru_idx;
                        cs->old_stg = cs->cache->slots[put].stg;
                    }
                    cs->cache->slots[put] = { cs->stg, cs->stg_w, cs->stg_h, fmt, ++cs->cache->tick };
                    cs->stg = nullptr;
                }
            }
            csu.end();
            cpu_read_cleanup(cs);
        }
        return SUCCEEDED(mhr);
    }
    void cpu_write(const EffectResult &o, const std::vector<float> &rgba)
    {
        if (!o.b || !o.b->tex || !o.b->w || !o.b->h) return;
        UINT32 w = o.b->w, h0 = o.b->h;
        bool is_f16 = (o.b->pf.format == (UINT32)FMT_RGBA16F);
        bool is_bgra = (o.b->pf.format == (UINT32)DXGI_FORMAT_B8G8R8A8_UNORM_ || o.b->pf.format == (UINT32)DXGI_FORMAT_B8G8R8X8_UNORM_);
        uint64_t pitch64 = (uint64_t)w * (is_f16 ? 8u : 4u);
        size_t total = 0;
        if (pitch64 > UINT32_MAX || !tt::checked_mul((size_t)pitch64, (size_t)h0, &total)) { hr = E_OUTOFMEMORY; return; }
        UINT32 pitch = (UINT32)pitch64;
        std::vector<BYTE> &out_bytes = rs.scratch_b[0];
        if (!tt::try_vec_grow(out_bytes, total)) { hr = E_OUTOFMEMORY; return; }
        out_bytes.resize(total);
        for (UINT32 y = 0; y < h0; y++) {
            BYTE *row = out_bytes.data() + (size_t)y * pitch;
            const float *src = &rgba[(size_t)y * w * 4u];
            for (UINT32 x = 0; x < w; x++) {
                if (is_f16) {
                    uint16_t q[4] = { f32_pack_f16(src[x * 4 + 0]), f32_pack_f16(src[x * 4 + 1]), f32_pack_f16(src[x * 4 + 2]), f32_pack_f16(src[x * 4 + 3]) };
                    memcpy(row + (size_t)x * 8, q, 8);
                } else {
                    auto u8 = [](float v) -> BYTE { return (BYTE)std::clamp((int)lrintf(v * 255.f), 0, 255); };
                    BYTE *pxp = row + (size_t)x * 4;
                    pxp[is_bgra ? 2 : 0] = u8(src[x * 4 + 0]);
                    pxp[1] = u8(src[x * 4 + 1]);
                    pxp[is_bgra ? 0 : 2] = u8(src[x * 4 + 2]);
                    pxp[3] = u8(src[x * 4 + 3]);
                }
            }
        }
        Device *d = dev;
        Bitmap *dst_b = o.b;
        d->AddRef();
        dst_b->AddRef();
        {
            FUnlock unl(d->factory, /*defer_drain=*/true);
            tt::UnwindUndo dev_u(static_cast<ID2D1Device7 *>(d), [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
            tt::UnwindUndo dst_u(static_cast<ID2D1Bitmap1 *>(dst_b), [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Bitmap1 *>(p)->Release(); });
            unl.drain();
            d->submit();
            { OwnCtxLock cl(d); d3d::update(d->ctx, dst_b->tex, nullptr, out_bytes.data(), pitch); }
            dst_u.end();
            dst_b->Release();
            dev_u.end();
            d->Release();
        }
    }
    static void sample_buf(const std::vector<float> &buf, const EffectResult &src, double px, double py, float out[4])
    {
        if (buf.empty() || !src.b) { out[0] = out[1] = out[2] = out[3] = 0.f; return; }
        int ix = (int)floor((px - src.x) * src.kx), iy = (int)floor((py - src.y) * src.ky);
        if (ix < 0 || iy < 0 || ix >= (int)src.b->w || iy >= (int)src.b->h) { out[0] = out[1] = out[2] = out[3] = 0.f; return; }
        memcpy(out, &buf[((size_t)iy * src.b->w + (size_t)ix) * 4u], 16);
    }
    void draw_ext(int ext, Node &n, EffectResult &o, const EffectResult &a, const EffectResult *b)
    {
        const Effect &e = *n.e;
        Fx fx = {};
        if (ext == FX_EXT_CROSS_FADE) {
            float w = std::clamp(e.f(0)[0], 0.f, 1.f);
            fx.c[0][0] = 0; fx.c[0][1] = 1.f - w; fx.c[0][2] = w; fx.c[0][3] = 0;
            simple(o, fx, OP_ARITHMETIC, a, b);
            return;
        }
        if (ext == FX_EXT_SEPIA) {
            float t = std::clamp(e.f(0)[0], 0.f, 1.f), it = 1.f - t;
            fx.c[0][0] = it + t * 0.393f; fx.c[0][1] = t * 0.349f; fx.c[0][2] = t * 0.272f;
            fx.c[1][0] = t * 0.769f; fx.c[1][1] = it + t * 0.686f; fx.c[1][2] = t * 0.534f;
            fx.c[2][0] = t * 0.189f; fx.c[2][1] = t * 0.168f; fx.c[2][2] = it + t * 0.131f;
            fx.c[3][3] = 1.f;
            if (e.u(1) == 2) fx.flags |= F_STRAIGHT;
            fx.flags |= F_CLAMP;
            simple(o, fx, OP_MATRIX, a);
            return;
        }
        if (ext == FX_EXT_EXPOSURE) {
            float s = powf(2.0f, e.f(0)[0]);
            fx.c[0][0] = s; fx.c[1][1] = s; fx.c[2][2] = s; fx.c[3][3] = 1.f;
            if (!h.linear) fx.flags |= F_CLAMP;
            simple(o, fx, OP_MATRIX, a);
            return;
        }
        if (ext == FX_EXT_WHITE_LEVEL) {
            float iw = e.f(0)[0], ow = e.f(1)[0];
            float s = (ow > 1e-6f) ? (iw / ow) : 1.f;
            fx.c[0][0] = s; fx.c[1][1] = s; fx.c[2][2] = s; fx.c[3][3] = 1.f;
            simple(o, fx, OP_MATRIX, a);
            return;
        }
        if (ext == FX_EXT_TEMPERATURE_TINT) {
            float temp = e.f(0)[0], tint = e.f(1)[0];
            fx.c[0][0] = 1.f + temp * 0.25f + tint * 0.1f;
            fx.c[1][1] = 1.f - tint * 0.2f;
            fx.c[2][2] = 1.f - temp * 0.25f + tint * 0.1f;
            fx.c[3][3] = 1.f;
            fx.flags |= F_CLAMP;
            simple(o, fx, OP_MATRIX, a);
            return;
        }
        if (ext == FX_EXT_DPI_COMPENSATION) {
            const float *idpi = e.f(2);
            double sx = idpi[0] > 0 ? h.dpix / idpi[0] : 1.0, sy = idpi[1] > 0 ? h.dpiy / idpi[1] : 1.0;
            Hom inv = { 1 / sx, 0, 0, 0, 1 / sy, 0, 0, 0, 1 };
            coords(o, a, inv, fx.a, true);
            pass(o, dev->ps_fx, fx, &a, sampler(o, a, BORDER));
            return;
        }
        if (ext == FX_EXT_BITMAP_SOURCE) {
            Bitmap *tmp = ext_bitmap_source_pin(e);
            if (tmp) {
                rs.ext_tmp = tmp;
                if (tmp->w && tmp->h) {
                    EffectResult src_res = { tmp, false, 0, 0, 1.0 / fmax(fabs((double)e.f(1)[0]) * h.sx(), 1e-6), 1.0 / fmax(fabs((double)e.f(1)[1]) * h.sy(), 1e-6) };
                    coords(o, src_res, Hom(), fx.a, true);
                    pass(o, dev->ps_fx, fx, &src_res, dev->sampler(e.u(2) != 0, 0, 0));
                    rs.ext_tmp = nullptr;
                    pin_release(static_cast<ID2D1Bitmap1 *>(tmp));
                    return;
                }
                rs.ext_tmp = nullptr;
                pin_release(static_cast<ID2D1Bitmap1 *>(tmp));
            }
        }
        UINT32 ow = o.b->w, oh = o.b->h;
        size_t out_n = 0;
        if (!tt::checked_mul((size_t)ow, (size_t)oh, &out_n) || !tt::checked_mul(out_n, (size_t)4, &out_n)) { hr = E_OUTOFMEMORY; return; }
        std::vector<float> &out_buf = rs.scratch_f[0];
        if (!tt::try_vec_grow(out_buf, out_n)) { hr = E_OUTOFMEMORY; return; }
        out_buf.assign(out_n, 0.f);
        if (ext == FX_EXT_BITMAP_SOURCE) {
            cpu_write(o, out_buf);
            return;
        }
        if (ext == FX_EXT_TURBULENCE) {
            const float *bf = e.f(2);
            UINT32 oct = std::clamp(e.u(3), 1u, 15u);
            int32_t seed = 0; memcpy(&seed, e.entries[4].b, 4);
            bool turb = e.u(5) != 0;
            for (UINT32 y = 0; y < oh; y++) {
                double py = o.y + (y + 0.5) / o.ky;
                for (UINT32 x = 0; x < ow; x++) {
                    double px = o.x + (x + 0.5) / o.kx;
                    float *d = &out_buf[((size_t)y * ow + x) * 4u];
                    for (int ch = 0; ch < 4; ch++) {
                        float sum = 0.f, amp = 1.f, fx0 = bf[0], fy0 = bf[1];
                        for (UINT32 k = 0; k < oct; k++) {
                            float v = vnoise((float)(px * fx0), (float)(py * fy0), seed + ch * 1013 + (int)k * 97);
                            sum += (turb ? fabsf(v) : (v * 0.5f + 0.5f)) * amp;
                            fx0 *= 2.f; fy0 *= 2.f; amp *= 0.5f;
                        }
                        d[ch] = std::clamp(sum, 0.f, 1.f);
                    }
                    d[0] *= d[3]; d[1] *= d[3]; d[2] *= d[3];
                }
            }
            cpu_write(o, out_buf);
            return;
        }
        std::vector<float> &in0 = rs.scratch_f[1], &in1 = rs.scratch_f[2];
        in0.clear(); in1.clear();
        cpu_read(a, in0);
        if (b && b->b) cpu_read(*b, in1);
        auto unpre = [](float v[4]) { if (v[3] > 1e-6f) { v[0] /= v[3]; v[1] /= v[3]; v[2] /= v[3]; } else v[0] = v[1] = v[2] = 0; };
        auto pre = [](float v[4]) { v[0] *= v[3]; v[1] *= v[3]; v[2] *= v[3]; };
        auto for_each_px = [&](auto &&fn) {
            for (UINT32 y = 0; y < oh; y++) {
                double py = o.y + (y + 0.5) / o.ky;
                float *row = &out_buf[(size_t)y * ow * 4u];
                for (UINT32 x = 0; x < ow; x++) {
                    double px = o.x + (x + 0.5) / o.kx;
                    float p[4];
                    sample_buf(in0, a, px, py, p);
                    fn(px, py, p, row + (size_t)x * 4u);
                }
            }
        };
        switch (ext) {
        case FX_EXT_TABLE_TRANSFER:
        case FX_EXT_DISCRETE_TRANSFER: {
            const bool disc = (ext == FX_EXT_DISCRETE_TRANSFER);
            const bool cl = e.u(8) != 0;
            bool skip[4];
            const float *tv[4];
            size_t nt[4];
            for (int ch = 0; ch < 4; ch++) {
                skip[ch] = e.u((UINT32)ch * 2 + 1) != 0;
                const std::string &tb = e.entries[ch * 2].str;
                nt[ch] = tb.size() / 4;
                tv[ch] = reinterpret_cast<const float *>(tb.data());
                if (!nt[ch]) skip[ch] = true;
            }
            for_each_px([&](double, double, float p[4], float *dst) {
                unpre(p);
                for (int ch = 0; ch < 4; ch++) {
                    if (skip[ch]) continue;
                    size_t n = nt[ch];
                    const float *tvals = tv[ch];
                    float v = std::clamp(p[ch], 0.f, 1.f);
                    if (disc) {
                        size_t idx = std::min((size_t)(v * (float)n), n - 1);
                        p[ch] = tvals[idx];
                    } else if (n == 1) {
                        p[ch] = tvals[0];
                    } else {
                        float f = v * (float)(n - 1);
                        size_t i0 = std::min((size_t)f, n - 1), i1 = std::min(i0 + 1, n - 1);
                        float t = f - (float)i0;
                        p[ch] = tvals[i0] * (1.f - t) + tvals[i1] * t;
                    }
                }
                if (cl) for (int ch = 0; ch < 4; ch++) p[ch] = std::clamp(p[ch], 0.f, 1.f);
                pre(p);
                memcpy(dst, p, 16);
            });
            break;
        }
        case FX_EXT_LUT3D: {
            tt::IUnknown *lut_pin = nullptr;
            if (e.entries[0].color)
                lut3d_check_and_addref(reinterpret_cast<tt::IUnknown *>(e.entries[0].color), dev->factory, &lut_pin);
            const bool straight = (e.u(1) == 2);
            for_each_px([&](double, double, float p[4], float *dst) {
                if (!straight) unpre(p);
                float out3[3] = { p[0], p[1], p[2] };
                if (lut_pin) lut3d_sample_pinned(lut_pin, p[0], p[1], p[2], out3);
                p[0] = out3[0]; p[1] = out3[1]; p[2] = out3[2];
                if (!straight) pre(p);
                memcpy(dst, p, 16);
            });
            if (lut_pin) lut_pin->Release();
            break;
        }
        case FX_EXT_CHROMA_KEY: {
            const float *kc = e.f(0);
            const float kr = kc[0], kg = kc[1], kb = kc[2];
            const float tol = e.f(1)[0];
            const bool inv = e.u(2) != 0, feather = e.u(3) != 0;
            const float tol2 = tol >= 0.f ? tol * tol : -1.f;
            const float fhi = tol * 1.5f;
            const float fhi2 = fhi >= 0.f ? fhi * fhi : -1.f;
            const float span = fmaxf(tol * 0.5f, 1e-5f);
            for_each_px([&](double, double, float p[4], float *dst) {
                unpre(p);
                float dr = p[0] - kr, dg = p[1] - kg, db = p[2] - kb;
                float d2 = dr * dr + dg * dg + db * db;
                float mask;
                if (d2 <= tol2) mask = 0.f;
                else if (feather && d2 < fhi2) mask = (sqrtf(d2) - tol) / span;
                else mask = 1.f;
                if (inv) mask = 1.f - mask;
                p[3] *= mask;
                pre(p);
                memcpy(dst, p, 16);
            });
            break;
        }
        case FX_EXT_CONTRAST: {
            const float k = 1.f + e.f(0)[0];
            const bool cl = e.u(1) != 0;
            for_each_px([&](double, double, float p[4], float *dst) {
                unpre(p);
                for (int ch = 0; ch < 3; ch++) {
                    float v = cl ? std::clamp(p[ch], 0.f, 1.f) : p[ch];
                    p[ch] = std::clamp((v - 0.5f) * k + 0.5f, 0.f, 1.f);
                }
                pre(p);
                memcpy(dst, p, 16);
            });
            break;
        }
        case FX_EXT_POSTERIZE: {
            const float sc[3] = {
                (float)(std::clamp(e.u(0), 2u, 16u) - 1u),
                (float)(std::clamp(e.u(1), 2u, 16u) - 1u),
                (float)(std::clamp(e.u(2), 2u, 16u) - 1u)
            };
            for_each_px([&](double, double, float p[4], float *dst) {
                unpre(p);
                for (int ch = 0; ch < 3; ch++)
                    p[ch] = floorf(std::clamp(p[ch], 0.f, 1.f) * sc[ch] + 0.5f) / sc[ch];
                pre(p);
                memcpy(dst, p, 16);
            });
            break;
        }
        case FX_EXT_HDR_TONE_MAP: {
            const float imax = fmaxf(e.f(0)[0], 1.f), omax = fmaxf(e.f(1)[0], 1.f);
            const float ratio = omax / imax;
            for_each_px([&](double, double, float p[4], float *dst) {
                unpre(p);
                for (int ch = 0; ch < 3; ch++) {
                    float v = fmaxf(p[ch], 0.f);
                    p[ch] = (v * (1.f + v * ratio)) / (1.f + v);
                }
                pre(p);
                memcpy(dst, p, 16);
            });
            break;
        }
        case FX_EXT_VIGNETTE: {
            const float *vc = e.f(0);
            const float trans = fmaxf(e.f(1)[0], 1e-4f), cut = 1.f - e.f(2)[0];
            const float vr[4] = { vc[0] * vc[3], vc[1] * vc[3], vc[2] * vc[3], vc[3] };
            const float x_step = ow > 1 ? 2.f / (float)(ow - 1) : 0.f;
            const float y_step = oh > 1 ? 2.f / (float)(oh - 1) : 0.f;
            for (UINT32 y = 0; y < oh; y++) {
                const double py = o.y + (y + 0.5) / o.ky;
                const float ny = oh > 1 ? ((float)y * y_step - 1.f) : 0.f;
                const float ny2 = ny * ny;
                float *row = &out_buf[(size_t)y * ow * 4u];
                for (UINT32 x = 0; x < ow; x++) {
                    const double px = o.x + (x + 0.5) / o.kx;
                    float p[4];
                    sample_buf(in0, a, px, py, p);
                    const float nx = ow > 1 ? ((float)x * x_step - 1.f) : 0.f;
                    const float r = sqrtf(nx * nx + ny2);
                    const float f = std::clamp((r - cut) / trans, 0.f, 1.f);
                    float *dst = row + (size_t)x * 4u;
                    for (int ch = 0; ch < 4; ch++) dst[ch] = p[ch] * (1.f - f) + vr[ch] * f;
                }
            }
            break;
        }
        case FX_EXT_DISPLACEMENT_MAP: {
            const float sc = e.f(0)[0];
            const UINT32 xc = std::min(e.u(1), 3u), yc = std::min(e.u(2), 3u);
            for (UINT32 y = 0; y < oh; y++) {
                const double py = o.y + (y + 0.5) / o.ky;
                float *row = &out_buf[(size_t)y * ow * 4u];
                for (UINT32 x = 0; x < ow; x++) {
                    const double px = o.x + (x + 0.5) / o.kx;
                    float dpx[4], sp[4];
                    sample_buf(in1, *b, px, py, dpx);
                    sample_buf(in0, a, px + (dpx[xc] - 0.5f) * sc, py + (dpx[yc] - 0.5f) * sc, sp);
                    memcpy(row + (size_t)x * 4u, sp, 16);
                }
            }
            break;
        }
        case FX_EXT_CONVOLVE_MATRIX: {
            const UINT32 kw = std::max(e.u(2), 1u), kh = std::max(e.u(3), 1u);
            const std::string &km = e.entries[4].str;
            const float *kv = reinterpret_cast<const float *>(km.data());
            const size_t kn = km.size() / 4;
            const float div = fabsf(e.f(5)[0]) > 1e-6f ? e.f(5)[0] : 1.f, bias = e.f(6)[0];
            const float inv_div = 1.f / div;
            const bool keep_a = e.u(8) != 0, cl = e.u(10) != 0;
            const int cx = (int)(kw / 2), cy = (int)(kh / 2);
            const bool aligned_int = !in0.empty() && a.b && a.kx == o.kx && a.ky == o.ky &&
                                     a.kx == floor(a.kx) && a.ky == floor(a.ky) &&
                                     a.kx >= 1.0 && a.kx <= 64.0 && a.ky >= 1.0 && a.ky <= 64.0 &&
                                     fabs((o.x - a.x) * a.kx) < 1e8 && fabs((o.y - a.y) * a.ky) < 1e8;
            if (aligned_int) {
                const int bx = (int)floor((o.x - a.x) * a.kx + 0.5);
                const int by = (int)floor((o.y - a.y) * a.ky + 0.5);
                const int sx_step = (int)a.kx, sy_step = (int)a.ky;
                const int aw = (int)a.b->w, ah = (int)a.b->h;
                const float *in0p = in0.data();
                for (UINT32 y = 0; y < oh; y++) {
                    const int iy0 = by + (int)y;
                    float *row = &out_buf[(size_t)y * ow * 4u];
                    for (UINT32 x = 0; x < ow; x++) {
                        const int ix0 = bx + (int)x;
                        float acc[4] = {};
                        for (UINT32 ky = 0; ky < kh; ky++) {
                            size_t row_off = 0;
                            if (!tt::checked_mul((size_t)ky, (size_t)kw, &row_off) || row_off >= kn) break;
                            int iy = iy0 + ((int)ky - cy) * sy_step;
                            if ((unsigned)iy >= (unsigned)ah) continue;
                            const float *srow = in0p + (size_t)iy * (size_t)aw * 4u;
                            for (UINT32 kx = 0; kx < kw; kx++) {
                                size_t ki = row_off + kx;
                                if (ki >= kn) break;
                                float w0 = kv[ki];
                                if (w0 == 0.f) continue;
                                int ix = ix0 + ((int)kx - cx) * sx_step;
                                if ((unsigned)ix >= (unsigned)aw) continue;
                                const float *sp = srow + (size_t)ix * 4u;
                                acc[0] += sp[0] * w0; acc[1] += sp[1] * w0;
                                acc[2] += sp[2] * w0; acc[3] += sp[3] * w0;
                            }
                        }
                        float *dst = row + (size_t)x * 4u;
                        for (int ch = 0; ch < 4; ch++) dst[ch] = acc[ch] * inv_div + bias;
                        if (keep_a)
                            dst[3] = ((unsigned)ix0 < (unsigned)aw && (unsigned)iy0 < (unsigned)ah)
                                   ? in0p[((size_t)iy0 * (size_t)aw + (size_t)ix0) * 4u + 3u] : 0.f;
                        if (cl) for (int ch = 0; ch < 4; ch++) dst[ch] = std::clamp(dst[ch], 0.f, 1.f);
                    }
                }
            } else {
                for (UINT32 y = 0; y < oh; y++) {
                    const double py = o.y + (y + 0.5) / o.ky;
                    float *row = &out_buf[(size_t)y * ow * 4u];
                    for (UINT32 x = 0; x < ow; x++) {
                        const double px = o.x + (x + 0.5) / o.kx;
                        float acc[4] = {};
                        for (UINT32 ky = 0; ky < kh; ky++) {
                            size_t row_off = 0;
                            if (!tt::checked_mul((size_t)ky, (size_t)kw, &row_off) || row_off >= kn) break;
                            for (UINT32 kx = 0; kx < kw; kx++) {
                                size_t ki = row_off + kx;
                                if (ki >= kn) break;
                                float w0 = kv[ki];
                                if (w0 == 0.f) continue;
                                float sp[4];
                                sample_buf(in0, a, px + ((int)kx - cx), py + ((int)ky - cy), sp);
                                for (int ch = 0; ch < 4; ch++) acc[ch] += sp[ch] * w0;
                            }
                        }
                        float *dst = row + (size_t)x * 4u;
                        for (int ch = 0; ch < 4; ch++) dst[ch] = acc[ch] * inv_div + bias;
                        if (keep_a) {
                            float p[4];
                            sample_buf(in0, a, px, py, p);
                            dst[3] = p[3];
                        }
                        if (cl) for (int ch = 0; ch < 4; ch++) dst[ch] = std::clamp(dst[ch], 0.f, 1.f);
                    }
                }
            }
            break;
        }
        case FX_EXT_SHARPEN: {
            const float sh = e.f(0)[0], th = e.f(1)[0];
            const bool aligned_int = !in0.empty() && a.b && a.kx == o.kx && a.ky == o.ky &&
                                     a.kx == floor(a.kx) && a.ky == floor(a.ky) &&
                                     a.kx >= 1.0 && a.kx <= 64.0 && a.ky >= 1.0 && a.ky <= 64.0 &&
                                     fabs((o.x - a.x) * a.kx) < 1e8 && fabs((o.y - a.y) * a.ky) < 1e8;
            if (aligned_int) {
                static constexpr float z4[4] = {};
                const int bx = (int)floor((o.x - a.x) * a.kx + 0.5);
                const int by = (int)floor((o.y - a.y) * a.ky + 0.5);
                const int sx_step = (int)a.kx, sy_step = (int)a.ky;
                const int aw = (int)a.b->w, ah = (int)a.b->h;
                const float *in0p = in0.data();
                auto at = [&](int ix, int iy) -> const float * {
                    return ((unsigned)ix < (unsigned)aw && (unsigned)iy < (unsigned)ah)
                         ? (in0p + ((size_t)iy * (size_t)aw + (size_t)ix) * 4u) : z4;
                };
                for (UINT32 y = 0; y < oh; y++) {
                    const int iy = by + (int)y;
                    float *row = &out_buf[(size_t)y * ow * 4u];
                    for (UINT32 x = 0; x < ow; x++) {
                        const int ix = bx + (int)x;
                        const float *p = at(ix, iy);
                        const float *n0 = at(ix - sx_step, iy), *n1 = at(ix + sx_step, iy);
                        const float *n2 = at(ix, iy - sy_step), *n3 = at(ix, iy + sy_step);
                        float *dst = row + (size_t)x * 4u;
                        for (int ch = 0; ch < 3; ch++) {
                            float diff = p[ch] - 0.25f * (n0[ch] + n1[ch] + n2[ch] + n3[ch]);
                            dst[ch] = std::clamp(p[ch] + (fabsf(diff) > th ? diff * sh : 0.f), 0.f, 1.f);
                        }
                        dst[3] = p[3];
                    }
                }
            } else {
                for_each_px([&](double px, double py, float p[4], float *dst) {
                    float n0[4], n1[4], n2[4], n3[4];
                    sample_buf(in0, a, px - 1, py, n0); sample_buf(in0, a, px + 1, py, n1);
                    sample_buf(in0, a, px, py - 1, n2); sample_buf(in0, a, px, py + 1, n3);
                    for (int ch = 0; ch < 3; ch++) {
                        float diff = p[ch] - 0.25f * (n0[ch] + n1[ch] + n2[ch] + n3[ch]);
                        dst[ch] = std::clamp(p[ch] + (fabsf(diff) > th ? diff * sh : 0.f), 0.f, 1.f);
                    }
                    dst[3] = p[3];
                });
            }
            break;
        }
        case FX_EXT_EDGE_DETECTION: {
            const float s = e.f(0)[0], k = e.u(2) ? 1.f : 2.f;
            const bool keep_a = e.u(3) != 0;
            const bool aligned_int = !in0.empty() && a.b && a.kx == o.kx && a.ky == o.ky &&
                                     a.kx == floor(a.kx) && a.ky == floor(a.ky) &&
                                     a.kx >= 1.0 && a.kx <= 64.0 && a.ky >= 1.0 && a.ky <= 64.0 &&
                                     fabs((o.x - a.x) * a.kx) < 1e8 && fabs((o.y - a.y) * a.ky) < 1e8;
            if (aligned_int) {
                const int bx = (int)floor((o.x - a.x) * a.kx + 0.5);
                const int by = (int)floor((o.y - a.y) * a.ky + 0.5);
                const int sx_step = (int)a.kx, sy_step = (int)a.ky;
                const int aw = (int)a.b->w, ah = (int)a.b->h;
                const float *in0p = in0.data();
                auto lum_i = [&](int ix, int iy) -> float {
                    if ((unsigned)ix >= (unsigned)aw || (unsigned)iy >= (unsigned)ah) return 0.f;
                    const float *sp = in0p + ((size_t)iy * (size_t)aw + (size_t)ix) * 4u;
                    return 0.299f * sp[0] + 0.587f * sp[1] + 0.114f * sp[2];
                };
                for (UINT32 y = 0; y < oh; y++) {
                    const int iy = by + (int)y;
                    float *row = &out_buf[(size_t)y * ow * 4u];
                    for (UINT32 x = 0; x < ow; x++) {
                        const int ix = bx + (int)x;
                        float lum3[9];
                        for (int dy = -1; dy <= 1; dy++)
                            for (int dx = -1; dx <= 1; dx++)
                                lum3[(dy + 1) * 3 + (dx + 1)] = lum_i(ix + dx * sx_step, iy + dy * sy_step);
                        float gx = (lum3[2] + k * lum3[5] + lum3[8]) - (lum3[0] + k * lum3[3] + lum3[6]);
                        float gy = (lum3[6] + k * lum3[7] + lum3[8]) - (lum3[0] + k * lum3[1] + lum3[2]);
                        float mag = std::clamp(sqrtf(gx * gx + gy * gy) * s, 0.f, 1.f);
                        float *dst = row + (size_t)x * 4u;
                        float pa = keep_a && (unsigned)ix < (unsigned)aw && (unsigned)iy < (unsigned)ah
                                 ? in0p[((size_t)iy * (size_t)aw + (size_t)ix) * 4u + 3u] : 0.f;
                        dst[0] = dst[1] = dst[2] = mag; dst[3] = keep_a ? pa : 1.f;
                    }
                }
            } else {
                for_each_px([&](double px, double py, float p[4], float *dst) {
                    float lum3[9];
                    for (int dy = -1; dy <= 1; dy++)
                        for (int dx = -1; dx <= 1; dx++) {
                            float sp[4];
                            sample_buf(in0, a, px + dx, py + dy, sp);
                            lum3[(dy + 1) * 3 + (dx + 1)] = 0.299f * sp[0] + 0.587f * sp[1] + 0.114f * sp[2];
                        }
                    float gx = (lum3[2] + k * lum3[5] + lum3[8]) - (lum3[0] + k * lum3[3] + lum3[6]);
                    float gy = (lum3[6] + k * lum3[7] + lum3[8]) - (lum3[0] + k * lum3[1] + lum3[2]);
                    float mag = std::clamp(sqrtf(gx * gx + gy * gy) * s, 0.f, 1.f);
                    dst[0] = dst[1] = dst[2] = mag; dst[3] = keep_a ? p[3] : 1.f;
                });
            }
            break;
        }
        case FX_EXT_EMBOSS: {
            const float ht = e.f(0)[0], rad = e.f(1)[0] * 3.14159265f / 180.f;
            const float ca = cosf(rad), sa = sinf(rad);
            const bool aligned_int = !in0.empty() && a.b && a.kx == o.kx && a.ky == o.ky &&
                                     a.kx == floor(a.kx) && a.ky == floor(a.ky) &&
                                     a.kx >= 1.0 && a.kx <= 64.0 && a.ky >= 1.0 && a.ky <= 64.0 &&
                                     fabs((o.x - a.x) * a.kx) < 1e8 && fabs((o.y - a.y) * a.ky) < 1e8;
            if (aligned_int) {
                const int bx = (int)floor((o.x - a.x) * a.kx + 0.5);
                const int by = (int)floor((o.y - a.y) * a.ky + 0.5);
                const int sx_step = (int)a.kx, sy_step = (int)a.ky;
                const int aw = (int)a.b->w, ah = (int)a.b->h;
                const float *in0p = in0.data();
                auto lum_i = [&](int ix, int iy) -> float {
                    if ((unsigned)ix >= (unsigned)aw || (unsigned)iy >= (unsigned)ah) return 0.f;
                    const float *sp = in0p + ((size_t)iy * (size_t)aw + (size_t)ix) * 4u;
                    return 0.299f * sp[0] + 0.587f * sp[1] + 0.114f * sp[2];
                };
                for (UINT32 y = 0; y < oh; y++) {
                    const int iy = by + (int)y;
                    float *row = &out_buf[(size_t)y * ow * 4u];
                    for (UINT32 x = 0; x < ow; x++) {
                        const int ix = bx + (int)x;
                        float gx = lum_i(ix + sx_step, iy) - lum_i(ix - sx_step, iy);
                        float gy = lum_i(ix, iy + sy_step) - lum_i(ix, iy - sy_step);
                        float val = std::clamp(0.5f + (gx * ca + gy * sa) * ht, 0.f, 1.f);
                        float pa = ((unsigned)ix < (unsigned)aw && (unsigned)iy < (unsigned)ah)
                                 ? in0p[((size_t)iy * (size_t)aw + (size_t)ix) * 4u + 3u] : 0.f;
                        float *dst = row + (size_t)x * 4u;
                        dst[0] = dst[1] = dst[2] = val * pa; dst[3] = pa;
                    }
                }
            } else {
                auto lum_at = [&](double sx, double sy) {
                    float sp[4];
                    sample_buf(in0, a, sx, sy, sp);
                    return 0.299f * sp[0] + 0.587f * sp[1] + 0.114f * sp[2];
                };
                for_each_px([&](double px, double py, float p[4], float *dst) {
                    float gx = lum_at(px + 1, py) - lum_at(px - 1, py);
                    float gy = lum_at(px, py + 1) - lum_at(px, py - 1);
                    float val = std::clamp(0.5f + (gx * ca + gy * sa) * ht, 0.f, 1.f);
                    dst[0] = dst[1] = dst[2] = val * p[3]; dst[3] = p[3];
                });
            }
            break;
        }
        default:
            for_each_px([&](double, double, float p[4], float *dst) { memcpy(dst, p, 16); });
            break;
        }
        cpu_write(o, out_buf);
    }
    void draw(Node &n)
    {
        const Effect &e = *n.e;
        static const EffectResult none;
        const EffectResult &a = n.in.empty() ? none : g.nodes[n.in[0]].res, *b = n.in.size() > 1 ? &g.nodes[n.in[1]].res : nullptr;
        EffectResult &o = n.res;
        o = texture_for(n.need, n.deep);
        if (!o.b) return;
        Fx fx = {};
        auto premultiplied = [](const float *c, float *out) { for (int i = 0; i < 3; i++) out[i] = c[i] * c[3]; out[3] = c[3]; };
        auto clamp_if = [&](UINT32 prop) { if (e.u(prop)) fx.flags |= F_CLAMP; };
        switch (e.desc.kind) {
        case FX_AFFINE: case FX_SCALE: case FX_PERSPECTIVE: case FX_3D: transform(n, o, a); return;
        case FX_BLUR: blur(n, o, a, nullptr); return;
        case FX_SHADOW: {
            float c[4];
            premultiplied(e.f(1), c);
            blur(n, o, a, c);
            return;
        }
        case FX_DIRECTIONAL_BLUR: directional_blur(n, o, a); return;
        case FX_MORPHOLOGY: morphology(n, o, a); return;
        case FX_COMPOSITE: composite(n, o); return;
        case FX_FLOOD: premultiplied(e.f(0), fx.c[0]); fx.op = OP_FLOOD; pass(o, dev->ps_fx, fx, nullptr, nullptr); return;
        case FX_BORDER:
            coords(o, a, Hom(), fx.a, true);
            pass(o, dev->ps_fx, fx, &a, dev->sampler(!same_grid(o, a), e.u(0), e.u(1)));
            return;
        case FX_CROP: {
            Box r = rect_of(h, e);
            to_texels(o, hard_edges(e) ? outward(r) : r, fx.rect);
            simple(o, fx, OP_CROP, a);
            return;
        }
        case FX_TILE: {
            Box r = rect_of(h, e);
            /* not to_texels: its limits would change the size */
            fx.rect[0] = (float)((r.l - o.x) * o.kx); fx.rect[1] = (float)((r.t - o.y) * o.ky);
            fx.rect[2] = (float)(r.w() * o.kx); fx.rect[3] = (float)(r.h() * o.ky);
            simple(o, fx, OP_TILE, a);
            return;
        }
        case FX_OPACITY: for (float &v : fx.c[0]) v = e.f(0)[0]; simple(o, fx, OP_SCALE, a); return;
        case FX_POINT_SPECULAR: {
            int ext = ext_effect_kind(e);
            if (ext >= 30) { draw_ext(ext, n, o, a, b); return; }
            simple(o, fx, OP_COPY, a);
            return;
        }
        case FX_TINT: premultiplied(e.f(0), fx.c[0]); clamp_if(1); simple(o, fx, OP_SCALE, a); return;
        case FX_PREMULTIPLY: simple(o, fx, OP_PREMULTIPLY, a); return;
        case FX_UNPREMULTIPLY: simple(o, fx, OP_UNPREMULTIPLY, a); return;
        case FX_ALPHA_MASK: simple(o, fx, OP_MASK, a, b); return;
        case FX_BLEND:
            fx.mode = e.u(0);
            fx.c[0][0] = (float)fmod(o.x, 4096); fx.c[0][1] = (float)fmod(o.y, 4096);
            simple(o, fx, OP_BLEND, a, b);
            return;
        case FX_ARITHMETIC: memcpy(fx.c[0], e.f(0), 16); clamp_if(1); simple(o, fx, OP_ARITHMETIC, a, b); return;
        case FX_BRIGHTNESS: memcpy(fx.c[0], e.f(1), 8); memcpy(fx.c[0] + 2, e.f(0), 8); simple(o, fx, OP_BRIGHTNESS, a); return;
        case FX_COLOR_MATRIX:
            memcpy(fx.c, e.f(0), sizeof fx.c);
            if (e.u(1) == 2) fx.flags |= F_STRAIGHT;
            clamp_if(2);
            simple(o, fx, OP_MATRIX, a);
            return;
        case FX_SATURATION: case FX_HUE: case FX_LUMINANCE: case FX_GRAYSCALE:
            color_rows(e, fx);
            if (e.desc.kind == FX_GRAYSCALE) fx.flags |= F_STRAIGHT;
            if (!h.linear) fx.flags |= F_CLAMP;   /* like the 8 bits per channel Windows uses there */
            simple(o, fx, OP_MATRIX, a);
            return;
        case FX_LINEAR_TRANSFER: case FX_GAMMA_TRANSFER: {
            bool gamma = e.desc.kind == FX_GAMMA_TRANSFER;
            for (UINT32 i = 0; i < 4; i++) {
                UINT32 p = i * (gamma ? 4 : 3);
                bool off = e.u(p + (gamma ? 3 : 2)) != 0;
                fx.c[0][i] = off ? 1 : e.f(gamma ? p : p + 1)[0];
                fx.c[1][i] = off || !gamma ? 1 : e.f(p + 1)[0];
                fx.c[2][i] = off ? 0 : e.f(gamma ? p + 2 : p)[0];
            }
            clamp_if(gamma ? 16 : 12);
            simple(o, fx, OP_TRANSFER, a);
            return;
        }
        case FX_COLOR_MANAGEMENT: {
            ColorContext *sc = e.entries[0].color, *dc = e.entries[2].color;
            UINT32 from = color_space(e, 0), to = color_space(e, 2);
            if (from == D2D1_COLOR_SPACE_CUSTOM || to == D2D1_COLOR_SPACE_CUSTOM) {
                if (!tt::try_vec_grow(rs.icc_models, 2)) { hr = E_OUTOFMEMORY; return; }
                rs.icc_models.resize(2);
                IccRgbModel &sm = rs.icc_models[0], &dm = rs.icc_models[1];
                sm = (from == D2D1_COLOR_SPACE_CUSTOM && sc && sc->profile && sc->profile_size >= 128)
                    ? IccRgbModel::parse(sc->profile.get(), sc->profile_size)
                    : IccRgbModel::make_srgb(from == D2D1_COLOR_SPACE_SCRGB);
                dm = (to == D2D1_COLOR_SPACE_CUSTOM && dc && dc->profile && dc->profile_size >= 128)
                    ? IccRgbModel::parse(dc->profile.get(), dc->profile_size)
                    : IccRgbModel::make_srgb(to == D2D1_COLOR_SPACE_SCRGB);
                std::vector<float> &in0 = rs.scratch_f[1];
                in0.clear();
                if (cpu_read(a, in0)) {
                    UINT32 ow = o.b->w, oh = o.b->h;
                    size_t npix = 0, nfloats = 0;
                    if (!tt::checked_mul((size_t)ow, (size_t)oh, &npix) || !tt::checked_mul(npix, (size_t)4, &nfloats)) {
                        hr = E_OUTOFMEMORY; return;
                    }
                    std::vector<float> &out_buf = rs.scratch_f[0];
                    if (!tt::try_vec_grow(out_buf, nfloats)) { hr = E_OUTOFMEMORY; return; }
                    out_buf.assign(nfloats, 0.f);
                    bool straight = (e.u(4) == 2);
                    if (!sm.valid || !dm.valid) {
                        UINT32 srgb_sz = 0;
                        const BYTE *srgb_p = srgb_icc_v2_profile(&srgb_sz);
                        const BYTE *sp_ptr = (from == D2D1_COLOR_SPACE_CUSTOM && sc && sc->profile) ? sc->profile.get() : srgb_p;
                        UINT32 sp_sz = (from == D2D1_COLOR_SPACE_CUSTOM && sc && sc->profile) ? sc->profile_size : srgb_sz;
                        const BYTE *dp_ptr = (to == D2D1_COLOR_SPACE_CUSTOM && dc && dc->profile) ? dc->profile.get() : srgb_p;
                        UINT32 dp_sz = (to == D2D1_COLOR_SPACE_CUSTOM && dc && dc->profile) ? dc->profile_size : srgb_sz;
                        size_t nrgb = 0;
                        std::vector<BYTE> &rgb = rs.scratch_b[1];
                        std::vector<float> &alpha = rs.scratch_f[3];
                        if (sp_ptr && dp_ptr && tt::checked_mul(npix, (size_t)3, &nrgb) &&
                            tt::try_vec_grow(rgb, nrgb) && tt::try_vec_grow(alpha, npix)) {
                            rgb.resize(nrgb);
                            alpha.resize(npix);
                            for (UINT32 y = 0; y < oh; y++) {
                                double py = o.y + (y + 0.5) / o.ky;
                                for (UINT32 x = 0; x < ow; x++) {
                                    double px = o.x + (x + 0.5) / o.kx;
                                    float p[4]; sample_buf(in0, a, px, py, p);
                                    if (!straight) {
                                        if (p[3] > 1e-6f) { p[0] /= p[3]; p[1] /= p[3]; p[2] /= p[3]; }
                                        else { p[0] = p[1] = p[2] = 0.f; }
                                    }
                                    size_t idx = (size_t)y * ow + x;
                                    alpha[idx] = p[3];
                                    rgb[idx * 3 + 0] = (BYTE)std::clamp((int)lrintf(p[0] * 255.f), 0, 255);
                                    rgb[idx * 3 + 1] = (BYTE)std::clamp((int)lrintf(p[1] * 255.f), 0, 255);
                                    rgb[idx * 3 + 2] = (BYTE)std::clamp((int)lrintf(p[2] * 255.f), 0, 255);
                                }
                            }
                            if (mscms_transform_rgb(sp_ptr, sp_sz, dp_ptr, dp_sz, e.u(1), rgb, ow, oh)) {
                                for (size_t i = 0; i < npix; i++) {
                                    float a0 = alpha[i], k = straight ? 1.f : a0;
                                    out_buf[i * 4 + 0] = (rgb[i * 3 + 0] / 255.f) * k;
                                    out_buf[i * 4 + 1] = (rgb[i * 3 + 1] / 255.f) * k;
                                    out_buf[i * 4 + 2] = (rgb[i * 3 + 2] / 255.f) * k;
                                    out_buf[i * 4 + 3] = a0;
                                }
                                cpu_write(o, out_buf);
                                return;
                            }
                        }
                    }
                    if (!sm.valid) sm = IccRgbModel::make_srgb(false);
                    if (!dm.valid) dm = IccRgbModel::make_srgb(false);
                    sm.prepare_fwd_lut();
                    dm.prepare_inv_lut();
                    for (UINT32 y = 0; y < oh; y++) {
                        double py = o.y + (y + 0.5) / o.ky;
                        for (UINT32 x = 0; x < ow; x++) {
                            double px = o.x + (x + 0.5) / o.kx;
                            float p[4];
                            sample_buf(in0, a, px, py, p);
                            if (!straight && p[3] > 1e-6f) { p[0] /= p[3]; p[1] /= p[3]; p[2] /= p[3]; }
                            else if (!straight) { p[0] = p[1] = p[2] = 0.f; }
                            float xyz[3], rgb[3];
                            sm.to_xyz(p, xyz);
                            dm.from_xyz(xyz, rgb);
                            for (int ch = 0; ch < 3; ch++) p[ch] = std::clamp(rgb[ch], 0.f, 1.f);
                            if (!straight) { p[0] *= p[3]; p[1] *= p[3]; p[2] *= p[3]; }
                            memcpy(&out_buf[((size_t)y * ow + x) * 4u], p, 16);
                        }
                    }
                    cpu_write(o, out_buf);
                    return;
                }
            }
            fx.mode = to == D2D1_COLOR_SPACE_SRGB;
            if (e.u(4) == 2) fx.flags |= F_STRAIGHT;
            simple(o, fx, from == to ? OP_COPY : OP_GAMMA, a);
            return;
        }
        }
    }
    void draw_leaf(Node &n)
    {
        EffectResult &o = n.res;
        if (Bitmap *b = n.bmp) {
            if (!b->srv) { hr = D2DERR_INVALID_CALL; return; }
            double kx = h.pixels ? 1 : b->dpix / h.dpix, ky = h.pixels ? 1 : b->dpiy / h.dpiy;
            bool own = fmt_linear(b->pf.format);
            if (n.raw || b->pf.format == DXGI_FORMAT_A8_UNORM_ || own == h.linear) {
                o.b = b;   /* as it is */
                o.kx = kx; o.ky = ky;
                return;
            }
            /* the needed part, with the bitmap's own pixels */
            Box t = cut(outward({ n.need.l * kx, n.need.t * ky, n.need.r * kx, n.need.b * ky }), { 0, 0, (double)b->w, (double)b->h });
            o = texture({ t.l / kx, t.t / ky, t.r / kx, t.b / ky }, kx, ky, n.deep);
            if (o.b && n.raw) o.b->pf.format = own ? (UINT32)FMT_RGBA16F : (UINT32)DXGI_FORMAT_B8G8R8A8_UNORM_;   /* drawn without converting */
        } else o = texture_for(n.need, n.deep);
        if (o.b) hr = h.leaf(n.bmp ? (ID2D1Image *)n.bmp : n.list, o.b, o.x, o.y, o.kx, o.ky);
    }
    void drop(Node &n)
    {
        if (n.bmp && n.res.b == n.bmp) n.res.b = nullptr;   /* not ours */
        done(n.res);
    }
    void run()
    {
        for (Node &n : g.nodes) {
            if (SUCCEEDED(hr) && !n.need.empty()) {
                if (n.leaf()) draw_leaf(n);
                else draw(n);
            }
            for (int i : n.in) if (--g.nodes[i].users == 0) drop(g.nodes[i]);
        }
    }
};

/* pixels to what the context measures in, with Windows' infinity */
D2D1_RECT_F to_units(const EffectHost &h, const Box &b)
{
    auto side = [](double v, double s) { if (!(fabs(v) < LIMIT)) return copysignf(2147483648.f, (float)v); v /= s; return fabs(v) < LIMIT ? (float)v : copysignf(2147483648.f, (float)v); };
    if (b.empty()) return { 0, 0, 0, 0 };
    return { side(b.l, h.sx()), side(b.t, h.sy()), side(b.r, h.sx()), side(b.b, h.sy()) };
}
Box to_pixels(const EffectHost &h, const D2D1_RECT_F &r)
{
    auto side = [](float v, double s) { return fabsf(v) < 2147483648.f ? v * s : copysign(INFINITY, v); };
    Box b = { side(r.left, h.sx()), side(r.top, h.sy()), side(r.right, h.sx()), side(r.bottom, h.sy()) };
    return b.empty() ? NOTHING : b;
}
/* where the output changes when r of one input does */
Box changed(const EffectHost &h, const Effect &e, const Box &r)
{
    int ext = ext_effect_kind(e);
    if (ext >= 30) {
        if (ext == FX_EXT_BITMAP_SOURCE || ext == FX_EXT_TURBULENCE) return NOTHING;
        if (ext == FX_EXT_CONVOLVE_MATRIX) {
            UINT32 kw = std::max(e.u(2), 1u), kh = std::max(e.u(3), 1u);
            return grow(r, kw / 2 + 1, kh / 2 + 1);
        }
        if (ext == FX_EXT_SHARPEN || ext == FX_EXT_EDGE_DETECTION || ext == FX_EXT_EMBOSS) return grow(r, 1, 1);
        if (ext == FX_EXT_DISPLACEMENT_MAP) {
            double pad = ceil(fabs((double)e.f(0)[0]) * 0.5) + 1.0;
            return grow(r, pad, pad);
        }
        if (ext == FX_EXT_CROSS_FADE) return r;
    }
    switch (e.desc.kind) {
    case FX_BORDER: case FX_TILE: return r.empty() ? NOTHING : EVERYTHING;
    case FX_ALPHA_MASK: case FX_BLEND: case FX_ARITHMETIC: case FX_COMPOSITE: return r;
    case FX_BLUR: case FX_SHADOW: case FX_DIRECTIONAL_BLUR: {
        Sigma s = e.desc.kind == FX_DIRECTIONAL_BLUR ? directional_sigma(h, e) : sigma_of(h, e);
        return grow(r, reach(s.x), reach(s.y));   /* also with hard edges */
    }
    case FX_MORPHOLOGY: {
        Kernel x = morphology_of(e.u(1), h.sx()), y = morphology_of(e.u(2), h.sy());
        return grow(r, x.n, y.n);
    }
    case FX_FLOOD: return NOTHING;
    default: return output_bounds(h, e, { r });
    }
}
const size_t MAX_DIRTY = 64;
} // namespace

HRESULT effect_snapshot(Effect *e, Device *dev, Effect **out, int *depth)
{
    *out = nullptr;
    Graph g;
    HRESULT hr = g.build(e, dev);
    if (FAILED(hr)) return hr;
    std::vector<Effect *> copy(g.nodes.size());
    for (size_t k = 0; k < g.nodes.size(); k++) {
        Node &n = g.nodes[k];
        if (n.list) *depth = std::max(*depth, n.list->depth);
        if (!n.e) continue;
        copy[k] = new (std::nothrow) Effect(*n.e);
        if (!copy[k]) {
            for (Effect *c : copy) if (c) c->Release();
            return E_OUTOFMEMORY;
        }
        for (size_t i = 0; i < n.in.size(); i++) {
            const Node &c = g.nodes[n.in[i]];
            ID2D1Image *img = c.e ? &copy[n.in[i]]->output : c.bmp ? (ID2D1Image *)c.bmp : c.list;
            img->AddRef();
            copy[k]->inputs[i] = img;
        }
        copy[k]->frozen = true;
        copy[k]->publish();
    }
    Effect *top = copy.back();
    top->AddRef();
    for (Effect *c : copy) if (c) c->Release();   /* each is kept by its users now */
    if (!tt_probe_poke_copy(out, &top, sizeof(top))) {
        top->Release();
        return E_POINTER;
    }
    return S_OK;
}
HRESULT effect_bounds(const EffectHost &h, Effect *e, D2D1_RECT_F *out)
{
    Graph g;
    HRESULT hr = g.build(e, h.dev);
    if (SUCCEEDED(hr)) hr = g.measure(h);
    *out = SUCCEEDED(hr) ? to_units(h, g.nodes.back().bounds) : D2D1_RECT_F{ 0, 0, 0, 0 };
    return hr;
}
static void render_state_cleanup(void *p)
{
    auto *rs = static_cast<RenderState *>(p);
    if (!rs) return;
    tt::UnwindUndo again(rs, render_state_cleanup);
    if (rs->depth_inc && rs->dev) {
        rs->depth_inc = false;
        FLock l(rs->dev->factory);
        rs->dev->fx_depth--;
    }
    if (!tt_unwind_ending) {
        if (Bitmap *tmp = rs->ext_tmp) {
            rs->ext_tmp = nullptr;
            tmp->Release();
        }
        for (Node &n : rs->g.nodes) {
            Bitmap *b = n.res.b;
            n.res.b = nullptr;
            if (b && b != n.bmp) b->Release();
        }
    }
    again.end();
    delete rs;
}
HRESULT effect_render(EffectHost &h, Effect *e, const D2D1_RECT_F &region, EffectResult *out)
{
    Device *d = h.dev;
    d->AddRef();
    HRESULT ret_hr = S_OK;
    {
        FUnlock unl(d->factory, /*defer_drain=*/true);
        tt::UnwindUndo dev_u(static_cast<ID2D1Device7 *>(d), [](void *p) { if (p && !tt_unwind_ending) static_cast<ID2D1Device7 *>(p)->Release(); });
        tt::UnwindUndo rs_u(nullptr, render_state_cleanup);
        unl.drain();
        {
            FLock rl(d->factory);
            RenderState *rs = rs_acquire_locked(d);
            if (!rs) {
                ret_hr = E_OUTOFMEMORY;
            } else {
                rs->dev = d;
                rs->depth_inc = false;
                rs_u.held(rs);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                auto finish = [&](HRESULT ret) {
                    rs_u.held(nullptr);
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    rs_recycle_locked(d, rs);
                    ret_hr = ret;
                };
                Graph &g = rs->g;
                HRESULT hr = g.build(e, d);
                if (SUCCEEDED(hr)) hr = g.measure(h);
                bool done = false;
                if (FAILED(hr)) { finish(hr); done = true; }
                if (!done) {
                    for (const Node &n : g.nodes) if (h.is_target(n.bmp)) { finish(D2DERR_BITMAP_BOUND_AS_TARGET); done = true; break; }
                }
                if (!done && (!isfinite(region.left) || !isfinite(region.top) || !isfinite(region.right) || !isfinite(region.bottom))) { finish(S_OK); done = true; }
                if (!done && !(h.sx() > 0 && h.sy() > 0 && isfinite(h.sx()) && isfinite(h.sy()))) { finish(S_OK); done = true; }   /* SetDpi takes infinity */
                if (!done) {
                    g.request(h, { region.left, region.top, region.right, region.bottom });
                    if (!effect_pipeline(d)) { finish(E_FAIL); done = true; }
                }
                if (!done) {
                    if (d->fx_depth == 0) { d->fx_spent = 0; d->fx_passes = 0; }   /* the budget of the outermost draw */
                    Renderer r(h, *rs);
                    d->fx_depth++;
                    rs->depth_inc = true;
                    r.run();
                    rs->depth_inc = false;
                    d->fx_depth--;
                    Node &root = g.nodes.back();
                    if (FAILED(r.hr)) {
                        r.drop(root);
                        finish(r.hr);
                    } else {
                        for (Node &n : g.nodes) if (n.e) { n.e->dirty.clear(); n.e->dirty_all = false; }
                        *out = root.res;
                        root.res.b = nullptr;
                        finish(S_OK);
                    }
                }
            }
        }
        rs_u.end();
        dev_u.end();
        d->Release();
    }
    return ret_hr;
}
HRESULT effect_required(const EffectHost &h, Effect *e, const D2D1_RECT_F &region, const EffectInput *in, D2D1_RECT_F *out, UINT32 n)
{
    std::vector<Override> given;
    std::vector<PinRef> given_pins;
    for (UINT32 i = 0; i < n; i++) {
        auto t = effect_of(in[i].effect);
        if (!t || in[i].index >= t->inputs.size()) return E_INVALIDARG;
        given.push_back({ t.get(), in[i].index, to_pixels(h, in[i].rect), -1 });
        given_pins.emplace_back(t.detach_ref());
    }
    Graph g;
    HRESULT hr = g.build(e, h.dev, &given);
    if (SUCCEEDED(hr)) hr = g.measure(h);
    if (FAILED(hr)) return hr;
    g.request(h, to_pixels(h, region));
    for (UINT32 i = 0; i < n; i++) {
        const Override *o = nullptr;
        for (const Override &x : given) if (x.e == given[i].e && x.index == given[i].index) { o = &x; break; }
        if (o->node < 0) return E_INVALIDARG;   /* not below this effect */
        out[i] = to_units(h, g.nodes[o->node].need);
    }
    return S_OK;
}
HRESULT effect_invalidate(const EffectHost &h, Effect *e, UINT32 input, const D2D1_RECT_F &r)
{
    if (input >= e->inputs.size()) return E_INVALIDARG;
    Box b = changed(h, *e, to_pixels(h, r));
    if (b.empty() || e->dirty_all) return S_OK;
    if (e->dirty.size() >= MAX_DIRTY) {
        for (const D2D1_RECT_F &d : e->dirty) b = join(b, to_pixels(h, d));
        e->dirty.clear();
    }
    e->dirty.push_back(to_units(h, b));
    return S_OK;
}
HRESULT effect_dirty(const EffectHost &h, Effect *e, std::vector<D2D1_RECT_F> *out)
{
    Graph g;
    HRESULT hr = g.build(e, h.dev);
    if (SUCCEEDED(hr)) hr = g.measure(h);
    if (FAILED(hr)) return hr;
    std::vector<std::vector<Box>> dirty(g.nodes.size());
    for (size_t k = 0; k < g.nodes.size(); k++) {
        Node &n = g.nodes[k];
        if (!n.e) continue;
        auto add = [&](const Box &b) { Box c = cut(b, n.bounds); if (!c.empty()) dirty[k].push_back(c); };
        if (n.e->dirty_all) { add(n.bounds); continue; }
        for (const D2D1_RECT_F &r : n.e->dirty) add(to_pixels(h, r));
        for (int i : n.in) for (const Box &b : dirty[i]) add(changed(h, *n.e, b));
        if (dirty[k].size() > MAX_DIRTY) {
            Box all = NOTHING;
            for (const Box &b : dirty[k]) all = join(all, b);
            dirty[k] = { all };
        }
    }
    for (const Box &b : dirty.back()) out->push_back(to_units(h, b));
    return S_OK;
}

/* ---- the pool ---- */
enum : size_t { POOL_BYTES = 128u << 20, POOL_COUNT = 24 };
static size_t tex_bytes(UINT32 w, UINT32 h, bool deep)
{
    uint64_t px = (uint64_t)w * (uint64_t)h, bpp = deep ? 8u : 4u;
    return px > (uint64_t)SIZE_MAX / bpp ? SIZE_MAX : (size_t)(px * bpp);
}
static size_t bytes_of(const EffectPool::Tex &t) { return tex_bytes(t.b->w, t.b->h, t.deep); }
void Device::fx_charge(double fetches, size_t bytes)
{
    if (fx_work + fetches > WORK_PER_SUBMIT || fx_bytes > MAX_PENDING || bytes > MAX_PENDING - fx_bytes) {
        submit();
        this->AddRef();
        {
            FUnlock unl(factory, /*defer_drain=*/true);
            tt::UnwindUndo self_u(static_cast<ID2D1Device7 *>(this), [](void *p) { if (p) static_cast<ID2D1Device7 *>(p)->Release(); });
            unl.drain();
            {
                OwnCtxLock cl(this);
                d3d::flush(ctx);   /* a submission of its own on the GPU, not one with what comes next */
            }
            self_u.end();
            this->Release();
        }
    }
    fx_work += fetches;
    fx_bytes = bytes > SIZE_MAX - fx_bytes ? SIZE_MAX : fx_bytes + bytes;
}
Bitmap *EffectPool::take(Device *dev, UINT32 w, UINT32 h, bool deep, HRESULT *hr)
{
    for (size_t i = free.size(); i-- > 0;)
        if (free[i].b->w == w && free[i].b->h == h && free[i].deep == deep) {
            Bitmap *b = free[i].b;
            size_t bsz = bytes_of(free[i]);
            bytes = (bytes >= bsz) ? (bytes - bsz) : 0;
            free.erase(free.begin() + i);
            return b;
        }
    Bitmap *b = nullptr;
    D2D1_PIXEL_FORMAT pf = { deep ? (UINT32)FMT_RGBA16F : (UINT32)DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
    dev->fx_charge(0, tex_bytes(w, h, deep));   /* textures the pool gives up stay alive until a submit */
    *hr = bitmap_create(dev, { w, h }, nullptr, 0, pf, 96, 96, D2D1_BITMAP_OPTIONS_TARGET, &b);
    return SUCCEEDED(*hr) ? b : nullptr;
}
void EffectPool::give(Bitmap *b, bool deep)
{
    free.push_back({ b, deep, frame });   /* recorded commands keep what they use: it can be used again at once */
    size_t bsz = bytes_of(free.back());
    bytes = (bsz > SIZE_MAX - bytes) ? SIZE_MAX : bytes + bsz;
    trim(POOL_BYTES, POOL_COUNT);
}
void EffectPool::trim(size_t budget, size_t count)
{
    size_t n = 0;
    while (n < free.size() && (bytes > budget || free.size() - n > count)) {
        size_t bsz = bytes_of(free[n]);
        bytes = (bytes >= bsz) ? (bytes - bsz) : 0;
        free[n++].b->Release();
    }
    free.erase(free.begin(), free.begin() + n);
    if (free.empty()) bytes = 0;
}
void EffectPool::end_frame()
{
    frame++;
    while (!free.empty() && frame - free.front().frame > 2) trim(bytes, free.size() - 1);
}
} // namespace d2d
