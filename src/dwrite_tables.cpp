/*
 * DirectWrite 1 and 2: what IDWriteFontFace1/2 and IDWriteFont1/2 read from a face (extended and caret
 * metrics, PANOSE, Unicode ranges, 'kern' pairs, vertical glyph variants, 'gasp' rendering modes, color
 * palettes), and color glyph runs (IDWriteColorGlyphRunEnumerator).
 *
 * Fonts are untrusted: FreeType validates the tables it parses (cmap, kern, gasp, COLR, CPAL); the
 * vertical variants are read from GSUB here, every read bounds checked and the work bounded.
 * Every function takes the face's lock itself.
 * Color glyphs are COLR version 0 layers with a CPAL palette. Not yet: bitmap (CBDT, sbix), SVG and
 * COLR version 1 glyphs, which Windows reports through IDWriteFactory4 and later.
 */
#include "dwrite.h"
#include "util/sysv_lock.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/read_once.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include FT_TRUETYPE_TABLES_H
#include FT_TRUETYPE_IDS_H
#include FT_SFNT_NAMES_H
#include FT_GASP_H
#include FT_COLOR_H
#include FT_FONT_FORMATS_H
#include FT_MULTIPLE_MASTERS_H
#include <math.h>
#include <algorithm>
#include <memory>
#include <new>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {
template <class T>
class TryVec {
    T *p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
public:
    TryVec() = default;
    TryVec(const TryVec &) = delete;
    TryVec &operator=(const TryVec &) = delete;
    ~TryVec() { free(p_); }
    T *data() { return p_; }
    const T *data() const { return p_; }
    size_t size() const { return n_; }
    bool empty() const { return n_ == 0; }
    T *begin() { return p_; }
    T *end() { return p_ + n_; }
    const T *begin() const { return p_; }
    const T *end() const { return p_ + n_; }
    T &operator[](size_t i) { return p_[i]; }
    const T &operator[](size_t i) const { return p_[i]; }
    void clear() { n_ = 0; }
    bool try_reserve(size_t need)
    {
        if (need <= cap_) return true;
        size_t c = need;
        if (cap_ && need < cap_ + cap_ / 2) c = cap_ + cap_ / 2;
        size_t bytes = 0;
        if (!tt::checked_mul(c, sizeof(T), &bytes)) { c = need; if (!tt::checked_mul(c, sizeof(T), &bytes)) return false; }
        T *q = (T *)realloc(p_, bytes);
        if (!q && c > need) { if (!tt::checked_mul(need, sizeof(T), &bytes)) return false; q = (T *)realloc(p_, bytes); c = need; }
        if (!q) return false;
        p_ = q; cap_ = c;
        return true;
    }
    bool try_resize(size_t n)
    {
        if (n > cap_ && !try_reserve(n)) return false;
        if (n > n_) memset(p_ + n_, 0, (n - n_) * sizeof(T));
        n_ = n;
        return true;
    }
    bool try_push_back(const T &v)
    {
        if (n_ == cap_ && !try_reserve(n_ + 1)) return false;
        p_[n_++] = v;
        return true;
    }
    bool try_assign(const T *src, size_t n)
    {
        if (!try_resize(n)) return false;
        if (n) memcpy(p_, src, n * sizeof(T));
        return true;
    }
    void swap(TryVec &o)
    {
        std::swap(p_, o.p_);
        std::swap(n_, o.n_);
        std::swap(cap_, o.cap_);
    }
};
}

bool dwrite_select_charmap(FT_Face f)
{
    /* not format 8: Windows does not support it, and FreeType walks all of it for every next character */
    auto unicode = [](FT_CharMap c) { return c && c->encoding == FT_ENCODING_UNICODE && FT_Get_CMap_Format(c) != 8; };
    if (unicode(f->charmap)) return false;
    for (int i = 0; i < f->num_charmaps; i++)
        if (unicode(f->charmaps[i]) && !FT_Set_Charmap(f, f->charmaps[i])) return false;
    if (!FT_Select_Charmap(f, FT_ENCODING_MS_SYMBOL)) return true;
    f->charmap = nullptr;   /* no characters */
    return false;
}

/* ================================================================== metrics */

namespace {
TT_OS2 *os2_of(FT_Face f)
{
    TT_OS2 *o = (TT_OS2 *)FT_Get_Sfnt_Table(f, FT_SFNT_OS2);
    return o && o->version != 0xFFFF ? o : nullptr;
}
} // namespace

void dwrite_metrics1(FaceData *d, DWRITE_FONT_METRICS1_ *m)
{
    DWRITE_FONT_METRICS1_ out{};
    if (!m || !tt_probe_peek_copy(&out, m, sizeof(out))) return;
    {
        tt::SysvScopedLock l(d->lock);
        FT_Face f = d->face;
        if (const TT_Header *hdr = (const TT_Header *)FT_Get_Sfnt_Table(f, FT_SFNT_HEAD)) {
            out.glyphBoxLeft = hdr->xMin; out.glyphBoxTop = hdr->yMax;
            out.glyphBoxRight = hdr->xMax; out.glyphBoxBottom = hdr->yMin;
        } else {
            out.glyphBoxLeft = (INT16)f->bbox.xMin; out.glyphBoxTop = (INT16)f->bbox.yMax;
            out.glyphBoxRight = (INT16)f->bbox.xMax; out.glyphBoxBottom = (INT16)f->bbox.yMin;
        }
        const TT_OS2 *o = os2_of(f);
        static const TT_OS2 none = {};
        if (!o) o = &none;
        /* OS/2 stores the subscript's offset as a distance below the baseline, DirectWrite's axis points up */
        out.subscriptPositionX = o->ySubscriptXOffset; out.subscriptPositionY = (INT16)-o->ySubscriptYOffset;
        out.subscriptSizeX = o->ySubscriptXSize; out.subscriptSizeY = o->ySubscriptYSize;
        out.superscriptPositionX = o->ySuperscriptXOffset; out.superscriptPositionY = o->ySuperscriptYOffset;
        out.superscriptSizeX = o->ySuperscriptXSize; out.superscriptSizeY = o->ySuperscriptYSize;
        out.hasTypographicMetrics = (o->fsSelection & 0x80) != 0;   /* USE_TYPO_METRICS */
    }
    (void)tt_probe_poke_copy(m, &out, sizeof(out));
}

void dwrite_caret_metrics(FaceData *d, int sims, DWRITE_CARET_METRICS_ *m)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) return;
    DWRITE_CARET_METRICS_ out = { 1, 0, 0 };
    {
        tt::SysvScopedLock l(d->lock);
        TT_HoriHeader *hh = (TT_HoriHeader *)FT_Get_Sfnt_Table(d->face, FT_SFNT_HHEA);
        if (hh && (hh->caret_Slope_Rise || hh->caret_Slope_Run)) out = { hh->caret_Slope_Rise, hh->caret_Slope_Run, hh->caret_Offset };
        if ((sims & 2) && !out.slopeRun) {   /* a simulated oblique face leans by our slant */
            int rise = d->face->units_per_EM ? d->face->units_per_EM : 2048;
            out.slopeRise = (INT16)std::min(rise, 0x7FFF);
            out.slopeRun = (INT16)((int64_t)out.slopeRise * DWRITE_OBLIQUE_SLANT / 65536);
        }
    }
    (void)tt_probe_poke_copy(m, &out, sizeof(out));
}

void dwrite_panose(FaceData *d, DWRITE_PANOSE_ *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return;
    DWRITE_PANOSE_ out = {};
    {
        tt::SysvScopedLock l(d->lock);
        if (const TT_OS2 *o = os2_of(d->face)) memcpy(out.values, o->panose, sizeof out.values);
    }
    (void)tt_probe_poke_copy(p, &out, sizeof(out));
}

BOOL dwrite_is_monospaced(FaceData *d)
{
    tt::SysvScopedLock l(d->lock);
    if (FT_IS_FIXED_WIDTH(d->face)) return TRUE;   /* post.isFixedPitch */
    const TT_OS2 *o = os2_of(d->face);
    return o && o->panose[3] == 9;                 /* DWRITE_PANOSE_PROPORTION_MONOSPACED */
}

HRESULT dwrite_unicode_ranges(FaceData *d, UINT32 max, DWRITE_UNICODE_RANGE_ *ranges, UINT32 *count)
{
    UINT32 zero = 0;
    if (!count || !tt_probe_poke_copy(count, &zero, sizeof zero)) return E_INVALIDARG;
    if (max && !ranges) return E_INVALIDARG;
    bool oom = false;
    {
        tt::SysvScopedLock l(d->lock);
        if (!d->have_ranges) {
            FT_Face f = d->face;
            bool from_cmap = false;
            auto push_range = [&](uint32_t first, uint32_t last) -> bool {
                if (first > last) return true;
                if (!d->ranges.empty() && d->ranges.back().last < UINT32_MAX && d->ranges.back().last + 1u == first) {
                    d->ranges.back().last = last;
                    return true;
                }
                if (!tt::try_vec_grow(d->ranges, d->ranges.size() + 1u)) { oom = true; return false; }
                d->ranges.push_back({ first, last });
                return true;
            };
            FT_ULong cmap_len = 0;
            if (!FT_Load_Sfnt_Table(f, FT_MAKE_TAG('c', 'm', 'a', 'p'), 0, nullptr, &cmap_len) && cmap_len >= 4) {
                std::unique_ptr<uint8_t, decltype(&free)> cmap_own((uint8_t *)malloc((size_t)cmap_len), free);
                uint8_t *cmap = cmap_own.get();
                if (cmap && !FT_Load_Sfnt_Table(f, FT_MAKE_TAG('c', 'm', 'a', 'p'), 0, cmap, &cmap_len)) {
                    auto rd16 = [&](size_t off) -> uint16_t { return (uint16_t)((cmap[off] << 8) | cmap[off + 1]); };
                    auto rd32 = [&](size_t off) -> uint32_t {
                        return ((uint32_t)cmap[off] << 24) | ((uint32_t)cmap[off + 1] << 16) | ((uint32_t)cmap[off + 2] << 8) | cmap[off + 3];
                    };
                    uint16_t ntab = rd16(2);
                    uint32_t off_full = 0, off_bmp = 0;
                    for (uint16_t i = 0; i < ntab && 4u + (size_t)(i + 1) * 8u <= cmap_len; i++) {
                        size_t rec = 4u + (size_t)i * 8u;
                        if (rd16(rec) == 3 /* Windows */) {
                            uint16_t enc = rd16(rec + 2);
                            uint32_t off = rd32(rec + 4);
                            if (enc == 10 && off) { off_full = off; break; }
                            if (enc == 1 && off && !off_bmp) off_bmp = off;
                        }
                    }
                    uint32_t sub = off_full ? off_full : off_bmp;
                    if (sub && (size_t)sub < cmap_len && cmap_len - (size_t)sub >= 2u) {
                        uint16_t fmt = rd16(sub);
                        if (fmt == 4 && cmap_len - (size_t)sub >= 14u) {
                            uint16_t segs = rd16(sub + 6) / 2u;
                            size_t end_off = (size_t)sub + 14u;
                            if ((size_t)segs * 2u + 2u <= cmap_len - end_off) {
                                size_t start_off = end_off + (size_t)segs * 2u + 2u;
                                if ((size_t)segs * 2u <= cmap_len - start_off) {
                                    from_cmap = true;
                                    for (uint16_t j = 0; j < segs; j++) {
                                        uint16_t endc = rd16(end_off + (size_t)j * 2u);
                                        if (endc == 0xFFFFu) break;
                                        if (!push_range(rd16(start_off + (size_t)j * 2u), endc)) break;
                                    }
                                }
                            }
                        } else if (fmt == 12 && cmap_len - (size_t)sub >= 16u) {
                            uint32_t ngroups = rd32(sub + 12);
                            size_t g_off = (size_t)sub + 16u;
                            if (ngroups <= (cmap_len - g_off) / 12u) {
                                from_cmap = true;
                                for (uint32_t j = 0; j < ngroups; j++) {
                                    size_t go = g_off + (size_t)j * 12u;
                                    if (!push_range(rd32(go), rd32(go + 4u))) break;
                                }
                            }
                        }
                    }
                }
            }
            if (!from_cmap && !oom) {
                dwrite_select_charmap(f);
                FT_UInt g = 0;
                for (FT_ULong c = FT_Get_First_Char(f, &g); g && c <= 0x10FFFF; c = FT_Get_Next_Char(f, c, &g)) {
                    if (!push_range((UINT32)c, (UINT32)c)) break;
                }
            }
            if (oom) {
                d->ranges.clear();
            } else {
                d->have_ranges = true;
            }
        }
    }
    if (oom) return E_OUTOFMEMORY;
    UINT32 total = (UINT32)d->ranges.size();
    size_t n = std::min<size_t>(max, d->ranges.size());
    if (n) {
        size_t bytes = 0;
        if (!tt::checked_mul(n, sizeof *ranges, &bytes) || !tt_probe_poke_copy(ranges, d->ranges.data(), bytes))
            return E_INVALIDARG;
    } else if (max && !tt_mem_writable(ranges, sizeof *ranges)) {
        return E_INVALIDARG;
    }
    if (!tt_probe_poke_copy(count, &total, sizeof total)) return E_INVALIDARG;
    return max < total ? E_NOT_SUFFICIENT_BUFFER_ : S_OK;
}

/* ================================================================== kerning: the 'kern' table (GPOS is the text analyzer's) */

BOOL dwrite_has_kerning(FaceData *d) { tt::SysvScopedLock l(d->lock); return FT_HAS_KERNING(d->face) != 0; }

void dwrite_kerning(FaceData *d, const UINT16 *glyphs, UINT32 n, INT32 *adjustments)
{
    if (!n || !glyphs || !adjustments) return;
    constexpr UINT32 CHUNK = 256;
    UINT16 gin[CHUNK + 1];
    INT32 aout[CHUNK];
    for (UINT32 off = 0, k = 0; off < n; off += k) {
        k = std::min(CHUNK, n - off);
        UINT32 copy_n = off + k < n ? k + 1 : k;
        if (!tt_probe_peek_copy(gin, glyphs + off, (size_t)copy_n * sizeof(UINT16))) return;
        {
            tt::SysvScopedLock l(d->lock);
            bool kern = FT_HAS_KERNING(d->face);
            for (UINT32 i = 0; i < k; i++) {
                if (off + i + 1 < n) {
                    FT_Vector v = { 0, 0 };
                    aout[i] = kern && !FT_Get_Kerning(d->face, gin[i], gin[i + 1], FT_KERNING_UNSCALED, &v) ? (INT32)v.x : 0;
                } else {
                    aout[i] = 0;   /* no pair after the last glyph */
                }
            }
        }
        if (!tt_probe_poke_copy(adjustments + off, aout, (size_t)k * sizeof(INT32))) return;
    }
}

/* ================================================================== vertical glyph variants: GSUB feature 'vert' */

namespace {
struct Gsub {
    std::vector<uint8_t> t;
    std::unordered_map<UINT16, UINT16> &out;
    size_t budget = 1 << 20;
    bool oom = false;
    /* one step of any loop: tables that share or overlap others cannot multiply the work */
    bool spend() { return !oom && budget && budget--; }

    uint32_t u16(size_t o) const { return o + 2 <= t.size() && o + 2 > o ? (uint32_t)t[o] << 8 | t[o + 1] : 0; }
    uint32_t u32(size_t o) const { return u16(o) << 16 | u16(o + 2); }

    void put(size_t sub, int format, uint32_t glyph, uint32_t index)
    {
        if (format == 1) {
            if (!tt::try_hash_insert_probe(out)) { oom = true; return; }
            out.emplace((UINT16)glyph, (UINT16)(glyph + u16(sub + 4)));
        } else if (index < u16(sub + 4)) {
            if (uint32_t v = u16(sub + 6 + 2 * (size_t)index)) {
                if (!tt::try_hash_insert_probe(out)) { oom = true; return; }
                out.emplace((UINT16)glyph, (UINT16)v);
            }
        }
    }
    void single(size_t sub)
    {
        int format = (int)u16(sub);
        if (format != 1 && format != 2) return;
        size_t cov = sub + u16(sub + 2);
        uint32_t n = u16(cov + 2);
        if (u16(cov) == 1) {
            for (uint32_t i = 0; i < n && spend(); i++) {
                if (cov + 4 + 2 * (size_t)i + 2 > t.size()) return;
                put(sub, format, u16(cov + 4 + 2 * (size_t)i), i);
            }
        } else if (u16(cov) == 2) {
            for (uint32_t i = 0; i < n && spend(); i++) {
                size_t r = cov + 4 + 6 * (size_t)i;
                if (r + 6 > t.size()) return;
                uint32_t first = u16(r), last = u16(r + 2), index = u16(r + 4);
                for (uint32_t g = first; g <= last && spend(); g++) put(sub, format, g, index + (g - first));
            }
        }
    }
    void lookup(size_t lk)
    {
        uint32_t type = u16(lk), n = u16(lk + 4);
        for (uint32_t i = 0; i < n && spend(); i++) {
            size_t sub = lk + u16(lk + 6 + 2 * (size_t)i);
            if (type == 1) single(sub);
            else if (type == 7 && u16(sub) == 1 && u16(sub + 2) == 1) {   /* extension */
                uint32_t off = u32(sub + 4);
                if (off < t.size()) single(sub + off);
            }
        }
    }
    void read()
    {
        if (t.size() < 10 || u16(0) != 1) return;
        size_t features = u16(6), lookups = u16(8);
        uint32_t nf = u16(features), nl = u16(lookups);
        std::vector<uint8_t> seen;   /* the same feature is listed once per script */
        if (!tt::try_vec_grow(seen, nl)) { oom = true; return; }
        seen.assign(nl, 0);
        for (uint32_t i = 0; i < nf && spend(); i++) {
            size_t rec = features + 2 + 6 * (size_t)i;
            if (u32(rec) != 0x76657274 /* 'vert' */) continue;
            size_t ft = features + u16(rec + 4);
            uint32_t n = u16(ft + 2);
            for (uint32_t k = 0; k < n && spend(); k++) {
                uint32_t index = u16(ft + 4 + 2 * (size_t)k);
                if (index >= nl || seen[index]) continue;
                seen[index] = 1;
                lookup(lookups + u16(lookups + 2 + 2 * (size_t)index));
            }
        }
    }
};
const std::unordered_map<UINT16, UINT16> &vertical_locked(FaceData *d)
{
    if (d->have_vertical) return d->vertical;
    d->have_vertical = true;
    FT_ULong len = 0;
    if (FT_Load_Sfnt_Table(d->face, 0x47535542 /* GSUB */, 0, nullptr, &len) || !len) return d->vertical;
    std::vector<uint8_t> buf;
    if (!tt::try_vec_grow(buf, (size_t)len)) { d->have_vertical = false; return d->vertical; }
    buf.resize((size_t)len);
    Gsub g{ std::move(buf), d->vertical };
    if (!FT_Load_Sfnt_Table(d->face, 0x47535542, 0, g.t.data(), &len)) g.read();
    if (g.oom) { d->vertical.clear(); d->have_vertical = false; }
    return d->vertical;
}
} // namespace

BOOL dwrite_has_vertical_glyphs(FaceData *d) { tt::SysvScopedLock l(d->lock); return !vertical_locked(d).empty(); }
void dwrite_vertical_glyphs(FaceData *d, const UINT16 *nominal, UINT32 n, UINT16 *vertical)
{
    if (!n || !nominal || !vertical) return;
    constexpr UINT32 CHUNK = 256;
    UINT16 nin[CHUNK], vout[CHUNK];
    for (UINT32 off = 0, k = 0; off < n; off += k) {
        k = std::min(CHUNK, n - off);
        if (!tt_probe_peek_copy(nin, nominal + off, (size_t)k * sizeof(UINT16))) return;
        {
            tt::SysvScopedLock l(d->lock);
            const auto &map = vertical_locked(d);
            for (UINT32 i = 0; i < k; i++) {
                auto it = map.find(nin[i]);
                vout[i] = it == map.end() ? nin[i] : it->second;
            }
        }
        if (!tt_probe_poke_copy(vertical + off, vout, (size_t)k * sizeof(UINT16))) return;
    }
}

/* ================================================================== recommended rendering mode */

void dwrite_recommended_mode(FaceData *d, double ppem, bool aliased_threshold, int measuring, int *mode, int *grid_fit)
{
    int m = 0, gf = 0;
    if (!mode || !grid_fit || !tt_mem_writable(mode, sizeof(*mode)) || !tt_mem_writable(grid_fit, sizeof(*grid_fit)) ||
        !tt_probe_peek_copy(&m, mode, sizeof(m)) || !tt_probe_peek_copy(&gf, grid_fit, sizeof(gf)))
        return;
    bool outline = ppem >= (aliased_threshold ? 350.0 : 100.0);
    int gasp = 0;
    bool no_gasp = false;
    if (!outline && measuring == 0) {
        tt::SysvScopedLock l(d->lock);
        gasp = FT_Get_Gasp(d->face, (FT_UInt)ceil(std::max(0.0, ppem)) /* NaN: 0 */);
        if (gasp == FT_GASP_NO_TABLE) { no_gasp = true; gasp = 0; }
    }
    if (!m) {
        if (outline) m = 6;                                    /* OUTLINE */
        else if (measuring) m = measuring == 1 ? 2 : 3;        /* GDI_CLASSIC, GDI_NATURAL */
        else m = !(gasp & FT_GASP_SYMMETRIC_SMOOTHING) && ppem <= 20 ? 4 : 5;   /* NATURAL, NATURAL_SYMMETRIC */
    }
    if (!gf) {
        if (outline) gf = 1;                                   /* DISABLED */
        else gf = measuring || no_gasp || (gasp & (FT_GASP_DO_GRIDFIT | FT_GASP_SYMMETRIC_GRIDFIT)) ? 2 : 1;
    }
    (void)tt_probe_poke_copy(mode, &m, sizeof(m));
    (void)tt_probe_poke_copy(grid_fit, &gf, sizeof(gf));
}

/* ================================================================== color */

namespace {
/* 0 palettes: not a color font */
FT_Palette_Data palettes_locked(FaceData *d)
{
    FT_Palette_Data p = {};
    if (FT_Palette_Data_Get(d->face, &p) || !p.num_palette_entries) p = {};
    return p;
}
} // namespace

BOOL dwrite_is_color_font(FaceData *d)
{
    tt::SysvScopedLock l(d->lock);
    FT_ULong len = 0;
    return palettes_locked(d).num_palettes && !FT_Load_Sfnt_Table(d->face, 0x434F4C52 /* COLR */, 0, nullptr, &len) && len;
}
void dwrite_palette_size(FaceData *d, UINT32 *palettes, UINT32 *entries)
{
    FT_Palette_Data p = {};
    {
        tt::SysvScopedLock l(d->lock);
        p = palettes_locked(d);
    }
    if (palettes) *palettes = p.num_palettes;
    if (entries) *entries = p.num_palette_entries;
}
HRESULT dwrite_palette_entries(FaceData *d, UINT32 palette, UINT32 first, UINT32 n, DWRITE_COLOR_F_ *entries)
{
    size_t bytes = 0;
    if (n && (!entries || !tt::checked_mul((size_t)n, sizeof(DWRITE_COLOR_F_), &bytes))) return E_INVALIDARG;
    std::vector<DWRITE_COLOR_F_> tmp;
    {
        tt::SysvScopedLock l(d->lock);
        FT_Palette_Data p = palettes_locked(d);
        if (palette >= p.num_palettes) return DWRITE_E_NOCOLOR;
        if (first > p.num_palette_entries || n > p.num_palette_entries - first) return E_INVALIDARG;
        FT_Color *c = nullptr;
        if (FT_Palette_Select(d->face, (FT_UShort)palette, &c) || !c) return DWRITE_E_NOCOLOR;
        if (!tt::try_vec_grow(tmp, n)) return E_OUTOFMEMORY;
        tmp.resize(n);
        for (UINT32 i = 0; i < n; i++)
            tmp[i] = { c[first + i].red / 255.0f, c[first + i].green / 255.0f, c[first + i].blue / 255.0f, c[first + i].alpha / 255.0f };
    }
    if (n && (!tt_mem_writable(entries, bytes) || !tt_poke_copy(entries, tmp.data(), bytes))) return E_INVALIDARG;
    return S_OK;
}

/* run: the caller's own copy, since the font face may be the program's and change the run it gave us */
static HRESULT dwrite_run_advances_into(const DWRITE_GLYPH_RUN_ *app_run, int measuring, FLOAT ppd, const DWRITE_MATRIX_ *t, TryVec<FLOAT> &adv)
{
    DWRITE_GLYPH_RUN_ own{};
    if (!app_run || !tt_probe_peek_copy(&own, app_run, sizeof own)) return E_INVALIDARG;
    if (t && !tt_mem_readable(t, sizeof(*t))) return E_INVALIDARG;
    const DWRITE_GLYPH_RUN_ *run = &own;
    if (!tt_probe_com_iface(run->fontFace, 3, true)) return E_INVALIDARG;
    void *p = nullptr;
    GUID giid = IID_IDWriteFontFace1;
    asm volatile("" : "+m"(giid));
    HRESULT hr;
    { tt::AppCall app; hr = run->fontFace->QueryInterface(giid, &p); }
    if (FAILED(hr) || !p) return FAILED(hr) ? hr : E_NOINTERFACE;
    auto *face = static_cast<IDWriteFontFace1 *>(p);
    if (!tt_probe_com_slots(face, { 18, measuring ? (size_t)24 : (size_t)23 })) {
        if (tt_probe_com_iface(face, 3, true)) { tt::AppCall app; face->Release(); }
        return E_INVALIDARG;
    }
    tt::CallRefs refs;
    refs.hold(face, [](void *x) { tt::AppCall app; ((tt::IUnknown *)x)->Release(); });
    UINT32 n = run->glyphCount;
    const UINT16 *src_indices = run->glyphIndices;
    size_t u_bytes = 0, i_bytes = 0;
    if (n && (!tt::checked_mul((size_t)n, sizeof(INT32), &u_bytes) || !tt::checked_mul((size_t)n, sizeof(UINT16), &i_bytes)))
        return E_OUTOFMEMORY;
    auto *g_units = n ? (INT32 *)tt_heap_alloc(u_bytes, true) : nullptr;
    if (n && !g_units) return E_OUTOFMEMORY;
    tt::UnwindUndo u_undo(g_units, [](void *x) { if (x) tt_heap_free(x); });
    auto *g_indices = (n && src_indices) ? (UINT16 *)tt_heap_alloc(i_bytes, false) : nullptr;
    if (n && src_indices && !g_indices) { u_undo.end(); tt_heap_free(g_units); return E_OUTOFMEMORY; }
    tt::UnwindUndo i_undo(g_indices, [](void *x) { if (x) tt_heap_free(x); });
    if (g_indices && !tt_probe_peek_copy(g_indices, src_indices, i_bytes)) {
        i_undo.end(); tt_heap_free(g_indices);
        u_undo.end(); tt_heap_free(g_units);
        return E_INVALIDARG;
    }
    {
        tt::AppCall app;
        hr = measuring ? face->GetGdiCompatibleGlyphAdvances(run->fontEmSize, ppd, t, measuring == 2, run->isSideways, n, g_indices, g_units)
                       : face->GetDesignGlyphAdvances(n, g_indices, g_units, run->isSideways);
    }
    i_undo.end();
    if (g_indices) tt_heap_free(g_indices);
    if (FAILED(hr)) { u_undo.end(); if (g_units) tt_heap_free(g_units); return hr; }
    DWRITE_FONT_METRICS1_ m = {};
    { tt::AppCall app; face->GetMetrics(&m); }
    refs.undo(face);
    if (!m.base.designUnitsPerEm) { u_undo.end(); if (g_units) tt_heap_free(g_units); return E_FAIL; }
    if (!adv.try_resize(n)) { u_undo.end(); if (g_units) tt_heap_free(g_units); return E_OUTOFMEMORY; }
    for (UINT32 i = 0; i < n; i++) adv[i] = g_units[i] * run->fontEmSize / m.base.designUnitsPerEm;
    u_undo.end();
    if (g_units) tt_heap_free(g_units);
    return S_OK;
}

HRESULT dwrite_run_advances(const DWRITE_GLYPH_RUN_ *run, int measuring, FLOAT ppd, const DWRITE_MATRIX_ *t, std::vector<FLOAT> &adv)
{
    TryVec<FLOAT> tmp;
    HRESULT hr = dwrite_run_advances_into(run, measuring, ppd, t, tmp);
    if (FAILED(hr)) return hr;
    size_t cb = 0;
    if (tmp.size() && (tmp.size() > adv.max_size() || !tt::checked_mul(tmp.size(), sizeof(FLOAT), &cb))) return E_OUTOFMEMORY;
    if (tmp.size()) {
        void *probe = malloc(cb);
        asm volatile("" : "+r"(probe) :: "memory");
        if (!probe) return E_OUTOFMEMORY;
        free(probe);
    }
    std::vector<FLOAT>(tmp.begin(), tmp.end()).swap(adv);
    return S_OK;
}

namespace tt_dwrite_tables {
struct Layer { UINT16 glyph, color; };   /* color: palette entry, 0xFFFF the text color */

/* The runs go layer by layer, bottom up; each is a stretch of neighbouring glyphs with one color, so it keeps the
 * original advances and offsets whatever the direction. A glyph without layers is its own one layer in the text color. */
struct ColorRuns final : tt::Com<ColorRuns, IDWriteColorGlyphRunEnumerator1> {
    LONG own_refs_ = 1;
    IDWriteFontFace *face = nullptr;
    ~ColorRuns()
    {
        if (g_slab) { tt_heap_free(g_slab); g_slab = nullptr; }
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ColorRuns *>(p);
        if (!self || tt_unwind_ending) return;
        if (IDWriteFontFace *f = self->face) {
            tt::UnwindUndo retry(self, destroy);
            self->face = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(f);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    TryVec<UINT16> glyphs;
    TryVec<FLOAT> adv, pen;              /* pen: each glyph's origin relative to the run's */
    TryVec<DWRITE_GLYPH_OFFSET_> off;    /* empty: none */
    TryVec<DWRITE_COLOR_F_> palette;
    std::unordered_map<UINT16, TryVec<Layer>> layers;
    TryVec<const TryVec<Layer> *> of;   /* per glyph */
    size_t depth = 0, layer = 0; UINT32 next = 0;
    bool valid = false;
    FLOAT x = 0, y = 0;
    DWRITE_GLYPH_IMAGE_FORMATS_ image_format = DWRITE_GLYPH_IMAGE_FORMATS_COLR_;
    int measuring_mode = 0;
    DWRITE_COLOR_GLYPH_RUN1_ cur = {};
    void *g_slab = nullptr;
    DWRITE_COLOR_GLYPH_RUN1_ *g_cur = nullptr;
    UINT16 *g_cur_glyphs = nullptr;
    FLOAT *g_adv = nullptr;
    DWRITE_GLYPH_OFFSET_ *g_off = nullptr;

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID gval;
        if (!tt_probe_guid_ref(iid, &gval)) return E_POINTER;
        void *res = nullptr;
        HRESULT hr = qi(gval, &res, { &IID_IDWriteColorGlyphRunEnumerator, &IID_IDWriteColorGlyphRunEnumerator1 });
        if (hr == S_OK && !tt_probe_poke_copy(out, &res, sizeof res)) { Release(); return E_POINTER; }
        return hr;
    }
    HRESULT WINAPI TT_NOSP MoveNext(BOOL *has_run) override
    {
        BOOL out_v = FALSE;
        if (!has_run || !tt_mem_writable(has_run, sizeof *has_run) || !tt_probe_poke_copy(has_run, &out_v, sizeof out_v))
            return E_INVALIDARG;
        valid = false;
        if (!g_cur) return E_OUTOFMEMORY;
        UINT32 n = (UINT32)glyphs.size();
        for (; layer < depth; layer++, next = 0) {
            while (next < n && of[next]->size() <= layer) next++;
            if (next == n) continue;
            UINT32 first = next;
            UINT16 color = (*of[first])[layer].color;
            UINT32 cnt = 0;
            for (; next < n && of[next]->size() > layer && (*of[next])[layer].color == color; next++) {
                g_cur_glyphs[cnt++] = (*of[next])[layer].glyph;
            }
            g_cur->base.glyphRun.glyphCount = cnt;
            g_cur->base.glyphRun.glyphIndices = cnt ? g_cur_glyphs : nullptr;
            g_cur->base.glyphRun.glyphAdvances = g_adv ? g_adv + first : nullptr;
            g_cur->base.glyphRun.glyphOffsets = g_off ? g_off + first : nullptr;
            g_cur->base.baselineOriginX = x + pen[first]; g_cur->base.baselineOriginY = y;
            g_cur->base.paletteIndex = color;
            g_cur->base.runColor = color < palette.size() ? palette[color] : DWRITE_COLOR_F_{ 0, 0, 0, 0 };
            g_cur->glyphImageFormat = image_format;
            g_cur->measuringMode = measuring_mode;
            out_v = TRUE;
            if (!tt_probe_poke_copy(has_run, &out_v, sizeof out_v)) return E_INVALIDARG;
            valid = true;
            return S_OK;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetCurrentRun(const DWRITE_COLOR_GLYPH_RUN_ **run) override
    {
        if (!run || !tt_mem_writable(run, sizeof *run)) return E_INVALIDARG;
        const DWRITE_COLOR_GLYPH_RUN_ *v = (valid && g_cur) ? &g_cur->base : nullptr;
        if (!tt_probe_poke_copy(run, &v, sizeof v)) return E_INVALIDARG;
        return valid ? S_OK : E_NOT_VALID_STATE_;
    }
    HRESULT WINAPI TT_NOSP GetCurrentRun(const DWRITE_COLOR_GLYPH_RUN1_ **run) override
    {
        if (!run || !tt_mem_writable(run, sizeof *run)) return E_INVALIDARG;
        const DWRITE_COLOR_GLYPH_RUN1_ *v = (valid && g_cur) ? g_cur : nullptr;
        if (!tt_probe_poke_copy(run, &v, sizeof v)) return E_INVALIDARG;
        return valid ? S_OK : E_NOT_VALID_STATE_;
    }
};

/* Paint tree reader for COLR v0 and COLR v1 (including PaintLinearGradient/PaintRadialGradient/PaintSweepGradient). */
struct PaintReader final : tt::Com<PaintReader, IDWritePaintReader> {
    struct RawStop { float pos; UINT16 pal_idx; float alpha; };
    struct V1Frame {
        uint32_t offset = 0;            /* byte offset of this Paint table in colr_tbl */
        DWRITE_PAINT_TYPE_ type = DWRITE_PAINT_TYPE_NONE_;
        uint32_t layer_start = 0;       /* PaintColrLayers firstLayerIndex */
        uint32_t child_count = 0;       /* number of children */
        uint32_t child_index = 0;       /* current child index when descending */
        uint32_t child_off[2] = {};     /* direct child Paint offsets (Glyph/Transform/Composite/ColrGlyph) */
        std::vector<RawStop> stops;     /* ColorLine stops for gradient nodes */
    };

    std::shared_ptr<FaceData> data;
    DWRITE_PAINT_FEATURE_LEVEL_ level = DWRITE_PAINT_FEATURE_LEVEL_COLR_V0_;
    DWRITE_COLOR_F_ text_color = { 0, 0, 0, 1 };
    UINT32 palette_index = 0;
    TryVec<DWRITE_COLOR_F_> palette;
    bool custom_palette = false;
    /* COLR v0 state */
    TryVec<Layer> cur_layers;
    bool has_glyph = false;
    bool is_v1 = false;
    int depth = 0;       /* v0: 0 = at root LAYERS, 1 = at child SOLID_GLYPH */
    size_t child_idx = 0;
    /* COLR v1 parsed table cache + active tree stack */
    bool colr_loaded = false;
    TryVec<uint8_t> colr_tbl;
    uint16_t colr_ver = 0;
    uint32_t base_list_off = 0, layer_list_off = 0;
    float inv_upem = 1.0f / 1000.0f;
    std::vector<V1Frame> stack;

    static uint16_t rd16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
    static int16_t rds16(const uint8_t *p) { return (int16_t)rd16(p); }
    static uint32_t rd24(const uint8_t *p) { return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2]; }
    static uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
    static float f2dot14(const uint8_t *p) { return (float)rds16(p) / 16384.0f; }
    static float fixed16(const uint8_t *p) { return (float)(int32_t)rd32(p) / 65536.0f; }

    void load_palette()
    {
        if (custom_palette) return;
        UINT32 np = 0, ne = 0;
        dwrite_palette_size(data.get(), &np, &ne);
        palette.clear();
        if (np && ne && palette_index < np) {
            if (!palette.try_resize(ne) || FAILED(dwrite_palette_entries(data.get(), palette_index, 0, ne, palette.data())))
                palette.clear();
        }
    }
    DWRITE_PAINT_COLOR_ resolve_color(UINT16 pal_idx, float alpha) const
    {
        DWRITE_PAINT_COLOR_ c = {};
        c.paletteEntryIndex = pal_idx;
        c.alphaMultiplier = alpha;
        if (pal_idx == 0xFFFF) {
            c.value = text_color;
            c.colorAttributes = DWRITE_PAINT_ATTRIBUTES_USES_TEXT_COLOR_;
        } else {
            c.value = pal_idx < palette.size() ? palette[pal_idx] : DWRITE_COLOR_F_{ 0, 0, 0, 1 };
            c.colorAttributes = DWRITE_PAINT_ATTRIBUTES_USES_PALETTE_;
        }
        c.value.a *= alpha;
        return c;
    }
    void ensure_colr_locked()
    {
        if (colr_loaded) return;
        colr_loaded = true;
        if (data->face->units_per_EM) inv_upem = 1.0f / (float)data->face->units_per_EM;
        FT_ULong len = 0;
        if (FT_Load_Sfnt_Table(data->face, 0x434F4C52 /* COLR */, 0, nullptr, &len) || len < 14) return;
        if (!colr_tbl.try_resize((size_t)len)) return;
        if (FT_Load_Sfnt_Table(data->face, 0x434F4C52, 0, colr_tbl.data(), &len)) { colr_tbl.clear(); return; }
        colr_ver = rd16(colr_tbl.data());
        if (colr_ver >= 1 && colr_tbl.size() >= 34) {
            base_list_off = rd32(colr_tbl.data() + 14);
            layer_list_off = rd32(colr_tbl.data() + 18);
        }
    }
    bool find_v1_root(UINT32 glyph_index, uint32_t *out_off) const
    {
        const uint8_t *t = colr_tbl.data();
        size_t n = colr_tbl.size();
        if (colr_ver < 1 || !base_list_off || (size_t)base_list_off > n || n - (size_t)base_list_off < 4) return false;
        uint32_t cnt = rd32(t + base_list_off);
        size_t max_cnt = (n - (size_t)base_list_off - 4) / 6;
        if ((size_t)cnt > max_cnt) return false;
        uint32_t lo = 0, hi = cnt;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            size_t roff = (size_t)base_list_off + 4 + (size_t)mid * 6;
            uint16_t g = rd16(t + roff);
            if (g < glyph_index) lo = mid + 1;
            else if (g > glyph_index) hi = mid;
            else {
                uint32_t rel = rd32(t + roff + 2);
                uint64_t abs_off = (uint64_t)base_list_off + rel;
                if (abs_off > n || abs_off > UINT32_MAX) return false;
                *out_off = (uint32_t)abs_off;
                return true;
            }
        }
        return false;
    }
    bool parse_color_line(uint32_t off, bool is_var, UINT32 *extend_out, std::vector<RawStop> &stops_out, int *attrs_out) const
    {
        const uint8_t *t = colr_tbl.data();
        size_t n = colr_tbl.size();
        if ((size_t)off > n || n - (size_t)off < 3) return false;
        uint8_t ext = t[off];
        uint16_t cnt = rd16(t + off + 1);
        size_t stride = is_var ? 10 : 6;
        if ((size_t)cnt > (n - (size_t)off - 3) / stride) return false;
        stops_out.clear();
        if (!tt::try_vec_grow(stops_out, cnt)) return false;
        for (uint16_t i = 0; i < cnt; i++) {
            const uint8_t *sp = t + off + 3 + (size_t)i * stride;
            float pos = f2dot14(sp);
            UINT16 pal = rd16(sp + 2);
            float alpha = f2dot14(sp + 4);
            stops_out.push_back({ pos, pal, alpha });
            if (attrs_out) *attrs_out |= (pal == 0xFFFF) ? (int)DWRITE_PAINT_ATTRIBUTES_USES_TEXT_COLOR_ : (int)DWRITE_PAINT_ATTRIBUTES_USES_PALETTE_;
        }
        *extend_out = ext <= 2 ? (UINT32)ext : 0u;
        return true;
    }
    bool decode_v1_paint(uint32_t off, V1Frame &fr, DWRITE_PAINT_ELEMENT_ *el, int *attrs_out) const
    {
        memset(el, 0, sizeof *el);
        fr = V1Frame{};
        fr.offset = off;
        const uint8_t *t = colr_tbl.data();
        size_t n = colr_tbl.size();
        if (off >= n) return false;
        uint8_t fmt = t[off];
        auto need = [&](size_t sz) { return sz <= n - off; };
        auto emx = [&](const uint8_t *p) { return (float)rds16(p) * inv_upem; };
        auto emy = [&](const uint8_t *p) { return -(float)rds16(p) * inv_upem; };
        auto emu = [&](const uint8_t *p) { return (float)rd16(p) * inv_upem; };
        switch (fmt) {
        case 1: { /* PaintColrLayers */
            if (!need(6)) return false;
            fr.type = DWRITE_PAINT_TYPE_LAYERS_;
            fr.child_count = t[off + 1];
            fr.layer_start = rd32(t + off + 2);
            el->paintType = DWRITE_PAINT_TYPE_LAYERS_;
            el->paint.layers.childCount = fr.child_count;
            return true;
        }
        case 2: case 3: { /* PaintSolid / PaintVarSolid */
            if (!need(fmt == 3 ? 9 : 5)) return false;
            UINT16 pal = rd16(t + off + 1);
            float alpha = f2dot14(t + off + 3);
            fr.type = DWRITE_PAINT_TYPE_SOLID_;
            el->paintType = DWRITE_PAINT_TYPE_SOLID_;
            el->paint.solid = resolve_color(pal, alpha);
            if (attrs_out) *attrs_out |= (int)el->paint.solid.colorAttributes;
            return true;
        }
        case 4: case 5: { /* PaintLinearGradient / PaintVarLinearGradient */
            if (!need(fmt == 5 ? 20 : 16)) return false;
            uint32_t cl_rel = rd24(t + off + 1);
            if (cl_rel > n - off) return false;
            UINT32 ext = 0;
            if (!parse_color_line(off + cl_rel, fmt == 5, &ext, fr.stops, attrs_out)) return false;
            fr.type = DWRITE_PAINT_TYPE_LINEAR_GRADIENT_;
            el->paintType = DWRITE_PAINT_TYPE_LINEAR_GRADIENT_;
            el->paint.linearGradient.extendMode = ext;
            el->paint.linearGradient.gradientStopCount = (UINT32)fr.stops.size();
            el->paint.linearGradient.x0 = emx(t + off + 4);  el->paint.linearGradient.y0 = emy(t + off + 6);
            el->paint.linearGradient.x1 = emx(t + off + 8);  el->paint.linearGradient.y1 = emy(t + off + 10);
            el->paint.linearGradient.x2 = emx(t + off + 12); el->paint.linearGradient.y2 = emy(t + off + 14);
            return true;
        }
        case 6: case 7: { /* PaintRadialGradient / PaintVarRadialGradient */
            if (!need(fmt == 7 ? 20 : 16)) return false;
            uint32_t cl_rel = rd24(t + off + 1);
            if (cl_rel > n - off) return false;
            UINT32 ext = 0;
            if (!parse_color_line(off + cl_rel, fmt == 7, &ext, fr.stops, attrs_out)) return false;
            fr.type = DWRITE_PAINT_TYPE_RADIAL_GRADIENT_;
            el->paintType = DWRITE_PAINT_TYPE_RADIAL_GRADIENT_;
            el->paint.radialGradient.extendMode = ext;
            el->paint.radialGradient.gradientStopCount = (UINT32)fr.stops.size();
            el->paint.radialGradient.x0 = emx(t + off + 4);  el->paint.radialGradient.y0 = emy(t + off + 6);
            el->paint.radialGradient.radius0 = emu(t + off + 8);
            el->paint.radialGradient.x1 = emx(t + off + 10); el->paint.radialGradient.y1 = emy(t + off + 12);
            el->paint.radialGradient.radius1 = emu(t + off + 14);
            return true;
        }
        case 8: case 9: { /* PaintSweepGradient / PaintVarSweepGradient */
            if (!need(fmt == 9 ? 16 : 12)) return false;
            uint32_t cl_rel = rd24(t + off + 1);
            if (cl_rel > n - off) return false;
            UINT32 ext = 0;
            if (!parse_color_line(off + cl_rel, fmt == 9, &ext, fr.stops, attrs_out)) return false;
            fr.type = DWRITE_PAINT_TYPE_SWEEP_GRADIENT_;
            el->paintType = DWRITE_PAINT_TYPE_SWEEP_GRADIENT_;
            el->paint.sweepGradient.extendMode = ext;
            el->paint.sweepGradient.gradientStopCount = (UINT32)fr.stops.size();
            el->paint.sweepGradient.centerX = emx(t + off + 4);
            el->paint.sweepGradient.centerY = emy(t + off + 6);
            el->paint.sweepGradient.startAngle = f2dot14(t + off + 8) * 180.0f;
            el->paint.sweepGradient.endAngle = f2dot14(t + off + 10) * 180.0f;
            return true;
        }
        case 10: { /* PaintGlyph */
            if (!need(6)) return false;
            uint32_t rel = rd24(t + off + 1);
            if (rel > n - off) return false;
            fr.type = DWRITE_PAINT_TYPE_GLYPH_;
            fr.child_count = 1;
            fr.child_off[0] = off + rel;
            el->paintType = DWRITE_PAINT_TYPE_GLYPH_;
            el->paint.glyph.glyphIndex = rd16(t + off + 4);
            return true;
        }
        case 11: { /* PaintColrGlyph */
            if (!need(3)) return false;
            UINT16 g = rd16(t + off + 1);
            uint32_t sub = 0;
            if (!find_v1_root(g, &sub)) return false;
            fr.type = DWRITE_PAINT_TYPE_COLOR_GLYPH_;
            fr.child_count = 1;
            fr.child_off[0] = sub;
            el->paintType = DWRITE_PAINT_TYPE_COLOR_GLYPH_;
            el->paint.colorGlyph.glyphIndex = g;
            return true;
        }
        case 12: case 13: { /* PaintTransform / PaintVarTransform */
            if (!need(7)) return false;
            uint32_t rel = rd24(t + off + 1), trel = rd24(t + off + 4);
            if (rel > n - off || trel > n - off || n - (size_t)off - trel < 24) return false;
            const uint8_t *m = t + off + trel;
            fr.type = DWRITE_PAINT_TYPE_TRANSFORM_;
            fr.child_count = 1;
            fr.child_off[0] = off + rel;
            el->paintType = DWRITE_PAINT_TYPE_TRANSFORM_;
            el->paint.transform = { fixed16(m), -fixed16(m + 4), -fixed16(m + 8), fixed16(m + 12), fixed16(m + 16) * inv_upem, -fixed16(m + 20) * inv_upem };
            return true;
        }
        case 14: case 15: { /* PaintTranslate / PaintVarTranslate */
            if (!need(8)) return false;
            uint32_t rel = rd24(t + off + 1);
            if (rel > n - off) return false;
            fr.type = DWRITE_PAINT_TYPE_TRANSFORM_;
            fr.child_count = 1;
            fr.child_off[0] = off + rel;
            el->paintType = DWRITE_PAINT_TYPE_TRANSFORM_;
            el->paint.transform = { 1, 0, 0, 1, emx(t + off + 4), emy(t + off + 6) };
            return true;
        }
        case 16: case 17: case 18: case 19: case 20: case 21: case 22: case 23: { /* PaintScale* */
            if (!need(6)) return false;
            uint32_t rel = rd24(t + off + 1);
            if (rel > n - off) return false;
            bool uniform = (fmt >= 20), centered = (fmt == 18 || fmt == 19 || fmt == 22 || fmt == 23);
            size_t req = 4 + (uniform ? 2 : 4) + (centered ? 4 : 0);
            if (!need(req)) return false;
            float sx = f2dot14(t + off + 4);
            float sy = uniform ? sx : f2dot14(t + off + 6);
            float cx = 0, cy = 0;
            if (centered) { size_t co = uniform ? 6 : 8; cx = emx(t + off + co); cy = emy(t + off + co + 2); }
            fr.type = DWRITE_PAINT_TYPE_TRANSFORM_;
            fr.child_count = 1;
            fr.child_off[0] = off + rel;
            el->paintType = DWRITE_PAINT_TYPE_TRANSFORM_;
            el->paint.transform = { sx, 0, 0, sy, cx - cx * sx, cy - cy * sy };
            return true;
        }
        case 24: case 25: case 26: case 27: { /* PaintRotate* */
            bool centered = (fmt >= 26);
            if (!need(centered ? 10 : 6)) return false;
            uint32_t rel = rd24(t + off + 1);
            if (rel > n - off) return false;
            double rad = -(double)f2dot14(t + off + 4) * 3.14159265358979323846;
            float cs = (float)cos(rad), sn = (float)sin(rad);
            float cx = centered ? emx(t + off + 6) : 0.0f, cy = centered ? emy(t + off + 8) : 0.0f;
            fr.type = DWRITE_PAINT_TYPE_TRANSFORM_;
            fr.child_count = 1;
            fr.child_off[0] = off + rel;
            el->paintType = DWRITE_PAINT_TYPE_TRANSFORM_;
            el->paint.transform = { cs, sn, -sn, cs, cx - cx * cs + cy * sn, cy - cx * sn - cy * cs };
            return true;
        }
        case 28: case 29: case 30: case 31: { /* PaintSkew* */
            bool centered = (fmt >= 30);
            if (!need(centered ? 12 : 8)) return false;
            uint32_t rel = rd24(t + off + 1);
            if (rel > n - off) return false;
            float tx = (float)tan((double)f2dot14(t + off + 4) * 3.14159265358979323846);
            float ty = (float)tan((double)f2dot14(t + off + 6) * 3.14159265358979323846);
            float cx = centered ? emx(t + off + 8) : 0.0f, cy = centered ? emy(t + off + 10) : 0.0f;
            fr.type = DWRITE_PAINT_TYPE_TRANSFORM_;
            fr.child_count = 1;
            fr.child_off[0] = off + rel;
            el->paintType = DWRITE_PAINT_TYPE_TRANSFORM_;
            el->paint.transform = { 1, -ty, -tx, 1, cy * tx, cx * ty };
            return true;
        }
        case 32: { /* PaintComposite */
            if (!need(8)) return false;
            uint32_t src_rel = rd24(t + off + 1), dst_rel = rd24(t + off + 5);
            if (src_rel > n - off || dst_rel > n - off) return false;
            fr.type = DWRITE_PAINT_TYPE_COMPOSITE_;
            fr.child_count = 2;
            fr.child_off[0] = off + src_rel;
            fr.child_off[1] = off + dst_rel;
            el->paintType = DWRITE_PAINT_TYPE_COMPOSITE_;
            el->paint.composite.mode = t[off + 4];
            return true;
        }
        default: return false;
        }
    }
    bool child_offset_of(const V1Frame &parent, uint32_t idx, uint32_t *out_off) const
    {
        if (idx >= parent.child_count) return false;
        if (parent.type == DWRITE_PAINT_TYPE_LAYERS_) {
            size_t n = colr_tbl.size();
            if (!layer_list_off || (size_t)layer_list_off > n || n - (size_t)layer_list_off < 4) return false;
            uint32_t nl = rd32(colr_tbl.data() + layer_list_off);
            size_t max_nl = (n - (size_t)layer_list_off - 4) / 4;
            if ((size_t)nl > max_nl) return false;
            uint64_t li = (uint64_t)parent.layer_start + idx;
            if (li >= nl) return false;
            size_t pos = (size_t)layer_list_off + 4 + (size_t)li * 4;
            uint32_t rel = rd32(colr_tbl.data() + pos);
            uint64_t abs_off = (uint64_t)layer_list_off + rel;
            if (abs_off > n || abs_off > UINT32_MAX) return false;
            *out_off = (uint32_t)abs_off;
            return true;
        }
        if (idx < 2) { *out_off = parent.child_off[idx]; return true; }
        return false;
    }
    bool on_stack(uint32_t off, size_t limit) const
    {
        for (size_t i = 0; i < limit; i++) if (stack[i].offset == off) return true;
        return false;
    }
    int collect_v1_attrs(uint32_t root_off) const
    {
        int attrs = DWRITE_PAINT_ATTRIBUTES_NONE_;
        constexpr int ALL_ATTRS = (int)DWRITE_PAINT_ATTRIBUTES_USES_PALETTE_ | (int)DWRITE_PAINT_ATTRIBUTES_USES_TEXT_COLOR_;
        constexpr uint32_t kEmpty = UINT32_MAX;
        if (root_off == kEmpty) return attrs;
        std::vector<uint32_t> work, vis_tbl;
        if (!tt::try_vec_grow(work, 1) || !tt::try_vec_grow(vis_tbl, 16u)) return attrs;
        vis_tbl.assign(16u, kEmpty);
        size_t vis_used = 0;
        auto vis_add = [&](uint32_t key) -> int {
            size_t mask = vis_tbl.size() - 1u;
            size_t idx = (size_t)((key * 0x9E3779B1u) ^ (key >> 16)) & mask;
            while (vis_tbl[idx] != kEmpty) {
                if (vis_tbl[idx] == key) return 0;
                idx = (idx + 1u) & mask;
            }
            if (vis_used >= vis_tbl.size() - (vis_tbl.size() >> 2)) {
                size_t ncap = vis_tbl.size() * 2u;
                if (ncap <= vis_tbl.size()) return -1;
                std::vector<uint32_t> next;
                if (!tt::try_vec_grow(next, ncap)) return -1;
                next.assign(ncap, kEmpty);
                mask = ncap - 1u;
                for (uint32_t k : vis_tbl) {
                    if (k == kEmpty) continue;
                    size_t ni = (size_t)((k * 0x9E3779B1u) ^ (k >> 16)) & mask;
                    while (next[ni] != kEmpty) ni = (ni + 1u) & mask;
                    next[ni] = k;
                }
                vis_tbl.swap(next);
                idx = (size_t)((key * 0x9E3779B1u) ^ (key >> 16)) & mask;
                while (vis_tbl[idx] != kEmpty) idx = (idx + 1u) & mask;
            }
            vis_tbl[idx] = key;
            vis_used++;
            return 1;
        };
        vis_add(root_off);
        work.push_back(root_off);
        while (!work.empty() && attrs != ALL_ATTRS) {
            uint32_t off = work.back();
            work.pop_back();
            V1Frame fr;
            DWRITE_PAINT_ELEMENT_ tmp;
            if (!decode_v1_paint(off, fr, &tmp, &attrs)) continue;
            for (uint32_t i = 0; i < fr.child_count; i++) {
                uint32_t coff = 0;
                if (!child_offset_of(fr, i, &coff) || coff == kEmpty) continue;
                int ins = vis_add(coff);
                if (ins < 0) return attrs;
                if (ins == 0) continue;
                if (!tt::try_vec_grow(work, work.size() + 1)) return attrs;
                work.push_back(coff);
            }
        }
        return attrs;
    }
    void fill_child(size_t idx, DWRITE_PAINT_ELEMENT_ *el)
    {
        memset(el, 0, sizeof *el);
        el->paintType = DWRITE_PAINT_TYPE_SOLID_GLYPH_;
        const Layer &ly = cur_layers[idx];
        el->paint.solidGlyph.glyphIndex = ly.glyph;
        el->paint.solidGlyph.color = resolve_color(ly.color, 1.0f);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDWritePaintReader }); }
    HRESULT WINAPI SetCurrentGlyph(UINT32 glyph_index, DWRITE_PAINT_ELEMENT_ *paint_element, UINT32 struct_size,
        DWRITE_RECT_F_ *clip_box, DWRITE_PAINT_ATTRIBUTES_ *glyph_attributes) override
    {
        if (!paint_element || struct_size < sizeof(DWRITE_PAINT_ELEMENT_) || !tt_mem_writable(paint_element, sizeof(*paint_element)))
            return E_INVALIDARG;
        if (clip_box && !tt_mem_writable(clip_box, sizeof(*clip_box))) return E_INVALIDARG;
        if (glyph_attributes && !tt_mem_writable(glyph_attributes, sizeof(*glyph_attributes))) return E_INVALIDARG;
        DWRITE_PAINT_ELEMENT_ el_out{};
        DWRITE_RECT_F_ cb_out = { 0, 0, 0, 0 };
        DWRITE_PAINT_ATTRIBUTES_ attr_out = DWRITE_PAINT_ATTRIBUTES_NONE_;
        if (clip_box && !tt_probe_poke_copy(clip_box, &cb_out, sizeof(cb_out))) return E_INVALIDARG;
        if (glyph_attributes && !tt_probe_poke_copy(glyph_attributes, &attr_out, sizeof(attr_out))) return E_INVALIDARG;
        if (!tt_probe_poke_copy(paint_element, &el_out, sizeof(el_out))) return E_INVALIDARG;
        cur_layers.clear();
        stack.clear();
        has_glyph = false;
        is_v1 = false;
        depth = 0;
        child_idx = 0;
        UINT32 nglyphs = 0;
        uint32_t v1_root = 0;
        bool found_v1 = false;
        {
            tt::SysvScopedLock l(data->lock);
            nglyphs = (UINT32)data->face->num_glyphs;
            if (glyph_index >= nglyphs) return E_INVALIDARG;
            if (level >= DWRITE_PAINT_FEATURE_LEVEL_COLR_V1_) {
                ensure_colr_locked();
                found_v1 = find_v1_root(glyph_index, &v1_root);
            }
            if (!found_v1) {
                FT_LayerIterator it = {};
                FT_UInt lg = 0, ci = 0;
                while (FT_Get_Color_Glyph_Layer(data->face, glyph_index, &lg, &ci, &it)) {
                    if (!cur_layers.try_push_back({ (UINT16)lg, (UINT16)ci })) return E_OUTOFMEMORY;
                }
            }
        }
        load_palette();
        if (found_v1) {
            V1Frame root;
            int attrs = DWRITE_PAINT_ATTRIBUTES_NONE_;
            if (!decode_v1_paint(v1_root, root, &el_out, &attrs)) {
                el_out.paintType = DWRITE_PAINT_TYPE_NONE_;
                return tt_probe_poke_copy(paint_element, &el_out, sizeof(el_out)) ? S_OK : E_INVALIDARG;
            }
            if (!tt::try_vec_grow(stack, stack.size() + 1)) return E_OUTOFMEMORY;
            attr_out = (DWRITE_PAINT_ATTRIBUTES_)(attrs | collect_v1_attrs(v1_root));
            if (!tt_probe_poke_copy(paint_element, &el_out, sizeof(el_out))) return E_INVALIDARG;
            if (glyph_attributes && !tt_probe_poke_copy(glyph_attributes, &attr_out, sizeof(attr_out))) return E_INVALIDARG;
            stack.push_back(std::move(root));
            has_glyph = true;
            is_v1 = true;
            return S_OK;
        }
        if (cur_layers.empty()) {
            el_out.paintType = DWRITE_PAINT_TYPE_NONE_;
            return tt_probe_poke_copy(paint_element, &el_out, sizeof(el_out)) ? S_OK : E_INVALIDARG;
        }
        el_out.paintType = DWRITE_PAINT_TYPE_LAYERS_;
        el_out.paint.layers.childCount = (UINT32)cur_layers.size();
        if (glyph_attributes) {
            int attrs = DWRITE_PAINT_ATTRIBUTES_NONE_;
            for (const Layer &ly : cur_layers)
                attrs |= (ly.color == 0xFFFF) ? (int)DWRITE_PAINT_ATTRIBUTES_USES_TEXT_COLOR_ : (int)DWRITE_PAINT_ATTRIBUTES_USES_PALETTE_;
            attr_out = (DWRITE_PAINT_ATTRIBUTES_)attrs;
        }
        if (!tt_probe_poke_copy(paint_element, &el_out, sizeof(el_out))) return E_INVALIDARG;
        if (glyph_attributes && !tt_probe_poke_copy(glyph_attributes, &attr_out, sizeof(attr_out))) return E_INVALIDARG;
        has_glyph = true;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetTextColor(const DWRITE_COLOR_F_ *tc) override
    {
        DWRITE_COLOR_F_ c{};
        if (!tc || !tt_probe_peek_copy(&c, tc, sizeof(c))) return E_INVALIDARG;
        text_color = c;
        return S_OK;
    }
    HRESULT WINAPI SetColorPaletteIndex(UINT32 idx) override
    {
        palette_index = idx;
        custom_palette = false;
        load_palette();
        return S_OK;
    }
    HRESULT WINAPI SetCustomColorPalette(const DWRITE_COLOR_F_ *entries, UINT32 count) override
    {
        size_t cb = 0;
        if (count && (!entries || !tt::checked_mul((size_t)count, sizeof(DWRITE_COLOR_F_), &cb) || !tt_mem_readable(entries, cb)))
            return E_INVALIDARG;
        TryVec<DWRITE_COLOR_F_> next;
        if (count) {
            if (!next.try_resize(count)) return E_OUTOFMEMORY;
            if (!tt_probe_peek_copy(next.data(), entries, cb)) return E_INVALIDARG;
        }
        palette.swap(next);
        custom_palette = true;
        return S_OK;
    }
    HRESULT WINAPI MoveToFirstChild(DWRITE_PAINT_ELEMENT_ *el, UINT32 struct_size) override
    {
        if (!el || struct_size < sizeof(DWRITE_PAINT_ELEMENT_) || !tt_mem_writable(el, sizeof(*el))) return E_INVALIDARG;
        DWRITE_PAINT_ELEMENT_ local_el{};
        if (!has_glyph) { (void)tt_probe_poke_copy(el, &local_el, sizeof(local_el)); return DWRITE_E_NOFONT; }
        if (is_v1) {
            if (stack.empty()) { (void)tt_probe_poke_copy(el, &local_el, sizeof(local_el)); return DWRITE_E_NOFONT; }
            V1Frame &parent = stack[stack.size() - 1];
            uint32_t coff = 0;
            if (!child_offset_of(parent, 0, &coff) || on_stack(coff, stack.size())) {
                (void)tt_probe_poke_copy(el, &local_el, sizeof(local_el));
                return DWRITE_E_NOFONT;
            }
            V1Frame child;
            if (!decode_v1_paint(coff, child, &local_el, nullptr)) {
                DWRITE_PAINT_ELEMENT_ z{};
                (void)tt_probe_poke_copy(el, &z, sizeof(z));
                return DWRITE_E_NOFONT;
            }
            if (!tt::try_vec_grow(stack, stack.size() + 1)) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(el, &local_el, sizeof(local_el))) return E_INVALIDARG;
            stack[stack.size() - 1].child_index = 0;
            stack.push_back(std::move(child));
            return S_OK;
        }
        if (depth != 0 || cur_layers.empty()) { (void)tt_probe_poke_copy(el, &local_el, sizeof(local_el)); return DWRITE_E_NOFONT; }
        fill_child(0, &local_el);
        if (!tt_probe_poke_copy(el, &local_el, sizeof(local_el))) return E_INVALIDARG;
        depth = 1;
        child_idx = 0;
        return S_OK;
    }
    HRESULT WINAPI MoveToNextSibling(DWRITE_PAINT_ELEMENT_ *el, UINT32 struct_size) override
    {
        if (!el || struct_size < sizeof(DWRITE_PAINT_ELEMENT_) || !tt_mem_writable(el, sizeof(*el))) return E_INVALIDARG;
        DWRITE_PAINT_ELEMENT_ local_el{};
        if (!has_glyph) { (void)tt_probe_poke_copy(el, &local_el, sizeof(local_el)); return DWRITE_E_NOFONT; }
        if (is_v1) {
            if (stack.size() < 2) { (void)tt_probe_poke_copy(el, &local_el, sizeof(local_el)); return DWRITE_E_NOFONT; }
            V1Frame &parent = stack[stack.size() - 2];
            uint32_t next_i = parent.child_index + 1;
            uint32_t coff = 0;
            if (!child_offset_of(parent, next_i, &coff) || on_stack(coff, stack.size() - 1)) {
                (void)tt_probe_poke_copy(el, &local_el, sizeof(local_el));
                return DWRITE_E_NOFONT;
            }
            V1Frame sib;
            if (!decode_v1_paint(coff, sib, &local_el, nullptr)) {
                DWRITE_PAINT_ELEMENT_ z{};
                (void)tt_probe_poke_copy(el, &z, sizeof(z));
                return DWRITE_E_NOFONT;
            }
            if (!tt_probe_poke_copy(el, &local_el, sizeof(local_el))) return E_INVALIDARG;
            parent.child_index = next_i;
            stack[stack.size() - 1] = std::move(sib);
            return S_OK;
        }
        if (depth != 1 || child_idx + 1 >= cur_layers.size()) { (void)tt_probe_poke_copy(el, &local_el, sizeof(local_el)); return DWRITE_E_NOFONT; }
        fill_child(child_idx + 1, &local_el);
        if (!tt_probe_poke_copy(el, &local_el, sizeof(local_el))) return E_INVALIDARG;
        child_idx++;
        return S_OK;
    }
    HRESULT WINAPI MoveToParent() override
    {
        if (!has_glyph) return S_OK;
        if (is_v1) {
            if (stack.size() > 1) stack.pop_back();
            return S_OK;
        }
        if (depth == 0) return S_OK;
        depth--;
        return S_OK;
    }
    [[gnu::noinline]] HRESULT copy_gradient_stops_sysv(UINT32 first, UINT32 count, DWRITE_GRADIENT_STOP_ *stops)
    {
        size_t cb = 0;
        if (!stops || !tt::checked_mul((size_t)count, sizeof(*stops), &cb) || !tt_mem_writable(stops, cb))
            return E_INVALIDARG;
        if (!has_glyph || !is_v1 || stack.empty()) return E_INVALIDARG;
        const V1Frame &cur = stack[stack.size() - 1];
        size_t end = 0;
        if (!tt::checked_add((size_t)first, (size_t)count, &end) || end > cur.stops.size()) return E_INVALIDARG;
        constexpr UINT32 CHUNK = 64;
        DWRITE_GRADIENT_STOP_ buf[CHUNK];
        for (UINT32 off = 0, k = 0; off < count; off += k) {
            k = std::min(CHUNK, count - off);
            for (UINT32 i = 0; i < k; i++) {
                const RawStop &rs = cur.stops[first + off + i];
                buf[i].position = rs.pos;
                buf[i].color = resolve_color(rs.pal_idx, rs.alpha).value;
            }
            if (!tt_probe_poke_copy(stops + off, buf, (size_t)k * sizeof(*stops))) return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetGradientStops(UINT32 first, UINT32 count, DWRITE_GRADIENT_STOP_ *stops) override
    {
        if (count == 0) return S_OK;
        return copy_gradient_stops_sysv(first, count, stops);
    }
    [[gnu::noinline]] HRESULT copy_gradient_stop_colors_sysv(UINT32 first, UINT32 count, DWRITE_PAINT_COLOR_ *colors)
    {
        size_t cb = 0;
        if (!colors || !tt::checked_mul((size_t)count, sizeof(*colors), &cb) || !tt_mem_writable(colors, cb))
            return E_INVALIDARG;
        if (!has_glyph || !is_v1 || stack.empty()) return E_INVALIDARG;
        const V1Frame &cur = stack[stack.size() - 1];
        size_t end = 0;
        if (!tt::checked_add((size_t)first, (size_t)count, &end) || end > cur.stops.size()) return E_INVALIDARG;
        constexpr UINT32 CHUNK = 64;
        DWRITE_PAINT_COLOR_ buf[CHUNK] = {};
        for (UINT32 off = 0, k = 0; off < count; off += k) {
            k = std::min(CHUNK, count - off);
            for (UINT32 i = 0; i < k; i++) {
                const RawStop &rs = cur.stops[first + off + i];
                buf[i] = resolve_color(rs.pal_idx, rs.alpha);
            }
            if (!tt_probe_poke_copy(colors + off, buf, (size_t)k * sizeof(*colors))) return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetGradientStopColors(UINT32 first, UINT32 count, DWRITE_PAINT_COLOR_ *colors) override
    {
        if (count == 0) return S_OK;
        return copy_gradient_stop_colors_sysv(first, count, colors);
    }
};
} // namespace tt_dwrite_tables

HRESULT dwrite_translate_color_run1(FLOAT x, FLOAT y, const DWRITE_GLYPH_RUN_ *app_run, DWRITE_GLYPH_IMAGE_FORMATS_ desired_formats,
    DWRITE_PAINT_FEATURE_LEVEL_ feature_level, int measuring, const DWRITE_MATRIX_ *t, UINT32 palette, IDWriteColorGlyphRunEnumerator1 **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    if (t && !tt_mem_readable(t, sizeof(*t))) return E_INVALIDARG;
    DWRITE_GLYPH_RUN_ own;
    if (!app_run || !tt_peek_copy(&own, app_run, sizeof own)) return E_INVALIDARG;
    const DWRITE_GLYPH_RUN_ *run = &own;
    if (!run->fontFace || (run->glyphCount && !run->glyphIndices) || measuring < 0 || measuring > 2) return E_INVALIDARG;
    if (run->glyphCount) {
        size_t cb = 0;
        if (!tt::checked_mul((size_t)run->glyphCount, sizeof(UINT16), &cb)) return E_OUTOFMEMORY;
        if (!tt_mem_readable(run->glyphIndices, cb)) return E_INVALIDARG;
        if (run->glyphAdvances) {
            if (!tt::checked_mul((size_t)run->glyphCount, sizeof(FLOAT), &cb)) return E_OUTOFMEMORY;
            if (!tt_mem_readable(run->glyphAdvances, cb)) return E_INVALIDARG;
        }
        if (run->glyphOffsets) {
            if (!tt::checked_mul((size_t)run->glyphCount, sizeof(DWRITE_GLYPH_OFFSET_), &cb)) return E_OUTOFMEMORY;
            if (!tt_mem_readable(run->glyphOffsets, cb)) return E_INVALIDARG;
        }
    }
    if (!(desired_formats & (DWRITE_GLYPH_IMAGE_FORMATS_COLR_ | DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE_)))
        return DWRITE_E_NOCOLOR;
    std::shared_ptr<FaceData> d = dwrite_face_data(run->fontFace, nullptr);
    if (!d) return E_INVALIDARG;
    UINT32 palettes, entries;
    dwrite_palette_size(d.get(), &palettes, &entries);
    if (palette >= palettes || !dwrite_is_color_font(d.get())) return DWRITE_E_NOCOLOR;

    auto *raw = new (std::nothrow) tt_dwrite_tables::ColorRuns();
    if (!raw) return E_OUTOFMEMORY;
    tt::ComPtr<tt_dwrite_tables::ColorRuns> r(raw);
    tt::UnwindUndo raw_undo(raw, [](void *p) { static_cast<tt_dwrite_tables::ColorRuns *>(p)->Release(); });
    r->cur.base.glyphRun = *run;
    if (run->glyphCount) {
        if (!r->of.try_reserve(run->glyphCount) || !r->pen.try_reserve(run->glyphCount) ||
            !r->glyphs.try_resize(run->glyphCount))
            return E_OUTOFMEMORY;
        if (!tt_peek_copy(r->glyphs.data(), run->glyphIndices, (size_t)run->glyphCount * sizeof(UINT16)))
            return E_INVALIDARG;
        if (run->glyphOffsets) {
            if (!r->off.try_resize(run->glyphCount)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(r->off.data(), run->glyphOffsets, (size_t)run->glyphCount * sizeof(DWRITE_GLYPH_OFFSET_)))
                return E_INVALIDARG;
        }
        if (run->glyphAdvances) {
            if (!r->adv.try_resize(run->glyphCount)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(r->adv.data(), run->glyphAdvances, (size_t)run->glyphCount * sizeof(FLOAT)))
                return E_INVALIDARG;
        }
    }
    r->measuring_mode = measuring;
    r->image_format = (desired_formats & DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE_) && feature_level != DWRITE_PAINT_FEATURE_LEVEL_NONE_
        ? DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE_ : DWRITE_GLYPH_IMAGE_FORMATS_COLR_;
    bool color = false;
    {
        tt::SysvScopedLock l(d->lock);
        for (UINT16 g : r->glyphs) {
            auto lit = r->layers.find(g);
            bool is_new = (lit == r->layers.end());
            if (is_new) {
                if (!tt::try_hash_insert_probe(r->layers)) return E_OUTOFMEMORY;
                lit = r->layers.try_emplace(g).first;
            }
            TryVec<tt_dwrite_tables::Layer> &v = lit->second;
            if (is_new) {
                FT_LayerIterator it = {};
                FT_UInt lg = 0, ci = 0;
                while (FT_Get_Color_Glyph_Layer(d->face, g, &lg, &ci, &it)) {
                    if (!v.try_push_back({ (UINT16)lg, (UINT16)ci })) return E_OUTOFMEMORY;
                }
                if (v.empty()) {
                    if (!v.try_push_back({ g, 0xFFFF })) return E_OUTOFMEMORY;
                } else color = true;
                r->depth = std::max(r->depth, v.size());
            }
            if (!r->of.try_push_back(&v)) return E_OUTOFMEMORY;   /* map nodes do not move */
        }
    }
    if (!color) return DWRITE_E_NOCOLOR;   /* the caller draws the run as it is */
    HRESULT hr;
    if (!r->palette.try_resize(entries)) return E_OUTOFMEMORY;
    if ((hr = dwrite_palette_entries(d.get(), palette, 0, entries, r->palette.data()))) return hr;
    d.reset();   /* drop FaceData before guest AppCalls so SEH unwind cannot leak it */
    if (!run->glyphAdvances) {
        own.glyphIndices = r->glyphs.data();
        if ((hr = dwrite_run_advances_into(run, measuring, 1.0f, t, r->adv))) return hr;
    }
    FLOAT pen = 0;
    if (!r->pen.try_reserve(r->adv.size())) return E_OUTOFMEMORY;
    for (FLOAT a : r->adv) { if (!r->pen.try_push_back(pen)) return E_OUTOFMEMORY; pen += run->bidiLevel & 1 ? -a : a; }
    r->x = x; r->y = y;
    {
        auto align8 = [](size_t v, size_t *out_v) {
            if (v > SIZE_MAX - 7u) return false;
            *out_v = (v + 7u) & ~(size_t)7u;
            return true;
        };
        size_t ng = r->glyphs.size(), na = r->adv.size(), no = r->off.size();
        size_t off_g = 0, off_a = 0, off_o = 0, b_g = 0, b_a = 0, b_o = 0, tmp = 0, total = 0;
        if (!align8(sizeof(DWRITE_COLOR_GLYPH_RUN1_), &off_g) ||
            !tt::checked_mul(ng, sizeof(UINT16), &b_g) ||
            !tt::checked_add(off_g, b_g, &tmp) || !align8(tmp, &off_a) ||
            !tt::checked_mul(na, sizeof(FLOAT), &b_a) ||
            !tt::checked_add(off_a, b_a, &tmp) || !align8(tmp, &off_o) ||
            !tt::checked_mul(no, sizeof(DWRITE_GLYPH_OFFSET_), &b_o) ||
            !tt::checked_add(off_o, b_o, &total))
            return E_OUTOFMEMORY;
        BYTE *slab = static_cast<BYTE *>(tt_heap_alloc(total, true));
        if (!slab) return E_OUTOFMEMORY;
        r->g_slab = slab;
        r->g_cur = reinterpret_cast<DWRITE_COLOR_GLYPH_RUN1_ *>(slab);
        r->g_cur_glyphs = ng ? reinterpret_cast<UINT16 *>(slab + off_g) : nullptr;
        r->g_adv = na ? reinterpret_cast<FLOAT *>(slab + off_a) : nullptr;
        r->g_off = no ? reinterpret_cast<DWRITE_GLYPH_OFFSET_ *>(slab + off_o) : nullptr;
        *r->g_cur = r->cur;
        if (b_a) memcpy(r->g_adv, r->adv.data(), b_a);
        if (b_o) memcpy(r->g_off, r->off.data(), b_o);
    }
    if (!tt_probe_com_iface(run->fontFace, 3, true)) return E_INVALIDARG;
    { tt::AppCall app; run->fontFace->AddRef(); }
    raw->face = run->fontFace;
    raw->AddRef();
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IDWriteColorGlyphRunEnumerator1 *>(raw))) {
        raw->Release();
        return E_INVALIDARG;
    }
    raw_undo.end();
    return S_OK;
}

HRESULT dwrite_translate_color_run(FLOAT x, FLOAT y, const DWRITE_GLYPH_RUN_ *run, int measuring, const DWRITE_MATRIX_ *t, UINT32 palette, IDWriteColorGlyphRunEnumerator **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    IDWriteColorGlyphRunEnumerator1 *e1 = nullptr;
    HRESULT hr = dwrite_translate_color_run1(x, y, run, DWRITE_GLYPH_IMAGE_FORMATS_COLR_, DWRITE_PAINT_FEATURE_LEVEL_NONE_, measuring, t, palette, &e1);
    if (e1) {
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IDWriteColorGlyphRunEnumerator *>(e1))) {
            e1->Release();
            return E_INVALIDARG;
        }
    }
    return hr;
}

DWRITE_GLYPH_IMAGE_FORMATS_ dwrite_face_image_formats(FaceData *d)
{
    int fmt = DWRITE_GLYPH_IMAGE_FORMATS_NONE_;
    tt::SysvScopedLock l(d->lock);
    auto has_tbl = [&](FT_ULong tag, FT_ULong *out_len = nullptr) {
        FT_ULong len = 0;
        bool ok = !FT_Load_Sfnt_Table(d->face, tag, 0, nullptr, &len) && len > 0;
        if (out_len) *out_len = ok ? len : 0;
        return ok;
    };
    if (has_tbl(0x676C7966 /* 'glyf' */)) fmt |= DWRITE_GLYPH_IMAGE_FORMATS_TRUETYPE_;
    if (has_tbl(0x43464620 /* 'CFF ' */) || has_tbl(0x43464632 /* 'CFF2' */)) fmt |= DWRITE_GLYPH_IMAGE_FORMATS_CFF_;
    FT_ULong len = 0;
    if (has_tbl(0x434F4C52 /* 'COLR' */, &len)) {
        fmt |= DWRITE_GLYPH_IMAGE_FORMATS_COLR_;
        if (len >= 2) {
            uint8_t ver[2] = {};
            FT_ULong vlen = 2;
            if (!FT_Load_Sfnt_Table(d->face, 0x434F4C52, 0, ver, &vlen) && (((uint16_t)ver[0] << 8) | ver[1]) == 1)
                fmt |= DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE_;
        }
    }
    if (has_tbl(0x53564720 /* 'SVG ' */)) fmt |= DWRITE_GLYPH_IMAGE_FORMATS_SVG_;
    if (has_tbl(0x73626978 /* 'sbix' */)) fmt |= DWRITE_GLYPH_IMAGE_FORMATS_PNG_;
    if (has_tbl(0x43424C43 /* 'CBLC' */, &len) && len >= 8) {
        uint8_t hdr[8] = {};
        FT_ULong hlen = 8;
        if (!FT_Load_Sfnt_Table(d->face, 0x43424C43, 0, hdr, &hlen) && hlen == 8) {
            uint32_t nsizes = ((uint32_t)hdr[4] << 24) | ((uint32_t)hdr[5] << 16) | ((uint32_t)hdr[6] << 8) | hdr[7];
            uint32_t max_sizes = (uint32_t)std::min<uint64_t>(nsizes, (len - 8u) / 48u);
            uint64_t need = 8u + (uint64_t)max_sizes * 48u;
            if (max_sizes && need <= SIZE_MAX) {
                uint8_t *cblc = (uint8_t *)malloc((size_t)need);
                if (cblc) {
                    FT_ULong rlen = (FT_ULong)need;
                    if (!FT_Load_Sfnt_Table(d->face, 0x43424C43, 0, cblc, &rlen) && rlen >= 8) {
                        for (uint32_t i = 0; i < max_sizes && 8u + ((uint64_t)i + 1u) * 48u <= rlen; i++) {
                            uint8_t bpp = cblc[8u + (size_t)i * 48u + 46u];
                            if (bpp == 1 || bpp == 2 || bpp == 4 || bpp == 8) fmt |= DWRITE_GLYPH_IMAGE_FORMATS_PNG_;
                            else if (bpp == 32) fmt |= DWRITE_GLYPH_IMAGE_FORMATS_PREMULTIPLIED_B8G8R8A8_;
                        }
                    }
                    free(cblc);
                }
            }
        }
    }
    return (DWRITE_GLYPH_IMAGE_FORMATS_)fmt;
}

DWRITE_GLYPH_IMAGE_FORMATS_ dwrite_glyph_image_formats(FaceData *d, UINT16 glyph)
{
    int fmt = DWRITE_GLYPH_IMAGE_FORMATS_NONE_;
    tt::SysvScopedLock l(d->lock);
    if (glyph >= (UINT32)d->face->num_glyphs) return DWRITE_GLYPH_IMAGE_FORMATS_NONE_;
    const char *ff = FT_Get_Font_Format(d->face);
    if (ff && !strcmp(ff, "CFF")) fmt |= DWRITE_GLYPH_IMAGE_FORMATS_CFF_;
    else fmt |= DWRITE_GLYPH_IMAGE_FORMATS_TRUETYPE_;
    if (palettes_locked(d).num_palettes) {
        FT_LayerIterator it = {};
        FT_UInt lg = 0, ci = 0;
        if (FT_Get_Color_Glyph_Layer(d->face, glyph, &lg, &ci, &it))
            fmt |= DWRITE_GLYPH_IMAGE_FORMATS_COLR_ | DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE_;
    }
    return (DWRITE_GLYPH_IMAGE_FORMATS_)fmt;
}

DWRITE_PAINT_FEATURE_LEVEL_ dwrite_face_paint_feature_level(FaceData *d)
{
    tt::SysvScopedLock l(d->lock);
    if (!palettes_locked(d).num_palettes) return DWRITE_PAINT_FEATURE_LEVEL_NONE_;
    FT_ULong len = 0;
    if (FT_Load_Sfnt_Table(d->face, 0x434F4C52 /* COLR */, 0, nullptr, &len) || len < 2) return DWRITE_PAINT_FEATURE_LEVEL_NONE_;
    uint8_t ver[2] = {};
    FT_ULong n = 2;
    if (FT_Load_Sfnt_Table(d->face, 0x434F4C52, 0, ver, &n)) return DWRITE_PAINT_FEATURE_LEVEL_NONE_;
    uint16_t v = (uint16_t)((ver[0] << 8) | ver[1]);
    return v >= 1 ? DWRITE_PAINT_FEATURE_LEVEL_COLR_V1_ : DWRITE_PAINT_FEATURE_LEVEL_COLR_V0_;
}

HRESULT dwrite_create_paint_reader(std::shared_ptr<FaceData> d, DWRITE_PAINT_FEATURE_LEVEL_ level, IDWritePaintReader **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG;
    if (!d) return E_INVALIDARG;
    auto *r = new (std::nothrow) tt_dwrite_tables::PaintReader();
    if (!r) return E_OUTOFMEMORY;
    r->data = std::move(d);
    r->level = level;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<IDWritePaintReader *>(r))) {
        r->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

/* ================================================================== DirectWrite 3 face metadata */

void dwrite_face_style_props(FaceData *d, int *weight, int *stretch, int *style)
{
    int w = 400, st = 5, sl = 0;
    {
        tt::SysvScopedLock l(d->lock);
        FT_Face f = d->face;
        const TT_OS2 *o = os2_of(f);
        w = o && o->usWeightClass ? (int)o->usWeightClass : (f->style_flags & FT_STYLE_FLAG_BOLD ? 700 : 400);
        if (w < 1) w = 1;
        if (w > 999) w = 999;
        st = o && o->usWidthClass >= 1 && o->usWidthClass <= 9 ? (int)o->usWidthClass : 5;
        if (o && (o->fsSelection & 0x0200)) sl = 1; /* OBLIQUE */
        else if ((o && (o->fsSelection & 0x0001)) || (f->style_flags & FT_STYLE_FLAG_ITALIC)) sl = 2; /* ITALIC */
    }
    if (weight) *weight = w;
    if (stretch) *stretch = st;
    if (style) *style = sl;
}

void dwrite_face_font_signature(FaceData *d, FONTSIGNATURE_ *sig)
{
    if (!sig || !tt_mem_writable(sig, sizeof(*sig))) return;
    FONTSIGNATURE_ out = {};
    {
        tt::SysvScopedLock l(d->lock);
        const TT_OS2 *o = os2_of(d->face);
        if (o) {
            out.fsUsb[0] = (DWORD)o->ulUnicodeRange1;
            out.fsUsb[1] = (DWORD)o->ulUnicodeRange2;
            out.fsUsb[2] = (DWORD)o->ulUnicodeRange3;
            out.fsUsb[3] = (DWORD)o->ulUnicodeRange4;
            if (o->version >= 1) {
                out.fsCsb[0] = (DWORD)o->ulCodePageRange1;
                out.fsCsb[1] = (DWORD)o->ulCodePageRange2;
            }
        }
    }
    (void)tt_probe_poke_copy(sig, &out, sizeof(out));
}

namespace {
std::u16string lcid_to_locale(UINT16 lcid)
{
    switch (lcid) {
    case 0x0409: return u"en-us";
    case 0x0809: return u"en-gb";
    case 0x0c09: return u"en-au";
    case 0x1009: return u"en-ca";
    case 0x0407: return u"de-de";
    case 0x0807: return u"de-ch";
    case 0x0c07: return u"de-at";
    case 0x040c: return u"fr-fr";
    case 0x0c0c: return u"fr-ca";
    case 0x040a: return u"es-es";
    case 0x080a: return u"es-mx";
    case 0x0410: return u"it-it";
    case 0x0411: return u"ja-jp";
    case 0x0412: return u"ko-kr";
    case 0x0804: return u"zh-cn";
    case 0x0404: return u"zh-tw";
    case 0x0c04: return u"zh-hk";
    case 0x0419: return u"ru-ru";
    case 0x0422: return u"uk-ua";
    case 0x0416: return u"pt-br";
    case 0x0816: return u"pt-pt";
    case 0x0413: return u"nl-nl";
    case 0x0415: return u"pl-pl";
    case 0x0405: return u"cs-cz";
    case 0x040e: return u"hu-hu";
    case 0x0418: return u"ro-ro";
    case 0x0408: return u"el-gr";
    case 0x0406: return u"da-dk";
    case 0x040b: return u"fi-fi";
    case 0x0414: return u"nb-no";
    case 0x041d: return u"sv-se";
    case 0x041f: return u"tr-tr";
    case 0x0401: return u"ar-sa";
    case 0x040d: return u"he-il";
    case 0x041e: return u"th-th";
    case 0x042a: return u"vi-vn";
    default: return {};
    }
}
std::u16string utf8_to_u16(const char *s)
{
    if (!s || !*s) return {};
    WCHAR *w = tt_u2w(s, -1);
    if (!w) return {};
    size_t n = 0;
    while (w[n]) n++;
    std::u16string r;
    if (tt::try_str_reserve(r, n)) r.assign((const char16_t *)w, n);
    free(w);
    return r;
}
/* Read all localized entries for one OpenType SFNT name_id (caller holds d->lock). */
std::vector<std::pair<std::u16string, std::u16string>> sfnt_names_locked(FT_Face f, UINT16 name_id)
{
    std::vector<std::pair<std::u16string, std::u16string>> ms, mac;
    std::u16string unknown_ms;
    FT_UInt count = FT_Get_Sfnt_Name_Count(f);
    for (FT_UInt i = 0; i < count; i++) {
        FT_SfntName sn;
        if (FT_Get_Sfnt_Name(f, i, &sn) || sn.name_id != name_id || !sn.string || !sn.string_len) continue;
        if (sn.platform_id == TT_PLATFORM_MICROSOFT &&
            (sn.encoding_id == TT_MS_ID_UNICODE_CS || sn.encoding_id == TT_MS_ID_SYMBOL_CS) && (sn.string_len & 1) == 0) {
            std::u16string val;
            if (!tt::try_str_reserve(val, sn.string_len / 2)) continue;
            for (FT_UInt k = 0; k + 1 < sn.string_len; k += 2) {
                char16_t ch = (char16_t)(((unsigned)sn.string[k] << 8) | sn.string[k + 1]);
                if (ch) val.push_back(ch);
            }
            if (val.empty()) continue;
            std::u16string loc = lcid_to_locale(sn.language_id);
            if (loc.empty()) {
                if (unknown_ms.empty()) unknown_ms = std::move(val);
                continue;
            }
            bool dup = false;
            for (const auto &e : ms) if (e.first == loc) { dup = true; break; }
            if (!dup && tt::try_vec_grow(ms, ms.size() + 1u)) ms.push_back({ std::move(loc), std::move(val) });
        } else if (sn.platform_id == TT_PLATFORM_MACINTOSH && sn.encoding_id == TT_MAC_ID_ROMAN && sn.language_id == 0) {
            std::u16string val;
            if (!tt::try_str_reserve(val, sn.string_len)) continue;
            for (FT_UInt k = 0; k < sn.string_len; k++) if (sn.string[k]) val.push_back((char16_t)sn.string[k]);
            if (!val.empty() && mac.empty() && tt::try_vec_grow(mac, 1u)) mac.push_back({ u"en-us", std::move(val) });
        }
    }
    if (!ms.empty()) return ms;
    if (!unknown_ms.empty()) {
        std::vector<std::pair<std::u16string, std::u16string>> out;
        if (tt::try_vec_grow(out, 1u)) out.push_back({ u"en-us", std::move(unknown_ms) });
        return out;
    }
    return mac;
}
} // namespace

std::vector<std::pair<std::u16string, std::u16string>> dwrite_face_info_strings(FaceData *d, int info_id)
{
    int sfnt_id = -1;
    switch (info_id) {
    case 1: sfnt_id = TT_NAME_ID_COPYRIGHT; break;
    case 2: sfnt_id = TT_NAME_ID_VERSION_STRING; break;
    case 3: sfnt_id = TT_NAME_ID_TRADEMARK; break;
    case 4: sfnt_id = TT_NAME_ID_MANUFACTURER; break;
    case 5: sfnt_id = TT_NAME_ID_DESIGNER; break;
    case 6: sfnt_id = TT_NAME_ID_DESIGNER_URL; break;
    case 7: sfnt_id = TT_NAME_ID_DESCRIPTION; break;
    case 8: sfnt_id = TT_NAME_ID_VENDOR_URL; break;
    case 9: sfnt_id = TT_NAME_ID_LICENSE; break;
    case 10: sfnt_id = TT_NAME_ID_LICENSE_URL; break;
    case 11: sfnt_id = TT_NAME_ID_FONT_FAMILY; break;
    case 12: sfnt_id = TT_NAME_ID_FONT_SUBFAMILY; break;
    case 13: sfnt_id = TT_NAME_ID_TYPOGRAPHIC_FAMILY; break;
    case 14: sfnt_id = TT_NAME_ID_TYPOGRAPHIC_SUBFAMILY; break;
    case 15: sfnt_id = TT_NAME_ID_SAMPLE_TEXT; break;
    case 16: sfnt_id = TT_NAME_ID_FULL_NAME; break;
    case 17: sfnt_id = TT_NAME_ID_PS_NAME; break;
    case 18: sfnt_id = TT_NAME_ID_CID_FINDFONT_NAME; break;
    case 19: sfnt_id = TT_NAME_ID_WWS_FAMILY; break;
    default: return {};
    }
    const char *fb1 = nullptr;
    const char *fb2 = nullptr;
    std::vector<std::pair<std::u16string, std::u16string>> r;
    {
        tt::SysvScopedLock l(d->lock);
        r = sfnt_names_locked(d->face, (UINT16)sfnt_id);
        if (!r.empty()) return r;
        /* Fallback to FreeType strings when the font has no explicit SFNT name entry */
        if (info_id == 11 || info_id == 13 || info_id == 19) fb1 = d->face->family_name;
        else if (info_id == 12 || info_id == 14) fb1 = d->face->style_name ? d->face->style_name : "Regular";
        else if (info_id == 16) { fb1 = d->face->family_name; fb2 = d->face->style_name; }
        else if (info_id == 17) fb1 = FT_Get_Postscript_Name(d->face);
    }
    std::u16string fb;
    if (info_id == 16) {
        std::u16string fam = utf8_to_u16(fb1), st = utf8_to_u16(fb2);
        if (fam.empty()) fb = std::move(st);
        else if (st.empty()) fb = std::move(fam);
        else {
            size_t total = 0;
            if (!__builtin_add_overflow(fam.size(), st.size(), &total) &&
                !__builtin_add_overflow(total, (size_t)1u, &total) &&
                tt::try_str_reserve(fb, total)) {
                fb.append(fam);
                fb.push_back(u' ');
                fb.append(st);
            }
        }
    } else if (fb1) {
        fb = utf8_to_u16(fb1);
    }
    if (!fb.empty() && tt::try_vec_grow(r, 1u)) r.push_back({ u"en-us", std::move(fb) });
    return r;
}

std::vector<std::pair<std::u16string, std::u16string>> dwrite_face_family_names(FaceData *d)
{
    const char *fam = nullptr;
    {
        tt::SysvScopedLock l(d->lock);
        for (UINT16 id : { (UINT16)TT_NAME_ID_WWS_FAMILY, (UINT16)TT_NAME_ID_TYPOGRAPHIC_FAMILY, (UINT16)TT_NAME_ID_FONT_FAMILY }) {
            auto r = sfnt_names_locked(d->face, id);
            if (!r.empty()) return r;
        }
        fam = d->face->family_name;
    }
    std::u16string fb = utf8_to_u16(fam);
    if (fb.empty()) fb = u"Unknown";
    std::vector<std::pair<std::u16string, std::u16string>> out;
    if (tt::try_vec_grow(out, 1u)) out.push_back({ u"en-us", std::move(fb) });
    return out;
}

std::vector<std::pair<std::u16string, std::u16string>> dwrite_face_face_names(FaceData *d)
{
    const char *st = nullptr;
    {
        tt::SysvScopedLock l(d->lock);
        for (UINT16 id : { (UINT16)TT_NAME_ID_WWS_SUBFAMILY, (UINT16)TT_NAME_ID_TYPOGRAPHIC_SUBFAMILY, (UINT16)TT_NAME_ID_FONT_SUBFAMILY }) {
            auto r = sfnt_names_locked(d->face, id);
            if (!r.empty()) return r;
        }
        st = d->face->style_name;
    }
    std::u16string fb = utf8_to_u16(st);
    if (fb.empty()) fb = u"Regular";
    std::vector<std::pair<std::u16string, std::u16string>> out;
    if (tt::try_vec_grow(out, 1u)) out.push_back({ u"en-us", std::move(fb) });
    return out;
}

std::vector<std::pair<std::u16string, std::u16string>> dwrite_face_family_names_model(FaceData *d, DWRITE_FONT_FAMILY_MODEL_ model)
{
    if (model == DWRITE_FONT_FAMILY_MODEL_WEIGHT_STRETCH_STYLE_) return dwrite_face_family_names(d);
    const char *fam = nullptr;
    {
        tt::SysvScopedLock l(d->lock);
        for (UINT16 id : { (UINT16)TT_NAME_ID_TYPOGRAPHIC_FAMILY, (UINT16)TT_NAME_ID_FONT_FAMILY }) {
            auto r = sfnt_names_locked(d->face, id);
            if (!r.empty()) return r;
        }
        fam = d->face->family_name;
    }
    std::u16string fb = utf8_to_u16(fam);
    if (fb.empty()) fb = u"Unknown";
    std::vector<std::pair<std::u16string, std::u16string>> out;
    if (tt::try_vec_grow(out, 1u)) out.push_back({ u"en-us", std::move(fb) });
    return out;
}

std::vector<std::pair<std::u16string, std::u16string>> dwrite_face_face_names_model(FaceData *d, DWRITE_FONT_FAMILY_MODEL_ model)
{
    if (model == DWRITE_FONT_FAMILY_MODEL_WEIGHT_STRETCH_STYLE_) return dwrite_face_face_names(d);
    const char *st = nullptr;
    {
        tt::SysvScopedLock l(d->lock);
        for (UINT16 id : { (UINT16)TT_NAME_ID_TYPOGRAPHIC_SUBFAMILY, (UINT16)TT_NAME_ID_FONT_SUBFAMILY }) {
            auto r = sfnt_names_locked(d->face, id);
            if (!r.empty()) return r;
        }
        st = d->face->style_name;
    }
    std::u16string fb = utf8_to_u16(st);
    if (fb.empty()) fb = u"Regular";
    std::vector<std::pair<std::u16string, std::u16string>> out;
    if (tt::try_vec_grow(out, 1u)) out.push_back({ u"en-us", std::move(fb) });
    return out;
}

std::vector<std::pair<std::u16string, std::u16string>> dwrite_sfnt_name_by_id(FaceData *d, UINT16 name_id)
{
    tt::SysvScopedLock l(d->lock);
    return sfnt_names_locked(d->face, name_id);
}

FLOAT dwrite_stretch_to_width(int stretch)
{
    static const FLOAT tbl[9] = { 50.0f, 62.5f, 75.0f, 87.5f, 100.0f, 112.5f, 125.0f, 150.0f, 200.0f };
    if (stretch < 1) stretch = 1;
    if (stretch > 9) stretch = 9;
    return tbl[stretch - 1];
}

int dwrite_width_to_stretch(FLOAT width)
{
    static const FLOAT tbl[9] = { 50.0f, 62.5f, 75.0f, 87.5f, 100.0f, 112.5f, 125.0f, 150.0f, 200.0f };
    int best = 5;
    FLOAT best_d = 1e9f;
    for (int i = 0; i < 9; i++) {
        FLOAT diff = fabsf(width - tbl[i]);
        if (diff < best_d) { best_d = diff; best = i + 1; }
    }
    return best;
}

void dwrite_axes_to_wss(const DWRITE_FONT_AXIS_VALUE_ *vals, UINT32 n, int *weight, int *stretch, int *style)
{
    int w = weight ? *weight : 400;
    int st = stretch ? *stretch : 5;
    int sl = style ? *style : 0;
    bool ital_on = false;
    constexpr UINT32 CHUNK = 64;
    DWRITE_FONT_AXIS_VALUE_ buf[CHUNK];
    for (UINT32 off = 0, k = 0; vals && off < n; off += k) {
        k = std::min(CHUNK, n - off);
        if (!tt_probe_peek_copy(buf, vals + off, (size_t)k * sizeof(*vals))) break;
        for (UINT32 i = 0; i < k; i++) {
            FLOAT v = buf[i].value;
            if (!isfinite(v)) continue;
            switch (buf[i].axisTag) {
            case DWRITE_FONT_AXIS_TAG_WEIGHT_:
                w = (int)std::clamp<FLOAT>(roundf(v), 1.0f, 999.0f);
                break;
            case DWRITE_FONT_AXIS_TAG_WIDTH_:
                st = dwrite_width_to_stretch(v);
                break;
            case DWRITE_FONT_AXIS_TAG_ITALIC_:
                if (v >= 0.5f) { sl = 2; ital_on = true; }
                else if (sl == 2) sl = 0;
                break;
            case DWRITE_FONT_AXIS_TAG_SLANT_:
                if (fabsf(v) >= 1.0f) { if (!ital_on && sl != 2) sl = 1; }
                else if (!ital_on && sl == 1) sl = 0;
                break;
            default: break;
            }
        }
    }
    if (weight) *weight = w;
    if (stretch) *stretch = st;
    if (style) *style = sl;
}

UINT32 dwrite_wss_to_axes(const DWRITE_FONT_AXIS_VALUE_ *in_vals, UINT32 in_count, int weight, int stretch, int style, FLOAT size, DWRITE_FONT_AXIS_VALUE_ *out_vals)
{
    size_t cb = 0;
    if (in_count && (!in_vals || !tt::checked_mul((size_t)in_count, sizeof(DWRITE_FONT_AXIS_VALUE_), &cb) || !tt_mem_readable(in_vals, cb)))
        return 0;
    bool has_w = false, has_wd = false, has_sl = false, has_it = false, has_op = false;
    constexpr UINT32 CHUNK = 64;
    DWRITE_FONT_AXIS_VALUE_ snap[CHUNK];
    for (UINT32 off = 0, k = 0; in_vals && off < in_count; off += k) {
        k = std::min(CHUNK, in_count - off);
        if (!tt_probe_peek_copy(snap, in_vals + off, (size_t)k * sizeof(*in_vals))) return 0;
        for (UINT32 i = 0; i < k; i++) {
            switch (snap[i].axisTag) {
            case DWRITE_FONT_AXIS_TAG_WEIGHT_: has_w = true; break;
            case DWRITE_FONT_AXIS_TAG_WIDTH_: has_wd = true; break;
            case DWRITE_FONT_AXIS_TAG_SLANT_: has_sl = true; break;
            case DWRITE_FONT_AXIS_TAG_ITALIC_: has_it = true; break;
            case DWRITE_FONT_AXIS_TAG_OPTICAL_SIZE_: has_op = true; break;
            default: break;
            }
        }
    }
    DWRITE_FONT_AXIS_VALUE_ buf[5];
    UINT32 n = 0;
    if (!has_w && weight > 0)
        buf[n++] = { DWRITE_FONT_AXIS_TAG_WEIGHT_, (FLOAT)weight };
    if (!has_wd && stretch >= 1 && stretch <= 9)
        buf[n++] = { DWRITE_FONT_AXIS_TAG_WIDTH_, dwrite_stretch_to_width(stretch) };
    if (!has_sl && !has_it) {
        if (style == 2 /* ITALIC */) {
            buf[n++] = { DWRITE_FONT_AXIS_TAG_ITALIC_, 1.0f };
        } else if (style == 1 /* OBLIQUE */) {
            buf[n++] = { DWRITE_FONT_AXIS_TAG_SLANT_, -20.0f };
        } else {
            buf[n++] = { DWRITE_FONT_AXIS_TAG_ITALIC_, 0.0f };
            buf[n++] = { DWRITE_FONT_AXIS_TAG_SLANT_, 0.0f };
        }
    }
    if (size > 0.0f && !has_op)
        buf[n++] = { DWRITE_FONT_AXIS_TAG_OPTICAL_SIZE_, size };
    if (out_vals && n) {
        if (!tt_probe_poke_copy(out_vals, buf, (size_t)n * sizeof(DWRITE_FONT_AXIS_VALUE_))) return 0;
    }
    return n;
}

void dwrite_face_axes(FaceData *d, std::vector<DWriteAxisInfo> &axes, bool *has_variations)
{
    axes.clear();
    bool var = false;
    int w = 400, st = 5, sl = 0;
    dwrite_face_style_props(d, &w, &st, &sl);
    auto swap_tag = [](FT_ULong t) -> UINT32 {
        return (UINT32)(((t & 0xFFu) << 24) | ((t & 0xFF00u) << 8) | ((t >> 8) & 0xFF00u) | ((t >> 24) & 0xFFu));
    };
    {
        tt::SysvScopedLock l(d->lock);
        FT_MM_Var *mm = nullptr;
        if (FT_HAS_MULTIPLE_MASTERS(d->face) && !FT_Get_MM_Var(d->face, &mm) && mm) {
            var = mm->num_axis > 0;
            size_t need = 0;
            if (!__builtin_add_overflow((size_t)mm->num_axis, (size_t)4u, &need) &&
                tt::try_vec_grow(axes, need)) {
                for (FT_UInt i = 0; i < mm->num_axis; i++) {
                    const FT_Var_Axis &a = mm->axis[i];
                    FT_UInt flags = 0;
                    FT_Get_Var_Axis_Flags(mm, i, &flags);
                    DWriteAxisInfo info;
                    info.tag = swap_tag(a.tag);
                    info.min_val = (FLOAT)(a.minimum / 65536.0);
                    info.def_val = (FLOAT)(a.def / 65536.0);
                    info.max_val = (FLOAT)(a.maximum / 65536.0);
                    int at = DWRITE_FONT_AXIS_ATTRIBUTES_VARIABLE_;
                    if (flags & FT_VAR_AXIS_FLAG_HIDDEN) at |= DWRITE_FONT_AXIS_ATTRIBUTES_HIDDEN_;
                    info.attrs = (DWRITE_FONT_AXIS_ATTRIBUTES_)at;
                    info.name_id = (UINT16)a.strid;
                    axes.push_back(info);
                }
            }
            FT_Done_MM_Var(d->lib, mm);
        }
    }
    auto ensure_axis = [&](UINT32 tag, FLOAT val) {
        for (const auto &a : axes) if (a.tag == tag) return;
        if (!tt::try_vec_grow(axes, axes.size() + 1u)) return;
        axes.push_back({ tag, val, val, val, DWRITE_FONT_AXIS_ATTRIBUTES_NONE_, 0 });
    };
    ensure_axis(DWRITE_FONT_AXIS_TAG_WEIGHT_, (FLOAT)w);
    ensure_axis(DWRITE_FONT_AXIS_TAG_WIDTH_, dwrite_stretch_to_width(st));
    ensure_axis(DWRITE_FONT_AXIS_TAG_SLANT_, sl == 1 ? -20.0f : 0.0f);
    ensure_axis(DWRITE_FONT_AXIS_TAG_ITALIC_, sl == 2 ? 1.0f : 0.0f);
    if (has_variations) *has_variations = var;
}
