/* gdi_misc.cpp: palette and brush odds and ends, DIB colour tables, bounds, metafiles, printing, system colours, the exports (split from gdi.cpp) */
#include "gdi_internal.h"
#include "gamma.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include <memory>
#include <new>
#include <unordered_map>

/* ---- palette and brush odds and ends */
typedef struct { BYTE peRed, peGreen, peBlue, peFlags; } PALETTEENTRY_;
/* AnimatePalette: only entries created with PC_RESERVED change */
static WINAPI BOOL tt_AnimatePalette(HGDIOBJ hp, UINT start, UINT n, const PALETTEENTRY_ *e)
{
    if (n && !e) return FALSE;
    gdi_guard g;
    gdi_palette *p = static_cast<gdi_palette *>(gdi_get(hp, G_PAL));
    if (!p || hp == stock[15]) return FALSE;
    if (start >= p->entries.size()) return FALSE;
    n = (UINT)std::min<size_t>(n, p->entries.size() - start);
    tt::guest_array<PALETTEENTRY_> got(n);
    if (!got.p || !got.read(e, n)) return FALSE;
    e = got.p;
    for (UINT i = 0; i < n; i++) {
        uint32_t &cur = p->entries[start + i];
        if (!((cur >> 24) & 1 /* PC_RESERVED */)) continue;
        cur = (cur & 0xFF000000u) | (uint32_t)e[i].peBlue << 16 | (uint32_t)e[i].peGreen << 8 | e[i].peRed;
    }
    return TRUE;
}
static UINT system_palette_use = 1;   /* SYSPAL_STATIC */
static WINAPI UINT tt_SetSystemPaletteUse(HDC h, UINT use)
{
    gdi_guard g;
    if (!gdi_get_dc(h) || (use != 1 && use != 2 && use != 3)) return 0;   /* SYSPAL_ERROR */
    UINT old = __atomic_load_n(&system_palette_use, __ATOMIC_RELAXED);
    __atomic_store_n(&system_palette_use, use, __ATOMIC_RELEASE);
    return old;
}
static WINAPI TT_NOSP UINT tt_GetSystemPaletteUse(HDC h) { (void)h; return __atomic_load_n(&system_palette_use, __ATOMIC_ACQUIRE); }
static WINAPI HGDIOBJ tt_CreateDIBPatternBrush(HANDLE mem, UINT usage)
{
    return create_dib_pattern_brush_hglobal(mem, usage);
}
static WINAPI BOOL tt_FixBrushOrgEx(HDC h, int x, int y, POINT *old)
{
    (void)x; (void)y; (void)old;
    gdi_guard g;
    if (!gdi_get_dc(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return FALSE;
}
static WINAPI BOOL tt_UpdateColors(HDC h) { return gdi_get_dc(h) != nullptr; }   /* a true colour display: nothing to remap */
static WINAPI TT_NOSP BOOL tt_GdiIsMetaFileDC(HDC h) { gdi_shared_guard_ms sg; gdi_obj *o = sg ? gdi_get_shared(h) : gdi_get_locked_raw(h); return o && (o->type == G_METADC || o->type == G_ENHMETADC); }
static WINAPI TT_NOSP BOOL tt_GdiIsPlayMetafileDC(HDC h) { gdi_shared_guard_ms sg; gdi_dc *dc = static_cast<gdi_dc *>(sg ? gdi_get_shared(h, G_DC) : gdi_get_locked_raw(h, G_DC)); return dc && dc->playing > 0; }
/* EnumObjects: the solid pens and the solid and hatched brushes a display offers */
static WINAPI int tt_EnumObjects(HDC h, int type, int (WINAPI *proc)(void *, LPARAM), LPARAM l)
{
    static const COLORREF colors[16] = { 0x000000, 0xFFFFFF, 0x0000FF, 0x00FF00, 0xFF0000, 0x00FFFF, 0xFF00FF, 0xFFFF00,
                                         0x000080, 0x008000, 0x008080, 0x800000, 0x800080, 0x808000, 0x808080, 0xC0C0C0 };
    if (type != 1 && type != 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (!gdi_get_dc(h) || !tt_code_callable((const void *)proc)) return 0;
    int ret = 0;
    if (type == 1 /* OBJ_PEN */) {
        for (COLORREF c : colors) { LOGPEN_ lp = { 0, { 1, 0 }, c }; tt::AppCall app; if (!(ret = proc(&lp, l))) break; }
    } else if (type == 2 /* OBJ_BRUSH */) {
        for (COLORREF c : colors) { LOGBRUSH_ lb = { 0, c, 0 }; tt::AppCall app; if (!(ret = proc(&lb, l))) return 0; }
        for (int i = 0; i <= 5; i++) { LOGBRUSH_ lb = { 2, 0, (ULONG_PTR)i }; tt::AppCall app; if (!(ret = proc(&lb, l))) break; }
    }
    return ret;
}
extern "C" bool tt_gdi_rle_decode(const dib_info *d, const void *bits, uint8_t **out_buf);
extern "C" bool tt_gdi_rle_decode_mask(const dib_info *d, const void *bits, uint8_t **out_buf, uint8_t **out_mask);
bool tt_mf_dib_checked(gdi_dc *dc, int x, int y, int w, int h, int sx, int sy, int sw, int sh, const void *bits, const void *bih, UINT usage, DWORD rop);
bool tt_mf_setdibits_checked(gdi_dc *dc, int x, int y, DWORD w, DWORD h, int sx, int sy, UINT start, UINT lines, const void *bits, const void *bih, UINT usage);
/* DIB coordinates: bottom-up DIBs count y from the bottom */
static WINAPI int tt_StretchDIBits(HDC hd, int x, int y, int w, int h, int sx, int sy, int sw, int sh, const void *bits, const BIH *bi, UINT usage, DWORD rop)
{
    /* sweep112, gdiptr.StretchDIBits: an unreadable header is the program's access violation; bits that cannot be read are not
     * drawn, and the result is as if they were */
    dib_header info;
    if (bi && !dib_fetch(bi, usage, &info)) { tt_raise_av(false, bi); return 0; }
    if (bi) bi = info.bih();
    gdi_held_present present(hd);
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hd);
    if (dc && dc->mf && bi) {
        dib_info dm;
        if (!dib_parse(bi, usage, dc, true, &dm)) return 0;
        if (!tt_mf_dib_checked(dc, x, y, w, h, sx, sy, sw, sh, bits, bi, usage, rop)) return 0;
        return rop == 0x00CC0020u ? (dm.h == INT_MIN ? INT_MAX : abs(dm.h)) : dm.h;
    }
    dib_info d;
    /* Win11: SRCCOPY rejects a flipped source rect extending below 0; non-SRCCOPY ROPs still run and return biHeight. */
    if (!dc || !bits || (rop == 0x00CC0020u && ((sw < 0 && (int64_t)sx + sw < 0) || (sh < 0 && (int64_t)sy + sh < 0))) || !dib_parse(bi, usage, dc, true, &d)) return 0;
    uint8_t *rle_buf = nullptr;
    if (d.compression == 1 || d.compression == 2) {
        if (!tt_gdi_rle_decode(&d, bits, &rle_buf)) return 0;
        bits = rle_buf;
    }
    gdi_bitmap view; dib_to_view(d, bits, &view);
    src_info si = dib_source(dc, &view);
    /* Top-down DIBs use sy from top on 1:1 unflipped copies (SetDIBitsToDevice fast path), and
     * view.h - sy - sh when stretching or flipping (Win11 StretchDIBits parity). */
    bool same_size = (w == sw && h == sh && w > 0 && h > 0);
    double top_y = (d.h > 0 || !same_size) ? (double)view.h - sy - sh : sy;
    if ((w < 0) != (sw < 0)) {
        if (w < 0 && x < INT_MAX) x++;
        if (sw < 0 && sx < INT_MAX) sx++;
    }
    if ((h < 0) != (sh < 0)) {
        if (h < 0 && y < INT_MAX) y++;
        if (sh < 0 && top_y < INT_MAX) top_y++;
    }
    blit(dc, x, y, w, h, &si, sx, top_y, sw, sh, rop, dc->s.stretch);
    present.arm(gdi_get_dc_locked(hd));
    view.top = nullptr;
    free(rle_buf);
    int ah = d.h == INT_MIN ? INT_MAX : abs(d.h);
    if (rop == 0x00CC0020u && w == sw && h == sh && w > 0 && h > 0 && sy >= 0 && (int64_t)sy + sh < ah) return sy + sh;
    return rop == 0x00CC0020u ? ah : d.h;
}
static WINAPI int tt_SetDIBitsToDevice(HDC hd, int x, int y, DWORD w, DWORD h, int sx, int sy, UINT start, UINT lines, const void *bits, const BIH *bi, UINT usage)
{
    /* sweep112, gdiptr.SetDIBitsToDevice: as StretchDIBits; NULL bits, a NULL header or one Windows does not take keep the last error */
    dib_header info;
    if (bi && !dib_fetch(bi, usage, &info)) { tt_raise_av(false, bi); return 0; }
    if (bi) bi = info.bih();
    /* Keep dib_info + gdi_bitmap off-stack so SetDIBitsToDevice stays well under 4 KiB on both arches */
    struct DibWork { dib_info d; gdi_bitmap view; };
    std::unique_ptr<DibWork> work(new (std::nothrow) DibWork());
    if (!work) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    dib_info &d = work->d;
    gdi_held_present present(hd);
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hd);
    bool bad_param = false;
    if (!dc) return 0;
    if (!bits || !dib_parse(bi, usage, dc, true, &d, &bad_param)) { if (bad_param) tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (!lines) return 0;
    if (dc->mf) {
        if (!tt_mf_setdibits_checked(dc, x, y, w, h, sx, sy, start, lines, bits, bi, usage)) return 0;
        return (int)std::min<DWORD>(lines, h);
    }
    bool is_rle = d.compression == 1 || d.compression == 2;
    if (is_rle) {
        if (w > 0x7FFFFFFF || h > 0x7FFFFFFF) return d.h;
        uint8_t *rle_buf = nullptr, *rle_mask = nullptr;
        if (!tt_gdi_rle_decode_mask(&d, bits, &rle_buf, &rle_mask)) return 0;
        double dx0, dy0; gdi_lp_to_dp(dc, x, y, &dx0, &dy0);
        int64_t ox = (int64_t)rnd(dx0) + dc->origin.x, oy = (int64_t)rnd(dy0) + dc->origin.y;
        int64_t ox1 = ox + (int64_t)w, oy1 = oy + (int64_t)h;
        auto clamp_i = [](int64_t v) { return (LONG)std::max<int64_t>(INT_MIN, std::min<int64_t>(INT_MAX, v)); };
        RECT need = { clamp_i(ox), clamp_i(oy), clamp_i(ox1), clamp_i(oy1) };
        gdi_view dv;
        if (gdi_begin(dc, &dv, &need)) {
            pixman_region32_t clip; gdi_clip_region(dc, &clip);
            int64_t top_y = (int64_t)d.h - (int64_t)sy - (int64_t)h;
            int nboxes = 0;
            pixman_box32_t *boxes = pixman_region32_rectangles(&clip, &nboxes);
            gdi_bitmap *db = dc->surface;
            bool can_unlock = (tt_gdi_lock_depth() == 1) && dc->kind == 0 && mem_bitmap_pinnable(db);
            blit_pin pin;
            if (can_unlock) pin.pin(db, nullptr, nullptr);
            {
                gdi_unlock_scope unlock(can_unlock);
                for (int bi_i = 0; bi_i < nboxes; bi_i++) {
                    int64_t bx0 = std::max<int64_t>(ox, boxes[bi_i].x1), by0 = std::max<int64_t>(oy, boxes[bi_i].y1);
                    int64_t bx1 = std::min<int64_t>(ox1, boxes[bi_i].x2), by1 = std::min<int64_t>(oy1, boxes[bi_i].y2);
                    for (int64_t dy = by0; dy < by1; dy++) {
                        int64_t s_top = top_y + (dy - oy);
                        if (s_top < 0 || s_top >= d.h) continue;
                        int py = d.h - 1 - (int)s_top;
                        const uint8_t *mrow = rle_mask + (size_t)py * (size_t)d.w;
                        const uint8_t *srow = rle_buf + (size_t)py * (size_t)d.stride;
                        uint32_t *drow = dv.px + (long)dy * dv.pitch;
                        for (int64_t dx = bx0; dx < bx1; dx++) {
                            int64_t px = (int64_t)sx + (dx - ox);
                            if (px < 0 || px >= d.w || !mrow[px]) continue;
                            uint8_t idx = d.compression == 1 ? srow[px] : (uint8_t)((px & 1) ? (srow[px >> 1] & 0x0F) : (srow[px >> 1] >> 4));
                            drow[dx] = d.pal[idx] & 0xFFFFFFu;
                        }
                    }
                }
            }
            pixman_region32_fini(&clip);
            if (can_unlock) gdi_end_pinned(db, hd, &need);
            else gdi_end(dc, &need);
            present.arm(gdi_get_dc_locked(hd));
        }
        free(rle_buf); free(rle_mask);
        return d.h;
    }
    /* 'bits' holds scan lines start..start+lines-1 (counted from the bottom for both bottom-up and top-down DIBs).
     * Bottom-up: lines is cut to the DIB and to the source rectangle. Top-down: Windows returns lines as passed and
     * reads at most the DIB's height of them (Wine's SetDIBitsToDevice tests) */
    bool bottom_up = d.h > 0;
    UINT height = bottom_up ? (UINT)d.h : (UINT)-(long long)d.h;
    if (start >= height) return 0;
    if (bottom_up) {
        long long end_line = std::min<long long>((long long)start + lines, std::min<long long>((long long)sy + (long long)h, (long long)d.h));
        if (end_line <= (long long)start) return 0;
        lines = (UINT)(end_line - start);
    }
    if (lines > 0x7FFFFFFF) { tt_set_last_error(534 /* ERROR_ARITHMETIC_OVERFLOW */); return 0; }   /* sweep131, setdibits.*.top_down.* */
    if ((uint64_t)lines * (unsigned)d.stride > UINT32_MAX) return 0;
    double top_y = (double)start + (double)lines - (double)sy - (double)h;
    if (!bottom_up && top_y >= lines) return (int)lines;   /* the source rectangle is above the lines passed */
    d.h = bottom_up ? (int)lines : -(int)std::min(lines, height);
    gdi_bitmap &view = work->view; dib_to_view(d, bits, &view);
    src_info si = dib_source(dc, &view);
    if (w > 0x7FFFFFFF || h > 0x7FFFFFFF) { view.top = nullptr; return (int)lines; }
    /* SetDIBitsToDevice transforms only destination (x,y); (w,h) are device pixels without mirroring. */
    double dx0, dy0; gdi_lp_to_dp(dc, x, y, &dx0, &dy0);
    int ox = (int)rnd(dx0), oy = (int)rnd(dy0);
    if (dc->s.layout & 1 /* LAYOUT_RTL */) ox = ox + 1 - (int)w;
    blit(dc, ox, oy, (int)w, (int)h, &si, sx, top_y, w, h, 0xCC0020, 1, false, true);
    present.arm(gdi_get_dc_locked(hd));
    view.top = nullptr;
    return (int)lines;
}
static inline __attribute__((always_inline)) bool misc_dc_id_scale(const gdi_dc *dc)
{
    const gdi_dcstate &s = dc->s;
    return !(s.layout & 1u) &&
           (!s.wnd_ext.cx || s.wnd_ext.cx == s.vp_ext.cx) &&
           (!s.wnd_ext.cy || s.wnd_ext.cy == s.vp_ext.cy) &&
           s.world.m11 == 1.0 && s.world.m22 == 1.0 &&
           s.world.m12 == 0.0 && s.world.m21 == 0.0 &&
           s.world.dx == 0.0 && s.world.dy == 0.0;
}
static COLORREF get_pixel_core(gdi_dc *dc, int x, int y)
{
    if (!dc || !dc->surface || dc->surface == default_bitmap || dc->print) return 0xFFFFFFFF;
    double dx, dy; gdi_lp_to_dp(dc, x, y, &dx, &dy);
    int px = (int)rnd(dx), py = (int)rnd(dy);
    if (px < dc->vis.left || py < dc->vis.top || px >= dc->vis.right || py >= dc->vis.bottom) return 0xFFFFFFFF;
    px += dc->origin.x; py += dc->origin.y;
    if (px < 0 || py < 0 || px >= dc->surface->w || py >= dc->surface->h) return 0xFFFFFFFF;
    /* outside the clipping region: CLR_INVALID (documented; bug: read through the clip). As gdi_clip_region, per point */
    int cx = px - dc->origin.x, cy = py - dc->origin.y;
    if ((dc->visrgn && !pixman_region32_contains_point(dc->visrgn, px, py, nullptr)) ||
        (dc->s.clip && !pixman_region32_contains_point(&dc->s.clip->r, cx, cy, nullptr)) ||
        (dc->s.meta && !pixman_region32_contains_point(&dc->s.meta->r, cx, cy, nullptr))) return 0xFFFFFFFF;
    uint32_t v = 0;
    return bitmap_to32(dc->surface, px, py, 1, 1, &v, 1) ? gdi_colorref(v) : 0xFFFFFFFF;
}
static WINAPI __attribute__((noinline, cold)) COLORREF get_pixel_slow(HDC h, int x, int y)
{
    {
        gdi_shared_guard_ms sg;
        if (__builtin_expect(static_cast<bool>(sg), 1)) {
            uint32_t v = (uint32_t)(uintptr_t)h, i = v & 0xFFFFu;
            if (!i) return 0xFFFFFFFF;
            const gdi_slot &sl = gdi_slots[i];
            uint32_t meta = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE);
            if ((meta >> 16) != (v >> 16) || !gdi_type_matches(G_DC, (int)(meta & 0xFFu))) return 0xFFFFFFFF;
            gdi_obj *o = __atomic_load_n(&sl.obj, __ATOMIC_ACQUIRE);
            if (!o) return 0xFFFFFFFF;
            int ty = (int)(meta & 0xFFu);
            if (ty == G_MEMDC) {
                if (gdi_obj_fast_trylock(o)) {
                    gdi_fast_mu_guard mu(o);
                    bool valid = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE) == meta &&
                                 __atomic_load_n(&sl.obj, __ATOMIC_RELAXED) == o;
                    return valid ? get_pixel_core(static_cast<gdi_dc *>(o), x, y) : 0xFFFFFFFF;
                }
            } else {
                gdi_dc *dc = static_cast<gdi_dc *>(o);
                if (!(dc->kind == 1 && dc->surface &&
                      __atomic_load_n(&dc->surface->draw_inflight, __ATOMIC_ACQUIRE) != 0u))
                    return get_pixel_core(dc, x, y);
            }
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    return get_pixel_core(dc, x, y);
}
static WINAPI TT_NOSP COLORREF tt_GetPixel(HDC h, int x, int y)
{
    {
        gdi_shared_guard_ms sg;
        if (__builtin_expect(static_cast<bool>(sg), 1)) {
            uint32_t v = (uint32_t)(uintptr_t)h, i = v & 0xFFFFu;
            if (!i) return 0xFFFFFFFF;
            const gdi_slot &sl = gdi_slots[i];
            uint32_t meta = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE);
            if ((meta >> 16) != (v >> 16) || !gdi_type_matches(G_DC, (int)(meta & 0xFFu))) return 0xFFFFFFFF;
            gdi_obj *o = __atomic_load_n(&sl.obj, __ATOMIC_ACQUIRE);
            if (!o) return 0xFFFFFFFF;
            if ((int)(meta & 0xFFu) == G_MEMDC && gdi_obj_fast_trylock(o)) {
                gdi_fast_mu_guard mu(o);
                bool valid = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE) == meta &&
                             __atomic_load_n(&sl.obj, __ATOMIC_RELAXED) == o;
                if (!valid) return 0xFFFFFFFF;
                gdi_dc *dc = static_cast<gdi_dc *>(o);
                gdi_bitmap *b = dc->surface;
                if (!b || b == default_bitmap || dc->print) return 0xFFFFFFFF;
                if (__builtin_expect(b->argb() && b->top && !dc->visrgn && !dc->s.meta &&
                                     (!dc->s.clip || !dc->s.clip->r.data) && misc_dc_id_scale(dc), 1)) {
                    int64_t lx = (int64_t)x - dc->s.wnd_org.x + dc->s.vp_org.x;
                    int64_t ly = (int64_t)y - dc->s.wnd_org.y + dc->s.vp_org.y;
                    COLORREF res = 0xFFFFFFFF;
                    if (lx >= dc->vis.left && ly >= dc->vis.top && lx < dc->vis.right && ly < dc->vis.bottom) {
                        bool clip_ok = true;
                        if (dc->s.clip) {
                            const pixman_box32_t &ce = dc->s.clip->r.extents;
                            clip_ok = ce.x1 < ce.x2 && ce.y1 < ce.y2 &&
                                      lx >= ce.x1 && lx < ce.x2 && ly >= ce.y1 && ly < ce.y2;
                        }
                        if (clip_ok) {
                            int64_t px = lx + dc->origin.x, py = ly + dc->origin.y;
                            if (px >= 0 && py >= 0 && px < b->w && py < b->h) {
                                uint32_t pv = ((const uint32_t *)(b->top + (ptrdiff_t)py * b->pitch))[px];
                                res = ((pv >> 16) & 0xFFu) | (pv & 0xFF00u) | ((pv & 0xFFu) << 16);
                            }
                        }
                    }
                    return res;
                }
            }
        }
    }
    return get_pixel_slow(h, x, y);
}
/* Round-trip a 32-bit pixel through a surface's pixel format (masks/bit-depth/palette) */
static uint32_t surface_quantize_color(const gdi_bitmap *b, uint32_t px)
{
    if (!b || b->argb()) return px;
    uint8_t buf[8] = {};
    gdi_bitmap tmp;
    tmp.w = 1; tmp.h = 1; tmp.bpp = b->bpp; tmp.stride = 4; tmp.pitch = 4;
    tmp.dib = b->dib; tmp.bitfields = b->bitfields;
    tmp.top = buf; tmp.mem = buf;
    memcpy(tmp.masks, b->masks, sizeof tmp.masks);
    tmp.ncolors = b->ncolors;
    if (b->bpp <= 8) memcpy(tmp.pal, b->pal, sizeof tmp.pal);
    bitmap_from32(&tmp, 0, 0, 1, 1, &px, 1);
    uint32_t out = 0;
    bitmap_to32(&tmp, 0, 0, 1, 1, &out, 1);
    tmp.top = nullptr; tmp.mem = nullptr;
    return out;
}
static WINAPI __attribute__((noinline, cold)) COLORREF set_pixel_slow(HDC h, int x, int y, COLORREF c)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0xFFFFFFFF; }
    if (dc->mf) {
        tt_mf_pixel(dc, x, y, c);
        return dc->type == G_METADC ? 1u : 0xFFFFFFFFu;
    }
    /* Win11 26100 (S142-WO-31): default 1x1 stock mono bitmap on a fresh memory DC rejects pixel ops */
    if (!dc->surface || dc->surface == default_bitmap) return 0xFFFFFFFF;
    double dx, dy; gdi_lp_to_dp(dc, x, y, &dx, &dy);
    int px = (int)rnd(dx) + dc->origin.x, py = (int)rnd(dy) + dc->origin.y;
    RECT ch = { px, py, px + 1, py + 1 };
    gdi_view v;
    if (!gdi_begin(dc, &v, &ch, dc->s.rop2 == 13)) return 0xFFFFFFFF;   /* the other modes use what is there */
    pixman_region32_t clip; gdi_clip_region(dc, &clip);
    gdi_paint p; p.color = gdi_dc_pixel(dc, c, false); p.rop2 = dc->s.rop2;   /* Windows: SetPixel goes through the ROP2 */
    bool in = pixman_region32_contains_point(&clip, px, py, nullptr);
    gdi_paint_pixel(&v, &clip, &p, px, py);
    pixman_region32_fini(&clip);
    if (!in) return 0xFFFFFFFF;
    gdi_end(dc, &ch);
    /* the colour the pixel got: the nearest one the bitmap can hold (the colour itself, not the ROP2's result) */
    if (dc->surface->argb()) return gdi_colorref(p.color);
    if (p.rop2 != 13) return gdi_colorref(surface_quantize_color(dc->surface, p.color));
    uint32_t got = 0; bitmap_to32(dc->surface, px, py, 1, 1, &got, 1);
    return gdi_colorref(got);
}
static WINAPI TT_NOSP COLORREF tt_SetPixel(HDC h, int x, int y, COLORREF c)
{
    /* Fast path for unclipped/single-rect ARGB G_MEMDC under shared GDI lock + per-DC fast_mu
     * (skips exclusive 64-stripe gdi_lock, pixman_region32 init/fini, and BB0 XMM6-15 spills). */
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            gdi_bitmap *b = dc->surface;
            if (!b || b == default_bitmap) return 0xFFFFFFFF;
            uint32_t c_hi = c >> 24;
            if (__builtin_expect(!dc->track_bounds && !dc->visrgn && !dc->s.meta &&
                                 (!dc->s.clip || !dc->s.clip->r.data) &&
                                 b->top && b->w > 0 && b->h > 0 && b->argb() &&
                                 (c_hi == 0x00u || c_hi == 0x02u) && misc_dc_id_scale(dc), 1)) {
                int64_t px = (int64_t)x - dc->s.wnd_org.x + dc->s.vp_org.x + dc->origin.x;
                int64_t py = (int64_t)y - dc->s.wnd_org.y + dc->s.vp_org.y + dc->origin.y;
                int64_t x0 = std::max<int64_t>(0, (int64_t)dc->origin.x + dc->vis.left);
                int64_t y0 = std::max<int64_t>(0, (int64_t)dc->origin.y + dc->vis.top);
                int64_t x1 = std::min<int64_t>(b->w, (int64_t)dc->origin.x + dc->vis.right);
                int64_t y1 = std::min<int64_t>(b->h, (int64_t)dc->origin.y + dc->vis.bottom);
                if (dc->s.clip) {
                    const pixman_box32_t &ce = dc->s.clip->r.extents;
                    if (ce.x1 >= ce.x2 || ce.y1 >= ce.y2) return 0xFFFFFFFF;
                    x0 = std::max<int64_t>(x0, (int64_t)dc->origin.x + ce.x1);
                    y0 = std::max<int64_t>(y0, (int64_t)dc->origin.y + ce.y1);
                    x1 = std::min<int64_t>(x1, (int64_t)dc->origin.x + ce.x2);
                    y1 = std::min<int64_t>(y1, (int64_t)dc->origin.y + ce.y2);
                }
                if (px < x0 || py < y0 || px >= x1 || py >= y1) return 0xFFFFFFFF;
                uint32_t col = ((c & 0xFFu) << 16) | (c & 0xFF00u) | ((c >> 16) & 0xFFu);
                uint32_t *dst = (uint32_t *)(b->top + (ptrdiff_t)py * b->pitch) + px;
                *dst = dc->s.rop2 == 13 ? col : gdi_rop2(dc->s.rop2, col, *dst);
                return c & 0xFFFFFFu;
            }
        }
    }
    return set_pixel_slow(h, x, y, c);
}
static WINAPI BOOL tt_SetPixelV(HDC h, int x, int y, COLORREF c) { return tt_SetPixel(h, x, y, c) != 0xFFFFFFFF; }
static WINAPI BOOL tt_ExtFloodFill(HDC h, int x, int y, COLORREF c, UINT type)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->mf) {
        tt_mf_floodfill(dc, x, y, c, type);
        return TRUE;
    }
    gdi_view v;
    if (!gdi_begin(dc, &v)) return FALSE;
    gdi_paint p;
    if (!gdi_brush_paint(dc, &p)) { gdi_end(dc, nullptr); return FALSE; }
    double dx, dy; gdi_lp_to_dp(dc, x, y, &dx, &dy);
    int sx = (int)rnd(dx) + dc->origin.x, sy = (int)rnd(dy) + dc->origin.y;
    pixman_region32_t clip; gdi_clip_region(dc, &clip);
    if (!pixman_region32_contains_point(&clip, sx, sy, nullptr)) { pixman_region32_fini(&clip); gdi_end(dc, nullptr); return FALSE; }
    uint32_t key = dc->surface && dc->surface->dib
                 ? (surface_quantize_color(dc->surface, gdi_dc_pixel(dc, c, false)) & 0xFFFFFFu)
                 : gdi_pixel(c);
    auto inside = [&](int px, int py) {
        uint32_t d = v.px[(long)py * v.pitch + px] & 0xFFFFFF;
        return type == 1 /* FLOODFILLSURFACE */ ? d == key : d != key;
    };
    if (!inside(sx, sy)) { pixman_region32_fini(&clip); gdi_end(dc, nullptr); return FALSE; }
    size_t npix = 0;
    if (v.w <= 0 || v.h <= 0 || !tt::checked_mul((size_t)v.w, (size_t)v.h, &npix)) {
        pixman_region32_fini(&clip); gdi_end(dc, nullptr); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    size_t seen_bytes = (npix >> 3) + ((npix & 7u) != 0u);
    uint8_t *seen = tt::can_alloc_hw(seen_bytes) ? (uint8_t *)calloc(seen_bytes, 1) : nullptr;
    size_t scap = std::min<size_t>(npix, 4096), sp = 0;
    int *stk = seen ? (int *)malloc(scap * 2 * sizeof(int)) : nullptr;
    if (!seen || !stk) {
        free(seen); free(stk);
        pixman_region32_fini(&clip); gdi_end(dc, nullptr); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    bool oom = false;
    auto push = [&](int px, int py) {
        if (oom || px < 0 || py < 0 || px >= v.w || py >= v.h) return;
        size_t idx = (size_t)py * (size_t)v.w + (size_t)px;
        uint8_t mask = (uint8_t)(1u << (idx & 7u));
        if (seen[idx >> 3] & mask) return;
        if (!pixman_region32_contains_point(&clip, px, py, nullptr) || !inside(px, py)) return;
        if (sp == scap) {
            size_t ncap = scap <= npix / 2 ? scap * 2 : npix;
            size_t nbytes = 0;
            if (ncap <= scap || !tt::checked_mul(ncap, 2 * sizeof(int), &nbytes) || !tt::can_alloc_hw(nbytes)) { oom = true; return; }
            int *n = (int *)realloc(stk, nbytes);
            if (!n) { oom = true; return; }
            stk = n; scap = ncap;
        }
        seen[idx >> 3] |= mask;
        stk[sp * 2] = px; stk[sp * 2 + 1] = py; sp++;
    };
    push(sx, sy);
    while (sp && !oom) {
        sp--;
        int px = stk[sp * 2], py = stk[sp * 2 + 1];
        push(px + 1, py); push(px - 1, py); push(px, py + 1); push(px, py - 1);
    }
    if (!oom) {
        for (int py = 0; py < v.h; py++)
            for (int px = 0; px < v.w; px++) {
                size_t idx = (size_t)py * (size_t)v.w + (size_t)px;
                if (seen[idx >> 3] & (uint8_t)(1u << (idx & 7u))) gdi_paint_pixel(&v, &clip, &p, px, py);
            }
    }
    free(stk); free(seen);
    pixman_region32_fini(&clip);
    gdi_end(dc, nullptr);
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_FloodFill(HDC h, int x, int y, COLORREF c) { return tt_ExtFloodFill(h, x, y, c, 0 /* FLOODFILLBORDER */); }

/* ---- colour tables of the DIB section selected into a memory DC */
static WINAPI __attribute__((noinline, cold)) UINT get_dib_color_table_slow(HDC h, UINT start, UINT n, uint8_t *out)
{
    uint32_t table[256];   /* 0x00RRGGBB is an RGBQUAD */
    UINT c = 0;
    {
        gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
        if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
        /* a mono DDB (the default 1x1 one too) has the black and white table (Win11) */
        if (dc->kind != 0 || !dc->surface || (!dc->surface->dib && dc->surface->bpp != 1) || dc->surface->bpp > 8) return 0;
        c = start < (UINT)dc->surface->ncolors ? std::min<UINT>(n, (UINT)dc->surface->ncolors - start) : 0;
        for (UINT i = 0; i < c; i++) table[i] = dc->surface->pal[start + i] & 0xFFFFFF;
    }
    if (c && (!tt_mem_writable(out, (size_t)c * 4) || !tt_poke_copy(out, table, (size_t)c * 4))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return c;
}
WINAPI TT_NOSP UINT tt_gdi::tt_GetDIBColorTable(HDC h, UINT start, UINT n, uint8_t *out)
{
    if (!n || !out) return 0;
    uint32_t table[256];   /* 0x00RRGGBB is an RGBQUAD */
    UINT c = 0;
    bool resolved = false;
    {
        gdi_shared_guard_ms sg;
        if (__builtin_expect((bool)sg, 1)) {
            gdi_dc *dc = static_cast<gdi_dc *>(gdi_get_shared(h, G_DC));
            if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
            if (gdi_obj_fast_trylock(dc)) {
                if (gdi_get_shared(h, G_DC) == dc) {
                    if (dc->kind == 0 && dc->surface && (dc->surface->dib || dc->surface->bpp == 1) && dc->surface->bpp <= 8) {
                        c = start < (UINT)dc->surface->ncolors ? std::min<UINT>(n, (UINT)dc->surface->ncolors - start) : 0;
                        for (UINT i = 0; i < c; i++) table[i] = dc->surface->pal[start + i] & 0xFFFFFF;
                    }
                    resolved = true;
                }
                gdi_obj_fast_unlock(dc);
            }
        }
    }
    if (__builtin_expect(!resolved, 0))
        return get_dib_color_table_slow(h, start, n, out);
    if (c && (!tt_mem_writable(out, (size_t)c * 4) || !tt_poke_copy(out, table, (size_t)c * 4))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return c;
}
WINAPI UINT tt_gdi::tt_SetDIBColorTable(HDC h, UINT start, UINT n, const uint8_t *in)
{
    if (!n || !in) return 0;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (dc->kind != 0 || !dc->surface || !dc->surface->dib || dc->surface->bpp > 8) return 0;
    UINT max = 1u << dc->surface->bpp;
    UINT c = start < max ? std::min<UINT>(n, max - start) : 0;
    if (!c) return 0;
    uint32_t table[256];   /* RGBQUADs, read once */
    if (!tt_peek_copy(table, in, (size_t)c * 4)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    dc->surface->inv_key.clear(); dc->surface->inv_idx.clear(); dc->surface->pal_id = gdi_new_pal_id();
    for (UINT i = 0; i < c; i++) dc->surface->pal[start + i] = table[i] & 0xFFFFFF;
    if ((int)(start + c) > dc->surface->ncolors) dc->surface->ncolors = (int)(start + c);
    return c;
}

/* ------------------------------------------------------------------ bounds, metafiles, printing, misc */

static inline bool bounds_set(const RECT &r) { return r.left < r.right && r.top < r.bottom; }
static WINAPI UINT tt_SetBoundsRect(HDC h, const RECT *r, UINT flags)
{
    RECT add;
    if ((flags & 2u /* DCB_ACCUMULATE */) && r && !tt_peek_copy(&add, r, sizeof add)) return 0;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->type == G_METADC) return 0;
    UINT old = (dc->track_bounds ? 4u /* DCB_ENABLE */ : 8u /* DCB_DISABLE */) |
               (bounds_set(dc->bounds) ? 3u /* DCB_SET */ : 1u /* DCB_RESET */);
    if (flags & 1u /* DCB_RESET */) dc->bounds = {};
    if ((flags & 2u /* DCB_ACCUMULATE */) && r) {
        double x0, y0, x1, y1;
        gdi_lp_to_dp(dc, add.left, add.top, &x0, &y0);
        gdi_lp_to_dp(dc, add.right, add.bottom, &x1, &y1);
        RECT d = { (LONG)rnd(x0), (LONG)rnd(y0), (LONG)rnd(x1), (LONG)rnd(y1) };
        if (bounds_set(d)) {
            if (!bounds_set(dc->bounds)) dc->bounds = d;
            else {
                dc->bounds.left = std::min(dc->bounds.left, d.left);
                dc->bounds.top = std::min(dc->bounds.top, d.top);
                dc->bounds.right = std::max(dc->bounds.right, d.right);
                dc->bounds.bottom = std::max(dc->bounds.bottom, d.bottom);
            }
        }
    }
    if ((flags & 12u) == 4u) { dc->track_bounds = true; dc_fast_publish(dc); }
    else if ((flags & 12u) == 8u) { dc->track_bounds = false; dc_fast_publish(dc); }
    return old;
}
static WINAPI __attribute__((noinline, cold)) UINT get_bounds_rect_slow(HDC h, RECT *r, UINT flags)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->type == G_METADC) return 0;
    if (!r) {
        if (flags & 1u /* DCB_RESET */) dc->bounds = {};
        return 0;
    }
    UINT ret;
    if (!bounds_set(dc->bounds)) {
        tt_poke_struct(r, RECT{});
        ret = 1u /* DCB_RESET */;
    } else {
        RECT d = dc->bounds;
        if (dc->kind == 0 && dc->surface) {
            d.left = std::max<LONG>(d.left, 0);
            d.top = std::max<LONG>(d.top, 0);
            d.right = std::min(d.right, (LONG)dc->surface->w);
            d.bottom = std::min(d.bottom, (LONG)dc->surface->h);
        }
        /* clipped to the surface selected now, still DCB_SET when that leaves it inverted (Windows: (6,6)-(1,1)
         * after a 1x1 bitmap is selected, Wine gdi32:dc test_boundsrect) */
        double x0, y0, x1, y1;
        gdi_dp_to_lp(dc, d.left, d.top, &x0, &y0);
        gdi_dp_to_lp(dc, d.right, d.bottom, &x1, &y1);
        tt_poke_struct(r, RECT{ (LONG)rnd(x0), (LONG)rnd(y0), (LONG)rnd(x1), (LONG)rnd(y1) });
        ret = 3u /* DCB_SET */;
    }
    if (flags & 1u /* DCB_RESET */) dc->bounds = {};
    return ret;
}
static WINAPI TT_NOSP UINT tt_GetBoundsRect(HDC h, RECT *r, UINT flags)
{
    if (r && !tt_mem_writable(r, sizeof *r)) return 0;
    if (!(flags & 1u /* DCB_RESET */)) {
        RECT out_rc = {};
        UINT ret = 0;
        bool resolved = false;
        {
            gdi_shared_guard_ms sg;
            if (__builtin_expect((bool)sg, 1)) {
                gdi_dc *dc = static_cast<gdi_dc *>(gdi_get_shared(h, G_DC));
                if (!dc || dc->type == G_METADC || !r) return 0;
                if (gdi_obj_fast_trylock(dc)) {
                    if (gdi_get_shared(h, G_DC) == dc) {
                        if (!bounds_set(dc->bounds)) {
                            ret = 1u /* DCB_RESET */;
                            resolved = true;
                        } else if (misc_dc_id_scale(dc)) {
                            RECT d = dc->bounds;
                            if (dc->kind == 0 && dc->surface) {
                                d.left = std::max<LONG>(d.left, 0);
                                d.top = std::max<LONG>(d.top, 0);
                                d.right = std::min(d.right, (LONG)dc->surface->w);
                                d.bottom = std::min(d.bottom, (LONG)dc->surface->h);
                            }
                            auto clamp32 = [](int64_t v) -> LONG {
                                return v < INT32_MIN ? INT32_MIN : v > INT32_MAX ? INT32_MAX : (LONG)v;
                            };
                            int64_t dx = (int64_t)dc->s.wnd_org.x - dc->s.vp_org.x;
                            int64_t dy = (int64_t)dc->s.wnd_org.y - dc->s.vp_org.y;
                            out_rc = RECT{ clamp32((int64_t)d.left + dx), clamp32((int64_t)d.top + dy),
                                           clamp32((int64_t)d.right + dx), clamp32((int64_t)d.bottom + dy) };
                            ret = 3u /* DCB_SET */;
                            resolved = true;
                        }
                    }
                    gdi_obj_fast_unlock(dc);
                }
            }
        }
        if (__builtin_expect(resolved, 1)) {
            tt_poke_struct(r, out_rc);
            return ret;
        }
    }
    return get_bounds_rect_slow(h, r, flags);
}
/* Only an EMF recording keeps the comment; Windows answers TRUE for every other DC, even NULL or made-up ones
 * (oracle matrix). */
static WINAPI BOOL tt_GdiComment(HDC h, UINT n, const BYTE *data)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !dc->mf || dc->kind != 4) return TRUE;
    if (n && (!data || !tt_mem_readable(data, n))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* before a buffer of any size */
    tt::guest_array<BYTE, 1024> copy(n);
    if (!copy.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!copy.read(data, n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mf_comment(dc, n, copy.p)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return TRUE;
}
/* ---- printing on a printer DC (the jobs: winspool.cpp) */
#define SP_ERROR_ (-1)
#define SP_APPABORT_ (-2)
#define SP_OUTOFMEMORY_ (-5)
struct DOCINFOW_ { int cbSize; const WCHAR *lpszDocName, *lpszOutput, *lpszDatatype; DWORD fwType; };
struct DOCINFOA_ { int cbSize; const char *lpszDocName, *lpszOutput, *lpszDatatype; DWORD fwType; };
/* the printer DC of h (with the lock held), or NULL with the last error set */
static gdi_print *print_dc(HDC h, gdi_dc **out = nullptr)
{
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->kind != 6 || !dc->print) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (out) *out = dc;
    return dc->print;
}
/* after work outside the lock: false when the DC was deleted meanwhile (the gdi_print is freed here) */
static bool print_unbusy(gdi_print *p)
{
    p->busy = false;
    if (!p->orphan) return true;
    if (p->job) tt_print_job_abort(p->job);
    delete p;
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return false;
}
static int start_doc(HDC h, const WCHAR *name, const WCHAR *output)
{
    gdi_print *p;
    tt_wstr printer; tt_devmodew dm;
    {
        gdi_guard g;
        if (!(p = print_dc(h))) return SP_ERROR_;
        if (p->job || p->busy) { tt_set_last_error(ERROR_INVALID_PARAMETER); return SP_ERROR_; }
        printer = p->printer; dm = p->dm; p->busy = true;
    }
    tt_print_job *j = tt_print_job_start(printer.c_str(), &dm, name, output, false);   /* may ask for a file name */
    DWORD e = tt_get_last_error();
    gdi_guard g;
    if (!print_unbusy(p)) { if (j) tt_print_job_abort(j); return SP_ERROR_; }
    if (!j) { tt_set_last_error(e); return SP_ERROR_; }
    p->job = j;
    return tt_print_job_id(j);
}
static bool snap_doc_wstr(const WCHAR *s, std::u16string &out, bool &has, bool &oom)
{
    has = false;
    if (!s) return true;
    bool o = false;
    if (!tt_peek_guest_wstr(s, out, false, &o)) { oom |= o; return false; }
    has = true;
    return true;
}
static bool snap_doc_astr(const char *s, std::u16string &out, bool &has, bool &oom)
{
    has = false;
    if (!s) return true;
    std::string a;
    bool o = false;
    if (!tt_peek_guest_astr(s, a, false, &o)) { oom |= o; return false; }
    size_t len = a.size();
    if (len > (size_t)INT_MAX) { oom = true; return false; }
    int wlen = len ? tt_acp_to_utf16(a.data(), (int)len, nullptr, 0) : 0;
    if (wlen < 0) return false;
    if (!tt_probe_try_resize_str(out, (size_t)wlen)) { oom = true; return false; }
    if (wlen) tt_acp_to_utf16(a.data(), (int)len, (WCHAR *)&out[0], wlen);
    has = true;
    return true;
}
static WINAPI int tt_StartDocW(HDC h, const void *d)
{
    DOCINFOW_ di{};
    if (!d || !tt_peek_copy(&di, d, sizeof di)) {
        gdi_guard g;
        if (print_dc(h)) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return SP_ERROR_;
    }
    std::u16string name, out;
    bool has_name = false, has_out = false, oom = false;
    if (!snap_doc_wstr(di.lpszDocName, name, has_name, oom) ||
        !snap_doc_wstr(di.lpszOutput, out, has_out, oom)) {
        gdi_guard g;
        if (print_dc(h)) tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return oom ? SP_OUTOFMEMORY_ : SP_ERROR_;
    }
    return start_doc(h, has_name ? (const WCHAR *)name.c_str() : nullptr, has_out ? (const WCHAR *)out.c_str() : nullptr);
}
static WINAPI int tt_StartDocA(HDC h, const void *d)
{
    DOCINFOA_ di{};
    if (!d || !tt_peek_copy(&di, d, sizeof di)) {
        gdi_guard g;
        if (print_dc(h)) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return SP_ERROR_;
    }
    std::u16string name, out;
    bool has_name = false, has_out = false, oom = false;
    if (!snap_doc_astr(di.lpszDocName, name, has_name, oom) ||
        !snap_doc_astr(di.lpszOutput, out, has_out, oom)) {
        gdi_guard g;
        if (print_dc(h)) tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return oom ? SP_OUTOFMEMORY_ : SP_ERROR_;
    }
    return start_doc(h, has_name ? (const WCHAR *)name.c_str() : nullptr, has_out ? (const WCHAR *)out.c_str() : nullptr);
}
static __attribute__((noinline, cold)) void print_test_sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, nullptr);
}
static signed char g_startpage_race = -1;
static WINAPI __attribute__((noinline, cold)) bool startpage_race_hook_init(void)
{
    const char *h = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_TEST_GDI_STARTPAGE_RACE");
    bool on = h && strcmp(h, "1") == 0 && e && strcmp(e, "1") == 0;
    __atomic_store_n(&g_startpage_race, on ? 1 : 0, __ATOMIC_RELAXED);
    return on;
}
static inline bool startpage_race_hook(void)
{
    signed char v = __atomic_load_n(&g_startpage_race, __ATOMIC_RELAXED);
    return __builtin_expect(v >= 0, 1) ? (v != 0) : startpage_race_hook_init();
}
static WINAPI int tt_StartPage(HDC h)
{
    int w, ht;
    {
        gdi_guard g;
        gdi_print *p = print_dc(h);
        if (!p) return SP_ERROR_;
        if (!p->job || p->busy) { tt_set_last_error(ERROR_INVALID_PARAMETER); return SP_ERROR_; }
        if (p->in_page) return 1;
        w = p->m.phys_w; ht = p->m.phys_h;
    }
    gdi_bitmap *page = new_bitmap(w, ht, 32);   /* outside the lock: ~140 MB at 600 dpi */
    if (!page) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return SP_OUTOFMEMORY_; }
    for (int y = 0; y < ht; y++) { uint32_t *row = (uint32_t *)(page->top + (size_t)y * page->pitch); for (int x = 0; x < w; x++) row[x] = 0xFFFFFF; }
    if (__builtin_expect(startpage_race_hook(), 0)) {
        static int once = 0;
        if (__atomic_exchange_n(&once, 1, __ATOMIC_ACQ_REL) == 0) print_test_sleep_ms(80);
    }
    gdi_guard g;
    gdi_dc *dc;
    gdi_print *p = print_dc(h, &dc);
    if (!p || !p->job || p->busy || p->in_page || p->m.phys_w != w || p->m.phys_h != ht) {   /* changed meanwhile */
        destroy(page);
        if (p && p->in_page && !p->busy) return 1;
        if (p) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return SP_ERROR_;
    }
    dc->surface = page;
    print_set_vis(dc);
    p->in_page = true;
    return 1;
}
/* ends the page: encodes it into the job outside the lock, then asks the abort procedure */
static int end_page(HDC h)
{
    gdi_print *p; gdi_bitmap *page; tt_page_metrics m;
    {
        gdi_guard g;
        gdi_dc *dc;
        if (!(p = print_dc(h, &dc))) return SP_ERROR_;
        if (!p->job || !p->in_page || p->busy) { tt_set_last_error(ERROR_INVALID_PARAMETER); return SP_ERROR_; }
        page = dc->surface; dc->surface = p->idle;
        p->in_page = false; p->busy = true; m = p->m;
    }
    bool ok = tt_print_job_page(p->job, (const uint32_t *)page->top, page->pitch / 4, page->w, page->h, m.dpi_x, m.dpi_y);
    DWORD e = tt_get_last_error();
    if (__builtin_expect(startpage_race_hook(), 0)) print_test_sleep_ms(140);
    int (WINAPI *abort_proc)(HDC, int);
    {
        gdi_guard g;
        destroy(page);
        if (!print_unbusy(p)) return SP_ERROR_;
        abort_proc = p->abort_proc;
    }
    if (!ok) { tt_set_last_error(e); return SP_ERROR_; }
    if (abort_proc) {
        if (!tt_code_callable((const void *)abort_proc)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return SP_ERROR_; }
        int cont;
        { tt::AppCall app; cont = abort_proc(h, 0); }
        if (!cont) {   /* the program cancelled: the document is gone */
            gdi_guard g;
            if ((p = print_dc(h)) && p->job && !p->busy) { tt_print_job_abort(p->job); p->job = nullptr; }
            return SP_APPABORT_;
        }
    }
    return 1;
}
static WINAPI int tt_EndPage(HDC h) { return end_page(h); }
static WINAPI int tt_EndDoc(HDC h)
{
    bool page;
    {
        gdi_guard g;
        gdi_print *p = print_dc(h);
        if (!p) return SP_ERROR_;
        if (!p->job || p->busy) { tt_set_last_error(ERROR_INVALID_PARAMETER); return SP_ERROR_; }
        page = p->in_page;
    }
    if (page) { int r = end_page(h); if (r <= 0) return r; }   /* a page not ended yet is part of the document */
    tt_print_job *j;
    {
        gdi_guard g;
        gdi_print *p = print_dc(h);
        if (!p || !p->job || p->busy) { if (p) tt_set_last_error(ERROR_INVALID_PARAMETER); return SP_ERROR_; }
        j = p->job; p->job = nullptr;
    }
    return tt_print_job_end(j) ? 1 : SP_ERROR_;
}
static WINAPI int tt_AbortDoc(HDC h)
{
    gdi_guard g;
    gdi_dc *dc;
    gdi_print *p = print_dc(h, &dc);
    if (!p) return SP_ERROR_;
    if (!p->job || p->busy) { tt_set_last_error(ERROR_INVALID_PARAMETER); return SP_ERROR_; }
    if (p->in_page) { destroy(dc->surface); dc->surface = p->idle; p->in_page = false; }
    tt_print_job_abort(p->job);
    p->job = nullptr;
    return 1;
}
static WINAPI int tt_SetAbortProc(HDC h, void *fn)
{
    if (fn && !tt_code_callable(fn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return SP_ERROR_; }
    gdi_guard g;
    gdi_print *p = print_dc(h);
    if (!p) return SP_ERROR_;
    p->abort_proc = (int (WINAPI *)(HDC, int))fn;
    return 1;
}
static WINAPI BOOL tt_CancelDC(HDC h) { if (!gdi_get_dc(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; } return TRUE; }
/* the printer escapes of 16-bit GDI, on today's calls (Escape(STARTDOC) also starts the first page, NEWFRAME
 * ends one and starts the next, ENDDOC ends the last); everything else: 0 (not implemented) */
static bool print_escape_supported(int esc) { return (esc >= 1 && esc <= 2) || (esc >= 8 && esc <= 14); }
static WINAPI int tt_Escape(HDC h, int esc, int n, const void *in, void *out)
{
    tt_page_metrics m;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(h);
        if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
        if (dc->kind != 6 || !dc->print) return 0;
        m = dc->print->m;
    }
    switch (esc) {
    case 8:   /* QUERYESCSUPPORT */
        if (!in || n < 2 || !tt_mem_readable(in, n >= 4 ? sizeof(int) : sizeof(WORD))) return 0;
        return print_escape_supported(n >= 4 ? *(const int *)in : *(const WORD *)in) ? 1 : 0;
    case 1: { int r = tt_EndPage(h); return r > 0 ? tt_StartPage(h) : r; }   /* NEWFRAME */
    case 2: return tt_AbortDoc(h);                                            /* ABORTDOC */
    case 9: return tt_SetAbortProc(h, (void *)in);                            /* SETABORTPROC */
    case 10: {                                                                /* STARTDOC: in = the name (n characters), out = DOCINFOA or NULL */
        std::string name;
        if (in && n > 0) {
            size_t nlen = 0;
            if (!tt_safe_strnlen(in, 1, (size_t)n, &nlen)) return 0;
            if (!tt_probe_try_resize_str(name, nlen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return SP_OUTOFMEMORY_; }
            if (nlen && !tt_peek_copy(&name[0], in, nlen)) return 0;
        }
        if (out && !tt_mem_readable(out, sizeof(DOCINFOA_))) return 0;
        DOCINFOA_ di = { sizeof(DOCINFOA_), name.c_str(), out ? ((const DOCINFOA_ *)out)->lpszOutput : nullptr, nullptr, 0 };
        int r = tt_StartDocA(h, &di);
        if (r <= 0) return r;
        int s = tt_StartPage(h);
        return s > 0 ? r : s;
    }
    case 11: return tt_EndDoc(h);                                             /* ENDDOC (an open page is ended) */
    case 12: if (!out || !tt_mem_writable(out, sizeof(POINT))) return 0; *(POINT *)out = { m.phys_w, m.phys_h }; return 1;   /* GETPHYSPAGESIZE */
    case 13: if (!out || !tt_mem_writable(out, sizeof(POINT))) return 0; *(POINT *)out = { m.off_x, m.off_y }; return 1;     /* GETPRINTINGOFFSET */
    case 14: if (!out || !tt_mem_writable(out, sizeof(POINT))) return 0; *(POINT *)out = { 0, 0 }; return 1;                 /* GETSCALINGFACTOR */
    }
    return 0;
}
static WINAPI int tt_ExtEscape(HDC h, int esc, int n, const void *in, int on, void *out)
{
    (void)on; (void)out;
    int asked = 0;
    if (esc == 8 && in && n >= 4 && !tt_peek_copy(&asked, in, sizeof asked)) return 0;
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { if (n < 0x10000000) tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (dc->kind != 6 || !dc->print) return 0;
    if (esc == 8 && in && n >= 4) return print_escape_supported(asked) ? 1 : 0;   /* QUERYESCSUPPORT */
    return 0;
}
static WINAPI BOOL tt_GetICMProfileW(HDC h, DWORD *n, LPWSTR name)
{
    uint32_t cap = 0;
    if (!n || !tt_mem_writable(n, sizeof *n) || !tt_peek_u32(n, &cap)) { tt_set_last_error(n ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER); return FALSE; }
    {
        gdi_shared_guard_ms sg;
        if (!(sg ? gdi_get_shared(h, G_DC) : gdi_get_locked_raw(h, G_DC))) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    static const char16_t path[] = u"C:\\windows\\system32\\spool\\drivers\\color\\sRGB Color Space Profile.icm";
    static_assert(sizeof(char16_t) == sizeof(WCHAR), "WCHAR size");
    const uint32_t need = (uint32_t)(sizeof path / sizeof path[0]);
    if (!name || cap < need) {
        if (!tt_poke((uint32_t *)n, need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_copy(name, path, sizeof path) || !tt_poke((uint32_t *)n, need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetICMProfileA(HDC h, DWORD *n, LPSTR name)
{
    uint32_t cap = 0;
    if (!n || !tt_mem_writable(n, sizeof *n) || !tt_peek_u32(n, &cap)) { tt_set_last_error(n ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER); return FALSE; }
    {
        gdi_shared_guard_ms sg;
        if (!(sg ? gdi_get_shared(h, G_DC) : gdi_get_locked_raw(h, G_DC))) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    static const char path[] = "C:\\windows\\system32\\spool\\drivers\\color\\sRGB Color Space Profile.icm";
    const uint32_t need = (uint32_t)sizeof path;
    if (!name || cap < need) {
        if (!tt_poke((uint32_t *)n, need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_copy(name, path, sizeof path) || !tt_poke((uint32_t *)n, need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static std::unordered_map<HDC, int> gdi_icm_modes;
static uint32_t gdi_icm_count;
extern "C" void tt_gdi_icm_mode_erase(HDC h)
{
    if (!gdi_icm_modes.empty() && gdi_icm_modes.erase(h))
        __atomic_store_n(&gdi_icm_count, (uint32_t)gdi_icm_modes.size(), __ATOMIC_RELEASE);
}
extern "C" WINAPI bool tt_gdi_icm_has_entries(void) { return __atomic_load_n(&gdi_icm_count, __ATOMIC_RELAXED) != 0u; }
static WINAPI int tt_SetICMMode(HDC h, int m)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    auto it = gdi_icm_modes.find(dc->handle);
    int cur = (it != gdi_icm_modes.end()) ? it->second : 1 /* ICM_OFF */;
    if (m == 3 /* ICM_QUERY */) return cur;
    if (m == 1 /* ICM_OFF */ || m == 2 /* ICM_ON */ || m == 4 /* ICM_DONE_OUTSIDEDC */) {
        if (dc->mf && dc->type == G_ENHMETADC) tt_mf_icm(dc, m);
        if (m == 1 /* ICM_OFF */) gdi_icm_modes.erase(dc->handle);
        else gdi_icm_modes[dc->handle] = m;
        __atomic_store_n(&gdi_icm_count, (uint32_t)gdi_icm_modes.size(), __ATOMIC_RELEASE);
        return cur;
    }
    return 0;
}
/* Gamma ramps. The ramp works on this program's own picture (gamma.h), never on the monitor. What is accepted: Windows 11 10.0.26100,
   q1440.gamma.* (RUN16-ANSWERS.md J). A D3D ramp (IDirect3DDevice9::SetGammaRamp, IDXGIOutput::SetGammaControl) is DXVK's own and does
   not come here. */
int tt_gamma_on;
unsigned tt_gamma_gen;   /* 0: gamma_ramp is not filled in, the ramp from the start; bumped under gamma_lock with RELEASE */
static pthread_mutex_t gamma_lock = PTHREAD_MUTEX_INITIALIZER;
static WORD gamma_ramp[3 * 256];
unsigned tt_gamma_table(uint8_t table[3 * 256])
{
    tt::ScopedLock l(gamma_lock);
    const unsigned gen = tt_gamma_gen;
    for (int i = 0; i < 768; i++) table[i] = (uint8_t)(gen ? gamma_ramp[i] >> 8 : i);
    return gen;
}
/* may this DC's ramp be read and set; sets the last error */
static bool gamma_dc_ok(HDC h)
{
    if (!h) return false;   /* (Windows leaves the last error) */
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    const bool no = dc && (dc->print || dc->kind == 5 /* a Windows metafile */ || dc->kind == 6);
    tt_set_last_error(no && !dc->print ? ERROR_INVALID_PARAMETER : 0);
    return dc && !no;
}
static WINAPI BOOL tt_GetDeviceGammaRamp(HDC h, WORD *r)
{
    if (!r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h) tt_guest_touch(r, sizeof gamma_ramp);
    if (!gamma_dc_ok(h)) return FALSE;
    WORD now[3 * 256];
    {
        tt::ScopedLock l(gamma_lock);
        for (int i = 0; i < 768; i++) now[i] = tt_gamma_gen ? gamma_ramp[i] : (WORD)((i & 255) * 257);
    }
    tt_guest_write(r, now, sizeof now);
    return TRUE;
}
static WINAPI BOOL tt_SetDeviceGammaRamp(HDC h, const WORD *r)
{
    if (!r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WORD now[3 * 256];
    if (h) tt_guest_read(now, r, sizeof now);
    if (!gamma_dc_ok(h)) return FALSE;
    /* the three ramps Windows refuses, without an error: all 0, all FFFF, falling */
    bool zero = true, ones = true, falling = true, same = true;
    for (int i = 0; i < 768; i++) {
        zero &= now[i] == 0; ones &= now[i] == 0xFFFF; falling &= now[i] == 0xFFFF - (i & 255) * 257;
        same &= now[i] >> 8 == (i & 255);
    }
    if (zero || ones || falling) return FALSE;
    bool changed_visual;
    {
        tt::ScopedLock l(gamma_lock);
        if (tt_gamma_gen && !memcmp(gamma_ramp, now, sizeof now)) return TRUE;
        const bool was_on = __atomic_load_n(&tt_gamma_on, __ATOMIC_RELAXED) != 0;
        memcpy(gamma_ramp, now, sizeof now);
        unsigned next = tt_gamma_gen + 1;
        if (!next) next = 1;
        __atomic_store_n(&tt_gamma_gen, next, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_gamma_on, !same, __ATOMIC_RELEASE);
        changed_visual = was_on || !same;
    }
    if (changed_visual) tt_gdi_gamma_changed();
    return TRUE;
}
/* a printer DC spooling as EMF: true only if the DC is a valid printing metafile DC */
static WINAPI TT_NOSP BOOL tt_GdiIsMetaPrintDC(HDC h)
{
    gdi_shared_guard_ms sg;
    gdi_dc *dc = static_cast<gdi_dc *>(sg ? gdi_get_shared(h, G_DC) : gdi_get_locked_raw(h, G_DC));
    if (!dc) return FALSE;
    return (dc->print && dc->mf) ? TRUE : FALSE;
}

/* COLORADJUSTMENT { caSize, caFlags, caIlluminantIndex, caRed/Green/BlueGamma, caReferenceBlack/White, caContrast,
 * caBrightness, caColorfulness, caRedGreenTint }: kept per DC within the documented ranges (StretchBlt's HALFTONE
 * mode would apply it; Titania's halftone stretch does not) */
static WINAPI TT_NOSP BOOL tt_GetColorAdjustment(HDC h, void *ca)
{
    if (ca && !tt_mem_writable(ca, 24)) return FALSE;
    int16_t v[12];
    bool found = false;
    {
        gdi_shared_guard_ms sg;
        gdi_dc *dc = static_cast<gdi_dc *>(sg ? gdi_get_shared(h, G_DC) : gdi_get_locked_raw(h, G_DC));
        if (dc) {
            found = true;
            if (ca) memcpy(v, dc->color_adj, sizeof v);
        }
    }
    if (!found) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!ca) return FALSE;
    return tt_poke_copy(ca, v, sizeof v);
}
static WINAPI BOOL tt_SetColorAdjustment(HDC h, const void *ca)
{
    int16_t v[12];
    if (ca && !tt_peek_copy(v, ca, sizeof v)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    auto in = [](int x, int lo, int hi) { return x >= lo && x <= hi; };
    bool ok = ca && v[0] == 24 && !((uint16_t)v[1] & ~3u) && in(v[2], 0, 8);
    for (int i = 3; ok && i < 6; i++) ok = in((uint16_t)v[i], 2500, 65000);
    ok = ok && in(v[6], 0, 4000) && in(v[7], 6000, 10000);
    for (int i = 8; ok && i < 12; i++) ok = in(v[i], -100, 100);
    if (!ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(dc->color_adj, v, sizeof dc->color_adj);
    return TRUE;
}

/* user32 drawing that needs DC internals */
static bool draw_edge_local(HDC h, RECT &rc, UINT edge, UINT flags)
{
    bool valid_dc = false;
    { gdi_guard g; valid_dc = gdi_get_dc(h) != nullptr; }
    typedef DWORD (WINAPI *gsc_t)(int);
    static void *gsc_slot;
    auto gsc = (gsc_t)tt_cached_builtin(&gsc_slot, "user32", "GetSysColor");
    /* COLOR_3DHILIGHT 20, COLOR_3DLIGHT 22, COLOR_3DSHADOW 16, COLOR_3DDKSHADOW 21 */
    COLORREF outer_tl, outer_br, inner_tl, inner_br;
    bool raised_out = edge & 1, sunken_out = edge & 2, raised_in = edge & 4, sunken_in = edge & 8;
    outer_tl = raised_out ? gsc(22) : gsc(16); outer_br = raised_out ? gsc(21) : gsc(20);
    inner_tl = raised_in ? gsc(20) : gsc(21); inner_br = raised_in ? gsc(16) : gsc(22);
    auto line = [&](COLORREF c, int l, int t, int rr, int b) { if (!valid_dc) return; HGDIOBJ br = tt_CreateSolidBrush(c); RECT x = { l, t, rr, b }; tt_FillRect(h, &x, br); tt_DeleteObject(br); };
    auto ring = [&](bool on, COLORREF tl, COLORREF bri) {
        if (!on) return;
        if (flags & 2 /* BF_TOP */) line(tl, rc.left, rc.top, rc.right, rc.top + 1);
        if (flags & 1 /* BF_LEFT */) line(tl, rc.left, rc.top, rc.left + 1, rc.bottom);
        if (flags & 8 /* BF_BOTTOM */) line(bri, rc.left, rc.bottom - 1, rc.right, rc.bottom);
        if (flags & 4 /* BF_RIGHT */) line(bri, rc.right - 1, rc.top, rc.right, rc.bottom);
        if (flags & 1) rc.left++;
        if (flags & 2) rc.top++;
        if (flags & 4) rc.right--;
        if (flags & 8) rc.bottom--;
    };
    ring(raised_out || sunken_out, outer_tl, outer_br);
    ring(raised_in || sunken_in, inner_tl, inner_br);
    if (flags & 0x800 /* BF_MIDDLE */) line(gsc(15), rc.left, rc.top, rc.right, rc.bottom);
    return valid_dc;
}
static WINAPI BOOL tt_DrawEdge(HDC h, RECT *r, UINT edge, UINT flags)
{
    RECT rc = rect_arg(r);   /* NULL is the program's access violation (sweep112) */
    if ((flags & 0x2000 /* BF_ADJUST */) && !tt_mem_writable(r, sizeof *r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    bool valid_dc = draw_edge_local(h, rc, edge, flags);
    if (flags & 0x2000 /* BF_ADJUST */) {
        if (!tt_mem_writable(r, sizeof *r) || !tt_poke_copy(r, &rc, sizeof rc)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    if (!valid_dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}
/* a filled triangle pointing up (0), down (1), left (2) or right (3), `n` rows deep, its tip at the
 * centre of r shifted by (dx, dy) */
static void draw_arrow(HDC h, const RECT &r, int dir, int n, COLORREF c, int dx, int dy)
{
    HGDIOBJ br = tt_CreateSolidBrush(c);
    int cx = (r.left + r.right) / 2 + dx, cy = (r.top + r.bottom) / 2 + dy;
    for (int i = 0; i < n; i++) {
        RECT x;
        switch (dir) {
        case 0: x = { cx - i, cy - n / 2 + i, cx + i + 1, cy - n / 2 + i + 1 }; break;
        case 1: x = { cx - i, cy + (n - 1) / 2 - i, cx + i + 1, cy + (n - 1) / 2 - i + 1 }; break;
        case 2: x = { cx - n / 2 + i, cy - i, cx - n / 2 + i + 1, cy + i + 1 }; break;
        default: x = { cx + (n - 1) / 2 - i, cy - i, cx + (n - 1) / 2 - i + 1, cy + i + 1 }; break;
        }
        tt_FillRect(h, &x, br);
    }
    tt_DeleteObject(br);
}
/* DFC_BUTTON check boxes and radio buttons, drawn as Windows 10's themed glyphs (Titania's controls
 * all have the Windows 10 look): a 1 px box or circle, the check mark, the mixed-state square or the
 * radio dot in the frame's colour; DFCS_HOT, DFCS_PUSHED and DFCS_INACTIVE pick the hot, pressed and
 * disabled colours. The glyph is square, centred in r and scaled with it (13 px at 96 dpi). */
static void draw_button_glyph(HDC h, const RECT &r, bool radio, int check, UINT state)
{
    int w = r.right - r.left, hh = r.bottom - r.top, s = w < hh ? w : hh;
    if (s < 4) return;
    int x0 = r.left + (w - s) / 2, y0 = r.top + (hh - s) / 2;
    bool hot = state & 0x1000 /* DFCS_HOT */, pushed = state & 0x200 /* DFCS_PUSHED */, inactive = state & 0x100 /* DFCS_INACTIVE */;
    COLORREF frame = inactive ? 0xCCCCCC : pushed ? 0x995400 /* #005499 */ : hot ? 0xD77800 /* #0078D7 */ : 0x333333;
    COLORREF fill = pushed && !inactive ? 0xF7E4CC /* #CCE4F7 */ : 0xFFFFFF;
    COLORREF mark = inactive ? 0xCCCCCC : pushed ? 0x995400 : hot ? 0xD77800 : 0x000000;
    HGDIOBJ fb = tt_CreateSolidBrush(frame), ib = tt_CreateSolidBrush(fill), mb = tt_CreateSolidBrush(mark);
    auto span = [&](int xa, int xb, int y, HGDIOBJ b) {
        RECT p = { x0 + xa, y0 + y, x0 + xb, y0 + y + 1 };
        tt_FillRect(h, &p, b);
    };
    if (!radio) {
        RECT box = { x0, y0, x0 + s, y0 + s }, in = { x0 + 1, y0 + 1, x0 + s - 1, y0 + s - 1 };
        tt_FillRect(h, &box, fb); tt_FillRect(h, &in, ib);
        if (check == 2) {   /* mixed: a square inside, 3 px from the frame at 13 px */
            int m = (s * 3 + 6) / 13;
            RECT q = { x0 + m, y0 + m, x0 + s - m, y0 + s - m };
            tt_FillRect(h, &q, mb);
        } else if (check == 1) {   /* the check mark: down from (3,6) to (5,8), then up to (10,3), 2 px thick at 13 px */
            double k = s / 13.0, t = s >= 20 ? 2.0 * k : 1.6;
            double ht = t * 0.5, ht2 = ht * ht;
            struct Seg { double x0, y0, dx, dy, inv_l; };
            double ax = 2.5 * k, ay = 6.0 * k, bx = 5.0 * k, by = 8.5 * k, cx = 10.5 * k, cy = 3.0 * k;
            auto make_seg = [](double x1, double y1, double x2, double y2) -> Seg {
                double dx = x2 - x1, dy = y2 - y1, l = dx * dx + dy * dy;
                return { x1, y1, dx, dy, l > 0.0 ? 1.0 / l : 0.0 };
            };
            const Seg seg[2] = { make_seg(ax, ay, bx, by), make_seg(bx, by, cx, cy) };
            for (int y = 1; y < s - 1; y++) {
                double fy = y + 0.5;
                int run_x = -1;
                for (int x = 1; x < s - 1; x++) {
                    double fx = x + 0.5, d2 = 1e18;
                    for (const Seg &g : seg) {
                        double u = g.inv_l > 0.0 ? ((fx - g.x0) * g.dx + (fy - g.y0) * g.dy) * g.inv_l : 0.0;
                        if (u < 0.0) u = 0.0; else if (u > 1.0) u = 1.0;
                        double ex = g.x0 + u * g.dx - fx, ey = g.y0 + u * g.dy - fy;
                        double e2 = ex * ex + ey * ey;
                        if (e2 < d2) d2 = e2;
                    }
                    if (d2 <= ht2) {
                        if (run_x < 0) run_x = x;
                    } else if (run_x >= 0) {
                        span(run_x, x, y, mb);
                        run_x = -1;
                    }
                }
                if (run_x >= 0) span(run_x, s - 1, y, mb);
            }
        }
    } else {
        double c = (s - 1) / 2.0, ro = s / 2.0, ri = ro - 1.0, rd = s * 3.0 / 13.0;   /* frame, inside, dot (6 px wide at 13 px) */
        double ro_lim = ro - 0.25, ri_lim = ri - 0.25;
        double ro2 = ro_lim * ro_lim, ri2 = ri_lim > 0.0 ? ri_lim * ri_lim : 0.0, rd2 = rd * rd;
        for (int y = 0; y < s; y++) {
            double dy = y - c, dy2 = dy * dy;
            if (dy2 > ro2) continue;
            HGDIOBJ cur_b = nullptr;
            int run_x = 0;
            for (int x = 0; x < s; x++) {
                double dx = x - c, d2 = dx * dx + dy2;
                HGDIOBJ b = nullptr;
                if (d2 <= ro2) b = (check && d2 < rd2) ? mb : (d2 >= ri2 ? fb : ib);
                if (b != cur_b) {
                    if (cur_b) span(run_x, x, y, cur_b);
                    cur_b = b;
                    run_x = x;
                }
            }
            if (cur_b) span(run_x, s, y, cur_b);
        }
    }
    tt_DeleteObject(fb); tt_DeleteObject(ib); tt_DeleteObject(mb);
}
/* DrawFrameControl: buttons with their glyphs. DFC_BUTTON check boxes and radio buttons (above),
 * DFC_SCROLL arrows, the combo box arrow and the size grip; DFC_MENU glyphs black on white (menus use
 * them as masks); other types as plain buttons. */
static WINAPI BOOL tt_DrawFrameControl(HDC h, RECT *r, UINT type, UINT state)
{
    RECT rc = rect_arg(r);   /* NULL is the program's access violation; an empty rectangle fails (sweep112) */
    { gdi_guard g; if (!gdi_get_dc(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; } }
    if (type < 1 || type > 5) return FALSE;
    typedef DWORD (WINAPI *gsc_t)(int);
    static void *gsc_slot;
    auto gsc = (gsc_t)tt_cached_builtin(&gsc_slot, "user32", "GetSysColor");
    int w = rc.right - rc.left, hh = rc.bottom - rc.top, s = w < hh ? w : hh;
    if (s <= 0) return FALSE;
    UINT kind = state & 0xFF;
    if (type == 2 /* DFC_MENU */) {
        HGDIOBJ white = tt_CreateSolidBrush(0xFFFFFF);
        tt_FillRect(h, &rc, white); tt_DeleteObject(white);
        int n = s / 3 > 1 ? s / 3 : 1;
        if (kind == 0 /* DFCS_MENUARROW */) draw_arrow(h, rc, 3, n, 0, 0, 0);
        else if (kind == 4 /* DFCS_MENUARROWRIGHT */) draw_arrow(h, rc, 2, n, 0, 0, 0);
        else if (kind == 2 /* DFCS_MENUBULLET */) {
            int d = s / 3 > 2 ? s / 3 : 2, cx = (rc.left + rc.right) / 2, cy = (rc.top + rc.bottom) / 2;
            HGDIOBJ br = tt_CreateSolidBrush(0);
            for (int y = -d / 2; y < (d + 1) / 2; y++) {   /* a small disc */
                int half = (int)sqrt((double)(d * d) / 4.0 - (y + 0.5) * (y + 0.5));
                RECT x = { cx - half, cy + y, cx + half + (d & 1), cy + y + 1 };
                tt_FillRect(h, &x, br);
            }
            tt_DeleteObject(br);
        } else if (kind == 1 /* DFCS_MENUCHECK */) {   /* a check mark: a short stroke down, a long one up, 3 px thick */
            HGDIOBJ br = tt_CreateSolidBrush(0);
            int u = s / 8 > 1 ? s / 8 : 1, x0 = rc.left + (w - 6 * u) / 2, y0 = rc.top + (hh - 6 * u) / 2;
            for (int i = 0; i < 6 * u; i++) {   /* down for 2 units, then up for 4 */
                int y = i < 2 * u ? 2 * u + i : 4 * u - (i - 2 * u);
                RECT x = { x0 + i, y0 + y - u, x0 + i + 1, y0 + y + u };
                tt_FillRect(h, &x, br);
            }
            tt_DeleteObject(br);
        }
        return TRUE;
    }
    if (type == 4 /* DFC_BUTTON */ && kind != 0x10 /* DFCS_BUTTONPUSH */) {
        bool checked = state & 0x400 /* DFCS_CHECKED */;
        if (kind == 2 /* DFCS_BUTTONRADIOMASK: black where the radio glyph is, on white */) {
            HGDIOBJ white = tt_CreateSolidBrush(0xFFFFFF), black = tt_CreateSolidBrush(0);
            tt_FillRect(h, &rc, white);
            int x0 = rc.left + (w - s) / 2, y0 = rc.top + (hh - s) / 2;
            double c = (s - 1) / 2.0, ro_lim = s / 2.0 - 0.25, ro2 = ro_lim * ro_lim;
            for (int y = 0; y < s; y++) {
                double dy = y - c, dy2 = dy * dy;
                if (dy2 > ro2) continue;
                int run_x = -1;
                for (int x = 0; x < s; x++) {
                    double dx = x - c;
                    if (dx * dx + dy2 <= ro2) {
                        if (run_x < 0) run_x = x;
                    } else if (run_x >= 0) {
                        RECT p = { x0 + run_x, y0 + y, x0 + x, y0 + y + 1 };
                        tt_FillRect(h, &p, black);
                        run_x = -1;
                    }
                }
                if (run_x >= 0) {
                    RECT p = { x0 + run_x, y0 + y, x0 + s, y0 + y + 1 };
                    tt_FillRect(h, &p, black);
                }
            }
            tt_DeleteObject(white); tt_DeleteObject(black);
            return TRUE;
        }
        bool radio = kind == 4 /* DFCS_BUTTONRADIO */ || kind == 1 /* DFCS_BUTTONRADIOIMAGE */;
        draw_button_glyph(h, rc, radio, !checked ? 0 : kind == 8 /* DFCS_BUTTON3STATE */ ? 2 : 1, state);
        return TRUE;
    }
    bool pushed = state & 0x200 /* DFCS_PUSHED */, flat = state & 0x4000 /* DFCS_FLAT */, inactive = state & 0x100 /* DFCS_INACTIVE */;
    if (type == 3 /* DFC_SCROLL */ && (kind == 8 || kind == 0x10) /* DFCS_SCROLLSIZEGRIP(RIGHT) */) {
        HGDIOBJ face = tt_CreateSolidBrush(gsc(15));
        HGDIOBJ hi = tt_CreateSolidBrush(gsc(20)), sh = tt_CreateSolidBrush(gsc(16));
        tt_FillRect(h, &rc, face); tt_DeleteObject(face);
        for (int k = 0; k < 3; k++) {   /* three diagonal ridges in the corner */
            int d = 4 * k + 2;
            int i0 = std::max(0, d - s + 1), i1 = std::min(s - 1, d);
            for (int i = i0; i <= i1; i++) {
                int x = rc.right - 1 - i, y = rc.bottom - 1 - (d - i);
                RECT a = { x, y, x + 1, y + 1 }, b2 = { x, y + 1, x + 1, y + 2 };
                tt_FillRect(h, &a, hi); if (b2.bottom <= rc.bottom) tt_FillRect(h, &b2, sh);
            }
        }
        tt_DeleteObject(hi); tt_DeleteObject(sh);
        return TRUE;
    }
    bool adjust = (state & 0x2000 /* DFCS_ADJUSTRECT */) != 0;
    if (adjust && !tt_mem_writable(r, sizeof *r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (pushed && flat) {   /* a pressed scroll bar arrow: flat, a shadow frame */
        HGDIOBJ face = tt_CreateSolidBrush(gsc(15)), sh = tt_CreateSolidBrush(gsc(16));
        tt_FillRect(h, &rc, face); tt_FrameRect(h, &rc, sh);
        tt_DeleteObject(face); tt_DeleteObject(sh);
        if (adjust) { rc.left++; rc.top++; rc.right--; rc.bottom--; }
    } else draw_edge_local(h, rc, pushed ? 0xA /* EDGE_SUNKEN */ : 0x5 /* EDGE_RAISED */, 0x80F /* BF_RECT | BF_MIDDLE */);
    if (type == 3 && (kind <= 3 || kind == 5)) {
        int dir = kind == 5 ? 1 : (int)kind, n = s / 4 > 1 ? s / 4 : 1, off = pushed ? 1 : 0;
        if (inactive) { draw_arrow(h, rc, dir, n, gsc(20), off + 1, off + 1); draw_arrow(h, rc, dir, n, gsc(16), off, off); }
        else draw_arrow(h, rc, dir, n, gsc(18) /* COLOR_BTNTEXT */, off, off);
    }
    if (adjust && (!tt_mem_writable(r, sizeof *r) || !tt_poke_copy(r, &rc, sizeof rc))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
/* DefWindowProc's WM_ERASEBKGND: the class background brush */
extern "C++" bool tt_gdi_erase_background(HWND hwnd, HDC dc)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w || !w->cls || !w->cls->background) return false;
    RECT r = { 0, 0, w->client.right - w->client.left, w->client.bottom - w->client.top };
    tt_FillRect(dc, &r, (HGDIOBJ)w->cls->background);
    return true;
}

/* ------------------------------------------------------------------ system colours (user32) */

/* Win11 26100 defaults: HIGHLIGHT and MENUHILIGHT are the default accent #0078D4; index 25 is unused (0) */
static COLORREF sys_colors[31] = {
    0xC8C8C8, 0x000000, 0xD1B499, 0xDBCDBF, 0xF0F0F0, 0xFFFFFF, 0x646464, 0x000000, 0x000000, 0x000000, 0xB4B4B4,
    0xFCF7F4, 0xABABAB, 0xD47800, 0xFFFFFF, 0xF0F0F0, 0xA0A0A0, 0x6D6D6D, 0x000000, 0x000000, 0xFFFFFF, 0x696969,
    0xE3E3E3, 0x000000, 0xE1FFFF, 0x000000, 0xCC6600, 0xEAD1B9, 0xF2E4D7, 0xD47800, 0xF0F0F0,
};
static HGDIOBJ sys_brushes[31];
static WINAPI DWORD tt_GetSysColor(int i) { if (i < 0 || i >= 31) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; } return sys_colors[i]; }
static WINAPI __attribute__((noinline, cold)) HGDIOBJ get_sys_color_brush_init(int i)
{
    gdi_guard g;
    HGDIOBJ b = __atomic_load_n(&sys_brushes[i], __ATOMIC_ACQUIRE);
    if (!b) {   /* stock-like: DeleteObject leaves them alone */
        b = tt_CreateSolidBrush(sys_colors[i]);
        if (gdi_obj *o = gdi_get(b)) o->stock = true;
        __atomic_store_n(&sys_brushes[i], b, __ATOMIC_RELEASE);
    }
    return b;
}
static WINAPI __attribute__((no_stack_protector)) HGDIOBJ tt_GetSysColorBrush(int i)
{
    if (__builtin_expect((unsigned)i >= 31u, 0)) return nullptr;
    if (HGDIOBJ b = __atomic_load_n(&sys_brushes[i], __ATOMIC_ACQUIRE)) return b;
    return get_sys_color_brush_init(i);
}
static WINAPI BOOL tt_SetSysColors(int n, const INT *idx, const COLORREF *c)
{
    if (n == 0) return TRUE;
    size_t ib = 0, cb = 0;
    bool ok = n > 0 && idx && c &&
              tt::checked_mul((size_t)n, sizeof(INT), &ib) &&
              tt::checked_mul((size_t)n, sizeof(COLORREF), &cb) &&
              tt_mem_readable(idx, ib) && tt_mem_readable(c, cb);
    tt::guest_array<INT, 32> which(ok ? (size_t)n : 0);
    tt::guest_array<COLORREF, 32> colors(ok ? (size_t)n : 0);
    if (!ok || !which.p || !colors.p || !which.read(idx, (size_t)n) || !colors.read(c, (size_t)n)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    gdi_guard g;
    for (int k = 0; k < n; k++) if (int i = which.p[k]; i >= 0 && i < 31) {
        sys_colors[i] = colors.p[k] & 0xFFFFFF;
        HGDIOBJ h = __atomic_load_n(&sys_brushes[i], __ATOMIC_RELAXED);
        if (gdi_brush *b = static_cast<gdi_brush *>(gdi_get(h, G_BRUSH))) b->color = sys_colors[i];
    }
    return TRUE;
}

TT_EXPORTS("gdi32", gdi32_core, TT_X(GetDIBColorTable), TT_X(SetDIBColorTable), TT_X(StretchDIBits), TT_X(SetDIBitsToDevice), TT_X(GetPixel),
    TT_X(SetPixel), TT_X(SetPixelV), TT_X(ExtFloodFill), TT_X(FloodFill), TT_X(SetBoundsRect), TT_X(GetBoundsRect), TT_X(GdiComment), TT_X(StartDocW),
    TT_X(StartDocA), TT_X(EndDoc), TT_X(StartPage), TT_X(EndPage), TT_X(AbortDoc), TT_X(SetAbortProc), TT_X(CancelDC), TT_X(Escape), TT_X(ExtEscape),
    TT_X(GetICMProfileW), TT_X(GetICMProfileA), TT_X(SetICMMode), TT_X(GetDeviceGammaRamp), TT_X(SetDeviceGammaRamp), TT_X(GdiIsMetaPrintDC),
    TT_X(GetColorAdjustment), TT_X(SetColorAdjustment))
TT_EXPORTS("gdi32", gdi32_more, TT_X(AnimatePalette), TT_X(SetSystemPaletteUse), TT_X(GetSystemPaletteUse), TT_X(CreateDIBPatternBrush), TT_X(FixBrushOrgEx), TT_X(UpdateColors),
    TT_X(GdiIsMetaFileDC), TT_X(GdiIsPlayMetafileDC), TT_X(EnumObjects))
TT_EXPORTS("user32", user32_gdi, TT_X(DrawEdge), TT_X(DrawFrameControl), TT_X(GetSysColor), TT_X(GetSysColorBrush), TT_X(SetSysColors))
