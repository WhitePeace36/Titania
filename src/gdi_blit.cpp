/* gdi_blit.cpp: fills, blits, GradientFill (split from gdi.cpp) */
#include "gdi_internal.h"

/* ------------------------------------------------------------------ fills */

static inline bool dc_no_draw(const gdi_dc *dc) { return dc->kind == 3 || dc->kind == 4 || (dc->kind == 6 && dc->print && !dc->print->in_page); }

/* Test-only mid-copy pause hook (TITANIA_TEST_HOOKS=1 + TITANIA_TEST_GDI_BLIT_PAUSE_MS=<ms>): zero cost when unset. */
static __attribute__((noinline, cold)) void blit_test_pause_slow(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, nullptr);
}
static int g_blit_test_pause_ms = -1;
static pthread_once_t g_blit_test_pause_once = PTHREAD_ONCE_INIT;
static __attribute__((noinline, cold)) int blit_test_pause_ms_slow(void)
{
    pthread_once(&g_blit_test_pause_once, [] {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_TEST_GDI_BLIT_PAUSE_MS");
        int ms = (h && strcmp(h, "1") == 0 && e) ? atoi(e) : 0;
        __atomic_store_n(&g_blit_test_pause_ms, ms > 0 ? ms : 0, __ATOMIC_RELEASE);
    });
    return __atomic_load_n(&g_blit_test_pause_ms, __ATOMIC_ACQUIRE);
}
static inline int blit_test_pause_ms(void)
{
    int v = __atomic_load_n(&g_blit_test_pause_ms, __ATOMIC_ACQUIRE);
    return __builtin_expect(v >= 0, 1) ? v : blit_test_pause_ms_slow();
}

static BOOL fill_region_dev(gdi_dc *dc, const pixman_region32_t *dev_rgn, gdi_paint *p, bool allow_unlock = false)
{
    if (!dc->surface || dc_no_draw(dc)) return TRUE;
    pixman_region32_t clip;
    gdi_clip_region(dc, &clip);
    pixman_region32_translate(&clip, -dc->origin.x, -dc->origin.y);
    pixman_region32_intersect(&clip, &clip, (pixman_region32_t *)dev_rgn);
    pixman_region32_translate(&clip, dc->origin.x, dc->origin.y);
    int n; pixman_box32_t *b = pixman_region32_rectangles(&clip, &n);
    pixman_box32_t *e = pixman_region32_extents(&clip);
    RECT ch = { e->x1, e->y1, e->x2, e->y2 };
    bool overwrite = n == 1 && p->solid && p->rop2 == 13;
    gdi_view v;
    if (!n || !gdi_begin(dc, &v, &ch, overwrite)) { pixman_region32_fini(&clip); return TRUE; }
    gdi_bitmap *db = dc->surface;
    HDC dst_h = dc->handle;
    bool win_unlock = allow_unlock && p->solid && (tt_gdi_lock_depth() == 1) &&
                      dc->kind == 1 && db->window_surface && db->surface_entry && db->argb();
    if (win_unlock) {
        std::shared_ptr<uint8_t> win_backing = gdi_surface_pin_draw(db);
        if (win_backing) {
            int pms = blit_test_pause_ms();
            bool pause_mid = __builtin_expect(pms > 0, 0) && (int64_t)(ch.right - ch.left) * (ch.bottom - ch.top) >= 65536;
            {
                gdi_unlock_scope unlock(true);
                for (int i = 0; i < n; i++) {
                    if (__builtin_expect(pause_mid && b[i].y2 - b[i].y1 >= 2, 0)) {
                        int ym = b[i].y1 + (b[i].y2 - b[i].y1) / 2;
                        gdi_paint_box(&v, &clip, p, b[i].x1, b[i].y1, b[i].x2, ym);
                        blit_test_pause_slow(pms);
                        pause_mid = false;
                        gdi_paint_box(&v, &clip, p, b[i].x1, ym, b[i].x2, b[i].y2);
                    } else {
                        gdi_paint_box(&v, &clip, p, b[i].x1, b[i].y1, b[i].x2, b[i].y2);
                    }
                }
                gdi_surface_unpin_draw(db, std::move(win_backing));
            }
            pixman_region32_fini(&clip);
            if (gdi_dc *dc_now = gdi_get_dc_nowait(dst_h); dc_now && dc_now->surface == db) gdi_touched(dc_now, &ch);
            return TRUE;
        }
    }
    for (int i = 0; i < n; i++) gdi_paint_box(&v, &clip, p, b[i].x1, b[i].y1, b[i].x2, b[i].y2);
    pixman_region32_fini(&clip);
    gdi_end(dc, &ch);
    return TRUE;
}
static WINAPI __attribute__((noinline)) TT_NOSP DWORD gdi_get_sys_color_ms(int idx)
{
    typedef DWORD (WINAPI *gsc_t)(int);
    static void *gsc_slot;
    auto gsc = (gsc_t)tt_cached_builtin(&gsc_slot, "user32", "GetSysColor");
    return gsc ? gsc(idx) : 0xFFFFFF;
}
static BOOL fill_rect_with_sysv(gdi_dc *dc, const RECT *lr, gdi_paint *p, bool allow_unlock = false)
{
    if (!dc->surface || dc_no_draw(dc)) return TRUE;
    RECT d = gdi_rect_to_dev(dc, lr);
    int64_t x0 = std::max<int64_t>(d.left, -(int64_t)dc->origin.x);
    int64_t y0 = std::max<int64_t>(d.top, -(int64_t)dc->origin.y);
    int64_t x1 = std::min<int64_t>(d.right, (int64_t)dc->surface->w - dc->origin.x);
    int64_t y1 = std::min<int64_t>(d.bottom, (int64_t)dc->surface->h - dc->origin.y);
    if (x1 <= x0 || y1 <= y0) return TRUE;
    pixman_region32_t r; pixman_region32_init_rect(&r, (int)x0, (int)y0, (unsigned)(x1 - x0), (unsigned)(y1 - y0));
    BOOL ok = fill_region_dev(dc, &r, p, allow_unlock);
    pixman_region32_fini(&r);
    return ok;
}
static WINAPI __attribute__((noinline)) BOOL fill_rect_with(gdi_dc *dc, const RECT *lr, gdi_paint *p, bool allow_unlock = false)
{
    return fill_rect_with_sysv(dc, lr, p, allow_unlock);
}
/* a brush handle or (COLOR_* + 1) */
static bool paint_for_brush(gdi_dc *dc, HGDIOBJ hb, gdi_paint *p)
{
    if ((uintptr_t)hb <= 31 && hb) {
        *p = gdi_paint(); p->color = gdi_pixel(gdi_get_sys_color_ms((int)(uintptr_t)hb - 1)); p->rop2 = 13;
        return true;
    }
    /* Windows selects the brush in and back out: a selected brush deleted meanwhile goes with the first step, the
     * second one then fails and the brush stays selected */
    gdi_obj *cur = gdi_get(dc->s.brush), *nb = hb ? gdi_get(hb, G_BRUSH) : nullptr;
    if (cur && cur->doomed && nb && nb != cur) { if (!nb->stock) nb->selected++; dc->s.brush = nb->handle; deselect(cur); dc_fast_publish(dc); }
    HGDIOBJ old = dc->s.brush; int rop = dc->s.rop2;
    if (hb) dc->s.brush = hb;
    dc->s.rop2 = 13;
    bool ok = gdi_brush_paint(dc, p);
    dc->s.brush = old; dc->s.rop2 = rop;
    return ok;
}
/* into a metafile: a PatBlt per rectangle (left, top, width, height), each after selecting the brush, and the old brush back */
static void mf_fill_rects(gdi_dc *dc, HGDIOBJ hb, const RECT *r, int n)
{
    HGDIOBJ prev = dc->s.brush, temp = nullptr;
    if (hb && (uintptr_t)hb <= 32) {   /* system color index + 1 */
        hb = temp = tt_CreateSolidBrush(gdi_get_sys_color_ms((int)((uintptr_t)hb - 1)));
    }
    if (gdi_obj *bo = gdi_get(hb, G_BRUSH)) {
        for (int i = 0; i < n; i++) {
            tt_mf_select(dc, bo->handle, bo);
            tt_mf_patblt(dc, r[i].left, r[i].top, r[i].right, r[i].bottom, 0x00F00021 /* PATCOPY */);
        }
        if (gdi_obj *po = gdi_get(prev, G_BRUSH)) tt_mf_select(dc, po->handle, po);
    }
    if (temp) tt_DeleteObject(temp);
}
static inline LONG wrap_sub(LONG a, LONG b) { return (LONG)((ULONG)a - (ULONG)b); }
static inline __attribute__((always_inline)) bool is_fast_32bpp_memdc(const gdi_dc *dc)
{
    const gdi_bitmap *b = dc->surface;
    return !dc->track_bounds && !dc->visrgn && !dc->s.clip && !dc->s.meta &&
           dc->origin.x == 0 && dc->origin.y == 0 &&
           !(dc->s.layout & 1u) && dc->s.mapmode == 1 &&
           dc->s.wnd_org.x == 0 && dc->s.wnd_org.y == 0 &&
           dc->s.vp_org.x == 0 && dc->s.vp_org.y == 0 &&
           dc->s.wnd_ext.cx == 1 && dc->s.wnd_ext.cy == 1 &&
           dc->s.vp_ext.cx == 1 && dc->s.vp_ext.cy == 1 &&
           dc->s.world.m11 == 1.0 && dc->s.world.m22 == 1.0 &&
           dc->s.world.m12 == 0.0 && dc->s.world.m21 == 0.0 &&
           dc->s.world.dx == 0.0 && dc->s.world.dy == 0.0 &&
           b && b->bpp == 32 && !b->bitfields && !(b->pitch & 3) &&
           b->top != nullptr && b->w > 0 && b->h > 0 &&
           dc->vis.left == 0 && dc->vis.top == 0 &&
           dc->vis.right == b->w && dc->vis.bottom == b->h;
}
static inline __attribute__((always_inline)) uint32_t fast_rgb_px(COLORREF c)
{
    return ((c & 0xFFu) << 16) | (c & 0xFF00u) | ((c >> 16) & 0xFFu);
}
static inline __attribute__((always_inline)) bool fast_solid_brush_px(const gdi_dc *dc, HGDIOBJ hb, uint32_t *px, bool *is_null)
{
    gdi_brush *b = static_cast<gdi_brush *>(gdi_get_shared(hb, G_BRUSH));
    if (!b) return false;
    if (b->style == 1 /* BS_NULL */) { *is_null = true; return true; }
    COLORREF c;
    if (b->handle == stock[18]) c = dc->s.dc_brush;
    else if (b->style == 0) c = b->color;
    else return false;
    uint32_t hi = c >> 24;
    if (hi != 0x00u && hi != 0x02u) return false;
    *is_null = false;
    *px = fast_rgb_px(c);
    return true;
}
static inline __attribute__((always_inline)) void fast_fill_rect32(gdi_bitmap *b, int64_t x0, int64_t y0, int64_t x1, int64_t y1, uint32_t px)
{
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > b->w) x1 = b->w;
    if (y1 > b->h) y1 = b->h;
    if (x0 >= x1 || y0 >= y1) return;
    int64_t cnt = x1 - x0;
    uint8_t *row = b->top + y0 * (int64_t)b->pitch + x0 * 4;
    for (int64_t y = y0; y < y1; y++, row += b->pitch) {
        uint32_t *p = (uint32_t *)row;
        for (int64_t i = 0; i < cnt; i++) p[i] = px;
    }
}
static WINAPI __attribute__((noinline, cold)) int fill_rect_slow(HDC h, LONG l, LONG t, LONG r, LONG b, HGDIOBJ hb)
{
    const RECT rc = { l, t, r, b };
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            bool syscol = (uintptr_t)hb <= 31 && hb != nullptr;
            gdi_obj *cur = syscol ? nullptr : gdi_get_shared(dc->s.brush);
            gdi_obj *nb = (!syscol && hb) ? gdi_get_shared(hb, G_BRUSH) : nullptr;
            if (!(cur && cur->doomed && nb && nb != cur) &&
                (syscol || gdi_brush_shared_safe(hb ? hb : dc->s.brush))) {
                gdi_paint p;
                bool ok = false;
                if (syscol) {
                    p = gdi_paint(); p.color = gdi_pixel(gdi_get_sys_color_ms((int)(uintptr_t)hb - 1)); p.rop2 = 13;
                    ok = true;
                } else {
                    HGDIOBJ old = dc->s.brush; int rop = dc->s.rop2;
                    if (hb) dc->s.brush = hb;
                    dc->s.rop2 = 13;
                    ok = gdi_brush_paint(dc, &p);
                    dc->s.brush = old; dc->s.rop2 = rop;
                }
                if (ok) fill_rect_with_sysv(dc, &rc, &p, false);
                return 1;
            }
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    if (dc->mf) {
        const RECT box = { rc.left, rc.top, wrap_sub(rc.right, rc.left), wrap_sub(rc.bottom, rc.top) };
        mf_fill_rects(dc, hb, &box, 1);
        return 1;
    }
    gdi_paint p;
    if (!paint_for_brush(dc, hb, &p)) return 1;
    fill_rect_with_sysv(dc, &rc, &p, true);
    return 1;
}
/* user32's rectangle calls read the rectangle themselves: NULL or unreadable, it is the program's access violation (sweep112,
 * gdiptr.FillRect.rect), here before the lock. FillRect and InvertRect take the corners in any order, metafiles get the signed
 * size; FrameRect wants them ordered in logical units, old-style metafiles take none (sweep121, meta.*Rect) */
WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
int tt_gdi::tt_FillRect(HDC h, const RECT *r, HGDIOBJ hb)
{
    const RECT rc = rect_arg(r);
    if (__builtin_expect((uintptr_t)hb > 31 || hb == nullptr, 1)) {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (is_fast_32bpp_memdc(dc)) {
                gdi_obj *cur = gdi_get_shared(dc->s.brush);
                gdi_obj *nb = hb ? gdi_get_shared(hb, G_BRUSH) : nullptr;
                uint32_t px = 0; bool is_null = false;
                if (!(cur && cur->doomed && nb && nb != cur) &&
                    fast_solid_brush_px(dc, hb ? hb : dc->s.brush, &px, &is_null)) {
                    if (!is_null) {
                        int64_t x0 = rc.left < rc.right ? rc.left : rc.right;
                        int64_t x1 = rc.left < rc.right ? rc.right : rc.left;
                        int64_t y0 = rc.top < rc.bottom ? rc.top : rc.bottom;
                        int64_t y1 = rc.top < rc.bottom ? rc.bottom : rc.top;
                        fast_fill_rect32(dc->surface, x0, y0, x1, y1, px);
                    }
                    return 1;
                }
            }
        }
    }
    return fill_rect_slow(h, rc.left, rc.top, rc.right, rc.bottom, hb);
}
static bool paint_for_brush_shared(gdi_dc *dc, HGDIOBJ hb, gdi_paint *p, bool *paint_ok)
{
    bool syscol = (uintptr_t)hb <= 31 && hb != nullptr;
    gdi_obj *cur = syscol ? nullptr : gdi_get_shared(dc->s.brush);
    gdi_obj *nb = (!syscol && hb) ? gdi_get_shared(hb, G_BRUSH) : nullptr;
    if (cur && cur->doomed && nb && nb != cur) return false;
    if (!syscol && !gdi_brush_shared_safe(hb ? hb : dc->s.brush)) return false;
    if (syscol) {
        *p = gdi_paint(); p->color = gdi_pixel(gdi_get_sys_color_ms((int)(uintptr_t)hb - 1)); p->rop2 = 13;
        *paint_ok = true;
        return true;
    }
    HGDIOBJ old = dc->s.brush; int rop = dc->s.rop2;
    if (hb) dc->s.brush = hb;
    dc->s.rop2 = 13;
    *paint_ok = gdi_brush_paint(dc, p);
    dc->s.brush = old; dc->s.rop2 = rop;
    return true;
}
static WINAPI __attribute__((noinline)) int frame_rect_shared_dc(gdi_dc *dc, const RECT *rc, HGDIOBJ hb)
{
    double x, top, bottom;
    gdi_lp_to_dp(dc, rc->left, rc->top, &x, &top);
    gdi_lp_to_dp(dc, rc->left, rc->bottom, &x, &bottom);
    if (bottom < top) return 0;
    gdi_paint p; bool ok = false;
    if (!paint_for_brush_shared(dc, hb, &p, &ok)) return -1;
    if (ok) {
        const LONG w = wrap_sub(rc->right, rc->left), side = wrap_sub(wrap_sub(rc->bottom, rc->top), 2);
        const RECT boxes[4] = { { rc->left, rc->top, w, 1 }, { rc->left, wrap_sub(rc->bottom, 1), w, 1 }, { rc->left, wrap_sub(rc->top, -1), 1, side }, { wrap_sub(rc->right, 1), wrap_sub(rc->top, -1), 1, side } };
        for (const RECT &b : boxes) {
            const RECT s = { b.left, b.top, wrap_sub(b.left, -b.right), wrap_sub(b.top, -b.bottom) };
            fill_rect_with_sysv(dc, &s, &p, false);
        }
    }
    return 1;
}
static WINAPI __attribute__((noinline, cold)) int frame_rect_slow(HDC h, LONG l, LONG t, LONG r, LONG b, HGDIOBJ hb)
{
    const RECT rc = { l, t, r, b };
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->type == G_METADC || rc.right < rc.left || rc.bottom < rc.top) return 0;
    double x, top, bottom;
    gdi_lp_to_dp(dc, rc.left, rc.top, &x, &top);
    gdi_lp_to_dp(dc, rc.left, rc.bottom, &x, &bottom);
    if (bottom < top) return 0;   /* upside down with the y axis up (sweep121, meta.lometric.*.FrameRect) */
    /* the sides between the top and bottom rows; an empty rectangle has the left and the right one beside each other */
    const LONG w = wrap_sub(rc.right, rc.left), side = wrap_sub(wrap_sub(rc.bottom, rc.top), 2);
    const RECT boxes[4] = { { rc.left, rc.top, w, 1 }, { rc.left, wrap_sub(rc.bottom, 1), w, 1 }, { rc.left, wrap_sub(rc.top, -1), 1, side }, { wrap_sub(rc.right, 1), wrap_sub(rc.top, -1), 1, side } };
    if (dc->mf) { mf_fill_rects(dc, hb, boxes, 4); return 1; }
    gdi_paint p;
    if (!paint_for_brush(dc, hb, &p)) return 1;
    for (const RECT &bx : boxes) {
        const RECT s = { bx.left, bx.top, wrap_sub(bx.left, -bx.right), wrap_sub(bx.top, -bx.bottom) };
        fill_rect_with_sysv(dc, &s, &p);
    }
    return 1;
}
WINAPI TT_NOSP int tt_gdi::tt_FrameRect(HDC h, const RECT *r, HGDIOBJ hb)
{
    const RECT rc = rect_arg(r);
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (rc.right < rc.left || rc.bottom < rc.top) return 0;
            int res = frame_rect_shared_dc(dc, &rc, hb);
            if (res >= 0) return res;
        }
    }
    return frame_rect_slow(h, rc.left, rc.top, rc.right, rc.bottom, hb);
}
static WINAPI __attribute__((noinline, cold)) BOOL invert_rect_slow(HDC h, LONG l, LONG t, LONG r, LONG b)
{
    const RECT rc = { l, t, r, b };
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->mf) { tt_mf_patblt(dc, rc.left, rc.top, wrap_sub(rc.right, rc.left), wrap_sub(rc.bottom, rc.top), 0x00550009 /* DSTINVERT */); return TRUE; }
    gdi_paint p; p.color = 0; p.rop2 = 6;   /* R2_NOT */
    return fill_rect_with_sysv(dc, &rc, &p, true);
}
static WINAPI TT_NOSP BOOL tt_InvertRect(HDC h, const RECT *r)
{
    const RECT rc = rect_arg(r);
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            gdi_paint p; p.color = 0; p.rop2 = 6;   /* R2_NOT */
            return fill_rect_with(dc, &rc, &p, false);
        }
    }
    return invert_rect_slow(h, rc.left, rc.top, rc.right, rc.bottom);
}
static WINAPI __attribute__((noinline)) BOOL draw_focus_rect_dc(gdi_dc *dc, const RECT &rc)
{
    RECT d = gdi_rect_to_dev(dc, &rc);
    int ox = dc->origin.x, oy = dc->origin.y;
    RECT ch = { d.left + ox, d.top + oy, d.right + ox, d.bottom + oy };
    gdi_view v;
    if (!gdi_begin(dc, &v, &ch)) return TRUE;   /* only the frame's box (an 8/16/24 bpp bitmap converts just that) */
    pixman_region32_t clip; gdi_clip_region(dc, &clip);
    gdi_paint p; p.color = 0xFFFFFF; p.rop2 = 7;   /* dotted, XOR */
    for (int x = d.left; x < d.right; x++) if (!((x - d.left) & 1)) { gdi_paint_pixel(&v, &clip, &p, x + ox, d.top + oy); gdi_paint_pixel(&v, &clip, &p, x + ox, d.bottom - 1 + oy); }
    for (int y = d.top + 1; y < d.bottom - 1; y++) if (!((y - d.top) & 1)) { gdi_paint_pixel(&v, &clip, &p, d.left + ox, y + oy); gdi_paint_pixel(&v, &clip, &p, d.right - 1 + ox, y + oy); }
    pixman_region32_fini(&clip);
    gdi_end(dc, &ch);
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL draw_focus_rect_slow(HDC h, LONG l, LONG t, LONG r, LONG b)
{
    const RECT rc = { l, t, r, b };
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    return draw_focus_rect_dc(dc, rc);
}
static WINAPI TT_NOSP BOOL tt_DrawFocusRect(HDC h, const RECT *r)
{
    const RECT rc = rect_arg(r);
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) return draw_focus_rect_dc(dc, rc);
    }
    return draw_focus_rect_slow(h, rc.left, rc.top, rc.right, rc.bottom);
}
static BOOL fill_region_logical_sysv(gdi_dc *dc, const pixman_region32_t *log_rgn, gdi_paint *p)
{
    if (!(dc->s.layout & 1) && dc->s.mapmode == 1 && !dc->s.wnd_org.x && !dc->s.wnd_org.y &&
        !dc->s.vp_org.x && !dc->s.vp_org.y && dc->s.world.m11 == 1.0f && dc->s.world.m22 == 1.0f &&
        dc->s.world.m12 == 0.0f && dc->s.world.m21 == 0.0f && dc->s.world.dx == 0.0f && dc->s.world.dy == 0.0f)
        return fill_region_dev(dc, log_rgn, p);
    int n = 0;
    pixman_box32_t *b = pixman_region32_rectangles((pixman_region32_t *)log_rgn, &n);
    pixman_region32_t dev;
    pixman_region32_init(&dev);
    auto sat = [](double v) -> int64_t {
        v = floor(v + 0.5);
        if (v >= (double)(INT_MAX / 2)) return INT_MAX / 2;
        if (v <= (double)(INT_MIN / 2)) return INT_MIN / 2;
        return v == v ? (int64_t)v : 0;
    };
    for (int i = 0; i < n; i++) {
        double x0, y0, x1, y1;
        gdi_lp_to_dp(dc, b[i].x1, b[i].y1, &x0, &y0);
        gdi_lp_to_dp(dc, b[i].x2, b[i].y2, &x1, &y1);
        int64_t l = sat(std::min(x0, x1)), t = sat(std::min(y0, y1));
        int64_t r = sat(std::max(x0, x1)), bt = sat(std::max(y0, y1));
        if (r > l && bt > t)
            pixman_region32_union_rect(&dev, &dev, (int32_t)l, (int32_t)t, (unsigned)(r - l), (unsigned)(bt - t));
    }
    BOOL ok = fill_region_dev(dc, &dev, p);
    pixman_region32_fini(&dev);
    return ok;
}
static WINAPI __attribute__((noinline)) BOOL fill_region_logical(gdi_dc *dc, const pixman_region32_t *log_rgn, gdi_paint *p)
{
    return fill_region_logical_sysv(dc, log_rgn, p);
}
static BOOL fill_rgn_locked(gdi_dc *dc, gdi_region *r, HGDIOBJ hb)
{
    gdi_paint p;
    if (!paint_for_brush(dc, hb, &p)) return TRUE;
    p.rop2 = dc->s.rop2;
    return fill_region_logical_sysv(dc, &r->r, &p);   /* region coordinates are logical units */
}
static WINAPI __attribute__((noinline)) BOOL fill_rgn_shared(gdi_dc *dc, HGDIOBJ rgn, HGDIOBJ hb, BOOL *res_out)
{
    gdi_region *r = static_cast<gdi_region *>(gdi_get_shared(rgn, G_REGION));
    if (!r) { *res_out = FALSE; return TRUE; }
    gdi_paint p; bool paint_ok = false;
    if (!paint_for_brush_shared(dc, hb, &p, &paint_ok)) return FALSE;
    if (!gdi_obj_fast_trylock(r)) return FALSE;
    gdi_fast_mu_guard rmu(r);
    if (gdi_get_shared(rgn, G_REGION) != r) return FALSE;
    BOOL ok = TRUE;
    if (paint_ok) {
        p.rop2 = dc->s.rop2;
        ok = fill_region_logical_sysv(dc, &r->r, &p);
    }
    *res_out = ok;
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL fill_rgn_slow(HDC h, HGDIOBJ rgn, HGDIOBJ hb)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h); gdi_region *r = get_region(rgn);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!r) return FALSE;
    return fill_rgn_locked(dc, r, hb);
}
static WINAPI TT_NOSP BOOL tt_FillRgn(HDC h, HGDIOBJ rgn, HGDIOBJ hb)
{
    if (!rgn || !hb) return FALSE;
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            BOOL res = FALSE;
            if (fill_rgn_shared(dc, rgn, hb, &res)) return res;
        }
    }
    return fill_rgn_slow(h, rgn, hb);
}
static WINAPI __attribute__((noinline, cold)) BOOL paint_rgn_slow(HDC h, HGDIOBJ rgn)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !dc->s.brush) return FALSE;
    gdi_region *r = get_region(rgn);
    if (!r) return FALSE;
    return fill_rgn_locked(dc, r, dc->s.brush);
}
static WINAPI TT_NOSP BOOL tt_PaintRgn(HDC h, HGDIOBJ rgn)
{
    if (!rgn) return FALSE;
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            HGDIOBJ hb = dc->s.brush;
            if (!hb) return FALSE;
            BOOL res = FALSE;
            if (fill_rgn_shared(dc, rgn, hb, &res)) return res;
        }
    }
    return paint_rgn_slow(h, rgn);
}
static WINAPI __attribute__((noinline, cold)) BOOL invert_rgn_slow(HDC h, HGDIOBJ rgn)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h); gdi_region *r = get_region(rgn);
    if (!dc || !r) return FALSE;
    gdi_paint p; p.rop2 = 6;
    return fill_region_logical_sysv(dc, &r->r, &p);
}
static WINAPI TT_NOSP BOOL tt_InvertRgn(HDC h, HGDIOBJ rgn)
{
    if (!rgn) return FALSE;
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            gdi_region *r = static_cast<gdi_region *>(gdi_get_shared(rgn, G_REGION));
            if (!r) return FALSE;
            if (gdi_obj_fast_trylock(r)) {
                gdi_fast_mu_guard rmu(r);
                if (gdi_get_shared(rgn, G_REGION) == r) {
                    gdi_paint p; p.rop2 = 6;
                    return fill_region_logical(dc, &r->r, &p);
                }
            }
        }
    }
    return invert_rgn_slow(h, rgn);
}
static BOOL frame_rgn_dc_sysv(gdi_dc *dc, gdi_region *r, gdi_paint *p, int w, int hh)
{
    /* the frame: the region minus itself shrunk by (w, h) in every direction */
    pixman_region32_t in, s;
    pixman_region32_init(&in); pixman_region32_copy(&in, &r->r);
    for (int dx : { -w, w }) { pixman_region32_init(&s); pixman_region32_copy(&s, &r->r); pixman_region32_translate(&s, dx, 0); pixman_region32_intersect(&in, &in, &s); pixman_region32_fini(&s); }
    for (int dy : { -hh, hh }) { pixman_region32_init(&s); pixman_region32_copy(&s, &r->r); pixman_region32_translate(&s, 0, dy); pixman_region32_intersect(&in, &in, &s); pixman_region32_fini(&s); }
    pixman_region32_t frame; pixman_region32_init(&frame);
    pixman_region32_subtract(&frame, &r->r, &in);
    BOOL ok = fill_region_logical_sysv(dc, &frame, p);
    pixman_region32_fini(&in); pixman_region32_fini(&frame);
    return ok;
}
static WINAPI __attribute__((noinline)) BOOL frame_rgn_shared(gdi_dc *dc, HGDIOBJ rgn, HGDIOBJ hb, int w, int hh, BOOL *res_out)
{
    gdi_region *r = static_cast<gdi_region *>(gdi_get_shared(rgn, G_REGION));
    if (!r || w <= 0 || hh <= 0) { *res_out = FALSE; return TRUE; }
    gdi_paint p; bool paint_ok = false;
    if (!paint_for_brush_shared(dc, hb, &p, &paint_ok)) return FALSE;
    if (!gdi_obj_fast_trylock(r)) return FALSE;
    gdi_fast_mu_guard rmu(r);
    if (gdi_get_shared(rgn, G_REGION) != r) return FALSE;
    *res_out = paint_ok ? frame_rgn_dc_sysv(dc, r, &p, w, hh) : TRUE;
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL frame_rgn_slow(HDC h, HGDIOBJ rgn, HGDIOBJ hb, int w, int hh)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h); gdi_region *r = get_region(rgn);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!r || w <= 0 || hh <= 0) return FALSE;
    gdi_paint p;
    return paint_for_brush(dc, hb, &p) ? frame_rgn_dc_sysv(dc, r, &p, w, hh) : TRUE;
}
static WINAPI TT_NOSP BOOL tt_FrameRgn(HDC h, HGDIOBJ rgn, HGDIOBJ hb, int w, int hh)
{
    if (!rgn || !hb) return FALSE;
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            BOOL res = FALSE;
            if (frame_rgn_shared(dc, rgn, hb, w, hh, &res)) return res;
        }
    }
    return frame_rgn_slow(h, rgn, hb, w, hh);
}

/* ------------------------------------------------------------------ blits */

static inline uint32_t rop3(uint8_t rop, uint32_t P, uint32_t S, uint32_t D)
{
    switch (rop) {
    case 0xCC: return S;
    case 0xF0: return P;
    case 0x00: return 0;
    case 0xFF: return 0xFFFFFFFF;
    case 0x55: return ~D;
    case 0x5A: return P ^ D;
    case 0x66: return S ^ D;
    case 0x88: return S & D;
    case 0xEE: return S | D;
    case 0x33: return ~S;
    case 0x44: return S & ~D;
    case 0xBB: return (~S | D);
    case 0xC0: return P & S;
    case 0xAA: return D;
    }
    uint32_t o = 0;
    for (int i = 0; i < 8; i++)
        if ((rop >> i) & 1) o |= ((i & 4) ? P : ~P) & ((i & 2) ? S : ~S) & ((i & 1) ? D : ~D);
    return o;   /* all 32 bits, alpha too, as Windows' DIB engine */
}
static bool rop_uses_src(DWORD rop) { uint8_t r = (uint8_t)(rop >> 16); return ((r >> 2) ^ r) & 0x33; }
static bool rop_uses_pat(DWORD rop) { uint8_t r = (uint8_t)(rop >> 16); return ((r >> 4) ^ r) & 0x0F; }
/* source pixels for a blit. A 1:1 blit reads source rows directly (32 bpp sources without a copy);
 * a stretch samples the source (nearest, or pixman's bilinear filter for HALFTONE). Every fetch
 * covers only the destination area that is visible, never the whole rectangle the caller passed. */
template <class T>
class TryPix {
    T *p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
public:
    TryPix() = default;
    TryPix(const TryPix &) = delete;
    TryPix &operator=(const TryPix &) = delete;
    ~TryPix() { free(p_); }
    T *data() { return p_; }
    const T *data() const { return p_; }
    size_t size() const { return n_; }
    size_t capacity() const { return cap_; }
    T &operator[](size_t i) { return p_[i]; }
    const T &operator[](size_t i) const { return p_[i]; }
    bool try_resize(size_t n)
    {
        if (n > cap_) {
            size_t bytes = 0;
            if (!tt::checked_mul(n, sizeof(T), &bytes)) return false;
            T *q = (T *)realloc(p_, bytes);
            if (!q) return false;
            p_ = q;
            cap_ = n;
        }
        n_ = n;
        return true;
    }
    bool try_assign_zero(size_t n)
    {
        if (!try_resize(n)) return false;
        if (n) memset(p_, 0, n * sizeof(T));
        return true;
    }
    void trim(size_t max_bytes = 4u << 20)
    {
        if (cap_ * sizeof(T) > max_bytes) { free(p_); p_ = nullptr; n_ = cap_ = 0; }
    }
};
template <class T>
static inline void tls_trim(TryPix<T> &v, size_t max_bytes = 4u << 20) { v.trim(max_bytes); }
static thread_local TryPix<int> fetch_cols;
static thread_local TryPix<uint32_t> fetch_row, filt_part;
/* all of the source or nothing: the fetches below return false when a row of the program's own memory cannot be read */
/* nearest sampling of the destination pixels [ax0, ax1) x [ay0, ay1) (relative to a dw x dh rectangle) */
static bool fetch_scaled(const src_info &s, double sx, double sy, double sw, double sh, long long dw, long long dh,
                         long long ax0, long long ay0, long long ax1, long long ay1, TryPix<uint32_t> &out, bool keep_alpha)
{
    int aw = (int)(ax1 - ax0), ah = (int)(ay1 - ay0);
    size_t npix = 0;
    if (aw < 0 || ah < 0 || !tt::checked_mul((size_t)aw, (size_t)ah, &npix) || !out.try_assign_zero(npix)) return false;
    const gdi_bitmap *b = s.b;
    /* the source column of every destination column, once */
    if (fetch_cols.size() < (size_t)aw && !fetch_cols.try_resize((size_t)aw)) return false;
    int *cols = fetch_cols.data();
    int cx0 = b->w, cx1 = -1;
    for (int x = 0; x < aw; x++) {
        int xx = (int)floor(sx + ((double)ax0 + x + 0.5) * sw / (double)dw);
        cols[x] = xx;
        if (xx >= 0 && xx < b->w) { cx0 = std::min(cx0, xx); cx1 = std::max(cx1, xx); }
    }
    if (cx1 < cx0) { tls_trim(fetch_cols); return true; }
    size_t rlen = (size_t)(cx1 - cx0 + 1);
    if (fetch_row.size() < rlen && !fetch_row.try_resize(rlen)) { tls_trim(fetch_cols); return false; }
    uint32_t *row = fetch_row.data();
    int last_y = -1;
    bool ok = true;
    for (int y = 0; y < ah && ok; y++) {
        int yy = (int)floor(sy + ((double)ay0 + y + 0.5) * sh / (double)dh);
        if (yy < 0 || yy >= b->h) continue;
        if (yy != last_y) { ok = bitmap_to32(b, cx0, yy, cx1 - cx0 + 1, 1, row, 0); last_y = yy; }
        uint32_t *o = out.data() + (size_t)y * aw;
        for (int x = 0; x < aw; x++) {
            int xx = cols[x];
            if (xx < 0 || xx >= b->w) continue;
            uint32_t v = row[xx - cx0];
            if (s.mono_ddb) v = (v & 0xFFFFFF) ? s.bk : s.text;   /* 0 = text colour, 1 = background */
            o[x] = keep_alpha ? v : v & 0xFFFFFF;
        }
    }
    tls_trim(fetch_cols);
    tls_trim(fetch_row);
    return ok;
}
/* BLACKONWHITE (mode 1: AND) / WHITEONBLACK (mode 2: OR) downscale merge for [ax0, ax1) x [ay0, ay1). */
static bool fetch_merge(const src_info &s, double sx, double sy, double sw, double sh, int dw, int dh,
                        int ax0, int ay0, int ax1, int ay1, int mode, bool exc_x, bool exc_y, TryPix<uint32_t> &out)
{
    int aw = ax1 - ax0, ah = ay1 - ay0;
    size_t npix = 0;
    if (aw < 0 || ah < 0 || !tt::checked_mul((size_t)aw, (size_t)ah, &npix) || !out.try_assign_zero(npix)) return false;
    const gdi_bitmap *b = s.b;
    bool is_or = (mode == 2);
    int cx0 = b->w, cx1 = -1;
    auto x_span = [&](int x, int *c0, int *c1) {
        double da = floor(sx + (double)(ax0 + x) * sw / dw);
        double de = exc_x ? da + floor(sw + 0.5) - 1.0 : floor(sx + (double)(ax0 + x + 1) * sw / dw);
        if (de <= da) de = da + 1.0;
        if (!(da < (double)b->w && de > 0.0)) { *c0 = *c1 = 0; return; }
        *c0 = da <= 0.0 ? 0 : (int)da;
        *c1 = de >= (double)b->w ? b->w : (int)de;
    };
    for (int x = 0; x < aw; x++) {
        int c0, c1; x_span(x, &c0, &c1);
        if (c0 < c1) { cx0 = std::min(cx0, c0); cx1 = std::max(cx1, c1 - 1); }
    }
    if (cx1 < cx0) return true;
    size_t rlen = (size_t)(cx1 - cx0 + 1);
    if (fetch_row.size() < rlen && !fetch_row.try_resize(rlen)) return false;
    uint32_t *row = fetch_row.data();
    for (int y = 0; y < ah; y++) {
        double ry0 = floor(sy + (double)(ay0 + y) * sh / dh);
        double ry1 = exc_y ? ry0 + floor(sh + 0.5) - 1.0 : floor(sy + (double)(ay0 + y + 1) * sh / dh);
        if (ry1 <= ry0) ry1 = ry0 + 1.0;
        if (!(ry0 < (double)b->h && ry1 > 0.0)) continue;
        int r0 = ry0 <= 0.0 ? 0 : (int)ry0;
        int r1 = ry1 >= (double)b->h ? b->h : (int)ry1;
        if (r0 >= r1) continue;
        uint32_t *o = out.data() + (size_t)y * (size_t)aw;
        for (int x = 0; x < aw; x++) o[x] = is_or ? 0u : 0xFFFFFFFFu;
        for (int yy = r0; yy < r1; yy++) {
            if (!bitmap_to32(b, cx0, yy, cx1 - cx0 + 1, 1, row, 0)) return false;
            for (int x = 0; x < aw; x++) {
                int c0, c1; x_span(x, &c0, &c1);
                if (c0 >= c1) { o[x] = 0; continue; }
                uint32_t acc = o[x];
                for (int xx = c0; xx < c1; xx++) {
                    uint32_t v = row[xx - cx0];
                    if (s.mono_ddb) v = (v & 0xFFFFFFu) ? s.bk : s.text;
                    acc = is_or ? (acc | v) : (acc & v);
                }
                o[x] = acc;
            }
        }
    }
    tls_trim(fetch_row);
    return true;
}
/* HALFTONE: a filtered scale (pixman bilinear) of the destination pixels [ax0, ax1) x [ay0, ay1).
 * pixman works in 16.16 fixed point, so every composite covers one destination tile from (0, 0) with
 * the source cropped to the columns and rows that tile reads: offsets, translations and source
 * coordinates stay far below 32768. (The visible offset and the translation went to pixman directly:
 * a zoomed image shown more than 32767 pixels in came out black.) False when the scale itself does
 * not fit (the caller samples the nearest pixels instead). */
static bool fetch_filtered(const src_info &s, double sx, double sy, double sw, double sh, int dw, int dh,
                           int ax0, int ay0, int ax1, int ay1, TryPix<uint32_t> &out, bool *read)
{
    const gdi_bitmap *b = s.b;
    double kx = sw / dw, ky = sh / dh;
    if (!(kx > 0 && ky > 0 && kx <= 1024 && ky <= 1024)) return false;
    double u_min = sx + ax0 * kx, u_max = sx + ax1 * kx, v_min = sy + ay0 * ky, v_max = sy + ay1 * ky;
    if (!(u_min > -24000.0 && u_max - (b->w - 1) < 24000.0 && v_min > -24000.0 && v_max - (b->h - 1) < 24000.0)) return false;
    int aw = ax1 - ax0, ah = ay1 - ay0;
    size_t npix = 0;
    if (aw < 0 || ah < 0 || !tt::checked_mul((size_t)aw, (size_t)ah, &npix) || !out.try_resize(npix)) { *read = false; return true; }
    /* tiles of at most 4096 destination pixels that read at most ~8192 source pixels per side */
    int tw = (int)std::max(1.0, std::min(4096.0, 8192.0 / kx)), th = (int)std::max(1.0, std::min(4096.0, 8192.0 / ky));
    TryPix<uint32_t> &part = filt_part;
    for (int y = 0; y < ah; y += th) {
        int hh = std::min(th, ah - y);
        /* the source rows the filter reads (one extra on each side); outside the source: its edge,
         * as the PAD repeat gives */
        double v0 = sy + (ay0 + y) * ky, v1 = sy + (ay0 + y + hh) * ky;
        int r0 = (int)std::max(0.0, std::min((double)b->h - 1, floor(v0) - 1)), r1 = (int)std::max((double)r0 + 1, std::min((double)b->h, ceil(v1) + 1));
        for (int x = 0; x < aw; x += tw) {
            int ww = std::min(tw, aw - x);
            double u0 = sx + (ax0 + x) * kx, u1 = sx + (ax0 + x + ww) * kx;
            int c0 = (int)std::max(0.0, std::min((double)b->w - 1, floor(u0) - 1)), c1 = (int)std::max((double)c0 + 1, std::min((double)b->w, ceil(u1) + 1));
            const uint32_t *bits; long stride;
            if (b->argb() && b->pitch > 0) { bits = (const uint32_t *)(b->top + (long)r0 * b->pitch) + c0; stride = b->pitch; }
            else {
                size_t pcnt = 0;
                if (!tt::checked_mul((size_t)(c1 - c0), (size_t)(r1 - r0), &pcnt) || !part.try_resize(pcnt)) { *read = false; tls_trim(filt_part); return true; }
                *read &= bitmap_to32(b, c0, r0, c1 - c0, r1 - r0, part.data(), c1 - c0);
                bits = part.data(); stride = (long)(c1 - c0) * 4;
            }
            pixman_image_t *src = pixman_image_create_bits(PIXMAN_x8r8g8b8, c1 - c0, r1 - r0, (uint32_t *)bits, (int)stride);
            pixman_image_t *dst = pixman_image_create_bits(PIXMAN_x8r8g8b8, ww, hh, out.data() + (size_t)y * aw + x, aw * 4);
            pixman_transform_t t;
            pixman_transform_init_scale(&t, pixman_double_to_fixed(kx), pixman_double_to_fixed(ky));
            pixman_transform_translate(&t, nullptr, pixman_double_to_fixed(u0 - c0), pixman_double_to_fixed(v0 - r0));
            pixman_image_set_transform(src, &t);
            pixman_image_set_filter(src, PIXMAN_FILTER_BILINEAR, nullptr, 0);
            pixman_image_set_repeat(src, PIXMAN_REPEAT_PAD);
            pixman_image_composite32(PIXMAN_OP_SRC, src, nullptr, dst, 0, 0, 0, 0, 0, 0, ww, hh);
            pixman_image_unref(src); pixman_image_unref(dst);
        }
    }
    tls_trim(filt_part);
    return true;
}
/* the visible part of a destination rectangle (surface pixels): false when nothing is; else 'clip' is
 * the DC's clip region (the caller finishes it) */
static bool blit_area(gdi_dc *dc, long long ox, long long oy, long long dw, long long dh, pixman_region32_t *clip, RECT *area)
{
    if (!dc->surface || dc_no_draw(dc)) return false;
    gdi_clip_region(dc, clip);
    pixman_box32_t *e = pixman_region32_extents(clip);
    long long a0 = std::max<long long>(ox, e->x1), b0 = std::max<long long>(oy, e->y1);
    long long a1 = std::min<long long>(ox + dw, e->x2), b1 = std::min<long long>(oy + dh, e->y2);
    if (a0 >= a1 || b0 >= b1) { pixman_region32_fini(clip); return false; }
    *area = { (LONG)a0, (LONG)b0, (LONG)a1, (LONG)b1 };
    return true;
}
/* a destination rectangle (x + w may not overflow) */
static inline __attribute__((always_inline)) RECT blit_rect(int x, int y, int w, int h)
{
    auto sat = [](long long v) { return (LONG)std::max<long long>(INT_MIN, std::min<long long>(INT_MAX, v)); };
    return { x, y, sat((long long)x + w), sat((long long)y + h) };
}
static thread_local TryPix<uint32_t> blit_row, blit_srow, blit_surf;
static thread_local TryPix<int> blit_cols;
/* finish an unlocked mem-DC view writeback & dirty/bounds tracking after gdi_lock is re-acquired */
static void blit_finish_unlocked(HDC dst_h, gdi_bitmap *db, bool dst_argb, const gdi_view &v,
                                 const RECT &vrect, const RECT &area, bool overwrite)
{
    if (!dst_argb && vrect.left < vrect.right && vrect.top < vrect.bottom)
        bitmap_from32(db, vrect.left, vrect.top, vrect.right - vrect.left, vrect.bottom - vrect.top,
                      v.px + (size_t)vrect.top * (size_t)v.pitch + vrect.left, v.pitch, !overwrite);
    if (gdi_dc *dc_now = gdi_get_dc_locked(dst_h); dc_now && dc_now->surface == db) gdi_touched(dc_now, &area);
}
/* the common blit: destination rectangle in logical units of dc (or device pixels when device_coords), source in surface pixels of src */
BOOL tt_gdi::blit(gdi_dc *dc, int x, int y, int w, int h, const src_info *src, double sx, double sy, double sw, double sh, DWORD rop, int mode, bool stretch_blt_exc, bool device_coords)
{
    RECT d;
    bool flip_x, flip_y;
    if (device_coords) {
        d = blit_rect(x, y, w, h);
        flip_x = sw < 0; flip_y = sh < 0;
    } else {
        RECT lr = blit_rect(x, y, w, h);
        d = gdi_rect_to_dev(dc, &lr);
        double dx0, dy0, dx1, dy1;
        gdi_lp_to_dp(dc, lr.left, lr.top, &dx0, &dy0); gdi_lp_to_dp(dc, lr.right, lr.bottom, &dx1, &dy1);
        flip_x = (dx1 < dx0) != (sw < 0); flip_y = (dy1 < dy0) != (sh < 0);
    }
    long long dwl = (long long)d.right - d.left, dhl = (long long)d.bottom - d.top;
    if (dwl <= 0 || dhl <= 0 || !dc->surface || dc_no_draw(dc) || !dc->surface->top || dc->surface->w <= 0 || dc->surface->h <= 0) return TRUE;
    int dw = (int)std::min<long long>(dwl, INT_MAX), dh = (int)std::min<long long>(dhl, INT_MAX);
    long long oxl = (long long)d.left + dc->origin.x, oyl = (long long)d.top + dc->origin.y;
    /* the destination area in surface pixels: the rectangle, the surface and the clip region */
    pixman_region32_t clip; gdi_clip_region(dc, &clip);
    pixman_box32_t *e = pixman_region32_extents(&clip);
    long long a0 = std::max<long long>(oxl, e->x1), b0 = std::max<long long>(oyl, e->y1);
    long long a1 = std::min<long long>(oxl + dw, e->x2), b1 = std::min<long long>(oyl + dh, e->y2);
    double ax = 0, ay = 0, aw = 0, ah = 0;
    bool scaled = false;
    int sxi = 0, syi = 0;
    if (src) {
        ax = sw < 0 ? sx + sw : sx; ay = sh < 0 ? sy + sh : sy; aw = fabs(sw); ah = fabs(sh);
        scaled = fabs(aw - dw) > 1e-6 || fabs(ah - dh) > 1e-6;
        if (!scaled) {
            /* a 1:1 blit clips out-of-bounds source margins against matching destination edges before flipping
             * (Windows win32k StretchBlt/StretchDIBits parity) */
            sxi = (int)std::max(-1e9, std::min(1e9, floor(ax + 0.5))); syi = (int)std::max(-1e9, std::min(1e9, floor(ay + 0.5)));
            long long cl = sxi < 0 ? -(long long)sxi : 0;
            long long cr = (long long)sxi + dw > src->b->w ? (long long)sxi + dw - src->b->w : 0;
            long long ct = syi < 0 ? -(long long)syi : 0;
            long long cb = (long long)syi + dh > src->b->h ? (long long)syi + dh - src->b->h : 0;
            if (cl + cr >= dw || ct + cb >= dh) { pixman_region32_fini(&clip); return TRUE; }
            sxi += (int)cl; syi += (int)ct;
            ax = sxi; ay = syi;
            oxl += cl; dw -= (int)(cl + cr); aw = dw;
            oyl += ct; dh -= (int)(ct + cb); ah = dh;
            a0 = std::max(a0, oxl); a1 = std::min(a1, oxl + dw);
            b0 = std::max(b0, oyl); b1 = std::min(b1, oyl + dh);
        }
    }
    if (a0 >= a1 || b0 >= b1) { pixman_region32_fini(&clip); return TRUE; }
    int ox = (int)oxl, oy = (int)oyl;   /* within reach of the surface from here on */
    RECT area = { (LONG)a0, (LONG)b0, (LONG)a1, (LONG)b1 };
    uint8_t r3 = (uint8_t)(rop >> 16);
    gdi_bitmap *db = dc->surface;
    HDC dst_h = dc->handle;
    bool dst_mono = db->bpp == 1 && !db->dib;
    /* own: the program gives the bits of this very DIB section as the source: the result is that of a copy of them, as for BitBlt in one
     * bitmap (sweep144, overlap.*; bug: moved by one line up or down they smeared) */
    bool own = src && src->b != db && src->b->kmt && !scaled &&
               bitmap_overlaps(db, src->b->pitch < 0 ? src->b->top + (ptrdiff_t)(src->b->h - 1) * src->b->pitch : src->b->top,
                               (size_t)(src->b->h - 1) * (size_t)std::abs(src->b->pitch) + (size_t)src->b->stride);
    bool same = src && (src->b == db || own);
    gdi_paint pat; bool has_pat = rop_uses_pat(rop) && gdi_brush_paint(dc, &pat);
    bool can_unlock = (tt_gdi_lock_depth() == 1) && dc->kind == 0 && mem_bitmap_pinnable(db) &&
                      (!src || mem_bitmap_pinnable(src->b) || (!src->b->handle && src->b->kmt)) &&   /* kmt without a handle: the caller's view of a DIB */
                      (!has_pat || pat.solid || (pat.brush && pat.brush->style != 5));
    int n; pixman_box32_t *bx = pixman_region32_rectangles(&clip, &n);
    /* BLACKNESS / WHITENESS write raw all-0s / all-1s bits (including unused X/A bits in 16/32bpp and raw indices in <=8bpp) */
    if (!src && !has_pat && (r3 == 0x00 || r3 == 0xFF)) {
        uint8_t byte_val = r3 == 0xFF ? 0xFFu : 0x00u;
        uint8_t *db_top = db->top; int db_pitch = db->pitch, db_bpp = db->bpp; bool db_kmt = db->kmt;
        bool win_unlock = !can_unlock && !db_kmt && (tt_gdi_lock_depth() == 1) &&
                          dc->kind == 1 && db->window_surface && db->surface_entry;
        bool do_unlock = can_unlock || win_unlock;
        blit_pin pin;
        if (can_unlock) pin.pin(db, nullptr, nullptr);
        {
            std::shared_ptr<uint8_t> win_backing;
            if (win_unlock) {
                win_backing = gdi_surface_pin_draw(db);
                if (!win_backing) { win_unlock = false; do_unlock = false; }
            }
            gdi_unlock_scope unlock(do_unlock);
            for (int i = 0; i < n; i++) {
                int x0 = std::max<int>(area.left, bx[i].x1), y0 = std::max<int>(area.top, bx[i].y1), x1 = std::min<int>(area.right, bx[i].x2), y1 = std::min<int>(area.bottom, bx[i].y2);
                if (x0 >= x1) continue;
                for (int yy = y0; yy < y1; yy++) {
                    uint8_t *drow = db_top + (long)yy * db_pitch;
                    if (db_bpp >= 8) {
                        size_t bpp_bytes = (size_t)(db_bpp / 8);
                        size_t len = (size_t)(x1 - x0) * bpp_bytes;
                        if (!db_kmt) memset(drow + (size_t)x0 * bpp_bytes, byte_val, len);
                        else if (blit_row.try_resize((len + 3) / 4)) {
                            memset(blit_row.data(), byte_val, len);
                            tt_poke_copy(drow + (size_t)x0 * bpp_bytes, blit_row.data(), len);
                        }
                    } else if (db_bpp == 4) {
                        if (!db_kmt) {
                            for (int xx = x0; xx < x1; xx++) { uint8_t m = xx & 1 ? 0x0F : 0xF0; drow[xx / 2] = (uint8_t)((drow[xx / 2] & ~m) | (byte_val ? m : 0)); }
                        } else {
                            size_t b0 = (size_t)x0 / 2, blen = (size_t)(x1 - 1) / 2 - b0 + 1;
                            if (blit_row.size() >= (blen + 3) / 4 || blit_row.try_resize((blen + 3) / 4)) {
                                uint8_t *tmp = (uint8_t *)blit_row.data();
                                if (tt_copy_short(tmp, drow + b0, blen)) {
                                    for (int xx = x0; xx < x1; xx++) { uint8_t m = xx & 1 ? 0x0F : 0xF0; tmp[xx / 2 - b0] = (uint8_t)((tmp[xx / 2 - b0] & ~m) | (byte_val ? m : 0)); }
                                    tt_copy_short(drow + b0, tmp, blen);
                                }
                            }
                        }
                    } else {
                        if (!db_kmt) {
                            for (int xx = x0; xx < x1; xx++) { uint8_t m = (uint8_t)(0x80 >> (xx & 7)); if (byte_val) drow[xx / 8] |= m; else drow[xx / 8] &= (uint8_t)~m; }
                        } else {
                            size_t b0 = (size_t)x0 / 8, blen = (size_t)(x1 - 1) / 8 - b0 + 1;
                            if (blit_row.size() >= (blen + 3) / 4 || blit_row.try_resize((blen + 3) / 4)) {
                                uint8_t *tmp = (uint8_t *)blit_row.data();
                                if (tt_copy_short(tmp, drow + b0, blen)) {
                                    for (int xx = x0; xx < x1; xx++) { uint8_t m = (uint8_t)(0x80 >> (xx & 7)); if (byte_val) tmp[xx / 8 - b0] |= m; else tmp[xx / 8 - b0] &= (uint8_t)~m; }
                                    tt_copy_short(drow + b0, tmp, blen);
                                }
                            }
                        }
                    }
                }
            }
            if (win_unlock) gdi_surface_unpin_draw(db, std::move(win_backing));
        }
        pixman_region32_fini(&clip);
        if (do_unlock) { if (gdi_dc *dc_now = gdi_get_dc_nowait(dst_h); dc_now && dc_now->surface == db) gdi_touched(dc_now, &area); }
        else gdi_touched(dc, &area);
        return TRUE;
    }
    /* paletted 1:1 copies between paletted bitmaps map indexes, without going through 32 bpp */
    if (src && !scaled && !flip_x && !flip_y && r3 == 0xCC && !same && !src->mono_ddb && !dst_mono && db->bpp == 8 && src->b->bpp <= 8) {
        uint8_t local_map[256];
        int nsrc = 1 << src->b->bpp;
        if (src->b->pal_id && db->pal_id && db->map_src == src->b->pal_id && db->map_dst == db->pal_id)
            memcpy(local_map, db->idx_map, (size_t)nsrc);
        else {
            for (int i = 0; i < nsrc; i++) local_map[i] = (uint8_t)gdi_pal_index(db, src->b->pal[i] & 0xFFFFFF);
            if (src->b->pal_id && db->pal_id) { memcpy(db->idx_map, local_map, (size_t)nsrc); db->map_src = src->b->pal_id; db->map_dst = db->pal_id; }
        }
        const gdi_bitmap *sb = src->b;
        const uint8_t *sb_top = sb->top; int sb_pitch = sb->pitch, sb_bpp = sb->bpp;
        blit_pin pin;
        if (can_unlock) pin.pin(db, sb, nullptr);
        {
            gdi_unlock_scope unlock(can_unlock);
            bool guest = sb->kmt || db->kmt;   /* rows of the program's own memory: through copies */
            for (int i = 0; i < n; i++) {
                int x0 = std::max<int>(area.left, bx[i].x1), y0 = std::max<int>(area.top, bx[i].y1), x1 = std::min<int>(area.right, bx[i].x2), y1 = std::min<int>(area.bottom, bx[i].y2);
                if (x0 >= x1) continue;
                size_t cnt = (size_t)(x1 - x0);
                int s0 = sxi + x0 - ox;
                size_t s_from = (size_t)s0 * (size_t)sb_bpp / 8, s_len = ((size_t)(s0 % (8 / sb_bpp)) * (size_t)sb_bpp + cnt * (size_t)sb_bpp + 7) / 8;
                if (guest && blit_row.size() < (cnt + 3) / 4 * 2 && !blit_row.try_resize((cnt + 3) / 4 * 2)) continue;
                uint8_t *copy = (uint8_t *)blit_row.data(), *dcopy = copy + (cnt + 3) / 4 * 4;
                for (int yy = y0; yy < y1; yy++) {
                    uint8_t *drow = db->top + (long)yy * db->pitch;
                    const uint8_t *srow = sb_top + (long)(syi + yy - oy) * sb_pitch;
                    if (guest) {
                        if (!tt_copy_short(copy, srow + s_from, s_len)) continue;
                        srow = copy - s_from;
                    }
                    uint8_t *to = drow;
                    if (db->kmt) drow = dcopy - x0;
                    if (sb_bpp == 8) for (int xx = x0; xx < x1; xx++) drow[xx] = local_map[srow[s0 + xx - x0]];
                    else for (int xx = x0, sx2 = s0; xx < x1; xx++, sx2++)
                        drow[xx] = local_map[sb_bpp == 4 ? (srow[sx2 / 2] >> (sx2 & 1 ? 0 : 4)) & 15 : (srow[sx2 / 8] >> (7 - (sx2 & 7))) & 1];
                    if (db->kmt) tt_copy_short(to + x0, dcopy, cnt);
                }
            }
        }
        pixman_region32_fini(&clip);
        if (can_unlock) { if (gdi_dc *dc_now = gdi_get_dc(dst_h); dc_now && dc_now->surface == db) gdi_touched(dc_now, &area); }
        else gdi_touched(dc, &area);
        return TRUE;
    }
    /* 1:1 copies between 32 bpp bitmaps of the same format: as they are (with unusual masks the view has only 8 bits per channel) */
    if (src && !scaled && !flip_x && !flip_y && r3 == 0xCC && (!same || (own && n == 1 && src->b->pitch == db->pitch)) && db->bpp == 32 && src->b->bpp == 32
        && ((db->bgra32() && src->b->bgra32()) || !memcmp(db->masks, src->b->masks, sizeof db->masks))) {
        bool guest = db->kmt || src->b->kmt;
        const uint8_t *sb_top = src->b->top; int sb_pitch = src->b->pitch;
        uint8_t *db_top = db->top; int db_pitch = db->pitch;
        bool win_unlock = !can_unlock && !same && !guest && (tt_gdi_lock_depth() == 1) &&
                          dc->kind == 1 && db->window_surface && db->surface_entry &&
                          mem_bitmap_pinnable(src->b) && !src->b->view;
        bool do_unlock = can_unlock || win_unlock;
        blit_pin pin;
        if (can_unlock) pin.pin(db, src->b, nullptr);
        else if (win_unlock) pin.pin(nullptr, src->b, nullptr);
        {
            std::shared_ptr<uint8_t> win_backing;
            if (win_unlock) {
                win_backing = gdi_surface_pin_draw(db);
                if (!win_backing) { win_unlock = false; do_unlock = false; }
            }
            int pms = win_unlock ? blit_test_pause_ms() : 0;
            bool pause_mid = __builtin_expect(pms > 0, 0) && (int64_t)(area.right - area.left) * (area.bottom - area.top) >= 65536;
            gdi_unlock_scope unlock(do_unlock);
            for (int i = 0; i < n; i++) {
                int x0 = std::max<int>(area.left, bx[i].x1), y0 = std::max<int>(area.top, bx[i].y1), x1 = std::min<int>(area.right, bx[i].x2), y1 = std::min<int>(area.bottom, bx[i].y2);
                if (x0 >= x1 || y0 >= y1) continue;
                size_t len = (size_t)(x1 - x0) * 4;
                uint8_t *to = db_top + (long)y0 * db_pitch + (long)x0 * 4;
                const uint8_t *from = sb_top + (long)(syi + y0 - oy) * sb_pitch + (long)(sxi + x0 - ox) * 4;
                ptrdiff_t to_step = db_pitch, from_step = sb_pitch, rows = y1 - y0;
                bool guarded = guest;
                if (own) {
                    /* the bits of a DIB section stay readable and writable: no guard for lines inside them (memmove is faster) */
                    const uint8_t *last = from + (rows - 1) * from_step, *bits = db->pitch < 0 ? db->top + (ptrdiff_t)(db->h - 1) * db->pitch : db->top;
                    guarded = db->kmt || std::min(from, last) < bits || std::max(from, last) + len > bits + (size_t)db->h * (size_t)db->stride;
                    if ((to > from) == (to_step > 0)) {   /* the last line first: it is not read after it was written */
                        to += (rows - 1) * to_step; from += (rows - 1) * from_step;
                        to_step = -to_step; from_step = -from_step;
                    }
                }
                ptrdiff_t mid = __builtin_expect(pause_mid, 0) ? rows / 2 : -1;
                for (ptrdiff_t r = 0; r < rows; r++, to += to_step, from += from_step) {
                    if (__builtin_expect(r == mid, 0)) { blit_test_pause_slow(pms); pause_mid = false; }
                    if (guarded) tt_copy_short(to, from, len);
                    else memmove(to, from, len);
                }
            }
            if (win_unlock) gdi_surface_unpin_draw(db, std::move(win_backing));
        }
        pixman_region32_fini(&clip);
        if (do_unlock) { if (gdi_dc *dc_now = gdi_get_dc_nowait(dst_h); dc_now && dc_now->surface == db) gdi_touched(dc_now, &area); }
        else gdi_touched(dc, &area);
        return TRUE;
    }
    /* a rop that does not read the destination over one clip box: no need to convert it first */
    bool reads_dst = ((r3 >> 1) ^ r3) & 0x55;
    bool whole = n == 1 && bx[0].x1 <= area.left && bx[0].y1 <= area.top && bx[0].x2 >= area.right && bx[0].y2 >= area.bottom;
    bool overwrite = !reads_dst && whole;
    gdi_view v;
    if (!gdi_begin(dc, &v, &area, overwrite)) { pixman_region32_fini(&clip); return TRUE; }
    bool dst_argb = db->argb();
    RECT vrect = { std::max<LONG>(area.left, 0), std::max<LONG>(area.top, 0), std::min<LONG>(area.right, db->w), std::min<LONG>(area.bottom, db->h) };
    gdi_bitmap sb_snap;
    src_info src_local;
    const src_info *use_src = src;
    if (can_unlock && src) { snapshot_bitmap(src->b, &sb_snap); src_local = *src; src_local.b = &sb_snap; use_src = &src_local; }
    blit_pin pin;
    if (can_unlock) pin.pin(db, src ? src->b : nullptr, (has_pat && !pat.solid) ? pat.brush : nullptr);
    {
        gdi_unlock_scope unlock(can_unlock);
        /* stretched (nearest) sources: gathered per row through a column table; HALFTONE, flipped 1:1 and
         * overlapping sources: the visible part of the source first */
        TryPix<uint32_t> &s = blit_surf; int sax0 = 0, say0 = 0, saw = 0;
        bool direct = use_src && !scaled && !flip_x && !flip_y && !same;
        bool filtered = use_src && mode == 4 && scaled && !use_src->mono_ddb;
        bool merged = use_src && (mode == 1 || mode == 2) && scaled && (aw > dw + 1e-6 || ah > dh + 1e-6);
        bool gather = use_src && scaled && !filtered && !merged && !same;
        TryPix<int> &cols = blit_cols; int gx0 = 0, gx1 = -1;
        TryPix<uint32_t> &srow = blit_srow;
        bool have = true;   /* the source row (all of the source, when it is fetched at once) could be read */
        if (gather) {
            int aw2 = area.right - area.left;
            if (cols.size() < (size_t)aw2 && !cols.try_resize((size_t)aw2)) have = false;
            gx0 = use_src->b->w;
            for (int k = 0; have && k < aw2; k++) {
                int rel = area.left + k - ox; if (flip_x) rel = dw - 1 - rel;
                int c = (int)floor(ax + (rel + 0.5) * aw / dw);
                if (c < 0 || c >= use_src->b->w) c = -1; else { gx0 = std::min(gx0, c); gx1 = std::max(gx1, c); }
                cols[k] = c;
            }
            if (have && gx1 >= gx0 && !use_src->b->argb() && srow.size() < (size_t)(gx1 - gx0 + 1) && !srow.try_resize((size_t)(gx1 - gx0 + 1))) have = false;
        }
        int last_sy = INT_MIN; const uint32_t *srcrow = nullptr;
        if (have && use_src && !direct && !gather) {
            int rx0 = area.left - ox, ry0 = area.top - oy, rx1 = area.right - ox, ry1 = area.bottom - oy;
            if (flip_x) { int t = dw - rx1; rx1 = dw - rx0; rx0 = t; }
            if (flip_y) { int t = dh - ry1; ry1 = dh - ry0; ry0 = t; }
            if (merged)
                /* Win11 StretchBlt dw==1 / dh==1 merges n-1 pixels only for positive signed sw/sh (not negative sw/sh; bitmap.c:3222-3243). */
                have = fetch_merge(*use_src, ax, ay, aw, ah, dw, dh, rx0, ry0, rx1, ry1, mode,
                            stretch_blt_exc && dw == 1 && sw > 1.0, stretch_blt_exc && dh == 1 && sh > 1.0, s);
            else if (!filtered || !fetch_filtered(*use_src, ax, ay, aw, ah, dw, dh, rx0, ry0, rx1, ry1, s, &have))
                have = fetch_scaled(*use_src, ax, ay, aw, ah, dw, dh, rx0, ry0, rx1, ry1, s, true);
            sax0 = rx0; say0 = ry0; saw = rx1 - rx0;
        }
        bool convert = use_src && (use_src->mono_ddb || use_src->to_mono);
        bool raw32 = direct && use_src->b->argb() && !convert;
        bool into_row = direct && r3 == 0xCC && !convert && !use_src->to_mono;   /* converted in place */
        if (have && blit_row.size() < (size_t)(area.right - area.left) && !blit_row.try_resize((size_t)(area.right - area.left))) have = false;
        for (int i = 0; have && i < n; i++) {
            int x0 = std::max<int>(area.left, bx[i].x1), y0 = std::max<int>(area.top, bx[i].y1), x1 = std::min<int>(area.right, bx[i].x2), y1 = std::min<int>(area.bottom, bx[i].y2);
            if (x0 >= x1) continue;
            int cnt = x1 - x0;
            for (int yy = y0; yy < y1; yy++) {
                uint32_t *row = v.px + (long)yy * v.pitch + x0;
                const uint32_t *S = nullptr;
                if (direct) {
                    int sy2 = syi + yy - oy, sx2 = sxi + x0 - ox;
                    if (raw32) S = (const uint32_t *)(use_src->b->top + (long)sy2 * use_src->b->pitch) + sx2;
                    else {
                        uint32_t *t = into_row ? row : blit_row.data();
                        have = bitmap_to32(use_src->b, sx2, sy2, cnt, 1, t, 0);
                        S = t;
                    }
                } else if (gather) {
                    int ry = yy - oy; if (flip_y) ry = dh - 1 - ry;
                    int sy2 = (int)floor(ay + (ry + 0.5) * ah / dh);
                    uint32_t *t = blit_row.data();
                    if (sy2 < 0 || sy2 >= use_src->b->h || gx1 < gx0) { memset(t, 0, (size_t)cnt * 4); have = true; }
                    else {
                        if (sy2 != last_sy) {
                            last_sy = sy2;
                            if (use_src->b->argb()) srcrow = (const uint32_t *)(use_src->b->top + (long)sy2 * use_src->b->pitch) + gx0;
                            else { have = bitmap_to32(use_src->b, gx0, sy2, gx1 - gx0 + 1, 1, srow.data(), 0); srcrow = srow.data(); }
                        }
                        const int *cc = cols.data() + (x0 - area.left);
                        if (use_src->mono_ddb) for (int k = 0; k < cnt; k++) t[k] = cc[k] < 0 ? 0 : (srcrow[cc[k] - gx0] & 0xFFFFFF) ? use_src->bk : use_src->text;
                        else for (int k = 0; k < cnt; k++) t[k] = cc[k] < 0 ? 0 : srcrow[cc[k] - gx0];
                    }
                    S = t;
                } else if (use_src) {
                    int ry = yy - oy; if (flip_y) ry = dh - 1 - ry;
                    const uint32_t *sr = s.data() + (size_t)(ry - say0) * saw;
                    if (!flip_x) S = sr + (x0 - ox - sax0);
                    else { for (int k = 0; k < cnt; k++) blit_row[k] = sr[dw - 1 - (x0 + k - ox) - sax0]; S = blit_row.data(); }
                }
                if (!have) {   /* nothing drawn */
                    if (overwrite && !dst_argb) bitmap_to32(db, x0, yy, cnt, 1, row, 0);
                    continue;
                }
                if (convert && direct) {   /* the fetches above did the mono DDB mapping already */
                    uint32_t *t = blit_row.data();
                    if (S != t) { memcpy(t, S, (size_t)cnt * 4); S = t; }
                    if (use_src->mono_ddb) for (int k = 0; k < cnt; k++) t[k] = (t[k] & 0xFFFFFF) ? use_src->bk : use_src->text;   /* 0 = text colour, 1 = background */
                }
                if (use_src && use_src->to_mono) {   /* colour to mono: the background becomes white */
                    uint32_t *t = blit_row.data();
                    for (int k = 0; k < cnt; k++) t[k] = S[k] == use_src->src_bk ? 0xFFFFFF : 0;
                    S = t;
                }
                if (r3 == 0xCC) { if (S != row) memcpy(row, S, (size_t)cnt * 4); continue; }
                if (!has_pat && !use_src) {   /* BLACKNESS, WHITENESS, DSTINVERT, ... */
                    for (int k = 0; k < cnt; k++) row[k] = rop3(r3, 0, 0, reads_dst ? row[k] : 0);
                    continue;
                }
                if (!has_pat && S) {   /* the common source rops, one loop each (on all 32 bits, as Windows) */
                    switch (r3) {
                    case 0x88: for (int k = 0; k < cnt; k++) row[k] = S[k] & row[k]; continue;      /* SRCAND */
                    case 0xEE: for (int k = 0; k < cnt; k++) row[k] = S[k] | row[k]; continue;      /* SRCPAINT */
                    case 0x66: for (int k = 0; k < cnt; k++) row[k] = S[k] ^ row[k]; continue;      /* SRCINVERT */
                    case 0x33: for (int k = 0; k < cnt; k++) row[k] = ~S[k]; continue;              /* NOTSRCCOPY */
                    case 0x44: for (int k = 0; k < cnt; k++) row[k] = S[k] & ~row[k]; continue;     /* SRCERASE */
                    case 0x11: for (int k = 0; k < cnt; k++) row[k] = ~(S[k] | row[k]); continue;   /* NOTSRCERASE */
                    case 0xBB: for (int k = 0; k < cnt; k++) row[k] = ~S[k] | row[k]; continue;     /* MERGEPAINT */
                    }
                }
                if (has_pat && pat.solid) {
                    uint32_t P = pat.color;
                    if (r3 == 0xF0) { for (int k = 0; k < cnt; k++) row[k] = P; continue; }
                    if (S) for (int k = 0; k < cnt; k++) row[k] = rop3(r3, P, S[k], reads_dst ? row[k] : 0);
                    else for (int k = 0; k < cnt; k++) row[k] = rop3(r3, P, 0, reads_dst ? row[k] : 0);
                    continue;
                }
                for (int k = 0; k < cnt; k++) {
                    uint32_t P = 0;
                    if (has_pat) { uint32_t c; P = brush_px(&pat, x0 + k, yy, &c) ? c : 0; }
                    row[k] = rop3(r3, P, S ? S[k] : 0, reads_dst ? row[k] : 0);
                }
            }
        }
        tls_trim(blit_row);
        tls_trim(blit_cols);
        tls_trim(blit_srow);
        tls_trim(blit_surf);
    }
    pixman_region32_fini(&clip);
    if (can_unlock) blit_finish_unlocked(dst_h, db, dst_argb, v, vrect, area, overwrite);
    else gdi_end(dc, &area);
    return TRUE;
}
static bool source_of(gdi_dc *dst, gdi_dc *sdc, src_info *si)
{
    if (!sdc->surface || dc_no_draw(sdc)) return false;
    si->b = sdc->surface; si->ox = sdc->origin.x; si->oy = sdc->origin.y;
    bool src_ddb1 = sdc->surface->bpp == 1 && !sdc->surface->dib, dst_ddb1 = dst->surface && dst->surface->bpp == 1 && !dst->surface->dib;
    si->mono_ddb = src_ddb1 && !dst_ddb1;
    si->to_mono = dst_ddb1 && !src_ddb1;   /* DDB to DDB copies the bits */
    si->text = gdi_dc_pixel(dst, dst->s.text, false); si->bk = gdi_dc_pixel(dst, dst->s.bk, false);
    si->src_bk = bitmap_repr(sdc->surface, gdi_dc_pixel(sdc, sdc->s.bk, false));
    return true;
}
/* StretchDIBits/SetDIBitsToDevice: into a 1 bpp DDB what has the DC's background colour becomes 1 */
src_info tt_gdi::dib_source(gdi_dc *dc, const gdi_bitmap *view)
{
    src_info si = { view, 0, 0, false, 0, 0, 0, false };
    si.to_mono = dc->surface && dc->surface->bpp == 1 && !dc->surface->dib;
    si.src_bk = bitmap_repr(view, gdi_dc_pixel(dc, dc->s.bk, false));
    return si;
}
static WINAPI __attribute__((noinline, cold)) BOOL patblt_slow(HDC h, int x, int y, int w, int hh, DWORD rop)
{
    if (!rop_uses_src(rop)) {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (!rop_uses_pat(rop) || gdi_brush_shared_safe(dc->s.brush))
                return blit(dc, x, y, w, hh, nullptr, 0, 0, 0, 0, rop, 0);
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (rop_uses_src(rop)) return FALSE;   /* Win11 26100 (S120-GSA-15): preserves LastError */
    if (dc->mf) { tt_mf_patblt(dc, x, y, w, hh, rop); return TRUE; }
    return blit(dc, x, y, w, hh, nullptr, 0, 0, 0, 0, rop, 0);
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
BOOL tt_PatBlt(HDC h, int x, int y, int w, int hh, DWORD rop)
{
    uint8_t r8 = (uint8_t)(rop >> 16);
    if (w >= 0 && hh >= 0 && (r8 == 0xF0u || r8 == 0x00u || r8 == 0xFFu || r8 == 0x55u)) {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (is_fast_32bpp_memdc(dc)) {
                int64_t x0 = x, y0 = y, x1 = (int64_t)x + w, y1 = (int64_t)y + hh;
                if (r8 == 0x00u || r8 == 0xFFu) {
                    fast_fill_rect32(dc->surface, x0, y0, x1, y1, r8 == 0xFFu ? 0xFFFFFFFFu : 0u);
                    return TRUE;
                }
                if (r8 == 0x55u) {
                    gdi_bitmap *b = dc->surface;
                    if (x0 < 0) x0 = 0;
                    if (y0 < 0) y0 = 0;
                    if (x1 > b->w) x1 = b->w;
                    if (y1 > b->h) y1 = b->h;
                    if (x0 < x1 && y0 < y1) {
                        int64_t cnt = x1 - x0;
                        uint8_t *row = b->top + y0 * (int64_t)b->pitch + x0 * 4;
                        for (int64_t yy = y0; yy < y1; yy++, row += b->pitch) {
                            uint32_t *p = (uint32_t *)row;
                            for (int64_t i = 0; i < cnt; i++) p[i] = ~p[i];
                        }
                    }
                    return TRUE;
                }
                uint32_t px = 0; bool is_null = false;
                if (fast_solid_brush_px(dc, dc->s.brush, &px, &is_null)) {
                    fast_fill_rect32(dc->surface, x0, y0, x1, y1, is_null ? 0u : px);
                    return TRUE;
                }
            }
        }
    }
    return patblt_slow(h, x, y, w, hh, rop);
}
static BOOL stretchblt_nosrc(gdi_dc *dc, int x, int y, int w, int h, DWORD rop)
{
    auto huge_dim = [](double d) { return fabs(d) >= (double)0x7FFFFFF; };
    if (w < 0 && x < INT_MAX) x++;
    if (h < 0 && y < INT_MAX) y++;
    double dx0, dy0, dx1, dy1;
    gdi_lp_to_dp(dc, x, y, &dx0, &dy0); gdi_lp_to_dp(dc, (double)x + w, (double)y + h, &dx1, &dy1);
    if (huge_dim(dx1 - dx0) || huge_dim(dy1 - dy0)) return FALSE;   /* Win11 26100: sweep298 huge.StretchBlt.* */
    return blit(dc, x, y, w, h, nullptr, 0, 0, 0, 0, rop, 0);
}
static BOOL stretchblt_src(gdi_dc *dc, int x, int y, int w, int h, gdi_dc *sdc, int sx, int sy, int sw, int sh, DWORD rop)
{
    auto huge_dim = [](double d) { return fabs(d) >= (double)0x7FFFFFF; };
    src_info si;
    if (!sdc || !source_of(dc, sdc, &si)) return FALSE;
    /* Win32 StretchBlt: negative width/height includes origin pixel only when flipping (signs differ);
     * when both dst and src are negative, Windows negates both without shifting (covers [x+w, x)). */
    if ((w < 0) != (sw < 0)) {
        if (w < 0 && x < INT_MAX) x++;
        if (sw < 0 && sx < INT_MAX) sx++;
    }
    if ((h < 0) != (sh < 0)) {
        if (h < 0 && y < INT_MAX) y++;
        if (sh < 0 && sy < INT_MAX) sy++;
    }
    double dx0, dy0, dx1, dy1;
    gdi_lp_to_dp(dc, x, y, &dx0, &dy0); gdi_lp_to_dp(dc, (double)x + w, (double)y + h, &dx1, &dy1);
    double ax, ay, bx, by;
    gdi_lp_to_dp(sdc, sx, sy, &ax, &ay); gdi_lp_to_dp(sdc, (double)sx + sw, (double)sy + sh, &bx, &by);
    /* Win11 26100 (own test gdi.c:452, sweep298 huge.StretchBlt.*): sizes >= 0x7FFFFFF fail with LastError untouched */
    if (huge_dim(dx1 - dx0) || huge_dim(dy1 - dy0) || huge_dim(bx - ax) || huge_dim(by - ay)) return FALSE;
    if (sdc->s.layout & 1 /* LAYOUT_RTL */) { ax += 1.0; bx += 1.0; }
    return blit(dc, x, y, w, h, &si, ax + si.ox, ay + si.oy, bx - ax, by - ay, rop, dc->s.stretch, true);
}
static inline __attribute__((always_inline)) bool bitblt_fast_srccopy(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy);
static WINAPI __attribute__((noinline, cold)) BOOL stretchblt_slow(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, int sw, int sh, DWORD rop)
{
    if (!rop_uses_src(rop)) {
        memdc_shared_lock ml(hd);
        if (gdi_dc *dc = ml.dc) {
            if (!rop_uses_pat(rop) || gdi_brush_shared_safe(dc->s.brush))
                return stretchblt_nosrc(dc, x, y, w, h, rop);
        }
    } else {
        memdc_shared_pair mp(hd, hs);
        if (mp.dc && mp.sdc && (!rop_uses_pat(rop) || gdi_brush_shared_safe(mp.dc->s.brush)))
            return stretchblt_src(mp.dc, x, y, w, h, mp.sdc, sx, sy, sw, sh, rop);
    }
    gdi_held_present present(hd);
    gdi_guard g; gdi_dc *dc = gdi_get_dc(hd);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->mf) {
        gdi_dc *sdc = gdi_get_dc(hs);
        if (dc->type == G_METADC) {
            if (hs && (!sdc || sdc->mf)) return FALSE;
            tt_mf_blt(dc, x, y, w, h, hs, sx, sy, sw, sh, rop, true);
            return TRUE;
        }
        if (rop_uses_src(rop) && (!sdc || sdc->mf)) return FALSE;
        tt_mf_blt(dc, x, y, w, h, rop_uses_src(rop) ? hs : nullptr, sx, sy, sw, sh, rop, true);
        return TRUE;
    }
    if (!rop_uses_src(rop)) {
        BOOL r = stretchblt_nosrc(dc, x, y, w, h, rop);
        if (r) present.arm(gdi_get_dc_locked(hd));
        return r;
    }
    gdi_dc *sdc = gdi_get_dc(hs);
    BOOL r = stretchblt_src(dc, x, y, w, h, sdc, sx, sy, sw, sh, rop);
    if (r) present.arm(gdi_get_dc_locked(hd));
    return r;
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
BOOL tt_StretchBlt(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, int sw, int sh, DWORD rop)
{
    if (__builtin_expect(((uint8_t)(rop >> 16)) == 0xCCu && w == sw && h == sh && w > 0 && h > 0 &&
                         w < 0x7FFFFFF && h < 0x7FFFFFF && !(rop & 0xC0000000u), 1)) {
        if (bitblt_fast_srccopy(hd, x, y, w, h, hs, sx, sy)) return TRUE;
    }
    return stretchblt_slow(hd, x, y, w, h, hs, sx, sy, sw, sh, rop);
}
static inline __attribute__((always_inline)) void blt_copy_0xmm(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
#if defined(__x86_64__)
    if (n >= 128) {
        __asm__ volatile("cld\n\trep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory");
        return;
    }
    while (n >= 16) {
        __asm__ volatile("movdqu (%1), %%xmm0\n\tmovdqu %%xmm0, (%0)" : : "r"(d), "r"(s) : "xmm0", "memory");
        d += 16; s += 16; n -= 16;
    }
    if (n >= 8) {
        uint64_t w; memcpy(&w, s, 8); memcpy(d, &w, 8);
        d += 8; s += 8; n -= 8;
    }
    if (n >= 4) {
        uint32_t w; memcpy(&w, s, 4); memcpy(d, &w, 4);
        d += 4; s += 4; n -= 4;
    }
    while (n--) *d++ = *s++;
#else
    memcpy(d, s, n);
#endif
}
static inline __attribute__((always_inline)) bool bitblt_fast_srccopy(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy)
{
    if (w <= 0 || h <= 0) return false;
    if ((int64_t)x + w > INT_MAX || (int64_t)y + h > INT_MAX ||
        (int64_t)sx + w > INT_MAX || (int64_t)sy + h > INT_MAX) return false;
    uint32_t dv = (uint32_t)(uintptr_t)hd, sv = (uint32_t)(uintptr_t)hs;
    if (!dv || !sv) return false;

    /* gdi_shared_try_enter_ms() returns -1 when gdi_lock_depth > 0 */
    gdi_shared_guard_ms guard;
    if (__builtin_expect(!guard, 0)) return false;
    const dc_blt_slot &ds = g_dc_blt[dv & (DC_FAST_SLOTS - 1u)];
    uint32_t dseq = __atomic_load_n(&ds.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect((dseq & 1u) || __atomic_load_n(&ds.handle, __ATOMIC_RELAXED) != dv, 0)) return false;
    uint8_t *dtop = __atomic_load_n(&ds.top, __ATOMIC_RELAXED);
    int32_t dpitch = __atomic_load_n(&ds.pitch, __ATOMIC_RELAXED);
    int32_t dw = __atomic_load_n(&ds.w, __ATOMIC_RELAXED);
    int32_t dh = __atomic_load_n(&ds.h, __ATOMIC_RELAXED);
    uint32_t dbmp = __atomic_load_n(&ds.bmp_handle, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__builtin_expect(__atomic_load_n(&ds.seq, __ATOMIC_RELAXED) != dseq, 0)) return false;

    const dc_blt_slot &ss = g_dc_blt[sv & (DC_FAST_SLOTS - 1u)];
    uint32_t sseq = __atomic_load_n(&ss.seq, __ATOMIC_ACQUIRE);
    if (__builtin_expect((sseq & 1u) || __atomic_load_n(&ss.handle, __ATOMIC_RELAXED) != sv, 0)) return false;
    const uint8_t *stop = __atomic_load_n(&ss.top, __ATOMIC_RELAXED);
    int32_t spitch = __atomic_load_n(&ss.pitch, __ATOMIC_RELAXED);
    int32_t sw = __atomic_load_n(&ss.w, __ATOMIC_RELAXED);
    int32_t sh = __atomic_load_n(&ss.h, __ATOMIC_RELAXED);
    uint32_t sbmp = __atomic_load_n(&ss.bmp_handle, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__builtin_expect(__atomic_load_n(&ss.seq, __ATOMIC_RELAXED) != sseq, 0)) return false;

    if (__builtin_expect(dbmp == sbmp || !dtop || !stop, 0)) return false;

    int64_t cl = sx < 0 ? -(int64_t)sx : 0;
    int64_t cr = (int64_t)sx + w > sw ? (int64_t)sx + w - sw : 0;
    int64_t ct = sy < 0 ? -(int64_t)sy : 0;
    int64_t cb = (int64_t)sy + h > sh ? (int64_t)sy + h - sh : 0;
    if (cl + cr >= w || ct + cb >= h) return true;
    int64_t sxi = (int64_t)sx + cl, syi = (int64_t)sy + ct;
    int64_t oxl = (int64_t)x + cl, oyl = (int64_t)y + ct;
    int64_t eff_w = (int64_t)w - (cl + cr), eff_h = (int64_t)h - (ct + cb);
    int64_t a0 = oxl > 0 ? oxl : 0, b0 = oyl > 0 ? oyl : 0;
    int64_t a1 = (oxl + eff_w) < dw ? (oxl + eff_w) : dw;
    int64_t b1 = (oyl + eff_h) < dh ? (oyl + eff_h) : dh;
    if (a0 >= a1 || b0 >= b1) return true;

    int64_t cnt = a1 - a0, rows = b1 - b0;
    int64_t src_x0 = sxi + (a0 - oxl), src_y0 = syi + (b0 - oyl);
    size_t row_bytes = (size_t)cnt * 4u;

    if (a0 == 0 && src_x0 == 0 && dpitch == spitch && dpitch > 0 && (size_t)dpitch == row_bytes) {
        blt_copy_0xmm(dtop + b0 * (int64_t)dpitch, stop + src_y0 * (int64_t)spitch, row_bytes * (size_t)rows);
    } else if (a0 == 0 && src_x0 == 0 && dpitch == spitch && dpitch < 0 && (size_t)(-(int64_t)dpitch) == row_bytes) {
        int64_t dlast = b0 + rows - 1, slast = src_y0 + rows - 1;
        blt_copy_0xmm(dtop + dlast * (int64_t)dpitch, stop + slast * (int64_t)spitch, row_bytes * (size_t)rows);
    } else {
        uint8_t *dp = dtop + b0 * (int64_t)dpitch + a0 * 4;
        const uint8_t *sp = stop + src_y0 * (int64_t)spitch + src_x0 * 4;
        for (int64_t r = 0; r < rows; r++, dp += dpitch, sp += spitch)
            blt_copy_0xmm(dp, sp, row_bytes);
    }
    return true;
}
static BOOL bitblt_src(gdi_dc *dc, int x, int y, int w, int h, gdi_dc *sdc, int sx, int sy, DWORD rop)
{
    src_info si;
    if (!sdc || !source_of(dc, sdc, &si)) return FALSE;
    if (w < 0 || h < 0) return TRUE;
    /* BitBlt does not stretch: the source has the destination's device size, signed along sdc's axes */
    RECT lr = blit_rect(x, y, w, h), d = gdi_rect_to_dev(dc, &lr);
    double ax, ay, ux, uy;
    gdi_lp_to_dp(sdc, sx, sy, &ax, &ay);
    gdi_lp_to_dp(sdc, (double)sx + 1.0, (double)sy + 1.0, &ux, &uy);
    double sdw = (ux < ax) ? -((double)d.right - d.left) : ((double)d.right - d.left);
    double sdh = (uy < ay) ? -((double)d.bottom - d.top) : ((double)d.bottom - d.top);
    if (sdc->s.layout & 1 /* LAYOUT_RTL */) ax += 1.0;
    return blit(dc, x, y, w, h, &si, ax + si.ox, ay + si.oy, sdw, sdh, rop, 1);
}
static WINAPI __attribute__((noinline)) BOOL bitblt_slow(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, DWORD rop)
{
    if (!rop_uses_src(rop)) {
        memdc_shared_lock ml(hd);
        if (gdi_dc *dc = ml.dc) {
            if (!rop_uses_pat(rop) || gdi_brush_shared_safe(dc->s.brush))
                return blit(dc, x, y, w, h, nullptr, 0, 0, 0, 0, rop, 0);
        }
    } else {
        memdc_shared_pair mp(hd, hs);
        if (mp.dc && mp.sdc && (!rop_uses_pat(rop) || gdi_brush_shared_safe(mp.dc->s.brush)))
            return bitblt_src(mp.dc, x, y, w, h, mp.sdc, sx, sy, rop);
    }
    gdi_held_present present(hd);
    gdi_guard g; gdi_dc *dc = gdi_get_dc_locked(hd);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->mf) {
        gdi_dc *sdc = rop_uses_src(rop) ? gdi_get_dc_locked(hs) : nullptr;
        if (rop_uses_src(rop) && (!sdc || sdc->mf)) return FALSE;
        tt_mf_blt(dc, x, y, w, h, rop_uses_src(rop) ? hs : nullptr, sx, sy, w, h, rop, false);
        return TRUE;
    }
    if (!rop_uses_src(rop)) {
        BOOL r = blit(dc, x, y, w, h, nullptr, 0, 0, 0, 0, rop, 0);
        if (r) present.arm(gdi_get_dc_locked(hd));
        return r;
    }
    gdi_dc *sdc = gdi_get_dc_locked(hs);
    BOOL r = bitblt_src(dc, x, y, w, h, sdc, sx, sy, rop);
    if (r) present.arm(gdi_get_dc_locked(hd));
    return r;
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
BOOL tt_BitBlt(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, DWORD rop)
{
    if (rop & 0x40000000 /* CAPTUREBLT */) rop &= ~0x40000000u;
    if (rop & 0x80000000 /* NOMIRRORBITMAP */) rop &= ~0x80000000u;
    if (__builtin_expect(((uint8_t)(rop >> 16)) == 0xCCu, 1)) {
        if (bitblt_fast_srccopy(hd, x, y, w, h, hs, sx, sy)) return TRUE;
    }
    return bitblt_slow(hd, x, y, w, h, hs, sx, sy, rop);
}
static WINAPI BOOL tt_MaskBlt(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, HGDIOBJ mask, int mx, int my, DWORD rop)
{
    if (mx < 0) mx = 0;
    if (my < 0) my = 0;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hd);
        if (!dc) return FALSE;
        if (dc->mf && dc->type == G_ENHMETADC) return tt_mf_maskblt(dc, x, y, w, h, hs, sx, sy, mask, mx, my, rop) ? TRUE : FALSE;
    }
    if (!mask) return tt_BitBlt(hd, x, y, w, h, hs, sx, sy, rop & 0xFFFFFF);
    struct FreeBuf { uint32_t *p = nullptr; ~FreeBuf() { free(p); } } before, bgres;
    gdi_held_present present(hd);
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hd);
    gdi_bitmap *m = static_cast<gdi_bitmap *>(gdi_get(mask, G_BITMAP));
    if (!dc || !m || m->bpp != 1) return FALSE;
    /* foreground rop where the mask is 1, background rop (high byte) where it is 0: two passes through a memory copy
     * of the visible destination area */
    DWORD fg = rop & 0xFFFFFF, bg = ((rop >> 8) & 0xFF0000) | (rop & 0xFFFF);
    RECT lr = blit_rect(x, y, w, h), d = gdi_rect_to_dev(dc, &lr);
    long long ox = (long long)d.left + dc->origin.x, oy = (long long)d.top + dc->origin.y;
    long long dwl = (long long)d.right - d.left, dhl = (long long)d.bottom - d.top;
    if (dwl <= 0 || dhl <= 0 || ox < INT_MIN / 2 || oy < INT_MIN / 2 || ox > INT_MAX / 2 || oy > INT_MAX / 2) return TRUE;
    pixman_region32_t clip; RECT area;
    if (!blit_area(dc, (int)ox, (int)oy, (int)std::min<long long>(dwl, INT_MAX / 2), (int)std::min<long long>(dhl, INT_MAX / 2), &clip, &area)) return TRUE;
    pixman_region32_fini(&clip);
    int aw = area.right - area.left, ah = area.bottom - area.top;
    gdi_view v;
    if (!gdi_begin(dc, &v, &area)) return TRUE;
    uint64_t npix = (uint64_t)aw * (uint64_t)ah;
    if (npix == 0 || npix > SIZE_MAX / (2 * sizeof(uint32_t))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    gdi_bitmap *db = dc->surface;
    HDC dst_h = dc->handle;
    bool dst_argb = db->argb();
    RECT vrect = { std::max<LONG>(area.left, 0), std::max<LONG>(area.top, 0), std::min<LONG>(area.right, db->w), std::min<LONG>(area.bottom, db->h) };
    bool can_unlock = (tt_gdi_lock_depth() == 1) && dc->kind == 0 && mem_bitmap_pinnable(db) && mem_bitmap_pinnable(m);
    gdi_bitmap m_snap;
    const gdi_bitmap *mp = m;
    if (can_unlock) { snapshot_bitmap(m, &m_snap); mp = &m_snap; }
    blit_pin pin;
    if (can_unlock) pin.pin(db, m, nullptr);
    {
        gdi_unlock_scope unlock(can_unlock);
        before.p = (uint32_t *)malloc((size_t)npix * sizeof(uint32_t));
        bgres.p = before.p ? (uint32_t *)malloc((size_t)npix * sizeof(uint32_t)) : nullptr;
        if (!before.p || !bgres.p) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        for (int yy = 0; yy < ah; yy++) memcpy(before.p + (size_t)yy * aw, v.px + (long)(area.top + yy) * v.pitch + area.left, (size_t)aw * 4);
        /* the inner blits' result is MaskBlt's (an invalid source DC with a rop that needs one returned TRUE) */
        if (!tt_BitBlt(hd, x, y, w, h, hs, sx, sy, bg)) return FALSE;
    }
    if (can_unlock) { dc = gdi_get_dc(hd); if (!dc || dc->surface != db) return TRUE; }
    if (!gdi_begin(dc, &v, &area)) return TRUE;
    {
        gdi_unlock_scope unlock(can_unlock);
        for (int yy = 0; yy < ah; yy++) {
            uint32_t *row = v.px + (long)(area.top + yy) * v.pitch + area.left;
            memcpy(bgres.p + (size_t)yy * aw, row, (size_t)aw * 4);
            memcpy(row, before.p + (size_t)yy * aw, (size_t)aw * 4);
        }
    }
    if (can_unlock) blit_finish_unlocked(dst_h, db, dst_argb, v, vrect, area, false);
    else gdi_end(dc, &area);
    {
        gdi_unlock_scope unlock(can_unlock);
        if (!tt_BitBlt(hd, x, y, w, h, hs, sx, sy, fg)) return FALSE;
    }
    if (can_unlock) { dc = gdi_get_dc(hd); if (!dc || dc->surface != db) return TRUE; }
    if (!gdi_begin(dc, &v, &area)) return TRUE;
    {
        gdi_unlock_scope unlock(can_unlock);
        for (int yy = 0; yy < ah; yy++) {   /* the mask from (mx, my) at the destination rectangle's origin */
            long long my2 = my + (area.top + yy - oy);
            uint32_t *row = v.px + (long)(area.top + yy) * v.pitch + area.left;
            for (int xx = 0; xx < aw; xx++) {
                long long mx2 = mx + (area.left + xx - ox);
                if (my2 < 0 || mx2 < 0 || my2 >= mp->h || mx2 >= mp->w) continue;   /* past the mask: the foreground result */
                uint8_t mb = 0;
                if (__builtin_expect(mp->kmt, 0)) {
                    if (!tt_peek_u8(mp->top + (long)my2 * mp->pitch + mx2 / 8, &mb)) continue;
                } else {
                    mb = mp->top[(long)my2 * mp->pitch + mx2 / 8];
                }
                if (!((mb >> (7 - mx2 % 8)) & 1)) row[xx] = bgres.p[(size_t)yy * aw + xx];
            }
        }
    }
    if (can_unlock) blit_finish_unlocked(dst_h, db, dst_argb, v, vrect, area, false);
    else gdi_end(dc, &area);
    present.arm(gdi_get_dc_locked(hd));
    return TRUE;
}
static WINAPI BOOL tt_PlgBlt(HDC hd, const POINT *pts, HDC hs, int sx, int sy, int w, int h, HGDIOBJ mask, int mx, int my)
{
    POINT p[3];   /* the program's points, read once */
    if (!pts || !tt_peek_copy(p, pts, sizeof p)) return FALSE;
    auto fits32 = [](long long v) { return v >= INT_MIN && v <= INT_MAX; };
    long long e1lx = (long long)p[1].x - p[0].x, e1ly = (long long)p[1].y - p[0].y;
    long long e2lx = (long long)p[2].x - p[0].x, e2ly = (long long)p[2].y - p[0].y;
    long long p3lx = (long long)p[1].x + e2lx, p3ly = (long long)p[1].y + e2ly;
    if (!fits32(e1lx) || !fits32(e1ly) || !fits32(e2lx) || !fits32(e2ly) || !fits32(p3lx) || !fits32(p3ly)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    bool axis_fast = false;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hd);
        if (!dc || !gdi_get_dc(hs)) return FALSE;
        if (dc->mf && dc->type == G_ENHMETADC) return tt_mf_plgblt(dc, p, hs, sx, sy, w, h, mask, mx, my) ? TRUE : FALSE;
        if (!mask && p[0].y == p[1].y && p[0].x == p[2].x && dc->s.world.m12 == 0.0f && dc->s.world.m21 == 0.0f)
            axis_fast = true;
    }
    if (axis_fast)
        return tt_StretchBlt(hd, p[0].x, p[0].y, (int)e1lx, (int)e2ly, hs, sx, sy, w, h, 0xCC0020);

    gdi_held_present present(hd);
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hd), *sdc = gdi_get_dc(hs);
    if (!dc || !sdc) return FALSE;
    gdi_bitmap *m = nullptr;
    if (mask) {
        m = static_cast<gdi_bitmap *>(gdi_get(mask, G_BITMAP));
        /* Win11 26100 (Pass-1 F2): non-1bpp/invalid mask sets ERROR_INVALID_HANDLE; negative src dims with mask fail ERROR_INVALID_PARAMETER. */
        if (!m || m->bpp != 1 || !m->top) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        if (w < 0 || h < 0) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    src_info si;
    if (sdc->mf || !source_of(dc, sdc, &si)) return FALSE;
    if (w == 0 || h == 0 || !dc->surface || dc_no_draw(dc) || !dc->surface->top || dc->surface->w <= 0 || dc->surface->h <= 0)
        return TRUE;

    double dp[3][2];
    for (int i = 0; i < 3; i++) {
        gdi_lp_to_dp(dc, p[i].x, p[i].y, &dp[i][0], &dp[i][1]);
        dp[i][0] += dc->origin.x;
        dp[i][1] += dc->origin.y;
    }
    double e1x = dp[1][0] - dp[0][0], e1y = dp[1][1] - dp[0][1];
    double e2x = dp[2][0] - dp[0][0], e2y = dp[2][1] - dp[0][1];
    double det = e1x * e2y - e1y * e2x;
    if (!std::isfinite(det) || fabs(det) < 1e-12) return TRUE;   /* degenerate zero-area parallelogram */
    double inv_det = 1.0 / det;

    double p3x = dp[1][0] + e2x, p3y = dp[1][1] + e2y;
    double minx = std::min({ dp[0][0], dp[1][0], dp[2][0], p3x });
    double maxx = std::max({ dp[0][0], dp[1][0], dp[2][0], p3x });
    double miny = std::min({ dp[0][1], dp[1][1], dp[2][1], p3y });
    double maxy = std::max({ dp[0][1], dp[1][1], dp[2][1], p3y });
    if (!std::isfinite(minx) || !std::isfinite(maxx) || !std::isfinite(miny) || !std::isfinite(maxy)) return TRUE;

    pixman_region32_t clip;
    gdi_clip_region(dc, &clip);
    pixman_box32_t *ce = pixman_region32_extents(&clip);
    double ax0d = std::max(floor(minx), (double)ce->x1), ay0d = std::max(floor(miny), (double)ce->y1);
    double ax1d = std::min(ceil(maxx), (double)ce->x2), ay1d = std::min(ceil(maxy), (double)ce->y2);
    if (ax0d >= ax1d || ay0d >= ay1d) { pixman_region32_fini(&clip); return TRUE; }
    RECT area = { (LONG)ax0d, (LONG)ay0d, (LONG)ax1d, (LONG)ay1d };

    double sx0, sy0, sx1, sy1;
    gdi_lp_to_dp(sdc, sx, sy, &sx0, &sy0);
    gdi_lp_to_dp(sdc, (double)sx + w, (double)sy + h, &sx1, &sy1);
    if (sdc->s.layout & 1 /* LAYOUT_RTL */) { sx0 += 1.0; sx1 += 1.0; }
    sx0 += si.ox; sy0 += si.oy; sx1 += si.ox; sy1 += si.oy;
    double sdw = sx1 - sx0, sdh = sy1 - sy0;

    int sc0 = (int)std::max(0.0, std::min((double)si.b->w, floor(std::min(sx0, sx1))));
    int sc1 = (int)std::max(0.0, std::min((double)si.b->w, ceil(std::max(sx0, sx1))));
    int sr0 = (int)std::max(0.0, std::min((double)si.b->h, floor(std::min(sy0, sy1))));
    int sr1 = (int)std::max(0.0, std::min((double)si.b->h, ceil(std::max(sy0, sy1))));
    if (sc0 >= sc1 || sr0 >= sr1) { pixman_region32_fini(&clip); return TRUE; }

    gdi_bitmap *db = dc->surface;
    bool overlap = (si.b == db) ||
        (si.b->kmt && bitmap_overlaps(db, si.b->pitch < 0 ? si.b->top + (ptrdiff_t)(si.b->h - 1) * si.b->pitch : si.b->top,
                                      (size_t)(si.b->h - 1) * (size_t)std::abs(si.b->pitch) + (size_t)si.b->stride));
    bool need_snap = overlap || !si.b->argb() || si.b->kmt;
    TryPix<uint32_t> src_snap;
    int sw_snap = sc1 - sc0, sh_snap = sr1 - sr0;
    if (need_snap) {
        size_t npix = 0;
        if (!tt::checked_mul((size_t)sw_snap, (size_t)sh_snap, &npix) || !src_snap.try_resize(npix)) {
            pixman_region32_fini(&clip);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!bitmap_to32(si.b, sc0, sr0, sw_snap, sh_snap, src_snap.data(), sw_snap)) {
            pixman_region32_fini(&clip);
            return FALSE;
        }
    }

    gdi_view v;
    if (!gdi_begin(dc, &v, &area)) { pixman_region32_fini(&clip); return TRUE; }
    int nb = 0;
    pixman_box32_t *bx = pixman_region32_rectangles(&clip, &nb);
    double ds_dx = e2y * inv_det, dt_dx = -e1y * inv_det;
    for (int i = 0; i < nb; i++) {
        int x0 = std::max<int>(area.left, bx[i].x1), y0 = std::max<int>(area.top, bx[i].y1);
        int x1 = std::min<int>(area.right, bx[i].x2), y1 = std::min<int>(area.bottom, bx[i].y2);
        if (x0 >= x1 || y0 >= y1) continue;
        for (int py = y0; py < y1; py++) {
            double dy = (py + 0.5) - dp[0][1];
            double dx0 = (x0 + 0.5) - dp[0][0];
            double s = (dx0 * e2y - dy * e2x) * inv_det;
            double t = (-dx0 * e1y + dy * e1x) * inv_det;
            uint32_t *drow = v.px + (long)py * v.pitch;
            for (int px = x0; px < x1; px++, s += ds_dx, t += dt_dx) {
                if (s < 0.0 || s >= 1.0 || t < 0.0 || t >= 1.0) continue;
                double fx = floor(sx0 + s * sdw), fy = floor(sy0 + t * sdh);
                if (!(fx >= (double)sc0 && fx < (double)sc1 && fy >= (double)sr0 && fy < (double)sr1)) continue;
                int ux = (int)fx, uy = (int)fy;
                if (m) {
                    double fux = (double)mx + floor(s * (double)w);
                    double fuy = (double)my + floor(t * (double)h);
                    if (fux >= 0.0 && fuy >= 0.0 && fux < (double)m->w && fuy < (double)m->h) {
                        long long mux = (long long)fux, muy = (long long)fuy;
                        uint8_t mb = 0;
                        if (__builtin_expect(m->kmt, 0)) {
                            if (!tt_peek_u8(m->top + (long)muy * m->pitch + (mux >> 3), &mb)) continue;
                        } else {
                            mb = m->top[(long)muy * m->pitch + (mux >> 3)];
                        }
                        if (!((mb >> (7 - (int)(mux & 7))) & 1)) continue;
                    }
                }
                uint32_t pix = need_snap
                    ? src_snap[(size_t)(uy - sr0) * (size_t)sw_snap + (size_t)(ux - sc0)]
                    : ((const uint32_t *)(si.b->top + (long)uy * si.b->pitch))[ux];
                if (si.mono_ddb) pix = (pix & 0xFFFFFFu) ? si.bk : si.text;
                else if (si.to_mono) pix = ((pix & 0xFFFFFFu) == (si.src_bk & 0xFFFFFFu)) ? 0xFFFFFFu : 0u;
                drow[px] = pix;
            }
        }
    }
    pixman_region32_fini(&clip);
    gdi_end(dc, &area);
    present.arm(gdi_get_dc_locked(hd));
    return TRUE;
}
typedef struct { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; } BLENDFUNCTION_;
/* normalised device-space source rectangle (handles Y-up mapping modes, scaling, and LAYOUT_RTL) */
static inline void src_rect_to_dev(const gdi_dc *sdc, int ox, int oy, int sx, int sy, int sw, int sh,
                                   double *rx, double *ry, double *rw, double *rh)
{
    double ax0, ay0, ax1, ay1;
    gdi_lp_to_dp(sdc, sx, sy, &ax0, &ay0);
    gdi_lp_to_dp(sdc, (double)sx + sw, (double)sy + sh, &ax1, &ay1);
    if (sdc->s.layout & 1 /* LAYOUT_RTL */) { ax0 += 1.0; ax1 += 1.0; }
    *rx = std::min(ax0, ax1) + ox;
    *ry = std::min(ay0, ay1) + oy;
    *rw = fabs(ax1 - ax0);
    *rh = fabs(ay1 - ay0);
}
/* Exact rounded / 255: matches (v + 127) / 255 bit-for-bit for all v in [0, 65025] */
static inline __attribute__((always_inline)) uint32_t div255_round(uint32_t v)
{
    uint32_t t = v + 128u;
    return (t + (t >> 8)) >> 8;
}
static inline __attribute__((always_inline)) uint32_t swar_div255_pair(uint32_t pair)
{
    pair += 0x00800080u;
    return ((pair + ((pair >> 8) & 0x00FF00FFu)) >> 8) & 0x00FF00FFu;
}
static BOOL alphablend_core(gdi_dc *dc, gdi_dc *sdc, HDC hs, int x, int y, int w, int h, int sx, int sy, int sw, int sh, BLENDFUNCTION_ bf)
{
    src_info si;
    if (sdc->mf || !source_of(dc, sdc, &si) || w < 0 || h < 0 || sw < 0 || sh < 0 ||
        bf.BlendOp != 0 /* AC_SRC_OVER */ || (bf.AlphaFormat & ~1u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* AC_SRC_ALPHA needs a 0xAARRGGBB format; an odd D3DKMT pitch (not argb()) still has one */
    if ((bf.AlphaFormat & 1) && (si.b->bpp != 32 || (si.b->bitfields && !std_bgra_masks(si.b->masks)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    double ax, ay, dsw, dsh;
    src_rect_to_dev(sdc, si.ox, si.oy, sx, sy, sw, sh, &ax, &ay, &dsw, &dsh);
    if (ax < 0 || ay < 0 || ax + dsw > si.b->w || ay + dsh > si.b->h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (dc->mf) {
        DWORD bfd = (DWORD)bf.BlendOp | ((DWORD)bf.BlendFlags << 8) | ((DWORD)bf.SourceConstantAlpha << 16) | ((DWORD)bf.AlphaFormat << 24);
        if (!tt_mf_alphablend(dc, x, y, w, h, hs, sx, sy, sw, sh, bfd, (int)lround(dsw), (int)lround(dsh))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    RECT lr = blit_rect(x, y, w, h), d = gdi_rect_to_dev(dc, &lr);
    long long dwl = (long long)d.right - d.left, dhl = (long long)d.bottom - d.top;
    long long oxl = (long long)d.left + dc->origin.x, oyl = (long long)d.top + dc->origin.y;
    if (dc->surface == si.b && dwl > 0 && dhl > 0 && dsw > 0 && dsh > 0 &&
        (double)oxl < ax + dsw && ax < (double)oxl + dwl && (double)oyl < ay + dsh && ay < (double)oyl + dhl) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dwl <= 0 || dhl <= 0) return TRUE;
    pixman_region32_t clip; RECT area;
    if (!blit_area(dc, oxl, oyl, dwl, dhl, &clip, &area)) return TRUE;
    gdi_view v;
    if (!gdi_begin(dc, &v, &area)) { pixman_region32_fini(&clip); return TRUE; }
    gdi_bitmap *db = dc->surface;
    HDC dst_h = dc->handle;
    bool dst_argb = db->argb();
    RECT vrect = { std::max<LONG>(area.left, 0), std::max<LONG>(area.top, 0), std::min<LONG>(area.right, db->w), std::min<LONG>(area.bottom, db->h) };
    bool can_unlock = (tt_gdi_lock_depth() == 1) && dc->kind == 0 && mem_bitmap_pinnable(db) && mem_bitmap_pinnable(si.b);
    double fsx = ax, fsy = ay, fsw = dsw, fsh = dsh;
    int sxi = (int)lround(fsx), syi = (int)lround(fsy);
    bool direct = si.b->argb() && !si.mono_ddb && si.b != db &&
                  fabs(fsw - (double)dwl) <= 1e-6 && fabs(fsh - (double)dhl) <= 1e-6 &&
                  fabs(fsx - sxi) <= 1e-6 && fabs(fsy - syi) <= 1e-6 &&
                  sxi >= 0 && syi >= 0 && sxi + dwl <= si.b->w && syi + dhl <= si.b->h;
    int aw = area.right - area.left;
    uint32_t ca = bf.SourceConstantAlpha;
    bool per_pixel = bf.AlphaFormat & 1;   /* AC_SRC_ALPHA: premultiplied source */
    int n; pixman_box32_t *b = pixman_region32_rectangles(&clip, &n);
    gdi_bitmap sb_snap;
    src_info si_local = si;
    if (can_unlock) { snapshot_bitmap(si.b, &sb_snap); si_local.b = &sb_snap; }
    blit_pin pin;
    if (can_unlock) pin.pin(db, si.b, nullptr);
    {
        gdi_unlock_scope unlock(can_unlock);
        if (ca != 0) {
            bool have = direct || fetch_scaled(si_local, fsx, fsy, fsw, fsh, dwl, dhl, area.left - oxl, area.top - oyl, area.right - oxl, area.bottom - oyl, blit_surf, true);
            for (int i = 0; have && i < n; i++) {
                int x0 = std::max<int>(area.left, b[i].x1), y0 = std::max<int>(area.top, b[i].y1), x1 = std::min<int>(area.right, b[i].x2), y1 = std::min<int>(area.bottom, b[i].y2);
                if (x0 >= x1) continue;
                int cnt = x1 - x0;
                for (int yy = y0; yy < y1; yy++) {
                    uint32_t *row = v.px + (long)yy * v.pitch + x0;
                    const uint32_t *sr = direct
                        ? (const uint32_t *)(si_local.b->top + (long)(syi + (yy - oyl)) * si_local.b->pitch) + (sxi + (x0 - oxl))
                        : blit_surf.data() + (size_t)(yy - area.top) * aw + (x0 - area.left);
                    if (!per_pixel) {
                        if (ca == 255u) {
                            memcpy(row, sr, (size_t)cnt * 4u);
                        } else {
                            const uint32_t ica = 255u - ca;
                            for (int k = 0; k < cnt; k++) {
                                uint32_t S = sr[k], D = row[k];
                                uint32_t rb = (S & 0x00FF00FFu) * ca + (D & 0x00FF00FFu) * ica + 0x00800080u;
                                rb = ((rb + ((rb >> 8) & 0x00FF00FFu)) >> 8) & 0x00FF00FFu;
                                uint32_t ag = ((S >> 8) & 0x00FF00FFu) * ca + ((D >> 8) & 0x00FF00FFu) * ica + 0x00800080u;
                                ag = (ag + ((ag >> 8) & 0x00FF00FFu)) & 0xFF00FF00u;
                                row[k] = rb | ag;
                            }
                        }
                    } else if (ca == 255u) {
                        /* AC_SRC_ALPHA with ca == 255: premultiplied source */
                        for (int k = 0; k < cnt; k++) {
                            uint32_t S = sr[k];
                            if (!S) continue;
                            uint32_t sa = S >> 24;
                            if (sa == 255u) { row[k] = S; continue; }
                            uint32_t inv = 255u - sa, D = row[k];
                            uint32_t drb = swar_div255_pair((D & 0x00FF00FFu) * inv);
                            uint32_t dag = swar_div255_pair(((D >> 8) & 0x00FF00FFu) * inv);
                            uint32_t b0 = (S & 0xFFu) + (drb & 0xFFu);
                            uint32_t g0 = ((S >> 8) & 0xFFu) + (dag & 0xFFu);
                            uint32_t r0 = ((S >> 16) & 0xFFu) + (drb >> 16);
                            uint32_t a0 = sa + (dag >> 16);
                            row[k] = (b0 > 255u ? 255u : b0) | ((g0 > 255u ? 255u : g0) << 8) |
                                     ((r0 > 255u ? 255u : r0) << 16) | ((a0 > 255u ? 255u : a0) << 24);
                        }
                    } else {
                        for (int k = 0; k < cnt; k++) {
                            uint32_t S = sr[k];
                            if (!S) continue;
                            uint32_t sa = div255_round((S >> 24) * ca);
                            uint32_t inv = 255u - sa, D = row[k];
                            uint32_t srb = swar_div255_pair((S & 0x00FF00FFu) * ca);
                            uint32_t sag = swar_div255_pair(((S >> 8) & 0x00FF00FFu) * ca);
                            uint32_t drb = swar_div255_pair((D & 0x00FF00FFu) * inv);
                            uint32_t dag = swar_div255_pair(((D >> 8) & 0x00FF00FFu) * inv);
                            uint32_t b0 = (srb & 0xFFu) + (drb & 0xFFu);
                            uint32_t g0 = (sag & 0xFFu) + (dag & 0xFFu);
                            uint32_t r0 = (srb >> 16) + (drb >> 16);
                            uint32_t a0 = (sag >> 16) + (dag >> 16);
                            row[k] = (b0 > 255u ? 255u : b0) | ((g0 > 255u ? 255u : g0) << 8) |
                                     ((r0 > 255u ? 255u : r0) << 16) | ((a0 > 255u ? 255u : a0) << 24);
                        }
                    }
                }
            }
            if (!direct) tls_trim(blit_surf);
        }
    }
    pixman_region32_fini(&clip);
    if (can_unlock) blit_finish_unlocked(dst_h, db, dst_argb, v, vrect, area, false);
    else gdi_end(dc, &area);
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL alphablend_slow(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, int sw, int sh, BLENDFUNCTION_ bf)
{
    {
        memdc_shared_pair mp(hd, hs);
        if (mp.dc && mp.sdc) return alphablend_core(mp.dc, mp.sdc, hs, x, y, w, h, sx, sy, sw, sh, bf);
    }
    gdi_held_present present(hd);
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hd), *sdc = gdi_get_dc(hs);
    if (!dc) {
        if (w != 0 && h != 0 && sw != 0 && sh != 0) tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!sdc) return FALSE;
    BOOL r = alphablend_core(dc, sdc, hs, x, y, w, h, sx, sy, sw, sh, bf);
    if (r) present.arm(gdi_get_dc_locked(hd));
    return r;
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
BOOL tt_GdiAlphaBlend(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, int sw, int sh, BLENDFUNCTION_ bf)
{
    if (__builtin_expect(bf.BlendOp == 0 && bf.BlendFlags == 0 && (bf.AlphaFormat == 0 || bf.AlphaFormat == 1) &&
                         w > 0 && h > 0 && w == sw && h == sh && sx >= 0 && sy >= 0, 1)) {
        memdc_shared_pair mp(hd, hs);
        if (mp.dc && mp.sdc && mp.dc != mp.sdc &&
            is_fast_32bpp_memdc(mp.dc) && is_fast_32bpp_memdc(mp.sdc) && mp.dc->surface != mp.sdc->surface) {
            gdi_bitmap *db = mp.dc->surface, *sb = mp.sdc->surface;
            if ((int64_t)sx + sw <= sb->w && (int64_t)sy + sh <= sb->h) {
                uint32_t ca = bf.SourceConstantAlpha;
                if (ca == 0) return TRUE;
                int64_t a0 = x > 0 ? x : 0, b0 = y > 0 ? y : 0;
                int64_t a1 = (int64_t)x + w < db->w ? (int64_t)x + w : db->w;
                int64_t b1 = (int64_t)y + h < db->h ? (int64_t)y + h : db->h;
                if (a0 >= a1 || b0 >= b1) return TRUE;
                int64_t cnt = a1 - a0;
                bool per_pixel = bf.AlphaFormat != 0;
                for (int64_t yy = b0; yy < b1; yy++) {
                    uint32_t *row = (uint32_t *)(db->top + yy * (int64_t)db->pitch) + a0;
                    const uint32_t *sr = (const uint32_t *)(sb->top + ((int64_t)sy + (yy - y)) * (int64_t)sb->pitch) + ((int64_t)sx + (a0 - x));
                    if (!per_pixel) {
                        if (ca == 255u) {
                            blt_copy_0xmm(row, sr, (size_t)cnt * 4u);
                        } else {
                            const uint32_t ica = 255u - ca;
                            for (int64_t k = 0; k < cnt; k++) {
                                uint32_t S = sr[k], D = row[k];
                                uint32_t rb = (S & 0x00FF00FFu) * ca + (D & 0x00FF00FFu) * ica + 0x00800080u;
                                rb = ((rb + ((rb >> 8) & 0x00FF00FFu)) >> 8) & 0x00FF00FFu;
                                uint32_t ag = ((S >> 8) & 0x00FF00FFu) * ca + ((D >> 8) & 0x00FF00FFu) * ica + 0x00800080u;
                                ag = (ag + ((ag >> 8) & 0x00FF00FFu)) & 0xFF00FF00u;
                                row[k] = rb | ag;
                            }
                        }
                    } else if (ca == 255u) {
                        for (int64_t k = 0; k < cnt; k++) {
                            uint32_t S = sr[k];
                            if (!S) continue;
                            uint32_t sa = S >> 24;
                            if (sa == 255u) { row[k] = S; continue; }
                            uint32_t inv = 255u - sa, D = row[k];
                            uint32_t drb = swar_div255_pair((D & 0x00FF00FFu) * inv);
                            uint32_t dag = swar_div255_pair(((D >> 8) & 0x00FF00FFu) * inv);
                            uint32_t b0c = (S & 0xFFu) + (drb & 0xFFu);
                            uint32_t g0c = ((S >> 8) & 0xFFu) + (dag & 0xFFu);
                            uint32_t r0c = ((S >> 16) & 0xFFu) + (drb >> 16);
                            uint32_t a0c = sa + (dag >> 16);
                            row[k] = (b0c > 255u ? 255u : b0c) | ((g0c > 255u ? 255u : g0c) << 8) |
                                     ((r0c > 255u ? 255u : r0c) << 16) | ((a0c > 255u ? 255u : a0c) << 24);
                        }
                    } else {
                        for (int64_t k = 0; k < cnt; k++) {
                            uint32_t S = sr[k];
                            if (!S) continue;
                            uint32_t sa = div255_round((S >> 24) * ca);
                            uint32_t inv = 255u - sa, D = row[k];
                            uint32_t srb = swar_div255_pair((S & 0x00FF00FFu) * ca);
                            uint32_t sag = swar_div255_pair(((S >> 8) & 0x00FF00FFu) * ca);
                            uint32_t drb = swar_div255_pair((D & 0x00FF00FFu) * inv);
                            uint32_t dag = swar_div255_pair(((D >> 8) & 0x00FF00FFu) * inv);
                            uint32_t b0c = (srb & 0xFFu) + (drb & 0xFFu);
                            uint32_t g0c = (sag & 0xFFu) + (dag & 0xFFu);
                            uint32_t r0c = (srb >> 16) + (drb >> 16);
                            uint32_t a0c = (sag >> 16) + (dag >> 16);
                            row[k] = (b0c > 255u ? 255u : b0c) | ((g0c > 255u ? 255u : g0c) << 8) |
                                     ((r0c > 255u ? 255u : r0c) << 16) | ((a0c > 255u ? 255u : a0c) << 24);
                        }
                    }
                }
                return TRUE;
            }
        }
    }
    return alphablend_slow(hd, x, y, w, h, hs, sx, sy, sw, sh, bf);
}
static BOOL transparentblt_core(gdi_dc *dc, gdi_dc *sdc, HDC hs, int x, int y, int w, int h, int sx, int sy, int sw, int sh, UINT key)
{
    src_info si;
    if (dc->mf && dc->type == G_ENHMETADC) {
        if (sdc->mf || w <= 0 || h <= 0 || sw <= 0 || sh <= 0) return FALSE;
        tt_mf_transparentblt(dc, x, y, w, h, hs, sx, sy, sw, sh, key);
        return TRUE;
    }
    if (!source_of(dc, sdc, &si) || w <= 0 || h <= 0 || sw <= 0 || sh <= 0) return FALSE;
    double fsx, fsy, fsw, fsh;
    src_rect_to_dev(sdc, si.ox, si.oy, sx, sy, sw, sh, &fsx, &fsy, &fsw, &fsh);
    RECT lr = blit_rect(x, y, w, h), d = gdi_rect_to_dev(dc, &lr);
    long long dwl = (long long)d.right - d.left, dhl = (long long)d.bottom - d.top;
    if (dwl <= 0 || dhl <= 0) return TRUE;
    long long oxl = (long long)d.left + dc->origin.x, oyl = (long long)d.top + dc->origin.y;
    pixman_region32_t clip; RECT area;
    if (!blit_area(dc, oxl, oyl, dwl, dhl, &clip, &area)) return TRUE;
    gdi_view v;
    if (!gdi_begin(dc, &v, &area)) { pixman_region32_fini(&clip); return TRUE; }
    gdi_bitmap *db = dc->surface;
    HDC dst_h = dc->handle;
    bool dst_argb = db->argb();
    RECT vrect = { std::max<LONG>(area.left, 0), std::max<LONG>(area.top, 0), std::min<LONG>(area.right, db->w), std::min<LONG>(area.bottom, db->h) };
    bool can_unlock = (tt_gdi_lock_depth() == 1) && dc->kind == 0 && mem_bitmap_pinnable(db) && mem_bitmap_pinnable(si.b);
    int sxi = (int)lround(fsx), syi = (int)lround(fsy);
    bool direct = si.b->argb() && !si.mono_ddb && si.b != db &&
                  fabs(fsw - (double)dwl) <= 1e-6 && fabs(fsh - (double)dhl) <= 1e-6 &&
                  fabs(fsx - sxi) <= 1e-6 && fabs(fsy - syi) <= 1e-6 &&
                  sxi >= 0 && syi >= 0 && sxi + dwl <= si.b->w && syi + dhl <= si.b->h;
    uint32_t k = gdi_pixel(key);
    int aw = area.right - area.left;
    int n; pixman_box32_t *b = pixman_region32_rectangles(&clip, &n);
    gdi_bitmap sb_snap;
    src_info si_local = si;
    if (can_unlock) { snapshot_bitmap(si.b, &sb_snap); si_local.b = &sb_snap; }
    blit_pin pin;
    if (can_unlock) pin.pin(db, si.b, nullptr);
    {
        gdi_unlock_scope unlock(can_unlock);
        bool have = direct || fetch_scaled(si_local, fsx, fsy, fsw, fsh, dwl, dhl, area.left - oxl, area.top - oyl, area.right - oxl, area.bottom - oyl, blit_surf, false);
        for (int i = 0; have && i < n; i++) {
            int x0 = std::max<int>(area.left, b[i].x1), y0 = std::max<int>(area.top, b[i].y1), x1 = std::min<int>(area.right, b[i].x2), y1 = std::min<int>(area.bottom, b[i].y2);
            if (x0 >= x1) continue;
            int cnt = x1 - x0;
            for (int yy = y0; yy < y1; yy++) {
                uint32_t *drow = v.px + (long)yy * v.pitch + x0;
                const uint32_t *sr = direct
                    ? (const uint32_t *)(si_local.b->top + (long)(syi + (yy - oyl)) * si_local.b->pitch) + (sxi + (x0 - oxl))
                    : blit_surf.data() + (size_t)(yy - area.top) * aw + (x0 - area.left);
                for (int idx = 0; idx < cnt; idx++) {
                    uint32_t S = sr[idx] & 0xFFFFFFu;
                    if (S != k) drow[idx] = S;
                }
            }
        }
        if (!direct) tls_trim(blit_surf);
    }
    pixman_region32_fini(&clip);
    if (can_unlock) blit_finish_unlocked(dst_h, db, dst_argb, v, vrect, area, false);
    else gdi_end(dc, &area);
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL transparentblt_slow(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, int sw, int sh, UINT key)
{
    {
        memdc_shared_pair mp(hd, hs);
        if (mp.dc && mp.sdc) return transparentblt_core(mp.dc, mp.sdc, hs, x, y, w, h, sx, sy, sw, sh, key);
    }
    gdi_held_present present(hd);
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hd), *sdc = gdi_get_dc(hs);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!sdc) return FALSE;
    BOOL r = transparentblt_core(dc, sdc, hs, x, y, w, h, sx, sy, sw, sh, key);
    if (r) present.arm(gdi_get_dc_locked(hd));
    return r;
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
BOOL tt_GdiTransparentBlt(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, int sw, int sh, UINT key)
{
    if (__builtin_expect(w > 0 && h > 0 && w == sw && h == sh && sx >= 0 && sy >= 0, 1)) {
        memdc_shared_pair mp(hd, hs);
        if (mp.dc && mp.sdc && mp.dc != mp.sdc &&
            is_fast_32bpp_memdc(mp.dc) && is_fast_32bpp_memdc(mp.sdc) && mp.dc->surface != mp.sdc->surface) {
            gdi_bitmap *db = mp.dc->surface, *sb = mp.sdc->surface;
            if ((int64_t)sx + sw <= sb->w && (int64_t)sy + sh <= sb->h) {
                int64_t a0 = x > 0 ? x : 0, b0 = y > 0 ? y : 0;
                int64_t a1 = (int64_t)x + w < db->w ? (int64_t)x + w : db->w;
                int64_t b1 = (int64_t)y + h < db->h ? (int64_t)y + h : db->h;
                if (a0 >= a1 || b0 >= b1) return TRUE;
                int64_t cnt = a1 - a0;
                uint32_t k = (key >> 24) == 0x01u ? 0u : fast_rgb_px(key);
                for (int64_t yy = b0; yy < b1; yy++) {
                    uint32_t *drow = (uint32_t *)(db->top + yy * (int64_t)db->pitch) + a0;
                    const uint32_t *sr = (const uint32_t *)(sb->top + ((int64_t)sy + (yy - y)) * (int64_t)sb->pitch) + ((int64_t)sx + (a0 - x));
                    for (int64_t idx = 0; idx < cnt; idx++) {
                        uint32_t S = sr[idx] & 0xFFFFFFu;
                        if (S != k) drow[idx] = S;
                    }
                }
                return TRUE;
            }
        }
    }
    return transparentblt_slow(hd, x, y, w, h, hs, sx, sy, sw, sh, key);
}

/* ---- GradientFill: Windows' interpolation (16-bit colours, truncated), rectangles and triangles in device space */
typedef struct { LONG x, y; uint16_t Red, Green, Blue, Alpha; } TRIVERTEX_;
static inline uint32_t grad_lin(const TRIVERTEX_ *v, long long pos, long long len)
{
    uint32_t r = (uint32_t)((v[0].Red * (len - pos) + v[1].Red * pos) / len / 256), g = (uint32_t)((v[0].Green * (len - pos) + v[1].Green * pos) / len / 256);
    uint32_t b = (uint32_t)((v[0].Blue * (len - pos) + v[1].Blue * pos) / len / 256), a = (uint32_t)((v[0].Alpha * (len - pos) + v[1].Alpha * pos) / len / 256);
    return a << 24 | r << 16 | g << 8 | b;
}
/* the x of an edge at row y (integers, right to left for Windows' rounding); long double when the
 * products would overflow 64 bits (device coordinates near 2^31) */
static inline long long grad_edge(long long y, long long x1, long long y1, long long x2, long long y2, bool big)
{
    if (big) {
        long double x = x2 > x1 ? x2 + (long double)(y - y2) * (x2 - x1) / (y2 - y1) : x1 + (long double)(y - y1) * (x2 - x1) / (y2 - y1);
        return (long long)std::max<long double>(-(long double)(1LL << 40), std::min<long double>((long double)(1LL << 40), x < 0 ? -floorl(-x) : floorl(x)));
    }
    if (x2 > x1) return x2 + (y - y2) * (x2 - x1) / (y2 - y1);
    return x1 + (y - y1) * (x2 - x1) / (y2 - y1);
}
static inline uint32_t grad_pack(long long r, long long g, long long b, long long a) { return (uint32_t)(a & 0xFF) << 24 | (uint32_t)(r & 0xFF) << 16 | (uint32_t)(g & 0xFF) << 8 | (uint32_t)(b & 0xFF); }
/* GdiGradientFill (msimg32 GradientFill): Wine's gdi32 tests, which pass on Windows, pin the API:
 * an invalid DC, no vertices, no meshes (ngrad 0) or an unknown mode fail with
 * ERROR_INVALID_PARAMETER; a vertex index past the array fails without an error code; enhanced
 * metafiles record EMR_GRADIENTFILL; old-style metafile DCs are not DCs to it (Wine's get_dc_attr):
 * FALSE with ERROR_INVALID_PARAMETER. A mesh with an empty box draws nothing and succeeds, a flat
 * triangle that has a box to cover fails. Colours are 16-bit, interpolated in integers and
 * truncated, as Windows' DIB engine (bit for bit with Wine's dibdrv). */
static WINAPI BOOL tt_GdiGradientFill(HDC h, TRIVERTEX_ *vert, ULONG nvert, void *grad, ULONG ngrad, ULONG mode)
{
    if (!h || !vert || !nvert || !grad || !ngrad || mode > 2 || ngrad > 0x10000000u ||
        (size_t)nvert > SIZE_MAX / sizeof(TRIVERTEX_)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG per = mode == 2 ? 3 : 2, nidx = ngrad * per;   /* ngrad <= 2^28: no overflow */
    /* both arrays are read once off gdi_lock: a racing program thread must not turn a checked index into one past the vertices */
    tt::guest_array<ULONG, 64> idx_copy(nidx);
    if (!idx_copy.p) { tt_set_last_error(tt_mem_readable(grad, (size_t)nidx * sizeof(ULONG)) ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    if (!idx_copy.read(grad, nidx)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const ULONG *idx = idx_copy.p;
    bool bad_idx = false;
    for (ULONG i = 0; i < nidx; i++) if (idx[i] >= nvert) { bad_idx = true; break; }
    tt::guest_array<TRIVERTEX_, 64> vert_copy(bad_idx ? 0 : nvert);
    if (!bad_idx) {
        if (!vert_copy.p) { tt_set_last_error(tt_mem_readable(vert, (size_t)nvert * sizeof(TRIVERTEX_)) ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
        if (!vert_copy.read(vert, nvert)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    vert = vert_copy.p;
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (bad_idx) return FALSE;
    if (dc->mf) {
        if (!tt_mf_gradient(dc, vert, nvert, idx, ngrad, mode)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    if (!dc->surface || dc_no_draw(dc)) return TRUE;
    pixman_region32_t clip; gdi_clip_region(dc, &clip);
    pixman_box32_t *e = pixman_region32_extents(&clip);
    RECT area = { e->x1, e->y1, e->x2, e->y2 };
    gdi_view v;
    if (area.left >= area.right || !gdi_begin(dc, &v, &area)) { pixman_region32_fini(&clip); return TRUE; }
    int n; pixman_box32_t *bx = pixman_region32_rectangles(&clip, &n);
    int ox = dc->origin.x, oy = dc->origin.y;
    /* snapshot affine LP->DP transform (exact match to gdi_lp_to_dp) so rasterization can run off gdi_lock */
    const gdi_xform world = dc->s.world;
    double msx0 = dc->s.wnd_ext.cx ? (double)dc->s.vp_ext.cx / dc->s.wnd_ext.cx : 1.0;
    double msy0 = dc->s.wnd_ext.cy ? (double)dc->s.vp_ext.cy / dc->s.wnd_ext.cy : 1.0;
    double msx = (dc->s.layout & 1) ? -msx0 : msx0;
    double msy = msy0;
    double mtx = (dc->s.layout & 1)
        ? (double)((dc->vis.right - dc->vis.left) - 1) - dc->s.vp_org.x - dc->s.wnd_org.x * msx
        : dc->s.vp_org.x - dc->s.wnd_org.x * msx0;
    double mty = dc->s.vp_org.y - dc->s.wnd_org.y * msy0;
    gdi_bitmap *db = dc->surface;
    HDC dst_h = dc->handle;
    bool dst_argb = db->argb();
    RECT vrect = { std::max<LONG>(area.left, 0), std::max<LONG>(area.top, 0), std::min<LONG>(area.right, db->w), std::min<LONG>(area.bottom, db->h) };
    bool can_unlock = (tt_gdi_lock_depth() == 1) && dc->kind == 0 && mem_bitmap_pinnable(db);
    BOOL ret = TRUE;
    RECT touched = { INT_MAX, INT_MAX, INT_MIN, INT_MIN };
    auto touch = [&](long long x0, long long y0, long long x1, long long y1) {
        touched = { std::min<LONG>(touched.left, (LONG)x0), std::min<LONG>(touched.top, (LONG)y0), std::max<LONG>(touched.right, (LONG)x1), std::max<LONG>(touched.bottom, (LONG)y1) };
    };
    /* device coordinates, kept within +-2^40 (llround of a huge double is undefined; lround was 32-bit on i386) */
    auto dev = [&](ULONG i, long long *x, long long *y) {
        double wx = vert[i].x * world.m11 + vert[i].y * world.m21 + world.dx;
        double wy = vert[i].x * world.m12 + vert[i].y * world.m22 + world.dy;
        double dx = wx * msx + mtx, dy = wy * msy + mty;
        const double lim = (double)(1LL << 40);
        dx = dx > lim ? lim : dx < -lim ? -lim : dx; dy = dy > lim ? lim : dy < -lim ? -lim : dy;
        *x = llround(dx) + ox; *y = llround(dy) + oy;
    };
    blit_pin pin;
    if (can_unlock) pin.pin(db, nullptr, nullptr);
    {
        gdi_unlock_scope unlock(can_unlock);
        std::vector<uint32_t> line;
        for (ULONG gi = 0; gi < ngrad; gi++) {
            const ULONG *t = idx + gi * per;
            TRIVERTEX_ tv[3]; long long X[3], Y[3];
            if (mode < 2) {
                ULONG a = t[0], b = t[1];
                dev(a, &X[0], &Y[0]); dev(b, &X[1], &Y[1]);
                bool horiz = mode == 0;
                if (horiz ? X[1] < X[0] : Y[1] < Y[0]) { std::swap(a, b); std::swap(X[0], X[1]); std::swap(Y[0], Y[1]); }   /* the colours follow */
                tv[0] = vert[a]; tv[1] = vert[b];
                long long l = horiz ? X[0] : std::min(X[0], X[1]), r = horiz ? X[1] : std::max(X[0], X[1]);
                long long tp = horiz ? std::min(Y[0], Y[1]) : Y[0], bt = horiz ? std::max(Y[0], Y[1]) : Y[1];
                for (int i = 0; i < n; i++) {
                    long long x0 = std::max<long long>(l, bx[i].x1), x1 = std::min<long long>(r, bx[i].x2), y0 = std::max<long long>(tp, bx[i].y1), y1 = std::min<long long>(bt, bx[i].y2);
                    if (x0 >= x1 || y0 >= y1) continue;
                    if (horiz) {   /* one row of colours, copied to every row (four divisions per pixel per row before) */
                        line.resize((size_t)(x1 - x0));
                        for (long long x = x0; x < x1; x++) line[(size_t)(x - x0)] = grad_lin(tv, x - X[0], X[1] - X[0]);
                        for (long long y = y0; y < y1; y++) memcpy(v.px + (long)y * v.pitch + x0, line.data(), (size_t)(x1 - x0) * 4);
                    } else
                        for (long long y = y0; y < y1; y++) { uint32_t c = grad_lin(tv, y - Y[0], Y[1] - Y[0]); uint32_t *row = v.px + (long)y * v.pitch; for (long long x = x0; x < x1; x++) row[x] = c; }
                    touch(x0, y0, x1, y1);
                }
                continue;
            }
            /* a triangle: vertices sorted by y, spans between the edges, barycentric colours */
            ULONG o[3] = { t[0], t[1], t[2] };
            for (int k = 0; k < 3; k++) dev(o[k], &X[k], &Y[k]);
            for (int a = 0; a < 2; a++) for (int b = 0; b < 2 - a; b++) if (Y[b] > Y[b + 1]) { std::swap(Y[b], Y[b + 1]); std::swap(X[b], X[b + 1]); std::swap(o[b], o[b + 1]); }
            for (int k = 0; k < 3; k++) tv[k] = vert[o[k]];
            /* an empty or invisible bounding box draws nothing and succeeds; a flat triangle with an area to cover fails */
            long long bl = std::min({ X[0], X[1], X[2] }), br = std::max({ X[0], X[1], X[2] });
            if (bl >= br || Y[0] >= Y[2] || br <= area.left || bl >= area.right || Y[2] <= area.top || Y[0] >= area.bottom) continue;
            /* 64-bit integers while every product stays below 2^63: sides up to 2^22 give barycentric
             * terms up to 2^45, times 16-bit colours 2^61. Larger triangles use long double (they
             * overflowed into garbage colours). */
            bool big = br - bl > (1 << 22) || Y[2] - Y[0] > (1 << 22);
            long long det = 0; long double detf = 0;
            if (!big) det = (Y[2] - Y[1]) * (X[2] - X[0]) - (X[2] - X[1]) * (Y[2] - Y[0]);
            else detf = (long double)(Y[2] - Y[1]) * (X[2] - X[0]) - (long double)(X[2] - X[1]) * (Y[2] - Y[0]);
            if (big ? detf == 0 : !det) { ret = FALSE; continue; }
            {
                long long tx0 = std::max<long long>(bl, area.left), ty0 = std::max<long long>(Y[0], area.top);
                long long tx1 = std::min<long long>(br, area.right), ty1 = std::min<long long>(Y[2], area.bottom);
                if (tx0 < tx1 && ty0 < ty1) touch(tx0, ty0, tx1, ty1);
            }
            for (int i = 0; i < n; i++) {
                long long y0 = std::max<long long>(Y[0], bx[i].y1), y1 = std::min<long long>(Y[2], bx[i].y2);
                for (long long y = y0; y < y1; y++) {
                    long long xa = y < Y[1] ? grad_edge(y, X[0], Y[0], X[1], Y[1], big) : grad_edge(y, X[1], Y[1], X[2], Y[2], big);
                    long long xb = grad_edge(y, X[0], Y[0], X[2], Y[2], big);
                    long long x0 = std::max<long long>(bx[i].x1, std::min(xa, xb)), x1 = std::min<long long>(bx[i].x2, std::max(xa, xb));
                    if (x0 >= x1) continue;
                    uint32_t *row = v.px + (long)y * v.pitch;
                    if (!big) {   /* the barycentric terms at x0, then stepped per pixel */
                        long long l1 = (Y[1] - Y[2]) * (x0 - X[2]) - (X[1] - X[2]) * (y - Y[2]), l2 = (Y[2] - Y[0]) * (x0 - X[2]) - (X[2] - X[0]) * (y - Y[2]);
                        long long d1 = Y[1] - Y[2], d2 = Y[2] - Y[0];
                        for (long long x = x0; x < x1; x++, l1 += d1, l2 += d2) {
                            long long l3 = det - l1 - l2;
                            row[x] = grad_pack((tv[0].Red * l1 + tv[1].Red * l2 + tv[2].Red * l3) / det / 256, (tv[0].Green * l1 + tv[1].Green * l2 + tv[2].Green * l3) / det / 256,
                                               (tv[0].Blue * l1 + tv[1].Blue * l2 + tv[2].Blue * l3) / det / 256, (tv[0].Alpha * l1 + tv[1].Alpha * l2 + tv[2].Alpha * l3) / det / 256);
                        }
                    } else
                        for (long long x = x0; x < x1; x++) {
                            long double l1 = (long double)(Y[1] - Y[2]) * (x - X[2]) - (long double)(X[1] - X[2]) * (y - Y[2]);
                            long double l2 = (long double)(Y[2] - Y[0]) * (x - X[2]) - (long double)(X[2] - X[0]) * (y - Y[2]), l3 = detf - l1 - l2;
                            auto c = [&](uint16_t c0, uint16_t c1, uint16_t c2) { long double q = (c0 * l1 + c1 * l2 + c2 * l3) / detf / 256; return (long long)std::max<long double>(0, std::min<long double>(255, q)); };
                            row[x] = grad_pack(c(tv[0].Red, tv[1].Red, tv[2].Red), c(tv[0].Green, tv[1].Green, tv[2].Green), c(tv[0].Blue, tv[1].Blue, tv[2].Blue), c(tv[0].Alpha, tv[1].Alpha, tv[2].Alpha));
                        }
                    touch(x0, y, x1, y + 1);
                }
            }
        }
    }
    pixman_region32_fini(&clip);
    if (touched.left < touched.right) {
        if (can_unlock) {
            RECT tr = { std::max(touched.left, vrect.left), std::max(touched.top, vrect.top), std::min(touched.right, vrect.right), std::min(touched.bottom, vrect.bottom) };
            blit_finish_unlocked(dst_h, db, dst_argb, v, tr, touched, false);
        } else gdi_end(dc, &touched);
    }
    return ret;
}

TT_EXPORTS("gdi32", gdi32_core_blit, TT_X(FillRgn), TT_X(PaintRgn), TT_X(InvertRgn), TT_X(FrameRgn), TT_X(PatBlt), TT_X(StretchBlt), TT_X(BitBlt),
    TT_X(MaskBlt), TT_X(PlgBlt), TT_X(GdiAlphaBlend), TT_X(GdiTransparentBlt), TT_X(GdiGradientFill))
static int32_t g_msimg32_ddraw_flag = 0;
static HANDLE g_msimg32_hinst = nullptr;
static WINAPI BOOL tt_msimg32_DllInitialize(HANDLE hinst, DWORD reason, void *reserved)
{
    if (reason > 3u) return FALSE;
    if (reason == 1u /* DLL_PROCESS_ATTACH */) {
        __atomic_store_n(&g_msimg32_hinst, hinst, __ATOMIC_RELEASE);
    } else if (reason == 0u /* DLL_PROCESS_DETACH */ && !reserved) {
        __atomic_store_n(&g_msimg32_ddraw_flag, 0, __ATOMIC_RELEASE);
    }
    return TRUE;
}
static WINAPI void tt_vSetDdrawflag(void)
{
    __atomic_store_n(&g_msimg32_ddraw_flag, 1, __ATOMIC_RELEASE);
}

/* msimg32 forwards to gdi32 */
TT_EXPORTS("msimg32", msimg32_blit, { "AlphaBlend", (void *)tt_GdiAlphaBlend }, { "TransparentBlt", (void *)tt_GdiTransparentBlt },
    { "GradientFill", (void *)tt_GdiGradientFill },
    { "DllInitialize", (void *)tt_msimg32_DllInitialize }, TT_X(vSetDdrawflag))
TT_EXPORTS("user32", user32_gdi_blit, TT_X(FillRect), TT_X(FrameRect), TT_X(InvertRect), TT_X(DrawFocusRect))
