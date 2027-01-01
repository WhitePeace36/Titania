/* gdi_region.cpp: the scanline rasteriser, regions, clipping, window surfaces and window DCs (split from gdi.cpp) */
#include "gdi_internal.h"
#include "util/nested_suspend.h"
#define GDIRGN_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#include "util/guest_array.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "xwindow.h"
#include <memory>
#include <new>
#include <unordered_map>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static inline TT_NOSP bool poke_rect(RECT *p, RECT r)
{
    return tt_poke(&p->left, r.left) && tt_poke(&p->top, r.top) && tt_poke(&p->right, r.right) && tt_poke(&p->bottom, r.bottom);
}

/* ------------------------------------------------------------------ the scanline rasteriser */

static void rasterize_poly(const double *x, const double *y, const int *counts, int npolys, bool winding, gdi_span_fn fn, void *ctx, double clip_y0, double clip_y1, bool int_scan)
{
    struct edge { double x0, y0, x1, y1; int dir; };
    std::vector<edge> edges;
    double ymin = 1e300, ymax = -1e300;
    size_t base = 0;
    for (int p = 0; p < npolys; p++) {
        int n = counts[p];
        for (int i = 0; i < n; i++) {
            int j = i + 1 == n ? 0 : i + 1;
            double ax = x[base + (size_t)i], ay = y[base + (size_t)i], bx = x[base + (size_t)j], by = y[base + (size_t)j];
            if (ay == by) continue;
            edge e = ay < by ? edge{ ax, ay, bx, by, 1 } : edge{ bx, by, ax, ay, -1 };
            edges.push_back(e);
            ymin = std::min(ymin, e.y0); ymax = std::max(ymax, e.y1);
        }
        base += (size_t)n;
    }
    if (edges.empty()) return;
    std::vector<std::pair<double, int>> xs;
    ymin = std::max(ymin, std::max(clip_y0, -(double)(1 << 27))); ymax = std::min(ymax, std::min(clip_y1, (double)(1 << 27)));
    /* wholly outside the clip rows (or NaN): nothing to do. A polygon at or below device row 2^31
     * kept ymin there, its first row became INT_MIN and 2^31 rows ran under the GDI lock. */
    if (!(ymin < ymax)) return;
    double yoff = int_scan ? 0.0 : 0.5;
    for (int py = (int)ceil(ymin - yoff); py + yoff < ymax; py++) {
        double cy = py + yoff;
        xs.clear();
        for (const edge &e : edges)
            if (cy >= e.y0 && cy < e.y1) xs.push_back({ e.x0 + (cy - e.y0) * (e.x1 - e.x0) / (e.y1 - e.y0), e.dir });
        std::sort(xs.begin(), xs.end());
        int wind = 0;
        for (size_t i = 0; i + 1 < xs.size(); i++) {
            wind += xs[i].second;
            bool in = winding ? wind != 0 : (i % 2) == 0;
            if (!in) continue;
            double fx0 = std::max(-(double)(1 << 27), std::min((double)(1 << 27), xs[i].first)), fx1 = std::max(-(double)(1 << 27), std::min((double)(1 << 27), xs[i + 1].first));
            int x0 = (int)ceil(fx0 - yoff), x1 = (int)ceil(fx1 - yoff);
            if (x1 > x0) fn(ctx, py, x0, x1);
        }
    }
}
void gdi_rasterize(const double *x, const double *y, const int *counts, int npolys, bool winding, gdi_span_fn fn, void *ctx, double clip_y0, double clip_y1, bool int_scan)
{
    rasterize_poly(x, y, counts, npolys, winding, fn, ctx, clip_y0, clip_y1, int_scan);
}
void gdi_ellipse_spans(double x0, double y0, double x1, double y1, gdi_span_fn fn, void *ctx)
{
    double cx = (x0 + x1) / 2, cy = (y0 + y1) / 2, rx = (x1 - x0) / 2, ry = (y1 - y0) / 2;
    if (rx <= 0 || ry <= 0) return;
    double lim = (double)(1 << 27);   /* Windows' coordinate space */
    for (int py = (int)ceil(std::max(y0, -lim) - 0.5); py + 0.5 < std::min(y1, lim); py++) {
        double t = (py + 0.5 - cy) / ry;
        if (t <= -1 || t >= 1) continue;
        double hw = rx * sqrt(1 - t * t);
        int a = (int)ceil(std::max(cx - hw, -lim) - 0.5), b = (int)ceil(std::min(cx + hw, lim) - 0.5);
        if (b > a) fn(ctx, py, a, b);
    }
}
static void push_span(void *ctx, int y, int x0, int x1) { ((std::vector<pixman_box32_t> *)ctx)->push_back({ x0, y, x1, y + 1 }); }
static bool gdi_region_from_spans_raw(pixman_region32_t *r, const pixman_box32_t *spans, size_t n)
{
    pixman_region32_fini(r);
    if (!n) { pixman_region32_init(r); return true; }
    if (n > (size_t)INT_MAX) { pixman_region32_init(r); return false; }
    if (pixman_region32_init_rects(r, spans, (int)n)) return true;
    pixman_region32_fini(r); pixman_region32_init(r);   /* out of memory: empty, not pixman's broken region */
    return false;
}
static int8_t g_rgn_spans_oom_hook = -1;
static pthread_once_t g_rgn_spans_oom_once = PTHREAD_ONCE_INIT;
static __attribute__((noinline, cold)) void rgn_spans_oom_hook_init(void)
{
    const char *h = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_TEST_GDI_RGN_SPANS_OOM");
    __atomic_store_n(&g_rgn_spans_oom_hook, (int8_t)(h && !strcmp(h, "1") && e && !strcmp(e, "1") ? 1 : 0), __ATOMIC_RELEASE);
}
static inline bool rgn_spans_oom_hook(void)
{
    int8_t v = __atomic_load_n(&g_rgn_spans_oom_hook, __ATOMIC_ACQUIRE);
    if (__builtin_expect(v < 0, 0)) {
        pthread_once(&g_rgn_spans_oom_once, rgn_spans_oom_hook_init);
        v = __atomic_load_n(&g_rgn_spans_oom_hook, __ATOMIC_ACQUIRE);
    }
    return v != 0;
}
bool gdi_region_from_spans(pixman_region32_t *r, const std::vector<pixman_box32_t> &spans)
{
    if (__builtin_expect(rgn_spans_oom_hook(), 0)) { pixman_region32_fini(r); pixman_region32_init(r); return false; }
    return gdi_region_from_spans_raw(r, spans.data(), spans.size());
}

/* ------------------------------------------------------------------ regions */

static gdi_region *new_region()
{
    ensure_stock();
    gdi_region *r = new (std::nothrow) gdi_region();
    if (!r) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    r->type = G_REGION;
    return r;
}
static int region_type(const pixman_region32_t *r)
{
    int n = pixman_region32_n_rects((pixman_region32_t *)r);
    return n == 0 ? 1 /* NULLREGION */ : n == 1 ? 2 /* SIMPLEREGION */ : 3 /* COMPLEXREGION */;
}
gdi_region *tt_gdi::get_region(HGDIOBJ h) { return static_cast<gdi_region *>(gdi_get(h, G_REGION)); }
static WINAPI HGDIOBJ tt_CreateRectRgn(int l, int t, int r, int b)
{
    gdi_region *g = new_region();
    if (!g) return nullptr;
    if (l > r) std::swap(l, r);
    if (t > b) std::swap(t, b);
    if (r > l && b > t) pixman_region32_init_rect(&g->r, l, t, (unsigned)(r - l), (unsigned)(b - t));
    return gdi_add(g);
}
static WINAPI TT_NOSP HGDIOBJ tt_CreateRectRgnIndirect(const RECT *r)
{
    RECT rc;
    if (!r || !tt_peek_copy(&rc, r, sizeof rc)) return nullptr;
    return tt_CreateRectRgn(rc.left, rc.top, rc.right, rc.bottom);
}
/* a region of one rectangle per row: more rows than this fail instead of exhausting memory */
static bool region_rows_ok(long long t, long long b)
{
    if ((b > t ? b - t : t - b) <= (1 << 22)) return true;
    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return false;
}
/* the same for polygons: the rows gdi_rasterize would visit (their y extent inside +-2^27) */
bool gdi_region_rows_ok(const double *y, size_t n)
{
    if (!n) return true;
    double lo = y[0], hi = y[0];
    for (size_t i = 1; i < n; i++) { lo = std::min(lo, y[i]); hi = std::max(hi, y[i]); }
    lo = std::max(lo, -(double)(1 << 27)); hi = std::min(hi, (double)(1 << 27));
    if (!(hi - lo > (1 << 22))) return true;
    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return false;
}
static WINAPI HGDIOBJ tt_CreateEllipticRgn(int l, int t, int r, int b)
{
    if (!region_rows_ok(t, b)) return nullptr;
    if (l > r) std::swap(l, r);
    if (t > b) std::swap(t, b);
    /* Win32 CreateEllipticRgn/CreateRoundRectRgn exclude right & bottom by 1 (0,0,0,0 -> -1,-1,0,0) */
    if (r > INT_MIN) r--;
    if (b > INT_MIN) b--;
    if (l > r) std::swap(l, r);
    if (t > b) std::swap(t, b);
    gdi_region *g = new_region();
    if (!g) return nullptr;
    std::vector<pixman_box32_t> spans;
    gdi_ellipse_spans(l, t, r, b, push_span, &spans);
    if (!gdi_region_from_spans(&g->r, spans)) { delete g; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return gdi_add(g);
}
static WINAPI TT_NOSP HGDIOBJ tt_CreateEllipticRgnIndirect(const RECT *r)
{
    RECT rc;
    if (!r || !tt_peek_copy(&rc, r, sizeof rc)) return nullptr;
    return tt_CreateEllipticRgn(rc.left, rc.top, rc.right, rc.bottom);
}
static WINAPI HGDIOBJ tt_CreateRoundRectRgn(int l, int t, int r, int b, int ew, int eh)
{
    if (l > r) std::swap(l, r);
    if (t > b) std::swap(t, b);
    if ((long long)r - l > INT_MAX || (long long)b - t > INT_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (r > INT_MIN) r--;
    if (b > INT_MIN) b--;
    if (l > r) std::swap(l, r);
    if (t > b) std::swap(t, b);
    if (ew == INT_MIN) ew = INT_MAX;
    if (eh == INT_MIN) eh = INT_MAX;
    ew = std::min(abs(ew), r - l); eh = std::min(abs(eh), b - t);
    if (ew >= 2 && eh >= 2 && !region_rows_ok(0, eh)) return nullptr;
    gdi_region *g = new_region();
    if (!g) return nullptr;
    std::vector<pixman_box32_t> spans;
    if (ew < 2 || eh < 2) { if (r > l && b > t) spans.push_back({ l, t, r, b }); }
    else {
        /* the corner ellipse's spans, split and moved apart */
        std::vector<pixman_box32_t> e;
        gdi_ellipse_spans(l, t, l + ew, t + eh, push_span, &e);
        int mid_y = t + eh / 2, dy = (b - t) - eh, dx = (r - l) - ew;
        for (pixman_box32_t s : e) {
            int cx = l + ew / 2;
            pixman_box32_t o = { s.x1, s.y1, s.x2 + dx, s.y2 };
            (void)cx;
            if (s.y1 >= mid_y) { o.y1 += dy; o.y2 += dy; }
            spans.push_back(o);
        }
        if (dy > 0) spans.push_back({ l, mid_y, r, mid_y + dy });
    }
    if (!gdi_region_from_spans(&g->r, spans)) { delete g; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return gdi_add(g);
}
static WINAPI HGDIOBJ tt_CreatePolyPolygonRgn(const POINT *pts, const INT *counts, int n, int mode)
{
    if (!pts || !counts || n <= 0 || (mode != 1 && mode != 2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    size_t cnt_bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(INT), &cnt_bytes)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!tt_mem_readable(counts, cnt_bytes)) return nullptr;
    tt::guest_array<int, 64> cnt((size_t)n);   /* read once: a racing program thread must not grow them after the check */
    if (!cnt.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!cnt.read(counts, (size_t)n)) return nullptr;
    size_t total = 0;
    for (int i = 0; i < n; i++) {
        if (cnt.p[i] < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        if (!tt::checked_add(total, (size_t)cnt.p[i], &total)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    }
    if (total < 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    size_t pts_bytes = 0, coord_bytes = 0;
    if (!tt::checked_mul(total, sizeof(POINT), &pts_bytes) || !tt::checked_mul(total, sizeof(double), &coord_bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if (!tt_mem_readable(pts, pts_bytes)) return nullptr;
    tt::guest_array<double, 64> x(total), y(total);
    if (!x.p || !y.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    bool outside = false;   /* points beyond Windows' 27-bit coordinate space give an empty region */
    POINT pbuf[64];
    for (size_t off = 0; off < total; ) {
        size_t k = std::min<size_t>(64u, total - off);
        if (!tt_peek_copy(pbuf, pts + off, k * sizeof(POINT))) return nullptr;
        for (size_t j = 0; j < k; j++) {
            double px = pbuf[j].x, py = pbuf[j].y;
            x.p[off + j] = px; y.p[off + j] = py;
            if (px < -(1 << 27) || px > (1 << 27) || py < -(1 << 27) || py > (1 << 27)) outside = true;
        }
        off += k;
    }
    if (outside) { gdi_region *g = new_region(); return g ? gdi_add(g) : nullptr; }
    /* one box per row: a polygon of more rows than memory allows fails like the ellipse does
     * (a triangle 2^26 rows tall aborted with std::bad_alloc on i386) */
    if (!gdi_region_rows_ok(y.p, total)) return nullptr;
    gdi_region *g = new_region();
    if (!g) return nullptr;
    std::vector<pixman_box32_t> spans;
    rasterize_poly(x.p, y.p, cnt.p, n, mode == 2, push_span, &spans, -1e300, 1e300, true);
    if (!gdi_region_from_spans(&g->r, spans)) { delete g; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return gdi_add(g);
}
static WINAPI HGDIOBJ tt_CreatePolygonRgn(const POINT *pts, int n, int mode) { return tt_CreatePolyPolygonRgn(pts, &n, 1, mode); }
static inline __attribute__((always_inline)) long rgn_n_rects_fast(const pixman_region32_t *r)
{
    return r->data ? r->data->numRects : 1;
}
static inline __attribute__((always_inline)) int rgn_type_fast(const pixman_region32_t *r)
{
    long n = rgn_n_rects_fast(r);
    return n == 0 ? 1 /* NULLREGION */ : n == 1 ? 2 /* SIMPLEREGION */ : 3 /* COMPLEXREGION */;
}
static inline __attribute__((always_inline)) bool rgn_dc_identity(const gdi_dc *dc)
{
    const gdi_dcstate &s = dc->s;
    return !(s.layout & 1u) && s.mapmode == 1 &&
           s.wnd_ext.cx == 1 && s.wnd_ext.cy == 1 &&
           s.vp_ext.cx == 1 && s.vp_ext.cy == 1 &&
           s.world.m11 == 1.0 && s.world.m22 == 1.0 &&
           s.world.m12 == 0.0 && s.world.m21 == 0.0 &&
           s.world.dx == 0.0 && s.world.dy == 0.0;
}
/* Ordered per-object fast_mu locking under gdi_shared_guard_ms (ascending pointer order prevents deadlocks). */
struct gdi_obj_lock_ordered {
    gdi_obj *p[3] = {};
    int n = 0;
    __attribute__((always_inline)) void acquire(gdi_obj *a, gdi_obj *b = nullptr, gdi_obj *c = nullptr)
    {
        gdi_obj *v[3] = { a, b, c };
        for (int i = 0; i < 3; i++) {
            if (!v[i]) continue;
            bool dup = false;
            for (int j = 0; j < n; j++) if (p[j] == v[i]) { dup = true; break; }
            if (!dup) p[n++] = v[i];
        }
        if (n >= 2 && p[0] > p[1]) { gdi_obj *t = p[0]; p[0] = p[1]; p[1] = t; }
        if (n == 3) {
            if (p[1] > p[2]) { gdi_obj *t = p[1]; p[1] = p[2]; p[2] = t; }
            if (p[0] > p[1]) { gdi_obj *t = p[0]; p[0] = p[1]; p[1] = t; }
        }
        for (int i = 0; i < n; i++) gdi_obj_fast_lock(p[i]);
    }
    __attribute__((always_inline)) void release()
    {
        for (int i = n - 1; i >= 0; i--) gdi_obj_fast_unlock(p[i]);
        n = 0;
    }
    __attribute__((always_inline)) ~gdi_obj_lock_ordered() { release(); }
    gdi_obj_lock_ordered() = default;
    gdi_obj_lock_ordered(const gdi_obj_lock_ordered &) = delete;
    gdi_obj_lock_ordered &operator=(const gdi_obj_lock_ordered &) = delete;
};
struct rgn_shared_1 {
    gdi_shared_guard_ms sg;
    gdi_region *r = nullptr;
    bool ok = false;
    __attribute__((always_inline)) explicit rgn_shared_1(HGDIOBJ h)
    {
        if (__builtin_expect(!sg, 0)) return;
        gdi_obj *o = gdi_get_shared(h, G_REGION);
        ok = true;
        if (o) {
            gdi_obj_fast_lock(o);
            r = static_cast<gdi_region *>(o);
        }
    }
    __attribute__((always_inline)) ~rgn_shared_1() { if (r) gdi_obj_fast_unlock(r); }
    rgn_shared_1(const rgn_shared_1 &) = delete;
    rgn_shared_1 &operator=(const rgn_shared_1 &) = delete;
};
struct dc_shared_read {
    gdi_shared_guard_ms sg;
    gdi_dc *dc = nullptr;
    bool locked = false;
    bool ok = false;
    __attribute__((always_inline)) explicit dc_shared_read(HDC h)
    {
        if (__builtin_expect(!sg, 0)) return;
        gdi_obj *o = gdi_get_shared(h, G_DC);
        if (!o) { ok = true; return; }
        if (o->type == G_MEMDC) {
            gdi_obj_fast_lock(o);
            if (__builtin_expect(gdi_get_shared(h, G_DC) != o, 0)) {
                gdi_obj_fast_unlock(o);
                return;
            }
            locked = true;
        }
        dc = static_cast<gdi_dc *>(o);
        ok = true;
    }
    __attribute__((always_inline)) ~dc_shared_read() { if (locked) gdi_obj_fast_unlock(dc); }
    dc_shared_read(const dc_shared_read &) = delete;
    dc_shared_read &operator=(const dc_shared_read &) = delete;
};
struct memdc_clip_shared {
    gdi_shared_guard_ms sg;
    gdi_dc *dc = nullptr;
    bool ok = false;
    __attribute__((always_inline)) explicit memdc_clip_shared(HDC h)
    {
        if (__builtin_expect(!sg, 0)) return;
        gdi_obj *o = gdi_get_shared(h, G_DC);
        if (!o) { ok = true; return; }
        if (o->type != G_MEMDC) return;
        gdi_obj_fast_lock(o);
        gdi_dc *d = static_cast<gdi_dc *>(o);
        if (__builtin_expect(gdi_get_shared(h, G_MEMDC) == o && d->kind == 0 && d->type == G_MEMDC && !d->mf && !d->print, 1)) {
            dc = d;
            ok = true;
            return;
        }
        gdi_obj_fast_unlock(o);
    }
    __attribute__((always_inline)) ~memdc_clip_shared() { if (dc) gdi_obj_fast_unlock(dc); }
    memdc_clip_shared(const memdc_clip_shared &) = delete;
    memdc_clip_shared &operator=(const memdc_clip_shared &) = delete;
};
static inline __attribute__((always_inline)) bool rgn_dc_clip_rect_fast(const gdi_dc *dc, int64_t *ox0, int64_t *oy0, int64_t *ox1, int64_t *oy1)
{
    bool virtual_vis = dc->whole_window || dc->kind == 4 || (dc->kind == 6 && dc->print && !dc->print->in_page);
    int sw = virtual_vis ? dc->origin.x + dc->vis.right : (dc->surface ? dc->surface->w : 0);
    int sh = virtual_vis ? dc->origin.y + dc->vis.bottom : (dc->surface ? dc->surface->h : 0);
    int x0 = virtual_vis ? dc->origin.x + dc->vis.left : (dc->origin.x + dc->vis.left > 0 ? dc->origin.x + dc->vis.left : 0);
    int y0 = virtual_vis ? dc->origin.y + dc->vis.top : (dc->origin.y + dc->vis.top > 0 ? dc->origin.y + dc->vis.top : 0);
    int x1 = sw < dc->origin.x + dc->vis.right ? sw : dc->origin.x + dc->vis.right;
    int y1 = sh < dc->origin.y + dc->vis.bottom ? sh : dc->origin.y + dc->vis.bottom;
    if (x0 >= x1 || y0 >= y1) return false;
    if (dc->visrgn) {
        if (rgn_n_rects_fast(dc->visrgn) == 0) return false;
        const pixman_box32_t &ve = dc->visrgn->extents;
        if (ve.x1 > x0) x0 = ve.x1;
        if (ve.y1 > y0) y0 = ve.y1;
        if (ve.x2 < x1) x1 = ve.x2;
        if (ve.y2 < y1) y1 = ve.y2;
        if (x0 >= x1 || y0 >= y1) return false;
    }
    int64_t lx0 = (int64_t)x0 - dc->origin.x, ly0 = (int64_t)y0 - dc->origin.y;
    int64_t lx1 = (int64_t)x1 - dc->origin.x, ly1 = (int64_t)y1 - dc->origin.y;
    if (dc->s.clip) {
        if (rgn_n_rects_fast(&dc->s.clip->r) == 0) return false;
        const pixman_box32_t &ce = dc->s.clip->r.extents;
        if (ce.x1 > lx0) lx0 = ce.x1;
        if (ce.y1 > ly0) ly0 = ce.y1;
        if (ce.x2 < lx1) lx1 = ce.x2;
        if (ce.y2 < ly1) ly1 = ce.y2;
        if (lx0 >= lx1 || ly0 >= ly1) return false;
    }
    *ox0 = lx0; *oy0 = ly0; *ox1 = lx1; *oy1 = ly1;
    return true;
}

static WINAPI __attribute__((noinline, cold)) int combine_rgn_locked_ms(gdi_region *d, gdi_region *a, gdi_region *b, int mode)
{
    switch (mode) {
    case 1: pixman_region32_intersect(&d->r, &a->r, &b->r); break;   /* RGN_AND */
    case 2: pixman_region32_union(&d->r, &a->r, &b->r); break;       /* RGN_OR */
    case 3: {                                                        /* RGN_XOR */
        pixman_region32_t u, i; pixman_region32_init(&u); pixman_region32_init(&i);
        pixman_region32_union(&u, &a->r, &b->r); pixman_region32_intersect(&i, &a->r, &b->r);
        pixman_region32_subtract(&d->r, &u, &i);
        pixman_region32_fini(&u); pixman_region32_fini(&i);
        break;
    }
    case 4: pixman_region32_subtract(&d->r, &a->r, &b->r); break;    /* RGN_DIFF */
    case 5: if (d != a) pixman_region32_copy(&d->r, &a->r); break;   /* RGN_COPY */
    default: if (TT_64) tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;   /* (WOW64 leaves the error alone) */
    }
    return region_type(&d->r);
}
static WINAPI __attribute__((noinline, cold)) int combine_rgn_slow_ms(HGDIOBJ hd, HGDIOBJ ha, HGDIOBJ hb, int mode)
{
    gdi_guard g;
    gdi_region *d = get_region(hd), *a = get_region(ha), *b = get_region(hb);
    if (!d || !a || (mode != 5 && !b)) { if (TT_64) tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    return combine_rgn_locked_ms(d, a, b, mode);
}
static WINAPI TT_NOSP int tt_CombineRgn(HGDIOBJ hd, HGDIOBJ ha, HGDIOBJ hb, int mode)
{
    if (__builtin_expect(mode < 1 || mode > 5, 0)) { if (TT_64) tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    {
        gdi_shared_guard_ms sg;
        if (__builtin_expect(!!sg, 1)) {
            gdi_region *d = static_cast<gdi_region *>(gdi_get_shared(hd, G_REGION));
            gdi_region *a = static_cast<gdi_region *>(gdi_get_shared(ha, G_REGION));
            gdi_region *b = mode != 5 ? static_cast<gdi_region *>(gdi_get_shared(hb, G_REGION)) : nullptr;
            if (__builtin_expect(!d || !a || (mode != 5 && !b), 0)) {
                if (TT_64) tt_set_last_error(ERROR_INVALID_HANDLE);
                return 0;
            }
            gdi_obj_lock_ordered lk;
            lk.acquire(d, a, b);
            if (mode == 5) {
                if (d == a) return rgn_type_fast(&d->r);
                if (!d->r.data && !a->r.data) { d->r.extents = a->r.extents; return 2; }
            }
            return combine_rgn_locked_ms(d, a, b, mode);
        }
    }
    return combine_rgn_slow_ms(hd, ha, hb, mode);
}
static WINAPI __attribute__((noinline, cold)) BOOL set_rect_rgn_locked_ms(gdi_region *rg, int l, int t, int r, int b)
{
    pixman_region32_fini(&rg->r);
    if (r > l && b > t) pixman_region32_init_rect(&rg->r, l, t, (unsigned)(r - l), (unsigned)(b - t)); else pixman_region32_init(&rg->r);
    return TRUE;
}
static WINAPI __attribute__((noinline, cold)) BOOL set_rect_rgn_slow_ms(HGDIOBJ h, int l, int t, int r, int b)
{
    gdi_guard g; gdi_region *rg = get_region(h);
    if (!rg) return FALSE;
    return set_rect_rgn_locked_ms(rg, l, t, r, b);
}
static WINAPI TT_NOSP BOOL tt_SetRectRgn(HGDIOBJ h, int l, int t, int r, int b)
{
    if (l > r) { int tmp = l; l = r; r = tmp; }
    if (t > b) { int tmp = t; t = b; b = tmp; }
    {
        rgn_shared_1 lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (!lk.r) return FALSE;
            if (__builtin_expect(!lk.r->r.data && r > l && b > t, 1)) {
                lk.r->r.extents = { l, t, r, b };
                return TRUE;
            }
            return set_rect_rgn_locked_ms(lk.r, l, t, r, b);
        }
    }
    return set_rect_rgn_slow_ms(h, l, t, r, b);
}
static WINAPI __attribute__((noinline, cold)) int offset_rgn_locked_ms(gdi_region *r, int x, int y)
{
    /* Win11: GDI regions live in 28-bit signed coordinate space [-2^27, 2^27-1]; an overflow fails (ERROR) unchanged */
    const pixman_box32_t *e = pixman_region32_extents(&r->r);
    auto fits = [](int64_t v) { return v >= -(1LL << 27) && v <= (1LL << 27) - 1; };
    if (pixman_region32_not_empty(&r->r) && !(fits((int64_t)e->x1 + x) && fits((int64_t)e->x2 + x) && fits((int64_t)e->y1 + y) && fits((int64_t)e->y2 + y)))
        return 0;
    pixman_region32_translate(&r->r, x, y);
    return region_type(&r->r);
}
static WINAPI __attribute__((noinline, cold)) int offset_rgn_slow_ms(HGDIOBJ h, int x, int y)
{
    gdi_guard g; gdi_region *r = get_region(h);
    if (!r) return 0;
    return offset_rgn_locked_ms(r, x, y);
}
static WINAPI TT_NOSP int tt_OffsetRgn(HGDIOBJ h, int x, int y)
{
    {
        rgn_shared_1 lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (!lk.r) return 0;
            long nr = rgn_n_rects_fast(&lk.r->r);
            if (nr == 0) return 1;
            if (__builtin_expect(nr == 1 && !lk.r->r.data, 1)) {
                pixman_box32_t &e = lk.r->r.extents;
                int64_t nx1 = (int64_t)e.x1 + x, nx2 = (int64_t)e.x2 + x;
                int64_t ny1 = (int64_t)e.y1 + y, ny2 = (int64_t)e.y2 + y;
                constexpr int64_t LO = -(1LL << 27), HI = (1LL << 27) - 1;
                if (__builtin_expect(nx1 < LO || nx1 > HI || nx2 < LO || nx2 > HI ||
                                     ny1 < LO || ny1 > HI || ny2 < LO || ny2 > HI, 0))
                    return 0;
                e.x1 = (int32_t)nx1; e.x2 = (int32_t)nx2;
                e.y1 = (int32_t)ny1; e.y2 = (int32_t)ny2;
                return 2;
            }
            return offset_rgn_locked_ms(lk.r, x, y);
        }
    }
    return offset_rgn_slow_ms(h, x, y);
}
static WINAPI __attribute__((noinline, cold)) int get_rgn_box_slow(HGDIOBJ h, RECT *out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return 0;
    gdi_guard g; gdi_region *r = get_region(h);
    if (!r) return 0;
    pixman_box32_t *e = pixman_region32_extents(&r->r);
    bool some = pixman_region32_not_empty(&r->r);
    return poke_rect(out, some ? RECT{ e->x1, e->y1, e->x2, e->y2 } : RECT{}) ? region_type(&r->r) : 0;
}
static WINAPI TT_NOSP int tt_GetRgnBox(HGDIOBJ h, RECT *out)
{
    if (__builtin_expect(!out || (((uintptr_t)out & 0xFFFu) > 0xFF0u), 0))
        return get_rgn_box_slow(h, out);
    {
        rgn_shared_1 lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (!lk.r) return 0;
            int t = rgn_type_fast(&lk.r->r);
            LONG x1 = t == 1 ? 0 : lk.r->r.extents.x1;
            LONG y1 = t == 1 ? 0 : lk.r->r.extents.y1;
            LONG x2 = t == 1 ? 0 : lk.r->r.extents.x2;
            LONG y2 = t == 1 ? 0 : lk.r->r.extents.y2;
            if (__builtin_expect(!tt_poke(&out->left, x1) || !tt_poke(&out->top, y1) ||
                                 !tt_poke(&out->right, x2) || !tt_poke(&out->bottom, y2), 0)) return 0;
            return t;
        }
    }
    return get_rgn_box_slow(h, out);
}
static WINAPI __attribute__((noinline, cold)) BOOL pt_in_region_complex_cold(gdi_region *r, int x, int y)
{
    return pixman_region32_contains_point(&r->r, x, y, nullptr);
}
static WINAPI __attribute__((noinline, cold)) BOOL pt_in_region_slow_ms(HGDIOBJ h, int x, int y)
{
    gdi_guard g; gdi_region *r = get_region(h);
    if (!r) { if (TT_64) tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return pixman_region32_contains_point(&r->r, x, y, nullptr);
}
static WINAPI TT_NOSP BOOL tt_PtInRegion(HGDIOBJ h, int x, int y)
{
    {
        rgn_shared_1 lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (__builtin_expect(!lk.r, 0)) { if (TT_64) tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
            long nr = rgn_n_rects_fast(&lk.r->r);
            if (nr == 0) return FALSE;
            const pixman_box32_t &e = lk.r->r.extents;
            if (x < e.x1 || x >= e.x2 || y < e.y1 || y >= e.y2) return FALSE;
            if (nr == 1) return TRUE;
            return pt_in_region_complex_cold(lk.r, x, y);
        }
    }
    return pt_in_region_slow_ms(h, x, y);
}
static WINAPI __attribute__((noinline, cold)) BOOL rect_in_region_complex_cold(gdi_region *r, int x1, int y1, int x2, int y2)
{
    pixman_box32_t b = { x1, y1, x2, y2 };
    return pixman_region32_contains_rectangle(&r->r, &b) != PIXMAN_REGION_OUT;
}
static WINAPI __attribute__((noinline, cold)) BOOL rect_in_region_slow_ms(HGDIOBJ h, int x1, int y1, int x2, int y2)
{
    gdi_guard g; gdi_region *r = get_region(h);
    if (!r) return FALSE;
    pixman_box32_t b = { x1, y1, x2, y2 };
    return pixman_region32_contains_rectangle(&r->r, &b) != PIXMAN_REGION_OUT;
}
static WINAPI TT_NOSP BOOL tt_RectInRegion(HGDIOBJ h, const RECT *prc)
{
    if (__builtin_expect(!prc, 0)) return FALSE;
    uintptr_t a = (uintptr_t)prc;
    if (__builtin_expect(a + sizeof(RECT) - 1u < a, 0)) return FALSE;
    uint32_t ul, ut, ur, ub;
    if (__builtin_expect(!tt_peek_u32(&prc->left, &ul) || !tt_peek_u32(&prc->top, &ut) ||
                         !tt_peek_u32(&prc->right, &ur) || !tt_peek_u32(&prc->bottom, &ub), 0))
        return FALSE;
    int32_t rl = (int32_t)ul, rt = (int32_t)ut, rr = (int32_t)ur, rb = (int32_t)ub;
    int32_t x1 = rl < rr ? rl : rr, x2 = rl < rr ? rr : rl;
    int32_t y1 = rt < rb ? rt : rb, y2 = rt < rb ? rb : rt;
    /* Win32 RectInRegion treats zero-width/height rects as 1px so degenerate points inside the region match */
    if (x1 == x2 && x2 < INT_MAX) x2++;
    if (y1 == y2 && y2 < INT_MAX) y2++;
    {
        rgn_shared_1 lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (__builtin_expect(!lk.r, 0)) return FALSE;
            long nr = rgn_n_rects_fast(&lk.r->r);
            if (nr == 0) return FALSE;
            const pixman_box32_t &e = lk.r->r.extents;
            if (x2 <= e.x1 || x1 >= e.x2 || y2 <= e.y1 || y1 >= e.y2) return FALSE;
            if (nr == 1) return TRUE;
            return rect_in_region_complex_cold(lk.r, x1, y1, x2, y2);
        }
    }
    return rect_in_region_slow_ms(h, x1, y1, x2, y2);
}
static WINAPI __attribute__((noinline, cold)) BOOL equal_rgn_complex_cold(gdi_region *x, gdi_region *y)
{
    bool ex = !pixman_region32_not_empty(&x->r), ey = !pixman_region32_not_empty(&y->r);
    return ex || ey ? ex && ey : pixman_region32_equal(&x->r, &y->r);
}
static WINAPI __attribute__((noinline, cold)) BOOL equal_rgn_slow_ms(HGDIOBJ a, HGDIOBJ b)
{
    gdi_guard g; gdi_region *x = get_region(a), *y = get_region(b);
    if (!x || !y) return FALSE;
    return equal_rgn_complex_cold(x, y);
}
static WINAPI TT_NOSP BOOL tt_EqualRgn(HGDIOBJ a, HGDIOBJ b)
{
    {
        gdi_shared_guard_ms sg;
        if (__builtin_expect(!!sg, 1)) {
            gdi_region *x = static_cast<gdi_region *>(gdi_get_shared(a, G_REGION));
            gdi_region *y = static_cast<gdi_region *>(gdi_get_shared(b, G_REGION));
            if (__builtin_expect(!x || !y, 0)) return FALSE;
            if (x == y) return TRUE;
            gdi_obj_lock_ordered lk;
            lk.acquire(x, y);
            long nx = rgn_n_rects_fast(&x->r), ny = rgn_n_rects_fast(&y->r);
            if (nx == 0 || ny == 0) return nx == ny;
            if (nx != ny) return FALSE;
            const pixman_box32_t &ex = x->r.extents, &ey = y->r.extents;
            if (ex.x1 != ey.x1 || ex.y1 != ey.y1 || ex.x2 != ey.x2 || ex.y2 != ey.y2) return FALSE;
            if (nx == 1) return TRUE;
            return equal_rgn_complex_cold(x, y);
        }
    }
    return equal_rgn_slow_ms(a, b);
}
typedef struct { DWORD dwSize, iType, nCount, nRgnSize; RECT rcBound; } RGNDATAHEADER_;
static WINAPI __attribute__((noinline, cold)) DWORD get_region_data_locked_ms(gdi_region *r, DWORD size, void *out)
{
    int n; pixman_box32_t *b = pixman_region32_rectangles(&r->r, &n);
    DWORD need = (DWORD)(sizeof(RGNDATAHEADER_) + n * sizeof(RECT));
    if (!out) return need;
    if (size < need) { if (TT_64) tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }   /* (WOW64 leaves LastError alone) */
    pixman_box32_t *e = pixman_region32_extents(&r->r);
    const RGNDATAHEADER_ hd = { sizeof hd, 1, (DWORD)n, (DWORD)(n * sizeof(RECT)), n ? RECT{ e->x1, e->y1, e->x2, e->y2 } : RECT{} };
    static_assert(sizeof(pixman_box32_t) == sizeof(RECT) && offsetof(pixman_box32_t, y1) == offsetof(RECT, top) && offsetof(pixman_box32_t, x2) == offsetof(RECT, right));
    if (!tt_mem_writable(out, need) || !tt_poke_copy(out, &hd, sizeof hd) || (n && !tt_poke_copy((RGNDATAHEADER_ *)out + 1, b, (size_t)n * sizeof(RECT)))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return need;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_region_data_slow_ms(HGDIOBJ h, DWORD size, void *out)
{
    gdi_guard g; gdi_region *r = get_region(h);
    if (!r) { if (TT_64) tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    return get_region_data_locked_ms(r, size, out);
}
static WINAPI TT_NOSP DWORD tt_GetRegionData(HGDIOBJ h, DWORD size, void *out)
{
    {
        rgn_shared_1 lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (__builtin_expect(!lk.r, 0)) { if (TT_64) tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
            long nr = rgn_n_rects_fast(&lk.r->r);
            DWORD need = (DWORD)(sizeof(RGNDATAHEADER_) + (size_t)nr * sizeof(RECT));
            if (!out) return need;
            if (__builtin_expect(size < need, 0)) { if (TT_64) tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            return get_region_data_locked_ms(lk.r, size, out);
        }
    }
    return get_region_data_slow_ms(h, size, out);
}
/* a transformed coordinate in Windows' 27-bit space (NaN from a hostile XFORM becomes 0) */
static double xf_coord(double v) { return v == v ? std::max(-(double)(1 << 27), std::min((double)(1 << 27), v)) : 0; }
static WINAPI HGDIOBJ tt_ExtCreateRegion(const XFORM_ *x, DWORD size, const void *data)
{
    const RGNDATAHEADER_ *hd = (const RGNDATAHEADER_ *)data;
    /* no data or a buffer smaller than the header: ERROR_INVALID_PARAMETER (Wine's clipping.c tests) */
    if (!hd || size < sizeof *hd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!tt_mem_readable(hd, sizeof *hd) || (x && !tt_mem_readable(x, sizeof *x))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    RGNDATAHEADER_ hdr = {};
    memcpy(&hdr, hd, sizeof hdr);
    XFORM_ xf = {};
    if (x) memcpy(&xf, x, sizeof xf);
    /* a header smaller than RGNDATAHEADER, or more rectangles than the buffer holds past it, fail without touching
     * the last error. The rectangles start at dwSize (a larger dwSize is accepted, as by Wine; how Windows treats
     * one is unverified). iType is not checked: NT ignores it (Wine: "XP doesn't care about the type"); nRgnSize
     * and rcBound are not used either (Wine's tests pass 0 / an empty bound). */
    if (hdr.dwSize < sizeof hdr || hdr.dwSize > size || hdr.nCount > (size - hdr.dwSize) / sizeof(RECT)) return nullptr;
    const RECT *rc = (const RECT *)((const uint8_t *)hd + hdr.dwSize);
    DWORD n = hdr.nCount;
    size_t rbytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(RECT), &rbytes) || n > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    /* Win11 26100 (own-tests/table.tsv:wave_980.c:136): unreadable rectangle array returns NULL leaving LastError unchanged */
    if (n && !tt_mem_readable(rc, rbytes)) return nullptr;
    if (n > 64 && !tt::can_alloc_hw(rbytes)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::guest_array<RECT, 64> rects(n);
    if (!rects.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (n) memcpy(rects.p, rc, rbytes);
    gdi_region *g = new_region();
    if (!g) return nullptr;
    bool ok = false;
    if (x && (xf.eM12 != 0 || xf.eM21 != 0)) {
        /* rotation or shear: every rectangle becomes a parallelogram, rasterised on its own;
         * pixman unions the overlapping spans in one pass below (OOM-guarded, no arbitrary row cap) */
        struct span_sink { std::vector<pixman_box32_t> boxes; bool oom = false; } sink;
        auto push_checked = [](void *ctx, int y, int x0, int x1) {
            auto *s = static_cast<span_sink *>(ctx);
            if (s->oom) return;
            if (s->boxes.size() == s->boxes.capacity() && !tt::try_vec_grow(s->boxes, s->boxes.size() + 1)) {
                s->oom = true;
                return;
            }
            s->boxes.push_back({ x0, y, x1, y + 1 });
        };
        for (DWORD i = 0; i < n && !sink.oom; i++) {
            const RECT &r = rects.p[i];
            if (r.left == r.right || r.top == r.bottom) continue;
            double px[4] = { (double)r.left, (double)r.right, (double)r.right, (double)r.left }, py[4] = { (double)r.top, (double)r.top, (double)r.bottom, (double)r.bottom };
            double tx[4], ty[4];
            for (int k = 0; k < 4; k++) {
                tx[k] = (double)rnd(xf_coord(px[k] * xf.eM11 + py[k] * xf.eM21 + xf.eDx));
                ty[k] = (double)rnd(xf_coord(px[k] * xf.eM12 + py[k] * xf.eM22 + xf.eDy));
            }
            int four = 4;
            gdi_rasterize(tx, ty, &four, 1, true, push_checked, &sink, -1e300, 1e300, true);
        }
        ok = !sink.oom && gdi_region_from_spans(&g->r, sink.boxes);
    } else {
        if (n > 64 && !tt::can_alloc_hw(rbytes)) { delete g; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        tt::guest_array<pixman_box32_t, 64> boxes(n);
        if (!boxes.p) { delete g; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        size_t nboxes = 0;
        for (DWORD i = 0; i < n; i++) {
            RECT r = rects.p[i];
            if (x) {
                r.left = (LONG)rnd(xf_coord(r.left * (double)xf.eM11 + xf.eDx)); r.right = (LONG)rnd(xf_coord(r.right * (double)xf.eM11 + xf.eDx));
                r.top = (LONG)rnd(xf_coord(r.top * (double)xf.eM22 + xf.eDy)); r.bottom = (LONG)rnd(xf_coord(r.bottom * (double)xf.eM22 + xf.eDy));
                /* a negative scale mirrors the rectangle; untransformed inverted rectangles are skipped */
                if (r.left > r.right) std::swap(r.left, r.right);
                if (r.top > r.bottom) std::swap(r.top, r.bottom);
            }
            if (r.right > r.left && r.bottom > r.top) boxes.p[nboxes++] = { r.left, r.top, r.right, r.bottom };
        }
        ok = gdi_region_from_spans_raw(&g->r, boxes.p, nboxes);
    }
    /* one pass over all boxes (sorted and band-merged by pixman); unioning them one at a time
     * was quadratic: 100000 rectangles from .NET's Region-from-bitmap took 7 s */
    if (!ok) { delete g; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return gdi_add(g);
}

/* ------------------------------------------------------------------ clipping (application clip, device coordinates) */

static int clip_type(gdi_dc *dc)
{
    pixman_region32_t c; gdi_clip_region(dc, &c, !dc->whole_window);
    int t = region_type(&c);
    pixman_region32_fini(&c);
    return t;
}
static void mirror_region_x(pixman_region32_t *dst, const pixman_region32_t *src, int w)
{
    int n = 0;
    pixman_box32_t *boxes = pixman_region32_rectangles((pixman_region32_t *)src, &n);
    std::vector<pixman_box32_t> out;
    out.reserve((size_t)n);
    for (int i = 0; i < n; i++) out.push_back({ w - boxes[i].x2, boxes[i].y1, w - boxes[i].x1, boxes[i].y2 });
    pixman_region32_fini(dst);
    if (!out.empty()) pixman_region32_init_rects(dst, out.data(), (int)out.size());
    else pixman_region32_init(dst);
}
static WINAPI int gdi_select_clip_region_ms(gdi_dc *dc, pixman_region32_t *in_rgn, int mode, bool mirror_rtl)
{
    if (!in_rgn) {
        if (mode != 5 /* RGN_COPY */) return 0;
        if (dc->s.clip) { delete dc->s.clip; dc->s.clip = nullptr; }
        dc_fast_publish(dc);
        return clip_type(dc);
    }
    if (mode < 1 || mode > 5) return 0;
    pixman_region32_t mir;
    pixman_region32_t *src = in_rgn;
    if (mirror_rtl && (dc->s.layout & 1 /* LAYOUT_RTL */)) {
        pixman_region32_init(&mir);
        mirror_region_x(&mir, in_rgn, dc->vis.right - dc->vis.left);
        src = &mir;
    }
    if (!dc->s.clip) {
        if (mode == 5 || mode == 1 || mode == 2) {
            dc->s.clip = new (std::nothrow) gdi_region();
            if (!dc->s.clip) { if (src == &mir) pixman_region32_fini(&mir); return 0; }
            dc->s.clip->type = G_REGION;
            pixman_region32_copy(&dc->s.clip->r, src);
            if (src == &mir) pixman_region32_fini(&mir);
            dc_fast_publish(dc);
            return clip_type(dc);
        }
        /* XOR/DIFF against "everything": start from the visible area */
        dc->s.clip = new (std::nothrow) gdi_region();
        if (!dc->s.clip) { if (src == &mir) pixman_region32_fini(&mir); return 0; }
        dc->s.clip->type = G_REGION;
        pixman_region32_init_rect(&dc->s.clip->r, dc->vis.left, dc->vis.top, (unsigned)(dc->vis.right - dc->vis.left), (unsigned)(dc->vis.bottom - dc->vis.top));
    }
    pixman_region32_t *c = &dc->s.clip->r;
    switch (mode) {
    case 1: pixman_region32_intersect(c, c, src); break;
    case 2: pixman_region32_union(c, c, src); break;
    case 3: { pixman_region32_t u, i; pixman_region32_init(&u); pixman_region32_init(&i); pixman_region32_union(&u, c, src); pixman_region32_intersect(&i, c, src); pixman_region32_subtract(c, &u, &i); pixman_region32_fini(&u); pixman_region32_fini(&i); break; }
    case 4: pixman_region32_subtract(c, c, src); break;
    case 5: pixman_region32_copy(c, src); break;
    }
    if (src == &mir) pixman_region32_fini(&mir);
    dc_fast_publish(dc);
    return clip_type(dc);
}
int gdi_select_clip_region(gdi_dc *dc, pixman_region32_t *in_rgn, int mode, bool mirror_rtl)
{
    return gdi_select_clip_region_ms(dc, in_rgn, mode, mirror_rtl);
}
static WINAPI __attribute__((noinline, cold)) int ext_select_clip_rgn_locked_ms(gdi_dc *dc, gdi_region *r, int mode)
{
    return gdi_select_clip_region_ms(dc, r ? &r->r : nullptr, mode, true);
}
static WINAPI __attribute__((noinline, cold)) int ext_select_clip_rgn_slow_ms(HDC h, HGDIOBJ rgn, int mode)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    gdi_region *r = rgn ? get_region(rgn) : nullptr;
    if (rgn && !r) return 0;
    if (dc->mf) tt_mf_clip_rgn(dc, r ? &r->r : nullptr, mode);
    return gdi_select_clip_region_ms(dc, r ? &r->r : nullptr, mode, true);
}
static WINAPI TT_NOSP int tt_ExtSelectClipRgn(HDC h, HGDIOBJ rgn, int mode)
{
    {
        gdi_shared_guard_ms sg;
        if (__builtin_expect(!!sg, 1)) {
            gdi_obj *dc_obj = gdi_get_shared(h, G_DC);
            if (__builtin_expect(!dc_obj, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
            gdi_region *r = rgn ? static_cast<gdi_region *>(gdi_get_shared(rgn, G_REGION)) : nullptr;
            if (__builtin_expect(rgn && !r, 0)) return 0;
            if (dc_obj->type == G_MEMDC) {
                gdi_obj_lock_ordered lk;
                lk.acquire(dc_obj, r);
                gdi_dc *dc = static_cast<gdi_dc *>(dc_obj);
                if (__builtin_expect(gdi_get_shared(h, G_MEMDC) == dc_obj && dc->kind == 0 && dc->type == G_MEMDC && !dc->mf && !dc->print, 1))
                    return ext_select_clip_rgn_locked_ms(dc, r, mode);
            }
        }
    }
    return ext_select_clip_rgn_slow_ms(h, rgn, mode);
}
WINAPI TT_NOSP int tt_gdi::tt_SelectClipRgn(HDC h, HGDIOBJ rgn) { return tt_ExtSelectClipRgn(h, rgn, 5); }
static WINAPI int clip_rect_op_locked(gdi_dc *dc, int l, int t, int r, int b, bool exclude)
{
    if (dc->mf) tt_mf_rect(dc, exclude ? MF_EXCLUDE : MF_INTERSECT, l, t, r, b);
    RECT lr = { l, t, r, b }, d = gdi_rect_to_dev(dc, &lr);
    gdi_region tmp;
    bool axis = gdi_axis_aligned(dc);
    if (axis) {
        if (d.right > d.left && d.bottom > d.top) pixman_region32_init_rect(&tmp.r, d.left, d.top, (unsigned)(d.right - d.left), (unsigned)(d.bottom - d.top));
    } else {
        /* rotated or sheared: the rectangle's device parallelogram, filled like CreatePolygonRgn (corners rounded half away from zero) */
        const int lx[4] = { l, r, r, l }, ly[4] = { t, t, b, b };
        double px[4], py[4];
        for (int i = 0; i < 4; i++) {
            gdi_lp_to_dp(dc, lx[i], ly[i], &px[i], &py[i]);
            px[i] = round(px[i] + ((dc->s.layout & 1 /* LAYOUT_RTL */) ? 1.0 : 0.0));   /* round(): no overflow far off the surface */
            py[i] = round(py[i]);
        }
        if (!gdi_region_rows_ok(py, 4)) return 0;
        std::vector<pixman_box32_t> spans;
        const int four = 4;
        rasterize_poly(px, py, &four, 1, false, push_span, &spans, -1e300, 1e300, true);
        if (!gdi_region_from_spans(&tmp.r, spans)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    }
    bool had_clip = dc->s.clip != nullptr;
    if (!dc->s.clip) {
        dc->s.clip = new (std::nothrow) gdi_region();
        if (!dc->s.clip) return 0;
        dc->s.clip->type = G_REGION;
        if (exclude)
            pixman_region32_init_rect(&dc->s.clip->r, dc->vis.left, dc->vis.top, (unsigned)(dc->vis.right - dc->vis.left), (unsigned)(dc->vis.bottom - dc->vis.top));
    }
    bool was_rect = !had_clip || pixman_region32_n_rects(&dc->s.clip->r) == 1;
    if (exclude) pixman_region32_subtract(&dc->s.clip->r, &dc->s.clip->r, &tmp.r);
    else if (!had_clip) pixman_region32_copy(&dc->s.clip->r, &tmp.r);
    else pixman_region32_intersect(&dc->s.clip->r, &dc->s.clip->r, &tmp.r);
    /* the type of the clip region itself (a part off the surface still counts) */
    dc_fast_publish(dc);
    int type = region_type(&dc->s.clip->r);
    /* Win11 26100: IntersectClipRect emptying a non-empty 1-rect (or unset) clip reports COMPLEXREGION */
    if (type == 1 && !exclude && axis && was_rect) return 3;
    return type == 2 ? 3 : type;   /* Windows reports one rectangle as complex here */
}
static WINAPI __attribute__((noinline, cold)) int clip_rect_op_locked_ms(gdi_dc *dc, int l, int t, int r, int b, bool exclude)
{
    return clip_rect_op_locked(dc, l, t, r, b, exclude);
}
static WINAPI __attribute__((noinline, cold)) int clip_rect_op_slow(HDC h, int l, int t, int r, int b, bool exclude)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    return clip_rect_op_locked(dc, l, t, r, b, exclude);
}
static WINAPI TT_NOSP int tt_IntersectClipRect(HDC h, int l, int t, int r, int b)
{
    {
        memdc_clip_shared lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (__builtin_expect(!lk.dc, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
            gdi_dc *dc = lk.dc;
            if (__builtin_expect(rgn_dc_identity(dc) && dc->s.clip && !dc->s.clip->r.data, 1)) {
                int64_t ox = (int64_t)dc->s.vp_org.x - (int64_t)dc->s.wnd_org.x;
                int64_t oy = (int64_t)dc->s.vp_org.y - (int64_t)dc->s.wnd_org.y;
                int64_t x0 = (int64_t)(l < r ? l : r) + ox, x1 = (int64_t)(l < r ? r : l) + ox;
                int64_t y0 = (int64_t)(t < b ? t : b) + oy, y1 = (int64_t)(t < b ? b : t) + oy;
                if (x0 >= INT_MIN && x1 <= INT_MAX && y0 >= INT_MIN && y1 <= INT_MAX) {
                    pixman_box32_t &e = dc->s.clip->r.extents;
                    int32_t nx1 = e.x1 > (int32_t)x0 ? e.x1 : (int32_t)x0;
                    int32_t ny1 = e.y1 > (int32_t)y0 ? e.y1 : (int32_t)y0;
                    int32_t nx2 = e.x2 < (int32_t)x1 ? e.x2 : (int32_t)x1;
                    int32_t ny2 = e.y2 < (int32_t)y1 ? e.y2 : (int32_t)y1;
                    if (nx1 < nx2 && ny1 < ny2) {
                        e.x1 = nx1; e.y1 = ny1; e.x2 = nx2; e.y2 = ny2;
                        dc_fast_publish(dc);
                        return 3;   /* Win11 reports 1-rect clip as COMPLEXREGION here */
                    }
                }
            }
            return clip_rect_op_locked_ms(dc, l, t, r, b, false);
        }
    }
    return clip_rect_op_slow(h, l, t, r, b, false);
}
static WINAPI TT_NOSP int tt_ExcludeClipRect(HDC h, int l, int t, int r, int b)
{
    {
        memdc_clip_shared lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (__builtin_expect(!lk.dc, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
            return clip_rect_op_locked_ms(lk.dc, l, t, r, b, true);
        }
    }
    return clip_rect_op_slow(h, l, t, r, b, true);
}
static WINAPI __attribute__((noinline, cold)) int offset_clip_rgn_locked_ms(gdi_dc *dc, int x, int y)
{
    if (dc->s.clip) {
        double x0, y0, x1, y1;
        gdi_lp_to_dp(dc, 0, 0, &x0, &y0);
        gdi_lp_to_dp(dc, x, y, &x1, &y1);
        /* half away from zero; the result is the type of the clip region itself, off-surface parts included */
        pixman_region32_translate(&dc->s.clip->r, (int)lround(x1 - x0), (int)lround(y1 - y0));
        return region_type(&dc->s.clip->r);
    }
    return clip_type(dc);
}
static WINAPI __attribute__((noinline, cold)) int offset_clip_rgn_slow_ms(HDC h, int x, int y)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    return offset_clip_rgn_locked_ms(dc, x, y);
}
static WINAPI TT_NOSP int tt_OffsetClipRgn(HDC h, int x, int y)
{
    {
        memdc_clip_shared lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (__builtin_expect(!lk.dc, 0)) return 0;
            gdi_dc *dc = lk.dc;
            if (__builtin_expect(rgn_dc_identity(dc) && dc->s.clip && !dc->s.clip->r.data, 1)) {
                pixman_box32_t &e = dc->s.clip->r.extents;
                int64_t nx1 = (int64_t)e.x1 + x, nx2 = (int64_t)e.x2 + x;
                int64_t ny1 = (int64_t)e.y1 + y, ny2 = (int64_t)e.y2 + y;
                if (nx1 >= INT_MIN && nx2 <= INT_MAX && ny1 >= INT_MIN && ny2 <= INT_MAX) {
                    e.x1 = (int32_t)nx1; e.x2 = (int32_t)nx2;
                    e.y1 = (int32_t)ny1; e.y2 = (int32_t)ny2;
                    return 2;
                }
            }
            return offset_clip_rgn_locked_ms(dc, x, y);
        }
    }
    return offset_clip_rgn_slow_ms(h, x, y);
}
static WINAPI __attribute__((noinline, cold)) int get_clip_box_locked_ms(gdi_dc *dc, RECT *out)
{
    if (!out || dc->type == G_METADC) return 0;
    pixman_region32_t c; gdi_clip_region(dc, &c, !dc->whole_window);
    int t = region_type(&c);
    pixman_box32_t *e = pixman_region32_extents(&c);
    RECT box = {};
    if (t == 1) ;   /* an empty box */
    else if (gdi_axis_aligned(dc)) {   /* the two corners mapped back as they are: a mirroring scale leaves it inverted (Win11) */
        int rtl = (dc->s.layout & 1 /* LAYOUT_RTL */) ? 1 : 0;
        POINT p0 = gdi_dp_to_lp_api(dc, e->x1 - dc->origin.x - rtl, e->y1 - dc->origin.y);
        POINT p1 = gdi_dp_to_lp_api(dc, e->x2 - dc->origin.x - rtl, e->y2 - dc->origin.y);
        box = rtl ? RECT{ p1.x, p0.y, p0.x, p1.y } : RECT{ p0.x, p0.y, p1.x, p1.y };   /* the mirroring itself is undone */
    } else {   /* back to logical coordinates: the bounds of all four corners (a rotation turns the box) */
        int rtl = (dc->s.layout & 1 /* LAYOUT_RTL */) ? 1 : 0;
        RECT b = {};
        for (int i = 0; i < 4; i++) {
            POINT p = gdi_dp_to_lp_api(dc, (i & 1 ? e->x2 : e->x1) - dc->origin.x - rtl, (i & 2 ? e->y2 : e->y1) - dc->origin.y);
            if (!i) b = { p.x, p.y, p.x, p.y };
            b = { std::min(b.left, p.x), std::min(b.top, p.y), std::max(b.right, p.x), std::max(b.bottom, p.y) };
        }
        box = b;
        if (t == 2 && !gdi_axis_aligned(dc)) t = 3;   /* Win11 reports a turned box as complex */
    }
    pixman_region32_fini(&c);
    return poke_rect(out, box) ? t : 0;
}
static WINAPI __attribute__((noinline, cold)) int get_clip_box_slow(HDC h, RECT *out)
{
    if (out && !tt_mem_writable(out, sizeof *out)) return 0;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { if (TT_64) tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }   /* (WOW64 leaves the error alone) */
    return get_clip_box_locked_ms(dc, out);
}
static WINAPI TT_NOSP int tt_GetClipBox(HDC h, RECT *out)
{
    if (__builtin_expect(!out || (((uintptr_t)out & 0xFFFu) > 0xFF0u), 0))
        return get_clip_box_slow(h, out);
    {
        dc_shared_read lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (__builtin_expect(!lk.dc, 0)) { if (TT_64) tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
            gdi_dc *dc = lk.dc;
            if (__builtin_expect(dc->type == G_METADC, 0)) return 0;
            if (__builtin_expect(!dc->s.meta && rgn_dc_identity(dc) &&
                                 (!dc->visrgn || rgn_n_rects_fast(dc->visrgn) <= 1) &&
                                 (!dc->s.clip || rgn_n_rects_fast(&dc->s.clip->r) <= 1), 1)) {
                int64_t lx0 = 0, ly0 = 0, lx1 = 0, ly1 = 0;
                bool non_empty = rgn_dc_clip_rect_fast(dc, &lx0, &ly0, &lx1, &ly1);
                int t = non_empty ? 2 : 1;
                LONG bl = 0, bt = 0, br = 0, bb = 0;
                if (non_empty) {
                    int64_t dx = (int64_t)dc->s.wnd_org.x - (int64_t)dc->s.vp_org.x;
                    int64_t dy = (int64_t)dc->s.wnd_org.y - (int64_t)dc->s.vp_org.y;
                    bl = (LONG)(lx0 + dx); bt = (LONG)(ly0 + dy);
                    br = (LONG)(lx1 + dx); bb = (LONG)(ly1 + dy);
                }
                if (__builtin_expect(!tt_poke(&out->left, bl) || !tt_poke(&out->top, bt) ||
                                     !tt_poke(&out->right, br) || !tt_poke(&out->bottom, bb), 0)) return 0;
                return t;
            }
            return get_clip_box_locked_ms(dc, out);
        }
    }
    return get_clip_box_slow(h, out);
}
static tt_window *toplevel_of(tt_window *w);
static WINAPI __attribute__((noinline, cold)) int get_random_rgn_locked_ms(gdi_dc *dc, gdi_region *r, INT which, bool mirror_rtl)
{
    int ret = 0;
    switch (which) {
    case 1:   /* CLIPRGN */
        if (!dc->s.clip) return 0;
        pixman_region32_copy(&r->r, &dc->s.clip->r);
        ret = 1;
        break;
    case 2:   /* METARGN */
        if (!dc->s.meta) return 0;
        pixman_region32_copy(&r->r, &dc->s.meta->r);
        ret = 1;
        break;
    case 3:   /* APIRGN: intersection of clip and meta */
        if (!dc->s.clip && !dc->s.meta) return 0;
        if (dc->s.clip && dc->s.meta) pixman_region32_intersect(&r->r, &dc->s.clip->r, &dc->s.meta->r);
        else pixman_region32_copy(&r->r, dc->s.clip ? &dc->s.clip->r : &dc->s.meta->r);
        ret = 1;
        break;
    case 4:   /* SYSRGN: the visible area in screen coordinates */
        pixman_region32_fini(&r->r);
        if (dc->visrgn) {
            pixman_region32_init(&r->r);
            pixman_region32_copy(&r->r, dc->visrgn);
            if (dc->kind == 1 && dc->hwnd) {
                if (tt_window *w = tt_window_get(dc->hwnd)) {
                    RECT sr; tt_window_surface_rect(toplevel_of(w), &sr);
                    pixman_region32_translate(&r->r, sr.left, sr.top);
                }
            }
        } else {
            pixman_region32_init_rect(&r->r, dc->vis.left, dc->vis.top, (unsigned)(dc->vis.right - dc->vis.left), (unsigned)(dc->vis.bottom - dc->vis.top));
        }
        ret = 1;
        break;
    default:   /* an unknown code into a valid region: 0, the error untouched (Win11) */
        return 0;
    }
    if (ret == 1 && mirror_rtl && (dc->s.layout & 1 /* LAYOUT_RTL */)) {
        pixman_region32_t tmp;
        pixman_region32_init(&tmp);
        mirror_region_x(&tmp, &r->r, dc->vis.right - dc->vis.left);
        pixman_region32_copy(&r->r, &tmp);
        pixman_region32_fini(&tmp);
    }
    return ret;
}
static WINAPI __attribute__((noinline, cold)) int get_random_rgn_slow_ms(HDC h, HGDIOBJ rgn, INT which, bool mirror_rtl)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return -1; }
    gdi_region *r = get_region(rgn);
    if (!r) return -1;
    return get_random_rgn_locked_ms(dc, r, which, mirror_rtl);
}
static inline __attribute__((always_inline)) int get_random_rgn_fast(HDC h, HGDIOBJ rgn, INT which, bool mirror_rtl)
{
    {
        gdi_shared_guard_ms sg;
        if (__builtin_expect(!!sg, 1)) {
            gdi_obj *dc_obj = gdi_get_shared(h, G_DC);
            if (__builtin_expect(!dc_obj, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return -1; }
            gdi_region *r = static_cast<gdi_region *>(gdi_get_shared(rgn, G_REGION));
            if (__builtin_expect(!r, 0)) return -1;
            gdi_obj *dc_lock = dc_obj->type == G_MEMDC ? dc_obj : nullptr;
            gdi_obj_lock_ordered lk;
            lk.acquire(dc_lock, r);
            if (__builtin_expect(dc_lock && gdi_get_shared(h, G_DC) != dc_obj, 0)) {
                /* recycled concurrently: fall back to exclusive */
            } else {
                gdi_dc *dc = static_cast<gdi_dc *>(dc_obj);
                if (which == 1) {
                    if (!dc->s.clip) return 0;
                    if (!(mirror_rtl && (dc->s.layout & 1)) && !dc->s.clip->r.data && !r->r.data) {
                        r->r.extents = dc->s.clip->r.extents;
                        return 1;
                    }
                } else if (which == 2) {
                    if (!dc->s.meta) return 0;
                    if (!dc->s.meta->r.data && !r->r.data) {
                        r->r.extents = dc->s.meta->r.extents;
                        return 1;
                    }
                } else if (which == 3) {
                    if (!dc->s.clip && !dc->s.meta) return 0;
                } else if (which != 4) {
                    return 0;
                }
                return get_random_rgn_locked_ms(dc, r, which, mirror_rtl);
            }
        }
    }
    return get_random_rgn_slow_ms(h, rgn, which, mirror_rtl);
}
static WINAPI TT_NOSP int tt_GetRandomRgn(HDC h, HGDIOBJ rgn, INT which) { return get_random_rgn_fast(h, rgn, which, false); }
static WINAPI TT_NOSP int tt_GetClipRgn(HDC h, HGDIOBJ rgn) { return get_random_rgn_fast(h, rgn, 1, true); }
static WINAPI TT_NOSP int tt_GetMetaRgn(HDC h, HGDIOBJ rgn) { return get_random_rgn_fast(h, rgn, 2, false); }
static WINAPI __attribute__((noinline, cold)) int set_meta_rgn_locked_ms(gdi_dc *dc)
{
    if (dc->s.clip) {
        if (dc->s.meta) {
            pixman_region32_intersect(&dc->s.meta->r, &dc->s.meta->r, &dc->s.clip->r);
            delete dc->s.clip;
        } else {
            dc->s.meta = dc->s.clip;
        }
        dc->s.clip = nullptr;
        dc_fast_publish(dc);
    }
    return clip_type(dc);
}
static WINAPI __attribute__((noinline, cold)) int set_meta_rgn_slow_ms(HDC h)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    return set_meta_rgn_locked_ms(dc);
}
static WINAPI TT_NOSP int tt_SetMetaRgn(HDC h)
{
    {
        memdc_clip_shared lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (__builtin_expect(!lk.dc, 0)) return 0;
            return set_meta_rgn_locked_ms(lk.dc);
        }
    }
    return set_meta_rgn_slow_ms(h);
}
static WINAPI __attribute__((noinline, cold)) BOOL pt_visible_locked_ms(gdi_dc *dc, int x, int y)
{
    double dx, dy; gdi_lp_to_dp(dc, x, y, &dx, &dy);
    pixman_region32_t c; gdi_clip_region(dc, &c, !dc->whole_window);
    BOOL in = pixman_region32_contains_point(&c, (int)rnd(dx) + dc->origin.x, (int)rnd(dy) + dc->origin.y, nullptr);
    pixman_region32_fini(&c);
    return in;
}
static WINAPI __attribute__((noinline, cold)) BOOL pt_visible_slow_ms(HDC h, int x, int y)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return -1;
    return pt_visible_locked_ms(dc, x, y);
}
static WINAPI TT_NOSP BOOL tt_PtVisible(HDC h, int x, int y)
{
    {
        dc_shared_read lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (__builtin_expect(!lk.dc, 0)) return -1;
            gdi_dc *dc = lk.dc;
            if (__builtin_expect(!dc->s.meta && rgn_dc_identity(dc) &&
                                 (!dc->visrgn || rgn_n_rects_fast(dc->visrgn) <= 1) &&
                                 (!dc->s.clip || rgn_n_rects_fast(&dc->s.clip->r) <= 1), 1)) {
                int64_t lx0 = 0, ly0 = 0, lx1 = 0, ly1 = 0;
                if (!rgn_dc_clip_rect_fast(dc, &lx0, &ly0, &lx1, &ly1)) return FALSE;
                int64_t px = (int64_t)x + (int64_t)dc->s.vp_org.x - (int64_t)dc->s.wnd_org.x;
                int64_t py = (int64_t)y + (int64_t)dc->s.vp_org.y - (int64_t)dc->s.wnd_org.y;
                if (px >= INT_MIN && px <= INT_MAX && py >= INT_MIN && py <= INT_MAX &&
                    px + dc->origin.x >= INT_MIN && px + dc->origin.x <= INT_MAX &&
                    py + dc->origin.y >= INT_MIN && py + dc->origin.y <= INT_MAX)
                    return px >= lx0 && px < lx1 && py >= ly0 && py < ly1;
            }
            return pt_visible_locked_ms(dc, x, y);
        }
    }
    return pt_visible_slow_ms(h, x, y);
}
static WINAPI __attribute__((noinline, cold)) BOOL rect_visible_locked_ms(gdi_dc *dc, int32_t rl, int32_t rt, int32_t rr, int32_t rb)
{
    RECT box = { rl, rt, rr, rb };
    RECT d = gdi_rect_to_dev(dc, &box);
    pixman_box32_t b = { d.left + dc->origin.x, d.top + dc->origin.y, d.right + dc->origin.x, d.bottom + dc->origin.y };
    pixman_region32_t c; gdi_clip_region(dc, &c, !dc->whole_window);
    BOOL in = b.x2 > b.x1 && b.y2 > b.y1 && pixman_region32_contains_rectangle(&c, &b) != PIXMAN_REGION_OUT;
    pixman_region32_fini(&c);
    return in;
}
static WINAPI __attribute__((noinline, cold)) BOOL rect_visible_slow_ms(HDC h, int32_t rl, int32_t rt, int32_t rr, int32_t rb)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    return rect_visible_locked_ms(dc, rl, rt, rr, rb);
}
static WINAPI TT_NOSP BOOL tt_RectVisible(HDC h, const RECT *lr)
{
    if (__builtin_expect(!lr, 0)) return FALSE;
    uintptr_t a = (uintptr_t)lr;
    if (__builtin_expect(a + sizeof(RECT) - 1u < a, 0)) return FALSE;
    uint32_t ul, ut, ur, ub;
    if (__builtin_expect(!tt_peek_u32(&lr->left, &ul) || !tt_peek_u32(&lr->top, &ut) ||
                         !tt_peek_u32(&lr->right, &ur) || !tt_peek_u32(&lr->bottom, &ub), 0))
        return FALSE;
    int32_t rl = (int32_t)ul, rt = (int32_t)ut, rr = (int32_t)ur, rb = (int32_t)ub;
    {
        dc_shared_read lk(h);
        if (__builtin_expect(lk.ok, 1)) {
            if (__builtin_expect(!lk.dc, 0)) return FALSE;
            gdi_dc *dc = lk.dc;
            if (__builtin_expect(!dc->s.meta && rgn_dc_identity(dc) &&
                                 (!dc->visrgn || rgn_n_rects_fast(dc->visrgn) <= 1) &&
                                 (!dc->s.clip || rgn_n_rects_fast(&dc->s.clip->r) <= 1), 1)) {
                int64_t lx0 = 0, ly0 = 0, lx1 = 0, ly1 = 0;
                if (!rgn_dc_clip_rect_fast(dc, &lx0, &ly0, &lx1, &ly1)) return FALSE;
                int64_t dx = (int64_t)dc->s.vp_org.x - (int64_t)dc->s.wnd_org.x;
                int64_t dy = (int64_t)dc->s.vp_org.y - (int64_t)dc->s.wnd_org.y;
                int64_t x0 = (int64_t)(rl < rr ? rl : rr) + dx, x1 = (int64_t)(rl < rr ? rr : rl) + dx;
                int64_t y0 = (int64_t)(rt < rb ? rt : rb) + dy, y1 = (int64_t)(rt < rb ? rb : rt) + dy;
                if (x0 >= INT_MIN && x1 <= INT_MAX && y0 >= INT_MIN && y1 <= INT_MAX &&
                    x0 + dc->origin.x >= INT_MIN && x1 + dc->origin.x <= INT_MAX &&
                    y0 + dc->origin.y >= INT_MIN && y1 + dc->origin.y <= INT_MAX)
                    return x1 > x0 && y1 > y0 && x1 > lx0 && x0 < lx1 && y1 > ly0 && y0 < ly1;
            }
            return rect_visible_locked_ms(dc, rl, rt, rr, rb);
        }
    }
    return rect_visible_slow_ms(h, rl, rt, rr, rb);
}

/* ------------------------------------------------------------------ window surfaces and window DCs */

struct gdi_surface_entry {
    HWND top;
    gdi_bitmap *bmp;
    std::shared_ptr<uint8_t> backing;   /* owns bmp->mem so presents run outside gdi_lock */
    RECT pending;
    bool has_pending;
    uint64_t since;
    uint64_t seq;                       /* monotonic snapshot/resize sequence for cross-thread present ordering */
    bool drawn;                         /* something was drawn on it, it is not just the white of a new one */
};   /* damage not presented yet, since when */
namespace tt_gdi {
std::unordered_map<HWND, gdi_surface_entry> surfaces;
std::unordered_map<HWND, HDC> own_dcs;          /* CS_OWNDC windows keep their DC until DestroyWindow */
std::unordered_map<unsigned, HDC> class_dcs;    /* CS_CLASSDC classes share a DC (keyed by tt_class::serial) that survives DestroyWindow */
}
/* Off-lock window-surface draw synchronization (PIC-1a): futex words live in static storage so a
 * concurrent gdi_window_destroyed() can delete gdi_bitmap right after draw_inflight hits 0 without UAF. */
alignas(64) static uint32_t g_surface_draw_seq[64];
static inline uint32_t *surface_draw_futex(const gdi_bitmap *b)
{
    uintptr_t k = (uintptr_t)b;
    return &g_surface_draw_seq[((k >> 6) ^ (k >> 12)) & 63u];
}
WINAPI __attribute__((noinline, cold)) void tt_gdi::gdi_surface_draw_wait(gdi_bitmap *b)
{
    static __thread unsigned draw_spin_misses, draw_spin_skips;
    int base = tt_wait_spin_budget();
    if (base > 64) base = 64;
    int spin = 0;
    if (base > 0) {
        if (draw_spin_misses >= 3u) {
            if (++draw_spin_skips >= 16u) { draw_spin_skips = 0; spin = (base + 3) >> 2; }
        } else {
            draw_spin_skips = 0;
            spin = draw_spin_misses == 2u ? ((base + 3) >> 2)
                 : draw_spin_misses == 1u ? ((base + 1) >> 1) : base;
        }
    }
    for (int i = 0; i < spin; i++) {
        uint32_t v = __atomic_load_n(&b->draw_inflight, __ATOMIC_ACQUIRE);
        if ((v & ~SURFACE_DRAW_WAITED) == 0u) {
            __atomic_store_n(&b->draw_inflight, 0u, __ATOMIC_RELAXED);
            if (draw_spin_misses) draw_spin_misses--;
            return;
        }
        if (v & SURFACE_DRAW_WAITED) break;
        __builtin_ia32_pause();
    }
    if (spin > 0 && draw_spin_misses < 3u) draw_spin_misses++;
    uint32_t *fw = surface_draw_futex(b);
    tt_nosuspend_enter();   /* nested (>= 2) under gdi_lock so suspend_handler never parks us holding gdi_lock */
    for (;;) {
        uint32_t seq = __atomic_load_n(fw, __ATOMIC_ACQUIRE);
        uint32_t v = __atomic_fetch_or(&b->draw_inflight, SURFACE_DRAW_WAITED, __ATOMIC_SEQ_CST);
        if ((v & ~SURFACE_DRAW_WAITED) == 0u) break;
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_promote_nested_suspend();
        tt_futex_wait(fw, seq, nullptr);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    __atomic_store_n(&b->draw_inflight, 0u, __ATOMIC_RELAXED);
    tt_nosuspend_leave();
}
std::shared_ptr<uint8_t> tt_gdi::gdi_surface_pin_draw(gdi_bitmap *b)
{
    gdi_surface_entry *e = b ? b->surface_entry : nullptr;
    if (!e || !e->backing) return nullptr;
    tt_nosuspend_enter();   /* stays >= 1 across gdi_unlock_all() so SuspendThread cannot freeze draw_inflight > 0 */
    __atomic_fetch_add(&b->draw_inflight, 1u, __ATOMIC_ACQ_REL);
    return e->backing;
}
void tt_gdi::gdi_surface_unpin_draw(gdi_bitmap *b, std::shared_ptr<uint8_t> backing)
{
    uint32_t *fw = surface_draw_futex(b);
    backing.reset();
    if (__builtin_expect(__atomic_fetch_sub(&b->draw_inflight, 1u, __ATOMIC_SEQ_CST) == (SURFACE_DRAW_WAITED | 1u), 0)) {
        __atomic_fetch_add(fw, 1u, __ATOMIC_SEQ_CST);
        tt_futex_wake(fw, INT_MAX);
    }
    tt_nosuspend_leave();
}
static tt_window *toplevel_of(tt_window *w)
{
    for (int i = 0; w && i < 64; i++) {
        if (w->overlay && !tt_is_child(w)) { tt_window *o = tt_window_get(w->owner); if (!o) return w; w = o; continue; }   /* menus draw into their owner's surface */
        if (!tt_is_child(w) || !w->parent) return w;
        tt_window *p = tt_window_get(w->parent);
        if (!p) return w;
        w = p;
    }
    return w;
}
static void client_size(tt_window *w, int *cw, int *ch)
{
    RECT c = tt_rect_load(&w->client);
    *cw = std::max<LONG>(0, c.right - c.left);
    *ch = std::max<LONG>(0, c.bottom - c.top);
}
int tt_window_glass(const tt_window *w);   /* user32_ext.cpp */
/* exact: UpdateLayeredWindow was given the size */
static gdi_bitmap *window_surface(tt_window *top, bool create, bool exact,
                                  std::vector<std::shared_ptr<uint8_t>> *old_backings = nullptr)
{
    gdi_guard g;
    RECT sr; tt_window_surface_rect(top, &sr);   /* client area plus menu bar and scroll bars */
    int cw = sr.right - sr.left, ch = sr.bottom - sr.top;
    if (cw < 1) cw = 1;
    if (ch < 1) ch = 1;
    if (auto it = surfaces.find(top->hwnd); it != surfaces.end()) {
        gdi_surface_entry &e = it->second;
        gdi_bitmap *b = e.bmp;
        /* a minimized window keeps the picture UpdateLayeredWindow gave it (the program need not draw it again) */
        if (!exact && top->minimized && tt_window_is_ulw(top)) { cw = std::max(cw, b->w); ch = std::max(ch, b->h); }
        if (b->w != cw || b->h != ch) {   /* resized: keep what overlaps */
            int stride; size_t n;
            uint8_t *m = bitmap_size(cw, ch, 32, &stride, &n) ? (uint8_t *)calloc(1, n) : nullptr;
            if (!m) return b;   /* too big: keep the old surface (drawing is clipped to it) */
            auto nb = tt::try_wrap_shared<uint8_t>(m, free);
            if (!nb) return b;
            gdi_surface_wait_idle(b);
            for (int y = 0; y < std::min(ch, b->h); y++) memcpy(m + (long)y * stride, b->top + (long)y * b->pitch, (size_t)std::min(cw, b->w) * 4);
            if (old_backings && e.backing) old_backings->push_back(std::move(e.backing));
            e.backing = std::move(nb);
            b->mem = b->top = m; b->w = cw; b->h = ch; b->stride = b->pitch = stride;
            e.seq++;
            if (top->wl) tt_wl_set_gdi_min_seq(top->wl, e.seq);
        }
        return b;
    }
    if (!create) return nullptr;
    gdi_bitmap *b = new_bitmap(cw, ch, 32);
    if (!b) b = new_bitmap(1, 1, 32);   /* a window too big for a surface: drawing is clipped away */
    if (!b) return nullptr;
    auto bk = tt::try_wrap_shared<uint8_t>(b->mem, free);
    if (!bk) { b->mem = nullptr; b->owned = false; delete b; return nullptr; }
    b->window_surface = true; b->stock = true; b->owned = false;
    uint32_t *px = (uint32_t *)b->top, fresh = tt_window_glass(top) == 1 ? 0 : 0xFFFFFF;
    for (long i = 0; i < (long)b->w * b->h; i++) px[i] = fresh;   /* a new window is white until painted (the 1x1 fallback too: review 87 R1), one of glass is empty */
    auto [it, ins] = surfaces.emplace(top->hwnd, gdi_surface_entry{ top->hwnd, b, std::move(bk), {}, false, 0, 0, false });
    b->surface_entry = &it->second;
    return b;
}
gdi_bitmap *gdi_window_surface(tt_window *top, bool create)
{
    std::vector<std::shared_ptr<uint8_t>> dead_backings;
    return window_surface(top, create, false, &dead_backings);
}
extern "C" bool tt_gdi_is_own_dc(HDC h)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    return dc && dc->owner_kind != 0;
}
struct pending_present {
    HWND hwnd;
    struct tt_wl_window *wl;
    std::shared_ptr<uint8_t> backing;
    const uint32_t *px;
    int w, h;
    long pitch;
    RECT damage;
    bool has_damage;
    uint64_t seq;
    bool layers;   /* what shows depends on where the children are: tt_layered_compose first */
};
static void collect_present_locked(gdi_dc *dc, std::vector<pending_present> &out);
static void dispatch_presents(const std::vector<pending_present> &jobs);
static void refresh_held_dirty_locked(void);
void gdi_window_destroyed(tt_window *w);
extern "C++" void tt_gdi_window_destroyed(tt_window *w) { gdi_window_destroyed(w); }
extern "C++" void tt_gdi_class_destroyed(unsigned serial)
{
    gdi_guard g;
    if (auto it = class_dcs.find(serial); it != class_dcs.end()) {
        if (gdi_dc *dc = gdi_get_dc(it->second)) {
            bool was_dirty = dc->has_dirty;
            dc->has_dirty = false;
            dc_free(dc);
            if (was_dirty) refresh_held_dirty_locked();
        }
        class_dcs.erase(it);
    }
}
void gdi_window_destroyed(tt_window *w)
{
    std::vector<pending_present> jobs;
    std::shared_ptr<uint8_t> dead_backing;
    {
        gdi_guard g;
        if (auto it = surfaces.find(w->hwnd); it != surfaces.end())
            gdi_surface_wait_idle(it->second.bmp);
        if (tt_window *top = toplevel_of(w); top && top->hwnd != w->hwnd)
            if (auto it = surfaces.find(top->hwnd); it != surfaces.end())
                gdi_surface_wait_idle(it->second.bmp);
        bool any_dirty = false;
        auto flush_or_clear_dirty = [&](gdi_dc *dc) {
            if (!dc->has_dirty) return;
            any_dirty = true;
            if (dc->surface && dc->surface->window_surface &&
                dc->surface->surface_entry && dc->surface->surface_entry->top != w->hwnd) {
                if (tt_window *top_w = tt_window_get(dc->surface->surface_entry->top); top_w && !top_w->destroyed)
                    collect_present_locked(dc, jobs);
            }
            dc->has_dirty = false;
        };
        if (auto it = own_dcs.find(w->hwnd); it != own_dcs.end()) {
            if (gdi_dc *dc = gdi_get_dc(it->second)) {
                flush_or_clear_dirty(dc);
                dc_free(dc);
            }
            own_dcs.erase(it);
        }
        for (const auto &e : class_dcs) if (gdi_dc *dc = gdi_get_dc(e.second); dc && dc->hwnd == w->hwnd) {
            flush_or_clear_dirty(dc);
            dc->hwnd = nullptr; dc->surface = default_bitmap; dc->in_paint = false;
            dc->dcex_rgn = nullptr; dc->dcex_flags = 0;
            dc->clear_paint_rgn();
            if (dc->visrgn) { pixman_region32_fini(dc->visrgn); delete dc->visrgn; dc->visrgn = nullptr; }
        }
        /* free same-thread cache DCs belonging to the destroyed window (Windows invalidates active cache DCs on DestroyWindow);
         * detach cross-thread racing DCs so concurrent GetClipBox sees NULLREGION instead of ERROR */
        pthread_t cur_thr = pthread_self();
        std::vector<gdi_dc *> dead_cache;
        for (gdi_dc *dc = win_dc_head; dc; dc = dc->win_dc_next) {
            if (dc->hwnd == w->hwnd) {
                flush_or_clear_dirty(dc);
                if (pthread_equal(dc->owner_thread, cur_thr)) dead_cache.push_back(dc);
                else {
                    dc->hwnd = nullptr; dc->surface = default_bitmap; dc->in_paint = false;
                    dc->clear_paint_rgn();
                    if (dc->visrgn) pixman_region32_clear(dc->visrgn);
                }
            }
        }
        for (gdi_dc *dc : dead_cache) dc_free(dc);
        if (any_dirty) refresh_held_dirty_locked();
        if (auto it = surfaces.find(w->hwnd); it != surfaces.end()) {
            /* a DC another thread got before the window went (GetDCEx, not yet released) draws into nothing from now
             * on (bug: it kept the freed surface; GetClipBox read it, tests/repaint.c's update race under make asan) */
            gdi_bitmap *bmp = it->second.bmp;
            for (gdi_dc *dc = win_dc_head; dc; dc = dc->win_dc_next)
                if (dc->surface == bmp) dc->surface = default_bitmap;
            bmp->surface_entry = nullptr;
            dead_backing = std::move(it->second.backing);
            delete bmp;
            surfaces.erase(it);
        }
    }
    dead_backing.reset();
    if (!jobs.empty()) dispatch_presents(jobs);
}
/* point a window DC at the window's place in its toplevel's surface, clipped as Windows clips it:
 * inside the ancestors' client areas, without the children (DCX_CLIPCHILDREN) and the siblings above
 * (DCX_CLIPSIBLINGS) */
extern "C" bool tt_is_window_update_locked(HWND h);
enum { DCX_WINDOW_ = 0x1, DCX_CLIPCHILDREN_ = 0x8, DCX_CLIPSIBLINGS_ = 0x10, DCX_EXCLUDERGN_ = 0x40, DCX_INTERSECTRGN_ = 0x80,
       DCX_INTERSECTUPDATE_ = 0x200, DCX_LOCKWINDOWUPDATE_ = 0x400, DCX_USESTYLE_ = 0x10000,
       DCX_ULW_ = 0x40000000, DCX_ULW_SIZE_ = 0x20000000 /* ours: tt_gdi_ulw_dc */ };
extern bool tt_window_draws_nowhere(tt_window *w), tt_window_hidden_layer(tt_window *w, bool parent_none, pixman_region32_t *layers);   /* user32_ext.cpp */
extern void tt_layered_compose(tt_window *w);
static bool place_window_dc(gdi_dc *dc, DWORD flags,
                            std::vector<std::shared_ptr<uint8_t>> *old_backings = nullptr)
{
    tt_window *w = tt_window_get(dc->hwnd);
    if (!w) return false;
    tt_window *top = toplevel_of(w);
    gdi_bitmap *surf = window_surface(top, true, (flags & DCX_ULW_SIZE_) && w == top, old_backings);
    if (!surf) { if (!dc->surface) dc->surface = default_bitmap; return false; }
    dc->surface = surf;
    gdi_surface_wait_idle(dc->surface);
    RECT sr; tt_window_surface_rect(top, &sr);
    LONG cx, cy; tt_window_client_origin(w, &cx, &cy);   /* screen coordinates, through every ancestor */
    int cw, ch; client_size(w, &cw, &ch);
    tt_window *pw_win = nullptr;
    if (!dc->whole_window && w->parent && (w->style & 0x40000000 /* WS_CHILD */) &&
        ((flags & 0x20 /* DCX_PARENTCLIP */) || ((flags & DCX_USESTYLE_) && w->cls && (w->cls->style & 0x80 /* CS_PARENTDC */)))) {
        pw_win = tt_window_get(w->parent);
        for (int d = 0; d < 64 && pw_win && pw_win->parent && (pw_win->style & 0x40000000 /* WS_CHILD */) &&
             pw_win->cls && (pw_win->cls->style & 0x80 /* CS_PARENTDC */); d++) {
            tt_window *up = tt_window_get(pw_win->parent);
            if (!up) break;
            pw_win = up;
        }
    }
    if (dc->whole_window) {
        RECT wc = tt_rect_load(&w->client), wr = tt_rect_load(&w->rect);
        dc->origin = { cx - wc.left - sr.left, cy - wc.top - sr.top };
        dc->vis = { 0, 0, wr.right - wr.left, wr.bottom - wr.top };
    } else if (pw_win) {
        dc->origin = { cx - sr.left, cy - sr.top };
        LONG px, py; tt_window_client_origin(pw_win, &px, &py);
        int pw, ph; client_size(pw_win, &pw, &ph);
        dc->vis = { px - cx, py - cy, px - cx + pw, py - cy + ph };
    } else {
        dc->origin = { cx - sr.left, cy - sr.top };
        dc->vis = { 0, 0, cw, ch };
    }
    if (flags & DCX_USESTYLE_) {
        flags &= ~(DWORD)(DCX_CLIPCHILDREN_ | DCX_CLIPSIBLINGS_);
        if (w->style & 0x04000000 /* WS_CLIPSIBLINGS */) flags |= DCX_CLIPSIBLINGS_;
        if (!dc->whole_window && (w->style & 0x02000000 /* WS_CLIPCHILDREN */)) flags |= DCX_CLIPCHILDREN_;
    }
    if (!dc->visrgn) {
        dc->visrgn = new (std::nothrow) pixman_region32_t;
        if (!dc->visrgn) return false;
        pixman_region32_init(dc->visrgn);
    }
    pixman_region32_fini(dc->visrgn);
    if (w->overlay && !tt_is_child(w)) {   /* a menu drawn into its owner's surface: its own rectangle */
        pixman_region32_init_rect(dc->visrgn, dc->origin.x + dc->vis.left, dc->origin.y + dc->vis.top, (unsigned)std::max(0L, (long)(dc->vis.right - dc->vis.left)), (unsigned)std::max(0L, (long)(dc->vis.bottom - dc->vis.top)));
    } else if (pw_win) {
        tt_window_visible_region(pw_win, false, false, (pw_win->style & 0x04000000) != 0, dc->visrgn);
    } else tt_window_visible_region(w, dc->whole_window, flags & DCX_CLIPCHILDREN_, flags & DCX_CLIPSIBLINGS_, dc->visrgn);
    /* a window UpdateLayeredWindow shows has no surface to paint on: drawing into it (WM_PAINT, GetDC) does
     * not show, as on Windows (bug, topic 99: a WM_PAINT painted over the picture it had been handed) */
    bool ulw = dc->dcex_flags & DCX_ULW_;
    if ((tt_window_is_ulw(top) && !(ulw && w == top)) || (!ulw && tt_window_draws_nowhere(w))) pixman_region32_clear(dc->visrgn);
    if (!(flags & DCX_LOCKWINDOWUPDATE_) && tt_is_window_update_locked(w->hwnd)) pixman_region32_clear(dc->visrgn);
    if ((flags & DCX_INTERSECTUPDATE_) && !dc->whole_window) {   /* the update region (client coordinates) */
        pixman_region32_t u; pixman_region32_init(&u);
        tt_window_copy_update(w, &u);   /* not w->update itself: user32 changes and frees it under its lock */
        pixman_region32_translate(&u, dc->origin.x, dc->origin.y);
        pixman_region32_intersect(dc->visrgn, dc->visrgn, &u);
        pixman_region32_fini(&u);
    }
    if (dc->dcex_rgn && (dc->dcex_flags & (DCX_INTERSECTRGN_ | DCX_EXCLUDERGN_))) {
        if (gdi_region *r = get_region(dc->dcex_rgn)) {
            pixman_region32_t u; pixman_region32_init(&u);
            pixman_region32_copy(&u, &r->r);
            /* GetDCEx clip region is in screen coordinates; visrgn is in toplevel surface coordinates */
            pixman_region32_translate(&u, -sr.left, -sr.top);
            if (dc->dcex_flags & DCX_INTERSECTRGN_) pixman_region32_intersect(dc->visrgn, dc->visrgn, &u);
            else pixman_region32_subtract(dc->visrgn, dc->visrgn, &u);
            pixman_region32_fini(&u);
        }
    }
    if (dc->in_paint && dc->has_paint_rgn && !dc->whole_window) {
        pixman_region32_t pr; pixman_region32_init(&pr);
        pixman_region32_copy(&pr, &dc->paint_rgn_buf);
        pixman_region32_translate(&pr, dc->origin.x, dc->origin.y);
        pixman_region32_intersect(dc->visrgn, dc->visrgn, &pr);
        pixman_region32_fini(&pr);
    }
    if (dc->handle) dc_fast_publish(dc);
    return true;
}
/* Presentation. A window DC's drawing reaches the screen when it is released, but not while user32
 * paints a batch (the WM_PAINTs a thread retrieves one after the other, RDW_UPDATENOW, UpdateWindow):
 * then the damage collects per toplevel and goes out once, when the batch ends. Like DWM, which
 * composes finished frames, the screen never shows a parent erased and drawn over its children before
 * they paint again. A batch that runs longer than a frame presents anyway. */
static tt::FiberVal<int> defer_depth;
static uint64_t mono_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000; }
static void collect_surface_locked(gdi_surface_entry &e, std::vector<pending_present> &out)
{
    if (!e.has_pending) return;
    tt_window *top = tt_window_get(e.top);
    if (!top) { e.has_pending = false; return; }
    if (!tt::try_vec_grow(out, out.size() + 1u)) return;
    e.has_pending = false;
    gdi_bitmap *b = e.bmp;
    gdi_surface_wait_idle(b);
    e.seq++;
    out.push_back({ top->hwnd, top->wl, e.backing, (const uint32_t *)b->top, b->w, b->h, b->pitch / 4, e.pending, true, e.seq,
                    (top->exstyle & 0x280000u /* WS_EX_LAYERED | WS_EX_NOREDIRECTIONBITMAP */) || (top->ulw_flags & 0xC0 /* W_F_SHEET | W_F_BLUR */) });
}
static void dispatch_presents(const std::vector<pending_present> &jobs)
{
    for (const pending_present &j : jobs) {
        const RECT *dmg = j.has_damage ? &j.damage : NULL;
        if (!j.wl) {   /* a child of another process's window: its frames go there (xembed.cpp) */
            tt_xembed_present(j.hwnd, j.px, j.w, j.h, j.pitch, dmg);
            continue;
        }
        if (__builtin_expect(tt_debug > 1, 0) && dmg) {
            extern bool tt_trace_budget(unsigned *n, const char *what);
            static unsigned present_n;
            if (tt_trace_budget(&present_n, "GDI present"))
                TT_TRACE("present %p %dx%d dirty %ld,%ld-%ld,%ld\n", j.hwnd, j.w, j.h, (long)dmg->left, (long)dmg->top, (long)dmg->right, (long)dmg->bottom);
        }
        /* only its layered children show, or they are what is opaque on glass: where they are now */
        if (j.layers) if (tt_window *t = tt_window_get(j.hwnd); t && (tt_window_hidden_layer(t, false, NULL) || (t->ulw_flags & 0xC0))) tt_layered_compose(t);
        tt_wl_present_surface(j.wl, j.px, j.w, j.h, j.pitch, dmg, j.seq);
    }
}
static void collect_present_locked(gdi_dc *dc, std::vector<pending_present> &out)
{
    if (!dc->has_dirty || !dc->surface || !dc->surface->window_surface) return;
    dc->has_dirty = false;
    gdi_surface_entry *e = dc->surface->surface_entry;
    if (!e) return;
    e->drawn = true;
    if (!e->has_pending) { e->pending = dc->dirty; e->has_pending = true; e->since = mono_ms(); }
    else {
        e->pending.left = std::min(e->pending.left, dc->dirty.left); e->pending.top = std::min(e->pending.top, dc->dirty.top);
        e->pending.right = std::max(e->pending.right, dc->dirty.right); e->pending.bottom = std::max(e->pending.bottom, dc->dirty.bottom);
    }
    if (defer_depth.get() > 0 && mono_ms() - e->since < 16) return;
    collect_surface_locked(*e, out);
}
/* xembed.cpp (a native thread): a buffer came back to an embedded child with frames still pending, or it is visible
 * again. One that never drew has nothing to show (bug: a browser's window became a white sheet below the round corners
 * of its page when the launcher was hidden and shown) */
void tt_gdi_embed_reflush(HWND e)
{
    pending_present job = {};
    bool found = false;
    {
        gdi_guard g;
        if (auto it = surfaces.find(e); it != surfaces.end() && it->second.drawn) {
            gdi_surface_entry &x = it->second;
            gdi_bitmap *b = x.bmp;
            gdi_surface_wait_idle(b);
            job = { e, NULL, x.backing, (const uint32_t *)b->top, b->w, b->h, b->pitch / 4, {}, false };
            found = true;
        }
    }
    if (found) tt_xembed_present(job.hwnd, job.px, job.w, job.h, job.pitch, NULL);
}
/* A window became glass or opaque again: its picture goes to the compositor once more. Nothing drawn yet: Windows shows
 * what is behind such a window, not white (sweep180, q1440.tree.top_level.*.window_does_not_paint) */
void tt_gdi_window_glass(HWND h, bool see_through)
{
    std::vector<pending_present> jobs;
    {
        gdi_guard g;
        auto it = surfaces.find(h);
        if (it == surfaces.end()) return;
        gdi_surface_entry &e = it->second;
        gdi_bitmap *b = e.bmp;
        gdi_surface_wait_idle(b);
        if (!e.drawn) { std::fill_n((uint32_t *)b->top, (size_t)b->w * b->h, see_through ? 0u : 0xFFFFFFu); return; }   /* (as window_surface) */
        e.pending = { 0, 0, b->w, b->h };
        if (!e.has_pending) { e.has_pending = true; e.since = mono_ms(); }
        if (defer_depth.get() > 0) return;   /* (goes out with the batch) */
        collect_surface_locked(e, jobs);
    }
    dispatch_presents(jobs);
}
void tt_gdi_flush(void)
{
    std::vector<pending_present> jobs;
    {
        gdi_guard g;
        for (auto &kv : surfaces) collect_surface_locked(kv.second, jobs);
    }
    dispatch_presents(jobs);
}
/* a new gamma ramp (gamma.h): the picture of every window goes to the compositor again */
extern void tt_wl_recompose(struct tt_wl_window *ww);
void tt_gdi_gamma_changed(void)
{
    std::vector<pending_present> jobs;
    {
        gdi_guard g;
        for (auto &kv : surfaces) {
            gdi_surface_entry &e = kv.second;
            if (!e.drawn || !e.bmp) continue;
            e.pending = { 0, 0, e.bmp->w, e.bmp->h };
            e.has_pending = true;
            collect_surface_locked(e, jobs);
        }
    }
    for (const pending_present &j : jobs) tt_wl_recompose(j.wl);
    dispatch_presents(jobs);
}
int tt_gdi_test_presents(HWND top) { gdi_guard g; auto it = surfaces.find(top); return it == surfaces.end() ? 0 : (int)it->second.seq; }   /* (test hook) */
void tt_gdi_defer(bool on)
{
    if (on) { defer_depth.inc(); return; }
    int d = defer_depth.get();
    if (d > 0) {
        defer_depth.set(d - 1);
        if (d == 1) tt_gdi_flush();
    }
}
/* region handles for user32 (InvalidateRgn, RedrawWindow, GetUpdateRgn) */
bool tt_gdi_region_get(HANDLE rgn, pixman_region32_t *out)
{
    gdi_guard g;
    gdi_region *r = get_region(rgn);
    if (!r) return false;
    pixman_region32_copy(out, &r->r);
    return true;
}
bool tt_gdi_region_set(HANDLE rgn, const pixman_region32_t *in)
{
    gdi_guard g;
    gdi_region *r = get_region(rgn);
    if (!r) return false;
    pixman_region32_copy(&r->r, (pixman_region32_t *)in);
    return true;
}
extern void tt_user_ensure_gui_thread(void);
extern bool tt_caret_info(HWND *h, RECT *r, bool *visible);   /* stdctrls.cpp */
static inline void gdi_ensure_gui_thread(void)
{
    if (__builtin_expect(!tt_thread_has_teb(), 0)) return;
    tt_thread *me = tt_current();
    if (__builtin_expect(me != nullptr && !__atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE), 0))
        tt_user_ensure_gui_thread();
}
static __attribute__((noinline)) HDC window_dc_sysv(HWND hwnd, bool whole, DWORD flags = DCX_USESTYLE_)
{
    gdi_ensure_gui_thread();
    auto get_desktop = TT_BUILTIN_FN("user32", GetDesktopWindow, HWND);
    HWND desk = get_desktop ? get_desktop() : nullptr;
    std::vector<pending_present> jobs;
    std::vector<std::shared_ptr<uint8_t>> dead_backings;
    HDC ret = nullptr;
    {
        gdi_guard g;
        if (!hwnd || (desk && hwnd == desk)) {
            HDC h = screen_dc(2);
            if (gdi_dc *dc = gdi_get_dc(h)) dc->desktop = true;
            return h;
        }
        tt_window *w = tt_window_get(hwnd);
        if (!w) {
            if (tt_xwin_owner(hwnd, nullptr)) {
                gdi_dc *dc = new_dc(1);
                if (!dc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
                dc->hwnd = hwnd; dc->whole_window = whole;
                dc->owner_thread = pthread_self();
                return (HDC)gdi_add(dc);
            }
            tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            return nullptr;
        }
        bool is_own = !whole && w->cls && (w->cls->style & 0x20);   /* CS_OWNDC */
        bool is_cls = !whole && !is_own && w->cls && (w->cls->style & 0x40);   /* CS_CLASSDC */
        bool rtl = (w->exstyle & 0x400000u /* WS_EX_LAYOUTRTL */) != 0;
        if (is_own) {
            if (auto it = own_dcs.find(hwnd); it != own_dcs.end()) {
                if (gdi_dc *dc = gdi_get_dc(it->second)) {
                    if (!(flags & DCX_LOCKWINDOWUPDATE_)) dc->dcex_flags &= ~DCX_LOCKWINDOWUPDATE_;
                    if (rtl) dc->s.layout |= 1 /* LAYOUT_RTL */;
                    if (!dc->in_paint) place_window_dc(dc, flags, &dead_backings);
                    return it->second;
                }
            }
        }
        if (is_cls) {
            if (auto it = class_dcs.find(w->cls->serial); it != class_dcs.end()) {
                if (gdi_dc *dc = gdi_get_dc(it->second)) {
                    if (dc->hwnd != hwnd) {
                        bool was_dirty = dc->has_dirty;
                        collect_present_locked(dc, jobs);
                        dc->has_dirty = false;
                        if (was_dirty) refresh_held_dirty_locked();
                        dc->dcex_rgn = nullptr; dc->dcex_flags = 0; dc->in_paint = false;
                        dc->clear_paint_rgn();
                    }
                    if (!(flags & DCX_LOCKWINDOWUPDATE_)) dc->dcex_flags &= ~DCX_LOCKWINDOWUPDATE_;
                    dc->hwnd = hwnd; dc->whole_window = false;
                    if (rtl) dc->s.layout |= 1 /* LAYOUT_RTL */;
                    if (!dc->in_paint) place_window_dc(dc, flags, &dead_backings);
                    ret = it->second;
                }
            }
        }
        if (!ret) {
            gdi_dc *dc = new_dc(1);
            if (!dc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            dc->hwnd = hwnd; dc->whole_window = whole;
            dc->owner_thread = pthread_self();
            dc->owner_kind = is_own ? 1 : is_cls ? 2 : 0;
            dc->dcex_flags = flags & DCX_ULW_;
            if (rtl) dc->s.layout |= 1 /* LAYOUT_RTL */;
            if (!place_window_dc(dc, flags, &dead_backings)) { dc_free(dc); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            HDC h = (HDC)gdi_add(dc);
            if (h) {
                if (is_own) own_dcs[hwnd] = h;
                else if (is_cls) class_dcs[w->cls->serial] = h;
            }
            ret = h;
        }
    }
    if (!jobs.empty()) dispatch_presents(jobs);
    return ret;
}
extern "C" void tt_gdi_window_resized(HWND hwnd)
{
    std::vector<std::shared_ptr<uint8_t>> dead_backings;
    gdi_guard g;
    if (auto it = surfaces.find(hwnd); it != surfaces.end())
        gdi_surface_wait_idle(it->second.bmp);
    /* Re-place active window DCs on resize: keeps the surface valid, preserves explicit BeginPaint
     * update clip (dce.c:417), and lets full-client BeginPaint expand to the new client rect (dce.c:428). */
    for (gdi_dc *dc = win_dc_head; dc; dc = dc->win_dc_next)
        if (dc->hwnd == hwnd) place_window_dc(dc, DCX_USESTYLE_ | (dc->dcex_flags & DCX_LOCKWINDOWUPDATE_), &dead_backings);
}
extern "C" void tt_gdi_lock_update_changed(HWND hwnd)
{
    std::vector<std::shared_ptr<uint8_t>> dead_backings;
    gdi_guard g;
    for (gdi_dc *dc = win_dc_head; dc; dc = dc->win_dc_next) {
        if (!dc->hwnd) continue;
        HWND cur = dc->hwnd;
        bool match = false;
        for (int d = 0; cur && d < 64; d++) {
            if (cur == hwnd) { match = true; break; }
            tt_window *tw = tt_window_get(cur);
            if (!tw) break;
            cur = tw->parent;
        }
        if (match) place_window_dc(dc, DCX_USESTYLE_ | (dc->dcex_flags & DCX_LOCKWINDOWUPDATE_), &dead_backings);
    }
}
static WINAPI __attribute__((noinline)) HDC window_dc(HWND hwnd, bool whole, DWORD flags = DCX_USESTYLE_)
{
    return window_dc_sysv(hwnd, whole, flags);
}
static WINAPI TT_NOSP HDC tt_GetDC(HWND h) { return window_dc(h, false, DCX_USESTYLE_); }
static WINAPI TT_NOSP HDC tt_GetWindowDC(HWND h) { return window_dc(h, true, DCX_USESTYLE_); }
/* user32_ext.cpp: the DC UpdateLayeredWindow draws the picture with, the only one that draws on such a window. A mark on
 * the DC (bug: one on the window let other threads' DCs draw over the picture, and a resize meanwhile lost it) */
HDC tt_gdi_ulw_dc(HWND h, bool size) { return window_dc_sysv(h, true, DCX_USESTYLE_ | DCX_ULW_ | (size ? DCX_ULW_SIZE_ : 0)); }
static WINAPI __attribute__((noinline, cold)) void get_dc_ex_apply_clip(HDC h_dc, HGDIOBJ clip, DWORD flags)
{
    std::vector<std::shared_ptr<uint8_t>> dead_backings;
    gdi_guard g;
    if (gdi_dc *dc = gdi_get_dc(h_dc)) {
        if (flags & (DCX_INTERSECTRGN_ | DCX_EXCLUDERGN_)) {
            if (dc->dcex_rgn && dc->dcex_rgn != clip) {
                if (gdi_obj *o = gdi_get(dc->dcex_rgn)) destroy(o);
            }
            if (clip && clip != (HGDIOBJ)(uintptr_t)1 && get_region(clip)) {
                dc->dcex_rgn = clip;
                dc->dcex_flags = (dc->dcex_flags & DCX_LOCKWINDOWUPDATE_) | (flags & (DCX_INTERSECTRGN_ | DCX_EXCLUDERGN_));
            } else {
                dc->dcex_rgn = nullptr;
                dc->dcex_flags &= DCX_LOCKWINDOWUPDATE_;
            }
        }
        if (flags & DCX_LOCKWINDOWUPDATE_) dc->dcex_flags |= DCX_LOCKWINDOWUPDATE_;
        else dc->dcex_flags &= ~DCX_LOCKWINDOWUPDATE_;
        if (dc->hwnd) place_window_dc(dc, flags, &dead_backings);
    }
}
static WINAPI TT_NOSP HDC tt_GetDCEx(HWND h, HGDIOBJ clip, DWORD flags)
{
    flags &= ~(DCX_ULW_ | DCX_ULW_SIZE_);
    HDC h_dc = window_dc(h, (flags & DCX_WINDOW_) != 0, flags);
    if (__builtin_expect(h_dc && (flags & (DCX_INTERSECTRGN_ | DCX_EXCLUDERGN_ | DCX_LOCKWINDOWUPDATE_)), 0))
        get_dc_ex_apply_clip(h_dc, clip, flags);
    return h_dc;
}
static void refresh_held_dirty_locked(void);
static __attribute__((noinline)) int release_dc_sysv(HWND hwnd, HDC h)
{
    std::vector<pending_present> jobs;
    std::vector<std::shared_ptr<uint8_t>> dead_backings;
    int ret = 0;
    bool recorder = false;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(h);
        gdi_obj *o = dc ? nullptr : gdi_get(h);
        if (dc ? dc->type == G_METADC || dc->type == G_ENHMETADC : o && (o->type == G_METAFILE || o->type == G_ENHMETAFILE)) {
            tt_set_last_error(1425 /* ERROR_DC_NOT_FOUND */);
            recorder = dc && dc->type == G_ENHMETADC;
        }
        if (!dc) {
            /* Win11 26100 (S142-WO-26): ReleaseDC(NULL, invalid_hdc) sets ERROR_DC_NOT_FOUND */
            if (!hwnd) tt_set_last_error(1425 /* ERROR_DC_NOT_FOUND */);
            return 0;
        }
        bool was_dirty = dc->has_dirty;
        collect_present_locked(dc, jobs);
        if (was_dirty) refresh_held_dirty_locked();
        if (dc->kind == 1 || dc->kind == 2) {   /* memory DCs are deleted with DeleteDC */
            bool is_own = dc->owner_kind != 0;
            if (is_own) {
                dc->dcex_flags &= ~DCX_LOCKWINDOWUPDATE_;
                if (dc->hwnd && !dc->in_paint) place_window_dc(dc, DCX_USESTYLE_, &dead_backings);
            }
            if (dc->kind == 1 && !dc->hwnd) {
                if (!is_own) dc_free(dc);   /* reclaim detached cross-thread cache DC */
                return 0;                   /* window destroyed */
            }
            if (!is_own) dc_free(dc);
            ret = 1;
        }
    }
    if (recorder) tt_DeleteObject(h);   /* gone all the same (sweep118, metafile.enh_metafile_dc.ReleaseDC) */
    dispatch_presents(jobs);
    return ret;
}
static WINAPI __attribute__((noinline)) int release_dc_impl(HWND hwnd, HDC h)
{
    return release_dc_sysv(hwnd, h);
}
static WINAPI TT_NOSP int tt_ReleaseDC(HWND hwnd, HDC h)
{
    if (__builtin_expect(!h, 0)) return 0;
    return release_dc_impl(hwnd, h);
}
/* Exact G_DC lookup under gdi_shared_guard: only G_DC (never G_MEMDC/G_METADC/G_ENHMETADC) can have
 * kind==1 or desktop==true, and G_DC is only ever mutated/destroyed under exclusive gdi_lock(). */
static inline __attribute__((always_inline)) gdi_dc *gdi_get_shared_windc(HDC h)
{
    uint32_t v = (uint32_t)(uintptr_t)h, i = v & 0xFFFFu;
    if (__builtin_expect(!i, 0)) return nullptr;
    const gdi_slot &sl = gdi_slots[i];
    uint32_t meta = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE);
    if (__builtin_expect((meta >> 16) != (v >> 16) || (int)(meta & 0xFFu) != G_DC, 0)) return nullptr;
    return static_cast<gdi_dc *>(__atomic_load_n(&sl.obj, __ATOMIC_ACQUIRE));
}
HWND tt_gdi_dc_window(HDC h);
HWND tt_gdi_dc_window(HDC h) { gdi_shared_guard g; gdi_dc *dc = gdi_get_shared_windc(h); return dc && dc->kind == 1 ? dc->hwnd : nullptr; }   /* opengl.cpp */
/* the window a DC draws into; GetDC(NULL)'s screen DC belongs to the desktop window as on Windows
 * (ANGLE rejects a native display whose DC has no window: Chromium's GPU process then had no EGL) */
static WINAPI __attribute__((noinline, cold)) HWND window_from_dc_desktop(void)
{
    return ((HWND (WINAPI *)(void))GDIRGN_CACHED_BUILTIN("user32", "GetDesktopWindow"))();
}
static WINAPI TT_NOSP HWND tt_WindowFromDC(HDC h)
{
    bool desktop = false;
    HWND w = nullptr;
    {
        gdi_shared_guard_ms g;
        gdi_dc *dc = gdi_get_shared_windc(h);
        if (dc) { desktop = dc->desktop; w = dc->kind == 1 ? dc->hwnd : nullptr; }
    }
    return __builtin_expect(desktop, 0) ? window_from_dc_desktop() : w;
}
typedef struct { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore, fIncUpdate; BYTE rgbReserved[32]; } PAINTSTRUCT_;
void tt_window_painted(void);   /* user32.cpp */
struct paint_caret_key {
    HDC dc;
    uint64_t tid;
    bool operator==(const paint_caret_key &o) const { return dc == o.dc && tid == o.tid; }
};
struct paint_caret_key_hash {
    size_t operator()(const paint_caret_key &k) const {
        size_t h1 = std::hash<void *>{}(k.dc);
        size_t h2 = std::hash<uint64_t>{}(k.tid);
        return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
    }
};
struct paint_caret_entry { HWND wnd; HWND caret_hwnd; };
struct paint_caret_slot {
    paint_caret_entry top;
    std::vector<paint_caret_entry> extra;   /* non-empty only on nested BeginPaint for the same (dc, tid) */
};
static std::unordered_map<paint_caret_key, paint_caret_slot, paint_caret_key_hash> paint_carets;
static uint32_t paint_carets_n = 0;
static size_t paint_carets_prune_at = 32;
static void paint_carets_prune_locked()
{
    for (auto it = paint_carets.begin(); it != paint_carets.end(); ) {
        auto &ex = it->second.extra;
        if (!ex.empty()) {
            ex.erase(std::remove_if(ex.begin(), ex.end(),
                [](const paint_caret_entry &e) { return !tt_window_get(e.wnd); }), ex.end());
        }
        if (!tt_window_get(it->second.top.wnd)) {
            if (!ex.empty()) {
                it->second.top = ex.front();
                ex.erase(ex.begin());
                ++it;
            } else {
                it = paint_carets.erase(it);
            }
        } else {
            ++it;
        }
    }
    paint_carets_prune_at = std::max<size_t>(32u, paint_carets.size() * 2u);
}
static HWND parent_of_hwnd(HWND h)
{
    tt_window *tw = tt_window_get(h);
    return tw ? tw->parent : nullptr;
}
static bool hwnd_is_self_or_descendant(HWND root, HWND h)
{
    HWND slow = h, fast = h;
    while (fast) {
        if (fast == root) return true;
        fast = parent_of_hwnd(fast);
        if (!fast) return false;
        if (fast == root) return true;
        fast = parent_of_hwnd(fast);
        slow = parent_of_hwnd(slow);
        if (fast && fast == slow) return false;   /* cycle guard, zero artificial depth cap */
    }
    return false;
}
/* Win11 26100: BeginPaint hides the calling thread's caret if owned by h (or a child), EndPaint restores it,
 * preserving LastError and any caller-applied HideCaret nesting count. */
static void paint_caret_hide(HWND h, HDC dc)
{
    if (!tt_thread_has_teb() || !dc) return;
    tt_thread *me = tt_current();
    if (!me) return;
    HWND ch = nullptr; RECT cr = {}; bool vis = false;
    if (!tt_caret_info(&ch, &cr, &vis) || !hwnd_is_self_or_descendant(h, ch)) return;
    DWORD saved_err = tt_get_last_error();
    auto hide_fn = TT_BUILTIN_FN("user32", HideCaret, BOOL, HWND);
    BOOL hid = hide_fn ? hide_fn(ch) : FALSE;
    tt_set_last_error(saved_err);
    if (!hid) return;
    bool stored = false;
    {
        gdi_guard g;
        if (__builtin_expect(paint_carets.size() >= paint_carets_prune_at, 0))
            paint_carets_prune_locked();
        paint_caret_key key{ dc, me->serial };
        auto it = paint_carets.find(key);
        if (it != paint_carets.end()) {
            if (tt::try_vec_grow(it->second.extra, it->second.extra.size() + 1u)) {
                it->second.extra.push_back({ h, ch });
                stored = true;
            }
        } else if (tt::try_hash_insert_probe(paint_carets)) {
            paint_carets.emplace(key, paint_caret_slot{ { h, ch }, {} });
            stored = true;
        }
        __atomic_store_n(&paint_carets_n, (uint32_t)paint_carets.size(), __ATOMIC_RELEASE);
    }
    if (__builtin_expect(!stored, 0)) {
        DWORD err2 = tt_get_last_error();
        if (auto show_fn = TT_BUILTIN_FN("user32", ShowCaret, BOOL, HWND)) show_fn(ch);
        tt_set_last_error(err2);
    }
}
static void paint_caret_restore(HDC dc)
{
    if (__builtin_expect(__atomic_load_n(&paint_carets_n, __ATOMIC_ACQUIRE) == 0u, 1)) return;
    if (!tt_thread_has_teb() || !dc) return;
    tt_thread *me = tt_current();
    if (!me) return;
    HWND ch = nullptr;
    {
        gdi_guard g;
        auto it = paint_carets.find(paint_caret_key{ dc, me->serial });
        if (it != paint_carets.end()) {
            if (!it->second.extra.empty()) {
                ch = it->second.extra.back().caret_hwnd;
                it->second.extra.pop_back();
            } else {
                ch = it->second.top.caret_hwnd;
                paint_carets.erase(it);
                if (paint_carets.empty()) paint_carets_prune_at = 32u;
                __atomic_store_n(&paint_carets_n, (uint32_t)paint_carets.size(), __ATOMIC_RELEASE);
            }
        }
    }
    if (!ch) return;
    HWND cur = nullptr; RECT cr = {}; bool vis = false;
    if (!tt_caret_info(&cur, &cr, &vis) || cur != ch || vis) return;
    DWORD saved_err = tt_get_last_error();
    if (auto show_fn = TT_BUILTIN_FN("user32", ShowCaret, BOOL, HWND)) show_fn(ch);
    tt_set_last_error(saved_err);
}
static void begin_paint_undo(void *p)
{
    HDC hdc = (HDC)p;
    if (!hdc) return;
    paint_caret_restore(hdc);
    {
        gdi_guard g;
        if (gdi_dc *d = gdi_get_dc(hdc)) {
            d->in_paint = false;
            d->clear_paint_rgn();
        }
    }
    release_dc_sysv(nullptr, hdc);
}
/* BeginPaint: the update region becomes the DC's clip and is validated; WM_NCPAINT if the frame is
 * due, WM_ERASEBKGND only if an erase was asked for (it erases the update region, nothing else). */
static WINAPI __attribute__((noinline)) HDC begin_paint_impl(HWND h, PAINTSTRUCT_ *ps)
{
    gdi_ensure_gui_thread();
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return nullptr; }
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    static void *sm_slot;
    auto sm = (sm_t)tt_cached_builtin(&sm_slot, "user32", "SendMessageW");
    if (tt_window_take_ncpaint(w)) {
        sm(h, 0x0085 /* WM_NCPAINT */, 1, 0);
        w = tt_window_get(h);
        if (!w || w->destroyed) return nullptr;
    }   /* the frame first, as Windows does */
    if (!ps || !tt_mem_writable(ps, sizeof *ps)) {
        pixman_region32_t upd; pixman_region32_init(&upd);
        bool erase = false, full_upd = false;
        tt_window_take_update(w, &upd, &erase, &full_upd);
        pixman_region32_fini(&upd);
        if (erase) {
            if (HDC tmp = window_dc_sysv(h, false)) {
                tt::UnwindUndo tmp_u((void *)tmp, [](void *p) { if (p) release_dc_sysv(nullptr, (HDC)p); });
                sm(h, 0x0014 /* WM_ERASEBKGND */, (WPARAM)tmp, 0);
                tmp_u.end();
                release_dc_sysv(h, tmp);
            }
        }
        tt_set_last_error(ps ? 998 /* ERROR_NOACCESS */ : ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    memset(ps, 0, sizeof *ps);
    tt_window_painted();
    HDC dc = window_dc_sysv(h, false);
    ps->hdc = dc;
    pixman_region32_t upd; pixman_region32_init(&upd);
    bool erase = false, full_upd = false;
    tt_window_take_update(w, &upd, &erase, &full_upd);
    int cw, ch; client_size(w, &cw, &ch);
    if (cw > 0 && ch > 0 && pixman_region32_not_empty(&upd)) {
        pixman_region32_t cl;
        pixman_region32_init_rect(&cl, 0, 0, (unsigned)cw, (unsigned)ch);
        pixman_region32_intersect(&cl, &cl, &upd);
        if (pixman_region32_not_empty(&cl)) {
            pixman_box32_t *e = pixman_region32_extents(&cl);
            ps->rcPaint = { e->x1, e->y1, e->x2, e->y2 };
        }
        pixman_region32_fini(&cl);
    }
    bool is_parent_dc = w->parent && (w->style & 0x40000000 /* WS_CHILD */) && w->cls && (w->cls->style & 0x80 /* CS_PARENTDC */);
    bool is_own_or_cls = w->cls && (w->cls->style & (0x20 /* CS_OWNDC */ | 0x40 /* CS_CLASSDC */));
    {
        gdi_guard g;
        if (gdi_dc *d = gdi_get_dc(dc); d && d->visrgn) {
            d->in_paint = true;
            d->clear_paint_rgn();
            bool parent_dc_full = false;
            if (is_parent_dc) {
                if (full_upd) parent_dc_full = true;
                else if (cw > 0 && ch > 0) {
                    pixman_region32_t vis_c, rem;
                    pixman_region32_init(&vis_c);
                    pixman_region32_copy(&vis_c, d->visrgn);
                    pixman_region32_translate(&vis_c, -d->origin.x, -d->origin.y);
                    pixman_region32_init_rect(&rem, 0, 0, (unsigned)cw, (unsigned)ch);
                    pixman_region32_intersect(&rem, &rem, &vis_c);
                    pixman_region32_subtract(&rem, &rem, &upd);
                    parent_dc_full = !pixman_region32_not_empty(&rem);
                    pixman_region32_fini(&rem);
                    pixman_region32_fini(&vis_c);
                }
            }
            if (!is_parent_dc || !parent_dc_full) {
                if (!full_upd && !is_own_or_cls) {
                    d->set_paint_rgn(&upd);
                }
                pixman_region32_translate(&upd, d->origin.x, d->origin.y);
                pixman_region32_intersect(d->visrgn, d->visrgn, &upd);
            }
        }
    }
    pixman_region32_fini(&upd);
    if (dc) paint_caret_hide(h, dc);
    if (erase) {
        tt::UnwindUndo dc_u((void *)dc, begin_paint_undo);
        BOOL fe = !sm(h, 0x0014 /* WM_ERASEBKGND */, (WPARAM)dc, 0);
        dc_u.end();
        if (tt_mem_writable(&ps->fErase, sizeof ps->fErase)) ps->fErase = fe;
    }
    return dc;
}
static WINAPI TT_NOSP HDC tt_BeginPaint(HWND h, PAINTSTRUCT_ *ps) { return begin_paint_impl(h, ps); }
void tt_user_painted(void);   /* user32_msg.cpp */
static WINAPI __attribute__((noinline)) BOOL end_paint_impl(HWND h, const PAINTSTRUCT_ *ps)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    PAINTSTRUCT_ p;
    if (!tt_peek_copy(&p, ps, sizeof p)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    const HDC hdc = p.hdc;
    {
        gdi_guard g;
        if (gdi_dc *d = gdi_get_dc(hdc)) {
            d->in_paint = false;
            d->clear_paint_rgn();
        }
    }
    if (hdc) release_dc_sysv(h, hdc);
    paint_caret_restore(hdc);
    if (defer_depth.get() == 1) tt_user_painted();   /* (more: inside an UpdateWindow, whose caller may be half way through its own paint) */
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_EndPaint(HWND h, const PAINTSTRUCT_ *ps) { return end_paint_impl(h, ps); }
static WINAPI __attribute__((noinline, cold)) BOOL gdi_flush_slow(void)
{
    std::vector<pending_present> jobs;
    {
        gdi_guard g;
        for (gdi_dc *dc = win_dc_head; dc; dc = dc->win_dc_next) collect_present_locked(dc, jobs);
        __atomic_store_n(&tt_gdi_held_dirty, 0u, __ATOMIC_RELEASE);
    }
    dispatch_presents(jobs);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GdiFlush(void)
{
    if (__builtin_expect(__atomic_load_n(&win_dc_head, __ATOMIC_ACQUIRE) != nullptr ||
                         __atomic_load_n(&tt_gdi_held_dirty, __ATOMIC_ACQUIRE) != 0, 0))
        return gdi_flush_slow();
    return TRUE;
}
static void refresh_held_dirty_locked(void)
{
    if (!__atomic_load_n(&tt_gdi_held_dirty, __ATOMIC_RELAXED)) return;
    for (gdi_dc *d = win_dc_head; d; d = d->win_dc_next)
        if (d->has_dirty && !d->in_paint && d->surface && d->surface->window_surface) return;
    __atomic_store_n(&tt_gdi_held_dirty, 0u, __ATOMIC_RELEASE);
}
void tt_gdi::gdi_flush_held_dc(HDC h)
{
    if (defer_depth.get() > 0 || tt_gdi_lock_depth() != 0) return;
    std::vector<pending_present> jobs;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(h);
        if (!dc || !dc->has_dirty || dc->in_paint) return;
        collect_present_locked(dc, jobs);
        refresh_held_dirty_locked();
    }
    dispatch_presents(jobs);
}
extern "C" WINAPI __attribute__((noinline, cold)) void tt_gdi_flush_held_ms(void)
{
    if (defer_depth.get() > 0 || tt_gdi_lock_depth() != 0) return;
    std::vector<pending_present> jobs;
    {
        gdi_guard g;
        for (gdi_dc *dc = win_dc_head; dc; dc = dc->win_dc_next)
            if (dc->has_dirty && !dc->in_paint) collect_present_locked(dc, jobs);
        __atomic_store_n(&tt_gdi_held_dirty, 0u, __ATOMIC_RELEASE);
    }
    dispatch_presents(jobs);
}
static __thread DWORD gdi_batch_limit = 20;
static WINAPI DWORD tt_GdiGetBatchLimit(void) { return gdi_batch_limit; }
static WINAPI DWORD tt_GdiSetBatchLimit(DWORD n)
{
    if (n > 20) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    DWORD prev = gdi_batch_limit;
    gdi_batch_limit = n ? n : 20;
    if (gdi_batch_limit == 1) tt_GdiFlush();
    return prev;
}
/* GdiInitializeLanguagePack: Windows loads LPK (complex-script layout) once per process here; Chromium calls
 * it with 0 before sandbox lockdown. Track initialization state atomically and validate reserved flags. */
static DWORD gdi_lpk_state = 0;
static WINAPI DWORD tt_GdiInitializeLanguagePack(DWORD flags)
{
    if (flags & ~0xFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    DWORD expected = 0;
    DWORD desired = 1u | (flags << 1);
    __atomic_compare_exchange_n(&gdi_lpk_state, &expected, desired, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    return (__atomic_load_n(&gdi_lpk_state, __ATOMIC_ACQUIRE) & 1u) ? TRUE : FALSE;
}

TT_EXPORTS("gdi32", gdi32_core_region, TT_X(CreateRectRgn), TT_X(CreateRectRgnIndirect), TT_X(CreateEllipticRgn), TT_X(CreateEllipticRgnIndirect),
    TT_X(CreateRoundRectRgn), TT_X(CreatePolyPolygonRgn), TT_X(CreatePolygonRgn), TT_X(CombineRgn), TT_X(SetRectRgn), TT_X(OffsetRgn),
    TT_X(GetRgnBox), TT_X(PtInRegion), TT_X(RectInRegion), TT_X(EqualRgn), TT_X(GetRegionData), TT_X(ExtCreateRegion), TT_X(ExtSelectClipRgn),
    TT_X(SelectClipRgn), TT_X(IntersectClipRect), TT_X(ExcludeClipRect), TT_X(OffsetClipRgn), TT_X(GetClipBox), TT_X(GetClipRgn), TT_X(GetRandomRgn),
    TT_X(GetMetaRgn), TT_X(SetMetaRgn), TT_X(PtVisible), TT_X(RectVisible), TT_X(GdiFlush), TT_X(GdiSetBatchLimit), TT_X(GdiGetBatchLimit),
    TT_X(GdiInitializeLanguagePack))
TT_EXPORTS("user32", user32_gdi_region, TT_X(GetDC), TT_X(GetWindowDC), TT_X(GetDCEx), TT_X(ReleaseDC), TT_X(WindowFromDC), TT_X(BeginPaint),
    TT_X(EndPaint))
