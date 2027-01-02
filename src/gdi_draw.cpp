/*
 * gdi32: lines, shapes and paths.
 *
 * Every primitive becomes figures: polylines in device coordinates (doubles), open or closed.
 * Inside BeginPath/EndPath they are recorded in the DC's path; otherwise closed figures are
 * filled with the brush (the scanline rasteriser) and all figures are stroked with the pen:
 *   - cosmetic pens (one pixel wide): Bresenham lines that leave out their last point, as GDI
 *     does, with the cosmetic dash patterns (gaps in the background colour when OPAQUE)
 *   - wide pens: the outline of every segment plus round joins and caps, filled with WINDING
 * Shapes follow GDI's conventions: Rectangle/Ellipse/RoundRect fill one pixel less on the right
 * and bottom, which the outline then covers.
 */
#include "gdi_internal.h"
#include "util/guest_array.h"
#include "util/try_alloc.h"
#include <limits.h>
#include <math.h>
#include <algorithm>
#include <new>
using namespace tt_gdi;

extern "C" int tt_gdi_lock_depth(void);
#define ERROR_CAN_NOT_COMPLETE 1003

namespace {
struct figure { std::vector<double> x, y; bool closed = false; };
typedef std::vector<figure> figures;

struct painter {
    gdi_dc *dc; gdi_view v; pixman_region32_t clip; bool ok = false;
    int ox = 0, oy = 0;
    int bx0 = 1 << 30, by0 = 1 << 30, bx1 = -(1 << 30), by1 = -(1 << 30);
    /* need: the surface pixels the drawing can reach (an 8/16/24 bpp bitmap converts only those, not all of it) */
    explicit painter(gdi_dc *d, const RECT *need = nullptr) : dc(d), ox(d->origin.x), oy(d->origin.y)
    {
        ok = gdi_begin(dc, &v, need);
        if (ok) gdi_clip_region(dc, &clip);
    }
    void finish_pinned(gdi_bitmap *b, HDC dst_h)
    {
        if (!ok) return;
        ok = false;
        pixman_region32_fini(&clip);
        RECT r = bx1 > bx0 ? RECT{ bx0, by0, bx1, by1 } : RECT{ 0, 0, 0, 0 };
        gdi_end_pinned(b, dst_h, &r);
    }
    ~painter()
    {
        if (!ok) return;
        pixman_region32_fini(&clip);
        RECT r = bx1 > bx0 ? RECT{ bx0, by0, bx1, by1 } : RECT{ 0, 0, 0, 0 };
        gdi_end(dc, &r);
    }
    void touch(int x0, int y0, int x1, int y1) { bx0 = std::min(bx0, x0); by0 = std::min(by0, y0); bx1 = std::max(bx1, x1); by1 = std::max(by1, y1); }
};
struct span_ctx { painter *p; const gdi_paint *paint; };
void paint_span_cb(void *c, int y, int x0, int x1)
{
    span_ctx *s = (span_ctx *)c;
    int ox = s->p->ox, oy = s->p->oy;
    gdi_paint_box(&s->p->v, &s->p->clip, s->paint, x0 + ox, y + oy, x1 + ox, y + oy + 1);
    s->p->touch(x0 + ox, y + oy, x1 + ox, y + oy + 1);
}

/* ---- the pen */
struct pen_info { bool null = true, cosmetic = true; double width = 1; int style = 0, endcap = 0, join = 0; std::vector<int> dashes; bool inside = false; };
pen_info pen_of(gdi_dc *dc)
{
    pen_info pi;
    gdi_pen *p = static_cast<gdi_pen *>(gdi_get_shared(dc->s.pen, G_PEN));
    if (!p) return pi;
    int st = p->style & 0xF;
    if (st == 5) return pi;
    pi.null = false;
    pi.style = st;
    pi.endcap = (p->style >> 8) & 0xF;   /* PS_ENDCAP_ROUND 0, SQUARE 0x100, FLAT 0x200 */
    pi.join = (p->style >> 12) & 0xF;    /* PS_JOIN_ROUND 0, BEVEL 0x1000, MITER 0x2000 */
    bool geometric = p->ext ? (p->style & 0x10000) != 0 : p->width > 1;
    double w = p->width * std::max(gdi_scale_x(dc), 0.0);
    if (p->ext && !(p->style & 0x10000)) w = 1;
    if (!p->ext && p->width <= 1) w = 1;
    pi.cosmetic = !geometric || w <= 1.5;
    pi.width = pi.cosmetic ? 1 : w;
    pi.inside = st == 6;
    if (pi.cosmetic) {
        switch (st) {
        case 1: pi.dashes = { 18, 6 }; break;                     /* PS_DASH */
        case 2: pi.dashes = { 3, 3 }; break;                      /* PS_DOT */
        case 3: pi.dashes = { 9, 6, 3, 6 }; break;                /* PS_DASHDOT */
        case 4: pi.dashes = { 9, 3, 3, 3, 3, 3 }; break;          /* PS_DASHDOTDOT */
        case 8: pi.dashes = { 1, 1 }; break;                      /* PS_ALTERNATE */
        case 7: for (DWORD d : p->user_style) pi.dashes.push_back((int)std::min<DWORD>(std::max<DWORD>(d, 1), 0x7FFFFFFF)); break;   /* PS_USERSTYLE */
        }
    }
    return pi;
}

/* the surface rectangle a fill and stroke of figs can reach: their bounds, the pen's width around them (a miter join
 * reaches further, as stroke's touched box) */
RECT figs_need(gdi_dc *dc, const figures &figs)
{
    double x0 = 1e18, y0 = 1e18, x1 = -1e18, y1 = -1e18;
    for (const figure &f : figs)
        for (size_t i = 0; i < f.x.size(); i++) { x0 = std::min(x0, f.x[i]); x1 = std::max(x1, f.x[i]); y0 = std::min(y0, f.y[i]); y1 = std::max(y1, f.y[i]); }
    if (x1 < x0) return RECT{ 0, 0, 0, 0 };
    pen_info pi = pen_of(dc);
    double m = std::min(pi.null ? 0.0 : pi.width, (double)(1 << 24)) + 2;
    if (pi.join == 2 /* PS_JOIN_MITER */) m *= 8;
    auto c = [](double v) { return (LONG)std::clamp(v, (double)(INT_MIN / 2), (double)(INT_MAX / 2)); };
    return RECT{ c(floor(x0 - m) + dc->origin.x), c(floor(y0 - m) + dc->origin.y), c(ceil(x1 + m) + 1 + dc->origin.x), c(ceil(y1 + m) + 1 + dc->origin.y) };
}

/* ---- cosmetic lines */
struct dash_state { size_t i = 0; int left = 0; bool on = true; };
void cosmetic_segment(painter &pt, const gdi_paint &pen, const gdi_paint *gap, const pen_info &pi, dash_state &ds, long long x0, long long y0, long long x1, long long y1)
{
    int ox = pt.ox, oy = pt.oy;
    long long adx = x1 > x0 ? x1 - x0 : x0 - x1, ady = y1 > y0 ? y1 - y0 : y0 - y1;
    int sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1;
    auto plot = [&](long long x, long long y) {
        bool draw = true;
        if (!pi.dashes.empty()) {
            if (ds.left <= 0) { ds.left = pi.dashes[ds.i]; ds.on = (ds.i % 2) == 0; ds.i = (ds.i + 1) % pi.dashes.size(); }
            draw = ds.on;
            ds.left--;
        }
        long long px = x + ox, py = y + oy;
        if (px < INT_MIN / 2 || px > INT_MAX / 2 || py < INT_MIN / 2 || py > INT_MAX / 2) return;
        if (draw) gdi_paint_pixel(&pt.v, &pt.clip, &pen, (int)px, (int)py);
        else if (gap) gdi_paint_pixel(&pt.v, &pt.clip, gap, (int)px, (int)py);
    };
    long long major = std::max(adx, ady);
    if (major > 65536) {
        /* a line far longer than any surface: only the steps near the clip region, the minor
         * coordinate rounded on the line (it walked billions of steps) */
        pixman_box32_t *e = pixman_region32_extents(&pt.clip);
        bool xm = adx >= ady;
        long long lo = xm ? e->x1 - ox - 1 : e->y1 - oy - 1, hi = xm ? e->x2 - ox + 1 : e->y2 - oy + 1;   /* major coordinates to visit */
        long long a0 = xm ? x0 : y0, s = xm ? sx : sy;
        long long t0 = s > 0 ? lo - a0 : a0 - hi, t1 = s > 0 ? hi - a0 : a0 - lo;   /* step range */
        t0 = std::max(t0, 0LL); t1 = std::min(t1, major - 1);
        auto skip = [&](long long n) {   /* the dash pattern n steps on, whole dashes at a time */
            if (pi.dashes.empty() || n <= 0) return;
            long long cycle = 0; for (int d : pi.dashes) cycle += d;
            for (long long rem = cycle > 0 ? n % cycle : 0; rem > 0; ) {
                if (ds.left <= 0) { ds.left = pi.dashes[ds.i]; ds.on = (ds.i % 2) == 0; ds.i = (ds.i + 1) % pi.dashes.size(); if (ds.left <= 0) break; }
                long long take = std::min<long long>(rem, ds.left);
                ds.left -= (int)take; rem -= take;
            }
        };
        long long done = std::min(t0, major);
        skip(done);   /* where the visible part starts */
        long long minor_len = xm ? ady : adx;
        for (long long t = t0; t <= t1; t++) {
            long long m = (long long)floor((long double)t * minor_len / major + 0.5L);
            if (xm) plot(x0 + sx * t, y0 + sy * m); else plot(x0 + sx * m, y0 + sy * t);
        }
        /* and the steps after it, so the next segment of a polyline continues the pattern (it
         * started where the visible part ended) */
        skip(major - std::max(done, t1 + 1));
    } else if (adx >= ady) {
        /* Windows GDI GIQ bias: exact half-pixel ties round toward smaller y (bias -1 when sy > 0) */
        long long err = 2 * ady - adx + (sy > 0 ? -1 : 0);
        long long x = x0, y = y0;
        for (long long i = 0; i < adx; i++) {
            plot(x, y);
            x += sx;
            if (err >= 0) { y += sy; err -= 2 * adx; }
            err += 2 * ady;
        }
    } else {
        /* Y-major: exact half-pixel ties round toward smaller x (bias -1 when sx > 0) */
        long long err = 2 * adx - ady + (sx > 0 ? -1 : 0);
        long long x = x0, y = y0;
        for (long long i = 0; i < ady; i++) {
            plot(x, y);
            y += sy;
            if (err >= 0) { x += sx; err -= 2 * ady; }
            err += 2 * adx;
        }
    }
    auto clampi = [](long long v) { return (int)std::max<long long>(INT_MIN / 2, std::min<long long>(INT_MAX / 2, v)); };
    pt.touch(clampi(std::min(x0, x1) + ox), clampi(std::min(y0, y1) + oy), clampi(std::max(x0, x1) + ox + 1), clampi(std::max(y0, y1) + oy + 1));
}
/* a coordinate for the line walker: rounded, within 2^40 (doubles from extreme transforms stay finite) */
long long llrnd(double v) { if (!(v == v)) return 0; return (long long)floor(std::max(-1099511627776.0, std::min(1099511627776.0, v)) + 0.5); }

/* ---- wide lines: polygons, all counter-clockwise so WINDING unites them */
void add_poly(std::vector<double> &X, std::vector<double> &Y, std::vector<int> &counts, const double *x, const double *y, int n)
{
    double area = 0;
    for (int i = 0; i < n; i++) { int j = (i + 1) % n; area += x[i] * y[j] - x[j] * y[i]; }
    for (int i = 0; i < n; i++) { int k = area < 0 ? n - 1 - i : i; X.push_back(x[k]); Y.push_back(y[k]); }
    counts.push_back(n);
}
void add_circle(std::vector<double> &X, std::vector<double> &Y, std::vector<int> &counts, double cx, double cy, double r)
{
    double raw = r * 2.0;
    int n = !(raw > 8.0) ? 8 : (raw >= 64.0 ? 64 : (int)raw);
    std::vector<double> x(n), y(n);
    for (int i = 0; i < n; i++) { double a = 2 * M_PI * i / n; x[i] = cx + r * cos(a); y[i] = cy + r * sin(a); }
    add_poly(X, Y, counts, x.data(), y.data(), n);
}
void wide_stroke(painter &pt, const gdi_paint &pen, const pen_info &pi, const figures &figs)
{
    std::vector<double> X, Y; std::vector<int> counts;
    double hw = pi.width / 2;
    for (const figure &f : figs) {
        size_t n = f.x.size();
        if (n == 0) continue;
        size_t segs = f.closed ? n : n - 1;
        for (size_t i = 0; i < segs; i++) {
            size_t j = (i + 1) % n;
            double ax = f.x[i], ay = f.y[i], bx = f.x[j], by = f.y[j];
            double dx = bx - ax, dy = by - ay, len = hypot(dx, dy);
            if (len == 0) continue;
            double nx = -dy / len * hw, ny = dx / len * hw, ex = 0, ey = 0;
            if (!f.closed && pi.endcap == 1) { ex = dx / len * hw; ey = dy / len * hw; }   /* square caps extend the ends */
            double sx0 = i == 0 && !f.closed ? ex : 0, sx1 = j == n - 1 && !f.closed ? ex : 0;
            double sy0 = i == 0 && !f.closed ? ey : 0, sy1 = j == n - 1 && !f.closed ? ey : 0;
            double qx[4] = { ax - sx0 + nx, bx + sx1 + nx, bx + sx1 - nx, ax - sx0 - nx };
            double qy[4] = { ay - sy0 + ny, by + sy1 + ny, by + sy1 - ny, ay - sy0 - ny };
            add_poly(X, Y, counts, qx, qy, 4);
        }
        for (size_t i = 0; i < n; i++) {
            bool end = !f.closed && (i == 0 || i == n - 1);
            if (end ? pi.endcap == 0 : true) add_circle(X, Y, counts, f.x[i], f.y[i], hw);   /* round joins (and round caps) */
        }
    }
    /* pen coordinates are pixel centres: the outline sits half a pixel further down and right */
    for (double &v : X) v += 0.5;
    for (double &v : Y) v += 0.5;
    span_ctx c = { &pt, &pen };
    pixman_box32_t *e = pixman_region32_extents(&pt.clip);
    gdi_rasterize(X.data(), Y.data(), counts.data(), (int)counts.size(), true, paint_span_cb, &c, e->y1 - pt.oy, e->y2 - pt.oy);
}
void acc_bounds(gdi_dc *dc, const RECT &in)
{
    if (!dc->track_bounds || in.left >= in.right || in.top >= in.bottom) return;
    RECT d = in;
    if (dc->s.clip) {
        pixman_box32_t *e = pixman_region32_extents(&dc->s.clip->r);
        d.left = std::max(d.left, (LONG)e->x1);
        d.top = std::max(d.top, (LONG)e->y1);
        d.right = std::min(d.right, (LONG)e->x2);
        d.bottom = std::min(d.bottom, (LONG)e->y2);
        if (d.left >= d.right || d.top >= d.bottom) return;
    }
    if (dc->bounds.left >= dc->bounds.right || dc->bounds.top >= dc->bounds.bottom) dc->bounds = d;
    else {
        dc->bounds.left = std::min(dc->bounds.left, d.left);
        dc->bounds.top = std::min(dc->bounds.top, d.top);
        dc->bounds.right = std::max(dc->bounds.right, d.right);
        dc->bounds.bottom = std::max(dc->bounds.bottom, d.bottom);
    }
}
void stroke_unlocked(painter &pt, const gdi_paint &pen, const gdi_paint *gp, const pen_info &pi, const figures &figs)
{
    if (!pi.cosmetic) { wide_stroke(pt, pen, pi, figs); return; }
    for (const figure &f : figs) {
        size_t n = f.x.size();
        if (n < 2) continue;
        dash_state ds;
        size_t segs = f.closed ? n : n - 1;
        for (size_t i = 0; i < segs; i++) {
            size_t j = (i + 1) % n;
            cosmetic_segment(pt, pen, gp, pi, ds, llrnd(f.x[i]), llrnd(f.y[i]), llrnd(f.x[j]), llrnd(f.y[j]));
        }
    }
}
void fill_unlocked(painter &pt, const gdi_paint &br, const figures &figs, bool winding, bool lattice = false)
{
    std::vector<double> X, Y; std::vector<int> counts;
    for (const figure &f : figs) {
        if (f.x.size() < 3) continue;
        X.insert(X.end(), f.x.begin(), f.x.end()); Y.insert(Y.end(), f.y.begin(), f.y.end());
        counts.push_back((int)f.x.size());
    }
    if (counts.empty()) return;
    span_ctx c = { &pt, &br };
    pixman_box32_t *e = pixman_region32_extents(&pt.clip);
    gdi_rasterize(X.data(), Y.data(), counts.data(), (int)counts.size(), winding, paint_span_cb, &c, e->y1 - pt.oy, e->y2 - pt.oy, lattice);
}
void draw_figures(gdi_dc *dc, const figures *fill_figs, bool winding, bool lattice, const figures *stroke_figs, const RECT &need)
{
    painter pt(dc, &need);
    if (!pt.ok) return;
    gdi_paint br;
    bool do_fill = fill_figs && !fill_figs->empty() && gdi_brush_paint(dc, &br);
    pen_info pi;
    gdi_paint pen, gap;
    bool do_stroke = false, has_gap = false;
    if (stroke_figs && !stroke_figs->empty()) {
        pi = pen_of(dc);
        if (dc->track_bounds && pi.null) {
            int64_t min_x = INT64_MAX, min_y = INT64_MAX, max_x = INT64_MIN, max_y = INT64_MIN;
            bool any = false;
            for (const figure &f : *stroke_figs) for (size_t i = 0; i < f.x.size(); i++) {
                int64_t vx = llrnd(f.x[i]), vy = llrnd(f.y[i]);
                min_x = std::min(min_x, vx); min_y = std::min(min_y, vy);
                max_x = std::max(max_x, vx); max_y = std::max(max_y, vy);
                any = true;
            }
            if (any) acc_bounds(dc, { (LONG)std::clamp<int64_t>(min_x, INT_MIN / 2, INT_MAX / 2),
                                      (LONG)std::clamp<int64_t>(min_y, INT_MIN / 2, INT_MAX / 2),
                                      (LONG)std::clamp<int64_t>(max_x + 1, INT_MIN / 2, INT_MAX / 2),
                                      (LONG)std::clamp<int64_t>(max_y + 1, INT_MIN / 2, INT_MAX / 2) });
        } else if (!pi.null && gdi_pen_paint(dc, &pen)) {
            do_stroke = true;
            if (dc->track_bounds) {
                gdi_pen *gp_obj = static_cast<gdi_pen *>(gdi_get_shared(dc->s.pen, G_PEN));
                if (gp_obj && (!pi.cosmetic || (gp_obj->ext && (gp_obj->style & 0x10000 /* PS_GEOMETRIC */)))) {
                    bool any = false;
                    int64_t min_x = INT64_MAX, min_y = INT64_MAX, max_x = INT64_MIN, max_y = INT64_MIN;
                    for (const figure &f : *stroke_figs) {
                        for (size_t i = 0; i < f.x.size(); i++) {
                            int64_t vx = llrnd(f.x[i]), vy = llrnd(f.y[i]);
                            min_x = std::min(min_x, vx); min_y = std::min(min_y, vy);
                            max_x = std::max(max_x, vx); max_y = std::max(max_y, vy);
                            any = true;
                        }
                    }
                    if (any) {
                        int64_t w = llrnd((double)gp_obj->width * std::max(gdi_scale_x(dc), 0.0));
                        if (w < 1) w = 1;
                        if (w > (1 << 24)) w = (1 << 24);
                        int64_t inflate = w + 2;
                        if (pi.join == 2 /* PS_JOIN_MITER */) {
                            inflate *= 5;
                            inflate = (pi.endcap == 1 /* PS_ENDCAP_SQUARE */) ? (inflate * 3 + 1) / 2 : inflate;
                        } else {
                            inflate = (pi.endcap == 1 /* PS_ENDCAP_SQUARE */) ? (inflate - inflate / 4) : (inflate + 1) / 2;
                        }
                        auto clamp_i = [](int64_t v) { return (int)std::clamp<int64_t>(v, INT_MIN / 2, INT_MAX / 2); };
                        int64_t ox = dc->origin.x, oy = dc->origin.y;
                        pt.touch(clamp_i(ox + min_x - inflate), clamp_i(oy + min_y - inflate),
                                 clamp_i(ox + max_x + 1 + inflate), clamp_i(oy + max_y + 1 + inflate));
                    }
                }
            }
            if (pi.cosmetic && dc->s.bkmode == 2 && !pi.dashes.empty()) {
                gap.color = gdi_dc_pixel(dc, dc->s.bk, false);
                gap.rop2 = dc->s.rop2;
                has_gap = true;
            }
        }
    }
    if (!do_fill && !do_stroke) return;
    gdi_bitmap *db = dc->surface;
    HDC dst_h = (HDC)dc->handle;
    bool can_unlock = (tt_gdi_lock_depth() == 1) && dc->kind == 0 &&
                      mem_bitmap_pinnable(db) &&
                      (!do_fill || br.solid || (br.brush && br.brush->style != 5));
    gdi_bitmap *pdb = (can_unlock && !db->stock) ? db : nullptr;
    gdi_brush *pbr = (can_unlock && do_fill && !br.solid && br.brush && !br.brush->stock) ? const_cast<gdi_brush *>(br.brush) : nullptr;
    if (pdb) pdb->selected++;
    if (pbr) pbr->selected++;
    {
        gdi_unlock_scope unlock(can_unlock);
        if (do_fill) fill_unlocked(pt, br, *fill_figs, winding, lattice);
        if (do_stroke) stroke_unlocked(pt, pen, has_gap ? &gap : nullptr, pi, *stroke_figs);
    }
    if (can_unlock) {
        pt.finish_pinned(db, dst_h);
        if (pbr) gdi_unpin_obj(pbr);
        if (pdb) gdi_unpin_obj(pdb);
    }
}

/* ---- geometry */
void dev(gdi_dc *dc, double x, double y, double *ox, double *oy) { gdi_lp_to_dp(dc, x, y, ox, oy); }
void bezier(std::vector<double> &X, std::vector<double> &Y, double x0, double y0, double x1, double y1, double x2, double y2, double x3, double y3, int depth = 0)
{
    double d = fabs((x1 - x3) * (y0 - y3) - (y1 - y3) * (x0 - x3)) + fabs((x2 - x3) * (y0 - y3) - (y2 - y3) * (x0 - x3));
    if (depth > 12 || d * d < 0.25 * ((x3 - x0) * (x3 - x0) + (y3 - y0) * (y3 - y0)) + 1e-9) { X.push_back(x3); Y.push_back(y3); return; }
    double ax = (x0 + x1) / 2, ay = (y0 + y1) / 2, bx = (x1 + x2) / 2, by = (y1 + y2) / 2, cx = (x2 + x3) / 2, cy = (y2 + y3) / 2;
    double dx = (ax + bx) / 2, dy = (ay + by) / 2, ex = (bx + cx) / 2, ey = (by + cy) / 2, fx = (dx + ex) / 2, fy = (dy + ey) / 2;
    bezier(X, Y, x0, y0, ax, ay, dx, dy, fx, fy, depth + 1);
    bezier(X, Y, fx, fy, ex, ey, cx, cy, x3, y3, depth + 1);
}
/* points on an ellipse (logical or device box), from angle a0 sweeping by 'sweep' (radians, counter-clockwise with y up) */
void ellipse_points(gdi_dc *dc, double l, double t, double r, double b, double a0, double sweep, std::vector<double> &X, std::vector<double> &Y, bool dev_coords = false)
{
    double cx = (l + r) / 2, cy = (t + b) / 2, rx = (r - l) / 2, ry = (b - t) / 2;
    double dr = dev_coords ? std::max(fabs(rx), fabs(ry)) : std::max(fabs(rx * gdi_scale_x(dc)), fabs(ry * gdi_scale_y(dc)));
    double raw = fabs(sweep) * std::max(dr, 1.0) / 2.0;
    int n = !(raw > 8.0) ? 8 : (raw >= 720.0 ? 720 : (int)raw);
    for (int i = 0; i <= n; i++) {
        double a = a0 + sweep * i / n, x = cx + rx * cos(a), y = cy - ry * sin(a);
        if (!dev_coords) dev(dc, x, y, &x, &y);
        X.push_back(x); Y.push_back(y);
    }
}
double radial_angle(double l, double t, double r, double b, double x, double y)
{
    double cx = (l + r) / 2, cy = (t + b) / 2, rx = (r - l) / 2, ry = (b - t) / 2;
    if (rx == 0 || ry == 0) return 0;
    return atan2(-(y - cy) / ry, (x - cx) / rx);
}
/* the sweep from a0 to a1 in the DC's arc direction (AD_COUNTERCLOCKWISE 1: increasing angle) */
double sweep_of(gdi_dc *dc, double a0, double a1)
{
    double s = a1 - a0;
    bool ccw = dc->s.arcdir == 1;
    /* Page-to-device Y-up (MM_LOMETRIC/HIENGLISH/etc.) flips visual CCW in logical space;
     * SetWorldTransform is applied after the arc is generated in logical space (Win11 GM_ADVANCED). */
    if ((dc->s.vp_ext.cy < 0) != (dc->s.wnd_ext.cy < 0)) ccw = !ccw;
    if (ccw) { while (s <= 0) s += 2 * M_PI; }
    else { while (s >= 0) s -= 2 * M_PI; }
    return s;
}

/* ---- path recording */
bool recording(gdi_dc *dc) { return dc->path.open; }
static void path_push(gdi_path &p, double x, double y, BYTE t)
{
    if (t == 6 && !p.type.empty() && p.type.back() == 6) {
        p.x.back() = x; p.y.back() = y;
        return;
    }
    p.x.push_back(x); p.y.push_back(y); p.type.push_back(t);
}
static void path_ensure_fig(gdi_dc *dc)
{
    gdi_path &p = dc->path;
    if (p.type.empty() || (p.type.back() & 1) || p.new_fig) {
        double cx, cy;
        if (p.use_fig_start) { cx = p.fx; cy = p.fy; }
        else dev(dc, dc->s.cur_x, dc->s.cur_y, &cx, &cy);
        path_push(p, cx, cy, 6);
        p.new_fig = false;
        p.use_fig_start = false;
    }
}
static inline __attribute__((always_inline)) gdi_dc *dc_locked(HDC h)
{
    return static_cast<gdi_dc *>(gdi_get_locked(h, G_DC));
}
struct gdi_guard_ms_in {
    gdi_lock_hold_ms lock;
    tt_unwind_entry on_unwind;
    __attribute__((always_inline)) gdi_guard_ms_in() : on_unwind(nullptr, gdi_unlock_unwind) {}
    __attribute__((always_inline)) ~gdi_guard_ms_in() {}
    gdi_guard_ms_in(const gdi_guard_ms_in &) = delete;
    gdi_guard_ms_in &operator=(const gdi_guard_ms_in &) = delete;
};
static inline __attribute__((always_inline)) void path_mark_closed(gdi_dc *dc)
{
    gdi_path &p = dc->path;
    p.new_fig = true;
    const size_t n = p.type.size();
    const BYTE *tp = p.type.data();
    const double *xp = p.x.data();
    const double *yp = p.y.data();
    for (size_t i = n; i > 0; i--) {
        if ((tp[i - 1] & ~1) == 6) {
            p.fx = xp[i - 1]; p.fy = yp[i - 1];
            p.use_fig_start = true;
            return;
        }
    }
    p.use_fig_start = false;
}
static void path_push_pt(gdi_dc *dc, double x, double y, BYTE t, bool dev_coords)
{
    if (dev_coords) path_push(dc->path, x, y, t);
    else { double dx, dy; dev(dc, x, y, &dx, &dy); path_push(dc->path, dx, dy, t); }
}
static void path_arc_beziers(gdi_dc *dc, double dl, double dt, double dr, double db, double a0, double sweep, bool dev_coords, bool trailing_quad = false)
{
    double cx = (dl + dr) / 2.0, cy = (dt + db) / 2.0, rx = (dr - dl) / 2.0, ry = (db - dt) / 2.0;
    if (fabs(sweep) < 1e-9) return;
    const double q = M_PI / 2.0;
    double cur = a0, end = a0 + sweep;
    int guard = 0;
    while (guard++ < 32) {
        double next = end;
        if (sweep > 0) {
            double boundary = (floor(cur / q + 1e-7) + 1.0) * q;
            if (boundary < end - 1e-7) next = boundary;
        } else {
            double boundary = (ceil(cur / q - 1e-7) - 1.0) * q;
            if (boundary > end + 1e-7) next = boundary;
        }
        double da = next - cur;
        double k = (4.0 / 3.0) * tan(da / 4.0);
        double c0 = cos(cur), s0 = sin(cur), c1 = cos(next), s1 = sin(next);
        path_push_pt(dc, cx + rx * (c0 - k * s0), cy - ry * (s0 + k * c0), 4, dev_coords);
        path_push_pt(dc, cx + rx * (c1 + k * s1), cy - ry * (s1 - k * c1), 4, dev_coords);
        path_push_pt(dc, cx + rx * c1,            cy - ry * s1,            4, dev_coords);
        if (fabs(next - end) < 1e-7) {
            /* Windows AngleArc emits a trailing zero-sweep Bezier when a positive sweep ends on a 90° boundary */
            if (trailing_quad && sweep > 0 && fabs(remainder(end, q)) < 1e-6) {
                double ex = cx + rx * c1, ey = cy - ry * s1;
                path_push_pt(dc, ex, ey, 4, dev_coords);
                path_push_pt(dc, ex, ey, 4, dev_coords);
                path_push_pt(dc, ex, ey, 4, dev_coords);
            }
            break;
        }
        cur = next;
    }
}
static bool path_dev_box(gdi_dc *dc, int l, int t, int r, int b, double *dl, double *dt, double *dr, double *db)
{
    if (dc->s.graphics == 1 && (l == r || t == b)) return false;
    double x0, y0, x1, y1;
    dev(dc, l, t, &x0, &y0); dev(dc, r, b, &x1, &y1);
    if (dc->s.graphics == 1 && (rnd(x0) == rnd(x1) || rnd(y0) == rnd(y1))) return false;
    *dl = std::min(x0, x1); *dr = std::max(x0, x1);
    *dt = std::min(y0, y1); *db = std::max(y0, y1);
    if (dc->s.graphics == 1) {
        if (*dr > *dl) *dr -= 1.0;
        if (*db > *dt) *db -= 1.0;
    }
    return true;
}
void path_add(gdi_dc *dc, const figures &figs, bool beziers_flat = true)
{
    (void)beziers_flat;
    gdi_path &p = dc->path;
    for (const figure &f : figs) {
        for (size_t i = 0; i < f.x.size(); i++) path_push(p, f.x[i], f.y[i], i == 0 ? 6 : 2);
        if (f.closed && !p.type.empty()) p.type.back() |= 1;
    }
    p.new_fig = true;
    p.use_fig_start = false;
}
/* the path's figures (beziers flattened) */
figures path_figures(const gdi_path &p)
{
    figures out;
    for (size_t i = 0; i < p.type.size(); ) {
        BYTE t = p.type[i] & ~1;
        if (t == 6 || out.empty()) { out.push_back(figure()); out.back().x.push_back(p.x[i]); out.back().y.push_back(p.y[i]); }
        else if (t == 2) { out.back().x.push_back(p.x[i]); out.back().y.push_back(p.y[i]); }
        else if (t == 4 && i + 2 < p.type.size()) {
            figure &f = out.back();
            double x0 = f.x.back(), y0 = f.y.back();
            bezier(f.x, f.y, x0, y0, p.x[i], p.y[i], p.x[i + 1], p.y[i + 1], p.x[i + 2], p.y[i + 2]);
            if (p.type[i + 2] & 1) f.closed = true;
            i += 3;
            continue;
        }
        if (p.type[i] & 1) out.back().closed = true;
        i++;
    }
    return out;
}
/* draw or record; lattice: fill what CreatePolyPolygonRgn covers (Win11 26100 Polygon: the pen then paints over it) */
BOOL emit(gdi_dc *dc, const figures &figs, bool filled, bool winding = false, bool lattice = false)
{
    if (recording(dc)) { path_add(dc, figs); return TRUE; }
    RECT need = figs_need(dc, figs);
    draw_figures(dc, filled ? &figs : nullptr, winding, lattice, &figs, need);
    return TRUE;
}
figure rect_figure(gdi_dc *dc, double l, double t, double r, double b, bool dev_coords = false)
{
    figure f;
    bool cw = dc->s.arcdir == 2;
    double xs[4] = { r, l, l, r };
    double ys[4] = { cw ? b : t, cw ? b : t, cw ? t : b, cw ? t : b };
    for (int i = 0; i < 4; i++) {
        double x = xs[i], y = ys[i];
        if (!dev_coords) dev(dc, x, y, &x, &y);
        f.x.push_back(x); f.y.push_back(y);
    }
    f.closed = true;
    return f;
}
/* GDI's box conventions: in GM_COMPATIBLE (axis-aligned), map and sort in device space and exclude right/bottom by one
 * device pixel (matching FillRect under MM_LOMETRIC, negative extents, and non-1:1 scaling); in GM_ADVANCED keep
 * logical corners so world rotations apply and right/bottom stay inclusive. PS_INSIDEFRAME keeps wide pens inside. */
bool shape_box(gdi_dc *dc, int l, int t, int r, int b, double *dl, double *dt, double *dr, double *db, bool *dev_coords)
{
    pen_info pi = pen_of(dc);
    if (dc->s.graphics == 1 && gdi_axis_aligned(dc)) {
        if (l == r || t == b) return false;
        double x0, y0, x1, y1;
        dev(dc, l, t, &x0, &y0);
        dev(dc, r, b, &x1, &y1);
        if (dc->s.layout & 1 /* LAYOUT_RTL */) { x0 += 1.0; x1 += 1.0; }
        long long il = std::min(llrnd(x0), llrnd(x1)), ir = std::max(llrnd(x0), llrnd(x1));
        long long it = std::min(llrnd(y0), llrnd(y1)), ib = std::max(llrnd(y0), llrnd(y1));
        if (il == ir || it == ib) return false;
        *dl = (double)il; *dt = (double)it; *dr = (double)(ir - 1); *db = (double)(ib - 1);
        if (!pi.null && pi.inside && !pi.cosmetic) {
            double inset = floor(pi.width / 2.0);
            *dl += inset; *dt += inset; *dr -= inset; *db -= inset;
            if (*dl > *dr) *dl = *dr = (*dl + *dr) * 0.5;
            if (*dt > *db) *dt = *db = (*dt + *db) * 0.5;
        }
        *dev_coords = true;
        return true;
    }
    if (l > r) std::swap(l, r);
    if (t > b) std::swap(t, b);
    *dl = (double)l; *dt = (double)t; *dr = (double)r; *db = (double)b;
    if (!pi.null && pi.inside && !pi.cosmetic) {
        double inset = floor(pi.width / 2.0 / std::max(gdi_scale_x(dc), 1e-9));
        *dl += inset; *dt += inset; *dr -= inset; *db -= inset;
        if (*dl > *dr) *dl = *dr = (*dl + *dr) * 0.5;
        if (*dt > *db) *dt = *db = (*dt + *db) * 0.5;
    }
    if (dc->s.graphics == 1) {
        if (*dr > *dl) *dr -= 1.0;
        if (*db > *dt) *db -= 1.0;
    }
    *dev_coords = false;
    return true;
}
}

/* ------------------------------------------------------------------ lines */

static WINAPI __attribute__((noinline, cold)) BOOL move_to_ex_slow(HDC h, int x, int y, POINT *old)
{
    if (old && !tt_mem_writable(old, sizeof *old)) return FALSE;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (dc->mf) {
        tt_mf_xy(dc, MF_MOVETO, x, y);
        if (dc->type == G_METADC) return TRUE;
        if (old) tt_poke_struct(old, POINT{ (LONG)rnd(dc->s.cur_x), (LONG)rnd(dc->s.cur_y) });
        dc->s.cur_x = x; dc->s.cur_y = y;
        if (recording(dc)) { dc->path.new_fig = true; dc->path.use_fig_start = false; }
        return TRUE;
    }
    if (old) tt_poke_struct(old, POINT{ (LONG)rnd(dc->s.cur_x), (LONG)rnd(dc->s.cur_y) });
    dc->s.cur_x = x; dc->s.cur_y = y;
    if (recording(dc)) {
        /* Win11: MoveToEx starts a figure lazily when the next line/curve segment is recorded (path_ensure_fig) */
        dc->path.new_fig = true; dc->path.use_fig_start = false;
    }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_MoveToEx(HDC h, int x, int y, POINT *old)
{
    if (__builtin_expect(old && (((uintptr_t)old & 0xFFFu) > 0xFF8u), 0))
        return move_to_ex_slow(h, x, y, old);
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (old) {
                double cx = dc->s.cur_x, cy = dc->s.cur_y;
                LONG ix = (LONG)cx, iy = (LONG)cy;
                if (__builtin_expect((double)ix != cx || (double)iy != cy, 0)) goto slow;
                if (__builtin_expect(!tt_poke(&old->x, ix) || !tt_poke(&old->y, iy), 0)) return FALSE;
            }
            dc->s.cur_x = x; dc->s.cur_y = y;
            if (__builtin_expect(recording(dc), 0)) {
                dc->path.new_fig = true; dc->path.use_fig_start = false;
            }
            return TRUE;
        }
    }
slow:
    return move_to_ex_slow(h, x, y, old);
}
static void path_lineto(gdi_dc *dc, double x, double y)
{
    path_ensure_fig(dc);
    double dx, dy; dev(dc, x, y, &dx, &dy);
    path_push(dc->path, dx, dy, 2);
}
static WINAPI __attribute__((noinline, cold)) BOOL line_to_slow(HDC h, int x, int y)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (dc->mf) {
        if (dc->type == G_ENHMETADC) tt_mf_grow(dc, rnd(dc->s.cur_x), rnd(dc->s.cur_y));
        tt_mf_xy(dc, MF_LINETO, x, y);
        if (recording(dc)) path_lineto(dc, x, y);
        dc->s.cur_x = x; dc->s.cur_y = y;
        return TRUE;
    }
    if (recording(dc)) { path_lineto(dc, x, y); dc->s.cur_x = x; dc->s.cur_y = y; return TRUE; }
    double ax, ay, bx, by; dev(dc, dc->s.cur_x, dc->s.cur_y, &ax, &ay); dev(dc, x, y, &bx, &by);
    /* Win11 26100 (own test gdi.c:789, sweep298 huge.LineTo.*): device coords >= 0x7FFFFFF fail without moving the
     * position (x64 sets ERROR_INVALID_PARAMETER, x86 keeps LastError); deltas >= 0x8000000 succeed without drawing */
    if (fabs(ax) >= (double)0x7FFFFFF || fabs(ay) >= (double)0x7FFFFFF ||
        fabs(bx) >= (double)0x7FFFFFF || fabs(by) >= (double)0x7FFFFFF) {
        if (TT_64) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    dc->s.cur_x = x; dc->s.cur_y = y;
    if (fabs(bx - ax) >= (double)0x8000000 || fabs(by - ay) >= (double)0x8000000) return TRUE;
    figure f;
    f.x = { ax, bx }; f.y = { ay, by };
    if (dc->track_bounds) {
        acc_bounds(dc, { (LONG)std::min(rnd(ax), rnd(bx)), (LONG)std::min(rnd(ay), rnd(by)),
                         (LONG)std::max(rnd(ax), rnd(bx)) + 1, (LONG)std::max(rnd(ay), rnd(by)) + 1 });
    }
    return emit(dc, { f }, false);
}
static inline __attribute__((always_inline)) void fast_cosmetic_seg(
    uint8_t *base, ptrdiff_t pitch, int cx0, int cy0, int cx1, int cy1, uint32_t px,
    int64_t ax, int64_t ay, int64_t bx, int64_t by)
{
    int64_t dx = bx - ax, dy = by - ay;
    int64_t adx = dx < 0 ? -dx : dx, ady = dy < 0 ? -dy : dy;
    if (adx == 0 && ady == 0) return;
    int sx = dx >= 0 ? 1 : -1, sy = dy >= 0 ? 1 : -1;
    int px0 = (int)ax, py0 = (int)ay;
    if (adx >= ady) {
        int64_t err = 2 * ady - adx + (sy > 0 ? -1 : 0);
        for (int64_t i = 0; i < adx; i++) {
            if (px0 >= cx0 && px0 < cx1 && py0 >= cy0 && py0 < cy1)
                ((uint32_t *)(base + (ptrdiff_t)py0 * pitch))[px0] = px;
            px0 += sx;
            if (err >= 0) { py0 += sy; err -= 2 * adx; }
            err += 2 * ady;
        }
    } else {
        int64_t err = 2 * adx - ady + (sx > 0 ? -1 : 0);
        for (int64_t i = 0; i < ady; i++) {
            if (px0 >= cx0 && px0 < cx1 && py0 >= cy0 && py0 < cy1)
                ((uint32_t *)(base + (ptrdiff_t)py0 * pitch))[px0] = px;
            py0 += sy;
            if (err >= 0) { px0 += sx; err -= 2 * ady; }
            err += 2 * adx;
        }
    }
}
static WINAPI TT_NOSP BOOL tt_LineTo(HDC h, int x, int y)
{
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            const gdi_bitmap *b = dc->surface;
            if (__builtin_expect(!recording(dc) &&
                                 !dc->track_bounds && !dc->visrgn && !dc->s.meta &&
                                 (!dc->s.clip || !dc->s.clip->r.data) &&
                                 dc->origin.x == 0 && dc->origin.y == 0 &&
                                 !(dc->s.layout & 1u) && dc->s.mapmode == 1 &&
                                 dc->s.wnd_ext.cx == 1 && dc->s.wnd_ext.cy == 1 &&
                                 dc->s.vp_ext.cx == 1 && dc->s.vp_ext.cy == 1 &&
                                 dc->s.world.m11 == 1.0 && dc->s.world.m22 == 1.0 &&
                                 dc->s.world.m12 == 0.0 && dc->s.world.m21 == 0.0 &&
                                 dc->s.world.dx == 0.0 && dc->s.world.dy == 0.0 &&
                                 dc->s.rop2 == 13 &&
                                 b && b->top && !b->view && b->argb(), 1)) {
                double cx = dc->s.cur_x, cy = dc->s.cur_y;
                int ix0 = (int)cx, iy0 = (int)cy;
                if (__builtin_expect((double)ix0 == cx && (double)iy0 == cy, 1)) {
                    gdi_pen *pen = static_cast<gdi_pen *>(gdi_get_shared(dc->s.pen, G_PEN));
                    if (__builtin_expect(pen && !pen->ext && pen->style == 0 /* PS_SOLID */ && pen->width <= 1, 1)) {
                        COLORREF col = (pen->handle == stock[19]) ? dc->s.dc_pen : pen->color;
                        if (__builtin_expect((col >> 24) == 0u || (col >> 24) == 2u, 1)) {
                            int64_t ox = (int64_t)dc->s.vp_org.x - (int64_t)dc->s.wnd_org.x;
                            int64_t oy = (int64_t)dc->s.vp_org.y - (int64_t)dc->s.wnd_org.y;
                            int64_t ax = (int64_t)ix0 + ox, ay = (int64_t)iy0 + oy;
                            int64_t bx = (int64_t)x + ox, by = (int64_t)y + oy;
                            if (__builtin_expect((ax >= 0x7FFFFFF || ax <= -0x7FFFFFF ||
                                                  ay >= 0x7FFFFFF || ay <= -0x7FFFFFF ||
                                                  bx >= 0x7FFFFFF || bx <= -0x7FFFFFF ||
                                                  by >= 0x7FFFFFF || by <= -0x7FFFFFF), 0)) {
                                if (TT_64) tt_set_last_error(ERROR_INVALID_PARAMETER);
                                return FALSE;
                            }
                            int64_t dx = bx - ax, dy = by - ay;
                            int64_t adx = dx < 0 ? -dx : dx, ady = dy < 0 ? -dy : dy;
                            if (__builtin_expect(adx <= 4096 && ady <= 4096, 1)) {
                                dc->s.cur_x = x; dc->s.cur_y = y;
                                if (adx == 0 && ady == 0) return TRUE;
                                int cx0 = dc->vis.left > 0 ? dc->vis.left : 0;
                                int cy0 = dc->vis.top > 0 ? dc->vis.top : 0;
                                int cx1 = dc->vis.right < b->w ? dc->vis.right : b->w;
                                int cy1 = dc->vis.bottom < b->h ? dc->vis.bottom : b->h;
                                if (dc->s.clip) {
                                    const pixman_box32_t &ce = dc->s.clip->r.extents;
                                    if (ce.x1 > cx0) cx0 = ce.x1;
                                    if (ce.y1 > cy0) cy0 = ce.y1;
                                    if (ce.x2 < cx1) cx1 = ce.x2;
                                    if (ce.y2 < cy1) cy1 = ce.y2;
                                }
                                if (cx0 >= cx1 || cy0 >= cy1) return TRUE;
                                uint32_t px = ((col & 0xFFu) << 16) | (col & 0xFF00u) | ((col >> 16) & 0xFFu);
                                fast_cosmetic_seg(b->top, b->pitch, cx0, cy0, cx1, cy1, px, ax, ay, bx, by);
                                return TRUE;
                            }
                        }
                    }
                }
            }
        }
    }
    return line_to_slow(h, x, y);
}
static BOOL emit_one(gdi_dc *dc, figure &&f, bool filled, bool winding = false, bool lattice = false)
{
    figures figs;
    if (!tt::try_vec_grow(figs, figs.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    figs.push_back(std::move(f));
    return emit(dc, figs, filled, winding, lattice);
}
static bool points_figure(gdi_dc *dc, const POINT *pts, size_t n, figure &f)
{
    size_t nx = 0, ny = 0;
    if (!tt::checked_add(f.x.size(), n, &nx) || !tt::try_vec_grow(f.x, nx) ||
        !tt::checked_add(f.y.size(), n, &ny) || !tt::try_vec_grow(f.y, ny)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    for (size_t i = 0; i < n; i++) { double x, y; dev(dc, pts[i].x, pts[i].y, &x, &y); f.x.push_back(x); f.y.push_back(y); }
    return true;
}
/* a drawing call's own copy of the program's points/counts, read once without throwing STL allocation:
 * unreadable ones fail with the last error as it was (sweep112, gdiptr.Polyline.points) */
template <class T> struct guest_counts_buf {
    T fixed[64];
    std::unique_ptr<T[]> heap;
    T *p = nullptr;
    bool read(const T *src, size_t n, bool set_err_on_oom = true)
    {
        if (!n) { p = fixed; return true; }
        size_t bytes = 0;
        if (!tt::checked_mul(n, sizeof(T), &bytes)) {
            if (set_err_on_oom) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        if (!tt_mem_readable(src, bytes)) return false;
        if (n <= 64) p = fixed;
        else {
            heap.reset(new (std::nothrow) T[n]);
            p = heap.get();
            if (!p) {
                if (set_err_on_oom) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return false;
            }
        }
        return tt_peek_copy(p, src, bytes);
    }
    bool take(const T **src, size_t n, bool set_err_on_oom = true)
    {
        if (!read(*src, n, set_err_on_oom)) return false;
        *src = p;
        return true;
    }
};
using guest_points = guest_counts_buf<POINT>;
static WINAPI __attribute__((noinline)) BOOL polyline_slow(HDC h, const POINT *pts, int n)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !pts) return FALSE;
    if (n < 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* Win11 */
    guest_points copy;
    if (!copy.take(&pts, (size_t)n)) return FALSE;
    if (dc->mf) { tt_mf_poly(dc, MF_POLYLINE, pts, n); if (!recording(dc)) return TRUE; }
    figure f;
    if (!points_figure(dc, pts, (size_t)n, f)) return FALSE;
    return emit_one(dc, std::move(f), false);
}
static WINAPI TT_NOSP BOOL tt_Polyline(HDC h, const POINT *pts, int n)
{
    if (__builtin_expect(!pts, 0)) return FALSE;
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (__builtin_expect(n < 2, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* Win11 */
            const gdi_bitmap *b = dc->surface;
            if (__builtin_expect(n <= 64 && !recording(dc) &&
                                 !dc->track_bounds && !dc->visrgn && !dc->s.meta &&
                                 (!dc->s.clip || !dc->s.clip->r.data) &&
                                 dc->origin.x == 0 && dc->origin.y == 0 &&
                                 !(dc->s.layout & 1u) && dc->s.mapmode == 1 &&
                                 dc->s.wnd_ext.cx == 1 && dc->s.wnd_ext.cy == 1 &&
                                 dc->s.vp_ext.cx == 1 && dc->s.vp_ext.cy == 1 &&
                                 dc->s.world.m11 == 1.0 && dc->s.world.m22 == 1.0 &&
                                 dc->s.world.m12 == 0.0 && dc->s.world.m21 == 0.0 &&
                                 dc->s.world.dx == 0.0 && dc->s.world.dy == 0.0 &&
                                 dc->s.rop2 == 13 &&
                                 b && b->top && !b->view && b->argb(), 1)) {
                gdi_pen *pen = static_cast<gdi_pen *>(gdi_get_shared(dc->s.pen, G_PEN));
                if (__builtin_expect(pen && !pen->ext && pen->style == 0 /* PS_SOLID */ && pen->width <= 1, 1)) {
                    COLORREF col = (pen->handle == stock[19]) ? dc->s.dc_pen : pen->color;
                    if (__builtin_expect((col >> 24) == 0u || (col >> 24) == 2u, 1)) {
                        int64_t lx[64], ly[64];
                        int64_t ox = (int64_t)dc->s.vp_org.x - (int64_t)dc->s.wnd_org.x;
                        int64_t oy = (int64_t)dc->s.vp_org.y - (int64_t)dc->s.wnd_org.y;
                        bool in_range = true;
                        for (int i = 0; i < n; i++) {
                            uint32_t ux = 0, uy = 0;
                            if (__builtin_expect(!tt_peek_u32(&pts[i].x, &ux) || !tt_peek_u32(&pts[i].y, &uy), 0))
                                return FALSE;
                            int64_t ax = (int64_t)(int32_t)ux + ox;
                            int64_t ay = (int64_t)(int32_t)uy + oy;
                            lx[i] = ax; ly[i] = ay;
                            if (ax < -(int64_t)0x40000000 || ax > (int64_t)0x40000000 ||
                                ay < -(int64_t)0x40000000 || ay > (int64_t)0x40000000) in_range = false;
                            if (i > 0) {
                                int64_t dx = ax - lx[i - 1], dy = ay - ly[i - 1];
                                if ((dx < 0 ? -dx : dx) > 4096 || (dy < 0 ? -dy : dy) > 4096) in_range = false;
                            }
                        }
                        if (__builtin_expect(in_range, 1)) {
                            int cx0 = dc->vis.left > 0 ? dc->vis.left : 0;
                            int cy0 = dc->vis.top > 0 ? dc->vis.top : 0;
                            int cx1 = dc->vis.right < b->w ? dc->vis.right : b->w;
                            int cy1 = dc->vis.bottom < b->h ? dc->vis.bottom : b->h;
                            if (dc->s.clip) {
                                const pixman_box32_t &ce = dc->s.clip->r.extents;
                                if (ce.x1 > cx0) cx0 = ce.x1;
                                if (ce.y1 > cy0) cy0 = ce.y1;
                                if (ce.x2 < cx1) cx1 = ce.x2;
                                if (ce.y2 < cy1) cy1 = ce.y2;
                            }
                            if (cx0 < cx1 && cy0 < cy1) {
                                uint32_t px = ((col & 0xFFu) << 16) | (col & 0xFF00u) | ((col >> 16) & 0xFFu);
                                for (int i = 0; i + 1 < n; i++)
                                    fast_cosmetic_seg(b->top, b->pitch, cx0, cy0, cx1, cy1, px,
                                                      lx[i], ly[i], lx[i + 1], ly[i + 1]);
                            }
                            return TRUE;
                        }
                    }
                }
            }
        }
    }
    return polyline_slow(h, pts, n);
}
static BOOL polyline_to_core(gdi_dc *dc, const POINT *pts, DWORD n)
{
    if (recording(dc)) {
        for (DWORD i = 0; i < n; i++) path_lineto(dc, pts[i].x, pts[i].y);
        if (n) { dc->s.cur_x = pts[n - 1].x; dc->s.cur_y = pts[n - 1].y; }
    } else {
        figure f; double x, y; dev(dc, dc->s.cur_x, dc->s.cur_y, &x, &y);
        size_t need = 0;
        if (!tt::checked_add((size_t)n, (size_t)1, &need) ||
            !tt::try_vec_grow(f.x, need) || !tt::try_vec_grow(f.y, need)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        f.x.push_back(x); f.y.push_back(y);
        if (!points_figure(dc, pts, (size_t)n, f)) return FALSE;
        if (!emit_one(dc, std::move(f), false)) return FALSE;
        if (n) { dc->s.cur_x = pts[n - 1].x; dc->s.cur_y = pts[n - 1].y; }
    }
    return TRUE;
}
static WINAPI BOOL tt_PolylineTo(HDC h, const POINT *pts, DWORD n)
{
    if (!pts) return FALSE;
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            const POINT *src = pts;
            guest_points copy;
            if (!copy.take(&src, (size_t)n)) return FALSE;
            return polyline_to_core(dc, src, n);
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !pts) return FALSE;
    guest_points copy;
    if (!copy.take(&pts, (size_t)n)) return FALSE;
    if (dc->mf) {
        if (n > (DWORD)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (dc->type == G_ENHMETADC && n) tt_mf_grow(dc, rnd(dc->s.cur_x), rnd(dc->s.cur_y));
        tt_mf_poly(dc, MF_POLYLINETO, pts, (int)n);
        if (!recording(dc)) { if (n) { dc->s.cur_x = pts[n - 1].x; dc->s.cur_y = pts[n - 1].y; } return TRUE; }
    }
    return polyline_to_core(dc, pts, n);
}
static BOOL poly_polyline_core(gdi_dc *dc, const POINT *pts, const DWORD *counts, DWORD n, bool draw = true)
{
    guest_counts_buf<DWORD> cnt;
    if (!cnt.read(counts, n)) return FALSE;
    size_t total = 0;
    for (DWORD i = 0; i < n; i++) {
        if (cnt.p[i] < 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt::checked_add(total, (size_t)cnt.p[i], &total)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    guest_points copy;
    if (!copy.take(&pts, total) || !draw) return FALSE;
    figures figs;
    if (!tt::try_vec_grow(figs, (size_t)n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (DWORD i = 0; i < n; i++) {
        figure f;
        if (!points_figure(dc, pts, (size_t)cnt.p[i], f)) return FALSE;
        figs.push_back(std::move(f));
        pts += cnt.p[i];
    }
    return emit(dc, figs, false);
}
static WINAPI BOOL tt_PolyPolyline(HDC h, const POINT *pts, const DWORD *counts, DWORD n)
{
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (!pts || !counts) return FALSE;
            return poly_polyline_core(dc, pts, counts, n);
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (dc->mf && dc->type == G_ENHMETADC) {
        if (n == 0) { tt_mf_polypolyline(dc, nullptr, nullptr, 0); return FALSE; }
        guest_counts_buf<DWORD> cnt;
        if (!pts || !counts || !cnt.read(counts, n, false)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        size_t total = 0; bool bad = false;
        for (DWORD i = 0; i < n; i++) {
            if (cnt.p[i] < 2) bad = true;
            if (!tt::checked_add(total, (size_t)cnt.p[i], &total)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
        guest_points copy;
        if (!copy.take(&pts, total)) return FALSE;
        tt_mf_polypolyline(dc, pts, cnt.p, n);
        if (bad) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!recording(dc)) return TRUE;
        figures figs;
        if (!tt::try_vec_grow(figs, (size_t)n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (DWORD i = 0; i < n; i++) {
            figure f;
            if (!points_figure(dc, pts, (size_t)cnt.p[i], f)) return FALSE;
            figs.push_back(std::move(f));
            pts += cnt.p[i];
        }
        return emit(dc, figs, false);
    }
    if (!pts || !counts) return FALSE;
    return poly_polyline_core(dc, pts, counts, n, dc->type != G_METADC);
}
static WINAPI __attribute__((noinline)) BOOL polygon_impl(HDC h, const POINT *pts, int n)
{
    if (!pts) return FALSE;
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (n < 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (gdi_brush_shared_safe(dc->s.brush)) {
                const POINT *src = pts;
                guest_points copy;
                if (!copy.take(&src, (size_t)n)) return FALSE;
                figure f;
                if (!points_figure(dc, src, (size_t)n, f)) return FALSE;
                f.closed = true;
                return emit_one(dc, std::move(f), true, dc->s.polyfill == 2, true);
            }
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !pts) return FALSE;
    if (n < 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* Win11 */
    guest_points copy;
    if (!copy.take(&pts, (size_t)n)) return FALSE;
    if (dc->mf) { tt_mf_poly(dc, MF_POLYGON, pts, n); if (!recording(dc)) return TRUE; }
    figure f;
    if (!points_figure(dc, pts, (size_t)n, f)) return FALSE;
    f.closed = true;
    return emit_one(dc, std::move(f), true, dc->s.polyfill == 2, true);
}
static WINAPI TT_NOSP BOOL tt_Polygon(HDC h, const POINT *pts, int n)
{
    if (__builtin_expect(!pts, 0)) return FALSE;
    return polygon_impl(h, pts, n);
}
static WINAPI BOOL tt_PolyPolygon(HDC h, const POINT *pts, const INT *counts, int n)
{
    if (!pts || !counts) return FALSE;
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (n < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (!n) return FALSE;
            if (recording(dc) || gdi_brush_shared_safe(dc->s.brush)) {
                guest_counts_buf<INT> cnt;
                if (!cnt.read(counts, (DWORD)n)) return FALSE;
                size_t total = 0;
                for (int i = 0; i < n; i++) {
                    if (cnt.p[i] < 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
                    if (!tt::checked_add(total, (size_t)cnt.p[i], &total)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                }
                const POINT *src = pts;
                guest_points copy;
                if (!copy.take(&src, total)) return FALSE;
                figures figs;
                if (!tt::try_vec_grow(figs, (size_t)n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                for (int i = 0; i < n; i++) {
                    figure f;
                    if (!points_figure(dc, src, (size_t)cnt.p[i], f)) return FALSE;
                    f.closed = true;
                    figs.push_back(std::move(f));
                    src += cnt.p[i];
                }
                return emit(dc, figs, true, dc->s.polyfill == 2, true);
            }
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !pts || !counts) return FALSE;
    if (n < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!n) return FALSE;   /* Win11: no polygons fails, the last error untouched */
    guest_counts_buf<INT> cnt;
    if (!cnt.read(counts, (DWORD)n)) return FALSE;
    size_t total = 0;
    for (int i = 0; i < n; i++) {
        if (cnt.p[i] < 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* Win11 */
        if (!tt::checked_add(total, (size_t)cnt.p[i], &total)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    guest_points copy;
    if (!copy.take(&pts, total)) return FALSE;
    if (dc->mf) { tt_mf_polypolygon(dc, pts, cnt.p, n); if (!recording(dc)) return TRUE; }
    figures figs;
    if (!tt::try_vec_grow(figs, (size_t)n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (int i = 0; i < n; i++) {
        figure f;
        if (!points_figure(dc, pts, (size_t)cnt.p[i], f)) return FALSE;
        f.closed = true;
        figs.push_back(std::move(f));
        pts += cnt.p[i];
    }
    return emit(dc, figs, true, dc->s.polyfill == 2, true);
}
static BOOL poly_bezier_core(gdi_dc *dc, const POINT *pts, DWORD n)
{
    if (recording(dc)) {
        for (DWORD i = 0; i < n; i++) {
            double x, y; dev(dc, pts[i].x, pts[i].y, &x, &y);
            path_push(dc->path, x, y, i == 0 ? 6 : 4);
        }
        dc->path.new_fig = true;
        dc->path.use_fig_start = false;
        return TRUE;
    }
    figure f; double x, y; dev(dc, pts[0].x, pts[0].y, &x, &y); f.x.push_back(x); f.y.push_back(y);
    for (size_t i = 1; i + 2 < (size_t)n; i += 3) {
        double p[6]; for (int k = 0; k < 3; k++) dev(dc, pts[i + k].x, pts[i + k].y, &p[k * 2], &p[k * 2 + 1]);
        bezier(f.x, f.y, f.x.back(), f.y.back(), p[0], p[1], p[2], p[3], p[4], p[5]);
    }
    return emit(dc, { f }, false);
}
static WINAPI BOOL tt_PolyBezier(HDC h, const POINT *pts, DWORD n)
{
    if (!pts) return FALSE;
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (n < 4 || (n - 1) % 3) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            const POINT *src = pts;
            guest_points copy;
            if (!copy.take(&src, (size_t)n)) return FALSE;
            return poly_bezier_core(dc, src, n);
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !pts) return FALSE;
    if (n < 4 || (n - 1) % 3) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* not 3n+1 points with n >= 1 (Win11: a single point fails) */
    guest_points copy;
    if (!copy.take(&pts, (size_t)n)) return FALSE;
    if (dc->mf) {
        if (n > (DWORD)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tt_mf_poly(dc, MF_POLYBEZIER, pts, (int)n);
        if (!recording(dc)) return TRUE;
    }
    return poly_bezier_core(dc, pts, n);
}
static BOOL poly_bezier_to_core(gdi_dc *dc, const POINT *pts, DWORD n)
{
    if (recording(dc)) {
        if (n) {
            path_ensure_fig(dc);
            gdi_path &p = dc->path;
            for (DWORD i = 0; i < n; i++) { double x, y; dev(dc, pts[i].x, pts[i].y, &x, &y); path_push(p, x, y, 4); }
            dc->s.cur_x = pts[n - 1].x; dc->s.cur_y = pts[n - 1].y;
        }
    } else {
        figure f; double x, y; dev(dc, dc->s.cur_x, dc->s.cur_y, &x, &y); f.x.push_back(x); f.y.push_back(y);
        for (size_t i = 0; i + 2 < (size_t)n; i += 3) {
            double p[6]; for (int k = 0; k < 3; k++) dev(dc, pts[i + k].x, pts[i + k].y, &p[k * 2], &p[k * 2 + 1]);
            bezier(f.x, f.y, f.x.back(), f.y.back(), p[0], p[1], p[2], p[3], p[4], p[5]);
        }
        if (n) { dc->s.cur_x = pts[n - 1].x; dc->s.cur_y = pts[n - 1].y; }
        emit(dc, { f }, false);
    }
    return TRUE;
}
static WINAPI BOOL tt_PolyBezierTo(HDC h, const POINT *pts, DWORD n)
{
    if (!pts) return FALSE;
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (n % 3) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            const POINT *src = pts;
            guest_points copy;
            if (!copy.take(&src, (size_t)n)) return FALSE;
            return poly_bezier_to_core(dc, src, n);
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !pts) return FALSE;
    if (n % 3) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    guest_points copy;
    if (!copy.take(&pts, (size_t)n)) return FALSE;
    if (dc->mf) {
        if (n > (DWORD)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (dc->type == G_ENHMETADC && n) tt_mf_grow(dc, rnd(dc->s.cur_x), rnd(dc->s.cur_y));
        tt_mf_poly(dc, MF_POLYBEZIERTO, pts, (int)n);
        if (!recording(dc)) { if (n) { dc->s.cur_x = pts[n - 1].x; dc->s.cur_y = pts[n - 1].y; } return TRUE; }
    }
    return poly_bezier_to_core(dc, pts, n);
}
static BOOL poly_draw_core(gdi_dc *dc, const POINT *pts, const BYTE *types, int n)
{
    if (recording(dc)) {
        gdi_path &p = dc->path;
        double saved_x = dc->s.cur_x, saved_y = dc->s.cur_y;
        bool saved_use = p.use_fig_start; double saved_fx = p.fx, saved_fy = p.fy;
        auto restore_fail = [&]() {
            dc->s.cur_x = saved_x; dc->s.cur_y = saved_y;
            p.new_fig = true; p.use_fig_start = saved_use; p.fx = saved_fx; p.fy = saved_fy;
        };
        for (int i = 0; i < n; i++) {
            BYTE raw = types[i], base = raw & ~1;
            if (raw == 1 || raw == 7) { restore_fail(); return FALSE; }
            if (base == 6) {
                double dx, dy; dev(dc, pts[i].x, pts[i].y, &dx, &dy);
                path_push(p, dx, dy, 6);
                p.new_fig = false;
                p.use_fig_start = false;
                dc->s.cur_x = pts[i].x; dc->s.cur_y = pts[i].y;
            } else if (base == 2) {
                path_ensure_fig(dc);
                double dx, dy; dev(dc, pts[i].x, pts[i].y, &dx, &dy);
                path_push(p, dx, dy, raw);
                dc->s.cur_x = pts[i].x; dc->s.cur_y = pts[i].y;
                if (raw & 1) path_mark_closed(dc);
            } else if (base == 4) {
                if (i + 2 >= n || types[i] != 4 || types[i + 1] != 4 || (types[i + 2] & ~1) != 4) {
                    restore_fail();
                    return FALSE;
                }
                path_ensure_fig(dc);
                for (int k = 0; k < 3; k++) {
                    double dx, dy; dev(dc, pts[i + k].x, pts[i + k].y, &dx, &dy);
                    path_push(p, dx, dy, types[i + k]);
                }
                dc->s.cur_x = pts[i + 2].x; dc->s.cur_y = pts[i + 2].y;
                if (types[i + 2] & 1) path_mark_closed(dc);
                i += 2;
            } else {
                restore_fail();
                return FALSE;
            }
        }
        return TRUE;
    }
    /* non-path mode: validate full sequence upfront before mutating current position */
    for (int i = 0; i < n; i++) {
        BYTE raw = types[i], base = raw & ~1;
        if (raw == 1 || raw == 7) return FALSE;
        if (base == 6 || base == 2) continue;
        if (base == 4) {
            if (i + 2 >= n || types[i] != 4 || types[i + 1] != 4 || (types[i + 2] & ~1) != 4) return FALSE;
            i += 2;
            continue;
        }
        return FALSE;
    }
    figures figs; figure cur;
    double x, y; dev(dc, dc->s.cur_x, dc->s.cur_y, &x, &y); cur.x.push_back(x); cur.y.push_back(y);
    for (int i = 0; i < n; i++) {
        BYTE t = types[i] & ~1;
        if (t == 6) { if (cur.x.size() > 1) figs.push_back(cur); cur = figure(); dev(dc, pts[i].x, pts[i].y, &x, &y); cur.x.push_back(x); cur.y.push_back(y); }
        else if (t == 2) { dev(dc, pts[i].x, pts[i].y, &x, &y); cur.x.push_back(x); cur.y.push_back(y); }
        else if (t == 4 && i + 2 < n) {
            double p[6]; for (int k = 0; k < 3; k++) dev(dc, pts[i + k].x, pts[i + k].y, &p[k * 2], &p[k * 2 + 1]);
            bezier(cur.x, cur.y, cur.x.back(), cur.y.back(), p[0], p[1], p[2], p[3], p[4], p[5]);
            i += 2;
        }
        if (types[i] & 1) { cur.closed = true; figs.push_back(cur); double lx = cur.x[0], ly = cur.y[0]; cur = figure(); cur.x.push_back(lx); cur.y.push_back(ly); }
    }
    if (cur.x.size() > 1) figs.push_back(cur);
    if (n) { dc->s.cur_x = pts[n - 1].x; dc->s.cur_y = pts[n - 1].y; }
    return emit(dc, figs, false);
}
static WINAPI BOOL tt_PolyDraw(HDC h, const POINT *pts, const BYTE *types, int n)
{
    if (!pts || !types || n < 0) return FALSE;
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            const POINT *src = pts;
            guest_points copy;
            if (!copy.take(&src, (size_t)n)) return FALSE;
            if (n && !tt_mem_readable(types, (size_t)n)) return FALSE;
            tt::guest_array<BYTE> type_copy((size_t)n);
            if (!type_copy.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            if (!type_copy.read(types, (size_t)n)) return FALSE;
            return poly_draw_core(dc, src, type_copy.p, n);
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !pts || !types || n < 0) return FALSE;
    if (dc->type == G_METADC) return FALSE;
    guest_points copy;
    if (!copy.take(&pts, (size_t)n)) return FALSE;
    if (n && !tt_mem_readable(types, (size_t)n)) return FALSE;
    tt::guest_array<BYTE> type_copy((size_t)n);
    if (!type_copy.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!type_copy.read(types, (size_t)n)) return FALSE;
    types = type_copy.p;
    if (dc->mf && dc->type == G_ENHMETADC) {
        tt_mf_polydraw(dc, pts, types, n);
        if (!recording(dc)) { if (n) { dc->s.cur_x = pts[n - 1].x; dc->s.cur_y = pts[n - 1].y; } return TRUE; }
    }
    return poly_draw_core(dc, pts, types, n);
}

/* ------------------------------------------------------------------ shapes */

static BOOL rectangle_core(gdi_dc *dc, int l, int t, int r, int b)
{
    if (dc->mf) {
        tt_mf_rect(dc, MF_RECTANGLE, l, t, r, b);
        if (dc->track_bounds) {
            double x0, y0, x1, y1; dev(dc, l, t, &x0, &y0); dev(dc, r, b, &x1, &y1);
            acc_bounds(dc, { (LONG)rnd(std::min(x0, x1)), (LONG)rnd(std::min(y0, y1)),
                             (LONG)rnd(std::max(x0, x1)), (LONG)rnd(std::max(y0, y1)) });
        }
        if (!recording(dc)) return TRUE;
    }
    if (recording(dc)) {
        double dl, dt, dr, db;
        if (!path_dev_box(dc, l, t, r, b, &dl, &dt, &dr, &db)) return TRUE;
        bool cw = dc->s.arcdir == 2;
        if (!cw) {
            path_push(dc->path, dr, dt, 6);
            path_push(dc->path, dl, dt, 2);
            path_push(dc->path, dl, db, 2);
            path_push(dc->path, dr, db, 2 | 1);
        } else {
            path_push(dc->path, dr, db, 6);
            path_push(dc->path, dl, db, 2);
            path_push(dc->path, dl, dt, 2);
            path_push(dc->path, dr, dt, 2 | 1);
        }
        dc->path.new_fig = true;
        dc->path.use_fig_start = false;
        return TRUE;
    }
    if (dc->track_bounds && dc->print) {
        double x0, y0, x1, y1; dev(dc, l, t, &x0, &y0); dev(dc, r, b, &x1, &y1);
        acc_bounds(dc, { (LONG)rnd(std::min(x0, x1)), (LONG)rnd(std::min(y0, y1)),
                         (LONG)rnd(std::max(x0, x1)), (LONG)rnd(std::max(y0, y1)) });
    }
    if (l == r || t == b) return TRUE;
    double dl, dt, dr, db; bool dev_coords = false;
    if (!shape_box(dc, l, t, r, b, &dl, &dt, &dr, &db, &dev_coords)) return TRUE;
    pen_info pi = pen_of(dc);
    if (dl == dr && dt == db && (pi.null || pi.cosmetic)) {
        /* 1x1 rectangle in GM_COMPATIBLE: draw a single pixel with the pen (or brush if null pen) */
        double dx = dl, dy = dt;
        if (!dev_coords) dev(dc, dl, dt, &dx, &dy);
        auto clampi = [](long long v) { return (int)std::max<long long>(INT_MIN / 2, std::min<long long>(INT_MAX / 2, v)); };
        int px = clampi(llrnd(dx) + dc->origin.x), py = clampi(llrnd(dy) + dc->origin.y);
        RECT need = { px, py, px + 1, py + 1 };
        painter pt(dc, &need);
        if (!pt.ok) return TRUE;
        gdi_paint p;
        if (gdi_pen_paint(dc, &p) || gdi_brush_paint(dc, &p)) {
            gdi_paint_pixel(&pt.v, &pt.clip, &p, px, py);
            pt.touch(px, py, px + 1, py + 1);
        }
        return TRUE;
    }
    figure f = rect_figure(dc, dl, dt, dr, db, dev_coords), in = f;
    /* Windows paints each pixel once: under a one-pixel pen the brush stays inside the outline (a non-copy ROP2 shows
     * it, Win11 26100); an axis-aligned box only, the outline already covers its right and bottom edge */
    if (!pi.null && pi.cosmetic && f.y[0] == f.y[1] && f.x[1] == f.x[2]) {
        double x0 = std::min(f.x[0], f.x[1]), x1 = std::max(f.x[0], f.x[1]);
        double y0 = std::min(f.y[0], f.y[2]), y1 = std::max(f.y[0], f.y[2]);
        if (x0 + 1 >= x1 || y0 + 1 >= y1) { in.x.clear(); in.y.clear(); }
        else {
            for (double &x : in.x) if (x == x0) x += 1;
            for (double &y : in.y) if (y == y0) y += 1;
        }
    }
    figures stroke_f = { f };
    figures fill_f;
    if (!in.x.empty()) fill_f.push_back(std::move(in));
    RECT need = figs_need(dc, stroke_f);
    draw_figures(dc, fill_f.empty() ? nullptr : &fill_f, false, false, &stroke_f, need);
    return TRUE;
}
static inline __attribute__((always_inline)) bool is_fast_32bpp_draw_dc(const gdi_dc *dc)
{
    const gdi_bitmap *b = dc->surface;
    return !dc->track_bounds && !dc->visrgn && !dc->s.clip && !dc->s.meta && !dc->path.open &&
           dc->origin.x == 0 && dc->origin.y == 0 &&
           !(dc->s.layout & 1u) && dc->s.mapmode == 1 && dc->s.graphics == 1 && dc->s.rop2 == 13 &&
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
static WINAPI __attribute__((noinline, cold)) BOOL rectangle_slow(HDC h, int l, int t, int r, int b)
{
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (gdi_brush_shared_safe(dc->s.brush)) return rectangle_core(dc, l, t, r, b);
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    return rectangle_core(dc, l, t, r, b);
}
static inline __attribute__((always_inline)) __attribute__((optimize("no-tree-loop-distribute-patterns")))
bool try_fast_32bpp_rect(gdi_dc *dc, int l, int t, int r, int b)
{
    if (!is_fast_32bpp_draw_dc(dc)) return false;
    if (l == r || t == b) return true;
    gdi_pen *pen = static_cast<gdi_pen *>(gdi_get_shared(dc->s.pen, G_PEN));
    gdi_brush *br = static_cast<gdi_brush *>(gdi_get_shared(dc->s.brush, G_BRUSH));
    if (!pen || !br) return false;
    int pst = pen->style & 0xF;
    bool pen_solid1 = (pst == 0 && !pen->ext && pen->width <= 1);
    bool br_null = (br->style == 1);
    bool br_solid = (br->style == 0);
    if (!pen_solid1 || (!br_null && !br_solid)) return false;
    COLORREF pc = pen->handle == stock[19] ? dc->s.dc_pen : pen->color;
    COLORREF bc = br->handle == stock[18] ? dc->s.dc_brush : br->color;
    bool p_ok = ((pc >> 24) == 0x00u || (pc >> 24) == 0x02u);
    bool b_ok = br_null || ((bc >> 24) == 0x00u || (bc >> 24) == 0x02u);
    if (!p_ok || !b_ok) return false;
    int64_t x0 = l < r ? l : r, x1 = l < r ? r : l;
    int64_t y0 = t < b ? t : b, y1 = t < b ? b : t;
    gdi_bitmap *bm = dc->surface;
    if (!br_null) {
        int64_t fx0 = x0 + 1, fx1 = x1 - 1;
        int64_t fy0 = y0 + 1, fy1 = y1 - 1;
        if (fx0 < 0) fx0 = 0;
        if (fy0 < 0) fy0 = 0;
        if (fx1 > bm->w) fx1 = bm->w;
        if (fy1 > bm->h) fy1 = bm->h;
        if (fx0 < fx1 && fy0 < fy1) {
            uint32_t bpx = ((bc & 0xFFu) << 16) | (bc & 0xFF00u) | ((bc >> 16) & 0xFFu);
            int64_t cnt = fx1 - fx0;
            uint8_t *row = bm->top + fy0 * (int64_t)bm->pitch + fx0 * 4;
            for (int64_t y = fy0; y < fy1; y++, row += bm->pitch) {
                uint32_t *p = (uint32_t *)row;
                for (int64_t i = 0; i < cnt; i++) p[i] = bpx;
            }
        }
    }
    uint32_t ppx = ((pc & 0xFFu) << 16) | (pc & 0xFF00u) | ((pc >> 16) & 0xFFu);
    int64_t cx0 = x0 < 0 ? 0 : x0, cx1 = x1 > bm->w ? bm->w : x1;
    if (cx0 < cx1) {
        int64_t cnt = cx1 - cx0;
        if (y0 >= 0 && y0 < bm->h) {
            uint32_t *p = (uint32_t *)(bm->top + y0 * (int64_t)bm->pitch) + cx0;
            for (int64_t i = 0; i < cnt; i++) p[i] = ppx;
        }
        if (y1 - 1 > y0 && y1 - 1 >= 0 && y1 - 1 < bm->h) {
            uint32_t *p = (uint32_t *)(bm->top + (y1 - 1) * (int64_t)bm->pitch) + cx0;
            for (int64_t i = 0; i < cnt; i++) p[i] = ppx;
        }
    }
    int64_t cy0 = (y0 + 1) < 0 ? 0 : (y0 + 1);
    int64_t cy1 = (y1 - 1) > bm->h ? bm->h : (y1 - 1);
    if (cy0 < cy1) {
        if (x0 >= 0 && x0 < bm->w) {
            uint8_t *row = bm->top + cy0 * (int64_t)bm->pitch + x0 * 4;
            for (int64_t y = cy0; y < cy1; y++, row += bm->pitch) *(uint32_t *)row = ppx;
        }
        if (x1 - 1 > x0 && x1 - 1 >= 0 && x1 - 1 < bm->w) {
            uint8_t *row = bm->top + cy0 * (int64_t)bm->pitch + (x1 - 1) * 4;
            for (int64_t y = cy0; y < cy1; y++, row += bm->pitch) *(uint32_t *)row = ppx;
        }
    }
    return true;
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
BOOL tt_Rectangle(HDC h, int l, int t, int r, int b)
{
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (try_fast_32bpp_rect(dc, l, t, r, b)) return TRUE;
        }
    }
    return rectangle_slow(h, l, t, r, b);
}
static BOOL ellipse_core(gdi_dc *dc, int l, int t, int r, int b)
{
    if (dc->mf) { tt_mf_rect(dc, MF_ELLIPSE, l, t, r, b); if (!recording(dc)) return TRUE; }
    if (recording(dc)) {
        double dl, dt, dr, db;
        if (!path_dev_box(dc, l, t, r, b, &dl, &dt, &dr, &db)) return TRUE;
        double cy = (dt + db) / 2.0;
        bool cw = dc->s.arcdir == 2;
        path_push(dc->path, dr, cy, 6);
        path_arc_beziers(dc, dl, dt, dr, db, 0.0, cw ? -2.0 * M_PI : 2.0 * M_PI, true);
        dc->path.type.back() |= 1;
        dc->path.new_fig = true;
        dc->path.use_fig_start = false;
        return TRUE;
    }
    double dl, dt, dr, db; bool dev_coords = false;
    if (!shape_box(dc, l, t, r, b, &dl, &dt, &dr, &db, &dev_coords)) return TRUE;
    figure f; f.closed = true;
    ellipse_points(dc, dl, dt, dr, db, 0, 2 * M_PI, f.x, f.y, dev_coords);
    f.x.pop_back(); f.y.pop_back();
    return emit(dc, { f }, true);
}
static WINAPI __attribute__((noinline, cold)) BOOL ellipse_slow(HDC h, int l, int t, int r, int b)
{
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (gdi_brush_shared_safe(dc->s.brush)) return ellipse_core(dc, l, t, r, b);
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return ellipse_core(dc, l, t, r, b);
}
static WINAPI TT_NOSP BOOL tt_Ellipse(HDC h, int l, int t, int r, int b)
{
    if (__builtin_expect(l == r || t == b, 0)) {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (!dc->mf && is_fast_32bpp_draw_dc(dc)) return TRUE;
        }
    }
    return ellipse_slow(h, l, t, r, b);
}
static BOOL roundrect_core(gdi_dc *dc, int l, int t, int r, int b, int ew, int eh)
{
    if (dc->mf) { tt_mf_roundrect(dc, l, t, r, b, ew, eh); if (!recording(dc)) return TRUE; }
    if (recording(dc)) {
        double dl, dt, dr, db;
        if (!path_dev_box(dc, l, t, r, b, &dl, &dt, &dr, &db)) return TRUE;
        bool cw = dc->s.arcdir == 2;
        if (ew == 0 || eh == 0) {
            if (!cw) {
                path_push(dc->path, dr, dt, 6);
                path_push(dc->path, dl, dt, 2);
                path_push(dc->path, dl, db, 2);
                path_push(dc->path, dr, db, 2 | 1);
            } else {
                path_push(dc->path, dr, db, 6);
                path_push(dc->path, dl, db, 2);
                path_push(dc->path, dl, dt, 2);
                path_push(dc->path, dr, dt, 2 | 1);
            }
            dc->path.new_fig = true;
            dc->path.use_fig_start = false;
            return TRUE;
        }
        double rx = std::min(fabs((double)ew * gdi_scale_x(dc)), dr - dl) / 2.0;
        double ry = std::min(fabs((double)eh * gdi_scale_y(dc)), db - dt) / 2.0;
        if (!cw) {
            path_push(dc->path, dr, dt + ry, 6);
            path_arc_beziers(dc, dr - 2 * rx, dt, dr, dt + 2 * ry, 0.0, M_PI / 2.0, true);
            path_push(dc->path, dl + rx, dt, 2);
            path_arc_beziers(dc, dl, dt, dl + 2 * rx, dt + 2 * ry, M_PI / 2.0, M_PI / 2.0, true);
            path_push(dc->path, dl, db - ry, 2);
            path_arc_beziers(dc, dl, db - 2 * ry, dl + 2 * rx, db, M_PI, M_PI / 2.0, true);
            path_push(dc->path, dr - rx, db, 2);
            path_arc_beziers(dc, dr - 2 * rx, db - 2 * ry, dr, db, 3.0 * M_PI / 2.0, M_PI / 2.0, true);
        } else {
            path_push(dc->path, dr, db - ry, 6);
            path_arc_beziers(dc, dr - 2 * rx, db - 2 * ry, dr, db, 0.0, -M_PI / 2.0, true);
            path_push(dc->path, dl + rx, db, 2);
            path_arc_beziers(dc, dl, db - 2 * ry, dl + 2 * rx, db, -M_PI / 2.0, -M_PI / 2.0, true);
            path_push(dc->path, dl, dt + ry, 2);
            path_arc_beziers(dc, dl, dt, dl + 2 * rx, dt + 2 * ry, -M_PI, -M_PI / 2.0, true);
            path_push(dc->path, dr - rx, dt, 2);
            path_arc_beziers(dc, dr - 2 * rx, dt, dr, dt + 2 * ry, -3.0 * M_PI / 2.0, -M_PI / 2.0, true);
        }
        dc->path.type.back() |= 1;
        dc->path.new_fig = true;
        dc->path.use_fig_start = false;
        return TRUE;
    }
    double dl, dt, dr, db; bool dev_coords = false;
    if (!shape_box(dc, l, t, r, b, &dl, &dt, &dr, &db, &dev_coords)) return TRUE;
    double aew = ew < 0 ? -(double)ew : (double)ew;
    double aeh = eh < 0 ? -(double)eh : (double)eh;
    double rx = std::min(dev_coords ? aew * gdi_scale_x(dc) : aew, dr - dl) / 2.0;
    double ry = std::min(dev_coords ? aeh * gdi_scale_y(dc) : aeh, db - dt) / 2.0;
    if (rx < 1 || ry < 1) {
        figures fs = { rect_figure(dc, dl, dt, dr, db, dev_coords) };
        RECT need = figs_need(dc, fs);
        draw_figures(dc, &fs, false, false, &fs, need);
        return TRUE;
    }
    figure f; f.closed = true;
    /* four quarter ellipses, counter-clockwise from the top right */
    ellipse_points(dc, dr - 2 * rx, dt, dr, dt + 2 * ry, 0, M_PI / 2, f.x, f.y, dev_coords);
    ellipse_points(dc, dl, dt, dl + 2 * rx, dt + 2 * ry, M_PI / 2, M_PI / 2, f.x, f.y, dev_coords);
    ellipse_points(dc, dl, db - 2 * ry, dl + 2 * rx, db, M_PI, M_PI / 2, f.x, f.y, dev_coords);
    ellipse_points(dc, dr - 2 * rx, db - 2 * ry, dr, db, 3 * M_PI / 2, M_PI / 2, f.x, f.y, dev_coords);
    return emit(dc, { f }, true);
}
static WINAPI __attribute__((noinline, cold)) BOOL roundrect_slow(HDC h, int l, int t, int r, int b, int ew, int eh)
{
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (gdi_brush_shared_safe(dc->s.brush)) return roundrect_core(dc, l, t, r, b, ew, eh);
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return roundrect_core(dc, l, t, r, b, ew, eh);
}
static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
BOOL tt_RoundRect(HDC h, int l, int t, int r, int b, int ew, int eh)
{
    if (l == r || t == b || (ew > -2 && ew < 2) || (eh > -2 && eh < 2)) {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (try_fast_32bpp_rect(dc, l, t, r, b)) return TRUE;
        }
    }
    return roundrect_slow(h, l, t, r, b, ew, eh);
}
/* kind: 0 Arc, 1 Chord, 2 Pie, 3 ArcTo */
static BOOL arc_shape_core(gdi_dc *dc, int l, int t, int r, int b, int xs, int ys, int xe, int ye, int kind)
{
    if (l > r) std::swap(l, r);
    if (t > b) std::swap(t, b);
    double dl = l, dt = t, dr = r, db = b;
    if (dc->s.graphics == 1) { if (dr > dl) dr -= 1; if (db > dt) db -= 1; }
    double a0 = radial_angle(dl, dt, dr, db, xs, ys), a1 = radial_angle(dl, dt, dr, db, xe, ye);
    double sw = sweep_of(dc, a0, a1);
    double cx = (dl + dr) / 2.0, cy = (dt + db) / 2.0, rx = (dr - dl) / 2.0, ry = (db - dt) / 2.0;
    if (recording(dc)) {
        double sx = cx + rx * cos(a0), sy = cy - ry * sin(a0);
        if (kind == 3) {
            path_ensure_fig(dc);
            path_push_pt(dc, sx, sy, 2, false);
        } else {
            path_push_pt(dc, sx, sy, 6, false);
        }
        path_arc_beziers(dc, dl, dt, dr, db, a0, sw, false);
        if (kind == 2) path_push_pt(dc, cx, cy, 2 | 1, false);
        else if (kind == 1) dc->path.type.back() |= 1;
        if (kind == 3) {
            double ae = a0 + sw;
            dc->s.cur_x = cx + rx * cos(ae); dc->s.cur_y = cy - ry * sin(ae);
        } else {
            dc->path.new_fig = true;
            dc->path.use_fig_start = false;
        }
        return TRUE;
    }
    if (kind < 3 && (l == r || t == b)) return TRUE;   /* Windows: an empty bounding box draws nothing */
    figure f;
    if (kind == 3) { double x, y; dev(dc, dc->s.cur_x, dc->s.cur_y, &x, &y); f.x.push_back(x); f.y.push_back(y); }
    ellipse_points(dc, dl, dt, dr, db, a0, sw, f.x, f.y);
    if (kind == 2) { double x, y; dev(dc, cx, cy, &x, &y); f.x.push_back(x); f.y.push_back(y); }
    f.closed = kind == 1 || kind == 2;
    if (kind == 3) {
        double ae = a0 + sw;
        dc->s.cur_x = cx + rx * cos(ae); dc->s.cur_y = cy - ry * sin(ae);
    }
    return emit(dc, { f }, kind == 1 || kind == 2);
}
static WINAPI __attribute__((noinline)) BOOL arc_shape(HDC h, int l, int t, int r, int b, int xs, int ys, int xe, int ye, int kind)
{
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            bool fill = kind == 1 || kind == 2;
            if (!fill || recording(dc) || gdi_brush_shared_safe(dc->s.brush))
                return arc_shape_core(dc, l, t, r, b, xs, ys, xe, ye, kind);
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->type == G_METADC && kind == 3) return FALSE;   /* WMF has no ArcTo */
    if (dc->mf) {
        if (kind < 3) tt_mf_arc(dc, kind == 0 ? MF_ARC : kind == 1 ? MF_CHORD : MF_PIE, l, t, r, b, xs, ys, xe, ye);
        else tt_mf_arcto(dc, l, t, r, b, xs, ys, xe, ye);
        if (!recording(dc)) return TRUE;
    }
    return arc_shape_core(dc, l, t, r, b, xs, ys, xe, ye, kind);
}
static WINAPI TT_NOSP BOOL tt_Arc(HDC h, int l, int t, int r, int b, int xs, int ys, int xe, int ye) { return arc_shape(h, l, t, r, b, xs, ys, xe, ye, 0); }
static WINAPI TT_NOSP BOOL tt_Chord(HDC h, int l, int t, int r, int b, int xs, int ys, int xe, int ye) { return arc_shape(h, l, t, r, b, xs, ys, xe, ye, 1); }
static WINAPI TT_NOSP BOOL tt_Pie(HDC h, int l, int t, int r, int b, int xs, int ys, int xe, int ye) { return arc_shape(h, l, t, r, b, xs, ys, xe, ye, 2); }
static WINAPI TT_NOSP BOOL tt_ArcTo(HDC h, int l, int t, int r, int b, int xs, int ys, int xe, int ye) { return arc_shape(h, l, t, r, b, xs, ys, xe, ye, 3); }
static BOOL angle_arc_core(gdi_dc *dc, int x, int y, double rr, double a0, double sw)
{
    if (recording(dc)) {
        path_ensure_fig(dc);
        path_push_pt(dc, x + rr * cos(a0), y - rr * sin(a0), 2, false);
        path_arc_beziers(dc, x - rr, y - rr, x + rr, y + rr, a0, sw, false, true);
        dc->s.cur_x = x + rr * cos(a0 + sw); dc->s.cur_y = y - rr * sin(a0 + sw);
        return TRUE;
    }
    figure f; double px, py; dev(dc, dc->s.cur_x, dc->s.cur_y, &px, &py); f.x.push_back(px); f.y.push_back(py);
    ellipse_points(dc, x - rr, y - rr, x + rr, y + rr, a0, sw, f.x, f.y);
    dc->s.cur_x = x + rr * cos(a0 + sw); dc->s.cur_y = y - rr * sin(a0 + sw);
    return emit(dc, { f }, false);
}
static WINAPI BOOL tt_AngleArc(HDC h, int x, int y, DWORD radius, float start, float sweep)
{
    {
        memdc_shared_lock ml(h);
        if (gdi_dc *dc = ml.dc) {
            if (!isfinite(start) || !isfinite(sweep)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            return angle_arc_core(dc, x, y, (double)radius, start * M_PI / 180.0, sweep * M_PI / 180.0);
        }
    }
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->type == G_METADC) return FALSE;
    if (!isfinite(start) || !isfinite(sweep)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    double rr = radius, a0 = start * M_PI / 180.0, sw = sweep * M_PI / 180.0;
    if (dc->mf && dc->type == G_ENHMETADC) {
        tt_mf_anglearc(dc, x, y, radius, start, sweep);
        if (!recording(dc)) {
            dc->s.cur_x = x + rr * cos(a0 + sw); dc->s.cur_y = y - rr * sin(a0 + sw);
            return TRUE;
        }
    }
    return angle_arc_core(dc, x, y, rr, a0, sw);
}

/* ------------------------------------------------------------------ paths */

/* a path call in the wrong path state: win32k's ERROR_CAN_NOT_COMPLETE (WOW64 leaves the error alone) */
static inline void path_state_err() { if (TT_64) tt_set_last_error(ERROR_CAN_NOT_COMPLETE); }
static inline void path_reset_reuse(gdi_path &p, bool open)
{
    p.x.clear(); p.y.clear(); p.type.clear();
    p.open = open; p.closed = false; p.widened = false;
    p.new_fig = true; p.use_fig_start = false;
    p.fx = 0; p.fy = 0;
}
static WINAPI __attribute__((noinline, cold)) BOOL begin_path_slow(HDC h)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->type == G_METADC) return FALSE;
    if (dc->mf && dc->kind == 4) tt_mf_path(dc, 59 /* EMR_BEGINPATH */);
    dc->path = gdi_path(); dc->path.open = true;
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_BeginPath(HDC h)
{
    {
        gdi_guard_ms_in g; gdi_dc *dc = dc_locked(h);
        if (__builtin_expect(!dc, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (__builtin_expect(dc->type == G_METADC, 0)) return FALSE;
        if (__builtin_expect((dc->mf && dc->kind == 4) || dc->path.x.capacity() > 1024u, 0)) goto slow;
        path_reset_reuse(dc->path, true);
        return TRUE;
    }
slow:
    return begin_path_slow(h);
}
static WINAPI __attribute__((noinline, cold)) BOOL end_path_slow(HDC h)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->type == G_METADC) return FALSE;
    if (dc->mf && dc->kind == 4) tt_mf_path(dc, 60 /* EMR_ENDPATH */);   /* recorded even when it fails (Windows) */
    if (!dc->path.open) { path_state_err(); return FALSE; }
    dc->path.open = false; dc->path.closed = true;
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_EndPath(HDC h)
{
    {
        gdi_guard_ms_in g; gdi_dc *dc = dc_locked(h);
        if (__builtin_expect(!dc, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (__builtin_expect(dc->type == G_METADC, 0)) return FALSE;
        if (__builtin_expect(dc->mf && dc->kind == 4, 0)) goto slow;
        if (__builtin_expect(!dc->path.open, 0)) { path_state_err(); return FALSE; }
        dc->path.open = false; dc->path.closed = true;
        return TRUE;
    }
slow:
    return end_path_slow(h);
}
static WINAPI __attribute__((noinline, cold)) BOOL abort_path_slow(HDC h)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->type == G_METADC) return FALSE;
    if (dc->mf && dc->kind == 4) tt_mf_path(dc, 68 /* EMR_ABORTPATH */);
    dc->path = gdi_path();
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_AbortPath(HDC h)
{
    {
        gdi_guard_ms_in g; gdi_dc *dc = dc_locked(h);
        if (__builtin_expect(!dc, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (__builtin_expect(dc->type == G_METADC, 0)) return FALSE;
        if (__builtin_expect((dc->mf && dc->kind == 4) || dc->path.x.capacity() > 1024u, 0)) goto slow;
        path_reset_reuse(dc->path, false);
        return TRUE;
    }
slow:
    return abort_path_slow(h);
}
static WINAPI __attribute__((noinline, cold)) BOOL close_figure_slow(HDC h)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->type == G_METADC) return FALSE;
    if (dc->mf && dc->kind == 4) tt_mf_path(dc, 61 /* EMR_CLOSEFIGURE */);
    if (!dc->path.open) { path_state_err(); return FALSE; }
    if (!dc->path.type.empty() && !dc->path.new_fig) { dc->path.type.back() |= 1; path_mark_closed(dc); }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_CloseFigure(HDC h)
{
    {
        gdi_guard_ms_in g; gdi_dc *dc = dc_locked(h);
        if (__builtin_expect(!dc, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (__builtin_expect(dc->type == G_METADC, 0)) return FALSE;
        if (__builtin_expect(dc->mf && dc->kind == 4, 0)) goto slow;
        if (__builtin_expect(!dc->path.open, 0)) { path_state_err(); return FALSE; }
        size_t n = dc->path.type.size();
        if (n && !dc->path.new_fig) { dc->path.type.data()[n - 1] |= 1; path_mark_closed(dc); }
        return TRUE;
    }
slow:
    return close_figure_slow(h);
}
static bool take_path(gdi_dc *dc, figures *out)
{
    if (!dc->path.closed) { path_state_err(); return false; }
    *out = path_figures(dc->path);
    dc->path = gdi_path();
    return true;
}
static WINAPI __attribute__((noinline)) BOOL path_op(HDC h, bool do_fill, bool do_stroke)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    figures figs;
    uint32_t rec_type = do_fill ? (do_stroke ? 63 /* EMR_STROKEANDFILLPATH */ : 62 /* EMR_FILLPATH */) : 64 /* EMR_STROKEPATH */;
    if (!take_path(dc, &figs)) {
        if (dc->mf && dc->kind == 4) tt_mf_path_bounds(dc, rec_type, nullptr);
        return FALSE;
    }
    if (dc->mf && dc->kind == 4) {
        RECT pb = { 0x7FFFFFFF, 0x7FFFFFFF, (LONG)0x80000000, (LONG)0x80000000 };
        for (const figure &f : figs) {
            for (size_t i = 0; i < f.x.size(); i++) {
                LONG px = (LONG)rnd(f.x[i]), py = (LONG)rnd(f.y[i]);
                if (px < pb.left) pb.left = px;
                if (py < pb.top) pb.top = py;
                if (px > pb.right) pb.right = px;
                if (py > pb.bottom) pb.bottom = py;
            }
        }
        if (pb.left > pb.right) pb = { 0, 0, -1, -1 };
        tt_mf_path_bounds(dc, rec_type, &pb);
        return TRUE;
    }
    RECT need = figs_need(dc, figs);
    if (do_fill) for (figure &f : figs) f.closed = true;
    draw_figures(dc, do_fill ? &figs : nullptr, dc->s.polyfill == 2, false, do_stroke ? &figs : nullptr, need);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_FillPath(HDC h) { return path_op(h, true, false); }
static WINAPI TT_NOSP BOOL tt_StrokePath(HDC h) { return path_op(h, false, true); }
static WINAPI TT_NOSP BOOL tt_StrokeAndFillPath(HDC h) { return path_op(h, true, true); }
static WINAPI BOOL tt_FlattenPath(HDC h)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->mf && dc->kind == 4) tt_mf_path(dc, 65 /* EMR_FLATTENPATH */);
    if (!dc->path.closed) { path_state_err(); return FALSE; }
    figures figs = path_figures(dc->path);
    dc->path = gdi_path(); dc->path.open = true; path_add(dc, figs); dc->path.open = false; dc->path.closed = true;
    return TRUE;
}
static WINAPI BOOL tt_WidenPath(HDC h)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (dc->mf && dc->kind == 4) tt_mf_path(dc, 66 /* EMR_WIDENPATH */);
    if (!dc->path.closed) { path_state_err(); return FALSE; }
    figures figs = path_figures(dc->path);
    pen_info pi = pen_of(dc);
    double hw = std::max(pi.width, 1.0) / 2.0;
    figures widened_figs;
    for (const figure &f : figs) {
        size_t n = f.x.size();
        if (n < 2) continue;
        std::vector<double> lx, ly, rx, ry;
        size_t segs = f.closed ? n : (n - 1);
        for (size_t i = 0; i < segs; i++) {
            size_t j = (i + 1) % n;
            double dx = f.x[j] - f.x[i], dy = f.y[j] - f.y[i];
            double len = hypot(dx, dy);
            if (len < 1e-9) continue;
            double nx = -dy / len * hw, ny = dx / len * hw;
            lx.push_back(f.x[i] + nx); ly.push_back(f.y[i] + ny);
            lx.push_back(f.x[j] + nx); ly.push_back(f.y[j] + ny);
            rx.push_back(f.x[i] - nx); ry.push_back(f.y[i] - ny);
            rx.push_back(f.x[j] - nx); ry.push_back(f.y[j] - ny);
        }
        if (lx.empty()) continue;
        if (f.closed) {
            figure outer, inner; outer.closed = inner.closed = true;
            outer.x = std::move(lx); outer.y = std::move(ly);
            for (size_t i = rx.size(); i > 0; i--) { inner.x.push_back(rx[i - 1]); inner.y.push_back(ry[i - 1]); }
            widened_figs.push_back(std::move(outer));
            widened_figs.push_back(std::move(inner));
        } else {
            figure out; out.closed = true;
            for (size_t i = 0; i < lx.size(); i++) { out.x.push_back(lx[i]); out.y.push_back(ly[i]); }
            for (size_t i = rx.size(); i > 0; i--) { out.x.push_back(rx[i - 1]); out.y.push_back(ry[i - 1]); }
            widened_figs.push_back(std::move(out));
        }
    }
    dc->path = gdi_path(); dc->path.open = true; path_add(dc, widened_figs); dc->path.open = false; dc->path.closed = true;
    return TRUE;
}
namespace { void region_span(void *c, int y, int x0, int x1) { ((std::vector<pixman_box32_t> *)c)->push_back({ x0, y, x1, y + 1 }); } }
static int8_t g_path_rgn_oom_hook = -1;
static pthread_once_t g_path_rgn_oom_once = PTHREAD_ONCE_INIT;
static __attribute__((noinline, cold)) bool path_rgn_oom_hook_slow(void)
{
    pthread_once(&g_path_rgn_oom_once, [] {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_TEST_GDI_PATH_RGN_OOM");
        __atomic_store_n(&g_path_rgn_oom_hook, (int8_t)(h && strcmp(h, "1") == 0 && e && strcmp(e, "1") == 0), __ATOMIC_RELEASE);
    });
    return __atomic_load_n(&g_path_rgn_oom_hook, __ATOMIC_ACQUIRE) != 0;
}
static inline bool path_rgn_oom_hook(void)
{
    int8_t v = __atomic_load_n(&g_path_rgn_oom_hook, __ATOMIC_ACQUIRE);
    return __builtin_expect(v >= 0, 1) ? v != 0 : path_rgn_oom_hook_slow();
}
/* false (ERROR_NOT_ENOUGH_MEMORY) for a path of more rows than a region can hold in memory */
static bool path_region(gdi_dc *dc, const figures &figs, pixman_region32_t *r)
{
    std::vector<pixman_box32_t> spans;
    std::vector<double> X, Y; std::vector<int> counts;
    for (const figure &f : figs) { if (f.x.size() < 3) continue; X.insert(X.end(), f.x.begin(), f.x.end()); Y.insert(Y.end(), f.y.begin(), f.y.end()); counts.push_back((int)f.x.size()); }
    if (!gdi_region_rows_ok(Y.data(), Y.size())) return false;
    gdi_rasterize(X.data(), Y.data(), counts.data(), (int)counts.size(), dc->s.polyfill == 2, region_span, &spans, -1e300, 1e300, true);
    if (__builtin_expect(path_rgn_oom_hook(), 0) || !gdi_region_from_spans(r, spans)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    return true;
}
static WINAPI HGDIOBJ tt_PathToRegion(HDC h)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return nullptr;
    figures figs;
    if (!take_path(dc, &figs)) return nullptr;
    if (figs.empty()) return nullptr;
    gdi_region *r = new (std::nothrow) gdi_region();
    if (!r) return nullptr;
    r->type = G_REGION;
    if (!path_region(dc, figs, &r->r)) { delete r; return nullptr; }
    return gdi_add(r);
}
extern int gdi_select_clip_region(gdi_dc *dc, pixman_region32_t *in_rgn, int mode, bool mirror_rtl);
static WINAPI BOOL tt_SelectClipPath(HDC h, int mode)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->type == G_METADC) return FALSE;
    if (dc->mf && dc->kind == 4) {
        if (mode < 1 || mode > 5) { if (TT_64) tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* (WOW64 leaves the error alone: own test wave_891.c:291 on Windows) */
        if (!dc->path.closed) { path_state_err(); return FALSE; }
        tt_mf_path(dc, 67 /* EMR_SELECTCLIPPATH */, mode, true);
        dc->path = gdi_path();
        return TRUE;
    }
    figures figs;
    if (!take_path(dc, &figs)) return FALSE;
    if (figs.empty()) return FALSE;
    pixman_region32_t tmp;
    pixman_region32_init(&tmp);
    if (!path_region(dc, figs, &tmp)) { pixman_region32_fini(&tmp); return FALSE; }
    int res = gdi_select_clip_region(dc, &tmp, mode, false);
    pixman_region32_fini(&tmp);
    return res != 0;
}
static WINAPI int tt_GetPath(HDC h, POINT *pts, BYTE *types, int n)
{
    if (n < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    gdi_shared_guard_ms sg;
    gdi_dc *dc = nullptr;
    gdi_obj *fast_locked = nullptr;
    if (sg) {
        uint32_t v = (uint32_t)(uintptr_t)h, idx = v & 0xFFFFu;
        if (idx) {
            const gdi_slot &sl = gdi_slots[idx];
            uint32_t meta = __atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE);
            int ty = (int)(meta & 0xFFu);
            if ((meta >> 16) == (v >> 16) && gdi_type_matches(G_DC, ty)) {
                gdi_obj *o = __atomic_load_n(&sl.obj, __ATOMIC_ACQUIRE);
                if (o) {
                    if (ty == G_MEMDC) {
                        gdi_obj_fast_lock(o);
                        if (__atomic_load_n(&sl.fast_meta, __ATOMIC_ACQUIRE) == meta &&
                            __atomic_load_n(&sl.obj, __ATOMIC_RELAXED) == o) {
                            fast_locked = o;
                            dc = static_cast<gdi_dc *>(o);
                        } else {
                            gdi_obj_fast_unlock(o);
                        }
                    } else {
                        dc = static_cast<gdi_dc *>(o);
                    }
                }
            }
        }
    } else {
        dc = static_cast<gdi_dc *>(gdi_get_locked_raw(h, G_DC));
    }
    struct FastUnlock { gdi_obj *o; ~FastUnlock() { if (o) gdi_obj_fast_unlock(o); } } fu{ fast_locked };
    if (!dc) return -1;
    if (!dc->path.closed) { path_state_err(); return -1; }   /* also while the path is still open (Win11 26100) */
    int total = (int)dc->path.type.size();
    if (!n) return total;
    if (n < total || !pts || !types) { if (TT_64) tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
    size_t pts_bytes = 0;
    bool ok = total <= 0 || (tt::checked_mul((size_t)total, sizeof *pts, &pts_bytes) && tt_mem_writable(pts, pts_bytes) && tt_mem_writable(types, (size_t)total));
    for (int i = 0; ok && i < total; i++) {
        double x, y; gdi_dp_to_lp(dc, dc->path.x[i], dc->path.y[i], &x, &y);
        ok = tt_poke_struct(pts + i, POINT{ (LONG)rnd(x), (LONG)rnd(y) });
    }
    if (!ok || !tt_poke_copy(types, dc->path.type.data(), (size_t)total)) { tt_set_last_error(ERROR_NOACCESS); return -1; }
    return total;
}

TT_EXPORTS("gdi32", gdi_draw,
    TT_X(MoveToEx), TT_X(LineTo), TT_X(Polyline), TT_X(PolylineTo), TT_X(PolyPolyline), TT_X(Polygon), TT_X(PolyPolygon),
    TT_X(PolyBezier), TT_X(PolyBezierTo), TT_X(PolyDraw), TT_X(Rectangle), TT_X(Ellipse), TT_X(RoundRect), TT_X(Arc), TT_X(Chord),
    TT_X(Pie), TT_X(ArcTo), TT_X(AngleArc), TT_X(BeginPath), TT_X(EndPath), TT_X(AbortPath), TT_X(CloseFigure), TT_X(FillPath),
    TT_X(StrokePath), TT_X(StrokeAndFillPath), TT_X(FlattenPath), TT_X(WidenPath), TT_X(PathToRegion), TT_X(SelectClipPath), TT_X(GetPath))
