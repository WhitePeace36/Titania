/*
 * Direct2D geometry (d2d1.dll): rectangle, rounded rectangle, ellipse, group, transformed and path
 * geometries with their sinks, stroke styles, and the CPU side of drawing: Bezier and arc
 * flattening, stroke widening (caps, joins, dashes) and the coverage rasterizer that turns
 * device-space polygons into an 8-bit antialiased mask (exact area coverage, accumulated per row).
 * Design: docs/arch/graphics.md, "Direct2D".
 */
#include "d2d1_internal.h"
#include "util/box_vec.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <float.h>
#include <limits.h>
#include <new>

namespace d2d {

static const float PI = 3.14159265358979f;

Mat mul(const Mat &a, const Mat &b)
{
    return { a._11 * b._11 + a._12 * b._21, a._11 * b._12 + a._12 * b._22,
             a._21 * b._11 + a._22 * b._21, a._21 * b._12 + a._22 * b._22,
             a._31 * b._11 + a._32 * b._21 + b._31, a._31 * b._12 + a._32 * b._22 + b._32 };
}

/* ---- path building ---- */
void path_transform(Path &p, const Mat &m)
{
    for (auto &f : p.figs) for (auto &pt : f.pts) pt = apply(m, pt);
}
static bool fig_line(Figure &f, Pt p)
{
    if (!tt::try_vec_grow(f.pts, f.pts.size() + 1) || !tt::try_vec_grow(f.segs, f.segs.size() + 1)) return false;
    f.pts.push_back(p);
    f.segs.push_back(SEG_LINE);
    return true;
}
static bool fig_bezier(Figure &f, Pt a, Pt b, Pt c)
{
    if (!tt::try_vec_grow(f.pts, f.pts.size() + 3) || !tt::try_vec_grow(f.segs, f.segs.size() + 1)) return false;
    f.pts.push_back(a); f.pts.push_back(b); f.pts.push_back(c);
    f.segs.push_back(SEG_BEZIER);
    return true;
}
static bool try_path_rect(Path &p, const D2D1_RECT_F &r)
{
    Figure f;
    if (!tt::try_vec_grow(f.pts, 4) || !tt::try_vec_grow(f.segs, 3) ||
        !tt::try_vec_grow(p.figs, p.figs.size() + 1))
        return false;
    f.pts.push_back({ r.left, r.top });
    f.pts.push_back({ r.right, r.top }); f.segs.push_back(SEG_LINE);
    f.pts.push_back({ r.right, r.bottom }); f.segs.push_back(SEG_LINE);
    f.pts.push_back({ r.left, r.bottom }); f.segs.push_back(SEG_LINE);
    f.closed = true;
    p.figs.push_back(std::move(f));
    return true;
}
void path_rect(Path &p, const D2D1_RECT_F &r) { (void)try_path_rect(p, r); }
static const float KAPPA = 0.5522847498f;   /* quarter circle as a cubic */
static bool try_path_ellipse(Path &p, const D2D1_ELLIPSE &e)
{
    float cx = e.point.x, cy = e.point.y, rx = e.radiusX, ry = e.radiusY, kx = rx * KAPPA, ky = ry * KAPPA;
    Figure f;
    if (!tt::try_vec_grow(f.pts, 13) || !tt::try_vec_grow(f.segs, 4) ||
        !tt::try_vec_grow(p.figs, p.figs.size() + 1))
        return false;
    f.pts.push_back({ cx + rx, cy });
    (void)fig_bezier(f, { cx + rx, cy + ky }, { cx + kx, cy + ry }, { cx, cy + ry });
    (void)fig_bezier(f, { cx - kx, cy + ry }, { cx - rx, cy + ky }, { cx - rx, cy });
    (void)fig_bezier(f, { cx - rx, cy - ky }, { cx - kx, cy - ry }, { cx, cy - ry });
    (void)fig_bezier(f, { cx + kx, cy - ry }, { cx + rx, cy - ky }, { cx + rx, cy });
    f.closed = true;
    p.figs.push_back(std::move(f));
    return true;
}
void path_ellipse(Path &p, const D2D1_ELLIPSE &e) { (void)try_path_ellipse(p, e); }
static bool try_path_rounded_rect(Path &p, const D2D1_ROUNDED_RECT &rr)
{
    const D2D1_RECT_F &r = rr.rect;
    float l = fminf(r.left, r.right), t = fminf(r.top, r.bottom), R = fmaxf(r.left, r.right), B = fmaxf(r.top, r.bottom);
    float rx = fminf(fabsf(rr.radiusX), (R - l) / 2), ry = fminf(fabsf(rr.radiusY), (B - t) / 2);
    if (rx <= 0 || ry <= 0) return try_path_rect(p, r);
    float kx = rx * (1 - KAPPA), ky = ry * (1 - KAPPA);
    Figure f;
    if (!tt::try_vec_grow(f.pts, 17) || !tt::try_vec_grow(f.segs, 8) ||
        !tt::try_vec_grow(p.figs, p.figs.size() + 1))
        return false;
    f.pts.push_back({ l + rx, t });
    if (R - rx > l + rx) (void)fig_line(f, { R - rx, t });
    (void)fig_bezier(f, { R - kx, t }, { R, t + ky }, { R, t + ry });
    if (B - ry > t + ry) (void)fig_line(f, { R, B - ry });
    (void)fig_bezier(f, { R, B - ky }, { R - kx, B }, { R - rx, B });
    if (R - rx > l + rx) (void)fig_line(f, { l + rx, B });
    (void)fig_bezier(f, { l + kx, B }, { l, B - ky }, { l, B - ry });
    if (B - ry > t + ry) (void)fig_line(f, { l, t + ry });
    (void)fig_bezier(f, { l, t + ky }, { l + kx, t }, { l + rx, t });
    f.closed = true;
    p.figs.push_back(std::move(f));
    return true;
}
void path_rounded_rect(Path &p, const D2D1_ROUNDED_RECT &rr) { (void)try_path_rounded_rect(p, rr); }
/* endpoint arc -> centre parameterisation (SVG implementation notes F.6.5; D2D's clockwise is
 * SVG's positive sweep: both have y pointing down), then <= 90 degree cubic pieces */
static bool try_path_arc(Figure &f, Pt p0, const D2D1_ARC_SEGMENT &a)
{
    Pt p1 = { a.point.x, a.point.y };
    float rx = fabsf(a.size.width), ry = fabsf(a.size.height);
    if (p0.x == p1.x && p0.y == p1.y) return true;
    if (rx == 0 || ry == 0 || !isfinite(rx) || !isfinite(ry)) return fig_line(f, p1);
    float phi = a.rotationAngle * PI / 180, c = cosf(phi), s = sinf(phi);
    float dx2 = (p0.x - p1.x) / 2, dy2 = (p0.y - p1.y) / 2;
    float x1 = c * dx2 + s * dy2, y1 = -s * dx2 + c * dy2;
    float lam = x1 * x1 / (rx * rx) + y1 * y1 / (ry * ry);
    if (lam > 1) { float k = sqrtf(lam); rx *= k; ry *= k; }
    float num = rx * rx * ry * ry - rx * rx * y1 * y1 - ry * ry * x1 * x1, den = rx * rx * y1 * y1 + ry * ry * x1 * x1;
    float coef = den > 0 ? sqrtf(fmaxf(0, num / den)) : 0;
    bool sweep = a.sweepDirection == 1, large = a.arcSize == 1;
    if (large == sweep) coef = -coef;
    float cxp = coef * rx * y1 / ry, cyp = -coef * ry * x1 / rx;
    float cx = c * cxp - s * cyp + (p0.x + p1.x) / 2, cy = s * cxp + c * cyp + (p0.y + p1.y) / 2;
    Pt u = { (x1 - cxp) / rx, (y1 - cyp) / ry }, v = { (-x1 - cxp) / rx, (-y1 - cyp) / ry };
    float th1 = atan2f(u.y, u.x), dth = atan2f(cross(u, v), dot(u, v));
    if (!sweep && dth > 0) dth -= 2 * PI;
    else if (sweep && dth < 0) dth += 2 * PI;
    float nf = ceilf(fabsf(dth) / (PI / 2) - 1e-4f);
    int n = nf >= 1 && nf <= 4 ? (int)nf : nf > 4 ? 4 : 1;
    if (!tt::try_vec_grow(f.pts, f.pts.size() + (size_t)n * 3) ||
        !tt::try_vec_grow(f.segs, f.segs.size() + (size_t)n))
        return false;
    float step = dth / n, k = 4.0f / 3.0f * tanf(step / 4);
    auto E = [&](float t) { float x = rx * cosf(t), y = ry * sinf(t); return Pt{ cx + c * x - s * y, cy + s * x + c * y }; };
    auto D = [&](float t) { float x = -rx * sinf(t), y = ry * cosf(t); return Pt{ c * x - s * y, s * x + c * y }; };
    for (int i = 0; i < n; i++) {
        float t0 = th1 + step * i, t1 = t0 + step;
        Pt e1 = i == n - 1 ? p1 : E(t1);
        (void)fig_bezier(f, E(t0) + D(t0) * k, E(t1) - D(t1) * k, e1);
    }
    return true;
}
void path_arc(Figure &f, Pt p0, const D2D1_ARC_SEGMENT &a) { (void)try_path_arc(f, p0, a); }

/* ---- flattening ---- */
static bool flatten_bezier(std::vector<Pt> &out, std::vector<uint8_t> *smooth, Pt p0, Pt p1, Pt p2, Pt p3, float tol, const Mat *metric = nullptr)
{
    Pt d1 = p0 - p1 * 2 + p2, d2 = p1 - p2 * 2 + p3;
    if (metric) {
        d1 = { metric->_11 * d1.x + metric->_21 * d1.y, metric->_12 * d1.x + metric->_22 * d1.y };
        d2 = { metric->_11 * d2.x + metric->_21 * d2.y, metric->_12 * d2.x + metric->_22 * d2.y };
    }
    float dd = fmaxf(len(d1), len(d2));
    float nf = ceilf(sqrtf(dd * 0.75f / tol));   /* NaN/huge clamp in float: the int cast of either is undefined */
    /* at least two pieces: a tiny quarter ellipse as one chord loses a third of its area (a
     * 0.25 px circle: coverage 0.125 instead of 0.196) */
    int n = nf >= 2 && nf <= 500 ? (int)nf : nf > 500 ? 500 : 2;
    if (!tt::try_vec_grow(out, out.size() + (size_t)n)) return false;
    if (smooth) {
        size_t need_s = std::max(smooth->size(), out.size()) + (size_t)n;
        if (!tt::try_vec_grow(*smooth, need_s)) return false;
        if (smooth->size() < out.size()) smooth->resize(out.size(), 0);
    }
    for (int i = 1; i <= n; i++) {
        float t = (float)i / n, u = 1 - t;
        float a = u * u * u, b = 3 * u * u * t, c = 3 * u * t * t, d = t * t * t;
        out.push_back({ a * p0.x + b * p1.x + c * p2.x + d * p3.x, a * p0.y + b * p1.y + c * p2.y + d * p3.y });
        if (smooth) smooth->push_back(i < n ? 1 : 0);
    }
    out.back() = p3;
    return true;
}
static bool unit_dir(Pt d, Pt &out)
{
    float l = len(d);
    if (!(l > 1e-7f) || !isfinite(l)) return false;
    out = { d.x / l, d.y / l };
    return true;
}
/* adaptive de Casteljau subdivision (matches Direct2D Linf flatness; when smooth/tan are
 * given, emits exact curve tangents at interior vertices for stroke widening) */
static bool simplify_bezier_rec(std::vector<Pt> &out, std::vector<uint8_t> *smooth, std::vector<Pt> *tan,
                                Pt p0, Pt p1, Pt p2, Pt p3, float tol, int depth, const Mat *metric, bool is_last)
{
    Pt d1 = p0 - p1 * 2 + p2, d2 = p1 - p2 * 2 + p3;
    if (metric) {
        d1 = { metric->_11 * d1.x + metric->_21 * d1.y, metric->_12 * d1.x + metric->_22 * d1.y };
        d2 = { metric->_11 * d2.x + metric->_21 * d2.y, metric->_12 * d2.x + metric->_22 * d2.y };
    }
    bool finite = isfinite(d1.x) && isfinite(d1.y) && isfinite(d2.x) && isfinite(d2.y);
    if (!finite) {
        size_t add = smooth ? 1u : 2u;
        if (!tt::try_vec_grow(out, out.size() + add)) return false;
        if (smooth && !tt::try_vec_grow(*smooth, smooth->size() + 1)) return false;
        if (smooth && tan && !tt::try_vec_grow(*tan, tan->size() + 1)) return false;
        if (!smooth) out.push_back({ NAN, NAN });
        out.push_back(p3);
        if (smooth) {
            smooth->push_back(0);
            if (tan) tan->push_back({ 0, 0 });
        }
        return true;
    }
    float dd = fmaxf(fmaxf(fabsf(d1.x), fabsf(d1.y)), fmaxf(fabsf(d2.x), fabsf(d2.y)));
    if ((dd <= tol && (!smooth || depth >= 1)) || depth >= 9) {
        if (!tt::try_vec_grow(out, out.size() + 1)) return false;
        if (smooth && !tt::try_vec_grow(*smooth, smooth->size() + 1)) return false;
        if (smooth && tan && !tt::try_vec_grow(*tan, tan->size() + 1)) return false;
        out.push_back(p3);
        if (smooth) {
            if (is_last) {
                smooth->push_back(0);
                if (tan) tan->push_back({ 0, 0 });
            } else {
                Pt t = { 0, 0 };
                bool ok = unit_dir(p3 - p2, t) || unit_dir(p3 - p1, t) || unit_dir(p3 - p0, t);
                smooth->push_back(ok ? 1 : 0);
                if (tan) tan->push_back(ok ? t : Pt{ 0, 0 });
            }
        }
        return true;
    }
    Pt q0 = (p0 + p1) * 0.5f, q1 = (p1 + p2) * 0.5f, q2 = (p2 + p3) * 0.5f;
    Pt r0 = (q0 + q1) * 0.5f, r1 = (q1 + q2) * 0.5f;
    Pt m = (r0 + r1) * 0.5f;
    return simplify_bezier_rec(out, smooth, tan, p0, q0, r0, m, tol, depth + 1, metric, false) &&
           simplify_bezier_rec(out, smooth, tan, m, r1, q2, p3, tol, depth + 1, metric, is_last);
}
static bool simplify_bezier(std::vector<Pt> &out, Pt p0, Pt p1, Pt p2, Pt p3, float tol,
                            std::vector<uint8_t> *smooth = nullptr, std::vector<Pt> *tan = nullptr, const Mat *metric = nullptr)
{
    if (smooth && smooth->size() < out.size()) {
        if (!tt::try_vec_grow(*smooth, out.size())) return false;
        smooth->resize(out.size(), 0);
    }
    if (tan && tan->size() < out.size()) {
        if (!tt::try_vec_grow(*tan, out.size())) return false;
        tan->resize(out.size(), { 0, 0 });
    }
    return simplify_bezier_rec(out, smooth, tan, p0, p1, p2, p3, tol, 0, metric, true);
}
void flatten(const Path &path, const Mat &m, float tol, std::vector<Poly> &out, bool for_stroke, size_t max_points, bool pow2, const Mat *metric)
{
    if (!(tol > 0)) tol = 0.25f;
    size_t total = 0;   /* in the figures before */
    for (const Figure &f : path.figs) {
        if (f.pts.empty()) continue;
        if (!for_stroke && !f.filled) continue;
        Pt start = apply(m, f.pts[0]), last = start;
        Poly cur;
        cur.filled = f.filled;
        cur.closed = f.closed;
        if (!tt::try_vec_grow(cur.p, 1)) return;
        cur.p.push_back(start);
        bool split = false;
        bool prev_has_tan = false, prev_curve = false;
        bool first_has_tan = false, first_curve = false;
        Pt prev_tout = { 0, 0 }, first_tin = { 0, 0 };
        size_t i = 1;
        for (uint8_t s : f.segs) {
            bool unstroked = for_stroke && (s & SEG_UNSTROKED);
            Pt end;
            Pt cur_tin = { 0, 0 }, cur_tout = { 0, 0 };
            bool cur_has_tin = false, cur_has_tout = false, cur_curve = false;
            size_t jidx = cur.p.size() - 1;
            if ((s & 0x7f) == SEG_BEZIER) {
                if (i + 2 >= f.pts.size()) break;
                Pt a = apply(m, f.pts[i]), b = apply(m, f.pts[i + 1]);
                end = apply(m, f.pts[i + 2]);
                cur_curve = true;
                if (!unstroked) {
                    cur_has_tin = unit_dir(a - last, cur_tin) || unit_dir(b - last, cur_tin) || unit_dir(end - last, cur_tin);
                    cur_has_tout = unit_dir(end - b, cur_tout) || unit_dir(end - a, cur_tout) || unit_dir(end - last, cur_tout);
                }
                if (unstroked) {}
                else if (pow2) { if (!simplify_bezier(cur.p, last, a, b, end, tol, for_stroke ? &cur.smooth : nullptr, for_stroke ? &cur.tan : nullptr, metric)) return; }
                else { if (!flatten_bezier(cur.p, for_stroke ? &cur.smooth : nullptr, last, a, b, end, tol, metric)) return; }
                i += 3;
            } else {
                if (i >= f.pts.size()) break;
                end = apply(m, f.pts[i]);
                if (!unstroked) {
                    cur_has_tin = cur_has_tout = unit_dir(end - last, cur_tin);
                    cur_tout = cur_tin;
                    if (!tt::try_vec_grow(cur.p, cur.p.size() + 1)) return;
                    cur.p.push_back(end);
                    if (!cur.smooth.empty()) { if (!tt::try_vec_grow(cur.smooth, cur.smooth.size() + 1)) return; cur.smooth.push_back(0); }
                    if (!cur.tan.empty()) { if (!tt::try_vec_grow(cur.tan, cur.tan.size() + 1)) return; cur.tan.push_back({ 0, 0 }); }
                }
                i++;
            }
            if (!unstroked) {
                if (for_stroke && prev_has_tan && cur_has_tin && (prev_curve || cur_curve) && dot(prev_tout, cur_tin) > 0.9999f) {
                    if (cur.smooth.size() < cur.p.size()) { if (!tt::try_vec_grow(cur.smooth, cur.p.size())) return; cur.smooth.resize(cur.p.size(), 0); }
                    cur.smooth[jidx] = 1;
                    if (pow2) {
                        if (cur.tan.size() < cur.p.size()) { if (!tt::try_vec_grow(cur.tan, cur.p.size())) return; cur.tan.resize(cur.p.size(), { 0, 0 }); }
                        cur.tan[jidx] = prev_tout;
                    }
                }
                if (!first_has_tan && cur_has_tin) { first_has_tan = true; first_tin = cur_tin; first_curve = cur_curve; }
                if (cur_has_tout) { prev_has_tan = true; prev_tout = cur_tout; prev_curve = cur_curve; }
            }
            if (unstroked) {
                /* the stroke breaks here: what came before is an open piece */
                if (cur.p.size() > 1) {
                    cur.closed = false;
                    if (!tt::try_vec_grow(out, out.size() + 1)) return;
                    out.push_back(std::move(cur));
                    cur = Poly{};
                    cur.filled = f.filled;
                    cur.closed = f.closed;
                } else {
                    cur.p.clear();
                    cur.smooth.clear();
                    cur.tan.clear();
                }
                if (!tt::try_vec_grow(cur.p, 1)) return;
                cur.p.push_back(end);
                split = true;
                prev_has_tan = false; prev_curve = false;
            }
            last = end;
            if (total + cur.p.size() > max_points) {
                if (tt::try_vec_grow(out, out.size() + 1)) out.push_back(std::move(cur));
                return;
            }
        }
        if (split) {
            cur.closed = false;
            if (f.closed) {
                if (!tt::try_vec_grow(cur.p, cur.p.size() + 1)) return;
                cur.p.push_back(start);   /* the implicit closing line */
            }
        } else if (for_stroke && f.closed && cur.p.size() > 1) {
            /* closing segment from last to start if not already closed at start */
            Pt close_tan = { 0, 0 };
            bool has_close = unit_dir(start - last, close_tan);
            if (has_close) {
                if (prev_has_tan && prev_curve && dot(prev_tout, close_tan) > 0.9999f) {
                    if (cur.smooth.size() < cur.p.size()) { if (!tt::try_vec_grow(cur.smooth, cur.p.size())) return; cur.smooth.resize(cur.p.size(), 0); }
                    cur.smooth.back() = 1;
                    if (pow2) {
                        if (cur.tan.size() < cur.p.size()) { if (!tt::try_vec_grow(cur.tan, cur.p.size())) return; cur.tan.resize(cur.p.size(), { 0, 0 }); }
                        cur.tan.back() = prev_tout;
                    }
                }
                if (first_has_tan && first_curve && dot(close_tan, first_tin) > 0.9999f) {
                    if (cur.smooth.size() < cur.p.size()) { if (!tt::try_vec_grow(cur.smooth, cur.p.size())) return; cur.smooth.resize(cur.p.size(), 0); }
                    cur.smooth[0] = 1;
                    if (pow2) {
                        if (cur.tan.size() < cur.p.size()) { if (!tt::try_vec_grow(cur.tan, cur.p.size())) return; cur.tan.resize(cur.p.size(), { 0, 0 }); }
                        cur.tan[0] = close_tan;
                    }
                }
            } else if (prev_has_tan && first_has_tan && (prev_curve || first_curve) && dot(prev_tout, first_tin) > 0.9999f) {
                if (cur.smooth.size() < cur.p.size()) { if (!tt::try_vec_grow(cur.smooth, cur.p.size())) return; cur.smooth.resize(cur.p.size(), 0); }
                cur.smooth[0] = 1;
                if (pow2) {
                    if (cur.tan.size() < cur.p.size()) { if (!tt::try_vec_grow(cur.tan, cur.p.size())) return; cur.tan.resize(cur.p.size(), { 0, 0 }); }
                    cur.tan[0] = prev_tout;
                }
            }
        }
        total += cur.p.size();
        if (!tt::try_vec_grow(out, out.size() + 1)) return;
        out.push_back(std::move(cur));
    }
}

/* ---- polygons ---- */
static double signed_area(const std::vector<Pt> &p)
{
    double a = 0;
    for (size_t i = 0, n = p.size(); i < n; i++) { const Pt &u = p[i], &v = p[(i + 1) % n]; a += (double)u.x * v.y - (double)v.x * u.y; }
    return a / 2;
}
static Pt perp(Pt d) { return { -d.y, d.x }; }

/* the points between v + o and v + o turned by angle (both without) */
static void add_arc(std::vector<Pt> &out, Pt v, Pt o, float angle, float tol)
{
    float full = PI / acosf(std::clamp(1 - tol / len(o), -1.f, 1.f)), nf = ceilf(std::clamp(full, 8.f, 256.f) * fabsf(angle) / (2 * PI));
    int n = nf >= 1 ? (int)nf : 1;
    Pt q = perp(o);
    for (int i = 1; i < n; i++) { float t = angle * i / n; out.push_back(v + o * cosf(t) + q * sinf(t)); }
}
/* from the right side of the line to its left, around the end p (d: outward) */
static void add_cap(std::vector<Pt> &out, Pt p, Pt d, float hw, UINT32 cap, float tol)
{
    Pt n = perp(d) * hw, e = d * hw;
    out.push_back(p - n);
    switch (cap) {
    case D2D1_CAP_STYLE_SQUARE: out.push_back(p - n + e); out.push_back(p + n + e); break;
    case D2D1_CAP_STYLE_ROUND: add_arc(out, p, n * -1, PI, tol); break;
    case D2D1_CAP_STYLE_TRIANGLE: out.push_back(p + e); break;
    default: break;
    }
    out.push_back(p + n);
}
/* the outer side of a bend at v, from the end of one segment's edge to the start of the next one's */
static void add_join(std::vector<Pt> &out, Pt v, Pt d0, Pt d1, float hw, const StrokeProps &s, float tol, bool smooth = false)
{
    float cr = cross(d0, d1), dt = dot(d0, d1), sg = cr > 0 ? -1.f : 1.f;
    Pt a = v + perp(d0) * (hw * sg), b = v + perp(d1) * (hw * sg);
    out.push_back(a);
    if (smooth) {
        /* G1-smooth curve vertex: never miter past R+hw; round arc stays within radius hw */
        if (dt > -0.9999f) add_arc(out, v, a - v, -sg * atan2f(fabsf(cr), dt), tol);
    } else if (s.join == D2D1_LINE_JOIN_ROUND) add_arc(out, v, a - v, -sg * atan2f(fabsf(cr), dt), tol);   /* straight back, cr is 0 of either sign: the side decides */
    else if (s.join == D2D1_LINE_JOIN_MITER && dt < -0.9999f) {
        float limit = fmaxf(s.miter_limit, 1) * hw;
        out.push_back(a + d0 * limit);
        out.push_back(b + d0 * limit);
    } else if (s.join != D2D1_LINE_JOIN_BEVEL && dt >= -0.9999f) {
        Pt mo = (perp(d0) + perp(d1)) * (hw * sg / (1 + dt)), m = v + mo;
        float ml = len(mo), limit = fmaxf(s.miter_limit, 1) * hw, da = dot(a - v, mo) / ml;
        if (!isfinite(ml) || !isfinite(m.x) || !isfinite(m.y)) {}   /* absurdly wide: no miter, or the outline would stay open */
        else if (ml <= limit) out.push_back(m);
        else if (s.join == D2D1_LINE_JOIN_MITER && da < limit) {   /* clipped at the limit */
            float k = (limit - da) / (ml - da);
            out.push_back(a + (m - a) * k);
            out.push_back(b + (m - b) * k);
        }
    }
    out.push_back(b);
}
/* one polyline (no dashes): a single outline (closed: one per side). Polygons per segment and join would overlap on
 * the inner side of every bend, and the rasterizer, which adds up areas, would count the pixels at the edge twice */
static void stroke_line(std::vector<Poly> &out, const std::vector<Pt> &pts, bool closed, float hw, const StrokeProps &s,
                        UINT32 cap0, UINT32 cap1, float tol, const std::vector<uint8_t> *smooth_in = nullptr,
                        const std::vector<Pt> *tan_in = nullptr)
{
    auto add = [&](std::vector<Pt> &&p) { Poly q; q.p = std::move(p); q.closed = true; out.push_back(std::move(q)); };
    /* drop repeated points, and those that are not finite: their neighbours are joined */
    std::vector<Pt> p;
    std::vector<uint8_t> sm;
    std::vector<Pt> tn;
    for (size_t idx = 0; idx < pts.size(); idx++) {
        Pt q = pts[idx];
        uint8_t is_sm = smooth_in && idx < smooth_in->size() ? (*smooth_in)[idx] : 0;
        Pt is_tn = tan_in && idx < tan_in->size() ? (*tan_in)[idx] : Pt{ 0, 0 };
        if (isfinite(q.x) && isfinite(q.y) && (p.empty() || q.x != p.back().x || q.y != p.back().y)) {
            p.push_back(q);
            sm.push_back(is_sm);
            tn.push_back(is_tn);
        }
    }
    if (closed && p.size() > 1 && p.front().x == p.back().x && p.front().y == p.back().y) { p.pop_back(); sm.pop_back(); tn.pop_back(); }
    if (p.empty()) return;
    std::vector<Pt> side[2];   /* right (-perp) and left (+perp) edge, both along the line */
    if (p.size() == 1) {
        if (closed) {
            if (pts.size() < 2) return;   /* empty BeginFigure/EndFigure(CLOSED) draws nothing */
            Pt c = p[0];
            side[0] = { { c.x - hw, c.y - hw }, { c.x + hw, c.y - hw }, { c.x + hw, c.y + hw }, { c.x - hw, c.y + hw } };
            add(std::move(side[0]));
            return;
        }
        /* zero length open: only square, round and triangle caps draw (a dot) */
        if (cap0 == D2D1_CAP_STYLE_FLAT && cap1 == D2D1_CAP_STYLE_FLAT) return;
        add_cap(side[0], p[0], { 1, 0 }, hw, cap1, tol);
        add_cap(side[0], p[0], { -1, 0 }, hw, cap0, tol);
        add(std::move(side[0]));
        return;
    }
    if (p.size() == 2 && closed) {
        double dx = (double)p[1].x - p[0].x, dy = (double)p[1].y - p[0].y, L = sqrt(dx * dx + dy * dy);
        if (!(L > 0) || !isfinite(L)) return;
        Pt d = { (float)(dx / L), (float)(dy / L) };
        add_join(side[0], p[0], d * -1, d, hw, s, tol);
        add_join(side[0], p[1], d, d * -1, hw, s, tol);
        add(std::move(side[0]));
        return;
    }
    size_t n = p.size(), segs = closed ? n : n - 1;
    struct Seg { Pt d; float len, used[2]; };   /* used: how much of each edge the inner corners at its ends cut off */
    std::vector<Seg> seg(segs);
    for (size_t i = 0; i < segs; i++) {
        double dx = (double)p[(i + 1) % n].x - p[i].x, dy = (double)p[(i + 1) % n].y - p[i].y, L = sqrt(dx * dx + dy * dy);
        seg[i] = { { (float)(dx / L), (float)(dy / L) }, (float)L, { 0, 0 } };
    }
    side[0].reserve(2 * n + 8); side[1].reserve(2 * n + 8);
    if (!closed) add_cap(side[0], p[0], seg[0].d * -1, hw, cap0, tol);   /* ends where the right edge starts */
    for (size_t i = closed ? 0 : 1; i < segs; i++) {
        Seg &a = seg[i ? i - 1 : segs - 1], &b = seg[i];
        Pt v = p[i], o = perp(b.d) * hw;
        float cr = cross(a.d, b.d), dt = dot(a.d, b.d);
        if (fabsf(cr) < 1e-6f && dt > 0) { side[0].push_back(v - o); side[1].push_back(v + o); continue; }   /* straight on */
        if (sm[i] && dt > 0.f && len(tn[i]) > 0.5f && dot(tn[i], a.d) > 0.f && dot(tn[i], b.d) > 0.f && hw * (1.f - dt) * 0.25f <= tol) {
            Pt ot = perp(tn[i]) * hw;
            side[0].push_back(v - ot);
            side[1].push_back(v + ot);
            continue;
        }
        int in = cr > 0;
        add_join(side[!in], v, a.d, b.d, hw, s, tol, sm[i] != 0);
        /* inner side: where the two edges meet, if both are long enough (also for the corner that is cut off).
         * Otherwise through v: that covers the same area, only with an overlap */
        float cut = hw * fabsf(cr) / (1 + dt), need = fmaxf(cut, hw * fabsf(cr));
        Pt o0 = perp(a.d) * hw;
        if (!in) { o = o * -1; o0 = o0 * -1; }
        if (sm[i]) {
            side[in].push_back(v + o0);
            side[in].push_back(v + o);
        } else if (dt >= -0.9999f && need <= a.len && need <= b.len && a.used[in] + cut <= a.len * 1.0001f && b.used[in] + cut <= b.len * 1.0001f) {
            a.used[in] += cut; b.used[in] += cut;
            side[in].push_back(v + (o0 + o) * (1 / (1 + dt)));
        } else { side[in].push_back(v + o0); side[in].push_back(v); side[in].push_back(v + o); }
    }
    if (!closed) add_cap(side[0], p[n - 1], seg[segs - 1].d, hw, cap1, tol);
    std::reverse(side[1].begin(), side[1].end());
    if (closed) add(std::move(side[1]));
    else side[0].insert(side[0].end(), side[1].begin(), side[1].end());
    add(std::move(side[0]));
}
/* the part [t0, t1] of segment a-b inside r (Liang-Barsky); false: none */
static bool clip_seg(Pt a, Pt b, const D2D1_RECT_F &r, double &t0, double &t1)
{
    t0 = 0; t1 = 1;
    double dx = (double)b.x - a.x, dy = (double)b.y - a.y;
    double p[4] = { -dx, dx, -dy, dy }, q[4] = { (double)a.x - r.left, (double)r.right - a.x, (double)a.y - r.top, (double)r.bottom - a.y };
    for (int i = 0; i < 4; i++) {
        if (p[i] == 0) { if (q[i] < 0) return false; continue; }
        double t = q[i] / p[i];
        if (p[i] < 0) { if (t > t1) return false; if (t > t0) t0 = t; }
        else { if (t < t0) return false; if (t < t1) t1 = t; }
    }
    return t0 < t1;
}
/* the dashes of one polyline, walked in double (a float position stops advancing past 2^24:
 * DrawLine (0,0)-(1e8,0) dashed hung); only the part inside vis is dashed, the rest only moves
 * the dash phase. false: double ULP exhaustion (non-advancing pos) */
static bool dash_line(std::vector<Poly> &out, const Poly &poly, const std::vector<double> &pat, double period, float hw,
                      const StrokeProps &s, float tol, const D2D1_RECT_F *vis)
{
    std::vector<Pt> pts = poly.p;
    if (poly.closed && !pts.empty()) pts.push_back(pts[0]);
    if (pts.empty()) return true;
    size_t di = 0;
    double off = fmod((double)s.dash_offset * hw * 2, period);
    if (off < 0) off += period;
    bool on = true;
    while (off >= pat[di]) { off -= pat[di]; di = (di + 1) % pat.size(); on = !on; }
    double left = pat[di] - off;   /* of the current dash entry */
    std::vector<Pt> piece;
    bool first = true;
    if (on) piece.push_back(pts[0]);
    auto flush = [&](bool end_of_line) {
        if (piece.size() >= 1) {
            UINT32 c0 = first && !poly.closed ? s.start_cap : s.dash_cap;
            UINT32 c1 = end_of_line && !poly.closed ? s.end_cap : s.dash_cap;
            stroke_line(out, piece, false, hw, s, c0, c1, tol);
        }
        piece.clear();
        first = false;
    };
    auto next = [&]() { on = !on; di = (di + 1) % pat.size(); left = pat[di]; };
    /* moves the phase by d, drawing nothing */
    auto skip = [&](double d) {
        if (d > period) d = fmod(d, period);   /* whole periods change nothing */
        while (d >= left) { d -= left; next(); }
        left -= d;
    };
    for (size_t i = 1; i < pts.size(); i++) {
        Pt a = pts[i - 1], b = pts[i];
        double dx = (double)b.x - a.x, dy = (double)b.y - a.y, L = sqrt(dx * dx + dy * dy);
        if (!(L > 0) || !isfinite(L)) continue;
        auto at = [&](double pos) { return Pt{ (float)(a.x + dx * (pos / L)), (float)(a.y + dy * (pos / L)) }; };
        double t0 = 0, t1 = 1;
        if (vis && !clip_seg(a, b, *vis, t0, t1)) {
            if (on) flush(false);
            skip(L);
            if (on) piece.push_back(b);
            continue;
        }
        double pos = t0 * L, end = t1 * L;
        if (pos > 0) {
            if (on) flush(false);
            skip(pos);
            if (on) piece.push_back(at(pos));
        }
        while (end - pos >= left) {
            double npos = pos + left;
            if (left > 0 && !(npos > pos)) return false;
            pos = npos;
            Pt q = at(pos);
            if (on) { piece.push_back(q); flush(false); }
            else piece.push_back(q);
            next();
            if (!on) piece.clear();
            if (left == 0 && on) {   /* a dot: a zero-length dash */
                piece.push_back(q); flush(false);
                next();
            }
        }
        left -= end - pos;
        if (t1 < 1) {
            if (on) { piece.push_back(at(end)); flush(false); }
            skip(L - end);
            if (on) piece.push_back(b);
        } else if (on) piece.push_back(b);
    }
    if (on) flush(true);
    return true;
}
void stroke(const std::vector<Poly> &in, float width, const StrokeProps &s, float tol, std::vector<Poly> &out, const D2D1_RECT_F *vis)
{
    float hw = fabsf(width) / 2;
    if (!(hw > 0) || !isfinite(hw)) return;
    std::vector<double> pat;
    static const float dash[] = { 2, 2 }, dot_[] = { 0, 2 }, dashdot[] = { 2, 2, 0, 2 }, dashdotdot[] = { 2, 2, 0, 2, 0, 2 };
    switch (s.dash_style) {
    case D2D1_DASH_STYLE_DASH: pat.assign(dash, dash + 2); break;
    case D2D1_DASH_STYLE_DOT: pat.assign(dot_, dot_ + 2); break;
    case D2D1_DASH_STYLE_DASH_DOT: pat.assign(dashdot, dashdot + 4); break;
    case D2D1_DASH_STYLE_DASH_DOT_DOT: pat.assign(dashdotdot, dashdotdot + 6); break;
    case D2D1_DASH_STYLE_CUSTOM: pat.assign(s.dashes.begin(), s.dashes.end()); break;
    default: break;
    }
    double total = 0;
    for (double &d : pat) { d = fabs(d) * hw * 2; total += d; }
    if (pat.size() < 2 || !(total > 0) || !isfinite(total)) pat.clear();
    double period = pat.size() & 1 ? 2 * total : total;   /* an odd pattern swaps on and off every time round */
    /* Dash cycle physically unresolvable below 1/1000th of flattening tolerance collapses to solid stroke. */
    if (!pat.empty() && tol > 0 && period < (double)tol * 1e-3) pat.clear();
    size_t start = out.size();
    for (const Poly &poly : in) {
        if (pat.empty()) { stroke_line(out, poly.p, poly.closed, hw, s, s.start_cap, s.end_cap, tol, poly.smooth.empty() ? nullptr : &poly.smooth, poly.tan.empty() ? nullptr : &poly.tan); continue; }
        if (!dash_line(out, poly, pat, period, hw, s, tol, vis)) {
            out.resize(start);
            for (const Poly &p : in) stroke_line(out, p.p, p.closed, hw, s, s.start_cap, s.end_cap, tol, p.smooth.empty() ? nullptr : &p.smooth, p.tan.empty() ? nullptr : &p.tan);
            return;
        }
    }
}

/* ---- rasterizer: signed area accumulation (per cell: the area of the edge's trapezoid to the
 * cell's right, then a running sum along the row gives each pixel's covered fraction) ---- */
namespace {
struct Raster {
    int w = 0, h = 0, stride = 0;
    std::vector<float> acc;
    bool init(int w_, int h_)
    {
        size_t s = 0, elems = 0, bytes = 0;
        if (w_ <= 0 || h_ <= 0 ||
            !tt::checked_add((size_t)w_, (size_t)2u, &s) || s > (size_t)INT_MAX ||
            !tt::checked_mul(s, (size_t)h_, &elems) ||
            elems > acc.max_size() ||
            !tt::checked_mul(elems, sizeof(float), &bytes) ||
            !tt::try_alloc_probe(bytes))
            return false;
        w = w_; h = h_; stride = (int)s;
        acc.assign(elems, 0.0f);
        return true;
    }
    void line(float x0, float y0, float x1, float y1)
    {
        if (y0 == y1 || !isfinite(x0) || !isfinite(x1) || !isfinite(y0) || !isfinite(y1)) return;
        float dir = 1;
        if (y0 > y1) { std::swap(x0, x1); std::swap(y0, y1); dir = -1; }
        if (y1 <= 0 || y0 >= h) return;
        float dxdy = (x1 - x0) / (y1 - y0);
        /* a denormal height makes dxdy infinite and x NaN (0 * inf): such an edge covers no area
         * (regression: {0,0},{100,1e-44},{0,5} wrote at row[INT_MIN]) */
        if (!isfinite(dxdy)) return;
        float ys = fmaxf(y0, 0), ye = fminf(y1, (float)h);
        float x = x0 + (ys - y0) * dxdy, fw = (float)w;
        for (int y = (int)ys; y < ye; y++) {
            float top = fmaxf((float)y, ys), bot = fminf((float)(y + 1), ye), dy = bot - top;
            if (dy <= 0) continue;
            float xn = x + dxdy * dy, d = dy * dir;
            /* fmaxf/fminf drop NaN (std::clamp keeps it) */
            float xa = fminf(fmaxf(fminf(x, xn), 0.f), fw), xb = fminf(fmaxf(fmaxf(x, xn), 0.f), fw);
            float *row = &acc[(size_t)y * stride];
            int xai = (int)floorf(xa), xbi = (int)ceilf(xb);
            if (xbi <= xai + 1) {
                float xm = 0.5f * (xa + xb) - xai;
                row[xai] += d - d * xm;
                row[xai + 1] += d * xm;
            } else {
                float s = 1 / (xb - xa), xaf = xa - xai, a0 = 0.5f * s * (1 - xaf) * (1 - xaf);
                float xbf = xb - xbi + 1, am = 0.5f * s * xbf * xbf;
                row[xai] += d * a0;
                if (xbi == xai + 2) row[xai + 1] += d * (1 - a0 - am);
                else {
                    float a1 = s * (1.5f - xaf);
                    row[xai + 1] += d * (a1 - a0);
                    for (int xi = xai + 2; xi < xbi - 1; xi++) row[xi] += d * s;
                    float a2 = a1 + (xbi - xai - 3) * s;
                    row[xbi - 1] += d * (1 - a2 - am);
                }
                row[xbi] += d * am;
            }
            x = xn;
        }
    }
    /* clips the edge to 0 <= x <= w (left of the mask: on its left border; right: no effect) */
    void edge(Pt a, Pt b)
    {
        float fw = (float)w;
        /* left to right for the clipping, but drawn in the edge's own direction: the winding sign
         * (regression: swapped right-to-left edges cancelled the others, the middle row of a
         * 5x3 ellipse came out empty) */
        bool sw = a.x > b.x;
        if (sw) std::swap(a, b);
        auto seg = [&](Pt p, Pt q) { if (sw) line(q.x, q.y, p.x, p.y); else line(p.x, p.y, q.x, q.y); };
        if (a.x >= fw) return;
        if (b.x <= 0) { seg({ 0, a.y }, { 0, b.y }); return; }
        if (a.x < 0) {
            float y = a.y + (b.y - a.y) * (0 - a.x) / (b.x - a.x);
            seg({ 0, a.y }, { 0, y });
            a = { 0, y };
        }
        if (b.x > fw) {
            float y = a.y + (b.y - a.y) * (fw - a.x) / (b.x - a.x);
            b = { fw, y };
        }
        seg(a, b);
    }
};
}

bool rasterize(const std::vector<Poly> &polys, bool nonzero, const IRect &clip, bool aliased, Mask &out)
{
    float l = INFINITY, t = INFINITY, r = -INFINITY, b = -INFINITY;
    for (const Poly &p : polys) for (Pt q : p.p) {
        if (!isfinite(q.x) || !isfinite(q.y)) continue;
        l = fminf(l, q.x); t = fminf(t, q.y); r = fmaxf(r, q.x); b = fmaxf(b, q.y);
    }
    if (!(l <= r && t <= b)) return false;
    int x0 = std::max(clip.l, (int)floorf(fmaxf(l, -1e8f))), y0 = std::max(clip.t, (int)floorf(fmaxf(t, -1e8f)));
    int x1 = std::min(clip.r, (int)ceilf(fminf(r, 1e8f))), y1 = std::min(clip.b, (int)ceilf(fminf(b, 1e8f)));
    if (x1 <= x0 || y1 <= y0) return false;
    int w = x1 - x0, h = y1 - y0;
    size_t n_px = 0;
    if (!tt::checked_mul((size_t)w, (size_t)h, &n_px) || n_px > out.a.max_size()) {
        out.x0 = out.y0 = out.w = out.h = 0;
        out.a.clear();
        return false;
    }
    if (aliased) {
        /* pixel centres with the top-left rule, as the shader's aliased shapes: a centre on a left
         * or top edge is in, on a right or bottom edge out (coverage >= 0.5 lost strokes under
         * half a pixel that do cross pixel centres) */
        if (!tt::try_alloc_probe(n_px)) {
            out.x0 = out.y0 = out.w = out.h = 0;
            out.a.clear();
            return false;
        }
        out.x0 = x0; out.y0 = y0; out.w = w; out.h = h;
        out.a.assign(n_px, 0);
        bool any = false;
        std::vector<std::pair<float, int>> xs;
        for (int y = 0; y < h; y++) {
            float yc = (float)(y0 + y) + 0.5f;
            xs.clear();
            for (const Poly &p : polys) {
                size_t n = p.p.size();
                if (n < 2) continue;
                for (size_t i = 0; i < n; i++) {
                    Pt a = p.p[i], c = p.p[(i + 1) % n];
                    if (!(a.y != c.y)) continue;
                    float lo = fminf(a.y, c.y), hi = fmaxf(a.y, c.y);
                    if (!(yc >= lo && yc < hi)) continue;
                    float xc = a.x + (yc - a.y) * ((c.x - a.x) / (c.y - a.y));
                    if (isnan(xc)) continue;
                    xs.push_back({ xc, c.y > a.y ? 1 : -1 });
                }
            }
            if (xs.empty()) continue;
            std::sort(xs.begin(), xs.end());
            uint8_t *o = &out.a[(size_t)y * w];
            size_t k = 0;
            int wind = 0, cross = 0;
            for (int x = 0; x < w; x++) {
                float xc = (float)(x0 + x) + 0.5f;
                while (k < xs.size() && xs[k].first <= xc) { wind += xs[k].second; cross++; k++; }
                if (nonzero ? wind != 0 : (cross & 1)) { o[x] = 255; any = true; }
                if (k == xs.size() && (nonzero ? wind == 0 : !(cross & 1))) break;
            }
        }
        return any;
    }
    Raster ras;
    if (!ras.init(w, h) || !tt::try_alloc_probe(n_px)) {
        out.x0 = out.y0 = out.w = out.h = 0;
        out.a.clear();
        return false;
    }
    for (const Poly &p : polys) {
        size_t n = p.p.size();
        if (n < 2) continue;
        for (size_t i = 0; i < n; i++) {
            Pt a = p.p[i], c = p.p[(i + 1) % n];
            ras.edge({ a.x - x0, a.y - y0 }, { c.x - x0, c.y - y0 });
        }
    }
    out.x0 = x0; out.y0 = y0; out.w = w; out.h = h;
    out.a.assign(n_px, 0);
    bool any = false;
    for (int y = 0; y < h; y++) {
        const float *row = &ras.acc[(size_t)y * ras.stride];
        uint8_t *o = &out.a[(size_t)y * w];
        float s = 0;
        for (int x = 0; x < w; x++) {
            s += row[x];
            float c = fabsf(s);
            if (nonzero) c = fminf(c, 1);
            else { c = fmodf(c, 2); if (c > 1) c = 2 - c; }
            int v = (int)(c * 255 + 0.5f);
            o[x] = (uint8_t)v;
            any |= v != 0;
        }
    }
    return any;
}

void poly_bounds(const std::vector<Poly> &polys, D2D1_RECT_F *r)
{
    D2D1_RECT_F b = { INFINITY, INFINITY, -INFINITY, -INFINITY };
    for (const Poly &p : polys) for (Pt q : p.p) {
        b.left = fminf(b.left, q.x); b.top = fminf(b.top, q.y); b.right = fmaxf(b.right, q.x); b.bottom = fmaxf(b.bottom, q.y);
    }
    if (b.left > b.right) b = { INFINITY, INFINITY, FLT_MAX, FLT_MAX };
    *r = b;
}
bool polys_contain(const std::vector<Poly> &polys, bool nonzero, Pt p, float tol)
{
    int wind = 0;
    for (const Poly &poly : polys) {
        size_t n = poly.p.size();
        for (size_t i = 0; i < n; i++) {
            Pt a = poly.p[i], b = poly.p[(i + 1) % n];
            /* on the outline (within the tolerance): inside, as Windows */
            Pt ab = b - a;
            float L2 = dot(ab, ab), k = L2 > 0 ? std::clamp(dot(p - a, ab) / L2, 0.f, 1.f) : 0;
            if (len(a + ab * k - p) < tol) return true;
            if (a.y <= p.y) { if (b.y > p.y && cross(ab, p - a) > 0) wind++; }
            else if (b.y <= p.y && cross(ab, p - a) < 0) wind--;
        }
    }
    return nonzero ? wind != 0 : (wind & 1) != 0;
}

/* ---- COM objects ---- */
TT_GUID(IID_ID2D1Resource, 0x2cd90691, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1Geometry, 0x2cd906a1, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1RectangleGeometry, 0x2cd906a2, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1RoundedRectangleGeometry, 0x2cd906a3, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1EllipseGeometry, 0x2cd906a4, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1PathGeometry, 0x2cd906a5, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1PathGeometry1, 0x62baa2d2, 0xab54, 0x41b7, 0xb8, 0x72, 0x78, 0x7e, 0x01, 0x06, 0xa4, 0x21);
TT_GUID(IID_ID2D1GeometryGroup, 0x2cd906a6, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1TransformedGeometry, 0x2cd906bb, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1SimplifiedGeometrySink, 0x2cd9069e, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1GeometrySink, 0x2cd9069f, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1StrokeStyle, 0x2cd9069d, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1StrokeStyle1, 0x10a72a66, 0xe91c, 0x43f4, 0x99, 0x3f, 0xdd, 0xf4, 0xb8, 0x2b, 0x0b, 0x4a);

struct GeometryImpl {
    tt::IUnknown *self = nullptr;
    Factory *factory = nullptr;
    Path path;
    bool ready = true;   /* a path geometry: closed without error (published via atomic release/acquire) */
    bool simple = false; /* one figure that cannot cross itself (rectangle, ellipse, rounded rectangle, also transformed) */
    uint64_t id = 0;     /* never reused: the key of cached coverage masks (the path never changes once ready) */
    void (*sync_fn)(GeometryImpl *) = nullptr;
    void sync() { if (sync_fn) sync_fn(this); }
    bool is_ready() const { return __atomic_load_n(&ready, __ATOMIC_ACQUIRE); }
};
static uint64_t next_geometry_id = 1;
GeometryImpl *geometry_impl(ID2D1Geometry *g)
{
    auto p = live_pin<GeometryImpl>(g, ObjKind::Geometry);
    if (!p) return nullptr;
    GeometryImpl *r = p.detach();
    r->sync();
    return r;
}
const Path &geometry_path(GeometryImpl *g) { return g->path; }
uint64_t geometry_id(GeometryImpl *g) { return g->is_ready() ? g->id : 0; }
Factory *geometry_factory(GeometryImpl *g) { return g->factory; }
void geometry_release(GeometryImpl *g) { pin_release(g->self); }

namespace {
struct StrokeStyle final : Com<StrokeStyle, ID2D1StrokeStyle1> {
    Factory *factory;
    StrokeProps p;
    explicit StrokeStyle(Factory *f) : factory(f) { factory_addref(f); }
    void publish() { live_reg_obj(static_cast<ID2D1StrokeStyle1 *>(this), this, this, ObjKind::StrokeStyle); }
    void unpublish() { live_unreg(static_cast<ID2D1StrokeStyle1 *>(this)); }
    ~StrokeStyle() { unpublish(); factory_release(factory); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1Resource, &IID_ID2D1StrokeStyle, &IID_ID2D1StrokeStyle1 });
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { (void)tt::com_publish(f, factory_iface(factory)); }
    UINT32 WINAPI GetStartCap() override { return p.start_cap; }
    UINT32 WINAPI GetEndCap() override { return p.end_cap; }
    UINT32 WINAPI GetDashCap() override { return p.dash_cap; }
    FLOAT WINAPI GetMiterLimit() override { return p.miter_limit; }
    UINT32 WINAPI GetLineJoin() override { return p.join; }
    FLOAT WINAPI GetDashOffset() override { return p.dash_offset; }
    UINT32 WINAPI GetDashStyle() override { return p.dash_style; }
    UINT32 WINAPI GetDashesCount() override
    {
        switch (p.dash_style) {
        case 1: return 2;
        case 2: return 2;
        case 3: return 4;
        case 4: return 6;
        case D2D1_DASH_STYLE_CUSTOM: return (UINT32)p.dashes.size();
        default: return 0;
        }
    }
    void WINAPI GetDashes(FLOAT *d, UINT32 n) override
    {
        size_t cb = 0;
        if (!d || !n || !tt::checked_mul((size_t)n, sizeof(FLOAT), &cb) || !tt_mem_writable(d, cb)) return;
        static const FLOAT d_dash[2] = { 2.0f, 2.0f };
        static const FLOAT d_dot[2] = { 0.0f, 2.0f };
        static const FLOAT d_dashdot[4] = { 2.0f, 2.0f, 0.0f, 2.0f };
        static const FLOAT d_dashdotdot[6] = { 2.0f, 2.0f, 0.0f, 2.0f, 0.0f, 2.0f };
        const FLOAT *src = nullptr;
        UINT32 have = GetDashesCount();
        switch (p.dash_style) {
        case 1: src = d_dash; break;
        case 2: src = d_dot; break;
        case 3: src = d_dashdot; break;
        case 4: src = d_dashdotdot; break;
        case D2D1_DASH_STYLE_CUSTOM: src = p.dashes.data(); break;
        default: have = 0; break;
        }
        UINT32 copy_n = src ? (have < n ? have : n) : 0;
        if (copy_n && !d2d_poke_copy_ms(d, src, (size_t)copy_n * sizeof(FLOAT))) return;
        if (copy_n < n) (void)tt_poke_zero(d + copy_n, (size_t)(n - copy_n) * sizeof(FLOAT));
    }
    UINT32 WINAPI GetStrokeTransformType() override { return p.transform_type; }
};
}
bool stroke_props_of(ID2D1StrokeStyle *s, StrokeProps *out)
{
    auto st = live_pin<StrokeStyle>(s, ObjKind::StrokeStyle);
    if (!st) return false;
    *out = st->p;
    return true;
}
HRESULT create_stroke_style(Factory *f, const D2D1_STROKE_STYLE_PROPERTIES1 &p, const FLOAT *dashes, UINT32 n, ID2D1StrokeStyle1 **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (p.startCap > 3 || p.endCap > 3 || p.dashCap > 3 || p.lineJoin > 3 || p.dashStyle > 5 || p.transformType > 2) return E_INVALIDARG;
    size_t dbytes = 0;
    if (p.dashStyle == D2D1_DASH_STYLE_CUSTOM) {
        if (!dashes || !n || !tt::checked_mul((size_t)n, sizeof(*dashes), &dbytes) || !tt_mem_readable(dashes, dbytes)) return E_INVALIDARG;
        if ((size_t)n > std::vector<float>().max_size()) return E_OUTOFMEMORY;
    } else if (dashes) return E_INVALIDARG;
    auto *s = new (std::nothrow) StrokeStyle(f);
    if (!s) return E_OUTOFMEMORY;
    s->p.start_cap = p.startCap; s->p.end_cap = p.endCap; s->p.dash_cap = p.dashCap; s->p.join = p.lineJoin;
    s->p.miter_limit = p.miterLimit; s->p.dash_style = p.dashStyle; s->p.dash_offset = p.dashOffset; s->p.transform_type = p.transformType;
    if (p.dashStyle == D2D1_DASH_STYLE_CUSTOM) {
        if (!tt::try_alloc_probe(dbytes)) { delete s; return E_OUTOFMEMORY; }
        s->p.dashes.resize(n);
        if (!tt_peek_copy(s->p.dashes.data(), dashes, dbytes)) { delete s; return E_INVALIDARG; }
    }
    s->publish();
    return tt::com_publish_owned(out, s);
}

static void geom_heap_free_unwind(void *x) { if (x && !tt_unwind_ending) tt_heap_free(x); }

namespace {
static HRESULT emit_path(const Path &path, const Mat *xf, bool lines_only, float tol, ID2D1SimplifiedGeometrySink *sink, bool widen_fill = false)
{
    Mat m = xf ? *xf : IDENTITY;
    { tt::AppCall ac; sink->SetFillMode(widen_fill ? D2D1_FILL_MODE_WINDING : path.fill_mode); }
    UINT32 cur_flags = 0;
    for (const Figure &f : path.figs) {
        if (f.pts.empty()) continue;
        Pt s = apply(m, f.pts[0]);
        { tt::AppCall ac; sink->BeginFigure({ s.x, s.y }, f.filled ? D2D1_FIGURE_BEGIN_FILLED : D2D1_FIGURE_BEGIN_HOLLOW); }
        size_t i = 1;
        Pt last = s;
        for (uint8_t sg : f.segs) {
            UINT32 base_flags = (sg & SEG_UNSTROKED) ? (UINT32)D2D1_PATH_SEGMENT_FORCE_UNSTROKED : 0u;
            if ((sg & 0x7f) == SEG_BEZIER) {
                Pt a = apply(m, f.pts[i]), b = apply(m, f.pts[i + 1]), c = apply(m, f.pts[i + 2]);
                if (lines_only) {
                    D2D1_POINT_2F *gpts = nullptr;
                    size_t npts = 0;
                    {
                        std::vector<Pt> pts;
                        if (!simplify_bezier(pts, last, a, b, c, tol > 0 ? tol : 0.25f)) return E_OUTOFMEMORY;
                        npts = pts.size();
                        if (npts) {
                            size_t cb = 0;
                            if (!tt::checked_mul(npts, sizeof(D2D1_POINT_2F), &cb)) return E_OUTOFMEMORY;
                            gpts = (D2D1_POINT_2F *)tt_heap_alloc(cb, false);
                            if (!gpts) return E_OUTOFMEMORY;
                            memcpy(gpts, pts.data(), cb);
                        }
                    }
                    if (gpts) {
                        tt::UnwindUndo g_undo(gpts, geom_heap_free_unwind);
                        {
                            tt::AppCall ac;
                            if (cur_flags != base_flags) { sink->SetSegmentFlags(base_flags); cur_flags = base_flags; }
                            sink->AddLines(gpts, 1);
                            if (npts > 1) {
                                UINT32 rf = base_flags | D2D1_PATH_SEGMENT_FORCE_ROUND_LINE_JOIN;
                                if (cur_flags != rf) { sink->SetSegmentFlags(rf); cur_flags = rf; }
                                sink->AddLines(gpts + 1, (UINT32)npts - 1);
                            }
                        }
                        g_undo.end();
                        tt_heap_free(gpts);
                    }
                } else {
                    D2D1_BEZIER_SEGMENT bz = { { a.x, a.y }, { b.x, b.y }, { c.x, c.y } };
                    tt::AppCall ac;
                    if (cur_flags != base_flags) { sink->SetSegmentFlags(base_flags); cur_flags = base_flags; }
                    sink->AddBeziers(&bz, 1);
                }
                last = c;
                i += 3;
            } else {
                last = apply(m, f.pts[i]);
                D2D1_POINT_2F q = { last.x, last.y };
                {
                    tt::AppCall ac;
                    if (cur_flags != base_flags) { sink->SetSegmentFlags(base_flags); cur_flags = base_flags; }
                    sink->AddLines(&q, 1);
                }
                i++;
            }
        }
        { tt::AppCall ac; sink->EndFigure(f.closed ? D2D1_FIGURE_END_CLOSED : D2D1_FIGURE_END_OPEN); }
    }
    return S_OK;
}
}
/* the result of combine(); the caller closes the sink */
void emit_loops(const std::vector<Poly> &loops, ID2D1SimplifiedGeometrySink *sink)
{
    size_t max_pts = 0;
    for (const Poly &p : loops) if (p.p.size() > 1) max_pts = std::max(max_pts, p.p.size() - 1);
    size_t cb = 0;
    D2D1_POINT_2F *gpts = (max_pts && tt::checked_mul(max_pts, sizeof(D2D1_POINT_2F), &cb))
        ? (D2D1_POINT_2F *)tt_heap_alloc(cb, false) : nullptr;
    tt::UnwindUndo g_undo(gpts, geom_heap_free_unwind);
    { tt::AppCall ac; sink->SetFillMode(D2D1_FILL_MODE_ALTERNATE); }
    for (const Poly &p : loops) {
        if (p.p.empty()) continue;
        { tt::AppCall ac; sink->BeginFigure({ p.p[0].x, p.p[0].y }, D2D1_FIGURE_BEGIN_FILLED); }
        size_t cnt = p.p.size() - 1;
        if (cnt) {
            if (gpts) {
                memcpy(gpts, p.p.data() + 1, cnt * sizeof(D2D1_POINT_2F));
                tt::AppCall ac;
                sink->AddLines(gpts, (UINT32)cnt);
            } else {
                D2D1_POINT_2F sbuf[64];
                for (size_t off = 0; off < cnt; off += 64) {
                    size_t k = std::min<size_t>(64, cnt - off);
                    memcpy(sbuf, p.p.data() + 1 + off, k * sizeof(D2D1_POINT_2F));
                    tt::AppCall ac;
                    sink->AddLines(sbuf, (UINT32)k);
                }
            }
        }
        { tt::AppCall ac; sink->EndFigure(D2D1_FIGURE_END_CLOSED); }
    }
    g_undo.end();
    if (gpts) tt_heap_free(gpts);
}
namespace {

static inline bool read_xf(const D2D1_MATRIX_3X2_F *xf, Mat *out)
{
    static_assert(sizeof(*out) == sizeof(*xf));
    if (!xf) { *out = IDENTITY; return true; }
    return tt_mem_readable(xf, sizeof(*xf)) && tt_probe_peek_copy(out, xf, sizeof(*out));
}

/* the ID2D1Geometry methods, shared by every geometry class */
template <class D, class I> struct Geom : Com<D, I> {
    GeometryImpl core;
    explicit Geom(Factory *f)
    {
        core.self = this; core.factory = f; factory_addref(f);
        core.id = __atomic_fetch_add(&next_geometry_id, 1, __ATOMIC_RELAXED);
    }
    void publish() { live_reg_obj(static_cast<ID2D1Geometry *>(this), &core, static_cast<D *>(this), ObjKind::Geometry); }
    void unpublish() { live_unreg(static_cast<ID2D1Geometry *>(this)); }
    ~Geom() { unpublish(); factory_release(core.factory); }
    HRESULT TT_NOSP geo_qi(const GUID &iid, void **out, std::initializer_list<const GUID *> extra)
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        bool ok = (g == IID_IUnknown || g == IID_ID2D1Resource || g == IID_ID2D1Geometry);
        for (const GUID *e : extra) if (e && g == *e) { ok = true; break; }
        if (!ok) return E_NOINTERFACE;
        this->AddRef();
        return tt_com_qi_publish_ref(out, static_cast<I *>(this), static_cast<I *>(this));
    }
    void WINAPI TT_NOSP GetFactory(ID2D1Factory **f) override { (void)tt::com_publish(f, factory_iface(core.factory)); }
    HRESULT WINAPI GetBounds(const D2D1_MATRIX_3X2_F *xf, D2D1_RECT_F *bounds) override
    {
        core.sync();
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        Mat m;
        if (!bounds || !tt_mem_writable(bounds, sizeof(*bounds)) || !read_xf(xf, &m)) return E_INVALIDARG;
        std::vector<Poly> polys;
        flatten(core.path, m, 0.05f, polys, false);
        D2D1_RECT_F b{};
        poly_bounds(polys, &b);
        return d2d_poke_copy_ms(bounds, &b, sizeof b) ? S_OK : E_INVALIDARG;
    }
    HRESULT widened(FLOAT width, ID2D1StrokeStyle *style, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, std::vector<Poly> &out)
    {
        core.sync();
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        Mat m;
        if (!read_xf(xf, &m)) return E_INVALIDARG;
        StrokeProps sp;
        if (style && !stroke_props_of(style, &sp)) return E_INVALIDARG;
        float sc = max_scale(m);
        if (!(tol > 0)) tol = 0.25f;
        std::vector<Poly> lines;
        if (sp.transform_type != D2D1_STROKE_TRANSFORM_TYPE_NORMAL) {   /* the transform moves the line, not the pen; a hairline's is one wide */
            flatten(core.path, m, tol, lines, true);
            stroke(lines, sp.transform_type == D2D1_STROKE_TRANSFORM_TYPE_HAIRLINE ? 1 : width, sp, tol, out);
            return S_OK;
        }
        flatten(core.path, IDENTITY, sc > 0 ? tol / sc : tol, lines, true);
        stroke(lines, width, sp, sc > 0 ? tol / sc : tol, out);
        for (Poly &p : out) for (Pt &q : p.p) q = apply(m, q);
        return S_OK;
    }
    HRESULT WINAPI GetWidenedBounds(FLOAT width, ID2D1StrokeStyle *style, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, D2D1_RECT_F *bounds) override
    {
        if (!bounds || !tt_mem_writable(bounds, sizeof(*bounds))) return E_INVALIDARG;
        std::vector<Poly> polys;
        HRESULT hr = widened(width, style, xf, tol, polys);
        if (FAILED(hr)) return hr;
        D2D1_RECT_F b{};
        poly_bounds(polys, &b);
        return d2d_poke_copy_ms(bounds, &b, sizeof b) ? S_OK : E_INVALIDARG;
    }
    virtual float stroke_hit_tol(float tol) const { return tol > 0 ? tol : 0.25f; }
    HRESULT WINAPI StrokeContainsPoint(D2D1_POINT_2F p, FLOAT width, ID2D1StrokeStyle *style, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, BOOL *contains) override
    {
        if (!contains || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(contains), FALSE)) return E_INVALIDARG;
        std::vector<Poly> polys;
        HRESULT hr = widened(width, style, xf, tol, polys);
        if (FAILED(hr)) return hr;
        BOOL res = polys_contain(polys, true, { p.x, p.y }, stroke_hit_tol(tol)) ? TRUE : FALSE;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(contains), (uint32_t)res) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI FillContainsPoint(D2D1_POINT_2F p, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, BOOL *contains) override
    {
        core.sync();
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        Mat m;
        if (!contains || !tt_mem_writable(contains, sizeof(*contains)) || !read_xf(xf, &m)) return E_INVALIDARG;
        std::vector<Poly> polys;
        flatten(core.path, m, tol > 0 ? tol : 0.25f, polys, false);
        BOOL res = polys_contain(polys, core.path.fill_mode == D2D1_FILL_MODE_WINDING, { p.x, p.y }, tol > 0 ? tol : 0.25f) ? TRUE : FALSE;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(contains), (uint32_t)res) ? S_OK : E_INVALIDARG;
    }
    static void area(const GeometryImpl &g, const D2D1_MATRIX_3X2_F *xf, float tol, Filled &out, bool pow2 = false)
    {
        flatten(g.path, xf ? *xf : IDENTITY, tol, out.polys, false, MAX_CLIP_POINTS, pow2);
        out.nonzero = g.path.fill_mode == D2D1_FILL_MODE_WINDING;
    }
    /* the other geometry of a call: it must be one of this factory's, and closed */
    HRESULT other_area(ID2D1Geometry *g, const D2D1_MATRIX_3X2_F *xf, float tol, Filled &out)
    {
        Mat m;
        if (!read_xf(xf, &m)) return E_INVALIDARG;
        GeometryImpl *gi = geometry_impl(g);
        if (!gi) return E_INVALIDARG;
        HRESULT hr = gi->factory != core.factory ? D2DERR_WRONG_FACTORY : !gi->is_ready() ? D2DERR_WRONG_STATE : S_OK;
        if (hr == S_OK) area(*gi, &m, tol, out);
        geometry_release(gi);
        return hr;
    }
    HRESULT WINAPI CompareWithGeometry(ID2D1Geometry *g, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, UINT32 *rel) override
    {
        core.sync();
        bool rel_ok = rel && tt::com_poke_u32_ms(rel, D2D1_GEOMETRY_RELATION_UNKNOWN);
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        if (!rel_ok) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Geometry *>(this));
        Filled a, b;
        HRESULT hr = other_area(g, xf, tol, b);
        if (FAILED(hr)) return hr;
        area(core, nullptr, tol, a);
        UINT32 out_rel = D2D1_GEOMETRY_RELATION_UNKNOWN;
        hr = compare(a, b, &out_rel);
        if (FAILED(hr)) return hr;
        return tt::com_poke_u32_ms(rel, out_rel) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI Simplify(UINT32 option, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1SimplifiedGeometrySink *sink) override
    {
        core.sync();
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        Mat m;
        if (!sink || option > 1 || !read_xf(xf, &m) || !tt_probe_com_iface(sink, 10, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Geometry *>(this));
        return emit_path(core.path, &m, option == D2D1_GEOMETRY_SIMPLIFICATION_OPTION_LINES, tol, sink);
    }
    HRESULT WINAPI Tessellate(const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1TessellationSink *sink) override
    {
        core.sync();
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        Mat m;
        if (!sink || !read_xf(xf, &m) || !tt_probe_com_iface(sink, 5, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Geometry *>(this));
        D2D1_TRIANGLE *gt = nullptr;
        size_t nt = 0;
        {
            Filled a;
            std::vector<D2D1_TRIANGLE> t;
            area(core, &m, tol, a);
            HRESULT hr = tessellate(a, t);
            if (FAILED(hr)) return hr;
            nt = t.size();
            if (nt) {
                size_t cb = 0;
                if (!tt::checked_mul(nt, sizeof(D2D1_TRIANGLE), &cb)) return E_OUTOFMEMORY;
                gt = (D2D1_TRIANGLE *)tt_heap_alloc(cb, false);
                if (!gt) return E_OUTOFMEMORY;
                memcpy(gt, t.data(), cb);
            }
        }
        if (gt) {
            tt::UnwindUndo g_undo(gt, geom_heap_free_unwind);
            { tt::AppCall ac; sink->AddTriangles(gt, (UINT32)nt); }
            g_undo.end();
            tt_heap_free(gt);
        }
        return S_OK;
    }
    /* nothing is written to the sink when the operation fails */
    HRESULT WINAPI CombineWithGeometry(ID2D1Geometry *g, UINT32 mode, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1SimplifiedGeometrySink *sink) override
    {
        core.sync();
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        if (!sink || mode > D2D1_COMBINE_MODE_EXCLUDE || !tt_probe_com_iface(sink, 10, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Geometry *>(this));
        tt::BoxVec<Poly> loops;
        if (!loops.v) return E_OUTOFMEMORY;
        {
            Filled a, b;
            HRESULT hr = other_area(g, xf, tol, b);
            if (FAILED(hr)) return hr;
            area(core, nullptr, tol, a);
            hr = combine(a, &b, mode, *loops.v);
            if (FAILED(hr)) return hr;
        }
        emit_loops(*loops.v, sink);
        return S_OK;
    }
    HRESULT WINAPI Outline(const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1SimplifiedGeometrySink *sink) override
    {
        core.sync();
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        Mat m;
        if (!sink || !read_xf(xf, &m) || !tt_probe_com_iface(sink, 10, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Geometry *>(this));
        tt::BoxVec<Poly> loops;
        if (!loops.v) return E_OUTOFMEMORY;
        {
            Filled a;
            area(core, &m, tol, a);
            HRESULT hr = combine(a, nullptr, D2D1_COMBINE_MODE_UNION, *loops.v);
            if (FAILED(hr)) return hr;
        }
        emit_loops(*loops.v, sink);
        return S_OK;
    }
    HRESULT WINAPI ComputeArea(const D2D1_MATRIX_3X2_F *xf, FLOAT tol, FLOAT *area) override
    {
        core.sync();
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        Mat m;
        if (!area || !tt_mem_writable(area, sizeof(*area)) || !read_xf(xf, &m)) return E_INVALIDARG;
        Filled a;
        std::vector<Poly> loops;
        this->area(core, &m, tol, a, true);   /* Windows' area: the Simplify flattening */
        /* the fill mode decides what holes and overlaps count; the loops' signed areas add up to the filled area */
        if (!core.simple) {
            HRESULT hr = combine(a, nullptr, D2D1_COMBINE_MODE_UNION, loops);
            if (FAILED(hr)) return hr;   /* D2DERR_BAD_NUMBER, E_OUTOFMEMORY: no number would be right, and *area stays as it is */
        }
        double sum = 0;
        for (const Poly &p : core.simple ? a.polys : loops) sum += signed_area(p.p);
        if (!isfinite(sum)) return D2DERR_BAD_NUMBER;   /* a simple shape with points that are not (finite floats cannot overflow a double here) */
        FLOAT val = (FLOAT)fabs(sum);
        return d2d_poke_copy_ms(area, &val, sizeof val) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI ComputeLength(const D2D1_MATRIX_3X2_F *xf, FLOAT tol, FLOAT *length) override
    {
        core.sync();
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        Mat m;
        if (!length || !tt_mem_writable(length, sizeof(*length)) || !read_xf(xf, &m)) return E_INVALIDARG;
        std::vector<Poly> polys;
        flatten(core.path, m, tol > 0 ? tol : 0.25f, polys, true);
        float L = 0;
        for (const Poly &p : polys) {
            for (size_t i = 1; i < p.p.size(); i++) L += len(p.p[i] - p.p[i - 1]);
            if (p.closed && p.p.size() > 1) L += len(p.p[0] - p.p.back());
        }
        return d2d_poke_copy_ms(length, &L, sizeof L) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI ComputePointAtLength(FLOAT length, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, D2D1_POINT_2F *point, D2D1_POINT_2F *tangent) override
    {
        core.sync();
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        Mat m;
        if ((!point && !tangent) || (point && !tt_mem_writable(point, sizeof(*point))) ||
            (tangent && !tt_mem_writable(tangent, sizeof(*tangent))) || !read_xf(xf, &m))
            return E_INVALIDARG;
        std::vector<Poly> polys;
        flatten(core.path, m, tol > 0 ? tol : 0.25f, polys, true);
        float left = fmaxf(length, 0);
        Pt last = { 0, 0 }, dir = { 1, 0 };
        bool any = false;
        for (Poly &p : polys) {
            if (p.closed && p.p.size() > 1) p.p.push_back(p.p[0]);
            for (size_t i = 1; i < p.p.size(); i++) {
                Pt d = p.p[i] - p.p[i - 1];
                float L = len(d);
                if (!(L > 0)) continue;
                any = true;
                dir = d * (1 / L);
                last = p.p[i];
                if (left <= L) {
                    Pt q = p.p[i - 1] + dir * left;
                    D2D1_POINT_2F out_pt = { q.x, q.y }, out_tan = { dir.x, dir.y };
                    if (point && !d2d_poke_copy_ms(point, &out_pt, sizeof out_pt)) return E_INVALIDARG;
                    if (tangent && !d2d_poke_copy_ms(tangent, &out_tan, sizeof out_tan)) return E_INVALIDARG;
                    return S_OK;
                }
                left -= L;
            }
        }
        if (!any) last = polys.empty() || polys[0].p.empty() ? Pt{ 0, 0 } : polys[0].p[0];
        D2D1_POINT_2F out_pt = { last.x, last.y }, out_tan = { dir.x, dir.y };
        if (point && !d2d_poke_copy_ms(point, &out_pt, sizeof out_pt)) return E_INVALIDARG;   /* past the end: the end point */
        if (tangent && !d2d_poke_copy_ms(tangent, &out_tan, sizeof out_tan)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI Widen(FLOAT width, ID2D1StrokeStyle *style, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1SimplifiedGeometrySink *sink) override
    {
        if (!sink || !tt_probe_com_iface(sink, 10, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Geometry *>(this));
        tt::BoxVec<Poly> polys;
        if (!polys.v) return E_OUTOFMEMORY;
        HRESULT hr = widened(width, style, xf, tol, *polys.v);
        if (FAILED(hr)) return hr;
        size_t max_pts = 0;
        for (const Poly &p : *polys.v) if (p.p.size() >= 3) max_pts = std::max(max_pts, p.p.size() - 1);
        size_t cb = 0;
        if (max_pts && !tt::checked_mul(max_pts, sizeof(D2D1_POINT_2F), &cb)) return E_OUTOFMEMORY;
        auto *gpts = max_pts ? (D2D1_POINT_2F *)tt_heap_alloc(cb, false) : nullptr;
        if (max_pts && !gpts) return E_OUTOFMEMORY;
        tt::UnwindUndo g_undo(gpts, geom_heap_free_unwind);
        { tt::AppCall ac; sink->SetFillMode(D2D1_FILL_MODE_WINDING); }
        for (const Poly &p : *polys.v) {
            if (p.p.size() < 3) continue;
            size_t cnt = p.p.size() - 1;
            memcpy(gpts, p.p.data() + 1, cnt * sizeof(D2D1_POINT_2F));
            tt::AppCall ac;
            sink->BeginFigure({ p.p[0].x, p.p[0].y }, D2D1_FIGURE_BEGIN_FILLED);
            sink->AddLines(gpts, (UINT32)cnt);
            sink->EndFigure(D2D1_FIGURE_END_CLOSED);
        }
        g_undo.end();
        if (gpts) tt_heap_free(gpts);
        return S_OK;
    }
};

struct RectGeometry final : Geom<RectGeometry, ID2D1RectangleGeometry> {
    D2D1_RECT_F r;
    RectGeometry(Factory *f, const D2D1_RECT_F &r_) : Geom(f), r(r_) { core.simple = true; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return geo_qi(iid, out, { &IID_ID2D1RectangleGeometry }); }
    void WINAPI GetRect(D2D1_RECT_F *out) override { if (out) tt_poke_copy(out, &r, sizeof r); }
    float stroke_hit_tol(float tol) const override { return fabsf(tol); }
};
struct RoundedRectGeometry final : Geom<RoundedRectGeometry, ID2D1RoundedRectangleGeometry> {
    D2D1_ROUNDED_RECT r;
    RoundedRectGeometry(Factory *f, const D2D1_ROUNDED_RECT &r_) : Geom(f), r(r_) { core.simple = true; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return geo_qi(iid, out, { &IID_ID2D1RoundedRectangleGeometry }); }
    void WINAPI GetRoundedRect(D2D1_ROUNDED_RECT *out) override { if (out) tt_poke_copy(out, &r, sizeof r); }
};
struct EllipseGeometry final : Geom<EllipseGeometry, ID2D1EllipseGeometry> {
    D2D1_ELLIPSE e;
    EllipseGeometry(Factory *f, const D2D1_ELLIPSE &e_) : Geom(f), e(e_) { core.simple = true; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return geo_qi(iid, out, { &IID_ID2D1EllipseGeometry }); }
    void WINAPI GetEllipse(D2D1_ELLIPSE *out) override { if (out) tt_poke_copy(out, &e, sizeof e); }
};
struct GroupGeometry final : Geom<GroupGeometry, ID2D1GeometryGroup> {
    FallibleVec<ID2D1Geometry *> src;
    UINT32 fill;
    GroupGeometry(Factory *f, UINT32 fill_) : Geom(f), fill(fill_) { core.path.fill_mode = fill; }
    ~GroupGeometry() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<GroupGeometry *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (!self->src.empty()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->src.empty()) {
                ID2D1Geometry *g = self->src.back();
                self->src.shrink_to(self->src.size() - 1);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (g) g->Release();
            }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return geo_qi(iid, out, { &IID_ID2D1GeometryGroup }); }
    UINT32 WINAPI GetFillMode() override { return fill; }
    UINT32 WINAPI GetSourceGeometryCount() override { return (UINT32)src.size(); }
    void WINAPI TT_NOSP GetSourceGeometries(ID2D1Geometry **g, UINT32 n) override
    {
        if (!g || !n || !tt_probe_write_array(g, n, sizeof(*g))) return;
        for (UINT32 i = 0; i < n; i++) {
            ID2D1Geometry *item = i < src.size() ? src[i] : nullptr;
            if (item) item->AddRef();
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(g + i), item)) {
                for (UINT32 j = 0; j < i; j++)
                    (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(g + j), nullptr);
                if (item) item->Release();
                for (UINT32 j = 0; j < i; j++) {
                    if (j < src.size() && src[j]) src[j]->Release();
                }
                return;
            }
        }
    }
};
struct XformGeometry final : Geom<XformGeometry, ID2D1TransformedGeometry> {
    ID2D1Geometry *src;
    Mat m;
    pthread_mutex_t sync_lock = PTHREAD_MUTEX_INITIALIZER;
    int synced = 0;
    static void sync_cb(GeometryImpl *c)
    {
        auto *self = static_cast<XformGeometry *>(c->self);
        if (__atomic_load_n(&self->synced, __ATOMIC_ACQUIRE)) return;
        tt::SysvScopedLock l(self->sync_lock);
        if (__atomic_load_n(&self->synced, __ATOMIC_RELAXED)) return;
        GeometryImpl *gi = geometry_impl(self->src);
        if (!gi) return;
        if (gi->is_ready() && !gi->path.figs.empty()) {
            self->core.path = gi->path;
            self->core.simple = gi->simple;
            path_transform(self->core.path, self->m);
            self->core.id = __atomic_fetch_add(&next_geometry_id, 1, __ATOMIC_RELAXED);
            __atomic_store_n(&self->synced, 1, __ATOMIC_RELEASE);
        }
        geometry_release(gi);
    }
    XformGeometry(Factory *f, ID2D1Geometry *s, const Mat &m_) : Geom(f), src(s), m(m_)
    {
        src->AddRef();
        core.sync_fn = sync_cb;
    }
    ~XformGeometry() { pthread_mutex_destroy(&sync_lock); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<XformGeometry *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (self->src) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (ID2D1Geometry *g = self->src) { self->src = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); g->Release(); }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return geo_qi(iid, out, { &IID_ID2D1TransformedGeometry }); }
    void WINAPI TT_NOSP GetSourceGeometry(ID2D1Geometry **g) override { (void)tt::com_publish(g, src); }
    void WINAPI TT_NOSP GetTransform(D2D1_MATRIX_3X2_F *out) override { if (out) (void)d2d_poke_copy_ms(out, &m, sizeof m); }
};

struct PathGeometry;
/* ID2D1GeometrySink: builds a Path; for a path geometry it hands the result over on Close */
struct Sink final : tt::Com<Sink, ID2D1GeometrySink> {
    PathGeometry *owner = nullptr;   /* referenced */
    Factory *factory = nullptr;      /* owner's factory (non-owning, owner holds ref); NULL for standalone PathSink */
    Path own, *path = &own;
    HRESULT error = S_OK;
    bool in_figure = false, closed = false;
    UINT32 seg_flags = 0, segments = 0;
    ~Sink();
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ID2D1SimplifiedGeometrySink, &IID_ID2D1GeometrySink });
    }
    bool check_open()
    {
        if (closed) return false;
        if (!in_figure) { if (error == S_OK) error = D2DERR_WRONG_STATE; return false; }
        return true;
    }
    Figure &fig() { return path->figs.data()[path->figs.size() - 1]; }
    uint8_t flag() const { return seg_flags & D2D1_PATH_SEGMENT_FORCE_UNSTROKED ? SEG_UNSTROKED : 0; }
    bool add_bezier_locked(const D2D1_BEZIER_SEGMENT &b)
    {
        Figure &fg = fig();
        size_t need_pts = 0, need_segs = 0;
        if (__builtin_add_overflow(fg.pts.size(), (size_t)3u, &need_pts) ||
            __builtin_add_overflow(fg.segs.size(), (size_t)1u, &need_segs) ||
            !tt::try_vec_grow(fg.pts, need_pts) ||
            !tt::try_vec_grow(fg.segs, need_segs)) {
            if (error == S_OK) error = E_OUTOFMEMORY;
            return false;
        }
        fg.pts.push_back({ b.point1.x, b.point1.y });
        fg.pts.push_back({ b.point2.x, b.point2.y });
        fg.pts.push_back({ b.point3.x, b.point3.y });
        fg.segs.push_back(SEG_BEZIER | flag());
        segments++;
        return true;
    }
    void WINAPI SetFillMode(UINT32 mode) override
    {
        FLock l(factory);
        if (closed) return;
        if (mode > 1) { if (error == S_OK) error = E_INVALIDARG; return; }
        path->fill_mode = mode;
    }
    void WINAPI SetSegmentFlags(UINT32 flags) override
    {
        FLock l(factory);
        if (closed) return;
        if (flags & ~(D2D1_PATH_SEGMENT_FORCE_UNSTROKED | D2D1_PATH_SEGMENT_FORCE_ROUND_LINE_JOIN)) {
            if (error == S_OK) error = E_INVALIDARG;
            return;
        }
        seg_flags = flags;
    }
    void WINAPI BeginFigure(D2D1_POINT_2F p, UINT32 begin) override
    {
        FLock l(factory);
        if (closed) return;
        if (in_figure) { if (error == S_OK) error = D2DERR_WRONG_STATE; return; }
        Figure f;
        if (!tt::try_vec_grow(f.pts, 1u) || !tt::try_vec_grow(path->figs, path->figs.size() + 1u)) {
            if (error == S_OK) error = E_OUTOFMEMORY;
            return;
        }
        f.pts.push_back({ p.x, p.y });
        f.filled = begin != D2D1_FIGURE_BEGIN_HOLLOW;
        path->figs.push_back(std::move(f));
        in_figure = true;
    }
    [[gnu::noinline]] void WINAPI add_lines_slow(const D2D1_POINT_2F *pts, UINT32 n)
    {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(*pts), &bytes)) {
            FLock l(factory);
            if (!closed && error == S_OK) error = E_OUTOFMEMORY;
            return;
        }
        const UINT32 chunk_cap = n < 4096u ? n : 4096u;
        if ((uintptr_t)pts + bytes < (uintptr_t)pts || (n > chunk_cap && !tt_mem_readable(pts, bytes))) {
            FLock l(factory);
            if (!closed && error == S_OK) error = E_INVALIDARG;
            return;
        }
        tt::guest_array<D2D1_POINT_2F, 64> tmp(chunk_cap);
        if (!tmp.p) {
            FLock l(factory);
            if (!closed && error == S_OK) error = E_OUTOFMEMORY;
            return;
        }
        for (UINT32 off = 0; off < n; ) {
            UINT32 k = (n - off < chunk_cap) ? (n - off) : chunk_cap;
            if (!tmp.read(pts + off, k)) {
                FLock l(factory);
                if (!closed && error == S_OK) error = E_INVALIDARG;
                return;
            }
            FLock l(factory);
            if (!check_open()) return;
            Figure &fg = fig();
            size_t need_pts = 0, need_segs = 0;
            if (__builtin_add_overflow(fg.pts.size(), (size_t)k, &need_pts) ||
                __builtin_add_overflow(fg.segs.size(), (size_t)k, &need_segs) ||
                !tt::try_vec_grow(fg.pts, need_pts) ||
                !tt::try_vec_grow(fg.segs, need_segs)) {
                if (error == S_OK) error = E_OUTOFMEMORY;
                return;
            }
            for (UINT32 i = 0; i < k; i++) { fg.pts.push_back({ tmp.p[i].x, tmp.p[i].y }); fg.segs.push_back(SEG_LINE | flag()); segments++; }
            off += k;
        }
    }
    void WINAPI TT_NOSP AddLines(const D2D1_POINT_2F *pts, UINT32 n) override
    {
        if (!pts || !n) return;
        add_lines_slow(pts, n);
    }
    [[gnu::noinline]] void WINAPI add_beziers_slow(const D2D1_BEZIER_SEGMENT *b, UINT32 n)
    {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(*b), &bytes)) {
            FLock l(factory);
            if (!closed && error == S_OK) error = E_OUTOFMEMORY;
            return;
        }
        const UINT32 chunk_cap = n < 4096u ? n : 4096u;
        if ((uintptr_t)b + bytes < (uintptr_t)b || (n > chunk_cap && !tt_mem_readable(b, bytes))) {
            FLock l(factory);
            if (!closed && error == S_OK) error = E_INVALIDARG;
            return;
        }
        tt::guest_array<D2D1_BEZIER_SEGMENT, 32> tmp(chunk_cap);
        if (!tmp.p) {
            FLock l(factory);
            if (!closed && error == S_OK) error = E_OUTOFMEMORY;
            return;
        }
        for (UINT32 off = 0; off < n; ) {
            UINT32 k = (n - off < chunk_cap) ? (n - off) : chunk_cap;
            if (!tmp.read(b + off, k)) {
                FLock l(factory);
                if (!closed && error == S_OK) error = E_INVALIDARG;
                return;
            }
            FLock l(factory);
            if (!check_open()) return;
            for (UINT32 i = 0; i < k; i++) if (!add_bezier_locked(tmp.p[i])) return;
            off += k;
        }
    }
    void WINAPI TT_NOSP AddBeziers(const D2D1_BEZIER_SEGMENT *b, UINT32 n) override
    {
        if (!b || !n) return;
        add_beziers_slow(b, n);
    }
    void WINAPI EndFigure(UINT32 end) override
    {
        FLock l(factory);
        if (!check_open()) return;
        fig().closed = end == D2D1_FIGURE_END_CLOSED;
        if (fig().closed) segments++;
        in_figure = false;
    }
    HRESULT WINAPI Close() override;
    [[gnu::noinline]] void WINAPI add_line_ms(D2D1_POINT_2F p)
    {
        FLock l(factory);
        if (!check_open()) return;
        Figure &fg = fig();
        size_t need_pts = 0, need_segs = 0;
        if (__builtin_add_overflow(fg.pts.size(), (size_t)1u, &need_pts) ||
            __builtin_add_overflow(fg.segs.size(), (size_t)1u, &need_segs) ||
            !tt::try_vec_grow(fg.pts, need_pts) ||
            !tt::try_vec_grow(fg.segs, need_segs)) {
            if (error == S_OK) error = E_OUTOFMEMORY;
            return;
        }
        fg.pts.push_back({ p.x, p.y });
        fg.segs.push_back(SEG_LINE | flag());
        segments++;
    }
    void WINAPI TT_NOSP AddLine(D2D1_POINT_2F p) override { add_line_ms(p); }
    void WINAPI TT_NOSP AddBezier(const D2D1_BEZIER_SEGMENT *b) override { if (!b) return; add_beziers_slow(b, 1); }
    [[gnu::noinline]] void WINAPI add_quad_beziers_slow(const D2D1_QUADRATIC_BEZIER_SEGMENT *q, UINT32 n)
    {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(*q), &bytes)) {
            FLock l(factory);
            if (!closed && error == S_OK) error = E_OUTOFMEMORY;
            return;
        }
        const UINT32 chunk_cap = n < 4096u ? n : 4096u;
        if ((uintptr_t)q + bytes < (uintptr_t)q || (n > chunk_cap && !tt_mem_readable(q, bytes))) {
            FLock l(factory);
            if (!closed && error == S_OK) error = E_INVALIDARG;
            return;
        }
        tt::guest_array<D2D1_QUADRATIC_BEZIER_SEGMENT, 32> tmp(chunk_cap);
        if (!tmp.p) {
            FLock l(factory);
            if (!closed && error == S_OK) error = E_OUTOFMEMORY;
            return;
        }
        for (UINT32 off = 0; off < n; ) {
            UINT32 k = (n - off < chunk_cap) ? (n - off) : chunk_cap;
            if (!tmp.read(q + off, k)) {
                FLock l(factory);
                if (!closed && error == S_OK) error = E_INVALIDARG;
                return;
            }
            FLock l(factory);
            if (!check_open()) return;
            for (UINT32 i = 0; i < k; i++) {
                Pt p0 = fig().pts.back(), p1 = { tmp.p[i].point1.x, tmp.p[i].point1.y }, p2 = { tmp.p[i].point2.x, tmp.p[i].point2.y };
                Pt c1 = p0 + (p1 - p0) * (2.0f / 3), c2 = p2 + (p1 - p2) * (2.0f / 3);
                D2D1_BEZIER_SEGMENT b = { { c1.x, c1.y }, { c2.x, c2.y }, { p2.x, p2.y } };
                if (!add_bezier_locked(b)) return;
            }
            off += k;
        }
    }
    void WINAPI TT_NOSP AddQuadraticBeziers(const D2D1_QUADRATIC_BEZIER_SEGMENT *q, UINT32 n) override
    {
        if (!q || !n) return;
        add_quad_beziers_slow(q, n);
    }
    void WINAPI TT_NOSP AddQuadraticBezier(const D2D1_QUADRATIC_BEZIER_SEGMENT *q) override { if (!q) return; add_quad_beziers_slow(q, 1); }
    void WINAPI AddArc(const D2D1_ARC_SEGMENT *a) override
    {
        if (!a) return;
        D2D1_ARC_SEGMENT av;
        if (!tt_mem_readable(a, sizeof(*a)) || !tt_probe_peek_copy(&av, a, sizeof av)) {
            FLock l(factory);
            if (!closed && error == S_OK) error = E_INVALIDARG;
            return;
        }
        FLock l(factory);
        if (!check_open()) return;
        size_t before = fig().segs.size();
        if (!try_path_arc(fig(), fig().pts.back(), av)) { error = E_OUTOFMEMORY; return; }
        for (size_t i = before; i < fig().segs.size(); i++) fig().segs[i] |= flag();
        segments++;
    }
};

struct PathGeometry final : Geom<PathGeometry, ID2D1PathGeometry1> {
    int state = 0;   /* 0 new, 1 open (a sink is out), 2 closed */
    UINT32 segments = 0;
    explicit PathGeometry(Factory *f) : Geom(f) { core.ready = false; }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return geo_qi(iid, out, { &IID_ID2D1PathGeometry, &IID_ID2D1PathGeometry1 }); }
    HRESULT WINAPI Open(ID2D1GeometrySink **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        Sink *s = nullptr;
        {
            FLock l(core.factory);
            if (state != 0) return D2DERR_WRONG_STATE;
            s = new (std::nothrow) Sink();
            if (!s) return E_OUTOFMEMORY;
            s->owner = this; AddRef();
            s->factory = core.factory;
            s->path = &core.path;
            state = 1;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), static_cast<ID2D1GeometrySink *>(s))) {
            {
                FLock l(core.factory);
                s->closed = true;
                state = 0;
            }
            s->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Stream(ID2D1GeometrySink *sink) override
    {
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        if (!sink || !tt_probe_com_iface(sink, 10, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ID2D1Geometry *>(this));
        return emit_path(core.path, nullptr, false, 0, sink);
    }
    HRESULT WINAPI TT_NOSP GetSegmentCount(UINT32 *n) override
    {
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        if (!n || !tt::com_poke_u32_ms(n, segments)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetFigureCount(UINT32 *n) override
    {
        if (!core.is_ready()) return D2DERR_WRONG_STATE;
        if (!n || !tt::com_poke_u32_ms(n, (UINT32)core.path.figs.size())) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP ComputePointAndSegmentAtLength(FLOAT len_, UINT32 start, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, D2D1_POINT_DESCRIPTION *d) override
    {
        (void)start;
        if (!d || !tt_mem_writable(d, sizeof *d)) return E_INVALIDARG;
        D2D1_POINT_DESCRIPTION desc = {};
        HRESULT hr = ComputePointAtLength(len_, xf, tol, &desc.point, &desc.unitTangentVector);
        if (FAILED(hr)) return hr;
        return d2d_poke_copy_ms(d, &desc, sizeof desc) ? S_OK : E_INVALIDARG;
    }
};

Sink::~Sink()
{
    if (owner) {
        {
            FLock l(factory);
            if (!closed) { owner->core.path.figs.clear(); owner->state = 2; }   /* released unclosed: the geometry stays unusable */
        }
        owner->Release();
    }
}
HRESULT WINAPI Sink::Close()
{
    FLock l(factory);
    if (closed) return D2DERR_WRONG_STATE;
    if (in_figure) {
        if (error == S_OK) error = D2DERR_WRONG_STATE;
    }
    closed = true;
    if (owner) {
        owner->state = 2;
        owner->segments = segments;
        __atomic_store_n(&owner->core.ready, error == S_OK, __ATOMIC_RELEASE);
    }
    return error;
}
}

static bool try_copy_figure(const Figure &src, Figure &dst)
{
    if (!tt::try_vec_grow(dst.pts, src.pts.size()) || !tt::try_vec_grow(dst.segs, src.segs.size())) return false;
    dst.pts.assign(src.pts.begin(), src.pts.end());
    dst.segs.assign(src.segs.begin(), src.segs.end());
    dst.filled = src.filled;
    dst.closed = src.closed;
    return true;
}
HRESULT create_rect_geometry(Factory *f, const D2D1_RECT_F &r, ID2D1RectangleGeometry **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *g = new (std::nothrow) RectGeometry(f, r);
    if (!g) return E_OUTOFMEMORY;
    if (!try_path_rect(g->core.path, r)) { g->Release(); return E_OUTOFMEMORY; }
    g->publish();
    return tt::com_publish_owned(out, g);
}
HRESULT create_rounded_rect_geometry(Factory *f, const D2D1_ROUNDED_RECT &r, ID2D1RoundedRectangleGeometry **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *g = new (std::nothrow) RoundedRectGeometry(f, r);
    if (!g) return E_OUTOFMEMORY;
    if (!try_path_rounded_rect(g->core.path, r)) { g->Release(); return E_OUTOFMEMORY; }
    g->publish();
    return tt::com_publish_owned(out, g);
}
HRESULT create_ellipse_geometry(Factory *f, const D2D1_ELLIPSE &e, ID2D1EllipseGeometry **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *g = new (std::nothrow) EllipseGeometry(f, e);
    if (!g) return E_OUTOFMEMORY;
    if (!try_path_ellipse(g->core.path, e)) { g->Release(); return E_OUTOFMEMORY; }
    g->publish();
    return tt::com_publish_owned(out, g);
}
HRESULT create_path_geometry(Factory *f, ID2D1PathGeometry1 **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *g = new (std::nothrow) PathGeometry(f);
    if (!g) return E_OUTOFMEMORY;
    g->publish();
    return tt::com_publish_owned(out, g);
}
HRESULT create_geometry_group(Factory *f, UINT32 fill, ID2D1Geometry **g, UINT32 n, ID2D1GeometryGroup **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (fill > 1 || (n && !g)) return E_INVALIDARG;
    size_t gbytes = 0;
    if (n && !tt::checked_mul((size_t)n, sizeof(*g), &gbytes)) return E_OUTOFMEMORY;
    if (n && !tt_mem_readable(g, gbytes)) return E_INVALIDARG;
    tt::guest_array<ID2D1Geometry *, 32> tmp(n);
    if (n && (!tmp.p || !tmp.read(g, n))) return !tmp.p ? E_OUTOFMEMORY : E_INVALIDARG;
    auto *grp = new (std::nothrow) GroupGeometry(f, fill);
    if (!grp) return E_OUTOFMEMORY;
    if (n && !grp->src.reserve(n)) { grp->Release(); return E_OUTOFMEMORY; }
    for (UINT32 i = 0; i < n; i++) {
        GeometryImpl *gi = geometry_impl(tmp.p[i]);
        if (!gi) { grp->Release(); return E_INVALIDARG; }
        if (gi->factory != f) { geometry_release(gi); grp->Release(); return D2DERR_WRONG_FACTORY; }
        if (gi->is_ready()) {
            if (!tt::try_vec_grow(grp->core.path.figs, grp->core.path.figs.size() + gi->path.figs.size())) {
                geometry_release(gi); grp->Release(); return E_OUTOFMEMORY;
            }
            for (const Figure &fig : gi->path.figs) {
                Figure copy;
                if (!try_copy_figure(fig, copy)) { geometry_release(gi); grp->Release(); return E_OUTOFMEMORY; }
                grp->core.path.figs.push_back(std::move(copy));
            }
        }
        if (!grp->src.push_back(static_cast<ID2D1Geometry *>(gi->self))) { geometry_release(gi); grp->Release(); return E_OUTOFMEMORY; }
    }
    grp->publish();
    return tt::com_publish_owned(out, grp);
}
HRESULT create_transformed_geometry(Factory *f, ID2D1Geometry *src, const D2D1_MATRIX_3X2_F &m, ID2D1TransformedGeometry **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GeometryImpl *gi = geometry_impl(src);
    if (!gi) return E_INVALIDARG;
    if (gi->factory != f) { geometry_release(gi); return D2DERR_WRONG_FACTORY; }
    auto *x = new (std::nothrow) XformGeometry(f, src, m);
    if (!x) { geometry_release(gi); return E_OUTOFMEMORY; }
    if (gi->is_ready() && !gi->path.figs.empty()) {
        if (!tt::try_vec_grow(x->core.path.figs, gi->path.figs.size())) {
            geometry_release(gi); x->Release(); return E_OUTOFMEMORY;
        }
        x->core.path.fill_mode = gi->path.fill_mode;
        for (const Figure &fig : gi->path.figs) {
            Figure copy;
            if (!try_copy_figure(fig, copy)) { geometry_release(gi); x->Release(); return E_OUTOFMEMORY; }
            x->core.path.figs.push_back(std::move(copy));
        }
        x->core.simple = gi->simple;
        path_transform(x->core.path, m);
        x->synced = 1;
    }
    geometry_release(gi);
    x->publish();
    return tt::com_publish_owned(out, x);
}

struct PathSink { Sink *s; };
PathSink *path_sink_create()
{
    auto *p = new (std::nothrow) PathSink;
    if (!p) return nullptr;
    p->s = new (std::nothrow) Sink();
    if (!p->s) { delete p; return nullptr; }
    return p;
}
ID2D1SimplifiedGeometrySink *path_sink_iface(PathSink *s) { return s ? s->s : nullptr; }
Path &path_sink_path(PathSink *s) { return *s->s->path; }
void path_sink_release(PathSink *s) { if (!s) return; s->s->Release(); delete s; }

} // namespace d2d
