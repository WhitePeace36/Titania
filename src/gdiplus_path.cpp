/*
 * GDI+ paths (GraphicsPath): building (lines, rectangles, ellipses, arcs, pies, Beziers, cardinal splines, polygons,
 * other paths), figures and markers, reading back, transforming, flattening, widening, hit-testing and bounds; and the
 * Graphics calls that draw them (DrawPath/FillPath, arcs, pies, Beziers, curves).
 *
 * Point and type sequences follow Windows (Wine's tests record them): an open figure continues with a Line to the new
 * first point unless it equals the last one; closed shapes start their own figure; arcs are Bezier segments of at most
 * 90 degrees counted from the start angle, the angles being directions on the ellipse (not its parameter); cardinal
 * splines put the control points tension / 3 times the neighbour difference away. Curves are flattened in device
 * space to FlatnessDefault (0.25 px) before rasterising.
 */
#include "gdiplus_draw.h"
#include "util/fp_mask.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include <new>

using namespace gp;

#define TT_NOSP __attribute__((no_stack_protector))

namespace {
inline bool gp_valid(const void *p, uint8_t kind) { return p && gp_obj_valid(p, kind); }
inline bool gp_unreg(const void *p, uint8_t kind) { return p && gp_obj_unreg(p, kind); }
inline bool gp_has_meta(const GpGraphics *g) { return __builtin_expect(g->bmp != nullptr && g->bmp->meta != nullptr, 0); }

static inline REAL safe_flatness(REAL f) { return (f >= 0.01f) ? f : 0.01f; }
struct GpPathData_ { INT Count; GpPointF *Points; BYTE *Types; };

inline bool same(const GpPointF &a, const GpPointF &b) { return a.X == b.X && a.Y == b.Y; }
inline void push(GpPath *p, GpPointF pt, BYTE t) { p->pts.push_back(pt); p->types.push_back(t); }

/* points continuing the current figure (or starting one); rest: the type of the points after the first */
void add_open(GpPath *p, const GpPointF *pts, INT n, BYTE rest)
{
    if (n <= 0) return;
    if (p->newfig || p->pts.empty()) push(p, pts[0], PathPointTypeStart);
    else if (!same(p->pts.back(), pts[0])) push(p, pts[0], PathPointTypeLine);
    for (INT i = 1; i < n; i++) push(p, pts[i], rest);
    p->newfig = false;
}
void close_figure(GpPath *p)
{
    if (!p->pts.empty()) p->types.back() |= PathPointTypeCloseSubpath;
    p->newfig = true;
}
/* a closed figure of its own */
void add_closed(GpPath *p, const GpPointF *pts, INT n, BYTE rest)
{
    if (n <= 0) return;
    push(p, pts[0], PathPointTypeStart);
    for (INT i = 1; i < n; i++) push(p, pts[i], rest);
    close_figure(p);
}
inline bool gp_u32_mul(INT n, size_t elem) { return n >= 0 && (uint64_t)(UINT)n * elem <= UINT32_MAX; }
struct IntPtsBuf {
    GpPointF sbuf[32];
    GpPointF *heap = nullptr;
    GpPointF *ptr = nullptr;
    bool fill(const GpPoint *p, INT n)
    {
        if (n <= 0) return false;
        if (n <= 32) {
            ptr = sbuf;
        } else {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(GpPointF), &bytes)) return false;
            heap = (GpPointF *)malloc(bytes);
            if (!heap) return false;
            ptr = heap;
        }
        for (INT i = 0; i < n; i++) ptr[i] = { (REAL)p[i].X, (REAL)p[i].Y };
        return true;
    }
    ~IntPtsBuf() { if (heap) free(heap); }
    IntPtsBuf() = default;
    IntPtsBuf(const IntPtsBuf &) = delete;
    IntPtsBuf &operator=(const IntPtsBuf &) = delete;
};

void ellipse_beziers(REAL x, REAL y, REAL w, REAL h, std::vector<GpPointF> &out)
{
    const REAL k = 0.5522847498f;   /* 4/3 tan(pi/8): a quarter circle as one Bezier */
    REAL rx = w / 2, ry = h / 2, cx = x + rx, cy = y + ry;
    out = { { cx + rx, cy }, { cx + rx, cy + ry * k }, { cx + rx * k, cy + ry }, { cx, cy + ry },
            { cx - rx * k, cy + ry }, { cx - rx, cy + ry * k }, { cx - rx, cy },
            { cx - rx, cy - ry * k }, { cx - rx * k, cy - ry }, { cx, cy - ry },
            { cx + rx * k, cy - ry }, { cx + rx, cy - ry * k }, { cx + rx, cy } };
}

/* a cardinal spline through p[off .. off + nseg] (closed: through all n and back) as Bezier points */
void curve_beziers(const GpPointF *p, INT n, INT off, INT nseg, REAL tension, bool closed, std::vector<GpPointF> &out)
{
    REAL t = tension / 3;
    auto tangent = [&](INT j) -> GpPointF {
        GpPointF a, b;
        if (closed) { a = p[(j + n - 1) % n]; b = p[(j + 1) % n]; }
        else { a = p[j > 0 ? j - 1 : j]; b = p[j < n - 1 ? j + 1 : j]; }
        return { (b.X - a.X) * t, (b.Y - a.Y) * t };
    };
    out.clear();
    out.push_back(p[off]);
    for (INT i = off; i < off + nseg; i++) {
        GpPointF a = p[i % n], b = p[(i + 1) % n], ta = tangent(i % n), tb = tangent((i + 1) % n);
        out.push_back({ a.X + ta.X, a.Y + ta.Y });
        out.push_back({ b.X - tb.X, b.Y - tb.Y });
        out.push_back(b);
    }
}


/* flattens the cubic a b c d to within tol (Windows GDI+: max second difference <= tol; tol <= 0: chord only) */
void flatten_bezier(GpPointF a, GpPointF b, GpPointF c, GpPointF d, REAL tol, int depth, Poly &out)
{
    /* non-finite or huge points (beyond any device, where float steps exceed pixels) never meet the tolerance: they
     * would subdivide to the full depth, 65536 points per Bezier (review 239 M2) */
    const REAL huge = 1e9f;
    auto sane = [&](GpPointF p) { return fabsf(p.X) <= huge && fabsf(p.Y) <= huge; };   /* false for NaN too */
    if (tol <= 0 || depth >= 16 || !sane(a) || !sane(b) || !sane(c) || !sane(d)) { out.push_back(d); return; }
    double d2x1 = fabs((double)a.X - 2.0 * b.X + c.X), d2y1 = fabs((double)a.Y - 2.0 * b.Y + c.Y);
    double d2x2 = fabs((double)b.X - 2.0 * c.X + d.X), d2y2 = fabs((double)b.Y - 2.0 * c.Y + d.Y);
    if (std::max({ d2x1, d2y1, d2x2, d2y2 }) <= (double)tol) { out.push_back(d); return; }
    GpPointF ab = { (a.X + b.X) / 2, (a.Y + b.Y) / 2 }, bc = { (b.X + c.X) / 2, (b.Y + c.Y) / 2 }, cd = { (c.X + d.X) / 2, (c.Y + d.Y) / 2 };
    GpPointF abc = { (ab.X + bc.X) / 2, (ab.Y + bc.Y) / 2 }, bcd = { (bc.X + cd.X) / 2, (bc.Y + cd.Y) / 2 };
    GpPointF m = { (abc.X + bcd.X) / 2, (abc.Y + bcd.Y) / 2 };
    flatten_bezier(a, ab, abc, m, tol, depth + 1, out);
    flatten_bezier(m, bcd, cd, d, tol, depth + 1, out);
}
}

void gp::arc_beziers(REAL x, REAL y, REAL w, REAL h, REAL start, REAL sweep, std::vector<GpPointF> &out)
{
    /* Windows: a sweep beyond a full turn closes the ellipse. The start direction is reduced to one turn first: past
     * |start| ~ 1e18 degrees the parameter's double spacing exceeds a quarter turn and the pieces below never advance
     * (review 239 H1). fmodf is exact and keeps the direction. */
    if (sweep > 360) sweep = 360;
    else if (sweep < -360) sweep = -360;
    start = isfinite(start) ? fmodf(start, 360) : 0;
    double rx = w / 2.0, ry = h / 2.0, cx = x + rx, cy = y + ry;
    /* the ellipse parameter of the direction deg, on the same turn as deg */
    auto param = [&](double deg) {
        double th = deg * M_PI / 180, t = atan2(rx * sin(th), ry * cos(th));
        return t + 2 * M_PI * floor((th - t) / (2 * M_PI) + 0.5);
    };
    auto at = [&](double t) { return GpPointF{ (REAL)(cx + rx * cos(t)), (REAL)(cy + ry * sin(t)) }; };
    out.clear();
    /* Windows: the start and end directions become ellipse parameters, split into pieces of at most 90 degrees */
    double t0 = param(start), tend = param((double)start + sweep), dir = sweep >= 0 ? 1 : -1;
    if (fabs(sweep) >= 360) tend = t0 + dir * 2 * M_PI;
    out.push_back(at(t0));
    for (int piece = 0; piece < 4 && dir * (tend - t0) > 1e-7; piece++) {   /* |sweep| <= 360: 4 quarter pieces */
        double t1 = t0 + dir * M_PI / 2;
        if (dir * (t1 - tend) > 0) t1 = tend;
        double k = 4.0 / 3 * tan((t1 - t0) / 4);
        GpPointF p3 = at(t1);
        out.push_back({ (REAL)(cx + rx * cos(t0) - k * rx * sin(t0)), (REAL)(cy + ry * sin(t0) + k * ry * cos(t0)) });
        out.push_back({ (REAL)(cx + rx * cos(t1) + k * rx * sin(t1)), (REAL)(cy + ry * sin(t1) - k * ry * cos(t1)) });
        out.push_back(p3);
        t0 = t1;
    }
}

void gp::flatten(const GpPath &p, const GpMatrix &m, REAL tol, std::vector<Poly> &figs, std::vector<bool> *closed)
{
    tt_fp_mask fp_guard;
    size_t n = p.pts.size();
    for (size_t i = 0; i < n;) {
        Poly f;
        f.push_back(xf(m, p.pts[i].X, p.pts[i].Y));
        bool cl = p.types[i] & PathPointTypeCloseSubpath;
        i++;
        while (i < n && (p.types[i] & PathPointTypePathTypeMask) != PathPointTypeStart && !cl) {
            BYTE t = p.types[i] & PathPointTypePathTypeMask;
            if (t == PathPointTypeBezier && i + 2 < n) {
                GpPointF a = f.back(), b = xf(m, p.pts[i].X, p.pts[i].Y), c = xf(m, p.pts[i + 1].X, p.pts[i + 1].Y), d = xf(m, p.pts[i + 2].X, p.pts[i + 2].Y);
                flatten_bezier(a, b, c, d, tol, 0, f);
                cl = p.types[i + 2] & PathPointTypeCloseSubpath;
                i += 3;
            } else {
                f.push_back(xf(m, p.pts[i].X, p.pts[i].Y));
                cl = p.types[i] & PathPointTypeCloseSubpath;
                i++;
            }
        }
        figs.push_back(std::move(f));
        if (closed) closed->push_back(cl);
    }
}

/* the bounds of the points; through m, the bounds of the transformed bounding box (Windows) */
bool gp::path_bounds(const GpPath &p, const GpMatrix *m, GpRectF *r)
{
    tt_fp_mask fp_guard;
    if (p.pts.empty()) { *r = {}; return false; }
    REAL x0 = INFINITY, y0 = INFINITY, x1 = -INFINITY, y1 = -INFINITY;
    for (const GpPointF &q : p.pts) { x0 = std::min(x0, q.X); y0 = std::min(y0, q.Y); x1 = std::max(x1, q.X); y1 = std::max(y1, q.Y); }
    if (m) {
        GpPointF c[4] = { xf(*m, x0, y0), xf(*m, x1, y0), xf(*m, x0, y1), xf(*m, x1, y1) };
        x0 = x1 = c[0].X; y0 = y1 = c[0].Y;
        for (const GpPointF &q : c) { x0 = std::min(x0, q.X); y0 = std::min(y0, q.Y); x1 = std::max(x1, q.X); y1 = std::max(y1, q.Y); }
    }
    *r = { x0, y0, x1 - x0, y1 - y0 };
    return true;
}

/* ================================================================== creation and reading */
static WINAPI TT_NOSP GpStatus tt_GdipCreatePath(INT fill, GpPath **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!gp_zero_out(out)) return InvalidParameter;
    GpPath *p = new (std::nothrow) GpPath();
    if (!p) return OutOfMemory;
    p->fill = fill == FillModeWinding ? FillModeWinding : FillModeAlternate;
    return gp_publish_obj(out, p, GP_KIND_PATH);
}
/* a valid type sequence: Bezier runs in threes, no figure that is only a trailing Start (Windows drops such data) */
static bool types_valid(const BYTE *t, INT n)
{
    INT bez = 0;
    for (INT i = 1; i < n; i++) {
        BYTE k = t[i] & PathPointTypePathTypeMask;
        if (k == PathPointTypeBezier) { bez++; continue; }
        if (bez % 3) return false;
        bez = 0;
        if (k == PathPointTypeStart) { if (i == n - 1) return false; }
        else if (k != PathPointTypeLine) return false;
    }
    return bez % 3 == 0;
}
bool gp::path_types_valid(const BYTE *t, INT n) { return types_valid(t, n); }
static GpStatus create_path2_core(const GpPointF *pts, const BYTE *types, INT n, INT fill, GpPath **out, bool pts_is_guest)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!pts || !types || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    size_t pts_bytes = 0, total_bytes = 0;
    if (n <= 0 || !gp_u32_mul(n, sizeof(*pts)) ||
        !tt::checked_mul((size_t)n, sizeof(*pts), &pts_bytes) ||
        !tt::checked_add(pts_bytes, (size_t)n, &total_bytes)) {
        (void)gp_zero_out(out);
        return OutOfMemory;
    }   /* Windows */
    if ((pts_is_guest && !tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) || !tt_mem_readable(types, (size_t)n))
        return InvalidParameter;
    GpPath *p = new (std::nothrow) GpPath();
    if (!p) { (void)gp_zero_out(out); return OutOfMemory; }
    p->fill = fill == FillModeWinding ? FillModeWinding : FillModeAlternate;
    if ((size_t)n > p->pts.max_size() || (size_t)n > p->types.max_size() ||
        !tt::try_alloc_probe(total_bytes)) {
        delete p;
        (void)gp_zero_out(out);
        return OutOfMemory;
    }
    std::vector<BYTE> tcopy((size_t)n);
    if (!tt_peek_copy(tcopy.data(), types, (size_t)n)) {
        delete p;
        return InvalidParameter;
    }
    if (types_valid(tcopy.data(), n)) {
        if (!tt::try_alloc_probe(pts_bytes)) {
            delete p;
            (void)gp_zero_out(out);
            return OutOfMemory;
        }
        p->pts.resize((size_t)n);
        if (pts_is_guest) {
            if (!tt_peek_copy(p->pts.data(), pts, pts_bytes)) {
                delete p;
                return InvalidParameter;
            }
        } else {
            memcpy(p->pts.data(), pts, pts_bytes);
        }
        p->types.swap(tcopy);
        p->types[0] = (BYTE)((p->types[0] & ~PathPointTypePathTypeMask) | PathPointTypeStart);
        p->newfig = (p->types.back() & PathPointTypeCloseSubpath) != 0;
    }
    return gp_publish_obj(out, p, GP_KIND_PATH);
}
static WINAPI GpStatus tt_GdipCreatePath2(const GpPointF *pts, const BYTE *types, INT n, INT fill, GpPath **out)
{
    return create_path2_core(pts, types, n, fill, out, true);
}
static WINAPI GpStatus tt_GdipCreatePath2I(const GpPoint *pts, const BYTE *types, INT n, INT fill, GpPath **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!pts || !types || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    if (n <= 0 || !gp_u32_mul(n, sizeof(GpPointF))) { (void)gp_zero_out(out); return OutOfMemory; }
    if (!tt_probe_read_array(pts, (size_t)n, sizeof(*pts)) || !tt_mem_readable(types, (size_t)n)) return InvalidParameter;
    IntPtsBuf f;
    if (!f.fill(pts, n)) { (void)gp_zero_out(out); return OutOfMemory; }
    return create_path2_core(f.ptr, types, n, fill, out, false);
}
static WINAPI TT_NOSP GpStatus tt_GdipClonePath(GpPath *p, GpPath **out)
{
    if (!p || !out || !gp_valid(p, GP_KIND_PATH) || !gp_zero_out(out)) return InvalidParameter;
    GpPath *c = new (std::nothrow) GpPath(*p);
    if (!c) return OutOfMemory;
    return gp_publish_obj(out, c, GP_KIND_PATH);
}
static WINAPI TT_NOSP GpStatus tt_GdipDeletePath(GpPath *p) { if (!gp_unreg(p, GP_KIND_PATH)) return InvalidParameter; delete p; return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipResetPath(GpPath *p)
{
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    p->pts.clear(); p->types.clear(); p->newfig = true; p->fill = FillModeAlternate;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPointCount(GpPath *p, INT *n)
{
    if (!p || !n) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    return tt_poke(n, (INT)p->pts.size()) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathFillMode(GpPath *p, INT *f)
{
    if (!p || !f) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    return tt_poke(f, p->fill) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathFillMode(GpPath *p, INT f)
{
    if (!p || (f != FillModeAlternate && f != FillModeWinding)) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    p->fill = f;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathPoints(GpPath *p, GpPointF *pts, INT n)
{
    if (!p || !pts || n <= 0) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    size_t cnt = p->pts.size();
    if ((size_t)n < cnt) return InsufficientBuffer;
    if (cnt && (!tt_probe_write_array(pts, cnt, sizeof(*pts)) || !tt_poke_copy(pts, p->pts.data(), cnt * sizeof(*pts))))
        return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetPathPointsI(GpPath *p, GpPoint *pts, INT n)
{
    if (!p || !pts || n <= 0) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    size_t cnt = p->pts.size();
    if ((size_t)n < cnt) return InsufficientBuffer;
    if (cnt && !tt_probe_write_array(pts, cnt, sizeof(*pts))) return InvalidParameter;
    GpPoint batch[64];
    for (size_t off = 0; off < cnt; off += 64) {
        size_t k = std::min<size_t>(64, cnt - off);
        for (size_t i = 0; i < k; i++)
            batch[i] = { to_int(nearbyint(p->pts[off + i].X)), to_int(nearbyint(p->pts[off + i].Y)) };
        if (!tt_poke_copy(pts + off, batch, k * sizeof(*pts))) return InvalidParameter;
    }
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathTypes(GpPath *p, BYTE *t, INT n)
{
    if (!p || !t || n <= 0) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    size_t cnt = p->types.size();
    if ((size_t)n < cnt) return InsufficientBuffer;
    if (cnt && (!tt_probe_write_array(t, cnt, sizeof(*t)) || !tt_poke_copy(t, p->types.data(), cnt)))
        return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathData(GpPath *p, GpPathData_ *d)
{
    if (!p || !d) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !tt_mem_readable(d, sizeof(*d)) || !tt_mem_writable(d, sizeof(*d)))
        return InvalidParameter;
    GpPathData_ snap{};
    memcpy(&snap, d, sizeof(snap));
    if (!snap.Points || !snap.Types) return InvalidParameter;
    size_t cnt = p->pts.size();
    if (snap.Count < 0 || (size_t)snap.Count < cnt) return OutOfMemory;   /* Windows */
    if (cnt && (!tt_probe_write_array(snap.Points, cnt, sizeof(*snap.Points)) || !tt_probe_write_array(snap.Types, cnt, sizeof(*snap.Types))))
        return InvalidParameter;
    if (cnt && (!tt_poke_copy(snap.Points, p->pts.data(), cnt * sizeof(*snap.Points)) || !tt_poke_copy(snap.Types, p->types.data(), cnt)))
        return InvalidParameter;
    if (!tt_poke(&d->Count, (INT)cnt)) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathLastPoint(GpPath *p, GpPointF *pt)
{
    if (!p || !pt) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !tt_mem_writable(pt, sizeof(*pt))) return InvalidParameter;
    GpPointF v = p->pts.empty() ? GpPointF{ 0, 0 } : p->pts.back();
    if (!tt_poke_copy(pt, &v, sizeof(v))) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipStartPathFigure(GpPath *p) { if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter; p->newfig = true; return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipClosePathFigure(GpPath *p) { if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter; close_figure(p); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipClosePathFigures(GpPath *p)
{
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    for (size_t i = 1; i < p->types.size(); i++)
        if ((p->types[i] & PathPointTypePathTypeMask) == PathPointTypeStart) p->types[i - 1] |= PathPointTypeCloseSubpath;
    close_figure(p);
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathMarker(GpPath *p)
{
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    if (!p->types.empty()) p->types.back() |= PathPointTypePathMarker;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipClearPathMarkers(GpPath *p)
{
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    for (BYTE &t : p->types) t &= (BYTE)~PathPointTypePathMarker;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipReversePath(GpPath *p)
{
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    size_t n = p->pts.size();
    if (!n) return Ok;
    size_t pts_bytes = 0, total_bytes = 0;
    if (n > p->pts.max_size() || n > p->types.max_size() ||
        !tt::checked_mul(n, sizeof(GpPointF), &pts_bytes) ||
        !tt::checked_add(pts_bytes, n, &total_bytes) ||
        !tt::try_alloc_probe(total_bytes))
        return OutOfMemory;
    std::vector<GpPointF> pts(n);
    if (!tt::try_alloc_probe(n)) return OutOfMemory;
    std::vector<BYTE> types(n);
    /* figure by figure from the end: a segment's type moves to the point it now ends at */
    size_t o = 0, e = n;
    while (e > 0) {
        size_t s = e - 1;
        while (s > 0 && (p->types[s] & PathPointTypePathTypeMask) != PathPointTypeStart) s--;
        bool cl = p->types[e - 1] & PathPointTypeCloseSubpath;
        for (size_t k = 0; k < e - s; k++) {
            size_t j = e - 1 - k;   /* the original index of new point o + k */
            pts[o + k] = p->pts[j];
            types[o + k] = k == 0 ? (BYTE)PathPointTypeStart : (BYTE)(p->types[j + 1] & PathPointTypePathTypeMask);
        }
        if (cl) types[o + (e - s) - 1] |= PathPointTypeCloseSubpath;
        o += e - s;
        e = s;
    }
    p->pts.swap(pts);
    p->types.swap(types);
    return Ok;
}

/* ================================================================== adding */
static GpStatus add_path_beziers_core(GpPath *p, const GpPointF *pts, INT n, bool pts_is_guest = true)
{
    if (!pts || n < 4 || (n - 1) % 3 || (pts_is_guest && !tt_probe_read_array(pts, (size_t)n, sizeof(*pts)))) return InvalidParameter;
    add_open(p, pts, n, PathPointTypeBezier);
    return Ok;
}
static GpStatus add_path_arc_core(GpPath *p, REAL x, REAL y, REAL w, REAL h, REAL start, REAL sweep)
{
    if (!(w > 0) || !(h > 0) || !isfinite(start) || !isfinite(sweep)) return InvalidParameter;
    if (sweep == 0) return Ok;   /* Windows adds nothing */
    std::vector<GpPointF> b;
    arc_beziers(x, y, w, h, start, sweep, b);
    add_open(p, b.data(), (INT)b.size(), PathPointTypeBezier);
    if (fabsf(sweep) >= 360) close_figure(p);   /* a whole ellipse is a closed figure (Windows) */
    return Ok;
}
static inline void add_path_rect_core(GpPath *p, REAL x, REAL y, REAL w, REAL h)
{
    if (!(w > 0) || !(h > 0)) return;   /* Windows: nothing added */
    GpPointF r[4] = { { x, y }, { x + w, y }, { x + w, y + h }, { x, y + h } };
    add_closed(p, r, 4, PathPointTypeLine);
}
static GpStatus add_path_pie_core(GpPath *p, REAL x, REAL y, REAL w, REAL h, REAL start, REAL sweep)
{
    GpPointF c = { x + w / 2, y + h / 2 };
    push(p, c, PathPointTypeStart);
    p->newfig = false;
    GpStatus st = Ok;
    if (!(w > 0) || !(h > 0) || !isfinite(start) || !isfinite(sweep)) st = InvalidParameter;   /* Windows keeps the centre */
    else {
        std::vector<GpPointF> b;
        arc_beziers(x, y, w, h, start, sweep, b);
        push(p, b[0], PathPointTypeLine);
        for (size_t i = 1; i < b.size(); i++) push(p, b[i], PathPointTypeBezier);
    }
    close_figure(p);
    return st;
}
static GpStatus add_path_curve3_core(GpPath *p, const GpPointF *pts, INT n, INT off, INT nseg, REAL tension, bool pts_is_guest = true)
{
    if (!pts || n < 2 || off < 0 || nseg < 1 || nseg >= n - off) return InvalidParameter;   /* not off + nseg: INT overflow */
    if (pts_is_guest && !tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    std::vector<GpPointF> b;
    curve_beziers(pts, n, off, nseg, tension, false, b);
    add_open(p, b.data(), (INT)b.size(), PathPointTypeBezier);
    return Ok;
}
static GpStatus add_path_closed_curve2_core(GpPath *p, const GpPointF *pts, INT n, REAL tension, bool pts_is_guest = true)
{
    if (!pts || n < 3 || (pts_is_guest && !tt_probe_read_array(pts, (size_t)n, sizeof(*pts)))) return InvalidParameter;
    std::vector<GpPointF> b;
    curve_beziers(pts, n, 0, n, tension, true, b);
    add_closed(p, b.data(), (INT)b.size(), PathPointTypeBezier);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathLine2(GpPath *p, const GpPointF *pts, INT n)
{
    if (!p || !pts || n <= 0) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    add_open(p, pts, n, PathPointTypeLine);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathLine2I(GpPath *p, const GpPoint *pts, INT n)
{
    if (n > 0 && !gp_u32_mul(n, sizeof(GpPointF))) return OutOfMemory;
    if (!p || !pts || n <= 0) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    IntPtsBuf f;
    if (!f.fill(pts, n)) return OutOfMemory;
    add_open(p, f.ptr, n, PathPointTypeLine);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathLine(GpPath *p, REAL x1, REAL y1, REAL x2, REAL y2)
{
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    GpPointF pts[2] = { { x1, y1 }, { x2, y2 } };
    add_open(p, pts, 2, PathPointTypeLine);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathLineI(GpPath *p, INT x1, INT y1, INT x2, INT y2) { return tt_GdipAddPathLine(p, (REAL)x1, (REAL)y1, (REAL)x2, (REAL)y2); }
static WINAPI GpStatus tt_GdipAddPathBeziers(GpPath *p, const GpPointF *pts, INT n)
{
    if (!p || !pts || n < 4 || (n - 1) % 3) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    return add_path_beziers_core(p, pts, n);
}
static WINAPI GpStatus tt_GdipAddPathBeziersI(GpPath *p, const GpPoint *pts, INT n)
{
    if (n > 0 && !gp_u32_mul(n, sizeof(GpPointF))) return OutOfMemory;
    if (!p || !pts || n < 4 || (n - 1) % 3) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    IntPtsBuf f;
    if (!f.fill(pts, n)) return OutOfMemory;
    add_open(p, f.ptr, n, PathPointTypeBezier);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathBezier(GpPath *p, REAL x1, REAL y1, REAL x2, REAL y2, REAL x3, REAL y3, REAL x4, REAL y4)
{
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    GpPointF pts[4] = { { x1, y1 }, { x2, y2 }, { x3, y3 }, { x4, y4 } };
    add_open(p, pts, 4, PathPointTypeBezier);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathBezierI(GpPath *p, INT x1, INT y1, INT x2, INT y2, INT x3, INT y3, INT x4, INT y4)
{
    return tt_GdipAddPathBezier(p, (REAL)x1, (REAL)y1, (REAL)x2, (REAL)y2, (REAL)x3, (REAL)y3, (REAL)x4, (REAL)y4);
}
static WINAPI GpStatus tt_GdipAddPathArc(GpPath *p, REAL x, REAL y, REAL w, REAL h, REAL start, REAL sweep)
{
    if (!p || !(w > 0) || !(h > 0) || !isfinite(start) || !isfinite(sweep)) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    return add_path_arc_core(p, x, y, w, h, start, sweep);
}
static WINAPI GpStatus tt_GdipAddPathArcI(GpPath *p, INT x, INT y, INT w, INT h, REAL start, REAL sweep) { return tt_GdipAddPathArc(p, (REAL)x, (REAL)y, (REAL)w, (REAL)h, start, sweep); }
static WINAPI GpStatus tt_GdipAddPathEllipse(GpPath *p, REAL x, REAL y, REAL w, REAL h)
{
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    std::vector<GpPointF> b;
    ellipse_beziers(x, y, w, h, b);
    add_closed(p, b.data(), (INT)b.size(), PathPointTypeBezier);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathEllipseI(GpPath *p, INT x, INT y, INT w, INT h) { return tt_GdipAddPathEllipse(p, (REAL)x, (REAL)y, (REAL)w, (REAL)h); }
static WINAPI GpStatus tt_GdipAddPathRectangle(GpPath *p, REAL x, REAL y, REAL w, REAL h)
{
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    add_path_rect_core(p, x, y, w, h);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathRectangleI(GpPath *p, INT x, INT y, INT w, INT h) { return tt_GdipAddPathRectangle(p, (REAL)x, (REAL)y, (REAL)w, (REAL)h); }
static WINAPI GpStatus tt_GdipAddPathRectangles(GpPath *p, const GpRectF *r, INT n)
{
    if (!p || !r || n <= 0) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !tt_probe_read_array(r, (size_t)n, sizeof(*r))) return InvalidParameter;
    for (INT i = 0; i < n; i++) add_path_rect_core(p, r[i].X, r[i].Y, r[i].Width, r[i].Height);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathRectanglesI(GpPath *p, const GpRect *r, INT n)
{
    if (n > 0 && !gp_u32_mul(n, sizeof(GpRectF))) return OutOfMemory;
    if (!p || !r || n <= 0) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !tt_probe_read_array(r, (size_t)n, sizeof(*r))) return InvalidParameter;
    for (INT i = 0; i < n; i++) add_path_rect_core(p, (REAL)r[i].X, (REAL)r[i].Y, (REAL)r[i].Width, (REAL)r[i].Height);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathPolygon(GpPath *p, const GpPointF *pts, INT n)
{
    if (!p || !pts || n < 3) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    if (pts[n - 1].X == pts[0].X && pts[n - 1].Y == pts[0].Y) n--;   /* Win11: a closing point equal to the first is dropped */
    add_closed(p, pts, n, PathPointTypeLine);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathPolygonI(GpPath *p, const GpPoint *pts, INT n)
{
    if (n > 0 && !gp_u32_mul(n, sizeof(GpPointF))) return OutOfMemory;
    if (!p || !pts || n < 3) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    IntPtsBuf f;
    if (!f.fill(pts, n)) return OutOfMemory;
    if (f.ptr[n - 1].X == f.ptr[0].X && f.ptr[n - 1].Y == f.ptr[0].Y) n--;
    add_closed(p, f.ptr, n, PathPointTypeLine);
    return Ok;
}
static WINAPI GpStatus tt_GdipAddPathPie(GpPath *p, REAL x, REAL y, REAL w, REAL h, REAL start, REAL sweep)
{
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    return add_path_pie_core(p, x, y, w, h, start, sweep);
}
static WINAPI GpStatus tt_GdipAddPathPieI(GpPath *p, INT x, INT y, INT w, INT h, REAL start, REAL sweep) { return tt_GdipAddPathPie(p, (REAL)x, (REAL)y, (REAL)w, (REAL)h, start, sweep); }
static WINAPI GpStatus tt_GdipAddPathCurve3(GpPath *p, const GpPointF *pts, INT n, INT off, INT nseg, REAL tension)
{
    if (!p || !pts || n < 2 || off < 0) return InvalidParameter;
    if (nseg < 1 || nseg >= n - off || !gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    return add_path_curve3_core(p, pts, n, off, nseg, tension);
}
static WINAPI GpStatus tt_GdipAddPathCurve2(GpPath *p, const GpPointF *pts, INT n, REAL tension)
{
    if (!p || !pts || n < 2) return InvalidParameter;
    return tt_GdipAddPathCurve3(p, pts, n, 0, n - 1, tension);
}
static WINAPI GpStatus tt_GdipAddPathCurve(GpPath *p, const GpPointF *pts, INT n) { return tt_GdipAddPathCurve2(p, pts, n, 0.5f); }
static WINAPI GpStatus tt_GdipAddPathCurve3I(GpPath *p, const GpPoint *pts, INT n, INT off, INT nseg, REAL tension)
{
    if (n > 0 && !gp_u32_mul(n, sizeof(GpPointF))) return OutOfMemory;
    if (!p || !pts || n < 2) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    IntPtsBuf f;
    if (!f.fill(pts, n)) return OutOfMemory;
    return add_path_curve3_core(p, f.ptr, n, off, nseg, tension, false);
}
static WINAPI GpStatus tt_GdipAddPathCurve2I(GpPath *p, const GpPoint *pts, INT n, REAL tension) { return tt_GdipAddPathCurve3I(p, pts, n, 0, n - 1, tension); }
static WINAPI GpStatus tt_GdipAddPathCurveI(GpPath *p, const GpPoint *pts, INT n) { return tt_GdipAddPathCurve2I(p, pts, n, 0.5f); }
static WINAPI GpStatus tt_GdipAddPathClosedCurve2(GpPath *p, const GpPointF *pts, INT n, REAL tension)
{
    if (!p || !pts || n < 3) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    return add_path_closed_curve2_core(p, pts, n, tension);
}
static WINAPI GpStatus tt_GdipAddPathClosedCurve(GpPath *p, const GpPointF *pts, INT n) { return tt_GdipAddPathClosedCurve2(p, pts, n, 0.5f); }
static WINAPI GpStatus tt_GdipAddPathClosedCurve2I(GpPath *p, const GpPoint *pts, INT n, REAL tension)
{
    if (n > 0 && !gp_u32_mul(n, sizeof(GpPointF))) return OutOfMemory;
    if (!p || !pts || n < 3) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    IntPtsBuf f;
    if (!f.fill(pts, n)) return OutOfMemory;
    return add_path_closed_curve2_core(p, f.ptr, n, tension, false);
}
static WINAPI GpStatus tt_GdipAddPathClosedCurveI(GpPath *p, const GpPoint *pts, INT n) { return tt_GdipAddPathClosedCurve2I(p, pts, n, 0.5f); }
static WINAPI GpStatus tt_GdipAddPathPath(GpPath *p, GpPath *add, BOOL connect)
{
    if (!p || !add) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !gp_valid(add, GP_KIND_PATH)) return InvalidParameter;
    if (add->pts.empty()) return Ok;
    std::vector<GpPointF> pts = add->pts;   /* add may be p */
    std::vector<BYTE> types = add->types;
    bool nf = add->newfig;
    size_t first = p->pts.size();
    p->pts.insert(p->pts.end(), pts.begin(), pts.end());
    p->types.insert(p->types.end(), types.begin(), types.end());
    if (connect && !p->newfig && first > 0) p->types[first] = (BYTE)((p->types[first] & ~PathPointTypePathTypeMask) | PathPointTypeLine);
    p->newfig = nf;
    return Ok;
}

/* ================================================================== transforming */
static WINAPI TT_NOSP GpStatus tt_GdipTransformPath(GpPath *p, GpMatrix *m)
{
    if (!m) return Ok;
    if (!p) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    tt_fp_mask fp_guard;
    for (GpPointF &q : p->pts) q = xf(*m, q.X, q.Y);
    return Ok;
}
static GpPath figs_to_path(const std::vector<Poly> &figs, const std::vector<bool> &closed, INT fill)
{
    GpPath r;
    r.fill = fill;
    for (size_t f = 0; f < figs.size(); f++) {
        if (figs[f].empty()) continue;
        for (size_t i = 0; i < figs[f].size(); i++) push(&r, figs[f][i], i ? PathPointTypeLine : PathPointTypeStart);
        if (closed[f]) r.types.back() |= PathPointTypeCloseSubpath;
    }
    r.newfig = true;
    return r;
}
static WINAPI TT_NOSP GpStatus tt_GdipFlattenPath(GpPath *p, GpMatrix *m, REAL flatness)
{
    if (!p) return InvalidParameter;
    if (p->pts.empty()) return Ok;
    tt_fp_mask fp_guard;
    std::vector<Poly> figs;
    std::vector<bool> closed;
    flatten(*p, m ? *m : GpMatrix(), flatness > 0 ? safe_flatness(flatness) : 0.0f, figs, &closed);
    bool nf = p->newfig;
    *p = figs_to_path(figs, closed, p->fill);
    p->newfig = nf;
    return Ok;
}

namespace {
/* one side of a polyline offset by hw (negative: the right side), miter joins up to the limit, else bevels */
void offset_side(const Poly &d, bool closed, REAL hw, Poly &out)
{
    size_t n = d.size();
    auto dir = [&](size_t i, size_t j) {
        REAL dx = d[j].X - d[i].X, dy = d[j].Y - d[i].Y, l = hypotf(dx, dy);
        return l > 0 ? GpPointF{ dx / l, dy / l } : GpPointF{ 1, 0 };
    };
    for (size_t i = 0; i < n; i++) {
        bool has_in = closed || i > 0, has_out = closed || i + 1 < n;
        GpPointF din = has_in ? dir((i + n - 1) % n, i) : GpPointF{}, dout = has_out ? dir(i, (i + 1) % n) : GpPointF{};
        GpPointF nin = { din.Y * hw, -din.X * hw }, nout = { dout.Y * hw, -dout.X * hw };
        if (!has_in) { out.push_back({ d[i].X + nout.X, d[i].Y + nout.Y }); continue; }
        if (!has_out) { out.push_back({ d[i].X + nin.X, d[i].Y + nin.Y }); continue; }
        REAL c = din.X * dout.X + din.Y * dout.Y;
        REAL cr = din.X * dout.Y - din.Y * dout.X;
        if (c > 0.9999f) { out.push_back({ d[i].X + nout.X, d[i].Y + nout.Y }); continue; }
        /* outer corner within miter limit: miter; inner (concave) corner or past limit: bevel pair */
        if (cr * hw > 0 && 1 + c > 2.0f / 100) {
            REAL k = 1 / (1 + c);
            out.push_back({ d[i].X + (nin.X + nout.X) * k, d[i].Y + (nin.Y + nout.Y) * k });
        } else {
            out.push_back({ d[i].X + nin.X, d[i].Y + nin.Y });
            out.push_back({ d[i].X + nout.X, d[i].Y + nout.Y });
        }
    }
}
REAL cap_inset_dist(INT cap, const GpCustomLineCap *custom, REAL w)
{
    if (cap == LineCapArrowAnchor) return w > 2.0f ? w : 2.0f;
    if (cap == LineCapCustom && custom && custom->base_inset > 0) return custom->base_inset * w;
    return 0;
}
void shorten_poly_end(Poly &d, bool at_start, REAL dist)
{
    if (!(dist > 0) || d.size() < 2) return;
    if (at_start) std::reverse(d.begin(), d.end());
    REAL rem = dist;
    while (d.size() >= 2 && rem > 0) {
        GpPointF a = d[d.size() - 2], b = d.back();
        REAL dx = b.X - a.X, dy = b.Y - a.Y, l = hypotf(dx, dy);
        if (l > rem) { d.back() = { b.X - dx * (rem / l), b.Y - dy * (rem / l) }; rem = 0; }
        else { d.pop_back(); rem -= l; }
    }
    if (at_start) std::reverse(d.begin(), d.end());
}
void add_anchor_cap(GpPath &dst, GpPointF P, GpPointF u, INT cap, const GpCustomLineCap *custom, REAL cw)
{
    GpPointF v = { -u.Y, u.X };
    auto map = [&](REAL lu, REAL lv) -> GpPointF { return { P.X + lu * u.X + lv * v.X, P.Y + lu * u.Y + lv * v.Y }; };
    if (cap == LineCapSquareAnchor) {
        REAL s = cw * 0.70710678f;
        GpPointF q[4] = { map(-s, s), map(-s, -s), map(s, -s), map(s, s) };
        add_closed(&dst, q, 4, PathPointTypeLine);
    } else if (cap == LineCapRoundAnchor) {
        const REAL k = 0.5522847498f * cw;
        REAL r = cw;
        GpPointF q[13] = {
            map(0, -r), map(k, -r), map(r, -k), map(r, 0),
            map(r, k), map(k, r), map(0, r),
            map(-k, r), map(-r, k), map(-r, 0),
            map(-r, -k), map(-k, -r), map(0, -r)
        };
        add_closed(&dst, q, 13, PathPointTypeBezier);
    } else if (cap == LineCapDiamondAnchor) {
        REAL r = cw;
        GpPointF q[4] = { map(r, 0), map(0, r), map(-r, 0), map(0, -r) };
        add_closed(&dst, q, 4, PathPointTypeLine);
    } else if (cap == LineCapArrowAnchor) {
        REAL h = cw * 1.73205081f, r = cw;
        GpPointF q[3] = { P, map(-h, r), map(-h, -r) };
        add_closed(&dst, q, 3, PathPointTypeLine);
    } else if (cap == LineCapCustom && custom) {
        REAL sc = cw * custom->width_scale;
        if (custom->type == CustomLineCapTypeAdjustableArrow) {
            REAL ah = custom->arrow_h * sc, aw = custom->arrow_w * sc * 0.5f, am = (custom->arrow_h - custom->arrow_mid) * sc;
            if (custom->arrow_mid != 0) {
                GpPointF q[4] = { map(-ah, -aw), P, map(-ah, aw), map(-am, 0) };
                add_closed(&dst, q, 4, PathPointTypeLine);
            } else {
                GpPointF q[3] = { map(-ah, -aw), P, map(-ah, aw) };
                add_closed(&dst, q, 3, PathPointTypeLine);
            }
        } else if (custom->fill && !custom->fill->pts.empty()) {
            /* custom cap path: +y is along outward u, +x is along v */
            for (size_t i = 0; i < custom->fill->pts.size(); i++) {
                GpPointF cp = custom->fill->pts[i];
                push(&dst, map(cp.Y * sc, cp.X * sc), custom->fill->types[i]);
            }
            dst.newfig = true;
        }
    }
}
void add_inline_open(GpPath &dst, const Poly &d, REAL hw, INT scap, INT ecap)
{
    Poly left, right;
    offset_side(d, false, hw, left);
    offset_side(d, false, -hw, right);
    auto udir = [](GpPointF a, GpPointF b) {
        REAL dx = b.X - a.X, dy = b.Y - a.Y, l = hypotf(dx, dy);
        return l > 0 ? GpPointF{ dx / l, dy / l } : GpPointF{ 1, 0 };
    };
    GpPointF t0 = udir(d[0], d[1]), t1 = udir(d[d.size() - 2], d.back());
    if (scap == LineCapSquare) {
        left.front().X -= t0.X * hw; left.front().Y -= t0.Y * hw;
        right.front().X -= t0.X * hw; right.front().Y -= t0.Y * hw;
    }
    if (ecap == LineCapSquare) {
        left.back().X += t1.X * hw; left.back().Y += t1.Y * hw;
        right.back().X += t1.X * hw; right.back().Y += t1.Y * hw;
    }
    for (size_t i = 0; i < left.size(); i++) push(&dst, left[i], i ? PathPointTypeLine : PathPointTypeStart);
    if (ecap == LineCapTriangle) {
        push(&dst, { d.back().X + t1.X * hw, d.back().Y + t1.Y * hw }, PathPointTypeLine);
        push(&dst, right.back(), PathPointTypeLine);
    } else if (ecap == LineCapRound) {
        const REAL k = 0.5522847498f * hw;
        GpPointF p = d.back(), n = { t1.Y, -t1.X };
        GpPointF tip = { p.X + t1.X * hw, p.Y + t1.Y * hw };
        push(&dst, { left.back().X + t1.X * k, left.back().Y + t1.Y * k }, PathPointTypeBezier);
        push(&dst, { tip.X + n.X * k, tip.Y + n.Y * k }, PathPointTypeBezier);
        push(&dst, tip, PathPointTypeBezier);
        push(&dst, { tip.X - n.X * k, tip.Y - n.Y * k }, PathPointTypeBezier);
        push(&dst, { right.back().X + t1.X * k, right.back().Y + t1.Y * k }, PathPointTypeBezier);
        push(&dst, right.back(), PathPointTypeBezier);
    } else {
        push(&dst, right.back(), PathPointTypeLine);
    }
    for (size_t i = right.size() - 1; i > 0; i--) push(&dst, right[i - 1], PathPointTypeLine);
    if (scap == LineCapTriangle) {
        push(&dst, { d[0].X - t0.X * hw, d[0].Y - t0.Y * hw }, PathPointTypeLine);
        push(&dst, left.front(), PathPointTypeLine);
    } else if (scap == LineCapRound) {
        const REAL k = 0.5522847498f * hw;
        GpPointF p = d[0], n = { t0.Y, -t0.X };
        GpPointF tip = { p.X - t0.X * hw, p.Y - t0.Y * hw };
        push(&dst, { right.front().X - t0.X * k, right.front().Y - t0.Y * k }, PathPointTypeBezier);
        push(&dst, { tip.X - n.X * k, tip.Y - n.Y * k }, PathPointTypeBezier);
        push(&dst, tip, PathPointTypeBezier);
        push(&dst, { tip.X + n.X * k, tip.Y + n.Y * k }, PathPointTypeBezier);
        push(&dst, { left.front().X - t0.X * k, left.front().Y - t0.Y * k }, PathPointTypeBezier);
        push(&dst, left.front(), PathPointTypeBezier);
    }
    dst.types.back() |= PathPointTypeCloseSubpath;
    dst.newfig = true;
}
REAL widen_width(const GpPen *pen)
{
    REAL w = pen->unit == UnitWorld || pen->unit == UnitPixel ? pen->width : pen->width * unit_px(pen->unit, 96);
    return w > 0 ? w : 1;
}
/* the dashes of the pen applied to the polylines (solid: unchanged) */
void dash_figs(const GpPen *pen, REAL w, std::vector<Poly> &figs, std::vector<bool> &closed)
{
    if (pen->dash_style == DashStyleSolid) return;
    std::vector<REAL> pat;
    const REAL dash[] = { 3, 1 }, dot[] = { 1, 1 }, dd[] = { 3, 1, 1, 1 }, ddd[] = { 3, 1, 1, 1, 1, 1 };
    switch (pen->dash_style) {
    case DashStyleDash: pat.assign(dash, dash + 2); break;
    case DashStyleDot: pat.assign(dot, dot + 2); break;
    case DashStyleDashDot: pat.assign(dd, dd + 4); break;
    case DashStyleDashDotDot: pat.assign(ddd, ddd + 6); break;
    default: pat = pen->custom_dash; break;
    }
    if (pat.empty()) return;
    if (pat.size() & 1) { size_t k = pat.size(); for (size_t i = 0; i < k; i++) pat.push_back(pat[i]); }
    REAL dw = w > 1.0f ? w : 1.0f;
    REAL total = 0;
    for (REAL &v : pat) { v *= dw; total += v; }
    if (!(total > 1e-3f)) return;
    std::vector<Poly> out;
    std::vector<bool> oc;
    /* a points budget for the whole call (memory and work for microscopic patterns on huge paths, review 239 M1):
     * once spent, the rest stays solid */
    size_t budget = 1 << 18;
    for (size_t f = 0; f < figs.size(); f++) {
        const Poly &d = figs[f];
        size_t n = d.size(), segs = closed[f] ? n : n - 1;
        if (n < 2) continue;
        if (!budget) { out.push_back(d); oc.push_back(closed[f]); continue; }
        double pos = fmod((double)pen->dash_offset * dw, (double)total);
        if (pos < 0) pos += total;
        size_t k = 0;
        while (pos >= pat[k]) { pos -= pat[k]; k = (k + 1) % pat.size(); }
        double left = pat[k] - pos;
        Poly cur;
        for (size_t i = 0; i < segs; i++) {
            GpPointF a = d[i], b = d[(i + 1) % n];
            double dx = (double)b.X - a.X, dy = (double)b.Y - a.Y, l = sqrt(dx * dx + dy * dy);
            if (!(l > 0) || !isfinite(l)) continue;
            auto at = [&](double t) { return GpPointF{ (REAL)(a.X + dx * t / l), (REAL)(a.Y + dy * t / l) }; };
            double t = 0;
            while (t < l) {
                if (!budget) {   /* the rest of the figure solid */
                    if (cur.empty()) cur.push_back(at(t));
                    for (size_t j = i + 1; j <= segs; j++) cur.push_back(d[j % n]);
                    i = segs;
                    break;
                }
                double step = std::min(left, l - t);
                GpPointF p0 = at(t), p1 = at(t + step);
                if (!(k & 1)) { if (cur.empty()) { cur.push_back(p0); budget--; } cur.push_back(p1); budget -= budget > 0; }
                t += step; left -= step;
                if (left <= 1e-6) {
                    if (!cur.empty()) { out.push_back(std::move(cur)); oc.push_back(false); cur.clear(); }
                    k = (k + 1) % pat.size(); left = pat[k];
                }
            }
        }
        if (!cur.empty()) { out.push_back(std::move(cur)); oc.push_back(false); }
    }
    figs.swap(out);
    closed.swap(oc);
}
}

static GpStatus widen_path_core(GpPath *p, GpPen *pen, GpMatrix *m, REAL flatness, bool m_is_guest)
{
    if (!p || !pen || (m && m_is_guest && !tt_mem_readable(m, sizeof(*m)))) return InvalidParameter;
    if (p->pts.empty()) return OutOfMemory;   /* Windows */
    GpMatrix inv;
    if (m && !invert(*m, inv)) return OutOfMemory;   /* Win11: a singular matrix fails and leaves the path */
    tt_fp_mask fp_guard;
    /* UnitPixel pens widen in device space (after m); UnitWorld pens widen in world space (before m) */
    bool world_pen = pen->unit != UnitPixel;
    GpMatrix pre_m;
    if (!world_pen && m) pre_m = *m;
    std::vector<Poly> figs;
    std::vector<bool> closed;
    flatten(*p, pre_m, safe_flatness(flatness), figs, &closed);
    bool zero_px_pen = (pen->unit == UnitPixel && pen->width <= 0.0f);
    REAL w = zero_px_pen ? 0.0f : widen_width(pen);
    REAL cw = w > 2.0f ? w : 2.0f;
    struct EndCapRec { GpPointF p, u; INT cap; const GpCustomLineCap *custom; };
    std::vector<EndCapRec> anchors;
    auto udir = [](GpPointF a, GpPointF b) {
        REAL dx = b.X - a.X, dy = b.Y - a.Y, l = hypotf(dx, dy);
        return l > 0 ? GpPointF{ dx / l, dy / l } : GpPointF{ 1, 0 };
    };
    REAL s_inset = cap_inset_dist(pen->start_cap, pen->custom_start.get(), w);
    REAL e_inset = cap_inset_dist(pen->end_cap, pen->custom_end.get(), w);
    for (size_t f = 0; f < figs.size(); f++) {
        Poly d;
        for (const GpPointF &q : figs[f]) if (d.empty() || !same(d.back(), q)) d.push_back(q);
        if (closed[f] && d.size() > 1 && same(d.front(), d.back())) d.pop_back();
        figs[f] = std::move(d);
        if (figs[f].size() < 2 || closed[f]) continue;
        GpPointF t0 = udir(figs[f][0], figs[f][1]), t1 = udir(figs[f][figs[f].size() - 2], figs[f].back());
        if ((pen->start_cap & 0x10) || pen->start_cap == LineCapCustom)
            anchors.push_back({ figs[f].front(), { -t0.X, -t0.Y }, pen->start_cap, pen->custom_start.get() });
        if ((pen->end_cap & 0x10) || pen->end_cap == LineCapCustom)
            anchors.push_back({ figs[f].back(), t1, pen->end_cap, pen->custom_end.get() });
        if (!zero_px_pen) {
            if (s_inset > 0) shorten_poly_end(figs[f], true, s_inset);
            if (e_inset > 0) shorten_poly_end(figs[f], false, e_inset);
        }
    }
    GpPath res;
    res.fill = p->fill;
    if (!zero_px_pen) {
        dash_figs(pen, w, figs, closed);
        REAL hw = w / 2;
        for (size_t f = 0; f < figs.size(); f++) {
            Poly d;
            for (const GpPointF &q : figs[f]) if (d.empty() || !same(d.back(), q)) d.push_back(q);
            if (closed[f] && d.size() > 1 && same(d.front(), d.back())) d.pop_back();
            if (d.size() < 2) continue;
            if (closed[f]) {
                Poly left, right;
                offset_side(d, true, hw, left);
                offset_side(d, true, -hw, right);
                add_closed(&res, left.data(), (INT)left.size(), PathPointTypeLine);
                std::reverse(right.begin(), right.end());
                add_closed(&res, right.data(), (INT)right.size(), PathPointTypeLine);
            } else {
                add_inline_open(res, d, hw, pen->start_cap, pen->end_cap);
            }
        }
    }
    for (const EndCapRec &a : anchors) add_anchor_cap(res, a.p, a.u, a.cap, a.custom, cw);
    if (world_pen && m) for (GpPointF &q : res.pts) q = xf(*m, q.X, q.Y);
    res.newfig = true;
    *p = std::move(res);
    return Ok;
}
static WINAPI GpStatus tt_GdipWidenPath(GpPath *p, GpPen *pen, GpMatrix *m, REAL flatness)
{
    return widen_path_core(p, pen, m, flatness, true);
}

static GpStatus get_path_world_bounds_core(GpPath *p, GpRectF *rc, const GpMatrix *m, const GpPen *pen)
{
    if (!p) return InvalidParameter;
    tt_fp_mask fp_guard;
    *rc = {};
    if (p->pts.size() < 2) return Ok;   /* Windows: a single point has empty bounds, also with a pen */
    if (!path_bounds(*p, m, rc)) return Ok;
    if (pen) {
        /* Windows' conservative margin, not the outline's bounds: UnitWorld pens scale by the matrix's
         * maximum singular value (spectral norm) while UnitPixel pens do not scale; a miter may reach
         * miter_limit half-widths once there is a join, and anchor end caps (LineCap*Anchor) add
         * 2.0 * scaled_width + 4.0 (Wine gdiplus:graphicspath test_worldbounds, Win11 10.0.26100). */
        REAL w = widen_width(pen);
        if (m && pen->unit != UnitPixel) {
            REAL s2 = m->m[0] * m->m[0] + m->m[1] * m->m[1] + m->m[2] * m->m[2] + m->m[3] * m->m[3];
            REAL det = m->m[0] * m->m[3] - m->m[1] * m->m[2];
            REAL disc = s2 * s2 - 4.0f * det * det;
            w *= sqrtf(0.5f * (s2 + (disc > 0.0f ? sqrtf(disc) : 0.0f)));
        }
        REAL hw = w;
        if (p->pts.size() > 2) hw = std::max(hw, w * pen->miter_limit / 2);
        if (pen->end_cap & 0x10 /* LineCapNoAnchor and the other anchors */)
            hw = std::max(hw, 2.0f * w + 4.0f);
        rc->X -= hw; rc->Y -= hw; rc->Width += 2 * hw; rc->Height += 2 * hw;
    }
    return Ok;
}
static WINAPI GpStatus tt_GdipGetPathWorldBounds(GpPath *p, GpRectF *r, const GpMatrix *m, const GpPen *pen)
{
    if (!p || !r || !tt_mem_writable(r, sizeof(*r))) return InvalidParameter;
    GpRectF rc{};
    GpStatus st = get_path_world_bounds_core(p, &rc, m, pen);
    if (st != Ok) return st;
    if (!tt_poke_copy(r, &rc, sizeof(rc))) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetPathWorldBoundsI(GpPath *p, GpRect *r, const GpMatrix *m, const GpPen *pen)
{
    if (!p || !r || !tt_mem_writable(r, sizeof(*r))) return InvalidParameter;
    GpRectF f{};
    GpStatus st = get_path_world_bounds_core(p, &f, m, pen);
    if (st == Ok) {
        GpRect ri = { to_int(floor(f.X)), to_int(floor(f.Y)), to_int(ceil(f.Width)), to_int(ceil(f.Height)) };
        if (!tt_poke_copy(r, &ri, sizeof(ri))) return InvalidParameter;
    }
    return st;
}

/* the pixel (x, y) rounds to, tested against the path filled by the region rule (Windows ignores the Graphics) */
static bool path_hit(const GpPath &p, REAL x, REAL y)
{
    if (!isfinite(x) || !isfinite(y) || p.pts.empty()) return false;
    double px = floor((double)x + 0.5), py = floor((double)y + 0.5);
    if (fabs(px) > RGN_INF_MAX || fabs(py) > RGN_INF_MAX) return false;
    INT win[4] = { (INT)px, (INT)py, (INT)px + 1, (INT)py + 1 };
    std::vector<Poly> figs;
    flatten(p, GpMatrix(), FlatnessDefault, figs, nullptr);
    Bands b;
    polys_to_bands(figs, p.fill == FillModeWinding, win, b);
    return !b.empty();
}
static WINAPI GpStatus tt_GdipIsVisiblePathPoint(GpPath *p, REAL x, REAL y, GpGraphics *g, BOOL *res)
{
    (void)g;
    if (!p || !res) return InvalidParameter;
    return tt_poke(res, (BOOL)path_hit(*p, x, y)) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipIsVisiblePathPointI(GpPath *p, INT x, INT y, GpGraphics *g, BOOL *res) { return tt_GdipIsVisiblePathPoint(p, (REAL)x, (REAL)y, g, res); }

static WINAPI GpStatus tt_GdipIsOutlineVisiblePathPoint(GpPath *p, REAL x, REAL y, GpPen *pen, GpGraphics *g, BOOL *res)
{
    if (!p || !pen) return InvalidParameter;
    if (!res || !gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    GP_LOCK(g);
    if (!tt_poke(res, (BOOL)FALSE)) return InvalidParameter;
    if (p->pts.empty()) return Ok;
    GpPath sw(*p);
    GpMatrix dm = g ? device_matrix(g) : GpMatrix();
    GpPointF pt = g ? xf(dm, x, y) : GpPointF{ x, y };
    GpStatus st = widen_path_core(&sw, pen, g ? &dm : nullptr, FlatnessDefault, false);
    if (st != Ok) return st;
    sw.fill = FillModeWinding;
    return tt_poke(res, (BOOL)path_hit(sw, pt.X, pt.Y)) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipIsOutlineVisiblePathPointI(GpPath *p, INT x, INT y, GpPen *pen, GpGraphics *g, BOOL *res)
{
    return tt_GdipIsOutlineVisiblePathPoint(p, (REAL)x, (REAL)y, pen, g, res);
}

/* ================================================================== drawing */
static GpStatus check(GpGraphics *g, const void *obj) { return g && obj ? Ok : InvalidParameter; }
static GpStatus draw_path(GpGraphics *g, const GpPen *pen, const GpPath &p)
{
    if (p.pts.empty()) return Ok;
    GpMatrix dm = device_matrix(g);
    std::vector<Poly> figs;
    std::vector<bool> closed;
    flatten(p, dm, FlatnessDefault, figs, &closed);
    return stroke_device(g, pen, figs, closed, pen_width(g, pen, dm));
}
static GpStatus fill_path(GpGraphics *g, const GpBrush *b, const GpPath &p)
{
    if (p.pts.empty()) return Ok;
    std::vector<Poly> figs;
    flatten(p, device_matrix(g), FlatnessDefault, figs, nullptr);
    return fill_polys(g, figs, p.fill == FillModeWinding, b);
}
static WINAPI GpStatus tt_GdipDrawPath(GpGraphics *g, GpPen *pen, GpPath *p)
{
    GpStatus st = check(g, pen);
    if (st != Ok) return st;
    GP_LOCK(g);
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    if (gp_has_meta(g) && meta_is_recording(g)) { meta_rec_draw_path(g, pen, p); return Ok; }
    return draw_path(g, pen, *p);
}
static WINAPI GpStatus tt_GdipFillPath(GpGraphics *g, GpBrush *b, GpPath *p)
{
    GpStatus st = check(g, b);
    if (st != Ok) return st;
    GP_LOCK(g);
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    if (gp_has_meta(g) && meta_is_recording(g)) { meta_rec_fill_path(g, b, p); return Ok; }
    return fill_path(g, b, *p);
}
static WINAPI GpStatus tt_GdipDrawArc(GpGraphics *g, GpPen *pen, REAL x, REAL y, REAL w, REAL h, REAL start, REAL sweep)
{
    GpStatus st = check(g, pen);
    if (st != Ok) return st;
    GP_LOCK(g);
    GpPath sp;
    if ((st = add_path_arc_core(&sp, x, y, w, h, start, sweep)) != Ok) return st;   /* Windows: a degenerate ellipse fails */
    return draw_path(g, pen, sp);
}
static WINAPI GpStatus tt_GdipDrawArcI(GpGraphics *g, GpPen *pen, INT x, INT y, INT w, INT h, REAL start, REAL sweep) { return tt_GdipDrawArc(g, pen, (REAL)x, (REAL)y, (REAL)w, (REAL)h, start, sweep); }
static WINAPI GpStatus tt_GdipDrawPie(GpGraphics *g, GpPen *pen, REAL x, REAL y, REAL w, REAL h, REAL start, REAL sweep)
{
    GpStatus st = check(g, pen);
    if (st != Ok) return st;
    GP_LOCK(g);
    GpPath sp;
    if (add_path_pie_core(&sp, x, y, w, h, start, sweep) != Ok) return Ok;
    return draw_path(g, pen, sp);
}
static WINAPI GpStatus tt_GdipDrawPieI(GpGraphics *g, GpPen *pen, INT x, INT y, INT w, INT h, REAL start, REAL sweep) { return tt_GdipDrawPie(g, pen, (REAL)x, (REAL)y, (REAL)w, (REAL)h, start, sweep); }
static WINAPI GpStatus tt_GdipFillPie(GpGraphics *g, GpBrush *b, REAL x, REAL y, REAL w, REAL h, REAL start, REAL sweep)
{
    GpStatus st = check(g, b);
    if (st != Ok) return st;
    GP_LOCK(g);
    GpPath sp;
    if (add_path_pie_core(&sp, x, y, w, h, start, sweep) != Ok) return Ok;
    return fill_path(g, b, sp);
}
static WINAPI GpStatus tt_GdipFillPieI(GpGraphics *g, GpBrush *b, INT x, INT y, INT w, INT h, REAL start, REAL sweep) { return tt_GdipFillPie(g, b, (REAL)x, (REAL)y, (REAL)w, (REAL)h, start, sweep); }
static GpStatus draw_beziers_core(GpGraphics *g, GpPen *pen, const GpPointF *pts, INT n, bool pts_is_guest)
{
    GpStatus st = check(g, pen);
    if (st != Ok) return st;
    GP_LOCK(g);
    GpPath sp;
    if ((st = add_path_beziers_core(&sp, pts, n, pts_is_guest)) != Ok) return st;
    return draw_path(g, pen, sp);
}
static WINAPI GpStatus tt_GdipDrawBeziers(GpGraphics *g, GpPen *pen, const GpPointF *pts, INT n)
{
    return draw_beziers_core(g, pen, pts, n, true);
}
static WINAPI GpStatus tt_GdipDrawBeziersI(GpGraphics *g, GpPen *pen, const GpPoint *pts, INT n)
{
    if (!pts || !n) return InvalidParameter;
    if (n < 0 || !gp_u32_mul(n, sizeof(GpPointF))) return OutOfMemory;   /* Windows: converting -n points fails to allocate */
    if (!tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    IntPtsBuf f;
    if (!f.fill(pts, n)) return OutOfMemory;
    return draw_beziers_core(g, pen, f.ptr, n, false);
}
static WINAPI GpStatus tt_GdipDrawBezier(GpGraphics *g, GpPen *pen, REAL x1, REAL y1, REAL x2, REAL y2, REAL x3, REAL y3, REAL x4, REAL y4)
{
    GpPointF pts[4] = { { x1, y1 }, { x2, y2 }, { x3, y3 }, { x4, y4 } };
    return draw_beziers_core(g, pen, pts, 4, false);
}
static WINAPI GpStatus tt_GdipDrawBezierI(GpGraphics *g, GpPen *pen, INT x1, INT y1, INT x2, INT y2, INT x3, INT y3, INT x4, INT y4)
{
    GpPointF pts[4] = { { (REAL)x1, (REAL)y1 }, { (REAL)x2, (REAL)y2 }, { (REAL)x3, (REAL)y3 }, { (REAL)x4, (REAL)y4 } };
    return draw_beziers_core(g, pen, pts, 4, false);
}
static GpStatus draw_curve3_core(GpGraphics *g, GpPen *pen, const GpPointF *pts, INT n, INT off, INT nseg, REAL tension, bool pts_is_guest)
{
    GpStatus st = check(g, pen);
    if (st != Ok) return st;
    GP_LOCK(g);
    GpPath sp;
    if ((st = add_path_curve3_core(&sp, pts, n, off, nseg, tension, pts_is_guest)) != Ok) return st;
    return draw_path(g, pen, sp);
}
static GpStatus draw_curve2_core(GpGraphics *g, GpPen *pen, const GpPointF *pts, INT n, REAL tension, bool pts_is_guest)
{
    if (!pts || n < 2) return g && pen ? InvalidParameter : check(g, pen);
    return draw_curve3_core(g, pen, pts, n, 0, n - 1, tension, pts_is_guest);
}
static WINAPI GpStatus tt_GdipDrawCurve3(GpGraphics *g, GpPen *pen, const GpPointF *pts, INT n, INT off, INT nseg, REAL tension)
{
    return draw_curve3_core(g, pen, pts, n, off, nseg, tension, true);
}
static WINAPI GpStatus tt_GdipDrawCurve2(GpGraphics *g, GpPen *pen, const GpPointF *pts, INT n, REAL tension)
{
    return draw_curve2_core(g, pen, pts, n, tension, true);
}
static WINAPI GpStatus tt_GdipDrawCurve(GpGraphics *g, GpPen *pen, const GpPointF *pts, INT n) { return tt_GdipDrawCurve2(g, pen, pts, n, 0.5f); }
static WINAPI GpStatus tt_GdipDrawCurve3I(GpGraphics *g, GpPen *pen, const GpPoint *pts, INT n, INT off, INT nseg, REAL tension)
{
    if (!pts || !n) return InvalidParameter;
    if (n < 0 || !gp_u32_mul(n, sizeof(GpPointF))) return OutOfMemory;   /* Windows: converting -n points fails to allocate */
    if (!tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    IntPtsBuf f;
    if (!f.fill(pts, n)) return OutOfMemory;
    return draw_curve3_core(g, pen, f.ptr, n, off, nseg, tension, false);
}
static WINAPI GpStatus tt_GdipDrawCurve2I(GpGraphics *g, GpPen *pen, const GpPoint *pts, INT n, REAL tension)
{
    if (!pts || !n) return InvalidParameter;
    if (n < 0 || !gp_u32_mul(n, sizeof(GpPointF))) return OutOfMemory;   /* Windows: converting -n points fails to allocate */
    if (!tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    IntPtsBuf f;
    if (!f.fill(pts, n)) return OutOfMemory;
    return draw_curve2_core(g, pen, f.ptr, n, tension, false);
}
static WINAPI GpStatus tt_GdipDrawCurveI(GpGraphics *g, GpPen *pen, const GpPoint *pts, INT n) { return tt_GdipDrawCurve2I(g, pen, pts, n, 0.5f); }
static GpStatus draw_closed_curve2_core(GpGraphics *g, GpPen *pen, const GpPointF *pts, INT n, REAL tension, bool pts_is_guest)
{
    GpStatus st = check(g, pen);
    if (st != Ok) return st;
    GP_LOCK(g);
    GpPath sp;
    if ((st = add_path_closed_curve2_core(&sp, pts, n, tension, pts_is_guest)) != Ok) return st;
    return draw_path(g, pen, sp);
}
static WINAPI GpStatus tt_GdipDrawClosedCurve2(GpGraphics *g, GpPen *pen, const GpPointF *pts, INT n, REAL tension)
{
    return draw_closed_curve2_core(g, pen, pts, n, tension, true);
}
static WINAPI GpStatus tt_GdipDrawClosedCurve(GpGraphics *g, GpPen *pen, const GpPointF *pts, INT n) { return tt_GdipDrawClosedCurve2(g, pen, pts, n, 0.5f); }
static WINAPI GpStatus tt_GdipDrawClosedCurve2I(GpGraphics *g, GpPen *pen, const GpPoint *pts, INT n, REAL tension)
{
    if (!pts || !n) return InvalidParameter;
    if (n < 0 || !gp_u32_mul(n, sizeof(GpPointF))) return OutOfMemory;   /* Windows: converting -n points fails to allocate */
    if (!tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    IntPtsBuf f;
    if (!f.fill(pts, n)) return OutOfMemory;
    return draw_closed_curve2_core(g, pen, f.ptr, n, tension, false);
}
static WINAPI GpStatus tt_GdipDrawClosedCurveI(GpGraphics *g, GpPen *pen, const GpPoint *pts, INT n) { return tt_GdipDrawClosedCurve2I(g, pen, pts, n, 0.5f); }
static GpStatus fill_closed_curve2_core(GpGraphics *g, GpBrush *b, const GpPointF *pts, INT n, REAL tension, INT fill, bool pts_is_guest)
{
    GpStatus st = check(g, b);
    if (st != Ok) return st;
    GP_LOCK(g);
    if (fill != FillModeAlternate && fill != FillModeWinding) return InvalidParameter;
    if (!pts || n <= 0 || (pts_is_guest && !tt_probe_read_array(pts, (size_t)n, sizeof(*pts)))) return InvalidParameter;
    if (n == 1) return Ok;   /* Windows: nothing to fill; two points fill the lens of their closed curve */
    GpPath p;
    p.fill = fill;
    std::vector<GpPointF> bz;
    curve_beziers(pts, n, 0, n, tension, true, bz);
    add_closed(&p, bz.data(), (INT)bz.size(), PathPointTypeBezier);
    return fill_path(g, b, p);
}
static WINAPI GpStatus tt_GdipFillClosedCurve2(GpGraphics *g, GpBrush *b, const GpPointF *pts, INT n, REAL tension, INT fill)
{
    return fill_closed_curve2_core(g, b, pts, n, tension, fill, true);
}
static WINAPI GpStatus tt_GdipFillClosedCurve(GpGraphics *g, GpBrush *b, const GpPointF *pts, INT n) { return tt_GdipFillClosedCurve2(g, b, pts, n, 0.5f, FillModeAlternate); }
static WINAPI GpStatus tt_GdipFillClosedCurve2I(GpGraphics *g, GpBrush *b, const GpPoint *pts, INT n, REAL tension, INT fill)
{
    if (!pts || !n) return InvalidParameter;
    if (n < 0 || !gp_u32_mul(n, sizeof(GpPointF))) return OutOfMemory;   /* Windows: converting -n points fails to allocate */
    if (!tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    IntPtsBuf f;
    if (!f.fill(pts, n)) return OutOfMemory;
    return fill_closed_curve2_core(g, b, f.ptr, n, tension, fill, false);
}
static WINAPI GpStatus tt_GdipFillClosedCurveI(GpGraphics *g, GpBrush *b, const GpPoint *pts, INT n) { return tt_GdipFillClosedCurve2I(g, b, pts, n, 0.5f, FillModeAlternate); }

/* ================================================================== path iterators
 * A copy of the path's points and types at creation. Three independent positions: subpaths (figures, from one Start
 * point to before the next), marker sections (up to and including a point with PathPointTypePathMarker, or the last
 * point) and, inside the subpath NextSubpath returned last, runs of one point type (sharing their end points). */
struct GpPathIterator {
    std::vector<GpPointF> pts;
    std::vector<BYTE> types;
    INT sub_pos = 0, mark_pos = 0;
    INT cur_start = -1, cur_end = -1, type_pos = 0;   /* current subpath bounds (-1: none) and next type run's start */
    INT count() const { return (INT)pts.size(); }
};
static WINAPI TT_NOSP GpStatus tt_GdipCreatePathIter(GpPathIterator **out, GpPath *p)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if ((p && !gp_valid(p, GP_KIND_PATH)) || !gp_zero_out(out)) return InvalidParameter;
    GpPathIterator *it = new (std::nothrow) GpPathIterator();
    if (!it) return OutOfMemory;
    if (p) {
        if (!tt::try_vec_grow(it->pts, p->pts.size()) || !tt::try_vec_grow(it->types, p->types.size())) {
            delete it;
            return OutOfMemory;
        }
        it->pts = p->pts;
        it->types = p->types;
    }   /* no path: an empty iterator */
    return gp_publish_obj(out, it, GP_KIND_PATHITER);
}
static WINAPI TT_NOSP GpStatus tt_GdipDeletePathIter(GpPathIterator *it) { if (!gp_unreg(it, GP_KIND_PATHITER)) return InvalidParameter; delete it; return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipPathIterGetCount(GpPathIterator *it, INT *n)
{
    if (!it || !n) return InvalidParameter;
    if (!gp_valid(it, GP_KIND_PATHITER)) return InvalidParameter;
    return tt_poke(n, it->count()) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipPathIterGetSubpathCount(GpPathIterator *it, INT *n)
{
    if (!it || !n) return InvalidParameter;
    if (!gp_valid(it, GP_KIND_PATHITER)) return InvalidParameter;
    INT c = 0;
    for (BYTE t : it->types) c += (t & PathPointTypePathTypeMask) == PathPointTypeStart;
    return tt_poke(n, c) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipPathIterIsValid(GpPathIterator *it, BOOL *v)
{
    if (!it || !v) return InvalidParameter;
    if (!gp_valid(it, GP_KIND_PATHITER)) return InvalidParameter;
    return tt_poke(v, (BOOL)TRUE) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipPathIterHasCurve(GpPathIterator *it, BOOL *v)
{
    if (!it || !v) return InvalidParameter;
    if (!gp_valid(it, GP_KIND_PATHITER)) return InvalidParameter;
    BOOL has = FALSE;
    for (BYTE t : it->types) if ((t & PathPointTypePathTypeMask) == PathPointTypeBezier) { has = TRUE; break; }
    return tt_poke(v, has) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipPathIterRewind(GpPathIterator *it)
{
    if (!gp_valid(it, GP_KIND_PATHITER)) return InvalidParameter;
    it->sub_pos = it->mark_pos = it->type_pos = 0;
    it->cur_start = it->cur_end = -1;
    return Ok;
}
static WINAPI TT_NOSP GpStatus path_iter_next_subpath_core(GpPathIterator *it, INT *res, INT *start, INT *end, BOOL *closed)
{
    INT n = it->count();
    if (!n) { return tt_poke(res, (INT)0) ? Ok : InvalidParameter; }   /* Windows: only the count for an empty iterator */
    if (it->sub_pos >= n) {
        if (!tt_poke(res, (INT)0) || !tt_poke(start, (INT)0) || !tt_poke(end, (INT)0) || !tt_poke(closed, (BOOL)TRUE))
            return InvalidParameter;
        it->cur_start = it->cur_end = -1;
        return Ok;
    }
    INT s = it->sub_pos, i = s + 1;
    while (i < n && (it->types[i] & PathPointTypePathTypeMask) != PathPointTypeStart) i++;
    BOOL cl = (it->types[i - 1] & PathPointTypeCloseSubpath) != 0;
    if (!tt_poke(start, s) || !tt_poke(end, i - 1) || !tt_poke(res, i - s) || !tt_poke(closed, cl))
        return InvalidParameter;
    it->sub_pos = i;
    it->cur_start = s; it->cur_end = i - 1; it->type_pos = s;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipPathIterNextSubpath(GpPathIterator *it, INT *res, INT *start, INT *end, BOOL *closed)
{
    if (!it || !res || !start || !end || !closed) return InvalidParameter;
    if (!gp_valid(it, GP_KIND_PATHITER)) return InvalidParameter;
    if (!tt_mem_writable(res, sizeof(*res)) || !tt_mem_writable(start, sizeof(*start)) ||
        !tt_mem_writable(end, sizeof(*end)) || !tt_mem_writable(closed, sizeof(*closed))) return InvalidParameter;
    return path_iter_next_subpath_core(it, res, start, end, closed);
}
static void copy_range(const GpPathIterator *it, INT s, INT e, GpPath *p)
{
    p->pts.assign(it->pts.begin() + s, it->pts.begin() + e + 1);
    p->types.assign(it->types.begin() + s, it->types.begin() + e + 1);
    p->types[0] = (BYTE)((p->types[0] & ~PathPointTypePathTypeMask) | PathPointTypeStart);   /* a section starts a figure */
    p->newfig = (p->types.back() & PathPointTypeCloseSubpath) != 0;
}
static WINAPI GpStatus tt_GdipPathIterNextSubpathPath(GpPathIterator *it, INT *res, GpPath *p, BOOL *closed)
{
    if (!it || !res || !closed) return InvalidParameter;
    if (!gp_valid(it, GP_KIND_PATHITER) || (p && !gp_valid(p, GP_KIND_PATH))) return InvalidParameter;
    if (!tt_mem_writable(res, sizeof(*res)) || !tt_mem_writable(closed, sizeof(*closed))) return InvalidParameter;
    INT rv = 0, s = 0, e = 0;
    BOOL cl = FALSE;
    bool empty = it->count() == 0;
    GpStatus st = path_iter_next_subpath_core(it, &rv, &s, &e, &cl);
    if (st != Ok) return st;
    if (!tt_poke(res, rv) || (!empty && !tt_poke(closed, cl))) return InvalidParameter;
    if (rv > 0 && p) copy_range(it, s, e, p);   /* the path is optional */
    return Ok;
}
/* the next run of one point type in the current subpath: from the point before the run to its last point */
static WINAPI TT_NOSP GpStatus tt_GdipPathIterNextPathType(GpPathIterator *it, INT *res, BYTE *type, INT *start, INT *end)
{
    if (!it || !res || !type || !start || !end) return InvalidParameter;
    if (!gp_valid(it, GP_KIND_PATHITER)) return InvalidParameter;
    if (!tt_mem_writable(res, sizeof(*res)) || !tt_mem_writable(type, sizeof(*type)) ||
        !tt_mem_writable(start, sizeof(*start)) || !tt_mem_writable(end, sizeof(*end))) return InvalidParameter;
    INT s = it->type_pos;
    if (it->cur_end < 0 || s > it->cur_end) { return tt_poke(res, (INT)0) ? Ok : InvalidParameter; }
    if (s == it->cur_end) {
        if (s == it->cur_start) {
            if (!tt_poke(start, s) || !tt_poke(end, s) || !tt_poke(res, (INT)1)) return InvalidParameter;
            it->type_pos = s + 1;
            return Ok;
        }
        return tt_poke(res, (INT)0) ? Ok : InvalidParameter;
    }
    BYTE t = it->types[s + 1] & PathPointTypePathTypeMask;
    INT e = s + 1;
    while (e < it->cur_end && (it->types[e + 1] & PathPointTypePathTypeMask) == t) e++;
    if (!tt_poke_copy(type, &t, sizeof(t)) || !tt_poke(start, s) || !tt_poke(end, e) || !tt_poke(res, e - s + 1))
        return InvalidParameter;
    it->type_pos = e;
    return Ok;
}
/* the next marker section: up to a point with the marker flag (from the second point on) or the last point */
static bool next_marker(GpPathIterator *it, INT *s, INT *e)
{
    INT n = it->count();
    for (INT i = std::max(it->mark_pos, 1); i < n; i++)
        if ((it->types[i] & PathPointTypePathMarker) || i == n - 1) { *s = it->mark_pos; *e = i; it->mark_pos = i + 1; return true; }
    return false;
}
static WINAPI TT_NOSP GpStatus tt_GdipPathIterNextMarker(GpPathIterator *it, INT *res, INT *start, INT *end)
{
    if (!it || !res || !start || !end) return InvalidParameter;
    if (!gp_valid(it, GP_KIND_PATHITER)) return InvalidParameter;
    if (!tt_mem_writable(res, sizeof(*res)) || !tt_mem_writable(start, sizeof(*start)) || !tt_mem_writable(end, sizeof(*end)))
        return InvalidParameter;
    INT s, e;
    if (!next_marker(it, &s, &e)) { return tt_poke(res, (INT)0) ? Ok : InvalidParameter; }
    if (!tt_poke(start, s) || !tt_poke(end, e) || !tt_poke(res, e - s + 1)) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipPathIterNextMarkerPath(GpPathIterator *it, INT *res, GpPath *p)
{
    if (!it || !res) return InvalidParameter;
    if (!gp_valid(it, GP_KIND_PATHITER) || !tt_mem_writable(res, sizeof(*res)) || (p && !gp_valid(p, GP_KIND_PATH)))
        return InvalidParameter;
    INT s, e;
    if (!next_marker(it, &s, &e)) { return tt_poke(res, (INT)0) ? Ok : InvalidParameter; }
    if (p) copy_range(it, s, e, p);
    return tt_poke(res, e - s + 1) ? Ok : InvalidParameter;
}
/* points and types start..end (inclusive); a range outside the data copies nothing (Windows: Ok, count 0) */
static WINAPI TT_NOSP GpStatus path_iter_copy_data_core(GpPathIterator *it, INT *res, GpPointF *pts, BYTE *types, INT start, INT end)
{
    if (start < 0 || end < start || end >= it->count()) { return tt_poke(res, (INT)0) ? Ok : InvalidParameter; }
    size_t c = (size_t)(end - start) + 1;
    if (!tt_probe_write_array(pts, c, sizeof(*pts)) || !tt_probe_write_array(types, c, sizeof(*types)))
        return InvalidParameter;
    if (!tt_poke_copy(pts, it->pts.data() + start, c * sizeof(*pts)) ||
        !tt_poke_copy(types, it->types.data() + start, c) ||
        !tt_poke(res, (INT)c))
        return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipPathIterCopyData(GpPathIterator *it, INT *res, GpPointF *pts, BYTE *types, INT start, INT end)
{
    if (!it || !res || !pts || !types) return InvalidParameter;
    if (!gp_valid(it, GP_KIND_PATHITER) || !tt_mem_writable(res, sizeof(*res)))
        return InvalidParameter;
    return path_iter_copy_data_core(it, res, pts, types, start, end);
}
/* the first count points (fewer when the path has fewer) */
static WINAPI TT_NOSP GpStatus tt_GdipPathIterEnumerate(GpPathIterator *it, INT *res, GpPointF *pts, BYTE *types, INT count)
{
    if (!it || !res || !pts || !types) return InvalidParameter;
    if (!gp_valid(it, GP_KIND_PATHITER) || !tt_mem_writable(res, sizeof(*res)))
        return InvalidParameter;
    if (count <= 0 || !it->count()) { return tt_poke(res, (INT)0) ? Ok : InvalidParameter; }
    return path_iter_copy_data_core(it, res, pts, types, 0, std::min(count, it->count()) - 1);
}

/* the path mapped from the rectangle (x, y, w, h) onto the quadrilateral pts (3 points: a parallelogram) and flattened.
 * WarpModePerspective (0): a projective map; WarpModeBilinear (1): bilinear interpolation. */
static WINAPI GpStatus tt_GdipWarpPath(GpPath *p, GpMatrix *m, const GpPointF *pts, INT n, REAL x, REAL y, REAL w, REAL h, INT mode, REAL flatness)
{
    if (!p || !pts || (n != 3 && n != 4) || (mode != 0 && mode != 1)) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PATH) || (m && !gp_valid(m, GP_KIND_MATRIX))) return InvalidParameter;
    if (!tt_mem_readable(pts, (size_t)n * sizeof(*pts))) return InvalidParameter;
    if (p->pts.empty()) return Ok;
    tt_fp_mask fp_guard;
    if (w == 0 || h == 0) return InvalidParameter;
    GpPointF q[4] = { pts[0], pts[1], pts[2], n == 4 ? pts[3] : GpPointF{ pts[1].X + pts[2].X - pts[0].X, pts[1].Y + pts[2].Y - pts[0].Y } };
    /* unit square -> quad (Heckbert): (0,0) q0, (1,0) q1, (0,1) q2, (1,1) q3 */
    double hm[9];
    {
        double sx = q[0].X - q[1].X + q[3].X - q[2].X, sy = q[0].Y - q[1].Y + q[3].Y - q[2].Y;
        double dx1 = q[1].X - q[3].X, dx2 = q[2].X - q[3].X, dy1 = q[1].Y - q[3].Y, dy2 = q[2].Y - q[3].Y;
        double det = dx1 * dy2 - dx2 * dy1, g = 0, hh = 0;
        if (fabs(sx) > 1e-9 || fabs(sy) > 1e-9) {
            if (fabs(det) < 1e-12) return InvalidParameter;
            g = (sx * dy2 - dx2 * sy) / det; hh = (dx1 * sy - sx * dy1) / det;
        }
        hm[0] = q[1].X - q[0].X + g * q[1].X; hm[1] = q[2].X - q[0].X + hh * q[2].X; hm[2] = q[0].X;
        hm[3] = q[1].Y - q[0].Y + g * q[1].Y; hm[4] = q[2].Y - q[0].Y + hh * q[2].Y; hm[5] = q[0].Y;
        hm[6] = g; hm[7] = hh; hm[8] = 1;
    }
    std::vector<Poly> figs;
    std::vector<bool> closed;
    flatten(*p, GpMatrix(), safe_flatness(flatness), figs, &closed);
    for (Poly &f : figs)
        for (GpPointF &pt : f) {
            double u = (pt.X - x) / w, v = (pt.Y - y) / h;
            if (mode == 1) {
                pt.X = (REAL)((1 - u) * (1 - v) * q[0].X + u * (1 - v) * q[1].X + (1 - u) * v * q[2].X + u * v * q[3].X);
                pt.Y = (REAL)((1 - u) * (1 - v) * q[0].Y + u * (1 - v) * q[1].Y + (1 - u) * v * q[2].Y + u * v * q[3].Y);
            } else {
                double d = hm[6] * u + hm[7] * v + hm[8];
                if (fabs(d) < 1e-12) d = 1e-12;
                pt.X = (REAL)((hm[0] * u + hm[1] * v + hm[2]) / d);
                pt.Y = (REAL)((hm[3] * u + hm[4] * v + hm[5]) / d);
            }
            if (m) pt = xf(*m, pt.X, pt.Y);
        }
    bool nf = p->newfig;
    *p = figs_to_path(figs, closed, p->fill);
    p->newfig = nf;
    return Ok;
}
/* transformed and flattened, filled by winding: the same area as the path filled with FillModeWinding. Overlaps
 * inside the area are not merged into one outline. */
static WINAPI GpStatus tt_GdipWindingModeOutline(GpPath *p, GpMatrix *m, REAL flatness)
{
    if (!p) return InvalidParameter;
    GpStatus st = tt_GdipFlattenPath(p, m, flatness);
    if (st == Ok) p->fill = FillModeWinding;
    return st;
}

TT_EXPORTS("gdiplus", gdiplus_path,
    TT_X(GdipWarpPath), TT_X(GdipWindingModeOutline),
    TT_X(GdipCreatePathIter), TT_X(GdipDeletePathIter), TT_X(GdipPathIterGetCount), TT_X(GdipPathIterGetSubpathCount), TT_X(GdipPathIterIsValid),
    TT_X(GdipPathIterHasCurve), TT_X(GdipPathIterRewind), TT_X(GdipPathIterNextSubpath), TT_X(GdipPathIterNextSubpathPath),
    TT_X(GdipPathIterNextPathType), TT_X(GdipPathIterNextMarker), TT_X(GdipPathIterNextMarkerPath), TT_X(GdipPathIterCopyData),
    TT_X(GdipPathIterEnumerate),
    TT_X(GdipCreatePath), TT_X(GdipCreatePath2), TT_X(GdipCreatePath2I), TT_X(GdipClonePath), TT_X(GdipDeletePath), TT_X(GdipResetPath),
    TT_X(GdipGetPointCount), TT_X(GdipGetPathFillMode), TT_X(GdipSetPathFillMode), TT_X(GdipGetPathPoints), TT_X(GdipGetPathPointsI),
    TT_X(GdipGetPathTypes), TT_X(GdipGetPathData), TT_X(GdipGetPathLastPoint), TT_X(GdipStartPathFigure), TT_X(GdipClosePathFigure),
    TT_X(GdipClosePathFigures), TT_X(GdipSetPathMarker), TT_X(GdipClearPathMarkers), TT_X(GdipReversePath),
    TT_X(GdipAddPathLine), TT_X(GdipAddPathLineI), TT_X(GdipAddPathLine2), TT_X(GdipAddPathLine2I),
    TT_X(GdipAddPathBezier), TT_X(GdipAddPathBezierI), TT_X(GdipAddPathBeziers), TT_X(GdipAddPathBeziersI),
    TT_X(GdipAddPathArc), TT_X(GdipAddPathArcI), TT_X(GdipAddPathEllipse), TT_X(GdipAddPathEllipseI),
    TT_X(GdipAddPathRectangle), TT_X(GdipAddPathRectangleI), TT_X(GdipAddPathRectangles), TT_X(GdipAddPathRectanglesI),
    TT_X(GdipAddPathPolygon), TT_X(GdipAddPathPolygonI), TT_X(GdipAddPathPie), TT_X(GdipAddPathPieI),
    TT_X(GdipAddPathCurve), TT_X(GdipAddPathCurveI), TT_X(GdipAddPathCurve2), TT_X(GdipAddPathCurve2I), TT_X(GdipAddPathCurve3), TT_X(GdipAddPathCurve3I),
    TT_X(GdipAddPathClosedCurve), TT_X(GdipAddPathClosedCurveI), TT_X(GdipAddPathClosedCurve2), TT_X(GdipAddPathClosedCurve2I),
    TT_X(GdipAddPathPath), TT_X(GdipTransformPath), TT_X(GdipFlattenPath), TT_X(GdipWidenPath),
    TT_X(GdipGetPathWorldBounds), TT_X(GdipGetPathWorldBoundsI), TT_X(GdipIsVisiblePathPoint), TT_X(GdipIsVisiblePathPointI),
    TT_X(GdipIsOutlineVisiblePathPoint), TT_X(GdipIsOutlineVisiblePathPointI),
    TT_X(GdipDrawPath), TT_X(GdipFillPath), TT_X(GdipDrawArc), TT_X(GdipDrawArcI), TT_X(GdipDrawPie), TT_X(GdipDrawPieI),
    TT_X(GdipFillPie), TT_X(GdipFillPieI), TT_X(GdipDrawBezier), TT_X(GdipDrawBezierI), TT_X(GdipDrawBeziers), TT_X(GdipDrawBeziersI),
    TT_X(GdipDrawCurve), TT_X(GdipDrawCurveI), TT_X(GdipDrawCurve2), TT_X(GdipDrawCurve2I), TT_X(GdipDrawCurve3), TT_X(GdipDrawCurve3I),
    TT_X(GdipDrawClosedCurve), TT_X(GdipDrawClosedCurveI), TT_X(GdipDrawClosedCurve2), TT_X(GdipDrawClosedCurve2I),
    TT_X(GdipFillClosedCurve), TT_X(GdipFillClosedCurveI), TT_X(GdipFillClosedCurve2), TT_X(GdipFillClosedCurve2I))
