/*
 * GDI+ regions and the Graphics clip.
 *
 * A region is a tree (src/gdiplus_draw.h RNode): empty, infinite, a rectangle, a path, or two trees combined with a
 * CombineMode. Transforms act on the tree, so a rotated rectangle stays exact. Everything that needs pixels (scans,
 * hit tests, HRGNs, fills, the clip) rasterises the tree into bands: rows with sorted [x0, x1) spans. A pixel belongs
 * to a shape when its top-left corner lies inside after the coordinates are snapped to 1/16 px (Windows: the rect
 * 1.1,2.1 3.85x4.85 covers pixels 2..4 x 3..6, a rect from 1.01 starts at pixel 1). Combining works on the spans of
 * each band, never on per-pixel masks. The infinite region is Windows' (-2^22, -2^22, 2^23, 2^23).
 *
 * The clip is a tree in device space (GpState::clip, NULL when infinite), rasterised once per target and cached in
 * the GpGraphics.
 */
#include "gdiplus_draw.h"
#include "util/crc32.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"

using namespace gp;

namespace {
struct RECT_ { LONG left, top, right, bottom; };
struct RgnHdr { DWORD dwSize, iType, nCount, nRgnSize; RECT_ rcBound; };
struct RgnApi {
    DWORD (WINAPI *GetRegionData)(HANDLE, DWORD, void *);
    HANDLE (WINAPI *ExtCreateRegion)(const void *, DWORD, const void *);
};
RgnApi rgn_api_v;
pthread_once_t rgn_api_once = PTHREAD_ONCE_INIT;
void init_rgn_api()
{
    rgn_api_v.GetRegionData = (DWORD (WINAPI *)(HANDLE, DWORD, void *))gp_api("gdi32", "GetRegionData");
    rgn_api_v.ExtCreateRegion = (HANDLE (WINAPI *)(const void *, DWORD, const void *))gp_api("gdi32", "ExtCreateRegion");
}
const RgnApi &rgn_api()
{
    pthread_once(&rgn_api_once, init_rgn_api);
    return rgn_api_v;
}

const INT inf_win[4] = { RGN_INF_MIN, RGN_INF_MIN, RGN_INF_MAX, RGN_INF_MAX };

RTree mk(RNode &&n) { return tt::try_make_shared<const RNode>(std::move(n)); }

/* 1/16 px fixed point, kept inside a range where the int conversions below cannot overflow */
inline double snap(double v)
{
    if (v < -2.0 * RGN_INF_MAX) v = -2.0 * RGN_INF_MAX;
    else if (v > 2.0 * RGN_INF_MAX) v = 2.0 * RGN_INF_MAX;
    return floor(v * 16 + 0.5) / 16;
}
inline INT pix(double v) { return (INT)ceil(snap(v)); }

/* appends a band, merging it into the previous one when that ends at y0 with the same spans */
void add_band(Bands &out, INT y0, INT y1, const INT *xs, UINT n)
{
    if (!n || y0 >= y1) return;
    if (!out.b.empty()) {
        Bands::Band &p = out.b.back();
        if (p.y1 == y0 && p.n == n && std::equal(xs, xs + 2 * n, out.xs.begin() + p.first)) { p.y1 = y1; return; }
    }
    out.b.push_back({ y0, y1, (UINT)out.xs.size(), n });
    out.xs.insert(out.xs.end(), xs, xs + 2 * n);
}

inline bool op_in(int op, bool a, bool b)
{
    switch (op) {
    case CombineModeReplace: return b;
    case CombineModeIntersect: return a && b;
    case CombineModeUnion: return a || b;
    case CombineModeXor: return a != b;
    case CombineModeExclude: return a && !b;
    default: return b && !a;   /* Complement */
    }
}
/* one row: the spans of a op b */
void span_op(const INT *a, UINT na, const INT *b, UINT nb, int op, std::vector<INT> &out)
{
    out.clear();
    UINT i = 0, j = 0;
    bool ia = false, ib = false, cur = false;
    while (i < 2 * na || j < 2 * nb) {
        INT x = i < 2 * na ? a[i] : INT_MAX;
        if (j < 2 * nb) x = std::min(x, b[j]);
        while (i < 2 * na && a[i] == x) { ia = !ia; i++; }
        while (j < 2 * nb && b[j] == x) { ib = !ib; j++; }
        bool in = op_in(op, ia, ib);
        if (in != cur) {
            if (!in && !out.empty() && out.back() == x) out.pop_back();   /* an empty span */
            else out.push_back(x);
            cur = in;
        }
    }
}
}

void gp::band_op(const Bands &a, const Bands &b, int op, Bands &out)
{
    out = Bands();
    std::vector<INT> ys;
    ys.reserve(2 * (a.b.size() + b.b.size()));
    for (const Bands::Band &x : a.b) { ys.push_back(x.y0); ys.push_back(x.y1); }
    for (const Bands::Band &x : b.b) { ys.push_back(x.y0); ys.push_back(x.y1); }
    std::sort(ys.begin(), ys.end());
    ys.erase(std::unique(ys.begin(), ys.end()), ys.end());
    size_t ia = 0, ib = 0;
    std::vector<INT> row;
    for (size_t k = 0; k + 1 < ys.size(); k++) {
        INT y = ys[k];
        while (ia < a.b.size() && a.b[ia].y1 <= y) ia++;
        while (ib < b.b.size() && b.b[ib].y1 <= y) ib++;
        const INT *xa = nullptr, *xb = nullptr;
        UINT na = 0, nb = 0;
        if (ia < a.b.size() && a.b[ia].y0 <= y) { xa = a.xs.data() + a.b[ia].first; na = a.b[ia].n; }
        if (ib < b.b.size() && b.b[ib].y0 <= y) { xb = b.xs.data() + b.b[ib].first; nb = b.b[ib].n; }
        if (!na && !nb) continue;
        span_op(xa, na, xb, nb, op, row);
        add_band(out, y, ys[k + 1], row.data(), (UINT)row.size() / 2);
    }
}

void gp::polys_to_bands(const std::vector<Poly> &polys, bool winding, const INT win[4], Bands &out)
{
    out = Bands();
    struct E { double x0, y0, x1, y1; int dir; };
    std::vector<E> edges;
    double miny = INFINITY, maxy = -INFINITY;
    for (const Poly &p : polys) {
        size_t n = p.size();
        bool ok = n >= 3;
        for (size_t i = 0; ok && i < n; i++) ok = isfinite(p[i].X) && isfinite(p[i].Y);
        if (!ok) continue;
        for (size_t i = 0; i < n; i++) {
            double ax = snap(p[i].X), ay = snap(p[i].Y), bx = snap(p[(i + 1) % n].X), by = snap(p[(i + 1) % n].Y);
            if (ay == by) continue;
            miny = std::min({ miny, ay, by }); maxy = std::max({ maxy, ay, by });
            edges.push_back(ay < by ? E{ ax, ay, bx, by, 1 } : E{ bx, by, ax, ay, -1 });
        }
    }
    if (edges.empty()) return;
    INT y0 = std::max(win[1], (INT)ceil(miny)), y1 = std::min(win[3], (INT)ceil(maxy));
    std::sort(edges.begin(), edges.end(), [](const E &a, const E &b) { return a.y0 < b.y0; });
    std::vector<const E *> active;
    std::vector<std::pair<double, int>> xs;
    std::vector<INT> row;
    size_t next = 0;
    for (INT y = y0; y < y1; y++) {
        while (next < edges.size() && edges[next].y0 <= y) active.push_back(&edges[next++]);
        size_t keep = 0;
        for (const E *e : active) if (y < e->y1) active[keep++] = e;
        active.resize(keep);
        xs.clear();
        for (const E *e : active) xs.push_back({ e->x0 + (y - e->y0) * (e->x1 - e->x0) / (e->y1 - e->y0), e->dir });
        std::sort(xs.begin(), xs.end(), [](const std::pair<double, int> &a, const std::pair<double, int> &b) { return a.first < b.first; });
        row.clear();
        int wind = 0;
        for (size_t i = 0; i + 1 < xs.size(); i++) {
            wind += winding ? xs[i].second : 1;
            if (winding ? wind == 0 : !(wind & 1)) continue;
            double a = std::max(xs[i].first, (double)win[0]), b = std::min(xs[i + 1].first, (double)win[2]);
            INT pa = ceil_i(a), pb = ceil_i(b);
            if (pa >= pb) continue;
            if (!row.empty() && row.back() >= pa) row.back() = std::max(row.back(), pb);   /* touching spans merge */
            else { row.push_back(pa); row.push_back(pb); }
        }
        add_band(out, y, y + 1, row.data(), (UINT)row.size() / 2);
    }
}

namespace {
/* one leaf (not RN_COMBINE) */
void rasterise_leaf(const RNode *t, const GpMatrix &m, const INT win[4], Bands &out)
{
    out = Bands();
    switch (t->kind) {
    case RN_EMPTY: return;
    case RN_INFINITE: { INT xs[2] = { win[0], win[2] }; add_band(out, win[1], win[3], xs, 1); return; }
    case RN_RECT:
        if (t->neg_rect) return;
        if (axis_aligned(m)) {
            GpPointF a = xf(m, t->rc.X, t->rc.Y), b = xf(m, t->rc.X + t->rc.Width, t->rc.Y + t->rc.Height);
            if (!isfinite(a.X) || !isfinite(a.Y) || !isfinite(b.X) || !isfinite(b.Y)) return;
            INT xs[2] = { std::max(win[0], pix(std::min(a.X, b.X))), std::min(win[2], pix(std::max(a.X, b.X))) };
            INT ya = std::max(win[1], pix(std::min(a.Y, b.Y))), yb = std::min(win[3], pix(std::max(a.Y, b.Y)));
            if (xs[0] < xs[1]) add_band(out, ya, yb, xs, 1);
            return;
        } else {
            const GpRectF &r = t->rc;
            std::vector<Poly> p{ { xf(m, r.X, r.Y), xf(m, r.X + r.Width, r.Y), xf(m, r.X + r.Width, r.Y + r.Height), xf(m, r.X, r.Y + r.Height) } };
            polys_to_bands(p, false, win, out);
            return;
        }
    case RN_PATH: {
        std::vector<Poly> figs;
        flatten(t->path, m, FlatnessDefault, figs, nullptr);
        polys_to_bands(figs, t->path.fill == FillModeWinding, win, out);
        return;
    }
    default: return;   /* RN_COMBINE: rasterise() */
    }
}

/* a op b in place */
void band_op_into(Bands &acc, const Bands &b, int op)
{
    Bands r;
    band_op(acc, b, op, r);
    acc = std::move(r);
}
}

/* A CombineRegion chain is a left-deep tree (one level per call: the region-from-bitmap loop builds tens of
 * thousands), so the left spine is walked iteratively and only right operands recurse. Consecutive Union, Intersect,
 * Xor or Exclude steps are folded first (acc - b1 - b2 = acc - (b1 | b2)) in a balanced binary-counter reduction:
 * O(n log n) band work and O(log n) Bands alive instead of n passes over an ever-growing accumulator. */
void gp::rasterise(const RTree &t, const GpMatrix &m, const INT win[4], Bands &out)
{
    out = Bands();
    if (!t) { INT xs[2] = { win[0], win[2] }; add_band(out, win[1], win[3], xs, 1); return; }
    std::vector<const RNode *> spine;
    const RNode *n = t.get();
    for (; n->kind == RN_COMBINE; n = n->a.get()) spine.push_back(n);
    rasterise_leaf(n, m, win, out);
    std::vector<std::pair<Bands, unsigned>> stack;   /* the binary counter: (bands, level) */
    for (size_t i = spine.size(); i-- > 0;) {
        int op = spine[i]->op;
        if (op == CombineModeComplement || op == CombineModeReplace) {
            Bands rhs;
            rasterise(spine[i]->b, m, win, rhs);
            band_op_into(out, rhs, op);
            continue;
        }
        int fold = op == CombineModeExclude ? CombineModeUnion : op;
        stack.clear();
        for (;; i--) {
            if (out.empty() && (op == CombineModeIntersect || op == CombineModeExclude)) {
                /* stays empty: skip the rest of the run without rasterising it */
                while (i > 0 && spine[i - 1]->op == op) i--;
                stack.clear();
                break;
            }
            stack.emplace_back(Bands(), 0);
            rasterise(spine[i]->b, m, win, stack.back().first);
            while (stack.size() >= 2 && stack[stack.size() - 2].second == stack.back().second) {
                band_op_into(stack[stack.size() - 2].first, stack.back().first, fold);
                stack[stack.size() - 2].second++;
                stack.pop_back();
            }
            if (!i || spine[i - 1]->op != op) break;
        }
        if (stack.empty()) continue;
        while (stack.size() >= 2) {
            band_op_into(stack[stack.size() - 2].first, stack.back().first, fold);
            stack.pop_back();
        }
        band_op_into(out, stack[0].first, op);
    }
}

RNode::~RNode()
{
    if (!a && !b) return;
    std::vector<RTree> work;
    if (a) work.push_back(std::move(a));
    if (b) work.push_back(std::move(b));
    while (!work.empty()) {
        RTree t = std::move(work.back());
        work.pop_back();
        if (t.use_count() == 1) {   /* the last owner: take the children so ~RNode below stays shallow */
            RNode *n = const_cast<RNode *>(t.get());
            if (n->a) work.push_back(std::move(n->a));
            if (n->b) work.push_back(std::move(n->b));
        }
    }
}

RTree gp::rn_empty() { RNode n; n.kind = RN_EMPTY; return mk(std::move(n)); }
RTree gp::rn_infinite() { RNode n; n.kind = RN_INFINITE; return mk(std::move(n)); }
RTree gp::rn_rect(REAL x, REAL y, REAL w, REAL h)
{
    RNode n;
    n.kind = RN_RECT;
    if (w < 0) { x += w; w = -w; n.neg_rect = true; }
    if (h < 0) { y += h; h = -h; n.neg_rect = true; }
    n.rc = { x, y, w, h };
    return mk(std::move(n));
}
static RTree rn_path_move(GpPath &&p) { RNode n; n.kind = RN_PATH; n.path = std::move(p); return mk(std::move(n)); }
RTree gp::rn_path(const GpPath &p)
{
    size_t pb = 0, tb = 0;
    if (p.pts.size() > p.pts.max_size() || p.types.size() > p.types.max_size() ||
        !tt::checked_mul(p.pts.size(), sizeof(GpPointF), &pb) ||
        !tt::checked_add(pb, p.types.size(), &tb) ||
        (tb && !tt::try_alloc_probe(tb)))
        return nullptr;
    RNode n;
    n.kind = RN_PATH;
    n.path = p;
    return mk(std::move(n));
}
/* literal: keep both rectangles of an intersection, as Windows records a region's combines (GdipGetRegionData) */
RTree gp::rn_combine(const RTree &a, const RTree &b, int op, bool literal)
{
    if (!a || !b) return {};
    int ka = a->kind, kb = b->kind;
    switch (op) {
    case CombineModeReplace: return b;
    case CombineModeIntersect:
        if (ka == RN_EMPTY || kb == RN_INFINITE) return a;
        if (kb == RN_EMPTY || ka == RN_INFINITE) return b;
        if (!literal && ka == RN_RECT && kb == RN_RECT && !a->neg_rect && !b->neg_rect) {   /* nested clip rectangles stay one rectangle */
            REAL x0 = std::max(a->rc.X, b->rc.X), y0 = std::max(a->rc.Y, b->rc.Y);
            REAL x1 = std::min(a->rc.X + a->rc.Width, b->rc.X + b->rc.Width), y1 = std::min(a->rc.Y + a->rc.Height, b->rc.Y + b->rc.Height);
            if (x1 <= x0 || y1 <= y0) return rn_empty();
            return rn_rect(x0, y0, x1 - x0, y1 - y0);
        }
        break;
    case CombineModeUnion:
        if (ka == RN_INFINITE || kb == RN_EMPTY) return a;
        if (kb == RN_INFINITE || ka == RN_EMPTY) return b;
        break;
    case CombineModeXor:
        if (kb == RN_EMPTY) return a;
        if (ka == RN_EMPTY) return b;
        break;
    case CombineModeExclude:
        if (ka == RN_EMPTY || kb == RN_EMPTY) return a;
        if (kb == RN_INFINITE) return rn_empty();
        break;
    default:   /* Complement: b - a */
        if (kb == RN_EMPTY || ka == RN_EMPTY) return b;
        if (ka == RN_INFINITE) return rn_empty();
        break;
    }
    if (a == b) {   /* a shared tree (r with itself or its clone): k self-combines would be a DAG walked 2^k times */
        if (op == CombineModeUnion || op == CombineModeIntersect) return a;
        return rn_empty();   /* Xor, Exclude, Complement */
    }
    /* The tree walks iterate the left spine and recurse into right operands only. The larger operand goes left (every
     * op can swap: Exclude(a, b) == Complement(b, a)), so each step into a right operand at least halves the subtree:
     * recursion depth <= log2(nodes), also for right-deep chains like .NET's `r = new Region(rc); r.Union(acc)`. */
    bool swap = b->size > a->size;
    RNode n;
    n.kind = RN_COMBINE;
    n.op = !swap ? op : op == CombineModeExclude ? CombineModeComplement : op == CombineModeComplement ? CombineModeExclude : op;
    n.a = swap ? b : a; n.b = swap ? a : b;
    n.swapped = swap;
    n.size = (UINT)std::min<unsigned long long>((unsigned long long)a->size + b->size + 1, UINT_MAX);
    return mk(std::move(n));
}
namespace {
RTree transform_leaf(const RTree &t, const GpMatrix &m)
{
    switch (t->kind) {
    case RN_EMPTY: case RN_INFINITE: return t;
    case RN_RECT: {
        const GpRectF &r = t->rc;
        if (axis_aligned(m)) {
            GpPointF a = xf(m, r.X, r.Y), b = xf(m, r.X + r.Width, r.Y + r.Height);
            return rn_rect(std::min(a.X, b.X), std::min(a.Y, b.Y), fabsf(b.X - a.X), fabsf(b.Y - a.Y));
        }
        GpPath p;
        p.pts = { xf(m, r.X, r.Y), xf(m, r.X + r.Width, r.Y), xf(m, r.X + r.Width, r.Y + r.Height), xf(m, r.X, r.Y + r.Height) };
        p.types = { PathPointTypeStart, PathPointTypeLine, PathPointTypeLine, PathPointTypeLine | PathPointTypeCloseSubpath };
        return rn_path(p);
    }
    case RN_PATH: {
        RNode n;
        n.kind = RN_PATH;
        n.path.fill = t->path.fill;
        n.path.newfig = t->path.newfig;
        if (!tt::try_vec_grow(n.path.pts, t->path.pts.size()) || !tt::try_vec_grow(n.path.types, t->path.types.size()))
            return {};
        n.path.pts.assign(t->path.pts.begin(), t->path.pts.end());
        n.path.types.assign(t->path.types.begin(), t->path.types.end());
        for (GpPointF &q : n.path.pts) q = xf(m, q.X, q.Y);
        return mk(std::move(n));
    }
    default: return t;   /* RN_COMBINE: rn_transform() */
    }
}
}

RTree gp::rn_transform(const RTree &t, const GpMatrix &m)
{
    if (!t) return {};
    if (m.m[0] == 1 && m.m[1] == 0 && m.m[2] == 0 && m.m[3] == 1 && m.m[4] == 0 && m.m[5] == 0) return t;
    struct Frame { const RNode *node; RTree left; bool right_started; };
    std::vector<Frame> st;
    const RTree *cur = &t;
    for (;;) {
        while ((*cur)->kind == RN_COMBINE) {
            if (!tt::try_vec_grow(st, st.size() + 1)) return {};
            st.push_back({ cur->get(), nullptr, false });
            cur = &(*cur)->a;
        }
        RTree res = transform_leaf(*cur, m);
        if (!res) return {};
        for (;;) {
            if (st.empty()) return res;
            Frame &f = st.back();
            if (!f.right_started) {
                f.left = std::move(res);
                f.right_started = true;
                cur = &f.node->b;
                break;
            }
            RNode n;
            n.kind = RN_COMBINE; n.op = f.node->op; n.swapped = f.node->swapped; n.size = f.node->size;
            n.a = std::move(f.left); n.b = std::move(res);
            res = mk(std::move(n));
            if (!res) return {};
            st.pop_back();
        }
    }
}

namespace {
bool leaf_bounds(const RNode *t, GpRectF *r)
{
    switch (t->kind) {
    case RN_EMPTY: return false;
    case RN_INFINITE: *r = { (REAL)RGN_INF_MIN, (REAL)RGN_INF_MIN, (REAL)(2 * RGN_INF_MAX), (REAL)(2 * RGN_INF_MAX) }; return true;
    case RN_RECT: *r = t->rc; return t->rc.Width > 0 && t->rc.Height > 0;
    case RN_PATH: {
        std::vector<Poly> figs;
        flatten(t->path, GpMatrix(), FlatnessDefault, figs, nullptr);
        REAL x0 = INFINITY, y0 = INFINITY, x1 = -INFINITY, y1 = -INFINITY;
        for (const Poly &f : figs) for (const GpPointF &q : f) { x0 = std::min(x0, q.X); y0 = std::min(y0, q.Y); x1 = std::max(x1, q.X); y1 = std::max(y1, q.Y); }
        if (!(x0 <= x1)) return false;
        *r = { x0, y0, x1 - x0, y1 - y0 };
        return true;
    }
    default: return false;   /* RN_COMBINE: rn_bounds() */
    }
}
/* the bounds of a op b from the operands' bounds (ha, hb: not empty) */
bool combine_bounds(int op, bool ha, const GpRectF &a, bool hb, const GpRectF &b, GpRectF *r)
{
    switch (op) {
    case CombineModeIntersect: {
        if (!ha || !hb) return false;
        REAL x0 = std::max(a.X, b.X), y0 = std::max(a.Y, b.Y);
        REAL x1 = std::min(a.X + a.Width, b.X + b.Width), y1 = std::min(a.Y + a.Height, b.Y + b.Height);
        if (x1 <= x0 || y1 <= y0) return false;
        *r = { x0, y0, x1 - x0, y1 - y0 };
        return true;
    }
    case CombineModeExclude: *r = a; return ha;
    case CombineModeComplement: case CombineModeReplace: *r = b; return hb;
    default: {
        if (!ha) { *r = b; return hb; }
        if (!hb) { *r = a; return true; }
        REAL x0 = std::min(a.X, b.X), y0 = std::min(a.Y, b.Y);
        *r = { x0, y0, std::max(a.X + a.Width, b.X + b.Width) - x0, std::max(a.Y + a.Height, b.Y + b.Height) - y0 };
        return true;
    }
    }
}
/* float bounds; false: empty. Fully iterative post-order walk so deep trees cannot overflow the stack. */
bool rn_bounds(const RTree &t, GpRectF *r)
{
    if (!t) return false;
    struct Frame { int op; const RNode *right; GpRectF left; bool has_left; bool right_started; };
    std::vector<Frame> st;
    const RNode *cur = t.get();
    for (;;) {
        while (cur->kind == RN_COMBINE) {
            st.push_back({ cur->op, cur->b.get(), {}, false, false });
            cur = cur->a.get();
        }
        GpRectF res{};
        bool has = leaf_bounds(cur, &res);
        for (;;) {
            if (st.empty()) {
                if (has) *r = res;
                return has;
            }
            Frame &f = st.back();
            if (!f.right_started) {
                f.left = res;
                f.has_left = has;
                f.right_started = true;
                if (f.op == CombineModeExclude) {
                    res = f.left;
                    has = f.has_left;
                    st.pop_back();
                    continue;
                }
                if (f.op == CombineModeIntersect && !f.has_left) {
                    res = {};
                    has = false;
                    st.pop_back();
                    continue;
                }
                cur = f.right;
                break;
            }
            GpRectF combined{};
            has = combine_bounds(f.op, f.has_left, f.left, has, res, &combined);
            res = combined;
            st.pop_back();
        }
    }
}
/* true when t under m covers no pixel of win. The emptiness checks only need the first covered row: rasterise the
 * (transformed) bounds in growing row chunks and stop at the first non-empty one, instead of every row of a
 * plane-sized rotated region (8.4M rows, review 239 M3). */
bool rn_is_empty(const RTree &t, const GpMatrix &m, const INT win[4])
{
    GpRectF r;
    if (!rn_bounds(t, &r)) return true;
    double w[4] = { (double)win[0], (double)win[1], (double)win[2], (double)win[3] };
    GpPointF c[4] = { xf(m, r.X, r.Y), xf(m, r.X + r.Width, r.Y), xf(m, r.X, r.Y + r.Height), xf(m, r.X + r.Width, r.Y + r.Height) };
    bool fin = true;
    for (const GpPointF &q : c) fin = fin && isfinite(q.X) && isfinite(q.Y);
    if (fin) {
        double x0 = c[0].X, y0 = c[0].Y, x1 = x0, y1 = y0;
        for (const GpPointF &q : c) { x0 = std::min(x0, (double)q.X); y0 = std::min(y0, (double)q.Y); x1 = std::max(x1, (double)q.X); y1 = std::max(y1, (double)q.Y); }
        w[0] = std::max(w[0], floor(x0) - 1); w[1] = std::max(w[1], floor(y0) - 1);
        w[2] = std::min(w[2], ceil(x1) + 2); w[3] = std::min(w[3], ceil(y1) + 2);
    }
    if (w[0] >= w[2] || w[1] >= w[3]) return true;
    INT x0 = (INT)w[0], x1 = (INT)w[2], y1 = (INT)w[3];
    INT h = 64;
    for (INT y = (INT)w[1]; y < y1; y += h, h = std::min(h * 2, 1 << 16)) {
        INT cw[4] = { x0, y, x1, (INT)std::min<long long>((long long)y + h, y1) };
        Bands b;
        rasterise(t, m, cw, b);
        if (!b.empty()) return false;
    }
    return true;
}
bool mode_ok(INT m) { return m >= CombineModeReplace && m <= CombineModeComplement; }
GpMatrix graphics_matrix(GpGraphics *g) { return g ? device_matrix(g) : GpMatrix(); }
/* the pixel a point rounds to */
bool round_pt(REAL x, REAL y, INT win[4])
{
    if (!isfinite(x) || !isfinite(y)) return false;
    double px = floor((double)x + 0.5), py = floor((double)y + 0.5);
    if (px < RGN_INF_MIN || px >= RGN_INF_MAX || py < RGN_INF_MIN || py >= RGN_INF_MAX) return false;
    win[0] = (INT)px; win[1] = (INT)py; win[2] = win[0] + 1; win[3] = win[1] + 1;
    return true;
}
/* the pixel rectangle of a device rect by the region rule (empty: false) */
bool rect_win(GpPointF a, GpPointF b, INT win[4])
{
    if (!isfinite(a.X) || !isfinite(a.Y) || !isfinite(b.X) || !isfinite(b.Y)) return false;
    win[0] = std::max((INT)RGN_INF_MIN, pix(std::min(a.X, b.X))); win[2] = std::min((INT)RGN_INF_MAX, pix(std::max(a.X, b.X)));
    win[1] = std::max((INT)RGN_INF_MIN, pix(std::min(a.Y, b.Y))); win[3] = std::min((INT)RGN_INF_MAX, pix(std::max(a.Y, b.Y)));
    return win[0] < win[2] && win[1] < win[3];
}
struct GuestBuf {
    BYTE sbuf[2048];
    BYTE *heap = nullptr;
    BYTE *p = nullptr;
    bool alloc(size_t n) {
        if (n <= sizeof(sbuf)) { p = sbuf; return true; }
        heap = static_cast<BYTE *>(tt_heap_alloc(n, false));
        p = heap;
        return heap != nullptr;
    }
    ~GuestBuf() { if (heap) tt_heap_free(heap); }
    GuestBuf() = default;
    GuestBuf(const GuestBuf &) = delete;
    GuestBuf &operator=(const GuestBuf &) = delete;
};
RTree from_hrgn(HANDLE h, GpStatus *st)
{
    const RgnApi &f = rgn_api();
    DWORD size = f.GetRegionData ? f.GetRegionData(h, 0, nullptr) : 0;
    if (size < sizeof(RgnHdr)) { *st = InvalidParameter; return nullptr; }
    GuestBuf buf;
    if (!buf.alloc(size)) { *st = OutOfMemory; return nullptr; }
    if (f.GetRegionData(h, size, buf.p) != size) { *st = InvalidParameter; return nullptr; }
    RgnHdr hdr;
    memcpy(&hdr, buf.p, sizeof hdr);
    size_t rects_bytes = 0, total_hdr = 0;
    if (hdr.dwSize < sizeof hdr ||
        !tt::checked_mul((size_t)hdr.nCount, sizeof(RECT_), &rects_bytes) ||
        !tt::checked_add((size_t)hdr.dwSize, rects_bytes, &total_hdr) ||
        total_hdr > size) {
        *st = InvalidParameter;
        return nullptr;
    }
    RTree res;
    if (!hdr.nCount) {
        res = rn_empty();
    } else {
        const BYTE *rp = buf.p + hdr.dwSize;
        GpPath p;   /* a path of its rectangles, also for one (Windows: GdipGetRegionData gives RegionDataPath, flags 0x6000) */
        p.fill = FillModeWinding;
        size_t npts = 0, pts_bytes = 0, need_bytes = 0;
        if (!tt::checked_mul((size_t)hdr.nCount, (size_t)4u, &npts) ||
            npts > p.pts.max_size() || npts > p.types.max_size() ||
            !tt::checked_mul(npts, sizeof(GpPointF), &pts_bytes) ||
            !tt::checked_add(pts_bytes, npts, &need_bytes) ||
            !tt::try_alloc_probe(need_bytes)) {
            *st = OutOfMemory;
            return nullptr;
        }
        p.pts.reserve(npts);
        if (!tt::try_alloc_probe(npts)) { *st = OutOfMemory; return nullptr; }
        p.types.reserve(npts);
        for (DWORD i = 0; i < hdr.nCount; i++) {
            RECT_ r;
            memcpy(&r, rp + (size_t)i * sizeof r, sizeof r);
            p.pts.insert(p.pts.end(), { { (REAL)r.left, (REAL)r.top }, { (REAL)r.right, (REAL)r.top }, { (REAL)r.right, (REAL)r.bottom }, { (REAL)r.left, (REAL)r.bottom } });
            p.types.insert(p.types.end(), { PathPointTypeStart, PathPointTypeLine, PathPointTypeLine, PathPointTypeLine | PathPointTypeCloseSubpath });
        }
        res = rn_path_move(std::move(p));
    }
    if (!res) { *st = OutOfMemory; return nullptr; }
    *st = Ok;
    return res;
}
}

const Bands *gp::clip_bands(GpGraphics *g, const INT r[4])
{
    if (!g->st.clip) return nullptr;
    /* PixelOffsetModeHalf moves all drawing up-left by half a pixel; the clip goes with it */
    REAL shift = centre_shift(g) - 0.5f;
    if (g->clip_tree != g->st.clip || memcmp(g->clip_win, r, sizeof g->clip_win) || g->clip_shift != shift) {
        GpMatrix m;
        m.m[4] = m.m[5] = shift;
        rasterise(g->st.clip, m, r, g->clip_bands);
        g->clip_tree = g->st.clip;
        memcpy(g->clip_win, r, sizeof g->clip_win);
        g->clip_shift = shift;
        const Bands &cb = g->clip_bands;
        INT bx0 = INT_MAX, bx1 = INT_MIN;
        for (const Bands::Band &bd : cb.b) { bx0 = std::min(bx0, cb.xs[bd.first]); bx1 = std::max(bx1, cb.xs[bd.first + 2 * bd.n - 1]); }
        if (!cb.empty()) { g->clip_box[0] = bx0; g->clip_box[1] = cb.b.front().y0; g->clip_box[2] = bx1; g->clip_box[3] = cb.b.back().y1; }
    }
    return &g->clip_bands;
}

/* ================================================================== regions */
static GpStatus reg_region(GpRegion *r, GpRegion **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) { delete r; return InvalidParameter; }
    if (!r || !r->t) { delete r; (void)tt_poke(out, (GpRegion *)nullptr); return OutOfMemory; }
    gp_obj_reg(r, GP_KIND_REGION);
    if (!tt_poke(out, r)) {
        gp_obj_unreg(r, GP_KIND_REGION);
        delete r;
        return InvalidParameter;
    }
    return Ok;
}
static WINAPI GpStatus tt_GdipCreateRegion(GpRegion **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    return reg_region(new (std::nothrow) GpRegion{ rn_infinite() }, out);
}
static WINAPI GpStatus tt_GdipCreateRegionRect(const GpRectF *r, GpRegion **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!r || !out || !tt_mem_readable(r, sizeof(*r)) || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpRectF rc{};
    if (!tt_peek_copy(&rc, r, sizeof(rc))) return InvalidParameter;
    return reg_region(new (std::nothrow) GpRegion{ rn_rect(rc.X, rc.Y, rc.Width, rc.Height) }, out);
}
static WINAPI GpStatus tt_GdipCreateRegionRectI(const GpRect *r, GpRegion **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!r || !out || !tt_mem_readable(r, sizeof(*r)) || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpRect rc{};
    if (!tt_peek_copy(&rc, r, sizeof(rc))) return InvalidParameter;
    return reg_region(new (std::nothrow) GpRegion{ rn_rect((REAL)rc.X, (REAL)rc.Y, (REAL)rc.Width, (REAL)rc.Height) }, out);
}
static WINAPI GpStatus tt_GdipCreateRegionPath(GpPath *p, GpRegion **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!gp_obj_valid(p, GP_KIND_PATH) || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    return reg_region(new (std::nothrow) GpRegion{ rn_path(*p) }, out);
}
static WINAPI GpStatus tt_GdipCreateRegionHrgn(HANDLE h, GpRegion **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!h || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpStatus st;
    RTree t = from_hrgn(h, &st);
    if (st != Ok) return st;
    return reg_region(new (std::nothrow) GpRegion{ t }, out);
}
static WINAPI GpStatus tt_GdipCloneRegion(GpRegion *r, GpRegion **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!gp_obj_valid(r, GP_KIND_REGION) || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    return reg_region(new (std::nothrow) GpRegion{ r->t }, out);
}
static WINAPI GpStatus tt_GdipDeleteRegion(GpRegion *r) { if (!gp_obj_unreg(r, GP_KIND_REGION)) return InvalidParameter; delete r; return Ok; }
static WINAPI GpStatus tt_GdipSetInfinite(GpRegion *r) { if (!gp_obj_valid(r, GP_KIND_REGION)) return InvalidParameter; RTree t = rn_infinite(); if (!t) return OutOfMemory; r->t = std::move(t); return Ok; }
static WINAPI GpStatus tt_GdipSetEmpty(GpRegion *r) { if (!gp_obj_valid(r, GP_KIND_REGION)) return InvalidParameter; RTree t = rn_empty(); if (!t) return OutOfMemory; r->t = std::move(t); return Ok; }
/* Win11 normalises a negative rectangle combined into a region (unlike a clip rectangle, which then clips everything) */
static RTree rect_leaf(REAL x, REAL y, REAL w, REAL h)
{
    if (w < 0) { x += w; w = -w; }
    if (h < 0) { y += h; h = -h; }
    return rn_rect(x, y, w, h);
}
static WINAPI GpStatus tt_GdipCombineRegionRect(GpRegion *r, const GpRectF *rc, INT mode)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !rc || !mode_ok(mode)) return InvalidParameter;
    GpRectF rect{};
    if (!tt_mem_readable(rc, sizeof(*rc)) || !tt_peek_copy(&rect, rc, sizeof(rect))) return InvalidParameter;
    RTree t = rn_combine(r->t, rect_leaf(rect.X, rect.Y, rect.Width, rect.Height), mode, true);
    if (!t) return OutOfMemory;
    r->t = std::move(t);
    return Ok;
}
static WINAPI GpStatus tt_GdipCombineRegionRectI(GpRegion *r, const GpRect *rc, INT mode)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !rc || !mode_ok(mode)) return InvalidParameter;
    GpRect rect{};
    if (!tt_mem_readable(rc, sizeof(*rc)) || !tt_peek_copy(&rect, rc, sizeof(rect))) return InvalidParameter;
    RTree t = rn_combine(r->t, rect_leaf((REAL)rect.X, (REAL)rect.Y, (REAL)rect.Width, (REAL)rect.Height), mode, true);
    if (!t) return OutOfMemory;
    r->t = std::move(t);
    return Ok;
}
static WINAPI GpStatus tt_GdipCombineRegionPath(GpRegion *r, GpPath *p, INT mode)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !gp_obj_valid(p, GP_KIND_PATH) || !mode_ok(mode)) return InvalidParameter;
    RTree t = rn_combine(r->t, rn_path(*p), mode, true);
    if (!t) return OutOfMemory;
    r->t = std::move(t);
    return Ok;
}
static WINAPI GpStatus tt_GdipCombineRegionRegion(GpRegion *r, GpRegion *r2, INT mode)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !gp_obj_valid(r2, GP_KIND_REGION) || !mode_ok(mode)) return InvalidParameter;
    RTree t = rn_combine(r->t, r2->t, mode, true);
    if (!t) return OutOfMemory;
    r->t = std::move(t);
    return Ok;
}
/* Win11: a single rect or path reports its own float bounds, a combined region the bounds of its pixels */
static bool region_bounds(const RTree &t, GpRectF *r)
{
    if (!t) return false;
    if (t->kind != RN_COMBINE) return rn_bounds(t, r);
    Bands b;
    rasterise(t, GpMatrix(), inf_win, b);
    INT x0 = INT_MAX, y0 = INT_MAX, x1 = INT_MIN, y1 = INT_MIN;
    for (const Bands::Band &bd : b.b) {
        if (!bd.n) continue;
        x0 = std::min(x0, b.xs[bd.first]); x1 = std::max(x1, b.xs[bd.first + 2 * bd.n - 1]);
        y0 = std::min(y0, bd.y0); y1 = std::max(y1, bd.y1);
    }
    if (x0 >= x1 || y0 >= y1) return false;
    *r = { (REAL)x0, (REAL)y0, (REAL)((long long)x1 - x0), (REAL)((long long)y1 - y0) };
    return true;
}
/* Windows ignores the Graphics' transforms for the bounds */
static WINAPI GpStatus tt_GdipGetRegionBounds(GpRegion *r, GpGraphics *g, GpRectF *out)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !g || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpRectF rc{};
    {
        GP_LOCK(g);
        if (!region_bounds(r->t, &rc)) rc = {};
    }
    if (!tt_poke_copy(out, &rc, sizeof(rc))) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetRegionBoundsI(GpRegion *r, GpGraphics *g, GpRect *out)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !g || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpRect rc{};
    {
        GP_LOCK(g);
        GpRectF f;
        if (region_bounds(r->t, &f))
            rc = { to_int(floor(f.X)), to_int(floor(f.Y)), to_int(ceil((double)(f.X + f.Width)) - floor(f.X)), to_int(ceil((double)(f.Y + f.Height)) - floor(f.Y)) };
    }
    if (!tt_poke_copy(out, &rc, sizeof(rc))) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipIsEmptyRegion(GpRegion *r, GpGraphics *g, BOOL *res)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !g || !res || !tt_mem_writable(res, sizeof(*res))) return InvalidParameter;
    BOOL ans = FALSE;
    {
        GP_LOCK(g);
        ans = rn_is_empty(r->t, device_matrix(g), inf_win);
    }
    return tt_poke(res, ans) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipIsInfiniteRegion(GpRegion *r, GpGraphics *g, BOOL *res)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !g || !res || !tt_mem_writable(res, sizeof(*res))) return InvalidParameter;
    BOOL ans = FALSE;
    {
        GP_LOCK(g);
        ans = r->t && r->t->kind == RN_INFINITE;
    }
    return tt_poke(res, ans) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipIsEqualRegion(GpRegion *r, GpRegion *r2, GpGraphics *g, BOOL *res)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !gp_obj_valid(r2, GP_KIND_REGION) || !g || !res || !tt_mem_writable(res, sizeof(*res))) return InvalidParameter;
    BOOL ans = FALSE;
    {
        GP_LOCK(g);
        /* equal pixel sets: the xor covers nothing (stops at the first differing row) */
        if (r->t == r2->t) {
            ans = TRUE;
        } else {
            RTree xr = rn_combine(r->t, r2->t, CombineModeXor);
            if (!xr) return OutOfMemory;
            ans = rn_is_empty(xr, device_matrix(g), inf_win);
        }
    }
    return tt_poke(res, ans) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipIsVisibleRegionPoint(GpRegion *r, REAL x, REAL y, GpGraphics *g, BOOL *res)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !res || !tt_mem_writable(res, sizeof(*res))) return InvalidParameter;
    BOOL ans = FALSE;
    {
        GP_LOCK(g);
        GpMatrix m = graphics_matrix(g);
        GpPointF p = xf(m, x, y);
        INT win[4];
        if (round_pt(p.X, p.Y, win)) {
            Bands b;
            rasterise(r->t, m, win, b);
            ans = !b.empty();
        }
    }
    return tt_poke(res, ans) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipIsVisibleRegionPointI(GpRegion *r, INT x, INT y, GpGraphics *g, BOOL *res) { return tt_GdipIsVisibleRegionPoint(r, (REAL)x, (REAL)y, g, res); }
static WINAPI GpStatus tt_GdipIsVisibleRegionRect(GpRegion *r, REAL x, REAL y, REAL w, REAL h, GpGraphics *g, BOOL *res)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !res || !tt_mem_writable(res, sizeof(*res))) return InvalidParameter;
    BOOL ans = FALSE;
    {
        GP_LOCK(g);
        GpMatrix m = graphics_matrix(g);
        INT win[4];
        if (rect_win(xf(m, x, y), xf(m, x + w, y + h), win)) {
            Bands b;
            rasterise(r->t, m, win, b);
            ans = !b.empty();
        }
    }
    return tt_poke(res, ans) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipIsVisibleRegionRectI(GpRegion *r, INT x, INT y, INT w, INT h, GpGraphics *g, BOOL *res)
{
    return tt_GdipIsVisibleRegionRect(r, (REAL)x, (REAL)y, (REAL)w, (REAL)h, g, res);
}
static WINAPI GpStatus tt_GdipGetRegionScansCount(GpRegion *r, UINT *n, GpMatrix *m)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !n || !gp_obj_valid(m, GP_KIND_MATRIX) || !tt_mem_writable(n, sizeof(*n))) return InvalidParameter;
    Bands b;
    rasterise(r->t, *m, inf_win, b);
    size_t c = 0;
    for (const Bands::Band &bd : b.b) {
        if (!tt::checked_add(c, (size_t)bd.n, &c)) return OutOfMemory;
    }
    if (c > UINT_MAX) return OutOfMemory;
    return tt_poke(n, (UINT)c) ? Ok : InvalidParameter;
}
template<class R> static GpStatus scans(GpRegion *r, R *out, INT *n, GpMatrix *m)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !n || !gp_obj_valid(m, GP_KIND_MATRIX) || !tt_mem_writable(n, sizeof(*n))) return InvalidParameter;
    Bands b;
    rasterise(r->t, *m, inf_win, b);
    size_t total = 0;
    for (const Bands::Band &bd : b.b) total += bd.n;
    if (total > (size_t)INT_MAX) return OutOfMemory;
    if (out && total && !tt_probe_write_array(out, total, sizeof(*out))) return InvalidParameter;
    if (out && total) {
        R batch[64];
        size_t written = 0, k = 0;
        for (const Bands::Band &bd : b.b)
            for (UINT i = 0; i < bd.n; i++) {
                INT x0 = b.xs[bd.first + 2 * i], x1 = b.xs[bd.first + 2 * i + 1];
                batch[k].X = (decltype(batch[k].X))x0; batch[k].Y = (decltype(batch[k].Y))bd.y0;
                batch[k].Width = (decltype(batch[k].X))(x1 - x0); batch[k].Height = (decltype(batch[k].X))(bd.y1 - bd.y0);
                if (++k == 64) {
                    if (!tt_poke_copy(out + written, batch, k * sizeof(R))) return InvalidParameter;
                    written += k; k = 0;
                }
            }
        if (k && !tt_poke_copy(out + written, batch, k * sizeof(R))) return InvalidParameter;
    }
    if (!tt_poke(n, (INT)total)) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetRegionScans(GpRegion *r, GpRectF *out, INT *n, GpMatrix *m) { return scans(r, out, n, m); }
static WINAPI GpStatus tt_GdipGetRegionScansI(GpRegion *r, GpRect *out, INT *n, GpMatrix *m) { return scans(r, out, n, m); }

/* ================================================================== region data (GdipGetRegionData, GdipCreateRegionRgnData)
 * Windows' format: a header { DWORD size (of what follows the first two fields), DWORD checksum (CRC-32 of what follows
 * it), DWORD version 0xdbc01002, DWORD child count (2 per combine) } and the nodes in prefix order: a combine node is
 * its CombineMode (1..5) followed by its left and right operand, a leaf is RegionDataRect + x, y, w, h (REAL),
 * RegionDataPath + DWORD size + an EMF+ path (version, count, flags, points as REAL or, flag 0x4000, as int16_t pairs,
 * types, padding to 4 bytes), RegionDataEmptyRect or RegionDataInfiniteRect. The tree written is the one the combine
 * calls built (operands kept swapped for the walks go back to call order); only combines with an empty or infinite
 * operand and with the region itself are already folded. */
namespace {
enum : DWORD { RGN_VERSION = 0xdbc01002, RGNDATA_RECT = 0x10000000, RGNDATA_PATH = 0x10000001, RGNDATA_EMPTY = 0x10000002,
               RGNDATA_INFINITE = 0x10000003, PATH_COMPRESSED = 0x4000, PATH_WINDING = 0x2000, PATH_RELATIVE = 0x0800 };
const size_t RGNDATA_NODES = 1 << 24;   /* expanded nodes (shared subtrees count each time): a bound on size and work */
bool int16_path(const GpPath &p)
{
    for (const GpPointF &q : p.pts)
        if (!(q.X >= -32768 && q.X <= 32767 && q.Y >= -32768 && q.Y <= 32767) || q.X != (REAL)(INT)q.X || q.Y != (REAL)(INT)q.Y) return false;
    return true;
}
uint64_t path_data_size(const GpPath &p)
{
    uint64_t n = p.pts.size();
    return (12 + n * (int16_path(p) ? 4 : 8) + n + 3) & ~(uint64_t)3;
}
/* the nodes of t in prefix order, iteratively; false: more than RGNDATA_NODES */
template<class F> bool prefix_walk(const RTree &t, F f)
{
    if (!t) return false;
    std::vector<const RNode *> st;
    if (!tt::try_vec_grow(st, 1)) return false;
    st.push_back(t.get());
    size_t budget = RGNDATA_NODES;
    while (!st.empty()) {
        const RNode *n = st.back();
        st.pop_back();
        if (!budget--) return false;
        f(n);
        if (n->kind == RN_COMBINE) {   /* the operands in the order of the call that combined them */
            const RNode *first = n->swapped ? n->b.get() : n->a.get(), *second = n->swapped ? n->a.get() : n->b.get();
            if (!tt::try_vec_grow(st, st.size() + 2)) return false;
            st.push_back(second); st.push_back(first);
        }
    }
    return true;
}
/* the whole size of t's data; 0: too large */
uint64_t region_data_size(const RTree &t, DWORD *children)
{
    uint64_t sz = 16;
    DWORD ch = 0;
    bool ok = prefix_walk(t, [&](const RNode *n) {
        switch (n->kind) {
        case RN_COMBINE: sz += 4; ch += 2; break;
        case RN_RECT: sz += 20; break;
        case RN_PATH: sz += 8 + path_data_size(n->path); break;
        default: sz += 4; break;
        }
    });
    if (!ok || sz > 0x7fffffff) return 0;
    if (children) *children = ch;
    return sz;
}
struct RgnWriter {
    BYTE *chunk = nullptr;
    size_t cap = 0, used = 0, dst_off = 0;
    BYTE *dst = nullptr;
    DWORD crc = 0;
    bool emit = false, hash = false, ok = true;
    void flush()
    {
        if (!used) return;
        if (hash) crc = tt_crc32_update(crc, chunk, used);
        if (emit && ok) {
            if (!tt_poke_copy(dst + dst_off, chunk, used)) ok = false;
            else dst_off += used;
        }
        used = 0;
    }
    void bytes(const void *p, size_t n)
    {
        const BYTE *s = (const BYTE *)p;
        while (n && ok) {
            size_t take = std::min(n, cap - used);
            memcpy(chunk + used, s, take);
            used += take; s += take; n -= take;
            if (used == cap && (emit || hash)) flush();
        }
    }
    void zeros(size_t n)
    {
        static const BYTE z[16] = {};
        while (n && ok) { size_t take = std::min(n, sizeof(z)); bytes(z, take); n -= take; }
    }
    void u32(DWORD v) { bytes(&v, 4); }
    void f32(REAL v) { bytes(&v, 4); }
};
}
static WINAPI GpStatus tt_GdipGetRegionDataSize(GpRegion *r, UINT *size)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !size || !tt_mem_writable(size, sizeof(*size))) return InvalidParameter;
    uint64_t sz = region_data_size(r->t, nullptr);
    if (!sz) return OutOfMemory;
    return tt_poke(size, (UINT)sz) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetRegionData(GpRegion *r, BYTE *buf, UINT size, UINT *needed)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !buf || !size) return InvalidParameter;
    if (needed && !tt_mem_writable(needed, sizeof(*needed))) return InvalidParameter;
    DWORD children = 0;
    uint64_t sz = region_data_size(r->t, &children);
    if (!sz) return OutOfMemory;
    if (size < sz) {
        if (needed && !tt_poke(needed, size)) return InvalidParameter;
        return InsufficientBuffer;   /* Windows reports the size given */
    }
    if (!tt_mem_writable(buf, (size_t)sz)) return InvalidParameter;
    size_t cap = (size_t)std::min<uint64_t>(sz, 65536u);
    BYTE *chunk = (BYTE *)malloc(cap);
    if (!chunk) return OutOfMemory;
    auto emit_body = [&](RgnWriter &w) -> bool {
        w.u32(RGN_VERSION); w.u32(children);
        bool walked = prefix_walk(r->t, [&](const RNode *n) {
            if (!w.ok) return;
            switch (n->kind) {
            case RN_COMBINE: w.u32((DWORD)(!n->swapped ? n->op : n->op == CombineModeExclude ? CombineModeComplement :
                                           n->op == CombineModeComplement ? CombineModeExclude : n->op)); break;
            case RN_RECT: w.u32(RGNDATA_RECT); w.f32(n->rc.X); w.f32(n->rc.Y); w.f32(n->rc.Width); w.f32(n->rc.Height); break;
            case RN_EMPTY: w.u32(RGNDATA_EMPTY); break;
            case RN_INFINITE: w.u32(RGNDATA_INFINITE); break;
            case RN_PATH: {
                const GpPath &p = n->path;
                DWORD cnt = (DWORD)p.pts.size(), psz = (DWORD)path_data_size(p);
                bool c16 = int16_path(p);
                w.u32(RGNDATA_PATH); w.u32(psz);
                w.u32(RGN_VERSION); w.u32(cnt);
                w.u32((c16 ? (DWORD)PATH_COMPRESSED : 0) | (p.fill == FillModeWinding ? (DWORD)PATH_WINDING : 0));
                for (const GpPointF &q : p.pts) {
                    if (c16) { int16_t xy[2] = { (int16_t)q.X, (int16_t)q.Y }; w.bytes(xy, 4); }
                    else { w.f32(q.X); w.f32(q.Y); }
                }
                if (cnt) w.bytes(p.types.data(), cnt);
                size_t written_p = 12 + (size_t)cnt * (c16 ? 4 : 8) + cnt;
                if (psz > written_p) w.zeros(psz - written_p);
                break;
            }
            }
        });
        if (!walked) return false;
        if (w.emit || w.hash) w.flush();
        return true;
    };
    bool write_ok = true;
    if (sz <= 65536u) {
        RgnWriter w; w.chunk = chunk; w.cap = cap;
        w.u32((DWORD)sz - 8); w.u32(0);
        if (!emit_body(w)) { free(chunk); return OutOfMemory; }
        DWORD crc = tt_crc32(chunk + 8, (size_t)sz - 8);
        memcpy(chunk + 4, &crc, 4);
        write_ok = tt_poke_copy(buf, chunk, (size_t)sz);
    } else {
        RgnWriter h; h.chunk = chunk; h.cap = cap; h.hash = true;
        if (!emit_body(h)) { free(chunk); return OutOfMemory; }
        RgnWriter w; w.chunk = chunk; w.cap = cap; w.dst = buf; w.emit = true;
        w.u32((DWORD)sz - 8); w.u32(h.crc);
        if (!emit_body(w)) { free(chunk); return OutOfMemory; }
        write_ok = w.ok;
    }
    free(chunk);
    if (!write_ok) return InvalidParameter;
    if (needed && !tt_poke(needed, (UINT)sz)) return InvalidParameter;
    return Ok;
}
/* parses Windows' region data (iteratively: the data decides the depth) */
static GpStatus parse_region_data(const BYTE *d, size_t n, RTree &out)
{
    DWORD hdr[4];
    if (n < 16) return InvalidParameter;
    memcpy(hdr, d, 16);
    if ((hdr[2] & 0xfffff000) != 0xdbc01000) return InvalidParameter;
    if (hdr[0] < 8) return InvalidParameter;   /* the data's size must cover its header, or n - pos underflows */
    if ((uint64_t)hdr[0] + 8 < n) n = (size_t)hdr[0] + 8;   /* the data's own size, when smaller than the buffer */
    size_t pos = 16;
    auto get32 = [&](DWORD &v) { if (n - pos < 4) return false; memcpy(&v, d + pos, 4); pos += 4; return true; };
    auto getf = [&](REAL &v) { DWORD u; if (!get32(u)) return false; memcpy(&v, &u, 4); return isfinite(v) != 0; };
    struct Frame { int op; RTree left; bool has_left; };
    std::vector<Frame> st;
    for (;;) {
        DWORD type;
        if (!get32(type)) return InvalidParameter;
        RTree leaf;
        if (type >= CombineModeIntersect && type <= CombineModeComplement) {
            if (st.size() >= RGNDATA_NODES) return InvalidParameter;
            if (!tt::try_vec_grow(st, st.size() + 1)) return OutOfMemory;
            st.push_back({ (int)type, nullptr, false });
            continue;
        }
        switch (type) {
        case RGNDATA_RECT: {
            REAL r[4];
            for (REAL &v : r) if (!getf(v)) return InvalidParameter;
            leaf = rn_rect(r[0], r[1], r[2], r[3]);
            break;
        }
        case RGNDATA_EMPTY: leaf = rn_empty(); break;
        case RGNDATA_INFINITE: leaf = rn_infinite(); break;
        case RGNDATA_PATH: {
            DWORD psz, ver, cnt, flags;
            if (!get32(psz) || psz > n - pos || psz < 12) return InvalidParameter;
            size_t end = pos + psz;
            if (!get32(ver) || !get32(cnt) || !get32(flags) || (ver & 0xfffff000) != 0xdbc01000 || (flags & PATH_RELATIVE)) return InvalidParameter;
            if (!cnt) return GenericError;   /* Windows makes no region of an empty path (Wine gdiplus:region) */
            size_t ps = flags & PATH_COMPRESSED ? 4 : 8;
            if (cnt > (end - pos) / (ps + 1)) return InvalidParameter;
            GpPath p;
            p.fill = (flags & PATH_WINDING) ? FillModeWinding : FillModeAlternate;
            size_t pts_bytes = 0, total_bytes = 0;
            if ((size_t)cnt > p.pts.max_size() || (size_t)cnt > p.types.max_size() ||
                !tt::checked_mul((size_t)cnt, sizeof(GpPointF), &pts_bytes) ||
                !tt::checked_add(pts_bytes, (size_t)cnt, &total_bytes) ||
                !tt::try_alloc_probe(total_bytes))
                return OutOfMemory;
            p.pts.resize(cnt);
            for (DWORD i = 0; i < cnt; i++) {
                if (ps == 4) { int16_t xy[2]; memcpy(xy, d + pos, 4); p.pts[i] = { (REAL)xy[0], (REAL)xy[1] }; pos += 4; }
                else if (!getf(p.pts[i].X) || !getf(p.pts[i].Y)) return InvalidParameter;
            }
            if (!tt::try_alloc_probe(cnt)) return OutOfMemory;
            p.types.assign(d + pos, d + pos + cnt);
            pos = end;
            if (cnt && path_types_valid(p.types.data(), (INT)cnt)) {
                p.types[0] = (BYTE)((p.types[0] & ~PathPointTypePathTypeMask) | PathPointTypeStart);
            } else {   /* like GdipCreatePath2: an invalid sequence gives an empty path */
                p.pts.clear(); p.types.clear();
            }
            leaf = rn_path_move(std::move(p));
            break;
        }
        default: return InvalidParameter;
        }
        if (!leaf) return OutOfMemory;
        /* a complete operand: the left one of its combine, or with the left one done, the combine itself */
        for (;;) {
            if (st.empty()) { out = std::move(leaf); return Ok; }
            Frame &f = st.back();
            if (!f.has_left) { f.left = std::move(leaf); f.has_left = true; break; }
            leaf = rn_combine(f.left, leaf, f.op, true);
            if (!leaf) return OutOfMemory;
            st.pop_back();
        }
    }
}
static WINAPI GpStatus tt_GdipCreateRegionRgnData(const BYTE *d, INT size, GpRegion **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!d || !out || size <= 0 || !tt_mem_readable(d, (size_t)size) || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    BYTE sbo[4096];
    std::vector<BYTE> heap;
    BYTE *copy = sbo;
    if ((size_t)size > sizeof(sbo)) {
        if (!tt::try_vec_grow(heap, (size_t)size)) return OutOfMemory;
        heap.resize((size_t)size);
        copy = heap.data();
    }
    if (!tt_peek_copy(copy, d, (size_t)size)) return InvalidParameter;
    RTree t;
    GpStatus st = parse_region_data(copy, (size_t)size, t);
    if (st != Ok) return st;
    return reg_region(new (std::nothrow) GpRegion{ t }, out);
}
static WINAPI GpStatus tt_GdipGetRegionHRgn(GpRegion *r, GpGraphics *g, HANDLE *out)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    HANDLE h = nullptr;
    {
        GP_LOCK(g);
        if (!r->t) return OutOfMemory;
        if (r->t->kind != RN_INFINITE) {   /* Windows: an infinite region has no HRGN */
            Bands b;
            rasterise(r->t, graphics_matrix(g), inf_win, b);
            size_t nrects = 0;
            for (const Bands::Band &bd : b.b) {
                if (!tt::checked_add(nrects, (size_t)bd.n, &nrects)) return OutOfMemory;
            }
            size_t rbytes = 0, total_bytes = 0;
            if (nrects > UINT32_MAX ||
                !tt::checked_mul(nrects, sizeof(RECT_), &rbytes) ||
                !tt::checked_add(sizeof(RgnHdr), rbytes, &total_bytes) ||
                total_bytes > UINT32_MAX)
                return OutOfMemory;
            GuestBuf buf;
            if (!buf.alloc(total_bytes)) return OutOfMemory;
            RECT_ bound = { 0, 0, 0, 0 };
            BYTE *dst = buf.p + sizeof(RgnHdr);
            bool first = true;
            for (const Bands::Band &bd : b.b)
                for (UINT i = 0; i < bd.n; i++) {
                    RECT_ rc = { b.xs[bd.first + 2 * i], bd.y0, b.xs[bd.first + 2 * i + 1], bd.y1 };
                    if (first) { bound = rc; first = false; }
                    else { bound.left = std::min(bound.left, rc.left); bound.top = std::min(bound.top, rc.top); bound.right = std::max(bound.right, rc.right); bound.bottom = std::max(bound.bottom, rc.bottom); }
                    memcpy(dst, &rc, sizeof(rc));
                    dst += sizeof(rc);
                }
            RgnHdr hdr = { sizeof(RgnHdr), 1 /* RDH_RECTANGLES */, (DWORD)nrects, (DWORD)rbytes, bound };
            memcpy(buf.p, &hdr, sizeof hdr);
            const RgnApi &f = rgn_api();
            h = f.ExtCreateRegion ? f.ExtCreateRegion(nullptr, (DWORD)total_bytes, buf.p) : nullptr;
            if (!h) return OutOfMemory;
        }
    }
    if (!tt_poke(out, h)) {
        if (h) ((BOOL (WINAPI *)(HANDLE))gp_api("gdi32", "DeleteObject"))(h);
        return InvalidParameter;
    }
    return Ok;
}
static WINAPI GpStatus tt_GdipTransformRegion(GpRegion *r, GpMatrix *m)
{
    if (!gp_obj_valid(r, GP_KIND_REGION) || !gp_obj_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    RTree t = rn_transform(r->t, *m);
    if (!t) return OutOfMemory;
    r->t = std::move(t);
    return Ok;
}
static WINAPI GpStatus tt_GdipTranslateRegion(GpRegion *r, REAL dx, REAL dy)
{
    if (!gp_obj_valid(r, GP_KIND_REGION)) return InvalidParameter;
    GpMatrix m;
    m.m[4] = dx; m.m[5] = dy;
    RTree t = rn_transform(r->t, m);
    if (!t) return OutOfMemory;
    r->t = std::move(t);
    return Ok;
}
static WINAPI GpStatus tt_GdipTranslateRegionI(GpRegion *r, INT dx, INT dy) { return tt_GdipTranslateRegion(r, (REAL)dx, (REAL)dy); }
static WINAPI GpStatus tt_GdipFillRegion(GpGraphics *g, GpBrush *b, GpRegion *r)
{
    if (!g || !b || !r) return InvalidParameter;
    GP_LOCK(g);
    if (!gp_obj_valid(b, GP_KIND_BRUSH) || !gp_obj_valid(r, GP_KIND_REGION)) return InvalidParameter;
    if (meta_is_recording(g)) { meta_rec_fill_region(g, b, r); return Ok; }
    INT win[4];
    if (!target_rect(g, win)) return Ok;
    Bands bands;
    REAL shift = centre_shift(g) - 0.5f;
    GpMatrix m = device_matrix(g);
    m.m[4] += shift; m.m[5] += shift;
    rasterise(r->t, m, win, bands);
    return fill_bands(g, bands, b);
}

/* ================================================================== the Graphics clip */
static GpStatus set_clip(GpGraphics *g, const RTree &dev, INT mode)
{
    if (!mode_ok(mode)) return InvalidParameter;
    if (!dev) return OutOfMemory;
    GP_LOCK(g);
    RTree cur = g->st.clip ? g->st.clip : rn_infinite();
    RTree t = rn_combine(cur, dev, mode);
    if (g->st.base_clip) t = rn_combine(t, g->st.base_clip, CombineModeIntersect);   /* inside a container */
    if (!t) return OutOfMemory;
    g->st.clip = t->kind == RN_INFINITE ? nullptr : t;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetClipRect(GpGraphics *g, REAL x, REAL y, REAL w, REAL h, INT mode)
{
    if (!g) return InvalidParameter;
    GP_LOCK(g);   /* the device matrix too is read under the lock */
    GpStatus st = set_clip(g, rn_transform(rn_rect(x, y, w, h), device_matrix(g)), mode);
    if (st == Ok && meta_is_emfplus(g)) { GpRectF r = { x, y, w, h }; meta_rec_clip_rect(g, &r, mode); }
    return st;
}
static WINAPI GpStatus tt_GdipSetClipRectI(GpGraphics *g, INT x, INT y, INT w, INT h, INT mode) { return tt_GdipSetClipRect(g, (REAL)x, (REAL)y, (REAL)w, (REAL)h, mode); }
static WINAPI GpStatus tt_GdipSetClipPath(GpGraphics *g, GpPath *p, INT mode)
{
    if (!g || !p) return InvalidParameter;
    GP_LOCK(g);
    if (!gp_obj_valid(p, GP_KIND_PATH)) return InvalidParameter;
    GpStatus st = set_clip(g, rn_transform(rn_path(*p), device_matrix(g)), mode);
    if (st == Ok && meta_is_emfplus(g)) meta_rec_clip_path(g, p, mode);
    return st;
}
static WINAPI GpStatus tt_GdipSetClipRegion(GpGraphics *g, GpRegion *r, INT mode)
{
    if (!g || !r) return InvalidParameter;
    GP_LOCK(g);
    if (!gp_obj_valid(r, GP_KIND_REGION)) return InvalidParameter;
    GpStatus st = set_clip(g, rn_transform(r->t, device_matrix(g)), mode);
    if (st == Ok && meta_is_emfplus(g)) meta_rec_clip_region(g, r, mode);
    return st;
}
/* an HRGN is in device pixels already */
static WINAPI GpStatus tt_GdipSetClipHrgn(GpGraphics *g, HANDLE h, INT mode)
{
    if (!g || !h) return InvalidParameter;
    GP_LOCK(g);
    GpStatus st;
    RTree t = from_hrgn(h, &st);
    if (st != Ok) return st;
    return set_clip(g, t, mode);
}
static WINAPI GpStatus tt_GdipSetClipGraphics(GpGraphics *g, GpGraphics *src, INT mode)
{
    if (!g || !src) return InvalidParameter;
    /* both Graphics are locked (Windows): another thread's SetClip on src must not race the copy of its clip */
    GP_LOCK(g);
    gp::GraphicsLock ls(src);   /* nests when src is g */
    if (!ls.ok) return ls.err;
    return set_clip(g, src->st.clip ? src->st.clip : rn_infinite(), mode);
}
static WINAPI GpStatus tt_GdipResetClip(GpGraphics *g) { if (!g) return InvalidParameter; GP_LOCK(g); g->st.clip = g->st.base_clip; if (meta_is_emfplus(g)) meta_rec_reset_clip(g); return Ok; }
/* the clip in world coordinates */
static RTree world_clip(GpGraphics *g)
{
    if (!g->st.clip) return rn_infinite();
    GpMatrix inv;
    if (!invert(device_matrix(g), inv)) return g->st.clip;
    return rn_transform(g->st.clip, inv);
}
static WINAPI GpStatus tt_GdipGetClip(GpGraphics *g, GpRegion *r)
{
    if (!g || !gp_obj_valid(r, GP_KIND_REGION)) return InvalidParameter;
    GP_LOCK(g);
    RTree t = world_clip(g);
    if (!t) return OutOfMemory;
    r->t = std::move(t);
    return Ok;
}
static WINAPI GpStatus tt_GdipGetClipBounds(GpGraphics *g, GpRectF *out)
{
    if (!g || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpRectF rc{};
    {
        GP_LOCK(g);
        RTree t = world_clip(g);
        if (!t) return OutOfMemory;
        if (!rn_bounds(t, &rc)) rc = {};
    }
    if (!tt_poke_copy(out, &rc, sizeof(rc))) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetClipBoundsI(GpGraphics *g, GpRect *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpRectF f;
    GpStatus st = tt_GdipGetClipBounds(g, &f);
    if (st == Ok) {
        GpRect rc = { to_int(nearbyint(f.X)), to_int(nearbyint(f.Y)), to_int(nearbyint(f.Width)), to_int(nearbyint(f.Height)) };
        if (!tt_poke_copy(out, &rc, sizeof(rc))) return InvalidParameter;
    }
    return st;
}
/* the target rectangle intersected with the clip, in world coordinates */
static WINAPI GpStatus tt_GdipGetVisibleClipBounds(GpGraphics *g, GpRectF *out)
{
    if (!g || !out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpRectF rc{};
    {
        GP_LOCK(g);
        if (meta_is_recording(g)) {
            if (!g->st.clip) {
                rc = { (REAL)RGN_INF_MIN, (REAL)RGN_INF_MIN, (REAL)(RGN_INF_MAX - RGN_INF_MIN), (REAL)(RGN_INF_MAX - RGN_INF_MIN) };
            } else {
                RTree wc = world_clip(g);
                if (!wc) return OutOfMemory;
                if (!rn_bounds(wc, &rc)) rc = {};
            }
        } else {
            INT win[4];
            if (target_rect(g, win)) {
                RTree t = rn_combine(rn_rect((REAL)win[0], (REAL)win[1], (REAL)(win[2] - win[0]), (REAL)(win[3] - win[1])),
                                     g->st.clip ? g->st.clip : rn_infinite(), CombineModeIntersect);
                if (!t) return OutOfMemory;
                GpRectF d;
                GpMatrix inv;
                if (rn_bounds(t, &d) && invert(device_matrix(g), inv)) {
                    GpPointF c[4] = { xf(inv, d.X, d.Y), xf(inv, d.X + d.Width, d.Y), xf(inv, d.X, d.Y + d.Height), xf(inv, d.X + d.Width, d.Y + d.Height) };
                    REAL x0 = c[0].X, y0 = c[0].Y, x1 = x0, y1 = y0;
                    for (const GpPointF &p : c) { x0 = std::min(x0, p.X); y0 = std::min(y0, p.Y); x1 = std::max(x1, p.X); y1 = std::max(y1, p.Y); }
                    rc = { x0, y0, x1 - x0, y1 - y0 };
                }
            }
        }
    }
    if (!tt_poke_copy(out, &rc, sizeof(rc))) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetVisibleClipBoundsI(GpGraphics *g, GpRect *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpRectF f;
    GpStatus st = tt_GdipGetVisibleClipBounds(g, &f);
    if (st == Ok) {
        GpRect rc = { to_int(nearbyint(f.X)), to_int(nearbyint(f.Y)), to_int(nearbyint(f.Width)), to_int(nearbyint(f.Height)) };
        if (!tt_poke_copy(out, &rc, sizeof(rc))) return InvalidParameter;
    }
    return st;
}
static WINAPI GpStatus tt_GdipIsClipEmpty(GpGraphics *g, BOOL *res)
{
    if (!g || !res || !tt_mem_writable(res, sizeof(*res))) return InvalidParameter;
    BOOL ans = FALSE;
    {
        GP_LOCK(g);
        ans = g->st.clip && rn_is_empty(g->st.clip, GpMatrix(), inf_win);
    }
    return tt_poke(res, ans) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipIsVisibleClipEmpty(GpGraphics *g, BOOL *res)
{
    if (!g || !res || !tt_mem_writable(res, sizeof(*res))) return InvalidParameter;
    BOOL ans = FALSE;
    {
        GP_LOCK(g);
        INT win[4];
        if (!target_rect(g, win)) {
            ans = TRUE;
        } else {
            const Bands *cb = clip_bands(g, win);
            ans = cb && cb->empty();
        }
    }
    return tt_poke(res, ans) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipTranslateClip(GpGraphics *g, REAL dx, REAL dy)
{
    if (!g) return InvalidParameter;
    GP_LOCK(g);
    if (meta_is_emfplus(g)) meta_rec_offset_clip(g, dx, dy);
    if (!g->st.clip) return Ok;
    GpMatrix dm = device_matrix(g), m;
    m.m[4] = dx * dm.m[0] + dy * dm.m[2]; m.m[5] = dx * dm.m[1] + dy * dm.m[3];   /* world units */
    RTree t = rn_transform(g->st.clip, m);
    if (!t) return OutOfMemory;
    g->st.clip = std::move(t);
    return Ok;
}
static WINAPI GpStatus tt_GdipTranslateClipI(GpGraphics *g, INT dx, INT dy) { return tt_GdipTranslateClip(g, (REAL)dx, (REAL)dy); }
static WINAPI GpStatus tt_GdipIsVisiblePoint(GpGraphics *g, REAL x, REAL y, BOOL *res)
{
    if (!g || !res || !tt_mem_writable(res, sizeof(*res))) return InvalidParameter;
    BOOL ans = FALSE;
    {
        GP_LOCK(g);
        GpPointF p = xf(device_matrix(g), x, y);
        INT px[4], win[4];
        if (round_pt(p.X, p.Y, px) && target_rect(g, win) &&
            px[0] >= win[0] && px[0] < win[2] && px[1] >= win[1] && px[1] < win[3]) {
            Bands b;
            rasterise(g->st.clip, GpMatrix(), px, b);
            ans = !b.empty();
        }
    }
    return tt_poke(res, ans) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipIsVisiblePointI(GpGraphics *g, INT x, INT y, BOOL *res) { return tt_GdipIsVisiblePoint(g, (REAL)x, (REAL)y, res); }
static WINAPI GpStatus tt_GdipIsVisibleRect(GpGraphics *g, REAL x, REAL y, REAL w, REAL h, BOOL *res)
{
    if (!g || !res || !tt_mem_writable(res, sizeof(*res))) return InvalidParameter;
    BOOL ans = FALSE;
    {
        GP_LOCK(g);
        GpMatrix dm = device_matrix(g);
        INT win[4];
        if (target_rect(g, win)) {
            Bands rb;
            RTree rt = rn_transform(rn_rect(x, y, w, h), dm);
            if (!rt) return OutOfMemory;
            rasterise(rt, GpMatrix(), win, rb);
            if (!rb.empty()) {
                if (!g->st.clip) {
                    ans = TRUE;
                } else {
                    Bands cb, both;
                    rasterise(g->st.clip, GpMatrix(), win, cb);
                    band_op(rb, cb, CombineModeIntersect, both);
                    ans = !both.empty();
                }
            }
        }
    }
    return tt_poke(res, ans) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipIsVisibleRectI(GpGraphics *g, INT x, INT y, INT w, INT h, BOOL *res) { return tt_GdipIsVisibleRect(g, (REAL)x, (REAL)y, (REAL)w, (REAL)h, res); }

TT_EXPORTS("gdiplus", gdiplus_region,
    TT_X(GdipCreateRegion), TT_X(GdipCreateRegionRect), TT_X(GdipCreateRegionRectI), TT_X(GdipCreateRegionPath), TT_X(GdipCreateRegionHrgn),
    TT_X(GdipCloneRegion), TT_X(GdipDeleteRegion), TT_X(GdipSetInfinite), TT_X(GdipSetEmpty),
    TT_X(GdipCombineRegionRect), TT_X(GdipCombineRegionRectI), TT_X(GdipCombineRegionPath), TT_X(GdipCombineRegionRegion),
    TT_X(GdipGetRegionBounds), TT_X(GdipGetRegionBoundsI), TT_X(GdipIsEmptyRegion), TT_X(GdipIsInfiniteRegion), TT_X(GdipIsEqualRegion),
    TT_X(GdipIsVisibleRegionPoint), TT_X(GdipIsVisibleRegionPointI), TT_X(GdipIsVisibleRegionRect), TT_X(GdipIsVisibleRegionRectI),
    TT_X(GdipGetRegionScansCount), TT_X(GdipGetRegionScans), TT_X(GdipGetRegionScansI), TT_X(GdipGetRegionHRgn),
    TT_X(GdipGetRegionDataSize), TT_X(GdipGetRegionData), TT_X(GdipCreateRegionRgnData),
    TT_X(GdipTransformRegion), TT_X(GdipTranslateRegion), TT_X(GdipTranslateRegionI), TT_X(GdipFillRegion),
    TT_X(GdipSetClipRect), TT_X(GdipSetClipRectI), TT_X(GdipSetClipPath), TT_X(GdipSetClipRegion), TT_X(GdipSetClipHrgn),
    TT_X(GdipSetClipGraphics), TT_X(GdipResetClip), TT_X(GdipGetClip), TT_X(GdipGetClipBounds), TT_X(GdipGetClipBoundsI),
    TT_X(GdipGetVisibleClipBounds), TT_X(GdipGetVisibleClipBoundsI), TT_X(GdipIsClipEmpty), TT_X(GdipIsVisibleClipEmpty),
    TT_X(GdipTranslateClip), TT_X(GdipTranslateClipI), TT_X(GdipIsVisiblePoint), TT_X(GdipIsVisiblePointI),
    TT_X(GdipIsVisibleRect), TT_X(GdipIsVisibleRectI))
