/*
 * Direct2D (d2d1.dll): boolean operations on filled outlines, for ID2D1Geometry::CombineWithGeometry,
 * Outline, CompareWithGeometry and Tessellate.
 *
 * 1. The points go onto an integer grid (51 bits, far finer than the floats they come from), where every
 *    orientation test is exact: no epsilons, the same result on x64 and i386.
 * 2. Edges that cross, touch or overlap are cut until they meet only in end points. A crossing is rounded to
 *    the grid, which can make new ones, so this repeats until a round finds nothing (two or three rounds).
 * 3. A sweep in x gives each edge the winding numbers of both operands on its two sides. The edges with the
 *    result on exactly one side are its boundary; following them around gives simple loops, holes turning
 *    the other way.
 * 4. Triangles: a second sweep adds diagonals between points of the boundary until no area has a notch to the
 *    left or right (x-monotone pieces), and each piece is cut from left to right.
 * Outlines that would need too many pieces or comparisons (the crossings grow with the square of the input)
 * fail with E_OUTOFMEMORY.
 * Design: docs/arch/graphics.md, "Direct2D".
 */
#include "d2d1.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <set>
#include <string.h>
#include <type_traits>

namespace d2d {
namespace {
constexpr int GRID_BITS = 50;
constexpr int64_t GRID_MAX = 1LL << GRID_BITS;
constexpr size_t MAX_PIECES = MAX_CLIP_POINTS;   /* edges after cutting */
constexpr uint64_t MAX_WORK = 1ull << 30;        /* about a second */
constexpr int MAX_ROUNDS = 64;
constexpr uint32_t NONE = ~0u;
constexpr UINT32 REVERSE_EXCLUDE = 4;            /* besides D2D1_COMBINE_MODE: the second without the first */

/* Stack-buffered small vector with fallible tt::try_vec_grow heap fallback (-fno-exceptions safe). */
template <typename T, size_t N>
class SmallBuf {
    static_assert(std::is_trivially_copyable_v<T>);
    T inline_[N];
    std::vector<T> heap_;
    size_t n_ = 0;
    bool on_heap_ = false;
public:
    T *data() { return on_heap_ ? heap_.data() : inline_; }
    const T *data() const { return on_heap_ ? heap_.data() : inline_; }
    size_t size() const { return on_heap_ ? heap_.size() : n_; }
    bool empty() const { return size() == 0; }
    T *begin() { return data(); }
    T *end() { return data() + size(); }
    const T *begin() const { return data(); }
    const T *end() const { return data() + size(); }
    T &operator[](size_t i) { return data()[i]; }
    const T &operator[](size_t i) const { return data()[i]; }
    T &back() { return data()[size() - 1]; }
    const T &back() const { return data()[size() - 1]; }
    void clear() { if (on_heap_) heap_.clear(); else n_ = 0; }
    void pop_back() { if (on_heap_) heap_.pop_back(); else n_--; }
    void shrink(size_t want) { if (on_heap_) heap_.resize(want); else n_ = want; }
    void release() { std::vector<T>().swap(heap_); n_ = 0; on_heap_ = false; }

    bool reserve(size_t want)
    {
        if (!on_heap_ && want <= N) return true;
        if (!on_heap_) {
            if (!tt::try_vec_grow(heap_, want)) return false;
            heap_.resize(n_);
            if (n_) memcpy(heap_.data(), inline_, n_ * sizeof(T));
            on_heap_ = true;
            return true;
        }
        return tt::try_vec_grow(heap_, want);
    }
    bool resize(size_t want)
    {
        size_t cur = size();
        if (want > cur && !reserve(want)) return false;
        if (on_heap_) {
            heap_.resize(want);
        } else {
            if (want > n_) memset(inline_ + n_, 0, (want - n_) * sizeof(T));
            n_ = want;
        }
        return true;
    }
    bool assign(size_t want, T val)
    {
        if (!reserve(want)) return false;
        if (on_heap_) {
            heap_.assign(want, val);
        } else {
            for (size_t i = 0; i < want; i++) inline_[i] = val;
            n_ = want;
        }
        return true;
    }
    bool assign_copy(const T *src, size_t want)
    {
        if (!reserve(want)) return false;
        if (on_heap_) {
            heap_.resize(want);
            if (want) memcpy(heap_.data(), src, want * sizeof(T));
        } else {
            if (want) memcpy(inline_, src, want * sizeof(T));
            n_ = want;
        }
        return true;
    }
    bool push_back(T v)
    {
        if (!on_heap_) {
            if (n_ < N) { inline_[n_++] = v; return true; }
            if (!reserve(n_ + 1)) return false;
        } else if (heap_.size() == heap_.capacity()) {
            if (!tt::try_vec_grow(heap_, heap_.size() + 1)) return false;
        }
        heap_.push_back(v);
        return true;
    }
};

struct GP { int64_t x, y; };
static inline bool operator==(GP a, GP b) { return a.x == b.x && a.y == b.y; }
static inline bool operator<(GP a, GP b) { return a.x != b.x ? a.x < b.x : a.y < b.y; }
static inline GP operator-(GP a, GP b) { return { a.x - b.x, a.y - b.y }; }

/* the sign of a.x * b.y - a.y * b.x; the factors are at most 2^51 */
static int cross_sign(GP a, GP b)
{
    double l = (double)a.x * (double)b.y, r = (double)a.y * (double)b.x, d = l - r;
    if (fabs(d) > (fabs(l) + fabs(r)) * 1e-15) return d > 0 ? 1 : -1;
    /* too close for doubles: in base 2^26 (no 128-bit integers on i386) */
    constexpr int64_t LOW = (1 << 26) - 1;
    int64_t ah = a.x >> 26, al = a.x & LOW, bh = b.y >> 26, bl = b.y & LOW;
    int64_t ch = a.y >> 26, cl = a.y & LOW, dh = b.x >> 26, dl = b.x & LOW;
    int64_t lo = al * bl - cl * dl, mid = ah * bl + al * bh - ch * dl - cl * dh, hi = ah * bh - ch * dh;
    mid += lo >> 26;
    hi += mid >> 26;
    if (hi) return hi > 0 ? 1 : -1;
    return (mid & LOW) | (lo & LOW) ? 1 : 0;
}
/* > 0: c lies left of a -> b (above it for a < b; "above" is towards larger y) */
static inline int orient(GP a, GP b, GP c) { return cross_sign(b - a, c - a); }

/* a piece of outline, a < b; w: how often each operand's outline runs a -> b minus b -> a */
struct Seg { GP a, b; int w[2]; bool fresh; };
/* the same between numbered points (in the order of operator<); below: the winding numbers under it */
struct Edge { uint32_t u, v; int w[2], below[2]; };
struct DirEdge { uint32_t from, to; };   /* the result lies on its left */

struct Arrangement {
    SmallBuf<Seg, 32> segs;
    SmallBuf<GP, 64> pt;
    SmallBuf<Edge, 32> edges;
    bool nonzero[2] = { true, true };
    double scale = 1;        /* grid units per unit */
    float huge = 0;          /* what the grid's border stands for, when coordinates had to be cut off */
    uint64_t work = 0;

    HRESULT build(const Filled *const in[2]);
    HRESULT boundary(UINT32 mode, SmallBuf<DirEdge, 64> &out) const;
    Pt to_float(GP p) const
    {
        auto f = [&](int64_t v) { return huge && (v == GRID_MAX || v == -GRID_MAX) ? copysignf(huge, (float)v) : (float)((double)v / scale); };
        return { f(p.x), f(p.y) };
    }

private:
    HRESULT load(const Filled *const in[2]);
    bool add(GP a, GP b, int wa, int wb, bool fresh)
    {
        if (a == b) return true;
        return b < a ? segs.push_back({ b, a, { -wa, -wb }, fresh }) : segs.push_back({ a, b, { wa, wb }, fresh });
    }
    void merge();
    HRESULT cut(bool *changed);
    HRESULT number();
};

/* visits the points from left to right. visit(point, lo, ends, n_ends, starts, n_starts): the edges that end
 * and start there (starts from the lowest to the highest) and the edge directly below all of them (NONE: none) */
template <class PtBuf, class EdgeBuf, class F>
static HRESULT sweep(const PtBuf &pt, const EdgeBuf &edges, F visit)
{
    auto below = [&](uint32_t i, uint32_t j) {
        if (i == j) return false;
        const Edge &e = edges[i], &f = edges[j];
        int s = e.u == f.u ? 0 : e.u < f.u ? orient(pt[e.u], pt[e.v], pt[f.u]) : -orient(pt[f.u], pt[f.v], pt[e.u]);
        if (!s) s = e.u <= f.u ? orient(pt[e.u], pt[e.v], pt[f.v]) : -orient(pt[f.u], pt[f.v], pt[e.v]);
        return s ? s > 0 : i < j;
    };
    SmallBuf<uint32_t, 64> ends, end0, fill, starts;
    if (!ends.resize(edges.size()) || !end0.resize(pt.size() + 1)) return E_OUTOFMEMORY;
    for (const Edge &e : edges) end0[e.v + 1]++;
    for (size_t i = 1; i < end0.size(); i++) end0[i] += end0[i - 1];
    if (!fill.assign_copy(end0.data(), end0.size())) return E_OUTOFMEMORY;
    for (uint32_t i = 0; i < edges.size(); i++) ends[fill[edges[i].v]++] = i;

    if (edges.size() <= 32) {
        /* Small-edge fast path: sorted stack array avoids std::set heap nodes completely. */
        uint32_t act[32];
        size_t n_act = 0;
        auto find_act = [&](uint32_t edge) -> size_t {
            for (size_t k = 0; k < n_act; k++) if (act[k] == edge) return k;
            return n_act;
        };
        auto under = [&](uint32_t edge) -> uint32_t {
            size_t k = find_act(edge);
            return (k == 0 || k >= n_act) ? NONE : act[k - 1];
        };
        uint32_t next = 0;
        for (uint32_t v = 0; v < pt.size(); v++) {
            const uint32_t *e = ends.data() + end0[v];
            uint32_t ne = end0[v + 1] - end0[v], lo = NONE;
            for (uint32_t i = 0; i < ne; i++) {
                uint32_t b = under(e[i]);
                if (b == NONE || edges[b].v != v) lo = b;
            }
            for (uint32_t i = 0; i < ne; i++) {
                size_t k = find_act(e[i]);
                if (k < n_act) {
                    if (k + 1 < n_act) memmove(act + k, act + k + 1, (n_act - k - 1) * sizeof(uint32_t));
                    n_act--;
                }
            }
            starts.clear();
            while (next < edges.size() && edges[next].u == v) {
                if (!starts.push_back(next++)) return E_OUTOFMEMORY;
            }
            for (uint32_t s : starts) {
                size_t pos = (size_t)(std::lower_bound(act, act + n_act, s, below) - act);
                if (pos < n_act) memmove(act + pos + 1, act + pos, (n_act - pos) * sizeof(uint32_t));
                act[pos] = s;
                n_act++;
            }
            if (!starts.empty()) lo = under(starts[0]);
            if (!visit(v, lo, e, ne, starts.data(), (uint32_t)starts.size())) return E_OUTOFMEMORY;
        }
        return S_OK;
    }

    std::set<uint32_t, decltype(below)> active(below);
    std::vector<decltype(active.begin())> at;
    if (!tt::try_vec_grow(at, edges.size())) return E_OUTOFMEMORY;
    at.resize(edges.size());
    size_t set_bytes = 0;
    if (!tt::checked_mul(edges.size(), (size_t)64, &set_bytes) || !tt::try_alloc_probe(set_bytes))
        return E_OUTOFMEMORY;
    auto under = [&](uint32_t i) { auto it = at[i]; return it == active.begin() ? NONE : *std::prev(it); };
    uint32_t next = 0;
    for (uint32_t v = 0; v < pt.size(); v++) {
        const uint32_t *e = ends.data() + end0[v];
        uint32_t ne = end0[v + 1] - end0[v], lo = NONE;
        for (uint32_t i = 0; i < ne; i++) {
            uint32_t b = under(e[i]);
            if (b == NONE || edges[b].v != v) lo = b;
        }
        for (uint32_t i = 0; i < ne; i++) active.erase(at[e[i]]);
        starts.clear();
        while (next < edges.size() && edges[next].u == v) {
            if (!starts.push_back(next++)) return E_OUTOFMEMORY;   /* sorted by number() */
        }
        for (uint32_t s : starts) at[s] = active.insert(s).first;
        if (!starts.empty()) lo = under(starts[0]);
        if (!visit(v, lo, e, ne, starts.data(), (uint32_t)starts.size())) return E_OUTOFMEMORY;
    }
    return S_OK;
}

HRESULT Arrangement::load(const Filled *const in[2])
{
    /* coordinates beyond 2^60 stand for "everywhere" (D2D1::InfiniteRect is +-FLT_MAX): if the grid had to
     * span them, everything else would be one point on it. They move to the grid's border. */
    constexpr float FAR = 0x1p60f;
    float all = 0, near = 0;
    size_t n = 0;
    for (int k = 0; k < 2 && in[k]; k++)
        for (const Poly &p : in[k]->polys)
            for (Pt q : p.p) {
                if (!isfinite(q.x) || !isfinite(q.y)) return D2DERR_BAD_NUMBER;
                for (float c : { fabsf(q.x), fabsf(q.y) }) { all = fmaxf(all, c); if (c <= FAR) near = fmaxf(near, c); }
                n++;
            }
    if (n > MAX_PIECES) return E_OUTOFMEMORY;
    int exp = 0;
    frexpf(near, &exp);   /* near < 2^exp */
    if (all > FAR) { huge = all; exp = std::max(exp + 2, 30); }
    scale = ldexp(1, GRID_BITS - exp);
    auto grid = [&](float v) -> int64_t {
        double x = (double)v * scale;
        if (isnan(x)) return 0;
        if (x <= -(double)GRID_MAX) return -GRID_MAX;
        if (x >= (double)GRID_MAX) return GRID_MAX;
        return (int64_t)llrint(x);
    };
    if (!segs.reserve(n)) return E_OUTOFMEMORY;
    for (int k = 0; k < 2 && in[k]; k++) {
        nonzero[k] = in[k]->nonzero;
        for (const Poly &p : in[k]->polys)
            for (size_t i = 0, m = p.p.size(); i < m; i++) {
                Pt a = p.p[i], b = p.p[i + 1 < m ? i + 1 : 0];
                if (!add({ grid(a.x), grid(a.y) }, { grid(b.x), grid(b.y) }, k == 0, k == 1, true))
                    return E_OUTOFMEMORY;
            }
    }
    return S_OK;
}

/* edges on top of each other become one; what cancels out goes away */
void Arrangement::merge()
{
    std::sort(segs.begin(), segs.end(), [](const Seg &a, const Seg &b) { return a.a == b.a ? a.b < b.b : a.a < b.a; });
    size_t o = 0;
    for (size_t i = 0; i < segs.size();) {
        Seg s = segs[i++];
        for (; i < segs.size() && segs[i].a == s.a && segs[i].b == s.b; i++) {
            s.w[0] += segs[i].w[0]; s.w[1] += segs[i].w[1];
            s.fresh |= segs[i].fresh;
        }
        for (int k = 0; k < 2; k++) if (!nonzero[k]) s.w[k] &= 1;
        if (s.w[0] || s.w[1]) segs[o++] = s;
    }
    segs.shrink(o);
}

/* one round: cuts every edge where another one crosses or touches it */
HRESULT Arrangement::cut(bool *changed)
{
    struct Box { int64_t lo, hi, lo2, hi2; uint32_t seg; };
    struct Cut { uint32_t seg; double at; GP p; };
    work += segs.size() * 64;   /* sorting and merging */
    /* sweep along the axis on which the edges are shorter: fewer overlap at a time */
    double sx = 0, sy = 0;
    for (const Seg &s : segs) { sx += (double)(s.b.x - s.a.x); sy += fabs((double)(s.b.y - s.a.y)); }
    bool by_y = sy < sx;
    SmallBuf<Box, 32> box, active;
    if (!box.resize(segs.size())) return E_OUTOFMEMORY;
    for (uint32_t i = 0; i < segs.size(); i++) {
        const Seg &s = segs[i];
        int64_t y0 = std::min(s.a.y, s.b.y), y1 = std::max(s.a.y, s.b.y);
        box[i] = by_y ? Box{ y0, y1, s.a.x, s.b.x, i } : Box{ s.a.x, s.b.x, y0, y1, i };
    }
    std::sort(box.begin(), box.end(), [](const Box &a, const Box &b) { return a.lo < b.lo; });

    SmallBuf<Cut, 32> cuts;
    bool oom = false;
    auto add_cut = [&](uint32_t i, GP p) {
        if (oom) return;
        const Seg &s = segs[i];
        if (p == s.a || p == s.b) return;
        GP d = s.b - s.a, q = p - s.a;
        if (!cuts.push_back({ i, (double)d.x * (double)q.x + (double)d.y * (double)q.y, p })) oom = true;
    };
    auto in_box = [](const Seg &s, GP p) {
        return p.x >= s.a.x && p.x <= s.b.x && p.y >= std::min(s.a.y, s.b.y) && p.y <= std::max(s.a.y, s.b.y);
    };
    auto test = [&](uint32_t i, uint32_t j) {
        const Seg &s = segs[i], &t = segs[j];
        int c = orient(s.a, s.b, t.a), d = orient(s.a, s.b, t.b);
        if (c * d > 0) return;
        int a = orient(t.a, t.b, s.a), b = orient(t.a, t.b, s.b);
        if (a * b > 0) return;
        if (a * b < 0 && c * d < 0) {
            GP u = s.b - s.a, v = t.b - t.a, w = t.a - s.a;
            double den = (double)u.x * (double)v.y - (double)u.y * (double)v.x;
            double k = ((double)w.x * (double)v.y - (double)w.y * (double)v.x) / den;
            k = k >= 0 ? fmin(k, 1) : 0;   /* also NaN: so close to parallel that any point will do */
            GP p = { s.a.x + llrint((double)u.x * k), s.a.y + llrint((double)u.y * k) };
            /* the pieces stay in the edges' boxes */
            p.x = std::clamp(p.x, std::max(s.a.x, t.a.x), std::min(s.b.x, t.b.x));
            p.y = std::clamp(p.y, std::max(std::min(s.a.y, s.b.y), std::min(t.a.y, t.b.y)),
                             std::min(std::max(s.a.y, s.b.y), std::max(t.a.y, t.b.y)));
            add_cut(i, p); add_cut(j, p);
            return;
        }
        /* an end point on the other edge */
        if (!c && in_box(s, t.a)) add_cut(i, t.a);
        if (!d && in_box(s, t.b)) add_cut(i, t.b);
        if (!a && in_box(t, s.a)) add_cut(j, s.a);
        if (!b && in_box(t, s.b)) add_cut(j, s.b);
    };
    for (const Box &b : box) {
        bool fresh = segs[b.seg].fresh;
        size_t o = 0;
        work += active.size();
        for (size_t i = 0; i < active.size(); i++) {
            const Box &c = active[i];
            if (c.hi < b.lo) continue;
            if (c.lo2 <= b.hi2 && b.lo2 <= c.hi2 && (fresh || segs[c.seg].fresh)) { work += 16; test(b.seg, c.seg); }
            if (o != i) active[o] = c;
            o++;
        }
        active.shrink(o);
        if (oom || !active.push_back(b)) return E_OUTOFMEMORY;
        if (work > MAX_WORK || segs.size() + cuts.size() > MAX_PIECES) return E_OUTOFMEMORY;
    }
    *changed = !cuts.empty();
    std::sort(cuts.begin(), cuts.end(), [](const Cut &a, const Cut &b) { return a.seg != b.seg ? a.seg < b.seg : a.at < b.at; });
    for (Seg &s : segs) s.fresh = false;
    for (size_t i = 0; i < cuts.size();) {
        uint32_t seg = cuts[i].seg;
        Seg s = segs[seg];
        segs[seg].w[0] = segs[seg].w[1] = 0;   /* its pieces replace it: merge() drops it */
        GP from = s.a;
        for (; i < cuts.size() && cuts[i].seg == seg; i++) {
            if (!add(from, cuts[i].p, s.w[0], s.w[1], true)) return E_OUTOFMEMORY;
            from = cuts[i].p;
        }
        if (!add(from, s.b, s.w[0], s.w[1], true)) return E_OUTOFMEMORY;
    }
    return S_OK;
}

HRESULT Arrangement::number()
{
    size_t pt_cap = 0;
    if (!tt::checked_mul(segs.size(), (size_t)2, &pt_cap) || !pt.reserve(pt_cap)) return E_OUTOFMEMORY;
    for (const Seg &s : segs) {
        if (!pt.push_back(s.a) || !pt.push_back(s.b)) return E_OUTOFMEMORY;
    }
    std::sort(pt.begin(), pt.end());
    pt.shrink((size_t)(std::unique(pt.begin(), pt.end()) - pt.begin()));
    auto id = [&](GP p) { return (uint32_t)(std::lower_bound(pt.begin(), pt.end(), p) - pt.begin()); };
    if (!edges.reserve(segs.size())) return E_OUTOFMEMORY;
    for (const Seg &s : segs) {
        if (!edges.push_back({ id(s.a), id(s.b), { s.w[0], s.w[1] }, { 0, 0 } })) return E_OUTOFMEMORY;
    }
    segs.release();
    std::sort(edges.begin(), edges.end(), [&](const Edge &a, const Edge &b) {
        return a.u != b.u ? a.u < b.u : orient(pt[a.u], pt[a.v], pt[b.v]) > 0;
    });
    return S_OK;
}

HRESULT Arrangement::build(const Filled *const in[2])
{
    HRESULT hr = load(in);
    if (FAILED(hr)) return hr;
    merge();
    bool changed = true;
    for (int round = 0; changed; round++) {
        hr = round < MAX_ROUNDS ? cut(&changed) : E_OUTOFMEMORY;
        if (FAILED(hr)) { TT_FIXME("d2d1: the outlines cross too often to combine them\n"); return hr; }
        if (changed) merge();
    }
    hr = number();
    if (FAILED(hr)) return hr;
    return sweep(pt, edges, [&](uint32_t, uint32_t lo, const uint32_t *, uint32_t, const uint32_t *starts, uint32_t n) {
        for (uint32_t i = 0; i < n; i++) {
            Edge &e = edges[starts[i]];
            uint32_t under = i ? starts[i - 1] : lo;
            for (int k = 0; k < 2 && under != NONE; k++) e.below[k] = edges[under].below[k] + edges[under].w[k];
        }
        return true;
    });
}

/* the edges around the result, its inside on their left */
HRESULT Arrangement::boundary(UINT32 mode, SmallBuf<DirEdge, 64> &out) const
{
    auto in = [&](int a, int b) {
        bool x = nonzero[0] ? a != 0 : a & 1, y = nonzero[1] ? b != 0 : b & 1;
        switch (mode) {
        case D2D1_COMBINE_MODE_UNION: return x || y;
        case D2D1_COMBINE_MODE_INTERSECT: return x && y;
        case D2D1_COMBINE_MODE_XOR: return x != y;
        case REVERSE_EXCLUDE: return y && !x;
        default: return x && !y;
        }
    };
    for (const Edge &e : edges) {
        bool below = in(e.below[0], e.below[1]), above = in(e.below[0] + e.w[0], e.below[1] + e.w[1]);
        if (below != above) {
            if (!out.push_back(above ? DirEdge{ e.u, e.v } : DirEdge{ e.v, e.u })) return E_OUTOFMEMORY;
        }
    }
    return S_OK;
}

/* follows the edges around the areas on their left: loop(points) for each way round. At a point where several
 * loops meet, the next edge is the first one clockwise from the edge that came in, so loops never cross.
 * simple: a loop that comes through a point twice is given as two loops */
template <class PtBuf, class EdgeBuf, class F>
static HRESULT trace(const PtBuf &pt, const EdgeBuf &edges, bool simple, F loop)
{
    struct End { uint32_t at, edge; bool out; };
    SmallBuf<End, 64> ends;
    size_t ends_cap = 0;
    if (!tt::checked_mul(edges.size(), (size_t)2, &ends_cap) || !ends.reserve(ends_cap)) return E_OUTOFMEMORY;
    for (uint32_t i = 0; i < edges.size(); i++) {
        if (!ends.push_back({ edges[i].from, i, true }) || !ends.push_back({ edges[i].to, i, false }))
            return E_OUTOFMEMORY;
    }
    auto dir = [&](const End &e) { return pt[e.out ? edges[e.edge].to : edges[e.edge].from] - pt[e.at]; };
    std::sort(ends.begin(), ends.end(), [&](const End &a, const End &b) {
        if (a.at != b.at) return a.at < b.at;
        GP d = dir(a), e = dir(b);   /* counterclockwise from +x; a diagonal runs both ways: in before out */
        bool dh = d.y < 0 || (d.y == 0 && d.x < 0), eh = e.y < 0 || (e.y == 0 && e.x < 0);
        if (dh != eh) return eh;
        int c = cross_sign(d, e);
        return c ? c > 0 : !a.out && b.out;
    });
    SmallBuf<uint32_t, 64> next;
    if (!next.assign(edges.size(), NONE)) return E_OUTOFMEMORY;
    for (size_t i = 0; i < ends.size();) {
        size_t j = i;
        while (j < ends.size() && ends[j].at == ends[i].at) j++;
        for (size_t k = i; k < j; k++) {
            const End &n = ends[k > i ? k - 1 : j - 1];
            if (!ends[k].out && n.out) next[ends[k].edge] = n.edge;
        }
        i = j;
    }
    SmallBuf<uint8_t, 64> used;
    SmallBuf<uint32_t, 64> pos, chain;
    if (!used.resize(edges.size()) || !pos.assign(simple ? pt.size() : 0, NONE)) return E_OUTOFMEMORY;
    for (uint32_t first = 0; first < edges.size(); first++) {
        uint32_t e = first;
        chain.clear();
        for (; e != NONE && !used[e]; e = next[e]) {
            used[e] = 1;
            uint32_t v = edges[e].from;
            if (simple && pos[v] != NONE) {
                uint32_t from = pos[v];
                HRESULT hr = loop(chain.data() + from, chain.size() - from);
                if (FAILED(hr)) return hr;
                for (size_t i = from; i < chain.size(); i++) pos[chain[i]] = NONE;
                chain.shrink(from);
            }
            if (simple) pos[v] = (uint32_t)chain.size();
            if (!chain.push_back(v)) return E_OUTOFMEMORY;
        }
        if (e == first && !chain.empty()) {
            HRESULT hr = loop(chain.data(), chain.size());
            if (FAILED(hr)) return hr;
        }
        if (simple) for (uint32_t v : chain) pos[v] = NONE;
    }
    return S_OK;
}

/* adds the diagonals (both ways) that make every area x-monotone: a point without an edge to its left or right
 * inside an area is joined to the nearest point on that side */
static HRESULT add_diagonals(const SmallBuf<GP, 64> &pt, SmallBuf<DirEdge, 64> &bound)
{
    SmallBuf<Edge, 32> edges;   /* boundary() keeps the order sweep() needs */
    if (!edges.resize(bound.size())) return E_OUTOFMEMORY;
    for (size_t i = 0; i < bound.size(); i++) edges[i] = { std::min(bound[i].from, bound[i].to), std::max(bound[i].from, bound[i].to), {}, {} };
    /* for the area above an edge at the sweep's x: its last point, and whether that one still needs an edge to the right */
    struct Last { uint32_t v; bool open; };
    SmallBuf<Last, 64> last;
    if (!last.resize(bound.size())) return E_OUTOFMEMORY;
    auto inside = [&](uint32_t e) { return e != NONE && bound[e].from < bound[e].to; };
    auto connect = [&](uint32_t a, uint32_t b) -> bool {
        return bound.push_back({ a, b }) && bound.push_back({ b, a });
    };
    return sweep(pt, edges, [&](uint32_t v, uint32_t lo, const uint32_t *ends, uint32_t n_ends, const uint32_t *starts, uint32_t n_starts) {
        if (!n_ends && !n_starts) return true;
        if (inside(lo) && (!n_ends || last[lo].open) && !connect(v, last[lo].v)) return false;
        for (uint32_t i = 0; i < n_ends; i++) {
            if (inside(ends[i]) && last[ends[i]].open && !connect(v, last[ends[i]].v)) return false;
        }
        if (inside(lo)) last[lo] = { v, !n_starts };
        for (uint32_t i = 0; i < n_starts; i++) if (inside(starts[i])) last[starts[i]] = { v, false };
        return true;
    });
}

/* cuts an x-monotone polygon (its inside on the left) into triangles: tri(a, b, c) */
template <class PtBuf, class F>
static HRESULT cut_monotone(const PtBuf &pt, const uint32_t *v, size_t n, F tri)
{
    struct Pos { uint32_t v; bool upper; };
    SmallBuf<Pos, 64> seq, stack;
    if (!seq.reserve(n)) return E_OUTOFMEMORY;
    size_t first = (size_t)(std::min_element(v, v + n) - v), fwd = 1, back = 1;
    if (!seq.push_back({ v[first], false })) return E_OUTOFMEMORY;
    while (seq.size() < n) {   /* both sides from left to right */
        uint32_t l = v[(first + fwd) % n], u = v[(first + n - back) % n];
        if (l <= u) { if (!seq.push_back({ l, false })) return E_OUTOFMEMORY; fwd++; }
        else { if (!seq.push_back({ u, true })) return E_OUTOFMEMORY; back++; }
    }
    for (size_t i = 0; i < n; i++) {
        Pos p = seq[i];
        if (i >= 2 && (p.upper != stack.back().upper || i == n - 1)) {   /* the other side sees everything left over */
            for (size_t k = 1; k < stack.size(); k++) {
                if (!tri(p.v, stack[k - 1].v, stack[k].v)) return E_OUTOFMEMORY;
            }
            Pos last_p = stack.back();
            stack.clear();
            if (!stack.push_back(last_p)) return E_OUTOFMEMORY;
        } else {
            for (; stack.size() >= 2; stack.pop_back()) {
                uint32_t a = stack[stack.size() - 2].v, b = stack.back().v;
                int o = orient(pt[a], pt[b], pt[p.v]);
                if (p.upper ? o >= 0 : o <= 0) break;
                if (!tri(p.v, a, b)) return E_OUTOFMEMORY;
            }
        }
        if (!stack.push_back(p)) return E_OUTOFMEMORY;
    }
    return S_OK;
}

/* thinner than floats can tell: edges that should coincide, but were rounded. The rounding error of a coordinate
 * comes from its own axis, so a long band of a few units is no sliver however far it reaches. A transform mixes
 * the axes (a turned edge on y = 0 gets an error from its x): up to AXIS_MIX the other axis counts too. */
static bool is_sliver(const std::vector<Pt> &p)
{
    constexpr double AXIS_MIX = 4096;   /* an error of 0.0005 at most */
    double area = 0, dx = 0, dy = 0, rx = 0, ry = 0, ox = p[0].x, oy = p[0].y;
    for (size_t i = 0, n = p.size(); i < n; i++) {
        double x0 = p[i].x, y0 = p[i].y, x1 = p[(i + 1) % n].x, y1 = p[(i + 1) % n].y;
        area += (x0 - ox) * (y1 - oy) - (x1 - ox) * (y0 - oy);
        dx += fabs(x1 - x0); dy += fabs(y1 - y0);
        rx = fmax(rx, fabs(x0)); ry = fmax(ry, fabs(y0));
    }
    double ex = fmax(rx, fmin(ry, AXIS_MIX)), ey = fmax(ry, fmin(rx, AXIS_MIX));
    return fabs(area) / 2 <= (dx * ey + dy * ex) * 0x1p-23;
}

static HRESULT result_loops(const Arrangement &arr, UINT32 mode, std::vector<Poly> &out)
{
    SmallBuf<DirEdge, 64> edges;
    HRESULT hr = arr.boundary(mode, edges);
    if (FAILED(hr)) return hr;
    SmallBuf<GP, 64> q;
    return trace(arr.pt, edges, true, [&](const uint32_t *v, size_t n) -> HRESULT {
        /* from the leftmost point, which is a corner; without the points in the middle of straight edges */
        size_t first = (size_t)(std::min_element(v, v + n) - v);
        q.clear();
        for (size_t i = 0; i <= n; i++) {
            GP p = arr.pt[v[(first + i) % n]];
            while (q.size() >= 2) {
                GP a = q.back() - q[q.size() - 2], b = p - q.back();
                double ax = (double)a.x, ay = (double)a.y, bx = (double)b.x, by = (double)b.y;
                if (!(ax * bx + ay * by > 0) || fabs(ax * by - ay * bx) > 2 * (fabs(ax + bx) + fabs(ay + by))) break;
                q.pop_back();
            }
            if (!q.push_back(p)) return E_OUTOFMEMORY;
        }
        q.pop_back();
        Poly r;
        r.closed = true;
        if (!tt::try_vec_grow(r.p, q.size())) return E_OUTOFMEMORY;
        for (GP p : q) {
            Pt f = arr.to_float(p);
            if (r.p.empty() || f.x != r.p.back().x || f.y != r.p.back().y) r.p.push_back(f);
        }
        while (r.p.size() > 1 && r.p[0].x == r.p.back().x && r.p[0].y == r.p.back().y) r.p.pop_back();
        if (r.p.size() < 3 || is_sliver(r.p)) return S_OK;
        std::reverse(r.p.begin() + 1, r.p.end());   /* Outline's outermost figures are documented as counterclockwise (y points down) */
        if (!tt::try_vec_grow(out, out.size() + 1)) return E_OUTOFMEMORY;
        out.push_back(std::move(r));
        return S_OK;
    });
}
}

HRESULT combine(const Filled &a, const Filled *b, UINT32 mode, std::vector<Poly> &out)
{
    const Filled *in[2] = { &a, b };
    Arrangement arr;
    HRESULT hr = arr.build(in);
    if (SUCCEEDED(hr)) hr = result_loops(arr, mode, out);
    return hr;
}

HRESULT compare(const Filled &a, const Filled &b, UINT32 *relation)
{
    const Filled *in[2] = { &a, &b };
    Arrangement arr;
    HRESULT hr = arr.build(in);
    if (FAILED(hr)) return hr;
    std::vector<Poly> loops;
    auto check_empty = [&](UINT32 mode, bool *is_empty) -> HRESULT {
        loops.clear();
        HRESULT r = result_loops(arr, mode, loops);
        if (FAILED(r)) return r;
        *is_empty = loops.empty();
        return S_OK;
    };
    /* shared edges and corners are no overlap; of equal geometries each is contained in the other */
    bool empty = false;
    hr = check_empty(D2D1_COMBINE_MODE_INTERSECT, &empty);
    if (FAILED(hr)) return hr;
    if (empty) { *relation = D2D1_GEOMETRY_RELATION_DISJOINT; return S_OK; }
    hr = check_empty(D2D1_COMBINE_MODE_EXCLUDE, &empty);
    if (FAILED(hr)) return hr;
    if (empty) { *relation = D2D1_GEOMETRY_RELATION_IS_CONTAINED; return S_OK; }
    hr = check_empty(REVERSE_EXCLUDE, &empty);
    if (FAILED(hr)) return hr;
    *relation = empty ? D2D1_GEOMETRY_RELATION_CONTAINS : D2D1_GEOMETRY_RELATION_OVERLAP;
    return S_OK;
}

HRESULT tessellate(const Filled &a, std::vector<D2D1_TRIANGLE> &out)
{
    const Filled *in[2] = { &a, nullptr };
    Arrangement arr;
    HRESULT hr = arr.build(in);
    if (FAILED(hr)) return hr;
    SmallBuf<DirEdge, 64> edges;
    hr = arr.boundary(D2D1_COMBINE_MODE_UNION, edges);
    if (FAILED(hr)) return hr;
    hr = add_diagonals(arr.pt, edges);
    if (FAILED(hr)) return hr;
    return trace(arr.pt, edges, false, [&](const uint32_t *v, size_t n) -> HRESULT {
        return cut_monotone(arr.pt, v, n, [&](uint32_t i, uint32_t j, uint32_t k) -> bool {
            Pt p = arr.to_float(arr.pt[i]), q = arr.to_float(arr.pt[j]), r = arr.to_float(arr.pt[k]);
            /* from the floats: rounding can turn a very thin triangle over, or leave it no area */
            double area = ((double)q.x - p.x) * ((double)r.y - p.y) - ((double)q.y - p.y) * ((double)r.x - p.x);
            if (area == 0) return true;
            if (area < 0) std::swap(q, r);
            if (!tt::try_vec_grow(out, out.size() + 1)) return false;
            out.push_back({ { p.x, p.y }, { q.x, q.y }, { r.x, r.y } });
            return true;
        });
    });
}

} // namespace d2d
