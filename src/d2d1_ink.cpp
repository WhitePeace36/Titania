/*
 * Direct2D (d2d1.dll): ink (ID2D1Ink, ID2D1InkStyle), sprite batches (ID2D1SpriteBatch), image sources over WIC
 * (ID2D1ImageSourceFromWic) or a DXGI surface (ID2D1ImageSource) and transformed image sources
 * (ID2D1TransformedImageSource); d2d1_target.cpp draws them.
 * Ink is the nib (a circle or a square through the style's transform) swept along cubic Beziers whose radius is a
 * Bezier too. Between two samples of a segment the swept area is the convex hull of the nib at both, so ink becomes
 * convex pieces that all turn the same way, filled with the nonzero rule (StreamAsGeometry: their union).
 * An image source keeps its decoded pixels in one ID2D1Bitmap (the whole image, no tiles) and hands that to whatever
 * draws images of the same factory (bitmap_of: DrawImage, image brushes, effect inputs); over a DXGI surface that bitmap
 * is the surface itself. A transformed image source is the hard-edged 2D affine transform effect of its source, so it
 * is drawn, measured and recorded like any effect (effect_of finds that effect).
 * shortcut: images over 16384 px fail; tile the cache when an app needs it.
 * Design: docs/arch/graphics.md, "Direct2D".
 */
#include "d2d1_effect.h"
#include <new>

namespace d2d {
TT_GUID(IID_ID2D1InkStyle, 0xbae8b344, 0x23fc, 0x4071, 0x8c, 0xb5, 0xd0, 0x5d, 0x6f, 0x07, 0x38, 0x48);
TT_GUID(IID_ID2D1Ink, 0xb499923b, 0x7029, 0x478f, 0xa8, 0xb3, 0x43, 0x2c, 0x7c, 0x5f, 0x53, 0x12);
TT_GUID(IID_ID2D1SpriteBatch, 0x4dc583bf, 0x3a10, 0x438a, 0x87, 0x22, 0xe9, 0x76, 0x52, 0x24, 0xf1, 0xf1);
TT_GUID(IID_ID2D1ImageSource, 0xc9b664e5, 0x74a1, 0x4378, 0x9a, 0xc2, 0xee, 0xfc, 0x37, 0xa3, 0xf4, 0xd8);
TT_GUID(IID_ID2D1ImageSourceFromWic, 0x77395441, 0x1c8f, 0x4555, 0x86, 0x83, 0xf5, 0x0d, 0xab, 0x0f, 0xe7, 0x92);
TT_GUID(IID_ID2D1TransformedImageSource, 0x7f1f79e5, 0x2796, 0x416c, 0x8f, 0x55, 0x70, 0x0f, 0x91, 0x14, 0x45, 0xe5);
TT_GUID(CLSID_D2D12DAffineTransform_, 0x6aa97485, 0x6354, 0x4cfc, 0x90, 0x8c, 0xe4, 0xa7, 0x4f, 0x62, 0xc9, 0x6c);
/* Titania's own: answered with the object */
TT_GUID(IID_TT_D2D1Ink, 0x7a17a2e1, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);
TT_GUID(IID_TT_D2D1InkStyle, 0x7a17a2e2, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);
TT_GUID(IID_TT_D2D1SpriteBatch, 0x7a17a2e3, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);
TT_GUID(IID_TT_D2D1ImageSource, 0x7a17a2e4, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);

namespace {
constexpr size_t MAX_ITEMS = sizeof(void *) == 4 ? 1u << 20 : 1u << 22;          /* segments or sprites (72 bytes): an error code, not an abort */
constexpr size_t MAX_INK_POINTS = sizeof(void *) == 4 ? 1u << 21 : 1u << 24;     /* of the flattened pieces */
enum : UINT32 { NIB_ROUND = 0, NIB_SQUARE = 1 };
enum : UINT32 { RELEASE_SOURCE = 1, CACHE_ON_DEMAND = 2 };   /* D2D1_IMAGE_SOURCE_LOADING_OPTIONS */

/* Titania's object behind an application's pointer (the caller's reference keeps it), or NULL */
template <class T> T *own(tt::IUnknown *o, const GUID &iid)
{
    T *r = nullptr;
    if (!safe_com_vtable(o) || FAILED(o->QueryInterface(iid, (void **)&r)) || !r) return nullptr;
    r->Release();
    return r;
}
/* n elements of `size` bytes, `stride` apart (0: the same one n times), can be read; n > 0 */
bool readable(const void *p, UINT32 n, UINT32 stride, size_t size)
{
    uint64_t span = (uint64_t)(n - 1) * stride + size;
    return p && span <= SIZE_MAX && tt_mem_readable(p, (size_t)span);
}
bool writable(void *p, UINT32 n, size_t size) { return p && (uint64_t)n * size <= SIZE_MAX && tt_mem_writable(p, (size_t)n * size); }

struct InkStyle final : tt::Com<InkStyle, ID2D1InkStyle> {
    Factory *factory;
    UINT32 shape = NIB_ROUND;
    Mat xf = IDENTITY;
    explicit InkStyle(Factory *f) : factory(f) { f->AddRef(); }
    ~InkStyle() { factory->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_TT_D2D1InkStyle) { AddRef(); *out = this; return S_OK; }
        return qi(*piid, out, { &IID_ID2D1Resource_, &IID_ID2D1InkStyle });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { if (!f || !tt_mem_writable(f, sizeof *f)) return; *f = factory; factory->AddRef(); }
    void WINAPI SetNibTransform(const D2D1_MATRIX_3X2_F *m) override
    {
        if (!m || !tt_mem_readable(m, sizeof *m)) return;
        D2D1_MATRIX_3X2_F tmp;
        memcpy(&tmp, m, sizeof tmp);
        FLock l(factory);
        xf = tmp;
    }
    void WINAPI GetNibTransform(D2D1_MATRIX_3X2_F *m) override
    {
        if (!m || !tt_mem_writable(m, sizeof *m)) return;
        D2D1_MATRIX_3X2_F tmp;
        { FLock l(factory); tmp = xf; }
        *m = tmp;
    }
    void WINAPI SetNibShape(UINT32 s) override { FLock l(factory); if (s <= NIB_SQUARE) shape = s; }
    UINT32 WINAPI GetNibShape() override { return shape; }
};

struct Ink final : tt::Com<Ink, ID2D1Ink> {
    Factory *factory;
    D2D1_INK_POINT start;
    std::vector<D2D1_INK_BEZIER_SEGMENT> segs;   /* each starts where the one before ends (the first: at start) */
    Ink(Factory *f, const D2D1_INK_POINT &p) : factory(f), start(p) { f->AddRef(); }
    ~Ink() { factory->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_TT_D2D1Ink) { AddRef(); *out = this; return S_OK; }
        return qi(*piid, out, { &IID_ID2D1Resource_, &IID_ID2D1Ink });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { if (!f || !tt_mem_writable(f, sizeof *f)) return; *f = factory; factory->AddRef(); }
    void WINAPI SetStartPoint(const D2D1_INK_POINT *p) override
    {
        if (!p || !tt_mem_readable(p, sizeof *p)) return;
        D2D1_INK_POINT tmp;
        memcpy(&tmp, p, sizeof tmp);
        FLock l(factory);
        start = tmp;
    }
    D2D1_INK_POINT *WINAPI GetStartPoint(D2D1_INK_POINT *ret) override
    {
        D2D1_INK_POINT tmp;
        { FLock l(factory); tmp = start; }
        if (ret && tt_mem_writable(ret, sizeof *ret)) *ret = tmp;
        return ret;
    }
    /* [at, at + n) are segments there are */
    bool there(UINT32 at, UINT32 n) const { return at <= segs.size() && n <= segs.size() - at; }
    HRESULT WINAPI AddSegments(const D2D1_INK_BEZIER_SEGMENT *s, UINT32 n) override
    {
        if (!n) return S_OK;
        if (n > MAX_ITEMS) return E_OUTOFMEMORY;
        if (!readable(s, n, sizeof *s, sizeof *s)) return E_INVALIDARG;
        std::vector<D2D1_INK_BEZIER_SEGMENT> tmp(n);
        memcpy(tmp.data(), s, (size_t)n * sizeof *s);
        FLock l(factory);
        if (n > MAX_ITEMS - segs.size()) return E_OUTOFMEMORY;
        segs.insert(segs.end(), tmp.begin(), tmp.end());
        return S_OK;
    }
    HRESULT WINAPI RemoveSegmentsAtEnd(UINT32 n) override
    {
        FLock l(factory);
        if (n > segs.size()) return E_INVALIDARG;
        segs.resize(segs.size() - n);
        return S_OK;
    }
    HRESULT WINAPI SetSegments(UINT32 at, const D2D1_INK_BEZIER_SEGMENT *s, UINT32 n) override
    {
        if (!n) return S_OK;   /* like the sprite batch's */
        if (n > MAX_ITEMS || !readable(s, n, sizeof *s, sizeof *s)) return E_INVALIDARG;
        std::vector<D2D1_INK_BEZIER_SEGMENT> tmp(n);
        memcpy(tmp.data(), s, (size_t)n * sizeof *s);
        FLock l(factory);
        if (!there(at, n)) return E_INVALIDARG;
        memcpy(&segs[at], tmp.data(), (size_t)n * sizeof *s);
        return S_OK;
    }
    HRESULT WINAPI SetSegmentAtEnd(const D2D1_INK_BEZIER_SEGMENT *s) override
    {
        if (!readable(s, 1, 0, sizeof *s)) return E_INVALIDARG;
        D2D1_INK_BEZIER_SEGMENT tmp;
        memcpy(&tmp, s, sizeof tmp);
        FLock l(factory);
        if (segs.empty()) return E_INVALIDARG;
        segs.back() = tmp;
        return S_OK;
    }
    UINT32 WINAPI GetSegmentCount() override { FLock l(factory); return (UINT32)segs.size(); }
    HRESULT WINAPI GetSegments(UINT32 at, D2D1_INK_BEZIER_SEGMENT *s, UINT32 n) override
    {
        if (!n) return S_OK;
        if (n > MAX_ITEMS || !writable(s, n, sizeof *s)) return E_INVALIDARG;
        std::vector<D2D1_INK_BEZIER_SEGMENT> tmp;
        {
            FLock l(factory);
            if (!there(at, n)) return E_INVALIDARG;
            tmp.assign(segs.begin() + at, segs.begin() + at + n);
        }
        memcpy(s, tmp.data(), (size_t)n * sizeof *s);
        return S_OK;
    }
    /* the union of the pieces (non-overlapping loops); nothing is written to the sink when it fails */
    HRESULT WINAPI StreamAsGeometry(ID2D1InkStyle *style, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1SimplifiedGeometrySink *sink) override
    {
        if (!sink) return E_INVALIDARG;
        HRESULT hr = ink_polys(this, style, nullptr, IDENTITY, 1, nullptr);   /* checks the style */
        if (FAILED(hr)) return hr;
        if (stream_dot(style, xf ? *xf : IDENTITY, sink)) return S_OK;
        Filled a;
        a.nonzero = true;
        std::vector<Poly> loops;
        hr = ink_polys(this, style, nullptr, xf ? *xf : IDENTITY, tol > 0 ? tol : 0.25f, &a.polys);
        if (SUCCEEDED(hr)) hr = combine(a, nullptr, D2D1_COMBINE_MODE_UNION, loops);
        if (FAILED(hr)) return hr;
        emit_loops(loops, sink);
        return S_OK;
    }
    HRESULT WINAPI GetBounds(ID2D1InkStyle *style, const D2D1_MATRIX_3X2_F *xf, D2D1_RECT_F *r) override
    {
        if (!r) return E_INVALIDARG;
        std::vector<Poly> polys;
        HRESULT hr = ink_polys(this, style, nullptr, xf ? *xf : IDENTITY, 0.25f, &polys, true);
        if (SUCCEEDED(hr)) poly_bounds(polys, r);
        return hr;
    }
    /* ink without segments as Windows streams it: the nib at the start point, a square once or a circle (four Beziers)
     * twice, the stroke's start and end caps, filled with the winding rule; false: the ink has segments */
    bool stream_dot(ID2D1InkStyle *style, const Mat &m, ID2D1SimplifiedGeometrySink *sink)
    {
        D2D1_INK_POINT p; UINT32 shape; Mat nib;
        {
            FLock l(factory);
            if (!segs.empty()) return false;
            InkStyle *st = style ? own<InkStyle>(style, IID_TT_D2D1InkStyle) : nullptr;   /* checked by the caller */
            p = start; shape = st ? st->shape : NIB_ROUND; nib = st ? st->xf : IDENTITY;
        }
        auto at = [&](float ux, float uy) { Pt q = apply(nib, { ux * p.radius, uy * p.radius }); Pt r = apply(m, { p.x + q.x, p.y + q.y }); return D2D1_POINT_2F{ r.x, r.y }; };
        sink->SetFillMode(D2D1_FILL_MODE_WINDING);
        if (shape == NIB_SQUARE) {
            const D2D1_POINT_2F side[3] = { at(1, -1), at(1, 1), at(-1, 1) };
            sink->BeginFigure(at(-1, -1), D2D1_FIGURE_BEGIN_FILLED);
            sink->AddLines(side, 3);
            sink->EndFigure(D2D1_FIGURE_END_CLOSED);
            return true;
        }
        const float c = 0.5522847f;   /* a quarter circle's Bezier handles */
        const D2D1_BEZIER_SEGMENT arcs[4] = { { at(1, c), at(c, 1), at(0, 1) }, { at(-c, 1), at(-1, c), at(-1, 0) },
                                              { at(-1, -c), at(-c, -1), at(0, -1) }, { at(c, -1), at(1, -c), at(1, 0) } };
        for (int cap = 0; cap < 2; cap++) {
            sink->BeginFigure(at(1, 0), D2D1_FIGURE_BEGIN_FILLED);
            sink->AddBeziers(arcs, 4);
            sink->EndFigure(D2D1_FIGURE_END_CLOSED);
        }
        return true;
    }
};

/* ---- the ink's outline ---- */
/* the nib for radius 1 around the origin: the square, or a polygon in the circle that keeps within tol of it at radius r
 * (k corners: r (1 - cos(pi / k)) <= tol; a multiple of 4, so the box of a dot is exact) */
void nib_shape(UINT32 shape, float r, float tol, std::vector<Pt> &out)
{
    if (shape == NIB_SQUARE) { out = { { -1, -1 }, { 1, -1 }, { 1, 1 }, { -1, 1 } }; return; }
    const float pi = 3.14159265f;
    float a = r > tol ? acosf(1 - tol / r) : pi / 8;
    float k = a > 0 ? ceilf(pi / a / 4) * 4 : 128;
    if (!(k >= 8)) k = 8;
    if (k > 128) k = 128;
    out.resize((size_t)k);
    for (size_t i = 0; i < out.size(); i++) out[i] = { cosf(2 * pi * i / k), sinf(2 * pi * i / k) };
}
D2D1_INK_POINT bezier(const D2D1_INK_POINT c[4], float t)
{
    float u = 1 - t, b0 = u * u * u, b1 = 3 * u * u * t, b2 = 3 * u * t * t, b3 = t * t * t;
    return { b0 * c[0].x + b1 * c[1].x + b2 * c[2].x + b3 * c[3].x, b0 * c[0].y + b1 * c[1].y + b2 * c[2].y + b3 * c[3].y,
             b0 * c[0].radius + b1 * c[1].radius + b2 * c[2].radius + b3 * c[3].radius };
}
/* straight pieces of a segment that keep within tol of it on the output (the radius, scaled by rs, counts too) */
int pieces(const D2D1_INK_POINT c[4], const Mat &m, float rs, float tol)
{
    float most = 0;
    for (int i = 0; i < 2; i++) {
        Pt d = apply(m, { c[i].x, c[i].y }) - apply(m, { c[i + 1].x, c[i + 1].y }) * 2 + apply(m, { c[i + 2].x, c[i + 2].y });
        float dr = (c[i].radius - 2 * c[i + 1].radius + c[i + 2].radius) * rs;
        most = fmaxf(most, sqrtf(d.x * d.x + d.y * d.y + dr * dr));
    }
    float n = ceilf(sqrtf(0.75f * most / tol));   /* the flattening error of a cubic in n equal steps */
    return n >= 1 ? (n < 256 ? (int)n : 256) : 1;
}
/* the convex hull (monotone chain) into out; false: a point is not finite, or there is no area */
bool hull(std::vector<Pt> &pts, Poly &out)
{
    for (Pt q : pts) if (!isfinite(q.x) || !isfinite(q.y)) { out.p.clear(); return false; }
    std::sort(pts.begin(), pts.end(), [](Pt a, Pt b) { return a.x < b.x || (a.x == b.x && a.y < b.y); });
    out.p.resize(2 * pts.size());
    size_t k = 0;
    for (size_t i = 0; i < pts.size(); i++) {
        while (k >= 2 && cross(out.p[k - 1] - out.p[k - 2], pts[i] - out.p[k - 2]) <= 0) k--;
        out.p[k++] = pts[i];
    }
    for (size_t i = pts.size() - 1, lo = k + 1; i-- > 0;) {
        while (k >= lo && cross(out.p[k - 1] - out.p[k - 2], pts[i] - out.p[k - 2]) <= 0) k--;
        out.p[k++] = pts[i];
    }
    out.p.resize(k ? k - 1 : 0);   /* the last one is the first again */
    out.closed = true;
    return out.p.size() >= 3;
}
}

HRESULT ink_polys(tt::IUnknown *ink, tt::IUnknown *style, Factory *f, const Mat &m, float tol, std::vector<Poly> *out, bool flat)
{
    Ink *k = own<Ink>(ink, IID_TT_D2D1Ink);
    InkStyle *st = style ? own<InkStyle>(style, IID_TT_D2D1InkStyle) : nullptr;
    if (!k || (style && !st)) return E_INVALIDARG;
    if ((f && k->factory != f) || (st && st->factory != k->factory)) return D2DERR_WRONG_FACTORY;
    if (!out) return S_OK;
    FLock l(k->factory);
    UINT32 shape = st ? st->shape : NIB_ROUND;
    Mat nib = st ? st->xf : IDENTITY;
    float rs = max_scale(nib) * max_scale(m), most = fabsf(k->start.radius);
    for (const auto &s : k->segs) most = fmaxf(most, fmaxf(fabsf(s.point1.radius), fmaxf(fabsf(s.point2.radius), fabsf(s.point3.radius))));
    std::vector<Pt> unit, pts;
    nib_shape(shape, most * rs, tol, unit);
    size_t total = 0;
    Poly piece;
    /* the nib moving from a to b */
    auto sweep = [&](const D2D1_INK_POINT &a, const D2D1_INK_POINT &b) {
        pts.clear();
        for (const D2D1_INK_POINT *p : { &a, &b })
            for (Pt u : unit) {
                Pt q = apply(nib, u * p->radius);
                pts.push_back(apply(m, { p->x + q.x, p->y + q.y }));
            }
        if (!hull(pts, piece) && (!flat || piece.p.empty())) return true;
        total += piece.p.size();
        out->push_back(piece);
        return total <= MAX_INK_POINTS;
    };
    D2D1_INK_POINT from = k->start;
    if (k->segs.empty()) sweep(from, from);   /* a dot */
    for (const auto &s : k->segs) {
        const D2D1_INK_POINT c[4] = { from, s.point1, s.point2, s.point3 };
        int n = pieces(c, m, rs, tol);
        D2D1_INK_POINT a = from;
        for (int j = 1; j <= n; j++) {
            D2D1_INK_POINT b = j == n ? s.point3 : bezier(c, (float)j / n);
            if (!sweep(a, b)) { out->clear(); return E_OUTOFMEMORY; }
            a = b;
        }
        from = s.point3;
    }
    return S_OK;
}

HRESULT ink_create(Factory *f, const D2D1_INK_POINT *start, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!readable(start, 1, 0, sizeof *start)) return E_INVALIDARG;
    auto *k = new (std::nothrow) Ink(f, *start);
    if (!k) return E_OUTOFMEMORY;
    *out = static_cast<ID2D1Ink *>(k);
    return S_OK;
}

HRESULT ink_style_create(Factory *f, const D2D1_INK_STYLE_PROPERTIES *p, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (p && (!readable(p, 1, 0, sizeof *p) || p->nibShape > NIB_SQUARE)) return E_INVALIDARG;
    auto *s = new (std::nothrow) InkStyle(f);
    if (!s) return E_OUTOFMEMORY;
    if (p) { s->shape = p->nibShape; s->xf = p->nibTransform; }
    *out = static_cast<ID2D1InkStyle *>(s);
    return S_OK;
}

/* ---- sprite batches ---- */
namespace {
struct SpriteBatch final : tt::Com<SpriteBatch, ID2D1SpriteBatch> {
    Device *dev;
    std::vector<Sprite> sprites;
    explicit SpriteBatch(Device *d) : dev(d) { dev->AddRef(); }
    ~SpriteBatch() { dev->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_TT_D2D1SpriteBatch) { AddRef(); *out = this; return S_OK; }
        return qi(*piid, out, { &IID_ID2D1Resource_, &IID_ID2D1SpriteBatch });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { if (!f || !tt_mem_writable(f, sizeof *f)) return; *f = dev->factory; dev->factory->AddRef(); }
    bool there(UINT32 at, UINT32 n) const { return at <= sprites.size() && n <= sprites.size() - at; }
    /* the given arrays (NULL: not given) can be read for n > 0 sprites */
    static bool given(UINT32 n, const D2D1_RECT_F *dst, const D2D1_RECT_U *src, const D2D1_COLOR_F *col, const D2D1_MATRIX_3X2_F *xf,
                      UINT32 ds, UINT32 ss, UINT32 cs, UINT32 xs)
    {
        return (!dst || readable(dst, n, ds, sizeof *dst)) && (!src || readable(src, n, ss, sizeof *src)) &&
               (!col || readable(col, n, cs, sizeof *col)) && (!xf || readable(xf, n, xs, sizeof *xf));
    }
    /* the given arrays into sprites [at, at + n) */
    void put(size_t at, UINT32 n, const D2D1_RECT_F *dst, const D2D1_RECT_U *src, const D2D1_COLOR_F *col, const D2D1_MATRIX_3X2_F *xf,
             UINT32 ds, UINT32 ss, UINT32 cs, UINT32 xs)
    {
        for (size_t i = 0; i < n; i++) {
            Sprite &s = sprites[at + i];
            /* memcpy: the application's strides need not keep the alignment */
            if (dst) memcpy(&s.dst, (const BYTE *)dst + i * ds, sizeof s.dst);
            if (src) memcpy(&s.src, (const BYTE *)src + i * ss, sizeof s.src);
            if (col) memcpy(&s.color, (const BYTE *)col + i * cs, sizeof s.color);
            if (xf) memcpy(&s.xf, (const BYTE *)xf + i * xs, sizeof s.xf);
        }
    }
    HRESULT WINAPI AddSprites(UINT32 n, const D2D1_RECT_F *dst, const D2D1_RECT_U *src, const D2D1_COLOR_F *col, const D2D1_MATRIX_3X2_F *xf,
                              UINT32 ds, UINT32 ss, UINT32 cs, UINT32 xs) override
    {
        if (!n || !dst) return S_OK;
        if (n > MAX_ITEMS) return E_OUTOFMEMORY;
        if (!given(n, dst, src, col, xf, ds, ss, cs, xs)) return E_INVALIDARG;
        std::vector<Sprite> tmp(n, Sprite{ {}, SPRITE_WHOLE, { 1, 1, 1, 1 }, IDENTITY });
        for (size_t i = 0; i < n; i++) {
            Sprite &s = tmp[i];
            if (dst) memcpy(&s.dst, (const BYTE *)dst + i * ds, sizeof s.dst);
            if (src) memcpy(&s.src, (const BYTE *)src + i * ss, sizeof s.src);
            if (col) memcpy(&s.color, (const BYTE *)col + i * cs, sizeof s.color);
            if (xf) memcpy(&s.xf, (const BYTE *)xf + i * xs, sizeof s.xf);
        }
        FLock l(dev->factory);
        if (n > MAX_ITEMS - sprites.size()) return E_OUTOFMEMORY;
        sprites.insert(sprites.end(), tmp.begin(), tmp.end());
        return S_OK;
    }
    HRESULT WINAPI SetSprites(UINT32 at, UINT32 n, const D2D1_RECT_F *dst, const D2D1_RECT_U *src, const D2D1_COLOR_F *col,
                              const D2D1_MATRIX_3X2_F *xf, UINT32 ds, UINT32 ss, UINT32 cs, UINT32 xs) override
    {
        if (!n) return S_OK;
        if (n > MAX_ITEMS || !given(n, dst, src, col, xf, ds, ss, cs, xs)) return E_INVALIDARG;
        std::vector<D2D1_RECT_F> dtmp(dst ? n : 0);
        std::vector<D2D1_RECT_U> stmp(src ? n : 0);
        std::vector<D2D1_COLOR_F> ctmp(col ? n : 0);
        std::vector<D2D1_MATRIX_3X2_F> xtmp(xf ? n : 0);
        for (size_t i = 0; i < n; i++) {
            if (dst) memcpy(&dtmp[i], (const BYTE *)dst + i * ds, sizeof dtmp[i]);
            if (src) memcpy(&stmp[i], (const BYTE *)src + i * ss, sizeof stmp[i]);
            if (col) memcpy(&ctmp[i], (const BYTE *)col + i * cs, sizeof ctmp[i]);
            if (xf) memcpy(&xtmp[i], (const BYTE *)xf + i * xs, sizeof xtmp[i]);
        }
        FLock l(dev->factory);
        if (!there(at, n)) return E_INVALIDARG;
        for (size_t i = 0; i < n; i++) {
            Sprite &s = sprites[at + i];
            if (dst) s.dst = dtmp[i];
            if (src) s.src = stmp[i];
            if (col) s.color = ctmp[i];
            if (xf) s.xf = xtmp[i];
        }
        return S_OK;
    }
    HRESULT WINAPI GetSprites(UINT32 at, UINT32 n, D2D1_RECT_F *dst, D2D1_RECT_U *src, D2D1_COLOR_F *col, D2D1_MATRIX_3X2_F *xf) override
    {
        if (!n) return S_OK;
        if (n > MAX_ITEMS) return E_INVALIDARG;
        if ((dst && !writable(dst, n, sizeof *dst)) || (src && !writable(src, n, sizeof *src)) || (col && !writable(col, n, sizeof *col)) ||
            (xf && !writable(xf, n, sizeof *xf)))
            return E_INVALIDARG;
        std::vector<Sprite> tmp;
        {
            FLock l(dev->factory);
            if (!there(at, n)) return E_INVALIDARG;
            tmp.assign(sprites.begin() + at, sprites.begin() + at + n);
        }
        for (UINT32 i = 0; i < n; i++) {
            const Sprite &s = tmp[i];
            if (dst) dst[i] = s.dst;
            if (src) src[i] = s.src;
            if (col) col[i] = s.color;
            if (xf) xf[i] = s.xf;
        }
        return S_OK;
    }
    UINT32 WINAPI GetSpriteCount() override { FLock l(dev->factory); return (UINT32)sprites.size(); }
    void WINAPI Clear() override { FLock l(dev->factory); sprites.clear(); }
};
}

HRESULT sprite_batch_create(Device *d, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    auto *b = new (std::nothrow) SpriteBatch(d);
    if (!b) return E_OUTOFMEMORY;
    *out = static_cast<ID2D1SpriteBatch *>(b);
    return S_OK;
}

HRESULT sprites_of(tt::IUnknown *batch, Device *d, UINT32 start, UINT32 n, const Sprite **out)
{
    *out = nullptr;
    SpriteBatch *b = own<SpriteBatch>(batch, IID_TT_D2D1SpriteBatch);
    if (!b) return E_INVALIDARG;
    if (d && b->dev->factory != d->factory) return D2DERR_WRONG_FACTORY;   /* and its lock is not the one held */
    if (d && b->dev->dev != d->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    if (!n) return S_OK;
    if (!b->there(start, n)) return E_INVALIDARG;
    *out = b->sprites.data() + start;
    return S_OK;
}

/* ---- image sources ---- */
namespace {
struct ImageSource final : tt::Com<ImageSource, ID2D1ImageSourceFromWic> {
    Device *dev;
    IWICBitmapSource_ *src;   /* NULL once let go of (RELEASE_SOURCE); changes only while it is made */
    D2D1_PIXEL_FORMAT pf;     /* of the cache: the alpha mode asked for */
    Bitmap *cache = nullptr;  /* the decoded image (or the DXGI surface: never dropped); under the factory lock */
    bool offered = false;
    const bool wic;           /* an ID2D1ImageSourceFromWic */
    ImageSource(Device *d, IWICBitmapSource_ *s, D2D1_PIXEL_FORMAT f) : dev(d), src(s), pf(f), wic(s != nullptr) { dev->AddRef(); if (src) src->AddRef(); }
    ~ImageSource()
    {
        if (cache) cache->Release();
        if (src) src->Release();
        dev->Release();
    }
    /* the cache, decoded now if it is not there (also while drawing, so under the factory lock) */
    HRESULT ensure()
    {
        FLock l(dev->factory);
        if (cache) return S_OK;
        if (!src) return D2DERR_WRONG_STATE;
        return bitmap_from_wic(dev, src, &pf, 96, 96, 0, &cache);
    }
    void drop()
    {
        Bitmap *b;
        { FLock l(dev->factory); b = cache; cache = nullptr; }
        if (b) b->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_TT_D2D1ImageSource) { AddRef(); *out = this; return S_OK; }   /* image_source_bitmap: no lock */
        if (!wic && *piid == IID_ID2D1ImageSourceFromWic) { *out = nullptr; return E_NOINTERFACE; }
        return qi(*piid, out, { &IID_ID2D1Resource_, &IID_ID2D1Image, &IID_ID2D1ImageSource, &IID_ID2D1ImageSourceFromWic });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { if (!f || !tt_mem_writable(f, sizeof *f)) return; *f = dev->factory; dev->factory->AddRef(); }
    /* the cache goes while it can be decoded again; it is not drawn until reclaimed, which never finds it lost */
    HRESULT WINAPI OfferResources() override
    {
        { FLock l(dev->factory); offered = true; }
        if (src) drop();
        return S_OK;
    }
    HRESULT WINAPI TryReclaimResources(BOOL *discarded) override
    {
        if (!discarded || !tt_mem_writable(discarded, sizeof *discarded)) return E_INVALIDARG;
        { FLock l(dev->factory); offered = false; }
        *discarded = FALSE;
        return S_OK;
    }
    HRESULT WINAPI EnsureCached(const D2D1_RECT_U *r) override
    {
        if (r && (r->left > r->right || r->top > r->bottom)) return E_INVALIDARG;
        return ensure();
    }
    /* the cache is the whole image: it stays while any of it is to be kept, or when it could not be decoded again */
    HRESULT WINAPI TrimCache(const D2D1_RECT_U *keep) override
    {
        if (keep && (keep->left > keep->right || keep->top > keep->bottom)) return E_INVALIDARG;
        if (src && !(keep && keep->left < keep->right && keep->top < keep->bottom)) drop();
        return S_OK;
    }
    void WINAPI GetSource(IWICBitmapSource_ **s) override
    {
        if (!s) return;
        *s = src;
        if (src) src->AddRef();
    }
};
}

HRESULT image_source_bitmap(ID2D1Image *img, Factory *f, Bitmap **out)
{
    if (out) *out = nullptr;
    ImageSource *s = own<ImageSource>(img, IID_TT_D2D1ImageSource);
    if (!s) return E_INVALIDARG;
    if (f && s->dev->factory != f) return D2DERR_WRONG_FACTORY;   /* never its lock under the caller's */
    if (!out || !f) return S_OK;
    FLock l(f);
    if (s->offered || FAILED(s->ensure())) return E_INVALIDARG;
    *out = s->cache;
    return S_OK;
}

HRESULT image_source_create(Device *d, IWICBitmapSource_ *src, UINT32 options, UINT32 alpha, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    /* decoding on demand needs the source kept */
    if (!safe_com_vtable(src) || options > (RELEASE_SOURCE | CACHE_ON_DEMAND) || options == (RELEASE_SOURCE | CACHE_ON_DEMAND) ||
        alpha > D2D1_ALPHA_MODE_IGNORE)
        return E_INVALIDARG;
    /* straight pixels become premultiplied while they are read */
    D2D1_PIXEL_FORMAT pf = { DXGI_FORMAT_UNKNOWN_, alpha == D2D1_ALPHA_MODE_STRAIGHT ? (UINT32)D2D1_ALPHA_MODE_PREMULTIPLIED : alpha };
    auto *s = new (std::nothrow) ImageSource(d, src, pf);
    if (!s) return E_OUTOFMEMORY;
    if (!(options & CACHE_ON_DEMAND)) {
        HRESULT hr = s->ensure();
        if (FAILED(hr)) { s->Release(); return hr; }
        if (options & RELEASE_SOURCE) { s->src->Release(); s->src = nullptr; }
    }
    *out = static_cast<ID2D1ImageSourceFromWic *>(s);
    return S_OK;
}

/* NV12 (Y plane, then interleaved Cb Cr at half resolution) as opaque B8G8R8A8: the DXGI colour space picks the
 * range (studio 16-235 or full) and the matrix (BT.601 or BT.709); chroma is taken from its 2x2 block.
 * shortcut: P2020 spaces are D2DERR_UNSUPPORTED_PIXEL_FORMAT; a converting shader pass would also take P010 */
static HRESULT nv12_to_bitmap(Device *d, void *tex, UINT32 space, Bitmap **out)
{
    *out = nullptr;
    bool studio = space == 6 || space == 8, bt709 = space == 8 || space == 9;
    if (space < 5 || space > 24) return E_INVALIDARG;   /* RGB or not a DXGI colour space (Win11) */
    if (space > 9) {   /* 5 YCBCR_FULL_G22_NONE_P709_X601 .. 9 YCBCR_FULL_G22_LEFT_P709 */
        TT_FIXME("d2d1: DXGI colour space %u for NV12 is not converted\n", space);
        return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    }
    d3d::TEX2D_DESC td;
    d3d::tex_desc(tex, &td);
    UINT w = td.Width, h = td.Height;
    if (td.SampleCount > 1) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
    if (!(td.BindFlags & d3d::BIND_SHADER_RESOURCE) || ((w | h) & 1)) return E_INVALIDARG;
    if (!w || !h || w > MAX_BITMAP || h > MAX_BITMAP) return E_INVALIDARG;
    td.MipLevels = td.ArraySize = 1;
    td.SampleCount = 1; td.SampleQuality = 0;
    td.Usage = d3d::USAGE_STAGING; td.BindFlags = 0; td.CPUAccessFlags = d3d::CPU_READ; td.MiscFlags = 0;
    void *staging = nullptr;
    HRESULT hr = d3d::create_tex2d(d->dev, &td, nullptr, &staging);
    if (FAILED(hr)) return hr;
    BYTE *px = (BYTE *)malloc((size_t)w * h * 4);
    if (!px) { d3d::release(staging); return E_OUTOFMEMORY; }
    {
        FLock l(d->factory);   /* the immediate context is the device's */
        d3d::copy_region(d->ctx, staging, 0, 0, tex, nullptr);   /* subresource 0: a decoder's texture array has more */
        d3d::MAPPED m;
        hr = d3d::map(d->ctx, staging, d3d::MAP_READ, &m);
        if (SUCCEEDED(hr) && (!m.pData || m.RowPitch < w)) { d3d::unmap(d->ctx, staging); hr = E_FAIL; }
        if (SUCCEEDED(hr)) {
            const BYTE *Y = (const BYTE *)m.pData, *UV = Y + (size_t)m.RowPitch * h;   /* the chroma plane follows the luma rows */
            const float ys = studio ? 255.0f / 219.0f : 1.0f, cs = studio ? 255.0f / 224.0f : 1.0f, yo = studio ? 16.0f : 0.0f;
            const float rv = bt709 ? 1.5748f : 1.402f, gu = bt709 ? 0.187324f : 0.344136f, gv = bt709 ? 0.468124f : 0.714136f,
                        bu = bt709 ? 1.8556f : 1.772f;
            for (UINT y = 0; y < h; y++) {
                for (UINT x = 0; x < w; x++) {
                    const BYTE *c = UV + (size_t)(y / 2) * m.RowPitch + (x & ~1u);
                    float L = (Y[(size_t)y * m.RowPitch + x] - yo) * ys, u = (c[0] - 128.0f) * cs, v = (c[1] - 128.0f) * cs;
                    float rgb[3] = { L + bu * u, L - gu * u - gv * v, L + rv * v };   /* B, G, R */
                    BYTE *o = px + ((size_t)y * w + x) * 4;
                    for (int k = 0; k < 3; k++) o[k] = (BYTE)(rgb[k] <= 0.0f ? 0 : rgb[k] >= 255.0f ? 255 : (int)(rgb[k] + 0.5f));
                    o[3] = 255;
                }
            }
            d3d::unmap(d->ctx, staging);
        }
    }
    d3d::release(staging);
    if (SUCCEEDED(hr)) hr = bitmap_create(d, { w, h }, px, w * 4, { DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, out);
    free(px);
    return hr;
}

/* one surface on the context's D3D device: an RGB one drawn as it is (its texture is the cache), NV12 converted.
 * Win11: a colour space that does not fit the format, or surfaces that are not planes of one image: E_INVALIDARG.
 * shortcut: planar YCbCr in 2 or 3 surfaces (R8 + R8G8, 3 x R8) is D2DERR_UNSUPPORTED_PIXEL_FORMAT */
HRESULT image_source_from_dxgi(Device *d, tt::IUnknown **surfaces, UINT32 n, UINT32 space, UINT32 options, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!n || n > 3 || options > 1 /* LOW_QUALITY_PRIMARY_CONVERSION */ || !readable(surfaces, n, sizeof *surfaces, sizeof *surfaces)) return E_INVALIDARG;
    void *tex[3] = {};
    UINT fmt[3] = {};
    HRESULT hr = S_OK;
    for (UINT32 i = 0; i < n && SUCCEEDED(hr); i++) {
        if (!safe_com_vtable(surfaces[i]) || FAILED(d3d::qi(surfaces[i], IID_ID3D11Texture2D_, &tex[i])) || !tex[i]) { hr = E_INVALIDARG; break; }
        d3d::TEX2D_DESC td;
        d3d::tex_desc(tex[i], &td);
        fmt[i] = td.Format;
        void *dd = d3d::device_of(tex[i]);
        d3d::release(dd);   /* only compared */
        if (dd != d->dev) hr = D2DERR_WRONG_RESOURCE_DOMAIN;
    }
    if (SUCCEEDED(hr) && n > 1) {
        bool planes = (n == 2 && fmt[0] == DXGI_FORMAT_R8_UNORM_ && fmt[1] == 49 /* R8G8_UNORM */) ||
                      (n == 3 && fmt[0] == DXGI_FORMAT_R8_UNORM_ && fmt[1] == DXGI_FORMAT_R8_UNORM_ && fmt[2] == DXGI_FORMAT_R8_UNORM_);
        if (planes) TT_FIXME("d2d1: planar DXGI image sources (%u surfaces) are not implemented\n", n);
        hr = planes ? D2DERR_UNSUPPORTED_PIXEL_FORMAT : E_INVALIDARG;
    }
    Bitmap *b = nullptr;
    if (SUCCEEDED(hr)) {
        if (fmt[0] == 103 /* NV12 */) hr = nv12_to_bitmap(d, tex[0], space, &b);
        else hr = bitmap_wrap(d, tex[0], { DXGI_FORMAT_UNKNOWN_, D2D1_ALPHA_MODE_UNKNOWN }, 96, 96, &b);
    }
    for (void *t : tex) d3d::release(t);
    if (FAILED(hr)) return hr;
    /* RGB: sRGB-encoded (G22) or scRGB (G10, half floats), what the bitmap's format already means */
    if (fmt[0] != 103 && space != (b->pf.format == FMT_RGBA16F ? 1u /* RGB_FULL_G10_NONE_P709 */ : 0u /* RGB_FULL_G22_NONE_P709 */)) hr = E_INVALIDARG;
    else if (!b->srv) hr = E_INVALIDARG;   /* not a shader resource: cannot be drawn */
    auto *s = SUCCEEDED(hr) ? new (std::nothrow) ImageSource(d, nullptr, b->pf) : nullptr;
    if (SUCCEEDED(hr) && !s) hr = E_OUTOFMEMORY;
    if (FAILED(hr)) { b->Release(); return hr; }
    s->cache = b;
    *out = static_cast<ID2D1ImageSource *>(s);
    return S_OK;
}

/* ---- transformed image sources ---- */
namespace {
struct TransformedImageSource final : tt::Com<TransformedImageSource, ID2D1TransformedImageSource> {
    ID2D1ImageSource *src;
    tt::IUnknown *fx;   /* the 2D affine transform effect of src that draws it */
    D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES props;
    TransformedImageSource(ID2D1ImageSource *s, tt::IUnknown *e, const D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES &p) : src(s), fx(e), props(p) { src->AddRef(); }
    ~TransformedImageSource() { fx->Release(); src->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_TT_D2D1Effect) return fx->QueryInterface(*piid, out);   /* effect_of: drawn as that effect */
        return qi(*piid, out, { &IID_ID2D1Resource_, &IID_ID2D1Image, &IID_ID2D1TransformedImageSource });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { src->GetFactory(f); }
    void WINAPI GetSource(ID2D1ImageSource **s) override
    {
        if (!s) return;
        *s = src;
        src->AddRef();
    }
    void WINAPI GetProperties(D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES *p) override { if (p) *p = props; }
};
}

/* The source's DIPs (its pixels: image sources are 96 DPI) through the orientation (D2D1_ORIENTATION as documented:
 * the named clockwise rotation, then the flip), then the scale; the result starts at 0, 0.
 * shortcut: DISABLE_DPI_SCALE is kept but drawn like NONE (right at 96 DPI); the context's DPI would have to reach
 * the effect's matrix at draw time */
HRESULT transformed_image_source_create(Device *d, tt::IUnknown *img, const D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES *props, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!props || !tt_mem_readable(props, sizeof(*props))) return E_INVALIDARG;
    D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES p = *props;
    if (p.orientation < 1 || p.orientation > 8 || !(p.scaleX > 0) || !(p.scaleY > 0) || !std::isfinite(p.scaleX) || !std::isfinite(p.scaleY) ||
        p.interpolationMode > 5 /* HIGH_QUALITY_CUBIC */ || p.options > 1 /* DISABLE_DPI_SCALE */)
        return E_INVALIDARG;
    ImageSource *s = own<ImageSource>(img, IID_TT_D2D1ImageSource);
    if (!s) return E_INVALIDARG;
    if (s->dev->factory != d->factory) return D2DERR_WRONG_FACTORY;   /* its cache is under that factory's lock */
    if (s->dev->dev != d->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    UINT w = 0, h = 0;
    bool known;
    { FLock l(d->factory); known = s->cache != nullptr; if (known) { w = s->cache->w; h = s->cache->h; } }
    if (!known) {   /* not decoded (CACHE_ON_DEMAND or trimmed): the source is kept then */
        HRESULT hr = s->src ? s->src->GetSize(&w, &h) : D2DERR_WRONG_STATE;
        if (FAILED(hr)) return hr;
    }
    /* x' = a x + c y, y' = b x + d y, moved so that the result starts at 0, 0 */
    static const signed char ori[8][4] = { { 1, 0, 0, 1 }, { -1, 0, 0, 1 }, { -1, 0, 0, -1 }, { 1, 0, 0, -1 },
                                           { 0, 1, 1, 0 }, { 0, -1, 1, 0 }, { 0, -1, -1, 0 }, { 0, 1, -1, 0 } };
    const signed char *o = ori[p.orientation - 1];
    float W = (float)w, H = (float)h;
    float dx = (o[0] < 0 ? W : 0) + (o[2] < 0 ? H : 0), dy = (o[1] < 0 ? W : 0) + (o[3] < 0 ? H : 0);
    D2D1_MATRIX_3X2_F m = { o[0] * p.scaleX, o[1] * p.scaleY, o[2] * p.scaleX, o[3] * p.scaleY, dx * p.scaleX, dy * p.scaleY };
    const UINT32 hard = 1;   /* D2D1_BORDER_MODE_HARD: edges clamp, the bounds are exact */
    tt::IUnknown *fx = nullptr;
    HRESULT hr = effect_create(d, CLSID_D2D12DAffineTransform_, &fx);
    if (SUCCEEDED(hr)) {
        Effect *e = effect_of(fx);
        e->SetInput(0, static_cast<ID2D1ImageSource *>(s), FALSE);
        hr = e->SetValue(0 /* InterpolationMode */, 0, (const BYTE *)&p.interpolationMode, sizeof(UINT32));
        if (SUCCEEDED(hr)) hr = e->SetValue(1 /* BorderMode */, 0, (const BYTE *)&hard, sizeof hard);
        if (SUCCEEDED(hr)) hr = e->SetValue(2 /* TransformMatrix */, 0, (const BYTE *)&m, sizeof m);
    }
    auto *t = SUCCEEDED(hr) ? new (std::nothrow) TransformedImageSource(static_cast<ID2D1ImageSource *>(s), fx, p) : nullptr;
    if (SUCCEEDED(hr) && !t) hr = E_OUTOFMEMORY;
    if (FAILED(hr)) { if (fx) fx->Release(); return hr; }
    *out = static_cast<ID2D1TransformedImageSource *>(t);
    return S_OK;
}

} // namespace d2d
