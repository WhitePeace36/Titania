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
#include "util/box_vec.h"
#include "util/com_box.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <new>

namespace d2d {
TT_GUID(IID_ID2D1InkStyle, 0xbae8b344, 0x23fc, 0x4071, 0x8c, 0xb5, 0xd0, 0x5d, 0x6f, 0x07, 0x38, 0x48);
TT_GUID(IID_ID2D1Ink, 0xb499923b, 0x7029, 0x478f, 0xa8, 0xb3, 0x43, 0x2c, 0x7c, 0x5f, 0x53, 0x12);
TT_GUID(IID_ID2D1SpriteBatch, 0x4dc583bf, 0x3a10, 0x438a, 0x87, 0x22, 0xe9, 0x76, 0x52, 0x24, 0xf1, 0xf1);
TT_GUID(IID_ID2D1ImageSource, 0xc9b664e5, 0x74a1, 0x4378, 0x9a, 0xc2, 0xee, 0xfc, 0x37, 0xa3, 0xf4, 0xd8);
TT_GUID(IID_ID2D1ImageSourceFromWic, 0x77395441, 0x1c8f, 0x4555, 0x86, 0x83, 0xf5, 0x0d, 0xab, 0x0f, 0xe7, 0x92);
TT_GUID(IID_ID2D1TransformedImageSource, 0x7f1f79e5, 0x2796, 0x416c, 0x8f, 0x55, 0x70, 0x0f, 0x91, 0x14, 0x45, 0xe5);
TT_GUID(CLSID_D2D12DAffineTransform_, 0x6aa97485, 0x6354, 0x4cfc, 0x90, 0x8c, 0xe4, 0xa7, 0x4f, 0x62, 0xc9, 0x6c);

namespace {
enum : UINT32 { NIB_ROUND = 0, NIB_SQUARE = 1 };
enum : UINT32 { RELEASE_SOURCE = 1, CACHE_ON_DEMAND = 2 };   /* D2D1_IMAGE_SOURCE_LOADING_OPTIONS */

/* n elements of `size` bytes, `stride` apart (0: the same one n times), can be read; n > 0 */
bool readable(const void *p, UINT32 n, UINT32 stride, size_t size)
{
    uint64_t span = (uint64_t)(n - 1) * stride + size;
    return p && span <= SIZE_MAX && tt_mem_readable(p, (size_t)span);
}
bool writable(void *p, UINT32 n, size_t size) { return p && (uint64_t)n * size <= SIZE_MAX && tt_mem_writable(p, (size_t)n * size); }

struct InkStyle final : Com<InkStyle, ID2D1InkStyle> {
    Factory *factory;
    UINT32 shape = NIB_ROUND;
    Mat xf = IDENTITY;
    explicit InkStyle(Factory *f) : factory(f) { f->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1InkStyle *>(this), this, this, ObjKind::InkStyle); }
    void unpublish() { live_unreg(static_cast<ID2D1InkStyle *>(this)); }
    ~InkStyle() { unpublish(); factory->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        return qi(*piid, out, { &IID_ID2D1Resource_, &IID_ID2D1InkStyle });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override
    {
        if (!f) return;
        ID2D1Factory *fac = factory;
        fac->AddRef();
        if (!tt_poke(f, fac)) fac->Release();
    }
    void WINAPI TT_NOSP SetNibTransform(const D2D1_MATRIX_3X2_F *m) override
    {
        D2D1_MATRIX_3X2_F tmp;
        if (!m || !tt_peek_copy(&tmp, m, sizeof tmp)) return;
        FLock l(factory);
        xf = tmp;
    }
    void WINAPI TT_NOSP GetNibTransform(D2D1_MATRIX_3X2_F *m) override
    {
        if (!m) return;
        D2D1_MATRIX_3X2_F tmp;
        { FLock l(factory); tmp = xf; }
        tt_poke_copy(m, &tmp, sizeof tmp);
    }
    void WINAPI SetNibShape(UINT32 s) override { FLock l(factory); if (s <= NIB_SQUARE) shape = s; }
    UINT32 WINAPI GetNibShape() override { return shape; }
};

struct Ink final : Com<Ink, ID2D1Ink> {
    Factory *factory;
    D2D1_INK_POINT start;
    FallibleVec<D2D1_INK_BEZIER_SEGMENT> segs;   /* each starts where the one before ends (the first: at start) */
    Ink(Factory *f, const D2D1_INK_POINT &p) : factory(f), start(p) { f->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1Ink *>(this), this, this, ObjKind::Ink); }
    void unpublish() { live_unreg(static_cast<ID2D1Ink *>(this)); }
    ~Ink() { unpublish(); factory->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        return qi(*piid, out, { &IID_ID2D1Resource_, &IID_ID2D1Ink });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override
    {
        if (!f) return;
        ID2D1Factory *fac = factory;
        fac->AddRef();
        if (!tt_poke(f, fac)) fac->Release();
    }
    void WINAPI TT_NOSP SetStartPoint(const D2D1_INK_POINT *p) override
    {
        D2D1_INK_POINT tmp;
        if (!p || !tt_peek_copy(&tmp, p, sizeof tmp)) return;
        FLock l(factory);
        start = tmp;
    }
    D2D1_INK_POINT *WINAPI TT_NOSP GetStartPoint(D2D1_INK_POINT *ret) override
    {
        D2D1_INK_POINT tmp;
        { FLock l(factory); tmp = start; }
        if (ret) tt_poke_copy(ret, &tmp, sizeof tmp);
        return ret;
    }
    /* [at, at + n) are segments there are */
    bool there(UINT32 at, UINT32 n) const { return at <= segs.size() && n <= segs.size() - at; }
    HRESULT WINAPI AddSegments(const D2D1_INK_BEZIER_SEGMENT *s, UINT32 n) override
    {
        if (!n) return S_OK;
        if (!readable(s, n, sizeof *s, sizeof *s)) return E_INVALIDARG;
        FallibleVec<D2D1_INK_BEZIER_SEGMENT> tmp;
        if (!tmp.resize(n)) return E_OUTOFMEMORY;
        if (!tt_peek_copy(tmp.data(), s, (size_t)n * sizeof *s)) return E_INVALIDARG;
        FLock l(factory);
        if (n > UINT32_MAX - segs.size()) return E_OUTOFMEMORY;
        if (!segs.append(tmp.data(), n)) return E_OUTOFMEMORY;
        return S_OK;
    }
    HRESULT WINAPI RemoveSegmentsAtEnd(UINT32 n) override
    {
        FLock l(factory);
        if (n > segs.size()) return E_INVALIDARG;
        segs.shrink_to(segs.size() - n);
        return S_OK;
    }
    HRESULT WINAPI SetSegments(UINT32 at, const D2D1_INK_BEZIER_SEGMENT *s, UINT32 n) override
    {
        if (!n) return S_OK;   /* like the sprite batch's */
        if (!readable(s, n, sizeof *s, sizeof *s)) return E_INVALIDARG;
        {
            FLock l(factory);
            if (!there(at, n)) return E_INVALIDARG;
        }
        FallibleVec<D2D1_INK_BEZIER_SEGMENT> tmp;
        if (!tmp.resize(n)) return E_OUTOFMEMORY;
        if (!tt_peek_copy(tmp.data(), s, (size_t)n * sizeof *s)) return E_INVALIDARG;
        FLock l(factory);
        if (!there(at, n)) return E_INVALIDARG;
        memcpy(&segs[at], tmp.data(), (size_t)n * sizeof *s);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP SetSegmentAtEnd(const D2D1_INK_BEZIER_SEGMENT *s) override
    {
        D2D1_INK_BEZIER_SEGMENT tmp;
        if (!s || !tt_peek_copy(&tmp, s, sizeof tmp)) return E_INVALIDARG;
        FLock l(factory);
        if (segs.empty()) return E_INVALIDARG;
        segs.back() = tmp;
        return S_OK;
    }
    UINT32 WINAPI GetSegmentCount() override { FLock l(factory); return (UINT32)segs.size(); }
    HRESULT WINAPI GetSegments(UINT32 at, D2D1_INK_BEZIER_SEGMENT *s, UINT32 n) override
    {
        if (!n) return S_OK;
        if (!writable(s, n, sizeof *s)) return E_INVALIDARG;
        FallibleVec<D2D1_INK_BEZIER_SEGMENT> tmp;
        {
            FLock l(factory);
            if (!there(at, n)) return E_INVALIDARG;
            if (!tmp.assign(segs.data() + at, n)) return E_OUTOFMEMORY;
        }
        return tt_poke_copy(s, tmp.data(), (size_t)n * sizeof *s) ? S_OK : E_INVALIDARG;
    }
    /* the union of the pieces (non-overlapping loops); nothing is written to the sink when it fails */
    HRESULT WINAPI StreamAsGeometry(ID2D1InkStyle *style, const D2D1_MATRIX_3X2_F *xf, FLOAT tol, ID2D1SimplifiedGeometrySink *sink) override
    {
        if (!sink || !tt_probe_com_iface(sink, 10, true)) return E_INVALIDARG;
        tt::SelfPin<ID2D1Ink> self_pin(this);
        Mat m = IDENTITY;
        if (xf && !tt_peek_copy(&m, xf, sizeof m)) return E_INVALIDARG;
        HRESULT hr = ink_polys(this, style, nullptr, IDENTITY, 1, nullptr);   /* checks the style */
        if (FAILED(hr)) return hr;
        if (stream_dot(style, m, sink)) return S_OK;
        tt::BoxVec<Poly> loops;
        if (!loops.v) return E_OUTOFMEMORY;
        {
            Filled a;
            a.nonzero = true;
            hr = ink_polys(this, style, nullptr, m, tol > 0 ? tol : 0.25f, &a.polys);
            if (SUCCEEDED(hr)) hr = combine(a, nullptr, D2D1_COMBINE_MODE_UNION, *loops.v);
            if (FAILED(hr)) return hr;
        }
        emit_loops(*loops.v, sink);
        return S_OK;
    }
    HRESULT WINAPI GetBounds(ID2D1InkStyle *style, const D2D1_MATRIX_3X2_F *xf, D2D1_RECT_F *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_INVALIDARG;
        Mat m = IDENTITY;
        if (xf && !tt_peek_copy(&m, xf, sizeof m)) return E_INVALIDARG;
        std::vector<Poly> polys;
        HRESULT hr = ink_polys(this, style, nullptr, m, 0.25f, &polys, true);
        if (SUCCEEDED(hr)) {
            D2D1_RECT_F res;
            poly_bounds(polys, &res);
            if (!tt_poke_copy(r, &res, sizeof res)) return E_INVALIDARG;
        }
        return hr;
    }
    /* ink without segments as Windows streams it: the nib at the start point, a square once or a circle (four Beziers)
     * twice, the stroke's start and end caps, filled with the winding rule; false: the ink has segments */
    bool stream_dot(ID2D1InkStyle *style, const Mat &m, ID2D1SimplifiedGeometrySink *sink)
    {
        D2D1_INK_POINT p; UINT32 shape; Mat nib;
        auto st = style ? live_pin<InkStyle>(style, ObjKind::InkStyle) : Pin<InkStyle>{};   /* checked by the caller */
        {
            FLock l(factory);
            if (!segs.empty()) return false;
            p = start; shape = st ? st->shape : NIB_ROUND; nib = st ? st->xf : IDENTITY;
        }
        auto at = [&](float ux, float uy) { Pt q = apply(nib, { ux * p.radius, uy * p.radius }); Pt r = apply(m, { p.x + q.x, p.y + q.y }); return D2D1_POINT_2F{ r.x, r.y }; };
        tt::AppCall ac;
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
bool nib_shape(UINT32 shape, float r, float tol, std::vector<Pt> &out)
{
    if (shape == NIB_SQUARE) {
        if (!tt::try_vec_grow(out, 4u)) return false;
        out.assign({ { -1, -1 }, { 1, -1 }, { 1, 1 }, { -1, 1 } });
        return true;
    }
    const float pi = 3.14159265f;
    float a = r > tol ? acosf(1 - tol / r) : pi / 8;
    float k = a > 0 ? ceilf(pi / a / 4) * 4 : 128;
    if (!(k >= 8)) k = 8;
    if (k > 128) k = 128;
    if (!tt::try_vec_grow(out, (size_t)k)) return false;
    out.resize((size_t)k);
    for (size_t i = 0; i < out.size(); i++) out[i] = { cosf(2 * pi * i / k), sinf(2 * pi * i / k) };
    return true;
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
    auto k = live_pin<Ink>(ink, ObjKind::Ink);
    auto st = style ? live_pin<InkStyle>(style, ObjKind::InkStyle) : Pin<InkStyle>{};
    if (!k || (style && !st)) return E_INVALIDARG;
    if ((f && k->factory != f) || (st && st->factory != k->factory)) return D2DERR_WRONG_FACTORY;
    if (!out) return S_OK;
    FLock l(k->factory);
    UINT32 shape = st ? st->shape : NIB_ROUND;
    Mat nib = st ? st->xf : IDENTITY;
    float rs = max_scale(nib) * max_scale(m), most = fabsf(k->start.radius);
    for (const auto &s : k->segs) most = fmaxf(most, fmaxf(fabsf(s.point1.radius), fmaxf(fabsf(s.point2.radius), fabsf(s.point3.radius))));
    std::vector<Pt> unit, pts;
    if (!nib_shape(shape, most * rs, tol, unit)) return E_OUTOFMEMORY;
    size_t want_pts = 0, want_hull = 0;
    if (__builtin_mul_overflow(unit.size(), (size_t)2u, &want_pts) ||
        __builtin_mul_overflow(want_pts, (size_t)2u, &want_hull) ||
        !tt::try_vec_grow(pts, want_pts))
        return E_OUTOFMEMORY;
    Poly piece;
    bool oom = false;
    /* the nib moving from a to b */
    auto sweep = [&](const D2D1_INK_POINT &a, const D2D1_INK_POINT &b) -> bool {
        pts.clear();
        for (const D2D1_INK_POINT *p : { &a, &b })
            for (Pt u : unit) {
                Pt q = apply(nib, u * p->radius);
                pts.push_back(apply(m, { p->x + q.x, p->y + q.y }));
            }
        if (!tt::try_vec_grow(piece.p, want_hull)) { oom = true; return false; }
        if (!hull(pts, piece) && (!flat || piece.p.empty())) return true;
        if (!tt::try_vec_grow(*out, out->size() + 1u)) { oom = true; return false; }
        out->push_back(std::move(piece));
        return true;
    };
    D2D1_INK_POINT from = k->start;
    if (k->segs.empty()) { if (!sweep(from, from)) return E_OUTOFMEMORY; }   /* a dot */
    for (const auto &s : k->segs) {
        const D2D1_INK_POINT c[4] = { from, s.point1, s.point2, s.point3 };
        int n = pieces(c, m, rs, tol);
        D2D1_INK_POINT a = from;
        for (int j = 1; j <= n; j++) {
            D2D1_INK_POINT b = j == n ? s.point3 : bezier(c, (float)j / n);
            if (!sweep(a, b)) return E_OUTOFMEMORY;
            a = b;
        }
        from = s.point3;
    }
    return oom ? E_OUTOFMEMORY : S_OK;
}

HRESULT ink_create(Factory *f, const D2D1_INK_POINT *start, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!readable(start, 1, 0, sizeof *start)) return E_INVALIDARG;
    auto *k = new (std::nothrow) Ink(f, *start);
    if (!k) return E_OUTOFMEMORY;
    return d2d_publish_out(out, k, static_cast<tt::IUnknown *>(static_cast<ID2D1Ink *>(k)));
}

HRESULT ink_style_create(Factory *f, const D2D1_INK_STYLE_PROPERTIES *p, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (p && (!readable(p, 1, 0, sizeof *p) || p->nibShape > NIB_SQUARE)) return E_INVALIDARG;
    auto *s = new (std::nothrow) InkStyle(f);
    if (!s) return E_OUTOFMEMORY;
    if (p) { s->shape = p->nibShape; s->xf = p->nibTransform; }
    return d2d_publish_out(out, s, static_cast<tt::IUnknown *>(static_cast<ID2D1InkStyle *>(s)));
}

/* ---- sprite batches ---- */
namespace {
struct SpriteBatch final : Com<SpriteBatch, ID2D1SpriteBatch> {
    Device *dev;
    FallibleVec<Sprite> sprites;
    explicit SpriteBatch(Device *d) : dev(d) { dev->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1SpriteBatch *>(this), this, this, ObjKind::SpriteBatch); }
    void unpublish() { live_unreg(static_cast<ID2D1SpriteBatch *>(this)); }
    ~SpriteBatch() { unpublish(); dev->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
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
    HRESULT WINAPI AddSprites(UINT32 n, const D2D1_RECT_F *dst, const D2D1_RECT_U *src, const D2D1_COLOR_F *col, const D2D1_MATRIX_3X2_F *xf,
                              UINT32 ds, UINT32 ss, UINT32 cs, UINT32 xs) override
    {
        if (!n || !dst) return S_OK;
        if (!given(n, dst, src, col, xf, ds, ss, cs, xs)) return E_INVALIDARG;
        FallibleVec<Sprite> tmp;
        if (!tmp.resize(n)) return E_OUTOFMEMORY;
        for (size_t i = 0; i < n; i++) {
            Sprite &s = tmp[i];
            s = Sprite{ {}, SPRITE_WHOLE, { 1, 1, 1, 1 }, IDENTITY };
            if ((dst && !tt_peek_copy(&s.dst, (const BYTE *)dst + i * ds, sizeof s.dst)) ||
                (src && !tt_peek_copy(&s.src, (const BYTE *)src + i * ss, sizeof s.src)) ||
                (col && !tt_peek_copy(&s.color, (const BYTE *)col + i * cs, sizeof s.color)) ||
                (xf && !tt_peek_copy(&s.xf, (const BYTE *)xf + i * xs, sizeof s.xf)))
                return E_INVALIDARG;
        }
        FLock l(dev->factory);
        if (n > UINT32_MAX - sprites.size()) return E_OUTOFMEMORY;
        if (!sprites.append(tmp.data(), n)) return E_OUTOFMEMORY;
        return S_OK;
    }
    HRESULT WINAPI SetSprites(UINT32 at, UINT32 n, const D2D1_RECT_F *dst, const D2D1_RECT_U *src, const D2D1_COLOR_F *col,
                              const D2D1_MATRIX_3X2_F *xf, UINT32 ds, UINT32 ss, UINT32 cs, UINT32 xs) override
    {
        if (!n) return S_OK;
        if (!given(n, dst, src, col, xf, ds, ss, cs, xs)) return E_INVALIDARG;
        {
            FLock l(dev->factory);
            if (!there(at, n)) return E_INVALIDARG;
        }
        FallibleVec<D2D1_RECT_F> dtmp;
        FallibleVec<D2D1_RECT_U> stmp;
        FallibleVec<D2D1_COLOR_F> ctmp;
        FallibleVec<D2D1_MATRIX_3X2_F> xtmp;
        if ((dst && !dtmp.resize(n)) || (src && !stmp.resize(n)) || (col && !ctmp.resize(n)) || (xf && !xtmp.resize(n)))
            return E_OUTOFMEMORY;
        for (size_t i = 0; i < n; i++) {
            if ((dst && !tt_peek_copy(&dtmp[i], (const BYTE *)dst + i * ds, sizeof dtmp[i])) ||
                (src && !tt_peek_copy(&stmp[i], (const BYTE *)src + i * ss, sizeof stmp[i])) ||
                (col && !tt_peek_copy(&ctmp[i], (const BYTE *)col + i * cs, sizeof ctmp[i])) ||
                (xf && !tt_peek_copy(&xtmp[i], (const BYTE *)xf + i * xs, sizeof xtmp[i])))
                return E_INVALIDARG;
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
        if ((dst && !writable(dst, n, sizeof *dst)) || (src && !writable(src, n, sizeof *src)) || (col && !writable(col, n, sizeof *col)) ||
            (xf && !writable(xf, n, sizeof *xf)))
            return E_INVALIDARG;
        FallibleVec<Sprite> tmp;
        {
            FLock l(dev->factory);
            if (!there(at, n)) return E_INVALIDARG;
            if (!tmp.assign(sprites.data() + at, n)) return E_OUTOFMEMORY;
        }
        for (UINT32 i = 0; i < n; i++) {
            const Sprite &s = tmp[i];
            if ((dst && !tt_poke_copy(dst + i, &s.dst, sizeof s.dst)) ||
                (src && !tt_poke_copy(src + i, &s.src, sizeof s.src)) ||
                (col && !tt_poke_copy(col + i, &s.color, sizeof s.color)) ||
                (xf && !tt_poke_copy(xf + i, &s.xf, sizeof s.xf)))
                return E_INVALIDARG;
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
    return d2d_publish_out(out, b, static_cast<tt::IUnknown *>(static_cast<ID2D1SpriteBatch *>(b)));
}

HRESULT sprites_of(tt::IUnknown *batch, Device *d, UINT32 start, UINT32 n, const Sprite **out,
                   tt::ComPtr<tt::IUnknown> *pin)
{
    *out = nullptr;
    if (pin) *pin = tt::ComPtr<tt::IUnknown>();
    auto b = live_pin<SpriteBatch>(batch, ObjKind::SpriteBatch);
    if (!b) return E_INVALIDARG;
    if (d && b->dev->factory != d->factory) return D2DERR_WRONG_FACTORY;   /* and its lock is not the one held */
    if (d && b->dev->dev != d->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    if (!n) return S_OK;
    if (!b->there(start, n)) return E_INVALIDARG;
    *out = b->sprites.data() + start;
    if (pin) *pin = tt::ComPtr<tt::IUnknown>(b.detach());
    return S_OK;
}

/* ---- image sources ---- */
namespace {
struct ImageSource final : Com<ImageSource, ID2D1ImageSourceFromWic> {
    LONG own_refs_ = 1;
    Device *dev;
    IWICBitmapSource_ *src;   /* NULL once let go of (RELEASE_SOURCE); changes only while it is made */
    D2D1_PIXEL_FORMAT pf;     /* of the cache: the alpha mode asked for */
    Bitmap *cache = nullptr;  /* the decoded image (or the DXGI surface: never dropped); under the factory lock */
    bool offered = false;
    const bool wic;           /* an ID2D1ImageSourceFromWic */
    /* Adopts an already-retained guest src ref so operator new never runs guest AddRef(). */
    ImageSource(Device *d, IWICBitmapSource_ *s, D2D1_PIXEL_FORMAT f) : dev(d), src(s), pf(f), wic(s != nullptr)
    { dev->AddRef(); }
    void publish() { live_reg_obj(static_cast<ID2D1ImageSourceFromWic *>(this), this, this, ObjKind::ImageSource); }
    void unpublish() { live_unreg(static_cast<ID2D1ImageSourceFromWic *>(this)); }
    ~ImageSource() { unpublish(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ImageSource *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        {
            tt::UnwindUndo rearm(self, destroy);
            if (Bitmap *b = self->cache) { self->cache = nullptr; b->Release(); }
            if (IWICBitmapSource_ *s = self->src) { self->src = nullptr; tt::com_release_safe(s); }
            if (Device *d = self->dev) { self->dev = nullptr; d->Release(); }
            rearm.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(ImageSource *self) { destroy(self); }
    bool try_addref()
    {
        LONG r = __atomic_load_n(&own_refs_, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&own_refs_, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI TT_NOSP AddRef() override
    {
        if (__builtin_expect(t_qi_top.get() != nullptr, 0)) qi_note_addref(static_cast<void *>(static_cast<ID2D1ImageSourceFromWic *>(this)));
        return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        if (__builtin_expect(t_qi_top.get() != nullptr, 0)) qi_note_release(static_cast<void *>(static_cast<ID2D1ImageSourceFromWic *>(this)));
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    /* Decodes off FLock (dropping FLock if caller already holds it) so guest WIC callbacks never deadlock FLock. */
    HRESULT ensure()
    {
        {
            FLock l(dev->factory);
            if (cache) return S_OK;
            if (!src) return D2DERR_WRONG_STATE;
        }
        AddRef();
        Bitmap *bm = nullptr;
        HRESULT hr;
        {
            FUnlock u(dev->factory, /*defer_drain=*/true);
            tt::UnwindUndo self_u(static_cast<ID2D1ImageSourceFromWic *>(this), [](void *p) {
                if (p) static_cast<ID2D1ImageSourceFromWic *>(p)->Release();
            });
            u.drain();
            hr = bitmap_from_wic(dev, src, &pf, 96, 96, 0, &bm);
            if (SUCCEEDED(hr) && bm) {
                tt::UnwindUndo bm_u(static_cast<ID2D1Bitmap1 *>(bm), [](void *p) {
                    if (p) static_cast<ID2D1Bitmap1 *>(p)->Release();
                });
                {
                    FLock l(dev->factory);
                    if (!cache) { cache = bm; bm = nullptr; }
                }
                bm_u.end();
                if (bm) bm->Release();
            }
            self_u.end();
            Release();
        }
        return SUCCEEDED(hr) ? S_OK : hr;
    }
    void drop()
    {
        Bitmap *b;
        { FLock l(dev->factory); b = cache; cache = nullptr; }
        if (b) b->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (!wic && *piid == IID_ID2D1ImageSourceFromWic) return E_NOINTERFACE;
        HRESULT hr = qi(*piid, out, { &IID_ID2D1Resource_, &IID_ID2D1Image, &IID_ID2D1ImageSource, &IID_ID2D1ImageSourceFromWic });
        if (QiScope *qs = t_qi_top.get(); SUCCEEDED(hr) && *piid == IID_ID2D1Image && qs) { qs->token = *out; qs->net_refs = 1; }
        return hr;
    }
    void WINAPI GetFactory(ID2D1Factory **f) override
    {
        if (!f) return;
        ID2D1Factory *fac = dev->factory;
        fac->AddRef();
        if (!tt_poke(f, fac)) fac->Release();
    }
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
        BOOL v = FALSE;
        return tt_poke(discarded, v) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI EnsureCached(const D2D1_RECT_U *r) override
    {
        if (r) {
            D2D1_RECT_U rv;
            if (!tt_peek_copy(&rv, r, sizeof rv)) return E_INVALIDARG;
            if (rv.left > rv.right || rv.top > rv.bottom) return E_INVALIDARG;
        }
        return ensure();
    }
    /* the cache is the whole image: it stays while any of it is to be kept, or when it could not be decoded again */
    HRESULT WINAPI TT_NOSP TrimCache(const D2D1_RECT_U *keep) override
    {
        D2D1_RECT_U kv{};
        if (keep) {
            if (!tt_peek_copy(&kv, keep, sizeof kv)) return E_INVALIDARG;
            if (kv.left > kv.right || kv.top > kv.bottom) return E_INVALIDARG;
        }
        if (src && !(keep && kv.left < kv.right && kv.top < kv.bottom)) drop();
        return S_OK;
    }
    void WINAPI GetSource(IWICBitmapSource_ **s) override
    {
        if (!s || !tt_mem_writable(s, sizeof *s)) return;
        IWICBitmapSource_ *cur = src;
        if (cur) { tt::AppCall ac; cur->AddRef(); }
        if (!tt_poke(s, cur) && cur && tt_probe_com_iface(cur, 3, true)) {
            tt::AppCall ac; cur->Release();
        }
    }
};
}

HRESULT image_source_bitmap(ID2D1Image *img, Factory *f, Bitmap **out)
{
    if (out) *out = nullptr;
    auto s = live_pin<ImageSource>(img, ObjKind::ImageSource);
    if (!s) return E_INVALIDARG;
    if (f && s->dev->factory != f) return D2DERR_WRONG_FACTORY;   /* never its lock under the caller's */
    if (!out || !f) return S_OK;
    {
        FLock l(f);
        if (s->offered) return E_INVALIDARG;
        if (s->cache) { *out = s->cache; (*out)->AddRef(); return S_OK; }
    }
    if (FAILED(s->ensure())) return E_INVALIDARG;
    FLock l(f);
    if (s->offered || !s->cache) return E_INVALIDARG;
    *out = s->cache;
    (*out)->AddRef();
    return S_OK;
}

static void safe_guest_rel(void *p)
{
    if (p && tt_probe_com_iface(p, 3, true)) { tt::AppCall ac; ((tt::IUnknown *)p)->Release(); }
}
struct DevicePin {
    Device *d;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit DevicePin(Device *x)
        : d(x), undo(x, [](void *p) { if (p) ((Device *)p)->Release(); })
    { if (d) d->AddRef(); }
    __attribute__((always_inline)) ~DevicePin() { undo.end(); if (d) d->Release(); }
    DevicePin(const DevicePin &) = delete;
    DevicePin &operator=(const DevicePin &) = delete;
};

HRESULT image_source_create(Device *d, IWICBitmapSource_ *src, UINT32 options, UINT32 alpha, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    /* decoding on demand needs the source kept */
    if (!tt_probe_com_iface(src, 8, true) || options > (RELEASE_SOURCE | CACHE_ON_DEMAND) || options == (RELEASE_SOURCE | CACHE_ON_DEMAND) ||
        alpha > D2D1_ALPHA_MODE_IGNORE)
        return E_INVALIDARG;
    DevicePin d_pin(d);
    /* straight pixels become premultiplied while they are read */
    D2D1_PIXEL_FORMAT pf = { DXGI_FORMAT_UNKNOWN_, alpha == D2D1_ALPHA_MODE_STRAIGHT ? (UINT32)D2D1_ALPHA_MODE_PREMULTIPLIED : alpha };
    tt::UnwindUndo src_undo(nullptr, [](void *p) {
        if (p && tt_probe_com_iface(p, 3, true)) { tt::AppCall ac; ((IWICBitmapSource_ *)p)->Release(); }
    });
    { tt::AppCall ac; src->AddRef(); }
    src_undo.held(src);
    auto *s = new (std::nothrow) ImageSource(d, src, pf);
    if (!s) {
        src_undo.end();
        if (tt_probe_com_iface(src, 3, true)) { tt::AppCall ac; src->Release(); }
        return E_OUTOFMEMORY;
    }
    src_undo.end();
    if (!(options & CACHE_ON_DEMAND)) {
        tt::UnwindUndo s_undo(s, [](void *p) { ((ImageSource *)p)->Release(); });
        HRESULT hr = s->ensure();
        if (FAILED(hr)) { s_undo.end(); s->Release(); return hr; }
        if (options & RELEASE_SOURCE) {
            IWICBitmapSource_ *old = s->src;
            s->src = nullptr;
            if (old && tt_probe_com_iface(old, 3, true)) d3d::release(old);
        }
        s_undo.end();
    }
    s->publish();
    if (!tt_poke(out, static_cast<tt::IUnknown *>(static_cast<ID2D1ImageSourceFromWic *>(s)))) {
        s->Release();
        return E_POINTER;
    }
    return S_OK;
}

/* YCbCr DXGI colour spaces (BT.601, BT.709, BT.2020; studio or full range) */
static bool ycbcr_space_params(UINT32 space, bool &studio, float &rv, float &gu, float &gv, float &bu)
{
    int matrix = -1; /* 0 = BT.601, 1 = BT.709, 2 = BT.2020 */
    switch (space) {
    case 5: case 7: studio = false; matrix = 0; break;
    case 6: studio = true; matrix = 0; break;
    case 8: case 22: studio = true; matrix = 1; break;
    case 9: studio = false; matrix = 1; break;
    case 10: case 13: case 15: case 16: case 18: case 23: case 24: studio = true; matrix = 2; break;
    case 11: case 19: studio = false; matrix = 2; break;
    default: return false;
    }
    if (matrix == 0) { rv = 1.402f; gu = 0.344136f; gv = 0.714136f; bu = 1.772f; }
    else if (matrix == 1) { rv = 1.5748f; gu = 0.187324f; gv = 0.468124f; bu = 1.8556f; }
    else { rv = 1.4746f; gu = 0.164553f; gv = 0.571353f; bu = 1.8814f; }
    return true;
}

struct YcbcrRead {
    Device *dev = nullptr;
    void *staging[3] = {};
    UINT32 n = 0;
    UINT32 mapped = 0;
    BYTE *px = nullptr;
};
static void ycbcr_read_cleanup(void *p)
{
    auto *yr = static_cast<YcbcrRead *>(p);
    if (!yr) return;
    tt::UnwindUndo again(yr, ycbcr_read_cleanup);
    while (yr->mapped) {
        UINT32 idx = --yr->mapped;
        if (!tt_unwind_ending && yr->dev && yr->staging[idx]) { OwnCtxLock cl(yr->dev); d3d::unmap(yr->dev->ctx, yr->staging[idx]); }
    }
    for (UINT32 i = 0; i < yr->n; i++) {
        void *s = yr->staging[i];
        yr->staging[i] = nullptr;
        if (s && !tt_unwind_ending) d3d::release(s);
    }
    if (yr->px) {
        BYTE *px = yr->px;
        yr->px = nullptr;
        free(px);
    }
    again.end();
    delete yr;
}

/* Convert NV12, P010, or 2/3-surface planar YCbCr (R8+R8G8, R16+R16G16, 3xR8, 3xR16) into opaque B8G8R8A8 */
static HRESULT ycbcr_to_bitmap(Device *d, void *const tex[3], const UINT fmt[3], UINT32 n, UINT32 space, Bitmap **out)
{
    *out = nullptr;
    bool studio = false;
    float rv = 0, gu = 0, gv = 0, bu = 0;
    if (!ycbcr_space_params(space, studio, rv, gu, gv, bu)) return E_INVALIDARG;

    d3d::TEX2D_DESC td[3] = {};
    for (UINT32 i = 0; i < n; i++) {
        d3d::tex_desc(tex[i], &td[i]);
        if (td[i].SampleCount > 1) return D2DERR_UNSUPPORTED_PIXEL_FORMAT;
        if (!(td[i].BindFlags & d3d::BIND_SHADER_RESOURCE)) return E_INVALIDARG;
    }
    UINT w = td[0].Width, h = td[0].Height;
    if (!w || !h || w > MAX_BITMAP || h > MAX_BITMAP) return E_INVALIDARG;
    bool is_nv12 = (n == 1 && fmt[0] == 103 /* NV12 */);
    bool is_p010 = (n == 1 && fmt[0] == 104 /* P010 */);
    bool is_16 = is_p010 || (fmt[0] == 56 /* R16_UNORM */);
    UINT sx = 2, sy = 2;
    if (is_nv12 || is_p010) {
        if ((w | h) & 1u) return E_INVALIDARG;
    } else {
        UINT cw = td[1].Width, ch = td[1].Height;
        if (!cw || !ch || (n == 3 && (td[2].Width != cw || td[2].Height != ch))) return E_INVALIDARG;
        sx = w / cw; sy = h / ch;
        if ((sx != 1 && sx != 2) || (sy != 1 && sy != 2) || cw * sx != w || ch * sy != h) return E_INVALIDARG;
    }

    size_t px_bytes = 0;
    if (!tt::checked_mul((size_t)w, (size_t)h, &px_bytes) ||
        !tt::checked_mul(px_bytes, (size_t)4u, &px_bytes) ||
        !tt::can_alloc_hw(px_bytes))
        return E_OUTOFMEMORY;

    auto *yr = new (std::nothrow) YcbcrRead();
    if (!yr) return E_OUTOFMEMORY;
    yr->dev = d;
    yr->n = n;
    tt::UnwindUndo yru(yr, ycbcr_read_cleanup);

    HRESULT hr = S_OK;
    for (UINT32 i = 0; i < n && SUCCEEDED(hr); i++) {
        d3d::TEX2D_DESC st = td[i];
        st.MipLevels = st.ArraySize = 1;
        st.SampleCount = 1; st.SampleQuality = 0;
        st.Usage = d3d::USAGE_STAGING; st.BindFlags = 0; st.CPUAccessFlags = d3d::CPU_READ; st.MiscFlags = 0;
        hr = d3d::create_tex2d(d->dev, &st, nullptr, &yr->staging[i]);
    }
    if (FAILED(hr)) {
        yru.end(); ycbcr_read_cleanup(yr);
        return hr;
    }
    yr->px = (BYTE *)malloc(px_bytes);
    if (!yr->px) {
        yru.end(); ycbcr_read_cleanup(yr);
        return E_OUTOFMEMORY;
    }
    BYTE *px = yr->px;

    d->submit();
    {
        OwnCtxLock cl(d);
        d3d::MAPPED m[3] = {};
        for (UINT32 i = 0; i < n && SUCCEEDED(hr); i++) {
            d3d::copy_region(d->ctx, yr->staging[i], 0, 0, tex[i], nullptr);   /* subresource 0 */
            hr = d3d::map(d->ctx, yr->staging[i], d3d::MAP_READ, &m[i]);
            if (SUCCEEDED(hr)) {
                yr->mapped++;
                size_t min_pitch = (size_t)td[i].Width * (is_16 ? 2u : 1u) * ((n == 2 && i == 1) ? 2u : 1u);
                if (!m[i].pData || m[i].RowPitch < min_pitch) hr = E_FAIL;
            }
        }
        if (SUCCEEDED(hr)) {
            const float ys = is_p010 ? (studio ? 255.0f / 876.0f : 255.0f / 1023.0f)
                           : is_16   ? (studio ? 255.0f / 56064.0f : 255.0f / 65535.0f)
                                     : (studio ? 255.0f / 219.0f : 1.0f);
            const float cs = is_p010 ? (studio ? 255.0f / 896.0f : 255.0f / 1023.0f)
                           : is_16   ? (studio ? 255.0f / 57344.0f : 255.0f / 65535.0f)
                                     : (studio ? 255.0f / 224.0f : 1.0f);
            const float yo = is_p010 ? (studio ? 64.0f : 0.0f)
                           : is_16   ? (studio ? 4096.0f : 0.0f)
                                     : (studio ? 16.0f : 0.0f);
            const float co = is_p010 ? 512.0f : is_16 ? 32768.0f : 128.0f;

            const BYTE *Y = (const BYTE *)m[0].pData;
            const BYTE *P1 = (n > 1) ? (const BYTE *)m[1].pData : (Y + (size_t)m[0].RowPitch * h);
            const BYTE *P2 = (n == 3) ? (const BYTE *)m[2].pData : nullptr;
            auto rd16 = [](const BYTE *p) -> uint16_t { uint16_t v; memcpy(&v, p, 2); return v; };

            for (UINT y = 0; y < h; y++) {
                UINT cy = y / sy;
                for (UINT x = 0; x < w; x++) {
                    UINT cx = x / sx;
                    float yv = 0, uv = 0, vv = 0;
                    if (is_nv12) {
                        const BYTE *c = P1 + (size_t)cy * m[0].RowPitch + (x & ~1u);
                        yv = (float)Y[(size_t)y * m[0].RowPitch + x];
                        uv = (float)c[0];
                        vv = (float)c[1];
                    } else if (is_p010) {
                        const BYTE *c = P1 + (size_t)cy * m[0].RowPitch + (size_t)(x & ~1u) * 2u;
                        yv = (float)(rd16(Y + (size_t)y * m[0].RowPitch + (size_t)x * 2u) >> 6);
                        uv = (float)(rd16(c) >> 6);
                        vv = (float)(rd16(c + 2) >> 6);
                    } else if (n == 2 && !is_16) {
                        const BYTE *c = P1 + (size_t)cy * m[1].RowPitch + (size_t)cx * 2u;
                        yv = (float)Y[(size_t)y * m[0].RowPitch + x];
                        uv = (float)c[0];
                        vv = (float)c[1];
                    } else if (n == 2 && is_16) {
                        const BYTE *c = P1 + (size_t)cy * m[1].RowPitch + (size_t)cx * 4u;
                        yv = (float)rd16(Y + (size_t)y * m[0].RowPitch + (size_t)x * 2u);
                        uv = (float)rd16(c);
                        vv = (float)rd16(c + 2);
                    } else if (!is_16) {
                        yv = (float)Y[(size_t)y * m[0].RowPitch + x];
                        uv = (float)P1[(size_t)cy * m[1].RowPitch + cx];
                        vv = (float)P2[(size_t)cy * m[2].RowPitch + cx];
                    } else {
                        yv = (float)rd16(Y + (size_t)y * m[0].RowPitch + (size_t)x * 2u);
                        uv = (float)rd16(P1 + (size_t)cy * m[1].RowPitch + (size_t)cx * 2u);
                        vv = (float)rd16(P2 + (size_t)cy * m[2].RowPitch + (size_t)cx * 2u);
                    }
                    float L = (yv - yo) * ys, u = (uv - co) * cs, v = (vv - co) * cs;
                    float rgb[3] = { L + bu * u, L - gu * u - gv * v, L + rv * v };   /* B, G, R */
                    BYTE *o = px + ((size_t)y * w + x) * 4u;
                    for (int k = 0; k < 3; k++) o[k] = (BYTE)(rgb[k] <= 0.0f ? 0 : rgb[k] >= 255.0f ? 255 : (int)(rgb[k] + 0.5f));
                    o[3] = 255;
                }
            }
        }
        while (yr->mapped) {
            UINT32 idx = --yr->mapped;
            d3d::unmap(d->ctx, yr->staging[idx]);
        }
    }
    for (UINT32 i = 0; i < n; i++) {
        void *s = yr->staging[i];
        yr->staging[i] = nullptr;
        d3d::release(s);
    }
    if (SUCCEEDED(hr)) hr = bitmap_create(d, { w, h }, px, w * 4, { DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, out);
    yru.end();
    ycbcr_read_cleanup(yr);
    return hr;
}

/* one surface on the context's D3D device (RGB, NV12, P010), or 2/3-surface planar YCbCr (R8+R8G8, R16+R16G16, 3xR8, 3xR16).
 * Win11: a colour space that does not fit the format, or surfaces that are not planes of one image: E_INVALIDARG. */
HRESULT image_source_from_dxgi(Device *d, tt::IUnknown **surfaces, UINT32 n, UINT32 space, UINT32 options, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (!n || n > 3 || options > 1 /* LOW_QUALITY_PRIMARY_CONVERSION */ || !readable(surfaces, n, sizeof *surfaces, sizeof *surfaces)) return E_INVALIDARG;
    DevicePin d_pin(d);
    tt::IUnknown *surfs[3] = {};
    if (!tt_peek_copy(surfs, surfaces, n * sizeof(*surfaces))) return E_INVALIDARG;
    void *tex[3] = {};
    UINT fmt[3] = {};
    HRESULT hr = S_OK;
    tt::UnwindUndo u0(nullptr, safe_guest_rel), u1(nullptr, safe_guest_rel), u2(nullptr, safe_guest_rel);
    auto set_u = [&](UINT32 i, void *p) { if (i == 0) u0.held(p); else if (i == 1) u1.held(p); else u2.held(p); };
    auto end_u = [&](UINT32 i) { if (i == 0) u0.end(); else if (i == 1) u1.end(); else u2.end(); };
    for (UINT32 i = 0; i < n && SUCCEEDED(hr); i++) {
        if (!safe_com_vtable(surfs[i])) { hr = E_INVALIDARG; break; }
        HRESULT qhr = d3d::qi(surfs[i], IID_ID3D11Texture2D_, &tex[i]);
        if (FAILED(qhr) || !tex[i]) { hr = E_INVALIDARG; break; }
        set_u(i, tex[i]);
        if (!tt_probe_com_iface(tex[i], 11, true)) { hr = E_INVALIDARG; break; }
        d3d::TEX2D_DESC td = {};
        d3d::tex_desc(tex[i], &td);
        void *dd = d3d::device_of(tex[i]);
        if (dd) safe_guest_rel(dd);   /* only compared */
        fmt[i] = td.Format;
        if (dd != d->dev) hr = D2DERR_WRONG_RESOURCE_DOMAIN;
    }
    bool is_ycbcr = false;
    if (SUCCEEDED(hr)) {
        if (n == 1) {
            is_ycbcr = (fmt[0] == 103 /* NV12 */ || fmt[0] == 104 /* P010 */);
        } else if (n == 2) {
            is_ycbcr = (fmt[0] == DXGI_FORMAT_R8_UNORM_ && fmt[1] == 49 /* R8G8_UNORM */) ||
                       (fmt[0] == 56 /* R16_UNORM */ && fmt[1] == 35 /* R16G16_UNORM */);
            if (!is_ycbcr) hr = E_INVALIDARG;
        } else {
            is_ycbcr = (fmt[0] == DXGI_FORMAT_R8_UNORM_ && fmt[1] == DXGI_FORMAT_R8_UNORM_ && fmt[2] == DXGI_FORMAT_R8_UNORM_) ||
                       (fmt[0] == 56 /* R16_UNORM */ && fmt[1] == 56 && fmt[2] == 56);
            if (!is_ycbcr) hr = E_INVALIDARG;
        }
    }
    Bitmap *b = nullptr;
    if (SUCCEEDED(hr)) {
        if (is_ycbcr) hr = ycbcr_to_bitmap(d, tex, fmt, n, space, &b);
        else hr = bitmap_wrap(d, tex[0], { DXGI_FORMAT_UNKNOWN_, D2D1_ALPHA_MODE_UNKNOWN }, 96, 96, &b);
    }
    tt::UnwindUndo b_undo(b, [](void *p) { if (p) ((Bitmap *)p)->Release(); });
    for (UINT32 i = 0; i < 3; i++) {
        end_u(i);
        if (tex[i]) safe_guest_rel(tex[i]);
    }
    b_undo.end();
    if (FAILED(hr)) return hr;
    /* RGB: sRGB-encoded (G22) or scRGB (G10, half floats), what the bitmap's format already means */
    if (!is_ycbcr && space != (b->pf.format == FMT_RGBA16F ? 1u /* RGB_FULL_G10_NONE_P709 */ : 0u /* RGB_FULL_G22_NONE_P709 */)) hr = E_INVALIDARG;
    else if (!b->srv) hr = E_INVALIDARG;   /* not a shader resource: cannot be drawn */
    auto *s = SUCCEEDED(hr) ? new (std::nothrow) ImageSource(d, nullptr, b->pf) : nullptr;
    if (SUCCEEDED(hr) && !s) hr = E_OUTOFMEMORY;
    if (FAILED(hr)) { b->Release(); return hr; }
    s->cache = b;
    s->publish();
    if (!tt_poke(out, static_cast<tt::IUnknown *>(static_cast<ID2D1ImageSource *>(s)))) {
        s->Release();
        return E_POINTER;
    }
    return S_OK;
}

/* ---- transformed image sources ---- */
namespace {
struct TransformedImageSource final : Com<TransformedImageSource, ID2D1TransformedImageSource> {
    ID2D1ImageSource *src;
    tt::IUnknown *fx;   /* the 2D affine transform effect of src that draws it */
    D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES props;
    TransformedImageSource(ID2D1ImageSource *s, tt::IUnknown *e, const D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES &p) : src(s), fx(e), props(p)
    { src->AddRef(); }
    void publish(Effect *efx) { live_reg_obj(static_cast<ID2D1TransformedImageSource *>(this), efx, this, ObjKind::Effect); }
    void unpublish() { live_unreg(static_cast<ID2D1TransformedImageSource *>(this)); }
    ~TransformedImageSource() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TransformedImageSource *>(p);
        if (!self || tt_unwind_ending) return;
        self->unpublish();
        if (self->fx || self->src) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (tt::IUnknown *e = self->fx) { self->fx = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); e->Release(); }
            if (ID2D1ImageSource *s = self->src) { self->src = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); s->Release(); }
            retry.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        HRESULT hr = qi(*piid, out, { &IID_ID2D1Resource_, &IID_ID2D1Image, &IID_ID2D1TransformedImageSource });
        if (QiScope *qs = t_qi_top.get(); SUCCEEDED(hr) && *piid == IID_ID2D1Image && qs) { qs->token = *out; qs->net_refs = 1; }
        return hr;
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { src->GetFactory(f); }
    void WINAPI GetSource(ID2D1ImageSource **s) override
    {
        if (!s) return;
        ID2D1ImageSource *cur = src;
        cur->AddRef();
        if (!tt_poke(s, cur)) cur->Release();
    }
    void WINAPI GetProperties(D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES *p) override
    {
        if (p) tt_poke_copy(p, &props, sizeof props);
    }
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
    D2D1_TRANSFORMED_IMAGE_SOURCE_PROPERTIES p;
    if (!props || !tt_peek_copy(&p, props, sizeof p)) return E_INVALIDARG;
    if (p.orientation < 1 || p.orientation > 8 || !(p.scaleX > 0) || !(p.scaleY > 0) || !std::isfinite(p.scaleX) || !std::isfinite(p.scaleY) ||
        p.interpolationMode > 5 /* HIGH_QUALITY_CUBIC */ || p.options > 1 /* DISABLE_DPI_SCALE */)
        return E_INVALIDARG;
    DevicePin d_pin(d);
    auto s = live_pin<ImageSource>(img, ObjKind::ImageSource);
    if (!s) return E_INVALIDARG;
    if (s->dev->factory != d->factory) return D2DERR_WRONG_FACTORY;   /* its cache is under that factory's lock */
    if (s->dev->dev != d->dev) return D2DERR_WRONG_RESOURCE_DOMAIN;
    UINT w = 0, h = 0;
    bool known;
    { FLock l(d->factory); known = s->cache != nullptr; if (known) { w = s->cache->w; h = s->cache->h; } }
    if (!known) {   /* not decoded (CACHE_ON_DEMAND or trimmed): the source is kept then */
        HRESULT hr = D2DERR_WRONG_STATE;
        if (s->src) { tt::AppCall ac; hr = s->src->GetSize(&w, &h); }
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
    Pin<Effect> epin;
    HRESULT hr = effect_create(d, CLSID_D2D12DAffineTransform_, &fx);
    if (SUCCEEDED(hr)) {
        epin = effect_of(fx);
        epin->SetInput(0, static_cast<ID2D1ImageSource *>(s.get()), FALSE);
        hr = epin->SetValue(0 /* InterpolationMode */, 0, (const BYTE *)&p.interpolationMode, sizeof(UINT32));
        if (SUCCEEDED(hr)) hr = epin->SetValue(1 /* BorderMode */, 0, (const BYTE *)&hard, sizeof hard);
        if (SUCCEEDED(hr)) hr = epin->SetValue(2 /* TransformMatrix */, 0, (const BYTE *)&m, sizeof m);
    }
    auto *t = SUCCEEDED(hr) ? new (std::nothrow) TransformedImageSource(static_cast<ID2D1ImageSource *>(s.get()), fx, p) : nullptr;
    if (SUCCEEDED(hr) && !t) hr = E_OUTOFMEMORY;
    if (FAILED(hr)) { epin.reset(); if (fx) fx->Release(); return hr; }
    t->publish(epin.get());
    epin.reset();
    if (!tt_poke(out, static_cast<tt::IUnknown *>(static_cast<ID2D1TransformedImageSource *>(t)))) {
        t->Release();
        return E_POINTER;
    }
    return S_OK;
}

} // namespace d2d
