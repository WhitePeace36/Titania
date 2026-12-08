/*
 * Direct2D (d2d1.dll): ID2D1Mesh with its tessellation sink, and the pixels FillMesh covers. A mesh is drawn
 * like on Direct3D: aliased, every triangle for itself, so where triangles overlap a translucent brush is
 * blended more than once. All triangles have the same brush, so their order does not matter and one mask per
 * number of layers is enough.
 * Design: docs/arch/graphics.md, "Direct2D".
 */
#include "d2d1.h"
#include <algorithm>

namespace d2d {
TT_GUID(IID_ID2D1Resource, 0x2cd90691, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1TessellationSink, 0x2cd906c1, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1Mesh, 0x2cd906c2, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_TT_D2D1Mesh, 0x7a17a2e0, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);   /* Titania's own: answered with the Mesh */

namespace {
struct Mesh final : tt::Com<Mesh, ID2D1Mesh> {
    Factory *factory;
    std::vector<D2D1_TRIANGLE> triangles;   /* never change once closed */
    enum { NEW, OPEN, CLOSED, BROKEN } state = NEW;   /* BROKEN: the sink was released without Close */
    explicit Mesh(Factory *f) : factory(f) { factory_addref(f); }
    ~Mesh() { factory_release(factory); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_TT_D2D1Mesh) { AddRef(); *out = this; return S_OK; }
        return qi(iid, out, { &IID_ID2D1Resource, &IID_ID2D1Mesh });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { *f = factory_iface(factory); ((tt::IUnknown *)*f)->AddRef(); }
    HRESULT WINAPI Open(ID2D1TessellationSink **out) override;
};

struct MeshSink final : tt::Com<MeshSink, ID2D1TessellationSink> {
    Mesh *mesh;
    bool closed = false;
    explicit MeshSink(Mesh *m) : mesh(m) { m->AddRef(); }
    ~MeshSink()
    {
        if (!closed) mesh->state = Mesh::BROKEN;
        mesh->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1TessellationSink }); }
    void WINAPI AddTriangles(const D2D1_TRIANGLE *t, UINT32 n) override
    {
        if (!closed && t) mesh->triangles.insert(mesh->triangles.end(), t, t + n);
    }
    HRESULT WINAPI Close() override
    {
        if (closed) return D2DERR_WRONG_STATE;
        closed = true;
        mesh->state = Mesh::CLOSED;
        return S_OK;
    }
};

HRESULT WINAPI Mesh::Open(ID2D1TessellationSink **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (state != NEW) return D2DERR_WRONG_STATE;
    state = OPEN;
    *out = new MeshSink(this);
    return S_OK;
}
}

HRESULT create_mesh(Factory *f, tt::IUnknown **out)
{
    if (!out) return E_POINTER;
    *out = new Mesh(f);
    return S_OK;
}

HRESULT mesh_triangles(tt::IUnknown *mesh, Factory *f, const std::vector<D2D1_TRIANGLE> **out)
{
    Mesh *m = nullptr;
    if (!mesh || FAILED(mesh->QueryInterface(IID_TT_D2D1Mesh, (void **)&m))) return E_INVALIDARG;
    HRESULT hr = m->factory != f ? D2DERR_WRONG_FACTORY : m->state != Mesh::CLOSED ? D2DERR_WRONG_STATE : S_OK;
    *out = &m->triangles;   /* the caller's reference keeps them */
    m->Release();
    return hr;
}

bool rasterize_triangles(const std::vector<D2D1_TRIANGLE> &triangles, const Mat &m, const IRect &clip, Mask &out)
{
    std::vector<Pt> v;
    v.reserve(triangles.size() * 3);
    float l = INFINITY, t = INFINITY, r = -INFINITY, b = -INFINITY;
    for (const D2D1_TRIANGLE &tri : triangles) {
        Pt p[3] = { apply(m, { tri.point1.x, tri.point1.y }), apply(m, { tri.point2.x, tri.point2.y }), apply(m, { tri.point3.x, tri.point3.y }) };
        if (!std::all_of(p, p + 3, [](Pt q) { return isfinite(q.x) && isfinite(q.y); })) continue;
        for (Pt q : p) { v.push_back(q); l = fminf(l, q.x); t = fminf(t, q.y); r = fmaxf(r, q.x); b = fmaxf(b, q.y); }
    }
    /* the first pixel whose centre is not left of (above) c, within the clip */
    auto pixel = [](double c, int lo, int hi) { return (int)std::clamp(ceil(c - 0.5), (double)lo, (double)hi); };
    if (v.empty() || clip.l >= clip.r || clip.t >= clip.b) return false;
    out.x0 = pixel(l, clip.l, clip.r); out.w = pixel(r, clip.l, clip.r) - out.x0;
    out.y0 = pixel(t, clip.t, clip.b); out.h = pixel(b, clip.t, clip.b) - out.y0;
    if (out.w <= 0 || out.h <= 0) return false;
    out.a.assign((size_t)out.w * out.h, 0);
    for (size_t i = 0; i < v.size(); i += 3) {
        float top = fminf(v[i].y, fminf(v[i + 1].y, v[i + 2].y)), bottom = fmaxf(v[i].y, fmaxf(v[i + 1].y, v[i + 2].y));
        for (int y = pixel(top, out.y0, out.y0 + out.h), y1 = pixel(bottom, out.y0, out.y0 + out.h); y < y1; y++) {
            double yc = y + 0.5, x[2];
            int n = 0;
            for (int k = 0; k < 3; k++) {
                Pt p = v[i + k], q = v[i + (k + 1) % 3];
                if (p.y > q.y) std::swap(p, q);   /* the same x for both triangles of an edge: no gap, no pixel twice */
                if (!(yc >= p.y && yc < q.y) || n == 2) continue;
                Pt o = yc - p.y < q.y - yc ? p : q;   /* from the nearer end: the other one may be very far away */
                x[n++] = o.x + (yc - o.y) * (((double)q.x - p.x) / ((double)q.y - p.y));
            }
            if (n < 2) continue;
            uint8_t *row = &out.a[(size_t)(y - out.y0) * out.w];
            for (int px = pixel(std::min(x[0], x[1]), out.x0, out.x0 + out.w), x1 = pixel(std::max(x[0], x[1]), out.x0, out.x0 + out.w); px < x1; px++)
                if (row[px - out.x0] < 255) row[px - out.x0]++;
        }
    }
    return true;
}

bool mask_layer(const Mask &count, int layer, Mask &out)
{
    int l = count.w, r = 0, t = count.h, b = 0;
    for (int y = 0; y < count.h; y++)
        for (int x = 0; x < count.w; x++)
            if (count.a[(size_t)y * count.w + x] > layer) { l = std::min(l, x); r = std::max(r, x + 1); t = std::min(t, y); b = y + 1; }
    if (l >= r) return false;
    out.x0 = count.x0 + l; out.y0 = count.y0 + t; out.w = r - l; out.h = b - t;
    out.a.resize((size_t)out.w * out.h);
    for (int y = 0; y < out.h; y++)
        for (int x = 0; x < out.w; x++) out.a[(size_t)y * out.w + x] = count.a[(size_t)(y + t) * count.w + x + l] > layer ? 255 : 0;
    return true;
}

} // namespace d2d
