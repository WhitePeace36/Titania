/*
 * Direct2D (d2d1.dll): ID2D1Mesh with its tessellation sink, and the pixels FillMesh covers. A mesh is drawn
 * like on Direct3D: aliased, every triangle for itself, so where triangles overlap a translucent brush is
 * blended more than once. All triangles have the same brush, so their order does not matter and one mask per
 * number of layers is enough.
 * Design: docs/arch/graphics.md, "Direct2D".
 */
#include "d2d1.h"
#include <algorithm>
#include <new>

namespace d2d {
TT_GUID(IID_ID2D1Resource, 0x2cd90691, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1TessellationSink, 0x2cd906c1, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1Mesh, 0x2cd906c2, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_TT_D2D1Mesh, 0x7a17a2e0, 0x9e0a, 0x4c11, 0x8f, 0x3e, 0x54, 0x69, 0x74, 0x61, 0x6e, 0x69);   /* Titania's own: answered with the Mesh */

namespace {
constexpr size_t MAX_TRIANGLES = 1u << 26;   /* 1.5 GB */

struct Mesh final : tt::Com<Mesh, ID2D1Mesh> {
    Factory *factory;
    D2D1_TRIANGLE *triangles = nullptr;     /* malloc: a failure is an error code, not the end of the process; never change once closed */
    size_t count = 0, capacity = 0;
    enum { NEW, OPEN, CLOSED, BROKEN } state = NEW;   /* BROKEN: Close failed, or the sink was released without it */
    explicit Mesh(Factory *f) : factory(f) { factory_addref(f); }
    ~Mesh() { free(triangles); factory_release(factory); }
    void drop() { free(triangles); triangles = nullptr; count = capacity = 0; }
    bool add(const D2D1_TRIANGLE *t, UINT32 n)
    {
        if (n > MAX_TRIANGLES - count) return false;
        if (count + n > capacity) {
            size_t want = std::max(count + n, std::min(capacity * 2, MAX_TRIANGLES));
            void *p = realloc(triangles, want * sizeof *t);
            if (!p && want > count + n) p = realloc(triangles, (want = count + n) * sizeof *t);
            if (!p) return false;
            triangles = (D2D1_TRIANGLE *)p;
            capacity = want;
        }
        memcpy(triangles + count, t, n * sizeof *t);
        count += n;
        return true;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_TT_D2D1Mesh) { AddRef(); *out = this; return S_OK; }
        return qi(*piid, out, { &IID_ID2D1Resource, &IID_ID2D1Mesh });
    }
    void WINAPI GetFactory(ID2D1Factory **f) override { if (!f || !tt_mem_writable(f, sizeof *f)) return; *f = factory_iface(factory); ((tt::IUnknown *)*f)->AddRef(); }
    HRESULT WINAPI Open(ID2D1TessellationSink **out) override;
};

struct MeshSink final : tt::Com<MeshSink, ID2D1TessellationSink> {
    Mesh *mesh;
    bool closed = false;
    HRESULT error = S_OK;   /* what Close returns */
    explicit MeshSink(Mesh *m) : mesh(m) { m->AddRef(); }
    ~MeshSink()
    {
        if (!closed) { mesh->state = Mesh::BROKEN; mesh->drop(); }
        mesh->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ID2D1TessellationSink }); }
    void WINAPI AddTriangles(const D2D1_TRIANGLE *t, UINT32 n) override
    {
        if (!closed && t && n && SUCCEEDED(error) && !mesh->add(t, n)) error = E_OUTOFMEMORY;
    }
    HRESULT WINAPI Close() override
    {
        if (closed) return D2DERR_WRONG_STATE;
        closed = true;
        mesh->state = SUCCEEDED(error) ? Mesh::CLOSED : Mesh::BROKEN;
        if (FAILED(error)) mesh->drop();   /* it can never be drawn */
        return error;
    }
};

HRESULT WINAPI Mesh::Open(ID2D1TessellationSink **out)
{
    if (!out) return E_POINTER;
    *out = nullptr;
    if (state != NEW) return D2DERR_WRONG_STATE;
    auto *ms = new (std::nothrow) MeshSink(this);
    if (!ms) return E_OUTOFMEMORY;
    state = OPEN;
    *out = ms;
    return S_OK;
}
}

HRESULT create_mesh(Factory *f, tt::IUnknown **out)
{
    if (!out) return E_POINTER;
    *out = new Mesh(f);
    return S_OK;
}

HRESULT mesh_triangles(tt::IUnknown *mesh, Factory *f, MeshTriangles &out)
{
    Mesh *m = nullptr;
    if (!safe_com_vtable(mesh) || FAILED(mesh->QueryInterface(IID_TT_D2D1Mesh, (void **)&m)) || !m) return E_INVALIDARG;
    out.keep = tt::ComPtr<tt::IUnknown>(m);
    out.t = m->triangles;
    out.n = m->count;
    return f && m->factory != f ? D2DERR_WRONG_FACTORY : m->state != Mesh::CLOSED ? D2DERR_WRONG_STATE : S_OK;
}

/* the corners on the target; false: not all of them are finite */
static bool corners(const D2D1_TRIANGLE &t, const Mat &m, Pt p[3])
{
    p[0] = apply(m, { t.point1.x, t.point1.y });
    p[1] = apply(m, { t.point2.x, t.point2.y });
    p[2] = apply(m, { t.point3.x, t.point3.y });
    return std::all_of(p, p + 3, [](Pt q) { return isfinite(q.x) && isfinite(q.y); });
}

bool mesh_bounds(const MeshTriangles &mesh, const Mat &m, D2D1_RECT_F &out)
{
    Pt v[3];
    out = { INFINITY, INFINITY, -INFINITY, -INFINITY };
    for (size_t i = 0; i < mesh.n; i++)
        if (corners(mesh.t[i], m, v)) for (Pt q : v) out = { fminf(out.left, q.x), fminf(out.top, q.y), fmaxf(out.right, q.x), fmaxf(out.bottom, q.y) };
    return out.left <= out.right;
}

int rasterize_triangles(const MeshTriangles &mesh, const Mat &m, const IRect &clip, Mask &out)
{
    Pt v[3];
    D2D1_RECT_F box;
    /* the first pixel whose centre is not left of (above) c, within the clip */
    auto pixel = [](double c, int lo, int hi) { return (int)std::clamp(ceil(c - 0.5), (double)lo, (double)hi); };
    if (clip.l >= clip.r || clip.t >= clip.b || !mesh_bounds(mesh, m, box)) return 0;
    out.x0 = pixel(box.left, clip.l, clip.r); out.w = pixel(box.right, clip.l, clip.r) - out.x0;
    out.y0 = pixel(box.top, clip.t, clip.b); out.h = pixel(box.bottom, clip.t, clip.b) - out.y0;
    if (out.w <= 0 || out.h <= 0) return 0;
    out.a.assign((size_t)out.w * out.h, 0);
    uint8_t most = 0;
    for (size_t i = 0; i < mesh.n; i++) {
        if (!corners(mesh.t[i], m, v)) continue;
        float top = fminf(v[0].y, fminf(v[1].y, v[2].y)), bottom = fmaxf(v[0].y, fmaxf(v[1].y, v[2].y));
        for (int y = pixel(top, out.y0, out.y0 + out.h), y1 = pixel(bottom, out.y0, out.y0 + out.h); y < y1; y++) {
            double yc = y + 0.5, x[2];
            int n = 0;
            for (int k = 0; k < 3; k++) {
                Pt p = v[k], q = v[(k + 1) % 3];
                if (p.y > q.y) std::swap(p, q);   /* the same x for both triangles of an edge: no gap, no pixel twice */
                if (!(yc >= p.y && yc < q.y) || n == 2) continue;
                Pt o = yc - p.y < q.y - yc ? p : q;   /* from the nearer end: the other one may be very far away */
                x[n++] = o.x + (yc - o.y) * (((double)q.x - p.x) / ((double)q.y - p.y));
            }
            if (n < 2) continue;
            uint8_t *row = &out.a[(size_t)(y - out.y0) * out.w];
            for (int px = pixel(std::min(x[0], x[1]), out.x0, out.x0 + out.w), x1 = pixel(std::max(x[0], x[1]), out.x0, out.x0 + out.w); px < x1; px++)
                if (row[px - out.x0] < 255) most = std::max(most, ++row[px - out.x0]);
        }
    }
    return most;
}

void mask_layer(const Mask &count, int layer, Mask &out)
{
    int l = count.w, r = 0, t = count.h, b = 0;
    for (int y = 0; y < count.h; y++)
        for (int x = 0; x < count.w; x++)
            if (count.a[(size_t)y * count.w + x] > layer) { l = std::min(l, x); r = std::max(r, x + 1); t = std::min(t, y); b = y + 1; }
    out.x0 = count.x0 + l; out.y0 = count.y0 + t; out.w = r - l; out.h = b - t;
    out.a.resize((size_t)out.w * out.h);
    for (int y = 0; y < out.h; y++)
        for (int x = 0; x < out.w; x++) out.a[(size_t)y * out.w + x] = count.a[(size_t)(y + t) * count.w + x + l] > layer ? 255 : 0;
}

} // namespace d2d
