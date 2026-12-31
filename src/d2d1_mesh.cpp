/*
 * Direct2D (d2d1.dll): ID2D1Mesh with its tessellation sink, and the pixels FillMesh covers. A mesh is drawn
 * like on Direct3D: aliased, every triangle for itself, so where triangles overlap a translucent brush is
 * blended more than once. All triangles have the same brush, so their order does not matter and one mask per
 * number of layers is enough.
 * Design: docs/arch/graphics.md, "Direct2D".
 */
#include "d2d1_internal.h"
#include "util/guest_array.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <new>

namespace d2d {
TT_GUID(IID_ID2D1Resource, 0x2cd90691, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1TessellationSink, 0x2cd906c1, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);
TT_GUID(IID_ID2D1Mesh, 0x2cd906c2, 0x12e2, 0x11dc, 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9);

namespace {

struct Mesh final : Com<Mesh, ID2D1Mesh> {
    Factory *factory;
    D2D1_TRIANGLE *triangles = nullptr;     /* malloc: a failure is an error code, not the end of the process; never change once closed */
    size_t count = 0, capacity = 0;
    enum { NEW, OPEN, CLOSED, BROKEN } state = NEW;   /* BROKEN: Close failed, or the sink was released without it */
    explicit Mesh(Factory *f) : factory(f) { factory_addref(f); }
    void publish() { live_reg_obj(static_cast<ID2D1Mesh *>(this), this, this, ObjKind::Mesh); }
    void unpublish() { live_unreg(static_cast<ID2D1Mesh *>(this)); }
    ~Mesh() { unpublish(); free(triangles); factory_release(factory); }
    void drop() { free(triangles); triangles = nullptr; count = capacity = 0; }
    bool add(const D2D1_TRIANGLE *t, UINT32 n)
    {
        size_t need = 0;
        /* Genuine D3D11 API limit: Draw(UINT VertexCount = count * 3). */
        if (!tt::checked_add(count, (size_t)n, &need) || need > UINT32_MAX / 3u) return false;
        if (need > capacity) {
            size_t want = need;
            if (capacity && capacity <= SIZE_MAX / 2 && capacity * 2 > want) want = capacity * 2;
            size_t bytes = 0;
            void *p = tt::checked_mul(want, sizeof *t, &bytes) ? realloc(triangles, bytes) : nullptr;
            if (!p && want > need && tt::checked_mul((want = need), sizeof *t, &bytes)) p = realloc(triangles, bytes);
            if (!p) return false;
            triangles = (D2D1_TRIANGLE *)p;
            capacity = want;
        }
        memcpy(triangles + count, t, (size_t)n * sizeof *t);
        count = need;
        return true;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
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
        {
            FLock l(mesh->factory);
            if (!closed) { mesh->state = Mesh::BROKEN; mesh->drop(); }
        }
        mesh->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        return qi(*piid, out, { &IID_ID2D1TessellationSink });
    }
    void WINAPI AddTriangles(const D2D1_TRIANGLE *t, UINT32 n) override
    {
        if (!t || !n) return;
        UINT32 verts = 0;
        size_t bytes = 0;
        if (!tt::checked_mul(n, (UINT32)3u, &verts) || !tt::checked_mul((size_t)n, sizeof(*t), &bytes)) {
            FLock l(mesh->factory);
            if (!closed && SUCCEEDED(error)) error = E_OUTOFMEMORY;
            return;
        }
        if (!tt_mem_readable(t, bytes)) {
            FLock l(mesh->factory);
            if (!closed && SUCCEEDED(error)) error = E_INVALIDARG;
            return;
        }
        const UINT32 chunk_cap = n < 4096u ? n : 4096u;
        tt::guest_array<D2D1_TRIANGLE, 64> tmp(chunk_cap);
        if (!tmp.p) {
            FLock l(mesh->factory);
            if (!closed && SUCCEEDED(error)) error = E_OUTOFMEMORY;
            return;
        }
        for (UINT32 off = 0; off < n; ) {
            UINT32 k = n - off < chunk_cap ? (n - off) : chunk_cap;
            if (!tmp.read(t + off, k)) {
                FLock l(mesh->factory);
                if (!closed && SUCCEEDED(error)) error = E_INVALIDARG;
                return;
            }
            FLock l(mesh->factory);
            if (closed || FAILED(error)) return;
            if (!mesh->add(tmp.p, k)) { error = E_OUTOFMEMORY; return; }
            off += k;
        }
    }
    HRESULT WINAPI Close() override
    {
        FLock l(mesh->factory);
        if (closed) return D2DERR_WRONG_STATE;
        closed = true;
        mesh->state = SUCCEEDED(error) ? Mesh::CLOSED : Mesh::BROKEN;
        if (FAILED(error)) mesh->drop();   /* it can never be drawn */
        return error;
    }
};

HRESULT WINAPI Mesh::Open(ID2D1TessellationSink **out)
{
    if (!tt_probe_out_ptr((void **)out)) return E_POINTER;
    MeshSink *ms = nullptr;
    {
        FLock l(factory);
        if (state != NEW) return D2DERR_WRONG_STATE;
        ms = new (std::nothrow) MeshSink(this);
        if (!ms) return E_OUTOFMEMORY;
        state = OPEN;
    }
    ID2D1TessellationSink *res = ms;
    if (!tt_probe_poke_copy(out, &res, sizeof(res))) {
        {
            FLock l(factory);
            ms->closed = true;
            state = NEW;
        }
        ms->Release();
        return E_POINTER;
    }
    return S_OK;
}
}

HRESULT create_mesh(Factory *f, tt::IUnknown **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    auto *m = new (std::nothrow) Mesh(f);
    if (!m) return E_OUTOFMEMORY;
    return d2d_publish_out(out, m);
}

HRESULT mesh_triangles(tt::IUnknown *mesh, Factory *f, MeshTriangles &out)
{
    out = {};
    auto p = live_pin<Mesh>(mesh, ObjKind::Mesh);
    if (!p) return E_INVALIDARG;
    if (f && p->factory != f) return D2DERR_WRONG_FACTORY;
    {
        FLock l(p->factory);
        if (p->state != Mesh::CLOSED) return D2DERR_WRONG_STATE;
        /* Once CLOSED, Mesh::triangles and count are immutable for the rest of Mesh's lifetime. */
        out.t = p->triangles;
        out.n = p->count;
    }
    out.keep = tt::ComPtr<tt::IUnknown>(p.detach());
    return S_OK;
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
    auto pixel = [](double c, int lo, int hi) {
        double v = ceil(c - 0.5);
        if (!(v > (double)lo)) return lo;
        if (v >= (double)hi) return hi;
        return (int)v;
    };
    if (clip.l >= clip.r || clip.t >= clip.b || !mesh_bounds(mesh, m, box)) return 0;
    out.x0 = pixel(box.left, clip.l, clip.r); out.w = pixel(box.right, clip.l, clip.r) - out.x0;
    out.y0 = pixel(box.top, clip.t, clip.b); out.h = pixel(box.bottom, clip.t, clip.b) - out.y0;
    if (out.w <= 0 || out.h <= 0) return 0;
    size_t n_px = 0;
    if (!tt::checked_mul((size_t)out.w, (size_t)out.h, &n_px) ||
        n_px > out.a.max_size() || !tt::try_alloc_probe(n_px)) {
        out.x0 = out.y0 = out.w = out.h = 0;
        out.a.clear();
        return 0;
    }
    out.a.assign(n_px, 0);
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
    if (r <= l || b <= t) { out.x0 = out.y0 = out.w = out.h = 0; out.a.clear(); return; }
    out.x0 = count.x0 + l; out.y0 = count.y0 + t; out.w = r - l; out.h = b - t;
    size_t n_px = 0;
    if (!tt::checked_mul((size_t)out.w, (size_t)out.h, &n_px) || n_px > out.a.max_size()) {
        out.x0 = out.y0 = out.w = out.h = 0;
        out.a.clear();
        return;
    }
    if (n_px > out.a.capacity()) std::vector<uint8_t>().swap(out.a);
    else out.a.clear();
    if (!tt::try_alloc_probe(n_px)) {
        out.x0 = out.y0 = out.w = out.h = 0;
        return;
    }
    out.a.resize(n_px);
    for (int y = 0; y < out.h; y++)
        for (int x = 0; x < out.w; x++) out.a[(size_t)y * out.w + x] = count.a[(size_t)(y + t) * count.w + x + l] > layer ? 255 : 0;
}

} // namespace d2d
