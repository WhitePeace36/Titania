/* Drawing Direct2D's effects (d2d1.dll; the effects themselves: src/d2d1_effect.cpp, shaders: src/d2d1_effects.hlsl).
 * A graph is evaluated in pixels of the target, without the context's transform: every effect's bounds from its
 * inputs to its output, then the part of each that is needed from the output back, then each once into a
 * texture of that part. The device context draws the last texture like a bitmap. */
#include "d2d1_effect.h"
#include "d2d1_effect_shaders.h"
#include "util/unwind_undo.h"
#include <float.h>

namespace d2d {
namespace {
/* pixels; sides may be infinite */
struct Box {
    double l, t, r, b;
    bool empty() const { return !(l < r && t < b); }
    double w() const { return r - l; }
    double h() const { return b - t; }
};
const Box NOTHING = { 0, 0, 0, 0 }, EVERYTHING = { -INFINITY, -INFINITY, INFINITY, INFINITY };
Box cut(const Box &a, const Box &b)
{
    Box r = { fmax(a.l, b.l), fmax(a.t, b.t), fmin(a.r, b.r), fmin(a.b, b.b) };
    return r.empty() ? NOTHING : r;
}
Box join(const Box &a, const Box &b)
{
    if (a.empty()) return b;
    if (b.empty()) return a;
    return { fmin(a.l, b.l), fmin(a.t, b.t), fmax(a.r, b.r), fmax(a.b, b.b) };
}
Box grow(const Box &a, double x, double y) { return a.empty() ? NOTHING : Box{ a.l - x, a.t - y, a.r + x, a.b + y }; }
/* what is ever drawn: +-2^31 pixels, Windows' infinity. Finite sides whose width is finite too (a side that is no
 * number: nothing) */
const double LIMIT = 2147483648.0;
Box limited(const Box &a)
{
    auto side = [](double v) { return fmin(fmax(v, -LIMIT), LIMIT); };
    Box r = { side(a.l), side(a.t), side(a.r), side(a.b) };
    return r.empty() ? NOTHING : r;
}
Box outward(const Box &a, double grid = 1) { return { floor(a.l / grid) * grid, floor(a.t / grid) * grid, ceil(a.r / grid) * grid, ceil(a.b / grid) * grid }; }
/* the pixels whose centres are inside */
Box centres(const Box &a)
{
    Box r = { floor(a.l + 0.5), floor(a.t + 0.5), ceil(a.r - 0.5), ceil(a.b - 0.5) };
    return r.empty() ? NOTHING : r;
}

/* [x y 1] * m = [x' y' w'] */
struct Hom {
    double m[3][3] = { { 1, 0, 0 }, { 0, 1, 0 }, { 0, 0, 1 } };
    bool affine() const { return m[0][2] == 0 && m[1][2] == 0 && m[2][2] == 1; }
    void apply(double x, double y, double out[3]) const { for (int c = 0; c < 3; c++) out[c] = x * m[0][c] + y * m[1][c] + m[2][c]; }
    bool invert(Hom *o) const
    {
        double det = 0;
        for (int i = 0; i < 3; i++) det += m[0][i] * (m[1][(i + 1) % 3] * m[2][(i + 2) % 3] - m[1][(i + 2) % 3] * m[2][(i + 1) % 3]);
        if (!isfinite(det) || fabs(det) < 1e-12) return false;
        for (int r = 0; r < 3; r++)
            for (int c = 0; c < 3; c++)
                o->m[c][r] = (m[(r + 1) % 3][(c + 1) % 3] * m[(r + 2) % 3][(c + 2) % 3] - m[(r + 1) % 3][(c + 2) % 3] * m[(r + 2) % 3][(c + 1) % 3]) / det;
        return true;
    }
    /* the box of what is in front of the viewer; *behind: something is not */
    Box bounds(const Box &b, bool *behind = nullptr) const
    {
        const double MIN_W = 1e-4;
        if (behind) *behind = false;
        if (b.empty()) return NOTHING;
        if (!isfinite(b.l) || !isfinite(b.t) || !isfinite(b.r) || !isfinite(b.b)) {
            if (!affine() || m[0][1] != 0 || m[1][0] != 0) return EVERYTHING;
            double x0 = b.l * m[0][0] + m[2][0], x1 = b.r * m[0][0] + m[2][0], y0 = b.t * m[1][1] + m[2][1], y1 = b.b * m[1][1] + m[2][1];
            return { fmin(x0, x1), fmin(y0, y1), fmax(x0, x1), fmax(y0, y1) };
        }
        double p[4][3];
        apply(b.l, b.t, p[0]); apply(b.r, b.t, p[1]); apply(b.r, b.b, p[2]); apply(b.l, b.b, p[3]);
        Box o = { INFINITY, INFINITY, -INFINITY, -INFINITY };
        auto add = [&](double x, double y, double w) { o = { fmin(o.l, x / w), fmin(o.t, y / w), fmax(o.r, x / w), fmax(o.b, y / w) }; };
        for (int i = 0; i < 4; i++) {
            const double *a = p[i], *c = p[(i + 1) % 4];
            if (a[2] >= MIN_W) add(a[0], a[1], a[2]);
            else if (behind) *behind = true;
            if ((a[2] >= MIN_W) != (c[2] >= MIN_W)) {
                double t = (MIN_W - a[2]) / (c[2] - a[2]);
                add(a[0] + (c[0] - a[0]) * t, a[1] + (c[1] - a[1]) * t, MIN_W);
            }
        }
        return o;
    }
};

/* ---- what the effects' properties mean in pixels ---- */
struct M44 { double m[4][4]; };
M44 mul44(const M44 &a, const M44 &b)
{
    M44 r = {};
    for (int i = 0; i < 4; i++) for (int j = 0; j < 4; j++) for (int k = 0; k < 4; k++) r.m[i][j] += a.m[i][k] * b.m[k][j];
    return r;
}
M44 move44(double x, double y, double z) { return { { { 1, 0, 0, 0 }, { 0, 1, 0, 0 }, { 0, 0, 1, 0 }, { x, y, z, 1 } } }; }
/* like Matrix4x4F::RotationX, -Y and -Z: degrees about one axis */
M44 turn44(int axis, double degrees)
{
    double a = degrees * M_PI / 180, s = sin(a), c = cos(a);
    int i = (axis + 1) % 3, j = (axis + 2) % 3;
    M44 r = move44(0, 0, 0);
    r.m[i][i] = c; r.m[i][j] = s; r.m[j][i] = -s; r.m[j][j] = c;
    return r;
}
M44 perspective44(const Effect &e)
{
    const float depth = e.f(2)[0], *po = e.f(3), *lo = e.f(4), *go = e.f(5), *ro = e.f(6), *rot = e.f(7);
    M44 m = mul44(move44(lo[0], lo[1], lo[2]), move44(-ro[0], -ro[1], -ro[2]));
    for (int i = 0; i < 3; i++) m = mul44(m, turn44(i, rot[i]));
    m = mul44(m, move44(ro[0] + go[0] - po[0], ro[1] + go[1] - po[1], ro[2] + go[2]));
    M44 p = move44(0, 0, 0);
    if (depth > 0) p.m[2][3] = -1.0 / depth;
    return mul44(mul44(m, p), move44(po[0], po[1], 0));
}

Hom transform_of(const EffectHost &h, const Effect &e)
{
    Hom r;
    if (e.desc.kind == FX_AFFINE) {
        const float *m = e.f(2);
        for (int i = 0; i < 3; i++) for (int j = 0; j < 2; j++) r.m[i][j] = m[i * 2 + j];
    } else if (e.desc.kind == FX_SCALE) {
        const float *s = e.f(0), *c = e.f(1);
        for (int i = 0; i < 2; i++) { r.m[i][i] = s[i]; r.m[2][i] = c[i] * (1.0 - s[i]); }
    } else {
        M44 m;
        if (e.desc.kind == FX_3D) for (int i = 0; i < 16; i++) m.m[i / 4][i % 4] = e.f(2)[i];
        else m = perspective44(e);
        static const int row[3] = { 0, 1, 3 };   /* z is 0 before the transform and not used after it */
        for (int i = 0; i < 3; i++) for (int j = 0; j < 3; j++) r.m[i][j] = m.m[row[i]][row[j]];
    }
    const double s[3] = { h.sx(), h.sy(), 1 };
    for (int i = 0; i < 3; i++) for (int j = 0; j < 3; j++) r.m[i][j] *= s[j] / s[i];
    return r;
}
bool hard_edges(const Effect &e)
{
    switch (e.desc.kind) {
    case FX_AFFINE: case FX_PERSPECTIVE: case FX_3D: case FX_CROP: return e.u(1) == 1;
    case FX_BLUR: return e.u(2) == 1;
    case FX_SCALE: case FX_DIRECTIONAL_BLUR: return e.u(3) == 1;
    default: return false;
    }
}
Box rect_of(const EffectHost &h, const Effect &e)   /* of crop and tile */
{
    const float *r = e.f(0);
    return { r[0] * h.sx(), r[1] * h.sy(), r[2] * h.sx(), r[3] * h.sy() };
}
/* the Gaussian's standard deviation along the pixels' axes; directional: along dir, which is as long as it is in pixels */
struct Sigma { double x, y; };
Sigma sigma_of(const EffectHost &h, const Effect &e) { return { e.f(0)[0] * h.sx(), e.f(0)[0] * h.sy() }; }
Sigma directional_sigma(const EffectHost &h, const Effect &e)   /* a vector: counterclockwise from the x axis */
{
    double a = fmod(e.f(1)[0], 360) * M_PI / 180;
    return { e.f(0)[0] * cos(a) * h.sx(), -e.f(0)[0] * sin(a) * h.sy() };
}
/* how far a Gaussian reaches */
double reach(double sigma) { return ceil(3 * fabs(sigma) - 1e-6); }
/* the D2D1_GAUSSIANBLUR_OPTIMIZATION: a wide blur is drawn with pixels this many times as big, so that the deviation
 * is still 2, 4 or 8 of them or more */
double reduction(double sigma, UINT32 optimization)
{
    double f = 1, least = optimization == 0 ? 2 : optimization == 1 ? 4 : 8;
    while (f < 0x1p40 && sigma / (f * 2) >= least) f *= 2;
    return f;
}
double blur_reduction(const Effect &e, Sigma s) { return reduction(fmin(s.x, s.y), e.u(e.desc.kind == FX_SHADOW ? 2 : 1)); }
struct Kernel { int n, before; };   /* morphology: samples, how many of them are left of the pixel */
Kernel morphology_of(double size, double scale)
{
    int n = (int)fmin(fmax(1, round(size * scale)), MAX_BITMAP);
    return { n, n / 2 };
}

/* the output's bounds from the inputs' */
Box output_bounds(const EffectHost &h, const Effect &e, const std::vector<Box> &in)
{
    switch (e.desc.kind) {
    case FX_FLOOD: return EVERYTHING;
    case FX_AFFINE: case FX_SCALE: case FX_PERSPECTIVE: case FX_3D: {
        Hom t = transform_of(h, e), inv;
        if (!t.invert(&inv)) return NOTHING;
        return centres(t.bounds(hard_edges(e) ? in[0] : grow(in[0], 0.5, 0.5)));
    }
    case FX_CROP: {
        Box r = rect_of(h, e);
        return cut(in[0], hard_edges(e) ? outward(r) : r);
    }
    case FX_BORDER: return in[0].empty() ? NOTHING : EVERYTHING;
    case FX_TILE: {
        Box r = rect_of(h, e);
        return isfinite(r.w()) && isfinite(r.h()) && r.w() > 0 && r.h() > 0 && !in[0].empty() ? EVERYTHING : NOTHING;
    }
    case FX_BLUR: case FX_SHADOW: {
        if (hard_edges(e)) return in[0];
        Sigma s = sigma_of(h, e);
        return grow(in[0], reach(s.x), reach(s.y));
    }
    case FX_DIRECTIONAL_BLUR: {
        if (hard_edges(e)) return in[0];
        Sigma s = directional_sigma(h, e);
        return grow(in[0], reach(s.x), reach(s.y));
    }
    case FX_MORPHOLOGY: {
        if (e.u(0) == 0 || in[0].empty()) return in[0];
        Kernel x = morphology_of(e.u(1), h.sx()), y = morphology_of(e.u(2), h.sy());
        return { in[0].l - (x.n - 1 - x.before), in[0].t - (y.n - 1 - y.before), in[0].r + x.before, in[0].b + y.before };
    }
    case FX_ALPHA_MASK: return cut(in[0], in[1]);
    case FX_BLEND: return join(in[0], in[1]);
    case FX_ARITHMETIC: {
        const float *c = e.f(0);
        if (c[3] != 0) return EVERYTHING;
        Box r = c[0] != 0 ? cut(in[0], in[1]) : NOTHING;
        if (c[1] != 0) r = join(r, in[0]);
        return c[2] != 0 ? join(r, in[1]) : r;
    }
    case FX_COMPOSITE: {
        Box r = in[0];
        for (size_t i = 1; i < in.size(); i++)
            switch (e.u(0)) {
            case D2D1_COMPOSITE_MODE_SOURCE_IN: case D2D1_COMPOSITE_MODE_DESTINATION_IN: r = cut(r, in[i]); break;
            case D2D1_COMPOSITE_MODE_SOURCE_OUT: case D2D1_COMPOSITE_MODE_DESTINATION_ATOP: case D2D1_COMPOSITE_MODE_SOURCE_COPY: r = in[i]; break;
            case D2D1_COMPOSITE_MODE_DESTINATION_OUT: case D2D1_COMPOSITE_MODE_SOURCE_ATOP: break;
            default: r = join(r, in[i]);
            }
        return r;
    }
    default: return in[0];   /* also when a colour matrix or a transfer function would make the transparent pixels around it visible */
    }
}
/* the part of an input (with the bounds ib) that `out` of the output is made of; cut to ib by the caller */
Box input_part(const EffectHost &h, const Effect &e, const Box &out, const Box &ib)
{
    switch (e.desc.kind) {
    case FX_AFFINE: case FX_SCALE: case FX_PERSPECTIVE: case FX_3D: {
        Hom inv;
        bool behind;
        if (!transform_of(h, e).invert(&inv)) return NOTHING;
        Box r = inv.bounds(out, &behind);
        return behind ? ib : grow(r, 2, 2);   /* what the linear and cubic filters read around a place */
    }
    case FX_BORDER: {
        auto axis = [](double &l, double &r, double lo, double hi, UINT32 mode) {
            if (mode && isfinite(lo) && isfinite(hi)) { l = lo; r = hi; return; }   /* repeated: all of it */
            l = fmin(fmax(l, lo), hi - 1);
            r = fmax(fmin(r, hi), lo + 1);
        };
        Box r = out;
        axis(r.l, r.r, ib.l, ib.r, e.u(0));
        axis(r.t, r.b, ib.t, ib.b, e.u(1));
        return r;
    }
    case FX_TILE: return rect_of(h, e);
    case FX_BLUR: case FX_SHADOW: {
        Sigma s = sigma_of(h, e);
        double f = blur_reduction(e, s), more = f > 1 ? 3 * f : 0;   /* the bigger pixels around it */
        return grow(out, reach(s.x) + more, reach(s.y) + more);
    }
    case FX_DIRECTIONAL_BLUR: {
        Sigma s = directional_sigma(h, e);
        return grow(out, 2 * reach(s.x) + 1, 2 * reach(s.y) + 1);   /* a big one is drawn in two steps */
    }
    case FX_MORPHOLOGY: {
        Kernel x = morphology_of(e.u(1), h.sx()), y = morphology_of(e.u(2), h.sy());
        return grow(out, x.n, y.n);
    }
    default: return out;
    }
}

/* ---- the graph ---- */
struct Override { const Effect *e; UINT32 index; Box bounds; int node; };
struct Node {
    Effect *e = nullptr;          /* or a leaf: */
    Bitmap *bmp = nullptr;
    CommandList *list = nullptr;
    std::vector<int> in;
    Box bounds = NOTHING, need = NOTHING;
    int users = 0;                /* that have not been drawn yet */
    EffectResult res;
    bool deep = false;
    bool raw = false;             /* below a colour management effect: bitmaps keep their own encoding, it converts */
    bool leaf() const { return !e; }
};
struct Graph {
    std::vector<Node> nodes;      /* inputs before their users: the output is the last one */
    std::vector<Pin<Effect>> fx_pins;
    std::vector<Pin<Bitmap>> bmp_pins;
    std::vector<Pin<CommandList>> list_pins;
    HRESULT build(Effect *root, Device *dev, std::vector<Override> *given = nullptr)
    {
        /* with a stack of its own: graphs can be deeper than the thread's */
        struct Step { Effect *e; std::vector<int> in; bool raw; };
        std::vector<Step> stack;
        /* an object below a colour management effect is another node than the same one elsewhere (Node::raw): the
         * key is its address with that in the lowest bit, which is 0 in the address of a C++ object */
        std::unordered_map<uintptr_t, int> seen;   /* -1: on the stack */
        auto key_of = [](const void *p, bool raw) { return (uintptr_t)p | raw; };
        /* objects of another factory are under another lock, even on the same D3D device */
        auto domain = [&](const Device *d) { return d->factory != dev->factory ? D2DERR_WRONG_FACTORY : d->dev != dev->dev ? D2DERR_WRONG_RESOURCE_DOMAIN : S_OK; };
        auto enter = [&](Effect *e, bool raw) -> HRESULT {
            if (HRESULT bad = domain(e->dev)) return bad;
            seen[key_of(e, raw)] = -1;
            stack.push_back({ e, {}, raw });
            return S_OK;
        };
        HRESULT hr = enter(root, false);
        while (SUCCEEDED(hr) && !stack.empty()) {
            Step &s = stack.back();
            UINT32 i = (UINT32)s.in.size();
            if (i == s.e->inputs.size()) {
                Node n;
                n.e = s.e;
                n.in = std::move(s.in);
                n.raw = s.raw;
                seen[key_of(s.e, s.raw)] = (int)nodes.size();
                nodes.push_back(std::move(n));
                stack.pop_back();
                continue;
            }
            Node n;
            if (given) {
                Override *o = nullptr;
                for (Override &x : *given) if (x.e == s.e && x.index == i) { o = &x; break; }
                if (o) {
                    if (o->node < 0) { o->node = (int)nodes.size(); n.bounds = o->bounds; nodes.push_back(n); }
                    s.in.push_back(o->node);
                    continue;
                }
            }
            ID2D1Image *img = s.e->inputs[i];
            if (!img) return D2DERR_INVALID_GRAPH_CONFIGURATION;
            auto child_pin = effect_of(img);
            Effect *child = child_pin.get();
            bool raw = s.raw || s.e->desc.kind == FX_COLOR_MANAGEMENT;
            const void *obj = child;
            Pin<Bitmap> bpin;
            Pin<CommandList> lpin;
            if (!child) {
                if ((bpin = bitmap_of(img, dev->factory))) { n.bmp = bpin.get(); obj = n.bmp; }
                else if ((lpin = list_of(img))) { n.list = lpin.get(); obj = n.list; }
                else return not_image(img, dev->factory);
            }
            uintptr_t key = key_of(obj, raw);
            auto it = seen.find(key);
            if (it != seen.end()) {
                if (it->second < 0) return D2DERR_CYCLIC_GRAPH;
                s.in.push_back(it->second);
            } else if (child) {
                fx_pins.push_back(std::move(child_pin));
                hr = enter(child, raw);
            } else {
                if (bpin) bmp_pins.push_back(std::move(bpin));
                if (lpin) list_pins.push_back(std::move(lpin));
                n.raw = raw;
                if (HRESULT bad = domain(n.bmp ? n.bmp->dev : n.list->dev)) return bad;
                if (n.list) hr = n.list->usable();
                seen[key] = (int)nodes.size();
                s.in.push_back((int)nodes.size());
                nodes.push_back(std::move(n));
            }
        }
        return hr;
    }
    HRESULT measure(const EffectHost &h)
    {
        std::vector<Box> in;
        for (Node &n : nodes) {
            n.deep = h.linear;
            if (n.e) {
                in.clear();
                for (int i : n.in) { in.push_back(nodes[i].bounds); n.deep |= nodes[i].deep; }
                if (UINT32 p = n.e->precision()) n.deep = p >= 3;   /* more than 8 bits per channel */
                n.bounds = output_bounds(h, *n.e, in);
            } else if (n.bmp) {
                /* 16 bits per channel stay so (also linear light that is not converted) */
                n.deep |= n.bmp->pf.format == FMT_RGBA16F || (n.raw && fmt_linear(n.bmp->pf.format));
                n.bounds = h.pixels ? Box{ 0, 0, (double)n.bmp->w, (double)n.bmp->h }
                                    : Box{ 0, 0, (double)n.bmp->w * h.dpix / n.bmp->dpix, (double)n.bmp->h * h.dpiy / n.bmp->dpiy };
            } else if (n.list) {
                D2D1_RECT_F r;
                HRESULT hr = list_bounds(n.list, Mat{ h.dpix / 96, 0, 0, h.dpiy / 96, 0, 0 }, h.dpix, h.dpiy, &r);
                if (FAILED(hr)) return hr;
                auto side = [](float v) -> double { return fabsf(v) >= FLT_MAX ? copysign(INFINITY, v) : v; };
                n.bounds = { side(r.left), side(r.top), side(r.right), side(r.bottom) };
            }
            if (n.bounds.empty()) n.bounds = NOTHING;   /* also one that is not a number */
        }
        return S_OK;
    }
    /* what each node has to have for `region` of the output */
    void request(const EffectHost &h, const Box &region)
    {
        /* an infinite side: a perspective shows everything up to the horizon. Far enough, then */
        nodes.back().need = outward(limited(cut(region, nodes.back().bounds)));
        for (size_t k = nodes.size(); k-- > 0;) {
            Node &n = nodes[k];
            for (int i : n.in) {
                nodes[i].users++;
                if (n.need.empty()) continue;
                Box p = cut(input_part(h, *n.e, n.need, nodes[i].bounds), nodes[i].bounds);
                if (!p.empty()) nodes[i].need = join(nodes[i].need, outward(limited(p)));
            }
        }
    }
};

/* ---- drawing ---- */
enum FxOp : UINT32 { OP_COPY, OP_FLOOD, OP_MATRIX, OP_TRANSFER, OP_BRIGHTNESS, OP_CROP, OP_TILE, OP_SHADOW, OP_SCALE, OP_PREMULTIPLY, OP_UNPREMULTIPLY,
                     OP_MASK, OP_BLEND, OP_ARITHMETIC, OP_GAMMA };
enum KernelOp : UINT32 { K_GAUSS, K_GAUSS_SHADOW, K_AVERAGE, K_MIN, K_MAX };
enum : UINT32 { F_PERSPECTIVE = 1, F_HARD = 2, F_CUBIC = 4, F_STRAIGHT = 8, F_CLAMP = 16 };
struct Fx {   /* the constants of src/d2d1_effects.hlsl */
    float a[3][4], b[2][4], c[5][4], rect[4];
    UINT32 op, mode, flags, samples;
};
static_assert(sizeof(Fx) == sizeof(Params));   /* they share cb_op */
enum { CLAMP = 0, BORDER = 3 };                /* of Device::sampler */
const double MAX_SIDE = 16384, MAX_AREA = 1 << 24;   /* D3D11_REQ_TEXTURE2D_U_OR_V_DIMENSION; coarse scale cap for far-away infinite rects */
/* GPU work, in texel fetches. Cape Verde (GCN1, the slowest GPU this is tested on) does about 2^33 a second: a pass
 * of at most BAND is about 15 ms, a submission of at most WORK_PER_SUBMIT 30 ms, far below amdgpu's 2 s timeout
 * even when fetches are ten times as slow (16-bit textures, scattered reads). One top-level draw may take
 * MAX_WORK (about 2 s in submissions of 30 ms) and MAX_PASSES; more fails with E_OUTOFMEMORY instead of
 * hanging, also when command lists and effects nest. Textures recorded commands keep alive: MAX_PENDING. */
const double BAND = 1u << 27, WORK_PER_SUBMIT = 1u << 28, MAX_WORK = 0x1p34;
const UINT32 MAX_PASSES = 8192;
const size_t MAX_PENDING = 256u << 20;

bool effect_pipeline(Device *d)
{
    if (!d->opacity_pipeline()) return false;
    if (!d->ps_fx && FAILED(d3d::create_ps(d->dev, d2d1_ps_fx, sizeof d2d1_ps_fx, &d->ps_fx))) d->ps_fx = nullptr;
    if (!d->ps_kernel && FAILED(d3d::create_ps(d->dev, d2d1_ps_kernel, sizeof d2d1_ps_kernel, &d->ps_kernel))) d->ps_kernel = nullptr;
    return d->ps_fx && d->ps_kernel;
}
/* rect's coordinates in the result's texels */
void to_texels(const EffectResult &o, const Box &r, float out[4])
{
    auto at = [](double v, double first, double k) { return (float)fmin(fmax((v - first) * k, -1e7), 1e7); };
    out[0] = at(r.l, o.x, o.kx); out[1] = at(r.t, o.y, o.ky); out[2] = at(r.r, o.x, o.kx); out[3] = at(r.b, o.y, o.ky);
}

struct Renderer {
    EffectHost &h;
    Device *dev;
    Graph &g;
    HRESULT hr = S_OK;
    Renderer(EffectHost &host, Graph &graph) : h(host), dev(host.dev), g(graph) {}

    /* a texture for that part, whole texels of 1/kx by 1/ky pixels */
    EffectResult texture(const Box &whole, double kx, double ky, bool deep)
    {
        Box part = limited(whole);
        EffectResult r;
        r.deep = deep; r.x = part.l; r.y = part.t;
        auto side = [](double v) { return (UINT32)fmin(fmax(1, ceil(v - 1e-6)), 1 << 30); };   /* too big: no texture, an error */
        UINT32 w = side(part.w() * kx), ht = side(part.h() * ky);
        r.kx = kx; r.ky = ky;
        if (FAILED(hr)) return r;
        r.b = h.pool->take(dev, w, ht, deep, &hr);
        /* the texture's colours are as the target's, whatever its format: what is drawn from and into it must not convert them */
        if (r.b) r.b->pf.format = h.linear ? (UINT32)FMT_RGBA16F : (UINT32)DXGI_FORMAT_B8G8R8A8_UNORM_;
        return r;
    }
    /* one that covers the part, coarser when it would be too big */
    EffectResult texture_for(const Box &whole, bool deep)
    {
        Box part = limited(whole);
        if (part.empty()) part = { 0, 0, 1, 1 };
        double k = fmin(1, fmin(fmin(MAX_SIDE / part.w(), MAX_SIDE / part.h()), sqrt(MAX_AREA / (part.w() * part.h()))));
        if (k >= 1) return texture(part, 1, 1, deep);
        return texture(part, fmax(1, floor(part.w() * k)) / part.w(), fmax(1, floor(part.h() * k)) / part.h(), deep);
    }
    void done(EffectResult &r) { if (r.b) h.pool->give(r.b, r.deep); r.b = nullptr; }

    /* output texel to texture coordinate of `in`; inv: output pixel to input pixel */
    static void coords(const EffectResult &o, const EffectResult &in, const Hom &inv, float a[3][4], bool third)
    {
        double W = in.b ? in.b->w : 1, H = in.b ? in.b->h : 1, v[3][3];   /* [x y 1] of the texel to x', y', w' */
        for (int c = 0; c < 3; c++) {
            v[c][0] = inv.m[0][c] / o.kx;
            v[c][1] = inv.m[1][c] / o.ky;
            v[c][2] = inv.m[0][c] * o.x + inv.m[1][c] * o.y + inv.m[2][c];
        }
        for (int i = 0; i < 3; i++) {
            a[0][i] = (float)((v[0][i] - in.x * v[2][i]) * in.kx / W);
            a[1][i] = (float)((v[1][i] - in.y * v[2][i]) * in.ky / H);
            if (third) a[2][i] = (float)v[2][i];
        }
        a[0][3] = (float)W; a[1][3] = (float)H;
    }
    static bool same_grid(const EffectResult &a, const EffectResult &b) { return a.kx == b.kx && a.ky == b.ky; }
    void *sampler(const EffectResult &o, const EffectResult &in, UINT address) { return dev->sampler(!same_grid(o, in), address, address); }

    /* fx over all of o (or scissor: texels) */
    /* the texels the shader reads for one it writes, from the same constants it gets */
    double fetches(void *ps, const Fx &fx, bool second) const
    {
        if (ps == dev->ps_kernel) return 2 + (fx.op == K_MIN || fx.op == K_MAX ? fx.c[0][3] : fx.c[0][2]);
        UINT32 n = std::min(fx.samples, 8u);
        return (n > 1 ? n * n : fx.flags & F_CUBIC ? 16 : 1) + second;
    }
    /* fx over all of o (or scissor: texels); in horizontal bands when it is a lot of work */
    void pass(const EffectResult &o, void *ps, const Fx &fx, const EffectResult *in0, void *samp0, const EffectResult *in1 = nullptr, void *samp1 = nullptr,
              UINT blend = D2D1_PRIMITIVE_BLEND_COPY, const IRect *scissor = nullptr)
    {
        if (FAILED(hr) || !o.b) return;
        int w = (int)o.b->w, ht = (int)o.b->h;
        IRect q = scissor ? IRect{ std::max(scissor->l, 0), std::max(scissor->t, 0), std::min(scissor->r, w), std::min(scissor->b, ht) } : IRect{ 0, 0, w, ht };
        if (q.l >= q.r || q.t >= q.b) return;
        double per_texel = fetches(ps, fx, in1 && in1->b), work = per_texel * (q.r - q.l) * (q.b - q.t);
        dev->fx_spent += work;
        if (++dev->fx_passes > MAX_PASSES || dev->fx_spent > MAX_WORK) {
            TT_FIXME("d2d1: an effect graph needs more than %u passes or 2^34 texel reads of the GPU: not drawn\n", MAX_PASSES);
            hr = E_OUTOFMEMORY;
            return;
        }
        int rows = (int)fmax(1, floor(BAND / (per_texel * (q.r - q.l))));
        for (int y = q.t; y < q.b; y += rows)
            band(o, ps, fx, in0, samp0, in1, samp1, blend, { q.l, y, q.r, std::min(y + rows, q.b) }, per_texel);
    }
    void band(const EffectResult &o, void *ps, const Fx &fx, const EffectResult *in0, void *samp0, const EffectResult *in1, void *samp1,
              UINT blend, IRect q, double per_texel)
    {
        int w = (int)o.b->w, ht = (int)o.b->h;
        dev->fx_charge(per_texel * (q.r - q.l) * (q.b - q.t), 0);
        if (dev->full()) dev->submit();
        auto &t = dev->record(Device::C_TARGET, o.b->rtv);
        t.x1 = w; t.y1 = ht;
        dev->bound = nullptr;   /* whoever draws next sets its own target again */
        size_t off = dev->push_data(&fx, sizeof fx);
        dev->record(Device::C_OPACITY, ps, in1 && in1->b ? in1->b->srv : nullptr, samp1).off = off;
        Params p = {};
        p.vp[0] = 2.f / w; p.vp[1] = -2.f / ht;
        p.quad[0] = (float)q.l; p.quad[1] = (float)q.t; p.quad[2] = (float)q.r; p.quad[3] = (float)q.b;
        off = dev->push_data(&p, sizeof p);
        auto &c = dev->record(Device::C_DRAW, nullptr, in0 && in0->b ? in0->b->srv : nullptr, samp0 ? samp0 : dev->sampler(false, CLAMP, CLAMP));
        c.off = off;
        c.blend = blend;
        c.x0 = q.l; c.y0 = q.t; c.x1 = q.r; c.y1 = q.b;
        dev->record(Device::C_OPACITY_END);
    }
    /* an operation on the same pixels of one or two inputs */
    void simple(const EffectResult &o, Fx &fx, UINT32 op, const EffectResult &a, const EffectResult *b = nullptr)
    {
        fx.op = op;
        coords(o, a, Hom(), fx.a, true);
        if (b) coords(o, *b, Hom(), fx.b, false);
        pass(o, dev->ps_fx, fx, &a, sampler(o, a, BORDER), b, b ? sampler(o, *b, BORDER) : nullptr);
    }

    void transform(const Node &n, const EffectResult &o, const EffectResult &in)
    {
        const Effect &e = *n.e;
        UINT32 interp = e.u(e.desc.kind == FX_SCALE ? 2 : 0);
        Hom t = transform_of(h, e), inv;
        t.invert(&inv);   /* it can: the bounds are not empty */
        Fx fx = {};
        bool hard = hard_edges(e);
        if (!t.affine()) fx.flags |= F_PERSPECTIVE;
        if (hard) fx.flags |= F_HARD;
        if (interp == 2 || interp == 5) fx.flags |= F_CUBIC;
        /* smaller than the input: the better filters take the average of more samples */
        double shrink = t.affine() ? fmax(hypot(inv.m[0][0], inv.m[0][1]), hypot(inv.m[1][0], inv.m[1][1])) : 2;
        if (interp >= 3 && shrink > 1) fx.samples = interp == 3 ? 2 : (UINT32)fmin(ceil(shrink), 8);
        if (fx.samples > 1) fx.flags &= ~F_CUBIC;   /* many bilinear samples instead of 16 each */
        coords(o, in, inv, fx.a, true);
        UINT address = hard ? CLAMP : BORDER;
        pass(o, dev->ps_fx, fx, &in, dev->sampler(interp != 0 && !(fx.flags & F_CUBIC), address, address));
    }

    /* the kernel along the line (dx, dy), in pixels from sample to sample */
    void kernel(const EffectResult &o, const EffectResult &in, KernelOp op, double dx, double dy, double n, double w, bool linear, UINT address, const float *color = nullptr)
    {
        Fx fx = {};
        fx.op = op;
        coords(o, in, Hom(), fx.a, true);
        fx.c[0][0] = (float)(dx * in.kx / (in.b ? in.b->w : 1)); fx.c[0][1] = (float)(dy * in.ky / (in.b ? in.b->h : 1));
        /* the shader's loops end with these: an endless one hangs the GPU for the whole desktop */
        auto limit = [](double v) { return (float)fmin(fmax(v, 0), 256); };
        fx.c[0][2] = limit(n); fx.c[0][3] = op == K_MIN || op == K_MAX ? limit(w) : (float)fmax(w, -50);   /* a narrower Gaussian's weights are 0: no place between two */
        if (color) memcpy(fx.c[1], color, sizeof fx.c[1]);
        pass(o, dev->ps_kernel, fx, &in, dev->sampler(linear, address, address));
    }
    /* a Gaussian along one axis of the texels; s: the deviation in them */
    void gauss(const EffectResult &o, const EffectResult &in, bool x, double s, UINT address, const float *color = nullptr)
    {
        /* more than 48 samples on each side only when the DPI values differ a lot: then further apart */
        double step = fmax(1, ceil(reach(s) / 96)), t = s / step;
        kernel(o, in, color ? K_GAUSS_SHADOW : K_GAUSS, x ? step / in.kx : 0, x ? 0 : step / in.ky, reach(t), -0.5 / (t * t), true, address, color);
    }
    /* A Gaussian in two directions; color: of a shadow. A wide one is drawn at a fraction of the size, so that the
     * cost has a limit; reducing and enlarging blur too, and the kernel is narrower by that. */
    void blur(const Node &n, const EffectResult &o, const EffectResult &in, const float *color)
    {
        Sigma s = sigma_of(h, *n.e);
        bool hard = hard_edges(*n.e);
        const Box &need = n.need, &ib = g.nodes[n.in[0]].bounds;
        UINT address = hard ? CLAMP : BORDER;
        Fx fx = {};
        if (fmax(s.x, s.y) < 0.02) {
            if (color) memcpy(fx.c[0], color, sizeof fx.c[0]);
            simple(o, fx, color ? OP_SHADOW : OP_COPY, in);
            return;
        }
        double f = blur_reduction(*n.e, s);
        while (f < 0x1p40 && f * fmin(o.kx, o.ky) < 0.999) f *= 2;
        Box part = outward(cut(grow(need, reach(s.x) + f, reach(s.y) + f), ib), f), target = outward(f > 1 ? grow(need, f, f) : need, f);
        EffectResult cur = in;
        bool own = false;
        int steps = 0;
        for (double k = 1; k < f || cur.kx * f != 1 || cur.ky * f != 1;) {
            if (++steps > 64) { hr = D2DERR_INTERNAL_ERROR; break; }   /* a size that is no number: never the right one */
            if (k < f) k = fmin(fmax(k * 8, 1 / fmin(cur.kx, cur.ky)), f);   /* never finer than the input: a huge part has a coarse one */
            EffectResult d = texture(part, 1 / k, 1 / k, o.deep);
            fx = {};
            fx.samples = (UINT32)fmin(fmax(1, ceil(k * fmax(cur.kx, cur.ky) / 2 - 1e-6)), 8);
            coords(d, cur, Hom(), fx.a, true);
            pass(d, dev->ps_fx, fx, &cur, dev->sampler(true, address, address));
            if (own) done(cur);
            cur = d;
            own = true;
            if (FAILED(hr)) break;
        }
        double more = f > 1 ? (f * f - 1) / 12 + f * f / 6 : 0;
        double sx = sqrt(fmax(s.x * s.x - more, 1e-4)) / f, sy = sqrt(fmax(s.y * s.y - more, 1e-4)) / f;
        EffectResult x = texture({ target.l, part.t, target.r, part.b }, 1 / f, 1 / f, o.deep);
        gauss(x, cur, true, sx, address);
        if (own) done(cur);
        if (f == 1) {
            gauss(o, x, false, sy, address, color);
            done(x);
            return;
        }
        EffectResult y = texture(target, 1 / f, 1 / f, o.deep);
        gauss(y, x, false, sy, address);
        done(x);
        fx = {};
        fx.op = color ? OP_SHADOW : OP_COPY;
        if (color) memcpy(fx.c[0], color, sizeof fx.c[0]);
        coords(o, y, Hom(), fx.a, true);
        pass(o, dev->ps_fx, fx, &y, dev->sampler(true, CLAMP, CLAMP));
        done(y);
    }
    /* along one line; a long one first as the average of the pixels between the samples of the second step */
    void directional_blur(const Node &n, const EffectResult &o, const EffectResult &in)
    {
        const Effect &e = *n.e;
        Sigma v = directional_sigma(h, e);
        double s = hypot(v.x, v.y);
        Fx fx = {};
        if (s < 0.02) { simple(o, fx, OP_COPY, in); return; }
        double dx = v.x / s, dy = v.y / s, f = reduction(s, e.u(2));
        UINT address = hard_edges(e) ? CLAMP : BORDER;
        if (f == 1) { kernel(o, in, K_GAUSS, dx, dy, reach(s), -0.5 / (s * s), true, address); return; }
        double len = 2 * f, count = fmin(len, 128);
        const Box &ib = g.nodes[n.in[0]].bounds;
        Box part = outward(cut(grow(n.need, reach(v.x) + 1, reach(v.y) + 1), hard_edges(e) ? ib : grow(ib, f + 1, f + 1)));
        EffectResult a = texture_for(part, o.deep);
        kernel(a, in, K_AVERAGE, dx * len / count, dy * len / count, count, 0, true, address);
        double rest = sqrt(fmax(s * s - (len * len - 1) / 12, 1e-4)) / f;
        kernel(o, a, K_GAUSS, dx * f, dy * f, reach(rest), -0.5 / (rest * rest), true, address);
        done(a);
    }
    void morphology(const Node &n, const EffectResult &o, const EffectResult &in)
    {
        const Effect &e = *n.e;
        KernelOp op = e.u(0) ? K_MAX : K_MIN;
        Kernel kx = morphology_of(e.u(1), h.sx()), ky = morphology_of(e.u(2), h.sy());
        /* shortcut: at most 256 samples, further apart above that; a kernel is so long only at more than 200 DPI */
        auto line = [&](const EffectResult &to, const EffectResult &from, Kernel k, bool x) {
            double step = ceil(k.n / 256.0);
            kernel(to, from, op, x ? step : 0, x ? 0 : step, floor(k.before / step), ceil(k.n / step), false, BORDER);
        };
        EffectResult a = texture_for(grow(n.need, 0, ky.n), o.deep);
        line(a, in, kx, true);
        line(o, a, ky, false);
        done(a);
    }
    void composite(const Node &n, const EffectResult &o)
    {
        Fx fx = {};
        simple(o, fx, OP_COPY, g.nodes[n.in[0]].res);
        UINT32 mode = n.e->u(0);
        for (size_t i = 1; i < n.in.size(); i++) {
            const Node &s = g.nodes[n.in[i]];
            IRect only = {};
            if (mode == D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY) {
                float r[4];
                to_texels(o, s.bounds, r);
                only = { (int)floorf(r[0] + 0.5f), (int)floorf(r[1] + 0.5f), (int)ceilf(r[2] - 0.5f), (int)ceilf(r[3] - 0.5f) };
            }
            coords(o, s.res, Hom(), fx.a, true);
            pass(o, dev->ps_fx, fx, &s.res, sampler(o, s.res, BORDER), nullptr, nullptr, dev->composite_blend(mode),
                 mode == D2D1_COMPOSITE_MODE_BOUNDED_SOURCE_COPY ? &only : nullptr);
        }
    }
    /* [r g b a 1] times the rows of fx.c; on colours that are not premultiplied */
    static void color_rows(const Effect &e, Fx &fx)
    {
        auto row = [&](int i, double r, double gr, double b, double a) { fx.c[i][0] = (float)r; fx.c[i][1] = (float)gr; fx.c[i][2] = (float)b; fx.c[i][3] = (float)a; };
        if (e.desc.kind == FX_SATURATION) {
            double s = e.f(0)[0];
            row(0, 0.213 + 0.787 * s, 0.213 - 0.213 * s, 0.213 - 0.213 * s, 0);
            row(1, 0.715 - 0.715 * s, 0.715 + 0.285 * s, 0.715 - 0.715 * s, 0);
            row(2, 0.072 - 0.072 * s, 0.072 - 0.072 * s, 0.072 + 0.928 * s, 0);
            row(3, 0, 0, 0, 1);
        } else if (e.desc.kind == FX_HUE) {
            double a = e.f(0)[0] * M_PI / 180, c = cos(a), s = sin(a);
            row(0, 0.213 + c * 0.787 - s * 0.213, 0.213 - c * 0.213 + s * 0.143, 0.213 - c * 0.213 - s * 0.787, 0);
            row(1, 0.715 - c * 0.715 - s * 0.715, 0.715 + c * 0.285 + s * 0.140, 0.715 - c * 0.715 + s * 0.715, 0);
            row(2, 0.072 - c * 0.072 + s * 0.928, 0.072 - c * 0.072 - s * 0.283, 0.072 + c * 0.928 + s * 0.072, 0);
            row(3, 0, 0, 0, 1);
        } else if (e.desc.kind == FX_GRAYSCALE) {
            row(0, 0.299, 0.299, 0.299, 0);
            row(1, 0.587, 0.587, 0.587, 0);
            row(2, 0.114, 0.114, 0.114, 0);
            row(3, 0, 0, 0, 1);
        } else {   /* the luminance becomes the alpha, the colour black */
            row(0, 0, 0, 0, 0.2125);
            row(1, 0, 0, 0, 0.7154);
            row(2, 0, 0, 0, 0.0721);
        }
    }
    static UINT32 color_space(const Effect &e, UINT32 i)
    {
        ColorContext *c = e.entries[i].color;
        if (!c) return D2D1_COLOR_SPACE_SRGB;
        if (c->space != D2D1_COLOR_SPACE_CUSTOM) return c->space;
        TT_FIXME("d2d1: the colour management effect takes a custom profile for sRGB\n");
        return D2D1_COLOR_SPACE_SRGB;
    }
    void draw(Node &n)
    {
        const Effect &e = *n.e;
        static const EffectResult none;
        const EffectResult &a = n.in.empty() ? none : g.nodes[n.in[0]].res, *b = n.in.size() > 1 ? &g.nodes[n.in[1]].res : nullptr;
        EffectResult &o = n.res;
        o = texture_for(n.need, n.deep);
        if (!o.b) return;
        Fx fx = {};
        auto premultiplied = [](const float *c, float *out) { for (int i = 0; i < 3; i++) out[i] = c[i] * c[3]; out[3] = c[3]; };
        auto clamp_if = [&](UINT32 prop) { if (e.u(prop)) fx.flags |= F_CLAMP; };
        switch (e.desc.kind) {
        case FX_AFFINE: case FX_SCALE: case FX_PERSPECTIVE: case FX_3D: transform(n, o, a); return;
        case FX_BLUR: blur(n, o, a, nullptr); return;
        case FX_SHADOW: {
            float c[4];
            premultiplied(e.f(1), c);
            blur(n, o, a, c);
            return;
        }
        case FX_DIRECTIONAL_BLUR: directional_blur(n, o, a); return;
        case FX_MORPHOLOGY: morphology(n, o, a); return;
        case FX_COMPOSITE: composite(n, o); return;
        case FX_FLOOD: premultiplied(e.f(0), fx.c[0]); fx.op = OP_FLOOD; pass(o, dev->ps_fx, fx, nullptr, nullptr); return;
        case FX_BORDER:
            coords(o, a, Hom(), fx.a, true);
            pass(o, dev->ps_fx, fx, &a, dev->sampler(!same_grid(o, a), e.u(0), e.u(1)));
            return;
        case FX_CROP: {
            Box r = rect_of(h, e);
            to_texels(o, hard_edges(e) ? outward(r) : r, fx.rect);
            simple(o, fx, OP_CROP, a);
            return;
        }
        case FX_TILE: {
            Box r = rect_of(h, e);
            /* not to_texels: its limits would change the size */
            fx.rect[0] = (float)((r.l - o.x) * o.kx); fx.rect[1] = (float)((r.t - o.y) * o.ky);
            fx.rect[2] = (float)(r.w() * o.kx); fx.rect[3] = (float)(r.h() * o.ky);
            simple(o, fx, OP_TILE, a);
            return;
        }
        case FX_OPACITY: for (float &v : fx.c[0]) v = e.f(0)[0]; simple(o, fx, OP_SCALE, a); return;
        case FX_POINT_SPECULAR: simple(o, fx, OP_COPY, a); return;
        case FX_TINT: premultiplied(e.f(0), fx.c[0]); clamp_if(1); simple(o, fx, OP_SCALE, a); return;
        case FX_PREMULTIPLY: simple(o, fx, OP_PREMULTIPLY, a); return;
        case FX_UNPREMULTIPLY: simple(o, fx, OP_UNPREMULTIPLY, a); return;
        case FX_ALPHA_MASK: simple(o, fx, OP_MASK, a, b); return;
        case FX_BLEND:
            fx.mode = e.u(0);
            fx.c[0][0] = (float)fmod(o.x, 4096); fx.c[0][1] = (float)fmod(o.y, 4096);
            simple(o, fx, OP_BLEND, a, b);
            return;
        case FX_ARITHMETIC: memcpy(fx.c[0], e.f(0), 16); clamp_if(1); simple(o, fx, OP_ARITHMETIC, a, b); return;
        case FX_BRIGHTNESS: memcpy(fx.c[0], e.f(1), 8); memcpy(fx.c[0] + 2, e.f(0), 8); simple(o, fx, OP_BRIGHTNESS, a); return;
        case FX_COLOR_MATRIX:
            memcpy(fx.c, e.f(0), sizeof fx.c);
            if (e.u(1) == 2) fx.flags |= F_STRAIGHT;
            clamp_if(2);
            simple(o, fx, OP_MATRIX, a);
            return;
        case FX_SATURATION: case FX_HUE: case FX_LUMINANCE: case FX_GRAYSCALE:
            color_rows(e, fx);
            if (e.desc.kind == FX_GRAYSCALE) fx.flags |= F_STRAIGHT;
            if (!h.linear) fx.flags |= F_CLAMP;   /* like the 8 bits per channel Windows uses there */
            simple(o, fx, OP_MATRIX, a);
            return;
        case FX_LINEAR_TRANSFER: case FX_GAMMA_TRANSFER: {
            bool gamma = e.desc.kind == FX_GAMMA_TRANSFER;
            for (UINT32 i = 0; i < 4; i++) {
                UINT32 p = i * (gamma ? 4 : 3);
                bool off = e.u(p + (gamma ? 3 : 2)) != 0;
                fx.c[0][i] = off ? 1 : e.f(gamma ? p : p + 1)[0];
                fx.c[1][i] = off || !gamma ? 1 : e.f(p + 1)[0];
                fx.c[2][i] = off ? 0 : e.f(gamma ? p + 2 : p)[0];
            }
            clamp_if(gamma ? 16 : 12);
            simple(o, fx, OP_TRANSFER, a);
            return;
        }
        case FX_COLOR_MANAGEMENT: {
            UINT32 from = color_space(e, 0), to = color_space(e, 2);
            fx.mode = to == D2D1_COLOR_SPACE_SRGB;
            if (e.u(4) == 2) fx.flags |= F_STRAIGHT;
            simple(o, fx, from == to ? OP_COPY : OP_GAMMA, a);
            return;
        }
        }
    }
    void draw_leaf(Node &n)
    {
        EffectResult &o = n.res;
        if (Bitmap *b = n.bmp) {
            if (!b->srv) { hr = D2DERR_INVALID_CALL; return; }
            double kx = h.pixels ? 1 : b->dpix / h.dpix, ky = h.pixels ? 1 : b->dpiy / h.dpiy;
            bool own = fmt_linear(b->pf.format);
            if (n.raw || b->pf.format == DXGI_FORMAT_A8_UNORM_ || own == h.linear) {
                o.b = b;   /* as it is */
                o.kx = kx; o.ky = ky;
                return;
            }
            /* the needed part, with the bitmap's own pixels */
            Box t = cut(outward({ n.need.l * kx, n.need.t * ky, n.need.r * kx, n.need.b * ky }), { 0, 0, (double)b->w, (double)b->h });
            o = texture({ t.l / kx, t.t / ky, t.r / kx, t.b / ky }, kx, ky, n.deep);
            if (o.b && n.raw) o.b->pf.format = own ? (UINT32)FMT_RGBA16F : (UINT32)DXGI_FORMAT_B8G8R8A8_UNORM_;   /* drawn without converting */
        } else o = texture_for(n.need, n.deep);
        if (o.b) hr = h.leaf(n.bmp ? (ID2D1Image *)n.bmp : n.list, o.b, o.x, o.y, o.kx, o.ky);
    }
    void drop(Node &n)
    {
        if (n.bmp && n.res.b == n.bmp) n.res.b = nullptr;   /* not ours */
        done(n.res);
    }
    void run()
    {
        for (Node &n : g.nodes) {
            if (SUCCEEDED(hr) && !n.need.empty()) {
                if (n.leaf()) draw_leaf(n);
                else draw(n);
            }
            for (int i : n.in) if (--g.nodes[i].users == 0) drop(g.nodes[i]);
        }
    }
};

/* pixels to what the context measures in, with Windows' infinity */
D2D1_RECT_F to_units(const EffectHost &h, const Box &b)
{
    auto side = [](double v, double s) { if (!(fabs(v) < LIMIT)) return copysignf(2147483648.f, (float)v); v /= s; return fabs(v) < LIMIT ? (float)v : copysignf(2147483648.f, (float)v); };
    if (b.empty()) return { 0, 0, 0, 0 };
    return { side(b.l, h.sx()), side(b.t, h.sy()), side(b.r, h.sx()), side(b.b, h.sy()) };
}
Box to_pixels(const EffectHost &h, const D2D1_RECT_F &r)
{
    auto side = [](float v, double s) { return fabsf(v) < 2147483648.f ? v * s : copysign(INFINITY, v); };
    Box b = { side(r.left, h.sx()), side(r.top, h.sy()), side(r.right, h.sx()), side(r.bottom, h.sy()) };
    return b.empty() ? NOTHING : b;
}
/* where the output changes when r of one input does */
Box changed(const EffectHost &h, const Effect &e, const Box &r)
{
    switch (e.desc.kind) {
    case FX_BORDER: case FX_TILE: return r.empty() ? NOTHING : EVERYTHING;
    case FX_ALPHA_MASK: case FX_BLEND: case FX_ARITHMETIC: case FX_COMPOSITE: return r;
    case FX_BLUR: case FX_SHADOW: case FX_DIRECTIONAL_BLUR: {
        Sigma s = e.desc.kind == FX_DIRECTIONAL_BLUR ? directional_sigma(h, e) : sigma_of(h, e);
        return grow(r, reach(s.x), reach(s.y));   /* also with hard edges */
    }
    case FX_MORPHOLOGY: {
        Kernel x = morphology_of(e.u(1), h.sx()), y = morphology_of(e.u(2), h.sy());
        return grow(r, x.n, y.n);
    }
    case FX_FLOOD: return NOTHING;
    default: return output_bounds(h, e, { r });
    }
}
const size_t MAX_DIRTY = 64;
} // namespace

HRESULT effect_snapshot(Effect *e, Device *dev, Effect **out, int *depth)
{
    *out = nullptr;
    Graph g;
    HRESULT hr = g.build(e, dev);
    if (FAILED(hr)) return hr;
    std::vector<Effect *> copy(g.nodes.size());
    for (size_t k = 0; k < g.nodes.size(); k++) {
        Node &n = g.nodes[k];
        if (n.list) *depth = std::max(*depth, n.list->depth);
        if (!n.e) continue;
        copy[k] = new (std::nothrow) Effect(*n.e);
        if (!copy[k]) {
            for (Effect *c : copy) if (c) c->Release();
            return E_OUTOFMEMORY;
        }
        for (size_t i = 0; i < n.in.size(); i++) {
            const Node &c = g.nodes[n.in[i]];
            ID2D1Image *img = c.e ? &copy[n.in[i]]->output : c.bmp ? (ID2D1Image *)c.bmp : c.list;
            img->AddRef();
            copy[k]->inputs[i] = img;
        }
        copy[k]->frozen = true;
        copy[k]->publish();
    }
    *out = copy.back();
    (*out)->AddRef();
    for (Effect *c : copy) if (c) c->Release();   /* each is kept by its users now */
    return S_OK;
}
HRESULT effect_bounds(const EffectHost &h, Effect *e, D2D1_RECT_F *out)
{
    Graph g;
    HRESULT hr = g.build(e, h.dev);
    if (SUCCEEDED(hr)) hr = g.measure(h);
    *out = SUCCEEDED(hr) ? to_units(h, g.nodes.back().bounds) : D2D1_RECT_F{ 0, 0, 0, 0 };
    return hr;
}
HRESULT effect_render(EffectHost &h, Effect *e, const D2D1_RECT_F &region, EffectResult *out)
{
    Graph g;
    HRESULT hr = g.build(e, h.dev);
    if (SUCCEEDED(hr)) hr = g.measure(h);
    if (FAILED(hr)) return hr;
    for (const Node &n : g.nodes) if (h.is_target(n.bmp)) return D2DERR_BITMAP_BOUND_AS_TARGET;
    if (!isfinite(region.left) || !isfinite(region.top) || !isfinite(region.right) || !isfinite(region.bottom)) return S_OK;
    if (!(h.sx() > 0 && h.sy() > 0 && isfinite(h.sx()) && isfinite(h.sy()))) return S_OK;   /* SetDpi takes infinity */
    g.request(h, { region.left, region.top, region.right, region.bottom });
    if (!effect_pipeline(h.dev)) return E_FAIL;
    Device *d = h.dev;
    if (d->fx_depth == 0) { d->fx_spent = 0; d->fx_passes = 0; }   /* the budget of the outermost draw */
    Renderer r(h, g);
    tt::UnwindUndo fx_undo(d, [](void *p) { ((Device *)p)->fx_depth--; });
    d->fx_depth++;
    r.run();
    fx_undo.end();
    d->fx_depth--;
    Node &root = g.nodes.back();
    if (FAILED(r.hr)) { r.drop(root); return r.hr; }
    for (Node &n : g.nodes) if (n.e) { n.e->dirty.clear(); n.e->dirty_all = false; }
    *out = root.res;
    return S_OK;
}
HRESULT effect_required(const EffectHost &h, Effect *e, const D2D1_RECT_F &region, const EffectInput *in, D2D1_RECT_F *out, UINT32 n)
{
    std::vector<Override> given;
    std::vector<Pin<Effect>> given_pins;
    for (UINT32 i = 0; i < n; i++) {
        auto t = effect_of(in[i].effect);
        if (!t || in[i].index >= t->inputs.size()) return E_INVALIDARG;
        given.push_back({ t.get(), in[i].index, to_pixels(h, in[i].rect), -1 });
        given_pins.push_back(std::move(t));
    }
    Graph g;
    HRESULT hr = g.build(e, h.dev, &given);
    if (SUCCEEDED(hr)) hr = g.measure(h);
    if (FAILED(hr)) return hr;
    g.request(h, to_pixels(h, region));
    for (UINT32 i = 0; i < n; i++) {
        const Override *o = nullptr;
        for (const Override &x : given) if (x.e == given[i].e && x.index == given[i].index) { o = &x; break; }
        if (o->node < 0) return E_INVALIDARG;   /* not below this effect */
        out[i] = to_units(h, g.nodes[o->node].need);
    }
    return S_OK;
}
HRESULT effect_invalidate(const EffectHost &h, Effect *e, UINT32 input, const D2D1_RECT_F &r)
{
    if (input >= e->inputs.size()) return E_INVALIDARG;
    Box b = changed(h, *e, to_pixels(h, r));
    if (b.empty() || e->dirty_all) return S_OK;
    if (e->dirty.size() >= MAX_DIRTY) {
        for (const D2D1_RECT_F &d : e->dirty) b = join(b, to_pixels(h, d));
        e->dirty.clear();
    }
    e->dirty.push_back(to_units(h, b));
    return S_OK;
}
HRESULT effect_dirty(const EffectHost &h, Effect *e, std::vector<D2D1_RECT_F> *out)
{
    Graph g;
    HRESULT hr = g.build(e, h.dev);
    if (SUCCEEDED(hr)) hr = g.measure(h);
    if (FAILED(hr)) return hr;
    std::vector<std::vector<Box>> dirty(g.nodes.size());
    for (size_t k = 0; k < g.nodes.size(); k++) {
        Node &n = g.nodes[k];
        if (!n.e) continue;
        auto add = [&](const Box &b) { Box c = cut(b, n.bounds); if (!c.empty()) dirty[k].push_back(c); };
        if (n.e->dirty_all) { add(n.bounds); continue; }
        for (const D2D1_RECT_F &r : n.e->dirty) add(to_pixels(h, r));
        for (int i : n.in) for (const Box &b : dirty[i]) add(changed(h, *n.e, b));
        if (dirty[k].size() > MAX_DIRTY) {
            Box all = NOTHING;
            for (const Box &b : dirty[k]) all = join(all, b);
            dirty[k] = { all };
        }
    }
    for (const Box &b : dirty.back()) out->push_back(to_units(h, b));
    return S_OK;
}

/* ---- the pool ---- */
enum : size_t { POOL_BYTES = 128u << 20, POOL_COUNT = 24 };
static size_t tex_bytes(UINT32 w, UINT32 h, bool deep)
{
    uint64_t px = (uint64_t)w * (uint64_t)h, bpp = deep ? 8u : 4u;
    return px > (uint64_t)SIZE_MAX / bpp ? SIZE_MAX : (size_t)(px * bpp);
}
static size_t bytes_of(const EffectPool::Tex &t) { return tex_bytes(t.b->w, t.b->h, t.deep); }
void Device::fx_charge(double fetches, size_t bytes)
{
    if (fx_work + fetches > WORK_PER_SUBMIT || fx_bytes > MAX_PENDING || bytes > MAX_PENDING - fx_bytes) {
        submit();
        OwnCtxLock cl(this);
        d3d::flush(ctx);   /* a submission of its own on the GPU, not one with what comes next */
    }
    fx_work += fetches;
    fx_bytes = bytes > SIZE_MAX - fx_bytes ? SIZE_MAX : fx_bytes + bytes;
}
Bitmap *EffectPool::take(Device *dev, UINT32 w, UINT32 h, bool deep, HRESULT *hr)
{
    for (size_t i = free.size(); i-- > 0;)
        if (free[i].b->w == w && free[i].b->h == h && free[i].deep == deep) {
            Bitmap *b = free[i].b;
            size_t bsz = bytes_of(free[i]);
            bytes = (bytes >= bsz) ? (bytes - bsz) : 0;
            free.erase(free.begin() + i);
            return b;
        }
    Bitmap *b = nullptr;
    D2D1_PIXEL_FORMAT pf = { deep ? (UINT32)FMT_RGBA16F : (UINT32)DXGI_FORMAT_B8G8R8A8_UNORM_, D2D1_ALPHA_MODE_PREMULTIPLIED };
    dev->fx_charge(0, tex_bytes(w, h, deep));   /* textures the pool gives up stay alive until a submit */
    *hr = bitmap_create(dev, { w, h }, nullptr, 0, pf, 96, 96, D2D1_BITMAP_OPTIONS_TARGET, &b);
    return SUCCEEDED(*hr) ? b : nullptr;
}
void EffectPool::give(Bitmap *b, bool deep)
{
    free.push_back({ b, deep, frame });   /* recorded commands keep what they use: it can be used again at once */
    size_t bsz = bytes_of(free.back());
    bytes = (bsz > SIZE_MAX - bytes) ? SIZE_MAX : bytes + bsz;
    trim(POOL_BYTES, POOL_COUNT);
}
void EffectPool::trim(size_t budget, size_t count)
{
    size_t n = 0;
    while (n < free.size() && (bytes > budget || free.size() - n > count)) {
        size_t bsz = bytes_of(free[n]);
        bytes = (bytes >= bsz) ? (bytes - bsz) : 0;
        free[n++].b->Release();
    }
    free.erase(free.begin(), free.begin() + n);
    if (free.empty()) bytes = 0;
}
void EffectPool::end_frame()
{
    frame++;
    while (!free.empty() && frame - free.front().frame > 2) trim(bytes, free.size() - 1);
}
} // namespace d2d
