/*
 * GDI+ brushes, pens and matrices beyond the basics in src/gdiplus_draw.cpp: linear gradient blends, preset colours,
 * gamma and transforms; path gradient brushes; pen transforms, compound arrays and alignment; matrix helpers and
 * Graphics coordinate spaces; ImageAttributes (colour keys, remap tables, colour matrices, gamma, thresholds, output
 * channels, no-op); graphics containers.
 *
 * Status codes follow Windows as Wine's tests record them (brush.c, pen.c, matrix.c, graphics.c, image.c).
 */
#include "gdiplus_draw.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/read_once.h"
#include "util/try_shared.h"
#include <new>

using namespace gp;

#define TT_NOSP __attribute__((no_stack_protector))

namespace {
inline bool gp_valid(const void *p, uint8_t kind) { return p && gp_obj_valid(p, kind); }
inline bool gp_has_meta(const GpGraphics *g) { return __builtin_expect(g->bmp != nullptr && g->bmp->meta != nullptr, 0); }

GpMatrix translation(REAL x, REAL y) { GpMatrix t; t.m[4] = x; t.m[5] = y; return t; }
GpMatrix scaling(REAL x, REAL y) { GpMatrix t; t.m[0] = x; t.m[3] = y; return t; }
GpMatrix rotation(REAL deg)
{
    GpMatrix t;
    double r = deg * M_PI / 180, c = cos(r), s = sin(r);
    if (fabs(c) < 1e-7) c = 0;
    if (fabs(s) < 1e-7) s = 0;
    t.m[0] = (REAL)c; t.m[1] = (REAL)s; t.m[2] = (REAL)-s; t.m[3] = (REAL)c;
    return t;
}
bool order_ok(INT o) { return o == MatrixOrderPrepend || o == MatrixOrderAppend; }
inline bool is_line(const GpBrush *b) { return gp_valid(b, GP_KIND_BRUSH) && b->type == BrushTypeLinearGradient; }
inline bool is_path(const GpBrush *b) { return gp_valid(b, GP_KIND_BRUSH) && b->type == BrushTypePathGradient; }
INT round_i(REAL v) { return to_int(floor((double)v + 0.5)); }

/* Blend: one point, or positions from 0 to 1 */
GpStatus set_blend(GpBrush *b, const REAL *f, const REAL *p, INT n)
{
    if (!f || !p || n <= 0) return InvalidParameter;
    size_t bytes = 0, total = 0;
    if (!tt::checked_mul((size_t)n, sizeof(*f), &bytes) || bytes > UINT32_MAX ||
        !tt::checked_mul(bytes, (size_t)2, &total))
        return OutOfMemory;
    if (!tt_probe_read_array(f, (size_t)n, sizeof(*f)) || !tt_probe_read_array(p, (size_t)n, sizeof(*p)))
        return InvalidParameter;
    if (!tt::try_alloc_probe(total)) return OutOfMemory;
    std::vector<REAL> sf((size_t)n), sp((size_t)n);
    if (!tt_peek_copy(sf.data(), f, bytes) || !tt_peek_copy(sp.data(), p, bytes)) return InvalidParameter;
    if (n >= 2 && (sp[0] != 0 || sp[n - 1] != 1)) return InvalidParameter;
    b->blend_f.swap(sf); b->blend_p.swap(sp);
    return Ok;
}
GpStatus get_blend(const GpBrush *b, REAL *f, REAL *p, INT n)
{
    if (!f || !p || n <= 0) return InvalidParameter;
    if ((size_t)n < b->blend_f.size()) return InsufficientBuffer;
    if (!tt_probe_write_array(f, b->blend_f.size(), sizeof(REAL)) ||
        (b->blend_f.size() > 1 && !tt_probe_write_array(p, b->blend_p.size(), sizeof(REAL))))
        return InvalidParameter;
    if (!tt_poke_copy(f, b->blend_f.data(), b->blend_f.size() * sizeof(REAL)))
        return InvalidParameter;
    if (b->blend_f.size() > 1 && !tt_poke_copy(p, b->blend_p.data(), b->blend_p.size() * sizeof(REAL)))
        return InvalidParameter;
    return Ok;
}
/* a bell curve of 33 points peaking at focus (Windows' SetSigmaBellShape) */
GpStatus sigma_blend(GpBrush *b, REAL focus, REAL scale)
{
    if (!(focus >= 0 && focus <= 1 && scale >= 0 && scale <= 1)) return InvalidParameter;
    REAL f[33], p[33];
    int n = 0;
    const int prec = 16;
    double range = 2.0 / sqrt(2.0), lo = erf(-range), k = scale / (-2.0 * lo);
    if (focus != 0) {
        p[0] = 0; f[0] = 0;
        for (int i = 1; i < prec; i++) { p[i] = focus * i / prec; f[i] = (REAL)(k * (erf(2 * range * i / prec - range) - lo)); }
        n += prec;
    }
    p[n] = focus; f[n] = scale; n++;
    if (focus != 1) {
        for (int i = 1; i < prec; i++) { p[i + n - 1] = focus + (1 - focus) * i / prec; f[i + n - 1] = (REAL)(k * (erf(range - 2 * range * i / prec) - lo)); }
        n += prec;
        p[n - 1] = 1; f[n - 1] = 0;
    }
    return set_blend(b, f, p, n);
}
/* a triangle: 0 at the ends, scale at focus */
GpStatus linear_blend(GpBrush *b, REAL focus, REAL scale)
{
    if (!(focus >= 0 && focus <= 1 && scale >= 0 && scale <= 1)) return InvalidParameter;
    REAL f[3], p[3];
    int n = 0;
    if (focus != 0) { f[n] = 0; p[n] = 0; n++; }
    f[n] = scale; p[n] = focus; n++;
    if (focus != 1) { f[n] = 0; p[n] = 1; n++; }
    return set_blend(b, f, p, n);
}
GpStatus set_preset(GpBrush *b, const ARGB *c, const REAL *p, INT n)
{
    if (!c || !p || n < 2) return InvalidParameter;
    size_t cbytes = 0, pbytes = 0, total = 0;
    if (!tt::checked_mul((size_t)n, sizeof(*c), &cbytes) || cbytes > UINT32_MAX ||
        !tt::checked_mul((size_t)n, sizeof(*p), &pbytes) || !tt::checked_add(cbytes, pbytes, &total))
        return OutOfMemory;
    if (!tt_probe_read_array(c, (size_t)n, sizeof(*c)) || !tt_probe_read_array(p, (size_t)n, sizeof(*p)))
        return InvalidParameter;
    if (!tt::try_alloc_probe(total)) return OutOfMemory;
    std::vector<ARGB> sc((size_t)n);
    std::vector<REAL> sp((size_t)n);
    if (!tt_peek_copy(sc.data(), c, cbytes) || !tt_peek_copy(sp.data(), p, pbytes)) return InvalidParameter;
    if (sp[0] != 0 || sp[n - 1] != 1) return InvalidParameter;
    b->preset_c.swap(sc); b->preset_p.swap(sp);
    return Ok;
}
GpStatus get_preset(const GpBrush *b, ARGB *c, REAL *p, INT n)
{
    if (!c || !p || n < 2) return InvalidParameter;
    if (b->preset_c.empty()) return GenericError;
    if ((size_t)n < b->preset_c.size()) return InsufficientBuffer;
    if (!tt_probe_write_array(c, b->preset_c.size(), sizeof(ARGB)) ||
        !tt_probe_write_array(p, b->preset_p.size(), sizeof(REAL)))
        return InvalidParameter;
    if (!tt_poke_copy(c, b->preset_c.data(), b->preset_c.size() * sizeof(ARGB)) ||
        !tt_poke_copy(p, b->preset_p.data(), b->preset_p.size() * sizeof(REAL)))
        return InvalidParameter;
    return Ok;
}
GpStatus xform_op(GpMatrix &m, const GpMatrix &op, INT order)
{
    if (!order_ok(order)) return InvalidParameter;
    apply(m, op, order);
    return Ok;
}
}

/* ================================================================== linear gradients */
static WINAPI TT_NOSP GpStatus tt_GdipGetLineRect(GpBrush *b, GpRectF *r)
{
    if (!b || !r) return InvalidParameter;
    if (!is_line(b) || !tt_poke_copy(r, &b->rect, sizeof(*r))) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetLineRectI(GpBrush *b, GpRect *r)
{
    if (!b || !r) return InvalidParameter;
    if (!is_line(b)) return InvalidParameter;
    GpRect rc{ round_i(b->rect.X), round_i(b->rect.Y), round_i(b->rect.Width), round_i(b->rect.Height) };
    return tt_poke_copy(r, &rc, sizeof(rc)) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetLineBlend(GpBrush *b, const REAL *f, const REAL *p, INT n)
{
    if (!b || !f || !p || n <= 0) return InvalidParameter;
    return is_line(b) ? set_blend(b, f, p, n) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetLineBlend(GpBrush *b, REAL *f, REAL *p, INT n)
{
    if (!b || !f || !p || n <= 0) return InvalidParameter;
    return is_line(b) ? get_blend(b, f, p, n) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetLineBlendCount(GpBrush *b, INT *n)
{
    if (!b || !n) return InvalidParameter;
    if (!is_line(b)) return InvalidParameter;
    return tt_poke(n, (INT)b->blend_f.size()) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetLineSigmaBlend(GpBrush *b, REAL focus, REAL scale)
{
    if (!b || !(focus >= 0 && focus <= 1 && scale >= 0 && scale <= 1)) return InvalidParameter;
    return is_line(b) ? sigma_blend(b, focus, scale) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetLineLinearBlend(GpBrush *b, REAL focus, REAL scale)
{
    if (!b || !(focus >= 0 && focus <= 1 && scale >= 0 && scale <= 1)) return InvalidParameter;
    return is_line(b) ? linear_blend(b, focus, scale) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetLinePresetBlend(GpBrush *b, const ARGB *c, const REAL *p, INT n)
{
    if (!b || !c || !p || n < 2) return InvalidParameter;
    return is_line(b) ? set_preset(b, c, p, n) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetLinePresetBlend(GpBrush *b, ARGB *c, REAL *p, INT n)
{
    if (!b || !c || !p || n < 2) return InvalidParameter;
    return is_line(b) ? get_preset(b, c, p, n) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetLinePresetBlendCount(GpBrush *b, INT *n)
{
    if (!b || !n) return InvalidParameter;
    if (!is_line(b)) return InvalidParameter;
    return tt_poke(n, (INT)b->preset_c.size()) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetLineGammaCorrection(GpBrush *b, BOOL on) { if (!is_line(b)) return InvalidParameter; b->gamma = on != 0; return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipGetLineGammaCorrection(GpBrush *b, BOOL *on)
{
    if (!b || !on) return InvalidParameter;
    if (!is_line(b)) return InvalidParameter;
    return tt_poke(on, (BOOL)b->gamma) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetLineWrapMode(GpBrush *b, INT w)
{
    if (!b || w < WrapModeTile || w >= WrapModeClamp) return InvalidParameter;
    if (!is_line(b)) return InvalidParameter;
    b->wrap = w;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetLineWrapMode(GpBrush *b, INT *w)
{
    if (!b || !w) return InvalidParameter;
    if (!is_line(b)) return InvalidParameter;
    return tt_poke(w, b->wrap) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetLineTransform(GpBrush *b, const GpMatrix *m)
{
    if (!b || !m) return InvalidParameter;
    if (!is_line(b) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    GpMatrix inv;
    if (!invert(*m, inv)) return InvalidParameter;   /* Windows: a gradient needs an invertible transform */
    b->xform = *m;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetLineTransform(GpBrush *b, GpMatrix *m)
{
    if (!b || !m) return InvalidParameter;
    if (!is_line(b) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    *m = b->xform;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipResetLineTransform(GpBrush *b) { if (!is_line(b)) return InvalidParameter; b->xform = GpMatrix(); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipMultiplyLineTransform(GpBrush *b, const GpMatrix *m, INT order)
{
    if (!m) return Ok;   /* Windows: a NULL matrix multiplies by nothing */
    if (!b || !order_ok(order)) return InvalidParameter;
    if (!is_line(b) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    return xform_op(b->xform, *m, order);
}
static WINAPI TT_NOSP GpStatus tt_GdipTranslateLineTransform(GpBrush *b, REAL x, REAL y, INT order)
{
    if (!b || !order_ok(order)) return InvalidParameter;
    return is_line(b) ? xform_op(b->xform, translation(x, y), order) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipScaleLineTransform(GpBrush *b, REAL x, REAL y, INT order)
{
    if (!b || !order_ok(order)) return InvalidParameter;
    return is_line(b) ? xform_op(b->xform, scaling(x, y), order) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipRotateLineTransform(GpBrush *b, REAL a, INT order)
{
    if (!b || !order_ok(order)) return InvalidParameter;
    return is_line(b) ? xform_op(b->xform, rotation(a), order) : InvalidParameter;
}

/* ================================================================== path gradients */
static GpStatus new_path_gradient(const GpPath &p, ARGB center, INT wrap, GpBrush **out)
{
    std::vector<Poly> figs;
    flatten(p, GpMatrix(), FlatnessDefault, figs, nullptr);
    auto poly = tt::try_make_shared<std::vector<GpPointF>>();
    if (!poly) return OutOfMemory;
    for (const Poly &f : figs) poly->insert(poly->end(), f.begin(), f.end());
    if (p.pts.size() < 2 || poly->size() < 2) return OutOfMemory;   /* Windows */
    GpBrush *b = new (std::nothrow) GpBrush();
    if (!b) return OutOfMemory;
    b->type = BrushTypePathGradient; b->color = center; b->wrap = wrap;
    b->pg_poly = poly; b->pg_points = (INT)p.pts.size();
    double sx = 0, sy = 0;
    for (const GpPointF &q : p.pts) { sx += q.X; sy += q.Y; }
    b->center = GpPointF{ (REAL)(sx / p.pts.size()), (REAL)(sy / p.pts.size()) };
    path_bounds(p, nullptr, &b->rect);
    gp_obj_reg(b, GP_KIND_BRUSH);
    if (!tt_poke(out, b)) { gp_obj_unreg(b, GP_KIND_BRUSH); delete b; return InvalidParameter; }
    return Ok;
}
static GpStatus path_from_points(const GpPointF *pts, INT n, INT wrap, GpBrush **out)
{
    GpPath p;
    if (n > 0 && (!tt::try_vec_grow(p.pts, (size_t)n) || !tt::try_vec_grow(p.types, (size_t)n))) return OutOfMemory;
    p.pts.resize((size_t)n);
    if (n > 0 && !tt_peek_copy(p.pts.data(), pts, (size_t)n * sizeof(GpPointF))) return InvalidParameter;
    for (INT i = 0; i < n; i++) p.types.push_back(i ? PathPointTypeLine : PathPointTypeStart);
    return new_path_gradient(p, 0xff000000, wrap, out);
}
static WINAPI GpStatus tt_GdipCreatePathGradient(const GpPointF *pts, INT n, INT wrap, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    if (!pts || n <= 0 || (uint64_t)(UINT)n * sizeof(*pts) > UINT32_MAX) return OutOfMemory;
    if (wrap < WrapModeTile || wrap > WrapModeClamp || !tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    return path_from_points(pts, n, wrap, out);
}
static WINAPI GpStatus tt_GdipCreatePathGradientI(const GpPoint *pts, INT n, INT wrap, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    if (!pts || n <= 0 || (uint64_t)(UINT)n * sizeof(GpPointF) > UINT32_MAX) return OutOfMemory;
    if (wrap < WrapModeTile || wrap > WrapModeClamp || !tt_probe_read_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    GpPointF sbuf[32];
    std::unique_ptr<GpPointF[], decltype(&free)> heap(nullptr, &free);
    GpPointF *f = sbuf;
    if (n > 32) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(GpPointF), &bytes)) return OutOfMemory;
        heap.reset((GpPointF *)malloc(bytes));
        if (!heap) return OutOfMemory;
        f = heap.get();
    }
    for (INT i = 0; i < n; i++) {
        GpPoint pt{};
        if (!tt_peek_copy(&pt, pts + i, sizeof(pt))) return InvalidParameter;
        f[i] = GpPointF{ (REAL)pt.X, (REAL)pt.Y };
    }
    return path_from_points(f, n, wrap, out);
}
static WINAPI TT_NOSP GpStatus tt_GdipCreatePathGradientFromPath(const GpPath *p, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    if (!p) return OutOfMemory;
    if (!gp_valid(p, GP_KIND_PATH)) return InvalidParameter;
    return new_path_gradient(*p, 0xffffffff, WrapModeClamp, out);
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientCenterColor(GpBrush *b, ARGB *c)
{
    if (!b || !c) return InvalidParameter;
    if (!is_path(b)) return InvalidParameter;
    return tt_poke(c, b->color) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathGradientCenterColor(GpBrush *b, ARGB c) { if (!is_path(b)) return InvalidParameter; b->color = c; return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientCenterPoint(GpBrush *b, GpPointF *p)
{
    if (!b || !p || !is_path(b)) return InvalidParameter;
    return tt_probe_poke_copy(p, &b->center, sizeof b->center) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientCenterPointI(GpBrush *b, GpPoint *p)
{
    if (!p || !b || !is_path(b)) return InvalidParameter;
    GpPoint pt{ round_i(b->center.X), round_i(b->center.Y) };
    return tt_probe_poke_copy(p, &pt, sizeof pt) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathGradientCenterPoint(GpBrush *b, const GpPointF *p)
{
    if (!b || !p || !is_path(b)) return InvalidParameter;
    GpPointF pt{};
    if (!tt_probe_peek_copy(&pt, p, sizeof pt)) return InvalidParameter;
    b->center = pt;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathGradientCenterPointI(GpBrush *b, const GpPoint *p)
{
    if (!p || !b || !is_path(b)) return InvalidParameter;
    GpPoint pt{};
    if (!tt_probe_peek_copy(&pt, p, sizeof pt)) return InvalidParameter;
    b->center = GpPointF{ (REAL)pt.X, (REAL)pt.Y };
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientFocusScales(GpBrush *b, REAL *x, REAL *y)
{
    if (!b || !x || !y || !is_path(b)) return InvalidParameter;
    return (tt_probe_poke_copy(x, &b->focus_x, sizeof b->focus_x) &&
            tt_probe_poke_copy(y, &b->focus_y, sizeof b->focus_y)) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathGradientFocusScales(GpBrush *b, REAL x, REAL y) { if (!is_path(b)) return InvalidParameter; b->focus_x = x; b->focus_y = y; return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientGammaCorrection(GpBrush *b, BOOL *on)
{
    if (!b || !on) return InvalidParameter;
    if (!is_path(b)) return InvalidParameter;
    return tt_poke(on, (BOOL)b->gamma) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathGradientGammaCorrection(GpBrush *b, BOOL on) { if (!is_path(b)) return InvalidParameter; b->gamma = on != 0; return Ok; }
/* Windows itself implements neither (GdipGetPathGradientPath / GdipSetPathGradientPath: NotImplemented, any argument) */
static WINAPI GpStatus tt_GdipGetPathGradientPath(GpBrush *, GpPath *) { return NotImplemented; }
static WINAPI GpStatus tt_GdipSetPathGradientPath(GpBrush *, const GpPath *) { return NotImplemented; }
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientPointCount(GpBrush *b, INT *n)
{
    if (!b || !n) return InvalidParameter;
    if (!is_path(b)) return InvalidParameter;
    return tt_poke(n, b->pg_points) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientRect(GpBrush *b, GpRectF *r)
{
    if (!b || !r) return InvalidParameter;
    if (!is_path(b) || !tt_poke_copy(r, &b->rect, sizeof(*r))) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientRectI(GpBrush *b, GpRect *r)
{
    if (!r || !b) return InvalidParameter;
    if (!is_path(b) || !tt_mem_writable(r, sizeof(*r))) return InvalidParameter;
    if (!tt_poke(&r->X, round_i(b->rect.X)) || !tt_poke(&r->Y, round_i(b->rect.Y)) ||
        !tt_poke(&r->Width, round_i(b->rect.Width)) || !tt_poke(&r->Height, round_i(b->rect.Height)))
        return InvalidParameter;
    return Ok;
}
/* the count is the path's points (Windows), the colours fill up with the last one */
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientSurroundColorCount(GpBrush *b, INT *n)
{
    if (!b || !n) return InvalidParameter;
    if (!is_path(b)) return InvalidParameter;
    return tt_poke(n, b->pg_points) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetPathGradientSurroundColorsWithCount(GpBrush *b, ARGB *c, INT *n)
{
    if (!b || !c || !n) return InvalidParameter;
    uint32_t cap_u = 0;
    if (!is_path(b) || !tt_mem_writable(n, sizeof(*n)) || !tt_peek_u32(n, &cap_u)) return InvalidParameter;
    INT cap = (INT)cap_u;
    if (cap < b->pg_points || (b->pg_points > 0 && !tt_probe_write_array(c, (size_t)b->pg_points, sizeof(*c)))) return InvalidParameter;
    for (INT i = 0; i < b->pg_points; i++) {
        if (!tt_poke(c + i, b->surround[std::min((size_t)i, b->surround.size() - 1)])) return InvalidParameter;
    }
    return tt_poke(n, (INT)b->surround.size()) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipSetPathGradientSurroundColorsWithCount(GpBrush *b, const ARGB *c, INT *n)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!b || !c || !n || !is_path(b)) return InvalidParameter;
    INT k = 0;
    if (!tt_peek_copy(&k, n, sizeof(k)) || k <= 0 || k > b->pg_points) return InvalidParameter;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)k, sizeof(*c), &bytes) || bytes > UINT32_MAX) return OutOfMemory;
    if (!tt_probe_read_array(c, (size_t)k, sizeof(*c))) return InvalidParameter;
    if (!tt::try_alloc_probe(bytes)) return OutOfMemory;
    std::vector<ARGB> snap((size_t)k);
    if (!tt_peek_copy(snap.data(), c, bytes)) return InvalidParameter;
    /* Windows keeps one colour when all are the same */
    bool same = true;
    for (INT i = 1; i < k; i++) if (snap[i] != snap[0]) { same = false; break; }
    if (same) {
        if (!tt::try_vec_grow(b->surround, 1)) return OutOfMemory;
        b->surround.assign(1, snap[0]);
    } else {
        b->surround.swap(snap);
    }
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientWrapMode(GpBrush *b, INT *w)
{
    if (!b || !w) return InvalidParameter;
    if (!is_path(b)) return InvalidParameter;
    return tt_poke(w, b->wrap) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathGradientWrapMode(GpBrush *b, INT w)
{
    if (!b || w < WrapModeTile || w > WrapModeClamp) return InvalidParameter;
    if (!is_path(b)) return InvalidParameter;
    b->wrap = w;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathGradientBlend(GpBrush *b, const REAL *f, const REAL *p, INT n)
{
    if (!b || !f || !p || n <= 0) return InvalidParameter;
    return is_path(b) ? set_blend(b, f, p, n) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientBlend(GpBrush *b, REAL *f, REAL *p, INT n)
{
    if (!b || !f || !p || n <= 0) return InvalidParameter;
    return is_path(b) ? get_blend(b, f, p, n) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientBlendCount(GpBrush *b, INT *n)
{
    if (!b || !n) return InvalidParameter;
    if (!is_path(b)) return InvalidParameter;
    return tt_poke(n, (INT)b->blend_f.size()) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathGradientSigmaBlend(GpBrush *b, REAL focus, REAL scale)
{
    if (!b || !(focus >= 0 && focus <= 1 && scale >= 0 && scale <= 1)) return InvalidParameter;
    return is_path(b) ? sigma_blend(b, focus, scale) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathGradientLinearBlend(GpBrush *b, REAL focus, REAL scale)
{
    if (!b || !(focus >= 0 && focus <= 1 && scale >= 0 && scale <= 1)) return InvalidParameter;
    return is_path(b) ? linear_blend(b, focus, scale) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathGradientPresetBlend(GpBrush *b, const ARGB *c, const REAL *p, INT n)
{
    if (!b || !c || !p || n < 2) return InvalidParameter;
    return is_path(b) ? set_preset(b, c, p, n) : InvalidParameter;
}
static WINAPI GpStatus tt_GdipGetPathGradientPresetBlend(GpBrush *b, ARGB *c, REAL *p, INT n)
{
    if (n < 0) return OutOfMemory;
    if (!b || !c || !p || n < 2) return InvalidParameter;
    return is_path(b) ? get_preset(b, c, p, n) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientPresetBlendCount(GpBrush *b, INT *n)
{
    if (!b || !n) return InvalidParameter;
    if (!is_path(b)) return InvalidParameter;
    return tt_poke(n, (INT)b->preset_c.size()) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPathGradientTransform(GpBrush *b, GpMatrix *m)
{
    if (!b || !m) return InvalidParameter;
    if (!is_path(b) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    *m = b->xform;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPathGradientTransform(GpBrush *b, const GpMatrix *m)
{
    if (!b || !m) return InvalidParameter;
    if (!is_path(b) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    b->xform = *m;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipResetPathGradientTransform(GpBrush *b) { if (!is_path(b)) return InvalidParameter; b->xform = GpMatrix(); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipMultiplyPathGradientTransform(GpBrush *b, const GpMatrix *m, INT order)
{
    if (!m) return Ok;
    if (!b || !order_ok(order)) return InvalidParameter;
    if (!is_path(b) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    return xform_op(b->xform, *m, order);
}
static WINAPI TT_NOSP GpStatus tt_GdipTranslatePathGradientTransform(GpBrush *b, REAL x, REAL y, INT order)
{
    if (!b || !order_ok(order)) return InvalidParameter;
    return is_path(b) ? xform_op(b->xform, translation(x, y), order) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipScalePathGradientTransform(GpBrush *b, REAL x, REAL y, INT order)
{
    if (!b || !order_ok(order)) return InvalidParameter;
    return is_path(b) ? xform_op(b->xform, scaling(x, y), order) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipRotatePathGradientTransform(GpBrush *b, REAL a, INT order)
{
    if (!b || !order_ok(order)) return InvalidParameter;
    return is_path(b) ? xform_op(b->xform, rotation(a), order) : InvalidParameter;
}

/* ================================================================== pens */
static WINAPI TT_NOSP GpStatus tt_GdipSetPenUnit(GpPen *p, INT u)
{
    if (!p || u < UnitWorld || u > UnitMillimeter || u == UnitDisplay) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN)) return InvalidParameter;
    p->unit = u;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPenMode(GpPen *p, INT mode)
{
    if (!p || mode < 0 || mode > 1) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN)) return InvalidParameter;
    p->align = mode;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPenMode(GpPen *p, INT *mode)
{
    if (!p || !mode) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN)) return InvalidParameter;
    return tt_poke(mode, p->align) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPenTransform(GpPen *p, const GpMatrix *m)
{
    if (!p || !m) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    GpMatrix inv;
    if (!invert(*m, inv)) return InvalidParameter;
    p->xform = *m;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPenTransform(GpPen *p, GpMatrix *m)
{
    if (!p || !m) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    *m = p->xform;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipResetPenTransform(GpPen *p) { if (!gp_valid(p, GP_KIND_PEN)) return InvalidParameter; p->xform = GpMatrix(); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipMultiplyPenTransform(GpPen *p, const GpMatrix *m, INT order)
{
    if (!m) return Ok;
    if (!p || !order_ok(order)) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    return xform_op(p->xform, *m, order);
}
static WINAPI TT_NOSP GpStatus tt_GdipTranslatePenTransform(GpPen *p, REAL x, REAL y, INT order)
{
    if (!p || !order_ok(order)) return InvalidParameter;
    return gp_valid(p, GP_KIND_PEN) ? xform_op(p->xform, translation(x, y), order) : InvalidParameter;
}
static WINAPI GpStatus tt_GdipScalePenTransform(GpPen *p, REAL x, REAL y, INT order)
{
    if (!p || !order_ok(order)) return InvalidParameter;
    return gp_valid(p, GP_KIND_PEN) ? xform_op(p->xform, scaling(x, y), order) : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipRotatePenTransform(GpPen *p, REAL a, INT order)
{
    if (!p || !order_ok(order)) return InvalidParameter;
    return gp_valid(p, GP_KIND_PEN) ? xform_op(p->xform, rotation(a), order) : InvalidParameter;
}
static WINAPI GpStatus tt_GdipSetPenCompoundArray(GpPen *p, const REAL *a, INT n)
{
    if (!p || !a || n < 2 || (n & 1)) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN)) return InvalidParameter;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(*a), &bytes) || bytes > UINT32_MAX) return OutOfMemory;
    if (!tt_probe_read_array(a, (size_t)n, sizeof(*a))) return InvalidParameter;
    if (!tt::try_alloc_probe(bytes)) return OutOfMemory;
    std::vector<REAL> snap((size_t)n);
    if (!tt_peek_copy(snap.data(), a, bytes)) return InvalidParameter;
    for (INT i = 0; i < n; i++)
        if (!(snap[i] >= 0 && snap[i] <= 1) || (i && snap[i] < snap[i - 1])) return InvalidParameter;
    p->compound.swap(snap);
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPenCompoundCount(GpPen *p, INT *n)
{
    if (!p || !n) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN)) return InvalidParameter;
    return tt_poke(n, (INT)p->compound.size()) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPenCompoundArray(GpPen *p, REAL *a, INT n)
{
    if (!p || !a) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN) || (n > 0 && ((size_t)n > p->compound.size() || !tt_probe_write_array(a, (size_t)n, sizeof(REAL))))) return InvalidParameter;
    if (n > 0 && !tt_poke_copy(a, p->compound.data(), (size_t)n * sizeof(REAL))) return InvalidParameter;
    return Ok;
}
/* PenType: the brush types (SolidColor 0 .. LinearGradient 4) */
static WINAPI TT_NOSP GpStatus tt_GdipGetPenFillType(GpPen *p, INT *t)
{
    if (!p || !t) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN)) return InvalidParameter;
    return tt_poke(t, p->brush.type) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPenBrushFill(GpPen *p, GpBrush **out)
{
    if (!out || !tt_poke(out, (GpBrush *)nullptr)) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN)) return InvalidParameter;
    GpBrush *b = new (std::nothrow) GpBrush(p->brush);
    if (!b) return OutOfMemory;
    gp_obj_reg(b, GP_KIND_BRUSH);
    if (!tt_poke(out, b)) { gp_obj_unreg(b, GP_KIND_BRUSH); delete b; return InvalidParameter; }
    return Ok;
}

/* ================================================================== matrices and coordinate spaces */
static WINAPI GpStatus tt_GdipCreateMatrix3(const GpRectF *r, const GpPointF *pt, GpMatrix **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    GpRectF rv{};
    GpPointF p[3]{};
    if (!r || !pt || !out || !tt_peek_copy(&rv, r, sizeof(rv)) || !tt_peek_copy(p, pt, sizeof(p)) || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    if (rv.Width == 0 || rv.Height == 0) { if (!tt_poke(out, (GpMatrix *)nullptr)) return InvalidParameter; return OutOfMemory; }   /* no map from an empty rect */
    GpMatrix *m = new (std::nothrow) GpMatrix();
    if (!m) { (void)tt_poke(out, (GpMatrix *)nullptr); return OutOfMemory; }
    m->m[0] = (p[1].X - p[0].X) / rv.Width; m->m[1] = (p[1].Y - p[0].Y) / rv.Width;
    m->m[2] = (p[2].X - p[0].X) / rv.Height; m->m[3] = (p[2].Y - p[0].Y) / rv.Height;
    m->m[4] = p[0].X - rv.X * m->m[0] - rv.Y * m->m[2];
    m->m[5] = p[0].Y - rv.X * m->m[1] - rv.Y * m->m[3];
    gp_obj_reg(m, GP_KIND_MATRIX);
    if (!tt_poke(out, m)) { gp_obj_unreg(m, GP_KIND_MATRIX); delete m; return InvalidParameter; }
    return Ok;
}
static WINAPI GpStatus tt_GdipCreateMatrix3I(const GpRect *r, const GpPoint *pt, GpMatrix **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    GpRect rv{};
    GpPoint pi[3]{};
    if (!r || !pt || !out || !tt_peek_copy(&rv, r, sizeof(rv)) || !tt_peek_copy(pi, pt, sizeof(pi)) || !tt_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpRectF rf{ (REAL)rv.X, (REAL)rv.Y, (REAL)rv.Width, (REAL)rv.Height };
    GpPointF p[3];
    for (int i = 0; i < 3; i++) p[i] = GpPointF{ (REAL)pi[i].X, (REAL)pi[i].Y };
    return tt_GdipCreateMatrix3(&rf, p, out);
}
static WINAPI TT_NOSP GpStatus tt_GdipIsMatrixEqual(const GpMatrix *a, const GpMatrix *b, BOOL *r)
{
    if (!a || !b || !r) return InvalidParameter;
    if (!gp_valid(a, GP_KIND_MATRIX) || !gp_valid(b, GP_KIND_MATRIX)) return InvalidParameter;
    BOOL eq = TRUE;
    for (int i = 0; i < 6; i++) if (!(a->m[i] == b->m[i])) { eq = FALSE; break; }
    return tt_poke(r, eq) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipIsMatrixInvertible(const GpMatrix *m, BOOL *r)
{
    if (!m || !r) return InvalidParameter;
    if (!gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    GpMatrix inv;
    return tt_poke(r, (BOOL)invert(*m, inv)) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipShearMatrix(GpMatrix *m, REAL x, REAL y, INT order)
{
    if (!m) return InvalidParameter;
    GpMatrix s;
    s.m[1] = y; s.m[2] = x;
    return xform_op(*m, s, order);
}
static WINAPI TT_NOSP GpStatus tt_GdipTransformMatrixPointsI(const GpMatrix *m, GpPoint *pts, INT n)
{
    if (n > 0 && (uint64_t)(UINT)n * sizeof(GpPointF) > UINT32_MAX) return OutOfMemory;
    if (!m || !pts || n <= 0) return InvalidParameter;
    if (!gp_valid(m, GP_KIND_MATRIX) || !tt_probe_write_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    for (INT i = 0; i < n; i++) {
        uint32_t ux = 0, uy = 0;
        if (!tt_peek_u32(&pts[i].X, &ux) || !tt_peek_u32(&pts[i].Y, &uy)) return InvalidParameter;
        GpPointF p = xf(*m, (REAL)(INT)ux, (REAL)(INT)uy);
        if (!tt_poke(&pts[i].X, round_i(p.X)) || !tt_poke(&pts[i].Y, round_i(p.Y))) return InvalidParameter;
    }
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipVectorTransformMatrixPoints(const GpMatrix *m, GpPointF *pts, INT n)
{
    if (!m || !pts || n <= 0) return InvalidParameter;
    if (!gp_valid(m, GP_KIND_MATRIX) || !tt_probe_write_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    for (INT i = 0; i < n; i++) {
        uint32_t ux = 0, uy = 0;
        if (!tt_peek_u32(&pts[i].X, &ux) || !tt_peek_u32(&pts[i].Y, &uy)) return InvalidParameter;
        REAL x, y;
        memcpy(&x, &ux, 4); memcpy(&y, &uy, 4);
        REAL nx = x * m->m[0] + y * m->m[2], ny = x * m->m[1] + y * m->m[3];
        uint32_t onx, ony;
        memcpy(&onx, &nx, 4); memcpy(&ony, &ny, 4);
        if (!tt_poke((uint32_t *)&pts[i].X, onx) || !tt_poke((uint32_t *)&pts[i].Y, ony)) return InvalidParameter;
    }
    return Ok;
}
static WINAPI GpStatus tt_GdipVectorTransformMatrixPointsI(const GpMatrix *m, GpPoint *pts, INT n)
{
    if (!m || !pts || n <= 0) return InvalidParameter;
    if (!gp_valid(m, GP_KIND_MATRIX) || !tt_probe_write_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    for (INT i = 0; i < n; i++) {
        uint32_t ux = 0, uy = 0;
        if (!tt_peek_u32(&pts[i].X, &ux) || !tt_peek_u32(&pts[i].Y, &uy)) return InvalidParameter;
        REAL x = (REAL)(INT)ux, y = (REAL)(INT)uy;
        if (!tt_poke(&pts[i].X, round_i(x * m->m[0] + y * m->m[2])) ||
            !tt_poke(&pts[i].Y, round_i(x * m->m[1] + y * m->m[3]))) return InvalidParameter;
    }
    return Ok;
}
/* CoordinateSpace: World 0, Page 1, Device 2 */
static bool space_matrix(const GpGraphics *g, INT dst, INT src, GpMatrix &out)
{
    GpMatrix page_dev = device_matrix(g), world_page = is_identity(g->st.base) ? g->st.world : mul(g->st.world, g->st.base);
    GpMatrix inv;
    if (!invert(world_page, inv)) return false;
    page_dev = mul(inv, page_dev);   /* page -> device: the page unit and scale */
    GpMatrix to_dev[3] = { mul(world_page, page_dev), page_dev, GpMatrix() };
    GpMatrix back;
    if (!invert(to_dev[dst], back)) return false;
    out = mul(to_dev[src], back);
    return true;
}
static WINAPI GpStatus tt_GdipTransformPoints(GpGraphics *g, INT dst, INT src, GpPointF *pts, INT n)
{
    if (!g || !pts || n <= 0 || dst < 0 || dst > 2 || src < 0 || src > 2 ||
        !tt_probe_write_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    GP_LOCK(g);
    if (dst == src) return Ok;
    GpMatrix m;
    if (!space_matrix(g, dst, src, m)) return InvalidParameter;
    for (INT i = 0; i < n; i++) {
        GpPointF pt{};
        if (!tt_peek_copy(&pt, pts + i, sizeof(pt))) return InvalidParameter;
        pt = xf(m, pt.X, pt.Y);
        if (!tt_poke_copy(pts + i, &pt, sizeof(pt))) return InvalidParameter;
    }
    return Ok;
}
static WINAPI GpStatus tt_GdipTransformPointsI(GpGraphics *g, INT dst, INT src, GpPoint *pts, INT n)
{
    if (!g || !pts || n <= 0 || dst < 0 || dst > 2 || src < 0 || src > 2 ||
        !tt_probe_write_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    GP_LOCK(g);
    if (dst == src) return Ok;
    GpMatrix m;
    if (!space_matrix(g, dst, src, m)) return InvalidParameter;
    for (INT i = 0; i < n; i++) {
        GpPoint pi{};
        if (!tt_peek_copy(&pi, pts + i, sizeof(pi))) return InvalidParameter;
        GpPointF p = xf(m, (REAL)pi.X, (REAL)pi.Y);
        GpPoint out{ round_i(p.X), round_i(p.Y) };
        if (!tt_poke_copy(pts + i, &out, sizeof(out))) return InvalidParameter;
    }
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipResetPageTransform(GpGraphics *g)
{
    if (!g) return InvalidParameter;
    GP_LOCK(g);
    g->st.page_unit = UnitDisplay; g->st.page_scale = 1;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetNearestColor(GpGraphics *g, ARGB *c)
{
    ARGB cv = 0;
    if (!g || !c || !tt_probe_peek_copy(&cv, c, sizeof cv)) return InvalidParameter;
    bool write_back = false;
    {
        GP_LOCK(g);
        if (!g->hdc) {   /* a bitmap: its 16 bpp RGB formats keep the high bits of each channel, opaque (Windows) */
            INT f = g->bmp ? (INT)g->bmp->fmt : 0;
            if (f == PF_16bppRGB565) { cv = 0xff000000 | (cv & 0xf8fcf8); write_back = true; }
            else if (f == PF_16bppRGB555) { cv = 0xff000000 | (cv & 0xf8f8f8); write_back = true; }
        } else {
            auto caps = (int (WINAPI *)(HDC, int))GP_API("gdi32", "GetDeviceCaps");
            auto nearest = (DWORD (WINAPI *)(HDC, DWORD))GP_API("gdi32", "GetNearestColor");
            if (caps(g->hdc, 12 /* BITSPIXEL */) <= 8) {
                DWORD cr = (cv >> 16 & 0xff) | (cv & 0xff00) | (cv & 0xff) << 16;
                DWORD n = nearest(g->hdc, cr);
                if (n != 0xffffffff /* CLR_INVALID */) {
                    cv = (cv & 0xff000000) | (n & 0xff) << 16 | (n & 0xff00) | (n >> 16 & 0xff);
                    write_back = true;
                }
            }
        }
    }
    return (!write_back || tt_probe_poke_copy(c, &cv, sizeof cv)) ? Ok : InvalidParameter;
}

/* ================================================================== containers */
static GpStatus begin_container(GpGraphics *g, UINT *state)
{
    *state = next_state_id();
    g->saved.push_back({ *state, true, g->st });
    /* the container starts with an identity world transform and default quality settings; its drawing composes with
     * the outer transform and stays inside the outer clip */
    GpState &s = g->st;
    s.base = is_identity(s.base) ? s.world : mul(s.world, s.base);
    s.world = GpMatrix();
    s.base_clip = s.clip;
    s.interp = 3; s.smoothing = 0; s.compositing = 0; s.comp_quality = 0; s.pixel_offset = 0; s.text_hint = 0; s.text_contrast = 4;
    return Ok;
}
static WINAPI GpStatus tt_GdipBeginContainer2(GpGraphics *g, UINT *state)
{
    if (!g || !state) return InvalidParameter;
    GP_LOCK(g);
    GpStatus st = begin_container(g, state);
    if (st == Ok && gp_has_meta(g) && meta_is_emfplus(g)) meta_rec_state(g, 0x4028, *state, 0, nullptr, nullptr);
    return st;
}
static WINAPI GpStatus tt_GdipBeginContainer(GpGraphics *g, const GpRectF *dst, const GpRectF *src, INT unit, UINT *state)
{
    if (!g || !dst || !src || unit < UnitPixel || unit > UnitMillimeter || !state) return InvalidParameter;
    GP_LOCK(g);
    begin_container(g, state);
    /* src (in unit) maps onto dst (in the outer page units) */
    REAL sx = unit_px(unit, g->dpix), sy = unit_px(unit, g->dpiy);
    GpMatrix m;
    if (src->Width != 0 && src->Height != 0) {
        m.m[0] = dst->Width / (src->Width * sx); m.m[3] = dst->Height / (src->Height * sy);
        m.m[4] = dst->X - src->X * sx * m.m[0]; m.m[5] = dst->Y - src->Y * sy * m.m[3];
    }
    g->st.world = m;
    if (gp_has_meta(g) && meta_is_emfplus(g)) meta_rec_state(g, 0x4027, *state, unit, dst, src);
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipBeginContainerI(GpGraphics *g, const GpRect *dst, const GpRect *src, INT unit, UINT *state)
{
    if (!g || !dst || !src || unit < UnitPixel || unit > UnitMillimeter || !state) return InvalidParameter;
    GpRectF d{ (REAL)dst->X, (REAL)dst->Y, (REAL)dst->Width, (REAL)dst->Height }, s{ (REAL)src->X, (REAL)src->Y, (REAL)src->Width, (REAL)src->Height };
    return tt_GdipBeginContainer(g, &d, &s, unit, state);
}
static WINAPI GpStatus tt_GdipEndContainer(GpGraphics *g, UINT state)
{
    if (!g) return InvalidParameter;
    GP_LOCK(g);
    for (size_t i = g->saved.size(); i-- > 0;)
        if (g->saved[i].id == state && g->saved[i].container) {
            g->st = g->saved[i].st; g->saved.resize(i);
            if (gp_has_meta(g) && meta_is_emfplus(g)) meta_rec_state(g, 0x4029, state, 0, nullptr, nullptr);
            return Ok;
        }
    return Ok;   /* Windows: an unknown container, or a SaveGraphics state, is ignored */
}
/* a comment record: only metafiles keep them */
static WINAPI TT_NOSP GpStatus tt_GdipComment(GpGraphics *g, UINT size, const BYTE *data)
{
    if (!g || !data || !size) return InvalidParameter;
    GP_LOCK(g);
    return Ok;
}

/* ================================================================== image attributes */
ARGB gp_adjust_color(const GpAdjust &a, ARGB c)
{
    if (a.noop) return c;
    UINT r = c >> 16 & 0xff, g = c >> 8 & 0xff, b = c & 0xff, al = c >> 24;
    if (a.key_on) {
        if (b >= (a.key_lo & 0xff) && g >= (a.key_lo >> 8 & 0xff) && r >= (a.key_lo >> 16 & 0xff) &&
            b <= (a.key_hi & 0xff) && g <= (a.key_hi >> 8 & 0xff) && r <= (a.key_hi >> 16 & 0xff)) return 0;
    }
    if (a.remap_on && !a.remap.empty()) {
        if (a.remap.size() <= 8) {
            for (const auto &m : a.remap)
                if (m.first == c) { c = m.second; r = c >> 16 & 0xff; g = c >> 8 & 0xff; b = c & 0xff; al = c >> 24; break; }
        } else {
            auto it = std::lower_bound(a.remap.begin(), a.remap.end(), c,
                [](const std::pair<ARGB, ARGB> &m, ARGB key) { return m.first < key; });
            if (it != a.remap.end() && it->first == c) {
                c = it->second; r = c >> 16 & 0xff; g = c >> 8 & 0xff; b = c & 0xff; al = c >> 24;
            }
        }
    }
    if (a.cm_on) {
        const REAL (*m)[5] = a.cm;
        bool gray = r == g && g == b;
        if (gray && a.cm_flags == 1) { /* SkipGrays */ }
        else {
            if (gray && a.cm_flags == 2) m = a.gray;
            REAL in[4] = { r / 255.f, g / 255.f, b / 255.f, al / 255.f }, o[4];
            for (int j = 0; j < 4; j++) o[j] = in[0] * m[0][j] + in[1] * m[1][j] + in[2] * m[2][j] + in[3] * m[3][j] + m[4][j];
            auto c8 = [](REAL v) -> UINT { REAL s = v * 255.f; return !(s > 0.f) ? 0u : s >= 255.f ? 255u : (UINT)lrintf(s); };
            r = c8(o[0]); g = c8(o[1]); b = c8(o[2]); al = c8(o[3]);
        }
    }
    if (a.gamma_on && a.gamma != 1) {
        struct GammaCache {
            uint32_t bits = 0x3f800000u; /* 1.0f sentinel: excluded by a.gamma != 1 */
            uint8_t lut[256] = {};
        };
        static thread_local GammaCache gc;
        uint32_t bits = 0;
        memcpy(&bits, &a.gamma, sizeof(bits));
        if (__builtin_expect(gc.bits != bits, 0)) {
            for (UINT v = 0; v < 256; v++) {
                REAL s = powf(v / 255.f, a.gamma) * 255.f;
                gc.lut[v] = !(s > 0.f) ? 0u : s >= 255.f ? 255u : (uint8_t)lrintf(s);
            }
            gc.bits = bits;
        }
        r = gc.lut[r]; g = gc.lut[g]; b = gc.lut[b];
    }
    if (a.thr_on) {
        REAL ts = a.thr * 255.f;
        UINT t = !(ts > 0.f) ? 0u : ts >= 256.f ? 256u : (UINT)lrintf(ts);
        r = r > t ? 255 : 0; g = g > t ? 255 : 0; b = b > t ? 255 : 0;
    }
    if (a.chan_on) {
        /* one CMYK channel as a grey level (black: full ink) */
        UINT cc = 255 - r, mm = 255 - g, yy = 255 - b, kk = std::min({ cc, mm, yy }), v;
        switch (a.chan) {
        case 0: v = cc - kk; break;
        case 1: v = mm - kk; break;
        case 2: v = yy - kk; break;
        default: v = kk; break;
        }
        r = g = b = 255 - v;
    }
    return al << 24 | r << 16 | g << 8 | b;
}
static bool adj_type_ok(INT t) { return t >= 0 && t <= 4; }
static WINAPI GpStatus tt_GdipSetImageAttributesColorKeys(GpImageAttributes *a, INT type, BOOL on, ARGB lo, ARGB hi)
{
    if (!a || !adj_type_ok(type)) return InvalidParameter;
    GpAdjust &d = a->a[type];
    d.key_on = on; d.key_lo = lo; d.key_hi = hi; d.used = true;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetImageAttributesGamma(GpImageAttributes *a, INT type, BOOL on, REAL gamma)
{
    if (!a || !adj_type_ok(type) || (on && !(gamma > 0))) return InvalidParameter;
    GpAdjust &d = a->a[type];
    d.gamma_on = on; if (on) d.gamma = gamma; d.used = true;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetImageAttributesNoOp(GpImageAttributes *a, INT type, BOOL on)
{
    if (!a || !adj_type_ok(type)) return InvalidParameter;
    a->a[type].noop = on; a->a[type].used = true;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetImageAttributesThreshold(GpImageAttributes *a, INT type, BOOL on, REAL t)
{
    if (!a || !adj_type_ok(type)) return InvalidParameter;
    GpAdjust &d = a->a[type];
    d.thr_on = on; if (on) d.thr = t; d.used = true;
    return Ok;
}
/* ColorChannelFlags: C 0, M 1, Y 2, K 3 */
static WINAPI GpStatus tt_GdipSetImageAttributesOutputChannel(GpImageAttributes *a, INT type, BOOL on, INT chan)
{
    if (!a || !adj_type_ok(type) || (on && (chan < 0 || chan > 3))) return InvalidParameter;
    GpAdjust &d = a->a[type];
    d.chan_on = on; if (on) d.chan = chan; d.used = true;
    return Ok;
}
/* the colour profile of the output channel conversion: Titania converts with the plain CMYK formula above, so the
 * profile has to exist but does not change the result */
static WINAPI GpStatus tt_GdipSetImageAttributesOutputChannelColorProfile(GpImageAttributes *a, INT type, BOOL on, const WCHAR *file)
{
    if (!a || !adj_type_ok(type) || (on && !file)) return InvalidParameter;
    if (on) {
        auto attrs = (DWORD (WINAPI *)(const WCHAR *))GP_API("kernel32", "GetFileAttributesW");
        if (attrs(file) == 0xffffffff) return Win32Error;
    }
    a->a[type].used = true;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetImageAttributesRemapTable(GpImageAttributes *a, INT type, BOOL on, UINT n, const ARGB *map)
{
    if (!a || !adj_type_ok(type)) return InvalidParameter;
    GpAdjust &d = a->a[type];
    if (on) {
        if (!map || !n) return InvalidParameter;
        if ((uint64_t)n * 2u * sizeof(*map) > UINT32_MAX) return OutOfMemory;
        if (!tt_probe_read_array(map, (size_t)n, 2u * sizeof(*map))) return InvalidParameter;
        if (!tt::try_vec_grow(d.remap, n)) return OutOfMemory;
        d.remap.clear();
        for (UINT i = 0; i < n; i++) {
            uint32_t k0 = 0, k1 = 0;
            if (!tt_peek_u32(map + 2 * i, &k0) || !tt_peek_u32(map + 2 * i + 1, &k1)) { d.remap.clear(); return InvalidParameter; }
            d.remap.push_back({ k0, k1 });
        }
        if (d.remap.size() > 8) {
            std::stable_sort(d.remap.begin(), d.remap.end(),
                [](const std::pair<ARGB, ARGB> &x, const std::pair<ARGB, ARGB> &y) { return x.first < y.first; });
            d.remap.erase(std::unique(d.remap.begin(), d.remap.end(),
                [](const std::pair<ARGB, ARGB> &x, const std::pair<ARGB, ARGB> &y) { return x.first == y.first; }),
                d.remap.end());
        }
    }
    d.remap_on = on; d.used = true;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetImageAttributesCachedBackground(GpImageAttributes *a, BOOL on)
{
    if (!a) return InvalidParameter;
    a->cached_bg = on != 0;   /* a caching hint: drawing is the same either way */
    return Ok;
}
static inline void reset_adjust(GpAdjust &d, bool used)
{
    d.used = used; d.noop = false;
    d.cm_on = false; d.cm_flags = 0;
    d.key_on = false; d.key_lo = 0; d.key_hi = 0;
    d.remap_on = false;
    if (!d.remap.empty()) d.remap.clear();
    d.gamma_on = false; d.gamma = 1;
    d.thr_on = false; d.thr = 0;
    d.chan_on = false; d.chan = 0;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetImageAttributesToIdentity(GpImageAttributes *a, INT type)
{
    if (!a || !adj_type_ok(type)) return InvalidParameter;
    reset_adjust(a->a[type], true);   /* identity, and the Default set no longer applies */
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipResetImageAttributes(GpImageAttributes *a, INT type)
{
    if (!a || !adj_type_ok(type)) return InvalidParameter;
    reset_adjust(a->a[type], false);
    return Ok;
}
/* ColorPalette { UINT Flags, Count; ARGB Entries[] } through the type's adjustments */
static WINAPI GpStatus tt_GdipGetImageAttributesAdjustedPalette(GpImageAttributes *a, UINT *pal, INT type)
{
    uint32_t cnt = 0;
    if (!a || !pal || !adj_type_ok(type) || type == 0 || !tt_mem_readable(pal, 8) || !tt_peek_u32(pal + 1, &cnt)) return InvalidParameter;
    if (!cnt || !tt_probe_write_array(pal + 2, cnt, 4u)) return InvalidParameter;
    const GpAdjust &d = a->get(type);
    if (!d.active()) return Ok;
    for (UINT i = 0; i < cnt; i++) {
        uint32_t v = 0;
        if (!tt_peek_u32(pal + 2 + i, &v) || !tt_poke(pal + 2 + i, gp_adjust_color(d, v))) return InvalidParameter;
    }
    return Ok;
}

TT_EXPORTS("gdiplus", gdiplus_brush,
    TT_X(GdipGetLineRect), TT_X(GdipGetLineRectI), TT_X(GdipSetLineBlend), TT_X(GdipGetLineBlend), TT_X(GdipGetLineBlendCount),
    TT_X(GdipSetLineSigmaBlend), TT_X(GdipSetLineLinearBlend), TT_X(GdipSetLinePresetBlend), TT_X(GdipGetLinePresetBlend),
    TT_X(GdipGetLinePresetBlendCount), TT_X(GdipSetLineGammaCorrection), TT_X(GdipGetLineGammaCorrection), TT_X(GdipSetLineWrapMode),
    TT_X(GdipGetLineWrapMode), TT_X(GdipSetLineTransform), TT_X(GdipGetLineTransform), TT_X(GdipResetLineTransform),
    TT_X(GdipMultiplyLineTransform), TT_X(GdipTranslateLineTransform), TT_X(GdipScaleLineTransform), TT_X(GdipRotateLineTransform),
    TT_X(GdipCreatePathGradient), TT_X(GdipCreatePathGradientI), TT_X(GdipCreatePathGradientFromPath),
    TT_X(GdipGetPathGradientCenterColor), TT_X(GdipSetPathGradientCenterColor), TT_X(GdipGetPathGradientCenterPoint),
    TT_X(GdipGetPathGradientCenterPointI), TT_X(GdipSetPathGradientCenterPoint), TT_X(GdipSetPathGradientCenterPointI),
    TT_X(GdipGetPathGradientFocusScales), TT_X(GdipSetPathGradientFocusScales), TT_X(GdipGetPathGradientGammaCorrection),
    TT_X(GdipSetPathGradientGammaCorrection), TT_X(GdipGetPathGradientPath), TT_X(GdipSetPathGradientPath),
    TT_X(GdipGetPathGradientPointCount), TT_X(GdipGetPathGradientRect), TT_X(GdipGetPathGradientRectI),
    TT_X(GdipGetPathGradientSurroundColorCount), TT_X(GdipGetPathGradientSurroundColorsWithCount),
    TT_X(GdipSetPathGradientSurroundColorsWithCount), TT_X(GdipGetPathGradientWrapMode), TT_X(GdipSetPathGradientWrapMode),
    TT_X(GdipSetPathGradientBlend), TT_X(GdipGetPathGradientBlend), TT_X(GdipGetPathGradientBlendCount),
    TT_X(GdipSetPathGradientSigmaBlend), TT_X(GdipSetPathGradientLinearBlend), TT_X(GdipSetPathGradientPresetBlend),
    TT_X(GdipGetPathGradientPresetBlend), TT_X(GdipGetPathGradientPresetBlendCount), TT_X(GdipGetPathGradientTransform),
    TT_X(GdipSetPathGradientTransform), TT_X(GdipResetPathGradientTransform), TT_X(GdipMultiplyPathGradientTransform),
    TT_X(GdipTranslatePathGradientTransform), TT_X(GdipScalePathGradientTransform), TT_X(GdipRotatePathGradientTransform),
    TT_X(GdipSetPenUnit), TT_X(GdipSetPenMode), TT_X(GdipGetPenMode), TT_X(GdipSetPenTransform), TT_X(GdipGetPenTransform),
    TT_X(GdipResetPenTransform), TT_X(GdipMultiplyPenTransform), TT_X(GdipTranslatePenTransform), TT_X(GdipScalePenTransform),
    TT_X(GdipRotatePenTransform), TT_X(GdipSetPenCompoundArray), TT_X(GdipGetPenCompoundCount), TT_X(GdipGetPenCompoundArray),
    TT_X(GdipGetPenFillType), TT_X(GdipGetPenBrushFill),
    TT_X(GdipCreateMatrix3), TT_X(GdipCreateMatrix3I), TT_X(GdipIsMatrixEqual), TT_X(GdipIsMatrixInvertible), TT_X(GdipShearMatrix),
    TT_X(GdipTransformMatrixPointsI), TT_X(GdipVectorTransformMatrixPoints), TT_X(GdipVectorTransformMatrixPointsI),
    TT_X(GdipTransformPoints), TT_X(GdipTransformPointsI), TT_X(GdipResetPageTransform), TT_X(GdipGetNearestColor),
    TT_X(GdipBeginContainer), TT_X(GdipBeginContainerI), TT_X(GdipBeginContainer2), TT_X(GdipEndContainer), TT_X(GdipComment),
    TT_X(GdipSetImageAttributesColorKeys), TT_X(GdipSetImageAttributesGamma), TT_X(GdipSetImageAttributesNoOp),
    TT_X(GdipSetImageAttributesThreshold), TT_X(GdipSetImageAttributesOutputChannel),
    TT_X(GdipSetImageAttributesOutputChannelColorProfile), TT_X(GdipSetImageAttributesRemapTable),
    TT_X(GdipSetImageAttributesCachedBackground), TT_X(GdipSetImageAttributesToIdentity), TT_X(GdipResetImageAttributes),
    TT_X(GdipGetImageAttributesAdjustedPalette))
