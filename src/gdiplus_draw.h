/*
 * GDI+ drawing internals shared by src/gdiplus_draw.cpp (Graphics, brushes, pens, the rasteriser, images, text),
 * src/gdiplus_path.cpp (paths, curves, dashes, path drawing) and src/gdiplus_region.cpp (regions, clipping).
 *
 * Coordinates: world -> (world transform, page unit and scale) -> device pixels. The rasteriser fills device
 * polygons (gp::fill_polys); curves are flattened to device polygons first (gp::flatten, FlatnessDefault 0.25 px).
 * Regions are a tree of rectangles and paths combined with CombineModes (exact under transforms, like Windows) and
 * are evaluated as bands: y ranges with sorted [x0, x1) spans, the integer pixels whose top-left corner lies inside
 * (coordinates snapped to 1/16 px). The Graphics clip is such a tree in device space; drawing masks every row with
 * its bands.
 */
#pragma once
#include "gdiplus.h"
#include "util/unwind_lock.h"
#include <math.h>
#include <limits.h>
#include <algorithm>
#include <memory>

enum { UnitWorld, UnitDisplay, UnitPixel, UnitPoint, UnitInch, UnitDocument, UnitMillimeter };
enum { MatrixOrderPrepend, MatrixOrderAppend };
enum { BrushTypeSolidColor = 0, BrushTypeHatchFill = 1, BrushTypeTextureFill = 2, BrushTypePathGradient = 3, BrushTypeLinearGradient = 4 };
enum { HatchStyleMin = 0, HatchStyleMax = 52 };
enum { WrapModeTile, WrapModeTileFlipX, WrapModeTileFlipY, WrapModeTileFlipXY, WrapModeClamp };
enum { CompositingModeSourceOver, CompositingModeSourceCopy };
enum { FillModeAlternate, FillModeWinding };
enum { CombineModeReplace, CombineModeIntersect, CombineModeUnion, CombineModeXor, CombineModeExclude, CombineModeComplement };
enum { DashStyleSolid, DashStyleDash, DashStyleDot, DashStyleDashDot, DashStyleDashDotDot, DashStyleCustom };
enum { DashCapFlat = 0, DashCapRound = 2, DashCapTriangle = 3 };
enum : BYTE { PathPointTypeStart = 0, PathPointTypeLine = 1, PathPointTypeBezier = 3, PathPointTypePathTypeMask = 7,
              PathPointTypeDashMode = 0x10, PathPointTypePathMarker = 0x20, PathPointTypeCloseSubpath = 0x80 };

static inline REAL unit_px(INT unit, REAL dpi)
{
    switch (unit) {
    case UnitPoint: return dpi / 72;
    case UnitInch: return dpi;
    case UnitDocument: return dpi / 300;
    case UnitMillimeter: return dpi / 25.4f;
    default: return 1;   /* World, Display (a display), Pixel */
    }
}

/* p' = (x * m[0] + y * m[2] + m[4], x * m[1] + y * m[3] + m[5]) */
struct GpMatrix { REAL m[6] = { 1, 0, 0, 1, 0, 0 }; };
static inline GpMatrix mul(const GpMatrix &a, const GpMatrix &b)   /* a then b */
{
    GpMatrix r;
    r.m[0] = a.m[0] * b.m[0] + a.m[1] * b.m[2]; r.m[1] = a.m[0] * b.m[1] + a.m[1] * b.m[3];
    r.m[2] = a.m[2] * b.m[0] + a.m[3] * b.m[2]; r.m[3] = a.m[2] * b.m[1] + a.m[3] * b.m[3];
    r.m[4] = a.m[4] * b.m[0] + a.m[5] * b.m[2] + b.m[4]; r.m[5] = a.m[4] * b.m[1] + a.m[5] * b.m[3] + b.m[5];
    return r;
}
static inline void apply(GpMatrix &m, const GpMatrix &op, INT order) { m = order == MatrixOrderAppend ? mul(m, op) : mul(op, m); }
static inline bool invert(const GpMatrix &a, GpMatrix &r)
{
    double det = (double)a.m[0] * a.m[3] - (double)a.m[1] * a.m[2];
    if (!isfinite(det) || fabs(det) < 1e-12) return false;
    r.m[0] = (REAL)(a.m[3] / det); r.m[1] = (REAL)(-a.m[1] / det); r.m[2] = (REAL)(-a.m[2] / det); r.m[3] = (REAL)(a.m[0] / det);
    r.m[4] = -(a.m[4] * r.m[0] + a.m[5] * r.m[2]); r.m[5] = -(a.m[4] * r.m[1] + a.m[5] * r.m[3]);
    return true;
}
static inline bool is_identity(const GpMatrix &m) { return m.m[0] == 1 && m.m[1] == 0 && m.m[2] == 0 && m.m[3] == 1 && m.m[4] == 0 && m.m[5] == 0; }
static inline GpPointF xf(const GpMatrix &m, REAL x, REAL y) { return is_identity(m) ? GpPointF{ x, y } : GpPointF{ x * m.m[0] + y * m.m[2] + m.m[4], x * m.m[1] + y * m.m[3] + m.m[5] }; }
static inline bool axis_aligned(const GpMatrix &m) { return m.m[1] == 0 && m.m[2] == 0; }

struct GpPath;
struct GpBrush {
    INT type = BrushTypeSolidColor;
    ARGB color = 0, color2 = 0;   /* path gradient: color is the centre colour */
    /* linear gradient: t runs from rect.X to rect.X + rect.Width in gradient space, xform maps gradient space to world
     * (Windows' GetLineTransform); path gradient: rect is the path's bounds, xform its brush transform */
    GpRectF rect{};
    GpMatrix xform;
    std::vector<REAL> blend_f{ 1 }, blend_p{ 1 };   /* Blend: factors at positions (one entry: none) */
    std::vector<ARGB> preset_c;                      /* InterpolationColors (empty: none) */
    std::vector<REAL> preset_p;
    bool gamma = false;
    /* path gradient: the boundary (flattened polygon, world), its centre, the surround colours, the focus scales */
    std::shared_ptr<const std::vector<GpPointF>> pg_poly;
    INT pg_points = 0;           /* GetPathGradientPointCount: the path's point count */
    GpPointF center{};
    std::vector<ARGB> surround{ 0xffffffff };
    REAL focus_x = 0, focus_y = 0;
    INT wrap = WrapModeTile;
    INT hatch = 0;                    /* HatchStyle: color is the foreground, color2 the background */
    std::shared_ptr<GpBitmap> tex;    /* texture: its own copy of the image (shared by brush copies, never written) */
    GpMatrix tex_m;                   /* texture space -> world */
};
enum { LineCapFlat = 0, LineCapSquare = 1, LineCapRound = 2, LineCapTriangle = 3, LineCapNoAnchor = 0x10, LineCapSquareAnchor = 0x11,
       LineCapRoundAnchor = 0x12, LineCapDiamondAnchor = 0x13, LineCapArrowAnchor = 0x14, LineCapCustom = 0xff };
enum { LineJoinMiter, LineJoinBevel, LineJoinRound, LineJoinMiterClipped };
enum { CustomLineCapTypeDefault, CustomLineCapTypeAdjustableArrow };
struct GpPath;
/* GdipCreateCustomLineCap / GdipCreateAdjustableArrowCap: the cap's figure in pen widths, +y along the line out of its
 * end, the origin at the end point */
struct GpCustomLineCap {
    INT type = CustomLineCapTypeDefault;
    std::shared_ptr<const GpPath> fill, stroke;   /* one of them (Windows ignores fill when both are given) */
    INT base_cap = LineCapFlat, stroke_start = LineCapFlat, stroke_end = LineCapFlat, stroke_join = LineJoinMiter;
    REAL base_inset = 0, width_scale = 1;
    REAL arrow_h = 0, arrow_w = 0, arrow_mid = 0;   /* adjustable arrow */
    bool arrow_fill = true;
};
struct GpPen {
    REAL width = 1;
    INT unit = UnitWorld;
    GpBrush brush;
    INT dash_style = DashStyleSolid, dash_cap = DashCapFlat;
    REAL dash_offset = 0;             /* in pen widths */
    std::vector<REAL> custom_dash;    /* GdipSetPenDashArray, in pen widths */
    INT start_cap = LineCapFlat, end_cap = LineCapFlat, join = LineJoinMiter;
    REAL miter_limit = 10;
    std::shared_ptr<const GpCustomLineCap> custom_start, custom_end;   /* the pen's own copies (LineCapCustom) */
    GpMatrix xform;                   /* the pen transform (scales the nib) */
    std::vector<REAL> compound;       /* compound array: [start, end) pairs across the width, 0..1 */
    INT align = 0;                    /* PenAlignmentCenter 0, Inset 1 */
};
struct GpFontCollection;
/* refs/owner: the shared family object's hand-outs and the collection listing it (gp_collection_family); a GpFont's
 * copy ignores them */
struct GpFontFamily { WCHAR name[32] = {}; const GpFontCollection *coll = nullptr; int refs = 0; GpFontCollection *owner = nullptr; };
struct GpFont { GpFontFamily family; REAL size = 0; INT style = 0, unit = UnitPoint; };
struct GpStringFormat {
    INT flags = 0, align = 0, line_align = 0, hotkey = 0, trimming = 1; bool typographic = false;
    WORD lang = 0, digit_lang = 0; INT digit_sub = 0;
    REAL tab_first = 0; std::vector<REAL> tabs;
    std::vector<std::pair<INT, INT>> ranges;   /* SetMeasurableCharacterRanges: (first, length) */
};
/* ImageAttributes: one adjustment set per ColorAdjustType (Default, Bitmap, Brush, Pen, Text). A type uses its own set
 * once any setting was made for it, else the Default set (Windows) */
struct GpAdjust {
    bool used = false, noop = false;
    bool cm_on = false; INT cm_flags = 0; REAL cm[5][5] = {}, gray[5][5] = {};
    bool key_on = false; ARGB key_lo = 0, key_hi = 0;
    bool remap_on = false; std::vector<std::pair<ARGB, ARGB>> remap;
    bool gamma_on = false; REAL gamma = 1;
    bool thr_on = false; REAL thr = 0;
    bool chan_on = false; INT chan = 0;   /* ColorChannelFlagsC/M/Y/K */
    bool active() const { return !noop && (cm_on || key_on || remap_on || gamma_on || thr_on || chan_on); }
};
struct GpImageAttributes {
    GpAdjust a[5];
    INT wrap = WrapModeClamp; ARGB outside = 0; bool clamp = false; bool cached_bg = false;
    const GpAdjust &get(INT type) const { return a[type].used ? a[type] : a[0]; }
};
/* a straight (not premultiplied) ARGB colour through an adjustment set */
ARGB gp_adjust_color(const GpAdjust &a, ARGB c);

struct GpPath {
    std::vector<GpPointF> pts;
    std::vector<BYTE> types;
    INT fill = FillModeAlternate;
    bool newfig = true;       /* the next point starts a figure */
};

/* a region tree node; immutable once built, so trees share subtrees (clips saved by GdipSaveGraphics, clones) */
struct RNode;
typedef std::shared_ptr<const RNode> RTree;
enum { RN_EMPTY, RN_INFINITE, RN_RECT, RN_PATH, RN_COMBINE };
struct RNode {
    int kind = RN_EMPTY;
    GpRectF rc{};             /* RN_RECT, normalised (Width, Height >= 0) */
    GpPath path;              /* RN_PATH */
    int op = 0;               /* RN_COMBINE: a op b */
    RTree a, b;
    UINT size = 1;            /* nodes in this tree (saturating): rn_combine keeps the larger operand on the left */
    bool swapped = false, neg_rect = false;   /* swapped: RN_COMBINE operands swapped; neg_rect: untransformed negative clip rect */
    /* a CombineRegion chain is a left-deep tree as deep as the number of combines: destruction is iterative */
    RNode() = default;
    RNode(RNode &&) = default;
    RNode &operator=(RNode &&) = default;
    ~RNode();
};
struct GpRegion { RTree t; };

/* the infinite region: Windows' bounds */
const INT RGN_INF_MIN = -0x400000, RGN_INF_MAX = 0x400000;

/* integer pixel bands: y0 <= y < y1, spans xs[first .. first + 2n) as [x0, x1) pairs, sorted, disjoint */
struct Bands {
    struct Band { INT y0, y1; UINT first, n; };
    std::vector<Band> b;
    std::vector<INT> xs;
    bool empty() const { return b.empty(); }
};

struct GpState {
    INT interp = 3 /* Bilinear */, smoothing = 0 /* Default */, compositing = 0,
        comp_quality = 0, pixel_offset = 0, text_hint = 0, text_contrast = 4, page_unit = UnitDisplay;
    REAL page_scale = 1;
    GpMatrix world;
    RTree clip;               /* device space, the container's clip included; NULL: infinite */
    GpMatrix base;            /* BeginContainer: the container's world -> the outer world */
    RTree base_clip;          /* the containers' clip (device space); NULL: none */
    INT origin_x = 0, origin_y = 0;
};
struct GpEdge { REAL x0, y0, x1, y1; int dir; };

struct GpGraphics {
    HDC hdc = nullptr;
    HWND hwnd = nullptr;      /* GdipCreateFromHWND: hdc came from GetDC */
    GpBitmap *bmp = nullptr;
    GpState st;
    struct Saved { UINT id; bool container; GpState st; };   /* container: BeginContainer, else SaveGraphics */
    std::vector<Saved> saved;
    REAL dpix = 96, dpiy = 96;
    bool printer = false;     /* GetDeviceCaps(TECHNOLOGY) == DT_RASPRINTER: UnitDisplay = 1/100 inch */
    bool enhmeta = false;     /* GetObjectType(hdc) == OBJ_ENHMETADC (cached at GdipCreateFromHDC) */
    HANDLE hdc_dib = nullptr; /* DIB section selected in hdc at GdipCreateFromHDC */
    BYTE *hdc_dib_top = nullptr; /* top-row pointer for direct 32bpp BI_RGB DIB access */
    INT hdc_dib_stride = 0, hdc_dib_w = 0, hdc_dib_h = 0;
    HANDLE last_bm = nullptr; /* last OBJ_BITMAP seen on hdc (caches mono DDB check) */
    bool last_bm_mono = false;
    bool hdc_clip_valid = false;
    INT hdc_clip[4] = {};     /* initial HDC clip box in device coords cached at GdipCreateFromHDC */
    GpMatrix dc_xform;        /* HDC GDI transform captured at GdipCreateFromHDC */
    /* the HDC staging DIB */
    HDC memdc = nullptr;
    HANDLE dib = nullptr, olddib = nullptr;
    BYTE *dibbits = nullptr;
    INT dibw = 0, dibh = 0;
    /* GdipGetDC on a bitmap */
    HDC outdc = nullptr;
    HANDLE outdib = nullptr, outold = nullptr;
    BYTE *outbits = nullptr;
    UINT outw = 0, outh = 0;      /* the DIB's size: the bitmap's at GetDC time */
    /* GDI+'s object lock (gp::GraphicsLock): the owning thread's tag, | 1 while GdipGetDC holds the HDC; 0: free */
    uintptr_t lockw = 0;
    UINT lock_depth = 0;      /* nested calls of the owner (internal calls, wrappers) */
    /* the clip rasterised for drawing: valid for clip_tree inside clip_win (the target) at clip_shift */
    RTree clip_tree;
    INT clip_win[4] = {};
    REAL clip_shift = 0;
    Bands clip_bands;
    INT clip_box[4] = {};     /* the bounding box of clip_bands (when not empty) */
    /* Reusable scanline rasterizer scratch buffers (protected by GraphicsLock) */
    std::vector<GpEdge> sc_edges;
    std::vector<REAL> sc_cov;
    std::vector<uint32_t> sc_src;
    std::vector<std::pair<REAL, int>> sc_xs;
    std::vector<const GpEdge *> sc_active;
};

namespace gp {
typedef std::vector<GpPointF> Poly;

/* GDI+ locks every object for the length of a call: a second thread's call, and any call while GdipGetDC holds the
 * HDC, gets ObjectBusy ("object is currently in use elsewhere") instead of racing on the Graphics' state. The owning
 * thread may nest (internal calls between the exports). */
extern __thread long lock_tag;
struct GraphicsLock {
    bool ok = false, dc = false;
    GpStatus err = Ok;
    GpGraphics *g;
    tt::CallEntry entry;   /* (a thread that is ended finishes the call: the clip, the saved states half changed) */
    static __attribute__((always_inline)) GpGraphics *acquire(GpGraphics *gr, bool &ok, GpStatus &err)
    {
        if (!gr) { ok = true; return nullptr; }   /* an optional Graphics argument that was not passed */
        if (!gp_obj_valid(gr, GP_KIND_GRAPHICS)) { ok = false; err = InvalidParameter; return nullptr; }
        uintptr_t self = (uintptr_t)&lock_tag, w = __atomic_load_n(&gr->lockw, __ATOMIC_ACQUIRE);
        if ((w & ~(uintptr_t)1) == self) { ok = !(w & 1); if (ok) { gr->lock_depth++; return gr; } err = ObjectBusy; return nullptr; }
        w = 0;
        ok = __atomic_compare_exchange_n(&gr->lockw, &w, self, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
        if (ok) { gr->lock_depth = 1; return gr; }
        err = ObjectBusy;
        return nullptr;
    }
    static void unwind_drop(void *obj)
    {
        if (!obj) return;
        auto *gr = (GpGraphics *)obj;
        if (!gp_obj_valid(gr, GP_KIND_GRAPHICS)) return;
        uintptr_t self = (uintptr_t)&lock_tag, w = __atomic_load_n(&gr->lockw, __ATOMIC_ACQUIRE);
        if (w != self) return;
        if (gr->lock_depth > 1) { gr->lock_depth--; return; }
        gr->lock_depth = 0;
        __atomic_compare_exchange_n(&gr->lockw, &self, 0, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    }
    __attribute__((always_inline)) explicit GraphicsLock(GpGraphics *gr)
        : g(nullptr), entry(unwind_drop) { tt::NoStop s; if ((g = acquire(gr, ok, err))) { entry.held(g); entry.mark(); } }
    /* takes over a lock this thread has just won by CAS (GdipReleaseDC) */
    struct Adopt {};
    __attribute__((always_inline)) GraphicsLock(GpGraphics *gr, Adopt)
        : ok(true), g(gr), entry(unwind_drop) { gr->lock_depth = 1; entry.held(gr); entry.mark(); }
    /* the call ends with the HDC handed out: the lock stays held until GdipReleaseDC. Published only as the very last
     * action of the destructor: once self|1 is visible another thread's GdipReleaseDC may take the lock over, and
     * nothing here may touch lock_depth after that. */
    void hold_dc() { dc = true; }
    void forget() { ok = false; }   /* g is being deleted */
    __attribute__((always_inline)) ~GraphicsLock() { tt::NoStop s; release(); entry.pop(); }
    __attribute__((always_inline)) void release()
    {
        if (!ok || !g) return;
        if (dc) { g->lock_depth = 0; __atomic_store_n(&g->lockw, (uintptr_t)&lock_tag | 1, __ATOMIC_RELEASE); return; }
        if (--g->lock_depth) return;
        uintptr_t self = (uintptr_t)&lock_tag;
        __atomic_compare_exchange_n(&g->lockw, &self, 0, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    }
    GraphicsLock(const GraphicsLock &) = delete;
    GraphicsLock &operator=(const GraphicsLock &) = delete;
};
#define GP_LOCK(gr) gp::GraphicsLock gp_lock_(gr); if (!gp_lock_.ok) return gp_lock_.err

/* an already rounded float as INT the way Windows' cvtss2si does: NaN and out-of-range give INT_MIN (never UB) */
inline INT to_int(double v) { return v >= -2147483648.0 && v < 2147483648.0 ? (INT)v : INT_MIN; }
/* ceil of a value in INT's range without the call into libm (i386: x87, a third of the time of an anti-aliased fill) */
template <class F> inline INT ceil_i(F v) { INT i = (INT)v; return i + ((F)i < v); }

GpMatrix device_matrix(const GpGraphics *g);
REAL centre_shift(const GpGraphics *g);
/* the device rectangle drawing can touch: the bitmap or the DC's clip box; false: nothing visible */
bool target_rect(GpGraphics *g, INT r[4]);
/* fills device polygons with the alternate or winding rule, masked by the clip */
GpStatus fill_polys(GpGraphics *g, const std::vector<Poly> &polys, bool winding, const GpBrush *brush);
/* fills integer device spans with the brush, masked by the clip */
GpStatus fill_bands(GpGraphics *g, const Bands &rb, const GpBrush *brush);
REAL pen_width(const GpGraphics *g, const GpPen *pen, const GpMatrix &dm);
/* strokes device polylines (closed[i]: back to the first point) with the pen's width and dashes */
GpStatus stroke_device(GpGraphics *g, const GpPen *pen, const std::vector<Poly> &figs, const std::vector<bool> &closed, REAL w);
GpStatus stroke_world(GpGraphics *g, const GpPen *pen, const GpPointF *pts, INT n, bool closed);

/* paths (gdiplus_path.cpp) */
const REAL FlatnessDefault = 0.25f;
/* the path's figures through m as polylines, curves flattened to within tol */
void flatten(const GpPath &p, const GpMatrix &m, REAL tol, std::vector<Poly> &figs, std::vector<bool> *closed);
/* the arc of the ellipse (x, y, w, h) from start sweeping sweep degrees as Bezier points (first point included) */
void arc_beziers(REAL x, REAL y, REAL w, REAL h, REAL start, REAL sweep, std::vector<GpPointF> &out);
bool path_bounds(const GpPath &p, const GpMatrix *m, GpRectF *r);
/* a type sequence GdipCreatePath2 accepts (else it makes an empty path) */
bool path_types_valid(const BYTE *t, INT n);

/* globally unique save/container state token (src/gdiplus_draw.cpp) */
UINT next_state_id();

/* design metrics (gdiplus_text.cpp) */
WINAPI bool gp_design_metrics(const GpFontFamily *fam, INT style, UINT m[4]);

/* regions (gdiplus_region.cpp) */
RTree rn_rect(REAL x, REAL y, REAL w, REAL h);
RTree rn_path(const GpPath &p);
RTree rn_infinite();
RTree rn_empty();
RTree rn_combine(const RTree &a, const RTree &b, int op, bool literal = false);
RTree rn_transform(const RTree &t, const GpMatrix &m);
/* rasterises t through m inside the window win (x0, y0, x1, y1) */
void rasterise(const RTree &t, const GpMatrix &m, const INT win[4], Bands &out);
/* polygons to bands with the region rule (top-left pixel corners, coordinates snapped to 1/16) */
void polys_to_bands(const std::vector<Poly> &polys, bool winding, const INT win[4], Bands &out);
/* the clip for drawing into the target rect r (NULL: no clip) */
const Bands *clip_bands(GpGraphics *g, const INT r[4]);
void band_op(const Bands &a, const Bands &b, int op, Bands &out);

/* metafile EMF+ recording & direct vector playback (gdiplus_metafile.cpp) */
bool meta_is_recording(const GpGraphics *g);
bool meta_is_emfplus(const GpGraphics *g);
HDC meta_get_dc(GpGraphics *g);
bool meta_is_rec_dc(const GpGraphics *g, HDC dc);
void meta_rec_clear(GpGraphics *g, ARGB c);
void meta_rec_fill_rects(GpGraphics *g, const GpBrush *b, const GpRectF *r, INT n);
void meta_rec_draw_rects(GpGraphics *g, const GpPen *p, const GpRectF *r, INT n);
void meta_rec_fill_ellipse(GpGraphics *g, const GpBrush *b, REAL x, REAL y, REAL w, REAL h);
void meta_rec_draw_ellipse(GpGraphics *g, const GpPen *p, REAL x, REAL y, REAL w, REAL h);
void meta_rec_draw_lines(GpGraphics *g, const GpPen *p, const GpPointF *pts, INT n);
void meta_rec_draw_path(GpGraphics *g, const GpPen *p, const GpPath *path);
void meta_rec_fill_path(GpGraphics *g, const GpBrush *b, const GpPath *path);
void meta_rec_fill_region(GpGraphics *g, const GpBrush *b, const GpRegion *rgn);
void meta_rec_draw_image_points(GpGraphics *g, GpImage *img, const GpPointF *pts, INT n, REAL sx, REAL sy, REAL sw, REAL sh, INT src_unit, const GpImageAttributes *ia);
void meta_rec_draw_driver_string(GpGraphics *g, const WORD *text, INT n, const GpFont *font, const GpBrush *brush, const GpPointF *pos, INT flags, const GpMatrix *m);
void meta_rec_page_transform(GpGraphics *g, INT unit, REAL scale);
void meta_rec_world_transform(GpGraphics *g, WORD rec_type, INT order, const REAL *data, UINT nfloats);
void meta_rec_state(GpGraphics *g, WORD rec_type, UINT state, INT unit, const GpRectF *dst, const GpRectF *src);
void meta_rec_clip_rect(GpGraphics *g, const GpRectF *r, INT mode);
void meta_rec_clip_path(GpGraphics *g, const GpPath *p, INT mode);
void meta_rec_clip_region(GpGraphics *g, const GpRegion *r, INT mode);
void meta_rec_reset_clip(GpGraphics *g);
void meta_rec_offset_clip(GpGraphics *g, REAL dx, REAL dy);
void meta_rec_prop(GpGraphics *g, WORD rec_type, WORD flags, const void *data, UINT sz);
bool meta_draw_emfplus(GpGraphics *g, GpBitmap *img, const GpPointF *world_pts, REAL sx, REAL sy, REAL sw, REAL sh, const GpImageAttributes *ia, GpStatus *out_st);


/* the visible spans of row y within [xa, xb): f(x0, x1) for each; rows are visited top to bottom */
struct ClipCursor {
    const Bands *b = nullptr;
    size_t bi = 0;
    template<class F> void row(INT y, INT xa, INT xb, F f)
    {
        if (!b) { if (xa < xb) f(xa, xb); return; }
        while (bi < b->b.size() && b->b[bi].y1 <= y) bi++;
        if (bi == b->b.size() || b->b[bi].y0 > y) return;
        const Bands::Band &bd = b->b[bi];
        const INT *xs = b->xs.data() + bd.first;
        for (UINT i = 0; i < bd.n; i++) {
            INT a = std::max(xs[2 * i], xa), c = std::min(xs[2 * i + 1], xb);
            if (a < c) f(a, c);
        }
    }
};
}
