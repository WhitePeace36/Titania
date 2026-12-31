/* gdi32 internals shared by gdi.cpp (objects, DCs, bitmaps, regions, blits), gdi_draw.cpp
 * (lines, shapes, paths) and gdi_text.cpp (fonts and text).
 *
 * Painting model:
 *   - every bitmap keeps the application's layout (DIB sections are read and written by the
 *     application directly); drawing works on a 32 bpp view of it: the bits themselves for
 *     32 bpp bitmaps, a converted shadow for the others, written back after the operation
 *   - one span painter (paint_mask/paint_box) combines a colour or brush pattern with the
 *     destination through the ROP2 code and the DC's clip region; shapes reach it as coverage
 *     masks (cairo, antialiasing off) or boxes, blits go through rop3()
 *   - COLORREFs become 0x00RRGGBB pixels: GDI leaves alpha 0 where it draws, as on Windows
 */
#pragma once
#include "user.h"
#include <climits>
#include <pixman.h>
#include <vector>

typedef uint32_t COLORREF;
typedef void *HGDIOBJ;

enum {   /* GetObjectType values */
    G_PEN = 1, G_BRUSH = 2, G_DC = 3, G_METADC = 4, G_PAL = 5, G_FONT = 6, G_BITMAP = 7, G_REGION = 8,
    G_METAFILE = 9, G_MEMDC = 10, G_EXTPEN = 11, G_ENHMETADC = 12, G_ENHMETAFILE = 13, G_COLORSPACE = 14,
};

struct gdi_obj {
    int type = 0;
    bool stock = false;
    int selected = 0;          /* DCs that have it selected: DeleteObject waits */
    bool doomed = false;       /* DeleteObject while selected */
    uint32_t fast_mu = 0;      /* per-object spinlock used only under gdi_shared (never nested with gdi_lock) */
    HGDIOBJ handle = nullptr;
    virtual ~gdi_obj() {}
};

static inline long gdi_rnd(double v)
{
    double t = v + 0.5;
    if (__builtin_expect(!(t >= (double)INT_MIN && t < 2147483648.0), 0))
        return t != t ? 0 : (t < 0 ? (long)INT_MIN : (long)INT_MAX);
    int i = (int)t;
    return (long)(i - (t < (double)i));
}

static inline __attribute__((always_inline)) bool std_bgra_masks(const uint32_t m[4])
{
    return m[0] == 0x00FF0000u && m[1] == 0x0000FF00u && m[2] == 0x000000FFu && (!m[3] || m[3] == 0xFF000000u);
}
struct gdi_bitmap : gdi_obj {
    int w = 0, h = 0, bpp = 32;
    int stride = 0;            /* bytes per row, positive */
    uint8_t *top = nullptr;    /* the top row */
    int pitch = 0;             /* signed byte step from one row to the next one down */
    uint8_t *mem = nullptr;    /* what to free */
    bool owned = false, dib = false;
    bool kmt = false;          /* the program's own memory (D3DKMTCreateDCFromMemory, never freed, its pitch may exceed the stride; the bits of a DIB
                                * passed to a call): it can go away at any time, so only bitmap_to32/bitmap_from32 and guarded copies touch it */
    void *map = nullptr;   /* a DIB section's own VirtualAlloc memory */
    void *view = nullptr;   /* a DIB section in a file mapping: GDI's MapViewOfFile view (UnmapViewOfFile on delete) */
    uint32_t pal[256] = {}; int ncolors = 0;   /* 0x00RRGGBB, for bpp <= 8 */
    uint32_t masks[4] = {}; bool bitfields = false;
    /* the pixels are what a gdi_view has (0xAARRGGBB, whole uint32_t rows); other masks or a D3DKMT pitch that is not a
     * multiple of 4 are converted like the other depths, and so is the program's own memory */
    bool bgra32() const { return bpp == 32 && (!bitfields || std_bgra_masks(masks)); }
    bool argb() const { return bgra32() && !(pitch & 3) && !kmt; }
    SIZE dim = {};             /* SetBitmapDimensionEx */
    struct gdi_dc *in_dc = nullptr;   /* a bitmap is selected into one memory DC at a time */
    bool window_surface = false;
    struct gdi_surface_entry *surface_entry = nullptr;   /* O(1) back-pointer into gdi_region.cpp surfaces map */
    uint32_t draw_inflight = 0;   /* active off-lock draws on this window surface; bit 31 = waiter present */
    std::vector<uint32_t> inv_key; std::vector<uint8_t> inv_idx;   /* gdi_pal_index's cache */
    uint32_t pal_id = 0;                    /* changes with the colour table; 0 for temporary views */
    uint32_t map_src = 0, map_dst = 0; uint8_t idx_map[256] = {};   /* paletted blits: the last index map into this bitmap */
};

struct gdi_pen : gdi_obj {
    int style = 0;             /* PS_* incl. PS_GEOMETRIC/endcap/join bits for extended pens */
    int width = 0;
    COLORREF color = 0;
    bool ext = false;
    int brush_style = 0; ULONG_PTR hatch = 0;
    std::vector<DWORD> user_style;
};

template <class T> struct gdi_buf {
    T *p = nullptr;
    size_t n = 0;
    gdi_buf() = default;
    gdi_buf(gdi_buf &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    gdi_buf &operator=(gdi_buf &&o) noexcept { if (this != &o) { free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; } return *this; }
    ~gdi_buf() { free(p); }
    gdi_buf(const gdi_buf &) = delete;
    gdi_buf &operator=(const gdi_buf &) = delete;
    bool alloc(size_t count, bool zero = false) {
        free(p); p = nullptr; n = 0;
        if (!count) return true;
        size_t bytes = 0;
        if (!tt::checked_mul(count, sizeof(T), &bytes)) return false;
        p = static_cast<T *>(zero ? calloc(1, bytes) : malloc(bytes));
        if (!p) return false;
        n = count;
        return true;
    }
    T *data() { return p; }
    const T *data() const { return p; }
    T *begin() { return p; }
    const T *begin() const { return p; }
    T *end() { return p + n; }
    const T *end() const { return p + n; }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    T &operator[](size_t i) { return p[i]; }
    const T &operator[](size_t i) const { return p[i]; }
};

struct gdi_brush : gdi_obj {
    int style = 0;             /* BS_SOLID 0, BS_NULL 1, BS_HATCHED 2, BS_PATTERN 3, BS_DIBPATTERN 5 */
    COLORREF color = 0;
    int hatch = 0;
    gdi_buf<uint32_t> pattern; int pw = 0, ph = 0; bool mono = false;   /* pattern pixels, top-down */
    gdi_buf<uint8_t> dib_bmi, dib_bits; UINT dib_usage = 0;             /* packed DIB for EMF/WMF pattern serialization */
};

struct gdi_palette : gdi_obj { std::vector<uint32_t> entries; };   /* PALETTEENTRY as 0x00BBGGRR | flags << 24 */

struct gdi_region : gdi_obj {
    pixman_region32_t r;
    gdi_region() { pixman_region32_init(&r); }
    ~gdi_region() override { pixman_region32_fini(&r); }
};

typedef struct { LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight; BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily; WCHAR lfFaceName[32]; } LOGFONTW_;
struct gdi_font : gdi_obj {
    LOGFONTW_ lf = {};                 /* lfFaceName always terminated, for matching */
    WCHAR face_last = 0;               /* lfFaceName[31] as given: GetObjectW and EMF records return it (Win11) */
    WCHAR elf_names[128] = {};         /* elfFullName[64], elfStyle[32], elfScript[32] from CreateFontIndirectEx: GetObject returns them */
    struct gdi_face *face = nullptr;   /* gdi_text.cpp: resolved lazily */
    void *sized_data = nullptr;        /* gdi_text.cpp: sized[this].data(), mutated only under exclusive gdi_lock */
    uint8_t sized_n = 0;
};

struct gdi_xform { double m11 = 1, m12 = 0, m21 = 0, m22 = 1, dx = 0, dy = 0; };

/* path: device-space points with PT_* types (PT_CLOSEFIGURE 1, PT_LINETO 2, PT_BEZIERTO 4, PT_MOVETO 6) */
struct gdi_path {
    std::vector<double> x, y; std::vector<BYTE> type;
    bool open = false, closed = false, widened = false;
    bool new_fig = true, use_fig_start = false;
    double fx = 0, fy = 0;
};

struct gdi_dcstate {
    HGDIOBJ pen, brush, font, bitmap, palette;
    COLORREF text = 0, bk = 0xFFFFFF, dc_brush = 0xFFFFFF, dc_pen = 0;
    int bkmode = 2 /* OPAQUE */, rop2 = 13 /* R2_COPYPEN */, polyfill = 1 /* ALTERNATE */, stretch = 1 /* BLACKONWHITE */;
    int graphics = 1 /* GM_COMPATIBLE */, mapmode = 1 /* MM_TEXT */, arcdir = 1 /* AD_COUNTERCLOCKWISE */, relabs = 1;
    UINT textalign = 0; int charextra = 0, break_extra = 0, break_count = 0; DWORD layout = 0;
    POINT wnd_org = {}, vp_org = {}; SIZE wnd_ext = { 1, 1 }, vp_ext = { 1, 1 };
    gdi_xform world;
    float miter = 10.0f;
    POINT brush_org = {};
    double cur_x = 0, cur_y = 0;   /* current position, logical */
    gdi_region *clip = nullptr;    /* application clip region, device coordinates (owned copy) */
    gdi_region *meta = nullptr;    /* meta region (SetMetaRgn/GetMetaRgn), device coordinates (owned copy) */
};

/* Plain POD growable stack for DC saved states (avoids libstdc++ vector assertion/realloc calls on hot SaveDC/RestoreDC). */
struct gdi_saved_stack {
    gdi_dcstate *buf = nullptr;
    uint32_t n = 0, cap = 0;
    gdi_saved_stack() = default;
    ~gdi_saved_stack() { free(buf); }
    gdi_saved_stack(const gdi_saved_stack &) = delete;
    gdi_saved_stack &operator=(const gdi_saved_stack &) = delete;
    bool empty() const { return n == 0; }
    size_t size() const { return n; }
    size_t capacity() const { return cap; }
    gdi_dcstate &back() { return buf[n - 1]; }
    const gdi_dcstate &back() const { return buf[n - 1]; }
    gdi_dcstate *begin() { return buf; }
    gdi_dcstate *end() { return buf + n; }
    const gdi_dcstate *begin() const { return buf; }
    const gdi_dcstate *end() const { return buf + n; }
    void push_back_unchecked(const gdi_dcstate &s) { buf[n++] = s; }
    void pop_back() { if (n) n--; }
    bool reserve(size_t want)
    {
        if (want <= cap) return true;
        if (want > (size_t)UINT32_MAX || want > SIZE_MAX / sizeof(gdi_dcstate)) return false;
        gdi_dcstate *p = (gdi_dcstate *)realloc(buf, want * sizeof(gdi_dcstate));
        if (!p) return false;
        buf = p; cap = (uint32_t)want;
        return true;
    }
};

struct gdi_dc : gdi_obj {
    int kind = 0;              /* 0 memory, 1 window, 2 screen, 3 information, 4 enhanced metafile, 5 metafile, 6 printer */
    HWND hwnd = nullptr; bool whole_window = false;
    bool desktop = false;      /* a screen DC from GetDC(NULL): WindowFromDC gives the desktop window */
    int monitor = 0;           /* display DCs: the monitor whose caps they report (CreateDC("\\\\.\\DISPLAY2")) */
    gdi_bitmap *surface = nullptr;   /* where drawing lands */
    POINT origin = {};         /* device (0,0) inside the surface */
    RECT vis = {};             /* visible device area, relative to origin */
    gdi_dcstate s;
    gdi_saved_stack saved;
    gdi_path path;
    RECT bounds = {}; bool track_bounds = false;
    RECT dirty = {}; bool has_dirty = false;   /* window DCs: what changed, for presentation */
    pixman_region32_t *visrgn = nullptr;       /* window DCs: where they may draw (surface pixels), NULL: all of vis */
    HGDIOBJ dcex_rgn = nullptr;                /* GetDCEx owned clip region (screen coords); deleted on release/replace/destroy */
    DWORD dcex_flags = 0;                      /* DCX_INTERSECTRGN / DCX_EXCLUDERGN */
    pthread_t owner_thread = 0;                /* thread that acquired this window DC */
    bool in_paint = false;                     /* BeginPaint active: preserve paint clip on own/class DC until EndPaint */
    pixman_region32_t paint_rgn_buf = {};      /* BeginPaint explicit update region (client coords); valid when has_paint_rgn */
    bool has_paint_rgn = false;
    struct gdi_mf *mf = nullptr;               /* metafile DCs: the recording (metafile.cpp) */
    struct gdi_print *print = nullptr;         /* printer DCs and ICs: the printer, its page and job (gdi.cpp) */
    int playing = 0;                           /* metafiles being played into it (GdiIsPlayMetafileDC) */
    int16_t color_adj[12] = { 24, 0, 0, 10000, 10000, 10000, 0, 10000, 0, 0, 0, 0 };   /* COLORADJUSTMENT, Windows' default */
    gdi_dc *win_dc_prev = nullptr, *win_dc_next = nullptr;   /* intrusive list of live kind==1 window DCs under gdi_lock */
    bool in_win_dcs = false;
    uint8_t owner_kind = 0;    /* 0 = cache DC, 1 = CS_OWNDC, 2 = CS_CLASSDC */
    ~gdi_dc() override { clear_paint_rgn(); }
    void clear_paint_rgn() {
        if (has_paint_rgn) { pixman_region32_fini(&paint_rgn_buf); has_paint_rgn = false; }
    }
    void set_paint_rgn(pixman_region32_t *src) {
        if (!has_paint_rgn) { pixman_region32_init(&paint_rgn_buf); has_paint_rgn = true; }
        pixman_region32_copy(&paint_rgn_buf, src);
    }
};

/* ---- handles */
WINAPI gdi_obj *gdi_get(HGDIOBJ h, int type = 0);   /* type 0 = any; G_DC also matches memory DCs */
HGDIOBJ gdi_add(gdi_obj *o);
WINAPI gdi_dc *gdi_get_dc(HDC h);
gdi_dc *gdi_new_metadc(bool emf);              /* a DC for CreateMetaFile/CreateEnhMetaFile (not in the table yet) */
void gdi_free_dc(gdi_dc *dc);
void gdi_destroy_obj(gdi_obj *o);

/* ---- metafile recording (metafile.cpp): the drawing functions hand metafile DCs (dc->mf) their calls */
enum { MF_BKMODE, MF_ROP2, MF_POLYFILL, MF_STRETCH, MF_MAPMODE, MF_TEXTALIGN, MF_RESTOREDC, MF_SAVEDC, MF_TEXTCOLOR, MF_BKCOLOR,
       MF_WINORG, MF_WINEXT, MF_VPORG, MF_VPEXT, MF_MOVETO, MF_LINETO, MF_RECTANGLE, MF_ELLIPSE, MF_INTERSECT, MF_EXCLUDE,
       MF_ARC, MF_CHORD, MF_PIE, MF_POLYGON, MF_POLYLINE, MF_POLYBEZIER, MF_POLYLINETO, MF_POLYBEZIERTO };
void tt_mf_int(gdi_dc *dc, int op, int v);
void tt_mf_color(gdi_dc *dc, int op, COLORREF c);
WINAPI void tt_mf_xy(gdi_dc *dc, int op, int x, int y);
void tt_mf_rect(gdi_dc *dc, int op, int l, int t, int r, int b);
void tt_mf_roundrect(gdi_dc *dc, int l, int t, int r, int b, int w, int h);
void tt_mf_arc(gdi_dc *dc, int op, int l, int t, int r, int b, int xs, int ys, int xe, int ye);
void tt_mf_poly(gdi_dc *dc, int op, const POINT *p, int n);
void tt_mf_polypolygon(gdi_dc *dc, const POINT *p, const int *counts, int npoly);
void tt_mf_polypolyline(gdi_dc *dc, const POINT *p, const DWORD *counts, DWORD npoly);
void tt_mf_polydraw(gdi_dc *dc, const POINT *p, const BYTE *types, int n);
void tt_mf_anglearc(gdi_dc *dc, int x, int y, DWORD radius, float start, float sweep);
void tt_mf_arcto(gdi_dc *dc, int l, int t, int r, int b, int xs, int ys, int xe, int ye);
void tt_mf_pixel(gdi_dc *dc, int x, int y, COLORREF c);
void tt_mf_floodfill(gdi_dc *dc, int x, int y, COLORREF c, UINT type);
void tt_mf_patblt(gdi_dc *dc, int x, int y, int w, int h, DWORD rop);
void tt_mf_dib(gdi_dc *dc, int x, int y, int w, int h, int sx, int sy, int sw, int sh, const void *bits, const void *bih, UINT usage, DWORD rop);
void tt_mf_blt(gdi_dc *dc, int x, int y, int w, int h, HDC src, int sx, int sy, int sw, int sh, DWORD rop, bool stretch = true);
void tt_mf_path(gdi_dc *dc, uint32_t rec_type, int arg = 0, bool has_arg = false);
void tt_mf_path_bounds(gdi_dc *dc, uint32_t rec_type, const RECT *bounds = nullptr);
void tt_mf_layout(gdi_dc *dc, DWORD layout);
bool tt_mf_comment(gdi_dc *dc, UINT n, const BYTE *data);   /* EMF only (n readable bytes); false: too big */
void tt_mf_text(gdi_dc *dc, int x, int y, UINT opts, const RECT *rc, const WCHAR *str, int n, const int *dx, const int *syn_dx = nullptr, const RECT *bounds = nullptr);
bool tt_mf_alphablend(gdi_dc *dc, int x, int y, int w, int h, HDC src, int sx, int sy, int sw, int sh, DWORD bf, int dsw, int dsh);
void tt_mf_select(gdi_dc *dc, HGDIOBJ h, gdi_obj *o);
void tt_mf_dc_color(gdi_dc *dc, bool pen, COLORREF c);
void tt_mf_transparentblt(gdi_dc *dc, int x, int y, int w, int h, HDC src, int sx, int sy, int sw, int sh, UINT key);
bool tt_mf_maskblt(gdi_dc *dc, int x, int y, int w, int h, HDC src, int sx, int sy, HGDIOBJ mask, int mx, int my, DWORD rop);
bool tt_mf_plgblt(gdi_dc *dc, const POINT *pts, HDC src, int sx, int sy, int w, int h, HGDIOBJ mask, int mx, int my);
void tt_mf_realize_palette(gdi_dc *dc);
void tt_mf_xform(gdi_dc *dc, const float xf[6], DWORD mode, bool modify);
void tt_mf_icm(gdi_dc *dc, int mode);
void tt_mf_miter(gdi_dc *dc, float limit);
void tt_mf_clip_rgn(gdi_dc *dc, const pixman_region32_t *rgn, int mode);
void tt_mf_object_deleted(HGDIOBJ h);
void tt_mf_dc_erase(HDC h);   /* per-DC SetMapperFlags state */
HANDLE tt_mf_detach_fh(gdi_obj *o);   /* detach file handle under gdi_lock so caller closes outside lock */
void tt_mf_close_fh(HANDLE fh);
/* EMR_GRADIENTFILL (vert: TRIVERTEX[nvert], idx: 2 or 3 indexes per mesh); false for an old-style metafile */
bool tt_mf_gradient(gdi_dc *dc, const void *vert, ULONG nvert, const ULONG *idx, ULONG ngrad, ULONG mode);
void tt_mf_grow(gdi_dc *dc, int x, int y);
WINAPI void gdi_lock(void);
WINAPI void gdi_unlock(void);
void gdi_unlock_unwind(void *);   /* the entry of gdi_guard: the fault handler knows it by its address (seh_diag.h) */
int  gdi_unlock_all(void);
void gdi_relock_all(int depth);
struct gdi_unlock_scope {
    int depth = 0;
    explicit gdi_unlock_scope(bool active = true) { if (active) depth = gdi_unlock_all(); }
    ~gdi_unlock_scope() { if (depth > 0) gdi_relock_all(depth); }
    gdi_unlock_scope(const gdi_unlock_scope &) = delete;
    gdi_unlock_scope &operator=(const gdi_unlock_scope &) = delete;
};
struct gdi_lock_hold {
    __attribute__((always_inline)) gdi_lock_hold() { gdi_lock(); }
    __attribute__((always_inline)) ~gdi_lock_hold() { gdi_unlock(); }
};
/* Many GDI functions read and write program memory under the lock (points, text, bitmap bits), and a fault there
 * reaches the program's __try: the unwind that leaves the function gives the lock back */
struct gdi_guard {
    gdi_lock_hold lock;
    tt_unwind_entry on_unwind;
    __attribute__((always_inline)) gdi_guard() : on_unwind(nullptr, gdi_unlock_unwind) {}   /* (it takes the caller's frame) */
    __attribute__((always_inline)) ~gdi_guard() = default;
};

/* ---- 32 bpp drawing views */
struct gdi_view { uint32_t *px; long pitch; int w, h; };   /* pitch in pixels, signed */
/* false: nothing to draw on. For bitmaps of other depths only 'need' (surface pixels, NULL: all) is
 * converted: draw and report changes only inside it */
bool gdi_begin(gdi_dc *dc, gdi_view *v, const RECT *need = nullptr, bool overwrite = false);   /* overwrite: every pixel of 'need' gets drawn, skip reading it */
void gdi_end(gdi_dc *dc, const RECT *changed_dev);   /* changed area in surface pixels (NULL: all) */
void gdi_end_pinned(gdi_bitmap *b, HDC dst_h, const RECT *changed_dev);   /* writeback + dirty after off-lock mem-DC draw */
void gdi_unpin_obj(gdi_obj *o);                      /* release a temporary selected++ pin under gdi_lock */
void gdi_touched(gdi_dc *dc, const RECT *changed);   /* surface pixels changed directly, without a view */
int gdi_pal_index(gdi_bitmap *b, uint32_t px);       /* the nearest colour table index of a 0x00RRGGBB pixel */
uint32_t gdi_pixel(COLORREF c);              /* COLORREF -> 0x00RRGGBB */
COLORREF gdi_colorref(uint32_t px);
uint32_t gdi_dc_pixel(gdi_dc *dc, COLORREF c, bool fg);   /* a COLORREF as the DC's surface gets it (fg: pens, brushes, text) */

/* ---- coordinates */
void gdi_lp_to_dp(const gdi_dc *dc, double x, double y, double *ox, double *oy);
void gdi_dp_to_lp(const gdi_dc *dc, double x, double y, double *ox, double *oy);
POINT gdi_dp_to_lp_api(const gdi_dc *dc, double x, double y);   /* DPtoLP / GetClipBox rounding */
bool gdi_axis_aligned(const gdi_dc *dc);     /* no rotation or shear */
double gdi_scale_x(const gdi_dc *dc);
double gdi_scale_y(const gdi_dc *dc);
RECT gdi_rect_to_dev(const gdi_dc *dc, const RECT *lr);   /* normalised device rect (axis-aligned transforms) */

/* ---- clipping: the effective clip region in surface pixels */
void gdi_clip_region(gdi_dc *dc, pixman_region32_t *out, bool clip_to_surface = true);

/* ---- the span painter (surface pixel coordinates, inside the clip) */
struct gdi_paint {
    bool solid = true; uint32_t color = 0;
    const gdi_brush *brush = nullptr; uint32_t fg = 0, bg = 0; bool bg_transparent = false;   /* hatch/mono patterns */
    int org_x = 0, org_y = 0;   /* brush origin in surface pixels */
    int rop2 = 13;
};
bool gdi_brush_paint(gdi_dc *dc, gdi_paint *p);   /* false: NULL brush */
bool gdi_pen_paint(gdi_dc *dc, gdi_paint *p);     /* false: NULL pen */
void gdi_paint_box(gdi_view *v, pixman_region32_t *clip, const gdi_paint *p, int x0, int y0, int x1, int y1);
void gdi_paint_mask(gdi_view *v, pixman_region32_t *clip, const gdi_paint *p, const uint8_t *mask, long mstride, int mx, int my, int mw, int mh);
void gdi_paint_pixel(gdi_view *v, pixman_region32_t *clip, const gdi_paint *p, int x, int y);
void gdi_mark_dirty(gdi_dc *dc, int x0, int y0, int x1, int y1);   /* surface pixels */

/* ---- scanline rasteriser: polygons (device or surface coordinates, doubles) to pixel spans.
 * A pixel is inside when its centre is (int_scan: its top-left corner, as Windows' polygon regions and Polygon fills);
 * spans are [x0, x1). ALTERNATE (winding = false) or WINDING. */
typedef void (*gdi_span_fn)(void *ctx, int y, int x0, int x1);
/* rows outside [clip_y0, clip_y1) are skipped (a huge polygon only costs its visible rows) */
void gdi_rasterize(const double *x, const double *y, const int *counts, int npolys, bool winding, gdi_span_fn fn, void *ctx,
                   double clip_y0 = -(double)(1 << 27), double clip_y1 = (double)(1 << 27), bool int_scan = false);
/* the spans of an ellipse inscribed in [x0,x1) x [y0,y1) */
void gdi_ellipse_spans(double x0, double y0, double x1, double y1, gdi_span_fn fn, void *ctx);
bool gdi_region_from_spans(pixman_region32_t *r, const std::vector<pixman_box32_t> &spans);   /* false: out of memory (r empty) */
/* false (ERROR_NOT_ENOUGH_MEMORY set) when a polygon region with these y coordinates has more rows than memory allows */
bool gdi_region_rows_ok(const double *y, size_t n);

/* ---- window surfaces (gdi.cpp) and their presentation (wayland.cpp) */
gdi_bitmap *gdi_window_surface(tt_window *top, bool create);
void gdi_window_destroyed(tt_window *w);
uint64_t tt_wl_next_present_seq(void);
void tt_wl_set_gdi_min_seq(struct tt_wl_window *ww, uint64_t seq);
void tt_wl_present_surface(struct tt_wl_window *ww, const uint32_t *px, int w, int h, long pitch, const RECT *damage, uint64_t seq = 0);

/* ---- text (gdi_text.cpp) */
void gdi_text_init(void);
bool gdi_char_width_info(HDC hdc, int out[3]);
void gdi_font_destroy(gdi_font *f);
