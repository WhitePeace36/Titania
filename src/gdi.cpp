/*
 * gdi32: objects, device contexts, bitmaps and DIBs, regions, clipping and blits.
 * Lines, shapes and paths are in gdi_draw.cpp, fonts and text in gdi_text.cpp; gdi.h has the
 * painting model.
 *
 * GDI handles are their own name space: index (20 bits) | object type << 20 | generation << 24,
 * so a stale handle never aliases a reused slot. One recursive lock serialises GDI.
 */
#include "gdi.h"
#include "xwindow.h"
#include <math.h>
#include <limits.h>
#include <sys/mman.h>
#include <algorithm>
#include <limits.h>

/* ------------------------------------------------------------------ handles */

static pthread_mutex_t lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
void gdi_lock(void) { pthread_mutex_lock(&lock); }
void gdi_unlock(void) { pthread_mutex_unlock(&lock); }

static std::vector<gdi_obj *> table(1);   /* slot 0 unused */
static std::vector<uint8_t> gens(1);
static std::vector<uint32_t> free_slots;

HGDIOBJ gdi_add(gdi_obj *o)
{
    gdi_guard g;
    uint32_t i;
    if (!free_slots.empty()) { i = free_slots.back(); free_slots.pop_back(); }
    else { i = (uint32_t)table.size(); if (i >= (1u << 20)) return nullptr; table.push_back(nullptr); gens.push_back(0); }
    table[i] = o;
    gens[i] = (uint8_t)((gens[i] + 1) & 0x7F);
    o->handle = (HGDIOBJ)(uintptr_t)(((uint32_t)gens[i] << 24) | ((uint32_t)(o->type & 0xF) << 20) | i);
    return o->handle;
}
static bool type_matches(int want, int have)
{
    if (!want || want == have) return true;
    if (want == G_DC) return have == G_MEMDC || have == G_ENHMETADC || have == G_METADC;
    if (want == G_PEN) return have == G_EXTPEN;
    return false;
}
gdi_obj *gdi_get(HGDIOBJ h, int type)
{
    uint32_t v = (uint32_t)(uintptr_t)h, i = v & 0xFFFFF;
    if ((uint64_t)(uintptr_t)h >> 32 && (uint64_t)(uintptr_t)h >> 32 != 0xFFFFFFFF) return nullptr;
    gdi_guard g;
    if (!i || i >= table.size() || !table[i] || table[i]->handle != (HGDIOBJ)(uintptr_t)v) return nullptr;
    return type_matches(type, table[i]->type) ? table[i] : nullptr;
}
gdi_dc *gdi_get_dc(HDC h) { return static_cast<gdi_dc *>(gdi_get(h, G_DC)); }
static void destroy(gdi_obj *o)
{
    uint32_t i = (uint32_t)(uintptr_t)o->handle & 0xFFFFF;
    if (i < table.size() && table[i] == o) { table[i] = nullptr; free_slots.push_back(i); }
    if (o->type == G_FONT) gdi_font_destroy(static_cast<gdi_font *>(o));
    if (o->type == G_BITMAP) {
        gdi_bitmap *b = static_cast<gdi_bitmap *>(o);
        if (b->map) munmap(b->map, b->map_len);
        else if (b->owned) free(b->mem);
    }
    delete o;
}

/* a new identity for a bitmap's colour table (0: a temporary view, never cached) */
static uint32_t gdi_new_pal_id() { static uint32_t next; gdi_guard g; if (!++next) ++next; return next; }
uint32_t gdi_pixel(COLORREF c)
{
    if ((c >> 24) == 0x01) c = 0;   /* PALETTEINDEX: no palette devices */
    return ((c & 0xFF) << 16) | (c & 0xFF00) | ((c >> 16) & 0xFF);
}
COLORREF gdi_colorref(uint32_t px) { return ((px >> 16) & 0xFF) | (px & 0xFF00) | ((px & 0xFF) << 16); }
static int nearest_index(const gdi_bitmap *b, uint32_t p);
/* a COLORREF as a DC's surface gets it: PALETTEINDEX through the DC's palette (entry 0 when out of
 * range), DIBINDEX through the surface's colour table (0 on surfaces without one). On 1 bpp surfaces
 * a foreground colour (pens, brushes, text) that is not exactly one of the two entries takes the
 * entry the background colour does not map to, as Windows does. */
uint32_t gdi_dc_pixel(gdi_dc *dc, COLORREF c, bool fg)
{
    gdi_bitmap *b = dc->surface;
    uint32_t rgb;
    if ((c >> 24) == 0x01) {
        gdi_palette *p = static_cast<gdi_palette *>(gdi_get(dc->s.palette, G_PAL));
        uint32_t e = 0, i = c & 0xFFFF;
        if (p && !p->entries.empty()) e = p->entries[i < p->entries.size() ? i : 0];
        rgb = (e & 0xFF) << 16 | (e & 0xFF00) | ((e >> 16) & 0xFF);
    } else if ((c >> 16) == 0x10FF) {
        uint32_t i = c & 0xFFFF;
        if (!b || b->bpp > 8) return 0;
        return b->pal[i < (1u << b->bpp) ? i : 0] & 0xFFFFFF;
    } else rgb = gdi_pixel(c & 0xFFFFFF);
    if (!fg || !b || b->bpp != 1) return rgb;
    if (rgb == (b->pal[0] & 0xFFFFFF)) return rgb;
    if (rgb == (b->pal[1] & 0xFFFFFF)) return rgb;
    int bi = nearest_index(b, gdi_dc_pixel(dc, dc->s.bk, false));
    return b->pal[c == dc->s.bk ? bi : !bi] & 0xFFFFFF;
}

/* ------------------------------------------------------------------ stock objects */

static HGDIOBJ stock[22];
static gdi_bitmap *default_bitmap;
static pthread_once_t stock_once = PTHREAD_ONCE_INIT;
static gdi_brush *new_brush(int style, COLORREF c, int hatch) { gdi_brush *b = new gdi_brush(); b->type = G_BRUSH; b->style = style; b->color = c; b->hatch = hatch; return b; }
static gdi_pen *new_pen(int style, int width, COLORREF c) { gdi_pen *p = new gdi_pen(); p->type = G_PEN; p->style = style; p->width = width; p->color = c; return p; }
static gdi_bitmap *new_bitmap(int w, int h, int bpp);
static void init_stock()
{
    static const COLORREF brushes[5] = { 0xFFFFFF, 0xC0C0C0, 0x808080, 0x404040, 0 };
    for (int i = 0; i < 5; i++) stock[i] = gdi_add(new_brush(0, brushes[i], 0));
    stock[5] = gdi_add(new_brush(1 /* BS_NULL */, 0, 0));
    stock[6] = gdi_add(new_pen(0, 0, 0xFFFFFF));
    stock[7] = gdi_add(new_pen(0, 0, 0));
    stock[8] = gdi_add(new_pen(5 /* PS_NULL */, 1, 0));
    for (int i = 10; i <= 17; i++) {
        if (i == 15) continue;
        gdi_font *f = new gdi_font(); f->type = G_FONT;
        bool fixed = i == 10 || i == 11 || i == 16;
        f->lf.lfHeight = i == 17 ? -11 : 16; f->lf.lfWeight = i == 13 || i == 14 || i == 16 ? 700 : 400;
        f->lf.lfCharSet = i == 10 ? 255 /* OEM */ : 0; f->lf.lfPitchAndFamily = fixed ? 0x31 : 0x22;
        const char16_t *face = i == 17 ? u"MS Shell Dlg" : fixed ? u"Courier" : i == 12 ? u"MS Sans Serif" : u"System";
        for (int k = 0; face[k] && k < 31; k++) f->lf.lfFaceName[k] = face[k];
        stock[i] = gdi_add(f);
    }
    gdi_palette *p = new gdi_palette(); p->type = G_PAL;
    static const uint32_t sys20[20] = { 0x000000, 0x000080, 0x008000, 0x008080, 0x800000, 0x800080, 0x808000, 0xC0C0C0, 0xC0DCC0, 0xF0CAA6,
                                         0xF0FBFF, 0xA4A0A0, 0x808080, 0x0000FF, 0x00FF00, 0x00FFFF, 0xFF0000, 0xFF00FF, 0xFFFF00, 0xFFFFFF };
    p->entries.assign(sys20, sys20 + 20);
    stock[15] = gdi_add(p);
    stock[18] = gdi_add(new_brush(0, 0xFFFFFF, 0));   /* DC_BRUSH: the DC's colour */
    stock[19] = gdi_add(new_pen(0, 0, 0));             /* DC_PEN */
    default_bitmap = new_bitmap(1, 1, 1);
    stock[21] = gdi_add(default_bitmap);               /* the 1x1 monochrome bitmap of a new memory DC */
    for (HGDIOBJ h : stock) if (h) table[(uint32_t)(uintptr_t)h & 0xFFFFF]->stock = true;
}
static void ensure_stock() { pthread_once(&stock_once, init_stock); }
static WINAPI HGDIOBJ tt_GetStockObject(int i) { ensure_stock(); return i >= 0 && i < 22 ? stock[i] : nullptr; }

/* ------------------------------------------------------------------ pens, brushes, palettes */

typedef struct { UINT lopnStyle; POINT lopnWidth; COLORREF lopnColor; } LOGPEN_;
typedef struct { UINT lbStyle; COLORREF lbColor; ULONG_PTR lbHatch; } LOGBRUSH_;
static WINAPI HGDIOBJ tt_CreatePen(int style, int width, COLORREF c)
{
    ensure_stock();
    if (style < 0 || style > 6 /* PS_INSIDEFRAME */) style = 0;   /* gdi32 turns unknown styles into PS_SOLID */
    if (style == 5 /* PS_NULL */) return stock[8];
    return gdi_add(new_pen(style, width < 0 ? (int)(0u - (unsigned)width) : width, c));   /* the width's magnitude */
}
static WINAPI HGDIOBJ tt_CreatePenIndirect(const LOGPEN_ *lp) { return lp ? tt_CreatePen((int)lp->lopnStyle, lp->lopnWidth.x, lp->lopnColor) : nullptr; }
/* ExtCreatePen validates as win32k does: style entries only for PS_USERSTYLE (1..16 of them, for
 * geometric pens not all zero and none negative), PS_INSIDEFRAME only geometric, PS_ALTERNATE only
 * cosmetic, cosmetic pens 1 wide with a solid brush; a NULL brush makes a geometric pen PS_NULL. */
static WINAPI HGDIOBJ tt_ExtCreatePen(DWORD style, DWORD width, const LOGBRUSH_ *lb, DWORD nstyle, const DWORD *ustyle)
{
    ensure_stock();
    if (!lb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    bool geometric = (style & 0xF0000) == 0x10000 /* PS_GEOMETRIC */;
    auto invalid = [] { tt_set_last_error(ERROR_INVALID_PARAMETER); return (HGDIOBJ)nullptr; };
    if ((nstyle || ustyle) && (style & 0xF) != 7 /* PS_USERSTYLE */) return invalid();
    switch (style & 0xF) {
    case 5: return stock[8];   /* PS_NULL */
    case 0: case 1: case 2: case 3: case 4: break;
    case 7:
        if ((int)nstyle <= 0) return nullptr;   /* no error code, as on Windows */
        if (nstyle > 16 || !ustyle) return invalid();
        if (geometric) {
            bool all_zero = true;
            for (DWORD i = 0; i < nstyle; i++) { if ((int)ustyle[i] < 0) return invalid(); if (ustyle[i]) all_zero = false; }
            if (all_zero) return invalid();
        }
        break;
    case 6: if (!geometric) return invalid(); break;   /* PS_INSIDEFRAME */
    case 8: if (geometric) return invalid(); break;    /* PS_ALTERNATE */
    default: return invalid();
    }
    if (geometric) { if (lb->lbStyle == 1 /* BS_NULL */) return stock[8]; }
    else if (width != 1 || lb->lbStyle != 0 /* BS_SOLID */) return invalid();
    gdi_pen *p = new_pen((int)style, (int)width < 0 ? (int)(0u - width) : (int)width, lb->lbColor);
    p->type = G_EXTPEN; p->ext = true;
    p->brush_style = (int)lb->lbStyle; p->hatch = lb->lbHatch;
    if ((style & 0xF) == 7) p->user_style.assign(ustyle, ustyle + nstyle);
    return gdi_add(p);
}
static WINAPI HGDIOBJ tt_CreateSolidBrush(COLORREF c) { ensure_stock(); return gdi_add(new_brush(0, c, 0)); }
static WINAPI HGDIOBJ tt_CreateHatchBrush(int hatch, COLORREF c) { ensure_stock(); if (hatch < 0 || hatch > 5) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; } return gdi_add(new_brush(2, c, hatch)); }
static void bitmap_to32(const gdi_bitmap *b, int x, int y, int w, int h, uint32_t *out, long opitch);
static WINAPI HGDIOBJ tt_CreatePatternBrush(HGDIOBJ hb)
{
    ensure_stock();
    gdi_guard g;
    gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(hb, G_BITMAP));
    if (!b) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    gdi_brush *br = new_brush(3, 0, 0);
    br->pw = b->w; br->ph = b->h; br->mono = b->bpp == 1 && !b->dib;
    br->pattern.resize((size_t)b->w * b->h);
    if (br->mono) {   /* keep 0/1 so the DC's text and background colours apply */
        for (int yy = 0; yy < b->h; yy++) for (int xx = 0; xx < b->w; xx++) br->pattern[(size_t)yy * b->w + xx] = (b->top[(long)yy * b->pitch + xx / 8] >> (7 - xx % 8)) & 1;
    } else bitmap_to32(b, 0, 0, b->w, b->h, br->pattern.data(), b->w);
    return gdi_add(br);
}
typedef struct { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG biXPelsPerMeter, biYPelsPerMeter; DWORD biClrUsed, biClrImportant; } BIH;
static WINAPI HGDIOBJ tt_CreateDIBPatternBrushPt(const void *packed, UINT usage);
static WINAPI HGDIOBJ tt_CreateBrushIndirect(const LOGBRUSH_ *lb)
{
    if (!lb) return nullptr;
    switch (lb->lbStyle) {
    case 0: return tt_CreateSolidBrush(lb->lbColor);
    case 1: ensure_stock(); return gdi_add(new_brush(1, 0, 0));
    case 2: return tt_CreateHatchBrush((int)lb->lbHatch, lb->lbColor);
    case 3: return tt_CreatePatternBrush((HGDIOBJ)lb->lbHatch);
    case 5: {   /* BS_DIBPATTERN: an HGLOBAL with a packed DIB */
        /* (bug: the handle was used as the pointer, which only a GMEM_FIXED one is) */
        void *g = (void *)lb->lbHatch, *p = tt_global_lock(g);
        if (!p) return nullptr;
        HGDIOBJ br = tt_CreateDIBPatternBrushPt(p, lb->lbColor & 0xFFFF);
        tt_global_unlock(g);
        return br;
    }
    case 6: return tt_CreateDIBPatternBrushPt((const void *)lb->lbHatch, lb->lbColor & 0xFFFF);
    }
    return tt_CreateSolidBrush(lb->lbColor);
}
typedef struct { WORD palVersion, palNumEntries; DWORD entries[1]; } LOGPALETTE_;
static WINAPI HGDIOBJ tt_CreatePalette(const LOGPALETTE_ *lp)
{
    ensure_stock();
    if (!lp) return nullptr;
    gdi_palette *p = new gdi_palette(); p->type = G_PAL;
    p->entries.assign(lp->entries, lp->entries + lp->palNumEntries);
    return gdi_add(p);
}
static WINAPI HGDIOBJ tt_CreateHalftonePalette(HDC dc)
{
    (void)dc; ensure_stock();
    gdi_palette *p = new gdi_palette(); p->type = G_PAL;
    for (int r = 0; r < 6; r++) for (int g = 0; g < 6; g++) for (int b = 0; b < 6; b++) p->entries.push_back((uint32_t)(r * 51) | (uint32_t)(g * 51) << 8 | (uint32_t)(b * 51) << 16);
    return gdi_add(p);
}
static WINAPI UINT tt_GetPaletteEntries(HGDIOBJ h, UINT start, UINT n, DWORD *out)
{
    gdi_guard g;
    gdi_palette *p = static_cast<gdi_palette *>(gdi_get(h, G_PAL));
    if (!p) return 0;
    if (!out) return (UINT)p->entries.size();
    UINT c = 0;
    for (; c < n && start + c < p->entries.size(); c++) out[c] = p->entries[start + c];
    return c;
}
static WINAPI UINT tt_SetPaletteEntries(HGDIOBJ h, UINT start, UINT n, const DWORD *in)
{
    gdi_guard g;
    gdi_palette *p = static_cast<gdi_palette *>(gdi_get(h, G_PAL));
    if (!p || p->stock || !in) return 0;
    UINT c = 0;
    for (; c < n && start + c < p->entries.size(); c++) p->entries[start + c] = in[c];
    return c;
}
/* ResizePalette: new entries are black (PC flags 0); 1..1024 entries, stock palettes refuse */
static WINAPI BOOL tt_ResizePalette(HGDIOBJ h, UINT n)
{
    gdi_guard g;
    gdi_palette *p = static_cast<gdi_palette *>(gdi_get(h, G_PAL));
    if (!p || p->stock || !n || n > 1024) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    p->entries.resize(n, 0);
    return TRUE;
}
/* LineDDA: the points a line from (x1,y1) to (x2,y2) passes through, end point excluded, as
 * Windows' DDA steps them (Bresenham, the major axis one pixel at a time) */
typedef void (WINAPI *LINEDDAPROC_)(int, int, LPARAM);
static WINAPI BOOL tt_LineDDA(int x1, int y1, int x2, int y2, LINEDDAPROC_ cb, LPARAM lp)
{
    if (!cb) return FALSE;
    int dx = abs(x2 - x1), dy = abs(y2 - y1), sx = x1 < x2 ? 1 : -1, sy = y1 < y2 ? 1 : -1;
    if (dx >= dy) {
        int err = 2 * dy - dx;
        for (int i = 0; i < dx; i++) { cb(x1, y1, lp); if (err > 0 || (err == 0 && sx > 0)) { y1 += sy; err -= 2 * dx; } err += 2 * dy; x1 += sx; }
    } else {
        int err = 2 * dx - dy;
        for (int i = 0; i < dy; i++) { cb(x1, y1, lp); if (err > 0 || (err == 0 && sy > 0)) { x1 += sx; err -= 2 * dy; } err += 2 * dx; y1 += sy; }
    }
    return TRUE;
}
static WINAPI UINT tt_GetNearestPaletteIndex(HGDIOBJ h, COLORREF c)
{
    gdi_guard g;
    gdi_palette *p = static_cast<gdi_palette *>(gdi_get(h, G_PAL));
    if (!p || p->entries.empty()) return (UINT)-1;
    UINT best = 0; int bd = 1 << 30;
    for (UINT i = 0; i < p->entries.size(); i++) {
        int dr = (int)(p->entries[i] & 0xFF) - (int)(c & 0xFF), dg = (int)((p->entries[i] >> 8) & 0xFF) - (int)((c >> 8) & 0xFF), db = (int)((p->entries[i] >> 16) & 0xFF) - (int)((c >> 16) & 0xFF);
        int d = dr * dr + dg * dg + db * db;
        if (d < bd) { bd = d; best = i; }
    }
    return best;
}

/* ------------------------------------------------------------------ bitmaps */

/* a bitmap's row size and total size in 64 bits; false when they do not fit what GDI allows:
 * dimensions up to 0x7FFFFFF and a size that fits 31 bits (Windows and Wine compute it in a 32-bit
 * int: CreateBitmap(0x8000000, ...) and wrapped sizes fail with ERROR_INVALID_PARAMETER) */
static bool bitmap_size(long long w, long long h, int bpp, int *stride, size_t *size)
{
    if (w < 0 || h < 0 || w > 0x7FFFFFF || h > 0x7FFFFFF) return false;
    long long st = ((w * bpp + 31) / 32) * 4;
    if (!st) st = 4;
    long long n = st * (h ? h : 1);
    if (n > INT_MAX) return false;
    *stride = (int)st; *size = (size_t)n;
    return true;
}
/* NULL with the last error set (ERROR_INVALID_PARAMETER for sizes GDI does not allow,
 * ERROR_NOT_ENOUGH_MEMORY when the allocation fails); a 32-bit int stride wrapped to a tiny
 * buffer for wide bitmaps and the size wrapped on i386 (heap overflows on the first fill) */
static gdi_bitmap *new_bitmap(int w, int h, int bpp)
{
    int stride; size_t n;
    if (!bitmap_size(w, h, bpp, &stride, &n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    uint8_t *mem = (uint8_t *)calloc(1, n);
    if (!mem) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    gdi_bitmap *b = new gdi_bitmap(); b->type = G_BITMAP;
    b->w = w; b->h = h; b->bpp = bpp;
    b->stride = stride;
    b->mem = mem;
    b->owned = true; b->top = b->mem; b->pitch = b->stride;
    if (bpp == 1) { b->pal[0] = 0; b->pal[1] = 0xFFFFFF; b->ncolors = 2; }
    b->pal_id = gdi_new_pal_id();
    return b;
}
static bool row_bits(int bpp) { return bpp == 1 || bpp == 4 || bpp == 8 || bpp == 16 || bpp == 24 || bpp == 32; }
static inline uint32_t expand16(const gdi_bitmap *b, uint16_t v)
{
    if (b->bitfields && b->masks[1] == 0x07E0) { uint32_t r = (v >> 11) & 31, g = (v >> 5) & 63, bl = v & 31; return ((r << 19 | r << 14) & 0xFF0000) | ((g << 10 | g << 4) & 0xFF00) | ((bl << 3 | bl >> 2) & 0xFF); }
    uint32_t r = (v >> 10) & 31, g = (v >> 5) & 31, bl = v & 31;
    return ((r << 3 | r >> 2) << 16) | ((g << 3 | g >> 2) << 8) | (bl << 3 | bl >> 2);
}
static inline uint16_t pack16(const gdi_bitmap *b, uint32_t p)
{
    uint32_t r = (p >> 16) & 0xFF, g = (p >> 8) & 0xFF, bl = p & 0xFF;
    if (b->bitfields && b->masks[1] == 0x07E0) return (uint16_t)((r >> 3) << 11 | (g >> 2) << 5 | (bl >> 3));
    return (uint16_t)((r >> 3) << 10 | (g >> 3) << 5 | (bl >> 3));
}
static int nearest_index(const gdi_bitmap *b, uint32_t p)
{
    int best = 0, bd = 1 << 30;
    for (int i = 0; i < b->ncolors; i++) {
        int dr = (int)((b->pal[i] >> 16) & 0xFF) - (int)((p >> 16) & 0xFF), dg = (int)((b->pal[i] >> 8) & 0xFF) - (int)((p >> 8) & 0xFF), db = (int)(b->pal[i] & 0xFF) - (int)(p & 0xFF);
        int d = dr * dr + dg * dg + db * db;
        if (d < bd) { bd = d; best = i; if (!d) break; }
    }
    return best;
}
/* the palette index of a colour: nearest_index through a direct-mapped cache per bitmap (cleared
 * when its colour table changes); an 8 bpp write no longer searches 256 entries per pixel */
int gdi_pal_index(gdi_bitmap *b, uint32_t p)
{
    if (b->ncolors <= 16) return nearest_index(b, p);
    if (b->inv_key.empty()) { b->inv_key.assign(4096, 0); b->inv_idx.assign(4096, 0); }
    uint32_t h = (p * 0x9E3779B1u) >> 20, key = p | 0x1000000;
    if (b->inv_key[h] == key) return b->inv_idx[h];
    int i = nearest_index(b, p);
    b->inv_key[h] = key; b->inv_idx[h] = (uint8_t)i;
    return i;
}
/* a colour as a bitmap holds it (paletted: the nearest entry; 16 bpp: its precision) */
static uint32_t bitmap_repr(const gdi_bitmap *b, uint32_t px)
{
    px &= 0xFFFFFF;
    if (b->bpp == 16) return expand16(b, pack16(b, px));
    if (b->bpp <= 8) return b->pal[nearest_index(b, px)] & 0xFFFFFF;
    return px;
}
/* a rectangle of a bitmap as 32 bpp pixels (and back); one loop per depth */
/* 16 bpp pixels (5-5-5 or 5-6-5) to 32 bpp: a table, built on first use */
static const uint32_t *lut16(bool r565)
{
    static uint32_t *tables[2];
    uint32_t *t = __atomic_load_n(&tables[r565], __ATOMIC_ACQUIRE);
    if (t) return t;
    gdi_guard g;
    if ((t = tables[r565])) return t;
    t = (uint32_t *)malloc(65536 * sizeof *t);
    for (uint32_t v = 0; v < 65536; v++) {
        uint32_t rr, gg, bl = v & 31;
        if (r565) { rr = (v >> 11) & 31; gg = (v >> 5) & 63; t[v] = (rr << 3 | rr >> 2) << 16 | (gg << 2 | gg >> 4) << 8 | (bl << 3 | bl >> 2); }
        else { rr = (v >> 10) & 31; gg = (v >> 5) & 31; t[v] = (rr << 3 | rr >> 2) << 16 | (gg << 3 | gg >> 2) << 8 | (bl << 3 | bl >> 2); }
    }
    __atomic_store_n(&tables[r565], t, __ATOMIC_RELEASE);
    return t;
}
static void bitmap_to32(const gdi_bitmap *b, int x, int y, int w, int h, uint32_t *out, long opitch)
{
    if (w <= 0 || h <= 0) return;
    const uint32_t *lut = b->bpp == 16 ? lut16(b->bitfields && b->masks[1] == 0x07E0) : nullptr;
    for (int r = 0; r < h; r++) {
        const uint8_t *row = b->top + (long)(y + r) * b->pitch;
        uint32_t *o = out + (long)r * opitch;
        switch (b->bpp) {
        case 32: memcpy(o, (const uint32_t *)row + x, (size_t)w * 4); break;
        case 24: { const uint8_t *s = row + (long)x * 3; for (int c = 0; c < w; c++, s += 3) o[c] = s[0] | s[1] << 8 | (uint32_t)s[2] << 16; break; }
        case 16: { const uint16_t *s = (const uint16_t *)row + x; for (int c = 0; c < w; c++) o[c] = lut[s[c]]; break; }
        case 8: { const uint8_t *s = row + x; for (int c = 0; c < w; c++) o[c] = b->pal[s[c]]; break; }
        case 4: for (int c = 0; c < w; c++) { int xx = x + c; o[c] = b->pal[(row[xx / 2] >> (xx & 1 ? 0 : 4)) & 15]; } break;
        case 1: for (int c = 0; c < w; c++) { int xx = x + c; o[c] = b->pal[(row[xx / 8] >> (7 - (xx & 7))) & 1]; } break;
        }
    }
}
static void bitmap_from32(gdi_bitmap *b, int x, int y, int w, int h, const uint32_t *in, long ipitch)
{
    if (w <= 0 || h <= 0) return;
    bool r565 = b->bitfields && b->masks[1] == 0x07E0;
    for (int r = 0; r < h; r++) {
        uint8_t *row = b->top + (long)(y + r) * b->pitch;
        const uint32_t *s = in + (long)r * ipitch;
        switch (b->bpp) {
        case 32: memcpy((uint32_t *)row + x, s, (size_t)w * 4); continue;
        case 24: { uint8_t *d = row + (long)x * 3; for (int c = 0; c < w; c++, d += 3) { uint32_t p = s[c]; d[0] = (uint8_t)p; d[1] = (uint8_t)(p >> 8); d[2] = (uint8_t)(p >> 16); } continue; }
        case 16: {
            uint16_t *d = (uint16_t *)row + x;
            if (r565) for (int c = 0; c < w; c++) { uint32_t p = s[c]; d[c] = (uint16_t)(((p >> 19) & 31) << 11 | ((p >> 10) & 63) << 5 | ((p >> 3) & 31)); }
            else for (int c = 0; c < w; c++) { uint32_t p = s[c]; d[c] = (uint16_t)(((p >> 19) & 31) << 10 | ((p >> 11) & 31) << 5 | ((p >> 3) & 31)); }
            continue;
        }
        }
        uint32_t last = ~0u; int last_i = 0;
        for (int c = 0; c < w; c++) {
            int xx = x + c; uint32_t p = s[c] & 0xFFFFFF;
            if (p != last) { last = p; last_i = gdi_pal_index(b, p); }
            if (b->bpp == 8) row[xx] = (uint8_t)last_i;
            else if (b->bpp == 4) { uint8_t m = xx & 1 ? 0x0F : 0xF0; row[xx / 2] = (uint8_t)((row[xx / 2] & ~m) | ((xx & 1 ? last_i : last_i << 4) & m)); }
            else { uint8_t m = (uint8_t)(0x80 >> (xx & 7)); if (last_i) row[xx / 8] |= m; else row[xx / 8] &= (uint8_t)~m; }
        }
    }
}
typedef struct { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; } BITMAP_;
static WINAPI HGDIOBJ tt_CreateBitmap(int w, int h, UINT planes, UINT bpp, const void *bits)
{
    ensure_stock();
    if (w < 0 || h < 0 || planes != 1 || !row_bits((int)bpp ? (int)bpp : 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!w || !h) return stock[21];
    int b = bpp == 1 ? 1 : 32;   /* device-dependent colour bitmaps are 32 bpp, like the display */
    gdi_bitmap *bm = new_bitmap(w, h, b);
    if (!bm) return nullptr;
    if (bits) {
        long src_stride = (long)(((long long)w * bpp + 15) / 16) * 2;   /* DDB rows are WORD aligned */
        if ((int)bpp == b) for (int y = 0; y < h; y++) memcpy(bm->top + (long)y * bm->pitch, (const uint8_t *)bits + (long)y * src_stride, (size_t)(src_stride < bm->stride ? src_stride : (long)bm->stride));
        else {   /* 16/24 bpp source: convert */
            gdi_bitmap tmp; tmp.w = w; tmp.h = h; tmp.bpp = (int)bpp; tmp.top = (uint8_t *)bits; tmp.pitch = src_stride;
            std::vector<uint32_t> px((size_t)w * h);
            bitmap_to32(&tmp, 0, 0, w, h, px.data(), w);
            bitmap_from32(bm, 0, 0, w, h, px.data(), w);
            tmp.top = nullptr;
        }
    }
    return gdi_add(bm);
}
static WINAPI HGDIOBJ tt_CreateBitmapIndirect(const BITMAP_ *b) { return b ? tt_CreateBitmap(b->bmWidth, b->bmHeight, b->bmPlanes, b->bmBitsPixel, b->bmBits) : nullptr; }
static WINAPI HGDIOBJ tt_CreateCompatibleBitmap(HDC hdc, int w, int h)
{
    ensure_stock();
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hdc);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (w <= 0 || h <= 0) return stock[21];
    /* a memory DC with its default bitmap is monochrome; everything else is the 32 bpp display */
    bool mono = dc->kind == 0 && dc->surface && dc->surface->bpp == 1 && !dc->surface->dib;
    gdi_bitmap *b = new_bitmap(w, h, mono ? 1 : 32);
    return b ? gdi_add(b) : nullptr;
}
static WINAPI HGDIOBJ tt_CreateDiscardableBitmap(HDC dc, int w, int h) { return tt_CreateCompatibleBitmap(dc, w, h); }
static WINAPI LONG tt_GetBitmapBits(HGDIOBJ h, LONG n, void *out)
{
    gdi_guard g;
    gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(h, G_BITMAP));
    if (!b) return 0;
    long ws = (long)(((long long)b->w * b->bpp + 15) / 16) * 2;
    LONG total = (LONG)ws * b->h;
    if (!out) return total;
    LONG done = 0;
    for (int y = 0; y < b->h && done < n; y++) {
        LONG c = std::min((LONG)ws, n - done);
        memcpy((uint8_t *)out + done, b->top + (long)y * b->pitch, (size_t)c);
        done += c;
    }
    return done;
}
static WINAPI LONG tt_SetBitmapBits(HGDIOBJ h, DWORD n, const void *in)
{
    gdi_guard g;
    gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(h, G_BITMAP));
    if (!b || !in) return 0;
    long ws = (long)(((long long)b->w * b->bpp + 15) / 16) * 2;
    DWORD done = 0;
    for (int y = 0; y < b->h && done < n; y++) {
        DWORD c = std::min((DWORD)ws, n - done);
        memcpy(b->top + (long)y * b->pitch, (const uint8_t *)in + done, c);
        done += c;
    }
    return (LONG)done;
}
static WINAPI BOOL tt_GetBitmapDimensionEx(HGDIOBJ h, SIZE *s) { gdi_guard g; gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(h, G_BITMAP)); if (!b || !s) return FALSE; *s = b->dim; return TRUE; }
static WINAPI BOOL tt_SetBitmapDimensionEx(HGDIOBJ h, int x, int y, SIZE *old) { gdi_guard g; gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(h, G_BITMAP)); if (!b) return FALSE; if (old) *old = b->dim; b->dim = { x, y }; return TRUE; }

/* ---- DIBs: BITMAPINFO in, bitmaps out */
/* the default colour tables of DIBs without one (GetDIBits of another depth) */
static void default_color_table(int bpp, uint32_t *pal)
{
    static const uint32_t sys[20] = { 0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0xC0C0C0, 0xC0DCC0, 0xA6CAF0,
                                      0xFFFBF0, 0xA0A0A4, 0x808080, 0xFF0000, 0x00FF00, 0xFFFF00, 0x0000FF, 0xFF00FF, 0x00FFFF, 0xFFFFFF };
    static const uint32_t vga[16] = { 0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0x808080,
                                      0xC0C0C0, 0xFF0000, 0x00FF00, 0xFFFF00, 0x0000FF, 0xFF00FF, 0x00FFFF, 0xFFFFFF };
    if (bpp == 1) { pal[0] = 0; pal[1] = 0xFFFFFF; return; }
    if (bpp == 4) { memcpy(pal, vga, sizeof vga); return; }
    for (int i = 0; i < 256; i++) pal[i] = (uint32_t)((i & 7) * 0x20) << 16 | (uint32_t)(((i >> 3) & 7) * 0x20) << 8 | (uint32_t)((i >> 6) * 0x40);
    for (int i = 0; i < 10; i++) { pal[i] = sys[i]; pal[246 + i] = sys[10 + i]; }   /* the static colours */
}
/* a BITMAPINFO from an application, checked and normalised as win32k does: BITMAPCOREHEADER (RGBTRIPLE
 * table, WORD sizes) or BITMAPINFOHEADER and larger (V4/V5); the image size must fit 32 bits; the
 * colour table from RGB values, DIB_PAL_COLORS indexes into the DC's palette, or DIB_PAL_INDICES */
struct dib_info {
    int w = 0, h = 0;              /* h > 0: bottom-up */
    int bpp = 0; DWORD compression = 0, size_image = 0;
    int stride = 0;
    uint32_t pal[256] = {}; int ncolors = 0;
    uint32_t masks[3] = {}; bool bitfields = false;
    size_t info_size = 0;          /* header, masks and colour table: where packed bits start */
    bool core = false;
};
static bool dib_parse(const BIH *bi, UINT usage, gdi_dc *dc, bool allow_rle, dib_info *d)
{
    if (!bi || (uintptr_t)bi < 0x10000 || usage > 2 /* DIB_PAL_INDICES */) return false;
    long long w, h; unsigned planes, bpp, clr = 0;
    if (bi->biSize == 12) {
        const WORD *c = (const WORD *)((const uint8_t *)bi + 4);
        w = c[0]; h = c[1]; planes = c[2]; bpp = c[3];
        d->compression = 0; d->core = true;
    } else if (bi->biSize >= 40) {
        w = bi->biWidth; h = bi->biHeight; planes = bi->biPlanes; bpp = bi->biBitCount;
        d->compression = bi->biCompression; d->size_image = bi->biSizeImage; clr = bi->biClrUsed;
    } else return false;
    if (w <= 0 || !h) return false;
    long long ah = h < 0 ? -h : h;
    if (d->compression == 1 || d->compression == 2) {   /* BI_RLE8, BI_RLE4 */
        if (!allow_rle || h < 0 || !d->size_image || bpp != (d->compression == 1 ? 8u : 4u)) return false;
    } else {
        if (!planes || !bpp) return false;
        if (bpp == 1 || bpp == 4 || bpp == 8 || bpp == 24) { if (d->compression != 0) return false; }
        else if (bpp == 16 || bpp == 32) { if (d->compression != 0 && d->compression != 3) return false; }
        else return false;
    }
    unsigned long long stride = ((unsigned long long)w * bpp + 31) / 32 * 4;
    if ((unsigned long long)w * bpp > 0xFFFFFFFFull || stride * (unsigned long long)ah > 0xFFFFFFFFull) return false;
    if (usage == 2 && (bpp != 1 || d->compression != 0)) return false;
    d->w = (int)w; d->h = (int)h; d->bpp = (int)bpp; d->stride = (int)stride;
    const uint8_t *base = (const uint8_t *)bi;
    if (d->compression == 3) {   /* the masks follow BITMAPINFOHEADER (inside V4/V5 headers) */
        memcpy(d->masks, base + 40, 12);
        d->bitfields = true;
    }
    size_t table = d->core ? 12 : std::max<size_t>(bi->biSize, d->compression == 3 ? 52 : 40);
    int entry = usage == 1 ? 2 : usage == 2 ? 0 : d->core ? 3 : 4;
    int colors = 0;
    if (bpp <= 8) {
        int max = 1 << bpp;
        colors = clr ? (int)std::min<unsigned>(clr, (unsigned)max) : max;
        const uint8_t *t = base + table;
        if (usage == 2) { d->pal[0] = 0; d->pal[1] = 0xFFFFFF; }
        else if (usage == 1) {
            ensure_stock();   /* without a DC (a packed pattern brush): the default palette */
            gdi_palette *p = static_cast<gdi_palette *>(gdi_get(dc ? dc->s.palette : stock[15], G_PAL));
            if (!p || p->entries.empty()) return false;
            size_t cnt = std::min<size_t>(p->entries.size(), (size_t)colors);
            for (int i = 0; i < colors; i++) {
                WORD idx; memcpy(&idx, t + i * 2, 2);
                uint32_t e = p->entries[idx % cnt];
                d->pal[i] = (e & 0xFF) << 16 | (e & 0xFF00) | ((e >> 16) & 0xFF);
            }
        } else for (int i = 0; i < colors; i++) d->pal[i] = t[i * entry] | (uint32_t)t[i * entry + 1] << 8 | (uint32_t)t[i * entry + 2] << 16;
        d->ncolors = max;   /* the rest of the table is black */
    }
    d->info_size = table + (size_t)colors * entry;
    return true;
}
/* a temporary bitmap over application memory described by a parsed BITMAPINFO (no copy) */
static void dib_to_view(const dib_info &d, const void *bits, gdi_bitmap *out)
{
    out->w = d.w; out->h = d.h < 0 ? -d.h : d.h; out->bpp = d.bpp; out->stride = d.stride;
    if (d.h < 0) { out->top = (uint8_t *)bits; out->pitch = out->stride; }
    else { out->top = (uint8_t *)bits + (long)out->stride * (out->h - 1); out->pitch = -out->stride; }
    memcpy(out->pal, d.pal, sizeof out->pal); out->ncolors = d.ncolors;
    memcpy(out->masks, d.masks, sizeof out->masks); out->bitfields = d.bitfields;
}
static bool dib_view(const BIH *bi, UINT usage, gdi_dc *dc, const void *bits, gdi_bitmap *out)
{
    dib_info d;
    if (!bits || !dib_parse(bi, usage, dc, false, &d)) return false;
    dib_to_view(d, bits, out);
    return true;
}
static WINAPI HGDIOBJ tt_CreateDIBSection(HDC hdc, const BIH *bi, UINT usage, void **bits, HANDLE section, DWORD offset)
{
    ensure_stock();
    gdi_guard g;
    if (bits) *bits = nullptr;
    dib_info d;
    if (usage > 1 || (usage == 1 && !gdi_get_dc(hdc)) || !dib_parse(bi, usage, gdi_get_dc(hdc), false, &d)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!d.core && bi->biPlanes != 1 && bi->biPlanes * bi->biBitCount > 16) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (d.bitfields && (!d.masks[0] || !d.masks[1] || !d.masks[2])) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    gdi_bitmap *b = new gdi_bitmap(); b->type = G_BITMAP; b->dib = true;
    b->w = d.w; b->h = d.h < 0 ? -d.h : d.h; b->bpp = d.bpp; b->stride = d.stride;
    size_t n = (size_t)b->stride * b->h;
    uint8_t *mem = nullptr;
    if (section) {   /* a file mapping: map our own view of it */
        typedef void *(WINAPI *mv_t)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
        mem = (uint8_t *)((mv_t)tt_builtin_lookup("kernel32", "MapViewOfFile"))(section, 2 /* FILE_MAP_WRITE */, 0, offset, n);
        if (!mem) { delete b; return nullptr; }
        b->map = nullptr;   /* unmapped with UnmapViewOfFile by the owner of the section */
    } else {
        mem = (uint8_t *)mmap(nullptr, n ? n : 1, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) { delete b; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        b->map = mem; b->map_len = n ? n : 1;
    }
    b->mem = mem;
    if (d.h < 0) { b->top = mem; b->pitch = b->stride; }
    else { b->top = mem + (long)b->stride * (b->h - 1); b->pitch = -b->stride; }
    memcpy(b->pal, d.pal, sizeof b->pal); b->ncolors = d.ncolors;
    memcpy(b->masks, d.masks, sizeof b->masks); b->bitfields = d.bitfields;
    b->pal_id = gdi_new_pal_id();
    if (bits) *bits = mem;
    return gdi_add(b);
}
static WINAPI HGDIOBJ tt_CreateDIBitmap(HDC hdc, const BIH *bih, DWORD init, const void *bits, const BIH *bi, UINT usage)
{
    if (!bih || (uintptr_t)bih < 0x10000) return nullptr;
    LONG w, h; WORD bpp;
    if (bih->biSize == 12) { const WORD *core = (const WORD *)((const uint8_t *)bih + 4); w = core[0]; h = core[1]; bpp = core[3]; }
    else if (bih->biSize >= 40) { w = bih->biWidth; h = bih->biHeight == INT_MIN ? INT_MAX : bih->biHeight < 0 ? -bih->biHeight : bih->biHeight; bpp = bih->biBitCount; }
    else return nullptr;
    if (w < 0) return nullptr;
    HGDIOBJ hb = bpp == 1 ? tt_CreateBitmap((int)w, (int)h, 1, 1, nullptr) : tt_CreateCompatibleBitmap(hdc ? hdc : nullptr, (int)w, (int)h);
    if (!hb) {   /* no DC: a display-compatible bitmap */
        ensure_stock();
        if (gdi_bitmap *nb = new_bitmap((int)w, (int)h, 32)) hb = gdi_add(nb);
        else return nullptr;
    }
    if ((init & 4 /* CBM_INIT */) && bits && bi) {
        gdi_guard g;
        gdi_bitmap view;
        gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(hb, G_BITMAP));
        if (b && b != default_bitmap && dib_view(bi, usage, gdi_get_dc(hdc), bits, &view)) {
            int cw = std::min(view.w, b->w), ch = std::min(view.h, b->h);
            std::vector<uint32_t> px((size_t)cw * ch);
            bitmap_to32(&view, 0, 0, cw, ch, px.data(), cw);
            bitmap_from32(b, 0, 0, cw, ch, px.data(), cw);
        }
        view.top = nullptr;
    }
    return hb;
}
/* GetDIBits: 'start' and 'n' count scan lines from the bottom of a bitmap with the DIB's height, for
 * top-down DIBs too (Windows' mapping, see Wine's NtGdiGetDIBitsInternal); rows without a bitmap
 * row become 0 */
static WINAPI int tt_GetDIBits(HDC hdc, HGDIOBJ hb, UINT start, UINT n, void *bits, BIH *bi, UINT usage)
{
    gdi_guard g;
    if (!bi || (uintptr_t)bi < 0x10000 || (bi->biSize != 12 && bi->biSize < 40)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool core = bi->biSize == 12;
    WORD *cw16 = core ? (WORD *)((uint8_t *)bi + 4) : nullptr;
    long long w = core ? cw16[0] : bi->biWidth, h = core ? cw16[1] : bi->biHeight;
    unsigned bpp = core ? cw16[3] : bi->biBitCount, planes = core ? cw16[2] : bi->biPlanes;
    DWORD comp = core ? 0 : bi->biCompression;
    if (usage > 1) return 0;
    if (bits && (comp == 4 || comp == 5)) return 0;   /* BI_JPEG, BI_PNG */
    gdi_dc *dc = gdi_get_dc(hdc);
    if (!dc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(hb, G_BITMAP));
    if (!b) return 0;
    long long H = h < 0 ? -h : h;
    if (!n || start >= H) bits = nullptr;
    if (!bits && !bpp) {   /* describe the bitmap */
        if (core) { cw16[0] = (WORD)b->w; cw16[1] = (WORD)b->h; cw16[2] = 1; cw16[3] = (WORD)b->bpp; return b->h; }
        bi->biWidth = b->w; bi->biHeight = b->h; bi->biPlanes = 1; bi->biBitCount = (WORD)b->bpp;
        bi->biCompression = b->bitfields ? 3 : 0; bi->biSizeImage = (DWORD)(b->stride * b->h);
        bi->biClrUsed = 0; bi->biClrImportant = 0; bi->biXPelsPerMeter = bi->biYPelsPerMeter = 0;
        if (b->bitfields && bi->biSize == 40) memcpy((uint8_t *)bi + 40, b->masks, 12);
        return b->h;
    }
    if (w <= 0 || !h) return 0;
    switch (comp) {
    case 1: case 2:   /* BI_RLE8/4: only the size */
        if (bpp != (comp == 1 ? 8u : 4u) || h < 0 || bits) return 0;
        break;
    case 3: if (bpp != 16 && bpp != 32) return 0; [[fallthrough]];
    case 0:
        if (n && !planes) return 0;
        if (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32) return 0;
        break;
    default: return 0;
    }
    unsigned long long stride64 = ((unsigned long long)w * bpp + 31) / 32 * 4;
    if ((unsigned long long)w * bpp > 0xFFFFFFFFull || stride64 * (unsigned long long)H > 0xFFFFFFFFull) return 0;
    int stride = (int)stride64;
    /* the colour table the caller gets (and the target palette for <= 8 bpp) */
    gdi_bitmap out; out.w = (int)w; out.h = 1; out.bpp = (int)bpp; out.stride = stride;
    if (bpp <= 8) {
        int nc = 1 << bpp;
        if ((int)bpp == b->bpp && b->ncolors && usage == 0) for (int i = 0; i < nc; i++) out.pal[i] = i < b->ncolors ? b->pal[i] & 0xFFFFFF : 0;
        else if (bpp == 1 && b->bpp == 1 && usage == 0) { out.pal[0] = b->pal[0] & 0xFFFFFF; out.pal[1] = b->pal[1] & 0xFFFFFF; }
        else default_color_table((int)bpp, out.pal);
        out.ncolors = nc;
        uint8_t *t = (uint8_t *)bi + bi->biSize;
        for (int i = 0; i < nc; i++) {
            uint32_t c = out.pal[i];
            if (usage == 1) { WORD idx = (WORD)i; memcpy(t + i * 2, &idx, 2); }   /* DIB_PAL_COLORS: indexes */
            else if (core) { t[i * 3] = (uint8_t)c; t[i * 3 + 1] = (uint8_t)(c >> 8); t[i * 3 + 2] = (uint8_t)(c >> 16); }
            else { t[i * 4] = (uint8_t)c; t[i * 4 + 1] = (uint8_t)(c >> 8); t[i * 4 + 2] = (uint8_t)(c >> 16); t[i * 4 + 3] = 0; }
        }
        if (!core) bi->biClrUsed = 0;
    } else if (comp == 3) {
        memcpy(out.masks, (uint8_t *)bi + 40, 12);
        out.bitfields = true;
    }
    if (!core) { bi->biClrImportant = 0; if (comp == 0 || comp == 3) bi->biSizeImage = (DWORD)(stride64 * H); }
    if (!bits) return (int)std::min<UINT>(n, (UINT)b->h);
    /* the rows: buffer row j is DIB scan line start + j (bottom-up) or row j + off (top-down) */
    long long lines = n, off;
    if (h > 0) { lines = std::min<long long>(lines, H - start); off = 0; }
    else { off = H - lines - start; if (off < 0) { off = 0; lines = H - start; } }
    std::vector<uint32_t> row((size_t)std::max(b->w, 1));
    int cw = (int)std::min<long long>(b->w, w);
    for (long long j = 0; j < lines; j++) {
        long long src_y = h > 0 ? H - 1 - (start + j) : j + off;   /* the bitmap row (top-down) */
        uint8_t *dst = (uint8_t *)bits + (h > 0 ? j : j) * (long long)stride;
        if (src_y < 0 || src_y >= b->h) { memset(dst, 0, (size_t)stride); continue; }
        out.top = dst; out.pitch = stride;
        if (cw < w) memset(dst, 0, (size_t)stride);
        if (bpp == 32 && b->bpp == 32 && !out.bitfields) memcpy(dst, b->top + src_y * b->pitch, (size_t)cw * 4);   /* keep alpha */
        else { bitmap_to32(b, 0, (int)src_y, cw, 1, row.data(), cw); bitmap_from32(&out, 0, 0, cw, 1, row.data(), cw); }
    }
    out.top = nullptr;
    return (int)lines;
}
/* SetDIBits: the inverse mapping of GetDIBits; lines past the DIB's height are not limited for
 * top-down DIBs, as on Windows */
static WINAPI int tt_SetDIBits(HDC hdc, HGDIOBJ hb, UINT start, UINT n, const void *bits, const BIH *bi, UINT usage)
{
    gdi_guard g;
    gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(hb, G_BITMAP));
    dib_info d;
    if (!dib_parse(bi, usage, gdi_get_dc(hdc), false, &d) || !bits) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (d.bitfields && (!d.masks[0] || !d.masks[1] || !d.masks[2])) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (!b) return 0;
    if (usage == 2 && b->bpp != 1) return 0;
    long long H = d.h < 0 ? -(long long)d.h : d.h, lines = n, off;
    if (d.h > 0) { lines = std::min<long long>(lines, H - start); if (lines <= 0) return 0; off = 0; }
    else off = H - lines - start;
    gdi_bitmap view; dib_to_view(d, bits, &view);
    view.pitch = d.stride;   /* the buffer holds 'lines' rows; walk them in memory order */
    /* the row buffer holds the copied width (biWidth 0x7FFFFFFF aborted on i386, zero-filled 8 GB on
     * x64), and only the buffer rows that land on the bitmap are visited (a top-down DIB with
     * n = 0xFFFFFFFF walked 4 billion rows under the GDI lock) */
    int cw = std::min(view.w, b->w);
    std::vector<uint32_t> row((size_t)std::max(cw, 1));
    /* buffer row j (memory order): bottom-up it is scan line start + j, y = H - 1 - start - j */
    long long jlo = d.h > 0 ? H - start - b->h : -off, jhi = d.h > 0 ? H - start : b->h - off;   /* [jlo, jhi) */
    jlo = std::max(jlo, 0LL); jhi = std::min(jhi, lines);
    for (long long j = jlo; j < jhi; j++) {
        long long y = d.h > 0 ? H - 1 - (start + j) : j + off;
        if (y < 0 || y >= b->h) continue;
        view.top = (uint8_t *)bits + j * (long long)d.stride;
        bitmap_to32(&view, 0, 0, cw, 1, row.data(), cw);
        bitmap_from32(b, 0, (int)y, cw, 1, row.data(), cw);
    }
    view.top = nullptr;
    return (int)lines;
}
static WINAPI UINT tt_GetDIBColorTable(HDC hdc, UINT start, UINT n, uint8_t *out);
static WINAPI UINT tt_SetDIBColorTable(HDC hdc, UINT start, UINT n, const uint8_t *in);
static WINAPI HGDIOBJ tt_CreateDIBPatternBrushPt(const void *packed, UINT usage)
{
    ensure_stock();
    gdi_guard g;
    dib_info d;
    if (usage > 1 || !dib_parse((const BIH *)packed, usage, nullptr, false, &d)) return nullptr;
    gdi_bitmap view; dib_to_view(d, (const uint8_t *)packed + d.info_size, &view);
    gdi_brush *br = new_brush(5, 0, 0);
    br->pw = view.w; br->ph = view.h;
    br->pattern.resize((size_t)view.w * view.h);
    bitmap_to32(&view, 0, 0, view.w, view.h, br->pattern.data(), view.w);
    view.top = nullptr;
    return gdi_add(br);
}

/* ------------------------------------------------------------------ GetObject, DeleteObject */

typedef struct { BITMAP_ dsBm; BIH dsBmih; DWORD dsBitfields[3]; HANDLE dshSection; DWORD dsOffset; } DIBSECTION_;
typedef struct { DWORD elpPenStyle, elpWidth; UINT elpBrushStyle; COLORREF elpColor; ULONG_PTR elpHatch; DWORD elpNumEntries; DWORD elpStyleEntry[1]; } EXTLOGPEN_;
static int get_object(HGDIOBJ h, int n, void *out, bool ansi)
{
    gdi_guard g;
    gdi_obj *o = gdi_get(h);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (out && (uintptr_t)out < 0x10000) { tt_set_last_error(ERROR_NOACCESS); return 0; }   /* the first 64 KB are never mapped on Windows */
    switch (o->type) {
    case G_PEN: {
        gdi_pen *p = static_cast<gdi_pen *>(o);
        if (!out) return sizeof(LOGPEN_);
        if (n < (int)sizeof(LOGPEN_)) return 0;
        if ((p->style & 0xF) == 5 && n == (int)sizeof(EXTLOGPEN_)) {   /* PS_NULL asked for an EXTLOGPEN: one, 0 wide */
            EXTLOGPEN_ e = { (DWORD)p->style, 0, 0 /* BS_SOLID */, p->color, 0, 0, { 0 } }; memcpy(out, &e, sizeof e);
            return sizeof e;
        }
        LOGPEN_ lp = { (UINT)p->style, { p->width, 0 }, p->color }; memcpy(out, &lp, sizeof lp);
        return sizeof lp;
    }
    case G_EXTPEN: {
        gdi_pen *p = static_cast<gdi_pen *>(o);
        int need = (int)(offsetof(EXTLOGPEN_, elpStyleEntry) + p->user_style.size() * 4);
        if (!out) return need;
        if (n < need) return 0;
        EXTLOGPEN_ *e = (EXTLOGPEN_ *)out;
        e->elpPenStyle = (DWORD)p->style; e->elpWidth = (DWORD)p->width; e->elpBrushStyle = (UINT)p->brush_style; e->elpColor = p->color; e->elpHatch = p->hatch;
        e->elpNumEntries = (DWORD)p->user_style.size();
        for (size_t i = 0; i < p->user_style.size(); i++) e->elpStyleEntry[i] = p->user_style[i];
        return need;
    }
    case G_BRUSH: {
        gdi_brush *b = static_cast<gdi_brush *>(o);
        if (!out) return sizeof(LOGBRUSH_);
        if (n < (int)sizeof(LOGBRUSH_)) return 0;
        LOGBRUSH_ lb = { (UINT)b->style, b->color, (ULONG_PTR)b->hatch }; memcpy(out, &lb, sizeof lb);
        return sizeof lb;
    }
    case G_BITMAP: {
        gdi_bitmap *b = static_cast<gdi_bitmap *>(o);
        BITMAP_ bm = { 0, b->w, b->h, b->dib ? b->stride : (LONG)((((long long)b->w * b->bpp + 15) / 16) * 2), 1, (WORD)b->bpp, b->dib ? b->mem : nullptr };
        if (!out) return b->dib ? (int)sizeof(DIBSECTION_) : (int)sizeof(BITMAP_);
        if (b->dib && n >= (int)sizeof(DIBSECTION_)) {
            DIBSECTION_ ds = {};
            ds.dsBm = bm;
            ds.dsBmih.biSize = 40; ds.dsBmih.biWidth = b->w; ds.dsBmih.biHeight = b->pitch < 0 ? b->h : -b->h; ds.dsBmih.biPlanes = 1;
            ds.dsBmih.biBitCount = (WORD)b->bpp; ds.dsBmih.biCompression = b->bitfields ? 3 : 0; ds.dsBmih.biSizeImage = (DWORD)(b->stride * b->h);
            ds.dsBmih.biClrUsed = b->bpp <= 8 ? (DWORD)b->ncolors : 0;
            memcpy(ds.dsBitfields, b->masks, 12);
            memcpy(out, &ds, sizeof ds);
            return sizeof ds;
        }
        if (n < (int)sizeof(BITMAP_)) return 0;
        memcpy(out, &bm, sizeof bm);
        return sizeof bm;
    }
    case G_PAL: {
        gdi_palette *p = static_cast<gdi_palette *>(o);
        if (!out) return 2;
        if (n < 2) return 0;
        *(WORD *)out = (WORD)p->entries.size();
        return 2;
    }
    case G_FONT: {
        gdi_font *f = static_cast<gdi_font *>(o);
        if (ansi) {
            struct { LONG l[5]; BYTE b[8]; char face[32]; } la = {};
            memcpy(&la, &f->lf, 28);
            tt_utf16_to_acp(f->lf.lfFaceName, -1, la.face, 31);   /* LOGFONTA: the ANSI code page */
            if (!out) return sizeof la;
            int c = std::min(n, (int)sizeof la); memcpy(out, &la, (size_t)c); return c;
        }
        if (!out) return sizeof(LOGFONTW_);
        int c = std::min(n, (int)sizeof(LOGFONTW_)); memcpy(out, &f->lf, (size_t)c); return c;
    }
    }
    return 0;
}
static WINAPI int tt_GetObjectW(HGDIOBJ h, int n, void *out) { return get_object(h, n, out, false); }
static WINAPI int tt_GetObjectA(HGDIOBJ h, int n, void *out) { return get_object(h, n, out, true); }
static WINAPI DWORD tt_GetObjectType(HGDIOBJ h) { gdi_obj *o = gdi_get(h); if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; } return (DWORD)o->type; }
static void dc_free(gdi_dc *dc);
static WINAPI BOOL tt_DeleteObject(HGDIOBJ h)
{
    gdi_guard g;
    gdi_obj *o = gdi_get(h);
    if (!o) return FALSE;
    if (o->stock) return TRUE;
    if (o->type == G_DC || o->type == G_MEMDC) return FALSE;
    tt_mf_object_deleted(h);
    if (o->selected) { o->doomed = true; return TRUE; }   /* freed when deselected */
    destroy(o);
    return TRUE;
}
static void deselect(gdi_obj *o)
{
    if (!o) return;
    if (--o->selected <= 0) { o->selected = 0; if (o->doomed) destroy(o); }
}
static void select_ref(HGDIOBJ h) { if (gdi_obj *o = gdi_get(h)) o->selected++; }
static WINAPI BOOL tt_UnrealizeObject(HGDIOBJ h) { return gdi_get(h) != nullptr; }

/* ------------------------------------------------------------------ device contexts */

static gdi_bitmap *screen_surface;
static gdi_bitmap *get_screen_surface()
{
    if (!screen_surface) {
        tt_monitor *m = tt_wl_monitor(0);
        int w = m->emu_w ? m->emu_w : m->logical_w, h = m->emu_h ? m->emu_h : m->logical_h;
        screen_surface = new_bitmap(w > 0 ? w : 1920, h > 0 ? h : 1080, 32);
        if (!screen_surface) screen_surface = new_bitmap(1, 1, 32);
        screen_surface->stock = true;
    }
    return screen_surface;
}
static void state_init(gdi_dcstate &s)
{
    ensure_stock();
    s = gdi_dcstate();
    s.pen = stock[7]; s.brush = stock[0]; s.font = stock[13]; s.palette = stock[15]; s.bitmap = stock[21];
    for (HGDIOBJ h : { s.pen, s.brush, s.font, s.palette }) select_ref(h);
}
static void state_release(gdi_dcstate &s)
{
    for (HGDIOBJ h : { s.pen, s.brush, s.font, s.palette }) deselect(gdi_get(h));
    if (s.clip) { delete s.clip; s.clip = nullptr; }
}
static gdi_region *region_copy(const gdi_region *r)
{
    if (!r) return nullptr;
    gdi_region *c = new gdi_region(); c->type = G_REGION;
    pixman_region32_copy(&c->r, &r->r);
    return c;   /* not in the handle table: owned by the DC state */
}
static void set_vis(gdi_dc *dc)
{
    if (dc->kind == 0) dc->vis = { 0, 0, dc->surface ? dc->surface->w : 1, dc->surface ? dc->surface->h : 1 };
}
static gdi_dc *new_dc(int kind)
{
    gdi_dc *dc = new gdi_dc();
    dc->type = kind == 0 ? G_MEMDC : kind == 4 ? G_ENHMETADC : kind == 5 ? G_METADC : G_DC;
    dc->kind = kind;
    state_init(dc->s);
    return dc;
}
static WINAPI HDC tt_CreateCompatibleDC(HDC ref)
{
    gdi_guard g;
    if (ref && !gdi_get_dc(ref)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    gdi_dc *dc = new_dc(0);
    dc->surface = default_bitmap;
    set_vis(dc);
    return (HDC)gdi_add(dc);
}
static HDC screen_dc(int kind, int monitor = 0)
{
    gdi_guard g;
    gdi_dc *dc = new_dc(kind);
    dc->monitor = monitor;
    dc->surface = get_screen_surface();
    dc->vis = { 0, 0, dc->surface->w, dc->surface->h };
    return (HDC)gdi_add(dc);
}
static bool display_name(LPCWSTR s)
{
    if (!s) return true;
    tt::U8 n(s);
    return !strcasecmp(n.c_str(), "DISPLAY") || !strncasecmp(n.c_str(), "\\\\.\\DISPLAY", 11);
}
/* "\\.\DISPLAYn": that monitor (-1 when there is no such display), anything else the primary */
static int display_monitor(LPCWSTR s)
{
    if (!s) return 0;
    tt::U8 n(s);
    if (strncasecmp(n.c_str(), "\\\\.\\DISPLAY", 11)) return 0;
    for (int i = 0; i < tt_wl_monitor_count(); i++) {
        tt::U8 d(tt_wl_monitor(i)->device);
        if (!strcasecmp(d.c_str(), n.c_str())) return i;
    }
    return -1;
}
static WINAPI HDC tt_CreateDCW(LPCWSTR driver, LPCWSTR device, LPCWSTR out, const void *dm)
{
    (void)out; (void)dm;
    if (display_name(driver) || (driver && display_name(device))) {
        /* a named display's DC reports that display's caps (resolution, VREFRESH) */
        int mon = display_monitor(device && display_name(device) ? device : driver);
        if (mon < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        return screen_dc(2, mon);
    }
    tt_set_last_error(1801 /* ERROR_INVALID_PRINTER_NAME */);   /* no printers */
    return nullptr;
}
static WINAPI HDC tt_CreateDCA(LPCSTR driver, LPCSTR device, LPCSTR out, const void *dm)
{
    (void)out;
    tt::A16 a(driver), b(device);
    return tt_CreateDCW(driver ? a.c_str() : nullptr, device ? b.c_str() : nullptr, nullptr, dm);
}
static WINAPI HDC tt_CreateICW(LPCWSTR driver, LPCWSTR device, LPCWSTR out, const void *dm) { HDC h = tt_CreateDCW(driver, device, out, dm); if (gdi_dc *dc = gdi_get_dc(h)) dc->kind = 3; return h; }
static WINAPI HDC tt_CreateICA(LPCSTR driver, LPCSTR device, LPCSTR out, const void *dm) { HDC h = tt_CreateDCA(driver, device, out, dm); if (gdi_dc *dc = gdi_get_dc(h)) dc->kind = 3; return h; }
void tt_mf_discard(gdi_dc *dc);
static void dc_free(gdi_dc *dc)
{
    if (dc->mf) tt_mf_discard(dc);
    for (gdi_dcstate &s : dc->saved) state_release(s);
    dc->saved.clear();
    if (dc->visrgn) { pixman_region32_fini(dc->visrgn); delete dc->visrgn; dc->visrgn = nullptr; }
    if (dc->kind == 0 && dc->surface && dc->surface != default_bitmap) { dc->surface->in_dc = nullptr; deselect(dc->surface); }
    state_release(dc->s);
    destroy(dc);
}
/* for metafile.cpp: recording DCs (kind 4 enhanced, 5 Windows metafile) draw nowhere */
gdi_dc *gdi_new_metadc(bool emf)
{
    gdi_dc *dc = new_dc(emf ? 4 : 5);
    dc->surface = default_bitmap;
    dc->vis = { 0, 0, 1, 1 };
    return dc;
}
void gdi_free_dc(gdi_dc *dc) { dc_free(dc); }
void gdi_destroy_obj(gdi_obj *o) { destroy(o); }
static WINAPI BOOL tt_DeleteDC(HDC h)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    dc_free(dc);
    return TRUE;
}
static WINAPI HDC tt_ResetDCW(HDC h, const void *dm) { (void)dm; return gdi_get_dc(h) ? h : nullptr; }

static WINAPI int tt_SaveDC(HDC h)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    if (dc->mf) tt_mf_int(dc, MF_SAVEDC, 0);
    gdi_dcstate c = dc->s;
    c.clip = region_copy(dc->s.clip);
    for (HGDIOBJ o : { c.pen, c.brush, c.font, c.palette }) select_ref(o);
    dc->saved.push_back(c);
    return (int)dc->saved.size();
}
static void attach_bitmap(gdi_dc *dc, gdi_bitmap *b);
static WINAPI BOOL tt_RestoreDC(HDC h, int level)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    int n = (int)dc->saved.size();
    int target = level < 0 ? n + level : level - 1;   /* index of the state to restore */
    if (target < 0 || target >= n) return FALSE;
    if (dc->mf) tt_mf_int(dc, MF_RESTOREDC, level);
    gdi_dcstate s = dc->saved[target];
    for (int i = n - 1; i > target; i--) state_release(dc->saved[i]);
    dc->saved.resize((size_t)target);
    state_release(dc->s);
    dc->s = s;
    if (dc->kind == 0) {   /* the bitmap of the restored state */
        gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(s.bitmap, G_BITMAP));
        if (b && b != dc->surface) attach_bitmap(dc, b);
    }
    return TRUE;
}

/* ---- attributes */
/* metafile DCs record the colours they are given */
static inline void mf_hook_text(gdi_dc *dc, COLORREF c) { if (dc->mf) tt_mf_color(dc, MF_TEXTCOLOR, c); }
static inline void mf_hook_bk(gdi_dc *dc, COLORREF c) { if (dc->mf) tt_mf_color(dc, MF_BKCOLOR, c); }
template <class T> static inline void mf_hook_none(gdi_dc *, T) {}
#define mf_hook_dc_brush mf_hook_none
#define mf_hook_dc_pen mf_hook_none
#define mf_hook_charextra mf_hook_none
#define mf_hook_layout mf_hook_none
#define DC_GETSET(name, field, type, def)                                                                          \
    static WINAPI type tt_Get##name(HDC h) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? (type)dc->s.field : (type)def; } \
    static WINAPI type tt_Set##name(HDC h, type v) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return (type)def; mf_hook_##field(dc, v); type o = (type)dc->s.field; dc->s.field = v; return o; }
DC_GETSET(TextColor, text, COLORREF, 0xFFFFFFFF)
DC_GETSET(BkColor, bk, COLORREF, 0xFFFFFFFF)
DC_GETSET(DCBrushColor, dc_brush, COLORREF, 0xFFFFFFFF)
DC_GETSET(DCPenColor, dc_pen, COLORREF, 0xFFFFFFFF)
DC_GETSET(TextCharacterExtra, charextra, int, 0x80000000)
DC_GETSET(Layout, layout, DWORD, 0xFFFFFFFF)
static WINAPI int tt_GetBkMode(HDC h) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? dc->s.bkmode : 0; }
static WINAPI int tt_SetBkMode(HDC h, int m) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || (m != 1 && m != 2)) return 0; if (dc->mf) tt_mf_int(dc, MF_BKMODE, m); int o = dc->s.bkmode; dc->s.bkmode = m; return o; }
static WINAPI int tt_GetROP2(HDC h) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? dc->s.rop2 : 0; }
static WINAPI int tt_SetROP2(HDC h, int r) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || r < 1 || r > 16) return 0; if (dc->mf) tt_mf_int(dc, MF_ROP2, r); int o = dc->s.rop2; dc->s.rop2 = r; return o; }
static WINAPI int tt_GetPolyFillMode(HDC h) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? dc->s.polyfill : 0; }
static WINAPI int tt_SetPolyFillMode(HDC h, int m) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || (m != 1 && m != 2)) return 0; if (dc->mf) tt_mf_int(dc, MF_POLYFILL, m); int o = dc->s.polyfill; dc->s.polyfill = m; return o; }
static WINAPI int tt_GetStretchBltMode(HDC h) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? dc->s.stretch : 0; }
static WINAPI int tt_SetStretchBltMode(HDC h, int m) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || m < 1 || m > 4) return 0; if (dc->mf) tt_mf_int(dc, MF_STRETCH, m); int o = dc->s.stretch; dc->s.stretch = m; return o; }
static WINAPI UINT tt_GetTextAlign(HDC h) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? dc->s.textalign : (UINT)-1; }
static WINAPI UINT tt_SetTextAlign(HDC h, UINT a) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return (UINT)-1; if (dc->mf) tt_mf_int(dc, MF_TEXTALIGN, (int)a); UINT o = dc->s.textalign; dc->s.textalign = a; return o; }
static WINAPI int tt_GetArcDirection(HDC h) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? dc->s.arcdir : 0; }
static WINAPI int tt_SetArcDirection(HDC h, int d) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || (d != 1 && d != 2)) return 0; int o = dc->s.arcdir; dc->s.arcdir = d; return o; }
static WINAPI int tt_GetGraphicsMode(HDC h) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? dc->s.graphics : 0; }
static WINAPI int tt_SetGraphicsMode(HDC h, int m)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || (m != 1 && m != 2)) return 0;
    int o = dc->s.graphics;
    const gdi_xform &w = dc->s.world;
    if (m == 1 && o == 2 && (w.m11 != 1 || w.m12 != 0 || w.m21 != 0 || w.m22 != 1 || w.dx != 0 || w.dy != 0)) return 0;   /* reset the transform first */
    dc->s.graphics = m;
    return o;
}
static WINAPI int tt_GetRelAbs(HDC h, DWORD f) { (void)f; gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? dc->s.relabs : 0; }
static WINAPI int tt_SetRelAbs(HDC h, int m) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return 0; int o = dc->s.relabs; dc->s.relabs = m; return o; }
static WINAPI BOOL tt_SetMiterLimit(HDC h, float l, float *old) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return FALSE; if (old) *old = dc->s.miter; dc->s.miter = l; return TRUE; }
static WINAPI BOOL tt_GetMiterLimit(HDC h, float *l) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || !l) return FALSE; *l = dc->s.miter; return TRUE; }
static WINAPI BOOL tt_GetBrushOrgEx(HDC h, POINT *p) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || !p) return FALSE; *p = dc->s.brush_org; return TRUE; }
static WINAPI BOOL tt_SetBrushOrgEx(HDC h, int x, int y, POINT *old) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return FALSE; if (old) *old = dc->s.brush_org; dc->s.brush_org = { x, y }; return TRUE; }
static WINAPI BOOL tt_SetTextJustification(HDC h, int extra, int count) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return FALSE; dc->s.break_extra = extra; dc->s.break_count = count; return TRUE; }
static WINAPI BOOL tt_GetCurrentPositionEx(HDC h, POINT *p) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || !p) return FALSE; p->x = lround(dc->s.cur_x); p->y = lround(dc->s.cur_y); return TRUE; }
static WINAPI BOOL tt_GetDCOrgEx(HDC h, POINT *p) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || !p) return FALSE; *p = dc->origin; return TRUE; }

/* ---- coordinates */
static void mapping(const gdi_dcstate &s, double *sx, double *sy, double *ox, double *oy)
{
    *sx = s.wnd_ext.cx ? (double)s.vp_ext.cx / s.wnd_ext.cx : 1;
    *sy = s.wnd_ext.cy ? (double)s.vp_ext.cy / s.wnd_ext.cy : 1;
    *ox = s.vp_org.x - s.wnd_org.x * *sx;
    *oy = s.vp_org.y - s.wnd_org.y * *sy;
}
void gdi_lp_to_dp(const gdi_dc *dc, double x, double y, double *ox, double *oy)
{
    const gdi_dcstate &s = dc->s;
    if (s.graphics == 2) { const gdi_xform &w = s.world; double nx = x * w.m11 + y * w.m21 + w.dx; y = x * w.m12 + y * w.m22 + w.dy; x = nx; }
    double sx, sy, tx, ty; mapping(s, &sx, &sy, &tx, &ty);
    *ox = x * sx + tx; *oy = y * sy + ty;
}
void gdi_dp_to_lp(const gdi_dc *dc, double x, double y, double *ox, double *oy)
{
    const gdi_dcstate &s = dc->s;
    double sx, sy, tx, ty; mapping(s, &sx, &sy, &tx, &ty);
    x = (x - tx) / sx; y = (y - ty) / sy;
    if (s.graphics == 2) {
        const gdi_xform &w = s.world;
        double det = w.m11 * w.m22 - w.m12 * w.m21;
        if (det != 0) { double px = x - w.dx, py = y - w.dy; x = (px * w.m22 - py * w.m21) / det; y = (py * w.m11 - px * w.m12) / det; }
    }
    *ox = x; *oy = y;
}
bool gdi_axis_aligned(const gdi_dc *dc) { return dc->s.graphics != 2 || (dc->s.world.m12 == 0 && dc->s.world.m21 == 0); }
double gdi_scale_x(const gdi_dc *dc) { double sx, sy, ox, oy; mapping(dc->s, &sx, &sy, &ox, &oy); return fabs(sx * (dc->s.graphics == 2 ? hypot(dc->s.world.m11, dc->s.world.m12) : 1)); }
double gdi_scale_y(const gdi_dc *dc) { double sx, sy, ox, oy; mapping(dc->s, &sx, &sy, &ox, &oy); return fabs(sy * (dc->s.graphics == 2 ? hypot(dc->s.world.m21, dc->s.world.m22) : 1)); }
static long rnd(double v) { return (long)floor(v + 0.5); }
RECT gdi_rect_to_dev(const gdi_dc *dc, const RECT *lr)
{
    double x0, y0, x1, y1;
    gdi_lp_to_dp(dc, lr->left, lr->top, &x0, &y0);
    gdi_lp_to_dp(dc, lr->right, lr->bottom, &x1, &y1);
    /* saturated to 32 bits: a rectangle scaled far off the surface wrapped back into view (and the
     * out-of-range cast was undefined, i386's gave INT_MIN) */
    auto sat = [](double v) { v = floor(v + 0.5); return v >= (double)INT_MAX ? (LONG)INT_MAX : v <= (double)INT_MIN ? (LONG)INT_MIN : v == v ? (LONG)v : (LONG)0; };
    RECT r = { sat(std::min(x0, x1)), sat(std::min(y0, y1)), sat(std::max(x0, x1)), sat(std::max(y0, y1)) };
    return r;
}
static WINAPI BOOL tt_LPtoDP(HDC h, POINT *pts, int n)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !pts) return FALSE;
    for (int i = 0; i < n; i++) { double x, y; gdi_lp_to_dp(dc, pts[i].x, pts[i].y, &x, &y); pts[i].x = (LONG)rnd(x); pts[i].y = (LONG)rnd(y); }
    return TRUE;
}
static WINAPI BOOL tt_DPtoLP(HDC h, POINT *pts, int n)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !pts) return FALSE;
    for (int i = 0; i < n; i++) { double x, y; gdi_dp_to_lp(dc, pts[i].x, pts[i].y, &x, &y); pts[i].x = (LONG)rnd(x); pts[i].y = (LONG)rnd(y); }
    return TRUE;
}
static int caps(gdi_dc *dc, int idx);
static void fix_isotropic(gdi_dc *dc)
{
    gdi_dcstate &s = dc->s;
    if (s.mapmode != 7 || !s.wnd_ext.cx || !s.wnd_ext.cy) return;
    double xr = (double)s.vp_ext.cx / s.wnd_ext.cx, yr = (double)s.vp_ext.cy / s.wnd_ext.cy;
    if (fabs(xr) < fabs(yr)) s.vp_ext.cy = (LONG)rnd(s.wnd_ext.cy * fabs(xr) * (yr < 0 ? -1 : 1));
    else s.vp_ext.cx = (LONG)rnd(s.wnd_ext.cx * fabs(yr) * (xr < 0 ? -1 : 1));
}
static WINAPI int tt_GetMapMode(HDC h) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? dc->s.mapmode : 0; }
static WINAPI int tt_SetMapMode(HDC h, int m)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || m < 1 || m > 8) return 0;
    if (dc->mf) tt_mf_int(dc, MF_MAPMODE, m);
    int o = dc->s.mapmode;
    gdi_dcstate &s = dc->s;
    int hs = caps(dc, 4), vs = caps(dc, 6), hr = caps(dc, 8), vr = caps(dc, 10);
    switch (m) {
    case 1: s.wnd_ext = { 1, 1 }; s.vp_ext = { 1, 1 }; break;
    case 2: s.wnd_ext = { hs * 10, vs * 10 }; s.vp_ext = { hr, -vr }; break;
    case 3: s.wnd_ext = { hs * 100, vs * 100 }; s.vp_ext = { hr, -vr }; break;
    case 4: s.wnd_ext = { (LONG)rnd(hs * 1000 / 254.0), (LONG)rnd(vs * 1000 / 254.0) }; s.vp_ext = { hr, -vr }; break;
    case 5: s.wnd_ext = { (LONG)rnd(hs * 10000 / 254.0), (LONG)rnd(vs * 10000 / 254.0) }; s.vp_ext = { hr, -vr }; break;
    case 6: s.wnd_ext = { (LONG)rnd(hs * 14400 / 254.0), (LONG)rnd(vs * 14400 / 254.0) }; s.vp_ext = { hr, -vr }; break;
    }
    s.mapmode = m;
    return o;
}
static WINAPI BOOL tt_GetWindowOrgEx(HDC h, POINT *p) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || !p) return FALSE; *p = dc->s.wnd_org; return TRUE; }
static WINAPI BOOL tt_SetWindowOrgEx(HDC h, int x, int y, POINT *old) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return FALSE; if (dc->mf) tt_mf_xy(dc, MF_WINORG, x, y); if (old) *old = dc->s.wnd_org; dc->s.wnd_org = { x, y }; return TRUE; }
static WINAPI BOOL tt_OffsetWindowOrgEx(HDC h, int x, int y, POINT *old) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return FALSE; if (dc->mf) tt_mf_xy(dc, MF_WINORG, dc->s.wnd_org.x + x, dc->s.wnd_org.y + y); if (old) *old = dc->s.wnd_org; dc->s.wnd_org.x += x; dc->s.wnd_org.y += y; return TRUE; }
static WINAPI BOOL tt_GetViewportOrgEx(HDC h, POINT *p) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || !p) return FALSE; *p = dc->s.vp_org; return TRUE; }
static WINAPI BOOL tt_SetViewportOrgEx(HDC h, int x, int y, POINT *old) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return FALSE; if (dc->mf) tt_mf_xy(dc, MF_VPORG, x, y); if (old) *old = dc->s.vp_org; dc->s.vp_org = { x, y }; return TRUE; }
static WINAPI BOOL tt_OffsetViewportOrgEx(HDC h, int x, int y, POINT *old) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc) return FALSE; if (dc->mf) tt_mf_xy(dc, MF_VPORG, dc->s.vp_org.x + x, dc->s.vp_org.y + y); if (old) *old = dc->s.vp_org; dc->s.vp_org.x += x; dc->s.vp_org.y += y; return TRUE; }
static WINAPI BOOL tt_GetWindowExtEx(HDC h, SIZE *p) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || !p) return FALSE; *p = dc->s.wnd_ext; return TRUE; }
static WINAPI BOOL tt_GetViewportExtEx(HDC h, SIZE *p) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); if (!dc || !p) return FALSE; *p = dc->s.vp_ext; return TRUE; }
static WINAPI BOOL tt_SetWindowExtEx(HDC h, int x, int y, SIZE *old)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (old) *old = dc->s.wnd_ext;
    if (dc->mf && x && y) tt_mf_xy(dc, MF_WINEXT, x, y);
    if (dc->s.mapmode < 7) return TRUE;   /* fixed mapping modes ignore extents */
    if (!x || !y) return FALSE;
    dc->s.wnd_ext = { x, y }; fix_isotropic(dc);
    return TRUE;
}
static WINAPI BOOL tt_SetViewportExtEx(HDC h, int x, int y, SIZE *old)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (old) *old = dc->s.vp_ext;
    if (dc->mf && x && y) tt_mf_xy(dc, MF_VPEXT, x, y);
    if (dc->s.mapmode < 7) return TRUE;
    if (!x || !y) return FALSE;
    dc->s.vp_ext = { x, y }; fix_isotropic(dc);
    return TRUE;
}
static WINAPI BOOL tt_ScaleViewportExtEx(HDC h, int xn, int xd, int yn, int yd, SIZE *old)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !xd || !yd) return FALSE;
    if (old) *old = dc->s.vp_ext;
    if (dc->s.mapmode < 7) return TRUE;
    dc->s.vp_ext.cx = dc->s.vp_ext.cx * xn / xd; dc->s.vp_ext.cy = dc->s.vp_ext.cy * yn / yd; fix_isotropic(dc);
    return TRUE;
}
static WINAPI BOOL tt_ScaleWindowExtEx(HDC h, int xn, int xd, int yn, int yd, SIZE *old)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !xd || !yd) return FALSE;
    if (old) *old = dc->s.wnd_ext;
    if (dc->s.mapmode < 7) return TRUE;
    dc->s.wnd_ext.cx = dc->s.wnd_ext.cx * xn / xd; dc->s.wnd_ext.cy = dc->s.wnd_ext.cy * yn / yd; fix_isotropic(dc);
    return TRUE;
}
typedef struct { float eM11, eM12, eM21, eM22, eDx, eDy; } XFORM_;
static WINAPI BOOL tt_GetWorldTransform(HDC h, XFORM_ *x)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !x) return FALSE;
    const gdi_xform &w = dc->s.world;
    *x = { (float)w.m11, (float)w.m12, (float)w.m21, (float)w.m22, (float)w.dx, (float)w.dy };
    return TRUE;
}
/* GetTransform (undocumented, used by gdiplus): 0x203 world-to-page, 0x304 page-to-device, 0x204 world-to-device,
 * 0x402 device-to-world (the inverse of 0x204) */
static WINAPI BOOL tt_GetTransform(HDC h, DWORD which, XFORM_ *x)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !x) return FALSE;
    const gdi_xform &w = dc->s.world;
    double sx = dc->s.wnd_ext.cx ? (double)dc->s.vp_ext.cx / dc->s.wnd_ext.cx : 1, sy = dc->s.wnd_ext.cy ? (double)dc->s.vp_ext.cy / dc->s.wnd_ext.cy : 1;
    gdi_xform page = { sx, 0, 0, sy, dc->s.vp_org.x - dc->s.wnd_org.x * sx, dc->s.vp_org.y - dc->s.wnd_org.y * sy };
    gdi_xform both = { w.m11 * page.m11, w.m12 * page.m22, w.m21 * page.m11, w.m22 * page.m22,
                       w.dx * page.m11 + page.dx, w.dy * page.m22 + page.dy };
    gdi_xform r;
    switch (which) {
    case 0x203: r = w; break;
    case 0x304: r = page; break;
    case 0x204: r = both; break;
    case 0x402: {
        double det = both.m11 * both.m22 - both.m12 * both.m21;
        if (det == 0) return FALSE;
        r = { both.m22 / det, -both.m12 / det, -both.m21 / det, both.m11 / det,
              (both.m21 * both.dy - both.m22 * both.dx) / det, (both.m12 * both.dx - both.m11 * both.dy) / det };
        break;
    }
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    *x = { (float)r.m11, (float)r.m12, (float)r.m21, (float)r.m22, (float)r.dx, (float)r.dy };
    return TRUE;
}
static WINAPI BOOL tt_SetWorldTransform(HDC h, const XFORM_ *x)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !x || dc->s.graphics != 2) return FALSE;
    if (x->eM11 * x->eM22 - x->eM12 * x->eM21 == 0) return FALSE;
    dc->s.world = { x->eM11, x->eM12, x->eM21, x->eM22, x->eDx, x->eDy };
    return TRUE;
}
static gdi_xform mul(const gdi_xform &a, const gdi_xform &b)   /* a then b */
{
    gdi_xform r;
    r.m11 = a.m11 * b.m11 + a.m12 * b.m21; r.m12 = a.m11 * b.m12 + a.m12 * b.m22;
    r.m21 = a.m21 * b.m11 + a.m22 * b.m21; r.m22 = a.m21 * b.m12 + a.m22 * b.m22;
    r.dx = a.dx * b.m11 + a.dy * b.m21 + b.dx; r.dy = a.dx * b.m12 + a.dy * b.m22 + b.dy;
    return r;
}
static WINAPI BOOL tt_ModifyWorldTransform(HDC h, const XFORM_ *x, DWORD mode)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->s.graphics != 2) return FALSE;
    gdi_xform t; if (x) t = { x->eM11, x->eM12, x->eM21, x->eM22, x->eDx, x->eDy };
    switch (mode) {
    case 1: dc->s.world = gdi_xform(); return TRUE;                                   /* MWT_IDENTITY */
    case 2: if (!x) return FALSE; dc->s.world = mul(t, dc->s.world); return TRUE;      /* MWT_LEFTMULTIPLY */
    case 3: if (!x) return FALSE; dc->s.world = mul(dc->s.world, t); return TRUE;      /* MWT_RIGHTMULTIPLY */
    case 4: if (!x) return FALSE; dc->s.world = t; return TRUE;                        /* MWT_SET */
    }
    return FALSE;
}
static WINAPI BOOL tt_CombineTransform(XFORM_ *out, const XFORM_ *a, const XFORM_ *b)
{
    if (!out || !a || !b) return FALSE;
    gdi_xform r = mul({ a->eM11, a->eM12, a->eM21, a->eM22, a->eDx, a->eDy }, { b->eM11, b->eM12, b->eM21, b->eM22, b->eDx, b->eDy });
    *out = { (float)r.m11, (float)r.m12, (float)r.m21, (float)r.m22, (float)r.dx, (float)r.dy };
    return TRUE;
}

/* ---- device capabilities */
static int caps(gdi_dc *dc, int idx)
{
    tt_monitor *m = tt_wl_monitor(dc && dc->monitor < tt_wl_monitor_count() ? dc->monitor : 0);
    int w = m->emu_w ? m->emu_w : m->logical_w, h = m->emu_h ? m->emu_h : m->logical_h;
    int bpp = m->emu_bpp ? m->emu_bpp : 32;   /* the emulated mode's depth (DirectDraw), this process only */
    switch (idx) {
    case 0: return 0x4000;                                 /* DRIVERVERSION */
    case 2: return dc && dc->kind == 4 ? 5 : 1;            /* TECHNOLOGY: DT_RASDISPLAY, DT_METAFILE */
    case 4: return 527; case 6: return 296;                /* HORZSIZE/VERTSIZE (mm) */
    case 8: return w; case 10: return h;                   /* HORZRES/VERTRES */
    case 12: return dc && dc->kind == 0 && dc->surface && dc->surface->bpp == 1 && !dc->surface->dib ? 1 : bpp;   /* BITSPIXEL */
    case 14: return 1;                                     /* PLANES */
    case 16: return -1; case 18: return 5; case 20: return 7; case 22: return 1;   /* NUMBRUSHES, NUMPENS, NUMMARKERS, NUMFONTS */
    case 24: return bpp == 8 ? 20 : -1;                    /* NUMCOLORS: the static colours of a palette device */
    case 28: return 0xFF; case 30: return 0x1FF; case 32: return 0xFF; case 34: return 0xFF; case 36: return 0x7;   /* CURVE/LINE/POLYGONAL/TEXT/CLIPCAPS */
    case 38: return bpp == 8 ? 0x7F99 : 0x7E99;            /* RASTERCAPS (+ RC_PALETTE at 8 bpp): BITBLT, BITMAP64, GDI20, DI_BITMAP, DIBTODEV, BIGFONT, STRETCHBLT, FLOODFILL, STRETCHDIB */
    case 40: return 36; case 42: return 36; case 44: return 51;   /* ASPECTX/Y/XY */
    case 88: case 90: return 96;                           /* LOGPIXELSX/Y */
    case 104: return bpp == 8 ? 256 : 0; case 106: return 20; case 108: return bpp == 8 ? 18 : 24;   /* SIZEPALETTE, NUMRESERVED, COLORRES */
    case 116: return (m->refresh_mhz + 500) / 1000;        /* VREFRESH */
    case 117: return m->native_h; case 118: return m->native_w;   /* DESKTOPVERTRES/HORZRES */
    case 119: return 1;                                    /* BLTALIGNMENT */
    case 120: return 0x3;                                  /* SHADEBLENDCAPS: SB_CONST_ALPHA | SB_PIXEL_ALPHA */
    case 121: return 0x13;                                 /* COLORMGMTCAPS */
    }
    return 0;
}
/* an invalid or NULL DC answers 0, as on Windows */
static WINAPI int tt_GetDeviceCaps(HDC h, int idx) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? caps(dc, idx) : 0; }

/* ------------------------------------------------------------------ drawing views and the span painter */

/* the 32 bpp shadow of a bitmap of another depth; only 'shadow_valid' holds its pixels */
struct shadow_buf {   /* malloc'd, not zero-filled: only shadow_valid is ever read */
    uint32_t *px = nullptr; size_t n = 0;
    ~shadow_buf() { free(px); }
    bool reserve(unsigned long long want)
    {
        if (want <= n) return true;
        if (want > SIZE_MAX / sizeof(uint32_t)) return false;
        uint32_t *p = (uint32_t *)malloc((size_t)want * sizeof(uint32_t));
        if (!p) return false;
        free(px); px = p; n = (size_t)want;
        return true;
    }
};
static thread_local shadow_buf shadow;
static thread_local RECT shadow_valid;
bool gdi_begin(gdi_dc *dc, gdi_view *v, const RECT *need, bool overwrite)
{
    if (!dc || dc->kind == 3 || dc->kind == 4) return false;
    gdi_bitmap *b = dc->surface;
    if (!b || !b->top || b->w <= 0 || b->h <= 0) return false;
    if (b->bpp == 32) { v->px = (uint32_t *)b->top; v->pitch = b->pitch / 4; v->w = b->w; v->h = b->h; return true; }
    /* a monochrome bitmap too big for a 32 bpp copy draws nothing (it aborted the process) */
    if (!shadow.reserve((unsigned long long)b->w * b->h)) return false;
    RECT r = { 0, 0, b->w, b->h };
    if (need) { r.left = std::max<LONG>(need->left, 0); r.top = std::max<LONG>(need->top, 0); r.right = std::min<LONG>(need->right, b->w); r.bottom = std::min<LONG>(need->bottom, b->h); }
    if (r.right < r.left) r.right = r.left;
    if (r.bottom < r.top) r.bottom = r.top;
    shadow_valid = r;
    if (r.right > r.left && !overwrite) bitmap_to32(b, r.left, r.top, r.right - r.left, r.bottom - r.top, shadow.px + (size_t)r.top * b->w + r.left, b->w);
    v->px = shadow.px; v->pitch = b->w; v->w = b->w; v->h = b->h;
    return true;
}
void gdi_end(gdi_dc *dc, const RECT *changed)
{
    gdi_bitmap *b = dc->surface;
    RECT r = changed ? *changed : RECT{ 0, 0, b->w, b->h };
    if (b->bpp != 32) {   /* only what gdi_begin converted goes back */
        r.left = std::max(r.left, shadow_valid.left); r.top = std::max(r.top, shadow_valid.top);
        r.right = std::min(r.right, shadow_valid.right); r.bottom = std::min(r.bottom, shadow_valid.bottom);
    }
    r.left = std::max<LONG>(r.left, 0); r.top = std::max<LONG>(r.top, 0); r.right = std::min<LONG>(r.right, b->w); r.bottom = std::min<LONG>(r.bottom, b->h);
    if (r.left >= r.right || r.top >= r.bottom) return;
    if (b->bpp != 32 && shadow.n >= (unsigned long long)b->w * b->h)
        bitmap_from32(b, r.left, r.top, r.right - r.left, r.bottom - r.top, shadow.px + (size_t)r.top * b->w + r.left, b->w);
    gdi_touched(dc, &r);
}
/* surface pixels changed without a view: presentation and SetBoundsRect */
void gdi_touched(gdi_dc *dc, const RECT *changed)
{
    gdi_bitmap *b = dc->surface;
    RECT r = *changed;
    r.left = std::max<LONG>(r.left, 0); r.top = std::max<LONG>(r.top, 0); r.right = std::min<LONG>(r.right, b->w); r.bottom = std::min<LONG>(r.bottom, b->h);
    if (r.left >= r.right || r.top >= r.bottom) return;
    gdi_mark_dirty(dc, r.left, r.top, r.right, r.bottom);
    if (dc->track_bounds) {   /* what the clip region let through, as Windows accumulates it */
        pixman_region32_t clip; gdi_clip_region(dc, &clip);
        pixman_box32_t *e = pixman_region32_extents(&clip);
        r.left = std::max<LONG>(r.left, e->x1); r.top = std::max<LONG>(r.top, e->y1); r.right = std::min<LONG>(r.right, e->x2); r.bottom = std::min<LONG>(r.bottom, e->y2);
        pixman_region32_fini(&clip);
        if (r.left >= r.right || r.top >= r.bottom) return;
        RECT d = { r.left - dc->origin.x, r.top - dc->origin.y, r.right - dc->origin.x, r.bottom - dc->origin.y };
        if (dc->bounds.left >= dc->bounds.right) dc->bounds = d;
        else { dc->bounds.left = std::min(dc->bounds.left, d.left); dc->bounds.top = std::min(dc->bounds.top, d.top); dc->bounds.right = std::max(dc->bounds.right, d.right); dc->bounds.bottom = std::max(dc->bounds.bottom, d.bottom); }
    }
}
void gdi_mark_dirty(gdi_dc *dc, int x0, int y0, int x1, int y1)
{
    if (!dc->surface || !dc->surface->window_surface) return;
    /* only what the DC can reach changed (a BeginPaint DC: the update region); the damage sent to the
     * compositor stays as small as the paint */
    x0 = std::max<int>(x0, dc->origin.x + dc->vis.left); y0 = std::max<int>(y0, dc->origin.y + dc->vis.top);
    x1 = std::min<int>(x1, dc->origin.x + dc->vis.right); y1 = std::min<int>(y1, dc->origin.y + dc->vis.bottom);
    if (dc->visrgn) {
        pixman_box32_t *e = pixman_region32_extents(dc->visrgn);
        x0 = std::max(x0, e->x1); y0 = std::max(y0, e->y1); x1 = std::min(x1, e->x2); y1 = std::min(y1, e->y2);
    }
    if (x0 >= x1 || y0 >= y1) return;
    if (!dc->has_dirty) { dc->dirty = { x0, y0, x1, y1 }; dc->has_dirty = true; return; }
    dc->dirty.left = std::min<LONG>(dc->dirty.left, x0); dc->dirty.top = std::min<LONG>(dc->dirty.top, y0);
    dc->dirty.right = std::max<LONG>(dc->dirty.right, x1); dc->dirty.bottom = std::max<LONG>(dc->dirty.bottom, y1);
}
void gdi_clip_region(gdi_dc *dc, pixman_region32_t *out)
{
    int sw = dc->surface ? dc->surface->w : 0, sh = dc->surface ? dc->surface->h : 0;
    int x0 = std::max<int>(0, dc->origin.x + dc->vis.left), y0 = std::max<int>(0, dc->origin.y + dc->vis.top);
    int x1 = std::min<int>(sw, dc->origin.x + dc->vis.right), y1 = std::min<int>(sh, dc->origin.y + dc->vis.bottom);
    pixman_region32_init_rect(out, x0, y0, (unsigned)std::max(0, x1 - x0), (unsigned)std::max(0, y1 - y0));
    if (dc->visrgn) pixman_region32_intersect(out, out, dc->visrgn);   /* window DCs: children, siblings, the update region */
    if (dc->s.clip) {
        pixman_region32_t c;
        pixman_region32_init(&c);
        pixman_region32_copy(&c, &dc->s.clip->r);
        pixman_region32_translate(&c, dc->origin.x, dc->origin.y);
        pixman_region32_intersect(out, out, &c);
        pixman_region32_fini(&c);
    }
}
static inline uint32_t rop2(int r, uint32_t p, uint32_t d)
{
    switch (r) {
    case 13: return p;
    case 1: return 0;
    case 16: return 0xFFFFFFFF;
    case 11: return d;
    case 7: return p ^ d;
    case 6: return ~d;
    }
    unsigned t = (unsigned)(r - 1);
    uint32_t o = 0;
    if (t & 1) o |= ~p & ~d;
    if (t & 2) o |= ~p & d;
    if (t & 4) o |= p & ~d;
    if (t & 8) o |= p & d;
    return o;   /* all 32 bits, alpha too, as Windows' DIB engine */
}
static const uint8_t hatches[6][8] = {
    { 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00 },   /* HS_HORIZONTAL */
    { 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08 },   /* HS_VERTICAL */
    { 0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01 },   /* HS_FDIAGONAL */
    { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80 },   /* HS_BDIAGONAL */
    { 0x08, 0x08, 0x08, 0xFF, 0x08, 0x08, 0x08, 0x08 },   /* HS_CROSS */
    { 0x81, 0x42, 0x24, 0x18, 0x18, 0x24, 0x42, 0x81 },   /* HS_DIAGCROSS */
};
/* the brush colour at a surface pixel; false where a hatch background is transparent */
static inline bool brush_px(const gdi_paint *p, int x, int y, uint32_t *out)
{
    if (p->solid) { *out = p->color; return true; }
    const gdi_brush *b = p->brush;
    int px = x - p->org_x, py = y - p->org_y;
    if (b->style == 2) {
        int hx = ((px % 8) + 8) % 8, hy = ((py % 8) + 8) % 8;
        if ((hatches[b->hatch][hy] >> (7 - hx)) & 1) { *out = p->fg; return true; }
        if (p->bg_transparent) return false;
        *out = p->bg; return true;
    }
    int bx = ((px % b->pw) + b->pw) % b->pw, by = ((py % b->ph) + b->ph) % b->ph;
    uint32_t v = b->pattern[(size_t)by * b->pw + bx];
    *out = b->mono ? (v ? p->bg : p->fg) : v & 0xFFFFFF;
    return true;
}
bool gdi_brush_paint(gdi_dc *dc, gdi_paint *p)
{
    gdi_brush *b = static_cast<gdi_brush *>(gdi_get(dc->s.brush, G_BRUSH));
    if (!b || b->style == 1) return false;
    *p = gdi_paint();
    p->rop2 = dc->s.rop2;
    p->org_x = dc->origin.x + dc->s.brush_org.x; p->org_y = dc->origin.y + dc->s.brush_org.y;
    if (b->handle == stock[18]) { p->color = gdi_dc_pixel(dc, dc->s.dc_brush, true); return true; }
    if (b->style == 0) { p->color = gdi_dc_pixel(dc, b->color, true); return true; }
    if (b->style != 2 && (b->pw <= 0 || b->ph <= 0)) return false;
    p->solid = false; p->brush = b;
    p->fg = gdi_dc_pixel(dc, b->style == 2 ? b->color : dc->s.text, true);
    p->bg = gdi_dc_pixel(dc, dc->s.bk, false);
    if (b->mono && dc->surface && dc->surface->bpp == 1) { p->fg = dc->surface->pal[0] & 0xFFFFFF; p->bg = dc->surface->pal[1] & 0xFFFFFF; }   /* a mono pattern on a mono bitmap: its bits */
    p->bg_transparent = b->style == 2 && dc->s.bkmode == 1;
    return true;
}
bool gdi_pen_paint(gdi_dc *dc, gdi_paint *p)
{
    gdi_pen *pen = static_cast<gdi_pen *>(gdi_get(dc->s.pen, G_PEN));
    if (!pen || (pen->style & 0xF) == 5) return false;
    *p = gdi_paint();
    p->rop2 = dc->s.rop2;
    p->color = gdi_dc_pixel(dc, pen->handle == stock[19] ? dc->s.dc_pen : pen->color, true);
    return true;
}
static void paint_span(gdi_view *v, const gdi_paint *p, int y, int x0, int x1)
{
    uint32_t *row = v->px + (long)y * v->pitch;
    if (p->solid && p->rop2 == 13) { for (int x = x0; x < x1; x++) row[x] = p->color; return; }
    for (int x = x0; x < x1; x++) {
        uint32_t c;
        if (!brush_px(p, x, y, &c)) continue;
        row[x] = rop2(p->rop2, c, row[x]);
    }
}
void gdi_paint_box(gdi_view *v, pixman_region32_t *clip, const gdi_paint *p, int x0, int y0, int x1, int y1)
{
    if (x0 >= x1 || y0 >= y1) return;
    int n; pixman_box32_t *b = pixman_region32_rectangles(clip, &n);
    for (int i = 0; i < n; i++) {
        int bx0 = std::max(x0, b[i].x1), by0 = std::max(y0, b[i].y1), bx1 = std::min(x1, b[i].x2), by1 = std::min(y1, b[i].y2);
        for (int y = by0; y < by1; y++) paint_span(v, p, y, bx0, bx1);
    }
}
void gdi_paint_mask(gdi_view *v, pixman_region32_t *clip, const gdi_paint *p, const uint8_t *mask, long ms, int mx, int my, int mw, int mh)
{
    int n; pixman_box32_t *b = pixman_region32_rectangles(clip, &n);
    for (int i = 0; i < n; i++) {
        int bx0 = std::max(mx, b[i].x1), by0 = std::max(my, b[i].y1), bx1 = std::min(mx + mw, b[i].x2), by1 = std::min(my + mh, b[i].y2);
        for (int y = by0; y < by1; y++) {
            const uint8_t *m = mask + (long)(y - my) * ms - mx;
            uint32_t *row = v->px + (long)y * v->pitch;
            for (int x = bx0; x < bx1; x++) {
                if (m[x] < 128) continue;
                uint32_t c;
                if (!brush_px(p, x, y, &c)) continue;
                row[x] = rop2(p->rop2, c, row[x]);
            }
        }
    }
}
void gdi_paint_pixel(gdi_view *v, pixman_region32_t *clip, const gdi_paint *p, int x, int y)
{
    if (!pixman_region32_contains_point(clip, x, y, nullptr)) return;
    uint32_t c;
    if (!brush_px(p, x, y, &c)) return;
    uint32_t *px = v->px + (long)y * v->pitch + x;
    *px = rop2(p->rop2, c, *px);
}

/* ------------------------------------------------------------------ SelectObject */

static void attach_bitmap(gdi_dc *dc, gdi_bitmap *b)
{
    if (dc->surface && dc->surface != default_bitmap) { dc->surface->in_dc = nullptr; deselect(dc->surface); }
    dc->surface = b;
    if (b != default_bitmap) { b->in_dc = dc; b->selected++; }
    dc->s.bitmap = b->handle;
    set_vis(dc);
}
static WINAPI int tt_SelectClipRgn(HDC h, HGDIOBJ rgn);
static WINAPI HGDIOBJ tt_SelectObject(HDC h, HGDIOBJ obj)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    gdi_obj *o = gdi_get(obj);
    if (!dc || !o) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (dc->mf) tt_mf_select(dc, obj, o);
    HGDIOBJ *slot = nullptr;
    switch (o->type) {
    case G_PEN: case G_EXTPEN: slot = &dc->s.pen; break;
    case G_BRUSH: slot = &dc->s.brush; break;
    case G_FONT: slot = &dc->s.font; break;
    case G_REGION: return (HGDIOBJ)(intptr_t)tt_SelectClipRgn(h, obj);
    case G_BITMAP: {
        gdi_bitmap *b = static_cast<gdi_bitmap *>(o);
        if (dc->kind != 0) return nullptr;
        if (b->in_dc && b->in_dc != dc) return nullptr;   /* a bitmap is in one DC at a time */
        if (b->window_surface) return nullptr;
        HGDIOBJ old = dc->s.bitmap;
        if (b != dc->surface) attach_bitmap(dc, b);
        return old;
    }
    default: return nullptr;
    }
    HGDIOBJ old = *slot;
    if (old == obj) return old;
    o->selected++;
    *slot = obj;
    deselect(gdi_get(old));
    return old;
}
static WINAPI HGDIOBJ tt_GetCurrentObject(HDC h, UINT type)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return nullptr;
    switch (type) {
    case G_PEN: case G_EXTPEN: return dc->s.pen;
    case G_BRUSH: return dc->s.brush;
    case G_FONT: return dc->s.font;
    case G_PAL: return dc->s.palette;
    case G_BITMAP: return dc->kind == 0 ? dc->s.bitmap : nullptr;
    }
    return nullptr;
}
static WINAPI HGDIOBJ tt_SelectPalette(HDC h, HGDIOBJ pal, BOOL bg)
{
    (void)bg;
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    gdi_obj *p = gdi_get(pal, G_PAL);
    if (!dc || !p) return nullptr;
    if (dc->mf) tt_mf_select(dc, pal, p);
    HGDIOBJ old = dc->s.palette;
    p->selected++; dc->s.palette = pal; deselect(gdi_get(old));
    return old;
}
static WINAPI UINT tt_RealizePalette(HDC h) { return gdi_get_dc(h) ? 0 : (UINT)-1; }   /* 32 bpp: nothing to realise */
/* a true colour display has no system palette (0 entries), but Windows fills in the static colours
 * (the first and last ten of the default palette, black between): 8 bit games copy them */
static WINAPI UINT tt_GetSystemPaletteEntries(HDC h, UINT start, UINT n, DWORD *out)
{
    ensure_stock();
    gdi_guard g;
    (void)h;   /* filled in for any handle, as Windows does */
    gdi_palette *def = static_cast<gdi_palette *>(gdi_get(stock[15], G_PAL));
    if (out && def && def->entries.size() >= 20)
        for (UINT i = 0; i < n && start + i < 256 && start + i >= start; i++) {
            UINT k = start + i;
            out[i] = k < 10 ? def->entries[k] & 0xFFFFFF : k >= 246 ? def->entries[k - 236] & 0xFFFFFF : 0;
        }
    return 0;
}
static WINAPI UINT tt_GetSystemPaletteUse(HDC h) { (void)h; return 1; /* SYSPAL_STATIC */ }
static WINAPI COLORREF tt_GetNearestColor(HDC h, COLORREF c)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0xFFFFFFFF;
    uint32_t px = gdi_dc_pixel(dc, c, false);
    if (dc->surface && dc->surface->bpp <= 8 && dc->surface->ncolors) px = bitmap_repr(dc->surface, px);   /* what the bitmap can hold */
    return gdi_colorref(px);
}

/* ------------------------------------------------------------------ the scanline rasteriser */

void gdi_rasterize(const double *x, const double *y, const int *counts, int npolys, bool winding, gdi_span_fn fn, void *ctx, double clip_y0, double clip_y1)
{
    struct edge { double x0, y0, x1, y1; int dir; };
    std::vector<edge> edges;
    double ymin = 1e300, ymax = -1e300;
    int base = 0;
    for (int p = 0; p < npolys; p++) {
        int n = counts[p];
        for (int i = 0; i < n; i++) {
            int j = i + 1 == n ? 0 : i + 1;
            double ax = x[base + i], ay = y[base + i], bx = x[base + j], by = y[base + j];
            if (ay == by) continue;
            edge e = ay < by ? edge{ ax, ay, bx, by, 1 } : edge{ bx, by, ax, ay, -1 };
            edges.push_back(e);
            ymin = std::min(ymin, e.y0); ymax = std::max(ymax, e.y1);
        }
        base += n;
    }
    if (edges.empty()) return;
    std::vector<std::pair<double, int>> xs;
    ymin = std::max(ymin, std::max(clip_y0, -(double)(1 << 27))); ymax = std::min(ymax, std::min(clip_y1, (double)(1 << 27)));
    /* wholly outside the clip rows (or NaN): nothing to do. A polygon at or below device row 2^31
     * kept ymin there, its first row became INT_MIN and 2^31 rows ran under the GDI lock. */
    if (!(ymin < ymax)) return;
    for (int py = (int)ceil(ymin - 0.5); py + 0.5 < ymax; py++) {
        double cy = py + 0.5;
        xs.clear();
        for (const edge &e : edges)
            if (cy >= e.y0 && cy < e.y1) xs.push_back({ e.x0 + (cy - e.y0) * (e.x1 - e.x0) / (e.y1 - e.y0), e.dir });
        std::sort(xs.begin(), xs.end());
        int wind = 0;
        for (size_t i = 0; i + 1 < xs.size(); i++) {
            wind += xs[i].second;
            bool in = winding ? wind != 0 : (i % 2) == 0;
            if (!in) continue;
            double fx0 = std::max(-(double)(1 << 27), std::min((double)(1 << 27), xs[i].first)), fx1 = std::max(-(double)(1 << 27), std::min((double)(1 << 27), xs[i + 1].first));
            int x0 = (int)ceil(fx0 - 0.5), x1 = (int)ceil(fx1 - 0.5);
            if (x1 > x0) fn(ctx, py, x0, x1);
        }
    }
}
void gdi_ellipse_spans(double x0, double y0, double x1, double y1, gdi_span_fn fn, void *ctx)
{
    double cx = (x0 + x1) / 2, cy = (y0 + y1) / 2, rx = (x1 - x0) / 2, ry = (y1 - y0) / 2;
    if (rx <= 0 || ry <= 0) return;
    double lim = (double)(1 << 27);   /* Windows' coordinate space */
    for (int py = (int)ceil(std::max(y0, -lim) - 0.5); py + 0.5 < std::min(y1, lim); py++) {
        double t = (py + 0.5 - cy) / ry;
        if (t <= -1 || t >= 1) continue;
        double hw = rx * sqrt(1 - t * t);
        int a = (int)ceil(std::max(cx - hw, -lim) - 0.5), b = (int)ceil(std::min(cx + hw, lim) - 0.5);
        if (b > a) fn(ctx, py, a, b);
    }
}
static void push_span(void *ctx, int y, int x0, int x1) { ((std::vector<pixman_box32_t> *)ctx)->push_back({ x0, y, x1, y + 1 }); }
void gdi_region_from_spans(pixman_region32_t *r, const std::vector<pixman_box32_t> &spans)
{
    pixman_region32_fini(r);
    if (spans.empty()) { pixman_region32_init(r); return; }
    pixman_region32_init_rects(r, spans.data(), (int)spans.size());
}

/* ------------------------------------------------------------------ regions */

static gdi_region *new_region() { ensure_stock(); gdi_region *r = new gdi_region(); r->type = G_REGION; return r; }
static int region_type(const pixman_region32_t *r)
{
    int n = pixman_region32_n_rects((pixman_region32_t *)r);
    return n == 0 ? 1 /* NULLREGION */ : n == 1 ? 2 /* SIMPLEREGION */ : 3 /* COMPLEXREGION */;
}
static gdi_region *get_region(HGDIOBJ h) { return static_cast<gdi_region *>(gdi_get(h, G_REGION)); }
static WINAPI HGDIOBJ tt_CreateRectRgn(int l, int t, int r, int b)
{
    gdi_region *g = new_region();
    if (l > r) std::swap(l, r);
    if (t > b) std::swap(t, b);
    if (r > l && b > t) pixman_region32_init_rect(&g->r, l, t, (unsigned)(r - l), (unsigned)(b - t));
    return gdi_add(g);
}
static WINAPI HGDIOBJ tt_CreateRectRgnIndirect(const RECT *r) { return r ? tt_CreateRectRgn(r->left, r->top, r->right, r->bottom) : nullptr; }
/* a region of one rectangle per row: more rows than this fail instead of exhausting memory */
static bool region_rows_ok(long long t, long long b)
{
    if ((b > t ? b - t : t - b) <= (1 << 22)) return true;
    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return false;
}
/* the same for polygons: the rows gdi_rasterize would visit (their y extent inside +-2^27) */
bool gdi_region_rows_ok(const double *y, size_t n)
{
    if (!n) return true;
    double lo = y[0], hi = y[0];
    for (size_t i = 1; i < n; i++) { lo = std::min(lo, y[i]); hi = std::max(hi, y[i]); }
    lo = std::max(lo, -(double)(1 << 27)); hi = std::min(hi, (double)(1 << 27));
    if (!(hi - lo > (1 << 22))) return true;
    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return false;
}
static WINAPI HGDIOBJ tt_CreateEllipticRgn(int l, int t, int r, int b)
{
    if (!region_rows_ok(t, b)) return nullptr;
    gdi_region *g = new_region();
    std::vector<pixman_box32_t> spans;
    gdi_ellipse_spans(std::min(l, r), std::min(t, b), std::max(l, r), std::max(t, b), push_span, &spans);
    gdi_region_from_spans(&g->r, spans);
    return gdi_add(g);
}
static WINAPI HGDIOBJ tt_CreateEllipticRgnIndirect(const RECT *r) { return r ? tt_CreateEllipticRgn(r->left, r->top, r->right, r->bottom) : nullptr; }
static WINAPI HGDIOBJ tt_CreateRoundRectRgn(int l, int t, int r, int b, int ew, int eh)
{
    if (l > r) std::swap(l, r);
    if (t > b) std::swap(t, b);
    if ((long long)r - l > INT_MAX || (long long)b - t > INT_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (ew == INT_MIN) ew = INT_MAX;
    if (eh == INT_MIN) eh = INT_MAX;
    ew = std::min(abs(ew), r - l); eh = std::min(abs(eh), b - t);
    if (ew >= 2 && eh >= 2 && !region_rows_ok(0, eh)) return nullptr;
    gdi_region *g = new_region();
    std::vector<pixman_box32_t> spans;
    if (ew < 2 || eh < 2) { if (r > l && b > t) spans.push_back({ l, t, r, b }); }
    else {
        /* the corner ellipse's spans, split and moved apart */
        std::vector<pixman_box32_t> e;
        gdi_ellipse_spans(l, t, l + ew, t + eh, push_span, &e);
        int mid_y = t + eh / 2, dy = (b - t) - eh, dx = (r - l) - ew;
        for (pixman_box32_t s : e) {
            int cx = l + ew / 2;
            pixman_box32_t o = { s.x1, s.y1, s.x2 + dx, s.y2 };
            (void)cx;
            if (s.y1 >= mid_y) { o.y1 += dy; o.y2 += dy; }
            spans.push_back(o);
        }
        if (dy > 0) spans.push_back({ l, mid_y, r, mid_y + dy });
    }
    gdi_region_from_spans(&g->r, spans);
    return gdi_add(g);
}
static WINAPI HGDIOBJ tt_CreatePolyPolygonRgn(const POINT *pts, const INT *counts, int n, int mode)
{
    if (!pts || !counts || n <= 0) return nullptr;
    long long total = 0;
    for (int i = 0; i < n; i++) { if (counts[i] < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; } total += counts[i]; }
    if (total > (1 << 26)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    std::vector<double> x((size_t)total), y((size_t)total);
    bool outside = false;   /* points beyond Windows' 27-bit coordinate space give an empty region */
    for (long long i = 0; i < total; i++) {
        x[i] = pts[i].x; y[i] = pts[i].y;
        if (pts[i].x < -(1 << 27) || pts[i].x > (1 << 27) || pts[i].y < -(1 << 27) || pts[i].y > (1 << 27)) outside = true;
    }
    if (outside) return gdi_add(new_region());
    /* one box per row: a polygon of more rows than memory allows fails like the ellipse does
     * (a triangle 2^26 rows tall aborted with std::bad_alloc on i386) */
    if (!gdi_region_rows_ok(y.data(), y.size())) return nullptr;
    gdi_region *g = new_region();
    std::vector<pixman_box32_t> spans;
    gdi_rasterize(x.data(), y.data(), counts, n, mode == 2, push_span, &spans);
    gdi_region_from_spans(&g->r, spans);
    return gdi_add(g);
}
static WINAPI HGDIOBJ tt_CreatePolygonRgn(const POINT *pts, int n, int mode) { return tt_CreatePolyPolygonRgn(pts, &n, 1, mode); }
static WINAPI int tt_CombineRgn(HGDIOBJ hd, HGDIOBJ ha, HGDIOBJ hb, int mode)
{
    gdi_guard g;
    gdi_region *d = get_region(hd), *a = get_region(ha), *b = get_region(hb);
    if (!d || !a || (mode != 5 && !b)) return 0;
    switch (mode) {
    case 1: pixman_region32_intersect(&d->r, &a->r, &b->r); break;   /* RGN_AND */
    case 2: pixman_region32_union(&d->r, &a->r, &b->r); break;       /* RGN_OR */
    case 3: {                                                        /* RGN_XOR */
        pixman_region32_t u, i; pixman_region32_init(&u); pixman_region32_init(&i);
        pixman_region32_union(&u, &a->r, &b->r); pixman_region32_intersect(&i, &a->r, &b->r);
        pixman_region32_subtract(&d->r, &u, &i);
        pixman_region32_fini(&u); pixman_region32_fini(&i);
        break;
    }
    case 4: pixman_region32_subtract(&d->r, &a->r, &b->r); break;    /* RGN_DIFF */
    case 5: if (d != a) pixman_region32_copy(&d->r, &a->r); break;   /* RGN_COPY */
    default: return 0;
    }
    return region_type(&d->r);
}
static WINAPI BOOL tt_SetRectRgn(HGDIOBJ h, int l, int t, int r, int b)
{
    gdi_guard g; gdi_region *rg = get_region(h);
    if (!rg) return FALSE;
    if (l > r) std::swap(l, r);
    if (t > b) std::swap(t, b);
    pixman_region32_fini(&rg->r);
    if (r > l && b > t) pixman_region32_init_rect(&rg->r, l, t, (unsigned)(r - l), (unsigned)(b - t)); else pixman_region32_init(&rg->r);
    return TRUE;
}
static WINAPI int tt_OffsetRgn(HGDIOBJ h, int x, int y) { gdi_guard g; gdi_region *r = get_region(h); if (!r) return 0; pixman_region32_translate(&r->r, x, y); return region_type(&r->r); }
static WINAPI int tt_GetRgnBox(HGDIOBJ h, RECT *out)
{
    gdi_guard g; gdi_region *r = get_region(h);
    if (!r || !out) return 0;
    pixman_box32_t *e = pixman_region32_extents(&r->r);
    if (!pixman_region32_not_empty(&r->r)) *out = { 0, 0, 0, 0 };
    else *out = { e->x1, e->y1, e->x2, e->y2 };
    return region_type(&r->r);
}
static WINAPI BOOL tt_PtInRegion(HGDIOBJ h, int x, int y) { gdi_guard g; gdi_region *r = get_region(h); return r && pixman_region32_contains_point(&r->r, x, y, nullptr); }
static WINAPI BOOL tt_RectInRegion(HGDIOBJ h, const RECT *rc)
{
    gdi_guard g; gdi_region *r = get_region(h);
    if (!r || !rc) return FALSE;
    pixman_box32_t b = { std::min(rc->left, rc->right), std::min(rc->top, rc->bottom), std::max(rc->left, rc->right), std::max(rc->top, rc->bottom) };
    return pixman_region32_contains_rectangle(&r->r, &b) != PIXMAN_REGION_OUT;
}
static WINAPI BOOL tt_EqualRgn(HGDIOBJ a, HGDIOBJ b) { gdi_guard g; gdi_region *x = get_region(a), *y = get_region(b); return x && y && pixman_region32_equal(&x->r, &y->r); }
typedef struct { DWORD dwSize, iType, nCount, nRgnSize; RECT rcBound; } RGNDATAHEADER_;
static WINAPI DWORD tt_GetRegionData(HGDIOBJ h, DWORD size, void *out)
{
    gdi_guard g; gdi_region *r = get_region(h);
    if (!r) return 0;
    int n; pixman_box32_t *b = pixman_region32_rectangles(&r->r, &n);
    DWORD need = (DWORD)(sizeof(RGNDATAHEADER_) + n * sizeof(RECT));
    if (!out) return need;
    if (size < need) return 0;
    RGNDATAHEADER_ *hd = (RGNDATAHEADER_ *)out;
    hd->dwSize = sizeof *hd; hd->iType = 1; hd->nCount = (DWORD)n; hd->nRgnSize = (DWORD)(n * sizeof(RECT));
    pixman_box32_t *e = pixman_region32_extents(&r->r);
    hd->rcBound = n ? RECT{ e->x1, e->y1, e->x2, e->y2 } : RECT{ 0, 0, 0, 0 };
    RECT *rc = (RECT *)(hd + 1);
    for (int i = 0; i < n; i++) rc[i] = { b[i].x1, b[i].y1, b[i].x2, b[i].y2 };
    return need;
}
static WINAPI HGDIOBJ tt_ExtCreateRegion(const XFORM_ *x, DWORD size, const void *data)
{
    const RGNDATAHEADER_ *hd = (const RGNDATAHEADER_ *)data;
    if (!hd || size < sizeof *hd || hd->iType != 1) return nullptr;
    const RECT *rc = (const RECT *)((const uint8_t *)hd + hd->dwSize);
    gdi_region *g = new_region();
    std::vector<pixman_box32_t> boxes;
    for (DWORD i = 0; i < hd->nCount; i++) {
        RECT r = rc[i];
        if (x) { r.left = (LONG)rnd(r.left * x->eM11 + x->eDx); r.right = (LONG)rnd(r.right * x->eM11 + x->eDx); r.top = (LONG)rnd(r.top * x->eM22 + x->eDy); r.bottom = (LONG)rnd(r.bottom * x->eM22 + x->eDy); }
        if (r.left > r.right) std::swap(r.left, r.right);
        if (r.top > r.bottom) std::swap(r.top, r.bottom);
        if (r.right > r.left && r.bottom > r.top) boxes.push_back({ r.left, r.top, r.right, r.bottom });
    }
    pixman_region32_t tmp; pixman_region32_init(&tmp);
    for (pixman_box32_t &b : boxes) { pixman_region32_t one; pixman_region32_init_rect(&one, b.x1, b.y1, (unsigned)(b.x2 - b.x1), (unsigned)(b.y2 - b.y1)); pixman_region32_union(&tmp, &tmp, &one); pixman_region32_fini(&one); }
    pixman_region32_copy(&g->r, &tmp); pixman_region32_fini(&tmp);
    return gdi_add(g);
}

/* ------------------------------------------------------------------ clipping (application clip, device coordinates) */

static int clip_type(gdi_dc *dc)
{
    pixman_region32_t c; gdi_clip_region(dc, &c);
    int t = region_type(&c);
    pixman_region32_fini(&c);
    return t;
}
static WINAPI int tt_ExtSelectClipRgn(HDC h, HGDIOBJ rgn, int mode)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    gdi_region *r = get_region(rgn);
    if (!r) {
        if (mode != 5 /* RGN_COPY */) return 0;
        if (dc->s.clip) { delete dc->s.clip; dc->s.clip = nullptr; }
        return clip_type(dc);
    }
    if (!dc->s.clip) {
        if (mode == 5 || mode == 1 || mode == 2) { dc->s.clip = region_copy(r); if (mode == 1 || mode == 2) {} return clip_type(dc); }
        /* XOR/DIFF against "everything": start from the visible area */
        dc->s.clip = new gdi_region(); dc->s.clip->type = G_REGION;
        pixman_region32_init_rect(&dc->s.clip->r, dc->vis.left, dc->vis.top, (unsigned)(dc->vis.right - dc->vis.left), (unsigned)(dc->vis.bottom - dc->vis.top));
    }
    pixman_region32_t *c = &dc->s.clip->r;
    switch (mode) {
    case 1: pixman_region32_intersect(c, c, &r->r); break;
    case 2: pixman_region32_union(c, c, &r->r); break;
    case 3: { pixman_region32_t u, i; pixman_region32_init(&u); pixman_region32_init(&i); pixman_region32_union(&u, c, &r->r); pixman_region32_intersect(&i, c, &r->r); pixman_region32_subtract(c, &u, &i); pixman_region32_fini(&u); pixman_region32_fini(&i); break; }
    case 4: pixman_region32_subtract(c, c, &r->r); break;
    case 5: pixman_region32_copy(c, &r->r); break;
    default: return 0;
    }
    return clip_type(dc);
}
static WINAPI int tt_SelectClipRgn(HDC h, HGDIOBJ rgn) { return tt_ExtSelectClipRgn(h, rgn, 5); }
static int clip_rect_op(HDC h, int l, int t, int r, int b, bool exclude)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    if (dc->mf) tt_mf_rect(dc, exclude ? MF_EXCLUDE : MF_INTERSECT, l, t, r, b);
    RECT lr = { l, t, r, b }, d = gdi_rect_to_dev(dc, &lr);
    gdi_region tmp;
    if (d.right > d.left && d.bottom > d.top) pixman_region32_init_rect(&tmp.r, d.left, d.top, (unsigned)(d.right - d.left), (unsigned)(d.bottom - d.top));
    if (!dc->s.clip) {
        dc->s.clip = new gdi_region(); dc->s.clip->type = G_REGION;
        pixman_region32_init_rect(&dc->s.clip->r, dc->vis.left, dc->vis.top, (unsigned)(dc->vis.right - dc->vis.left), (unsigned)(dc->vis.bottom - dc->vis.top));
    }
    if (exclude) pixman_region32_subtract(&dc->s.clip->r, &dc->s.clip->r, &tmp.r);
    else pixman_region32_intersect(&dc->s.clip->r, &dc->s.clip->r, &tmp.r);
    return clip_type(dc);
}
static WINAPI int tt_IntersectClipRect(HDC h, int l, int t, int r, int b) { return clip_rect_op(h, l, t, r, b, false); }
static WINAPI int tt_ExcludeClipRect(HDC h, int l, int t, int r, int b) { return clip_rect_op(h, l, t, r, b, true); }
static WINAPI int tt_OffsetClipRgn(HDC h, int x, int y)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    if (dc->s.clip) { double sx = gdi_scale_x(dc), sy = gdi_scale_y(dc); pixman_region32_translate(&dc->s.clip->r, (int)rnd(x * sx), (int)rnd(y * sy)); }
    return clip_type(dc);
}
static WINAPI int tt_GetClipBox(HDC h, RECT *out)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !out) return 0;
    pixman_region32_t c; gdi_clip_region(dc, &c);
    int t = region_type(&c);
    pixman_box32_t *e = pixman_region32_extents(&c);
    if (t == 1) *out = { 0, 0, 0, 0 };
    else {   /* back to logical coordinates */
        double x0, y0, x1, y1;
        gdi_dp_to_lp(dc, e->x1 - dc->origin.x, e->y1 - dc->origin.y, &x0, &y0);
        gdi_dp_to_lp(dc, e->x2 - dc->origin.x, e->y2 - dc->origin.y, &x1, &y1);
        *out = { (LONG)rnd(std::min(x0, x1)), (LONG)rnd(std::min(y0, y1)), (LONG)rnd(std::max(x0, x1)), (LONG)rnd(std::max(y0, y1)) };
    }
    pixman_region32_fini(&c);
    return t;
}
static WINAPI int tt_GetClipRgn(HDC h, HGDIOBJ rgn)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h); gdi_region *r = get_region(rgn);
    if (!dc || !r) return -1;
    if (!dc->s.clip) return 0;
    pixman_region32_copy(&r->r, &dc->s.clip->r);
    return 1;
}
static WINAPI int tt_GetRandomRgn(HDC h, HGDIOBJ rgn, INT which)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h); gdi_region *r = get_region(rgn);
    if (!dc || !r) return -1;
    if (which == 4 /* SYSRGN: the visible area in screen coordinates */) {
        pixman_region32_fini(&r->r);
        pixman_region32_init_rect(&r->r, dc->vis.left, dc->vis.top, (unsigned)(dc->vis.right - dc->vis.left), (unsigned)(dc->vis.bottom - dc->vis.top));
        return 1;
    }
    if (!dc->s.clip) return 0;
    pixman_region32_copy(&r->r, &dc->s.clip->r);
    return 1;
}
static WINAPI int tt_GetMetaRgn(HDC h, HGDIOBJ rgn) { (void)h; (void)rgn; return 0; }
static WINAPI int tt_SetMetaRgn(HDC h) { return clip_type(gdi_get_dc(h)); }
static WINAPI BOOL tt_PtVisible(HDC h, int x, int y)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return -1;
    double dx, dy; gdi_lp_to_dp(dc, x, y, &dx, &dy);
    pixman_region32_t c; gdi_clip_region(dc, &c);
    BOOL in = pixman_region32_contains_point(&c, (int)rnd(dx) + dc->origin.x, (int)rnd(dy) + dc->origin.y, nullptr);
    pixman_region32_fini(&c);
    return in;
}
static WINAPI BOOL tt_RectVisible(HDC h, const RECT *lr)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !lr) return FALSE;
    RECT d = gdi_rect_to_dev(dc, lr);
    pixman_box32_t b = { d.left + dc->origin.x, d.top + dc->origin.y, d.right + dc->origin.x, d.bottom + dc->origin.y };
    pixman_region32_t c; gdi_clip_region(dc, &c);
    BOOL in = b.x2 > b.x1 && b.y2 > b.y1 && pixman_region32_contains_rectangle(&c, &b) != PIXMAN_REGION_OUT;
    pixman_region32_fini(&c);
    return in;
}

/* ------------------------------------------------------------------ window surfaces and window DCs */

namespace {
struct surface_entry { HWND top; gdi_bitmap *bmp; RECT pending; bool has_pending; uint64_t since; };   /* damage not presented yet, since when */
std::vector<surface_entry> surfaces;
std::vector<std::pair<HWND, HDC>> own_dcs;   /* CS_OWNDC / CS_CLASSDC windows keep their DC */
}
static tt_window *toplevel_of(tt_window *w)
{
    for (int i = 0; w && i < 64; i++) {
        if (w->overlay && !tt_is_child(w)) { tt_window *o = tt_window_get(w->owner); if (!o) return w; w = o; continue; }   /* menus draw into their owner's surface */
        if (!tt_is_child(w) || !w->parent) return w;
        tt_window *p = tt_window_get(w->parent);
        if (!p) return w;
        w = p;
    }
    return w;
}
static void client_size(tt_window *w, int *cw, int *ch)
{
    *cw = std::max<LONG>(0, w->client.right - w->client.left);
    *ch = std::max<LONG>(0, w->client.bottom - w->client.top);
}
gdi_bitmap *gdi_window_surface(tt_window *top, bool create)
{
    gdi_guard g;
    RECT sr; tt_window_surface_rect(top, &sr);   /* client area plus menu bar and scroll bars */
    int cw = sr.right - sr.left, ch = sr.bottom - sr.top;
    if (cw < 1) cw = 1;
    if (ch < 1) ch = 1;
    for (surface_entry &e : surfaces) {
        if (e.top != top->hwnd) continue;
        gdi_bitmap *b = e.bmp;
        if (b->w != cw || b->h != ch) {   /* resized: keep what overlaps */
            int stride; size_t n;
            uint8_t *m = bitmap_size(cw, ch, 32, &stride, &n) ? (uint8_t *)calloc(1, n) : nullptr;
            if (!m) return b;   /* too big: keep the old surface (drawing is clipped to it) */
            for (int y = 0; y < std::min(ch, b->h); y++) memcpy(m + (long)y * stride, b->top + (long)y * b->pitch, (size_t)std::min(cw, b->w) * 4);
            free(b->mem);
            b->mem = b->top = m; b->w = cw; b->h = ch; b->stride = b->pitch = stride;
        }
        return b;
    }
    if (!create) return nullptr;
    gdi_bitmap *b = new_bitmap(cw, ch, 32);
    if (!b) b = new_bitmap(1, 1, 32);   /* a window too big for a surface: drawing is clipped away */
    b->window_surface = true; b->stock = true;
    uint32_t *px = (uint32_t *)b->top;
    for (long i = 0; i < (long)b->w * b->h; i++) px[i] = 0xFFFFFF;   /* a new window is white until painted (the 1x1 fallback too: review 87 R1) */
    surfaces.push_back({ top->hwnd, b, {}, false, 0 });
    return b;
}
void gdi_window_destroyed(tt_window *w);
extern "C++" void tt_gdi_window_destroyed(tt_window *w) { gdi_window_destroyed(w); }
void gdi_window_destroyed(tt_window *w)
{
    gdi_guard g;
    for (size_t i = 0; i < own_dcs.size(); i++) if (own_dcs[i].first == w->hwnd) { if (gdi_dc *dc = gdi_get_dc(own_dcs[i].second)) dc_free(dc); own_dcs.erase(own_dcs.begin() + (long)i); break; }
    for (size_t i = 0; i < surfaces.size(); i++) if (surfaces[i].top == w->hwnd) {
        /* a DC another thread got before the window went (GetDCEx, not yet released) draws into nothing from now
         * on (bug: it kept the freed surface; GetClipBox read it, tests/repaint.c's update race under make asan) */
        for (gdi_obj *o : table)
            if (o && o->type == G_DC && static_cast<gdi_dc *>(o)->surface == surfaces[i].bmp) static_cast<gdi_dc *>(o)->surface = default_bitmap;
        free(surfaces[i].bmp->mem); delete surfaces[i].bmp; surfaces.erase(surfaces.begin() + (long)i); break;
    }
}
/* point a window DC at the window's place in its toplevel's surface, clipped as Windows clips it:
 * inside the ancestors' client areas, without the children (DCX_CLIPCHILDREN) and the siblings above
 * (DCX_CLIPSIBLINGS) */
enum { DCX_WINDOW_ = 0x1, DCX_CLIPCHILDREN_ = 0x8, DCX_CLIPSIBLINGS_ = 0x10, DCX_EXCLUDERGN_ = 0x40, DCX_INTERSECTRGN_ = 0x80,
       DCX_INTERSECTUPDATE_ = 0x200, DCX_USESTYLE_ = 0x10000 };
static bool place_window_dc(gdi_dc *dc, DWORD flags)
{
    tt_window *w = tt_window_get(dc->hwnd);
    if (!w) return false;
    tt_window *top = toplevel_of(w);
    dc->surface = gdi_window_surface(top, true);
    RECT sr; tt_window_surface_rect(top, &sr);
    LONG cx, cy; tt_window_client_origin(w, &cx, &cy);   /* screen coordinates, through every ancestor */
    int cw, ch; client_size(w, &cw, &ch);
    if (dc->whole_window) {
        dc->origin = { cx - w->client.left - sr.left, cy - w->client.top - sr.top };
        dc->vis = { 0, 0, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top };
    } else {
        dc->origin = { cx - sr.left, cy - sr.top };
        dc->vis = { 0, 0, cw, ch };
    }
    if (flags & DCX_USESTYLE_) {
        flags &= ~(DWORD)(DCX_CLIPCHILDREN_ | DCX_CLIPSIBLINGS_);
        if (w->style & 0x04000000 /* WS_CLIPSIBLINGS */) flags |= DCX_CLIPSIBLINGS_;
        if (!dc->whole_window && (w->style & 0x02000000 /* WS_CLIPCHILDREN */)) flags |= DCX_CLIPCHILDREN_;
    }
    if (!dc->visrgn) { dc->visrgn = new pixman_region32_t; pixman_region32_init(dc->visrgn); }
    pixman_region32_fini(dc->visrgn);
    if (w->overlay && !tt_is_child(w)) {   /* a menu drawn into its owner's surface: its own rectangle */
        pixman_region32_init_rect(dc->visrgn, dc->origin.x + dc->vis.left, dc->origin.y + dc->vis.top, (unsigned)std::max(0L, (long)(dc->vis.right - dc->vis.left)), (unsigned)std::max(0L, (long)(dc->vis.bottom - dc->vis.top)));
    } else tt_window_visible_region(w, dc->whole_window, flags & DCX_CLIPCHILDREN_, flags & DCX_CLIPSIBLINGS_, dc->visrgn);
    /* a window UpdateLayeredWindow shows has no surface to paint on: drawing into it (WM_PAINT, GetDC) does
     * not show, as on Windows (bug, topic 99: a WM_PAINT painted over the picture it had been handed) */
    if (top->lw_state == 2 && (top->exstyle & 0x80000 /* WS_EX_LAYERED */) && !top->ulw_drawing) pixman_region32_clear(dc->visrgn);
    if ((flags & DCX_INTERSECTUPDATE_) && !dc->whole_window) {   /* the update region (client coordinates) */
        pixman_region32_t u; pixman_region32_init(&u);
        tt_window_copy_update(w, &u);   /* not w->update itself: user32 changes and frees it under its lock */
        pixman_region32_translate(&u, dc->origin.x, dc->origin.y);
        pixman_region32_intersect(dc->visrgn, dc->visrgn, &u);
        pixman_region32_fini(&u);
    }
    return true;
}
/* Presentation. A window DC's drawing reaches the screen when it is released, but not while user32
 * paints a batch (the WM_PAINTs a thread retrieves one after the other, RDW_UPDATENOW, UpdateWindow):
 * then the damage collects per toplevel and goes out once, when the batch ends. Like DWM, which
 * composes finished frames, the screen never shows a parent erased and drawn over its children before
 * they paint again. A batch that runs longer than a frame presents anyway. */
static __thread int defer_depth;
static uint64_t mono_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000; }
static void flush_surface(surface_entry &e)
{
    if (!e.has_pending) return;
    e.has_pending = false;
    tt_window *top = tt_window_get(e.top);
    if (!top) return;
    gdi_bitmap *b = e.bmp;
    if (!top->wl) {   /* a child of another process's window: its frames go there (xembed.cpp) */
        tt_xembed_present(top->hwnd, (const uint32_t *)b->top, b->w, b->h, b->pitch / 4, &e.pending);
        return;
    }
    if (tt_debug > 1) TT_TRACE("present %p %dx%d dirty %ld,%ld-%ld,%ld\n", top->hwnd, b->w, b->h, (long)e.pending.left, (long)e.pending.top, (long)e.pending.right, (long)e.pending.bottom);
    tt_wl_present_surface(top->wl, (const uint32_t *)b->top, b->w, b->h, b->pitch / 4, &e.pending);
}
static void present(gdi_dc *dc)
{
    if (!dc->has_dirty || !dc->surface || !dc->surface->window_surface) return;
    dc->has_dirty = false;
    for (surface_entry &e : surfaces) {
        if (e.bmp != dc->surface) continue;
        if (!e.has_pending) { e.pending = dc->dirty; e.has_pending = true; e.since = mono_ms(); }
        else {
            e.pending.left = std::min(e.pending.left, dc->dirty.left); e.pending.top = std::min(e.pending.top, dc->dirty.top);
            e.pending.right = std::max(e.pending.right, dc->dirty.right); e.pending.bottom = std::max(e.pending.bottom, dc->dirty.bottom);
        }
        if (defer_depth > 0 && mono_ms() - e.since < 16) return;
        flush_surface(e);
        return;
    }
}
/* xembed.cpp (a native thread): a buffer came back to an embedded child with frames still pending */
void tt_gdi_embed_reflush(HWND e)
{
    gdi_guard g;
    for (surface_entry &x : surfaces)
        if (x.top == e) { gdi_bitmap *b = x.bmp; tt_xembed_present(e, (const uint32_t *)b->top, b->w, b->h, b->pitch / 4, NULL); return; }
}
void tt_gdi_flush(void)
{
    gdi_guard g;
    for (surface_entry &e : surfaces) flush_surface(e);
}
void tt_gdi_defer(bool on)
{
    if (on) { defer_depth++; return; }
    if (defer_depth > 0 && --defer_depth == 0) tt_gdi_flush();
}
/* region handles for user32 (InvalidateRgn, RedrawWindow, GetUpdateRgn) */
static gdi_region *get_region(HGDIOBJ h);
bool tt_gdi_region_get(HANDLE rgn, pixman_region32_t *out)
{
    gdi_guard g;
    gdi_region *r = get_region(rgn);
    if (!r) return false;
    pixman_region32_copy(out, &r->r);
    return true;
}
bool tt_gdi_region_set(HANDLE rgn, const pixman_region32_t *in)
{
    gdi_guard g;
    gdi_region *r = get_region(rgn);
    if (!r) return false;
    pixman_region32_copy(&r->r, (pixman_region32_t *)in);
    return true;
}
static HDC window_dc(HWND hwnd, bool whole, DWORD flags = DCX_USESTYLE_)
{
    gdi_guard g;
    if (!hwnd) {
        HDC h = screen_dc(2);
        if (gdi_dc *dc = gdi_get_dc(h)) dc->desktop = true;
        return h;
    }
    tt_window *w = tt_window_get(hwnd);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return nullptr; }
    bool own = !whole && w->cls && (w->cls->style & (0x20 | 0x40));   /* CS_OWNDC, CS_CLASSDC */
    if (own) for (auto &e : own_dcs) if (e.first == hwnd) { if (gdi_dc *dc = gdi_get_dc(e.second)) { place_window_dc(dc, flags); return e.second; } }
    gdi_dc *dc = new_dc(1);
    dc->hwnd = hwnd; dc->whole_window = whole;
    place_window_dc(dc, flags);
    HDC h = (HDC)gdi_add(dc);
    if (own) own_dcs.push_back({ hwnd, h });
    return h;
}
static WINAPI HDC tt_GetDC(HWND h) { return window_dc(h, false); }
static WINAPI HDC tt_GetWindowDC(HWND h) { return window_dc(h, true); }
static WINAPI HDC tt_GetDCEx(HWND h, HGDIOBJ clip, DWORD flags)
{
    HDC dc = window_dc(h, flags & DCX_WINDOW_, flags);
    if (dc && clip && (flags & (DCX_INTERSECTRGN_ | DCX_EXCLUDERGN_))) tt_ExtSelectClipRgn(dc, clip, (flags & DCX_INTERSECTRGN_) ? 1 /* RGN_AND */ : 4 /* RGN_DIFF */);
    return dc;
}
static WINAPI int tt_ReleaseDC(HWND hwnd, HDC h)
{
    (void)hwnd;
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    present(dc);
    if (dc->kind != 1 && dc->kind != 2) return 0;   /* memory DCs are deleted with DeleteDC */
    for (auto &e : own_dcs) if (e.second == h) { place_window_dc(dc, DCX_USESTYLE_); return 1; }   /* EndPaint's clip ends with it */
    dc_free(dc);
    return 1;
}
HWND tt_gdi_dc_window(HDC h);
HWND tt_gdi_dc_window(HDC h) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc && dc->kind == 1 ? dc->hwnd : nullptr; }   /* opengl.cpp */
/* the window a DC draws into; GetDC(NULL)'s screen DC belongs to the desktop window as on Windows
 * (ANGLE rejects a native display whose DC has no window: Chromium's GPU process then had no EGL) */
static WINAPI HWND tt_WindowFromDC(HDC h)
{
    bool desktop = false;
    HWND w = nullptr;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(h);
        if (dc) { desktop = dc->desktop; w = dc->kind == 1 ? dc->hwnd : nullptr; }
    }
    return desktop ? ((HWND (WINAPI *)(void))tt_builtin_lookup("user32", "GetDesktopWindow"))() : w;
}
typedef struct { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore, fIncUpdate; BYTE rgbReserved[32]; } PAINTSTRUCT_;
void tt_window_painted(void);   /* user32.cpp */
/* BeginPaint: the update region becomes the DC's clip and is validated; WM_NCPAINT if the frame is
 * due, WM_ERASEBKGND only if an erase was asked for (it erases the update region, nothing else). */
static WINAPI HDC tt_BeginPaint(HWND h, PAINTSTRUCT_ *ps)
{
    tt_window *w = tt_window_get(h);
    if (!w || !ps) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return nullptr; }
    memset(ps, 0, sizeof *ps);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    static sm_t sm = (sm_t)tt_builtin_lookup("user32", "SendMessageW");
    if (w->needs_ncpaint) { w->needs_ncpaint = false; sm(h, 0x0085 /* WM_NCPAINT */, 1, 0); }   /* the frame first, as Windows does */
    tt_window_painted();
    HDC dc = window_dc(h, false);
    ps->hdc = dc;
    pixman_region32_t upd; pixman_region32_init(&upd);
    bool erase = false;
    tt_window_take_update(w, &upd, &erase);
    int cw, ch; client_size(w, &cw, &ch);
    pixman_box32_t *e = pixman_region32_extents(&upd);
    if (pixman_region32_not_empty(&upd))
        ps->rcPaint = { std::max(0, e->x1), std::max(0, e->y1), std::min(cw, e->x2), std::min(ch, e->y2) };
    {
        gdi_guard g;
        if (gdi_dc *d = gdi_get_dc(dc); d && d->visrgn) {
            pixman_region32_translate(&upd, d->origin.x, d->origin.y);
            pixman_region32_intersect(d->visrgn, d->visrgn, &upd);
        }
    }
    pixman_region32_fini(&upd);
    if (erase) ps->fErase = !sm(h, 0x0014 /* WM_ERASEBKGND */, (WPARAM)dc, 0);
    return dc;
}
static WINAPI BOOL tt_EndPaint(HWND h, const PAINTSTRUCT_ *ps)
{
    if (!ps) return FALSE;
    tt_ReleaseDC(h, ps->hdc);
    return TRUE;
}
static WINAPI BOOL tt_GdiFlush(void)
{
    gdi_guard g;
    for (gdi_obj *o : table) if (o && o->type == G_DC) { gdi_dc *dc = static_cast<gdi_dc *>(o); if (dc->kind == 1) present(dc); }
    return TRUE;
}
static WINAPI DWORD tt_GdiSetBatchLimit(DWORD n) { (void)n; return 1; }
static WINAPI DWORD tt_GdiGetBatchLimit(void) { return 1; }

/* ------------------------------------------------------------------ fills */

static BOOL fill_region_dev(gdi_dc *dc, const pixman_region32_t *dev_rgn, gdi_paint *p)
{
    if (!dc->surface || dc->kind == 3 || dc->kind == 4) return TRUE;
    pixman_region32_t clip, r;
    gdi_clip_region(dc, &clip);
    pixman_region32_init(&r); pixman_region32_copy(&r, (pixman_region32_t *)dev_rgn);
    pixman_region32_translate(&r, dc->origin.x, dc->origin.y);
    pixman_region32_intersect(&clip, &clip, &r);
    pixman_region32_fini(&r);
    int n; pixman_box32_t *b = pixman_region32_rectangles(&clip, &n);
    pixman_box32_t *e = pixman_region32_extents(&clip);
    RECT ch = { e->x1, e->y1, e->x2, e->y2 };
    gdi_view v;
    if (!n || !gdi_begin(dc, &v, &ch)) { pixman_region32_fini(&clip); return TRUE; }
    for (int i = 0; i < n; i++) gdi_paint_box(&v, &clip, p, b[i].x1, b[i].y1, b[i].x2, b[i].y2);
    pixman_region32_fini(&clip);
    gdi_end(dc, &ch);
    return TRUE;
}
static BOOL fill_rect_with(gdi_dc *dc, const RECT *lr, gdi_paint *p)
{
    RECT d = gdi_rect_to_dev(dc, lr);
    if (d.right <= d.left || d.bottom <= d.top) return TRUE;
    pixman_region32_t r; pixman_region32_init_rect(&r, d.left, d.top, (unsigned)(d.right - d.left), (unsigned)(d.bottom - d.top));
    BOOL ok = fill_region_dev(dc, &r, p);
    pixman_region32_fini(&r);
    return ok;
}
/* a brush handle or (COLOR_* + 1) */
static bool paint_for_brush(gdi_dc *dc, HGDIOBJ hb, gdi_paint *p)
{
    if ((uintptr_t)hb <= 31 && hb) {
        typedef DWORD (WINAPI *gsc_t)(int);
        static gsc_t gsc = (gsc_t)tt_builtin_lookup("user32", "GetSysColor");
        *p = gdi_paint(); p->color = gdi_pixel(gsc ? gsc((int)(uintptr_t)hb - 1) : 0xFFFFFF); p->rop2 = 13;
        return true;
    }
    HGDIOBJ old = dc->s.brush; int rop = dc->s.rop2;
    dc->s.brush = hb; dc->s.rop2 = 13;
    bool ok = gdi_brush_paint(dc, p);
    dc->s.brush = old; dc->s.rop2 = rop;
    return ok;
}
static WINAPI int tt_FillRect(HDC h, const RECT *r, HGDIOBJ hb)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !r) return 0;
    gdi_paint p;
    if (!paint_for_brush(dc, hb, &p)) return 1;
    fill_rect_with(dc, r, &p);
    return 1;
}
static WINAPI int tt_FrameRect(HDC h, const RECT *r, HGDIOBJ hb)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !r) return 0;
    if (r->right <= r->left || r->bottom <= r->top) return 1;
    gdi_paint p;
    if (!paint_for_brush(dc, hb, &p)) return 1;
    RECT sides[4] = { { r->left, r->top, r->right, r->top + 1 }, { r->left, r->bottom - 1, r->right, r->bottom },
                      { r->left, r->top, r->left + 1, r->bottom }, { r->right - 1, r->top, r->right, r->bottom } };
    for (RECT &s : sides) fill_rect_with(dc, &s, &p);
    return 1;
}
static WINAPI BOOL tt_InvertRect(HDC h, const RECT *r)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !r) return FALSE;
    gdi_paint p; p.color = 0; p.rop2 = 6;   /* R2_NOT */
    return fill_rect_with(dc, r, &p);
}
static WINAPI BOOL tt_DrawFocusRect(HDC h, const RECT *r)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !r) return FALSE;
    gdi_view v;
    if (!gdi_begin(dc, &v)) return TRUE;
    RECT d = gdi_rect_to_dev(dc, r);
    pixman_region32_t clip; gdi_clip_region(dc, &clip);
    gdi_paint p; p.color = 0xFFFFFF; p.rop2 = 7;   /* dotted, XOR */
    int ox = dc->origin.x, oy = dc->origin.y;
    for (int x = d.left; x < d.right; x++) if (!((x - d.left) & 1)) { gdi_paint_pixel(&v, &clip, &p, x + ox, d.top + oy); gdi_paint_pixel(&v, &clip, &p, x + ox, d.bottom - 1 + oy); }
    for (int y = d.top + 1; y < d.bottom - 1; y++) if (!((y - d.top) & 1)) { gdi_paint_pixel(&v, &clip, &p, d.left + ox, y + oy); gdi_paint_pixel(&v, &clip, &p, d.right - 1 + ox, y + oy); }
    pixman_region32_fini(&clip);
    RECT ch = { d.left + ox, d.top + oy, d.right + ox, d.bottom + oy };
    gdi_end(dc, &ch);
    return TRUE;
}
static WINAPI BOOL tt_FillRgn(HDC h, HGDIOBJ rgn, HGDIOBJ hb)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h); gdi_region *r = get_region(rgn);
    if (!dc || !r) return FALSE;
    gdi_paint p;
    if (!paint_for_brush(dc, hb, &p)) return TRUE;
    p.rop2 = dc->s.rop2;
    return fill_region_dev(dc, &r->r, &p);   /* region coordinates are device units */
}
static WINAPI BOOL tt_PaintRgn(HDC h, HGDIOBJ rgn) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); return dc ? tt_FillRgn(h, rgn, dc->s.brush) : FALSE; }
static WINAPI BOOL tt_InvertRgn(HDC h, HGDIOBJ rgn)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h); gdi_region *r = get_region(rgn);
    if (!dc || !r) return FALSE;
    gdi_paint p; p.rop2 = 6;
    return fill_region_dev(dc, &r->r, &p);
}
static WINAPI BOOL tt_FrameRgn(HDC h, HGDIOBJ rgn, HGDIOBJ hb, int w, int hh)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h); gdi_region *r = get_region(rgn);
    if (!dc || !r || w <= 0 || hh <= 0) return FALSE;
    /* the frame: the region minus itself shrunk by (w, h) in every direction */
    pixman_region32_t in, s;
    pixman_region32_init(&in); pixman_region32_copy(&in, &r->r);
    for (int dx = -w; dx <= w; dx += 2 * w) { pixman_region32_init(&s); pixman_region32_copy(&s, &r->r); pixman_region32_translate(&s, dx, 0); pixman_region32_intersect(&in, &in, &s); pixman_region32_fini(&s); }
    for (int dy = -hh; dy <= hh; dy += 2 * hh) { pixman_region32_init(&s); pixman_region32_copy(&s, &r->r); pixman_region32_translate(&s, 0, dy); pixman_region32_intersect(&in, &in, &s); pixman_region32_fini(&s); }
    pixman_region32_t frame; pixman_region32_init(&frame);
    pixman_region32_subtract(&frame, &r->r, &in);
    gdi_paint p;
    BOOL ok = TRUE;
    if (paint_for_brush(dc, hb, &p)) ok = fill_region_dev(dc, &frame, &p);
    pixman_region32_fini(&in); pixman_region32_fini(&frame);
    return ok;
}

/* ------------------------------------------------------------------ blits */

static inline uint32_t rop3(uint8_t rop, uint32_t P, uint32_t S, uint32_t D)
{
    switch (rop) {
    case 0xCC: return S;
    case 0xF0: return P;
    case 0x00: return 0;
    case 0xFF: return 0xFFFFFFFF;
    case 0x55: return ~D;
    case 0x5A: return P ^ D;
    case 0x66: return S ^ D;
    case 0x88: return S & D;
    case 0xEE: return S | D;
    case 0x33: return ~S;
    case 0x44: return S & ~D;
    case 0xBB: return (~S | D);
    case 0xC0: return P & S;
    case 0xAA: return D;
    }
    uint32_t o = 0;
    for (int i = 0; i < 8; i++)
        if ((rop >> i) & 1) o |= ((i & 4) ? P : ~P) & ((i & 2) ? S : ~S) & ((i & 1) ? D : ~D);
    return o;   /* all 32 bits, alpha too, as Windows' DIB engine */
}
static bool rop_uses_src(DWORD rop) { uint8_t r = (uint8_t)(rop >> 16); return ((r >> 2) ^ r) & 0x33; }
static bool rop_uses_pat(DWORD rop) { uint8_t r = (uint8_t)(rop >> 16); return ((r >> 4) ^ r) & 0x0F; }
/* source pixels for a blit. A 1:1 blit reads source rows directly (32 bpp sources without a copy);
 * a stretch samples the source (nearest, or pixman's bilinear filter for HALFTONE). Every fetch
 * covers only the destination area that is visible, never the whole rectangle the caller passed. */
/* mono_ddb: a 1 bpp DDB source (no colour table) into a colour destination: 0 is the destination's
 * text colour, 1 its background. to_mono: a source of another format into a 1 bpp DDB: what has the
 * source DC's background colour (src_bk, as the source can hold it) becomes 1, the rest 0. */
struct src_info { const gdi_bitmap *b; int ox, oy; bool mono_ddb; uint32_t text, bk, src_bk; bool to_mono; };
/* nearest sampling of the destination pixels [ax0, ax1) x [ay0, ay1) (relative to a dw x dh rectangle) */
static void fetch_scaled(const src_info &s, double sx, double sy, double sw, double sh, int dw, int dh,
                         int ax0, int ay0, int ax1, int ay1, std::vector<uint32_t> &out, bool keep_alpha)
{
    int aw = ax1 - ax0, ah = ay1 - ay0;
    out.assign((size_t)aw * ah, 0);
    const gdi_bitmap *b = s.b;
    /* the source column of every destination column, once */
    std::vector<int> cols((size_t)aw);
    int cx0 = b->w, cx1 = -1;
    for (int x = 0; x < aw; x++) {
        int xx = (int)floor(sx + (ax0 + x + 0.5) * sw / dw);
        cols[x] = xx;
        if (xx >= 0 && xx < b->w) { cx0 = std::min(cx0, xx); cx1 = std::max(cx1, xx); }
    }
    if (cx1 < cx0) return;
    std::vector<uint32_t> row((size_t)(cx1 - cx0 + 1));
    int last_y = -1;
    for (int y = 0; y < ah; y++) {
        int yy = (int)floor(sy + (ay0 + y + 0.5) * sh / dh);
        if (yy < 0 || yy >= b->h) continue;
        if (yy != last_y) { bitmap_to32(b, cx0, yy, cx1 - cx0 + 1, 1, row.data(), 0); last_y = yy; }
        uint32_t *o = out.data() + (size_t)y * aw;
        for (int x = 0; x < aw; x++) {
            int xx = cols[x];
            if (xx < 0 || xx >= b->w) continue;
            uint32_t v = row[xx - cx0];
            if (s.mono_ddb) v = (v & 0xFFFFFF) ? s.bk : s.text;   /* 0 = text colour, 1 = background */
            o[x] = keep_alpha ? v : v & 0xFFFFFF;
        }
    }
}
/* HALFTONE: a filtered scale (pixman bilinear) of the destination pixels [ax0, ax1) x [ay0, ay1).
 * pixman works in 16.16 fixed point, so every composite covers one destination tile from (0, 0) with
 * the source cropped to the columns and rows that tile reads: offsets, translations and source
 * coordinates stay far below 32768. (The visible offset and the translation went to pixman directly:
 * a zoomed image shown more than 32767 pixels in came out black.) False when the scale itself does
 * not fit (the caller samples the nearest pixels instead). */
static bool fetch_filtered(const src_info &s, double sx, double sy, double sw, double sh, int dw, int dh,
                           int ax0, int ay0, int ax1, int ay1, std::vector<uint32_t> &out)
{
    const gdi_bitmap *b = s.b;
    double kx = sw / dw, ky = sh / dh;
    if (!(kx > 0 && ky > 0 && kx <= 1024 && ky <= 1024)) return false;
    int aw = ax1 - ax0, ah = ay1 - ay0;
    out.assign((size_t)aw * ah, 0);
    /* tiles of at most 4096 destination pixels that read at most ~8192 source pixels per side */
    int tw = (int)std::max(1.0, std::min(4096.0, 8192.0 / kx)), th = (int)std::max(1.0, std::min(4096.0, 8192.0 / ky));
    std::vector<uint32_t> part;
    for (int y = 0; y < ah; y += th) {
        int hh = std::min(th, ah - y);
        /* the source rows the filter reads (one extra on each side); outside the source: its edge,
         * as the PAD repeat gives */
        double v0 = sy + (ay0 + y) * ky, v1 = sy + (ay0 + y + hh) * ky;
        int r0 = (int)std::max(0.0, std::min((double)b->h - 1, floor(v0) - 1)), r1 = (int)std::max((double)r0 + 1, std::min((double)b->h, ceil(v1) + 1));
        for (int x = 0; x < aw; x += tw) {
            int ww = std::min(tw, aw - x);
            double u0 = sx + (ax0 + x) * kx, u1 = sx + (ax0 + x + ww) * kx;
            int c0 = (int)std::max(0.0, std::min((double)b->w - 1, floor(u0) - 1)), c1 = (int)std::max((double)c0 + 1, std::min((double)b->w, ceil(u1) + 1));
            const uint32_t *bits; long stride;
            if (b->bpp == 32 && b->pitch > 0) { bits = (const uint32_t *)(b->top + (long)r0 * b->pitch) + c0; stride = b->pitch; }
            else { part.resize((size_t)(c1 - c0) * (r1 - r0)); bitmap_to32(b, c0, r0, c1 - c0, r1 - r0, part.data(), c1 - c0); bits = part.data(); stride = (long)(c1 - c0) * 4; }
            pixman_image_t *src = pixman_image_create_bits(PIXMAN_x8r8g8b8, c1 - c0, r1 - r0, (uint32_t *)bits, (int)stride);
            pixman_image_t *dst = pixman_image_create_bits(PIXMAN_x8r8g8b8, ww, hh, out.data() + (size_t)y * aw + x, aw * 4);
            pixman_transform_t t;
            pixman_transform_init_scale(&t, pixman_double_to_fixed(kx), pixman_double_to_fixed(ky));
            pixman_transform_translate(&t, nullptr, pixman_double_to_fixed(u0 - c0), pixman_double_to_fixed(v0 - r0));
            pixman_image_set_transform(src, &t);
            pixman_image_set_filter(src, PIXMAN_FILTER_BILINEAR, nullptr, 0);
            pixman_image_set_repeat(src, PIXMAN_REPEAT_PAD);
            pixman_image_composite32(PIXMAN_OP_SRC, src, nullptr, dst, 0, 0, 0, 0, 0, 0, ww, hh);
            pixman_image_unref(src); pixman_image_unref(dst);
        }
    }
    return true;
}
/* the visible part of a destination rectangle (surface pixels): false when nothing is; else 'clip' is
 * the DC's clip region (the caller finishes it) */
static bool blit_area(gdi_dc *dc, int ox, int oy, int dw, int dh, pixman_region32_t *clip, RECT *area)
{
    if (!dc->surface || dc->kind == 3 || dc->kind == 4) return false;
    gdi_clip_region(dc, clip);
    pixman_box32_t *e = pixman_region32_extents(clip);
    long long a0 = std::max<long long>(ox, e->x1), b0 = std::max<long long>(oy, e->y1);
    long long a1 = std::min<long long>((long long)ox + dw, e->x2), b1 = std::min<long long>((long long)oy + dh, e->y2);
    if (a0 >= a1 || b0 >= b1) { pixman_region32_fini(clip); return false; }
    *area = { (LONG)a0, (LONG)b0, (LONG)a1, (LONG)b1 };
    return true;
}
/* a destination rectangle (x + w may not overflow) */
static RECT blit_rect(int x, int y, int w, int h)
{
    auto sat = [](long long v) { return (LONG)std::max<long long>(INT_MIN, std::min<long long>(INT_MAX, v)); };
    return { x, y, sat((long long)x + w), sat((long long)y + h) };
}
static thread_local std::vector<uint32_t> blit_row;
/* the common blit: destination rectangle in logical units of dc, source in surface pixels of src */
static BOOL blit(gdi_dc *dc, int x, int y, int w, int h, const src_info *src, double sx, double sy, double sw, double sh, DWORD rop, int mode)
{
    RECT lr = blit_rect(x, y, w, h);
    RECT d = gdi_rect_to_dev(dc, &lr);
    double dx0, dy0, dx1, dy1;
    gdi_lp_to_dp(dc, lr.left, lr.top, &dx0, &dy0); gdi_lp_to_dp(dc, lr.right, lr.bottom, &dx1, &dy1);
    bool flip_x = (dx1 < dx0) != (sw < 0), flip_y = (dy1 < dy0) != (sh < 0);
    long long dwl = (long long)d.right - d.left, dhl = (long long)d.bottom - d.top;
    if (dwl <= 0 || dhl <= 0 || !dc->surface || dc->kind == 3 || dc->kind == 4 || !dc->surface->top || dc->surface->w <= 0 || dc->surface->h <= 0) return TRUE;
    int dw = (int)std::min<long long>(dwl, INT_MAX), dh = (int)std::min<long long>(dhl, INT_MAX);
    long long oxl = (long long)d.left + dc->origin.x, oyl = (long long)d.top + dc->origin.y;
    /* the destination area in surface pixels: the rectangle, the surface and the clip region */
    pixman_region32_t clip; gdi_clip_region(dc, &clip);
    pixman_box32_t *e = pixman_region32_extents(&clip);
    long long a0 = std::max<long long>(oxl, e->x1), b0 = std::max<long long>(oyl, e->y1);
    long long a1 = std::min<long long>(oxl + dw, e->x2), b1 = std::min<long long>(oyl + dh, e->y2);
    double ax = 0, ay = 0, aw = 0, ah = 0;
    bool scaled = false;
    int sxi = 0, syi = 0;
    if (src) {
        ax = sw < 0 ? sx + sw : sx; ay = sh < 0 ? sy + sh : sy; aw = fabs(sw); ah = fabs(sh);
        scaled = fabs(aw - dw) > 1e-6 || fabs(ah - dh) > 1e-6;
        if (!scaled) {
            /* a 1:1 blit leaves the destination alone where the source rectangle leaves the source
             * bitmap, as Windows clips both rectangles */
            sxi = (int)std::max(-1e9, std::min(1e9, floor(ax + 0.5))); syi = (int)std::max(-1e9, std::min(1e9, floor(ay + 0.5)));
            long long lo_x = flip_x ? oxl + sxi + dw - src->b->w : oxl - sxi, lo_y = flip_y ? oyl + syi + dh - src->b->h : oyl - syi;
            a0 = std::max(a0, lo_x); a1 = std::min(a1, lo_x + src->b->w);
            b0 = std::max(b0, lo_y); b1 = std::min(b1, lo_y + src->b->h);
        }
    }
    if (a0 >= a1 || b0 >= b1) { pixman_region32_fini(&clip); return TRUE; }
    int ox = (int)oxl, oy = (int)oyl;   /* within reach of the surface from here on */
    RECT area = { (LONG)a0, (LONG)b0, (LONG)a1, (LONG)b1 };
    uint8_t r3 = (uint8_t)(rop >> 16);
    gdi_bitmap *db = dc->surface;
    bool dst_mono = db->bpp == 1 && !db->dib;
    bool same = src && src->b == db;
    gdi_paint pat; bool has_pat = rop_uses_pat(rop) && gdi_brush_paint(dc, &pat);
    int n; pixman_box32_t *bx = pixman_region32_rectangles(&clip, &n);
    /* paletted 1:1 copies between paletted bitmaps map indexes, without going through 32 bpp */
    if (src && !scaled && !flip_x && !flip_y && r3 == 0xCC && !same && !src->mono_ddb && !dst_mono && db->bpp == 8 && src->b->bpp <= 8) {
        uint8_t tmp[256], *map = tmp;
        int nsrc = 1 << src->b->bpp;
        if (src->b->pal_id && db->pal_id && db->map_src == src->b->pal_id && db->map_dst == db->pal_id) map = db->idx_map;   /* the same pair as last time */
        else {
            for (int i = 0; i < nsrc; i++) map[i] = (uint8_t)gdi_pal_index(db, src->b->pal[i] & 0xFFFFFF);
            if (src->b->pal_id && db->pal_id) { memcpy(db->idx_map, tmp, (size_t)nsrc); db->map_src = src->b->pal_id; db->map_dst = db->pal_id; map = db->idx_map; }
        }
        const gdi_bitmap *sb = src->b;
        for (int i = 0; i < n; i++) {
            int x0 = std::max<int>(area.left, bx[i].x1), y0 = std::max<int>(area.top, bx[i].y1), x1 = std::min<int>(area.right, bx[i].x2), y1 = std::min<int>(area.bottom, bx[i].y2);
            for (int yy = y0; yy < y1; yy++) {
                uint8_t *drow = db->top + (long)yy * db->pitch;
                const uint8_t *srow = sb->top + (long)(syi + yy - oy) * sb->pitch;
                int s0 = sxi + x0 - ox;
                if (sb->bpp == 8) for (int xx = x0; xx < x1; xx++) drow[xx] = map[srow[s0 + xx - x0]];
                else for (int xx = x0, sx2 = s0; xx < x1; xx++, sx2++)
                    drow[xx] = map[sb->bpp == 4 ? (srow[sx2 / 2] >> (sx2 & 1 ? 0 : 4)) & 15 : (srow[sx2 / 8] >> (7 - (sx2 & 7))) & 1];
            }
        }
        pixman_region32_fini(&clip);
        gdi_touched(dc, &area);
        return TRUE;
    }
    /* a rop that does not read the destination over one clip box: no need to convert it first */
    bool reads_dst = ((r3 >> 1) ^ r3) & 0x55;
    bool whole = n == 1 && bx[0].x1 <= area.left && bx[0].y1 <= area.top && bx[0].x2 >= area.right && bx[0].y2 >= area.bottom;
    gdi_view v;
    if (!gdi_begin(dc, &v, &area, !reads_dst && whole)) { pixman_region32_fini(&clip); return TRUE; }
    /* stretched (nearest) sources: gathered per row through a column table; HALFTONE, flipped 1:1 and
     * overlapping sources: the visible part of the source first */
    std::vector<uint32_t> s; int sax0 = 0, say0 = 0, saw = 0;
    bool direct = src && !scaled && !flip_x && !flip_y && !same;
    bool filtered = src && mode == 4 && scaled && !src->mono_ddb;
    bool gather = src && scaled && !filtered && !same;
    std::vector<int> cols; int gx0 = 0, gx1 = -1;
    std::vector<uint32_t> srow;
    if (gather) {
        int aw2 = area.right - area.left;
        cols.resize((size_t)aw2);
        gx0 = src->b->w;
        for (int k = 0; k < aw2; k++) {
            int rel = area.left + k - ox; if (flip_x) rel = dw - 1 - rel;
            int c = (int)floor(ax + (rel + 0.5) * aw / dw);
            if (c < 0 || c >= src->b->w) c = -1; else { gx0 = std::min(gx0, c); gx1 = std::max(gx1, c); }
            cols[k] = c;
        }
        if (gx1 >= gx0 && src->b->bpp != 32) srow.resize((size_t)(gx1 - gx0 + 1));
    }
    int last_sy = INT_MIN; const uint32_t *srcrow = nullptr;
    if (src && !direct && !gather) {
        int rx0 = area.left - ox, ry0 = area.top - oy, rx1 = area.right - ox, ry1 = area.bottom - oy;
        if (flip_x) { int t = dw - rx1; rx1 = dw - rx0; rx0 = t; }
        if (flip_y) { int t = dh - ry1; ry1 = dh - ry0; ry0 = t; }
        if (!filtered || !fetch_filtered(*src, ax, ay, aw, ah, dw, dh, rx0, ry0, rx1, ry1, s))
            fetch_scaled(*src, ax, ay, aw, ah, dw, dh, rx0, ry0, rx1, ry1, s, true);
        sax0 = rx0; say0 = ry0; saw = rx1 - rx0;
    }
    bool convert = src && (src->mono_ddb || src->to_mono);
    bool raw32 = direct && src->b->bpp == 32 && !convert;
    if (blit_row.size() < (size_t)(area.right - area.left)) blit_row.resize((size_t)(area.right - area.left));
    for (int i = 0; i < n; i++) {
        int x0 = std::max<int>(area.left, bx[i].x1), y0 = std::max<int>(area.top, bx[i].y1), x1 = std::min<int>(area.right, bx[i].x2), y1 = std::min<int>(area.bottom, bx[i].y2);
        if (x0 >= x1) continue;
        int cnt = x1 - x0;
        for (int yy = y0; yy < y1; yy++) {
            uint32_t *row = v.px + (long)yy * v.pitch + x0;
            const uint32_t *S = nullptr;
            if (direct) {
                int sy2 = syi + yy - oy, sx2 = sxi + x0 - ox;
                if (raw32) S = (const uint32_t *)(src->b->top + (long)sy2 * src->b->pitch) + sx2;
                else {
                    bitmap_to32(src->b, sx2, sy2, cnt, 1, blit_row.data(), 0);
                    S = blit_row.data();
                }
            } else if (gather) {
                int ry = yy - oy; if (flip_y) ry = dh - 1 - ry;
                int sy2 = (int)floor(ay + (ry + 0.5) * ah / dh);
                uint32_t *t = blit_row.data();
                if (sy2 < 0 || sy2 >= src->b->h || gx1 < gx0) memset(t, 0, (size_t)cnt * 4);
                else {
                    if (sy2 != last_sy) {
                        last_sy = sy2;
                        if (src->b->bpp == 32) srcrow = (const uint32_t *)(src->b->top + (long)sy2 * src->b->pitch) + gx0;
                        else { bitmap_to32(src->b, gx0, sy2, gx1 - gx0 + 1, 1, srow.data(), 0); srcrow = srow.data(); }
                    }
                    const int *cc = cols.data() + (x0 - area.left);
                    if (src->mono_ddb) for (int k = 0; k < cnt; k++) t[k] = cc[k] < 0 ? 0 : (srcrow[cc[k] - gx0] & 0xFFFFFF) ? src->bk : src->text;
                    else for (int k = 0; k < cnt; k++) t[k] = cc[k] < 0 ? 0 : srcrow[cc[k] - gx0];
                }
                S = t;
            } else if (src) {
                int ry = yy - oy; if (flip_y) ry = dh - 1 - ry;
                const uint32_t *sr = s.data() + (size_t)(ry - say0) * saw;
                if (!flip_x) S = sr + (x0 - ox - sax0);
                else { for (int k = 0; k < cnt; k++) blit_row[k] = sr[dw - 1 - (x0 + k - ox) - sax0]; S = blit_row.data(); }
            }
            if (convert && direct) {   /* the fetches above did the mono DDB mapping already */
                uint32_t *t = blit_row.data();
                if (S != t) { memcpy(t, S, (size_t)cnt * 4); S = t; }
                if (src->mono_ddb) for (int k = 0; k < cnt; k++) t[k] = (t[k] & 0xFFFFFF) ? src->bk : src->text;   /* 0 = text colour, 1 = background */
            }
            if (src && src->to_mono) {   /* colour to mono: the background becomes white */
                uint32_t *t = blit_row.data();
                for (int k = 0; k < cnt; k++) t[k] = (S[k] & 0xFFFFFF) == src->src_bk ? 0xFFFFFF : 0;
                S = t;
            }
            if (r3 == 0xCC) { memcpy(row, S, (size_t)cnt * 4); continue; }
            if (!has_pat && !src) {   /* BLACKNESS, WHITENESS, DSTINVERT, ... */
                for (int k = 0; k < cnt; k++) row[k] = rop3(r3, 0, 0, row[k]);
                continue;
            }
            if (!has_pat && S) {   /* the common source rops, one loop each (on all 32 bits, as Windows) */
                switch (r3) {
                case 0x88: for (int k = 0; k < cnt; k++) row[k] = S[k] & row[k]; continue;      /* SRCAND */
                case 0xEE: for (int k = 0; k < cnt; k++) row[k] = S[k] | row[k]; continue;      /* SRCPAINT */
                case 0x66: for (int k = 0; k < cnt; k++) row[k] = S[k] ^ row[k]; continue;      /* SRCINVERT */
                case 0x33: for (int k = 0; k < cnt; k++) row[k] = ~S[k]; continue;              /* NOTSRCCOPY */
                case 0x44: for (int k = 0; k < cnt; k++) row[k] = S[k] & ~row[k]; continue;     /* SRCERASE */
                case 0x11: for (int k = 0; k < cnt; k++) row[k] = ~(S[k] | row[k]); continue;   /* NOTSRCERASE */
                case 0xBB: for (int k = 0; k < cnt; k++) row[k] = ~S[k] | row[k]; continue;     /* MERGEPAINT */
                }
            }
            if (has_pat && pat.solid) {
                uint32_t P = pat.color;
                if (r3 == 0xF0) { for (int k = 0; k < cnt; k++) row[k] = P; continue; }
                if (S) for (int k = 0; k < cnt; k++) row[k] = rop3(r3, P, S[k], row[k]);
                else for (int k = 0; k < cnt; k++) row[k] = rop3(r3, P, 0, row[k]);
                continue;
            }
            for (int k = 0; k < cnt; k++) {
                uint32_t P = 0;
                if (has_pat) { uint32_t c; P = brush_px(&pat, x0 + k, yy, &c) ? c : 0; }
                row[k] = rop3(r3, P, S ? S[k] : 0, row[k]);
            }
        }
    }
    pixman_region32_fini(&clip);
    gdi_end(dc, &area);
    return TRUE;
}
static bool source_of(gdi_dc *dst, gdi_dc *sdc, src_info *si)
{
    if (!sdc->surface || sdc->kind == 3 || sdc->kind == 4) return false;
    si->b = sdc->surface; si->ox = sdc->origin.x; si->oy = sdc->origin.y;
    bool src_ddb1 = sdc->surface->bpp == 1 && !sdc->surface->dib, dst_ddb1 = dst->surface && dst->surface->bpp == 1 && !dst->surface->dib;
    si->mono_ddb = src_ddb1 && !dst_ddb1;
    si->to_mono = dst_ddb1 && !src_ddb1;   /* DDB to DDB copies the bits */
    si->text = gdi_dc_pixel(dst, dst->s.text, false); si->bk = gdi_dc_pixel(dst, dst->s.bk, false);
    si->src_bk = bitmap_repr(sdc->surface, gdi_dc_pixel(sdc, sdc->s.bk, false));
    return true;
}
/* StretchDIBits/SetDIBitsToDevice: into a 1 bpp DDB what has the DC's background colour becomes 1 */
static src_info dib_source(gdi_dc *dc, const gdi_bitmap *view)
{
    src_info si = { view, 0, 0, false, 0, 0, 0, false };
    si.to_mono = dc->surface && dc->surface->bpp == 1 && !dc->surface->dib;
    si.src_bk = bitmap_repr(view, gdi_dc_pixel(dc, dc->s.bk, false));
    return si;
}
static WINAPI BOOL tt_PatBlt(HDC h, int x, int y, int w, int hh, DWORD rop)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    if (rop_uses_src(rop)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (dc->mf) { tt_mf_patblt(dc, x, y, w, hh, rop); return TRUE; }
    return blit(dc, x, y, w, hh, nullptr, 0, 0, 0, 0, rop, 0);
}
static WINAPI BOOL tt_StretchBlt(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, int sw, int sh, DWORD rop)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(hd);
    if (!dc) return FALSE;
    if (dc->mf) { if (rop_uses_src(rop) && !gdi_get_dc(hs)) return FALSE; tt_mf_blt(dc, x, y, w, h, rop_uses_src(rop) ? hs : nullptr, sx, sy, sw, sh, rop); return TRUE; }
    if (!rop_uses_src(rop)) return blit(dc, x, y, w, h, nullptr, 0, 0, 0, 0, rop, 0);
    gdi_dc *sdc = gdi_get_dc(hs);
    src_info si;
    if (!sdc || !source_of(dc, sdc, &si)) return FALSE;
    double ax, ay, bx, by;
    gdi_lp_to_dp(sdc, sx, sy, &ax, &ay); gdi_lp_to_dp(sdc, sx + sw, sy + sh, &bx, &by);
    return blit(dc, x, y, w, h, &si, ax + si.ox, ay + si.oy, bx - ax, by - ay, rop, dc->s.stretch);
}
static WINAPI BOOL tt_BitBlt(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, DWORD rop)
{
    if (rop & 0x40000000 /* CAPTUREBLT */) rop &= ~0x40000000u;
    if (rop & 0x80000000 /* NOMIRRORBITMAP */) rop &= ~0x80000000u;
    gdi_guard g; gdi_dc *dc = gdi_get_dc(hd);
    if (!dc) return FALSE;
    if (dc->mf) { if (rop_uses_src(rop) && !gdi_get_dc(hs)) return FALSE; tt_mf_blt(dc, x, y, w, h, rop_uses_src(rop) ? hs : nullptr, sx, sy, w, h, rop); return TRUE; }
    if (!rop_uses_src(rop)) return blit(dc, x, y, w, h, nullptr, 0, 0, 0, 0, rop, 0);
    gdi_dc *sdc = gdi_get_dc(hs);
    src_info si;
    if (!sdc || !source_of(dc, sdc, &si)) return FALSE;
    /* BitBlt does not stretch: the source has the destination's device size */
    RECT lr = { x, y, x + w, y + h }, d = gdi_rect_to_dev(dc, &lr);
    double ax, ay; gdi_lp_to_dp(sdc, sx, sy, &ax, &ay);
    return blit(dc, x, y, w, h, &si, ax + si.ox, ay + si.oy, d.right - d.left, d.bottom - d.top, rop, 1);
}
static WINAPI BOOL tt_MaskBlt(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, HGDIOBJ mask, int mx, int my, DWORD rop)
{
    if (mx < 0) mx = 0;
    if (my < 0) my = 0;
    if (!mask) return tt_BitBlt(hd, x, y, w, h, hs, sx, sy, rop & 0xFFFFFF);
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hd), *sdc = gdi_get_dc(hs);
    gdi_bitmap *m = static_cast<gdi_bitmap *>(gdi_get(mask, G_BITMAP));
    if (!dc || !m || m->bpp != 1) return FALSE;
    /* foreground rop where the mask is 1, background rop (high byte) where it is 0: two passes through a memory copy
     * of the visible destination area */
    DWORD fg = rop & 0xFFFFFF, bg = ((rop >> 8) & 0xFF0000) | (rop & 0xFFFF);
    RECT lr = blit_rect(x, y, w, h), d = gdi_rect_to_dev(dc, &lr);
    long long ox = (long long)d.left + dc->origin.x, oy = (long long)d.top + dc->origin.y;
    long long dwl = (long long)d.right - d.left, dhl = (long long)d.bottom - d.top;
    if (dwl <= 0 || dhl <= 0 || ox < INT_MIN / 2 || oy < INT_MIN / 2 || ox > INT_MAX / 2 || oy > INT_MAX / 2) return TRUE;
    pixman_region32_t clip; RECT area;
    if (!blit_area(dc, (int)ox, (int)oy, (int)std::min<long long>(dwl, INT_MAX / 2), (int)std::min<long long>(dhl, INT_MAX / 2), &clip, &area)) return TRUE;
    pixman_region32_fini(&clip);
    int aw = area.right - area.left, ah = area.bottom - area.top;
    std::vector<uint32_t> before((size_t)aw * ah), bgres((size_t)aw * ah);
    gdi_view v;
    if (!gdi_begin(dc, &v, &area)) return TRUE;
    for (int yy = 0; yy < ah; yy++) memcpy(&before[(size_t)yy * aw], v.px + (long)(area.top + yy) * v.pitch + area.left, (size_t)aw * 4);
    /* the inner blits' result is MaskBlt's (an invalid source DC with a rop that needs one returned TRUE) */
    if (!tt_BitBlt(hd, x, y, w, h, hs, sx, sy, bg)) return FALSE;
    gdi_begin(dc, &v, &area);
    for (int yy = 0; yy < ah; yy++) {
        uint32_t *row = v.px + (long)(area.top + yy) * v.pitch + area.left;
        memcpy(&bgres[(size_t)yy * aw], row, (size_t)aw * 4);
        memcpy(row, &before[(size_t)yy * aw], (size_t)aw * 4);
    }
    gdi_end(dc, &area);
    if (!tt_BitBlt(hd, x, y, w, h, hs, sx, sy, fg)) return FALSE;
    gdi_begin(dc, &v, &area);
    for (int yy = 0; yy < ah; yy++) {   /* the mask from (mx, my) at the destination rectangle's origin */
        long long my2 = my + (area.top + yy - oy);
        uint32_t *row = v.px + (long)(area.top + yy) * v.pitch + area.left;
        for (int xx = 0; xx < aw; xx++) {
            long long mx2 = mx + (area.left + xx - ox);
            if (my2 >= m->h || mx2 >= m->w) continue;   /* past the mask: the foreground result */
            if (!((m->top[(long)my2 * m->pitch + mx2 / 8] >> (7 - mx2 % 8)) & 1)) row[xx] = bgres[(size_t)yy * aw + xx];
        }
    }
    gdi_end(dc, &area);
    (void)sdc;
    return TRUE;
}
static WINAPI BOOL tt_PlgBlt(HDC hd, const POINT *pts, HDC hs, int sx, int sy, int w, int h, HGDIOBJ mask, int mx, int my)
{
    (void)mask; (void)mx; (void)my;
    if (!pts) return FALSE;
    /* the axis-aligned case; rotated parallelograms are not supported */
    if (pts[0].y == pts[1].y && pts[0].x == pts[2].x) return tt_StretchBlt(hd, pts[0].x, pts[0].y, pts[1].x - pts[0].x, pts[2].y - pts[0].y, hs, sx, sy, w, h, 0xCC0020);
    TT_FIXME("PlgBlt with rotation\n");
    return FALSE;
}
typedef struct { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; } BLENDFUNCTION_;
static WINAPI BOOL tt_GdiAlphaBlend(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, int sw, int sh, BLENDFUNCTION_ bf)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hd), *sdc = gdi_get_dc(hs);
    src_info si;
    if (!dc || !sdc || !source_of(dc, sdc, &si) || w < 0 || h < 0 || sw < 0 || sh < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    double ax, ay; gdi_lp_to_dp(sdc, sx, sy, &ax, &ay);
    ax += si.ox; ay += si.oy;
    if (ax < 0 || ay < 0 || ax + sw > si.b->w || ay + sh > si.b->h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    RECT lr = { x, y, x + w, y + h }, d = gdi_rect_to_dev(dc, &lr);
    int dw = d.right - d.left, dh = d.bottom - d.top;
    if (dw <= 0 || dh <= 0) return TRUE;
    int ox = d.left + dc->origin.x, oy = d.top + dc->origin.y;
    pixman_region32_t clip; RECT area;
    if (!blit_area(dc, ox, oy, dw, dh, &clip, &area)) return TRUE;
    gdi_view v;
    if (!gdi_begin(dc, &v, &area)) { pixman_region32_fini(&clip); return TRUE; }
    std::vector<uint32_t> s;
    int aw = area.right - area.left;
    fetch_scaled(si, ax, ay, sw, sh, dw, dh, area.left - ox, area.top - oy, area.right - ox, area.bottom - oy, s, true);
    uint32_t ca = bf.SourceConstantAlpha;
    bool per_pixel = bf.AlphaFormat & 1;   /* AC_SRC_ALPHA: premultiplied source */
    if (!per_pixel && si.b->bpp != 32) for (uint32_t &p : s) p |= 0xFF000000;
    int n; pixman_box32_t *b = pixman_region32_rectangles(&clip, &n);
    for (int i = 0; i < n; i++) {
        int x0 = std::max<int>(area.left, b[i].x1), y0 = std::max<int>(area.top, b[i].y1), x1 = std::min<int>(area.right, b[i].x2), y1 = std::min<int>(area.bottom, b[i].y2);
        for (int yy = y0; yy < y1; yy++) {
            uint32_t *row = v.px + (long)yy * v.pitch;
            const uint32_t *sr = s.data() + (size_t)(yy - area.top) * aw - area.left;
            for (int xx = x0; xx < x1; xx++) {
                /* out = src * ca + dst * (1 - src_alpha * ca); without AC_SRC_ALPHA the source is opaque */
                uint32_t S = sr[xx], D = row[xx], o = 0;
                uint32_t sa8 = per_pixel ? S >> 24 : 255, sa = (sa8 * ca + 127) / 255;
                for (int c = 0; c < 32; c += 8) {
                    uint32_t sc = c == 24 ? sa8 : (S >> c) & 0xFF, dv = (D >> c) & 0xFF;
                    uint32_t r = (sc * ca + 127) / 255 + (dv * (255 - sa) + 127) / 255;
                    o |= (r > 255 ? 255 : r) << c;
                }
                row[xx] = o;
            }
        }
    }
    pixman_region32_fini(&clip);
    gdi_end(dc, &area);
    return TRUE;
}
static WINAPI BOOL tt_GdiTransparentBlt(HDC hd, int x, int y, int w, int h, HDC hs, int sx, int sy, int sw, int sh, UINT key)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hd), *sdc = gdi_get_dc(hs);
    src_info si;
    if (!dc || !sdc || !source_of(dc, sdc, &si) || w <= 0 || h <= 0 || sw <= 0 || sh <= 0) return FALSE;
    double ax, ay; gdi_lp_to_dp(sdc, sx, sy, &ax, &ay);
    RECT lr = { x, y, x + w, y + h }, d = gdi_rect_to_dev(dc, &lr);
    int dw = d.right - d.left, dh = d.bottom - d.top;
    if (dw <= 0 || dh <= 0) return TRUE;
    int ox = d.left + dc->origin.x, oy = d.top + dc->origin.y;
    pixman_region32_t clip; RECT area;
    if (!blit_area(dc, ox, oy, dw, dh, &clip, &area)) return TRUE;
    gdi_view v;
    if (!gdi_begin(dc, &v, &area)) { pixman_region32_fini(&clip); return TRUE; }
    std::vector<uint32_t> s;
    int aw = area.right - area.left;
    fetch_scaled(si, ax + si.ox, ay + si.oy, sw, sh, dw, dh, area.left - ox, area.top - oy, area.right - ox, area.bottom - oy, s, false);
    uint32_t k = gdi_pixel(key);
    int n; pixman_box32_t *b = pixman_region32_rectangles(&clip, &n);
    for (int i = 0; i < n; i++) {
        int x0 = std::max<int>(area.left, b[i].x1), y0 = std::max<int>(area.top, b[i].y1), x1 = std::min<int>(area.right, b[i].x2), y1 = std::min<int>(area.bottom, b[i].y2);
        for (int yy = y0; yy < y1; yy++) for (int xx = x0; xx < x1; xx++) {
            uint32_t S = s[(size_t)(yy - area.top) * aw + (xx - area.left)];
            if ((S & 0xFFFFFF) != k) v.px[(long)yy * v.pitch + xx] = S;
        }
    }
    pixman_region32_fini(&clip);
    gdi_end(dc, &area);
    return TRUE;
}

/* ---- GradientFill: Windows' interpolation (16-bit colours, truncated), rectangles and triangles in device space */
typedef struct { LONG x, y; uint16_t Red, Green, Blue, Alpha; } TRIVERTEX_;
static inline uint32_t grad_lin(const TRIVERTEX_ *v, long long pos, long long len)
{
    uint32_t r = (uint32_t)((v[0].Red * (len - pos) + v[1].Red * pos) / len / 256), g = (uint32_t)((v[0].Green * (len - pos) + v[1].Green * pos) / len / 256);
    uint32_t b = (uint32_t)((v[0].Blue * (len - pos) + v[1].Blue * pos) / len / 256), a = (uint32_t)((v[0].Alpha * (len - pos) + v[1].Alpha * pos) / len / 256);
    return a << 24 | r << 16 | g << 8 | b;
}
/* the x of an edge at row y (integers, right to left for Windows' rounding); long double when the
 * products would overflow 64 bits (device coordinates near 2^31) */
static inline long long grad_edge(long long y, long long x1, long long y1, long long x2, long long y2, bool big)
{
    if (big) {
        long double x = x2 > x1 ? x2 + (long double)(y - y2) * (x2 - x1) / (y2 - y1) : x1 + (long double)(y - y1) * (x2 - x1) / (y2 - y1);
        return (long long)std::max<long double>(-(long double)(1LL << 40), std::min<long double>((long double)(1LL << 40), x < 0 ? -floorl(-x) : floorl(x)));
    }
    if (x2 > x1) return x2 + (y - y2) * (x2 - x1) / (y2 - y1);
    return x1 + (y - y1) * (x2 - x1) / (y2 - y1);
}
static inline uint32_t grad_pack(long long r, long long g, long long b, long long a) { return (uint32_t)(a & 0xFF) << 24 | (uint32_t)(r & 0xFF) << 16 | (uint32_t)(g & 0xFF) << 8 | (uint32_t)(b & 0xFF); }
/* GdiGradientFill (msimg32 GradientFill): Wine's gdi32 tests, which pass on Windows, pin the API:
 * an invalid DC, no vertices, no meshes (ngrad 0) or an unknown mode fail with
 * ERROR_INVALID_PARAMETER; a vertex index past the array fails without an error code; enhanced
 * metafiles record EMR_GRADIENTFILL; old-style metafile DCs are not DCs to it (Wine's get_dc_attr):
 * FALSE with ERROR_INVALID_PARAMETER. A mesh with an empty box draws nothing and succeeds, a flat
 * triangle that has a box to cover fails. Colours are 16-bit, interpolated in integers and
 * truncated, as Windows' DIB engine (bit for bit with Wine's dibdrv). */
static WINAPI BOOL tt_GdiGradientFill(HDC h, TRIVERTEX_ *vert, ULONG nvert, void *grad, ULONG ngrad, ULONG mode)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!vert || !nvert || !grad || !ngrad || mode > 2 || ngrad > 0x10000000u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const ULONG *idx = (const ULONG *)grad;
    ULONG per = mode == 2 ? 3 : 2;
    for (ULONG i = 0; i < ngrad * per; i++) if (idx[i] >= nvert) return FALSE;
    if (dc->mf) {
        if (!tt_mf_gradient(dc, vert, nvert, idx, ngrad, mode)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;
    }
    if (!dc->surface || dc->kind == 3 || dc->kind == 4) return TRUE;
    pixman_region32_t clip; gdi_clip_region(dc, &clip);
    pixman_box32_t *e = pixman_region32_extents(&clip);
    RECT area = { e->x1, e->y1, e->x2, e->y2 };
    gdi_view v;
    if (area.left >= area.right || !gdi_begin(dc, &v, &area)) { pixman_region32_fini(&clip); return TRUE; }
    int n; pixman_box32_t *bx = pixman_region32_rectangles(&clip, &n);
    int ox = dc->origin.x, oy = dc->origin.y;
    BOOL ret = TRUE;
    RECT touched = { INT_MAX, INT_MAX, INT_MIN, INT_MIN };
    auto touch = [&](long long x0, long long y0, long long x1, long long y1) {
        touched = { std::min<LONG>(touched.left, (LONG)x0), std::min<LONG>(touched.top, (LONG)y0), std::max<LONG>(touched.right, (LONG)x1), std::max<LONG>(touched.bottom, (LONG)y1) };
    };
    /* device coordinates, kept within +-2^40 (llround of a huge double is undefined; lround was 32-bit on i386) */
    auto dev = [&](ULONG i, long long *x, long long *y) {
        double dx, dy; gdi_lp_to_dp(dc, vert[i].x, vert[i].y, &dx, &dy);
        const double lim = (double)(1LL << 40);
        dx = dx > lim ? lim : dx < -lim ? -lim : dx; dy = dy > lim ? lim : dy < -lim ? -lim : dy;
        *x = llround(dx) + ox; *y = llround(dy) + oy;
    };
    std::vector<uint32_t> line;
    for (ULONG gi = 0; gi < ngrad; gi++) {
        const ULONG *t = idx + gi * per;
        TRIVERTEX_ tv[3]; long long X[3], Y[3];
        if (mode < 2) {
            ULONG a = t[0], b = t[1];
            dev(a, &X[0], &Y[0]); dev(b, &X[1], &Y[1]);
            bool horiz = mode == 0;
            if (horiz ? X[1] < X[0] : Y[1] < Y[0]) { std::swap(a, b); std::swap(X[0], X[1]); std::swap(Y[0], Y[1]); }   /* the colours follow */
            tv[0] = vert[a]; tv[1] = vert[b];
            long long l = horiz ? X[0] : std::min(X[0], X[1]), r = horiz ? X[1] : std::max(X[0], X[1]);
            long long tp = horiz ? std::min(Y[0], Y[1]) : Y[0], bt = horiz ? std::max(Y[0], Y[1]) : Y[1];
            for (int i = 0; i < n; i++) {
                long long x0 = std::max<long long>(l, bx[i].x1), x1 = std::min<long long>(r, bx[i].x2), y0 = std::max<long long>(tp, bx[i].y1), y1 = std::min<long long>(bt, bx[i].y2);
                if (x0 >= x1 || y0 >= y1) continue;
                if (horiz) {   /* one row of colours, copied to every row (four divisions per pixel per row before) */
                    line.resize((size_t)(x1 - x0));
                    for (long long x = x0; x < x1; x++) line[(size_t)(x - x0)] = grad_lin(tv, x - X[0], X[1] - X[0]);
                    for (long long y = y0; y < y1; y++) memcpy(v.px + (long)y * v.pitch + x0, line.data(), (size_t)(x1 - x0) * 4);
                } else
                    for (long long y = y0; y < y1; y++) { uint32_t c = grad_lin(tv, y - Y[0], Y[1] - Y[0]); uint32_t *row = v.px + (long)y * v.pitch; for (long long x = x0; x < x1; x++) row[x] = c; }
                touch(x0, y0, x1, y1);
            }
            continue;
        }
        /* a triangle: vertices sorted by y, spans between the edges, barycentric colours */
        ULONG o[3] = { t[0], t[1], t[2] };
        for (int k = 0; k < 3; k++) dev(o[k], &X[k], &Y[k]);
        for (int a = 0; a < 2; a++) for (int b = 0; b < 2 - a; b++) if (Y[b] > Y[b + 1]) { std::swap(Y[b], Y[b + 1]); std::swap(X[b], X[b + 1]); std::swap(o[b], o[b + 1]); }
        for (int k = 0; k < 3; k++) tv[k] = vert[o[k]];
        /* an empty or invisible bounding box draws nothing and succeeds; a flat triangle with an area to cover fails */
        long long bl = std::min({ X[0], X[1], X[2] }), br = std::max({ X[0], X[1], X[2] });
        if (bl >= br || Y[0] >= Y[2] || br <= area.left || bl >= area.right || Y[2] <= area.top || Y[0] >= area.bottom) continue;
        /* 64-bit integers while every product stays below 2^63: sides up to 2^22 give barycentric
         * terms up to 2^45, times 16-bit colours 2^61. Larger triangles use long double (they
         * overflowed into garbage colours). */
        bool big = br - bl > (1 << 22) || Y[2] - Y[0] > (1 << 22);
        long long det = 0; long double detf = 0;
        if (!big) det = (Y[2] - Y[1]) * (X[2] - X[0]) - (X[2] - X[1]) * (Y[2] - Y[0]);
        else detf = (long double)(Y[2] - Y[1]) * (X[2] - X[0]) - (long double)(X[2] - X[1]) * (Y[2] - Y[0]);
        if (big ? detf == 0 : !det) { ret = FALSE; continue; }
        for (int i = 0; i < n; i++) {
            long long y0 = std::max<long long>(Y[0], bx[i].y1), y1 = std::min<long long>(Y[2], bx[i].y2);
            for (long long y = y0; y < y1; y++) {
                long long xa = y < Y[1] ? grad_edge(y, X[0], Y[0], X[1], Y[1], big) : grad_edge(y, X[1], Y[1], X[2], Y[2], big);
                long long xb = grad_edge(y, X[0], Y[0], X[2], Y[2], big);
                long long x0 = std::max<long long>(bx[i].x1, std::min(xa, xb)), x1 = std::min<long long>(bx[i].x2, std::max(xa, xb));
                if (x0 >= x1) continue;
                uint32_t *row = v.px + (long)y * v.pitch;
                if (!big) {   /* the barycentric terms at x0, then stepped per pixel */
                    long long l1 = (Y[1] - Y[2]) * (x0 - X[2]) - (X[1] - X[2]) * (y - Y[2]), l2 = (Y[2] - Y[0]) * (x0 - X[2]) - (X[2] - X[0]) * (y - Y[2]);
                    long long d1 = Y[1] - Y[2], d2 = Y[2] - Y[0];
                    for (long long x = x0; x < x1; x++, l1 += d1, l2 += d2) {
                        long long l3 = det - l1 - l2;
                        row[x] = grad_pack((tv[0].Red * l1 + tv[1].Red * l2 + tv[2].Red * l3) / det / 256, (tv[0].Green * l1 + tv[1].Green * l2 + tv[2].Green * l3) / det / 256,
                                           (tv[0].Blue * l1 + tv[1].Blue * l2 + tv[2].Blue * l3) / det / 256, (tv[0].Alpha * l1 + tv[1].Alpha * l2 + tv[2].Alpha * l3) / det / 256);
                    }
                } else
                    for (long long x = x0; x < x1; x++) {
                        long double l1 = (long double)(Y[1] - Y[2]) * (x - X[2]) - (long double)(X[1] - X[2]) * (y - Y[2]);
                        long double l2 = (long double)(Y[2] - Y[0]) * (x - X[2]) - (long double)(X[2] - X[0]) * (y - Y[2]), l3 = detf - l1 - l2;
                        auto c = [&](uint16_t c0, uint16_t c1, uint16_t c2) { long double q = (c0 * l1 + c1 * l2 + c2 * l3) / detf / 256; return (long long)std::max<long double>(0, std::min<long double>(255, q)); };
                        row[x] = grad_pack(c(tv[0].Red, tv[1].Red, tv[2].Red), c(tv[0].Green, tv[1].Green, tv[2].Green), c(tv[0].Blue, tv[1].Blue, tv[2].Blue), c(tv[0].Alpha, tv[1].Alpha, tv[2].Alpha));
                    }
                touch(x0, y, x1, y + 1);
            }
        }
    }
    pixman_region32_fini(&clip);
    if (touched.left < touched.right) gdi_end(dc, &touched);
    return ret;
}

/* ---- palette and brush odds and ends */
typedef struct { BYTE peRed, peGreen, peBlue, peFlags; } PALETTEENTRY_;
/* AnimatePalette: only entries created with PC_RESERVED change */
static WINAPI BOOL tt_AnimatePalette(HGDIOBJ hp, UINT start, UINT n, const PALETTEENTRY_ *e)
{
    gdi_guard g;
    gdi_palette *p = static_cast<gdi_palette *>(gdi_get(hp, G_PAL));
    if (!p || (e == nullptr && n) || hp == stock[15]) return FALSE;
    if (start >= p->entries.size()) return FALSE;
    n = (UINT)std::min<size_t>(n, p->entries.size() - start);
    for (UINT i = 0; i < n; i++) {
        uint32_t &cur = p->entries[start + i];
        if (!((cur >> 24) & 1 /* PC_RESERVED */)) continue;
        cur = (cur & 0xFF000000u) | (uint32_t)e[i].peBlue << 16 | (uint32_t)e[i].peGreen << 8 | e[i].peRed;
    }
    return TRUE;
}
static UINT system_palette_use = 1;   /* SYSPAL_STATIC */
static WINAPI UINT tt_SetSystemPaletteUse(HDC h, UINT use)
{
    gdi_guard g;
    if (!gdi_get_dc(h) || (use != 1 && use != 2 && use != 3)) return 0;   /* SYSPAL_ERROR */
    UINT old = system_palette_use; system_palette_use = use;
    return old;
}
static WINAPI HGDIOBJ tt_CreateDIBPatternBrush(HANDLE mem, UINT usage)
{
    typedef void *(WINAPI *lock_t)(HANDLE); typedef BOOL (WINAPI *unlock_t)(HANDLE);
    void *p = mem ? ((lock_t)tt_builtin_lookup("kernel32", "GlobalLock"))(mem) : nullptr;
    if (!p) return nullptr;
    HGDIOBJ br = tt_CreateDIBPatternBrushPt(p, usage);
    ((unlock_t)tt_builtin_lookup("kernel32", "GlobalUnlock"))(mem);
    return br;
}
static WINAPI BOOL tt_FixBrushOrgEx(HDC h, int x, int y, POINT *old) { (void)h; (void)x; (void)y; (void)old; return FALSE; }   /* does nothing since Windows 2000 */
static WINAPI BOOL tt_UpdateColors(HDC h) { return gdi_get_dc(h) != nullptr; }   /* a true colour display: nothing to remap */
static WINAPI BOOL tt_GdiIsMetaFileDC(HDC h) { gdi_guard g; gdi_obj *o = gdi_get(h); return o && (o->type == G_METADC || o->type == G_ENHMETADC); }
static WINAPI BOOL tt_GdiIsPlayMetafileDC(HDC h) { (void)h; return FALSE; }
/* EnumObjects: the solid pens and the solid and hatched brushes a display offers */
static WINAPI int tt_EnumObjects(HDC h, int type, int (WINAPI *proc)(void *, LPARAM), LPARAM l)
{
    static const COLORREF colors[16] = { 0x000000, 0xFFFFFF, 0x0000FF, 0x00FF00, 0xFF0000, 0x00FFFF, 0xFF00FF, 0xFFFF00,
                                         0x000080, 0x008000, 0x008080, 0x800000, 0x800080, 0x808000, 0x808080, 0xC0C0C0 };
    if (!gdi_get_dc(h) || !proc) return 0;
    int ret = 0;
    if (type == 1 /* OBJ_PEN */) {
        for (COLORREF c : colors) { LOGPEN_ lp = { 0, { 1, 0 }, c }; if (!(ret = proc(&lp, l))) break; }
    } else if (type == 2 /* OBJ_BRUSH */) {
        for (COLORREF c : colors) { LOGBRUSH_ lb = { 0, c, 0 }; if (!(ret = proc(&lb, l))) return 0; }
        for (int i = 0; i <= 5; i++) { LOGBRUSH_ lb = { 2, 0, (ULONG_PTR)i }; if (!(ret = proc(&lb, l))) break; }
    }
    return ret;
}
/* DIB coordinates: bottom-up DIBs count y from the bottom */
static WINAPI int tt_StretchDIBits(HDC hd, int x, int y, int w, int h, int sx, int sy, int sw, int sh, const void *bits, const BIH *bi, UINT usage, DWORD rop)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hd);
    if (dc && dc->mf && bi) { tt_mf_dib(dc, x, y, w, h, sx, sy, sw, sh, bits, bi, usage, rop); return abs(sh); }
    dib_info d;
    if (!dc || !bits || !dib_parse(bi, usage, dc, false, &d)) return 0;
    gdi_bitmap view; dib_to_view(d, bits, &view);
    src_info si = dib_source(dc, &view);
    double top_y = d.h > 0 ? (double)view.h - sy - sh : sy;
    blit(dc, x, y, w, h, &si, sx, top_y, sw, sh, rop, dc->s.stretch);
    view.top = nullptr;
    return sh;
}
static WINAPI int tt_SetDIBitsToDevice(HDC hd, int x, int y, DWORD w, DWORD h, int sx, int sy, UINT start, UINT lines, const void *bits, const BIH *bi, UINT usage)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(hd);
    dib_info d;
    if (!dc || !bits || !dib_parse(bi, usage, dc, false, &d)) return 0;
    if (!lines) return 0;
    /* 'bits' holds scan lines start..start+lines-1 (counted from the bottom for bottom-up DIBs) */
    bool bottom_up = d.h > 0;
    if (bottom_up) { if (start >= (UINT)d.h) return 0; lines = std::min<UINT>(lines, (UINT)d.h - start); }
    if (lines > 0x7FFFFFFF) return 0;
    dib_info part = d; part.h = bottom_up ? (int)lines : -(int)lines;
    gdi_bitmap view; dib_to_view(part, bits, &view);
    src_info si = dib_source(dc, &view);
    /* the source rectangle inside the partial image */
    double top_y = bottom_up ? (double)start + lines - sy - (double)h : (double)sy - start;
    if (w > 0x7FFFFFFF || h > 0x7FFFFFFF) { view.top = nullptr; return (int)lines; }
    blit(dc, x, y, (int)w, (int)h, &si, sx, top_y, w, h, 0xCC0020, 1);
    view.top = nullptr;
    return (int)lines;
}
static WINAPI COLORREF tt_GetPixel(HDC h, int x, int y)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !dc->surface) return 0xFFFFFFFF;
    double dx, dy; gdi_lp_to_dp(dc, x, y, &dx, &dy);
    int px = (int)rnd(dx), py = (int)rnd(dy);
    if (px < dc->vis.left || py < dc->vis.top || px >= dc->vis.right || py >= dc->vis.bottom) return 0xFFFFFFFF;
    px += dc->origin.x; py += dc->origin.y;
    if (px < 0 || py < 0 || px >= dc->surface->w || py >= dc->surface->h) return 0xFFFFFFFF;
    uint32_t v; bitmap_to32(dc->surface, px, py, 1, 1, &v, 1);
    return gdi_colorref(v);
}
static WINAPI COLORREF tt_SetPixel(HDC h, int x, int y, COLORREF c)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0xFFFFFFFF;
    if (dc->mf) { tt_mf_pixel(dc, x, y, c); return c; }
    double dx, dy; gdi_lp_to_dp(dc, x, y, &dx, &dy);
    int px = (int)rnd(dx) + dc->origin.x, py = (int)rnd(dy) + dc->origin.y;
    RECT ch = { px, py, px + 1, py + 1 };
    gdi_view v;
    if (!gdi_begin(dc, &v, &ch)) return 0xFFFFFFFF;
    pixman_region32_t clip; gdi_clip_region(dc, &clip);
    gdi_paint p; p.color = gdi_dc_pixel(dc, c, false); p.rop2 = 13;
    bool in = pixman_region32_contains_point(&clip, px, py, nullptr);
    gdi_paint_pixel(&v, &clip, &p, px, py);
    pixman_region32_fini(&clip);
    if (!in) return 0xFFFFFFFF;
    gdi_end(dc, &ch);
    /* the colour the pixel got: the nearest one the bitmap can hold */
    if (dc->surface->bpp == 32) return gdi_colorref(p.color);
    uint32_t got; bitmap_to32(dc->surface, px, py, 1, 1, &got, 1);
    return gdi_colorref(got);
}
static WINAPI BOOL tt_SetPixelV(HDC h, int x, int y, COLORREF c) { return tt_SetPixel(h, x, y, c) != 0xFFFFFFFF; }
static WINAPI BOOL tt_ExtFloodFill(HDC h, int x, int y, COLORREF c, UINT type)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return FALSE;
    gdi_view v;
    if (!gdi_begin(dc, &v)) return FALSE;
    gdi_paint p;
    if (!gdi_brush_paint(dc, &p)) { gdi_end(dc, nullptr); return FALSE; }
    double dx, dy; gdi_lp_to_dp(dc, x, y, &dx, &dy);
    int sx = (int)rnd(dx) + dc->origin.x, sy = (int)rnd(dy) + dc->origin.y;
    pixman_region32_t clip; gdi_clip_region(dc, &clip);
    if (!pixman_region32_contains_point(&clip, sx, sy, nullptr)) { pixman_region32_fini(&clip); gdi_end(dc, nullptr); return FALSE; }
    uint32_t key = gdi_pixel(c);
    auto inside = [&](int px, int py) {
        uint32_t d = v.px[(long)py * v.pitch + px] & 0xFFFFFF;
        return type == 1 /* FLOODFILLSURFACE */ ? d == key : d != key;
    };
    std::vector<uint8_t> seen((size_t)v.w * v.h);
    std::vector<std::pair<int, int>> stack = { { sx, sy } };
    while (!stack.empty()) {
        auto [px, py] = stack.back(); stack.pop_back();
        if (px < 0 || py < 0 || px >= v.w || py >= v.h || seen[(size_t)py * v.w + px]) continue;
        if (!pixman_region32_contains_point(&clip, px, py, nullptr) || !inside(px, py)) continue;
        seen[(size_t)py * v.w + px] = 1;
        stack.push_back({ px + 1, py }); stack.push_back({ px - 1, py }); stack.push_back({ px, py + 1 }); stack.push_back({ px, py - 1 });
    }
    for (int py = 0; py < v.h; py++) for (int px = 0; px < v.w; px++) if (seen[(size_t)py * v.w + px]) gdi_paint_pixel(&v, &clip, &p, px, py);
    pixman_region32_fini(&clip);
    gdi_end(dc, nullptr);
    return TRUE;
}
static WINAPI BOOL tt_FloodFill(HDC h, int x, int y, COLORREF c) { return tt_ExtFloodFill(h, x, y, c, 0 /* FLOODFILLBORDER */); }

/* ---- colour tables of the DIB section selected into a memory DC */
static WINAPI UINT tt_GetDIBColorTable(HDC h, UINT start, UINT n, uint8_t *out)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->kind != 0 || !dc->surface || !dc->surface->dib || dc->surface->bpp > 8 || !out) return 0;
    UINT c = 0;
    for (; c < n && start + c < (UINT)dc->surface->ncolors; c++) {
        uint32_t p = dc->surface->pal[start + c];
        out[c * 4] = (uint8_t)p; out[c * 4 + 1] = (uint8_t)(p >> 8); out[c * 4 + 2] = (uint8_t)(p >> 16); out[c * 4 + 3] = 0;
    }
    return c;
}
static WINAPI UINT tt_SetDIBColorTable(HDC h, UINT start, UINT n, const uint8_t *in)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || dc->kind != 0 || !dc->surface || !dc->surface->dib || dc->surface->bpp > 8 || !in) return 0;
    UINT c = 0, max = 1u << dc->surface->bpp;
    dc->surface->inv_key.clear(); dc->surface->inv_idx.clear(); dc->surface->pal_id = gdi_new_pal_id();
    for (; c < n && start + c < max; c++) dc->surface->pal[start + c] = in[c * 4] | (uint32_t)in[c * 4 + 1] << 8 | (uint32_t)in[c * 4 + 2] << 16;
    if ((int)(start + c) > dc->surface->ncolors) dc->surface->ncolors = (int)(start + c);
    return c;
}

/* ------------------------------------------------------------------ bounds, metafiles, printing, misc */

static WINAPI UINT tt_SetBoundsRect(HDC h, const RECT *r, UINT flags)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc) return 0;
    UINT old = dc->track_bounds ? 4 /* DCB_ENABLE */ : 8 /* DCB_DISABLE */;
    if (flags & 1 /* DCB_RESET */) dc->bounds = {};
    if (flags & 2 /* DCB_ACCUMULATE */ && r) dc->bounds = *r;
    if (flags & 4) dc->track_bounds = true;
    if (flags & 8) dc->track_bounds = false;
    return old | (dc->bounds.right > dc->bounds.left ? 2 /* DCB_SET */ : 1 /* DCB_RESET */);
}
static WINAPI UINT tt_GetBoundsRect(HDC h, RECT *r, UINT flags)
{
    gdi_guard g; gdi_dc *dc = gdi_get_dc(h);
    if (!dc || !r) return 0;
    *r = dc->bounds;
    if (flags & 1) dc->bounds = {};
    return r->right > r->left ? 2 : 1;
}
static WINAPI BOOL tt_GdiComment(HDC h, UINT n, const BYTE *data) { (void)n; (void)data; return gdi_get_dc(h) != nullptr; }
static WINAPI int tt_StartDocW(HDC h, const void *di) { (void)h; (void)di; tt_set_last_error(ERROR_NOT_SUPPORTED); return -1; /* SP_ERROR: no printers */ }
static WINAPI int tt_StartDocA(HDC h, const void *di) { return tt_StartDocW(h, di); }
static WINAPI int tt_EndDoc(HDC h) { (void)h; return -1; }
static WINAPI int tt_StartPage(HDC h) { (void)h; return -1; }
static WINAPI int tt_EndPage(HDC h) { (void)h; return -1; }
static WINAPI int tt_AbortDoc(HDC h) { (void)h; return -1; }
static WINAPI int tt_SetAbortProc(HDC h, void *fn) { (void)h; (void)fn; return -1; }
static WINAPI BOOL tt_CancelDC(HDC h) { return gdi_get_dc(h) != nullptr; }
static WINAPI int tt_Escape(HDC h, int esc, int n, const void *in, void *out) { (void)h; (void)esc; (void)n; (void)in; (void)out; return 0; }
static WINAPI int tt_ExtEscape(HDC h, int esc, int n, const void *in, int on, void *out) { (void)h; (void)esc; (void)n; (void)in; (void)on; (void)out; return 0; }
static WINAPI BOOL tt_GetICMProfileW(HDC h, DWORD *n, LPWSTR name) { (void)h; (void)n; (void)name; tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
static WINAPI BOOL tt_GetICMProfileA(HDC h, DWORD *n, LPSTR name) { (void)h; (void)n; (void)name; tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
static WINAPI int tt_SetICMMode(HDC h, int m) { (void)h; return m == 1 ? 1 : 0; }
static WINAPI BOOL tt_GetDeviceGammaRamp(HDC dc, WORD *r) { (void)dc; if (!r) return FALSE; for (int c = 0; c < 3; c++) for (int i = 0; i < 256; i++) r[c * 256 + i] = (WORD)(i * 257); return TRUE; }
static WINAPI BOOL tt_SetDeviceGammaRamp(HDC dc, const WORD *r) { (void)dc; (void)r; return TRUE; }
static WINAPI BOOL tt_GdiIsMetaPrintDC(HDC h) { (void)h; return FALSE; }

static WINAPI BOOL tt_GetColorAdjustment(HDC h, void *ca) { (void)h; if (ca) memset(ca, 0, 24); return TRUE; }
static WINAPI BOOL tt_SetColorAdjustment(HDC h, const void *ca) { (void)h; (void)ca; return TRUE; }

/* user32 drawing that needs DC internals */
static WINAPI BOOL tt_DrawEdge(HDC h, RECT *r, UINT edge, UINT flags)
{
    if (!r) return FALSE;
    typedef DWORD (WINAPI *gsc_t)(int);
    static gsc_t gsc = (gsc_t)tt_builtin_lookup("user32", "GetSysColor");
    /* COLOR_3DHILIGHT 20, COLOR_3DLIGHT 22, COLOR_3DSHADOW 16, COLOR_3DDKSHADOW 21 */
    COLORREF outer_tl, outer_br, inner_tl, inner_br;
    bool raised_out = edge & 1, sunken_out = edge & 2, raised_in = edge & 4, sunken_in = edge & 8;
    outer_tl = raised_out ? gsc(22) : gsc(16); outer_br = raised_out ? gsc(21) : gsc(20);
    inner_tl = raised_in ? gsc(20) : gsc(21); inner_br = raised_in ? gsc(16) : gsc(22);
    RECT rc = *r;
    auto line = [&](COLORREF c, int l, int t, int rr, int b) { HGDIOBJ br = tt_CreateSolidBrush(c); RECT x = { l, t, rr, b }; tt_FillRect(h, &x, br); tt_DeleteObject(br); };
    auto ring = [&](bool on, COLORREF tl, COLORREF bri) {
        if (!on) return;
        if (flags & 2 /* BF_TOP */) line(tl, rc.left, rc.top, rc.right, rc.top + 1);
        if (flags & 1 /* BF_LEFT */) line(tl, rc.left, rc.top, rc.left + 1, rc.bottom);
        if (flags & 8 /* BF_BOTTOM */) line(bri, rc.left, rc.bottom - 1, rc.right, rc.bottom);
        if (flags & 4 /* BF_RIGHT */) line(bri, rc.right - 1, rc.top, rc.right, rc.bottom);
        if (flags & 1) rc.left++;
        if (flags & 2) rc.top++;
        if (flags & 4) rc.right--;
        if (flags & 8) rc.bottom--;
    };
    ring(raised_out || sunken_out, outer_tl, outer_br);
    ring(raised_in || sunken_in, inner_tl, inner_br);
    if (flags & 0x800 /* BF_MIDDLE */) line(gsc(15), rc.left, rc.top, rc.right, rc.bottom);
    if (flags & 0x2000 /* BF_ADJUST */) *r = rc;
    return TRUE;
}
/* a filled triangle pointing up (0), down (1), left (2) or right (3), `n` rows deep, its tip at the
 * centre of r shifted by (dx, dy) */
static void draw_arrow(HDC h, const RECT &r, int dir, int n, COLORREF c, int dx, int dy)
{
    HGDIOBJ br = tt_CreateSolidBrush(c);
    int cx = (r.left + r.right) / 2 + dx, cy = (r.top + r.bottom) / 2 + dy;
    for (int i = 0; i < n; i++) {
        RECT x;
        switch (dir) {
        case 0: x = { cx - i, cy - n / 2 + i, cx + i + 1, cy - n / 2 + i + 1 }; break;
        case 1: x = { cx - i, cy + (n - 1) / 2 - i, cx + i + 1, cy + (n - 1) / 2 - i + 1 }; break;
        case 2: x = { cx - n / 2 + i, cy - i, cx - n / 2 + i + 1, cy + i + 1 }; break;
        default: x = { cx + (n - 1) / 2 - i, cy - i, cx + (n - 1) / 2 - i + 1, cy + i + 1 }; break;
        }
        tt_FillRect(h, &x, br);
    }
    tt_DeleteObject(br);
}
/* DFC_BUTTON check boxes and radio buttons, drawn as Windows 10's themed glyphs (Titania's controls
 * all have the Windows 10 look): a 1 px box or circle, the check mark, the mixed-state square or the
 * radio dot in the frame's colour; DFCS_HOT, DFCS_PUSHED and DFCS_INACTIVE pick the hot, pressed and
 * disabled colours. The glyph is square, centred in r and scaled with it (13 px at 96 dpi). */
static void draw_button_glyph(HDC h, const RECT &r, bool radio, int check, UINT state)
{
    int w = r.right - r.left, hh = r.bottom - r.top, s = w < hh ? w : hh;
    if (s < 4) return;
    int x0 = r.left + (w - s) / 2, y0 = r.top + (hh - s) / 2;
    bool hot = state & 0x1000 /* DFCS_HOT */, pushed = state & 0x200 /* DFCS_PUSHED */, inactive = state & 0x100 /* DFCS_INACTIVE */;
    COLORREF frame = inactive ? 0xCCCCCC : pushed ? 0x995400 /* #005499 */ : hot ? 0xD77800 /* #0078D7 */ : 0x333333;
    COLORREF fill = pushed && !inactive ? 0xF7E4CC /* #CCE4F7 */ : 0xFFFFFF;
    COLORREF mark = inactive ? 0xCCCCCC : pushed ? 0x995400 : hot ? 0xD77800 : 0x000000;
    HGDIOBJ fb = tt_CreateSolidBrush(frame), ib = tt_CreateSolidBrush(fill), mb = tt_CreateSolidBrush(mark);
    auto px = [&](int x, int y, HGDIOBJ b) { RECT p = { x0 + x, y0 + y, x0 + x + 1, y0 + y + 1 }; tt_FillRect(h, &p, b); };
    if (!radio) {
        RECT box = { x0, y0, x0 + s, y0 + s }, in = { x0 + 1, y0 + 1, x0 + s - 1, y0 + s - 1 };
        tt_FillRect(h, &box, fb); tt_FillRect(h, &in, ib);
        if (check == 2) {   /* mixed: a square inside, 3 px from the frame at 13 px */
            int m = (s * 3 + 6) / 13;
            RECT q = { x0 + m, y0 + m, x0 + s - m, y0 + s - m };
            tt_FillRect(h, &q, mb);
        } else if (check == 1) {   /* the check mark: down from (3,6) to (5,8), then up to (10,3), 2 px thick at 13 px */
            double k = s / 13.0, t = s >= 20 ? 2.0 * k : 1.6;
            double ax = 2.5 * k, ay = 6.0 * k, bx = 5.0 * k, by = 8.5 * k, cx = 10.5 * k, cy = 3.0 * k;
            for (int y = 1; y < s - 1; y++)
                for (int x = 1; x < s - 1; x++) {
                    double fx = x + 0.5, fy = y + 0.5, d = 1e9;
                    const double seg[2][4] = { { ax, ay, bx, by }, { bx, by, cx, cy } };
                    for (auto &g : seg) {
                        double dx = g[2] - g[0], dy = g[3] - g[1], l = dx * dx + dy * dy;
                        double u = l > 0 ? ((fx - g[0]) * dx + (fy - g[1]) * dy) / l : 0;
                        if (u < 0) u = 0; else if (u > 1) u = 1;
                        double ex = g[0] + u * dx - fx, ey = g[1] + u * dy - fy, e = sqrt(ex * ex + ey * ey);
                        if (e < d) d = e;
                    }
                    if (d <= t / 2) px(x, y, mb);
                }
        }
    } else {
        double c = (s - 1) / 2.0, ro = s / 2.0, ri = ro - 1.0, rd = s * 3.0 / 13.0;   /* frame, inside, dot (6 px wide at 13 px) */
        for (int y = 0; y < s; y++)
            for (int x = 0; x < s; x++) {
                double d = sqrt((x - c) * (x - c) + (y - c) * (y - c));
                if (d > ro - 0.25) continue;
                if (check && d < rd) px(x, y, mb);
                else px(x, y, d >= ri - 0.25 ? fb : ib);
            }
    }
    tt_DeleteObject(fb); tt_DeleteObject(ib); tt_DeleteObject(mb);
}
/* DrawFrameControl: buttons with their glyphs. DFC_BUTTON check boxes and radio buttons (above),
 * DFC_SCROLL arrows, the combo box arrow and the size grip; DFC_MENU glyphs black on white (menus use
 * them as masks); other types as plain buttons. */
static WINAPI BOOL tt_DrawFrameControl(HDC h, RECT *r, UINT type, UINT state)
{
    if (!r || type < 1 || type > 5) return FALSE;
    typedef DWORD (WINAPI *gsc_t)(int);
    static gsc_t gsc = (gsc_t)tt_builtin_lookup("user32", "GetSysColor");
    RECT rc = *r;
    int w = rc.right - rc.left, hh = rc.bottom - rc.top, s = w < hh ? w : hh;
    UINT kind = state & 0xFF;
    if (type == 2 /* DFC_MENU */) {
        HGDIOBJ white = tt_CreateSolidBrush(0xFFFFFF);
        tt_FillRect(h, &rc, white); tt_DeleteObject(white);
        int n = s / 3 > 1 ? s / 3 : 1;
        if (kind == 0 /* DFCS_MENUARROW */) draw_arrow(h, rc, 3, n, 0, 0, 0);
        else if (kind == 4 /* DFCS_MENUARROWRIGHT */) draw_arrow(h, rc, 2, n, 0, 0, 0);
        else if (kind == 2 /* DFCS_MENUBULLET */) {
            int d = s / 3 > 2 ? s / 3 : 2, cx = (rc.left + rc.right) / 2, cy = (rc.top + rc.bottom) / 2;
            HGDIOBJ br = tt_CreateSolidBrush(0);
            for (int y = -d / 2; y < (d + 1) / 2; y++) {   /* a small disc */
                int half = (int)sqrt((double)(d * d) / 4.0 - (y + 0.5) * (y + 0.5));
                RECT x = { cx - half, cy + y, cx + half + (d & 1), cy + y + 1 };
                tt_FillRect(h, &x, br);
            }
            tt_DeleteObject(br);
        } else if (kind == 1 /* DFCS_MENUCHECK */) {   /* a check mark: a short stroke down, a long one up, 3 px thick */
            HGDIOBJ br = tt_CreateSolidBrush(0);
            int u = s / 8 > 1 ? s / 8 : 1, x0 = rc.left + (w - 6 * u) / 2, y0 = rc.top + (hh - 6 * u) / 2;
            for (int i = 0; i < 6 * u; i++) {   /* down for 2 units, then up for 4 */
                int y = i < 2 * u ? 2 * u + i : 4 * u - (i - 2 * u);
                RECT x = { x0 + i, y0 + y - u, x0 + i + 1, y0 + y + u };
                tt_FillRect(h, &x, br);
            }
            tt_DeleteObject(br);
        }
        return TRUE;
    }
    if (type == 4 /* DFC_BUTTON */ && kind != 0x10 /* DFCS_BUTTONPUSH */) {
        bool checked = state & 0x400 /* DFCS_CHECKED */;
        if (kind == 2 /* DFCS_BUTTONRADIOMASK: black where the radio glyph is, on white */) {
            HGDIOBJ white = tt_CreateSolidBrush(0xFFFFFF), black = tt_CreateSolidBrush(0);
            tt_FillRect(h, &rc, white);
            int x0 = rc.left + (w - s) / 2, y0 = rc.top + (hh - s) / 2;
            double c = (s - 1) / 2.0, ro = s / 2.0;
            for (int y = 0; y < s; y++)
                for (int x = 0; x < s; x++)
                    if (sqrt((x - c) * (x - c) + (y - c) * (y - c)) <= ro - 0.25) { RECT p = { x0 + x, y0 + y, x0 + x + 1, y0 + y + 1 }; tt_FillRect(h, &p, black); }
            tt_DeleteObject(white); tt_DeleteObject(black);
            return TRUE;
        }
        bool radio = kind == 4 /* DFCS_BUTTONRADIO */ || kind == 1 /* DFCS_BUTTONRADIOIMAGE */;
        draw_button_glyph(h, rc, radio, !checked ? 0 : kind == 8 /* DFCS_BUTTON3STATE */ ? 2 : 1, state);
        return TRUE;
    }
    bool pushed = state & 0x200 /* DFCS_PUSHED */, flat = state & 0x4000 /* DFCS_FLAT */, inactive = state & 0x100 /* DFCS_INACTIVE */;
    if (type == 3 /* DFC_SCROLL */ && (kind == 8 || kind == 0x10) /* DFCS_SCROLLSIZEGRIP(RIGHT) */) {
        HGDIOBJ face = tt_CreateSolidBrush(gsc(15));
        tt_FillRect(h, &rc, face); tt_DeleteObject(face);
        for (int k = 0; k < 3; k++) {   /* three diagonal ridges in the corner */
            for (int i = 0; i < s; i++) {
                int d = 4 * k + 2, x = rc.right - 1 - i, y = rc.bottom - 1 - (d - i);
                if (d - i < 0 || d - i >= s) continue;
                RECT a = { x, y, x + 1, y + 1 }, b2 = { x, y + 1, x + 1, y + 2 };
                HGDIOBJ hi = tt_CreateSolidBrush(gsc(20)), sh = tt_CreateSolidBrush(gsc(16));
                tt_FillRect(h, &a, hi); if (b2.bottom <= rc.bottom) tt_FillRect(h, &b2, sh);
                tt_DeleteObject(hi); tt_DeleteObject(sh);
            }
        }
        return TRUE;
    }
    if (pushed && flat) {   /* a pressed scroll bar arrow: flat, a shadow frame */
        HGDIOBJ face = tt_CreateSolidBrush(gsc(15)), sh = tt_CreateSolidBrush(gsc(16));
        tt_FillRect(h, &rc, face); tt_FrameRect(h, &rc, sh);
        tt_DeleteObject(face); tt_DeleteObject(sh);
    } else tt_DrawEdge(h, &rc, pushed ? 0xA /* EDGE_SUNKEN */ : 0x5 /* EDGE_RAISED */, 0x80F /* BF_RECT | BF_MIDDLE */);
    if (type == 3 && (kind <= 3 || kind == 5)) {
        int dir = kind == 5 ? 1 : (int)kind, n = s / 4 > 1 ? s / 4 : 1, off = pushed ? 1 : 0;
        if (inactive) { draw_arrow(h, rc, dir, n, gsc(20), off + 1, off + 1); draw_arrow(h, rc, dir, n, gsc(16), off, off); }
        else draw_arrow(h, rc, dir, n, gsc(18) /* COLOR_BTNTEXT */, off, off);
    }
    return TRUE;
}
/* DefWindowProc's WM_ERASEBKGND: the class background brush */
extern "C++" bool tt_gdi_erase_background(HWND hwnd, HDC dc)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w || !w->cls || !w->cls->background) return false;
    RECT r = { 0, 0, w->client.right - w->client.left, w->client.bottom - w->client.top };
    tt_FillRect(dc, &r, (HGDIOBJ)w->cls->background);
    return true;
}

/* ------------------------------------------------------------------ system colours (user32) */

static COLORREF sys_colors[31] = {
    0xC8C8C8, 0x000000, 0xD1B499, 0xDBCDBF, 0xF0F0F0, 0xFFFFFF, 0x646464, 0x000000, 0x000000, 0x000000, 0xB4B4B4,
    0xFCF7F4, 0xABABAB, 0xD77800, 0xFFFFFF, 0xF0F0F0, 0xA0A0A0, 0x6D6D6D, 0x000000, 0x000000, 0xFFFFFF, 0x696969,
    0xE3E3E3, 0x000000, 0xE1FFFF, 0xB5B5B5, 0xCC6600, 0xEAD1B9, 0xF2E4D7, 0xFF9933, 0xF0F0F0,
};
static HGDIOBJ sys_brushes[31];
static WINAPI DWORD tt_GetSysColor(int i) { return i >= 0 && i < 31 ? sys_colors[i] : 0; }
static WINAPI HGDIOBJ tt_GetSysColorBrush(int i)
{
    if (i < 0 || i >= 31) return nullptr;
    gdi_guard g;
    if (!sys_brushes[i]) {   /* stock-like: DeleteObject leaves them alone */
        sys_brushes[i] = tt_CreateSolidBrush(sys_colors[i]);
        if (gdi_obj *o = gdi_get(sys_brushes[i])) o->stock = true;
    }
    return sys_brushes[i];
}
static WINAPI BOOL tt_SetSysColors(int n, const INT *idx, const COLORREF *c)
{
    gdi_guard g;
    for (int k = 0; k < n; k++) if (idx[k] >= 0 && idx[k] < 31) {
        sys_colors[idx[k]] = c[k] & 0xFFFFFF;
        if (gdi_brush *b = static_cast<gdi_brush *>(gdi_get(sys_brushes[idx[k]], G_BRUSH))) b->color = sys_colors[idx[k]];
    }
    return TRUE;
}

TT_EXPORTS("gdi32", gdi32_core,
    TT_X(GetStockObject), TT_X(CreatePen), TT_X(CreatePenIndirect), TT_X(ExtCreatePen), TT_X(CreateSolidBrush), TT_X(CreateHatchBrush),
    TT_X(CreatePatternBrush), TT_X(CreateBrushIndirect), TT_X(CreateDIBPatternBrushPt), TT_X(CreatePalette), TT_X(CreateHalftonePalette),
    TT_X(GetPaletteEntries), TT_X(SetPaletteEntries), TT_X(ResizePalette), TT_X(LineDDA), TT_X(GetNearestPaletteIndex), TT_X(CreateBitmap), TT_X(CreateBitmapIndirect),
    TT_X(CreateCompatibleBitmap), TT_X(CreateDiscardableBitmap), TT_X(GetBitmapBits), TT_X(SetBitmapBits), TT_X(GetBitmapDimensionEx),
    TT_X(SetBitmapDimensionEx), TT_X(CreateDIBSection), TT_X(CreateDIBitmap), TT_X(GetDIBits), TT_X(SetDIBits), TT_X(GetDIBColorTable),
    TT_X(SetDIBColorTable), TT_X(GetObjectW), TT_X(GetObjectA), TT_X(GetObjectType), TT_X(DeleteObject), TT_X(UnrealizeObject),
    TT_X(CreateCompatibleDC), TT_X(CreateDCW), TT_X(CreateDCA), TT_X(CreateICW), TT_X(CreateICA), TT_X(DeleteDC), TT_X(ResetDCW),
    TT_X(SaveDC), TT_X(RestoreDC), TT_X(GetTextColor), TT_X(SetTextColor), TT_X(GetBkColor), TT_X(SetBkColor), TT_X(GetDCBrushColor),
    TT_X(SetDCBrushColor), TT_X(GetDCPenColor), TT_X(SetDCPenColor), TT_X(GetTextCharacterExtra), TT_X(SetTextCharacterExtra),
    TT_X(GetLayout), TT_X(SetLayout), TT_X(GetBkMode), TT_X(SetBkMode), TT_X(GetROP2), TT_X(SetROP2), TT_X(GetPolyFillMode),
    TT_X(SetPolyFillMode), TT_X(GetStretchBltMode), TT_X(SetStretchBltMode), TT_X(GetTextAlign), TT_X(SetTextAlign), TT_X(GetArcDirection),
    TT_X(SetArcDirection), TT_X(GetGraphicsMode), TT_X(SetGraphicsMode), TT_X(GetRelAbs), TT_X(SetRelAbs), TT_X(SetMiterLimit),
    TT_X(GetMiterLimit), TT_X(GetBrushOrgEx), TT_X(SetBrushOrgEx), TT_X(SetTextJustification), TT_X(GetCurrentPositionEx), TT_X(GetDCOrgEx),
    TT_X(LPtoDP), TT_X(DPtoLP), TT_X(GetMapMode), TT_X(SetMapMode), TT_X(GetWindowOrgEx), TT_X(SetWindowOrgEx), TT_X(OffsetWindowOrgEx),
    TT_X(GetViewportOrgEx), TT_X(SetViewportOrgEx), TT_X(OffsetViewportOrgEx), TT_X(GetWindowExtEx), TT_X(GetViewportExtEx),
    TT_X(SetWindowExtEx), TT_X(SetViewportExtEx), TT_X(ScaleViewportExtEx), TT_X(ScaleWindowExtEx), TT_X(GetWorldTransform), TT_X(GetTransform),
    TT_X(SetWorldTransform), TT_X(ModifyWorldTransform), TT_X(CombineTransform), TT_X(GetDeviceCaps), TT_X(SelectObject),
    TT_X(GetCurrentObject), TT_X(SelectPalette), TT_X(RealizePalette), TT_X(GetSystemPaletteEntries), TT_X(GetSystemPaletteUse),
    TT_X(GetNearestColor), TT_X(CreateRectRgn), TT_X(CreateRectRgnIndirect), TT_X(CreateEllipticRgn), TT_X(CreateEllipticRgnIndirect),
    TT_X(CreateRoundRectRgn), TT_X(CreatePolyPolygonRgn), TT_X(CreatePolygonRgn), TT_X(CombineRgn), TT_X(SetRectRgn), TT_X(OffsetRgn),
    TT_X(GetRgnBox), TT_X(PtInRegion), TT_X(RectInRegion), TT_X(EqualRgn), TT_X(GetRegionData), TT_X(ExtCreateRegion),
    TT_X(ExtSelectClipRgn), TT_X(SelectClipRgn), TT_X(IntersectClipRect), TT_X(ExcludeClipRect), TT_X(OffsetClipRgn), TT_X(GetClipBox),
    TT_X(GetClipRgn), TT_X(GetRandomRgn), TT_X(GetMetaRgn), TT_X(SetMetaRgn), TT_X(PtVisible), TT_X(RectVisible), TT_X(GdiFlush),
    TT_X(GdiSetBatchLimit), TT_X(GdiGetBatchLimit), TT_X(FillRgn), TT_X(PaintRgn), TT_X(InvertRgn), TT_X(FrameRgn), TT_X(PatBlt),
    TT_X(StretchBlt), TT_X(BitBlt), TT_X(MaskBlt), TT_X(PlgBlt), TT_X(GdiAlphaBlend), TT_X(GdiTransparentBlt), TT_X(GdiGradientFill), TT_X(StretchDIBits),
    TT_X(SetDIBitsToDevice), TT_X(GetPixel), TT_X(SetPixel), TT_X(SetPixelV), TT_X(ExtFloodFill), TT_X(FloodFill), TT_X(SetBoundsRect),
    TT_X(GetBoundsRect),
    TT_X(GdiComment), TT_X(StartDocW), TT_X(StartDocA), TT_X(EndDoc), TT_X(StartPage),
    TT_X(EndPage), TT_X(AbortDoc), TT_X(SetAbortProc), TT_X(CancelDC), TT_X(Escape), TT_X(ExtEscape), TT_X(GetICMProfileW),
    TT_X(GetICMProfileA), TT_X(SetICMMode), TT_X(GetDeviceGammaRamp), TT_X(SetDeviceGammaRamp), TT_X(GdiIsMetaPrintDC),
    TT_X(GetColorAdjustment), TT_X(SetColorAdjustment))
TT_EXPORTS("gdi32", gdi32_more,
    TT_X(AnimatePalette), TT_X(SetSystemPaletteUse), TT_X(CreateDIBPatternBrush), TT_X(FixBrushOrgEx), TT_X(UpdateColors),
    TT_X(GdiIsMetaFileDC), TT_X(GdiIsPlayMetafileDC), TT_X(EnumObjects))
/* msimg32 forwards to gdi32 */
TT_EXPORTS("msimg32", msimg32, { "AlphaBlend", (void *)tt_GdiAlphaBlend }, { "TransparentBlt", (void *)tt_GdiTransparentBlt }, { "GradientFill", (void *)tt_GdiGradientFill })
TT_EXPORTS("user32", user32_gdi,
    TT_X(GetDC), TT_X(GetWindowDC), TT_X(GetDCEx), TT_X(ReleaseDC), TT_X(WindowFromDC), TT_X(BeginPaint), TT_X(EndPaint), TT_X(FillRect),
    TT_X(FrameRect), TT_X(InvertRect), TT_X(DrawFocusRect), TT_X(DrawEdge), TT_X(DrawFrameControl), TT_X(GetSysColor),
    TT_X(GetSysColorBrush), TT_X(SetSysColors))
