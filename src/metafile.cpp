/*
 * gdi32: Windows metafiles (WMF) and enhanced metafiles (EMF).
 *
 *  - Recording: CreateMetaFile / CreateEnhMetaFile DCs keep a gdi_mf recorder (gdi_dc::mf). The GDI
 *    functions in gdi.cpp and gdi_draw.cpp hand it their calls (tt_mf_* below) instead of drawing:
 *    state (colours, modes, mapping, SaveDC/RestoreDC, clipping rectangles), lines and shapes,
 *    PatBlt, blits and DIBs (as STRETCHDIB/EMR_STRETCHDIBITS records), and object selection (pens,
 *    brushes, fonts and palettes become creation records in the metafile's object table; deleting
 *    the object frees its slot). Text output is recorded by gdi_text.cpp's owner (not yet: see
 *    docs/IMPORT_GAPS.md).
 *  - Close*MetaFile produce the standard file formats (METAHEADER + records; ENHMETAHEADER with
 *    bounds, frame, description); a file name writes them to disk as Windows does.
 *  - Playback: PlayMetaFile / EnumMetaFile / PlayMetaFileRecord and PlayEnhMetaFile /
 *    EnumEnhMetaFile / PlayEnhMetaFileRecord replay the records through the GDI functions with an
 *    object table; PlayEnhMetaFile maps the picture's frame onto the given rectangle with a world
 *    transform.
 *  - Conversions replay one format into a recorder of the other: SetWinMetaFileBits (WMF -> EMF),
 *    GetWinMetaFileBits (EMF -> WMF). Copy/Get/Set*Bits, file loading (placeable WMF headers too),
 *    descriptions and palettes complete the API.
 */
#include "gdi.h"
#include "util/code_ptr.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/host_io.h"
#include "util/guest_array.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include <memory>
#include <new>
#include <queue>
#include <string>
#include <unordered_map>
#include <math.h>
#include <string.h>

#define MF_GDI_API(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })
#define G32(name, ...) using name##_t = __VA_ARGS__; static void *name##_slot_ = nullptr; const name##_t name##_ = (name##_t)tt_cached_builtin(&name##_slot_, "gdi32", "" #name)

namespace {
typedef struct { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG biXPelsPerMeter, biYPelsPerMeter; DWORD biClrUsed, biClrImportant; } BIH_;
struct XFORM_ { float eM11, eM12, eM21, eM22, eDx, eDy; };
typedef std::vector<uint8_t> bytes;
void put16(bytes &b, int v) { b.push_back((uint8_t)v); b.push_back((uint8_t)(v >> 8)); }
void put32(bytes &b, uint32_t v) { for (int i = 0; i < 4; i++) b.push_back((uint8_t)(v >> (i * 8))); }
uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
uint32_t get32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
int16_t s16(const uint8_t *p) { return (int16_t)get16(p); }
int32_t s32(const uint8_t *p) { return (int32_t)get32(p); }

/* our record vocabulary, encoded per format */
enum mf_op { O_BKMODE, O_ROP2, O_POLYFILL, O_STRETCH, O_MAPMODE, O_TEXTALIGN, O_RESTOREDC, O_SAVEDC, O_TEXTCOLOR, O_BKCOLOR,
          O_WINORG, O_WINEXT, O_VPORG, O_VPEXT, O_MOVETO, O_LINETO, O_RECTANGLE, O_ELLIPSE, O_INTERSECT, O_EXCLUDE,
          O_ARC, O_CHORD, O_PIE, O_POLYGON, O_POLYLINE, O_POLYBEZIER, O_POLYLINETO, O_POLYBEZIERTO };
/* WMF function numbers / EMF record types */
const uint16_t wmf_fn[] = { 0x0102, 0x0104, 0x0106, 0x0107, 0x0103, 0x012E, 0x0127, 0x001E, 0x0209, 0x0201,
                            0x020B, 0x020C, 0x020D, 0x020E, 0x0214, 0x0213, 0x041B, 0x0418, 0x0416, 0x0415,
                            0x0817, 0x0830, 0x081A, 0x0324, 0x0325, 0, 0, 0 };
const uint32_t emr_type[] = { 18, 20, 19, 21, 17, 22, 34, 33, 24, 25, 10, 9, 12, 11, 27, 54, 43, 42, 30, 29, 45, 46, 47, 3, 4, 2, 6, 5 };
}

struct gdi_mf {
    bool emf;
    bytes d;                     /* the records (EMF: after the header written at close) */
    DWORD nrec = 0, maxrec = 0;  /* maxrec: the longest WMF record in words */
    std::vector<HGDIOBJ> objs;   /* the object table (WMF index / EMF index - 1); nullptr = free */
    std::priority_queue<size_t, std::vector<size_t>, std::greater<size_t>> free_slots;
    std::unordered_map<HGDIOBJ, size_t> obj_map;
    size_t maxobjs = 0;
    RECT bounds = { 0x7FFFFFFF, 0x7FFFFFFF, (LONG)0x80000000, (LONG)0x80000000 };
    RECT frame = {}; bool have_frame = false;
    SIZE dev_px = { 1920, 1080 }, dev_mm = { 508, 286 };
    std::u16string desc, file;
    HDC hdc = nullptr;
    HANDLE fh = (HANDLE)(intptr_t)-1;   /* open write handle for disk-backed recording */
    int dc_brush_slot = -1, dc_pen_slot = -1;
    std::vector<uint32_t> eof_pal;
};

namespace {
std::vector<gdi_mf *> live;      /* recorders, for DeleteObject (under the GDI lock) */

void begin(gdi_mf *m, uint32_t emr, uint16_t wfn, size_t *start)
{
    *start = m->d.size();
    if (m->emf) { put32(m->d, emr); put32(m->d, 0); }
    else { put32(m->d, 0); put16(m->d, wfn); }
}
void end(gdi_mf *m, size_t start)
{
    while ((m->d.size() - start) % (m->emf ? 4 : 2)) m->d.push_back(0);
    uint32_t n = (uint32_t)(m->d.size() - start);
    if (m->emf) memcpy(&m->d[start + 4], &n, 4);
    else { n /= 2; memcpy(&m->d[start], &n, 4); if (n > m->maxrec) m->maxrec = n; }
    m->nrec++;
}
/* room in d for n bytes more and a record's padding: a vector that finds no memory ends the process.
 * shortcut: another thread can take the memory between free and reserve; an allocator that can fail, once that is seen */
bool room(bytes &d, size_t n)
{
    size_t want = 0;
    if (!tt::checked_add(d.size(), n, &want) || !tt::checked_add(want, (size_t)4u, &want) ||
        !tt::try_vec_grow(d, want)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    return true;
}
/* n bytes of the program's memory at the end of d, zeros for NULL: false when they cannot be read or do not fit (all under the GDI
 * lock). n is what the program says: nothing is allocated before that much can be read */
bool put_guest(bytes &d, const void *p, size_t n)
{
    uint8_t part[2048];
    if ((p && !tt_mem_readable(p, n)) || !room(d, n)) return false;
    if (!p) { d.insert(d.end(), n, 0); return true; }
    for (size_t at = 0, c; at < n; at += c) {
        c = std::min(n - at, sizeof part);
        if (!tt_peek_copy(part, (const uint8_t *)p + at, c)) return false;
        d.insert(d.end(), part, part + c);
    }
    return true;
}
/* EMF bounds: device coordinates of what the record covers */
void grow(gdi_dc *dc, int x, int y)
{
    if (dc->path.open) return;
    G32(LPtoDP, BOOL (WINAPI *)(HDC, POINT *, int));
    POINT p = { x, y };
    LPtoDP_((HDC)dc->handle, &p, 1);
    RECT &b = dc->mf->bounds;
    if (p.x < b.left) b.left = p.x;
    if (p.y < b.top) b.top = p.y;
    if (p.x > b.right) b.right = p.x;
    if (p.y > b.bottom) b.bottom = p.y;
}
int stock_index(HGDIOBJ h)
{
    G32(GetStockObject, HGDIOBJ (WINAPI *)(int));
    for (int i = 0; i <= 19; i++) if (GetStockObject_(i) == h) return i;
    return -1;
}
size_t mf_alloc_slot(gdi_mf *m)
{
    while (!m->free_slots.empty()) {
        size_t s = m->free_slots.top();
        m->free_slots.pop();
        if (s < m->objs.size() && !m->objs[s]) return s;
    }
    size_t s = m->objs.size();
    m->objs.push_back(nullptr);
    if (m->objs.size() > m->maxobjs) m->maxobjs = m->objs.size();
    return s;
}
void mf_free_slot(gdi_mf *m, size_t s)
{
    if (s >= m->objs.size()) return;
    HGDIOBJ prev = m->objs[s];
    if (prev) {
        auto it = m->obj_map.find(prev);
        if (it != m->obj_map.end() && it->second == s) m->obj_map.erase(it);
        m->objs[s] = nullptr;
    }
    m->free_slots.push(s);
}
/* the object's slot in the table, creating it in the metafile first */
int object_slot(gdi_dc *dc, HGDIOBJ h, gdi_obj *o)
{
    gdi_mf *m = dc->mf;
    auto it = m->obj_map.find(h);
    if (it != m->obj_map.end() && it->second < m->objs.size() && m->objs[it->second] == h) return (int)it->second;
    size_t slot = mf_alloc_slot(m);
    m->objs[slot] = h;
    m->obj_map[h] = slot;
    size_t s;
    uint32_t ei = (uint32_t)slot + 1;
    switch (o->type) {
    case G_PEN: case G_EXTPEN: {
        gdi_pen *p = static_cast<gdi_pen *>(o);
        if (m->emf && p->ext) {
            uint32_t ns = (uint32_t)p->user_style.size();
            uint32_t rec_sz = 56u + ns * 4u;   /* Win11: extra trailing 0 DWORD after elpStyleEntry[ns] */
            begin(m, 95 /* EMR_EXTCREATEPEN */, 0, &s);
            put32(m->d, ei); put32(m->d, rec_sz); put32(m->d, 0); put32(m->d, rec_sz); put32(m->d, 0);
            put32(m->d, (uint32_t)p->style); put32(m->d, (uint32_t)p->width); put32(m->d, (uint32_t)p->brush_style);
            put32(m->d, p->color); put32(m->d, (uint32_t)p->hatch); put32(m->d, ns);
            for (DWORD st : p->user_style) put32(m->d, st);
            put32(m->d, 0);
        } else if (m->emf) {
            begin(m, 38, 0, &s); put32(m->d, ei); put32(m->d, (uint32_t)p->style); put32(m->d, (uint32_t)p->width); put32(m->d, 0); put32(m->d, p->color);
        } else {
            begin(m, 0, 0x02FA, &s); put16(m->d, p->style & 0xFFFF); put16(m->d, p->width); put16(m->d, 0); put32(m->d, p->color);
        }
        break;
    }
    case G_BRUSH: {
        gdi_brush *b = static_cast<gdi_brush *>(o);
        if ((b->style == 3 || b->style == 5) && !b->dib_bmi.empty()) {
            if (m->emf) {
                bool mono = b->mono;
                uint32_t rt = mono ? 93u /* EMR_CREATEMONOBRUSH */ : 94u /* EMR_CREATEDIBPATTERNBRUSHPT */;
                uint32_t usage = mono ? 2u /* DIB_PAL_INDICES */ : b->dib_usage;
                size_t bmi_len = (mono && b->dib_bmi.size() >= 40) ? 40u : b->dib_bmi.size();
                size_t bmi_pad = (bmi_len + 3u) & ~3u;
                begin(m, rt, 0, &s);
                put32(m->d, ei); put32(m->d, usage);
                put32(m->d, 36u); put32(m->d, (uint32_t)bmi_len);
                put32(m->d, (uint32_t)(36u + bmi_pad)); put32(m->d, (uint32_t)b->dib_bits.size());
                put32(m->d, 0x20000000u);   /* Win11 4-byte reserved gap before BMI */
                m->d.insert(m->d.end(), b->dib_bmi.begin(), b->dib_bmi.begin() + (long)bmi_len);
                while ((m->d.size() - s) % 4) m->d.push_back(0);
                m->d.insert(m->d.end(), b->dib_bits.begin(), b->dib_bits.end());
            } else {
                begin(m, 0, 0x0142 /* META_DIBCREATEPATTERNBRUSH */, &s);
                put16(m->d, b->style == 3 ? 3 : 5); put16(m->d, (int)b->dib_usage);
                m->d.insert(m->d.end(), b->dib_bmi.begin(), b->dib_bmi.end());
                m->d.insert(m->d.end(), b->dib_bits.begin(), b->dib_bits.end());
            }
            break;
        }
        int style = b->style == 3 || b->style == 5 ? 0 : b->style;
        if (m->emf) { begin(m, 39, 0, &s); put32(m->d, ei); put32(m->d, (uint32_t)style); put32(m->d, b->color); put32(m->d, (uint32_t)b->hatch); }
        else { begin(m, 0, 0x02FC, &s); put16(m->d, style); put32(m->d, b->color); put16(m->d, b->hatch); }
        break;
    }
    case G_FONT: {
        const LOGFONTW_ &lf = static_cast<gdi_font *>(o)->lf;
        if (m->emf) {   /* EMR_EXTCREATEFONTINDIRECTW: the LOGFONTW as the program gave it (a 32-char face unterminated) */
            begin(m, 82, 0, &s); put32(m->d, ei);
            LOGFONTW_ given = lf;
            given.lfFaceName[31] = static_cast<gdi_font *>(o)->face_last;
            const uint8_t *p = (const uint8_t *)&given; m->d.insert(m->d.end(), p, p + sizeof given);
        } else {        /* LOGFONT16, the face in ANSI */
            begin(m, 0, 0x02FB, &s);
            put16(m->d, lf.lfHeight); put16(m->d, lf.lfWidth); put16(m->d, lf.lfEscapement); put16(m->d, lf.lfOrientation); put16(m->d, lf.lfWeight);
            const BYTE b[8] = { lf.lfItalic, lf.lfUnderline, lf.lfStrikeOut, lf.lfCharSet, lf.lfOutPrecision, lf.lfClipPrecision, lf.lfQuality, lf.lfPitchAndFamily };
            m->d.insert(m->d.end(), b, b + 8);
            char face[32] = {}; tt_utf16_to_utf8(lf.lfFaceName, -1, face, 32); face[31] = 0;
            m->d.insert(m->d.end(), face, face + 32);
        }
        break;
    }
    case G_PAL: {
        gdi_palette *p = static_cast<gdi_palette *>(o);
        if (m->emf) {
            begin(m, 49, 0, &s); put32(m->d, ei); put16(m->d, 0x300); put16(m->d, (int)p->entries.size());
            for (uint32_t e : p->entries) {
                uint32_t v = e & 0x00FFFFFFu;   /* Win11 clears peFlags in EMR_CREATEPALETTE */
                put32(m->d, v);
                m->eof_pal.push_back(v);
            }
        } else {
            begin(m, 0, 0x00F7, &s); put16(m->d, 0x300); put16(m->d, (int)p->entries.size());
            for (uint32_t e : p->entries) put32(m->d, e);
        }
        break;
    }
    default: mf_free_slot(m, slot); return -1;
    }
    end(m, s);
    return (int)slot;
}
}

/* ---------------------------------------------------------------- the recording side (gdi.h) */

void tt_mf_grow(gdi_dc *dc, int x, int y) { if (dc && dc->mf) grow(dc, x, y); }
void tt_mf_int(gdi_dc *dc, int o, int v)
{
    gdi_mf *m = dc->mf; size_t s;
    begin(m, emr_type[o], wmf_fn[o], &s);
    if (o == O_SAVEDC) {}
    else if (m->emf) put32(m->d, (uint32_t)v);
    else if (o == O_TEXTALIGN) put32(m->d, (uint32_t)v);   /* Windows writes the alignment as two words */
    else put16(m->d, v);
    end(m, s);
}
void tt_mf_color(gdi_dc *dc, int o, COLORREF c) { gdi_mf *m = dc->mf; size_t s; begin(m, emr_type[o], wmf_fn[o], &s); put32(m->d, c); end(m, s); }
WINAPI void tt_mf_xy(gdi_dc *dc, int o, int x, int y)
{
    gdi_mf *m = dc->mf; size_t s;
    begin(m, emr_type[o], wmf_fn[o], &s);
    if (m->emf) { put32(m->d, (uint32_t)x); put32(m->d, (uint32_t)y); }
    else { put16(m->d, y); put16(m->d, x); }
    end(m, s);
    if (o == O_LINETO || o == O_MOVETO) grow(dc, x, y);
}
/* EMF shape boxes (Rectangle, Ellipse, RoundRect, Arc, Chord, Pie, ArcTo):
 * In GM_COMPATIBLE (1), Win11 skips empty boxes (l == r || t == b), sorts corners into
 * device-order (left <= right, top <= bottom), and stores inclusive lower-right corners by
 * stepping inward one device pixel in logical units (Q66 / sweep121). */
static bool emf_box_prep(gdi_dc *dc, int *l, int *t, int *r, int *b, RECT *dev_bounds)
{
    G32(LPtoDP, BOOL (WINAPI *)(HDC, POINT *, int));
    if (dc->s.graphics == 1) {
        if (*l == *r || *t == *b) return false;
        POINT dp[2] = { { *l, *t }, { *r, *b } };
        LPtoDP_((HDC)dc->handle, dp, 2);
        G32(DPtoLP, BOOL (WINAPI *)(HDC, POINT *, int));
        POINT u[2] = { { 0, 0 }, { 1, 1 } };
        DPtoLP_((HDC)dc->handle, u, 2);
        uint32_t dx = (uint32_t)u[1].x - (uint32_t)u[0].x;
        uint32_t dy = (uint32_t)u[1].y - (uint32_t)u[0].y;
        if (dp[0].x > dp[1].x || (dp[0].x == dp[1].x && ((int)dx < 0 ? *l < *r : *l > *r))) {
            std::swap(*l, *r);
            std::swap(dp[0].x, dp[1].x);
        }
        if (dp[0].y > dp[1].y || (dp[0].y == dp[1].y && ((int)dy < 0 ? *t < *b : *t > *b))) {
            std::swap(*t, *b);
            std::swap(dp[0].y, dp[1].y);
        }
        *r = (int)((uint32_t)*r - dx);
        *b = (int)((uint32_t)*b - dy);
        *dev_bounds = { dp[0].x, dp[0].y,
                        dp[1].x > dp[0].x ? dp[1].x - 1 : dp[0].x,
                        dp[1].y > dp[0].y ? dp[1].y - 1 : dp[0].y };
        return true;
    }
    POINT dp[4] = { { *l, *t }, { *r, *t }, { *r, *b }, { *l, *b } };
    LPtoDP_((HDC)dc->handle, dp, 4);
    LONG x0 = dp[0].x, x1 = dp[0].x, y0 = dp[0].y, y1 = dp[0].y;
    for (int i = 1; i < 4; i++) {
        if (dp[i].x < x0) x0 = dp[i].x;
        if (dp[i].x > x1) x1 = dp[i].x;
        if (dp[i].y < y0) y0 = dp[i].y;
        if (dp[i].y > y1) y1 = dp[i].y;
    }
    *dev_bounds = { x0, y0, x1, y1 };
    return true;
}
static void grow_dev_rect(gdi_dc *dc, const RECT &rc)
{
    if (dc->path.open || rc.right < rc.left || rc.bottom < rc.top) return;
    RECT &b = dc->mf->bounds;
    if (rc.left < b.left) b.left = rc.left;
    if (rc.top < b.top) b.top = rc.top;
    if (rc.right > b.right) b.right = rc.right;
    if (rc.bottom > b.bottom) b.bottom = rc.bottom;
}
void tt_mf_rect(gdi_dc *dc, int o, int l, int t, int r, int b)
{
    gdi_mf *m = dc->mf; size_t s;
    if (m->emf && (o == O_RECTANGLE || o == O_ELLIPSE)) {
        RECT db;
        if (!emf_box_prep(dc, &l, &t, &r, &b, &db)) return;
        begin(m, emr_type[o], 0, &s);
        put32(m->d, (uint32_t)l); put32(m->d, (uint32_t)t); put32(m->d, (uint32_t)r); put32(m->d, (uint32_t)b);
        end(m, s);
        grow_dev_rect(dc, db);
        return;
    }
    begin(m, emr_type[o], wmf_fn[o], &s);
    if (m->emf) {
        put32(m->d, (uint32_t)l); put32(m->d, (uint32_t)t); put32(m->d, (uint32_t)r); put32(m->d, (uint32_t)b);
    } else { put16(m->d, b); put16(m->d, r); put16(m->d, t); put16(m->d, l); }
    end(m, s);
}
void tt_mf_roundrect(gdi_dc *dc, int l, int t, int r, int b, int w, int h)
{
    gdi_mf *m = dc->mf; size_t s;
    if (m->emf) {
        RECT db;
        if (!emf_box_prep(dc, &l, &t, &r, &b, &db)) return;
        begin(m, 44, 0, &s);
        for (int v : { l, t, r, b, w, h }) put32(m->d, (uint32_t)v);
        end(m, s);
        grow_dev_rect(dc, db);
        return;
    }
    begin(m, 0, 0x061C, &s);
    for (int v : { h, w, b, r, t, l }) put16(m->d, v);
    end(m, s);
}
void tt_mf_arc(gdi_dc *dc, int o, int l, int t, int r, int b, int xs, int ys, int xe, int ye)
{
    gdi_mf *m = dc->mf; size_t s;
    if (m->emf) {
        RECT db;
        if (!emf_box_prep(dc, &l, &t, &r, &b, &db)) return;
        begin(m, emr_type[o], 0, &s);
        for (int v : { l, t, r, b, xs, ys, xe, ye }) put32(m->d, (uint32_t)v);
        end(m, s);
        grow_dev_rect(dc, db);
        return;
    }
    begin(m, 0, wmf_fn[o], &s);
    for (int v : { ye, xe, ys, xs, b, r, t, l }) put16(m->d, v);
    end(m, s);
}
static bool fits16(const POINT *p, int n)
{
    for (int i = 0; i < n; i++) if (p[i].x != (int16_t)p[i].x || p[i].y != (int16_t)p[i].y) return false;
    return true;
}
void tt_mf_poly(gdi_dc *dc, int o, const POINT *p, int n)
{
    gdi_mf *m = dc->mf; size_t s;
    if (!m->emf && !wmf_fn[o]) {             /* WMF has no Bezier/PolylineTo: line segments */
        if (o == O_POLYLINETO || o == O_POLYBEZIERTO) { for (int i = o == O_POLYBEZIERTO ? 2 : 0; i < n; i += o == O_POLYBEZIERTO ? 3 : 1) tt_mf_xy(dc, O_LINETO, p[i].x, p[i].y); return; }
        o = O_POLYLINE;
    }
    bool small = m->emf && fits16(p, n);
    begin(m, emr_type[o] + (small ? 83 : 0), wmf_fn[o], &s);   /* EMR_POLY*16 when every point fits (Windows) */
    if (m->emf) {
        RECT bb = { 0, 0, -1, -1 };
        put32(m->d, 0); put32(m->d, 0); put32(m->d, 0); put32(m->d, 0);   /* rclBounds: filled below */
        size_t at = m->d.size() - 16;
        put32(m->d, (uint32_t)n);
        for (int i = 0; i < n; i++) {
            if (small) { put16(m->d, p[i].x); put16(m->d, p[i].y); } else { put32(m->d, (uint32_t)p[i].x); put32(m->d, (uint32_t)p[i].y); }
            if (!dc->path.open) {
                if (!i) bb = { p[i].x, p[i].y, p[i].x, p[i].y };
                else { if (p[i].x < bb.left) bb.left = p[i].x; if (p[i].y < bb.top) bb.top = p[i].y; if (p[i].x > bb.right) bb.right = p[i].x; if (p[i].y > bb.bottom) bb.bottom = p[i].y; }
            }
        }
        memcpy(&m->d[at], &bb, 16);
    } else {
        put16(m->d, n);
        for (int i = 0; i < n; i++) { put16(m->d, p[i].x); put16(m->d, p[i].y); }
    }
    end(m, s);
    for (int i = 0; i < n; i++) grow(dc, p[i].x, p[i].y);
}
void tt_mf_polypolygon(gdi_dc *dc, const POINT *p, const int *counts, int npoly)
{
    gdi_mf *m = dc->mf; size_t s;
    int total = 0; for (int i = 0; i < npoly; i++) total += counts[i];
    if (m->emf) {
        bool small = fits16(p, total);
        begin(m, small ? 91 /* EMR_POLYPOLYGON16 */ : 8, 0, &s);
        for (int i = 0; i < 4; i++) put32(m->d, 0);
        put32(m->d, (uint32_t)npoly); put32(m->d, (uint32_t)total);
        for (int i = 0; i < npoly; i++) put32(m->d, (uint32_t)counts[i]);
        for (int i = 0; i < total; i++) {
            if (small) { put16(m->d, p[i].x); put16(m->d, p[i].y); } else { put32(m->d, (uint32_t)p[i].x); put32(m->d, (uint32_t)p[i].y); }
        }
    } else {
        begin(m, 0, 0x0538, &s);
        put16(m->d, npoly);
        for (int i = 0; i < npoly; i++) put16(m->d, counts[i]);
        for (int i = 0; i < total; i++) { put16(m->d, p[i].x); put16(m->d, p[i].y); }
    }
    end(m, s);
    for (int i = 0; i < total; i++) grow(dc, p[i].x, p[i].y);
}
void tt_mf_polypolyline(gdi_dc *dc, const POINT *p, const DWORD *counts, DWORD npoly)
{
    gdi_mf *m = dc->mf; size_t s;
    if (!m || !m->emf) return;
    DWORD total = 0; bool valid_poly = npoly > 0;
    for (DWORD i = 0; i < npoly; i++) { if (counts[i] < 2) valid_poly = false; total += counts[i]; }
    bool small = fits16(p, (int)total);
    begin(m, small ? 90 /* EMR_POLYPOLYLINE16 */ : 7 /* EMR_POLYPOLYLINE */, 0, &s);
    RECT bb = { 0, 0, -1, -1 };
    if (valid_poly && !dc->path.open) {
        for (DWORD i = 0; i < total; i++) {
            if (!i) bb = { p[i].x, p[i].y, p[i].x, p[i].y };
            else { if (p[i].x < bb.left) bb.left = p[i].x; if (p[i].y < bb.top) bb.top = p[i].y; if (p[i].x > bb.right) bb.right = p[i].x; if (p[i].y > bb.bottom) bb.bottom = p[i].y; }
        }
    }
    for (LONG v : { bb.left, bb.top, bb.right, bb.bottom }) put32(m->d, (uint32_t)v);
    put32(m->d, npoly); put32(m->d, total);
    for (DWORD i = 0; i < npoly; i++) put32(m->d, counts[i]);
    for (DWORD i = 0; i < total; i++) {
        if (small) { put16(m->d, p[i].x); put16(m->d, p[i].y); } else { put32(m->d, (uint32_t)p[i].x); put32(m->d, (uint32_t)p[i].y); }
    }
    end(m, s);
    if (valid_poly) for (DWORD i = 0; i < total; i++) grow(dc, p[i].x, p[i].y);
}
void tt_mf_polydraw(gdi_dc *dc, const POINT *p, const BYTE *types, int n)
{
    gdi_mf *m = dc->mf; size_t s;
    if (!m || !m->emf) return;
    bool small = fits16(p, n);
    begin(m, small ? 92 /* EMR_POLYDRAW16 */ : 56 /* EMR_POLYDRAW */, 0, &s);
    RECT bb = { 0, 0, -1, -1 };
    if (!dc->path.open) {
        for (int i = 0; i < n; i++) {
            if (!i) bb = { p[i].x, p[i].y, p[i].x, p[i].y };
            else { if (p[i].x < bb.left) bb.left = p[i].x; if (p[i].y < bb.top) bb.top = p[i].y; if (p[i].x > bb.right) bb.right = p[i].x; if (p[i].y > bb.bottom) bb.bottom = p[i].y; }
        }
    }
    for (LONG v : { bb.left, bb.top, bb.right, bb.bottom }) put32(m->d, (uint32_t)v);
    put32(m->d, (uint32_t)n);
    for (int i = 0; i < n; i++) {
        if (small) { put16(m->d, p[i].x); put16(m->d, p[i].y); } else { put32(m->d, (uint32_t)p[i].x); put32(m->d, (uint32_t)p[i].y); }
    }
    for (int i = 0; i < n; i++) m->d.push_back(types[i]);
    end(m, s);
    for (int i = 0; i < n; i++) grow(dc, p[i].x, p[i].y);
}
void tt_mf_anglearc(gdi_dc *dc, int x, int y, DWORD radius, float start, float sweep)
{
    gdi_mf *m = dc->mf; size_t s;
    if (!m || !m->emf) return;
    begin(m, 41 /* EMR_ANGLEARC */, 0, &s);
    put32(m->d, (uint32_t)x); put32(m->d, (uint32_t)y); put32(m->d, radius);
    uint32_t bs = 0, bw = 0; memcpy(&bs, &start, 4); memcpy(&bw, &sweep, 4);
    put32(m->d, bs); put32(m->d, bw);
    end(m, s);
    grow(dc, x - (int)radius, y - (int)radius); grow(dc, x + (int)radius, y + (int)radius);
}
void tt_mf_arcto(gdi_dc *dc, int l, int t, int r, int b, int xs, int ys, int xe, int ye)
{
    gdi_mf *m = dc->mf; size_t s;
    if (!m || !m->emf) return;
    RECT db;
    if (!emf_box_prep(dc, &l, &t, &r, &b, &db)) return;
    begin(m, 55 /* EMR_ARCTO */, 0, &s);
    for (int v : { l, t, r, b, xs, ys, xe, ye }) put32(m->d, (uint32_t)v);
    end(m, s);
    grow_dev_rect(dc, db);
}
void tt_mf_floodfill(gdi_dc *dc, int x, int y, COLORREF c, UINT type)
{
    gdi_mf *m = dc->mf; size_t s;
    if (m->emf) {
        begin(m, 53 /* EMR_EXTFLOODFILL */, 0, &s);
        put32(m->d, (uint32_t)x); put32(m->d, (uint32_t)y); put32(m->d, c); put32(m->d, type);
    } else {
        begin(m, 0, 0x0548 /* META_EXTFLOODFILL */, &s);
        put16(m->d, (int)type); put32(m->d, c); put16(m->d, y); put16(m->d, x);
    }
    end(m, s);
}
void tt_mf_realize_palette(gdi_dc *dc)
{
    gdi_mf *m = dc->mf; size_t s;
    if (m->emf) begin(m, 52 /* EMR_REALIZEPALETTE */, 0, &s);
    else begin(m, 0, 0x0035 /* META_REALIZEPALETTE */, &s);
    end(m, s);
}
void tt_mf_xform(gdi_dc *dc, const float xf[6], DWORD mode, bool modify)
{
    gdi_mf *m = dc->mf; size_t s;
    if (!m || !m->emf) return;
    begin(m, modify ? 36 /* EMR_MODIFYWORLDTRANSFORM */ : 35 /* EMR_SETWORLDTRANSFORM */, 0, &s);
    const uint8_t *p = (const uint8_t *)xf;
    m->d.insert(m->d.end(), p, p + 24);
    if (modify) put32(m->d, mode);
    end(m, s);
}
void tt_mf_icm(gdi_dc *dc, int mode)
{
    gdi_mf *m = dc->mf; size_t s;
    if (!m || !m->emf) return;
    begin(m, 98 /* EMR_SETICMMODE */, 0, &s);
    put32(m->d, (uint32_t)mode);
    end(m, s);
}
void tt_mf_miter(gdi_dc *dc, float limit)
{
    gdi_mf *m = dc->mf; size_t s;
    if (!m || !m->emf) return;
    uint32_t bits = 0; memcpy(&bits, &limit, 4);
    begin(m, 58 /* EMR_SETMITERLIMIT */, 0, &s);
    put32(m->d, bits);
    end(m, s);
}
void tt_mf_clip_rgn(gdi_dc *dc, const pixman_region32_t *rgn, int mode)
{
    gdi_mf *m = dc->mf; size_t s;
    if (!m) return;
    if (m->emf) {
        begin(m, 75 /* EMR_EXTSELECTCLIPRGN */, 0, &s);
        if (!rgn) {
            put32(m->d, 0); put32(m->d, (uint32_t)mode);
        } else {
            int n = 0;
            const pixman_box32_t *boxes = pixman_region32_rectangles(const_cast<pixman_region32_t *>(rgn), &n);
            const pixman_box32_t *ext = pixman_region32_extents(const_cast<pixman_region32_t *>(rgn));
            uint32_t cb = 32u + (uint32_t)n * 16u;
            put32(m->d, cb); put32(m->d, (uint32_t)mode);
            put32(m->d, 32); put32(m->d, 1 /* RDH_RECTANGLES */); put32(m->d, (uint32_t)n); put32(m->d, (uint32_t)n * 16u);
            put32(m->d, (uint32_t)ext->x1); put32(m->d, (uint32_t)ext->y1); put32(m->d, (uint32_t)ext->x2); put32(m->d, (uint32_t)ext->y2);
            for (int i = 0; i < n; i++) {
                put32(m->d, (uint32_t)boxes[i].x1); put32(m->d, (uint32_t)boxes[i].y1);
                put32(m->d, (uint32_t)boxes[i].x2); put32(m->d, (uint32_t)boxes[i].y2);
            }
        }
        end(m, s);
        return;
    }
    /* WMF: META_CREATEREGION (0x06FF) + META_SELECTOBJECT (0x012D) when selecting a non-null region */
    if (!rgn) return;
    int n = 0;
    const pixman_box32_t *boxes = pixman_region32_rectangles(const_cast<pixman_region32_t *>(rgn), &n);
    const pixman_box32_t *ext = pixman_region32_extents(const_cast<pixman_region32_t *>(rgn));
    size_t slot = mf_alloc_slot(m);
    /* group sorted boxes into horizontal scans */
    struct scan_t { int y1, y2; std::vector<std::pair<int, int>> xs; };
    std::vector<scan_t> scans;
    for (int i = 0; i < n; i++) {
        if (!scans.empty() && scans.back().y1 == boxes[i].y1 && scans.back().y2 == boxes[i].y2)
            scans.back().xs.push_back({ boxes[i].x1, boxes[i].x2 });
        else
            scans.push_back({ boxes[i].y1, boxes[i].y2, { { boxes[i].x1, boxes[i].x2 } } });
    }
    int max_scan = 0;
    uint16_t rgn_bytes = 24;
    for (const auto &sc : scans) {
        if ((int)sc.xs.size() * 2 > max_scan) max_scan = (int)sc.xs.size() * 2;
        rgn_bytes = (uint16_t)(rgn_bytes + 8 + sc.xs.size() * 4);
    }
    begin(m, 0, 0x06FF /* META_CREATEREGION */, &s);
    put16(m->d, 0); put16(m->d, 6); put16(m->d, 0x2F6); put16(m->d, 0);
    put16(m->d, rgn_bytes); put16(m->d, (int)scans.size()); put16(m->d, max_scan);
    put16(m->d, ext->x1); put16(m->d, ext->y1); put16(m->d, ext->x2); put16(m->d, ext->y2);
    for (const auto &sc : scans) {
        int c2 = (int)sc.xs.size() * 2;
        put16(m->d, c2); put16(m->d, sc.y1); put16(m->d, sc.y2);
        for (auto &x : sc.xs) { put16(m->d, x.first); put16(m->d, x.second); }
        put16(m->d, c2);
    }
    end(m, s);
    begin(m, 0, 0x012D /* META_SELECTOBJECT */, &s); put16(m->d, (int)slot); end(m, s);
    begin(m, 0, 0x01F0 /* META_DELETEOBJECT */, &s); put16(m->d, (int)slot); end(m, s);
    mf_free_slot(m, slot);
}
void tt_mf_pixel(gdi_dc *dc, int x, int y, COLORREF c)
{
    gdi_mf *m = dc->mf; size_t s;
    if (m->emf) { begin(m, 15, 0, &s); put32(m->d, (uint32_t)x); put32(m->d, (uint32_t)y); put32(m->d, c); }
    else { begin(m, 0, 0x041F, &s); put32(m->d, c); put16(m->d, y); put16(m->d, x); }
    end(m, s);
    grow(dc, x, y);
}
void tt_mf_patblt(gdi_dc *dc, int x, int y, int w, int h, DWORD rop)
{
    gdi_mf *m = dc->mf; size_t s;
    if (m->emf) {   /* EMR_BITBLT without a source */
        G32(LPtoDP, BOOL (WINAPI *)(HDC, POINT *, int));
        POINT pts[2] = { { x, y }, { (LONG)((uint32_t)x + (uint32_t)w), (LONG)((uint32_t)y + (uint32_t)h) } };
        LPtoDP_((HDC)dc->handle, pts, 2);
        LONG x0 = std::min(pts[0].x, pts[1].x), xhi = std::max(pts[0].x, pts[1].x);
        LONG y0 = std::min(pts[0].y, pts[1].y), yhi = std::max(pts[0].y, pts[1].y);
        bool nonempty = (xhi > x0 && yhi > y0);
        begin(m, 76, 0, &s);
        if (nonempty) {
            put32(m->d, (uint32_t)x0); put32(m->d, (uint32_t)y0);
            put32(m->d, (uint32_t)(xhi - 1)); put32(m->d, (uint32_t)(yhi - 1));
        } else {
            put32(m->d, 0); put32(m->d, 0); put32(m->d, (uint32_t)-1); put32(m->d, (uint32_t)-1);
        }
        for (int v : { x, y, w, h }) put32(m->d, (uint32_t)v);
        put32(m->d, rop);
        for (int i = 0; i < 2; i++) put32(m->d, 0);   /* xSrc, ySrc */
        float xf[6] = { 1, 0, 0, 1, 0, 0 }; const uint8_t *q = (const uint8_t *)xf; m->d.insert(m->d.end(), q, q + 24);
        for (int i = 0; i < 6; i++) put32(m->d, 0);   /* crBkColorSrc, iUsageSrc, offBmiSrc, cbBmiSrc, offBitsSrc, cbBitsSrc */
        end(m, s);
        if (nonempty) grow_dev_rect(dc, { x0, y0, xhi - 1, yhi - 1 });
    } else {
        begin(m, 0, 0x061D, &s);
        put32(m->d, rop); put16(m->d, h); put16(m->d, w); put16(m->d, y); put16(m->d, x);
        end(m, s);
    }
}
/* a DIB drawn into the rectangle: META_STRETCHDIB / EMR_STRETCHDIBITS */
/* Snapshot and probe a guest DIB header + palette once with 64-bit overflow checks. */
static bool mf_dib_snapshot(const void *bih, UINT usage, bool for_emf, bytes *out_bmi, size_t *out_nbits, size_t *out_stride, int *out_comp)
{
    uint32_t sz = 0;
    if (!bih || usage > 2 || !tt_peek_copy(&sz, bih, 4)) return false;
    if (sz == 12) {
        uint8_t core[12];
        if (!tt_peek_copy(core, bih, 12)) return false;
        memcpy(core, &sz, 4);
        uint32_t w = get16(core + 4), h = get16(core + 6), bpp = get16(core + 10);
        if (!w || !h || !bpp || bpp > 32) return false;
        uint64_t stride64 = (((uint64_t)w * (uint64_t)bpp + 31u) / 32u) * 4u;
        uint64_t nbits64 = 0;
        if (!tt::checked_mul(stride64, (uint64_t)h, &nbits64) ||
            nbits64 > (uint64_t)UINT32_MAX || nbits64 > (uint64_t)SIZE_MAX) return false;
        size_t pal_src_bytes = 0;
        uint32_t nc = (bpp <= 8 && usage != 2) ? (1u << bpp) : 0u;
        if (nc) {
            pal_src_bytes = (size_t)nc * (usage == 1 ? 2u : 3u);
        }
        bytes pal(pal_src_bytes);
        if (!tt_peek_copy(pal.data(), (const uint8_t *)bih + 12, pal_src_bytes)) return false;
        if (for_emf) {
            BIH_ bi = {};
            bi.biSize = sizeof bi; bi.biWidth = (LONG)w; bi.biHeight = (LONG)h; bi.biPlanes = 1; bi.biBitCount = (WORD)bpp;
            bi.biSizeImage = 0;   /* Win11 leaves biSizeImage=0 when upgrading BITMAPCOREHEADER */
            out_bmi->assign((const uint8_t *)&bi, (const uint8_t *)&bi + sizeof bi);
            if (nc) {
                if (usage == 1) out_bmi->insert(out_bmi->end(), pal.begin(), pal.end());
                else for (uint32_t i = 0; i < nc; i++) {
                    uint8_t q[4] = { pal[i * 3], pal[i * 3 + 1], pal[i * 3 + 2], 0 };
                    out_bmi->insert(out_bmi->end(), q, q + 4);
                }
            }
        } else {
            out_bmi->assign(core, core + 12);
            out_bmi->insert(out_bmi->end(), pal.begin(), pal.end());
        }
        *out_stride = (size_t)stride64;
        *out_nbits = (size_t)nbits64;
        if (out_comp) *out_comp = 0;
        return true;
    }
    if (sz < sizeof(BIH_)) return false;
    BIH_ bi;
    if (!tt_peek_copy(&bi, bih, sizeof bi)) return false;
    bi.biSize = sz;
    if (bi.biWidth <= 0 || !bi.biHeight || bi.biHeight == INT32_MIN || bi.biBitCount > 32) return false;
    int comp = (int)bi.biCompression;
    if (bi.biBitCount == 0 && comp != 4 && comp != 5) return false;
    uint64_t table = std::max<uint64_t>(sz, comp == 3 ? 52u : 40u);
    uint32_t max_clr = (bi.biBitCount > 0 && bi.biBitCount <= 8) ? (1u << bi.biBitCount) : 0u;
    uint32_t colors = (bi.biBitCount > 0 && bi.biBitCount <= 8) ? (bi.biClrUsed && bi.biClrUsed <= max_clr ? bi.biClrUsed : max_clr) : 0u;
    uint64_t entry = usage == 2 ? 0u : (usage == 1 ? 2u : 4u);
    uint64_t bmi64 = 0;
    if (!tt::checked_add(table, (uint64_t)colors * entry, &bmi64) ||
        bmi64 > (uint64_t)UINT32_MAX || bmi64 > (uint64_t)SIZE_MAX) return false;
    uint64_t stride64 = (((uint64_t)bi.biWidth * (uint64_t)bi.biBitCount + 31u) / 32u) * 4u;
    uint64_t ah = (uint64_t)(bi.biHeight < 0 ? -(int64_t)bi.biHeight : (int64_t)bi.biHeight);
    uint64_t nbits64 = 0;
    if (comp == 1 || comp == 2) {
        nbits64 = bi.biSizeImage;
    } else {
        if (!tt::checked_mul(stride64, ah, &nbits64)) return false;
    }
    if (nbits64 > (uint64_t)UINT32_MAX || nbits64 > (uint64_t)SIZE_MAX) return false;
    if (!put_guest(*out_bmi, bih, (size_t)bmi64)) return false;
    memcpy(out_bmi->data(), &bi, sizeof bi);
    *out_stride = (size_t)stride64;
    *out_nbits = (size_t)nbits64;
    if (out_comp) *out_comp = comp;
    return true;
}
bool tt_mf_dib_checked(gdi_dc *dc, int x, int y, int w, int h, int sx, int sy, int sw, int sh, const void *bits, const void *bih, UINT usage, DWORD rop)
{
    gdi_mf *m = dc->mf; size_t s;
    size_t bmi = 0, nbits = 0, stride = 0;
    bytes bmibuf;
    if (!mf_dib_snapshot(bih, usage, m->emf, &bmibuf, &nbits, &stride, nullptr)) return false;
    bmi = bmibuf.size();
    if (m->emf) {
        size_t bmi_pad = 0;
        if (!tt::checked_add(bmi, (size_t)3u, &bmi_pad)) return false;
        bmi_pad &= ~(size_t)3u;
        uint64_t rec_sz = 0;
        if (!tt::checked_add((uint64_t)80u, (uint64_t)bmi_pad, &rec_sz) ||
            !tt::checked_add(rec_sz, (uint64_t)nbits, &rec_sz) ||
            rec_sz > (uint64_t)UINT32_MAX || rec_sz > (uint64_t)SIZE_MAX ||
            (bits && !tt_mem_readable(bits, nbits)) ||
            !room(m->d, (size_t)rec_sz))
            return false;
        begin(m, 81, 0, &s);
        for (int v : { x, y, x + w - 1, y + h - 1, x, y, sx, sy, sw, sh }) put32(m->d, (uint32_t)v);
        put32(m->d, 80); put32(m->d, (uint32_t)bmi); put32(m->d, (uint32_t)(80 + bmi_pad)); put32(m->d, (uint32_t)nbits);
        put32(m->d, usage); put32(m->d, rop); put32(m->d, (uint32_t)w); put32(m->d, (uint32_t)h);
        m->d.insert(m->d.end(), bmibuf.begin(), bmibuf.end());
        while (m->d.size() % 4) m->d.push_back(0);
    } else {
        uint64_t rec_sz = 0;
        if (!tt::checked_add((uint64_t)28u, (uint64_t)bmi, &rec_sz) ||
            !tt::checked_add(rec_sz, (uint64_t)nbits, &rec_sz) ||
            rec_sz > (uint64_t)UINT32_MAX || rec_sz > (uint64_t)SIZE_MAX ||
            (bits && !tt_mem_readable(bits, nbits)) ||
            !room(m->d, (size_t)rec_sz))
            return false;
        begin(m, 0, 0x0F43, &s);
        put32(m->d, rop); put16(m->d, usage); put16(m->d, sh); put16(m->d, sw); put16(m->d, sy); put16(m->d, sx);
        put16(m->d, h); put16(m->d, w); put16(m->d, y); put16(m->d, x);
        m->d.insert(m->d.end(), bmibuf.begin(), bmibuf.end());
    }
    if (!put_guest(m->d, bits, nbits)) { m->d.resize(s); return false; }   /* no record */
    end(m, s);
    if (m->emf && !dc->path.open) {
        G32(LPtoDP, BOOL (WINAPI *)(HDC, POINT *, int));
        POINT pts[2] = { { x, y }, { x + w, y + h } };
        LPtoDP_((HDC)dc->handle, pts, 2);
        LONG x0 = std::min(pts[0].x, pts[1].x), x1 = std::max(pts[0].x, pts[1].x) - 1;
        LONG y0 = std::min(pts[0].y, pts[1].y), y1 = std::max(pts[0].y, pts[1].y) - 1;
        if (x1 >= x0 && y1 >= y0) {
            RECT &b = m->bounds;
            if (x0 < b.left) b.left = x0;
            if (y0 < b.top) b.top = y0;
            if (x1 > b.right) b.right = x1;
            if (y1 > b.bottom) b.bottom = y1;
        }
    }
    return true;
}
void tt_mf_dib(gdi_dc *dc, int x, int y, int w, int h, int sx, int sy, int sw, int sh, const void *bits, const void *bih, UINT usage, DWORD rop)
{
    tt_mf_dib_checked(dc, x, y, w, h, sx, sy, sw, sh, bits, bih, usage, rop);
}
bool tt_mf_setdibits_checked(gdi_dc *dc, int x, int y, DWORD w, DWORD h, int sx, int sy, UINT start, UINT lines, const void *bits, const void *bih, UINT usage)
{
    gdi_mf *m = dc->mf; size_t s;
    size_t bmi = 0, nbits = 0, stride = 0;
    int comp = 0;
    bytes bmibuf;
    if (!mf_dib_snapshot(bih, usage, m->emf, &bmibuf, &nbits, &stride, &comp)) return false;
    bmi = bmibuf.size();
    UINT rec_lines = lines;
    if (m->emf) {
        if (comp != 1 && comp != 2 && stride && lines) {
            if (h && lines > h) rec_lines = (UINT)h;
            uint64_t lbytes = (uint64_t)stride * (uint64_t)rec_lines;
            if (lbytes < nbits) nbits = (size_t)lbytes;
        }
        size_t bmi_pad = 0;
        if (!tt::checked_add(bmi, (size_t)3u, &bmi_pad)) return false;
        bmi_pad &= ~(size_t)3u;
        uint64_t rec_sz = 0;
        if (!tt::checked_add((uint64_t)76u, (uint64_t)bmi_pad, &rec_sz) ||
            !tt::checked_add(rec_sz, (uint64_t)nbits, &rec_sz) ||
            rec_sz > (uint64_t)UINT32_MAX || rec_sz > (uint64_t)SIZE_MAX ||
            (bits && !tt_mem_readable(bits, nbits)) ||
            !room(m->d, (size_t)rec_sz))
            return false;
        begin(m, 80, 0, &s);
        for (int v : { x, y, x + (int)w - 1, y + (int)h - 1, x, y, sx, sy, (int)w, (int)h }) put32(m->d, (uint32_t)v);
        put32(m->d, 76); put32(m->d, (uint32_t)bmi); put32(m->d, (uint32_t)(76 + bmi_pad)); put32(m->d, (uint32_t)nbits);
        put32(m->d, usage); put32(m->d, start); put32(m->d, rec_lines);
        m->d.insert(m->d.end(), bmibuf.begin(), bmibuf.end());
        while (m->d.size() % 4) m->d.push_back(0);
    } else {
        if (comp != 1 && comp != 2 && stride && lines) {
            uint64_t lbytes = (uint64_t)stride * (uint64_t)lines;
            if (lbytes < nbits) nbits = (size_t)lbytes;
        }
        uint64_t rec_sz = 0;
        if (!tt::checked_add((uint64_t)24u, (uint64_t)bmi, &rec_sz) ||
            !tt::checked_add(rec_sz, (uint64_t)nbits, &rec_sz) ||
            rec_sz > (uint64_t)UINT32_MAX || rec_sz > (uint64_t)SIZE_MAX ||
            (bits && !tt_mem_readable(bits, nbits)) ||
            !room(m->d, (size_t)rec_sz))
            return false;
        begin(m, 0, 0x0D33, &s);
        put16(m->d, usage); put16(m->d, lines); put16(m->d, start); put16(m->d, sy); put16(m->d, sx);
        put16(m->d, (int)h); put16(m->d, (int)w); put16(m->d, y); put16(m->d, x);
        m->d.insert(m->d.end(), bmibuf.begin(), bmibuf.end());
    }
    if (!put_guest(m->d, bits, nbits)) { m->d.resize(s); return false; }   /* no record */
    end(m, s);
    grow(dc, x, y); grow(dc, x + (int)w - 1, y + (int)h - 1);
    return true;
}
void tt_mf_text(gdi_dc *dc, int x, int y, UINT opts, const RECT *rc, const WCHAR *str, int n, const int *dx, const int *syn_dx, const RECT *bounds)
{
    gdi_mf *m = dc->mf; size_t s;
    if (!str || n <= 0) n = 0;
    bool pdy = (opts & 0x2000 /* ETO_PDY */) != 0;
    if (m->emf) {
        const int *edx = dx ? dx : syn_dx;
        size_t str_bytes = (size_t)n * 2u, str_pad = (str_bytes + 3u) & ~3u;
        uint32_t off_str = n ? 76u : 0u;
        uint32_t off_dx = (edx && n) ? (uint32_t)(76u + str_pad) : 0u;
        begin(m, 84 /* EMR_EXTTEXTOUTW */, 0, &s);
        RECT b = bounds ? *bounds : ((rc && (opts & 6)) ? *rc : RECT{ 0, 0, -1, -1 });
        for (LONG v : { b.left, b.top, b.right, b.bottom }) put32(m->d, (uint32_t)v);
        put32(m->d, (uint32_t)dc->s.graphics);
        float ex = 0.0f, ey = 0.0f;
        if (dc->s.graphics == 1 /* GM_COMPATIBLE */) {
            double sx = dc->s.wnd_ext.cx && dc->s.vp_ext.cx ? (double)dc->s.wnd_ext.cx / (double)dc->s.vp_ext.cx : 1.0;
            double sy = dc->s.wnd_ext.cy && dc->s.vp_ext.cy ? (double)dc->s.wnd_ext.cy / (double)dc->s.vp_ext.cy : 1.0;
            ex = (float)(100.0 * ((double)m->dev_mm.cx / (double)std::max<LONG>(1, m->dev_px.cx)) / sx);
            ey = (float)(100.0 * ((double)m->dev_mm.cy / (double)std::max<LONG>(1, m->dev_px.cy)) / sy);
        }
        const uint8_t *p = (const uint8_t *)&ex; m->d.insert(m->d.end(), p, p + 4);
        p = (const uint8_t *)&ey; m->d.insert(m->d.end(), p, p + 4);
        put32(m->d, (uint32_t)x); put32(m->d, (uint32_t)y); put32(m->d, (uint32_t)n);
        put32(m->d, off_str); put32(m->d, opts);
        RECT r = rc ? *rc : RECT{ 0, 0, -1, -1 };
        for (LONG v : { r.left, r.top, r.right, r.bottom }) put32(m->d, (uint32_t)v);
        put32(m->d, off_dx);
        if (n) {
            const uint8_t *q = (const uint8_t *)str; m->d.insert(m->d.end(), q, q + str_bytes);
            while (m->d.size() % 4) m->d.push_back(0);
            if (edx) { size_t cnt = pdy ? (size_t)n * 2u : (size_t)n; for (size_t i = 0; i < cnt; i++) put32(m->d, (uint32_t)edx[i]); }
        }
        end(m, s);
        if (b.right >= b.left && b.bottom >= b.top) { grow(dc, b.left, b.top); grow(dc, b.right, b.bottom); }
    } else {
        std::string a;
        if (n) {
            int need = tt_utf16_to_acp(str, n, nullptr, 0);
            if (need > 0) { a.resize((size_t)need); tt_utf16_to_acp(str, n, a.data(), need); }
        }
        UINT wopts = rc ? opts : (opts & ~6u);
        begin(m, 0, 0x0A32 /* META_EXTTEXTOUT */, &s);
        put16(m->d, y); put16(m->d, x); put16(m->d, (int)a.size()); put16(m->d, (int)wopts);
        if (rc && (wopts & 6)) { put16(m->d, rc->left); put16(m->d, rc->top); put16(m->d, rc->right); put16(m->d, rc->bottom); }
        if (!a.empty()) {
            m->d.insert(m->d.end(), (const uint8_t *)a.data(), (const uint8_t *)a.data() + a.size());
            if (a.size() & 1) m->d.push_back(0);
        }
        if (dx && !a.empty()) for (size_t i = 0; i < a.size(); i++) {
            size_t idx = i < (size_t)n ? i : (size_t)n - 1;
            put16(m->d, dx[pdy ? idx * 2 : idx]);
        }
        end(m, s);
    }
    grow(dc, x, y);
}
/* Pack a source DC's selected bitmap in its native DIB format (1/4/8bpp with color table,
 * 16/32bpp with BI_BITFIELDS masks, 24bpp BI_RGB) plus the source DC's LP-to-DP transform. */
static bool emf_pack_src_dib(gdi_dc *sdc, bytes *bmi_out, bytes *bits_out, XFORM_ *xf_out, COLORREF *bk_out)
{
    if (!sdc || !sdc->surface || !sdc->surface->top || sdc->surface->w <= 0 || sdc->surface->h <= 0) return false;
    gdi_bitmap *b = sdc->surface;
    double x0, y0, x1, y1, x2, y2;
    gdi_lp_to_dp(sdc, 0, 0, &x0, &y0);
    gdi_lp_to_dp(sdc, 1, 0, &x1, &y1);
    gdi_lp_to_dp(sdc, 0, 1, &x2, &y2);
    *xf_out = { (float)(x1 - x0), (float)(y1 - y0), (float)(x2 - x0), (float)(y2 - y0), (float)x0, (float)y0 };
    *bk_out = sdc->s.bk;
    uint32_t stride = (uint32_t)(((uint64_t)b->w * (uint64_t)b->bpp + 31u) / 32u * 4u);
    uint32_t nbits = stride * (uint32_t)b->h;
    BIH_ bi = {};
    bi.biSize = sizeof bi; bi.biWidth = b->w; bi.biHeight = b->h; bi.biPlanes = 1; bi.biBitCount = (WORD)b->bpp;
    bi.biCompression = (b->bpp == 16 || b->bpp == 32) ? 3u /* BI_BITFIELDS */ : 0u;
    bi.biSizeImage = nbits;
    bmi_out->assign((const uint8_t *)&bi, (const uint8_t *)&bi + sizeof bi);
    if (b->bpp <= 8) {
        int nc = 1 << b->bpp;
        for (int i = 0; i < nc; i++) {
            uint32_t c = i < b->ncolors ? b->pal[i] : 0;
            uint8_t q[4] = { (uint8_t)c, (uint8_t)(c >> 8), (uint8_t)(c >> 16), 0 };
            bmi_out->insert(bmi_out->end(), q, q + 4);
        }
    } else if (b->bpp == 16 || b->bpp == 32) {
        DWORD m[3];
        if (b->bitfields) { m[0] = b->masks[0]; m[1] = b->masks[1]; m[2] = b->masks[2]; }
        else if (b->bpp == 32) { m[0] = 0xFF0000; m[1] = 0x00FF00; m[2] = 0x0000FF; }
        else { m[0] = 0x7C00; m[1] = 0x03E0; m[2] = 0x001F; }
        bmi_out->insert(bmi_out->end(), (const uint8_t *)m, (const uint8_t *)m + 12);
    }
    bits_out->assign(nbits, 0);
    size_t row_bytes = ((size_t)b->w * (size_t)b->bpp + 7u) / 8u;
    uint8_t tail_mask = (b->bpp == 1 && (b->w & 7)) ? (uint8_t)(0xFFu << (8 - (b->w & 7))) : 0xFFu;
    for (int y = 0; y < b->h; y++) {
        const uint8_t *sr = b->top + (long)(b->h - 1 - y) * b->pitch;
        uint8_t *dr = bits_out->data() + (size_t)y * stride;
        size_t cp = std::min<size_t>(row_bytes, (size_t)b->stride);
        tt_copy_short(dr, sr, cp);   /* a D3DKMT bitmap is the program's own memory: what cannot be read is black */
        if (tail_mask != 0xFFu && cp > 0) dr[cp - 1] &= tail_mask;
    }
    return true;
}
/* a blit from a source DC: native EMR_BITBLT/EMR_STRETCHBLT on EMF, 32-bpp DIB on WMF */
void tt_mf_blt(gdi_dc *dc, int x, int y, int w, int h, HDC src, int sx, int sy, int sw, int sh, DWORD rop, bool stretch)
{
    if (!src) { tt_mf_patblt(dc, x, y, w, h, rop); return; }
    gdi_mf *m = dc->mf;
    if (m->emf) {
        gdi_dc *sdc = gdi_get_dc(src);
        bytes bmi, bits; XFORM_ xf = {}; COLORREF bk = 0xFFFFFF;
        if (!emf_pack_src_dib(sdc, &bmi, &bits, &xf, &bk)) return;
        size_t s;
        uint32_t hdr_sz = stretch ? 108u : 100u;
        begin(m, stretch ? 77 /* EMR_STRETCHBLT */ : 76 /* EMR_BITBLT */, 0, &s);
        for (int v : { x, y, x + w - 1, y + h - 1, x, y, w, h }) put32(m->d, (uint32_t)v);
        put32(m->d, rop);
        put32(m->d, (uint32_t)sx); put32(m->d, (uint32_t)sy);
        const uint8_t *xp = (const uint8_t *)&xf; m->d.insert(m->d.end(), xp, xp + sizeof xf);
        put32(m->d, bk); put32(m->d, 0 /* DIB_RGB_COLORS */);
        put32(m->d, hdr_sz); put32(m->d, (uint32_t)bmi.size());
        put32(m->d, hdr_sz + (uint32_t)bmi.size()); put32(m->d, (uint32_t)bits.size());
        if (stretch) { put32(m->d, (uint32_t)sw); put32(m->d, (uint32_t)sh); }
        m->d.insert(m->d.end(), bmi.begin(), bmi.end());
        m->d.insert(m->d.end(), bits.begin(), bits.end());
        end(m, s);
        grow(dc, x, y); grow(dc, x + w - 1, y + h - 1);
        return;
    }
    gdi_dc *sdc = gdi_get_dc(src);
    bytes bmi, bits; XFORM_ xf = {}; COLORREF bk = 0xFFFFFF;
    if (!emf_pack_src_dib(sdc, &bmi, &bits, &xf, &bk)) return;
    size_t s;
    begin(m, 0, stretch ? 0x0B41 /* META_DIBSTRETCHBLT */ : 0x0940 /* META_DIBBITBLT */, &s);
    put32(m->d, rop);
    if (stretch) { put16(m->d, sh); put16(m->d, sw); }
    put16(m->d, sy); put16(m->d, sx); put16(m->d, h); put16(m->d, w); put16(m->d, y); put16(m->d, x);
    m->d.insert(m->d.end(), bmi.begin(), bmi.end());
    m->d.insert(m->d.end(), bits.begin(), bits.end());
    end(m, s);
}
static bool emf_pack_bitmap_dib(gdi_bitmap *b, bytes *bmi_out, bytes *bits_out, bool no_palette = false)
{
    if (!b || !b->top || b->w <= 0 || b->h <= 0) return false;
    uint32_t stride = (uint32_t)(((uint64_t)b->w * (uint64_t)b->bpp + 31u) / 32u * 4u);
    uint32_t nbits = stride * (uint32_t)b->h;
    BIH_ bi = {};
    bi.biSize = sizeof bi; bi.biWidth = b->w; bi.biHeight = b->h; bi.biPlanes = 1; bi.biBitCount = (WORD)b->bpp;
    bi.biCompression = (b->bpp == 16 || b->bpp == 32) ? 3u : 0u;
    bi.biSizeImage = nbits;
    bmi_out->assign((const uint8_t *)&bi, (const uint8_t *)&bi + sizeof bi);
    if (b->bpp <= 8 && !no_palette) {
        int nc = 1 << b->bpp;
        for (int i = 0; i < nc; i++) {
            uint32_t c = (b->bpp == 1 && !b->ncolors) ? (i ? 0xFFFFFFu : 0u) : (i < b->ncolors ? b->pal[i] : 0u);
            uint8_t q[4] = { (uint8_t)c, (uint8_t)(c >> 8), (uint8_t)(c >> 16), 0 };
            bmi_out->insert(bmi_out->end(), q, q + 4);
        }
    } else if (b->bpp == 16 || b->bpp == 32) {
        DWORD m[3];
        if (b->bitfields) { m[0] = b->masks[0]; m[1] = b->masks[1]; m[2] = b->masks[2]; }
        else if (b->bpp == 32) { m[0] = 0xFF0000; m[1] = 0x00FF00; m[2] = 0x0000FF; }
        else { m[0] = 0x7C00; m[1] = 0x03E0; m[2] = 0x001F; }
        bmi_out->insert(bmi_out->end(), (const uint8_t *)m, (const uint8_t *)m + 12);
    }
    bits_out->assign(nbits, 0);
    size_t row_bytes = ((size_t)b->w * (size_t)b->bpp + 7u) / 8u;
    uint8_t tail_mask = (b->bpp == 1 && (b->w & 7)) ? (uint8_t)(0xFFu << (8 - (b->w & 7))) : 0xFFu;
    for (int y = 0; y < b->h; y++) {
        const uint8_t *sr = b->top + (long)(b->h - 1 - y) * b->pitch;
        uint8_t *dr = bits_out->data() + (size_t)y * stride;
        size_t cp = std::min<size_t>(row_bytes, (size_t)b->stride);
        tt_copy_short(dr, sr, cp);   /* a D3DKMT bitmap is the program's own memory: what cannot be read is black */
        if (tail_mask != 0xFFu && cp > 0) dr[cp - 1] &= tail_mask;
    }
    return true;
}
void tt_mf_transparentblt(gdi_dc *dc, int x, int y, int w, int h, HDC src, int sx, int sy, int sw, int sh, UINT key)
{
    gdi_mf *m = dc->mf;
    if (!m || !m->emf) return;
    gdi_dc *sdc = gdi_get_dc(src);
    bytes bmi, bits; XFORM_ xf = {}; COLORREF bk = 0xFFFFFF;
    if (!emf_pack_src_dib(sdc, &bmi, &bits, &xf, &bk)) return;
    size_t s;
    begin(m, 116 /* EMR_TRANSPARENTBLT */, 0, &s);
    for (int v : { x, y, x + w - 1, y + h - 1, x, y, w, h }) put32(m->d, (uint32_t)v);
    put32(m->d, key);
    put32(m->d, (uint32_t)sx); put32(m->d, (uint32_t)sy);
    const uint8_t *xp = (const uint8_t *)&xf; m->d.insert(m->d.end(), xp, xp + sizeof xf);
    put32(m->d, bk); put32(m->d, 0 /* DIB_RGB_COLORS */);
    put32(m->d, 108); put32(m->d, (uint32_t)bmi.size());
    put32(m->d, 108 + (uint32_t)bmi.size()); put32(m->d, (uint32_t)bits.size());
    put32(m->d, (uint32_t)sw); put32(m->d, (uint32_t)sh);
    m->d.insert(m->d.end(), bmi.begin(), bmi.end());
    m->d.insert(m->d.end(), bits.begin(), bits.end());
    end(m, s);
    grow(dc, x, y); grow(dc, x + w - 1, y + h - 1);
}
bool tt_mf_maskblt(gdi_dc *dc, int x, int y, int w, int h, HDC src, int sx, int sy, HGDIOBJ mask, int mx, int my, DWORD rop)
{
    gdi_mf *m = dc->mf;
    if (!m || !m->emf) return false;
    gdi_dc *sdc = gdi_get_dc(src);
    bytes sbmi, sbits, mbmi, mbits; XFORM_ xf = {}; COLORREF bk = 0xFFFFFF;
    if (!emf_pack_src_dib(sdc, &sbmi, &sbits, &xf, &bk)) return false;
    if (mask) {
        gdi_bitmap *mb = static_cast<gdi_bitmap *>(gdi_get(mask, G_BITMAP));
        if (!mb || mb->bpp != 1 || !emf_pack_bitmap_dib(mb, &mbmi, &mbits, true)) return false;
    }
    uint32_t off_sbmi = 128u, off_sbits = off_sbmi + (uint32_t)sbmi.size();
    uint32_t off_mbmi = mbmi.empty() ? 0u : off_sbits + (uint32_t)sbits.size();
    uint32_t off_mbits = mbits.empty() ? 0u : off_mbmi + (uint32_t)mbmi.size();
    size_t s;
    begin(m, 78 /* EMR_MASKBLT */, 0, &s);
    for (int v : { x, y, x + w - 1, y + h - 1, x, y, w, h }) put32(m->d, (uint32_t)v);
    put32(m->d, rop);
    put32(m->d, (uint32_t)sx); put32(m->d, (uint32_t)sy);
    const uint8_t *xp = (const uint8_t *)&xf; m->d.insert(m->d.end(), xp, xp + sizeof xf);
    put32(m->d, bk); put32(m->d, 0);
    put32(m->d, off_sbmi); put32(m->d, (uint32_t)sbmi.size());
    put32(m->d, off_sbits); put32(m->d, (uint32_t)sbits.size());
    put32(m->d, (uint32_t)mx); put32(m->d, (uint32_t)my); put32(m->d, 2u /* DIB_PAL_INDICES */);
    put32(m->d, off_mbmi); put32(m->d, (uint32_t)mbmi.size());
    put32(m->d, off_mbits); put32(m->d, (uint32_t)mbits.size());
    m->d.insert(m->d.end(), sbmi.begin(), sbmi.end());
    m->d.insert(m->d.end(), sbits.begin(), sbits.end());
    m->d.insert(m->d.end(), mbmi.begin(), mbmi.end());
    m->d.insert(m->d.end(), mbits.begin(), mbits.end());
    end(m, s);
    grow(dc, x, y); grow(dc, x + w - 1, y + h - 1);
    return true;
}
bool tt_mf_plgblt(gdi_dc *dc, const POINT *pts, HDC src, int sx, int sy, int w, int h, HGDIOBJ mask, int mx, int my)
{
    gdi_mf *m = dc->mf;
    if (!m || !m->emf) return false;
    gdi_dc *sdc = gdi_get_dc(src);
    bytes sbmi, sbits, mbmi, mbits; XFORM_ xf = {}; COLORREF bk = 0xFFFFFF;
    if (!emf_pack_src_dib(sdc, &sbmi, &sbits, &xf, &bk)) return false;
    if (mask) {
        gdi_bitmap *mb = static_cast<gdi_bitmap *>(gdi_get(mask, G_BITMAP));
        if (!mb || mb->bpp != 1 || !emf_pack_bitmap_dib(mb, &mbmi, &mbits, true)) return false;
    }
    POINT p3 = { pts[1].x + pts[2].x - pts[0].x, pts[1].y + pts[2].y - pts[0].y };
    LONG bx0 = std::min(std::min(pts[0].x, pts[1].x), std::min(pts[2].x, p3.x));
    LONG bx1 = std::max(std::max(pts[0].x, pts[1].x), std::max(pts[2].x, p3.x));
    LONG by0 = std::min(std::min(pts[0].y, pts[1].y), std::min(pts[2].y, p3.y));
    LONG by1 = std::max(std::max(pts[0].y, pts[1].y), std::max(pts[2].y, p3.y));
    uint32_t off_sbmi = 140u, off_sbits = off_sbmi + (uint32_t)sbmi.size();
    uint32_t off_mbmi = mbmi.empty() ? 0u : off_sbits + (uint32_t)sbits.size();
    uint32_t off_mbits = mbits.empty() ? 0u : off_mbmi + (uint32_t)mbmi.size();
    size_t s;
    begin(m, 79 /* EMR_PLGBLT */, 0, &s);
    for (LONG v : { bx0, by0, bx1, by1 }) put32(m->d, (uint32_t)v);
    for (int i = 0; i < 3; i++) { put32(m->d, (uint32_t)pts[i].x); put32(m->d, (uint32_t)pts[i].y); }
    put32(m->d, (uint32_t)sx); put32(m->d, (uint32_t)sy); put32(m->d, (uint32_t)w); put32(m->d, (uint32_t)h);
    const uint8_t *xp = (const uint8_t *)&xf; m->d.insert(m->d.end(), xp, xp + sizeof xf);
    put32(m->d, bk); put32(m->d, 0);
    put32(m->d, off_sbmi); put32(m->d, (uint32_t)sbmi.size());
    put32(m->d, off_sbits); put32(m->d, (uint32_t)sbits.size());
    put32(m->d, (uint32_t)mx); put32(m->d, (uint32_t)my); put32(m->d, 2u /* DIB_PAL_INDICES */);
    put32(m->d, off_mbmi); put32(m->d, (uint32_t)mbmi.size());
    put32(m->d, off_mbits); put32(m->d, (uint32_t)mbits.size());
    m->d.insert(m->d.end(), sbmi.begin(), sbmi.end());
    m->d.insert(m->d.end(), sbits.begin(), sbits.end());
    m->d.insert(m->d.end(), mbmi.begin(), mbmi.end());
    m->d.insert(m->d.end(), mbits.begin(), mbits.end());
    end(m, s);
    grow(dc, bx0, by0); grow(dc, bx1, by1);
    return true;
}
bool tt_mf_alphablend(gdi_dc *dc, int x, int y, int w, int h, HDC src, int sx, int sy, int sw, int sh, DWORD bf, int dsw, int dsh)
{
    gdi_mf *m = dc->mf;
    if (!m->emf) return false;
    if (w <= 0 || h <= 0 || dsw <= 0 || dsh <= 0) return true;
    gdi_dc *sdc = gdi_get_dc(src);
    bytes bmi, bits; XFORM_ xf = {}; COLORREF bk = 0xFFFFFF;
    if (!emf_pack_src_dib(sdc, &bmi, &bits, &xf, &bk)) return false;
    size_t s;
    begin(m, 114 /* EMR_ALPHABLEND */, 0, &s);
    for (int v : { x, y, x + w - 1, y + h - 1, x, y, w, h }) put32(m->d, (uint32_t)v);
    put32(m->d, bf);
    put32(m->d, (uint32_t)sx); put32(m->d, (uint32_t)sy);
    const uint8_t *xp = (const uint8_t *)&xf; m->d.insert(m->d.end(), xp, xp + sizeof xf);
    put32(m->d, bk); put32(m->d, 0 /* DIB_RGB_COLORS */);
    put32(m->d, 108); put32(m->d, (uint32_t)bmi.size());
    put32(m->d, 108 + (uint32_t)bmi.size()); put32(m->d, (uint32_t)bits.size());
    put32(m->d, (uint32_t)sw); put32(m->d, (uint32_t)sh);
    m->d.insert(m->d.end(), bmi.begin(), bmi.end());
    m->d.insert(m->d.end(), bits.begin(), bits.end());
    end(m, s);
    grow(dc, x, y); grow(dc, x + w - 1, y + h - 1);
    return true;
}
void tt_mf_path(gdi_dc *dc, uint32_t rec_type, int arg, bool has_arg)
{
    gdi_mf *m = dc->mf;
    if (!m || !m->emf) return;
    size_t s;
    begin(m, rec_type, 0, &s);
    if (has_arg) put32(m->d, (uint32_t)arg);
    end(m, s);
}
/* EMR_FILLPATH / EMR_STROKEANDFILLPATH / EMR_STROKEPATH: rclBounds then nothing
 * shortcut: empty bounds (the EMF DC keeps no path geometry), compute the stroked path's bounds when a program needs them */
void tt_mf_path_bounds(gdi_dc *dc, uint32_t rec_type, const RECT *bounds)
{
    gdi_mf *m = dc->mf;
    if (!m || !m->emf) return;
    RECT b = bounds ? *bounds : RECT{ 0, 0, -1, -1 };
    size_t s;
    begin(m, rec_type, 0, &s);
    for (int32_t v : { (int32_t)b.left, (int32_t)b.top, (int32_t)b.right, (int32_t)b.bottom }) put32(m->d, (uint32_t)v);
    end(m, s);
    if (b.right >= b.left && b.bottom >= b.top) {
        RECT &mb = m->bounds;
        if (b.left < mb.left) mb.left = b.left;
        if (b.top < mb.top) mb.top = b.top;
        if (b.right > mb.right) mb.right = b.right;
        if (b.bottom > mb.bottom) mb.bottom = b.bottom;
    }
}
void tt_mf_layout(gdi_dc *dc, DWORD layout)
{
    gdi_mf *m = dc->mf;
    if (!m || m->emf) return;
    size_t s;
    begin(m, 0, 0x0149 /* META_SETLAYOUT */, &s);
    put32(m->d, layout);
    end(m, s);
}
/* EMR_GDICOMMENT: cbData, then the bytes padded to a DWORD. The whole EMF stays below 2 GiB so the
 * header's DWORD sizes cannot wrap, and room() checks fallible allocation before growing m->d. */
bool tt_mf_comment(gdi_dc *dc, UINT n, const BYTE *data)
{
    gdi_mf *m = dc->mf;
    if ((uint64_t)m->d.size() + 12u + n + 3u > 0x7FFFFFFFu) return false;
    if (!room(m->d, (size_t)n + 16u)) return false;
    size_t s;
    begin(m, 70 /* EMR_GDICOMMENT */, 0, &s);
    put32(m->d, n);
    m->d.insert(m->d.end(), data, data + n);
    end(m, s);
    return true;
}
/* EMR_GRADIENTFILL as Windows writes it: the bounds of the vertices the meshes use (inclusive, so
 * right and bottom minus 1), every vertex, then the indexes (two per rectangle, Wine's layout; Windows
 * reserves three and leaves the third uninitialised). WMF has no such record. */
bool tt_mf_gradient(gdi_dc *dc, const void *vert, ULONG nvert, const ULONG *idx, ULONG ngrad, ULONG mode)
{
    gdi_mf *m = dc->mf;
    if (!m->emf) return false;
    struct tv { int32_t x, y; uint16_t c[4]; };
    const tv *v = (const tv *)vert;
    unsigned long long npts = (unsigned long long)ngrad * (mode == 2 ? 3 : 2);
    if (36 + (unsigned long long)nvert * 16 + npts * 4 > 0x7FFFFFFF) return false;
    RECT b = { v[idx[0]].x, v[idx[0]].y, v[idx[0]].x, v[idx[0]].y };
    for (unsigned long long i = 1; i < npts; i++) {
        const tv &p = v[idx[i]];
        b.left = std::min<LONG>(b.left, p.x); b.right = std::max<LONG>(b.right, p.x);
        b.top = std::min<LONG>(b.top, p.y); b.bottom = std::max<LONG>(b.bottom, p.y);
    }
    b.right--; b.bottom--;
    size_t s;
    begin(m, 118, 0, &s);
    for (LONG c : { b.left, b.top, b.right, b.bottom }) put32(m->d, (uint32_t)c);
    put32(m->d, nvert); put32(m->d, ngrad); put32(m->d, mode);
    const uint8_t *q = (const uint8_t *)vert; m->d.insert(m->d.end(), q, q + (size_t)nvert * 16);
    for (unsigned long long i = 0; i < npts; i++) put32(m->d, idx[i]);
    end(m, s);
    grow(dc, b.left, b.top); grow(dc, b.right, b.bottom);
    return true;
}
void tt_mf_dc_color(gdi_dc *dc, bool pen, COLORREF c)
{
    gdi_mf *m = dc->mf;
    if (!m || !m->emf) return;
    G32(GetStockObject, HGDIOBJ (WINAPI *)(int));
    if (pen && dc->s.pen != GetStockObject_(19 /* DC_PEN */)) return;
    if (!pen && dc->s.brush != GetStockObject_(18 /* DC_BRUSH */)) return;
    int &slot_ref = pen ? m->dc_pen_slot : m->dc_brush_slot;
    size_t s;
    if (slot_ref >= 0) {
        begin(m, 40 /* EMR_DELETEOBJECT */, 0, &s); put32(m->d, (uint32_t)slot_ref + 1); end(m, s);
        mf_free_slot(m, (size_t)slot_ref);
        slot_ref = -1;
    }
    size_t slot = mf_alloc_slot(m);
    m->objs[slot] = (HGDIOBJ)(uintptr_t)(pen ? 2 : 1);   /* sentinel reserving slot for DC_PEN/DC_BRUSH */
    slot_ref = (int)slot;
    uint32_t ei = (uint32_t)slot + 1;
    if (pen) {
        begin(m, 38 /* EMR_CREATEPEN */, 0, &s); put32(m->d, ei); put32(m->d, 0); put32(m->d, 0); put32(m->d, 0); put32(m->d, c); end(m, s);
    } else {
        begin(m, 39 /* EMR_CREATEBRUSHINDIRECT */, 0, &s); put32(m->d, ei); put32(m->d, 0); put32(m->d, c); put32(m->d, 0); end(m, s);
    }
    begin(m, 37 /* EMR_SELECTOBJECT */, 0, &s); put32(m->d, ei); end(m, s);
}
void tt_mf_select(gdi_dc *dc, HGDIOBJ h, gdi_obj *o)
{
    gdi_mf *m = dc->mf; size_t s;
    if (o->type == G_PAL) {
        int stock = m->emf && o->stock ? stock_index(h) : -1;
        uint32_t idx;
        if (stock >= 0) idx = 0x80000000u | (uint32_t)stock;
        else { int slot = object_slot(dc, h, o); if (slot < 0) return; idx = m->emf ? (uint32_t)slot + 1 : (uint32_t)slot; }
        if (m->emf) { begin(m, 48, 0, &s); put32(m->d, idx); }
        else { begin(m, 0, 0x0234, &s); put16(m->d, (int)idx); }
        end(m, s);
        return;
    }
    if (o->type == G_BITMAP || o->type == G_REGION) return;
    int stock = m->emf && o->stock ? stock_index(h) : -1;
    uint32_t idx;
    if (stock >= 0) idx = 0x80000000u | (uint32_t)stock;
    else { int slot = object_slot(dc, h, o); if (slot < 0) return; idx = m->emf ? (uint32_t)slot + 1 : (uint32_t)slot; }
    if (m->emf) { begin(m, 37, 0, &s); put32(m->d, idx); }
    else { begin(m, 0, 0x012D, &s); put16(m->d, (int)idx); }
    end(m, s);
}
/* DeleteObject: every recording that holds it drops it from its table (unless still selected in that metafile DC) */
void tt_mf_object_deleted(HGDIOBJ h)
{
    for (gdi_mf *m : live) {
        gdi_dc *mdc = m->hdc ? gdi_get_dc(m->hdc) : nullptr;
        if (!m->emf && mdc && (mdc->s.pen == h || mdc->s.brush == h || mdc->s.font == h || mdc->s.palette == h)) continue;
        auto it = m->obj_map.find(h);
        if (it != m->obj_map.end() && it->second < m->objs.size() && m->objs[it->second] == h) {
            size_t i = it->second;
            size_t s;
            if (m->emf) { begin(m, 40, 0, &s); put32(m->d, (uint32_t)i + 1); }
            else { begin(m, 0, 0x01F0, &s); put16(m->d, (int)i); }
            end(m, s);
            mf_free_slot(m, i);
        }
    }
}

/* ---------------------------------------------------------------- metafile objects */
namespace {
struct mf_obj : gdi_obj {
    bytes data;
    HANDLE fh = (HANDLE)(intptr_t)-1;
};
gdi_mf *new_recorder(bool emf, HDC ref)
{
    gdi_mf *m = new (std::nothrow) gdi_mf();
    if (!m) return nullptr;
    m->emf = emf;
    G32(GetDeviceCaps, int (WINAPI *)(HDC, int));
    HDC r = ref ? ref : MF_GDI_API("user32", "GetDC", HDC (WINAPI *)(HWND))(nullptr);
    if (r) {
        m->dev_px = { GetDeviceCaps_(r, 8 /* HORZRES */), GetDeviceCaps_(r, 10 /* VERTRES */) };
        m->dev_mm = { GetDeviceCaps_(r, 4 /* HORZSIZE */), GetDeviceCaps_(r, 6 /* VERTSIZE */) };
        if (!ref) MF_GDI_API("user32", "ReleaseDC", int (WINAPI *)(HWND, HDC))(nullptr, r);
    }
    if (m->dev_mm.cx <= 0) m->dev_mm.cx = 1;
    if (m->dev_mm.cy <= 0) m->dev_mm.cy = 1;
    return m;
}
extern "C" void tt_gdi_copy_ref_caps(HDC dst, HDC ref);
HDC make_dc(gdi_mf *m, HDC ref = nullptr)
{
    HDC h = nullptr;
    HANDLE fh = (HANDLE)(intptr_t)-1;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_new_metadc(m->emf);
        if (!dc) {
            fh = m->fh; m->fh = (HANDLE)(intptr_t)-1;
            delete m;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        } else {
            dc->mf = m;
            h = (HDC)gdi_add(dc);
            if (h) {   /* on failure gdi_add freed the DC and m with it (tt_mf_discard) */
                if (m->emf && ref) tt_gdi_copy_ref_caps(h, ref);
                m->hdc = h;
                live.push_back(m);
            }
        }
    }
    if (fh != (HANDLE)(intptr_t)-1 && fh != nullptr) MF_GDI_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(fh);
    return h;
}
bool write_file(const std::u16string &file, const bytes &d)
{
    if (file.empty()) return true;
    DWORD e = tt_save_file((const WCHAR *)file.c_str(), d.data(), d.size());
    if (e) tt_set_last_error(e);   /* (inferred) */
    return !e;
}
bool read_file(const WCHAR *file, bytes *out)
{
    out->clear();
    tt::U8 u(file);
    char *p = tt_win_to_unix(u.c_str());
    if (!p) return false;
    struct stat st = {};
    int fd = tt_open_regular_ro(p, &st);
    free(p);
    if (fd < 0) return false;
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)UINT32_MAX || (uint64_t)st.st_size > SIZE_MAX) {
        close(fd);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    size_t fsz = (size_t)st.st_size;
    if (fsz && !room(*out, fsz)) { close(fd); return false; }
    uint8_t buf[2048];
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, buf, sizeof buf);
        if (r < 0) { close(fd); out->clear(); return false; }
        if (r == 0) break;
        if ((uint64_t)out->size() + (uint64_t)r > (uint64_t)UINT32_MAX) {
            close(fd);
            out->clear();
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        if (!room(*out, (size_t)r)) {
            close(fd);
            out->clear();
            return false;
        }
        out->insert(out->end(), buf, buf + r);
    }
    close(fd);
    return true;
}
HGDIOBJ add_mf(int type, bytes d, HANDLE fh = (HANDLE)(intptr_t)-1)
{
    mf_obj *o = new (std::nothrow) mf_obj();
    if (!o) {
        if (fh != (HANDLE)(intptr_t)-1 && fh != nullptr) MF_GDI_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(fh);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    o->type = type; o->data = std::move(d); o->fh = fh;
    gdi_guard g;
    return gdi_add(o);
}
mf_obj *get_mf(HGDIOBJ h, int type) { gdi_guard g; return static_cast<mf_obj *>(gdi_get(h, type)); }
bool probe_wstr(const WCHAR *s, std::u16string *out)
{
    return tt_peek_guest_wstr(s, *out, /*allow_null=*/true);
}
bool probe_astr(const char *s, std::u16string *out)
{
    out->clear();
    if (!s) return true;
    std::string tmp;
    if (!tt_peek_guest_astr(s, tmp)) return false;
    if (tmp.empty()) return true;
    WCHAR *w = tt_acp2w(tmp.c_str(), -1);
    if (!w) return false;
    size_t wn = 0;
    while (w[wn]) wn++;
    if (!tt::try_str_reset_resize(*out, wn)) { free(w); return false; }
    if (wn) memcpy(&(*out)[0], w, wn * sizeof(char16_t));
    free(w);
    return true;
}
bool probe_desc_w(const WCHAR *desc, std::u16string *out)
{
    out->clear();
    if (!desc) return true;
    for (size_t off = 0;;) {
        const size_t max_chars = (UINTPTR_MAX - (uintptr_t)desc) / sizeof(WCHAR);
        if (off > max_chars) { out->clear(); return false; }
        size_t seg = 0, next_sz = 0, bytes = 0;
        if (!tt_safe_cwcsnlen(desc + off, max_chars - off + 1, &seg)) { out->clear(); return false; }
        if (!tt::checked_add(out->size(), seg, &next_sz) || !tt::checked_add(next_sz, (size_t)1, &next_sz) ||
            !tt::checked_mul(seg, sizeof(WCHAR), &bytes) || !tt::try_str_reserve(*out, next_sz)) {
            out->clear();
            return false;
        }
        size_t base = out->size();
        out->resize(next_sz);
        if (seg && !tt_probe_peek_copy(&(*out)[base], desc + off, bytes)) { out->clear(); return false; }
        (*out)[base + seg] = 0;
        if (off > 0 && seg == 0) return true;
        if (!tt::checked_add(off, seg + 1, &off)) { out->clear(); return false; }
    }
}
bool probe_desc_a(const char *desc, std::u16string *out)
{
    out->clear();
    if (!desc) return true;
    std::string seg_a;
    for (size_t off = 0;;) {
        const size_t max_bytes = UINTPTR_MAX - (uintptr_t)desc;
        if (off > max_bytes) { out->clear(); return false; }
        size_t seg = 0;
        if (!tt_safe_cstrnlen(desc + off, max_bytes - off + 1, &seg)) { out->clear(); return false; }
        if (seg) {
            if (!tt::try_str_reset_resize(seg_a, seg) || !tt_probe_peek_copy(&seg_a[0], desc + off, seg)) {
                out->clear();
                return false;
            }
            WCHAR *w = tt_acp2w(seg_a.c_str(), -1);
            if (!w) { out->clear(); return false; }
            size_t wn = 0;
            while (w[wn]) wn++;
            size_t next_sz = 0;
            if (!tt::checked_add(out->size(), wn, &next_sz) || !tt::checked_add(next_sz, (size_t)1, &next_sz) ||
                !tt::try_str_reserve(*out, next_sz)) {
                free(w);
                out->clear();
                return false;
            }
            size_t base = out->size();
            out->resize(next_sz);
            if (wn) memcpy(&(*out)[base], w, wn * sizeof(char16_t));
            (*out)[base + wn] = 0;
            free(w);
        } else {
            size_t next_sz = 0;
            if (!tt::checked_add(out->size(), (size_t)1, &next_sz) || !tt::try_str_reserve(*out, next_sz)) {
                out->clear();
                return false;
            }
            out->push_back(u'\0');
            if (off > 0) return true;
        }
        if (!tt::checked_add(off, seg + 1, &off)) { out->clear(); return false; }
    }
}
/* the recorder's records -> a complete metafile */
bytes finish(gdi_mf *m)
{
    bytes out;
    size_t s;
    if (m->emf) {
        if (m->dc_brush_slot >= 0) { begin(m, 40, 0, &s); put32(m->d, (uint32_t)m->dc_brush_slot + 1); end(m, s); m->dc_brush_slot = -1; }
        if (m->dc_pen_slot >= 0) { begin(m, 40, 0, &s); put32(m->d, (uint32_t)m->dc_pen_slot + 1); end(m, s); m->dc_pen_slot = -1; }
        uint32_t npal = (uint32_t)m->eof_pal.size();
        uint32_t eof_sz = 20u + npal * 4u;
        begin(m, 14, 0, &s); put32(m->d, npal); put32(m->d, 16);
        for (uint32_t e : m->eof_pal) put32(m->d, e);
        put32(m->d, eof_sz); end(m, s);   /* EMR_EOF */
        if (m->bounds.left > m->bounds.right) m->bounds = { 0, 0, -1, -1 };
        RECT fr = m->frame;
        if (!m->have_frame) {   /* the bounds in .01 mm of the reference device */
            if (m->bounds.left > m->bounds.right || m->bounds.top > m->bounds.bottom) {
                fr = { 0, 0, -1, -1 };
            } else {
                fr.left = (LONG)((int64_t)m->bounds.left * m->dev_mm.cx * 100 / m->dev_px.cx);
                fr.top = (LONG)((int64_t)m->bounds.top * m->dev_mm.cy * 100 / m->dev_px.cy);
                fr.right = (LONG)((int64_t)m->bounds.right * m->dev_mm.cx * 100 / m->dev_px.cx);
                fr.bottom = (LONG)((int64_t)m->bounds.bottom * m->dev_mm.cy * 100 / m->dev_px.cy);
            }
        }
        bytes desc;
        if (!m->desc.empty()) { for (char16_t c : m->desc) put16(desc, c); while (desc.size() % 4) desc.push_back(0); }
        uint32_t hsize = 108 + (uint32_t)desc.size(), total = hsize + (uint32_t)m->d.size();
        put32(out, 1); put32(out, hsize);
        for (LONG v : { m->bounds.left, m->bounds.top, m->bounds.right, m->bounds.bottom, fr.left, fr.top, fr.right, fr.bottom }) put32(out, (uint32_t)v);
        put32(out, 0x464D4520); put32(out, 0x10000); put32(out, total); put32(out, m->nrec + 1);
        put16(out, (int)m->maxobjs + 1); put16(out, 0);
        size_t nchars = m->desc.empty() ? 0 : m->desc.size();
        put32(out, (uint32_t)(m->desc.empty() ? 0 : nchars)); put32(out, desc.empty() ? 0 : 108);
        put32(out, npal);                                                  /* nPalEntries */
        put32(out, (uint32_t)m->dev_px.cx); put32(out, (uint32_t)m->dev_px.cy);
        put32(out, (uint32_t)m->dev_mm.cx); put32(out, (uint32_t)m->dev_mm.cy);
        put32(out, 0); put32(out, 0); put32(out, 0);                       /* cbPixelFormat, offPixelFormat, bOpenGL */
        put32(out, (uint32_t)(m->dev_mm.cx * 1000)); put32(out, (uint32_t)(m->dev_mm.cy * 1000));
        out.insert(out.end(), desc.begin(), desc.end());
        out.insert(out.end(), m->d.begin(), m->d.end());
    } else {
        begin(m, 0, 0, &s); end(m, s);                                    /* the end record */
        put16(out, 1); put16(out, 9); put16(out, 0x300);
        put32(out, (uint32_t)(9 + m->d.size() / 2)); put16(out, (int)m->maxobjs); put32(out, m->maxrec); put16(out, 0);
        out.insert(out.end(), m->d.begin(), m->d.end());
    }
    return out;
}
HGDIOBJ close_recording(HDC h, bool emf)
{
    gdi_mf *m;
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(h);
        if (!dc || !dc->mf || dc->mf->emf != emf) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
        /* an EMF closes with its SaveDC levels restored: one EMR_RESTOREDC (Win11 26100) */
        if (emf && !dc->saved.empty()) tt_mf_int(dc, MF_RESTOREDC, -(int)dc->saved.size());
        m = dc->mf; dc->mf = nullptr;
        for (size_t i = 0; i < live.size(); i++) if (live[i] == m) { live.erase(live.begin() + (long)i); break; }
        gdi_free_dc(dc);
    }
    bytes d = finish(m);
    bool ok = true;
    HANDLE ro_fh = (HANDLE)(intptr_t)-1;
    if (!m->file.empty()) {
        auto cf = MF_GDI_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
        auto ch = MF_GDI_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
        if (m->fh != (HANDLE)(intptr_t)-1 && m->fh != nullptr) {
            DWORD written = 0;
            ok = tt_file_write_host(m->fh, d.data(), (DWORD)d.size(), &written, nullptr) && written == d.size() && !tt_handle_close_error(m->fh);
            ch(m->fh);
            m->fh = (HANDLE)(intptr_t)-1;
        } else {
            ok = write_file(m->file, d);
        }
        if (ok) ro_fh = cf((const WCHAR *)m->file.c_str(), 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    }
    delete m;
    if (!ok) {
        if (ro_fh != (HANDLE)(intptr_t)-1 && ro_fh != nullptr) MF_GDI_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(ro_fh);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    return add_mf(emf ? G_ENHMETAFILE : G_METAFILE, std::move(d), ro_fh);
}
bool valid_wmf_hdr(const uint8_t *p, size_t n) { return n >= 18 && (get16(p) == 1 || get16(p) == 2) && get16(p + 2) == 9 && (get16(p + 4) == 0x300 || get16(p + 4) == 0x100); }
bool wmf_has_eof(const uint8_t *p, size_t n)
{
    if (n < 24) return false;
    size_t hs = (size_t)get16(p + 2) * 2u;
    if (hs < 18 || hs > n) return false;
    for (size_t off = hs; n - off >= 6; ) {
        if (get16(p + off + 4) == 0) return true;   /* META_EOF */
        uint32_t words = get32(p + off);
        if (words < 3 || words > (n - off) / 2) return false;
        off += (size_t)words * 2u;
    }
    return false;
}
bool valid_wmf(const uint8_t *p, size_t n) { return valid_wmf_hdr(p, n) && wmf_has_eof(p, n); }
bool valid_emf(const uint8_t *p, size_t n)
{
    if (n < 88 || get32(p) != 1 || get32(p + 40) != 0x464D4520 || get16(p + 56) < 1) return false;
    uint32_t nb = get32(p + 48);
    return nb >= 88 && nb <= n && !(nb & 3);
}
HANDLE open_mf_write(const WCHAR *file)
{
    auto cf = MF_GDI_API("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    return cf(file, 0xC0000000u /* GENERIC_READ|GENERIC_WRITE */, 0 /* exclusive */, nullptr, 2 /* CREATE_ALWAYS */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
}
}

static WINAPI HDC tt_CreateMetaFileW(const WCHAR *file)
{
    std::u16string fname;
    if (!probe_wstr(file, &fname)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    HANDLE fh = (HANDLE)(intptr_t)-1;
    if (!fname.empty()) {
        fh = open_mf_write((const WCHAR *)fname.c_str());
        if (fh == (HANDLE)(intptr_t)-1) return nullptr;
    }
    gdi_mf *m = new_recorder(false, nullptr);
    if (!m) {
        if (fh != (HANDLE)(intptr_t)-1 && fh != nullptr) MF_GDI_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(fh);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    m->file = std::move(fname);
    m->fh = fh;
    return make_dc(m);
}
static WINAPI HDC tt_CreateMetaFileA(const char *file)
{
    std::u16string f;
    if (!probe_astr(file, &f)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    return tt_CreateMetaFileW(file ? (const WCHAR *)f.c_str() : nullptr);
}
static WINAPI HGDIOBJ tt_CloseMetaFile(HDC h) { return close_recording(h, false); }
/* rect: the picture's frame in .01 mm (NULL: from what is drawn); desc: "app\0title\0\0" */
static WINAPI HDC tt_CreateEnhMetaFileW(HDC ref, const WCHAR *file, const RECT *r, const WCHAR *desc)
{
    if (ref && !gdi_get_dc(ref)) return nullptr;
    RECT frame_copy = {};
    if (r && !tt_probe_peek_copy(&frame_copy, r, sizeof frame_copy)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    std::u16string fname, dstr;
    if (!probe_wstr(file, &fname) || !probe_desc_w(desc, &dstr)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    HANDLE fh = (HANDLE)(intptr_t)-1;
    if (!fname.empty()) {
        fh = open_mf_write((const WCHAR *)fname.c_str());
        if (fh == (HANDLE)(intptr_t)-1) return nullptr;
    }
    gdi_mf *m = new_recorder(true, ref);
    if (!m) {
        if (fh != (HANDLE)(intptr_t)-1 && fh != nullptr) MF_GDI_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(fh);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    m->file = std::move(fname);
    m->fh = fh;
    if (r) { m->frame = frame_copy; m->have_frame = true; }
    if (desc) m->desc = std::move(dstr);   /* both NULs */
    return make_dc(m, ref);
}
static WINAPI HDC tt_CreateEnhMetaFileA(HDC ref, const char *file, const RECT *r, const char *desc)
{
    std::u16string f, d;
    if (!probe_astr(file, &f) || !probe_desc_a(desc, &d)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    return tt_CreateEnhMetaFileW(ref, file ? (const WCHAR *)f.c_str() : nullptr, r, desc ? (const WCHAR *)d.c_str() : nullptr);
}
static WINAPI HGDIOBJ tt_CloseEnhMetaFile(HDC h) { return close_recording(h, true); }

static WINAPI BOOL tt_DeleteMetaFile(HGDIOBJ h)
{
    HANDLE fh = (HANDLE)(intptr_t)-1;
    {
        gdi_guard g;
        mf_obj *o = get_mf(h, G_METAFILE);
        if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        fh = o->fh; o->fh = (HANDLE)(intptr_t)-1;
        gdi_destroy_obj(o);
    }
    if (fh != (HANDLE)(intptr_t)-1 && fh != nullptr) MF_GDI_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(fh);
    return TRUE;
}
static WINAPI BOOL tt_DeleteEnhMetaFile(HGDIOBJ h)
{
    HANDLE fh = (HANDLE)(intptr_t)-1;
    {
        gdi_guard g;
        mf_obj *o = get_mf(h, G_ENHMETAFILE);
        if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        fh = o->fh; o->fh = (HANDLE)(intptr_t)-1;
        gdi_destroy_obj(o);
    }
    if (fh != (HANDLE)(intptr_t)-1 && fh != nullptr) MF_GDI_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(fh);
    return TRUE;
}
static UINT get_bits(HGDIOBJ h, int type, UINT n, BYTE *out)
{
    gdi_guard g;
    mf_obj *m = get_mf(h, type);
    if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (!out) return (UINT)m->data.size();
    if ((size_t)n < m->data.size()) {
        if (type == G_ENHMETAFILE) tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    UINT c = (UINT)m->data.size();
    if (c && (!tt_mem_writable(out, c) || !tt_poke_copy(out, m->data.data(), c))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return c;
}
static WINAPI UINT tt_GetMetaFileBitsEx(HGDIOBJ h, UINT n, BYTE *out) { return get_bits(h, G_METAFILE, n, out); }
static WINAPI UINT tt_GetEnhMetaFileBits(HGDIOBJ h, UINT n, BYTE *out) { return get_bits(h, G_ENHMETAFILE, n, out); }
static WINAPI HGDIOBJ tt_SetMetaFileBitsEx(UINT n, const BYTE *p)
{
    bytes d;   /* checked is what is kept: another thread can change the program's */
    if (!p || n < 18 || !put_guest(d, p, n) || !valid_wmf_hdr(d.data(), n)) { tt_set_last_error(ERROR_INVALID_DATA); return nullptr; }
    if (!wmf_has_eof(d.data(), n)) return nullptr;   /* Win11: missing META_EOF / truncated stream leaves LastError unchanged */
    uint32_t words = n / 2;
    memcpy(&d[6], &words, 4);   /* Win11 normalizes mtSize to n / 2 */
    return add_mf(G_METAFILE, std::move(d));
}
static WINAPI HGDIOBJ tt_SetEnhMetaFileBits(UINT n, const BYTE *p)
{
    bytes d;
    if (!p || n < 88 || !put_guest(d, p, n)) { tt_set_last_error(ERROR_INVALID_DATA); return nullptr; }
    if (get32(d.data() + 48) < 88) { tt_set_last_error(ERROR_INVALID_DATA); return nullptr; }   /* Win11: nBytes < sizeof(ENHMETAHEADER v1) sets ERROR_INVALID_DATA */
    if (!valid_emf(d.data(), n)) return nullptr;   /* Win11: leaves LastError unchanged on bad iType/signature/alignment */
    d.resize(get32(d.data() + 48));   /* Win11 stores nBytes, trimming trailing bytes past nBytes */
    return add_mf(G_ENHMETAFILE, std::move(d));
}
static WINAPI UINT tt_GetEnhMetaFileHeader(HGDIOBJ h, UINT n, void *out)
{
    gdi_guard g;
    mf_obj *m = get_mf(h, G_ENHMETAFILE);
    if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    UINT hs = get32(&m->data[4]);
    if (hs > m->data.size()) hs = (UINT)m->data.size();      /* a header claiming more than the file */
    if (!out) return hs;                                      /* Win11 26100 (S145-WO-49): full EMR_HEADER::nSize incl. description */
    if (hs > 108u) hs = 108u;                                 /* ENHMETAHEADER struct copy limit */
    UINT min_hdr = hs < 88u ? hs : 88u;                      /* Win11: reject < ENHMETAHEADER v1 (88B); allow 88/100/108B callers */
    if (n < min_hdr) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    UINT cap = n >= 108u ? 108u : (n >= 100u ? 100u : (n >= 88u ? 88u : n));
    UINT c = cap < hs ? cap : hs;
    if (c && (!tt_mem_writable(out, c) || !tt_poke_copy(out, m->data.data(), c))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return c;
}
/* the description: "app\0picture\0\0"; n in characters */
static WINAPI UINT tt_GetEnhMetaFileDescriptionW(HGDIOBJ h, UINT n, WCHAR *out)
{
    gdi_guard g;
    mf_obj *m = get_mf(h, G_ENHMETAFILE);
    if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return (UINT)-1 /* GDI_ERROR */; }
    UINT nd = get32(&m->data[60]), off = get32(&m->data[64]);
    if (!nd || !off || (uint64_t)off + (uint64_t)nd * 2 > m->data.size()) return 0;   /* 64-bit: a huge count must not wrap past the check */
    if (!out) return nd;
    UINT c = n < nd ? n : nd;
    if (c) {
        if (!tt_mem_writable(out, (size_t)c * 2) || !tt_poke_copy(out, m->data.data() + off, (size_t)c * 2)) { tt_set_last_error(ERROR_NOACCESS); return (UINT)-1; }
    }
    return c;
}
static WINAPI UINT tt_GetEnhMetaFileDescriptionA(HGDIOBJ h, UINT n, char *out)
{
    UINT nd = tt_GetEnhMetaFileDescriptionW(h, 0, nullptr);
    if (nd == (UINT)-1 || !nd) return nd;
    std::unique_ptr<WCHAR[]> w(new (std::nothrow) WCHAR[nd]);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (UINT)-1; }
    tt_GetEnhMetaFileDescriptionW(h, nd, w.get());
    tt::TryBuf a;
    for (UINT i = 0; i < nd; i++) {
        if (!w[i]) { char z = '\0'; if (!a.append(&z, 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (UINT)-1; } continue; }
        char b[8]; WCHAR one[2] = { w[i], 0 }; int k = tt_utf16_to_acp(one, -1, b, 8);
        if (k > 1 && !a.append(b, (size_t)k - 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (UINT)-1; }
    }
    if (!out) return (UINT)a.size();
    UINT c = n < a.size() ? n : (UINT)a.size();
    if (c && !tt_mem_writable(out, c)) { tt_set_last_error(ERROR_NOACCESS); return (UINT)-1; }
    if (c) memcpy(out, a.data(), c);
    return c;
}
/* the palette of the EMR_EOF record */
static WINAPI UINT tt_GetEnhMetaFilePaletteEntries(HGDIOBJ h, UINT n, void *out)
{
    gdi_guard g;
    mf_obj *m = get_mf(h, G_ENHMETAFILE);
    if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return (UINT)-1; }
    UINT np = get32(&m->data[68]);
    if (!np) return 0;
    if (!out) return np;
    for (size_t off = 0; off + 8 <= m->data.size(); ) {
        DWORD t = get32(&m->data[off]), sz = get32(&m->data[off + 4]);
        if (sz < 8 || sz > m->data.size() - off) break;
        if (t == 14 && sz >= 20) {
            UINT have = get32(&m->data[off + 8]), at = get32(&m->data[off + 12]);
            UINT c = n < have ? n : have;
            if (!c || (uint64_t)off + at + (uint64_t)c * 4 > m->data.size()) return 0;
            if (!tt_mem_writable(out, (size_t)c * 4) || !tt_poke_copy(out, m->data.data() + off + at, (size_t)c * 4)) { tt_set_last_error(ERROR_NOACCESS); return (UINT)-1; }
            return c;
        }
        off += sz;
    }
    return 0;
}
static HGDIOBJ copy_to(int type, bytes c, const std::u16string &file)
{
    if (type == G_METAFILE && c.size() >= 2) c[0] = 1;
    if (!file.empty()) {
        if (!write_file(file, c)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return nullptr; }
    }
    return add_mf(type, std::move(c));
}
static WINAPI HGDIOBJ tt_CopyMetaFileW(HGDIOBJ h, const WCHAR *file)
{
    std::u16string fname;
    if (!probe_wstr(file, &fname)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    bytes d;
    {
        gdi_guard g;
        mf_obj *m = get_mf(h, G_METAFILE);
        if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
        if (!m->data.empty()) {
            if (!tt::try_alloc_probe(m->data.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            d.reserve(m->data.size());
            d.assign(m->data.begin(), m->data.end());
        }
    }
    return copy_to(G_METAFILE, std::move(d), fname);
}
static WINAPI HGDIOBJ tt_CopyMetaFileA(HGDIOBJ h, const char *file)
{
    std::u16string f;
    if (!probe_astr(file, &f)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    return tt_CopyMetaFileW(h, file ? (const WCHAR *)f.c_str() : nullptr);
}
static WINAPI HGDIOBJ tt_CopyEnhMetaFileW(HGDIOBJ h, const WCHAR *file)
{
    std::u16string fname;
    if (!probe_wstr(file, &fname)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    bytes d;
    {
        gdi_guard g;
        mf_obj *m = get_mf(h, G_ENHMETAFILE);
        if (!m) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
        if (!m->data.empty()) {
            if (!tt::try_alloc_probe(m->data.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
            d.reserve(m->data.size());
            d.assign(m->data.begin(), m->data.end());
        }
    }
    return copy_to(G_ENHMETAFILE, std::move(d), fname);
}
static WINAPI HGDIOBJ tt_CopyEnhMetaFileA(HGDIOBJ h, const char *file)
{
    std::u16string f;
    if (!probe_astr(file, &f)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    return tt_CopyEnhMetaFileW(h, file ? (const WCHAR *)f.c_str() : nullptr);
}
/* GetMetaFile: a .wmf, with or without the 22-byte "placeable" header */
static WINAPI HGDIOBJ tt_GetMetaFileW(const WCHAR *file)
{
    std::u16string fname;
    if (!probe_wstr(file, &fname)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    bytes d;
    if (file && fname.empty()) { tt_set_last_error(ERROR_INVALID_NAME); return nullptr; }
    if (!file || !read_file((const WCHAR *)fname.c_str(), &d)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return nullptr; }
    if (d.size() >= 22 && get32(d.data()) == 0x9AC6CDD7) d.erase(d.begin(), d.begin() + 22);
    if (!valid_wmf(d.data(), d.size())) { tt_set_last_error(ERROR_INVALID_DATA); return nullptr; }
    return add_mf(G_METAFILE, std::move(d));
}
static WINAPI HGDIOBJ tt_GetMetaFileA(const char *file)
{
    std::u16string f;
    if (!probe_astr(file, &f)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    return tt_GetMetaFileW(file ? (const WCHAR *)f.c_str() : nullptr);
}
static WINAPI HGDIOBJ tt_GetEnhMetaFileW(const WCHAR *file)
{
    std::u16string fname;
    if (!probe_wstr(file, &fname)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    bytes d;
    if (file && fname.empty()) { tt_set_last_error(ERROR_INVALID_NAME); return nullptr; }
    if (!file || !read_file((const WCHAR *)fname.c_str(), &d)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return nullptr; }
    if (!valid_emf(d.data(), d.size())) { tt_set_last_error(ERROR_INVALID_DATA); return nullptr; }
    d.resize(get32(d.data() + 48));
    return add_mf(G_ENHMETAFILE, std::move(d));
}
static WINAPI HGDIOBJ tt_GetEnhMetaFileA(const char *file)
{
    std::u16string f;
    if (!probe_astr(file, &f)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    return tt_GetEnhMetaFileW(file ? (const WCHAR *)f.c_str() : nullptr);
}

/* ---------------------------------------------------------------- playback */
namespace {
struct BLENDFUNCTION_ { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; };
struct gdi_fns {
#define F(name, ...) using name##_t = __VA_ARGS__; name##_t name = ([]() -> name##_t { static void *slot_ = nullptr; return (name##_t)tt_cached_builtin(&slot_, "gdi32", "" #name); }())
    F(SetBkMode, int (WINAPI *)(HDC, int)); F(SetROP2, int (WINAPI *)(HDC, int)); F(SetPolyFillMode, int (WINAPI *)(HDC, int));
    F(SetStretchBltMode, int (WINAPI *)(HDC, int)); F(SetMapMode, int (WINAPI *)(HDC, int)); F(SetTextAlign, UINT (WINAPI *)(HDC, UINT));
    F(RestoreDC, BOOL (WINAPI *)(HDC, int)); F(SaveDC, int (WINAPI *)(HDC)); F(SetTextColor, COLORREF (WINAPI *)(HDC, COLORREF));
    F(SetBkColor, COLORREF (WINAPI *)(HDC, COLORREF)); F(SetWindowOrgEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    F(SetWindowExtEx, BOOL (WINAPI *)(HDC, int, int, SIZE *)); F(SetViewportOrgEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    F(SetViewportExtEx, BOOL (WINAPI *)(HDC, int, int, SIZE *)); F(MoveToEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    F(LineTo, BOOL (WINAPI *)(HDC, int, int)); F(Rectangle, BOOL (WINAPI *)(HDC, int, int, int, int)); F(Ellipse, BOOL (WINAPI *)(HDC, int, int, int, int));
    F(IntersectClipRect, int (WINAPI *)(HDC, int, int, int, int)); F(ExcludeClipRect, int (WINAPI *)(HDC, int, int, int, int));
    F(Arc, BOOL (WINAPI *)(HDC, int, int, int, int, int, int, int, int)); F(Chord, BOOL (WINAPI *)(HDC, int, int, int, int, int, int, int, int));
    F(Pie, BOOL (WINAPI *)(HDC, int, int, int, int, int, int, int, int)); F(RoundRect, BOOL (WINAPI *)(HDC, int, int, int, int, int, int));
    F(Polygon, BOOL (WINAPI *)(HDC, const POINT *, int)); F(Polyline, BOOL (WINAPI *)(HDC, const POINT *, int));
    F(PolyBezier, BOOL (WINAPI *)(HDC, const POINT *, DWORD)); F(PolyBezierTo, BOOL (WINAPI *)(HDC, const POINT *, DWORD));
    F(PolylineTo, BOOL (WINAPI *)(HDC, const POINT *, DWORD)); F(PolyPolygon, BOOL (WINAPI *)(HDC, const POINT *, const int *, int));
    F(SetPixel, COLORREF (WINAPI *)(HDC, int, int, COLORREF)); F(PatBlt, BOOL (WINAPI *)(HDC, int, int, int, int, DWORD));
    F(StretchBlt, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD));
    F(StretchDIBits, int (WINAPI *)(HDC, int, int, int, int, int, int, int, int, const void *, const void *, UINT, DWORD));
    F(SelectObject, HGDIOBJ (WINAPI *)(HDC, HGDIOBJ)); F(DeleteObject, BOOL (WINAPI *)(HGDIOBJ)); F(GetStockObject, HGDIOBJ (WINAPI *)(int));
    F(GetCurrentObject, HGDIOBJ (WINAPI *)(HDC, UINT));
    F(CreatePen, HGDIOBJ (WINAPI *)(int, int, COLORREF)); F(CreateBrushIndirect, HGDIOBJ (WINAPI *)(const void *));
    F(CreateFontIndirectW, HGDIOBJ (WINAPI *)(const LOGFONTW_ *)); F(CreatePalette, HGDIOBJ (WINAPI *)(const void *));
    F(SelectPalette, HGDIOBJ (WINAPI *)(HDC, HGDIOBJ, BOOL)); F(RealizePalette, UINT (WINAPI *)(HDC));
    F(ExtTextOutW, BOOL (WINAPI *)(HDC, int, int, UINT, const RECT *, const WCHAR *, UINT, const int *));
    F(SetWorldTransform, BOOL (WINAPI *)(HDC, const XFORM_ *)); F(GetWorldTransform, BOOL (WINAPI *)(HDC, XFORM_ *));
    F(ModifyWorldTransform, BOOL (WINAPI *)(HDC, const XFORM_ *, DWORD)); F(SetGraphicsMode, int (WINAPI *)(HDC, int));
    F(CombineTransform, BOOL (WINAPI *)(XFORM_ *, const XFORM_ *, const XFORM_ *)); F(SetMapperFlags, DWORD (WINAPI *)(HDC, DWORD));
    F(BeginPath, BOOL (WINAPI *)(HDC)); F(EndPath, BOOL (WINAPI *)(HDC)); F(CloseFigure, BOOL (WINAPI *)(HDC)); F(FillPath, BOOL (WINAPI *)(HDC));
    F(StrokePath, BOOL (WINAPI *)(HDC)); F(StrokeAndFillPath, BOOL (WINAPI *)(HDC)); F(AbortPath, BOOL (WINAPI *)(HDC)); F(SelectClipPath, BOOL (WINAPI *)(HDC, int));
    F(FlattenPath, BOOL (WINAPI *)(HDC)); F(WidenPath, BOOL (WINAPI *)(HDC));
    F(GdiGradientFill, BOOL (WINAPI *)(HDC, void *, ULONG, void *, ULONG, ULONG));
    F(GdiAlphaBlend, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION_));
    F(CreateCompatibleDC, HDC (WINAPI *)(HDC)); F(DeleteDC, BOOL (WINAPI *)(HDC));
    F(CreateDIBSection, HANDLE (WINAPI *)(HDC, const void *, UINT, void **, HANDLE, DWORD));
    F(SetBrushOrgEx, BOOL (WINAPI *)(HDC, int, int, POINT *)); F(ExtCreatePen, HGDIOBJ (WINAPI *)(DWORD, DWORD, const void *, DWORD, const DWORD *));
    F(SetArcDirection, int (WINAPI *)(HDC, int)); F(GetDeviceCaps, int (WINAPI *)(HDC, int));
    F(ExtCreateRegion, HGDIOBJ (WINAPI *)(const XFORM_ *, DWORD, const void *)); F(ExtSelectClipRgn, int (WINAPI *)(HDC, HGDIOBJ, int));
    F(CreateDIBPatternBrushPt, HGDIOBJ (WINAPI *)(const void *, UINT)); F(GetGraphicsMode, int (WINAPI *)(HDC));
    F(DPtoLP, BOOL (WINAPI *)(HDC, POINT *, int));
#undef F
};
alignas(gdi_fns) static unsigned char g_gdi_fns_raw_[sizeof(gdi_fns)];
static pthread_once_t g_gdi_fns_once_ = PTHREAD_ONCE_INIT;
static bool g_gdi_fns_ok_ = false;
[[gnu::noinline]] static void init_gdi_fns_slow_()
{
    pthread_once(&g_gdi_fns_once_, []() {
        new (g_gdi_fns_raw_) gdi_fns();
        __atomic_store_n(&g_gdi_fns_ok_, true, __ATOMIC_RELEASE);
    });
}
const gdi_fns &fns()
{
    if (__builtin_expect(!__atomic_load_n(&g_gdi_fns_ok_, __ATOMIC_ACQUIRE), 0)) init_gdi_fns_slow_();
    return *reinterpret_cast<const gdi_fns *>(g_gdi_fns_raw_);
}
void store(HGDIOBJ *table, UINT n, HGDIOBJ obj)
{
    if (table) {
        for (UINT i = 0; i < n; i++) {
            if (!tt_mem_writable(&table[i], sizeof(HGDIOBJ))) break;
            if (!table[i]) { table[i] = obj; return; }
        }
    }
    fns().DeleteObject(obj);                           /* no free slot */
}
/* do the pixels a BITMAPINFOHEADER describes fit in 'have' bytes? */
bool dib_fits(const void *bih, uint64_t have)
{
    BIH_ bi; memcpy(&bi, bih, sizeof bi);
    if (bi.biSize < 40 || bi.biWidth <= 0 || !bi.biHeight || !bi.biBitCount || bi.biBitCount > 32) return false;
    if (bi.biCompression == 1 || bi.biCompression == 2) return bi.biSizeImage <= have;   /* RLE */
    uint64_t bh = (uint64_t)llabs((long long)bi.biHeight);
    if ((uint64_t)bi.biWidth > 0x7FFFFFFFull || bh > 0x7FFFFFFFull) return false;
    uint64_t stride = ((uint64_t)bi.biWidth * bi.biBitCount + 31u) / 32u * 4u;
    return !bh || stride <= have / bh;
}
/* validate an EMF record's embedded BITMAPINFO (header + bitfields + palette) and pixel payload */
bool dib_record_valid(const uint8_t *rec, uint64_t size, uint64_t offbmi, uint64_t cbbmi, uint64_t offbits, uint64_t cbbits, UINT usage, BIH_ *bi_out = nullptr)
{
    if (cbbmi < 40 || offbmi > size || cbbmi > size - offbmi || offbits > size || cbbits > size - offbits ||
        cbbmi > (uint64_t)SIZE_MAX - cbbits || cbbmi + cbbits > size || usage > 2) return false;
    BIH_ bi; memcpy(&bi, rec + offbmi, sizeof bi);
    if (bi.biSize < 40 || bi.biWidth <= 0 || !bi.biHeight || !bi.biBitCount || bi.biBitCount > 32) return false;
    uint64_t hdr = std::max<uint64_t>(bi.biSize, bi.biCompression == 6 ? 56u : bi.biCompression == 3 ? 52u : 40u);
    uint64_t pal = 0;
    if (bi.biBitCount <= 8) {
        uint64_t max_c = 1ull << bi.biBitCount;
        uint64_t colors = bi.biClrUsed ? std::min<uint64_t>(bi.biClrUsed, max_c) : max_c;
        uint64_t entry = usage == 1 ? 2u : usage == 2 ? 0u : 4u;
        pal = colors * entry;
    }
    if (hdr > cbbmi || pal > cbbmi - hdr) return false;
    if (!dib_fits(&bi, cbbits)) return false;
    if (bi_out) *bi_out = bi;
    return true;
}
static bool dib_record_bmi(const uint8_t *rec, uint64_t size, uint64_t offbmi, uint64_t cbbmi, uint64_t offbits, uint64_t cbbits, UINT usage, BIH_ *bi_out, std::unique_ptr<uint8_t[], decltype(&free)> &bmi)
{
    BIH_ bi;
    if (!dib_record_valid(rec, size, offbmi, cbbmi, offbits, cbbits, usage, &bi)) return false;
    bmi.reset((uint8_t *)malloc((size_t)cbbmi));
    if (!bmi) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    memcpy(bmi.get(), rec + offbmi, (size_t)cbbmi);
    memcpy(bmi.get(), &bi, sizeof bi); /* pin validated header against guest TOCTOU */
    if (bi_out) *bi_out = bi;
    return true;
}
static bool wmf_dib_bmi(const uint8_t *src, uint64_t avail, UINT usage, BIH_ &bi, std::unique_ptr<uint8_t[]> &bmi, uint64_t &bmi_sz)
{
    if (avail < sizeof(BIH_) || usage > 2) return false;
    memcpy(&bi, src, sizeof bi);
    if (bi.biSize < 40 || bi.biWidth <= 0 || !bi.biHeight || !bi.biBitCount || bi.biBitCount > 32) return false;
    uint64_t hdr = std::max<uint64_t>(bi.biSize, bi.biCompression == 6 ? 56u : bi.biCompression == 3 ? 52u : 40u);
    uint64_t pal = 0;
    if (bi.biBitCount <= 8) {
        uint64_t max_c = 1ull << bi.biBitCount;
        uint64_t colors = bi.biClrUsed ? std::min<uint64_t>(bi.biClrUsed, max_c) : max_c;
        pal = colors * (usage == 1 ? 2u : usage == 2 ? 0u : 4u);
    }
    if (hdr > avail || pal > avail - hdr) return false;
    bmi_sz = hdr + pal;
    if (bmi_sz > SIZE_MAX || !dib_fits(&bi, avail - bmi_sz)) return false;
    bmi.reset(new (std::nothrow) uint8_t[(size_t)bmi_sz]);
    if (!bmi) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    memcpy(bmi.get(), src, (size_t)bmi_sz);
    memcpy(bmi.get(), &bi, sizeof bi); /* pin validated header against guest TOCTOU */
    return true;
}
struct emf_map_state {
    int mapmode = 1;
    POINT wnd_org = { 0, 0 }, vp_org = { 0, 0 };
    SIZE wnd_ext = { 1, 1 }, vp_ext = { 1, 1 };
    XFORM_ world = { 1, 0, 0, 1, 0, 0 };
};
struct emf_play_state {
    HDC hdc = nullptr;
    XFORM_ init_xf = { 1, 0, 0, 1, 0, 0 };
    SIZE dev_px = { 1920, 1080 }, dev_mm = { 508, 286 };
    emf_map_state cur;
    std::vector<emf_map_state> saved;
    emf_play_state *prev = nullptr;
};
static tt::FiberVal<emf_play_state *> emf_cur;

XFORM_ emf_page_xform(const emf_map_state &s)
{
    float sx = s.wnd_ext.cx ? (float)s.vp_ext.cx / (float)s.wnd_ext.cx : 1.0f;
    float sy = s.wnd_ext.cy ? (float)s.vp_ext.cy / (float)s.wnd_ext.cy : 1.0f;
    return { sx, 0.0f, 0.0f, sy, (float)s.vp_org.x - sx * (float)s.wnd_org.x, (float)s.vp_org.y - sy * (float)s.wnd_org.y };
}
void emf_fix_isotropic(emf_map_state &s)
{
    if (s.mapmode != 7 || !s.wnd_ext.cx || !s.wnd_ext.cy || !s.vp_ext.cx || !s.vp_ext.cy) return;
    double xr = (double)s.vp_ext.cx / s.wnd_ext.cx, yr = (double)s.vp_ext.cy / s.wnd_ext.cy;
    auto mr = [](double v, double sign) { return (LONG)(floor(fabs(v) + 0.5) * (sign < 0 ? -1.0 : 1.0)); };
    if (fabs(xr) < fabs(yr)) s.vp_ext.cy = mr(s.wnd_ext.cy * fabs(xr), s.vp_ext.cy);
    else s.vp_ext.cx = mr(s.wnd_ext.cx * fabs(yr), s.vp_ext.cx);
}
void emf_apply_xform(HDC h, const emf_play_state &st)
{
    const gdi_fns &g = fns();
    XFORM_ pg = emf_page_xform(st.cur), t1, comb;
    g.CombineTransform(&t1, &st.cur.world, &pg);
    g.CombineTransform(&comb, &t1, &st.init_xf);
    g.SetWorldTransform(h, &comb);
}
bool emf_set_mapmode(emf_play_state &st, int m)
{
    if (m < 1 || m > 8) return false;
    int o = st.cur.mapmode;
    int hs = std::max<int>(1, st.dev_mm.cx), vs = std::max<int>(1, st.dev_mm.cy);
    int hr = std::max<int>(1, st.dev_px.cx), vr = std::max<int>(1, st.dev_px.cy);
    switch (m) {
    case 1: st.cur.wnd_ext = { 1, 1 }; st.cur.vp_ext = { 1, 1 }; break;
    case 7: if (o == 7) break; [[fallthrough]];
    case 2: st.cur.wnd_ext = { hs * 10, vs * 10 }; st.cur.vp_ext = { hr, -vr }; break;
    case 3: st.cur.wnd_ext = { hs * 100, vs * 100 }; st.cur.vp_ext = { hr, -vr }; break;
    case 4: st.cur.wnd_ext = { (LONG)lround(hs * 1000.0 / 254.0), (LONG)lround(vs * 1000.0 / 254.0) }; st.cur.vp_ext = { hr, -vr }; break;
    case 5: st.cur.wnd_ext = { (LONG)lround(hs * 10000.0 / 254.0), (LONG)lround(vs * 10000.0 / 254.0) }; st.cur.vp_ext = { hr, -vr }; break;
    case 6: st.cur.wnd_ext = { (LONG)lround(hs * 14400.0 / 254.0), (LONG)lround(vs * 14400.0 / 254.0) }; st.cur.vp_ext = { hr, -vr }; break;
    }
    st.cur.mapmode = m;
    return true;
}
}

/* one WMF record (rec: DWORD size in words, WORD function, parameters) */
static WINAPI BOOL tt_PlayMetaFileRecord(HDC h, HGDIOBJ *table, const BYTE *rec, UINT nobjs)
{
    if (!h || !rec || !tt_mem_readable(rec, 6)) return FALSE;
    const gdi_fns &g = fns();
    DWORD words = get32(rec); WORD fn = get16(rec + 4);
    uint64_t rec_bytes = (uint64_t)words * 2u;
    if (words < 3 || rec_bytes > SIZE_MAX || !tt_mem_readable(rec, (size_t)rec_bytes)) return FALSE;
    if (table && nobjs && ((uint64_t)nobjs > (uint64_t)SIZE_MAX / sizeof(HGDIOBJ) || !tt_mem_readable(table, sizeof(HGDIOBJ)))) return FALSE;
    const uint8_t *p = rec + 6;
    size_t np = words >= 3 ? words - 3 : 0;            /* parameter words */
    auto P = [&](size_t i) -> int { return i < np ? s16(p + i * 2) : 0; };
    auto D = [&](size_t i) -> DWORD { return i + 1 < np ? get32(p + i * 2) : 0; };
    switch (fn) {
    case 0x0000: return TRUE;                                              /* end */
    case 0x0102: g.SetBkMode(h, P(0)); break;
    case 0x0104: g.SetROP2(h, P(0)); break;
    case 0x0106: g.SetPolyFillMode(h, P(0)); break;
    case 0x0107: g.SetStretchBltMode(h, P(0)); break;
    case 0x0103: g.SetMapMode(h, P(0)); break;
    case 0x012E: g.SetTextAlign(h, (UINT)(uint16_t)P(0)); break;
    case 0x0231: g.SetMapperFlags(h, D(0)); break;
    case 0x001E: g.SaveDC(h); break;
    case 0x0127: g.RestoreDC(h, P(0)); break;
    case 0x0209: g.SetTextColor(h, D(0)); break;
    case 0x0201: g.SetBkColor(h, D(0)); break;
    case 0x020B: g.SetWindowOrgEx(h, P(1), P(0), nullptr); break;
    case 0x020C: g.SetWindowExtEx(h, P(1), P(0), nullptr); break;
    case 0x020D: g.SetViewportOrgEx(h, P(1), P(0), nullptr); break;
    case 0x020E: g.SetViewportExtEx(h, P(1), P(0), nullptr); break;
    case 0x0214: g.MoveToEx(h, P(1), P(0), nullptr); break;
    case 0x0213: g.LineTo(h, P(1), P(0)); break;
    case 0x041B: g.Rectangle(h, P(3), P(2), P(1), P(0)); break;
    case 0x0418: g.Ellipse(h, P(3), P(2), P(1), P(0)); break;
    case 0x0416: g.IntersectClipRect(h, P(3), P(2), P(1), P(0)); break;
    case 0x0415: g.ExcludeClipRect(h, P(3), P(2), P(1), P(0)); break;
    case 0x061C: g.RoundRect(h, P(5), P(4), P(3), P(2), P(1), P(0)); break;
    case 0x0817: g.Arc(h, P(7), P(6), P(5), P(4), P(3), P(2), P(1), P(0)); break;
    case 0x0830: g.Chord(h, P(7), P(6), P(5), P(4), P(3), P(2), P(1), P(0)); break;
    case 0x081A: g.Pie(h, P(7), P(6), P(5), P(4), P(3), P(2), P(1), P(0)); break;
    case 0x041F: g.SetPixel(h, P(3), P(2), D(0)); break;
    case 0x061D: g.PatBlt(h, P(5), P(4), P(3), P(2), D(0)); break;
    case 0x0324: case 0x0325: {
        int n = P(0); if (n < 0 || (size_t)n * 2 + 1 > np) return FALSE;
        std::unique_ptr<POINT[]> pts;
        if (n > 0) {
            pts.reset(new (std::nothrow) POINT[(size_t)n]);
            if (!pts) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            for (int i = 0; i < n; i++) pts[(size_t)i] = { P(1 + i * 2), P(2 + i * 2) };
        }
        if (fn == 0x0324) g.Polygon(h, pts.get(), n); else g.Polyline(h, pts.get(), n);
        break;
    }
    case 0x0538: {
        int npoly = P(0); if (npoly <= 0 || (size_t)npoly + 1 > np) return FALSE;
        size_t avail_pts = (np - 1 - (size_t)npoly) / 2;
        std::unique_ptr<int[]> counts(new (std::nothrow) int[(size_t)npoly]);
        if (!counts) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        size_t total = 0;
        for (int i = 0; i < npoly; i++) {
            int c = P(1 + (size_t)i);
            if (c < 0 || (size_t)c > avail_pts - total) return FALSE;
            counts[(size_t)i] = c;
            total += (size_t)c;
        }
        std::unique_ptr<POINT[]> pts;
        if (total > 0) {
            size_t pbytes = 0;
            if (!tt::checked_mul(total, sizeof(POINT), &pbytes)) return FALSE;
            pts.reset(new (std::nothrow) POINT[total]);
            if (!pts) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            for (size_t i = 0; i < total; i++) pts[i] = { P(1 + (size_t)npoly + i * 2), P(2 + (size_t)npoly + i * 2) };
        }
        g.PolyPolygon(h, pts.get(), counts.get(), npoly);
        break;
    }
    case 0x02FA: store(table, nobjs, g.CreatePen(P(0), P(1), D(3))); break;
    case 0x02FC: { struct { UINT style; COLORREF c; ULONG_PTR hatch; } lb = { (UINT)(uint16_t)P(0), D(1), (ULONG_PTR)(uint16_t)P(3) }; store(table, nobjs, g.CreateBrushIndirect(&lb)); break; }
    case 0x02FB: {
        LOGFONTW_ lf = {};
        lf.lfHeight = P(0); lf.lfWidth = P(1); lf.lfEscapement = P(2); lf.lfOrientation = P(3); lf.lfWeight = P(4);
        const uint8_t *b = p + 10;
        if (np >= 9) { lf.lfItalic = b[0]; lf.lfUnderline = b[1]; lf.lfStrikeOut = b[2]; lf.lfCharSet = b[3]; lf.lfOutPrecision = b[4]; lf.lfClipPrecision = b[5]; lf.lfQuality = b[6]; lf.lfPitchAndFamily = b[7]; }
        char face[33] = {}; uint64_t nbytes = (uint64_t)np * 2; size_t fl = nbytes > 18 ? (size_t)std::min<uint64_t>(nbytes - 18, 32) : 0; if (fl) memcpy(face, b + 8, fl);
        tt_utf8_to_utf16(face, -1, lf.lfFaceName, 32);
        store(table, nobjs, g.CreateFontIndirectW(&lf));
        break;
    }
    case 0x00F7: {
        int n = P(1); if (n < 0 || 2 + (size_t)n * 2 > np) return FALSE;
        size_t lpsz = 4 + (size_t)n * 4;
        std::unique_ptr<uint8_t[]> lp(new (std::nothrow) uint8_t[lpsz]);
        if (!lp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        memcpy(lp.get(), p, lpsz);
        uint16_t n16 = (uint16_t)n;
        memcpy(lp.get() + 2, &n16, 2); /* pin validated palNumEntries against guest TOCTOU */
        store(table, nobjs, g.CreatePalette(lp.get()));
        break;
    }
    case 0x012D: { UINT i = (UINT)(uint16_t)P(0); if (table && i < nobjs && tt_mem_readable(&table[i], sizeof(HGDIOBJ)) && table[i]) g.SelectObject(h, table[i]); break; }
    case 0x0234: { UINT i = (UINT)(uint16_t)P(0); if (table && i < nobjs && tt_mem_readable(&table[i], sizeof(HGDIOBJ)) && table[i]) g.SelectPalette(h, table[i], FALSE); break; }
    case 0x0035: g.RealizePalette(h); break;
    case 0x01F0: { UINT i = (UINT)(uint16_t)P(0); if (table && i < nobjs && tt_mem_writable(&table[i], sizeof(HGDIOBJ)) && table[i]) { g.DeleteObject(table[i]); table[i] = nullptr; } break; }
    case 0x0F43: {   /* STRETCHDIB: rop, usage, sh, sw, sy, sx, h, w, y, x, BITMAPINFO, bits */
        if (np < 11 + 20) return FALSE;
        uint64_t nbytes = (uint64_t)np * 2;
        if (nbytes < 22) return FALSE;
        BIH_ bi; std::unique_ptr<uint8_t[]> bmi; uint64_t bmi_sz = 0;
        UINT usage = (UINT)(uint16_t)P(2);
        if (!wmf_dib_bmi(p + 22, nbytes - 22, usage, bi, bmi, bmi_sz)) return FALSE;
        const uint8_t *bits = p + 22 + bmi_sz;
        g.StretchDIBits(h, P(10), P(9), P(8), P(7), P(6), P(5), P(4), P(3), bits, bmi.get(), usage, D(0));
        break;
    }
    case 0x0B41: case 0x0940: {   /* DIBSTRETCHBLT / DIBBITBLT: rop, [sh, sw,] sy, sx, h, w, y, x, BITMAPINFO */
        bool stretch = fn == 0x0B41; size_t k = stretch ? 10 : 8;
        if (np <= k + 20) { /* no bitmap: a PatBlt */ g.PatBlt(h, P(k - 1), P(k - 2), P(k - 3), P(k - 4), D(0)); break; }
        uint64_t nbytes = (uint64_t)np * 2;
        if (nbytes < (uint64_t)k * 2) return FALSE;
        BIH_ bi; std::unique_ptr<uint8_t[]> bmi; uint64_t bmi_sz = 0;
        if (!wmf_dib_bmi(p + k * 2, nbytes - (uint64_t)k * 2, 0, bi, bmi, bmi_sz)) return FALSE;
        const uint8_t *bits = p + k * 2 + bmi_sz;
        int sw = stretch ? P(3) : P(5), sh = stretch ? P(2) : P(4), sx = stretch ? P(5) : P(3), sy = stretch ? P(4) : P(2);
        g.StretchDIBits(h, P(k - 1), P(k - 2), P(k - 3), P(k - 4), sx, sy, sw, sh, bits, bmi.get(), 0, D(0));
        break;
    }
    case 0x0521: {   /* TEXTOUT: count, string (even), y, x */
        int n = P(0); size_t sw = ((size_t)n + 1) / 2; if (n < 0 || 1 + sw + 2 > np) return FALSE;
        WCHAR *w = n ? tt_acp2w((const char *)p + 2, n) : nullptr;
        if (n && !w) return FALSE;
        g.ExtTextOutW(h, P(2 + sw), P(1 + sw), 0, nullptr, w ? w : (const WCHAR *)u"", w ? (UINT)tt_wcslen(w) : 0, nullptr);
        free(w);
        break;
    }
    case 0x0A32: {   /* EXTTEXTOUT: y, x, count, options, [rect], string, [dx] */
        int y = P(0), x = P(1), n = P(2); UINT opt = (UINT)(uint16_t)P(3);
        size_t at = 4; RECT r = {}; const RECT *pr = nullptr;
        if (opt & (0x2 | 0x4)) { r = { P(4), P(5), P(6), P(7) }; pr = &r; at = 8; }
        if (n < 0 || at + ((size_t)n + 1) / 2 > np) return FALSE;
        WCHAR *w = n ? tt_acp2w((const char *)p + at * 2, n) : nullptr;
        if (n && !w) return FALSE;
        g.ExtTextOutW(h, x, y, opt, pr, w ? w : (const WCHAR *)u"", w ? (UINT)tt_wcslen(w) : 0, nullptr);
        free(w);
        break;
    }
    default: return TRUE;    /* unknown records are skipped, as Windows does */
    }
    return TRUE;
}
/* GdiIsPlayMetafileDC, recorded on Windows 11: a DC counts as played into for good after PlayMetaFile and EnumMetaFile, and
 * while an enhanced metafile's records go to it (then for good if an exception left the program's procedure); a metafile DC never */
static void dc_playing(HDC h, int d) { gdi_guard g; if (gdi_dc *dc = h ? gdi_get_dc(h) : nullptr; dc && dc->type != G_METADC) dc->playing += d; }
typedef int (WINAPI *mfenumproc_t)(HDC, HGDIOBJ *, const BYTE *, int, LPARAM);
struct wmf_enum_state {
    uint8_t *d = nullptr;
    size_t d_len = 0;
    HGDIOBJ *table = nullptr;
    UINT table_n = 0;
    HDC h = nullptr;
    HGDIOBJ before[3] = {};   /* pen, brush, font: the records' own are deleted below */
};
static void wmf_enum_cleanup(void *p)
{
    auto *s = (wmf_enum_state *)p;
    const gdi_fns &g = fns();
    for (HGDIOBJ o : s->before) if (o) g.SelectObject(s->h, o);
    if (s->table) {
        for (UINT i = 0; i < s->table_n; i++) {
            HGDIOBJ obj = s->table[i];
            if (!obj) continue;
            g.DeleteObject(obj);
            gdi_guard gg;
            if (gdi_obj *o = gdi_get(obj); o && !o->stock && o->selected) o->doomed = true;
        }
        tt_heap_free(s->table);
    }
    if (s->d) tt_heap_free(s->d);
    delete s;
}
/* no SaveDC (recorded on Windows 11): a level that the records save or restore stays so */
static BOOL enum_wmf(HDC h, HGDIOBJ hmf, mfenumproc_t fn, LPARAM lp, bool put_back = true)
{
    auto *s = new (std::nothrow) wmf_enum_state();
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    {
        bytes tmp;
        {
            gdi_guard g;
            mf_obj *m = get_mf(hmf, G_METAFILE);
            if (!m) { delete s; return FALSE; }
            tmp = m->data;
        }
        s->d_len = tmp.size();
        if (s->d_len) {
            s->d = (uint8_t *)tt_heap_alloc(s->d_len, false);
            if (!s->d) { delete s; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            memcpy(s->d, tmp.data(), s->d_len);
        }
    }
    if (s->d_len < 18) { wmf_enum_cleanup(s); return FALSE; }
    UINT nobjs = get16(&s->d[10]);
    s->table_n = nobjs + 1;
    s->table = (HGDIOBJ *)tt_heap_alloc((size_t)s->table_n * sizeof(HGDIOBJ), true);
    if (!s->table) { wmf_enum_cleanup(s); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    s->h = h;
    const gdi_fns &g = fns();
    if (h && put_back) { gdi_guard g; gdi_dc *dc = gdi_get_dc(h); put_back = !(dc && dc->type == G_METADC); }
    if (h && put_back) for (int i = 0; i < 3; i++) s->before[i] = g.GetCurrentObject(h, i < 2 ? i + 1 : 6 /* OBJ_FONT */);
    dc_playing(h, 1);
    size_t hs = get16(&s->d[2]) * 2u;
    size_t n = s->d_len > hs ? s->d_len - hs : 0;
    const uint8_t *r = s->d + hs;
    BOOL ok = TRUE;
    {
        tt::UnwindUndo state_undo(s, wmf_enum_cleanup);
        for (size_t off = 0; n - off >= 6; ) {
            uint32_t words = get32(r + off);
            if (words < 3 || words > (n - off) / 2) break;
            size_t sz = (size_t)words * 2;
            if (get16(r + off + 4) == 0) break;   /* the end record is not told (recorded on Windows 11) */
            int cont;
            { tt::AppCall app; cont = fn(h, s->table, r + off, (int)nobjs, lp); }
            if (!cont) { ok = FALSE; break; }
            off += sz;
        }
    }
    wmf_enum_cleanup(s);
    return ok;
}
static WINAPI int play_wmf_proc(HDC h, HGDIOBJ *t, const BYTE *rec, int n, LPARAM) { tt_PlayMetaFileRecord(h, t, rec, (UINT)n); return 1; }
static WINAPI BOOL tt_EnumMetaFile(HDC h, HGDIOBJ hmf, mfenumproc_t fn, LPARAM lp)
{
    if (!fn || !tt_code_callable((const void *)fn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_wmf(h, hmf, fn, lp);
}
static WINAPI BOOL tt_PlayMetaFile(HDC h, HGDIOBJ hmf)
{
    { gdi_guard g; if (!gdi_get_dc(h)) return FALSE; if (!get_mf(hmf, G_METAFILE)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; } }
    return enum_wmf(h, hmf, play_wmf_proc, 0);
}

/* one EMF record */
static WINAPI BOOL tt_PlayEnhMetaFileRecord(HDC h, HGDIOBJ *table, const void *recp, UINT nobjs)
{
    if (!recp || !tt_mem_readable(recp, 8)) return FALSE;
    tt_undo_left();   /* emf_cur of a play that a jump left */
    emf_play_state *const cur_emf = emf_cur.get();
    const gdi_fns &g = fns();
    const uint8_t *rec = (const uint8_t *)recp;
    DWORD type = get32(rec), size = get32(rec + 4);
    if (size < 8 || !tt_mem_readable(rec, size)) return FALSE;
    if (table && nobjs && ((uint64_t)nobjs > (uint64_t)SIZE_MAX / sizeof(HGDIOBJ) || !tt_mem_readable(table, sizeof(HGDIOBJ)))) return FALSE;
    if (!h && type != 1 && type != 14 && type != 70 && type != 38 && type != 39 && type != 40 &&
        type != 49 && type != 82 && type != 93 && type != 94 && type != 95) return FALSE;
    const uint8_t *p = rec + 8;
    size_t np = size >= 8 ? (size - 8) / 4 : 0;
    auto L = [&](size_t i) -> int32_t { return i < np ? s32(p + i * 4) : 0; };
    auto obj = [&](uint32_t i) -> HGDIOBJ { if (i & 0x80000000u) return g.GetStockObject((int)(i & 0x7FFFFFFF)); return table && i < nobjs && tt_mem_readable(&table[i], sizeof(HGDIOBJ)) ? table[i] : nullptr; };
    auto slot_ok = [&](uint32_t i) -> bool { return table && i < nobjs && tt_mem_writable(&table[i], sizeof(HGDIOBJ)); };
    switch (type) {
    case 1: case 14: case 70: return TRUE;                           /* header, EOF, comment */
    case 18: g.SetBkMode(h, L(0)); break;
    case 20: g.SetROP2(h, L(0)); break;
    case 19: g.SetPolyFillMode(h, L(0)); break;
    case 21: g.SetStretchBltMode(h, L(0)); break;
    case 17: {
        if (cur_emf && cur_emf->hdc == h) {
            if (!emf_set_mapmode(*cur_emf, L(0))) { tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */); return FALSE; }
            emf_apply_xform(h, *cur_emf);
        } else if (!g.SetMapMode(h, L(0))) { tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */); return FALSE; }
        break;
    }
    case 22: g.SetTextAlign(h, (UINT)L(0)); break;
    case 16: g.SetMapperFlags(h, (DWORD)L(0)); break;
    case 33:
        if (cur_emf && cur_emf->hdc == h) cur_emf->saved.push_back(cur_emf->cur);
        g.SaveDC(h);
        break;
    case 34: {
        int lv = L(0);
        if (cur_emf && cur_emf->hdc == h && !cur_emf->saved.empty()) {
            int n = (int)cur_emf->saved.size();
            int target = lv < 0 ? n + lv : lv - 1;
            if (target >= 0 && target < n) {
                cur_emf->cur = cur_emf->saved[(size_t)target];
                cur_emf->saved.resize((size_t)target);
            }
        }
        g.RestoreDC(h, lv);
        if (cur_emf && cur_emf->hdc == h) emf_apply_xform(h, *cur_emf);
        break;
    }
    case 24: g.SetTextColor(h, (COLORREF)L(0)); break;
    case 25: g.SetBkColor(h, (COLORREF)L(0)); break;
    case 10:
        if (cur_emf && cur_emf->hdc == h) { cur_emf->cur.wnd_org = { L(0), L(1) }; emf_apply_xform(h, *cur_emf); }
        else g.SetWindowOrgEx(h, L(0), L(1), nullptr);
        break;
    case 9:
        if (cur_emf && cur_emf->hdc == h) {
            if (cur_emf->cur.mapmode >= 7 && L(0) && L(1)) { cur_emf->cur.wnd_ext = { L(0), L(1) }; emf_fix_isotropic(cur_emf->cur); emf_apply_xform(h, *cur_emf); }
        } else g.SetWindowExtEx(h, L(0), L(1), nullptr);
        break;
    case 12:
        if (cur_emf && cur_emf->hdc == h) { cur_emf->cur.vp_org = { L(0), L(1) }; emf_apply_xform(h, *cur_emf); }
        else g.SetViewportOrgEx(h, L(0), L(1), nullptr);
        break;
    case 11:
        if (cur_emf && cur_emf->hdc == h) {
            if (cur_emf->cur.mapmode >= 7 && L(0) && L(1)) { cur_emf->cur.vp_ext = { L(0), L(1) }; emf_fix_isotropic(cur_emf->cur); emf_apply_xform(h, *cur_emf); }
        } else g.SetViewportExtEx(h, L(0), L(1), nullptr);
        break;
    case 13: g.SetBrushOrgEx(h, L(0), L(1), nullptr); break;
    case 27: g.MoveToEx(h, L(0), L(1), nullptr); break;
    case 54: g.LineTo(h, L(0), L(1)); break;
    case 42: case 43: case 44: case 45: case 46: case 47: {
        uint32_t ax = 0, ay = 0;
        if (g.GetGraphicsMode(h) == 1) {
            POINT u[2] = { { 0, 0 }, { 1, 1 } };
            if (g.DPtoLP(h, u, 2)) {
                ax = (uint32_t)u[1].x - (uint32_t)u[0].x;
                ay = (uint32_t)u[1].y - (uint32_t)u[0].y;
            } else {
                ax = ay = 1;
            }
        }
        int r = (int)((uint32_t)L(2) + ax), b = (int)((uint32_t)L(3) + ay);
        if (type == 43) g.Rectangle(h, L(0), L(1), r, b);
        else if (type == 42) g.Ellipse(h, L(0), L(1), r, b);
        else if (type == 44) g.RoundRect(h, L(0), L(1), r, b, L(4), L(5));
        else if (type == 45) g.Arc(h, L(0), L(1), r, b, L(4), L(5), L(6), L(7));
        else if (type == 46) g.Chord(h, L(0), L(1), r, b, L(4), L(5), L(6), L(7));
        else g.Pie(h, L(0), L(1), r, b, L(4), L(5), L(6), L(7));
        break;
    }
    case 30: g.IntersectClipRect(h, L(0), L(1), L(2), L(3)); break;
    case 29: g.ExcludeClipRect(h, L(0), L(1), L(2), L(3)); break;
    case 75: {   /* EMR_EXTSELECTCLIPRGN: cbRgnData, iMode, RGNDATA */
        if (np < 2) return FALSE;
        uint32_t cb = (uint32_t)L(0); int mode = L(1);
        if (cb == 0) { g.ExtSelectClipRgn(h, nullptr, mode); break; }
        if ((uint64_t)16u + cb > size) return FALSE;
        const XFORM_ *xf = (cur_emf && cur_emf->hdc == h) ? &cur_emf->init_xf : nullptr;
        HGDIOBJ rgn = g.ExtCreateRegion(xf, cb, p + 8);
        if (rgn) { g.ExtSelectClipRgn(h, rgn, mode); g.DeleteObject(rgn); }
        break;
    }
    case 15: g.SetPixel(h, L(0), L(1), (COLORREF)L(2)); break;
    case 118: {   /* EMR_GRADIENTFILL: rclBounds, nVer, nTri, ulMode, the vertices, the indexes */
        uint32_t nv = (uint32_t)L(4), nt = (uint32_t)L(5), mode = (uint32_t)L(6);
        unsigned long long need = 36 + (unsigned long long)nv * 16 + (unsigned long long)nt * (mode == 2 ? 3 : 2) * 4;
        if (mode > 2 || need > size) return FALSE;
        return g.GdiGradientFill(h, (void *)(p + 28), nv, (void *)(p + 28 + (size_t)nv * 16), nt, mode);
    }
    /* path records: a call that fails in this path state fails the record (and PlayEnhMetaFile) */
    case 59: return g.BeginPath(h);
    case 60: return g.EndPath(h);
    case 61: return g.CloseFigure(h);
    case 62: return g.FillPath(h);
    case 63: return g.StrokeAndFillPath(h);
    case 64: return g.StrokePath(h);
    case 65: return g.FlattenPath(h);
    case 66: return g.WidenPath(h);
    case 67: return g.SelectClipPath(h, L(0));
    case 68: return g.AbortPath(h);
    case 2: case 3: case 4: case 5: case 6: case 85: case 86: case 87: case 88: case 89: {   /* poly*, 32- and 16-bit points */
        bool small = type >= 85;
        uint64_t n = (uint32_t)L(4);
        if ((small ? 5 + n : 5 + n * 2) > np) return FALSE;   /* 64-bit: a huge count cannot wrap; 16-bit POINTS is 1 DWORD */
        size_t bytes_n = 0;
        if (__builtin_mul_overflow((size_t)n, sizeof(POINT), &bytes_n)) return FALSE;
        std::unique_ptr<POINT[], decltype(&free)> pts(n ? (POINT *)malloc(bytes_n) : nullptr, free);
        if (n && !pts) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        for (uint64_t i = 0; i < n; i++) pts[i] = small ? POINT{ s16(p + 20 + i * 4), s16(p + 22 + i * 4) } : POINT{ L(5 + i * 2), L(6 + i * 2) };
        switch (small ? type - 83 : type) {
        case 2: g.PolyBezier(h, pts.get(), n); break;
        case 3: g.Polygon(h, pts.get(), (int)n); break;
        case 4: g.Polyline(h, pts.get(), (int)n); break;
        case 5: g.PolyBezierTo(h, pts.get(), n); break;
        case 6: g.PolylineTo(h, pts.get(), n); break;
        }
        break;
    }
    case 8: case 91: {   /* POLYPOLYGON(16) */
        bool small = type == 91;
        uint64_t npoly = (uint32_t)L(4), total = (uint32_t)L(5);
        if (npoly > (uint64_t)INT32_MAX || 6 + npoly > np) return FALSE;
        if ((small ? 6 + npoly + total : 6 + npoly + total * 2) > np) return FALSE;
        size_t c_bytes = 0, p_bytes = 0;
        if (__builtin_mul_overflow((size_t)npoly, sizeof(int), &c_bytes) ||
            __builtin_mul_overflow((size_t)total, sizeof(POINT), &p_bytes)) return FALSE;
        std::unique_ptr<int[], decltype(&free)> counts(npoly ? (int *)malloc(c_bytes) : nullptr, free);
        if (npoly && !counts) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        uint64_t sum = 0;
        for (uint64_t i = 0; i < npoly; i++) {
            int c = L(6 + i);
            if (c < 0) return FALSE;
            counts[i] = c;
            sum += (uint32_t)c;
        }
        if (sum != total) return FALSE;                               /* the counts must add up to the points */
        std::unique_ptr<POINT[], decltype(&free)> pts(total ? (POINT *)malloc(p_bytes) : nullptr, free);
        if (total && !pts) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        const uint8_t *pp = p + (6 + npoly) * 4;
        for (uint64_t i = 0; i < total; i++) pts[i] = small ? POINT{ s16(pp + i * 4), s16(pp + i * 4 + 2) } : POINT{ s32(pp + i * 8), s32(pp + i * 8 + 4) };
        g.PolyPolygon(h, pts.get(), counts.get(), (int)npoly);
        break;
    }
    case 38: { uint32_t i = (uint32_t)L(0); if (slot_ok(i)) { if (table[i]) g.DeleteObject(table[i]); table[i] = g.CreatePen(L(1), L(2), (COLORREF)L(4)); } break; }
    case 95: {   /* EXTCREATEPEN: ihPen, offBmi, cbBmi, offBits, cbBits, EXTLOGPEN32 (style, width, brush style, color, hatch, entries, styles) */
        if (np < 11) return FALSE;
        uint32_t i = (uint32_t)L(0), ns = (uint32_t)L(10);
        if (ns > np - 11) return FALSE;
        if (slot_ok(i)) {
            struct { UINT style; COLORREF c; ULONG_PTR hatch; } lb = { (UINT)L(7), (COLORREF)L(8), (ULONG_PTR)(uint32_t)L(9) };
            size_t st_bytes = 0;
            if (__builtin_mul_overflow((size_t)ns, sizeof(DWORD), &st_bytes)) return FALSE;
            std::unique_ptr<DWORD[], decltype(&free)> st(ns ? (DWORD *)malloc(st_bytes) : nullptr, free);
            if (ns && !st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            for (uint32_t k = 0; k < ns; k++) st[k] = (DWORD)L(11 + k);
            if (table[i]) g.DeleteObject(table[i]);
            table[i] = g.ExtCreatePen((DWORD)L(5), (DWORD)L(6), &lb, ns, ns ? st.get() : nullptr);
        }
        break;
    }
    case 39: { uint32_t i = (uint32_t)L(0); if (slot_ok(i)) { struct { UINT style; COLORREF c; ULONG_PTR hatch; } lb = { (UINT)L(1), (COLORREF)L(2), (ULONG_PTR)(uint32_t)L(3) }; if (table[i]) g.DeleteObject(table[i]); table[i] = g.CreateBrushIndirect(&lb); } break; }
    case 93: case 94: {   /* EMR_CREATEMONOBRUSH / EMR_CREATEDIBPATTERNBRUSHPT */
        if (np < 6) return FALSE;
        uint32_t i = (uint32_t)L(0); UINT usage = (UINT)L(1);
        uint64_t offbmi = (uint32_t)L(2), cbbmi = (uint32_t)L(3), offbits = (uint32_t)L(4), cbbits = (uint32_t)L(5);
        BIH_ bi;
        if (!dib_record_valid(rec, size, offbmi, cbbmi, offbits, cbbits, usage, &bi)) return FALSE;
        if (slot_ok(i)) {
            size_t total_dib = 0;
            if (!tt::checked_add((size_t)cbbmi, (size_t)cbbits, &total_dib)) return FALSE;
            std::unique_ptr<uint8_t[], decltype(&free)> packed((uint8_t *)malloc(total_dib), free);
            if (!packed) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            memcpy(packed.get(), rec + offbmi, (size_t)cbbmi);
            memcpy(packed.get(), &bi, sizeof bi); /* pin validated header against guest TOCTOU */
            memcpy(packed.get() + (size_t)cbbmi, rec + offbits, (size_t)cbbits);
            if (table[i]) g.DeleteObject(table[i]);
            table[i] = g.CreateDIBPatternBrushPt(packed.get(), usage);
        }
        break;
    }
    case 82: {
        uint32_t i = (uint32_t)L(0);
        if (slot_ok(i) && size >= 12 + sizeof(LOGFONTW_)) { LOGFONTW_ lf; memcpy(&lf, p + 4, sizeof lf); if (table[i]) g.DeleteObject(table[i]); table[i] = g.CreateFontIndirectW(&lf); }
        break;
    }
    case 49: {
        uint32_t i = (uint32_t)L(0), n = np >= 2 ? (uint32_t)get16(p + 6) : 0;
        if (slot_ok(i) && 2 + n <= np) {
            size_t lp_bytes = 4 + (size_t)n * 4;
            std::unique_ptr<uint8_t[], decltype(&free)> lp((uint8_t *)malloc(lp_bytes), free);
            if (!lp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            memcpy(lp.get(), p + 4, lp_bytes);
            uint16_t n16 = (uint16_t)n;
            memcpy(lp.get() + 2, &n16, 2); /* pin validated palNumEntries against guest TOCTOU */
            if (table[i]) g.DeleteObject(table[i]);
            table[i] = g.CreatePalette(lp.get());
        }
        break;
    }
    case 37: { HGDIOBJ o = obj((uint32_t)L(0)); if (o) g.SelectObject(h, o); break; }
    case 48: { HGDIOBJ o = obj((uint32_t)L(0)); if (o) g.SelectPalette(h, o, FALSE); break; }
    case 52: g.RealizePalette(h); break;
    case 40: { uint32_t i = (uint32_t)L(0); if (slot_ok(i) && table[i]) { g.DeleteObject(table[i]); table[i] = nullptr; } break; }
    case 35: case 36: {   /* SETWORLDTRANSFORM / MODIFYWORLDTRANSFORM: relative to the playback's own mapping */
        if (size < 8 + sizeof(XFORM_) || (type == 36 && np < 7)) return FALSE;
        XFORM_ x; memcpy(&x, p, sizeof x);
        if (cur_emf && cur_emf->hdc == h) {
            if (type == 35) {
                cur_emf->cur.world = x;
                emf_apply_xform(h, *cur_emf);
            } else {
                DWORD mode = (DWORD)L(6);
                if (mode == 1 /* MWT_IDENTITY */) {
                    cur_emf->cur.world = { 1, 0, 0, 1, 0, 0 };
                    emf_apply_xform(h, *cur_emf);
                } else if (mode == 2 /* MWT_LEFTMULTIPLY */) {
                    XFORM_ r; g.CombineTransform(&r, &x, &cur_emf->cur.world); cur_emf->cur.world = r;
                    g.ModifyWorldTransform(h, &x, 2);
                } else if (mode == 3 /* MWT_RIGHTMULTIPLY */) {
                    XFORM_ r; g.CombineTransform(&r, &cur_emf->cur.world, &x); cur_emf->cur.world = r;
                    emf_apply_xform(h, *cur_emf);
                } else if (mode == 4 /* MWT_SET */) {
                    cur_emf->cur.world = x;
                    emf_apply_xform(h, *cur_emf);
                }
            }
        } else {
            if (type == 35) g.SetWorldTransform(h, &x);
            else g.ModifyWorldTransform(h, &x, (DWORD)L(6));
        }
        break;
    }
    case 76: case 77: case 81: {   /* BITBLT / STRETCHBLT (from a DIB in the record) / STRETCHDIBITS */
        if (type == 81) {
            if (np < 18) return FALSE;
            uint64_t offbmi = (uint32_t)L(10), cbbmi = (uint32_t)L(11), offbits = (uint32_t)L(12), cbbits = (uint32_t)L(13);
            UINT usage = (UINT)L(14);
            std::unique_ptr<uint8_t[], decltype(&free)> bmi(nullptr, free);
            if (!dib_record_bmi(rec, size, offbmi, cbbmi, offbits, cbbits, usage, nullptr, bmi)) return FALSE;
            g.StretchDIBits(h, L(4), L(5), L(16), L(17), L(6), L(7), L(8), L(9), rec + offbits, bmi.get(), usage, (DWORD)L(15));
            break;
        }
        /* bounds(4) x y cx cy rop xsrc ysrc xform(6) bkcolor usage offbmi cbbmi offbits cbbits [cxsrc cysrc]: L(4)..L(24) */
        int x = L(4), y = L(5), cx = L(6), cy = L(7); DWORD rop = (DWORD)L(8);
        uint32_t offbmi = np > 21 ? (uint32_t)L(19) : 0, cbbmi = np > 21 ? (uint32_t)L(20) : 0, offbits = np > 21 ? (uint32_t)L(21) : 0;
        if (!cbbmi) { g.PatBlt(h, x, y, cx, cy, rop); break; }
        uint64_t cbbits = np > 22 ? (uint32_t)L(22) : 0;
        UINT usage = (UINT)L(18);
        BIH_ bi;
        std::unique_ptr<uint8_t[], decltype(&free)> bmi(nullptr, free);
        if (!dib_record_bmi(rec, size, offbmi, cbbmi, offbits, cbbits, usage, &bi, bmi)) return FALSE;
        uint64_t bh64 = (uint64_t)llabs((long long)bi.biHeight);
        if (bh64 > (uint64_t)INT32_MAX) return FALSE;
        int bw = bi.biWidth, bh = (int)bh64;
        BIH_ dbi = { sizeof dbi, bw, -bh, 1, 32, 0, 0, 0, 0, 0, 0 };
        void *bits = nullptr;
        HDC mem = g.CreateCompatibleDC(nullptr);
        HANDLE bmp = g.CreateDIBSection(nullptr, &dbi, 0, &bits, nullptr, 0);
        if (mem && bmp) {
            HGDIOBJ old = g.SelectObject(mem, bmp);
            g.StretchDIBits(mem, 0, 0, bw, bh, 0, 0, bw, bh, rec + offbits, bmi.get(), usage, 0x00CC0020);
            g.SetBkColor(mem, (COLORREF)L(17));
            XFORM_ xf; memcpy(&xf, p + 11 * 4, sizeof xf);
            g.SetGraphicsMode(mem, 2 /* GM_ADVANCED */);
            g.SetWorldTransform(mem, &xf);
            int scx = (type == 77 && np > 24) ? L(23) : cx, scy = (type == 77 && np > 24) ? L(24) : cy;
            g.StretchBlt(h, x, y, cx, cy, mem, L(9), L(10), scx, scy, rop);
            g.SelectObject(mem, old);
        }
        if (bmp) g.DeleteObject(bmp);
        if (mem) g.DeleteDC(mem);
        break;
    }
    case 84: {   /* EXTTEXTOUTW: bounds(4) graphicsmode exscale eyscale, EMRTEXT: x y nChars offString options rect(4) offDx */
        if (np < 17) return FALSE;
        int x = L(7), y = L(8); uint32_t n = (uint32_t)L(9), offs = (uint32_t)L(10); UINT opt = (UINT)L(11);
        RECT r = { L(12), L(13), L(14), L(15) }; uint32_t offdx = (uint32_t)L(16);
        if ((uint64_t)offs + (uint64_t)n * 2 > size) return FALSE;   /* 64 bits: n * 2 wrapped */
        size_t s_bytes = 0;
        if (__builtin_mul_overflow((size_t)n + 1, sizeof(WCHAR), &s_bytes)) return FALSE;
        std::unique_ptr<WCHAR[], decltype(&free)> s((WCHAR *)calloc(1, s_bytes), free);
        if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (n) memcpy(s.get(), rec + offs, (size_t)n * 2);
        /* ETO_PDY: an x and a y advance per character (bug: n were copied, ExtTextOutW read 2n) */
        uint64_t ndx = (uint64_t)n * (opt & 0x2000 ? 2 : 1);
        std::unique_ptr<int[], decltype(&free)> dx(nullptr, free);
        if (offdx && ndx && (uint64_t)offdx + ndx * 4 <= size) {
            size_t dx_bytes = 0;
            if (__builtin_mul_overflow((size_t)ndx, sizeof(int), &dx_bytes)) return FALSE;
            dx.reset((int *)malloc(dx_bytes));
            if (!dx) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            memcpy(dx.get(), rec + offdx, dx_bytes);
        }
        g.ExtTextOutW(h, x, y, opt, (opt & 6) ? &r : nullptr, s.get(), n, dx.get());
        break;
    }
    case 114: {   /* EMR_ALPHABLEND */
        if (np < 25) return FALSE;
        uint32_t offbmi = (uint32_t)L(19), cbbmi = (uint32_t)L(20), offbits = (uint32_t)L(21);
        uint64_t cbbits = (uint32_t)L(22);
        UINT usage = (UINT)L(18);
        BIH_ bi;
        std::unique_ptr<uint8_t[], decltype(&free)> bmi(nullptr, free);
        if (!dib_record_bmi(rec, size, offbmi, cbbmi, offbits, cbbits, usage, &bi, bmi)) return FALSE;
        uint64_t bh64 = (uint64_t)llabs((long long)bi.biHeight);
        if (bh64 > (uint64_t)INT32_MAX) return FALSE;
        int bw = bi.biWidth, bh = (int)bh64;
        BIH_ dbi = { sizeof dbi, bw, -bh, 1, 32, 0, 0, 0, 0, 0, 0 };
        void *bits = nullptr;
        HDC mem = g.CreateCompatibleDC(nullptr);
        HANDLE bmp = g.CreateDIBSection(nullptr, &dbi, 0, &bits, nullptr, 0);
        if (mem && bmp) {
            HGDIOBJ old = g.SelectObject(mem, bmp);
            g.StretchDIBits(mem, 0, 0, bw, bh, 0, 0, bw, bh, rec + offbits, bmi.get(), usage, 0x00CC0020);
            XFORM_ xf; memcpy(&xf, p + 11 * 4, sizeof xf);
            g.SetGraphicsMode(mem, 2 /* GM_ADVANCED */);
            g.SetWorldTransform(mem, &xf);
            DWORD bf_dw = (DWORD)L(8);
            BLENDFUNCTION_ bf; memcpy(&bf, &bf_dw, sizeof bf);
            g.GdiAlphaBlend(h, L(4), L(5), L(6), L(7), mem, L(9), L(10), L(23), L(24), bf);
            g.SelectObject(mem, old);
        }
        if (bmp) g.DeleteObject(bmp);
        if (mem) g.DeleteDC(mem);
        break;
    }
    default: return TRUE;    /* records without a GDI effect here are skipped */
    }
    return TRUE;
}
typedef int (WINAPI *emfenumproc_t)(HDC, HGDIOBJ *, const void *, int, LPARAM);
/* the world transform that puts the picture's frame onto rect (logical units of h) */
static XFORM_ frame_transform(const uint8_t *hdr, const RECT *r)
{
    XFORM_ x = { 1, 0, 0, 1, 0, 0 };
    if (!r) return x;
    double fl = s32(hdr + 24), ft = s32(hdr + 28), fr = s32(hdr + 32), fb = s32(hdr + 36);   /* .01 mm */
    double dpx = s32(hdr + 72), dpy = s32(hdr + 76), dmx = s32(hdr + 80), dmy = s32(hdr + 84);
    if (dmx <= 0 || dmy <= 0) return x;
    double sl = fl * dpx / (dmx * 100), st = ft * dpy / (dmy * 100), sr = fr * dpx / (dmx * 100), sb = fb * dpy / (dmy * 100);   /* reference pixels */
    double sw = sr - sl, sh = sb - st;
    if (sw <= 0 || sh <= 0) return x;
    x.eM11 = (float)(((double)r->right - r->left) / sw); x.eM22 = (float)(((double)r->bottom - r->top) / sh);   /* no int overflow */
    x.eDx = (float)(r->left - sl * x.eM11); x.eDy = (float)(r->top - st * x.eM22);
    return x;
}
struct emf_enum_state {
    uint8_t *d = nullptr;
    size_t d_len = 0;
    HGDIOBJ *table = nullptr;
    UINT table_n = 0;
    HDC h = nullptr;
    HGDIOBJ before[3] = {};   /* pen, brush, font: deselected on SEH unwind so table objects can be freed */
    int saved = 0;
    emf_play_state st{};
    bool pushed = false;
    bool restored = false;
};
/* On SEH unwind, Win11 keeps dc_playing incremented and SaveDC un-restored (callback_exceptions_1440),
 * so unwind only deselects table-owned objects (leaving SaveDC intact), deletes table objects
 * (marking any still-pinned nested-SaveDC object doomed), and frees heap buffers. */
static void emf_enum_unwind(void *p)
{
    auto *s = (emf_enum_state *)p;
    const gdi_fns &g = fns();
    if (s->table) {
        if (s->h && !s->restored) {
            static const UINT types[3] = { 1 /* OBJ_PEN */, 2 /* OBJ_BRUSH */, 6 /* OBJ_FONT */ };
            for (int k = 0; k < 3; k++) {
                if (!s->before[k]) continue;
                HGDIOBJ cur = g.GetCurrentObject(s->h, types[k]);
                if (!cur || cur == s->before[k]) continue;
                for (UINT i = 0; i < s->table_n; i++)
                    if (s->table[i] == cur) { g.SelectObject(s->h, s->before[k]); break; }
            }
        }
        for (UINT i = 0; i < s->table_n; i++) {
            HGDIOBJ obj = s->table[i];
            if (!obj) continue;
            g.DeleteObject(obj);
            /* Selected HPEN/HBITMAP survive DeleteObject on Win11 (S120-GSA-12); mark doomed if still
             * pinned in a nested SaveDC level after SEH unwind so RestoreDC/DeleteDC frees it. */
            gdi_guard gg;
            if (gdi_obj *o = gdi_get(obj); o && !o->stock && o->selected) o->doomed = true;
        }
        tt_heap_free(s->table);
    }
    if (s->d) tt_heap_free(s->d);
    delete s;
}
static BOOL enum_emf(HDC h, HGDIOBJ hemf, emfenumproc_t fn, LPARAM lp, const RECT *r)
{
    auto *s = new (std::nothrow) emf_enum_state();
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    {
        bytes tmp;
        {
            gdi_guard g;
            mf_obj *m = get_mf(hemf, G_ENHMETAFILE);
            if (!m) { delete s; tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
            tmp = m->data;
        }
        s->d_len = tmp.size();
        if (s->d_len) {
            s->d = (uint8_t *)tt_heap_alloc(s->d_len, false);
            if (!s->d) { delete s; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            memcpy(s->d, tmp.data(), s->d_len);
        }
    }
    if (s->d_len < 88) { emf_enum_unwind(s); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    /* Win11 26100: empty/inverted rclFrame ({0,0,-1,-1}) fails playback/enum onto a DC before callback */
    if (h && (s32(s->d + 32) < s32(s->d + 24) || s32(s->d + 36) < s32(s->d + 28))) {
        emf_enum_unwind(s);
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    /* Win11 26100: non-positive szlDevice or szlMillimeters cannot build the playback transform */
    if (h && (s32(s->d + 72) <= 0 || s32(s->d + 76) <= 0 || s32(s->d + 80) <= 0 || s32(s->d + 84) <= 0)) {
        emf_enum_unwind(s);
        tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */);
        return FALSE;
    }
    UINT nobjs = get16(&s->d[56]);
    s->table_n = nobjs + 1;
    s->table = (HGDIOBJ *)tt_heap_alloc((size_t)s->table_n * sizeof(HGDIOBJ), true);
    if (!s->table) { emf_enum_unwind(s); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    s->h = h;
    const gdi_fns &g = fns();
    if (h) {
        for (int i = 0; i < 3; i++) s->before[i] = g.GetCurrentObject(h, i < 2 ? i + 1 : 6 /* OBJ_FONT */);
        s->saved = g.SaveDC(h);
        g.SetTextAlign(h, 0);
        g.SetBkColor(h, 0xFFFFFF);
        g.SetTextColor(h, 0);
        g.SetROP2(h, 13 /* R2_COPYPEN */);
        g.SetArcDirection(h, 1 /* AD_COUNTERCLOCKWISE */);
        g.SetPolyFillMode(h, 1 /* ALTERNATE */);
        g.SetStretchBltMode(h, 1 /* BLACKONWHITE */);
        g.SetGraphicsMode(h, 2 /* GM_ADVANCED */);
        XFORM_ cur, f = frame_transform(s->d, r), comb;
        g.GetWorldTransform(h, &cur);
        g.CombineTransform(&comb, &f, &cur);
        g.SetWorldTransform(h, &comb);
        s->st.hdc = h;
        s->st.init_xf = comb;
        s->st.dev_px = { s32(s->d + 72), s32(s->d + 76) };
        s->st.dev_mm = { s32(s->d + 80), s32(s->d + 84) };
        s->pushed = true;
    }
    dc_playing(h, 1);
    BOOL ok = TRUE;
    {
        tt::UnwindUndo state_undo(s, emf_enum_unwind);
        tt::UnwindUndo cur_unwind([&] { return (void *)(s->st.prev = emf_cur.get()); }, [](void *p) { emf_cur.set((emf_play_state *)p); });
        bool pushed_cur = s->pushed && emf_cur.set(&s->st);
        if (!pushed_cur) cur_unwind.end();
        for (size_t off = 0; s->d_len - off >= 8; ) {
            DWORD sz = get32(&s->d[off + 4]);
            if (sz < 8 || sz > s->d_len - off) break;
            int cont;
            { tt::AppCall app; cont = fn(h, s->table, &s->d[off], (int)nobjs, lp); }
            if (!cont) { ok = FALSE; break; }
            if (get32(&s->d[off]) == 14) break;
            off += sz;
        }
        if (pushed_cur) { cur_unwind.back(); emf_cur.set(s->st.prev); cur_unwind.end(); }
    }
    dc_playing(h, -1);
    if (h) { g.RestoreDC(h, s->saved); s->restored = true; }
    emf_enum_unwind(s);
    return ok;
}
/* Windows plays on past a failing record; PlayEnhMetaFile then returns FALSE */
static WINAPI int play_emf_proc(HDC h, HGDIOBJ *t, const void *rec, int n, LPARAM lp)
{
    if (!tt_PlayEnhMetaFileRecord(h, t, rec, (UINT)n)) *(BOOL *)lp = FALSE;
    return 1;
}
static WINAPI BOOL tt_EnumEnhMetaFile(HDC h, HGDIOBJ hemf, emfenumproc_t fn, LPARAM lp, const RECT *r)
{
    if (!fn || !tt_code_callable((const void *)fn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (h && !r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (r && !tt_mem_readable(r, sizeof *r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return enum_emf(h, hemf, fn, lp, r);
}
static WINAPI BOOL tt_PlayEnhMetaFile(HDC h, HGDIOBJ hemf, const RECT *r)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!gdi_get_dc(h) || !hemf) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }   /* no picture: before the rect (Win11 26100) */
    if (!r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(r, sizeof *r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    BOOL all = TRUE;
    return enum_emf(h, hemf, play_emf_proc, (LPARAM)&all, r) && all;
}

/* ---------------------------------------------------------------- conversions */
/* WMF -> EMF: the WMF played into an EMF recording (METAFILEPICT: mapping mode and extent in .01 mm) */
namespace {
struct METAFILEPICT_ { LONG mm, xExt, yExt; HANDLE hMF; };
int mf_muldiv(int a, int b, int c)
{
    if (!c) return 0;
    int64_t num = (int64_t)a * (int64_t)b;
    int64_t ac = c < 0 ? -(int64_t)c : (int64_t)c;
    return (int)((num >= 0 ? num + ac / 2 : num - ac / 2) / c);
}
bool extract_wmfc_emf(const BYTE *bits, UINT n, bytes *out)
{
    if (n < 18 + 44) return false;
    uint16_t check = 0;
    for (UINT i = 0; i + 1 < n; i += 2) check = (uint16_t)(check + get16(bits + i));
    if (check != 0) return false;
    size_t off = 18;
    if (off + 44 > n) return false;
    if (get16(bits + off + 4) != 0x0626 /* META_ESCAPE */ || get16(bits + off + 6) != 0x000F /* MFCOMMENT */ ||
        get16(bits + off + 10) != 0x4d57 || get16(bits + off + 12) != 0x4346)
        return false;
    uint16_t nchunks = get16(bits + off + 28);
    uint32_t total = get32(bits + off + 40);
    if (!nchunks || !total || total > n) return false;
    out->clear();
    if (!room(*out, total)) return false;
    for (uint16_t c = 0; c < nchunks; c++) {
        if (off + 44 > n) return false;
        uint32_t rdsize = get32(bits + off);
        uint64_t rec_bytes = (uint64_t)rdsize * 2u;
        if (rdsize < 22 || rec_bytes > n - off) return false;
        if (get16(bits + off + 4) != 0x0626 || get16(bits + off + 6) != 0x000F ||
            get16(bits + off + 10) != 0x4d57 || get16(bits + off + 12) != 0x4346)
            return false;
        uint16_t csz = get16(bits + off + 32);
        if (44ull + csz > rec_bytes || csz > total - out->size()) return false;
        out->insert(out->end(), bits + off + 44, bits + off + 44 + csz);
        off += (size_t)rec_bytes;
    }
    return out->size() == total;
}
}
static WINAPI HGDIOBJ tt_SetWinMetaFileBits(UINT n, const BYTE *bits, HDC ref, const METAFILEPICT_ *mfp)
{
    bytes own;
    METAFILEPICT_ pict;
    if (!bits || n < 18 || !put_guest(own, bits, n) ||
        (mfp && !tt_peek_copy(&pict, mfp, sizeof pict)) || !valid_wmf(own.data(), n)) {
        tt_set_last_error(ERROR_INVALID_DATA);
        return nullptr;
    }
    bits = own.data();
    if (mfp) mfp = &pict;
    bytes embedded;
    if (extract_wmfc_emf(bits, n, &embedded))
        return tt_SetEnhMetaFileBits((UINT)embedded.size(), embedded.data());
    HGDIOBJ wmf = tt_SetMetaFileBitsEx(n, bits);
    if (!wmf) return nullptr;
    RECT frame, *pf = nullptr;
    int mm = (mfp && mfp->mm) ? (int)mfp->mm : 8 /* MM_ANISOTROPIC */;
    bool have_ext = mfp && (mm == 7 || mm == 8) && mfp->xExt > 0 && mfp->yExt > 0;
    if (have_ext) { frame = { 0, 0, mfp->xExt, mfp->yExt }; pf = &frame; }
    HDC rec = tt_CreateEnhMetaFileW(ref, nullptr, pf, nullptr);
    if (!rec) { tt_DeleteMetaFile(wmf); return nullptr; }
    const gdi_fns &gf = fns();
    if (mm == 7 || mm == 8) {
        /* Embed original WMF inside EMR_GDICOMMENT("GDIC" / EMR_COMMENT_WINDOWS_METAFILE) */
        bytes cmt;
        put32(cmt, 0x43494447u /* "GDIC" */);
        put32(cmt, 0x80000001u /* EMR_COMMENT_WINDOWS_METAFILE */);
        put32(cmt, 0x00000300u);
        put32(cmt, 0u);   /* checksum */
        put32(cmt, 0u);   /* flags */
        put32(cmt, n);
        cmt.insert(cmt.end(), bits, bits + n);
        G32(GdiComment, BOOL (WINAPI *)(HDC, UINT, const BYTE *));
        GdiComment_(rec, (UINT)cmt.size(), cmt.data());
        gf.SetMapMode(rec, mm);
    } else if (mm != 1 /* MM_TEXT */) {
        gf.SetMapMode(rec, mm);
    }
    if (mm == 1 || mm == 7 || mm == 8) {
        int dpx = gf.GetDeviceCaps(rec, 8 /* HORZRES */), dpy = gf.GetDeviceCaps(rec, 10 /* VERTRES */);
        int dmx = gf.GetDeviceCaps(rec, 4 /* HORZSIZE */), dmy = gf.GetDeviceCaps(rec, 6 /* VERTSIZE */);
        int vx = have_ext ? mf_muldiv(mfp->xExt, dpx, std::max(1, dmx) * 100) : dpx;
        int vy = have_ext ? mf_muldiv(mfp->yExt, dpy, std::max(1, dmy) * 100) : dpy;
        if (vx <= 0) vx = dpx;
        if (vy <= 0) vy = dpy;
        gf.SetViewportExtEx(rec, vx, vy, nullptr);
        gf.SetWindowExtEx(rec, vx, vy, nullptr);
    }
    enum_wmf(rec, wmf, play_wmf_proc, 0, false);
    tt_DeleteMetaFile(wmf);
    /* Win11: SetWinMetaFileBits resets stock pen/brush/palette and clip region before closing */
    gf.SelectObject(rec, gf.GetStockObject(7 /* BLACK_PEN */));
    gf.SelectObject(rec, gf.GetStockObject(0 /* WHITE_BRUSH */));
    gf.SelectPalette(rec, gf.GetStockObject(15 /* DEFAULT_PALETTE */), FALSE);
    G32(ExtSelectClipRgn, int (WINAPI *)(HDC, HGDIOBJ, int));
    ExtSelectClipRgn_(rec, nullptr, 5 /* RGN_COPY */);
    return tt_CloseEnhMetaFile(rec);
}
/* EMF -> WMF: embeds raw EMF in WMFC MFCOMMENT chunks (0x2000 B each) + mapping setup + replayed WMF records */
static WINAPI UINT tt_GetWinMetaFileBits(HGDIOBJ hemf, UINT n, BYTE *out, int mapmode, HDC ref)
{
    if (mapmode < 1 || mapmode > 8) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bytes emf_raw;
    RECT b, fr;
    {
        gdi_guard g;
        mf_obj *m = get_mf(hemf, G_ENHMETAFILE);
        if (!m || m->data.size() < 88) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
        emf_raw = m->data;
        const uint8_t *hdr = emf_raw.data();
        b  = { s32(hdr + 8),  s32(hdr + 12), (LONG)((uint32_t)s32(hdr + 16) + 1), (LONG)((uint32_t)s32(hdr + 20) + 1) };
        fr = { s32(hdr + 24), s32(hdr + 28), s32(hdr + 32), s32(hdr + 36) };
    }
    const gdi_fns &gf = fns();
    HDC rdc = ref;
    bool own_rdc = false;
    if (!rdc) { rdc = MF_GDI_API("user32", "GetDC", HDC (WINAPI *)(HWND))(nullptr); own_rdc = rdc != nullptr; }
    int horz_res  = rdc ? gf.GetDeviceCaps(rdc, 8)  : 1920;
    int vert_res  = rdc ? gf.GetDeviceCaps(rdc, 10) : 1080;
    int horz_size = rdc ? gf.GetDeviceCaps(rdc, 4)  : 527;
    int vert_size = rdc ? gf.GetDeviceCaps(rdc, 6)  : 296;
    if (own_rdc) MF_GDI_API("user32", "ReleaseDC", int (WINAPI *)(HWND, HDC))(nullptr, rdc);
    if (horz_size <= 0) horz_size = 1;
    if (vert_size <= 0) vert_size = 1;

    bytes wmf;
    wmf.resize(18, 0); /* METAHEADER placeholder */
    const uint32_t chunk_size = 0x2000u;
    uint32_t emf_size = (uint32_t)emf_raw.size();
    uint32_t nchunks = (emf_size + chunk_size - 1u) / chunk_size;
    uint32_t max_rec = 3;
    for (uint32_t ci = 0; ci < nchunks; ci++) {
        uint32_t off = ci * chunk_size;
        uint32_t csz = (ci == nchunks - 1u) ? (emf_size - off) : chunk_size;
        uint32_t rd_words = (csz + 45u) / 2u;
        if (rd_words > max_rec) max_rec = rd_words;
        put32(wmf, rd_words);
        put16(wmf, 0x0626);                   /* META_ESCAPE */
        put16(wmf, 0x000F);                   /* MFCOMMENT */
        put16(wmf, (int)(csz + 34u));
        put16(wmf, 0x4d57); put16(wmf, 0x4346); /* "WMFC" */
        put16(wmf, 1); put16(wmf, 0); put16(wmf, 0); put16(wmf, 1);
        put16(wmf, 0);                        /* checksum slot (filled for chunk 0) */
        put16(wmf, 0); put16(wmf, 0);
        put16(wmf, (int)nchunks); put16(wmf, 0);
        put16(wmf, (int)csz); put16(wmf, 0);
        put32(wmf, emf_size - csz - off);     /* remaining bytes */
        put32(wmf, emf_size);                 /* total EMF size */
        wmf.insert(wmf.end(), emf_raw.begin() + off, emf_raw.begin() + off + csz);
        if (csz & 1u) wmf.push_back(0);
    }
    /* META_SETMAPMODE */
    put32(wmf, 4); put16(wmf, 0x0103); put16(wmf, mapmode);
    /* META_SETWINDOWORG */
    int ox = 0, oy = 0;
    switch (mapmode) {
    case 1: case 7: case 8:
        oy = mf_muldiv(fr.top,  vert_res, vert_size * 100) + 1;
        ox = mf_muldiv(fr.left, horz_res, horz_size * 100);
        break;
    case 2: oy = mf_muldiv(-fr.top, 1, 10) + 1;        ox = mf_muldiv(fr.left, 1, 10); break;
    case 3: oy = -fr.top + 1;                          ox = fr.left >= 0 ? fr.left : fr.left + 1; break;
    case 4: oy = mf_muldiv(-fr.top, 10, 254) + 1;      ox = mf_muldiv(fr.left, 10, 254); break;
    case 5: oy = mf_muldiv(-fr.top, 100, 254) + 1;     ox = mf_muldiv(fr.left, 100, 254); break;
    case 6: oy = mf_muldiv(-fr.top, 1440, 2540) + 1;   ox = mf_muldiv(fr.left, 1440, 2540); break;
    }
    put32(wmf, 5); put16(wmf, 0x020B); put16(wmf, oy); put16(wmf, ox);
    /* META_SETWINDOWEXT */
    int ey = mf_muldiv(fr.bottom - fr.top, vert_res, vert_size * 100);
    int ex = mf_muldiv(fr.right - fr.left, horz_res, horz_size * 100);
    put32(wmf, 5); put16(wmf, 0x020C); put16(wmf, ey); put16(wmf, ex);
    /* replay EMF into temporary WMF body and append its non-EOF records */
    uint16_t nobjs = 0;
    HDC rec = tt_CreateMetaFileW(nullptr);
    if (rec) {
        tt_PlayEnhMetaFile(rec, hemf, &b);
        HGDIOBJ tmp = tt_CloseMetaFile(rec);
        if (tmp) {
            UINT tsz = tt_GetMetaFileBitsEx(tmp, 0, nullptr);
            if (tsz > 18) {
                bytes tb(tsz);
                tt_GetMetaFileBitsEx(tmp, tsz, tb.data());
                nobjs = get16(&tb[10]);
                uint32_t tmax = get32(&tb[12]);
                if (tmax > max_rec) max_rec = tmax;
                size_t toff = 18;
                while (toff + 6 <= tb.size()) {
                    uint32_t rsz = get32(&tb[toff]);
                    uint16_t rfn = get16(&tb[toff + 4]);
                    if (rsz < 3 || toff + (size_t)rsz * 2 > tb.size()) break;
                    if (rfn == 0) break;
                    wmf.insert(wmf.end(), tb.begin() + toff, tb.begin() + toff + (size_t)rsz * 2);
                    toff += (size_t)rsz * 2;
                }
            }
            tt_DeleteMetaFile(tmp);
        }
    }
    /* META_EOF */
    put32(wmf, 3); put16(wmf, 0);
    /* fill METAHEADER */
    uint32_t total_words = (uint32_t)(wmf.size() / 2);
    auto set16 = [&](size_t pos, uint16_t v) { wmf[pos] = (uint8_t)v; wmf[pos + 1] = (uint8_t)(v >> 8); };
    auto set32 = [&](size_t pos, uint32_t v) { for (int k = 0; k < 4; k++) wmf[pos + k] = (uint8_t)(v >> (k * 8)); };
    set16(0, 1); set16(2, 9); set16(4, 0x300);
    set32(6, total_words); set16(10, nobjs); set32(12, max_rec); set16(16, 0);
    /* fill chunk 0 checksum at byte offset 18 + 6 + 8*2 = 40 so sum of all WORDs == 0 */
    if (nchunks > 0) {
        uint16_t sum = 0;
        for (size_t i = 0; i + 1 < wmf.size(); i += 2) sum = (uint16_t)(sum + get16(&wmf[i]));
        set16(40, (uint16_t)(0u - sum));
    }
    if (!out) return (UINT)wmf.size();
    if (n < wmf.size()) return 0;
    if (!tt_mem_writable(out, wmf.size())) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    memcpy(out, wmf.data(), wmf.size());
    return (UINT)wmf.size();
}

TT_EXPORTS("gdi32", gdi_metafile,
    TT_X(CreateMetaFileW), TT_X(CreateMetaFileA), TT_X(CloseMetaFile), TT_X(CreateEnhMetaFileW), TT_X(CreateEnhMetaFileA),
    TT_X(CloseEnhMetaFile), TT_X(DeleteMetaFile), TT_X(DeleteEnhMetaFile), TT_X(GetMetaFileBitsEx), TT_X(GetEnhMetaFileBits),
    TT_X(SetMetaFileBitsEx), TT_X(SetEnhMetaFileBits), TT_X(GetEnhMetaFileHeader), TT_X(GetEnhMetaFileDescriptionW),
    TT_X(GetEnhMetaFileDescriptionA), TT_X(GetEnhMetaFilePaletteEntries), TT_X(CopyMetaFileW), TT_X(CopyMetaFileA),
    TT_X(CopyEnhMetaFileW), TT_X(CopyEnhMetaFileA), TT_X(GetMetaFileW), TT_X(GetMetaFileA), TT_X(GetEnhMetaFileW),
    TT_X(GetEnhMetaFileA), TT_X(PlayMetaFileRecord), TT_X(EnumMetaFile), TT_X(PlayMetaFile), TT_X(PlayEnhMetaFileRecord),
    TT_X(EnumEnhMetaFile), TT_X(PlayEnhMetaFile), TT_X(SetWinMetaFileBits), TT_X(GetWinMetaFileBits))

/* Detach any backing file handle from a metafile object/DC under gdi_lock so caller closes outside lock */
HANDLE tt_mf_detach_fh(gdi_obj *o)
{
    if (!o) return (HANDLE)(intptr_t)-1;
    if (o->type == G_METAFILE || o->type == G_ENHMETAFILE) {
        mf_obj *m = static_cast<mf_obj *>(o);
        HANDLE fh = m->fh; m->fh = (HANDLE)(intptr_t)-1;
        return fh;
    }
    if (o->type == G_METADC || o->type == G_ENHMETADC) {
        gdi_dc *dc = static_cast<gdi_dc *>(o);
        if (dc->mf) {
            HANDLE fh = dc->mf->fh; dc->mf->fh = (HANDLE)(intptr_t)-1;
            return fh;
        }
    }
    return (HANDLE)(intptr_t)-1;
}
void tt_mf_close_fh(HANDLE fh)
{
    if (fh != (HANDLE)(intptr_t)-1 && fh != nullptr)
        MF_GDI_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE))(fh);
}

/* DeleteDC on a recording DC throws the recording away (caller detaches & closes fh outside gdi_lock) */
void tt_mf_discard(gdi_dc *dc)
{
    gdi_mf *m = dc->mf;
    dc->mf = nullptr;
    for (size_t i = 0; i < live.size(); i++) if (live[i] == m) { live.erase(live.begin() + (long)i); break; }
    delete m;
}

/* SetMapperFlags: ASPECT_FILTERING (1) makes the font mapper prefer fonts matching the device's aspect
 * ratio; every device here has square pixels, so the flag is only kept (per DC) and recorded */
#include <unordered_map>
namespace { std::unordered_map<HDC, DWORD> mapper_flags; }
static WINAPI DWORD tt_SetMapperFlags(HDC h, DWORD flags)
{
    gdi_guard g;
    gdi_dc *dc = gdi_get_dc(h);
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return (DWORD)-1 /* GDI_ERROR */; }
    if (dc->mf) {
        gdi_mf *m = dc->mf; size_t s;
        if (m->emf) { begin(m, 16, 0, &s); put32(m->d, flags); } else { begin(m, 0, 0x0231, &s); put32(m->d, flags); }
        end(m, s);
    }
    DWORD &v = mapper_flags[h], old = v;
    v = flags;
    return old;
}
void tt_mf_dc_erase(HDC h) { if (!mapper_flags.empty()) mapper_flags.erase(h); }   /* destroy(): a reused HDC value starts at 0 */
extern "C" WINAPI bool tt_mf_has_mapper_flags(void) { return !mapper_flags.empty(); }
TT_EXPORTS("gdi32", gdi_mapper, TT_X(SetMapperFlags))
