/*
 * GDI+ drawing: Graphics (on an HDC, an HWND or a Bitmap), matrices, solid and linear-gradient brushes, pens, fonts,
 * string formats, DrawImage, DrawString/MeasureString.
 *
 * Every operation rasterises into premultiplied BGRA: a 32bppPARGB bitmap directly, any other bitmap through a
 * converted copy of the touched rectangle, an HDC through a 32 bpp DIB (BitBlt in, composite, BitBlt out, so the DC's
 * clipping and origin apply). Polygons are scan-converted with exact horizontal and 4x vertical coverage when
 * antialiased (SmoothingModeAntiAlias / HighQuality), at pixel centres otherwise. Text is rendered by GDI into a coverage
 * mask and composited with the brush. Every row is masked by the clip (src/gdiplus_region.cpp); paths and curves are in
 * src/gdiplus_path.cpp, shared types in src/gdiplus_draw.h. Not implemented (NotImplemented from the loader's stubs or
 * from here): hatch/texture/path-gradient brushes, line caps and joins, metafiles, rotated text.
 */
#include "gdiplus_draw.h"
#include "util/east_asian_fonts.h"
#include "util/endian.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include <unordered_map>
#include <new>

using namespace gp;

#define TT_NOSP __attribute__((no_stack_protector))

extern bool tt_gdi_dc_dib32_info(HDC hdc, HANDLE *out_bm, bool *out_mono, uint8_t **top, int *pitch, int *w, int *h_out);

namespace {
WINAPI TT_NOSP bool gp_mem_readable(const void *p, size_t n)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (!a || last < a) return false;
    for (uintptr_t cur = a; ; cur = (cur | 4095u) + 1) {
        uint8_t b;
        if (!tt_peek_u8((const void *)cur, &b)) return false;
        if ((cur | 4095u) >= last) return true;
    }
}
WINAPI TT_NOSP bool gp_mem_writable(void *p, size_t n)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (!a || last < a) return false;
    for (uintptr_t cur = a; ; cur = (cur | 4095u) + 1) {
        if (!tt_touch_write_byte((void *)cur)) return false;
        if ((cur | 4095u) >= last) return true;
    }
}
inline bool gp_probe_read_array(const void *p, size_t count, size_t elem)
{
    if (!count) return true;
    size_t bytes = 0;
    if (!p || !tt::checked_mul(count, elem, &bytes)) return false;
    return gp_mem_readable(p, bytes);
}
inline bool gp_probe_write_array(void *p, size_t count, size_t elem)
{
    if (!count) return true;
    size_t bytes = 0;
    if (!p || !tt::checked_mul(count, elem, &bytes)) return false;
    return gp_mem_writable(p, bytes);
}
inline bool gp_valid(const void *p, uint8_t kind) { return p && gp_obj_valid(p, kind); }
inline bool gp_unreg(const void *p, uint8_t kind) { return p && gp_obj_unreg(p, kind); }
inline bool gp_has_meta(const GpGraphics *g) { return __builtin_expect(g->bmp != nullptr && g->bmp->meta != nullptr, 0); }

/* Stage buffers passed into guest-clamped GDI exports: stack for <= N, <2 GiB guest heap otherwise. */
template <class T, size_t N>
struct GuestStage {
    T sbuf[N];
    T *heap = nullptr;
    T *p = nullptr;
    bool alloc(size_t n) {
        if (n <= N) { p = sbuf; return true; }
        size_t bytes = 0;
        if (!tt::checked_mul(n, sizeof(T), &bytes)) return false;
        heap = static_cast<T *>(tt_heap_alloc(bytes, false));
        p = heap;
        return heap != nullptr;
    }
    ~GuestStage() { if (heap) tt_heap_free(heap); }
    GuestStage() = default;
    GuestStage(const GuestStage &) = delete;
    GuestStage &operator=(const GuestStage &) = delete;
};

struct RECT_ { LONG left, top, right, bottom; };
struct POINT_ { LONG x, y; };
struct SIZE_ { LONG cx, cy; };
struct XFORM_ { float eM11, eM12, eM21, eM22, eDx, eDy; };
struct LOGFONTW_ { LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight; BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet,
                   lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily; WCHAR lfFaceName[32]; };
struct LOGFONTA_ { LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight; BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet,
                   lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily; char lfFaceName[32]; };
struct TEXTMETRIC_ {   /* TEXTMETRICW */
    LONG tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth, tmWeight;
    LONG tmOverhang, tmDigitizedAspectX, tmDigitizedAspectY;
    WCHAR tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar;
    BYTE tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet;
};
static_assert(sizeof(TEXTMETRIC_) == 60 && offsetof(TEXTMETRIC_, tmCharSet) == 56, "TEXTMETRICW layout");
struct BIH { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG xppm, yppm; DWORD biClrUsed, biClrImportant; };
struct BITMAP_ { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; };
struct DIBSECTION_ { BITMAP_ dsBm; BIH dsBmih; DWORD dsBitfields[3]; HANDLE dshSection; DWORD dsOffset; };

struct Gdi {
    HDC (WINAPI *CreateCompatibleDC)(HDC);
    HANDLE (WINAPI *CreateDIBSection)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    HANDLE (WINAPI *SelectObject)(HDC, HANDLE);
    BOOL (WINAPI *DeleteDC)(HDC);
    BOOL (WINAPI *DeleteObject)(HANDLE);
    BOOL (WINAPI *BitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);
    int (WINAPI *GetClipBox)(HDC, RECT_ *);
    int (WINAPI *GetDeviceCaps)(HDC, int);
    HANDLE (WINAPI *CreateFontIndirectW)(const LOGFONTW_ *);
    DWORD (WINAPI *SetTextColor)(HDC, DWORD);
    int (WINAPI *SetBkMode)(HDC, int);
    int (WINAPI *DrawTextW)(HDC, const WCHAR *, int, RECT_ *, UINT);
    BOOL (WINAPI *GetTextExtentExPointW)(HDC, const WCHAR *, int, int, int *, int *, SIZE_ *);
    BOOL (WINAPI *GetTextMetricsW)(HDC, TEXTMETRIC_ *);
    int (WINAPI *GetTextFaceW)(HDC, int, WCHAR *);
    HANDLE (WINAPI *GetCurrentObject)(HDC, UINT);
    int (WINAPI *GetObjectW)(HANDLE, int, void *);
    BOOL (WINAPI *GdiFlush)(void);
    HDC (WINAPI *GetDC)(HWND);
    int (WINAPI *ReleaseDC)(HWND, HDC);
    BOOL (WINAPI *GetViewportOrgEx)(HDC, POINT_ *);
    BOOL (WINAPI *GetWindowOrgEx)(HDC, POINT_ *);
    BOOL (WINAPI *GetViewportExtEx)(HDC, SIZE_ *);
    BOOL (WINAPI *GetWindowExtEx)(HDC, SIZE_ *);
    BOOL (WINAPI *GetWorldTransform)(HDC, XFORM_ *);
    BOOL (WINAPI *LPtoDP)(HDC, POINT_ *, int);
    int (WINAPI *SaveDC)(HDC);
    BOOL (WINAPI *RestoreDC)(HDC, int);
    int (WINAPI *SetGraphicsMode)(HDC, int);
    int (WINAPI *SetMapMode)(HDC, int);
    BOOL (WINAPI *SetViewportOrgEx)(HDC, int, int, POINT_ *);
    BOOL (WINAPI *SetWindowOrgEx)(HDC, int, int, POINT_ *);
    BOOL (WINAPI *ModifyWorldTransform)(HDC, const XFORM_ *, DWORD);
    int (WINAPI *SelectClipRgn)(HDC, HANDLE);
    DWORD (WINAPI *GetObjectType)(HANDLE);
    BOOL (WINAPI *BeginPath)(HDC);
    BOOL (WINAPI *EndPath)(HDC);
    BOOL (WINAPI *FillPath)(HDC);
    BOOL (WINAPI *PolyPolygon)(HDC, const POINT_ *, const INT *, int);
    HANDLE (WINAPI *CreateSolidBrush)(DWORD);
    int (WINAPI *SetPolyFillMode)(HDC, int);
    DWORD (WINAPI *GetGlyphOutlineW)(HDC, UINT, UINT, void *, DWORD, void *, const void *);
};
Gdi G;
pthread_once_t gdi_once = PTHREAD_ONCE_INIT;
void init_gdi()
{
#define L(dll, n) G.n = (decltype(G.n))gp_api(dll, #n)
    L("gdi32", CreateCompatibleDC); L("gdi32", CreateDIBSection); L("gdi32", SelectObject); L("gdi32", DeleteDC);
    L("gdi32", DeleteObject); L("gdi32", BitBlt); L("gdi32", GetClipBox); L("gdi32", GetDeviceCaps);
    L("gdi32", CreateFontIndirectW); L("gdi32", SetTextColor); L("gdi32", SetBkMode); L("user32", DrawTextW);
    L("gdi32", GetTextExtentExPointW); L("gdi32", GetTextMetricsW); L("gdi32", GetTextFaceW); L("gdi32", GetCurrentObject); L("gdi32", GetObjectW);
    L("gdi32", GetGlyphOutlineW);
    L("gdi32", GdiFlush); L("user32", GetDC); L("user32", ReleaseDC);
    L("gdi32", GetViewportOrgEx); L("gdi32", GetWindowOrgEx); L("gdi32", GetViewportExtEx); L("gdi32", GetWindowExtEx);
    L("gdi32", GetWorldTransform); L("gdi32", LPtoDP); L("gdi32", SaveDC); L("gdi32", RestoreDC);
    L("gdi32", SetGraphicsMode); L("gdi32", SetMapMode); L("gdi32", SetViewportOrgEx); L("gdi32", SetWindowOrgEx);
    L("gdi32", ModifyWorldTransform); L("gdi32", SelectClipRgn);
    L("gdi32", GetObjectType); L("gdi32", BeginPath); L("gdi32", EndPath); L("gdi32", FillPath);
    L("gdi32", PolyPolygon); L("gdi32", CreateSolidBrush); L("gdi32", SetPolyFillMode);
#undef L
}
const Gdi &gdi()
{
    pthread_once(&gdi_once, init_gdi);
    return G;
}
const DWORD SRCCOPY = 0x00CC0020;

}

namespace gp {
__thread long lock_tag;   /* its address identifies the thread holding a GraphicsLock */
static UINT g_state_seq = 1;
UINT next_state_id() { return __atomic_fetch_add(&g_state_seq, 1u, __ATOMIC_RELAXED); }
/* world -> device */
GpMatrix device_matrix(const GpGraphics *g)
{
    GpMatrix page;
    REAL ps = g->st.page_unit == UnitDisplay ? 1.0f : g->st.page_scale;
    REAL ux = g->st.page_unit == UnitDisplay ? (g->printer ? g->dpix / 100.0f : 1.0f)
            : g->st.page_unit == UnitPixel ? 1.0f : unit_px(g->st.page_unit, g->dpix);
    REAL uy = g->st.page_unit == UnitDisplay ? (g->printer ? g->dpiy / 100.0f : 1.0f)
            : g->st.page_unit == UnitPixel ? 1.0f : unit_px(g->st.page_unit, g->dpiy);
    page.m[0] = ux * ps; page.m[3] = uy * ps;
    GpMatrix m = mul(is_identity(g->st.base) ? g->st.world : mul(g->st.world, g->st.base), page);
    return is_identity(g->dc_xform) ? m : mul(m, g->dc_xform);
}
bool antialias(const GpGraphics *g) { INT s = g->st.smoothing; return s == 2 || s >= 4; }
/* pixel centres at integer device coordinates unless PixelOffsetModeHalf / HighQuality (GDI+'s default) */
REAL centre_shift(const GpGraphics *g) { INT p = g->st.pixel_offset; return p == 2 || p == 4 ? 0 : 0.5f; }

/* ---------------------------------------------------------------- surfaces */
struct Surf {
    BYTE *p = nullptr; INT stride = 0, x0 = 0, y0 = 0, w = 0, h = 0; wic_buf tmp;
    HDC dib_dc = nullptr; HANDLE dib_old = nullptr;
    HANDLE cur_bm = nullptr;
    bool cur_bm_known = false;
    bool mono_ddb = false;
    bool direct_dib = false;
    ~Surf() {
        if (dib_dc) {
            const Gdi &f = gdi();
            f.SelectObject(dib_dc, dib_old);
            f.DeleteDC(dib_dc);
        }
    }
};

bool target_rect(GpGraphics *g, INT r[4])
{
    if (g->bmp) { r[0] = 0; r[1] = 0; r[2] = (INT)g->bmp->w; r[3] = (INT)g->bmp->h; }
    else if (g->hdc_clip_valid) {
        memcpy(r, g->hdc_clip, sizeof g->hdc_clip);
    } else {
        RECT_ rc;
        const Gdi &f = gdi();
        int t = f.GetClipBox(g->hdc, &rc);
        if (t == 1 /* NULLREGION */) return false;
        if (t > 1) {
            if (!is_identity(g->dc_xform) && f.LPtoDP) {
                POINT_ pts[2] = { { rc.left, rc.top }, { rc.right, rc.bottom } };
                f.LPtoDP(g->hdc, pts, 2);
                r[0] = std::min(pts[0].x, pts[1].x); r[1] = std::min(pts[0].y, pts[1].y);
                r[2] = std::max(pts[0].x, pts[1].x); r[3] = std::max(pts[0].y, pts[1].y);
            } else { r[0] = rc.left; r[1] = rc.top; r[2] = rc.right; r[3] = rc.bottom; }
        }
        else { r[0] = r[1] = RGN_INF_MIN; r[2] = r[3] = RGN_INF_MAX; }
    }
    return r[0] < r[2] && r[1] < r[3];
}
/* clips the device rect [x0,x1) x [y0,y1) to the target and the bounds of the Graphics clip; false: nothing visible.
 * cc (optional) gets the clip's bands for masking each row. */
bool clip_rect(GpGraphics *g, INT &x0, INT &y0, INT &x1, INT &y1, ClipCursor *cc)
{
    INT r[4];
    if (!target_rect(g, r)) return false;
    x0 = std::max(x0, r[0]); y0 = std::max(y0, r[1]); x1 = std::min(x1, r[2]); y1 = std::min(y1, r[3]);
    if (x0 >= x1 || y0 >= y1) return false;
    const Bands *cb = clip_bands(g, r);
    if (cb) {
        if (cb->empty()) return false;
        const INT *bb = g->clip_box;   /* cached with the bands */
        x0 = std::max(x0, bb[0]); x1 = std::min(x1, bb[2]); y0 = std::max(y0, bb[1]); y1 = std::min(y1, bb[3]);
    }
    if (cc) { cc->b = cb; cc->bi = 0; }
    return x0 < x1 && y0 < y1;
}
const wic_pf *pf_pbgra() { return wic_pf_find(GUID_WICPixelFormat32bppPBGRA); }

GpStatus surf_begin(GpGraphics *g, INT x0, INT y0, INT x1, INT y1, Surf &s, bool overwrite = false)
{
    s.x0 = x0; s.y0 = y0; s.w = x1 - x0; s.h = y1 - y0;
    s.cur_bm = nullptr; s.cur_bm_known = false; s.mono_ddb = false; s.direct_dib = false;
    if (g->bmp) {
        GpBitmap *b = g->bmp;
        if (b->locked) return WrongState;
        if (b->fmt == PF_32bppPARGB) { s.p = b->bits + (intptr_t)y0 * b->stride + (size_t)x0 * 4; s.stride = b->stride; return Ok; }
        size_t n;   /* a wide 1 bpp bitmap's 32 bpp band: an INT stride, and malloc (no std::terminate) */
        if (s.w > 0x1fffffff || !wic_alloc_size((UINT)s.w, (UINT)s.h, 4, &n) || !s.tmp.alloc(n)) return OutOfMemory;
        s.stride = s.w * 4;
        s.p = s.tmp.p;
        if (overwrite) return Ok;
        return gp_bitmap_read(b, GpRect{ x0, y0, s.w, s.h }, pf_pbgra(), s.p, s.stride);
    }
    const Gdi &f = gdi();
    /* Live query under one GDI shared-lock: gets cur_bm, mono_ddb, and live 32bpp DIB backing with zero handle-reuse risk. */
    uint8_t *dtop = nullptr;
    int dpitch = 0, dw = 0, dh = 0;
    HANDLE cur_bm = nullptr;
    bool mono_ddb = false;
    bool is_dib32 = tt_gdi_dc_dib32_info(g->hdc, &cur_bm, &mono_ddb, &dtop, &dpitch, &dw, &dh);
    if (is_dib32 && cur_bm == g->hdc_dib && g->hdc_clip_valid &&
        x0 >= 0 && y0 >= 0 && x1 <= dw && y1 <= dh) {
        s.p = dtop + (intptr_t)y0 * dpitch + (size_t)x0 * 4;
        s.stride = dpitch;
        s.direct_dib = true;
        return Ok;
    }
    if (!cur_bm && f.GetCurrentObject) cur_bm = f.GetCurrentObject(g->hdc, 7 /* OBJ_BITMAP */);
    s.cur_bm = cur_bm;
    s.cur_bm_known = (cur_bm != nullptr || f.GetCurrentObject != nullptr);
    s.mono_ddb = mono_ddb;
    if (!g->memdc || s.w > g->dibw || s.h > g->dibh) {
        INT w = std::max(s.w, g->dibw), h = std::max(s.h, g->dibh);
        BIH bi = { sizeof bi, w, -h, 1, 32, 0, 0, 0, 0, 0, 0 };
        void *bits = nullptr;
        HANDLE dib = f.CreateDIBSection(nullptr, &bi, 0, &bits, nullptr, 0);
        if (!dib || !bits) { if (dib) f.DeleteObject(dib); return OutOfMemory; }
        if (!g->memdc) g->memdc = f.CreateCompatibleDC(nullptr);
        if (!g->memdc) { f.DeleteObject(dib); return OutOfMemory; }
        HANDLE old = f.SelectObject(g->memdc, dib);
        if (g->dib) f.DeleteObject(g->dib); else g->olddib = old;
        g->dib = dib; g->dibbits = (BYTE *)bits; g->dibw = w; g->dibh = h;
    }
    /* If the DIB section selected at GdipCreateFromHDC was later deselected, blit against it directly
     * and keep the scratch DC on Surf until surf_end instead of creating/destroying a second DC. */
    HDC src_dc = g->hdc;
    if (g->hdc_dib && s.cur_bm_known && cur_bm != g->hdc_dib) {
        DIBSECTION_ ds = {};
        if (f.GetObjectW(g->hdc_dib, sizeof ds, &ds) == (int)sizeof ds && ds.dsBm.bmBits) {
            HDC tdc = f.CreateCompatibleDC(nullptr);
            if (tdc) {
                HANDLE told = f.SelectObject(tdc, g->hdc_dib);
                if (told) { s.dib_dc = tdc; s.dib_old = told; src_dc = tdc; }
                else f.DeleteDC(tdc);
            }
        }
    }
    if (!overwrite) {
        bool has_xf = src_dc == g->hdc && !is_identity(g->dc_xform);
        int saved = has_xf && f.SaveDC ? f.SaveDC(g->hdc) : 0;
        if (saved) {
            if (f.ModifyWorldTransform) f.ModifyWorldTransform(g->hdc, nullptr, 1 /* MWT_IDENTITY */);
            if (f.SetGraphicsMode) f.SetGraphicsMode(g->hdc, 1 /* GM_COMPATIBLE */);
            if (f.SetMapMode) f.SetMapMode(g->hdc, 1 /* MM_TEXT */);
            if (f.SetViewportOrgEx) f.SetViewportOrgEx(g->hdc, 0, 0, nullptr);
            if (f.SetWindowOrgEx) f.SetWindowOrgEx(g->hdc, 0, 0, nullptr);
        }
        f.BitBlt(g->memdc, 0, 0, s.w, s.h, src_dc, x0, y0, SRCCOPY);
        if (saved && f.RestoreDC) f.RestoreDC(g->hdc, saved);
    }
    s.p = g->dibbits; s.stride = g->dibw * 4;
    /* Preserve destination alpha: 32 bpp DIBs carry premultiplied ARGB (e.g. transparent layered windows via
     * UpdateLayeredWindow with AC_SRC_ALPHA); blend() computes RGB independent of dst alpha, and non-32 bpp DCs
     * drop the alpha byte on write-back. */
    return Ok;
}
GpStatus surf_end(GpGraphics *g, Surf &s)
{
    if (s.direct_dib) return Ok;
    if (g->bmp) {
        if (g->bmp->fmt != PF_32bppPARGB) return gp_bitmap_write(g->bmp, GpRect{ s.x0, s.y0, s.w, s.h }, pf_pbgra(), s.p, s.stride);
        g->bmp->dirty();
        return Ok;
    }
    const Gdi &f = gdi();
    HDC dst_dc = s.dib_dc ? s.dib_dc : g->hdc;
    HDC tmp_dc = nullptr;
    HANDLE tmp_old = nullptr;
    HANDLE cur_bm = s.cur_bm_known ? s.cur_bm : (f.GetCurrentObject ? f.GetCurrentObject(g->hdc, 7 /* OBJ_BITMAP */) : nullptr);
    if (!s.dib_dc) {
        if (g->hdc_dib && cur_bm != g->hdc_dib) {
            DIBSECTION_ ds = {};
            if (f.GetObjectW(g->hdc_dib, sizeof ds, &ds) == (int)sizeof ds && ds.dsBm.bmBits) {
                tmp_dc = f.CreateCompatibleDC(nullptr);
                if (tmp_dc) {
                    tmp_old = f.SelectObject(tmp_dc, g->hdc_dib);
                    if (tmp_old) dst_dc = tmp_dc;
                    else { f.DeleteDC(tmp_dc); tmp_dc = nullptr; }
                }
            }
        }
    }
    /* A 1 bpp monochrome DDB matches against memdc's 0x00ffffff bk_color (alpha 0); clear alpha and threshold */
    if (dst_dc == g->hdc && s.mono_ddb) {
        for (INT y = 0; y < s.h; y++) {
            uint32_t *row = (uint32_t *)(s.p + (intptr_t)y * s.stride);
            for (INT x = 0; x < s.w; x++) {
                uint32_t p = row[x];
                UINT lum = (((p >> 16) & 0xff) * 77 + ((p >> 8) & 0xff) * 150 + (p & 0xff) * 29) >> 8;
                row[x] = lum >= 128 ? 0x00ffffffu : 0u;
            }
        }
    }
    bool has_xf = dst_dc == g->hdc && !is_identity(g->dc_xform);
    bool bypass_clip = dst_dc == g->hdc && g->hdc_clip_valid;
    int saved = (has_xf || bypass_clip) && f.SaveDC ? f.SaveDC(g->hdc) : 0;
    if (saved) {
        if (bypass_clip && f.SelectClipRgn) f.SelectClipRgn(g->hdc, nullptr);
        if (has_xf) {
            if (f.ModifyWorldTransform) f.ModifyWorldTransform(g->hdc, nullptr, 1 /* MWT_IDENTITY */);
            if (f.SetGraphicsMode) f.SetGraphicsMode(g->hdc, 1 /* GM_COMPATIBLE */);
            if (f.SetMapMode) f.SetMapMode(g->hdc, 1 /* MM_TEXT */);
            if (f.SetViewportOrgEx) f.SetViewportOrgEx(g->hdc, 0, 0, nullptr);
            if (f.SetWindowOrgEx) f.SetWindowOrgEx(g->hdc, 0, 0, nullptr);
        }
    }
    f.BitBlt(dst_dc, s.x0, s.y0, s.w, s.h, g->memdc, 0, 0, SRCCOPY);
    if (saved && f.RestoreDC) f.RestoreDC(g->hdc, saved);
    if (tmp_dc) { f.SelectObject(tmp_dc, tmp_old); f.DeleteDC(tmp_dc); }
    if (s.dib_dc) { f.SelectObject(s.dib_dc, s.dib_old); f.DeleteDC(s.dib_dc); s.dib_dc = nullptr; s.dib_old = nullptr; }
    return Ok;
}

/* ---------------------------------------------------------------- paint sources */
inline uint32_t premul(ARGB c)
{
    uint32_t a = c >> 24;
    auto m = [a](uint32_t v) { return (v * a + 127) / 255; };
    return a << 24 | m((c >> 16) & 0xff) << 16 | m((c >> 8) & 0xff) << 8 | m(c & 0xff);
}
inline void blend(BYTE *d, uint32_t s, UINT cov /* 0..256 */, bool copy)
{
    UINT sb = s & 0xff, sg = (s >> 8) & 0xff, sr = (s >> 16) & 0xff, sa = s >> 24;
    if (cov < 256) { sb = (sb * cov + 128) >> 8; sg = (sg * cov + 128) >> 8; sr = (sr * cov + 128) >> 8; sa = (sa * cov + 128) >> 8; }
    if (copy) {
        /* SourceCopy: the coverage interpolates between the destination and the source */
        UINT k = 256 - cov;
        d[0] = (BYTE)(sb + (d[0] * k >> 8)); d[1] = (BYTE)(sg + (d[1] * k >> 8)); d[2] = (BYTE)(sr + (d[2] * k >> 8)); d[3] = (BYTE)(sa + (d[3] * k >> 8));
        return;
    }
    if (sa == 255) { d[0] = (BYTE)sb; d[1] = (BYTE)sg; d[2] = (BYTE)sr; d[3] = 255; return; }
    UINT ia = 255 - sa;
    d[0] = (BYTE)(sb + (d[0] * ia + 127) / 255); d[1] = (BYTE)(sg + (d[1] * ia + 127) / 255);
    d[2] = (BYTE)(sr + (d[2] * ia + 127) / 255); d[3] = (BYTE)(sa + (d[3] * ia + 127) / 255);
}

/* the blend factor of a gradient at position t (0..1): piecewise linear through the Blend points */
REAL gp_blend_factor(const GpBrush *b, REAL t)
{
    const std::vector<REAL> &p = b->blend_p, &f = b->blend_f;
    if (p.size() < 2) return t;
    if (t <= p[0]) return f[0];
    for (size_t i = 1; i < p.size(); i++)
        if (t <= p[i]) return p[i] > p[i - 1] ? f[i - 1] + (f[i] - f[i - 1]) * (t - p[i - 1]) / (p[i] - p[i - 1]) : f[i];
    return f.back();
}
inline int clamp_f2i(REAL v, int lo, int hi)
{
    return !(v > (REAL)lo) ? lo : v >= (REAL)hi ? hi : (int)v;
}
/* 1025 premultiplied colours of a gradient from a (t = 0) to e (t = 1): Blend, InterpolationColors, gamma.
 * Cached by exact brush gradient parameters (coherent across any brush mutation) + static sRGB->linear LUT. */
static float g_srgb_lin[256];
static pthread_once_t g_srgb_lin_once = PTHREAD_ONCE_INIT;
static void init_srgb_lin() { for (UINT v = 0; v < 256; v++) g_srgb_lin[v] = powf(v / 255.f, 2.2f); }
struct GradLutSlot {
    bool valid = false;
    uint64_t hash = 0;
    ARGB a = 0, e = 0;
    bool gamma = false;
    std::vector<REAL> blend_p, blend_f, preset_p;
    std::vector<ARGB> preset_c;
    std::shared_ptr<uint32_t[]> lut;
};
static pthread_mutex_t g_grad_lut_mu = PTHREAD_MUTEX_INITIALIZER;
static GradLutSlot g_grad_lut_cache[32];
static uint64_t grad_lut_hash(const GpBrush *b, ARGB a, ARGB e)
{
    auto mix_bytes = [](uint64_t h, const void *p, size_t n) {
        const uint8_t *q = (const uint8_t *)p;
        for (size_t i = 0; i < n; i++) { h ^= q[i]; h *= 1099511628211ull; }
        return h;
    };
    uint64_t h = 14695981039346656037ull;
    h = mix_bytes(h, &a, sizeof a);
    h = mix_bytes(h, &e, sizeof e);
    uint8_t gm = b->gamma ? 1 : 0;
    h = mix_bytes(h, &gm, 1);
    size_t sz[4] = { b->blend_p.size(), b->blend_f.size(), b->preset_p.size(), b->preset_c.size() };
    h = mix_bytes(h, sz, sizeof sz);
    if (!b->blend_p.empty()) h = mix_bytes(h, b->blend_p.data(), b->blend_p.size() * sizeof(REAL));
    if (!b->blend_f.empty()) h = mix_bytes(h, b->blend_f.data(), b->blend_f.size() * sizeof(REAL));
    if (!b->preset_p.empty()) h = mix_bytes(h, b->preset_p.data(), b->preset_p.size() * sizeof(REAL));
    if (!b->preset_c.empty()) h = mix_bytes(h, b->preset_c.data(), b->preset_c.size() * sizeof(ARGB));
    return h;
}
template <class T>
static bool vec_bit_eq(const std::vector<T> &x, const std::vector<T> &y)
{
    return x.size() == y.size() && (x.empty() || memcmp(x.data(), y.data(), x.size() * sizeof(T)) == 0);
}
std::shared_ptr<uint32_t[]> gp_gradient_lut(const GpBrush *b, ARGB a, ARGB e)
{
    uint64_t h = grad_lut_hash(b, a, e);
    size_t idx = (size_t)(h & 31u);
    {
        tt::ScopedLock lk(g_grad_lut_mu);
        const GradLutSlot &s = g_grad_lut_cache[idx];
        if (s.valid && s.hash == h && s.a == a && s.e == e && s.gamma == b->gamma &&
            vec_bit_eq(s.blend_p, b->blend_p) && vec_bit_eq(s.blend_f, b->blend_f) &&
            vec_bit_eq(s.preset_p, b->preset_p) && vec_bit_eq(s.preset_c, b->preset_c))
            return s.lut;
    }
    auto lut = tt::try_make_shared<uint32_t[]>(1025);
    if (!lut) return nullptr;
    if (b->gamma) pthread_once(&g_srgb_lin_once, init_srgb_lin);
    auto mix = [&](ARGB p, ARGB q, REAL k) {
        ARGB r = 0;
        for (int sh = 0; sh < 32; sh += 8) {
            UINT u = (p >> sh) & 0xff, v = (q >> sh) & 0xff;
            REAL c = sh < 24 && b->gamma
                ? powf(g_srgb_lin[u] + (g_srgb_lin[v] - g_srgb_lin[u]) * k, 1 / 2.2f) * 255
                : u + ((REAL)v - u) * k;
            r |= (ARGB)clamp_f2i(c + 0.5f, 0, 255) << sh;
        }
        return r;
    };
    for (int i = 0; i <= 1024; i++) {
        REAL t = i / 1024.f;
        ARGB c;
        if (!b->preset_c.empty()) {
            const std::vector<REAL> &p = b->preset_p;
            const std::vector<ARGB> &pc = b->preset_c;
            size_t j = 1;
            while (j < p.size() - 1 && t > p[j]) j++;
            REAL span = p[j] - p[j - 1];
            c = t <= p[0] ? pc[0] : t >= p.back() ? pc.back() : mix(pc[j - 1], pc[j], span > 0 ? (t - p[j - 1]) / span : 1);
        } else {
            REAL bf = gp_blend_factor(b, t);
            bf = !(bf > 0.f) ? 0.f : bf >= 1.f ? 1.f : bf;
            c = mix(a, e, bf);
        }
        lut[i] = premul(c);
    }
    std::vector<REAL> bp, bf, pp;
    std::vector<ARGB> pc;
    bool copy_ok = tt::try_vec_grow(bp, b->blend_p.size()) && tt::try_vec_grow(bf, b->blend_f.size()) &&
                   tt::try_vec_grow(pp, b->preset_p.size()) && tt::try_vec_grow(pc, b->preset_c.size());
    if (copy_ok) {
        bp.assign(b->blend_p.begin(), b->blend_p.end());
        bf.assign(b->blend_f.begin(), b->blend_f.end());
        pp.assign(b->preset_p.begin(), b->preset_p.end());
        pc.assign(b->preset_c.begin(), b->preset_c.end());
        std::shared_ptr<uint32_t[]> old_lut;
        {
            tt::ScopedLock lk(g_grad_lut_mu);
            GradLutSlot &s = g_grad_lut_cache[idx];
            s.valid = true; s.hash = h; s.a = a; s.e = e; s.gamma = b->gamma;
            s.blend_p.swap(bp); s.blend_f.swap(bf); s.preset_p.swap(pp); s.preset_c.swap(pc);
            old_lut = std::move(s.lut);
            s.lut = lut;
        }
    }
    return lut;
}
/* the 8x8 pattern of a hatch style, rows top to bottom, bit 7 the left pixel: Windows' bitmaps (as recorded from its
 * output; Wine's HatchBrushes table holds the same rows, bottom to top) */
void hatch_rows(INT style, BYTE rows[8])
{
    static const BYTE pat[53][8] = {
        { 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },   /* 0 Horizontal */
        { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80 },   /* 1 Vertical */
        { 0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01 },   /* 2 ForwardDiagonal */
        { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80 },   /* 3 BackwardDiagonal */
        { 0xFF, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80 },   /* 4 Cross */
        { 0x81, 0x42, 0x24, 0x18, 0x18, 0x24, 0x42, 0x81 },   /* 5 DiagonalCross */
        { 0x80, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00 },   /* 6 05Percent */
        { 0x80, 0x00, 0x08, 0x00, 0x80, 0x00, 0x08, 0x00 },   /* 7 10Percent */
        { 0x88, 0x00, 0x22, 0x00, 0x88, 0x00, 0x22, 0x00 },   /* 8 20Percent */
        { 0x88, 0x22, 0x88, 0x22, 0x88, 0x22, 0x88, 0x22 },   /* 9 25Percent */
        { 0xAA, 0x44, 0xAA, 0x11, 0xAA, 0x44, 0xAA, 0x11 },   /* 10 30Percent */
        { 0xAA, 0x55, 0xAA, 0x51, 0xAA, 0x55, 0xAA, 0x15 },   /* 11 40Percent */
        { 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55 },   /* 12 50Percent */
        { 0xEE, 0x55, 0xBB, 0x55, 0xEE, 0x55, 0xBB, 0x55 },   /* 13 60Percent */
        { 0x77, 0xDD, 0x77, 0xDD, 0x77, 0xDD, 0x77, 0xDD },   /* 14 70Percent */
        { 0x77, 0xFF, 0xDD, 0xFF, 0x77, 0xFF, 0xDD, 0xFF },   /* 15 75Percent */
        { 0xEF, 0xFF, 0xFE, 0xFF, 0xEF, 0xFF, 0xFE, 0xFF },   /* 16 80Percent */
        { 0xFF, 0xFF, 0xFF, 0xF7, 0xFF, 0xFF, 0xFF, 0x7F },   /* 17 90Percent */
        { 0x88, 0x44, 0x22, 0x11, 0x88, 0x44, 0x22, 0x11 },   /* 18 LightDownwardDiagonal */
        { 0x11, 0x22, 0x44, 0x88, 0x11, 0x22, 0x44, 0x88 },   /* 19 LightUpwardDiagonal */
        { 0xCC, 0x66, 0x33, 0x99, 0xCC, 0x66, 0x33, 0x99 },   /* 20 DarkDownwardDiagonal */
        { 0x33, 0x66, 0xCC, 0x99, 0x33, 0x66, 0xCC, 0x99 },   /* 21 DarkUpwardDiagonal */
        { 0xC1, 0xE0, 0x70, 0x38, 0x1C, 0x0E, 0x07, 0x83 },   /* 22 WideDownwardDiagonal */
        { 0x83, 0x07, 0x0E, 0x1C, 0x38, 0x70, 0xE0, 0xC1 },   /* 23 WideUpwardDiagonal */
        { 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88 },   /* 24 LightVertical */
        { 0xFF, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00 },   /* 25 LightHorizontal */
        { 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55 },   /* 26 NarrowVertical */
        { 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00 },   /* 27 NarrowHorizontal */
        { 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC },   /* 28 DarkVertical */
        { 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00 },   /* 29 DarkHorizontal */
        { 0x00, 0x00, 0x88, 0x44, 0x22, 0x11, 0x00, 0x00 },   /* 30 DashedDownwardDiagonal */
        { 0x00, 0x00, 0x11, 0x22, 0x44, 0x88, 0x00, 0x00 },   /* 31 DashedUpwardDiagonal */
        { 0xF0, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x00 },   /* 32 DashedHorizontal */
        { 0x80, 0x80, 0x80, 0x80, 0x08, 0x08, 0x08, 0x08 },   /* 33 DashedVertical */
        { 0x80, 0x08, 0x40, 0x02, 0x10, 0x01, 0x20, 0x04 },   /* 34 SmallConfetti */
        { 0xB1, 0x30, 0x03, 0x1B, 0xD8, 0xC0, 0x0C, 0x8D },   /* 35 LargeConfetti */
        { 0x81, 0x42, 0x24, 0x18, 0x81, 0x42, 0x24, 0x18 },   /* 36 ZigZag */
        { 0x00, 0x18, 0x25, 0xC0, 0x00, 0x18, 0x25, 0xC0 },   /* 37 Wave */
        { 0x01, 0x02, 0x04, 0x08, 0x18, 0x24, 0x42, 0x81 },   /* 38 DiagonalBrick */
        { 0xFF, 0x80, 0x80, 0x80, 0xFF, 0x08, 0x08, 0x08 },   /* 39 HorizontalBrick */
        { 0x88, 0x54, 0x22, 0x45, 0x88, 0x14, 0x22, 0x51 },   /* 40 Weave */
        { 0xAA, 0x55, 0xAA, 0x55, 0xF0, 0xF0, 0xF0, 0xF0 },   /* 41 Plaid */
        { 0x00, 0x10, 0x08, 0x10, 0x00, 0x80, 0x01, 0x80 },   /* 42 Divot */
        { 0xAA, 0x00, 0x80, 0x00, 0x80, 0x00, 0x80, 0x00 },   /* 43 DottedGrid */
        { 0x80, 0x00, 0x22, 0x00, 0x08, 0x00, 0x22, 0x00 },   /* 44 DottedDiamond */
        { 0x03, 0x84, 0x48, 0x30, 0x0C, 0x02, 0x01, 0x01 },   /* 45 Shingle */
        { 0xFF, 0x66, 0xFF, 0x99, 0xFF, 0x66, 0xFF, 0x99 },   /* 46 Trellis */
        { 0x77, 0x89, 0x8F, 0x8F, 0x77, 0x98, 0xF8, 0xF8 },   /* 47 Sphere */
        { 0xFF, 0x88, 0x88, 0x88, 0xFF, 0x88, 0x88, 0x88 },   /* 48 SmallGrid */
        { 0x99, 0x66, 0x66, 0x99, 0x99, 0x66, 0x66, 0x99 },   /* 49 SmallCheckerBoard */
        { 0xF0, 0xF0, 0xF0, 0xF0, 0x0F, 0x0F, 0x0F, 0x0F },   /* 50 LargeCheckerBoard */
        { 0x82, 0x44, 0x28, 0x10, 0x28, 0x44, 0x82, 0x01 },   /* 51 OutlinedDiamond */
        { 0x10, 0x38, 0x7C, 0xFE, 0x7C, 0x38, 0x10, 0x00 },   /* 52 SolidDiamond */
    };
    memcpy(rows, pat[style >= 0 && style < 53 ? style : 0], 8);
}

/* what a brush paints at device pixels, premultiplied. span() is the fast form: textures step their coordinates along
 * the row instead of transforming every pixel, and a pure translation (the tiled background case) copies texel runs. */
struct Paint {
    const GpBrush *b;
    uint32_t solid;
    /* gradient: t = (x * gx + y * gy + g0) in device pixel centres; lut: the premultiplied colours of t in [0, 1] */
    REAL gx = 0, gy = 0, g0 = 0, gsh = 0.0f;
    uint32_t c1 = 0, c2 = 0;
    std::shared_ptr<uint32_t[]> lut;
    /* path gradient: device -> brush space, the boundary, its vertex colours */
    const std::vector<GpPointF> *pg = nullptr;
    std::vector<ARGB> pgc;
    mutable size_t pg_hit = 0;
    /* hatch: the pattern from the rendering origin */
    BYTE rows[8] = {};
    const uint16_t *hatch2 = nullptr;
    uint32_t hc[4] = {};
    INT ox = 0, oy = 0;
    /* texture: device -> texture space, the premultiplied texels */
    GpMatrix inv;
    GpPxSnap tex_snap;
    const BYTE *tex = nullptr;
    INT tstride = 0, tw = 0, th = 0;
    bool clamp = false, flipx = false, flipy = false, bilinear = false;
    bool shift = false;      /* inv is a translation by whole texels: the integer path */
    int64_t du = 0, dv = 0;  /* that translation (texel = device pixel + d) */
    Paint(const GpBrush *br, const GpMatrix &dm, INT origin_x = 0, INT origin_y = 0, INT interp = 5 /* NearestNeighbor */, REAL grad_shift = 0.0f)
        : b(br), solid(premul(br->color)), gsh(grad_shift)
    {
        if (b->type == BrushTypeHatchFill) {
            static const uint16_t kHatchFwd[8]  = { 0x4006, 0x0019, 0x0064, 0x0190, 0x0640, 0x1900, 0x6400, 0x9001 };
            static const uint16_t kHatchBwd[8]  = { 0x9001, 0x6400, 0x1900, 0x0640, 0x0190, 0x0064, 0x0019, 0x4006 };
            static const uint16_t kHatchDiag[8] = { 0x9006, 0x6419, 0x1964, 0x0690, 0x0690, 0x1964, 0x6419, 0x9006 };
            ox = origin_x; oy = origin_y;
            c1 = premul(b->color); c2 = premul(b->color2);
            if (b->hatch == 2 || b->hatch == 3 || b->hatch == 5) {
                hatch2 = b->hatch == 2 ? kHatchFwd : b->hatch == 3 ? kHatchBwd : kHatchDiag;
                static const UINT wts[4] = { 0, 64, 234, 255 };
                for (int k = 0; k < 4; k++) {
                    UINT w = wts[k];
                    auto blend = [&](int sh) {
                        return ((((b->color2 >> sh) & 0xffu) * (255u - w) + ((b->color >> sh) & 0xffu) * w + 127u) / 255u) << sh;
                    };
                    hc[k] = premul(blend(0) | blend(8) | blend(16) | blend(24));
                }
            } else {
                hatch_rows(b->hatch, rows);
            }
            return;
        }
        if (b->type == BrushTypeTextureFill) {
            if (b->tex && invert(mul(b->tex_m, dm), inv)) {
                tex_snap = b->tex->source_pbgra();   /* NULL (out of memory): transparent */
                tex = tex_snap.p; tstride = tex_snap.stride;
                tw = (INT)tex_snap.w; th = (INT)tex_snap.h;
                clamp = b->wrap == WrapModeClamp;
                flipx = b->wrap == WrapModeTileFlipX || b->wrap == WrapModeTileFlipXY;
                flipy = b->wrap == WrapModeTileFlipY || b->wrap == WrapModeTileFlipXY;
                /* the Graphics' interpolation mode samples the texture (Windows); nearest only when asked for */
                bilinear = interp != 5 /* NearestNeighbor */ && interp != -1 /* Invalid */;
                const REAL *m = inv.m;
                if (m[0] == 1 && m[1] == 0 && m[2] == 0 && m[3] == 1 && fabsf(m[4]) < 1e9f && fabsf(m[5]) < 1e9f) {
                    /* the pixel centre x + 0.5 lands on texel floor(x + 0.5 + m4) = x + floor(0.5 + m4); bilinear
                     * sampling there equals nearest when the offset is whole */
                    bool whole = m[4] == floorf(m[4]) && m[5] == floorf(m[5]);
                    if (!bilinear || whole) { shift = true; du = (int64_t)floor(0.5 + m[4]); dv = (int64_t)floor(0.5 + m[5]); }
                }
            }
            return;
        }
        if (b->type == BrushTypePathGradient) {
            if (!b->pg_poly || b->pg_poly->size() < 2 || !invert(mul(b->xform, dm), inv)) return;
            pg = b->pg_poly.get();
            pgc.resize(pg->size());
            for (size_t i = 0; i < pg->size(); i++) pgc[i] = b->surround[std::min(i, b->surround.size() - 1)];
            lut = gp_gradient_lut(b, b->surround.empty() ? 0 : b->surround[0], b->color);
            return;
        }
        if (b->type != BrushTypeLinearGradient) return;
        GpMatrix m;
        if (b->rect.Width != 0 && invert(mul(b->xform, dm), m)) {
            gx = m.m[0] / b->rect.Width; gy = m.m[2] / b->rect.Width; g0 = (m.m[4] - b->rect.X) / b->rect.Width;
        }
        c1 = b->color; c2 = b->color2;
        lut = gp_gradient_lut(b, c1, c2);
    }
    /* the path gradient at a device pixel centre: 0 (transparent) outside the boundary */
    uint32_t path_at(double px, double py) const
    {
        double x = px * inv.m[0] + py * inv.m[2] + inv.m[4], y = px * inv.m[1] + py * inv.m[3] + inv.m[5];
        const GpRectF &r = b->rect;
        if (b->wrap != WrapModeClamp && r.Width > 0 && r.Height > 0) {
            /* tiles of the boundary's bounds, mirrored per the wrap mode */
            double fx = (x - r.X) / r.Width, fy = (y - r.Y) / r.Height;
            if (!(fabs(fx) < 1e9 && fabs(fy) < 1e9)) return 0;
            double tx = floor(fx), ty = floor(fy), ux = fx - tx, uy = fy - ty;
            if ((b->wrap == WrapModeTileFlipX || b->wrap == WrapModeTileFlipXY) && ((int64_t)tx & 1)) ux = 1 - ux;
            if ((b->wrap == WrapModeTileFlipY || b->wrap == WrapModeTileFlipXY) && ((int64_t)ty & 1)) uy = 1 - uy;
            x = r.X + ux * r.Width; y = r.Y + uy * r.Height;
        }
        double cx = b->center.X, cy = b->center.Y, dx = x - cx, dy = y - cy;
        size_t n = pg->size();
        for (size_t k = 0; k < n; k++) {
            size_t e = (pg_hit + k) % n, f = (e + 1) % n;
            double ax = (*pg)[e].X - cx, ay = (*pg)[e].Y - cy, bx = (*pg)[f].X - cx, by = (*pg)[f].Y - cy;
            double det = ax * by - ay * bx;
            if (det == 0) continue;
            /* d = s * (u * a + (1 - u) * ... ): barycentric weights of the centre triangle */
            double wa = (dx * by - dy * bx) / det, wb = (ax * dy - ay * dx) / det;
            if (wa < -1e-9 || wb < -1e-9) continue;
            pg_hit = e;
            double s = wa + wb;   /* 0 at the centre, 1 on the boundary */
            if (s > 1 + 1e-6) return 0;
            double u = s > 0 ? wb / s : 0;
            /* the focus scales: the centre colour fills the boundary scaled by them about the centre */
            if (b->focus_x > 0 || b->focus_y > 0) {
                double bdx = ax + (bx - ax) * u, bdy = ay + (by - ay) * u, l = sqrt(bdx * bdx + bdy * bdy);
                double fr = l > 0 ? sqrt(bdx * b->focus_x * bdx * b->focus_x + bdy * b->focus_y * bdy * b->focus_y) / l : 0;
                s = fr >= 1 ? (s >= 1 ? 1 : 0) : s <= fr ? 0 : (s - fr) / (1 - fr);
            }
            double pos = 1 - std::min(s, 1.0);   /* blend position: 0 on the boundary, 1 at the centre */
            UINT k10 = (UINT)(pos * 1024 + 0.5);
            if (!b->preset_c.empty()) return lut ? lut[k10 > 1024 ? 1024 : k10] : 0;
            /* the boundary colour between the two vertices, then towards the centre by the blend factor */
            ARGB ca = pgc[e], cb = pgc[f];
            UINT ku = (UINT)(u * 256 + 0.5);
            auto mix = [](ARGB p, ARGB q, UINT k, int sh) { return ((((p >> sh) & 0xff) * (256 - k) + ((q >> sh) & 0xff) * k) >> 8) << sh; };
            ARGB edge = mix(ca, cb, ku, 0) | mix(ca, cb, ku, 8) | mix(ca, cb, ku, 16) | mix(ca, cb, ku, 24);
            UINT kf = (UINT)(gp_blend_factor(b, (REAL)pos) * 256 + 0.5f);
            if (kf > 256) kf = 256;
            return premul(mix(edge, b->color, kf, 0) | mix(edge, b->color, kf, 8) | mix(edge, b->color, kf, 16) | mix(edge, b->color, kf, 24));
        }
        return 0;
    }
    /* the texel index of texel coordinate i in a texture n wide: tiled, every other tile mirrored when flip; -1: outside (clamp) */
    static INT wrap_i(int64_t i, INT n, bool clamp, bool flip)
    {
        if (clamp) return i >= 0 && i < n ? (INT)i : -1;
        int64_t q = i % n;
        if (q < 0) q += n;
        if (flip && (((i - q) / n) & 1)) q = n - 1 - q;
        return (INT)q;
    }
    /* the same for a real coordinate, floored */
    static INT wrap_coord(double v, INT n, bool clamp, bool flip)
    {
        if (!(v >= -1e15 && v <= 1e15)) return -1;   /* NaN, or so far out that tiles stop being exact */
        return wrap_i((int64_t)floor(v), n, clamp, flip);
    }
    uint32_t texel(INT u, INT v) const
    {
        if (u < 0 || v < 0) return 0;
        uint32_t c;
        memcpy(&c, tex + (ptrdiff_t)v * tstride + (size_t)u * 4, 4);
        return c;
    }
    /* the texture at texture-space point (u, v) (a device pixel centre mapped through inv) */
    uint32_t sample(double u, double v) const
    {
        if (!bilinear) return texel(wrap_coord(u, tw, clamp, flipx), wrap_coord(v, th, clamp, flipy));
        if (!(u >= -1e15 && u <= 1e15 && v >= -1e15 && v <= 1e15)) return 0;
        double fu = floor(u), fv = floor(v);
        int64_t iu = (int64_t)fu, iv = (int64_t)fv;
        UINT wx = (UINT)((u - fu) * 256 + 0.5), wy = (UINT)((v - fv) * 256 + 0.5);
        INT u0 = wrap_i(iu, tw, clamp, flipx), u1 = wrap_i(iu + 1, tw, clamp, flipx);
        INT v0 = wrap_i(iv, th, clamp, flipy), v1 = wrap_i(iv + 1, th, clamp, flipy);
        uint32_t a = texel(u0, v0), c = texel(u1, v0), d = texel(u0, v1), e = texel(u1, v1);
        uint32_t r = 0;
        for (int sh = 0; sh < 32; sh += 8) {
            UINT top = ((a >> sh) & 0xff) * (256 - wx) + ((c >> sh) & 0xff) * wx;
            UINT bot = ((d >> sh) & 0xff) * (256 - wx) + ((e >> sh) & 0xff) * wx;
            r |= ((top * (256 - wy) + bot * wy + 32768) >> 16) << sh;
        }
        return r;
    }
    uint32_t at(INT x, INT y) const
    {
        uint32_t c;
        span(x, x + 1, y, &c);
        return c;
    }
    /* the pixels [x0, x1) of row y into out */
    void span(INT x0, INT x1, INT y, uint32_t *out) const
    {
        INT n = x1 - x0;
        if (n <= 0) return;
        switch (b->type) {
        case BrushTypeLinearGradient: break;
        case BrushTypePathGradient:
            if (!pg) { memset(out, 0, (size_t)n * 4); return; }
            for (INT i = 0; i < n; i++) out[i] = path_at(x0 + i + 0.5, y + 0.5);
            return;
        case BrushTypeHatchFill: {
            if (hatch2) {
                uint16_t r = hatch2[7 - (((UINT)y - (UINT)oy) & 7)];
                for (INT i = 0; i < n; i++) out[i] = hc[(r >> (2 * (7 - (((UINT)x0 + (UINT)i - (UINT)ox) & 7)))) & 3];
                return;
            }
            BYTE r = rows[((UINT)y - (UINT)oy) & 7];
            for (INT i = 0; i < n; i++) out[i] = r & (0x80 >> (((UINT)x0 + (UINT)i - (UINT)ox) & 7)) ? c1 : c2;
            return;
        }
        case BrushTypeTextureFill: {
            if (!tex) { memset(out, 0, (size_t)n * 4); return; }
            if (shift) {
                INT v = wrap_i((int64_t)y + dv, th, clamp, flipy);
                if (v < 0) { memset(out, 0, (size_t)n * 4); return; }
                const uint32_t *row = (const uint32_t *)(tex + (ptrdiff_t)v * tstride);
                int64_t u = (int64_t)x0 + du;
                if (clamp) {
                    for (INT i = 0; i < n; i++, u++) out[i] = u >= 0 && u < tw ? row[u] : 0;
                    return;
                }
                int64_t q = u % tw;
                if (q < 0) q += tw;
                bool odd = flipx && (((u - q) / tw) & 1);
                INT i = 0;
                while (i < n) {   /* whole texel runs to the end of each tile */
                    INT run = (INT)std::min<int64_t>(tw - q, n - i);
                    if (!odd) memcpy(out + i, row + q, (size_t)run * 4);
                    else for (INT j = 0; j < run; j++) out[i + j] = row[tw - 1 - (q + j)];
                    i += run; q = 0;
                    if (flipx) odd = !odd;
                }
                return;
            }
            /* the general transform: the coordinates step by the matrix' x column per pixel */
            const REAL *m = inv.m;
            double px = bilinear ? (double)x0 : (x0 + 0.5), py = bilinear ? (double)y : (y + 0.5);
            double u = px * m[0] + py * m[2] + m[4], v = px * m[1] + py * m[3] + m[5];
            for (INT i = 0; i < n; i++, u += m[0], v += m[1]) out[i] = sample(u, v);
            return;
        }
        default:
            for (INT i = 0; i < n; i++) out[i] = solid;
            return;
        }
        if (!lut) { memset(out, 0, (size_t)n * 4); return; }
        for (INT i = 0; i < n; i++) {
            INT x = x0 + i;
            REAL t = (x + gsh) * gx + (y + gsh) * gy + g0;
            REAL f = t - floorf(t);
            if (b->wrap == WrapModeTileFlipX || b->wrap == WrapModeTileFlipXY) {
                REAL fl = floorf(t);
                if (isfinite(fl) && fabsf(fl) < 33554432.f && (((long)fl) & 1)) f = 1 - f;
            }
            else if (b->wrap == WrapModeClamp) f = t < 0 ? 0 : t > 1 ? 1 : t;
            if (!(f >= 0)) f = 0;   /* NaN (a degenerate transform) */
            UINT k = (UINT)(f * 1024 + 0.5f);
            out[i] = lut[k > 1024 ? 1024 : k];
        }
    }
};

/* ---------------------------------------------------------------- polygon fill */
typedef GpEdge Edge;
typedef std::vector<GpPointF> Poly;

GpStatus fill_polys(GpGraphics *g, const std::vector<Poly> &polys, bool winding, const GpBrush *brush)
{
    GP_LOCK(g);
    REAL sh = centre_shift(g);
    struct ScratchGuard {
        GpGraphics *g;
        ~ScratchGuard() {
            auto trim = [](auto &v) {
                if (v.capacity() > 65536u) { typename std::remove_reference<decltype(v)>::type empty; v.swap(empty); }
                else v.clear();
            };
            trim(g->sc_edges); trim(g->sc_cov); trim(g->sc_src); trim(g->sc_xs); trim(g->sc_active);
        }
    } sg{ g };
    std::vector<Edge> &edges = g->sc_edges;
    edges.clear();
    REAL minx = INFINITY, miny = INFINITY, maxx = -INFINITY, maxy = -INFINITY;
    for (const Poly &p : polys) {
        if (!p.empty() && edges.capacity() - edges.size() < p.size()) {
            size_t want = 0;
            if (!tt::checked_add(edges.size(), p.size(), &want) || !tt::try_vec_grow(edges, want)) return OutOfMemory;
        }
        for (size_t i = 0; i < p.size(); i++) {
            const GpPointF &a = p[i], &b = p[(i + 1) % p.size()];
            if (!isfinite(a.X) || !isfinite(a.Y)) return InvalidParameter;   /* Windows: an overflow, nothing drawn */
            minx = std::min(minx, a.X + sh); maxx = std::max(maxx, a.X + sh); miny = std::min(miny, a.Y + sh); maxy = std::max(maxy, a.Y + sh);
            if (a.Y == b.Y) continue;
            edges.push_back(a.Y < b.Y ? Edge{ a.X + sh, a.Y + sh, b.X + sh, b.Y + sh, 1 } : Edge{ b.X + sh, b.Y + sh, a.X + sh, a.Y + sh, -1 });
        }
    }
    if (edges.empty()) return Ok;
    auto clampi = [](REAL v) { return !(v > -1e8f) ? (INT)-100000000 : v > 1e8f ? (INT)100000000 : (INT)floorf(v); };
    if (!g->bmp && g->hdc && g->enhmeta && brush && brush->type == BrushTypeSolidColor && (brush->color >> 24) == 0xff) {
        const Gdi &f = gdi();
        if (f.BeginPath && f.EndPath && f.FillPath && f.PolyPolygon && f.CreateSolidBrush) {
            size_t total_pts = 0, total_cnts = 0;
            for (const Poly &p : polys) {
                if (p.size() < 3) continue;
                total_cnts++;
                if (!tt::checked_add(total_pts, p.size(), &total_pts)) return OutOfMemory;
            }
            if (total_cnts) {
                GuestStage<POINT_, 256> pts;
                GuestStage<INT, 64> counts;
                if (!pts.alloc(total_pts) || !counts.alloc(total_cnts)) return OutOfMemory;
                size_t pi = 0, ci = 0;
                for (const Poly &p : polys) {
                    if (p.size() < 3) continue;
                    counts.p[ci++] = (INT)p.size();
                    for (const GpPointF &pt : p)
                        pts.p[pi++] = { (LONG)clampi(pt.X + 0.5f), (LONG)clampi(pt.Y + 0.5f) };
                }
                DWORD rgb = ((brush->color >> 16) & 0xffu) | (brush->color & 0xff00u) | ((brush->color & 0xffu) << 16);
                HANDLE hb = f.CreateSolidBrush(rgb);
                HANDLE ob = hb ? f.SelectObject(g->hdc, hb) : nullptr;
                int old_pfm = f.SetPolyFillMode ? f.SetPolyFillMode(g->hdc, winding ? 2 : 1) : 0;
                f.BeginPath(g->hdc);
                f.PolyPolygon(g->hdc, pts.p, counts.p, (int)ci);
                f.EndPath(g->hdc);
                f.FillPath(g->hdc);
                if (old_pfm && f.SetPolyFillMode) f.SetPolyFillMode(g->hdc, old_pfm);
                if (ob) f.SelectObject(g->hdc, ob);
                if (hb) f.DeleteObject(hb);
                return Ok;
            }
        }
    }
    INT x0 = clampi(minx), y0 = clampi(miny), x1 = clampi(maxx) + 1, y1 = clampi(maxy) + 1;
    ClipCursor cc;
    if (!clip_rect(g, x0, y0, x1, y1, &cc)) return Ok;
    Surf s;
    GpStatus st = surf_begin(g, x0, y0, x1, y1, s);
    if (st != Ok) return st;
    bool aa = antialias(g), copy = g->st.compositing == CompositingModeSourceCopy;
    Paint paint(brush, device_matrix(g), g->st.origin_x, g->st.origin_y, g->st.interp, 0.5f - centre_shift(g));
    INT w = x1 - x0;
    std::vector<REAL> &cov = g->sc_cov;
    std::vector<uint32_t> &src = g->sc_src;
    std::vector<std::pair<REAL, int>> &xs = g->sc_xs;
    std::vector<const Edge *> &active = g->sc_active;
    if (!tt::try_vec_grow(cov, (size_t)w + 1u) || !tt::try_vec_grow(src, (size_t)w)) return OutOfMemory;
    cov.resize((size_t)w + 1u);
    src.resize((size_t)w);
    xs.clear();
    active.clear();
    int nsub = !aa ? 1 : g->st.smoothing == 5 ? 8 : 4;
    REAL wsub = 1.0f / nsub;
    /* an active-edge list: the edges sorted by their top, entering when the sample line reaches it and leaving below
     * their bottom, so a scanline costs its crossing edges, not all of them (a long polyline's stroke has thousands) */
    std::sort(edges.begin(), edges.end(), [](const Edge &a, const Edge &b) { return a.y0 < b.y0; });
    size_t next = 0;
    for (INT y = y0; y < y1; y++) {
        tt::may_end();   /* (only pixels change in these loops) */
        std::fill(cov.begin(), cov.end(), 0.f);
        bool any = false;
        for (int k = 0; k < nsub; k++) {
            REAL sy = aa ? y + k * wsub : y + 0.5f;   /* Windows 8x4 / 8x8 grid */
            while (next < edges.size() && edges[next].y0 <= sy) active.push_back(&edges[next++]);
            size_t keep = 0;
            for (const Edge *e : active)
                if (sy < e->y1) active[keep++] = e;
            active.resize(keep);
            xs.clear();
            for (const Edge *e : active) xs.push_back({ e->x0 + (sy - e->y0) * (e->x1 - e->x0) / (e->y1 - e->y0), e->dir });
            if (xs.size() < 2) continue;
            std::sort(xs.begin(), xs.end(), [](const std::pair<REAL, int> &a, const std::pair<REAL, int> &b) { return a.first < b.first; });
            int wind = 0;
            for (size_t i = 0; i + 1 < xs.size(); i++) {
                wind += winding ? xs[i].second : 1;
                bool in = winding ? wind != 0 : (wind & 1);
                if (!in) continue;
                REAL a = std::max(xs[i].first, (REAL)x0), b = std::min(xs[i + 1].first, (REAL)x1);
                if (a >= b) continue;
                any = true;
                if (!aa) {
                    INT pa = ceil_i(a - 0.5f), pb = ceil_i(b - 0.5f);
                    for (INT px = std::max(pa, x0); px < std::min(pb, x1); px++) cov[px - x0] = 1;
                    continue;
                }
                INT sa = ceil_i(a * 8.0f), sb = ceil_i(b * 8.0f);
                if (sa >= sb) continue;
                INT ia = sa >> 3, ib = sb >> 3;
                REAL hstep = wsub * 0.125f;
                if (ia == ib) { if (ia >= x0 && ia < x1) cov[ia - x0] += (sb - sa) * hstep; continue; }
                if (ia >= x0 && ia < x1) cov[ia - x0] += ((ia + 1) * 8 - sa) * hstep;
                for (INT px = std::max(ia + 1, x0); px < std::min(ib, x1); px++) cov[px - x0] += wsub;
                if (ib >= x0 && ib < x1 && (sb & 7)) cov[ib - x0] += (sb - ib * 8) * hstep;
            }
        }
        if (!any) continue;
        BYTE *row = s.p + (intptr_t)(y - y0) * s.stride;
        cc.row(y, x0, x1, [&](INT ra, INT rb) {
            while (ra < rb && cov[ra - x0] <= 0) ra++;   /* the covered part only */
            while (rb > ra && cov[rb - 1 - x0] <= 0) rb--;
            if (ra >= rb) return;
            paint.span(ra, rb, y, src.data());
            for (INT x = ra - x0; x < rb - x0; x++) {
                if (cov[x] <= 0) continue;
                UINT c = (UINT)(std::min(cov[x], 1.f) * 256 + 0.5f);
                if (c) blend(row + x * 4, src[x - (ra - x0)], c, copy);
            }
        });
    }
    return surf_end(g, s);
}

Poly rect_poly(const GpMatrix &m, REAL x, REAL y, REAL w, REAL h)
{
    return Poly{ xf(m, x, y), xf(m, x + w, y), xf(m, x + w, y + h), xf(m, x, y + h) };
}
Poly ellipse_poly(const GpMatrix &m, REAL x, REAL y, REAL w, REAL h)
{
    GpPointF c = xf(m, x + w / 2, y + h / 2), e = xf(m, x + w, y + h);
    REAL r = fabsf(e.X - c.X) + fabsf(e.Y - c.Y);
    int n = clamp_f2i(r * 2, 16, 1024);
    Poly p(n);
    for (int i = 0; i < n; i++) {
        double t = 2 * M_PI * i / n;
        p[i] = xf(m, x + w / 2 + (REAL)(w / 2 * cos(t)), y + h / 2 + (REAL)(h / 2 * sin(t)));
    }
    return p;
}
REAL pen_width(const GpGraphics *g, const GpPen *pen, const GpMatrix &dm)
{
    REAL scale = sqrtf(fabsf(dm.m[0] * dm.m[3] - dm.m[1] * dm.m[2]));
    REAL w = pen->unit == UnitWorld ? pen->width * scale : pen->width * unit_px(pen->unit, g->dpix);
    /* the pen transform scales the nib (its mean scale: a non-uniform one would make it elliptic) */
    if (!is_identity(pen->xform)) w *= sqrtf(fabsf(pen->xform.m[0] * pen->xform.m[3] - pen->xform.m[1] * pen->xform.m[2]));
    if (antialias(g) && w < 1.5f) return 1.0f;   /* Win11: AA thin strokes draw at nominal 1 px */
    return w < 1 ? 1 : w;   /* GDI+: a pen is at least one device pixel wide */
}
/* a segment as a quad of width w, ends extended by ext (joins) */
Poly seg_quad(GpPointF a, GpPointF b, REAL w, REAL ext_a, REAL ext_b)
{
    REAL dx = b.X - a.X, dy = b.Y - a.Y, l = sqrtf(dx * dx + dy * dy);
    if (l == 0) { dx = 1; dy = 0; l = 1; }
    dx /= l; dy /= l;
    REAL nx = -dy * w / 2, ny = dx * w / 2;
    a.X -= dx * ext_a; a.Y -= dy * ext_a; b.X += dx * ext_b; b.Y += dy * ext_b;
    Poly q{ { a.X + nx, a.Y + ny }, { b.X + nx, b.Y + ny }, { b.X - nx, b.Y - ny }, { a.X - nx, a.Y - ny } };
    /* one orientation for every quad: overlapping quads add up under the winding rule instead of cancelling */
    REAL area = 0;
    for (int i = 0; i < 4; i++) area += q[i].X * q[(i + 1) % 4].Y - q[(i + 1) % 4].X * q[i].Y;
    if (area < 0) std::reverse(q.begin(), q.end());
    return q;
}
/* fills integer device spans (a region) with the brush, masked by the clip; no antialiasing (Windows) */
GpStatus fill_bands(GpGraphics *g, const Bands &rb, const GpBrush *brush)
{
    GP_LOCK(g);
    if (rb.empty()) return Ok;
    INT x0 = INT_MAX, x1 = INT_MIN, y0 = rb.b.front().y0, y1 = rb.b.back().y1;
    for (const Bands::Band &bd : rb.b) { x0 = std::min(x0, rb.xs[bd.first]); x1 = std::max(x1, rb.xs[bd.first + 2 * bd.n - 1]); }
    ClipCursor cc, rc;
    rc.b = &rb;
    if (!clip_rect(g, x0, y0, x1, y1, &cc)) return Ok;
    Surf s;
    GpStatus st = surf_begin(g, x0, y0, x1, y1, s);
    if (st != Ok) return st;
    bool copy = g->st.compositing == CompositingModeSourceCopy;
    Paint paint(brush, device_matrix(g), g->st.origin_x, g->st.origin_y, g->st.interp, 0.5f - centre_shift(g));
    std::vector<uint32_t> src((size_t)(x1 - x0));
    for (INT y = y0; y < y1; y++) {
        tt::may_end();
        BYTE *row = s.p + (intptr_t)(y - y0) * s.stride;
        rc.row(y, x0, x1, [&](INT a, INT b) {
            cc.row(y, a, b, [&](INT ra, INT rb2) {
                paint.span(ra, rb2, y, src.data());
                for (INT x = ra; x < rb2; x++) blend(row + (x - x0) * 4, src[x - ra], 256, copy);
            });
        });
    }
    return surf_end(g, s);
}
/* a convex polygon in the orientation seg_quad uses (overlaps add up under the winding rule) */
void orient(Poly &q)
{
    REAL area = 0;
    for (size_t i = 0; i < q.size(); i++) area += q[i].X * q[(i + 1) % q.size()].Y - q[(i + 1) % q.size()].X * q[i].Y;
    if (area < 0) std::reverse(q.begin(), q.end());
}
/* the dash pattern in device pixels (empty: solid) */
void dash_pattern(const GpPen *pen, REAL w, std::vector<REAL> &pat)
{
    static const REAL dash[] = { 3, 1 }, dot[] = { 1, 1 }, dashdot[] = { 3, 1, 1, 1 }, dashdotdot[] = { 3, 1, 1, 1, 1, 1 };
    const REAL *p = nullptr;
    size_t n = 0;
    switch (pen->dash_style) {
    case DashStyleDash: p = dash; n = 2; break;
    case DashStyleDot: p = dot; n = 2; break;
    case DashStyleDashDot: p = dashdot; n = 4; break;
    case DashStyleDashDotDot: p = dashdotdot; n = 6; break;
    case DashStyleCustom: p = pen->custom_dash.data(); n = pen->custom_dash.size(); break;
    }
    pat.clear();
    REAL total = 0;
    for (size_t i = 0; i < n; i++) { pat.push_back(p[i] * w); total += p[i] * w; }
    if (pat.size() & 1) { size_t k = pat.size(); for (size_t i = 0; i < k; i++) pat.push_back(pat[i]); }   /* odd: on/off swap per repeat */
    if (!(total > 1e-3f) || !isfinite(total)) pat.clear();   /* degenerate: solid */
}
/* the cap at the end of a dash at e going in direction (dx, dy) (unit) */
void dash_cap(std::vector<Poly> &out, INT cap, GpPointF e, REAL dx, REAL dy, REAL w)
{
    REAL hw = w / 2, nx = -dy * hw, ny = dx * hw;
    if (cap == DashCapTriangle) {
        Poly t{ { e.X + nx, e.Y + ny }, { e.X + dx * hw, e.Y + dy * hw }, { e.X - nx, e.Y - ny } };
        orient(t);
        out.push_back(std::move(t));
    } else if (cap == DashCapRound) {
        int n = clamp_f2i(w * 2, 8, 64);
        Poly c(n);
        for (int i = 0; i < n; i++) { double t = 2 * M_PI * i / n; c[i] = { e.X + (REAL)(hw * cos(t)), e.Y + (REAL)(hw * sin(t)) }; }
        orient(c);
        out.push_back(std::move(c));
    }
}
/* a disc of radius r around c (round joins, caps and anchors) */
Poly disc(GpPointF c, REAL r)
{
    int n = clamp_f2i(r * 4, 8, 128);
    Poly p(n);
    for (int i = 0; i < n; i++) { double t = 2 * M_PI * i / n; p[i] = { c.X + (REAL)(r * cos(t)), c.Y + (REAL)(r * sin(t)) }; }
    orient(p);
    return p;
}
/* the join at p between a segment going in (unit) direction din and the next going in dout. The segment quads end
 * square at p; the join fills the wedge on the outer side. Miter: the sharp corner while the miter length (inner to
 * outer corner) is at most limit pen widths, else cut off at that distance (LineJoinMiter) or bevelled
 * (LineJoinMiterClipped), as Windows' docs describe them. */
void line_join(std::vector<Poly> &out, GpPointF p, GpPointF din, GpPointF dout, REAL w, INT join, REAL limit)
{
    REAL hw = w / 2;
    double cr = (double)din.X * dout.Y - (double)din.Y * dout.X, dot = (double)din.X * dout.X + (double)din.Y * dout.Y;
    if (fabs(cr) < 1e-6 && dot > 0) return;   /* straight on */
    double sg = cr > 0 ? -1 : 1;   /* the outer side */
    if (join == LineJoinRound) {
        /* the outer wedge only (the segment quads cover the inner side), its points in proportion to the turn: a long
         * gently curving polyline costs a few points per vertex, not a whole disc */
        double th = atan2(fabs(cr), dot), a0 = atan2(sg * din.X, -sg * din.Y);
        double mx = (double)din.X - dout.X, my = (double)din.Y - dout.Y;   /* outwards from the corner */
        double sw = th;
        if (cos(a0 + sw / 2) * mx + sin(a0 + sw / 2) * my < 0) sw = -sw;
        int full = clamp_f2i(hw * 4, 8, 128);
        double kd = ceil(full * th / (2 * M_PI));
        int k = !(kd > 1.0) ? 1 : kd >= 128.0 ? 128 : (int)kd;
        Poly q;
        q.reserve(k + 2);
        q.push_back(p);
        for (int i = 0; i <= k; i++) { double t = a0 + sw * i / k; q.push_back({ (REAL)(p.X + hw * cos(t)), (REAL)(p.Y + hw * sin(t)) }); }
        orient(q);
        out.push_back(std::move(q));
        return;
    }
    GpPointF a = { (REAL)(p.X - sg * din.Y * hw), (REAL)(p.Y + sg * din.X * hw) };
    GpPointF b = { (REAL)(p.X - sg * dout.Y * hw), (REAL)(p.Y + sg * dout.X * hw) };
    Poly q;
    double c2 = (1 + dot) / 2;   /* cos^2 of half the angle between the outer edges' normals */
    double ratio = c2 > 1e-12 ? 1 / sqrt(c2) : HUGE_VAL;   /* miter length / pen width */
    if (join == LineJoinBevel || (w <= 1.0f && join == LineJoinMiter) || (join == LineJoinMiterClipped && ratio > limit)) {
        q = { p, a, b };
    } else if (ratio <= limit) {
        double k = hw / (1 + dot);
        GpPointF m = { (REAL)(p.X + (a.X - p.X + b.X - p.X) * k / hw), (REAL)(p.Y + (a.Y - p.Y + b.Y - p.Y) * k / hw) };
        q = { p, a, m, b };
    } else {   /* LineJoinMiter past the limit: the miter cut at limit * hw from p, across the bisector */
        double ux = (a.X - p.X) + (b.X - p.X), uy = (a.Y - p.Y) + (b.Y - p.Y), ul = sqrt(ux * ux + uy * uy);
        if (!(ul > 1e-9)) {   /* a full reversal: the bisector is the incoming direction */
            ux = din.X; uy = din.Y; ul = 1;
        }
        ux /= ul; uy /= ul;
        double lim = limit * hw;
        auto cut = [&](GpPointF e, GpPointF dir) {   /* the outer edge from e along dir up to the cut line */
            double ex = (e.X - p.X) * ux + (e.Y - p.Y) * uy, dd = dir.X * ux + dir.Y * uy;
            double t = dd > 1e-9 ? (lim - ex) / dd : 0;
            if (t < 0) t = 0;
            return GpPointF{ (REAL)(e.X + dir.X * t), (REAL)(e.Y + dir.Y * t) };
        };
        q = { p, a, cut(a, din), cut(b, { -dout.X, -dout.Y }), b };
    }
    orient(q);
    out.push_back(std::move(q));
}
/* a cap of a basic or anchor kind at e, the line arriving in unit direction (dx, dy) */
void line_cap(std::vector<Poly> &out, INT cap, GpPointF e, REAL dx, REAL dy, REAL w)
{
    REAL hw = w / 2, nx = -dy * hw, ny = dx * hw;
    Poly q;
    switch (cap) {
    case LineCapSquare:
        q = { { e.X + nx, e.Y + ny }, { e.X + nx + dx * hw, e.Y + ny + dy * hw }, { e.X - nx + dx * hw, e.Y - ny + dy * hw }, { e.X - nx, e.Y - ny } };
        break;
    case LineCapRound: out.push_back(disc(e, hw)); return;
    case LineCapTriangle: q = { { e.X + nx, e.Y + ny }, { e.X + dx * hw, e.Y + dy * hw }, { e.X - nx, e.Y - ny } }; break;
    /* anchors sit centred on the end point, larger than the pen: a square and a diamond with corners w from e, a disc
     * of radius w, an arrow 2w long with its tip at e */
    case LineCapSquareAnchor: {
        REAL k = w / sqrtf(2);
        q = { { e.X + (dx - dy) * k, e.Y + (dy + dx) * k }, { e.X + (-dx - dy) * k, e.Y + (-dy + dx) * k },
              { e.X + (-dx + dy) * k, e.Y + (-dy - dx) * k }, { e.X + (dx + dy) * k, e.Y + (dy - dx) * k } };
        break;
    }
    case LineCapDiamondAnchor:
        q = { { e.X + dx * w, e.Y + dy * w }, { e.X - dy * w, e.Y + dx * w }, { e.X - dx * w, e.Y - dy * w }, { e.X + dy * w, e.Y - dx * w } };
        break;
    case LineCapRoundAnchor: out.push_back(disc(e, w)); return;
    case LineCapArrowAnchor: {
        REAL len = 2 * w, half = len / sqrtf(3);   /* sides at +-30 degrees */
        q = { e, { e.X - dx * len - dy * half, e.Y - dy * len + dx * half }, { e.X - dx * len + dy * half, e.Y - dy * len - dx * half } };
        break;
    }
    default: return;   /* Flat, NoAnchor, an unknown value */
    }
    orient(q);
    out.push_back(std::move(q));
}
bool stroke_solid(std::vector<Poly> &out, const GpPointF *d, INT n, bool closed, REAL w, INT scap, INT ecap,
                  const GpCustomLineCap *cs, const GpCustomLineCap *ce, INT join, REAL limit, const double *cull);
/* a custom cap's figure at e (the line's original end), the line arriving in unit direction (dx, dy) */
bool custom_cap(std::vector<Poly> &out, const GpCustomLineCap &c, GpPointF e, REAL dx, REAL dy, REAL w)
{
    REAL k = w * c.width_scale;
    if (!(k > 0) || !isfinite(k)) return true;
    GpMatrix m;   /* cap units: x across the line, +y along it out of the end */
    m.m[0] = dy * k; m.m[1] = -dx * k; m.m[2] = dx * k; m.m[3] = dy * k; m.m[4] = e.X; m.m[5] = e.Y;
    std::vector<Poly> figs;
    std::vector<bool> closed;
    bool fill;
    if (c.type == CustomLineCapTypeAdjustableArrow) {
        REAL h = c.arrow_h, hw = c.arrow_w / 2;
        figs.push_back({ xf(m, 0, 0), xf(m, -hw, -h), xf(m, 0, -h + c.arrow_mid), xf(m, hw, -h) });
        closed.push_back(true);
        fill = c.arrow_fill;
    } else {
        fill = !c.stroke;
        const GpPath *p = fill ? c.fill.get() : c.stroke.get();
        if (!p) return true;
        flatten(*p, m, FlatnessDefault, figs, &closed);
    }
    for (size_t i = 0; i < figs.size(); i++) {
        if (fill) {
            if (figs[i].size() < 3) continue;
            orient(figs[i]);
            out.push_back(std::move(figs[i]));
        } else {
            if (!stroke_solid(out, figs[i].data(), (INT)figs[i].size(), closed[i], w, c.stroke_start, c.stroke_end, nullptr, nullptr, c.stroke_join, 10, nullptr)) return false;
        }
    }
    return true;
}
/* d without repeated points (and, closed, without the closing duplicate of the first) */
bool clean_poly(const GpPointF *d, INT n, bool closed, Poly &p)
{
    p.clear();
    if (n > 0 && !tt::try_vec_grow(p, (size_t)n)) return false;
    for (INT i = 0; i < n; i++)
        if (p.empty() || p.back().X != d[i].X || p.back().Y != d[i].Y) p.push_back(d[i]);   /* NaN stays: fill_polys fails the call */
    if (closed && p.size() > 1 && p.front().X == p.back().X && p.front().Y == p.back().Y) p.pop_back();
    return true;
}
GpPointF unit_dir(GpPointF a, GpPointF b)
{
    double dx = (double)b.X - a.X, dy = (double)b.Y - a.Y, l = sqrt(dx * dx + dy * dy);
    return l > 0 && isfinite(l) ? GpPointF{ (REAL)(dx / l), (REAL)(dy / l) } : GpPointF{ 1, 0 };
}
bool in_cull(const double *cull, GpPointF p) { return !cull || (p.X >= cull[0] && p.Y >= cull[1] && p.X <= cull[2] && p.Y <= cull[3]); }
/* the ends of an open figure: the original end points and directions (outwards), the caps */
struct FigEnds {
    GpPointF s0, e0, sdir, edir;
    INT scap, ecap;
    const GpCustomLineCap *cs, *ce;   /* the custom caps in use */
};
/* fills fe from the cleaned open polyline p (>= 2 points) and shortens p by the custom caps' base insets, walking
 * back from each end; false: the line vanished entirely (the caps are still drawn) */
bool fig_ends(Poly &p, REAL w, INT scap, INT ecap, const GpCustomLineCap *cs, const GpCustomLineCap *ce, FigEnds &fe)
{
    size_t m = p.size();
    fe = FigEnds{ p[0], p[m - 1], unit_dir(p[1], p[0]), unit_dir(p[m - 2], p[m - 1]), scap, ecap,
                  scap == LineCapCustom ? cs : nullptr, ecap == LineCapCustom ? ce : nullptr };
    size_t lo = 0, hi = m - 1;
    auto inset = [&](const GpCustomLineCap *c) { double v = c ? (double)c->base_inset * w * c->width_scale : 0; return v > 0 && isfinite(v) ? v : 0.0; };
    double is = inset(fe.cs), ie = inset(fe.ce);
    if (!is && !ie) return true;
    while (ie > 0) {
        GpPointF a = p[hi - 1], b = p[hi];
        double l = hypot((double)b.X - a.X, (double)b.Y - a.Y);
        if (ie < l) { double t = 1 - ie / l; p[hi] = { (REAL)(a.X + (b.X - a.X) * t), (REAL)(a.Y + (b.Y - a.Y) * t) }; ie = 0; }
        else { ie -= l; if (--hi == lo) return false; }
    }
    while (is > 0) {
        GpPointF a = p[lo + 1], b = p[lo];
        double l = hypot((double)b.X - a.X, (double)b.Y - a.Y);
        if (is < l) { double t = 1 - is / l; p[lo] = { (REAL)(a.X + (b.X - a.X) * t), (REAL)(a.Y + (b.Y - a.Y) * t) }; is = 0; }
        else { is -= l; if (++lo == hi) return false; }
    }
    p = Poly(p.begin() + lo, p.begin() + hi + 1);
    return true;
}
/* the caps of an open figure, independent of the dash pattern: the basic caps (a custom cap's base cap) at the shortened
 * ends while they lie in a dash (an end in a gap stays flat, like every dash end), anchors always, custom caps always
 * at the original ends. p: the shortened line, null when it vanished. */
bool fig_caps(std::vector<Poly> &out, const FigEnds &fe, const Poly *p, bool sdash, bool edash, REAL w)
{
    auto basic = [&](INT cap, const GpCustomLineCap *c, GpPointF e, GpPointF dir, bool dash) {
        INT k = c ? c->base_cap : cap;
        if (p && (dash || (k & 0xf0) == 0x10)) line_cap(out, k, e, dir.X, dir.Y, w);
    };
    if (p) {
        basic(fe.scap, fe.cs, p->front(), fe.sdir, sdash);
        basic(fe.ecap, fe.ce, p->back(), fe.edir, edash);
    }
    if (fe.cs && !custom_cap(out, *fe.cs, fe.s0, fe.sdir.X, fe.sdir.Y, w)) return false;
    if (fe.ce && !custom_cap(out, *fe.ce, fe.e0, fe.edir.X, fe.edir.Y, w)) return false;
    return true;
}
/* a solid polyline: square-ended segment quads, joins at the corners, caps at the ends of an open one. A custom cap
 * shortens the line by its base inset and draws its base cap there. Segments and joins outside cull (when given: the
 * target grown by the pen) are skipped. */
bool stroke_solid(std::vector<Poly> &out, const GpPointF *d, INT n, bool closed, REAL w, INT scap, INT ecap,
                  const GpCustomLineCap *cs, const GpCustomLineCap *ce, INT join, REAL limit, const double *cull)
{
    Poly p;
    if (!clean_poly(d, n, closed, p)) return false;
    if (p.size() < 2) return true;
    auto seg = [&](GpPointF a, GpPointF b) {
        if (cull && ((a.X < cull[0] && b.X < cull[0]) || (a.Y < cull[1] && b.Y < cull[1]) || (a.X > cull[2] && b.X > cull[2]) || (a.Y > cull[3] && b.Y > cull[3])))
            return;
        out.push_back(seg_quad(a, b, w, 0, 0));
    };
    auto corner = [&](GpPointF prev, GpPointF at, GpPointF next) {
        if (in_cull(cull, at)) line_join(out, at, unit_dir(prev, at), unit_dir(at, next), w, join, limit);
    };
    size_t m = p.size();
    if (closed) {
        for (size_t i = 0; i < m; i++) seg(p[i], p[(i + 1) % m]);
        for (size_t i = 0; i < m; i++) corner(p[(i + m - 1) % m], p[i], p[(i + 1) % m]);
        return true;
    }
    FigEnds fe;
    bool alive = fig_ends(p, w, scap, ecap, cs, ce, fe);
    if (alive) {
        for (size_t i = 0; i + 1 < p.size(); i++) seg(p[i], p[i + 1]);
        for (size_t i = 1; i + 1 < p.size(); i++) corner(p[i - 1], p[i], p[i + 1]);
    }
    return fig_caps(out, fe, alive ? &p : nullptr, true, true, w);
}
/* the dash budget of one stroke call: polygon points (quads and caps) emitted for dashes; once spent, the rest of the
 * call is stroked solid (a sub-pixel pattern that long looks solid anyway). Bounds memory and work for microscopic
 * patterns on huge paths, also over many figures (review 239 M1). */
const size_t DASH_BUDGET = 1 << 21;

/* the part [t0, t1] of the ray a + t (dx, dy), 0 <= t <= l, inside the rectangle r; false: none */
bool ray_in_rect(GpPointF a, double dx, double dy, double l, const double r[4], double &t0, double &t1)
{
    t0 = 0; t1 = l;
    const double p[2] = { a.X, a.Y }, d[2] = { dx, dy };
    for (int k = 0; k < 2; k++) {
        double lo = r[k], hi = r[k + 2];
        if (d[k] == 0) { if (p[k] < lo || p[k] > hi) return false; continue; }
        double ta = (lo - p[k]) / d[k], tb = (hi - p[k]) / d[k];
        if (ta > tb) std::swap(ta, tb);
        t0 = std::max(t0, ta); t1 = std::min(t1, tb);
    }
    return t0 < t1;
}

/* the dashes of one device polyline, pattern pat starting offset into it, with dash caps between dashes (none at the
 * ends of an open figure: fig_caps draws those). Dashes outside cull (the target grown by the pen) are skipped by
 * advancing the pattern analytically. sdash/edash: whether the figure's start / end lie in a dash. */
void dash_run(std::vector<Poly> &out, const GpPointF *d, INT n, bool closed, REAL w, const std::vector<REAL> &pat, const GpPen *pen,
              const double cull[4], size_t &budget, bool &sdash, bool &edash)
{
    INT segs = closed ? n : n - 1;
    sdash = edash = true;
    REAL offset = pen->dash_offset * w;
    INT cap = pen->dash_cap;
    if (!budget) {
        for (INT i = 0; i < segs; i++) {
            bool first = !closed && i == 0, last = !closed && i == segs - 1;
            out.push_back(seg_quad(d[i], d[(i + 1) % n], w, first ? 0 : w / 2, last ? 0 : w / 2));
        }
        return;
    }
    double total = 0;
    for (REAL v : pat) total += v;
    size_t k = 0;
    double left = 0;                       /* what remains of element k (even k: a dash) */
    /* moves the pattern on by dist (>= 0) */
    auto advance = [&](double dist) {
        if (dist < left) { left -= dist; return; }
        dist = fmod(dist - left, total);
        k = (k + 1) % pat.size();
        while (dist >= pat[k]) { dist -= pat[k]; k = (k + 1) % pat.size(); }
        left = pat[k] - dist;
    };
    {
        double pos = fmod((double)offset, total);
        if (pos < 0) pos += total;
        k = 0;
        while (pos >= pat[k]) { pos -= pat[k]; k = (k + 1) % pat.size(); }
        left = pat[k] - pos;
    }
    sdash = !(k & 1);
    bool in_dash = false, join = false;
    for (INT i = 0; i < segs; i++) {
        GpPointF a = d[i], b = d[(i + 1) % n];
        double dx = (double)b.X - a.X, dy = (double)b.Y - a.Y, l = sqrt(dx * dx + dy * dy);
        if (!(l > 0) || !isfinite(l)) continue;
        dx /= l; dy /= l;
        auto at = [&](double t) { return GpPointF{ (REAL)(a.X + dx * t), (REAL)(a.Y + dy * t) }; };
        if (!budget) {   /* spent: the rest solid */
            bool last = !closed && i == segs - 1;
            out.push_back(seg_quad(a, b, w, w / 2, last ? 0 : w / 2));
            edash = true;
            continue;
        }
        double vt0, vt1, t = 0;
        if (!ray_in_rect(a, dx, dy, l, cull, vt0, vt1)) { vt0 = l; vt1 = l; }
        if (vt0 > 0) {   /* the part before the target: no primitives, the caps there are invisible */
            advance(vt0);
            t = vt0;
            in_dash = edash = !(k & 1);
            join = false;
        }
        while (t < l) {
            if (t >= vt1) {   /* past the target */
                advance(l - t);
                in_dash = edash = !(k & 1);
                join = false;
                break;
            }
            if (!budget) { out.push_back(seg_quad(at(t), b, w, w / 2, 0)); in_dash = false; edash = true; break; }
            bool dash = edash = !(k & 1);
            size_t first = out.size();
            double step = std::min(left, l - t);
            GpPointF p0 = at(t), p1 = at(t + step);
            if (dash) {
                if (!in_dash) {
                    in_dash = true;
                    if (closed || i || t > 0) dash_cap(out, cap, p0, (REAL)-dx, (REAL)-dy, w);   /* not the line's own start */
                }
                out.push_back(seg_quad(p0, p1, w, join ? w / 2 : 0, 0));
            }
            join = false;
            t += step; left -= step;
            bool fig_end = !closed && i == segs - 1 && t >= l;
            if (left <= 1e-6) {
                if (dash && in_dash) {
                    in_dash = false;
                    if (!fig_end) dash_cap(out, cap, p1, (REAL)dx, (REAL)dy, w);
                }
                k = (k + 1) % pat.size(); left = pat[k];
            }
            else if (fig_end && dash && in_dash) in_dash = false;   /* ends mid-dash */
            for (size_t q = first; q < out.size(); q++) budget -= std::min(budget, out[q].size());
        }
        /* a dash going on around a corner: both sides extended into the join, like a solid stroke */
        if (in_dash && i + 1 < segs) {
            GpPointF c = d[(i + 2) % n];
            double ex = (double)c.X - b.X, ey = (double)c.Y - b.Y, el = sqrt(ex * ex + ey * ey);
            if (el > 0 && isfinite(el)) line_join(out, b, { (REAL)dx, (REAL)dy }, { (REAL)(ex / el), (REAL)(ey / el) }, w, pen->join, pen->miter_limit);
            else { out.push_back(seg_quad(b, { (REAL)(b.X + dx * w / 2), (REAL)(b.Y + dy * w / 2) }, w, 0, 0)); join = true; }
        }
    }
}
/* one open or closed device polyline as quads: solid, or cut into the dashes of pat. The caps of an open figure come
 * from fig_caps, after the line is shortened by its custom caps' insets: the pattern decides only whether a basic cap
 * shows (its end in a dash); anchors and custom caps are always drawn, as on Windows. */
bool stroke_quads(std::vector<Poly> &out, const GpPointF *d, INT n, bool closed, REAL w, const std::vector<REAL> &pat, const GpPen *pen,
                  const double cull[4], size_t &budget)
{
    if (n < 2) return true;
    if (pat.empty())
        return stroke_solid(out, d, n, closed, w, pen->start_cap, pen->end_cap, pen->custom_start.get(), pen->custom_end.get(), pen->join, pen->miter_limit, cull);
    bool sd, ed;
    if (closed) { dash_run(out, d, n, true, w, pat, pen, cull, budget, sd, ed); return true; }
    Poly p;
    if (!clean_poly(d, n, false, p)) return false;
    if (p.size() < 2) return true;
    FigEnds fe;
    bool alive = fig_ends(p, w, pen->start_cap, pen->end_cap, pen->custom_start.get(), pen->custom_end.get(), fe);
    if (alive) dash_run(out, p.data(), (INT)p.size(), false, w, pat, pen, cull, budget, sd, ed);
    return fig_caps(out, fe, alive ? &p : nullptr, alive && sd, alive && ed, w);
}
}

/* a polyline moved sideways by d (positive: to the left of its direction), mitred at the vertices */
static bool offset_poly(const Poly &p, REAL d, bool closed, Poly &out)
{
    size_t n = p.size();
    out.clear();
    if (n && !tt::try_vec_grow(out, n)) return false;
    out.resize(n);
    auto normal = [&](size_t a, size_t b, GpPointF &nv) {
        REAL dx = p[b].X - p[a].X, dy = p[b].Y - p[a].Y, l = sqrtf(dx * dx + dy * dy);
        if (!(l > 0)) return false;
        nv = GpPointF{ dy / l, -dx / l };
        return true;
    };
    for (size_t i = 0; i < n; i++) {
        GpPointF n0{}, n1{};
        bool h0 = (i > 0 || closed) && normal(i ? i - 1 : n - 1, i, n0);
        bool h1 = (i + 1 < n || closed) && normal(i, (i + 1) % n, n1);
        if (!h0) n0 = n1;
        if (!h1) n1 = n0;
        GpPointF m{ n0.X + n1.X, n0.Y + n1.Y };
        REAL dot = m.X * n0.X + m.Y * n0.Y;
        REAL k = dot > 0.25f ? d / dot : 0;   /* miter, limited where the turn is sharp */
        out[i] = GpPointF{ p[i].X + m.X * k, p[i].Y + m.Y * k };
    }
    return true;
}
GpStatus gp::stroke_device(GpGraphics *g, const GpPen *pen, const std::vector<Poly> &figs, const std::vector<bool> &closed, REAL w)
{
    if (!pen->compound.empty() || pen->align == 1) {
        /* compound lines: one stroke per [start, end) band across the width; inset: closed figures move inwards by
         * half the width (PenAlignmentInset) */
        GpPen sub = *pen;
        sub.compound.clear(); sub.align = 0;
        std::vector<REAL> bands = pen->compound.empty() ? std::vector<REAL>{ 0, 1 } : pen->compound;
        GpStatus st = Ok;
        for (size_t b = 0; b + 1 < bands.size() && st == Ok; b += 2) {
            REAL bw = (bands[b + 1] - bands[b]) * w;
            if (!(bw > 0)) continue;
            REAL off = ((bands[b] + bands[b + 1]) / 2 - 0.5f) * w;
            std::vector<Poly> moved;
            for (size_t f = 0; f < figs.size(); f++) {
                REAL d = off;
                if (pen->align == 1 && closed[f] && figs[f].size() > 2) {
                    double area = 0;
                    for (size_t i = 0, n = figs[f].size(); i < n; i++)
                        area += (double)figs[f][i].X * figs[f][(i + 1) % n].Y - (double)figs[f][(i + 1) % n].X * figs[f][i].Y;
                    d += (area > 0 ? -1 : 1) * w / 2;   /* towards the inside */
                }
                Poly mp;
                if (d != 0) {
                    if (!offset_poly(figs[f], d, closed[f], mp)) return OutOfMemory;
                } else {
                    if (!tt::try_vec_grow(mp, figs[f].size())) return OutOfMemory;
                    mp.assign(figs[f].begin(), figs[f].end());
                }
                moved.push_back(std::move(mp));
            }
            st = stroke_device(g, &sub, moved, closed, std::max(bw, 1.f));
        }
        return st;
    }
    std::vector<REAL> pat;
    dash_pattern(pen, w, pat);
    INT r[4];
    double cull[4] = { 0, 0, -1, -1 };   /* nothing visible: no dash survives */
    if (target_rect(g, r)) {
        double grow = 2.0 * w + 2;   /* caps and joins reach w / 2 .. w past the line */
        cull[0] = r[0] - grow; cull[1] = r[1] - grow; cull[2] = r[2] + grow; cull[3] = r[3] + grow;
    }
    size_t budget = DASH_BUDGET;
    std::vector<Poly> quads;
    for (size_t f = 0; f < figs.size(); f++)
        if (!stroke_quads(quads, figs[f].data(), (INT)figs[f].size(), closed[f], w, pat, pen, cull, budget)) return OutOfMemory;
    if (quads.empty()) return Ok;
    return fill_polys(g, quads, true, &pen->brush);
}
GpStatus gp::stroke_world(GpGraphics *g, const GpPen *pen, const GpPointF *pts, INT n, bool closed)
{
    if (n < 0) return InvalidParameter;
    GpMatrix dm = device_matrix(g);
    if (pen->compound.empty() && pen->align != 1) {
        GpPointF spts[64];
        std::vector<GpPointF> hpts;
        GpPointF *dp = spts;
        if (n > 64) {
            if (!tt::try_vec_grow(hpts, (size_t)n)) return OutOfMemory;
            hpts.resize((size_t)n);
            dp = hpts.data();
        }
        for (INT i = 0; i < n; i++) dp[i] = xf(dm, pts[i].X, pts[i].Y);
        REAL w = pen_width(g, pen, dm);
        std::vector<REAL> pat;
        dash_pattern(pen, w, pat);
        INT r[4];
        double cull[4] = { 0, 0, -1, -1 };
        if (target_rect(g, r)) {
            double grow = 2.0 * w + 2;
            cull[0] = r[0] - grow; cull[1] = r[1] - grow; cull[2] = r[2] + grow; cull[3] = r[3] + grow;
        }
        size_t budget = DASH_BUDGET;
        std::vector<Poly> quads;
        if (!stroke_quads(quads, dp, n, closed, w, pat, pen, cull, budget)) return OutOfMemory;
        if (quads.empty()) return Ok;
        return fill_polys(g, quads, true, &pen->brush);
    }
    std::vector<Poly> figs(1);
    if (!tt::try_vec_grow(figs[0], (size_t)n)) return OutOfMemory;
    figs[0].resize((size_t)n);
    for (INT i = 0; i < n; i++) figs[0][i] = xf(dm, pts[i].X, pts[i].Y);
    return stroke_device(g, pen, figs, { closed }, pen_width(g, pen, dm));
}

namespace gp {
/* rectangle and ellipse outlines: the ring between the shape grown and shrunk by half the pen (exact corners) */
GpStatus stroke_ring(GpGraphics *g, const GpPen *pen, REAL x, REAL y, REAL w, REAL h, bool ellipse)
{
    GpMatrix dm = device_matrix(g);
    auto shape = ellipse ? ellipse_poly : rect_poly;
    if (pen->dash_style != DashStyleSolid || (!ellipse && pen->join != LineJoinMiter) || !pen->compound.empty() || pen->align || !is_identity(pen->xform)) return stroke_device(g, pen, { shape(dm, x, y, w, h) }, { true }, pen_width(g, pen, dm));
    REAL scale = sqrtf(fabsf(dm.m[0] * dm.m[3] - dm.m[1] * dm.m[2]));
    REAL hw = pen_width(g, pen, dm) / 2 / (scale > 0 ? scale : 1);   /* half the pen in world units */
    std::vector<Poly> ring{ shape(dm, x - hw, y - hw, w + 2 * hw, h + 2 * hw) };
    if (w > 2 * hw && h > 2 * hw) ring.push_back(shape(dm, x + hw, y + hw, w - 2 * hw, h - 2 * hw));
    return fill_polys(g, ring, false, &pen->brush);
}
}

/* ================================================================== graphics objects */
namespace {
WINAPI TT_NOSP GpGraphics *new_hdc_graphics(HDC hdc)
{
    GpGraphics *g = new (std::nothrow) GpGraphics();
    if (!g) return nullptr;
    g->hdc = hdc;
    const Gdi &f = gdi();
    INT dx = f.GetDeviceCaps(hdc, 88 /* LOGPIXELSX */), dy = f.GetDeviceCaps(hdc, 90 /* LOGPIXELSY */);
    g->dpix = dx > 0 ? (REAL)dx : 96; g->dpiy = dy > 0 ? (REAL)dy : 96;
    g->printer = f.GetDeviceCaps(hdc, 2 /* TECHNOLOGY */) == 2 /* DT_RASPRINTER */;
    g->enhmeta = f.GetObjectType && f.GetObjectType(hdc) == 12 /* OBJ_ENHMETADC */;
    if (f.GetCurrentObject) {
        HANDLE cur_bm = f.GetCurrentObject(hdc, 7 /* OBJ_BITMAP */);
        if (cur_bm) {
            DIBSECTION_ ds = {};
            if (f.GetObjectW(cur_bm, sizeof ds, &ds) == (int)sizeof ds && ds.dsBm.bmBits)
                g->hdc_dib = cur_bm;
        }
    }
    POINT_ vorg = { 0, 0 }, worg = { 0, 0 };
    SIZE_ vext = { 1, 1 }, wext = { 1, 1 };
    XFORM_ xf = { 1, 0, 0, 1, 0, 0 };
    if (f.GetViewportOrgEx) f.GetViewportOrgEx(hdc, &vorg);
    if (f.GetWindowOrgEx) f.GetWindowOrgEx(hdc, &worg);
    if (f.GetViewportExtEx) f.GetViewportExtEx(hdc, &vext);
    if (f.GetWindowExtEx) f.GetWindowExtEx(hdc, &wext);
    if (f.GetWorldTransform) f.GetWorldTransform(hdc, &xf);
    REAL sx = wext.cx ? (REAL)vext.cx / (REAL)wext.cx : 1.0f;
    REAL sy = wext.cy ? (REAL)vext.cy / (REAL)wext.cy : 1.0f;
    GpMatrix wt, wv;
    wt.m[0] = xf.eM11; wt.m[1] = xf.eM12; wt.m[2] = xf.eM21; wt.m[3] = xf.eM22; wt.m[4] = xf.eDx; wt.m[5] = xf.eDy;
    wv.m[0] = sx; wv.m[3] = sy; wv.m[4] = (REAL)vorg.x - (REAL)worg.x * sx; wv.m[5] = (REAL)vorg.y - (REAL)worg.y * sy;
    g->dc_xform = mul(wt, wv);
    RECT_ crc;
    int ct = f.GetClipBox(hdc, &crc);
    if (ct == 2 /* SIMPLEREGION */) {
        if (!is_identity(g->dc_xform) && f.LPtoDP) {
            POINT_ pts[2] = { { crc.left, crc.top }, { crc.right, crc.bottom } };
            f.LPtoDP(hdc, pts, 2);
            g->hdc_clip[0] = std::min(pts[0].x, pts[1].x); g->hdc_clip[1] = std::min(pts[0].y, pts[1].y);
            g->hdc_clip[2] = std::max(pts[0].x, pts[1].x); g->hdc_clip[3] = std::max(pts[0].y, pts[1].y);
        } else {
            g->hdc_clip[0] = crc.left; g->hdc_clip[1] = crc.top; g->hdc_clip[2] = crc.right; g->hdc_clip[3] = crc.bottom;
        }
        g->hdc_clip_valid = true;
    }
    gp_obj_reg(g, GP_KIND_GRAPHICS);
    return g;
}
}
static WINAPI TT_NOSP GpStatus tt_GdipCreateFromHDC(HDC hdc, GpGraphics **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!gp_zero_out(out)) return InvalidParameter;
    if (!hdc) return OutOfMemory;   /* Windows */
    GpGraphics *g = new_hdc_graphics(hdc);
    if (!g) return OutOfMemory;
    if (!tt_probe_poke_copy(out, &g, sizeof g)) { gp_obj_unreg(g, GP_KIND_GRAPHICS); delete g; return InvalidParameter; }
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipCreateFromHDC2(HDC hdc, HANDLE dev, GpGraphics **out) { (void)dev; return tt_GdipCreateFromHDC(hdc, out); }
static WINAPI TT_NOSP GpStatus tt_GdipCreateFromHWND(HWND hwnd, GpGraphics **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!gp_zero_out(out)) return InvalidParameter;
    HDC dc = gdi().GetDC(hwnd);
    if (!dc) return OutOfMemory;
    GpGraphics *g = new_hdc_graphics(dc);
    if (!g) { gdi().ReleaseDC(hwnd, dc); return OutOfMemory; }
    g->hwnd = hwnd ? hwnd : (HWND)-1;   /* a GetDC(NULL) screen DC is released too */
    if (!tt_probe_poke_copy(out, &g, sizeof g)) {
        gp_obj_unreg(g, GP_KIND_GRAPHICS);
        gdi().ReleaseDC(hwnd, dc);
        delete g;
        return InvalidParameter;
    }
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetImageGraphicsContext(GpImage *img, GpGraphics **out)
{
    if (!img || !out || !gp_mem_writable(out, sizeof(*out))) return InvalidParameter;
    GpBitmap *b = (GpBitmap *)img;
    if (b->fmt == PF_16bppGrayScale) return OutOfMemory;   /* Windows: no Graphics on 16bppGrayScale */
    if (b->meta && !gp_meta_recording(b)) return OutOfMemory;   /* a metafile that is not recording */
    if (!(b->fmt & 0x10000) && (!wic_can_convert(b->pf, pf_pbgra()) || !wic_can_convert(pf_pbgra(), b->pf))) return NotImplemented;
    if (!gp_zero_out(out)) return InvalidParameter;
    GpGraphics *g = new (std::nothrow) GpGraphics();
    if (!g) return OutOfMemory;
    g->bmp = b;
    g->dpix = gp_meta_recording(b) ? gp_meta_rec_dpix(b) : b->dpix;
    g->dpiy = gp_meta_recording(b) ? gp_meta_rec_dpiy(b) : b->dpiy;
    g->st.page_unit = UnitDisplay;
    return gp_publish_obj(out, g, GP_KIND_GRAPHICS);
}
static WINAPI TT_NOSP GpStatus tt_GdipCreateBitmapFromGraphics(INT w, INT h, GpGraphics *g, GpBitmap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!g || !out || w <= 0 || h <= 0 || !gp_mem_writable(out, sizeof(*out))) return InvalidParameter;
    REAL dpix = 96, dpiy = 96;
    {
        GP_LOCK(g);
        dpix = g->dpix;
        dpiy = g->dpiy;
    }
    if (!tt_poke(out, (GpBitmap *)nullptr)) return InvalidParameter;
    GpBitmap *b = nullptr;
    GpStatus st = gp_bitmap_new((UINT)w, (UINT)h, PF_32bppPARGB, &b);
    if (st != Ok) return st;
    b->dpix = dpix;
    b->dpiy = dpiy;
    if (!tt_poke(out, b)) {
        gp_bitmap_destroy(b);
        return InvalidParameter;
    }
    return Ok;
}
struct TextDibCache {
    HANDLE dib = nullptr;
    BYTE *bits = nullptr;
    INT w = 0, h = 0;
};
static pthread_mutex_t g_text_dib_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<GpGraphics *, TextDibCache> g_text_dibs;
static void gp_text_dib_destroy(GpGraphics *g)
{
    HANDLE dib = nullptr;
    {
        tt::ScopedLock l(g_text_dib_mu);
        auto it = g_text_dibs.find(g);
        if (it != g_text_dibs.end()) {
            dib = it->second.dib;
            g_text_dibs.erase(it);
        }
    }
    if (dib) gdi().DeleteObject(dib);
}
struct TextDibHold {
    GpGraphics *g = nullptr;
    TextDibCache c;
    bool ok = false;
    TextDibHold(GpGraphics *gr, INT w, INT h) : g(gr)
    {
        {
            tt::ScopedLock l(g_text_dib_mu);
            auto it = g_text_dibs.find(g);
            if (it != g_text_dibs.end()) { c = it->second; it->second = {}; }
        }
        const Gdi &f = gdi();
        bool reused = true;
        if (!c.dib || !c.bits || c.w < w || c.h < h) {
            INT nw = std::max(c.w, w), nh = std::max(c.h, h);
            BIH bi = { sizeof bi, nw, -nh, 1, 32, 0, 0, 0, 0, 0, 0 };
            void *bits = nullptr;
            HANDLE dib = f.CreateDIBSection(nullptr, &bi, 0, &bits, nullptr, 0);
            if (!dib || !bits) { if (dib) f.DeleteObject(dib); return; }
            if (c.dib) f.DeleteObject(c.dib);
            c.dib = dib; c.bits = (BYTE *)bits; c.w = nw; c.h = nh;
            reused = false;
        }
        if (reused) {
            const size_t row_bytes = (size_t)w * 4u, stride = (size_t)c.w * 4u;
            if (w == c.w) memset(c.bits, 0, (size_t)h * stride);
            else for (INT y = 0; y < h; y++) memset(c.bits + (size_t)y * stride, 0, row_bytes);
        }
        ok = true;
    }
    ~TextDibHold()
    {
        if (!c.dib) return;
        {
            tt::ScopedLock l(g_text_dib_mu);
            auto it = g_text_dibs.find(g);
            if (it != g_text_dibs.end()) {
                if (!it->second.dib) { it->second = c; c = {}; }
            } else if (tt::try_hash_insert_probe(g_text_dibs)) {
                g_text_dibs.emplace(g, c);
                c = {};
            }
        }
        if (c.dib) gdi().DeleteObject(c.dib);
    }
    TextDibHold(const TextDibHold &) = delete;
    TextDibHold &operator=(const TextDibHold &) = delete;
};

static WINAPI TT_NOSP GpStatus tt_GdipDeleteGraphics(GpGraphics *g)
{
    if (!g) return InvalidParameter;
    GP_LOCK(g);   /* Windows: ObjectBusy while the HDC is out or another thread uses g */
    if (g->lock_depth > 1) return ObjectBusy;
    if (!gp_obj_unreg(g, GP_KIND_GRAPHICS)) return InvalidParameter;
    gp_lock_.forget();
    const Gdi &f = gdi();
    if (g->memdc) { f.SelectObject(g->memdc, g->olddib); f.DeleteDC(g->memdc); }
    if (g->dib) f.DeleteObject(g->dib);
    if (g->outdc) { f.SelectObject(g->outdc, g->outold); f.DeleteDC(g->outdc); f.DeleteObject(g->outdib); }
    if (g->hwnd) f.ReleaseDC(g->hwnd == (HWND)-1 ? nullptr : g->hwnd, g->hdc);
    gp_text_dib_destroy(g);
    GpBitmap *rec_bmp = (g->bmp && g->bmp->meta) ? g->bmp : nullptr;
    delete g;
    if (rec_bmp) gp_meta_end_recording(rec_bmp);   /* the recording ends */
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetDC(GpGraphics *g, HDC *out)
{
    if (!g || !out) return InvalidParameter;
    GP_LOCK(g);
    if (g->lock_depth > 1) return ObjectBusy;
    if (!tt_poke(out, (HDC)nullptr)) return InvalidParameter;
    if (g->hdc) {
        if (!tt_poke(out, g->hdc)) return InvalidParameter;
        gp_lock_.hold_dc();
        return Ok;
    }
    if (gp_has_meta(g) && meta_is_recording(g)) {
        HDC dc = meta_get_dc(g);
        if (!dc) return GenericError;
        if (!tt_poke(out, dc)) return InvalidParameter;
        gp_lock_.hold_dc();
        return Ok;
    }
    /* a bitmap: write-only DIB filled with Windows' 0x0c0b0d sentinel (R=0x0d, G=0x0b, B=0x0c) without reading b->bits */
    GpBitmap *b = g->bmp;
    if (b->locked) return WrongState;
    const Gdi &f = gdi();
    if (!g->outdc || g->outw != b->w || g->outh != b->h) {
        if (g->outdc) { f.SelectObject(g->outdc, g->outold); f.DeleteDC(g->outdc); f.DeleteObject(g->outdib); g->outdc = nullptr; g->outdib = nullptr; g->outbits = nullptr; }
        BIH bi = { sizeof bi, (LONG)b->w, -(LONG)b->h, 1, 32, 0, 0, 0, 0, 0, 0 };
        void *bits = nullptr;
        HANDLE dib = f.CreateDIBSection(nullptr, &bi, 0, &bits, nullptr, 0);
        HDC dc = dib ? f.CreateCompatibleDC(nullptr) : nullptr;
        if (!dc || !bits) { if (dc) f.DeleteDC(dc); if (dib) f.DeleteObject(dib); return OutOfMemory; }
        g->outold = f.SelectObject(dc, dib);
        g->outdc = dc; g->outdib = dib; g->outbits = (BYTE *)bits; g->outw = b->w; g->outh = b->h;
    }
    size_t npix = (size_t)b->w * b->h;
    uint32_t *px = (uint32_t *)g->outbits;
    for (size_t i = 0; i < npix; i++) px[i] = 0x000d0b0cu;
    if (!tt_poke(out, g->outdc)) return InvalidParameter;
    gp_lock_.hold_dc(); __atomic_add_fetch(&b->busy, 1, __ATOMIC_ACQ_REL);
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipReleaseDC(GpGraphics *g, HDC dc)
{
    if (!g || !dc) return InvalidParameter;
    uintptr_t w = __atomic_load_n(&g->lockw, __ATOMIC_ACQUIRE);
    bool is_meta_dc = gp_has_meta(g) && meta_is_rec_dc(g, dc);
    if (!(w & 1) || (!is_meta_dc && (g->hdc ? dc != g->hdc : dc != g->outdc))) return InvalidParameter;
    /* take the lock over from GdipGetDC's thread (any thread may release) for the write-back */
    uintptr_t self = (uintptr_t)&gp::lock_tag;
    if (!__atomic_compare_exchange_n(&g->lockw, &w, self, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return ObjectBusy;
    gp::GraphicsLock held(g, gp::GraphicsLock::Adopt{});   /* its end releases the lock */
    if (g->hdc || is_meta_dc) return Ok;
    GpBitmap *b = g->bmp;
    GpStatus st = Ok;
    /* Only touch b->bits if GDI actually drew pixels different from the 0x0c0b0d sentinel */
    if (b->w == g->outw && b->h == g->outh) {
        size_t n = (size_t)g->outw * g->outh;
        bool drawn = false;
        for (size_t i = 0; i < n; i++) {
            const BYTE *p = g->outbits + i * 4;
            if (p[0] != 0x0c || p[1] != 0x0b || p[2] != 0x0d) { drawn = true; break; }
        }
        if (drawn) {
            size_t bytes = 0;
            wic_buf merged;
            if (b->w > 0x1fffffff || !wic_alloc_size(b->w, b->h, 4, &bytes) || !merged.alloc(bytes)) {   /* INT stride */
                st = OutOfMemory;
            } else {
                st = gp_bitmap_read(b, GpRect{ 0, 0, (INT)b->w, (INT)b->h }, pf_pbgra(), merged.p, (INT)b->w * 4);
                if (st == Ok) {
                    for (size_t i = 0; i < n; i++) {
                        const BYTE *p = g->outbits + i * 4;
                        if (p[0] != 0x0c || p[1] != 0x0b || p[2] != 0x0d) {
                            merged.p[i * 4 + 0] = p[0];
                            merged.p[i * 4 + 1] = p[1];
                            merged.p[i * 4 + 2] = p[2];
                            merged.p[i * 4 + 3] = 0xff;
                        }
                    }
                    st = gp_bitmap_write(b, GpRect{ 0, 0, (INT)b->w, (INT)b->h }, pf_pbgra(), merged.p, (INT)b->w * 4);
                }
            }
        }
    }
    /* Keep g->outdc alive across GdipReleaseDC so GDI state (e.g. ViewportOrg) persists across GdipGetDC calls */
    __atomic_sub_fetch(&b->busy, 1, __ATOMIC_ACQ_REL);
    return st;
}
static WINAPI GpStatus tt_GdipFlush(GpGraphics *g, INT) { if (!g) return InvalidParameter; GP_LOCK(g); gdi().GdiFlush(); return Ok; }

/* ---------------------------------------------------------------- state */
#define GP_GET(name, field) \
    static WINAPI GpStatus tt_Gdip##name(GpGraphics *g, INT *v) { if (!g || !v) return InvalidParameter; GP_LOCK(g); return tt_poke(v, g->st.field) ? Ok : InvalidParameter; }
GP_GET(GetInterpolationMode, interp)
GP_GET(GetSmoothingMode, smoothing)
GP_GET(GetCompositingMode, compositing)
GP_GET(GetCompositingQuality, comp_quality)
GP_GET(GetPixelOffsetMode, pixel_offset)
GP_GET(GetTextRenderingHint, text_hint)
GP_GET(GetPageUnit, page_unit)
static WINAPI GpStatus tt_GdipGetTextContrast(GpGraphics *g, UINT *v) { if (!g || !v) return InvalidParameter; GP_LOCK(g); return tt_poke(v, (UINT)g->st.text_contrast) ? Ok : InvalidParameter; }
static WINAPI __attribute__((noinline, cold)) void meta_rec_prop_cold(GpGraphics *g, WORD rec, WORD fl)
{
    if (meta_is_emfplus(g)) meta_rec_prop(g, rec, fl, nullptr, 0);
}
static WINAPI __attribute__((noinline, cold)) void meta_rec_origin_cold(GpGraphics *g, INT x, INT y)
{
    if (meta_is_emfplus(g)) { INT d[2] = { x, y }; meta_rec_prop(g, 0x401D, 0, d, 8); }
}
static WINAPI __attribute__((noinline, cold)) void meta_rec_page_transform_cold(GpGraphics *g)
{
    if (meta_is_emfplus(g)) meta_rec_page_transform(g, g->st.page_unit, g->st.page_scale);
}
static WINAPI __attribute__((noinline, cold)) void meta_rec_world_transform_cold(GpGraphics *g, WORD rec, INT order, const REAL *m, UINT cnt)
{
    if (meta_is_emfplus(g)) meta_rec_world_transform(g, rec, order, m, cnt);
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) void meta_rec_world_xy_cold(GpGraphics *g, WORD rec, INT order, REAL x, REAL y)
{
    if (meta_is_emfplus(g)) { REAL d[2] = { x, y }; meta_rec_world_transform(g, rec, order, d, 2); }
}
static WINAPI TT_NOSP GpStatus set_state(GpGraphics *g, INT v, INT lo, INT hi, INT *field, WORD rec_type = 0)
{
    GP_LOCK(g);   /* Windows: ObjectBusy before the value is checked */
    if (v < lo || v > hi) return InvalidParameter;
    bool changed = (*field != v);
    *field = v;
    if (__builtin_expect(changed && rec_type && gp_has_meta(g), 0)) {
        WORD fl = (rec_type == 0x401E) ? (WORD)((v << 1) | ((v == 2 || v >= 4) ? 1 : 0)) : (WORD)v;
        meta_rec_prop_cold(g, rec_type, fl);
    }
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetInterpolationMode(GpGraphics *g, INT v)
{
    if (!g) return InvalidParameter;
    /* Windows: Default and LowQuality are Bilinear, HighQuality is HighQualityBicubic */
    if (v == 0 || v == 1) v = 3; else if (v == 2) v = 7;
    return set_state(g, v, 3, 7, &g->st.interp, 0x4021);
}
static WINAPI TT_NOSP GpStatus tt_GdipSetSmoothingMode(GpGraphics *g, INT v) { if (!g) return InvalidParameter; return set_state(g, v, 0, 6, &g->st.smoothing, 0x401E); }
static WINAPI TT_NOSP GpStatus tt_GdipSetCompositingMode(GpGraphics *g, INT v) { if (!g) return InvalidParameter; return set_state(g, v, 0, 1, &g->st.compositing, 0x4023); }
static WINAPI TT_NOSP GpStatus tt_GdipSetCompositingQuality(GpGraphics *g, INT v) { if (!g) return InvalidParameter; return set_state(g, v, 0, 4, &g->st.comp_quality, 0x4024); }
static WINAPI TT_NOSP GpStatus tt_GdipSetPixelOffsetMode(GpGraphics *g, INT v) { if (!g) return InvalidParameter; return set_state(g, v, 0, 4, &g->st.pixel_offset, 0x4022); }
static WINAPI TT_NOSP GpStatus tt_GdipSetTextRenderingHint(GpGraphics *g, INT v) { if (!g) return InvalidParameter; return set_state(g, v, 0, 5, &g->st.text_hint, 0x401F); }
static WINAPI TT_NOSP GpStatus tt_GdipSetTextContrast(GpGraphics *g, UINT v)
{
    if (!g || v > 12) return InvalidParameter;
    GP_LOCK(g);
    if (g->st.text_contrast != (INT)v) { g->st.text_contrast = (INT)v; if (__builtin_expect(gp_has_meta(g), 0)) meta_rec_prop_cold(g, 0x4020, (WORD)v); }
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPageUnit(GpGraphics *g, INT v)
{
    if (!g) return InvalidParameter;
    GP_LOCK(g);   /* Windows: ObjectBusy before the value is checked */
    if (v < 1 || v > 6) return InvalidParameter;
    g->st.page_unit = v;
    if (__builtin_expect(gp_has_meta(g), 0)) meta_rec_page_transform_cold(g);
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPageScale(GpGraphics *g, REAL v)
{
    if (!g) return InvalidParameter;
    GP_LOCK(g);   /* Windows: ObjectBusy before the value is checked */
    if (!(v > 0) || v > 1e9f) return InvalidParameter;
    g->st.page_scale = v;
    if (__builtin_expect(gp_has_meta(g), 0)) meta_rec_page_transform_cold(g);
    return Ok;
}
static WINAPI GpStatus tt_GdipGetPageScale(GpGraphics *g, REAL *v) { if (!g || !v) return InvalidParameter; GP_LOCK(g); return tt_probe_poke_copy(v, &g->st.page_scale, sizeof(*v)) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGetDpiX(GpGraphics *g, REAL *v) { if (!g || !v) return InvalidParameter; GP_LOCK(g); return tt_probe_poke_copy(v, &g->dpix, sizeof(*v)) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGetDpiY(GpGraphics *g, REAL *v) { if (!g || !v) return InvalidParameter; GP_LOCK(g); return tt_probe_poke_copy(v, &g->dpiy, sizeof(*v)) ? Ok : InvalidParameter; }
static WINAPI TT_NOSP GpStatus tt_GdipSetRenderingOrigin(GpGraphics *g, INT x, INT y)
{
    if (!g) return InvalidParameter;
    GP_LOCK(g);
    if (g->st.origin_x != x || g->st.origin_y != y) {
        g->st.origin_x = x; g->st.origin_y = y;
        if (__builtin_expect(gp_has_meta(g), 0)) meta_rec_origin_cold(g, x, y);
    }
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetRenderingOrigin(GpGraphics *g, INT *x, INT *y)
{
    if (!g || !x || !y || !gp_mem_writable(x, sizeof(*x)) || !gp_mem_writable(y, sizeof(*y))) return InvalidParameter;
    INT ox = 0, oy = 0;
    { GP_LOCK(g); ox = g->st.origin_x; oy = g->st.origin_y; }
    if (!tt_poke(x, ox) || !tt_poke(y, oy)) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSaveGraphics(GpGraphics *g, UINT *state)
{
    if (!g || !state || !gp_mem_writable(state, sizeof(*state))) return InvalidParameter;
    UINT id = 0;
    {
        GP_LOCK(g);
        id = next_state_id();
        g->saved.push_back({ id, false, g->st });
        if (gp_has_meta(g) && meta_is_emfplus(g)) meta_rec_state(g, 0x4025, id, 0, nullptr, nullptr);
    }
    if (!tt_poke(state, id)) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipRestoreGraphics(GpGraphics *g, UINT state)
{
    if (!g) return InvalidParameter; GP_LOCK(g);
    for (size_t i = g->saved.size(); i-- > 0;)
        if (g->saved[i].id == state && !g->saved[i].container) {
            g->st = g->saved[i].st; g->saved.resize(i);
            if (gp_has_meta(g) && meta_is_emfplus(g)) meta_rec_state(g, 0x4026, state, 0, nullptr, nullptr);
            return Ok;
        }
    return Ok;   /* Windows: an unknown state, or a BeginContainer one, is ignored */
}

/* ---------------------------------------------------------------- transforms */
static WINAPI TT_NOSP GpStatus tt_GdipCreateMatrix(GpMatrix **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!gp_zero_out(out)) return InvalidParameter;
    GpMatrix *m = new (std::nothrow) GpMatrix();
    if (!m) return OutOfMemory;
    return gp_publish_obj(out, m, GP_KIND_MATRIX);
}
static WINAPI TT_NOSP GpStatus tt_GdipCreateMatrix2(REAL a, REAL b, REAL c, REAL d, REAL e, REAL f, GpMatrix **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!gp_zero_out(out)) return InvalidParameter;
    GpMatrix *m = new (std::nothrow) GpMatrix();
    if (!m) return OutOfMemory;
    m->m[0] = a; m->m[1] = b; m->m[2] = c; m->m[3] = d; m->m[4] = e; m->m[5] = f;
    return gp_publish_obj(out, m, GP_KIND_MATRIX);
}
static WINAPI TT_NOSP GpStatus tt_GdipCloneMatrix(GpMatrix *m, GpMatrix **out)
{
    if (!gp_zero_out(out)) return InvalidParameter;
    if (!gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    GpMatrix *c = new (std::nothrow) GpMatrix(*m);
    if (!c) return OutOfMemory;
    return gp_publish_obj(out, c, GP_KIND_MATRIX);
}
static WINAPI TT_NOSP GpStatus tt_GdipDeleteMatrix(GpMatrix *m) { if (!gp_unreg(m, GP_KIND_MATRIX)) return InvalidParameter; delete m; return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipGetMatrixElements(const GpMatrix *m, REAL *out)
{
    if (!m || !out) return InvalidParameter;
    if (!gp_valid(m, GP_KIND_MATRIX) || !gp_mem_writable(out, sizeof(m->m))) return InvalidParameter;
    if (!tt_poke_copy(out, m->m, sizeof(m->m))) return InvalidParameter;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetMatrixElements(GpMatrix *m, REAL a, REAL b, REAL c, REAL d, REAL e, REAL f)
{
    if (!gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    m->m[0] = a; m->m[1] = b; m->m[2] = c; m->m[3] = d; m->m[4] = e; m->m[5] = f;
    return Ok;
}
static bool order_ok(INT o) { return o == MatrixOrderPrepend || o == MatrixOrderAppend; }
static GpMatrix translation(REAL x, REAL y) { GpMatrix t; t.m[4] = x; t.m[5] = y; return t; }
static GpMatrix scaling(REAL x, REAL y) { GpMatrix t; t.m[0] = x; t.m[3] = y; return t; }
static GpMatrix rotation(REAL deg)
{
    GpMatrix t;
    double r = deg * M_PI / 180, c = cos(r), s = sin(r);
    if (fabs(c) < 1e-7) c = 0;
    if (fabs(s) < 1e-7) s = 0;
    t.m[0] = (REAL)c; t.m[1] = (REAL)s; t.m[2] = (REAL)-s; t.m[3] = (REAL)c;
    return t;
}
static WINAPI TT_NOSP GpStatus tt_GdipMultiplyMatrix(GpMatrix *m, const GpMatrix *m2, INT order)
{
    if (!m || !m2) return InvalidParameter;
    if (!gp_valid(m, GP_KIND_MATRIX) || !gp_valid(m2, GP_KIND_MATRIX)) return InvalidParameter;
    if (m == m2) return ObjectBusy;   /* Win11 26100: a matrix times itself is the object in use */
    if (!order_ok(order)) return InvalidParameter;
    apply(*m, *m2, order);
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipTranslateMatrix(GpMatrix *m, REAL x, REAL y, INT order) { if (!m || !order_ok(order) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter; apply(*m, translation(x, y), order); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipScaleMatrix(GpMatrix *m, REAL x, REAL y, INT order) { if (!m || !order_ok(order) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter; apply(*m, scaling(x, y), order); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipRotateMatrix(GpMatrix *m, REAL a, INT order) { if (!m || !order_ok(order) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter; apply(*m, rotation(a), order); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipInvertMatrix(GpMatrix *m)
{
    if (!gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    GpMatrix r;
    if (!invert(*m, r)) return InvalidParameter;
    *m = r;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipIsMatrixIdentity(const GpMatrix *m, BOOL *r)
{
    if (!m || !r) return InvalidParameter;
    if (!gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter;
    return tt_poke(r, (BOOL)(is_identity(*m) ? TRUE : FALSE)) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipTransformMatrixPoints(const GpMatrix *m, GpPointF *pts, INT n)
{
    if (!m || !pts || n <= 0) return InvalidParameter;
    if (!gp_valid(m, GP_KIND_MATRIX) || !gp_probe_write_array(pts, (size_t)n, sizeof(*pts))) return InvalidParameter;
    for (INT i = 0; i < n; i++) pts[i] = xf(*m, pts[i].X, pts[i].Y);
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetWorldTransform(GpGraphics *g, const GpMatrix *m) { if (!g || !m) return InvalidParameter; GP_LOCK(g); g->st.world = *m; if (__builtin_expect(gp_has_meta(g), 0)) meta_rec_world_transform_cold(g, 0x402A, 0, m->m, 6); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipGetWorldTransform(GpGraphics *g, GpMatrix *m) { if (!g || !m) return InvalidParameter; GP_LOCK(g); *m = g->st.world; return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipResetWorldTransform(GpGraphics *g) { if (!g) return InvalidParameter; GP_LOCK(g); g->st.world = GpMatrix(); if (__builtin_expect(gp_has_meta(g), 0)) meta_rec_world_transform_cold(g, 0x402B, 0, nullptr, 0); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipTranslateWorldTransform(GpGraphics *g, REAL x, REAL y, INT order) { if (!g || !order_ok(order)) return InvalidParameter; GP_LOCK(g); apply(g->st.world, translation(x, y), order); if (__builtin_expect(gp_has_meta(g), 0)) meta_rec_world_xy_cold(g, 0x402D, order, x, y); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipScaleWorldTransform(GpGraphics *g, REAL x, REAL y, INT order) { if (!g || !order_ok(order)) return InvalidParameter; GP_LOCK(g); apply(g->st.world, scaling(x, y), order); if (__builtin_expect(gp_has_meta(g), 0)) meta_rec_world_xy_cold(g, 0x402E, order, x, y); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipRotateWorldTransform(GpGraphics *g, REAL a, INT order) { if (!g || !order_ok(order)) return InvalidParameter; GP_LOCK(g); apply(g->st.world, rotation(a), order); if (gp_has_meta(g) && meta_is_emfplus(g)) meta_rec_world_transform(g, 0x402F, order, &a, 1); return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipMultiplyWorldTransform(GpGraphics *g, const GpMatrix *m, INT order) { if (!m) return Ok; if (!g || !order_ok(order) || !gp_valid(m, GP_KIND_MATRIX)) return InvalidParameter; GP_LOCK(g); apply(g->st.world, *m, order); if (__builtin_expect(gp_has_meta(g), 0)) meta_rec_world_transform_cold(g, 0x402C, order, m->m, 6); return Ok; }

/* ---------------------------------------------------------------- brushes and pens */
static WINAPI TT_NOSP GpStatus tt_GdipCreateSolidFill(ARGB c, GpBrush **out) { if (!gp_initialized()) return GdiplusNotInitialized; if (!gp_zero_out(out)) return InvalidParameter; GpBrush *b = new (std::nothrow) GpBrush(); if (!b) return OutOfMemory; b->color = c; return gp_publish_obj(out, b, GP_KIND_BRUSH); }
static WINAPI GpStatus tt_GdipGetSolidFillColor(GpBrush *b, ARGB *c) { if (!b || !c || b->type != BrushTypeSolidColor) return InvalidParameter; return tt_poke(c, b->color) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetSolidFillColor(GpBrush *b, ARGB c) { if (!b || b->type != BrushTypeSolidColor) return InvalidParameter; b->color = c; return Ok; }
static WINAPI GpStatus tt_GdipGetBrushType(GpBrush *b, INT *t) { if (!b || !t) return InvalidParameter; return tt_poke(t, b->type) ? Ok : InvalidParameter; }
static WINAPI TT_NOSP GpStatus tt_GdipCloneBrush(GpBrush *b, GpBrush **out) { if (!gp_zero_out(out)) return InvalidParameter; if (!gp_valid(b, GP_KIND_BRUSH)) return InvalidParameter; GpBrush *n = new (std::nothrow) GpBrush(*b); if (!n) return OutOfMemory; return gp_publish_obj(out, n, GP_KIND_BRUSH); }
static WINAPI TT_NOSP GpStatus tt_GdipDeleteBrush(GpBrush *b) { if (!gp_unreg(b, GP_KIND_BRUSH)) return InvalidParameter; delete b; return Ok; }
/* Windows' line brush model (Wine's tests): the gradient runs across rect.Width in gradient space; xform rotates and
 * scales it about the rect's centre onto the start -> end line */
static void line_transform(GpBrush *b, const GpPointF &a, const GpPointF &e)
{
    REAL cx = b->rect.X + b->rect.Width / 2, cy = b->rect.Y + b->rect.Height / 2;
    REAL dx = e.X - a.X, dy = e.Y - a.Y, h = sqrtf(dx * dx + dy * dy);
    if (h == 0) return;
    REAL c = dx / h, sn = dy / h;
    REAL wr = (fabsf(c) * b->rect.Width + fabsf(sn) * b->rect.Height) / b->rect.Width;
    REAL hr = (fabsf(sn) * b->rect.Width + fabsf(c) * b->rect.Height) / b->rect.Height;
    GpMatrix m = translation(-cx, -cy);
    m = mul(m, scaling(wr, hr));
    GpMatrix rot; rot.m[0] = c; rot.m[1] = sn; rot.m[2] = -sn; rot.m[3] = c;
    m = mul(m, rot);
    b->xform = mul(m, translation(cx, cy));
}
static GpBrush *new_line_brush(const GpRectF &r, ARGB c1, ARGB c2, INT wrap)
{
    GpBrush *b = new (std::nothrow) GpBrush();
    if (!b) return nullptr;
    b->type = BrushTypeLinearGradient; b->rect = r; b->color = c1; b->color2 = c2; b->wrap = wrap;
    gp_obj_reg(b, GP_KIND_BRUSH);
    return b;
}
static WINAPI GpStatus tt_GdipCreateLineBrush(const GpPointF *p1, const GpPointF *p2, ARGB c1, ARGB c2, INT wrap, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!p1 || !p2 || !out || !gp_mem_writable(out, sizeof(*out)) || wrap == WrapModeClamp) return InvalidParameter;   /* Windows: a gradient brush cannot clamp */
    if (p1->X == p2->X && p1->Y == p2->Y) return OutOfMemory;   /* Windows */
    GpRectF r = { std::min(p1->X, p2->X), std::min(p1->Y, p2->Y), fabsf(p1->X - p2->X), fabsf(p1->Y - p2->Y) };
    if (r.Width == 0) { r.X -= r.Height / 2; r.Width = r.Height; }
    else if (r.Height == 0) { r.Y -= r.Width / 2; r.Height = r.Width; }
    GpBrush *b = new_line_brush(r, c1, c2, wrap);
    if (!b) return OutOfMemory;
    line_transform(b, *p1, *p2);
    if (!tt_probe_poke_copy(out, &b, sizeof b)) { gp_obj_unreg(b, GP_KIND_BRUSH); delete b; return InvalidParameter; }
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipCreateLineBrushI(const GpPoint *p1, const GpPoint *p2, ARGB c1, ARGB c2, INT wrap, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!p1 || !p2) return InvalidParameter;
    GpPointF a = { (REAL)p1->X, (REAL)p1->Y }, b = { (REAL)p2->X, (REAL)p2->Y };
    return tt_GdipCreateLineBrush(&a, &b, c1, c2, wrap, out);
}
static WINAPI GpStatus tt_GdipCreateLineBrushFromRectWithAngle(const GpRectF *r, ARGB c1, ARGB c2, REAL angle, BOOL scalable, INT wrap, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!r || !out || !gp_mem_writable(out, sizeof(*out)) || wrap == WrapModeClamp) return InvalidParameter;   /* Windows: only WrapModeClamp is rejected */
    if (!r->Width || !r->Height) return OutOfMemory;
    double a = fmod(angle, 360);
    if (a < 0) a += 360;
    if (scalable) {
        /* the angle of the rect's diagonal scales with its aspect ratio */
        double add = 0;
        while (a >= 90) { a -= 180; add += M_PI; }
        a = a != 90 && a != -90 ? atan((double)r->Width / r->Height * tan(a * M_PI / 180)) : a * M_PI / 180;
        a += add;
    } else a = a * M_PI / 180;
    REAL sa = (REAL)sin(a), ca = (REAL)cos(a), sc = sa * ca;
    REAL fx = r->X + r->Width, fy = r->Y + r->Height;
    GpPointF st, en;
    if (a == 0) { st = { std::min(r->X, fx), r->Y }; en = { std::max(r->X, fx), r->Y }; }
    else if (sc >= 0) { st = { std::min(r->X, fx), std::min(r->Y, fy) }; en = { std::max(r->X, fx), std::max(r->Y, fy) }; }
    else { st = { std::max(r->X, fx), std::min(r->Y, fy) }; en = { std::min(r->X, fx), std::max(r->Y, fy) }; }
    GpBrush *b = new_line_brush(*r, c1, c2, wrap);
    if (!b) return OutOfMemory;
    if (a != 0) {
        REAL ex, ey;
        if (sc >= 0) { ex = r->Height * sc + r->Width * ca * ca; ey = r->Height * sa * sa + r->Width * sc; }
        else { ex = r->Width * sa * sa + r->Height * sc; ey = -r->Width * sc + r->Height * sa * sa; }
        if (sa >= 0) en = { r->X + ex, r->Y + ey };
        else { en = st; st = { r->X + ex, r->Y + ey }; }
        line_transform(b, st, en);
    }
    if (!tt_probe_poke_copy(out, &b, sizeof b)) { gp_obj_unreg(b, GP_KIND_BRUSH); delete b; return InvalidParameter; }
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipCreateLineBrushFromRectWithAngleI(const GpRect *r, ARGB c1, ARGB c2, REAL angle, BOOL scalable, INT wrap, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!r) return InvalidParameter;
    GpRectF f = { (REAL)r->X, (REAL)r->Y, (REAL)r->Width, (REAL)r->Height };
    return tt_GdipCreateLineBrushFromRectWithAngle(&f, c1, c2, angle, scalable, wrap, out);
}
/* LinearGradientMode: Horizontal 0, Vertical 1, ForwardDiagonal 2, BackwardDiagonal 3 */
static WINAPI TT_NOSP GpStatus tt_GdipCreateLineBrushFromRect(const GpRectF *r, ARGB c1, ARGB c2, INT mode, INT wrap, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!r || !out || mode < 0 || mode > 3) return InvalidParameter;
    static const REAL angles[4] = { 0, 90, 45, 135 };
    return tt_GdipCreateLineBrushFromRectWithAngle(r, c1, c2, angles[mode], TRUE, wrap, out);
}
static WINAPI TT_NOSP GpStatus tt_GdipCreateLineBrushFromRectI(const GpRect *r, ARGB c1, ARGB c2, INT mode, INT wrap, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!r) return InvalidParameter;
    GpRectF f = { (REAL)r->X, (REAL)r->Y, (REAL)r->Width, (REAL)r->Height };
    return tt_GdipCreateLineBrushFromRect(&f, c1, c2, mode, wrap, out);
}
static WINAPI TT_NOSP GpStatus tt_GdipGetLineColors(GpBrush *b, ARGB *c)
{
    if (!b || !c || b->type != BrushTypeLinearGradient || !gp_mem_writable(c, 2 * sizeof(*c))) return InvalidParameter;
    ARGB cols[2] = { b->color, b->color2 };
    if (!tt_poke_copy(c, cols, sizeof(cols))) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetLineColors(GpBrush *b, ARGB c1, ARGB c2)
{
    if (!b || b->type != BrushTypeLinearGradient) return InvalidParameter;
    b->color = c1; b->color2 = c2;
    return Ok;
}

/* hatch brushes: an 8x8 pattern in device pixels from the rendering origin (no world transform) */
static WINAPI GpStatus tt_GdipCreateHatchBrush(INT style, ARGB fore, ARGB back, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (style < HatchStyleMin || style > HatchStyleMax || !gp_zero_out(out)) return InvalidParameter;
    GpBrush *b = new (std::nothrow) GpBrush();
    if (!b) return OutOfMemory;
    b->type = BrushTypeHatchFill; b->hatch = style; b->color = fore; b->color2 = back;
    return gp_publish_obj(out, b, GP_KIND_BRUSH);
}
static WINAPI GpStatus tt_GdipGetHatchStyle(GpBrush *b, INT *v) { if (!b || !v || b->type != BrushTypeHatchFill) return InvalidParameter; return tt_poke(v, b->hatch) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGetHatchForegroundColor(GpBrush *b, ARGB *c) { if (!b || !c || b->type != BrushTypeHatchFill) return InvalidParameter; return tt_poke(c, b->color) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGetHatchBackgroundColor(GpBrush *b, ARGB *c) { if (!b || !c || b->type != BrushTypeHatchFill) return InvalidParameter; return tt_poke(c, b->color2) ? Ok : InvalidParameter; }

static bool pen_unit_ok(INT u) { return u >= UnitWorld && u <= UnitMillimeter && u != UnitDisplay; }
static WINAPI GpStatus tt_GdipCreatePen1(ARGB c, REAL w, INT unit, GpPen **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!pen_unit_ok(unit) || !gp_zero_out(out)) return InvalidParameter;
    GpPen *p = new (std::nothrow) GpPen();
    if (!p) return OutOfMemory;
    p->width = w < 0.0f ? 1.0f : w; p->unit = unit; p->brush.color = c;
    return gp_publish_obj(out, p, GP_KIND_PEN);
}
static WINAPI GpStatus tt_GdipCreatePen2(GpBrush *b, REAL w, INT unit, GpPen **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!b || !pen_unit_ok(unit) || !gp_zero_out(out)) return InvalidParameter;
    GpPen *p = new (std::nothrow) GpPen();
    if (!p) return OutOfMemory;
    p->width = w < 0.0f ? 1.0f : w; p->unit = unit; p->brush = *b;
    return gp_publish_obj(out, p, GP_KIND_PEN);
}
static WINAPI TT_NOSP GpStatus tt_GdipClonePen(GpPen *p, GpPen **out)
{
    if (!gp_zero_out(out)) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN)) return InvalidParameter;
    GpPen *c = new (std::nothrow) GpPen(*p);
    if (!c) return OutOfMemory;
    return gp_publish_obj(out, c, GP_KIND_PEN);
}
static WINAPI TT_NOSP GpStatus tt_GdipDeletePen(GpPen *p) { if (!gp_unreg(p, GP_KIND_PEN)) return InvalidParameter; delete p; return Ok; }
static WINAPI GpStatus tt_GdipGetPenWidth(GpPen *p, REAL *w) { if (!p || !w) return InvalidParameter; return tt_probe_poke_copy(w, &p->width, sizeof(*w)) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetPenWidth(GpPen *p, REAL w) { if (!p) return InvalidParameter; p->width = w; return Ok; }
static WINAPI GpStatus tt_GdipGetPenUnit(GpPen *p, INT *u) { if (!p || !u) return InvalidParameter; return tt_poke(u, p->unit) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGetPenColor(GpPen *p, ARGB *c) { if (!p || !c) return InvalidParameter; if (p->brush.type != BrushTypeSolidColor) return NotImplemented; return tt_poke(c, p->brush.color) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetPenColor(GpPen *p, ARGB c) { if (!p) return InvalidParameter; if (p->brush.type != BrushTypeSolidColor) return NotImplemented; p->brush.color = c; return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipSetPenBrushFill(GpPen *p, GpBrush *b) { if (!p || !b || !gp_valid(p, GP_KIND_PEN) || !gp_valid(b, GP_KIND_BRUSH)) return InvalidParameter; p->brush = *b; return Ok; }
static WINAPI GpStatus tt_GdipSetPenDashStyle(GpPen *p, INT s)
{
    if (!p) return InvalidParameter;
    p->dash_style = s;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetPenDashStyle(GpPen *p, INT *s) { if (!p || !s) return InvalidParameter; return tt_poke(s, p->dash_style) ? Ok : InvalidParameter; }
/* the pattern GetPenDashArray reports: the style's, the custom one, nothing for solid */
static size_t pen_dashes(const GpPen *p, const REAL **out)
{
    static const REAL dash[] = { 3, 1 }, dot[] = { 1, 1 }, dashdot[] = { 3, 1, 1, 1 }, dashdotdot[] = { 3, 1, 1, 1, 1, 1 };
    switch (p->dash_style) {
    case DashStyleDash: *out = dash; return 2;
    case DashStyleDot: *out = dot; return 2;
    case DashStyleDashDot: *out = dashdot; return 4;
    case DashStyleDashDotDot: *out = dashdotdot; return 6;
    case DashStyleCustom: *out = p->custom_dash.data(); return p->custom_dash.size();
    default: *out = nullptr; return 0;
    }
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPenDashArray(GpPen *p, const REAL *d, INT n)
{
    if (!p || !d || n <= 0) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN)) return InvalidParameter;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(*d), &bytes) || bytes > UINT32_MAX) return OutOfMemory;
    if (!gp_probe_read_array(d, (size_t)n, sizeof(*d))) return InvalidParameter;
    if (!tt::try_alloc_probe(bytes)) return OutOfMemory;
    std::vector<REAL> snap((size_t)n);
    if (!tt_peek_copy(snap.data(), d, bytes)) return InvalidParameter;
    for (INT i = 0; i < n; i++) if (!(snap[i] > 0) || !isfinite(snap[i])) return InvalidParameter;   /* Windows: 0 and negative entries */
    p->custom_dash.swap(snap);
    p->dash_style = DashStyleCustom;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetPenDashCount(GpPen *p, INT *n)
{
    if (!p || !n) return InvalidParameter;
    const REAL *d;
    return tt_poke(n, (INT)pen_dashes(p, &d)) ? Ok : InvalidParameter;
}
/* Windows: fewer entries than the pattern has are copied (Ok), more are InvalidParameter */
static WINAPI TT_NOSP GpStatus tt_GdipGetPenDashArray(GpPen *p, REAL *d, INT n)
{
    if (!p || !d || n < 0) return InvalidParameter;
    const REAL *src;
    size_t have = pen_dashes(p, &src);
    if ((size_t)n > have) return InvalidParameter;
    if (n && (!gp_probe_write_array(d, (size_t)n, sizeof(*d)) || !tt_poke_copy(d, src, (size_t)n * sizeof(*d))))
        return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetPenDashOffset(GpPen *p, REAL o) { if (!p || !isfinite(o)) return InvalidParameter; p->dash_offset = o; return Ok; }
static WINAPI GpStatus tt_GdipGetPenDashOffset(GpPen *p, REAL *o) { if (!p || !o) return InvalidParameter; return tt_probe_poke_copy(o, &p->dash_offset, sizeof(*o)) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetPenDashCap197819(GpPen *p, INT c)
{
    if (!p) return InvalidParameter;
    if (c != DashCapFlat && c != DashCapRound && c != DashCapTriangle) return InvalidParameter;
    p->dash_cap = c;
    return Ok;
}
static WINAPI GpStatus tt_GdipGetPenDashCap197819(GpPen *p, INT *c) { if (!p || !c) return InvalidParameter; return tt_poke(c, p->dash_cap) ? Ok : InvalidParameter; }

/* ---------------------------------------------------------------- line caps, joins and custom caps */
static bool cap_ok(INT c) { return (c >= LineCapFlat && c <= LineCapTriangle) || (c >= LineCapNoAnchor && c <= LineCapArrowAnchor) || c == LineCapCustom; }
static bool basic_cap(INT c) { return c >= LineCapFlat && c <= LineCapTriangle; }
static bool join_ok(INT j) { return j >= LineJoinMiter && j <= LineJoinMiterClipped; }
static WINAPI GpStatus tt_GdipSetPenLineCap197819(GpPen *p, INT start, INT end, INT dash)
{
    if (!p || !cap_ok(start) || !cap_ok(end) || (dash != DashCapFlat && dash != DashCapRound && dash != DashCapTriangle)) return InvalidParameter;
    p->start_cap = start; p->end_cap = end; p->dash_cap = dash;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetPenStartCap(GpPen *p, INT c) { if (!p) return InvalidParameter; p->start_cap = c; return Ok; }
static WINAPI GpStatus tt_GdipSetPenEndCap(GpPen *p, INT c) { if (!p) return InvalidParameter; p->end_cap = c; return Ok; }
static WINAPI GpStatus tt_GdipGetPenStartCap(GpPen *p, INT *c) { if (!p || !c) return InvalidParameter; return tt_poke(c, p->start_cap) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGetPenEndCap(GpPen *p, INT *c) { if (!p || !c) return InvalidParameter; return tt_poke(c, p->end_cap) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetPenLineJoin(GpPen *p, INT j) { if (!p) return InvalidParameter; p->join = j; return Ok; }
static WINAPI GpStatus tt_GdipGetPenLineJoin(GpPen *p, INT *j) { if (!p || !j) return InvalidParameter; return tt_poke(j, p->join) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetPenMiterLimit(GpPen *p, REAL v)
{
    if (!p || isnan(v)) return InvalidParameter;
    p->miter_limit = v < 1 ? 1 : v;   /* Windows' docs: a limit below 1 is 1 */
    return Ok;
}
static WINAPI GpStatus tt_GdipGetPenMiterLimit(GpPen *p, REAL *v) { if (!p || !v) return InvalidParameter; return tt_probe_poke_copy(v, &p->miter_limit, sizeof(*v)) ? Ok : InvalidParameter; }
static WINAPI TT_NOSP GpStatus tt_GdipSetPenCustomStartCap(GpPen *p, GpCustomLineCap *c)
{
    if (!p || !c) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN) || !gp_valid(c, GP_KIND_CAP)) return InvalidParameter;
    auto cap = tt::try_make_shared<const GpCustomLineCap>(*c);   /* the pen's own copy */
    if (!cap) return OutOfMemory;
    p->custom_start = std::move(cap);
    p->start_cap = LineCapCustom;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetPenCustomEndCap(GpPen *p, GpCustomLineCap *c)
{
    if (!p || !c) return InvalidParameter;
    if (!gp_valid(p, GP_KIND_PEN) || !gp_valid(c, GP_KIND_CAP)) return InvalidParameter;
    auto cap = tt::try_make_shared<const GpCustomLineCap>(*c);
    if (!cap) return OutOfMemory;
    p->custom_end = std::move(cap);
    p->end_cap = LineCapCustom;
    return Ok;
}
static WINAPI TT_NOSP GpStatus get_custom(const std::shared_ptr<const GpCustomLineCap> &have, GpCustomLineCap **out)
{
    if (!gp_zero_out(out)) return InvalidParameter;
    if (!have) return Ok;
    GpCustomLineCap *c = new (std::nothrow) GpCustomLineCap(*have);
    if (!c) return OutOfMemory;
    return gp_publish_obj(out, c, GP_KIND_CAP);
}
static WINAPI TT_NOSP GpStatus tt_GdipGetPenCustomStartCap(GpPen *p, GpCustomLineCap **c) { if (!p || !c || !gp_valid(p, GP_KIND_PEN)) return InvalidParameter; return get_custom(p->custom_start, c); }
static WINAPI TT_NOSP GpStatus tt_GdipGetPenCustomEndCap(GpPen *p, GpCustomLineCap **c) { if (!p || !c || !gp_valid(p, GP_KIND_PEN)) return InvalidParameter; return get_custom(p->custom_end, c); }
static WINAPI TT_NOSP GpStatus tt_GdipCreateCustomLineCap(GpPath *fill, GpPath *stroke, INT base, REAL inset, GpCustomLineCap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if ((!fill && !stroke) || (fill && !gp_valid(fill, GP_KIND_PATH)) || (stroke && !gp_valid(stroke, GP_KIND_PATH)) || (!basic_cap(base) && base != LineCapCustom) || !isfinite(inset) || !gp_zero_out(out)) return InvalidParameter;
    if (!stroke && fill && !fill->pts.empty()) {
        REAL minx = fill->pts[0].X, maxx = fill->pts[0].X;
        for (const GpPointF &pt : fill->pts) {
            if (pt.X < minx) minx = pt.X;
            if (pt.X > maxx) maxx = pt.X;
        }
        if (minx > 0.0f || maxx < 0.0f) return NotImplemented;
    }
    GpCustomLineCap *c = new (std::nothrow) GpCustomLineCap();
    if (!c) return OutOfMemory;
    if (stroke) {
        c->stroke = tt::try_make_shared<const GpPath>(*stroke);
        if (!c->stroke) { delete c; return OutOfMemory; }
    } else {
        c->fill = tt::try_make_shared<const GpPath>(*fill);
        if (!c->fill) { delete c; return OutOfMemory; }
    }
    c->base_cap = basic_cap(base) ? base : LineCapFlat; c->base_inset = inset;
    return gp_publish_obj(out, c, GP_KIND_CAP);
}
static WINAPI TT_NOSP GpStatus tt_GdipDeleteCustomLineCap(GpCustomLineCap *c) { if (!gp_unreg(c, GP_KIND_CAP)) return InvalidParameter; delete c; return Ok; }
static WINAPI TT_NOSP GpStatus tt_GdipCloneCustomLineCap(GpCustomLineCap *c, GpCustomLineCap **out)
{
    if (!gp_zero_out(out)) return InvalidParameter;
    if (!gp_valid(c, GP_KIND_CAP)) return InvalidParameter;
    GpCustomLineCap *n = new (std::nothrow) GpCustomLineCap(*c);
    if (!n) return OutOfMemory;
    return gp_publish_obj(out, n, GP_KIND_CAP);
}
static WINAPI GpStatus tt_GdipGetCustomLineCapType(GpCustomLineCap *c, INT *t) { if (!c || !t) return InvalidParameter; return tt_poke(t, c->type) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetCustomLineCapStrokeCaps(GpCustomLineCap *c, INT start, INT end)
{
    if (!c || !basic_cap(start) || !basic_cap(end)) return InvalidParameter;
    c->stroke_start = start; c->stroke_end = end;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetCustomLineCapStrokeCaps(GpCustomLineCap *c, INT *start, INT *end)
{
    if (!c || !start || !end || !gp_mem_writable(start, sizeof(*start)) || !gp_mem_writable(end, sizeof(*end))) return InvalidParameter;
    if (!tt_poke(start, c->stroke_start) || !tt_poke(end, c->stroke_end)) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetCustomLineCapStrokeJoin(GpCustomLineCap *c, INT j) { if (!c || !join_ok(j)) return InvalidParameter; c->stroke_join = j; return Ok; }
static WINAPI GpStatus tt_GdipGetCustomLineCapStrokeJoin(GpCustomLineCap *c, INT *j) { if (!c || !j) return InvalidParameter; return tt_poke(j, c->stroke_join) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetCustomLineCapBaseCap(GpCustomLineCap *c, INT b) { if (!c || !basic_cap(b)) return InvalidParameter; c->base_cap = b; return Ok; }
static WINAPI GpStatus tt_GdipGetCustomLineCapBaseCap(GpCustomLineCap *c, INT *b) { if (!c || !b) return InvalidParameter; return tt_poke(b, c->base_cap) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetCustomLineCapBaseInset(GpCustomLineCap *c, REAL v) { if (!c || !isfinite(v)) return InvalidParameter; c->base_inset = v; return Ok; }
static WINAPI GpStatus tt_GdipGetCustomLineCapBaseInset(GpCustomLineCap *c, REAL *v) { if (!c || !v) return InvalidParameter; return tt_probe_poke_copy(v, &c->base_inset, sizeof(*v)) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetCustomLineCapWidthScale(GpCustomLineCap *c, REAL v) { if (!c || !isfinite(v)) return InvalidParameter; c->width_scale = v; return Ok; }
static WINAPI GpStatus tt_GdipGetCustomLineCapWidthScale(GpCustomLineCap *c, REAL *v) { if (!c || !v) return InvalidParameter; return tt_probe_poke_copy(v, &c->width_scale, sizeof(*v)) ? Ok : InvalidParameter; }
/* an adjustable arrow: its tip on the end point, height and width in pen widths. The line stops where the arrow is
 * one pen wide (inset height / width), under a filled arrow, and ends in a triangle there (Windows' base cap). */
static void arrow_update(GpCustomLineCap *c) { c->base_inset = c->arrow_w != 0 ? c->arrow_h / c->arrow_w : 0; }
static WINAPI GpStatus tt_GdipCreateAdjustableArrowCap(REAL h, REAL w, BOOL fill, GpCustomLineCap **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!isfinite(h) || !isfinite(w) || !gp_zero_out(out)) return InvalidParameter;
    GpCustomLineCap *c = new (std::nothrow) GpCustomLineCap();
    if (!c) return OutOfMemory;
    c->type = CustomLineCapTypeAdjustableArrow;
    c->base_cap = LineCapTriangle;
    c->arrow_h = h; c->arrow_w = w; c->arrow_fill = fill != FALSE;
    arrow_update(c);
    return gp_publish_obj(out, c, GP_KIND_CAP);
}
static GpCustomLineCap *arrow(GpCustomLineCap *c) { return c && c->type == CustomLineCapTypeAdjustableArrow ? c : nullptr; }
static WINAPI GpStatus tt_GdipSetAdjustableArrowCapHeight(GpCustomLineCap *c, REAL v) { if (!arrow(c) || !isfinite(v)) return InvalidParameter; c->arrow_h = v; arrow_update(c); return Ok; }
static WINAPI GpStatus tt_GdipGetAdjustableArrowCapHeight(GpCustomLineCap *c, REAL *v) { if (!arrow(c) || !v) return InvalidParameter; return tt_probe_poke_copy(v, &c->arrow_h, sizeof(*v)) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetAdjustableArrowCapWidth(GpCustomLineCap *c, REAL v) { if (!arrow(c) || !isfinite(v)) return InvalidParameter; c->arrow_w = v; arrow_update(c); return Ok; }
static WINAPI GpStatus tt_GdipGetAdjustableArrowCapWidth(GpCustomLineCap *c, REAL *v) { if (!arrow(c) || !v) return InvalidParameter; return tt_probe_poke_copy(v, &c->arrow_w, sizeof(*v)) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetAdjustableArrowCapMiddleInset(GpCustomLineCap *c, REAL v) { if (!arrow(c) || !isfinite(v)) return InvalidParameter; c->arrow_mid = v; return Ok; }
static WINAPI GpStatus tt_GdipGetAdjustableArrowCapMiddleInset(GpCustomLineCap *c, REAL *v) { if (!arrow(c) || !v) return InvalidParameter; return tt_probe_poke_copy(v, &c->arrow_mid, sizeof(*v)) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetAdjustableArrowCapFillState(GpCustomLineCap *c, BOOL f) { if (!arrow(c)) return InvalidParameter; c->arrow_fill = f != FALSE; return Ok; }
static WINAPI GpStatus tt_GdipGetAdjustableArrowCapFillState(GpCustomLineCap *c, BOOL *f) { if (!arrow(c) || !f) return InvalidParameter; return tt_poke(f, (BOOL)c->arrow_fill) ? Ok : InvalidParameter; }

/* ---------------------------------------------------------------- fills and outlines */
static GpStatus check(GpGraphics *g, const void *obj) { return g && obj ? Ok : InvalidParameter; }
static WINAPI TT_NOSP GpStatus tt_GdipGraphicsClear(GpGraphics *g, ARGB c)
{
    if (!g) return InvalidParameter;
    GP_LOCK(g);
    if (gp_has_meta(g) && meta_is_recording(g)) { meta_rec_clear(g, c); return Ok; }
    INT x0 = -100000000, y0 = -100000000, x1 = 100000000, y1 = 100000000;
    if (!g->bmp) {
        INT tr[4];
        if (!target_rect(g, tr)) return Ok;
        x0 = tr[0]; y0 = tr[1]; x1 = tr[2]; y1 = tr[3];
    }
    ClipCursor cc;
    if (!clip_rect(g, x0, y0, x1, y1, &cc)) return Ok;
    Surf s;
    GpStatus st = surf_begin(g, x0, y0, x1, y1, s, cc.b == nullptr);
    if (st != Ok) return st;
    uint32_t p = premul(c);
    for (INT y = 0; y < s.h; y++) {
        tt::may_end();
        uint32_t *r = (uint32_t *)(s.p + (intptr_t)y * s.stride);
        cc.row(y + y0, x0, x1, [&](INT ra, INT rb) { for (INT x = ra - x0; x < rb - x0; x++) r[x] = p; });
    }
    return surf_end(g, s);
}
/* Axis-aligned rectangle fast path: bit-for-bit identical coverage to fill_polys(),
 * zero heap std::vector allocations, direct span blit for solid & texture/gradient/hatch brushes,
 * and single surf_begin/surf_end batch for GdipFillRectangles(I). */
static inline int solid_axis_rect_px(const GpMatrix &dm, REAL sh, bool aa, REAL x, REAL y, REAL w, REAL h, INT out[4])
{
    if (w <= 0 || h <= 0) { out[0] = out[1] = out[2] = out[3] = 0; return 1; }
    REAL rx0 = x * dm.m[0] + dm.m[4], rx1 = (x + w) * dm.m[0] + dm.m[4];
    REAL ry0 = y * dm.m[3] + dm.m[5], ry1 = (y + h) * dm.m[3] + dm.m[5];
    if (!isfinite(rx0) || !isfinite(rx1) || !isfinite(ry0) || !isfinite(ry1)) return -1;
    if (rx0 > rx1) std::swap(rx0, rx1);
    if (ry0 > ry1) std::swap(ry0, ry1);
    REAL fx0 = rx0 + sh, fx1 = rx1 + sh, fy0 = ry0 + sh, fy1 = ry1 + sh;
    if (!isfinite(fx0) || !isfinite(fx1) || !isfinite(fy0) || !isfinite(fy1)) return -1;
    auto clamp_f = [](REAL v) { return !(v > -1e8f) ? -1e8f : v > 1e8f ? 1e8f : v; };
    if (aa) {
        if (fx0 < -1e8f || fx1 > 1e8f || fy0 < -1e8f || fy1 > 1e8f) return 0;
        if (fx0 != floorf(fx0) || fx1 != floorf(fx1) || fy0 != floorf(fy0) || fy1 != floorf(fy1)) return 0;
        out[0] = (INT)fx0; out[1] = (INT)fy0; out[2] = (INT)fx1; out[3] = (INT)fy1;
        return 1;
    }
    out[0] = ceil_i(clamp_f(fx0 - 0.5f));
    out[1] = ceil_i(clamp_f(fy0 - 0.5f));
    out[2] = ceil_i(clamp_f(fx1 - 0.5f));
    out[3] = ceil_i(clamp_f(fy1 - 0.5f));
    return 1;
}
static inline void fill_solid_span_rect(const Surf &s, ClipCursor &cc, INT x0, INT y0, INT x1, INT y1, uint32_t sp, bool copy)
{
    bool opaque = copy || (sp >> 24) == 255u;
    for (INT y = y0; y < y1; y++) {
        tt::may_end();
        BYTE *row = s.p + (intptr_t)(y - s.y0) * s.stride;
        cc.row(y, x0, x1, [&](INT ra, INT rb) {
            if (opaque) {
                uint32_t *dst = (uint32_t *)row;
                for (INT px = ra - s.x0; px < rb - s.x0; px++) dst[px] = sp;
            } else {
                for (INT px = ra - s.x0; px < rb - s.x0; px++) blend(row + (size_t)px * 4, sp, 256, false);
            }
        });
    }
}
static inline void fill_paint_span_rect(const Surf &s, ClipCursor &cc, INT x0, INT y0, INT x1, INT y1, const Paint &paint, uint32_t *src, bool copy)
{
    for (INT y = y0; y < y1; y++) {
        tt::may_end();
        BYTE *row = s.p + (intptr_t)(y - s.y0) * s.stride;
        cc.row(y, x0, x1, [&](INT ra, INT rb) {
            uint32_t *dst = (uint32_t *)row + (ra - s.x0);
            INT len = rb - ra;
            if (copy) {
                paint.span(ra, rb, y, dst);
                return;
            }
            paint.span(ra, rb, y, src);
            for (INT k = 0; k < len; k++) {
                uint32_t sp = src[k];
                if ((sp >> 24) == 255u) dst[k] = sp;
                else if (sp) blend((BYTE *)(dst + k), sp, 256, false);
            }
        });
    }
}
template <class RectT>
static bool fill_solid_rects_fast(GpGraphics *g, const GpBrush *b, const RectT *rects, INT n, GpStatus *out_st)
{
    if (g->enhmeta && b->type == BrushTypeSolidColor && (b->color >> 24) == 0xff) return false;
    GpMatrix dm = device_matrix(g);
    if (dm.m[1] != 0.0f || dm.m[2] != 0.0f) return false;
    REAL sh = centre_shift(g);
    bool aa = antialias(g);
    INT ux0 = 100000000, uy0 = 100000000, ux1 = -100000000, uy1 = -100000000;
    uint64_t sum_area = 0;
    bool any = false;
    for (INT i = 0; i < n; i++) {
        INT pr[4];
        int rc = solid_axis_rect_px(dm, sh, aa, (REAL)rects[i].X, (REAL)rects[i].Y, (REAL)rects[i].Width, (REAL)rects[i].Height, pr);
        if (rc <= 0) return false;
        if (pr[0] < pr[2] && pr[1] < pr[3]) {
            if (pr[0] < ux0) ux0 = pr[0];
            if (pr[1] < uy0) uy0 = pr[1];
            if (pr[2] > ux1) ux1 = pr[2];
            if (pr[3] > uy1) uy1 = pr[3];
            uint64_t a = (uint64_t)(int64_t)(pr[2] - pr[0]) * (uint64_t)(int64_t)(pr[3] - pr[1]);
            sum_area = (a > UINT64_MAX - sum_area) ? UINT64_MAX : (sum_area + a);
            any = true;
        }
    }
    if (!any) { *out_st = Ok; return true; }
    ClipCursor cc;
    if (!clip_rect(g, ux0, uy0, ux1, uy1, &cc)) { *out_st = Ok; return true; }
    if (n > 1 && !(g->bmp && g->bmp->fmt == PF_32bppPARGB)) {
        uint64_t union_area = (uint64_t)(int64_t)(ux1 - ux0) * (uint64_t)(int64_t)(uy1 - uy0);
        if (union_area > 262144ULL && sum_area <= UINT64_MAX / 4ULL && union_area > 4ULL * sum_area)
            return false;
    }
    bool copy = g->st.compositing == CompositingModeSourceCopy;
    bool overwrite = (n == 1 && cc.b == nullptr && b->type == BrushTypeSolidColor && (copy || (b->color >> 24) == 255u));
    Surf s;
    GpStatus st = surf_begin(g, ux0, uy0, ux1, uy1, s, overwrite);
    if (st != Ok) { *out_st = st; return true; }
    if (b->type == BrushTypeSolidColor) {
        uint32_t sp = premul(b->color);
        if (n == 1) {
            fill_solid_span_rect(s, cc, ux0, uy0, ux1, uy1, sp, copy);
        } else {
            for (INT i = 0; i < n; i++) {
                INT pr[4];
                if (solid_axis_rect_px(dm, sh, aa, (REAL)rects[i].X, (REAL)rects[i].Y, (REAL)rects[i].Width, (REAL)rects[i].Height, pr) <= 0)
                    continue;
                INT rx0 = std::max(pr[0], ux0), ry0 = std::max(pr[1], uy0);
                INT rx1 = std::min(pr[2], ux1), ry1 = std::min(pr[3], uy1);
                if (rx0 >= rx1 || ry0 >= ry1) continue;
                cc.bi = 0;
                fill_solid_span_rect(s, cc, rx0, ry0, rx1, ry1, sp, copy);
            }
        }
    } else {
        Paint paint(b, dm, g->st.origin_x, g->st.origin_y, g->st.interp, 0.5f - sh);
        uint32_t *src_ptr = nullptr;
        struct SrcTrim {
            std::vector<uint32_t> &v;
            ~SrcTrim() { if (v.capacity() > 65536u) { std::vector<uint32_t> empty; v.swap(empty); } else v.clear(); }
        } strim{ g->sc_src };
        if (!copy) {
            INT w = ux1 - ux0;
            if (!tt::try_vec_grow(g->sc_src, (size_t)w)) { *out_st = OutOfMemory; return true; }
            g->sc_src.resize((size_t)w);
            src_ptr = g->sc_src.data();
        }
        if (n == 1) {
            fill_paint_span_rect(s, cc, ux0, uy0, ux1, uy1, paint, src_ptr, copy);
        } else {
            for (INT i = 0; i < n; i++) {
                INT pr[4];
                if (solid_axis_rect_px(dm, sh, aa, (REAL)rects[i].X, (REAL)rects[i].Y, (REAL)rects[i].Width, (REAL)rects[i].Height, pr) <= 0)
                    continue;
                INT rx0 = std::max(pr[0], ux0), ry0 = std::max(pr[1], uy0);
                INT rx1 = std::min(pr[2], ux1), ry1 = std::min(pr[3], uy1);
                if (rx0 >= rx1 || ry0 >= ry1) continue;
                cc.bi = 0;
                fill_paint_span_rect(s, cc, rx0, ry0, rx1, ry1, paint, src_ptr, copy);
            }
        }
    }
    *out_st = surf_end(g, s);
    return true;
}
static WINAPI TT_NOSP GpStatus fill_rect_locked(GpGraphics *g, GpBrush *b, REAL x, REAL y, REAL w, REAL h)
{
    if (w <= 0 || h <= 0) return Ok;   /* Windows draws nothing (and reports Ok) */
    if (gp_has_meta(g) && meta_is_recording(g)) { GpRectF r = { x, y, w, h }; meta_rec_fill_rects(g, b, &r, 1); return Ok; }
    GpRectF r = { x, y, w, h };
    GpStatus fst = Ok;
    if (fill_solid_rects_fast(g, b, &r, 1, &fst)) return fst;
    return fill_polys(g, { rect_poly(device_matrix(g), x, y, w, h) }, false, b);
}
static WINAPI TT_NOSP GpStatus tt_GdipFillRectangle(GpGraphics *g, GpBrush *b, REAL x, REAL y, REAL w, REAL h)
{
    GpStatus st = check(g, b);
    if (st != Ok) return st;
    GP_LOCK(g);
    return fill_rect_locked(g, b, x, y, w, h);
}
static WINAPI GpStatus tt_GdipFillRectangleI(GpGraphics *g, GpBrush *b, INT x, INT y, INT w, INT h) { return tt_GdipFillRectangle(g, b, (REAL)x, (REAL)y, (REAL)w, (REAL)h); }
static WINAPI TT_NOSP GpStatus tt_GdipFillRectangles(GpGraphics *g, GpBrush *b, const GpRectF *r, INT n)
{
    GpStatus st = check(g, b);
    if (st != Ok) return st;
    GP_LOCK(g);
    if (!gp_valid(b, GP_KIND_BRUSH) || !r || n <= 0 ||
        !gp_probe_read_array(r, (size_t)n, sizeof(*r))) return InvalidParameter;
    if (gp_has_meta(g) && meta_is_recording(g)) { meta_rec_fill_rects(g, b, r, n); return Ok; }
    if (fill_solid_rects_fast(g, b, r, n, &st)) return st;
    for (INT i = 0; i < n && st == Ok; i++) st = fill_rect_locked(g, b, r[i].X, r[i].Y, r[i].Width, r[i].Height);
    return st;
}
static WINAPI TT_NOSP GpStatus tt_GdipFillRectanglesI(GpGraphics *g, GpBrush *b, const GpRect *r, INT n)
{
    if (n > 0 && (uint64_t)(UINT)n * sizeof(GpRectF) > UINT32_MAX) return OutOfMemory;
    GpStatus st = check(g, b);
    if (st != Ok) return st;
    GP_LOCK(g);
    if (!gp_valid(b, GP_KIND_BRUSH) || !r || n <= 0 ||
        !gp_probe_read_array(r, (size_t)n, sizeof(*r))) return InvalidParameter;
    if (gp_has_meta(g) && meta_is_recording(g)) {
        GpRectF sbuf[64];
        std::unique_ptr<GpRectF[], decltype(&free)> heap(nullptr, &free);
        GpRectF *rf = sbuf;
        if (n > 64) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(GpRectF), &bytes)) return OutOfMemory;
            heap.reset((GpRectF *)malloc(bytes));
            if (!heap) return OutOfMemory;
            rf = heap.get();
        }
        for (INT i = 0; i < n; i++) rf[(size_t)i] = { (REAL)r[i].X, (REAL)r[i].Y, (REAL)r[i].Width, (REAL)r[i].Height };
        meta_rec_fill_rects(g, b, rf, n);
        return Ok;
    }
    if (fill_solid_rects_fast(g, b, r, n, &st)) return st;
    for (INT i = 0; i < n && st == Ok; i++) st = fill_rect_locked(g, b, (REAL)r[i].X, (REAL)r[i].Y, (REAL)r[i].Width, (REAL)r[i].Height);
    return st;
}
static WINAPI TT_NOSP GpStatus tt_GdipFillEllipse(GpGraphics *g, GpBrush *b, REAL x, REAL y, REAL w, REAL h)
{
    GpStatus st = check(g, b);
    if (st != Ok) return st;
    GP_LOCK(g);
    if (w == 0 || h == 0) return Ok;
    if (gp_has_meta(g) && meta_is_recording(g)) { meta_rec_fill_ellipse(g, b, x, y, w, h); return Ok; }
    return fill_polys(g, { ellipse_poly(device_matrix(g), x, y, w, h) }, false, b);
}
static WINAPI GpStatus tt_GdipFillEllipseI(GpGraphics *g, GpBrush *b, INT x, INT y, INT w, INT h) { return tt_GdipFillEllipse(g, b, (REAL)x, (REAL)y, (REAL)w, (REAL)h); }
static WINAPI TT_NOSP GpStatus tt_GdipFillPolygon(GpGraphics *g, GpBrush *b, const GpPointF *p, INT n, INT mode)
{
    GpStatus st = check(g, b);
    if (st != Ok) return st;
    GP_LOCK(g);
    if (!gp_valid(b, GP_KIND_BRUSH) || !p || n <= 0 ||
        (mode != FillModeAlternate && mode != FillModeWinding) ||
        !gp_probe_read_array(p, (size_t)n, sizeof(*p))) return InvalidParameter;
    if (n < 3) return Ok;
    GpMatrix dm = device_matrix(g);
    std::vector<Poly> polys(1);
    if (!tt::try_vec_grow(polys[0], (size_t)n)) return OutOfMemory;
    polys[0].resize((size_t)n);
    for (INT i = 0; i < n; i++) polys[0][i] = xf(dm, p[i].X, p[i].Y);
    return fill_polys(g, polys, mode == FillModeWinding, b);
}
static WINAPI TT_NOSP GpStatus tt_GdipFillPolygonI(GpGraphics *g, GpBrush *b, const GpPoint *p, INT n, INT mode)
{
    if (!p || n <= 0) return InvalidParameter;
    if ((uint64_t)(UINT)n * sizeof(GpPointF) > UINT32_MAX) return OutOfMemory;
    if (!gp_probe_read_array(p, (size_t)n, sizeof(*p))) return InvalidParameter;
    GpPointF sbuf[64];
    std::unique_ptr<GpPointF[], decltype(&free)> heap(nullptr, &free);
    GpPointF *f = sbuf;
    if (n > 64) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(GpPointF), &bytes)) return OutOfMemory;
        heap.reset((GpPointF *)malloc(bytes));
        if (!heap) return OutOfMemory;
        f = heap.get();
    }
    for (INT i = 0; i < n; i++) f[i] = { (REAL)p[i].X, (REAL)p[i].Y };
    return tt_GdipFillPolygon(g, b, f, n, mode);
}
static WINAPI GpStatus tt_GdipFillPolygon2(GpGraphics *g, GpBrush *b, const GpPointF *p, INT n) { return tt_GdipFillPolygon(g, b, p, n, FillModeAlternate); }
static WINAPI GpStatus tt_GdipFillPolygon2I(GpGraphics *g, GpBrush *b, const GpPoint *p, INT n) { return tt_GdipFillPolygonI(g, b, p, n, FillModeAlternate); }

static WINAPI TT_NOSP GpStatus tt_GdipDrawLines(GpGraphics *g, GpPen *pen, const GpPointF *p, INT n)
{
    if (!g || !pen || !p || n < 2) return InvalidParameter;
    if (!gp_valid(pen, GP_KIND_PEN) || !gp_probe_read_array(p, (size_t)n, sizeof(*p))) return InvalidParameter;
    GP_LOCK(g);
    if (pen->unit == UnitPixel && pen->width <= 0.0f) return Ok;
    if (gp_has_meta(g) && meta_is_recording(g)) { meta_rec_draw_lines(g, pen, p, n); return Ok; }
    return stroke_world(g, pen, p, n, false);
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawLinesI(GpGraphics *g, GpPen *pen, const GpPoint *p, INT n)
{
    if (!p || n < 2) return InvalidParameter;
    if ((uint64_t)(UINT)n * sizeof(GpPointF) > UINT32_MAX) return OutOfMemory;
    if (!gp_probe_read_array(p, (size_t)n, sizeof(*p))) return InvalidParameter;
    GpPointF sbuf[64];
    std::unique_ptr<GpPointF[], decltype(&free)> heap(nullptr, &free);
    GpPointF *f = sbuf;
    if (n > 64) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(GpPointF), &bytes)) return OutOfMemory;
        heap.reset((GpPointF *)malloc(bytes));
        if (!heap) return OutOfMemory;
        f = heap.get();
    }
    for (INT i = 0; i < n; i++) f[i] = { (REAL)p[i].X, (REAL)p[i].Y };
    return tt_GdipDrawLines(g, pen, f, n);
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawLine(GpGraphics *g, GpPen *pen, REAL x1, REAL y1, REAL x2, REAL y2)
{
    if (!g || !pen) return InvalidParameter;
    GpPointF p[2] = { { x1, y1 }, { x2, y2 } };
    return tt_GdipDrawLines(g, pen, p, 2);
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawLineI(GpGraphics *g, GpPen *pen, INT x1, INT y1, INT x2, INT y2) { return tt_GdipDrawLine(g, pen, (REAL)x1, (REAL)y1, (REAL)x2, (REAL)y2); }
static WINAPI TT_NOSP GpStatus tt_GdipDrawPolygon(GpGraphics *g, GpPen *pen, const GpPointF *p, INT n)
{
    GpStatus st = check(g, pen);
    if (st != Ok) return st;
    GP_LOCK(g);
    if (!gp_valid(pen, GP_KIND_PEN) || !p || n < 2 ||
        !gp_probe_read_array(p, (size_t)n, sizeof(*p))) return InvalidParameter;
    return stroke_world(g, pen, p, n, true);
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawPolygonI(GpGraphics *g, GpPen *pen, const GpPoint *p, INT n)
{
    if (!p || n < 2) return InvalidParameter;
    if ((uint64_t)(UINT)n * sizeof(GpPointF) > UINT32_MAX) return OutOfMemory;
    if (!gp_probe_read_array(p, (size_t)n, sizeof(*p))) return InvalidParameter;
    GpPointF sbuf[64];
    std::unique_ptr<GpPointF[], decltype(&free)> heap(nullptr, &free);
    GpPointF *f = sbuf;
    if (n > 64) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(GpPointF), &bytes)) return OutOfMemory;
        heap.reset((GpPointF *)malloc(bytes));
        if (!heap) return OutOfMemory;
        f = heap.get();
    }
    for (INT i = 0; i < n; i++) f[i] = { (REAL)p[i].X, (REAL)p[i].Y };
    return tt_GdipDrawPolygon(g, pen, f, n);
}
static WINAPI TT_NOSP GpStatus draw_rect_locked(GpGraphics *g, GpPen *pen, REAL x, REAL y, REAL w, REAL h)
{
    if (w < 0 || h < 0) return Ok;
    if (gp_has_meta(g) && meta_is_recording(g)) { GpRectF r = { x, y, w, h }; meta_rec_draw_rects(g, pen, &r, 1); return Ok; }
    return stroke_ring(g, pen, x, y, w, h, false);
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawRectangle(GpGraphics *g, GpPen *pen, REAL x, REAL y, REAL w, REAL h)
{
    GpStatus st = check(g, pen);
    if (st != Ok) return st;
    GP_LOCK(g);
    return draw_rect_locked(g, pen, x, y, w, h);
}
static WINAPI GpStatus tt_GdipDrawRectangleI(GpGraphics *g, GpPen *pen, INT x, INT y, INT w, INT h) { return tt_GdipDrawRectangle(g, pen, (REAL)x, (REAL)y, (REAL)w, (REAL)h); }
static WINAPI TT_NOSP GpStatus tt_GdipDrawRectangles(GpGraphics *g, GpPen *pen, const GpRectF *r, INT n)
{
    GpStatus st = check(g, pen);
    if (st != Ok) return st;
    GP_LOCK(g);
    if (!gp_valid(pen, GP_KIND_PEN) || !r || n <= 0 ||
        !gp_probe_read_array(r, (size_t)n, sizeof(*r))) return InvalidParameter;
    if (gp_has_meta(g) && meta_is_recording(g)) { meta_rec_draw_rects(g, pen, r, n); return Ok; }
    for (INT i = 0; i < n && st == Ok; i++) st = draw_rect_locked(g, pen, r[i].X, r[i].Y, r[i].Width, r[i].Height);
    return st;
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawRectanglesI(GpGraphics *g, GpPen *pen, const GpRect *r, INT n)
{
    if (n > 0 && (uint64_t)(UINT)n * sizeof(GpRectF) > UINT32_MAX) return OutOfMemory;
    GpStatus st = check(g, pen);
    if (st != Ok) return st;
    GP_LOCK(g);
    if (!gp_valid(pen, GP_KIND_PEN) || !r || n <= 0 ||
        !gp_probe_read_array(r, (size_t)n, sizeof(*r))) return InvalidParameter;
    if (gp_has_meta(g) && meta_is_recording(g)) {
        GpRectF sbuf[64];
        std::unique_ptr<GpRectF[], decltype(&free)> heap(nullptr, &free);
        GpRectF *rf = sbuf;
        if (n > 64) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(GpRectF), &bytes)) return OutOfMemory;
            heap.reset((GpRectF *)malloc(bytes));
            if (!heap) return OutOfMemory;
            rf = heap.get();
        }
        for (INT i = 0; i < n; i++) rf[(size_t)i] = { (REAL)r[i].X, (REAL)r[i].Y, (REAL)r[i].Width, (REAL)r[i].Height };
        meta_rec_draw_rects(g, pen, rf, n);
        return Ok;
    }
    for (INT i = 0; i < n && st == Ok; i++) st = draw_rect_locked(g, pen, (REAL)r[i].X, (REAL)r[i].Y, (REAL)r[i].Width, (REAL)r[i].Height);
    return st;
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawEllipse(GpGraphics *g, GpPen *pen, REAL x, REAL y, REAL w, REAL h)
{
    GpStatus st = check(g, pen);
    if (st != Ok) return st;
    GP_LOCK(g);
    if (gp_has_meta(g) && meta_is_recording(g)) { meta_rec_draw_ellipse(g, pen, x, y, w, h); return Ok; }
    return stroke_ring(g, pen, x, y, w, h, true);
}
static WINAPI GpStatus tt_GdipDrawEllipseI(GpGraphics *g, GpPen *pen, INT x, INT y, INT w, INT h) { return tt_GdipDrawEllipse(g, pen, (REAL)x, (REAL)y, (REAL)w, (REAL)h); }

/* ================================================================== images */
static WINAPI TT_NOSP GpStatus tt_GdipCreateImageAttributes(GpImageAttributes **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!gp_zero_out(out)) return InvalidParameter;
    GpImageAttributes *a = new (std::nothrow) GpImageAttributes();
    if (!a) return OutOfMemory;
    return gp_publish_obj(out, a, GP_KIND_IMGATTR);
}
static WINAPI TT_NOSP GpStatus tt_GdipCloneImageAttributes(GpImageAttributes *a, GpImageAttributes **out)
{
    if (!gp_zero_out(out)) return InvalidParameter;
    if (!gp_valid(a, GP_KIND_IMGATTR)) return InvalidParameter;
    GpImageAttributes *c = new (std::nothrow) GpImageAttributes(*a);
    if (!c) return OutOfMemory;
    return gp_publish_obj(out, c, GP_KIND_IMGATTR);
}
static WINAPI TT_NOSP GpStatus tt_GdipDisposeImageAttributes(GpImageAttributes *a) { if (!gp_unreg(a, GP_KIND_IMGATTR)) return InvalidParameter; delete a; return Ok; }
/* ColorMatrixFlags: Default 0, SkipGrays 1, AltGray 2 */
static WINAPI GpStatus tt_GdipSetImageAttributesColorMatrix(GpImageAttributes *a, INT type, BOOL enable, const REAL *cm, const REAL *gray, INT flags)
{
    if (!a || type < 0 || type > 4 || flags < 0 || flags > 2) return InvalidParameter;
    GpAdjust &d = a->a[type];
    if (enable) {
        if (!cm || (flags == 2 && !gray)) return InvalidParameter;
        memcpy(d.cm, cm, sizeof d.cm);
        if (flags == 2) memcpy(d.gray, gray, sizeof d.gray);
        d.cm_flags = flags;
    }
    d.cm_on = enable; d.used = true;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetImageAttributesWrapMode(GpImageAttributes *a, INT wrap, ARGB outside, BOOL clamp)
{
    if (!a || wrap < 0 || wrap > WrapModeClamp) return InvalidParameter;
    a->wrap = wrap; a->outside = outside; a->clamp = clamp;   /* only the source rectangle is drawn */
    return Ok;
}

namespace {
/* Per-draw precomputed adjustment tables: 256-byte gamma LUT (0 per-pixel powf) + O(log M) sorted remap. */
struct FastAdj {
    const GpAdjust *a = nullptr;
    bool has_gamma = false;
    uint8_t gamma_lut[256] = {};
    UINT thr_u = 0;
    std::vector<std::pair<ARGB, ARGB>> remap_sorted;
    void init(const GpAdjust &adj)
    {
        a = &adj;
        if (adj.gamma_on && adj.gamma != 1.f) {
            has_gamma = true;
            for (UINT v = 0; v < 256; v++) {
                REAL s = powf(v / 255.f, adj.gamma) * 255.f;
                gamma_lut[v] = (uint8_t)(!(s > 0.f) ? 0u : s >= 255.f ? 255u : (UINT)lrintf(s));
            }
        }
        if (adj.thr_on) {
            REAL ts = adj.thr * 255.f;
            thr_u = !(ts > 0.f) ? 0u : ts >= 256.f ? 256u : (UINT)lrintf(ts);
        }
        if (adj.remap_on && adj.remap.size() > 8 && tt::try_vec_grow(remap_sorted, adj.remap.size())) {
            remap_sorted.assign(adj.remap.begin(), adj.remap.end());
            std::stable_sort(remap_sorted.begin(), remap_sorted.end(),
                [](const std::pair<ARGB, ARGB> &x, const std::pair<ARGB, ARGB> &y) { return x.first < y.first; });
            auto out = remap_sorted.begin();
            for (auto it = remap_sorted.begin(); it != remap_sorted.end(); ++it)
                if (out == remap_sorted.begin() || std::prev(out)->first != it->first) *out++ = *it;
            remap_sorted.erase(out, remap_sorted.end());
        }
    }
    inline ARGB adjust(ARGB c) const
    {
        const GpAdjust &adj = *a;
        if (adj.noop) return c;
        UINT r = c >> 16 & 0xff, g = c >> 8 & 0xff, b = c & 0xff, al = c >> 24;
        if (adj.key_on) {
            if (b >= (adj.key_lo & 0xff) && g >= (adj.key_lo >> 8 & 0xff) && r >= (adj.key_lo >> 16 & 0xff) &&
                b <= (adj.key_hi & 0xff) && g <= (adj.key_hi >> 8 & 0xff) && r <= (adj.key_hi >> 16 & 0xff)) return 0;
        }
        if (adj.remap_on) {
            if (!remap_sorted.empty()) {
                auto it = std::lower_bound(remap_sorted.begin(), remap_sorted.end(), c,
                    [](const std::pair<ARGB, ARGB> &m, ARGB key) { return m.first < key; });
                if (it != remap_sorted.end() && it->first == c) {
                    c = it->second; r = c >> 16 & 0xff; g = c >> 8 & 0xff; b = c & 0xff; al = c >> 24;
                }
            } else {
                for (const auto &m : adj.remap)
                    if (m.first == c) { c = m.second; r = c >> 16 & 0xff; g = c >> 8 & 0xff; b = c & 0xff; al = c >> 24; break; }
            }
        }
        if (adj.cm_on) {
            const REAL (*m)[5] = adj.cm;
            bool gray = r == g && g == b;
            if (!(gray && adj.cm_flags == 1)) {
                if (gray && adj.cm_flags == 2) m = adj.gray;
                REAL in[4] = { r / 255.f, g / 255.f, b / 255.f, al / 255.f }, o[4];
                for (int j = 0; j < 4; j++) o[j] = in[0] * m[0][j] + in[1] * m[1][j] + in[2] * m[2][j] + in[3] * m[3][j] + m[4][j];
                auto c8 = [](REAL v) -> UINT { REAL s = v * 255.f; return !(s > 0.f) ? 0u : s >= 255.f ? 255u : (UINT)lrintf(s); };
                r = c8(o[0]); g = c8(o[1]); b = c8(o[2]); al = c8(o[3]);
            }
        }
        if (has_gamma) {
            r = gamma_lut[r]; g = gamma_lut[g]; b = gamma_lut[b];
        }
        if (adj.thr_on) {
            r = r > thr_u ? 255 : 0; g = g > thr_u ? 255 : 0; b = b > thr_u ? 255 : 0;
        }
        if (adj.chan_on) {
            UINT cc = 255 - r, mm = 255 - g, yy = 255 - b, kk = std::min({ cc, mm, yy }), v;
            switch (adj.chan) {
            case 0: v = cc - kk; break;
            case 1: v = mm - kk; break;
            case 2: v = yy - kk; break;
            default: v = kk; break;
            }
            r = g = b = 255 - v;
        }
        return al << 24 | r << 16 | g << 8 | b;
    }
};
/* a premultiplied pixel through an adjustment set */
inline uint32_t color_matrix_fast(uint32_t p, const FastAdj &fa)
{
    UINT a = p >> 24;
    ARGB c = 0;
    if (a) {
        auto un = [a](UINT v) { UINT r = (v * 255 + a / 2) / a; return r > 255 ? 255u : r; };
        c = a << 24 | un((p >> 16) & 0xff) << 16 | un((p >> 8) & 0xff) << 8 | un(p & 0xff);
    }
    return premul(fa.adjust(c));
}

/* draws the source rect (sx, sy, sw, sh) of b onto the device parallelogram p0 (top left), p1 (top right), p2 (bottom left) */
WINAPI TT_NOSP GpStatus draw_image(GpGraphics *g, GpBitmap *b, const GpPointF dp[3], REAL sx, REAL sy, REAL sw, REAL sh, const GpImageAttributes *attr)
{
    GP_LOCK(g);
    if (b->locked) return WrongState;
    if (sw == 0 || sh == 0) return Ok;
    /* device -> source: the inverse of the map from source to device */
    GpMatrix m;
    m.m[0] = (dp[1].X - dp[0].X) / sw; m.m[1] = (dp[1].Y - dp[0].Y) / sw;
    m.m[2] = (dp[2].X - dp[0].X) / sh; m.m[3] = (dp[2].Y - dp[0].Y) / sh;
    m.m[4] = dp[0].X - sx * m.m[0] - sy * m.m[2]; m.m[5] = dp[0].Y - sx * m.m[1] - sy * m.m[3];
    GpMatrix inv;
    if (!invert(m, inv)) return Ok;   /* a degenerate destination draws nothing */
    GpPointF p3 = { dp[1].X + dp[2].X - dp[0].X, dp[1].Y + dp[2].Y - dp[0].Y };
    REAL minx = std::min({ dp[0].X, dp[1].X, dp[2].X, p3.X }), maxx = std::max({ dp[0].X, dp[1].X, dp[2].X, p3.X });
    REAL miny = std::min({ dp[0].Y, dp[1].Y, dp[2].Y, p3.Y }), maxy = std::max({ dp[0].Y, dp[1].Y, dp[2].Y, p3.Y });
    if (!isfinite(minx) || !isfinite(maxx) || !isfinite(miny) || !isfinite(maxy)) return InvalidParameter;
    auto clampi = [](REAL v) { return !(v > -1e8f) ? (INT)-100000000 : v > 1e8f ? (INT)100000000 : (INT)floorf(v); };
    INT x0 = clampi(minx), y0 = clampi(miny), x1 = clampi(maxx) + 1, y1 = clampi(maxy) + 1;
    ClipCursor cc;
    if (!clip_rect(g, x0, y0, x1, y1, &cc)) return Ok;
    GpPxSnap snap = b->source_pbgra();
    if (!snap.p) return OutOfMemory;
    const BYTE *src = snap.p;
    INT ss = snap.stride;
    UINT bw = snap.w, bh = snap.h;
    /* the source rect clipped to the image (GDI+ draws nothing outside it) */
    REAL u0 = std::max(sx, 0.f), v0 = std::max(sy, 0.f), u1 = std::min(sx + sw, (REAL)bw), v1 = std::min(sy + sh, (REAL)bh);
    if (sw < 0) { u0 = std::max(sx + sw, 0.f); u1 = std::min(sx, (REAL)bw); }
    if (sh < 0) { v0 = std::max(sy + sh, 0.f); v1 = std::min(sy, (REAL)bh); }
    if (!(u0 < u1) || !(v0 < v1)) return Ok;
    Surf s;
    GpStatus st = surf_begin(g, x0, y0, x1, y1, s);
    if (st != Ok) return st;
    bool copy = g->st.compositing == CompositingModeSourceCopy;
    bool nearest = g->st.interp == 5 /* NearestNeighbor */;
    const GpAdjust *adj = attr && attr->get(1 /* ColorAdjustTypeBitmap */).active() ? &attr->get(1) : nullptr;
    bool simple = !adj;
    INT iw = (INT)bw, ih = (INT)bh;
    /* a 1:1 blit at whole pixels (the common DrawImage): rows straight from the source */
    if (simple && m.m[0] == 1 && m.m[3] == 1 && m.m[1] == 0 && m.m[2] == 0 &&
        fabsf(m.m[4]) <= 1e8f && fabsf(m.m[5]) <= 1e8f && m.m[4] == floorf(m.m[4]) && m.m[5] == floorf(m.m[5]) &&
        u0 == floorf(u0) && v0 == floorf(v0) && u1 == floorf(u1) && v1 == floorf(v1)) {
        INT tx = (INT)m.m[4], ty = (INT)m.m[5];
        for (INT y = std::max(y0, (INT)v0 + ty); y < std::min(y1, (INT)v1 + ty); y++) {
            tt::may_end();
            BYTE *row = s.p + (intptr_t)(y - y0) * s.stride;
            const uint32_t *sr = (const uint32_t *)(src + (intptr_t)(y - ty) * ss);
            cc.row(y, std::max(x0, (INT)u0 + tx), std::min(x1, (INT)u1 + tx), [&](INT ra, INT rb) {
                uint32_t *d = (uint32_t *)(row + (size_t)(ra - x0) * 4);
                const uint32_t *q = sr + (ra - tx);
                if (copy) { memcpy(d, q, (size_t)(rb - ra) * 4); return; }
                for (INT k = 0; k < rb - ra; k++) {
                    uint32_t p = q[k];
                    if (p >> 24 == 255) d[k] = p;
                    else if (p) blend((BYTE *)(d + k), p, 256, false);
                }
            });
        }
        return surf_end(g, s);
    }
    bool half = g->st.pixel_offset == 2 || g->st.pixel_offset == 4;
    REAL off = half ? 0.5f : 0.0f;
    INT lo_x = (INT)u0, hi_x = std::min((INT)ceilf(u1) - 1, iw - 1);
    INT lo_y = (INT)v0, hi_y = std::min((INT)ceilf(v1) - 1, ih - 1);
    FastAdj fadj;
    if (!simple) fadj.init(*adj);
    for (INT y = y0; y < y1; y++) {
        tt::may_end();
        BYTE *row = s.p + (intptr_t)(y - y0) * s.stride;
        cc.row(y, x0, x1, [&](INT ra, INT rb) {
        REAL cx = ra + off, cy = y + off;
        REAL u = cx * inv.m[0] + cy * inv.m[2] + inv.m[4], v = cx * inv.m[1] + cy * inv.m[3] + inv.m[5];
        for (INT x = ra; x < rb; x++, u += inv.m[0], v += inv.m[1]) {
            if (!(u >= u0 - (half ? 0.f : 1e-5f) && u < u1 && v >= v0 - (half ? 0.f : 1e-5f) && v < v1)) continue;
            uint32_t p;
            if (nearest || (m.m[0] == 1 && m.m[3] == 1 && m.m[1] == 0 && m.m[2] == 0 && fabsf(u - floorf(u) - off) < 1e-5f && fabsf(v - floorf(v) - off) < 1e-5f)) {
                INT ix = (INT)floorf(half ? u : u + 0.5f + 1e-5f), iy = (INT)floorf(half ? v : v + 0.5f + 1e-5f);
                if (ix < lo_x || ix > hi_x || iy < lo_y || iy > hi_y) continue;
                p = tt_rd32_le(src + (intptr_t)iy * ss + (size_t)ix * 4);
            } else {
                REAL fu = half ? u - 0.5f : u, fv = half ? v - 0.5f : v;
                INT ix = (INT)floorf(fu), iy = (INT)floorf(fv);
                UINT ax = (UINT)((fu - ix) * 256.f + 0.5f), ay = (UINT)((fv - iy) * 256.f + 0.5f);
                if (ax > 256) ax = 256;
                if (ay > 256) ay = 256;
                auto tap = [&](INT px, INT py) -> uint32_t {
                    if (half) { px = std::clamp(px, lo_x, hi_x); py = std::clamp(py, lo_y, hi_y); }
                    else if (px < lo_x || px > hi_x || py < lo_y || py > hi_y) return 0u;
                    return tt_rd32_le(src + (intptr_t)py * ss + (size_t)px * 4);
                };
                uint32_t p00 = tap(ix, iy), p10 = tap(ix + 1, iy), p01 = tap(ix, iy + 1), p11 = tap(ix + 1, iy + 1);
                p = 0;
                for (int c = 0; c < 32; c += 8) {
                    UINT t0 = (((p00 >> c) & 0xff) * (256 - ax) + ((p10 >> c) & 0xff) * ax + 128) >> 8;
                    UINT t1 = (((p01 >> c) & 0xff) * (256 - ax) + ((p11 >> c) & 0xff) * ax + 128) >> 8;
                    UINT t = (t0 * (256 - ay) + t1 * ay + 128) >> 8;
                    p |= (t > 255 ? 255u : t) << c;
                }
            }
            if (!simple) p = color_matrix_fast(p, fadj);
            if (copy) tt_wr32_le(row + (x - x0) * 4, p);
            else blend(row + (x - x0) * 4, p, 256, false);
        }
        });
    }
    return surf_end(g, s);
}
WINAPI TT_NOSP GpStatus draw_rect(GpGraphics *g, GpImage *img, REAL x, REAL y, REAL w, REAL h, REAL sx, REAL sy, REAL sw, REAL sh, const GpImageAttributes *a)
{
    GpPointF wp[3] = { { x, y }, { x + w, y }, { x, y + h } };
    if (gp_has_meta(g) && meta_is_recording(g)) { meta_rec_draw_image_points(g, img, wp, 3, sx, sy, sw, sh, UnitPixel, a); return Ok; }
    GpStatus mst = Ok;
    if (img->type == ImageTypeMetafile && meta_draw_emfplus(g, (GpBitmap *)img, wp, sx, sy, sw, sh, a, &mst)) return mst;
    GpMatrix dm = device_matrix(g);
    GpPointF dp[3] = { xf(dm, x, y), xf(dm, x + w, y), xf(dm, x, y + h) };
    return draw_image(g, (GpBitmap *)img, dp, sx, sy, sw, sh, a);
}
/* an image's size in the Graphics' page units: its physical size (DrawImage at a point honours the DPI) */
void natural_size(GpGraphics *g, GpBitmap *b, REAL sw, REAL sh, REAL *w, REAL *h)
{
    REAL ps = g->st.page_unit == UnitDisplay ? 1.0f : g->st.page_scale;
    REAL ux = g->st.page_unit == UnitDisplay || g->st.page_unit == UnitPixel ? 1 : unit_px(g->st.page_unit, g->dpix);
    REAL uy = g->st.page_unit == UnitDisplay || g->st.page_unit == UnitPixel ? 1 : unit_px(g->st.page_unit, g->dpiy);
    *w = sw * g->dpix / b->dpix / ux / ps;
    *h = sh * g->dpiy / b->dpiy / uy / ps;
}
}
/* ---------------------------------------------------------------- texture brushes
 * The brush keeps its own copy of the image rectangle (in the image's format; with ImageAttributes' color matrix
 * baked in, 32bppPARGB). Texture space (texels) -> texture transform -> world; nearest texel per pixel centre. */
static bool wrap_ok(INT w) { return w >= WrapModeTile && w <= WrapModeClamp; }
static WINAPI TT_NOSP GpStatus new_texture(GpImage *img, const GpImageAttributes *a, INT wrap, REAL x, REAL y, REAL w, REAL h, GpBrush **out)
{
    if (!img || !out || !gp_mem_writable(out, sizeof(*out)) || !wrap_ok(wrap)) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    if (!(x >= 0 && y >= 0 && w > 0 && h > 0 && x <= 1e9f && y <= 1e9f && w <= 1e9f && h <= 1e9f)) return InvalidParameter;   /* NaN too */
    GpBitmap *src = (GpBitmap *)img, *copy = nullptr;
    GpRect rc{ (INT)lrintf(x), (INT)lrintf(y), (INT)lrintf(w), (INT)lrintf(h) };
    GpStatus st;
    if (a && a->get(1).active()) {
        if (rc.Width <= 0 || rc.Height <= 0 || (uint64_t)rc.X + rc.Width > src->w || (uint64_t)rc.Y + rc.Height > src->h) return InvalidParameter;
        st = gp_bitmap_new((UINT)rc.Width, (UINT)rc.Height, PF_32bppPARGB, &copy);
        if (st != Ok) return st;
        st = gp_bitmap_read(src, rc, pf_pbgra(), copy->bits, copy->stride);
        if (st != Ok) { gp_bitmap_destroy(copy); return st; }
        FastAdj fadj;
        fadj.init(a->get(1));
        for (INT j = 0; j < rc.Height; j++) {
            uint32_t *row = (uint32_t *)(copy->bits + (ptrdiff_t)j * copy->stride);
            for (INT i = 0; i < rc.Width; i++) row[i] = color_matrix_fast(row[i], fadj);
        }
        copy->dpix = src->dpix; copy->dpiy = src->dpiy;
    } else {
        st = gp_bitmap_clone_area(src, rc, &copy);
        if (st != Ok) return st;
    }
    auto tex = tt::try_wrap_shared<GpBitmap>(copy, gp_bitmap_destroy);
    if (!tex) return OutOfMemory;
    GpBrush *b = new (std::nothrow) GpBrush();
    if (!b) return OutOfMemory;
    b->type = BrushTypeTextureFill; b->wrap = wrap;
    b->tex = std::move(tex);
    return gp_publish_obj(out, b, GP_KIND_BRUSH);
}
static WINAPI GpStatus tt_GdipCreateTexture(GpImage *img, INT wrap, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!img) return InvalidParameter;
    if (img->type != ImageTypeBitmap) return NotImplemented;
    GpBitmap *b = (GpBitmap *)img;
    return new_texture(img, nullptr, wrap, 0, 0, (REAL)b->w, (REAL)b->h, out);
}
static WINAPI GpStatus tt_GdipCreateTexture2(GpImage *img, INT wrap, REAL x, REAL y, REAL w, REAL h, GpBrush **out) { if (!gp_initialized()) return GdiplusNotInitialized; return new_texture(img, nullptr, wrap, x, y, w, h, out); }
static WINAPI GpStatus tt_GdipCreateTexture2I(GpImage *img, INT wrap, INT x, INT y, INT w, INT h, GpBrush **out) { if (!gp_initialized()) return GdiplusNotInitialized; return new_texture(img, nullptr, wrap, (REAL)x, (REAL)y, (REAL)w, (REAL)h, out); }
/* ImageAttributes: their wrap mode and color matrix; none: tiled */
static WINAPI GpStatus tt_GdipCreateTextureIA(GpImage *img, const GpImageAttributes *a, REAL x, REAL y, REAL w, REAL h, GpBrush **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    return new_texture(img, a, a ? a->wrap : WrapModeTile, x, y, w, h, out);
}
static WINAPI TT_NOSP GpStatus tt_GdipCreateTextureIAI(GpImage *img, const GpImageAttributes *a, INT x, INT y, INT w, INT h, GpBrush **out)
{
    return tt_GdipCreateTextureIA(img, a, (REAL)x, (REAL)y, (REAL)w, (REAL)h, out);
}
static GpBrush *texture(GpBrush *b) { return b && b->type == BrushTypeTextureFill ? b : nullptr; }
static WINAPI TT_NOSP GpStatus tt_GdipGetTextureImage(GpBrush *b, GpImage **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!b || !out || !gp_valid(b, GP_KIND_BRUSH) || !texture(b) || !b->tex) return InvalidParameter;
    if (!tt_poke(out, (GpImage *)nullptr)) return InvalidParameter;
    GpBitmap *c = nullptr;
    GpStatus st = gp_bitmap_clone_area(b->tex.get(), GpRect{ 0, 0, (INT)b->tex->w, (INT)b->tex->h }, &c);   /* the caller disposes it */
    if (st == Ok && !tt_poke(out, static_cast<GpImage *>(c))) { gp_bitmap_destroy(c); return InvalidParameter; }
    return st;
}
static WINAPI GpStatus tt_GdipGetTextureWrapMode(GpBrush *b, INT *w) { if (!texture(b) || !w) return InvalidParameter; return tt_poke(w, b->wrap) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetTextureWrapMode(GpBrush *b, INT w) { if (!texture(b) || !wrap_ok(w)) return InvalidParameter; b->wrap = w; return Ok; }
static WINAPI GpStatus tt_GdipGetTextureTransform(GpBrush *b, GpMatrix *m) { if (!texture(b) || !m) return InvalidParameter; *m = b->tex_m; return Ok; }
/* a transform that cannot be inverted (or is not finite) is refused, the old one stays */
static WINAPI TT_NOSP GpStatus set_tex_m(GpBrush *b, const GpMatrix &m)
{
    GpMatrix inv;
    for (REAL v : m.m) if (!isfinite(v)) return InvalidParameter;
    if (!invert(m, inv)) return InvalidParameter;
    b->tex_m = m;
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipSetTextureTransform(GpBrush *b, const GpMatrix *m) { if (!texture(b) || !m) return InvalidParameter; return set_tex_m(b, *m); }
static WINAPI GpStatus tt_GdipResetTextureTransform(GpBrush *b) { if (!texture(b)) return InvalidParameter; b->tex_m = GpMatrix(); return Ok; }
static WINAPI TT_NOSP GpStatus tex_op(GpBrush *b, const GpMatrix &op, INT order)
{
    if (!texture(b) || !order_ok(order)) return InvalidParameter;
    GpMatrix m = b->tex_m;
    apply(m, op, order);
    return set_tex_m(b, m);
}
static WINAPI TT_NOSP GpStatus tt_GdipMultiplyTextureTransform(GpBrush *b, const GpMatrix *m, INT order) { if (!m) return Ok; return tex_op(b, *m, order); }
static WINAPI TT_NOSP GpStatus tt_GdipTranslateTextureTransform(GpBrush *b, REAL x, REAL y, INT order) { return tex_op(b, translation(x, y), order); }
static WINAPI TT_NOSP GpStatus tt_GdipScaleTextureTransform(GpBrush *b, REAL x, REAL y, INT order) { return tex_op(b, scaling(x, y), order); }
static WINAPI TT_NOSP GpStatus tt_GdipRotateTextureTransform(GpBrush *b, REAL a, INT order) { if (!texture(b) || !order_ok(order)) return InvalidParameter; return tex_op(b, rotation(a), order); }

static bool src_unit_to_px(const GpBitmap *b, INT unit, REAL &sx, REAL &sy, REAL &sw, REAL &sh)
{
    if (unit < UnitDisplay || unit > UnitMillimeter) return false;
    if (unit == UnitPixel) return true;
    REAL dx = b->dpix > 0 ? b->dpix : 96.f, dy = b->dpiy > 0 ? b->dpiy : 96.f;
    REAL fx = unit_px(unit, dx), fy = unit_px(unit, dy);
    sx *= fx; sy *= fy; sw *= fx; sh *= fy;
    return true;
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawImageRectRect(GpGraphics *g, GpImage *img, REAL x, REAL y, REAL w, REAL h, REAL sx, REAL sy, REAL sw, REAL sh,
                                                        INT unit, const GpImageAttributes *a, void *cb, void *cbdata)
{
    (void)cb; (void)cbdata;
    GpStatus st = check(g, img);
    if (!img || st != Ok) return st != Ok ? st : InvalidParameter;
    GP_LOCK(g);
    if (!src_unit_to_px((const GpBitmap *)img, unit, sx, sy, sw, sh)) return InvalidParameter;
    return draw_rect(g, img, x, y, w, h, sx, sy, sw, sh, a);
}
static WINAPI GpStatus tt_GdipDrawImageRectRectI(GpGraphics *g, GpImage *img, INT x, INT y, INT w, INT h, INT sx, INT sy, INT sw, INT sh,
                                                 INT unit, const GpImageAttributes *a, void *cb, void *cbdata)
{
    return tt_GdipDrawImageRectRect(g, img, (REAL)x, (REAL)y, (REAL)w, (REAL)h, (REAL)sx, (REAL)sy, (REAL)sw, (REAL)sh, unit, a, cb, cbdata);
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawImageRect(GpGraphics *g, GpImage *img, REAL x, REAL y, REAL w, REAL h)
{
    GpStatus st = check(g, img);
    if (!img || st != Ok) return st != Ok ? st : InvalidParameter;
    GP_LOCK(g);
    GpBitmap *b = (GpBitmap *)img;
    return draw_rect(g, img, x, y, w, h, 0, 0, (REAL)b->w, (REAL)b->h, nullptr);
}
static WINAPI GpStatus tt_GdipDrawImageRectI(GpGraphics *g, GpImage *img, INT x, INT y, INT w, INT h) { return tt_GdipDrawImageRect(g, img, (REAL)x, (REAL)y, (REAL)w, (REAL)h); }
static WINAPI TT_NOSP GpStatus tt_GdipDrawImage(GpGraphics *g, GpImage *img, REAL x, REAL y)
{
    GpStatus st = check(g, img);
    if (!img || st != Ok) return st != Ok ? st : InvalidParameter;
    GP_LOCK(g);
    GpBitmap *b = (GpBitmap *)img;
    REAL w, h;
    natural_size(g, b, (REAL)b->w, (REAL)b->h, &w, &h);
    return draw_rect(g, img, x, y, w, h, 0, 0, (REAL)b->w, (REAL)b->h, nullptr);
}
static WINAPI GpStatus tt_GdipDrawImageI(GpGraphics *g, GpImage *img, INT x, INT y) { return tt_GdipDrawImage(g, img, (REAL)x, (REAL)y); }
static WINAPI TT_NOSP GpStatus tt_GdipDrawImagePointRect(GpGraphics *g, GpImage *img, REAL x, REAL y, REAL sx, REAL sy, REAL sw, REAL sh, INT unit)
{
    GpStatus st = check(g, img);
    if (!img || st != Ok) return st != Ok ? st : InvalidParameter;
    GP_LOCK(g);
    if (!src_unit_to_px((const GpBitmap *)img, unit, sx, sy, sw, sh)) return InvalidParameter;
    REAL w, h;
    natural_size(g, (GpBitmap *)img, sw, sh, &w, &h);
    return draw_rect(g, img, x, y, w, h, sx, sy, sw, sh, nullptr);
}
static WINAPI GpStatus tt_GdipDrawImagePointRectI(GpGraphics *g, GpImage *img, INT x, INT y, INT sx, INT sy, INT sw, INT sh, INT unit)
{
    return tt_GdipDrawImagePointRect(g, img, (REAL)x, (REAL)y, (REAL)sx, (REAL)sy, (REAL)sw, (REAL)sh, unit);
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawImagePointsRect(GpGraphics *g, GpImage *img, const GpPointF *p, INT n, REAL sx, REAL sy, REAL sw, REAL sh,
                                                          INT unit, const GpImageAttributes *a, void *cb, void *cbdata)
{
    (void)cb; (void)cbdata;
    GpStatus st = check(g, img);
    if (!img || st != Ok) return st != Ok ? st : InvalidParameter;
    GP_LOCK(g);
    if (!p || (a && !gp_valid(a, GP_KIND_IMGATTR))) return InvalidParameter;   /* e.g. disposed by an enumeration callback */
    if (n == 4) return NotImplemented;   /* Windows: perspective is not implemented either */
    if (n != 3) return InvalidParameter;
    if (unit < UnitDisplay || unit > UnitMillimeter) return InvalidParameter;
    if (gp_has_meta(g) && meta_is_recording(g)) { meta_rec_draw_image_points(g, img, p, 3, sx, sy, sw, sh, unit, a); return Ok; }
    src_unit_to_px((const GpBitmap *)img, unit, sx, sy, sw, sh);
    GpStatus mst = Ok;
    if (img->type == ImageTypeMetafile && meta_draw_emfplus(g, (GpBitmap *)img, p, sx, sy, sw, sh, a, &mst)) return mst;
    GpMatrix dm = device_matrix(g);
    GpPointF dp[3] = { xf(dm, p[0].X, p[0].Y), xf(dm, p[1].X, p[1].Y), xf(dm, p[2].X, p[2].Y) };
    return draw_image(g, (GpBitmap *)img, dp, sx, sy, sw, sh, a);
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawImagePointsRectI(GpGraphics *g, GpImage *img, const GpPoint *p, INT n, INT sx, INT sy, INT sw, INT sh,
                                                           INT unit, const GpImageAttributes *a, void *cb, void *cbdata)
{
    if (n > 0 && (uint64_t)(UINT)n * sizeof(GpPointF) > UINT32_MAX) return OutOfMemory;
    if (!p || n != 3 || !gp_mem_readable(p, 3 * sizeof(*p))) return tt_GdipDrawImagePointsRect(g, img, nullptr, p ? n : 0, 0, 0, 0, 0, unit, a, cb, cbdata);
    GpPointF f[3] = { { (REAL)p[0].X, (REAL)p[0].Y }, { (REAL)p[1].X, (REAL)p[1].Y }, { (REAL)p[2].X, (REAL)p[2].Y } };
    return tt_GdipDrawImagePointsRect(g, img, f, 3, (REAL)sx, (REAL)sy, (REAL)sw, (REAL)sh, unit, a, cb, cbdata);
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawImagePoints(GpGraphics *g, GpImage *img, const GpPointF *p, INT n)
{
    if (!g || !img) return InvalidParameter;
    if (!gp_valid(g, GP_KIND_GRAPHICS) || !gp_valid(img, GP_KIND_IMAGE)) return InvalidParameter;
    GpBitmap *b = (GpBitmap *)img;
    return tt_GdipDrawImagePointsRect(g, img, p, n, 0, 0, (REAL)b->w, (REAL)b->h, UnitPixel, nullptr, nullptr, nullptr);
}
static WINAPI TT_NOSP GpStatus tt_GdipDrawImagePointsI(GpGraphics *g, GpImage *img, const GpPoint *p, INT n)
{
    if (n > 0 && (uint64_t)(UINT)n * sizeof(GpPointF) > UINT32_MAX) return OutOfMemory;
    if (!g || !img) return InvalidParameter;
    if (!gp_valid(g, GP_KIND_GRAPHICS) || !gp_valid(img, GP_KIND_IMAGE)) return InvalidParameter;
    GpBitmap *b = (GpBitmap *)img;
    return tt_GdipDrawImagePointsRectI(g, img, p, n, 0, 0, (INT)b->w, (INT)b->h, UnitPixel, nullptr, nullptr, nullptr);
}

/* ================================================================== fonts and text */
namespace gp {
HDC gp_font_dc_acquire(const WCHAR *face, REAL em, INT style, BYTE quality, void **tok, tt::UnwindUndo *u);
void gp_font_dc_release(void *tok, tt::UnwindUndo *u);
void gp_font_dc_retire(void *tok);
}

namespace {
struct GpFontDC {
    HDC dc = nullptr;
    void *tok = nullptr;
    tt::UnwindUndo undo_;
    __attribute__((always_inline)) GpFontDC(const GpFont *f, REAL px, INT quality)
        : undo_(nullptr, gp::gp_font_dc_retire, /*at_end=*/true)
    {
        dc = gp_font_dc_acquire(f->family.name, px, f->style, (BYTE)quality, &tok, &undo_);
    }
    __attribute__((always_inline)) ~GpFontDC() { if (tok) gp_font_dc_release(tok, &undo_); }
    bool ok() const { return dc != nullptr; }
    GpFontDC(const GpFontDC &) = delete;
    GpFontDC &operator=(const GpFontDC &) = delete;
};
bool wname_ieq(const WCHAR *a, const char *b)
{
    while (*a && *b) {
        WCHAR ca = *a >= 'A' && *a <= 'Z' ? (WCHAR)(*a + 32) : *a;
        WCHAR cb = (WCHAR)(unsigned char)(*b >= 'A' && *b <= 'Z' ? *b + 32 : *b);
        if (ca != cb) return false;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}
void copy_ascii_name(WCHAR dst[32], const char *src)
{
    size_t i = 0;
    for (; i < 31 && src[i]; i++) dst[i] = (WCHAR)(unsigned char)src[i];
    dst[i] = 0;
}
bool is_bitmap_font_name(const WCHAR *name)
{
    static const char *const bm[] = { "MS Sans Serif", "System", "Fixedsys", "Terminal", "Small Fonts", "Courier", "Roman", "Script", "Modern" };
    for (const char *s : bm) if (wname_ieq(name, s)) return true;
    return false;
}
bool is_symbol_font_name(const WCHAR *name)
{
    static const char *const sym[] = { "Symbol", "Marlett", "Wingdings", "Wingdings 2", "Wingdings 3", "Webdings" };
    for (const char *s : sym) if (wname_ieq(name, s)) return true;
    return false;
}
extern "C" unsigned tt_gdi_font_generation(void);
static pthread_mutex_t g_fam_exists_mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned g_fam_exists_gen = 0;
static std::unordered_map<std::u16string, bool> g_fam_exists_cache;
bool family_exists(const WCHAR *name)
{
    if (!name || !name[0] || is_bitmap_font_name(name)) return false;
    auto lower = [](WCHAR c) { return c >= 'A' && c <= 'Z' ? (WCHAR)(c + 32) : c; };
    WCHAR lbuf[32] = {};
    size_t n = 0;
    while (name[n] && n < 31) { lbuf[n] = lower(name[n]); n++; }
    std::u16string key;
    if (tt::try_str_reserve(key, n)) key.assign((const char16_t *)lbuf, n);
    unsigned gen = tt_gdi_font_generation();
    if (!key.empty()) {
        tt::ScopedLock lk(g_fam_exists_mu);
        if (g_fam_exists_gen != gen) { g_fam_exists_cache.clear(); g_fam_exists_gen = gen; }
        auto it = g_fam_exists_cache.find(key);
        if (it != g_fam_exists_cache.end()) return it->second;
    }
    const Gdi &f = gdi();
    LOGFONTW_ lf = {};
    lf.lfHeight = -12; lf.lfCharSet = 1;
    for (size_t i = 0; i < n; i++) lf.lfFaceName[i] = name[i];
    HANDLE font = f.CreateFontIndirectW(&lf);
    HDC dc = f.CreateCompatibleDC(nullptr);
    if (!font || !dc) { if (font) f.DeleteObject(font); if (dc) f.DeleteDC(dc); return true; }
    HANDLE old = f.SelectObject(dc, font);
    WCHAR face[32] = {};
    f.GetTextFaceW(dc, 32, face);
    f.SelectObject(dc, old); f.DeleteObject(font); f.DeleteDC(dc);
    bool found = true;
    if (const char *en = tt_ea_english((const char16_t *)lf.lfFaceName)) {
        if (!wname_ieq(face, en)) {
            for (size_t i = 0; i <= n; i++) if (lower(face[i]) != lower(lf.lfFaceName[i])) { found = false; break; }
        }
    } else {
        for (size_t i = 0; i <= n; i++) if (lower(face[i]) != lower(lf.lfFaceName[i])) { found = false; break; }
    }
    if (!key.empty()) {
        tt::ScopedLock lk(g_fam_exists_mu);
        if (tt_gdi_font_generation() == gen) {
            if (g_fam_exists_gen != gen) { g_fam_exists_cache.clear(); g_fam_exists_gen = gen; }
            if (tt::try_hash_insert_probe(g_fam_exists_cache)) g_fam_exists_cache.emplace(std::move(key), found);
        }
    }
    return found;
}
bool substitute_font_name(const WCHAR *in, WCHAR out[32])
{
    if (wname_ieq(in, "MS Shell Dlg")) {
        copy_ascii_name(out, "Microsoft Sans Serif");
        if (!family_exists(out)) copy_ascii_name(out, "Tahoma");
        if (!family_exists(out)) copy_ascii_name(out, "Arial");
        return true;
    }
    if (wname_ieq(in, "MS Shell Dlg 2")) {
        copy_ascii_name(out, "Tahoma");
        if (!family_exists(out)) copy_ascii_name(out, "Arial");
        return true;
    }
    return false;
}
}
bool gp_collection_has(const GpFontCollection *c, const WCHAR *name, WCHAR canon[32]);
bool gp_collection_private(const GpFontCollection *c);
GpFontFamily *gp_collection_family(const GpFontCollection *c, const WCHAR *name);
void gp_family_addref(GpFontFamily *f);
bool gp_family_release(GpFontFamily *f);
static WINAPI TT_NOSP GpStatus tt_GdipCreateFontFamilyFromName(const WCHAR *name, const GpFontCollection *collection, GpFontFamily **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!out || !gp_mem_writable(out, sizeof(*out))) return InvalidParameter;
    *out = nullptr;
    if (!name) return InvalidParameter;
    if (gp_collection_private(collection)) {
        /* a private collection: only its own families (GDI finds them by name: FR_PRIVATE) */
        WCHAR canon[32];
        if (!name[0] || !gp_collection_has(collection, name, canon)) return FontFamilyNotFound;
        GpFontFamily *fam = gp_collection_family(collection, canon);
        if (!fam) return OutOfMemory;
        if (!tt_probe_poke_copy(out, &fam, sizeof(fam))) { gp_family_release(fam); return InvalidParameter; }
        return Ok;
    }
    WCHAR sub[32];
    const WCHAR *want = substitute_font_name(name, sub) ? sub : name;
    if (!want[0] || !family_exists(want)) return FontFamilyNotFound;
    GpFontFamily *fam = gp_collection_family(nullptr, want);
    if (!fam) return OutOfMemory;
    if (!tt_probe_poke_copy(out, &fam, sizeof(fam))) { gp_family_release(fam); return InvalidParameter; }
    return Ok;
}
static WINAPI GpStatus generic_family(const char *a, const char *b, GpFontFamily **out)
{
    if (!out) return InvalidParameter;
    if (!gp_initialized()) return GdiplusNotInitialized;
    WCHAR n[32] = {};
    for (const char *pick : { a, b }) {
        size_t i = 0;
        for (; i < 31 && pick[i]; i++) n[i] = (WCHAR)(unsigned char)pick[i];
        n[i] = 0;
        if (family_exists(n)) break;
    }
    GpFontFamily *fam = gp_collection_family(nullptr, n);
    if (!fam) return OutOfMemory;
    if (!tt_probe_poke_copy(out, &fam, sizeof(fam))) { gp_family_release(fam); return InvalidParameter; }
    return Ok;
}
static WINAPI GpStatus tt_GdipGetGenericFontFamilySansSerif(GpFontFamily **out) { return generic_family("Microsoft Sans Serif", "Arial", out); }
static WINAPI GpStatus tt_GdipGetGenericFontFamilySerif(GpFontFamily **out) { return generic_family("Times New Roman", "Times New Roman", out); }
static WINAPI GpStatus tt_GdipGetGenericFontFamilyMonospace(GpFontFamily **out) { return generic_family("Courier New", "Courier New", out); }
/* family objects are shared and counted (gp_collection_family): a clone is the same object with one more reference */
static WINAPI TT_NOSP GpStatus tt_GdipCloneFontFamily(GpFontFamily *f, GpFontFamily **out)
{
    if (!out || !gp_mem_writable(out, sizeof(*out))) return InvalidParameter;
    *out = f;
    if (!gp_valid(f, GP_KIND_FAMILY)) return InvalidParameter;
    gp_family_addref(f);
    return Ok;
}
static WINAPI TT_NOSP GpStatus tt_GdipDeleteFontFamily(GpFontFamily *f) { if (!f) return InvalidParameter; return gp_family_release(f) ? Ok : InvalidParameter; }
static WINAPI TT_NOSP GpStatus tt_GdipGetFamilyName(const GpFontFamily *f, WCHAR *name, WORD lang)
{
    (void)lang;
    if (!f) return InvalidParameter;
    if (!name) return Ok;   /* Win11: returns Ok when name is NULL */
    if (!gp_mem_writable(name, sizeof(f->name)) || !tt_poke_copy(name, f->name, sizeof(f->name))) return InvalidParameter;
    return Ok;
}
static WINAPI GpStatus tt_GdipCreateFont(const GpFontFamily *fam, REAL size, INT style, INT unit, GpFont **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!fam || !(size > 0) || unit == UnitDisplay || unit < UnitWorld || unit > UnitMillimeter || !gp_zero_out(out)) return InvalidParameter;
    GpFont *f = new (std::nothrow) GpFont();
    if (!f) return OutOfMemory;
    f->family = *fam; f->size = size; f->style = style; f->unit = unit;
    return gp_publish_obj(out, f, GP_KIND_FONT);
}
static WINAPI TT_NOSP GpStatus tt_GdipCreateFontFromLogfontW(HDC hdc, const LOGFONTW_ *lf, GpFont **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    LOGFONTW_ lfs{};
    if (!hdc || !lf || !tt_probe_peek_copy(&lfs, lf, sizeof lfs) || !gp_zero_out(out)) return InvalidParameter;
    WCHAR face[32] = {};
    for (int i = 0; i < 31 && lfs.lfFaceName[i]; i++) face[i] = lfs.lfFaceName[i];
    if (is_bitmap_font_name(face)) return NotTrueTypeFont;
    WCHAR resolved[32] = {};
    if (substitute_font_name(face, resolved)) {
        memcpy(face, resolved, sizeof face);
    } else if (!face[0] || !family_exists(face)) {
        /* Windows GDI maps unknown/empty face with lfWeight==0 && ANSI_CHARSET to the raster System font */
        if (lfs.lfWeight == 0 && lfs.lfCharSet == 0) return NotTrueTypeFont;
        copy_ascii_name(face, "Arial");
    }
    REAL size = 12.0f;
    if (lfs.lfHeight < 0) {
        size = (REAL)(-(int64_t)lfs.lfHeight);
    } else {
        const Gdi &g = gdi();
        LOGFONTW_ q = lfs;
        memcpy(q.lfFaceName, face, sizeof q.lfFaceName);
        HANDLE hf = g.CreateFontIndirectW(&q);
        if (hf) {
            HANDLE old = g.SelectObject(hdc, hf);
            TEXTMETRIC_ tm = {};
            if (g.GetTextMetricsW(hdc, &tm) && tm.tmHeight > tm.tmInternalLeading)
                size = (REAL)(tm.tmHeight - tm.tmInternalLeading);
            g.SelectObject(hdc, old);
            g.DeleteObject(hf);
        }
    }
    GpFont *f = new (std::nothrow) GpFont();
    if (!f) return OutOfMemory;
    memcpy(f->family.name, face, sizeof f->family.name);
    f->size = size;
    f->unit = UnitWorld;
    f->style = (lfs.lfWeight >= 600 ? 1 : 0) | (lfs.lfItalic ? 2 : 0) | (lfs.lfUnderline ? 4 : 0) | (lfs.lfStrikeOut ? 8 : 0);
    return gp_publish_obj(out, f, GP_KIND_FONT);
}
static WINAPI TT_NOSP GpStatus tt_GdipCreateFontFromLogfontA(HDC hdc, const LOGFONTA_ *lf, GpFont **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    LOGFONTA_ lfs{};
    if (!hdc || !lf || !out || !tt_probe_peek_copy(&lfs, lf, sizeof lfs)) return InvalidParameter;
    LOGFONTW_ w{};
    memcpy(&w, &lfs, offsetof(LOGFONTA_, lfFaceName));
    int n = tt_acp_to_utf16(lfs.lfFaceName, (int)strnlen(lfs.lfFaceName, 31), w.lfFaceName, 31);
    w.lfFaceName[n > 0 ? n : 0] = 0;
    return tt_GdipCreateFontFromLogfontW(hdc, &w, out);
}
static WINAPI TT_NOSP GpStatus tt_GdipCreateFontFromDC(HDC hdc, GpFont **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    if (!hdc || !out || !gp_mem_writable(out, sizeof(*out))) return InvalidParameter;
    const Gdi &f = gdi();
    HANDLE font = f.GetCurrentObject(hdc, 6 /* OBJ_FONT */);
    LOGFONTW_ lf;
    if (!font || f.GetObjectW(font, sizeof lf, &lf) != (int)sizeof lf) return NotTrueTypeFont;
    return tt_GdipCreateFontFromLogfontW(hdc, &lf, out);
}
static WINAPI TT_NOSP GpStatus tt_GdipCloneFont(GpFont *f, GpFont **out)
{
    if (!gp_zero_out(out)) return InvalidParameter;
    if (!gp_valid(f, GP_KIND_FONT)) return InvalidParameter;
    GpFont *c = new (std::nothrow) GpFont(*f);
    if (!c) return OutOfMemory;
    return gp_publish_obj(out, c, GP_KIND_FONT);
}
static WINAPI TT_NOSP GpStatus tt_GdipDeleteFont(GpFont *f) { if (!gp_unreg(f, GP_KIND_FONT)) return InvalidParameter; delete f; return Ok; }
static WINAPI GpStatus tt_GdipGetFontSize(GpFont *f, REAL *s) { if (!f || !s) return InvalidParameter; return tt_probe_poke_copy(s, &f->size, sizeof(*s)) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGetFontStyle(GpFont *f, INT *s) { if (!f || !s) return InvalidParameter; return tt_poke(s, f->style) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGetFontUnit(GpFont *f, INT *u) { if (!f || !u) return InvalidParameter; return tt_poke(u, f->unit) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipGetFamily(GpFont *f, GpFontFamily **out)
{
    if (!f || !out) return InvalidParameter;
    GpFontFamily *fam = gp_collection_family(f->family.coll, f->family.name);
    if (!fam) return OutOfMemory;
    if (!tt_probe_poke_copy(out, &fam, sizeof(fam))) { gp_family_release(fam); return InvalidParameter; }
    return Ok;
}

namespace {
/* the em size in device pixels and the world -> device scale of the text */
REAL font_px(const GpGraphics *g, const GpFont *f, REAL *scale)
{
    GpMatrix dm = device_matrix(g);
    REAL sy = sqrtf(dm.m[2] * dm.m[2] + dm.m[3] * dm.m[3]);
    *scale = sy > 0 ? sy : 1;
    if (f->unit == UnitWorld || f->unit == UnitPixel) return f->size * *scale;
    REAL page = sqrtf(g->st.world.m[2] * g->st.world.m[2] + g->st.world.m[3] * g->st.world.m[3]);
    REAL dpi = (g->st.page_unit == UnitDisplay || g->st.page_unit == UnitPixel) ? g->dpix : g->dpiy;
    return f->size * unit_px(f->unit, dpi) * (page > 0 ? page : 1);
}
REAL font_px_dc(HDC dc, const GpFont *f)
{
    INT dpi = dc ? gdi().GetDeviceCaps(dc, 90) : 96;
    return f->size * unit_px(f->unit, dpi > 0 ? (REAL)dpi : 96);
}
UINT dt_flags(const GpStringFormat *fmt, bool wrap)
{
    UINT dt = 0x800 /* DT_NOPREFIX */ | 0x40 /* DT_EXPANDTABS */ | 0x100 /* DT_NOCLIP */;
    if (fmt) {
        if (fmt->hotkey == 1) dt &= ~0x800u;
        else if (fmt->hotkey == 2) dt = (dt & ~0x800u) | 0x100000 /* DT_HIDEPREFIX */;
        dt |= fmt->align == 1 ? 1 /* DT_CENTER */ : fmt->align == 2 ? 2 /* DT_RIGHT */ : 0;
        if (fmt->flags & 0x1000 /* StringFormatFlagsNoWrap */) wrap = false;
    }
    if (wrap) dt |= 0x10 /* DT_WORDBREAK */ | 0x2000 /* DT_EDITCONTROL */;
    return dt;
}
struct TextLayout { REAL x, y, w, h; INT lines; };
/* a device coordinate kept in INT range before rounding: .NET and launchers pass float.MaxValue (or 1e10) for an
 * unbounded layout rect, whose block corners and clip edges would overflow (NaN: the low end, never reached) */
REAL clamp_dev(REAL v) { return v > 1e8f ? 1e8f : v >= -1e8f ? v : -1e8f; }
bool rect_finite(const GpRectF *r) { return isfinite(r->X) && isfinite(r->Y) && isfinite(r->Width) && isfinite(r->Height); }
/* lays the text out in device pixels: the text block's position and size inside the layout rect */
bool layout_text(HDC dc, const WCHAR *s, INT n, REAL lx, REAL ly, REAL lw, REAL lh, REAL em, REAL lineh_exact, const GpStringFormat *fmt, UINT *dtf, TextLayout *out)
{
    const Gdi &f = gdi();
    REAL pad = fmt && fmt->typographic ? 0 : em / 6;   /* GDI+'s default formats leave 1/6 em horizontally */
    REAL pady = fmt && fmt->typographic ? 0 : em / 8;  /* and 1/8 em vertically */
    bool wrap = lw > 0;
    *dtf = dt_flags(fmt, wrap);
    REAL inner = lw > 0 ? (lw - 2 * pad > 1.f ? lw - 2 * pad : 1.f) : 0;
    INT eff_n = n;
    if (eff_n > 1 && s[eff_n - 1] == '\n') {
        eff_n--;
        if (eff_n > 1 && s[eff_n - 1] == '\r') eff_n--;
    }
    constexpr REAL kMaxWrapW = (REAL)0x3fffff00;
    LONG rc_right = !wrap ? 0x3fffffff : !(inner > 1.f) ? 1 : inner >= kMaxWrapW ? 0x3fffff00 : (LONG)lrintf(inner);
    RECT_ rc = { 0, 0, rc_right, 0 };
    f.DrawTextW(dc, s, eff_n, &rc, *dtf | 0x400 /* DT_CALCRECT */);
    TEXTMETRIC_ tm = {};
    f.GetTextMetricsW(dc, &tm);
    REAL tw = (REAL)(rc.right - rc.left), th = (REAL)(rc.bottom - rc.top);
    out->lines = tm.tmHeight > 0 ? (INT)((th + tm.tmHeight - 1) / tm.tmHeight) : 1;
    REAL exact_th = lineh_exact > 0 ? lineh_exact * out->lines : th;
    out->w = tw + 2 * pad; out->h = exact_th + pady;
    REAL bw = lw > 0 ? lw : out->w;
    INT align = fmt ? fmt->align : 0, lalign = fmt ? fmt->line_align : 0;
    out->x = lw > 0 || align == 0 ? lx : align == 1 ? lx - out->w / 2 : lx - out->w;
    if (lw > 0) out->x = lx + (align == 1 ? (bw - out->w) / 2 : align == 2 ? bw - out->w : 0);
    out->y = lh > 0 ? ly + (lalign == 1 ? (lh - out->h) / 2 : lalign == 2 ? lh - out->h : 0) : ly - (lalign == 1 ? out->h / 2 : lalign == 2 ? out->h : 0);
    return true;
}
REAL font_em_world(const GpGraphics *g, const GpFont *f)
{
    if (f->unit == UnitWorld) return f->size;
    REAL dpi = (g->st.page_unit == UnitDisplay || g->st.page_unit == UnitPixel) ? g->dpix : g->dpiy;
    REAL ps = g->st.page_unit == UnitDisplay ? 1.0f : g->st.page_scale;
    REAL pu = g->st.page_unit == UnitDisplay ? (g->printer ? dpi / 100.0f : 1.0f)
            : g->st.page_unit == UnitPixel ? 1.0f : unit_px(g->st.page_unit, dpi);
    REAL ppx = pu * ps;
    return f->size * unit_px(f->unit, dpi) / (ppx > 0 ? ppx : 1.0f);
}
bool append_glyph_outline(HDC dc, UINT ch, bool glyph_idx, REAL ox, REAL oy, REAL k, GpPath &p)
{
    const Gdi &f = gdi();
    if (!f.GetGlyphOutlineW) return true;
    DWORD id[4] = { 0x10000, 0, 0, 0x10000 };
    asm volatile("" : "+m"(id));
    struct { UINT bx, by; LONG gx, gy; short cx, cy; } gm{};
    UINT flags = 2u /* GGO_NATIVE */ | 0x100u /* GGO_UNHINTED */ | (glyph_idx ? 0x80u /* GGO_GLYPH_INDEX */ : 0u);
    DWORD sz = f.GetGlyphOutlineW(dc, ch, flags, &gm, 0, nullptr, id);
    if (sz == 0xffffffffu || !sz) return true;
    GuestStage<BYTE, 2048> buf;
    if (!buf.alloc(sz)) return false;
    if (f.GetGlyphOutlineW(dc, ch, flags, &gm, sz, buf.p, id) == 0xffffffffu) return true;
    auto fx = [](const BYTE *q) { int32_t v; memcpy(&v, q, 4); return v / 65536.f; };
    auto pt = [&](const BYTE *q) { return GpPointF{ ox + fx(q) * k, oy - fx(q + 4) * k }; };
    size_t max_pts = (size_t)(sz / 8u + 2u) * 3u;
    size_t need_p = 0, need_t = 0;
    if (!tt::checked_add(p.pts.size(), max_pts, &need_t) ||
        !tt::checked_mul(need_t, sizeof(GpPointF) + sizeof(BYTE), &need_p) ||
        !tt::try_alloc_probe(need_p))
        return false;
    p.pts.reserve(need_t);
    p.types.reserve(need_t);
    size_t o = 0;
    while (o + 16 <= sz) {
        DWORD cb; memcpy(&cb, buf.p + o, 4);
        if (cb < 16 || cb > sz - o) break;
        size_t end = o + cb;
        GpPointF start = pt(buf.p + o + 8);
        p.pts.push_back(start); p.types.push_back(PathPointTypeStart);
        GpPointF cur = start;
        size_t c = o + 16;
        while (c + 4 <= end) {
            WORD type, cpfx; memcpy(&type, buf.p + c, 2); memcpy(&cpfx, buf.p + c + 2, 2);
            const BYTE *q = buf.p + c + 4;
            if ((size_t)cpfx > (end - c - 4) / 8u) break;
            if (type == 1 /* TT_PRIM_LINE */) {
                for (WORD i = 0; i < cpfx; i++) { cur = pt(q + 8 * i); p.pts.push_back(cur); p.types.push_back(PathPointTypeLine); }
            } else if (type == 2 /* TT_PRIM_QSPLINE */) {
                for (WORD i = 0; i + 1 < cpfx; i++) {
                    GpPointF ctl = pt(q + 8 * i), nxt = pt(q + 8 * (i + 1));
                    GpPointF end_pt = i + 2 < cpfx ? GpPointF{ (ctl.X + nxt.X) / 2, (ctl.Y + nxt.Y) / 2 } : nxt;
                    p.pts.push_back(GpPointF{ cur.X + 2.f / 3 * (ctl.X - cur.X), cur.Y + 2.f / 3 * (ctl.Y - cur.Y) });
                    p.pts.push_back(GpPointF{ end_pt.X + 2.f / 3 * (ctl.X - end_pt.X), end_pt.Y + 2.f / 3 * (ctl.Y - end_pt.Y) });
                    p.pts.push_back(end_pt);
                    for (int k3 = 0; k3 < 3; k3++) p.types.push_back(PathPointTypeBezier);
                    cur = end_pt;
                }
            } else if (type == 3 /* TT_PRIM_CSPLINE */) {
                for (WORD i = 0; i + 2 < cpfx; i += 3) {
                    for (int k3 = 0; k3 < 3; k3++) { p.pts.push_back(pt(q + 8 * (i + k3))); p.types.push_back(PathPointTypeBezier); }
                    cur = p.pts.back();
                }
            }
            c += 4 + 8 * (size_t)cpfx;
        }
        p.types.back() |= PathPointTypeCloseSubpath;
        o += cb;
    }
    return true;
}
}

static WINAPI TT_NOSP GpStatus tt_GdipDrawString(GpGraphics *g, const WCHAR *s, INT n, const GpFont *font, const GpRectF *rect, const GpStringFormat *fmt, const GpBrush *brush)
{
    if (!g || !s || !font || !rect || !brush || !gp_valid(g, GP_KIND_GRAPHICS) || !gp_mem_readable(rect, sizeof(*rect))) return InvalidParameter;
    GpRectF rc_in{};
    memcpy(&rc_in, rect, sizeof(rc_in));
    if (!rect_finite(&rc_in)) return InvalidParameter;
    if (n == -1) {
        size_t slen = 0;
        if (!tt_safe_wcsnlen(s, (size_t)INT_MAX, &slen)) return InvalidParameter;
        n = (INT)slen;
    }
    if (n < 0) return InvalidParameter;
    if (n && !gp_probe_read_array(s, (size_t)n, sizeof(WCHAR))) return InvalidParameter;
    GP_LOCK(g);
    if (!gp_valid(font, GP_KIND_FONT) || !gp_valid(brush, GP_KIND_BRUSH) ||
        (fmt && !gp_valid(fmt, GP_KIND_STRFMT)))
        return InvalidParameter;
    if (!n) return Ok;
    bool noclip = fmt && (fmt->flags & 0x4000);
    if (!noclip && ((rc_in.Width < 0 && rc_in.Height != 0) || (rc_in.Height < 0 && rc_in.Width > 0))) return Ok;
    GpMatrix dm = device_matrix(g);
    if (dm.m[1] != 0 || dm.m[2] != 0) {
        /* rotated/sheared text: outline path flattened through full device affine transform */
        auto add_str = (GpStatus (WINAPI *)(GpPath *, const WCHAR *, INT, const GpFontFamily *, INT, REAL, const GpRectF *, const GpStringFormat *))GP_API("gdiplus", "GdipAddPathString");
        if (!add_str) return GenericError;
        GpFontFamily *fam = gp_collection_family(font->family.coll, font->family.name);
        if (!fam) return OutOfMemory;
        GpPath path;
        gp_obj_reg(&path, GP_KIND_PATH);
        GpStatus pst = add_str(&path, s, n, fam, font->style, font_em_world(g, font), &rc_in, fmt);
        gp_obj_unreg(&path, GP_KIND_PATH);
        gp_family_release(fam);
        if (pst != Ok || path.pts.empty()) return pst;
        std::vector<Poly> figs;
        flatten(path, dm, FlatnessDefault, figs, nullptr);
        if (figs.empty()) return Ok;
        RTree saved_clip;
        bool pushed_clip = !noclip && rc_in.Width > 0 && rc_in.Height > 0;
        if (pushed_clip) {
            RTree rc_base = rn_rect(rc_in.X, rc_in.Y, rc_in.Width, rc_in.Height);
            RTree rc_node = rc_base ? rn_transform(rc_base, dm) : RTree{};
            if (!rc_node) return OutOfMemory;
            RTree combined = g->st.clip ? rn_combine(g->st.clip, rc_node, CombineModeIntersect) : rc_node;
            if (!combined) return OutOfMemory;
            saved_clip = std::move(g->st.clip);
            g->st.clip = std::move(combined);
        }
        GpStatus st = fill_polys(g, figs, true, brush);
        if (pushed_clip) g->st.clip = std::move(saved_clip);
        return st;
    }
    REAL scale, em = font_px(g, font, &scale);
    const Gdi &f = gdi();
    bool aa = g->st.text_hint != 1 && g->st.text_hint != 2;   /* SingleBitPerPixel(GridFit) are aliased */
    GpFontDC fd(font, em, aa ? 4 /* ANTIALIASED_QUALITY */ : 3 /* NONANTIALIASED_QUALITY */);
    if (!fd.ok()) return OutOfMemory;
    HDC dc = fd.dc;
    GpPointF o = xf(dm, rc_in.X, rc_in.Y);
    REAL lw = rc_in.Width * fabsf(dm.m[0]), lh = rc_in.Height * fabsf(dm.m[3]);
    UINT dtf;
    TextLayout tl;
    UINT dm_m[4];
    REAL lineh_px = gp_design_metrics(&font->family, font->style, dm_m) ? em * dm_m[3] / dm_m[0] : 0;
    layout_text(dc, s, n, o.X, o.Y, lw, lh, em, lineh_px, fmt, &dtf, &tl);
    REAL pad = fmt && fmt->typographic ? 0 : em / 6;
    /* the text block, clipped to the layout rect unless NoClip */
    INT x0 = (INT)floorf(clamp_dev(tl.x)), y0 = (INT)floorf(clamp_dev(tl.y));
    INT x1 = (INT)ceilf(clamp_dev(tl.x + tl.w)) + 1, y1 = (INT)ceilf(clamp_dev(tl.y + tl.h)) + 1;
    if (!noclip && lw > 0 && lh > 0) {
        x0 = std::max(x0, (INT)floorf(clamp_dev(o.X))); y0 = std::max(y0, (INT)floorf(clamp_dev(o.Y)));
        x1 = std::min(x1, (INT)ceilf(clamp_dev(o.X + lw))); y1 = std::min(y1, (INT)ceilf(clamp_dev(o.Y + lh)));
    }
    GpStatus st = Ok;
    ClipCursor cc;
    if (clip_rect(g, x0, y0, x1, y1, &cc)) {
        /* white text on black in a 32 bpp DIB of the visible part: the coverage */
        INT w = x1 - x0, h = y1 - y0;
        uint32_t src_sbo[512];
        tt::TryBuf src_heap;
        uint32_t *src = src_sbo;
        if ((size_t)w > 512u) {
            size_t sb = 0;
            if (!tt::checked_mul((size_t)w, sizeof(uint32_t), &sb) || !src_heap.resize(sb))
                st = OutOfMemory;
            else
                src = reinterpret_cast<uint32_t *>(src_heap.data());
        }
        if (st == Ok) {
            TextDibHold tdib(g, w, h);
            if (!tdib.ok) st = OutOfMemory;
            else {
                HANDLE oldb = f.SelectObject(dc, tdib.c.dib);
                f.SetBkMode(dc, 1 /* TRANSPARENT */);
                f.SetTextColor(dc, 0xffffff);
                RECT_ rc = { (LONG)lrintf(clamp_dev(tl.x + pad)) - x0, (LONG)lrintf(clamp_dev(tl.y)) - y0, (LONG)lrintf(clamp_dev(tl.x + tl.w - pad)) - x0, (LONG)lrintf(clamp_dev(tl.y + tl.h)) - y0 };
                if (rc.right <= rc.left) rc.right = rc.left + 1;
                f.DrawTextW(dc, s, n, &rc, dtf);
                Surf sf;
                st = surf_begin(g, x0, y0, x1, y1, sf);
                if (st == Ok) {
                    Paint paint(brush, dm, g->st.origin_x, g->st.origin_y, g->st.interp);
                    bool copy = g->st.compositing == CompositingModeSourceCopy;
                    const size_t dib_stride = (size_t)tdib.c.w * 4u;
                    for (INT y = 0; y < h; y++) {
                        const BYTE *m = tdib.c.bits + (size_t)y * dib_stride;
                        BYTE *row = sf.p + (intptr_t)y * sf.stride;
                        cc.row(y + y0, x0, x1, [&](INT ra, INT rb) {
                            paint.span(ra, rb, y + y0, src);
                            for (INT x = ra - x0; x < rb - x0; x++) {
                                UINT c = std::max({ m[x * 4], m[x * 4 + 1], m[x * 4 + 2] });
                                if (c) blend(row + x * 4, src[x - (ra - x0)], c == 255 ? 256 : c, copy);
                            }
                        });
                    }
                    st = surf_end(g, sf);
                }
                f.SelectObject(dc, oldb);
            }
        }
    }
    return st;
}

/* glyphs (or characters with DriverStringOptionsCmapLookup) at their own baseline positions */
static WINAPI TT_NOSP GpStatus tt_GdipDrawDriverString(GpGraphics *g, const WORD *text, INT n, const GpFont *font, const GpBrush *brush,
                                                       const GpPointF *pos, INT flags, const GpMatrix *m)
{
    if (!g || !text || !font || !brush || !pos) return InvalidParameter;
    if (!gp_valid(g, GP_KIND_GRAPHICS) || !gp_valid(font, GP_KIND_FONT) || !gp_valid(brush, GP_KIND_BRUSH) || (m && !gp_valid(m, GP_KIND_MATRIX))) return InvalidParameter;
    if (n == -1) {
        size_t slen = 0;
        if (!tt_safe_wcsnlen(text, (size_t)INT_MAX, &slen)) return InvalidParameter;
        n = (INT)slen;
    }
    if (n < 0) return InvalidParameter;   /* Windows ignores unknown option bits (0x10, 0x100) */
    if (n && (!gp_probe_read_array(text, (size_t)n, sizeof(WORD)) || !gp_probe_read_array(pos, (flags & 4) ? 1u : (size_t)n, sizeof(GpPointF)))) return InvalidParameter;
    if (flags & 2 /* Vertical */) return NotImplemented;   /* Windows: unsupported too */
    GP_LOCK(g);
    if (!n) return Ok;
    if (gp_has_meta(g) && meta_is_recording(g)) { meta_rec_draw_driver_string(g, text, n, font, brush, pos, flags, m); return Ok; }
    GpMatrix dm = device_matrix(g);
    if (m) dm = mul(*m, dm);
    if (dm.m[1] != 0 || dm.m[2] != 0) {
        const REAL ref = 1024.f;
        GpFontDC fd(font, ref, 4);
        if (!fd.ok()) return OutOfMemory;
        HDC dc = fd.dc;
        REAL k = font_em_world(g, font) / ref;
        typedef BOOL (WINAPI *ext_t)(HDC, const WORD *, int, int, int *, int *, void *);
        auto ext = (flags & 1) ? (ext_t)GP_API("gdi32", "GetTextExtentExPointW")
                               : (ext_t)GP_API("gdi32", "GetTextExtentExPointI");
        GpPath path;
        GpPointF cur_pos = pos[0];
        GpStatus st = Ok;
        for (INT i = 0; i < n; i++) {
            GpPointF wp = (flags & 4) ? cur_pos : pos[i];
            if (!append_glyph_outline(dc, text[i], (flags & 1) == 0, wp.X, wp.Y, k, path)) { st = OutOfMemory; break; }
            if ((flags & 4) && i + 1 < n && ext) {
                INT fit = 0, a = 0; LONG sz[2] = {};
                ext(dc, text + i, 1, 0, &fit, &a, sz);
                cur_pos.X += (REAL)sz[0] * k;
            }
        }
        if (st != Ok || path.pts.empty()) return st;
        std::vector<Poly> figs;
        flatten(path, dm, FlatnessDefault, figs, nullptr);
        return figs.empty() ? Ok : fill_polys(g, figs, true, brush);
    }
    REAL scale, em = font_px(g, font, &scale);
    const Gdi &f = gdi();
    bool aa = g->st.text_hint != 1 && g->st.text_hint != 2;
    GpFontDC fd(font, em, aa ? 4 : 3);
    if (!fd.ok()) return OutOfMemory;
    HDC dc = fd.dc;
    TEXTMETRIC_ tm = {};
    f.GetTextMetricsW(dc, &tm);
    /* the device positions of the glyph origins; with RealizedAdvance only the first is given */
    size_t dp_bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(GpPointF), &dp_bytes)) return OutOfMemory;
    std::unique_ptr<GpPointF[], decltype(&free)> dp((GpPointF *)malloc(dp_bytes), &free);
    GuestStage<INT, 256> dx;
    if (!dp || !dx.alloc((size_t)n)) return OutOfMemory;
    typedef BOOL (WINAPI *ext_t)(HDC, const WORD *, int, int, int *, int *, void *);
    auto ext = (flags & 1) ? (ext_t)GP_API("gdi32", "GetTextExtentExPointW")
                           : (ext_t)GP_API("gdi32", "GetTextExtentExPointI");
    bool has_surr = false;
    if (flags & 1) for (INT i = 0; i < n; i++) if (text[i] >= 0xD800 && text[i] <= 0xDFFF) { has_surr = true; break; }
    LONG sz_tot[2] = {};
    if (!has_surr && ext && ext(dc, text, n, 0, nullptr, dx.p, sz_tot) != FALSE) {
        for (INT i = n - 1; i > 0; i--) dx.p[i] -= dx.p[i - 1];
    } else {
        for (INT i = 0; i < n; i++) {
            INT fit = 0, a = 0; LONG sz[2] = {};
            if (ext) ext(dc, text + i, 1, 0, &fit, &a, sz);
            dx.p[i] = (INT)sz[0];
        }
    }
    for (INT i = 0; i < n; i++)
        dp[i] = (flags & 4) && i ? GpPointF{ dp[i - 1].X + dx.p[i - 1], dp[i - 1].Y } : xf(dm, pos[i].X, pos[i].Y);
    REAL minx = 1e30f, maxx = -1e30f, miny = 1e30f, maxy = -1e30f;
    for (INT i = 0; i < n; i++) {
        minx = std::min(minx, dp[i].X); maxx = std::max(maxx, dp[i].X + dx.p[i] + tm.tmHeight);
        miny = std::min(miny, dp[i].Y - tm.tmAscent); maxy = std::max(maxy, dp[i].Y + tm.tmDescent);
    }
    INT x0 = (INT)floorf(clamp_dev(minx)) - 1, y0 = (INT)floorf(clamp_dev(miny)) - 1;
    INT x1 = (INT)ceilf(clamp_dev(maxx)) + 1, y1 = (INT)ceilf(clamp_dev(maxy)) + 1;
    GpStatus st = Ok;
    ClipCursor cc;
    if (clip_rect(g, x0, y0, x1, y1, &cc)) {
        INT w = x1 - x0, h = y1 - y0;
        uint32_t src_sbo[512];
        tt::TryBuf src_heap;
        uint32_t *src = src_sbo;
        if ((size_t)w > 512u) {
            size_t sb = 0;
            if (!tt::checked_mul((size_t)w, sizeof(uint32_t), &sb) || !src_heap.resize(sb))
                st = OutOfMemory;
            else
                src = reinterpret_cast<uint32_t *>(src_heap.data());
        }
        if (st == Ok) {
            TextDibHold tdib(g, w, h);
            if (!tdib.ok) st = OutOfMemory;
            else {
                HANDLE oldb = f.SelectObject(dc, tdib.c.dib);
                f.SetBkMode(dc, 1);
                f.SetTextColor(dc, 0xffffff);
                auto textout = (BOOL (WINAPI *)(HDC, int, int, UINT, const void *, const WORD *, UINT, const INT *))GP_API("gdi32", "ExtTextOutW");
                auto align = (UINT (WINAPI *)(HDC, UINT))GP_API("gdi32", "SetTextAlign");
                UINT old_align = align(dc, 24 /* TA_BASELINE */);
                const UINT eto = (flags & 1) ? 0 : 0x10 /* ETO_GLYPH_INDEX */;
                if (has_surr || (font->style & 12)) {
                    for (INT i = 0; i < n; i++)
                        textout(dc, (INT)lrintf(clamp_dev(dp[i].X)) - x0, (INT)lrintf(clamp_dev(dp[i].Y)) - y0, eto, nullptr, text + i, 1, nullptr);
                } else {
                    for (INT i = 0; i < n; ) {
                        INT rx = (INT)lrintf(clamp_dev(dp[i].X)) - x0;
                        INT ry = (INT)lrintf(clamp_dev(dp[i].Y)) - y0;
                        INT prev_x = rx;
                        INT j = i + 1;
                        while (j < n) {
                            INT ny = (INT)lrintf(clamp_dev(dp[j].Y)) - y0;
                            if (ny != ry) break;
                            INT nx = (INT)lrintf(clamp_dev(dp[j].X)) - x0;
                            int64_t step = (int64_t)nx - (int64_t)prev_x;
                            if (step < INT_MIN || step > INT_MAX) break;
                            dx.p[j - 1 - i] = (INT)step;
                            prev_x = nx;
                            j++;
                        }
                        INT run_len = j - i;
                        if (run_len == 1) {
                            textout(dc, rx, ry, eto, nullptr, text + i, 1, nullptr);
                        } else {
                            dx.p[run_len - 1] = dx.p[j - 1];
                            textout(dc, rx, ry, eto, nullptr, text + i, (UINT)run_len, dx.p);
                        }
                        i = j;
                    }
                }
                align(dc, old_align);
                Surf sf;
                st = surf_begin(g, x0, y0, x1, y1, sf);
                if (st == Ok) {
                    Paint paint(brush, dm, g->st.origin_x, g->st.origin_y, g->st.interp);
                    bool copy = g->st.compositing == CompositingModeSourceCopy;
                    const size_t dib_stride = (size_t)tdib.c.w * 4u;
                    for (INT y = 0; y < h; y++) {
                        const BYTE *mk = tdib.c.bits + (size_t)y * dib_stride;
                        BYTE *row = sf.p + (intptr_t)y * sf.stride;
                        cc.row(y + y0, x0, x1, [&](INT ra, INT rb) {
                            paint.span(ra, rb, y + y0, src);
                            for (INT x = ra - x0; x < rb - x0; x++) {
                                UINT c = std::max({ mk[x * 4], mk[x * 4 + 1], mk[x * 4 + 2] });
                                if (c) blend(row + x * 4, src[x - (ra - x0)], c == 255 ? 256 : c, copy);
                            }
                        });
                    }
                    st = surf_end(g, sf);
                }
                f.SelectObject(dc, oldb);
            }
        }
    }
    return st;
}

static WINAPI TT_NOSP GpStatus tt_GdipMeasureString(GpGraphics *g, const WCHAR *s, INT n, const GpFont *font, const GpRectF *rect, const GpStringFormat *fmt,
                                                    GpRectF *bounds, INT *fitted, INT *lines)
{
    if (!g || !s || !font || !rect || !bounds || !gp_mem_readable(rect, sizeof(*rect))) return InvalidParameter;
    GpRectF rc_in{};
    memcpy(&rc_in, rect, sizeof(rc_in));
    if (!rect_finite(&rc_in)) return InvalidParameter;
    if (!gp_mem_writable(bounds, sizeof(*bounds)) || (fitted && !gp_mem_writable(fitted, sizeof(*fitted))) ||
        (lines && !gp_mem_writable(lines, sizeof(*lines)))) return InvalidParameter;
    if (n == -1) {
        size_t slen = 0;
        if (!tt_safe_wcsnlen(s, (size_t)INT_MAX, &slen)) return InvalidParameter;
        n = (INT)slen;
    }
    if (n < 0) return OutOfMemory;
    if (n && !gp_probe_read_array(s, (size_t)n, sizeof(WCHAR))) return InvalidParameter;
    GpRectF out_b{};
    INT out_fit = 0, out_lines = 0;
    {
        GP_LOCK(g);
        GpMatrix dm = device_matrix(g);
        REAL scale, em = font_px(g, font, &scale);
        REAL sy = hypotf(dm.m[2], dm.m[3]);
        if (!(sy > 0)) sy = 1;
        const Gdi &f = gdi();
        GpFontDC fd(font, em, 4);
        if (!fd.ok()) return OutOfMemory;
        HDC dc = fd.dc;
        TextLayout tl = { 0, 0, 0, 0, 0 };
        UINT dtf;
        UINT dm_m[4];
        REAL lineh_px = gp_design_metrics(&font->family, font->style, dm_m) ? em * dm_m[3] / dm_m[0] : 0;
        bool vert = fmt && (fmt->flags & 0x2 /* DirectionVertical */);
        bool noclip = fmt && (fmt->flags & 0x4000 /* NoClip */);
        bool nowrap = fmt && (fmt->flags & 0x1000 /* NoWrap */);
        REAL lx = (vert ? rc_in.Y : rc_in.X) * sy, ly = (vert ? rc_in.X : rc_in.Y) * sy;
        REAL lw = (vert ? rc_in.Height : rc_in.Width) * sy, lh = (vert ? rc_in.Width : rc_in.Height) * sy;
        INT fit_n = n;
        if (n) {
            if (nowrap && lw > 0 && f.GetTextExtentExPointW) {
                REAL pad = fmt && fmt->typographic ? 0 : em / 6;
                REAL inner = lw - 2 * pad;
                GuestStage<int, 256> adv;
                if (!adv.alloc((size_t)n)) return OutOfMemory;
                SIZE_ sz = {}; int gf = 0;
                f.GetTextExtentExPointW(dc, s, n, 0, &gf, adv.p, &sz);
                INT k = 0;
                while (k < n && (REAL)adv.p[k] <= inner + 0.005f * sy) k++;
                fit_n = std::max(k, 1);
                if (inner <= 0) fit_n = 1;
            }
            layout_text(dc, s, fit_n, lx, ly, nowrap ? 0 : lw, lh, em, lineh_px, fmt, &dtf, &tl);
            if (nowrap && lw > 0) {
                INT align = fmt ? fmt->align : 0;
                tl.x = lx + (align == 1 ? (lw - tl.w) / 2 : align == 2 ? lw - tl.w : 0);
            }
        }
        if (vert) {
            out_b = GpRectF{ tl.y / sy, tl.x / sy, tl.h / sy, tl.w / sy };
            if (!noclip && rc_in.Width > 0 && out_b.Width > rc_in.Width) out_b.Width = rc_in.Width;
        } else {
            out_b = GpRectF{ tl.x / sy, tl.y / sy, tl.w / sy, tl.h / sy };
            if (!noclip && rc_in.Height > 0 && out_b.Height > rc_in.Height) out_b.Height = rc_in.Height;
        }
        out_fit = n ? fit_n : 0;
        out_lines = n ? tl.lines : 0;
    }
    if (!tt_poke_copy(bounds, &out_b, sizeof(out_b)) ||
        (fitted && !tt_poke(fitted, out_fit)) ||
        (lines && !tt_poke(lines, out_lines))) return InvalidParameter;
    return Ok;
}

/* the GDI text metrics of font at em pixels; false: no DC */
static WINAPI TT_NOSP bool font_tm(const GpFont *font, REAL em, TEXTMETRIC_ *tm)
{
    GpFontDC fd(font, em, 4);
    if (!fd.ok()) return false;
    *tm = {};
    gdi().GetTextMetricsW(fd.dc, tm);
    return true;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetFontHeight(const GpFont *font, const GpGraphics *g, REAL *h)
{
    if (!font || !h) return InvalidParameter; GP_LOCK((GpGraphics *)g);
    UINT m[4];
    if (gp_design_metrics(&font->family, font->style, m)) {
        REAL dpi = g ? g->dpiy : 96.f;
        REAL sz;
        if (!g) {
            sz = font->size * unit_px(font->unit, 96.f);
        } else if (font->unit == UnitWorld) {
            sz = font->size;
        } else {
            REAL px = font->size * unit_px(font->unit, dpi);
            REAL ps = g->st.page_unit == UnitDisplay ? 1.0f : g->st.page_scale;
            REAL page_sy = (g->st.page_unit == UnitDisplay ? (g->printer ? dpi / 100.0f : 1.0f)
                          : g->st.page_unit == UnitPixel ? 1.0f : unit_px(g->st.page_unit, dpi)) * ps;
            sz = page_sy > 0 ? px / page_sy : px;
        }
        REAL out_h = sz * m[3] / m[0];
        return tt_probe_poke_copy(h, &out_h, sizeof(out_h)) ? Ok : InvalidParameter;
    }
    REAL scale = 1, em = g ? font_px(g, font, &scale) : font_px_dc(nullptr, font);
    TEXTMETRIC_ tm;
    if (!font_tm(font, em, &tm)) return OutOfMemory;
    REAL px = (REAL)(tm.tmHeight + tm.tmExternalLeading);
    REAL out_h = px / scale;
    return tt_probe_poke_copy(h, &out_h, sizeof(out_h)) ? Ok : InvalidParameter;
}
static WINAPI TT_NOSP GpStatus tt_GdipGetLogFontW(GpFont *font, GpGraphics *g, LOGFONTW_ *lf)
{
    if (!font || !g || !lf || !gp_mem_writable(lf, sizeof(*lf))) return InvalidParameter;
    LOGFONTW_ out = {};
    {
        GP_LOCK(g);
        GpMatrix dm = device_matrix(g);
        REAL det = dm.m[0] * dm.m[3] - dm.m[1] * dm.m[2];
        REAL bx = hypotf(dm.m[0], dm.m[1]);
        REAL sy_perp = bx > 0 ? det / bx : 1.0f;
        REAL em_signed;
        if (font->unit == UnitWorld || font->unit == UnitPixel) {
            em_signed = font->size * sy_perp;
        } else {
            REAL scale, em = font_px(g, font, &scale);
            REAL ratio = scale > 0 ? sy_perp / scale : 1.0f;
            em_signed = em * ratio;
        }
        constexpr REAL kMaxEm = 2147483520.f;
        LONG h_px = !isfinite(em_signed) ? (isnan(em_signed) ? 0 : (em_signed > 0 ? 2147483647 : -2147483647))
                  : em_signed > kMaxEm ? 2147483647
                  : em_signed < -kMaxEm ? -2147483647
                  : (LONG)lrintf(em_signed);
        out.lfHeight = -h_px;
        /* the baseline's direction on the device (world transform), as GDI's tenths of a degree counter-clockwise */
        double ang = -atan2((double)dm.m[1], (double)dm.m[0]) / M_PI * 1800.0;
        LONG esc = isfinite(ang) ? (LONG)lrint(std::clamp(ang, -1800.0, 1800.0)) : 0;
        out.lfEscapement = out.lfOrientation = esc < 0 ? esc + 3600 : esc;
        out.lfWeight = font->style & 1 ? 700 : 400;
        out.lfItalic = (font->style & 2) != 0; out.lfUnderline = (font->style & 4) != 0; out.lfStrikeOut = (font->style & 8) != 0;
        TEXTMETRIC_ tm;
        if (is_symbol_font_name(font->family.name)) out.lfCharSet = 2 /* SYMBOL_CHARSET */;
        else out.lfCharSet = font_tm(font, fabsf(em_signed) > 1 ? fabsf(em_signed) : 1, &tm) ? tm.tmCharSet : 1;
        memcpy(out.lfFaceName, font->family.name, sizeof out.lfFaceName);
    }
    if (!tt_poke_copy(lf, &out, sizeof(out))) return InvalidParameter;
    return Ok;
}

/* ---------------------------------------------------------------- string formats */
static WINAPI GpStatus tt_GdipCreateStringFormat(INT flags, WORD lang, GpStringFormat **out)
{
    if (!gp_initialized()) return GdiplusNotInitialized;
    (void)lang;
    if (!gp_zero_out(out)) return InvalidParameter;
    GpStringFormat *f = new (std::nothrow) GpStringFormat();
    if (!f) return OutOfMemory;
    f->flags = flags;
    return gp_publish_obj(out, f, GP_KIND_STRFMT);
}
/* registered once so the drawing and measuring calls that validate a format accept them (Delete skips them) */
static GpStringFormat *g_generic_default_fmt = nullptr;
static pthread_once_t g_generic_default_once = PTHREAD_ONCE_INIT;
static void generic_default_fmt_init()
{
    alignas(GpStringFormat) static unsigned char storage[sizeof(GpStringFormat)];
    GpStringFormat *f = new (storage) GpStringFormat;
    gp_obj_reg(f, GP_KIND_STRFMT);
    __atomic_store_n(&g_generic_default_fmt, f, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static GpStringFormat *generic_default_fmt_slow()
{
    pthread_once(&g_generic_default_once, generic_default_fmt_init);
    return __atomic_load_n(&g_generic_default_fmt, __ATOMIC_ACQUIRE);
}
static inline GpStringFormat *generic_default_fmt()
{
    GpStringFormat *f = __atomic_load_n(&g_generic_default_fmt, __ATOMIC_ACQUIRE);
    return __builtin_expect(f != nullptr, 1) ? f : generic_default_fmt_slow();
}
static GpStringFormat *g_generic_typographic_fmt = nullptr;
static pthread_once_t g_generic_typographic_once = PTHREAD_ONCE_INIT;
static void generic_typographic_fmt_init()
{
    alignas(GpStringFormat) static unsigned char storage[sizeof(GpStringFormat)];
    GpStringFormat *f = new (storage) GpStringFormat;
    f->flags = 0x4000 | 0x2000 | 0x4;   /* NoClip | LineLimit | NoFitBlackBox */
    f->trimming = 0;
    f->typographic = true;
    gp_obj_reg(f, GP_KIND_STRFMT);
    __atomic_store_n(&g_generic_typographic_fmt, f, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static GpStringFormat *generic_typographic_fmt_slow()
{
    pthread_once(&g_generic_typographic_once, generic_typographic_fmt_init);
    return __atomic_load_n(&g_generic_typographic_fmt, __ATOMIC_ACQUIRE);
}
static inline GpStringFormat *generic_typographic_fmt()
{
    GpStringFormat *f = __atomic_load_n(&g_generic_typographic_fmt, __ATOMIC_ACQUIRE);
    return __builtin_expect(f != nullptr, 1) ? f : generic_typographic_fmt_slow();
}
static WINAPI GpStatus tt_GdipStringFormatGetGenericDefault(GpStringFormat **out)
{
    if (!out) return InvalidParameter;
    if (!gp_initialized()) return GdiplusNotInitialized;
    GpStringFormat *f = generic_default_fmt();
    return tt_probe_poke_copy(out, &f, sizeof f) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipStringFormatGetGenericTypographic(GpStringFormat **out)
{
    if (!out) return InvalidParameter;
    if (!gp_initialized()) return GdiplusNotInitialized;
    GpStringFormat *f = generic_typographic_fmt();
    return tt_probe_poke_copy(out, &f, sizeof f) ? Ok : InvalidParameter;
}
static WINAPI GpStatus tt_GdipCloneStringFormat(const GpStringFormat *f, GpStringFormat **out)
{
    if (!gp_zero_out(out)) return InvalidParameter;
    if (!f || (f != __atomic_load_n(&g_generic_default_fmt, __ATOMIC_ACQUIRE) &&
               f != __atomic_load_n(&g_generic_typographic_fmt, __ATOMIC_ACQUIRE) &&
               !gp_obj_valid(f, GP_KIND_STRFMT)))
        return InvalidParameter;
    GpStringFormat *c = new (std::nothrow) GpStringFormat(*f);
    if (!c) return OutOfMemory;
    return gp_publish_obj(out, c, GP_KIND_STRFMT);
}
static WINAPI GpStatus tt_GdipDeleteStringFormat(GpStringFormat *f)
{
    if (!f) return InvalidParameter;
    if (f == __atomic_load_n(&g_generic_default_fmt, __ATOMIC_ACQUIRE) ||
        f == __atomic_load_n(&g_generic_typographic_fmt, __ATOMIC_ACQUIRE))
        return Ok;
    if (!gp_obj_unreg(f, GP_KIND_STRFMT)) return InvalidParameter;
    delete f;
    return Ok;
}
static WINAPI GpStatus tt_GdipSetStringFormatAlign(GpStringFormat *f, INT a) { if (!f || a < 0 || a > 2) return InvalidParameter; f->align = a; return Ok; }
static WINAPI GpStatus tt_GdipGetStringFormatAlign(GpStringFormat *f, INT *a) { if (!f || !a) return InvalidParameter; return tt_poke(a, f->align) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetStringFormatLineAlign(GpStringFormat *f, INT a) { if (!f || a < 0 || a > 2) return InvalidParameter; f->line_align = a; return Ok; }
static WINAPI GpStatus tt_GdipGetStringFormatLineAlign(GpStringFormat *f, INT *a) { if (!f || !a) return InvalidParameter; return tt_poke(a, f->line_align) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetStringFormatFlags(GpStringFormat *f, INT v) { if (!f) return InvalidParameter; f->flags = v; return Ok; }
static WINAPI GpStatus tt_GdipGetStringFormatFlags(GpStringFormat *f, INT *v) { if (!f || !v) return InvalidParameter; return tt_poke(v, f->flags) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetStringFormatHotkeyPrefix(GpStringFormat *f, INT v) { if (!f || v < 0 || v > 2) return InvalidParameter; f->hotkey = v; return Ok; }
static WINAPI GpStatus tt_GdipGetStringFormatHotkeyPrefix(GpStringFormat *f, INT *v) { if (!f || !v) return InvalidParameter; return tt_poke(v, f->hotkey) ? Ok : InvalidParameter; }
static WINAPI GpStatus tt_GdipSetStringFormatTrimming(GpStringFormat *f, INT v) { if (!f || v < 0 || v > 5) return InvalidParameter; f->trimming = v; return Ok; }
static WINAPI GpStatus tt_GdipGetStringFormatTrimming(GpStringFormat *f, INT *v) { if (!f || !v) return InvalidParameter; return tt_poke(v, f->trimming) ? Ok : InvalidParameter; }

TT_EXPORTS("gdiplus", gdiplus_draw,
    TT_X(GdipCreateFromHDC), TT_X(GdipCreateFromHDC2), TT_X(GdipCreateFromHWND), { "GdipCreateFromHWNDICM", (void *)tt_GdipCreateFromHWND },
    TT_X(GdipGetImageGraphicsContext), TT_X(GdipCreateBitmapFromGraphics), TT_X(GdipDeleteGraphics), TT_X(GdipGetDC), TT_X(GdipReleaseDC), TT_X(GdipFlush),
    TT_X(GdipGetInterpolationMode), TT_X(GdipSetInterpolationMode), TT_X(GdipGetSmoothingMode), TT_X(GdipSetSmoothingMode),
    TT_X(GdipGetCompositingMode), TT_X(GdipSetCompositingMode), TT_X(GdipGetCompositingQuality), TT_X(GdipSetCompositingQuality),
    TT_X(GdipGetPixelOffsetMode), TT_X(GdipSetPixelOffsetMode), TT_X(GdipGetTextRenderingHint), TT_X(GdipSetTextRenderingHint),
    TT_X(GdipGetTextContrast), TT_X(GdipSetTextContrast), TT_X(GdipGetPageUnit), TT_X(GdipSetPageUnit), TT_X(GdipGetPageScale), TT_X(GdipSetPageScale),
    TT_X(GdipGetDpiX), TT_X(GdipGetDpiY), TT_X(GdipSetRenderingOrigin), TT_X(GdipGetRenderingOrigin), TT_X(GdipSaveGraphics), TT_X(GdipRestoreGraphics),
    TT_X(GdipCreateMatrix), TT_X(GdipCreateMatrix2), TT_X(GdipCloneMatrix), TT_X(GdipDeleteMatrix), TT_X(GdipGetMatrixElements), TT_X(GdipSetMatrixElements),
    TT_X(GdipMultiplyMatrix), TT_X(GdipTranslateMatrix), TT_X(GdipScaleMatrix), TT_X(GdipRotateMatrix), TT_X(GdipInvertMatrix), TT_X(GdipIsMatrixIdentity),
    TT_X(GdipTransformMatrixPoints), TT_X(GdipSetWorldTransform), TT_X(GdipGetWorldTransform), TT_X(GdipResetWorldTransform),
    TT_X(GdipTranslateWorldTransform), TT_X(GdipScaleWorldTransform), TT_X(GdipRotateWorldTransform), TT_X(GdipMultiplyWorldTransform),
    TT_X(GdipCreateSolidFill), TT_X(GdipGetSolidFillColor), TT_X(GdipSetSolidFillColor), TT_X(GdipGetBrushType), TT_X(GdipCloneBrush), TT_X(GdipDeleteBrush),
    TT_X(GdipCreateLineBrush), TT_X(GdipCreateLineBrushI), TT_X(GdipCreateLineBrushFromRect), TT_X(GdipCreateLineBrushFromRectI), TT_X(GdipCreateLineBrushFromRectWithAngle), TT_X(GdipCreateLineBrushFromRectWithAngleI),
    TT_X(GdipGetLineColors), TT_X(GdipSetLineColors),
    TT_X(GdipCreateHatchBrush), TT_X(GdipGetHatchStyle), TT_X(GdipGetHatchForegroundColor), TT_X(GdipGetHatchBackgroundColor),
    TT_X(GdipCreateTexture), TT_X(GdipCreateTexture2), TT_X(GdipCreateTexture2I), TT_X(GdipCreateTextureIA), TT_X(GdipCreateTextureIAI),
    TT_X(GdipGetTextureImage), TT_X(GdipGetTextureWrapMode), TT_X(GdipSetTextureWrapMode), TT_X(GdipGetTextureTransform),
    TT_X(GdipSetTextureTransform), TT_X(GdipResetTextureTransform), TT_X(GdipMultiplyTextureTransform), TT_X(GdipTranslateTextureTransform),
    TT_X(GdipScaleTextureTransform), TT_X(GdipRotateTextureTransform),
    TT_X(GdipCreatePen1), TT_X(GdipCreatePen2), TT_X(GdipClonePen), TT_X(GdipDeletePen), TT_X(GdipGetPenWidth), TT_X(GdipSetPenWidth), TT_X(GdipGetPenUnit),
    TT_X(GdipGetPenColor), TT_X(GdipSetPenColor), TT_X(GdipSetPenBrushFill), TT_X(GdipSetPenDashStyle), TT_X(GdipGetPenDashStyle),
    TT_X(GdipSetPenDashArray), TT_X(GdipGetPenDashArray), TT_X(GdipGetPenDashCount), TT_X(GdipSetPenDashOffset), TT_X(GdipGetPenDashOffset),
    TT_X(GdipSetPenDashCap197819), TT_X(GdipGetPenDashCap197819),
    TT_X(GdipSetPenLineCap197819), TT_X(GdipSetPenStartCap), TT_X(GdipSetPenEndCap), TT_X(GdipGetPenStartCap), TT_X(GdipGetPenEndCap),
    TT_X(GdipSetPenLineJoin), TT_X(GdipGetPenLineJoin), TT_X(GdipSetPenMiterLimit), TT_X(GdipGetPenMiterLimit),
    TT_X(GdipSetPenCustomStartCap), TT_X(GdipSetPenCustomEndCap), TT_X(GdipGetPenCustomStartCap), TT_X(GdipGetPenCustomEndCap),
    TT_X(GdipCreateCustomLineCap), TT_X(GdipDeleteCustomLineCap), TT_X(GdipCloneCustomLineCap), TT_X(GdipGetCustomLineCapType),
    TT_X(GdipSetCustomLineCapStrokeCaps), TT_X(GdipGetCustomLineCapStrokeCaps), TT_X(GdipSetCustomLineCapStrokeJoin), TT_X(GdipGetCustomLineCapStrokeJoin),
    TT_X(GdipSetCustomLineCapBaseCap), TT_X(GdipGetCustomLineCapBaseCap), TT_X(GdipSetCustomLineCapBaseInset), TT_X(GdipGetCustomLineCapBaseInset),
    TT_X(GdipSetCustomLineCapWidthScale), TT_X(GdipGetCustomLineCapWidthScale), TT_X(GdipCreateAdjustableArrowCap),
    TT_X(GdipSetAdjustableArrowCapHeight), TT_X(GdipGetAdjustableArrowCapHeight), TT_X(GdipSetAdjustableArrowCapWidth), TT_X(GdipGetAdjustableArrowCapWidth),
    TT_X(GdipSetAdjustableArrowCapMiddleInset), TT_X(GdipGetAdjustableArrowCapMiddleInset), TT_X(GdipSetAdjustableArrowCapFillState),
    TT_X(GdipGetAdjustableArrowCapFillState),
    TT_X(GdipGraphicsClear), TT_X(GdipFillRectangle), TT_X(GdipFillRectangleI), TT_X(GdipFillRectangles), TT_X(GdipFillRectanglesI),
    TT_X(GdipFillEllipse), TT_X(GdipFillEllipseI), TT_X(GdipFillPolygon), TT_X(GdipFillPolygonI), TT_X(GdipFillPolygon2), TT_X(GdipFillPolygon2I),
    TT_X(GdipDrawLine), TT_X(GdipDrawLineI), TT_X(GdipDrawLines), TT_X(GdipDrawLinesI), TT_X(GdipDrawPolygon), TT_X(GdipDrawPolygonI),
    TT_X(GdipDrawRectangle), TT_X(GdipDrawRectangleI), TT_X(GdipDrawRectangles), TT_X(GdipDrawRectanglesI), TT_X(GdipDrawEllipse), TT_X(GdipDrawEllipseI),
    TT_X(GdipCreateImageAttributes), TT_X(GdipCloneImageAttributes), TT_X(GdipDisposeImageAttributes), TT_X(GdipSetImageAttributesColorMatrix),
    TT_X(GdipSetImageAttributesWrapMode),
    TT_X(GdipDrawImage), TT_X(GdipDrawImageI), TT_X(GdipDrawImageRect), TT_X(GdipDrawImageRectI), TT_X(GdipDrawImageRectRect), TT_X(GdipDrawImageRectRectI),
    TT_X(GdipDrawImagePointRect), TT_X(GdipDrawImagePointRectI), TT_X(GdipDrawImagePoints), TT_X(GdipDrawImagePointsI),
    TT_X(GdipDrawImagePointsRect), TT_X(GdipDrawImagePointsRectI),
    TT_X(GdipCreateFontFamilyFromName), TT_X(GdipGetGenericFontFamilySansSerif), TT_X(GdipGetGenericFontFamilySerif), TT_X(GdipGetGenericFontFamilyMonospace),
    TT_X(GdipCloneFontFamily), TT_X(GdipDeleteFontFamily), TT_X(GdipGetFamilyName), TT_X(GdipCreateFont), TT_X(GdipCreateFontFromLogfontW),
    TT_X(GdipCreateFontFromLogfontA), TT_X(GdipCreateFontFromDC), TT_X(GdipCloneFont), TT_X(GdipDeleteFont), TT_X(GdipGetFontSize), TT_X(GdipGetFontStyle),
    TT_X(GdipGetFontUnit), TT_X(GdipGetFamily), TT_X(GdipGetFontHeight), TT_X(GdipGetLogFontW), TT_X(GdipDrawString), TT_X(GdipMeasureString), TT_X(GdipDrawDriverString),
    TT_X(GdipCreateStringFormat), TT_X(GdipStringFormatGetGenericDefault), TT_X(GdipStringFormatGetGenericTypographic), TT_X(GdipCloneStringFormat),
    TT_X(GdipDeleteStringFormat), TT_X(GdipSetStringFormatAlign), TT_X(GdipGetStringFormatAlign), TT_X(GdipSetStringFormatLineAlign),
    TT_X(GdipGetStringFormatLineAlign), TT_X(GdipSetStringFormatFlags), TT_X(GdipGetStringFormatFlags), TT_X(GdipSetStringFormatHotkeyPrefix),
    TT_X(GdipGetStringFormatHotkeyPrefix), TT_X(GdipSetStringFormatTrimming), TT_X(GdipGetStringFormatTrimming))
