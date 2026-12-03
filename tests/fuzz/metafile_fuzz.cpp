/* Windows and enhanced metafiles (src/metafile.cpp): Set(Enh)MetaFileBits on the input, the header,
 * description and palette queries with exact-size buffers, then playback (PlayMetaFile /
 * PlayEnhMetaFile) record by record into a fake gdi32 whose drawing functions read every byte their
 * arguments describe (points, counts, DIB headers, colour tables and bits, strings, spacing arrays,
 * palettes, pens, gradients), so ASan sees a record that hands GDI more than it holds. The WMF <-> EMF
 * conversions run too (into recorder DCs that the fake gdi32 does not draw into). */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "../../src/metafile.cpp"
#include <stdlib.h>

/* ---- the GDI object table ---- */
static std::vector<gdi_obj *> objs(1);
gdi_obj *gdi_get(HGDIOBJ h, int type)
{
    size_t i = (size_t)(uintptr_t)h - 0x1000;
    if (i >= objs.size() || !objs[i]) return nullptr;
    gdi_obj *o = objs[i];
    return !type || o->type == type ? o : nullptr;
}
HGDIOBJ gdi_add(gdi_obj *o) { objs.push_back(o); o->handle = (HGDIOBJ)(uintptr_t)(0x1000 + objs.size() - 1); return o->handle; }
gdi_dc *gdi_get_dc(HDC h)
{
    if (h == (HDC)0x77) { static gdi_dc screen; return &screen; }   /* the DC the pictures are played on */
    gdi_obj *o = gdi_get(h, 0);
    return o && (o->type == G_METADC || o->type == G_ENHMETADC) ? (gdi_dc *)o : nullptr;
}
gdi_dc *gdi_new_metadc(bool emf) { gdi_dc *dc = new gdi_dc(); dc->type = emf ? G_ENHMETADC : G_METADC; dc->kind = 4; return dc; }
static void forget(gdi_obj *o) { for (auto &p : objs) if (p == o) p = nullptr; }
void gdi_free_dc(gdi_dc *dc) { forget(dc); delete dc; }
void gdi_destroy_obj(gdi_obj *o) { forget(o); delete o; }
void gdi_lock(void) {}
void gdi_unlock(void) {}

/* ---- gdi32: every byte an argument describes is read ---- */
static volatile uint8_t sink;
static void touch(const void *p, size_t n) { const uint8_t *b = (const uint8_t *)p; for (size_t i = 0; i < n; i += 64) sink ^= b[i]; if (n) sink ^= b[n - 1]; }
static WINAPI uintptr_t g_nop(void) { return 1; }
static WINAPI BOOL g_poly(HDC, const POINT *p, int n) { if (n > 0) touch(p, (size_t)n * sizeof(POINT)); return TRUE; }
static WINAPI BOOL g_polyd(HDC, const POINT *p, DWORD n) { touch(p, (size_t)n * sizeof(POINT)); return TRUE; }
static WINAPI BOOL g_polypoly(HDC, const POINT *p, const int *c, int n)
{
    if (n <= 0) return FALSE;
    touch(c, (size_t)n * sizeof(int));
    size_t total = 0;
    for (int i = 0; i < n; i++) { if (c[i] < 0) return FALSE; total += (size_t)c[i]; }
    touch(p, total * sizeof(POINT));
    return TRUE;
}
static size_t dib_colors(const BIH_ *bi, UINT usage)
{
    size_t n = bi->biClrUsed ? bi->biClrUsed : bi->biBitCount <= 8 ? (size_t)1 << bi->biBitCount : bi->biCompression == 3 ? 3 : 0;
    return n * (usage == 1 /* DIB_PAL_COLORS */ ? 2 : 4);
}
static WINAPI int g_stretchdib(HDC, int, int, int, int, int, int, int, int, const void *bits, const void *bmi, UINT usage, DWORD)
{
    if (!bmi) return 0;
    const BIH_ *bi = (const BIH_ *)bmi;
    touch(bmi, 40);
    if (bi->biSize < 40 || bi->biSize > 1024) return 0;
    touch(bmi, bi->biSize + dib_colors(bi, usage));
    if (!bits || bi->biWidth <= 0 || !bi->biHeight) return 0;
    if (bi->biCompression == 1 || bi->biCompression == 2) touch(bits, bi->biSizeImage);
    else touch(bits, (size_t)(((uint64_t)bi->biWidth * bi->biBitCount + 31) / 32 * 4 * (uint64_t)llabs((long long)bi->biHeight)));
    return 1;
}
static WINAPI BOOL g_exttextout(HDC, int, int, UINT opt, const RECT *r, const WCHAR *s, UINT n, const int *dx)
{
    if (r && (opt & 6 /* ETO_OPAQUE | ETO_CLIPPED */)) touch(r, sizeof *r);
    if (s && n) touch(s, (size_t)n * 2);
    if (dx && n) touch(dx, (size_t)n * sizeof(int) * (opt & 0x2000 /* ETO_PDY */ ? 2 : 1));
    return TRUE;
}
static WINAPI HGDIOBJ g_brush(const void *lb) { touch(lb, 16); return (HGDIOBJ)1; }
static WINAPI HGDIOBJ g_font(const LOGFONTW_ *lf) { touch(lf, sizeof *lf); return (HGDIOBJ)1; }
static WINAPI HGDIOBJ g_palette(const void *lp) { const WORD *w = (const WORD *)lp; touch(lp, 4); touch(lp, 4 + (size_t)w[1] * 4); return (HGDIOBJ)1; }
static WINAPI HGDIOBJ g_extpen(DWORD, DWORD, const void *lb, DWORD n, const DWORD *st) { if (lb) touch(lb, 16); if (n && st) touch(st, (size_t)n * 4); return (HGDIOBJ)1; }
static WINAPI BOOL g_gradient(HDC, void *v, ULONG nv, void *m, ULONG nm, ULONG mode) { touch(v, (size_t)nv * 16); touch(m, (size_t)nm * (mode == 2 ? 12 : 8)); return TRUE; }
static WINAPI BOOL g_setxf(HDC, const XFORM_ *x) { touch(x, sizeof *x); return TRUE; }
static WINAPI BOOL g_modxf(HDC, const XFORM_ *x, DWORD) { if (x) touch(x, sizeof *x); return TRUE; }
static WINAPI BOOL g_getxf(HDC, XFORM_ *x) { *x = { 1, 0, 0, 1, 0, 0 }; return TRUE; }
static WINAPI BOOL g_combxf(XFORM_ *o, const XFORM_ *a, const XFORM_ *b) { touch(a, sizeof *a); touch(b, sizeof *b); *o = { 1, 0, 0, 1, 0, 0 }; return TRUE; }
static WINAPI BOOL g_pt_out(HDC, int, int, POINT *p) { if (p) *p = {}; return TRUE; }
static WINAPI BOOL g_sz_out(HDC, int, int, SIZE *s) { if (s) *s = {}; return TRUE; }
static WINAPI HANDLE g_dibsection(HDC, const void *, UINT, void **bits, HANDLE, DWORD) { if (bits) *bits = nullptr; return nullptr; }
static WINAPI BOOL g_lptodp(HDC, POINT *p, int n) { if (n > 0) touch(p, (size_t)n * sizeof(POINT)); return TRUE; }
static WINAPI int g_caps(HDC, int i) { return i == 8 ? 1920 : i == 10 ? 1080 : i == 4 ? 508 : i == 6 ? 286 : 1; }
static WINAPI HDC u_getdc(HWND) { return (HDC)0x77; }
static const struct { const char *name; void *fn; } gdi_fake[] = {
    { "Polygon", (void *)g_poly }, { "Polyline", (void *)g_poly }, { "PolyBezier", (void *)g_polyd }, { "PolyBezierTo", (void *)g_polyd },
    { "PolylineTo", (void *)g_polyd }, { "PolyPolygon", (void *)g_polypoly }, { "StretchDIBits", (void *)g_stretchdib },
    { "ExtTextOutW", (void *)g_exttextout }, { "CreateBrushIndirect", (void *)g_brush }, { "CreateFontIndirectW", (void *)g_font },
    { "CreatePalette", (void *)g_palette }, { "ExtCreatePen", (void *)g_extpen }, { "GdiGradientFill", (void *)g_gradient },
    { "SetWorldTransform", (void *)g_setxf }, { "ModifyWorldTransform", (void *)g_modxf }, { "GetWorldTransform", (void *)g_getxf },
    { "CombineTransform", (void *)g_combxf }, { "SetWindowOrgEx", (void *)g_pt_out }, { "SetViewportOrgEx", (void *)g_pt_out },
    { "MoveToEx", (void *)g_pt_out }, { "SetBrushOrgEx", (void *)g_pt_out }, { "SetWindowExtEx", (void *)g_sz_out },
    { "SetViewportExtEx", (void *)g_sz_out }, { "CreateDIBSection", (void *)g_dibsection }, { "LPtoDP", (void *)g_lptodp },
    { "GetDeviceCaps", (void *)g_caps },
};
void *fuzz_lookup_hook(const char *dll, const char *fn)
{
    if (!strcmp(dll, "user32")) return !strcmp(fn, "GetDC") ? (void *)u_getdc : (void *)g_nop;
    if (strcmp(dll, "gdi32")) return nullptr;
    for (auto &g : gdi_fake) if (!strcmp(g.name, fn)) return g.fn;
    return (void *)g_nop;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    std::vector<BYTE> d(data, data + size);
    HDC screen = (HDC)0x77;
    RECT r = { 0, 0, 640, 480 };
    if (HGDIOBJ wmf = tt_SetMetaFileBitsEx((UINT)size, d.data())) {
        tt_PlayMetaFile(screen, wmf);
        UINT n = tt_GetMetaFileBitsEx(wmf, 0, nullptr);
        std::vector<BYTE> b(n);
        if (tt_GetMetaFileBitsEx(wmf, n, b.data()) != n) abort();
        if (HGDIOBJ e = tt_SetWinMetaFileBits((UINT)size, d.data(), nullptr, nullptr)) tt_DeleteEnhMetaFile(e);
        tt_DeleteMetaFile(wmf);
    }
    if (HGDIOBJ emf = tt_SetEnhMetaFileBits((UINT)size, d.data())) {
        UINT hs = tt_GetEnhMetaFileHeader(emf, 0, nullptr);
        std::vector<BYTE> h(hs ? hs : 1);
        tt_GetEnhMetaFileHeader(emf, hs, h.data());
        WCHAR wfix[256]; char afix[256];   /* what a program with a fixed buffer gets */
        tt_GetEnhMetaFileDescriptionW(emf, 256, wfix);
        tt_GetEnhMetaFileDescriptionA(emf, 256, afix);
        UINT nd = tt_GetEnhMetaFileDescriptionW(emf, 0, nullptr);
        if (nd && nd != (UINT)-1 && nd < (1u << 24)) {
            WCHAR *w = (WCHAR *)malloc((size_t)nd * 2);
            tt_GetEnhMetaFileDescriptionW(emf, nd, w);
            free(w);
            UINT na = tt_GetEnhMetaFileDescriptionA(emf, 0, nullptr);
            char *a = (char *)malloc(na ? na : 1);
            tt_GetEnhMetaFileDescriptionA(emf, na, a);
            free(a);
        }
        UINT np = tt_GetEnhMetaFilePaletteEntries(emf, 0, nullptr);
        if (np && np != (UINT)-1 && np < (1u << 24)) { BYTE *p = (BYTE *)malloc((size_t)np * 4); tt_GetEnhMetaFilePaletteEntries(emf, np, p); free(p); }
        tt_PlayEnhMetaFile(screen, emf, &r);
        UINT wn = tt_GetWinMetaFileBits(emf, 0, nullptr, 8, nullptr);
        if (wn && wn < (1u << 24)) { std::vector<BYTE> w(wn); tt_GetWinMetaFileBits(emf, wn, w.data(), 8, nullptr); }
        tt_DeleteEnhMetaFile(emf);
    }
    return 0;
}
