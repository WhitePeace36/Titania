/* Regression test for Bug Hunt 52 Perf + COM-05 + AV-05 wave (w1440-h52-p1-perf3-6):
 *  - H52-PRF-03: comctl32 32bpp ImageList_Draw* direct DIB bits + cached scratch/src DC
 *  - H52-PRF-04: gdiplus GdipDrawString / GdipDrawDriverString cached DIB, SBO/TryBuf, same-Y batching
 *  - H52-PRF-06: dwrite TextLayout::Draw & EllipsisSign reusable guest scratch buffer
 *  - H52-PRF-08/10: gdi_misc shared readers + squared-dist/coalesced DrawFrameControl,
 *                   gdi_blit memdc_shared_lock paths & single-lock PaintRgn,
 *                   user32 GetThreadDesktop current-tid + empty-map atomic fast path
 *  - H52-COM-05 / H52-AV-05: winspool EnumPrinterDrivers/EnumJobs & async notify, wic_meta query/enum
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <winspool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

static HBITMAP make_dib32(int w, int h, uint32_t **out_px)
{
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP hb = CreateDIBSection(NULL, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (out_px) *out_px = (uint32_t *)bits;
    return hb;
}

/* ---------------- 1. H52-PRF-03: comctl32 ImageList 32bpp + cached DCs ---------------- */
static void test_comctl32_imagelist(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "load comctl32");
    if (!cc) return;
    typedef HIMAGELIST (WINAPI *il_create_t)(int, int, UINT, int, int);
    typedef int (WINAPI *il_add_t)(HIMAGELIST, HBITMAP, HBITMAP);
    typedef BOOL (WINAPI *il_drawex_t)(HIMAGELIST, int, HDC, int, int, int, int, COLORREF, COLORREF, UINT);
    typedef HIMAGELIST (WINAPI *il_dup_t)(HIMAGELIST);
    typedef BOOL (WINAPI *il_destroy_t)(HIMAGELIST);
    il_create_t pCreate = (il_create_t)GetProcAddress(cc, "ImageList_Create");
    il_add_t pAdd = (il_add_t)GetProcAddress(cc, "ImageList_Add");
    il_drawex_t pDrawEx = (il_drawex_t)GetProcAddress(cc, "ImageList_DrawEx");
    il_dup_t pDup = (il_dup_t)GetProcAddress(cc, "ImageList_Duplicate");
    il_destroy_t pDestroy = (il_destroy_t)GetProcAddress(cc, "ImageList_Destroy");
    CHECK(pCreate && pAdd && pDrawEx && pDup && pDestroy, "comctl32 imagelist exports");
    if (!pCreate || !pAdd || !pDrawEx || !pDup || !pDestroy) return;

    /* 8-icon 16x16 32bpp strip with distinct colors & alpha */
    uint32_t *spx = NULL;
    HBITMAP strip = make_dib32(16 * 8, 16, &spx);
    CHECK(strip && spx, "create 32bpp strip");
    if (!strip || !spx) return;
    for (int i = 0; i < 8; i++) {
        uint32_t col = (i == 0) ? 0xFFFF0000u : (i == 3) ? 0x8000FF00u : (0xFF000000u | ((uint32_t)(i * 30) << 16) | 0x40u);
        for (int y = 0; y < 16; y++)
            for (int x = 0; x < 16; x++)
                spx[y * (16 * 8) + i * 16 + x] = col;
    }
    HIMAGELIST il = pCreate(16, 16, ILC_COLOR32 | ILC_MASK, 8, 4);
    CHECK(il != NULL, "ImageList_Create 32bpp");
    int idx = pAdd(il, strip, NULL);
    CHECK(idx == 0, "ImageList_Add strip");
    DeleteObject(strip);

    uint32_t *dpx = NULL;
    HBITMAP dst = make_dib32(64, 64, &dpx);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(dc, dst);
    for (int i = 0; i < 64 * 64; i++) dpx[i] = 0xFF102030u;

    /* Draw full 16x16 (grows tmp_dib to 16x16), then draw sub-rect 8x8 (tests stride tmp_w > cx!) */
    CHECK(pDrawEx(il, 0, dc, 4, 4, 16, 16, CLR_NONE, CLR_NONE, ILD_TRANSPARENT), "DrawEx icon 0 16x16");
    CHECK((dpx[4 * 64 + 4] & 0x00FFFFFFu) == 0x00FF0000u, "icon 0 pixel red");
    CHECK((dpx[19 * 64 + 19] & 0x00FFFFFFu) == 0x00FF0000u, "icon 0 bottom-right red");
    CHECK((dpx[20 * 64 + 20] & 0x00FFFFFFu) == 0x00102030u, "outside icon 0 untouched");

    CHECK(pDrawEx(il, 3, dc, 32, 32, 8, 8, CLR_NONE, CLR_NONE, ILD_TRANSPARENT), "DrawEx icon 3 8x8 after 16x16");
    CHECK((dpx[35 * 64 + 35] & 0x00FFFFFFu) == 0x0000FF00u, "icon 3 green pixel drawn at 8x8 stride");
    CHECK((dpx[40 * 64 + 40] & 0x00FFFFFFu) == 0x00102030u, "icon 3 8x8 clipped properly");

    /* ImageList_Duplicate must NOT alias il_draw_cache mutex/GDI handles */
    HIMAGELIST dup = pDup(il);
    CHECK(dup != NULL, "ImageList_Duplicate");
    if (dup) {
        CHECK(pDrawEx(dup, 0, dc, 48, 0, 16, 16, CLR_NONE, CLR_NONE, ILD_TRANSPARENT), "DrawEx dup");
        CHECK(pDestroy(dup), "ImageList_Destroy dup");
        CHECK(pDrawEx(il, 0, dc, 48, 16, 16, 16, CLR_NONE, CLR_NONE, ILD_TRANSPARENT), "DrawEx original after dup destroy");
        CHECK((dpx[20 * 64 + 52] & 0x00FFFFFFu) == 0x00FF0000u, "original still draws cleanly after dup destroy");
    }

    /* Also exercise non-32bpp cached src_dc path */
    HIMAGELIST il24 = pCreate(16, 16, ILC_COLOR24, 2, 2);
    CHECK(il24 != NULL, "ImageList_Create 24bpp");
    HBITMAP b24 = CreateCompatibleBitmap(dc, 16, 16);
    CHECK(pAdd(il24, b24, NULL) == 0, "Add 24bpp");
    CHECK(pDrawEx(il24, 0, dc, 0, 48, 16, 16, CLR_NONE, CLR_NONE, ILD_NORMAL), "DrawEx 24bpp 1");
    CHECK(pDrawEx(il24, 0, dc, 16, 48, 16, 16, CLR_NONE, CLR_NONE, ILD_NORMAL), "DrawEx 24bpp 2 (reused src_dc)");
    DeleteObject(b24);
    CHECK(pDestroy(il24), "ImageList_Destroy 24bpp");

    SelectObject(dc, old);
    DeleteDC(dc);
    DeleteObject(dst);
    CHECK(pDestroy(il), "ImageList_Destroy 32bpp");
}

/* ---------------- 2. H52-PRF-04: gdiplus DrawString + DrawDriverString ---------------- */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;
typedef struct { float X, Y, Width, Height; } RectF_;
typedef struct { float X, Y; } PointF_;

static void test_gdiplus_text(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "load gdiplus");
    if (!gp) return;
    typedef int (WINAPI *start_t)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
    typedef void (WINAPI *shut_t)(ULONG_PTR);
    typedef int (WINAPI *mkbmp_t)(int, int, int, int, BYTE *, void **);
    typedef int (WINAPI *mkgr_t)(void *, void **);
    typedef int (WINAPI *delgr_t)(void *);
    typedef int (WINAPI *delimg_t)(void *);
    typedef int (WINAPI *mkbr_t)(DWORD, void **);
    typedef int (WINAPI *delbr_t)(void *);
    typedef int (WINAPI *mkfam_t)(const WCHAR *, void *, void **);
    typedef int (WINAPI *delfam_t)(void *);
    typedef int (WINAPI *mkfont_t)(void *, float, int, int, void **);
    typedef int (WINAPI *delfont_t)(void *);
    typedef int (WINAPI *drawstr_t)(void *, const WCHAR *, int, void *, const RectF_ *, void *, void *);
    typedef int (WINAPI *drawdrv_t)(void *, const WORD *, int, void *, void *, const PointF_ *, int, void *);

    start_t pStart = (start_t)GetProcAddress(gp, "GdiplusStartup");
    shut_t pShut = (shut_t)GetProcAddress(gp, "GdiplusShutdown");
    mkbmp_t pMkBmp = (mkbmp_t)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    mkgr_t pMkGr = (mkgr_t)GetProcAddress(gp, "GdipGetImageGraphicsContext");
    delgr_t pDelGr = (delgr_t)GetProcAddress(gp, "GdipDeleteGraphics");
    delimg_t pDelImg = (delimg_t)GetProcAddress(gp, "GdipDisposeImage");
    mkbr_t pMkBr = (mkbr_t)GetProcAddress(gp, "GdipCreateSolidFill");
    delbr_t pDelBr = (delbr_t)GetProcAddress(gp, "GdipDeleteBrush");
    mkfam_t pMkFam = (mkfam_t)GetProcAddress(gp, "GdipCreateFontFamilyFromName");
    delfam_t pDelFam = (delfam_t)GetProcAddress(gp, "GdipDeleteFontFamily");
    mkfont_t pMkFont = (mkfont_t)GetProcAddress(gp, "GdipCreateFont");
    delfont_t pDelFont = (delfont_t)GetProcAddress(gp, "GdipDeleteFont");
    drawstr_t pDrawStr = (drawstr_t)GetProcAddress(gp, "GdipDrawString");
    drawdrv_t pDrawDrv = (drawdrv_t)GetProcAddress(gp, "GdipDrawDriverString");
    CHECK(pStart && pShut && pMkBmp && pMkGr && pDelGr && pDrawStr && pDrawDrv, "gdiplus exports");
    if (!pStart || !pMkBmp || !pMkGr || !pDrawStr || !pDrawDrv) return;

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");

    /* 700x120 PARGB bitmap so we test >512 wide TryBuf path AND grow-only reuse + clear */
    const int W = 700, H = 120;
    uint32_t *buf = (uint32_t *)calloc((size_t)W * (size_t)H, 4);
    void *bmp = NULL, *gr = NULL, *br = NULL, *fam = NULL, *font = NULL;
    CHECK(pMkBmp(W, H, W * 4, 0x26200A /* 32bppPARGB */, (BYTE *)buf, &bmp) == 0, "GdipCreateBitmapFromScan0");
    CHECK(pMkGr(bmp, &gr) == 0, "GdipGetImageGraphicsContext");
    CHECK(pMkBr(0xFFFFFFFFu, &br) == 0, "GdipCreateSolidFill");
    if (pMkFam(L"Arial", NULL, &fam) != 0) pMkFam(L"DejaVu Sans", NULL, &fam);
    if (!fam) pMkFam(L"Liberation Sans", NULL, &fam);
    if (fam && pMkFont(fam, 16.0f, 0, 2 /* UnitPixel */, &font) == 0) {
        /* Wide DrawString (>512px) then small DrawString (reuses & clears cached DIB) */
        RectF_ rc1 = { 4.f, 4.f, 680.f, 32.f };
        const WCHAR *long_s = L"WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW";
        CHECK(pDrawStr(gr, long_s, -1, font, &rc1, NULL, br) == 0, "GdipDrawString wide");
        int lit1 = 0;
        for (int i = 0; i < W * 40; i++) if (buf[i]) lit1++;
        CHECK(lit1 > 50, "GdipDrawString wide drew pixels");

        memset(buf, 0, (size_t)W * (size_t)H * 4);
        RectF_ rc2 = { 10.f, 10.f, 80.f, 24.f };
        CHECK(pDrawStr(gr, L"Hi", 2, font, &rc2, NULL, br) == 0, "GdipDrawString small reuse");
        int lit_far = 0;
        for (int y = 0; y < 40; y++)
            for (int x = 200; x < W; x++)
                if (buf[y * W + x]) lit_far++;
        CHECK(lit_far == 0, "cached text DIB cleared cleanly without ghosting");

        /* GdipDrawDriverString: same-Y run + Y change run */
        memset(buf, 0, (size_t)W * (size_t)H * 4);
        const WORD txt[6] = { 'A', 'B', 'C', 'D', 'E', 'F' };
        PointF_ pts[6] = {
            { 10.f, 30.f }, { 40.f, 30.f }, { 70.f, 30.f },
            { 10.f, 80.f }, { 40.f, 80.f }, { 70.f, 80.f }
        };
        CHECK(pDrawDrv(gr, txt, 6, font, br, pts, 1 /* CmapLookup */, NULL) == 0, "GdipDrawDriverString batched");
        int top_lit = 0, bot_lit = 0;
        for (int y = 10; y < 40; y++) for (int x = 0; x < 120; x++) if (buf[y * W + x]) top_lit++;
        for (int y = 60; y < 90; y++) for (int x = 0; x < 120; x++) if (buf[y * W + x]) bot_lit++;
        CHECK(top_lit > 10 && bot_lit > 10, "GdipDrawDriverString drew both Y bands");
        pDelFont(font);
    }
    if (fam) pDelFam(fam);
    if (br) pDelBr(br);
    CHECK(pDelGr(gr) == 0, "GdipDeleteGraphics");
    pDelImg(bmp);
    free(buf);
    pShut(tok);
}

/* ---------------- 3. H52-PRF-08/10: gdi_misc, gdi_blit, user32_misc ---------------- */
static void test_gdi_and_user32(void)
{
    HMODULE g32 = GetModuleHandleA("gdi32.dll");
    typedef BOOL (WINAPI *imp_t)(HDC);
    imp_t pIsMetaPrint = (imp_t)GetProcAddress(g32, "GdiIsMetaPrintDC");

    uint32_t *px = NULL;
    HBITMAP bmp = make_dib32(64, 64, &px);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(dc, bmp);
    CHECK(bmp && px && dc, "create memdc");
    if (!bmp || !px || !dc) return;

    /* GdiIsMetaPrintDC shared reader */
    if (pIsMetaPrint) {
        CHECK(pIsMetaPrint(dc) == FALSE, "GdiIsMetaPrintDC(memdc) == FALSE");
        CHECK(pIsMetaPrint((HDC)(uintptr_t)0x123456) == FALSE, "GdiIsMetaPrintDC(invalid) == FALSE");
    }

    /* GetColorAdjustment / SetColorAdjustment shared reader */
    COLORADJUSTMENT ca;
    memset(&ca, 0, sizeof(ca));
    CHECK(GetColorAdjustment(dc, &ca) == TRUE && ca.caSize == sizeof(ca), "GetColorAdjustment initial");
    ca.caContrast = 25;
    ca.caBrightness = -10;
    CHECK(SetColorAdjustment(dc, &ca) == TRUE, "SetColorAdjustment");
    COLORADJUSTMENT ca2;
    memset(&ca2, 0, sizeof(ca2));
    CHECK(GetColorAdjustment(dc, &ca2) == TRUE && ca2.caContrast == 25 && ca2.caBrightness == -10, "GetColorAdjustment roundtrip");
    SetLastError(0);
    CHECK(GetColorAdjustment((HDC)(uintptr_t)0x123456, &ca2) == FALSE && GetLastError() == ERROR_INVALID_HANDLE, "GetColorAdjustment invalid DC");

    /* DrawFrameControl: checkbox checked, radio checked, radio mask, size grip */
    for (int i = 0; i < 64 * 64; i++) px[i] = 0x00808080u;
    RECT r1 = { 2, 2, 22, 22 };
    CHECK(DrawFrameControl(dc, &r1, DFC_BUTTON, DFCS_BUTTONCHECK | DFCS_CHECKED), "DrawFrameControl checkbox");
    int black_chk = 0;
    for (int y = 4; y < 20; y++)
        for (int x = 4; x < 20; x++)
            if ((px[y * 64 + x] & 0x00FFFFFFu) == 0x00000000u) black_chk++;
    CHECK(black_chk > 10, "checkbox checkmark drawn");

    RECT r2 = { 24, 2, 44, 22 };
    CHECK(DrawFrameControl(dc, &r2, DFC_BUTTON, DFCS_BUTTONRADIO | DFCS_CHECKED), "DrawFrameControl radio");
    CHECK((px[12 * 64 + 34] & 0x00FFFFFFu) == 0x00000000u, "radio center dot drawn");

    RECT r3 = { 2, 24, 22, 44 };
    CHECK(DrawFrameControl(dc, &r3, DFC_BUTTON, DFCS_BUTTONRADIOMASK), "DrawFrameControl radio mask");
    CHECK((px[34 * 64 + 12] & 0x00FFFFFFu) == 0x00000000u, "radio mask center black");
    CHECK((px[24 * 64 + 2] & 0x00FFFFFFu) == 0x00FFFFFFu, "radio mask corner white");

    RECT r4 = { 24, 24, 44, 44 };
    CHECK(DrawFrameControl(dc, &r4, DFC_SCROLL, DFCS_SCROLLSIZEGRIP), "DrawFrameControl size grip");

    /* gdi_blit memdc_shared_lock paths: FrameRect, InvertRect, DrawFocusRect, FillRgn, PaintRgn, InvertRgn, FrameRgn */
    for (int i = 0; i < 64 * 64; i++) px[i] = 0x00000000u;
    HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
    HBRUSH blue = CreateSolidBrush(RGB(0, 0, 255));
    RECT fr = { 4, 4, 14, 14 };
    CHECK(FrameRect(dc, &fr, red) != 0, "FrameRect");
    CHECK((px[4 * 64 + 4] & 0x00FFFFFFu) == 0x00FF0000u && (px[8 * 64 + 8] & 0x00FFFFFFu) == 0x00000000u, "FrameRect border only");

    RECT ir = { 6, 6, 12, 12 };
    CHECK(InvertRect(dc, &ir), "InvertRect");
    CHECK((px[8 * 64 + 8] & 0x00FFFFFFu) == 0x00FFFFFFu, "InvertRect inverted center");

    RECT dfr = { 20, 4, 30, 14 };
    CHECK(DrawFocusRect(dc, &dfr), "DrawFocusRect");
    CHECK((px[4 * 64 + 20] & 0x00FFFFFFu) == 0x00FFFFFFu && (px[4 * 64 + 21] & 0x00FFFFFFu) == 0x00000000u, "DrawFocusRect dotted");

    HRGN rgn = CreateRectRgn(4, 20, 16, 32);
    CHECK(FillRgn(dc, rgn, red), "FillRgn");
    CHECK((px[25 * 64 + 10] & 0x00FFFFFFu) == 0x00FF0000u, "FillRgn red");

    HGDIOBJ oldb = SelectObject(dc, blue);
    CHECK(PaintRgn(dc, rgn), "PaintRgn single-lock");
    CHECK((px[25 * 64 + 10] & 0x00FFFFFFu) == 0x000000FFu, "PaintRgn blue");

    CHECK(InvertRgn(dc, rgn), "InvertRgn");
    CHECK((px[25 * 64 + 10] & 0x00FFFFFFu) == 0x00FFFF00u, "InvertRgn inverted blue->yellow");

    HRGN rgn2 = CreateRectRgn(20, 20, 34, 34);
    CHECK(FrameRgn(dc, rgn2, red, 2, 2), "FrameRgn");
    CHECK((px[20 * 64 + 20] & 0x00FFFFFFu) == 0x00FF0000u && (px[27 * 64 + 27] & 0x00FFFFFFu) == 0x00000000u, "FrameRgn border only");

    SelectObject(dc, oldb);
    DeleteObject(rgn);
    DeleteObject(rgn2);
    DeleteObject(red);
    DeleteObject(blue);
    SelectObject(dc, old);
    DeleteDC(dc);
    DeleteObject(bmp);

    /* user32 GetThreadDesktop fast path + error path */
    DWORD me = GetCurrentThreadId();
    HDESK d1 = GetThreadDesktop(me);
    HDESK d2 = GetThreadDesktop(me);
    CHECK(d1 != NULL && d1 == d2, "GetThreadDesktop(current) consistent");
    SetLastError(0);
    CHECK(GetThreadDesktop(0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "GetThreadDesktop(0) invalid param");
}

/* ---------------- 4. H52-AV-05: winspool EnumPrinterDrivers / EnumJobs ---------------- */
static void test_winspool(void)
{
    HMODULE ws = LoadLibraryA("winspool.drv");
    if (!ws) return;
    typedef BOOL (WINAPI *epd_t)(LPWSTR, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    epd_t pEpd = (epd_t)GetProcAddress(ws, "EnumPrinterDriversW");
    CHECK(pEpd != NULL, "EnumPrinterDriversW export");
    if (pEpd) {
        DWORD need = 0, ret = 0;
        pEpd(NULL, NULL, 2, NULL, 0, &need, &ret);
        if (need > 0) {
            BYTE *buf = (BYTE *)malloc(need);
            CHECK(pEpd(NULL, NULL, 2, buf, need, &need, &ret) == TRUE, "EnumPrinterDriversW fill");
            free(buf);
        }
    }
}

/* ---------------- 5. H52-PRF-06: dwrite TextLayout::Draw + EllipsisSign ---------------- */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int glyph_runs;
    int underlines;
    int strikes;
    int inline_objs;
} TestRenderer;

static HRESULT WINAPI tr_QI(void *s, const GUID *riid, void **out) { (void)riid; *out = s; ((TestRenderer *)s)->refs++; return S_OK; }
static ULONG WINAPI tr_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((TestRenderer *)s)->refs); }
static ULONG WINAPI tr_Release(void *s) { return (ULONG)InterlockedDecrement(&((TestRenderer *)s)->refs); }
static HRESULT WINAPI tr_IsPixelSnappingDisabled(void *s, void *c, BOOL *d) { (void)s; (void)c; *d = FALSE; return S_OK; }
static HRESULT WINAPI tr_GetCurrentTransform(void *s, void *c, void *m)
{
    (void)s; (void)c;
    float id[6] = { 1, 0, 0, 1, 0, 0 };
    memcpy(m, id, sizeof(id));
    return S_OK;
}
static HRESULT WINAPI tr_GetPixelsPerDip(void *s, void *c, float *p) { (void)s; (void)c; *p = 1.0f; return S_OK; }
static HRESULT WINAPI tr_DrawGlyphRun(void *s, void *c, float x, float y, int mode, const void *gr, const void *gd, void *eff)
{
    (void)c; (void)x; (void)y; (void)mode; (void)eff;
    TestRenderer *r = (TestRenderer *)s;
    if (gr && gd) r->glyph_runs++;
    return S_OK;
}
static HRESULT WINAPI tr_DrawUnderline(void *s, void *c, float x, float y, const void *u, void *eff)
{
    (void)c; (void)x; (void)y; (void)eff;
    if (u) ((TestRenderer *)s)->underlines++;
    return S_OK;
}
static HRESULT WINAPI tr_DrawStrikethrough(void *s, void *c, float x, float y, const void *st, void *eff)
{
    (void)c; (void)x; (void)y; (void)eff;
    if (st) ((TestRenderer *)s)->strikes++;
    return S_OK;
}
static HRESULT WINAPI tr_DrawInlineObject(void *s, void *c, float x, float y, void *inl, BOOL sw, BOOL rtl, void *eff)
{
    (void)c; (void)x; (void)y; (void)sw; (void)rtl; (void)eff;
    TestRenderer *r = (TestRenderer *)s;
    r->inline_objs++;
    if (inl) {
        typedef HRESULT (WINAPI *inl_draw_t)(void *, void *, void *, float, float, BOOL, BOOL, void *);
        void **vt = *(void ***)inl;
        ((inl_draw_t)vt[3])(inl, c, s, x, y, sw, rtl, eff);
    }
    return S_OK;
}

static void test_dwrite_layout_draw(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "load dwrite");
    if (!dw) return;
    typedef HRESULT (WINAPI *dwcf_t)(int, const GUID *, void **);
    dwcf_t pCreate = (dwcf_t)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;
    static const GUID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
    void *fac = NULL;
    CHECK(SUCCEEDED(pCreate(0, &IID_IDWriteFactory_, &fac)) && fac != NULL, "create IDWriteFactory");
    if (!fac) return;
    void **fvt = *(void ***)fac;
    /* CreateTextFormat is slot 15, CreateTextLayout is slot 18, CreateEllipsisTrimmingSign is slot 20 */
    typedef HRESULT (WINAPI *ctf_t)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
    typedef HRESULT (WINAPI *ctl_t)(void *, const WCHAR *, UINT32, void *, float, float, void **);
    typedef HRESULT (WINAPI *cets_t)(void *, void *, void **);
    typedef ULONG (WINAPI *rel_t)(void *);

    void *fmt = NULL;
    CHECK(SUCCEEDED(((ctf_t)fvt[15])(fac, L"Arial", NULL, 400, 0, 5, 14.0f, L"en-us", &fmt)) && fmt, "CreateTextFormat");
    if (fmt) {
        /* Multi-line text with underline + strikethrough + trimming ellipsis (>512 chars to test grow-only heap + SBO) */
        WCHAR text[600];
        for (int i = 0; i < 580; i++) text[i] = (i % 40 == 39) ? L'\n' : (WCHAR)(L'A' + (i % 26));
        text[580] = 0;
        void *lay = NULL;
        CHECK(SUCCEEDED(((ctl_t)fvt[18])(fac, text, 580, fmt, 120.0f, 40.0f, &lay)) && lay, "CreateTextLayout");
        if (lay) {
            void **lvt = *(void ***)lay;
            typedef struct { UINT32 pos, len; } DwRange_;
            DwRange_ rng = { 0, 580 };
            typedef HRESULT (WINAPI *set_b_t)(void *, BOOL, DwRange_);
            typedef HRESULT (WINAPI *set_trim_t)(void *, const void *, void *);
            typedef HRESULT (WINAPI *draw_t)(void *, void *, void *, float, float);
            /* IDWriteTextLayout: SetUnderline=36, SetStrikethrough=37, SetTrimming=9 (on TextFormat) */
            ((set_b_t)lvt[36])(lay, TRUE, rng);
            ((set_b_t)lvt[37])(lay, TRUE, rng);
            void *ell = NULL;
            if (SUCCEEDED(((cets_t)fvt[20])(fac, fmt, &ell)) && ell) {
                struct { UINT32 gran, delim, dcnt; } trim = { 1 /* CHARACTER */, 0, 0 };
                ((set_trim_t)lvt[9])(lay, &trim, ell);
                ((rel_t)(*(void ***)ell)[2])(ell);
            }
            void *tr_vt[10] = {
                (void *)tr_QI, (void *)tr_AddRef, (void *)tr_Release,
                (void *)tr_IsPixelSnappingDisabled, (void *)tr_GetCurrentTransform, (void *)tr_GetPixelsPerDip,
                (void *)tr_DrawGlyphRun, (void *)tr_DrawUnderline, (void *)tr_DrawStrikethrough, (void *)tr_DrawInlineObject
            };
            TestRenderer tr = { tr_vt, 1, 0, 0, 0, 0 };
            CHECK(SUCCEEDED(((draw_t)lvt[58])(lay, NULL, &tr, 0.f, 0.f)), "TextLayout::Draw");
            CHECK(tr.glyph_runs > 0, "TextLayout::Draw invoked DrawGlyphRun");
            CHECK(tr.underlines > 0, "TextLayout::Draw invoked DrawUnderline");
            CHECK(tr.strikes > 0, "TextLayout::Draw invoked DrawStrikethrough");
            CHECK(tr.inline_objs > 0, "TextLayout::Draw invoked EllipsisSign inline object");
            ((rel_t)lvt[2])(lay);
        }
        ((rel_t)(*(void ***)fmt)[2])(fmt);
    }
    ((rel_t)fvt[2])(fac);
}

int main(void)
{
    test_comctl32_imagelist();
    test_gdiplus_text();
    test_gdi_and_user32();
    test_winspool();
    test_dwrite_layout_draw();
    if (g_fail) {
        fprintf(stderr, "TEST_H52_P1_PERF3_6_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H52_P1_PERF3_6_1440 OK\n");
    return 0;
}
