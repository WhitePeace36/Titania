/* Wave 1440: program memory in GDI calls. A string, an array, a picture or an output that cannot be read or written (or that
 * another thread frees or protects at that moment) gives Windows' answer; it used to be a fault under the GDI lock, which ended
 * the process. "recorded" names the rows of Windows 11 10.0.26100 (sweep112, 121, 131: win-26100-q1440); "inferred" is not
 * recorded. With arguments only the named parts run. */
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <usp10.h>

static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { if (InterlockedIncrement(&fails) <= 60) printf("FAIL line %d: %s (last error %lu)\n", __LINE__, #c, GetLastError()); } } while (0)
#define KEPT 0xdead
/* what e returns, and the last error after it (KEPT: as it was) */
#define ANSWER(value, error, e) do { SetLastError(KEPT); long long got_ = (long long)(e); DWORD le_ = GetLastError(); \
    if (got_ != (long long)(value) || le_ != (DWORD)(error)) { if (InterlockedIncrement(&fails) <= 60) \
        printf("FAIL line %d: %s: %lld/%lu, not %lld/%lu\n", __LINE__, #e, got_, le_, (long long)(value), (DWORD)(error)); } } while (0)
static jmp_buf jb;
static volatile DWORD armed;
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || armed != GetCurrentThreadId()) return EXCEPTION_CONTINUE_SEARCH;
    armed = 0;
    longjmp(jb, 1);
}
#define RAISES(e) do { volatile int hit = 0; if (!setjmp(jb)) { armed = GetCurrentThreadId(); (void)(e); armed = 0; } else hit = 1; \
    if (!hit && InterlockedIncrement(&fails) <= 60) printf("FAIL line %d: %s raises no access violation\n", __LINE__, #e); } while (0)

static BYTE *pages, *bad, *rdonly;   /* bad: unreadable, right after a readable page */
#define TAIL(type, bytes) ((type)(void *)(bad - (bytes)))   /* that many bytes, then the bad page */
static BITMAPINFO info32(int w, int h) { return (BITMAPINFO){ { sizeof(BITMAPINFOHEADER), w, h, 1, 32, BI_RGB } }; }
static HDC dib_dc(int w, int h, int bpp, void **px)
{
    BITMAPINFO bi = info32(w, h);
    bi.bmiHeader.biBitCount = (WORD)bpp;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, px, NULL, 0);
    CHECK(dc && b && SelectObject(dc, b));
    DeleteObject(b);   /* with its DC */
    return dc;
}
static void dib_dc_free(HDC dc)
{
    HGDIOBJ b = GetCurrentObject(dc, OBJ_BITMAP);
    CHECK(DeleteDC(dc)); DeleteObject(b);
}
/* the GDI lock is free again: another thread draws */
static DWORD WINAPI other_thread(void *p)
{
    DWORD *px; HDC dc = dib_dc(4, -4, 32, (void **)&px);
    CHECK(SetPixel(dc, 1, 1, RGB(1, 2, 3)) == RGB(1, 2, 3) && px[5] == 0x010203);
    dib_dc_free(dc);
    return 0;
}
static void goes_on(void)
{
    HANDLE t = CreateThread(NULL, 0, other_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(t, 20000) == WAIT_OBJECT_0);
    CloseHandle(t);
}

/* ------------------------------------------------------------------ pictures (recorded: gdiptr.*, setdibits.*) */
static void part_pictures(void)
{
    DWORD *px; HDC dc = dib_dc(8, -8, 32, (void **)&px);
    BITMAPINFO bi = info32(8, -8), *roi = (BITMAPINFO *)rdonly;
    DWORD src[64];
    for (int i = 0; i < 64; i++) src[i] = 0x336699 + i;
    /* the header */
    *TAIL(DWORD *, 20) = sizeof(BITMAPINFOHEADER);
    RAISES(StretchDIBits(dc, 0, 0, 8, 8, 0, 0, 8, 8, src, (BITMAPINFO *)bad, DIB_RGB_COLORS, SRCCOPY));
    RAISES(StretchDIBits(dc, 0, 0, 8, 8, 0, 0, 8, 8, src, TAIL(BITMAPINFO *, 20), DIB_RGB_COLORS, SRCCOPY));
    RAISES(SetDIBitsToDevice(dc, 0, 0, 8, 8, 0, 0, 0, 8, src, (BITMAPINFO *)bad, DIB_RGB_COLORS));
    RAISES(SetDIBits(dc, GetCurrentObject(dc, OBJ_BITMAP), 0, 8, src, (BITMAPINFO *)bad, DIB_RGB_COLORS));
    RAISES(CreateDIBitmap(dc, (BITMAPINFOHEADER *)bad, 0, NULL, NULL, 0));
    memset(px, 0, 256);
    CHECK(StretchDIBits(dc, 0, 0, 8, 8, 0, 0, 8, 8, src, &bi, DIB_RGB_COLORS, SRCCOPY) == 8 && !memcmp(px, src, sizeof src));
    /* the bits: nothing readable, then two of eight rows */
    for (int rows = 0; rows <= 2; rows += 2) {
        DWORD *bits = TAIL(DWORD *, rows * 32);
        if (rows) memcpy(bits, src, 64);
        memset(px, 0, 256);
        CHECK(SetDIBitsToDevice(dc, 0, 0, 8, 8, 0, 0, 0, 8, bits, &bi, DIB_RGB_COLORS) == 8);
        CHECK(!memcmp(px, src, (size_t)rows * 32));   /* inferred: the rows it could read are drawn */
        for (int i = rows * 8; i < 64; i++) CHECK(px[i] == 0);
        SetLastError(KEPT);
        StretchDIBits(dc, 0, 0, 8, 8, 0, 0, 8, 8, bits, &bi, DIB_RGB_COLORS, SRCCOPY);
        StretchDIBits(dc, 0, 0, 7, 5, 0, 0, 8, 8, bits, &bi, DIB_RGB_COLORS, SRCCOPY);
        SetStretchBltMode(dc, HALFTONE);
        StretchDIBits(dc, 0, 0, 7, 5, 0, 0, 8, 8, bits, &bi, DIB_RGB_COLORS, SRCCOPY);
        SetStretchBltMode(dc, BLACKONWHITE);
        StretchDIBits(dc, 0, 0, 8, 8, 0, 0, 8, 8, bits, &bi, DIB_RGB_COLORS, SRCINVERT);
        ANSWER(8, KEPT, SetDIBits(dc, GetCurrentObject(dc, OBJ_BITMAP), 0, 8, bits, &bi, DIB_RGB_COLORS));
        HBITMAP b = CreateDIBitmap(dc, &bi.bmiHeader, CBM_INIT, bits, &bi, DIB_RGB_COLORS);
        if (b) DeleteObject(b);
    }
    ANSWER(0, KEPT, SetDIBits(dc, GetCurrentObject(dc, OBJ_BITMAP), 0, 8, NULL, &bi, DIB_RGB_COLORS));
    /* 100000 lines for eight rows: all of them count and nothing is drawn */
    memset(px, 0, 256);
    memcpy(TAIL(DWORD *, 256), src, 256);
    ANSWER(100000, KEPT, SetDIBitsToDevice(dc, 0, 0, 8, 8, 0, 0, 0, 100000, TAIL(DWORD *, 256), &bi, DIB_RGB_COLORS));
    for (int i = 0; i < 64; i++) CHECK(px[i] == 0);
    /* outputs */
    HBITMAP bm = GetCurrentObject(dc, OBJ_BITMAP);
    RAISES(GetDIBits(dc, bm, 0, 8, NULL, (BITMAPINFO *)bad, DIB_RGB_COLORS));
    ANSWER(0, KEPT, GetDIBits(dc, bm, 0, 8, bad, &bi, DIB_RGB_COLORS));
    ANSWER(0, KEPT, GetDIBits(dc, bm, 0, 8, roi, &bi, DIB_RGB_COLORS));
    CHECK(GetBitmapBits(bm, 256, bad) == 0 && GetBitmapBits(bm, 256, TAIL(BYTE *, 64)) == 0);
    SetBitmapBits(bm, 256, bad);
    CHECK(SetBitmapBits(bm, 256, src) == 256 && !memcmp(px, src, 256));
    /* packed bitmaps */
    CHECK(!CreateDIBPatternBrushPt(TAIL(BITMAPINFO *, 40), DIB_RGB_COLORS) || GetLastError());
    dib_dc_free(dc);
    goes_on();
}

/* ------------------------------------------------------------------ rectangles (recorded: gdiptr.*, meta.*) */
static void part_rects(void)
{
    DWORD *px; HDC dc = dib_dc(16, -16, 32, (void **)&px);
    HBRUSH br = CreateSolidBrush(RGB(0x30, 0x20, 0x10));
    RECT *bads[] = { (RECT *)bad, TAIL(RECT *, 8), NULL };
    for (int i = 0; i < 3; i++) {
        RAISES(FillRect(dc, bads[i], br));
        RAISES(FrameRect(dc, bads[i], br));
        RAISES(InvertRect(dc, bads[i]));
        RAISES(DrawFocusRect(dc, bads[i]));
        RAISES(DrawEdge(dc, bads[i], EDGE_RAISED, BF_RECT));
        RAISES(DrawFrameControl(dc, bads[i], DFC_BUTTON, DFCS_BUTTONPUSH));
        RAISES(DrawTextW(dc, L"abc", 3, bads[i], DT_SINGLELINE));
    }
    /* a reversed frame is refused, an empty one has its two sides next to each other */
    ANSWER(1, KEPT, FrameRect(dc, &(RECT){ 2, 3, 10, 12 }, br));
    int lit = 0; for (int i = 0; i < 256; i++) lit += px[i] == 0x302010;
    CHECK(lit == 2 * 8 + 2 * 7);
    memset(px, 0, 1024);
    ANSWER(0, KEPT, FrameRect(dc, &(RECT){ 10, 3, 2, 12 }, br));
    ANSWER(0, KEPT, FrameRect(dc, &(RECT){ 2, 12, 10, 3 }, br));
    lit = 0; for (int i = 0; i < 256; i++) lit += px[i] != 0;
    CHECK(lit == 0);
    ANSWER(1, KEPT, FrameRect(dc, &(RECT){ 5, 3, 5, 12 }, br));
    lit = 0; for (int i = 0; i < 256; i++) lit += px[i] == 0x302010;
    CHECK(lit == 2 * 7 && px[4 * 16 + 4] && px[4 * 16 + 5]);
    SetMapMode(dc, MM_LOMETRIC);
    ANSWER(0, KEPT, FrameRect(dc, &(RECT){ 50, -250, 300, -100 }, br));
    SetMapMode(dc, MM_TEXT);
    /* InvertRect and FrameRect in an enhanced metafile, played again */
    HDC mf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    ANSWER(1, KEPT, InvertRect(mf, &(RECT){ 1, 1, 5, 5 }));
    ANSWER(1, KEPT, FrameRect(mf, &(RECT){ 6, 6, 12, 12 }, br));
    ANSWER(0, KEPT, FrameRect(mf, &(RECT){ 12, 6, 6, 12 }, br));
    HENHMETAFILE em = CloseEnhMetaFile(mf);
    ENHMETAHEADER eh = { 0 };
    CHECK(em && GetEnhMetaFileHeader(em, sizeof eh, &eh) && eh.rclBounds.left == 1 && eh.rclBounds.top == 1 && eh.rclBounds.right == 11 && eh.rclBounds.bottom == 11);
    DeleteEnhMetaFile(em);
    /* a Windows metafile: FrameRect is not recorded there */
    HDC wm = CreateMetaFileW(NULL);
    ANSWER(0, KEPT, FrameRect(wm, &(RECT){ 6, 6, 12, 12 }, br));
    DeleteMetaFile(CloseMetaFile(wm));
    HWND win = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 8, 8, NULL, NULL, NULL, NULL);
    PAINTSTRUCT ps;
    CHECK(win && BeginPaint(win, &ps));
    ANSWER(0, ERROR_NOACCESS, EndPaint(win, (PAINTSTRUCT *)bad));   /* recorded: sweep144 ptr.EndPaint.noaccess, .tail, .null */
    ANSWER(0, ERROR_NOACCESS, EndPaint(win, TAIL(PAINTSTRUCT *, 4)));
    ANSWER(0, ERROR_NOACCESS, EndPaint(win, NULL));
    CHECK(EndPaint(win, &ps));
    DestroyWindow(win);
    DeleteObject(br);
    dib_dc_free(dc);
    goes_on();
}

/* ------------------------------------------------------------------ outputs and arrays (recorded: gdiptr.*) */
static void part_arrays(void)
{
    DWORD *px; HDC dc = dib_dc(16, -16, 32, (void **)&px);
    HRGN rg = CreateRectRgn(1, 2, 3, 4);
    void *outs[] = { bad, rdonly };
    POINT pts[4] = { { 1, 1 }, { 5, 1 }, { 5, 5 }, { 1, 5 } };
    INT two[2] = { 2, 2 };
    for (int i = 0; i < 2; i++) {
        void *o = outs[i];
        GetSystemPaletteEntries(dc, 0, 4, o);
        CHECK(!GetRgnBox(rg, o) && !GetRegionData(rg, 4096, o) && !GetClipBox(dc, o));
        CHECK(!LPtoDP(dc, o, 2) && !DPtoLP(dc, o, 2));
        CHECK(!GetViewportOrgEx(dc, o) && !GetWindowOrgEx(dc, o) && !GetViewportExtEx(dc, o) && !GetWindowExtEx(dc, o));
        CHECK(!GetCurrentPositionEx(dc, o) && !GetWorldTransform(dc, o) && !GetBrushOrgEx(dc, o));
        CHECK(!GetColorAdjustment(dc, o));
        GetBoundsRect(dc, o, 0);
        CHECK(!GetObjectW(rg, 4, o));
    }
    /* points: refused with the last error as it was */
    ANSWER(0, KEPT, Polyline(dc, (POINT *)bad, 4));
    ANSWER(0, KEPT, Polyline(dc, TAIL(POINT *, 8), 4));
    ANSWER(0, KEPT, Polygon(dc, (POINT *)bad, 4));
    ANSWER(0, KEPT, Polygon(dc, TAIL(POINT *, 8), 4));
    CHECK(!PolyBezier(dc, (POINT *)bad, 4) && !PolyBezierTo(dc, (POINT *)bad, 3) && !PolylineTo(dc, (POINT *)bad, 3));
    CHECK(!PolyPolygon(dc, (POINT *)bad, two, 2) && !PolyPolygon(dc, pts, (INT *)bad, 2));
    CHECK(!PolyPolyline(dc, (POINT *)bad, (DWORD *)two, 2) && !PolyPolyline(dc, pts, (DWORD *)bad, 2));
    CHECK(!PolyDraw(dc, pts, (BYTE *)bad, 4) && !PolyDraw(dc, (POINT *)bad, (BYTE *)"\6\2\2\2", 4));
    CHECK(!RectInRegion(rg, (RECT *)bad) && !RectVisible(dc, (RECT *)bad));
    for (int i = 0; i < 256; i++) CHECK(px[i] == 0);
    CHECK(Polyline(dc, pts, 4));
    CHECK(BeginPath(dc) && Polyline(dc, pts, 4) && EndPath(dc));
    BYTE ty[4];
    POINT back[4];
    CHECK(GetPath(dc, (POINT *)bad, ty, 4) == -1 && GetPath(dc, back, (BYTE *)bad, 4) == -1);
    CHECK(GetPath(dc, back, ty, 4) == 4 && !memcmp(back, pts, sizeof pts) && ty[0] == PT_MOVETO);
    CHECK(AbortPath(dc));
    /* palettes and colour tables */
    HPALETTE pal = CreateHalftonePalette(dc);
    CHECK(!SetPaletteEntries(pal, 0, 4, (PALETTEENTRY *)bad) && !AnimatePalette(pal, 0, 4, (PALETTEENTRY *)bad));
    DeleteObject(pal);
    CHECK(!SetSysColors(4, (INT *)bad, (COLORREF *)px) && !SetSysColors(1, two, (COLORREF *)bad));
    HDC mf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    ANSWER(0, ERROR_INVALID_PARAMETER, GdiComment(mf, 64, bad));   /* (the error as before) */
    CHECK(GdiComment(mf, 8, (BYTE *)pts) && DeleteEnhMetaFile(CloseEnhMetaFile(mf)));
    DeleteObject(rg);
    dib_dc_free(dc);
    goes_on();
}

/* ------------------------------------------------------------------ text (recorded: gdiptr.*, gdiptr.truetype.*) */
static void part_text(void)
{
    void *px; HDC dc = dib_dc(64, -32, 32, &px);
    HFONT f = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial"), old = NULL;
    void *outs[] = { bad, TAIL(void *, 8), rdonly };
    RECT rc = { 0, 0, 64, 32 };
    WCHAR *nt = TAIL(WCHAR *, 8);
    memcpy(nt, L"abcd", 8);   /* ends in the unreadable page */
    CHECK(GetKerningPairsW(dc, 0, NULL) == 0);   /* the default font is a raster font */
    for (int tt = 0; tt < 2; tt++) {
        if (tt) old = SelectObject(dc, f);
        ANSWER(0, KEPT, DrawTextW(dc, NULL, 3, &rc, 0));
        RAISES(DrawTextW(dc, (WCHAR *)bad, 3, &rc, 0));
        RAISES(DrawTextW(dc, nt, -1, &rc, 0));
        RAISES(DrawTextA(dc, (char *)bad, 3, &rc, 0));   /* inferred */
        *(RECT *)pages = rc;
        CHECK(DrawTextW(dc, L"abc", 3, (RECT *)rdonly, DT_NOCLIP) > 0);
        RAISES(DrawTextW(dc, L"abc", 3, (RECT *)rdonly, DT_CALCRECT));   /* inferred */
        TEXTMETRICW tm;
        ANSWER(0, KEPT, GetTextMetricsW(dc, NULL));
        RAISES(GetTextMetricsA(dc, NULL));
        CHECK(GetTextMetricsW(dc, &tm) && tm.tmHeight > 0);
        ANSWER(0, ERROR_INVALID_PARAMETER, GetCharWidth32W(dc, 'a', 'd', NULL));
        for (int i = 0; i < 3; i++) {
            RAISES(GetTextMetricsW(dc, outs[i]));
            RAISES(GetTextMetricsA(dc, outs[i]));
            ANSWER(0, KEPT, GetTextFaceW(dc, 32, outs[i]));
            ANSWER(0, KEPT, GetCharABCWidthsW(dc, 'a', 'd', outs[i]));
#ifdef _WIN64
            if (tt) RAISES(GetCharWidth32W(dc, 'a', 'd', outs[i])); else
#endif
            ANSWER(0, KEPT, GetCharWidth32W(dc, 'a', 'd', outs[i]));
#ifdef _WIN64
            ANSWER(0, KEPT, GetOutlineTextMetricsW(dc, sizeof(OUTLINETEXTMETRICW), outs[i]));
#else
            ANSWER(~0u, ERROR_NOACCESS, GetOutlineTextMetricsW(dc, sizeof(OUTLINETEXTMETRICW), outs[i]));
#endif
            ANSWER(GDI_ERROR, KEPT, GetGlyphIndicesW(dc, L"abcdefgh", 8, outs[i], 0));
            ANSWER(0, KEPT, GetFontUnicodeRanges(dc, outs[i]));
            ANSWER(0, KEPT, GetKerningPairsW(dc, 500, outs[i]));
            CHECK(GetFontData(dc, 0, 0, outs[i], 64) == GDI_ERROR);
            MAT2 m = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };
            CHECK(GetGlyphOutlineW(dc, 'a', GGO_METRICS, outs[i], 0, NULL, &m) == GDI_ERROR);
            GLYPHMETRICS gm;
            CHECK(GetGlyphOutlineW(dc, 'a', GGO_NATIVE, &gm, 60000, outs[i], &m) == GDI_ERROR);
            FONTSIGNATURE sig = { { 1 } };
            CHECK(GetTextCharsetInfo(dc, outs[i], 0) == DEFAULT_CHARSET && GetTextCharsetInfo(dc, &sig, 0) >= 0 && sig.fsUsb[0] != 1);
        }
        ANSWER(GDI_ERROR, KEPT, GetGlyphIndicesW(dc, (WCHAR *)bad, 8, (WORD *)px, 0));
        RAISES(GetTabbedTextExtentW(dc, (WCHAR *)bad, 3, 0, NULL));
        SetLastError(KEPT);
        CHECK(GetTabbedTextExtentW(dc, L"a\tb", 3, 0, NULL) > 0 && GetLastError() == 0);
        /* without ETO_OPAQUE and ETO_CLIPPED the rectangle is not looked at (recorded: sweep144 misc.ExtTextOutW.rect.none.noaccess);
         * with one of them two recordings disagree (sweep112: 0, sweep144: an access violation), so it is not checked */
        CHECK(ExtTextOutW(dc, 0, 0, 0, (RECT *)bad, L"abc", 3, NULL));
        /* the glyph count limits what is written, the same in both forms */
        for (UINT n = 1; n < 4; n++) {
            char ca[8] = "zzzzzzz"; WCHAR cw[8] = L"zzzzzzz";
            GCP_RESULTSA ra = { sizeof ra, ca }; GCP_RESULTSW rw = { sizeof rw, cw };
            ra.nGlyphs = rw.nGlyphs = n;
            CHECK(GetCharacterPlacementA(dc, "abc", 3, 0, &ra, 0) && GetCharacterPlacementW(dc, L"abc", 3, 0, &rw, 0));
            CHECK(ra.nGlyphs == rw.nGlyphs && ra.nGlyphs == n);
            for (int i = 0; i < 8; i++) CHECK((WCHAR)ca[i] == cw[i]);
        }
        /* spacings that add up to more than an int */
        INT huge[4] = { 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF };
        CHECK(ExtTextOutW(dc, 0, 0, ETO_OPAQUE, &rc, L"abcd", 4, huge));
    }
    ANSWER(0, ERROR_INVALID_PARAMETER, GrayStringW(dc, NULL, NULL, 0, 0, 0, 0, 8, 8));
    RAISES(GrayStringW(dc, NULL, NULL, (LPARAM)bad, 0, 0, 0, 8, 8));
    SCRIPT_CACHE sc = NULL; ABC abc;
    WORD g;
    CHECK(GetGlyphIndicesW(dc, L"a", 1, &g, 0) == 1 && ScriptGetGlyphABCWidth(dc, &sc, g, &abc) == S_OK);
    RAISES(ScriptGetGlyphABCWidth(dc, &sc, g, (ABC *)bad));   /* inferred */
    CHECK(ScriptGetGlyphABCWidth(dc, &sc, g, &abc) == S_OK);
    ScriptFreeCache(&sc);
    SelectObject(dc, old); DeleteObject(f);
    dib_dc_free(dc);
    goes_on();
}

/* ------------------------------------------------------------------ memory that changes during the call */
static volatile LONG stop_race;
static BYTE *race_mem;
static DWORD WINAPI protector(void *p)
{
    DWORD o;
    while (!stop_race) {
        VirtualProtect(race_mem, 0x4000, PAGE_NOACCESS, &o);
        for (int i = 0; i < 200; i++) YieldProcessor();
        VirtualProtect(race_mem, 0x4000, PAGE_READWRITE, &o);
        for (int i = 0; i < 2000; i++) YieldProcessor();
    }
    return 0;
}
/* recording a picture and reading a metafile back (metafile.cpp, gdi_ext.cpp): they looked at the memory first and copied later */
static void race_metafiles(HENHMETAFILE emf, HMETAFILE wmf, HCOLORSPACE cs)
{
    static HDC rec[2];
    BITMAPINFO bi = info32(64, -64), *roving = (BITMAPINFO *)race_mem;
    for (int k = 0; k < 2; k++) {
        /* (what a round that ended in an access violation left goes away here) */
        if (rec[k]) { if (k) DeleteMetaFile(CloseMetaFile(rec[k])); else DeleteEnhMetaFile(CloseEnhMetaFile(rec[k])); }
        rec[k] = k ? CreateMetaFileW(NULL) : CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        for (int i = 0; i < 4; i++) {
            StretchDIBits(rec[k], 0, 0, 64, 64, 0, 0, 64, 64, race_mem, &bi, DIB_RGB_COLORS, SRCCOPY);
            SetDIBitsToDevice(rec[k], 0, 0, 64, 64, 0, 0, 0, 64, race_mem, &bi, DIB_RGB_COLORS);
            StretchDIBits(rec[k], 0, 0, 64, 64, 0, 0, 64, 64, race_mem + 0x1000, roving, DIB_RGB_COLORS, SRCCOPY);
        }
    }
    for (int i = 0; i < 8; i++) {
        GetEnhMetaFileBits(emf, 0x4000, race_mem);
        GetMetaFileBitsEx(wmf, 0x4000, race_mem);
        GetEnhMetaFileHeader(emf, sizeof(ENHMETAHEADER), (ENHMETAHEADER *)race_mem);
        GetEnhMetaFileDescriptionW(emf, 2000, (WCHAR *)race_mem);
        GetEnhMetaFilePaletteEntries(emf, 256, (PALETTEENTRY *)race_mem);
        GetLogColorSpaceW(cs, (LOGCOLORSPACEW *)race_mem, sizeof(LOGCOLORSPACEW));
        DeleteEnhMetaFile(SetEnhMetaFileBits(200, race_mem)); DeleteMetaFile(SetMetaFileBitsEx(200, race_mem));
    }
}
static void part_race(void)
{
    /* a metafile of each kind with something in it: bits, a description, a palette */
    HDC md = CreateEnhMetaFileW(NULL, NULL, NULL, L"program\0picture\0");
    LOGPALETTE *lp = calloc(1, sizeof(LOGPALETTE) + 256 * 4);
    lp->palVersion = 0x300; lp->palNumEntries = 256;
    HPALETTE pal = CreatePalette(lp); free(lp);
    SelectPalette(md, pal, FALSE); RealizePalette(md);
    for (int i = 0; i < 500; i++) Rectangle(md, i, i, i + 9, i + 9);
    HENHMETAFILE emf = CloseEnhMetaFile(md);
    md = CreateMetaFileW(NULL);
    for (int i = 0; i < 500; i++) Rectangle(md, i, i, i + 9, i + 9);
    HMETAFILE wmf = CloseMetaFile(md);
    LOGCOLORSPACEW ls = { 0x50534F43 /* LCS_SIGNATURE */, 0x400, sizeof ls, 0 /* LCS_CALIBRATED_RGB */, LCS_GM_IMAGES };
    HCOLORSPACE cs = CreateColorSpaceW(&ls);
    CHECK(emf && wmf && cs && GetEnhMetaFileDescriptionW(emf, 0, NULL) > 0);
    DWORD *px; HDC dc = dib_dc(64, -64, 32, (void **)&px), dc16; void *px16;
    dc16 = dib_dc(64, -64, 16, &px16);
    HBITMAP bm = GetCurrentObject(dc, OBJ_BITMAP);
    HFONT f = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial"), old = SelectObject(dc, f);
    HRGN rg = CreateRectRgn(0, 0, 9, 9), r2 = CreateRectRgn(4, 4, 20, 20);
    CombineRgn(rg, rg, r2, RGN_OR);
    race_mem = VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    stop_race = 0;
    HANDLE t = CreateThread(NULL, 0, protector, NULL, 0, NULL);
    BITMAPINFO bi = info32(64, -64);
    volatile DWORD end = GetTickCount() + 400;
    volatile int rounds = 0;
    while ((int)(end - GetTickCount()) > 0 || rounds < 20) {
        rounds++;
        if (setjmp(jb)) continue;   /* a plain access violation is a right answer for some */
        armed = GetCurrentThreadId();
        StretchDIBits(dc, 0, 0, 64, 64, 0, 0, 64, 64, race_mem, &bi, DIB_RGB_COLORS, SRCCOPY);
        StretchDIBits(dc16, 0, 0, 50, 50, 0, 0, 64, 64, race_mem, &bi, DIB_RGB_COLORS, SRCCOPY);
        SetDIBitsToDevice(dc, 0, 0, 64, 64, 0, 0, 0, 64, race_mem, &bi, DIB_RGB_COLORS);
        SetDIBits(dc, bm, 0, 64, race_mem, &bi, DIB_RGB_COLORS);
        GetDIBits(dc, bm, 0, 64, race_mem, &bi, DIB_RGB_COLORS);
        SetBitmapBits(bm, 0x4000, race_mem);
        GetBitmapBits(bm, 0x4000, race_mem);
        Polyline(dc, (POINT *)race_mem, 500);
        GetRegionData(rg, 0x1000, (RGNDATA *)race_mem);
        GetSystemPaletteEntries(dc, 0, 256, (PALETTEENTRY *)race_mem);
        GetGlyphIndicesW(dc, (WCHAR *)race_mem, 1000, (WORD *)(race_mem + 0x2000), 0);
        GetCharABCWidthsW(dc, 'a', 'z', (ABC *)race_mem);
        GetFontData(dc, 0, 0, race_mem, 0x4000);
        race_metafiles(emf, wmf, cs);
        GetFontUnicodeRanges(dc, (GLYPHSET *)race_mem);
        LPtoDP(dc, (POINT *)race_mem, 100);
        GetClipBox(dc, (RECT *)race_mem);
        GetTextFaceW(dc, 32, (WCHAR *)race_mem);
        GetCharWidthI(dc, 0, 100, (WORD *)race_mem, (int *)(race_mem + 0x1000));
        GetOutlineTextMetricsW(dc, 0x400, (OUTLINETEXTMETRICW *)race_mem);
        FillRect(dc, (RECT *)race_mem, GetStockObject(BLACK_BRUSH));
        armed = 0;
    }
    armed = 0;
    stop_race = 1;
    CHECK(WaitForSingleObject(t, 20000) == WAIT_OBJECT_0);
    CloseHandle(t);
    SelectObject(dc, old); DeleteObject(f); DeleteObject(rg); DeleteObject(r2);
    dib_dc_free(dc); dib_dc_free(dc16);
    CHECK(DeleteEnhMetaFile(emf) && DeleteMetaFile(wmf) && DeleteColorSpace(cs) && DeleteObject(pal));
    VirtualFree(race_mem, 0, MEM_RELEASE);
    goes_on();
}

/* ------------------------------------------------------------------ a DIB section on a reserved mapping (inferred: Windows question 113) */
static void part_reserve(void)
{
    BITMAPINFO bi = info32(64, -64);
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x10000, NULL);
    void *px = (void *)1;
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(m);
    ANSWER(0, ERROR_INVALID_PARAMETER, (INT_PTR)CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &px, m, 0));
    BYTE *v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(v && VirtualAlloc(v, 0x1000, MEM_COMMIT, PAGE_READWRITE));   /* a part is not enough */
    ANSWER(0, ERROR_INVALID_PARAMETER, (INT_PTR)CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &px, m, 0));
    CHECK(VirtualAlloc(v, 0x4000, MEM_COMMIT, PAGE_READWRITE));
    HBITMAP b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &px, m, 0);
    CHECK(b && px);
    if (b) {
        HGDIOBJ old = SelectObject(dc, b);
        CHECK(TextOutW(dc, 0, 0, L"abc", 3) && BitBlt(dc, 0, 0, 64, 64, NULL, 0, 0, WHITENESS));
        CHECK(((DWORD *)v)[0] == 0xFFFFFF || ((DWORD *)v)[0] == 0xFFFFFFFF);
        SelectObject(dc, old); DeleteObject(b);
    }
    UnmapViewOfFile(v); CloseHandle(m); DeleteDC(dc);
}

/* ------------------------------------------------------------------ D3DKMTCreateDCFromMemory: the program's own pixels */
typedef struct { void *mem; UINT format, w, h, pitch; HDC device, table; HDC dc; HANDLE bmp; } KmtDc;
static void part_kmt(void)
{
    LONG (WINAPI *create)(KmtDc *) = (void *)GetProcAddress(GetModuleHandleW(L"gdi32.dll"), "D3DKMTCreateDCFromMemory");
    LONG (WINAPI *destroy)(void *) = (void *)GetProcAddress(GetModuleHandleW(L"gdi32.dll"), "D3DKMTDestroyDCFromMemory");
    DWORD *px; HDC dc = dib_dc(64, -64, 32, (void **)&px), screen = CreateCompatibleDC(NULL);
    for (int freed = 0; freed < 2; freed++) {
        for (int i = 0; i < 64 * 64; i++) px[i] = 0x10101 * (i & 63);
        DWORD o, *mem = VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        KmtDc k = { mem, 22 /* D3DFMT_X8R8G8B8 */, 64, 64, 256, screen, NULL, NULL, NULL };
        CHECK(create && create(&k) == 0 && k.dc);
        /* as any bitmap while the memory is there */
        CHECK(SetPixel(k.dc, 3, 2, RGB(1, 2, 3)) == RGB(1, 2, 3) && (mem[2 * 64 + 3] & 0xFFFFFF) == 0x010203 && GetPixel(k.dc, 3, 2) == RGB(1, 2, 3));
        CHECK(BitBlt(k.dc, 0, 0, 64, 64, dc, 0, 0, SRCCOPY));
        for (int i = 0; i < 64 * 64; i++) if ((mem[i] & 0xFFFFFF) != px[i]) { CHECK(!"BitBlt to the program's memory"); break; }
        mem[70] = 0x123456;
        CHECK(BitBlt(dc, 0, 0, 64, 64, k.dc, 0, 0, SRCCOPY) && px[70] == 0x123456 && px[71] == 0x070707);
        CHECK(PatBlt(k.dc, 0, 0, 64, 64, BLACKNESS) && !(mem[70] & 0xFFFFFF) && !(mem[4095] & 0xFFFFFF));
        for (int p = 0; p < (freed ? 1 : 2); p++) {   /* inferred: nothing is drawn, nothing breaks */
            if (freed) CHECK(VirtualFree(mem, 0, MEM_RELEASE));
            else CHECK(VirtualProtect(mem, 0x4000, p ? PAGE_NOACCESS : PAGE_READONLY, &o));
            SetPixel(k.dc, 3, 2, RGB(1, 2, 3));
            if (freed || p) CHECK(GetPixel(k.dc, 3, 2) == CLR_INVALID);
            BitBlt(k.dc, 0, 0, 64, 64, dc, 0, 0, SRCCOPY); BitBlt(k.dc, 0, 0, 64, 64, dc, 0, 0, SRCINVERT);
            BitBlt(dc, 0, 0, 64, 64, k.dc, 0, 0, SRCCOPY); BitBlt(dc, 0, 0, 64, 64, k.dc, 0, 0, SRCINVERT);
            StretchBlt(dc, 0, 0, 50, 50, k.dc, 0, 0, 64, 64, SRCCOPY); StretchBlt(k.dc, 0, 0, 50, 50, dc, 0, 0, 64, 64, SRCCOPY);
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
            GdiAlphaBlend(dc, 0, 0, 64, 64, k.dc, 0, 0, 64, 64, bf); GdiAlphaBlend(k.dc, 0, 0, 64, 64, dc, 0, 0, 64, 64, bf);
            GdiTransparentBlt(dc, 0, 0, 64, 64, k.dc, 0, 0, 64, 64, 0);
            PatBlt(k.dc, 0, 0, 64, 64, BLACKNESS); PatBlt(k.dc, 0, 0, 64, 64, WHITENESS);
            TextOutW(k.dc, 0, 0, L"abc", 3); Rectangle(k.dc, 1, 1, 30, 30); Ellipse(k.dc, 1, 1, 30, 30);
            FillRect(k.dc, &(RECT){ 0, 0, 64, 64 }, GetStockObject(GRAY_BRUSH));
            ExtFloodFill(k.dc, 1, 1, 0, FLOODFILLSURFACE);
        }
        if (!freed) {
            CHECK(VirtualProtect(mem, 0x4000, PAGE_READWRITE, &o) && !(mem[2 * 64 + 3] & 0xFFFFFF));
            CHECK(SetPixel(k.dc, 3, 2, RGB(1, 2, 3)) == RGB(1, 2, 3) && (mem[2 * 64 + 3] & 0xFFFFFF) == 0x010203);
        }
        struct { HDC dc; HANDLE bmp; } d = { k.dc, k.bmp };
        CHECK(destroy && destroy(&d) == 0);
        if (!freed) VirtualFree(mem, 0, MEM_RELEASE);
    }
    DeleteDC(screen);
    dib_dc_free(dc);
    goes_on();
}

/* ------------------------------------------------------------------ SetPixel's mix mode, the same at every depth */
static void part_rop2(void)
{
    static const int depths[] = { 32, 24, 16 };
    for (int mode = R2_BLACK; mode <= R2_WHITE; mode++) {
        COLORREF want = 0;
        for (int d = 0; d < 3; d++) {
            void *px; HDC dc = dib_dc(8, -8, depths[d], &px);
            /* another picture through the same working copy, so that an unloaded pixel is not black by luck */
            HDC dirt = dib_dc(8, -8, depths[d], &px);
            CHECK(PatBlt(dc, 0, 0, 8, 8, BLACKNESS) && SetPixelV(dc, 2, 2, RGB(0xFF, 0, 0xFF)));
            PatBlt(dirt, 0, 0, 8, 8, WHITENESS); SetPixelV(dirt, 2, 2, RGB(0, 0xFF, 0)); Ellipse(dirt, 0, 0, 8, 8);
            SetROP2(dc, mode);
            SetPixelV(dc, 2, 2, RGB(0, 0xFF, 0xFF));
            COLORREF got = GetPixel(dc, 2, 2);
            if (!d) want = got;
            if (got != want) { CHECK(!"SetPixel with a mix mode"); printf("  mode %d, %d bpp: %06lx, not %06lx\n", mode, depths[d], got, want); }
            dib_dc_free(dirt); dib_dc_free(dc);
        }
    }
}

/* ------------------------------------------------------------------ VirtualProtect refusals (recorded in the own process: protect.*) */
static int child(void)
{
    HANDLE m = OpenFileMappingW(FILE_MAP_WRITE, FALSE, _wgetenv(L"TT_GM_MAP")), ready = OpenEventW(EVENT_ALL_ACCESS, FALSE, _wgetenv(L"TT_GM_READY")),
           quit = OpenEventW(SYNCHRONIZE, FALSE, _wgetenv(L"TT_GM_QUIT"));
    unsigned long long *shared = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    BITMAPINFO bi = info32(64, -64);
    void *px = NULL, *view = NULL;
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x4000, NULL);
    if (!shared || !ready || !quit || !CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &px, NULL, 0) || !CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &view, sec, 0)) return 2;
    shared[0] = (UINT_PTR)px;
    shared[1] = (UINT_PTR)view;
    SetEvent(ready);
    WaitForSingleObject(quit, 30000);
    ((DWORD *)px)[0] = ((DWORD *)view)[0] = 1;   /* the bits are still there */
    return 0;
}
static void refused(HANDLE p, void *a, DWORD prot, DWORD error, DWORD old_x64, DWORD old_x86, int line)
{
    DWORD o = 0x1234;
    SetLastError(KEPT);
    BOOL ok = VirtualProtectEx(p, a, 0x1000, prot, &o);
    DWORD le = GetLastError(), want = sizeof(void *) == 8 ? old_x64 : old_x86;
    if (ok || le != error || o != want) { InterlockedIncrement(&fails); printf("FAIL line %d: VirtualProtectEx %d/%lu old %#lx, not 0/%lu old %#lx\n", line, ok, le, o, error, want); }
}
static void part_protect(void)
{
    WCHAR name[3][64], exe[MAX_PATH], cmd[MAX_PATH + 16];
    static const WCHAR *const vars[] = { L"TT_GM_MAP", L"TT_GM_READY", L"TT_GM_QUIT" };
    for (int i = 0; i < 3; i++) { swprintf(name[i], 64, L"tt_gm_%d_%lu", i, GetCurrentProcessId()); SetEnvironmentVariableW(vars[i], name[i]); }
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, name[0]), ready = CreateEventW(NULL, TRUE, FALSE, name[1]), quit = CreateEventW(NULL, TRUE, FALSE, name[2]);
    unsigned long long *shared = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 16, L"\"%ls\" child", exe);
    CHECK(shared && CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(ready, 30000) == WAIT_OBJECT_0);
    for (int other = 0; other < 2; other++) {
        HANDLE p = other ? pi.hProcess : GetCurrentProcess();
        BYTE *a = VirtualAllocEx(p, NULL, 0x20000, MEM_RESERVE, PAGE_READWRITE);
        CHECK(a && VirtualAllocEx(p, a, 0x1000, MEM_COMMIT, PAGE_READWRITE));
        refused(p, a, PAGE_WRITECOPY, ERROR_INVALID_PARAMETER, 1, 1, __LINE__);
        refused(p, a + 0x1000, PAGE_READONLY, ERROR_INVALID_ADDRESS, 1, 1, __LINE__);   /* not committed */
        CHECK(VirtualFreeEx(p, a, 0, MEM_RELEASE));
        DWORD o = 0;
        SetLastError(KEPT);   /* free memory: the address comes before the protection (inferred) */
        CHECK(!VirtualProtectEx(p, a, 0x1000, PAGE_WRITECOPY, &o) && GetLastError() == ERROR_INVALID_ADDRESS);
        LONG (WINAPI *ntprotect)(HANDLE, void **, SIZE_T *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtProtectVirtualMemory");
        void *base = a; SIZE_T n = 0x1000; o = 0x1234;
        CHECK(ntprotect(p, &base, &n, PAGE_READONLY, &o) == (LONG)0xC0000018 && o == 1);
    }
    /* another process's DIB section bits: secured */
    void *bits = (void *)(UINT_PTR)shared[1];
    refused(pi.hProcess, bits, PAGE_NOACCESS, ERROR_INVALID_PARAMETER, 1, 1, __LINE__);
    refused(pi.hProcess, (void *)(UINT_PTR)shared[0], PAGE_NOACCESS, ERROR_INVALID_PARAMETER, 1, 1, __LINE__);
    BOOL (WINAPI *unmap2)(HANDLE, void *, ULONG) = (void *)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "UnmapViewOfFile2");
    ANSWER(0, ERROR_INVALID_PARAMETER, unmap2(pi.hProcess, bits, 0));
    ANSWER(0, ERROR_INVALID_ADDRESS, unmap2(pi.hProcess, (void *)0x10000, 0));
    ANSWER(0, ERROR_INVALID_PARAMETER, unmap2(GetCurrentProcess(), bits, 0x100));   /* recorded for our own process only */
    /* and a view that can go */
    PVOID (WINAPI *map2)(HANDLE, HANDLE, ULONG64, PVOID, SIZE_T, ULONG, ULONG, ULONG) = (void *)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "MapViewOfFileNuma2");
    void *view = map2(m, pi.hProcess, 0, NULL, 0, 0, PAGE_READWRITE, NUMA_NO_PREFERRED_NODE);
    MEMORY_BASIC_INFORMATION mbi = { 0 };
    CHECK(view && unmap2(pi.hProcess, view, 0) && VirtualQueryEx(pi.hProcess, view, &mbi, sizeof mbi) && mbi.State == MEM_FREE);
    SetEvent(quit);
    DWORD code = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(m); CloseHandle(ready); CloseHandle(quit);
}

/* ---- deleting a metafile and its DC with the calls for other handles (sweep118_win26100_x64.tsv and _x86.tsv, q1440.metafile.*) */
static void part_metafile(void)
{
    static const struct { DWORD type; int call; BOOL ret; DWORD err, type_after; } rows[] = {
        { OBJ_METADC, 0, 0, 0xdead, OBJ_METADC }, { OBJ_METADC, 1, 0, 6, OBJ_METADC }, { OBJ_METADC, 2, 0, 1425, OBJ_METADC },
        { OBJ_METAFILE, 0, 0, 0xdead, OBJ_METAFILE }, { OBJ_METAFILE, 1, 0, 6, OBJ_METAFILE }, { OBJ_METAFILE, 2, 0, 1425, OBJ_METAFILE },
        { OBJ_ENHMETADC, 0, 1, 0xdead, 0 }, { OBJ_ENHMETADC, 1, 1, 0xdead, 0 }, { OBJ_ENHMETADC, 2, 0, 1425, 0 },
        { OBJ_ENHMETAFILE, 0, 0, 0xdead, OBJ_ENHMETAFILE }, { OBJ_ENHMETAFILE, 1, 0, 6, OBJ_ENHMETAFILE }, { OBJ_ENHMETAFILE, 2, 0, 1425, OBJ_ENHMETAFILE } };
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        DWORD t = rows[i].type;
        HDC dc = t == OBJ_METADC || t == OBJ_METAFILE ? CreateMetaFileW(NULL) : CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        HGDIOBJ h = t == OBJ_METAFILE ? (HGDIOBJ)CloseMetaFile(dc) : t == OBJ_ENHMETAFILE ? (HGDIOBJ)CloseEnhMetaFile(dc) : (HGDIOBJ)dc;
        CHECK(GetObjectType(h) == t);
        SetLastError(0xdead);
        BOOL r = rows[i].call == 0 ? DeleteObject(h) : rows[i].call == 1 ? DeleteDC((HDC)h) : ReleaseDC(NULL, (HDC)h);
        DWORD e = GetLastError();
        SetLastError(0xdead);
        DWORD after = GetObjectType(h), te = GetLastError();
        if (r != rows[i].ret || e != rows[i].err || after != rows[i].type_after || te != (after ? 0xdead : 6)) {
            printf("FAIL metafile row %u: %d/%lu type %lu/%lu\n", (unsigned)i, r, e, after, te);
            fails++;
        }
        /* what is left is whole */
        if (t == OBJ_METADC) h = CloseMetaFile((HDC)h);
        if (t == OBJ_METADC || t == OBJ_METAFILE) CHECK(DeleteMetaFile((HMETAFILE)h));
        if (t == OBJ_ENHMETAFILE) CHECK(DeleteEnhMetaFile((HENHMETAFILE)h));
    }
}

/* ---- a picture whose header claims 256 MB, with bits that cannot be read (or none): refused, and nothing of that size is allocated
 * before, which ended a 32-bit process whose address space is full */
static void part_huge(void)
{
    void *full[64]; HBITMAP above[64]; int nf = 0, na = 0;
    BITMAPINFO bi = info32(8000, 8000);
    BITMAPINFOHEADER *packed = (BITMAPINFOHEADER *)(bad - sizeof *packed);
    *packed = bi.bmiHeader;
    HDC emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL), wmf = CreateMetaFileW(NULL);
    CHECK(emf && wmf);
#ifndef _WIN64
    while (nf < 64 && (full[nf] = VirtualAlloc(NULL, 64 << 20, MEM_RESERVE, PAGE_READWRITE))) nf++;
    while (na < 64 && (above[na] = CreateBitmap(4000, 4000, 1, 32, NULL))) na++;   /* the part above 2 GB, which only GDI itself gets */
    CHECK(nf < 64 && na < 64);
#endif
    HDC dcs[] = { emf, wmf };
    for (int k = 0; k < 2; k++) {
        ANSWER(0, KEPT, StretchDIBits(dcs[k], 0, 0, 8, 8, 0, 0, 8, 8, bad, &bi, DIB_RGB_COLORS, SRCCOPY));
        ANSWER(0, KEPT, SetDIBitsToDevice(dcs[k], 0, 0, 8000, 8000, 0, 0, 0, 8000, bad, &bi, DIB_RGB_COLORS));
#ifndef _WIN64   /* NULL bits: a record with zeros, for which there is no room here (the error is inferred) */
        ANSWER(0, ERROR_NOT_ENOUGH_MEMORY, StretchDIBits(dcs[k], 0, 0, 8, 8, 0, 0, 8, 8, NULL, &bi, DIB_RGB_COLORS, SRCCOPY));
#endif
    }
    ANSWER(0, ERROR_INVALID_PARAMETER, (UINT_PTR)CreateDIBPatternBrushPt(packed, DIB_RGB_COLORS));
    BOOL (WINAPI *gradient)(HDC, TRIVERTEX *, ULONG, void *, ULONG, ULONG) = (void *)GetProcAddress(GetModuleHandleW(L"gdi32.dll"), "GdiGradientFill");
    GRADIENT_RECT gr = { 0, 1 };
    ANSWER(0, ERROR_INVALID_PARAMETER, gradient(emf, (TRIVERTEX *)bad, 2, bad, 0x6000000, GRADIENT_FILL_RECT_H));
    ANSWER(0, ERROR_INVALID_PARAMETER, gradient(emf, (TRIVERTEX *)bad, 0x6000000, &gr, 1, GRADIENT_FILL_RECT_H));
    while (na) DeleteObject(above[--na]);
    while (nf) VirtualFree(full[--nf], 0, MEM_RELEASE);
    /* no record of all that */
    HENHMETAFILE he = CloseEnhMetaFile(emf);
    HMETAFILE hw = CloseMetaFile(wmf);
    ENHMETAHEADER eh = { 0 };
    CHECK(he && GetEnhMetaFileHeader(he, sizeof eh, &eh) && eh.nRecords == 2);
    CHECK(hw && GetMetaFileBitsEx(hw, 0, NULL) == 24);
    DeleteEnhMetaFile(he); DeleteMetaFile(hw);
}

/* ---- a program scrolls its own DIB section: the source is the destination, some pixels or lines on (inferred: the result is that of
 * a copy made before; recorded for the first two, sweep144, and another one for GetDIBits). SetDIBits and Get/SetBitmapBits: lines that move
 * against the order in which they are drawn overwrite each other and are not checked */
static void part_overlap(void)
{
    static const int widths[] = { 64, 3000 }, shifts[] = { 1, 4, 16, -1, -4, -16 };   /* 3000 pixels: more than 8192 bytes a line */
    enum { H = 8, M = 8192 };   /* M: pixels before the bitmap, more than a line */
    for (int c = 0; c < 6; c++) for (int wi = 0; wi < 2; wi++) for (int up = 0; up < 2; up++) for (int k = 0; k < 8; k++) {
        const int W = widths[wi], n = W * H, s = k < 6 ? shifts[k] : 0, r = k == 6 ? 1 : k == 7 ? -1 : 0;
        BITMAPINFO bi = info32(W, up ? H : -H);
        HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (n + M) * 4, NULL);
        DWORD *px, *ref = malloc((n + M) * 4), *want = malloc((n + M) * 4);
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, sec, M * 4);
        CHECK(dc && bm && ref && want);
        for (int i = 0; i < n + M; i++) px[i - M] = ref[i] = (i * 2654435761u) >> 8;
        memcpy(want, ref, (n + M) * 4);
        int lines = r ? H - 1 : c < 2 ? H : 1, ret = 0, expect = lines;
        BITMAPINFO b = info32(W, up ? lines : -lines);
        if (c < 2) {
            int from = r < 0, to = r > 0, xs = s < 0 ? -s : 0, xd = s > 0 ? s : 0, cw = W - abs(s);
            HGDIOBJ old = SelectObject(dc, bm);
            int yd = up ? H - lines - to : to;
            for (int y = 0; y < lines; y++) memcpy(want + M + (to + y) * W + xd, ref + M + (from + y) * W + xs, cw * 4);
            if (c == 0) ret = SetDIBitsToDevice(dc, xd, yd, cw, lines, xs, 0, 0, lines, px + from * W, &b, DIB_RGB_COLORS);
            else ret = StretchDIBits(dc, xd, yd, cw, lines, xs, 0, cw, lines, px + from * W, &b, DIB_RGB_COLORS, SRCCOPY);
            GdiFlush();
            SelectObject(dc, old);
        } else {
            /* the top lines of the bitmap */
            int first = up ? H - lines : 0, sh = s + r * W;
            DWORD *bits = px + first * W + (c == 2 || c == 4 ? -sh : sh);   /* where the program's side is */
            if (bits + lines * W > px + n || (c >= 4 && up && r)) goto done;   /* no memory there: the other orientation has this shift; or lines not in this order */
            DWORD *src = c == 2 || c == 4 ? bits : px + first * W, *dst = c == 2 || c == 4 ? px + first * W : bits;
            if (c == 3) {   /* recorded (sweep147, dibits.*): the target is cleared, then the lines are copied from the top of the picture down */
                DWORD *wd = want + M + (dst - px), *ws = want + M + (src - px);
                memset(wd, 0, lines * W * 4);
                for (int y = 0; y < lines; y++) { int l = up ? lines - 1 - y : y; memmove(wd + l * W, ws + l * W, W * 4); }
            } else memmove(want + M + (dst - px), ref + M + (src - px), lines * W * 4);
            if (c == 2) ret = SetDIBits(dc, bm, 0, lines, bits, &b, DIB_RGB_COLORS);
            else if (c == 3) ret = GetDIBits(dc, bm, 0, lines, bits, &b, DIB_RGB_COLORS);
            else { expect = lines * W * 4; ret = c == 4 ? SetBitmapBits(bm, expect, bits) : GetBitmapBits(bm, expect, bits); }
        }
        int wrong = 0;
        for (int i = 0; i < n + M; i++) wrong += px[i - M] != want[i];
        BOOL smears = c >= 2 && c != 3 && r > 0;   /* as it always was; Windows' answer is not recorded. (The others: sweep144 and 147) */
        if (ret != expect || (wrong && !smears)) { printf("FAIL overlap call %d width %d up %d shift %d lines %d: %d, %d wrong\n", c, W, up, s, r, ret, wrong); fails++; }
    done:
        DeleteObject(bm); DeleteDC(dc); CloseHandle(sec); free(ref); free(want);
    }
    /* every length and distance in bytes, both ways, within the first line */
    BYTE *line, was[256], want[256];
    HDC dc = dib_dc(64, -2, 32, (void **)&line);
    HBITMAP bm = GetCurrentObject(dc, OBJ_BITMAP);
    for (int i = 0; i < 256; i++) was[i] = (BYTE)(i * 7 + 1);
    for (int len = 1; len <= 150; len++) for (int by = 1; by <= 70; by++) {
        memcpy(line, was, 256); memcpy(want, was, 256); memmove(want + by, want, len);
        CHECK(GetBitmapBits(bm, len, line + by) == len && !memcmp(line, want, 256));
        memcpy(line, was, 256); memcpy(want, was, 256); memmove(want, want + by, len);
        CHECK(SetBitmapBits(bm, len, line + by) == len && !memcmp(line, want, 256));
    }
    dib_dc_free(dc);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } parts[] = {
        { "pictures", part_pictures }, { "rects", part_rects }, { "arrays", part_arrays }, { "text", part_text }, { "race", part_race },
        { "reserve", part_reserve }, { "kmt", part_kmt }, { "rop2", part_rop2 }, { "protect", part_protect }, { "metafile", part_metafile }, { "huge", part_huge }, { "overlap", part_overlap } };
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "child")) return child();
    DWORD o;
    pages = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    bad = pages + 0x1000; rdonly = pages + 0x2000;
    ((RECT *)rdonly)->right = 64; ((RECT *)rdonly)->bottom = 32;
    CHECK(pages && VirtualProtect(bad, 0x1000, PAGE_NOACCESS, &o) && VirtualProtect(rdonly, 0x1000, PAGE_READONLY, &o));
    AddVectoredExceptionHandler(1, veh);
    for (size_t i = 0; i < sizeof parts / sizeof parts[0]; i++) {
        BOOL run = argc < 2;
        for (int k = 1; k < argc; k++) run |= !strcmp(argv[k], parts[i].name);
        LONG before = fails;
        if (run) { parts[i].run(); printf("%s: %ld failures\n", parts[i].name, fails - before); }
    }
    if (fails) { printf("%ld FAILURES\n", fails); return 1; }
    printf("TEST_GDI_GUEST_MEMORY_1440 OK\n");
    return 0;
}
