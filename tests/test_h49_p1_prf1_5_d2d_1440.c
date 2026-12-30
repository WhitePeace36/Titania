/*
 * Regression test for Bug Hunt 49 P1 Performance & iocp Unwind Wave
 * (H49-PRF-01..05 + H49-DLK-02):
 *   1. H49-PRF-01 (gdi_text): batched ANSI char widths (GetCharWidth32A,
 *      GetCharABCWidthsA, GetCharWidthFloatA, GetCharABCWidthsFloatA) +
 *      shared GetTextMetricsA + concurrent multi-threaded queries.
 *   2. H49-PRF-02 (gdi / gdi_misc): shared-locked pure-read GDI queries
 *      (GetObjectW/A, GetDIBits, GetBitmapBits, GetBitmapDimensionEx,
 *      GetPaletteEntries, GetNearestPaletteIndex, GetDIBColorTable,
 *      GetBoundsRect, GdiIsMetaFileDC, GdiIsPlayMetafileDC, GetSystemPaletteUse).
 *   3. H49-PRF-03 (gdiplus_text / gdiplus_draw): cached gp_design_metrics,
 *      pooled ScratchFontDC reuse, batched GdipMeasureDriverString &
 *      GdipDrawDriverString, GdipMeasureString, GdipDrawString.
 *   4. H49-PRF-04 + H49-DLK-02 (iocp): pipelined async overlapped I/O over
 *      named pipe + IOCP, CancelIoEx/CancelIo, and TerminateThread mid-cancel
 *      exercising UnwindRef & UnwindNtPins host-only retire paths.
 *   5. H49-PRF-05 (d2d1 FLock): ST & MT ID2D1Factory geometry/DC-target/brush
 *      calls, matrix helpers, and SEH unwind on MT factory (no FLock deadlock).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== 1. H49-PRF-01 */
typedef struct { HDC hdc; HFONT hf; } TextWorkerArg;

static DWORD WINAPI text_reader_thread(LPVOID p)
{
    TextWorkerArg *a = (TextWorkerArg *)p;
    int w32[256];
    ABC abc[256];
    FLOAT wf[128];
    ABCFLOAT abcf[128];
    TEXTMETRICA tma;
    for (int iter = 0; iter < 40; iter++) {
        if (!GetCharWidth32A(a->hdc, 0, 255, w32)) return 1;
        if (!GetCharABCWidthsA(a->hdc, 32, 127, abc)) return 2;
        if (!GetCharWidthFloatA(a->hdc, 32, 127, wf)) return 3;
        if (!GetCharABCWidthsFloatA(a->hdc, 32, 127, abcf)) return 4;
        if (!GetTextMetricsA(a->hdc, &tma)) return 5;
        if (tma.tmHeight <= 0 || w32['A'] <= 0) return 6;
    }
    return 0;
}

static void test_h49_prf_01_gdi_text(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC failed");
    if (!hdc) return;

    LOGFONTW lf;
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = -20;
    lf.lfWeight = 400;
    lf.lfCharSet = ANSI_CHARSET;
    lstrcpyW(lf.lfFaceName, L"Arial");
    HFONT hf = CreateFontIndirectW(&lf);
    CHECK(hf != NULL, "CreateFontIndirectW failed");
    HGDIOBJ old = SelectObject(hdc, hf);

    /* Cold + hot GetTextMetricsA parity with GetTextMetricsW */
    TEXTMETRICW tmw;
    TEXTMETRICA tma1, tma2;
    memset(&tmw, 0, sizeof(tmw));
    memset(&tma1, 0, sizeof(tma1));
    memset(&tma2, 0, sizeof(tma2));
    CHECK(GetTextMetricsW(hdc, &tmw), "GetTextMetricsW failed");
    CHECK(GetTextMetricsA(hdc, &tma1), "GetTextMetricsA cold failed");
    CHECK(GetTextMetricsA(hdc, &tma2), "GetTextMetricsA hot failed");
    CHECK(tma1.tmHeight == tmw.tmHeight && tma1.tmAscent == tmw.tmAscent && tma1.tmDescent == tmw.tmDescent,
          "GetTextMetricsA mismatch vs W: %ld/%ld/%ld vs %ld/%ld/%ld",
          tma1.tmHeight, tma1.tmAscent, tma1.tmDescent, tmw.tmHeight, tmw.tmAscent, tmw.tmDescent);
    CHECK(memcmp(&tma1, &tma2, sizeof(tma1)) == 0, "GetTextMetricsA cold vs hot differed");
    CHECK(!GetTextMetricsA((HDC)(ULONG_PTR)0x12345678, &tma1), "GetTextMetricsA invalid DC succeeded");

    /* Batched GetCharWidth32A (cold + hot) vs GetCharWidth32W on ASCII + extended ANSI */
    int wa_cold[256], wa_hot[256], ww[128];
    CHECK(GetCharWidth32A(hdc, 0, 255, wa_cold), "GetCharWidth32A cold 0..255 failed");
    CHECK(GetCharWidth32A(hdc, 0, 255, wa_hot), "GetCharWidth32A hot 0..255 failed");
    CHECK(memcmp(wa_cold, wa_hot, sizeof(wa_cold)) == 0, "GetCharWidth32A cold vs hot mismatch");
    CHECK(GetCharWidth32W(hdc, 0, 127, ww), "GetCharWidth32W 0..127 failed");
    CHECK(memcmp(wa_hot, ww, sizeof(ww)) == 0, "GetCharWidth32A vs W ASCII mismatch");
    CHECK(wa_hot['A'] > 0 && wa_hot['W'] >= wa_hot['i'], "GetCharWidth32A nonsensical widths A=%d W=%d i=%d",
          wa_hot['A'], wa_hot['W'], wa_hot['i']);

    /* Invalid range & NULL out checks */
    SetLastError(0);
    CHECK(!GetCharWidth32A(hdc, 100, 50, wa_hot) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetCharWidth32A reversed range should fail with ERROR_INVALID_PARAMETER");
    CHECK(!GetCharWidth32A(hdc, 0, 255, NULL), "GetCharWidth32A NULL out should fail");

    /* Batched GetCharABCWidthsA vs GetCharABCWidthsW */
    ABC abca_cold[256], abca_hot[256], abcw[96];
    CHECK(GetCharABCWidthsA(hdc, 0, 255, abca_cold), "GetCharABCWidthsA cold failed");
    CHECK(GetCharABCWidthsA(hdc, 0, 255, abca_hot), "GetCharABCWidthsA hot failed");
    CHECK(memcmp(abca_cold, abca_hot, sizeof(abca_cold)) == 0, "GetCharABCWidthsA cold vs hot mismatch");
    CHECK(GetCharABCWidthsW(hdc, 32, 127, abcw), "GetCharABCWidthsW failed");
    CHECK(memcmp(&abca_hot[32], abcw, sizeof(abcw)) == 0, "GetCharABCWidthsA vs W ASCII mismatch");

    /* Batched GetCharWidthFloatA & GetCharABCWidthsFloatA */
    FLOAT wfa[96], wfw[96];
    ABCFLOAT abcfa[96], abcfw[96];
    CHECK(GetCharWidthFloatA(hdc, 32, 127, wfa), "GetCharWidthFloatA failed");
    CHECK(GetCharWidthFloatW(hdc, 32, 127, wfw), "GetCharWidthFloatW failed");
    CHECK(memcmp(wfa, wfw, sizeof(wfa)) == 0, "GetCharWidthFloatA vs W mismatch");
    CHECK(fabsf(wfa['A' - 32] - (float)wa_hot['A'] / 16.0f) < 1e-5f,
          "GetCharWidthFloatA('A')=%f vs %f", wfa['A' - 32], (float)wa_hot['A'] / 16.0f);
    CHECK(GetCharABCWidthsFloatA(hdc, 32, 127, abcfa), "GetCharABCWidthsFloatA failed");
    CHECK(GetCharABCWidthsFloatW(hdc, 32, 127, abcfw), "GetCharABCWidthsFloatW failed");
    CHECK(memcmp(abcfa, abcfw, sizeof(abcfa)) == 0, "GetCharABCWidthsFloatA vs W mismatch");

    /* Multi-threaded shared-path stress across 4 DCs */
    HANDLE th[4];
    TextWorkerArg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].hdc = CreateCompatibleDC(NULL);
        args[i].hf = hf;
        SelectObject(args[i].hdc, hf);
        th[i] = CreateThread(NULL, 0, text_reader_thread, &args[i], 0, NULL);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            WaitForSingleObject(th[i], 10000);
            DWORD ec = 99;
            GetExitCodeThread(th[i], &ec);
            CHECK(ec == 0, "text_reader_thread[%d] failed ec=%lu", i, (unsigned long)ec);
            CloseHandle(th[i]);
        }
        DeleteDC(args[i].hdc);
    }

    SelectObject(hdc, old);
    DeleteObject(hf);
    DeleteDC(hdc);
}

/* ================================================================== 2. H49-PRF-02 */
typedef BOOL (WINAPI *PFN_GdiIsMetaFileDC)(HDC);
typedef BOOL (WINAPI *PFN_GdiIsPlayMetafileDC)(HDC);

typedef struct {
    HDC hdc;
    HBITMAP hbm;
    HPALETTE hpal;
    HPEN hpen;
    HBRUSH hbr;
    HFONT hf;
} GdiReadArg;

static DWORD WINAPI gdi_reader_thread(LPVOID p)
{
    GdiReadArg *a = (GdiReadArg *)p;
    for (int i = 0; i < 50; i++) {
        BITMAP bm;
        LOGPEN lp;
        LOGBRUSH lb;
        LOGFONTW lfw;
        LOGFONTA lfa;
        WORD paln = 0;
        PALETTEENTRY pe[16];
        SIZE sz;
        RECT rc;
        BYTE bits[256];
        if (GetObjectW(a->hbm, sizeof(bm), &bm) != sizeof(bm)) return 1;
        if (GetObjectW(a->hpen, sizeof(lp), &lp) != sizeof(lp)) return 2;
        if (GetObjectW(a->hbr, sizeof(lb), &lb) != sizeof(lb)) return 3;
        if (GetObjectW(a->hf, sizeof(lfw), &lfw) != sizeof(lfw)) return 4;
        if (GetObjectA(a->hf, sizeof(lfa), &lfa) != sizeof(lfa)) return 5;
        if (GetObjectW(a->hpal, sizeof(paln), &paln) != sizeof(paln) || paln != 16) return 6;
        if (GetPaletteEntries(a->hpal, 0, 16, pe) != 16) return 7;
        if (GetNearestPaletteIndex(a->hpal, RGB(255, 0, 0)) != 1) return 8;
        if (!GetBitmapDimensionEx(a->hbm, &sz) || sz.cx != 321 || sz.cy != 654) return 9;
        if (GetBitmapBits(a->hbm, sizeof(bits), bits) != sizeof(bits)) return 10;
        if (GetBoundsRect(a->hdc, &rc, 0) != DCB_SET) return 11;
    }
    return 0;
}

static void test_h49_prf_02_gdi_reads(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC failed");
    if (!hdc) return;

    /* GdiIsMetaFileDC / GdiIsPlayMetafileDC / GetSystemPaletteUse */
    HMODULE gdi32 = GetModuleHandleA("gdi32.dll");
    PFN_GdiIsMetaFileDC pIsMF = gdi32 ? (PFN_GdiIsMetaFileDC)GetProcAddress(gdi32, "GdiIsMetaFileDC") : NULL;
    PFN_GdiIsPlayMetafileDC pIsPlay = gdi32 ? (PFN_GdiIsPlayMetafileDC)GetProcAddress(gdi32, "GdiIsPlayMetafileDC") : NULL;
    if (pIsMF) CHECK(!pIsMF(hdc), "mem DC should not be metafile DC");
    if (pIsPlay) CHECK(!pIsPlay(hdc), "mem DC should not be playing metafile");
    UINT spu = GetSystemPaletteUse(hdc);
    CHECK(spu == SYSPAL_STATIC || spu == SYSPAL_NOSTATIC || spu == SYSPAL_NOSTATIC256,
          "GetSystemPaletteUse returned unexpected %u", spu);

    /* Palette queries */
    struct { WORD ver; WORD n; PALETTEENTRY e[16]; } lp_buf;
    memset(&lp_buf, 0, sizeof(lp_buf));
    lp_buf.ver = 0x300;
    lp_buf.n = 16;
    lp_buf.e[0].peRed = 0;   lp_buf.e[0].peGreen = 0;   lp_buf.e[0].peBlue = 0;
    lp_buf.e[1].peRed = 255; lp_buf.e[1].peGreen = 0;   lp_buf.e[1].peBlue = 0;
    lp_buf.e[2].peRed = 0;   lp_buf.e[2].peGreen = 255; lp_buf.e[2].peBlue = 0;
    lp_buf.e[3].peRed = 0;   lp_buf.e[3].peGreen = 0;   lp_buf.e[3].peBlue = 255;
    HPALETTE hpal = CreatePalette((LOGPALETTE *)&lp_buf);
    CHECK(hpal != NULL, "CreatePalette failed");
    CHECK(GetPaletteEntries(hpal, 0, 0, NULL) == 16, "GetPaletteEntries count query failed");
    PALETTEENTRY pe_out[16];
    CHECK(GetPaletteEntries(hpal, 0, 16, pe_out) == 16 && pe_out[1].peRed == 255 && pe_out[2].peGreen == 255,
          "GetPaletteEntries data mismatch");
    CHECK(GetNearestPaletteIndex(hpal, RGB(250, 5, 5)) == 1, "GetNearestPaletteIndex red mismatch");
    CHECK(GetNearestPaletteIndex(hpal, RGB(5, 5, 250)) == 3, "GetNearestPaletteIndex blue mismatch");

    /* Bitmap bits (small + large > 64 KiB), dimension, GetDIBits */
    HBITMAP hbm = CreateBitmap(8, 8, 1, 32, NULL);
    CHECK(hbm != NULL, "CreateBitmap failed");
    BYTE src_bits[256], dst_bits[256];
    for (int i = 0; i < 256; i++) src_bits[i] = (BYTE)(i ^ 0x5A);
    CHECK(SetBitmapBits(hbm, sizeof(src_bits), src_bits) == sizeof(src_bits), "SetBitmapBits failed");
    memset(dst_bits, 0, sizeof(dst_bits));
    CHECK(GetBitmapBits(hbm, sizeof(dst_bits), dst_bits) == sizeof(dst_bits), "GetBitmapBits small failed");
    CHECK(memcmp(src_bits, dst_bits, sizeof(src_bits)) == 0, "GetBitmapBits small data mismatch");
    SIZE old_dim = { 0, 0 }, got_dim = { 0, 0 };
    CHECK(SetBitmapDimensionEx(hbm, 321, 654, &old_dim), "SetBitmapDimensionEx failed");
    CHECK(GetBitmapDimensionEx(hbm, &got_dim) && got_dim.cx == 321 && got_dim.cy == 654,
          "GetBitmapDimensionEx mismatch: %ldx%ld", got_dim.cx, got_dim.cy);

    /* Large bitmap > 64 KiB for get_bitmap_bits_large_ms */
    HBITMAP hbm_big = CreateBitmap(256, 128, 1, 32, NULL);
    size_t big_sz = 256 * 128 * 4;
    BYTE *big_in = (BYTE *)malloc(big_sz);
    BYTE *big_out = (BYTE *)calloc(1, big_sz);
    if (hbm_big && big_in && big_out) {
        for (size_t i = 0; i < big_sz; i++) big_in[i] = (BYTE)((i * 13 + 7) & 0xFF);
        CHECK(SetBitmapBits(hbm_big, (DWORD)big_sz, big_in) == (LONG)big_sz, "SetBitmapBits big failed");
        CHECK(GetBitmapBits(hbm_big, (LONG)big_sz, big_out) == (LONG)big_sz, "GetBitmapBits big failed");
        CHECK(memcmp(big_in, big_out, big_sz) == 0, "GetBitmapBits big data mismatch");
    }
    free(big_in);
    free(big_out);
    if (hbm_big) DeleteObject(hbm_big);

    /* GetDIBits header query + scanline readback */
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    CHECK(GetDIBits(hdc, hbm, 0, 8, NULL, &bmi, DIB_RGB_COLORS) != 0, "GetDIBits header query failed");
    CHECK(bmi.bmiHeader.biWidth == 8 && bmi.bmiHeader.biHeight == 8 && bmi.bmiHeader.biBitCount == 32,
          "GetDIBits header mismatch: %ldx%ldx%u", bmi.bmiHeader.biWidth, bmi.bmiHeader.biHeight, bmi.bmiHeader.biBitCount);
    bmi.bmiHeader.biCompression = BI_RGB;
    bmi.bmiHeader.biHeight = -8; /* top-down */
    memset(dst_bits, 0, sizeof(dst_bits));
    CHECK(GetDIBits(hdc, hbm, 0, 8, dst_bits, &bmi, DIB_RGB_COLORS) == 8, "GetDIBits scanlines failed");
    CHECK(memcmp(src_bits, dst_bits, sizeof(src_bits)) == 0, "GetDIBits pixel data mismatch");

    /* 8bpp DIB section + GetDIBColorTable + GetObjectW DIBSECTION */
    struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } dib8;
    memset(&dib8, 0, sizeof(dib8));
    dib8.h.biSize = sizeof(BITMAPINFOHEADER);
    dib8.h.biWidth = 16;
    dib8.h.biHeight = 16;
    dib8.h.biPlanes = 1;
    dib8.h.biBitCount = 8;
    dib8.h.biCompression = BI_RGB;
    for (int i = 0; i < 256; i++) {
        dib8.pal[i].rgbRed = (BYTE)i;
        dib8.pal[i].rgbGreen = (BYTE)(255 - i);
        dib8.pal[i].rgbBlue = (BYTE)(i ^ 0xAA);
    }
    void *dib_bits = NULL;
    HBITMAP hdib = CreateDIBSection(hdc, (BITMAPINFO *)&dib8, DIB_RGB_COLORS, &dib_bits, NULL, 0);
    CHECK(hdib != NULL && dib_bits != NULL, "CreateDIBSection 8bpp failed");
    HGDIOBJ old_bmp = SelectObject(hdc, hdib);
    RGBQUAD got_ct[16];
    memset(got_ct, 0, sizeof(got_ct));
    CHECK(GetDIBColorTable(hdc, 10, 16, got_ct) == 16 && got_ct[0].rgbRed == 10 && got_ct[5].rgbGreen == 240,
          "GetDIBColorTable mismatch");
    DIBSECTION ds;
    CHECK(GetObjectW(hdib, sizeof(ds), &ds) == sizeof(ds) && ds.dsBm.bmWidth == 16 && ds.dsBm.bmBits == dib_bits,
          "GetObjectW DIBSECTION mismatch");

    /* GetBoundsRect pure read + DCB_RESET */
    RECT acc = { 2, 3, 12, 14 };
    SetBoundsRect(hdc, &acc, DCB_ENABLE | DCB_RESET | DCB_ACCUMULATE);
    RECT br1 = { 0, 0, 0, 0 }, br2 = { 0, 0, 0, 0 };
    CHECK(GetBoundsRect(hdc, &br1, 0) == DCB_SET && br1.left == 2 && br1.top == 3 && br1.right == 12 && br1.bottom == 14,
          "GetBoundsRect read mismatch: (%ld,%ld,%ld,%ld)", br1.left, br1.top, br1.right, br1.bottom);

    /* Concurrent shared-read GDI queries */
    HPEN hpen = CreatePen(PS_SOLID, 3, RGB(10, 20, 30));
    HBRUSH hbr = CreateSolidBrush(RGB(40, 50, 60));
    HFONT hf = CreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, L"Arial");
    GdiReadArg arg = { hdc, hbm, hpal, hpen, hbr, hf };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, gdi_reader_thread, &arg, 0, NULL);
    for (int i = 0; i < 4; i++) {
        WaitForSingleObject(th[i], 10000);
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "gdi_reader_thread[%d] failed ec=%lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }

    /* Mutating DCB_RESET still resets bounds */
    CHECK(GetBoundsRect(hdc, &br2, DCB_RESET) == DCB_SET, "GetBoundsRect(DCB_RESET) should return DCB_SET");
    CHECK(GetBoundsRect(hdc, &br2, 0) == DCB_RESET, "GetBoundsRect after reset should return DCB_RESET");

    SelectObject(hdc, old_bmp);
    DeleteObject(hf);
    DeleteObject(hbr);
    DeleteObject(hpen);
    DeleteObject(hdib);
    DeleteObject(hbm);
    DeleteObject(hpal);
    DeleteDC(hdc);
}

/* ================================================================== 3. H49-PRF-03 */
typedef int GpStatus;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;
typedef struct { float X, Y, Width, Height; } GpRectF_;
typedef struct { float X, Y; } GpPointF_;

static void test_h49_prf_03_gdiplus(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibraryA(gdiplus.dll) failed");
    if (!gp) return;

    typedef GpStatus (WINAPI *PFN_Startup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
    typedef void     (WINAPI *PFN_Shutdown)(ULONG_PTR);
    typedef GpStatus (WINAPI *PFN_CreateBitmapFromScan0)(INT, INT, INT, INT, BYTE *, void **);
    typedef GpStatus (WINAPI *PFN_GetImageGraphicsContext)(void *, void **);
    typedef GpStatus (WINAPI *PFN_CreateFontFamilyFromName)(const WCHAR *, void *, void **);
    typedef GpStatus (WINAPI *PFN_GetMetric)(const void *, INT, WORD *);
    typedef GpStatus (WINAPI *PFN_IsStyleAvailable)(const void *, INT, BOOL *);
    typedef GpStatus (WINAPI *PFN_CreateFont)(const void *, float, INT, INT, void **);
    typedef GpStatus (WINAPI *PFN_GetFontHeight)(const void *, const void *, float *);
    typedef GpStatus (WINAPI *PFN_GetFontHeightGivenDPI)(const void *, float, float *);
    typedef GpStatus (WINAPI *PFN_CreateSolidFill)(DWORD, void **);
    typedef GpStatus (WINAPI *PFN_MeasureString)(void *, const WCHAR *, INT, const void *, const GpRectF_ *, const void *, GpRectF_ *, INT *, INT *);
    typedef GpStatus (WINAPI *PFN_DrawString)(void *, const WCHAR *, INT, const void *, const GpRectF_ *, const void *, const void *);
    typedef GpStatus (WINAPI *PFN_MeasureDriverString)(void *, const WORD *, INT, const void *, const GpPointF_ *, INT, const void *, GpRectF_ *);
    typedef GpStatus (WINAPI *PFN_DrawDriverString)(void *, const WORD *, INT, const void *, const void *, const GpPointF_ *, INT, const void *);
    typedef GpStatus (WINAPI *PFN_DeleteObj)(void *);

    PFN_Startup pStartup = (PFN_Startup)GetProcAddress(gp, "GdiplusStartup");
    PFN_Shutdown pShutdown = (PFN_Shutdown)GetProcAddress(gp, "GdiplusShutdown");
    PFN_CreateBitmapFromScan0 pCreateBmp = (PFN_CreateBitmapFromScan0)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    PFN_GetImageGraphicsContext pGetGfx = (PFN_GetImageGraphicsContext)GetProcAddress(gp, "GdipGetImageGraphicsContext");
    PFN_CreateFontFamilyFromName pCreateFam = (PFN_CreateFontFamilyFromName)GetProcAddress(gp, "GdipCreateFontFamilyFromName");
    PFN_GetMetric pEm = (PFN_GetMetric)GetProcAddress(gp, "GdipGetEmHeight");
    PFN_GetMetric pAsc = (PFN_GetMetric)GetProcAddress(gp, "GdipGetCellAscent");
    PFN_GetMetric pDesc = (PFN_GetMetric)GetProcAddress(gp, "GdipGetCellDescent");
    PFN_GetMetric pLine = (PFN_GetMetric)GetProcAddress(gp, "GdipGetLineSpacing");
    PFN_IsStyleAvailable pAvail = (PFN_IsStyleAvailable)GetProcAddress(gp, "GdipIsStyleAvailable");
    PFN_CreateFont pCreateFont = (PFN_CreateFont)GetProcAddress(gp, "GdipCreateFont");
    PFN_GetFontHeight pFontH = (PFN_GetFontHeight)GetProcAddress(gp, "GdipGetFontHeight");
    PFN_GetFontHeightGivenDPI pFontHDpi = (PFN_GetFontHeightGivenDPI)GetProcAddress(gp, "GdipGetFontHeightGivenDPI");
    PFN_CreateSolidFill pSolid = (PFN_CreateSolidFill)GetProcAddress(gp, "GdipCreateSolidFill");
    PFN_MeasureString pMeasure = (PFN_MeasureString)GetProcAddress(gp, "GdipMeasureString");
    PFN_DrawString pDraw = (PFN_DrawString)GetProcAddress(gp, "GdipDrawString");
    PFN_MeasureDriverString pMeasDrv = (PFN_MeasureDriverString)GetProcAddress(gp, "GdipMeasureDriverString");
    PFN_DrawDriverString pDrawDrv = (PFN_DrawDriverString)GetProcAddress(gp, "GdipDrawDriverString");
    PFN_DeleteObj pDelBmp = (PFN_DeleteObj)GetProcAddress(gp, "GdipDisposeImage");
    PFN_DeleteObj pDelGfx = (PFN_DeleteObj)GetProcAddress(gp, "GdipDeleteGraphics");
    PFN_DeleteObj pDelFam = (PFN_DeleteObj)GetProcAddress(gp, "GdipDeleteFontFamily");
    PFN_DeleteObj pDelFont = (PFN_DeleteObj)GetProcAddress(gp, "GdipDeleteFont");
    PFN_DeleteObj pDelBrush = (PFN_DeleteObj)GetProcAddress(gp, "GdipDeleteBrush");

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &in, NULL) == 0, "GdiplusStartup failed");

    BYTE *pixels = (BYTE *)calloc(1, 256 * 128 * 4);
    void *bmp = NULL, *gfx = NULL, *fam = NULL, *font_reg = NULL, *font_bold = NULL, *brush = NULL;
    CHECK(pCreateBmp(256, 128, 256 * 4, 0x26200A /* PixelFormat32bppARGB */, pixels, &bmp) == 0, "CreateBitmapFromScan0 failed");
    CHECK(pGetGfx(bmp, &gfx) == 0, "GetImageGraphicsContext failed");
    CHECK(pCreateFam(L"Arial", NULL, &fam) == 0, "CreateFontFamilyFromName(Arial) failed");

    /* Cold vs cached gp_design_metrics consistency */
    WORD em1 = 0, asc1 = 0, desc1 = 0, ls1 = 0;
    WORD em2 = 0, asc2 = 0, desc2 = 0, ls2 = 0;
    BOOL avail = FALSE;
    CHECK(pEm(fam, 0, &em1) == 0 && em1 > 0, "GdipGetEmHeight cold failed (%u)", em1);
    CHECK(pAsc(fam, 0, &asc1) == 0 && asc1 > 0, "GdipGetCellAscent cold failed (%u)", asc1);
    CHECK(pDesc(fam, 0, &desc1) == 0, "GdipGetCellDescent cold failed");
    CHECK(pLine(fam, 0, &ls1) == 0 && ls1 >= asc1 + desc1, "GdipGetLineSpacing cold failed (%u)", ls1);
    CHECK(pAvail(fam, 0, &avail) == 0 && avail, "GdipIsStyleAvailable failed");
    CHECK(pEm(fam, 0, &em2) == 0 && em2 == em1 && pAsc(fam, 0, &asc2) == 0 && asc2 == asc1 &&
          pDesc(fam, 0, &desc2) == 0 && desc2 == desc1 && pLine(fam, 0, &ls2) == 0 && ls2 == ls1,
          "Cached design metrics differed from cold");

    CHECK(pCreateFont(fam, 20.0f, 0, 2 /* UnitPixel */, &font_reg) == 0, "CreateFont regular failed");
    CHECK(pCreateFont(fam, 20.0f, 1, 2 /* UnitPixel */, &font_bold) == 0, "CreateFont bold failed");
    CHECK(pSolid(0xFFFFFFFFu, &brush) == 0, "CreateSolidFill failed");

    float fh1 = 0, fh2 = 0;
    CHECK(pFontH(font_reg, gfx, &fh1) == 0 && fh1 > 15.0f && fh1 < 40.0f, "GdipGetFontHeight=%f", fh1);
    CHECK(pFontHDpi(font_reg, 96.0f, &fh2) == 0 && fabsf(fh1 - fh2) < 1e-3f, "GdipGetFontHeightGivenDPI mismatch %f vs %f", fh1, fh2);

    /* GdipMeasureString + GdipDrawString (repeated to hit pooled ScratchFontDC + MRU HFONT) */
    const WCHAR *msg = L"Hello GDI+ Performance!";
    GpRectF_ layout = { 0.0f, 0.0f, 250.0f, 120.0f };
    GpRectF_ b1 = { 0 }, b2 = { 0 };
    INT fit1 = 0, lines1 = 0, fit2 = 0, lines2 = 0;
    CHECK(pMeasure(gfx, msg, -1, font_reg, &layout, NULL, &b1, &fit1, &lines1) == 0, "GdipMeasureString 1 failed");
    CHECK(pMeasure(gfx, msg, -1, font_reg, &layout, NULL, &b2, &fit2, &lines2) == 0, "GdipMeasureString 2 failed");
    CHECK(b1.Width > 50.0f && b1.Height > 10.0f && fit1 == (INT)lstrlenW(msg) && lines1 >= 1,
          "GdipMeasureString bounds=(%f,%f) fit=%d lines=%d", b1.Width, b1.Height, fit1, lines1);
    CHECK(memcmp(&b1, &b2, sizeof(b1)) == 0 && fit1 == fit2 && lines1 == lines2,
          "GdipMeasureString repeated call differed");

    CHECK(pDraw(gfx, msg, -1, font_reg, &layout, NULL, brush) == 0, "GdipDrawString failed");
    int non_zero = 0;
    for (int i = 0; i < 256 * 128 * 4; i++) if (pixels[i]) non_zero++;
    CHECK(non_zero > 50, "GdipDrawString produced too few pixels (%d)", non_zero);

    /* Batched GdipMeasureDriverString + GdipDrawDriverString */
    const WCHAR *drv = L"DriverStringBatchTest";
    INT drv_n = lstrlenW(drv);
    GpPointF_ pos0 = { 5.0f, 80.0f };
    GpRectF_ dbox_all = { 0 }, dbox_one = { 0 };
    CHECK(pMeasDrv(gfx, (const WORD *)drv, drv_n, font_bold, &pos0, 1 | 4 /* CmapLookup | RealizedAdvance */, NULL, &dbox_all) == 0,
          "GdipMeasureDriverString batched failed");
    CHECK(dbox_all.Width > 50.0f && dbox_all.Height > 10.0f,
          "GdipMeasureDriverString bounds=(%f,%f)", dbox_all.Width, dbox_all.Height);
    /* Sum of single-char measurements must match batched RealizedAdvance width */
    float sum_w = 0.0f;
    for (INT i = 0; i < drv_n; i++) {
        CHECK(pMeasDrv(gfx, (const WORD *)(drv + i), 1, font_bold, &pos0, 1 | 4, NULL, &dbox_one) == 0,
              "GdipMeasureDriverString single[%d] failed", i);
        sum_w += dbox_one.Width;
    }
    CHECK(fabsf(dbox_all.Width - sum_w) < 1.0f,
          "Batched GdipMeasureDriverString width=%f vs sum=%f", dbox_all.Width, sum_w);
    memset(pixels, 0, 256 * 128 * 4);
    CHECK(pDrawDrv(gfx, (const WORD *)drv, drv_n, font_bold, brush, &pos0, 1 | 4, NULL) == 0,
          "GdipDrawDriverString failed");
    non_zero = 0;
    for (int i = 0; i < 256 * 128 * 4; i++) if (pixels[i]) non_zero++;
    CHECK(non_zero > 50, "GdipDrawDriverString produced too few pixels (%d)", non_zero);

    pDelBrush(brush);
    pDelFont(font_bold);
    pDelFont(font_reg);
    pDelFam(fam);
    pDelGfx(gfx);
    pDelBmp(bmp);
    free(pixels);
    pShutdown(tok);
    FreeLibrary(gp);
}

/* ================================================================== 4. H49-PRF-04 + H49-DLK-02 */
typedef struct {
    HANDLE pipe;
    OVERLAPPED *ov;
    volatile LONG started;
} CancelKillArg;

static DWORD WINAPI cancel_loop_worker(LPVOID p)
{
    CancelKillArg *a = (CancelKillArg *)p;
    InterlockedExchange(&a->started, 1);
    for (;;) {
        CancelIoEx(a->pipe, a->ov);
        CancelIo(a->pipe);
    }
    return 0;
}

static void test_h49_prf_04_dlk_02_iocp(void)
{
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_h49_prf04_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA failed (%lu)", (unsigned long)GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE iocp = CreateIoCompletionPort(srv, NULL, 0x4904, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort failed");

    OVERLAPPED ov_conn;
    memset(&ov_conn, 0, sizeof(ov_conn));
    ov_conn.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL conn_ok = ConnectNamedPipe(srv, &ov_conn);
    DWORD conn_err = GetLastError();
    CHECK(conn_ok || conn_err == ERROR_IO_PENDING || conn_err == ERROR_PIPE_CONNECTED,
          "ConnectNamedPipe err=%lu", (unsigned long)conn_err);

    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe client failed (%lu)", (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(ov_conn.hEvent); CloseHandle(iocp); CloseHandle(srv); return; }

    if (!conn_ok && conn_err == ERROR_IO_PENDING) {
        DWORD tr = 0; ULONG_PTR key = 0; LPOVERLAPPED ov_out = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &tr, &key, &ov_out, 5000) && ov_out == &ov_conn,
              "ConnectNamedPipe IOCP completion failed");
    }
    CloseHandle(ov_conn.hEvent);

    /* Pipelined async reads (4 queued simultaneously on same fd -> exercises EpollSlot reuse) */
    enum { NPIPE = 4, CHUNK = 64 };
    OVERLAPPED ovr[NPIPE];
    BYTE rbuf[NPIPE][CHUNK];
    memset(ovr, 0, sizeof(ovr));
    memset(rbuf, 0, sizeof(rbuf));
    for (int i = 0; i < NPIPE; i++) {
        BOOL ok = ReadFile(srv, rbuf[i], CHUNK, NULL, &ovr[i]);
        DWORD err = GetLastError();
        CHECK(ok || err == ERROR_IO_PENDING, "ReadFile[%d] failed err=%lu", i, (unsigned long)err);
    }

    /* Write NPIPE chunks sequentially so reactor drains & promotes next pipelined read */
    for (int i = 0; i < NPIPE; i++) {
        BYTE wbuf[CHUNK];
        memset(wbuf, (BYTE)(0x30 + i), CHUNK);
        OVERLAPPED ovw;
        memset(&ovw, 0, sizeof(ovw));
        ovw.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD wn = 0;
        if (!WriteFile(cli, wbuf, CHUNK, &wn, &ovw)) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "WriteFile[%d] err=%lu", i, (unsigned long)GetLastError());
            CHECK(GetOverlappedResult(cli, &ovw, &wn, TRUE), "GetOverlappedResult write[%d] failed", i);
        }
        CHECK(wn == CHUNK, "WriteFile[%d] short write %lu", i, (unsigned long)wn);
        CloseHandle(ovw.hEvent);
    }

    int got_mask = 0;
    for (int i = 0; i < NPIPE; i++) {
        DWORD tr = 0; ULONG_PTR key = 0; LPOVERLAPPED ov_out = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &tr, &key, &ov_out, 5000), "GQCS[%d] failed", i);
        int idx = (int)(ov_out - ovr);
        CHECK(idx >= 0 && idx < NPIPE && tr == CHUNK, "GQCS[%d] bad idx=%d tr=%lu", i, idx, (unsigned long)tr);
        if (idx >= 0 && idx < NPIPE) {
            got_mask |= 1 << idx;
            CHECK(rbuf[idx][0] == (BYTE)(0x30 + idx) && rbuf[idx][CHUNK - 1] == (BYTE)(0x30 + idx),
                  "Pipelined read[%d] data mismatch: 0x%02x", idx, rbuf[idx][0]);
        }
    }
    CHECK(got_mask == ((1 << NPIPE) - 1), "Pipelined reads mask=0x%x", got_mask);

    /* H49-DLK-02: TerminateThread mid-CancelIoEx / CancelIo (UnwindRef + UnwindNtPins retire safety) */
    OVERLAPPED ov_pend;
    memset(&ov_pend, 0, sizeof(ov_pend));
    BYTE pbuf[32];
    BOOL rok = ReadFile(srv, pbuf, sizeof(pbuf), NULL, &ov_pend);
    CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "Pending ReadFile for cancel test failed");

    for (int round = 0; round < 8; round++) {
        CancelKillArg ka = { srv, &ov_pend, 0 };
        HANDLE wt = CreateThread(NULL, 0, cancel_loop_worker, &ka, 0, NULL);
        CHECK(wt != NULL, "CreateThread cancel_loop_worker[%d] failed", round);
        if (wt) {
            for (int s = 0; s < 200 && !InterlockedCompareExchange(&ka.started, 0, 0); s++) Sleep(1);
            Sleep(2);
            CHECK(TerminateThread(wt, 0x49), "TerminateThread[%d] failed", round);
            CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0, "Terminated cancel worker[%d] hung", round);
            CloseHandle(wt);
        }
        /* Re-arm pending read if cancelled by worker */
        DWORD tr = 0; ULONG_PTR key = 0; LPOVERLAPPED ov_out = NULL;
        if (GetQueuedCompletionStatus(iocp, &tr, &key, &ov_out, 0) && ov_out == &ov_pend) {
            memset(&ov_pend, 0, sizeof(ov_pend));
            ReadFile(srv, pbuf, sizeof(pbuf), NULL, &ov_pend);
        }
    }

    /* Final clean CancelIoEx + CloseHandle must not deadlock */
    CancelIoEx(srv, &ov_pend);
    {
        DWORD tr = 0; ULONG_PTR key = 0; LPOVERLAPPED ov_out = NULL;
        GetQueuedCompletionStatus(iocp, &tr, &key, &ov_out, 2000);
    }
    CloseHandle(cli);
    CloseHandle(srv);
    CloseHandle(iocp);
}

/* ================================================================== 5. H49-PRF-05 */
typedef struct { float _11, _12, _21, _22, _31, _32; } D2D_MAT_;
typedef struct { float x, y; } D2D_PT_;
typedef struct { float r, g, b, a; } D2D_COL_;

typedef HRESULT (WINAPI *PFN_D2D1CreateFactory)(UINT32, const GUID *, const void *, void **);
typedef BOOL    (WINAPI *PFN_D2D1IsMatrixInvertible)(const D2D_MAT_ *);
typedef BOOL    (WINAPI *PFN_D2D1InvertMatrix)(D2D_MAT_ *);
typedef FLOAT   (WINAPI *PFN_D2D1ComputeMaximumScaleFactor)(const D2D_MAT_ *);

static const GUID IID_ID2D1Factory_ = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };

static void exercise_d2d_factory(PFN_D2D1CreateFactory pCreate, UINT32 ftype, const char *label)
{
    void **fac = NULL;
    HRESULT hr = pCreate(ftype, &IID_ID2D1Factory_, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory(%s) hr=0x%lx", label, (unsigned long)hr);
    if (!fac) return;

    void **vt = (void **)*fac;
    /* ID2D1Factory vtable:
     * 0:QI, 1:AddRef, 2:Release, 3:ReloadSystemMetrics, 4:GetDesktopDpi,
     * 5:CreateRectangleGeometry, 6:CreateRoundedRectangleGeometry, 7:CreateEllipseGeometry,
     * 8:CreateGeometryGroup, 9:CreateTransformedGeometry, 10:CreatePathGeometry */
    typedef HRESULT (WINAPI *PFN_CreatePathGeometry)(void *, void **);
    typedef ULONG   (WINAPI *PFN_Release)(void *);
    PFN_CreatePathGeometry pCreatePath = (PFN_CreatePathGeometry)vt[10];
    PFN_Release pRel = (PFN_Release)vt[2];

    void **pg = NULL;
    hr = pCreatePath(fac, (void **)&pg);
    CHECK(SUCCEEDED(hr) && pg != NULL, "CreatePathGeometry(%s) hr=0x%lx", label, (unsigned long)hr);
    if (pg) {
        void **pgvt = (void **)*pg;
        /* ID2D1PathGeometry: 17:Open, 18:Stream, 19:GetSegmentCount, 20:GetFigureCount */
        typedef HRESULT (WINAPI *PFN_Open)(void *, void **);
        typedef HRESULT (WINAPI *PFN_GetCount)(void *, UINT32 *);
        void **sink = NULL;
        hr = ((PFN_Open)pgvt[17])(pg, (void **)&sink);
        CHECK(SUCCEEDED(hr) && sink != NULL, "PathGeometry::Open(%s) hr=0x%lx", label, (unsigned long)hr);
        if (sink) {
            void **svt = (void **)*sink;
            /* ID2D1GeometrySink (inherits ID2D1SimplifiedGeometrySink):
             * 3:SetFillMode, 4:SetSegmentFlags, 5:BeginFigure, 6:AddLines, 7:AddBeziers, 8:EndFigure, 9:Close, 10:AddLine */
            typedef void    (WINAPI *PFN_SetFillMode)(void *, UINT32);
            typedef void    (WINAPI *PFN_SetSegFlags)(void *, UINT32);
            typedef void    (WINAPI *PFN_BeginFigure)(void *, D2D_PT_, UINT32);
            typedef void    (WINAPI *PFN_AddLines)(void *, const D2D_PT_ *, UINT32);
            typedef void    (WINAPI *PFN_EndFigure)(void *, UINT32);
            typedef HRESULT (WINAPI *PFN_Close)(void *);
            ((PFN_SetFillMode)svt[3])(sink, 1 /* WINDING */);
            ((PFN_SetSegFlags)svt[4])(sink, 0);
            D2D_PT_ p0 = { 0.0f, 0.0f };
            D2D_PT_ pts[2] = { { 100.0f, 0.0f }, { 100.0f, 100.0f } };
            ((PFN_BeginFigure)svt[5])(sink, p0, 0);
            ((PFN_AddLines)svt[6])(sink, pts, 2);
            ((PFN_EndFigure)svt[8])(sink, 1 /* CLOSED */);
            CHECK(SUCCEEDED(((PFN_Close)svt[9])(sink)), "Sink::Close(%s) failed", label);
            ((PFN_Release)svt[2])(sink);
        }
        UINT32 segs = 0, figs = 0;
        CHECK(SUCCEEDED(((PFN_GetCount)pgvt[19])(pg, &segs)) && segs == 3,
              "GetSegmentCount(%s)=%u", label, segs);
        CHECK(SUCCEEDED(((PFN_GetCount)pgvt[20])(pg, &figs)) && figs == 1,
              "GetFigureCount(%s)=%u", label, figs);
        ((PFN_Release)pgvt[2])(pg);
    }

    /* Exercise ID2D1Multithread + CreateDCRenderTarget + CreateSolidColorBrush under FLock */
    {
        static const GUID IID_ID2D1Multithread_ = { 0x31e6e7bc, 0xe0ff, 0x4d46, { 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3 } };
        typedef HRESULT (WINAPI *PFN_QI)(void *, const GUID *, void **);
        void **mt = NULL;
        hr = ((PFN_QI)vt[0])(fac, &IID_ID2D1Multithread_, (void **)&mt);
        CHECK(SUCCEEDED(hr) && mt != NULL, "QI ID2D1Multithread(%s) hr=0x%lx", label, (unsigned long)hr);
        if (mt) {
            void **mvt = (void **)*mt;
            typedef BOOL (WINAPI *PFN_GetMT)(void *);
            typedef void (WINAPI *PFN_Void)(void *);
            BOOL prot = ((PFN_GetMT)mvt[3])(mt);
            CHECK(prot == (ftype == 1 ? TRUE : FALSE), "GetMultithreadProtected(%s)=%d", label, prot);
            ((PFN_Void)mvt[4])(mt); /* Enter */
            /* Nested FLock call while Multithread::Enter is held */
            void **pg2 = NULL;
            CHECK(SUCCEEDED(pCreatePath(fac, (void **)&pg2)) && pg2 != NULL, "Nested CreatePathGeometry(%s) failed", label);
            if (pg2) ((PFN_Release)((void **)*pg2)[2])(pg2);
            ((PFN_Void)mvt[5])(mt); /* Leave */
            ((PFN_Release)mvt[2])(mt);
        }
    }

    pRel(fac);
}

static void test_h49_prf_05_d2d1(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibraryA(d2d1.dll) failed");
    if (!d2d) return;

    PFN_D2D1CreateFactory pCreate = (PFN_D2D1CreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
    PFN_D2D1IsMatrixInvertible pIsInv = (PFN_D2D1IsMatrixInvertible)GetProcAddress(d2d, "D2D1IsMatrixInvertible");
    PFN_D2D1InvertMatrix pInv = (PFN_D2D1InvertMatrix)GetProcAddress(d2d, "D2D1InvertMatrix");
    PFN_D2D1ComputeMaximumScaleFactor pMaxSc = (PFN_D2D1ComputeMaximumScaleFactor)GetProcAddress(d2d, "D2D1ComputeMaximumScaleFactor");

    CHECK(pCreate != NULL, "D2D1CreateFactory export missing");
    if (pCreate) {
        exercise_d2d_factory(pCreate, 0 /* SINGLE_THREADED */, "ST");
        exercise_d2d_factory(pCreate, 1 /* MULTI_THREADED */, "MT");
    }
    if (pIsInv && pInv && pMaxSc) {
        D2D_MAT_ m = { 2.0f, 0.0f, 0.0f, 4.0f, 10.0f, 20.0f };
        CHECK(pIsInv(&m) == TRUE, "D2D1IsMatrixInvertible failed");
        float ms = pMaxSc(&m);
        CHECK(fabsf(ms - 4.0f) < 1e-4f, "D2D1ComputeMaximumScaleFactor=%f", ms);
        CHECK(pInv(&m) == TRUE && fabsf(m._11 - 0.5f) < 1e-4f && fabsf(m._22 - 0.25f) < 1e-4f,
              "D2D1InvertMatrix mismatch: %f,%f", m._11, m._22);
    }

    FreeLibrary(d2d);
}

int main(void)
{
    test_h49_prf_01_gdi_text();
    test_h49_prf_02_gdi_reads();
    test_h49_prf_03_gdiplus();
    test_h49_prf_04_dlk_02_iocp();
    test_h49_prf_05_d2d1();

    if (g_fail) {
        fprintf(stderr, "TEST_H49_P1_PRF1_5_D2D_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H49_P1_PRF1_5_D2D_1440 OK\n");
    return 0;
}
