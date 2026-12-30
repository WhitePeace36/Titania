#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef BOOL (WINAPI *GetTransform_t)(HDC, DWORD, XFORM *);
typedef BOOL (WINAPI *GdiRealizationInfo_t)(HDC, DWORD *);
typedef BOOL (WINAPI *GetFontRealizationInfo_t)(HDC, void *);
typedef BOOL (WINAPI *GetFontFileInfo_t)(DWORD, DWORD, void *, SIZE_T, SIZE_T *);
typedef BOOL (WINAPI *GetFontFileData_t)(DWORD, DWORD, UINT64, void *, SIZE_T);

static void test_gdi_text_and_fonts(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    BITMAPINFO bi = {};
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = -64;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(bmp && bits, "CreateDIBSection");
    HGDIOBJ old_bmp = SelectObject(dc, bmp);

    LOGFONTW lf = {};
    lf.lfHeight = -16;
    lf.lfWeight = FW_NORMAL;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfOutPrecision = OUT_TT_ONLY_PRECIS;
    lstrcpyW(lf.lfFaceName, L"Arial");
    HFONT fnt = CreateFontIndirectW(&lf);
    CHECK(fnt != NULL, "CreateFontIndirectW");
    HGDIOBJ old_fnt = SelectObject(dc, fnt);

    /* GetTextExtentPoint32W: cold + warm shared fast path */
    SIZE sz1 = {}, sz2 = {}, sz0 = {};
    CHECK(GetTextExtentPoint32W(dc, L"Hello World 123", 15, &sz1), "GetTextExtentPoint32W cold");
    CHECK(GetTextExtentPoint32W(dc, L"Hello World 123", 15, &sz2), "GetTextExtentPoint32W warm");
    CHECK(sz1.cx > 0 && sz1.cy > 0 && sz1.cx == sz2.cx && sz1.cy == sz2.cy,
          "extent mismatch (%ld,%ld) vs (%ld,%ld)", sz1.cx, sz1.cy, sz2.cx, sz2.cy);
    CHECK(GetTextExtentPoint32W(dc, L"", 0, &sz0) && sz0.cx == 0, "empty extent");

    /* GetTextMetricsW / A */
    TEXTMETRICW tmw1 = {}, tmw2 = {};
    TEXTMETRICA tma1 = {}, tma2 = {};
    CHECK(GetTextMetricsW(dc, &tmw1) && GetTextMetricsW(dc, &tmw2), "GetTextMetricsW");
    CHECK(memcmp(&tmw1, &tmw2, sizeof(tmw1)) == 0 && tmw1.tmHeight > 0, "TMW consistency");
    CHECK(GetTextMetricsA(dc, &tma1) && GetTextMetricsA(dc, &tma2), "GetTextMetricsA");
    CHECK(memcmp(&tma1, &tma2, sizeof(tma1)) == 0 && tma1.tmHeight == tmw1.tmHeight, "TMA parity");

    /* GetTextFaceW / A: cold -> cached text_shared hit */
    WCHAR face1[64] = {}, face2[64] = {}, trunc[4] = {};
    int fn_sz = GetTextFaceW(dc, 0, NULL);
    int fn1 = GetTextFaceW(dc, 64, face1);
    int fn2 = GetTextFaceW(dc, 64, face2);
    CHECK(fn_sz > 1 && fn1 == fn_sz && fn2 == fn1 && lstrcmpW(face1, face2) == 0,
          "GetTextFaceW cache (%d,%d,%d)", fn_sz, fn1, fn2);
    int fnt3 = GetTextFaceW(dc, 4, trunc);
    CHECK(fnt3 == 4 && trunc[3] == 0, "GetTextFaceW trunc (%d)", fnt3);
    char facea[64] = {};
    CHECK(GetTextFaceA(dc, 64, facea) > 0, "GetTextFaceA");

    /* GetTextCharsetInfo / GetTextCharset */
    FONTSIGNATURE fs1 = {}, fs2 = {};
    int cs1 = GetTextCharsetInfo(dc, &fs1, 0);
    int cs2 = GetTextCharsetInfo(dc, &fs2, 0);
    CHECK(cs1 == cs2 && memcmp(&fs1, &fs2, sizeof(fs1)) == 0, "GetTextCharsetInfo");
    CHECK(GetTextCharset(dc) == cs1, "GetTextCharset");

    /* GetFontData ('head' table) */
    DWORD head_tag = 0x64616568u; /* 'head' LE */
    DWORD head_sz = GetFontData(dc, head_tag, 0, NULL, 0);
    CHECK(head_sz != GDI_ERROR && head_sz >= 54, "GetFontData size=%lu", (unsigned long)head_sz);
    BYTE head_buf[54] = {};
    DWORD head_got = GetFontData(dc, head_tag, 0, head_buf, sizeof(head_buf));
    CHECK(head_got == sizeof(head_buf), "GetFontData read=%lu", (unsigned long)head_got);
    CHECK(GetFontData(dc, head_tag, head_sz + 16, head_buf, 4) == GDI_ERROR, "GetFontData oob");

    /* GetOutlineTextMetricsW (single-pass SFNT names + text_shared) */
    UINT otm_sz1 = GetOutlineTextMetricsW(dc, 0, NULL);
    UINT otm_sz2 = GetOutlineTextMetricsW(dc, 0, NULL);
    CHECK(otm_sz1 > sizeof(OUTLINETEXTMETRICW) && otm_sz1 == otm_sz2, "OTM size %u/%u", otm_sz1, otm_sz2);
    BYTE *otm1 = (BYTE *)calloc(1, otm_sz1);
    BYTE *otm2 = (BYTE *)calloc(1, otm_sz1);
    CHECK(GetOutlineTextMetricsW(dc, otm_sz1, (OUTLINETEXTMETRICW *)otm1) == otm_sz1, "OTM read 1");
    CHECK(GetOutlineTextMetricsW(dc, otm_sz1, (OUTLINETEXTMETRICW *)otm2) == otm_sz1, "OTM read 2");
    CHECK(memcmp(otm1, otm2, otm_sz1) == 0, "OTM consistency");
    OUTLINETEXTMETRICW *om = (OUTLINETEXTMETRICW *)otm1;
    CHECK(om->otmpFamilyName != NULL && om->otmpFaceName != NULL && om->otmpStyleName != NULL && om->otmpFullName != NULL,
          "OTM name offsets non-null");
    free(otm1);
    free(otm2);

    /* GetFontUnicodeRanges */
    DWORD ur_sz = GetFontUnicodeRanges(dc, NULL);
    CHECK(ur_sz >= sizeof(GLYPHSET), "GetFontUnicodeRanges size=%lu", (unsigned long)ur_sz);
    GLYPHSET *gs = (GLYPHSET *)calloc(1, ur_sz);
    DWORD ur_got = GetFontUnicodeRanges(dc, gs);
    CHECK(ur_got == ur_sz && gs->cGlyphsSupported > 0 && gs->cRanges > 0, "GLYPHSET valid");
    free(gs);

    /* GetKerningPairsW/A & GetFontLanguageInfo */
    DWORD kp1 = GetKerningPairsW(dc, 0, NULL);
    DWORD kp2 = GetKerningPairsW(dc, 0, NULL);
    CHECK(kp1 == kp2, "GetKerningPairsW count %lu/%lu", (unsigned long)kp1, (unsigned long)kp2);
    KERNINGPAIR dummy_kp = {};
    SetLastError(0);
    CHECK(GetKerningPairsW(dc, 0, &dummy_kp) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetKerningPairsW n=0 pairs!=NULL");
    DWORD fli1 = GetFontLanguageInfo(dc);
    DWORD fli2 = GetFontLanguageInfo(dc);
    CHECK(fli1 != GCP_ERROR && fli1 == fli2, "GetFontLanguageInfo 0x%lx/0x%lx", (unsigned long)fli1, (unsigned long)fli2);
    CHECK(GetFontLanguageInfo(NULL) == GCP_ERROR, "GetFontLanguageInfo(NULL)");

    /* GetGlyphOutlineW: cold GGO_METRICS -> warm boxes.peek hit + GGO_BITMAP + GGO_NATIVE + singular MAT2 */
    MAT2 id_mat = { {0, 1}, {0, 0}, {0, 0}, {0, 1} };
    GLYPHMETRICS gm1 = {}, gm2 = {}, gm3 = {};
    DWORD r1 = GetGlyphOutlineW(dc, 'A', GGO_METRICS, &gm1, 0, NULL, &id_mat);
    DWORD r2 = GetGlyphOutlineW(dc, 'A', GGO_METRICS, &gm2, 0, NULL, &id_mat);
    CHECK(r1 != GDI_ERROR && r1 == r2 && memcmp(&gm1, &gm2, sizeof(gm1)) == 0 && gm1.gmCellIncX > 0,
          "GetGlyphOutlineW metrics cold/warm (%lu vs %lu)", (unsigned long)r1, (unsigned long)r2);
    DWORD gsz = GetGlyphOutlineW(dc, 'A', GGO_GRAY4_BITMAP, &gm3, 0, NULL, &id_mat);
    CHECK(gsz != GDI_ERROR && gsz > 0, "GGO_GRAY4_BITMAP size=%lu", (unsigned long)gsz);
    BYTE *gbuf = (BYTE *)calloc(1, gsz);
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_GRAY4_BITMAP, &gm3, gsz, gbuf, &id_mat) == gsz, "GGO_GRAY4_BITMAP read");
    free(gbuf);
    DWORD nsz = GetGlyphOutlineW(dc, 'A', GGO_NATIVE, &gm3, 0, NULL, &id_mat);
    CHECK(nsz != GDI_ERROR && nsz > 0, "GGO_NATIVE size=%lu", (unsigned long)nsz);
    MAT2 zero_mat = {};
    SetLastError(0);
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_METRICS, &gm3, 0, NULL, &zero_mat) == GDI_ERROR &&
          GetLastError() == ERROR_CAN_NOT_COMPLETE, "singular MAT2");

    /* GdiRealizationInfo / GetFontRealizationInfo / GetFontFileInfo / GetFontFileData (files_by_id) */
    HMODULE gdi32 = GetModuleHandleA("gdi32.dll");
    GdiRealizationInfo_t pGdiReal = (GdiRealizationInfo_t)GetProcAddress(gdi32, "GdiRealizationInfo");
    GetFontRealizationInfo_t pGetReal = (GetFontRealizationInfo_t)GetProcAddress(gdi32, "GetFontRealizationInfo");
    GetFontFileInfo_t pFileInfo = (GetFontFileInfo_t)GetProcAddress(gdi32, "GetFontFileInfo");
    GetFontFileData_t pFileData = (GetFontFileData_t)GetProcAddress(gdi32, "GetFontFileData");
    if (pGdiReal && pGetReal && pFileInfo && pFileData) {
        DWORD ri[3] = {};
        CHECK(pGdiReal(dc, ri) && ri[2] != 0, "GdiRealizationInfo id=%lu", (unsigned long)ri[2]);
        struct { DWORD size, flags, cache_num, instance_id, file_count; WORD face_index, sim; } fri = {};
        fri.size = sizeof(fri);
        CHECK(pGetReal(dc, &fri) && fri.instance_id == ri[2], "GetFontRealizationInfo match");
        SIZE_T need = 0;
        pFileInfo(fri.instance_id, 0, NULL, 0, &need);
        CHECK(need >= 16, "GetFontFileInfo need=%lu", (unsigned long)need);
        BYTE *fi_buf = (BYTE *)calloc(1, need);
        CHECK(pFileInfo(fri.instance_id, 0, fi_buf, need, &need), "GetFontFileInfo read");
        free(fi_buf);
        BYTE fhdr[12] = {};
        CHECK(pFileData(fri.instance_id, 0, 0, fhdr, sizeof(fhdr)), "GetFontFileData");
        SetLastError(0);
        CHECK(!pFileInfo(0x7FFFFFFEu, 0, NULL, 0, &need) && GetLastError() == ERROR_INVALID_PARAMETER,
              "GetFontFileInfo invalid id");
    }

    SelectObject(dc, old_fnt);
    DeleteObject(fnt);
    SelectObject(dc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(dc);
}

static void test_gdi_transforms_pal_and_fast_draw(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HDC sdc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = {};
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = 32;
    bi.bmiHeader.biHeight = -32;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    uint32_t *dbits = NULL, *sbits = NULL;
    HBITMAP dbmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&dbits, NULL, 0);
    HBITMAP sbmp = CreateDIBSection(sdc, &bi, DIB_RGB_COLORS, (void **)&sbits, NULL, 0);
    HGDIOBJ od = SelectObject(dc, dbmp);
    HGDIOBJ os = SelectObject(sdc, sbmp);

    /* Transforms */
    XFORM xf = {}, out = {};
    CHECK(GetWorldTransform(dc, &xf) && xf.eM11 == 1.0f && xf.eM22 == 1.0f, "GetWorldTransform identity");
    XFORM a = { 2.0f, 0.0f, 0.0f, 3.0f, 5.0f, 7.0f };
    XFORM b = { 1.0f, 0.5f, 0.0f, 1.0f, 10.0f, 20.0f };
    CHECK(CombineTransform(&out, &a, &b), "CombineTransform");
    CHECK(fabsf(out.eM11 - 2.0f) < 1e-4f && fabsf(out.eM12 - 1.0f) < 1e-4f &&
          fabsf(out.eDx - 15.0f) < 1e-4f && fabsf(out.eDy - 29.5f) < 1e-4f,
          "CombineTransform math");
    XFORM bad_a = { 1, 0, 0, 1, 5e9f, 0 };
    CHECK(!CombineTransform(&out, &bad_a, &b), "CombineTransform >=2^32 rejected");

    HMODULE gdi32 = GetModuleHandleA("gdi32.dll");
    GetTransform_t pGetTransform = (GetTransform_t)GetProcAddress(gdi32, "GetTransform");
    if (pGetTransform) {
        CHECK(pGetTransform(dc, 0x204, &out) && out.eM11 == 1.0f && out.eM22 == 1.0f, "GetTransform 0x204");
        CHECK(pGetTransform(dc, 0x402, &out) && out.eM11 == 1.0f && out.eM22 == 1.0f, "GetTransform 0x402");
    }

    /* Palette & GetNearestColor */
    CHECK(RealizePalette(dc) == 0, "RealizePalette(dc)");
    CHECK(RealizePalette(NULL) == GDI_ERROR, "RealizePalette(NULL)");
    PALETTEENTRY pe[256] = {};
    CHECK(GetSystemPaletteEntries(dc, 0, 256, pe) == 0, "GetSystemPaletteEntries");
    CHECK(pe[255].peRed == 255 && pe[255].peGreen == 255 && pe[255].peBlue == 255 && pe[100].peRed == 0,
          "GetSystemPaletteEntries static colors");
    CHECK(GetNearestColor(dc, RGB(0x12, 0x34, 0x56)) == RGB(0x12, 0x34, 0x56), "GetNearestColor RGB");
    CHECK(GetNearestColor(NULL, 0) == CLR_INVALID, "GetNearestColor(NULL)");

    /* Fast FillRect */
    HBRUSH red = CreateSolidBrush(RGB(0xAA, 0xBB, 0xCC));
    RECT rc = { 2, 2, 10, 10 };
    CHECK(FillRect(dc, &rc, red) != 0, "FillRect");
    CHECK((dbits[3 * 32 + 3] & 0xFFFFFFu) == 0xAABBCCu, "FillRect pixel=0x%08x", dbits[3 * 32 + 3]);
    CHECK((dbits[0] & 0xFFFFFFu) == 0u, "FillRect outside untouched");

    /* Fast PatBlt: WHITENESS, DSTINVERT, BLACKNESS, PATCOPY (solid + NULL_BRUSH -> black) */
    CHECK(PatBlt(dc, 12, 2, 4, 4, WHITENESS), "PatBlt WHITENESS");
    CHECK(dbits[3 * 32 + 13] == 0xFFFFFFFFu, "WHITENESS=0x%08x", dbits[3 * 32 + 13]);
    CHECK(PatBlt(dc, 12, 2, 4, 4, DSTINVERT), "PatBlt DSTINVERT");
    CHECK(dbits[3 * 32 + 13] == 0u, "DSTINVERT=0x%08x", dbits[3 * 32 + 13]);
    HGDIOBJ ob = SelectObject(dc, red);
    CHECK(PatBlt(dc, 12, 2, 4, 4, PATCOPY), "PatBlt PATCOPY");
    CHECK((dbits[3 * 32 + 13] & 0xFFFFFFu) == 0xAABBCCu, "PATCOPY=0x%08x", dbits[3 * 32 + 13]);
    /* Review fix 1: PatBlt(PATCOPY) with NULL_BRUSH fills black (0), not no-op */
    CHECK(PatBlt(dc, 12, 2, 4, 4, WHITENESS), "PatBlt prep white");
    SelectObject(dc, GetStockObject(NULL_BRUSH));
    CHECK(PatBlt(dc, 12, 2, 4, 4, PATCOPY), "PatBlt PATCOPY NULL_BRUSH");
    CHECK(dbits[3 * 32 + 13] == 0u, "PATCOPY NULL_BRUSH=0x%08x (want 0)", dbits[3 * 32 + 13]);
    SelectObject(dc, red);
    CHECK(PatBlt(dc, 0, 0, 32, 32, BLACKNESS), "PatBlt BLACKNESS");
    CHECK(dbits[3 * 32 + 13] == 0u, "BLACKNESS");

    /* Fast Rectangle (solid pen + solid brush) + Review fix 2: NULL_PEN shrinks right/bottom by 1 */
    HPEN green_pen = CreatePen(PS_SOLID, 1, RGB(0x00, 0xFF, 0x00));
    HGDIOBJ op = SelectObject(dc, green_pen);
    CHECK(Rectangle(dc, 4, 4, 12, 12), "Rectangle");
    CHECK((dbits[4 * 32 + 4] & 0xFFFFFFu) == 0x00FF00u, "Rect border TL=0x%08x", dbits[4 * 32 + 4]);
    CHECK((dbits[11 * 32 + 11] & 0xFFFFFFu) == 0x00FF00u, "Rect border BR=0x%08x", dbits[11 * 32 + 11]);
    CHECK((dbits[6 * 32 + 6] & 0xFFFFFFu) == 0xAABBCCu, "Rect interior=0x%08x", dbits[6 * 32 + 6]);
    CHECK((dbits[12 * 32 + 12] & 0xFFFFFFu) == 0u, "Rect outside=0x%08x", dbits[12 * 32 + 12]);
    CHECK(PatBlt(dc, 0, 0, 32, 32, BLACKNESS), "clear before NULL_PEN rect");
    SelectObject(dc, GetStockObject(NULL_PEN));
    CHECK(Rectangle(dc, 4, 4, 12, 12), "Rectangle NULL_PEN");
    CHECK((dbits[4 * 32 + 4] & 0xFFFFFFu) == 0xAABBCCu, "NULL_PEN Rect TL filled=0x%08x", dbits[4 * 32 + 4]);
    CHECK((dbits[10 * 32 + 10] & 0xFFFFFFu) == 0xAABBCCu, "NULL_PEN Rect (10,10) filled=0x%08x", dbits[10 * 32 + 10]);
    CHECK((dbits[11 * 32 + 11] & 0xFFFFFFu) == 0u, "NULL_PEN Rect (11,11) untouched=0x%08x", dbits[11 * 32 + 11]);
    CHECK((dbits[4 * 32 + 11] & 0xFFFFFFu) == 0u, "NULL_PEN Rect right col untouched=0x%08x", dbits[4 * 32 + 11]);
    CHECK((dbits[11 * 32 + 4] & 0xFFFFFFu) == 0u, "NULL_PEN Rect bottom row untouched=0x%08x", dbits[11 * 32 + 4]);
    CHECK(PatBlt(dc, 0, 0, 32, 32, BLACKNESS), "clear before 1xN NULL_PEN rect");
    CHECK(Rectangle(dc, 4, 4, 5, 12), "Rectangle 1x8 NULL_PEN");
    CHECK(dbits[4 * 32 + 4] == 0u && dbits[6 * 32 + 4] == 0u, "NULL_PEN 1x8 paints 0 pixels");
    SelectObject(dc, op);
    SelectObject(dc, ob);
    DeleteObject(green_pen);
    DeleteObject(red);

    /* Fast StretchBlt (1:1 SRCCOPY), GdiAlphaBlend (1:1), GdiTransparentBlt (1:1 + PALETTEINDEX key) */
    for (int i = 0; i < 32 * 32; i++) sbits[i] = 0x80402010u; /* premul BGRA: B=0x10 G=0x20 R=0x40 A=0x80 */
    sbits[0] = 0x00FF00FFu; /* colorkey RGB(0xFF, 0x00, 0xFF) */
    sbits[2] = 0x00000000u; /* black for PALETTEINDEX key test */
    sbits[3] = 0x00050000u; /* non-black RGB(5,0,0) that must NOT match PALETTEINDEX(5) */
    CHECK(PatBlt(dc, 0, 0, 32, 32, BLACKNESS), "clear dst");
    CHECK(StretchBlt(dc, 0, 0, 8, 8, sdc, 0, 0, 8, 8, SRCCOPY), "StretchBlt 1:1");
    CHECK(dbits[1 * 32 + 1] == 0x80402010u, "StretchBlt pixel=0x%08x", dbits[1 * 32 + 1]);

    CHECK(PatBlt(dc, 0, 0, 32, 32, BLACKNESS), "clear dst 2");
    dbits[1 * 32 + 1] = 0xFF000000u; /* opaque black */
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    CHECK(GdiAlphaBlend(dc, 0, 0, 8, 8, sdc, 0, 0, 8, 8, bf), "GdiAlphaBlend 1:1");
    CHECK((dbits[1 * 32 + 1] & 0xFFFFFFu) == 0x402010u && (dbits[1 * 32 + 1] >> 24) == 0xFFu,
          "AlphaBlend pixel=0x%08x", dbits[1 * 32 + 1]);

    CHECK(PatBlt(dc, 0, 0, 32, 32, WHITENESS), "white dst");
    CHECK(GdiTransparentBlt(dc, 0, 0, 8, 8, sdc, 0, 0, 8, 8, RGB(0xFF, 0x00, 0xFF)), "GdiTransparentBlt 1:1");
    CHECK(dbits[0] == 0xFFFFFFFFu, "TransparentBlt key preserved=0x%08x", dbits[0]);
    CHECK((dbits[1] & 0xFFFFFFu) == 0x402010u, "TransparentBlt non-key copied=0x%08x", dbits[1]);
    /* Review fix 3: PALETTEINDEX(5) maps to black (0), NOT 0x00050000 */
    CHECK(PatBlt(dc, 0, 0, 32, 32, WHITENESS), "white dst 2");
    CHECK(GdiTransparentBlt(dc, 0, 0, 8, 8, sdc, 0, 0, 8, 8, PALETTEINDEX(5)), "GdiTransparentBlt PALETTEINDEX");
    CHECK(dbits[2] == 0xFFFFFFFFu, "TransparentBlt PALETTEINDEX skips black=0x%08x", dbits[2]);
    CHECK((dbits[3] & 0xFFFFFFu) == 0x00050000u, "TransparentBlt PALETTEINDEX copies 0x00050000=0x%08x", dbits[3]);

    SelectObject(dc, od);
    SelectObject(sdc, os);
    DeleteObject(dbmp);
    DeleteObject(sbmp);
    DeleteDC(dc);
    DeleteDC(sdc);
}

/* Minimal GDI+ flat API declarations */
typedef int GpStatus;
typedef uint32_t ARGB;
typedef struct { uint32_t GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;
typedef struct { ARGB oldColor; ARGB newColor; } ColorMap_;
typedef struct { INT X, Y, Width, Height; } GpRectI_;

static void test_gdiplus_perf_and_limits(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus)");
    if (!gp) return;

    GpStatus (WINAPI *pStartup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *) = (void *)GetProcAddress(gp, "GdiplusStartup");
    void (WINAPI *pShutdown)(ULONG_PTR) = (void *)GetProcAddress(gp, "GdiplusShutdown");
    GpStatus (WINAPI *pBmpScan0)(INT, INT, INT, INT, BYTE *, void **) = (void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    GpStatus (WINAPI *pDisposeImg)(void *) = (void *)GetProcAddress(gp, "GdipDisposeImage");
    GpStatus (WINAPI *pGetGfx)(void *, void **) = (void *)GetProcAddress(gp, "GdipGetImageGraphicsContext");
    GpStatus (WINAPI *pCreateFromHDC)(HDC, void **) = (void *)GetProcAddress(gp, "GdipCreateFromHDC");
    GpStatus (WINAPI *pDelGfx)(void *) = (void *)GetProcAddress(gp, "GdipDeleteGraphics");
    GpStatus (WINAPI *pCreateIA)(void **) = (void *)GetProcAddress(gp, "GdipCreateImageAttributes");
    GpStatus (WINAPI *pDisposeIA)(void *) = (void *)GetProcAddress(gp, "GdipDisposeImageAttributes");
    GpStatus (WINAPI *pSetGamma)(void *, INT, BOOL, float) = (void *)GetProcAddress(gp, "GdipSetImageAttributesGamma");
    GpStatus (WINAPI *pSetRemap)(void *, INT, BOOL, UINT, const ColorMap_ *) = (void *)GetProcAddress(gp, "GdipSetImageAttributesRemapTable");
    GpStatus (WINAPI *pDrawImgRR)(void *, void *, INT, INT, INT, INT, INT, INT, INT, INT, INT, void *, void *, void *) =
        (void *)GetProcAddress(gp, "GdipDrawImageRectRectI");
    GpStatus (WINAPI *pCreateLine)(const GpRectI_ *, ARGB, ARGB, INT, INT, void **) = (void *)GetProcAddress(gp, "GdipCreateLineBrushFromRectI");
    GpStatus (WINAPI *pSetLineGamma)(void *, BOOL) = (void *)GetProcAddress(gp, "GdipSetLineGammaCorrection");
    GpStatus (WINAPI *pSetLineColors)(void *, ARGB, ARGB) = (void *)GetProcAddress(gp, "GdipSetLineColors");
    GpStatus (WINAPI *pCreateSolid)(ARGB, void **) = (void *)GetProcAddress(gp, "GdipCreateSolidFill");
    GpStatus (WINAPI *pFillRectI)(void *, void *, INT, INT, INT, INT) = (void *)GetProcAddress(gp, "GdipFillRectangleI");
    GpStatus (WINAPI *pDelBrush)(void *) = (void *)GetProcAddress(gp, "GdipDeleteBrush");
    GpStatus (WINAPI *pCreateFam)(const WCHAR *, void *, void **) = (void *)GetProcAddress(gp, "GdipCreateFontFamilyFromName");
    GpStatus (WINAPI *pDelFam)(void *) = (void *)GetProcAddress(gp, "GdipDeleteFontFamily");
    GpStatus (WINAPI *pNewPriv)(void **) = (void *)GetProcAddress(gp, "GdipNewPrivateFontCollection");
    GpStatus (WINAPI *pAddPrivFile)(void *, const WCHAR *) = (void *)GetProcAddress(gp, "GdipPrivateAddFontFile");
    GpStatus (WINAPI *pDelPriv)(void **) = (void *)GetProcAddress(gp, "GdipDeletePrivateFontCollection");

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ si = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &si, NULL) == 0, "GdiplusStartup");

    /* 1. FastAdj: gamma LUT + >8 entry remap table (with duplicate key preserving first match) */
    uint32_t src_px[16 * 16], dst_px[16 * 16];
    for (int i = 0; i < 256; i++) src_px[i] = 0xFF808080u; /* mid-grey */
    src_px[0] = 0xFF010203u; /* remapped key */
    memset(dst_px, 0, sizeof(dst_px));
    void *sb = NULL, *db = NULL, *gr = NULL, *ia = NULL;
    CHECK(pBmpScan0(16, 16, 16 * 4, 0xE200B /* 32bppPARGB */, (BYTE *)src_px, &sb) == 0, "src bmp");
    CHECK(pBmpScan0(16, 16, 16 * 4, 0xE200B, (BYTE *)dst_px, &db) == 0, "dst bmp");
    CHECK(pGetGfx(db, &gr) == 0, "get gfx");
    CHECK(pCreateIA(&ia) == 0, "create IA");
    CHECK(pSetGamma(ia, 1 /* Bitmap */, TRUE, 2.0f) == 0, "set gamma");
    ColorMap_ cmap[12];
    for (int i = 0; i < 12; i++) { cmap[i].oldColor = 0xFF010200u + (UINT)i; cmap[i].newColor = 0xFF102030u + (UINT)i; }
    cmap[3].oldColor = 0xFF010203u; cmap[3].newColor = 0xFFFFFFFFu; /* first match for 0xFF010203 -> white (gamma 2.0 -> still 0xFFFFFFFF) */
    cmap[11].oldColor = 0xFF010203u; cmap[11].newColor = 0xFF000000u; /* duplicate key: must be ignored */
    CHECK(pSetRemap(ia, 1, TRUE, 12, cmap) == 0, "set remap 12");
    CHECK(pDrawImgRR(gr, sb, 0, 0, 16, 16, 0, 0, 16, 16, 2 /* UnitPixel */, ia, NULL, NULL) == 0, "DrawImage IA");
    /* (128/255)^2 * 255 = 64.25 -> 64 (0x40) */
    CHECK(dst_px[0] == 0xFFFFFFFFu, "remap first-match pixel=0x%08x", dst_px[0]);
    CHECK(dst_px[5] == 0xFF404040u, "gamma 2.0 pixel=0x%08x (expected 0xFF404040)", dst_px[5]);
    pDisposeIA(ia);

    /* 2. Cached gp_gradient_lut + mutation coherence */
    void *lbr = NULL;
    GpRectI_ lrc = { 0, 0, 16, 16 };
    CHECK(pCreateLine(&lrc, 0xFFFF0000u, 0xFF0000FFu, 0 /* Horizontal */, 0 /* Tile */, &lbr) == 0, "CreateLineBrush");
    CHECK(pSetLineGamma(lbr, TRUE) == 0, "SetLineGamma");
    CHECK(pFillRectI(gr, lbr, 0, 0, 16, 16) == 0, "FillRect grad 1");
    uint32_t gmid1 = dst_px[8];
    memset(dst_px, 0, sizeof(dst_px));
    CHECK(pFillRectI(gr, lbr, 0, 0, 16, 16) == 0, "FillRect grad 2 (cache hit)");
    CHECK(dst_px[8] == gmid1 && gmid1 != 0, "grad cache parity 0x%08x vs 0x%08x", dst_px[8], gmid1);
    CHECK(pSetLineColors(lbr, 0xFF00FF00u, 0xFF00FF00u) == 0, "SetLineColors mutate");
    CHECK(pFillRectI(gr, lbr, 0, 0, 16, 16) == 0, "FillRect grad 3 (mutated)");
    CHECK(dst_px[8] == 0xFF00FF00u, "grad cache coherent after mutation: 0x%08x", dst_px[8]);
    pDelBrush(lbr);
    pDelGfx(gr);
    pDisposeImg(sb);
    pDisposeImg(db);

    /* 3. Cached family_exists */
    void *fam1 = NULL, *fam2 = NULL, *fam_bad = NULL;
    CHECK(pCreateFam(L"Arial", NULL, &fam1) == 0 && fam1 != NULL, "family Arial 1");
    CHECK(pCreateFam(L"Arial", NULL, &fam2) == 0 && fam2 != NULL, "family Arial 2 (cached)");
    CHECK(pCreateFam(L"NoSuchFontFamily_1440_XYZ", NULL, &fam_bad) != 0 && fam_bad == NULL, "nonexistent fam 1");
    CHECK(pCreateFam(L"NoSuchFontFamily_1440_XYZ", NULL, &fam_bad) != 0 && fam_bad == NULL, "nonexistent fam 2 (cached)");
    if (fam1) pDelFam(fam1);
    if (fam2) pDelFam(fam2);

    /* 4. surf_begin/surf_end deselected DIB reuse */
    HDC hdc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = {};
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = -16;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    uint32_t *hbits = NULL;
    HBITMAP hdib = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, (void **)&hbits, NULL, 0);
    HGDIOBJ hold = SelectObject(hdc, hdib);
    void *hgr = NULL, *sbr = NULL;
    CHECK(pCreateFromHDC(hdc, &hgr) == 0, "GdipCreateFromHDC");
    SelectObject(hdc, hold); /* deselect hdib! */
    CHECK(pCreateSolid(0xFF112233u, &sbr) == 0, "CreateSolidFill");
    CHECK(pFillRectI(hgr, sbr, 0, 0, 16, 16) == 0, "FillRect on deselected DIB");
    CHECK((hbits[4 * 16 + 4] & 0xFFFFFFu) == 0x112233u, "deselected DIB pixel=0x%08x", hbits[4 * 16 + 4]);
    pDelBrush(sbr);
    pDelGfx(hgr);
    DeleteObject(hdib);
    DeleteDC(hdc);

    /* 5. GdipPrivateAddFontFile chunked read path (non-existent / empty file clean failure) */
    void *pfc = NULL;
    CHECK(pNewPriv(&pfc) == 0 && pfc != NULL, "NewPrivateFontCollection");
    CHECK(pAddPrivFile(pfc, L"Z:\\nonexistent_font_1440.ttf") != 0, "PrivateAddFontFile missing");
    CHECK(pDelPriv(&pfc) == 0, "DeletePrivateFontCollection");

    pShutdown(tok);
    FreeLibrary(gp);
}

static void test_listview_ownerdata_and_move(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    /* Virtual LVS_OWNERDATA: insert/delete mid-list with fragmented state runs */
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT | LVS_OWNERDATA,
                              0, 0, 200, 200, HWND_MESSAGE, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(lv != NULL, "CreateWindow ListView LVS_OWNERDATA");
    if (lv) {
        SendMessageW(lv, LVM_SETITEMCOUNT, 100, 0);
        LVITEMW st = {};
        st.stateMask = LVIS_SELECTED;
        st.state = LVIS_SELECTED;
        for (int i = 10; i < 20; i++) SendMessageW(lv, LVM_SETITEMSTATE, i, (LPARAM)&st);
        for (int i = 40; i < 50; i++) SendMessageW(lv, LVM_SETITEMSTATE, i, (LPARAM)&st);
        for (int i = 70; i < 80; i++) SendMessageW(lv, LVM_SETITEMSTATE, i, (LPARAM)&st);

        /* Insert at 15 (splits [10..20) into [10..15) and [16..21)) */
        LVITEMW ins = {};
        ins.iItem = 15;
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&ins) == 15, "OD insert 15");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 14, LVIS_SELECTED) & LVIS_SELECTED) != 0, "OD 14 sel");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 15, LVIS_SELECTED) & LVIS_SELECTED) == 0, "OD 15 unsel");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 16, LVIS_SELECTED) & LVIS_SELECTED) != 0, "OD 16 sel");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 41, LVIS_SELECTED) & LVIS_SELECTED) != 0, "OD 41 shifted");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 80, LVIS_SELECTED) & LVIS_SELECTED) != 0, "OD 80 shifted");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 81, LVIS_SELECTED) & LVIS_SELECTED) == 0, "OD 81 unsel");

        /* Insert at 0 */
        ins.iItem = 0;
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&ins) == 0, "OD insert 0");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 11, LVIS_SELECTED) & LVIS_SELECTED) != 0, "OD 11 sel");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 16, LVIS_SELECTED) & LVIS_SELECTED) == 0, "OD 16 unsel");

        /* Delete at 16 (merges [11..16) and [17..22) back into [11..21)) */
        CHECK(SendMessageW(lv, LVM_DELETEITEM, 16, 0) != 0, "OD delete 16");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 15, LVIS_SELECTED) & LVIS_SELECTED) != 0, "OD 15 sel after merge");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 16, LVIS_SELECTED) & LVIS_SELECTED) != 0, "OD 16 sel after merge");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 41, LVIS_SELECTED) & LVIS_SELECTED) != 0, "OD 41 after del");

        /* Delete at 0 */
        CHECK(SendMessageW(lv, LVM_DELETEITEM, 0, 0) != 0, "OD delete 0");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 10, LVIS_SELECTED) & LVIS_SELECTED) != 0, "OD 10 restored");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 19, LVIS_SELECTED) & LVIS_SELECTED) != 0, "OD 19 restored");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 20, LVIS_SELECTED) & LVIS_SELECTED) == 0, "OD 20 unsel");
        CHECK((SendMessageW(lv, LVM_GETITEMSTATE, 79, LVIS_SELECTED) & LVIS_SELECTED) != 0, "OD 79 restored");
        DestroyWindow(lv);
    }

    /* Standard ListView: verify std::move(it) preserves text & lParam */
    HWND lv2 = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_LIST,
                               0, 0, 200, 200, HWND_MESSAGE, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(lv2 != NULL, "CreateWindow ListView std");
    if (lv2) {
        LVITEMW it = {};
        it.mask = LVIF_TEXT | LVIF_PARAM | LVIF_STATE;
        it.iItem = 0;
        it.pszText = (LPWSTR)L"MovedItemText_1440";
        it.lParam = (LPARAM)0x12345678;
        it.state = LVIS_SELECTED;
        it.stateMask = LVIS_SELECTED;
        CHECK(SendMessageW(lv2, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0, "std insert");
        WCHAR buf[64] = {};
        LVITEMW q = {};
        q.mask = LVIF_TEXT | LVIF_PARAM | LVIF_STATE;
        q.iItem = 0;
        q.pszText = buf;
        q.cchTextMax = 64;
        q.stateMask = LVIS_SELECTED;
        CHECK(SendMessageW(lv2, LVM_GETITEMW, 0, (LPARAM)&q) != 0, "std getitem");
        CHECK(lstrcmpW(buf, L"MovedItemText_1440") == 0, "std text intact");
        CHECK(q.lParam == (LPARAM)0x12345678, "std lParam intact");
        CHECK((q.state & LVIS_SELECTED) != 0, "std state intact");
        DestroyWindow(lv2);
    }
}

static void test_atoms(void)
{
    /* Local atoms: ASCII SBO, case-insensitivity, integer atoms, empty, 255 vs 256+ */
    ATOM a1 = AddAtomA("TitaniaAtom_1440");
    CHECK(a1 >= 0xC000, "AddAtomA short=0x%x", a1);
    CHECK(FindAtomA("TITANIAATOM_1440") == a1, "FindAtomA case-insensitive");
    CHECK(FindAtomW(L"titaniaatom_1440") == a1, "FindAtomW match");
    char abuf[64] = {};
    CHECK(GetAtomNameA(a1, abuf, 64) == 16 && strcmp(abuf, "TitaniaAtom_1440") == 0, "GetAtomNameA");
    CHECK(DeleteAtom(a1) == 0, "DeleteAtom");
    SetLastError(0);
    CHECK(FindAtomA("TitaniaAtom_1440") == 0 && GetLastError() == ERROR_FILE_NOT_FOUND, "FindAtomA deleted");

    /* Integer atoms */
    CHECK(AddAtomA(MAKEINTATOM(42)) == 42, "AddAtomA int");
    CHECK(FindAtomA(MAKEINTATOM(42)) == 42, "FindAtomA int");
    CHECK(FindAtomW((LPCWSTR)(uintptr_t)42) == 42, "FindAtomW int");
    CHECK(AddAtomA("#42") == 42 && FindAtomA("#42") == 42, "#42 int atom");
    CHECK(DeleteAtom(42) == 0, "DeleteAtom int");

    /* Empty string */
    SetLastError(0);
    CHECK(AddAtomA("") == 0 && GetLastError() == ERROR_INVALID_NAME, "AddAtomA empty err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FindAtomA("") == 0 && GetLastError() == ERROR_INVALID_NAME, "FindAtomA empty err=%lu", (unsigned long)GetLastError());

    /* Exact 255 vs 256 vs 300 chars */
    char s255[256], s256[257], s300[301];
    memset(s255, 'a', 255); s255[255] = 0;
    memset(s256, 'b', 256); s256[256] = 0;
    memset(s300, 'c', 300); s300[300] = 0;
    ATOM a255 = AddAtomA(s255);
    CHECK(a255 >= 0xC000 && FindAtomA(s255) == a255, "255-char atom");
    DeleteAtom(a255);

    SetLastError(0);
    CHECK(AddAtomA(s256) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "AddAtomA 256 err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FindAtomA(s256) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND, "FindAtomA 256 err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FindAtomA(s300) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND, "FindAtomA 300 err=%lu", (unsigned long)GetLastError());

    /* Global atoms (lock-free seqlock shared_find & shared_info) */
    ATOM g1 = GlobalAddAtomA("TitaniaGlobal_1440");
    CHECK(g1 >= 0xC000, "GlobalAddAtomA=0x%x", g1);
    CHECK(GlobalFindAtomA("TITANIAGLOBAL_1440") == g1, "GlobalFindAtomA seqlock");
    CHECK(GlobalFindAtomW(L"titaniaglobal_1440") == g1, "GlobalFindAtomW seqlock");
    WCHAR gbuf[64] = {};
    CHECK(GlobalGetAtomNameW(g1, gbuf, 64) == 18 && lstrcmpW(gbuf, L"TitaniaGlobal_1440") == 0, "GlobalGetAtomNameW seqlock");
    CHECK(GlobalGetAtomNameW(42, gbuf, 64) == 3 && lstrcmpW(gbuf, L"#42") == 0, "GlobalGetAtomNameW int");
    CHECK(GlobalDeleteAtom(g1) == 0, "GlobalDeleteAtom");
}

static void test_xaudio2_smoke(void)
{
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    if (!xa) xa = LoadLibraryA("xaudio2_8.dll");
    if (!xa) return;
    typedef HRESULT (WINAPI *XAudio2Create_t)(void **, UINT32, UINT32);
    XAudio2Create_t pCreate = (XAudio2Create_t)GetProcAddress(xa, "XAudio2Create");
    CHECK(pCreate != NULL, "XAudio2Create export");
    if (pCreate) {
        void *eng = NULL;
        HRESULT hr = pCreate(&eng, 0, 1);
        CHECK(SUCCEEDED(hr) && eng != NULL, "XAudio2Create hr=0x%lx", (unsigned long)hr);
        if (eng) {
            /* Release via IUnknown::Release (vtable[2]) */
            ULONG (WINAPI **vt)(void *) = *(ULONG (WINAPI ***)(void *))eng;
            vt[2](eng);
        }
    }
    FreeLibrary(xa);
}

int main(void)
{
    test_gdi_text_and_fonts();
    test_gdi_transforms_pal_and_fast_draw();
    test_gdiplus_perf_and_limits();
    test_listview_ownerdata_and_move();
    test_atoms();
    test_xaudio2_smoke();
    if (fails) {
        printf("TEST_H50_P1_PERF_GDI_XA_1440 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H50_P1_PERF_GDI_XA_1440 OK\n");
    return 0;
}
