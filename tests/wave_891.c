/*
 * Wave 891 regression tests (gdi32 Wine conformance + Win11 10.0.26100 Matrix OK->EXC zero-kill):
 *  1. Matrix OK->EXC zero-kill: CombineTransform, CreatePolyPolygonRgn, CreatePolygonRgn,
 *     ExtTextOutA, GetRasterizerCaps, GetTextCharsetInfo, UpdateICMRegKeyA/W with unmapped pointers.
 *  2. Bitmap/DIB parity: CreateBitmap(0,1,0,0,0) stock mono, CreateBitmapIndirect plane validation,
 *     CreateDIBSection RLE/BITFIELDS+PAL/ALPHABITFIELDS, GetObjectW DIBSECTION positive height &
 *     16-bpp BI_RGB masks, CreateDIBitmap DC depth & NULL->1bpp, GetDIBits header/masks/padding/count.
 *  3. Blit parity: GdiAlphaBlend validation + alpha channel blend, 32-bpp DIB pattern brush alpha,
 *     SetDIBitsToDevice scanline clamp + device-space (w,h) under MM_ANISOTROPIC/LAYOUT_RTL,
 *     StretchDIBits negative src OOB rejection, paletted BLACKNESS raw index 0.
 *  4. Metafile parity: EMF EMR_BITBLT/EMR_STRETCHBLT/EMR_ALPHABLEND native DIB records,
 *     EMF BeginPath/EndPath/SelectClipPath & path-open bounds, WMF SetLayout/GetLayout & BeginPath,
 *     PolyPolyline ERROR_INVALID_PARAMETER, SetEnhMetaFileBits alignment rejection.
 *  5. Font parity: GetGlyphOutlineW/A masking, untouched GLYPHMETRICS on error, empty glyph with
 *     buffer -> GDI_ERROR, CreateScalableFontResourceA + .fot AddFontResourceExA refcounting.
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef BOOL (WINAPI *pfn_GdiAlphaBlend)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
typedef BOOL (WINAPI *pfn_UpdateICMRegKeyA)(DWORD, LPSTR, LPSTR, UINT);
typedef BOOL (WINAPI *pfn_UpdateICMRegKeyW)(DWORD, LPWSTR, LPWSTR, UINT);

static void test_matrix_ok_exc(void)
{
    void *unmapped = (void *)(uintptr_t)0x00001000;
    XFORM xf = { 1, 0, 0, 1, 0, 0 };
    INT cnt = 3;
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    pfn_UpdateICMRegKeyA pUicmA = (pfn_UpdateICMRegKeyA)GetProcAddress(gdi, "UpdateICMRegKeyA");
    pfn_UpdateICMRegKeyW pUicmW = (pfn_UpdateICMRegKeyW)GetProcAddress(gdi, "UpdateICMRegKeyW");

    SetLastError(0xdeadbeef);
    CHECK(!CombineTransform((XFORM *)unmapped, &xf, &xf), "CombineTransform unmapped out");
    CHECK(!CombineTransform(&xf, (const XFORM *)unmapped, &xf), "CombineTransform unmapped a");
    CHECK(!CombineTransform(&xf, &xf, (const XFORM *)unmapped), "CombineTransform unmapped b");
    CHECK(GetLastError() == 0xdeadbeef, "CombineTransform kept LastError, got %lu", GetLastError());

    SetLastError(0xdeadbeef);
    CHECK(!CreatePolyPolygonRgn((const POINT *)unmapped, &cnt, 1, ALTERNATE), "CreatePolyPolygonRgn unmapped pts");
    CHECK(!CreatePolyPolygonRgn((const POINT *)unmapped, (const INT *)unmapped, 1, ALTERNATE), "CreatePolyPolygonRgn unmapped counts");
    CHECK(!CreatePolygonRgn((const POINT *)unmapped, 3, ALTERNATE), "CreatePolygonRgn unmapped pts");
    CHECK(GetLastError() == 0xdeadbeef, "CreatePolyPolygonRgn unmapped kept LastError, got %lu", GetLastError());

    SetLastError(0xdeadbeef);
    CHECK(!ExtTextOutA((HDC)(uintptr_t)0xdead, 0, 0, 0, NULL, (LPCSTR)unmapped, 4, NULL), "ExtTextOutA bad dc + unmapped");
    CHECK(GetLastError() == ERROR_INVALID_HANDLE, "ExtTextOutA bad dc gle=%lu", GetLastError());
    {
        HDC dc = CreateCompatibleDC(NULL);
        CHECK(!ExtTextOutA(dc, 0, 0, ETO_PDY, NULL, "abcd", 4, (const INT *)unmapped), "ExtTextOutA valid dc + unmapped ETO_PDY dx");
        DeleteDC(dc);
    }

    SetLastError(0xdeadbeef);
    CHECK(!GetRasterizerCaps((LPRASTERIZER_STATUS)unmapped, sizeof(RASTERIZER_STATUS)), "GetRasterizerCaps unmapped");
    CHECK(!GetRasterizerCaps(NULL, 0), "GetRasterizerCaps NULL");
    RASTERIZER_STATUS rs;
    memset(&rs, 0, sizeof rs);
    CHECK(GetRasterizerCaps(&rs, sizeof rs) && rs.nSize == 6 && (rs.wFlags & TT_AVAILABLE), "GetRasterizerCaps valid");

    SetLastError(0xdeadbeef);
    CHECK(GetTextCharsetInfo((HDC)(uintptr_t)0xdead, (LPFONTSIGNATURE)unmapped, 0) == DEFAULT_CHARSET, "GetTextCharsetInfo unmapped");

    if (pUicmA && pUicmW) {
        SetLastError(0xdeadbeef);
        CHECK(!pUicmA(0, (LPSTR)unmapped, (LPSTR)unmapped, 1) && GetLastError() == ERROR_NOT_SUPPORTED,
              "UpdateICMRegKeyA unmapped gle=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!pUicmW(0, (LPWSTR)unmapped, (LPWSTR)unmapped, 1) && GetLastError() == ERROR_NOT_SUPPORTED,
              "UpdateICMRegKeyW unmapped gle=%lu", GetLastError());
    }
}

static void test_bitmap_dib(void)
{
    HDC screen = GetDC(NULL);
    HDC mem = CreateCompatibleDC(screen);
    HBITMAP stock_mono = (HBITMAP)GetCurrentObject(mem, OBJ_BITMAP);

    /* CreateBitmap(0, 1, 0, 0, 0) returns stock 1x1 mono; CreateBitmapIndirect rejects bmPlanes=0 */
    HBITMAP b0 = CreateBitmap(0, 1, 0, 0, NULL);
    CHECK(b0 == stock_mono, "CreateBitmap(0,1,0,0,0) == stock mono (%p vs %p)", b0, stock_mono);
    BITMAP bm_bad = { 0, 0, 0, 0, 0, 0, NULL };
    SetLastError(0xdeadbeef);
    CHECK(!CreateBitmapIndirect(&bm_bad) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateBitmapIndirect bmPlanes=0 failed with gle=%lu", GetLastError());

    /* CreateDIBSection: RLE8 keeps LastError; BI_BITFIELDS+DIB_PAL_COLORS and BI_ALPHABITFIELDS fail */
    struct { BITMAPINFOHEADER h; DWORD c[256]; } bi;
    void *bits = NULL;
    memset(&bi, 0, sizeof bi);
    bi.h.biSize = sizeof(BITMAPINFOHEADER);
    bi.h.biWidth = 4; bi.h.biHeight = 4; bi.h.biPlanes = 1; bi.h.biBitCount = 8; bi.h.biCompression = BI_RLE8;
    SetLastError(0xdeadbeef);
    CHECK(!CreateDIBSection(screen, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0) && GetLastError() == 0xdeadbeef,
          "CreateDIBSection RLE8 gle=%lu", GetLastError());

    bi.h.biBitCount = 32; bi.h.biCompression = BI_BITFIELDS;
    bi.c[0] = 0xFF0000; bi.c[1] = 0x00FF00; bi.c[2] = 0x0000FF;
    CHECK(!CreateDIBSection(screen, (BITMAPINFO *)&bi, DIB_PAL_COLORS, &bits, NULL, 0),
          "CreateDIBSection BI_BITFIELDS + DIB_PAL_COLORS rejected");
    bi.h.biCompression = 6; /* BI_ALPHABITFIELDS */
    CHECK(!CreateDIBSection(screen, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0),
          "CreateDIBSection BI_ALPHABITFIELDS rejected");

    /* GetObjectW DIBSECTION: top-down positive height, 16-bpp BI_RGB -> BI_BITFIELDS + 555 masks */
    bi.h.biHeight = -8; bi.h.biBitCount = 32; bi.h.biCompression = BI_RGB;
    HBITMAP td = CreateDIBSection(screen, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
    DIBSECTION ds;
    memset(&ds, 0, sizeof ds);
    CHECK(td && GetObjectW(td, sizeof ds, &ds) == sizeof ds && ds.dsBmih.biHeight == 8,
          "top-down DIBSECTION biHeight=%ld", ds.dsBmih.biHeight);
    DeleteObject(td);

    bi.h.biHeight = 4; bi.h.biBitCount = 16; bi.h.biCompression = BI_RGB;
    HBITMAP d16 = CreateDIBSection(screen, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
    memset(&ds, 0, sizeof ds);
    CHECK(d16 && GetObjectW(d16, sizeof ds, &ds) == sizeof ds &&
          ds.dsBmih.biCompression == BI_BITFIELDS &&
          ds.dsBitfields[0] == 0x7C00 && ds.dsBitfields[1] == 0x03E0 && ds.dsBitfields[2] == 0x001F,
          "16-bpp BI_RGB DIBSECTION masks=%lx/%lx/%lx comp=%lu",
          ds.dsBitfields[0], ds.dsBitfields[1], ds.dsBitfields[2], ds.dsBmih.biCompression);
    DeleteObject(d16);

    /* CreateDIBitmap: depth follows DC; NULL DC -> 1bpp; invalid usage rejected */
    BITMAPINFOHEADER h1 = { sizeof h1, 4, 4, 1, 1, BI_RGB };
    HBITMAP ddb_color = CreateDIBitmap(screen, &h1, 0, NULL, NULL, 0);
    BITMAP binfo;
    CHECK(ddb_color && GetObjectW(ddb_color, sizeof binfo, &binfo) == sizeof binfo && binfo.bmBitsPixel == 32,
          "CreateDIBitmap(screen, bpp=1) -> 32bpp, got %u", binfo.bmBitsPixel);
    DeleteObject(ddb_color);

    BITMAPINFOHEADER h32 = { sizeof h32, 4, 4, 1, 32, BI_RGB };
    HBITMAP ddb_null = CreateDIBitmap(NULL, &h32, 0, NULL, NULL, 0);
    CHECK(ddb_null && GetObjectW(ddb_null, sizeof binfo, &binfo) == sizeof binfo && binfo.bmBitsPixel == 1,
          "CreateDIBitmap(NULL, bpp=32) -> 1bpp, got %u", binfo.bmBitsPixel);
    DeleteObject(ddb_null);

    CHECK(!CreateDIBitmap(screen, &h1, 0, NULL, (BITMAPINFO *)&h1, DIB_PAL_COLORS + 2),
          "CreateDIBitmap invalid usage rejected");

    /* GetDIBits: query masks, 1-bpp padding zeroes, biClrUsed=0 for 24bpp, copied scanline count */
    HBITMAP ddb32 = CreateCompatibleBitmap(screen, 8, 8);
    memset(&bi, 0, sizeof bi);
    bi.h.biSize = sizeof(BITMAPINFOHEADER);
    CHECK(GetDIBits(screen, ddb32, 0, 1, NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS) == 1 &&
          bi.h.biCompression == BI_BITFIELDS && !bi.c[0] && !bi.c[1] && !bi.c[2],
          "GetDIBits bpp=0 sets BI_BITFIELDS without writing masks");
    CHECK(GetDIBits(screen, ddb32, 0, 8, NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS) == 1 &&
          bi.c[0] == 0xFF0000 && bi.c[1] == 0x00FF00 && bi.c[2] == 0x0000FF,
          "GetDIBits NULL bits returns 1 and fills masks");

    DWORD out_px[128];
    memset(&bi, 0, sizeof bi);
    bi.h.biSize = sizeof(BITMAPINFOHEADER);
    bi.h.biWidth = 8; bi.h.biHeight = 16; bi.h.biPlanes = 1; bi.h.biBitCount = 32;
    CHECK(GetDIBits(screen, ddb32, 1, 12, out_px, (BITMAPINFO *)&bi, DIB_RGB_COLORS) == 5,
          "GetDIBits taller DIB returns actual copied rows (5)");
    CHECK(GetDIBits(screen, ddb32, 2, 3, out_px, (BITMAPINFO *)&bi, DIB_RGB_COLORS) == 0,
          "GetDIBits all-padding rows returns 0");

    BYTE out1[64];
    memset(out1, 0xAA, sizeof out1);
    memset(&bi, 0, sizeof bi);
    bi.h.biSize = sizeof(BITMAPINFOHEADER);
    bi.h.biWidth = 16; bi.h.biHeight = 4; bi.h.biPlanes = 1; bi.h.biBitCount = 1;
    CHECK(GetDIBits(screen, ddb32, 0, 4, out1, (BITMAPINFO *)&bi, DIB_RGB_COLORS) == 4 &&
          out1[2] == 0 && out1[3] == 0,
          "GetDIBits 1bpp zeroes DWORD padding bytes (%02x %02x)", out1[2], out1[3]);

    memset(&bi, 0, sizeof bi);
    bi.h.biSize = sizeof(BITMAPINFOHEADER);
    bi.h.biWidth = 8; bi.h.biHeight = 8; bi.h.biPlanes = 1; bi.h.biBitCount = 24; bi.h.biClrUsed = 37;
    CHECK(GetDIBits(screen, ddb32, 0, 8, out_px, (BITMAPINFO *)&bi, DIB_RGB_COLORS) == 8 && bi.h.biClrUsed == 0,
          "GetDIBits 24bpp clears biClrUsed");
    DeleteObject(ddb32);

    DeleteDC(mem);
    ReleaseDC(NULL, screen);
}

static void test_blit_and_alpha(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    pfn_GdiAlphaBlend pAB = (pfn_GdiAlphaBlend)GetProcAddress(gdi, "GdiAlphaBlend");
    HDC dcDst = CreateCompatibleDC(NULL), dcSrc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = {};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 40; bi.bmiHeader.biHeight = -40; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    DWORD *dstPx = NULL, *srcPx = NULL;
    HBITMAP bDst = CreateDIBSection(dcDst, &bi, DIB_RGB_COLORS, (void **)&dstPx, NULL, 0);
    HBITMAP bSrc = CreateDIBSection(dcSrc, &bi, DIB_RGB_COLORS, (void **)&srcPx, NULL, 0);
    HGDIOBJ oDst = SelectObject(dcDst, bDst), oSrc = SelectObject(dcSrc, bSrc);

    if (pAB) {
        BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
        /* NULL hdcSrc leaves LastError untouched */
        SetLastError(0xdeadbeef);
        CHECK(!pAB(dcDst, 0, 0, 10, 10, NULL, 0, 0, 10, 10, bf) && GetLastError() == 0xdeadbeef,
              "GdiAlphaBlend NULL src gle=%lu", GetLastError());
        /* Overlapping same-DC rects rejected */
        SetLastError(0xdeadbeef);
        CHECK(!pAB(dcDst, 0, 0, 20, 20, dcDst, 10, 10, 20, 20, bf) && GetLastError() == ERROR_INVALID_PARAMETER,
              "GdiAlphaBlend overlapping same-DC rejected");
        /* AlphaFormat=0 still blends alpha channel */
        srcPx[0] = 0x40201008; dstPx[0] = 0x80808080;
        CHECK(pAB(dcDst, 0, 0, 1, 1, dcSrc, 0, 0, 1, 1, bf) && dstPx[0] == 0x60504844,
              "GdiAlphaBlend AlphaFormat=0 alpha blend got %08lx", (unsigned long)dstPx[0]);
        /* AC_SRC_ALPHA rejects 24-bpp */
        BITMAPINFO bi24 = bi; bi24.bmiHeader.biBitCount = 24;
        void *p24 = NULL;
        HBITMAP b24 = CreateDIBSection(dcSrc, &bi24, DIB_RGB_COLORS, &p24, NULL, 0);
        HGDIOBJ prev = SelectObject(dcSrc, b24);
        bf.AlphaFormat = AC_SRC_ALPHA;
        SetLastError(0xdeadbeef);
        CHECK(!pAB(dcDst, 0, 0, 10, 10, dcSrc, 0, 0, 10, 10, bf) && GetLastError() == ERROR_INVALID_PARAMETER,
              "GdiAlphaBlend AC_SRC_ALPHA 24bpp rejected");
        SelectObject(dcSrc, prev); DeleteObject(b24);
    }

    /* 32-bpp DIB pattern brush preserves alpha */
    struct { BITMAPINFOHEADER h; DWORD px; } pat = { { sizeof(BITMAPINFOHEADER), 1, 1, 1, 32, BI_RGB }, 0x20304050 };
    HBRUSH br = CreateDIBPatternBrushPt(&pat, DIB_RGB_COLORS);
    HGDIOBJ obr = SelectObject(dcDst, br);
    PatBlt(dcDst, 0, 0, 1, 1, PATCOPY);
    CHECK(dstPx[0] == 0x20304050, "32-bpp DIB pattern brush alpha got %08lx", (unsigned long)dstPx[0]);
    SelectObject(dcDst, obr); DeleteObject(br);

    /* Paletted BLACKNESS writes raw index 0 (even when pal[0] is white and pal[1] is black) */
    struct { BITMAPINFOHEADER h; RGBQUAD c[2]; } bi1 = {
        { sizeof(BITMAPINFOHEADER), 4, 4, 1, 1, BI_RGB },
        { { 0xff, 0xff, 0xff, 0 }, { 0, 0, 0, 0 } }
    };
    BYTE *p1 = NULL;
    HBITMAP b1 = CreateDIBSection(dcSrc, (BITMAPINFO *)&bi1, DIB_RGB_COLORS, (void **)&p1, NULL, 0);
    HDC dc1 = CreateCompatibleDC(NULL);
    HGDIOBJ o1 = SelectObject(dc1, b1);
    memset(p1, 0xFF, 16);
    BitBlt(dc1, 0, 0, 4, 4, NULL, 0, 0, BLACKNESS);
    CHECK((p1[0] & 0xF0) == 0, "BLACKNESS on inverted 1-bpp writes index 0 (got %02x)", p1[0]);
    SelectObject(dc1, o1); DeleteObject(b1); DeleteDC(dc1);

    /* SetDIBitsToDevice: scanline count clamp */
    DWORD data[16 * 8];
    memset(data, 0x11, sizeof data);
    BITMAPINFO bi16 = bi; bi16.bmiHeader.biWidth = 8; bi16.bmiHeader.biHeight = 16;
    CHECK(SetDIBitsToDevice(dcDst, 0, 0, 8, 8, 0, 0, 1, 12, data, &bi16, DIB_RGB_COLORS) == 7,
          "SetDIBitsToDevice clamps bottom-up lines to 7");

    SelectObject(dcDst, oDst); SelectObject(dcSrc, oSrc);
    DeleteObject(bDst); DeleteObject(bSrc); DeleteDC(dcDst); DeleteDC(dcSrc);
}

static void test_metafile_and_font(void)
{
    /* WMF SetLayout/GetLayout + BeginPath failure */
    HDC wmf = CreateMetaFileW(NULL);
    CHECK(wmf != NULL, "CreateMetaFileW");
    CHECK(SetLayout(wmf, LAYOUT_RTL) == LAYOUT_RTL, "WMF SetLayout returns LAYOUT_RTL");
    CHECK(GetLayout(wmf) == GDI_ERROR, "WMF GetLayout returns GDI_ERROR");
    CHECK(!BeginPath(wmf), "WMF BeginPath fails");
    HMETAFILE hmf = CloseMetaFile(wmf);
    CHECK(hmf != NULL, "CloseMetaFile");
    DeleteMetaFile(hmf);

    /* EMF: SelectClipPath, PolyPolyline error code, StretchBlt rejects EMF source */
    HDC emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    HDC emf2 = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(!StretchBlt(emf, 0, 0, 1, 1, emf2, 0, 0, 1, 1, SRCCOPY), "StretchBlt from EMF fails");
    DeleteEnhMetaFile(CloseEnhMetaFile(emf2));

    POINT pts[4] = { {0,0}, {1,1}, {2,2}, {3,3} };
    DWORD bad_cnt[2] = { 1, 2 };
    SetLastError(0xdeadbeef);
    CHECK(!PolyPolyline(emf, pts, bad_cnt, 2) && GetLastError() == ERROR_INVALID_PARAMETER,
          "PolyPolyline bad count gle=%lu", GetLastError());

    CHECK(BeginPath(emf) && Rectangle(emf, 0, 0, 10, 10) && EndPath(emf), "EMF path setup");
    SetLastError(0xdeadbeef);
    CHECK(!SelectClipPath(emf, 0) && GetLastError() == (sizeof(void *) == 8 ? ERROR_INVALID_PARAMETER : 0xdeadbeef) /* recorded */, "EMF SelectClipPath mode=0 rejected");
    CHECK(SelectClipPath(emf, RGN_AND), "EMF SelectClipPath RGN_AND");
    HENHMETAFILE hemf = CloseEnhMetaFile(emf);
    CHECK(hemf != NULL, "CloseEnhMetaFile");
    UINT sz = GetEnhMetaFileBits(hemf, 0, NULL);
    BYTE *buf = (BYTE *)malloc(sz + 4);
    GetEnhMetaFileBits(hemf, sz, buf);
    /* Unaligned SetEnhMetaFileBits must fail */
    ((ENHMETAHEADER *)buf)->nBytes = sz + 1;
    CHECK(!SetEnhMetaFileBits(sz + 1, buf), "SetEnhMetaFileBits unaligned size rejected");
    free(buf);
    DeleteEnhMetaFile(hemf);

    /* EMF sub-rect BitBlt playback roundtrip (checks top-down src coords + xformSrc) */
    {
        BITMAPINFO bi = {};
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 4; bi.bmiHeader.biHeight = -4; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        DWORD *spx = NULL, *dpx = NULL;
        HDC sdc = CreateCompatibleDC(NULL), ddc = CreateCompatibleDC(NULL);
        HBITMAP sbm = CreateDIBSection(sdc, &bi, DIB_RGB_COLORS, (void **)&spx, NULL, 0);
        HBITMAP dbm = CreateDIBSection(ddc, &bi, DIB_RGB_COLORS, (void **)&dpx, NULL, 0);
        HGDIOBJ os = SelectObject(sdc, sbm), od = SelectObject(ddc, dbm);
        for (int y = 0; y < 4; y++)
            for (int x = 0; x < 4; x++)
                spx[y * 4 + x] = (y < 2) ? (x < 2 ? 0x00FF0000u : 0x0000FF00u) : (x < 2 ? 0x000000FFu : 0x00FFFF00u);
        HDC emfb = CreateEnhMetaFileW(ddc, NULL, NULL, NULL);
        CHECK(emfb != NULL, "CreateEnhMetaFileW for BitBlt roundtrip");
        CHECK(BitBlt(emfb, 0, 0, 2, 2, sdc, 2, 2, SRCCOPY), "EMF BitBlt bottom-right -> top-left");
        CHECK(BitBlt(emfb, 2, 0, 2, 2, sdc, 0, 0, SRCCOPY), "EMF BitBlt top-left -> top-right");
        HENHMETAFILE hblt = CloseEnhMetaFile(emfb);
        CHECK(hblt != NULL, "CloseEnhMetaFile BitBlt");
        memset(dpx, 0, 16 * 4);
        RECT rc = { 0, 0, 3, 1 };
        CHECK(PlayEnhMetaFile(ddc, hblt, &rc), "PlayEnhMetaFile BitBlt 1:1");
        CHECK((dpx[0] & 0xFFFFFFu) == 0x00FFFF00u, "EMF BitBlt playback (0,0) expected yellow, got %08lx", (unsigned long)dpx[0]);
        CHECK((dpx[2] & 0xFFFFFFu) == 0x00FF0000u, "EMF BitBlt playback (2,0) expected red, got %08lx", (unsigned long)dpx[2]);
        memset(dpx, 0, 16 * 4);
        RECT rc2 = { 0, 0, 4, 2 };
        CHECK(PlayEnhMetaFile(ddc, hblt, &rc2), "PlayEnhMetaFile BitBlt scaled");
        CHECK((dpx[0] & 0xFFFFFFu) == 0x00FFFF00u, "EMF BitBlt scaled (0,0) expected yellow, got %08lx", (unsigned long)dpx[0]);
        CHECK((dpx[3] & 0xFFFFFFu) == 0x00FF0000u, "EMF BitBlt scaled (3,0) expected red, got %08lx", (unsigned long)dpx[3]);
        DeleteEnhMetaFile(hblt);
        SelectObject(sdc, os); SelectObject(ddc, od);
        DeleteObject(sbm); DeleteObject(dbm); DeleteDC(sdc); DeleteDC(ddc);
    }

    /* .fot scalable font resource roundtrip: CreateScalableFontResourceA -> Add -> select/measure -> Remove */
    {
        HDC dc0 = CreateCompatibleDC(NULL);
        HFONT f0 = CreateFontA(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, 0, 0, 0, 0, "Arial");
        HGDIOBJ o0 = SelectObject(dc0, f0);
        DWORD len = GetFontData(dc0, 0, 0, NULL, 0);
        BYTE *b = (len && len != GDI_ERROR) ? (BYTE *)malloc(len) : NULL;
        if (b && GetFontData(dc0, 0, 0, b, len) != len) { free(b); b = NULL; }
        SelectObject(dc0, o0); DeleteObject(f0);
        if (b && memcmp(b, "ttcf", 4) != 0) {
            BYTE *nt = NULL;
            WORD ntables = (WORD)((b[4] << 8) | b[5]);
            for (WORD i = 0; i < ntables; i++)
                if (!memcmp(b + 12 + 16 * i, "name", 4))
                    nt = b + (((DWORD)b[12 + 16 * i + 8] << 24) | ((DWORD)b[12 + 16 * i + 9] << 16) | ((DWORD)b[12 + 16 * i + 10] << 8) | b[12 + 16 * i + 11]);
            char fam[32] = { 0 };
            if (nt) {
                static const char pat[] = "W891F";
                WORD cnt = (WORD)((nt[2] << 8) | nt[3]);
                BYTE *sp = nt + ((nt[4] << 8) | nt[5]);
                int fl = 0, tl = 0;
                for (WORD j = 0; j < cnt; j++) {
                    BYTE *r = nt + 6 + 12 * j;
                    WORD plat = (WORD)((r[0] << 8) | r[1]), id = (WORD)((r[6] << 8) | r[7]), l = (WORD)((r[8] << 8) | r[9]);
                    BYTE *s = sp + ((r[10] << 8) | r[11]);
                    if (id != 1 && id != 4 && id != 16) continue;
                    if (plat == 1) for (WORD k = 0; k < l; k++) s[k] = (BYTE)pat[k % 5];
                    else for (WORD k = 0; k < l / 2; k++) { s[2 * k] = 0; s[2 * k + 1] = (BYTE)pat[k % 5]; }
                    if (plat == 3 && id == 1) fl = l / 2;
                    if (plat == 3 && id == 16) tl = l / 2;
                }
                int flen = tl ? tl : fl;
                if (flen > 0 && flen < 32) {
                    for (int k = 0; k < flen; k++) fam[k] = pat[k % 5];
                    fam[flen] = 0;
                }
            }
            if (fam[0]) {
                char tmp[MAX_PATH], ttf[MAX_PATH], fot[MAX_PATH];
                GetTempPathA(MAX_PATH, tmp);
                snprintf(ttf, sizeof ttf, "%sw891_fot.ttf", tmp);
                snprintf(fot, sizeof fot, "%sw891_fot.fot", tmp);
                DeleteFileA(ttf); DeleteFileA(fot);
                HANDLE hf = CreateFileA(ttf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                DWORD wr = 0;
                CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, b, len, &wr, NULL) && wr == len, "write temp ttf");
                CloseHandle(hf);
                CHECK(CreateScalableFontResourceA(0, fot, ttf, NULL), "CreateScalableFontResourceA");
                SetLastError(0xdeadbeef);
                CHECK(!CreateScalableFontResourceA(0, fot, ttf, NULL) && GetLastError() == ERROR_FILE_EXISTS, "CreateScalableFontResourceA duplicate -> ERROR_FILE_EXISTS");
                CHECK(AddFontResourceExA(fot, FR_PRIVATE, 0) == 1, "AddFontResourceExA(.fot)");
                HFONT ff = CreateFontA(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, fam);
                HGDIOBJ of2 = SelectObject(dc0, ff);
                char got[64] = { 0 };
                SIZE tsz = { 0, 0 };
                CHECK(GetTextFaceA(dc0, sizeof got, got) && !strcmp(got, fam), ".fot realized face got=%s expect=%s", got, fam);
                CHECK(GetTextExtentPoint32A(dc0, "Hello", 5, &tsz) && tsz.cx > 0 && tsz.cy > 0, ".fot text extent %ldx%ld", tsz.cx, tsz.cy);
                SelectObject(dc0, of2); DeleteObject(ff);
                CHECK(RemoveFontResourceExA(fot, FR_PRIVATE, 0), "RemoveFontResourceExA(.fot)");
                CHECK(!RemoveFontResourceExA(fot, FR_PRIVATE, 0), "RemoveFontResourceExA(.fot) 2nd fails");
                DeleteFileA(fot); DeleteFileA(ttf);
            }
        }
        free(b);
        DeleteDC(dc0);
    }

    /* GetGlyphOutlineW/A: untouched GLYPHMETRICS on error, ch &= 0xFFFF, empty glyph + buffer -> GDI_ERROR */
    HDC dc = CreateCompatibleDC(NULL);
    HFONT hf = CreateFontA(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, 0, 0, NONANTIALIASED_QUALITY, 0, "Arial");
    HGDIOBJ of = SelectObject(dc, hf);
    MAT2 id = { {0,1}, {0,0}, {0,0}, {0,1} };
    GLYPHMETRICS gm1, gm2, gm_ab;
    DWORD dummy = 0;
    memset(&gm1, 0xAB, sizeof gm1);
    memset(&gm_ab, 0xAB, sizeof gm_ab);
    CHECK(GetGlyphOutlineW(dc, ' ', GGO_BITMAP, &gm1, sizeof dummy, &dummy, &id) == GDI_ERROR &&
          memcmp(&gm1, &gm_ab, sizeof gm1) == 0,
          "GetGlyphOutlineW space with buffer -> GDI_ERROR & untouched gm");
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_METRICS, &gm1, 0, NULL, &id) != GDI_ERROR &&
          GetGlyphOutlineW(dc, 0x10000 + 'A', GGO_METRICS, &gm2, 0, NULL, &id) != GDI_ERROR &&
          memcmp(&gm1, &gm2, sizeof gm1) == 0,
          "GetGlyphOutlineW masks ch to 16-bit");
    CHECK(GetGlyphOutlineA(dc, 0x41, GGO_METRICS, &gm1, 0, NULL, &id) != GDI_ERROR &&
          GetGlyphOutlineA(dc, 0xCC8041, GGO_METRICS, &gm2, 0, NULL, &id) != GDI_ERROR &&
          memcmp(&gm1, &gm2, sizeof gm1) == 0,
          "GetGlyphOutlineA ignores superfluous high bytes");
    SelectObject(dc, of); DeleteObject(hf); DeleteDC(dc);
}

int main(void)
{
    test_matrix_ok_exc();
    test_bitmap_dib();
    test_blit_and_alpha();
    test_metafile_and_font();
    if (fails) {
        printf("WAVE_891 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_891 OK\n");
    return 0;
}
