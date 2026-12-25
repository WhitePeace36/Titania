/*
 * P2 OWN-4 GDI parity regression test (src/gdi.cpp, src/gdi_blit.cpp, src/gdi_draw.cpp).
 *
 * Every assertion is backed by raw Windows 11 26100 recordings (own-tests/classified.tsv,
 * run5/run6, and p33 sweep298):
 *   1. gdi:612 — CreateDIBSection with overflowing dimensions leaves LastError untouched.
 *   2. wave_1049:48 — CreateDIBSection accepts biSize=125 (32bpp and 8bpp 256-color),
 *      CreateDIBPatternBrushPt preserves bits offset for biSize=125 + 256-color palette,
 *      biSize=39 and biSize=999 fail without touching LastError.
 *   3. wave_951:122 + sweep298 — GetObjectW/A treat cb as unsigned (-1/-100 return full
 *      struct sizes: 356/260 for font W/A, sizeof(LOGBRUSH/LOGPEN/BITMAP/DIBSECTION/WORD)),
 *      cb=0 with non-NULL buffer returns 0 and writes nothing, GetObjectA(font, 92) returns 60.
 *   4. gdi:452 + sweep298 — StretchBlt with dst/src width or height >= 0x7FFFFFF fails
 *      (FALSE, LastError untouched, nothing drawn); <= 0x4000000 succeeds; BitBlt/PatBlt
 *      with 0x7FFFFFFF continue to succeed and draw.
 *   5. gdi:789 + sweep298 — LineTo with start or end coord magnitude >= 0x7FFFFFF fails
 *      (FALSE, nothing drawn, current position unchanged, x64 sets ERROR_INVALID_PARAMETER,
 *      x86 keeps LastError); <= 0x4000000 succeeds and draws (diagonal -0x4000000..+0x4000000
 *      returns TRUE, updates position, draws nothing).
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)
#define SENTINEL 0xDEADBEEFu

static DWORD *make_dib32(HDC *dc_out, HBITMAP *bm_out, int w, int h)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB } };
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    HDC dc = CreateCompatibleDC(NULL);
    SelectObject(dc, bm);
    *dc_out = dc;
    *bm_out = bm;
    return (DWORD *)bits;
}

static void fill32(DWORD *p, int n, DWORD v)
{
    for (int i = 0; i < n; i++) p[i] = v;
}

static int count_changed(const DWORD *p, int n, DWORD bg)
{
    int c = 0;
    for (int i = 0; i < n; i++) if ((p[i] & 0xFFFFFFu) != (bg & 0xFFFFFFu)) c++;
    return c;
}

/* ---- 1. CreateDIBSection overflow keeps LastError (gdi:612) ---- */
static void test_dib_overflow_gle(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 0x7FFFFFFF, 4, 1, 32, BI_RGB } };
    void *bits = (void *)1;

    SetLastError(SENTINEL);
    HBITMAP b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(b == NULL && bits == NULL && GetLastError() == SENTINEL,
          "CreateDIBSection(0x7FFFFFFFx4) b=%p bits=%p gle=%#lx", (void *)b, bits, (unsigned long)GetLastError());

    bi.bmiHeader.biWidth = 70000;
    bi.bmiHeader.biHeight = 70000;
    bits = (void *)1;
    SetLastError(SENTINEL);
    b = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(b == NULL && bits == NULL && GetLastError() == SENTINEL,
          "CreateDIBSection(70000x70000) b=%p bits=%p gle=%#lx", (void *)b, bits, (unsigned long)GetLastError());

    DeleteDC(dc);
}

/* ---- 2. CreateDIBSection biSize=125 accepted, 39/999 rejected (wave_1049:48) ---- */
static void test_dib_bisize(void)
{
    BYTE buf32[sizeof(BITMAPV5HEADER) + 32];
    memset(buf32, 0, sizeof(buf32));
    BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)buf32;
    h->biWidth = 4; h->biHeight = -4; h->biPlanes = 1; h->biBitCount = 32;

    /* 32bpp biSize = 125 succeeds */
    void *bits = NULL;
    h->biSize = 125;
    HBITMAP b = CreateDIBSection(NULL, (BITMAPINFO *)buf32, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(b != NULL && bits != NULL, "CreateDIBSection 32bpp biSize=125 failed gle=%lu", (unsigned long)GetLastError());
    if (b) DeleteObject(b);

    /* 8bpp 256-color biSize = 125 (exceeds 124 + 256*4 = 1148 bytes!) succeeds and uses palette */
    BYTE buf8[125 + 256 * 4 + 16];
    memset(buf8, 0, sizeof(buf8));
    BITMAPINFOHEADER *h8 = (BITMAPINFOHEADER *)buf8;
    h8->biSize = 125; h8->biWidth = 4; h8->biHeight = -4; h8->biPlanes = 1; h8->biBitCount = 8;
    RGBQUAD *pal = (RGBQUAD *)(buf8 + 125);
    pal[0].rgbRed = 0x10; pal[0].rgbGreen = 0x20; pal[0].rgbBlue = 0x30;
    pal[255].rgbRed = 0xAA; pal[255].rgbGreen = 0xBB; pal[255].rgbBlue = 0xCC;
    BYTE *bits8 = NULL;
    HBITMAP b8 = CreateDIBSection(NULL, (BITMAPINFO *)buf8, DIB_RGB_COLORS, (void **)&bits8, NULL, 0);
    CHECK(b8 != NULL && bits8 != NULL, "CreateDIBSection 8bpp 256-col biSize=125 failed");
    if (b8 && bits8) {
        bits8[0] = 255;
        HDC dc = CreateCompatibleDC(NULL);
        HGDIOBJ old = SelectObject(dc, b8);
        COLORREF c = GetPixel(dc, 0, 0);
        CHECK(c == RGB(0xAA, 0xBB, 0xCC), "8bpp biSize=125 pal[255] got=%#lx", (unsigned long)c);
        SelectObject(dc, old);
        DeleteDC(dc);
        DeleteObject(b8);
    }

    /* CreateDIBPatternBrushPt with biSize=125 + 256-color palette preserves pixel offset */
    memset(buf8 + 125 + 256 * 4, 255, 16);
    HBRUSH br = CreateDIBPatternBrushPt(buf8, DIB_RGB_COLORS);
    CHECK(br != NULL, "CreateDIBPatternBrushPt 8bpp biSize=125 failed");
    if (br) {
        HDC d; HBITMAP db;
        DWORD *dp = make_dib32(&d, &db, 4, 4);
        fill32(dp, 16, 0);
        HGDIOBJ oldb = SelectObject(d, br);
        CHECK(PatBlt(d, 0, 0, 4, 4, PATCOPY) && (dp[0] & 0xFFFFFFu) == 0xAABBCCu,
              "CreateDIBPatternBrushPt biSize=125 px=%#lx", (unsigned long)dp[0]);
        SelectObject(d, oldb);
        DeleteDC(d); DeleteObject(db); DeleteObject(br);
    }

    /* biSize = 39 and 999 fail without touching LastError */
    static const DWORD bad[] = { 39, 999 };
    for (int i = 0; i < 2; i++) {
        h->biSize = bad[i];
        bits = (void *)1;
        SetLastError(SENTINEL);
        b = CreateDIBSection(NULL, (BITMAPINFO *)buf32, DIB_RGB_COLORS, &bits, NULL, 0);
        CHECK(b == NULL && bits == NULL && GetLastError() == SENTINEL,
              "CreateDIBSection biSize=%lu b=%p gle=%#lx", (unsigned long)bad[i], (void *)b, (unsigned long)GetLastError());
    }
}

/* ---- 3. GetObjectW/A unsigned cb and GetObjectA(font, 92) (wave_951:122, sweep298) ---- */
static void test_get_object_sizes(void)
{
    HFONT hf = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    HBRUSH hb = (HBRUSH)GetStockObject(WHITE_BRUSH);
    HPEN hp = (HPEN)GetStockObject(BLACK_PEN);
    HPALETTE hpal = (HPALETTE)GetStockObject(DEFAULT_PALETTE);
    HBITMAP hbm = CreateBitmap(4, 4, 1, 32, NULL);
    HDC ddc; HBITMAP hdib;
    make_dib32(&ddc, &hdib, 4, 4);

    BYTE buf[512];
    int r;

    memset(buf, 0xA5, sizeof(buf));
    SetLastError(SENTINEL);
    r = GetObjectW(hf, -1, buf);
    CHECK(r == 356 && GetLastError() == SENTINEL && buf[356] == 0xA5,
          "GetObjectW(font, -1) r=%d gle=%#lx guard=%#x", r, (unsigned long)GetLastError(), buf[356]);

    memset(buf, 0xA5, sizeof(buf));
    SetLastError(SENTINEL);
    r = GetObjectA(hf, -1, buf);
    CHECK(r == 260 && GetLastError() == SENTINEL && buf[260] == 0xA5,
          "GetObjectA(font, -1) r=%d gle=%#lx guard=%#x", r, (unsigned long)GetLastError(), buf[260]);

    memset(buf, 0xA5, sizeof(buf));
    CHECK(GetObjectW(hf, -100, buf) == 356, "GetObjectW(font, -100)");
    CHECK(GetObjectA(hf, -100, buf) == 260, "GetObjectA(font, -100)");

    memset(buf, 0xA5, sizeof(buf));
    CHECK(GetObjectW(hb, -1, buf) == (int)sizeof(LOGBRUSH) && buf[sizeof(LOGBRUSH)] == 0xA5,
          "GetObjectW(brush, -1)");
    CHECK(GetObjectW(hp, -1, buf) == (int)sizeof(LOGPEN), "GetObjectW(pen, -1)");
    CHECK(GetObjectW(hpal, -1, buf) == (int)sizeof(WORD), "GetObjectW(pal, -1)");
    CHECK(GetObjectW(hbm, -1, buf) == (int)sizeof(BITMAP), "GetObjectW(ddb, -1)");
    CHECK(GetObjectW(hdib, -1, buf) == (int)sizeof(DIBSECTION), "GetObjectW(dib, -1)");

    /* cb=0 with non-NULL buffer returns 0 and writes nothing */
    memset(buf, 0xA5, sizeof(buf));
    CHECK(GetObjectW(hf, 0, buf) == 0 && buf[0] == 0xA5, "GetObjectW(font, 0, buf)");
    CHECK(GetObjectA(hf, 0, buf) == 0 && buf[0] == 0xA5, "GetObjectA(font, 0, buf)");

    /* sweep298 values.GetObjectA.*.size_92: 92 returns 60, 91 returns 91, 93 returns 93 */
    memset(buf, 0xA5, sizeof(buf));
    SetLastError(SENTINEL);
    r = GetObjectA(hf, 92, buf);
    CHECK(r == 60 && GetLastError() == SENTINEL && buf[60] == 0xA5,
          "GetObjectA(font, 92) r=%d gle=%#lx guard=%#x", r, (unsigned long)GetLastError(), buf[60]);
    CHECK(GetObjectA(hf, 91, buf) == 91, "GetObjectA(font, 91)");
    CHECK(GetObjectA(hf, 93, buf) == 93, "GetObjectA(font, 93)");
    CHECK(GetObjectA(hf, 256, buf) == 256, "GetObjectA(font, 256)");
    CHECK(GetObjectA(hf, 261, buf) == 260, "GetObjectA(font, 261)");

    DeleteDC(ddc); DeleteObject(hdib); DeleteObject(hbm);
}

/* ---- 4. StretchBlt huge dimensions >= 0x7FFFFFF fail (gdi:452, sweep298) ---- */
static void test_stretchblt_huge(void)
{
    HDC d, s; HBITMAP db, sb;
    DWORD *dp = make_dib32(&d, &db, 16, 16);
    DWORD *sp = make_dib32(&s, &sb, 8, 8);
    fill32(sp, 64, 0x00FF0000u);

    /* >= 0x7FFFFFF fails, keeps LastError, draws nothing */
    static const struct { int dw, dh, sw, sh; const char *tag; } fail_cases[] = {
        { 0x40000000, 0x40000000, 8, 8, "both 0x40000000" },
        { 0x7FFFFFF,  0x7FFFFFF,  8, 8, "both 0x7FFFFFF" },
        { 0x7FFFFFF,  8,          8, 8, "width 0x7FFFFFF" },
        { 8,          0x7FFFFFF,  8, 8, "height 0x7FFFFFF" },
        { -0x7FFFFFF, 8,          8, 8, "neg width -0x7FFFFFF" },
        { 8,          8,          0x7FFFFFF, 8, "src width 0x7FFFFFF" },
        { 8,          8,          8, 0x7FFFFFF, "src height 0x7FFFFFF" },
    };
    for (int i = 0; i < (int)(sizeof(fail_cases) / sizeof(fail_cases[0])); i++) {
        fill32(dp, 256, 0x00123456u);
        SetLastError(SENTINEL);
        BOOL ok = StretchBlt(d, 0, 0, fail_cases[i].dw, fail_cases[i].dh,
                             s, 0, 0, fail_cases[i].sw, fail_cases[i].sh, SRCCOPY);
        CHECK(!ok && GetLastError() == SENTINEL && count_changed(dp, 256, 0x123456u) == 0,
              "StretchBlt %s ok=%d gle=%#lx changed=%d",
              fail_cases[i].tag, ok, (unsigned long)GetLastError(), count_changed(dp, 256, 0x123456u));
    }

    /* <= 0x4000000 returns TRUE; 0x7FFF draws; BitBlt/PatBlt 0x7FFFFFFF draw */
    SetLastError(SENTINEL);
    CHECK(StretchBlt(d, 0, 0, 0x4000000, 0x4000000, s, 0, 0, 8, 8, SRCCOPY) && GetLastError() == SENTINEL,
          "StretchBlt 0x4000000 should succeed");

    fill32(dp, 256, 0x00123456u);
    CHECK(StretchBlt(d, 0, 0, 0x7FFF, 0x7FFF, s, 0, 0, 8, 8, SRCCOPY) && (dp[0] & 0xFFFFFFu) == 0xFF0000u,
          "StretchBlt 0x7FFF should draw");

    fill32(dp, 256, 0);
    SelectObject(d, GetStockObject(WHITE_BRUSH));
    CHECK(PatBlt(d, -1000000, -1000000, 0x7FFFFFFF, 0x7FFFFFFF, PATCOPY) && (dp[255] & 0xFFFFFFu) == 0xFFFFFFu,
          "PatBlt 0x7FFFFFFF should draw");
    CHECK(BitBlt(d, 0, 0, 0x7FFFFFFF, 0x7FFFFFFF, s, 0, 0, SRCCOPY) && (dp[0] & 0xFFFFFFu) == 0xFF0000u,
          "BitBlt 0x7FFFFFFF should draw");

    DeleteDC(d); DeleteDC(s); DeleteObject(db); DeleteObject(sb);
}

/* ---- 5. LineTo huge coordinates >= 0x7FFFFFF fail (gdi:789, sweep298) ---- */
static void test_lineto_huge(void)
{
    HDC dc; HBITMAP bm;
    DWORD *p = make_dib32(&dc, &bm, 32, 32);
    SelectObject(dc, GetStockObject(BLACK_PEN));
    const DWORD want_err = (sizeof(void *) == 8) ? ERROR_INVALID_PARAMETER : SENTINEL;

    static const struct { int sx, sy, ex, ey; const char *tag; } fail_cases[] = {
        { 0, 5, 0x3FFFFFFF, 5, "right 0x3FFFFFFF" },
        { 0, 5, 0x7FFFFFF,  5, "right 0x7FFFFFF" },
        { 0, 5, -0x7FFFFFF, 5, "left -0x7FFFFFF" },
        { 5, 0, 5, 0x7FFFFFF,  "down 0x7FFFFFF" },
        { -0x3FFFFFFF, -0x3FFFFFFF, 0x3FFFFFFF, 0x3FFFFFFF, "diag 0x3FFFFFFF" },
        { -0x7FFFFFF,  -0x7FFFFFF,  0x7FFFFFF,  0x7FFFFFF,  "diag 0x7FFFFFF" },
        { 0x7FFFFFF,   5,           0,          5,          "start 0x7FFFFFF -> 0" },
        { 0x3FFFFFF0,  20,          -0x3FFFFFF0, 20,        "start 0x3FFFFFF0 -> -0x3FFFFFF0" },
    };
    for (int i = 0; i < (int)(sizeof(fail_cases) / sizeof(fail_cases[0])); i++) {
        fill32(p, 1024, 0x00FFFFFFu);
        MoveToEx(dc, fail_cases[i].sx, fail_cases[i].sy, NULL);
        SetLastError(SENTINEL);
        BOOL ok = LineTo(dc, fail_cases[i].ex, fail_cases[i].ey);
        DWORD gle = GetLastError();
        POINT pos = { 0, 0 };
        GetCurrentPositionEx(dc, &pos);
        CHECK(!ok && gle == want_err &&
              pos.x == fail_cases[i].sx && pos.y == fail_cases[i].sy &&
              count_changed(p, 1024, 0xFFFFFFu) == 0,
              "LineTo %s ok=%d gle=%#lx pos=(%ld,%ld) changed=%d",
              fail_cases[i].tag, ok, (unsigned long)gle,
              (long)pos.x, (long)pos.y, count_changed(p, 1024, 0xFFFFFFu));
    }

    /* Valid <= 0x4000000: right draws and updates position */
    fill32(p, 1024, 0x00FFFFFFu);
    MoveToEx(dc, 0, 5, NULL);
    SetLastError(SENTINEL);
    POINT pos = { 0, 0 };
    CHECK(LineTo(dc, 0x4000000, 5) && GetLastError() == SENTINEL &&
          GetCurrentPositionEx(dc, &pos) && pos.x == 0x4000000 && pos.y == 5 &&
          (p[5 * 32 + 0] & 0xFFFFFFu) == 0 && (p[5 * 32 + 31] & 0xFFFFFFu) == 0,
          "LineTo right 0x4000000");

    /* Diagonal -0x3FFFFFF -> +0x3FFFFFF draws */
    fill32(p, 1024, 0x00FFFFFFu);
    MoveToEx(dc, -0x3FFFFFF, -0x3FFFFFF, NULL);
    SetLastError(SENTINEL);
    CHECK(LineTo(dc, 0x3FFFFFF, 0x3FFFFFF) && GetLastError() == SENTINEL &&
          GetCurrentPositionEx(dc, &pos) && pos.x == 0x3FFFFFF && pos.y == 0x3FFFFFF &&
          (p[10 * 32 + 10] & 0xFFFFFFu) == 0 && (p[20 * 32 + 20] & 0xFFFFFFu) == 0,
          "LineTo diag 0x3FFFFFF");

    /* Diagonal -0x4000000 -> +0x4000000 (delta 0x8000000): TRUE, updates pos, draws nothing (sweep298) */
    fill32(p, 1024, 0x00FFFFFFu);
    MoveToEx(dc, -0x4000000, -0x4000000, NULL);
    SetLastError(SENTINEL);
    CHECK(LineTo(dc, 0x4000000, 0x4000000) && GetLastError() == SENTINEL &&
          GetCurrentPositionEx(dc, &pos) && pos.x == 0x4000000 && pos.y == 0x4000000 &&
          count_changed(p, 1024, 0xFFFFFFu) == 0,
          "LineTo diag 0x4000000 changed=%d", count_changed(p, 1024, 0xFFFFFFu));

    DeleteDC(dc); DeleteObject(bm);
}

int main(void)
{
    test_dib_overflow_gle();
    test_dib_bisize();
    test_get_object_sizes();
    test_stretchblt_huge();
    test_lineto_huge();
    if (g_fail) {
        printf("TEST_P2_OWN4_GDI_1440 FAIL (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_P2_OWN4_GDI_1440 OK (%d checks)\n", g_pass);
    return 0;
}
