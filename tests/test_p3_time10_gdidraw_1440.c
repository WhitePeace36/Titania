/*
 * Regression test for P3 gdi_draw RF-1 sibling (src/gdi_draw.cpp) and TIME-10 sanity:
 *   - MM_LOMETRIC / negative-extent / scaled / LAYOUT_RTL / PS_INSIDEFRAME / GM_ADVANCED
 *     device-space shape_box normalization in Rectangle, Ellipse, RoundRect (Win11 26100 Q66).
 *   - Cross-API time zone consistency sanity (TIME-10 verified already fixed on cc5c4b3c4).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

static int g_fail = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fail++; \
    } \
} while (0)

#define W 160
#define H 160

struct bbox { int x0, y0, x1, y1, count; };

static struct bbox scan_nonwhite(const DWORD *bits)
{
    struct bbox b = { W, H, -1, -1, 0 };
    for (int y = 0; y < H; y++) {
        for (int x = 0; x < W; x++) {
            if ((bits[y * W + x] & 0x00FFFFFFu) != 0x00FFFFFFu) {
                if (x < b.x0) b.x0 = x;
                if (y < b.y0) b.y0 = y;
                if (x > b.x1) b.x1 = x;
                if (y > b.y1) b.y1 = y;
                b.count++;
            }
        }
    }
    return b;
}

static void clear_white(DWORD *bits)
{
    for (int i = 0; i < W * H; i++) bits[i] = 0x00FFFFFFu;
}

static HDC make_dib(HBITMAP *bm_out, DWORD **bits_out)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = W;
    bi.bmiHeader.biHeight = -H;   /* top-down */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    HDC dc = CreateCompatibleDC(NULL);
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    SelectObject(dc, bm);
    *bm_out = bm;
    *bits_out = (DWORD *)bits;
    return dc;
}

static void test_lometric_and_extents(void)
{
    HBITMAP bm = NULL;
    DWORD *bits = NULL;
    HDC dc = make_dib(&bm, &bits);
    CHECK(dc && bm && bits, "CreateDIBSection failed");
    if (!dc || !bm || !bits) return;

    HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
    HPEN black = (HPEN)GetStockObject(BLACK_PEN);
    SelectObject(dc, red);
    SelectObject(dc, black);

    /* 1. MM_LOMETRIC: Rectangle must match FillRect across all 4 corner orders (Win11 26100 Q66) */
    SetMapMode(dc, MM_LOMETRIC);
    const RECT cases[4] = {
        {  50, -100, 300, -250 },   /* normal */
        {  50, -250, 300, -100 },   /* y_up */
        { 300, -100,  50, -250 },   /* right_to_left */
        { 300, -250,  50, -100 },   /* both */
    };
    clear_white(bits);
    FillRect(dc, &cases[0], red);
    struct bbox ref = scan_nonwhite(bits);
    CHECK(ref.count > 0 && ref.x0 == 19 && ref.y0 == 38 && ref.x1 == 112,
          "MM_LOMETRIC FillRect ref=(%d,%d)-(%d,%d) cnt=%d", ref.x0, ref.y0, ref.x1, ref.y1, ref.count);

    for (int i = 0; i < 4; i++) {
        clear_white(bits);
        CHECK(Rectangle(dc, cases[i].left, cases[i].top, cases[i].right, cases[i].bottom),
              "MM_LOMETRIC Rectangle[%d] failed", i);
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.x0 == ref.x0 && b.y0 == ref.y0 && b.x1 == ref.x1 && b.y1 == ref.y1 && b.count == ref.count,
              "MM_LOMETRIC Rectangle[%d] got (%d,%d)-(%d,%d) cnt=%d, expected (%d,%d)-(%d,%d) cnt=%d",
              i, b.x0, b.y0, b.x1, b.y1, b.count, ref.x0, ref.y0, ref.x1, ref.y1, ref.count);
    }

    /* Empty logical and sub-pixel collapsed rects draw nothing in GM_COMPATIBLE */
    clear_white(bits);
    CHECK(Rectangle(dc, 50, -100, 50, -250), "empty Rectangle");
    CHECK(scan_nonwhite(bits).count == 0, "empty Rectangle drew pixels");
    clear_white(bits);
    CHECK(Rectangle(dc, 50, -100, 51, -250), "sub-pixel Rectangle");
    CHECK(scan_nonwhite(bits).count == 0, "sub-pixel collapsed Rectangle drew pixels");

    /* 1x1 device-pixel rect in MM_LOMETRIC matches FillRect (single pixel at 19,38) */
    RECT one = { 50, -100, 53, -103 };
    clear_white(bits); FillRect(dc, &one, red);
    struct bbox one_ref = scan_nonwhite(bits);
    clear_white(bits); CHECK(Rectangle(dc, one.left, one.top, one.right, one.bottom), "1x1 LOMETRIC Rectangle");
    struct bbox one_r = scan_nonwhite(bits);
    CHECK(one_ref.count == 1 && one_r.count == 1 && one_r.x0 == one_ref.x0 && one_r.y0 == one_ref.y0,
          "1x1 LOMETRIC Rectangle (%d,%d) cnt=%d vs FillRect (%d,%d) cnt=%d",
          one_r.x0, one_r.y0, one_r.count, one_ref.x0, one_ref.y0, one_ref.count);

    /* Ellipse in MM_LOMETRIC: all 4 orders identical, strictly inside ref box, empty draws nothing */
    DWORD *snap = (DWORD *)malloc(W * H * sizeof(DWORD));
    CHECK(snap != NULL, "malloc");
    for (int i = 0; i < 4; i++) {
        clear_white(bits);
        CHECK(Ellipse(dc, cases[i].left, cases[i].top, cases[i].right, cases[i].bottom),
              "MM_LOMETRIC Ellipse[%d]", i);
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.count > 0 && b.x0 == ref.x0 && b.y0 == ref.y0 && b.x1 == ref.x1 && b.y1 == ref.y1,
              "MM_LOMETRIC Ellipse[%d] got (%d,%d)-(%d,%d) cnt=%d, ref=(%d,%d)-(%d,%d)",
              i, b.x0, b.y0, b.x1, b.y1, b.count, ref.x0, ref.y0, ref.x1, ref.y1);
        if (i == 0) memcpy(snap, bits, W * H * sizeof(DWORD));
        else CHECK(memcmp(snap, bits, W * H * sizeof(DWORD)) == 0, "MM_LOMETRIC Ellipse[%d] pixels differ", i);
    }
    clear_white(bits);
    CHECK(Ellipse(dc, 50, -100, 50, -250), "empty Ellipse");
    CHECK(scan_nonwhite(bits).count == 0, "empty Ellipse drew pixels");

    /* RoundRect in MM_LOMETRIC: all 4 orders identical, strictly inside ref box, negative ew/eh identical */
    for (int i = 0; i < 4; i++) {
        clear_white(bits);
        CHECK(RoundRect(dc, cases[i].left, cases[i].top, cases[i].right, cases[i].bottom, 40, 40),
              "MM_LOMETRIC RoundRect[%d]", i);
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.count > 0 && b.x0 == ref.x0 && b.y0 == ref.y0 && b.x1 == ref.x1 && b.y1 == ref.y1,
              "MM_LOMETRIC RoundRect[%d] got (%d,%d)-(%d,%d) cnt=%d, ref=(%d,%d)-(%d,%d)",
              i, b.x0, b.y0, b.x1, b.y1, b.count, ref.x0, ref.y0, ref.x1, ref.y1);
        if (i == 0) memcpy(snap, bits, W * H * sizeof(DWORD));
        else CHECK(memcmp(snap, bits, W * H * sizeof(DWORD)) == 0, "MM_LOMETRIC RoundRect[%d] pixels differ", i);
    }
    clear_white(bits);
    CHECK(RoundRect(dc, 50, -100, 300, -250, -40, -40), "MM_LOMETRIC RoundRect neg ew/eh");
    CHECK(memcmp(snap, bits, W * H * sizeof(DWORD)) == 0, "MM_LOMETRIC RoundRect neg ew/eh differs");
    clear_white(bits);
    CHECK(RoundRect(dc, 50, -100, 300, -250, 0, 0), "MM_LOMETRIC RoundRect sharp");
    {
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.x0 == ref.x0 && b.y0 == ref.y0 && b.x1 == ref.x1 && b.y1 == ref.y1 && b.count == ref.count,
              "MM_LOMETRIC RoundRect(0,0) got (%d,%d)-(%d,%d) cnt=%d, expected (%d,%d)-(%d,%d) cnt=%d",
              b.x0, b.y0, b.x1, b.y1, b.count, ref.x0, ref.y0, ref.x1, ref.y1, ref.count);
    }
    clear_white(bits);
    CHECK(RoundRect(dc, 50, -100, 50, -250, 40, 40), "empty RoundRect");
    CHECK(scan_nonwhite(bits).count == 0, "empty RoundRect drew pixels");

    /* R2_XORPEN twice in MM_LOMETRIC restores bitmap completely */
    clear_white(bits);
    SetROP2(dc, R2_XORPEN);
    CHECK(Rectangle(dc, 50, -100, 300, -250) && Rectangle(dc, 50, -100, 300, -250), "XOR Rectangle");
    CHECK(scan_nonwhite(bits).count == 0, "XOR Rectangle twice left pixels");
    SetROP2(dc, R2_COPYPEN);

    /* 2. Exact Win11 26100 1024x768 MM_LOMETRIC ratios (RUN6-ANSWERS.md:93 -> 19,38-112,94, 5358 px) */
    SetMapMode(dc, MM_ANISOTROPIC);
    SetWindowExtEx(dc, 2709, 2030, NULL);
    SetViewportExtEx(dc, 1024, -768, NULL);
    clear_white(bits);
    FillRect(dc, &cases[0], red);
    struct bbox w11_fill = scan_nonwhite(bits);
    CHECK(w11_fill.x0 == 19 && w11_fill.y0 == 38 && w11_fill.x1 == 112 && w11_fill.y1 == 94 && w11_fill.count == 5358,
          "Win11 1024x768 FillRect got (%d,%d)-(%d,%d) cnt=%d",
          w11_fill.x0, w11_fill.y0, w11_fill.x1, w11_fill.y1, w11_fill.count);
    for (int i = 0; i < 4; i++) {
        clear_white(bits);
        CHECK(Rectangle(dc, cases[i].left, cases[i].top, cases[i].right, cases[i].bottom), "Win11 Rect[%d]", i);
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.x0 == 19 && b.y0 == 38 && b.x1 == 112 && b.y1 == 94 && b.count == 5358,
              "Win11 1024x768 Rectangle[%d] got (%d,%d)-(%d,%d) cnt=%d",
              i, b.x0, b.y0, b.x1, b.y1, b.count);
    }

    /* 3. Negative X and Y extents: right & bottom excluded in DEVICE space, NOT left & top */
    SetMapMode(dc, MM_ANISOTROPIC);
    SetWindowExtEx(dc, 1, 1, NULL);
    SetViewportExtEx(dc, -1, -1, NULL);
    clear_white(bits);
    CHECK(Rectangle(dc, -20, -30, -10, -15), "neg-ext Rectangle");
    {
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.x0 == 10 && b.y0 == 15 && b.x1 == 19 && b.y1 == 29 && b.count == 150,
              "neg-ext Rectangle got (%d,%d)-(%d,%d) cnt=%d, expected (10,15)-(19,29) cnt=150",
              b.x0, b.y0, b.x1, b.y1, b.count);
    }
    clear_white(bits);
    CHECK(Ellipse(dc, -20, -30, -10, -15), "neg-ext Ellipse");
    {
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.x0 == 10 && b.y0 == 15 && b.x1 == 19 && b.y1 == 29,
              "neg-ext Ellipse got (%d,%d)-(%d,%d), expected (10,15)-(19,29)", b.x0, b.y0, b.x1, b.y1);
    }
    clear_white(bits);
    CHECK(RoundRect(dc, -20, -30, -10, -15, 4, 4), "neg-ext RoundRect");
    {
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.x0 == 10 && b.y0 == 15 && b.x1 == 19 && b.y1 == 29,
              "neg-ext RoundRect got (%d,%d)-(%d,%d), expected (10,15)-(19,29)", b.x0, b.y0, b.x1, b.y1);
    }

    /* 4. Zoomed MM_ANISOTROPIC (10x): only 1 DEVICE pixel excluded, NOT 10 (1 logical unit) */
    SetWindowExtEx(dc, 1, 1, NULL);
    SetViewportExtEx(dc, 10, 10, NULL);
    clear_white(bits);
    CHECK(Rectangle(dc, 1, 2, 11, 12), "10x Rectangle");
    {
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.x0 == 10 && b.y0 == 20 && b.x1 == 109 && b.y1 == 119 && b.count == 10000,
              "10x Rectangle got (%d,%d)-(%d,%d) cnt=%d, expected (10,20)-(109,119) cnt=10000",
              b.x0, b.y0, b.x1, b.y1, b.count);
    }
    clear_white(bits);
    CHECK(Ellipse(dc, 1, 2, 11, 12), "10x Ellipse");
    {
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.x0 == 10 && b.y0 == 20 && b.x1 == 109 && b.y1 == 119,
              "10x Ellipse got (%d,%d)-(%d,%d), expected (10,20)-(109,119)", b.x0, b.y0, b.x1, b.y1);
    }

    /* 5. PS_INSIDEFRAME wide pen in MM_LOMETRIC stays inside device box (even when pen > box) */
    SetMapMode(dc, MM_LOMETRIC);
    HPEN wide_in = CreatePen(PS_INSIDEFRAME, 16, RGB(0, 0, 255));
    SelectObject(dc, wide_in);
    clear_white(bits);
    CHECK(Rectangle(dc, 50, -100, 300, -250), "PS_INSIDEFRAME LOMETRIC Rectangle");
    {
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.count > 0 && b.x0 >= ref.x0 && b.y0 >= ref.y0 && b.x1 <= ref.x1 && b.y1 <= ref.y1,
              "PS_INSIDEFRAME overflowed ref: got (%d,%d)-(%d,%d), ref=(%d,%d)-(%d,%d)",
              b.x0, b.y0, b.x1, b.y1, ref.x0, ref.y0, ref.x1, ref.y1);
    }
    SelectObject(dc, black);
    DeleteObject(wide_in);

    /* 6. LAYOUT_RTL: Rectangle matches FillRect */
    SetMapMode(dc, MM_TEXT);
    SetLayout(dc, LAYOUT_RTL);
    RECT rtl_rc = { 10, 20, 40, 50 };
    clear_white(bits); FillRect(dc, &rtl_rc, red);
    struct bbox rtl_ref = scan_nonwhite(bits);
    clear_white(bits); CHECK(Rectangle(dc, 10, 20, 40, 50), "RTL Rectangle");
    struct bbox rtl_r = scan_nonwhite(bits);
    CHECK(rtl_r.x0 == rtl_ref.x0 && rtl_r.y0 == rtl_ref.y0 && rtl_r.x1 == rtl_ref.x1 && rtl_r.y1 == rtl_ref.y1 && rtl_r.count == rtl_ref.count,
          "RTL Rectangle (%d,%d)-(%d,%d) cnt=%d vs FillRect (%d,%d)-(%d,%d) cnt=%d",
          rtl_r.x0, rtl_r.y0, rtl_r.x1, rtl_r.y1, rtl_r.count, rtl_ref.x0, rtl_ref.y0, rtl_ref.x1, rtl_ref.y1, rtl_ref.count);
    SetLayout(dc, 0);

    /* 7. GM_ADVANCED: right/bottom inclusive and world transform rotation preserved */
    SetGraphicsMode(dc, GM_ADVANCED);
    clear_white(bits);
    CHECK(Rectangle(dc, 10, 10, 40, 25), "GM_ADVANCED Rectangle");
    {
        struct bbox b = scan_nonwhite(bits);
        CHECK(b.x0 == 10 && b.y0 == 10 && b.x1 == 40 && b.y1 == 25 && b.count == 31 * 16,
              "GM_ADVANCED Rectangle got (%d,%d)-(%d,%d) cnt=%d, expected (10,10)-(40,25) cnt=%d",
              b.x0, b.y0, b.x1, b.y1, b.count, 31 * 16);
    }
    XFORM rot = { 0.0f, 1.0f, -1.0f, 0.0f, 100.0f, 0.0f };   /* 90 deg rotation: (x,y) -> (100-y, x) */
    CHECK(SetWorldTransform(dc, &rot), "SetWorldTransform");
    clear_white(bits);
    CHECK(Rectangle(dc, 10, 20, 30, 50), "GM_ADVANCED rotated Rectangle");
    {
        struct bbox b = scan_nonwhite(bits);
        /* (10,20)->(80,10), (30,50)->(50,30) => x in [50,80], y in [10,30] */
        CHECK(b.x0 == 50 && b.y0 == 10 && b.x1 == 80 && b.y1 == 30,
              "GM_ADVANCED rotated Rectangle got (%d,%d)-(%d,%d), expected (50,10)-(80,30)",
              b.x0, b.y0, b.x1, b.y1);
    }

    free(snap);
    DeleteObject(red);
    DeleteDC(dc);
    DeleteObject(bm);
}

/* Cross-API TZ consistency sanity (TIME-10 already fixed on cc5c4b3c4; live swap covered by test_zones_1440) */
static void test_tz_consistency(void)
{
    const volatile BYTE *page = (const volatile BYTE *)0x7FFE0000;
    LONG hi, lo;
    do { hi = *(const volatile LONG *)(page + 0x24); lo = *(const volatile LONG *)(page + 0x20); }
    while (hi != *(const volatile LONG *)(page + 0x28));
    LONGLONG bias100 = ((LONGLONG)hi << 32) | (DWORD)lo;
    LONG page_min = (LONG)((bias100 + (bias100 < 0 ? -300000000LL : 300000000LL)) / 600000000LL);

    TIME_ZONE_INFORMATION tz;
    memset(&tz, 0, sizeof tz);
    DWORD id = GetTimeZoneInformation(&tz);
    CHECK(id != TIME_ZONE_ID_INVALID, "GetTimeZoneInformation failed");
    LONG tz_min = tz.Bias + (id == TIME_ZONE_ID_DAYLIGHT ? tz.DaylightBias :
                             id == TIME_ZONE_ID_STANDARD ? tz.StandardBias : 0);
    CHECK(tz_min == page_min, "KUSER_SHARED_DATA bias %ld != GetTimeZoneInformation %ld", (long)page_min, (long)tz_min);

    FILETIME ft_utc, ft_loc;
    SYSTEMTIME st_loc;
    GetSystemTimeAsFileTime(&ft_utc);
    GetLocalTime(&st_loc);
    CHECK(FileTimeToLocalFileTime(&ft_utc, &ft_loc), "FileTimeToLocalFileTime failed");
    LONGLONG u64 = ((LONGLONG)ft_utc.dwHighDateTime << 32) | ft_utc.dwLowDateTime;
    LONGLONG l64 = ((LONGLONG)ft_loc.dwHighDateTime << 32) | ft_loc.dwLowDateTime;
    LONG ft_min = (LONG)((u64 - l64 + (u64 < l64 ? -300000000LL : 300000000LL)) / 600000000LL);
    CHECK(ft_min == tz_min, "FileTimeToLocalFileTime bias %ld != %ld", (long)ft_min, (long)tz_min);

    FILETIME st_ft;
    CHECK(SystemTimeToFileTime(&st_loc, &st_ft), "SystemTimeToFileTime failed");
    LONGLONG s64 = ((LONGLONG)st_ft.dwHighDateTime << 32) | st_ft.dwLowDateTime;
    LONG glt_min = (LONG)((u64 - s64 + (u64 < s64 ? -300000000LL : 300000000LL)) / 600000000LL);
    CHECK(glt_min == tz_min, "GetLocalTime bias %ld != %ld", (long)glt_min, (long)tz_min);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_lometric_and_extents();
    test_tz_consistency();
    if (!g_fail) printf("TEST_P3_TIME10_GDIDRAW_1440 OK\n");
    return g_fail != 0;
}
