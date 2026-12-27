/* Regression tests for Hunt-9 Wave 3 Batch 3A:
 *   H9G-10: BitBlt & StretchBlt LAYOUT_RTL (+1.0 adjustment & mirroring) and Y-up (MM_ANISOTROPIC/MM_LOMETRIC) source DCs
 *   H9G-12: GetTextExtentPoint32A / GetTextExtentExPointA embedded NULs + bad/RO fit/dx, TabbedTextOutW negative-origin tab stops,
 *           ExtCreateRegion / DrawText / GetTabbedTextExtentW huge-count & probe safety
 *   H9G-11: Concurrent GDI BitBlt + ExtTextOutW missing-glyph Unicode fallback (no deadlock / starvation)
 *   H9A-7:  GDI coordinate rounding (rnd) across positive/negative fractional scales
 *   H9A-13: User32/Input/XInput/GDI fast-path sanity (IsGUIThread, GetLastInputInfo, GetPhysicalCursorPos, GetKeyboardLayout,
 *           ToUnicodeEx, SetCursor, ShowCursor, IsChild, GetAncestor, GetWindow, XInputGetCapabilities, SetTextAlign,
 *           SetStretchBltMode, GetViewportExtEx, WindowFromDC, GetTextMetricsW, ExtTextOutW, DeleteObject)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_h9_av_jb;
static volatile int g_h9_av_armed = 0;
static volatile DWORD g_h9_av_code = 0;
static LONG CALLBACK h9_av_veh(EXCEPTION_POINTERS *e)
{
    if (!g_h9_av_armed || e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_h9_av_armed = 0;
    g_h9_av_code = e->ExceptionRecord->ExceptionCode;
    longjmp(g_h9_av_jb, 1);
}

static HBITMAP make_dib32(HDC dc, int w, int h, DWORD **out_bits)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h; /* top-down */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (out_bits) *out_bits = (DWORD *)bits;
    return bmp;
}

/* H9G-10: BitBlt & StretchBlt with LAYOUT_RTL and Y-up source DCs */
static void test_h9g10_blt_rtl_yup(void)
{
    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    DWORD *sb = NULL, *db = NULL;
    HBITMAP sbmp = make_dib32(sdc, 16, 16, &sb);
    HBITMAP dbmp = make_dib32(ddc, 16, 16, &db);
    CHECK(sdc && ddc && sbmp && dbmp && sb && db, "H9G-10 setup failed");
    if (!sb || !db) return;
    HGDIOBJ so = SelectObject(sdc, sbmp);
    HGDIOBJ do_ = SelectObject(ddc, dbmp);

    /* Distinct per-pixel color: 0x00 (y*16+1) (x*16+1) 0x55 so any 1px shift or wrong flip is caught immediately */
    for (int y = 0; y < 16; y++)
        for (int x = 0; x < 16; x++)
            sb[y * 16 + x] = (DWORD)((((y * 16 + 1) & 0xFF) << 16) | (((x * 16 + 1) & 0xFF) << 8) | 0x55u);

    /* 1. StretchBlt from LAYOUT_RTL source DC to LTR dest DC: logical [0,8) = device [15..8] mirrored */
    SetMapMode(sdc, MM_TEXT);
    SetViewportOrgEx(sdc, 0, 0, NULL);
    SetLayout(sdc, LAYOUT_RTL);
    SetLayout(ddc, 0);
    memset(db, 0, 16 * 16 * 4);
    CHECK(StretchBlt(ddc, 0, 0, 8, 8, sdc, 0, 0, 8, 8, SRCCOPY), "StretchBlt LAYOUT_RTL failed");
    for (int y = 0; y < 8; y++) {
        for (int x = 0; x < 8; x++) {
            DWORD want = sb[y * 16 + (15 - x)] & 0xFFFFFFu;
            DWORD got = db[y * 16 + x] & 0xFFFFFFu;
            if (got != want) {
                CHECK(0, "StretchBlt LAYOUT_RTL (%d,%d): got 0x%06lx want 0x%06lx", x, y, (unsigned long)got, (unsigned long)want);
                y = 8;
                break;
            }
        }
    }

    /* 2. StretchBlt 2x scale from LAYOUT_RTL source DC: logical [0,4) -> [0,8) */
    memset(db, 0, 16 * 16 * 4);
    CHECK(StretchBlt(ddc, 0, 0, 8, 8, sdc, 0, 0, 4, 4, SRCCOPY), "StretchBlt 2x LAYOUT_RTL failed");
    CHECK((db[0 * 16 + 0] & 0xFFFFFFu) == (sb[0 * 16 + 15] & 0xFFFFFFu),
          "StretchBlt 2x LAYOUT_RTL (0,0): got 0x%06lx want 0x%06lx",
          (unsigned long)(db[0] & 0xFFFFFFu), (unsigned long)(sb[15] & 0xFFFFFFu));
    CHECK((db[0 * 16 + 6] & 0xFFFFFFu) == (sb[0 * 16 + 12] & 0xFFFFFFu),
          "StretchBlt 2x LAYOUT_RTL (6,0): got 0x%06lx want 0x%06lx",
          (unsigned long)(db[6] & 0xFFFFFFu), (unsigned long)(sb[12] & 0xFFFFFFu));

    /* 3. BitBlt from LAYOUT_RTL source DC to LTR dest DC: logical [0,8) = device [15..8] mirrored */
    memset(db, 0, 16 * 16 * 4);
    CHECK(BitBlt(ddc, 0, 0, 8, 8, sdc, 0, 0, SRCCOPY), "BitBlt LAYOUT_RTL->LTR failed");
    for (int y = 0; y < 8; y++) {
        for (int x = 0; x < 8; x++) {
            DWORD want = sb[y * 16 + (15 - x)] & 0xFFFFFFu;
            DWORD got = db[y * 16 + x] & 0xFFFFFFu;
            if (got != want) {
                CHECK(0, "BitBlt LAYOUT_RTL->LTR (%d,%d): got 0x%06lx want 0x%06lx", x, y, (unsigned long)got, (unsigned long)want);
                y = 8;
                break;
            }
        }
    }

    /* 4. BitBlt from LAYOUT_RTL source DC to LAYOUT_RTL dest DC: unmirrored in device [8..15] */
    SetLayout(ddc, LAYOUT_RTL);
    memset(db, 0, 16 * 16 * 4);
    CHECK(BitBlt(ddc, 0, 0, 8, 8, sdc, 0, 0, SRCCOPY), "BitBlt LAYOUT_RTL->RTL failed");
    CHECK((db[0 * 16 + 15] & 0xFFFFFFu) == (sb[0 * 16 + 15] & 0xFFFFFFu) &&
          (db[0 * 16 + 8] & 0xFFFFFFu) == (sb[0 * 16 + 8] & 0xFFFFFFu),
          "BitBlt LAYOUT_RTL->RTL wrong: d15=0x%06lx s15=0x%06lx d8=0x%06lx s8=0x%06lx",
          (unsigned long)(db[15] & 0xFFFFFFu), (unsigned long)(sb[15] & 0xFFFFFFu),
          (unsigned long)(db[8] & 0xFFFFFFu), (unsigned long)(sb[8] & 0xFFFFFFu));

    /* 5. BitBlt from Y-up MM_ANISOTROPIC (vp_ext.cy = -1, vp_org.y = 16): logical (0,0) -> device y=16, going up into [8..15] */
    SetLayout(ddc, 0);
    SetLayout(sdc, 0);
    SetMapMode(sdc, MM_ANISOTROPIC);
    SetWindowExtEx(sdc, 1, 1, NULL);
    SetViewportExtEx(sdc, 1, -1, NULL);
    SetViewportOrgEx(sdc, 0, 16, NULL);
    memset(db, 0, 16 * 16 * 4);
    CHECK(BitBlt(ddc, 0, 0, 8, 8, sdc, 0, 0, SRCCOPY), "BitBlt Y-up ANISOTROPIC failed");
    for (int y = 0; y < 8; y++) {
        for (int x = 0; x < 8; x++) {
            DWORD want = sb[(15 - y) * 16 + x] & 0xFFFFFFu;
            DWORD got = db[y * 16 + x] & 0xFFFFFFu;
            if (got != want) {
                CHECK(0, "BitBlt Y-up ANISOTROPIC (%d,%d): got 0x%06lx want 0x%06lx", x, y, (unsigned long)got, (unsigned long)want);
                y = 8;
                break;
            }
        }
    }

    /* 6. BitBlt from MM_LOMETRIC Y-up source DC with vp_org (0, 16): bottom-left quadrant */
    SetMapMode(sdc, MM_LOMETRIC);
    SetViewportOrgEx(sdc, 0, 16, NULL);
    memset(db, 0, 16 * 16 * 4);
    CHECK(BitBlt(ddc, 0, 0, 8, 8, sdc, 0, 0, SRCCOPY), "BitBlt MM_LOMETRIC failed");
    CHECK((db[0 * 16 + 0] & 0xFFFFFFu) == (sb[15 * 16 + 0] & 0xFFFFFFu) &&
          (db[7 * 16 + 7] & 0xFFFFFFu) == (sb[8 * 16 + 7] & 0xFFFFFFu),
          "BitBlt MM_LOMETRIC wrong: (0,0)=0x%06lx want 0x%06lx, (7,7)=0x%06lx want 0x%06lx",
          (unsigned long)(db[0] & 0xFFFFFFu), (unsigned long)(sb[15 * 16] & 0xFFFFFFu),
          (unsigned long)(db[7 * 16 + 7] & 0xFFFFFFu), (unsigned long)(sb[8 * 16 + 7] & 0xFFFFFFu));

    /* 7. 32bpp BI_BITFIELDS DIB with unusual alpha mask (0x0F000000) must NOT take raw fast-blt memcpy */
    {
        BITMAPV4HEADER v4;
        memset(&v4, 0, sizeof v4);
        v4.bV4Size = sizeof v4;
        v4.bV4Width = 4;
        v4.bV4Height = -4;
        v4.bV4Planes = 1;
        v4.bV4BitCount = 32;
        v4.bV4V4Compression = BI_BITFIELDS;
        v4.bV4RedMask = 0x00FF0000u;
        v4.bV4GreenMask = 0x0000FF00u;
        v4.bV4BlueMask = 0x000000FFu;
        v4.bV4AlphaMask = 0x0F000000u;
        void *abits = NULL;
        HDC adc = CreateCompatibleDC(NULL);
        HBITMAP abmp = CreateDIBSection(adc, (const BITMAPINFO *)&v4, DIB_RGB_COLORS, &abits, NULL, 0);
        CHECK(adc && abmp && abits, "BI_BITFIELDS unusual alpha DIB setup failed");
        if (adc && abmp && abits) {
            HGDIOBJ oa = SelectObject(adc, abmp);
            DWORD *ap = (DWORD *)abits;
            for (int i = 0; i < 16; i++) ap[i] = 0x0F112233u;
            memset(db, 0, 16 * 16 * 4);
            CHECK(BitBlt(ddc, 0, 0, 4, 4, adc, 0, 0, SRCCOPY), "BitBlt custom-alpha->BGRA failed");
            CHECK(db[0] == 0xFF112233u, "BitBlt custom-alpha->BGRA raw-copied instead of scaling alpha: got 0x%08lx want 0xFF112233",
                  (unsigned long)db[0]);
            for (int i = 0; i < 16; i++) db[i] = 0xFF445566u;
            memset(ap, 0, 16 * 4);
            CHECK(BitBlt(adc, 0, 0, 4, 4, ddc, 0, 0, SRCCOPY), "BitBlt BGRA->custom-alpha failed");
            CHECK(ap[0] == 0x0F445566u, "BitBlt BGRA->custom-alpha raw-copied instead of packing alpha: got 0x%08lx want 0x0F445566",
                  (unsigned long)ap[0]);
            SelectObject(adc, oa);
            DeleteObject(abmp);
            DeleteDC(adc);
        }
    }

    SelectObject(sdc, so); DeleteObject(sbmp); DeleteDC(sdc);
    SelectObject(ddc, do_); DeleteObject(dbmp); DeleteDC(ddc);
}

/* H9G-12: GetTextExtentPoint32A/ExA embedded NUL + probes, TabbedTextOutW negative-origin tab stops, ExtCreateRegion */
static void test_h9g12_text_region(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 256, 64);
    HGDIOBJ ob = SelectObject(dc, bmp);
    HFONT f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                          DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                          DEFAULT_QUALITY, DEFAULT_PITCH, L"Arial");
    HGDIOBJ of = f ? SelectObject(dc, f) : NULL;

    /* 1. Embedded NUL in GetTextExtentPoint32A & GetTextExtentExPointA */
    const char s_nul[5] = { 'A', '\0', 'W', 'W', 'W' };
    const WCHAR w_nul[5] = { L'A', 0, L'W', L'W', L'W' };
    SIZE sz_a1 = { 0, 0 }, sz_a5 = { 0, 0 }, sz_w5 = { 0, 0 };
    CHECK(GetTextExtentPoint32A(dc, s_nul, 1, &sz_a1), "GetTextExtentPoint32A len 1 failed");
    CHECK(GetTextExtentPoint32A(dc, s_nul, 5, &sz_a5), "GetTextExtentPoint32A embedded NUL failed");
    CHECK(GetTextExtentPoint32W(dc, w_nul, 5, &sz_w5), "GetTextExtentPoint32W embedded NUL failed");
    CHECK(sz_a5.cx == sz_w5.cx && sz_a5.cx > sz_a1.cx,
          "GetTextExtentPoint32A truncated at NUL: a5=%ld w5=%ld a1=%ld",
          (long)sz_a5.cx, (long)sz_w5.cx, (long)sz_a1.cx);

    int fit_a = 0, fit_w = 0;
    int dx_a[5] = { 0 }, dx_w[5] = { 0 };
    SIZE ex_a = { 0, 0 }, ex_w = { 0, 0 };
    CHECK(GetTextExtentExPointA(dc, s_nul, 5, 10000, &fit_a, dx_a, &ex_a), "GetTextExtentExPointA embedded NUL failed");
    CHECK(GetTextExtentExPointW(dc, w_nul, 5, 10000, &fit_w, dx_w, &ex_w), "GetTextExtentExPointW embedded NUL failed");
    CHECK(ex_a.cx == ex_w.cx && fit_a == 5 && fit_w == 5 && dx_a[4] == dx_w[4] && dx_a[4] > dx_a[0],
          "GetTextExtentExPointA embedded NUL mismatch: ex=%ld/%ld fit=%d/%d dx4=%d/%d dx0=%d",
          (long)ex_a.cx, (long)ex_w.cx, fit_a, fit_w, dx_a[4], dx_w[4], dx_a[0]);

    /* 2. Bad / read-only fit and dx pointers in GetTextExtentExPointA must fail cleanly */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY failed");
    if (ro) {
        SIZE tmp_sz = { 0, 0 };
        CHECK(!GetTextExtentExPointA(dc, "ABC", 3, 1000, (int *)ro, NULL, &tmp_sz),
              "GetTextExtentExPointA read-only fit should fail");
        CHECK(!GetTextExtentExPointA(dc, "ABC", 3, 1000, &fit_a, (int *)ro, &tmp_sz),
              "GetTextExtentExPointA read-only dx should fail");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* 3. TabbedTextOutW negative-origin tab stop math (pos < origin, non-multiple offset) */
    INT tab40 = 40;
    /* x = 70, origin = 100, step = 40 -> next tab stop strictly > 70 on grid 100+40k is 100 (width = 30), NOT 140 (width = 70) */
    LONG tw1 = TabbedTextOutW(dc, 70, 0, L"\t", 1, 1, &tab40, 100);
    CHECK(LOWORD(tw1) == 30, "TabbedTextOutW neg-origin (70->100, step 40) expected width 30, got %u", (unsigned)LOWORD(tw1));
    /* x = 60, origin = 100, step = 40 -> exact multiple (-40): next stop strictly > 60 is 100 (width = 40) */
    LONG tw2 = TabbedTextOutW(dc, 60, 0, L"\t", 1, 1, &tab40, 100);
    CHECK(LOWORD(tw2) == 40, "TabbedTextOutW neg-origin exact (60->100, step 40) expected width 40, got %u", (unsigned)LOWORD(tw2));
    /* x = 59, origin = 100, step = 40 -> -41: floor(-41/40) = -2 -> stop is 100 + (-1)*40 = 60 (width = 1) */
    LONG tw3 = TabbedTextOutW(dc, 59, 0, L"\t", 1, 1, &tab40, 100);
    CHECK(LOWORD(tw3) == 1, "TabbedTextOutW neg-origin (59->60, step 40) expected width 1, got %u", (unsigned)LOWORD(tw3));

    /* Win11 26100 (RUN3-ANSWERS.md:24,46, 2b1296e4b): unreadable 0x02000000 spans raise 0xC0000005 */
    RECT drc = { 0, 0, 100, 100 };
    PVOID vh = AddVectoredExceptionHandler(1, h9_av_veh);
    g_h9_av_code = 0;
    if (setjmp(g_h9_av_jb) == 0) {
        g_h9_av_armed = 1;
        (void)GetTabbedTextExtentW(dc, L"a", 0x02000000, 0, NULL);
        g_h9_av_armed = 0;
    }
    CHECK(g_h9_av_code == EXCEPTION_ACCESS_VIOLATION, "GetTabbedTextExtentW unreadable span must raise 0xC0000005");
    g_h9_av_code = 0;
    if (setjmp(g_h9_av_jb) == 0) {
        g_h9_av_armed = 1;
        (void)DrawTextW(dc, L"a", 0x02000000, &drc, DT_CALCRECT);
        g_h9_av_armed = 0;
    }
    CHECK(g_h9_av_code == EXCEPTION_ACCESS_VIOLATION, "DrawTextW unreadable span must raise 0xC0000005");
    g_h9_av_code = 0;
    if (setjmp(g_h9_av_jb) == 0) {
        g_h9_av_armed = 1;
        (void)DrawTextA(dc, "a", 0x02000000, &drc, DT_CALCRECT);
        g_h9_av_armed = 0;
    }
    CHECK(g_h9_av_code == EXCEPTION_ACCESS_VIOLATION, "DrawTextA unreadable span must raise 0xC0000005");
    if (vh) RemoveVectoredExceptionHandler(vh);

    /* 4. ExtCreateRegion huge nCount and valid multi-rect region */
    struct { RGNDATAHEADER hdr; RECT rc[2]; } rd;
    memset(&rd, 0, sizeof rd);
    rd.hdr.dwSize = sizeof(RGNDATAHEADER);
    rd.hdr.iType = RDH_RECTANGLES;
    rd.hdr.nCount = 2;
    rd.hdr.nRgnSize = sizeof rd.rc;
    rd.rc[0] = (RECT){ 0, 0, 10, 10 };
    rd.rc[1] = (RECT){ 20, 0, 30, 10 };
    HRGN hr = ExtCreateRegion(NULL, sizeof rd, (const RGNDATA *)&rd);
    CHECK(hr != NULL, "ExtCreateRegion valid 2-rect failed");
    if (hr) {
        RECT box = { 0 };
        CHECK(GetRgnBox(hr, &box) == COMPLEXREGION && box.right == 30 && box.bottom == 10,
              "ExtCreateRegion box wrong: %ld,%ld,%ld,%ld", (long)box.left, (long)box.top, (long)box.right, (long)box.bottom);
        DeleteObject(hr);
    }
    rd.hdr.nCount = (1u << 22) + 1;
    CHECK(ExtCreateRegion(NULL, sizeof(RGNDATAHEADER) + rd.hdr.nCount * sizeof(RECT), (const RGNDATA *)&rd) == NULL,
          "ExtCreateRegion huge nCount should fail");

    if (of) SelectObject(dc, of);
    if (f) DeleteObject(f);
    SelectObject(dc, ob); DeleteObject(bmp); DeleteDC(dc);
}

/* H9A-7: GDI coordinate rounding (tt_gdi::rnd) across positive/negative fractional scales */
static void test_h9a7_gdi_rnd(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 32, 32);
    HGDIOBJ ob = SelectObject(dc, bmp);

    SetMapMode(dc, MM_ANISOTROPIC);
    SetWindowExtEx(dc, 2, 2, NULL);
    SetViewportExtEx(dc, 1, 1, NULL);
    SetViewportOrgEx(dc, 16, 16, NULL);

    /* Logical (-1, 1) -> device (15.5, 16.5) -> floor(v + 0.5): (16, 17); logical (-3, -2) -> (14.5, 15.0) -> (15, 15) */
    POINT pts[4] = { { -1, 1 }, { -3, -2 }, { 1, -1 }, { -2, 3 } };
    CHECK(LPtoDP(dc, pts, 4), "LPtoDP fractional failed");
    CHECK(pts[0].x == 16 && pts[0].y == 17, "LPtoDP (-1,1) expected (16,17), got (%ld,%ld)", (long)pts[0].x, (long)pts[0].y);
    CHECK(pts[1].x == 15 && pts[1].y == 15, "LPtoDP (-3,-2) expected (15,15), got (%ld,%ld)", (long)pts[1].x, (long)pts[1].y);
    CHECK(pts[2].x == 17 && pts[2].y == 16, "LPtoDP (1,-1) expected (17,16), got (%ld,%ld)", (long)pts[2].x, (long)pts[2].y);
    CHECK(pts[3].x == 15 && pts[3].y == 18, "LPtoDP (-2,3) expected (15,18), got (%ld,%ld)", (long)pts[3].x, (long)pts[3].y);

    /* Negative device coordinates too: vp_org = (0, 0), logical (-1, -3) -> (-0.5, -1.5) -> floor(v+0.5) = (0, -1) */
    SetViewportOrgEx(dc, 0, 0, NULL);
    POINT npts[3] = { { -1, -3 }, { -2, -5 }, { 1, 3 } };
    CHECK(LPtoDP(dc, npts, 3), "LPtoDP negative fractional failed");
    CHECK(npts[0].x == 0 && npts[0].y == -1, "LPtoDP neg (-1,-3) expected (0,-1), got (%ld,%ld)", (long)npts[0].x, (long)npts[0].y);
    CHECK(npts[1].x == -1 && npts[1].y == -2, "LPtoDP neg (-2,-5) expected (-1,-2), got (%ld,%ld)", (long)npts[1].x, (long)npts[1].y);
    CHECK(npts[2].x == 1 && npts[2].y == 2, "LPtoDP pos (1,3) expected (1,2), got (%ld,%ld)", (long)npts[2].x, (long)npts[2].y);

    /* Verify LineTo / MoveToEx / Rectangle run cleanly under fractional scale */
    SetViewportOrgEx(dc, 16, 16, NULL);
    CHECK(MoveToEx(dc, -4, -4, NULL), "MoveToEx failed");
    CHECK(LineTo(dc, 4, 4), "LineTo failed");
    CHECK(Rectangle(dc, -6, -6, 6, 6), "Rectangle failed");

    SelectObject(dc, ob); DeleteObject(bmp); DeleteDC(dc);
}

/* H9G-11: Concurrent GDI BitBlt + ExtTextOutW missing-glyph Unicode fallback */
struct fallback_ctx {
    volatile LONG stop;
    volatile LONG blt_ops;
    volatile LONG text_ops;
    volatile LONG fails;
};

static DWORD WINAPI blt_worker(LPVOID arg)
{
    struct fallback_ctx *c = (struct fallback_ctx *)arg;
    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    HBITMAP sb = CreateCompatibleBitmap(sdc, 16, 16);
    HBITMAP db = CreateCompatibleBitmap(ddc, 16, 16);
    HGDIOBJ os = SelectObject(sdc, sb);
    HGDIOBJ od = SelectObject(ddc, db);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (!BitBlt(ddc, 0, 0, 16, 16, sdc, 0, 0, SRCCOPY)) InterlockedIncrement(&c->fails);
        HBRUSH br = CreateSolidBrush(RGB(10, 20, 30));
        if (!br || !DeleteObject(br)) InterlockedIncrement(&c->fails);
        InterlockedIncrement(&c->blt_ops);
    }
    SelectObject(sdc, os); DeleteObject(sb); DeleteDC(sdc);
    SelectObject(ddc, od); DeleteObject(db); DeleteDC(ddc);
    return 0;
}

static void test_h9g11_concurrent_fallback(void)
{
    struct fallback_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    HANDLE th = CreateThread(NULL, 0, blt_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread blt_worker failed");

    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 128, 32);
    HGDIOBJ ob = SelectObject(dc, bmp);
    const WCHAR sample[] = { 0x4E00, 0x0410, 0x0391, 0x0627, 0xAC00, 0x2605, 0x3042, 0x05D0 };
    const WCHAR *faces[2] = { L"Arial", L"Courier New" };
    DWORD t0 = GetTickCount();
    for (int iter = 0; iter < 12 && (GetTickCount() - t0) < 1500; iter++) {
        HFONT f = CreateFontW(-(12 + iter), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                              DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                              DEFAULT_QUALITY, DEFAULT_PITCH, faces[iter & 1]);
        HGDIOBJ of = f ? SelectObject(dc, f) : NULL;
        SIZE sz = { 0, 0 };
        if (!GetTextExtentPoint32W(dc, sample, 8, &sz)) InterlockedIncrement(&ctx.fails);
        if (!ExtTextOutW(dc, 0, 0, 0, NULL, sample, 8, NULL)) InterlockedIncrement(&ctx.fails);
        InterlockedIncrement(&ctx.text_ops);
        if (of) SelectObject(dc, of);
        if (f) DeleteObject(f);
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) {
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "blt_worker hung");
        CloseHandle(th);
    }
    CHECK(ctx.fails == 0 && ctx.text_ops > 0 && ctx.blt_ops > 0,
          "H9G-11 concurrent fallback: fails=%ld text=%ld blt=%ld",
          (long)ctx.fails, (long)ctx.text_ops, (long)ctx.blt_ops);
    SelectObject(dc, ob); DeleteObject(bmp); DeleteDC(dc);
}

/* H9A-13: fast-path functional sanity for User32/Input/XInput/GDI */
static DWORD WINAPI gui_thread_check(LPVOID arg)
{
    int *res = (int *)arg;
    BOOL before = IsGUIThread(FALSE);
    BOOL conv = IsGUIThread(TRUE);
    BOOL after = IsGUIThread(FALSE);
    *res = (!before && conv == TRUE && after == TRUE) ? 1 : 0;
    return 0;
}

static void test_h9a13_fastpaths(void)
{
    /* IsGUIThread on a brand-new thread */
    int gui_ok = 0;
    HANDLE th = CreateThread(NULL, 0, gui_thread_check, &gui_ok, 0, NULL);
    CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0 && gui_ok == 1,
          "IsGUIThread fresh-thread transition failed (ok=%d)", gui_ok);
    if (th) CloseHandle(th);

    /* GetLastInputInfo */
    LASTINPUTINFO lii;
    lii.cbSize = sizeof lii;
    lii.dwTime = 0xDEADBEEFu;
    CHECK(GetLastInputInfo(&lii), "GetLastInputInfo valid failed");
    lii.cbSize = 4;
    SetLastError(0);
    CHECK(!GetLastInputInfo(&lii) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetLastInputInfo bad cbSize failed");

    /* GetKeyboardLayout + ToUnicode / ToUnicodeEx + GetPhysicalCursorPos */
    HKL hkl = GetKeyboardLayout(0);
    CHECK(hkl != NULL, "GetKeyboardLayout(0) returned NULL");
    BYTE kst[256];
    memset(kst, 0, sizeof kst);
    WCHAR ubuf[4] = { 0 };
    int tu = ToUnicode('A', 0x1E, kst, ubuf, 4, 0);
    CHECK(tu == 1 && ubuf[0] == L'a', "ToUnicode('A') expected 'a', got %d / 0x%x", tu, (unsigned)ubuf[0]);
    int tu_rel = ToUnicodeEx('A', 0x801E, kst, ubuf, 4, 0, hkl);
    CHECK(tu_rel == 0 && ubuf[0] == 0, "ToUnicodeEx key release expected 0, got %d", tu_rel);

    typedef BOOL (WINAPI *pGetPhysicalCursorPos)(LPPOINT);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pGetPhysicalCursorPos fn_gpcp = u32 ? (pGetPhysicalCursorPos)GetProcAddress(u32, "GetPhysicalCursorPos") : NULL;
    if (fn_gpcp) {
        POINT pt = { -1, -1 };
        CHECK(fn_gpcp(&pt), "GetPhysicalCursorPos failed");
    }

    /* SetCursor / ShowCursor */
    HCURSOR arrow = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    SetCursor(arrow);
    CHECK(SetCursor(arrow) == arrow, "SetCursor repeat did not return previous cursor");
    int sc1 = ShowCursor(FALSE);
    int sc2 = ShowCursor(TRUE);
    CHECK(sc2 == sc1 + 1, "ShowCursor pair mismatch: %d -> %d", sc1, sc2);

    /* IsChild / GetAncestor / GetWindow on local hierarchy */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H9W3ACls";
    RegisterClassW(&wc);
    HWND parent = CreateWindowExW(0, L"H9W3ACls", L"P", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND child = parent ? CreateWindowExW(0, L"H9W3ACls", L"C", WS_CHILD, 0, 0, 50, 50, parent, NULL, wc.hInstance, NULL) : NULL;
    HWND popup = parent ? CreateWindowExW(0, L"H9W3ACls", L"O", WS_POPUP, 0, 0, 50, 50, parent, NULL, wc.hInstance, NULL) : NULL;
    CHECK(parent && child && popup, "CreateWindowExW hierarchy failed");
    if (parent && child && popup) {
        CHECK(IsChild(parent, child) && !IsChild(child, parent) && !IsChild(parent, popup), "IsChild checks failed");
        CHECK(GetAncestor(child, GA_PARENT) == parent, "GetAncestor(child, GA_PARENT) failed");
        CHECK(GetAncestor(child, GA_ROOT) == parent, "GetAncestor(child, GA_ROOT) failed");
        CHECK(GetAncestor(popup, GA_ROOTOWNER) == parent, "GetAncestor(popup, GA_ROOTOWNER) failed");
        CHECK(GetWindow(parent, GW_CHILD) == child, "GetWindow(GW_CHILD) failed");
        CHECK(GetWindow(popup, GW_OWNER) == parent, "GetWindow(GW_OWNER) failed");
        /* Non-local ancestor (desktop) on WS_CHILD must return FALSE without clobbering LastError */
        HWND desk_child = CreateWindowExW(0, L"H9W3ACls", L"DC", WS_CHILD, 0, 0, 20, 20, GetDesktopWindow(), NULL, wc.hInstance, NULL);
        if (desk_child) {
            SetLastError(0x1234u);
            BOOL ic = IsChild(parent, desk_child);
            DWORD gle = GetLastError();
            CHECK(!ic && gle == 0x1234u, "IsChild(parent, desk_child) expected FALSE+GLE=0x1234, got %d+GLE=%lu", ic, (unsigned long)gle);
            DestroyWindow(desk_child);
        }
    }
    if (popup) DestroyWindow(popup);
    if (child) DestroyWindow(child);
    if (parent) DestroyWindow(parent);

    /* XInputGetCapabilities */
    HMODULE xi = LoadLibraryW(L"xinput1_4.dll");
    if (xi) {
        typedef DWORD (WINAPI *pXInputGetCapabilities)(DWORD, DWORD, void *);
        pXInputGetCapabilities fn_caps = (pXInputGetCapabilities)GetProcAddress(xi, "XInputGetCapabilities");
        if (fn_caps) {
            BYTE buf[64];
            CHECK(fn_caps(4, 0, buf) == ERROR_BAD_ARGUMENTS, "XInputGetCapabilities bad idx");
            DWORD rc = fn_caps(0, 0, buf);
            CHECK(rc == ERROR_SUCCESS || rc == ERROR_DEVICE_NOT_CONNECTED,
                  "XInputGetCapabilities(0) unexpected %lu", (unsigned long)rc);
        }
        FreeLibrary(xi);
    }

    /* GDI fast-path round-trips */
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 32, 32);
    HGDIOBJ ob = SelectObject(dc, bmp);
    CHECK(SetTextAlign(dc, TA_CENTER | TA_BASELINE) == (TA_LEFT | TA_TOP), "SetTextAlign 1");
    CHECK(SetTextAlign(dc, TA_LEFT | TA_TOP) == (TA_CENTER | TA_BASELINE), "SetTextAlign 2");
    CHECK(SetStretchBltMode(dc, HALFTONE) == BLACKONWHITE, "SetStretchBltMode 1");
    CHECK(SetStretchBltMode(dc, COLORONCOLOR) == HALFTONE, "SetStretchBltMode 2");
    SIZE vext = { 0, 0 };
    CHECK(GetViewportExtEx(dc, &vext) && vext.cx == 1 && vext.cy == 1, "GetViewportExtEx failed");
    CHECK(WindowFromDC(dc) == NULL, "WindowFromDC(memdc) should be NULL");
    TEXTMETRICW tm, tm2;
    memset(&tm, 0xAA, sizeof tm);
    memset(&tm2, 0x55, sizeof tm2);
    CHECK(GetTextMetricsW(dc, &tm) && GetTextMetricsW(dc, &tm2) && tm.tmHeight > 0 && memcmp(&tm, &tm2, sizeof tm) == 0,
          "GetTextMetricsW slow vs shared-cache byte parity failed");
    /* Exercise >8 realized scales on one HFONT (eviction + sized_data/sized_n update + destroy) */
    HFONT mf = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                           DEFAULT_QUALITY, DEFAULT_PITCH, L"Arial");
    if (mf) {
        HGDIOBJ omf = SelectObject(dc, mf);
        SetMapMode(dc, MM_ANISOTROPIC);
        for (int sc = 1; sc <= 10; sc++) {
            SetWindowExtEx(dc, 10, 10, NULL);
            SetViewportExtEx(dc, 10 + sc, 10 + sc, NULL);
            TEXTMETRICW ma, mb;
            memset(&ma, 0xCC, sizeof ma);
            memset(&mb, 0x33, sizeof mb);
            CHECK(GetTextMetricsW(dc, &ma) && GetTextMetricsW(dc, &mb) && ma.tmHeight > 0 && memcmp(&ma, &mb, sizeof ma) == 0,
                  "GetTextMetricsW multi-scale (%d) cache parity failed", sc);
        }
        SetMapMode(dc, MM_TEXT);
        SelectObject(dc, omf);
        CHECK(DeleteObject(mf), "DeleteObject(mf) failed");
    }
    CHECK(ExtTextOutW(dc, 0, 0, 0, NULL, L"Hi", 2, NULL), "ExtTextOutW failed");
    SelectObject(dc, ob);
    CHECK(DeleteObject(bmp), "DeleteObject(bmp) failed");
    CHECK(DeleteDC(dc), "DeleteDC failed");
}

int main(void)
{
    test_h9g10_blt_rtl_yup();
    test_h9g12_text_region();
    test_h9a7_gdi_rnd();
    test_h9g11_concurrent_fallback();
    test_h9a13_fastpaths();
    if (g_fails) {
        fprintf(stderr, "TEST_H9_W3A_XMM_GDI_WL_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H9_W3A_XMM_GDI_WL_1440 OK\n");
    return 0;
}
