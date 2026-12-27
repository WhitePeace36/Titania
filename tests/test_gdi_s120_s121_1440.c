/*
 * Regression tests for:
 *  - GetDIBits 44B BITMAPINFO guard-page coexistence (wave_911 + SIB-PARTIAL-WRITE)
 *  - S121-OPEN-23: GetWindowTextW/A & WM_GETTEXT negative nMaxCount
 *  - S121-OPEN-24: SetWindowPos(SWP_SHOWWINDOW | SWP_HIDEWINDOW) visibility toggle
 *  - S121-OPEN-25: SetWindowLong{,Ptr}{W,A}(GetDesktopWindow(), ...) -> ERROR_ACCESS_DENIED (5)
 *  - S121-OPEN-29: BitBlt with source-using ROP and negative w/h -> TRUE no-op
 *  - S121-OPEN-42: gdi_dc_pixel invalid non-zero COLORREF high byte -> black (raw lbColor kept)
 *  - SIB-PARTIAL-WRITE: DrawEdge BF_ADJUST on RO & straddling RW->RO RECT (no partial pixels/clobber)
 *  - Metafile huge unreadable bits on EMF/WMF (no OOM error clobber, zero records)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const DWORD SEED = 0x12345678u;

static int canary_intact(const BYTE *p, size_t n, BYTE fill)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != fill) return 0;
    return 1;
}

static void test_getdibits_44b_guard(BYTE *bad)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    DWORD src_px[16];
    for (int i = 0; i < 16; i++)
        src_px[i] = 0x40102030u + (DWORD)i * 0x01010101u;

    HBITMAP ddb = CreateBitmap(4, 4, 1, 32, src_px);
    BITMAPINFO dib_bi;
    memset(&dib_bi, 0, sizeof(dib_bi));
    dib_bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    dib_bi.bmiHeader.biWidth = 4;
    dib_bi.bmiHeader.biHeight = -4;
    dib_bi.bmiHeader.biPlanes = 1;
    dib_bi.bmiHeader.biBitCount = 32;
    dib_bi.bmiHeader.biCompression = BI_RGB;
    void *dib_bits = NULL;
    HBITMAP dib = CreateDIBSection(dc, &dib_bi, DIB_RGB_COLORS, &dib_bits, NULL, 0);
    CHECK(ddb && dib && dib_bits, "create 32bpp DDB/DIB");
    if (!ddb || !dib || !dib_bits) {
        if (ddb) DeleteObject(ddb);
        if (dib) DeleteObject(dib);
        DeleteDC(dc);
        return;
    }
    memcpy(dib_bits, src_px, sizeof(src_px));

    /* Exact 44-byte BITMAPINFO right before PAGE_NOACCESS guard page */
    BITMAPINFO *bi44 = (BITMAPINFO *)(bad - sizeof(BITMAPINFO));
    HBITMAP targets[2] = { ddb, dib };
    for (int t = 0; t < 2; t++) {
        memset(bi44, 0, sizeof(BITMAPINFOHEADER));
        memset(bad - 4, 0xA5, 4);
        bi44->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        int r1 = GetDIBits(dc, targets[t], 0, 4, NULL, bi44, DIB_RGB_COLORS);
        CHECK(r1 == 1 && bi44->bmiHeader.biBitCount == 32 && bi44->bmiHeader.biCompression == BI_BITFIELDS,
              "44B guard[%d] call1 r1=%d bpp=%u comp=%lu", t, r1,
              (unsigned)bi44->bmiHeader.biBitCount, (unsigned long)bi44->bmiHeader.biCompression);
        CHECK(canary_intact(bad - 4, 4, 0xA5), "44B guard[%d] call1 canary clobbered", t);

        bi44->bmiHeader.biHeight = -4;
        DWORD out_px[16];
        memset(out_px, 0, sizeof(out_px));
        int r2 = GetDIBits(dc, targets[t], 0, 4, out_px, bi44, DIB_RGB_COLORS);
        CHECK(r2 == 4 && memcmp(out_px, src_px, sizeof(src_px)) == 0,
              "44B guard[%d] call2 r2=%d px0=%#lx want=%#lx",
              t, r2, (unsigned long)out_px[0], (unsigned long)src_px[0]);
        CHECK(canary_intact(bad - 4, 4, 0xA5), "44B guard[%d] call2 partial clobber of bmiColors[0]", t);

        /* bits == NULL with biBitCount == 32 && BI_BITFIELDS must still fail cleanly without clobber */
        SetLastError(SEED);
        int r3 = GetDIBits(dc, targets[t], 0, 4, NULL, bi44, DIB_RGB_COLORS);
        CHECK(r3 == 0 && GetLastError() == ERROR_NOACCESS && canary_intact(bad - 4, 4, 0xA5),
              "44B guard[%d] mask query r3=%d gle=%lu", t, r3, (unsigned long)GetLastError());
    }

    DeleteObject(dib);
    DeleteObject(ddb);
    DeleteDC(dc);
}

static void test_s121_open_23_windowtext(BYTE *bad)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S121_Open23_Cls";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"Hello", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW for S121-OPEN-23");
    if (!h) return;

    WCHAR wbuf[32];
    wbuf[0] = L'X'; wbuf[1] = L'Y';
    SetLastError(SEED);
    int r0 = GetWindowTextW(h, wbuf, 0);
    CHECK(r0 == 0 && GetLastError() == SEED && wbuf[0] == L'X',
          "S121-OPEN-23 r0=%d gle=%#lx c0=%#x", r0, (unsigned long)GetLastError(), (unsigned)wbuf[0]);

    wbuf[0] = L'X';
    SetLastError(SEED);
    int r1 = GetWindowTextW(h, wbuf, 1);
    CHECK(r1 == 0 && GetLastError() == SEED && wbuf[0] == 0,
          "S121-OPEN-23 r1=%d gle=%#lx c0=%#x", r1, (unsigned long)GetLastError(), (unsigned)wbuf[0]);

    wbuf[0] = L'X';
    SetLastError(SEED);
    int rn = GetWindowTextW(h, wbuf, -5);
    CHECK(rn == 5 && GetLastError() == SEED && wcscmp(wbuf, L"Hello") == 0,
          "S121-OPEN-23 W neg rn=%d gle=%#lx c0=%#x", rn, (unsigned long)GetLastError(), (unsigned)wbuf[0]);

    char abuf[32];
    abuf[0] = 'X';
    SetLastError(SEED);
    int rna = GetWindowTextA(h, abuf, -5);
    CHECK(rna == 5 && GetLastError() == SEED && strcmp(abuf, "Hello") == 0,
          "S121-OPEN-23 A neg rna=%d gle=%#lx c0=%#x", rna, (unsigned long)GetLastError(), (unsigned)(BYTE)abuf[0]);

    /* Direct WM_GETTEXT with negative wParam */
    memset(wbuf, 0xCC, sizeof(wbuf));
    LRESULT rmw = SendMessageW(h, WM_GETTEXT, (WPARAM)(INT_PTR)-5, (LPARAM)wbuf);
    CHECK(rmw == 5 && wcscmp(wbuf, L"Hello") == 0, "S121-OPEN-23 WM_GETTEXT W neg rmw=%ld", (long)rmw);

    memset(abuf, 0xCC, sizeof(abuf));
    LRESULT rma = SendMessageA(h, WM_GETTEXT, (WPARAM)(INT_PTR)-5, (LPARAM)abuf);
    CHECK(rma == 5 && strcmp(abuf, "Hello") == 0, "S121-OPEN-23 WM_GETTEXT A neg rma=%ld", (long)rma);

    /* Direct title_text_a via ANSI window class */
    WNDCLASSA wca;
    memset(&wca, 0, sizeof(wca));
    wca.lpfnWndProc = DefWindowProcA;
    wca.hInstance = wc.hInstance;
    wca.lpszClassName = "S121_Open23_ClsA";
    RegisterClassA(&wca);
    HWND ha = CreateWindowExA(0, wca.lpszClassName, "AnsiHi", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
    CHECK(ha != NULL, "CreateWindowExA for S121-OPEN-23");
    if (ha) {
        memset(abuf, 0xCC, sizeof(abuf));
        SetLastError(SEED);
        int ra_neg = GetWindowTextA(ha, abuf, -5);
        CHECK(ra_neg == 6 && GetLastError() == SEED && strcmp(abuf, "AnsiHi") == 0,
              "S121-OPEN-23 ANSI wnd A neg ra=%d gle=%#lx", ra_neg, (unsigned long)GetLastError());
        memset(abuf, 0xCC, sizeof(abuf));
        LRESULT rma2 = SendMessageA(ha, WM_GETTEXT, (WPARAM)(INT_PTR)-5, (LPARAM)abuf);
        CHECK(rma2 == 6 && strcmp(abuf, "AnsiHi") == 0, "S121-OPEN-23 ANSI wnd WM_GETTEXT A neg=%ld", (long)rma2);
        DestroyWindow(ha);
    }
    UnregisterClassA(wca.lpszClassName, wc.hInstance);

    /* NULL buffer with negative/positive count -> 0, LastError kept */
    SetLastError(SEED);
    CHECK(GetWindowTextW(h, NULL, -5) == 0 && GetLastError() == SEED, "S121-OPEN-23 W NULL neg");
    SetLastError(SEED);
    CHECK(GetWindowTextA(h, NULL, -5) == 0 && GetLastError() == SEED, "S121-OPEN-23 A NULL neg");

    /* Straddling buffer with negative count -> clean 0 without faulting */
    memset(bad - 4, 0xA5, 4);
    int rbad = GetWindowTextW(h, (LPWSTR)(bad - 4), -5);
    CHECK(rbad == 0, "S121-OPEN-23 straddling bad-4 returned %d", rbad);

    DestroyWindow(h);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

static void test_s121_open_24_swp_toggle(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S121_Open24_Cls";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"Swp", WS_POPUP, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW for S121-OPEN-24");
    if (!h) return;

    UINT both = SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_HIDEWINDOW;
    CHECK(!IsWindowVisible(h), "S121-OPEN-24 initially hidden");

    CHECK(SetWindowPos(h, NULL, 0, 0, 0, 0, both), "SWP SHOW|HIDE from hidden");
    CHECK(IsWindowVisible(h), "S121-OPEN-24 both_hid must become visible");

    CHECK(SetWindowPos(h, NULL, 0, 0, 0, 0, both), "SWP SHOW|HIDE from visible");
    CHECK(!IsWindowVisible(h), "S121-OPEN-24 both_vis must become hidden");

    CHECK(SetWindowPos(h, NULL, 0, 0, 0, 0, both), "SWP SHOW|HIDE toggle back to visible");
    CHECK(IsWindowVisible(h), "S121-OPEN-24 second toggle must become visible");

    DestroyWindow(h);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

static void test_s121_open_25_desktop_winlong(void)
{
    HWND desk = GetDesktopWindow();
    CHECK(desk != NULL, "GetDesktopWindow");

    SetLastError(SEED);
    CHECK(SetWindowLongPtrW(desk, GWLP_USERDATA, 1) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
          "S121-OPEN-25 SetWindowLongPtrW(desk) gle=%lu", (unsigned long)GetLastError());

    SetLastError(SEED);
    CHECK(SetWindowLongPtrA(desk, GWLP_USERDATA, 1) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
          "S121-OPEN-25 SetWindowLongPtrA(desk) gle=%lu", (unsigned long)GetLastError());

    SetLastError(SEED);
    CHECK(SetWindowLongW(desk, GWL_STYLE, 0) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
          "S121-OPEN-25 SetWindowLongW(desk) gle=%lu", (unsigned long)GetLastError());

    SetLastError(SEED);
    CHECK(SetWindowLongA(desk, GWL_STYLE, 0) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
          "S121-OPEN-25 SetWindowLongA(desk) gle=%lu", (unsigned long)GetLastError());

    /* Invalid non-desktop HWND still returns ERROR_INVALID_WINDOW_HANDLE (1400) */
    SetLastError(SEED);
    CHECK(SetWindowLongPtrW((HWND)(uintptr_t)0xDEADBEEFul, GWLP_USERDATA, 1) == 0 &&
          GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "S121-OPEN-25 bogus hwnd gle=%lu", (unsigned long)GetLastError());
}

static void test_s121_open_29_bitblt_neg_dims(void)
{
    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 4;
    bi.bmiHeader.biHeight = -1;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    DWORD *spx = NULL, *dpx = NULL;
    HBITMAP sb = CreateDIBSection(sdc, &bi, DIB_RGB_COLORS, (void **)&spx, NULL, 0);
    HBITMAP db = CreateDIBSection(ddc, &bi, DIB_RGB_COLORS, (void **)&dpx, NULL, 0);
    CHECK(sdc && ddc && sb && db && spx && dpx, "create 4x1 DIBs for BitBlt");
    if (!sdc || !ddc || !sb || !db || !spx || !dpx) return;

    HGDIOBJ os = SelectObject(sdc, sb);
    HGDIOBJ od = SelectObject(ddc, db);
    spx[0] = 0x00FF0000u; spx[1] = 0x0000FF00u; spx[2] = 0x000000FFu; spx[3] = 0x00FFFFFFu;

    /* 1. StretchBlt negative width still flips horizontally */
    memset(dpx, 0, 16);
    BOOL rs = StretchBlt(ddc, 3, 0, -4, 1, sdc, 0, 0, 4, 1, SRCCOPY);
    CHECK(rs && (dpx[0] & 0xFFFFFFu) == 0xFFFFFFu && (dpx[1] & 0xFFFFFFu) == 0x0000FFu &&
          (dpx[2] & 0xFFFFFFu) == 0x00FF00u && (dpx[3] & 0xFFFFFFu) == 0xFF0000u,
          "StretchBlt flip rs=%d dpx=%06lx,%06lx,%06lx,%06lx", rs,
          (unsigned long)(dpx[0] & 0xFFFFFFu), (unsigned long)(dpx[1] & 0xFFFFFFu),
          (unsigned long)(dpx[2] & 0xFFFFFFu), (unsigned long)(dpx[3] & 0xFFFFFFu));

    /* 2. BitBlt SRCCOPY with w < 0 or h < 0 -> TRUE no-op (0 pixels touched) */
    memset(dpx, 0, 16);
    BOOL rb = BitBlt(ddc, 3, 0, -2, 1, sdc, 0, 0, SRCCOPY);
    int nz = 0;
    for (int i = 0; i < 4; i++) if (dpx[i] & 0xFFFFFFu) nz++;
    CHECK(rb == TRUE && nz == 0, "S121-OPEN-29 BitBlt SRCCOPY w<0 rb=%d nz=%d", rb, nz);

    memset(dpx, 0, 16);
    BOOL rbh = BitBlt(ddc, 0, 0, 2, -1, sdc, 0, 0, SRCCOPY);
    nz = 0;
    for (int i = 0; i < 4; i++) if (dpx[i] & 0xFFFFFFu) nz++;
    CHECK(rbh == TRUE && nz == 0, "S121-OPEN-29 BitBlt SRCCOPY h<0 rbh=%d nz=%d", rbh, nz);

    memset(dpx, 0, 16);
    BOOL rbp = BitBlt(ddc, 3, 0, -2, 1, sdc, 0, 0, SRCPAINT);
    nz = 0;
    for (int i = 0; i < 4; i++) if (dpx[i] & 0xFFFFFFu) nz++;
    CHECK(rbp == TRUE && nz == 0, "S121-OPEN-29 BitBlt SRCPAINT w<0 rbp=%d nz=%d", rbp, nz);

    /* Invalid source DC with negative dims must still fail FALSE */
    CHECK(BitBlt(ddc, 3, 0, -2, 1, (HDC)(uintptr_t)0x12345u, 0, 0, SRCCOPY) == FALSE,
          "S121-OPEN-29 BitBlt invalid src DC must fail");

    /* 3. Non-source ROP (WHITENESS) with w < 0 still blits pixels 1..2 (mask 0x6) */
    memset(dpx, 0, 16);
    BOOL rw = BitBlt(ddc, 3, 0, -2, 1, NULL, 0, 0, WHITENESS);
    unsigned mask = 0;
    for (int i = 0; i < 4; i++) if (dpx[i] & 0xFFFFFFu) mask |= (1u << i);
    CHECK(rw == TRUE && mask == 0x6u, "S121-OPEN-29 BitBlt WHITENESS w<0 rw=%d mask=%#x", rw, mask);

    SelectObject(sdc, os); SelectObject(ddc, od);
    DeleteObject(sb); DeleteObject(db);
    DeleteDC(sdc); DeleteDC(ddc);
}

static void test_s121_open_42_colorref_hibyte(void)
{
    HBRUSH br_ff = CreateSolidBrush(0xFF112233u);
    HBRUSH br_02 = CreateSolidBrush(0x02112233u);
    HBRUSH br_80 = CreateSolidBrush(0x80112233u);
    CHECK(br_ff && br_02 && br_80, "create brushes");
    if (!br_ff || !br_02 || !br_80) return;

    LOGBRUSH lb1, lb2;
    memset(&lb1, 0, sizeof(lb1));
    memset(&lb2, 0, sizeof(lb2));
    CHECK(GetObjectW(br_ff, sizeof(lb1), &lb1) == (int)sizeof(lb1) && lb1.lbColor == 0xFF112233u,
          "S121-OPEN-42 raw lbColor 0xFF112233 got %#lx", (unsigned long)lb1.lbColor);
    CHECK(GetObjectW(br_02, sizeof(lb2), &lb2) == (int)sizeof(lb2) && lb2.lbColor == 0x02112233u,
          "S121-OPEN-42 raw lbColor 0x02112233 got %#lx", (unsigned long)lb2.lbColor);

    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 2;
    bi.bmiHeader.biHeight = -2;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    DWORD *px = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    HGDIOBJ old = SelectObject(dc, bm);
    RECT rc = { 0, 0, 2, 2 };

    for (int i = 0; i < 4; i++) px[i] = 0x00ABCDEFu;
    FillRect(dc, &rc, br_ff);
    CHECK((px[0] & 0xFFFFFFu) == 0x00000000u,
          "S121-OPEN-42 FillRect(0xFF112233) px=%#08lx want 0", (unsigned long)(px[0] & 0xFFFFFFu));

    for (int i = 0; i < 4; i++) px[i] = 0x00ABCDEFu;
    FillRect(dc, &rc, br_80);
    CHECK((px[0] & 0xFFFFFFu) == 0x00000000u,
          "S121-OPEN-42 FillRect(0x80112233) px=%#08lx want 0", (unsigned long)(px[0] & 0xFFFFFFu));

    /* PALETTERGB (0x02) must still rasterize RGB (BGR 0x00332211) */
    for (int i = 0; i < 4; i++) px[i] = 0x00ABCDEFu;
    FillRect(dc, &rc, br_02);
    CHECK((px[0] & 0xFFFFFFu) == 0x00332211u,
          "S121-OPEN-42 FillRect(PALETTERGB 0x02112233) px=%#08lx want 0x00332211",
          (unsigned long)(px[0] & 0xFFFFFFu));

    /* SetPixel with invalid high byte also rasterizes black */
    px[0] = 0x00ABCDEFu;
    SetPixel(dc, 0, 0, 0xFF112233u);
    CHECK((px[0] & 0xFFFFFFu) == 0x00000000u,
          "S121-OPEN-42 SetPixel(0xFF112233) px=%#08lx want 0", (unsigned long)(px[0] & 0xFFFFFFu));

    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
    DeleteObject(br_ff);
    DeleteObject(br_02);
    DeleteObject(br_80);
}

static void test_drawedge_bf_adjust_ro(BYTE *rdonly)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = -16;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    DWORD *px = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    CHECK(dc && bm && px, "create 16x16 DIB for DrawEdge");
    if (!dc || !bm || !px) return;
    HGDIOBJ old = SelectObject(dc, bm);

    /* 1. Pure RO RECT with BF_ADJUST -> FALSE, ERROR_NOACCESS, zero pixels painted */
    RECT *ro_pure = (RECT *)(rdonly + 16);
    for (int i = 0; i < 256; i++) px[i] = 0x00123456u;
    SetLastError(SEED);
    BOOL r_ro = DrawEdge(dc, ro_pure, EDGE_RAISED, BF_RECT | BF_ADJUST);
    int painted = 0;
    for (int i = 0; i < 256; i++) if ((px[i] & 0xFFFFFFu) != 0x00123456u) painted++;
    CHECK(r_ro == FALSE && GetLastError() == ERROR_NOACCESS && painted == 0,
          "DrawEdge RO BF_ADJUST r=%d gle=%lu painted=%d", r_ro, (unsigned long)GetLastError(), painted);

    /* 2. Straddling RW -> RO RECT (left/top in RW, right/bottom in RO) with BF_ADJUST -> FALSE, no pixels, no partial clobber */
    RECT *straddle = (RECT *)(rdonly - 8);
    straddle->left = 0;
    straddle->top = 0;
    for (int i = 0; i < 256; i++) px[i] = 0x00123456u;
    SetLastError(SEED);
    BOOL r_st = DrawEdge(dc, straddle, EDGE_RAISED, BF_RECT | BF_ADJUST);
    painted = 0;
    for (int i = 0; i < 256; i++) if ((px[i] & 0xFFFFFFu) != 0x00123456u) painted++;
    CHECK(r_st == FALSE && GetLastError() == ERROR_NOACCESS && painted == 0 &&
          straddle->left == 0 && straddle->top == 0,
          "DrawEdge straddle BF_ADJUST r=%d gle=%lu painted=%d l=%ld t=%ld",
          r_st, (unsigned long)GetLastError(), painted, (long)straddle->left, (long)straddle->top);

    /* 3. Pure RO RECT WITHOUT BF_ADJUST still succeeds and paints */
    for (int i = 0; i < 256; i++) px[i] = 0x00123456u;
    BOOL r_noadj = DrawEdge(dc, ro_pure, EDGE_RAISED, BF_RECT);
    painted = 0;
    for (int i = 0; i < 256; i++) if ((px[i] & 0xFFFFFFu) != 0x00123456u) painted++;
    CHECK(r_noadj == TRUE && painted > 0, "DrawEdge RO without BF_ADJUST r=%d painted=%d", r_noadj, painted);

    /* 4. Valid RW RECT with BF_ADJUST succeeds and shrinks rect by 2px per side */
    RECT rw = { 0, 0, 16, 16 };
    CHECK(DrawEdge(dc, &rw, EDGE_RAISED, BF_RECT | BF_ADJUST) == TRUE &&
          rw.left == 2 && rw.top == 2 && rw.right == 14 && rw.bottom == 14,
          "DrawEdge RW BF_ADJUST rc=(%ld,%ld,%ld,%ld)",
          (long)rw.left, (long)rw.top, (long)rw.right, (long)rw.bottom);

    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
}

static void test_metafile_huge_unreadable_bits(BYTE *bad)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 8000;
    bi.bmiHeader.biHeight = 8000;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    HDC emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    HDC wmf = CreateMetaFileW(NULL);
    CHECK(emf && wmf, "create EMF/WMF DCs");
    if (!emf || !wmf) return;

    HDC dcs[2] = { emf, wmf };
    for (int k = 0; k < 2; k++) {
        SetLastError(SEED);
        int r1 = StretchDIBits(dcs[k], 0, 0, 8, 8, 0, 0, 8, 8, bad, &bi, DIB_RGB_COLORS, SRCCOPY);
        CHECK(r1 == 0 && GetLastError() == SEED,
              "metafile[%d] StretchDIBits huge bad bits r=%d gle=%#lx", k, r1, (unsigned long)GetLastError());

        SetLastError(SEED);
        int r2 = SetDIBitsToDevice(dcs[k], 0, 0, 8000, 8000, 0, 0, 0, 8000, bad, &bi, DIB_RGB_COLORS);
        CHECK(r2 == 0 && GetLastError() == SEED,
              "metafile[%d] SetDIBitsToDevice huge bad bits r=%d gle=%#lx", k, r2, (unsigned long)GetLastError());
    }

    HENHMETAFILE he = CloseEnhMetaFile(emf);
    HMETAFILE hw = CloseMetaFile(wmf);
    ENHMETAHEADER eh;
    memset(&eh, 0, sizeof(eh));
    CHECK(he && GetEnhMetaFileHeader(he, sizeof(eh), &eh) && eh.nRecords == 2,
          "EMF huge bad bits produced unexpected records=%lu", (unsigned long)eh.nRecords);
    CHECK(hw && GetMetaFileBitsEx(hw, 0, NULL) == 24, "WMF huge bad bits produced unexpected records");
    if (he) DeleteEnhMetaFile(he);
    if (hw) DeleteMetaFile(hw);
}

int main(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD ps = si.dwPageSize;
    /* Layout: [0: RW] [1: NOACCESS] [2: RW] [3: READONLY] */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, ps * 4, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 4 pages");
    if (!pages) return 1;

    BYTE *bad = pages + ps;
    BYTE *rdonly = pages + ps * 3;
    /* rdonly[0..7] = {16, 16} for straddle (RECT*)(rdonly-8); rdonly+16 = {0, 0, 16, 16} for pure RO */
    ((LONG *)rdonly)[0] = 16;
    ((LONG *)rdonly)[1] = 16;
    RECT *ro_rc = (RECT *)(rdonly + 16);
    ro_rc->left = 0; ro_rc->top = 0; ro_rc->right = 16; ro_rc->bottom = 16;

    DWORD oldp = 0;
    CHECK(VirtualProtect(bad, ps, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
    CHECK(VirtualProtect(rdonly, ps, PAGE_READONLY, &oldp), "VirtualProtect READONLY");

    test_getdibits_44b_guard(bad);
    test_s121_open_23_windowtext(bad);
    test_s121_open_24_swp_toggle();
    test_s121_open_25_desktop_winlong();
    test_s121_open_29_bitblt_neg_dims();
    test_s121_open_42_colorref_hibyte();
    test_drawedge_bf_adjust_ro(rdonly);
    test_metafile_huge_unreadable_bits(bad);

    VirtualFree(pages, 0, MEM_RELEASE);

    if (g_fail) {
        printf("TEST_GDI_S120_S121_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_GDI_S120_S121_1440 OK\n");
    return 0;
}
