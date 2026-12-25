/* Regression test for Bodycam P0 black-rectangle bug:
 * Held window DCs (persistent GetDC / CS_OWNDC / CS_CLASSDC without ReleaseDC,
 * EndPaint, or GdiFlush) must present to Wayland on frame-transfer blits and
 * message-pump/wait boundaries, while BeginPaint..EndPaint must NOT present
 * prematurely. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

typedef int   (WINAPI *test_msg_fn)(int what, HWND h);
typedef DWORD (WINAPI *wl_pixel_fn)(HWND h, int x, int y);
typedef int   (WINAPI *wl_frames_fn)(HWND h, int x, int y, DWORD *px, RECT *dmg, int max);

static test_msg_fn  g_test_msg;
static wl_pixel_fn  g_wl_pixel;
static wl_frames_fn g_wl_frames;
static int          g_wl_active;

static void pump_all(void)
{
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

/* Wait up to 300 ms for a Wayland window to receive its initial configure/show */
static void wait_mapped(HWND h)
{
    if (!g_wl_active) {
        pump_all();
        return;
    }
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 250) {
        pump_all();
        if (g_wl_frames && g_wl_frames(h, 40, 40, NULL, NULL, 0) >= 0) break;
        Sleep(10);
    }
    pump_all();
}

/* Read Wayland frame pixel, waiting briefly only if a commit is pending buffer release */
static DWORD wait_wl_pixel(HWND h, int x, int y, DWORD want)
{
    if (!g_wl_active || !g_wl_pixel) return want;
    DWORD px = g_wl_pixel(h, x, y);
    if (px == want) return px;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 250) {
        pump_all();
        px = g_wl_pixel(h, x, y);
        if (px == want) return px;
        Sleep(5);
    }
    return px;
}

static void fill_dib32(DWORD *bits, int w, int h, DWORD bgrx)
{
    int n = w * h;
    for (int i = 0; i < n; i++) bits[i] = bgrx;
}

static HBITMAP make_dib32(HDC ref, int w, int h, DWORD **out_bits)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP hb = CreateDIBSection(ref, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (out_bits) *out_bits = (DWORD *)bits;
    return hb;
}

/* SDL2 / Bodycam WndProc: validates WM_PAINT without BeginPaint/EndPaint */
static LRESULT CALLBACK sdl_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        ValidateRect(h, NULL);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

/* Case 1: Bodycam / SDL2 exact pattern: CS_OWNDC + persistent GetDC + BitBlt (no ReleaseDC/EndPaint/GdiFlush) */
static void test_cs_owndc_bitblt(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = sdl_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"BodycamSdlOwnDc1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW CS_OWNDC failed");

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"bodycam-owndc",
                             WS_POPUP | WS_VISIBLE, 10, 10, 200, 120,
                             NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW CS_OWNDC failed");
    if (!h) return;
    wait_mapped(h);

    HDC hdc = GetDC(h);
    CHECK(hdc != NULL, "GetDC(CS_OWNDC) failed");
    HDC mdc = CreateCompatibleDC(hdc);
    DWORD *bits = NULL;
    HBITMAP bmp = make_dib32(hdc, 200, 120, &bits);
    CHECK(mdc && bmp && bits, "CreateDIBSection failed");
    HGDIOBJ old = SelectObject(mdc, bmp);

    /* Frame 1: bright green (0x10D020) via BitBlt without ReleaseDC / GdiFlush / PeekMessage */
    fill_dib32(bits, 200, 120, 0xFF10D020u);
    int before = g_test_msg(2, h);
    CHECK(BitBlt(hdc, 0, 0, 200, 120, mdc, 0, 0, SRCCOPY), "BitBlt frame 1 failed");
    int after1 = g_test_msg(2, h);
    CHECK(after1 > before, "CS_OWNDC BitBlt frame 1 did not present (before=%d after=%d)", before, after1);
    if (g_wl_active) {
        DWORD px = wait_wl_pixel(h, 100, 60, 0x10D020u);
        CHECK(px == 0x10D020u, "CS_OWNDC BitBlt frame 1 wl pixel=%06lx want=10d020", (unsigned long)px);
    }

    /* Frame 2: bright red (0xE02030) on the same persistent DC */
    fill_dib32(bits, 200, 120, 0xFFE02030u);
    before = g_test_msg(2, h);
    CHECK(BitBlt(hdc, 0, 0, 200, 120, mdc, 0, 0, SRCCOPY), "BitBlt frame 2 failed");
    int after2 = g_test_msg(2, h);
    CHECK(after2 > before, "CS_OWNDC BitBlt frame 2 did not present (before=%d after=%d)", before, after2);
    if (g_wl_active) {
        DWORD px = wait_wl_pixel(h, 100, 60, 0xE02030u);
        CHECK(px == 0xE02030u, "CS_OWNDC BitBlt frame 2 wl pixel=%06lx want=e02030", (unsigned long)px);
    }

    /* No double-flush on subsequent PeekMessageW when nothing else was drawn */
    before = g_test_msg(2, h);
    pump_all();
    CHECK(g_test_msg(2, h) == before, "extra present on PeekMessageW after clean BitBlt (%d -> %d)", before, g_test_msg(2, h));

    SelectObject(mdc, old);
    DeleteObject(bmp);
    DeleteDC(mdc);
    DestroyWindow(h);
}

/* Case 2 & 3: Plain persistent GetDC + primitive-only draws (FillRect/PatBlt/TextOut) + PeekMessageW / MsgWaitForMultipleObjectsEx */
static void test_held_primitives_and_pump(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = sdl_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"BodycamHeldPrim1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW prim failed");

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"bodycam-prim",
                             WS_POPUP | WS_VISIBLE, 220, 10, 200, 120,
                             NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW prim failed");
    if (!h) return;
    wait_mapped(h);

    HDC hdc = GetDC(h);
    CHECK(hdc != NULL, "GetDC(prim) failed");

    /* Draw FillRect + PatBlt + TextOutW without ReleaseDC/GdiFlush/BitBlt */
    int before = g_test_msg(2, h);
    RECT r = { 0, 0, 200, 120 };
    HBRUSH blue = CreateSolidBrush(RGB(0x20, 0x40, 0xF0));
    FillRect(hdc, &r, blue);
    HBRUSH cyan = CreateSolidBrush(RGB(0x10, 0xE0, 0xE0));
    HGDIOBJ ob = SelectObject(hdc, cyan);
    PatBlt(hdc, 120, 10, 60, 40, PATCOPY);
    SelectObject(hdc, ob);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(0xFF, 0xFF, 0xFF));
    TextOutW(hdc, 10, 90, L"Held", 4);
    DeleteObject(blue);
    DeleteObject(cyan);

    /* Must coalesce before PeekMessageW (no mid-frame tear per primitive) */
    CHECK(g_test_msg(2, h) == before, "primitive draws flushed before PeekMessageW (%d -> %d)", before, g_test_msg(2, h));

    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE);
    int after = g_test_msg(2, h);
    CHECK(after == before + 1, "PeekMessageW did not flush held primitives once (before=%d after=%d)", before, after);
    if (g_wl_active) {
        DWORD px1 = wait_wl_pixel(h, 40, 40, 0x2040F0u);
        DWORD px2 = wait_wl_pixel(h, 150, 30, 0x10E0E0u);
        CHECK(px1 == 0x2040F0u, "held FillRect wl pixel=%06lx want=2040f0", (unsigned long)px1);
        CHECK(px2 == 0x10E0E0u, "held PatBlt wl pixel=%06lx want=10e0e0", (unsigned long)px2);
    }

    /* Second PeekMessageW with no new draws must NOT present again */
    PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE);
    CHECK(g_test_msg(2, h) == after, "double present on second PeekMessageW (%d -> %d)", after, g_test_msg(2, h));

    /* MsgWaitForMultipleObjectsEx(0, NULL, 0, ...) must also flush held draws */
    before = g_test_msg(2, h);
    HBRUSH yellow = CreateSolidBrush(RGB(0xF0, 0xE0, 0x10));
    FillRect(hdc, &r, yellow);
    DeleteObject(yellow);
    CHECK(g_test_msg(2, h) == before, "FillRect flushed before MsgWait");
    MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, 0);
    after = g_test_msg(2, h);
    CHECK(after == before + 1, "MsgWaitForMultipleObjectsEx did not flush held FillRect (before=%d after=%d)", before, after);
    if (g_wl_active) {
        DWORD px = wait_wl_pixel(h, 40, 40, 0xF0E010u);
        CHECK(px == 0xF0E010u, "MsgWait held FillRect wl pixel=%06lx want=f0e010", (unsigned long)px);
    }

    DestroyWindow(h);
}

/* Case 4: Other frame-transfer blits (StretchBlt, StretchDIBits, SetDIBitsToDevice, AlphaBlend, TransparentBlt, MaskBlt, PlgBlt) */
static void test_other_blits_held_dc(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = sdl_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"BodycamBlits1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW blits failed");

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"bodycam-blits",
                             WS_POPUP | WS_VISIBLE, 10, 150, 128, 128,
                             NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW blits failed");
    if (!h) return;
    wait_mapped(h);

    HDC hdc = GetDC(h);
    HDC mdc = CreateCompatibleDC(hdc);
    DWORD *bits = NULL;
    HBITMAP bmp = make_dib32(hdc, 64, 64, &bits);
    HGDIOBJ old = SelectObject(mdc, bmp);

    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = -64;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    /* StretchBlt -> 0x30A0F0 */
    fill_dib32(bits, 64, 64, 0xFF30A0F0u);
    int b = g_test_msg(2, h);
    CHECK(StretchBlt(hdc, 0, 0, 128, 128, mdc, 0, 0, 64, 64, SRCCOPY), "StretchBlt failed");
    CHECK(g_test_msg(2, h) > b, "StretchBlt did not present held DC");
    if (g_wl_active) CHECK(wait_wl_pixel(h, 64, 64, 0x30A0F0u) == 0x30A0F0u, "StretchBlt wl pixel mismatch");

    /* StretchDIBits -> 0xA030F0 */
    fill_dib32(bits, 64, 64, 0xFFA030F0u);
    b = g_test_msg(2, h);
    CHECK(StretchDIBits(hdc, 0, 0, 128, 128, 0, 0, 64, 64, bits, &bi, DIB_RGB_COLORS, SRCCOPY) > 0, "StretchDIBits failed");
    CHECK(g_test_msg(2, h) > b, "StretchDIBits did not present held DC");
    if (g_wl_active) CHECK(wait_wl_pixel(h, 64, 64, 0xA030F0u) == 0xA030F0u, "StretchDIBits wl pixel mismatch");

    /* SetDIBitsToDevice -> 0x40C080 */
    fill_dib32(bits, 64, 64, 0xFF40C080u);
    b = g_test_msg(2, h);
    CHECK(SetDIBitsToDevice(hdc, 0, 0, 64, 64, 0, 0, 0, 64, bits, &bi, DIB_RGB_COLORS) > 0, "SetDIBitsToDevice failed");
    CHECK(g_test_msg(2, h) > b, "SetDIBitsToDevice did not present held DC");
    if (g_wl_active) CHECK(wait_wl_pixel(h, 32, 32, 0x40C080u) == 0x40C080u, "SetDIBitsToDevice wl pixel mismatch");

    /* AlphaBlend -> 0xD06020 */
    fill_dib32(bits, 64, 64, 0xFFD06020u);
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, 0 };
    b = g_test_msg(2, h);
    CHECK(AlphaBlend(hdc, 0, 0, 128, 128, mdc, 0, 0, 64, 64, bf), "AlphaBlend failed");
    CHECK(g_test_msg(2, h) > b, "AlphaBlend did not present held DC");
    if (g_wl_active) CHECK(wait_wl_pixel(h, 64, 64, 0xD06020u) == 0xD06020u, "AlphaBlend wl pixel mismatch");

    /* TransparentBlt -> 0x20B050 */
    fill_dib32(bits, 64, 64, 0xFF20B050u);
    b = g_test_msg(2, h);
    CHECK(TransparentBlt(hdc, 0, 0, 128, 128, mdc, 0, 0, 64, 64, RGB(0, 0, 0)), "TransparentBlt failed");
    CHECK(g_test_msg(2, h) > b, "TransparentBlt did not present held DC");
    if (g_wl_active) CHECK(wait_wl_pixel(h, 64, 64, 0x20B050u) == 0x20B050u, "TransparentBlt wl pixel mismatch");

    /* MaskBlt -> 0x9050D0 (all-1 mono mask so foreground SRCCOPY applies everywhere) */
    BYTE mask_bits[64 * 8];
    memset(mask_bits, 0xFF, sizeof mask_bits);
    HBITMAP mask = CreateBitmap(64, 64, 1, 1, mask_bits);
    fill_dib32(bits, 64, 64, 0xFF9050D0u);
    b = g_test_msg(2, h);
    CHECK(MaskBlt(hdc, 0, 0, 64, 64, mdc, 0, 0, mask, 0, 0, MAKEROP4(SRCCOPY, BLACKNESS)), "MaskBlt failed");
    CHECK(g_test_msg(2, h) > b, "MaskBlt did not present held DC");
    if (g_wl_active) CHECK(wait_wl_pixel(h, 32, 32, 0x9050D0u) == 0x9050D0u, "MaskBlt wl pixel mismatch");
    DeleteObject(mask);

    /* PlgBlt (axis-aligned) -> 0xC09030 */
    POINT pts[3] = { { 0, 0 }, { 128, 0 }, { 0, 128 } };
    fill_dib32(bits, 64, 64, 0xFFC09030u);
    b = g_test_msg(2, h);
    CHECK(PlgBlt(hdc, pts, mdc, 0, 0, 64, 64, NULL, 0, 0), "PlgBlt failed");
    CHECK(g_test_msg(2, h) > b, "PlgBlt did not present held DC");
    if (g_wl_active) CHECK(wait_wl_pixel(h, 64, 64, 0xC09030u) == 0xC09030u, "PlgBlt wl pixel mismatch");

    SelectObject(mdc, old);
    DeleteObject(bmp);
    DeleteDC(mdc);
    DestroyWindow(h);
}

/* Case 5: BeginPaint..EndPaint must NOT present prematurely on BitBlt or PeekMessageW */
static int g_bp_pre_presents;
static int g_bp_ran;
static LRESULT CALLBACK bp_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        int b = g_test_msg(2, h);
        HDC mdc = CreateCompatibleDC(dc);
        DWORD *bits = NULL;
        HBITMAP bmp = make_dib32(dc, 120, 80, &bits);
        HGDIOBJ old = SelectObject(mdc, bmp);
        fill_dib32(bits, 120, 80, 0xFF70B030u);
        BitBlt(dc, 0, 0, 120, 80, mdc, 0, 0, SRCCOPY);
        MSG dummy;
        PeekMessageW(&dummy, NULL, WM_USER, WM_USER, PM_NOREMOVE);
        g_bp_pre_presents = g_test_msg(2, h) - b;
        SelectObject(mdc, old);
        DeleteObject(bmp);
        DeleteDC(mdc);
        EndPaint(h, &ps);
        g_bp_ran++;
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_beginpaint_no_early_present(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = bp_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"BodycamBpGuard1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW bp failed");

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"bodycam-bp",
                             WS_POPUP | WS_VISIBLE, 220, 150, 120, 80,
                             NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW bp failed");
    if (!h) return;
    wait_mapped(h);

    g_bp_ran = 0;
    g_bp_pre_presents = -1;
    int before = g_test_msg(2, h);
    InvalidateRect(h, NULL, FALSE);
    UpdateWindow(h);
    pump_all();
    CHECK(g_bp_ran == 1, "WM_PAINT did not run (%d)", g_bp_ran);
    CHECK(g_bp_pre_presents == 0, "BeginPaint presented early during BitBlt/PeekMessage (%d)", g_bp_pre_presents);
    CHECK(g_test_msg(2, h) > before, "EndPaint did not present");
    if (g_wl_active) {
        DWORD px = wait_wl_pixel(h, 60, 40, 0x70B030u);
        CHECK(px == 0x70B030u, "BeginPaint/EndPaint wl pixel=%06lx want=70b030", (unsigned long)px);
    }
    DestroyWindow(h);
}

/* Case 6: WM_PAINT using held GetDC + FillRect + ValidateRect (no BeginPaint/EndPaint/ReleaseDC) */
static HDC g_wmp_held_dc;
static int g_wmp_ran;
static LRESULT CALLBACK wmp_held_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        if (!g_wmp_held_dc) g_wmp_held_dc = GetDC(h);
        RECT r = { 0, 0, 120, 80 };
        HBRUSH br = CreateSolidBrush(RGB(0x50, 0x90, 0xD0));
        FillRect(g_wmp_held_dc, &r, br);
        DeleteObject(br);
        ValidateRect(h, NULL);
        g_wmp_ran++;
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_wmpaint_held_getdc(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = wmp_held_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"BodycamWmpHeld1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW wmp_held failed");

    g_wmp_held_dc = NULL;
    g_wmp_ran = 0;
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"bodycam-wmp-held",
                             WS_POPUP | WS_VISIBLE, 360, 150, 120, 80,
                             NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW wmp_held failed");
    if (!h) return;
    wait_mapped(h);

    g_wmp_ran = 0;
    int before = g_test_msg(2, h);
    InvalidateRect(h, NULL, FALSE);
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    CHECK(g_wmp_ran >= 1, "wmp_held WM_PAINT did not run");
    CHECK(g_test_msg(2, h) > before, "WM_PAINT held GetDC + ValidateRect did not present after paint batch (before=%d after=%d)", before, g_test_msg(2, h));
    if (g_wl_active) {
        DWORD px = wait_wl_pixel(h, 60, 40, 0x5090D0u);
        CHECK(px == 0x5090D0u, "WM_PAINT held GetDC wl pixel=%06lx want=5090d0", (unsigned long)px);
    }
    DestroyWindow(h);
}

/* Case 7: UpdateWindow / RedrawWindow(RDW_UPDATENOW) with held CS_OWNDC BitBlt + FillRect + ValidateRect
 * must present immediately on return from UpdateWindow BEFORE any PeekMessageW (review R1 finding #1) */
static HDC g_upd_held_dc;
static HDC g_upd_mdc;
static int g_upd_ran;
static LRESULT CALLBACK upd_held_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        if (!g_upd_held_dc) g_upd_held_dc = GetDC(h);
        RECT r = { 0, 0, 60, 80 };
        HBRUSH br = CreateSolidBrush(RGB(0xB0, 0x40, 0x80));
        FillRect(g_upd_held_dc, &r, br);
        DeleteObject(br);
        if (g_upd_mdc) BitBlt(g_upd_held_dc, 60, 0, 60, 80, g_upd_mdc, 0, 0, SRCCOPY);
        ValidateRect(h, NULL);
        g_upd_ran++;
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_updatewindow_held_dc(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = upd_held_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"BodycamUpdHeld1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW upd_held failed");

    g_upd_held_dc = NULL;
    g_upd_mdc = NULL;
    g_upd_ran = 0;
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"bodycam-upd-held",
                             WS_POPUP | WS_VISIBLE, 360, 10, 120, 80,
                             NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW upd_held failed");
    if (!h) return;
    wait_mapped(h);

    HDC hdc = GetDC(h);
    g_upd_held_dc = hdc;
    g_upd_mdc = CreateCompatibleDC(hdc);
    DWORD *bits = NULL;
    HBITMAP bmp = make_dib32(hdc, 60, 80, &bits);
    HGDIOBJ old = SelectObject(g_upd_mdc, bmp);
    fill_dib32(bits, 60, 80, 0xFF30D090u);

    g_upd_ran = 0;
    int before = g_test_msg(2, h);
    InvalidateRect(h, NULL, FALSE);
    UpdateWindow(h);
    /* Must ALREADY have presented on return from UpdateWindow, BEFORE any PeekMessageW! */
    int after = g_test_msg(2, h);
    CHECK(g_upd_ran == 1, "UpdateWindow held WM_PAINT did not run (%d)", g_upd_ran);
    CHECK(after > before, "UpdateWindow held DC did not present before PeekMessageW (before=%d after=%d)", before, after);
    if (g_wl_active) {
        DWORD px1 = wait_wl_pixel(h, 30, 40, 0xB04080u);
        DWORD px2 = wait_wl_pixel(h, 90, 40, 0x30D090u);
        CHECK(px1 == 0xB04080u, "UpdateWindow held FillRect wl pixel=%06lx want=b04080", (unsigned long)px1);
        CHECK(px2 == 0x30D090u, "UpdateWindow held BitBlt wl pixel=%06lx want=30d090", (unsigned long)px2);
    }

    SelectObject(g_upd_mdc, old);
    DeleteObject(bmp);
    DeleteDC(g_upd_mdc);
    g_upd_mdc = NULL;
    DestroyWindow(h);
}

int main(void)
{
    HMODULE u = GetModuleHandleW(L"user32.dll");
    g_test_msg = (test_msg_fn)(void *)GetProcAddress(u, "TitaniaTestMsg");
    g_wl_pixel = (wl_pixel_fn)(void *)GetProcAddress(u, "TitaniaWlFramePixel");
    g_wl_frames = (wl_frames_fn)(void *)GetProcAddress(u, "TitaniaWlTestFrames");
    CHECK(g_test_msg != NULL && g_test_msg(2, NULL) >= 0, "TITANIA_TEST_HOOKS=1 required");
    if (!g_test_msg) return 1;

    int need_wl = getenv("BODYCAM_NEED_WAYLAND") && atoi(getenv("BODYCAM_NEED_WAYLAND")) != 0;
    /* Probe whether Wayland compositor is live */
    WNDCLASSW pwc;
    memset(&pwc, 0, sizeof pwc);
    pwc.lpfnWndProc = DefWindowProcW;
    pwc.hInstance = GetModuleHandleW(NULL);
    pwc.lpszClassName = L"BodycamWlProbe1440";
    RegisterClassW(&pwc);
    HWND ph = CreateWindowExW(0, pwc.lpszClassName, L"p", WS_POPUP | WS_VISIBLE, 0, 0, 32, 32, NULL, NULL, pwc.hInstance, NULL);
    g_wl_active = (ph && g_wl_frames && g_wl_frames(ph, 8, 8, NULL, NULL, 0) >= 0) ? 1 : 0;
    if (ph) DestroyWindow(ph);
    if (need_wl) CHECK(g_wl_active == 1, "BODYCAM_NEED_WAYLAND=1 set but Wayland compositor inactive");

    test_cs_owndc_bitblt();
    test_held_primitives_and_pump();
    test_other_blits_held_dc();
    test_beginpaint_no_early_present();
    test_wmpaint_held_getdc();
    test_updatewindow_held_dc();

    if (!fails) printf("TEST_BODYCAM_GDI_PRESENT_1440 OK (wayland=%d)\n", g_wl_active);
    return fails ? 1 : 0;
}
