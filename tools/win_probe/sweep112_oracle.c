/*
 * sweep112_oracle.c - open window and drawing questions of wave 1440 (frame and row format: q1440.h).
 *   gui_env          window station, desktop, foreground window, composition, screen, SPI_GETMOUSEWHEELROUTING
 *   flash            FlashWindow(Ex) on active, inactive, hidden, minimized windows, twice in a row, after activation
 *   newarea          colour of client area that a growing window without a background brush uncovers
 *   gdi.<bpp>        drawing on a DIB section whose pixels are (partly) PAGE_NOACCESS or PAGE_READONLY
 *   gdiptr           bad pointers: strings, dx arrays, rectangles, bits, outputs
 *   text             GetBoundsRect after text; GetTextExtentPointI; text on and beside one protected page
 *   wgl              what a failing wglMakeCurrent does to the current context
 *   shared_images    LR_SHARED, LoadIcon, LoadCursor from two threads
 *   classes, browser window classes of the web browser control; javascript:, mailto:, Save, IViewObject::Draw
 */
#include "q1440.h"
#include <ole2.h>
#include <exdisp.h>
#include <mshtml.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "msimg32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#endif

static char g_log[600];     /* WM_NCACTIVATE messages since the last reset */
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCACTIVATE && strlen(g_log) < sizeof g_log - 40) sprintf(g_log + strlen(g_log), "%d", (int)wp);
    if (m == WM_PAINT && GetWindowLongPtrW(w, GWLP_USERDATA) == 1) { ValidateRect(w, NULL); return 0; }     /* paints nothing */
    if (m == WM_PAINT && GetWindowLongPtrW(w, GWLP_USERDATA) == 2) { PAINTSTRUCT ps; BeginPaint(w, &ps); EndPaint(w, &ps); return 0; }
    return DefWindowProcW(w, m, wp, lp);
}
static void pump(DWORD ms)
{
    ULONGLONG end = GetTickCount64() + ms;
    MSG m;
    for (;;) {
        ULONGLONG now = GetTickCount64();
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if (now >= end) return;
        MsgWaitForMultipleObjects(0, NULL, FALSE, (DWORD)(end - now), QS_ALLINPUT);
    }
}
static void reg_class(const WCHAR *name, HBRUSH bg, UINT style)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = proc; wc.lpszClassName = name; wc.hbrBackground = bg; wc.style = style; wc.hInstance = GetModuleHandleW(NULL);
    wc.hCursor = LoadCursorW(NULL, (WCHAR *)IDC_ARROW);
    RegisterClassW(&wc);
}
static HWND window(const WCHAR *cls, DWORD style, int x, int y, int cx, int cy)
{
    return CreateWindowExW(0, cls, L"q1440", style, x, y, cx, cy, NULL, NULL, GetModuleHandleW(NULL), NULL);
}

static void grp_gui_env(int arg)
{
    HMODULE d = LoadLibraryW(L"dwmapi.dll");
    PF(HRESULT, (WINAPI *comp))(BOOL *) = d ? GET(d, "DwmIsCompositionEnabled") : NULL;
    WCHAR ws[64] = L"?", dk[64] = L"?";
    DWORD n;
    BOOL on = -1;
    int v, i;
    HWND w;
    (void)arg;
    GetUserObjectInformationW(GetProcessWindowStation(), UOI_NAME, ws, sizeof ws, &n);
    GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), UOI_NAME, dk, sizeof dk, &n);
    if (comp) comp(&on);
    reg_class(L"QEnv", (HBRUSH)(COLOR_WINDOW + 1), 0);
    INFO("desktop", "station=%ls desktop=%ls foreground_before=%d composition=%d screen=%dx%d bpp=%d remote=%d", ws, dk, GetForegroundWindow() != NULL, on, GetSystemMetrics(SM_CXSCREEN),
         GetSystemMetrics(SM_CYSCREEN), GetDeviceCaps(GetDC(NULL), BITSPIXEL), GetSystemMetrics(SM_REMOTESESSION));
    w = window(L"QEnv", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 200, 100);
    pump(300);
    {
        USEROBJECTFLAGS uf = { 0, 0, 0 };
        DWORD ses = 99;
        GetUserObjectInformationW(GetProcessWindowStation(), UOI_FLAGS, &uf, sizeof uf, &n);
        ProcessIdToSessionId(GetCurrentProcessId(), &ses);
        INFO("session", "interactive_station=%d session=%lu console_session=%lu shell_window=%d input_desktop=%d", (uf.dwFlags & WSF_VISIBLE) != 0, ses, WTSGetActiveConsoleSessionId(), GetShellWindow() != NULL,
             OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS) != NULL);
    }
    INFO("own_window", "foreground=%d active=%d", GetForegroundWindow() == w, GetActiveWindow() == w);
    DestroyWindow(w);
    if (CASE("SPI_GETMOUSEWHEELROUTING")) { v = 0x5555; CALL(SystemParametersInfoW(0x201C, 0, &v, 0)); ROW("value=%d", v); }
    if (CASE("SPI_GETMOUSEWHEELROUTING.uiParam4")) { v = 0x5555; CALL(SystemParametersInfoW(0x201C, 4, &v, 0)); ROW("value=%d", v); }
    if (CASE("SPI_GETMOUSEWHEELROUTING.null")) { CALL(SystemParametersInfoW(0x201C, 0, NULL, 0)); ROW(NULL); }
    for (i = 0; i < 4; i++) {
        WCHAR t[32] = L"";
        DWORD z = sizeof t;
        HKEY k;
        LONG r = RegOpenKeyExW(i & 1 ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER, L"Control Panel\\Desktop", 0, KEY_READ, &k);
        const WCHAR *vn = i & 2 ? L"MouseWheelRouting" : L"ForegroundFlashCount";
        DWORD ty = 0;
        if (!r) { r = RegQueryValueExW(k, vn, NULL, &ty, (BYTE *)t, &z); RegCloseKey(k); }
        INFO(i == 0 ? "reg.hkcu.flashcount" : i == 1 ? "reg.hklm.flashcount" : i == 2 ? "reg.hkcu.wheelrouting" : "reg.hklm.wheelrouting", "result=%ld type=%lu value=%ld", r, ty,
             !r && ty == REG_DWORD ? (long)(t[0] | t[1] << 16) : -1L);
    }
}

/* ==== flashing ==== */
static HWND g_other;
static HWND flash_window(int state)     /* 0 active, 1 inactive, 2 hidden, 3 minimized */
{
    HWND w = window(L"QFlash", WS_OVERLAPPEDWINDOW | (state == 2 ? 0 : WS_VISIBLE), 20, 20, 200, 100);
    if (state == 1 || state == 2) { g_other = window(L"QFlash", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 300, 20, 200, 100); }
    if (state == 3) ShowWindow(w, SW_MINIMIZE);
    pump(60);
    return w;
}
static void flash_done(HWND w)
{
    FLASHWINFO fi = { sizeof fi, w, FLASHW_STOP, 0, 0 };
    FlashWindowEx(&fi);
    DestroyWindow(w);
    if (g_other) DestroyWindow(g_other);
    g_other = NULL;
    pump(10);
}
static BOOL flash(HWND w, DWORD flags, UINT count, DWORD ms)
{
    FLASHWINFO fi = { sizeof fi, w, flags, count, ms };
    return FlashWindowEx(&fi);
}
static void grp_flash(int arg)
{
    static const struct { const char *n; DWORD f; } fl[] = { { "STOP", 0 }, { "CAPTION", 1 }, { "TRAY", 2 }, { "ALL", 3 }, { "TIMER", 4 }, { "ALL_TIMER", 7 }, { "TIMERNOFG", 12 },
                                                             { "ALL_TIMERNOFG", 15 }, { "unknown_flag_10", 0x10 } };
    static const char *const sn[] = { "active", "inactive", "hidden", "minimized" };
    int s, i, k, r[8];
    DWORD e[8];
    HWND w;
    (void)arg;
    reg_class(L"QFlash", (HBRUSH)(COLOR_WINDOW + 1), 0);
    for (s = 0; s < 4; s++) {
        for (i = 0; i < 9; i++) for (k = 0; k < 2; k++) {       /* the same call four times; k: uCount 0 or 3 */
            int j;
            if (!CASE("FlashWindowEx.%s.%s.count%d", sn[s], fl[i].n, k * 3)) continue;
            w = flash_window(s);
            g_log[0] = 0;
            for (j = 0; j < 4; j++) { CALL(flash(w, fl[i].f, (UINT)k * 3, 200)); r[j] = (int)g_ret; e[j] = g_err; }
            CALL(flash(w, FLASHW_STOP, 0, 0)); r[4] = (int)g_ret;
            CALL(flash(w, FLASHW_STOP, 0, 0)); r[5] = (int)g_ret;
            g_ret = r[0]; g_err = e[0];
            ROW("four_times=%d%d%d%d then_stop=%d%d ncactivate=%s foreground=%d active=%d", r[0], r[1], r[2], r[3], r[4], r[5], g_log, GetForegroundWindow() == w, GetActiveWindow() == w);
            flash_done(w);
        }
        for (i = 0; i < 8; i++) {           /* the bits of i: the three bInvert arguments */
            int j;
            if (!CASE("FlashWindow.%s.invert%d%d%d", sn[s], i >> 2, i >> 1 & 1, i & 1)) continue;
            w = flash_window(s);
            g_log[0] = 0;
            for (j = 0; j < 3; j++) { CALL(FlashWindow(w, i >> (2 - j) & 1)); r[j] = (int)g_ret; e[j] = g_err; }
            g_ret = r[0]; g_err = e[0];
            ROW("three_times=%d%d%d ncactivate=%s foreground=%d active=%d", r[0], r[1], r[2], g_log, GetForegroundWindow() == w, GetActiveWindow() == w);
            flash_done(w);
        }
        for (i = 0; i < 4; i++) {           /* with time, and with a change of the active window, between the calls */
            static const char *const how[] = { "timer3_wait_1s", "timer3_wait_100ms", "invert_then_activate", "invert_then_deactivate" };
            if (!CASE("sequence.%s.%s", sn[s], how[i])) continue;
            w = flash_window(s);
            g_log[0] = 0;
            CALL(i < 2 ? flash(w, FLASHW_ALL | FLASHW_TIMER, 3, 200) : FlashWindow(w, TRUE)); r[0] = (int)g_ret; e[0] = g_err;
            if (i == 0) pump(1000);
            if (i == 1) pump(100);
            if (i == 2) { SetForegroundWindow(w); pump(120); }
            if (i == 3) { HWND n = window(L"QFlash", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 300, 200, 200, 100); pump(120); if (!g_other) g_other = n; }
            CALL(FlashWindow(w, TRUE)); r[1] = (int)g_ret;
            CALL(FlashWindow(w, FALSE)); r[2] = (int)g_ret;
            CALL(flash(w, FLASHW_STOP, 0, 0)); r[3] = (int)g_ret;
            CALL(flash(w, FLASHW_ALL, 1, 0)); r[4] = (int)g_ret;
            g_ret = r[0]; g_err = e[0];
            ROW("then_FlashWindow1=%d FlashWindow0=%d STOP=%d ALL=%d ncactivate=%s foreground=%d", r[1], r[2], r[3], r[4], g_log, GetForegroundWindow() == w);
            flash_done(w);
        }
    }
    if (CASE("wlhints_1759")) {         /* the calls of tests/wlhints.c:1735-1765 in their order */
        HWND a = window(L"QFlash", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 100), b = window(L"QFlash", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 100);
        pump(300);
        CALL(flash(a, FLASHW_ALL | FLASHW_TIMERNOFG, 3, 200)); r[0] = (int)g_ret; e[0] = g_err;
        CALL(FlashWindow(b, TRUE)); r[1] = (int)g_ret;
        CALL(flash(a, FLASHW_STOP, 3, 200)); r[2] = (int)g_ret;
        g_ret = r[0]; g_err = e[0];
        ROW("FlashWindow_b=%d stop_a=%d foreground_b=%d", r[1], r[2], GetForegroundWindow() == b);
        DestroyWindow(a);
        DestroyWindow(b);
    }
    for (i = 0; i < 7; i++) {
        static const char *const bn[] = { "null_info", "hwnd_null", "hwnd_bad", "hwnd_destroyed", "size-1", "size+1", "FlashWindow_null" };
        FLASHWINFO fi = { sizeof fi, NULL, FLASHW_ALL, 1, 0 };
        if (!CASE("bad.%s", bn[i])) continue;
        w = flash_window(0);
        fi.hwnd = w;
        if (i == 1) fi.hwnd = NULL;
        if (i == 2) fi.hwnd = (HWND)(ULONG_PTR)0xdead0;
        if (i == 3) DestroyWindow(w);
        if (i == 4) fi.cbSize--;
        if (i == 5) fi.cbSize++;
        if (i == 6) CALL(FlashWindow(NULL, TRUE)); else CALL(FlashWindowEx(i ? &fi : NULL));
        ROW(NULL);
        flash_done(w);
    }
}

/* ==== the colour of new client area ==== */
static void grp_newarea(int arg)
{
    static const char *const kn[] = { "popup", "overlapped", "popup_redraw_class", "child_of_white_parent" };
    int k, step;
    (void)arg;
    reg_class(L"QNone", NULL, 0);
    reg_class(L"QNoneRedraw", NULL, CS_HREDRAW | CS_VREDRAW);
    reg_class(L"QWhite", GetStockObject(WHITE_BRUSH), 0);
    for (k = 0; k < 4; k++) for (step = 0; step < 3; step++) {
        HWND top = NULL, w;
        HDC dc, scr;
        COLORREF c[10];
        POINT p = { 0, 0 };
        RECT cr;
        HBRUSH red = CreateSolidBrush(RGB(200, 10, 20));
        if (!CASE("%s.%s", kn[k], step == 0 ? "grow" : step == 1 ? "grow_after_ValidateRect" : "grow_after_BeginPaint_EndPaint")) continue;
        if (k == 3) { top = window(L"QWhite", WS_POPUP | WS_VISIBLE, 100, 100, 400, 400); pump(150);
                      w = CreateWindowExW(0, L"QNone", L"", WS_CHILD | WS_VISIBLE, 0, 0, 100, 100, top, NULL, GetModuleHandleW(NULL), NULL); }
        else w = window(k == 2 ? L"QNoneRedraw" : L"QNone", (k == 1 ? WS_OVERLAPPEDWINDOW : WS_POPUP) | WS_VISIBLE, 100, 100, 200, 200);
        SetWindowLongPtrW(w, GWLP_USERDATA, step == 2 ? 2 : 1);
        SetWindowPos(top ? top : w, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
        dc = GetDC(w); scr = GetDC(NULL);
        c[0] = GetPixel(dc, 50, 50);                /* a new window, nothing painted, no message handled */
        pump(150);
        c[1] = GetPixel(dc, 50, 50);
        GetClientRect(w, &cr);
        FillRect(dc, &cr, red);
        GdiFlush();
        c[2] = GetPixel(dc, 50, 50);
        CALL(SetWindowPos(w, NULL, 0, 0, 380, 380, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
        if (step) pump(200);
        c[3] = GetPixel(dc, 50, 50);
        c[4] = GetPixel(dc, 300, 50);
        c[5] = GetPixel(dc, 50, 300);
        c[6] = GetPixel(dc, 300, 300);
        ClientToScreen(w, &p);
        Sleep(150);
        c[7] = GetPixel(scr, p.x + 50, p.y + 50);
        c[8] = GetPixel(scr, p.x + 300, p.y + 50);
        c[9] = GetPixel(scr, p.x + 300, p.y + 300);
        ROW("new=%06lX after_messages=%06lX painted=%06lX old_area=%06lX right=%06lX below=%06lX corner=%06lX screen_old=%06lX screen_right=%06lX screen_corner=%06lX", c[0], c[1], c[2], c[3],
            c[4], c[5], c[6], c[7], c[8], c[9]);
        ReleaseDC(NULL, scr);
        ReleaseDC(w, dc);
        DestroyWindow(w);
        if (top) DestroyWindow(top);
        DeleteObject(red);
        pump(50);
    }
}

/* ==== drawing on protected pixels ==== */
enum { DW = 1024, DH = 64 };        /* at 8, 16, 24 and 32 bpp row 32 starts on a page boundary */
static union { BITMAPINFO bi; BYTE room[sizeof(BITMAPINFOHEADER) + 256 * sizeof(RGBQUAD)]; } g_bi;
static BITMAPINFO *dib_info(int w, int h, int bpp)
{
    int i;
    memset(&g_bi, 0, sizeof g_bi);
    g_bi.bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    g_bi.bi.bmiHeader.biWidth = w; g_bi.bi.bmiHeader.biHeight = h;
    g_bi.bi.bmiHeader.biPlanes = 1; g_bi.bi.bmiHeader.biBitCount = (WORD)bpp;
    if (bpp == 8) for (i = 0; i < 256; i++) g_bi.bi.bmiColors[i].rgbRed = g_bi.bi.bmiColors[i].rgbGreen = g_bi.bi.bmiColors[i].rgbBlue = (BYTE)i;
    return &g_bi.bi;
}
static int differs(const BYTE *p, SIZE_T n, BYTE v) { SIZE_T i; for (i = 0; i < n; i++) if (p[i] != v) return 1; return 0; }

static const char *const g_ops[] = { "TextOutW", "ExtTextOutW", "ExtTextOutW.opaque", "DrawTextW", "FillRect", "Rectangle", "LineTo", "PatBlt", "SetPixel.top", "SetPixel.bottom",
    "GetPixel.top", "GetPixel.bottom", "GradientFill", "ExtFloodFill", "DrawIconEx", "BitBlt.onto", "BitBlt.from", "StretchBlt.onto", "StretchBlt.from", "GetDIBits", "SetDIBits",
    "SetDIBitsToDevice", "StretchDIBits", "InvertRect", "AlphaBlend.onto", "AlphaBlend.from", "BitBlt.onto_itself" };
enum { NOPS = sizeof g_ops / sizeof *g_ops };
static HDC g_dc2;               /* a second, readable 32 bpp section, filled with 0xFF */
static BYTE *g_bits2, *g_buf;
static HBITMAP g_bm;
static HICON g_icon;

static void draw(HDC dc, int op)
{
    RECT rc = { 0, 0, DW, DH };
    TRIVERTEX tv[2] = { { 0, 0, 0x8000, 0x4000, 0xC000, 0 }, { DW, DH, 0xF000, 0xF000, 0x2000, 0 } };
    GRADIENT_RECT gr = { 0, 1 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
    static const WCHAR t[] = L"Wave 1440 text";
    switch (op) {
    case 0: CALL(TextOutW(dc, 10, 20, t, 14)); break;
    case 1: CALL(ExtTextOutW(dc, 10, 20, 0, NULL, t, 14, NULL)); break;
    case 2: CALL(ExtTextOutW(dc, 10, 20, ETO_OPAQUE, &rc, t, 14, NULL)); break;
    case 3: CALL(DrawTextW(dc, t, 14, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE)); break;
    case 4: CALL(FillRect(dc, &rc, GetStockObject(WHITE_BRUSH))); break;
    case 5: CALL(Rectangle(dc, 0, 0, DW, DH)); break;
    case 6: MoveToEx(dc, 0, 0, NULL); CALL(LineTo(dc, DW, DH)); break;
    case 7: CALL(PatBlt(dc, 0, 0, DW, DH, WHITENESS)); break;
    case 8: CALL(SetPixel(dc, 5, 5, RGB(255, 255, 255))); break;
    case 9: CALL(SetPixel(dc, 5, 40, RGB(255, 255, 255))); break;
    case 10: CALL(GetPixel(dc, 5, 5)); break;
    case 11: CALL(GetPixel(dc, 5, 40)); break;
    case 12: CALL(GradientFill(dc, tv, 2, &gr, 1, GRADIENT_FILL_RECT_H)); break;
    case 13: CALL(ExtFloodFill(dc, 5, 5, RGB(0, 0, 0), FLOODFILLSURFACE)); break;
    case 14: CALL(DrawIconEx(dc, 10, 16, g_icon, 32, 32, 0, NULL, DI_NORMAL)); break;
    case 15: CALL(BitBlt(dc, 0, 0, DW, DH, g_dc2, 0, 0, SRCCOPY)); break;
    case 16: CALL(BitBlt(g_dc2, 0, 0, DW, DH, dc, 0, 0, SRCCOPY)); break;
    case 17: CALL(StretchBlt(dc, 0, 0, DW, DH, g_dc2, 0, 0, DW / 2, DH / 2, SRCCOPY)); break;
    case 18: CALL(StretchBlt(g_dc2, 0, 0, DW / 2, DH / 2, dc, 0, 0, DW, DH, SRCCOPY)); break;
    case 19: CALL(GetDIBits(g_dc2, g_bm, 0, DH, g_buf, dib_info(DW, -DH, 32), DIB_RGB_COLORS)); break;
    case 20: CALL(SetDIBits(g_dc2, g_bm, 0, DH, g_buf, dib_info(DW, -DH, 32), DIB_RGB_COLORS)); break;
    case 21: CALL(SetDIBitsToDevice(dc, 0, 0, DW, DH, 0, 0, 0, DH, g_buf, dib_info(DW, -DH, 32), DIB_RGB_COLORS)); break;
    case 22: CALL(StretchDIBits(dc, 0, 0, DW, DH, 0, 0, DW, DH, g_buf, dib_info(DW, -DH, 32), DIB_RGB_COLORS, SRCCOPY)); break;
    case 23: CALL(InvertRect(dc, &rc)); break;
    case 24: CALL(AlphaBlend(dc, 0, 0, DW, DH, g_dc2, 0, 0, DW, DH, bf)); break;
    case 25: CALL(AlphaBlend(g_dc2, 0, 0, DW, DH, dc, 0, 0, DW, DH, bf)); break;
    case 26: CALL(BitBlt(dc, 0, 0, DW, DH / 2, dc, 0, DH / 2, NOTSRCCOPY)); break;
    }
}

static void grp_gdi(int bpp)
{
    static const char *const pn[] = { "readable", "noaccess", "readonly", "noaccess_lower_half", "readonly_lower_half" };
    SIZE_T half = (SIZE_T)DW * bpp / 8 * (DH / 2);
    int batch, p, op;
    HBITMAP bm2 = CreateDIBSection(NULL, dib_info(DW, -DH, 32), DIB_RGB_COLORS, (void **)&g_bits2, NULL, 0);
    g_dc2 = CreateCompatibleDC(NULL);
    SelectObject(g_dc2, bm2);
    g_buf = VirtualAlloc(NULL, DW * DH * 4, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_icon = LoadIconW(NULL, (WCHAR *)IDI_ERROR);
    for (batch = 0; batch < 2; batch++) for (p = 0; p < 5; p++) for (op = 0; op < NOPS; op++) {
        HDC dc;
        HGDIOBJ old;
        BYTE *bits = NULL;
        DWORD o = 0, x, e, fe, fx, po = 0;
        LONGLONG r;
        int fl, top, bot, dst2, buf;
        HBITMAP sel;
        if (!CASE("%s.batch%s.%s", pn[p], batch ? "1" : "_default", g_ops[op])) continue;
        dc = CreateCompatibleDC(NULL);
        g_bm = CreateDIBSection(NULL, dib_info(DW, -DH, bpp), DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        if (!g_bm || !bits) { SKIPROW("no_section"); DeleteDC(dc); continue; }
        /* GetDIBits and SetDIBits want a bitmap that is not selected */
        sel = op == 19 || op == 20 ? NULL : g_bm;
        old = sel ? SelectObject(dc, sel) : NULL;
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(255, 255, 255));
        SelectObject(dc, GetStockObject(WHITE_PEN));
        SelectObject(dc, GetStockObject(WHITE_BRUSH));
        memset(bits, 0, half * 2);
        memset(g_bits2, 0xFF, DW * DH * 4);
        memset(g_buf, op == 19 ? 0xFF : 0x77, DW * DH * 4);
        GdiFlush();
        GdiSetBatchLimit(batch ? 1 : 0);
        if (p) VirtualProtect(bits + (p >= 3 ? half : 0), p >= 3 ? half : half * 2, p & 1 ? PAGE_NOACCESS : PAGE_READONLY, &o);
        draw(dc, op);
        r = g_ret; e = g_err; x = g_exc;
        CALL(GdiFlush());
        fl = (int)g_ret; fe = g_err; fx = g_exc;
        if (p) VirtualProtect(bits, half * 2, PAGE_READWRITE, &po);
        top = differs(bits, half, 0); bot = differs(bits + half, half, 0);
        dst2 = differs(g_bits2, DW * DH * 4, 0xFF);
        buf = op == 19 && differs(g_buf, DW * DH * 4, 0xFF);
        g_ret = r; g_err = e; g_exc = x;
        ROW("flush=%d/%ld/%08lX top_changed=%d bottom_changed=%d other_bitmap_changed=%d buffer_changed=%d", fl, fe == SEED ? -1L : (long)fe, fx, top, bot, dst2, buf);
        if (old) SelectObject(dc, old);
        DeleteDC(dc);
        DeleteObject(g_bm);
    }
}

/* ==== bad pointers ==== */
static void grp_gdiptr(int arg)
{
    /* kind: 0 null, 1 no access, 2 the first bytes are readable and the rest is not, 3 read-only (outputs) */
    static const char *const kn[] = { "null", "noaccess", "tail", "readonly" };
    static const char *const fn[] = { "TextOutW.string", "TextOutA.string", "ExtTextOutW.string", "ExtTextOutW.dx", "ExtTextOutW.rect", "DrawTextW.string", "DrawTextW.rect", "PolyTextOutW.array",
        "GetTextExtentPoint32W.string", "GetTextExtentPoint32W.size", "GetTextExtentExPointW.string", "GetTextExtentExPointW.fit", "GetTextExtentExPointW.dx", "GetTextExtentExPointW.size",
        "GetTextMetricsW.out", "GetTextMetricsA.out", "GetKerningPairsW.out", "GetFontUnicodeRanges.out", "GetGlyphIndicesW.string", "GetGlyphIndicesW.out", "GetCharWidth32W.out",
        "GetCharABCWidthsW.out", "GetTextFaceW.out", "GetOutlineTextMetricsW.out", "FillRect.rect", "FrameRect.rect", "InvertRect.rect", "DrawFocusRect.rect", "DrawEdge.rect",
        "DrawFrameControl.rect", "Polyline.points", "Polygon.points", "SetDIBitsToDevice.bits", "SetDIBitsToDevice.info", "StretchDIBits.bits", "StretchDIBits.info", "SetDIBits.bits",
        "SetDIBits.info", "CreateDIBitmap.bits", "CreateDIBitmap.header", "CreateBitmap.bits", "GetDIBits.bits", "GetDIBits.info", "GetObjectW.out", "CreateFontIndirectW.in",
        "GetClipBox.out", "SetBitmapBits.bits", "GetBitmapBits.bits", "GetTextExtentPointW.string", "TabbedTextOutW.string", "GetTabbedTextExtentW.string", "GrayStringW.string" };
    enum { NF = sizeof fn / sizeof *fn };
    int k, f, sel;
    HDC dc = CreateCompatibleDC(NULL);
    BYTE *bits, *na, *page, *ro;
    HBITMAP bm = CreateDIBSection(NULL, dib_info(64, -64, 32), DIB_RGB_COLORS, (void **)&bits, NULL, 0), free_bm = CreateCompatibleBitmap(dc, 64, 64);
    DWORD o;
    static const WCHAR s[] = L"Wave 1440 text!!";
    (void)arg;
    SelectObject(dc, bm);
    page = guarded(0x1000, 0x10000, &na);
    ro = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!page || !ro) return;
    VirtualProtect(ro, 0x10000, PAGE_READONLY, &o);
    for (sel = 0; sel < 2; sel++) for (f = 0; f < NF; f++) for (k = 0; k < 4; k++) {       /* sel: font 0 default (raster), 1 TrueType */
        SIZE sz = { -1, -1 };
        RECT rc = { 0, 0, 60, 30 };
        INT dx[20] = { 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5 };
        INT fit = -1;
        WORD gi[20];
        BITMAPINFO *bi;
        BYTE px[64 * 64 * 4];
        void *P;
        HFONT font = NULL;
        HGDIOBJ of = NULL;
        LONGLONG r;
        DWORD e, x;
        int fl;
        DWORD fe, fx;
        int half = f == 4 || f == 6 || (f >= 24 && f <= 29) || f == 9 || f == 13 || f == 45 ? 8 : f == 11 || f == 3 || f == 12 ? 4 : f == 32 || f == 34 || f == 36 || f == 38 || f == 40 ||
                   f == 41 || f == 46 || f == 47 ? 256 : 8;       /* readable bytes before the edge for "tail" */
        if (sel && !(f <= 23 || f >= 48)) continue;         /* only the text functions */
        if (!CASE("%s%s.%s", sel ? "truetype." : "", fn[f], kn[k])) continue;
        memset(px, 0x11, sizeof px);
        memset(page, 0, 0x1000);
        if (sel) { font = CreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, OUT_TT_ONLY_PRECIS, 0, 0, 0, L"Arial"); of = SelectObject(dc, font); }
        P = k == 0 ? NULL : k == 1 ? na : k == 2 ? na - half : ro;
        if (k == 2) { if (f <= 10 || f == 18 || f >= 48) { static const WCHAR ab[] = L"abcd"; memcpy(P, ab, 8); } else if (f == 33 || f == 35 || f == 37 || f == 39 || f == 42) *(DWORD *)P = 40; }
        bi = dib_info(64, -64, 32);
        GdiFlush();
        switch (f) {
        case 0: CALL(TextOutW(dc, 1, 1, P, 16)); break;
        case 1: CALL(TextOutA(dc, 1, 1, P, 16)); break;
        case 2: CALL(ExtTextOutW(dc, 1, 1, 0, NULL, P, 16, NULL)); break;
        case 3: CALL(ExtTextOutW(dc, 1, 1, 0, NULL, s, 16, P)); break;
        case 4: CALL(ExtTextOutW(dc, 1, 1, ETO_OPAQUE | ETO_CLIPPED, P, s, 16, NULL)); break;
        case 5: CALL(DrawTextW(dc, P, 16, &rc, DT_LEFT)); break;
        case 6: CALL(DrawTextW(dc, s, 16, P, DT_LEFT)); break;
        case 7: CALL(PolyTextOutW(dc, P, 1)); break;
        case 8: CALL(GetTextExtentPoint32W(dc, P, 16, &sz)); break;
        case 9: CALL(GetTextExtentPoint32W(dc, s, 16, P)); break;
        case 10: CALL(GetTextExtentExPointW(dc, P, 16, 100, &fit, dx, &sz)); break;
        case 11: CALL(GetTextExtentExPointW(dc, s, 16, 100, P, dx, &sz)); break;
        case 12: CALL(GetTextExtentExPointW(dc, s, 16, 100, &fit, P, &sz)); break;
        case 13: CALL(GetTextExtentExPointW(dc, s, 16, 100, &fit, dx, P)); break;
        case 14: CALL(GetTextMetricsW(dc, P)); break;
        case 15: CALL(GetTextMetricsA(dc, P)); break;
        case 16: CALL(GetKerningPairsW(dc, 500, P)); break;
        case 17: CALL(GetFontUnicodeRanges(dc, P)); break;
        case 18: CALL(GetGlyphIndicesW(dc, P, 16, gi, 0)); break;
        case 19: CALL(GetGlyphIndicesW(dc, s, 16, P, 0)); break;
        case 20: CALL(GetCharWidth32W(dc, 32, 126, P)); break;
        case 21: CALL(GetCharABCWidthsW(dc, 32, 126, P)); break;
        case 22: CALL(GetTextFaceW(dc, 32, P)); break;
        case 23: CALL(GetOutlineTextMetricsW(dc, 4096, P)); break;
        case 24: CALL(FillRect(dc, P, GetStockObject(WHITE_BRUSH))); break;
        case 25: CALL(FrameRect(dc, P, GetStockObject(WHITE_BRUSH))); break;
        case 26: CALL(InvertRect(dc, P)); break;
        case 27: CALL(DrawFocusRect(dc, P)); break;
        case 28: CALL(DrawEdge(dc, P, EDGE_RAISED, BF_RECT)); break;
        case 29: CALL(DrawFrameControl(dc, P, DFC_BUTTON, DFCS_BUTTONPUSH)); break;
        case 30: CALL(Polyline(dc, P, 6)); break;
        case 31: CALL(Polygon(dc, P, 6)); break;
        case 32: CALL(SetDIBitsToDevice(dc, 0, 0, 64, 64, 0, 0, 0, 64, P, bi, DIB_RGB_COLORS)); break;
        case 33: CALL(SetDIBitsToDevice(dc, 0, 0, 64, 64, 0, 0, 0, 64, px, P, DIB_RGB_COLORS)); break;
        case 34: CALL(StretchDIBits(dc, 0, 0, 64, 64, 0, 0, 64, 64, P, bi, DIB_RGB_COLORS, SRCCOPY)); break;
        case 35: CALL(StretchDIBits(dc, 0, 0, 64, 64, 0, 0, 64, 64, px, P, DIB_RGB_COLORS, SRCCOPY)); break;
        case 36: CALL(SetDIBits(dc, free_bm, 0, 64, P, bi, DIB_RGB_COLORS)); break;
        case 37: CALL(SetDIBits(dc, free_bm, 0, 64, px, P, DIB_RGB_COLORS)); break;
        case 38: CALL(CreateDIBitmap(dc, &bi->bmiHeader, CBM_INIT, P, bi, DIB_RGB_COLORS) != NULL); break;
        case 39: CALL(CreateDIBitmap(dc, P, 0, NULL, NULL, DIB_RGB_COLORS) != NULL); break;
        case 40: CALL(CreateBitmap(64, 64, 1, 32, P) != NULL); break;
        case 41: CALL(GetDIBits(dc, free_bm, 0, 64, P, bi, DIB_RGB_COLORS)); break;
        case 42: CALL(GetDIBits(dc, free_bm, 0, 64, px, P, DIB_RGB_COLORS)); break;
        case 43: CALL(GetObjectW(bm, sizeof(DIBSECTION), P)); break;
        case 44: CALL(CreateFontIndirectW(P) != NULL); break;
        case 45: CALL(GetClipBox(dc, P)); break;
        case 46: CALL(SetBitmapBits(free_bm, 512, P)); break;
        case 47: CALL(GetBitmapBits(free_bm, 512, P)); break;
        case 48: CALL(GetTextExtentPointW(dc, P, 16, &sz)); break;
        case 49: CALL(TabbedTextOutW(dc, 1, 1, P, 16, 0, NULL, 0)); break;
        case 50: CALL(GetTabbedTextExtentW(dc, P, 16, 0, NULL)); break;
        case 51: CALL(GrayStringW(dc, NULL, NULL, (LPARAM)P, 16, 1, 1, 50, 20)); break;
        }
        r = g_ret; e = g_err; x = g_exc;
        CALL(GdiFlush());
        fl = (int)g_ret; fe = g_err; fx = g_exc;
        g_ret = r; g_err = e; g_exc = x;
        if (f >= 28 || f == 15 || f == 14) ROW("flush=%d/%ld/%08lX", fl, fe == SEED ? -1L : (long)fe, fx);
        else ROW("flush=%d/%ld/%08lX size_set=%d fit_set=%d", fl, fe == SEED ? -1L : (long)fe, fx, sz.cx != -1, fit != -1);
        if (font) { SelectObject(dc, of); DeleteObject(font); }
    }
}

/* ==== wglMakeCurrent that fails while a context is current ==== */
static void grp_wgl(int arg)
{
    static const char *const cn[] = { "dc_without_format", "dc_null", "dc_bad", "dc_other_format", "dc_same_format", "rc_bad", "rc_deleted", "rc_null_dc_bad", "dc_destroyed_window", "both_null",
                                      "dc_memory", "rc_current_in_other_thread" };
    HMODULE gl = LoadLibraryW(L"opengl32.dll");
    PF(HGLRC, (WINAPI *create))(HDC) = gl ? GET(gl, "wglCreateContext") : NULL;
    PF(BOOL, (WINAPI *del))(HGLRC) = gl ? GET(gl, "wglDeleteContext") : NULL;
    PF(BOOL, (WINAPI *make))(HDC, HGLRC) = gl ? GET(gl, "wglMakeCurrent") : NULL;
    PF(HGLRC, (WINAPI *cur))(void) = gl ? GET(gl, "wglGetCurrentContext") : NULL;
    PF(HDC, (WINAPI *curdc))(void) = gl ? GET(gl, "wglGetCurrentDC") : NULL;
    PF(const char *, (WINAPI *str))(UINT) = gl ? GET(gl, "glGetString") : NULL;
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 24, 8, 0, 0, 0, 0, 0, 0 };
    PIXELFORMATDESCRIPTOR pf2 = { sizeof pf2, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL, PFD_TYPE_RGBA, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    HWND w[4];
    HDC dc[4], use;
    HGLRC rc, rc2, urc;
    int i, fmt, fmt2;
    (void)arg;
    if (!make || !create) return;
    reg_class(L"QGl", NULL, CS_OWNDC);
    for (i = 0; i < 4; i++) { w[i] = window(L"QGl", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40 * i, 40 * i, 160, 120); dc[i] = GetDC(w[i]); }
    pump(100);
    fmt = ChoosePixelFormat(dc[0], &pfd);
    fmt2 = ChoosePixelFormat(dc[0], &pf2);
    SetPixelFormat(dc[0], fmt, &pfd);
    SetPixelFormat(dc[2], fmt2, &pf2);
    SetPixelFormat(dc[3], fmt, &pfd);
    rc = create(dc[0]);
    rc2 = create(dc[0]);
    INFO("setup", "formats_differ=%d context=%d", fmt != fmt2, rc != NULL && rc2 != NULL);
    make(dc[0], rc);
    INFO("renderer", "%s", str && str(0x1F01) ? str(0x1F01) : "?");
    for (i = 0; i < 12; i++) {
        BOOL ok, again;
        LONGLONG r;
        DWORD e, x;
        const char *c, *d;
        HWND gone = NULL;
        HANDLE t = NULL;
        if (!CASE("%s", cn[i])) continue;
        make(dc[0], rc);
        ok = cur() == rc;
        use = dc[0]; urc = rc;
        switch (i) {
        case 0: use = dc[1]; break;
        case 1: use = NULL; break;
        case 2: use = (HDC)(ULONG_PTR)0x1234; break;
        case 3: use = dc[2]; break;
        case 4: use = dc[3]; break;
        case 5: urc = (HGLRC)(ULONG_PTR)0x1234; break;
        case 6: urc = rc2; del(rc2); break;
        case 7: use = (HDC)(ULONG_PTR)0x1234; urc = NULL; break;
        case 8: gone = window(L"QGl", WS_OVERLAPPEDWINDOW, 0, 0, 90, 90); use = GetDC(gone); SetPixelFormat(use, fmt, &pfd); DestroyWindow(gone); break;
        case 9: use = NULL; urc = NULL; break;
        case 10: use = CreateCompatibleDC(NULL); break;
        case 11: t = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)SwitchToThread, NULL, 0, NULL); break;     /* only a thread that ended: the context stays free */
        }
        CALL(make(use, urc));
        r = g_ret; e = g_err; x = g_exc;
        c = !cur() ? "none" : cur() == rc ? "old" : cur() == urc ? "asked" : "other";
        d = !curdc() ? "none" : curdc() == dc[0] ? "old" : curdc() == use ? "asked" : "other";
        CALL(make(dc[0], rc));
        again = (BOOL)g_ret;
        g_ret = r; g_err = e; g_exc = x;
        ROW("was_current=%d context_after=%s dc_after=%s make_old_again=%d", ok, c, d, again);
        if (i == 10) DeleteDC(use);
        if (t) CloseHandle(t);
    }
    if (CASE("current_window_destroyed")) {        /* tests/wave_1335*.c:353 */
        BOOL first;
        DWORD e1;
        make(dc[0], rc);
        DestroyWindow(w[0]);
        first = cur() == rc;
        CALL(make(dc[0], rc)); e1 = g_err;
        ROW("context_after_destroy=%d last=%ld context_after=%s", first, e1 == SEED ? -1L : (long)e1, !cur() ? "none" : cur() == rc ? "old" : "other");
    }
    make(NULL, NULL);
}

/* ==== shared images from two threads ==== */
static HMODULE g_res;
static HANDLE g_go[2], g_ready[2];
static volatile LONG g_quit;
static int g_how, g_id;
static HANDLE g_img[2];
static HANDLE load_one(int how, int id)
{
    WCHAR *n = MAKEINTRESOURCEW(id);
    switch (how) {
    case 0: return LoadImageW(g_res, n, IMAGE_ICON, 0, 0, LR_SHARED | LR_DEFAULTSIZE);
    case 1: return LoadImageW(g_res, n, IMAGE_ICON, 16, 16, LR_SHARED);
    case 2: return LoadIconW(g_res, n);
    case 3: return LoadCursorW(g_res, n);
    default: return LoadImageW(g_res, n, IMAGE_CURSOR, 0, 0, LR_SHARED);
    }
}
static DWORD WINAPI image_thread(void *p)
{
    int i = (int)(ULONG_PTR)p;
    for (;;) {
        WaitForSingleObject(g_go[0], INFINITE);
        if (g_quit) return 0;
        g_img[i] = load_one(g_how, g_id);
        SetEvent(g_ready[i]);
        WaitForSingleObject(g_go[1], INFINITE);
        SetEvent(g_ready[i]);
    }
}
static void grp_images(int arg)
{
    enum { ROUNDS = 200, HOWS = 5 };
    static const char *const hn[] = { "LoadImage.icon.default_size", "LoadImage.icon.16", "LoadIcon", "LoadCursor", "LoadImage.cursor" };
    static BYTE img[4 + 40 + 16 * 16 * 4 + 16 * 4];      /* hot spot (cursors only), header, colours, mask */
    static struct { WORD z, type, n; BYTE dir[14]; } grp;
    WCHAR self[MAX_PATH], dll[MAX_PATH], nm[32];
    BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)(img + 4);
    HANDLE u;
    DWORD sz = sizeof img - 4, sc = sizeof img;
    int i, how;
    BOOL ok;
    (void)arg;
    GetModuleFileNameW(NULL, self, MAX_PATH);
    _snwprintf(nm, 32, L"images%d.dll", g_from);
    CopyFileW(self, path_in(dll, nm), FALSE);
    bh->biSize = 40; bh->biWidth = 16; bh->biHeight = 32; bh->biPlanes = 1; bh->biBitCount = 32;
    memset(img + 44, 0x80, 16 * 16 * 4);
    grp.n = 1;
    u = BeginUpdateResourceW(dll, FALSE);
    ok = u != NULL;
    for (i = 1; i <= ROUNDS * HOWS && ok; i++) {        /* the group directories all name the one picture */
        WORD d[7] = { 0x1010, 0, 1, 32, 0, 0, 1 };
        d[4] = (WORD)sz;
        grp.type = 1;
        memcpy(grp.dir, d, 14);
        ok &= UpdateResourceW(u, (WCHAR *)RT_GROUP_ICON, MAKEINTRESOURCEW(i), 0, &grp, 20);
        d[0] = 16; d[1] = 32; d[4] = (WORD)sc; d[6] = 2;
        grp.type = 2;
        memcpy(grp.dir, d, 14);
        ok &= UpdateResourceW(u, (WCHAR *)RT_GROUP_CURSOR, MAKEINTRESOURCEW(i), 0, &grp, 20);
    }
    ok = ok && UpdateResourceW(u, (WCHAR *)RT_ICON, MAKEINTRESOURCEW(1), 0, img + 4, sz) && UpdateResourceW(u, (WCHAR *)RT_CURSOR, MAKEINTRESOURCEW(2), 0, img, sc);
    if (u) ok &= EndUpdateResourceW(u, FALSE);
    g_res = ok ? LoadLibraryExW(dll, NULL, DONT_RESOLVE_DLL_REFERENCES) : NULL;
    INFO("setup", "resources=%d module=%d", ok, g_res != NULL);
    if (!g_res) return;
    for (i = 0; i < 2; i++) { g_go[i] = CreateEventW(NULL, TRUE, FALSE, NULL); g_ready[i] = CreateEventW(NULL, FALSE, FALSE, NULL); }
    for (i = 0; i < 2; i++) CreateThread(NULL, 0, image_thread, (void *)(ULONG_PTR)i, 0, NULL);
    for (how = 0; how < HOWS; how++) {
        int same = 0, null = 0, later = 0, r;
        if (!CASE("two_threads.%s", hn[how])) continue;
        for (r = 0; r < ROUNDS; r++) {
            g_how = how; g_id = how * ROUNDS + r + 1;
            ResetEvent(g_go[1]); SetEvent(g_go[0]);
            WaitForMultipleObjects(2, g_ready, TRUE, 5000);
            ResetEvent(g_go[0]); SetEvent(g_go[1]);
            WaitForMultipleObjects(2, g_ready, TRUE, 5000);
            if (!g_img[0] || !g_img[1]) null++;
            else if (g_img[0] == g_img[1]) same++;
            u = load_one(how, g_id);
            if (u && (u == g_img[0] || u == g_img[1])) later++;
        }
        g_ret = same; g_err = SEED;
        ROW("rounds=%d null=%d third_call_gives_one_of_them=%d", ROUNDS, null, later);
    }
    for (how = 0; how < HOWS; how++) for (i = 0; i < HOWS; i++) {     /* one after the other: do two ways share a handle? */
        HANDLE a, b;
        if ((how < 3) != (i < 3) || !CASE("one_after_other.%s.%s", hn[how], hn[i])) continue;
        a = load_one(how, 1); b = load_one(i, 1);
        g_ret = a && a == b; g_err = SEED;
        ROW("both=%d", a && b);
    }
    g_quit = 1;
    SetEvent(g_go[0]);
}

/* ==== web browser control ==== */
static void brush_text(char *d, size_t n, ULONG_PTR b)
{
    LOGBRUSH lb;
    if (b < 64) snprintf(d, n, "%d", (int)b);
    else if (GetObjectW((HGDIOBJ)b, sizeof lb, &lb)) snprintf(d, n, "brush(style=%u color=%06lX stock_white=%d stock_null=%d)", lb.lbStyle, lb.lbColor, b == (ULONG_PTR)GetStockObject(WHITE_BRUSH),
                                                              b == (ULONG_PTR)GetStockObject(NULL_BRUSH));
    else snprintf(d, n, "handle");
}
static void class_info(const char *when)
{
    static const char *const cn[] = { "Shell Embedding", "IEFrame", "Shell DocObject View", "Internet Explorer_Server", "AtlAxWin", "AtlAxWinLic", "AtlAxWin140", "TabWindowClass" };
    static const char *const mn[] = { NULL, "ieframe.dll", "shdocvw.dll", "mshtml.dll", "atl.dll" };
    int c, m;
    for (c = 0; c < 8; c++) for (m = 0; m < 5; m++) {
        WNDCLASSEXA wc;
        HMODULE h = mn[m] ? GetModuleHandleA(mn[m]) : NULL;
        char b[120];
        if (!CASE("%s.GetClassInfoEx.%s.%s", when, cn[c], mn[m] ? mn[m] : "null")) continue;
        if (mn[m] && !h) { SKIPROW("module_not_loaded"); continue; }
        memset(&wc, 0, sizeof wc);
        wc.cbSize = sizeof wc;
        CALL(GetClassInfoExA(h, cn[c], &wc) != 0);
        brush_text(b, sizeof b, (ULONG_PTR)wc.hbrBackground);
        if (g_ret) ROW("style=%X cbClsExtra=%d cbWndExtra=%d background=%s cursor=%d icon=%d", wc.style, wc.cbClsExtra, wc.cbWndExtra, b, wc.hCursor != NULL, wc.hIcon != NULL);
        else ROW(NULL);
    }
}
static BOOL CALLBACK child_row(HWND w, LPARAM when)
{
    char c[100] = "", b[120];
    GetClassNameA(w, c, sizeof c);
    if (!CASE("%s.window.%s", (const char *)when, c)) return TRUE;
    brush_text(b, sizeof b, GetClassLongPtrW(w, GCLP_HBRBACKGROUND));
    g_ret = 1; g_err = SEED;
    ROW("class_style=%lX cbClsExtra=%ld cbWndExtra=%ld background=%s style=%lX exstyle=%lX", GetClassLongW(w, GCL_STYLE), (long)GetClassLongW(w, GCL_CBCLSEXTRA), (long)GetClassLongW(w, GCL_CBWNDEXTRA),
        b, (DWORD)GetWindowLongW(w, GWL_STYLE), (DWORD)GetWindowLongW(w, GWL_EXSTYLE));
    return TRUE;
}
static const char *const g_drawn[] = { "content", "thumbnail", "icon", "docprint", "aspect_0", "aspect_3", "null_dc", "null_bounds", "lindex_1", "OleDraw", "OleDraw.icon", "OleDraw.null_dc", "OleDraw.null_bounds" };
static void draw_rows(const char *what, void *unk)
{
    static const DWORD as[] = { 1, 2, 4, 8, 0, 3, 1, 1, 1, 1, 4, 1, 1 };
    IViewObject *vo = NULL;
    int i;
    IUnknown_QueryInterface((IUnknown *)unk, &IID_IViewObject, (void **)&vo);
    for (i = 0; i < 13; i++) {
        RECTL rl = { 0, 0, 100, 100 };
        RECT rc = { 0, 0, 100, 100 };
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateBitmap(100, 100, 1, 32, NULL);
        SelectObject(dc, bm);
        PatBlt(dc, 0, 0, 100, 100, BLACKNESS);
        if (CASE("draw.%s.%s", what, g_drawn[i])) {
            if (!vo) SKIPROW("no_IViewObject");
            else {
                HDC d = i == 6 || i == 11 ? NULL : dc;
                if (i < 9) CALL(IViewObject_Draw(vo, as[i], i == 8 ? 1 : -1, NULL, NULL, NULL, d, i == 7 ? NULL : &rl, NULL, NULL, 0));
                else CALL(OleDraw((IUnknown *)unk, as[i], d, i == 12 ? NULL : &rc));
                ROWST("pixel=%06lX", GetPixel(dc, 50, 50));
            }
        }
        DeleteDC(dc);
        DeleteObject(bm);
    }
    if (vo) IViewObject_Release(vo);
}
/* the control's own persistence */
static void persist_rows(const char *what, IUnknown *u)
{
    IPersistStreamInit *ps = NULL;
    IPersistMemory *pm = NULL;
    IPersistStorage *pg = NULL;
    IStream *st = NULL;
    ILockBytes *lb = NULL;
    IStorage *sg = NULL;
    STATSTG ss;
    ULARGE_INTEGER z;
    ULONG n;
    BYTE *mem = calloc(1, 0x10000);
    int i;
    IUnknown_QueryInterface(u, &IID_IPersistStreamInit, (void **)&ps);
    IUnknown_QueryInterface(u, &IID_IPersistMemory, (void **)&pm);
    IUnknown_QueryInterface(u, &IID_IPersistStorage, (void **)&pg);
    INFO(what, "IPersistStreamInit=%d IPersistMemory=%d IPersistStorage=%d", ps != NULL, pm != NULL, pg != NULL);
    for (i = 0; i < 2 && ps; i++) {
        if (CASE("%s.stream.IsDirty.%d", what, i)) { CALL(IPersistStreamInit_IsDirty(ps)); ROWST(NULL); }
        if (CASE("%s.stream.GetSizeMax.%d", what, i)) { z.QuadPart = 0x5555; CALL(IPersistStreamInit_GetSizeMax(ps, &z)); ROWST("size=%llu", z.QuadPart); }
        CreateStreamOnHGlobal(NULL, TRUE, &st);
        memset(&ss, 0, sizeof ss);
        if (CASE("%s.stream.Save.%d", what, i)) { CALL(IPersistStreamInit_Save(ps, st, TRUE)); IStream_Stat(st, &ss, STATFLAG_NONAME); ROWST("written=%lu", ss.cbSize.LowPart); }
        IStream_Release(st);
        if (!i && CASE("%s.stream.InitNew", what)) { CALL(IPersistStreamInit_InitNew(ps)); ROWST(NULL); }
    }
    for (i = 0; i < 2 && pm; i++) {
        if (CASE("%s.memory.IsDirty.%d", what, i)) { CALL(IPersistMemory_IsDirty(pm)); ROWST(NULL); }
        n = 0x5555;
        if (CASE("%s.memory.GetSizeMax.%d", what, i)) { CALL(IPersistMemory_GetSizeMax(pm, &n)); ROWST("size=%lu", n); }
        if (CASE("%s.memory.Save.%d", what, i)) { CALL(IPersistMemory_Save(pm, mem, TRUE, 0x10000)); ROWST("first=%02X%02X%02X%02X", mem[0], mem[1], mem[2], mem[3]); }
        if (!i && CASE("%s.memory.InitNew", what)) { CALL(IPersistMemory_InitNew(pm)); ROWST(NULL); }
    }
    if (pg) {
        if (CASE("%s.storage.IsDirty", what)) { CALL(IPersistStorage_IsDirty(pg)); ROWST(NULL); }
        CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
        StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &sg);
        if (CASE("%s.storage.InitNew", what)) { CALL(IPersistStorage_InitNew(pg, sg)); ROWST(NULL); }
        if (CASE("%s.storage.Save", what)) {
            IEnumSTATSTG *en = NULL;
            int streams = 0;
            ULONG bytes = 0;
            CALL(IPersistStorage_Save(pg, sg, TRUE));
            if (!IStorage_EnumElements(sg, 0, NULL, 0, &en)) while (IEnumSTATSTG_Next(en, 1, &ss, NULL) == S_OK) { streams++; bytes += ss.cbSize.LowPart; CoTaskMemFree(ss.pwcsName); }
            ROWST("elements=%d bytes=%lu", streams, bytes);
        }
    }
    free(mem);
}
static void url_row(IWebBrowser2 *wb, const char *key, const WCHAR *url, DWORD ms)
{
    BSTR u = SysAllocString(url), at = NULL;
    VARIANT v;
    READYSTATE rs = 0;
    HRESULT hr;
    if (!CASE("%s", key)) return;
    VariantInit(&v);
    CALL(IWebBrowser2_Navigate(wb, u, &v, &v, &v, &v));
    hr = (HRESULT)g_ret;
    pump(ms);
    IWebBrowser2_get_LocationURL(wb, &at);
    IWebBrowser2_get_ReadyState(wb, &rs);
    g_ret = hr;
    ROWST("location_after=%ls ready_state=%d", at ? at : L"(null)", (int)rs);
    SysFreeString(at);
    SysFreeString(u);
}
static void grp_browser(int arg)
{
    HMODULE atl = LoadLibraryW(L"atl.dll");
    PF(BOOL, (WINAPI *init))(void) = atl ? GET(atl, "AtlAxWinInit") : NULL;
    PF(HRESULT, (WINAPI *ctl))(HWND, IUnknown **) = atl ? GET(atl, "AtlAxGetControl") : NULL;
    HWND top, ax;
    IUnknown *un = NULL;
    IWebBrowser2 *wb = NULL;
    IDispatch *dd = NULL;
    IPersistStreamInit *ps = NULL;
    int i, k;
    (void)arg;
    OleInitialize(NULL);
    reg_class(L"QHost", GetStockObject(WHITE_BRUSH), 0);
    LoadLibraryW(L"ieframe.dll"); LoadLibraryW(L"shdocvw.dll"); LoadLibraryW(L"mshtml.dll");
    if (init) init();
    class_info("before");
    for (i = 0; i < 2; i++) {       /* what the host windows themselves paint */
        HWND h;
        HDC dc = CreateCompatibleDC(NULL);
        SelectObject(dc, CreateBitmap(50, 50, 1, 32, NULL));
        if (CASE("erase.%s", i ? "AtlAxWinLic" : "AtlAxWin")) {
            h = CreateWindowExW(0, i ? L"AtlAxWinLic" : L"AtlAxWin", L"", WS_POPUP, 0, 0, 50, 50, NULL, NULL, GetModuleHandleW(NULL), NULL);
            SetPixel(dc, 10, 10, RGB(200, 10, 20));
            CALL(SendMessageW(h, WM_ERASEBKGND, (WPARAM)dc, 0));
            ROW("window=%d pixel=%06lX", h != NULL, GetPixel(dc, 10, 10));
            if (h) DestroyWindow(h);
        }
        DeleteDC(dc);
    }
    if (!CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&un)) {     /* never sited, never navigated */
        draw_rows("control_fresh", un);
        persist_rows("persist_fresh", un);
        IUnknown_Release(un);
    }
    un = NULL;
    top = window(L"QHost", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 500, 400);
    for (k = 0; k < 2 && !wb; k++) {      /* by address, and when that gives no control, by class name */
        ax = CreateWindowExW(0, L"AtlAxWin", k ? L"Shell.Explorer.2" : L"about:blank", WS_CHILD | WS_VISIBLE, 0, 0, 480, 360, top, NULL, GetModuleHandleW(NULL), NULL);
        for (i = 0; i < 50; i++) {      /* until the document is complete, at most 5 s */
            READYSTATE rs = 0;
            pump(100);
            if (!un && ctl) ctl(ax, &un);
            if (un && !wb) IUnknown_QueryInterface(un, &IID_IWebBrowser2, (void **)&wb);
            if (wb && !IWebBrowser2_get_ReadyState(wb, &rs) && rs == READYSTATE_COMPLETE && i > 4) break;
            if (!un && i > 15) break;
        }
        INFO("host", "try=%d control=%d", k, un != NULL);
    }
    INFO("control", "host_window=%d control=%d browser=%d", ax != NULL, un != NULL, wb != NULL);
    class_info("after");
    child_row(ax, (LPARAM)"after");
    EnumChildWindows(ax, child_row, (LPARAM)"after");
    if (!wb) return;
    draw_rows("control_blank", wb);
    persist_rows("persist_hosted", (IUnknown *)wb);
    url_row(wb, "navigate.about_blank", L"about:blank", 800);
    url_row(wb, "navigate.javascript_void", L"javascript:void(0)", 1200);
    url_row(wb, "navigate.javascript_string", L"javascript:'text'", 1200);
    url_row(wb, "navigate.about_blank_again", L"about:blank", 1200);
    IWebBrowser2_get_Document(wb, &dd);
    INFO("document", "%d", dd != NULL);
    if (!dd) return;
    IDispatch_QueryInterface(dd, &IID_IPersistStreamInit, (void **)&ps);
    draw_rows("document", dd);
    for (i = 0; i < 9 && ps; i++) {       /* what Save writes after a Load */
        static const char *const html[] = { "<html><head><title>t</title></head><body><p>one</p></body></html>", "<p>only a paragraph", "",
            "<html><head><meta charset=gbk></head><body>\xC4\xE3\xBA\xC3</body></html>", "<html><head><meta charset=windows-1252></head><body>\x93q\x94 \xE9</body></html>",
            "<html><head><meta charset=utf-8></head><body>\xC3\xA9 \xE4\xBD\xA0</body></html>", "\xEF\xBB\xBF<html><head></head><body>\xC3\xA9</body></html>",
            "<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=gbk\"></head><body>\xC4\xE3</body></html>", "<html><body>\xE9</body></html>" };
        IStream *in = NULL, *out = NULL;
        HGLOBAL g = NULL;
        LARGE_INTEGER z;
        STATSTG st;
        char d[1300] = "";
        HRESULT load, dirty;
        BOOL clear;
        if (!CASE("save_after_load.%d", i)) continue;
        z.QuadPart = 0;
        memset(&st, 0, sizeof st);
        CreateStreamOnHGlobal(NULL, TRUE, &in);
        IStream_Write(in, html[i], (ULONG)strlen(html[i]), NULL);
        IStream_Seek(in, z, STREAM_SEEK_SET, NULL);
        load = IPersistStreamInit_Load(ps, in);
        pump(300);
        dirty = IPersistStreamInit_IsDirty(ps);
        CreateStreamOnHGlobal(NULL, TRUE, &out);
        clear = TRUE;
        CALL(IPersistStreamInit_Save(ps, out, clear));
        IStream_Stat(out, &st, STATFLAG_NONAME);
        if (!GetHGlobalFromStream(out, &g) && st.cbSize.LowPart) {
            const BYTE *p = GlobalLock(g);
            int u = 0, n = st.cbSize.LowPart > 400 ? 400 : (int)st.cbSize.LowPart;
            for (k = 0; k < n && u < 1280; k++) u += p[k] >= 32 && p[k] < 127 && p[k] != '\\' ? (d[u] = (char)p[k], 1) : sprintf(d + u, "\\%02X", p[k]);
            d[u] = 0;
            GlobalUnlock(g);
        }
        ROWST("load=%08lX dirty=%08lX size=%lu data=%s", load, dirty, st.cbSize.LowPart, d);
        IStream_Release(in);
        IStream_Release(out);
    }
    url_row(wb, "navigate.mailto", L"mailto:nobody@example.invalid", 2000);     /* last: it may open another window */
}

/* ==== text: bounds, glyph index extents, one protected page ==== */
static void grp_text(int arg)
{
    static const WCHAR *const str[] = { L"", L" ", L"A", L"A ", L"Wave" };
    static const char *const sn[] = { "empty", "space", "A", "A_space", "Wave" }, *const pn[] = { "none", "noaccess", "readonly" };
    static const char *const on[] = { "TextOutW.transparent", "TextOutW.opaque", "TextOutW.space_transparent", "TextOutW.space_opaque", "ExtTextOutW.opaque_rect", "DrawTextW", "TextOutW.no_antialias", "TextOutW.truetype" };
    int b, i, k, font, op, at;
    BYTE *na;
    (void)arg;
    for (b = 16; b <= 32; b += 8) for (font = 0; font < 2; font++) for (k = 0; k < 2; k++) for (i = 0; i < 5; i++) {
        void *bits;
        HDC dc;
        HBITMAP bm;
        HFONT f = NULL;
        RECT rc = { -7, -7, -7, -7 };
        DWORD st;
        BOOL drawn;
        SIZE sz = { -1, -1 };
        if (!CASE("GetBoundsRect.%d.%s.%s.%s", b, font ? "truetype" : "default_font", k ? "opaque" : "transparent", sn[i])) continue;
        dc = CreateCompatibleDC(NULL);
        bm = CreateDIBSection(NULL, dib_info(128, -64, b), DIB_RGB_COLORS, &bits, NULL, 0);
        SelectObject(dc, bm);
        if (font) { f = CreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, OUT_TT_ONLY_PRECIS, 0, 0, 0, L"Arial"); SelectObject(dc, f); }
        SetBkMode(dc, k ? OPAQUE : TRANSPARENT);
        SetBoundsRect(dc, NULL, DCB_ENABLE | DCB_RESET);
        drawn = TextOutW(dc, 10, 20, str[i], (int)wcslen(str[i]));
        GetTextExtentPoint32W(dc, str[i], (int)wcslen(str[i]), &sz);
        st = GetBoundsRect(dc, NULL, 0);
        CALL(GetBoundsRect(dc, &rc, 0));
        ROW("text=%d rect=%ld,%ld,%ld,%ld null_rect=%lu extent=%ldx%ld", drawn, rc.left, rc.top, rc.right, rc.bottom, st, sz.cx, sz.cy);
        DeleteDC(dc); DeleteObject(bm); if (f) DeleteObject(f);
    }
    if (guarded(0x1000, 0x10000, &na)) for (i = 0; i < 7; i++) {
        static const char *const cn[] = { "good", "indices_null", "indices_noaccess", "indices_tail", "size_null", "size_noaccess", "count_negative" };
        WORD gi[4] = { 3, 4, 5, 6 };
        SIZE sz = { -1, -1 };
        HDC dc = CreateCompatibleDC(NULL);
        if (CASE("GetTextExtentPointI.%s", cn[i])) {
            CALL(GetTextExtentPointI(dc, i == 1 ? NULL : i == 2 ? (WORD *)na : i == 3 ? (WORD *)(na - 4) : gi, i == 6 ? -1 : 4, i == 4 ? NULL : i == 5 ? (SIZE *)na : &sz));
            ROW("written=%d", sz.cx != -1);
        }
        DeleteDC(dc);
    }
    /* 256 pixels wide: a page is 4 rows at 32 bpp and 8 rows at 16 bpp; the text starts at row 16, the page at row 24 or 48 */
    for (b = 16; b <= 32; b += 16) for (at = 0; at < 2; at++) for (k = 0; k < 3; k++) for (op = 0; op < 8; op++) {
        BYTE *bits;
        SIZE_T row = 256 * b / 8, off = (at ? 48 : 24) * row;
        HDC dc;
        HBITMAP bm;
        HFONT f = NULL;
        RECT rc = { 10, 16, 200, 40 };
        DWORD o, e, x, fe, fx;
        LONGLONG r;
        int fl;
        if (!CASE("page.%d.%s.%s.%s", b, at ? "beside" : "touching", pn[k], on[op])) continue;
        dc = CreateCompatibleDC(NULL);
        bm = CreateDIBSection(NULL, dib_info(256, -64, b), DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        SelectObject(dc, bm);
        f = CreateFontW(op == 7 ? -24 : -22, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, op == 6 ? NONANTIALIASED_QUALITY : 0, 0, op == 7 ? L"Arial" : L"Tahoma");
        SelectObject(dc, f);
        memset(bits, 0x11, row * 64);
        SetTextColor(dc, RGB(255, 255, 255)); SetBkColor(dc, RGB(0, 0, 255));
        SetBkMode(dc, op == 1 || op == 3 ? OPAQUE : TRANSPARENT);
        GdiFlush();
        GdiSetBatchLimit(1);
        if (k) VirtualProtect(bits + off, 4096, k == 1 ? PAGE_NOACCESS : PAGE_READONLY, &o);
        switch (op) {
        case 2: case 3: CALL(TextOutW(dc, 10, 16, L"   ", 3)); break;
        case 4: CALL(ExtTextOutW(dc, 10, 16, ETO_OPAQUE, &rc, L"HHggHH", 6, NULL)); break;
        case 5: CALL(DrawTextW(dc, L"HHggHH", 6, &rc, DT_LEFT | DT_SINGLELINE)); break;
        default: CALL(TextOutW(dc, 10, 16, L"HHggHH", 6)); break;
        }
        r = g_ret; e = g_err; x = g_exc;
        CALL(GdiFlush());
        fl = (int)g_ret; fe = g_err; fx = g_exc;
        if (k) VirtualProtect(bits + off, 4096, PAGE_READWRITE, &o);
        g_ret = r; g_err = e; g_exc = x;
        ROW("flush=%d/%ld/%08lX above_changed=%d page_changed=%d below_changed=%d", fl, fe == SEED ? -1L : (long)fe, fx, differs(bits, off, 0x11), differs(bits + off, 4096, 0x11),
            differs(bits + off + 4096, 64 * row - off - 4096, 0x11));
        DeleteDC(dc); DeleteObject(bm); DeleteObject(f);
    }
}

static const Group groups[] = {
    { "gui_env", grp_gui_env, 0, 0, 10000 },
    { "wgl", grp_wgl, 0, 0, 10000 },
    { "newarea", grp_newarea, 0, 0, 15000 },
    { "gdi.32", grp_gdi, 32, 0, 10000 },
    { "gdi.24", grp_gdi, 24, 0, 10000 },
    { "gdi.16", grp_gdi, 16, 0, 10000 },
    { "gdi.8", grp_gdi, 8, 0, 10000 },
    { "gdiptr", grp_gdiptr, 0, 0, 10000 },
    { "text", grp_text, 0, 0, 15000 },
    { "shared_images", grp_images, 0, 0, 15000 },
    { "browser", grp_browser, 0, 0, 30000 },
    { "flash", grp_flash, 0, 0, 45000 },
};

int main(int argc, char **argv) { return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440gui"); }
