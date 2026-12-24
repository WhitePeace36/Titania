/*
 * Windows made transparent with DwmExtendFrameIntoClientArea or DwmEnableBlurBehindWindow (launchers, overlays).
 * Recorded on Windows 11 26100 (run 30, sweep467, rows q1440.{margins,frames,layered}.*, x64 = x86):
 *   margins 0 / nothing              the alpha of the pixels is ignored
 *   positive/one-sided margins       glass only inside the margins, alpha ignored in the interior
 *   any negative margin              whole client area is glass (sheet of glass)
 *   popup / BORDER / DLGFRAME        glass shows what is behind (premultiplied; GDI alpha 0 adds)
 *   THICKFRAME / CAPTION / OVERLAPPED (even with WM_NCCALCSIZE=0 / no caption / maximized): glass over frame colour
 *                                    (white default, black dark mode, caption colour, backdrop 2..4; DWMNCRP_DISABLED
 *                                    shows behind, DWMNCRP_ENABLED shows white; popup takes backdrop 2..3)
 *   blur behind (any region/frame, also together with ExtendFrame): always what is behind
 *   WS_VSCROLL                       client area is glass, scroll bar stays opaque
 *   layered top-level: LWA_ALPHA 255 = not layered; LWA_ALPHA 128 = glass scaled by 128/255; LWA_COLORKEY = alpha
 *                                    ignored, key shows behind (or frame colour with framed ExtendFrame)
 *   shots DIR FIRST LAST   one window after the other over a maximized green one; compositor screenshot verified.
 *   rules                  exact pixel/alpha checks for all RUN30 KO cases via TitaniaWlTestCompose (Weston + KWin).
 *   opaque                 windows that must stay opaque (XRGB8888 + opaque region, tests/glass_wire.awk).
 *   bench N                N small drawings into an ordinary window (perf stat, golden against new).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <dwmapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

enum { NOTHING = 0, SHEET = 1, MARGIN0 = 2, MARGIN1 = 4, BLUR = 8, BLUR_EMPTY = 16, OFF_AGAIN = 32, FRAME = 64, LAYERED = 128, KID = 256, UNPAINTED = 512, LATE = 1024, REGION = 2048, LEFT_ONLY = 4096,
       BORDERLESS = 8192, NO_CAPTION = 16384, SCREEN = 32768, BETWEEN = 65536, MARGIN50 = 131072, DARK_MODE = 262144, CAPTION_COL = 524288, RULE_PIC = 1048576 };
#define KIDPX 2400   /* 60 x 40 */

static void pump(DWORD ms)
{
    DWORD t0 = GetTickCount(); MSG m;
    do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(5); } while (GetTickCount() - t0 < ms);
}
static void dwm(HWND h, int how)
{
    MARGINS all = { -1, -1, -1, -1 }, no = { 0, 0, 0, 0 }, one = { 1, 1, 1, 1 }, fifty = { 50, 50, 50, 50 }, left = { -1 };
    DWM_BLURBEHIND bb; memset(&bb, 0, sizeof bb);
    bb.dwFlags = DWM_BB_ENABLE | (how & BLUR_EMPTY ? DWM_BB_BLURREGION : 0); bb.fEnable = TRUE;
    bb.hRgnBlur = how & BLUR_EMPTY ? CreateRectRgn(0, 0, -1, -1) : NULL;
    if (how & DARK_MODE) { BOOL on = TRUE; CHECK(DwmSetWindowAttribute(h, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &on, sizeof on) == S_OK); }
    if (how & CAPTION_COL) { DWORD c = RGB(0x20, 0x40, 0x80); CHECK(DwmSetWindowAttribute(h, 35 /* DWMWA_CAPTION_COLOR */, &c, sizeof c) == S_OK); }
    if (how & SHEET) CHECK(DwmExtendFrameIntoClientArea(h, &all) == S_OK);
    if (how & LEFT_ONLY) CHECK(DwmExtendFrameIntoClientArea(h, &left) == S_OK);
    if (how & MARGIN0) CHECK(DwmExtendFrameIntoClientArea(h, &no) == S_OK);
    if (how & MARGIN1) CHECK(DwmExtendFrameIntoClientArea(h, &one) == S_OK);
    if (how & MARGIN50) CHECK(DwmExtendFrameIntoClientArea(h, &fifty) == S_OK);
    if (how & (BLUR | BLUR_EMPTY)) CHECK(DwmEnableBlurBehindWindow(h, &bb) == S_OK);
    if (bb.hRgnBlur) DeleteObject(bb.hRgnBlur);
}
/* the four squares of the recording: opaque red, half red, nothing, colour without alpha */
static void picture(HWND h)
{
    BITMAPINFO bi; void *bits = NULL; HDC dc = GetDC(h), m = CreateCompatibleDC(dc);
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 100; bi.bmiHeader.biHeight = -100; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    HBITMAP b = CreateDIBSection(NULL, &bi, 0, &bits, NULL, 0);
    CHECK(b != NULL);
    if (!b) return;
    for (int y = 0; y < 100; y++) for (int x = 0; x < 100; x++) ((DWORD *)bits)[y * 100 + x] = y < 50 ? (x < 50 ? 0xFFFF0000 : 0x80800000) : (x < 50 ? 0 : 0x00800000);
    HGDIOBJ old = SelectObject(m, b);
    CHECK(BitBlt(dc, 0, 0, 100, 100, m, 0, 0, SRCCOPY));
    GdiFlush();
    SelectObject(m, old); DeleteObject(b); DeleteDC(m); ReleaseDC(h, dc);
}
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NCCREATE) SetWindowLongPtrW(h, GWLP_USERDATA, (int)(LONG_PTR)((CREATESTRUCTW *)l)->lpCreateParams);
    if (m == WM_NCCALCSIZE) {
        LONG_PTR how = GetWindowLongPtrW(h, GWLP_USERDATA); RECT *r = (RECT *)l; LONG top = r->top;
        if (how > 0 && (how & BORDERLESS)) return 0;
        if (how > 0 && (how & NO_CAPTION)) { DefWindowProcW(h, m, w, l); r->top = top; return 0; }
    }
    if (m == WM_CREATE) {
        int how = (int)(LONG_PTR)((CREATESTRUCTW *)l)->lpCreateParams;
        if (how > 0 && (how & UNPAINTED)) dwm(h, how);   /* where Microsoft's samples and many programs call it */
        if (how > 0 && (how & REGION)) CHECK(SetWindowRgn(h, CreateRectRgn(0, 0, 100, 200), TRUE));
    }
    if (m == WM_ERASEBKGND) {
        LONG_PTR how = GetWindowLongPtrW(h, GWLP_USERDATA);
        if (how > 0 && (how & UNPAINTED)) return 1;
        RECT r; GetClientRect(h, &r);
        BOOL dark = how > 0 && (how & (BORDERLESS | NO_CAPTION));
        HBRUSH b = CreateSolidBrush(dark ? RGB(0x1E, 0x1E, 0x28) : how < 0 ? RGB(0, 200, 0) : how == KID ? RGB(255, 0, 255) : RGB(200, 200, 0));
        FillRect((HDC)w, &r, b); DeleteObject(b);
        if (dark) { RECT box = { 20, 20, 80, 60 }; b = CreateSolidBrush(RGB(0x3C, 0x78, 0xC8)); FillRect((HDC)w, &box, b); DeleteObject(b); }
        return 1;
    }
    if (m == WM_PAINT) {
        PAINTSTRUCT p; BeginPaint(h, &p); EndPaint(h, &p);
        LONG_PTR how = GetWindowLongPtrW(h, GWLP_USERDATA);
        if (how > 0 && (how & RULE_PIC)) picture(h);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static HWND make(int how)
{
    HWND h = CreateWindowExW(how & LAYERED ? WS_EX_LAYERED : 0, L"dwmglass", L"glass", WS_POPUP | WS_CLIPCHILDREN | (how & FRAME ? WS_CAPTION | WS_THICKFRAME : 0),
                             how & SCREEN ? 0 : 100, how & SCREEN ? 0 : 100, how & SCREEN ? GetSystemMetrics(SM_CXSCREEN) : 300, how & SCREEN ? GetSystemMetrics(SM_CYSCREEN) : 200, NULL, NULL, GetModuleHandleW(NULL), (void *)(LONG_PTR)how);
    CHECK(h != NULL);
    if (how & LAYERED) CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA));
    if (how & KID) {
        HWND k = CreateWindowExW(WS_EX_LAYERED, L"dwmglass", L"", WS_CHILD | WS_VISIBLE, 150, 60, 60, 40, h, NULL, GetModuleHandleW(NULL), (void *)(LONG_PTR)KID);
        CHECK(k != NULL);
        if (k) CHECK(SetLayeredWindowAttributes(k, 0, 255, LWA_ALPHA));
    }
    if (!(how & (LATE | UNPAINTED))) dwm(h, how);
    ShowWindow(h, how & NO_CAPTION ? SW_SHOWMAXIMIZED : SW_SHOW); UpdateWindow(h);
    pump(how & (NO_CAPTION | SCREEN) ? 300 : 50);
    if (!(how & (UNPAINTED | BORDERLESS | NO_CAPTION))) picture(h);
    if (how & BETWEEN) {   /* the sheet of glass goes while a picture is on its way to the compositor (DGR-2) */
        typedef int (WINAPI *msg_t)(int, HWND);
        msg_t hook = (msg_t)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaTestMsg");
        CHECK(hook && hook(3, h) == 1);   /* TITANIA_TEST_HOOKS=1 */
        picture(h); picture(h);
        CHECK(hook && hook(4, h) == 0);   /* it happened */
    }
    if (how & LATE) { pump(50); dwm(h, how); }   /* nothing is drawn after it */
    if (how & OFF_AGAIN) {
        MARGINS no = { 0, 0, 0, 0 }; DWM_BLURBEHIND off = { DWM_BB_ENABLE, FALSE, NULL, FALSE };
        pump(50);
        CHECK(DwmExtendFrameIntoClientArea(h, &no) == S_OK && DwmEnableBlurBehindWindow(h, &off) == S_OK);
    }
    pump(100);
    return h;
}
enum { SOLID, SEE_THROUGH, WHITE, ABSENT, LEFT_THIRD, DARK, ALL_WHITE, MARGIN1_EDGE, MARGIN50_EDGE, CAPTION_TINT, DARK_EDGE };
static const struct { int how, shows; const char *name; } shots[] = {
    { SHEET, SEE_THROUGH, "popup, margins -1" }, { MARGIN0, SOLID, "popup, margins 0" }, { MARGIN1, MARGIN1_EDGE, "popup, margins 1" },
    { SHEET | BLUR | OFF_AGAIN, SOLID, "popup, margins -1 and blur, off again" }, { BLUR | LATE, SEE_THROUGH, "popup, blur after it was drawn" },
    { BLUR_EMPTY | FRAME, SEE_THROUGH, "frame, blur with an empty region" }, { SHEET | FRAME, WHITE, "frame, margins -1" },
    { BLUR_EMPTY | KID, SEE_THROUGH, "popup with a layered child, blur" }, { SHEET | UNPAINTED, ABSENT, "unpainted popup, margins -1 in WM_CREATE" },
    { REGION, LEFT_THIRD, "popup, a window region in WM_CREATE" },   /* (what WM_CREATE set was lost) */
    { BLUR_EMPTY | LAYERED | KID, SEE_THROUGH, "layered popup (LWA_ALPHA 255) with a layered child, blur" }, { LEFT_ONLY, SEE_THROUGH, "popup, margins -1 0 0 0" },
    { SHEET | FRAME | BORDERLESS, ALL_WHITE, "frame taken away by WM_NCCALCSIZE, margins -1" },
    { SHEET | FRAME | NO_CAPTION, ALL_WHITE, "only the caption taken away, maximized, margins -1" },
    { SHEET | FRAME | BORDERLESS | SCREEN, ALL_WHITE, "frame taken away, as large as the screen, margins -1" },
    { SHEET | BETWEEN, SOLID, "popup, margins -1 taken back while it presents" },
    { MARGIN50, MARGIN50_EDGE, "popup, margins 50" },
    { SHEET | FRAME | CAPTION_COL, CAPTION_TINT, "frame, caption colour 204080, margins -1" },
    { SHEET | FRAME | BLUR_EMPTY, SEE_THROUGH, "frame, margins -1 and blur together" },
    { SHEET | FRAME | BORDERLESS | DARK_MODE, DARK, "borderless dark mode, margins -1" },
    { MARGIN1 | FRAME | BORDERLESS, DARK_EDGE, "borderless launcher, margins 1 shadow" },
    { SHEET | FRAME | UNPAINTED, ALL_WHITE, "unpainted frame, margins -1 in WM_CREATE" },
};
typedef BOOL (WINAPI *wl_compose_t)(HWND, int, int, DWORD *, DWORD *, int *);
static wl_compose_t wl_compose;
static void check_px(const char *tag, HWND h, int x, int y, DWORD want)
{
    DWORD px = 0xDEADBEEF, mult = 0; int ir = 0;
    BOOL ok = wl_compose && wl_compose(h, x, y, &px, &mult, &ir);
    if (!ok || px != want) {
        printf("FAIL rules %s (%d,%d): ok=%d got=%08lx want=%08lx (mult=%08lx)\n", tag, x, y, (int)ok, (unsigned long)px, (unsigned long)want, (unsigned long)mult);
        fails++;
    }
}
static HWND make_rule_win(DWORD ex, DWORD st, int how)
{
    HWND h = CreateWindowExW(ex, L"dwmglass", L"r", st, 40, 40, 300, 200, NULL, NULL, GetModuleHandleW(NULL), (void *)(LONG_PTR)(how | RULE_PIC));
    CHECK(h != NULL);
    ShowWindow(h, SW_SHOW); UpdateWindow(h);
    pump(40);
    if (!(ex & WS_EX_LAYERED)) { picture(h); pump(20); }
    return h;
}
static HWND cbt_cancelled_hwnd;
static volatile LONG race_stop;
static HWND volatile race_hwnd;
static DWORD WINAPI glass_race_thread(LPVOID p)
{
    (void)p;
    MARGINS m = { -1, -1, -1, -1 };
    DWORD dark = 1;
    while (!InterlockedCompareExchange(&race_stop, 0, 0)) {
        HWND h = race_hwnd;
        if (h) {
            DwmSetWindowAttribute(h, 20, &dark, sizeof dark);
            DwmExtendFrameIntoClientArea(h, &m);
        }
    }
    return 0;
}
static LRESULT CALLBACK cbt_cancel_glass(int code, WPARAM w, LPARAM l)
{
    if (code == HCBT_CREATEWND) {
        HWND h = (HWND)w;
        DWORD dark = 1, col = RGB(0x20, 0x40, 0x80);
        MARGINS m = { -1, -1, -1, -1 };
        DwmSetWindowAttribute(h, 20, &dark, sizeof dark);
        DwmSetWindowAttribute(h, 35, &col, sizeof col);
        DwmExtendFrameIntoClientArea(h, &m);
        cbt_cancelled_hwnd = h;
        return 1;   /* cancel creation after populating glass_map */
    }
    return CallNextHookEx(NULL, code, w, l);
}
static void run_rules(void)
{
    wl_compose = (wl_compose_t)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestCompose");
    CHECK(wl_compose != NULL);
    if (!wl_compose) return;
    MARGINS m_all = { -1, -1, -1, -1 }, m_zero = { 0, 0, 0, 0 }, m_one = { 1, 1, 1, 1 }, m_top1 = { 0, 0, 1, 0 },
            m_bot1 = { 0, 0, 0, 1 }, m_left1 = { 1, 0, 0, 0 }, m_50 = { 50, 50, 50, 50 }, m_big = { 8192, 8192, 8192, 8192 },
            m_neg_r = { 0, -1, 0, 0 }, m_neg_t = { 0, 0, -1, 0 }, m_neg_b = { 0, 0, 0, -1 }, m_neg2 = { -2, 0, 0, 0 };
    /* 1. Positive, one-sided, huge, and single-negative margins on popup (RUN30 KO #1, rows 3-15) */
    HWND h = make_rule_win(0, WS_POPUP, NOTHING);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_one) == S_OK); pump(20);
    check_px("pop.m1.left", h, 0, 50, 0x00000000); check_px("pop.m1.top", h, 50, 0, 0x80800000);
    check_px("pop.m1.in1", h, 1, 50, 0xFF000000); check_px("pop.m1.in2", h, 50, 1, 0xFF800000);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_top1) == S_OK); pump(20);
    check_px("pop.top1.top", h, 50, 0, 0x80800000); check_px("pop.top1.left", h, 0, 50, 0xFF000000); check_px("pop.top1.bot", h, 150, 199, 0xFFC8C800);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_bot1) == S_OK); pump(20);
    check_px("pop.bot1.bot", h, 150, 199, 0x00C8C800); check_px("pop.bot1.top", h, 50, 0, 0xFF800000);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_left1) == S_OK); pump(20);
    check_px("pop.left1.left", h, 0, 50, 0x00000000); check_px("pop.left1.top", h, 50, 0, 0xFF800000);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_50) == S_OK); pump(20);
    check_px("pop.m50.left", h, 10, 60, 0x00000000); check_px("pop.m50.top", h, 60, 10, 0x80800000); check_px("pop.m50.in", h, 60, 60, 0xFF800000);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_big) == S_OK); pump(20);
    check_px("pop.big.in", h, 60, 60, 0x00800000);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_neg_r) == S_OK); pump(20); check_px("pop.negr", h, 60, 60, 0x00800000);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_neg_t) == S_OK); pump(20); check_px("pop.negt", h, 60, 60, 0x00800000);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_neg_b) == S_OK); pump(20); check_px("pop.negb", h, 60, 60, 0x00800000);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_neg2) == S_OK); pump(20); check_px("pop.neg2", h, 60, 60, 0x00800000);
    /* Popup with attributes: dark mode -> behind; backdrop 2/3 -> F3F3F3/D3D3D3; DWMNCRP_ENABLED -> white (KO #4, rows 55-58) */
    DWORD v = 1; CHECK(DwmSetWindowAttribute(h, 20, &v, 4) == S_OK); pump(20);
    check_px("pop.dark", h, 10, 60, 0x00000000);
    v = 0; CHECK(DwmSetWindowAttribute(h, 20, &v, 4) == S_OK);
    v = 2; CHECK(DwmSetWindowAttribute(h, 38, &v, 4) == S_OK); pump(20);
    check_px("pop.bd2.h", h, 60, 10, 0xFFF97979); check_px("pop.bd2.z", h, 10, 60, 0xFFF3F3F3); check_px("pop.bd2.c", h, 60, 60, 0xFFFFF3F3);
    v = 3; CHECK(DwmSetWindowAttribute(h, 38, &v, 4) == S_OK); pump(20);
    check_px("pop.bd3.h", h, 60, 10, 0xFFE96969); check_px("pop.bd3.z", h, 10, 60, 0xFFD3D3D3); check_px("pop.bd3.c", h, 60, 60, 0xFFFFD3D3);
    v = 1; CHECK(DwmSetWindowAttribute(h, 38, &v, 4) == S_OK);
    v = 2; CHECK(DwmSetWindowAttribute(h, 2, &v, 4) == S_OK); pump(20);
    check_px("pop.ncrp_en.h", h, 60, 10, 0xFFFF7F7F); check_px("pop.ncrp_en.z", h, 10, 60, 0xFFFFFFFF);
    DestroyWindow(h);
    /* 2. Framed window: positive margins, attributes, blur+frame (KO #1, #2, #4, #5, rows 16-28, 48-54, 61) */
    h = make_rule_win(0, WS_POPUP | WS_CAPTION | WS_THICKFRAME, NOTHING);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_50) == S_OK); pump(20);
    check_px("frm.m50.top", h, 60, 10, 0xFFFF7F7F); check_px("frm.m50.left", h, 10, 60, 0xFFFFFFFF); check_px("frm.m50.in", h, 60, 60, 0xFF800000);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_top1) == S_OK); pump(20);
    check_px("frm.top1.top", h, 50, 0, 0xFFFF7F7F); check_px("frm.top1.left", h, 0, 50, 0xFF000000);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_all) == S_OK); pump(20);
    v = 1; CHECK(DwmSetWindowAttribute(h, 20, &v, 4) == S_OK); pump(20);
    check_px("frm.dark.h", h, 60, 10, 0xFF800000); check_px("frm.dark.z", h, 10, 60, 0xFF000000); check_px("frm.dark.c", h, 60, 60, 0xFF800000);
    v = 0; CHECK(DwmSetWindowAttribute(h, 20, &v, 4) == S_OK); pump(20);
    check_px("frm.dark_off", h, 10, 60, 0xFFFFFFFF);
    v = RGB(0x20, 0x40, 0x80); CHECK(DwmSetWindowAttribute(h, 35, &v, 4) == S_OK); pump(20);
    check_px("frm.cap.h", h, 60, 10, 0xFF902040); check_px("frm.cap.z", h, 10, 60, 0xFF204080); check_px("frm.cap.c", h, 60, 60, 0xFFA04080);
    v = 0xFFFFFFFFu; CHECK(DwmSetWindowAttribute(h, 35, &v, 4) == S_OK);
    v = 4; CHECK(DwmSetWindowAttribute(h, 38, &v, 4) == S_OK); pump(20);
    check_px("frm.bd4.h", h, 60, 10, 0xFFF47474); check_px("frm.bd4.z", h, 10, 60, 0xFFE8E8E8); check_px("frm.bd4.c", h, 60, 60, 0xFFFFE8E8);
    v = 1; CHECK(DwmSetWindowAttribute(h, 38, &v, 4) == S_OK); pump(20);
    check_px("frm.bd1.z", h, 10, 60, 0xFFFFFFFF);
    v = 1; CHECK(DwmSetWindowAttribute(h, 2, &v, 4) == S_OK); pump(20);
    check_px("frm.ncrp_dis.h", h, 60, 10, 0x80800000); check_px("frm.ncrp_dis.z", h, 10, 60, 0x00000000);
    v = 0; CHECK(DwmSetWindowAttribute(h, 2, &v, 4) == S_OK); pump(20);
    DWM_BLURBEHIND bb = { DWM_BB_ENABLE, TRUE, NULL, FALSE };
    CHECK(DwmEnableBlurBehindWindow(h, &bb) == S_OK); pump(20);
    check_px("frm.and_blur.h", h, 60, 10, 0x80800000); check_px("frm.and_blur.z", h, 10, 60, 0x00000000);
    bb.fEnable = FALSE; CHECK(DwmEnableBlurBehindWindow(h, &bb) == S_OK); pump(20);
    check_px("frm.blur_off.z", h, 10, 60, 0xFFFFFFFF);
    DestroyWindow(h);
    /* 3. Frame styles & WM_NCCALCSIZE (KO #2, #3, rows 32-35, 39, 41) */
    h = make_rule_win(0, WS_POPUP | WS_BORDER, NOTHING);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_all) == S_OK); pump(20);
    check_px("border.h", h, 60, 10, 0x80800000); check_px("border.z", h, 10, 60, 0x00000000); DestroyWindow(h);
    h = make_rule_win(0, WS_POPUP | WS_DLGFRAME, NOTHING);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_all) == S_OK); pump(20);
    check_px("dlgframe.h", h, 60, 10, 0x80800000); check_px("dlgframe.z", h, 10, 60, 0x00000000); DestroyWindow(h);
    h = make_rule_win(0, WS_POPUP | WS_THICKFRAME, NOTHING);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_all) == S_OK); pump(20);
    check_px("thick.h", h, 60, 10, 0xFFFF7F7F); check_px("thick.z", h, 10, 60, 0xFFFFFFFF); DestroyWindow(h);
    h = make_rule_win(0, WS_POPUP | WS_CAPTION, NOTHING);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_all) == S_OK); pump(20);
    check_px("caption.h", h, 60, 10, 0xFFFF7F7F); check_px("caption.z", h, 10, 60, 0xFFFFFFFF); DestroyWindow(h);
    h = make_rule_win(0, WS_POPUP | WS_CAPTION | WS_THICKFRAME, BORDERLESS);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_all) == S_OK); pump(20);
    check_px("nccalc0.h", h, 60, 10, 0xFFFF7F7F); check_px("nccalc0.z", h, 10, 60, 0xFFFFFFFF);
    bb.fEnable = TRUE; CHECK(DwmEnableBlurBehindWindow(h, &bb) == S_OK); pump(20);
    check_px("nccalc0.blur.z", h, 10, 60, 0x00000000); DestroyWindow(h);
    /* 4. WS_VSCROLL: client is glass, scroll bar stays opaque (KO #6, rows 66-68) */
    h = make_rule_win(0, WS_POPUP | WS_VSCROLL, NOTHING);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_all) == S_OK); pump(20);
    RECT vr; CHECK(GetClientRect(h, &vr) && vr.right < 300);
    check_px("vscroll.cli", h, 10, 60, 0x00000000);
    DWORD sbx = 0, sbm = 0; int sbir = 0;
    CHECK(wl_compose(h, vr.right + 4, 100, &sbx, &sbm, &sbir) && (sbx >> 24) == 0xFF);
    DestroyWindow(h);
    /* 5. Layered top-level: LWA_ALPHA 255/128 and LWA_COLORKEY (KO #7, rows 89-98, 108) */
    h = make_rule_win(WS_EX_LAYERED, WS_POPUP, NOTHING);
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA)); picture(h);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_all) == S_OK); pump(20);
    check_px("lay.pop.a255.h", h, 60, 10, 0x80800000); check_px("lay.pop.a255.z", h, 10, 60, 0x00000000);
    CHECK(SetLayeredWindowAttributes(h, 0, 128, LWA_ALPHA)); pump(20);
    DWORD px = 0, mult = 0; int ir = 0;
    CHECK(wl_compose(h, 60, 10, &px, &mult, &ir));
    CHECK(mult != 0xFFFFFFFFu ? (px == 0x80800000u && mult >= 0x7F000000u && mult <= 0x81000000u) : px == 0x40400000u);
    CHECK(SetLayeredWindowAttributes(h, RGB(255, 0, 0), 0, LWA_COLORKEY)); pump(20);
    check_px("lay.pop.ck.red", h, 10, 10, 0x00000000); check_px("lay.pop.ck.h", h, 60, 10, 0xFF800000); check_px("lay.pop.ck.z", h, 10, 60, 0xFF000000);
    DestroyWindow(h);
    h = make_rule_win(WS_EX_LAYERED, WS_POPUP | WS_CAPTION | WS_THICKFRAME, NOTHING);
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA)); picture(h);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_all) == S_OK); pump(20);
    check_px("lay.frm.a255.h", h, 60, 10, 0xFFFF7F7F); check_px("lay.frm.a255.z", h, 10, 60, 0xFFFFFFFF);
    CHECK(SetLayeredWindowAttributes(h, 0, 128, LWA_ALPHA)); pump(20);
    CHECK(wl_compose(h, 60, 10, &px, &mult, &ir));
    CHECK(mult != 0xFFFFFFFFu ? (px == 0xFFFF7F7Fu && mult >= 0x7F000000u && mult <= 0x81000000u) : px == 0x80804040u);
    CHECK(SetLayeredWindowAttributes(h, RGB(255, 0, 0), 0, LWA_COLORKEY)); pump(20);
    check_px("lay.frm.ck.red", h, 10, 10, 0xFFFFFFFF); check_px("lay.frm.ck.h", h, 60, 10, 0xFF800000); check_px("lay.frm.ck.z", h, 10, 60, 0xFF000000);
    CHECK(SetLayeredWindowAttributes(h, RGB(0, 0, 255), 255, LWA_COLORKEY | LWA_ALPHA)); pump(20);
    check_px("lay.frm.cka.red", h, 10, 10, 0xFFFF0000); check_px("lay.frm.cka.z", h, 10, 60, 0xFF000000);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_zero) == S_OK);
    CHECK(SetLayeredWindowAttributes(h, RGB(255, 0, 0), 0, LWA_COLORKEY));
    bb.fEnable = TRUE; CHECK(DwmEnableBlurBehindWindow(h, &bb) == S_OK); pump(20);
    check_px("lay.frm.blur.ck.red", h, 10, 10, 0x00000000); check_px("lay.frm.blur.ck.h", h, 60, 10, 0xFF800000);
    DestroyWindow(h);
    /* 6. CBT HCBT_CREATEWND cancel & destroy/recreate race: glass_map must not leak or poison reused HWND */
    typedef int (WINAPI *msg_t)(int, HWND);
    msg_t hook = (msg_t)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaTestMsg");
    CHECK(hook && hook(5, NULL) == 0);
    cbt_cancelled_hwnd = NULL;
    HHOOK hk = SetWindowsHookExW(WH_CBT, cbt_cancel_glass, NULL, GetCurrentThreadId());
    CHECK(hk != NULL);
    HWND cancelled = CreateWindowExW(0, L"dwmglass", L"c", WS_POPUP | WS_CAPTION | WS_THICKFRAME, 40, 40, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(cancelled == NULL && cbt_cancelled_hwnd != NULL);
    if (hk) UnhookWindowsHookEx(hk);
    CHECK(hook && hook(5, NULL) == 0);   /* CBT cancel must clean up glass_map */
    h = make_rule_win(0, WS_POPUP | WS_CAPTION | WS_THICKFRAME, NOTHING);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_all) == S_OK); pump(20);
    check_px("cbt.reused.h", h, 60, 10, 0xFFFF7F7F); check_px("cbt.reused.z", h, 10, 60, 0xFFFFFFFF);
    v = RGB(0x20, 0x40, 0x80); CHECK(DwmSetWindowAttribute(h, 35, &v, 4) == S_OK); pump(20);
    check_px("reuse.before.z", h, 10, 60, 0xFF204080);
    CHECK(hook && hook(5, NULL) == 1);
    DestroyWindow(h);
    CHECK(hook && hook(5, NULL) == 0);
    h = make_rule_win(0, WS_POPUP | WS_CAPTION | WS_THICKFRAME, NOTHING);
    CHECK(DwmExtendFrameIntoClientArea(h, &m_all) == S_OK); pump(20);
    check_px("reuse.after.z", h, 10, 60, 0xFFFFFFFF);
    DestroyWindow(h);
    CHECK(hook && hook(5, NULL) == 0);
    /* Concurrent destroy-vs-insert race: glass_map_count must return to 0 after all windows are destroyed */
    race_stop = 0; race_hwnd = NULL;
    HANDLE rt = CreateThread(NULL, 0, glass_race_thread, NULL, 0, NULL);
    CHECK(rt != NULL);
    for (int i = 0; i < 80; i++) {
        HWND rh = CreateWindowExW(0, L"dwmglass", L"race", WS_POPUP, 0, 0, 60, 60, NULL, NULL, GetModuleHandleW(NULL), NULL);
        race_hwnd = rh;
        Sleep(1);
        DestroyWindow(rh);
        race_hwnd = NULL;
    }
    InterlockedExchange(&race_stop, 1);
    if (rt) { WaitForSingleObject(rt, 5000); CloseHandle(rt); }
    CHECK(hook && hook(5, NULL) == 0);
}
int main(int argc, char **argv)
{
    WNDCLASSW c; memset(&c, 0, sizeof c);
    c.lpfnWndProc = proc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"dwmglass"; c.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    CHECK(RegisterClassW(&c));
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 4 && !strcmp(argv[1], "shots")) {
        HWND green = CreateWindowExW(0, L"dwmglass", L"green", WS_POPUP | WS_MAXIMIZE | WS_VISIBLE, 0, 0, 640, 480, NULL, NULL, c.hInstance, (void *)(LONG_PTR)-1);
        CHECK(green != NULL); pump(300);
        RECT g, r; CHECK(GetClientRect(green, &g));
        for (int i = atoi(argv[3]); i <= atoi(argv[4]) && i < (int)(sizeof shots / sizeof *shots); i++) {
            HWND h = make(shots[i].how);
            CHECK(GetClientRect(h, &r));
            int all = g.right * g.bottom, own = r.right * r.bottom, kid = shots[i].how & KID ? KIDPX : 0, beside = own - 10000 - kid;
            printf("DWM GLASS SHOWN %d %s: ", i, shots[i].name);
            if (shots[i].shows == SOLID) printf("ff0000:2500 800000:5000 000000:2500 c8c800:%d 00c800:%d ff00ff:%d\n", beside, all - own, kid);
            if (shots[i].shows == DARK) printf("1e1e28:%d 3c78c8:2400 00c800:%d\n", (own < all ? own : all) - 2400, own < all && !(shots[i].how & NO_CAPTION) /* (maximized) */ ? all - own : 0);
            if (shots[i].shows == DARK_EDGE) printf("1e1e28:%d 3c78c8:2400 ffffff:996 00c800:%d\n", own - 2400 - 996, all - own);
            if (shots[i].shows == ALL_WHITE) printf("ffffff:%d 00c800:%d\n", own < all ? own : all, own < all && !(shots[i].how & NO_CAPTION) ? all - own : 0);
            if (shots[i].shows == SEE_THROUGH) printf("ff0000:2500 806400:2500 80c800:2500 c8ff00:%d 00c800:%d ff00ff:%d\n", beside, all - own + 2500, kid);
            if (shots[i].shows == WHITE) printf("ff0000:2500 ff7f7f:2500 ffffff:%d 00c800:%d\n", own - 5000, all - own);
            if (shots[i].shows == MARGIN1_EDGE) printf("ff0000:2500 806400:50 800000:4950 000000:2450 c8ff00:797 c8c800:%d 00c800:%d\n", beside - 797, all - own + 50);
            if (shots[i].shows == MARGIN50_EDGE) printf("ff0000:2500 806400:2500 800000:2500 c8c800:17500 c8ff00:32500 00c800:%d\n", all - own + 2500);
            if (shots[i].shows == CAPTION_TINT) printf("ff0000:2500 902040:2500 204080:2500 a04080:2500 e8ff80:%d 00c800:%d\n", beside, all - own);
            if (shots[i].shows == LEFT_THIRD) printf("ff0000:2500 800000:5000 000000:2500 c8c800:10000 00c800:%d\n", all - 20000);
            if (shots[i].shows == ABSENT) printf("00c800:%d\n", all);
            char go[MAX_PATH]; snprintf(go, sizeof go, "%s/%d", argv[2], i);
            DWORD t0 = GetTickCount();
            while (GetFileAttributesA(go) == INVALID_FILE_ATTRIBUTES && GetTickCount() - t0 < 10000) pump(5);
            CHECK(GetFileAttributesA(go) != INVALID_FILE_ATTRIBUTES);
            DestroyWindow(h);
        }
    } else if (argc > 1 && !strcmp(argv[1], "rules")) {
        run_rules();
    } else if (argc > 1 && !strcmp(argv[1], "opaque")) {
        static const int stay[] = { NOTHING, MARGIN0, MARGIN1 | FRAME, SHEET | FRAME, SHEET | FRAME | DARK_MODE, SHEET | FRAME | BORDERLESS };
        for (int i = 0; i < (int)(sizeof stay / sizeof *stay); i++) DestroyWindow(make(stay[i]));
    } else if (argc > 2 && !strcmp(argv[1], "bench")) {   /* N presents of an ordinary window, for perf stat */
        HWND h = make(NOTHING);
        for (int i = 0; i < atoi(argv[2]); i++) { HDC dc = GetDC(h); PatBlt(dc, i % 90, 0, 8, 8, BLACKNESS); ReleaseDC(h, dc); DwmFlush(); }
    } else { printf("usage: shots DIR FIRST LAST | rules | opaque | bench N\n"); return 2; }
    if (!fails) printf("DWM GLASS OK\n");
    return fails ? 1 : 0;
}
