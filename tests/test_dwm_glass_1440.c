/*
 * Windows made transparent with DwmExtendFrameIntoClientArea or DwmEnableBlurBehindWindow (launchers, overlays). Bug
 * (DW-3b): both calls kept nothing, the windows were black where Windows shows what is behind them.
 * Recorded on Windows 11 26100 (run 16, sweep180, rows q1440.glass.*, x64 = x86), the same picture, brush and calls:
 *   window as it is, margins 0, blur off     the alpha of the pixels is ignored
 *   popup, margins -1; any window, blur on   premultiplied alpha over what is behind; GDI's own colours have alpha 0
 *                                            and add (C8C800 over 00C800 is C8FF00)
 *   with a frame, margins -1                 the same over the white frame, which stays opaque
 * Not recorded, so as before: margins of 1 (the shadow of borderless games and launchers), a layered child (opaque).
 * Documented (the alpha values in the window are honored): a layered window with blur on. An unpainted window has the
 * alpha 0 everywhere (sweep180, q1440.tree.top_level.*.window_does_not_paint).
 *   shots DIR FIRST LAST   one window after the other over a maximized green one. Each prints DWM GLASS SHOWN <number>
 *               <name>: <colours the compositor's picture must have, with counts> and waits for DIR/<number>; at the end
 *               DWM GLASS OK.
 *   bench N     N small drawings into an ordinary window (perf stat, golden against new).
 *   opaque      windows that must stay opaque; the runner checks the requests (tests/glass_wire.awk). DWM GLASS OK.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <dwmapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

enum { NOTHING = 0, SHEET = 1, MARGIN0 = 2, MARGIN1 = 4, BLUR = 8, BLUR_EMPTY = 16, OFF_AGAIN = 32, FRAME = 64, LAYERED = 128, KID = 256, UNPAINTED = 512, LATE = 1024, REGION = 2048 };
#define KIDPX 2400   /* 60 x 40 */

static void pump(DWORD ms)
{
    DWORD t0 = GetTickCount(); MSG m;
    do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(5); } while (GetTickCount() - t0 < ms);
}
static void dwm(HWND h, int how)
{
    MARGINS all = { -1, -1, -1, -1 }, no = { 0, 0, 0, 0 }, one = { 1, 1, 1, 1 };
    DWM_BLURBEHIND bb; memset(&bb, 0, sizeof bb);
    bb.dwFlags = DWM_BB_ENABLE | (how & BLUR_EMPTY ? DWM_BB_BLURREGION : 0); bb.fEnable = TRUE;
    bb.hRgnBlur = how & BLUR_EMPTY ? CreateRectRgn(0, 0, -1, -1) : NULL;
    if (how & SHEET) CHECK(DwmExtendFrameIntoClientArea(h, &all) == S_OK);
    if (how & MARGIN0) CHECK(DwmExtendFrameIntoClientArea(h, &no) == S_OK);
    if (how & MARGIN1) CHECK(DwmExtendFrameIntoClientArea(h, &one) == S_OK);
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
    if (m == WM_CREATE) {
        int how = (int)(LONG_PTR)((CREATESTRUCTW *)l)->lpCreateParams;
        SetWindowLongPtrW(h, GWLP_USERDATA, how);
        if (how > 0 && (how & UNPAINTED)) dwm(h, how);   /* where Microsoft's samples and many programs call it */
        if (how > 0 && (how & REGION)) CHECK(SetWindowRgn(h, CreateRectRgn(0, 0, 100, 200), TRUE));
    }
    if (m == WM_ERASEBKGND) {
        LONG_PTR how = GetWindowLongPtrW(h, GWLP_USERDATA);
        if (how > 0 && (how & UNPAINTED)) return 1;
        RECT r; GetClientRect(h, &r);
        HBRUSH b = CreateSolidBrush(how < 0 ? RGB(0, 200, 0) : how == KID ? RGB(255, 0, 255) : RGB(200, 200, 0));
        FillRect((HDC)w, &r, b); DeleteObject(b);
        return 1;
    }
    if (m == WM_PAINT) { PAINTSTRUCT p; BeginPaint(h, &p); EndPaint(h, &p); return 0; }
    return DefWindowProcW(h, m, w, l);
}
static HWND make(int how)
{
    HWND h = CreateWindowExW(how & LAYERED ? WS_EX_LAYERED : 0, L"dwmglass", L"glass", WS_POPUP | WS_CLIPCHILDREN | (how & FRAME ? WS_CAPTION | WS_THICKFRAME : 0),
                             100, 100, 300, 200, NULL, NULL, GetModuleHandleW(NULL), (void *)(LONG_PTR)how);
    CHECK(h != NULL);
    if (how & LAYERED) CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA));
    if (how & KID) {
        HWND k = CreateWindowExW(WS_EX_LAYERED, L"dwmglass", L"", WS_CHILD | WS_VISIBLE, 150, 60, 60, 40, h, NULL, GetModuleHandleW(NULL), (void *)(LONG_PTR)KID);
        CHECK(k != NULL);
        if (k) CHECK(SetLayeredWindowAttributes(k, 0, 255, LWA_ALPHA));
    }
    if (!(how & (LATE | UNPAINTED))) dwm(h, how);
    ShowWindow(h, SW_SHOW); UpdateWindow(h);
    pump(50);
    if (!(how & UNPAINTED)) picture(h);
    if (how & LATE) { pump(50); dwm(h, how); }   /* nothing is drawn after it */
    if (how & OFF_AGAIN) {
        MARGINS no = { 0, 0, 0, 0 }; DWM_BLURBEHIND off = { DWM_BB_ENABLE, FALSE, NULL, FALSE };
        pump(50);
        CHECK(DwmExtendFrameIntoClientArea(h, &no) == S_OK && DwmEnableBlurBehindWindow(h, &off) == S_OK);
    }
    pump(100);
    return h;
}
enum { SOLID, SEE_THROUGH, WHITE, ABSENT, LEFT_THIRD };
static const struct { int how, shows; const char *name; } shots[] = {
    { SHEET, SEE_THROUGH, "popup, margins -1" }, { MARGIN0, SOLID, "popup, margins 0" }, { MARGIN1, SOLID, "popup, margins 1" },
    { SHEET | BLUR | OFF_AGAIN, SOLID, "popup, margins -1 and blur, off again" }, { BLUR | LATE, SEE_THROUGH, "popup, blur after it was drawn" },
    { BLUR_EMPTY | FRAME, SEE_THROUGH, "frame, blur with an empty region" }, { SHEET | FRAME, WHITE, "frame, margins -1" },
    { BLUR_EMPTY | LAYERED | KID, SEE_THROUGH, "layered popup with a layered child, blur" }, { SHEET | UNPAINTED, ABSENT, "unpainted popup, margins -1 in WM_CREATE" },
    { REGION, LEFT_THIRD, "popup, a window region in WM_CREATE" },   /* (what WM_CREATE set was lost) */
};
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
            if (shots[i].shows == SOLID) printf("ff0000:2500 800000:5000 000000:2500 c8c800:%d 00c800:%d\n", beside, all - own);
            if (shots[i].shows == SEE_THROUGH) printf("ff0000:2500 806400:2500 80c800:2500 c8ff00:%d 00c800:%d ff00ff:%d\n", beside, all - own + 2500, kid);
            if (shots[i].shows == WHITE) printf("ff0000:2500 ff7f7f:2500 ffffff:%d 00c800:%d\n", own - 5000, all - own);
            if (shots[i].shows == LEFT_THIRD) printf("ff0000:2500 800000:5000 000000:2500 c8c800:10000 00c800:%d\n", all - 20000);
            if (shots[i].shows == ABSENT) printf("00c800:%d\n", all);
            char go[MAX_PATH]; snprintf(go, sizeof go, "%s/%d", argv[2], i);
            DWORD t0 = GetTickCount();
            while (GetFileAttributesA(go) == INVALID_FILE_ATTRIBUTES && GetTickCount() - t0 < 10000) pump(5);
            CHECK(GetFileAttributesA(go) != INVALID_FILE_ATTRIBUTES);
            DestroyWindow(h);
        }
    } else if (argc > 1 && !strcmp(argv[1], "opaque")) {
        static const int stay[] = { NOTHING, MARGIN0, MARGIN1, MARGIN1 | FRAME, SHEET | FRAME };
        for (int i = 0; i < (int)(sizeof stay / sizeof *stay); i++) DestroyWindow(make(stay[i]));
    } else if (argc > 2 && !strcmp(argv[1], "bench")) {   /* N presents of an ordinary window, for perf stat */
        HWND h = make(NOTHING);
        for (int i = 0; i < atoi(argv[2]); i++) { HDC dc = GetDC(h); PatBlt(dc, i % 90, 0, 8, 8, BLACKNESS); ReleaseDC(h, dc); DwmFlush(); }
    } else { printf("usage: shots DIR FIRST LAST | opaque | bench N\n"); return 2; }
    if (!fails) printf("DWM GLASS OK\n");
    return fails ? 1 : 0;
}
