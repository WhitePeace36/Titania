/* The title bar (xdg-decoration) as it is asked of the compositor; tests/decoproto.awk reads the requests (WAYLAND_DEBUG=1).
 * KWR-1, KWR-2: KWin 6.8.4 ended, and the desktop with it, when a mode was taken back and asked for again before it had answered.
 *   caption   a program takes its caption off, on and off again and changes its size; the last wish counts
 *   minimize  minimize, restore, minimize: the title bar and the place of the window stay as they are
 *   silent    a compositor that never answers (TITANIA_TEST_NO_DECO_ANSWER=1) gets the last wish all the same */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); } } while (0)

static int (WINAPI *frames)(HWND, int, int, DWORD *, RECT *, int);
static void say(const char *s) { printf("%s\n", s); fflush(stdout); }
static void pump_for(DWORD ms)
{
    MSG m;
    for (DWORD t = GetTickCount(); GetTickCount() - t < ms; ) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
}
static HWND make_style(DWORD style)
{
    return CreateWindowExW(0, L"deco1440", L"deco", style | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, GetModuleHandleW(NULL), NULL);
}
static HWND make(void) { return make_style(WS_OVERLAPPEDWINDOW); }
static BOOL size_is(HWND h, int cx, int cy)
{
    RECT r;
    if (GetWindowRect(h, &r) && r.right - r.left == cx && r.bottom - r.top == cy) return TRUE;
    printf("  window %ldx%ld, wanted %dx%d\n", r.right - r.left, r.bottom - r.top, cx, cy);
    return FALSE;
}
static void caption(HWND h, BOOL on, int cx, int cy)
{
    DWORD vis = GetWindowLongW(h, GWL_STYLE) & WS_VISIBLE;
    SetWindowLongW(h, GWL_STYLE, (on ? WS_OVERLAPPEDWINDOW : WS_POPUP) | vis);
    CHECK(SetWindowPos(h, NULL, 0, 0, cx, cy, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED));
    CHECK(frames(h, 0, 0, NULL, NULL, -2) == on);
}
static void test_caption(void)
{
    HWND h = make();
    pump_for(200);
    caption(h, FALSE, 300, 200); caption(h, TRUE, 400, 300); caption(h, FALSE, 250, 150);
    pump_for(200);
    say("DECO WANT 1");
    caption(h, TRUE, 400, 300); caption(h, FALSE, 300, 200); caption(h, TRUE, 350, 250);
    pump_for(200);
    say("DECO WANT 2");
    /* KWin answers a mode with a size of its own, made of the frame before: the program's counts (KWD-1) */
    CHECK(size_is(h, 350, 250));
    /* off and on at once without another size: the window is as large as before */
    RECT r;
    caption(h, TRUE, 400, 300);
    pump_for(100);
    caption(h, FALSE, 400, 300); caption(h, TRUE, 400, 300);
    pump_for(200);
    CHECK(GetWindowRect(h, &r) && r.right - r.left == 400 && r.bottom - r.top == 300);
    /* hidden and shown again with a wish that waits; another change while it is hidden */
    caption(h, FALSE, 300, 200); caption(h, TRUE, 400, 300);
    ShowWindow(h, SW_HIDE);
    ShowWindow(h, SW_SHOW);
    pump_for(200);
    say("DECO WANT 2");
    ShowWindow(h, SW_HIDE);
    caption(h, FALSE, 300, 200);
    ShowWindow(h, SW_SHOW);
    pump_for(200);
    say("DECO WANT 1");
    /* full screen and back */
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    CHECK(SetWindowPos(h, NULL, 0, 0, sw, sh, SWP_NOZORDER));
    pump_for(200);
    CHECK(GetClientRect(h, &r) && r.right == sw && r.bottom == sh);
    caption(h, TRUE, 400, 300);
    pump_for(200);
    say("DECO WANT 2");
    CHECK(GetWindowRect(h, &r) && r.right - r.left == 400 && r.bottom - r.top == 300);
    /* destroyed with a wish that waits */
    caption(h, FALSE, 300, 200); caption(h, TRUE, 400, 300);
    DestroyWindow(h);
    /* before the first configure */
    h = make();
    caption(h, FALSE, 300, 200);
    pump_for(200);
    say("DECO WANT 1");
    DestroyWindow(h);
    /* the same with a frame the user can resize: the size stays (KWV-1) */
    for (int on = 0; on < 2; on++) {
        h = make_style(on ? WS_POPUP | WS_THICKFRAME : WS_OVERLAPPEDWINDOW);
        SetWindowLongW(h, GWL_STYLE, (on ? WS_OVERLAPPEDWINDOW : WS_POPUP | WS_THICKFRAME) | WS_VISIBLE);
        pump_for(200);
        say(on ? "DECO WANT 2" : "DECO WANT 1");
        CHECK(size_is(h, 400, 300));
        DestroyWindow(h);
    }
}
static void test_minimize(void)
{
    HWND h = make();
    RECT r0, c0, m0, r;
    pump_for(200);
    GetWindowRect(h, &r0); GetClientRect(h, &c0);
    say("DECO WANT 2");
    say("DECO QUIET");
    ShowWindow(h, SW_MINIMIZE);
    CHECK(IsIconic(h) && frames(h, 0, 0, NULL, NULL, -2) == 1);
    CHECK(GetWindowRect(h, &m0) && !EqualRect(&m0, &r0));
    ShowWindow(h, SW_RESTORE);
    CHECK(!IsIconic(h) && GetWindowRect(h, &r) && EqualRect(&r, &r0));
    ShowWindow(h, SW_MINIMIZE);
    pump_for(200);
    /* a configure for the size the surface keeps does not resize the minimized window */
    CHECK(IsIconic(h) && frames(h, 0, 0, NULL, NULL, -2) == 1);
    CHECK(GetWindowRect(h, &r) && EqualRect(&r, &m0));
    CHECK(GetClientRect(h, &r) && !r.right && !r.bottom);
    ShowWindow(h, SW_RESTORE);
    pump_for(200);
    CHECK(!IsIconic(h) && GetWindowRect(h, &r) && EqualRect(&r, &r0));
    CHECK(GetClientRect(h, &r) && EqualRect(&r, &c0));
    say("DECO LOUD");
    /* a caption taken off while it is minimized is off when it is back */
    ShowWindow(h, SW_MINIMIZE);
    SetWindowLongW(h, GWL_STYLE, WS_POPUP | WS_VISIBLE | WS_MINIMIZE);
    ShowWindow(h, SW_RESTORE);
    pump_for(200);
    say("DECO WANT 1");
    DestroyWindow(h);
}
static void test_silent(void)
{
    HWND h = make();
    pump_for(200);
    caption(h, FALSE, 300, 200);
    caption(h, TRUE, 400, 300);
    pump_for(900);
    say("DECO WANT 2");
    DestroyWindow(h);
}
int main(int argc, char **argv)
{
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"deco1440" };
    const char *mode = argc > 1 ? argv[1] : "caption";
    frames = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFrames");
    if (!frames) { printf("FAIL: no test hooks\n"); return 1; }
    RegisterClassW(&wc);
    if (!strcmp(mode, "minimize")) test_minimize(); else if (!strcmp(mode, "silent")) test_silent(); else test_caption();
    if (!fails) printf("DECO %s OK\n", mode);
    return fails != 0;
}
