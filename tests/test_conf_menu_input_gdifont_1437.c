/*
 * Regression test for Wave 1437 (user32:menu bounds_of desktop rect fix):
 *  - src/menu.cpp: bounds_of() passed NULL to GetWindowRect() on an uninitialized RECT,
 *    leaving popup bounds as stack garbage for free-popup and hidden owner windows.
 *  - Verifies:
 *    1. Menu-bar popup placement and GetMenuItemRect() (open and cached after close)
 *       stay within desktop bounds and below the menu bar.
 *    2. Multi-level mouse menu tracking (bar -> 2nd-level popup -> 3rd-level popup ->
 *       command execution) via SendInput using GetMenuItemRect().
 *    3. TrackPopupMenuEx() on a hidden owner window places the popup on-screen within
 *       desktop bounds (exercising the hidden-owner fallback in bounds_of()).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

static volatile BOOL g_in_menu = FALSE;
static volatile UINT g_cmd_received = 0;
static volatile int g_init_popup_count = 0;
static HMENU g_hPopup2 = NULL;
static HMENU g_hPopup3 = NULL;
static RECT g_open_rect2 = {0};
static BOOL g_got_open_rect2 = FALSE;
static RECT g_hidden_popup_rect = {0};
static BOOL g_got_hidden_rect = FALSE;
static HWND g_hidden_hwnd = NULL;
static HMENU g_hidden_menu = NULL;

static BOOL rect_on_screen(const RECT *r, int sw, int sh)
{
    return r->left >= 0 && r->top >= 0 &&
           r->right > r->left && r->bottom > r->top &&
           r->right <= sw && r->bottom <= sh;
}

static void send_click_screen(int x, int y, int sw, int sh)
{
    INPUT in[3];
    ZeroMemory(in, sizeof(in));
    LONG dx = (LONG)(((LONGLONG)x * 65535) / sw);
    LONG dy = (LONG)(((LONGLONG)y * 65535) / sh);
    for (int k = 0; k < 3; k++) {
        in[k].type = INPUT_MOUSE;
        in[k].mi.dx = dx;
        in[k].mi.dy = dy;
        in[k].mi.dwFlags = MOUSEEVENTF_ABSOLUTE;
    }
    in[0].mi.dwFlags |= MOUSEEVENTF_MOVE;
    in[1].mi.dwFlags |= MOUSEEVENTF_LEFTDOWN;
    in[2].mi.dwFlags |= MOUSEEVENTF_LEFTUP;
    SendInput(3, in, sizeof(INPUT));
}

static LRESULT CALLBACK menu_test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_ENTERMENULOOP:
        g_in_menu = TRUE;
        return 0;
    case WM_EXITMENULOOP:
        g_in_menu = FALSE;
        return 0;
    case WM_INITMENUPOPUP:
        g_init_popup_count++;
        return 0;
    case WM_COMMAND:
        g_cmd_received = LOWORD(wp);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

struct multilevel_ctx {
    HWND hwnd;
    HMENU hBar;
    int sw, sh;
};

static DWORD WINAPI multilevel_input_thread(LPVOID param)
{
    struct multilevel_ctx *c = (struct multilevel_ctx *)param;
    RECT rbar = {0}, r2 = {0}, r3 = {0};

    Sleep(60);
    /* 1. Open 2nd-level popup by clicking menu bar item 0 */
    if (!GetMenuItemRect(c->hwnd, c->hBar, 0, &rbar)) return 1;
    send_click_screen(rbar.left + 5, rbar.top + 5, c->sw, c->sh);

    for (int t = 0; t < 100 && (!g_in_menu || g_init_popup_count < 1); t++) Sleep(10);
    for (int t = 0; t < 100; t++) {
        if (GetMenuItemRect(NULL, g_hPopup2, 0, &r2)) {
            g_open_rect2 = r2;
            g_got_open_rect2 = TRUE;
            break;
        }
        Sleep(10);
    }

    /* 2. Click item 0 of 2nd-level popup to open 3rd-level submenu */
    if (g_got_open_rect2 && rect_on_screen(&r2, c->sw, c->sh)) {
        send_click_screen(r2.left + 5, r2.top + 5, c->sw, c->sh);
        for (int t = 0; t < 100 && g_init_popup_count < 2; t++) Sleep(10);
    }

    /* 3. Click item 0 of 3rd-level popup to execute command 777 */
    for (int t = 0; t < 50; t++) {
        if (GetMenuItemRect(NULL, g_hPopup3, 0, &r3) && rect_on_screen(&r3, c->sw, c->sh)) {
            send_click_screen(r3.left + 5, r3.top + 5, c->sw, c->sh);
            break;
        }
        Sleep(10);
    }

    /* Safety exit if menu didn't close */
    for (int t = 0; t < 100 && g_in_menu; t++) Sleep(10);
    if (g_in_menu) PostMessageA(c->hwnd, WM_CANCELMODE, 0, 0);
    return 0;
}

static DWORD WINAPI hidden_popup_closer_thread(LPVOID param)
{
    (void)param;
    for (int t = 0; t < 100; t++) {
        RECT r = {0};
        if (GetMenuItemRect(NULL, g_hidden_menu, 0, &r)) {
            g_hidden_popup_rect = r;
            g_got_hidden_rect = TRUE;
            break;
        }
        Sleep(10);
    }
    PostMessageA(g_hidden_hwnd, WM_CANCELMODE, 0, 0);
    return 0;
}

int main(void)
{
    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    CHECK(sw >= 320 && sh >= 240, "screen size %dx%d", sw, sh);

    WNDCLASSA wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = menu_test_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "MenuBounds1437Class";
    ATOM a = RegisterClassA(&wc);
    CHECK(a != 0, "RegisterClassA failed (%lu)", GetLastError());

    HWND hwnd = CreateWindowA(wc.lpszClassName, "MenuBounds1437",
                              WS_OVERLAPPEDWINDOW, 40, 40, 400, 200,
                              NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowA failed (%lu)", GetLastError());

    g_hPopup3 = CreatePopupMenu();
    AppendMenuA(g_hPopup3, MF_STRING, 777, "&Action");
    AppendMenuA(g_hPopup3, MF_STRING | MF_DISABLED, 778, "&Disabled");

    g_hPopup2 = CreatePopupMenu();
    AppendMenuA(g_hPopup2, MF_STRING | MF_POPUP, (UINT_PTR)g_hPopup3, "&Submenu");
    AppendMenuA(g_hPopup2, MF_STRING, 779, "&Item");
    AppendMenuA(g_hPopup2, MF_STRING | MF_DISABLED, 780, "&Gray");

    HMENU hBar = CreateMenu();
    AppendMenuA(hBar, MF_STRING | MF_POPUP, (UINT_PTR)g_hPopup2, "&Menu");
    AppendMenuA(hBar, MF_STRING, 781, "&Direct");

    SetMenu(hwnd, hBar);
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    RECT rbar = {0};
    BOOL ok = GetMenuItemRect(hwnd, hBar, 0, &rbar);
    CHECK(ok && rect_on_screen(&rbar, sw, sh),
          "bar item 0 rect invalid: ok=%d (%ld,%ld,%ld,%ld)",
          ok, rbar.left, rbar.top, rbar.right, rbar.bottom);

    /* Test 1 & 2: Multi-level mouse click through menu bar -> popup2 -> popup3 */
    struct multilevel_ctx ctx = { hwnd, hBar, sw, sh };
    HANDLE th = CreateThread(NULL, 0, multilevel_input_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");

    for (;;) {
        if (WaitForSingleObject(th, 20) != WAIT_TIMEOUT) break;
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
    }
    /* Drain posted WM_COMMAND */
    MSG msg;
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    CloseHandle(th);

    CHECK(g_got_open_rect2, "did not observe open popup2 rect");
    CHECK(rect_on_screen(&g_open_rect2, sw, sh),
          "open popup2 rect out of desktop bounds: (%ld,%ld,%ld,%ld) screen=%dx%d",
          g_open_rect2.left, g_open_rect2.top, g_open_rect2.right, g_open_rect2.bottom, sw, sh);
    CHECK(g_open_rect2.top >= rbar.bottom - 1,
          "open popup2 top %ld overlaps menu bar bottom %ld", g_open_rect2.top, rbar.bottom);
    CHECK(g_cmd_received == 777, "expected WM_COMMAND 777 from 3rd-level popup, got %u", g_cmd_received);
    CHECK(!g_in_menu, "menu should have closed after command execution");

    /* Cached GetMenuItemRect(hwnd, hPopup2, ...) after close must also remain valid on-screen */
    for (UINT pos = 0; pos < 3; pos++) {
        RECT rc = {0};
        BOOL rok = GetMenuItemRect(hwnd, g_hPopup2, pos, &rc);
        CHECK(rok && rect_on_screen(&rc, sw, sh),
              "cached popup2[%u] rect invalid: ok=%d (%ld,%ld,%ld,%ld)",
              pos, rok, rc.left, rc.top, rc.right, rc.bottom);
    }

    DestroyWindow(hwnd);

    /* Test 3: TrackPopupMenuEx on a hidden owner window (exercises bounds_of monitor/desktop fallback) */
    g_hidden_hwnd = CreateWindowA(wc.lpszClassName, "HiddenOwner1437",
                                  WS_OVERLAPPEDWINDOW, 0, 0, 200, 100,
                                  NULL, NULL, wc.hInstance, NULL);
    CHECK(g_hidden_hwnd != NULL, "CreateWindowA hidden owner failed");
    g_hidden_menu = CreatePopupMenu();
    AppendMenuA(g_hidden_menu, MF_STRING, 888, "HiddenPopupItem");

    g_got_hidden_rect = FALSE;
    ZeroMemory(&g_hidden_popup_rect, sizeof(g_hidden_popup_rect));
    HANDLE th2 = CreateThread(NULL, 0, hidden_popup_closer_thread, NULL, 0, NULL);
    CHECK(th2 != NULL, "CreateThread hidden closer failed");
    TrackPopupMenuEx(g_hidden_menu, TPM_LEFTALIGN | TPM_TOPALIGN, 40, 40, g_hidden_hwnd, NULL);
    WaitForSingleObject(th2, 2000);
    CloseHandle(th2);

    CHECK(g_got_hidden_rect, "did not observe hidden-owner popup rect while open");
    CHECK(rect_on_screen(&g_hidden_popup_rect, sw, sh),
          "hidden-owner popup rect out of desktop bounds: (%ld,%ld,%ld,%ld) screen=%dx%d",
          g_hidden_popup_rect.left, g_hidden_popup_rect.top,
          g_hidden_popup_rect.right, g_hidden_popup_rect.bottom, sw, sh);
    CHECK(g_hidden_popup_rect.left >= 40 && g_hidden_popup_rect.left <= 60 &&
          g_hidden_popup_rect.top >= 40 && g_hidden_popup_rect.top <= 60,
          "hidden-owner popup rect not near (40,40): (%ld,%ld,%ld,%ld)",
          g_hidden_popup_rect.left, g_hidden_popup_rect.top,
          g_hidden_popup_rect.right, g_hidden_popup_rect.bottom);

    /* Test 4: Hidden-owner right/bottom edge clamping near (sw - 5, sh - 5) */
    g_got_hidden_rect = FALSE;
    ZeroMemory(&g_hidden_popup_rect, sizeof(g_hidden_popup_rect));
    HANDLE th3 = CreateThread(NULL, 0, hidden_popup_closer_thread, NULL, 0, NULL);
    CHECK(th3 != NULL, "CreateThread edge closer failed");
    TrackPopupMenuEx(g_hidden_menu, TPM_LEFTALIGN | TPM_TOPALIGN, sw - 5, sh - 5, g_hidden_hwnd, NULL);
    WaitForSingleObject(th3, 2000);
    CloseHandle(th3);

    CHECK(g_got_hidden_rect, "did not observe edge-clamped hidden-owner popup rect");
    CHECK(rect_on_screen(&g_hidden_popup_rect, sw, sh),
          "edge-clamped popup rect out of desktop bounds: (%ld,%ld,%ld,%ld) screen=%dx%d",
          g_hidden_popup_rect.left, g_hidden_popup_rect.top,
          g_hidden_popup_rect.right, g_hidden_popup_rect.bottom, sw, sh);

    DestroyWindow(g_hidden_hwnd);

    /* Test 5: 0x0 visible owner window must fall back from empty surface rect to monitor/desktop bounds */
    g_hidden_hwnd = CreateWindowA(wc.lpszClassName, "ZeroSizeOwner1437",
                                  WS_POPUP | WS_VISIBLE, 100, 100, 0, 0,
                                  NULL, NULL, wc.hInstance, NULL);
    CHECK(g_hidden_hwnd != NULL, "CreateWindowA 0x0 owner failed");
    g_got_hidden_rect = FALSE;
    ZeroMemory(&g_hidden_popup_rect, sizeof(g_hidden_popup_rect));
    HANDLE th4 = CreateThread(NULL, 0, hidden_popup_closer_thread, NULL, 0, NULL);
    CHECK(th4 != NULL, "CreateThread 0x0 closer failed");
    TrackPopupMenuEx(g_hidden_menu, TPM_LEFTALIGN | TPM_TOPALIGN, 80, 80, g_hidden_hwnd, NULL);
    WaitForSingleObject(th4, 2000);
    CloseHandle(th4);

    CHECK(g_got_hidden_rect, "did not observe 0x0-owner popup rect while open");
    CHECK(rect_on_screen(&g_hidden_popup_rect, sw, sh),
          "0x0-owner popup rect out of desktop bounds: (%ld,%ld,%ld,%ld) screen=%dx%d",
          g_hidden_popup_rect.left, g_hidden_popup_rect.top,
          g_hidden_popup_rect.right, g_hidden_popup_rect.bottom, sw, sh);
    CHECK(g_hidden_popup_rect.left >= 80 && g_hidden_popup_rect.left <= 100 &&
          g_hidden_popup_rect.top >= 80 && g_hidden_popup_rect.top <= 100,
          "0x0-owner popup rect not near (80,80): (%ld,%ld,%ld,%ld)",
          g_hidden_popup_rect.left, g_hidden_popup_rect.top,
          g_hidden_popup_rect.right, g_hidden_popup_rect.bottom);

    DestroyMenu(g_hidden_menu);
    DestroyWindow(g_hidden_hwnd);

    if (fails) {
        printf("CONF_MENU_INPUT_GDIFONT_1437 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("CONF_MENU_INPUT_GDIFONT_1437 OK\n");
    return 0;
}
