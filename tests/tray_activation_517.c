/* Topic 517: System tray ProvideXdgActivationToken, cursor position hints on tray clicks,
 * notification ActivationToken sibling, and zwlr_layer_shell_v1 positioning for unowned
 * tray popup menus (with xdg_toplevel + xdg_activation_v1 fallback).
 *
 * Usage (with tests/fake_sni.py on a private dbus-run-session and TITANIA_TEST_HOOKS=1):
 *   tray_activation_517.exe          D-Bus token storage/expiry + cursor hints (headless or Wayland)
 *   tray_activation_517.exe wayland  full Wayland check on KWin (layer_shell + fallback + restore)
 */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CB (WM_APP + 7)

typedef int (WINAPI *hints_t)(HWND, int);
static hints_t hints;

static struct { WPARAM wp; LPARAM lp; POINT pt; } got[64];
static int ngot;
static int cancel_modes;

static LRESULT CALLBACK tray_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == CB) {
        if (ngot < 64) {
            DWORD pos = GetMessagePos();
            got[ngot].wp = wp;
            got[ngot].lp = lp;
            got[ngot].pt.x = (short)LOWORD(pos);
            got[ngot].pt.y = (short)HIWORD(pos);
        }
        ngot++;
        return 0;
    }
    if (m == WM_CANCELMODE) {
        cancel_modes++;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void pump(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while ((LONG)(end - GetTickCount()) > 0) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}

static int wait_for(int n, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while (ngot < n && (LONG)(end - GetTickCount()) > 0) pump(10);
    return ngot >= n;
}

static NOTIFYICONDATAW make_nid(HWND h, UINT id, UINT flags)
{
    NOTIFYICONDATAW d;
    memset(&d, 0, sizeof d);
    d.cbSize = sizeof d;
    d.hWnd = h;
    d.uID = id;
    d.uFlags = flags;
    d.uCallbackMessage = CB;
    return d;
}

static void trigger(NOTIFYICONDATAW *d, const WCHAR *title)
{
    ngot = 0;
    d->uFlags = NIF_TIP;
    lstrcpyW(d->szTip, title);
    CHECK(Shell_NotifyIconW(NIM_MODIFY, d));
}

static void test_dbus_tokens_and_cursor(HWND tray_hwnd, NOTIFYICONDATAW *d)
{
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    POINT pt = { 0, 0 };

    /* Baseline cursor position before tray clicks */
    CHECK(SetCursorPos(123, 234));
    CHECK(GetCursorPos(&pt) && pt.x == 123 && pt.y == 234);

    /* Clear any pre-existing runtime token */
    hints(NULL, 0x49);
    CHECK(hints(NULL, 0x48) == 0);

    /* 1. Empty ProvideXdgActivationToken("") must be ignored; SecondaryActivate(0,0) keeps cursor */
    trigger(d, L"tok_empty");
    CHECK(wait_for(2, 5000));
    CHECK(LOWORD(got[0].lp) == WM_MBUTTONDOWN && LOWORD(got[1].lp) == WM_MBUTTONUP);
    CHECK(hints(NULL, 0x48) == 0);
    CHECK(GetCursorPos(&pt) && pt.x == 123 && pt.y == 234);

    /* 2. ProvideXdgActivationToken + ContextMenu(800, 600): updates GetCursorPos + MSG.pt + stores token */
    trigger(d, L"tok_ctx");
    CHECK(wait_for(3, 5000));
    CHECK(LOWORD(got[0].lp) == WM_RBUTTONDOWN && LOWORD(got[1].lp) == WM_RBUTTONUP && LOWORD(got[2].lp) == WM_CONTEXTMENU);
    int ex = 800 < sw ? 800 : sw - 1;
    int ey = 600 < sh ? 600 : sh - 1;
    CHECK(GetCursorPos(&pt) && pt.x == ex && pt.y == ey);
    CHECK(got[0].pt.x == ex && got[0].pt.y == ey);
    CHECK(hints(NULL, 0x41) == 1 && hints(NULL, 0x48) == 1);

    /* 3. Stale token expires cleanly */
    hints(NULL, 0x49);
    CHECK(hints(NULL, 0x41) == 0 && hints(NULL, 0x48) == 0);

    /* 4. Two ProvideXdgActivationToken calls replace cleanly; Activate(512, 384) updates GetCursorPos */
    trigger(d, L"tok_replace");
    CHECK(wait_for(3, 5000));
    CHECK(LOWORD(got[0].lp) == WM_LBUTTONDOWN && LOWORD(got[1].lp) == WM_LBUTTONUP && LOWORD(got[2].lp) == NIN_SELECT);
    ex = 512 < sw ? 512 : sw - 1;
    ey = 384 < sh ? 384 : sh - 1;
    CHECK(GetCursorPos(&pt) && pt.x == ex && pt.y == ey);
    CHECK(hints(NULL, 0x41) == 1 && hints(NULL, 0x48) == 1);

    /* 5. SecondaryActivate(0, 0) must not clobber cursor to (0, 0) */
    trigger(d, L"tok_zero");
    CHECK(wait_for(2, 5000));
    CHECK(LOWORD(got[0].lp) == WM_MBUTTONDOWN && LOWORD(got[1].lp) == WM_MBUTTONUP);
    CHECK(GetCursorPos(&pt) && pt.x == ex && pt.y == ey);

    /* 6. Sibling: org.freedesktop.Notifications.ActivationToken signal before ActionInvoked */
    hints(NULL, 0x49);
    CHECK(hints(NULL, 0x48) == 0);
    ngot = 0;
    d->uFlags = NIF_INFO;
    lstrcpyW(d->szInfoTitle, L"Notif");
    lstrcpyW(d->szInfo, L"tok_click");
    d->dwInfoFlags = NIIF_INFO;
    CHECK(Shell_NotifyIconW(NIM_MODIFY, d));
    CHECK(wait_for(2, 5000));
    CHECK(LOWORD(got[0].lp) == NIN_BALLOONSHOW && LOWORD(got[1].lp) == NIN_BALLOONUSERCLICK);
    CHECK(hints(NULL, 0x41) == 1 && hints(NULL, 0x48) == 1);
    hints(NULL, 0x49);
}

static void test_wayland_tray_popup(HWND tray_hwnd, NOTIFYICONDATAW *d)
{
    int has_layer = hints(NULL, 0x45);
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    int px = sw >= 800 ? 500 : 80;
    int py = sh >= 600 ? 200 : 60;
    int pw = 254, ph = 300;
    if (px + pw > sw) px = sw - pw > 0 ? sw - pw : 0;
    if (py + ph > sh) py = sh - ph > 0 ? sh - ph : 0;

    /* Trigger ContextMenu(800, 600) with ProvideXdgActivationToken right before showing the popup */
    int used0 = hints(NULL, 0x40);
    trigger(d, L"tok_ctx");
    CHECK(wait_for(3, 5000));
    CHECK(hints(NULL, 0x48) == 1);

    /* Create Battle.net-style unowned borderless tool popup owned by the HIDDEN tray window */
    HWND popup = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_LAYERED, L"TrayAct517", L"",
                                 WS_POPUP | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
                                 px, py, pw, ph, tray_hwnd, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(popup != NULL);
    int has_activation = hints(popup, 7) == 1;
    ShowWindow(popup, SW_SHOWNOACTIVATE);

    /* Wait for configure & activation */
    for (int i = 0; i < 60 && has_activation && hints(NULL, 0x40) <= used0; i++) pump(25);
    pump(100);

    if (has_layer == 1) {
        CHECK(hints(popup, 0x44) == 1);
        int pos = hints(popup, 0x46);
        int sz = hints(popup, 0x47);
        int lx = (short)(pos & 0xFFFF), ly = (short)((pos >> 16) & 0xFFFF);
        int lw = (short)(sz & 0xFFFF), lh = (short)((sz >> 16) & 0xFFFF);
        CHECK(lx == px && ly == py);
        CHECK(lw == pw && lh == ph);

        /* SetWindowPos move & resize on live layer surface */
        int nx = px > 40 ? px - 40 : px + 20;
        int ny = py > 30 ? py - 30 : py + 20;
        int nw = 260, nh = 280;
        CHECK(SetWindowPos(popup, NULL, nx, ny, nw, nh, SWP_NOZORDER | SWP_NOACTIVATE));
        pump(100);
        pos = hints(popup, 0x46);
        sz = hints(popup, 0x47);
        CHECK((short)(pos & 0xFFFF) == nx && (short)((pos >> 16) & 0xFFFF) == ny);
        CHECK((short)(sz & 0xFFFF) == nw && (short)((sz >> 16) & 0xFFFF) == nh);
    } else {
        /* Fallback path (e.g. TITANIA_TEST_NO_LAYER_SHELL=1 or GNOME/Weston): xdg_toplevel */
        CHECK(hints(popup, 0x44) == 0);
    }

    if (has_activation) {
        CHECK(hints(NULL, 0x40) > used0);
        CHECK(hints(NULL, 0x41) == 0);
    }

    /* Regression test (Finding #1): hide and re-show the SAME layer-shell tray popup HWND cleanly
     * without hitting zwlr_layer_shell_v1::error::already_constructed or buffer-at-creation errors. */
    ShowWindow(popup, SW_HIDE);
    pump(100);
    CHECK(hints(popup, 0x44) == 0);

    trigger(d, L"reset");   /* change tip so the second tok_ctx emits NewTitle */
    trigger(d, L"tok_ctx");
    CHECK(wait_for(3, 5000));
    ShowWindow(popup, SW_SHOWNOACTIVATE);
    pump(150);
    if (has_layer == 1) {
        CHECK(hints(popup, 0x44) == 1);
        int pos2 = hints(popup, 0x46);
        int sz2 = hints(popup, 0x47);
        int nx = px > 40 ? px - 40 : px + 20;
        int ny = py > 30 ? py - 30 : py + 20;
        CHECK((short)(pos2 & 0xFFFF) == nx && (short)((pos2 >> 16) & 0xFFFF) == ny);
        CHECK((short)(sz2 & 0xFFFF) == 260 && (short)((sz2 >> 16) & 0xFFFF) == 280);

        /* Regression test (Finding #4b): child tooltips_class32 and #32768 xdg_popups owned by an
         * active layer-shell tray popup must attach via zwlr_layer_surface_v1.get_popup and configure
         * cleanly on KWin without protocol errors. */
        InitCommonControls();
        HWND tip = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"tooltips_class32", L"Tip",
                                   WS_POPUP, nx + 20, ny + 20, 120, 28, popup, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(tip != NULL);
        ShowWindow(tip, SW_SHOWNOACTIVATE);
        for (int i = 0; i < 40 && (hints(tip, 0x4A) & 4) == 0; i++) pump(25);
        int tip_st = hints(tip, 0x4A);
        CHECK((tip_st & 0x0F) == 0x0F);   /* is_popup | popup!=NULL | configured | parent->is_layer */
        ShowWindow(tip, SW_HIDE);
        pump(50);
        DestroyWindow(tip);
        pump(50);

        HWND sub = CreateWindowExW(0, L"#32768", L"", WS_POPUP,
                                   nx + 240, ny + 10, 140, 100, popup, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(sub != NULL);
        ShowWindow(sub, SW_SHOWNOACTIVATE);
        for (int i = 0; i < 40 && (hints(sub, 0x4A) & 4) == 0; i++) pump(25);
        int sub_st = hints(sub, 0x4A);
        CHECK((sub_st & 0x0B) == 0x0B);   /* is_popup | popup!=NULL | parent->is_layer */

        /* Topic 522 R2 (#2): focus moving from a grabbing submenu on a layer-shell tray menu
         * directly to a non-layer toplevel in the same batch must still dismiss the layer menu. */
        HWND other = CreateWindowExW(0, L"TrayAct517", L"OtherTop", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                     40, 40, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(other != NULL);
        pump(150);
        ShowWindow(sub, SW_HIDE);
        ShowWindow(sub, SW_SHOWNOACTIVATE);
        for (int i = 0; i < 40 && (hints(sub, 0x4A) & 4) == 0; i++) pump(25);
        CHECK((hints(sub, 0x4A) & 0x0B) == 0x0B);
        CHECK((hints(NULL, 0x4C) & 0xFF) >= 1);
        hints(popup, 12);   /* kb_enter(layer popup) */
        pump(30);
        CHECK(hints(popup, 10) == 1);
        hints(popup, 11);   /* kb_leave(layer popup) while sub holds grab -> keyboard_grabbed_away */
        CHECK((hints(NULL, 0x4C) & 0x100) != 0);
        hints(sub, 12);     /* kb_enter(sub) -> walks to layer popup */
        cancel_modes = 0;
        CHECK(hints(sub, 0x4E) == 0);   /* popup_done(sub) without flush yet */
        hints(other, 12);               /* kb_enter(non-layer toplevel) in same batch */
        pump(100);
        CHECK(cancel_modes >= 1);       /* layer tray menu received WM_CANCELMODE */
        CHECK(hints(other, 10) == 1 && hints(popup, 10) == 0);
        CHECK((hints(NULL, 0x4C) & 0x1FF) == 0);
        DestroyWindow(other);
        pump(50);
        /* Re-show sub for the nested teardown check below */
        ShowWindow(sub, SW_HIDE);
        ShowWindow(sub, SW_SHOWNOACTIVATE);
        for (int i = 0; i < 40 && (hints(sub, 0x4A) & 4) == 0; i++) pump(25);
        CHECK((hints(sub, 0x4A) & 0x0B) == 0x0B);

        /* Topic 522: 2nd-level nested #32768 submenu under layer-shell parent, plus hiding parent
         * layer surface while nested child popups are still active (top-down teardown). */
        HWND sub2 = CreateWindowExW(0, L"#32768", L"", WS_POPUP,
                                    nx + 360, ny + 20, 120, 80, popup, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(sub2 != NULL);
        ShowWindow(sub2, SW_SHOWNOACTIVATE);
        for (int i = 0; i < 40 && (hints(sub2, 0x4A) & 4) == 0; i++) pump(25);
        CHECK((hints(sub2, 0x4A) & 0x03) == 0x03);   /* is_popup | popup!=NULL */
        /* Hide sub BEFORE sub2: top-down grab-stack teardown must unmap sub2 first */
        ShowWindow(sub, SW_HIDE);
        pump(50);
        CHECK((hints(sub2, 0x4A) & 2) == 0 && (hints(sub, 0x4A) & 2) == 0);
        /* Re-show sub & sub2, then hide parent layer surface directly while both are live */
        ShowWindow(sub2, SW_HIDE);
        ShowWindow(sub, SW_SHOWNOACTIVATE);
        pump(50);
        ShowWindow(sub2, SW_SHOWNOACTIVATE);
        pump(50);
        CHECK((hints(sub, 0x4A) & 2) != 0 && (hints(sub2, 0x4A) & 2) != 0);
        ShowWindow(popup, SW_HIDE);
        pump(100);
        CHECK(hints(popup, 0x44) == 0);
        CHECK((hints(sub2, 0x4A) & 2) == 0 && (hints(sub, 0x4A) & 2) == 0);
        DestroyWindow(sub2);
        DestroyWindow(sub);
        pump(50);
    } else {
        CHECK(hints(popup, 0x44) == 0);
        ShowWindow(popup, SW_HIDE);
        pump(100);
        CHECK(hints(popup, 0x44) == 0);
    }

    /* Clean destroy */
    DestroyWindow(popup);
    pump(50);

    /* Left-click Activate restoring a minimized background window uses ProvideXdgActivationToken */
    HWND main_win = CreateWindowExW(0, L"TrayAct517", L"LauncherMain", WS_OVERLAPPEDWINDOW,
                                    40, 40, 320, 240, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(main_win != NULL);
    ShowWindow(main_win, SW_SHOWNORMAL);
    pump(200);
    ShowWindow(main_win, SW_MINIMIZE);
    pump(100);
    /* Simulate another app taking focus before the tray icon click */
    hints(main_win, 11);
    pump(50);

    int used1 = hints(NULL, 0x40);
    trigger(d, L"tok_act");
    CHECK(wait_for(3, 5000));
    CHECK(hints(NULL, 0x48) == 1);
    ShowWindow(main_win, SW_RESTORE);
    SetForegroundWindow(main_win);
    for (int i = 0; i < 60 && has_activation && hints(NULL, 0x40) <= used1; i++) pump(25);
    if (has_activation) {
        CHECK(hints(NULL, 0x40) > used1);
        CHECK(hints(NULL, 0x41) == 0);
    }
    DestroyWindow(main_win);
    pump(50);
}

int main(int argc, char **argv)
{
    int wayland_mode = argc > 1 && !strcmp(argv[1], "wayland");
    HMODULE u = GetModuleHandleW(L"user32.dll");
    hints = (hints_t)GetProcAddress(u, "TitaniaWlTestHints");
    CHECK(hints != NULL);
    if (!hints || hints(NULL, 0x41) < 0) {
        printf("FAIL: TITANIA_TEST_HOOKS=1 required\n");
        return 1;
    }

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = tray_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TrayAct517";
    RegisterClassW(&wc);

    /* Hidden tray message window (never shown, matching Battle.net 0x12003c) */
    HWND tray_hwnd = CreateWindowExW(0, L"TrayAct517", L"tray_hidden", WS_OVERLAPPEDWINDOW,
                                     0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(tray_hwnd != NULL);

    NOTIFYICONDATAW d = make_nid(tray_hwnd, 517, NIF_MESSAGE | NIF_TIP);
    lstrcpyW(d.szTip, L"init");
    CHECK(Shell_NotifyIconW(NIM_ADD, &d));
    d.uVersion = NOTIFYICON_VERSION_4;
    CHECK(Shell_NotifyIconW(NIM_SETVERSION, &d));

    test_dbus_tokens_and_cursor(tray_hwnd, &d);
    if (wayland_mode) test_wayland_tray_popup(tray_hwnd, &d);

    CHECK(Shell_NotifyIconW(NIM_DELETE, &d));
    DestroyWindow(tray_hwnd);
    printf(fails ? "TRAY_ACTIVATION_517 FAILED (%d)\n" : "TRAY_ACTIVATION_517 OK\n", fails);
    return fails != 0;
}
