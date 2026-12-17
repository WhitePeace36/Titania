/* Wave 1084 (Wine user32:win/msg conformance): real MDI (src/controls.cpp: the MDICLIENT class with its
 * WM_MDI* messages, DefFrameProc, DefMDIChildProc, TranslateMDISysAccel, children made by WM_MDICREATE,
 * CreateMDIWindow and CreateWindowEx(WS_EX_MDICHILD)), and SetMenu on a child window failing with
 * ERROR_CHILD_WINDOW_MENU without touching its control ID (src/menu.cpp). */
#include <stdio.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static HWND client;
static struct { HWND who, old_, new_, active; } act[32];
static int nact, n_next, n_prev, n_close;
static LPARAM create_lp;

static HWND active(BOOL *zoomed) { return (HWND)SendMessageW(client, WM_MDIGETACTIVE, 0, (LPARAM)zoomed); }
static LRESULT CALLBACK child_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_CREATE) {
        const MDICREATESTRUCTW *mcs = ((const CREATESTRUCTW *)l)->lpCreateParams;
        create_lp = mcs ? mcs->lParam : -1;
    }
    if (m == WM_MDIACTIVATE && nact < 32) {   /* what WM_MDIGETACTIVE answers meanwhile */
        act[nact].who = h; act[nact].old_ = (HWND)w; act[nact].new_ = (HWND)l; act[nact].active = active(NULL);
        nact++;
    }
    if (m == WM_SYSCOMMAND) {
        if ((w & 0xFFF0) == SC_NEXTWINDOW) n_next++;
        if ((w & 0xFFF0) == SC_PREVWINDOW) n_prev++;
        if ((w & 0xFFF0) == SC_CLOSE) n_close++;
    }
    return DefMDIChildProcW(h, m, w, l);
}
static LRESULT CALLBACK frame_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefFrameProcW(h, client, m, w, l); }

static BOOL item_is(HMENU m, UINT pos, const WCHAR *text, UINT id, BOOL checked)
{
    WCHAR t[64] = { 0 };
    GetMenuStringW(m, pos, t, 64, MF_BYPOSITION);
    UINT st = GetMenuState(m, pos, MF_BYPOSITION);
    return !lstrcmpW(t, text) && GetMenuItemID(m, (int)pos) == id && !!(st & MF_CHECKED) == checked;
}
static BOOL text_is(HWND h, const WCHAR *want)
{
    WCHAR t[128] = { 0 };
    GetWindowTextW(h, t, 128);
    if (lstrcmpW(t, want)) { printf("  text %ls, want %ls\n", t, want); return FALSE; }
    return TRUE;
}
static void key(WORD vk, BOOL up)
{
    INPUT k = { 0 };
    k.type = INPUT_KEYBOARD; k.ki.wVk = vk; k.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0;
    SendInput(1, &k, sizeof k);
}
static BOOL accel(UINT msg, WPARAM vk)
{
    MSG m = { 0 };
    m.hwnd = client; m.message = msg; m.wParam = vk;
    return TranslateMDISysAccel(client, &m);
}

static void test_setmenu_child(HWND top)
{
    HMENU bar = CreateMenu();
    HWND c = CreateWindowExW(0, L"static", NULL, WS_CHILD, 0, 0, 10, 10, top, (HMENU)10, NULL, NULL);
    CHECK(c && GetMenu(c) == (HMENU)10);
    SetLastError(0xdeadbeef);
    CHECK(!SetMenu(c, bar) && GetLastError() == ERROR_CHILD_WINDOW_MENU);
    SetLastError(0xdeadbeef);
    CHECK(!SetMenu(c, NULL) && GetLastError() == ERROR_CHILD_WINDOW_MENU);
    SetLastError(0xdeadbeef);   /* the menu handle is checked first */
    CHECK(!SetMenu(c, (HMENU)(ULONG_PTR)0xDEAD20) && GetLastError() == ERROR_INVALID_MENU_HANDLE);
    CHECK(GetMenu(c) == (HMENU)10 && GetDlgCtrlID(c) == 10);   /* the ID stays */
    LONG style = GetWindowLongW(c, GWL_STYLE);
    SetWindowLongW(c, GWL_STYLE, style | WS_POPUP);   /* WS_CHILD | WS_POPUP: a top-level window */
    CHECK(SetMenu(c, bar) && GetMenu(c) == bar && SetMenu(c, NULL));
    SetWindowLongW(c, GWL_STYLE, style);
    CHECK(DestroyWindow(c));
    CHECK(SetMenu(top, bar) && GetMenu(top) == bar && SetMenu(top, NULL) && DestroyMenu(bar));
    SetLastError(0xdeadbeef);
    CHECK(!SetMenu((HWND)(ULONG_PTR)0xDEAD1084, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
}

/* a WS_MAXIMIZE child stays maximized; maximizing a background child activates it and fills the client; a
 * background child minimized leaves the activation alone; a minimized frame keeps the client's size; the frame's
 * own SetMenu is what WM_MDIREFRESHMENU answers; SC_CLOSE closes at once (DefWindowProc sends WM_CLOSE) */
static void test_more(HINSTANCE inst)
{
    HWND top = CreateWindowExW(0, L"W1084Frame", L"F2", WS_OVERLAPPEDWINDOW, 0, 0, 600, 400, NULL, NULL, inst, NULL);
    HMENU bar = CreateMenu(), bar2 = CreateMenu();
    CHECK(top && SetMenu(top, bar));
    CLIENTCREATESTRUCT ccs = { NULL, 200 };
    client = CreateWindowExW(0, L"MDICLIENT", NULL, WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN, 0, 0, 500, 300, top, NULL, inst, &ccs);
    CHECK(client != NULL);
    CHECK(SetMenu(top, bar2) && (HMENU)SendMessageW(client, WM_MDIREFRESHMENU, 0, 0) == bar2);
    CHECK((HMENU)SendMessageW(client, WM_MDISETMENU, (WPARAM)bar, 0) == bar2 && GetMenu(top) == bar);

    BOOL z = FALSE;
    HWND m1 = CreateMDIWindowW(L"W1084Child", L"One", WS_MAXIMIZE, 0, 0, 100, 100, client, inst, 0);
    CHECK(m1 && IsZoomed(m1) && active(&z) == m1 && z);
    SendMessageW(client, WM_MDIRESTORE, (WPARAM)m1, 0);
    HWND m2 = CreateMDIWindowW(L"W1084Child", L"Two", 0, 10, 10, 100, 100, client, inst, 0);
    CHECK(m2 && !IsZoomed(m1) && active(NULL) == m2);
    SendMessageW(client, WM_MDIMAXIMIZE, (WPARAM)m1, 0);
    RECT cr, wr;
    GetClientRect(client, &cr);
    GetClientRect(m1, &wr);
    MapWindowPoints(m1, client, (POINT *)&wr, 2);
    z = FALSE;
    CHECK(IsZoomed(m1) && active(&z) == m1 && z && EqualRect(&wr, &cr));
    SendMessageW(client, WM_MDIRESTORE, (WPARAM)m1, 0);

    HWND m3 = CreateMDIWindowW(L"W1084Child", L"Three", 0, 20, 20, 100, 100, client, inst, 0);
    CHECK(m3 && active(NULL) == m3 && GetWindow(m3, GW_HWNDNEXT) == m1);
    ShowWindow(m1, SW_SHOWMINNOACTIVE);   /* not the active one: m3 stays active (m2 would be next after m1) */
    CHECK(IsIconic(m1) && active(NULL) == m3);

    GetClientRect(client, &cr);
    SendMessageW(top, WM_SIZE, SIZE_MINIMIZED, 0);
    GetClientRect(client, &wr);
    CHECK(cr.right > 0 && cr.bottom > 0 && EqualRect(&cr, &wr));

    n_close = 0;
    SendMessageW(m3, WM_SYSCOMMAND, SC_CLOSE, 0);
    CHECK(n_close == 1 && !IsWindow(m3) && active(NULL) != m3);
    SendMessageW(top, WM_SYSCOMMAND, SC_CLOSE, 0);   /* the frame too: WM_CLOSE -> DestroyWindow, with its menu */
    CHECK(!IsWindow(top) && !IsWindow(client) && !IsWindow(m1) && !IsWindow(m2));
    client = NULL;
    DestroyMenu(bar2);
}

int main(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = frame_proc; wc.hInstance = inst; wc.lpszClassName = L"W1084Frame";
    CHECK(RegisterClassW(&wc));
    wc.lpfnWndProc = child_proc; wc.lpszClassName = L"W1084Child";
    CHECK(RegisterClassW(&wc));
    HWND top = CreateWindowExW(0, L"W1084Frame", L"Frame", WS_OVERLAPPEDWINDOW, 0, 0, 600, 400, NULL, NULL, inst, NULL);
    CHECK(top != NULL);
    test_setmenu_child(top);

    /* MDICLIENT is a real class with Windows' extra bytes */
    WNDCLASSW mc;
    CHECK(GetClassInfoW(NULL, L"MDICLIENT", &mc) && mc.lpfnWndProc && mc.cbWndExtra == 2 * (int)sizeof(void *));

    HMENU bar = CreateMenu(), win = CreatePopupMenu();
    AppendMenuW(win, MF_STRING, 1, L"&Tile");
    AppendMenuW(bar, MF_POPUP, (UINT_PTR)win, L"&Window");
    CHECK(SetMenu(top, bar));
    CLIENTCREATESTRUCT ccs = { win, 100 };
    client = CreateWindowExW(0, L"MDICLIENT", NULL, WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN, 0, 0, 600, 400, top, (HMENU)0xCAC, inst, &ccs);
    CHECK(client != NULL);
    BOOL z = 7;
    CHECK(active(&z) == NULL && z == FALSE);

    /* WM_MDICREATE (ANSI): ID idFirstChild, active, listed checked in the Window menu */
    MDICREATESTRUCTA mcs = { "W1084Child", "Alpha", inst, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, 0, 0x11 };
    HWND c1 = (HWND)SendMessageA(client, WM_MDICREATE, 0, (LPARAM)&mcs);
    CHECK(c1 && GetParent(c1) == client && (GetWindowLongW(c1, GWL_EXSTYLE) & WS_EX_MDICHILD) && create_lp == 0x11);
    CHECK(GetDlgCtrlID(c1) == 100 && (GetWindowLongW(c1, GWL_STYLE) & (WS_CHILD | WS_VISIBLE | WS_CAPTION)) == (WS_CHILD | WS_VISIBLE | WS_CAPTION));
    z = 7;
    CHECK(active(&z) == c1 && z == FALSE);
    CHECK(GetMenuItemCount(win) == 3 && (GetMenuState(win, 1, MF_BYPOSITION) & MF_SEPARATOR) && item_is(win, 2, L"&1 Alpha", 100, TRUE));
    CHECK(SendMessageW(client, WM_MDICREATE, 0, 0) == 0);

    /* CreateMDIWindowW: the old child hears WM_MDIACTIVATE first, while it is still the active one */
    nact = 0;
    HWND c2 = CreateMDIWindowW(L"W1084Child", L"Beta", 0, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, client, inst, 0x1084);
    CHECK(c2 && GetDlgCtrlID(c2) == 101 && create_lp == 0x1084 && active(NULL) == c2);
    CHECK(nact == 2 && act[0].who == c1 && act[0].old_ == c1 && act[0].new_ == c2 && act[0].active == c1);
    CHECK(act[1].who == c2 && act[1].old_ == c1 && act[1].new_ == c2 && act[1].active == c2);
    CHECK(GetMenuItemCount(win) == 4 && item_is(win, 2, L"&1 Alpha", 100, FALSE) && item_is(win, 3, L"&2 Beta", 101, TRUE));

    /* CreateWindowEx(WS_EX_MDICHILD) completes the same way */
    HWND c3 = CreateWindowExW(WS_EX_MDICHILD, L"W1084Child", L"Gamma", 0, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, client, NULL, inst, NULL);
    CHECK(c3 && GetDlgCtrlID(c3) == 102 && active(NULL) == c3 && GetMenuItemCount(win) == 5);
    CHECK(GetWindow(client, GW_CHILD) == c3 && GetWindow(c3, GW_HWNDNEXT) == c2 && GetWindow(c2, GW_HWNDNEXT) == c1);

    /* WM_MDINEXT: the next one after wParam in z-order (wParam goes to the bottom), lParam: the previous one */
    SendMessageW(client, WM_MDINEXT, (WPARAM)c2, 0);
    CHECK(active(NULL) == c1 && GetWindow(client, GW_CHILD) == c1 && GetWindow(c1, GW_HWNDNEXT) == c3 && GetWindow(c3, GW_HWNDNEXT) == c2);
    SendMessageW(client, WM_MDINEXT, 0, 1);
    CHECK(active(NULL) == c2 && GetWindow(client, GW_CHILD) == c2);

    /* WM_MDIACTIVATE; DefFrameProc's WM_COMMAND with a Window menu ID */
    SendMessageW(client, WM_MDIACTIVATE, (WPARAM)c3, 0);
    CHECK(active(NULL) == c3 && item_is(win, 4, L"&3 Gamma", 102, TRUE));
    SendMessageW(client, WM_MDIACTIVATE, (WPARAM)top, 0);   /* not a child of it: nothing */
    CHECK(active(NULL) == c3);
    SendMessageW(top, WM_COMMAND, 100, 0);
    CHECK(active(NULL) == c1);
    /* a disabled child is not activated */
    EnableWindow(c2, FALSE);
    SendMessageW(c2, WM_CHILDACTIVATE, 0, 0);
    CHECK(active(NULL) == c1);
    EnableWindow(c2, TRUE);

    /* WM_MDIMAXIMIZE: the child's system menu and buttons join the frame's menu bar, its title the caption */
    SendMessageW(client, WM_MDIMAXIMIZE, (WPARAM)c1, 0);
    z = FALSE;
    CHECK(IsZoomed(c1) && active(&z) == c1 && z == TRUE);
    CHECK(GetMenuItemCount(bar) == 5 && GetSubMenu(bar, 0) == GetSystemMenu(c1, FALSE) && GetMenuItemID(bar, 4) == SC_CLOSE);
    CHECK(text_is(top, L"Frame - [Alpha]"));
    CHECK(SetWindowTextW(top, L"Main") && text_is(top, L"Main - [Alpha]"));   /* DefFrameProc keeps its own title */
    SendMessageW(client, WM_MDIACTIVATE, (WPARAM)c2, 0);   /* the maximized state goes with the activation */
    CHECK(active(NULL) == c2 && IsZoomed(c2) && !IsZoomed(c1) && GetMenuItemCount(bar) == 5 && GetSubMenu(bar, 0) == GetSystemMenu(c2, FALSE));
    CHECK(text_is(top, L"Main - [Beta]"));
    SendMessageW(client, WM_MDIRESTORE, (WPARAM)c2, 0);
    z = 7;
    CHECK(!IsZoomed(c2) && active(&z) == c2 && z == FALSE && GetMenuItemCount(bar) == 1 && text_is(top, L"Main"));

    /* DefMDIChildProc: WM_GETMINMAXINFO (maximized: the client's client area), WM_MENUCHAR, WM_SETTEXT */
    MINMAXINFO mmi = { 0 };
    RECT r;
    GetClientRect(client, &r);
    AdjustWindowRectEx(&r, GetWindowLongW(c2, GWL_STYLE), FALSE, GetWindowLongW(c2, GWL_EXSTYLE));
    CHECK(DefMDIChildProcW(c2, WM_GETMINMAXINFO, 0, (LPARAM)&mmi) == 0);
    CHECK(mmi.ptMaxSize.x == r.right - r.left && mmi.ptMaxSize.y == r.bottom - r.top && mmi.ptMaxPosition.x == r.left && mmi.ptMaxPosition.y == r.top);
    CHECK(DefMDIChildProcW(c2, WM_MENUCHAR, 'x', 0) == MAKELONG(0, MNC_CLOSE));
    CHECK(SetWindowTextW(c2, L"Delta") && item_is(win, 3, L"&2 Delta", 101, TRUE));
    HWND plain = CreateWindowExW(0, L"static", L"x", WS_CHILD, 0, 0, 5, 5, top, NULL, NULL, NULL);   /* no MDI client parent */
    CHECK(DefMDIChildProcW(plain, WM_SETTEXT, 0, (LPARAM)L"abc") && text_is(plain, L"abc"));
    DestroyWindow(plain);

    /* TranslateMDISysAccel: Ctrl+F6 / Ctrl+Tab next, with Shift previous, Ctrl+F4 closes; only for an MDI client */
    SetLastError(0xdeadbeef);
    CHECK(!TranslateMDISysAccel((HWND)(ULONG_PTR)0xDEAD1084, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(!accel(WM_KEYDOWN, VK_F6));   /* no Ctrl */
    key(VK_CONTROL, FALSE);
    n_next = n_prev = n_close = 0;
    CHECK(accel(WM_KEYDOWN, VK_F6) && n_next == 1 && active(NULL) != c2);
    CHECK(!accel(WM_KEYUP, VK_F6) && !accel(WM_KEYDOWN, 'A'));
    MSG km = { 0 };
    km.hwnd = top; km.message = WM_KEYDOWN; km.wParam = VK_F6;
    CHECK(!TranslateMDISysAccel(top, &km));   /* not an MDI client */
    key(VK_SHIFT, FALSE);
    CHECK(accel(WM_KEYDOWN, VK_TAB) && n_prev == 1);
    CHECK(!accel(WM_KEYDOWN, VK_F4) && n_close == 0);   /* Ctrl+Shift+F4 is not Ctrl+F4 */
    key(VK_SHIFT, TRUE);
    HWND victim = active(NULL);
    CHECK(accel(WM_SYSKEYDOWN, VK_F4) && n_close == 1 && !IsWindow(victim) && active(NULL) && active(NULL) != victim);
    key(VK_CONTROL, TRUE);

    /* WM_MDIDESTROY: the next child becomes active, the IDs close the gap */
    CHECK(GetMenuItemCount(win) == 4);
    HWND left = active(NULL), other = GetWindow(left, GW_HWNDNEXT);
    CHECK(left == c1 && other == c3 && !IsWindow(c2));   /* z-order: c2 went first (Ctrl+Shift+Tab), then closed */
    CHECK(SendMessageW(client, WM_MDIDESTROY, (WPARAM)left, 0) == 0 && !IsWindow(left) && active(NULL) == other);
    CHECK(GetDlgCtrlID(other) == 100 && GetMenuItemCount(win) == 3 && GetMenuItemID(win, 2) == 100);

    /* WM_MDISETMENU: the old frame menu back; NULL Window menu clears the child list (Win11 26100) */
    HMENU win2 = CreatePopupMenu(), bar2 = CreateMenu();
    CHECK((HMENU)SendMessageW(client, WM_MDISETMENU, 0, (LPARAM)win2) == bar);
    CHECK(GetMenuItemCount(win) == 1 && GetMenuItemCount(win2) == 2 && item_is(win2, 1, L"&1 Gamma", 100, TRUE));
    CHECK((HMENU)SendMessageW(client, WM_MDISETMENU, (WPARAM)bar2, 0) == bar && GetMenu(top) == bar2 && GetMenuItemCount(win2) == 0);
    CHECK((HMENU)SendMessageW(client, WM_MDISETMENU, 0, (LPARAM)win2) == bar2 && GetMenuItemCount(win2) == 2);
    CHECK((HMENU)SendMessageW(client, WM_MDIREFRESHMENU, 0, 0) == bar2);
    SetLastError(0xdeadbeef);
    CHECK(SendMessageW(client, WM_MDISETMENU, (WPARAM)(ULONG_PTR)0xDEAD1, 0) == 0 && GetMenu(top) == bar2);

    /* DefFrameProc's WM_SIZE fits the client; tile/cascade/arrange */
    SendMessageW(top, WM_SIZE, SIZE_RESTORED, MAKELPARAM(321, 123));
    GetClientRect(client, &r);
    CHECK(r.right == 321 && r.bottom == 123);
    CHECK(SendMessageW(client, WM_MDITILE, MDITILE_VERTICAL, 0) == TRUE);
    CHECK(SendMessageW(client, WM_MDICASCADE, 0, 0) == TRUE);
    CHECK(SendMessageW(client, WM_MDIICONARRANGE, 0, 0) == 0);

    /* WM_CLOSE through DefMDIChildProc destroys the child; the client's end empties the Window menu */
    SendMessageW(other, WM_CLOSE, 0, 0);
    CHECK(!IsWindow(other) && active(NULL) == NULL && GetMenuItemCount(win2) == 0);
    HWND c4 = CreateMDIWindowW(L"W1084Child", L"Last", 0, 0, 0, 100, 100, client, inst, 0);
    CHECK(c4 && active(NULL) == c4 && GetMenuItemCount(win2) == 2);
    CHECK(DestroyWindow(client) && !IsWindow(c4) && GetMenuItemCount(win2) == 0);
    client = NULL;
    DestroyWindow(top);
    DestroyMenu(bar); DestroyMenu(win2);
    test_more(inst);
    if (!fails) printf("WAVE_1084 OK\n");
    return fails;
}
