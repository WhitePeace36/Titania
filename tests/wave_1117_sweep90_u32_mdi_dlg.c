/* Wave 1117: Win11 26100 parity for Sweep Pack 90 u32_mdi_dlg:
 *   - MDI (src/controls.cpp): WM_MDISETMENU with NULL Window menu clears the child list; creating a visible child
 *     restores an existing maximized child first (new child maximized only by style); creating a WS_MINIMIZE child
 *     leaves an active child active (activates only when none is active); disabled children are excluded from the
 *     Window menu and renumbered behind listed ones while a Window menu is set; WM_MDIGETACTIVE reports the maximized
 *     state even when the maximized child is not the active one (or went via WM_MDIDESTROY while inactive); destroying
 *     the last active child clears a maximized disabled child; mdi_augment/mdi_unaugment preserve empty-bar ordering
 *     and strip one set of 4 buttons per restore.
 *   - Menu (src/menu.cpp): CheckMenuRadioItem with first > last fails with ERROR_MENU_ITEM_NOT_FOUND (by command
 *     and by position, even when check exists).
 *   - Edit (src/stdctrls.cpp): EM_LIMITTEXT returns 1. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf(" (err %lu)\n", GetLastError()); fails++; } } while (0)

static HWND g_client;

static LRESULT CALLBACK frame_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefFrameProcW(h, g_client, m, w, l); }
static LRESULT CALLBACK child_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefMDIChildProcW(h, m, w, l); }
static INT_PTR CALLBACK dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l) { (void)h; (void)m; (void)w; (void)l; return FALSE; }

static HWND get_active(BOOL *mx) { return (HWND)SendMessageW(g_client, WM_MDIGETACTIVE, 0, (LPARAM)mx); }

static void drain(void)
{
    MSG msg;
    for (int i = 0; i < 64 && PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE); i++) DispatchMessageW(&msg);
}

static BOOL title_is(HWND h, const WCHAR *want)
{
    WCHAR t[128] = { 0 };
    GetWindowTextW(h, t, 128);
    return lstrcmpW(t, want) == 0;
}

static void test_mdi(HINSTANCE hi)
{
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.hInstance = hi;
    wc.lpfnWndProc = frame_proc;
    wc.lpszClassName = L"W1117Frame";
    CHECK(RegisterClassExW(&wc) != 0, "register frame");
    wc.lpfnWndProc = child_proc;
    wc.lpszClassName = L"W1117Child";
    CHECK(RegisterClassExW(&wc) != 0, "register child");

    HMENU fm = CreateMenu(), fm2 = CreateMenu(), wm = CreatePopupMenu(), wm2 = CreatePopupMenu();
    AppendMenuW(fm, MF_STRING, 200, L"&File");
    AppendMenuW(fm, MF_POPUP, (UINT_PTR)wm, L"&Window");
    AppendMenuW(wm, MF_STRING, 210, L"&Cascade");
    AppendMenuW(fm2, MF_POPUP, (UINT_PTR)wm2, L"&Win2");

    HWND frame = CreateWindowExW(0, L"W1117Frame", L"sw90", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, 0, 0, 640, 480, NULL, fm, hi, NULL);
    CLIENTCREATESTRUCT ccs = { wm, 0xFF00 };
    g_client = CreateWindowExW(0, L"MDICLIENT", NULL, WS_CHILD | WS_CLIPCHILDREN | WS_VISIBLE, 0, 0, 600, 400, frame, (HMENU)1, hi, &ccs);
    CHECK(frame && g_client, "frame/client");

    /* 1. WS_MAXIMIZE child augments bar once (+4 -> 6); WM_MDISETMENU(NULL, NULL) strips Window menu list */
    HWND m0 = CreateMDIWindowW(L"W1117Child", L"Child 0", WS_MAXIMIZE, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, g_client, hi, 0);
    BOOL mx = 7;
    CHECK(m0 && IsZoomed(m0) && get_active(&mx) == m0 && mx == TRUE, "m0 maxed");
    CHECK(GetMenuItemCount(fm) == 6 && GetMenuItemCount(wm) == 3 && title_is(frame, L"sw90 - [Child 0]"), "m0 bar/title");
    CHECK((HMENU)SendMessageW(g_client, WM_MDISETMENU, 0, 0) == fm, "setmenu null/null");
    CHECK(GetMenuItemCount(wm) == 1 && GetMenuItemCount(fm) == 6, "wm list stripped, bar kept");

    /* 2. Creating a non-WS_MAXIMIZE child restores m0 instead of auto-maximizing the new child */
    MDICREATESTRUCTW mc;
    memset(&mc, 0, sizeof mc);
    mc.szClass = L"W1117Child"; mc.szTitle = L"Child 1"; mc.hOwner = hi;
    mc.x = mc.y = mc.cx = mc.cy = CW_USEDEFAULT;
    HWND m1 = (HWND)SendMessageW(g_client, WM_MDICREATE, 0, (LPARAM)&mc);
    mx = 7;
    CHECK(m1 && !IsZoomed(m1) && !IsZoomed(m0) && get_active(&mx) == m1 && mx == FALSE, "m1 not auto-maxed");
    CHECK(GetMenuItemCount(fm) == 2 && GetMenuItemCount(wm) == 1 && title_is(frame, L"sw90"), "m0 unaugmented");

    /* 3. Disabled child: not activated, can be maximized while inactive, mx==TRUE when active==NULL */
    SendMessageW(g_client, WM_MDIDESTROY, (WPARAM)m0, 0);
    SendMessageW(g_client, WM_MDIDESTROY, (WPARAM)m1, 0);
    mc.szTitle = L"Disabled 0"; mc.style = WS_DISABLED;
    HWND md = (HWND)SendMessageW(g_client, WM_MDICREATE, 0, (LPARAM)&mc);
    mx = 7;
    CHECK(md && get_active(&mx) == NULL && mx == FALSE, "disabled not active");
    SendMessageW(g_client, WM_MDISETMENU, (WPARAM)fm2, (LPARAM)wm);
    SendMessageW(g_client, WM_MDIMAXIMIZE, (WPARAM)md, 0);
    mx = 7;
    CHECK(IsZoomed(md) && get_active(&mx) == NULL && mx == TRUE && GetMenuItemCount(fm2) == 5 && title_is(frame, L"sw90 - [Disabled 0]"),
          "disabled maxed: act=NULL mx=%d nf=%d", mx, GetMenuItemCount(fm2));

    /* 4. With a Window menu active, disabled child is excluded and renumbered behind enabled children */
    mc.szTitle = L"Enabled 3"; mc.style = WS_VSCROLL | WS_HSCROLL;
    HWND m3 = (HWND)SendMessageW(g_client, WM_MDICREATE, 0, (LPARAM)&mc);
    mx = 7;
    CHECK(m3 && !IsZoomed(m3) && !IsZoomed(md) && get_active(&mx) == m3 && mx == FALSE, "m3 restores md");
    CHECK(GetDlgCtrlID(m3) == 0xFF00 && GetDlgCtrlID(md) == 0xFF01 && GetMenuItemCount(wm) == 3,
          "renumbered: m3=%d md=%d nw=%d", GetDlgCtrlID(m3) - 0xFF00, GetDlgCtrlID(md) - 0xFF00, GetMenuItemCount(wm));
    SendMessageW(g_client, WM_MDIDESTROY, (WPARAM)md, 0);

    /* 5. Creating a WS_MINIMIZE child leaves the active child active, unless no child is active */
    mc.szTitle = L"Min 2"; mc.style = WS_MINIMIZE;
    HWND m2 = (HWND)SendMessageW(g_client, WM_MDICREATE, 0, (LPARAM)&mc);
    CHECK(m2 && IsIconic(m2) && get_active(NULL) == m3, "minimized child keeps m3 active");
    SendMessageW(g_client, WM_MDIDESTROY, (WPARAM)m2, 0);
    SendMessageW(g_client, WM_MDIDESTROY, (WPARAM)m3, 0);
    mc.szTitle = L"Min Only"; mc.style = WS_MINIMIZE;
    m2 = (HWND)SendMessageW(g_client, WM_MDICREATE, 0, (LPARAM)&mc);
    CHECK(m2 && IsIconic(m2) && get_active(NULL) == m2, "sole minimized child activates");

    /* 6. Destroying a maximized non-active disabled child keeps bar/mx==TRUE; next created child auto-maximizes
     *    (nf: 2 -> 6 -> 10 -> 14) and WM_MDIRESTORE removes one set of 4 (-> 10) */
    SendMessageW(g_client, WM_MDISETMENU, (WPARAM)fm, (LPARAM)wm);
    mc.szTitle = L"DisMax"; mc.style = WS_DISABLED;
    md = (HWND)SendMessageW(g_client, WM_MDICREATE, 0, (LPARAM)&mc);
    SendMessageW(g_client, WM_MDIMAXIMIZE, (WPARAM)md, 0);
    mx = 7;
    CHECK(get_active(&mx) == m2 && mx == TRUE && GetMenuItemCount(fm) == 6 && GetMenuItemCount(wm) == 3,
          "dismax active=m2 mx=%d nf=%d nw=%d", mx, GetMenuItemCount(fm), GetMenuItemCount(wm));
    SendMessageW(g_client, WM_MDIDESTROY, (WPARAM)md, 0);
    mx = 7;
    CHECK(get_active(&mx) == m2 && mx == TRUE && GetMenuItemCount(fm) == 6, "destroyed inactive maxed keeps mx=1 nf=6");
    mc.szTitle = L"Child 1"; mc.style = WS_VSCROLL | WS_HSCROLL;
    m1 = (HWND)SendMessageW(g_client, WM_MDICREATE, 0, (LPARAM)&mc);
    mx = 7;
    CHECK(m1 && IsZoomed(m1) && get_active(&mx) == m1 && mx == TRUE && GetMenuItemCount(fm) == 14 && title_is(frame, L"sw90 - [Child 1]"),
          "new child inherits maxed_gone: z=%d mx=%d nf=%d", IsZoomed(m1), mx, GetMenuItemCount(fm));
    SendMessageW(g_client, WM_MDIRESTORE, (WPARAM)m1, 0);
    mx = 7;
    CHECK(!IsZoomed(m1) && get_active(&mx) == m1 && mx == FALSE && GetMenuItemCount(fm) == 10 && title_is(frame, L"sw90"),
          "restore removes one set: nf=%d", GetMenuItemCount(fm));

    /* 7. Destroying the last active child while a disabled child is maximized clears maxed + title + one button set */
    SendMessageW(g_client, WM_MDIDESTROY, (WPARAM)m2, 0);
    mc.szTitle = L"Dis2"; mc.style = WS_DISABLED;
    md = (HWND)SendMessageW(g_client, WM_MDICREATE, 0, (LPARAM)&mc);
    SendMessageW(g_client, WM_MDIMAXIMIZE, (WPARAM)md, 0);
    CHECK(get_active(&mx) == m1 && mx == TRUE && GetMenuItemCount(fm) == 14 && title_is(frame, L"sw90 - [Dis2]"), "dis2 maxed");
    SendMessageW(g_client, WM_MDIDESTROY, (WPARAM)m1, 0);
    mx = 7;
    CHECK(get_active(&mx) == NULL && mx == FALSE && GetMenuItemCount(fm) == 10 && title_is(frame, L"sw90"),
          "last active destroyed clears dis2 max: mx=%d nf=%d", mx, GetMenuItemCount(fm));

    /* 8. Empty menu bar: mdi_augment puts SYS at 0 and SC_CLOSE at 3 so mdi_unaugment removes all 4 back to 0 */
    HMENU empty_bar = CreateMenu();
    SendMessageW(g_client, WM_MDIDESTROY, (WPARAM)md, 0);
    SendMessageW(g_client, WM_MDISETMENU, (WPARAM)empty_bar, 0);
    m0 = CreateMDIWindowW(L"W1117Child", L"EmptyBar", WS_MAXIMIZE, 0, 0, 100, 100, g_client, hi, 0);
    CHECK(m0 && GetMenuItemCount(empty_bar) == 4 && GetSubMenu(empty_bar, 0) == GetSystemMenu(m0, FALSE) &&
          GetMenuItemID(empty_bar, 3) == SC_CLOSE, "empty bar augment order: n=%d id3=%X",
          GetMenuItemCount(empty_bar), GetMenuItemID(empty_bar, 3));
    SendMessageW(g_client, WM_MDIRESTORE, (WPARAM)m0, 0);
    CHECK(GetMenuItemCount(empty_bar) == 0, "empty bar unaugment back to 0: n=%d", GetMenuItemCount(empty_bar));

    DestroyWindow(frame);
    g_client = NULL;
    if (IsMenu(fm)) DestroyMenu(fm);
    if (IsMenu(fm2)) DestroyMenu(fm2);
    drain();
    UnregisterClassW(L"W1117Frame", hi);
    UnregisterClassW(L"W1117Child", hi);
}

static void test_menu_radio(void)
{
    HMENU m1 = CreateMenu();
    AppendMenuW(m1, MF_STRING, 300, L"&Item 0");
    /* first > last by command: ERROR_MENU_ITEM_NOT_FOUND even when check (300) exists */
    SetLastError(0);
    CHECK(!CheckMenuRadioItem(m1, 302, 301, 300, MF_BYCOMMAND) && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND,
          "bycmd first>last err");
    CHECK((GetMenuState(m1, 0, MF_BYPOSITION) & (MF_CHECKED | MFT_RADIOCHECK)) == 0, "bycmd untouched");

    /* first > last by position on an empty menu: ERROR_MENU_ITEM_NOT_FOUND */
    HMENU m2 = CreatePopupMenu();
    SetLastError(0);
    CHECK(!CheckMenuRadioItem(m2, 2, 1, 5, MF_BYPOSITION) && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND,
          "bypos empty first>last err");

    /* first > last by position on a non-empty menu */
    SetLastError(0);
    CHECK(!CheckMenuRadioItem(m1, 1, 0, 0, MF_BYPOSITION) && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND,
          "bypos non-empty first>last err");

    /* first <= last with valid range but check outside: FALSE with no error */
    SetLastError(0x123456);
    CHECK(!CheckMenuRadioItem(m1, 0, 0, 1, MF_BYPOSITION) && GetLastError() == 0x123456, "check outside keeps error");

    DestroyMenu(m1);
    DestroyMenu(m2);
}

static void test_edit_limittext(HINSTANCE hi)
{
    WORD tpl[128];
    memset(tpl, 0, sizeof tpl);
    int n = 0;
    DWORD st = WS_POPUP | WS_CAPTION;
    memcpy(tpl + n, &st, 4); n += 2;
    n += 2; /* exstyle */
    tpl[n++] = 1; /* 1 control */
    tpl[n++] = 0; tpl[n++] = 0; tpl[n++] = 120; tpl[n++] = 60;
    tpl[n++] = 0; tpl[n++] = 0; tpl[n++] = 0; /* menu, cls, title */
    if (n & 1) tpl[n++] = 0;
    DWORD cs = WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | WS_BORDER;
    memcpy(tpl + n, &cs, 4); n += 2;
    n += 2;
    tpl[n++] = 5; tpl[n++] = 5; tpl[n++] = 80; tpl[n++] = 12;
    tpl[n++] = 100;
    tpl[n++] = 0xFFFF; tpl[n++] = 0x81; /* Edit */
    tpl[n++] = '1'; tpl[n++] = '2'; tpl[n++] = 0;
    tpl[n++] = 0;

    HWND dlg = CreateDialogIndirectParamW(hi, (LPCDLGTEMPLATEW)tpl, NULL, dlg_proc, 0);
    CHECK(dlg != NULL, "create dialog");
    if (dlg) {
        LRESULT r = SendDlgItemMessageW(dlg, 100, EM_LIMITTEXT, 7, 0);
        CHECK(r == 1 && SendDlgItemMessageW(dlg, 100, EM_GETLIMITTEXT, 0, 0) == 7,
              "single-line EM_LIMITTEXT ret=%ld lim=%ld", (long)r, (long)SendDlgItemMessageW(dlg, 100, EM_GETLIMITTEXT, 0, 0));
        r = SendDlgItemMessageW(dlg, 100, EM_LIMITTEXT, 0, 0);
        CHECK(r == 1 && SendDlgItemMessageW(dlg, 100, EM_GETLIMITTEXT, 0, 0) == 0x7FFFFFFE, "EM_LIMITTEXT(0)");
        DestroyWindow(dlg);
    }
    HWND ml = CreateWindowExW(0, L"Edit", L"", WS_POPUP | ES_MULTILINE, 0, 0, 100, 100, NULL, NULL, hi, NULL);
    CHECK(ml != NULL, "multiline edit");
    if (ml) {
        CHECK(SendMessageW(ml, EM_LIMITTEXT, 16, 0) == 1 && SendMessageW(ml, EM_GETLIMITTEXT, 0, 0) == 16, "multiline EM_LIMITTEXT");
        DestroyWindow(ml);
    }
}

int main(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    test_mdi(hi);
    test_menu_radio();
    test_edit_limittext(hi);
    if (!fails) printf("WAVE_1117 OK\n");
    return fails;
}
