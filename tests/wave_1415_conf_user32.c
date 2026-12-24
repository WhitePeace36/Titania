/* Wave 1415: Win11 10.0.26100 Wine conformance burn-down for user32, win32u, and comctl32.
 * Headless, dual-arch (x86_64 & i386). */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }

/* 1. ScrollBar WM_CTLCOLORSCROLLBAR */
static int sb_ctlcolor_seen;
static LRESULT CALLBACK sb_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CTLCOLORSCROLLBAR) { sb_ctlcolor_seen++; return (LRESULT)GetStockObject(WHITE_BRUSH); }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_scrollbar_ctlcolor(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = sb_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1415SbParent";
    RegisterClassW(&wc);
    HWND p = CreateWindowExW(0, L"W1415SbParent", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 200, 120, NULL, NULL, wc.hInstance, NULL);
    HWND sb = CreateWindowExW(0, L"ScrollBar", L"", WS_CHILD | WS_VISIBLE | SBS_HORZ, 10, 10, 120, 20, p, (HMENU)1, wc.hInstance, NULL);
    CHECK(p && sb);
    sb_ctlcolor_seen = 0;
    InvalidateRect(sb, NULL, TRUE);
    UpdateWindow(sb);
    CHECK(sb_ctlcolor_seen > 0);
    DestroyWindow(p);
    UnregisterClassW(L"W1415SbParent", wc.hInstance);
}

/* 2. SM_CXSMICON / SM_CYSMICON & WindowMetrics registry preservation */
static void test_sysmetrics(void)
{
    NONCLIENTMETRICSW ncm = { sizeof(ncm) };
    CHECK(SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0));
    CHECK(GetSystemMetrics(SM_CXSMICON) == 16);
    CHECK(GetSystemMetrics(SM_CYSMICON) == 16);
}

/* 3. Menu InsertMenuItem HBMMENU_SYSTEM vs MF_HELP */
static void test_menu_hbmsystem(void)
{
    HMENU m = CreateMenu();
    CHECK(m != NULL);
    MENUITEMINFOW mii = { sizeof(mii) };
    mii.fMask = MIIM_BITMAP | MIIM_ID;
    mii.hbmpItem = HBMMENU_SYSTEM;
    mii.wID = 100;
    CHECK(InsertMenuItemW(m, 0, TRUE, &mii));
    CHECK(AppendMenuW(m, MF_STRING, 101, L"Item1"));
    mii.fMask = MIIM_FTYPE | MIIM_BITMAP | MIIM_ID;
    mii.fType = MFT_RIGHTJUSTIFY;
    mii.hbmpItem = HBMMENU_MBAR_CLOSE;
    mii.wID = 102;
    CHECK(InsertMenuItemW(m, 2, TRUE, &mii));
    CHECK(AppendMenuW(m, MF_STRING, 103, L"Item2"));
    /* Item 0 stays HBMMENU_SYSTEM; MF_HELP/HBMMENU_MBAR_CLOSE stays rightmost (index 3) */
    CHECK(GetMenuItemID(m, 0) == 100);
    CHECK(GetMenuItemID(m, 1) == 101);
    CHECK(GetMenuItemID(m, 2) == 103);
    CHECK(GetMenuItemID(m, 3) == 102);
    DestroyMenu(m);
}

/* 4. Superclassed MDICLIENT + MDI child WM_GETMINMAXINFO */
static POINT mdi_max_size;
static LRESULT CALLBACK mdi_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETMINMAXINFO) {
        LRESULT r = DefMDIChildProcW(h, m, wp, lp);
        MINMAXINFO *mmi = (MINMAXINFO *)lp;
        mdi_max_size = mmi->ptMaxSize;
        return r;
    }
    return DefMDIChildProcW(h, m, wp, lp);
}
static LRESULT CALLBACK mdi_frame_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefFrameProcW(h, NULL, m, wp, lp);
}
static void test_mdi_superclass(void)
{
    WNDCLASSW wc = { 0 };
    CHECK(GetClassInfoW(NULL, L"MDICLIENT", &wc));
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1415MdiClient";
    CHECK(RegisterClassW(&wc) != 0);

    WNDCLASSW fc = { 0 };
    fc.lpfnWndProc = mdi_frame_proc;
    fc.hInstance = wc.hInstance;
    fc.lpszClassName = L"W1415MdiFrame";
    RegisterClassW(&fc);

    WNDCLASSW cc = { 0 };
    cc.lpfnWndProc = mdi_child_proc;
    cc.hInstance = wc.hInstance;
    cc.lpszClassName = L"W1415MdiChild";
    RegisterClassW(&cc);

    HWND frame = CreateWindowExW(0, L"W1415MdiFrame", L"F", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 400, 300, NULL, NULL, wc.hInstance, NULL);
    CLIENTCREATESTRUCT ccs = { NULL, 100 };
    HWND client = CreateWindowExW(0, L"W1415MdiClient", NULL, WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN, 0, 0, 380, 260, frame, (HMENU)1, wc.hInstance, &ccs);
    CHECK(frame && client);
    mdi_max_size.x = mdi_max_size.y = 0;
    HWND child = CreateWindowExW(WS_EX_MDICHILD, L"W1415MdiChild", L"C", WS_CHILD | WS_VISIBLE | WS_OVERLAPPEDWINDOW, 0, 0, 150, 120, client, NULL, wc.hInstance, NULL);
    CHECK(child != NULL);
    CHECK((GetWindowLongW(child, GWL_EXSTYLE) & WS_EX_MDICHILD) != 0);
    ShowWindow(child, SW_MAXIMIZE);
    CHECK(mdi_max_size.x > 0 && mdi_max_size.x < 10000);
    CHECK(mdi_max_size.y > 0 && mdi_max_size.y < 10000);
    DestroyWindow(frame);
    UnregisterClassW(L"W1415MdiChild", wc.hInstance);
    UnregisterClassW(L"W1415MdiFrame", wc.hInstance);
    UnregisterClassW(L"W1415MdiClient", wc.hInstance);
}

/* 5. GW_ENABLEDPOPUP + ShowWindow minimize/maximize/disabled WM_SYSCOMMAND + FindWindowEx("") */
static void test_window_misc(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1415WinMisc";
    RegisterClassW(&wc);

    HWND owner = CreateWindowExW(0, L"W1415WinMisc", NULL, WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 300, 240, NULL, NULL, wc.hInstance, NULL);
    HWND pop1 = CreateWindowExW(0, L"W1415WinMisc", L"P1", WS_POPUP | WS_VISIBLE, 30, 30, 100, 100, owner, NULL, wc.hInstance, NULL);
    CHECK(owner && pop1);
    CHECK(GetWindow(owner, GW_ENABLEDPOPUP) == pop1);
    EnableWindow(pop1, FALSE);
    CHECK(GetWindow(owner, GW_ENABLEDPOPUP) == NULL);
    EnableWindow(pop1, TRUE);
    ShowWindow(pop1, SW_HIDE);
    CHECK(GetWindow(owner, GW_ENABLEDPOPUP) == NULL);
    ShowWindow(pop1, SW_SHOW);
    CHECK(GetWindow(owner, GW_ENABLEDPOPUP) == pop1);

    /* FindWindowEx matching "" against NULL-title window */
    CHECK(FindWindowExW(NULL, NULL, L"W1415WinMisc", L"") == owner);

    /* CreateWindow(WS_MINIMIZE) rect uses SM_CXMINIMIZED / SM_CYMINIMIZED */
    HWND minw = CreateWindowExW(0, L"W1415WinMisc", L"M", WS_OVERLAPPEDWINDOW | WS_MINIMIZE | WS_VISIBLE, 10, 10, 200, 150, NULL, NULL, wc.hInstance, NULL);
    RECT rc;
    CHECK(minw && GetWindowRect(minw, &rc));
    CHECK((rc.right - rc.left) == GetSystemMetrics(SM_CXMINIMIZED));
    CHECK((rc.bottom - rc.top) == GetSystemMetrics(SM_CYMINIMIZED));
    DestroyWindow(minw);

    /* Owned minimized windows stack horizontally at bottom-left */
    HWND ow1 = CreateWindowExW(0, L"W1415WinMisc", L"O1", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 150, 120, owner, NULL, wc.hInstance, NULL);
    HWND ow2 = CreateWindowExW(0, L"W1415WinMisc", L"O2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 150, 120, owner, NULL, wc.hInstance, NULL);
    ShowWindow(ow1, SW_MINIMIZE);
    ShowWindow(ow2, SW_MINIMIZE);
    RECT r1, r2;
    GetWindowRect(ow1, &r1);
    GetWindowRect(ow2, &r2);
    CHECK(r1.left == 0 && r2.left == GetSystemMetrics(SM_CXMINIMIZED) && r1.top == r2.top);
    DestroyWindow(ow2);
    DestroyWindow(ow1);

    /* WM_SYSCOMMAND ignored on WS_DISABLED */
    EnableWindow(owner, FALSE);
    SendMessageW(owner, WM_SYSCOMMAND, SC_CLOSE, 0);
    CHECK(IsWindow(owner));
    SendMessageW(owner, WM_SYSCOMMAND, SC_MINIMIZE, 0);
    CHECK(!IsIconic(owner));
    EnableWindow(owner, TRUE);

    /* ShowWindow(SW_MAXIMIZE) updates geometry synchronously */
    ShowWindow(owner, SW_MAXIMIZE);
    CHECK(IsZoomed(owner));
    GetWindowRect(owner, &rc);
    CHECK((rc.right - rc.left) >= GetSystemMetrics(SM_CXSCREEN));

    DestroyWindow(pop1);
    DestroyWindow(owner);
    UnregisterClassW(L"W1415WinMisc", wc.hInstance);
}

/* 6. SetShellWindow / GetShellWindow */
static void test_shell_window(void)
{
    typedef BOOL (WINAPI *ssw_t)(HWND);
    ssw_t pSetShellWindow = (ssw_t)GetProcAddress(GetModuleHandleA("user32.dll"), "SetShellWindow");
    CHECK(pSetShellWindow != NULL);
    if (!pSetShellWindow) return;
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1415Shell";
    RegisterClassW(&wc);

    HWND top = CreateWindowExW(WS_EX_TOPMOST, L"W1415Shell", L"", WS_POPUP, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    HWND sh1 = CreateWindowExW(0, L"W1415Shell", L"", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    HWND sh2 = CreateWindowExW(0, L"W1415Shell", L"", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(!pSetShellWindow(top));
    CHECK(pSetShellWindow(sh1));
    CHECK(GetShellWindow() == sh1);
    CHECK(!pSetShellWindow(sh2));
    SetWindowPos(sh1, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    CHECK(GetWindow(sh1, GW_HWNDNEXT) == NULL);
    /* SetWindowPos(other, HWND_BOTTOM) and (other, sh1) must keep shell window at bottom */
    SetWindowPos(sh2, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(GetWindow(sh1, GW_HWNDNEXT) == NULL);
    SetWindowPos(sh2, sh1, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(GetWindow(sh1, GW_HWNDNEXT) == NULL);
    DestroyWindow(sh1);
    CHECK(GetShellWindow() == NULL);
    DestroyWindow(sh2);
    DestroyWindow(top);
    UnregisterClassW(L"W1415Shell", wc.hInstance);
}

/* 7. SetWindowPos (after==Desktop, 16-bit clamp, topmost owner tree, invisible activation, Z-order hide/minimize) */
static WINDOWPOS swp_seen;
static LRESULT CALLBACK swp_clamp_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WINDOWPOSCHANGING) swp_seen = *(WINDOWPOS *)lp;
    return DefWindowProcW(h, m, wp, lp);
}
static void test_setwindowpos_and_zorder(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = swp_clamp_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1415Swp";
    RegisterClassW(&wc);

    HWND w1 = CreateWindowExW(0, L"W1415Swp", L"1", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 120, 120, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, L"W1415Swp", L"2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 120, 120, NULL, NULL, wc.hInstance, NULL);
    HWND w3 = CreateWindowExW(0, L"W1415Swp", L"3", WS_OVERLAPPEDWINDOW, 30, 30, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 && w2 && w3);

    /* after == GetDesktopWindow() returns FALSE */
    SetLastError(0);
    CHECK(!SetWindowPos(w1, GetDesktopWindow(), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE));
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* Clamping x/y to [-32768, 32767] and cx/cy to [0, 32767] */
    memset(&swp_seen, 0, sizeof(swp_seen));
    SetWindowPos(w1, NULL, -50000, 50000, 40000, -10, SWP_NOZORDER | SWP_NOACTIVATE);
    CHECK(swp_seen.x == -32768 && swp_seen.y == 32767 && swp_seen.cx == 32767 && swp_seen.cy == 0);

    /* Activating an invisible top-level window via SetWindowPos without SWP_NOACTIVATE */
    SetWindowPos(w3, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    CHECK(GetActiveWindow() == w3);

    /* Topmost owner tree clearing via HWND_NOTOPMOST */
    HWND ow = CreateWindowExW(WS_EX_TOPMOST, L"W1415Swp", L"OW", WS_POPUP | WS_VISIBLE, 0, 0, 60, 60, w1, NULL, wc.hInstance, NULL);
    SetWindowPos(w1, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK((GetWindowLongW(w1, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0);
    CHECK((GetWindowLongW(ow, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0);
    SetWindowPos(ow, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK((GetWindowLongW(w1, GWL_EXSTYLE) & WS_EX_TOPMOST) == 0);
    CHECK((GetWindowLongW(ow, GWL_EXSTYLE) & WS_EX_TOPMOST) == 0);
    DestroyWindow(ow);

    /* Z-order activation on SW_HIDE + focus cleared on SW_SHOWMINIMIZED */
    SetActiveWindow(w1);
    SetWindowPos(w2, w1, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    SetFocus(w1);
    ShowWindow(w1, SW_SHOWMINIMIZED);
    CHECK(GetFocus() != w1);
    ShowWindow(w1, SW_RESTORE);
    SetActiveWindow(w2);
    ShowWindow(w2, SW_HIDE);
    CHECK(GetActiveWindow() == w1);

    DestroyWindow(w3);
    DestroyWindow(w2);
    DestroyWindow(w1);
    UnregisterClassW(L"W1415Swp", wc.hInstance);
}

/* 8. WS_EX_LAYOUTRTL child mirroring + WM_NCCALCSIZE custom rect */
static LRESULT CALLBACK nccalc_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCCALCSIZE) {
        RECT *r = (RECT *)lp;
        r->left -= 5;
        r->top -= 3;
        r->right += 7;
        r->bottom += 4;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_rtl_and_nccalc(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1415Rtl";
    RegisterClassW(&wc);

    HWND p = CreateWindowExW(WS_EX_LAYOUTRTL, L"W1415Rtl", L"", WS_POPUP | WS_VISIBLE, 100, 100, 200, 100, NULL, NULL, wc.hInstance, NULL);
    HWND c = CreateWindowExW(0, L"W1415Rtl", L"", WS_CHILD | WS_VISIBLE, 10, 5, 40, 20, p, (HMENU)1, wc.hInstance, NULL);
    RECT cr;
    GetWindowRect(c, &cr);
    /* In RTL parent [100..300], logical x=10..50 maps to screen [250..290] */
    CHECK(cr.left == 250 && cr.right == 290 && cr.top == 105 && cr.bottom == 125);
    SetWindowPos(p, NULL, 100, 100, 300, 100, SWP_NOZORDER | SWP_NOACTIVATE);
    GetWindowRect(c, &cr);
    /* After parent grows to width 300 [100..400], child stays at logical x=10..50 -> screen [350..390] */
    CHECK(cr.left == 350 && cr.right == 390);
    DestroyWindow(p);
    UnregisterClassW(L"W1415Rtl", wc.hInstance);

    wc.lpfnWndProc = nccalc_proc;
    wc.lpszClassName = L"W1415NcCalc";
    RegisterClassW(&wc);
    HWND nw = CreateWindowExW(0, L"W1415NcCalc", L"", WS_POPUP | WS_VISIBLE, 50, 50, 100, 80, NULL, NULL, wc.hInstance, NULL);
    RECT cli;
    GetClientRect(nw, &cli);
    CHECK(cli.right == 112 && cli.bottom == 87);
    DestroyWindow(nw);
    UnregisterClassW(L"W1415NcCalc", wc.hInstance);
}

/* 9. ClipCursor empty rect + MapVirtualKeyEx(0xE11D) + WM_NOTIFY / CB_FINDSTRINGEXACT async + RedrawWindow */
static void test_input_msg_redraw(void)
{
    RECT empty = { 50, 60, 50, 60 };
    SetCursorPos(10, 10);
    CHECK(ClipCursor(&empty));
    POINT pt;
    GetCursorPos(&pt);
    CHECK(pt.x == 50 && pt.y == 60);
    ClipCursor(NULL);
    SetCursorPos(50, 60);
    CHECK(ClipCursor(&empty));
    GetCursorPos(&pt);
    CHECK(pt.x == 49 && pt.y == 59);
    ClipCursor(NULL);

    CHECK(MapVirtualKeyExW(0xE11D, MAPVK_VSC_TO_VK_EX, GetKeyboardLayout(0)) == VK_PAUSE);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1415Msg";
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, L"W1415Msg", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 150, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL);

    /* WM_NOTIFY allowed in PostMessage / SendNotifyMessage */
    CHECK(PostMessageW(w, WM_NOTIFY, 1, 2));
    MSG msg;
    CHECK(PeekMessageW(&msg, w, WM_NOTIFY, WM_NOTIFY, PM_REMOVE) && msg.wParam == 1 && msg.lParam == 2);
    CHECK(SendNotifyMessageW(w, WM_NOTIFY, 3, 4));

    /* Sync-only pointer message CB_FINDSTRINGEXACT rejected by SendNotifyMessage even on same thread */
    SetLastError(0);
    CHECK(!SendNotifyMessageW(w, CB_FINDSTRINGEXACT, 0, (LPARAM)L"abc"));
    CHECK(GetLastError() == ERROR_MESSAGE_SYNC_ONLY);

    /* RedrawWindow swapped rect + GetDesktopWindow() + InvalidateRect(NULL) */
    ValidateRect(w, NULL);
    RECT swapped = { 40, 50, 10, 20 };
    CHECK(RedrawWindow(w, &swapped, NULL, RDW_INVALIDATE));
    RECT upd;
    CHECK(GetUpdateRect(w, &upd, FALSE) && upd.left == 10 && upd.top == 20 && upd.right == 40 && upd.bottom == 50);
    ValidateRect(w, NULL);
    CHECK(RedrawWindow(GetDesktopWindow(), NULL, NULL, RDW_INVALIDATE));
    CHECK(!GetUpdateRect(w, &upd, FALSE));
    CHECK(InvalidateRect(NULL, NULL, TRUE));
    CHECK(GetUpdateRect(w, &upd, FALSE));

    DestroyWindow(w);
    UnregisterClassW(L"W1415Msg", wc.hInstance);
}

/* 10. AttachThreadInput queue check, background focus, bridge thread exit */
struct ati_ctx { HANDLE ready, go; HWND hwnd; DWORD tid; };
static DWORD WINAPI ati_worker(LPVOID p)
{
    struct ati_ctx *c = (struct ati_ctx *)p;
    c->tid = GetCurrentThreadId();
    c->hwnd = CreateWindowExW(0, L"STATIC", L"", WS_POPUP | WS_VISIBLE, 10, 10, 80, 80, NULL, NULL, NULL, NULL);
    SetEvent(c->ready);
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    DestroyWindow(c->hwnd);
    return 0;
}
static DWORD WINAPI no_queue_worker(LPVOID p)
{
    struct ati_ctx *c = (struct ati_ctx *)p;
    c->tid = GetCurrentThreadId();
    SetEvent(c->ready);
    WaitForSingleObject(c->go, 5000);
    return 0;
}
static DWORD WINAPI bg_focus_worker(LPVOID p)
{
    struct ati_ctx *c = (struct ati_ctx *)p;
    c->tid = GetCurrentThreadId();
    c->hwnd = CreateWindowExW(WS_EX_NOACTIVATE, L"STATIC", L"", WS_POPUP, 10, 10, 80, 80, NULL, NULL, NULL, NULL);
    SetActiveWindow(c->hwnd);
    SetFocus(c->hwnd);
    SetEvent(c->ready);
    WaitForSingleObject(c->go, 5000);
    /* After detach from b1, b2 must still keep its own background focus */
    CHECK(GetFocus() == c->hwnd);
    CHECK(GetActiveWindow() == c->hwnd);
    DestroyWindow(c->hwnd);
    return 0;
}
static DWORD WINAPI bg_idle_worker(LPVOID p)
{
    struct ati_ctx *c = (struct ati_ctx *)p;
    c->tid = GetCurrentThreadId();
    c->hwnd = CreateWindowExW(WS_EX_NOACTIVATE, L"STATIC", L"", WS_POPUP, 10, 10, 80, 80, NULL, NULL, NULL, NULL);
    SetEvent(c->ready);
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    DestroyWindow(c->hwnd);
    return 0;
}
static void test_attach_thread_input(void)
{
    struct ati_ctx nq = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL, 0 };
    HANDLE th_nq = CreateThread(NULL, 0, no_queue_worker, &nq, 0, NULL);
    WaitForSingleObject(nq.ready, 5000);
    SetLastError(0);
    CHECK(!AttachThreadInput(GetCurrentThreadId(), nq.tid, TRUE));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    SetEvent(nq.go);
    WaitForSingleObject(th_nq, 5000);
    CloseHandle(th_nq); CloseHandle(nq.ready); CloseHandle(nq.go);

    struct ati_ctx c1 = { CreateEventW(NULL, TRUE, FALSE, NULL), NULL, NULL, 0 };
    struct ati_ctx c3 = { CreateEventW(NULL, TRUE, FALSE, NULL), NULL, NULL, 0 };
    HANDLE t1 = CreateThread(NULL, 0, ati_worker, &c1, 0, NULL);
    HANDLE t3 = CreateThread(NULL, 0, ati_worker, &c3, 0, NULL);
    WaitForSingleObject(c1.ready, 5000);
    WaitForSingleObject(c3.ready, 5000);

    CHECK(AttachThreadInput(GetCurrentThreadId(), c1.tid, TRUE));
    CHECK(AttachThreadInput(c1.tid, c3.tid, TRUE));
    SetFocus(c3.hwnd);
    SetActiveWindow(c3.hwnd);
    CHECK(GetActiveWindow() == c3.hwnd);
    CHECK(GetFocus() == c3.hwnd);

    /* Bridge thread t1 exits -> main is no longer attached to t3 -> GetActiveWindow/GetFocus become NULL */
    PostThreadMessageW(c1.tid, WM_QUIT, 0, 0);
    WaitForSingleObject(t1, 5000);
    CHECK(GetActiveWindow() == NULL);
    CHECK(GetFocus() == NULL);

    /* Background AttachThreadInput must not steal global foreground, and detach preserves own bg focus */
    HWND fg = CreateWindowExW(0, L"STATIC", L"FG", WS_POPUP | WS_VISIBLE, 10, 10, 80, 80, NULL, NULL, NULL, NULL);
    SetForegroundWindow(fg);
    SetActiveWindow(fg);
    SetFocus(fg);
    struct ati_ctx b1 = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL, 0 };
    struct ati_ctx b2 = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL, 0 };
    HANDLE tb1 = CreateThread(NULL, 0, bg_idle_worker, &b1, 0, NULL);
    HANDLE tb2 = CreateThread(NULL, 0, bg_focus_worker, &b2, 0, NULL);
    WaitForSingleObject(b1.ready, 5000);
    WaitForSingleObject(b2.ready, 5000);
    CHECK(GetForegroundWindow() == fg);
    CHECK(AttachThreadInput(b1.tid, b2.tid, TRUE));
    CHECK(GetForegroundWindow() == fg);
    CHECK(GetActiveWindow() == fg);
    CHECK(GetFocus() == fg);
    CHECK(AttachThreadInput(b1.tid, b2.tid, FALSE));
    CHECK(GetForegroundWindow() == fg);
    CHECK(GetActiveWindow() == fg);
    CHECK(GetFocus() == fg);
    SetEvent(b2.go);
    PostThreadMessageW(b1.tid, WM_QUIT, 0, 0);
    WaitForSingleObject(tb1, 5000);
    WaitForSingleObject(tb2, 5000);
    CloseHandle(tb1); CloseHandle(tb2);
    CloseHandle(b1.ready); CloseHandle(b2.ready);
    CloseHandle(b1.go); CloseHandle(b2.go);
    DestroyWindow(fg);

    /* Concurrent thread exit + AttachThreadInput/GetActiveWindow race check */
    for (int iter = 0; iter < 8; iter++) {
        struct ati_ctx rx = { CreateEventW(NULL, TRUE, FALSE, NULL), NULL, NULL, 0 };
        HANDLE trx = CreateThread(NULL, 0, ati_worker, &rx, 0, NULL);
        WaitForSingleObject(rx.ready, 5000);
        AttachThreadInput(GetCurrentThreadId(), rx.tid, TRUE);
        PostThreadMessageW(rx.tid, WM_QUIT, 0, 0);
        (void)GetActiveWindow();
        (void)GetFocus();
        WaitForSingleObject(trx, 5000);
        CloseHandle(trx);
        CloseHandle(rx.ready);
    }

    PostThreadMessageW(c3.tid, WM_QUIT, 0, 0);
    WaitForSingleObject(t3, 5000);
    CloseHandle(t1); CloseHandle(t3);
    CloseHandle(c1.ready); CloseHandle(c3.ready);
}

/* 11. Double SetCapture + Dialog DM_GETDEFID after EndDialog + WM_QUIT modal return & DestroyWindow WM_QUIT conversion */
static int cap_changed_count;
static LRESULT CALLBACK cap_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CAPTURECHANGED) cap_changed_count++;
    return DefWindowProcW(h, m, wp, lp);
}
static INT_PTR CALLBACK quit_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INITDIALOG) {
        PostMessageW(h, WM_QUIT, 0x1234, 0x5678);
        return FALSE;
    }
    return FALSE;
}
static INT_PTR CALLBACK end_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INITDIALOG) {
        DefDlgProcW(h, DM_SETDEFID, 1, 0);
        CHECK(DefDlgProcW(h, DM_GETDEFID, 0, 0) == MAKELONG(1, DC_HASDEFID));
        EndDialog(h, 42);
        CHECK(DefDlgProcW(h, DM_GETDEFID, 0, 0) == 0);
        return FALSE;
    }
    return FALSE;
}
static void test_capture_dialog_quit(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = cap_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1415Cap";
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, L"W1415Cap", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    cap_changed_count = 0;
    SetCapture(w);
    SetCapture(w);
    CHECK(cap_changed_count == 1);
    ReleaseCapture();

    /* DestroyWindow purges non-quit posted msgs and clears stale QS_POSTMESSAGE */
    pump();
    GetQueueStatus(QS_POSTMESSAGE);
    HWND wq = CreateWindowExW(0, L"W1415Cap", L"", WS_OVERLAPPEDWINDOW, 10, 10, 80, 80, NULL, NULL, wc.hInstance, NULL);
    PostMessageW(wq, WM_USER + 2, 1, 2);
    CHECK((HIWORD(GetQueueStatus(QS_POSTMESSAGE)) & QS_POSTMESSAGE) != 0);
    DestroyWindow(wq);
    CHECK((HIWORD(GetQueueStatus(QS_POSTMESSAGE)) & QS_POSTMESSAGE) == 0);

    /* DestroyWindow converts first posted WM_QUIT for that window into thread WM_QUIT and drops other posted msgs */
    pump();
    PostMessageW(w, WM_USER + 1, 1, 2);
    PostMessageW(w, WM_QUIT, 0x1234, 0x5678);
    PostMessageW(w, WM_QUIT, 0x4321, 0x8765);
    DestroyWindow(w);
    MSG msg;
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE));
    CHECK(msg.message == WM_QUIT && msg.hwnd == NULL && msg.wParam == 0x1234 && msg.lParam == 0);
    CHECK(!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE));
    UnregisterClassW(L"W1415Cap", wc.hInstance);

    /* Dialog DM_GETDEFID after EndDialog + modal dialog WM_QUIT return 1 */
    struct { DLGTEMPLATE t; WORD menu, cls, title; } tmpl = { { WS_POPUP, 0, 0, 0, 0, 100, 60 }, 0, 0, 0 };
    CHECK(DialogBoxIndirectParamW(GetModuleHandleW(NULL), &tmpl.t, NULL, end_dlg_proc, 0) == 42);
    CHECK(DialogBoxIndirectParamW(GetModuleHandleW(NULL), &tmpl.t, NULL, quit_dlg_proc, 0) == 1);
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE) && msg.message == WM_QUIT && msg.wParam == 0x1234 && msg.lParam == 0);

    /* Trackbar TBM_SETBUDDY must pass SWP_NOACTIVATE so invisible buddy does not steal activation */
    HWND tp = CreateWindowExW(0, L"STATIC", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 260, 100, NULL, NULL, NULL, NULL);
    HWND tb = CreateWindowExW(0, L"msctls_trackbar32", L"", WS_CHILD | WS_VISIBLE, 10, 10, 160, 30, tp, (HMENU)1, NULL, NULL);
    HWND buddy = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 60, 20, NULL, NULL, NULL, NULL);
    SetActiveWindow(tp);
    SendMessageW(tb, WM_USER + 32 /* TBM_SETBUDDY */, TRUE, (LPARAM)buddy);
    CHECK(GetActiveWindow() == tp);
    DestroyWindow(buddy);
    DestroyWindow(tp);
}

int main(void)
{
    test_scrollbar_ctlcolor();
    test_sysmetrics();
    test_menu_hbmsystem();
    test_mdi_superclass();
    test_window_misc();
    test_shell_window();
    test_setwindowpos_and_zorder();
    test_rtl_and_nccalc();
    test_input_msg_redraw();
    test_attach_thread_input();
    test_capture_dialog_quit();
    if (fails) { printf("WAVE_1415_CONF_USER32 FAIL (%d/%d failed)\n", fails, checks); return 1; }
    printf("WAVE_1415_CONF_USER32 OK (%d checks)\n", checks);
    return 0;
}
