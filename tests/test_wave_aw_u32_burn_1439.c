/*
 * Wave AW 1439: user32:win, user32:msg, user32:input, user32:menu & comctl32 Win11 parity regressions.
 * Pins:
 *  1. ImmDisableIME(0) suppresses WM_IME_SETCONTEXT for both old_focus and new_focus.
 *  2. DrawMenuBar(child) is a no-op (returns TRUE, zero WM_WINDOWPOSCHANGING/WM_NCCALCSIZE).
 *  3. TrackPopupMenu: HCBT_CREATEWND before WM_ENTERMENULOOP, GUI_INMENUMODE during WM_CAPTURECHANGED, owner Z order kept,
 *     EVENT_SYSTEM_CAPTUREEND + WM_CAPTURECHANGED on exit, and empty popup cleanup.
 *  4. MNS_NOTIFYBYPOS root-only inheritance (WM_MENUCOMMAND vs WM_COMMAND) + non-popup bar item Alt+key
 *     + SC_KEYMENU system-menu WM_MENUCHAR on menu-less WS_SYSMENU window.
 *  5. TranslateAccelerator: !FVIRTKEY !FALT ignores WM_SYSCHAR; FALT|FVIRTKEY id < 0xF000 sends WM_COMMAND.
 *  6. Non-client HTSYSMENU on WS_CHILD|WS_CAPTION|WS_SYSMENU + DefWindowProc(WM_NCRBUTTONDOWN, HTCAPTION)
 *     uses internal hit-test and sends WM_CONTEXTMENU even if WndProc overrides WM_NCHITTEST -> HTCLIENT.
 *  7. TrackMouseEvent: TME_HOVER via WM_SYSTIMER TIMERPROC (no WndProc WM_SYSTIMER) -> WM_MOUSEHOVER;
 *     out-of-window TME_LEAVE posts WM_MOUSELEAVE without clobbering an existing active track.
 *  8. ReleaseCapture sends zero synchronous WM_NCHITTEST while queueing WM_MOUSEMOVE; MoveWindow under
 *     cursor queues WM_MOUSEMOVE (suppressed by RIDEV_NOLEGACY); PM_NOREMOVE keeps WM_MOUSEMOVE coalescing
 *     while blocking RIDEV_NOLEGACY drop; hidden/shown window re-targeting + captured CS_DBLCLKS; DragDetect.
 *  9. WINEVENT_OUTOFCONTEXT on own thread is async; cross-thread NotifyWinEvent reports target hwnd's TID;
 *     HCBT_KEYSKIPPED depth == 1 while captured WH_MOUSE and disabled WM_SETCURSOR recurse cleanly.
 * 10. AttachThreadInput cross-thread SetActiveWindow/SetFocus propagation + detach cleanup; parentless
 *     WS_CHILD SetFocus fires HCBT_SETFOCUS before ERROR_INVALID_PARAMETER; active minimized SW_RESTORE
 *     sends WM_NCACTIVATE + SWP 0x8120 without duplicate HCBT_ACTIVATE; SS_ETCHEDHORZ NC-only paint count.
 * 11. Review: hover timer of a destroyed window keeps LastError, TME_CANCEL leaves no hover; eaten input dropped
 *     once; hidden-window click forwarded cross-thread on PM_NOREMOVE; #32768 destroyed in WM_INITMENU;
 *     a moved message-only window queues no WM_MOUSEMOVE.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <imm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void pump_all(void)
{
    MSG m;
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
}

/* ---- 1. ImmDisableIME(0) suppresses WM_IME_SETCONTEXT for both old & new focus ---- */
static int g_ime_setctx_cnt;
static LRESULT CALLBACK ime_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_IME_SETCONTEXT) g_ime_setctx_cnt++;
    return DefWindowProcA(h, m, wp, lp);
}
static void test_imm_disable_focus(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = ime_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WawImeCls";
    RegisterClassA(&wc);

    HWND p = CreateWindowExA(0, "WawImeCls", "p", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             10, 10, 120, 80, NULL, NULL, wc.hInstance, NULL);
    HWND c1 = CreateWindowExA(0, "WawImeCls", "c1", WS_CHILD | WS_VISIBLE,
                              0, 0, 40, 40, p, NULL, wc.hInstance, NULL);
    HWND c2 = CreateWindowExA(0, "WawImeCls", "c2", WS_CHILD | WS_VISIBLE,
                              50, 0, 40, 40, p, NULL, wc.hInstance, NULL);
    CHECK(p && c1 && c2, "ime windows created");
    SetFocus(c1);
    ImmDisableIME(0);
    g_ime_setctx_cnt = 0;
    SetFocus(c2);
    SetFocus(c1);
    SetFocus(NULL);
    CHECK(g_ime_setctx_cnt == 0, "ImmDisableIME(0) must suppress WM_IME_SETCONTEXT (got %d)", g_ime_setctx_cnt);
    DestroyWindow(p);
}

/* ---- 2, 3, 4. DrawMenuBar(child), TrackPopupMenu order/GUI_INMENUMODE, MNS_NOTIFYBYPOS, SC_KEYMENU ---- */
static int g_child_swp_cnt;
static LRESULT CALLBACK child_dmb_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WINDOWPOSCHANGING || m == WM_NCCALCSIZE) g_child_swp_cnt++;
    return DefWindowProcA(h, m, wp, lp);
}
static void test_draw_menu_bar_child(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = child_dmb_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WawDmbChild";
    RegisterClassA(&wc);
    HWND p = CreateWindowExA(0, "STATIC", "p", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             10, 10, 120, 80, NULL, NULL, wc.hInstance, NULL);
    HWND c = CreateWindowExA(0, "WawDmbChild", "c", WS_CHILD | WS_VISIBLE,
                             0, 0, 50, 50, p, (HMENU)101, wc.hInstance, NULL);
    g_child_swp_cnt = 0;
    BOOL r = DrawMenuBar(c);
    CHECK(r == TRUE, "DrawMenuBar(child) should return TRUE");
    CHECK(g_child_swp_cnt == 0, "DrawMenuBar(child) must not send SWP/NCCALCSIZE (got %d)", g_child_swp_cnt);
    DestroyWindow(p);
}

static int g_tpm_log[16], g_tpm_n;
static DWORD g_cap_gti_flags;
static int g_menu_cmd_msg;
static int g_menuchar_seen, g_enter_seen, g_exit_seen, g_capchg_seen;
static void tpm_push(int tag) { if (g_tpm_n < 16) g_tpm_log[g_tpm_n++] = tag; }
static LRESULT CALLBACK tpm_cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) tpm_push(1);
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK tpm_owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ENTERMENULOOP) { tpm_push(2); g_enter_seen++; }
    if (m == WM_INITMENU) tpm_push(3);
    if (m == WM_INITMENUPOPUP) tpm_push(4);
    if (m == WM_CAPTURECHANGED) {
        GUITHREADINFO gti = { sizeof(gti) };
        if (GetGUIThreadInfo(GetCurrentThreadId(), &gti)) g_cap_gti_flags = gti.flags;
        g_capchg_seen++;
    }
    if (m == WM_ENTERIDLE) PostMessageA(h, WM_CANCELMODE, 0, 0);
    if (m == WM_EXITMENULOOP) { tpm_push(5); g_exit_seen++; }
    if (m == WM_MENUCHAR) g_menuchar_seen++;
    if (m == WM_MENUCOMMAND || m == WM_COMMAND) g_menu_cmd_msg = (int)m;
    return DefWindowProcA(h, m, wp, lp);
}
static int z_index(HWND h)   /* position in the top-level Z order, -1: not found */
{
    int i = 0;
    for (HWND c = GetTopWindow(NULL); c; c = GetWindow(c, GW_HWNDNEXT), i++) if (c == h) return i;
    return -1;
}
static void test_menus_and_sysmenu(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = tpm_owner_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WawMenuOwner";
    RegisterClassA(&wc);

    HWND w = CreateWindowExA(0, "WawMenuOwner", "m", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             20, 20, 200, 150, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "menu owner created");

    /* TrackPopupMenu order: HCBT_CREATEWND before WM_ENTERMENULOOP + GUI_INMENUMODE in WM_CAPTURECHANGED */
    HMENU pm = CreatePopupMenu();
    AppendMenuA(pm, MF_STRING, 401, "Item1");
    HHOOK hk = SetWindowsHookExA(WH_CBT, tpm_cbt_proc, NULL, GetCurrentThreadId());
    SetCapture(w);
    g_tpm_n = 0; g_cap_gti_flags = 0; g_capchg_seen = 0;
    TrackPopupMenu(pm, 0, 50, 50, 0, w, NULL);
    UnhookWindowsHookEx(hk);
    CHECK(g_tpm_n >= 4 && g_tpm_log[0] == 1 && g_tpm_log[1] == 2,
          "TrackPopupMenu must fire HCBT_CREATEWND (1) before WM_ENTERMENULOOP (2), got [%d,%d]",
          g_tpm_n > 0 ? g_tpm_log[0] : 0, g_tpm_n > 1 ? g_tpm_log[1] : 0);
    CHECK((g_cap_gti_flags & GUI_INMENUMODE) != 0,
          "GUI_INMENUMODE must be set during WM_CAPTURECHANGED (flags=%#lx)", (unsigned long)g_cap_gti_flags);
    CHECK(g_capchg_seen >= 2, "WM_CAPTURECHANGED expected on both menu enter and exit (got %d)", g_capchg_seen);

    /* The popup menu goes topmost without raising its owner over another window (no owner Z-order change) */
    HWND o = CreateWindowExA(0, "WawMenuOwner", "o", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             40, 40, 200, 150, NULL, NULL, wc.hInstance, NULL);
    pump_all();
    CHECK(z_index(o) < z_index(w), "setup: o above w (o=%d w=%d)", z_index(o), z_index(w));
    TrackPopupMenu(pm, 0, 50, 50, 0, w, NULL);
    pump_all();
    CHECK(z_index(o) < z_index(w), "TrackPopupMenu must not raise its owner (o=%d w=%d)", z_index(o), z_index(w));
    DestroyWindow(o);
    DestroyMenu(pm);

    /* SC_KEYMENU on menu-less WS_SYSMENU window sends WM_ENTERMENULOOP -> WM_MENUCHAR -> WM_CAPTURECHANGED -> WM_EXITMENULOOP */
    g_enter_seen = g_exit_seen = g_menuchar_seen = g_capchg_seen = 0;
    SendMessageA(w, WM_SYSCOMMAND, SC_KEYMENU, 'n');
    CHECK(g_enter_seen == 1 && g_menuchar_seen == 1 && g_capchg_seen >= 1 && g_exit_seen == 1,
          "SC_KEYMENU sysmenu WM_MENUCHAR seq mismatch: enter=%d mc=%d cap=%d exit=%d",
          g_enter_seen, g_menuchar_seen, g_capchg_seen, g_exit_seen);

    /* MNS_NOTIFYBYPOS root-only inheritance + single non-popup top-level bar item Alt+Q */
    HMENU bar = CreateMenu();
    HMENU sub1 = CreatePopupMenu();
    HMENU sub2 = CreatePopupMenu();
    AppendMenuA(sub2, MF_STRING, 501, "&Leaf");
    AppendMenuA(sub1, MF_POPUP, (UINT_PTR)sub2, "&Sub");
    AppendMenuA(bar, MF_POPUP, (UINT_PTR)sub1, "&File");
    AppendMenuA(bar, MF_STRING, 502, "&Quick");
    SetMenu(w, bar);
    MENUINFO mi = { sizeof(mi), MIM_STYLE, MNS_NOTIFYBYPOS };
    SetMenuInfo(bar, &mi);
    SetForegroundWindow(w);
    SetFocus(w);
    pump_all();

    /* Alt+Q executes single top-level item immediately with WM_MENUCOMMAND */
    g_menu_cmd_msg = 0;
    SendMessageA(w, WM_SYSCOMMAND, SC_KEYMENU, 'q');
    pump_all();
    CHECK(g_menu_cmd_msg == WM_MENUCOMMAND, "MNS_NOTIFYBYPOS bar item expected WM_MENUCOMMAND, got %#x", g_menu_cmd_msg);

    /* Root style=0, middle submenu has MNS_NOTIFYBYPOS -> leaf item sends WM_COMMAND (not WM_MENUCOMMAND) */
    mi.dwStyle = 0;
    SetMenuInfo(bar, &mi);
    mi.dwStyle = MNS_NOTIFYBYPOS;
    SetMenuInfo(sub1, &mi);
    g_menu_cmd_msg = 0;
    keybd_event(VK_RIGHT, 0, 0, 0);
    keybd_event(VK_RIGHT, 0, KEYEVENTF_KEYUP, 0);
    keybd_event(VK_RETURN, 0, 0, 0);
    keybd_event(VK_RETURN, 0, KEYEVENTF_KEYUP, 0);
    SendMessageA(w, WM_SYSCOMMAND, SC_KEYMENU, 'f');
    pump_all();
    CHECK(g_menu_cmd_msg == WM_COMMAND, "sub-only MNS_NOTIFYBYPOS expected WM_COMMAND, got %#x", g_menu_cmd_msg);

    DestroyWindow(w);
}

/* ---- 5. TranslateAccelerator: !FVIRTKEY !FALT ignores WM_SYSCHAR; FALT|FVIRTKEY sends WM_COMMAND ---- */
static UINT g_accel_msg;
static WPARAM g_accel_wp;
static LRESULT CALLBACK accel_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COMMAND || m == WM_SYSCOMMAND) { g_accel_msg = m; g_accel_wp = wp; return 0; }
    return DefWindowProcA(h, m, wp, lp);
}
static void test_translate_accelerator(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = accel_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WawAccel";
    RegisterClassA(&wc);
    HWND w = CreateWindowExA(0, "WawAccel", "a", WS_OVERLAPPEDWINDOW, 0, 0, 80, 80, NULL, NULL, wc.hInstance, NULL);

    ACCEL ac1 = { 0, 'n', 1002 };
    HACCEL ha1 = CreateAcceleratorTableA(&ac1, 1);
    MSG m = { w, WM_SYSCHAR, 'n', 0x20000001, 0, { 0, 0 } };
    g_accel_msg = 0;
    CHECK(!TranslateAcceleratorA(w, ha1, &m), "plain char accel must not match WM_SYSCHAR");
    m.message = WM_CHAR;
    CHECK(TranslateAcceleratorA(w, ha1, &m) && g_accel_msg == WM_COMMAND && LOWORD(g_accel_wp) == 1002,
          "plain char accel must match WM_CHAR -> WM_COMMAND (msg=%#x wp=%#lx)", g_accel_msg, (unsigned long)g_accel_wp);
    DestroyAcceleratorTable(ha1);

    ACCEL ac2 = { FVIRTKEY | FALT, 'N', 1003 };
    HACCEL ha2 = CreateAcceleratorTableA(&ac2, 1);
    BYTE ks[256] = { 0 };
    GetKeyboardState(ks);
    ks[VK_MENU] = 0x80;
    SetKeyboardState(ks);
    MSG m2 = { w, WM_SYSKEYDOWN, 'N', 0x20000001, 0, { 0, 0 } };
    g_accel_msg = 0;
    CHECK(TranslateAcceleratorA(w, ha2, &m2) && g_accel_msg == WM_COMMAND && LOWORD(g_accel_wp) == 1003,
          "FALT|FVIRTKEY accel id<0xF000 must send WM_COMMAND (got msg=%#x wp=%#lx)", g_accel_msg, (unsigned long)g_accel_wp);
    ks[VK_MENU] = 0;
    SetKeyboardState(ks);
    DestroyAcceleratorTable(ha2);
    DestroyWindow(w);
}

/* ---- 6. Non-client HTSYSMENU + WM_NCRBUTTONDOWN -> WM_CONTEXTMENU ---- */
static int g_ncr_ctx;
static LRESULT CALLBACK ncr_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCHITTEST) return HTCLIENT;   /* override like msg.c MsgCheckProc */
    if (m == WM_CONTEXTMENU) { g_ncr_ctx++; return 0; }
    return DefWindowProcA(h, m, wp, lp);
}
static void test_nonclient_hittest_and_ncrbuttondown(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = ncr_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WawNcr";
    RegisterClassA(&wc);
    HWND p = CreateWindowExA(0, "WawNcr", "p", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             40, 40, 200, 160, NULL, NULL, wc.hInstance, NULL);
    HWND c = CreateWindowExA(0, "STATIC", "c", WS_CHILD | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                             0, 0, 120, 80, p, NULL, wc.hInstance, NULL);
    RECT cr;
    GetWindowRect(c, &cr);
    LRESULT ht = DefWindowProcA(c, WM_NCHITTEST, 0, MAKELPARAM(cr.left + 5, cr.top + 5));
    CHECK(ht == HTSYSMENU, "child WS_CAPTION|WS_SYSMENU top-left must hit HTSYSMENU (3), got %ld", (long)ht);

    RECT pr;
    GetWindowRect(p, &pr);
    int cx = (pr.left + pr.right) / 2;
    int cy = pr.top + GetSystemMetrics(SM_CYFRAME) + 1;
    SetCursorPos(cx, cy);
    pump_all();
    g_ncr_ctx = 0;
    mouse_event(MOUSEEVENTF_RIGHTUP, 0, 0, 0, 0);
    DefWindowProcA(p, WM_NCRBUTTONDOWN, HTCAPTION, MAKELPARAM(cx, cy));
    CHECK(g_ncr_ctx == 1, "WM_NCRBUTTONDOWN on caption must send WM_CONTEXTMENU (got %d)", g_ncr_ctx);
    DestroyWindow(p);
}

/* ---- 7. TrackMouseEvent: WM_SYSTIMER TIMERPROC -> WM_MOUSEHOVER + out-of-window TME_LEAVE ---- */
static int g_tme_systimer_wndproc, g_tme_hover, g_tme_leave;
static LRESULT CALLBACK tme_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == 0x0118 /* WM_SYSTIMER */) g_tme_systimer_wndproc++;
    if (m == WM_MOUSEHOVER) g_tme_hover++;
    if (m == WM_MOUSELEAVE) g_tme_leave++;
    return DefWindowProcA(h, m, wp, lp);
}
static void test_track_mouse_event(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = tme_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WawTme";
    RegisterClassA(&wc);
    HWND w1 = CreateWindowExA(0, "WawTme", "w1", WS_POPUP | WS_VISIBLE,
                              100, 100, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExA(0, "STATIC", "w2", WS_POPUP | WS_VISIBLE,
                              0, 0, 40, 40, NULL, NULL, wc.hInstance, NULL);
    SetCursorPos(150, 150);
    pump_all();

    /* TME_HOVER via WM_SYSTIMER TIMERPROC */
    g_tme_systimer_wndproc = g_tme_hover = 0;
    TRACKMOUSEEVENT tme = { sizeof(tme), TME_HOVER, w1, 30 };
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent(TME_HOVER) failed");
    int saw_systimer_msg = 0;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 1000 && !g_tme_hover) {
        MSG m;
        if (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {
            if (m.message == 0x0118) saw_systimer_msg++;
            DispatchMessageA(&m);
        } else Sleep(10);
    }
    CHECK(saw_systimer_msg >= 1, "TME_HOVER should deliver WM_SYSTIMER in message loop");
    CHECK(g_tme_systimer_wndproc == 0, "TME_HOVER WM_SYSTIMER must invoke TIMERPROC, not WndProc (got %d)", g_tme_systimer_wndproc);
    CHECK(g_tme_hover == 1, "TME_HOVER should post WM_MOUSEHOVER (got %d)", g_tme_hover);
    TRACKMOUSEEVENT q = { sizeof(q), TME_QUERY, NULL, 0 };
    TrackMouseEvent(&q);
    CHECK(q.dwFlags == 0, "TME_HOVER flag should clear after firing (got %#lx)", (unsigned long)q.dwFlags);

    /* Out-of-window TME_LEAVE on w2 must NOT disturb active TME_LEAVE on w1 */
    g_tme_leave = 0;
    tme.dwFlags = TME_LEAVE; tme.hwndTrack = w1;
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent(w1, TME_LEAVE) failed");
    tme.hwndTrack = w2;
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent(w2, TME_LEAVE) failed");
    SetCursorPos(500, 500);
    pump_all();
    CHECK(g_tme_leave == 1, "w1 must still get WM_MOUSELEAVE after out-of-window TME_LEAVE on w2 (got %d)", g_tme_leave);

    DestroyWindow(w2);
    DestroyWindow(w1);
}

/* ---- 8. ReleaseCapture no sync WM_NCHITTEST, MoveWindow WM_MOUSEMOVE, PM_NOREMOVE coalesce, DragDetect ---- */
static int g_rc_nchittest;
static LRESULT CALLBACK rc_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCHITTEST) g_rc_nchittest++;
    return DefWindowProcA(h, m, wp, lp);
}
static void test_mouse_capture_move_coalesce_drag(void)
{
    WNDCLASSA wc = { 0 };
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = rc_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WawMouse";
    RegisterClassA(&wc);
    HWND p = CreateWindowExA(0, "WawMouse", "p", WS_POPUP | WS_VISIBLE,
                             60, 60, 160, 160, NULL, NULL, wc.hInstance, NULL);
    HWND c = CreateWindowExA(0, "WawMouse", "c", WS_CHILD | WS_VISIBLE,
                             0, 0, 160, 160, p, NULL, wc.hInstance, NULL);
    SetCursorPos(120, 120);
    pump_all();

    /* ReleaseCapture must not send synchronous WM_NCHITTEST before returning */
    SetCapture(c);
    g_rc_nchittest = 0;
    CHECK(ReleaseCapture(), "ReleaseCapture failed");
    CHECK(g_rc_nchittest == 0, "ReleaseCapture must not send sync WM_NCHITTEST (got %d)", g_rc_nchittest);
    MSG m;
    CHECK(PeekMessageA(&m, NULL, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE), "ReleaseCapture should queue WM_MOUSEMOVE");

    /* MoveWindow under cursor queues WM_MOUSEMOVE */
    pump_all();
    MoveWindow(p, 65, 65, 160, 160, FALSE);
    CHECK(PeekMessageA(&m, NULL, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE), "MoveWindow under cursor should queue WM_MOUSEMOVE");

    /* PM_NOREMOVE keeps WM_MOUSEMOVE coalescing new coords/time while blocking RIDEV_NOLEGACY drop */
    pump_all();
    mouse_event(MOUSEEVENTF_MOVE, 2, 2, 0, 0);
    MSG m1 = { 0 }, m2 = { 0 };
    CHECK(PeekMessageA(&m1, NULL, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_NOREMOVE), "first PM_NOREMOVE WM_MOUSEMOVE");
    Sleep(30);
    mouse_event(MOUSEEVENTF_MOVE, 5, 5, 0, 0);
    CHECK(PeekMessageA(&m2, NULL, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_NOREMOVE), "second PM_NOREMOVE WM_MOUSEMOVE");
    CHECK(m2.pt.x != m1.pt.x || m2.pt.y != m1.pt.y,
          "PM_NOREMOVE must still coalesce subsequent mouse moves ((%ld,%ld) vs (%ld,%ld))",
          m1.pt.x, m1.pt.y, m2.pt.x, m2.pt.y);
    RAWINPUTDEVICE rid = { 1, 2, RIDEV_NOLEGACY, p };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)), "RegisterRawInputDevices(RIDEV_NOLEGACY) failed");
    CHECK(PeekMessageA(&m, NULL, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE),
          "already-peeked WM_MOUSEMOVE must survive RIDEV_NOLEGACY");
    rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL;
    RegisterRawInputDevices(&rid, 1, sizeof(rid));

    /* Captured CS_DBLCLKS converts 2nd click to WM_LBUTTONDBLCLK */
    pump_all();
    SetCapture(p);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    int saw_dbl = 0;
    while (PeekMessageA(&m, NULL, WM_MOUSEFIRST, WM_MOUSELAST, PM_REMOVE)) {
        if (m.message == WM_LBUTTONDBLCLK) saw_dbl++;
    }
    ReleaseCapture();
    CHECK(saw_dbl == 1, "captured CS_DBLCLKS window must receive WM_LBUTTONDBLCLK (got %d)", saw_dbl);

    /* DragDetect returns FALSE immediately when VK_LBUTTON is not down */
    POINT cur;
    GetCursorPos(&cur);
    PostMessageA(p, WM_MOUSEMOVE, 0, MAKELPARAM(50, 50));
    CHECK(!DragDetect(p, cur), "DragDetect with VK_LBUTTON up must return FALSE");
    pump_all();
    DestroyWindow(p);
}

/* ---- 9. WinEvents (OUTOFCONTEXT async, cross-thread idEventThread) & recursive hooks ---- */
static int g_wev_sync_hits, g_wev_async_hits;
static DWORD g_wev_reported_tid;
static void CALLBACK wev_in_cb(HWINEVENTHOOK h, DWORD ev, HWND hw, LONG obj, LONG ch, DWORD tid, DWORD t)
{
    (void)h; (void)hw; (void)obj; (void)ch; (void)t;
    if (ev == EVENT_OBJECT_SHOW) { g_wev_sync_hits++; g_wev_reported_tid = tid; }
}
static void CALLBACK wev_out_cb(HWINEVENTHOOK h, DWORD ev, HWND hw, LONG obj, LONG ch, DWORD tid, DWORD t)
{
    (void)h; (void)hw; (void)obj; (void)ch; (void)tid; (void)t;
    if (ev == EVENT_OBJECT_SHOW) g_wev_async_hits++;
}
static DWORD WINAPI wev_notifier_thread(void *arg)
{
    NotifyWinEvent(EVENT_OBJECT_SHOW, (HWND)arg, OBJID_CARET, 0);
    return 0;
}

static int g_kskip_depth, g_kskip_max;
static LRESULT CALLBACK kbd_eat_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0) return 1;
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK cbt_kskip_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_KEYSKIPPED) {
        g_kskip_depth++;
        if (g_kskip_depth > g_kskip_max) g_kskip_max = g_kskip_depth;
        if (g_kskip_depth < 5) {
            MSG m;
            PeekMessageA(&m, NULL, WM_KEYFIRST, WM_KEYLAST, PM_NOREMOVE);
        }
        g_kskip_depth--;
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static int g_mrec_depth, g_mrec_max;
static LRESULT CALLBACK mouse_rec_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && g_mrec_max <= 10) {
        g_mrec_depth++;
        if (g_mrec_depth > g_mrec_max) g_mrec_max = g_mrec_depth;
        MSG m;
        PeekMessageA(&m, NULL, 0, 0, PM_REMOVE);
        g_mrec_depth--;
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static void test_winevents_and_recursive_hooks(void)
{
    HWND w = CreateWindowExA(0, "STATIC", "wev", WS_POPUP | WS_VISIBLE,
                             10, 10, 80, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    pump_all();
    DWORD main_tid = GetCurrentThreadId();
    HWINEVENTHOOK h_in = SetWinEventHook(EVENT_OBJECT_SHOW, EVENT_OBJECT_SHOW, GetModuleHandleA(NULL),
                                         wev_in_cb, GetCurrentProcessId(), 0, WINEVENT_INCONTEXT);
    HWINEVENTHOOK h_out = SetWinEventHook(EVENT_OBJECT_SHOW, EVENT_OBJECT_SHOW, NULL,
                                          wev_out_cb, GetCurrentProcessId(), 0, WINEVENT_OUTOFCONTEXT);
    g_wev_sync_hits = g_wev_async_hits = 0;
    NotifyWinEvent(EVENT_OBJECT_SHOW, w, OBJID_CARET, 0);
    CHECK(g_wev_sync_hits == 1 && g_wev_async_hits == 0,
          "WINEVENT_OUTOFCONTEXT on own thread must be async (in=%d out=%d)", g_wev_sync_hits, g_wev_async_hits);
    MSG m;
    PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE);
    CHECK(g_wev_async_hits == 1, "WINEVENT_OUTOFCONTEXT must fire on PeekMessage (got %d)", g_wev_async_hits);

    /* Cross-thread NotifyWinEvent reports target HWND's TID */
    g_wev_reported_tid = 0;
    HANDLE th = CreateThread(NULL, 0, wev_notifier_thread, w, 0, NULL);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CHECK(g_wev_reported_tid == main_tid, "cross-thread NotifyWinEvent must report hwnd tid %lu (got %lu)",
          (unsigned long)main_tid, (unsigned long)g_wev_reported_tid);
    UnhookWinEvent(h_in);
    UnhookWinEvent(h_out);
    pump_all();

    /* HCBT_KEYSKIPPED must not recurse on PM_NOREMOVE */
    SetForegroundWindow(w);
    SetFocus(w);
    pump_all();
    HHOOK hk_k = SetWindowsHookExA(WH_KEYBOARD, kbd_eat_proc, NULL, main_tid);
    HHOOK hk_c = SetWindowsHookExA(WH_CBT, cbt_kskip_proc, NULL, main_tid);
    g_kskip_depth = g_kskip_max = 0;
    INPUT inp = { 0 };
    inp.type = INPUT_KEYBOARD; inp.ki.wVk = VK_F3;
    SendInput(1, &inp, sizeof(inp));
    while (PeekMessageA(&m, w, WM_KEYFIRST, WM_KEYLAST, PM_NOREMOVE)) DispatchMessageA(&m);
    UnhookWindowsHookEx(hk_c);
    UnhookWindowsHookEx(hk_k);
    CHECK(g_kskip_max == 1, "HCBT_KEYSKIPPED must not recurse (max=%d)", g_kskip_max);

    /* Captured WH_MOUSE must recurse > 10 */
    SetCapture(w);
    pump_all();
    HHOOK hk_m = SetWindowsHookExA(WH_MOUSE, mouse_rec_proc, NULL, main_tid);
    g_mrec_depth = g_mrec_max = 0;
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    pump_all();
    UnhookWindowsHookEx(hk_m);
    ReleaseCapture();
    CHECK(g_mrec_max > 10, "captured WH_MOUSE must recurse > 10 (got %d)", g_mrec_max);

    DestroyWindow(w);
}

/* ---- 10. AttachThreadInput active/focus, parentless child SetFocus, SW_RESTORE, SS_ETCHEDHORZ ---- */
struct att_ctx { HANDLE ready; HWND w; };
static DWORD WINAPI att_thread(void *arg)
{
    struct att_ctx *c = (struct att_ctx *)arg;
    c->w = CreateWindowExA(0, "STATIC", "att", WS_OVERLAPPEDWINDOW, 0, 0, 80, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetEvent(c->ready);
    MSG m;
    while (GetMessageA(&m, NULL, 0, 0)) DispatchMessageA(&m);
    DestroyWindow(c->w);
    return 0;
}
static int g_cbt_setfocus_cnt;
static LRESULT CALLBACK cbt_sf_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_SETFOCUS) g_cbt_setfocus_cnt++;
    return CallNextHookEx(NULL, code, wp, lp);
}
static int g_etched_ctlcolor;
static LRESULT CALLBACK etched_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CTLCOLORSTATIC) g_etched_ctlcolor++;
    return DefWindowProcA(h, m, wp, lp);
}
static void test_attach_focus_and_etched_static(void)
{
    /* Attached-queue SetActiveWindow / SetFocus propagation and detach clearing */
    struct att_ctx ctx = { CreateEventA(NULL, FALSE, FALSE, NULL), NULL };
    DWORD tid2 = 0;
    HANDLE th = CreateThread(NULL, 0, att_thread, &ctx, 0, &tid2);
    WaitForSingleObject(ctx.ready, 5000);
    CloseHandle(ctx.ready);

    HWND p = CreateWindowExA(0, "STATIC", "p", WS_OVERLAPPEDWINDOW, 0, 0, 80, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND c = CreateWindowExA(0, "STATIC", "c", WS_CHILD, 0, 0, 40, 40, p, NULL, GetModuleHandleA(NULL), NULL);
    SetFocus(p);
    CHECK(AttachThreadInput(GetCurrentThreadId(), tid2, TRUE), "AttachThreadInput(TRUE) failed");
    HWND old_f = SetFocus(ctx.w);
    CHECK(old_f == ctx.w && GetActiveWindow() == ctx.w && GetFocus() == ctx.w,
          "attached SetFocus(other) failed: old=%p act=%p foc=%p want=%p",
          (void *)old_f, (void *)GetActiveWindow(), (void *)GetFocus(), (void *)ctx.w);
    SetFocus(p);
    SetActiveWindow(ctx.w);
    CHECK(GetActiveWindow() == ctx.w && GetFocus() == ctx.w,
          "attached SetActiveWindow(other) must propagate active+focus (act=%p foc=%p want=%p)",
          (void *)GetActiveWindow(), (void *)GetFocus(), (void *)ctx.w);
    CHECK(AttachThreadInput(GetCurrentThreadId(), tid2, FALSE), "AttachThreadInput(FALSE) failed");
    CHECK(GetActiveWindow() == NULL && GetFocus() == NULL,
          "detach must clear foreign active/focus (act=%p foc=%p)",
          (void *)GetActiveWindow(), (void *)GetFocus());

    /* Parentless WS_CHILD SetFocus fires HCBT_SETFOCUS before ERROR_INVALID_PARAMETER */
    SetParent(c, GetDesktopWindow());
    HHOOK hk = SetWindowsHookExA(WH_CBT, cbt_sf_proc, NULL, GetCurrentThreadId());
    g_cbt_setfocus_cnt = 0;
    SetLastError(0xdeadbeef);
    HWND r = SetFocus(c);
    DWORD err = GetLastError();
    UnhookWindowsHookEx(hk);
    CHECK(r == NULL && err == ERROR_INVALID_PARAMETER && g_cbt_setfocus_cnt == 1,
          "parentless WS_CHILD SetFocus: r=%p err=%lu cbt=%d", (void *)r, (unsigned long)err, g_cbt_setfocus_cnt);

    PostThreadMessageA(tid2, WM_QUIT, 0, 0);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    DestroyWindow(c);
    DestroyWindow(p);

    /* SS_ETCHEDHORZ (zero client height): 1 WM_CTLCOLORSTATIC per parent update, 0 on self-invalidation */
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = etched_parent_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WawEtchedParent";
    RegisterClassA(&wc);
    HWND ep = CreateWindowExA(0, "WawEtchedParent", "ep", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              20, 20, 140, 100, NULL, NULL, wc.hInstance, NULL);
    HWND es = CreateWindowExA(0, "STATIC", "", WS_CHILD | WS_VISIBLE | SS_ETCHEDHORZ,
                              5, 5, 100, 2, ep, NULL, wc.hInstance, NULL);
    pump_all();
    g_etched_ctlcolor = 0;
    RECT r1 = { 5, 5, 50, 20 };
    InvalidateRect(ep, NULL, FALSE); UpdateWindow(ep);
    InvalidateRect(ep, &r1, FALSE); UpdateWindow(ep);
    InvalidateRect(es, &r1, FALSE); UpdateWindow(es);
    InvalidateRect(es, NULL, FALSE); UpdateWindow(es);
    CHECK(g_etched_ctlcolor == 2, "SS_ETCHEDHORZ expected 2 WM_CTLCOLORSTATIC, got %d", g_etched_ctlcolor);
    DestroyWindow(ep);
}

/* ---- 11. Review fixes: hover timer without LastError clobber, eaten input dropped once, hidden-window
 *      cross-thread forward on PM_NOREMOVE, #32768 destroyed in WM_INITMENU, message-only SWP ---- */
static int g_eat_left;
static LRESULT CALLBACK eat_first_kbd(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && wp == VK_F7 && g_eat_left > 0) { g_eat_left--; return 1; }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK eat_first_mouse(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && wp == WM_LBUTTONDOWN && g_eat_left > 0) { g_eat_left--; return 1; }
    return CallNextHookEx(NULL, code, wp, lp);
}
static int count_removed(HWND h, UINT msg)
{
    int n = 0;
    MSG m;
    while (PeekMessageA(&m, h, msg, msg, PM_REMOVE)) n++;
    return n;
}
static HWND g_fwd_wnd;
static volatile LONG g_fwd_clicks;
static HANDLE g_fwd_ready, g_fwd_quit;
static LRESULT CALLBACK fwd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_LBUTTONDOWN) InterlockedIncrement(&g_fwd_clicks);
    return DefWindowProcA(h, m, wp, lp);
}
static DWORD WINAPI fwd_thread(void *arg)
{
    (void)arg;
    g_fwd_wnd = CreateWindowExA(0, "WawFwd", "b", WS_POPUP | WS_VISIBLE, 300, 300, 100, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetEvent(g_fwd_ready);
    while (MsgWaitForMultipleObjects(1, &g_fwd_quit, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
        MSG m;
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    }
    DestroyWindow(g_fwd_wnd);
    return 0;
}
static int g_im_exit;
static LRESULT CALLBACK initmenu_destroy_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INITMENU) { HWND pw = FindWindowA("#32768", NULL); if (pw) DestroyWindow(pw); }
    if (m == WM_ENTERIDLE) PostMessageA(h, WM_CANCELMODE, 0, 0);
    if (m == WM_EXITMENULOOP) g_im_exit++;
    return DefWindowProcA(h, m, wp, lp);
}
static void test_review_fixes(void)
{
    HINSTANCE inst = GetModuleHandleA(NULL);
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA; wc.hInstance = inst; wc.lpszClassName = "WawPlain";
    RegisterClassA(&wc);
    wc.lpfnWndProc = fwd_proc; wc.lpszClassName = "WawFwd";
    RegisterClassA(&wc);
    wc.lpfnWndProc = initmenu_destroy_proc; wc.lpszClassName = "WawInitMenu";
    RegisterClassA(&wc);

    /* #1: the hover timer of a destroyed window: a cursor move keeps the caller's LastError; a cancel leaves no hover */
    HWND w = CreateWindowExA(0, "WawPlain", "t", WS_POPUP | WS_VISIBLE, 100, 100, 100, 100, NULL, NULL, inst, NULL);
    SetCursorPos(150, 150);
    pump_all();
    TRACKMOUSEEVENT tme = { sizeof(tme), TME_HOVER, w, 5000 };
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent(TME_HOVER) failed");
    DestroyWindow(w);
    SetLastError(0x12345);
    SetCursorPos(160, 160);
    CHECK(GetLastError() == 0x12345, "cursor move after destroying a hover-tracked window clobbered LastError (%lu)", GetLastError());
    w = CreateWindowExA(0, "WawPlain", "t", WS_POPUP | WS_VISIBLE, 100, 100, 100, 100, NULL, NULL, inst, NULL);
    pump_all();
    tme.hwndTrack = w; tme.dwHoverTime = 20;
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent(TME_HOVER) failed");
    tme.dwFlags = TME_HOVER | TME_CANCEL;
    CHECK(TrackMouseEvent(&tme), "TrackMouseEvent(TME_CANCEL) failed");
    Sleep(80);
    MSG m;
    int hov = 0, systimer = 0;
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) { hov += m.message == WM_MOUSEHOVER; systimer += m.message == 0x0118; DispatchMessageA(&m); }
    CHECK(hov == 0 && systimer == 0, "TME_CANCEL left a hover timer (WM_MOUSEHOVER %d, WM_SYSTIMER %d)", hov, systimer);

    /* #2: eaten input is dropped once: of two identical events the hook eats the first, the second arrives */
    SetForegroundWindow(w); SetFocus(w);
    pump_all();
    HHOOK hk = SetWindowsHookExA(WH_KEYBOARD, eat_first_kbd, NULL, GetCurrentThreadId());
    INPUT in[2] = { { INPUT_KEYBOARD }, { INPUT_KEYBOARD } };
    in[0].ki.wVk = in[1].ki.wVk = VK_F7;
    in[0].ki.dwFlags = in[1].ki.dwFlags = KEYEVENTF_KEYUP;   /* identical messages (a second key down has the previous-state bit) */
    for (int noremove = 0; noremove < 2; noremove++) {
        g_eat_left = 1;
        SendInput(2, in, sizeof(INPUT));
        if (noremove) PeekMessageA(&m, w, WM_KEYUP, WM_KEYUP, PM_NOREMOVE);
        int n = count_removed(w, WM_KEYUP);
        CHECK(g_eat_left == 0 && n == 1, "WH_KEYBOARD ate one of two identical WM_KEYUPs (%s): %d delivered", noremove ? "PM_NOREMOVE" : "PM_REMOVE", n);
    }
    UnhookWindowsHookEx(hk);
    hk = SetWindowsHookExA(WH_MOUSE, eat_first_mouse, NULL, GetCurrentThreadId());
    INPUT mi[2] = { { INPUT_MOUSE }, { INPUT_MOUSE } };
    mi[0].mi.dwFlags = mi[1].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
    for (int noremove = 0; noremove < 2; noremove++) {
        g_eat_left = 1;
        SendInput(2, mi, sizeof(INPUT));
        if (noremove) PeekMessageA(&m, w, WM_LBUTTONDOWN, WM_LBUTTONDOWN, PM_NOREMOVE);
        int n = count_removed(w, WM_LBUTTONDOWN);
        CHECK(g_eat_left == 0 && n == 1, "WH_MOUSE ate one of two identical clicks (%s): %d delivered", noremove ? "PM_NOREMOVE" : "PM_REMOVE", n);
        mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
        pump_all();
    }
    UnhookWindowsHookEx(hk);
    DestroyWindow(w);

    /* #3: input queued for a window hidden before PM_NOREMOVE goes to another thread's window under it */
    g_fwd_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_fwd_quit = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, fwd_thread, NULL, 0, NULL);
    WaitForSingleObject(g_fwd_ready, 5000);
    HWND a = CreateWindowExA(0, "WawPlain", "a", WS_POPUP | WS_VISIBLE, 300, 300, 100, 100, NULL, NULL, inst, NULL);
    SetCursorPos(350, 350);
    pump_all();
    g_fwd_clicks = 0;
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    ShowWindow(a, SW_HIDE);
    CHECK(!PeekMessageA(&m, NULL, WM_LBUTTONDOWN, WM_LBUTTONDOWN, PM_NOREMOVE), "hidden window still got the click");
    for (int i = 0; i < 100 && !g_fwd_clicks; i++) Sleep(10);
    CHECK(g_fwd_clicks == 1, "click for a hidden window not forwarded to the other thread's window under it (PM_NOREMOVE): %ld", g_fwd_clicks);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    SetEvent(g_fwd_quit);
    WaitForSingleObject(th, 5000);
    CloseHandle(th); CloseHandle(g_fwd_ready); CloseHandle(g_fwd_quit);
    DestroyWindow(a);
    pump_all();

    /* #4: the #32768 window destroyed in WM_INITMENU: TrackPopupMenu ends cleanly */
    HWND o = CreateWindowExA(0, "WawInitMenu", "o", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 200, 150, NULL, NULL, inst, NULL);
    HMENU pm = CreatePopupMenu();
    AppendMenuA(pm, MF_STRING, 601, "Item");
    g_im_exit = 0;
    CHECK(!TrackPopupMenu(pm, 0, 50, 50, 0, o, NULL), "TrackPopupMenu with its window destroyed must fail");
    CHECK(IsWindow(o) && GetCapture() == NULL && !FindWindowA("#32768", NULL) && g_im_exit == 1,
          "TrackPopupMenu did not end cleanly (capture %p, #32768 %p, WM_EXITMENULOOP %d)", (void *)GetCapture(), (void *)FindWindowA("#32768", NULL), g_im_exit);
    DestroyMenu(pm);
    DestroyWindow(o);

    /* #5: moving a WS_VISIBLE message-only window over the cursor queues no WM_MOUSEMOVE */
    HWND under = CreateWindowExA(0, "WawPlain", "u", WS_POPUP | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, inst, NULL);
    HWND mo = CreateWindowExA(0, "WawPlain", "mo", WS_VISIBLE, 0, 0, 100, 100, HWND_MESSAGE, NULL, inst, NULL);
    SetCursorPos(50, 50);
    pump_all();
    MoveWindow(mo, 10, 10, 100, 100, FALSE);
    CHECK(!PeekMessageA(&m, NULL, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE), "moving a message-only window queued WM_MOUSEMOVE to %p", (void *)m.hwnd);
    DestroyWindow(mo);
    DestroyWindow(under);
}

int main(void)
{
    test_imm_disable_focus();
    test_draw_menu_bar_child();
    test_menus_and_sysmenu();
    test_translate_accelerator();
    test_nonclient_hittest_and_ncrbuttondown();
    test_track_mouse_event();
    test_mouse_capture_move_coalesce_drag();
    test_winevents_and_recursive_hooks();
    test_attach_focus_and_etched_static();
    test_review_fixes();

    if (g_fails) {
        fprintf(stderr, "TEST_WAVE_AW_U32_BURN_1439 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_WAVE_AW_U32_BURN_1439 OK\n");
    return 0;
}
