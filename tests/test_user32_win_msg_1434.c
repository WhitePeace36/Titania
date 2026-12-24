/* Wave 1434: Win11 10.0.26100 Wine conformance regression test for user32:win and user32:msg. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. CreateWindowEx: WM_GETMINMAXINFO zero rect, raw CREATESTRUCT, int64 clamp ---- */
static RECT g_mmi_rect;
static int g_mmi_seen = 0;
static int g_cs_cx = 0, g_cs_cy = 0;
static int g_cancelmode_count = 0;
static int g_queryopen_veto = 0;
static int g_queryopen_seen = 0;
static int g_ctx_seen = 0;
static WPARAM g_ctx_wp = 0;
static int g_appcmd_seen = 0;
static LPARAM g_appcmd_lp = 0;
static int g_rgn_seq_mask = 0;
static UINT g_bcast_msg = 0;
static int g_bcast_seen = 0;
static int g_parentdc_paint = 0;
static int g_lbdblclk_seen = 0;
static int g_lb_ctlcolor = 0;
static int g_lb_drawitem = 0;
static int g_btn_hilite = 0;
static int g_btn_unhilite = 0;
static int g_btn_paint = 0;
static int g_btn_stylechanging = 0;
static int g_btn_down = 0, g_btn_up = 0;
static int g_clip_draw_seen = 0;
static WPARAM g_clip_draw_wp = 0;

static LRESULT CALLBACK probe_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (g_bcast_msg && m == g_bcast_msg) {
        g_bcast_seen++;
        return 0;
    }
    switch (m) {
    case WM_GETMINMAXINFO:
        if (!g_mmi_seen) {
            GetWindowRect(h, &g_mmi_rect);
            g_mmi_seen = 1;
        }
        break;
    case WM_NCCREATE: {
        const CREATESTRUCTW *cs = (const CREATESTRUCTW *)lp;
        g_cs_cx = cs->cx;
        g_cs_cy = cs->cy;
        break;
    }
    case WM_CANCELMODE:
        g_cancelmode_count++;
        break;
    case WM_QUERYOPEN:
        g_queryopen_seen++;
        if (g_queryopen_veto) return 0;
        break;
    case WM_CONTEXTMENU:
        g_ctx_seen++;
        g_ctx_wp = wp;
        return 0;
    case WM_APPCOMMAND:
        g_appcmd_seen++;
        g_appcmd_lp = lp;
        return 1;
    case WM_WINDOWPOSCHANGING:
        g_rgn_seq_mask |= 1;
        break;
    case WM_NCCALCSIZE:
        g_rgn_seq_mask |= 2;
        break;
    case WM_NCPAINT:
        g_rgn_seq_mask |= 4;
        break;
    case WM_WINDOWPOSCHANGED:
        g_rgn_seq_mask |= 8;
        break;
    case WM_CTLCOLORLISTBOX:
        g_lb_ctlcolor++;
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    case WM_DRAWITEM:
        g_lb_drawitem++;
        return TRUE;
    case WM_COMMAND:
        if (HIWORD(wp) == LBN_DBLCLK) g_lbdblclk_seen++;
        if (LOWORD(wp) == 301) {
            if (HIWORD(wp) == BN_HILITE) g_btn_hilite++;
            else if (HIWORD(wp) == BN_UNHILITE) g_btn_unhilite++;
            else if (HIWORD(wp) == BN_PAINT) g_btn_paint++;
        }
        break;
    case WM_DRAWCLIPBOARD:
        g_clip_draw_seen++;
        g_clip_draw_wp = wp;
        break;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK parentdc_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        g_parentdc_paint++;
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static WNDPROC g_orig_btn_proc = NULL;
static LRESULT CALLBACK btn_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_STYLECHANGING) g_btn_stylechanging++;
    if (m == WM_LBUTTONDOWN) g_btn_down++;
    if (m == WM_LBUTTONUP) g_btn_up++;
    return CallWindowProcW(g_orig_btn_proc, h, m, wp, lp);
}

static BOOL CALLBACK enum_empty_cb(HWND h, LPARAM lp)
{
    (void)h;
    (*(int *)lp)++;
    return TRUE;
}

static DWORD WINAPI empty_thread_proc(LPVOID arg)
{
    HANDLE ev = (HANDLE)arg;
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(ev);
    Sleep(300);
    return 0;
}

/* Modal dialog CBT hook check: owner disabled BEFORE HCBT_CREATEWND */
static HHOOK g_cbt_hook = NULL;
static HWND g_modal_owner = NULL;
static int g_cbt_owner_disabled_before_create = -1;

static LRESULT CALLBACK cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND && g_modal_owner && g_cbt_owner_disabled_before_create < 0) {
        g_cbt_owner_disabled_before_create = IsWindowEnabled(g_modal_owner) ? 0 : 1;
    }
    return CallNextHookEx(g_cbt_hook, code, wp, lp);
}

static INT_PTR CALLBACK modal_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (m == WM_INITDIALOG) {
        EndDialog(h, 42);
        return TRUE;
    }
    return FALSE;
}

static int g_edit_setsel_hi = 0;
static int g_dlg_btn_getdlgcode = 0;
static WNDPROC g_orig_edit_proc = NULL;
static WNDPROC g_orig_dlgbtn_proc = NULL;

static LRESULT CALLBACK edit_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == EM_SETSEL) g_edit_setsel_hi = (int)lp;
    return CallWindowProcW(g_orig_edit_proc, h, m, wp, lp);
}

static LRESULT CALLBACK dlgbtn_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETDLGCODE) g_dlg_btn_getdlgcode++;
    return CallWindowProcW(g_orig_dlgbtn_proc, h, m, wp, lp);
}

static void test_create_and_show(HINSTANCE inst)
{
    g_mmi_seen = 0;
    memset(&g_mmi_rect, 0x55, sizeof g_mmi_rect);
    g_cs_cx = g_cs_cy = 0;

    HWND w = CreateWindowExW(0, L"W1434Probe", L"main", WS_OVERLAPPEDWINDOW,
                             10, 20, 300, 200, NULL, NULL, inst, NULL);
    CHECK(w != NULL, "CreateWindowExW failed");
    CHECK(g_mmi_seen == 1, "WM_GETMINMAXINFO not received");
    CHECK(g_mmi_rect.left == 0 && g_mmi_rect.top == 0 && g_mmi_rect.right == 0 && g_mmi_rect.bottom == 0,
          "WM_GETMINMAXINFO rect not zero: %ld,%ld-%ld,%ld",
          g_mmi_rect.left, g_mmi_rect.top, g_mmi_rect.right, g_mmi_rect.bottom);
    CHECK(g_cs_cx == 300 && g_cs_cy == 200, "CREATESTRUCT size mismatch: %d,%d", g_cs_cx, g_cs_cy);

    /* Extreme overflow coordinates clamp without UB/wrap */
    HWND wo = CreateWindowExW(0, L"W1434Probe", L"ovf", WS_POPUP,
                              0x70000000, 0x70000000, 0x20000000, 0x20000000, NULL, NULL, inst, NULL);
    CHECK(wo != NULL, "overflow CreateWindowExW failed");
    RECT ro;
    GetWindowRect(wo, &ro);
    CHECK(ro.right >= ro.left && ro.bottom >= ro.top, "overflow rect wrapped: %ld..%ld", ro.left, ro.right);
    DestroyWindow(wo);

    /* ShowWindow range check & SW_FORCEMINIMIZE on hidden */
    CHECK(!ShowWindow(w, -1), "ShowWindow(-1) should fail");
    CHECK(!ShowWindow(w, 12), "ShowWindow(12) should fail");
    CHECK(!ShowWindow(w, SW_FORCEMINIMIZE), "SW_FORCEMINIMIZE on hidden should return FALSE");
    CHECK(!IsIconic(w), "SW_FORCEMINIMIZE on hidden should not minimize");

    /* Maximize -> minimize -> WM_QUERYOPEN veto -> restore back to maximized (WPF_RESTORETOMAXIMIZED) */
    ShowWindow(w, SW_SHOWMAXIMIZED);
    CHECK(IsZoomed(w), "should be maximized");
    ShowWindow(w, SW_MINIMIZE);
    CHECK(IsIconic(w), "should be minimized");

    WINDOWPLACEMENT wp;
    memset(&wp, 0, sizeof wp);
    wp.length = sizeof wp;
    CHECK(GetWindowPlacement(w, &wp), "GetWindowPlacement failed");
    CHECK((wp.flags & WPF_RESTORETOMAXIMIZED) != 0, "WPF_RESTORETOMAXIMIZED should be set");

    g_queryopen_veto = 1;
    g_queryopen_seen = 0;
    ShowWindow(w, SW_RESTORE);
    CHECK(g_queryopen_seen >= 1, "WM_QUERYOPEN not sent on restore");
    CHECK(IsIconic(w), "WM_QUERYOPEN returning 0 should veto restore");

    g_queryopen_veto = 0;
    ShowWindow(w, SW_RESTORE);
    CHECK(!IsIconic(w) && IsZoomed(w), "SW_RESTORE should restore to maximized");

    /* Minimized child windows: stacking without clash, no-resize, SetWindowPlacement reset */
    ShowWindow(w, SW_SHOWNORMAL);
    SetWindowPos(w, NULL, 10, 10, 500, 400, SWP_NOZORDER | SWP_NOACTIVATE);
    HWND c1 = CreateWindowExW(0, L"W1434Probe", L"c1", WS_CHILD | WS_VISIBLE | WS_CAPTION,
                              10, 10, 120, 80, w, NULL, inst, NULL);
    HWND c2 = CreateWindowExW(0, L"W1434Probe", L"c2", WS_CHILD | WS_VISIBLE | WS_CAPTION,
                              20, 20, 120, 80, w, NULL, inst, NULL);
    ShowWindow(c1, SW_MINIMIZE);
    ShowWindow(c2, SW_MINIMIZE);
    RECT r1, r2;
    GetWindowRect(c1, &r1);
    GetWindowRect(c2, &r2);
    CHECK(r1.left != r2.left || r1.top != r2.top, "minimized children clashed at %ld,%ld", r1.left, r1.top);

    /* Minimized child cannot be resized via SetWindowPos */
    int mw = r1.right - r1.left, mh = r1.bottom - r1.top;
    SetWindowPos(c1, NULL, 0, 0, mw + 50, mh + 50, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    RECT r1b;
    GetWindowRect(c1, &r1b);
    CHECK((r1b.right - r1b.left) == mw && (r1b.bottom - r1b.top) == mh,
          "minimized child resized from %dx%d to %ldx%ld", mw, mh, r1b.right - r1b.left, r1b.bottom - r1b.top);

    /* SetWindowPlacement on minimized child: set custom min pos then clear WPF_SETMINPOSITION */
    WINDOWPLACEMENT cwp;
    memset(&cwp, 0, sizeof cwp);
    cwp.length = sizeof cwp;
    GetWindowPlacement(c1, &cwp);
    cwp.flags = WPF_SETMINPOSITION;
    cwp.ptMinPosition.x = 200;
    cwp.ptMinPosition.y = 150;
    cwp.showCmd = SW_SHOWMINIMIZED;
    SetWindowPlacement(c1, &cwp);
    RECT cr_custom;
    GetWindowRect(c1, &cr_custom);
    POINT cpos = { cr_custom.left, cr_custom.top };
    ScreenToClient(w, &cpos);
    CHECK(cpos.x == 200 && cpos.y == 150, "custom min pos not applied: %ld,%ld", cpos.x, cpos.y);

    cwp.flags = 0;
    cwp.showCmd = SW_SHOWMINIMIZED;
    SetWindowPlacement(c1, &cwp);
    RECT cr_reset;
    GetWindowRect(c1, &cr_reset);
    POINT cpos2 = { cr_reset.left, cr_reset.top };
    ScreenToClient(w, &cpos2);
    CHECK(cpos2.x != 200 || cpos2.y != 150, "clearing WPF_SETMINPOSITION did not move minimized child back");

    /* SW_HIDE on focused child moves focus to parent */
    ShowWindow(c1, SW_SHOWNORMAL);
    SetFocus(c1);
    CHECK(GetFocus() == c1, "focus should be on c1");
    ShowWindow(c1, SW_HIDE);
    CHECK(GetFocus() == w, "SW_HIDE on focused child should move focus to parent");

    /* SetWindowLong(GWL_STYLE) preserves WS_MINIMIZE */
    ShowWindow(c2, SW_MINIMIZE);
    LONG st = GetWindowLongW(c2, GWL_STYLE);
    SetWindowLongW(c2, GWL_STYLE, st & ~WS_MINIMIZE);
    CHECK((GetWindowLongW(c2, GWL_STYLE) & WS_MINIMIZE) != 0, "SetWindowLong(GWL_STYLE) dropped WS_MINIMIZE");

    /* SetWindowLong(GWL_WNDPROC, 0) flips IsWindowUnicode */
    HWND ua = CreateWindowExA(0, "W1434ProbeA", "a", WS_POPUP, 0, 0, 50, 50, NULL, NULL, inst, NULL);
    CHECK(!IsWindowUnicode(ua), "ANSI window should not be Unicode");
    SetWindowLongPtrW(ua, GWLP_WNDPROC, 0);
    CHECK(IsWindowUnicode(ua), "SetWindowLongPtrW(GWLP_WNDPROC, 0) should flip IsWindowUnicode to TRUE");
    SetWindowLongPtrA(ua, GWLP_WNDPROC, 0);
    CHECK(!IsWindowUnicode(ua), "SetWindowLongPtrA(GWLP_WNDPROC, 0) should flip IsWindowUnicode to FALSE");
    DestroyWindow(ua);

    /* EnableWindow: WM_CANCELMODE even when already disabled; focus preserved on parent disable */
    SetFocus(c1);
    ShowWindow(c1, SW_SHOW);
    SetFocus(c1);
    g_cancelmode_count = 0;
    EnableWindow(c2, FALSE);
    CHECK(g_cancelmode_count == 1, "first EnableWindow(FALSE) should send WM_CANCELMODE");
    EnableWindow(c2, FALSE);
    CHECK(g_cancelmode_count == 2, "second EnableWindow(FALSE) should still send WM_CANCELMODE");
    EnableWindow(w, FALSE);
    CHECK(GetFocus() == c1, "disabling parent should not clear child focus");
    EnableWindow(w, TRUE);

    DestroyWindow(c1);
    DestroyWindow(c2);
    DestroyWindow(w);
}

static void test_geom_rgn_flash_find(HINSTANCE inst)
{
    HWND w = CreateWindowExW(0, L"W1434Probe", L"geom", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             20, 20, 200, 150, NULL, NULL, inst, NULL);
    CHECK(w != NULL, "geom window create failed");

    /* SetWindowPos rejects public 0x1800 flags */
    SetLastError(0);
    CHECK(!SetWindowPos(w, NULL, 0, 0, 0, 0, 0x1800 | SWP_NOMOVE | SWP_NOSIZE),
          "SetWindowPos(0x1800) should fail");
    CHECK(GetLastError() == ERROR_INVALID_FLAGS, "SetWindowPos(0x1800) err=%lu", GetLastError());

    /* SetWindowRgn sends WM_WINDOWPOSCHANGING -> WM_NCCALCSIZE -> WM_NCPAINT -> WM_WINDOWPOSCHANGED */
    g_rgn_seq_mask = 0;
    HRGN rgn = CreateRectRgn(0, 0, 100, 100);
    CHECK(SetWindowRgn(w, rgn, TRUE) != 0, "SetWindowRgn failed");
    CHECK((g_rgn_seq_mask & 0x0F) == 0x0F, "SetWindowRgn message mask=0x%x expected 0xf", g_rgn_seq_mask);

    /* ReleaseCapture posts WM_MOUSEMOVE to the window under the cursor (inside SetWindowRgn 0..100) */
    RECT wr;
    GetWindowRect(w, &wr);
    SetCursorPos(wr.left + 30, wr.top + 30);
    MSG msg;
    while (PeekMessageW(&msg, w, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    SetCapture(w);
    CHECK(ReleaseCapture(), "ReleaseCapture failed");
    CHECK(PeekMessageW(&msg, w, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE),
          "ReleaseCapture should post WM_MOUSEMOVE");

    /* FlashWindow(Ex): 0x8000 when the caption was on before the call, else 0. All sequences as recorded on Windows 11 26100
     * (run 3, sweep112 flash.*, x64 = x86): w active, then w inactive */
    static const struct { DWORD flags; UINT count; const char *on[2]; } seq[] = {   /* four calls, then FLASHW_STOP twice */
        { 0, 0, { "111111", "000000" } },  { 0, 3, { "101011", "010100" } },  { 1, 0, { "101011", "101010" } },
        { 1, 3, { "101011", "101010" } },  { 2, 0, { "101011", "010100" } },  { 2, 3, { "101011", "010100" } },
        { 3, 0, { "101011", "101010" } },  { 3, 3, { "101011", "101010" } },  { 4, 0, { "101011", "010100" } },
        { 4, 3, { "101011", "010100" } },  { 7, 0, { "101011", "101010" } },  { 7, 3, { "101011", "101010" } },
        { 12, 0, { "101011", "010100" } }, { 12, 3, { "101011", "010100" } }, { 15, 0, { "101011", "101000" } },
        { 15, 3, { "101011", "101000" } }, { 16, 0, { "000011", "000000" } }, { 16, 3, { "000011", "000000" } } };
    HWND other = NULL;
    for (int in = 0; in < 2; in++) {
        if (in) other = CreateWindowExW(0, L"W1434Probe", L"other", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 300, 0, 80, 80, NULL, NULL, inst, NULL);
        CHECK((GetActiveWindow() == w) == !in, "FlashWindow: wrong active window");
        for (size_t i = 0; i < sizeof seq / sizeof *seq; i++) {
            char got[7] = "";
            DWORD err = 0;
            for (int k = 0; k < 6; k++) {
                FLASHWINFO fi = { sizeof fi, w, k < 4 ? seq[i].flags : FLASHW_STOP, k < 4 ? seq[i].count : 0, 200 };
                SetLastError(0xdead);
                BOOL r = FlashWindowEx(&fi);
                if (!k) err = GetLastError();
                got[k] = r == 0x8000 ? '1' : r ? '?' : '0';
            }
            CHECK(!strcmp(got, seq[i].on[in]) && err == (seq[i].flags == 16 ? ERROR_INVALID_PARAMETER : 0xdead),
                  "FlashWindowEx flags %lu count %u inactive %d: %s, error %lu", (unsigned long)seq[i].flags, seq[i].count, in, got, (unsigned long)err);
        }
        for (int i = 0; i < 8; i++) {   /* the bits of i: three bInvert arguments */
            BOOL f0 = FlashWindow(w, i >> 2), f1 = FlashWindow(w, i >> 1 & 1), f2 = FlashWindow(w, i & 1);
            BOOL first = !in || i >> 2;
            CHECK(f0 == (first ? 0x8000 : 0) && f1 == (first ? 0 : 0x8000) && f2 == 0, "FlashWindow inverts %d inactive %d: %d,%d,%d", i, in, f0, f1, f2);
        }
    }
    /* a change of the active window does not end it (flash.sequence.inactive.invert_then_activate) */
    BOOL f0 = FlashWindow(w, TRUE);
    SetActiveWindow(w);
    BOOL f1 = FlashWindow(w, TRUE), f2 = FlashWindow(w, FALSE);
    CHECK(f0 == 0x8000 && f1 == 0 && f2 == 0, "FlashWindow over an activation: %d,%d,%d", f0, f1, f2);
    DestroyWindow(other);

    /* GetLastActivePopup recursive owner chain */
    HWND o1 = CreateWindowExW(0, L"W1434Probe", L"o1", WS_POPUP | WS_VISIBLE, 0, 0, 80, 80, w, NULL, inst, NULL);
    HWND o2 = CreateWindowExW(0, L"W1434Probe", L"o2", WS_POPUP | WS_VISIBLE, 0, 0, 80, 80, o1, NULL, inst, NULL);
    SetActiveWindow(o2);
    CHECK(GetLastActivePopup(w) == o2, "GetLastActivePopup should walk nested owners");
    DestroyWindow(o2);
    DestroyWindow(o1);

    /* IsWindowVisible on reparented WS_POPUP under hidden parent */
    HWND hp = CreateWindowExW(0, L"W1434Probe", L"hp", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, inst, NULL);
    HWND pop = CreateWindowExW(0, L"W1434Probe", L"pop", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, NULL, NULL, inst, NULL);
    CHECK(IsWindowVisible(pop), "popup should start visible");
    SetParent(pop, hp);
    CHECK(!IsWindowVisible(pop), "popup reparented under hidden parent should not be visible");
    DestroyWindow(pop);
    DestroyWindow(hp);

    /* FindWindowEx(NULL, after a top-level window, ...) does not go on with the message-only windows, without after it finds them
     * (Win11 26100, both arches: sweep129, own-tests) */
    HWND m1 = CreateWindowExW(0, L"W1434Probe", L"msg_only_1434", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, inst, NULL);
    CHECK(m1 != NULL, "HWND_MESSAGE create failed");
    HWND found = FindWindowExW(NULL, w, L"W1434Probe", L"msg_only_1434");
    CHECK(found == NULL, "FindWindowEx(NULL, after, ...) went on with the message-only windows: %p", (void *)found);
    CHECK(FindWindowExW(NULL, NULL, L"W1434Probe", L"msg_only_1434") == m1, "FindWindowEx(NULL, NULL, ...) missed message-only window");
    DestroyWindow(m1);

    /* EnumThreadWindows on live thread with 0 windows returns TRUE */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD tid = 0;
    HANDLE th = CreateThread(NULL, 0, empty_thread_proc, ev, 0, &tid);
    WaitForSingleObject(ev, 5000);
    int cnt = 0;
    CHECK(EnumThreadWindows(tid, enum_empty_cb, (LPARAM)&cnt) == TRUE && cnt == 0,
          "EnumThreadWindows on live empty thread should return TRUE (cnt=%d)", cnt);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ev);

    DestroyWindow(w);
}

static void test_msg_clip_scroll_paint_lock(HINSTANCE inst)
{
    HWND w = CreateWindowExW(0, L"W1434Probe", L"msgw", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             40, 40, 240, 180, NULL, NULL, inst, NULL);
    HWND ch = CreateWindowExW(0, L"W1434Probe", L"ch", WS_CHILD | WS_VISIBLE,
                              10, 10, 80, 60, w, NULL, inst, NULL);

    /* SendMessageCallback(HWND_BROADCAST) queues registered messages asynchronously + sets QS_SENDMESSAGE */
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    g_bcast_msg = RegisterWindowMessageW(L"W1434BroadcastMsg");
    g_bcast_seen = 0;
    CHECK(SendMessageCallbackW(HWND_BROADCAST, g_bcast_msg, 0, 0, NULL, 0), "SendMessageCallback(BROADCAST) failed");
    CHECK(g_bcast_seen == 0, "HWND_BROADCAST SendMessageCallback should not dispatch synchronously");
    CHECK((HIWORD(GetQueueStatus(QS_SENDMESSAGE)) & QS_SENDMESSAGE) != 0, "QS_SENDMESSAGE not set");
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    CHECK(g_bcast_seen >= 1, "HWND_BROADCAST SendMessageCallback not delivered on PeekMessage");

    /* DefWindowProc WM_CONTEXTMENU forwards child hwnd as wParam; WM_NCXBUTTONUP -> WM_APPCOMMAND */
    g_ctx_seen = 0; g_ctx_wp = 0;
    DefWindowProcW(ch, WM_CONTEXTMENU, 0x1234, 0);
    CHECK(g_ctx_seen == 1 && g_ctx_wp == (WPARAM)ch, "WM_CONTEXTMENU forwarded wrong wParam=%p", (void *)g_ctx_wp);

    g_appcmd_seen = 0; g_appcmd_lp = 0;
    DefWindowProcW(w, WM_NCXBUTTONUP, MAKEWPARAM(HTCAPTION, XBUTTON1), 0);
    CHECK(g_appcmd_seen == 1 && (HIWORD(g_appcmd_lp) & 0xF000) == FAPPCOMMAND_MOUSE &&
          GET_APPCOMMAND_LPARAM(g_appcmd_lp) == APPCOMMAND_BROWSER_BACKWARD,
          "WM_NCXBUTTONUP WM_APPCOMMAND mismatch: seen=%d lp=0x%lx", g_appcmd_seen, (unsigned long)g_appcmd_lp);

    /* WM_GETDLGCODE with non-pointer lParam across ANSI/Unicode boundary must not crash */
    HWND wa = CreateWindowExA(0, "W1434ProbeA", "ansi", WS_POPUP, 0, 0, 40, 40, NULL, NULL, inst, NULL);
    LRESULT dg = SendMessageW(wa, WM_GETDLGCODE, VK_DOWN, 0x280100);
    CHECK(dg == 0, "WM_GETDLGCODE cross-charset returned %ld", (long)dg);
    DestroyWindow(wa);

    /* GetScrollRange on window without scrollbars returns TRUE, 0..0, ERROR_NO_SCROLLBARS; GetScrollBarInfo doesn't allocate */
    SCROLLBARINFO sbi;
    memset(&sbi, 0, sizeof sbi);
    sbi.cbSize = sizeof sbi;
    GetScrollBarInfo(w, OBJID_VSCROLL, &sbi);
    int smin = -1, smax = -1;
    SetLastError(0);
    CHECK(GetScrollRange(w, SB_VERT, &smin, &smax) == TRUE, "GetScrollRange should return TRUE");
    CHECK(smin == 0 && smax == 0 && GetLastError() == ERROR_NO_SCROLLBARS,
          "GetScrollRange no-sb mismatch: %d..%d err=%lu", smin, smax, GetLastError());

    /* Clipboard: WM_DRAWCLIPBOARD passes clipboard owner as wParam */
    HWND c2 = CreateWindowExW(0, L"W1434Probe", L"c2", WS_POPUP, 0, 0, 20, 20, NULL, NULL, inst, NULL);
    HWND prev_viewer = SetClipboardViewer(w);
    g_clip_draw_seen = 0;
    CHECK(OpenClipboard(c2), "OpenClipboard(c2) failed");
    CHECK(EmptyClipboard(), "EmptyClipboard(c2) failed");
    CHECK(CloseClipboard(), "CloseClipboard(c2) failed");
    CHECK(g_clip_draw_seen >= 1 && g_clip_draw_wp == (WPARAM)c2, "WM_DRAWCLIPBOARD wParam=%p expected %p", (void *)g_clip_draw_wp, (void *)c2);
    ChangeClipboardChain(w, prev_viewer);
    DestroyWindow(c2);

    /* SetKeyboardState + SendInput bit 30 (KF_REPEAT) */
    SetFocus(w);
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    BYTE ks[256];
    memset(ks, 0, sizeof ks);
    ks['A'] = 0x80;
    SetKeyboardState(ks);
    INPUT inp;
    memset(&inp, 0, sizeof inp);
    inp.type = INPUT_KEYBOARD;
    inp.ki.wVk = 'A';
    SendInput(1, &inp, sizeof inp);
    BOOL got_kd = PeekMessageW(&msg, w, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE);
    CHECK(got_kd, "expected WM_KEYDOWN from SendInput");
    if (got_kd) {
        CHECK((msg.lParam & 0x40000000) != 0, "WM_KEYDOWN missing KF_REPEAT bit 30: lParam=0x%lx", (unsigned long)msg.lParam);
    }
    ks['A'] = 0;
    SetKeyboardState(ks);

    /* BeginPaint(hwnd, NULL) fails with ERROR_INVALID_PARAMETER and validates update region */
    InvalidateRect(w, NULL, TRUE);
    SetLastError(0);
    CHECK(BeginPaint(w, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "BeginPaint(NULL) err=%lu", GetLastError());
    CHECK(!GetUpdateRect(w, NULL, FALSE), "BeginPaint(NULL) should clear update region");

    /* CS_PARENTDC disjoint invalidation */
    WNDCLASSW pdc = { 0 };
    pdc.style = CS_PARENTDC;
    pdc.lpfnWndProc = parentdc_child_proc;
    pdc.hInstance = inst;
    pdc.lpszClassName = L"W1434ParentDC";
    RegisterClassW(&pdc);
    HWND pc = CreateWindowExW(0, L"W1434ParentDC", L"pc", WS_CHILD | WS_VISIBLE,
                              100, 100, 40, 40, w, NULL, inst, NULL);
    UpdateWindow(w);
    UpdateWindow(pc);
    g_parentdc_paint = 0;
    RECT disj = { 0, 0, 20, 20 };
    InvalidateRect(w, &disj, FALSE);
    UpdateWindow(w);
    CHECK(g_parentdc_paint == 0, "disjoint parent invalidation painted CS_PARENTDC child (%d)", g_parentdc_paint);
    DestroyWindow(pc);

    /* LockWindowUpdate clips normal GetDC while DCX_LOCKWINDOWUPDATE still draws/reads */
    UpdateWindow(w);
    HDC hdc_pre = GetDC(w);
    CHECK(LockWindowUpdate(w), "LockWindowUpdate(w) failed");
    SetPixel(hdc_pre, 5, 5, RGB(0, 0x11, 0x11));
    CHECK(GetPixel(hdc_pre, 5, 5) == CLR_INVALID, "pre-lock GetDC should be clipped (got 0x%08lx)", (unsigned long)GetPixel(hdc_pre, 5, 5));
    HDC hdc_lwu = GetDCEx(w, NULL, DCX_LOCKWINDOWUPDATE);
    SetPixel(hdc_lwu, 5, 5, RGB(0, 0x11, 0x11));
    HDC hdc_norm = GetDC(w);
    SetPixel(hdc_norm, 5, 5, RGB(0, 0x22, 0x22));
    CHECK(GetPixel(hdc_norm, 5, 5) == CLR_INVALID, "locked GetDC should return CLR_INVALID");
    CHECK(GetPixel(hdc_lwu, 5, 5) == RGB(0, 0x11, 0x11), "DCX_LOCKWINDOWUPDATE pixel overwritten: 0x%08lx", (unsigned long)GetPixel(hdc_lwu, 5, 5));
    ReleaseDC(w, hdc_norm);
    ReleaseDC(w, hdc_lwu);
    ReleaseDC(w, hdc_pre);
    CHECK(LockWindowUpdate(NULL), "LockWindowUpdate(NULL) failed");

    DestroyWindow(ch);
    DestroyWindow(w);
}

static void test_controls_and_dialog(HINSTANCE inst)
{
    HWND w = CreateWindowExW(0, L"W1434Probe", L"ctls", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             30, 30, 300, 240, NULL, NULL, inst, NULL);

    /* Button: BM_CLICK sends LBUTTONDOWN+UP, BM_SETSTYLE user32 drops BS_SPLITBUTTON, BM_GETIMAGE checks BS_BITMAP,
     * BM_SETCHECK doesn't send WM_STYLECHANGING, BS_USERBUTTON BM_SETSTATE sends BN_HILITE/BN_UNHILITE */
    HWND btn = CreateWindowExW(0, L"Button", L"ok", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON,
                               10, 10, 80, 24, w, (HMENU)300, inst, NULL);
    g_orig_btn_proc = (WNDPROC)SetWindowLongPtrW(btn, GWLP_WNDPROC, (LONG_PTR)btn_sub_proc);
    g_btn_stylechanging = g_btn_down = g_btn_up = 0;
    SendMessageW(btn, BM_SETCHECK, BST_CHECKED, 0);
    CHECK((GetWindowLongW(btn, GWL_STYLE) & WS_TABSTOP) != 0, "radio BM_SETCHECK should set WS_TABSTOP");
    CHECK(g_btn_stylechanging == 0, "BM_SETCHECK should not send WM_STYLECHANGING (%d)", g_btn_stylechanging);
    SendMessageW(btn, BM_CLICK, 0, 0);
    CHECK(g_btn_down == 1 && g_btn_up == 1, "BM_CLICK should send LBUTTONDOWN+UP (%d,%d)", g_btn_down, g_btn_up);
    HBITMAP bmp = CreateBitmap(4, 4, 1, 32, NULL);
    CHECK(SendMessageW(btn, BM_SETIMAGE, IMAGE_BITMAP, (LPARAM)bmp) == 0, "BM_SETIMAGE without BS_BITMAP should return 0");
    CHECK(SendMessageW(btn, BM_GETIMAGE, IMAGE_BITMAP, 0) == 0, "BM_GETIMAGE without BS_BITMAP should return 0");
    DeleteObject(bmp);
    SendMessageW(btn, BM_SETSTYLE, 0x0C /* BS_SPLITBUTTON */, FALSE);
    SendMessageW(btn, BM_SETSTYLE, BS_DEFPUSHBUTTON, FALSE);
    CHECK((GetWindowLongW(btn, GWL_STYLE) & 0xF) == BS_DEFPUSHBUTTON, "user32 BM_SETSTYLE should set BS_DEFPUSHBUTTON");
    DestroyWindow(btn);

    HWND ub = CreateWindowExW(0, L"Button", L"u", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                              10, 40, 80, 24, w, (HMENU)301, inst, NULL);
    SetWindowLongW(ub, GWL_STYLE, (GetWindowLongW(ub, GWL_STYLE) & ~0xF) | BS_USERBUTTON);
    g_btn_hilite = g_btn_unhilite = g_btn_paint = 0;
    SendMessageW(ub, BM_SETSTATE, TRUE, 0);
    SendMessageW(ub, BM_SETSTATE, FALSE, 0);
    CHECK(g_btn_hilite == 1 && g_btn_unhilite == 1 && g_btn_paint == 0,
          "BS_USERBUTTON BM_SETSTATE expected hilite=1 unhilite=1 paint=0 got %d,%d,%d",
          g_btn_hilite, g_btn_unhilite, g_btn_paint);
    DestroyWindow(ub);

    /* Owner-draw ListBox: LB_SETCURSEL sends WM_CTLCOLORLISTBOX + WM_DRAWITEM; empty dblclk sends no LBN_DBLCLK */
    HWND lb = CreateWindowExW(0, L"ListBox", L"", WS_CHILD | WS_VISIBLE | LBS_NOTIFY | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS,
                              10, 70, 120, 100, w, (HMENU)302, inst, NULL);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"item0");
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"item1");
    g_lb_ctlcolor = g_lb_drawitem = 0;
    SendMessageW(lb, LB_SETCURSEL, 1, 0);
    CHECK(g_lb_ctlcolor >= 1 && g_lb_drawitem >= 1,
          "owner-draw LB_SETCURSEL missing ctlcolor=%d drawitem=%d", g_lb_ctlcolor, g_lb_drawitem);
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    g_lbdblclk_seen = 0;
    SendMessageW(lb, WM_LBUTTONDBLCLK, 0, MAKELPARAM(5, 5));
    CHECK(g_lbdblclk_seen == 0, "WM_LBUTTONDBLCLK on empty listbox should not send LBN_DBLCLK");
    DestroyWindow(lb);

    /* Dialog DefDlgProc(WM_SETFOCUS): EM_SETSEL(0, 0x7fffffff) without scanning sibling buttons */
    HWND dlg = CreateWindowExW(0, L"#32770", L"d", WS_POPUP | WS_VISIBLE, 0, 0, 200, 120, w, NULL, inst, NULL);
    HWND ed = CreateWindowExW(0, L"Edit", L"abc", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 5, 5, 80, 20, dlg, (HMENU)10, inst, NULL);
    HWND db = CreateWindowExW(0, L"Button", L"b", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 5, 30, 60, 24, dlg, (HMENU)11, inst, NULL);
    g_orig_edit_proc = (WNDPROC)SetWindowLongPtrW(ed, GWLP_WNDPROC, (LONG_PTR)edit_sub_proc);
    g_orig_dlgbtn_proc = (WNDPROC)SetWindowLongPtrW(db, GWLP_WNDPROC, (LONG_PTR)dlgbtn_sub_proc);
    g_edit_setsel_hi = 0;
    g_dlg_btn_getdlgcode = 0;
    SendMessageW(dlg, WM_SETFOCUS, 0, 0);
    CHECK(g_edit_setsel_hi == 0x7fffffff, "DefDlgProc(WM_SETFOCUS) EM_SETSEL hi=0x%x expected 0x7fffffff", g_edit_setsel_hi);
    CHECK(g_dlg_btn_getdlgcode == 0, "DefDlgProc(WM_SETFOCUS) should not scan other buttons (%d)", g_dlg_btn_getdlgcode);
    DestroyWindow(dlg);

    /* Modal DialogBoxIndirectParam disables owner BEFORE HCBT_CREATEWND (both popup and WS_CHILD) */
    struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } tpl;
    memset(&tpl, 0, sizeof tpl);
    tpl.dt.style = WS_POPUP | WS_CAPTION;
    tpl.dt.cx = 80; tpl.dt.cy = 40;
    g_modal_owner = w;
    g_cbt_owner_disabled_before_create = -1;
    g_cbt_hook = SetWindowsHookExW(WH_CBT, cbt_proc, NULL, GetCurrentThreadId());
    INT_PTR dr = DialogBoxIndirectParamW(inst, &tpl.dt, w, modal_dlg_proc, 0);
    UnhookWindowsHookEx(g_cbt_hook);
    g_cbt_hook = NULL;
    CHECK(dr == 42, "modal DialogBoxIndirectParam returned %ld", (long)dr);
    CHECK(g_cbt_owner_disabled_before_create == 1, "modal owner should be disabled before HCBT_CREATEWND");
    CHECK(IsWindowEnabled(w), "modal owner should be re-enabled after EndDialog");

    tpl.dt.style = WS_CHILD;
    g_cbt_owner_disabled_before_create = -1;
    g_cbt_hook = SetWindowsHookExW(WH_CBT, cbt_proc, NULL, GetCurrentThreadId());
    dr = DialogBoxIndirectParamW(inst, &tpl.dt, w, modal_dlg_proc, 0);
    UnhookWindowsHookEx(g_cbt_hook);
    g_cbt_hook = NULL;
    CHECK(dr == 42 && g_cbt_owner_disabled_before_create == 1 && IsWindowEnabled(w),
          "WS_CHILD modal dialog owner disable/reenable failed (dr=%ld dis=%d en=%d)",
          (long)dr, g_cbt_owner_disabled_before_create, IsWindowEnabled(w));

    DestroyWindow(w);
}

struct stale_act_arg {
    HANDLE ready;
    HANDLE go;
    HWND hwnd;
};

static DWORD WINAPI stale_act_thread(void *p)
{
    struct stale_act_arg *a = (struct stale_act_arg *)p;
    a->hwnd = CreateWindowExW(0, L"W1434Probe", L"t", WS_OVERLAPPEDWINDOW, 10, 10, 120, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetEvent(a->ready);
    WaitForSingleObject(a->go, 5000);
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DestroyWindow(a->hwnd);
    return 0;
}

static void test_stale_activate_no_steal(HINSTANCE inst)
{
    struct stale_act_arg a = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
    DWORD tid = 0;
    HANDLE th = CreateThread(NULL, 0, stale_act_thread, &a, 0, &tid);
    CHECK(th != NULL && WaitForSingleObject(a.ready, 5000) == WAIT_OBJECT_0 && a.hwnd != NULL, "worker window setup failed");
    HWND w2 = CreateWindowExW(0, L"W1434Probe", L"w2", WS_OVERLAPPEDWINDOW, 20, 20, 120, 100, NULL, NULL, inst, NULL);
    CHECK(AttachThreadInput(GetCurrentThreadId(), tid, TRUE), "AttachThreadInput failed");
    /* Queue WM_ACTIVATE(WA_ACTIVE) to worker while it is blocked, then move active+focus to w2 before worker pumps it. */
    SetFocus(a.hwnd);
    SetActiveWindow(a.hwnd);
    SetFocus(w2);
    SetActiveWindow(w2);
    CHECK(GetActiveWindow() == w2 && GetFocus() == w2, "active/focus should be on w2");
    SetEvent(a.go);
    WaitForSingleObject(th, 5000);
    CHECK(GetActiveWindow() == w2, "stale worker WM_ACTIVATE stole active window: %p", (void *)GetActiveWindow());
    CHECK(GetFocus() == w2, "stale worker WM_ACTIVATE stole focus: %p", (void *)GetFocus());
    CloseHandle(th);
    CloseHandle(a.ready);
    CloseHandle(a.go);
    DestroyWindow(w2);
}

static int g_peek_paint_calls = 0;
static LRESULT CALLBACK peek_paint_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        g_peek_paint_calls++;
        if (g_peek_paint_calls == 1) {
            MSG dummy;
            PeekMessageW(&dummy, NULL, 0, 0, PM_NOREMOVE);
            return 0;   /* leave client invalid; paint_hint must be restored on return */
        }
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK destroy_ncpaint_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCPAINT) {
        DestroyWindow(h);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static HWND g_we_destroy_target = NULL;
static void CALLBACK loc_destroy_winevent(HWINEVENTHOOK hk, DWORD ev, HWND hwnd, LONG idObj, LONG idChild, DWORD tid, DWORD t)
{
    (void)hk; (void)idChild; (void)tid; (void)t;
    if (ev == EVENT_OBJECT_LOCATIONCHANGE && idObj == OBJID_WINDOW && hwnd && hwnd == g_we_destroy_target) {
        g_we_destroy_target = NULL;
        DestroyWindow(hwnd);
    }
}

static HWND g_scroll_sib_to_kill = NULL;
static int g_scroll_armed = 0;
static int g_scroll_move_seen = 0;
static LRESULT CALLBACK scroll_kill_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MOVE && g_scroll_armed) {
        g_scroll_move_seen++;
        if (g_scroll_sib_to_kill) {
            HWND s = g_scroll_sib_to_kill;
            g_scroll_sib_to_kill = NULL;
            DestroyWindow(s);
        }
        DestroyWindow(h);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static HWND g_reent_inner = NULL;
static LRESULT CALLBACK reent_show_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SHOWWINDOW && wp && !g_reent_inner) {
        g_reent_inner = CreateWindowExW(0, L"W1434Probe", L"inner", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                        60, 60, 120, 90, NULL, NULL, GetModuleHandleW(NULL), NULL);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_review_fixes(HINSTANCE inst)
{
    /* 1. PM_NOREMOVE must not mutate sync mouse button state; PM_REMOVE does */
    HWND w = CreateWindowExW(0, L"W1434Probe", L"rev", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             40, 40, 200, 160, NULL, NULL, inst, NULL);
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    RECT wr;
    GetClientRect(w, &wr);
    POINT pt = { wr.right / 2, wr.bottom / 2 };
    ClientToScreen(w, &pt);
    SetCursorPos(pt.x, pt.y);
    BYTE ks[256];
    memset(ks, 0, sizeof ks);
    SetKeyboardState(ks);
    INPUT mi[2];
    memset(mi, 0, sizeof mi);
    mi[0].type = INPUT_MOUSE;
    mi[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
    mi[1].type = INPUT_MOUSE;
    mi[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    SendInput(1, &mi[0], sizeof mi[0]);
    /* Clear sync key state after SendInput so we isolate PM_NOREMOVE vs PM_REMOVE in sync_keys_from_input. */
    SetKeyboardState(ks);
    BOOL got_dn = PeekMessageW(&msg, w, WM_LBUTTONDOWN, WM_LBUTTONDOWN, PM_NOREMOVE);
    CHECK(got_dn, "expected WM_LBUTTONDOWN on PM_NOREMOVE");
    CHECK((GetKeyState(VK_LBUTTON) & 0x8000) == 0, "PM_NOREMOVE mutated VK_LBUTTON key state");
    got_dn = PeekMessageW(&msg, w, WM_LBUTTONDOWN, WM_LBUTTONDOWN, PM_REMOVE);
    CHECK(got_dn && (GetKeyState(VK_LBUTTON) & 0x8000) != 0, "PM_REMOVE should set VK_LBUTTON key state");
    SendInput(1, &mi[1], sizeof mi[1]);
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    DestroyWindow(w);

    /* 2. PeekMessage inside DispatchMessage(WM_PAINT) must not permanently drop paint_hint */
    WNDCLASSW ppc = { 0 };
    ppc.lpfnWndProc = peek_paint_proc;
    ppc.hInstance = inst;
    ppc.lpszClassName = L"W1434PeekPaint";
    RegisterClassW(&ppc);
    HWND ppw = CreateWindowExW(0, L"W1434PeekPaint", L"pp", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               30, 30, 120, 100, NULL, NULL, inst, NULL);
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    g_peek_paint_calls = 0;
    InvalidateRect(ppw, NULL, FALSE);
    BOOL p1 = PeekMessageW(&msg, ppw, WM_PAINT, WM_PAINT, PM_REMOVE);
    CHECK(p1, "first WM_PAINT not peeked");
    if (p1) DispatchMessageW(&msg);
    CHECK(g_peek_paint_calls == 1, "first WM_PAINT handler did not run (%d)", g_peek_paint_calls);
    BOOL p2 = PeekMessageW(&msg, ppw, WM_PAINT, WM_PAINT, PM_REMOVE);
    CHECK(p2, "paint_hint lost after PeekMessage inside DispatchMessage(WM_PAINT)");
    if (p2) DispatchMessageW(&msg);
    CHECK(g_peek_paint_calls == 2, "second WM_PAINT handler did not run (%d)", g_peek_paint_calls);
    DestroyWindow(ppw);

    /* 3. SetWindowPlacement rejects unreadable pointer with ERROR_NOACCESS */
    HWND pw = CreateWindowExW(0, L"W1434Probe", L"pl", WS_OVERLAPPEDWINDOW, 10, 10, 120, 100, NULL, NULL, inst, NULL);
    SetLastError(0);
    CHECK(!SetWindowPlacement(pw, (const WINDOWPLACEMENT *)(ULONG_PTR)1) && GetLastError() == ERROR_NOACCESS,
          "SetWindowPlacement bad ptr err=%lu", GetLastError());
    DestroyWindow(pw);

    /* 4. CS_OWNDC must not retain sticky DCX_LOCKWINDOWUPDATE after ReleaseDC / GetDC */
    WNDCLASSW odc = { 0 };
    odc.style = CS_OWNDC;
    odc.lpfnWndProc = DefWindowProcW;
    odc.hInstance = inst;
    odc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    odc.lpszClassName = L"W1434OwnDC";
    RegisterClassW(&odc);
    HWND ow = CreateWindowExW(0, L"W1434OwnDC", L"odc", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              20, 20, 120, 100, NULL, NULL, inst, NULL);
    UpdateWindow(ow);
    CHECK(LockWindowUpdate(ow), "LockWindowUpdate(ow) failed");
    HDC dlwu = GetDCEx(ow, NULL, DCX_LOCKWINDOWUPDATE);
    SetPixel(dlwu, 4, 4, RGB(0x22, 0x33, 0x44));
    ReleaseDC(ow, dlwu);
    HDC dnorm = GetDC(ow);
    CHECK(GetPixel(dnorm, 4, 4) == CLR_INVALID, "CS_OWNDC retained sticky DCX_LOCKWINDOWUPDATE (pixel=0x%08lx)", (unsigned long)GetPixel(dnorm, 4, 4));
    ReleaseDC(ow, dnorm);
    LockWindowUpdate(NULL);
    DestroyWindow(ow);

    /* 5. Post-callback liveness: DestroyWindow inside WM_NCPAINT and EVENT_OBJECT_LOCATIONCHANGE */
    WNDCLASSW dnc = { 0 };
    dnc.lpfnWndProc = destroy_ncpaint_proc;
    dnc.hInstance = inst;
    dnc.lpszClassName = L"W1434DestroyNCPaint";
    RegisterClassW(&dnc);
    HWND dnw = CreateWindowExW(0, L"W1434DestroyNCPaint", L"dn", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               10, 10, 100, 80, NULL, NULL, inst, NULL);
    InvalidateRect(dnw, NULL, TRUE);
    PAINTSTRUCT ps;
    HDC bp = BeginPaint(dnw, &ps);
    CHECK(bp == NULL && !IsWindow(dnw), "BeginPaint after WM_NCPAINT self-destroy should return NULL");

    HWND lw = CreateWindowExW(0, L"W1434Probe", L"lw", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              10, 10, 100, 80, NULL, NULL, inst, NULL);
    g_we_destroy_target = lw;
    HWINEVENTHOOK weh = SetWinEventHook(EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_LOCATIONCHANGE,
                                        inst, loc_destroy_winevent, GetCurrentProcessId(), GetCurrentThreadId(), WINEVENT_INCONTEXT);   /* synchronous */
    SetWindowPos(lw, NULL, 25, 25, 110, 90, SWP_NOZORDER | SWP_NOACTIVATE);
    if (weh) UnhookWinEvent(weh);
    CHECK(!IsWindow(lw), "EVENT_OBJECT_LOCATIONCHANGE self-destroy did not destroy lw cleanly");

    /* 6. ScrollWindowEx invalid pointers (ERROR_NOACCESS) + safe SW_SCROLLCHILDREN across WM_MOVE destroy + negative coords */
    WNDCLASSW skc = { 0 };
    skc.lpfnWndProc = scroll_kill_proc;
    skc.hInstance = inst;
    skc.lpszClassName = L"W1434ScrollKill";
    RegisterClassW(&skc);
    HWND sw = CreateWindowExW(0, L"W1434Probe", L"sw", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              10, 10, 180, 140, NULL, NULL, inst, NULL);
    SetLastError(0);
    CHECK(ScrollWindowEx(sw, 5, 5, (const RECT *)(ULONG_PTR)1, NULL, NULL, NULL, SW_INVALIDATE) == 0 &&
          GetLastError() == ERROR_NOACCESS, "ScrollWindowEx bad scroll ptr err=%lu", GetLastError());
    SetLastError(0);
    CHECK(ScrollWindowEx(sw, 5, 5, NULL, NULL, NULL, (RECT *)(ULONG_PTR)1, SW_INVALIDATE) == 0 &&
          GetLastError() == ERROR_NOACCESS, "ScrollWindowEx bad upd ptr err=%lu", GetLastError());
    g_scroll_armed = 0;
    HWND sc1 = CreateWindowExW(0, L"W1434ScrollKill", L"c1", WS_CHILD | WS_VISIBLE, 2, 2, 30, 30, sw, NULL, inst, NULL);
    HWND sc2 = CreateWindowExW(0, L"W1434ScrollKill", L"c2", WS_CHILD | WS_VISIBLE, 40, 40, 30, 30, sw, NULL, inst, NULL);
    g_scroll_sib_to_kill = sc2;
    g_scroll_move_seen = 0;
    g_scroll_armed = 1;
    ScrollWindowEx(sw, -20, -20, NULL, NULL, NULL, NULL, SW_SCROLLCHILDREN | SW_INVALIDATE);
    g_scroll_armed = 0;
    CHECK(g_scroll_move_seen == 1 && !IsWindow(sc1) && !IsWindow(sc2),
          "SW_SCROLLCHILDREN destroy-in-WM_MOVE unexpected state (seen=%d)", g_scroll_move_seen);
    DestroyWindow(sw);

    /* 7. Re-entrant CreateWindowEx(WS_VISIBLE) inside ShowWindow(WM_SHOWWINDOW) */
    WNDCLASSW rsc = { 0 };
    rsc.lpfnWndProc = reent_show_proc;
    rsc.hInstance = inst;
    rsc.lpszClassName = L"W1434ReentShow";
    RegisterClassW(&rsc);
    g_reent_inner = NULL;
    HWND rw = CreateWindowExW(0, L"W1434ReentShow", L"rw", WS_OVERLAPPEDWINDOW, 10, 10, 120, 100, NULL, NULL, inst, NULL);
    ShowWindow(rw, SW_SHOW);
    CHECK(IsWindowVisible(rw) && g_reent_inner != NULL && IsWindowVisible(g_reent_inner),
          "re-entrant CreateWindowEx(WS_VISIBLE) in ShowWindow failed");
    if (g_reent_inner) DestroyWindow(g_reent_inner);
    DestroyWindow(rw);
}

int main(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = probe_proc;
    wc.hInstance = inst;
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"W1434Probe";
    if (!RegisterClassW(&wc)) {
        fprintf(stderr, "RegisterClassW failed\n");
        return 1;
    }

    WNDCLASSA wca = { 0 };
    wca.lpfnWndProc = DefWindowProcA;
    wca.hInstance = inst;
    wca.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wca.lpszClassName = "W1434ProbeA";
    if (!RegisterClassA(&wca)) {
        fprintf(stderr, "RegisterClassA failed\n");
        return 1;
    }

    test_create_and_show(inst);
    test_geom_rgn_flash_find(inst);
    test_msg_clip_scroll_paint_lock(inst);
    test_controls_and_dialog(inst);
    test_stale_activate_no_steal(inst);
    test_review_fixes(inst);

    if (g_fails) {
        fprintf(stderr, "TEST_USER32_WIN_MSG_1434 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_USER32_WIN_MSG_1434 OK\n");
    return 0;
}
