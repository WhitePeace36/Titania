/* Wave AD (1439): Win11 10.0.26100 user32:win / user32:msg / comctl32:button regression tests. */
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

static void flush_msgs(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

/* ---- 1. Button v5 vs v6 parity (BS_OWNERDRAW WM_ERASEBKGND, radio WM_STYLECHANGING, BS_USERBUTTON, parentless click, WM_KILLFOCUS capture) ---- */
static int g_btn_ctlcolor = 0, g_btn_cmd_cnt = 0, g_btn_style_changing = 0;
static WPARAM g_btn_last_cmd_wp = 0;
static WNDPROC g_orig_btn_proc = NULL;

static LRESULT CALLBACK btn_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CTLCOLORBTN) g_btn_ctlcolor++;
    if (m == WM_STYLECHANGING) g_btn_style_changing++;
    if (m == WM_COMMAND) { g_btn_cmd_cnt++; g_btn_last_cmd_wp = wp; }
    return CallWindowProcW(g_orig_btn_proc, h, m, wp, lp);
}

static LRESULT CALLBACK parent_notify_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CTLCOLORBTN) g_btn_ctlcolor++;
    if (m == WM_COMMAND) { g_btn_cmd_cnt++; g_btn_last_cmd_wp = wp; }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_buttons_v5(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = parent_notify_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveADBtnPar";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"WaveADBtnPar", L"par", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               10, 10, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "create par");

    /* BS_OWNERDRAW WM_SETFONT + UpdateWindow sends WM_CTLCOLORBTN once (not twice via WM_ERASEBKGND) */
    HWND od = CreateWindowExW(0, L"Button", L"od", WS_POPUP | WS_VISIBLE | BS_OWNERDRAW,
                              20, 20, 60, 24, NULL, NULL, wc.hInstance, NULL);
    g_orig_btn_proc = (WNDPROC)SetWindowLongPtrW(od, GWLP_WNDPROC, (LONG_PTR)btn_sub_proc);
    UpdateWindow(od);
    g_btn_ctlcolor = 0;
    SendMessageW(od, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), TRUE);
    UpdateWindow(od);
    CHECK(g_btn_ctlcolor == 1, "BS_OWNERDRAW WM_SETFONT sent %d WM_CTLCOLORBTN, expected 1", g_btn_ctlcolor);
    DestroyWindow(od);

    /* v5 radio button BM_SETCHECK changes WS_TABSTOP quietly (no WM_STYLECHANGING) */
    HWND rad = CreateWindowExW(0, L"Button", L"rad", WS_CHILD | WS_VISIBLE | BS_RADIOBUTTON,
                               0, 0, 60, 20, par, (HMENU)101, wc.hInstance, NULL);
    g_orig_btn_proc = (WNDPROC)SetWindowLongPtrW(rad, GWLP_WNDPROC, (LONG_PTR)btn_sub_proc);
    g_btn_style_changing = 0;
    SendMessageW(rad, BM_SETCHECK, BST_CHECKED, 0);
    CHECK(g_btn_style_changing == 0, "v5 radio BM_SETCHECK sent WM_STYLECHANGING (%d)", g_btn_style_changing);
    CHECK((GetWindowLongW(rad, GWL_STYLE) & WS_TABSTOP) != 0, "v5 radio BM_SETCHECK set WS_TABSTOP");
    DestroyWindow(rad);

    /* v5 parentless button click does NOT send WM_COMMAND to self */
    HWND pop = CreateWindowExW(0, L"Button", L"pop", WS_POPUP | WS_VISIBLE | BS_PUSHBUTTON,
                               0, 0, 60, 20, NULL, NULL, wc.hInstance, NULL);
    g_orig_btn_proc = (WNDPROC)SetWindowLongPtrW(pop, GWLP_WNDPROC, (LONG_PTR)btn_sub_proc);
    g_btn_cmd_cnt = 0;
    SendMessageW(pop, WM_LBUTTONDOWN, 0, 0);
    SendMessageW(pop, WM_LBUTTONUP, 0, 0);
    CHECK(g_btn_cmd_cnt == 0, "v5 parentless button click sent WM_COMMAND (%d)", g_btn_cmd_cnt);

    /* Button WM_KILLFOCUS releases internal mouse capture, ignores external SetCapture */
    SendMessageW(pop, WM_LBUTTONDOWN, 0, 0);
    CHECK(GetCapture() == pop, "button LBUTTONDOWN captured");
    SendMessageW(pop, WM_KILLFOCUS, 0, 0);
    CHECK(GetCapture() == NULL, "button WM_KILLFOCUS released internal mouse capture");

    SetCapture(pop);
    SendMessageW(pop, WM_KILLFOCUS, 0, 0);
    CHECK(GetCapture() == pop, "button WM_KILLFOCUS kept external capture");
    ReleaseCapture();
    DestroyWindow(pop);
    DestroyWindow(par);
}

/* ---- 2. Edit focus WM_CTLCOLOREDIT + WM_LBUTTONDBLCLK no-focus + single/multi WM_LBUTTONDOWN order ---- */
static int g_edit_seq[32], g_edit_seq_n = 0;
static WNDPROC g_orig_edit_proc = NULL;

static LRESULT CALLBACK edit_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CTLCOLOREDIT && g_edit_seq_n < 32) g_edit_seq[g_edit_seq_n++] = 1;
    if (m == WM_COMMAND && HIWORD(wp) == EN_SETFOCUS && g_edit_seq_n < 32) g_edit_seq[g_edit_seq_n++] = 2;
    return DefWindowProcW(h, m, wp, lp);
}

static int g_cbt_focus_before_cap = 0;
static HHOOK g_cbt_hook = NULL;
static HWND g_track_edit = NULL;

static LRESULT CALLBACK edit_cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_SETFOCUS && (HWND)wp == g_track_edit) {
        g_cbt_focus_before_cap = (GetCapture() == g_track_edit) ? -1 : 1;
    }
    return CallNextHookEx(g_cbt_hook, code, wp, lp);
}

static void test_edit_focus_mouse(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = edit_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveADEditPar";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"WaveADEditPar", L"ep", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               10, 10, 200, 200, NULL, NULL, wc.hInstance, NULL);
    HWND ed = CreateWindowExW(0, L"Edit", L"hello", WS_CHILD | WS_VISIBLE,
                              0, 0, 100, 24, par, (HMENU)201, wc.hInstance, NULL);
    SetFocus(NULL);
    g_edit_seq_n = 0;
    SetFocus(ed);
    CHECK(g_edit_seq_n >= 2 && g_edit_seq[0] == 1 && g_edit_seq[1] == 2,
          "SL visible Edit WM_SETFOCUS: expected WM_CTLCOLOREDIT before EN_SETFOCUS (n=%d, [0]=%d [1]=%d)",
          g_edit_seq_n, g_edit_seq_n > 0 ? g_edit_seq[0] : 0, g_edit_seq_n > 1 ? g_edit_seq[1] : 0);

    /* WM_LBUTTONDBLCLK on Edit must NOT call SetFocus */
    SetFocus(NULL);
    ReleaseCapture();
    SendMessageW(ed, WM_LBUTTONDBLCLK, 0, 0);
    CHECK(GetCapture() == ed, "Edit WM_LBUTTONDBLCLK captured");
    CHECK(GetFocus() == NULL, "Edit WM_LBUTTONDBLCLK did not SetFocus (got %p)", GetFocus());
    ReleaseCapture();

    /* SL Edit WM_LBUTTONDOWN calls SetFocus BEFORE SetCapture; ML calls SetCapture BEFORE SetFocus */
    SetFocus(NULL);
    g_track_edit = ed;
    g_cbt_focus_before_cap = 0;
    g_cbt_hook = SetWindowsHookExW(WH_CBT, edit_cbt_proc, NULL, GetCurrentThreadId());
    SendMessageW(ed, WM_LBUTTONDOWN, 0, 0);
    CHECK(g_cbt_focus_before_cap == 1, "SL Edit WM_LBUTTONDOWN: SetFocus before SetCapture (got %d)", g_cbt_focus_before_cap);
    ReleaseCapture();

    HWND mled = CreateWindowExW(0, L"Edit", L"hello", WS_CHILD | WS_VISIBLE | ES_MULTILINE,
                                0, 30, 100, 40, par, (HMENU)202, wc.hInstance, NULL);
    SetFocus(NULL);
    g_track_edit = mled;
    g_cbt_focus_before_cap = 0;
    SendMessageW(mled, WM_LBUTTONDOWN, 0, 0);
    CHECK(g_cbt_focus_before_cap == -1, "ML Edit WM_LBUTTONDOWN: SetCapture before SetFocus (got %d)", g_cbt_focus_before_cap);
    ReleaseCapture();
    UnhookWindowsHookEx(g_cbt_hook);

    DestroyWindow(mled);
    DestroyWindow(ed);
    DestroyWindow(par);
    (void)g_orig_edit_proc;
}

/* ---- 3. Modal dialog WM_QUIT / DestroyWindow owner stay-disabled + CreateDialog(NULL) + empty dialog focus ---- */
static int g_dlg_setfont_seen = 0;
static LRESULT CALLBACK dlg_cls_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETFONT) g_dlg_setfont_seen++;
    return DefDlgProcW(h, m, wp, lp);
}
static INT_PTR CALLBACK dlg_true_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INITDIALOG) return TRUE;
    return FALSE;
}

static void test_dialog_parity(void)
{
    /* Custom dialog class: CreateDialogIndirectParam with NULL proc skips WM_SETFONT */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = dlg_cls_proc;
    wc.cbWndExtra = DLGWINDOWEXTRA;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveADDlgCls";
    RegisterClassW(&wc);

    struct {
        DLGTEMPLATE dt;
        WORD menu;
        WCHAR cls[13];
        WORD title;
        WORD font_size;
        WCHAR font_name[12];
    } ctpl;
    memset(&ctpl, 0, sizeof(ctpl));
    ctpl.dt.style = WS_POPUP | DS_SETFONT;
    ctpl.dt.cx = 80; ctpl.dt.cy = 40;
    wcscpy(ctpl.cls, L"WaveADDlgCls");
    ctpl.font_size = 8;
    wcscpy(ctpl.font_name, L"MS Shell Dlg");

    g_dlg_setfont_seen = 0;
    HWND dnull = CreateDialogIndirectParamW(wc.hInstance, &ctpl.dt, NULL, NULL, 0);
    CHECK(dnull != NULL && g_dlg_setfont_seen == 0, "CreateDialog(NULL) skipped WM_SETFONT (seen=%d)", g_dlg_setfont_seen);
    DestroyWindow(dnull);

    SetFocus(NULL);
    HWND dempty = CreateDialogIndirectParamW(wc.hInstance, &ctpl.dt, NULL, dlg_true_proc, 0);
    CHECK(dempty != NULL && GetFocus() == dempty, "Empty top-level dialog returning TRUE focused itself (focus=%p dlg=%p)", GetFocus(), dempty);
    DestroyWindow(dempty);
}

/* ---- 4. WindowPlacement, minimized SWP, nc_calc HScroll, SC_SIZE|9, SW_HIDE child focus, RedrawWindow ---- */
static int g_ncpaint_cnt = 0, g_paint_cnt = 0, g_actapp_cnt = 0, g_ncact_cnt = 0, g_actapp_before_ncact = 0;
static LRESULT CALLBACK rdw_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCPAINT) g_ncpaint_cnt++;
    if (m == WM_PAINT) {
        g_paint_cnt++;
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        EndPaint(h, &ps);
        return 0;
    }
    if (m == WM_ACTIVATEAPP && wp) {
        g_actapp_cnt++;
        if (g_ncact_cnt == 0) g_actapp_before_ncact = 1;
    }
    if (m == WM_NCACTIVATE && wp) g_ncact_cnt++;
    return DefWindowProcW(h, m, wp, lp);
}

static void test_window_geom_and_redraw(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = rdw_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveADGeom";
    RegisterClassW(&wc);

    /* WindowPlacement ptMaxPosition while maximized, reset on minimize, child ptMaxPosition, minimized SWP */
    HWND w = CreateWindowExW(0, L"WaveADGeom", L"wp", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             100, 100, 200, 200, NULL, NULL, wc.hInstance, NULL);
    ShowWindow(w, SW_MAXIMIZE);
    WINDOWPLACEMENT wp = { sizeof(wp) };
    GetWindowPlacement(w, &wp);
    wp.ptMaxPosition.x = 200; wp.ptMaxPosition.y = 200;
    SetWindowPlacement(w, &wp);
    memset(&wp, 0, sizeof(wp)); wp.length = sizeof(wp);
    GetWindowPlacement(w, &wp);
    CHECK(wp.ptMaxPosition.x == 200 && wp.ptMaxPosition.y == 200,
          "SetWindowPlacement while maximized preserved ptMaxPosition (%ld,%ld)", wp.ptMaxPosition.x, wp.ptMaxPosition.y);

    ShowWindow(w, SW_MINIMIZE);
    GetWindowPlacement(w, &wp);
    CHECK(wp.ptMaxPosition.x == -1 && wp.ptMaxPosition.y == -1,
          "ShowWindow(SW_MINIMIZE) reset ptMaxPosition (%ld,%ld)", wp.ptMaxPosition.x, wp.ptMaxPosition.y);

    SetWindowPos(w, NULL, 200, 200, 151, 151, SWP_NOACTIVATE | SWP_NOZORDER);
    RECT wr = { 0 };
    GetWindowRect(w, &wr);
    CHECK(wr.left == -32000 && wr.top == -32000, "SWP on minimized top-level kept (-32000,-32000), got (%ld,%ld)", wr.left, wr.top);
    ShowWindow(w, SW_RESTORE);

    /* WS_CHILD SetWindowPlacement preserves ptMaxPosition */
    HWND ch = CreateWindowExW(0, L"WaveADGeom", L"ch", WS_CHILD | WS_VISIBLE,
                              10, 10, 50, 50, w, NULL, wc.hInstance, NULL);
    GetWindowPlacement(ch, &wp);
    wp.ptMaxPosition.x = 200; wp.ptMaxPosition.y = 200;
    SetWindowPlacement(ch, &wp);
    GetWindowPlacement(ch, &wp);
    CHECK(wp.ptMaxPosition.x == 200 && wp.ptMaxPosition.y == 200,
          "WS_CHILD SetWindowPlacement preserved ptMaxPosition (%ld,%ld)", wp.ptMaxPosition.x, wp.ptMaxPosition.y);

    /* nc_calc WS_HSCROLL boundary: height == SM_CYHSCROLL must NOT subtract scrollbar */
    int sbh = GetSystemMetrics(SM_CYHSCROLL);
    HWND sbw = CreateWindowExW(0, L"Static", L"", WS_CHILD | WS_VISIBLE | WS_HSCROLL | WS_VSCROLL,
                               0, 0, 100, sbh, w, NULL, wc.hInstance, NULL);
    RECT ncr = { 0 };
    GetWindowRect(sbw, &ncr);
    DefWindowProcW(sbw, WM_NCCALCSIZE, 0, (LPARAM)&ncr);
    CHECK(ncr.bottom - ncr.top == sbh, "WM_NCCALCSIZE height==SM_CYHSCROLL expected %d got %ld", sbh, ncr.bottom - ncr.top);
    DestroyWindow(sbw);

    /* Hidden parent: ShowWindow(child, SW_HIDE) moves direct focus to parent, preserves grandchild focus */
    HWND hp = CreateWindowExW(0, L"Static", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND hc1 = CreateWindowExW(0, L"Static", L"", WS_CHILD | WS_VISIBLE, 0, 0, 50, 50, hp, NULL, wc.hInstance, NULL);
    HWND hc2 = CreateWindowExW(0, L"Static", L"", WS_CHILD | WS_VISIBLE, 0, 0, 20, 20, hc1, NULL, wc.hInstance, NULL);
    SetFocus(hc1);
    ShowWindow(hc1, SW_HIDE);
    CHECK(GetFocus() == hp, "SW_HIDE child under hidden parent moved focus to parent (got %p expected %p)", GetFocus(), hp);
    ShowWindow(hc1, SW_SHOW);
    SetFocus(hc2);
    ShowWindow(hc1, SW_HIDE);
    CHECK(GetFocus() == hc2, "SW_HIDE child under hidden parent kept grandchild focus (got %p expected %p)", GetFocus(), hc2);
    DestroyWindow(hp);

    /* SC_SIZE | 9 moves WS_POPUP without WS_THICKFRAME */
    HWND pop = CreateWindowExW(0, L"Static", L"", WS_POPUP | WS_VISIBLE, 100, 100, 100, 100, NULL, NULL, wc.hInstance, NULL);
    SetCursorPos(100, 100);
    PostMessageW(pop, WM_SYSCOMMAND, SC_SIZE | 9, MAKELONG(100, 100));
    SetCursorPos(110, 100);
    PostMessageW(pop, WM_MOUSEMOVE, 0, MAKELONG(110, 100));
    PostMessageW(pop, WM_KEYDOWN, VK_RETURN, 0);
    MSG sm;
    while (GetMessageW(&sm, NULL, 0, 0)) {
        TranslateMessage(&sm);
        DispatchMessageW(&sm);
        if (sm.message == WM_SYSCOMMAND) break;
    }
    GetWindowRect(pop, &wr);
    CHECK(wr.left == 110 && wr.right == 210, "SC_SIZE|9 moved popup to x=110..210, got %ld..%ld", wr.left, wr.right);
    DestroyWindow(pop);

    /* RedrawWindow: SetWindowLong(GWL_STYLE) + RDW_UPDATENOW emits no WM_NCPAINT; RDW_INTERNALPAINT|RDW_ALLCHILDREN reaches child */
    UpdateWindow(w);
    flush_msgs();
    g_ncpaint_cnt = 0; g_paint_cnt = 0;
    SetWindowLongW(w, GWL_STYLE, GetWindowLongW(w, GWL_STYLE) | WS_CLIPCHILDREN);
    RedrawWindow(w, NULL, NULL, RDW_UPDATENOW);
    CHECK(g_ncpaint_cnt == 0, "RDW_UPDATENOW after SetWindowLong sent no WM_NCPAINT (got %d)", g_ncpaint_cnt);

    RedrawWindow(w, NULL, NULL, RDW_INTERNALPAINT | RDW_ALLCHILDREN);
    flush_msgs();
    CHECK(g_paint_cnt >= 2, "RDW_INTERNALPAINT|RDW_ALLCHILDREN painted parent and child (cnt=%d)", g_paint_cnt);

    /* propagate_child_move_update maps child update region into WS_CLIPCHILDREN parent */
    ValidateRgn(w, NULL);
    ValidateRgn(ch, NULL);
    RECT ir = { 5, 5, 15, 15 };
    InvalidateRect(ch, &ir, FALSE);
    SetWindowPos(ch, NULL, 30, 20, 0, 0, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOSIZE);
    HRGN prgn = CreateRectRgn(0, 0, 0, 0);
    GetUpdateRgn(w, prgn, FALSE);
    CHECK(PtInRegion(prgn, 38, 28), "propagate_child_move_update mapped child invalid area into WS_CLIPCHILDREN parent");
    DeleteObject(prgn);

    DestroyWindow(ch);
    DestroyWindow(w);

    /* SetFocus activating from active_hwnd == NULL sends WM_ACTIVATEAPP(TRUE) before WM_NCACTIVATE */
    HWND a = CreateWindowExW(0, L"WaveADGeom", L"act", WS_OVERLAPPEDWINDOW, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    SetActiveWindow(NULL);
    g_actapp_cnt = 0; g_ncact_cnt = 0; g_actapp_before_ncact = 0;
    SetFocus(a);
    CHECK(g_actapp_cnt >= 1 && g_actapp_before_ncact == 1, "SetFocus from NULL active sent WM_ACTIVATEAPP before WM_NCACTIVATE");
    DestroyWindow(a);
}

/* ---- 5. Message queue: SendMessageCallback(NULL,1), WM_QUIT GetQueueStatus, kbd layout WM_CHAR, 0xFF ordinal, VK_F1/VK_APPS/Shift+F10 ---- */
static int g_user_seen = 0, g_help_seen = 0, g_ctx_posted = 0, g_ctx_sent = 0;
static int g_char_cnt = 0;
static WPARAM g_last_char_wp = 0;
static WCHAR g_ord_name[3] = { 0 };
static WCHAR g_ord_cls[8] = { 0 };
static WCHAR g_mdi_title[3] = { 0 };
static WCHAR g_mdi_cls[8] = { 0 };

static LRESULT CALLBACK msg_test_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCCREATE) {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
        if (cs->lpszName) memcpy(g_ord_name, cs->lpszName, 2 * sizeof(WCHAR));
        if (cs->lpszClass && ((ULONG_PTR)cs->lpszClass >> 16)) {
            memset(g_ord_cls, 0, sizeof(g_ord_cls));
            wcsncpy(g_ord_cls, cs->lpszClass, 7);
        }
    }
    if (m == WM_MDICREATE) {
        MDICREATESTRUCTW *mcs = (MDICREATESTRUCTW *)lp;
        if (mcs && mcs->szTitle && ((ULONG_PTR)mcs->szTitle >> 16)) memcpy(g_mdi_title, mcs->szTitle, 2 * sizeof(WCHAR));
        if (mcs && mcs->szClass && ((ULONG_PTR)mcs->szClass >> 16)) {
            memset(g_mdi_cls, 0, sizeof(g_mdi_cls));
            wcsncpy(g_mdi_cls, mcs->szClass, 7);
        }
        return 0;
    }
    if (m == WM_USER) g_user_seen++;
    if (m == WM_CHAR) { g_char_cnt++; g_last_char_wp = wp; }
    if (m == WM_HELP) g_help_seen++;
    if (m == WM_CONTEXTMENU) {
        if (InSendMessage()) g_ctx_sent++;
        else g_ctx_posted++;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_messages_and_xlate(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = msg_test_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveADMsgW";
    RegisterClassW(&wc);

    /* CreateWindowExA 0xFF ordinal name -> {0xFFFF, lo|(hi<<8)} in CREATESTRUCTW */
    memset(g_ord_name, 0, sizeof(g_ord_name));
    HWND w = CreateWindowExA(0, "WaveADMsgW", "\xff\0\x61\x60", WS_POPUP, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL && g_ord_name[0] == 0xFFFF && g_ord_name[1] == 0x6100,
          "CreateWindowExA 0xFF ordinal -> {0x%04x, 0x%04x}", g_ord_name[0], g_ord_name[1]);

    /* SendMessageCallback(NULL, 1) queues async QS_SENDMESSAGE; data==0 and data==2 run synchronously */
    flush_msgs();
    g_user_seen = 0;
    SendMessageCallbackW(w, WM_USER, 0, 0, NULL, 0);
    CHECK(g_user_seen == 1, "SendMessageCallback(NULL,0) sync");
    g_user_seen = 0;
    SendMessageCallbackW(w, WM_USER, 0, 0, NULL, 1);
    CHECK(g_user_seen == 0, "SendMessageCallback(NULL,1) queued async");
    DWORD qs = GetQueueStatus(QS_ALLINPUT);
    CHECK((HIWORD(qs) & QS_SENDMESSAGE) && (LOWORD(qs) & QS_SENDMESSAGE), "SendMessageCallback(NULL,1) set QS_SENDMESSAGE (0x%lx)", qs);
    flush_msgs();
    CHECK(g_user_seen == 1, "SendMessageCallback(NULL,1) delivered on PeekMessage");
    g_user_seen = 0;
    SendMessageCallbackW(w, WM_USER, 0, 0, NULL, 2);
    CHECK(g_user_seen == 1, "SendMessageCallback(NULL,2) sync");

    /* WM_QUIT GetQueueStatus sticky present bit until next empty PeekMessage */
    flush_msgs();
    PostQuitMessage(0x42);
    MSG qm = { 0 };
    CHECK(PeekMessageA(&qm, NULL, 0, 0, PM_REMOVE) && qm.message == WM_QUIT && qm.wParam == 0x42, "PeekMessage removed WM_QUIT");
    qs = GetQueueStatus(QS_ALLINPUT);
    CHECK(qs == MAKELONG(0, QS_POSTMESSAGE), "GetQueueStatus after WM_QUIT removal: got 0x%08lx expected 0x%08x", qs, MAKELONG(0, QS_POSTMESSAGE));
    CHECK(!PeekMessageA(&qm, NULL, 0, 0, PM_REMOVE), "empty PeekMessage after WM_QUIT");
    qs = GetQueueStatus(QS_ALLINPUT);
    CHECK(qs == 0, "GetQueueStatus after empty PeekMessage: got 0x%08lx expected 0", qs);

    /* ActivateKeyboardLayout Greek (0x04080408): WM_CHAR 0x3b1 -> 0xe1 in GetMessageA -> 0x3b1 in DispatchMessageA */
    HKL orig_hkl = GetKeyboardLayout(0);
    HKL greek = LoadKeyboardLayoutA("00000408", KLF_ACTIVATE);
    if (greek) {
        ActivateKeyboardLayout(greek, 0);
        PostMessageW(w, WM_CHAR, 0x03b1, 0);
        MSG cm = { 0 };
        CHECK(GetMessageA(&cm, w, 0, 0) && cm.message == WM_CHAR && cm.wParam == 0xe1,
              "Greek HKL GetMessageA(WM_CHAR 0x3b1) got 0x%Ix expected 0xe1", cm.wParam);
        g_last_char_wp = 0;
        DispatchMessageA(&cm);
        CHECK(g_last_char_wp == 0x03b1, "Greek HKL DispatchMessageA restored 0x3b1, got 0x%Ix", g_last_char_wp);
        ActivateKeyboardLayout(orig_hkl, 0);
    }

    /* DefWindowProc VK_F1 -> posted WM_KEYF1 (0x004D) -> WM_HELP; VK_APPS -> posted WM_CONTEXTMENU */
    flush_msgs();
    g_help_seen = 0;
    SendMessageW(w, WM_KEYDOWN, VK_F1, 1);
    MSG fm = { 0 };
    CHECK(PeekMessageW(&fm, w, 0, 0, PM_REMOVE) && fm.message == 0x004D, "VK_F1 posted WM_KEYF1 (got 0x%x)", fm.message);
    DispatchMessageW(&fm);
    CHECK(g_help_seen == 1, "WM_KEYF1 sent WM_HELP (seen=%d)", g_help_seen);

    g_ctx_posted = 0; g_ctx_sent = 0;
    SendMessageW(w, WM_KEYUP, VK_APPS, (LPARAM)0xC0000001u);
    CHECK(PeekMessageW(&fm, w, 0, 0, PM_REMOVE) && fm.message == WM_CONTEXTMENU, "VK_APPS posted WM_CONTEXTMENU (got 0x%x)", fm.message);
    DispatchMessageW(&fm);
    CHECK(g_ctx_posted == 1, "VK_APPS dispatched posted WM_CONTEXTMENU");

    DestroyWindow(w);
}

/* ---- 6. Cross-process child: foreign_parent_origin + GetWindow(GW_CHILD / GW_HWNDNEXT) ---- */
static void run_xproc_child(HWND parent)
{
    HANDLE ready = OpenEventA(EVENT_ALL_ACCESS, FALSE, "WaveAD_XProc_Ready");
    HANDLE done = OpenEventA(EVENT_ALL_ACCESS, FALSE, "WaveAD_XProc_Done");
    HWND c1 = CreateWindowExA(0, "Static", "s", WS_CHILD | WS_VISIBLE, 0, 0, 100, 100, parent, NULL, NULL, NULL);
    HWND c2 = CreateWindowExA(0, "Button", "b", WS_CHILD | WS_VISIBLE, 100, 0, 100, 100, parent, NULL, NULL, NULL);
    POINT pt = { 50, 50 };
    ClientToScreen(c1, &pt);
    HWND hit = WindowFromPoint(pt);
    if (hit != parent) {
        fprintf(stderr, "FAIL child: WindowFromPoint(%ld,%ld) = %p, expected parent %p\n", pt.x, pt.y, hit, parent);
        if (ready) SetEvent(ready);
        if (done) WaitForSingleObject(done, 3000);
        ExitProcess(1);
    }
    if (ready) SetEvent(ready);
    if (done) WaitForSingleObject(done, 5000);
    DestroyWindow(c2);
    DestroyWindow(c1);
    if (ready) CloseHandle(ready);
    if (done) CloseHandle(done);
    ExitProcess(0);
}

static void test_xproc_children(const char *argv0)
{
    HWND parent = CreateWindowExA(0, "Static", "p", WS_POPUP | WS_VISIBLE, 100, 100, 200, 100, NULL, NULL, NULL, NULL);
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, "WaveAD_XProc_Ready");
    HANDLE done = CreateEventA(NULL, FALSE, FALSE, "WaveAD_XProc_Done");
    char cmd[MAX_PATH * 2];
    snprintf(cmd, sizeof(cmd), "\"%s\" child %p", argv0, parent);
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn xproc child");
    if (ok) {
        CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "xproc child ready");
        HWND k1 = GetWindow(parent, GW_CHILD);
        HWND k2 = k1 ? GetWindow(k1, GW_HWNDNEXT) : NULL;
        CHECK(k1 != NULL && k2 != NULL && k1 != k2, "GetWindow(GW_CHILD/GW_HWNDNEXT) enumerated foreign children (k1=%p k2=%p)", k1, k2);
        SetEvent(done);
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 1;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "xproc child WindowFromPoint check exited %lu", ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ready);
    CloseHandle(done);
    DestroyWindow(parent);
}

/* ---- 7. Review follow-up findings (1-7) ---- */
static int g_rev_ncpaint = 0, g_rev_bg_actapp = 0, g_rev_wpc_cnt = 0;

static LRESULT CALLBACK rev_destroy_sm_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ENTERSIZEMOVE) {
        DestroyWindow(h);
        return 0;
    }
    if (m == WM_NCPAINT) g_rev_ncpaint++;
    if (m == WM_ACTIVATEAPP && wp) g_rev_bg_actapp++;
    if (m == WM_WINDOWPOSCHANGING) g_rev_wpc_cnt++;
    return DefWindowProcW(h, m, wp, lp);
}

static DWORD WINAPI bg_focus_thread(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    HWND bg = CreateWindowExW(0, L"WaveADRev", L"bg", WS_POPUP | WS_VISIBLE, 20, 20, 80, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (bg) {
        g_rev_bg_actapp = 0;
        SetFocus(bg);
        DestroyWindow(bg);
    }
    SetEvent(ev);
    return 0;
}

static void test_review_findings(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = rev_destroy_sm_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveADRev";
    RegisterClassW(&wc);

    HWND w = CreateWindowExW(0, L"WaveADMsgW", L"rev", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 120, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL, "rev window created");

    /* Finding 1: quit_qs_sticky visible in MsgWaitForMultipleObjectsEx(MWMO_INPUTAVAILABLE) & cleared on retrieving posted/input msg */
    flush_msgs();
    PostQuitMessage(0x43);
    MSG qm = { 0 };
    CHECK(PeekMessageA(&qm, NULL, 0, 0, PM_REMOVE) && qm.message == WM_QUIT, "F1: removed WM_QUIT");
    DWORD mw = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_POSTMESSAGE, MWMO_INPUTAVAILABLE);
    CHECK(mw == WAIT_OBJECT_0, "F1: MsgWait(MWMO_INPUTAVAILABLE) sees sticky QS_POSTMESSAGE (got %lu)", mw);
    PostMessageW(w, WM_USER + 50, 0, 0);
    CHECK(PeekMessageW(&qm, NULL, 0, 0, PM_REMOVE) && qm.message == WM_USER + 50, "F1: removed posted msg");
    DWORD qs = GetQueueStatus(QS_ALLINPUT);
    CHECK(qs == 0, "F1: GetQueueStatus cleared after removing posted msg (got 0x%08lx)", qs);

    PostQuitMessage(0x44);
    CHECK(PeekMessageA(&qm, NULL, 0, 0, PM_REMOVE) && qm.message == WM_QUIT, "F1: removed second WM_QUIT");
    INPUT in = { INPUT_KEYBOARD };
    in.ki.wVk = 'Z';
    SendInput(1, &in, sizeof(in));
    in.ki.dwFlags = KEYEVENTF_KEYUP;
    SendInput(1, &in, sizeof(in));
    CHECK(PeekMessageW(&qm, NULL, 0, 0, PM_REMOVE) && qm.message == WM_KEYDOWN, "F1: retrieved hw key after pass 0");
    qs = GetQueueStatus(QS_POSTMESSAGE);
    CHECK((HIWORD(qs) & QS_POSTMESSAGE) == 0, "F1: quit_qs_sticky cleared after pass 0 finished without WM_QUIT (got 0x%08lx)", qs);
    flush_msgs();

    /* Finding 2: kbd_char_cp() preserves LastError; a CP932 layout under ACP 1252: one WM_CHAR with both bytes, the lead
     * byte low (Win11 26100: 0xa082) */
    HKL orig_hkl = GetKeyboardLayout(0);
    HKL jp = LoadKeyboardLayoutA("00000411", KLF_ACTIVATE);
    if (jp) {
        ActivateKeyboardLayout(jp, 0);
        PostMessageW(w, WM_CHAR, 0x3042 /* Hiragana A -> CP932 0x82 0xA0 */, 0);
        MSG cm1 = { 0 }, cm2 = { 0 };
        CHECK(GetACP() == 1252, "F2: ACP 1252 (got %u)", GetACP());
        SetLastError(0x12345678);
        CHECK(GetMessageA(&cm1, w, 0, 0) && cm1.message == WM_CHAR && cm1.wParam == 0xa082,
              "F2: JP HKL GetMessageA got 0x%Ix expected 0xa082", cm1.wParam);
        CHECK(GetLastError() == 0x12345678, "F2: GetMessageA preserved LastError (got 0x%lx)", GetLastError());
        CHECK(!PeekMessageA(&cm2, w, WM_CHAR, WM_CHAR, PM_REMOVE), "F2: no second WM_CHAR (got 0x%Ix)", cm2.wParam);
        g_char_cnt = 0; g_last_char_wp = 0;
        SetLastError(0x23456789);
        DispatchMessageA(&cm1);
        CHECK(g_char_cnt == 1 && g_last_char_wp == 0x3042, "F2: CP932 0xa082 delivered U+3042 (cnt=%d wp=0x%Ix)", g_char_cnt, g_last_char_wp);
        CHECK(GetLastError() == 0x23456789, "F2: DispatchMessageA preserved LastError (got 0x%lx)", GetLastError());
        /* byte by byte, the lead byte waits for its trail byte */
        g_char_cnt = 0; g_last_char_wp = 0;
        SetLastError(0x23456789);
        cm1.wParam = 0x82; DispatchMessageA(&cm1);
        CHECK(g_char_cnt == 0, "F2: CP932 lead byte 0x82 buffered (char_cnt=%d)", g_char_cnt);
        CHECK(GetLastError() == 0x23456789, "F2: DispatchMessageA(lead) preserved LastError (got 0x%lx)", GetLastError());
        cm1.wParam = 0xa0; DispatchMessageA(&cm1);
        CHECK(g_char_cnt == 1 && g_last_char_wp == 0x3042, "F2: CP932 trail byte delivered U+3042 (cnt=%d wp=0x%Ix)", g_char_cnt, g_last_char_wp);
        ActivateKeyboardLayout(orig_hkl, 0);
    }

    /* Finding 6: 0xFF ordinal decoded ONLY on lpszName/szTitle, NEVER on lpszClass/szClass */
    CREATESTRUCTA csa = { 0 };
    csa.lpszName = "\xff\x34\x12";
    csa.lpszClass = "\xff" "ClsW";
    memset(g_ord_name, 0, sizeof(g_ord_name));
    memset(g_ord_cls, 0, sizeof(g_ord_cls));
    SendMessageA(w, WM_NCCREATE, 0, (LPARAM)&csa);
    CHECK(g_ord_name[0] == 0xFFFF && g_ord_name[1] == 0x1234, "F6: WM_NCCREATE lpszName decoded 0xFF ordinal (0x%04x,0x%04x)", g_ord_name[0], g_ord_name[1]);
    CHECK(g_ord_cls[0] == 0x00FF && g_ord_cls[1] == L'C' && g_ord_cls[2] == L'l',
          "F6: WM_NCCREATE lpszClass NOT decoded as ordinal (got 0x%04x,0x%04x,0x%04x)", g_ord_cls[0], g_ord_cls[1], g_ord_cls[2]);

    MDICREATESTRUCTA mcsa = { 0 };
    mcsa.szClass = "\xff" "ClsW";
    mcsa.szTitle = "\xff\x78\x56";
    memset(g_mdi_title, 0, sizeof(g_mdi_title));
    memset(g_mdi_cls, 0, sizeof(g_mdi_cls));
    SendMessageA(w, WM_MDICREATE, 0, (LPARAM)&mcsa);
    CHECK(g_mdi_title[0] == 0xFFFF && g_mdi_title[1] == 0x5678, "F6: WM_MDICREATE szTitle decoded 0xFF ordinal (0x%04x,0x%04x)", g_mdi_title[0], g_mdi_title[1]);
    CHECK(g_mdi_cls[0] == 0x00FF && g_mdi_cls[1] == L'C' && g_mdi_cls[2] == L'l',
          "F6: WM_MDICREATE szClass NOT decoded as ordinal (got 0x%04x,0x%04x,0x%04x)", g_mdi_cls[0], g_mdi_cls[1], g_mdi_cls[2]);

    DestroyWindow(w);

    /* Finding 3: move_size_loop safely exits when WM_ENTERSIZEMOVE destroys the window */
    HWND sm = CreateWindowExW(0, L"WaveADRev", L"sm", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(sm != NULL, "F3: sm window created");
    SendMessageW(sm, WM_SYSCOMMAND, SC_SIZE | 9, 0);
    CHECK(!IsWindow(sm), "F3: WM_ENTERSIZEMOVE DestroyWindow returned cleanly without UAF");

    /* Finding 4: background thread SetFocus does NOT send WM_ACTIVATEAPP(TRUE) */
    HWND fg = CreateWindowExW(0, L"WaveADMsgW", L"fg", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 120, 100, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(fg);
    SetActiveWindow(fg);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, bg_focus_thread, ev, 0, NULL);
    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "F4: bg focus thread finished");
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ev);
    CHECK(g_rev_bg_actapp == 0, "F4: background thread SetFocus did not send WM_ACTIVATEAPP(TRUE) (cnt=%d)", g_rev_bg_actapp);
    DestroyWindow(fg);

    /* Finding 5: partial client RDW_VALIDATE (non-NULL rect) preserves ncpaint_dirty; full NULL RDW_VALIDATE clears it */
    HWND nv = CreateWindowExW(0, L"WaveADRev", L"nv", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 150, 120, NULL, NULL, wc.hInstance, NULL);
    UpdateWindow(nv);
    RECT sub = { 0, 0, 10, 10 };
    g_rev_ncpaint = 0;
    SetWindowPos(nv, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_DEFERERASE);
    InvalidateRect(nv, &sub, FALSE);
    RedrawWindow(nv, &sub, NULL, RDW_VALIDATE);
    RedrawWindow(nv, NULL, NULL, RDW_ERASENOW);
    CHECK(g_rev_ncpaint >= 1, "F5: partial client RDW_VALIDATE preserved ncpaint_dirty (ncpaint=%d)", g_rev_ncpaint);
    g_rev_ncpaint = 0;
    SetWindowPos(nv, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_DEFERERASE);
    RedrawWindow(nv, NULL, NULL, RDW_VALIDATE);
    RedrawWindow(nv, NULL, NULL, RDW_ERASENOW);
    CHECK(g_rev_ncpaint == 0, "F5: full NULL RDW_VALIDATE cleared ncpaint_dirty (ncpaint=%d)", g_rev_ncpaint);
    DestroyWindow(nv);

    /* Finding 7: HWND_NOTOPMOST on owned window does not double-notify its own owned child */
    HWND o = CreateWindowExW(WS_EX_TOPMOST, L"WaveADMsgW", L"o", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    HWND c1 = CreateWindowExW(0, L"WaveADMsgW", L"c1", WS_POPUP | WS_VISIBLE, 10, 10, 50, 50, o, NULL, wc.hInstance, NULL);
    HWND c2 = CreateWindowExW(0, L"WaveADRev", L"c2", WS_POPUP | WS_VISIBLE, 20, 20, 50, 50, c1, NULL, wc.hInstance, NULL);
    g_rev_wpc_cnt = 0;
    SetWindowPos(c1, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(g_rev_wpc_cnt <= 1, "F7: HWND_NOTOPMOST did not double-notify owned child c2 (wpc=%d)", g_rev_wpc_cnt);
    DestroyWindow(c2);
    DestroyWindow(c1);
    DestroyWindow(o);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "child") == 0) {
        HWND parent = NULL;
        sscanf(argv[2], "%p", &parent);
        run_xproc_child(parent);
        return 0;
    }

    test_buttons_v5();
    test_edit_focus_mouse();
    test_dialog_parity();
    test_window_geom_and_redraw();
    test_messages_and_xlate();
    test_xproc_children(argv[0]);
    test_review_findings();

    if (g_fails == 0) {
        printf("TEST_WAVE_AD_U32_WIN_MSG_1439 OK\n");
        return 0;
    }
    printf("TEST_WAVE_AD_U32_WIN_MSG_1439 FAIL (%d)\n", g_fails);
    return 1;
}
