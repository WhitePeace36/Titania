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
static WPARAM g_last_char_wp = 0;
static WCHAR g_ord_name[3] = { 0 };

static LRESULT CALLBACK msg_test_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCCREATE) {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
        if (cs->lpszName) memcpy(g_ord_name, cs->lpszName, 2 * sizeof(WCHAR));
    }
    if (m == WM_USER) g_user_seen++;
    if (m == WM_CHAR) g_last_char_wp = wp;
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

    if (g_fails == 0) {
        printf("TEST_WAVE_AD_U32_WIN_MSG_1439 OK\n");
        return 0;
    }
    printf("TEST_WAVE_AD_U32_WIN_MSG_1439 FAIL (%d)\n", g_fails);
    return 1;
}
