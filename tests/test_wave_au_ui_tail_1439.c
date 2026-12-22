/*
 * test_wave_au_ui_tail_1439.c — Wave AU (1439) Win11 26100 comctl32/user32 UI tail regression tests:
 *   1. treeview.cpp (comctl32:treeview:929 focus_seq parity):
 *      - WM_KILLFOCUS on a visible TreeView with selection repaints via InvalidateRect(FALSE) +
 *        UpdateWindow without triggering a stray WM_ERASEBKGND (0x0014).
 *      - TVM_EDITLABEL focuses the label edit control before showing it so WM_KILLFOCUS/WM_PAINT
 *        and Edit WM_SETFOCUS deliver EN_SETFOCUS before any WM_CTLCOLOREDIT, while preserving
 *        focus across ScrollWindowEx(..., SW_SCROLLCHILDREN).
 *      - TVN_BEGINLABELEDIT returning TRUE cancels editing without stealing focus or showing edit.
 *      - TVN_BEGINLABELEDIT modifying edit text via SetWindowText preserves and selects the new text.
 *   2. stdctrls.cpp (comctl32:misc:1027 Button BS_OWNERDRAW v6 vs v5 WM_ERASEBKGND parity):
 *      - v6 BS_OWNERDRAW sends WM_CTLCOLORBTN in WM_ERASEBKGND and again in WM_PAINT (2 total on
 *        RedrawWindow with RDW_INVALIDATE|RDW_ERASE|RDW_UPDATENOW|RDW_ERASENOW|RDW_FRAME).
 *      - v5 BS_OWNERDRAW does NOT send WM_CTLCOLORBTN in WM_ERASEBKGND (1 total on RedrawWindow).
 *      - v6 BS_PUSHBUTTON does NOT send WM_CTLCOLORBTN in WM_ERASEBKGND.
 *      - v6 BS_OWNERDRAW WM_ERASEBKGND with NULL HDC is safe (0 WM_CTLCOLORBTN, returns 1).
 *      - Reentrant DestroyWindow inside WM_CTLCOLORBTN during v6 BS_OWNERDRAW WM_ERASEBKGND is safe.
 *   3. combobox.c (Win11 26100 ComboBox dropped list height & ComboLBox style/exstyle parity):
 *      - CBS_DROPDOWNLIST without CBS_NOINTEGRALHEIGHT holding 3 items drops to exact height
 *        3 * LB_GETITEMHEIGHT + 2 (not 150 - closed).
 *      - ComboLBox always reports WS_CHILD (never WS_POPUP) and gains WS_EX_TOPMOST while dropped.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_checks, g_fails;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fails++; \
    } \
} while (0)

static HANDLE activate_v6(ULONG_PTR *cookie, char *mf_path, size_t mf_cap)
{
    static const char manifest_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <dependency><dependentAssembly>\r\n"
        "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\r\n"
        "  </dependentAssembly></dependency>\r\n"
        "</assembly>\r\n";
    char tmp_dir[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmp_dir), tmp_dir);
    if (!n || n >= sizeof(tmp_dir) - 32) return INVALID_HANDLE_VALUE;
    snprintf(mf_path, mf_cap, "%swau_cc6_%lu.manifest", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    DWORD wr = 0;
    WriteFile(hf, manifest_xml, (DWORD)(sizeof(manifest_xml) - 1), &wr, NULL);
    CloseHandle(hf);
    ACTCTXA ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = mf_path;
    HANDLE hctx = CreateActCtxA(&ac);
    if (hctx != INVALID_HANDLE_VALUE && !ActivateActCtx(hctx, cookie)) {
        ReleaseActCtx(hctx);
        DeleteFileA(mf_path);
        return INVALID_HANDLE_VALUE;
    }
    return hctx;
}

static void deactivate_v6(HANDLE hctx, ULONG_PTR cookie, const char *mf_path)
{
    if (hctx != INVALID_HANDLE_VALUE) {
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hctx);
    }
    if (mf_path && mf_path[0]) DeleteFileA(mf_path);
}

static void flush_msgs(void)
{
    MSG m;
    for (int i = 0; i < 64 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); i++) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

/* ---- 1. TreeView TVM_EDITLABEL focus order & WM_KILLFOCUS non-erase repaint ---- */

enum {
    TV_EV_KILLFOCUS = 1,
    TV_EV_PAINT,
    TV_EV_ERASEBKGND,
    TV_EV_CTLCOLOREDIT,
    TV_EV_EN_SETFOCUS,
    TV_EV_PARENTNOTIFY_CREATE
};

static int g_tv_ev[64], g_tv_ev_n;
static int g_tv_recording;
static WNDPROC g_tv_orig_proc;
static int g_tv_begin_cancel;
static int g_tv_begin_alter;
static int g_tv_begin_end_now;
static int g_tv_begin_destroy_ed;
static int g_tv_killfocus_destroy_ed;
static int g_tv_begin_calls;
static int g_tv_killfocus_destroyed;

static void tv_rec(int ev)
{
    if (g_tv_recording && g_tv_ev_n < 64) g_tv_ev[g_tv_ev_n++] = ev;
}

static LRESULT CALLBACK tv_sub_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_KILLFOCUS) tv_rec(TV_EV_KILLFOCUS);
    else if (msg == WM_PAINT) tv_rec(TV_EV_PAINT);
    else if (msg == WM_ERASEBKGND) tv_rec(TV_EV_ERASEBKGND);
    else if (msg == WM_CTLCOLOREDIT) tv_rec(TV_EV_CTLCOLOREDIT);
    else if (msg == WM_COMMAND && HIWORD(wp) == EN_SETFOCUS) tv_rec(TV_EV_EN_SETFOCUS);
    else if (msg == WM_PARENTNOTIFY && LOWORD(wp) == WM_CREATE) tv_rec(TV_EV_PARENTNOTIFY_CREATE);
    return CallWindowProcW(g_tv_orig_proc, hwnd, msg, wp, lp);
}

static LRESULT CALLBACK tv_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NOTIFY) {
        NMHDR *hdr = (NMHDR *)lp;
        if (hdr && (hdr->code == TVN_BEGINLABELEDITA || hdr->code == TVN_BEGINLABELEDITW)) {
            g_tv_begin_calls++;
            if (g_tv_begin_cancel) return TRUE;
            if (g_tv_begin_end_now) {
                SendMessageW(hdr->hwndFrom, TVM_ENDEDITLABELNOW, TRUE, 0);
                return FALSE;
            }
            if (g_tv_begin_destroy_ed) {
                HWND ed = (HWND)SendMessageW(hdr->hwndFrom, TVM_GETEDITCONTROL, 0, 0);
                if (ed) DestroyWindow(ed);
                return FALSE;
            }
            if (g_tv_begin_alter) {
                HWND ed = (HWND)SendMessageW(hdr->hwndFrom, TVM_GETEDITCONTROL, 0, 0);
                if (ed) SetWindowTextW(ed, L"AlteredText");
            }
            return FALSE;
        }
        if (hdr && hdr->code == NM_KILLFOCUS && g_tv_killfocus_destroy_ed) {
            HWND ed = (HWND)SendMessageW(hdr->hwndFrom, TVM_GETEDITCONTROL, 0, 0);
            if (ed) {
                g_tv_killfocus_destroy_ed = 0;
                g_tv_killfocus_destroyed = 1;
                DestroyWindow(ed);
            }
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_treeview_focus_and_editlabel(HINSTANCE inst)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = tv_parent_proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"WaveAUTVParent";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"WaveAUTVParent", L"tv", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               20, 20, 260, 180, NULL, NULL, inst, NULL);
    CHECK(par != NULL, "create tv parent");

    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"",
                              WS_CHILD | WS_VISIBLE | WS_TABSTOP | TVS_HASLINES | TVS_HASBUTTONS | TVS_EDITLABELS,
                              0, 0, 120, 90, par, (HMENU)301, inst, NULL);
    CHECK(tv != NULL, "create treeview");

    HWND sib = CreateWindowExW(0, L"Edit", L"sib", WS_CHILD | WS_VISIBLE,
                               130, 0, 80, 24, par, (HMENU)302, inst, NULL);
    CHECK(sib != NULL, "create sibling edit");

    TVINSERTSTRUCTW ins;
    memset(&ins, 0, sizeof(ins));
    ins.hParent = TVI_ROOT;
    ins.hInsertAfter = TVI_LAST;
    ins.item.mask = TVIF_TEXT;
    ins.item.pszText = L"Root";
    HTREEITEM hRoot = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    CHECK(hRoot != NULL, "insert root");

    ins.hParent = hRoot;
    ins.item.pszText = L"Child";
    HTREEITEM hChild = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    ins.item.pszText = L"Child1";
    HTREEITEM hChild1 = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    ins.item.pszText = L"A really long child label";
    HTREEITEM hChild2 = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    CHECK(hChild && hChild1 && hChild2, "insert children");

    SendMessageW(tv, TVM_EXPAND, TVE_EXPAND, (LPARAM)hRoot);
    SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)hChild);
    SetFocus(tv);
    UpdateWindow(par);
    flush_msgs();

    g_tv_orig_proc = (WNDPROC)SetWindowLongPtrW(tv, GWLP_WNDPROC, (LONG_PTR)tv_sub_proc);

    /* Case 1a: TVM_EDITLABELW delivers WM_KILLFOCUS -> WM_PAINT (no WM_ERASEBKGND) -> EN_SETFOCUS before WM_CTLCOLOREDIT */
    g_tv_ev_n = 0;
    g_tv_begin_cancel = 0;
    g_tv_begin_alter = 0;
    g_tv_begin_calls = 0;
    g_tv_recording = 1;
    HWND ed = (HWND)SendMessageW(tv, TVM_EDITLABELW, 0, (LPARAM)hChild);
    g_tv_recording = 0;
    CHECK(ed != NULL && IsWindow(ed), "TVM_EDITLABELW returned edit handle");
    CHECK(IsWindowVisible(ed), "label edit visible after TVM_EDITLABELW");
    CHECK(GetFocus() == ed, "label edit has focus");
    CHECK(g_tv_begin_calls == 1, "TVN_BEGINLABELEDIT fired once (%d)", g_tv_begin_calls);

    ScrollWindowEx(tv, -10, 0, NULL, NULL, NULL, NULL, SW_SCROLLCHILDREN);
    CHECK(GetFocus() == ed, "label edit keeps focus after ScrollWindowEx");

    int idx_kf = -1, idx_paint = -1, idx_en = -1, idx_ctl = -1, idx_erase = -1;
    for (int i = 0; i < g_tv_ev_n; i++) {
        if (g_tv_ev[i] == TV_EV_KILLFOCUS && idx_kf < 0) idx_kf = i;
        else if (g_tv_ev[i] == TV_EV_PAINT && idx_kf >= 0 && idx_paint < 0) idx_paint = i;
        else if (g_tv_ev[i] == TV_EV_EN_SETFOCUS && idx_en < 0) idx_en = i;
        else if (g_tv_ev[i] == TV_EV_CTLCOLOREDIT && idx_ctl < 0) idx_ctl = i;
        else if (g_tv_ev[i] == TV_EV_ERASEBKGND && idx_kf >= 0 && idx_erase < 0) idx_erase = i;
    }
    CHECK(idx_kf >= 0 && idx_paint > idx_kf, "WM_KILLFOCUS triggered WM_PAINT (kf=%d paint=%d)", idx_kf, idx_paint);
    CHECK(idx_en > idx_paint, "EN_SETFOCUS arrived after WM_KILLFOCUS WM_PAINT (paint=%d en=%d)", idx_paint, idx_en);
    CHECK(idx_erase < 0 || idx_erase > idx_en, "no WM_ERASEBKGND between WM_KILLFOCUS and EN_SETFOCUS (erase=%d en=%d)", idx_erase, idx_en);
    CHECK(idx_ctl < 0 || idx_ctl > idx_en, "no WM_CTLCOLOREDIT before EN_SETFOCUS (ctl=%d en=%d)", idx_ctl, idx_en);

    /* End edit via cancel */
    SendMessageW(tv, TVM_ENDEDITLABELNOW, TRUE, 0);
    CHECK(SendMessageW(tv, TVM_GETEDITCONTROL, 0, 0) == 0, "edit ended");

    /* Case 1b: TVN_BEGINLABELEDIT returning TRUE cancels without stealing focus from TreeView */
    SetFocus(tv);
    UpdateWindow(tv);
    g_tv_ev_n = 0;
    g_tv_begin_cancel = 1;
    g_tv_begin_calls = 0;
    g_tv_recording = 1;
    HWND ed_cancel = (HWND)SendMessageW(tv, TVM_EDITLABELW, 0, (LPARAM)hChild);
    g_tv_recording = 0;
    CHECK(ed_cancel == NULL, "cancelled TVM_EDITLABELW returns NULL");
    CHECK(g_tv_begin_calls == 1, "cancelled TVN_BEGINLABELEDIT fired once");
    CHECK(GetFocus() == tv, "cancelled edit keeps focus on TreeView");
    int saw_kf_on_cancel = 0;
    for (int i = 0; i < g_tv_ev_n; i++) if (g_tv_ev[i] == TV_EV_KILLFOCUS) saw_kf_on_cancel = 1;
    CHECK(!saw_kf_on_cancel, "cancelled TVN_BEGINLABELEDIT must not send WM_KILLFOCUS");

    /* Case 1c: TVN_BEGINLABELEDIT altering text preserves and selects altered text */
    g_tv_begin_cancel = 0;
    g_tv_begin_alter = 1;
    HWND ed_alt = (HWND)SendMessageW(tv, TVM_EDITLABELW, 0, (LPARAM)hChild);
    CHECK(ed_alt != NULL && GetFocus() == ed_alt && IsWindowVisible(ed_alt), "altered label edit active");
    WCHAR ebuf[64] = {0};
    GetWindowTextW(ed_alt, ebuf, 64);
    CHECK(lstrcmpW(ebuf, L"AlteredText") == 0, "altered edit text preserved (got %ls)", ebuf);
    DWORD s0 = 99, s1 = 99;
    SendMessageW(ed_alt, EM_GETSEL, (WPARAM)&s0, (LPARAM)&s1);
    CHECK(s0 == 0 && s1 == 11, "altered edit text fully selected (got %lu..%lu)", (unsigned long)s0, (unsigned long)s1);
    SendMessageW(tv, TVM_ENDEDITLABELNOW, TRUE, 0);

    /* Case 1d: Direct WM_KILLFOCUS on visible TreeView repaints without WM_ERASEBKGND */
    SetFocus(tv);
    UpdateWindow(tv);
    g_tv_ev_n = 0;
    g_tv_recording = 1;
    SetFocus(sib);
    g_tv_recording = 0;
    int saw_paint = 0, saw_erase = 0;
    for (int i = 0; i < g_tv_ev_n; i++) {
        if (g_tv_ev[i] == TV_EV_PAINT) saw_paint++;
        if (g_tv_ev[i] == TV_EV_ERASEBKGND) saw_erase++;
    }
    CHECK(saw_paint == 1 && saw_erase == 0, "WM_KILLFOCUS painted once without WM_ERASEBKGND (paint=%d erase=%d)", saw_paint, saw_erase);

    /* Case 1e: Reentrant TVM_ENDEDITLABELNOW inside TVN_BEGINLABELEDIT returning FALSE */
    SetFocus(tv);
    g_tv_begin_cancel = 0;
    g_tv_begin_alter = 0;
    g_tv_begin_end_now = 1;
    g_tv_begin_destroy_ed = 0;
    g_tv_killfocus_destroy_ed = 0;
    HWND ed_end = (HWND)SendMessageW(tv, TVM_EDITLABELW, 0, (LPARAM)hChild);
    g_tv_begin_end_now = 0;
    CHECK(ed_end == NULL, "TVN_BEGINLABELEDIT->TVM_ENDEDITLABELNOW returned NULL (got %p)", ed_end);
    CHECK(SendMessageW(tv, TVM_GETEDITCONTROL, 0, 0) == 0, "TVM_GETEDITCONTROL is NULL after TVN_BEGINLABELEDIT->TVM_ENDEDITLABELNOW");

    /* Case 1f: Reentrant DestroyWindow(ed) inside TVN_BEGINLABELEDIT returning FALSE */
    SetFocus(tv);
    g_tv_begin_destroy_ed = 1;
    HWND ed_dest = (HWND)SendMessageW(tv, TVM_EDITLABELW, 0, (LPARAM)hChild);
    g_tv_begin_destroy_ed = 0;
    CHECK(ed_dest == NULL, "TVN_BEGINLABELEDIT->DestroyWindow(ed) returned NULL (got %p)", ed_dest);
    CHECK(SendMessageW(tv, TVM_GETEDITCONTROL, 0, 0) == 0, "TVM_GETEDITCONTROL is NULL after TVN_BEGINLABELEDIT->DestroyWindow(ed)");

    /* Case 1g: Reentrant DestroyWindow(ed) inside NM_KILLFOCUS during set_focus(ed) */
    SetFocus(tv);
    g_tv_killfocus_destroyed = 0;
    g_tv_killfocus_destroy_ed = 1;
    HWND ed_kf = (HWND)SendMessageW(tv, TVM_EDITLABELW, 0, (LPARAM)hChild);
    g_tv_killfocus_destroy_ed = 0;
    CHECK(g_tv_killfocus_destroyed == 1, "NM_KILLFOCUS fired and destroyed ed during set_focus(ed)");
    CHECK(ed_kf == NULL, "NM_KILLFOCUS->DestroyWindow(ed) returned NULL (got %p)", ed_kf);
    CHECK(SendMessageW(tv, TVM_GETEDITCONTROL, 0, 0) == 0, "TVM_GETEDITCONTROL is NULL after NM_KILLFOCUS->DestroyWindow(ed)");

    DestroyWindow(par);
}

/* ---- 2. Button BS_OWNERDRAW v6 vs v5 WM_ERASEBKGND WM_CTLCOLORBTN parity ---- */

static int g_btn_ctlcolor_cnt;
static int g_btn_drawitem_cnt;
static HWND g_btn_destroy_in_ctlcolor;

static LRESULT CALLBACK btn_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_CTLCOLORBTN) {
        g_btn_ctlcolor_cnt++;
        if (g_btn_destroy_in_ctlcolor && (HWND)lp == g_btn_destroy_in_ctlcolor) {
            HWND target = g_btn_destroy_in_ctlcolor;
            g_btn_destroy_in_ctlcolor = NULL;
            DestroyWindow(target);
        }
        return (LRESULT)GetStockObject(GRAY_BRUSH);
    }
    if (msg == WM_DRAWITEM) {
        g_btn_drawitem_cnt++;
        return TRUE;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_ownerdraw_button_v5_v6(HINSTANCE inst)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = btn_parent_proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"WaveAUBtnParent";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"WaveAUBtnParent", L"bp", WS_POPUP | WS_VISIBLE,
                               50, 50, 120, 120, NULL, NULL, inst, NULL);
    CHECK(par != NULL, "create btn parent");

    /* v5 BS_OWNERDRAW: WM_ERASEBKGND does NOT send WM_CTLCOLORBTN; RedrawWindow sends it once (WM_PAINT) */
    HWND od5 = CreateWindowExW(0, L"Button", L"od5", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                               0, 0, 60, 30, par, (HMENU)401, inst, NULL);
    CHECK(od5 != NULL, "create v5 BS_OWNERDRAW");
    flush_msgs();
    g_btn_ctlcolor_cnt = 0;
    g_btn_drawitem_cnt = 0;
    RedrawWindow(od5, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW | RDW_FRAME);
    CHECK(g_btn_ctlcolor_cnt == 1, "v5 BS_OWNERDRAW RedrawWindow sent %d WM_CTLCOLORBTN, expected 1", g_btn_ctlcolor_cnt);
    CHECK(g_btn_drawitem_cnt == 1, "v5 BS_OWNERDRAW RedrawWindow sent %d WM_DRAWITEM, expected 1", g_btn_drawitem_cnt);

    HDC dc5 = GetDC(od5);
    g_btn_ctlcolor_cnt = 0;
    LRESULT er5 = SendMessageW(od5, WM_ERASEBKGND, (WPARAM)dc5, 0);
    ReleaseDC(od5, dc5);
    CHECK(er5 == 1 && g_btn_ctlcolor_cnt == 0, "v5 BS_OWNERDRAW WM_ERASEBKGND ret=%ld ctlcolor=%d (exp 1, 0)", (long)er5, g_btn_ctlcolor_cnt);
    DestroyWindow(od5);

    /* v6 BS_OWNERDRAW: WM_ERASEBKGND sends WM_CTLCOLORBTN; RedrawWindow sends it twice (WM_ERASEBKGND + WM_PAINT) */
    ULONG_PTR cookie = 0;
    char mf_path[MAX_PATH] = {0};
    HANDLE hctx = activate_v6(&cookie, mf_path, sizeof(mf_path));
    CHECK(hctx != INVALID_HANDLE_VALUE, "activate comctl32 v6 ActCtx");
    if (hctx != INVALID_HANDLE_VALUE) {
        HWND od6 = CreateWindowExW(0, L"Button", L"od6", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                   0, 0, 60, 30, par, (HMENU)402, inst, NULL);
        CHECK(od6 != NULL, "create v6 BS_OWNERDRAW");
        flush_msgs();
        g_btn_ctlcolor_cnt = 0;
        g_btn_drawitem_cnt = 0;
        RedrawWindow(od6, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW | RDW_FRAME);
        CHECK(g_btn_ctlcolor_cnt == 2, "v6 BS_OWNERDRAW RedrawWindow sent %d WM_CTLCOLORBTN, expected 2", g_btn_ctlcolor_cnt);
        CHECK(g_btn_drawitem_cnt == 1, "v6 BS_OWNERDRAW RedrawWindow sent %d WM_DRAWITEM, expected 1", g_btn_drawitem_cnt);

        /* Direct WM_ERASEBKGND with valid HDC sends 1 WM_CTLCOLORBTN; NULL HDC sends 0 */
        HDC dc6 = GetDC(od6);
        g_btn_ctlcolor_cnt = 0;
        LRESULT er6 = SendMessageW(od6, WM_ERASEBKGND, (WPARAM)dc6, 0);
        ReleaseDC(od6, dc6);
        CHECK(er6 == 1 && g_btn_ctlcolor_cnt == 1, "v6 BS_OWNERDRAW WM_ERASEBKGND(hdc) ret=%ld ctlcolor=%d (exp 1, 1)", (long)er6, g_btn_ctlcolor_cnt);

        g_btn_ctlcolor_cnt = 0;
        LRESULT er6_null = SendMessageW(od6, WM_ERASEBKGND, 0, 0);
        CHECK(er6_null == 1 && g_btn_ctlcolor_cnt == 0, "v6 BS_OWNERDRAW WM_ERASEBKGND(NULL) ret=%ld ctlcolor=%d (exp 1, 0)", (long)er6_null, g_btn_ctlcolor_cnt);

        /* v6 BS_PUSHBUTTON WM_ERASEBKGND does NOT send WM_CTLCOLORBTN */
        HWND pb6 = CreateWindowExW(0, L"Button", L"pb6", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                   0, 35, 60, 30, par, (HMENU)403, inst, NULL);
        HDC dcp = GetDC(pb6);
        g_btn_ctlcolor_cnt = 0;
        LRESULT erp = SendMessageW(pb6, WM_ERASEBKGND, (WPARAM)dcp, 0);
        ReleaseDC(pb6, dcp);
        CHECK(erp == 1 && g_btn_ctlcolor_cnt == 0, "v6 BS_PUSHBUTTON WM_ERASEBKGND ret=%ld ctlcolor=%d (exp 1, 0)", (long)erp, g_btn_ctlcolor_cnt);
        DestroyWindow(pb6);

        /* Reentrant DestroyWindow inside WM_CTLCOLORBTN during v6 BS_OWNERDRAW WM_ERASEBKGND */
        HDC dcr = GetDC(od6);
        g_btn_ctlcolor_cnt = 0;
        g_btn_destroy_in_ctlcolor = od6;
        LRESULT err = SendMessageW(od6, WM_ERASEBKGND, (WPARAM)dcr, 0);
        ReleaseDC(par, dcr);
        CHECK(err == 1 && g_btn_ctlcolor_cnt == 1 && !IsWindow(od6), "reentrant destroy in v6 BS_OWNERDRAW WM_ERASEBKGND safe");

        deactivate_v6(hctx, cookie, mf_path);
    }
    DestroyWindow(par);
}

/* ---- 3. ComboBox Win11 dropped list integral height & ComboLBox style/exstyle ---- */

static void test_combo_win11_list_height_and_style(HINSTANCE inst)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = inst;
    wc.lpszClassName = L"WaveAUCBParent";
    RegisterClassW(&wc);

    HWND top = CreateWindowExW(0, L"WaveAUCBParent", L"cb", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               0, 0, 300, 200, NULL, NULL, inst, NULL);
    HWND c = CreateWindowExW(0, L"ComboBox", NULL, WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST,
                             10, 10, 120, 150, top, (HMENU)501, inst, NULL);
    CHECK(top && c, "create combo parent/control");
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"one");
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"two");
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"three");

    COMBOBOXINFO ci;
    memset(&ci, 0, sizeof(ci));
    ci.cbSize = sizeof(ci);
    CHECK(GetComboBoxInfo(c, &ci) && ci.hwndList != NULL, "GetComboBoxInfo");

    int ih = (int)SendMessageW(ci.hwndList, LB_GETITEMHEIGHT, 0, 0);
    CHECK(ih > 0, "LB_GETITEMHEIGHT > 0 (%d)", ih);
    CHECK(SendMessageW(c, CB_SHOWDROPDOWN, TRUE, 0) != 0, "CB_SHOWDROPDOWN TRUE");

    RECT lr;
    GetWindowRect(ci.hwndList, &lr);
    int exp_h = 3 * ih + 2;
    CHECK(lr.bottom - lr.top == exp_h, "dropped list height %ld == 3*%d+2 (%d)", lr.bottom - lr.top, ih, exp_h);

    DWORD st = (DWORD)GetWindowLongW(ci.hwndList, GWL_STYLE);
    DWORD ex = (DWORD)GetWindowLongW(ci.hwndList, GWL_EXSTYLE);
    CHECK((st & WS_CHILD) != 0 && (st & WS_POPUP) == 0, "ComboLBox style has WS_CHILD and not WS_POPUP (0x%lx)", (unsigned long)st);
    CHECK((ex & WS_EX_TOPMOST) != 0, "ComboLBox exstyle has WS_EX_TOPMOST while dropped (0x%lx)", (unsigned long)ex);

    DestroyWindow(top);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TREEVIEW_CLASSES | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);
    HINSTANCE inst = GetModuleHandleW(NULL);

    test_treeview_focus_and_editlabel(inst);
    test_ownerdraw_button_v5_v6(inst);
    test_combo_win11_list_height_and_style(inst);

    if (g_fails) {
        printf("TEST_WAVE_AU_UI_TAIL_1439 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_WAVE_AU_UI_TAIL_1439 OK (%d checks)\n", g_checks);
    return 0;
}
