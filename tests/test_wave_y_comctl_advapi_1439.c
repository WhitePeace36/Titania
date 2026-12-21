/*
 * test_wave_y_comctl_advapi_1439.c — Wave Y (1439) Win11 26100 comctl32 conformance regressions:
 *   1. propsheet.cpp:
 *      - Modeless wizard initial show/paint/focus order: PSN_SETACTIVE -> page WM_SHOWWINDOW ->
 *        sheet WM_SHOWWINDOW -> Z-order paint (page DLG/STATIC before sheet sunken line STATIC
 *        before sheet buttons) -> PSN_QUERYINITIALFOCUS with zero redundant button repaints.
 *      - Custom PSN_QUERYINITIALFOCUS focus target honored on initial open & page switch.
 *      - Destroying a modeless sheet inside PSN_QUERYINITIALFOCUS is UAF-safe.
 *   2. treeview.cpp:
 *      - Visible TVM_SELECTITEM(TVGN_CARET) synchronously flushes WM_PAINT before returning.
 *      - Hidden parent, hidden treeview, and WM_SETREDRAW(FALSE) do NOT flush WM_PAINT.
 *      - Destroying the treeview inside WM_PAINT during TVM_SELECTITEM is UAF-safe.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <prsht.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int checks, fails;
#define CHECK(cond, ...) do { \
    checks++; \
    if (!(cond)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

/* ---- 1. PropertySheet message/paint/focus order + custom focus + destroy-in-PSN_QUERYINITIALFOCUS ---- */

enum {
    EV_SHEET_SHOW = 1,
    EV_PAGE_SHOW,
    EV_SETACTIVE,
    EV_QUERYFOCUS,
    EV_PAGE_CTLCOLORDLG,
    EV_PAGE_CTLCOLORSTATIC,
    EV_SHEET_CTLCOLORSTATIC,
    EV_SHEET_CTLCOLORBTN
};

static int g_ev[128];
static int g_nev;
static WNDPROC g_orig_sheet_proc;
static int g_qif_count;
static int g_qif_destroy_sheet;
static int g_qif_focus_id;

static void push_ev(int e)
{
    if (g_nev < (int)(sizeof(g_ev) / sizeof(g_ev[0]))) g_ev[g_nev++] = e;
}

static int find_ev(int e, int start)
{
    for (int i = start; i < g_nev; i++) if (g_ev[i] == e) return i;
    return -1;
}

static LRESULT CALLBACK wiz_sheet_subproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_SHOWWINDOW && wp) push_ev(EV_SHEET_SHOW);
    else if (msg == WM_CTLCOLORSTATIC) push_ev(EV_SHEET_CTLCOLORSTATIC);
    else if (msg == WM_CTLCOLORBTN) push_ev(EV_SHEET_CTLCOLORBTN);
    return CallWindowProcW(g_orig_sheet_proc, hwnd, msg, wp, lp);
}

static int CALLBACK wiz_sheet_cb(HWND hwnd, UINT msg, LPARAM lp)
{
    (void)lp;
    if (msg == PSCB_INITIALIZED)
        g_orig_sheet_proc = (WNDPROC)SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)wiz_sheet_subproc);
    return 0;
}

static INT_PTR CALLBACK wiz_page_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_SHOWWINDOW && wp) push_ev(EV_PAGE_SHOW);
    else if (msg == WM_CTLCOLORDLG) push_ev(EV_PAGE_CTLCOLORDLG);
    else if (msg == WM_CTLCOLORSTATIC) push_ev(EV_PAGE_CTLCOLORSTATIC);
    else if (msg == WM_NOTIFY) {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->code == (UINT)PSN_SETACTIVE) push_ev(EV_SETACTIVE);
        else if (nm->code == (UINT)PSN_QUERYINITIALFOCUS) {
            push_ev(EV_QUERYFOCUS);
            g_qif_count++;
            if (g_qif_destroy_sheet) {
                DestroyWindow(nm->hwndFrom);
                return TRUE;
            }
            if (g_qif_focus_id) {
                SetWindowLongPtrW(hwnd, DWLP_MSGRESULT, (LONG_PTR)GetDlgItem(hwnd, g_qif_focus_id));
                return TRUE;
            }
        }
    }
    return FALSE;
}

/* Build a minimal in-memory DLGTEMPLATE with 1 STATIC or 2 EDIT controls */
static size_t build_page_template(BYTE *buf, int with_two_edits)
{
    memset(buf, 0, 512);
    BYTE *p = buf;
    DLGTEMPLATE *dt = (DLGTEMPLATE *)p;
    dt->style = WS_CHILD | WS_CAPTION | DS_SETFONT;
    dt->cdit = with_two_edits ? 2 : 1;
    dt->cx = 160;
    dt->cy = 80;
    p += sizeof(DLGTEMPLATE);
    *(WORD *)p = 0; p += 2; /* menu */
    *(WORD *)p = 0; p += 2; /* class */
    static const WCHAR title[] = L"Page";
    memcpy(p, title, sizeof(title)); p += sizeof(title);
    *(WORD *)p = 8; p += 2; /* pointsize */
    static const WCHAR font[] = L"MS Shell Dlg";
    memcpy(p, font, sizeof(font)); p += sizeof(font);

    for (int i = 0; i < dt->cdit; i++) {
        p = buf + (((size_t)(p - buf) + 3u) & ~(size_t)3u);
        DLGITEMTEMPLATE *it = (DLGITEMTEMPLATE *)p;
        if (with_two_edits) {
            it->style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER;
            it->x = 10; it->y = (short)(10 + i * 24); it->cx = 80; it->cy = 14;
            it->id = (WORD)(201 + i);
        } else {
            it->style = WS_CHILD | WS_VISIBLE;
            it->x = 10; it->y = 10; it->cx = 80; it->cy = 12;
            it->id = 101;
        }
        p += sizeof(DLGITEMTEMPLATE);
        *(WORD *)p = 0xFFFF; p += 2;
        *(WORD *)p = with_two_edits ? 0x0081 /* Edit */ : 0x0082 /* Static */; p += 2;
        static const WCHAR txt[] = L"Txt";
        memcpy(p, txt, sizeof(txt)); p += sizeof(txt);
        *(WORD *)p = 0; p += 2; /* creation data */
    }
    return (size_t)(p - buf);
}

static void test_propsheet_order_and_focus(void)
{
    BYTE tmpl_static[512], tmpl_edits[512];
    build_page_template(tmpl_static, 0);
    build_page_template(tmpl_edits, 1);

    /* 1a. Wizard initial show / Z-order paint / PSN_QUERYINITIALFOCUS order */
    g_nev = 0; g_qif_count = 0; g_qif_destroy_sheet = 0; g_qif_focus_id = 0;
    g_orig_sheet_proc = NULL;

    PROPSHEETPAGEW psp;
    memset(&psp, 0, sizeof(psp));
    psp.dwSize = sizeof(psp);
    psp.dwFlags = PSP_DLGINDIRECT;
    psp.pResource = (LPCDLGTEMPLATEW)tmpl_static;
    psp.pfnDlgProc = wiz_page_proc;

    HPROPSHEETPAGE hpsp = CreatePropertySheetPageW(&psp);
    CHECK(hpsp != NULL, "CreatePropertySheetPageW wizard");

    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof(psh));
    psh.dwSize = sizeof(psh);
    psh.dwFlags = PSH_MODELESS | PSH_WIZARD | PSH_USECALLBACK | PSH_NOAPPLYNOW;
    psh.hwndParent = GetDesktopWindow();
    psh.pszCaption = L"Wave Y Wizard";
    psh.nPages = 1;
    psh.phpage = &hpsp;
    psh.pfnCallback = wiz_sheet_cb;

    HWND hdlg = (HWND)PropertySheetW(&psh);
    CHECK(hdlg != NULL && hdlg != INVALID_HANDLE_VALUE && IsWindow(hdlg), "PropertySheetW modeless wizard");

    int i_setact = find_ev(EV_SETACTIVE, 0);
    int i_pshow  = find_ev(EV_PAGE_SHOW, 0);
    int i_sshow  = find_ev(EV_SHEET_SHOW, 0);
    int i_pdlg   = find_ev(EV_PAGE_CTLCOLORDLG, 0);
    int i_pstat  = find_ev(EV_PAGE_CTLCOLORSTATIC, 0);
    int i_sstat  = find_ev(EV_SHEET_CTLCOLORSTATIC, 0);
    int i_sbtn   = find_ev(EV_SHEET_CTLCOLORBTN, 0);
    int i_qif    = find_ev(EV_QUERYFOCUS, 0);

    CHECK(i_setact >= 0 && i_pshow > i_setact && i_sshow > i_pshow,
          "propsheet order: setact=%d pshow=%d sshow=%d", i_setact, i_pshow, i_sshow);
    CHECK(i_pdlg > i_sshow && i_pstat > i_pdlg && i_sstat > i_pstat && i_sbtn > i_sstat,
          "propsheet Z-order paint: sshow=%d pdlg=%d pstat=%d sstat=%d sbtn=%d",
          i_sshow, i_pdlg, i_pstat, i_sstat, i_sbtn);
    CHECK(i_qif > i_sbtn && g_qif_count == 1,
          "PSN_QUERYINITIALFOCUS after paint (qif=%d sbtn=%d count=%d)", i_qif, i_sbtn, g_qif_count);
    CHECK(find_ev(EV_SHEET_CTLCOLORBTN, i_qif + 1) < 0,
          "no redundant WM_CTLCOLORBTN after default PSN_QUERYINITIALFOCUS");

    /* Wizard Next button (0x3024) has initial default focus */
    CHECK(GetFocus() == GetDlgItem(hdlg, 0x3024),
          "wizard default focus on IDC_NEXT_BUTTON (got=%p want=%p)", GetFocus(), GetDlgItem(hdlg, 0x3024));

    if (IsWindow(hdlg)) DestroyWindow(hdlg);

    /* 1b. Tabbed 2-page sheet: custom PSN_QUERYINITIALFOCUS honored on open AND page switch */
    g_nev = 0; g_qif_count = 0; g_qif_destroy_sheet = 0; g_qif_focus_id = 202;
    PROPSHEETPAGEW pages[2];
    memset(pages, 0, sizeof(pages));
    for (int i = 0; i < 2; i++) {
        pages[i].dwSize = sizeof(pages[i]);
        pages[i].dwFlags = PSP_DLGINDIRECT;
        pages[i].pResource = (LPCDLGTEMPLATEW)tmpl_edits;
        pages[i].pfnDlgProc = wiz_page_proc;
    }
    memset(&psh, 0, sizeof(psh));
    psh.dwSize = sizeof(psh);
    psh.dwFlags = PSH_MODELESS | PSH_PROPSHEETPAGE;
    psh.hwndParent = GetDesktopWindow();
    psh.pszCaption = L"Wave Y Tabbed";
    psh.nPages = 2;
    psh.ppsp = pages;

    hdlg = (HWND)PropertySheetW(&psh);
    CHECK(hdlg != NULL && hdlg != INVALID_HANDLE_VALUE && IsWindow(hdlg), "PropertySheetW tabbed");
    CHECK(g_qif_count == 1 && GetDlgCtrlID(GetFocus()) == 202,
          "tabbed initial focus id=202 (count=%d id=%d)", g_qif_count, GetDlgCtrlID(GetFocus()));

    g_qif_count = 0;
    g_qif_focus_id = 201;
    SendMessageW(hdlg, PSM_SETCURSEL, 1, 0);
    CHECK(g_qif_count == 1 && GetDlgCtrlID(GetFocus()) == 201,
          "tabbed switch focus id=201 (count=%d id=%d)", g_qif_count, GetDlgCtrlID(GetFocus()));
    if (IsWindow(hdlg)) DestroyWindow(hdlg);

    /* 1c. Hostile: DestroyWindow inside PSN_QUERYINITIALFOCUS must not crash/UAF */
    g_nev = 0; g_qif_count = 0; g_qif_destroy_sheet = 1; g_qif_focus_id = 0;
    hpsp = CreatePropertySheetPageW(&psp);
    memset(&psh, 0, sizeof(psh));
    psh.dwSize = sizeof(psh);
    psh.dwFlags = PSH_MODELESS | PSH_WIZARD;
    psh.hwndParent = GetDesktopWindow();
    psh.nPages = 1;
    psh.phpage = &hpsp;
    hdlg = (HWND)PropertySheetW(&psh);
    CHECK(g_qif_count == 1 && !IsWindow(hdlg),
          "destroy in PSN_QUERYINITIALFOCUS safe (count=%d alive=%d)", g_qif_count, (int)IsWindow(hdlg));
    g_qif_destroy_sheet = 0;
}

/* ---- 2. TreeView TVM_SELECTITEM synchronous WM_PAINT parity ---- */

static WNDPROC g_orig_tv_proc;
static int g_tv_in_select;
static int g_tv_paint_in_select;
static int g_tv_destroy_on_paint;
static int g_tv_selchanged_seen;
static int g_tv_paint_before_selchanged;

static LRESULT CALLBACK tv_subproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == TVM_SELECTITEM) {
        g_tv_in_select++;
        LRESULT r = CallWindowProcW(g_orig_tv_proc, hwnd, msg, wp, lp);
        g_tv_in_select--;
        return r;
    }
    if (msg == WM_PAINT && g_tv_in_select > 0) {
        g_tv_paint_in_select++;
        if (!g_tv_selchanged_seen) g_tv_paint_before_selchanged++;
        if (g_tv_destroy_on_paint) {
            g_tv_destroy_on_paint = 0;
            DestroyWindow(hwnd);
            return 0;
        }
    }
    return CallWindowProcW(g_orig_tv_proc, hwnd, msg, wp, lp);
}

static LRESULT CALLBACK tv_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NOTIFY && ((NMHDR *)lp)->code == (UINT)TVN_SELCHANGEDW)
        g_tv_selchanged_seen++;
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static HWND make_tv_parent(BOOL visible)
{
    static BOOL reg;
    if (!reg) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = tv_parent_proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"WaveYTvParent";
        RegisterClassW(&wc);
        reg = TRUE;
    }
    return CreateWindowExW(0, L"WaveYTvParent", L"TV Parent",
                           WS_OVERLAPPEDWINDOW | (visible ? WS_VISIBLE : 0),
                           10, 10, 220, 160, NULL, NULL, GetModuleHandleW(NULL), NULL);
}

static HWND make_tv_with_items(HWND parent, HTREEITEM *out_root, HTREEITEM *out_child)
{
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"",
                              WS_CHILD | WS_VISIBLE | TVS_HASLINES | TVS_HASBUTTONS | TVS_LINESATROOT,
                              0, 0, 200, 120, parent, (HMENU)100, GetModuleHandleW(NULL), NULL);
    TVINSERTSTRUCTW ins;
    memset(&ins, 0, sizeof(ins));
    ins.hParent = TVI_ROOT;
    ins.hInsertAfter = TVI_LAST;
    ins.item.mask = TVIF_TEXT;
    ins.item.pszText = (LPWSTR)L"Root";
    *out_root = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    ins.hParent = *out_root;
    ins.item.pszText = (LPWSTR)L"Child";
    *out_child = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    g_orig_tv_proc = (WNDPROC)SetWindowLongPtrW(tv, GWLP_WNDPROC, (LONG_PTR)tv_subproc);
    return tv;
}

static void test_treeview_select_paint(void)
{
    HTREEITEM root = NULL, child = NULL;

    /* 2a. Hidden parent: TVM_SELECTITEM must NOT synchronously flush WM_PAINT */
    HWND par_hid = make_tv_parent(FALSE);
    HWND tv = make_tv_with_items(par_hid, &root, &child);
    g_tv_paint_in_select = 0; g_tv_destroy_on_paint = 0;
    CHECK(SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)child) == TRUE, "select hidden parent");
    CHECK(g_tv_paint_in_select == 0, "hidden parent: no sync WM_PAINT (got %d)", g_tv_paint_in_select);
    DestroyWindow(par_hid);

    /* 2b. Visible parent + visible treeview: selecting already-visible root must NOT flush WM_PAINT,
     *     preserving pre-paint TVS_CHECKBOXES state, whereas selecting collapsed child MUST flush WM_PAINT */
    HWND par_vis = make_tv_parent(TRUE);
    tv = make_tv_with_items(par_vis, &root, &child);
    g_tv_paint_in_select = 0; g_tv_selchanged_seen = 0; g_tv_paint_before_selchanged = 0;
    CHECK(SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)root) == TRUE, "select visible root");
    CHECK(g_tv_paint_in_select == 0, "visible root (no expand/scroll): no sync WM_PAINT (got %d)", g_tv_paint_in_select);
    g_tv_selchanged_seen = 0; g_tv_paint_before_selchanged = 0;
    CHECK(SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)child) == TRUE, "select collapsed child");
    CHECK(g_tv_paint_in_select >= 1 && g_tv_selchanged_seen == 1 && g_tv_paint_before_selchanged == 0,
          "visible collapsed child: sync WM_PAINT after TVN_SELCHANGED (paints=%d sel=%d before=%d)",
          g_tv_paint_in_select, g_tv_selchanged_seen, g_tv_paint_before_selchanged);

    /* 2c. Hidden treeview under visible parent: collapsing + selecting child must NOT flush WM_PAINT */
    SendMessageW(tv, TVM_EXPAND, TVE_COLLAPSE, (LPARAM)root);
    ShowWindow(tv, SW_HIDE);
    g_tv_paint_in_select = 0;
    CHECK(SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)child) == TRUE, "select hidden tv");
    CHECK(g_tv_paint_in_select == 0, "hidden treeview: no sync WM_PAINT (got %d)", g_tv_paint_in_select);

    /* 2d. Visible treeview with WM_SETREDRAW(FALSE): collapsing + selecting child must NOT flush WM_PAINT */
    SendMessageW(tv, TVM_EXPAND, TVE_COLLAPSE, (LPARAM)root);
    ShowWindow(tv, SW_SHOW);
    SendMessageW(tv, WM_SETREDRAW, FALSE, 0);
    g_tv_paint_in_select = 0;
    CHECK(SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)child) == TRUE, "select redraw=0");
    CHECK(g_tv_paint_in_select == 0, "WM_SETREDRAW(FALSE): no sync WM_PAINT (got %d)", g_tv_paint_in_select);
    SendMessageW(tv, WM_SETREDRAW, TRUE, 0);

    /* 2e. Hostile: DestroyWindow inside WM_PAINT during expanding TVM_SELECTITEM must not crash/UAF */
    SendMessageW(tv, TVM_EXPAND, TVE_COLLAPSE, (LPARAM)root);
    g_tv_paint_in_select = 0;
    g_tv_destroy_on_paint = 1;
    SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)child);
    CHECK(g_tv_paint_in_select == 1 && !IsWindow(tv),
          "destroy treeview inside sync WM_PAINT safe (paints=%d alive=%d)", g_tv_paint_in_select, (int)IsWindow(tv));
    DestroyWindow(par_vis);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TREEVIEW_CLASSES | ICC_TAB_CLASSES };
    InitCommonControlsEx(&icc);

    test_propsheet_order_and_focus();
    test_treeview_select_paint();

    printf("test_wave_y_comctl_advapi_1439: %d checks, %d fails\n", checks, fails);
    if (fails == 0) printf("TEST_WAVE_Y_COMCTL_ADVAPI_1439 OK\n");
    return fails ? 1 : 0;
}
