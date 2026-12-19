/*
 * Wave 1135: Win11 26100 parity regression test for sweep92 comctl_lv_tv_tc.
 *
 * Pins every root cause fixed across ListView, TreeView, TabControl, Trackbar, and Header:
 *   1. TabControl: SYSTEM_FONT default metrics (min width 54, initial invalid TCM_GETITEMRECT
 *      {0,0,0,21}), initial TCM_SETITEMSIZE old height 0, invalid TCM_GETITEMRECT writing
 *      {0,0,0,tab_h}, and SELECTED_TAB_OFFSET (+2) on top of valid item rects.
 *   2. ListView: LVM_SETVIEW / LVM_GETVIEW gated to ComCtl32 v6 (v5 returns 0 without changing
 *      view), report-view header height 19 (vs standalone Header 20), REPORT_MARGINX=2 on
 *      LVIR_ICON / LVIR_SELECTBOUNDS, LVIR_SELECTBOUNDS width clamped to text vs col0 width,
 *      LVM_SETITEMSTATE sending LVN_ITEMCHANGING on no-op (without LVN_ITEMCHANGED),
 *      LVM_DELETEITEM sending LVN_ITEMCHANGING (+ LVN_ITEMCHANGED if selected) before
 *      LVN_DELETEITEM, and LVM_GETITEMW with cchTextMax==0 writing a NUL terminator.
 *   3. TreeView: TVM_SORTCHILDREN / TVM_SORTCHILDRENCB returning FALSE on empty child list,
 *      TVM_SETINDENT minimum clamp of 17.
 *   4. Trackbar: TBM_SETRANGE / TBM_SETRANGEMIN / TBM_SETRANGEMAX clamping active selection
 *      without disturbing an unset/cleared selection.
 *   5. Header: HDM_INSERTITEMW with negative index (-1) raising STATUS_ACCESS_VIOLATION
 *      without corrupting control state.
 */

#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

static char g_trace[128];
static size_t g_tn;

static void trace_reset(void) { g_tn = 0; g_trace[0] = 0; }

static LRESULT CALLBACK host_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && lp) {
        const NMHDR *nh = (const NMHDR *)lp;
        int code = -(int)nh->code;
        if (g_tn + 8 < sizeof(g_trace)) {
            int n = snprintf(g_trace + g_tn, sizeof(g_trace) - g_tn, "%c%d",
                             (char)('a' + (nh->idFrom >= 1 && nh->idFrom <= 8 ? nh->idFrom - 1 : 25)), code);
            if (n > 0) g_tn += (size_t)n;
        }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int CALLBACK tv_cmp(LPARAM a, LPARAM b, LPARAM p) { (void)p; return (int)(a - b); }

static volatile LONG g_veh_armed;
static volatile DWORD g_veh_code;
static DWORD g_main_tid;
static jmp_buf g_veh_jb;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_veh_armed || c != EXCEPTION_ACCESS_VIOLATION || GetCurrentThreadId() != g_main_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = c;
    longjmp(g_veh_jb, 1);
}

static void test_tabcontrol(HWND parent)
{
    HWND tc = CreateWindowExW(0, WC_TABCONTROLW, NULL, WS_CHILD | WS_VISIBLE,
                              0, 0, 300, 120, parent, (HMENU)3, GetModuleHandleW(NULL), NULL);
    CHECK(tc != NULL, "CreateWindowExW(WC_TABCONTROLW) failed");
    if (!tc) return;

    /* Initial invalid TCM_GETITEMRECT fills {0, 0, 0, 21} (SYSTEM_FONT) */
    RECT ir = { 7, 7, 7, 7 };
    LRESULT g = SendMessageW(tc, TCM_GETITEMRECT, 2, (LPARAM)&ir);
    CHECK(!g && ir.left == 0 && ir.top == 0 && ir.right == 0 && ir.bottom == 21,
          "initial invalid TCM_GETITEMRECT got r=%ld rc=(%ld,%ld,%ld,%ld)", (long)g, ir.left, ir.top, ir.right, ir.bottom);

    /* First TCM_SETITEMSIZE on empty tab control returns MAKELONG(96, 0) */
    LRESULT old_sz = SendMessageW(tc, TCM_SETITEMSIZE, 0, MAKELPARAM(64, 37));
    CHECK(LOWORD(old_sz) == 96 && HIWORD(old_sz) == 0,
          "first TCM_SETITEMSIZE returned (%u,%u) expected (96,0)", LOWORD(old_sz), HIWORD(old_sz));

    /* Invalid TCM_GETITEMRECT now writes bottom=37 */
    memset(&ir, 0, sizeof(ir));
    g = SendMessageW(tc, TCM_GETITEMRECT, 0, (LPARAM)&ir);
    CHECK(!g && ir.left == 0 && ir.top == 0 && ir.right == 0 && ir.bottom == 37,
          "post-SETITEMSIZE(64,37) invalid rect=(%ld,%ld,%ld,%ld)", ir.left, ir.top, ir.right, ir.bottom);

    /* Default min tab width uses SYSTEM_FONT (tmAveCharWidth*6+12; Win11 vgasys=54, DejaVu=60; not DEFAULT_GUI_FONT) */
    HDC tdc = GetDC(tc);
    TEXTMETRICW sys_tm = { 0 }, gui_tm = { 0 };
    HGDIOBJ prev_f = SelectObject(tdc, GetStockObject(SYSTEM_FONT));
    GetTextMetricsW(tdc, &sys_tm);
    SelectObject(tdc, GetStockObject(DEFAULT_GUI_FONT));
    GetTextMetricsW(tdc, &gui_tm);
    SelectObject(tdc, prev_f);
    ReleaseDC(tc, tdc);
    LRESULT exp_min = sys_tm.tmAveCharWidth * 6 + 12;
    LRESULT gui_min = gui_tm.tmAveCharWidth * 6 + 12;
    LRESULT old_min = SendMessageW(tc, TCM_SETMINTABWIDTH, 0, 18);
    CHECK(old_min == exp_min && old_min != gui_min,
          "initial TCM_SETMINTABWIDTH returned %ld expected %ld (gui=%ld)",
          (long)old_min, (long)exp_min, (long)gui_min);

    /* Second TCM_SETITEMSIZE returns previous (64, 37) and sets height 19 */
    old_sz = SendMessageW(tc, TCM_SETITEMSIZE, 0, MAKELPARAM(55, 19));
    CHECK(LOWORD(old_sz) == 64 && HIWORD(old_sz) == 37,
          "second TCM_SETITEMSIZE returned (%u,%u) expected (64,37)", LOWORD(old_sz), HIWORD(old_sz));

    memset(&ir, 0, sizeof(ir));
    g = SendMessageW(tc, TCM_GETITEMRECT, 2, (LPARAM)&ir);
    CHECK(!g && ir.bottom == 19, "post-SETITEMSIZE(55,19) invalid bottom=%ld expected 19", ir.bottom);

    /* Valid item rect has SELECTED_TAB_OFFSET (2) on both left and top */
    TCITEMW it;
    memset(&it, 0, sizeof(it));
    it.mask = TCIF_TEXT;
    it.pszText = (LPWSTR)L"alp";
    CHECK(SendMessageW(tc, TCM_INSERTITEMW, 0, (LPARAM)&it) == 0, "TCM_INSERTITEMW failed");
    memset(&ir, 0, sizeof(ir));
    g = SendMessageW(tc, TCM_GETITEMRECT, 0, (LPARAM)&ir);
    CHECK(g && ir.left == 2 && ir.top == 2 && ir.bottom == 21 && ir.right > ir.left + 18,
          "valid TCM_GETITEMRECT got r=%ld rc=(%ld,%ld,%ld,%ld)", (long)g, ir.left, ir.top, ir.right, ir.bottom);

    DestroyWindow(tc);
}

static void test_listview_v5_and_v6(HWND parent)
{
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, NULL, WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS,
                              0, 0, 300, 200, parent, (HMENU)1, GetModuleHandleW(NULL), NULL);
    CHECK(lv != NULL, "CreateWindowExW(WC_LISTVIEWW) failed");
    if (!lv) return;

    /* ComCtl32 v5: LVM_GETVIEW and LVM_SETVIEW are unhandled -> return 0 and keep LVS_REPORT */
    CHECK(SendMessageW(lv, LVM_GETVIEW, 0, 0) == 0, "v5 LVM_GETVIEW should return 0");
    CHECK(SendMessageW(lv, LVM_SETVIEW, LV_VIEW_LIST, 0) == 0, "v5 LVM_SETVIEW should return 0");
    CHECK((GetWindowLongW(lv, GWL_STYLE) & LVS_TYPEMASK) == LVS_REPORT, "v5 LVM_SETVIEW must not alter style");

    LVCOLUMNW col;
    memset(&col, 0, sizeof(col));
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.cx = 50;
    col.pszText = (LPWSTR)L"Col0";
    CHECK(SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col) == 0, "LVM_INSERTCOLUMNW col0 failed");
    CHECK(SendMessageW(lv, LVM_GETCOLUMNWIDTH, 0, 0) == 50, "col0 width should stay 50 in v5");

    /* Insert items: 0="ALPHA", 1="delta item" (selected), 2="" */
    LVITEMW it;
    memset(&it, 0, sizeof(it));
    it.mask = LVIF_TEXT | LVIF_PARAM;
    it.iItem = 0; it.pszText = (LPWSTR)L"ALPHA"; it.lParam = 9;
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0, "insert item 0");
    it.mask = LVIF_TEXT | LVIF_PARAM | LVIF_STATE;
    it.iItem = 1; it.pszText = (LPWSTR)L"delta item"; it.lParam = 5;
    it.state = LVIS_SELECTED; it.stateMask = LVIS_SELECTED;
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 1, "insert item 1");
    it.mask = LVIF_TEXT | LVIF_PARAM;
    it.iItem = 2; it.pszText = (LPWSTR)L""; it.lParam = 8;
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 2, "insert item 2");

    /* Report-view item geometry: header=19, row=16, REPORT_MARGINX=2 */
    RECT rc = { LVIR_ICON, 0, 0, 0 };
    CHECK(SendMessageW(lv, LVM_GETITEMRECT, 1, (LPARAM)&rc), "LVM_GETITEMRECT(1, LVIR_ICON)");
    CHECK(rc.left == 2 && rc.top == 35 && rc.right == 2 && rc.bottom == 51,
          "item1 LVIR_ICON got (%ld,%ld,%ld,%ld) expected (2,35,2,51)", rc.left, rc.top, rc.right, rc.bottom);

    rc.left = LVIR_SELECTBOUNDS;
    CHECK(SendMessageW(lv, LVM_GETITEMRECT, 1, (LPARAM)&rc), "LVM_GETITEMRECT(1, LVIR_SELECTBOUNDS)");
    CHECK(rc.left == 2 && rc.top == 35 && rc.right == 50 && rc.bottom == 51,
          "item1 LVIR_SELECTBOUNDS (long) got (%ld,%ld,%ld,%ld) expected (2,35,50,51)", rc.left, rc.top, rc.right, rc.bottom);

    rc.left = LVIR_SELECTBOUNDS;
    CHECK(SendMessageW(lv, LVM_GETITEMRECT, 0, (LPARAM)&rc), "LVM_GETITEMRECT(0, LVIR_SELECTBOUNDS)");
    CHECK(rc.left == 2 && rc.top == 19 && rc.right < 50 && rc.right >= 40 && rc.bottom == 35,
          "item0 LVIR_SELECTBOUNDS (short) got (%ld,%ld,%ld,%ld)", rc.left, rc.top, rc.right, rc.bottom);

    /* LVM_GETITEMW with cchTextMax == 0 writes NUL to pszText[0], while LVM_GETITEMTEXTW returns 0 */
    WCHAR tbuf[16];
    wmemset(tbuf, L'#', 16);
    memset(&it, 0, sizeof(it));
    it.mask = LVIF_TEXT | LVIF_PARAM | LVIF_STATE;
    it.iItem = 2; it.iSubItem = 0;
    it.pszText = tbuf;
    it.cchTextMax = 0;
    it.stateMask = 0xFFFF;
    CHECK(SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&it) == TRUE, "LVM_GETITEMW cap=0 failed");
    CHECK(tbuf[0] == 0, "LVM_GETITEMW cap=0 should NUL-terminate pszText[0], got 0x%x", (unsigned)tbuf[0]);
    CHECK(SendMessageW(lv, LVM_GETITEMTEXTW, 2, (LPARAM)&it) == 0, "LVM_GETITEMTEXTW cap=0 should return 0");

    /* LVM_SETITEMSTATE no-op still sends LVN_ITEMCHANGING (a100), not LVN_ITEMCHANGED (a101) */
    memset(&it, 0, sizeof(it));
    it.stateMask = LVIS_SELECTED;
    it.state = 0;
    trace_reset();
    CHECK(SendMessageW(lv, LVM_SETITEMSTATE, 0, (LPARAM)&it) == TRUE, "no-op clear LVIS_SELECTED");
    CHECK(strcmp(g_trace, "a100") == 0, "no-op clear trace got '%s' expected 'a100'", g_trace);

    it.state = LVIS_SELECTED;
    trace_reset();
    CHECK(SendMessageW(lv, LVM_SETITEMSTATE, 1, (LPARAM)&it) == TRUE, "no-op set LVIS_SELECTED");
    CHECK(strcmp(g_trace, "a100") == 0, "no-op set trace got '%s' expected 'a100'", g_trace);

    /* LVM_DELETEITEM: unselected sends a100a103; selected sends a100a101a103 */
    trace_reset();
    CHECK(SendMessageW(lv, LVM_DELETEITEM, 2, 0) == TRUE, "delete unselected item 2");
    CHECK(strcmp(g_trace, "a100a103") == 0, "delete unselected trace got '%s' expected 'a100a103'", g_trace);

    trace_reset();
    CHECK(SendMessageW(lv, LVM_DELETEITEM, 1, 0) == TRUE, "delete selected item 1");
    CHECK(strcmp(g_trace, "a100a101a103") == 0, "delete selected trace got '%s' expected 'a100a101a103'", g_trace);

    DestroyWindow(lv);

    /* ComCtl32 v6: LVM_GETVIEW and LVM_SETVIEW work when created under v6 manifest */
    WCHAR tmp[MAX_PATH], mpath[MAX_PATH + 32];
    if (GetTempPathW(MAX_PATH, tmp)) {
        _snwprintf(mpath, MAX_PATH + 32, L"%lsw1135_v6.manifest", tmp);
        static const char kMan[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" "
            "name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" "
            "processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
            "</dependentAssembly></dependency></assembly>\r\n";
        HANDLE fh = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fh != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(fh, kMan, (DWORD)(sizeof(kMan) - 1), &nw, NULL);
            CloseHandle(fh);
            ACTCTXW ac;
            memset(&ac, 0, sizeof(ac));
            ac.cbSize = sizeof(ac);
            ac.lpSource = mpath;
            HANDLE hctx = CreateActCtxW(&ac);
            CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxW v6 failed");
            if (hctx != INVALID_HANDLE_VALUE) {
                ULONG_PTR ck = 0;
                if (ActivateActCtx(hctx, &ck)) {
                    HWND lv6 = CreateWindowExW(0, WC_LISTVIEWW, NULL, WS_CHILD | WS_VISIBLE | LVS_REPORT,
                                               0, 0, 200, 100, parent, (HMENU)1, GetModuleHandleW(NULL), NULL);
                    CHECK(lv6 != NULL, "CreateWindowExW(WC_LISTVIEWW v6) failed");
                    if (lv6) {
                        CHECK(SendMessageW(lv6, LVM_GETVIEW, 0, 0) == LV_VIEW_DETAILS, "v6 LVM_GETVIEW expected DETAILS");
                        CHECK(SendMessageW(lv6, LVM_SETVIEW, LV_VIEW_LIST, 0) == 1, "v6 LVM_SETVIEW(LIST) expected 1");
                        CHECK(SendMessageW(lv6, LVM_GETVIEW, 0, 0) == LV_VIEW_LIST, "v6 LVM_GETVIEW expected LIST");
                        DestroyWindow(lv6);
                    }
                    DeactivateActCtx(0, ck);
                }
                ReleaseActCtx(hctx);
            }
            DeleteFileW(mpath);
        }
    }
}

static void test_treeview(HWND parent)
{
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, NULL,
                              WS_CHILD | WS_VISIBLE | TVS_HASBUTTONS | TVS_HASLINES | TVS_LINESATROOT | TVS_NOTOOLTIPS,
                              0, 0, 200, 200, parent, (HMENU)2, GetModuleHandleW(NULL), NULL);
    CHECK(tv != NULL, "CreateWindowExW(WC_TREEVIEWW) failed");
    if (!tv) return;

    /* Empty tree: TVM_SORTCHILDREN / TVM_SORTCHILDRENCB return FALSE */
    CHECK(SendMessageW(tv, TVM_SORTCHILDREN, TRUE, (LPARAM)TVI_ROOT) == FALSE,
          "empty TVM_SORTCHILDREN(TVI_ROOT) expected FALSE");
    TVSORTCB scb = { TVI_ROOT, tv_cmp, 0 };
    CHECK(SendMessageW(tv, TVM_SORTCHILDRENCB, FALSE, (LPARAM)&scb) == FALSE,
          "empty TVM_SORTCHILDRENCB(TVI_ROOT) expected FALSE");

    /* TVM_SETINDENT minimum is 17 */
    CHECK(SendMessageW(tv, TVM_GETINDENT, 0, 0) == 19, "default indent expected 19");
    SendMessageW(tv, TVM_SETINDENT, 8, 0);
    CHECK(SendMessageW(tv, TVM_GETINDENT, 0, 0) == 17, "TVM_SETINDENT(8) should clamp to 17, got %ld",
          (long)SendMessageW(tv, TVM_GETINDENT, 0, 0));
    SendMessageW(tv, TVM_SETINDENT, 25, 0);
    CHECK(SendMessageW(tv, TVM_GETINDENT, 0, 0) == 25, "TVM_SETINDENT(25) expected 25");

    /* Insert root without children: TVM_SORTCHILDREN(root) returns FALSE, TVM_SORTCHILDREN(TVI_ROOT) returns TRUE */
    TVINSERTSTRUCTW is;
    memset(&is, 0, sizeof(is));
    is.hParent = TVI_ROOT; is.hInsertAfter = TVI_LAST;
    is.item.mask = TVIF_TEXT | TVIF_PARAM;
    is.item.pszText = (LPWSTR)L"root"; is.item.lParam = 1;
    HTREEITEM r = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&is);
    CHECK(r != NULL, "TVM_INSERTITEMW root failed");
    if (r) {
        CHECK(SendMessageW(tv, TVM_SORTCHILDREN, FALSE, (LPARAM)r) == FALSE,
              "leaf TVM_SORTCHILDREN expected FALSE");
        CHECK(SendMessageW(tv, TVM_SORTCHILDREN, FALSE, (LPARAM)TVI_ROOT) == TRUE,
              "non-empty root TVM_SORTCHILDREN expected TRUE");
    }

    DestroyWindow(tv);
}

static void test_trackbar(HWND parent)
{
    HWND tb = CreateWindowExW(0, TRACKBAR_CLASSW, NULL,
                              WS_CHILD | WS_VISIBLE | TBS_AUTOTICKS | TBS_ENABLESELRANGE,
                              0, 0, 200, 30, parent, (HMENU)4, GetModuleHandleW(NULL), NULL);
    CHECK(tb != NULL, "CreateWindowExW(TRACKBAR_CLASSW) failed");
    if (!tb) return;

    /* Before any TBM_SETSEL, range change does not invent a selection */
    SendMessageW(tb, TBM_SETRANGEMIN, FALSE, 10);
    CHECK(SendMessageW(tb, TBM_GETSELSTART, 0, 0) == 0 && SendMessageW(tb, TBM_GETSELEND, 0, 0) == 0,
          "unset sel should stay 0..0 after TBM_SETRANGEMIN");
    SendMessageW(tb, TBM_SETRANGE, TRUE, MAKELPARAM(0, 100));

    /* Active selection is clamped by TBM_SETRANGEMIN, TBM_SETRANGEMAX, and TBM_SETRANGE */
    SendMessageW(tb, TBM_SETSEL, TRUE, MAKELPARAM(15, 42));
    SendMessageW(tb, TBM_SETRANGEMIN, FALSE, 27);
    SendMessageW(tb, TBM_SETRANGEMAX, TRUE, 60);
    CHECK(SendMessageW(tb, TBM_GETSELSTART, 0, 0) == 27 && SendMessageW(tb, TBM_GETSELEND, 0, 0) == 42,
          "sel after SETRANGEMIN(27)/MAX(60) got %ld..%ld expected 27..42",
          (long)SendMessageW(tb, TBM_GETSELSTART, 0, 0), (long)SendMessageW(tb, TBM_GETSELEND, 0, 0));

    SendMessageW(tb, TBM_SETRANGEMAX, TRUE, 35);
    CHECK(SendMessageW(tb, TBM_GETSELSTART, 0, 0) == 27 && SendMessageW(tb, TBM_GETSELEND, 0, 0) == 35,
          "sel after SETRANGEMAX(35) got %ld..%ld expected 27..35",
          (long)SendMessageW(tb, TBM_GETSELSTART, 0, 0), (long)SendMessageW(tb, TBM_GETSELEND, 0, 0));

    SendMessageW(tb, TBM_SETRANGE, TRUE, MAKELPARAM(30, 32));
    CHECK(SendMessageW(tb, TBM_GETSELSTART, 0, 0) == 30 && SendMessageW(tb, TBM_GETSELEND, 0, 0) == 32,
          "sel after SETRANGE(30,32) got %ld..%ld expected 30..32",
          (long)SendMessageW(tb, TBM_GETSELSTART, 0, 0), (long)SendMessageW(tb, TBM_GETSELEND, 0, 0));

    /* Cleared selection stays 0..0 across subsequent range changes */
    SendMessageW(tb, TBM_CLEARSEL, TRUE, 0);
    SendMessageW(tb, TBM_SETRANGE, TRUE, MAKELPARAM(40, 80));
    CHECK(SendMessageW(tb, TBM_GETSELSTART, 0, 0) == 0 && SendMessageW(tb, TBM_GETSELEND, 0, 0) == 0,
          "cleared sel should stay 0..0 after TBM_SETRANGE");

    DestroyWindow(tb);
}

static void test_header(HWND parent)
{
    HWND hd = CreateWindowExW(0, WC_HEADERW, NULL, WS_CHILD | WS_VISIBLE | HDS_HORZ | HDS_DRAGDROP,
                              0, 0, 300, 24, parent, (HMENU)7, GetModuleHandleW(NULL), NULL);
    CHECK(hd != NULL, "CreateWindowExW(WC_HEADERW) failed");
    if (!hd) return;

    /* Standalone SysHeader32 HDM_LAYOUT uses SYSTEM_FONT -> height 20 */
    RECT rc = { 0, 0, 300, 200 };
    WINDOWPOS wp;
    HDLAYOUT lay = { &rc, &wp };
    memset(&wp, 0, sizeof(wp));
    CHECK(SendMessageW(hd, HDM_LAYOUT, 0, (LPARAM)&lay) == TRUE && wp.cy == 20 && rc.top == 20,
          "standalone HDM_LAYOUT got cy=%d rc.top=%ld expected 20", wp.cy, rc.top);

    /* HDM_INSERTITEMW with i == -1 raises STATUS_ACCESS_VIOLATION (Win11 26100) */
    g_main_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, av_veh);
    HDITEMW hi;
    memset(&hi, 0, sizeof(hi));
    hi.mask = HDI_TEXT | HDI_WIDTH | HDI_FORMAT;
    hi.cxy = 50;
    hi.pszText = (LPWSTR)L"Beta";
    hi.fmt = HDF_STRING | HDF_LEFT;
    DWORD got_exc = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        SendMessageW(hd, HDM_INSERTITEMW, (WPARAM)-1, (LPARAM)&hi);
        g_veh_armed = 0;
    } else {
        got_exc = g_veh_code;
    }
    if (veh) RemoveVectoredExceptionHandler(veh);
    CHECK(got_exc == EXCEPTION_ACCESS_VIOLATION,
          "HDM_INSERTITEMW(-1) expected AV (0xC0000005), got 0x%08lX", (unsigned long)got_exc);

    /* Header remains intact and usable afterwards */
    CHECK(SendMessageW(hd, HDM_GETITEMCOUNT, 0, 0) == 0, "header count after AV expected 0");
    CHECK(SendMessageW(hd, HDM_INSERTITEMW, 0, (LPARAM)&hi) == 0, "header insert 0 after AV failed");
    CHECK(SendMessageW(hd, HDM_GETITEMCOUNT, 0, 0) == 1, "header count after insert 0 expected 1");

    DestroyWindow(hd);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = {
        sizeof(icc),
        ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES
    };
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = host_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave1135Host";
    CHECK(RegisterClassExW(&wc) != 0, "RegisterClassExW failed");

    HWND parent = CreateWindowExW(0, L"Wave1135Host", L"w1135", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                                  0, 0, 640, 480, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindowExW host failed");
    if (parent) {
        test_tabcontrol(parent);
        test_listview_v5_and_v6(parent);
        test_treeview(parent);
        test_trackbar(parent);
        test_header(parent);
        DestroyWindow(parent);
    }
    UnregisterClassW(L"Wave1135Host", wc.hInstance);

    if (failures) {
        fprintf(stderr, "WAVE_1135 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_1135 OK\n");
    return 0;
}
