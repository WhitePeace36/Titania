/* Wave 1295: Win11 26100 shared UI controls conformance parity regression test
 *  - Tab: TCS_VERTICAL implies TCS_MULTILINE, WM_CONTEXTMENU on NM_RCLICK==0,
 *    TCS_OWNERDRAWFIXED 2px clip rect, TCM_SETCURSEL on TCS_BUTTONS, notify_target vs parent
 *  - Trackbar: owner notification routing, NM_CUSTOMDRAW on paint, synchronous TBM_SETPOS repaint
 *  - Button v5/v6: versioned class WNDPROC handle & GetClassNameA, v6 extra descriptor,
 *    BS_OWNERDRAW WM_GETDLGCODE, BM_SETDONTCLICK, BCM_SET/GETNOTE & BCM_GETIDEALSIZE,
 *    BCN_DROPDOWN on VK_DOWN, v6 NM_CUSTOMDRAW, child destroy focus transfer
 *  - ComboBox & ComboBoxEx32: ComboLBox WS_CHILD, CB_SETDROPPEDWIDTH(-1), sorted prefix WM_CHAR,
 *    CBEM_INSERT/GET/SETITEM (incl. iItem==-1 & CBEN_GETDISPINFO), ANSI-subclassed v6 Edit text
 *  - ListBox v5/v6: WM_SETREDRAW dirty gating, LB_SETCURSEL anchor & LBS_NOSEL, full-row scroll
 *    clamping, LB_ITEMFROMPOINT/LB_GETITEMRECT, LB_SETITEMDATA TRUE, LBS_NODATA multisel/validation/
 *    LB_INITSTORAGE, LB_DIR/DlgDirListA, LB_SETHORIZONTALEXTENT, GetListBoxInfo v5 vs v6,
 *    WM_LBUTTONDOWN capture + WM_KILLFOCUS, locale collation + [dir]/[-drv-] sort/prefix,
 *    integral height resize, LBS_MULTICOLUMN, v6 LB_SETITEMHEIGHT 65535, WM_CHAR, WM_COMPAREITEM
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL(%d): ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
#define IS_WNDPROC_HANDLE(p) ((((ULONG_PTR)(p)) >> 16) == 0xFFFF)

#ifndef BM_SETDONTCLICK
#define BM_SETDONTCLICK 0x00F8
#endif
#ifndef BCM_SETNOTE
#define BCM_SETNOTE 0x1609
#define BCM_GETNOTE 0x160A
#define BCM_GETNOTELENGTH 0x160B
#endif
#ifndef BS_SPLITBUTTON
#define BS_SPLITBUTTON 0x0000000C
#endif
#ifndef BS_COMMANDLINK
#define BS_COMMANDLINK 0x0000000E
#endif
#ifndef BCN_DROPDOWN
#define BCN_DROPDOWN (0U - 1248U)
#endif
#ifndef ERROR_SETCOUNT_ON_BAD_LB
#define ERROR_SETCOUNT_ON_BAD_LB 1433
#endif
#ifndef ERROR_NO_WILDCARD_CHARACTERS
#define ERROR_NO_WILDCARD_CHARACTERS 1417
#endif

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
    snprintf(mf_path, mf_cap, "%sw1295_cc6_%lu.manifest", tmp_dir, (unsigned long)GetCurrentProcessId());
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

/* ---- Shared host window proc for collecting notifications ---- */
static int g_ctx_menu, g_clip_ok, g_tb_hscroll, g_tb_cd, g_tb_tt_created;
static HWND g_tb_hwnd;
static int g_bn_clicked, g_btn_cd_stages, g_btn_dropdown;
static int g_lb_drawitem, g_lb_selchange, g_lb_compare_calls, g_lb_measure_str_ok;
static int g_cbe_getdisp, g_cbe_disp_max;
static const WCHAR *g_lb_expect_str = L"hello_odv";

static LRESULT CALLBACK host_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_CONTEXTMENU:
        g_ctx_menu++;
        return 0;
    case WM_HSCROLL:
        g_tb_hscroll++;
        return 0;
    case WM_COMMAND:
        if (HIWORD(w) == BN_CLICKED && LOWORD(w) == 201) g_bn_clicked++;
        if (HIWORD(w) == LBN_SELCHANGE && LOWORD(w) == 301) g_lb_selchange++;
        return 0;
    case WM_MEASUREITEM: {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)l;
        if (mi->CtlType == ODT_LISTBOX && mi->CtlID == 302 && mi->itemData) {
            if (wcscmp((const WCHAR *)mi->itemData, g_lb_expect_str) == 0)
                g_lb_measure_str_ok++;
        }
        mi->itemHeight = 20;
        return TRUE;
    }
    case WM_COMPAREITEM: {
        g_lb_compare_calls++;
        return -1;
    }
    case WM_DRAWITEM: {
        DRAWITEMSTRUCT *di = (DRAWITEMSTRUCT *)l;
        if (di->CtlType == ODT_TAB) {
            RECT clip;
            GetClipBox(di->hDC, &clip);
            if (clip.left == di->rcItem.left + 2 && clip.top == di->rcItem.top + 2 &&
                clip.right == di->rcItem.right - 2 && clip.bottom == di->rcItem.bottom - 2)
                g_clip_ok++;
        } else if (di->CtlType == ODT_LISTBOX) {
            g_lb_drawitem++;
        }
        return TRUE;
    }
    case WM_NOTIFY: {
        NMHDR *nh = (NMHDR *)l;
        if (nh->code == NM_CUSTOMDRAW) {
            NMCUSTOMDRAW *cd = (NMCUSTOMDRAW *)l;
            if (nh->hwndFrom == g_tb_hwnd) g_tb_cd++;
            if (nh->idFrom == 202) {
                g_btn_cd_stages |= (int)cd->dwDrawStage;
                return CDRF_NOTIFYPOSTERASE | CDRF_NOTIFYPOSTPAINT;
            }
        }
        if (nh->code == NM_TOOLTIPSCREATED) g_tb_tt_created++;
        if (nh->code == BCN_DROPDOWN) g_btn_dropdown++;
        if (nh->code == CBEN_GETDISPINFOA) {
            NMCOMBOBOXEXA *nm = (NMCOMBOBOXEXA *)l;
            g_cbe_getdisp++;
            g_cbe_disp_max = nm->ceItem.cchTextMax;
            if ((nm->ceItem.mask & CBEIF_TEXT) && nm->ceItem.pszText && nm->ceItem.cchTextMax > 4)
                strcpy(nm->ceItem.pszText, "disp");
            return 0;
        }
        return 0;
    }
    }
    return DefWindowProcA(h, m, w, l);
}

static HWND make_host(void)
{
    static ATOM cls = 0;
    if (!cls) {
        WNDCLASSA wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = host_proc;
        wc.hInstance = GetModuleHandleA(NULL);
        wc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
        wc.lpszClassName = "W1295Host";
        cls = RegisterClassA(&wc);
    }
    return CreateWindowA("W1295Host", "W1295Host", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                         40, 40, 400, 300, NULL, NULL, GetModuleHandleA(NULL), NULL);
}

static void test_tab_and_trackbar(HWND host)
{
    /* Tab: TCS_VERTICAL implies TCS_MULTILINE, WM_CONTEXTMENU on NM_RCLICK==0, TCS_OWNERDRAWFIXED clip */
    HWND tab = CreateWindowA(WC_TABCONTROLA, "", WS_CHILD | WS_VISIBLE | TCS_VERTICAL | TCS_OWNERDRAWFIXED | TCS_BUTTONS,
                             0, 0, 200, 120, host, (HMENU)101, GetModuleHandleA(NULL), NULL);
    CHECK(tab != NULL, "CreateWindow Tab failed");
    CHECK((GetWindowLongA(tab, GWL_STYLE) & TCS_MULTILINE) != 0, "TCS_VERTICAL must imply TCS_MULTILINE");
    TCITEMA ti;
    memset(&ti, 0, sizeof(ti));
    ti.mask = TCIF_TEXT;
    ti.pszText = (LPSTR)"T0";
    SendMessageA(tab, TCM_INSERTITEMA, 0, (LPARAM)&ti);
    ti.pszText = (LPSTR)"T1";
    SendMessageA(tab, TCM_INSERTITEMA, 1, (LPARAM)&ti);

    SendMessageA(tab, TCM_SETCURFOCUS, 1, 0);
    SendMessageA(tab, TCM_SETCURSEL, 0, 0);
    CHECK(SendMessageA(tab, TCM_GETCURFOCUS, 0, 0) == 1, "TCM_SETCURSEL on TCS_BUTTONS overwrote focus");

    g_clip_ok = 0;
    InvalidateRect(tab, NULL, TRUE);
    UpdateWindow(tab);
    CHECK(g_clip_ok > 0, "TCS_OWNERDRAWFIXED did not clip WM_DRAWITEM rect by 2px");

    g_ctx_menu = 0;
    SendMessageA(tab, WM_RBUTTONUP, 0, MAKELPARAM(10, 10));
    CHECK(g_ctx_menu > 0, "Tab WM_RBUTTONUP did not emit WM_CONTEXTMENU when NM_RCLICK returned 0");
    DestroyWindow(tab);

    /* Trackbar: owned popup (non-WS_CHILD) notifies owner, NM_CUSTOMDRAW, no NM_TOOLTIPSCREATED */
    g_tb_hscroll = 0;
    g_tb_cd = 0;
    g_tb_tt_created = 0;
    HWND tb = CreateWindowA(TRACKBAR_CLASSA, "", WS_POPUP | WS_VISIBLE | TBS_HORZ,
                            10, 10, 160, 40, host, NULL, GetModuleHandleA(NULL), NULL);
    g_tb_hwnd = tb;
    CHECK(tb != NULL, "CreateWindow Trackbar failed");
    CHECK(g_tb_tt_created == 0, "Trackbar unexpectedly sent NM_TOOLTIPSCREATED on WM_CREATE");
    SendMessageA(tb, TBM_SETRANGE, TRUE, MAKELONG(0, 100));
    SendMessageA(tb, TBM_SETPOS, TRUE, 40);
    CHECK(g_tb_cd > 0, "Trackbar did not send NM_CUSTOMDRAW on synchronous TBM_SETPOS repaint");
    SendMessageA(tb, WM_KEYDOWN, VK_RIGHT, 0);
    CHECK(g_tb_hscroll > 0, "Owned Trackbar did not route WM_HSCROLL to owner");
    DestroyWindow(tb);
}

static void test_button_v5_v6(HWND host)
{
    /* v5 BS_OWNERDRAW WM_GETDLGCODE & BM_SETDONTCLICK + child destroy focus transfer */
    HWND od = CreateWindowA("BUTTON", "od", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                            0, 0, 60, 25, host, (HMENU)200, GetModuleHandleA(NULL), NULL);
    CHECK(SendMessageA(od, WM_GETDLGCODE, 0, 0) == DLGC_BUTTON, "BS_OWNERDRAW WM_GETDLGCODE mismatch");
    SetFocus(od);
    DestroyWindow(od);
    CHECK(GetFocus() == host, "Destroying focused WS_CHILD did not transfer focus to parent");

    HWND radio = CreateWindowA("BUTTON", "rad", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON,
                               0, 0, 80, 25, host, (HMENU)201, GetModuleHandleA(NULL), NULL);
    SendMessageA(radio, BM_SETDONTCLICK, TRUE, 0);
    g_bn_clicked = 0;
    SetFocus(radio);
    CHECK(g_bn_clicked == 0, "BM_SETDONTCLICK did not suppress radio BN_CLICKED on WM_SETFOCUS");
    DestroyWindow(radio);

    /* v6 Button checks */
    ULONG_PTR cookie = 0;
    char mf_path[MAX_PATH] = {0};
    HANDLE hctx = activate_v6(&cookie, mf_path, sizeof(mf_path));
    CHECK(hctx != INVALID_HANDLE_VALUE, "activate_v6 failed");
    if (hctx != INVALID_HANDLE_VALUE) {
        WNDCLASSEXA wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        CHECK(GetClassInfoExA(NULL, "Button", &wc), "v6 GetClassInfoExA(Button) failed");
        CHECK(IS_WNDPROC_HANDLE(wc.lpfnWndProc), "v6 Button GetClassInfoExA did not return WNDPROC handle");

        HWND ub = CreateWindowA("BUTTON", "ub", WS_CHILD | WS_VISIBLE | BS_USERBUTTON,
                                0, 0, 80, 25, host, (HMENU)202, GetModuleHandleA(NULL), NULL);
        char cname[64] = {0};
        GetClassNameA(ub, cname, sizeof(cname));
        CHECK(lstrcmpiA(cname, "Button") == 0, "v6 GetClassNameA returned '%s'", cname);
        struct { HWND self; HWND parent; LONG style; } *desc = (void *)GetWindowLongPtrA(ub, 0);
        CHECK(desc && desc->self == ub && desc->parent == host && (desc->style & 0xF) == BS_USERBUTTON,
              "v6 Button descriptor ABI mismatch");
        g_btn_cd_stages = 0;
        InvalidateRect(ub, NULL, TRUE);
        UpdateWindow(ub);
        CHECK((g_btn_cd_stages & CDDS_PREPAINT) && (g_btn_cd_stages & CDDS_POSTPAINT),
              "v6 Button missing NM_CUSTOMDRAW stages (0x%x)", g_btn_cd_stages);
        DestroyWindow(ub);

        HWND cl = CreateWindowA("BUTTON", "Link", WS_CHILD | WS_VISIBLE | BS_COMMANDLINK,
                                0, 0, 120, 40, host, (HMENU)203, GetModuleHandleA(NULL), NULL);
        CHECK(SendMessageW(cl, BCM_SETNOTE, 0, (LPARAM)L"Note text") == TRUE, "BCM_SETNOTE failed");
        CHECK(SendMessageW(cl, BCM_GETNOTELENGTH, 0, 0) == 9, "BCM_GETNOTELENGTH wrong");
        WCHAR nbuf[32] = {0};
        DWORD nlen = 32;
        CHECK(SendMessageW(cl, BCM_GETNOTE, (WPARAM)&nlen, (LPARAM)nbuf) == TRUE && wcscmp(nbuf, L"Note text") == 0,
              "BCM_GETNOTE mismatch");
        SIZE sz = {0, 0};
        CHECK(SendMessageA(cl, BCM_GETIDEALSIZE, 0, (LPARAM)&sz) == TRUE && sz.cx == 0 && sz.cy > 0,
              "BCM_GETIDEALSIZE(0) failed");
        sz.cx = 120; sz.cy = 0;
        CHECK(SendMessageA(cl, BCM_GETIDEALSIZE, 0, (LPARAM)&sz) == TRUE && sz.cx > 0 && sz.cy > 0,
              "BCM_GETIDEALSIZE(120) failed");
        DestroyWindow(cl);

        HWND sp = CreateWindowA("BUTTON", "Split", WS_CHILD | WS_VISIBLE | BS_SPLITBUTTON,
                                0, 0, 80, 25, host, (HMENU)204, GetModuleHandleA(NULL), NULL);
        g_btn_dropdown = 0;
        SendMessageA(sp, WM_KEYDOWN, VK_DOWN, 0);
        CHECK(g_btn_dropdown > 0, "v6 BS_SPLITBUTTON VK_DOWN did not send BCN_DROPDOWN");
        DestroyWindow(sp);

        deactivate_v6(hctx, cookie, mf_path);
    }
}

static WNDPROC g_old_edit_proc;
static LRESULT CALLBACK ansi_edit_sub(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return CallWindowProcA(g_old_edit_proc, h, m, w, l);
}

static void test_combo_and_comboex(HWND host)
{
    /* ComboBox: ComboLBox style, CB_SETDROPPEDWIDTH(-1), sorted incremental WM_CHAR */
    HWND cb = CreateWindowA("COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | CBS_SORT,
                            10, 10, 120, 140, host, (HMENU)250, GetModuleHandleA(NULL), NULL);
    COMBOBOXINFO cbi;
    memset(&cbi, 0, sizeof(cbi));
    cbi.cbSize = sizeof(cbi);
    CHECK(GetComboBoxInfo(cb, &cbi) && cbi.hwndList != NULL, "GetComboBoxInfo failed");
    DWORD lstyle = (DWORD)GetWindowLongA(cbi.hwndList, GWL_STYLE);
    CHECK((lstyle & WS_CHILD) && !(lstyle & WS_POPUP), "ComboLBox style 0x%lx wrong", (unsigned long)lstyle);

    SendMessageA(cb, CB_SETDROPPEDWIDTH, 220, 0);
    CHECK(SendMessageA(cb, CB_GETDROPPEDWIDTH, 0, 0) == 220, "CB_SETDROPPEDWIDTH(220) failed");
    CHECK(SendMessageA(cb, CB_SETDROPPEDWIDTH, (WPARAM)-1, 0) == 120, "CB_SETDROPPEDWIDTH(-1) did not reset");

    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"a_lpha");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"al_pha");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"alpha");
    SendMessageA(cb, WM_CHAR, 'a', 0);
    SendMessageA(cb, WM_CHAR, 'l', 0);
    SendMessageA(cb, WM_CHAR, 'p', 0);
    CHECK(SendMessageA(cb, CB_GETCURSEL, 0, 0) == 2, "ComboBox sorted WM_CHAR prefix search failed");
    DestroyWindow(cb);

    /* ComboBoxEx32: insert/get/set (incl. iItem==-1 & CBEN_GETDISPINFO) */
    HWND cbe = CreateWindowA(WC_COMBOBOXEXA, "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                             10, 40, 160, 120, host, (HMENU)251, GetModuleHandleA(NULL), NULL);
    CHECK(cbe != NULL, "CreateWindow ComboBoxEx32 failed");
    COMBOBOXEXITEMA cbei;
    memset(&cbei, 0, sizeof(cbei));
    cbei.mask = CBEIF_TEXT;
    cbei.iItem = 0;
    cbei.pszText = LPSTR_TEXTCALLBACKA;
    CHECK(SendMessageA(cbe, CBEM_INSERTITEMA, 0, (LPARAM)&cbei) == 0, "CBEM_INSERTITEMA failed");

    char tbuf[32] = {0};
    memset(&cbei, 0, sizeof(cbei));
    cbei.mask = CBEIF_TEXT;
    cbei.iItem = 0;
    cbei.pszText = tbuf;
    cbei.cchTextMax = sizeof(tbuf);
    g_cbe_getdisp = 0;
    CHECK(SendMessageA(cbe, CBEM_GETITEMA, 0, (LPARAM)&cbei) == TRUE && g_cbe_getdisp == 1 && strcmp(tbuf, "disp") == 0,
          "CBEM_GETITEMA CBEN_GETDISPINFO failed (disp=%d txt='%s')", g_cbe_getdisp, tbuf);

    memset(&cbei, 0, sizeof(cbei));
    cbei.mask = CBEIF_TEXT;
    cbei.iItem = -1;
    cbei.pszText = (LPSTR)"EditVal";
    CHECK(SendMessageA(cbe, CBEM_SETITEMA, 0, (LPARAM)&cbei) == TRUE, "CBEM_SETITEMA(-1) failed");
    tbuf[0] = 0;
    cbei.pszText = tbuf;
    cbei.cchTextMax = sizeof(tbuf);
    CHECK(SendMessageA(cbe, CBEM_GETITEMA, 0, (LPARAM)&cbei) == TRUE && strcmp(tbuf, "EditVal") == 0,
          "CBEM_GETITEMA(-1) got '%s'", tbuf);
    DestroyWindow(cbe);

    /* v6 ComboBox with ANSI-subclassed Edit child */
    ULONG_PTR cookie = 0;
    char mf_path[MAX_PATH] = {0};
    HANDLE hctx = activate_v6(&cookie, mf_path, sizeof(mf_path));
    if (hctx != INVALID_HANDLE_VALUE) {
        HWND cb6 = CreateWindowA("COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                                 10, 10, 120, 120, host, (HMENU)252, GetModuleHandleA(NULL), NULL);
        COMBOBOXINFO info;
        memset(&info, 0, sizeof(info));
        info.cbSize = sizeof(info);
        GetComboBoxInfo(cb6, &info);
        g_old_edit_proc = (WNDPROC)SetWindowLongPtrA(info.hwndItem, GWLP_WNDPROC, (LONG_PTR)ansi_edit_sub);
        SendMessageA(cb6, WM_SETTEXT, 0, (LPARAM)"Win11Combo");
        char got[32] = {0};
        SendMessageA(info.hwndItem, WM_GETTEXT, sizeof(got), (LPARAM)got);
        CHECK(strcmp(got, "Win11Combo") == 0, "v6 ANSI-subclassed ComboBox Edit got '%s'", got);
        DestroyWindow(cb6);
        deactivate_v6(hctx, cookie, mf_path);
    }
}

static int g_lb_getinfo_seen;
static WNDPROC g_old_lb_proc;
static LRESULT CALLBACK lb_info_sub(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == LB_GETLISTBOXINFO) g_lb_getinfo_seen++;
    return CallWindowProcA(g_old_lb_proc, h, m, w, l);
}

static void test_listbox_v5_v6(HWND host)
{
    /* 1. WM_SETREDRAW dirty gating + LBS_NODATA multisel + LB_INITSTORAGE + validation */
    HWND lb = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED | LBS_NODATA | LBS_EXTENDEDSEL,
                            0, 0, 120, 100, host, (HMENU)301, GetModuleHandleA(NULL), NULL);
    SendMessageA(lb, LB_SETCOUNT, 5, 0);
    SendMessageA(lb, WM_SETREDRAW, FALSE, 0);
    g_lb_drawitem = 0;
    RedrawWindow(lb, NULL, NULL, RDW_UPDATENOW);
    CHECK(g_lb_drawitem == 0, "WM_PAINT drew items while WM_SETREDRAW was FALSE");
    SendMessageA(lb, WM_SETREDRAW, TRUE, 0);
    RedrawWindow(lb, NULL, NULL, RDW_UPDATENOW);
    CHECK(g_lb_drawitem == 0, "WM_SETREDRAW(TRUE) invalidated clean listbox");

    SendMessageA(lb, LB_SETSEL, TRUE, 1);
    SendMessageA(lb, LB_SETSEL, TRUE, 3);
    CHECK(SendMessageA(lb, LB_GETSELCOUNT, 0, 0) == 2 && SendMessageA(lb, LB_GETSEL, 3, 0) == 1,
          "LBS_NODATA multiselect failed");
    CHECK(SendMessageA(lb, LB_SETITEMDATA, 0, 42) == TRUE && SendMessageA(lb, LB_GETITEMDATA, 0, 0) == 0,
          "LBS_NODATA LB_SET/GETITEMDATA mismatch");
    SetLastError(0xdeadbeef);
    CHECK(SendMessageA(lb, LB_FINDSTRING, 0, 42) == LB_ERR && GetLastError() == ERROR_INVALID_PARAMETER,
          "LBS_NODATA LB_FINDSTRING GLE mismatch");

    LRESULT cap = SendMessageA(lb, LB_INITSTORAGE, 100, 0);
    CHECK(cap >= 100 && SendMessageA(lb, LB_INITSTORAGE, 10, 0) == cap, "LB_INITSTORAGE shrank capacity");
    DestroyWindow(lb);

    /* 2. LB_SETCURSEL anchor & LBS_NOSEL, full-row LB_SETTOPINDEX, LB_ITEMFROMPOINT, LB_GETITEMRECT, GetListBoxInfo v5 */
    lb = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | LBS_NOSEL | LBS_NOINTEGRALHEIGHT,
                       0, 0, 120, 64, host, (HMENU)301, GetModuleHandleA(NULL), NULL);
    CHECK(SendMessageA(lb, LB_ITEMFROMPOINT, 0, MAKELPARAM(10, 10)) == 0x1FFFF, "Empty LB_ITEMFROMPOINT mismatch");
    for (int i = 0; i < 8; i++) SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"row");
    CHECK(SendMessageA(lb, LB_SETCURSEL, 2, 0) == 2 && SendMessageA(lb, LB_GETCURSEL, 0, 0) == 2,
          "LBS_NOSEL LB_SETCURSEL failed");
    CHECK(SendMessageA(lb, LB_GETANCHORINDEX, 0, 0) == -1, "LB_SETCURSEL modified anchor");
    CHECK(SendMessageA(lb, LB_SETITEMDATA, 0, 77) == TRUE && SendMessageA(lb, LB_GETITEMDATA, 0, 0) == 77,
          "LB_SETITEMDATA did not return TRUE");
    SendMessageA(lb, LB_SETTOPINDEX, 1, 0);
    RECT ir;
    CHECK(SendMessageA(lb, LB_GETITEMRECT, 1, (LPARAM)&ir) == 1, "Visible LB_GETITEMRECT did not return 1");
    CHECK(SendMessageA(lb, LB_GETITEMRECT, 7, (LPARAM)&ir) == 0, "Offscreen LB_GETITEMRECT did not return 0");
    CHECK(SendMessageA(lb, LB_ITEMFROMPOINT, 0, MAKELPARAM(10, -5)) == 0x10001, "y<0 LB_ITEMFROMPOINT mismatch");
    CHECK(SendMessageA(lb, LB_ITEMFROMPOINT, 0, MAKELPARAM(500, 5)) == 0x10001, "x>=w LB_ITEMFROMPOINT mismatch");

    SetLastError(0xdeadbeef);
    CHECK(SendMessageA(lb, LB_SETCOUNT, 5, 0) == LB_ERR && GetLastError() == ERROR_SETCOUNT_ON_BAD_LB,
          "v5 LB_SETCOUNT on bad lb GLE=%lu", (unsigned long)GetLastError());

    g_old_lb_proc = (WNDPROC)SetWindowLongPtrA(lb, GWLP_WNDPROC, (LONG_PTR)lb_info_sub);
    g_lb_getinfo_seen = 0;
    CHECK(GetListBoxInfo(lb) > 0 && g_lb_getinfo_seen == 0, "v5 GetListBoxInfo invoked subclass proc");
    SetWindowLongPtrA(lb, GWLP_WNDPROC, (LONG_PTR)g_old_lb_proc);
    DestroyWindow(lb);

    /* 3. Capture + WM_KILLFOCUS LBN_SELCHANGE, LB_SETHORIZONTALEXTENT, integral height, LBS_MULTICOLUMN */
    lb = CreateWindowExA(WS_EX_CLIENTEDGE, "LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_HSCROLL | LBS_NOTIFY,
                         0, 0, 199, 199, host, (HMENU)301, GetModuleHandleA(NULL), NULL);
    SCROLLINFO si = { sizeof(si), SIF_RANGE };
    GetScrollInfo(lb, SB_HORZ, &si);
    CHECK(si.nMax == 100 && (GetWindowLongA(lb, GWL_STYLE) & WS_HSCROLL) == 0,
          "Initial WS_HSCROLL state wrong (max=%d style=0x%lx)", si.nMax, (unsigned long)GetWindowLongA(lb, GWL_STYLE));
    SendMessageA(lb, LB_SETHORIZONTALEXTENT, 300, 0);
    GetScrollInfo(lb, SB_HORZ, &si);
    CHECK(si.nMax == 299 && (GetWindowLongA(lb, GWL_STYLE) & WS_HSCROLL) != 0, "LB_SETHORIZONTALEXTENT(300) failed");
    SendMessageA(lb, LB_SETITEMHEIGHT, 0, 40);
    SetWindowPos(lb, NULL, 0, 0, 199, 199, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOMOVE);
    RECT wr;
    GetWindowRect(lb, &wr);
    int eh = GetSystemMetrics(SM_CYEDGE);
    CHECK((wr.bottom - wr.top) == 160 + eh * 2, "Integral height resize got %ld expected %d", wr.bottom - wr.top, 160 + eh * 2);

    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"one");
    SendMessageA(lb, WM_LBUTTONDOWN, 0, MAKELPARAM(10, 10));
    CHECK(GetCapture() == lb, "WM_LBUTTONDOWN did not capture");
    g_lb_selchange = 0;
    SetFocus(NULL);
    CHECK(GetCapture() == NULL && g_lb_selchange > 0, "WM_KILLFOCUS did not release capture & notify LBN_SELCHANGE");
    DestroyWindow(lb);

    lb = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | LBS_MULTICOLUMN,
                       0, 0, 200, 100, host, (HMENU)301, GetModuleHandleA(NULL), NULL);
    for (int i = 0; i < 8; i++) SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"mc");
    SendMessageA(lb, LB_SETTOPINDEX, 7, 0);
    CHECK(SendMessageA(lb, LB_GETTOPINDEX, 0, 0) > 0, "LBS_MULTICOLUMN LB_SETTOPINDEX failed");
    DestroyWindow(lb);

    /* 4. Locale collation + [dir]/[-drv-] sort/prefix + WM_MEASUREITEM/WM_COMPAREITEM + LB_DIR/DlgDirListA */
    lb = CreateWindowW(L"LISTBOX", L"", WS_CHILD | LBS_HASSTRINGS | LBS_SORT,
                       0, 0, 100, 100, host, (HMENU)301, GetModuleHandleA(NULL), NULL);
    SendMessageW(lb, LB_SETLOCALE, MAKELANGID(LANG_SWEDISH, SUBLANG_DEFAULT), 0);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"abcO");
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"abc\xd8");
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"abcP");
    CHECK(SendMessageW(lb, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"abcP") == 1, "Swedish collation sort mismatch");
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"abc");
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"[abc]");
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"[-abc-]");
    CHECK(SendMessageW(lb, LB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"abc") == 0, "Bracketed sort order wrong");
    CHECK(SendMessageW(lb, LB_FINDSTRING, 0, (LPARAM)L"abc") == 1 &&
          SendMessageW(lb, LB_FINDSTRING, 1, (LPARAM)L"abc") == 2, "Bracketed prefix LB_FINDSTRING failed");
    DestroyWindow(lb);

    g_lb_measure_str_ok = 0;
    lb = CreateWindowA("LISTBOX", "", WS_CHILD | LBS_OWNERDRAWVARIABLE | LBS_HASSTRINGS,
                       0, 0, 100, 100, host, (HMENU)302, GetModuleHandleA(NULL), NULL);
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"hello_odv");
    CHECK(g_lb_measure_str_ok == 1, "WM_MEASUREITEM itemData string mismatch");
    DestroyWindow(lb);

    g_lb_compare_calls = 0;
    lb = CreateWindowA("LISTBOX", "", WS_CHILD | LBS_OWNERDRAWVARIABLE | LBS_SORT,
                       0, 0, 100, 100, host, (HMENU)303, GetModuleHandleA(NULL), NULL);
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"a");
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"b");
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"c");
    CHECK(g_lb_compare_calls == 3, "WM_COMPAREITEM binary-search call count %d != 3", g_lb_compare_calls);
    DestroyWindow(lb);

    lb = CreateWindowA("LISTBOX", "", WS_CHILD | LBS_STANDARD,
                       0, 0, 100, 100, host, (HMENU)304, GetModuleHandleA(NULL), NULL);
    LRESULT dr = SendMessageA(lb, LB_DIR, DDL_DRIVES | DDL_EXCLUSIVE, (LPARAM)"*");
    CHECK(dr >= 0 && SendMessageA(lb, LB_GETCOUNT, 0, 0) == dr + 1, "LB_DIR(DDL_DRIVES|DDL_EXCLUSIVE) failed");
    char spec[MAX_PATH] = "C:\\NO_SUCH_W1295_DIR";
    SetLastError(0xdeadbeef);
    CHECK(DlgDirListA(host, spec, 304, 0, DDL_DIRECTORY | DDL_EXCLUSIVE) == 0 &&
          GetLastError() == ERROR_NO_WILDCARD_CHARACTERS, "DlgDirListA invalid dir GLE mismatch");
    strcpy(spec, "w*.c");
    CHECK(DlgDirListA(host, spec, 304, 0, DDL_DRIVES) == 1 && strcmp(spec, "W*.C") == 0,
          "DlgDirListA did not uppercase spec ('%s')", spec);
    DestroyWindow(lb);

    /* 5. v6 ListBox: LB_SETITEMHEIGHT 65535, LB_SETCOUNT GLE preserved, GetListBoxInfo sends LB_GETLISTBOXINFO, WM_CHAR */
    ULONG_PTR cookie = 0;
    char mf_path[MAX_PATH] = {0};
    HANDLE hctx = activate_v6(&cookie, mf_path, sizeof(mf_path));
    if (hctx != INVALID_HANDLE_VALUE) {
        HWND lb6 = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | LBS_STANDARD,
                                 0, 0, 100, 100, host, (HMENU)305, GetModuleHandleA(NULL), NULL);
        CHECK(SendMessageA(lb6, LB_SETITEMHEIGHT, 0, 65535) == 0 &&
              SendMessageA(lb6, LB_GETITEMHEIGHT, 0, 0) == 65535, "v6 LB_SETITEMHEIGHT(65535) failed");
        SetLastError(0xdeadbeef);
        CHECK(SendMessageA(lb6, LB_SETCOUNT, 10, 0) == LB_ERR && GetLastError() == 0xdeadbeef,
              "v6 LB_SETCOUNT modified GLE to %lu", (unsigned long)GetLastError());
        g_old_lb_proc = (WNDPROC)SetWindowLongPtrA(lb6, GWLP_WNDPROC, (LONG_PTR)lb_info_sub);
        g_lb_getinfo_seen = 0;
        CHECK(GetListBoxInfo(lb6) > 0 && g_lb_getinfo_seen == 1, "v6 GetListBoxInfo did not send LB_GETLISTBOXINFO");
        SetWindowLongPtrA(lb6, GWLP_WNDPROC, (LONG_PTR)g_old_lb_proc);
        SendMessageA(lb6, LB_ADDSTRING, 0, (LPARAM)"a_lpha");
        SendMessageA(lb6, LB_ADDSTRING, 0, (LPARAM)"al_pha");
        SendMessageA(lb6, LB_ADDSTRING, 0, (LPARAM)"alpha");
        SendMessageA(lb6, WM_CHAR, 'a', 0);
        SendMessageA(lb6, WM_CHAR, 'l', 0);
        SendMessageA(lb6, WM_CHAR, 'p', 0);
        CHECK(SendMessageA(lb6, LB_GETCURSEL, 0, 0) == 2, "ListBox sorted WM_CHAR prefix search failed");
        DestroyWindow(lb6);
        deactivate_v6(hctx, cookie, mf_path);
    }
}

static void test_review_hardening(HWND host)
{
    /* #1 & #3: ComboBoxEx32 cchTextMax clamp to 260 + LPSTR_TEXTCALLBACKA on iItem==-1 + bad pointers */
    HWND cbe = CreateWindowA(WC_COMBOBOXEXA, "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                             10, 40, 160, 120, host, (HMENU)350, GetModuleHandleA(NULL), NULL);
    CHECK(cbe != NULL, "CreateWindow ComboBoxEx32 hardening failed");
    if (cbe) {
        COMBOBOXEXITEMA cbei;
        memset(&cbei, 0, sizeof(cbei));
        cbei.mask = CBEIF_TEXT;
        cbei.iItem = 0;
        cbei.pszText = LPSTR_TEXTCALLBACKA;
        SendMessageA(cbe, CBEM_INSERTITEMA, 0, (LPARAM)&cbei);

        char tbuf[32] = {0};
        memset(&cbei, 0, sizeof(cbei));
        cbei.mask = CBEIF_TEXT;
        cbei.iItem = 0;
        cbei.pszText = tbuf;
        cbei.cchTextMax = 10000;
        g_cbe_disp_max = 0;
        CHECK(SendMessageA(cbe, CBEM_GETITEMA, 0, (LPARAM)&cbei) == TRUE && g_cbe_disp_max == 260,
              "CBEN_GETDISPINFO cchTextMax not clamped to 260 (got %d)", g_cbe_disp_max);

        /* #3: LPSTR_TEXTCALLBACKA and unreadable pointer on CBEM_SETITEMA(-1) must not crash */
        memset(&cbei, 0, sizeof(cbei));
        cbei.mask = CBEIF_TEXT;
        cbei.iItem = -1;
        cbei.pszText = LPSTR_TEXTCALLBACKA;
        CHECK(SendMessageA(cbe, CBEM_SETITEMA, 0, (LPARAM)&cbei) == TRUE, "CBEM_SETITEMA(-1, CALLBACK) failed");
        cbei.pszText = (LPSTR)(ULONG_PTR)0x10;
        CHECK(SendMessageA(cbe, CBEM_SETITEMA, 0, (LPARAM)&cbei) == TRUE, "CBEM_SETITEMA(-1, bad ptr) failed");
        CHECK(SendMessageA(cbe, CB_GETLBTEXT, 0, (LPARAM)0x10) == CB_ERR, "CB_GETLBTEXT bad ptr did not return CB_ERR");
        SendMessageA(cbe, WM_WINDOWPOSCHANGING, 0, (LPARAM)0x10);
        DestroyWindow(cbe);
    }

    /* #4: 2-byte "\xff\x00" right before PAGE_NOACCESS guard page must not OOB-read b[2] */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard test failed");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        char *edge = pages + 4094; /* exactly 2 readable bytes before PAGE_NOACCESS */
        edge[0] = (char)0xFF;
        edge[1] = 0;
        HWND st = CreateWindowA("STATIC", edge, WS_CHILD | WS_VISIBLE,
                                0, 0, 40, 20, host, (HMENU)351, GetModuleHandleA(NULL), NULL);
        CHECK(st != NULL, "CreateWindowA(STATIC, 2-byte 0xFF at page edge) failed");
        if (st) DestroyWindow(st);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* #5: Hostile LB_SETCOUNT(INT_MAX) + sparse multisel + negative LB_SETCOUNT(-5) + overflow-safe LB_INITSTORAGE */
    HWND lb = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED | LBS_NODATA | LBS_EXTENDEDSEL,
                            0, 0, 120, 100, host, (HMENU)352, GetModuleHandleA(NULL), NULL);
    CHECK(lb != NULL, "CreateWindow LBS_NODATA hardening failed");
    if (lb) {
        CHECK(SendMessageA(lb, LB_SETCOUNT, 0x7FFFFFFF, 0) == 0, "LB_SETCOUNT(INT_MAX) failed");
        CHECK(SendMessageA(lb, LB_SETSEL, TRUE, 0x7FFFFFFE) == 0, "LB_SETSEL(INT_MAX-1) failed");
        CHECK(SendMessageA(lb, LB_GETSELCOUNT, 0, 0) == 1, "Sparse LB_GETSELCOUNT != 1");
        int sel_out[2] = { -1, -1 };
        CHECK(SendMessageA(lb, LB_GETSELITEMS, 2, (LPARAM)sel_out) == 1 && sel_out[0] == 0x7FFFFFFE,
              "Sparse LB_GETSELITEMS mismatch (%d)", sel_out[0]);
        CHECK(SendMessageA(lb, LB_SETSEL, TRUE, -1) == 0 &&
              SendMessageA(lb, LB_GETSELCOUNT, 0, 0) == 0x7FFFFFFF, "Sparse select-all failed");
        CHECK(SendMessageA(lb, LB_SELITEMRANGEEX, 0x7FFFFFFE, 0) == 0 &&
              SendMessageA(lb, LB_GETSELCOUNT, 0, 0) == 0, "Sparse LB_SELITEMRANGEEX deselect-all failed");
        CHECK(SendMessageA(lb, LB_SELITEMRANGEEX, 0, 0x7FFFFFFE) == 0 &&
              SendMessageA(lb, LB_GETSELCOUNT, 0, 0) == 0x7FFFFFFF, "Sparse LB_SELITEMRANGEEX(0, INT_MAX-1) failed");
        CHECK(SendMessageA(lb, LB_GETSELITEMS, 0x40000001, (LPARAM)sel_out) == LB_ERR,
              "LB_GETSELITEMS(0x40000001, small_buf) did not return LB_ERR");
        CHECK(SendMessageA(lb, LB_INITSTORAGE, 16, 0) == LB_ERRSPACE, "LB_INITSTORAGE overflow not rejected");
        CHECK(SendMessageA(lb, LB_SETCOUNT, (WPARAM)-5, 0) == 0 && SendMessageA(lb, LB_GETCOUNT, 0, 0) == -5,
              "Win11 negative LB_SETCOUNT(-5) parity failed");
        CHECK(SendMessageA(lb, LB_GETSELCOUNT, 0, 0) == 0, "Negative LB_SETCOUNT selcount != 0");
        CHECK(SendMessageA(lb, LB_INSERTSTRING, -1, 0) == LB_ERR, "Insert into negative nodata_count did not fail");
        SendMessageA(lb, WM_WINDOWPOSCHANGING, 0, (LPARAM)0x10);
        DestroyWindow(lb);
    }

    /* #7 & #10: v6 BCM_GETNOTE huge cap (0x80000001u -> i386 size_t*2 wrap) & ANSI-superclassed v6 Button WM_GETTEXT */
    ULONG_PTR cookie = 0;
    char mf_path[MAX_PATH] = {0};
    HANDLE hctx = activate_v6(&cookie, mf_path, sizeof(mf_path));
    if (hctx != INVALID_HANDLE_VALUE) {
        HWND cl = CreateWindowA("BUTTON", "Link", WS_CHILD | WS_VISIBLE | BS_COMMANDLINK,
                                0, 0, 120, 40, host, (HMENU)353, GetModuleHandleA(NULL), NULL);
        if (cl) {
            SendMessageW(cl, BCM_SETNOTE, 0, (LPARAM)L"Hi");
            WCHAR nbuf[16] = {0};
            DWORD huge_cap = 0x80000001u;
            CHECK(SendMessageW(cl, BCM_GETNOTE, (WPARAM)&huge_cap, (LPARAM)nbuf) == TRUE && wcscmp(nbuf, L"Hi") == 0,
                  "BCM_GETNOTE with cap=0x80000001 failed");
            huge_cap = 0x80000001u;
            CHECK(SendMessageW(cl, BCM_GETNOTE, (WPARAM)&huge_cap, (LPARAM)0x10) == FALSE,
                  "BCM_GETNOTE with unmapped lp did not fail");
            DestroyWindow(cl);
        }

        WNDCLASSEXA wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        if (GetClassInfoExA(NULL, "Button", &wc)) {
            wc.hInstance = GetModuleHandleA(NULL);
            wc.lpszClassName = "W1295AnsiSuperBtn";
            if (RegisterClassExA(&wc)) {
                HWND sb = CreateWindowA("W1295AnsiSuperBtn", "SuperText", WS_CHILD | WS_VISIBLE,
                                        0, 0, 80, 25, host, (HMENU)354, GetModuleHandleA(NULL), NULL);
                CHECK(sb != NULL, "CreateWindowA ANSI-superclassed v6 Button failed");
                if (sb) {
                    char buf[32] = {0};
                    LRESULT len = SendMessageA(sb, WM_GETTEXT, sizeof(buf), (LPARAM)buf);
                    CHECK(len == 9 && strcmp(buf, "SuperText") == 0,
                          "ANSI-superclassed v6 Button WM_GETTEXT got len=%ld '%s'", (long)len, buf);
                    DestroyWindow(sb);
                }
                UnregisterClassA("W1295AnsiSuperBtn", GetModuleHandleA(NULL));
            }
        }
        deactivate_v6(hctx, cookie, mf_path);
    }
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_STANDARD_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES | ICC_USEREX_CLASSES };
    InitCommonControlsEx(&icc);

    HWND host = make_host();
    CHECK(host != NULL, "make_host failed");
    if (host) {
        test_tab_and_trackbar(host);
        test_button_v5_v6(host);
        test_combo_and_comboex(host);
        test_listbox_v5_v6(host);
        test_review_hardening(host);
        DestroyWindow(host);
    }

    if (fails) {
        printf("WAVE_1295 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1295 OK\n");
    return 0;
}
