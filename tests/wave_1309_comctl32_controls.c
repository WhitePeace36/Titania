/*
 * Wave 1309: comctl32 Heavy-Hitter Controls Win11 10.0.26100 Closure regression test.
 * Pins verified fixes across comctl32 misc, rebar, treeview, toolbar, and listview.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

#ifndef TVIS_FOCUSED
#define TVIS_FOCUSED 0x0001
#endif

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pLoadIconMetric_t)(HINSTANCE, PCWSTR, int, HICON *);
typedef HRESULT (WINAPI *pLoadIconWithScaleDown_t)(HINSTANCE, PCWSTR, int, int, HICON *);
typedef HRESULT (WINAPI *pDllInstall_t)(BOOL, LPCWSTR);

static int g_tv_disp_calls = 0;
static int g_tv_expanding_cnt = 0;
static int g_tv_expanded_cnt = 0;
static UINT g_tv_expanding_state = 0;
static UINT g_tv_expanded_state = 0;
static int g_tv_rclick_cnt = 0;
static int g_tv_ctxmenu_cnt = 0;
static int g_tb_notify_cnt = 0;
static WPARAM g_tb_notify_wp = 0;
static int g_tb_save_cnt = 0;
static int g_tb_restore_cnt = 0;
static int g_tb_use_app_buf = 0;
static DWORD g_tb_app_buf[8];
static int g_rb_chev_cnt = 0;
static UINT g_rb_chev_band = 999, g_rb_chev_wid = 0;
static LPARAM g_rb_chev_lp = 0, g_rb_chev_lpnm = 0;
static int g_lv_disp_sub = -1;
static UINT g_lv_disp_mask = 0;
static int g_lv_hover_cnt = 0;
static int g_lv_end_order[8];
static int g_lv_end_n = 0;
static HWND g_tv_edit_during_begin = NULL;

static LRESULT CALLBACK parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_CONTEXTMENU) {
        g_tv_ctxmenu_cnt++;
        return 0;
    }
    if (msg == WM_NOTIFY && lp) {
        NMHDR *hdr = (NMHDR *)lp;
        switch (hdr->code) {
        case TVN_GETDISPINFOA: {
            NMTVDISPINFOA *di = (NMTVDISPINFOA *)lp;
            g_tv_disp_calls++;
            if (di->item.mask & TVIF_TEXT)
                lstrcpynA(di->item.pszText, "cb_text", di->item.cchTextMax);
            if (di->item.mask & TVIF_IMAGE) {
                di->item.iImage = 0;
                di->item.mask |= TVIF_STATE;
                di->item.state = TVIS_SELECTED | INDEXTOSTATEIMAGEMASK(2);
                di->item.stateMask = TVIS_SELECTED | TVIS_STATEIMAGEMASK;
            }
            return 0;
        }
        case TVN_BEGINLABELEDITA: {
            g_tv_edit_during_begin = (HWND)SendMessageA(hdr->hwndFrom, TVM_GETEDITCONTROL, 0, 0);
            if (g_tv_edit_during_begin)
                SetWindowTextA(g_tv_edit_during_begin, "altered_in_begin");
            return 0;
        }
        case TVN_ENDLABELEDITA: {
            NMTVDISPINFOA *di = (NMTVDISPINFOA *)lp;
            if (di->item.mask & TVIF_TEXT) {
                CHECK(di->item.cchTextMax == MAX_PATH, "TVN_ENDLABELEDIT cchTextMax=%d", di->item.cchTextMax);
            }
            return TRUE;
        }
        case TVN_ITEMEXPANDINGA: {
            NMTREEVIEWA *ntv = (NMTREEVIEWA *)lp;
            TVITEMA tvi;
            memset(&tvi, 0, sizeof(tvi));
            tvi.mask = TVIF_STATE;
            tvi.hItem = ntv->itemNew.hItem;
            SendMessageA(hdr->hwndFrom, TVM_GETITEMA, 0, (LPARAM)&tvi);
            g_tv_expanding_state = tvi.state;
            g_tv_expanding_cnt++;
            return 0;
        }
        case TVN_ITEMEXPANDEDA: {
            NMTREEVIEWA *ntv = (NMTREEVIEWA *)lp;
            TVITEMA tvi;
            memset(&tvi, 0, sizeof(tvi));
            tvi.mask = TVIF_STATE;
            tvi.hItem = ntv->itemNew.hItem;
            SendMessageA(hdr->hwndFrom, TVM_GETITEMA, 0, (LPARAM)&tvi);
            g_tv_expanded_state = tvi.state;
            g_tv_expanded_cnt++;
            return 0;
        }
        case NM_RCLICK:
            g_tv_rclick_cnt++;
            return 0;
        case CBEN_ENDEDITA:
            g_tb_notify_cnt++;
            g_tb_notify_wp = wp;
            return 0x1234;
        case RBN_CHEVRONPUSHED: {
            NMREBARCHEVRON *ch = (NMREBARCHEVRON *)lp;
            g_rb_chev_cnt++;
            g_rb_chev_band = ch->uBand;
            g_rb_chev_wid = ch->wID;
            g_rb_chev_lp = ch->lParam;
            g_rb_chev_lpnm = ch->lParamNM;
            return 0;
        }
        case TBN_SAVE: {
            g_tb_save_cnt++;
            if (g_tb_use_app_buf) {
                NMTBSAVE *ns = (NMTBSAVE *)lp;
                if (ns->iItem == -1) {
                    ns->cbData = sizeof(g_tb_app_buf);
                    ns->pData = g_tb_app_buf;
                    ns->pCurrent = g_tb_app_buf;
                }
            }
            return 0;
        }
        case TBN_RESTORE:
            g_tb_restore_cnt++;
            return 0;
        case LVN_GETDISPINFOA: {
            NMLVDISPINFOA *di = (NMLVDISPINFOA *)lp;
            g_lv_disp_sub = di->item.iSubItem;
            g_lv_disp_mask = di->item.stateMask;
            if (di->item.mask & LVIF_TEXT)
                lstrcpynA(di->item.pszText, "lv_cb", di->item.cchTextMax);
            if (di->item.mask & LVIF_INDENT)
                di->item.iIndent = 3;
            return 0;
        }
        case NM_HOVER:
            g_lv_hover_cnt++;
            return 0;
        case LVN_ENDLABELEDITA:
            if (g_lv_end_n < 8) g_lv_end_order[g_lv_end_n++] = 1;
            return TRUE;
        case LVN_ITEMCHANGING:
            if (g_lv_end_n < 8) g_lv_end_order[g_lv_end_n++] = 2;
            return 0;
        case LVN_ITEMCHANGED:
            if (g_lv_end_n < 8) g_lv_end_order[g_lv_end_n++] = 3;
            return 0;
        case NM_SETFOCUS:
            if (g_lv_end_n < 8) g_lv_end_order[g_lv_end_n++] = 4;
            return 0;
        }
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void test_misc(HWND parent)
{
    /* Ordinals #380/#381 and DllInstall are v6-only on Win11: load comctl32 v6 under a v6 ActCtx, then deactivate for v5 checks */
    HMODULE hcc = NULL;
    {
        static const char xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
            "<assemblyIdentity type=\"win32\" name=\"Titania.W1309.CC6\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
            "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
            "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
            "</dependentAssembly></dependency></assembly>\n";
        char td[MAX_PATH], mp[MAX_PATH + 32];
        GetTempPathA(MAX_PATH, td);
        snprintf(mp, sizeof mp, "%sw1309_cc6_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof xml - 1), &wr, NULL); CloseHandle(hf); }
        ACTCTXA act = { sizeof act }; act.lpSource = mp;
        HANDLE hctx = CreateActCtxA(&act);
        ULONG_PTR cookie = 0;
        if (hctx != INVALID_HANDLE_VALUE && ActivateActCtx(hctx, &cookie)) {
            hcc = LoadLibraryA("comctl32.dll");
            DeactivateActCtx(0, cookie);
        }
        if (hctx != INVALID_HANDLE_VALUE) ReleaseActCtx(hctx);
        DeleteFileA(mp);
    }
    CHECK(hcc != NULL, "LoadLibraryA(comctl32 v6) failed");
    if (!hcc) return;

    /* Ordinals #380/#381 and DllInstall */
    pLoadIconMetric_t pLIM = (pLoadIconMetric_t)GetProcAddress(hcc, (LPCSTR)380);
    pLoadIconWithScaleDown_t pLIWSD = (pLoadIconWithScaleDown_t)GetProcAddress(hcc, (LPCSTR)381);
    pDllInstall_t pDI = (pDllInstall_t)GetProcAddress(hcc, "DllInstall");
    CHECK(pLIM != NULL && pLIWSD != NULL && pDI != NULL, "Missing comctl32 exports #380/#381/DllInstall");
    if (pLIM) {
        HICON ico = (HICON)0x1234;
        CHECK(pLIM(NULL, (PCWSTR)IDI_APPLICATION, 99, &ico) == E_INVALIDARG, "LoadIconMetric bad metric");
        CHECK(pLIM(NULL, (PCWSTR)IDI_APPLICATION, LIM_SMALL, NULL) == E_INVALIDARG, "LoadIconMetric NULL out");
        CHECK(pLIM(NULL, (PCWSTR)IDI_APPLICATION, LIM_SMALL, &ico) == S_OK && ico != NULL, "LoadIconMetric IDI_APPLICATION");
        if (ico) DestroyIcon(ico);
    }
    if (pLIWSD) {
        HICON ico = NULL;
        CHECK(pLIWSD(NULL, NULL, 16, 16, &ico) == E_INVALIDARG, "LoadIconWithScaleDown NULL name");
        CHECK(pLIWSD(NULL, (PCWSTR)IDI_APPLICATION, 16, 16, NULL) == E_INVALIDARG, "LoadIconWithScaleDown NULL out");
    }

    /* v5 SysLink not registered; tooltips_class32 style has CS_SAVEBITS; SysIPAddress32 WM_GETFONT == NULL */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    CHECK(!GetClassInfoW(NULL, L"SysLink", &wc), "SysLink should not be registered in v5");
    memset(&wc, 0, sizeof(wc));
    CHECK(GetClassInfoW(NULL, L"tooltips_class32", &wc) && (wc.style & CS_SAVEBITS), "tooltips_class32 CS_SAVEBITS in v5");

    HWND hip = CreateWindowA("SysIPAddress32", "", WS_CHILD, 0, 0, 120, 24, parent, NULL, NULL, NULL);
    CHECK(hip != NULL, "SysIPAddress32 create");
    if (hip) {
        CHECK(SendMessageA(hip, WM_GETFONT, 0, 0) == 0, "SysIPAddress32 WM_GETFONT expected NULL");
        DestroyWindow(hip);
    }

    HWND hcbex = CreateWindowA("ComboBoxEx32", "", WS_CHILD | CBS_DROPDOWN, 0, 0, 120, 100, parent, NULL, NULL, NULL);
    CHECK(hcbex != NULL, "ComboBoxEx32 create");
    if (hcbex) {
        HFONT hf = (HFONT)GetStockObject(SYSTEM_FONT);
        SendMessageA(hcbex, WM_SETFONT, (WPARAM)hf, 0);
        CHECK((HFONT)SendMessageA(hcbex, WM_GETFONT, 0, 0) == hf, "ComboBoxEx32 WM_GETFONT roundtrip");
        DestroyWindow(hcbex);
    }
}

static void test_rebar(HWND parent)
{
    HWND hrb = CreateWindowExA(0, REBARCLASSNAMEA, NULL,
                               WS_CHILD | WS_VISIBLE | RBS_BANDBORDERS | RBS_VARHEIGHT | CCS_TOP,
                               0, 0, 400, 100, parent, (HMENU)10, NULL, NULL);
    CHECK(hrb != NULL, "Rebar create");
    if (!hrb) return;

    CHECK(SendMessageA(hrb, CCM_GETVERSION, 0, 0) == 0, "Rebar initial CCM_GETVERSION");
    CHECK(SendMessageA(hrb, CCM_SETVERSION, 5, 0) == 0, "Rebar CCM_SETVERSION 5");
    CHECK(SendMessageA(hrb, CCM_GETVERSION, 0, 0) == 5, "Rebar CCM_GETVERSION == 5");

    REBARBANDINFOA rbi;
    memset(&rbi, 0, sizeof(rbi));
    rbi.cbSize = REBARBANDINFOA_V6_SIZE;
    rbi.fMask = RBBIM_STYLE | RBBIM_SIZE | RBBIM_CHILDSIZE | RBBIM_TEXT;
    rbi.fStyle = RBBS_GRIPPERALWAYS | RBBS_VARIABLEHEIGHT;
    rbi.lpText = (LPSTR)"Band0";
    rbi.cx = 150;
    rbi.cxMinChild = 50;
    rbi.cyMinChild = 24;
    rbi.cyMaxChild = 48;
    rbi.cyIntegral = 4;
    rbi.cyChild = 30;
    CHECK(SendMessageA(hrb, RB_INSERTBANDA, (WPARAM)-1, (LPARAM)&rbi), "RB_INSERTBAND 0");

    rbi.lpText = (LPSTR)"Band1";
    rbi.fStyle = RBBS_GRIPPERALWAYS | RBBS_BREAK;
    rbi.cx = 120;
    rbi.cyMinChild = 20;
    CHECK(SendMessageA(hrb, RB_INSERTBANDA, (WPARAM)-1, (LPARAM)&rbi), "RB_INSERTBAND 1");

    CHECK(SendMessageA(hrb, RB_GETROWCOUNT, 0, 0) == 2, "Rebar 2 rows with RBBS_BREAK");
    RECT rc0 = {0}, rc1 = {0};
    CHECK(SendMessageA(hrb, RB_GETRECT, 0, (LPARAM)&rc0), "RB_GETRECT 0");
    CHECK(SendMessageA(hrb, RB_GETRECT, 1, (LPARAM)&rc1), "RB_GETRECT 1");
    CHECK(rc1.top > rc0.top && rc0.right > rc0.left, "Rebar row layout rects");

    /* Maximize / minimize band */
    SendMessageA(hrb, RB_MAXIMIZEBAND, 0, 0);
    RECT rc0_max = {0};
    SendMessageA(hrb, RB_GETRECT, 0, (LPARAM)&rc0_max);
    CHECK(rc0_max.right >= rc0.right, "Rebar RB_MAXIMIZEBAND");

    DestroyWindow(hrb);
}

static void test_treeview(HWND parent)
{
    HWND htv = CreateWindowExA(0, WC_TREEVIEWA, "", WS_CHILD | WS_VISIBLE | TVS_HASLINES | TVS_HASBUTTONS | TVS_EDITLABELS,
                               0, 0, 200, 200, parent, (HMENU)20, NULL, NULL);
    CHECK(htv != NULL, "TreeView create");
    if (!htv) return;

    TVINSERTSTRUCTA ins;
    memset(&ins, 0, sizeof(ins));
    ins.hParent = TVI_ROOT;
    ins.hInsertAfter = TVI_LAST;
    ins.item.mask = TVIF_TEXT;
    ins.item.pszText = (LPSTR)"Root";
    HTREEITEM hRoot = (HTREEITEM)SendMessageA(htv, TVM_INSERTITEMA, 0, (LPARAM)&ins);
    CHECK(hRoot != NULL, "TVM_INSERTITEM root");

    /* TVM_GETNEXTITEM(TVGN_CHILD, TVI_ROOT) */
    CHECK((HTREEITEM)SendMessageA(htv, TVM_GETNEXTITEM, TVGN_CHILD, (LPARAM)TVI_ROOT) == hRoot,
          "TVGN_CHILD with TVI_ROOT");

    /* pszText == NULL -> LPSTR_TEXTCALLBACK; I_IMAGECALLBACK state propagation */
    ins.hParent = hRoot;
    ins.item.mask = TVIF_TEXT | TVIF_IMAGE;
    ins.item.pszText = NULL;
    ins.item.iImage = I_IMAGECALLBACK;
    HTREEITEM hCb = (HTREEITEM)SendMessageA(htv, TVM_INSERTITEMA, 0, (LPARAM)&ins);
    CHECK(hCb != NULL, "TVM_INSERTITEM cb child");

    char buf[64] = "";
    TVITEMA tvi;
    memset(&tvi, 0, sizeof(tvi));
    tvi.hItem = hCb;
    tvi.mask = TVIF_TEXT | TVIF_IMAGE;
    tvi.pszText = buf;
    tvi.cchTextMax = sizeof(buf);
    g_tv_disp_calls = 0;
    CHECK(SendMessageA(htv, TVM_GETITEMA, 0, (LPARAM)&tvi), "TVM_GETITEMA cb");
    CHECK(g_tv_disp_calls == 1 && strcmp(buf, "cb_text") == 0, "TVN_GETDISPINFO NULL pszText");
    CHECK((tvi.state & (TVIS_SELECTED | TVIS_STATEIMAGEMASK)) == (TVIS_SELECTED | INDEXTOSTATEIMAGEMASK(2)),
          "TVN_GETDISPINFO state propagation got 0x%x", tvi.state);

    /* TVM_GETITEM always populates state even when TVIF_STATE omitted & across trees */
    memset(&tvi, 0, sizeof(tvi));
    tvi.hItem = hRoot;
    tvi.mask = TVIF_STATE;
    tvi.state = TVIS_FOCUSED;
    tvi.stateMask = TVIS_FOCUSED;
    SendMessageA(htv, TVM_SETITEMA, 0, (LPARAM)&tvi);
    memset(&tvi, 0, sizeof(tvi));
    tvi.hItem = hRoot;
    tvi.mask = TVIF_TEXT;
    tvi.pszText = buf;
    tvi.cchTextMax = sizeof(buf);
    SendMessageA(htv, TVM_GETITEMA, 0, (LPARAM)&tvi);
    CHECK(tvi.state == TVIS_FOCUSED, "TVM_GETITEM always populates state: got 0x%x", tvi.state);

    HWND htv2 = CreateWindowExA(0, WC_TREEVIEWA, "", WS_CHILD, 0, 0, 100, 100, parent, NULL, NULL, NULL);
    memset(&tvi, 0, sizeof(tvi));
    tvi.hItem = hRoot;
    tvi.mask = TVIF_STATE;
    CHECK(SendMessageA(htv2, TVM_GETITEMA, 0, (LPARAM)&tvi) == TRUE && tvi.state == TVIS_FOCUSED,
          "TVM_GETITEM cross-tree");
    tvi.hItem = (HTREEITEM)(ULONG_PTR)0xdeadbeef;
    CHECK(SendMessageA(htv2, TVM_GETITEMA, 0, (LPARAM)&tvi) == FALSE, "TVM_GETITEM rejects invalid ptr");
    DestroyWindow(htv2);

    /* TVM_EXPAND state progression: TVIS_EXPANDEDONCE set AFTER TVN_ITEMEXPANDED */
    SendMessageA(htv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)hRoot);
    g_tv_expanding_cnt = g_tv_expanded_cnt = 0;
    CHECK(SendMessageA(htv, TVM_EXPAND, TVE_EXPAND, (LPARAM)hRoot) == TRUE, "TVM_EXPAND root");
    CHECK(g_tv_expanding_cnt == 1 && g_tv_expanded_cnt == 1, "expand notifications");
    CHECK((g_tv_expanding_state & (TVIS_SELECTED | TVIS_EXPANDED | TVIS_EXPANDEDONCE)) == TVIS_SELECTED,
          "TVN_ITEMEXPANDING state 0x%x", g_tv_expanding_state);
    CHECK((g_tv_expanded_state & (TVIS_SELECTED | TVIS_EXPANDED | TVIS_EXPANDEDONCE)) == (TVIS_SELECTED | TVIS_EXPANDED),
          "TVN_ITEMEXPANDED state 0x%x", g_tv_expanded_state);
    CHECK((SendMessageA(htv, TVM_GETITEMSTATE, (WPARAM)hRoot, 0xFFFF) & TVIS_EXPANDEDONCE) != 0,
          "TVIS_EXPANDEDONCE set after TVN_ITEMEXPANDED");

    /* TVM_EDITLABEL + EM_GETLIMITTEXT == 259 + EN_KILLFOCUS commit & MAX_PATH-1 trim */
    g_tv_edit_during_begin = NULL;
    HWND ed = (HWND)SendMessageA(htv, TVM_EDITLABELA, 0, (LPARAM)hRoot);
    CHECK(IsWindow(ed) && ed == g_tv_edit_during_begin, "TVM_GETEDITCONTROL during TVN_BEGINLABELEDIT");
    GetWindowTextA(ed, buf, sizeof(buf));
    CHECK(strcmp(buf, "altered_in_begin") == 0, "TVN_BEGINLABELEDIT edit text preserved");
    CHECK(SendMessageA(ed, EM_GETLIMITTEXT, 0, 0) == MAX_PATH - 1, "edit limit MAX_PATH-1");
    char big[400];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = 0;
    SetWindowTextA(ed, big);
    SendMessageA(htv, WM_COMMAND, MAKEWPARAM(0, EN_KILLFOCUS), (LPARAM)ed);
    CHECK(!IsWindow(ed), "EN_KILLFOCUS destroys edit");
    memset(&tvi, 0, sizeof(tvi));
    tvi.hItem = hRoot;
    tvi.mask = TVIF_TEXT;
    tvi.pszText = big;
    tvi.cchTextMax = sizeof(big);
    SendMessageA(htv, TVM_GETITEMA, 0, (LPARAM)&tvi);
    CHECK(lstrlenA(big) == MAX_PATH - 1, "edit text clamped to MAX_PATH-1, got %d", lstrlenA(big));

    /* TVS_CHECKBOXES lazy state image list on GWL_STYLE change */
    CHECK(SendMessageA(htv, TVM_GETIMAGELIST, TVSIL_STATE, 0) == 0, "no state IL before TVS_CHECKBOXES");
    SetWindowLongA(htv, GWL_STYLE, GetWindowLongA(htv, GWL_STYLE) | TVS_CHECKBOXES);
    CHECK(SendMessageA(htv, TVM_GETIMAGELIST, TVSIL_STATE, 0) != 0, "state IL created on TVS_CHECKBOXES style");
    CHECK((SendMessageA(htv, TVM_GETITEMSTATE, (WPARAM)hRoot, TVIS_STATEIMAGEMASK)) == INDEXTOSTATEIMAGEMASK(1),
          "items reset to state image 1");

    /* TVM_SORTCHILDREN non-recursive even with wParam=TRUE */
    ins.hParent = hCb;
    ins.item.mask = TVIF_TEXT;
    ins.item.pszText = (LPSTR)"Zebra";
    HTREEITEM hZ = (HTREEITEM)SendMessageA(htv, TVM_INSERTITEMA, 0, (LPARAM)&ins);
    ins.item.pszText = (LPSTR)"Alpha";
    SendMessageA(htv, TVM_INSERTITEMA, 0, (LPARAM)&ins);
    SendMessageA(htv, TVM_SORTCHILDREN, TRUE, (LPARAM)hRoot);
    CHECK((HTREEITEM)SendMessageA(htv, TVM_GETNEXTITEM, TVGN_CHILD, (LPARAM)hCb) == hZ,
          "TVM_SORTCHILDREN must not recurse");

    DestroyWindow(htv);
}

static void test_toolbar(HWND parent)
{
    HWND htb = CreateWindowExA(0, TOOLBARCLASSNAMEA, NULL, WS_CHILD | WS_VISIBLE | CCS_TOP,
                               0, 0, 300, 40, parent, (HMENU)30, NULL, NULL);
    CHECK(htb != NULL, "Toolbar create");
    if (!htb) return;
    SendMessageA(htb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);

    /* BTNS_SEP with iBitmap == 0 becomes 8 */
    TBBUTTON b[2];
    memset(b, 0, sizeof(b));
    b[0].idCommand = 101; b[0].fsState = TBSTATE_ENABLED; b[0].fsStyle = BTNS_BUTTON; b[0].iString = -1;
    b[1].idCommand = 0;   b[1].fsState = TBSTATE_ENABLED; b[1].fsStyle = BTNS_SEP;    b[1].iString = -1; b[1].iBitmap = 0;
    SendMessageA(htb, TB_ADDBUTTONSA, 2, (LPARAM)b);
    TBBUTTON out;
    memset(&out, 0, sizeof(out));
    SendMessageA(htb, TB_GETBUTTON, 1, (LPARAM)&out);
    CHECK(out.iBitmap == 8, "BTNS_SEP 0 iBitmap -> 8, got %d", out.iBitmap);

    /* TB_SETBITMAPSIZE -1 keeps coordinate */
    CHECK(SendMessageA(htb, TB_SETBITMAPSIZE, 0, MAKELONG(14, -1)) == TRUE, "TB_SETBITMAPSIZE (14,-1)");
    LRESULT bsz = SendMessageA(htb, TB_GETBUTTONSIZE, 0, 0);
    CHECK(LOWORD(bsz) == 21 && HIWORD(bsz) == 22, "TB_GETBUTTONSIZE after (14,-1) got %dx%d", LOWORD(bsz), HIWORD(bsz));

    /* TB_SETSTYLE does not alter GWL_STYLE WS_* bits */
    DWORD gw = (DWORD)GetWindowLongA(htb, GWL_STYLE);
    SendMessageA(htb, TB_SETSTYLE, 0, gw | WS_BORDER);
    DWORD ts = (DWORD)SendMessageA(htb, TB_GETSTYLE, 0, 0);
    DWORD gw2 = (DWORD)GetWindowLongA(htb, GWL_STYLE);
    CHECK((ts & WS_BORDER) && !(gw2 & WS_BORDER), "TB_SETSTYLE separate from GWL_STYLE");

    /* WM_NOTIFY CBEN_ENDEDITW -> CBEN_ENDEDITA conversion and idFrom wParam */
    NMCBEENDEDITW cbe;
    memset(&cbe, 0, sizeof(cbe));
    cbe.hdr.hwndFrom = htb;
    cbe.hdr.idFrom = 0x555;
    cbe.hdr.code = CBEN_ENDEDITW;
    lstrcpyW(cbe.szText, L"hello");
    g_tb_notify_cnt = 0; g_tb_notify_wp = 0;
    LRESULT nr = SendMessageW(htb, WM_NOTIFY, 0, (LPARAM)&cbe);
    CHECK(nr == 0x1234 && g_tb_notify_cnt == 1 && g_tb_notify_wp == 0x555, "Toolbar WM_NOTIFY CBEN_ENDEDITW->A conversion");

    /* TB_SAVERESTOREW roundtrip */
    TBSAVEPARAMSW sp = { HKEY_CURRENT_USER, L"Software\\Titania\\Wave1309Test", L"tb" };
    g_tb_save_cnt = g_tb_restore_cnt = 0;
    CHECK(SendMessageW(htb, TB_SAVERESTOREW, TRUE, (LPARAM)&sp) == TRUE && g_tb_save_cnt >= 2, "TB_SAVERESTOREW save");
    CHECK(SendMessageW(htb, TB_SAVERESTOREW, FALSE, (LPARAM)&sp) == TRUE && g_tb_restore_cnt >= 2, "TB_SAVERESTOREW restore");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Titania\\Wave1309Test");

    DestroyWindow(htb);
}

static void test_listview(HWND parent)
{
    HWND hlv = CreateWindowExA(0, WC_LISTVIEWA, "", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_EDITLABELS,
                               0, 0, 240, 160, parent, (HMENU)40, NULL, NULL);
    CHECK(hlv != NULL, "ListView create");
    if (!hlv) return;

    /* Column insert with mask == 0 sets default width 10 */
    LVCOLUMNA col;
    memset(&col, 0, sizeof(col));
    CHECK(SendMessageA(hlv, LVM_INSERTCOLUMNA, 0, (LPARAM)&col) == 0, "LVM_INSERTCOLUMN 0");
    CHECK(SendMessageA(hlv, LVM_GETCOLUMNWIDTH, 0, 0) == 10, "default column width == 10");
    col.mask = LVCF_WIDTH; col.cx = 80;
    CHECK(SendMessageA(hlv, LVM_INSERTCOLUMNA, 1, (LPARAM)&col) == 1, "LVM_INSERTCOLUMN 1");

    /* LVS_EX_CHECKBOXES forces 0x1000 on insert; unsetting does not clear state */
    SendMessageA(hlv, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_CHECKBOXES, LVS_EX_CHECKBOXES);
    LVITEMA it;
    memset(&it, 0, sizeof(it));
    it.mask = LVIF_TEXT | LVIF_STATE | LVIF_INDENT;
    it.iItem = 0;
    it.pszText = (LPSTR)"Row0";
    it.state = 0x2aaa;
    it.stateMask = 0xFFFF;
    it.iIndent = I_INDENTCALLBACK;
    CHECK(SendMessageA(hlv, LVM_INSERTITEMA, 0, (LPARAM)&it) == 0, "LVM_INSERTITEM 0");
    memset(&it, 0, sizeof(it));
    it.mask = LVIF_STATE | LVIF_INDENT;
    it.iItem = 0;
    it.stateMask = 0xFFFF;
    SendMessageA(hlv, LVM_GETITEMA, 0, (LPARAM)&it);
    CHECK(it.state == 0x1aaa && it.iIndent == 3, "checkbox insert state 0x%x indent %d", it.state, it.iIndent);

    SendMessageA(hlv, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_CHECKBOXES, 0);
    CHECK(SendMessageA(hlv, LVM_GETITEMSTATE, 0, 0xFFFF) == 0x1aaa, "unset LVS_EX_CHECKBOXES keeps state");

    /* Subitem LVIF_PARAM rejected; subitem LVIF_STATE preserved; LVM_GETITEM subitem dispinfo */
    memset(&it, 0, sizeof(it));
    it.mask = LVIF_PARAM; it.iItem = 0; it.iSubItem = 1; it.lParam = 99;
    CHECK(SendMessageA(hlv, LVM_SETITEMA, 0, (LPARAM)&it) == FALSE, "subitem LVIF_PARAM fails");
    memset(&it, 0, sizeof(it));
    it.mask = LVIF_STATE; it.iItem = 0; it.iSubItem = 1; it.state = LVIS_DROPHILITED; it.stateMask = LVIS_DROPHILITED;
    CHECK(SendMessageA(hlv, LVM_SETITEMA, 0, (LPARAM)&it) == TRUE, "subitem LVIF_STATE set");
    memset(&it, 0, sizeof(it));
    it.mask = LVIF_STATE; it.iItem = 0; it.iSubItem = 1; it.stateMask = 0xFFFF;
    SendMessageA(hlv, LVM_GETITEMA, 0, (LPARAM)&it);
    CHECK(it.state == LVIS_DROPHILITED, "subitem LVIF_STATE get 0x%x", it.state);

    /* LVM_SETBKCOLOR does not invalidate */
    ValidateRect(hlv, NULL);
    SendMessageA(hlv, LVM_SETBKCOLOR, 0, RGB(10, 20, 30));
    RECT ur = {0};
    CHECK(!GetUpdateRect(hlv, &ur, FALSE), "LVM_SETBKCOLOR does not invalidate");

    /* LVM_SETSELECTIONMARK rejects out-of-range */
    SendMessageA(hlv, LVM_SETSELECTIONMARK, 0, 0);
    SendMessageA(hlv, LVM_SETSELECTIONMARK, 0, 5);
    CHECK(SendMessageA(hlv, LVM_GETSELECTIONMARK, 0, 0) == 0, "LVM_SETSELECTIONMARK ignores out-of-range");

    /* LVM_GETHOTCURSOR non-NULL; LVM_GETNEXTITEM LVNI_BELOW/LVNI_ABOVE with 0-width */
    CHECK(SendMessageA(hlv, LVM_GETHOTCURSOR, 0, 0) != 0, "LVM_GETHOTCURSOR non-NULL");
    memset(&it, 0, sizeof(it));
    it.mask = LVIF_TEXT; it.iItem = 1; it.pszText = (LPSTR)"Row1";
    SendMessageA(hlv, LVM_INSERTITEMA, 0, (LPARAM)&it);
    CHECK(SendMessageA(hlv, LVM_GETNEXTITEM, 0, LVNI_BELOW) == 1, "LVNI_BELOW");
    CHECK(SendMessageA(hlv, LVM_GETNEXTITEM, 1, LVNI_ABOVE) == 0, "LVNI_ABOVE");

    /* LVS_OWNERDATA cannot be toggled via GWL_STYLE */
    DWORD st = (DWORD)GetWindowLongA(hlv, GWL_STYLE);
    SetWindowLongA(hlv, GWL_STYLE, st | LVS_OWNERDATA);
    CHECK(!(GetWindowLongA(hlv, GWL_STYLE) & LVS_OWNERDATA), "LVS_OWNERDATA cannot be enabled post-create");

    /* LVM_SETBKIMAGE deletes old HBITMAP on LVBKIF_SOURCE_NONE */
    HBITMAP hbm = CreateBitmap(16, 16, 1, 1, NULL);
    LVBKIMAGEA bi;
    memset(&bi, 0, sizeof(bi));
    bi.ulFlags = LVBKIF_SOURCE_HBITMAP;
    bi.hbm = hbm;
    SendMessageA(hlv, LVM_SETBKIMAGEA, 0, (LPARAM)&bi);
    bi.ulFlags = LVBKIF_SOURCE_NONE;
    bi.hbm = NULL;
    SendMessageA(hlv, LVM_SETBKIMAGEA, 0, (LPARAM)&bi);
    BITMAP bm_check;
    CHECK(GetObjectA(hbm, sizeof(bm_check), &bm_check) == 0, "LVM_SETBKIMAGE(NONE) deletes old HBITMAP");

    /* Label edit notification order: ENDLABELEDIT -> ITEMCHANGING -> ITEMCHANGED -> SETFOCUS */
    SetFocus(hlv);
    HWND ed = (HWND)SendMessageA(hlv, LVM_EDITLABELA, 0, 0);
    CHECK(IsWindow(ed), "LVM_EDITLABELA");
    if (ed) {
        SetWindowTextA(ed, "Renamed");
        g_lv_end_n = 0;
        SendMessageA(ed, WM_KEYDOWN, VK_RETURN, 0);
        CHECK(g_lv_end_n >= 4 && g_lv_end_order[0] == 1 && g_lv_end_order[1] == 2 &&
              g_lv_end_order[2] == 3 && g_lv_end_order[3] == 4,
              "LV label edit order n=%d [%d,%d,%d,%d]", g_lv_end_n,
              g_lv_end_order[0], g_lv_end_order[1], g_lv_end_order[2], g_lv_end_order[3]);
    }

    DestroyWindow(hlv);
}

static void test_review_hardening(HWND parent)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");

    /* #2: RBN_CHEVRONPUSHED NMREBARCHEVRON x64/x86 layout (uBand, wID, lParam, lParamNM) */
    HWND hrb = CreateWindowExA(0, REBARCLASSNAMEA, "", WS_CHILD | WS_VISIBLE | RBS_BANDBORDERS,
                               0, 0, 120, 40, parent, (HMENU)601, GetModuleHandleA(NULL), NULL);
    CHECK(hrb != NULL, "rebar for chevron");
    if (hrb) {
        REBARBANDINFOA bi;
        memset(&bi, 0, sizeof(bi));
        bi.cbSize = REBARBANDINFOA_V6_SIZE;
        bi.fMask = RBBIM_STYLE | RBBIM_ID | RBBIM_LPARAM | RBBIM_IDEALSIZE | RBBIM_SIZE;
        bi.fStyle = RBBS_USECHEVRON;
        bi.wID = 0x5678;
        bi.lParam = (LPARAM)0x123456;
        bi.cxIdeal = 300;
        bi.cx = 80;
        CHECK(SendMessageA(hrb, RB_INSERTBANDA, 0, (LPARAM)&bi) != 0, "RB_INSERTBANDA chevron");
        g_rb_chev_cnt = 0;
        SendMessageA(hrb, RB_PUSHCHEVRON, 0, (LPARAM)0x7777);
        CHECK(g_rb_chev_cnt == 1 && g_rb_chev_band == 0 && g_rb_chev_wid == 0x5678 &&
              g_rb_chev_lp == (LPARAM)0x123456 && g_rb_chev_lpnm == (LPARAM)0x7777,
              "RBN_CHEVRONPUSHED cnt=%d uBand=%u wID=%#x lp=%#lx lpnm=%#lx",
              g_rb_chev_cnt, g_rb_chev_band, g_rb_chev_wid, (long)g_rb_chev_lp, (long)g_rb_chev_lpnm);
        DestroyWindow(hrb);
    }

    /* #3 (Win11 26100 misc.c:1338): SysIPAddress32 deletes its WM_SETFONT handle on WM_NCDESTROY */
    HFONT hf = CreateFontA(14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, "Arial");
    CHECK(hf != NULL, "CreateFontA");
    HWND hip = CreateWindowExA(0, WC_IPADDRESSA, "", WS_CHILD | WS_VISIBLE,
                               0, 0, 150, 24, parent, (HMENU)602, GetModuleHandleA(NULL), NULL);
    CHECK(hip != NULL, "SysIPAddress32 create");
    if (hip && hf) {
        SendMessageA(hip, WM_SETFONT, (WPARAM)hf, FALSE);
        DestroyWindow(hip);
        LOGFONTA lf;
        memset(&lf, 0, sizeof(lf));
        CHECK(GetObjectA(hf, sizeof(lf), &lf) == 0, "Win11 SysIPAddress32 deletes WM_SETFONT HFONT on WM_NCDESTROY");
    }

    /* #4: TB_SAVERESTORE bad TBSAVEPARAMS pointer + app-supplied TBN_SAVE buffer */
    HWND htb = CreateWindowExA(0, TOOLBARCLASSNAMEA, "", WS_CHILD | WS_VISIBLE,
                               0, 0, 200, 30, parent, (HMENU)603, GetModuleHandleA(NULL), NULL);
    CHECK(htb != NULL, "toolbar for save_restore hardening");
    if (htb) {
        SendMessageA(htb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        TBBUTTON btns[2];
        memset(btns, 0, sizeof(btns));
        btns[0].idCommand = 42; btns[0].fsState = TBSTATE_ENABLED; btns[0].fsStyle = BTNS_BUTTON;
        btns[1].idCommand = 43; btns[1].fsState = TBSTATE_ENABLED; btns[1].fsStyle = BTNS_BUTTON;
        SendMessageA(htb, TB_ADDBUTTONSA, 2, (LPARAM)btns);
        if (noacc) {
            CHECK(SendMessageA(htb, TB_SAVERESTOREA, TRUE, (LPARAM)noacc) == FALSE,
                  "TB_SAVERESTORE bad TBSAVEPARAMS returns FALSE");
            TBSAVEPARAMSA badsp = { HKEY_CURRENT_USER, (LPCSTR)noacc, "Val" };
            CHECK(SendMessageA(htb, TB_SAVERESTOREA, TRUE, (LPARAM)&badsp) == FALSE,
                  "TB_SAVERESTORE bad pszSubKey returns FALSE");
        }
        memset(g_tb_app_buf, 0, sizeof(g_tb_app_buf));
        g_tb_use_app_buf = 1;
        TBSAVEPARAMSA sp = { HKEY_CURRENT_USER, "Software\\TitaniaTest\\Wave1309AppBuf", "Btns" };
        BOOL ok = (BOOL)SendMessageA(htb, TB_SAVERESTOREA, TRUE, (LPARAM)&sp);
        g_tb_use_app_buf = 0;
        CHECK(ok && g_tb_app_buf[0] == 42 && g_tb_app_buf[1] == 43,
              "TB_SAVERESTORE app-supplied buffer ok=%d [0]=%lu [1]=%lu",
              (int)ok, (unsigned long)g_tb_app_buf[0], (unsigned long)g_tb_app_buf[1]);
        RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest\\Wave1309AppBuf");
        DestroyWindow(htb);
    }

    /* #8 (Win11 26100 listview.c:7660,7663): LVM_SETBKIMAGE deletes old bk_hbm before validating new bi->hbm */
    HWND hlv = CreateWindowExA(0, WC_LISTVIEWA, "", WS_CHILD | WS_VISIBLE | LVS_REPORT,
                               0, 0, 200, 100, parent, (HMENU)604, GetModuleHandleA(NULL), NULL);
    CHECK(hlv != NULL, "listview for bkimage");
    if (hlv) {
        HBITMAP hbm = CreateBitmap(16, 16, 1, 1, NULL);
        LVBKIMAGEA bi;
        memset(&bi, 0, sizeof(bi));
        bi.ulFlags = LVBKIF_SOURCE_HBITMAP;
        bi.hbm = hbm;
        SendMessageA(hlv, LVM_SETBKIMAGEA, 0, (LPARAM)&bi);
        BOOL r2 = (BOOL)SendMessageA(hlv, LVM_SETBKIMAGEA, 0, (LPARAM)&bi);
        BITMAP bm_chk;
        CHECK(!r2 && GetObjectA(hbm, sizeof(bm_chk), &bm_chk) == 0,
              "Win11 LVM_SETBKIMAGE deletes old bk_hbm before checking bi->hbm");
        DestroyWindow(hlv);
    }

    /* #10: LoadIconWithScaleDown rejects unprobed bad string pointer */
    HMODULE hcc = GetModuleHandleA("comctl32.dll");
    pLoadIconWithScaleDown_t fn_scale = hcc ? (pLoadIconWithScaleDown_t)GetProcAddress(hcc, MAKEINTRESOURCEA(381)) : NULL;
    if (fn_scale && noacc) {
        HICON hico = (HICON)(uintptr_t)0x1;
        HRESULT hr = fn_scale(NULL, (PCWSTR)noacc, 16, 16, &hico);
        CHECK(hr == E_INVALIDARG && hico == NULL, "LoadIconWithScaleDown bad name hr=%#lx", (unsigned long)hr);
    }

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES | ICC_COOL_CLASSES | ICC_INTERNET_CLASSES | ICC_USEREX_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = parent_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "Wave1309Parent";
    RegisterClassA(&wc);

    HWND parent = CreateWindowExA(0, "Wave1309Parent", "Wave1309", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  0, 0, 500, 400, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "CreateWindowExA parent");
    if (parent) {
        test_misc(parent);
        test_rebar(parent);
        test_treeview(parent);
        test_toolbar(parent);
        test_listview(parent);
        test_review_hardening(parent);
        DestroyWindow(parent);
    }

    if (g_fail) {
        fprintf(stderr, "WAVE_1309 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1309 OK\n");
    return 0;
}
