/* Wave 1093: Wine comctl32 conformance (listview, tooltips, toolbar) against Windows 11 26100 behaviour.
 *  1. Tooltips: TTM_ADDTOOLA takes hwnd/uId whatever cbSize (the A struct is thunked), so TTM_DELTOOLA finds it;
 *     TTM_SETTOOLINFO changes TTF_SUBCLASS without (un)subclassing; TTM_ADJUSTRECT adds TTM_SETMARGIN in v5, v6 ignores it.
 *  2. List view: LVM_GETITEM leaves a subitem's iImage alone without LVS_EX_SUBITEMIMAGES and returns
 *     I_IMAGECALLBACK when the parent does not answer; LVM_GETSUBITEMRECT works for any item index; the first
 *     focus starts the selection mark; header notifications reach an ANSI parent as HDN_*A with ANSI text,
 *     converted in place, only the forwarded codes, none for LVM_SETCOLUMN; HDN_BEGINDRAG is refused without
 *     LVS_EX_HEADERDRAGDROP; the header has HDS_DRAGDROP.
 *  3. Toolbar: TB_SETHOTITEM past the last button does nothing, a negative index clears, a separator may be hot,
 *     a disabled button is announced but not made hot; TB_ADDBITMAP keeps every image of the bitmap and adds one
 *     for wParam 0. */
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

/* ------------------------------------------------------------ 1. tooltips */
static LRESULT CALLBACK plain_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcA(h, m, w, l); }

/* TTM_ADJUSTRECT: v5 adds TTM_SETMARGIN, v6 leaves it out */
static void check_adjust_rect(HWND tt, BOOL v6)
{
    RECT r0 = { 10, 10, 50, 50 }, r1 = r0, s0 = r0, s1 = r0, m = { 100, 100, 100, 100 }, z = { 0, 0, 0, 0 };
    CHECK(SendMessageA(tt, TTM_ADJUSTRECT, TRUE, (LPARAM)&r0));
    CHECK(SendMessageA(tt, TTM_ADJUSTRECT, FALSE, (LPARAM)&s0));
    SendMessageA(tt, TTM_SETMARGIN, 0, (LPARAM)&m);
    CHECK(SendMessageA(tt, TTM_ADJUSTRECT, TRUE, (LPARAM)&r1));
    CHECK(SendMessageA(tt, TTM_ADJUSTRECT, FALSE, (LPARAM)&s1));
    if (!v6) { InflateRect(&r0, 100, 100); InflateRect(&s0, -100, -100); }
    CHECK(EqualRect(&r0, &r1));
    CHECK(EqualRect(&s0, &s1));
    SendMessageA(tt, TTM_SETMARGIN, 0, (LPARAM)&z);
    CHECK(!SendMessageA(tt, TTM_ADJUSTRECT, TRUE, 0));
}

/* a tooltip created under a comctl32 v6 activation context */
static void test_adjust_rect_v6(void)
{
    static const char manifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"Titania.Wave1093\" version=\"1.0.0.0\" processorArchitecture=\"*\" />\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\" />"
        "</dependentAssembly></dependency></assembly>\n";
    char tmpdir[MAX_PATH], mpath[MAX_PATH + 32];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(mpath, sizeof mpath, "%s\\w1093_cc6.manifest", tmpdir);
    HANDLE fh = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);
    if (fh == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(fh, manifest, (DWORD)(sizeof manifest - 1), &wr, NULL);
    CloseHandle(fh);
    ACTCTXA act;
    memset(&act, 0, sizeof act);
    act.cbSize = sizeof act; act.lpSource = mpath;
    HANDLE ctx = CreateActCtxA(&act);
    CHECK(ctx != INVALID_HANDLE_VALUE);
    ULONG_PTR cookie = 0;
    if (ctx != INVALID_HANDLE_VALUE && ActivateActCtx(ctx, &cookie)) {
        HWND tt = CreateWindowExA(WS_EX_TOPMOST, TOOLTIPS_CLASSA, NULL, TTS_NOPREFIX | TTS_ALWAYSTIP, 0, 0, 100, 100, NULL, NULL, NULL, 0);
        CHECK(tt != NULL);
        if (tt) { check_adjust_rect(tt, TRUE); DestroyWindow(tt); }
        DeactivateActCtx(0, cookie);
    }
    if (ctx != INVALID_HANDLE_VALUE) ReleaseActCtx(ctx);
    DeleteFileA(mpath);
}

static void test_tooltips(void)
{
    HWND tt = CreateWindowExA(WS_EX_TOPMOST, TOOLTIPS_CLASSA, NULL, TTS_NOPREFIX | TTS_ALWAYSTIP, 0, 0, 100, 100, NULL, NULL, NULL, 0);
    CHECK(tt != NULL);
    if (!tt) return;
    for (UINT size = 0; size <= sizeof(TTTOOLINFOA) + 1; size++) {
        TTTOOLINFOA ti;
        memset(&ti, 0, sizeof ti);
        ti.cbSize = size; ti.uId = 0x1234abce; ti.lpszText = (char *)"Test"; ti.lParam = 0xdeadbeef;
        CHECK(SendMessageA(tt, TTM_ADDTOOLA, 0, (LPARAM)&ti));
        SendMessageA(tt, TTM_DELTOOLA, 0, (LPARAM)&ti);
        if (SendMessageA(tt, TTM_GETTOOLCOUNT, 0, 0) != 0) { printf("cbSize %u: not deleted\n", size); CHECK(0); break; }
    }
    /* misuse: a W struct larger than any version is refused */
    TTTOOLINFOW tw;
    memset(&tw, 0, sizeof tw);
    tw.cbSize = sizeof tw + 1; tw.uId = 7; tw.lpszText = (WCHAR *)L"x";
    CHECK(!SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&tw));
    CHECK(!SendMessageA(tt, TTM_ADDTOOLA, 0, 0));

    /* TTM_SETTOOLINFO: the flag changes, the window procedure does not */
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = plain_proc; wc.lpszClassName = "w1093_tool";
    RegisterClassA(&wc);
    HWND a = CreateWindowExA(0, "w1093_tool", "", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, 0);
    HWND b = CreateWindowExA(0, "w1093_tool", "", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, 0);
    CHECK(a && b);
    TTTOOLINFOA ti;
    memset(&ti, 0, sizeof ti);
    ti.cbSize = TTTOOLINFOA_V1_SIZE; ti.uFlags = TTF_SUBCLASS; ti.hwnd = a; ti.uId = 1; ti.lpszText = (char *)"a";
    CHECK(SendMessageA(tt, TTM_ADDTOOLA, 0, (LPARAM)&ti));
    CHECK((WNDPROC)GetWindowLongPtrA(a, GWLP_WNDPROC) != plain_proc);
    ti.uFlags = 0;
    SendMessageA(tt, TTM_SETTOOLINFOA, 0, (LPARAM)&ti);
    char buf[80];
    ti.lpszText = buf;   /* TTM_GETTOOLINFO copies the text there */
    CHECK(SendMessageA(tt, TTM_GETTOOLINFOA, 0, (LPARAM)&ti) && !(ti.uFlags & TTF_SUBCLASS));
    CHECK((WNDPROC)GetWindowLongPtrA(a, GWLP_WNDPROC) != plain_proc);   /* still subclassed */
    memset(&ti, 0, sizeof ti);
    ti.cbSize = TTTOOLINFOA_V1_SIZE; ti.hwnd = b; ti.uId = 2; ti.lpszText = (char *)"b";
    CHECK(SendMessageA(tt, TTM_ADDTOOLA, 0, (LPARAM)&ti));
    ti.uFlags = TTF_SUBCLASS;
    SendMessageA(tt, TTM_SETTOOLINFOA, 0, (LPARAM)&ti);
    ti.lpszText = buf;
    CHECK(SendMessageA(tt, TTM_GETTOOLINFOA, 0, (LPARAM)&ti) && (ti.uFlags & TTF_SUBCLASS));
    CHECK((WNDPROC)GetWindowLongPtrA(b, GWLP_WNDPROC) == plain_proc);   /* not subclassed */
    ti.hwnd = a; ti.uId = 1;
    SendMessageA(tt, TTM_DELTOOLA, 0, (LPARAM)&ti);   /* deleting undoes the subclass of the add */
    CHECK((WNDPROC)GetWindowLongPtrA(a, GWLP_WNDPROC) == plain_proc);
    ti.hwnd = b; ti.uId = 2;
    SendMessageA(tt, TTM_DELTOOLA, 0, (LPARAM)&ti);
    CHECK((WNDPROC)GetWindowLongPtrA(b, GWLP_WNDPROC) == plain_proc);
    CHECK(SendMessageA(tt, TTM_GETTOOLCOUNT, 0, 0) == 0);

    check_adjust_rect(tt, FALSE);   /* unmanifested: comctl32 v5 */
    DestroyWindow(a); DestroyWindow(b);
    DestroyWindow(tt);
    test_adjust_rect_v6();
}

/* ------------------------------------------------------------ 2. list view */
static int codes[32], ncodes, text_was_ansi = -1;
static LRESULT CALLBACK lv_parent(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFY) {
        NMHDR *n = (NMHDR *)l;
        if (ncodes < 32) codes[ncodes++] = (int)n->code;
        if ((int)n->code == HDN_ITEMCHANGINGA) {
            NMHEADERA *nh = (NMHEADERA *)l;
            if (nh->pitem && (nh->pitem->mask & HDI_TEXT) && nh->pitem->pszText) text_was_ansi = !strcmp(nh->pitem->pszText, "ab");
        }
        return 0;
    }
    return DefWindowProcA(h, m, w, l);
}

static HWND make_lv(HWND parent, DWORD style)
{
    return CreateWindowExA(0, WC_LISTVIEWA, "", WS_CHILD | WS_VISIBLE | style, 0, 0, 300, 200, parent, (HMENU)1, NULL, 0);
}
static void add_col(HWND lv, int i, int cx)
{
    LVCOLUMNA c;
    memset(&c, 0, sizeof c);
    c.mask = LVCF_WIDTH; c.cx = cx;
    CHECK(SendMessageA(lv, LVM_INSERTCOLUMNA, i, (LPARAM)&c) == i);
}
static void add_item(HWND lv, int i)
{
    LVITEMA it;
    memset(&it, 0, sizeof it);
    it.mask = LVIF_TEXT; it.iItem = i; it.pszText = (char *)"x";
    CHECK(SendMessageA(lv, LVM_INSERTITEMA, 0, (LPARAM)&it) == i);
}

static void test_listview(HWND parent)
{
    /* subitem images */
    HWND lv = make_lv(parent, LVS_REPORT);
    CHECK(lv != NULL);
    if (!lv) return;
    LVITEMA it;
    memset(&it, 0, sizeof it);
    it.mask = LVIF_IMAGE; it.iImage = I_IMAGECALLBACK;
    CHECK(SendMessageA(lv, LVM_INSERTITEMA, 0, (LPARAM)&it) == 0);
    memset(&it, 0, sizeof it);
    it.mask = LVIF_IMAGE; it.iSubItem = 1; it.iImage = 500;
    CHECK(SendMessageA(lv, LVM_GETITEMA, 0, (LPARAM)&it) && it.iImage == 500);
    SendMessageA(lv, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_SUBITEMIMAGES);
    it.iImage = 500;
    CHECK(SendMessageA(lv, LVM_GETITEMA, 0, (LPARAM)&it) && it.iImage == I_IMAGECALLBACK);
    it.iItem = 5;
    CHECK(!SendMessageA(lv, LVM_GETITEMA, 0, (LPARAM)&it));   /* no such item */
    DestroyWindow(lv);

    /* LVM_GETSUBITEMRECT for any item index */
    lv = make_lv(parent, LVS_REPORT);
    RECT r;
    SetRect(&r, LVIR_BOUNDS, 1, -10, -10);
    CHECK(SendMessageA(lv, LVM_GETSUBITEMRECT, -1, (LPARAM)&r) == 1 && r.bottom >= 0);   /* no columns yet */
    add_col(lv, 0, 100); add_col(lv, 1, 150); add_col(lv, 2, 200);
    SetRect(&r, LVIR_BOUNDS, 0, 0, 0);
    CHECK(SendMessageA(lv, LVM_GETSUBITEMRECT, -1, (LPARAM)&r) == 0);   /* the item itself must exist */
    SetRect(&r, LVIR_BOUNDS, 1, 0, 0);
    CHECK(SendMessageA(lv, LVM_GETSUBITEMRECT, -1, (LPARAM)&r) == 1 && r.left == 100 && r.right == 250);
    SetRect(&r, LVIR_BOUNDS, 2, 0, 0);
    CHECK(SendMessageA(lv, LVM_GETSUBITEMRECT, 20, (LPARAM)&r) == 1 && r.left == 250 && r.right == 450);
    RECT r2;
    SetRect(&r, LVIR_BOUNDS, 1, 0, 0); SetRect(&r2, LVIR_BOUNDS, 1, 0, 0);
    CHECK(SendMessageA(lv, LVM_GETSUBITEMRECT, 1, (LPARAM)&r) && SendMessageA(lv, LVM_GETSUBITEMRECT, 2, (LPARAM)&r2));
    CHECK(r.bottom == r2.top && r2.bottom > r2.top);
    CHECK(!SendMessageA(lv, LVM_GETSUBITEMRECT, 0, 0));
    SetRect(&r, LVIR_BOUNDS, 1, 0, 0);
    CHECK(SendMessageA(lv, LVM_GETSUBITEMRECT, 0x7fffffff, (LPARAM)&r) == 1);   /* extreme index: computed, no fault */
    SetRect(&r, LVIR_BOUNDS, 7, 0, 0);
    CHECK(SendMessageA(lv, LVM_GETSUBITEMRECT, (WPARAM)-0x7fffffff, (LPARAM)&r) == 1 && r.left == r.right);   /* no such column */
    SetRect(&r, LVIR_SELECTBOUNDS + 1, 1, 0, 0);
    CHECK(!SendMessageA(lv, LVM_GETSUBITEMRECT, 0, (LPARAM)&r));   /* unknown code */
    DestroyWindow(lv);
    lv = make_lv(parent, LVS_ICON);
    add_item(lv, 0);
    SetRect(&r, LVIR_BOUNDS, 1, 0, 0);
    CHECK(!SendMessageA(lv, LVM_GETSUBITEMRECT, 0, (LPARAM)&r));   /* subitems: report view only */
    SetRect(&r, LVIR_BOUNDS, 0, 0, 0);
    CHECK(SendMessageA(lv, LVM_GETSUBITEMRECT, 0, (LPARAM)&r) && r.right > r.left);   /* the item: every view */
    DestroyWindow(lv);

    /* the first focus starts the selection mark, LVM_SETITEM too */
    lv = make_lv(parent, LVS_REPORT);
    add_col(lv, 0, 100);
    for (int i = 0; i < 3; i++) add_item(lv, i);
    CHECK(SendMessageA(lv, LVM_GETSELECTIONMARK, 0, 0) == -1);
    memset(&it, 0, sizeof it);
    it.mask = LVIF_STATE; it.iItem = 1; it.stateMask = LVIS_FOCUSED; it.state = LVIS_FOCUSED;
    CHECK(SendMessageA(lv, LVM_SETITEMA, 0, (LPARAM)&it));
    CHECK(SendMessageA(lv, LVM_GETSELECTIONMARK, 0, 0) == 1);
    it.iItem = 2;
    CHECK(SendMessageA(lv, LVM_SETITEMA, 0, (LPARAM)&it));
    CHECK(SendMessageA(lv, LVM_GETSELECTIONMARK, 0, 0) == 1);   /* not moved once set */
    CHECK(SendMessageA(lv, LVM_SETSELECTIONMARK, 0, -1) == 1);
    it.iItem = 0;
    CHECK(SendMessageA(lv, LVM_SETITEMA, 0, (LPARAM)&it));
    CHECK(SendMessageA(lv, LVM_GETSELECTIONMARK, 0, 0) == -1);   /* another item had the focus */

    /* header notifications to an ANSI parent */
    HWND hdr = (HWND)SendMessageA(lv, LVM_GETHEADER, 0, 0);
    CHECK(hdr != NULL);
    if (!hdr) { DestroyWindow(lv); return; }
    CHECK(GetWindowLongA(hdr, GWL_STYLE) & HDS_DRAGDROP);
    ncodes = 0;
    LVCOLUMNA col;
    memset(&col, 0, sizeof col);
    col.mask = LVCF_TEXT; col.pszText = (char *)"cd";
    CHECK(SendMessageA(lv, LVM_SETCOLUMNA, 0, (LPARAM)&col));
    CHECK(ncodes == 0);   /* the list view's own column change stays inside */

    WCHAR wtext[] = L"ab";
    HDITEMW hi;
    memset(&hi, 0, sizeof hi);
    hi.mask = HDI_WIDTH | HDI_TEXT; hi.cxy = 100; hi.pszText = wtext;
    NMHEADERW nh;
    memset(&nh, 0, sizeof nh);
    nh.hdr.hwndFrom = hdr; nh.hdr.idFrom = GetWindowLongPtrW(hdr, GWLP_ID); nh.pitem = &hi;
    ncodes = 0;
    nh.hdr.code = HDN_ITEMCHANGINGW;
    CHECK(SendMessageW(lv, WM_NOTIFY, 0, (LPARAM)&nh) == 0);
    CHECK(ncodes == 1 && codes[0] == (int)HDN_ITEMCHANGINGA && text_was_ansi == 1);
    CHECK(nh.hdr.code == HDN_ITEMCHANGINGA && hi.pszText == wtext);   /* converted in place, the text restored */
    static const UINT kept[] = { HDN_ITEMDBLCLICKW, HDN_BEGINTRACKW, HDN_BEGINFILTEREDIT, HDN_ENDFILTEREDIT, HDN_ITEMSTATEICONCLICK, HDN_ITEMKEYDOWN };
    for (unsigned i = 0; i < sizeof kept / sizeof *kept; i++) {
        ncodes = 0; nh.hdr.code = kept[i];
        CHECK(SendMessageW(lv, WM_NOTIFY, 0, (LPARAM)&nh) == 0 && ncodes == 0 && nh.hdr.code == kept[i]);
    }
    ncodes = 0; nh.hdr.code = HDN_TRACKW;
    SendMessageW(lv, WM_NOTIFY, 0, (LPARAM)&nh);
    CHECK(ncodes == 1 && codes[0] == (int)HDN_TRACKA);
    ncodes = 0; nh.hdr.code = HDN_ITEMCLICKW;
    SendMessageW(lv, WM_NOTIFY, 0, (LPARAM)&nh);
    CHECK(ncodes == 2 && codes[0] == (int)LVN_COLUMNCLICK && codes[1] == (int)HDN_ITEMCLICKA);
    ncodes = 0; nh.hdr.code = HDN_BEGINDRAG;
    CHECK(SendMessageW(lv, WM_NOTIFY, 0, (LPARAM)&nh) == 1 && ncodes == 0);
    SendMessageA(lv, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_HEADERDRAGDROP, LVS_EX_HEADERDRAGDROP);
    ncodes = 0; nh.hdr.code = HDN_BEGINDRAG;
    CHECK(SendMessageW(lv, WM_NOTIFY, 0, (LPARAM)&nh) == 0 && ncodes == 1 && codes[0] == (int)HDN_BEGINDRAG);
    ncodes = 0; nh.hdr.hwndFrom = parent; nh.hdr.code = HDN_TRACKW;
    SendMessageW(lv, WM_NOTIFY, 0, (LPARAM)&nh);
    CHECK(ncodes == 0);   /* not from the header: ignored */
    DestroyWindow(lv);
}

/* ------------------------------------------------------------ 3. toolbar */
static int hot_notes, hot_new = -100;
static LRESULT CALLBACK tb_parent(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFY && ((NMHDR *)l)->code == TBN_HOTITEMCHANGE) { hot_notes++; hot_new = ((NMTBHOTITEM *)l)->idNew; return 0; }
    return DefWindowProcA(h, m, w, l);
}

static void test_toolbar(HWND parent)
{
    HWND tb = CreateWindowExA(0, TOOLBARCLASSNAMEA, NULL, WS_CHILD | WS_VISIBLE | TBSTYLE_FLAT, 0, 0, 0, 0, parent, (HMENU)5, NULL, 0);
    CHECK(tb != NULL);
    if (!tb) return;
    SendMessageA(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    TBBUTTON b[5];
    memset(b, 0, sizeof b);
    static const int ids[5] = { 1, 3, 5, 7, 9 };
    for (int i = 0; i < 5; i++) { b[i].idCommand = ids[i]; b[i].fsState = TBSTATE_ENABLED; b[i].iString = -1; }
    b[2].fsStyle = BTNS_SEP;
    b[4].fsState = 0;   /* disabled */
    CHECK(SendMessageA(tb, TB_ADDBUTTONSA, 5, (LPARAM)b));
    CHECK(SendMessageA(tb, TB_SETHOTITEM, 1, 0) == -1);
    CHECK(SendMessageA(tb, TB_SETHOTITEM, 2, 0) == 1 && SendMessageA(tb, TB_GETHOTITEM, 0, 0) == 2);   /* a separator */
    hot_notes = 0;
    CHECK(SendMessageA(tb, TB_SETHOTITEM, 0xbeef, 0) == 2 && SendMessageA(tb, TB_GETHOTITEM, 0, 0) == 2 && !hot_notes);
    CHECK(SendMessageA(tb, TB_SETHOTITEM, -0xbeef, 0) == 2 && SendMessageA(tb, TB_GETHOTITEM, 0, 0) == -1);
    hot_notes = 0;
    CHECK(SendMessageA(tb, TB_SETHOTITEM, 4, 0) == -1 && hot_notes == 1 && hot_new == 9);   /* announced */
    CHECK(SendMessageA(tb, TB_GETHOTITEM, 0, 0) == -1);   /* but not hot */
    CHECK(SendMessageA(tb, TB_SETHOTITEM, 3, 0) == -1);
    hot_notes = 0;
    CHECK(SendMessageA(tb, TB_SETHOTITEM, 3, 0) == 3 && !hot_notes);   /* the same item again */
    DestroyWindow(tb);

    /* TB_ADDBITMAP: every image of the bitmap, wParam only pads; 0 adds one */
    HDC dc = GetDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(dc, 128, 15), bmp2 = CreateCompatibleBitmap(dc, 80, 15);
    ReleaseDC(NULL, dc);
    tb = CreateWindowExA(0, TOOLBARCLASSNAMEA, NULL, WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, parent, (HMENU)5, NULL, 0);
    SendMessageA(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    TBADDBITMAP ab = { NULL, (UINT_PTR)bmp };
    CHECK(SendMessageA(tb, TB_ADDBITMAP, 3, (LPARAM)&ab) == 0);
    HIMAGELIST il = (HIMAGELIST)SendMessageA(tb, TB_GETIMAGELIST, 0, 0);
    CHECK(il && ImageList_GetImageCount(il) == 8);
    TBADDBITMAP ab2 = { NULL, (UINT_PTR)bmp2 };
    CHECK(SendMessageA(tb, TB_ADDBITMAP, 5, (LPARAM)&ab2) == 3);   /* the sum of the wParams */
    CHECK(il && ImageList_GetImageCount(il) == 13);
    DestroyWindow(tb);
    tb = CreateWindowExA(0, TOOLBARCLASSNAMEA, NULL, WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, parent, (HMENU)5, NULL, 0);
    CHECK(SendMessageA(tb, TB_ADDBITMAP, 0, (LPARAM)&ab2) == 0);
    il = (HIMAGELIST)SendMessageA(tb, TB_GETIMAGELIST, 0, 0);
    CHECK(il && ImageList_GetImageCount(il) == 1);
    DestroyWindow(tb);
    tb = CreateWindowExA(0, TOOLBARCLASSNAMEA, NULL, WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, parent, (HMENU)5, NULL, 0);
    CHECK(SendMessageA(tb, TB_ADDBITMAP, 20, (LPARAM)&ab2) == 0);
    il = (HIMAGELIST)SendMessageA(tb, TB_GETIMAGELIST, 0, 0);
    CHECK(il && ImageList_GetImageCount(il) == 20);
    CHECK(SendMessageA(tb, TB_ADDBITMAP, 1, 0) == -1);
    DestroyWindow(tb);
    DeleteObject(bmp); DeleteObject(bmp2);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_WIN95_CLASSES | ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = lv_parent; wc.lpszClassName = "w1093_lvp";
    RegisterClassA(&wc);
    wc.lpfnWndProc = tb_parent; wc.lpszClassName = "w1093_tbp";
    RegisterClassA(&wc);
    HWND lvp = CreateWindowExA(0, "w1093_lvp", "", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, NULL, NULL, NULL, 0);
    HWND tbp = CreateWindowExA(0, "w1093_tbp", "", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, NULL, NULL, NULL, 0);
    CHECK(lvp && tbp);
    if (!lvp || !tbp) return 1;
    test_tooltips();
    test_listview(lvp);
    test_toolbar(tbp);
    DestroyWindow(lvp); DestroyWindow(tbp);
    if (fails) { printf("WAVE_1093 FAILED %d\n", fails); return 1; }
    printf("WAVE_1093 OK\n");
    return 0;
}
