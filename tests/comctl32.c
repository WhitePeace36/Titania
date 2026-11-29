/* comctl32: control class registration, subclass chains, image lists, ordinal exports, the list view and header, the tree view. */
#define UNICODE
#define _UNICODE
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <commctrl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static char order[8]; static int norder;
static LRESULT CALLBACK base_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 1) { order[norder++] = 'B'; return 100 + (LRESULT)w; }
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK sub1(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    if (m == WM_USER + 1) { order[norder++] = '1'; if (id != 1 || ref != 11) return -1; return DefSubclassProc(h, m, w + 1, l); }
    return DefSubclassProc(h, m, w, l);
}
static LRESULT CALLBACK sub2(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    if (m == WM_USER + 1) { order[norder++] = '2'; if (id != 2 || ref != 22) return -1; return DefSubclassProc(h, m, w + 10, l); }
    return DefSubclassProc(h, m, w, l);
}

/* ------------------------------------------------------------------ list view */

typedef struct { int code, item, sub; UINT newst, oldst, changed; LPARAM lp; WORD vk; } note;
static note notes[512]; static int nnotes;
static int refuse_changing, quiet_delete_all, cd_mode, cd_items, ansi_parent;
static HWND lvparent;
static LRESULT CALLBACK lvparent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFYFORMAT && l == NF_QUERY) return ansi_parent ? NFR_ANSI : NFR_UNICODE;
    if (m != WM_NOTIFY) return DefWindowProcW(h, m, w, l);
    NMHDR *nm = (NMHDR *)l;
    int code = (int)nm->code;
    if (nnotes < 512) {
        note *n = &notes[nnotes++];
        memset(n, 0, sizeof *n); n->code = code;
        if (code == LVN_ITEMCHANGING || code == LVN_ITEMCHANGED || code == LVN_INSERTITEM || code == LVN_DELETEITEM || code == LVN_COLUMNCLICK || code == LVN_BEGINDRAG) {
            NMLISTVIEW *lv = (NMLISTVIEW *)l;
            n->item = lv->iItem; n->sub = lv->iSubItem; n->newst = lv->uNewState; n->oldst = lv->uOldState; n->changed = lv->uChanged; n->lp = lv->lParam;
        } else if (code == NM_CLICK || code == NM_DBLCLK || code == NM_RCLICK || code == LVN_ITEMACTIVATE) {
            NMITEMACTIVATE *ia = (NMITEMACTIVATE *)l; n->item = ia->iItem; n->sub = ia->iSubItem;
        } else if (code == LVN_KEYDOWN) n->vk = ((NMLVKEYDOWN *)l)->wVKey;
    }
    switch (code) {
    case LVN_ITEMCHANGING: return refuse_changing;
    case LVN_DELETEALLITEMS: return quiet_delete_all;
    case LVN_GETDISPINFOW: {
        NMLVDISPINFOW *di = (NMLVDISPINFOW *)l;
        if (di->item.mask & LVIF_TEXT) swprintf(di->item.pszText, di->item.cchTextMax, L"%ls%d", di->item.iSubItem ? L"sub" : L"item", di->item.iItem);
        if (di->item.mask & LVIF_IMAGE) di->item.iImage = di->item.iItem % 3;
        return 0;
    }
    case LVN_GETDISPINFOA: {
        NMLVDISPINFOA *di = (NMLVDISPINFOA *)l;
        if (di->item.mask & LVIF_TEXT) snprintf(di->item.pszText, di->item.cchTextMax, "ansi%d", di->item.iItem);
        return 0;
    }
    case NM_CUSTOMDRAW: {
        NMLVCUSTOMDRAW *cd = (NMLVCUSTOMDRAW *)l;
        if (!cd_mode) return CDRF_DODEFAULT;
        if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
        if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
            cd_items++;
            if (cd->nmcd.dwItemSpec == 0) { cd->clrTextBk = RGB(1, 2, 3); cd->clrText = RGB(250, 0, 0); }
            return CDRF_NEWFONT;
        }
        return CDRF_DODEFAULT;
    }
    }
    return 0;
}
static int find_note(int code, int from) { for (int i = from; i < nnotes; i++) if (notes[i].code == code) return i; return -1; }
static int count_notes(int code) { int n = 0; for (int i = 0; i < nnotes; i++) if (notes[i].code == code) n++; return n; }
static HWND make_lv(DWORD style)
{
    return CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | style, 0, 0, 300, 200, lvparent, (HMENU)5, NULL, NULL);
}
static int insert(HWND lv, int at, const WCHAR *text, LPARAM lp)
{
    LVITEMW it = { LVIF_TEXT | LVIF_PARAM }; it.iItem = at; it.pszText = (WCHAR *)text; it.lParam = lp;
    return ListView_InsertItem(lv, &it);
}
static const WCHAR *text_of(HWND lv, int i, int sub) { static WCHAR b[64]; b[0] = 0; ListView_GetItemText(lv, i, sub, b, 64); return b; }
static int CALLBACK by_param(LPARAM a, LPARAM b, LPARAM data) { return data ? (int)(b - a) : (int)(a - b); }
static HWND sort_lv;
static int CALLBACK by_text_desc(LPARAM a, LPARAM b, LPARAM data)   /* LVM_SORTITEMSEX: indices of the unsorted list */
{
    (void)data;
    WCHAR x[32], y[32];
    ListView_GetItemText(sort_lv, (int)a, 0, x, 32); ListView_GetItemText(sort_lv, (int)b, 0, y, 32);
    return -lstrcmpiW(x, y);
}
static COLORREF pixel_of(HWND h, int x, int y) { HDC dc = GetDC(h); COLORREF c = GetPixel(dc, x, y); ReleaseDC(h, dc); return c; }
static void set_key(int vk, int down) { BYTE ks[256]; GetKeyboardState(ks); ks[vk] = down ? 0x80 : 0; SetKeyboardState(ks); }

static void test_listview_report(void)
{
    HWND lv = make_lv(LVS_REPORT | LVS_SHOWSELALWAYS);
    CHECK(lv != NULL);
    /* columns, and the header that shows them */
    LVCOLUMNW col = { LVCF_TEXT | LVCF_WIDTH | LVCF_FMT };
    col.pszText = L"Name"; col.cx = 100; col.fmt = LVCFMT_LEFT;
    CHECK(ListView_InsertColumn(lv, 0, &col) == 0);
    col.pszText = L"Size"; col.cx = 60; col.fmt = LVCFMT_RIGHT;
    CHECK(ListView_InsertColumn(lv, 1, &col) == 1);
    col.pszText = L"Extra"; col.cx = 50;
    CHECK(ListView_InsertColumn(lv, 99, &col) == 2);   /* past the end: appended */
    WCHAR buf[64];
    LVCOLUMNW get = { LVCF_TEXT | LVCF_WIDTH | LVCF_FMT }; get.pszText = buf; get.cchTextMax = 64;
    CHECK(ListView_GetColumn(lv, 1, &get) && !wcscmp(buf, L"Size") && get.cx == 60 && (get.fmt & LVCFMT_JUSTIFYMASK) == LVCFMT_RIGHT);
    CHECK(!ListView_GetColumn(lv, 7, &get));
    CHECK(ListView_DeleteColumn(lv, 2) && !ListView_DeleteColumn(lv, 2));
    HWND hdr = ListView_GetHeader(lv);
    CHECK(hdr != NULL && Header_GetItemCount(hdr) == 2);
    HDITEMW hi = { HDI_TEXT | HDI_WIDTH }; hi.pszText = buf; hi.cchTextMax = 64;
    CHECK(Header_GetItem(hdr, 0, &hi) && !wcscmp(buf, L"Name") && hi.cxy == 100);
    CHECK(ListView_SetColumnWidth(lv, 0, 120) && ListView_GetColumnWidth(lv, 0) == 120);
    CHECK(Header_GetItem(hdr, 0, &hi) && hi.cxy == 120);
    col.mask = LVCF_TEXT; col.pszText = L"Title";
    CHECK(ListView_SetColumn(lv, 0, &col) && Header_GetItem(hdr, 0, &hi) && !wcscmp(buf, L"Title"));
    CHECK(!ListView_SetColumnWidth(lv, 5, 10));

    /* items */
    nnotes = 0;
    CHECK(insert(lv, 0, L"beta", 2) == 0);
    CHECK(insert(lv, 0, L"alpha", 1) == 0);
    CHECK(insert(lv, 99, L"gamma", 3) == 2);
    CHECK(ListView_GetItemCount(lv) == 3 && count_notes(LVN_INSERTITEM) == 3 && notes[find_note(LVN_INSERTITEM, 0)].item == 0);
    LVITEMW bad = { LVIF_TEXT }; bad.iSubItem = 1; bad.pszText = L"x";
    CHECK(ListView_InsertItem(lv, &bad) == -1);   /* subitems are set, not inserted */
    ListView_SetItemText(lv, 1, 1, L"20");
    CHECK(!wcscmp(text_of(lv, 0, 0), L"alpha") && !wcscmp(text_of(lv, 1, 1), L"20") && !wcscmp(text_of(lv, 2, 1), L""));
    LVITEMW it = { LVIF_TEXT | LVIF_PARAM }; it.iItem = 2; it.pszText = buf; it.cchTextMax = 3;
    CHECK(ListView_GetItem(lv, &it) && !wcscmp(buf, L"ga") && it.lParam == 3);   /* truncated to the buffer */
    it.iItem = 9;
    CHECK(!ListView_GetItem(lv, &it));
    it.iItem = 0; it.iSubItem = 5;
    CHECK(!ListView_GetItem(lv, &it));   /* no such column */
    LVITEMW cb = { LVIF_TEXT }; cb.iItem = 3; cb.pszText = LPSTR_TEXTCALLBACKW;
    CHECK(ListView_InsertItem(lv, &cb) == 3 && !wcscmp(text_of(lv, 3, 0), L"item3"));   /* asked from the parent */
    CHECK(ListView_DeleteItem(lv, 3));
    /* the ANSI messages */
    LVITEMA ia = { LVIF_TEXT }; ia.iItem = 3; ia.pszText = "delta";
    CHECK(SendMessageA(lv, LVM_INSERTITEMA, 0, (LPARAM)&ia) == 3);
    char abuf[16]; LVITEMA ga = { 0 }; ga.pszText = abuf; ga.cchTextMax = 16;
    CHECK(SendMessageA(lv, LVM_GETITEMTEXTA, 3, (LPARAM)&ga) == 5 && !strcmp(abuf, "delta"));
    CHECK(ListView_DeleteItem(lv, 3) && !ListView_DeleteItem(lv, 3));

    /* state: LVN_ITEMCHANGING / LVN_ITEMCHANGED, selection, focus */
    nnotes = 0;
    ListView_SetItemState(lv, 1, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    int i = find_note(LVN_ITEMCHANGING, 0);
    CHECK(i >= 0 && notes[i].item == 1 && notes[i].newst == (LVIS_SELECTED | LVIS_FOCUSED) && notes[i].oldst == 0 && notes[i].changed == LVIF_STATE && notes[i].lp == 2);
    CHECK(find_note(LVN_ITEMCHANGED, i) > i);
    CHECK(ListView_GetItemState(lv, 1, LVIS_SELECTED | LVIS_FOCUSED) == (LVIS_SELECTED | LVIS_FOCUSED));
    CHECK(ListView_GetSelectedCount(lv) == 1 && ListView_GetNextItem(lv, -1, LVNI_SELECTED) == 1 && ListView_GetNextItem(lv, -1, LVNI_FOCUSED) == 1);
    CHECK(ListView_GetNextItem(lv, 1, LVNI_SELECTED) == -1 && ListView_GetNextItem(lv, 0, LVNI_ALL) == 1);
    ListView_SetItemState(lv, 2, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    CHECK(ListView_GetSelectedCount(lv) == 2 && ListView_GetNextItem(lv, -1, LVNI_FOCUSED) == 2);   /* one focus */
    refuse_changing = 1;
    ListView_SetItemState(lv, 0, LVIS_SELECTED, LVIS_SELECTED);
    CHECK(!ListView_GetItemState(lv, 0, LVIS_SELECTED));   /* the parent said no */
    refuse_changing = 0;
    ListView_SetItemState(lv, -1, 0, LVIS_SELECTED);
    CHECK(ListView_GetSelectedCount(lv) == 0);
    CHECK(!SendMessageW(lv, LVM_SETITEMSTATE, 9, (LPARAM)&it));

    /* find */
    LVFINDINFOW fi = { LVFI_STRING }; fi.psz = L"ALPHA";
    CHECK(ListView_FindItem(lv, -1, &fi) == 0);
    fi.flags = LVFI_PARTIAL | LVFI_STRING; fi.psz = L"gam";
    CHECK(ListView_FindItem(lv, -1, &fi) == 2);
    fi.flags = LVFI_PARAM; fi.lParam = 2;
    CHECK(ListView_FindItem(lv, -1, &fi) == 1);
    fi.flags = LVFI_STRING; fi.psz = L"alpha";
    CHECK(ListView_FindItem(lv, 0, &fi) == -1 && (fi.flags = LVFI_STRING | LVFI_WRAP, ListView_FindItem(lv, 0, &fi) == 0));
    fi.flags = LVFI_STRING; fi.psz = L"zzz";
    CHECK(ListView_FindItem(lv, -1, &fi) == -1);

    /* sorting: the items keep their state */
    ListView_SetItemState(lv, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);   /* alpha */
    CHECK(ListView_SortItems(lv, by_param, 1));   /* descending by lParam */
    CHECK(!wcscmp(text_of(lv, 0, 0), L"gamma") && !wcscmp(text_of(lv, 2, 0), L"alpha") && !wcscmp(text_of(lv, 1, 1), L"20"));
    CHECK(ListView_GetNextItem(lv, -1, LVNI_SELECTED) == 2 && ListView_GetNextItem(lv, -1, LVNI_FOCUSED) == 2);
    sort_lv = lv;
    CHECK(ListView_SortItemsEx(lv, by_text_desc, 0));
    CHECK(!wcscmp(text_of(lv, 0, 0), L"gamma") && !wcscmp(text_of(lv, 1, 0), L"beta") && !wcscmp(text_of(lv, 2, 0), L"alpha"));
    CHECK(ListView_SortItems(lv, by_param, 0) && !wcscmp(text_of(lv, 0, 0), L"alpha"));
    CHECK(!ListView_SortItems(lv, NULL, 0));

    /* geometry and hit-testing */
    RECT hr; GetWindowRect(hdr, &hr);
    int hh = hr.bottom - hr.top;
    RECT r0 = { LVIR_BOUNDS }, r1 = { LVIR_BOUNDS }, lab = { LVIR_LABEL }, sr;
    CHECK(hh > 0 && ListView_GetItemRect(lv, 0, &r0, LVIR_BOUNDS) && r0.top == hh && r0.left == 0 && r0.right == 180);
    CHECK(ListView_GetItemRect(lv, 1, &r1, LVIR_BOUNDS) && r1.top == r0.bottom && r1.bottom - r1.top == r0.bottom - r0.top);
    CHECK(ListView_GetItemRect(lv, 0, &lab, LVIR_LABEL) && lab.right == 120);
    CHECK(ListView_GetSubItemRect(lv, 0, 1, LVIR_BOUNDS, &sr) && sr.left == 120 && sr.right == 180 && sr.top == r0.top);
    CHECK(!ListView_GetItemRect(lv, 7, &r0, LVIR_BOUNDS));
    CHECK(!ListView_GetSubItemRect(lv, 0, 4, LVIR_BOUNDS, &sr));
    LVHITTESTINFO ht = { { 10, (r1.top + r1.bottom) / 2 } };
    CHECK(ListView_HitTest(lv, &ht) == 1 && (ht.flags & LVHT_ONITEMLABEL) && ht.iItem == 1);
    ht.pt.x = 150;
    CHECK(ListView_SubItemHitTest(lv, &ht) == 1 && ht.iSubItem == 1);
    ht.pt.y = 190;
    CHECK(ListView_HitTest(lv, &ht) == -1 && ht.flags == LVHT_NOWHERE);
    ht.pt.y = 2;
    CHECK(ListView_HitTest(lv, &ht) == -1 && (ht.flags & LVHT_ABOVE));
    CHECK(ListView_GetCountPerPage(lv) == (200 - hh) / (r0.bottom - r0.top));
    POINT org;
    CHECK(!ListView_GetOrigin(lv, &org));   /* not in report view */
    CHECK(ListView_GetStringWidth(lv, L"abc") > 0 && ListView_GetStringWidth(lv, L"") == 0);
    /* column order */
    int order[2] = { 1, 0 }, got[2] = { 0 };
    CHECK(ListView_SetColumnOrderArray(lv, 2, order) && ListView_GetColumnOrderArray(lv, 2, got) && got[0] == 1 && got[1] == 0);
    CHECK(ListView_GetSubItemRect(lv, 0, 1, LVIR_BOUNDS, &sr) && sr.left == 0);
    order[0] = 0; order[1] = 0;
    CHECK(!ListView_SetColumnOrderArray(lv, 2, order));   /* not a permutation */
    order[0] = 0; order[1] = 1; ListView_SetColumnOrderArray(lv, 2, order);

    /* the header: a click is LVN_COLUMNCLICK, dragging a divider resizes the column */
    nnotes = 0;
    SendMessageW(hdr, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(150, 5));
    SendMessageW(hdr, WM_LBUTTONUP, 0, MAKELPARAM(150, 5));
    i = find_note(LVN_COLUMNCLICK, 0);
    CHECK(i >= 0 && notes[i].sub == 1 && notes[i].item == -1);
    SendMessageW(hdr, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(120, 5));
    SendMessageW(hdr, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(150, 5));
    SendMessageW(hdr, WM_LBUTTONUP, 0, MAKELPARAM(150, 5));
    CHECK(ListView_GetColumnWidth(lv, 0) == 150);
    HDHITTESTINFO hht = { { 30, 5 } };
    CHECK(SendMessageW(hdr, HDM_HITTEST, 0, (LPARAM)&hht) == 0 && hht.flags == HHT_ONHEADER);
    hht.pt.x = 1000;
    CHECK(SendMessageW(hdr, HDM_HITTEST, 0, (LPARAM)&hht) == -1 && (hht.flags & HHT_TORIGHT));
    RECT ir; CHECK(Header_GetItemRect(hdr, 1, &ir) && ir.left == 150 && ir.right == 210 && !Header_GetItemRect(hdr, 5, &ir));
    hi.mask = HDI_FORMAT; hi.fmt = HDF_STRING | HDF_SORTUP;
    CHECK(Header_SetItem(hdr, 1, &hi) && (hi.fmt = 0, Header_GetItem(hdr, 1, &hi)) && (hi.fmt & HDF_SORTUP));
    CHECK(!Header_SetItem(hdr, 9, &hi));
    RECT pr = { 0, 0, 200, 100 }; WINDOWPOS wp; HDLAYOUT hl = { &pr, &wp };
    CHECK(Header_Layout(hdr, &hl) && wp.cx == 200 && wp.cy == hh && pr.top == hh);
    CHECK(ListView_SetColumnWidth(lv, 1, LVSCW_AUTOSIZE) && ListView_GetColumnWidth(lv, 1) > 0 && ListView_GetColumnWidth(lv, 1) < 60);

    /* painting: the selection, custom draw colours */
    SetFocus(lv);
    ListView_SetItemState(lv, -1, 0, LVIS_SELECTED);
    ListView_SetItemState(lv, 1, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    UpdateWindow(lv); UpdateWindow(hdr);
    ListView_GetItemRect(lv, 1, &lab, LVIR_LABEL);
    CHECK(pixel_of(lv, lab.left + 1, (lab.top + lab.bottom) / 2) == GetSysColor(COLOR_HIGHLIGHT));
    ListView_GetItemRect(lv, 0, &lab, LVIR_LABEL);
    CHECK(pixel_of(lv, lab.right - 3, (lab.top + lab.bottom) / 2) == GetSysColor(COLOR_WINDOW));
    cd_mode = 1; cd_items = 0;
    InvalidateRect(lv, NULL, TRUE); UpdateWindow(lv);
    CHECK(cd_items == 3);
    CHECK(pixel_of(lv, lab.right - 3, (lab.top + lab.bottom) / 2) == RGB(1, 2, 3));
    cd_mode = 0;

    /* the keyboard */
    nnotes = 0;
    SendMessageW(lv, WM_KEYDOWN, VK_DOWN, 0);
    CHECK(ListView_GetNextItem(lv, -1, LVNI_SELECTED) == 2 && ListView_GetSelectedCount(lv) == 1);
    i = find_note(LVN_KEYDOWN, 0); CHECK(i >= 0 && notes[i].vk == VK_DOWN);
    SendMessageW(lv, WM_KEYDOWN, VK_HOME, 0);
    CHECK(ListView_GetNextItem(lv, -1, LVNI_FOCUSED) == 0 && ListView_GetSelectedCount(lv) == 1);
    set_key(VK_SHIFT, 1);
    SendMessageW(lv, WM_KEYDOWN, VK_END, 0);
    set_key(VK_SHIFT, 0);
    CHECK(ListView_GetSelectedCount(lv) == 3);   /* Shift extends from the mark */
    SendMessageW(lv, WM_KEYDOWN, VK_UP, 0);
    CHECK(ListView_GetSelectedCount(lv) == 1 && ListView_GetNextItem(lv, -1, LVNI_SELECTED) == 1);
    set_key(VK_CONTROL, 1);
    SendMessageW(lv, WM_KEYDOWN, 'A', 0);
    set_key(VK_CONTROL, 0);
    CHECK(ListView_GetSelectedCount(lv) == 3);
    SendMessageW(lv, WM_CHAR, 'g', 0);   /* type-ahead */
    CHECK(ListView_GetNextItem(lv, -1, LVNI_FOCUSED) == 2 && ListView_GetSelectedCount(lv) == 1);
    CHECK(SendMessageW(lv, WM_GETDLGCODE, 0, 0) == (DLGC_WANTARROWS | DLGC_WANTCHARS));

    /* the mouse */
    nnotes = 0;
    ListView_GetItemRect(lv, 0, &r0, LVIR_BOUNDS);
    SendMessageW(lv, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(20, r0.top + 3));
    SendMessageW(lv, WM_LBUTTONUP, 0, MAKELPARAM(20, r0.top + 3));
    CHECK(ListView_GetNextItem(lv, -1, LVNI_SELECTED) == 0 && ListView_GetSelectedCount(lv) == 1);
    i = find_note(NM_CLICK, 0); CHECK(i >= 0 && notes[i].item == 0);
    SendMessageW(lv, WM_LBUTTONDBLCLK, MK_LBUTTON, MAKELPARAM(20, r0.top + 3));
    CHECK(find_note(NM_DBLCLK, 0) >= 0 && find_note(LVN_ITEMACTIVATE, 0) >= 0 && notes[find_note(LVN_ITEMACTIVATE, 0)].item == 0);
    set_key(VK_CONTROL, 1);
    SendMessageW(lv, WM_LBUTTONDOWN, MK_LBUTTON | MK_CONTROL, MAKELPARAM(20, r0.bottom + 3));
    SendMessageW(lv, WM_LBUTTONUP, 0, MAKELPARAM(20, r0.bottom + 3));
    set_key(VK_CONTROL, 0);
    CHECK(ListView_GetSelectedCount(lv) == 2);   /* Ctrl adds */
    SendMessageW(lv, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(20, 190));
    SendMessageW(lv, WM_LBUTTONUP, 0, MAKELPARAM(20, 190));
    CHECK(ListView_GetSelectedCount(lv) == 0);   /* a click on nothing clears */
    /* dragging an item starts LVN_BEGINDRAG */
    nnotes = 0;
    SendMessageW(lv, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(20, r0.top + 3));
    SendMessageW(lv, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(40, r0.top + 20));
    SendMessageW(lv, WM_LBUTTONUP, 0, MAKELPARAM(40, r0.top + 20));
    i = find_note(LVN_BEGINDRAG, 0); CHECK(i >= 0 && notes[i].item == 0 && find_note(NM_CLICK, 0) < 0);

    /* colours */
    CHECK(ListView_SetBkColor(lv, RGB(9, 9, 9)) && ListView_GetBkColor(lv) == RGB(9, 9, 9));
    CHECK(ListView_SetTextColor(lv, RGB(1, 1, 1)) && ListView_GetTextColor(lv) == RGB(1, 1, 1));
    CHECK(ListView_SetTextBkColor(lv, CLR_NONE) && ListView_GetTextBkColor(lv) == CLR_NONE);
    /* image lists */
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32, 1, 1);
    CHECK(ListView_SetImageList(lv, il, LVSIL_SMALL) == NULL && ListView_GetImageList(lv, LVSIL_SMALL) == il);
    CHECK(ListView_SetImageList(lv, NULL, LVSIL_SMALL) == il);
    ImageList_Destroy(il);

    /* deleting */
    nnotes = 0;
    CHECK(ListView_DeleteItem(lv, 0) && ListView_GetItemCount(lv) == 2);
    i = find_note(LVN_DELETEITEM, 0); CHECK(i >= 0 && notes[i].item == 0 && notes[i].lp == 1);
    nnotes = 0;
    CHECK(ListView_DeleteAllItems(lv) && ListView_GetItemCount(lv) == 0);
    CHECK(count_notes(LVN_DELETEALLITEMS) == 1 && count_notes(LVN_DELETEITEM) == 2);
    insert(lv, 0, L"one", 1); insert(lv, 1, L"two", 2);
    quiet_delete_all = 1; nnotes = 0;
    CHECK(ListView_DeleteAllItems(lv) && count_notes(LVN_DELETEITEM) == 0);   /* TRUE: no per-item notifications */
    quiet_delete_all = 0;
    DestroyWindow(lv);
}

static void test_listview_more(void)
{
    /* scrolling a long list */
    HWND lv = make_lv(LVS_REPORT | LVS_NOCOLUMNHEADER);
    LVCOLUMNW col = { LVCF_WIDTH }; col.cx = 200;
    ListView_InsertColumn(lv, 0, &col);
    for (int k = 0; k < 100; k++) { WCHAR t[16]; swprintf(t, 16, L"row %d", k); insert(lv, k, t, k); }
    CHECK(ListView_GetTopIndex(lv) == 0 && (GetWindowLongW(lv, GWL_STYLE) & WS_VSCROLL));
    CHECK(ListView_EnsureVisible(lv, 50, FALSE) && ListView_IsItemVisible(lv, 50) && !ListView_IsItemVisible(lv, 0));
    int top = ListView_GetTopIndex(lv);
    CHECK(top > 0 && GetScrollPos(lv, SB_VERT) == top);
    SendMessageW(lv, WM_VSCROLL, SB_LINEDOWN, 0);
    CHECK(ListView_GetTopIndex(lv) == top + 1);
    RECT r = { LVIR_BOUNDS }; ListView_GetItemRect(lv, 0, &r, LVIR_BOUNDS);
    CHECK(ListView_Scroll(lv, 0, 2 * (r.bottom - r.top)) && ListView_GetTopIndex(lv) == top + 3);
    SendMessageW(lv, WM_VSCROLL, SB_TOP, 0);
    CHECK(ListView_GetTopIndex(lv) == 0);
    CHECK(!ListView_EnsureVisible(lv, 500, FALSE));
    /* check boxes */
    CHECK(ListView_SetExtendedListViewStyle(lv, LVS_EX_CHECKBOXES) == 0 && ListView_GetExtendedListViewStyle(lv) == LVS_EX_CHECKBOXES);
    CHECK(ListView_GetCheckState(lv, 3) == 0);
    ListView_SetCheckState(lv, 3, TRUE);
    CHECK(ListView_GetCheckState(lv, 3) == 1);
    ListView_GetItemRect(lv, 1, &r, LVIR_BOUNDS);
    SendMessageW(lv, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r.left + 5, (r.top + r.bottom) / 2));   /* on the box */
    SendMessageW(lv, WM_LBUTTONUP, 0, MAKELPARAM(r.left + 5, (r.top + r.bottom) / 2));
    CHECK(ListView_GetCheckState(lv, 1) == 1);
    ListView_SetItemState(lv, 1, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    SendMessageW(lv, WM_KEYDOWN, VK_SPACE, 0);
    CHECK(ListView_GetCheckState(lv, 1) == 0);
    CHECK(ListView_GetCheckState(lv, 500) == (UINT)-1 || ListView_GetCheckState(lv, 500) == 0);
    DestroyWindow(lv);

    /* single selection */
    lv = make_lv(LVS_REPORT | LVS_SINGLESEL);
    insert(lv, 0, L"a", 0); insert(lv, 1, L"b", 0);
    ListView_SetItemState(lv, 0, LVIS_SELECTED, LVIS_SELECTED);
    ListView_SetItemState(lv, 1, LVIS_SELECTED, LVIS_SELECTED);
    CHECK(ListView_GetSelectedCount(lv) == 1 && ListView_GetNextItem(lv, -1, LVNI_SELECTED) == 1);
    DestroyWindow(lv);

    /* sorted insertion */
    lv = make_lv(LVS_REPORT | LVS_SORTASCENDING);
    insert(lv, 0, L"m", 0); insert(lv, 0, L"z", 0); insert(lv, 0, L"a", 0);
    CHECK(!wcscmp(text_of(lv, 0, 0), L"a") && !wcscmp(text_of(lv, 1, 0), L"m") && !wcscmp(text_of(lv, 2, 0), L"z"));
    DestroyWindow(lv);

    /* owner data: the parent has the items, the control their state */
    lv = make_lv(LVS_REPORT | LVS_OWNERDATA);
    col.mask = LVCF_WIDTH; col.cx = 100; ListView_InsertColumn(lv, 0, &col); ListView_InsertColumn(lv, 1, &col);
    CHECK(ListView_SetItemCountEx(lv, 1000, 0) && ListView_GetItemCount(lv) == 1000);
    CHECK(!wcscmp(text_of(lv, 500, 0), L"item500") && !wcscmp(text_of(lv, 7, 1), L"sub7"));
    LVITEMW it = { LVIF_IMAGE }; it.iItem = 4;
    CHECK(ListView_GetItem(lv, &it) && it.iImage == 1);
    CHECK(insert(lv, 0, L"x", 0) == -1);
    ListView_SetItemState(lv, 10, LVIS_SELECTED, LVIS_SELECTED);
    CHECK(ListView_GetItemState(lv, 10, LVIS_SELECTED) == LVIS_SELECTED && ListView_GetSelectedCount(lv) == 1);
    LVITEMW gone = { LVIF_IMAGE }; gone.iItem = 7;
    CHECK(ListView_SetItemCountEx(lv, 5, 0) && ListView_GetItemCount(lv) == 5 && !ListView_GetItem(lv, &gone));
    DestroyWindow(lv);

    /* an ANSI parent gets LVN_GETDISPINFOA */
    ansi_parent = 1;
    lv = make_lv(LVS_REPORT);
    ansi_parent = 0;
    LVITEMW cb = { LVIF_TEXT }; cb.pszText = LPSTR_TEXTCALLBACKW;
    ListView_InsertItem(lv, &cb);
    CHECK(!wcscmp(text_of(lv, 0, 0), L"ansi0"));
    CHECK(SendMessageW(lv, CCM_GETUNICODEFORMAT, 0, 0) == FALSE);
    DestroyWindow(lv);

    /* other views */
    lv = make_lv(LVS_ICON);
    for (int k = 0; k < 6; k++) insert(lv, k, L"icon", k);
    POINT p0, p1;
    CHECK(ListView_GetItemPosition(lv, 0, &p0) && ListView_GetItemPosition(lv, 1, &p1) && p1.x > p0.x && p1.y == p0.y);
    CHECK(ListView_SetItemPosition(lv, 2, 150, 120) && ListView_GetItemPosition(lv, 2, &p1) && p1.x == 150 && p1.y == 120);
    POINT org; CHECK(ListView_GetOrigin(lv, &org) && org.x == 0 && org.y == 0);
    CHECK(ListView_GetView(lv) == LV_VIEW_ICON);
    CHECK(ListView_SetView(lv, LV_VIEW_LIST) == 1 && ListView_GetView(lv) == LV_VIEW_LIST && (GetWindowLongW(lv, GWL_STYLE) & LVS_TYPEMASK) == LVS_LIST);
    CHECK(ListView_GetItemPosition(lv, 1, &p1) && ListView_GetItemPosition(lv, 0, &p0) && p1.x == p0.x && p1.y > p0.y);   /* down the first column */
    CHECK(!ListView_SetItemPosition(lv, 2, 10, 10));   /* only icon views place items */
    CHECK(ListView_SetView(lv, 7) == -1);
    LVHITTESTINFO ht = { { p1.x + 5, p1.y + 3 } };
    CHECK(ListView_HitTest(lv, &ht) == 1);
    DestroyWindow(lv);
}

/* ------------------------------------------------------------------ tree view */

typedef struct { int code; UINT action; HTREEITEM old_item, new_item; LPARAM new_lp, old_lp; WORD vk; } tvnote;
static tvnote tvn[512]; static int ntvn;
static int refuse_expand, refuse_sel, dblclk_handled;
static LRESULT CALLBACK tvparent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFYFORMAT && l == NF_QUERY) return NFR_UNICODE;
    if (m != WM_NOTIFY) return DefWindowProcW(h, m, w, l);
    NMHDR *nm = (NMHDR *)l;
    int code = (int)nm->code;
    if (ntvn < 512) {
        tvnote *n = &tvn[ntvn++]; memset(n, 0, sizeof *n); n->code = code;
        if (code == TVN_SELCHANGINGW || code == TVN_SELCHANGEDW || code == TVN_ITEMEXPANDINGW || code == TVN_ITEMEXPANDEDW || code == TVN_DELETEITEMW || code == TVN_BEGINDRAGW) {
            NMTREEVIEWW *tv = (NMTREEVIEWW *)l;
            n->action = tv->action; n->old_item = tv->itemOld.hItem; n->new_item = tv->itemNew.hItem; n->new_lp = tv->itemNew.lParam; n->old_lp = tv->itemOld.lParam;
        } else if (code == TVN_KEYDOWN) n->vk = ((NMTVKEYDOWN *)l)->wVKey;
    }
    switch (code) {
    case TVN_ITEMEXPANDINGW: return refuse_expand;
    case TVN_SELCHANGINGW: return refuse_sel;
    case NM_DBLCLK: return dblclk_handled;
    case TVN_GETDISPINFOW: {
        NMTVDISPINFOW *di = (NMTVDISPINFOW *)l;
        if (di->item.mask & TVIF_TEXT) swprintf(di->item.pszText, di->item.cchTextMax, L"node%d", (int)di->item.lParam);
        return 0;
    }
    }
    return 0;
}
static int find_tvn(int code, int from) { for (int i = from; i < ntvn; i++) if (tvn[i].code == code) return i; return -1; }
static int count_tvn(int code) { int n = 0; for (int i = 0; i < ntvn; i++) if (tvn[i].code == code) n++; return n; }
static HWND tvparent;
static HTREEITEM tv_add(HWND tv, HTREEITEM parent, HTREEITEM after, const WCHAR *text, LPARAM lp)
{
    TVINSERTSTRUCTW is = { parent, after };
    is.item.mask = TVIF_TEXT | TVIF_PARAM; is.item.pszText = (WCHAR *)text; is.item.lParam = lp;
    return TreeView_InsertItem(tv, &is);
}
static const WCHAR *tv_text(HWND tv, HTREEITEM i) { static WCHAR b[64]; TVITEMW it = { TVIF_TEXT }; it.hItem = i; it.pszText = b; it.cchTextMax = 64; b[0] = 0; TreeView_GetItem(tv, &it); return b; }
static int CALLBACK by_lparam_desc(LPARAM a, LPARAM b, LPARAM data) { (void)data; return (int)(b - a); }

static void test_treeview(void)
{
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE | TVS_HASBUTTONS | TVS_HASLINES | TVS_LINESATROOT | TVS_SHOWSELALWAYS,
                              0, 0, 250, 200, tvparent, (HMENU)6, NULL, NULL);
    CHECK(tv != NULL);
    HTREEITEM A = tv_add(tv, TVI_ROOT, TVI_LAST, L"A", 1), C = tv_add(tv, TVI_ROOT, TVI_LAST, L"C", 3), B = tv_add(tv, TVI_ROOT, TVI_SORT, L"B", 2);
    HTREEITEM a2 = tv_add(tv, A, TVI_LAST, L"a2", 12), a1 = tv_add(tv, A, TVI_FIRST, L"a1", 11);
    CHECK(A && B && C && a1 && a2);
    CHECK(tv_add(tv, (HTREEITEM)0x1234, TVI_LAST, L"x", 0) == NULL);   /* no such parent */
    CHECK(TreeView_GetCount(tv) == 5);
    /* navigation */
    CHECK(TreeView_GetRoot(tv) == A && TreeView_GetNextSibling(tv, A) == B && TreeView_GetNextSibling(tv, B) == C && TreeView_GetNextSibling(tv, C) == NULL);
    CHECK(TreeView_GetPrevSibling(tv, B) == A && TreeView_GetChild(tv, A) == a1 && TreeView_GetNextSibling(tv, a1) == a2);
    CHECK(TreeView_GetParent(tv, a1) == A && TreeView_GetParent(tv, A) == NULL && TreeView_GetChild(tv, B) == NULL);
    CHECK(TreeView_GetNextVisible(tv, A) == B && TreeView_GetFirstVisible(tv) == A && TreeView_GetLastVisible(tv) == C);
    CHECK(TreeView_GetNextSibling(tv, (HTREEITEM)0x1234) == NULL);
    /* items */
    TVITEMW it = { TVIF_PARAM | TVIF_CHILDREN | TVIF_STATE }; it.hItem = A; it.stateMask = 0xFF;
    CHECK(TreeView_GetItem(tv, &it) && it.lParam == 1 && it.cChildren == 1 && !(it.state & TVIS_EXPANDED));
    it.hItem = B; CHECK(TreeView_GetItem(tv, &it) && it.cChildren == 0);
    it.hItem = (HTREEITEM)0x1234; CHECK(!TreeView_GetItem(tv, &it));
    CHECK(!wcscmp(tv_text(tv, a2), L"a2"));
    TVITEMW set = { TVIF_TEXT | TVIF_STATE }; set.hItem = B; set.pszText = L"Bee"; set.state = TVIS_BOLD; set.stateMask = TVIS_BOLD;
    CHECK(TreeView_SetItem(tv, &set) && !wcscmp(tv_text(tv, B), L"Bee") && TreeView_GetItemState(tv, B, TVIS_BOLD) == TVIS_BOLD);
    set.hItem = (HTREEITEM)0x1234; CHECK(!TreeView_SetItem(tv, &set));
    TVINSERTSTRUCTW cbi = { C, TVI_LAST }; cbi.item.mask = TVIF_TEXT | TVIF_PARAM; cbi.item.pszText = LPSTR_TEXTCALLBACKW; cbi.item.lParam = 77;
    HTREEITEM cbitem = TreeView_InsertItem(tv, &cbi);
    CHECK(cbitem && !wcscmp(tv_text(tv, cbitem), L"node77"));

    /* expanding: notifications until the item was expanded once */
    ntvn = 0;
    CHECK(TreeView_Expand(tv, A, TVE_EXPAND));
    int i = find_tvn(TVN_ITEMEXPANDINGW, 0);
    CHECK(i >= 0 && tvn[i].action == TVE_EXPAND && tvn[i].new_item == A && tvn[i].new_lp == 1 && find_tvn(TVN_ITEMEXPANDEDW, i) > i);
    CHECK(TreeView_GetItemState(tv, A, TVIS_EXPANDED | TVIS_EXPANDEDONCE) == (TVIS_EXPANDED | TVIS_EXPANDEDONCE));
    CHECK(TreeView_GetNextVisible(tv, A) == a1);
    ntvn = 0;
    CHECK(TreeView_Expand(tv, A, TVE_COLLAPSE) && !TreeView_GetItemState(tv, A, TVIS_EXPANDED));
    CHECK(TreeView_Expand(tv, A, TVE_EXPAND) && count_tvn(TVN_ITEMEXPANDINGW) == 0);   /* expanded once: TVM_EXPAND is quiet */
    CHECK(!TreeView_Expand(tv, B, TVE_EXPAND));   /* no children */
    refuse_expand = 1; ntvn = 0;
    CHECK(!TreeView_Expand(tv, C, TVE_EXPAND) && !TreeView_GetItemState(tv, C, TVIS_EXPANDED) && count_tvn(TVN_ITEMEXPANDINGW) == 1);
    refuse_expand = 0;
    CHECK(!TreeView_Expand(tv, (HTREEITEM)0x1234, TVE_EXPAND));

    /* selecting */
    ntvn = 0;
    CHECK(TreeView_SelectItem(tv, a2) && TreeView_GetSelection(tv) == a2);
    i = find_tvn(TVN_SELCHANGINGW, 0);
    CHECK(i >= 0 && tvn[i].new_item == a2 && tvn[i].old_item == NULL && tvn[i].action == TVC_UNKNOWN && find_tvn(TVN_SELCHANGEDW, i) > i);
    CHECK(TreeView_GetItemState(tv, a2, TVIS_SELECTED) == TVIS_SELECTED);
    refuse_sel = 1;
    CHECK(!TreeView_SelectItem(tv, B) && TreeView_GetSelection(tv) == a2);
    refuse_sel = 0;
    CHECK(!TreeView_SelectItem(tv, (HTREEITEM)0x1234));
    /* collapsing over the selection selects the collapsed item */
    ntvn = 0;
    CHECK(TreeView_Expand(tv, A, TVE_COLLAPSE) && TreeView_GetSelection(tv) == A);
    i = find_tvn(TVN_SELCHANGEDW, 0); CHECK(i >= 0 && tvn[i].old_item == a2 && tvn[i].new_item == A);
    /* selecting a hidden item expands its parent */
    CHECK(TreeView_SelectItem(tv, a1) && TreeView_GetItemState(tv, A, TVIS_EXPANDED));

    /* geometry */
    RECT r, tr;
    *(HTREEITEM *)&r = A; CHECK(TreeView_GetItemRect(tv, A, &r, FALSE) && r.top == 0 && r.left == 0 && r.right == 250);
    int ih = TreeView_GetItemHeight(tv);
    CHECK(ih > 0 && r.bottom == ih);
    CHECK(TreeView_GetItemRect(tv, a1, &r, FALSE) && r.top == ih);
    CHECK(TreeView_GetItemRect(tv, a1, &tr, TRUE) && tr.left >= 2 * TreeView_GetIndent(tv) && tr.right > tr.left);
    CHECK(TreeView_GetItemRect(tv, A, &r, TRUE) && r.left < tr.left);   /* children sit further right */
    CHECK(!TreeView_GetItemRect(tv, cbitem, &r, FALSE));   /* inside a collapsed parent */
    TVHITTESTINFO hti = { { tr.left + 3, (tr.top + tr.bottom) / 2 } };
    CHECK(TreeView_HitTest(tv, &hti) == a1 && (hti.flags & TVHT_ONITEMLABEL));
    TreeView_GetItemRect(tv, A, &r, TRUE);
    hti.pt.x = r.left - TreeView_GetIndent(tv) / 2; hti.pt.y = ih / 2;
    CHECK(TreeView_HitTest(tv, &hti) == A && (hti.flags & TVHT_ONITEMBUTTON));
    hti.pt.x = 5; hti.pt.y = 190;
    CHECK(TreeView_HitTest(tv, &hti) == NULL && (hti.flags & TVHT_NOWHERE));
    CHECK(TreeView_GetVisibleCount(tv) == 200 / ih);

    /* the mouse: the button toggles, a click selects, a double click toggles */
    ntvn = 0;
    SendMessageW(tv, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r.left - TreeView_GetIndent(tv) / 2, ih / 2));
    SendMessageW(tv, WM_LBUTTONUP, 0, MAKELPARAM(r.left - TreeView_GetIndent(tv) / 2, ih / 2));
    CHECK(!TreeView_GetItemState(tv, A, TVIS_EXPANDED) && find_tvn(TVN_ITEMEXPANDINGW, 0) >= 0);   /* by the user: notified */
    TreeView_GetItemRect(tv, B, &r, TRUE);
    ntvn = 0;
    SendMessageW(tv, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r.left + 3, r.top + 2));
    SendMessageW(tv, WM_LBUTTONUP, 0, MAKELPARAM(r.left + 3, r.top + 2));
    CHECK(TreeView_GetSelection(tv) == B && find_tvn(NM_CLICK, 0) >= 0);
    i = find_tvn(TVN_SELCHANGINGW, 0); CHECK(i >= 0 && tvn[i].action == TVC_BYMOUSE);
    TreeView_GetItemRect(tv, A, &r, TRUE);
    SendMessageW(tv, WM_LBUTTONDBLCLK, MK_LBUTTON, MAKELPARAM(r.left + 3, r.top + 2));
    CHECK(TreeView_GetItemState(tv, A, TVIS_EXPANDED));
    dblclk_handled = 1;
    SendMessageW(tv, WM_LBUTTONDBLCLK, MK_LBUTTON, MAKELPARAM(r.left + 3, r.top + 2));
    CHECK(TreeView_GetItemState(tv, A, TVIS_EXPANDED));   /* handled: no toggle */
    dblclk_handled = 0;

    /* the keyboard */
    TreeView_SelectItem(tv, A);
    ntvn = 0;
    SendMessageW(tv, WM_KEYDOWN, VK_DOWN, 0);
    CHECK(TreeView_GetSelection(tv) == a1);
    i = find_tvn(TVN_KEYDOWN, 0); CHECK(i >= 0 && tvn[i].vk == VK_DOWN);
    i = find_tvn(TVN_SELCHANGINGW, 0); CHECK(i >= 0 && tvn[i].action == TVC_BYKEYBOARD);
    SendMessageW(tv, WM_KEYDOWN, VK_LEFT, 0);    /* to the parent */
    CHECK(TreeView_GetSelection(tv) == A);
    SendMessageW(tv, WM_KEYDOWN, VK_LEFT, 0);    /* collapses */
    CHECK(!TreeView_GetItemState(tv, A, TVIS_EXPANDED) && TreeView_GetSelection(tv) == A);
    SendMessageW(tv, WM_KEYDOWN, VK_RIGHT, 0);   /* expands */
    CHECK(TreeView_GetItemState(tv, A, TVIS_EXPANDED));
    SendMessageW(tv, WM_KEYDOWN, VK_RIGHT, 0);   /* to the first child */
    CHECK(TreeView_GetSelection(tv) == a1);
    SendMessageW(tv, WM_KEYDOWN, VK_END, 0);
    CHECK(TreeView_GetSelection(tv) == C);
    SendMessageW(tv, WM_CHAR, 'b', 0);   /* type-ahead */
    CHECK(TreeView_GetSelection(tv) == B);

    /* painting: the selection */
    SetFocus(tv);
    UpdateWindow(tv);
    TreeView_GetItemRect(tv, B, &r, TRUE);
    CHECK(pixel_of(tv, r.left + 1, (r.top + r.bottom) / 2) == GetSysColor(COLOR_HIGHLIGHT));
    CHECK(pixel_of(tv, r.right + 5, (r.top + r.bottom) / 2) == GetSysColor(COLOR_WINDOW));

    /* sorting */
    TVSORTCB scb = { NULL, by_lparam_desc, 0 };
    CHECK(TreeView_SortChildrenCB(tv, &scb, FALSE) && TreeView_GetRoot(tv) == C && TreeView_GetNextSibling(tv, C) == B);
    CHECK(TreeView_SortChildren(tv, TVI_ROOT, FALSE) && TreeView_GetRoot(tv) == A);   /* by text: A, Bee, C */
    CHECK(!TreeView_SortChildren(tv, (HTREEITEM)0x1234, FALSE));

    /* sizes and colours */
    int old = TreeView_SetItemHeight(tv, 21);
    CHECK(old == ih && TreeView_GetItemHeight(tv) == 20);   /* even heights */
    TreeView_SetItemHeight(tv, -1);
    CHECK(TreeView_GetItemHeight(tv) == ih);
    TreeView_SetIndent(tv, 30);
    CHECK(TreeView_GetIndent(tv) == 30);
    TreeView_SetIndent(tv, 0);
    CHECK(TreeView_GetIndent(tv) > 0);
    CHECK(TreeView_SetBkColor(tv, RGB(5, 5, 5)) == -1 && TreeView_GetBkColor(tv) == RGB(5, 5, 5));
    CHECK(TreeView_SetTextColor(tv, RGB(6, 6, 6)) == -1 && TreeView_GetTextColor(tv) == RGB(6, 6, 6));
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32, 1, 1);
    CHECK(TreeView_SetImageList(tv, il, TVSIL_NORMAL) == NULL && TreeView_GetImageList(tv, TVSIL_NORMAL) == il);
    TreeView_SetImageList(tv, NULL, TVSIL_NORMAL);
    ImageList_Destroy(il);

    /* deleting: TVN_DELETEITEM for each, the selection moves on */
    TreeView_SelectItem(tv, a1);
    ntvn = 0;
    CHECK(TreeView_DeleteItem(tv, a1));
    i = find_tvn(TVN_DELETEITEMW, 0); CHECK(i >= 0 && tvn[i].old_item == a1 && tvn[i].old_lp == 11);
    CHECK(TreeView_GetSelection(tv) == a2 && TreeView_GetCount(tv) == 5);
    CHECK(!TreeView_DeleteItem(tv, a1));   /* gone */
    ntvn = 0;
    CHECK(TreeView_DeleteItem(tv, A) && count_tvn(TVN_DELETEITEMW) == 2 && TreeView_GetCount(tv) == 3);
    /* TVE_COLLAPSERESET removes the children */
    TreeView_Expand(tv, C, TVE_EXPAND);
    CHECK(TreeView_Expand(tv, C, TVE_COLLAPSE | TVE_COLLAPSERESET) && TreeView_GetChild(tv, C) == NULL && TreeView_GetCount(tv) == 2);
    CHECK(!TreeView_GetItemState(tv, C, TVIS_EXPANDEDONCE));
    ntvn = 0;
    CHECK(TreeView_DeleteAllItems(tv) && TreeView_GetCount(tv) == 0 && count_tvn(TVN_DELETEITEMW) == 2 && TreeView_GetRoot(tv) == NULL);

    /* scrolling */
    HTREEITEM first = NULL, far_item = NULL;
    for (int k = 0; k < 50; k++) { WCHAR t[16]; swprintf(t, 16, L"n%02d", k); HTREEITEM x = tv_add(tv, TVI_ROOT, TVI_LAST, t, k); if (!k) first = x; if (k == 40) far_item = x; }
    CHECK((GetWindowLongW(tv, GWL_STYLE) & WS_VSCROLL) && TreeView_GetFirstVisible(tv) == first);
    CHECK(TreeView_EnsureVisible(tv, far_item) && TreeView_GetFirstVisible(tv) != first);
    SendMessageW(tv, WM_VSCROLL, SB_TOP, 0);
    CHECK(TreeView_GetFirstVisible(tv) == first);
    CHECK(TreeView_Select(tv, far_item, TVGN_FIRSTVISIBLE) && TreeView_GetFirstVisible(tv) == far_item);
    DestroyWindow(tv);

    /* check boxes */
    tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE | TVS_CHECKBOXES, 0, 0, 200, 100, tvparent, NULL, NULL, NULL);
    HTREEITEM x = tv_add(tv, TVI_ROOT, TVI_LAST, L"x", 0);
    CHECK(TreeView_GetCheckState(tv, x) == 0);
    TreeView_SetCheckState(tv, x, TRUE);
    CHECK(TreeView_GetCheckState(tv, x) == 1);
    TreeView_SelectItem(tv, x);
    SendMessageW(tv, WM_KEYDOWN, VK_SPACE, 0);
    CHECK(TreeView_GetCheckState(tv, x) == 0);
    TreeView_GetItemRect(tv, x, &r, TRUE);
    SendMessageW(tv, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r.left - 8, (r.top + r.bottom) / 2));   /* on the box */
    SendMessageW(tv, WM_LBUTTONUP, 0, MAKELPARAM(r.left - 8, (r.top + r.bottom) / 2));
    CHECK(TreeView_GetCheckState(tv, x) == 1);
    DestroyWindow(tv);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_WIN95_CLASSES | ICC_STANDARD_CLASSES };
    CHECK(InitCommonControlsEx(&icc));
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD, 0, 0, 100, 100, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(lv != NULL);   /* the class exists */
    if (lv) DestroyWindow(lv);

    /* subclass chain: the last added runs first, DefSubclassProc walks down to the window proc */
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = base_proc; wc.lpszClassName = L"TitaniaSubclassTest";
    CHECK(RegisterClassW(&wc));
    HWND w = CreateWindowExW(0, L"TitaniaSubclassTest", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(w != NULL);
    CHECK(SetWindowSubclass(w, sub1, 1, 11) && SetWindowSubclass(w, sub2, 2, 22));
    LRESULT r = SendMessageW(w, WM_USER + 1, 0, 0);
    CHECK(r == 111 && norder == 3 && order[0] == '2' && order[1] == '1' && order[2] == 'B');
    DWORD_PTR ref = 0;
    CHECK(GetWindowSubclass(w, sub2, 2, &ref) && ref == 22);
    CHECK(!GetWindowSubclass(w, sub2, 7, &ref));
    CHECK(SetWindowSubclass(w, sub1, 1, 11));   /* same proc and id: an update, not a second entry */
    CHECK(RemoveWindowSubclass(w, sub2, 2) && !RemoveWindowSubclass(w, sub2, 2));
    norder = 0;
    CHECK(SendMessageW(w, WM_USER + 1, 5, 0) == 106 && norder == 2 && order[0] == '1');
    CHECK(RemoveWindowSubclass(w, sub1, 1));
    norder = 0;
    CHECK(SendMessageW(w, WM_USER + 1, 5, 0) == 105 && norder == 1);   /* the original proc is back */
    DestroyWindow(w);

    /* image lists */
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
    CHECK(il != NULL);
    HICON icon = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
    CHECK(ImageList_ReplaceIcon(il, -1, icon) == 0 && ImageList_ReplaceIcon(il, -1, icon) == 1);
    CHECK(ImageList_GetImageCount(il) == 2);
    int cx = 0, cy = 0;
    CHECK(ImageList_GetIconSize(il, &cx, &cy) && cx == 16 && cy == 16);
    HICON got = ImageList_GetIcon(il, 1, ILD_NORMAL);
    CHECK(got != NULL);
    if (got) DestroyIcon(got);
    CHECK(ImageList_Remove(il, 0) && ImageList_GetImageCount(il) == 1);
    CHECK(ImageList_Remove(il, -1) && ImageList_GetImageCount(il) == 0);
    CHECK(ImageList_Destroy(il));

    WNDCLASSW pc = { 0 }; pc.lpfnWndProc = lvparent_proc; pc.lpszClassName = L"LvParent";
    RegisterClassW(&pc);
    lvparent = CreateWindowExW(0, L"LvParent", L"list view test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, NULL, NULL);
    test_listview_report();
    test_listview_more();
    pc.lpfnWndProc = tvparent_proc; pc.lpszClassName = L"TvParent";
    RegisterClassW(&pc);
    tvparent = CreateWindowExW(0, L"TvParent", L"tree view test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, NULL, NULL);
    test_treeview();

    /* ordinal-only imports resolve */
    HMODULE cc = GetModuleHandleW(L"comctl32.dll");
    if (!cc) cc = LoadLibraryW(L"comctl32.dll");
    CHECK(GetProcAddress(cc, (LPCSTR)410) && GetProcAddress(cc, (LPCSTR)410) == GetProcAddress(cc, "SetWindowSubclass") && GetProcAddress(cc, (LPCSTR)413) != NULL);
    CHECK(GetProcAddress(cc, (LPCSTR)345) != NULL);   /* TaskDialogIndirect */

    if (!fails) printf("COMCTL32 OK\n");
    return fails;
}
