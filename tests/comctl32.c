/* comctl32: control class registration, subclass chains, image lists, ordinal exports, the list view and header. */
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

    /* ordinal-only imports resolve */
    HMODULE cc = GetModuleHandleW(L"comctl32.dll");
    if (!cc) cc = LoadLibraryW(L"comctl32.dll");
    CHECK(GetProcAddress(cc, (LPCSTR)410) && GetProcAddress(cc, (LPCSTR)410) == GetProcAddress(cc, "SetWindowSubclass") && GetProcAddress(cc, (LPCSTR)413) != NULL);
    CHECK(GetProcAddress(cc, (LPCSTR)345) != NULL);   /* TaskDialogIndirect */

    if (!fails) printf("COMCTL32 OK\n");
    return fails;
}
