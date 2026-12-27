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
    if (m == WM_USER + 2) return SendMessageW(h, WM_USER + 1, 1000, 0);   /* the original proc sends itself a message */
    if (m == WM_USER + 3) return 200 + (LRESULT)w;
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK sub_stress(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    return DefSubclassProc(h, m, w, l);
}
struct sub_stress_ctx { HWND hwnd; volatile LONG done; int bad; };
static DWORD WINAPI sub_stress_thread(void *arg)
{
    struct sub_stress_ctx *ctx = (struct sub_stress_ctx *)arg;
    for (int i = 0; i < 200; i++) {
        if (!SetWindowSubclass(ctx->hwnd, sub_stress, 100, (DWORD_PTR)(i + 1))) ctx->bad++;
        DWORD_PTR ref = 0;
        if (!GetWindowSubclass(ctx->hwnd, sub_stress, 100, &ref) || ref != (DWORD_PTR)(i + 1)) ctx->bad++;
        if (!RemoveWindowSubclass(ctx->hwnd, sub_stress, 100)) ctx->bad++;
    }
    InterlockedExchange(&ctx->done, 1);
    return 0;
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
static LRESULT CALLBACK sub_self_remove(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    if (m == WM_USER + 1) {
        order[norder++] = 'R';
        RemoveWindowSubclass(h, sub_self_remove, id);
        return DefSubclassProc(h, m, w + (WPARAM)ref, l);
    }
    return DefSubclassProc(h, m, w, l);
}

/* ------------------------------------------------------------------ list view */

typedef struct { int code, item, sub; UINT newst, oldst, changed; LPARAM lp; WORD vk; } note;
static note notes[512]; static int nnotes;
static int refuse_changing, quiet_delete_all, cd_mode, cd_items, ansi_parent, vista_dispinfo_write, dispinfo_group;
typedef struct {
    NMHDR hdr;
    UINT mask; int iItem, iSubItem; UINT state, stateMask;
    LPWSTR pszText; int cchTextMax, iImage; LPARAM lParam; int iIndent;
    int iGroupId; UINT cColumns; UINT *puColumns; int *piColFmt; int iGroup;
} NMLVDISPINFOW_VISTA;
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
        if ((di->item.mask & LVIF_GROUPID) && dispinfo_group) di->item.iGroupId = dispinfo_group;
        if (vista_dispinfo_write) {
            /* Audit 1.13: write all Vista+ LVITEMW fields; must not overflow comctl32's stack struct */
            NMLVDISPINFOW_VISTA *vdi = (NMLVDISPINFOW_VISTA *)l;
            vdi->iGroupId = 7;
            vdi->cColumns = 2;
            vdi->puColumns = NULL;
            vdi->piColFmt = NULL;
            vdi->iGroup = 3;
        }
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
static HWND make_lv_v6(DWORD style)
{
    static const char kMan[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" "
        "name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" "
        "processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\r\n";
    WCHAR tmp[MAX_PATH], mpath[MAX_PATH + 32];
    HWND lv = NULL;
    if (!GetTempPathW(MAX_PATH, tmp)) return make_lv(style);
    swprintf(mpath, MAX_PATH + 32, L"%lscc32_v6_%lu.manifest", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE fh = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(fh, kMan, (DWORD)(sizeof(kMan) - 1), &nw, NULL);
        CloseHandle(fh);
        ACTCTXW ac = { sizeof(ac) };
        ac.lpSource = mpath;
        HANDLE hctx = CreateActCtxW(&ac);
        if (hctx != INVALID_HANDLE_VALUE) {
            ULONG_PTR ck = 0;
            if (ActivateActCtx(hctx, &ck)) {
                lv = make_lv(style);
                DeactivateActCtx(0, ck);
            }
            ReleaseActCtx(hctx);
        }
        DeleteFileW(mpath);
    }
    return lv;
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
    it.iItem = 0; it.iSubItem = 5; buf[0] = L'X'; buf[1] = 0;
    CHECK(ListView_GetItem(lv, &it) && !wcscmp(buf, L"") && it.lParam == 1);   /* Windows/Wine parity: out-of-range subitem succeeds with empty text */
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
    CHECK(ListView_SortItems(lv, NULL, 0) && !wcscmp(text_of(lv, 0, 0), L"alpha"));   /* Win11 26100: NULL comparator -> TRUE no-op */

    /* geometry and hit-testing */
    RECT hr; GetWindowRect(hdr, &hr);
    int hh = hr.bottom - hr.top;
    RECT r0 = { LVIR_BOUNDS }, r1 = { LVIR_BOUNDS }, lab = { LVIR_LABEL }, sr;
    CHECK(hh > 0 && ListView_GetItemRect(lv, 0, &r0, LVIR_BOUNDS) && r0.top == hh && r0.left == 0 && r0.right == 180);
    CHECK(ListView_GetItemRect(lv, 1, &r1, LVIR_BOUNDS) && r1.top == r0.bottom && r1.bottom - r1.top == r0.bottom - r0.top);
    CHECK(ListView_GetItemRect(lv, 0, &lab, LVIR_LABEL) && lab.right == 120);
    CHECK(ListView_GetSubItemRect(lv, 0, 1, LVIR_BOUNDS, &sr) && sr.left == 120 && sr.right == 180 && sr.top == r0.top);
    CHECK(!ListView_GetItemRect(lv, 7, &r0, LVIR_BOUNDS));
    CHECK(ListView_GetSubItemRect(lv, 0, 4, LVIR_BOUNDS, &sr) && sr.left == sr.right);   /* Win11: past the last column, empty */
    CHECK(!ListView_GetSubItemRect(lv, 0, -1, LVIR_BOUNDS, &sr));
    LVHITTESTINFO ht = { { 10, (r1.top + r1.bottom) / 2 } };
    CHECK(ListView_HitTest(lv, &ht) == 1 && (ht.flags & LVHT_ONITEMLABEL) && ht.iItem == 1);
    ht.pt.x = 150;
    CHECK(ListView_SubItemHitTest(lv, &ht) == 1 && ht.iSubItem == 1);
    ht.pt.y = 190;
    CHECK(ListView_HitTest(lv, &ht) == -1 && ht.flags == LVHT_NOWHERE);
    /* Win11 26100: header band (0 <= y < header_h) is LVHT_NOWHERE; y < 0 is LVHT_ABOVE. */
    ht.pt.y = 2;
    CHECK(ListView_HitTest(lv, &ht) == -1 && ht.flags == LVHT_NOWHERE);
    ht.pt.y = -2;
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
    CHECK(ListView_SetColumnOrderArray(lv, 2, order) && ListView_GetColumnOrderArray(lv, 2, got) && got[0] == 1 && got[1] == 0);   /* Win11 26100 accepts duplicates */
    order[0] = 0; order[1] = 1; ListView_SetColumnOrderArray(lv, 2, order);

    /* the header: a click is LVN_COLUMNCLICK, dragging a divider resizes the column */
    nnotes = 0;
    SendMessageW(hdr, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(150, 5));
    SendMessageW(hdr, WM_LBUTTONUP, 0, MAKELPARAM(150, 5));
    i = find_note(LVN_COLUMNCLICK, 0);
    CHECK(i >= 0 && notes[i].sub == 1 && notes[i].item == -1);
    /* misuse: a NULL WM_NOTIFY, and a header notification with hwndFrom NULL to a list view without a header */
    CHECK(SendMessageW(lv, WM_NOTIFY, 0, 0) == 0);
    HWND iconlv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_ICON, 0, 0, 100, 100, lvparent, NULL, NULL, NULL);
    NMHEADERW nh0 = { { NULL, 0, HDN_ITEMCLICKW }, 0 };
    nnotes = 0;
    CHECK(iconlv && SendMessageW(iconlv, WM_NOTIFY, 0, (LPARAM)&nh0) == 0 && find_note(LVN_COLUMNCLICK, 0) < 0);
    DestroyWindow(iconlv);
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

static int CALLBACK group_asc(int a, int b, void *data) { (void)data; return a - b; }
static int CALLBACK group_desc(int a, int b, void *data) { (void)data; return b - a; }
static HWND reent_lv; static int reent_calls;
static int CALLBACK group_reentrant(int a, int b, void *data)   /* removes a group while the sort runs */
{
    (void)data;
    if (reent_calls++ == 0) SendMessageW(reent_lv, LVM_REMOVEGROUP, 20, 0);
    return a - b;
}
static int group_at(HWND lv, int index) { LVGROUP g; memset(&g, 0, sizeof g); g.cbSize = sizeof g; g.mask = LVGF_GROUPID; g.iGroupId = -77; return ListView_GetGroupInfoByIndex(lv, index, &g) ? g.iGroupId : -77; }
static int item_group(HWND lv, int i) { LVITEMW it = { LVIF_GROUPID }; it.iItem = i; it.iGroupId = -77; return ListView_GetItem(lv, &it) ? it.iGroupId : -77; }
static void click_at(HWND lv, int x, int y) { SendMessageW(lv, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(x, y)); SendMessageW(lv, WM_LBUTTONUP, 0, MAKELPARAM(x, y)); }
/* list view groups: LVM_*GROUP*, LVIF_GROUPID, the grouped report layout, painting and hit-testing */
/* Version 5.82, messages without a Windows recording (LISTS-11): the answers of version 6, but no item moves (recorded) */
static void test_listview_groups_v5(void)
{
    HWND lv = make_lv(LVS_REPORT | LVS_SHOWSELALWAYS), od = make_lv(LVS_REPORT | LVS_OWNERDATA);
    LVCOLUMNW col = { LVCF_WIDTH }; col.cx = 150;
    ListView_InsertColumn(lv, 0, &col);
    for (int i = 0; i < 50; i++) insert(lv, i, L"item", i);
    ListView_EnsureVisible(lv, 40, FALSE);
    RECT was = { LVIR_BOUNDS }, now = { LVIR_BOUNDS };
    CHECK(SendMessageW(lv, LVM_GETITEMRECT, 40, (LPARAM)&was) && ListView_GetTopIndex(lv) > 0);
    CHECK(!ListView_IsGroupViewEnabled(lv));
    CHECK(ListView_EnableGroupView(lv, TRUE) == 1 && ListView_EnableGroupView(lv, TRUE) == 0 && ListView_IsGroupViewEnabled(lv));
    CHECK(SendMessageW(lv, LVM_GETITEMRECT, 40, (LPARAM)&now) && EqualRect(&was, &now));
    WCHAR hb[16]; LVGROUP q; memset(&q, 0, sizeof q);
    q.cbSize = sizeof q; q.mask = LVGF_HEADER | LVGF_GROUPID; q.pszHeader = hb; q.cchHeader = 16;
    CHECK(ListView_GetGroupInfo(lv, 99, &q) == -1);
    LVINSERTGROUPSORTED is; memset(&is, 0, sizeof is);
    is.pfnGroupCompare = group_asc; is.lvGroup.cbSize = sizeof(LVGROUP); is.lvGroup.mask = LVGF_GROUPID | LVGF_HEADER; is.lvGroup.pszHeader = L"Twenty"; is.lvGroup.iGroupId = 20;
    CHECK(ListView_InsertGroupSorted(lv, &is) == 0);
    is.lvGroup.iGroupId = 10;
    CHECK(ListView_InsertGroupSorted(lv, &is) == 0 && ListView_InsertGroupSorted(lv, NULL) == -1);
    CHECK(ListView_GetGroupInfo(lv, 20, &q) == 20 && !wcscmp(hb, L"Twenty") && ListView_GetGroupInfo(lv, 20, NULL) == -1);
    LVGROUPMETRICS gm; memset(&gm, 0, sizeof gm);
    gm.cbSize = sizeof gm; gm.mask = LVGMF_BORDERSIZE; gm.Top = 30;
    CHECK(SendMessageW(lv, LVM_SETGROUPMETRICS, 0, (LPARAM)&gm) == 0);
    memset(&now, 0, sizeof now); now.left = LVIR_BOUNDS;
    CHECK(SendMessageW(lv, LVM_GETITEMRECT, 40, (LPARAM)&now) && EqualRect(&was, &now));
    CHECK(ListView_EnableGroupView(lv, FALSE) == 1 && ListView_EnableGroupView(lv, FALSE) == 0 && !ListView_IsGroupViewEnabled(lv));
    CHECK(ListView_EnableGroupView(od, TRUE) == -1 && !ListView_IsGroupViewEnabled(od));
    DestroyWindow(od); DestroyWindow(lv);
}
static void test_listview_groups(void)   /* groups came with version 6: test_listview_v5 in wave_1044_sweep83_84.c */
{
    HWND lv = make_lv_v6(LVS_REPORT | LVS_SHOWSELALWAYS);
    CHECK(lv != NULL);
    MoveWindow(lv, 0, 0, 300, 260, FALSE);
    LVCOLUMNW col = { LVCF_TEXT | LVCF_WIDTH }; col.pszText = L"Name"; col.cx = 150;
    CHECK(ListView_InsertColumn(lv, 0, &col) == 0);
    /* enable, disable, query: 1 changed, 0 unchanged, -1 for virtual lists */
    CHECK(!ListView_IsGroupViewEnabled(lv));
    CHECK(ListView_EnableGroupView(lv, TRUE) == 1 && ListView_EnableGroupView(lv, TRUE) == 0 && ListView_IsGroupViewEnabled(lv));
    CHECK(ListView_EnableGroupView(lv, FALSE) == 1 && ListView_EnableGroupView(lv, FALSE) == 0 && !ListView_IsGroupViewEnabled(lv));
    HWND od = make_lv_v6(LVS_REPORT | LVS_OWNERDATA);
    CHECK(ListView_EnableGroupView(od, TRUE) == -1 && !ListView_IsGroupViewEnabled(od));
    DestroyWindow(od);

    /* insert: -1 appends, an index inserts; I_GROUPIDNONE/CALLBACK, a missing LVGF_GROUPID, a short cbSize and bad pointers fail */
    LVGROUP g; memset(&g, 0, sizeof g); g.cbSize = sizeof g; g.mask = LVGF_GROUPID | LVGF_HEADER | LVGF_STATE;
    g.iGroupId = 10; g.pszHeader = L"Ten"; g.stateMask = LVGS_COLLAPSIBLE; g.state = LVGS_COLLAPSIBLE;
    CHECK(ListView_GetGroupCount(lv) == 0);
    CHECK(ListView_InsertGroup(lv, -1, &g) == 0);
    g.iGroupId = 30; g.pszHeader = L"Thirty"; g.state = 0;
    CHECK(ListView_InsertGroup(lv, -1, &g) == 1);
    g.iGroupId = 20; g.pszHeader = L"Twenty";
    CHECK(ListView_InsertGroup(lv, 1, &g) == 1);
    LVGROUP bad = g;
    bad.iGroupId = I_GROUPIDNONE;
    CHECK(ListView_InsertGroup(lv, -1, &bad) == -1);
    bad.iGroupId = I_GROUPIDCALLBACK;
    CHECK(ListView_InsertGroup(lv, -1, &bad) == -1);
    bad.iGroupId = 99; bad.mask = LVGF_HEADER;
    CHECK(ListView_InsertGroup(lv, -1, &bad) == -1);
    bad.mask = LVGF_GROUPID; bad.cbSize = 8;
    CHECK(ListView_InsertGroup(lv, -1, &bad) == -1);
    CHECK(ListView_InsertGroup(lv, -1, NULL) == -1 && SendMessageW(lv, LVM_INSERTGROUP, -1, 16) == -1);
    CHECK(ListView_GetGroupCount(lv) == 3 && ListView_HasGroup(lv, 20) && !ListView_HasGroup(lv, 99));
    CHECK(group_at(lv, 0) == 10 && group_at(lv, 1) == 20 && group_at(lv, 2) == 30 && group_at(lv, 3) == -77 && group_at(lv, -1) == -77);

    /* get by id and by index; headers are copied into the caller's buffer */
    WCHAR hb[16]; LVGROUP q; memset(&q, 0, sizeof q);
    q.cbSize = sizeof q; q.mask = LVGF_HEADER | LVGF_GROUPID | LVGF_STATE; q.pszHeader = hb; q.cchHeader = 16; q.stateMask = ~0u;
    CHECK(ListView_GetGroupInfo(lv, 10, &q) == 10 && !wcscmp(hb, L"Ten") && q.iGroupId == 10 && q.state == LVGS_COLLAPSIBLE);
    CHECK(ListView_GetGroupInfo(lv, 99, &q) == -1 && ListView_GetGroupInfo(lv, 10, NULL) == -1);
    CHECK(ListView_GetGroupInfoByIndex(lv, 1, &q) && q.iGroupId == 20 && !wcscmp(hb, L"Twenty") && !ListView_GetGroupInfoByIndex(lv, 1, NULL));
    q.cchHeader = 3;
    CHECK(ListView_GetGroupInfo(lv, 30, &q) == 30 && !wcscmp(hb, L"Th"));
    /* a pre-Vista LVGROUP (LVGROUP_V5_SIZE): nothing past uAlign is read or written */
    LVGROUP v5; memset(&v5, 0xAB, sizeof v5);
    v5.cbSize = LVGROUP_V5_SIZE; v5.mask = LVGF_GROUPID | LVGF_STATE | LVGF_ITEMS | LVGF_SUBTITLE; v5.stateMask = ~0u;
    CHECK(ListView_GetGroupInfo(lv, 20, &v5) == 20 && v5.iGroupId == 20 && v5.state == 0);
    CHECK(((BYTE *)&v5)[LVGROUP_V5_SIZE] == 0xAB && v5.cItems == 0xABABABAB && v5.iFirstItem == (int)0xABABABAB);

    /* set: the state through stateMask, the Vista fields, a new id */
    LVGROUP s; memset(&s, 0, sizeof s); s.cbSize = sizeof s; s.mask = LVGF_STATE; s.stateMask = LVGS_HIDDEN; s.state = LVGS_HIDDEN | LVGS_COLLAPSED;
    CHECK(ListView_SetGroupInfo(lv, 30, &s) == 30 && ListView_GetGroupState(lv, 30, ~0u) == LVGS_HIDDEN);
    s.state = 0;
    CHECK(ListView_SetGroupInfo(lv, 30, &s) == 30 && ListView_GetGroupState(lv, 30, ~0u) == 0);
    CHECK(ListView_SetGroupInfo(lv, 99, &s) == -1 && ListView_GetGroupState(lv, 99, ~0u) == 0 && ListView_SetGroupInfo(lv, 30, NULL) == -1);
    CHECK(ListView_GetGroupState(lv, 10, LVGS_COLLAPSED) == 0 && ListView_GetGroupState(lv, 10, ~0u) == LVGS_COLLAPSIBLE);
    s.mask = LVGF_SUBTITLE | LVGF_TITLEIMAGE; s.pszSubtitle = L"sub"; s.iTitleImage = 4;
    CHECK(ListView_SetGroupInfo(lv, 20, &s) == 20);
    WCHAR sb[8]; memset(&q, 0, sizeof q); q.cbSize = sizeof q; q.mask = LVGF_SUBTITLE | LVGF_TITLEIMAGE; q.pszSubtitle = sb; q.cchSubtitle = 8;
    CHECK(ListView_GetGroupInfo(lv, 20, &q) == 20 && !wcscmp(sb, L"sub") && q.iTitleImage == 4);
    s.mask = LVGF_GROUPID; s.iGroupId = 10;
    CHECK(ListView_SetGroupInfo(lv, 30, &s) == -1);   /* the id is in use */
    s.iGroupId = 31;
    CHECK(ListView_SetGroupInfo(lv, 30, &s) == 31 && ListView_HasGroup(lv, 31) && !ListView_HasGroup(lv, 30));
    s.iGroupId = 30;
    CHECK(ListView_SetGroupInfo(lv, 31, &s) == 30);

    /* items: LVIF_GROUPID in both character sets, I_GROUPIDNONE by default */
    for (int k = 0; k < 6; k++) {
        WCHAR t[8]; swprintf(t, 8, L"i%d", k);
        LVITEMW it = { LVIF_TEXT | LVIF_GROUPID }; it.iItem = k; it.pszText = t; it.iGroupId = k % 2 ? 20 : 10;
        CHECK(ListView_InsertItem(lv, &it) == k);
    }
    CHECK(insert(lv, 6, L"none", 0) == 6);
    CHECK(item_group(lv, 1) == 20 && item_group(lv, 2) == 10 && item_group(lv, 6) == I_GROUPIDNONE);
    LVITEMA ia = { LVIF_GROUPID }; ia.iItem = 6; ia.iGroupId = 30;
    CHECK(SendMessageA(lv, LVM_SETITEMA, 0, (LPARAM)&ia));
    ia.iGroupId = 0;
    CHECK(SendMessageA(lv, LVM_GETITEMA, 0, (LPARAM)&ia) && ia.iGroupId == 30);
    memset(&q, 0, sizeof q); q.cbSize = sizeof q; q.mask = LVGF_ITEMS;
    CHECK(ListView_GetGroupInfo(lv, 20, &q) == 20 && q.cItems == 3 && q.iFirstItem == 1);
    s.mask = LVGF_GROUPID; s.iGroupId = 31;   /* a group's new id takes its items along */
    CHECK(ListView_SetGroupInfo(lv, 30, &s) == 31 && item_group(lv, 6) == 31);
    s.iGroupId = 30;
    CHECK(ListView_SetGroupInfo(lv, 31, &s) == 30 && item_group(lv, 6) == 30);

    /* an LVITEMW from before iGroupId (comctl32 5) ending at a no-access page: nothing past iIndent is touched */
    {
        size_t old_size = (offsetof(LVITEMW, iGroupId) + sizeof(void *) - 1) & ~(sizeof(void *) - 1);
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWORD prot;
        CHECK(pg && VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &prot));
        BYTE *ob = pg + 4096 - old_size;
        memset(ob, 0xCD, old_size);
        LVITEMW *old = (LVITEMW *)ob;
        WCHAR ob_text[8];
        old->mask = LVIF_TEXT | LVIF_PARAM | LVIF_STATE | LVIF_IMAGE | LVIF_INDENT; old->iItem = 7; old->iSubItem = 0;
        old->pszText = L"old"; old->state = 0; old->stateMask = 0; old->iImage = 0; old->lParam = 5; old->iIndent = 0;
        CHECK(ListView_InsertItem(lv, old) == 7 && item_group(lv, 7) == I_GROUPIDNONE);
        old->mask = LVIF_TEXT | LVIF_PARAM | LVIF_STATE | LVIF_IMAGE | LVIF_INDENT; old->iItem = 7; old->pszText = ob_text; old->cchTextMax = 8; old->stateMask = ~0u;
        CHECK(ListView_GetItem(lv, old) && !wcscmp(ob_text, L"old") && old->lParam == 5);
        for (size_t k = offsetof(LVITEMW, iGroupId); k < old_size; k++) CHECK(ob[k] == 0xCD);   /* x64 tail padding untouched */
        old->mask = LVIF_PARAM; old->lParam = 6;
        CHECK(ListView_SetItem(lv, old));
        CHECK(ListView_DeleteItem(lv, 7));
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* metrics */
    LVGROUPMETRICS gm; memset(&gm, 0, sizeof gm); gm.cbSize = sizeof gm; gm.mask = LVGMF_TEXTCOLOR | LVGMF_BORDERSIZE;
    gm.crHeader = RGB(255, 0, 0); gm.crFooter = RGB(0, 0, 255); gm.Left = 3; gm.Bottom = 5;
    ListView_SetGroupMetrics(lv, &gm);
    LVGROUPMETRICS gq; memset(&gq, 0, sizeof gq); gq.cbSize = sizeof gq; gq.mask = LVGMF_TEXTCOLOR | LVGMF_BORDERSIZE | LVGMF_BORDERCOLOR;
    ListView_GetGroupMetrics(lv, &gq);
    CHECK(gq.crHeader == RGB(255, 0, 0) && gq.crFooter == RGB(0, 0, 255) && gq.Left == 3 && gq.Bottom == 5 && gq.crLeft == CLR_NONE);
    memset(&gq, 0, sizeof gq); gq.cbSize = sizeof gq; gq.mask = LVGMF_BORDERCOLOR;
    ListView_GetGroupMetrics(lv, &gq);
    CHECK(gq.crHeader == 0 && gq.Left == 0);   /* only what the mask asks for */

    /* LVM_GETGROUPRECT: only with group view on */
    RECT r = { 0 };
    CHECK(!ListView_GetGroupRect(lv, 10, LVGGR_GROUP, &r));
    CHECK(ListView_EnableGroupView(lv, TRUE) == 1);
    RECT rg10, rh10, rl10, rg20, ir0, ir2, ir1, hdr;
    CHECK(ListView_GetGroupRect(lv, 10, LVGGR_GROUP, &rg10) && ListView_GetGroupRect(lv, 10, LVGGR_HEADER, &rh10) && ListView_GetGroupRect(lv, 10, LVGGR_LABEL, &rl10));
    CHECK(ListView_GetGroupRect(lv, 20, LVGGR_GROUP, &rg20));
    CHECK(!ListView_GetGroupRect(lv, 99, LVGGR_GROUP, &r) && !ListView_GetGroupRect(lv, 10, LVGGR_SUBSETLINK, &r) && !SendMessageW(lv, LVM_GETGROUPRECT, 10, 0));
    GetWindowRect(ListView_GetHeader(lv), &hdr);
    CHECK(rg10.top == hdr.bottom - hdr.top && rh10.top == rg10.top && rh10.bottom < rg10.bottom && rg20.top >= rg10.bottom);
    CHECK(rl10.left > rh10.left && rl10.right <= rh10.right && rl10.right > rl10.left);
    /* each group's items under its header, in item order */
    CHECK(ListView_GetItemRect(lv, 0, &ir0, LVIR_BOUNDS) && ListView_GetItemRect(lv, 2, &ir2, LVIR_BOUNDS) && ListView_GetItemRect(lv, 1, &ir1, LVIR_BOUNDS));
    CHECK(ir0.top == rh10.bottom && ir2.top == ir0.bottom && rg10.bottom == ir0.top + 3 * (ir0.bottom - ir0.top));
    CHECK(ir1.top > rg20.top && ir1.bottom <= rg20.bottom);
    /* hit-testing in the grouped report view */
    LVHITTESTINFO ht = { { 10, (ir2.top + ir2.bottom) / 2 } };
    CHECK(ListView_HitTest(lv, &ht) == 2 && (ht.flags & LVHT_ONITEM));
    ht.pt.y = (ir1.top + ir1.bottom) / 2;
    CHECK(ListView_SubItemHitTest(lv, &ht) == 1 && ht.iSubItem == 0);
    ht.pt.y = (rh10.top + rh10.bottom) / 2;
    CHECK(ListView_HitTest(lv, &ht) == -1);   /* a group header is no item */

    /* painting: the header rule in the header color, a selected item at its grouped place */
    SetFocus(lv);
    ListView_SetItemState(lv, -1, 0, LVIS_SELECTED);
    ListView_SetItemState(lv, 2, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    InvalidateRect(lv, NULL, TRUE); UpdateWindow(lv);
    RECT lab; ListView_GetItemRect(lv, 2, &lab, LVIR_LABEL);
    CHECK(pixel_of(lv, lab.left + 1, (lab.top + lab.bottom) / 2) == GetSysColor(COLOR_HIGHLIGHT));
    CHECK(pixel_of(lv, rh10.left + 100, rh10.bottom - 2) == RGB(255, 0, 0));

    /* collapsing: the items go, the group keeps its header (LVGGR_HEADER: "header only (collapsed group)"),
     * a click on a collapsible header toggles it */
    s.mask = LVGF_STATE; s.stateMask = LVGS_COLLAPSED; s.state = LVGS_COLLAPSED;
    CHECK(ListView_SetGroupInfo(lv, 10, &s) == 10);
    CHECK(ListView_GetGroupRect(lv, 10, LVGGR_HEADER, &r) && EqualRect(&r, &rh10));
    CHECK(ListView_GetGroupRect(lv, 10, LVGGR_GROUP, &r) && r.top == rg10.top && r.bottom < rg10.bottom);
    CHECK(!ListView_IsItemVisible(lv, 0) && ListView_IsItemVisible(lv, 1));
    ht.pt.y = (ir0.top + ir0.bottom) / 2;
    CHECK(ListView_HitTest(lv, &ht) != 0 && ListView_HitTest(lv, &ht) != 2);
    click_at(lv, 20, (rh10.top + rh10.bottom) / 2);
    CHECK(ListView_GetGroupState(lv, 10, LVGS_COLLAPSED) == 0 && ListView_GetGroupRect(lv, 10, LVGGR_GROUP, &r) && EqualRect(&r, &rg10));
    click_at(lv, 20, (rh10.top + rh10.bottom) / 2);
    CHECK(ListView_GetGroupState(lv, 10, LVGS_COLLAPSED) == LVGS_COLLAPSED);
    click_at(lv, 20, (rh10.top + rh10.bottom) / 2);
    CHECK(ListView_GetGroupState(lv, 10, LVGS_COLLAPSED) == 0);
    CHECK(ListView_GetGroupRect(lv, 20, LVGGR_HEADER, &r));
    click_at(lv, 20, (r.top + r.bottom) / 2);
    CHECK(ListView_GetGroupState(lv, 20, ~0u) == 0);   /* not collapsible */
    /* hidden and empty groups take no room */
    s.stateMask = LVGS_HIDDEN; s.state = LVGS_HIDDEN;
    CHECK(ListView_SetGroupInfo(lv, 10, &s) == 10 && !ListView_GetGroupRect(lv, 10, LVGGR_GROUP, &r) && ListView_GetGroupRect(lv, 20, LVGGR_GROUP, &r) && r.top == rg10.top);
    s.state = 0;
    CHECK(ListView_SetGroupInfo(lv, 10, &s) == 10);
    g.iGroupId = 40; g.mask = LVGF_GROUPID;
    CHECK(ListView_InsertGroup(lv, 0, &g) == 0 && !ListView_GetGroupRect(lv, 40, LVGGR_GROUP, &r) && ListView_GetGroupRect(lv, 10, LVGGR_GROUP, &r) && EqualRect(&r, &rg10));
    CHECK(ListView_RemoveGroup(lv, 40) == 0);

    /* sorting: by the callback, NULL fails; a callback that removes a group leaves the rest sorted */
    CHECK(ListView_SortGroups(lv, group_desc, NULL) && group_at(lv, 0) == 30 && group_at(lv, 1) == 20 && group_at(lv, 2) == 10);
    CHECK(!ListView_SortGroups(lv, NULL, NULL));
    reent_lv = lv; reent_calls = 0;
    CHECK(ListView_SortGroups(lv, group_reentrant, NULL) && ListView_GetGroupCount(lv) == 2 && group_at(lv, 0) == 10 && group_at(lv, 1) == 30);
    CHECK(item_group(lv, 1) == I_GROUPIDNONE && item_group(lv, 0) == 10);   /* the removed group's items stay, without a group */
    LVINSERTGROUPSORTED is; memset(&is, 0, sizeof is);
    is.pfnGroupCompare = group_asc; is.lvGroup.cbSize = sizeof(LVGROUP); is.lvGroup.mask = LVGF_GROUPID; is.lvGroup.iGroupId = 20;
    CHECK(ListView_InsertGroupSorted(lv, &is) == 1 && group_at(lv, 1) == 20);
    CHECK(ListView_InsertGroupSorted(lv, NULL) == -1);
    is.pfnGroupCompare = NULL; is.lvGroup.iGroupId = 50;
    CHECK(ListView_InsertGroupSorted(lv, &is) == -1 && ListView_GetGroupCount(lv) == 3);

    /* LVM_MOVEITEMTOGROUP is not implemented by Windows */
    CHECK(SendMessageW(lv, LVM_MOVEITEMTOGROUP, 0, 30) == 0 && item_group(lv, 0) == 10);
    /* remove, remove all */
    CHECK(ListView_RemoveGroup(lv, 30) == 2 && ListView_RemoveGroup(lv, 30) == -1 && ListView_GetGroupCount(lv) == 2 && item_group(lv, 6) == I_GROUPIDNONE);
    CHECK(ListView_RemoveAllGroups(lv) == 1 && ListView_GetGroupCount(lv) == 0 && item_group(lv, 0) == I_GROUPIDNONE && !ListView_HasGroup(lv, 10));
    CHECK(!ListView_GetGroupRect(lv, 10, LVGGR_GROUP, &r) && !ListView_IsItemVisible(lv, 0));   /* ungrouped items are not shown in group view */
    CHECK(ListView_EnableGroupView(lv, FALSE) == 1 && ListView_IsItemVisible(lv, 0));
    DestroyWindow(lv);
}
static int CALLBACK group_destroy(int a, int b, void *data) { (void)data; if (IsWindow(reent_lv)) DestroyWindow(reent_lv); return a - b; }
static int flaky;   /* -1, 0, 1 in turn whatever the pair: an inconsistent comparator must not make the sort run off its array */
static int CALLBACK group_flaky(int a, int b, void *data) { (void)a; (void)b; (void)data; return flaky++ % 3 - 1; }
static int CALLBACK item_flaky(LPARAM a, LPARAM b, LPARAM data) { (void)a; (void)b; (void)data; return flaky++ % 3 - 1; }
static int CALLBACK dpa_flaky(void *a, void *b, LPARAM data) { (void)a; (void)b; (void)data; return flaky++ % 3 - 1; }
static void add_group(HWND lv, int id)
{
    LVGROUP g; memset(&g, 0, sizeof g); g.cbSize = sizeof g; g.mask = LVGF_GROUPID | LVGF_HEADER; g.iGroupId = id; g.pszHeader = L"G";
    CHECK(ListView_InsertGroup(lv, -1, &g) >= 0);
}
static int add_item(HWND lv, int at, int group)
{
    LVITEMW it = { LVIF_TEXT | LVIF_GROUPID | LVIF_PARAM }; it.iItem = at; it.pszText = L"x"; it.iGroupId = group; it.lParam = at;
    return ListView_InsertItem(lv, &it);
}
static int focused(HWND lv) { return ListView_GetNextItem(lv, -1, LVNI_FOCUSED); }
static void set_group_state(HWND lv, int id, UINT state)
{
    LVGROUP s; memset(&s, 0, sizeof s); s.cbSize = sizeof s; s.mask = LVGF_STATE; s.stateMask = LVGS_COLLAPSED; s.state = state;
    CHECK(ListView_SetGroupInfo(lv, id, &s) == id);
}
/* group view: re-entrant and inconsistent comparators, the icon layouts, scrolling, keys, deleting, I_GROUPIDCALLBACK */
static void test_listview_groups_more(void)
{
    RECT r, a, b;
    /* a comparator that destroys the list view: FALSE / -1 and no crash */
    HWND lv = make_lv_v6(LVS_REPORT);
    add_group(lv, 1); add_group(lv, 2); add_group(lv, 3);
    reent_lv = lv;
    CHECK(!ListView_SortGroups(lv, group_destroy, NULL) && !IsWindow(lv));
    lv = make_lv_v6(LVS_REPORT);
    add_group(lv, 1);
    reent_lv = lv;
    LVINSERTGROUPSORTED is; memset(&is, 0, sizeof is);
    is.pfnGroupCompare = group_destroy; is.lvGroup.cbSize = sizeof(LVGROUP); is.lvGroup.mask = LVGF_GROUPID; is.lvGroup.iGroupId = 2;
    CHECK(ListView_InsertGroupSorted(lv, &is) == -1 && !IsWindow(lv));

    /* inconsistent comparators: LVM_SORTGROUPS, LVM_SORTITEMS and DPA_Sort keep every element */
    lv = make_lv_v6(LVS_REPORT);
    for (int k = 0; k < 64; k++) { add_group(lv, k); insert(lv, k, L"x", k); }
    flaky = 0;
    CHECK(ListView_SortGroups(lv, group_flaky, NULL) && ListView_GetGroupCount(lv) == 64);
    int seen = 0; for (int k = 0; k < 64; k++) seen += ListView_HasGroup(lv, k) ? 1 : 0;
    CHECK(seen == 64);
    CHECK(ListView_SortItems(lv, item_flaky, 0) && ListView_GetItemCount(lv) == 64);
    LPARAM sum = 0; for (int k = 0; k < 64; k++) { LVITEMW it = { LVIF_PARAM }; it.iItem = k; ListView_GetItem(lv, &it); sum += it.lParam; }
    CHECK(sum == 64 * 63 / 2);
    DestroyWindow(lv);
    HDPA d = DPA_Create(8);
    for (INT_PTR k = 1; k <= 64; k++) DPA_InsertPtr(d, DPA_APPEND, (void *)k);
    CHECK(DPA_Sort(d, dpa_flaky, 0) && DPA_GetPtrCount(d) == 64);
    sum = 0; for (int k = 0; k < 64; k++) sum += (LPARAM)DPA_GetPtr(d, k);
    CHECK(sum == 64 * 65 / 2);
    DPA_Destroy(d);

    /* the icon and small icon layouts: a group's items in rows under its header (v6 for LVM_SETVIEW) */
    lv = make_lv_v6(LVS_ICON);
    add_group(lv, 1); add_group(lv, 2);
    for (int k = 0; k < 4; k++) add_item(lv, k, k < 2 ? 1 : 2);
    CHECK(ListView_EnableGroupView(lv, TRUE) == 1);
    static const DWORD views[2] = { LV_VIEW_ICON, LV_VIEW_SMALLICON };
    for (int vi = 0; vi < 2; vi++) {
        ListView_SetView(lv, views[vi]);
        RECT h2, i1, i2;
        CHECK(ListView_GetItemRect(lv, 0, &a, LVIR_BOUNDS) && ListView_GetItemRect(lv, 1, &i1, LVIR_BOUNDS) && ListView_GetItemRect(lv, 2, &i2, LVIR_BOUNDS));
        CHECK(ListView_GetGroupRect(lv, 2, LVGGR_HEADER, &h2) && ListView_GetGroupRect(lv, 1, LVGGR_HEADER, &b));
        CHECK(a.top == b.bottom && i1.top == a.top && i1.left >= a.right);   /* side by side */
        CHECK(h2.top >= a.bottom && i2.top == h2.bottom && i2.left == a.left);
        CHECK(ListView_GetItemRect(lv, 2, &r, LVIR_LABEL));
        LVHITTESTINFO ht = { { (r.left + r.right) / 2, (r.top + r.bottom) / 2 } };
        CHECK(ListView_HitTest(lv, &ht) == 2);
    }
    DestroyWindow(lv);

    /* scrolling a grouped report view by pixels: lines, the wheel, the ends; a fill defers its scroll bars */
    lv = make_lv_v6(LVS_REPORT);
    LVCOLUMNW col = { LVCF_WIDTH }; col.cx = 150;
    ListView_InsertColumn(lv, 0, &col);
    add_group(lv, 1); add_group(lv, 2);
    CHECK(ListView_EnableGroupView(lv, TRUE) == 1);
    for (int k = 0; k < 100; k++) CHECK(add_item(lv, k, k < 50 ? 1 : 2) == k);
    RECT a0, hd, hw;
    CHECK(ListView_GetItemRect(lv, 0, &a0, LVIR_BOUNDS) && ListView_GetGroupRect(lv, 1, LVGGR_HEADER, &hd));
    int rh = a0.bottom - a0.top, gh = hd.bottom - hd.top;
    SendMessageW(lv, WM_VSCROLL, SB_LINEDOWN, 0);
    CHECK(ListView_GetItemRect(lv, 0, &r, LVIR_BOUNDS) && r.top == a0.top - rh);
    SCROLLINFO si = { sizeof si, SIF_ALL };
    CHECK(GetScrollInfo(lv, SB_VERT, &si) && si.nPos == rh && si.nMax + 1 == 2 * gh + 100 * rh);
    SendMessageW(lv, WM_MOUSEWHEEL, MAKEWPARAM(0, (WORD)-WHEEL_DELTA), 0);
    CHECK(ListView_GetItemRect(lv, 0, &r, LVIR_BOUNDS) && r.top == a0.top - 4 * rh);
    GetWindowRect(ListView_GetHeader(lv), &hw);
    LVHITTESTINFO ht = { { 10, (hw.bottom - hw.top) / 2 } };
    CHECK(ListView_SubItemHitTest(lv, &ht) == -1 && ht.flags == LVHT_NOWHERE);   /* a row scrolled under the column header */
    SendMessageW(lv, WM_VSCROLL, SB_BOTTOM, 0);
    CHECK(ListView_IsItemVisible(lv, 99) && !ListView_IsItemVisible(lv, 0));
    SendMessageW(lv, WM_VSCROLL, SB_TOP, 0);
    CHECK(ListView_GetItemRect(lv, 0, &r, LVIR_BOUNDS) && EqualRect(&r, &a0) && ListView_GetTopIndex(lv) == 0);
    CHECK(ListView_EnsureVisible(lv, 70, FALSE) && ListView_IsItemVisible(lv, 70) && ListView_GetTopIndex(lv) > 0);
    DestroyWindow(lv);

    /* keys move over the shown items in display order, across groups: 0 2 4 | 1 3 5 */
    lv = make_lv_v6(LVS_REPORT);
    ListView_InsertColumn(lv, 0, &col);
    add_group(lv, 10); add_group(lv, 20);
    CHECK(ListView_EnableGroupView(lv, TRUE) == 1);
    for (int k = 0; k < 6; k++) add_item(lv, k, k % 2 ? 20 : 10);
    SetFocus(lv);
    ListView_SetItemState(lv, 4, LVIS_FOCUSED | LVIS_SELECTED, LVIS_FOCUSED | LVIS_SELECTED);
    SendMessageW(lv, WM_KEYDOWN, VK_DOWN, 0); CHECK(focused(lv) == 1);
    SendMessageW(lv, WM_KEYDOWN, VK_UP, 0); CHECK(focused(lv) == 4);
    SendMessageW(lv, WM_KEYDOWN, VK_END, 0); CHECK(focused(lv) == 5);
    SendMessageW(lv, WM_KEYDOWN, VK_HOME, 0); CHECK(focused(lv) == 0);
    SendMessageW(lv, WM_KEYDOWN, VK_NEXT, 0); CHECK(focused(lv) == 5);
    SendMessageW(lv, WM_KEYDOWN, VK_PRIOR, 0); CHECK(focused(lv) == 0);
    set_group_state(lv, 10, LVGS_COLLAPSED);   /* the focus is hidden now: keys start at the shown ends */
    SendMessageW(lv, WM_KEYDOWN, VK_DOWN, 0); CHECK(focused(lv) == 1);
    SendMessageW(lv, WM_KEYDOWN, VK_UP, 0); CHECK(focused(lv) == 1);
    SendMessageW(lv, WM_KEYDOWN, VK_END, 0); CHECK(focused(lv) == 5);
    SendMessageW(lv, WM_KEYDOWN, VK_HOME, 0); CHECK(focused(lv) == 1);
    set_group_state(lv, 10, 0);

    /* deleting while grouped: the counts, the first item and the group rect follow */
    LVGROUP q; memset(&q, 0, sizeof q); q.cbSize = sizeof q; q.mask = LVGF_ITEMS;
    CHECK(ListView_GetItemRect(lv, 0, &a, LVIR_BOUNDS) && ListView_GetGroupRect(lv, 20, LVGGR_GROUP, &b));
    rh = a.bottom - a.top;
    CHECK(ListView_DeleteItem(lv, 1));   /* 0 1 3 | 2 4 */
    CHECK(ListView_GetGroupInfo(lv, 20, &q) == 20 && q.cItems == 2 && q.iFirstItem == 2);
    CHECK(ListView_GetGroupRect(lv, 20, LVGGR_GROUP, &r) && r.top == b.top && r.bottom == b.bottom - rh);
    CHECK(ListView_DeleteItem(lv, 2) && ListView_DeleteItem(lv, 3) && !ListView_GetGroupRect(lv, 20, LVGGR_GROUP, &r));   /* empty: not shown */

    /* I_GROUPIDCALLBACK: the parent names the group through LVN_GETDISPINFO (LVIF_GROUPID) */
    dispinfo_group = 20;
    LVITEMW it = { LVIF_TEXT | LVIF_GROUPID }; it.iItem = 3; it.pszText = L"cb"; it.iGroupId = I_GROUPIDCALLBACK;
    CHECK(ListView_InsertItem(lv, &it) == 3 && item_group(lv, 3) == I_GROUPIDCALLBACK);
    CHECK(ListView_IsItemVisible(lv, 3) && ListView_GetItemRect(lv, 3, &a, LVIR_BOUNDS) && ListView_GetGroupRect(lv, 20, LVGGR_GROUP, &r) && a.bottom == r.bottom);
    dispinfo_group = 0;   /* no answer: no group */
    CHECK(insert(lv, 4, L"plain", 0) == 4 && !ListView_IsItemVisible(lv, 3) && !ListView_GetGroupRect(lv, 20, LVGGR_GROUP, &r));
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
    CHECK(ListView_EnsureVisible(lv, 50, FALSE));
    RECT at = { LVIR_BOUNDS }, cl;
    GetClientRect(lv, &cl);
    CHECK(SendMessageW(lv, LVM_GETITEMRECT, 50, (LPARAM)&at) && at.top >= 0 && at.bottom <= cl.bottom);
    /* version 5.82 has no LVM_ISITEMVISIBLE: Windows 11 26100, sweep173 list.v5.wParam_high_bits.LVM_ISITEMVISIBLE.plain */
    CHECK(!ListView_IsItemVisible(lv, 50) && !ListView_IsItemVisible(lv, 0));
    HWND lv6 = make_lv_v6(LVS_REPORT | LVS_NOCOLUMNHEADER);
    ListView_InsertColumn(lv6, 0, &col);
    for (int k = 0; k < 100; k++) insert(lv6, k, L"row", k);
    CHECK(ListView_EnsureVisible(lv6, 50, FALSE) && ListView_IsItemVisible(lv6, 50) && !ListView_IsItemVisible(lv6, 0));
    DestroyWindow(lv6);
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
    /* On Win11, LVM_INSERTITEM on LVS_OWNERDATA succeeds and increments item count */
    CHECK(insert(lv, 0, L"x", 0) == 0 && ListView_GetItemCount(lv) == 1001);
    CHECK(ListView_SetItemCountEx(lv, 1000, 0) && ListView_GetItemCount(lv) == 1000);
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

    /* other views (v6 for LVM_SETVIEW / LVM_GETVIEW) */
    lv = make_lv_v6(LVS_ICON);
    for (int k = 0; k < 6; k++) insert(lv, k, L"icon", k);
    POINT p0, p1;
    CHECK(ListView_GetItemPosition(lv, 0, &p0) && ListView_GetItemPosition(lv, 1, &p1) && p1.x > p0.x && p1.y == p0.y);
    CHECK(ListView_SetItemPosition(lv, 2, 150, 120) && ListView_GetItemPosition(lv, 2, &p1) && p1.x == 150 && p1.y == 120);
    POINT org; CHECK(ListView_GetOrigin(lv, &org) && org.x == 0 && org.y == 0);
    CHECK(ListView_GetView(lv) == LV_VIEW_ICON);
    /* On Win11, LVM_SETVIEW updates the view returned by LVM_GETVIEW without changing GWL_STYLE */
    CHECK(ListView_SetView(lv, LV_VIEW_LIST) == 1 && ListView_GetView(lv) == LV_VIEW_LIST && (GetWindowLongW(lv, GWL_STYLE) & LVS_TYPEMASK) == LVS_ICON);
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
    /* the last page cannot scroll past the end: pick the item that can be first (with Liberation Sans as
     * MS Shell Dlg the rows are shorter than with the generic sans, so more of them fit) */
    { int last_top = 50 - (int)TreeView_GetVisibleCount(tv); HTREEITEM top_item = first;
      for (int k = 0; k < (last_top < 40 ? last_top : 40); k++) top_item = TreeView_GetNextSibling(tv, top_item);
      CHECK(TreeView_Select(tv, top_item, TVGN_FIRSTVISIBLE) && TreeView_GetFirstVisible(tv) == top_item); }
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

/* ------------------------------------------------------------------ common parent for the other controls */

typedef struct { UINT msg; WPARAM wp; LPARAM lp; int code; int a, b; } ccnote;
static ccnote ccn[512]; static int nccn;
static int deltapos_refuse, deltapos_override = -12345, cc_ansi, tip_setitem, tip_place, dropdown_ret;
static POINT tip_org;   /* the parent's client origin: tooltips placed inside it stay where they are put (an xdg_popup near a screen edge may slide) */
static HWND ccparent;
static LRESULT CALLBACK ccparent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFYFORMAT && l == NF_QUERY) return cc_ansi ? NFR_ANSI : NFR_UNICODE;
    if (m == WM_HSCROLL || m == WM_VSCROLL || m == WM_COMMAND || m == WM_DRAWITEM || m == WM_NOTIFY) {
        if (nccn < 512) {
            ccnote *n = &ccn[nccn++]; memset(n, 0, sizeof *n); n->msg = m; n->wp = w; n->lp = l;
            if (m == WM_NOTIFY) {
                NMHDR *nm = (NMHDR *)l; n->code = (int)nm->code;
                if (n->code == UDN_DELTAPOS) { n->a = ((NMUPDOWN *)l)->iPos; n->b = ((NMUPDOWN *)l)->iDelta; }
                else if (n->code == NM_CLICK && nm->hwndFrom && GetDlgCtrlID(nm->hwndFrom) == 40) n->a = (int)((NMMOUSE *)l)->dwItemSpec;
                else if (n->code == NM_TOOLTIPSCREATED) n->lp = (LPARAM)((NMTOOLTIPSCREATED *)l)->hwndToolTips;
                else if ((n->code == NM_CLICK || n->code == NM_LDOWN || n->code == NM_RCLICK) && nm->hwndFrom && GetDlgCtrlID(nm->hwndFrom) == 80) n->a = (int)((NMMOUSE *)l)->dwItemSpec;
                else if (n->code == TBN_DROPDOWN || n->code == TBN_BEGINDRAG || n->code == TBN_ENDDRAG || n->code == TBN_DELETINGBUTTON) n->a = ((NMTOOLBARW *)l)->iItem;
                else if (n->code == TBN_HOTITEMCHANGE) { n->a = ((NMTBHOTITEM *)l)->idOld; n->b = ((NMTBHOTITEM *)l)->idNew; }
            } else if (m == WM_DRAWITEM) { n->a = (int)((DRAWITEMSTRUCT *)l)->itemID; n->b = (int)((DRAWITEMSTRUCT *)l)->itemData; }
        }
        if (m == WM_NOTIFY && ((NMHDR *)l)->code == (UINT)UDN_DELTAPOS) {
            if (deltapos_override != -12345) ((NMUPDOWN *)l)->iDelta = deltapos_override;
            return deltapos_refuse;
        }
        if (m == WM_DRAWITEM) return TRUE;
        if (m == WM_NOTIFY && ((NMHDR *)l)->code == TTN_GETDISPINFOW) { NMTTDISPINFOW *di = (NMTTDISPINFOW *)l; wcscpy(di->szText, L"from callback"); di->lpszText = di->szText; if (tip_setitem) di->uFlags |= TTF_DI_SETITEM; }
        if (m == WM_NOTIFY && ((NMHDR *)l)->code == TTN_GETDISPINFOA) { NMTTDISPINFOA *di = (NMTTDISPINFOA *)l; strcpy(di->szText, "ansi callback"); di->lpszText = di->szText; }
        if (m == WM_NOTIFY && ((NMHDR *)l)->code == TBN_GETINFOTIPW && ((NMTBGETINFOTIPW *)l)->iItem == 101) { wcscpy(((NMTBGETINFOTIPW *)l)->pszText, L"info tip"); return 0; }
        if (m == WM_NOTIFY && ((NMHDR *)l)->code == TBN_DROPDOWN) return dropdown_ret;
        if (m == WM_NOTIFY && ((NMHDR *)l)->code == TTN_SHOW && tip_place) { SetWindowPos(((NMHDR *)l)->hwndFrom, NULL, tip_org.x + 5, tip_org.y + 6, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); return TRUE; }
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static int find_cc(UINT msg, int code, int from) { for (int i = from; i < nccn; i++) if (ccn[i].msg == msg && (msg != WM_NOTIFY || ccn[i].code == code)) return i; return -1; }
static int count_cc(UINT msg, int code) { int n = 0; for (int i = 0; i < nccn; i++) if (ccn[i].msg == msg && (msg != WM_NOTIFY || ccn[i].code == code)) n++; return n; }
static void pump_msgs(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } }

/* ------------------------------------------------------------------ progress bar */

static void test_progress(void)
{
    HWND pb = CreateWindowExW(0, PROGRESS_CLASSW, L"", WS_CHILD | WS_VISIBLE, 10, 10, 200, 20, ccparent, (HMENU)30, NULL, NULL);
    CHECK(pb != NULL);
    CHECK(GetWindowLongW(pb, GWL_EXSTYLE) & WS_EX_STATICEDGE);   /* the unthemed control has a static edge */
    RECT r; GetClientRect(pb, &r);
    CHECK(r.right == 200 - 2 && r.bottom == 20 - 2);
    /* defaults: 0..100, step 10 */
    CHECK(SendMessageW(pb, PBM_GETRANGE, TRUE, 0) == 0 && SendMessageW(pb, PBM_GETRANGE, FALSE, 0) == 100);
    CHECK(SendMessageW(pb, PBM_GETPOS, 0, 0) == 0 && SendMessageW(pb, PBM_GETSTEP, 0, 0) == 10);
    /* PBM_SETRANGE returns the old range; PBM_SETRANGE32 takes 32-bit limits */
    CHECK(SendMessageW(pb, PBM_SETRANGE, 0, MAKELPARAM(10, 60)) == MAKELONG(0, 100));
    CHECK(SendMessageW(pb, PBM_SETRANGE32, 0, 200000) == MAKELONG(10, 60));
    PBRANGE pr = { 0 };
    CHECK(SendMessageW(pb, PBM_GETRANGE, FALSE, (LPARAM)&pr) == 200000 && pr.iLow == 0 && pr.iHigh == 200000);
    SendMessageW(pb, PBM_SETRANGE32, 0, 100);
    /* positions are clamped; each setter returns the previous position */
    CHECK(SendMessageW(pb, PBM_SETPOS, 40, 0) == 10);   /* PBM_SETRANGE(10, 60) clamped the position to 10 */
    CHECK(SendMessageW(pb, PBM_SETPOS, 500, 0) == 40 && SendMessageW(pb, PBM_GETPOS, 0, 0) == 100);   /* failure case: out of range */
    CHECK(SendMessageW(pb, PBM_SETPOS, -5, 0) == 100 && SendMessageW(pb, PBM_GETPOS, 0, 0) == 0);
    CHECK(SendMessageW(pb, PBM_DELTAPOS, 25, 0) == 0 && SendMessageW(pb, PBM_GETPOS, 0, 0) == 25);
    CHECK(SendMessageW(pb, PBM_DELTAPOS, 0, 0) == 25);
    /* PBM_STEPIT wraps around past the end */
    CHECK(SendMessageW(pb, PBM_SETSTEP, 30, 0) == 10);
    SendMessageW(pb, PBM_SETPOS, 90, 0);
    CHECK(SendMessageW(pb, PBM_STEPIT, 0, 0) == 90 && SendMessageW(pb, PBM_GETPOS, 0, 0) == 20);
    /* a narrowed range clamps the position */
    SendMessageW(pb, PBM_SETPOS, 80, 0);
    SendMessageW(pb, PBM_SETRANGE32, 0, 50);
    CHECK(SendMessageW(pb, PBM_GETPOS, 0, 0) == 50);
    /* colours and state */
    CHECK(SendMessageW(pb, PBM_SETBARCOLOR, 0, RGB(0, 255, 0)) == (LRESULT)CLR_DEFAULT && SendMessageW(pb, PBM_GETBARCOLOR, 0, 0) == RGB(0, 255, 0));
    CHECK(SendMessageW(pb, PBM_SETBKCOLOR, 0, RGB(0, 0, 255)) == (LRESULT)CLR_DEFAULT && SendMessageW(pb, PBM_GETBKCOLOR, 0, 0) == RGB(0, 0, 255));
    CHECK(SendMessageW(pb, PBM_GETSTATE, 0, 0) == PBST_NORMAL);
    CHECK(SendMessageW(pb, PBM_SETSTATE, PBST_PAUSED, 0) == PBST_NORMAL && SendMessageW(pb, PBM_GETSTATE, 0, 0) == PBST_PAUSED);
    CHECK(SendMessageW(pb, PBM_SETSTATE, 7, 0) == 0 && SendMessageW(pb, PBM_GETSTATE, 0, 0) == PBST_PAUSED);   /* failure case: unknown state */
    SendMessageW(pb, PBM_SETSTATE, PBST_NORMAL, 0);
    /* painting: half full (smooth); the bar colour on the left, the background on the right */
    SetWindowLongW(pb, GWL_STYLE, GetWindowLongW(pb, GWL_STYLE) | PBS_SMOOTH);
    SendMessageW(pb, PBM_SETRANGE32, 0, 100);
    SendMessageW(pb, PBM_SETPOS, 50, 0);
    UpdateWindow(pb);
    CHECK(pixel_of(pb, 20, 9) == RGB(0, 255, 0));
    CHECK(pixel_of(pb, 180, 9) == RGB(0, 0, 255));
    /* marquee: PBM_SETPOS moves the marquee and returns 1; PBM_SETMARQUEE returns the new state */
    HWND mq = CreateWindowExW(0, PROGRESS_CLASSW, L"", WS_CHILD | WS_VISIBLE | PBS_MARQUEE, 10, 40, 200, 20, ccparent, NULL, NULL, NULL);
    CHECK(SendMessageW(mq, PBM_SETMARQUEE, TRUE, 10) == TRUE);
    CHECK(SendMessageW(mq, PBM_SETPOS, 30, 0) == 1 && SendMessageW(mq, PBM_GETPOS, 0, 0) == 0);
    CHECK(SendMessageW(mq, PBM_SETMARQUEE, FALSE, 0) == FALSE);
    /* WM_SETFONT returns the previous font */
    HFONT f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    CHECK(SendMessageW(pb, WM_SETFONT, (WPARAM)f, 0) == 0 && SendMessageW(pb, WM_GETFONT, 0, 0) == (LRESULT)f);
    DestroyWindow(mq);
    DestroyWindow(pb);
}

/* ------------------------------------------------------------------ status bar */

static void test_statusbar(void)
{
    nccn = 0;
    HWND sb = CreateStatusWindowW(WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, L"Ready", ccparent, 40);
    CHECK(sb != NULL);
    /* it sits at the bottom of the parent, across its width */
    RECT pr, sr; GetClientRect(ccparent, &pr); GetWindowRect(sb, &sr);
    POINT tl = { sr.left, sr.top }; ScreenToClient(ccparent, &tl);
    CHECK(tl.x == 0 && sr.right - sr.left == pr.right && tl.y + (sr.bottom - sr.top) == pr.bottom && sr.bottom - sr.top > 10);
    WCHAR buf[64];
    /* the window text is part 0 */
    CHECK(SendMessageW(sb, SB_GETTEXTLENGTHW, 0, 0) == 5);
    CHECK(SendMessageW(sb, SB_GETTEXTW, 0, (LPARAM)buf) == 5 && !wcscmp(buf, L"Ready"));
    CHECK(GetWindowTextW(sb, buf, 64) == 5 && !wcscmp(buf, L"Ready"));
    /* parts */
    int parts[3] = { 100, 200, -1 }, got[4] = { 0 };
    CHECK(SendMessageW(sb, SB_SETPARTS, 3, (LPARAM)parts));
    CHECK(!SendMessageW(sb, SB_SETPARTS, 0, (LPARAM)parts));     /* failure: no parts */
    CHECK(!SendMessageW(sb, SB_SETPARTS, 257, (LPARAM)parts));   /* failure: too many */
    CHECK(SendMessageW(sb, SB_GETPARTS, 4, (LPARAM)got) == 3 && got[0] == 100 && got[1] == 200 && got[2] == -1);
    CHECK(SendMessageW(sb, SB_GETPARTS, 0, 0) == 3);
    RECT r;
    CHECK(SendMessageW(sb, SB_GETRECT, 1, (LPARAM)&r) && r.left == 102 && r.right == 200 && r.top == 2);
    CHECK(SendMessageW(sb, SB_GETRECT, 2, (LPARAM)&r) && r.left == 202 && r.right == pr.right);
    CHECK(!SendMessageW(sb, SB_GETRECT, 3, (LPARAM)&r));   /* failure: no such part */
    int borders[3];
    CHECK(SendMessageW(sb, SB_GETBORDERS, 0, (LPARAM)borders) && borders[0] == 0 && borders[1] == 2 && borders[2] == 2);
    /* text with drawing types; the length and type come back together */
    CHECK(SendMessageW(sb, SB_SETTEXTW, 1 | SBT_POPOUT, (LPARAM)L"Two\tcentre"));
    CHECK(SendMessageW(sb, SB_GETTEXTLENGTHW, 1, 0) == MAKELONG(10, SBT_POPOUT));
    CHECK(SendMessageW(sb, SB_GETTEXTW, 1, (LPARAM)buf) == MAKELONG(10, SBT_POPOUT) && !wcscmp(buf, L"Two\tcentre"));
    CHECK(SendMessageA(sb, SB_SETTEXTA, 2, (LPARAM)"ansi\x01"));   /* control characters become spaces */
    char abuf[64];
    CHECK(SendMessageA(sb, SB_GETTEXTA, 2, (LPARAM)abuf) == 5 && !strcmp(abuf, "ansi "));
    CHECK(!SendMessageW(sb, SB_SETTEXTW, 5, (LPARAM)L"x"));   /* failure: no such part */
    CHECK(SendMessageW(sb, SB_GETTEXTLENGTHW, 9, 0) == 0);
    /* owner-drawn parts keep the value and get WM_DRAWITEM */
    CHECK(SendMessageW(sb, SB_SETTEXTW, 0 | SBT_OWNERDRAW, 0x1234));
    CHECK(SendMessageW(sb, SB_GETTEXTW, 0, (LPARAM)buf) == 0x1234);
    nccn = 0;
    InvalidateRect(sb, NULL, TRUE); UpdateWindow(sb);
    int i = find_cc(WM_DRAWITEM, 0, 0);
    CHECK(i >= 0 && ccn[i].wp == 40 && ccn[i].a == 0 && ccn[i].b == 0x1234);
    /* icons: -1 is the simple part */
    HICON icon = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
    CHECK(SendMessageW(sb, SB_SETICON, 1, (LPARAM)icon) && SendMessageW(sb, SB_GETICON, 1, 0) == (LRESULT)icon);
    CHECK(!SendMessageW(sb, SB_SETICON, 7, (LPARAM)icon));   /* failure */
    /* simple mode */
    nccn = 0;
    CHECK(!SendMessageW(sb, SB_ISSIMPLE, 0, 0));
    SendMessageW(sb, SB_SIMPLE, TRUE, 0);
    CHECK(SendMessageW(sb, SB_ISSIMPLE, 0, 0) && count_cc(WM_NOTIFY, SBN_SIMPLEMODECHANGE) == 1);
    SendMessageW(sb, SB_SIMPLE, TRUE, 0);
    CHECK(count_cc(WM_NOTIFY, SBN_SIMPLEMODECHANGE) == 1);   /* no change, no notification */
    CHECK(SendMessageW(sb, SB_SETTEXTW, SB_SIMPLEID, (LPARAM)L"simple"));
    CHECK(SendMessageW(sb, SB_GETTEXTW, 0, (LPARAM)buf) == 6 && !wcscmp(buf, L"simple"));
    SendMessageW(sb, SB_SIMPLE, FALSE, 0);
    CHECK(SendMessageW(sb, SB_GETTEXTW, 1, (LPARAM)buf) == MAKELONG(10, SBT_POPOUT));
    /* the size grip resizes the parent */
    GetWindowRect(sb, &sr);
    CHECK(SendMessageW(sb, WM_NCHITTEST, 0, MAKELPARAM(sr.right - 3, sr.bottom - 3)) == HTBOTTOMRIGHT);
    CHECK(SendMessageW(sb, WM_NCHITTEST, 0, MAKELPARAM(sr.left + 3, sr.bottom - 3)) == HTCLIENT);
    /* a click: NM_CLICK with the part */
    nccn = 0;
    SendMessageW(sb, WM_LBUTTONUP, 0, MAKELPARAM(150, 5));
    i = find_cc(WM_NOTIFY, NM_CLICK, 0);
    CHECK(i >= 0 && ccn[i].a == 1);
    /* the parent's WM_SIZE moves it */
    MoveWindow(ccparent, 0, 0, 380, 260, TRUE);
    SendMessageW(sb, WM_SIZE, 0, 0);
    GetClientRect(ccparent, &pr); GetWindowRect(sb, &sr);
    CHECK(sr.right - sr.left == pr.right);
    /* SB_SETMINHEIGHT takes effect at the next WM_SIZE */
    SendMessageW(sb, SB_SETMINHEIGHT, 60, 0);
    SendMessageW(sb, WM_SIZE, 0, 0);
    GetWindowRect(sb, &sr);
    CHECK(sr.bottom - sr.top == 62);
    /* SBT_TOOLTIPS: a tooltip window, announced with NM_TOOLTIPSCREATED */
    nccn = 0;
    HWND sb2 = CreateWindowExW(0, STATUSCLASSNAMEW, NULL, WS_CHILD | SBT_TOOLTIPS, 0, 0, 0, 0, ccparent, (HMENU)41, NULL, NULL);
    i = find_cc(WM_NOTIFY, NM_TOOLTIPSCREATED, 0);
    CHECK(i >= 0 && IsWindow((HWND)ccn[i].lp));
    SendMessageW(sb2, SB_SETTIPTEXTW, 0, (LPARAM)L"tip zero");
    buf[0] = 0;
    SendMessageW(sb2, SB_GETTIPTEXTW, MAKEWPARAM(0, 64), (LPARAM)buf);
    CHECK(!wcscmp(buf, L"tip zero"));
    DestroyWindow(sb2);
    CHECK(i < 0 || !IsWindow((HWND)ccn[i].lp));   /* the tooltip goes with the status bar */
    DestroyWindow(sb);
    /* CreateStatusWindowA */
    HWND sa = CreateStatusWindowA(WS_CHILD, "ansi", ccparent, 42);
    CHECK(sa != NULL && SendMessageA(sa, SB_GETTEXTA, 0, (LPARAM)abuf) == 4 && !strcmp(abuf, "ansi"));
    DestroyWindow(sa);
}

/* ------------------------------------------------------------------ trackbar */

static void test_trackbar(void)
{
    HWND tb = CreateWindowExW(0, TRACKBAR_CLASSW, L"", WS_CHILD | WS_VISIBLE | TBS_AUTOTICKS | TBS_ENABLESELRANGE, 10, 10, 220, 30, ccparent, (HMENU)50, NULL, NULL);
    CHECK(tb != NULL);
    CHECK(SendMessageW(tb, TBM_GETRANGEMIN, 0, 0) == 0 && SendMessageW(tb, TBM_GETRANGEMAX, 0, 0) == 100);
    CHECK(SendMessageW(tb, TBM_GETPAGESIZE, 0, 0) == 20 && SendMessageW(tb, TBM_GETLINESIZE, 0, 0) == 1);
    /* TBM_SETRANGE: signed 16-bit limits; the page follows the range */
    SendMessageW(tb, TBM_SETRANGE, TRUE, MAKELPARAM(-10, 40));
    CHECK(SendMessageW(tb, TBM_GETRANGEMIN, 0, 0) == -10 && SendMessageW(tb, TBM_GETRANGEMAX, 0, 0) == 40 && SendMessageW(tb, TBM_GETPAGESIZE, 0, 0) == 10);
    CHECK(SendMessageW(tb, TBM_GETPOS, 0, 0) == 0);
    SendMessageW(tb, TBM_SETPOS, TRUE, 100);   /* failure case: clamped */
    CHECK(SendMessageW(tb, TBM_GETPOS, 0, 0) == 40);
    SendMessageW(tb, TBM_SETPOS, TRUE, -50);
    CHECK(SendMessageW(tb, TBM_GETPOS, 0, 0) == -10);
    SendMessageW(tb, TBM_SETRANGEMIN, TRUE, 0);
    CHECK(SendMessageW(tb, TBM_GETPOS, 0, 0) == 0);
    SendMessageW(tb, TBM_SETRANGEMAX, TRUE, 10);
    /* automatic tics every TBM_SETTICFREQ; both ends count in TBM_GETNUMTICS */
    SendMessageW(tb, TBM_SETTICFREQ, 2, 0);
    CHECK(SendMessageW(tb, TBM_GETNUMTICS, 0, 0) == 4 + 2);
    CHECK(SendMessageW(tb, TBM_GETTIC, 0, 0) == 2 && SendMessageW(tb, TBM_GETTIC, 3, 0) == 8);
    CHECK(SendMessageW(tb, TBM_GETTIC, 4, 0) == -1);   /* failure: no such tic */
    CHECK(SendMessageW(tb, TBM_SETTIC, 0, 5) && !SendMessageW(tb, TBM_SETTIC, 0, 11));   /* outside the range: refused */
    CHECK(SendMessageW(tb, TBM_GETTIC, 4, 0) == 5);   /* Win11 26100: insertion order */
    DWORD *tics = (DWORD *)SendMessageW(tb, TBM_GETPTICS, 0, 0);
    CHECK(tics != NULL);
    int p2 = (int)SendMessageW(tb, TBM_GETTICPOS, 0, 0), p8 = (int)SendMessageW(tb, TBM_GETTICPOS, 4, 0);
    CHECK(p2 > 0 && p8 > p2 && SendMessageW(tb, TBM_GETTICPOS, 9, 0) == -1);
    SendMessageW(tb, TBM_CLEARTICS, TRUE, 0);
    CHECK(SendMessageW(tb, TBM_GETNUMTICS, 0, 0) == 2);
    /* selection */
    SendMessageW(tb, TBM_SETSEL, TRUE, MAKELPARAM(2, 50));
    CHECK(SendMessageW(tb, TBM_GETSELSTART, 0, 0) == 2 && SendMessageW(tb, TBM_GETSELEND, 0, 0) == 10);
    SendMessageW(tb, TBM_CLEARSEL, TRUE, 0);
    CHECK(SendMessageW(tb, TBM_GETSELSTART, 0, 0) == 0 && SendMessageW(tb, TBM_GETSELEND, 0, 0) == 0);
    /* page and line sizes return the previous value; -1 restores the default page */
    CHECK(SendMessageW(tb, TBM_SETPAGESIZE, 0, 3) == 2 && SendMessageW(tb, TBM_GETPAGESIZE, 0, 0) == 3);
    CHECK(SendMessageW(tb, TBM_SETPAGESIZE, 0, -1) == 3 && SendMessageW(tb, TBM_GETPAGESIZE, 0, 0) == 2);
    CHECK(SendMessageW(tb, TBM_SETLINESIZE, 0, 2) == 1);
    /* thumb and channel rectangles */
    RECT th, ch;
    SendMessageW(tb, TBM_GETTHUMBRECT, 0, (LPARAM)&th); SendMessageW(tb, TBM_GETCHANNELRECT, 0, (LPARAM)&ch);
    CHECK(th.right > th.left && ch.right - ch.left > 150 && th.left >= ch.left);
    CHECK(SendMessageW(tb, TBM_GETTHUMBLENGTH, 0, 0) == 23);
    SendMessageW(tb, TBM_SETTHUMBLENGTH, 10, 0);   /* without TBS_FIXEDLENGTH: ignored */
    CHECK(SendMessageW(tb, TBM_GETTHUMBLENGTH, 0, 0) == 23);
    /* keyboard: WM_HSCROLL with the codes, TB_ENDTRACK on release; the trackbar is lParam */
    nccn = 0;
    SendMessageW(tb, WM_KEYDOWN, VK_RIGHT, 0);
    CHECK(SendMessageW(tb, TBM_GETPOS, 0, 0) == 2);
    SendMessageW(tb, WM_KEYUP, VK_RIGHT, 0);
    SendMessageW(tb, WM_KEYDOWN, VK_END, 0);
    SendMessageW(tb, WM_KEYDOWN, VK_END, 0);   /* already at the end: nothing */
    SendMessageW(tb, WM_KEYDOWN, VK_PRIOR, 0);
    CHECK(SendMessageW(tb, TBM_GETPOS, 0, 0) == 8);
    CHECK(nccn == 4 && ccn[0].msg == WM_HSCROLL && ccn[0].wp == TB_LINEDOWN && ccn[0].lp == (LPARAM)tb && ccn[1].wp == TB_ENDTRACK
          && ccn[2].wp == TB_BOTTOM && ccn[3].wp == TB_PAGEUP);
    SendMessageW(tb, WM_KEYDOWN, VK_HOME, 0);
    /* dragging the thumb: TB_THUMBTRACK while moving, TB_THUMBPOSITION and TB_ENDTRACK at the end */
    SendMessageW(tb, TBM_GETTHUMBRECT, 0, (LPARAM)&th);
    nccn = 0;
    int cy = (th.top + th.bottom) / 2;
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(th.left + 2, cy));
    CHECK(GetCapture() == tb);
    SendMessageW(tb, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(ch.right - 1, cy));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(ch.right - 1, cy));
    CHECK(SendMessageW(tb, TBM_GETPOS, 0, 0) == 10 && GetCapture() == NULL);
    CHECK(nccn >= 3 && LOWORD(ccn[0].wp) == TB_THUMBTRACK && HIWORD(ccn[0].wp) == 10);
    int k = find_cc(WM_HSCROLL, 0, 1);
    CHECK(k >= 0 && LOWORD(ccn[k].wp) == TB_THUMBPOSITION && HIWORD(ccn[k].wp) == 10 && LOWORD(ccn[k + 1].wp) == TB_ENDTRACK);
    CHECK(find_cc(WM_NOTIFY, NM_RELEASEDCAPTURE, 0) >= 0);
    /* a click beside the thumb pages towards it */
    nccn = 0;
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(ch.left + 2, cy));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(ch.left + 2, cy));
    CHECK(SendMessageW(tb, TBM_GETPOS, 0, 0) == 8 && nccn >= 2 && ccn[0].wp == TB_PAGEUP && ccn[1].wp == TB_ENDTRACK);
    /* vertical: WM_VSCROLL */
    HWND vt = CreateWindowExW(0, TRACKBAR_CLASSW, L"", WS_CHILD | WS_VISIBLE | TBS_VERT, 240, 10, 30, 150, ccparent, NULL, NULL, NULL);
    nccn = 0;
    SendMessageW(vt, WM_KEYDOWN, VK_DOWN, 0);
    CHECK(nccn == 1 && ccn[0].msg == WM_VSCROLL && ccn[0].wp == TB_LINEDOWN && SendMessageW(vt, TBM_GETPOS, 0, 0) == 1);
    /* buddies: placed on either side */
    HWND bud = CreateWindowExW(0, L"STATIC", L"lo", WS_CHILD | WS_VISIBLE, 0, 0, 20, 12, ccparent, NULL, NULL, NULL);
    CHECK(SendMessageW(tb, TBM_SETBUDDY, TRUE, (LPARAM)bud) == 0 && SendMessageW(tb, TBM_GETBUDDY, TRUE, 0) == (LRESULT)bud);
    RECT br, tr; GetWindowRect(bud, &br); GetWindowRect(tb, &tr);
    CHECK(br.right == tr.left);
    CHECK(SendMessageW(tb, TBM_GETBUDDY, FALSE, 0) == 0);
    DestroyWindow(bud); DestroyWindow(vt); DestroyWindow(tb);
}

/* ------------------------------------------------------------------ up-down */

static void test_updown(void)
{
    HWND ed = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"0", WS_CHILD | WS_VISIBLE, 10, 10, 80, 22, ccparent, (HMENU)60, NULL, NULL);
    HWND ud = CreateWindowExW(0, UPDOWN_CLASSW, NULL, WS_CHILD | WS_VISIBLE | UDS_ALIGNRIGHT | UDS_SETBUDDYINT | UDS_ARROWKEYS | UDS_AUTOBUDDY,
                              0, 0, 0, 0, ccparent, (HMENU)61, NULL, NULL);
    CHECK(ud != NULL);
    CHECK(SendMessageW(ud, UDM_GETBUDDY, 0, 0) == (LRESULT)ed);   /* UDS_AUTOBUDDY: the previous window */
    /* placed at the buddy's right edge; the buddy shrank */
    RECT er, ur; GetWindowRect(ed, &er); GetWindowRect(ud, &ur);
    CHECK(er.right - er.left == 80 - 16 && ur.left == er.right - 2 && ur.right - ur.left == 16 && ur.top == er.top && ur.bottom == er.bottom);
    /* the default range is 100..0 */
    CHECK(SendMessageW(ud, UDM_GETRANGE, 0, 0) == MAKELONG(0, 100));
    int lo = 0, hi = 0;
    SendMessageW(ud, UDM_GETRANGE32, (WPARAM)&lo, (LPARAM)&hi);
    CHECK(lo == 100 && hi == 0);
    SendMessageW(ud, UDM_SETRANGE, 0, MAKELPARAM(20, 0));   /* LOWORD upper, HIWORD lower */
    CHECK(SendMessageW(ud, UDM_GETRANGE, 0, 0) == MAKELONG(20, 0));
    /* UDM_SETPOS clamps, returns the previous position and writes the buddy */
    CHECK(SendMessageW(ud, UDM_SETPOS, 0, MAKELPARAM(5, 0)) == 0);
    WCHAR buf[32];
    GetWindowTextW(ed, buf, 32);
    CHECK(!wcscmp(buf, L"5"));
    CHECK(SendMessageW(ud, UDM_SETPOS, 0, MAKELPARAM(50, 0)) == 5 && SendMessageW(ud, UDM_GETPOS, 0, 0) == MAKELONG(20, 0));   /* failure: clamped */
    /* UDM_GETPOS reads the buddy; bad text reports an error in the high word */
    SetWindowTextW(ed, L"7");
    CHECK(SendMessageW(ud, UDM_GETPOS, 0, 0) == MAKELONG(7, 0));
    SetWindowTextW(ed, L"abc");
    CHECK(HIWORD(SendMessageW(ud, UDM_GETPOS, 0, 0)) != 0);
    BOOL err = FALSE;
    CHECK(SendMessageW(ud, UDM_GETPOS32, 0, (LPARAM)&err) == 7 && err);
    SetWindowTextW(ed, L"3");
    CHECK(SendMessageW(ud, UDM_GETPOS32, 0, (LPARAM)&err) == 3 && !err);
    /* arrow keys in the buddy step the value: UDN_DELTAPOS, then WM_VSCROLL SB_THUMBPOSITION */
    nccn = 0;
    SendMessageW(ed, WM_KEYDOWN, VK_UP, 0);
    GetWindowTextW(ed, buf, 32);
    CHECK(!wcscmp(buf, L"4"));
    int i = find_cc(WM_NOTIFY, UDN_DELTAPOS, 0);
    CHECK(i >= 0 && ccn[i].a == 3 && ccn[i].b == 1 && ccn[i].wp == 61);
    int j = find_cc(WM_VSCROLL, 0, 0);
    CHECK(j > i && LOWORD(ccn[j].wp) == SB_THUMBPOSITION && HIWORD(ccn[j].wp) == 4 && ccn[j].lp == (LPARAM)ud);
    /* the parent can refuse (WM_VSCROLL is still sent) or change the delta */
    deltapos_refuse = 1; nccn = 0;
    SendMessageW(ud, WM_KEYDOWN, VK_UP, 0);
    CHECK(SendMessageW(ud, UDM_GETPOS32, 0, 0) == 4 && count_cc(WM_VSCROLL, 0) == 1);
    deltapos_refuse = 0; deltapos_override = 10;
    SendMessageW(ud, WM_KEYDOWN, VK_UP, 0);
    CHECK(SendMessageW(ud, UDM_GETPOS32, 0, 0) == 14);
    deltapos_override = -12345;
    /* without UDS_WRAP the value stops at the ends; with it, it wraps */
    SendMessageW(ud, UDM_SETPOS32, 0, 20);
    SendMessageW(ud, WM_KEYDOWN, VK_UP, 0);
    CHECK(SendMessageW(ud, UDM_GETPOS32, 0, 0) == 20);
    SetWindowLongW(ud, GWL_STYLE, GetWindowLongW(ud, GWL_STYLE) | UDS_WRAP);
    SendMessageW(ud, WM_KEYDOWN, VK_UP, 0);
    CHECK(SendMessageW(ud, UDM_GETPOS32, 0, 0) == 0);
    /* mouse: the upper half steps up, the release sends SB_ENDSCROLL */
    GetClientRect(ud, &ur);
    nccn = 0;
    SendMessageW(ud, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(8, 3));
    CHECK(GetCapture() == ud && SendMessageW(ud, UDM_GETPOS32, 0, 0) == 1);
    SendMessageW(ud, WM_LBUTTONUP, 0, MAKELPARAM(8, 3));
    j = find_cc(WM_VSCROLL, 0, 0);
    CHECK(GetCapture() == NULL && count_cc(WM_VSCROLL, 0) == 2 && LOWORD(ccn[nccn - 1].wp) == SB_ENDSCROLL);
    SendMessageW(ud, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(8, ur.bottom - 3));
    SendMessageW(ud, WM_LBUTTONUP, 0, MAKELPARAM(8, ur.bottom - 3));
    CHECK(SendMessageW(ud, UDM_GETPOS32, 0, 0) == 0);
    /* base 16 */
    CHECK(SendMessageW(ud, UDM_SETBASE, 16, 0) == 10 && SendMessageW(ud, UDM_GETBASE, 0, 0) == 16);
    CHECK(SendMessageW(ud, UDM_SETBASE, 8, 0) == 0 && SendMessageW(ud, UDM_GETBASE, 0, 0) == 16);   /* failure: unsupported base */
    SendMessageW(ud, UDM_SETPOS32, 0, 11);
    GetWindowTextW(ed, buf, 32);
    CHECK(!wcscmp(buf, L"0x0000000B"));   /* eight digits (Win11 26100) */
    SendMessageW(ud, UDM_SETBASE, 10, 0);
    /* thousands separators */
    SendMessageW(ud, UDM_SETRANGE32, 0, 100000);
    SendMessageW(ud, UDM_SETPOS32, 0, 12345);
    GetWindowTextW(ed, buf, 32);
    CHECK(wcslen(buf) == 6 && buf[2] != '3' && !wcsncmp(buf, L"12", 2) && !wcscmp(buf + 3, L"345"));
    /* acceleration table */
    UDACCEL acc[2] = { { 0, 2 }, { 1, 10 } }, got[4];
    CHECK(SendMessageW(ud, UDM_GETACCEL, 4, (LPARAM)got) == 3 && got[1].nSec == 2 && got[1].nInc == 5);
    CHECK(SendMessageW(ud, UDM_SETACCEL, 2, (LPARAM)acc) && SendMessageW(ud, UDM_GETACCEL, 4, (LPARAM)got) == 2 && got[0].nInc == 2);
    SendMessageW(ud, UDM_SETPOS32, 0, 0);
    SendMessageW(ed, WM_KEYDOWN, VK_UP, 0);
    CHECK(SendMessageW(ud, UDM_GETPOS32, 0, 0) == 2);
    /* buddy change returns the old one */
    CHECK(SendMessageW(ud, UDM_SETBUDDY, 0, 0) == (LRESULT)ed && SendMessageW(ud, UDM_GETBUDDY, 0, 0) == 0);
    DestroyWindow(ud);
    /* CreateUpDownControl sets buddy, range and position */
    HWND ed2 = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE, 10, 50, 60, 20, ccparent, NULL, NULL, NULL);
    HWND ud2 = CreateUpDownControl(WS_CHILD | WS_VISIBLE | UDS_SETBUDDYINT | UDS_ALIGNLEFT, 0, 0, 0, 0, ccparent, 62, NULL, ed2, 50, 10, 30);
    CHECK(ud2 != NULL && SendMessageW(ud2, UDM_GETRANGE, 0, 0) == MAKELONG(50, 10) && SendMessageW(ud2, UDM_GETPOS, 0, 0) == MAKELONG(30, 0));
    GetWindowTextW(ed2, buf, 32);
    CHECK(!wcscmp(buf, L"30"));
    DestroyWindow(ud2); DestroyWindow(ed2); DestroyWindow(ed);
}

/* ------------------------------------------------------------------ hot key */

static void test_hotkey(void)
{
    HWND hk = CreateWindowExW(0, HOTKEY_CLASSW, L"", WS_CHILD | WS_VISIBLE, 10, 10, 150, 22, ccparent, (HMENU)70, NULL, NULL);
    CHECK(hk != NULL);
    CHECK(SendMessageW(hk, HKM_GETHOTKEY, 0, 0) == 0);
    SendMessageW(hk, HKM_SETHOTKEY, MAKEWORD('K', HOTKEYF_CONTROL | HOTKEYF_ALT), 0);
    CHECK(SendMessageW(hk, HKM_GETHOTKEY, 0, 0) == MAKEWORD('K', HOTKEYF_CONTROL | HOTKEYF_ALT));
    /* typing a key sets it, with EN_CHANGE to the parent */
    nccn = 0;
    set_key(VK_SHIFT, 1);
    SendMessageW(hk, WM_KEYDOWN, 'Q', 0);
    set_key(VK_SHIFT, 0);
    CHECK(SendMessageW(hk, HKM_GETHOTKEY, 0, 0) == MAKEWORD('Q', HOTKEYF_SHIFT));
    int i = find_cc(WM_COMMAND, 0, 0);
    CHECK(i >= 0 && HIWORD(ccn[i].wp) == EN_CHANGE && LOWORD(ccn[i].wp) == 70 && ccn[i].lp == (LPARAM)hk);
    /* rules: an unmodified key gets the fallback modifiers */
    SendMessageW(hk, HKM_SETRULES, HKCOMB_NONE | HKCOMB_S, MAKELPARAM(HOTKEYF_CONTROL, 0));
    SendMessageW(hk, WM_KEYDOWN, 'W', 0);
    CHECK(SendMessageW(hk, HKM_GETHOTKEY, 0, 0) == MAKEWORD('W', HOTKEYF_CONTROL));
    /* Backspace without modifiers clears it */
    SendMessageW(hk, WM_KEYDOWN, VK_BACK, 0);
    CHECK(SendMessageW(hk, HKM_GETHOTKEY, 0, 0) == 0);
    CHECK(SendMessageW(hk, WM_GETDLGCODE, 0, 0) == (DLGC_WANTCHARS | DLGC_WANTALLKEYS));
    DestroyWindow(hk);
}

/* ------------------------------------------------------------------ tooltips */

/* QPC, not GetTickCount: the tick count advances in timer-period steps (15.6 ms, as on Windows), so
 * a 100 ms wait measured with it can last 115 ms, past the tooltip's 100 ms leave check */
static void wait_pump(int ms)
{
    LARGE_INTEGER f, t0, t; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
    do { pump_msgs(); Sleep(5); QueryPerformanceCounter(&t); } while ((t.QuadPart - t0.QuadPart) * 1000 / f.QuadPart < ms);
    pump_msgs();
}
/* pumps until w is visible, up to max_ms: a tooltip shows after its initial delay (a timer), which
 * a loaded machine can deliver late; one that never shows still fails. The delay itself is checked
 * against a control: a 10 ms thread timer set at the same moment (a loaded machine delays both); the
 * tip has to show within 100 ms after the control fired (a 300 or 500 ms delay does not) */
static BOOL pump_until_visible(HWND w, int max_ms)
{
    LARGE_INTEGER f, t0, t, tc = { 0 }; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
    UINT_PTR ctl = SetTimer(NULL, 0, 10, NULL);
    BOOL vis = FALSE;
    do {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            if (m.message == WM_TIMER && !m.hwnd && m.wParam == ctl) { if (!tc.QuadPart) QueryPerformanceCounter(&tc); continue; }
            TranslateMessage(&m); DispatchMessageW(&m);
        }
        QueryPerformanceCounter(&t);
        if ((vis = IsWindowVisible(w))) break;
        Sleep(5);
    } while ((t.QuadPart - t0.QuadPart) * 1000 / f.QuadPart < max_ms);
    KillTimer(NULL, ctl);
    if (!vis) return FALSE;
    LONGLONG after = tc.QuadPart ? (t.QuadPart - tc.QuadPart) * 1000 / f.QuadPart : 0;
    if (after > 100) printf("tooltip shown %lld ms after a 10 ms control timer\n", after);
    return after <= 100;
}

static void test_tooltips(void)
{
    tip_org.x = tip_org.y = 0; ClientToScreen(ccparent, &tip_org);
    HWND tt = CreateWindowExW(0, TOOLTIPS_CLASSW, NULL, WS_POPUP | TTS_ALWAYSTIP, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
                              ccparent, NULL, NULL, NULL);
    CHECK(tt != NULL);
    /* the control makes itself a popup tool window (comctl32 v6 strips WS_BORDER) */
    CHECK((GetWindowLongW(tt, GWL_STYLE) & (WS_POPUP | WS_CLIPSIBLINGS)) == (WS_POPUP | WS_CLIPSIBLINGS) && (GetWindowLongW(tt, GWL_EXSTYLE) & WS_EX_TOOLWINDOW));
    CHECK(SendMessageW(tt, TTM_GETTOOLCOUNT, 0, 0) == 0);
    /* TTM_ADDTOOL: a rectangle, a callback tool, an ANSI tool; v5 caps cbSize at V2_SIZE */
    TTTOOLINFOW ti = { TTTOOLINFOW_V2_SIZE };
    ti.uFlags = 0; ti.hwnd = ccparent; ti.uId = 1; SetRect(&ti.rect, 10, 10, 60, 40); ti.lpszText = L"first tool"; ti.lParam = 77;
    CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti));
    TTTOOLINFOW bad = ti; bad.cbSize = sizeof bad + 8;
    CHECK(!SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&bad));   /* failure: cbSize > max */
    ti.uId = 2; SetRect(&ti.rect, 100, 10, 160, 40); ti.lpszText = LPSTR_TEXTCALLBACKW;
    CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti));
    TTTOOLINFOA ta = { TTTOOLINFOA_V2_SIZE };
    ta.hwnd = ccparent; ta.uId = 3; SetRect(&ta.rect, 200, 10, 260, 40); ta.lpszText = "ansi tool";
    CHECK(SendMessageA(tt, TTM_ADDTOOLA, 0, (LPARAM)&ta));
    CHECK(SendMessageW(tt, TTM_GETTOOLCOUNT, 0, 0) == 3);
    /* TTM_GETTOOLINFO / TTM_GETTEXT in both character sets */
    WCHAR buf[80]; char abuf[80];
    TTTOOLINFOW q = { TTTOOLINFOW_V2_SIZE }; q.hwnd = ccparent; q.uId = 1; q.lpszText = buf;
    CHECK(SendMessageW(tt, TTM_GETTOOLINFOW, 0, (LPARAM)&q) && !wcscmp(buf, L"first tool") && q.rect.right == 60 && q.lParam == 77);
    q.uId = 9;
    CHECK(!SendMessageW(tt, TTM_GETTOOLINFOW, 0, (LPARAM)&q));   /* failure: no such tool */
    q.uId = 3; buf[0] = 0;
    SendMessageW(tt, TTM_GETTEXTW, 80, (LPARAM)&q);
    CHECK(!wcscmp(buf, L"ansi tool"));
    TTTOOLINFOA qa = { TTTOOLINFOA_V2_SIZE }; qa.hwnd = ccparent; qa.uId = 1; qa.lpszText = abuf;
    SendMessageA(tt, TTM_GETTEXTA, 80, (LPARAM)&qa);
    CHECK(!strcmp(abuf, "first tool"));
    /* the callback asks the tool window (TTN_GETDISPINFOW: the parent is Unicode) */
    nccn = 0;
    q.uId = 2; buf[0] = 0;
    SendMessageW(tt, TTM_GETTEXTW, 80, (LPARAM)&q);
    CHECK(!wcscmp(buf, L"from callback") && count_cc(WM_NOTIFY, TTN_GETDISPINFOW) == 1);
    q.lpszText = buf;
    CHECK(SendMessageW(tt, TTM_GETTOOLINFOW, 0, (LPARAM)&q) && q.lpszText == LPSTR_TEXTCALLBACKW);
    /* TTF_DI_SETITEM keeps the answer: no more callbacks */
    tip_setitem = 1; q.lpszText = buf;
    SendMessageW(tt, TTM_GETTEXTW, 80, (LPARAM)&q);
    tip_setitem = 0; nccn = 0;
    q.lpszText = buf; buf[0] = 0;
    SendMessageW(tt, TTM_GETTEXTW, 80, (LPARAM)&q);
    CHECK(!wcscmp(buf, L"from callback") && count_cc(WM_NOTIFY, TTN_GETDISPINFOW) == 0);
    /* TTM_UPDATETIPTEXT, TTM_NEWTOOLRECT, TTM_ENUMTOOLS */
    TTTOOLINFOW u = { TTTOOLINFOW_V2_SIZE }; u.hwnd = ccparent; u.uId = 1; u.lpszText = L"renamed";
    SendMessageW(tt, TTM_UPDATETIPTEXTW, 0, (LPARAM)&u);
    SetRect(&u.rect, 10, 10, 80, 40);
    SendMessageW(tt, TTM_NEWTOOLRECTW, 0, (LPARAM)&u);
    q.uId = 1; q.lpszText = buf;
    CHECK(SendMessageW(tt, TTM_GETTOOLINFOW, 0, (LPARAM)&q) && !wcscmp(buf, L"renamed") && q.rect.right == 80);
    TTTOOLINFOW e = { TTTOOLINFOW_V2_SIZE }; e.lpszText = buf;
    CHECK(SendMessageW(tt, TTM_ENUMTOOLSW, 2, (LPARAM)&e) && e.uId == 3);
    CHECK(!SendMessageW(tt, TTM_ENUMTOOLSW, 3, (LPARAM)&e));   /* failure: past the end */
    /* TTM_HITTEST in client coordinates of the window */
    TTHITTESTINFOW hi = { ccparent, { 120, 20 } }; hi.ti.cbSize = TTTOOLINFOW_V2_SIZE;
    CHECK(SendMessageW(tt, TTM_HITTESTW, 0, (LPARAM)&hi) && hi.ti.uId == 2);
    hi.pt.x = 90;
    CHECK(!SendMessageW(tt, TTM_HITTESTW, 0, (LPARAM)&hi));
    /* delays: TTDT_AUTOMATIC derives the others */
    SendMessageW(tt, TTM_SETDELAYTIME, TTDT_AUTOMATIC, 300);
    CHECK(SendMessageW(tt, TTM_GETDELAYTIME, TTDT_INITIAL, 0) == 300 && SendMessageW(tt, TTM_GETDELAYTIME, TTDT_RESHOW, 0) == 60
          && SendMessageW(tt, TTM_GETDELAYTIME, TTDT_AUTOPOP, 0) == 3000);
    SendMessageW(tt, TTM_SETDELAYTIME, TTDT_INITIAL, 10);
    CHECK(SendMessageW(tt, TTM_GETDELAYTIME, TTDT_INITIAL, 0) == 10);
    /* colours, width, margins */
    SendMessageW(tt, TTM_SETTIPBKCOLOR, RGB(10, 20, 30), 0);
    CHECK(SendMessageW(tt, TTM_GETTIPBKCOLOR, 0, 0) == RGB(10, 20, 30));
    SendMessageW(tt, TTM_SETTIPTEXTCOLOR, RGB(250, 250, 250), 0);
    CHECK(SendMessageW(tt, TTM_GETTIPTEXTCOLOR, 0, 0) == RGB(250, 250, 250));
    CHECK(SendMessageW(tt, TTM_GETMAXTIPWIDTH, 0, 0) == -1);
    CHECK(SendMessageW(tt, TTM_SETMAXTIPWIDTH, 0, 300) == -1 && SendMessageW(tt, TTM_GETMAXTIPWIDTH, 0, 0) == 300);
    RECT mg = { 1, 2, 3, 4 }, got = { 0 };
    SendMessageW(tt, TTM_SETMARGIN, 0, (LPARAM)&mg); SendMessageW(tt, TTM_GETMARGIN, 0, (LPARAM)&got);
    CHECK(EqualRect(&mg, &got));
    SetRectEmpty(&mg); SendMessageW(tt, TTM_SETMARGIN, 0, (LPARAM)&mg);
    /* TTM_ADJUSTRECT converts both ways */
    RECT ar = { 10, 10, 50, 30 }, orig = ar;
    CHECK(SendMessageW(tt, TTM_ADJUSTRECT, TRUE, (LPARAM)&ar) && ar.left < 10 && ar.bottom > 30);
    SendMessageW(tt, TTM_ADJUSTRECT, FALSE, (LPARAM)&ar);
    CHECK(EqualRect(&ar, &orig));
    /* TTM_GETBUBBLESIZE: a wider text gives a wider bubble */
    q.uId = 1;
    LRESULT b1 = SendMessageW(tt, TTM_GETBUBBLESIZE, 0, (LPARAM)&q);
    u.lpszText = L"a much, much longer tool text"; SendMessageW(tt, TTM_UPDATETIPTEXTW, 0, (LPARAM)&u);
    LRESULT b2 = SendMessageW(tt, TTM_GETBUBBLESIZE, 0, (LPARAM)&q);
    CHECK(LOWORD(b1) > 10 && HIWORD(b1) > 8 && LOWORD(b2) > LOWORD(b1) && HIWORD(b2) == HIWORD(b1));
    /* relayed mouse movement shows the tip after the initial delay (TTN_SHOW), a click pops it (TTN_POP) */
    nccn = 0;
    MSG mm = { ccparent, WM_MOUSEMOVE, 0, MAKELPARAM(30, 20) };
    SendMessageW(tt, TTM_RELAYEVENT, 0, (LPARAM)&mm);
    CHECK(!IsWindowVisible(tt));
    CHECK(pump_until_visible(tt, 2000));   /* the initial delay is 10 ms; the automatic pop is 3 s away */
    CHECK(IsWindowVisible(tt) && count_cc(WM_NOTIFY, TTN_SHOW) == 1);
    TTTOOLINFOW cur = { TTTOOLINFOW_V2_SIZE }; cur.lpszText = buf;
    CHECK(SendMessageW(tt, TTM_GETCURRENTTOOLW, 0, (LPARAM)&cur) && cur.uId == 1);
    RECT wr; GetWindowRect(tt, &wr);
    CHECK(wr.right - wr.left == LOWORD(b2) && wr.bottom - wr.top == HIWORD(b2));
    mm.message = WM_LBUTTONDOWN;
    SendMessageW(tt, TTM_RELAYEVENT, 0, (LPARAM)&mm);
    CHECK(!IsWindowVisible(tt) && count_cc(WM_NOTIFY, TTN_POP) == 1);
    CHECK(!SendMessageW(tt, TTM_GETCURRENTTOOLW, 0, 0));   /* failure: nothing shown */
    /* TTM_ACTIVATE(FALSE): no tips */
    SendMessageW(tt, TTM_ACTIVATE, FALSE, 0);
    mm.message = WM_MOUSEMOVE; mm.lParam = MAKELPARAM(120, 20);
    SendMessageW(tt, TTM_RELAYEVENT, 0, (LPARAM)&mm);
    wait_pump(60);
    CHECK(!IsWindowVisible(tt));
    SendMessageW(tt, TTM_ACTIVATE, TRUE, 0);
    /* tracking: shown at once at the tracking position, TTN_SHOW may place it itself */
    TTTOOLINFOW tr = { TTTOOLINFOW_V2_SIZE }; tr.uFlags = TTF_TRACK | TTF_ABSOLUTE; tr.hwnd = ccparent; tr.uId = 4; tr.lpszText = L"tracking";
    CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&tr));
    SendMessageW(tt, TTM_TRACKPOSITION, 0, MAKELPARAM(tip_org.x + 40, tip_org.y + 50));
    SendMessageW(tt, TTM_TRACKACTIVATE, TRUE, (LPARAM)&tr);
    GetWindowRect(tt, &wr);
    CHECK(IsWindowVisible(tt) && wr.left == tip_org.x + 40 && wr.top == tip_org.y + 50);
    SendMessageW(tt, TTM_TRACKPOSITION, 0, MAKELPARAM(tip_org.x + 70, tip_org.y + 80));
    GetWindowRect(tt, &wr);
    CHECK(wr.left == tip_org.x + 70 && wr.top == tip_org.y + 80);
    tip_place = 1;
    SendMessageW(tt, TTM_UPDATE, 0, 0);
    tip_place = 0;
    /* an xdg_popup: the compositor confirms the place (configure), late on a loaded machine */
    wait_pump(150);
    GetWindowRect(tt, &wr);
    for (int i = 0; i < 40 && !(wr.left == tip_org.x + 5 && wr.top == tip_org.y + 6); i++) { wait_pump(50); GetWindowRect(tt, &wr); }
    CHECK(wr.left == tip_org.x + 5 && wr.top == tip_org.y + 6);
    SendMessageW(tt, TTM_TRACKACTIVATE, FALSE, (LPARAM)&tr);
    CHECK(!IsWindowVisible(tt));
    /* title */
    CHECK(SendMessageW(tt, TTM_SETTITLEW, TTI_INFO, (LPARAM)L"Title"));
    WCHAR tbuf[16]; TTGETTITLE gt = { sizeof gt, 0, 16, tbuf };
    SendMessageW(tt, TTM_GETTITLE, 0, (LPARAM)&gt);
    CHECK(gt.uTitleBitmap == TTI_INFO && !wcscmp(tbuf, L"Title"));
    /* TTM_DELTOOL */
    TTTOOLINFOW d = { TTTOOLINFOW_V2_SIZE }; d.hwnd = ccparent; d.uId = 2;
    SendMessageW(tt, TTM_DELTOOLW, 0, (LPARAM)&d);
    CHECK(SendMessageW(tt, TTM_GETTOOLCOUNT, 0, 0) == 3);
    d.uId = 2; d.lpszText = buf;
    CHECK(!SendMessageW(tt, TTM_GETTOOLINFOW, 0, (LPARAM)&d));
    /* TTF_SUBCLASS | TTF_IDISHWND: the tooltip watches the window's own mouse messages */
    HWND btn = CreateWindowExW(0, L"BUTTON", L"b", WS_CHILD | WS_VISIBLE, 300, 100, 50, 20, ccparent, NULL, NULL, NULL);
    TTTOOLINFOW sw = { TTTOOLINFOW_V2_SIZE }; sw.uFlags = TTF_IDISHWND | TTF_SUBCLASS; sw.hwnd = ccparent; sw.uId = (UINT_PTR)btn; sw.lpszText = L"button tip";
    CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&sw));
    SendMessageW(btn, WM_MOUSEMOVE, 0, MAKELPARAM(5, 5));
    CHECK(pump_until_visible(tt, 2000));
    SendMessageW(tt, TTM_POP, 0, 0);
    CHECK(!IsWindowVisible(tt));
    DestroyWindow(btn);
    DestroyWindow(tt);
}

/* ------------------------------------------------------------------ image lists: masks, copies, loading */

/* a 32-bpp top-down DIB section of w x h filled by f(x, y) */
static HBITMAP make_dib(int w, int h, DWORD (*f)(int, int), DWORD **bits_out)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB } };
    DWORD *bits = NULL;
    HBITMAP b = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) bits[y * w + x] = f(x, y);
    if (bits_out) *bits_out = bits;
    return b;
}
/* two 16x16 images: red and green squares on magenta */
static DWORD two_images(int x, int y) { int lx = x % 16; if (lx < 4 || lx >= 12 || y < 4 || y >= 12) return 0xFF00FF; return x < 16 ? 0xFF0000 : 0x00FF00; }
static DWORD dc_pixel(HDC dc, int x, int y) { COLORREF c = GetPixel(dc, x, y); return (GetRValue(c) << 16) | (GetGValue(c) << 8) | GetBValue(c); }

typedef BOOL (WINAPI *il_rect_t)(HIMAGELIST, int, RECT *);
typedef DWORD (WINAPI *il_flags_t)(HIMAGELIST);
static void test_imagelist_more(void)
{
    DWORD *tbits;
    HBITMAP target = make_dib(32, 32, two_images, &tbits);
    HDC dc = CreateCompatibleDC(NULL);
    SelectObject(dc, target);
    /* regression: the list kept the caller's HBITMAP, which applications delete right after adding */
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
    HBITMAP strip = make_dib(32, 16, two_images, NULL);
    CHECK(ImageList_AddMasked(il, strip, RGB(255, 0, 255)) == 0 && ImageList_GetImageCount(il) == 2);
    DeleteObject(strip);
    for (int i = 0; i < 32 * 32; i++) tbits[i] = 0x0000FF;
    CHECK(ImageList_Draw(il, 1, dc, 0, 0, ILD_TRANSPARENT));
    CHECK(dc_pixel(dc, 8, 8) == 0x00FF00);   /* the second image */
    CHECK(dc_pixel(dc, 1, 1) == 0x0000FF);   /* the masked corner shows the target */
    /* ILD_NORMAL with a background colour: the mask shows that colour */
    CHECK(ImageList_SetBkColor(il, RGB(255, 255, 0)) == CLR_NONE && ImageList_GetBkColor(il) == RGB(255, 255, 0));
    CHECK(ImageList_Draw(il, 0, dc, 16, 0, ILD_NORMAL));
    CHECK(dc_pixel(dc, 24, 8) == 0xFF0000 && dc_pixel(dc, 17, 1) == 0xFFFF00);
    /* ILD_IMAGE ignores the mask (AddMasked zeroes masked pixels in the image bitmap on Win11) */
    CHECK(ImageList_Draw(il, 0, dc, 0, 16, ILD_IMAGE));
    CHECK(dc_pixel(dc, 1, 17) == 0x000000);
    CHECK(!ImageList_Draw(il, 2, dc, 0, 0, ILD_NORMAL));   /* failure: no such image */
    /* a list without ILC_MASK draws the key colour too */
    HIMAGELIST nm = ImageList_Create(16, 16, ILC_COLOR32, 2, 2);
    strip = make_dib(32, 16, two_images, NULL);
    ImageList_AddMasked(nm, strip, RGB(255, 0, 255));
    for (int i = 0; i < 32 * 32; i++) tbits[i] = 0x0000FF;
    ImageList_Draw(nm, 0, dc, 0, 0, ILD_TRANSPARENT);
    CHECK(dc_pixel(dc, 1, 1) == 0xFF00FF);
    /* a 1-bpp mask strip: Win11 convention 0 = opaque (image 0), 1 = transparent (image 1) */
    HIMAGELIST ml = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
    BYTE mbits[16 * 4] = { 0 };
    for (int y = 0; y < 16; y++) { mbits[y * 4 + 2] = 0xFF; mbits[y * 4 + 3] = 0xFF; }
    HBITMAP mask = CreateBitmap(32, 16, 1, 1, mbits);
    CHECK(ImageList_Add(ml, strip, mask) == 0);
    DeleteObject(mask); DeleteObject(strip);
    for (int i = 0; i < 32 * 32; i++) tbits[i] = 0x0000FF;
    ImageList_Draw(ml, 0, dc, 0, 0, ILD_TRANSPARENT);
    ImageList_Draw(ml, 1, dc, 16, 0, ILD_TRANSPARENT);
    CHECK(dc_pixel(dc, 1, 1) == 0xFF00FF && dc_pixel(dc, 24, 8) == 0x0000FF);
    /* rectangles, flags, overlays, copies, icons */
    RECT r;
    il_rect_t pImageList_GetImageRect = (il_rect_t)GetProcAddress(GetModuleHandleW(L"comctl32.dll"), "ImageList_GetImageRect");   /* undocumented */
    il_flags_t pImageList_GetFlags = (il_flags_t)GetProcAddress(GetModuleHandleW(L"comctl32.dll"), "ImageList_GetFlags");
    CHECK(pImageList_GetImageRect && pImageList_GetFlags);
    CHECK(pImageList_GetImageRect(il, 1, &r) && r.left == 0 && r.top == 16 && r.right == 16 && r.bottom == 32);
    CHECK(!pImageList_GetImageRect(il, 5, &r));
    CHECK(pImageList_GetFlags(il) == (ILC_COLOR32 | ILC_MASK));
    CHECK(ImageList_SetOverlayImage(il, 1, 1) && !ImageList_SetOverlayImage(il, 1, 16) && !ImageList_SetOverlayImage(il, 7, 2));
    CHECK(ImageList_Copy(il, 0, il, 1, ILCF_SWAP));
    for (int i = 0; i < 32 * 32; i++) tbits[i] = 0x0000FF;
    ImageList_Draw(il, 0, dc, 0, 0, ILD_TRANSPARENT);
    CHECK(dc_pixel(dc, 8, 8) == 0x00FF00);   /* swapped */
    CHECK(!ImageList_Copy(il, 0, il, 9, ILCF_MOVE));
    HICON icon = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
    CHECK(ImageList_AddIcon(il, icon) == 2 && ImageList_GetImageCount(il) == 3);
    /* ImageList_LoadImage from a .bmp file, cut into 16-wide images */
    WCHAR path[MAX_PATH]; GetTempPathW(MAX_PATH, path); wcscat(path, L"tt_il_test.bmp");
    {
        BYTE file[54 + 48 * 16 * 3];
        memset(file, 0, sizeof file);
        BITMAPFILEHEADER *fh = (BITMAPFILEHEADER *)file; BITMAPINFOHEADER *ih = (BITMAPINFOHEADER *)(file + 14);
        fh->bfType = 0x4D42; fh->bfSize = sizeof file; fh->bfOffBits = 54;
        ih->biSize = 40; ih->biWidth = 48; ih->biHeight = 16; ih->biPlanes = 1; ih->biBitCount = 24;
        HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD w; WriteFile(f, file, sizeof file, &w, NULL); CloseHandle(f);
    }
    HIMAGELIST li = ImageList_LoadImageW(NULL, path, 16, 1, CLR_DEFAULT, IMAGE_BITMAP, LR_LOADFROMFILE);
    int cx = 0, cy = 0;
    CHECK(li && ImageList_GetImageCount(li) == 3 && ImageList_GetIconSize(li, &cx, &cy) && cx == 16 && cy == 16);
    CHECK(ImageList_LoadImageW(NULL, L"no such file.bmp", 16, 1, CLR_NONE, IMAGE_BITMAP, LR_LOADFROMFILE) == NULL);   /* failure */
    DeleteFileW(path);
    ImageList_Destroy(li); ImageList_Destroy(il); ImageList_Destroy(nm); ImageList_Destroy(ml);
    DeleteDC(dc); DeleteObject(target);
}

/* ------------------------------------------------------------------ toolbar */

static void test_toolbar(void)
{
    /* defaults: 23x22 buttons for 16x16 bitmaps */
    HWND tb = CreateWindowExW(0, TOOLBARCLASSNAMEW, NULL, WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, ccparent, (HMENU)80, NULL, NULL);
    CHECK(tb != NULL);
    CHECK(GetWindowLongW(tb, GWL_STYLE) & CCS_TOP);   /* default alignment */
    CHECK(SendMessageW(tb, TB_GETBUTTONSIZE, 0, 0) == MAKELONG(23, 22));
    CHECK(SendMessageW(tb, TB_BUTTONCOUNT, 0, 0) == 0);
    SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    /* bitmaps: the first index of the added images; the same bitmap again gives its old index */
    HBITMAP strip = make_dib(48, 16, two_images, NULL);
    TBADDBITMAP ab = { NULL, (UINT_PTR)strip };
    CHECK(SendMessageW(tb, TB_ADDBITMAP, 3, (LPARAM)&ab) == 0);
    CHECK(SendMessageW(tb, TB_ADDBITMAP, 3, (LPARAM)&ab) == 0);
    TBADDBITMAP std = { HINST_COMMCTRL, IDB_STD_SMALL_COLOR };
    CHECK(SendMessageW(tb, TB_ADDBITMAP, 0, (LPARAM)&std) == 3);
    TBADDBITMAP bad = { HINST_COMMCTRL, 77 };
    CHECK(SendMessageW(tb, TB_ADDBITMAP, 0, (LPARAM)&bad) == -1);   /* failure: unknown standard bitmap */
    CHECK(ImageList_GetImageCount((HIMAGELIST)SendMessageW(tb, TB_GETIMAGELIST, 0, 0)) == 3 + 15);
    /* strings */
    CHECK(SendMessageW(tb, TB_ADDSTRINGW, 0, (LPARAM)L"&Open\0Save\0") == 0);
    CHECK(SendMessageW(tb, TB_ADDSTRINGW, 0, (LPARAM)L"Third\0") == 2);
    WCHAR buf[64];
    CHECK(SendMessageW(tb, TB_GETSTRINGW, MAKEWPARAM(64, 1), (LPARAM)buf) == 4 && !wcscmp(buf, L"Save"));
    CHECK(SendMessageW(tb, TB_GETSTRINGW, MAKEWPARAM(64, 9), (LPARAM)buf) == -1);
    /* buttons */
    TBBUTTON b[5] = {
        { 0, 101, TBSTATE_ENABLED, BTNS_BUTTON, { 0 }, 11, 0 },
        { 0, 0, 0, BTNS_SEP, { 0 }, 0, -1 },
        { 1, 102, TBSTATE_ENABLED, BTNS_CHECK, { 0 }, 12, 1 },
        { 2, 103, TBSTATE_ENABLED, BTNS_DROPDOWN, { 0 }, 13, (INT_PTR)L"Menu" },
        { 1, 104, 0, BTNS_BUTTON, { 0 }, 14, -1 },
    };
    CHECK(SendMessageW(tb, TB_ADDBUTTONSW, 5, (LPARAM)b));
    CHECK(SendMessageW(tb, TB_BUTTONCOUNT, 0, 0) == 5);
    CHECK(SendMessageW(tb, TB_COMMANDTOINDEX, 103, 0) == 3 && SendMessageW(tb, TB_COMMANDTOINDEX, 999, 0) == -1);
    TBBUTTON got;
    CHECK(SendMessageW(tb, TB_GETBUTTON, 2, (LPARAM)&got) && got.idCommand == 102 && got.fsStyle == BTNS_CHECK && got.dwData == 12 && got.iString == 1);
    CHECK(!SendMessageW(tb, TB_GETBUTTON, 9, (LPARAM)&got));   /* failure */
    /* the text makes the buttons taller than the bitmap */
    LRESULT bs = SendMessageW(tb, TB_GETBUTTONSIZE, 0, 0);
    CHECK(HIWORD(bs) > 22 && LOWORD(bs) >= 23);
    RECT r0, r1, r2;
    CHECK(SendMessageW(tb, TB_GETITEMRECT, 0, (LPARAM)&r0) && SendMessageW(tb, TB_GETITEMRECT, 1, (LPARAM)&r1) && SendMessageW(tb, TB_GETITEMRECT, 2, (LPARAM)&r2));
    CHECK(r0.left == 0 && r0.right == LOWORD(bs) && r1.left == r0.right && r1.right - r1.left == 8 && r2.left == r1.right);
    CHECK(SendMessageW(tb, TB_GETRECT, 103, (LPARAM)&r1) && r1.right - r1.left == LOWORD(bs));   /* no arrow without TBSTYLE_EX_DRAWDDARROWS */
    CHECK(!SendMessageW(tb, TB_GETITEMRECT, 7, (LPARAM)&r1));
    /* button text: the string list or the button's own string */
    CHECK(SendMessageW(tb, TB_GETBUTTONTEXTW, 101, (LPARAM)buf) == 5 && !wcscmp(buf, L"&Open"));
    CHECK(SendMessageW(tb, TB_GETBUTTONTEXTW, 103, (LPARAM)buf) == 4 && !wcscmp(buf, L"Menu"));
    CHECK(SendMessageW(tb, TB_GETBUTTONTEXTW, 999, (LPARAM)buf) == -1);
    UINT cmd = 0;
    CHECK(SendMessageW(tb, TB_MAPACCELERATORW, 'o', (LPARAM)&cmd) && cmd == 101);
    CHECK(!SendMessageW(tb, TB_MAPACCELERATORW, 'z', (LPARAM)&cmd));
    /* states */
    CHECK(SendMessageW(tb, TB_GETSTATE, 104, 0) == 0 && SendMessageW(tb, TB_GETSTATE, 999, 0) == -1);
    CHECK(SendMessageW(tb, TB_ISBUTTONENABLED, 104, 0) == 0 && SendMessageW(tb, TB_ISBUTTONCHECKED, 999, 0) == -1);
    CHECK(SendMessageW(tb, TB_CHECKBUTTON, 102, TRUE) && SendMessageW(tb, TB_ISBUTTONCHECKED, 102, 0));
    CHECK(SendMessageW(tb, TB_SETSTATE, 102, TBSTATE_ENABLED) && SendMessageW(tb, TB_GETSTATE, 102, 0) == TBSTATE_ENABLED);
    CHECK(!SendMessageW(tb, TB_ENABLEBUTTON, 999, TRUE));   /* failure */
    /* hiding a button moves the ones after it */
    SendMessageW(tb, TB_HIDEBUTTON, 101, TRUE);
    CHECK(SendMessageW(tb, TB_ISBUTTONHIDDEN, 101, 0) && !SendMessageW(tb, TB_GETITEMRECT, 0, (LPARAM)&r0));
    SendMessageW(tb, TB_GETITEMRECT, 1, (LPARAM)&r1);
    CHECK(r1.left == 0);
    SendMessageW(tb, TB_HIDEBUTTON, 101, FALSE);
    /* hit-testing: a button's index, minus a separator's, -1 elsewhere */
    SendMessageW(tb, TB_GETITEMRECT, 2, (LPARAM)&r2);
    POINT pt = { r2.left + 3, r2.top + 3 };
    CHECK(SendMessageW(tb, TB_HITTEST, 0, (LPARAM)&pt) == 2);
    SendMessageW(tb, TB_GETITEMRECT, 1, (LPARAM)&r1);
    pt.x = r1.left + 2;
    CHECK(SendMessageW(tb, TB_HITTEST, 0, (LPARAM)&pt) == -1);   /* the separator at index 1 */
    pt.x = 5000;
    CHECK(SendMessageW(tb, TB_HITTEST, 0, (LPARAM)&pt) == -1);
    /* a click: TBN_BEGINDRAG, NM_LDOWN, NM_RELEASEDCAPTURE, TBN_ENDDRAG, WM_COMMAND, NM_CLICK */
    SendMessageW(tb, TB_GETITEMRECT, 0, (LPARAM)&r0);
    nccn = 0;
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r0.left + 3, r0.top + 3));
    CHECK(GetCapture() == tb && SendMessageW(tb, TB_ISBUTTONPRESSED, 101, 0));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(r0.left + 3, r0.top + 3));
    CHECK(GetCapture() == NULL && !SendMessageW(tb, TB_ISBUTTONPRESSED, 101, 0));
    int i = find_cc(WM_COMMAND, 0, 0);
    CHECK(i >= 0 && ccn[i].wp == MAKEWPARAM(101, BN_CLICKED) && ccn[i].lp == (LPARAM)tb);
    int bd = find_cc(WM_NOTIFY, TBN_BEGINDRAG, 0), ed = find_cc(WM_NOTIFY, TBN_ENDDRAG, 0), cl = find_cc(WM_NOTIFY, NM_CLICK, 0);
    CHECK(bd >= 0 && ccn[bd].a == 101 && ed > bd && ed < i && cl > i && ccn[cl].a == 101 && find_cc(WM_NOTIFY, NM_LDOWN, 0) > bd);
    /* released outside: no command */
    nccn = 0;
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r0.left + 3, r0.top + 3));
    SendMessageW(tb, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(r0.left + 3, r0.bottom + 30));
    CHECK(!SendMessageW(tb, TB_ISBUTTONPRESSED, 101, 0));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(r0.left + 3, r0.bottom + 30));
    CHECK(count_cc(WM_COMMAND, 0) == 0);
    /* a check button toggles; a disabled button sends nothing */
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r2.left + 3, r2.top + 3));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(r2.left + 3, r2.top + 3));
    CHECK(SendMessageW(tb, TB_ISBUTTONCHECKED, 102, 0));
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r2.left + 3, r2.top + 3));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(r2.left + 3, r2.top + 3));
    CHECK(!SendMessageW(tb, TB_ISBUTTONCHECKED, 102, 0));
    RECT r4; SendMessageW(tb, TB_GETITEMRECT, 4, (LPARAM)&r4);
    nccn = 0;
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r4.left + 3, r4.top + 3));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(r4.left + 3, r4.top + 3));
    CHECK(count_cc(WM_COMMAND, 0) == 0);
    /* drop-down: without TBSTYLE_EX_DRAWDDARROWS the whole button drops down (no command) */
    RECT r3; SendMessageW(tb, TB_GETITEMRECT, 3, (LPARAM)&r3);
    nccn = 0;
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r3.left + 3, r3.top + 3));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(r3.left + 3, r3.top + 3));
    i = find_cc(WM_NOTIFY, TBN_DROPDOWN, 0);
    CHECK(i >= 0 && ccn[i].a == 103 && count_cc(WM_COMMAND, 0) == 0);
    /* with the arrows the button grows by the arrow, and only the arrow drops down */
    CHECK(SendMessageW(tb, TB_SETEXTENDEDSTYLE, 0, TBSTYLE_EX_DRAWDDARROWS) == 0 && SendMessageW(tb, TB_GETEXTENDEDSTYLE, 0, 0) == TBSTYLE_EX_DRAWDDARROWS);
    SendMessageW(tb, TB_GETITEMRECT, 3, (LPARAM)&r3);
    CHECK(r3.right - r3.left == LOWORD(SendMessageW(tb, TB_GETBUTTONSIZE, 0, 0)) + 15);   /* Windows 11 26100, sweep173 wrap.v5|v6.*.DROPDOWN.DRAWDDARROWS.3_buttons: 38 for a 23 wide button */
    nccn = 0;
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r3.left + 3, r3.top + 3));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(r3.left + 3, r3.top + 3));
    CHECK(count_cc(WM_NOTIFY, TBN_DROPDOWN) == 0 && count_cc(WM_COMMAND, 0) == 1);
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r3.right - 3, r3.top + 3));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(r3.right - 3, r3.top + 3));
    CHECK(count_cc(WM_NOTIFY, TBN_DROPDOWN) == 1 && count_cc(WM_COMMAND, 0) == 1);
    /* TBDDRET_TREATPRESSED continues as a press */
    dropdown_ret = TBDDRET_TREATPRESSED; nccn = 0;
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r3.right - 3, r3.top + 3));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(r3.right - 3, r3.top + 3));
    dropdown_ret = 0;
    CHECK(count_cc(WM_NOTIFY, TBN_DROPDOWN) == 1 && count_cc(WM_COMMAND, 0) == 1);
    /* button info */
    TBBUTTONINFOW bi = { sizeof bi, TBIF_COMMAND | TBIF_IMAGE | TBIF_LPARAM | TBIF_STATE | TBIF_STYLE | TBIF_TEXT | TBIF_SIZE };
    bi.pszText = buf; bi.cchText = 64;
    CHECK(SendMessageW(tb, TB_GETBUTTONINFOW, 103, (LPARAM)&bi) == 3 && bi.idCommand == 103 && bi.iImage == 2 && bi.lParam == 13 && !wcscmp(buf, L"Menu")
          && bi.cx == r3.right - r3.left);
    bi.dwMask = TBIF_TEXT | TBIF_BYINDEX; buf[0] = 'x';
    CHECK(SendMessageW(tb, TB_GETBUTTONINFOW, 0, (LPARAM)&bi) == 0 && buf[0] == 0);   /* string-list text is not reported */
    bi.cbSize = sizeof bi - 4;
    CHECK(SendMessageW(tb, TB_GETBUTTONINFOW, 103, (LPARAM)&bi) == -1);   /* failure: cbSize */
    {
        struct { TBBUTTONINFOW bi; DWORD extra[2]; } ext = { { sizeof(TBBUTTONINFOW) + 8, TBIF_COMMAND | TBIF_LPARAM } };
        CHECK(SendMessageW(tb, TB_GETBUTTONINFOW, 103, (LPARAM)&ext.bi) == -1);
        struct { TBBUTTONINFOA bi; DWORD extra[2]; } exta = { { sizeof(TBBUTTONINFOA) + 8, TBIF_COMMAND | TBIF_LPARAM } };
        CHECK(SendMessageA(tb, TB_GETBUTTONINFOA, 103, (LPARAM)&exta.bi) == -1);
    }
    bi.cbSize = sizeof bi; bi.dwMask = TBIF_TEXT | TBIF_LPARAM; bi.pszText = L"Renamed"; bi.lParam = 99;
    CHECK(SendMessageW(tb, TB_SETBUTTONINFOW, 101, (LPARAM)&bi));
    CHECK(SendMessageW(tb, TB_GETBUTTONTEXTW, 101, (LPARAM)buf) == 7 && !wcscmp(buf, L"Renamed"));
    CHECK(!SendMessageW(tb, TB_SETBUTTONINFOW, 999, (LPARAM)&bi));
    /* ids and images */
    CHECK(SendMessageW(tb, TB_CHANGEBITMAP, 101, 2) && SendMessageW(tb, TB_GETBITMAP, 101, 0) == 2 && SendMessageW(tb, TB_GETBITMAP, 999, 0) == -1);
    CHECK(SendMessageW(tb, TB_SETCMDID, 4, 105) && SendMessageW(tb, TB_COMMANDTOINDEX, 105, 0) == 4);
    CHECK(SendMessageW(tb, TB_MOVEBUTTON, 4, 0) && SendMessageW(tb, TB_COMMANDTOINDEX, 105, 0) == 0);
    /* deleting: TBN_DELETINGBUTTON */
    nccn = 0;
    CHECK(SendMessageW(tb, TB_DELETEBUTTON, 0, 0) && SendMessageW(tb, TB_BUTTONCOUNT, 0, 0) == 4);
    i = find_cc(WM_NOTIFY, TBN_DELETINGBUTTON, 0);
    CHECK(i >= 0 && ccn[i].a == 105);
    CHECK(!SendMessageW(tb, TB_DELETEBUTTON, 9, 0));
    /* padding, bitmap size, indent */
    CHECK(SendMessageW(tb, TB_GETPADDING, 0, 0) == MAKELONG(7, 6));
    CHECK(SendMessageW(tb, TB_SETPADDING, 0, MAKELPARAM(10, 8)) == MAKELONG(7, 6) && SendMessageW(tb, TB_GETPADDING, 0, 0) == MAKELONG(10, 8));
    CHECK(!SendMessageW(tb, TB_SETBITMAPSIZE, 0, MAKELPARAM(-2, 16)));   /* failure (< -1; -1 keeps current coordinate on Win11) */
    SendMessageW(tb, TB_SETINDENT, 12, 0);
    SendMessageW(tb, TB_GETITEMRECT, 0, (LPARAM)&r0);
    CHECK(r0.left == 12);
    /* TB_AUTOSIZE: across the top of the parent */
    SendMessageW(tb, TB_AUTOSIZE, 0, 0);
    RECT pr, wr; GetClientRect(ccparent, &pr); GetWindowRect(tb, &wr);
    POINT tl = { wr.left, wr.top }; ScreenToClient(ccparent, &tl);
    CHECK(wr.right - wr.left == pr.right && tl.x == 0 && tl.y == GetSystemMetrics(SM_CYEDGE));
    /* tooltips are made on demand and ask TBN_GETINFOTIP, then the parent */
    DestroyWindow(tb);
    nccn = 0;
    tb = CreateToolbarEx(ccparent, WS_CHILD | WS_VISIBLE | TBSTYLE_TOOLTIPS | TBSTYLE_FLAT, 80, 0, NULL, 0, b, 3, 0, 0, 16, 16, sizeof(TBBUTTON));
    CHECK(tb != NULL && SendMessageW(tb, TB_BUTTONCOUNT, 0, 0) == 3 && (GetWindowLongW(tb, GWL_STYLE) & TBSTYLE_TRANSPARENT));
    CHECK(count_cc(WM_NOTIFY, NM_TOOLTIPSCREATED) == 0);
    HWND tips = (HWND)SendMessageW(tb, TB_GETTOOLTIPS, 0, 0);
    CHECK(tips != NULL && count_cc(WM_NOTIFY, NM_TOOLTIPSCREATED) == 1 && SendMessageW(tips, TTM_GETTOOLCOUNT, 0, 0) == 2);
    TTTOOLINFOW ti = { TTTOOLINFOW_V2_SIZE }; ti.hwnd = tb; ti.uId = 101; ti.lpszText = buf; buf[0] = 0;
    SendMessageW(tips, TTM_GETTEXTW, 64, (LPARAM)&ti);
    CHECK(!wcscmp(buf, L"info tip"));
    ti.uId = 102; buf[0] = 0;
    SendMessageW(tips, TTM_GETTEXTW, 64, (LPARAM)&ti);
    CHECK(!wcscmp(buf, L"from callback"));
    /* flat toolbars hot-track: TBN_HOTITEMCHANGE */
    SendMessageW(tb, TB_GETITEMRECT, 0, (LPARAM)&r0);
    nccn = 0;
    SendMessageW(tb, WM_MOUSEMOVE, 0, MAKELPARAM(r0.left + 2, r0.top + 2));
    i = find_cc(WM_NOTIFY, TBN_HOTITEMCHANGE, 0);
    CHECK(i >= 0 && ccn[i].b == 101 && SendMessageW(tb, TB_GETHOTITEM, 0, 0) == 0);
    CHECK(SendMessageW(tb, TB_SETHOTITEM, -1, 0) == 0 && SendMessageW(tb, TB_GETHOTITEM, 0, 0) == -1);
    DestroyWindow(tb);
    CHECK(!IsWindow(tips));
    DeleteObject(strip);
}

/* ------------------------------------------------------------------ tab control */

static int tab_insert(HWND tab, int at, const WCHAR *text, LPARAM lp)
{
    TCITEMW it = { TCIF_TEXT | TCIF_PARAM }; it.pszText = (WCHAR *)text; it.lParam = lp;
    return (int)SendMessageW(tab, TCM_INSERTITEMW, at, (LPARAM)&it);
}

static void test_tab(void)
{
    nccn = 0;
    HWND tab = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE, 10, 10, 300, 150, ccparent, (HMENU)90, NULL, NULL);
    CHECK(tab != NULL);
    CHECK(SendMessageW(tab, TCM_GETITEMCOUNT, 0, 0) == 0 && SendMessageW(tab, TCM_GETCURSEL, 0, 0) == -1);
    /* the first item becomes the selection (no TCN_SELCHANGING/TCN_SELCHANGE on insert) */
    CHECK(tab_insert(tab, 0, L"General", 11) == 0);
    CHECK(SendMessageW(tab, TCM_GETCURSEL, 0, 0) == 0 && SendMessageW(tab, TCM_GETCURFOCUS, 0, 0) == 0);
    CHECK(count_cc(WM_NOTIFY, TCN_SELCHANGING) == 0 && count_cc(WM_NOTIFY, TCN_SELCHANGE) == 0);
    CHECK(tab_insert(tab, 5, L"Advanced", 22) == 1);   /* past the end: appended */
    CHECK(tab_insert(tab, 0, L"First", 33) == 0);      /* before the selection: it moves on */
    CHECK(SendMessageW(tab, TCM_GETCURSEL, 0, 0) == 1);
    TCITEMW bad = { TCIF_TEXT }; bad.pszText = L"x";
    CHECK(SendMessageW(tab, TCM_INSERTITEMW, -1, (LPARAM)&bad) == -1);   /* failure: negative index */
    CHECK(SendMessageW(tab, TCM_GETITEMCOUNT, 0, 0) == 3);
    /* items in both character sets */
    WCHAR buf[32]; char abuf[32];
    TCITEMW it = { TCIF_TEXT | TCIF_PARAM | TCIF_IMAGE }; it.pszText = buf; it.cchTextMax = 32;
    CHECK(SendMessageW(tab, TCM_GETITEMW, 2, (LPARAM)&it) && !wcscmp(buf, L"Advanced") && it.lParam == 22 && it.iImage == -1);
    CHECK(!SendMessageW(tab, TCM_GETITEMW, 3, (LPARAM)&it));   /* failure: no such item */
    TCITEMA ia = { TCIF_TEXT }; ia.pszText = abuf; ia.cchTextMax = 32;
    CHECK(SendMessageA(tab, TCM_GETITEMA, 0, (LPARAM)&ia) && !strcmp(abuf, "First"));
    ia.pszText = "Erste";
    CHECK(SendMessageA(tab, TCM_SETITEMA, 0, (LPARAM)&ia));
    it.mask = TCIF_TEXT;
    CHECK(SendMessageW(tab, TCM_GETITEMW, 0, (LPARAM)&it) && !wcscmp(buf, L"Erste"));
    /* state */
    it.mask = TCIF_STATE; it.dwState = TCIS_HIGHLIGHTED; it.dwStateMask = TCIS_HIGHLIGHTED;
    CHECK(SendMessageW(tab, TCM_SETITEMW, 1, (LPARAM)&it));
    it.dwState = 0; it.dwStateMask = 0xFF;
    CHECK(SendMessageW(tab, TCM_GETITEMW, 1, (LPARAM)&it) && (it.dwState & TCIS_HIGHLIGHTED) && (it.dwState & TCIS_BUTTONPRESSED));
    CHECK(SendMessageW(tab, TCM_HIGHLIGHTITEM, 1, MAKELPARAM(FALSE, 0)) && !SendMessageW(tab, TCM_HIGHLIGHTITEM, 7, MAKELPARAM(TRUE, 0)));
    /* item rectangles: left to right, from the selected-tab offset, sized by the text */
    RECT r0, r1, r2, rbad;
    CHECK(SendMessageW(tab, TCM_GETITEMRECT, 0, (LPARAM)&r0) && SendMessageW(tab, TCM_GETITEMRECT, 1, (LPARAM)&r1) && SendMessageW(tab, TCM_GETITEMRECT, 2, (LPARAM)&r2));
    CHECK(r0.left == 2 && r1.left == r0.right && r2.left == r1.right && r2.right - r2.left > r0.right - r0.left && r0.top == 2 && r0.bottom > 10);
    CHECK(!SendMessageW(tab, TCM_GETITEMRECT, 3, (LPARAM)&rbad));
    CHECK(SendMessageW(tab, TCM_GETROWCOUNT, 0, 0) == 1);
    /* hit-testing */
    TCHITTESTINFO hi = { { r2.left + 3, r2.top + 3 } };
    CHECK(SendMessageW(tab, TCM_HITTEST, 0, (LPARAM)&hi) == 2 && hi.flags == TCHT_ONITEM);
    hi.pt.y = 120;
    CHECK(SendMessageW(tab, TCM_HITTEST, 0, (LPARAM)&hi) == -1 && hi.flags == TCHT_NOWHERE);
    /* TCM_ADJUSTRECT: display rectangle and window rectangle are inverses */
    RECT ar = { 0, 0, 300, 150 }, orig = ar;
    SendMessageW(tab, TCM_ADJUSTRECT, FALSE, (LPARAM)&ar);
    CHECK(ar.left == 4 && ar.top == r0.bottom - r0.top + 4 && ar.right == 296 && ar.bottom == 146);
    SendMessageW(tab, TCM_ADJUSTRECT, TRUE, (LPARAM)&ar);
    CHECK(EqualRect(&ar, &orig));
    /* TCM_SETCURSEL: no notifications, the previous selection; bad indices give -1 */
    nccn = 0;
    CHECK(SendMessageW(tab, TCM_SETCURSEL, 2, 0) == 1 && SendMessageW(tab, TCM_GETCURSEL, 0, 0) == 2 && nccn == 0);
    CHECK(SendMessageW(tab, TCM_SETCURSEL, 9, 0) == -1 && SendMessageW(tab, TCM_GETCURSEL, 0, 0) == 2);
    /* a click: TCN_SELCHANGING, TCN_SELCHANGE; a refusing parent keeps the selection */
    nccn = 0;
    SendMessageW(tab, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r0.left + 3, r0.top + 5));
    SendMessageW(tab, WM_LBUTTONUP, 0, MAKELPARAM(r0.left + 3, r0.top + 5));
    CHECK(SendMessageW(tab, TCM_GETCURSEL, 0, 0) == 0);
    int a = find_cc(WM_NOTIFY, TCN_SELCHANGING, 0), b = find_cc(WM_NOTIFY, TCN_SELCHANGE, 0), c = find_cc(WM_NOTIFY, NM_CLICK, 0);
    CHECK(a >= 0 && b > a && c > b && ccn[a].wp == 90);
    /* keyboard: TCN_KEYDOWN first */
    nccn = 0;
    SendMessageW(tab, WM_KEYDOWN, VK_RIGHT, 0);
    CHECK(SendMessageW(tab, TCM_GETCURSEL, 0, 0) == 1 && find_cc(WM_NOTIFY, TCN_KEYDOWN, 0) == 0);
    SendMessageW(tab, WM_KEYDOWN, VK_END, 0);
    CHECK(SendMessageW(tab, TCM_GETCURSEL, 0, 0) == 2);
    /* TCM_SETCURFOCUS selects with notifications */
    nccn = 0;
    SendMessageW(tab, TCM_SETCURFOCUS, 0, 0);
    CHECK(SendMessageW(tab, TCM_GETCURSEL, 0, 0) == 0 && count_cc(WM_NOTIFY, TCN_SELCHANGE) == 1);
    /* deleting */
    CHECK(SendMessageW(tab, TCM_DELETEITEM, 0, 0) && SendMessageW(tab, TCM_GETCURSEL, 0, 0) == -1 && SendMessageW(tab, TCM_GETITEMCOUNT, 0, 0) == 2);
    CHECK(!SendMessageW(tab, TCM_DELETEITEM, 5, 0));
    SendMessageW(tab, TCM_SETCURSEL, 1, 0);
    CHECK(SendMessageW(tab, TCM_DELETEITEM, 0, 0) && SendMessageW(tab, TCM_GETCURSEL, 0, 0) == 0);
    CHECK(SendMessageW(tab, TCM_DELETEALLITEMS, 0, 0) && SendMessageW(tab, TCM_GETITEMCOUNT, 0, 0) == 0 && SendMessageW(tab, TCM_GETCURSEL, 0, 0) == -1);
    /* item extra bytes: only while empty */
    CHECK(SendMessageW(tab, TCM_SETITEMEXTRA, 2 * sizeof(LPARAM), 0));
    struct { TCITEMHEADERW h; LPARAM data[2]; } big = { { TCIF_TEXT | TCIF_PARAM, 0, 0, L"Big" }, { 5, 6 } };
    CHECK(SendMessageW(tab, TCM_INSERTITEMW, 0, (LPARAM)&big) == 0);
    struct { TCITEMHEADERW h; LPARAM data[2]; } back = { { TCIF_PARAM } };
    CHECK(SendMessageW(tab, TCM_GETITEMW, 0, (LPARAM)&back) && back.data[0] == 5 && back.data[1] == 6);
    CHECK(!SendMessageW(tab, TCM_SETITEMEXTRA, 4, 0));   /* failure: items exist */
    /* minimum width, fixed width with TCM_SETITEMSIZE */
    SendMessageW(tab, TCM_GETITEMRECT, 0, (LPARAM)&r0);
    SendMessageW(tab, TCM_SETMINTABWIDTH, 0, 150);
    SendMessageW(tab, TCM_GETITEMRECT, 0, (LPARAM)&r1);
    CHECK(r1.right - r1.left == 150);
    DestroyWindow(tab);
    tab = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | TCS_FIXEDWIDTH, 10, 10, 300, 150, ccparent, (HMENU)90, NULL, NULL);
    tab_insert(tab, 0, L"a", 0); tab_insert(tab, 1, L"bbbbbbbbbb", 0);
    SendMessageW(tab, TCM_SETITEMSIZE, 0, MAKELPARAM(70, 25));
    SendMessageW(tab, TCM_GETITEMRECT, 0, (LPARAM)&r0); SendMessageW(tab, TCM_GETITEMRECT, 1, (LPARAM)&r1);
    CHECK(r0.right - r0.left == 70 && r1.right - r1.left == 70 && r0.bottom - r0.top == 25);
    DestroyWindow(tab);
    /* multi-line rows */
    tab = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | TCS_MULTILINE, 10, 10, 200, 150, ccparent, (HMENU)90, NULL, NULL);
    for (int i = 0; i < 6; i++) tab_insert(tab, i, L"A long tab", i);
    CHECK(SendMessageW(tab, TCM_GETROWCOUNT, 0, 0) > 1);
    DestroyWindow(tab);
    /* a single line that does not fit scrolls with an up-down child */
    tab = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE, 10, 10, 120, 100, ccparent, (HMENU)90, NULL, NULL);
    for (int i = 0; i < 6; i++) tab_insert(tab, i, L"A long tab", i);
    HWND ud = GetDlgItem(tab, 1);
    CHECK(ud != NULL && IsWindowVisible(ud));
    SendMessageW(tab, WM_HSCROLL, MAKEWPARAM(SB_THUMBPOSITION, 2), (LPARAM)ud);
    SendMessageW(tab, TCM_GETITEMRECT, 2, (LPARAM)&r2);
    CHECK(r2.left == 2);   /* tab 2 leads now */
    DestroyWindow(tab);
}

/* ------------------------------------------------------------------ property sheets */

typedef struct { HWND page; int code; LPARAM lp; } psnote;
static psnote psn_log[256]; static int npsn;
static int ps_refuse_kill, ps_apply_ret, ps_querycancel, ps_setactive_ret[4], ps_cb_addref, ps_cb_release, ps_cb_create, ps_refuse_create, ps_sheet_cb[4];
static LPARAM ps_init_lparam[4]; static DWORD ps_init_extra[4];
static int ps_press_on_init = -1;
static int page_no(HWND page) { return (int)GetWindowLongPtrW(page, DWLP_USER); }
static INT_PTR CALLBACK ps_page_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_INITDIALOG) {
        PROPSHEETPAGEW *psp = (PROPSHEETPAGEW *)l;
        int n = (int)psp->lParam;
        SetWindowLongPtrW(h, DWLP_USER, n);
        if (n >= 0 && n < 4) { ps_init_lparam[n] = psp->lParam; ps_init_extra[n] = *(DWORD *)((BYTE *)psp + sizeof(PROPSHEETPAGEW)); }
        if (ps_press_on_init >= 0) PostMessageW(GetParent(h), PSM_PRESSBUTTON, ps_press_on_init, 0);
        return TRUE;
    }
    if (m != WM_NOTIFY) return FALSE;
    NMHDR *nm = (NMHDR *)l;
    if (npsn < 256) { psn_log[npsn].page = h; psn_log[npsn].code = (int)nm->code; psn_log[npsn].lp = ((PSHNOTIFY *)l)->lParam; npsn++; }
    LRESULT r = 0;
    switch ((int)nm->code) {
    case PSN_KILLACTIVE: r = ps_refuse_kill; break;
    case PSN_APPLY: r = ps_apply_ret; break;
    case PSN_QUERYCANCEL: r = ps_querycancel; break;
    case PSN_SETACTIVE: r = ps_setactive_ret[page_no(h) & 3]; break;
    default: return FALSE;
    }
    SetWindowLongPtrW(h, DWLP_MSGRESULT, r);
    return TRUE;
}
static UINT CALLBACK ps_page_cb(HWND h, UINT msg, PROPSHEETPAGEW *psp)
{
    (void)h; (void)psp;
    if (msg == PSPCB_ADDREF) ps_cb_addref++;
    else if (msg == PSPCB_RELEASE) ps_cb_release++;
    else if (msg == PSPCB_CREATE) { ps_cb_create++; return !ps_refuse_create; }
    return 1;
}
static int CALLBACK ps_sheet_callback(HWND h, UINT msg, LPARAM l)
{
    (void)l;
    if (msg < 4) ps_sheet_cb[msg] = h ? 2 : 1;
    return 0;
}
static int find_psn(int code, int from) { for (int i = from; i < npsn; i++) if (psn_log[i].code == code) return i; return -1; }
static int count_psn(int code) { int n = 0; for (int i = 0; i < npsn; i++) if (psn_log[i].code == code) n++; return n; }
/* a page template: WS_POPUP | WS_CAPTION (the sheet strips those), 150x100 dialog units, one static */
static WORD page_tmpl[64];
static const DLGTEMPLATE *make_page_template(void)
{
    WORD *p = page_tmpl;
    DLGTEMPLATE *t = (DLGTEMPLATE *)p;
    t->style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME; t->dwExtendedStyle = 0; t->cdit = 1; t->x = 0; t->y = 0; t->cx = 150; t->cy = 100;
    p = (WORD *)(t + 1);
    *p++ = 0; *p++ = 0;   /* no menu, default class */
    for (const WCHAR *s = L"Page"; ; s++) { *p++ = *s; if (!*s) break; }
    if ((ULONG_PTR)p & 2) p++;
    DLGITEMTEMPLATE *it = (DLGITEMTEMPLATE *)p;
    it->style = WS_CHILD | WS_VISIBLE; it->dwExtendedStyle = 0; it->x = 5; it->y = 5; it->cx = 60; it->cy = 10; it->id = 100;
    p = (WORD *)(it + 1);
    *p++ = 0xFFFF; *p++ = 0x0082;   /* STATIC */
    for (const WCHAR *s = L"hi"; ; s++) { *p++ = *s; if (!*s) break; }
    *p++ = 0;
    return (const DLGTEMPLATE *)page_tmpl;
}
typedef struct { PROPSHEETPAGEW psp; DWORD extra; } bigpage;
static void fill_page(bigpage *bp, int n, const WCHAR *title)
{
    memset(bp, 0, sizeof *bp);
    bp->psp.dwSize = sizeof *bp;   /* the application's data after the structure travels with the page */
    bp->psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE | PSP_USECALLBACK;
    bp->psp.pResource = make_page_template();
    bp->psp.pszTitle = title;
    bp->psp.pfnDlgProc = ps_page_proc;
    bp->psp.lParam = n;
    bp->psp.pfnCallback = ps_page_cb;
    bp->extra = 0xC0FFEE00 + (DWORD)n;
}

static void test_propsheet(void)
{
    /* CreatePropertySheetPage / DestroyPropertySheetPage */
    bigpage bp; fill_page(&bp, 0, L"One");
    ps_cb_addref = ps_cb_release = 0;
    HPROPSHEETPAGE hp = CreatePropertySheetPageW(&bp.psp);
    CHECK(hp != NULL && ps_cb_addref == 1);
    CHECK(DestroyPropertySheetPage(hp) && ps_cb_release == 1);
    CHECK(!DestroyPropertySheetPage(NULL));   /* failure */
    PROPSHEETPAGEW tiny = { 8 };
    CHECK(CreatePropertySheetPageW(&tiny) == NULL);   /* failure: too small */
    /* a modeless property sheet with two pages */
    bigpage pages[2]; fill_page(&pages[0], 0, L"One"); fill_page(&pages[1], 1, L"Two");
    PROPSHEETHEADERW h = { sizeof h };
    h.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS | PSH_USECALLBACK; h.hwndParent = ccparent; h.pszCaption = L"Sheet"; h.nPages = 2; h.ppsp = &pages[0].psp;
    h.pfnCallback = ps_sheet_callback;
    npsn = 0; memset(ps_sheet_cb, 0, sizeof ps_sheet_cb); ps_cb_create = 0;
    HWND sheet = (HWND)PropertySheetW(&h);
    CHECK(sheet != NULL && IsWindow(sheet));
    CHECK(ps_sheet_cb[PSCB_PRECREATE] == 1 && ps_sheet_cb[PSCB_INITIALIZED] == 2);
    WCHAR buf[64]; GetWindowTextW(sheet, buf, 64);
    CHECK(!wcscmp(buf, L"Sheet"));
    HWND tab = (HWND)SendMessageW(sheet, PSM_GETTABCONTROL, 0, 0);
    CHECK(tab != NULL && SendMessageW(tab, TCM_GETITEMCOUNT, 0, 0) == 2);
    CHECK(SendMessageW(sheet, WM_NOTIFY, 0, 0) == 0);   /* misuse: NULL NMHDR */
    TCITEMW ti = { TCIF_TEXT }; ti.pszText = buf; ti.cchTextMax = 64;
    CHECK(SendMessageW(tab, TCM_GETITEMW, 1, (LPARAM)&ti) && !wcscmp(buf, L"Two"));
    /* only the first page exists; it got the copy of its PROPSHEETPAGE with the trailing data */
    HWND p0 = (HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0);
    CHECK(p0 != NULL && GetParent(p0) == sheet && (GetWindowLongW(p0, GWL_STYLE) & (WS_CHILD | WS_CAPTION)) == WS_CHILD);
    CHECK(ps_init_lparam[0] == 0 && ps_init_extra[0] == 0xC0FFEE00 && ps_cb_create == 1);
    CHECK(SendMessageW(sheet, PSM_INDEXTOHWND, 1, 0) == 0 && SendMessageW(sheet, PSM_HWNDTOINDEX, (WPARAM)p0, 0) == 0);
    CHECK(find_psn(PSN_SETACTIVE, 0) >= 0 && psn_log[find_psn(PSN_SETACTIVE, 0)].page == p0);
    /* the page fills the tab's display area */
    RECT pr, tr; GetWindowRect(p0, &pr); GetWindowRect(tab, &tr);
    RECT dlu = { 0, 0, 150, 100 }; MapDialogRect(sheet, &dlu);
    CHECK(pr.right - pr.left == dlu.right && pr.bottom - pr.top == dlu.bottom && pr.left > tr.left && pr.top > tr.top && pr.right < tr.right);
    /* switching pages: PSN_KILLACTIVE, then PSN_SETACTIVE on the new page (created now) */
    npsn = 0;
    CHECK(SendMessageW(sheet, PSM_SETCURSEL, 1, 0));
    HWND p1 = (HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0);
    CHECK(p1 && p1 != p0 && !IsWindowVisible(p0) && IsWindowVisible(p1) && ps_init_extra[1] == 0xC0FFEE01);
    int k = find_psn(PSN_KILLACTIVE, 0), a = find_psn(PSN_SETACTIVE, 0);
    CHECK(k >= 0 && psn_log[k].page == p0 && a > k && psn_log[a].page == p1);
    CHECK(SendMessageW(tab, TCM_GETCURSEL, 0, 0) == 1);
    /* a page that refuses PSN_KILLACTIVE keeps the selection */
    ps_refuse_kill = 1;
    CHECK(!SendMessageW(sheet, PSM_SETCURSEL, 0, 0));   /* failure */
    CHECK((HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0) == p1);
    ps_refuse_kill = 0;
    /* PSM_CHANGED enables Apply; PSM_APPLY sends PSN_APPLY to every page; PSNRET_INVALID_NOCHANGEPAGE fails */
    HWND applyb = GetDlgItem(sheet, 0x3021);
    CHECK(applyb && !IsWindowEnabled(applyb));
    SendMessageW(sheet, PSM_CHANGED, (WPARAM)p1, 0);
    CHECK(IsWindowEnabled(applyb));
    npsn = 0;
    CHECK(SendMessageW(sheet, PSM_APPLY, 0, 0) && count_psn(PSN_APPLY) == 2 && !IsWindowEnabled(applyb));
    ps_apply_ret = PSNRET_INVALID_NOCHANGEPAGE;
    CHECK(!SendMessageW(sheet, PSM_APPLY, 0, 0));
    ps_apply_ret = 0;
    /* the page/index/id conversions */
    CHECK(SendMessageW(sheet, PSM_INDEXTOHWND, 1, 0) == (LRESULT)p1 && SendMessageW(sheet, PSM_PAGETOINDEX, 0, SendMessageW(sheet, PSM_INDEXTOPAGE, 1, 0)) == 1);
    /* adding and removing pages */
    bigpage third; fill_page(&third, 2, L"Three");
    HPROPSHEETPAGE h3 = CreatePropertySheetPageW(&third.psp);
    CHECK(SendMessageW(sheet, PSM_ADDPAGE, 0, (LPARAM)h3) && SendMessageW(tab, TCM_GETITEMCOUNT, 0, 0) == 3);
    SendMessageW(sheet, PSM_REMOVEPAGE, 2, 0);
    CHECK(SendMessageW(tab, TCM_GETITEMCOUNT, 0, 0) == 2);
    /* one premature page added twice: each slot gets its own window (the second took the first slot, orphaning its
     * window), and removing one slot leaves the page to the other */
    bigpage dup; fill_page(&dup, 2, L"Dup");
    dup.psp.dwFlags |= PSP_PREMATURE;
    HPROPSHEETPAGE hd = CreatePropertySheetPageW(&dup.psp);
    CHECK(SendMessageW(sheet, PSM_ADDPAGE, 0, (LPARAM)hd) && SendMessageW(sheet, PSM_ADDPAGE, 0, (LPARAM)hd));
    HWND d2 = (HWND)SendMessageW(sheet, PSM_INDEXTOHWND, 2, 0), d3 = (HWND)SendMessageW(sheet, PSM_INDEXTOHWND, 3, 0);
    CHECK(d2 && d3 && d2 != d3 && GetParent(d2) == sheet && GetParent(d3) == sheet);
    SendMessageW(sheet, PSM_REMOVEPAGE, 3, 0);
    CHECK(!IsWindow(d3) && IsWindow(d2));
    ps_refuse_create = 1;   /* a failed duplicate add drops its own slot, not the first copy */
    CHECK(!SendMessageW(sheet, PSM_ADDPAGE, 0, (LPARAM)hd) && IsWindow(d2) && SendMessageW(tab, TCM_GETITEMCOUNT, 0, 0) == 3);
    ps_refuse_create = 0;
    SendMessageW(sheet, PSM_REMOVEPAGE, 2, 0);
    CHECK(!IsWindow(d2) && SendMessageW(tab, TCM_GETITEMCOUNT, 0, 0) == 2);
    /* Cancel: PSN_QUERYCANCEL may refuse, else PSN_RESET; then the current page handle is NULL */
    ps_querycancel = 1; npsn = 0;
    SendMessageW(sheet, PSM_PRESSBUTTON, PSBTN_CANCEL, 0);
    CHECK(count_psn(PSN_QUERYCANCEL) == 1 && count_psn(PSN_RESET) == 0 && SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0) != 0);
    ps_querycancel = 0;
    /* OK: PSN_KILLACTIVE, PSN_APPLY with lParam TRUE, then done with result 1 */
    npsn = 0;
    SendMessageW(sheet, PSM_PRESSBUTTON, PSBTN_OK, 0);
    int ap = find_psn(PSN_APPLY, 0);
    CHECK(find_psn(PSN_KILLACTIVE, 0) >= 0 && ap >= 0 && psn_log[ap].lp == 1);
    CHECK(SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0) == 0 && SendMessageW(sheet, PSM_GETRESULT, 0, 0) == 1);
    ps_cb_release = 0;
    DestroyWindow(sheet);
    CHECK(ps_cb_release == 2);   /* the pages went with the sheet */

    /* a wizard: Back/Next/Finish, PSN_WIZNEXT, a page refusing PSN_SETACTIVE is skipped */
    bigpage wp[3]; fill_page(&wp[0], 0, L"A"); fill_page(&wp[1], 1, L"B"); fill_page(&wp[2], 2, L"C");
    PROPSHEETHEADERW wh = { sizeof wh };
    wh.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS | PSH_WIZARD; wh.hwndParent = ccparent; wh.nPages = 3; wh.ppsp = &wp[0].psp;
    npsn = 0;
    HWND wiz = (HWND)PropertySheetW(&wh);
    CHECK(wiz != NULL && SendMessageW(wiz, PSM_GETTABCONTROL, 0, 0) == 0);
    HWND back = GetDlgItem(wiz, 0x3023), nextb = GetDlgItem(wiz, 0x3024), fin = GetDlgItem(wiz, 0x3025);
    CHECK(back && nextb && fin && IsWindowVisible(nextb) && !IsWindowVisible(fin));
    SendMessageW(wiz, PSM_SETWIZBUTTONS, 0, PSWIZB_NEXT);
    CHECK(!IsWindowEnabled(back) && IsWindowEnabled(nextb));
    ps_setactive_ret[1] = -1;   /* page B does not want to be shown */
    npsn = 0;
    SendMessageW(wiz, PSM_PRESSBUTTON, PSBTN_NEXT, 0);
    ps_setactive_ret[1] = 0;
    CHECK(find_psn(PSN_WIZNEXT, 0) == 0);
    HWND cur = (HWND)SendMessageW(wiz, PSM_GETCURRENTPAGEHWND, 0, 0);
    CHECK(cur && SendMessageW(wiz, PSM_HWNDTOINDEX, (WPARAM)cur, 0) == 2);
    SendMessageW(wiz, PSM_SETWIZBUTTONS, 0, PSWIZB_BACK | PSWIZB_FINISH);
    CHECK(IsWindowVisible(fin) && !IsWindowVisible(nextb) && IsWindowEnabled(fin));
    SendMessageW(wiz, PSM_PRESSBUTTON, PSBTN_BACK, 0);
    CHECK(SendMessageW(wiz, PSM_HWNDTOINDEX, SendMessageW(wiz, PSM_GETCURRENTPAGEHWND, 0, 0), 0) == 1 && find_psn(PSN_WIZBACK, 0) >= 0);
    npsn = 0;
    SendMessageW(wiz, PSM_PRESSBUTTON, PSBTN_FINISH, 0);
    CHECK(count_psn(PSN_WIZFINISH) == 1 && SendMessageW(wiz, PSM_GETCURRENTPAGEHWND, 0, 0) == 0 && SendMessageW(wiz, PSM_GETRESULT, 0, 0) == 1);
    DestroyWindow(wiz);

    /* modal sheets: the result of OK is 1, of Cancel 0, PSM_REBOOTSYSTEM makes it ID_PSREBOOTSYSTEM */
    h.dwFlags = PSH_PROPSHEETPAGE; h.pfnCallback = NULL;
    ps_press_on_init = PSBTN_OK;
    CHECK(PropertySheetW(&h) == 1);
    CHECK(IsWindowEnabled(ccparent));   /* the owner is enabled again */
    ps_press_on_init = PSBTN_CANCEL;
    CHECK(PropertySheetW(&h) == 0);
    ps_press_on_init = -1;
    PROPSHEETHEADERW badh = h; badh.dwSize = 8;
    CHECK(PropertySheetW(&badh) == -1);   /* failure: header too small */
}

/* ------------------------------------------------------------------ label editing, insert marks */

static int le_refuse_begin, le_accept_end = 1, le_begin_count, le_end_count, le_end_null;
static WCHAR le_end_text[64], le_begin_text[64];
static LRESULT CALLBACK leparent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFYFORMAT && l == NF_QUERY) return NFR_UNICODE;
    if (m != WM_NOTIFY) return DefWindowProcW(h, m, w, l);
    NMHDR *nm = (NMHDR *)l;
    switch ((int)nm->code) {
    case LVN_BEGINLABELEDITW: { NMLVDISPINFOW *di = (NMLVDISPINFOW *)l; le_begin_count++; wcscpy(le_begin_text, di->item.pszText ? di->item.pszText : L"(null)"); return le_refuse_begin; }
    case LVN_ENDLABELEDITW: { NMLVDISPINFOW *di = (NMLVDISPINFOW *)l; le_end_count++; le_end_null = !di->item.pszText; if (di->item.pszText) wcscpy(le_end_text, di->item.pszText); return le_accept_end; }
    case TVN_BEGINLABELEDITW: { NMTVDISPINFOW *di = (NMTVDISPINFOW *)l; le_begin_count++; wcscpy(le_begin_text, di->item.pszText ? di->item.pszText : L"(null)"); return le_refuse_begin; }
    case TVN_ENDLABELEDITW: { NMTVDISPINFOW *di = (NMTVDISPINFOW *)l; le_end_count++; le_end_null = !di->item.pszText; if (di->item.pszText) wcscpy(le_end_text, di->item.pszText); return le_accept_end; }
    }
    return 0;
}

static void test_label_edit(void)
{
    WNDCLASSW pc = { 0 }; pc.lpfnWndProc = leparent_proc; pc.lpszClassName = L"LeParent";
    RegisterClassW(&pc);
    HWND parent = CreateWindowExW(0, L"LeParent", L"label edit", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, NULL, NULL);
    /* list view */
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_EDITLABELS, 0, 0, 300, 200, parent, (HMENU)5, NULL, NULL);
    LVCOLUMNW col = { LVCF_TEXT | LVCF_WIDTH }; col.pszText = L"Name"; col.cx = 120;
    ListView_InsertColumn(lv, 0, &col);
    insert(lv, 0, L"alpha", 1); insert(lv, 1, L"beta", 2);
    WCHAR buf[64];
    /* LVM_EDITLABEL: requires focus on Win11 26100; LVN_BEGINLABELEDIT with the text, an EDIT child with it selected */
    SetFocus(lv);
    le_begin_count = le_end_count = 0;
    HWND e = ListView_EditLabel(lv, 1);
    CHECK(e != NULL && le_begin_count == 1 && !wcscmp(le_begin_text, L"beta"));
    CHECK(ListView_GetEditControl(lv) == e && GetParent(e) == lv && GetFocus() == e);
    GetClassNameW(e, buf, 64);
    CHECK(!lstrcmpiW(buf, L"Edit"));
    GetWindowTextW(e, buf, 64);
    CHECK(!wcscmp(buf, L"beta"));
    RECT lr, er; ListView_GetItemRect(lv, 1, &lr, LVIR_LABEL); GetWindowRect(e, &er); MapWindowPoints(NULL, lv, (POINT *)&er, 2);
    CHECK(er.left == lr.left && er.top == lr.top);
    /* Enter accepts: LVN_ENDLABELEDIT with the new text, which the item keeps when the parent says so */
    SetWindowTextW(e, L"gamma");
    SendMessageW(e, WM_KEYDOWN, VK_RETURN, 0);
    pump_msgs();
    CHECK(le_end_count == 1 && !le_end_null && !wcscmp(le_end_text, L"gamma") && !IsWindow(e) && ListView_GetEditControl(lv) == NULL);
    CHECK(!wcscmp(text_of(lv, 1, 0), L"gamma") && GetFocus() == lv);
    /* the parent may reject the new text */
    le_accept_end = 0;
    e = ListView_EditLabel(lv, 1);
    SetWindowTextW(e, L"rejected");
    SendMessageW(e, WM_KEYDOWN, VK_RETURN, 0);
    pump_msgs();
    CHECK(!wcscmp(text_of(lv, 1, 0), L"gamma"));
    le_accept_end = 1;
    /* Escape cancels: pszText NULL, the text stays */
    le_end_count = 0;
    e = ListView_EditLabel(lv, 0);
    SetWindowTextW(e, L"nope");
    SendMessageW(e, WM_KEYDOWN, VK_ESCAPE, 0);
    pump_msgs();
    CHECK(le_end_count == 1 && le_end_null && !wcscmp(text_of(lv, 0, 0), L"alpha"));
    /* losing the focus accepts */
    e = ListView_EditLabel(lv, 0);
    SetWindowTextW(e, L"delta");
    SetFocus(lv);
    pump_msgs();
    CHECK(!IsWindow(e) && !wcscmp(text_of(lv, 0, 0), L"delta"));
    /* LVN_BEGINLABELEDIT can refuse; a bad index fails */
    le_refuse_begin = 1;
    CHECK(ListView_EditLabel(lv, 0) == NULL && ListView_GetEditControl(lv) == NULL);
    le_refuse_begin = 0;
    CHECK(ListView_EditLabel(lv, 9) == NULL);
    /* LVM_CANCELEDITLABEL, F2 */
    e = ListView_EditLabel(lv, 0);
    le_end_count = 0;
    ListView_CancelEditLabel(lv);
    CHECK(!IsWindow(e) && le_end_count == 1 && le_end_null);
    ListView_SetItemState(lv, 0, LVIS_FOCUSED | LVIS_SELECTED, LVIS_FOCUSED | LVIS_SELECTED);
    SendMessageW(lv, WM_KEYDOWN, VK_F2, 0);
    e = ListView_GetEditControl(lv);
    CHECK(e != NULL);
    /* deleting the edited item cancels */
    ListView_DeleteItem(lv, 0);
    CHECK(!IsWindow(e) && ListView_GetEditControl(lv) == NULL);
    /* a second click on the selected item's label starts editing after the double-click time */
    ListView_SetItemState(lv, 0, LVIS_FOCUSED | LVIS_SELECTED, LVIS_FOCUSED | LVIS_SELECTED);
    ListView_GetItemRect(lv, 0, &lr, LVIR_LABEL);
    SendMessageW(lv, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(lr.left + 3, lr.top + 3));
    SendMessageW(lv, WM_LBUTTONUP, 0, MAKELPARAM(lr.left + 3, lr.top + 3));
    CHECK(ListView_GetEditControl(lv) == NULL);
    wait_pump(GetDoubleClickTime() + 150);
    e = ListView_GetEditControl(lv);
    CHECK(e != NULL);
    if (e) SendMessageW(e, WM_KEYDOWN, VK_ESCAPE, 0);
    pump_msgs();
    /* insert marks */
    insert(lv, 1, L"two", 0); insert(lv, 2, L"three", 0);
    LVINSERTMARK im = { sizeof im, LVIM_AFTER, 1 };
    CHECK(ListView_SetInsertMark(lv, &im));
    LVINSERTMARK got = { sizeof got };
    CHECK(ListView_GetInsertMark(lv, &got) && got.iItem == 1 && got.dwFlags == LVIM_AFTER);
    RECT mr, ir; ListView_GetItemRect(lv, 1, &ir, LVIR_BOUNDS);
    CHECK(ListView_GetInsertMarkRect(lv, &mr) && mr.top == ir.bottom - 1 && mr.bottom == ir.bottom + 1);
    LVINSERTMARK badim = { 4 };
    CHECK(!ListView_SetInsertMark(lv, &badim));   /* failure: cbSize */
    POINT hp = { ir.left + 5, ir.top + 1 };
    LVINSERTMARK hit = { sizeof hit };
    CHECK(ListView_InsertMarkHitTest(lv, &hp, &hit) && hit.iItem == 1 && hit.dwFlags == 0);
    hp.y = ir.bottom - 1;
    CHECK(ListView_InsertMarkHitTest(lv, &hp, &hit) && hit.iItem == 1 && hit.dwFlags == LVIM_AFTER);
    CHECK(ListView_SetInsertMarkColor(lv, RGB(255, 0, 0)) == 0 && ListView_GetInsertMarkColor(lv) == RGB(255, 0, 0));
    UpdateWindow(lv);
    CHECK(pixel_of(lv, (mr.left + mr.right) / 2 + 20, mr.top) == RGB(255, 0, 0));
    im.iItem = -1;
    ListView_SetInsertMark(lv, &im);
    CHECK(!ListView_GetInsertMarkRect(lv, &mr));   /* no mark */
    DestroyWindow(lv);

    /* tree view */
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE | TVS_EDITLABELS | TVS_HASLINES, 0, 0, 250, 200, parent, (HMENU)6, NULL, NULL);
    HTREEITEM a = tv_add(tv, TVI_ROOT, TVI_LAST, L"apple", 1), b = tv_add(tv, TVI_ROOT, TVI_LAST, L"banana", 2);
    le_begin_count = le_end_count = 0;
    e = TreeView_EditLabel(tv, b);
    CHECK(e != NULL && le_begin_count == 1 && !wcscmp(le_begin_text, L"banana") && TreeView_GetEditControl(tv) == e && GetFocus() == e);
    SetWindowTextW(e, L"cherry");
    SendMessageW(e, WM_KEYDOWN, VK_RETURN, 0);
    pump_msgs();
    CHECK(le_end_count == 1 && !wcscmp(le_end_text, L"cherry") && !wcscmp(tv_text(tv, b), L"cherry") && !IsWindow(e));
    /* TVM_ENDEDITLABELNOW: TRUE cancels; FALSE without an edit */
    e = TreeView_EditLabel(tv, a);
    SetWindowTextW(e, L"nope");
    CHECK(TreeView_EndEditLabelNow(tv, TRUE) && le_end_null && !wcscmp(tv_text(tv, a), L"apple") && !IsWindow(e));
    CHECK(!TreeView_EndEditLabelNow(tv, FALSE));   /* failure: nothing to end */
    e = TreeView_EditLabel(tv, a);
    SetWindowTextW(e, L"apricot");
    CHECK(TreeView_EndEditLabelNow(tv, FALSE) && !wcscmp(tv_text(tv, a), L"apricot"));
    le_refuse_begin = 1;
    CHECK(TreeView_EditLabel(tv, a) == NULL);
    le_refuse_begin = 0;
    CHECK(TreeView_EditLabel(tv, (HTREEITEM)(ULONG_PTR)0x1234) == NULL);   /* failure: not an item */
    TreeView_SelectItem(tv, b);
    SendMessageW(tv, WM_KEYDOWN, VK_F2, 0);
    CHECK(TreeView_GetEditControl(tv) != NULL);
    TreeView_EndEditLabelNow(tv, TRUE);
    /* insert mark */
    CHECK(TreeView_SetInsertMark(tv, a, TRUE));
    CHECK(TreeView_SetInsertMarkColor(tv, RGB(0, 0, 255)) == 0 && TreeView_GetInsertMarkColor(tv) == RGB(0, 0, 255));
    RECT tr; TreeView_GetItemRect(tv, a, &tr, TRUE);
    UpdateWindow(tv);
    CHECK(pixel_of(tv, tr.left + 4, tr.bottom) == RGB(0, 0, 255));
    CHECK(!TreeView_SetInsertMark(tv, (HTREEITEM)(ULONG_PTR)0x1234, FALSE));   /* failure */
    CHECK(TreeView_SetInsertMark(tv, NULL, FALSE));   /* removes it */
    DestroyWindow(tv);
    DestroyWindow(parent);
}

/* ------------------------------------------------------------------ DPA, DSA, Str_SetPtr */

static int CALLBACK dpa_cmp(void *a, void *b, LPARAM lp) { (void)lp; return (int)(INT_PTR)a - (int)(INT_PTR)b; }
static int dpa_enum_sum;
static int CALLBACK dpa_enum(void *p, void *data) { dpa_enum_sum += (int)(INT_PTR)p; return (INT_PTR)data != (INT_PTR)p; }   /* stops at `data` */
static int CALLBACK dsa_enum(void *p, void *data) { (void)data; dpa_enum_sum += *(int *)p; return 1; }
static void *CALLBACK dpa_merge_cb(UINT msg, void *a, void *b, LPARAM lp) { (void)b; (void)lp; return msg == DPAMM_INSERT ? a : msg == DPAMM_MERGE ? a : NULL; }
typedef BOOL (WINAPI *str_setptrw_t)(WCHAR **, const WCHAR *);
typedef int (WINAPI *str_getptrw_t)(const WCHAR *, WCHAR *, int);

static void test_dpa_dsa(void)
{
    HDPA d = DPA_Create(4);
    CHECK(d != NULL && DPA_GetPtrCount(d) == 0);
    CHECK(DPA_InsertPtr(d, 0, (void *)30) == 0 && DPA_InsertPtr(d, 99, (void *)10) == 1 && DPA_InsertPtr(d, 1, (void *)20) == 1);
    CHECK(DPA_GetPtrCount(d) == 3 && DPA_GetPtr(d, 1) == (void *)20 && DPA_GetPtrPtr(d)[2] == (void *)10);   /* the header layout the SDK macros read */
    CHECK(DPA_InsertPtr(d, -1, (void *)1) == -1);   /* failure: negative index */
    CHECK(DPA_GetPtr(d, 3) == NULL && DPA_GetPtrIndex(d, (void *)10) == 2 && DPA_GetPtrIndex(d, (void *)77) == -1);
    CHECK(DPA_Sort(d, dpa_cmp, 0) && DPA_GetPtr(d, 0) == (void *)10 && DPA_GetPtr(d, 2) == (void *)30);
    CHECK(DPA_Search(d, (void *)20, 0, dpa_cmp, 0, DPAS_SORTED) == 1);
    CHECK(DPA_Search(d, (void *)25, 0, dpa_cmp, 0, DPAS_SORTED) == -1);
    CHECK(DPA_Search(d, (void *)25, 0, dpa_cmp, 0, DPAS_SORTED | DPAS_INSERTAFTER) == 2);   /* where it would go */
    CHECK(DPA_Search(d, (void *)30, 1, dpa_cmp, 0, 0) == 2);
    /* regression (#24): start == -1 starts at 0; start < -1 must not read OOB */
    CHECK(DPA_Search(d, (void *)10, -1, dpa_cmp, 0, 0) == 0);
    CHECK(DPA_Search(d, (void *)10, -2, dpa_cmp, 0, 0) == -1);
    CHECK(DPA_Search(d, (void *)10, -100, dpa_cmp, 0, 0) == -1);
    CHECK(DPA_SetPtr(d, 5, (void *)50) && DPA_GetPtrCount(d) == 6 && DPA_GetPtr(d, 4) == NULL);   /* past the end: grows */
    CHECK(!DPA_SetPtr(d, -1, NULL));
    CHECK(DPA_DeletePtr(d, 5) == (void *)50 && DPA_DeletePtr(d, 9) == NULL);
    DPA_DeletePtr(d, 4); DPA_DeletePtr(d, 3);
    dpa_enum_sum = 0;
    DPA_EnumCallback(d, dpa_enum, (void *)20);   /* stops after 20 */
    CHECK(dpa_enum_sum == 30);
    HDPA c = DPA_Clone(d, NULL);
    CHECK(c && DPA_GetPtrCount(c) == 3 && DPA_GetPtr(c, 2) == (void *)30);
    /* merge: the union of two sorted arrays */
    HDPA m = DPA_Create(4);
    DPA_InsertPtr(m, 0, (void *)15); DPA_InsertPtr(m, 1, (void *)30); DPA_InsertPtr(m, 2, (void *)40);
    CHECK(DPA_Merge(c, m, DPAM_SORTED | DPAM_UNION, dpa_cmp, dpa_merge_cb, 0));
    CHECK(DPA_GetPtrCount(c) == 5 && DPA_GetPtr(c, 1) == (void *)15 && DPA_GetPtr(c, 4) == (void *)40);
    CHECK(DPA_DeleteAllPtrs(c) && DPA_GetPtrCount(c) == 0);
    /* regression (#24): cloning an empty DPA succeeds cleanly */
    HDPA ec = DPA_Clone(c, NULL);
    CHECK(ec && DPA_GetPtrCount(ec) == 0);
    /* regression (Topic 396): DPA_Grow(INT_MAX) and extreme index must not overflow */
    CHECK(!DPA_Grow(ec, 0x7FFFFFFF));
    CHECK(!DPA_SetPtr(ec, 0x7FFFFFFF, (void *)1));
    {
        HANDLE sh = HeapCreate(0, 4096, 4096);
        HDPA sd = sh ? DPA_CreateEx(8, sh) : NULL;
        CHECK(sd && !DPA_SetPtr(sd, 0x7FFFFFF0, (void *)1));
        if (sd) DPA_Destroy(sd);
        if (sh) HeapDestroy(sh);
    }
    CHECK(DPA_Destroy(ec));
    CHECK(DPA_Destroy(c) && DPA_Destroy(m) && DPA_Destroy(d));
    /* DSA: fixed-size items */
    HDSA s = DSA_Create(sizeof(int) * 2, 2);
    CHECK(s != NULL && DSA_GetItemCount(s) == 0);
    /* regression (Topic 396): cloning an empty DSA and huge item_size overflow guard */
    HDSA es = DSA_Clone(s);
    CHECK(es != NULL && DSA_GetItemCount(es) == 0 && DSA_Destroy(es));
    HDSA huge = DSA_Create(0x40000000, 0x40000000);
    if (huge) {
        int dummy = 0;
        CHECK(!DSA_SetItem(huge, 0x40000000, &dummy));
        CHECK(!DSA_SetItem(huge, 0x7FFFFFF0, &dummy));
        CHECK(DSA_Destroy(huge));
    }
    int a[2] = { 1, 2 }, b2[2] = { 3, 4 }, out[2] = { 0 };
    CHECK(DSA_InsertItem(s, 0, a) == 0 && DSA_InsertItem(s, 0, b2) == 0 && DSA_InsertItem(s, 99, a) == 2);
    CHECK(DSA_GetItemCount(s) == 3 && DSA_GetItem(s, 0, out) && out[0] == 3 && out[1] == 4);
    CHECK(((int *)DSA_GetItemPtr(s, 1))[1] == 2 && DSA_GetItemPtr(s, 3) == NULL);
    CHECK(!DSA_GetItem(s, 7, out));   /* failure */
    b2[0] = 9;
    CHECK(DSA_SetItem(s, 2, b2) && ((int *)DSA_GetItemPtr(s, 2))[0] == 9);
    CHECK(DSA_DeleteItem(s, 0) == TRUE && DSA_GetItemCount(s) == 2 && DSA_DeleteItem(s, 5) == FALSE);
    dpa_enum_sum = 0;
    DSA_EnumCallback(s, dsa_enum, NULL);
    CHECK(dpa_enum_sum == 1 + 9);
    CHECK(DSA_DeleteAllItems(s) && DSA_GetItemCount(s) == 0);
    /* regression (#24): DSA_SetItem past count after deletions must zero intermediate gap slots */
    int fresh[2] = { 77, 88 };
    CHECK(DSA_SetItem(s, 2, fresh) && DSA_GetItemCount(s) == 3);
    CHECK(DSA_GetItem(s, 0, out) && out[0] == 0 && out[1] == 0);
    CHECK(DSA_GetItem(s, 1, out) && out[0] == 0 && out[1] == 0);
    CHECK(DSA_GetItem(s, 2, out) && out[0] == 77 && out[1] == 88);
    CHECK(DSA_Destroy(s));
    CHECK(DSA_Create(0, 1) == NULL);   /* failure: no item size */
    /* Str_SetPtrW / Str_GetPtrW (ordinals 236 / 235) */
    HMODULE cc = GetModuleHandleW(L"comctl32.dll");
    str_setptrw_t setp = (str_setptrw_t)GetProcAddress(cc, (LPCSTR)236);
    str_getptrw_t getp = (str_getptrw_t)GetProcAddress(cc, (LPCSTR)235);
    CHECK(setp && getp);
    if (setp && getp) {
        WCHAR *str = NULL, buf[8];
        CHECK(setp(&str, L"hello") && str && !wcscmp(str, L"hello"));
        /* Win11 26100 (windows-26100-x86_64.tsv comctl32:misc:199): Str_GetPtrW returns chars written incl. NUL */
        CHECK(getp(str, NULL, 0) == 6 && getp(str, buf, 4) == 4 && !wcscmp(buf, L"hel"));
        CHECK(setp(&str, NULL) && str == NULL);
        CHECK(!setp(NULL, L"x"));   /* failure */
    }
}

/* ------------------------------------------------------------------ SysLink */

static void test_syslink(void)
{
    /* SysLink is a comctl32 v6 class on Win11: activate a v6 context before registering/creating it */
    static const char mf_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <dependency><dependentAssembly>\r\n"
        "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\r\n"
        "  </dependentAssembly></dependency>\r\n"
        "</assembly>\r\n";
    char td[MAX_PATH], mp[MAX_PATH];
    mp[0] = 0;
    HANDLE hctx = INVALID_HANDLE_VALUE;
    ULONG_PTR cookie = 0;
    DWORD tn = GetTempPathA(sizeof(td), td);
    if (tn > 0 && tn < sizeof(td) - 32) {
        snprintf(mp, sizeof(mp), "%scc32_syslink_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, mf_xml, (DWORD)(sizeof(mf_xml) - 1), &wr, NULL);
            CloseHandle(hf);
            ACTCTXA ac;
            memset(&ac, 0, sizeof(ac));
            ac.cbSize = sizeof(ac);
            ac.lpSource = mp;
            hctx = CreateActCtxA(&ac);
            if (hctx != INVALID_HANDLE_VALUE && !ActivateActCtx(hctx, &cookie)) {
                ReleaseActCtx(hctx);
                hctx = INVALID_HANDLE_VALUE;
            }
        }
    }
    INITCOMMONCONTROLSEX icc_link = { sizeof(icc_link), ICC_LINK_CLASS };
    InitCommonControlsEx(&icc_link);
    nccn = 0;
    HWND lk = CreateWindowExW(0, WC_LINK, L"See <a href=\"https://example.org\" id=\"site\">the site</a> or <a>help</a>.",
                              WS_CHILD | WS_VISIBLE | WS_TABSTOP, 10, 10, 300, 40, ccparent, (HMENU)95, NULL, NULL);
    CHECK(lk != NULL);
    WCHAR buf[128];
    GetWindowTextW(lk, buf, 128);
    CHECK(!wcsncmp(buf, L"See <a href=", 12));   /* WM_GETTEXT keeps the markup */
    /* LM_GETITEM by index and by id */
    LITEM it = { LIF_ITEMINDEX | LIF_ITEMID | LIF_URL | LIF_STATE }; it.iLink = 0; it.stateMask = LIS_ENABLED | LIS_FOCUSED | LIS_VISITED;
    CHECK(SendMessageW(lk, LM_GETITEM, 0, (LPARAM)&it) && !wcscmp(it.szID, L"site") && !wcscmp(it.szUrl, L"https://example.org") && (it.state & LIS_ENABLED));
    LITEM byid = { LIF_ITEMID | LIF_URL }; wcscpy(byid.szID, L"site");
    CHECK(SendMessageW(lk, LM_GETITEM, 0, (LPARAM)&byid) && !wcscmp(byid.szUrl, L"https://example.org"));
    it.iLink = 2;
    CHECK(!SendMessageW(lk, LM_GETITEM, 0, (LPARAM)&it));   /* failure: two links */
    /* LM_SETITEM: state and URL */
    LITEM set = { LIF_ITEMINDEX | LIF_STATE | LIF_URL }; set.iLink = 1; set.state = LIS_VISITED; set.stateMask = LIS_VISITED; wcscpy(set.szUrl, L"help.html");
    CHECK(SendMessageW(lk, LM_SETITEM, 0, (LPARAM)&set));
    LITEM g1 = { LIF_ITEMINDEX | LIF_STATE | LIF_URL }; g1.iLink = 1; g1.stateMask = LIS_VISITED;
    CHECK(SendMessageW(lk, LM_GETITEM, 0, (LPARAM)&g1) && (g1.state & LIS_VISITED) && !wcscmp(g1.szUrl, L"help.html"));
    /* the ideal height: one line here, more when narrow */
    LRESULT one = SendMessageW(lk, LM_GETIDEALHEIGHT, 0, 0);
    SIZE sz;
    LRESULT narrow = SendMessageW(lk, LM_GETIDEALHEIGHT, 40, (LPARAM)&sz);
    CHECK(one > 5 && narrow > one && sz.cy == narrow);
    /* hit-testing and a click: NM_CLICK with the link (NMLINK) on release */
    LHITTESTINFO hi = { { 0, 0 } };
    int found = -1, fx = 0, fy = 0;
    for (int x = 0; x < 300 && found < 0; x += 2) { hi.pt.x = x; hi.pt.y = one / 2; if (SendMessageW(lk, LM_HITTEST, 0, (LPARAM)&hi)) { found = hi.item.iLink; fx = x; fy = one / 2; } }
    CHECK(found == 0 && !wcscmp(hi.item.szID, L"site"));
    hi.pt.x = 1; hi.pt.y = one / 2;
    CHECK(!SendMessageW(lk, LM_HITTEST, 0, (LPARAM)&hi));   /* "See" is no link */
    nccn = 0;
    SendMessageW(lk, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(fx, fy));
    SendMessageW(lk, WM_LBUTTONUP, 0, MAKELPARAM(fx, fy));
    int i = find_cc(WM_NOTIFY, NM_CLICK, 0);
    CHECK(i >= 0 && ccn[i].wp == 95);
    /* keyboard: Tab moves to the second link, Enter sends NM_RETURN */
    SendMessageW(lk, WM_KEYDOWN, VK_TAB, 0);
    LITEM f = { LIF_ITEMINDEX | LIF_STATE }; f.iLink = 1; f.stateMask = LIS_FOCUSED;
    CHECK(SendMessageW(lk, LM_GETITEM, 0, (LPARAM)&f) && (f.state & LIS_FOCUSED));
    nccn = 0;
    SendMessageW(lk, WM_KEYDOWN, VK_RETURN, 0);
    CHECK(find_cc(WM_NOTIFY, NM_RETURN, 0) >= 0);
    /* WM_SETTEXT parses again */
    SetWindowTextW(lk, L"<a id=\"x\">only</a>");
    LITEM x = { LIF_ITEMINDEX | LIF_ITEMID }; x.iLink = 0;
    CHECK(SendMessageW(lk, LM_GETITEM, 0, (LPARAM)&x) && !wcscmp(x.szID, L"x"));
    x.iLink = 1;
    CHECK(!SendMessageW(lk, LM_GETITEM, 0, (LPARAM)&x));
    DestroyWindow(lk);
    if (hctx != INVALID_HANDLE_VALUE) {
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hctx);
    }
    if (mp[0]) DeleteFileA(mp);
}

static UINT t402_destroy_code;
static int t402_destroy_cmd, t402_destroy_seen, t402_after_destroy_seen;
static int t402_mode;   /* 0=destroy on code, 1=tv insert under deleting parent, 2=lv delete item 0, 3=lv delete col 1, 4=tb delete all */
static HTREEITEM t402_reent_ins_ret;
static int CALLBACK t402_tv_destroy_cmp(LPARAM a, LPARAM b, LPARAM lParam)
{
    HWND tv = (HWND)(ULONG_PTR)lParam;
    if (tv && IsWindow(tv)) { t402_destroy_seen++; DestroyWindow(tv); }
    return (int)(a - b);
}
static LRESULT CALLBACK t402_reent_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFY && l) {
        NMHDR *nm = (NMHDR *)l;
        if (t402_destroy_code && nm->code == t402_destroy_code && IsWindow(nm->hwndFrom)) {
            if (t402_mode == 1 && nm->code == TVN_DELETEITEM) {
                NMTREEVIEWW *ntv = (NMTREEVIEWW *)l;
                TVINSERTSTRUCTW ins = { 0 };
                ins.hParent = ntv->itemOld.hItem;
                ins.hInsertAfter = TVI_LAST;
                ins.item.mask = TVIF_TEXT;
                ins.item.pszText = (LPWSTR)L"orphan";
                t402_reent_ins_ret = (HTREEITEM)SendMessageW(nm->hwndFrom, TVM_INSERTITEMW, 0, (LPARAM)&ins);
                t402_destroy_seen++;
                return 0;
            }
            if (t402_mode == 2 && nm->code == LVN_GETDISPINFOW) {
                t402_destroy_seen++;
                SendMessageW(nm->hwndFrom, LVM_DELETEITEM, 0, 0);
                return 0;
            }
            if (t402_mode == 3 && nm->code == LVN_GETDISPINFOW) {
                t402_destroy_seen++;
                SendMessageW(nm->hwndFrom, LVM_DELETECOLUMN, 1, 0);
                return 0;
            }
            if (t402_mode == 4 && nm->code == TBN_HOTITEMCHANGE) {
                t402_destroy_seen++;
                while (SendMessageW(nm->hwndFrom, TB_BUTTONCOUNT, 0, 0) > 0)
                    SendMessageW(nm->hwndFrom, TB_DELETEBUTTON, 0, 0);
                return 0;
            }
            t402_destroy_seen++;
            DestroyWindow(nm->hwndFrom);
            return 0;
        }
        if (t402_destroy_seen && nm->code != LVN_DELETEITEM && nm->code != LVN_DELETEALLITEMS && nm->code != TVN_DELETEITEM)
            t402_after_destroy_seen++;
    }
    if (m == WM_COMMAND && t402_destroy_cmd && LOWORD(w) == (WORD)t402_destroy_cmd && (HWND)l && IsWindow((HWND)l)) {
        t402_destroy_seen++;
        DestroyWindow((HWND)l);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_topic_402_reentrant_destroy(void)
{
    WNDCLASSW rwc = { 0, t402_reent_parent_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"Topic402ReentParent" };
    RegisterClassW(&rwc);
    HWND rp = CreateWindowExW(0, L"Topic402ReentParent", L"rp", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(rp != NULL);

    /* 1. SysHeader32 destroyed inside HDN_ITEMCHANGINGW during HDM_SETITEMW */
    HWND hd = CreateWindowExW(0, WC_HEADERW, L"", WS_CHILD | HDS_BUTTONS, 0, 0, 200, 24, rp, (HMENU)401, NULL, NULL);
    CHECK(hd != NULL);
    HDITEMW hi = { HDI_TEXT | HDI_WIDTH, 80, (LPWSTR)L"Col" };
    CHECK(SendMessageW(hd, HDM_INSERTITEMW, 0, (LPARAM)&hi) == 0);
    t402_destroy_code = HDN_ITEMCHANGINGW; t402_destroy_cmd = 0; t402_destroy_seen = t402_after_destroy_seen = 0;
    hi.cxy = 120;
    SendMessageW(hd, HDM_SETITEMW, 0, (LPARAM)&hi);
    CHECK(t402_destroy_seen == 1 && !IsWindow(hd) && t402_after_destroy_seen == 0);

    /* 2. SysListView32 destroyed inside LVN_ITEMCHANGING during LVM_SETITEMW */
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT, 0, 0, 200, 100, rp, (HMENU)402, NULL, NULL);
    CHECK(lv != NULL);
    LVITEMW li = { LVIF_TEXT, 0, 0, 0, 0, (LPWSTR)L"row0" };
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&li) == 0);
    t402_destroy_code = LVN_ITEMCHANGING; t402_destroy_cmd = 0; t402_destroy_seen = t402_after_destroy_seen = 0;
    li.pszText = (LPWSTR)L"row0_new";
    SendMessageW(lv, LVM_SETITEMW, 0, (LPARAM)&li);
    CHECK(t402_destroy_seen == 1 && !IsWindow(lv) && t402_after_destroy_seen == 0);

    /* 3. SysTreeView32 destroyed inside TVN_SELCHANGING and TVN_DELETEITEM (no double-free) */
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | TVS_HASBUTTONS | TVS_HASLINES, 0, 0, 200, 100, rp, (HMENU)403, NULL, NULL);
    CHECK(tv != NULL);
    TVINSERTSTRUCTW tis = { 0 };
    tis.hParent = TVI_ROOT; tis.hInsertAfter = TVI_LAST;
    tis.item.mask = TVIF_TEXT; tis.item.pszText = (LPWSTR)L"root";
    HTREEITEM ritem = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tis);
    CHECK(ritem != NULL);
    t402_destroy_code = TVN_SELCHANGING; t402_destroy_cmd = 0; t402_destroy_seen = t402_after_destroy_seen = 0;
    SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)ritem);
    CHECK(t402_destroy_seen == 1 && !IsWindow(tv) && t402_after_destroy_seen == 0);

    tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD, 0, 0, 200, 100, rp, (HMENU)404, NULL, NULL);
    CHECK(tv != NULL);
    ritem = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tis);
    CHECK(ritem != NULL);
    t402_destroy_code = TVN_DELETEITEM; t402_destroy_cmd = 0; t402_destroy_seen = t402_after_destroy_seen = 0;
    SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)ritem);
    CHECK(t402_destroy_seen == 1 && !IsWindow(tv));

    /* 4. ToolbarWindow32 destroyed inside TBN_DELETINGBUTTON and inside NM_RELEASEDCAPTURE on click */
    TBBUTTON tbb = { 0, 501, TBSTATE_ENABLED, BTNS_BUTTON, { 0 }, 0, (INT_PTR)L"Act" };
    HWND tb = CreateWindowExW(0, TOOLBARCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 200, 30, rp, (HMENU)405, NULL, NULL);
    CHECK(tb != NULL);
    SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    CHECK(SendMessageW(tb, TB_ADDBUTTONSW, 1, (LPARAM)&tbb));
    t402_destroy_code = TBN_DELETINGBUTTON; t402_destroy_cmd = 0; t402_destroy_seen = t402_after_destroy_seen = 0;
    SendMessageW(tb, TB_DELETEBUTTON, 0, 0);
    CHECK(t402_destroy_seen == 1 && !IsWindow(tb));

    tb = CreateWindowExW(0, TOOLBARCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 200, 30, rp, (HMENU)406, NULL, NULL);
    CHECK(tb != NULL);
    SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    CHECK(SendMessageW(tb, TB_ADDBUTTONSW, 1, (LPARAM)&tbb));
    RECT br = { 0 };
    CHECK(SendMessageW(tb, TB_GETITEMRECT, 0, (LPARAM)&br));
    t402_mode = 0;
    t402_destroy_code = NM_RELEASEDCAPTURE; t402_destroy_cmd = 0; t402_destroy_seen = t402_after_destroy_seen = 0;
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(br.left + 2, br.top + 2));
    SendMessageW(tb, WM_LBUTTONUP, 0, MAKELPARAM(br.left + 2, br.top + 2));
    CHECK(t402_destroy_seen == 1 && !IsWindow(tb) && t402_after_destroy_seen == 0);

    /* 5. Review H1: SysTreeView32 sort_kids cmp destroys TreeView; TVN_GETDISPINFOW destroys TreeView;
     *    TVN_DELETEITEM inserting child under deleting parent is rejected cleanly */
    tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD, 0, 0, 200, 100, rp, (HMENU)407, NULL, NULL);
    CHECK(tv != NULL);
    for (int k = 0; k < 3; k++) {
        TVINSERTSTRUCTW s = { 0 };
        s.hParent = TVI_ROOT; s.hInsertAfter = TVI_LAST;
        s.item.mask = TVIF_TEXT | TVIF_PARAM;
        s.item.pszText = (LPWSTR)(k == 0 ? L"c" : k == 1 ? L"a" : L"b");
        s.item.lParam = 3 - k;
        CHECK(SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&s) != 0);
    }
    t402_destroy_code = 0; t402_mode = 0; t402_destroy_seen = 0;
    TVSORTCB scb = { TVI_ROOT, t402_tv_destroy_cmp, (LPARAM)(ULONG_PTR)tv };
    SendMessageW(tv, TVM_SORTCHILDRENCB, 0, (LPARAM)&scb);
    CHECK(t402_destroy_seen == 1 && !IsWindow(tv));

    tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD, 0, 0, 200, 100, rp, (HMENU)408, NULL, NULL);
    CHECK(tv != NULL);
    {
        TVINSERTSTRUCTW s = { 0 };
        s.hParent = TVI_ROOT; s.hInsertAfter = TVI_LAST;
        s.item.mask = TVIF_TEXT | TVIF_PARAM; s.item.pszText = LPSTR_TEXTCALLBACKW; s.item.lParam = 123;
        HTREEITEM cb_it = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&s);
        CHECK(cb_it != NULL);
        t402_mode = 0; t402_destroy_code = TVN_GETDISPINFOW; t402_destroy_seen = 0;
        WCHAR buf[32] = { 0 };
        TVITEMW gi = { TVIF_TEXT | TVIF_PARAM | TVIF_IMAGE, cb_it, 0, 0, buf, 32 };
        CHECK(!SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)&gi));
        CHECK(t402_destroy_seen == 1 && !IsWindow(tv));
    }

    tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD, 0, 0, 200, 100, rp, (HMENU)409, NULL, NULL);
    CHECK(tv != NULL);
    ritem = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tis);
    CHECK(ritem != NULL);
    t402_mode = 1; t402_destroy_code = TVN_DELETEITEM; t402_destroy_seen = 0; t402_reent_ins_ret = (HTREEITEM)(ULONG_PTR)1;
    SendMessageW(tv, TVM_DELETEITEM, 0, (LPARAM)ritem);
    CHECK(t402_destroy_seen == 1 && t402_reent_ins_ret == NULL && SendMessageW(tv, TVM_GETCOUNT, 0, 0) == 0);
    DestroyWindow(tv);

    /* 6. Review H2: SysListView32 LVN_GETDISPINFOW deleting item / deleting column / destroying ListView */
    lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_REPORT, 0, 0, 200, 100, rp, (HMENU)410, NULL, NULL);
    CHECK(lv != NULL);
    {
        LVCOLUMNW col = { LVCF_TEXT | LVCF_WIDTH, 0, 80, (LPWSTR)L"C0" };
        CHECK(SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col) == 0);
        col.pszText = (LPWSTR)L"C1";
        CHECK(SendMessageW(lv, LVM_INSERTCOLUMNW, 1, (LPARAM)&col) == 1);
        LVITEMW it = { LVIF_TEXT | LVIF_PARAM, 0, 0, 0, 0, LPSTR_TEXTCALLBACKW, 0, 0, 777 };
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0);
        WCHAR buf[32] = { 0 };
        LVITEMW gi = { LVIF_TEXT | LVIF_PARAM | LVIF_STATE | LVIF_INDENT, 0, 0, 0, 0xFFFF, buf, 32 };
        t402_mode = 2; t402_destroy_code = LVN_GETDISPINFOW; t402_destroy_seen = 0;
        CHECK(!SendMessageW(lv, LVM_GETITEMW, 0, (LPARAM)&gi));
        CHECK(t402_destroy_seen == 1 && SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0) == 0);

        /* Re-insert with callback subitem, then delete column 1 during WM_PRINTCLIENT paint */
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0);
        LVITEMW sub = { LVIF_TEXT, 0, 1, 0, 0, LPSTR_TEXTCALLBACKW };
        CHECK(SendMessageW(lv, LVM_SETITEMW, 0, (LPARAM)&sub));
        HDC mdc = CreateCompatibleDC(NULL);
        HBITMAP mbm = CreateCompatibleBitmap(mdc, 200, 100);
        HGDIOBJ old = SelectObject(mdc, mbm);
        t402_mode = 3; t402_destroy_code = LVN_GETDISPINFOW; t402_destroy_seen = 0;
        SendMessageW(lv, WM_PAINT, (WPARAM)mdc, 0);
        CHECK(t402_destroy_seen >= 1 && IsWindow(lv));
        SelectObject(mdc, old); DeleteObject(mbm); DeleteDC(mdc);
        DestroyWindow(lv);
    }

    /* 7. Review M2: ToolbarWindow32 TBN_HOTITEMCHANGE deleting all buttons */
    tb = CreateWindowExW(0, TOOLBARCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE | TBSTYLE_FLAT, 0, 0, 200, 30, rp, (HMENU)411, NULL, NULL);
    CHECK(tb != NULL);
    {
        TBBUTTON tbs[2] = {
            { 0, 601, TBSTATE_ENABLED, BTNS_BUTTON, { 0 }, 0, (INT_PTR)L"A" },
            { 0, 602, TBSTATE_ENABLED, BTNS_BUTTON, { 0 }, 0, (INT_PTR)L"B" },
        };
        SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        CHECK(SendMessageW(tb, TB_ADDBUTTONSW, 2, (LPARAM)tbs));
        RECT r1 = { 0 };
        CHECK(SendMessageW(tb, TB_GETITEMRECT, 1, (LPARAM)&r1));
        t402_mode = 4; t402_destroy_code = TBN_HOTITEMCHANGE; t402_destroy_seen = 0;
        SendMessageW(tb, WM_MOUSEMOVE, 0, MAKELPARAM(r1.left + 2, r1.top + 2));
        SendMessageW(tb, WM_MOUSEMOVE, 0, MAKELPARAM(r1.left + 3, r1.top + 2));
        CHECK(t402_destroy_seen == 1 && SendMessageW(tb, TB_BUTTONCOUNT, 0, 0) == 0);
        DestroyWindow(tb);
    }
    t402_mode = 0; t402_destroy_code = 0;

    DestroyWindow(rp);
}

/* ------------------------------------------------------------------ audit 14: program code that changes a
 * control from inside its notifications (PropertySheet, TreeView, ListView) */

static int ra_dispinfo, ra_delete_on_dispinfo, ra_bad_handle, ra_selchanged, ra_page_inits[400];
static LRESULT CALLBACK ra_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFYFORMAT && l == NF_QUERY) return NFR_UNICODE;
    if (m != WM_NOTIFY) return DefWindowProcW(h, m, w, l);
    NMHDR *nm = (NMHDR *)l;
    switch ((int)nm->code) {
    case LVN_GETDISPINFOW: {
        NMLVDISPINFOW *di = (NMLVDISPINFOW *)l;
        ra_dispinfo++;
        if ((di->item.mask & LVIF_TEXT) && di->item.pszText) swprintf(di->item.pszText, di->item.cchTextMax, L"item %d", di->item.iItem);
        if (ra_delete_on_dispinfo) { ra_delete_on_dispinfo = 0; SendMessageW(nm->hwndFrom, LVM_DELETEALLITEMS, 0, 0); }
        return 0;
    }
    case TVN_ITEMEXPANDINGW: {   /* the usual "refresh the children on expand": A's subtree is rebuilt */
        NMTREEVIEWW *tv = (NMTREEVIEWW *)l;
        TVITEMW it = { TVIF_PARAM }; it.hItem = tv->itemNew.hItem;
        if (!TreeView_GetItem(nm->hwndFrom, &it)) { ra_bad_handle++; return 0; }
        if (tv->action == TVE_EXPAND && it.lParam == 1) {
            HTREEITEM k;
            while ((k = TreeView_GetChild(nm->hwndFrom, tv->itemNew.hItem))) TreeView_DeleteItem(nm->hwndFrom, k);
            HTREEITEM b = tv_add(nm->hwndFrom, tv->itemNew.hItem, TVI_LAST, L"B2", 20);
            HTREEITEM c = tv_add(nm->hwndFrom, b, TVI_LAST, L"C2", 30);
            tv_add(nm->hwndFrom, c, TVI_LAST, L"D2", 40);
        }
        return 0;
    }
    case TVN_SELCHANGEDW: {
        NMTREEVIEWW *tv = (NMTREEVIEWW *)l;
        TVITEMW it = { TVIF_PARAM }; it.hItem = tv->itemNew.hItem;
        ra_selchanged++;
        if (it.hItem && !TreeView_GetItem(nm->hwndFrom, &it)) ra_bad_handle++;   /* a freed item */
        return 0;
    }
    }
    return 0;
}
/* page 100 adds three pages from its WM_INITDIALOG, 200 removes itself, 300 destroys the sheet */
static INT_PTR CALLBACK ra_page_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)w;
    if (m != WM_INITDIALOG) return FALSE;
    int n = (int)((PROPSHEETPAGEW *)l)->lParam;
    SetWindowLongPtrW(h, DWLP_USER, n);
    if (n >= 0 && n < 400) ra_page_inits[n]++;
    HWND sheet = GetParent(h);
    if (n == 100) {
        for (int i = 1; i <= 3; i++) {
            bigpage bp; fill_page(&bp, 100 + i, L"Added"); bp.psp.pfnDlgProc = ra_page_proc;
            HPROPSHEETPAGE hp = CreatePropertySheetPageW(&bp.psp);
            CHECK(hp && SendMessageW(sheet, PSM_ADDPAGE, 0, (LPARAM)hp));
        }
    } else if (n == 200) SendMessageW(sheet, PSM_REMOVEPAGE, 0, 0);
    else if (n == 300) DestroyWindow(sheet);
    return TRUE;
}
static int ra_page_count(HWND sheet) { int n = 0; while (SendMessageW(sheet, PSM_INDEXTOPAGE, n, 0)) n++; return n; }
static HWND ra_sheet(HWND parent, DWORD flags, bigpage *pages, int n, INT_PTR *ret)
{
    PROPSHEETHEADERW h = { sizeof h };
    h.dwFlags = PSH_PROPSHEETPAGE | flags; h.hwndParent = parent; h.pszCaption = L"Reentrant"; h.nPages = n; h.ppsp = &pages[0].psp;
    *ret = PropertySheetW(&h);
    return (HWND)*ret;
}

static void test_audit14_reentrancy(void)
{
    WNDCLASSW wc = { 0, ra_parent_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"Audit14Parent" };
    RegisterClassW(&wc);
    HWND rp = CreateWindowExW(0, L"Audit14Parent", L"rp", WS_OVERLAPPEDWINDOW, 0, 0, 500, 400, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(rp != NULL);
    INT_PTR ret;

    /* 1. a wizard whose first page adds the other pages from its WM_INITDIALOG: the page vector reallocates
     * while the sheet creates that page (it wrote the page's HWND into freed memory, then made a second one) */
    bigpage first; fill_page(&first, 100, L"First"); first.psp.pfnDlgProc = ra_page_proc;
    memset(ra_page_inits, 0, sizeof ra_page_inits);
    HWND wiz = ra_sheet(rp, PSH_WIZARD | PSH_MODELESS, &first, 1, &ret);
    CHECK(wiz != NULL && IsWindow(wiz));
    HWND cur = (HWND)SendMessageW(wiz, PSM_GETCURRENTPAGEHWND, 0, 0);
    CHECK(ra_page_inits[100] == 1 && ra_page_count(wiz) == 4);
    CHECK(cur && GetWindowLongPtrW(cur, DWLP_USER) == 100 && (HWND)SendMessageW(wiz, PSM_INDEXTOHWND, 0, 0) == cur);
    CHECK(SendMessageW(wiz, PSM_INDEXTOHWND, 1, 0) == 0 && SendMessageW(wiz, PSM_INDEXTOHWND, 3, 0) == 0);   /* not created yet */
    SendMessageW(wiz, PSM_PRESSBUTTON, PSBTN_NEXT, 0);
    cur = (HWND)SendMessageW(wiz, PSM_GETCURRENTPAGEHWND, 0, 0);
    CHECK(cur && GetWindowLongPtrW(cur, DWLP_USER) == 101 && SendMessageW(wiz, PSM_HWNDTOINDEX, (WPARAM)cur, 0) == 1);
    DestroyWindow(wiz);

    /* 2. a page that removes itself from its WM_INITDIALOG: the next page is shown in its place */
    bigpage two[2]; fill_page(&two[0], 200, L"Gone"); fill_page(&two[1], 1, L"Stays");
    two[0].psp.pfnDlgProc = two[1].psp.pfnDlgProc = ra_page_proc;
    HWND sheet = ra_sheet(rp, PSH_MODELESS, two, 2, &ret);
    CHECK(sheet != NULL && IsWindow(sheet) && ra_page_count(sheet) == 1);
    cur = (HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0);
    CHECK(cur && IsWindow(cur) && GetWindowLongPtrW(cur, DWLP_USER) == 1 && (HWND)SendMessageW(sheet, PSM_INDEXTOHWND, 0, 0) == cur);
    DestroyWindow(sheet);

    /* 3. a modeless sheet destroyed while it is created: freed once (WM_NCDESTROY and the failure path both
     * deleted it), every page released once */
    fill_page(&two[0], 300, L"Killer"); fill_page(&two[1], 1, L"Other");
    two[0].psp.pfnDlgProc = two[1].psp.pfnDlgProc = ra_page_proc;
    ps_cb_release = 0;
    ra_sheet(rp, PSH_MODELESS, two, 2, &ret);
    CHECK((ret == -1 || ret == 0) && ps_cb_release == 2);
    /* the same for a modal sheet: no hang, the owner is enabled again */
    ps_cb_release = 0;
    ra_sheet(rp, 0, two, 2, &ret);
    CHECK(ret <= 0 && ps_cb_release == 2 && IsWindowEnabled(rp));

    /* 4. TreeView: TVM_SELECTITEM / TVM_ENSUREVISIBLE on a deep item while TVN_ITEMEXPANDING of an ancestor
     * deletes and re-adds the subtree: no freed item in later notifications */
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE | TVS_HASBUTTONS | TVS_HASLINES, 0, 0, 200, 200, rp, (HMENU)14, NULL, NULL);
    CHECK(tv != NULL);
    HTREEITEM A = tv_add(tv, TVI_ROOT, TVI_LAST, L"A", 1), B = tv_add(tv, A, TVI_LAST, L"B", 2);
    HTREEITEM C = tv_add(tv, B, TVI_LAST, L"C", 3), D = tv_add(tv, C, TVI_LAST, L"D", 4);
    CHECK(A && B && C && D);
    ra_bad_handle = ra_selchanged = 0;
    TreeView_SelectItem(tv, D);
    CHECK(ra_bad_handle == 0 && ra_selchanged >= 1 && TreeView_GetCount(tv) == 4);
    HTREEITEM sel = TreeView_GetSelection(tv);
    TVITEMW ti = { TVIF_PARAM }; ti.hItem = sel;
    CHECK(!sel || TreeView_GetItem(tv, &ti));
    HTREEITEM D2 = TreeView_GetChild(tv, TreeView_GetChild(tv, TreeView_GetChild(tv, A)));
    CHECK(D2 != NULL && TreeView_Expand(tv, A, TVE_COLLAPSE | TVE_COLLAPSERESET));   /* notifies again on the next expand */
    CHECK(TreeView_GetChild(tv, A) == NULL);
    B = tv_add(tv, A, TVI_LAST, L"B", 2); C = tv_add(tv, B, TVI_LAST, L"C", 3); D = tv_add(tv, C, TVI_LAST, L"D", 4);
    ra_bad_handle = 0;
    TreeView_EnsureVisible(tv, D);
    CHECK(ra_bad_handle == 0 && TreeView_GetCount(tv) == 4);
    DestroyWindow(tv);

    /* 5. ListView: an owner-data list in list view measures its column width once (it sent up to 2000
     * LVN_GETDISPINFO per item rectangle: ~600k per paint), and re-measures after LVM_REDRAWITEMS */
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_LIST | LVS_OWNERDATA, 0, 0, 400, 300, rp, (HMENU)15, NULL, NULL);
    CHECK(lv != NULL);
    ListView_SetItemCountEx(lv, 100000, 0);
    HDC sdc = GetDC(lv), mdc = CreateCompatibleDC(sdc);
    HBITMAP bm = CreateCompatibleBitmap(sdc, 400, 300), obm = (HBITMAP)SelectObject(mdc, bm);
    ra_dispinfo = 0;
    DWORD t0 = GetTickCount();
    SendMessageW(lv, WM_PRINTCLIENT, (WPARAM)mdc, PRF_CLIENT);
    RECT r;
    for (int i = 0; i < 50; i++) CHECK(ListView_GetItemRect(lv, i, &r, LVIR_BOUNDS));
    DWORD dt = GetTickCount() - t0;
    printf("audit14: owner-data list paint + 50 item rects: %d LVN_GETDISPINFO, %lu ms\n", ra_dispinfo, (unsigned long)dt);
    CHECK(ra_dispinfo > 0 && ra_dispinfo < 3000);
    CHECK(dt < 500);   /* the uncached width took seconds; generous for loaded test machines */
    ra_dispinfo = 0;
    CHECK(ListView_RedrawItems(lv, 0, 0) && ListView_GetItemRect(lv, 0, &r, LVIR_BOUNDS) && ra_dispinfo >= 2000);
    ra_dispinfo = 0;
    CHECK(ListView_GetItemRect(lv, 1, &r, LVIR_BOUNDS) && ra_dispinfo == 0);
    SelectObject(mdc, obm); DeleteObject(bm); DeleteDC(mdc); ReleaseDC(lv, sdc);
    DestroyWindow(lv);

    /* 6. ListView: LVN_GETDISPINFO empties a small-icon list while the control measures it */
    lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | LVS_SMALLICON, 0, 0, 300, 200, rp, (HMENU)16, NULL, NULL);
    CHECK(lv != NULL);
    for (int round = 0; round < 2; round++) {
        for (int i = 0; i < 8; i++) { LVITEMW it = { LVIF_TEXT }; it.iItem = i; it.pszText = LPSTR_TEXTCALLBACKW; ListView_InsertItem(lv, &it); }
        ra_delete_on_dispinfo = 1;
        if (round == 0) { r.left = LVIR_BOUNDS; SendMessageW(lv, LVM_GETITEMRECT, 5, (LPARAM)&r); }
        else SendMessageW(lv, LVM_GETVIEWRECT, 0, (LPARAM)&r);
        CHECK(!ra_delete_on_dispinfo && ListView_GetItemCount(lv) == 0);
    }
    DestroyWindow(lv);
    DestroyWindow(rp);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_WIN95_CLASSES };
    CHECK(InitCommonControlsEx(&icc));
    INITCOMMONCONTROLSEX icc_v6only = { sizeof icc_v6only, ICC_WIN95_CLASSES | ICC_STANDARD_CLASSES };
    CHECK(!InitCommonControlsEx(&icc_v6only));   /* Win11 26100: v5 rejects v6-only ICC_STANDARD_CLASSES */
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
    /* regression: DefSubclassProc called the original procedure with the subclass lock held, so an
     * original procedure that sent its own window a message (a BUTTON painting itself) deadlocked */
    norder = 0;
    CHECK(SendMessageW(w, WM_USER + 2, 0, 0) == 1111 && norder == 3);
    CHECK(RemoveWindowSubclass(w, sub2, 2) && !RemoveWindowSubclass(w, sub2, 2));
    norder = 0;
    CHECK(SendMessageW(w, WM_USER + 1, 5, 0) == 106 && norder == 2 && order[0] == '1');
    CHECK(RemoveWindowSubclass(w, sub1, 1));
    norder = 0;
    CHECK(SendMessageW(w, WM_USER + 1, 5, 0) == 105 && norder == 1);   /* the original proc is back */
    DestroyWindow(w);
    /* Windows converts an ANSI window to Unicode while subclassed via SetWindowLongPtrW,
     * and restores the original ANSI procedure on uninstall. */
    w = CreateWindowExA(0, "EDIT", "", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(w && !IsWindowUnicode(w));
    CHECK(SetWindowSubclass(w, sub1, 1, 11) && IsWindowUnicode(w));
    CHECK(RemoveWindowSubclass(w, sub1, 1) && !IsWindowUnicode(w));
    DestroyWindow(w);
    w = CreateWindowExW(0, L"EDIT", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(w && IsWindowUnicode(w));
    CHECK(SetWindowSubclass(w, sub1, 1, 11) && IsWindowUnicode(w));
    CHECK(RemoveWindowSubclass(w, sub1, 1) && IsWindowUnicode(w));
    DestroyWindow(w);

    /* Audit 1.11: self-removing subclass (solo and middle of chain) calling DefSubclassProc must still reach lower procs & base */
    w = CreateWindowExW(0, L"TitaniaSubclassTest", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(SetWindowSubclass(w, sub_self_remove, 9, 5));
    norder = 0;
    CHECK(SendMessageW(w, WM_USER + 1, 1, 0) == 106 && norder == 2 && order[0] == 'R' && order[1] == 'B');
    CHECK(!GetWindowSubclass(w, sub_self_remove, 9, &ref));
    /* middle of chain: sub2 -> sub_self_remove -> sub1 -> base */
    CHECK(SetWindowSubclass(w, sub1, 1, 11) && SetWindowSubclass(w, sub_self_remove, 9, 5) && SetWindowSubclass(w, sub2, 2, 22));
    norder = 0;
    CHECK(SendMessageW(w, WM_USER + 1, 0, 0) == 116 && norder == 4 && order[0] == '2' && order[1] == 'R' && order[2] == '1' && order[3] == 'B');
    CHECK(!GetWindowSubclass(w, sub_self_remove, 9, &ref));
    norder = 0;
    CHECK(SendMessageW(w, WM_USER + 1, 0, 0) == 111 && norder == 3 && order[0] == '2' && order[1] == '1' && order[2] == 'B');
    RemoveWindowSubclass(w, sub2, 2); RemoveWindowSubclass(w, sub1, 1);
    DestroyWindow(w);

    /* Review B-H1: concurrent uninstall/reinstall race while messages are dispatched must not drop messages or recurse */
    {
        HWND sw = CreateWindowExW(0, L"TitaniaSubclassTest", L"", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
        CHECK(sw != NULL);
        struct sub_stress_ctx ctx = { sw, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, sub_stress_thread, &ctx, 0, NULL);
        CHECK(th != NULL);
        int msg_bad = 0;
        for (int i = 0; i < 300; i++) {
            LRESULT rv = SendMessageW(sw, WM_USER + 3, (WPARAM)(i & 15), 0);
            if (rv != 200 + (i & 15)) msg_bad++;
            if (InterlockedCompareExchange(&ctx.done, 0, 0) && i > 50) break;
        }
        if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
        CHECK(ctx.bad == 0 && msg_bad == 0);
        CHECK(SendMessageW(sw, WM_USER + 3, 7, 0) == 207);
        DestroyWindow(sw);
    }

    /* image lists */
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
    CHECK(il != NULL);
    HICON icon = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
    CHECK(ImageList_ReplaceIcon(il, -1, icon) == 0 && ImageList_ReplaceIcon(il, -1, icon) == 1);
    CHECK(ImageList_ReplaceIcon(il, 5, icon) == -1);   /* Audit 1.19: out-of-range index returns -1 */
    CHECK(ImageList_GetImageCount(il) == 2);
    /* Audit 1.19: ImageList_Replace over icon, ImageList_SetImageCount shrink, ImageList_SetIconSize clear */
    {
        HBITMAP bm = CreateBitmap(16, 16, 1, 32, NULL);
        CHECK(bm && ImageList_Replace(il, 0, bm, NULL));
        if (bm) DeleteObject(bm);
        CHECK(ImageList_SetImageCount(il, 1) && ImageList_GetImageCount(il) == 1);
        CHECK(ImageList_SetIconSize(il, 24, 24) && ImageList_GetImageCount(il) == 0);
        int ncx = 0, ncy = 0;
        CHECK(ImageList_GetIconSize(il, &ncx, &ncy) && ncx == 24 && ncy == 24);
        CHECK(ImageList_SetIconSize(il, 16, 16));
        CHECK(ImageList_ReplaceIcon(il, -1, icon) == 0 && ImageList_ReplaceIcon(il, -1, icon) == 1);
    }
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
    test_listview_groups();
    test_listview_groups_v5();
    test_listview_groups_more();
    /* Audit 1.13 (Vista+ LVN_GETDISPINFOW stack safety) + Audit 2.3 (WM_SETREDRAW(FALSE) bulk insert in LVS_SMALLICON) */
    {
        HWND blv = make_lv(LVS_SMALLICON);
        CHECK(blv != NULL);
        LVITEMW cb = { LVIF_TEXT }; cb.iItem = 0; cb.pszText = LPSTR_TEXTCALLBACKW;
        CHECK(ListView_InsertItem(blv, &cb) == 0);
        WCHAR gbuf[64] = L"";
        LVITEMW gi = { LVIF_TEXT }; gi.iItem = 0; gi.pszText = gbuf; gi.cchTextMax = 64;
        vista_dispinfo_write = 1;
        CHECK(ListView_GetItem(blv, &gi) && !wcscmp(gbuf, L"item0"));
        vista_dispinfo_write = 0;
        SendMessageW(blv, WM_SETREDRAW, FALSE, 0);
        for (int k = 1; k < 500; k++) {
            WCHAR t[32]; swprintf(t, 32, L"row %d", k);
            CHECK(insert(blv, k, t, k) == k);
        }
        SendMessageW(blv, WM_SETREDRAW, TRUE, 0);
        CHECK(ListView_GetItemCount(blv) == 500);
        RECT ir = { LVIR_BOUNDS };
        CHECK(SendMessageW(blv, LVM_GETITEMRECT, 499, (LPARAM)&ir) && ir.right > ir.left);
        /* LVM_GETVIEWRECT and LVM_SETITEMTEXT scrollbar update in LVS_SMALLICON */
        RECT vr = { 0 };
        CHECK(SendMessageW(blv, LVM_GETVIEWRECT, 0, (LPARAM)&vr) && vr.right > vr.left && vr.bottom > vr.top);
        LVITEMW ren = { LVIF_TEXT }; ren.iItem = 1; ren.pszText = L"a_much_wider_item_label_for_smallicon_width_cache";
        CHECK(ListView_SetItem(blv, &ren));
        RECT ir2 = { LVIR_BOUNDS };
        CHECK(SendMessageW(blv, LVM_GETITEMRECT, 1, (LPARAM)&ir2) && (ir2.right - ir2.left) > (ir.right - ir.left));
        DestroyWindow(blv);

        /* LVSCW_AUTOSIZE / LVSCW_AUTOSIZE_USEHEADER hoisted DC + LVM_GETVIEWRECT + WM_SETFONT font-height cache */
        HWND rlv = make_lv(LVS_REPORT);
        CHECK(rlv != NULL);
        LVCOLUMNW col = { LVCF_TEXT | LVCF_WIDTH }; col.cx = 40; col.pszText = L"Short";
        CHECK(ListView_InsertColumn(rlv, 0, &col) == 0);
        SendMessageW(rlv, WM_SETREDRAW, FALSE, 0);
        for (int k = 0; k < 500; k++) {
            WCHAR t[64];
            swprintf(t, 64, k == 250 ? L"widest_report_row_value_0000000000" : L"r%d", k);
            CHECK(insert(rlv, k, t, k) == k);
        }
        SendMessageW(rlv, WM_SETREDRAW, TRUE, 0);
        CHECK(ListView_SetColumnWidth(rlv, 0, LVSCW_AUTOSIZE));
        int w_auto = ListView_GetColumnWidth(rlv, 0);
        CHECK(w_auto > 100);
        CHECK(ListView_SetColumnWidth(rlv, 0, LVSCW_AUTOSIZE_USEHEADER));
        CHECK(ListView_GetColumnWidth(rlv, 0) >= w_auto);
        RECT rvr = { 0 }, r0 = { LVIR_BOUNDS };
        CHECK(SendMessageW(rlv, LVM_GETVIEWRECT, 0, (LPARAM)&rvr) && rvr.top == 0 && rvr.right == 0 && rvr.bottom == 0);   /* Win11 LVS_REPORT */
        CHECK(SendMessageW(rlv, LVM_GETITEMRECT, 0, (LPARAM)&r0));
        int h0 = r0.bottom - r0.top;
        HFONT bigf = CreateFontW(-28, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
        SendMessageW(rlv, WM_SETFONT, (WPARAM)bigf, TRUE);
        RECT r1 = { LVIR_BOUNDS };
        CHECK(SendMessageW(rlv, LVM_GETITEMRECT, 0, (LPARAM)&r1) && (r1.bottom - r1.top) > h0);
        /* LVS_LIST LVM_GETVIEWRECT fast path */
        SetWindowLongW(rlv, GWL_STYLE, (GetWindowLongW(rlv, GWL_STYLE) & ~LVS_TYPEMASK) | LVS_LIST);
        RECT lvr = { 0 };
        CHECK(SendMessageW(rlv, LVM_GETVIEWRECT, 0, (LPARAM)&lvr) && lvr.right > 0 && lvr.bottom > 0);
        DestroyWindow(rlv);
        if (bigf) DeleteObject(bigf);
    }
    pc.lpfnWndProc = tvparent_proc; pc.lpszClassName = L"TvParent";
    RegisterClassW(&pc);
    tvparent = CreateWindowExW(0, L"TvParent", L"tree view test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, NULL, NULL);
    test_treeview();
    /* Audit 2.3: TreeView WM_SETREDRAW(FALSE) bulk 500-node insert */
    {
        HWND btv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE | TVS_HASLINES | TVS_HASBUTTONS, 0, 0, 300, 200, tvparent, (HMENU)6, NULL, NULL);
        CHECK(btv != NULL);
        SendMessageW(btv, WM_SETREDRAW, FALSE, 0);
        HTREEITEM root = NULL, last = NULL;
        for (int k = 0; k < 500; k++) {
            WCHAR t[32]; swprintf(t, 32, L"node %d", k);
            TVINSERTSTRUCTW ins = { 0 };
            ins.hParent = k == 0 ? TVI_ROOT : root;
            ins.hInsertAfter = TVI_LAST;
            ins.item.mask = TVIF_TEXT;
            ins.item.pszText = t;
            HTREEITEM h = (HTREEITEM)SendMessageW(btv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
            if (k == 0) root = h;
            last = h;
        }
        SendMessageW(btv, WM_SETREDRAW, TRUE, 0);
        CHECK(SendMessageW(btv, TVM_GETCOUNT, 0, 0) == 500 && root && last);
        /* Collapsed-parent bulk insert without WM_SETREDRAW(FALSE), bold paint hoisting, WM_SETFONT cache invalidation, O(N) delete-all */
        for (int k = 0; k < 200; k++) {
            WCHAR t[32]; swprintf(t, 32, L"collapsed %d", k);
            TVINSERTSTRUCTW ins = { 0 };
            ins.hParent = root;
            ins.hInsertAfter = TVI_LAST;
            ins.item.mask = TVIF_TEXT | TVIF_STATE;
            ins.item.pszText = t;
            ins.item.state = (k & 1) ? TVIS_BOLD : 0;
            ins.item.stateMask = TVIS_BOLD;
            CHECK(SendMessageW(btv, TVM_INSERTITEMW, 0, (LPARAM)&ins) != 0);
        }
        CHECK(SendMessageW(btv, TVM_GETCOUNT, 0, 0) == 700);
        CHECK(SendMessageW(btv, TVM_EXPAND, TVE_EXPAND, (LPARAM)root));
        InvalidateRect(btv, NULL, TRUE);
        UpdateWindow(btv);
        int ih_def = (int)SendMessageW(btv, TVM_GETITEMHEIGHT, 0, 0);
        HFONT tvf = CreateFontW(-28, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
        SendMessageW(btv, WM_SETFONT, (WPARAM)tvf, TRUE);
        CHECK((int)SendMessageW(btv, TVM_GETITEMHEIGHT, 0, 0) > ih_def);
        CHECK(SendMessageW(btv, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT) && SendMessageW(btv, TVM_GETCOUNT, 0, 0) == 0);
        DestroyWindow(btv);
        if (tvf) DeleteObject(tvf);
    }
    pc.lpfnWndProc = ccparent_proc; pc.lpszClassName = L"CcParent";
    RegisterClassW(&pc);
    ccparent = CreateWindowExW(0, L"CcParent", L"controls test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, NULL, NULL);
    test_progress();
    test_statusbar();
    test_trackbar();
    test_updown();
    test_hotkey();
    test_tooltips();
    test_imagelist_more();
    test_toolbar();
    test_tab();
    test_propsheet();
    test_label_edit();
    test_dpa_dsa();
    test_syslink();

    /* Topic 393: InitMUILanguage/GetMUILanguage, ImageList_Drag*, FlatSB_* */
    {
        HMODULE cc_mod = GetModuleHandleW(L"comctl32.dll");
        if (!cc_mod) cc_mod = LoadLibraryW(L"comctl32.dll");
        typedef void (WINAPI *init_mui_t)(LANGID);
        typedef LANGID (WINAPI *get_mui_t)(void);
        init_mui_t pInitMUI = (init_mui_t)GetProcAddress(cc_mod, "InitMUILanguage");
        get_mui_t pGetMUI = (get_mui_t)GetProcAddress(cc_mod, "GetMUILanguage");
        CHECK(pInitMUI && pGetMUI);
        if (pInitMUI && pGetMUI) {
            CHECK(pGetMUI() == 0);
            pInitMUI(0x0409);
            CHECK(pGetMUI() == 0x0409);
            pInitMUI(0x0407);
            CHECK(pGetMUI() == 0x0407);
            pInitMUI(0);
            CHECK(pGetMUI() == 0);
        }

        /* ImageList_Drag* state tracking + ImageList_GetDragImage */
        typedef HIMAGELIST (WINAPI *get_drag_t)(POINT *, POINT *);
        get_drag_t pGetDrag = (get_drag_t)GetProcAddress(cc_mod, "ImageList_GetDragImage");
        CHECK(pGetDrag != NULL);
        POINT dpt = { -1, -1 }, dhot = { -1, -1 };
        if (pGetDrag) CHECK(pGetDrag(&dpt, &dhot) == NULL);
        CHECK(!ImageList_DragEnter(ccparent, 10, 20));
        CHECK(!ImageList_DragMove(30, 40));
        CHECK(!ImageList_DragLeave(ccparent));
        CHECK(!ImageList_DragShowNolock(TRUE));

        HIMAGELIST dil = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 1);
        HICON dicon = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
        CHECK(dil && ImageList_ReplaceIcon(dil, -1, dicon) == 0);
        CHECK(!ImageList_BeginDrag(NULL, 0, 0, 0));
        CHECK(ImageList_BeginDrag(dil, -1, 0, 0));   /* Win11 26100: negative index succeeds */
        ImageList_EndDrag();
        CHECK(!ImageList_BeginDrag(dil, 1, 0, 0));
        CHECK(ImageList_BeginDrag(dil, 0, 5, 7));
        CHECK(!ImageList_BeginDrag(dil, 0, 1, 2));   /* already dragging: must fail and preserve hotspot */
        if (pGetDrag) {
            HIMAGELIST dh = pGetDrag(&dpt, &dhot);
            int dcx = 0, dcy = 0;
            CHECK(dh != NULL && dh != dil && ImageList_GetImageCount(dh) == 1 && ImageList_GetIconSize(dh, &dcx, &dcy) && dcx == 16 && dcy == 16);
            CHECK(dpt.x == 0 && dpt.y == 0 && dhot.x == 5 && dhot.y == 7);
        }
        CHECK(ImageList_DragEnter(ccparent, 42, 84));
        if (pGetDrag) {
            CHECK(pGetDrag(&dpt, &dhot) != NULL && dpt.x == 42 && dpt.y == 84 && dhot.x == 5 && dhot.y == 7);
        }
        CHECK(ImageList_DragMove(123, 456));
        if (pGetDrag) {
            CHECK(pGetDrag(&dpt, NULL) != NULL && dpt.x == 123 && dpt.y == 456);
        }
        CHECK(ImageList_DragShowNolock(FALSE));
        CHECK(ImageList_DragShowNolock(TRUE));
        CHECK(ImageList_DragLeave(ccparent));
        ImageList_EndDrag();
        if (pGetDrag) CHECK(pGetDrag(&dpt, &dhot) == NULL);
        CHECK(!ImageList_DragMove(1, 2));
        ImageList_Destroy(dil);

        /* FlatSB_* per-HWND property storage and validation */
        typedef BOOL (WINAPI *init_fsb_t)(HWND);
        typedef HRESULT (WINAPI *uninit_fsb_t)(HWND);
        typedef BOOL (WINAPI *set_fsb_t)(HWND, UINT, INT_PTR, BOOL);
        typedef BOOL (WINAPI *get_fsb_t)(HWND, UINT, LPINT);
        init_fsb_t pInitFSB = (init_fsb_t)GetProcAddress(cc_mod, "InitializeFlatSB");
        uninit_fsb_t pUninitFSB = (uninit_fsb_t)GetProcAddress(cc_mod, "UninitializeFlatSB");
        set_fsb_t pSetFSB = (set_fsb_t)GetProcAddress(cc_mod, "FlatSB_SetScrollProp");
        get_fsb_t pGetFSB = (get_fsb_t)GetProcAddress(cc_mod, "FlatSB_GetScrollProp");
        CHECK(pInitFSB && pUninitFSB && pSetFSB && pGetFSB);
        if (pInitFSB && pUninitFSB && pSetFSB && pGetFSB) {
            int val = -999;
            CHECK(!pInitFSB(NULL));
            CHECK(!pInitFSB((HWND)(ULONG_PTR)0x12345));
            CHECK(pUninitFSB(NULL) == E_FAIL);
            CHECK(pUninitFSB((HWND)(ULONG_PTR)0x12345) == E_FAIL);
            CHECK(!pGetFSB(NULL, WSB_PROP_VSTYLE, &val));
            CHECK(!pSetFSB(NULL, WSB_PROP_VSTYLE, FSB_FLAT_MODE, FALSE));

            HWND fw = CreateWindowExW(0, L"STATIC", L"fsb", WS_OVERLAPPEDWINDOW | WS_VSCROLL | WS_HSCROLL, 0, 0, 200, 150, NULL, NULL, NULL, NULL);
            CHECK(fw != NULL);
            if (fw) {
                CHECK(!pGetFSB(fw, WSB_PROP_VSTYLE, &val));
                CHECK(!pSetFSB(fw, WSB_PROP_VSTYLE, FSB_FLAT_MODE, FALSE));
                CHECK(pUninitFSB(fw) == S_FALSE);

                CHECK(pInitFSB(fw));
                CHECK(pInitFSB(fw));   /* idempotent */
                CHECK(!pGetFSB(fw, WSB_PROP_VSTYLE, NULL));
                CHECK(!pGetFSB(fw, 0, &val));
                CHECK(!pGetFSB(fw, 0x10000, &val));
                CHECK(!pSetFSB(fw, 0, 1, FALSE));
                CHECK(!pSetFSB(fw, 0x10000, 1, FALSE));

                CHECK(pGetFSB(fw, WSB_PROP_WINSTYLE, &val) && val == (WS_VSCROLL | WS_HSCROLL));
                CHECK(pGetFSB(fw, WSB_PROP_VSTYLE, &val) && val == FSB_REGULAR_MODE);

                const struct { UINT prop; INT_PTR setv; int expect; } props[] = {
                    { WSB_PROP_CYVSCROLL, 22, 22 },
                    { WSB_PROP_CXHSCROLL, 23, 23 },
                    { WSB_PROP_CYHSCROLL, 24, 24 },
                    { WSB_PROP_CXVSCROLL, 25, 25 },
                    { WSB_PROP_CXHTHUMB,  31, 31 },
                    { WSB_PROP_CYVTHUMB,  32, 32 },
                    { WSB_PROP_VBKGCOLOR, (INT_PTR)RGB(10, 20, 30), (int)RGB(10, 20, 30) },
                    { WSB_PROP_HBKGCOLOR, (INT_PTR)RGB(40, 50, 60), (int)RGB(40, 50, 60) },
                    { WSB_PROP_VSTYLE,    FSB_FLAT_MODE,    FSB_FLAT_MODE },
                    { WSB_PROP_HSTYLE,    FSB_ENCARTA_MODE, FSB_ENCARTA_MODE },
                    { WSB_PROP_WINSTYLE,  WS_VSCROLL,       WS_VSCROLL },
                    { WSB_PROP_PALETTE,   0x1234,           0x1234 },
                };
                for (size_t k = 0; k < sizeof(props) / sizeof(props[0]); k++) {
                    CHECK(pSetFSB(fw, props[k].prop, props[k].setv, FALSE));
                    val = -999;
                    CHECK(pGetFSB(fw, props[k].prop, &val) && val == props[k].expect);
                }
                /* negative metric resets to system default */
                CHECK(pSetFSB(fw, WSB_PROP_CXVSCROLL, -1, TRUE));
                CHECK(pGetFSB(fw, WSB_PROP_CXVSCROLL, &val) && val == GetSystemMetrics(SM_CXVSCROLL));

                CHECK(pUninitFSB(fw) == S_OK);
                CHECK(pUninitFSB(fw) == S_FALSE);
                CHECK(!pGetFSB(fw, WSB_PROP_VSTYLE, &val));
                CHECK(!pSetFSB(fw, WSB_PROP_VSTYLE, FSB_FLAT_MODE, FALSE));

                /* re-init then DestroyWindow cleans up cleanly */
                CHECK(pInitFSB(fw));
                CHECK(pSetFSB(fw, WSB_PROP_HSTYLE, FSB_FLAT_MODE, FALSE));
                DestroyWindow(fw);
                CHECK(!pGetFSB(fw, WSB_PROP_HSTYLE, &val));
            }
        }
    }

    test_topic_402_reentrant_destroy();
    test_audit14_reentrancy();

    /* ordinal-only imports resolve (v5 #410/#413; v6 #345 TaskDialogIndirect under v6 ActCtx) */
    HMODULE cc = GetModuleHandleW(L"comctl32.dll");
    if (!cc) cc = LoadLibraryW(L"comctl32.dll");
    CHECK(GetProcAddress(cc, (LPCSTR)410) && GetProcAddress(cc, (LPCSTR)410) == GetProcAddress(cc, "SetWindowSubclass") && GetProcAddress(cc, (LPCSTR)413) != NULL);
    CHECK(GetProcAddress(cc, (LPCSTR)345) == NULL);   /* TaskDialogIndirect is v6-only */
    {
        static const char xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
            "<assemblyIdentity type=\"win32\" name=\"Titania.CC6.Test\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
            "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
            "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
            "</dependentAssembly></dependency></assembly>\n";
        char td[MAX_PATH], mp[MAX_PATH + 32];
        GetTempPathA(MAX_PATH, td);
        snprintf(mp, sizeof mp, "%scc6_ord_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof xml - 1), &wr, NULL); CloseHandle(hf); }
        ACTCTXA act = { sizeof act }; act.lpSource = mp;
        HANDLE hctx = CreateActCtxA(&act);
        ULONG_PTR cookie = 0;
        CHECK(hctx != INVALID_HANDLE_VALUE && ActivateActCtx(hctx, &cookie));
        HMODULE cc6 = LoadLibraryW(L"comctl32.dll");
        CHECK(cc6 != NULL && cc6 != cc && GetProcAddress(cc6, (LPCSTR)345) != NULL);   /* TaskDialogIndirect */
        if (cc6) FreeLibrary(cc6);
        if (hctx != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hctx); }
        DeleteFileA(mp);
    }

    if (!fails) printf("COMCTL32 OK\n");
    return fails;
}
