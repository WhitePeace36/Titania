/*
 * sweep173_oracle.c - suite "q1440ctl" (questions 160 and 166): common controls, each with comctl32 version 5 and 6.
 *   wrap    how far the last button of a toolbar row may hang over before the row breaks
 *   list    list view: handlers that insert, delete or raise, and wParam with high bits
 *   text    LB_GETTEXT and CB_GETLBTEXT when the window says a wrong length
 *   tool    toolbar: a tooltip window that changes the toolbar, a button inserted while another one is pressed
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <commctrl.h>
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

static HWND w_top; static HMODULE c_dll; static const char *c_ver;
static LRESULT (*h_notify)(NMHDR *n); static char h_log[900]; static int h_cmd;
static void note(const char *f, ...) { va_list a; size_t n = strlen(h_log); if (n > sizeof h_log - 60) return; va_start(a, f); vsnprintf(h_log + n, sizeof h_log - n, f, a); va_end(a); }
static LRESULT CALLBACK top_proc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_NOTIFY && h_notify) return h_notify((NMHDR *)b);
    if (m == WM_COMMAND) { h_cmd = LOWORD(a); return 0; }
    return DefWindowProcW(w, m, a, b);
}
/* version 6 is reached through an activation context, version 5 without one */
static BOOL common(int v)
{
    static const char man[] = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>";
    static WNDCLASSW wc; WCHAR f[MAX_PATH]; ACTCTXW ac; ULONG_PTR ck; HANDLE h; DWORD n; INITCOMMONCONTROLSEX ic = { sizeof ic, (DWORD)(v ? 0xFFFF : 0x3FFF) };
    PF(BOOL, (WINAPI *init))(const INITCOMMONCONTROLSEX *);
    c_ver = v ? "v6" : "v5";
    if (v) {
        path_in(f, L"six.manifest"); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, man, sizeof man - 1, &n, NULL); CloseHandle(h);
        memset(&ac, 0, sizeof ac); ac.cbSize = sizeof ac; ac.lpSource = f;
        h = CreateActCtxW(&ac); if (h == INVALID_HANDLE_VALUE || !ActivateActCtx(h, &ck)) return FALSE;
    }
    c_dll = LoadLibraryW(L"comctl32.dll"); init = GET(c_dll, "InitCommonControlsEx"); if (!init) return FALSE; init(&ic);
    wc.lpfnWndProc = top_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"q1440ctl"; RegisterClassW(&wc);
    w_top = CreateWindowExW(0, L"q1440ctl", L"q", WS_POPUP | WS_VISIBLE, 0, 0, 900, 500, NULL, NULL, wc.hInstance, NULL);
    return w_top != NULL;
}
static HWND ctl(const WCHAR *cls, DWORD st, int w, int h) { return CreateWindowExW(0, cls, L"", WS_CHILD | WS_VISIBLE | st, 0, 0, w, h, w_top, (HMENU)77, GetModuleHandleW(NULL), NULL); }
#define SM SendMessageW

/* ==== wrap ==== */
enum { K_LIST = 1, K_NOIMG = 2, K_TEXT = 4, K_SHORTLAST = 16 };
static const struct { const char *n; int f; BYTE style; int what; } kinds[] = {
    { "image", 0, 0, 0 }, { "image.SETBUTTONSIZE_60x40", 0, 0, 1 }, { "image.SETBUTTONSIZE_100x40", 0, 0, 2 }, { "image.SETBITMAPSIZE_32x32", 0, 0, 3 },
    { "text", K_TEXT, 0, 0 }, { "text.last_is_shorter", K_TEXT | K_SHORTLAST, 0, 0 }, { "text.no_image", K_TEXT | K_NOIMG, 0, 0 }, { "text.SETBITMAPSIZE_0x0", K_TEXT | K_NOIMG, 0, 4 },
    { "text.SETBUTTONWIDTH_100", K_TEXT, 0, 5 }, { "text.SETBUTTONSIZE_100x42", K_TEXT, 0, 6 }, { "text.SETBUTTONSIZE_30x42", K_TEXT, 0, 7 },
    { "list", K_TEXT | K_LIST, 0, 0 }, { "list.last_is_shorter", K_TEXT | K_LIST | K_SHORTLAST, 0, 0 }, { "list.no_image", K_TEXT | K_LIST | K_NOIMG, 0, 0 }, { "list.SETBUTTONSIZE_100x42", K_TEXT | K_LIST, 0, 6 },
    { "list.MIXEDBUTTONS_no_SHOWTEXT", K_TEXT | K_LIST, 0, 8 }, { "list.MIXEDBUTTONS_SHOWTEXT", K_TEXT | K_LIST, BTNS_SHOWTEXT, 8 },
    { "AUTOSIZE.image", 0, BTNS_AUTOSIZE, 0 }, { "AUTOSIZE.text", K_TEXT, BTNS_AUTOSIZE, 0 }, { "AUTOSIZE.list", K_TEXT | K_LIST, BTNS_AUTOSIZE, 0 }, { "AUTOSIZE.list.no_image", K_TEXT | K_LIST | K_NOIMG, BTNS_AUTOSIZE, 0 },
    { "AUTOSIZE.list.last_is_shorter", K_TEXT | K_LIST | K_SHORTLAST, BTNS_AUTOSIZE, 0 },
    { "separator_second", 0, 0, 10 }, { "separator_last", 0, 0, 11 }, { "separator_last_30_wide", 0, 0, 12 }, { "separator_before_the_last", 0, 0, 13 }, { "separator_second.text", K_TEXT, 0, 10 },
    { "DROPDOWN", 0, BTNS_DROPDOWN, 0 }, { "DROPDOWN.DRAWDDARROWS", 0, BTNS_DROPDOWN, 9 }, { "DROPDOWN.DRAWDDARROWS.text", K_TEXT, BTNS_DROPDOWN, 9 }, { "WHOLEDROPDOWN", 0, BTNS_WHOLEDROPDOWN, 0 }, { "WHOLEDROPDOWN.DRAWDDARROWS", 0, BTNS_WHOLEDROPDOWN, 9 },
    { "TBIF_SIZE_70", 0, 0, 14 }, { "TBIF_SIZE_70.text", K_TEXT, 0, 14 }, { "padding_0", 0, 0, 15 }, { "padding_20", 0, 0, 16 }, { "padding_20.text", K_TEXT, 0, 16 }, { "padding_40.list", K_TEXT | K_LIST, 0, 17 },
    { "indent_10", 0, 0, 18 }, { "last_is_hidden", 0, 0, 19 }, { "CHECKGROUP", 0, BTNS_CHECKGROUP, 0 }, { "TRANSPARENT_FLAT", 0, 0, 20 },
};
static int rows_at(HWND tb, int own, int w, int n, RECT *r)
{
    int i, broken = 0;
    if (own) SetWindowPos(tb, NULL, 0, 0, w, 300, SWP_NOZORDER | SWP_NOMOVE); else SetWindowPos(w_top, NULL, 0, 0, w, 400, SWP_NOZORDER | SWP_NOMOVE);
    SM(tb, TB_AUTOSIZE, 0, 0);
    for (i = 0; i < n; i++) { memset(&r[i], 0, sizeof *r); SM(tb, TB_GETITEMRECT, i, (LPARAM)&r[i]); if (i && r[i].right && r[i].top > r[0].top) broken = 1; }
    return broken;
}
static void grp_wrap(int arg)
{
    static const int cnt[] = { 3, 1, 2, 6 }; int k, c, own;
    if (!common(arg)) { INFO("setup", "comctl32 %s is not there", c_ver); return; }
    for (own = 0; own < 2; own++) for (k = 0; k < (int)(sizeof kinds / sizeof *kinds); k++) for (c = 0; c < 4; c++) {
        TBBUTTON b[6]; RECT r[6], q; HWND tb; int i, n = cnt[c], what = kinds[k].what, f = kinds[k].f, wide, w, lim = -1000, again = 0, first = -1, nonclient, bx, by; char o[200] = "";
        DWORD st = TBSTYLE_WRAPABLE | CCS_NODIVIDER | (own ? CCS_NORESIZE | CCS_NOPARENTALIGN : 0) | (f & K_LIST ? TBSTYLE_LIST : 0) | (what == 20 ? TBSTYLE_FLAT | TBSTYLE_TRANSPARENT : 0);
        if (c && (own || (k != 0 && k != 1 && k != 4 && k != 11 && k != 19))) continue;
        if (!CASE("%s.%s.%s.%d_buttons", c_ver, own ? "own_width" : "parent_width", kinds[k].n, n)) continue;
        SetWindowPos(w_top, NULL, 0, 0, 2000, 400, SWP_NOZORDER | SWP_NOMOVE);
        tb = ctl(TOOLBARCLASSNAMEW, st, 2000, 300); SM(tb, TB_BUTTONSTRUCTSIZE, sizeof *b, 0);
        if (what == 3) SM(tb, TB_SETBITMAPSIZE, 0, MAKELPARAM(32, 32));
        if (what == 4) SM(tb, TB_SETBITMAPSIZE, 0, 0);
        if (what == 8) SM(tb, TB_SETEXTENDEDSTYLE, 0, TBSTYLE_EX_MIXEDBUTTONS);
        if (what == 9) SM(tb, TB_SETEXTENDEDSTYLE, 0, TBSTYLE_EX_DRAWDDARROWS);
        if (what >= 15 && what <= 17) SM(tb, TB_SETPADDING, 0, what == 15 ? 0 : what == 16 ? MAKELPARAM(20, 6) : MAKELPARAM(40, 6));
        if (what == 18) SM(tb, TB_SETINDENT, 10, 0);
        if (what == 5) SM(tb, TB_SETBUTTONWIDTH, 0, MAKELPARAM(100, 100));
        memset(b, 0, sizeof b);
        for (i = 0; i < n; i++) {
            int sep = (what == 10 && i == 1) || ((what == 11 || what == 12) && i == n - 1) || (what == 13 && i == n - 2);
            b[i].iBitmap = sep ? (what == 12 ? 30 : 0) : f & K_NOIMG ? I_IMAGENONE : 0; b[i].idCommand = 10 + i; b[i].fsState = (BYTE)(TBSTATE_ENABLED | (what == 19 && i == n - 1 ? TBSTATE_HIDDEN : 0)); b[i].fsStyle = (BYTE)(sep ? BTNS_SEP : kinds[k].style);
            b[i].iString = sep || !(f & K_TEXT) ? 0 : (INT_PTR)((f & K_SHORTLAST) && i == n - 1 ? L"ab" : L"Longer label");
        }
        SM(tb, TB_ADDBUTTONSW, n, (LPARAM)b);
        if (what == 1) SM(tb, TB_SETBUTTONSIZE, 0, MAKELPARAM(60, 40));
        if (what == 2) SM(tb, TB_SETBUTTONSIZE, 0, MAKELPARAM(100, 40));
        if (what == 6) SM(tb, TB_SETBUTTONSIZE, 0, MAKELPARAM(100, 42));
        if (what == 7) SM(tb, TB_SETBUTTONSIZE, 0, MAKELPARAM(30, 42));
        if (what == 14) { TBBUTTONINFOW bi; memset(&bi, 0, sizeof bi); bi.cbSize = sizeof bi; bi.dwMask = TBIF_SIZE; bi.cx = 70; for (i = 0; i < n; i++) SM(tb, TB_SETBUTTONINFOW, 10 + i, (LPARAM)&bi); }
        rows_at(tb, own, 2000, n, r); GetClientRect(tb, &q); nonclient = 2000 - q.right;
        for (wide = 0, i = 0; i < n; i++) { if (r[i].right > wide) wide = r[i].right; if (i < 4) sprintf(o + strlen(o), " %ld-%ld", r[i].left, r[i].right); }
        /* from wide to narrow: the first client width at which the row breaks, and whether a narrower one is whole again */
        for (w = wide + 6; w > wide - 120 && w > 4; w--) {
            int br = rows_at(tb, own, w + nonclient, n, r);
            if (br && lim == -1000) { lim = w; for (i = 1; i < n; i++) if (r[i].right && r[i].top > r[0].top) { first = i; break; } }
            if (!br && lim != -1000) again++;
        }
        CALL(SM(tb, TB_GETBUTTONSIZE, 0, 0)); g_err = SEED; bx = LOWORD(g_ret); by = HIWORD(g_ret); g_ret = 0;
        if (lim == -1000) ROW("wide layout%s ends=%d; never breaks down to 120 less; button %dx%d", o, wide, bx, by);
        else ROW("wide layout%s ends=%d; may hang over by %d; at %d button %d starts the next row; whole again at %d narrower widths; button %dx%d", o, wide, wide - lim - 1, wide - lim, first, again, bx, by);
        DestroyWindow(tb);
    }
}

/* ==== list ==== */
static HWND l_lv; static int l_do, l_left, l_ask;
static void l_add(int at, int id) { LVITEMW i; memset(&i, 0, sizeof i); i.mask = LVIF_PARAM | LVIF_TEXT; i.iItem = at; i.lParam = id; i.pszText = (WCHAR *)L"new"; SM(l_lv, LVM_INSERTITEMW, 0, (LPARAM)&i); }
static LRESULT l_notify(NMHDR *n)
{
    if (n->hwndFrom != l_lv) return 0;
    if (n->code == LVN_DELETEITEM || n->code == LVN_DELETEALLITEMS) {
        NMLISTVIEW *v = (NMLISTVIEW *)n; int all = n->code == LVN_DELETEALLITEMS; if (all) note(" ALL"); else note(" %d:%d", v->iItem, (int)v->lParam);
        if (l_left > 0 && ((l_do & 3) == 1 || (l_do & 3) == 2) && all == !!(l_do & 4)) { l_left--; l_add((l_do & 3) == 1 ? 0 : 1000, 90 + l_left); }
        if (l_left > 0 && (l_do & 3) == 3 && all == !!(l_do & 4)) { l_left = 0; SM(l_lv, LVM_DELETEITEM, 0, 0); }
        return all && (l_do & 8) ? TRUE : FALSE;
    }
    if (n->code == LVN_GETDISPINFOW) {
        NMLVDISPINFOW *d = (NMLVDISPINFOW *)n; l_ask++;
        if (l_do == 100) RaiseException(0xE0000001, 0, 0, NULL);
        if (d->item.mask & LVIF_TEXT) d->item.pszText = (WCHAR *)L"a text of some length";
        if (d->item.mask & LVIF_STATE) {
            d->item.state = d->item.iItem >= 2 ? LVIS_SELECTED : 0;
            if (l_left > 0 && d->item.iItem >= (l_do > 200 ? 2 : 1)) { l_left = 0; switch (l_do % 100) { case 1: SM(l_lv, LVM_DELETEITEM, 2, 0); break; case 2: SM(l_lv, LVM_DELETEALLITEMS, 0, 0); break; case 3: l_add(0, 99); break; case 4: SM(l_lv, LVM_SETITEMCOUNT, 1, 0); break; case 5: DestroyWindow(l_lv); break; } }
        }
    }
    return 0;
}
static void l_make(DWORD st, int n, WCHAR *text)
{
    LVCOLUMNW c; LVITEMW i; int k;
    l_lv = ctl(WC_LISTVIEWW, st, 400, 200); memset(&c, 0, sizeof c); c.mask = LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM; c.pszText = (WCHAR *)L"col";
    for (k = 0; k < 3; k++) { c.cx = 60 + k; c.iSubItem = k; SM(l_lv, LVM_INSERTCOLUMNW, k, (LPARAM)&c); }
    if (st & LVS_OWNERDATA) { SM(l_lv, LVM_SETITEMCOUNT, n, 0); return; }
    for (k = 0; k < n; k++) { memset(&i, 0, sizeof i); i.mask = LVIF_PARAM | LVIF_TEXT; i.iItem = k; i.lParam = k + 1; i.pszText = text; SM(l_lv, LVM_INSERTITEMW, 0, (LPARAM)&i); }
}
static void l_items(char *o) { int n = (int)SM(l_lv, LVM_GETITEMCOUNT, 0, 0), k; LVITEMW i; sprintf(o, "count=%d", n); for (k = 0; k < n && k < 9; k++) { memset(&i, 0, sizeof i); i.mask = LVIF_PARAM; i.iItem = k; SM(l_lv, LVM_GETITEMW, 0, (LPARAM)&i); sprintf(o + strlen(o), " %d", (int)i.lParam); } }
static int hd_width(HWND h, int i) { HDITEMW x; memset(&x, 0, sizeof x); x.mask = HDI_WIDTH; return SM(h, HDM_GETITEMW, i, (LPARAM)&x) ? x.cxy : -1; }
static void grp_list(int arg)
{
    static const char *const dn[] = { "nothing", "inserts_at_0", "inserts_at_the_end", "deletes_item_0" }, *const sn[] = { "deletes_the_item", "deletes_all", "inserts_at_0", "sets_the_count_to_1", "destroys_the_window" };
#define M(x, i) { #x, x, i }
    static const struct { const char *n; UINT m; int ix; } hi[] = { M(LVM_GETITEMSTATE, 1), M(LVM_SETITEMSTATE, 1), M(LVM_GETITEMRECT, 1), M(LVM_GETITEMPOSITION, 1), M(LVM_GETITEMTEXTW, 1), M(LVM_SETITEMTEXTW, 1), M(LVM_DELETEITEM, 1), M(LVM_ENSUREVISIBLE, 1), M(LVM_GETCOLUMNW, 1), M(LVM_SETCOLUMNW, 1), M(LVM_DELETECOLUMN, 1), M(LVM_INSERTCOLUMNW, 1), M(LVM_GETCOLUMNWIDTH, 1), M(LVM_SETCOLUMNWIDTH, 1),
        M(LVM_GETNEXTITEM, 0), M(LVM_FINDITEMW, 0), M(LVM_UPDATE, 1), M(LVM_REDRAWITEMS, 0), M(LVM_SETITEMCOUNT, 5), M(LVM_GETSUBITEMRECT, 1), M(LVM_ISITEMVISIBLE, 1), M(LVM_MAPINDEXTOID, 1), M(HDM_GETITEMW, 1), M(HDM_SETITEMW, 1), M(HDM_DELETEITEM, 1), M(HDM_GETITEMRECT, 1), M(HDM_INSERTITEMW, 1), M(HDM_ORDERTOINDEX, 1) };
    static const struct { const char *n; ULONGLONG add; } bits[] = { { "plain", 0 }, { "bit_32", 0x100000000ull }, { "high_half_ffffffff", 0xFFFFFFFF00000000ull }, { "bit_63", 0x8000000000000000ull } };
    int i, k, m, od; char o[300];
    if (!common(arg)) { INFO("setup", "comctl32 %s is not there", c_ver); return; }
    h_notify = l_notify;
    for (m = 0; m < 3; m++) for (k = 0; k < 4; k++) for (i = 0; i < 2; i++) for (od = 0; od < 2; od++) {
        if ((m == 0 && i) || (od && (m != 1 || k == 3))) continue;
        if (!CASE("%s.%s.%s_in_%s%s", c_ver, m == 0 ? "LVM_DELETEITEM_1" : m == 1 ? "LVM_DELETEALLITEMS" : "DestroyWindow", dn[k], i ? "LVN_DELETEALLITEMS" : "LVN_DELETEITEM", od ? "_and_LVN_DELETEALLITEMS_returns_TRUE" : "")) continue;
        l_do = 0; l_left = 3; l_make(LVS_REPORT, 4, (WCHAR *)L"x"); l_do = k | (i ? 4 : 0) | (od ? 8 : 0); h_log[0] = 0;
        if (m == 0) CALL(SM(l_lv, LVM_DELETEITEM, 1, 0)); else if (m == 1) CALL(SM(l_lv, LVM_DELETEALLITEMS, 0, 0)); else CALL(DestroyWindow(l_lv));
        g_err = SEED; if (m < 2) l_items(o); else strcpy(o, "-"); ROW("%s; notifications (index:lParam)%s", o, h_log); l_do = 0; if (m < 2) DestroyWindow(l_lv);
    }
    for (od = 0; od < 2; od++) for (k = 0; k < 2; k++) for (i = 0; i < 2; i++) {
        int w0, w1, h0, h1; HWND hd;
        if (!CASE("%s.LVM_SETCOLUMNWIDTH_%s.%s.LVN_GETDISPINFO_%s", c_ver, k ? "AUTOSIZE_USEHEADER" : "AUTOSIZE", od ? "OWNERDATA" : "callback_text", i ? "raises" : "answers")) continue;
        l_do = 0; l_make(LVS_REPORT | (od ? LVS_OWNERDATA : 0), 3, LPSTR_TEXTCALLBACKW); hd = (HWND)SM(l_lv, LVM_GETHEADER, 0, 0); w0 = (int)SM(l_lv, LVM_GETCOLUMNWIDTH, 0, 0); h0 = hd_width(hd, 0);
        l_do = i ? 100 : 0; l_ask = 0; CALL(SM(l_lv, LVM_SETCOLUMNWIDTH, 0, k ? LVSCW_AUTOSIZE_USEHEADER : LVSCW_AUTOSIZE)); g_err = SEED; l_do = 0; w1 = (int)SM(l_lv, LVM_GETCOLUMNWIDTH, 0, 0); h1 = hd_width(hd, 0);
        ROW("width %d -> %d, header %d -> %d, asked=%s", w0, w1, h0, h1, l_ask ? "yes" : "no"); DestroyWindow(l_lv);
    }
    for (od = 0; od < 2; od++) for (m = 0; m < 2; m++) for (k = 0; k < 5; k++) {
        if ((od && (k == 0 || k == 2)) || (!od && k == 3)) continue;
        if (!CASE("%s.LVM_GETNEXTITEM_SELECTED.%s.the_handler_%s_when_asked_about_%s", c_ver, od ? "OWNERDATA" : "callback_mask", sn[k], m ? "the_match" : "the_item_before")) continue;
        l_do = 0; l_make(LVS_REPORT | (od ? LVS_OWNERDATA : 0), 5, (WCHAR *)L"x"); SM(l_lv, LVM_SETCALLBACKMASK, LVIS_SELECTED, 0); l_do = (m ? 200 : 100) + k + 1; l_left = 1; l_ask = 0;
        CALL(SM(l_lv, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED)); g_err = SEED; l_do = 0;
        if (!IsWindow(l_lv)) strcpy(o, "no window"); else if (od) sprintf(o, "count=%d", (int)SM(l_lv, LVM_GETITEMCOUNT, 0, 0)); else l_items(o);
        ROW("%s; the handler ran=%d", o, !l_left); if (IsWindow(l_lv)) DestroyWindow(l_lv);
    }
    for (k = 0; k < (int)(sizeof hi / sizeof *hi); k++) for (m = 0; m < 4; m++) {
        HWND h; LVITEMW it; LVCOLUMNW co; HDITEMW hd; RECT r = { 0, 0, 0, 0 }; POINT p = { 0, 0 }; WCHAR t[40] = L"?"; LPARAM l = 0; int head = !strncmp(hi[k].n, "HDM", 3), *q = NULL, two = 0; LVFINDINFOW fi;
        if (!CASE("%s.wParam_high_bits.%s.%s", c_ver, hi[k].n, bits[m].n)) continue;
        l_do = 0; l_make(LVS_REPORT, 3, (WCHAR *)L"x"); h = head ? (HWND)SM(l_lv, LVM_GETHEADER, 0, 0) : l_lv; memset(&it, 0, sizeof it); memset(&co, 0, sizeof co); memset(&hd, 0, sizeof hd); memset(&fi, 0, sizeof fi);
        it.state = it.stateMask = LVIS_SELECTED; SM(l_lv, LVM_SETITEMSTATE, 1, (LPARAM)&it);
        switch (hi[k].m) {
        case LVM_GETITEMSTATE: l = LVIS_SELECTED; break; case LVM_SETITEMSTATE: it.state = 0; l = (LPARAM)&it; break; case LVM_GETITEMRECT: l = (LPARAM)&r; q = (int *)&r; two = 1; break; case LVM_GETITEMPOSITION: l = (LPARAM)&p; q = (int *)&p; two = 1; break;
        case LVM_GETITEMTEXTW: it.pszText = t; it.cchTextMax = 40; l = (LPARAM)&it; break; case LVM_SETITEMTEXTW: it.pszText = (WCHAR *)L"set"; l = (LPARAM)&it; break;
        case LVM_GETCOLUMNW: co.mask = LVCF_WIDTH; l = (LPARAM)&co; q = &co.cx; break; case LVM_SETCOLUMNW: case LVM_INSERTCOLUMNW: co.mask = LVCF_WIDTH; co.cx = 111; l = (LPARAM)&co; break; case LVM_SETCOLUMNWIDTH: l = 111; break;
        case LVM_GETNEXTITEM: l = LVNI_SELECTED; break; case LVM_FINDITEMW: fi.flags = LVFI_PARAM; fi.lParam = 2; l = (LPARAM)&fi; break; case LVM_REDRAWITEMS: l = 2; break; case LVM_GETSUBITEMRECT: r.top = 1; l = (LPARAM)&r; q = (int *)&r; two = 1; break;
        case HDM_GETITEMW: hd.mask = HDI_WIDTH; l = (LPARAM)&hd; q = &hd.cxy; break; case HDM_SETITEMW: case HDM_INSERTITEMW: hd.mask = HDI_WIDTH; hd.cxy = 111; l = (LPARAM)&hd; break; case HDM_GETITEMRECT: l = (LPARAM)&r; q = (int *)&r; two = 1; break;
        }
        CALL(SM(h, hi[k].m, (WPARAM)(bits[m].add | (ULONGLONG)hi[k].ix), l)); g_err = SEED; l_items(o); strcat(o, "; widths"); for (i = 0; i < 4; i++) sprintf(o + strlen(o), " %d", hd_width((HWND)SM(l_lv, LVM_GETHEADER, 0, 0), i));
        ROW("%s; item 1 selected=%lx%s out=%d,%d", o, (long)SM(l_lv, LVM_GETITEMSTATE, 1, LVIS_SELECTED), hi[k].m == LVM_GETITEMTEXTW ? (t[0] == 'x' ? " text=right" : " text=not written") : "", q ? q[0] : 0, two ? q[1] : 0); DestroyWindow(l_lv);
    }
}

/* ==== text ==== */
static WNDPROC x_old; static LONG x_len; static int x_lens, x_texts, x_long, x_ansi; static UINT x_mlen, x_mtext;
static LRESULT CALLBACK x_proc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == x_mlen) { x_lens++; if (x_len != 12345) return x_len; }
    if (m == x_mtext) { x_texts++; if (x_long) { int i; for (i = 0; i <= x_long; i++) if (x_ansi) ((char *)b)[i] = i < x_long ? 'z' : 0; else ((WCHAR *)b)[i] = i < x_long ? 'z' : 0; return x_long; } }
    return x_ansi ? CallWindowProcA(x_old, w, m, a, b) : CallWindowProcW(x_old, w, m, a, b);
}
static void grp_text(int arg)
{
    static const struct { const char *n; LONG v; } ln[] = { { "true", 12345 }, { "0", 0 }, { "2", 2 }, { "4_exact", 4 }, { "100", 100 }, { "4000", 4000 }, { "10000000", 10000000 }, { "7fffffff", 0x7fffffff }, { "ffffffff", -1 }, { "fffffffe", -2 } };
    static const char *const way[] = { "SendMessageA_to_a_unicode_window", "SendMessageW_to_an_ansi_window", "SendMessageW_to_a_unicode_window", "SendMessageA_to_an_ansi_window" }; int c, w, i, g; (void)arg;
    common(0);
    for (c = 0; c < 2; c++) for (w = 0; w < 4; w++) for (g = 0; g < 3; g++) for (i = 0; i < 10; i++) {
        HWND h; BYTE *na, *b, *p; int top, uni = w == 1 || w == 2, k; char s[60] = " -"; static const int lg[] = { 0, 3, 30 };
        if (g && i > 4) continue;
        if (!CASE("%s.%s.length_says_%s%s", c ? "CB_GETLBTEXT" : "LB_GETTEXT", way[w], ln[i].n, g == 1 ? ".writes_3_characters" : g == 2 ? ".writes_30_characters" : "")) continue;
        h = c ? ctl(L"ComboBox", CBS_DROPDOWNLIST | CBS_HASSTRINGS, 100, 100) : ctl(L"ListBox", 0, 100, 100); SM(h, c ? CB_ADDSTRING : LB_ADDSTRING, 0, (LPARAM)L"abcd");
        x_ansi = w == 1 || w == 3; x_old = (WNDPROC)(x_ansi ? SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)x_proc) : SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)x_proc));
        x_mlen = c ? CB_GETLBTEXTLEN : LB_GETTEXTLEN; x_mtext = c ? CB_GETLBTEXT : LB_GETTEXT; x_len = ln[i].v; x_long = lg[g]; x_lens = x_texts = 0;
        b = guarded(0x3000, 0x1000, &na); memset(b, 0xCC, 0x3000); p = b + 0x1000;
        CALL(uni ? SendMessageW(h, x_mtext, 0, (LPARAM)p) : SendMessageA(h, x_mtext, 0, (LPARAM)p)); for (top = 0x2000; top > 0 && p[top - 1] == 0xCC; top--) {}
        for (k = 0; k < 8 && k < top; k++) sprintf(s + 3 * k, " %02x", p[k]);
        g_err = SEED; ROW("written=%d bytes:%s; the window was asked for the length %d times, for the text %d times", top, s, x_lens, x_texts); DestroyWindow(h);
    }
}

/* ==== tool ==== */
static HWND t_tb; static int t_do, t_left;
static void t_btn(TBBUTTON *b, int id) { memset(b, 0, sizeof *b); b->idCommand = id; b->fsState = TBSTATE_ENABLED; b->iString = (INT_PTR)L"text"; }
static LRESULT CALLBACK tip_proc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    TBBUTTON x;
    if (m >= WM_USER && m < WM_USER + 100) {
        note(" %x", m - WM_USER);
        if (t_left > 0 && t_do) { t_left--; switch (t_do) { case 1: SM(t_tb, TB_DELETEBUTTON, 0, 0); break; case 2: while (SM(t_tb, TB_DELETEBUTTON, 0, 0)) {} break; case 3: t_btn(&x, 99); SM(t_tb, TB_INSERTBUTTONW, 0, (LPARAM)&x); break; case 4: DestroyWindow(t_tb); break; } }
        return 1;
    }
    return DefWindowProcW(w, m, a, b);
}
static void t_state(char *o)
{
    int n = (int)SM(t_tb, TB_BUTTONCOUNT, 0, 0), i; if (!IsWindow(t_tb)) { strcpy(o, "no window"); return; }
    sprintf(o, "count=%d (id:state)", n); for (i = 0; i < n && i < 8; i++) { TBBUTTON x; memset(&x, 0, sizeof x); SM(t_tb, TB_GETBUTTON, i, (LPARAM)&x); sprintf(o + strlen(o), " %d:%x", x.idCommand, x.fsState); }
}
static LRESULT t_notify(NMHDR *n) { if (n->hwndFrom == t_tb && n->code == NM_CLICK) note(" click:%d", (int)((NMMOUSE *)n)->dwItemSpec); return 0; }
static void t_make(int n) { TBBUTTON b[6]; int i; t_tb = ctl(TOOLBARCLASSNAMEW, CCS_NODIVIDER | TBSTYLE_TOOLTIPS | TBSTYLE_FLAT, 800, 60); SM(t_tb, TB_BUTTONSTRUCTSIZE, sizeof *b, 0); for (i = 0; i < n; i++) t_btn(&b[i], 10 + i); SM(t_tb, TB_ADDBUTTONSW, n, (LPARAM)b); SM(t_tb, TB_AUTOSIZE, 0, 0); }
static void grp_tool(int arg)
{
    static const char *const cn[] = { "TB_SETCMDID", "TB_ADDBUTTONSW", "TB_INSERTBUTTONW", "TB_DELETEBUTTON", "TB_SETBUTTONINFOW_command", "TB_HIDEBUTTON", "TB_AUTOSIZE" }, *const dn[] = { "does_nothing", "deletes_button_0", "deletes_all", "inserts_at_0", "destroys_the_toolbar" };
    static const char *const an[] = { "nothing", "TB_INSERTBUTTON_0", "TB_INSERTBUTTON_1", "TB_INSERTBUTTON_2", "TB_DELETEBUTTON_0", "TB_DELETEBUTTON_1", "TB_DELETEBUTTON_2", "TB_ADDBUTTONS", "TB_MOVEBUTTON_1_0", "TB_MOVEBUTTON_0_2", "TB_SETCMDID_1_55", "TB_HIDEBUTTON_0" };
    WNDCLASSW wc; HWND tip; int c, d, i; char o[300], o2[300], o3[300];
    if (!common(arg)) { INFO("setup", "comctl32 %s is not there", c_ver); return; }
    memset(&wc, 0, sizeof wc); wc.lpfnWndProc = tip_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"q1440tip"; RegisterClassW(&wc); h_notify = t_notify;
    for (c = 0; c < 7; c++) for (d = 0; d < 5; d++) {
        TBBUTTON b[2]; TBBUTTONINFOW bi;
        if (!CASE("%s.the_tooltip_window_%s_during.%s", c_ver, dn[d], cn[c])) continue;
        t_do = 0; t_make(3); tip = CreateWindowExW(0, L"q1440tip", L"", WS_POPUP, 0, 0, 10, 10, w_top, NULL, wc.hInstance, NULL); SM(t_tb, TB_SETTOOLTIPS, (WPARAM)tip, 0); h_log[0] = 0; t_do = d; t_left = 1; t_btn(&b[0], 20); t_btn(&b[1], 21); memset(&bi, 0, sizeof bi); bi.cbSize = sizeof bi; bi.dwMask = TBIF_COMMAND; bi.idCommand = 55;
        switch (c) { case 0: CALL(SM(t_tb, TB_SETCMDID, 0, 55)); break; case 1: CALL(SM(t_tb, TB_ADDBUTTONSW, 2, (LPARAM)b)); break; case 2: CALL(SM(t_tb, TB_INSERTBUTTONW, 1, (LPARAM)b)); break; case 3: CALL(SM(t_tb, TB_DELETEBUTTON, 1, 0)); break; case 4: CALL(SM(t_tb, TB_SETBUTTONINFOW, 11, (LPARAM)&bi)); break; case 5: CALL(SM(t_tb, TB_HIDEBUTTON, 11, TRUE)); break; default: CALL(SM(t_tb, TB_AUTOSIZE, 0, 0)); }
        g_err = SEED; t_do = 0; if (strlen(h_log) > 60) strcpy(h_log + 60, "..."); t_state(o); ROW("%s; messages to the tooltip window (WM_USER+)%s", o, h_log); if (IsWindow(t_tb)) DestroyWindow(t_tb); DestroyWindow(tip);
    }
    for (i = 0; i < 12; i++) {
        RECT r; LPARAM p; TBBUTTON b; int hot, cap;
        if (!CASE("%s.button_1_is_pressed_then.%s", c_ver, an[i])) continue;
        t_do = 0; t_make(4); SM(t_tb, TB_GETITEMRECT, 1, (LPARAM)&r); p = MAKELPARAM((r.left + r.right) / 2, (r.top + r.bottom) / 2); h_log[0] = 0; h_cmd = 0; t_btn(&b, 99);
        SM(t_tb, WM_MOUSEMOVE, 0, p); SM(t_tb, WM_LBUTTONDOWN, MK_LBUTTON, p); t_state(o);
        switch (i) { case 1: case 2: case 3: SM(t_tb, TB_INSERTBUTTONW, i - 1, (LPARAM)&b); break; case 4: case 5: case 6: SM(t_tb, TB_DELETEBUTTON, i - 4, 0); break; case 7: SM(t_tb, TB_ADDBUTTONSW, 1, (LPARAM)&b); break; case 8: SM(t_tb, TB_MOVEBUTTON, 1, 0); break; case 9: SM(t_tb, TB_MOVEBUTTON, 0, 2); break; case 10: SM(t_tb, TB_SETCMDID, 1, 55); break; case 11: SM(t_tb, TB_HIDEBUTTON, 10, TRUE); break; }
        t_state(o2); hot = (int)SM(t_tb, TB_GETHOTITEM, 0, 0); cap = GetCapture() == t_tb; SM(t_tb, WM_LBUTTONUP, 0, p); t_state(o3); CALL(h_cmd); g_err = SEED;
        ROW("(command that is sent) pressed: %s; afterwards: %s hot=%d capture=%d; released: %s;%.60s", o, o2, hot, cap, o3, h_log); DestroyWindow(t_tb);
    }
}

#ifndef Q173_PART     /* sweep273_oracle.c takes the controls */
static const Group groups[] = {
    { "wrap", grp_wrap, 0, 0, 20000 }, { "wrap", grp_wrap, 1, 0, 20000 }, { "list", grp_list, 0, 0, 15000 }, { "list", grp_list, 1, 0, 15000 },
    { "text", grp_text, 0, 0, 15000 }, { "tool", grp_tool, 0, 0, 15000 }, { "tool", grp_tool, 1, 0, 15000 },
};
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440ctl"); }
#endif
