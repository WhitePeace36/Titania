/* COMBOBOX (src/combobox.cpp): simple, drop-down and drop-down list combo boxes. CB_* messages,
 * CBN_* notifications, keyboard and mouse drop-downs, the edit child, owner-draw through the parent,
 * dialog templates, ANSI combos and GetComboBoxInfo. At least one successful and one failing case per
 * message. Runs headless, and on Wayland (the open list as an xdg_popup). */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <commctrl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static int notes[64], nnotes;
static int measured_field, measured_item, drawn_field, deleted;
static ULONG_PTR drawn_data;
static LRESULT CALLBACK parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_COMMAND:
        if (LOWORD(wp) >= 100 && nnotes < 64) notes[nnotes++] = HIWORD(wp);
        return 0;
    case WM_MEASUREITEM: {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)lp;
        if (mi->CtlType == ODT_COMBOBOX && mi->CtlID == 200) {
            if (mi->itemID == (UINT)-1) { measured_field++; mi->itemHeight = 20; }
            else { measured_item++; mi->itemHeight = 15; }
        }
        return TRUE;
    }
    case WM_DRAWITEM: {
        DRAWITEMSTRUCT *di = (DRAWITEMSTRUCT *)lp;
        if (di->CtlType == ODT_COMBOBOX && di->CtlID == 200 && (di->itemState & ODS_COMBOBOXEDIT) && di->hwndItem == GetDlgItem(h, 200)) { drawn_field++; drawn_data = di->itemData; }
        return TRUE;
    }
    case WM_DELETEITEM: {
        DELETEITEMSTRUCT *d = (DELETEITEMSTRUCT *)lp;
        if (d->CtlType == ODT_COMBOBOX && d->CtlID == 200 && d->hwndItem == GetDlgItem(h, 200)) deleted++;
        return TRUE;
    }
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void reset_notes(void) { nnotes = 0; }
static int noted(int code) { for (int i = 0; i < nnotes; i++) if (notes[i] == code) return 1; return 0; }
static int height(HWND h) { RECT r; GetWindowRect(h, &r); return r.bottom - r.top; }
static HWND parent;

static void test_dropdownlist(void)
{
    HWND c = CreateWindowExW(0, L"ComboBox", NULL, WS_CHILD | WS_VISIBLE | WS_VSCROLL | CBS_DROPDOWNLIST, 10, 10, 120, 150, parent, (HMENU)100, NULL, NULL);
    CHECK(c != NULL);
    WCHAR cls[32];
    CHECK(GetClassNameW(c, cls, 32) && !lstrcmpiW(cls, L"ComboBox"));
    int closed = height(c);
    CHECK(closed > 10 && closed < 150);   /* the created height is the dropped height */

    /* GetComboBoxInfo */
    COMBOBOXINFO ci = { sizeof ci };
    CHECK(GetComboBoxInfo(c, &ci) && ci.hwndCombo == c && ci.hwndItem == c && ci.hwndList && ci.rcButton.right > ci.rcButton.left);
    CHECK(GetClassNameW(ci.hwndList, cls, 32) && !lstrcmpW(cls, L"ComboLBox") && GetDlgCtrlID(ci.hwndList) == 1000);
    CHECK(!IsWindowVisible(ci.hwndList));
    COMBOBOXINFO bad = { 0 };
    SetLastError(0xdeadbeef);
    CHECK(!GetComboBoxInfo(c, &bad));
    CHECK(!GetComboBoxInfo(parent, &ci));

    /* CB_ADDSTRING / CB_INSERTSTRING / CB_GETCOUNT / CB_DELETESTRING */
    CHECK(SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"apple") == 0);
    CHECK(SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"banana") == 1);
    CHECK(SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"cherry") == 2);
    CHECK(SendMessageW(c, CB_INSERTSTRING, 1, (LPARAM)L"apricot") == 1);
    CHECK(SendMessageW(c, CB_GETCOUNT, 0, 0) == 4);
    CHECK(SendMessageW(c, CB_INSERTSTRING, 9, (LPARAM)L"x") == CB_ERR);
    CHECK(SendMessageW(c, CB_DELETESTRING, 1, 0) == 3);
    CHECK(SendMessageW(c, CB_DELETESTRING, 7, 0) == CB_ERR);
    /* CB_GETLBTEXT / CB_GETLBTEXTLEN */
    WCHAR buf[64];
    CHECK(SendMessageW(c, CB_GETLBTEXTLEN, 1, 0) == 6 && SendMessageW(c, CB_GETLBTEXT, 1, (LPARAM)buf) == 6 && !lstrcmpW(buf, L"banana"));
    CHECK(SendMessageW(c, CB_GETLBTEXTLEN, 5, 0) == CB_ERR && SendMessageW(c, CB_GETLBTEXT, 5, (LPARAM)buf) == CB_ERR);

    /* CB_SETCURSEL / CB_GETCURSEL: no notification; the field shows the item */
    reset_notes();
    CHECK(SendMessageW(c, CB_SETCURSEL, 1, 0) == 1 && SendMessageW(c, CB_GETCURSEL, 0, 0) == 1 && nnotes == 0);
    CHECK(GetWindowTextLengthW(c) == 6 && GetWindowTextW(c, buf, 64) == 6 && !lstrcmpW(buf, L"banana"));
    /* out of range: CB_ERR, the selection and the field stay (Win11 26100); -1 clears both */
    CHECK(SendMessageW(c, CB_SETCURSEL, 9, 0) == CB_ERR && SendMessageW(c, CB_GETCURSEL, 0, 0) == 1);
    CHECK(GetWindowTextW(c, buf, 64) == 6 && !lstrcmpW(buf, L"banana"));
    CHECK(SendMessageW(c, CB_SETCURSEL, (WPARAM)-1, 0) == CB_ERR && SendMessageW(c, CB_GETCURSEL, 0, 0) == CB_ERR);
    CHECK(GetWindowTextW(c, buf, 64) == 0 && !buf[0]);
    /* CB_FINDSTRING / CB_FINDSTRINGEXACT / CB_SELECTSTRING */
    CHECK(SendMessageW(c, CB_FINDSTRING, (WPARAM)-1, (LPARAM)L"BAN") == 1);
    CHECK(SendMessageW(c, CB_FINDSTRING, (WPARAM)-1, (LPARAM)L"zz") == CB_ERR);
    CHECK(SendMessageW(c, CB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"Cherry") == 2);
    CHECK(SendMessageW(c, CB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)L"cher") == CB_ERR);
    CHECK(SendMessageW(c, CB_SELECTSTRING, (WPARAM)-1, (LPARAM)L"ch") == 2 && SendMessageW(c, CB_GETCURSEL, 0, 0) == 2);
    CHECK(SendMessageW(c, CB_SELECTSTRING, (WPARAM)-1, (LPARAM)L"zz") == CB_ERR && SendMessageW(c, CB_GETCURSEL, 0, 0) == 2);
    /* WM_SETTEXT selects an exact match */
    CHECK(SetWindowTextW(c, L"apple") && SendMessageW(c, CB_GETCURSEL, 0, 0) == 0);
    CHECK(SendMessageW(c, WM_SETTEXT, 0, (LPARAM)L"grape") == CB_ERR && SendMessageW(c, CB_GETCURSEL, 0, 0) == 0);
    /* CB_SETITEMDATA / CB_GETITEMDATA */
    CHECK(SendMessageW(c, CB_SETITEMDATA, 2, 0x1234) != CB_ERR && SendMessageW(c, CB_GETITEMDATA, 2, 0) == 0x1234);
    CHECK(SendMessageW(c, CB_SETITEMDATA, 9, 1) == CB_ERR && SendMessageW(c, CB_GETITEMDATA, 9, 0) == CB_ERR);
    /* edit messages without an edit */
    CHECK(SendMessageW(c, CB_GETEDITSEL, 0, 0) == CB_ERR && SendMessageW(c, CB_SETEDITSEL, 0, 0) == CB_ERR);

    /* CB_SHOWDROPDOWN / CB_GETDROPPEDSTATE */
    reset_notes();
    CHECK(SendMessageW(c, CB_SHOWDROPDOWN, TRUE, 0) && SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0) == TRUE);
    CHECK(noted(CBN_DROPDOWN) && (GetWindowLongW(ci.hwndList, GWL_STYLE) & WS_VISIBLE) /* the test parent is hidden: IsWindowVisible is FALSE for its descendants */ && height(c) > closed);
    reset_notes();
    CHECK(SendMessageW(c, CB_SHOWDROPDOWN, FALSE, 0) && SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0) == FALSE);
    CHECK(nnotes == 2 && notes[0] == CBN_SELENDCANCEL && notes[1] == CBN_CLOSEUP && height(c) == closed && !IsWindowVisible(ci.hwndList));
    CHECK(SendMessageW(c, CB_SHOWDROPDOWN, FALSE, 0) && nnotes == 2);   /* already closed: nothing */
    /* CB_GETDROPPEDCONTROLRECT */
    RECT dr, wr;
    GetWindowRect(c, &wr);
    CHECK(SendMessageW(c, CB_GETDROPPEDCONTROLRECT, 0, (LPARAM)&dr) && dr.left == wr.left && dr.top == wr.top && dr.bottom - dr.top == 150);
    CHECK(SendMessageW(c, CB_GETDROPPEDCONTROLRECT, 0, 0) == CB_ERR);

    /* keyboard */
    SendMessageW(c, CB_SETCURSEL, 0, 0);
    reset_notes();
    SetFocus(c);
    CHECK(GetFocus() == c && noted(CBN_SETFOCUS));
    reset_notes();
    SendMessageW(c, WM_KEYDOWN, VK_DOWN, 0);
    CHECK(SendMessageW(c, CB_GETCURSEL, 0, 0) == 1 && nnotes == 1 && notes[0] == CBN_SELCHANGE);
    SendMessageW(c, WM_KEYDOWN, VK_END, 0);
    CHECK(SendMessageW(c, CB_GETCURSEL, 0, 0) == 2);
    reset_notes();
    SendMessageW(c, WM_KEYDOWN, VK_DOWN, 0);   /* at the end: nothing */
    CHECK(SendMessageW(c, CB_GETCURSEL, 0, 0) == 2 && nnotes == 0);
    SendMessageW(c, WM_KEYDOWN, VK_HOME, 0);
    CHECK(SendMessageW(c, CB_GETCURSEL, 0, 0) == 0);
    SendMessageW(c, WM_CHAR, 'c', 0);   /* type-ahead */
    CHECK(SendMessageW(c, CB_GETCURSEL, 0, 0) == 2);
    /* F4 drops; Esc restores the selection and cancels */
    reset_notes();
    SendMessageW(c, WM_KEYDOWN, VK_F4, 0);
    CHECK(SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0) && noted(CBN_DROPDOWN));
    SendMessageW(c, WM_KEYDOWN, VK_UP, 0);
    CHECK(SendMessageW(c, CB_GETCURSEL, 0, 0) == 1);
    reset_notes();
    SendMessageW(c, WM_KEYDOWN, VK_ESCAPE, 0);
    CHECK(!SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0) && SendMessageW(c, CB_GETCURSEL, 0, 0) == 2 && noted(CBN_SELENDCANCEL) && noted(CBN_CLOSEUP));
    /* Alt+Down drops; Enter keeps the selection */
    SendMessageW(c, WM_SYSKEYDOWN, VK_DOWN, 1 << 29);
    CHECK(SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0));
    MSG msg = { c, WM_KEYDOWN, VK_RETURN, 0 };
    CHECK(SendMessageW(c, WM_GETDLGCODE, VK_RETURN, (LPARAM)&msg) & DLGC_WANTMESSAGE);
    SendMessageW(c, WM_KEYDOWN, VK_UP, 0);
    reset_notes();
    SendMessageW(c, WM_KEYDOWN, VK_RETURN, 0);
    CHECK(!SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0) && SendMessageW(c, CB_GETCURSEL, 0, 0) == 1);
    CHECK(nnotes == 2 && notes[0] == CBN_SELENDOK && notes[1] == CBN_CLOSEUP);
    CHECK(!(SendMessageW(c, WM_GETDLGCODE, VK_RETURN, (LPARAM)&msg) & DLGC_WANTMESSAGE));

    /* mouse: a click on the field drops, a click on an item selects and closes */
    SendMessageW(c, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(10, 5));
    CHECK(SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0));
    int ih = (int)SendMessageW(c, CB_GETITEMHEIGHT, 0, 0);
    reset_notes();
    SendMessageW(ci.hwndList, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(5, ih * 2 + 1));
    SendMessageW(ci.hwndList, WM_LBUTTONUP, 0, MAKELPARAM(5, ih * 2 + 1));
    CHECK(SendMessageW(c, CB_GETCURSEL, 0, 0) == 2 && !SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0));
    CHECK(noted(CBN_SELCHANGE) && noted(CBN_SELENDOK) && noted(CBN_CLOSEUP) && !noted(CBN_KILLFOCUS) && GetFocus() == c);
    /* focus leaving closes the list */
    SendMessageW(c, CB_SHOWDROPDOWN, TRUE, 0);
    reset_notes();
    SetFocus(parent);
    CHECK(!SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0) && noted(CBN_SELENDCANCEL) && noted(CBN_KILLFOCUS));

    /* heights */
    int field = (int)SendMessageW(c, CB_GETITEMHEIGHT, (WPARAM)-1, 0);
    CHECK(field > ih && ih > 0);
    CHECK(SendMessageW(c, CB_SETITEMHEIGHT, (WPARAM)-1, 30) == 0 && SendMessageW(c, CB_GETITEMHEIGHT, (WPARAM)-1, 0) == 30 && height(c) == closed + 30 - field);
    CHECK(SendMessageW(c, CB_SETITEMHEIGHT, (WPARAM)-1, 0) == CB_ERR);
    /* a later size is the dropped height too */
    SetWindowPos(c, NULL, 0, 0, 120, 200, SWP_NOMOVE | SWP_NOZORDER);
    CHECK(height(c) == closed + 30 - field && SendMessageW(c, CB_GETDROPPEDCONTROLRECT, 0, (LPARAM)&dr) && dr.bottom - dr.top == 200);
    /* extended UI, dropped width, minimum visible items */
    CHECK(SendMessageW(c, CB_SETEXTENDEDUI, TRUE, 0) == CB_OKAY && SendMessageW(c, CB_GETEXTENDEDUI, 0, 0) == TRUE);
    SetFocus(c);
    SendMessageW(c, WM_KEYDOWN, VK_DOWN, 0);   /* extended UI: Down drops */
    CHECK(SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0));
    SendMessageW(c, WM_KEYDOWN, VK_RETURN, 0);
    CHECK(SendMessageW(c, CB_SETDROPPEDWIDTH, 300, 0) == 300 && SendMessageW(c, CB_GETDROPPEDWIDTH, 0, 0) == 300);
    CHECK(SendMessageW(c, CB_SETDROPPEDWIDTH, 10, 0) == 120);
    CHECK(SendMessageW(c, CB_SETDROPPEDWIDTH, (WPARAM)-5, 0) == 120);
    CHECK(SendMessageW(c, CB_SETMINVISIBLE, 5, 0) == TRUE && SendMessageW(c, CB_GETMINVISIBLE, 0, 0) == 5);
    CHECK(SendMessageW(c, CB_SETMINVISIBLE, 0, 0) == FALSE && SendMessageW(c, CB_GETMINVISIBLE, 0, 0) == 5);
    /* CB_SETTOPINDEX / CB_GETTOPINDEX, CB_RESETCONTENT */
    CHECK(SendMessageW(c, CB_SETTOPINDEX, 0, 0) == 0 && SendMessageW(c, CB_GETTOPINDEX, 0, 0) == 0);   /* all items fit: no scrolling */
    CHECK(SendMessageW(c, CB_SETTOPINDEX, 50, 0) == CB_ERR);
    CHECK(SendMessageW(c, CB_RESETCONTENT, 0, 0) && SendMessageW(c, CB_GETCOUNT, 0, 0) == 0 && SendMessageW(c, CB_GETCURSEL, 0, 0) == CB_ERR);
    DestroyWindow(c);
}

static void test_dropdown(void)
{
    HWND c = CreateWindowExW(0, L"ComboBox", L"start", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN | CBS_AUTOHSCROLL, 10, 40, 120, 150, parent, (HMENU)101, NULL, NULL);
    HWND e = GetDlgItem(c, 1001);
    WCHAR cls[32], buf[64];
    CHECK(e && GetClassNameW(e, cls, 32) && !lstrcmpiW(cls, L"Edit"));
    COMBOBOXINFO ci = { sizeof ci };
    CHECK(GetComboBoxInfo(c, &ci) && ci.hwndItem == e);
    /* the text lives in the edit */
    CHECK(GetWindowTextW(c, buf, 64) == 5 && !lstrcmpW(buf, L"start") && GetWindowTextW(e, buf, 64) == 5);
    CHECK(SetWindowTextW(c, L"free text") && GetWindowTextW(e, buf, 64) == 9 && !lstrcmpW(buf, L"free text"));
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"one");
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"two");
    CHECK(SendMessageW(c, CB_SETCURSEL, 1, 0) == 1 && GetWindowTextW(e, buf, 64) == 3 && !lstrcmpW(buf, L"two"));
    /* CB_SETEDITSEL / CB_GETEDITSEL / CB_LIMITTEXT */
    DWORD s = 0, t = 0;
    CHECK(SendMessageW(c, CB_SETEDITSEL, 0, MAKELPARAM(1, 3)) == TRUE);
    CHECK(SendMessageW(c, CB_GETEDITSEL, (WPARAM)&s, (LPARAM)&t) == MAKELONG(1, 3) && s == 1 && t == 3);
    CHECK(SendMessageW(c, CB_LIMITTEXT, 4, 0) == TRUE && SendMessageW(e, EM_GETLIMITTEXT, 0, 0) == 4);
    /* typing: CBN_EDITUPDATE then CBN_EDITCHANGE */
    SetFocus(c);
    CHECK(GetFocus() == e);
    reset_notes();
    SendMessageW(e, WM_CHAR, 'x', 0);
    CHECK(nnotes == 2 && notes[0] == CBN_EDITUPDATE && notes[1] == CBN_EDITCHANGE);
    /* arrow keys in the edit belong to the combo */
    SendMessageW(c, CB_SETCURSEL, 0, 0);
    reset_notes();
    SendMessageW(e, WM_KEYDOWN, VK_DOWN, 0);
    CHECK(SendMessageW(c, CB_GETCURSEL, 0, 0) == 1 && noted(CBN_SELCHANGE) && GetWindowTextW(e, buf, 64) == 3 && !lstrcmpW(buf, L"two"));
    SendMessageW(e, WM_KEYDOWN, VK_F4, 0);
    CHECK(SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0));
    CHECK(SendMessageW(e, WM_GETDLGCODE, 0, 0) & DLGC_WANTALLKEYS);
    SendMessageW(e, WM_KEYDOWN, VK_ESCAPE, 0);
    CHECK(!SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0));
    /* a click on the field (the edit) does not drop; the button does */
    SendMessageW(c, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(118 - 4, 5));
    CHECK(SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0));
    SendMessageW(c, CB_SHOWDROPDOWN, FALSE, 0);
    /* CB_RESETCONTENT clears the edit */
    CHECK(SendMessageW(c, CB_RESETCONTENT, 0, 0) && GetWindowTextLengthW(c) == 0);
    DestroyWindow(c);
}

static void test_simple(void)
{
    HWND c = CreateWindowExW(0, L"ComboBox", NULL, WS_CHILD | WS_VISIBLE | CBS_SIMPLE, 150, 10, 100, 120, parent, (HMENU)102, NULL, NULL);
    COMBOBOXINFO ci = { sizeof ci };
    CHECK(GetComboBoxInfo(c, &ci) && ci.stateButton == STATE_SYSTEM_INVISIBLE && (GetWindowLongW(ci.hwndList, GWL_STYLE) & WS_VISIBLE));
    CHECK(height(c) == 120);   /* the list is always there */
    CHECK(SendMessageW(c, CB_SHOWDROPDOWN, TRUE, 0) && !SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0));
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"a");
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"b");
    reset_notes();
    SendMessageW(ci.hwndList, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(5, 1));
    CHECK(SendMessageW(c, CB_GETCURSEL, 0, 0) == 0 && noted(CBN_SELCHANGE));
    WCHAR buf[8];
    CHECK(GetWindowTextW(c, buf, 8) == 1 && buf[0] == 'a');
    reset_notes();
    SendMessageW(ci.hwndList, WM_LBUTTONDBLCLK, MK_LBUTTON, MAKELPARAM(5, 1));
    CHECK(noted(CBN_DBLCLK));
    DestroyWindow(c);
}

static void test_sorted_ownerdraw(void)
{
    HWND c = CreateWindowExW(0, L"ComboBox", NULL, WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | CBS_SORT | CBS_HASSTRINGS, 10, 70, 100, 100, parent, (HMENU)103, NULL, NULL);
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"pear");
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"Apple");
    CHECK(SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"fig") == 1);   /* sorted, case-insensitive */
    WCHAR buf[16];
    CHECK(SendMessageW(c, CB_GETLBTEXT, 0, (LPARAM)buf) == 5 && !lstrcmpW(buf, L"Apple"));
    DestroyWindow(c);

    /* owner-draw: the parent measures and draws as ODT_COMBOBOX */
    measured_field = measured_item = drawn_field = deleted = 0;
    c = CreateWindowExW(0, L"ComboBox", NULL, WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED, 10, 100, 100, 100, parent, (HMENU)200, NULL, NULL);
    CHECK(measured_field >= 1 && measured_item >= 1);
    /* Win11 26100: CB_GETITEMHEIGHT(-1) returns WM_MEASUREITEM's itemHeight directly (no +2). */
    CHECK(SendMessageW(c, CB_GETITEMHEIGHT, (WPARAM)-1, 0) == 20 && SendMessageW(c, CB_GETITEMHEIGHT, 0, 0) == 15);
    CHECK(SendMessageW(c, CB_ADDSTRING, 0, 0xABCD) == 0 && SendMessageW(c, CB_GETITEMDATA, 0, 0) == 0xABCD);
    SendMessageW(c, CB_SETCURSEL, 0, 0);
    /* Win11 26100 (p3_sweep147:26 / own-tests/table.tsv:1414): hidden parent suppresses child UpdateWindow */
    InvalidateRect(c, NULL, TRUE);
    UpdateWindow(c);
    CHECK(drawn_field == 0);
    ShowWindow(parent, SW_SHOW);
    InvalidateRect(c, NULL, TRUE);
    UpdateWindow(c);
    CHECK(drawn_field >= 1 && drawn_data == 0xABCD);
    ShowWindow(parent, SW_HIDE);
    CHECK(SendMessageW(c, CB_DELETESTRING, 0, 0) == 0 && deleted == 1);
    DestroyWindow(c);
}

static void test_dialog_and_ansi(void)
{
    /* a COMBOBOX item (class atom 0x0085) in a dialog template */
#pragma pack(push, 2)
    struct { DLGTEMPLATE t; WORD menu, cls, title; DLGITEMTEMPLATE it; WORD cls_ff, cls_atom, text, extra; } tpl;   /* the item at offset 24: DWORD-aligned */
#pragma pack(pop)
    memset(&tpl, 0, sizeof tpl);
    tpl.t.style = WS_POPUP | DS_SETFONT * 0; tpl.t.cdit = 1; tpl.t.cx = 150; tpl.t.cy = 100;
    tpl.it.style = WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL; tpl.it.x = 5; tpl.it.y = 5; tpl.it.cx = 80; tpl.it.cy = 80; tpl.it.id = 300;
    tpl.cls_ff = 0xFFFF; tpl.cls_atom = 0x0085;
    HWND dlg = CreateDialogIndirectParamW(NULL, &tpl.t, parent, NULL, 0);
    CHECK(dlg != NULL);
    HWND c = GetDlgItem(dlg, 300);
    WCHAR cls[32];
    CHECK(c && GetClassNameW(c, cls, 32) && !lstrcmpiW(cls, L"ComboBox"));
    CHECK(SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"x") == 0 && height(c) < 80);
    DestroyWindow(dlg);

    /* an ANSI combo takes char strings */
    HWND a = CreateWindowExA(0, "COMBOBOX", "ansi", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN, 10, 10, 100, 100, parent, (HMENU)104, NULL, NULL);
    char s[16];
    CHECK(SendMessageA(a, CB_ADDSTRING, 0, (LPARAM)"abc") == 0);
    CHECK(SendMessageA(a, CB_GETLBTEXT, 0, (LPARAM)s) == 3 && !strcmp(s, "abc"));
    CHECK(GetWindowTextA(a, s, 16) == 4 && !strcmp(s, "ansi"));
    CHECK(SendMessageA(a, CB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)"ABC") == 0);
    DestroyWindow(a);
}

/* GetWindowText asks the window (WM_GETTEXT / WM_GETTEXTLENGTH) */
static LRESULT CALLBACK custom_text_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETTEXT) { lstrcpynW((WCHAR *)lp, L"custom", (int)wp); return lstrlenW((WCHAR *)lp); }
    if (m == WM_GETTEXTLENGTH) return 6;
    return DefWindowProcW(h, m, wp, lp);
}
static void test_window_text(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = custom_text_proc; wc.lpszClassName = L"customtext"; wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"customtext", L"stored", WS_CHILD, 0, 0, 10, 10, parent, NULL, NULL, NULL);
    WCHAR w[16]; char a[16];
    CHECK(GetWindowTextW(h, w, 16) == 6 && !lstrcmpW(w, L"custom") && GetWindowTextLengthW(h) == 6);
    CHECK(GetWindowTextA(h, a, 16) == 6 && !strcmp(a, "custom") && GetWindowTextLengthA(h) == 6);
    CHECK(GetWindowTextW(h, w, 4) == 3 && !lstrcmpW(w, L"cus"));
    CHECK(GetWindowTextA(h, a, 3) == 2 && !strcmp(a, "cu"));
    DestroyWindow(h);
    /* the default procedure answers from the stored title */
    CHECK(GetWindowTextW(parent, w, 16) == 10 && !lstrcmpW(w, L"combo test"));
    SetLastError(0xdeadbeef);
    CHECK(GetWindowTextW((HWND)(ULONG_PTR)0xdead0, w, 16) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(GetWindowTextLengthA((HWND)(ULONG_PTR)0xdead0) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
}


/* the open list of a visible combo: an xdg_popup below the combo on Wayland (the combo keeps its
 * height), a child in the grown combo without a compositor */
static void test_popup_list(void)
{
    HWND top = CreateWindowExW(0, L"cbparent", L"combo popup", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
    HWND c = CreateWindowExW(0, L"ComboBox", NULL, WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST, 10, 10, 120, 150, top, (HMENU)101, NULL, NULL);
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"one");
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"two");
    SendMessageW(c, CB_ADDSTRING, 0, (LPARAM)L"three");
    COMBOBOXINFO ci = { sizeof ci };
    GetComboBoxInfo(c, &ci);
    int closed = height(c);
    char xp[8] = "";
    GetEnvironmentVariableA("TITANIA_XDG_POPUP", xp, sizeof xp);
    char wd[64] = "";   /* (tests/run_tests.sh runs headless with WAYLAND_DISPLAY=titania-none-<pid>) */
    BOOL wayland = GetEnvironmentVariableA("WAYLAND_DISPLAY", wd, sizeof wd) > 0 && strncmp(wd, "titania-none-", 13) && xp[0] != '0';   /* TITANIA_XDG_POPUP=0: the child list */
    MSG m;
    for (int i = 0; i < 20; i++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); }
    reset_notes();
    CHECK(SendMessageW(c, CB_SHOWDROPDOWN, TRUE, 0) && SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0) && IsWindowVisible(ci.hwndList));
    int item_h = (int)SendMessageW(ci.hwndList, LB_GETITEMHEIGHT, 0, 0);
    int exp_h = 3 * item_h + 2;   /* Win11 26100: 3 integral items + 2px WS_BORDER (no CBS_NOINTEGRALHEIGHT) */
    RECT cr, lr;
    GetWindowRect(c, &cr); GetWindowRect(ci.hwndList, &lr);
    /* on a compositor the places follow its configures (the toplevel's, the popup's), which a
     * loaded compositor sends late: pumped for up to 2 s until the list sits under the combo; a
     * misplaced list fails after that */
    for (int i = 0; wayland && i < 200 && !(lr.left == cr.left && lr.top == cr.bottom && lr.bottom - lr.top == exp_h); i++) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        Sleep(10);
        GetWindowRect(c, &cr); GetWindowRect(ci.hwndList, &lr);
    }
    CHECK(GetParent(ci.hwndList) == c && lr.left == cr.left && lr.right - lr.left == 120);
    if (wayland) {
        /* Win11 26100: ComboLBox always reports WS_CHILD (never WS_POPUP) and gains WS_EX_TOPMOST while dropped */
        CHECK((GetWindowLongW(ci.hwndList, GWL_STYLE) & WS_CHILD) && !(GetWindowLongW(ci.hwndList, GWL_STYLE) & WS_POPUP) && (GetWindowLongW(ci.hwndList, GWL_EXSTYLE) & WS_EX_TOPMOST));
        CHECK(height(c) == closed && lr.top == cr.bottom && lr.bottom - lr.top == exp_h);
        /* a click outside ends the compositor's grab: WM_CANCELMODE closes the list with CBN_SELENDCANCEL */
        reset_notes();
        SendMessageW(ci.hwndList, WM_CANCELMODE, 0, 0);
        CHECK(!SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0) && nnotes == 2 && notes[0] == CBN_SELENDCANCEL && notes[1] == CBN_CLOSEUP);
        CHECK((GetWindowLongW(ci.hwndList, GWL_STYLE) & WS_CHILD) && !IsWindowVisible(ci.hwndList) && GetParent(ci.hwndList) == c);
        /* that click on the combo's button does not open it again */
        SendMessageW(c, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(115, 5));
        SendMessageW(c, WM_LBUTTONUP, 0, MAKELPARAM(115, 5));
        CHECK(!SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0));
        SendMessageW(c, CB_SHOWDROPDOWN, TRUE, 0);
    } else CHECK((GetWindowLongW(ci.hwndList, GWL_STYLE) & WS_CHILD) && height(c) > closed && lr.top == cr.top + closed);
    /* a click in the list (either kind) selects and closes */
    reset_notes();
    int item = (int)SendMessageW(ci.hwndList, LB_GETITEMHEIGHT, 0, 0);
    SendMessageW(ci.hwndList, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(5, item + item / 2));
    SendMessageW(ci.hwndList, WM_LBUTTONUP, 0, MAKELPARAM(5, item + item / 2));
    CHECK(SendMessageW(c, CB_GETCURSEL, 0, 0) == 1 && noted(CBN_SELCHANGE) && noted(CBN_CLOSEUP) && !SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0));
    CHECK(height(c) == closed && !IsWindowVisible(ci.hwndList) && (GetWindowLongW(ci.hwndList, GWL_STYLE) & WS_CHILD));
    /* WM_CANCELMODE to a closed list changes nothing */
    reset_notes();
    SendMessageW(ci.hwndList, WM_CANCELMODE, 0, 0);
    CHECK(nnotes == 0 && !SendMessageW(c, CB_GETDROPPEDSTATE, 0, 0));
    /* destroyed while open: the list goes with the combo */
    SendMessageW(c, CB_SHOWDROPDOWN, TRUE, 0);
    DestroyWindow(top);
    CHECK(!IsWindow(ci.hwndList) && !IsWindow(c));
}
int main(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = parent_proc; wc.lpszClassName = L"cbparent"; wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    parent = CreateWindowExW(0, L"cbparent", L"combo test", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, NULL, NULL, wc.hInstance, NULL);
    test_dropdownlist();
    test_dropdown();
    test_simple();
    test_sorted_ownerdraw();
    test_dialog_and_ansi();
    test_window_text();
    test_popup_list();
    DestroyWindow(parent);
    if (!fails) printf("COMBOBOX OK\n");
    return fails;
}
