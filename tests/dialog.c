/* The dialog manager and the standard controls (src/dialog.cpp, src/stdctrls.cpp), plus the window
 * z-order (GetWindow) and SetWindowText -> WM_SETTEXT they rely on: an error case and a success
 * case per function. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static HINSTANCE inst;
static int clicked_id, clicked_code, change_count, maxtext_count;

/* ---- an in-memory DLGTEMPLATE (not EX) with three controls ---- */
static WORD tpl_buf[512];
static WORD *put_str(WORD *p, const WCHAR *s) { while (*s) *p++ = *s++; *p++ = 0; return p; }
static WORD *align(WORD *p) { return (WORD *)(((ULONG_PTR)p + 3) & ~(ULONG_PTR)3); }
static WORD *item(WORD *p, DWORD style, short x, short y, short cx, short cy, WORD id, WORD cls_ord, const WCHAR *text)
{
    p = align(p);
    DLGITEMTEMPLATE *it = (DLGITEMTEMPLATE *)p;
    it->style = style | WS_CHILD | WS_VISIBLE; it->dwExtendedStyle = 0; it->x = x; it->y = y; it->cx = cx; it->cy = cy; it->id = id;
    p = (WORD *)(it + 1);
    *p++ = 0xFFFF; *p++ = cls_ord;
    p = put_str(p, text);
    *p++ = 0;                                              /* no creation data */
    return p;
}
static DLGTEMPLATE *build_template(DWORD extra_style)
{
    memset(tpl_buf, 0, sizeof tpl_buf);
    DLGTEMPLATE *t = (DLGTEMPLATE *)tpl_buf;
    t->style = DS_SETFONT | WS_POPUP | WS_CAPTION | extra_style;
    t->cdit = 3; t->x = 0; t->y = 0; t->cx = 120; t->cy = 60;
    WORD *p = (WORD *)(t + 1);
    *p++ = 0; *p++ = 0;                                     /* no menu, default class */
    p = put_str(p, L"Memory dialog");
    *p++ = 8; p = put_str(p, L"MS Shell Dlg");
    p = item(p, ES_AUTOHSCROLL | WS_TABSTOP | WS_BORDER, 5, 5, 60, 12, 200, 0x81, L"text");
    p = item(p, BS_DEFPUSHBUTTON | WS_TABSTOP, 5, 40, 40, 14, IDOK, 0x80, L"OK");
    p = item(p, BS_PUSHBUTTON | WS_TABSTOP, 50, 40, 40, 14, IDCANCEL, 0x80, L"Cancel");
    return t;
}

/* ---- dialog procedures ---- */
static INT_PTR CALLBACK end_in_init(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INITDIALOG) {
        CHECK(lp == 1234);
        CHECK(GetDlgItem(h, 200) && GetDlgItem(h, IDOK) && GetDlgItem(h, IDCANCEL));
        CHECK((HWND)wp == GetDlgItem(h, 200));             /* the first tab stop */
        CHECK(SendMessageW(h, WM_GETFONT, 0, 0) != 0);
        EndDialog(h, 42);
        return TRUE;
    }
    return FALSE;
}
static INT_PTR CALLBACK keys_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (m) {
    case WM_INITDIALOG:
        /* Escape on the focused edit: IsDialogMessage turns it into IDCANCEL */
        PostMessageW(GetDlgItem(h, 200), WM_KEYDOWN, VK_ESCAPE, 1);
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wp) == IDCANCEL || LOWORD(wp) == IDOK) { EndDialog(h, LOWORD(wp)); return TRUE; }
        break;
    }
    return FALSE;
}
static INT_PTR CALLBACK enter_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (m) {
    case WM_INITDIALOG: PostMessageW(GetDlgItem(h, 200), WM_KEYDOWN, VK_RETURN, 1); return TRUE;   /* Enter: the default button */
    case WM_COMMAND: if (LOWORD(wp) == IDOK || LOWORD(wp) == IDCANCEL) { EndDialog(h, 100 + LOWORD(wp)); return TRUE; } break;
    }
    return FALSE;
}
static INT_PTR CALLBACK res_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (m == WM_INITDIALOG) {
        CHECK(SendDlgItemMessageW(h, 15, BM_GETCHECK, 0, 0) == BST_UNCHECKED);
        CheckRadioButton(h, 12, 14, 13);
        int r = (int)IsDlgButtonChecked(h, 12) * 100 + (int)IsDlgButtonChecked(h, 13) * 10 + (int)IsDlgButtonChecked(h, 14);
        EndDialog(h, r);
        return TRUE;
    }
    return FALSE;
}
static INT_PTR CALLBACK modeless_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)lp;
    if (m == WM_INITDIALOG) return TRUE;
    if (m == WM_COMMAND) { clicked_id = LOWORD(wp); clicked_code = HIWORD(wp); if (HIWORD(wp) == EN_CHANGE) change_count++; if (HIWORD(wp) == EN_MAXTEXT) maxtext_count++; return TRUE; }
    if (m == WM_USER + 100) { SetWindowLongPtrW(h, DWLP_MSGRESULT, 777); return TRUE; }
    return FALSE;
}
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } }

static int settext_seen;
static WNDPROC old_static;
static LRESULT CALLBACK count_settext(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETTEXT) settext_seen++;
    return CallWindowProcW(old_static, h, m, wp, lp);
}

int main(void)
{
    inst = GetModuleHandleW(NULL);
    HWND top = CreateWindowExW(0, L"STATIC", L"owner", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, inst, NULL);
    CHECK(top != NULL);

    /* ---- DialogBoxIndirectParamW ---- */
    SetLastError(0);
    CHECK(DialogBoxIndirectParamW(inst, build_template(0), (HWND)(ULONG_PTR)0xdead0, end_in_init, 0) == -1 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0);
    CHECK(DialogBoxIndirectParamW(inst, NULL, top, end_in_init, 0) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(DialogBoxIndirectParamW(inst, build_template(0), top, end_in_init, 1234) == 42);
    CHECK(IsWindowEnabled(top));                            /* the owner is enabled again */
    CHECK(DialogBoxIndirectParamW(inst, build_template(0), top, keys_proc, 0) == IDCANCEL);
    CHECK(DialogBoxIndirectParamW(inst, build_template(0), top, enter_proc, 0) == 100 + IDOK);

    /* ---- DialogBoxParamW / A (resources) ---- */
    SetLastError(0);
    CHECK(DialogBoxParamW(inst, MAKEINTRESOURCEW(999), top, res_proc, 0) == -1 && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND);
    CHECK(DialogBoxParamW(inst, MAKEINTRESOURCEW(100), top, res_proc, 0) == 10);    /* CheckRadioButton checked only "Two" */
    CHECK(DialogBoxParamA(inst, MAKEINTRESOURCEA(100), top, res_proc, 0) == 10);
    SetLastError(0);
    CHECK(DialogBoxParamA(inst, "nope", top, res_proc, 0) == -1 && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND);

    /* ---- CreateDialogParamW / CreateDialogIndirectParamW (modeless) ---- */
    SetLastError(0);
    CHECK(CreateDialogParamW(inst, MAKEINTRESOURCEW(999), top, modeless_proc, 0) == NULL && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND);
    CHECK(CreateDialogIndirectParamW(inst, NULL, top, modeless_proc, 0) == NULL);
    HWND nofont = CreateDialogParamW(inst, MAKEINTRESOURCEW(101), top, modeless_proc, 0);
    CHECK(nofont && !IsWindowVisible(nofont) && GetDlgItem(nofont, IDOK));                   /* no WS_VISIBLE: stays hidden */
    DestroyWindow(nofont);
    HWND d = CreateDialogIndirectParamW(inst, build_template(WS_VISIBLE), top, modeless_proc, 0);
    CHECK(d && IsWindowVisible(d));
    HWND ed = GetDlgItem(d, 200), ok = GetDlgItem(d, IDOK), cancel = GetDlgItem(d, IDCANCEL);
    CHECK(ed && ok && cancel);
    {   WCHAR cls[32]; GetClassNameW(d, cls, 32); CHECK(!wcscmp(cls, L"#32770")); }

    /* ---- DefDlgProcW, DWLP_* ---- */
    SetLastError(0);
    CHECK(DefDlgProcW((HWND)(ULONG_PTR)0xdead0, WM_USER + 100, 0, 0) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(SendMessageW(d, WM_USER + 100, 0, 0) == 777);                                            /* DWLP_MSGRESULT is the result */
    CHECK(GetWindowLongPtrW(d, DWLP_DLGPROC) == (LONG_PTR)modeless_proc);
    SetWindowLongPtrW(d, DWLP_USER, 0x5150);
    CHECK(GetWindowLongPtrW(d, DWLP_USER) == 0x5150);
    CHECK(SendMessageW(d, DM_GETDEFID, 0, 0) == MAKELONG(IDOK, DC_HASDEFID));
    CHECK(SendMessageW(d, DM_SETDEFID, IDCANCEL, 0) == TRUE && SendMessageW(d, DM_GETDEFID, 0, 0) == MAKELONG(IDCANCEL, DC_HASDEFID));
    CHECK((GetWindowLongW(cancel, GWL_STYLE) & 0xF) == BS_DEFPUSHBUTTON && (GetWindowLongW(ok, GWL_STYLE) & 0xF) == BS_PUSHBUTTON);
    clicked_id = 0;
    SendMessageW(d, WM_CLOSE, 0, 0); pump();                                                 /* WM_CLOSE posts IDCANCEL */
    CHECK(clicked_id == IDCANCEL);

    /* ---- MapDialogRect ---- */
    {
        RECT r = { 5, 40, 45, 54 }, wr;                                                      /* the OK button's template rectangle */
        SetLastError(0);
        CHECK(!MapDialogRect(top, &r) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);     /* not a dialog */
        CHECK(MapDialogRect(d, &r));
        GetWindowRect(ok, &wr); MapWindowPoints(NULL, d, (POINT *)&wr, 2);
        CHECK(wr.left == r.left && wr.top == r.top && wr.right - wr.left == r.right - r.left && wr.bottom - wr.top == r.bottom - r.top);
        CHECK(r.right > r.left && r.bottom > r.top);
    }

    /* ---- GetNextDlgTabItem / GetNextDlgGroupItem ---- */
    SetLastError(0);
    CHECK(GetNextDlgTabItem(top, ok, FALSE) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);   /* ok is not top's child */
    CHECK(GetNextDlgTabItem(d, NULL, FALSE) == ed && GetNextDlgTabItem(d, NULL, TRUE) == cancel);
    CHECK(GetNextDlgTabItem(d, ed, FALSE) == ok && GetNextDlgTabItem(d, cancel, FALSE) == ed && GetNextDlgTabItem(d, ed, TRUE) == cancel);
    EnableWindow(ok, FALSE);
    CHECK(GetNextDlgTabItem(d, ed, FALSE) == cancel);                                        /* disabled controls are skipped */
    EnableWindow(ok, TRUE);
    SetLastError(0);
    CHECK(GetNextDlgGroupItem((HWND)(ULONG_PTR)0xdead0, NULL, FALSE) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(GetNextDlgGroupItem(d, ed, FALSE) == ok && GetNextDlgGroupItem(d, ok, TRUE) == ed); /* one group: everything */

    /* ---- IsDialogMessageW ---- */
    {
        MSG m = { 0 };
        CHECK(!IsDialogMessageW(d, NULL));
        m.hwnd = top; m.message = WM_KEYDOWN; m.wParam = VK_TAB;
        CHECK(!IsDialogMessageW(d, &m));                                                     /* not for this dialog */
        SetFocus(ed);
        m.hwnd = ed;
        CHECK(IsDialogMessageW(d, &m) && GetFocus() == ok);                                  /* Tab: next control */
        m.hwnd = ok; m.message = WM_KEYDOWN; m.wParam = VK_RETURN; clicked_id = 0;
        CHECK(IsDialogMessageW(d, &m) && clicked_id == IDOK && clicked_code == BN_CLICKED);  /* Enter on a focused push button */
    }

    /* ---- EDIT ---- */
    {
        WCHAR b[64]; DWORD s, e;
        SetWindowTextW(ed, L"");
        change_count = 0;
        SetFocus(ed);
        SendMessageW(ed, WM_CHAR, 'H', 1); SendMessageW(ed, WM_CHAR, 'i', 1);
        CHECK(GetWindowTextW(ed, b, 64) == 2 && !wcscmp(b, L"Hi") && change_count == 2);
        CHECK(SendMessageW(ed, EM_GETMODIFY, 0, 0) == TRUE);
        SendMessageW(ed, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
        CHECK(s == 2 && e == 2);
        SendMessageW(ed, EM_SETSEL, 0, -1);
        CHECK(SendMessageW(ed, EM_GETSEL, 0, 0) == MAKELONG(0, 2));
        SendMessageW(ed, EM_REPLACESEL, TRUE, (LPARAM)L"Hello world");
        CHECK(GetWindowTextLengthW(ed) == 11);
        CHECK(SendMessageW(ed, EM_CANUNDO, 0, 0) && SendMessageW(ed, EM_UNDO, 0, 0) && GetWindowTextW(ed, b, 64) == 2);
        SendMessageW(ed, WM_CHAR, VK_BACK, 1);                                               /* the undo restored "Hi" selected */
        CHECK(GetWindowTextLengthW(ed) == 0);
        /* the limit: EN_MAXTEXT and nothing inserted */
        SendMessageW(ed, EM_LIMITTEXT, 3, 0);
        CHECK(SendMessageW(ed, EM_GETLIMITTEXT, 0, 0) == 3);
        maxtext_count = 0;
        SendMessageW(ed, EM_REPLACESEL, FALSE, (LPARAM)L"abcdef");
        CHECK(GetWindowTextW(ed, b, 64) == 3 && !wcscmp(b, L"abc") && maxtext_count == 1);
        SendMessageW(ed, WM_CHAR, 'z', 1);
        CHECK(GetWindowTextLengthW(ed) == 3 && maxtext_count == 2);
        SendMessageW(ed, EM_LIMITTEXT, 0, 0);
        CHECK(SendMessageW(ed, EM_GETLIMITTEXT, 0, 0) == 0x7FFFFFFE);
        /* read-only: typing is refused */
        CHECK(SendMessageW(ed, EM_SETREADONLY, TRUE, 0) && (GetWindowLongW(ed, GWL_STYLE) & ES_READONLY));
        SendMessageW(ed, WM_CHAR, 'x', 1);
        CHECK(GetWindowTextLengthW(ed) == 3);
        SendMessageW(ed, EM_SETREADONLY, FALSE, 0);
        /* WM_GETDLGCODE of a single-line edit */
        CHECK(SendMessageW(ed, WM_GETDLGCODE, 0, 0) == (DLGC_WANTCHARS | DLGC_HASSETSEL | DLGC_WANTARROWS));
        /* password character */
        CHECK(SendMessageW(ed, EM_GETPASSWORDCHAR, 0, 0) == 0);
        SendMessageW(ed, EM_SETPASSWORDCHAR, '#', 0);
        CHECK(SendMessageW(ed, EM_GETPASSWORDCHAR, 0, 0) == '#' && (GetWindowLongW(ed, GWL_STYLE) & ES_PASSWORD));
        SendMessageW(ed, EM_SETPASSWORDCHAR, 0, 0);
        CHECK(!(GetWindowLongW(ed, GWL_STYLE) & ES_PASSWORD));
        /* SetWindowText resets the modify flag */
        SetWindowTextW(ed, L"x");
        CHECK(SendMessageW(ed, EM_GETMODIFY, 0, 0) == FALSE);
    }
    {   /* ES_NUMBER, multi-line */
        HWND num = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | ES_NUMBER, 0, 0, 80, 20, d, (HMENU)300, inst, NULL);
        SendMessageW(num, WM_CHAR, 'a', 1); SendMessageW(num, WM_CHAR, '7', 1);
        WCHAR b[16];
        CHECK(GetWindowTextW(num, b, 16) == 1 && b[0] == '7');                               /* letters refused */
        HWND ml = CreateWindowExW(0, L"EDIT", L"one\r\ntwo\r\nthree", WS_CHILD | ES_MULTILINE, 0, 0, 100, 60, d, (HMENU)301, inst, NULL);
        CHECK(SendMessageW(ml, EM_GETLINECOUNT, 0, 0) == 3);
        CHECK(SendMessageW(ml, EM_LINEINDEX, 1, 0) == 5 && SendMessageW(ml, EM_LINEINDEX, 7, 0) == -1);
        CHECK(SendMessageW(ml, EM_LINELENGTH, 10, 0) == 5 && SendMessageW(ml, EM_LINEFROMCHAR, 6, 0) == 1);
        WCHAR line[16] = { 0 }; *(WORD *)line = 15;
        CHECK(SendMessageW(ml, EM_GETLINE, 2, (LPARAM)line) == 5 && !wcsncmp(line, L"three", 5));
        *(WORD *)line = 15;
        CHECK(SendMessageW(ml, EM_GETLINE, 9, (LPARAM)line) == 0);
        MSG ret = { ml, WM_KEYDOWN, VK_RETURN, 0 };
        CHECK(!(SendMessageW(ml, WM_GETDLGCODE, VK_RETURN, (LPARAM)&ret) & DLGC_WANTALLKEYS));   /* plain Return: the dialog's */
        CHECK(SendMessageW(ml, WM_GETDLGCODE, 0, 0) & DLGC_WANTALLKEYS);
        DestroyWindow(num); DestroyWindow(ml);
    }
    {   /* multi-line scrolling: EM_LINESCROLL, EM_SCROLL, EM_SCROLLCARET, WM_VSCROLL; the scroll bar follows */
        HWND sc = CreateWindowExW(0, L"EDIT", L"0\r\n1\r\n2\r\n3\r\n4\r\n5\r\n6\r\n7\r\n8\r\n9", WS_CHILD | WS_VSCROLL | ES_MULTILINE, 0, 0, 100, 50, d, (HMENU)302, inst, NULL);
        SCROLLINFO si = { sizeof si, SIF_ALL };
        CHECK(GetScrollInfo(sc, SB_VERT, &si) && si.nMin == 0 && si.nMax == 9 && si.nPage >= 1 && si.nPage < 10 && si.nPos == 0);
        int vis = (int)si.nPage;
        CHECK(SendMessageW(sc, EM_LINESCROLL, 0, 2) == TRUE && SendMessageW(sc, EM_GETFIRSTVISIBLELINE, 0, 0) == 2 && GetScrollPos(sc, SB_VERT) == 2);
        CHECK(SendMessageW(sc, EM_SCROLL, SB_LINEUP, 0) == MAKELRESULT((WORD)-1, TRUE) && SendMessageW(sc, EM_GETFIRSTVISIBLELINE, 0, 0) == 1);
        CHECK(SendMessageW(sc, EM_LINESCROLL, 0, 100) == TRUE && SendMessageW(sc, EM_GETFIRSTVISIBLELINE, 0, 0) == 10 - vis);   /* clamped */
        SendMessageW(sc, WM_VSCROLL, SB_TOP, 0);
        CHECK(SendMessageW(sc, EM_GETFIRSTVISIBLELINE, 0, 0) == 0 && GetScrollPos(sc, SB_VERT) == 0);
        SendMessageW(sc, WM_VSCROLL, MAKEWPARAM(SB_THUMBPOSITION, 3), 0);
        CHECK(SendMessageW(sc, EM_GETFIRSTVISIBLELINE, 0, 0) == 3);
        SendMessageW(sc, WM_VSCROLL, SB_PAGEUP, 0);
        CHECK(SendMessageW(sc, EM_GETFIRSTVISIBLELINE, 0, 0) == (3 - vis > 0 ? 3 - vis : 0));
        SendMessageW(sc, EM_SETSEL, 27, 27);   /* line 9 */
        CHECK(SendMessageW(sc, EM_SCROLLCARET, 0, 0) == TRUE && SendMessageW(sc, EM_GETFIRSTVISIBLELINE, 0, 0) == 10 - vis);
        CHECK(SendMessageW(sc, EM_SCROLL, 99, 0) == FALSE);   /* not a scroll code */
        HWND one = CreateWindowExW(0, L"EDIT", L"x", WS_CHILD, 0, 0, 100, 20, d, (HMENU)303, inst, NULL);
        CHECK(SendMessageW(one, EM_LINESCROLL, 0, 1) == FALSE && SendMessageW(one, EM_SCROLL, SB_LINEDOWN, 0) == FALSE);
        DestroyWindow(sc); DestroyWindow(one);
    }

    /* ---- BUTTON glyphs on screen: check boxes and radio buttons draw Windows 10's glyphs (they drew a
     * plain raised button face), hot while the pointer is over them ---- */
    {
        HWND top = CreateWindowExW(0, L"STATIC", L"", WS_POPUP | WS_VISIBLE, 0, 0, 200, 60, NULL, NULL, inst, NULL);
        HWND cb = CreateWindowExW(0, L"BUTTON", L"cb", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 90, 20, top, (HMENU)1, inst, NULL);
        HWND rb = CreateWindowExW(0, L"BUTTON", L"rb", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON, 100, 0, 90, 20, top, (HMENU)2, inst, NULL);
        SendMessageW(cb, BM_SETCHECK, BST_CHECKED, 0); SendMessageW(rb, BM_SETCHECK, BST_CHECKED, 0);
        UpdateWindow(top); UpdateWindow(cb); UpdateWindow(rb);
        HDC dc = GetDC(cb);
        CHECK(GetPixel(dc, 0, 3) == RGB(0x33, 0x33, 0x33) && GetPixel(dc, 12, 15) == RGB(0x33, 0x33, 0x33));   /* the 13 px box, centred */
        CHECK(GetPixel(dc, 5, 3 + 8) == RGB(0, 0, 0) && GetPixel(dc, 2, 3 + 10) == RGB(255, 255, 255));        /* the check mark */
        ReleaseDC(cb, dc);
        dc = GetDC(rb);
        CHECK(GetPixel(dc, 6, 3 + 6) == RGB(0, 0, 0) && GetPixel(dc, 6, 3) == RGB(0x33, 0x33, 0x33) && GetPixel(dc, 0, 3) != RGB(0x33, 0x33, 0x33));
        ReleaseDC(rb, dc);
        SendMessageW(cb, WM_MOUSEMOVE, 0, MAKELPARAM(5, 5)); UpdateWindow(cb);   /* hot */
        dc = GetDC(cb);
        CHECK(GetPixel(dc, 0, 3) == RGB(0x00, 0x78, 0xD7));
        ReleaseDC(cb, dc);
        SendMessageW(cb, WM_MOUSELEAVE, 0, 0); UpdateWindow(cb);
        dc = GetDC(cb);
        CHECK(GetPixel(dc, 0, 3) == RGB(0x33, 0x33, 0x33));
        ReleaseDC(cb, dc);
        EnableWindow(cb, FALSE); UpdateWindow(cb);   /* disabled */
        dc = GetDC(cb);
        CHECK(GetPixel(dc, 0, 3) == RGB(0xCC, 0xCC, 0xCC) && GetPixel(dc, 5, 3 + 8) == RGB(0xCC, 0xCC, 0xCC));
        ReleaseDC(cb, dc);
        DestroyWindow(top);
    }

    /* ---- BUTTON ---- */
    {
        HWND cb = CreateWindowExW(0, L"BUTTON", L"cb", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 80, 20, d, (HMENU)400, inst, NULL);
        HWND r1 = CreateWindowExW(0, L"BUTTON", L"r1", WS_CHILD | BS_AUTORADIOBUTTON | WS_GROUP, 0, 0, 80, 20, d, (HMENU)401, inst, NULL);
        HWND r2 = CreateWindowExW(0, L"BUTTON", L"r2", WS_CHILD | BS_AUTORADIOBUTTON, 0, 0, 80, 20, d, (HMENU)402, inst, NULL);
        HWND t3 = CreateWindowExW(0, L"BUTTON", L"t3", WS_CHILD | BS_AUTO3STATE | WS_GROUP, 0, 0, 80, 20, d, (HMENU)403, inst, NULL);
        HWND pb = CreateWindowExW(0, L"BUTTON", L"pb", WS_CHILD | BS_PUSHBUTTON, 0, 0, 80, 20, d, (HMENU)404, inst, NULL);
        CHECK(SendMessageW(pb, BM_SETCHECK, BST_CHECKED, 0) == 0 && SendMessageW(pb, BM_GETCHECK, 0, 0) == 0);   /* push buttons have no check */
        CHECK(SendMessageW(cb, BM_GETCHECK, 0, 0) == BST_UNCHECKED);
        clicked_id = 0;
        SendMessageW(cb, BM_CLICK, 0, 0);
        CHECK(SendMessageW(cb, BM_GETCHECK, 0, 0) == BST_CHECKED && clicked_id == 400 && clicked_code == BN_CLICKED);
        SendMessageW(cb, BM_CLICK, 0, 0);
        CHECK(SendMessageW(cb, BM_GETCHECK, 0, 0) == BST_UNCHECKED);
        SendMessageW(cb, BM_SETCHECK, BST_INDETERMINATE, 0);                                 /* a two-state box: becomes checked */
        CHECK(SendMessageW(cb, BM_GETCHECK, 0, 0) == BST_CHECKED);
        SendMessageW(t3, BM_CLICK, 0, 0); SendMessageW(t3, BM_CLICK, 0, 0);
        CHECK(SendMessageW(t3, BM_GETCHECK, 0, 0) == BST_INDETERMINATE);
        SendMessageW(r1, BM_CLICK, 0, 0);
        CHECK(SendMessageW(r1, BM_GETCHECK, 0, 0) == BST_CHECKED && (GetWindowLongW(r1, GWL_STYLE) & WS_TABSTOP));
        SendMessageW(r2, BM_CLICK, 0, 0);
        CHECK(SendMessageW(r1, BM_GETCHECK, 0, 0) == BST_UNCHECKED && SendMessageW(r2, BM_GETCHECK, 0, 0) == BST_CHECKED);
        CHECK(SendMessageW(t3, BM_GETCHECK, 0, 0) == BST_INDETERMINATE);                     /* another group: untouched */
        SendMessageW(pb, BM_SETSTATE, TRUE, 0);
        CHECK(SendMessageW(pb, BM_GETSTATE, 0, 0) & BST_PUSHED);
        SendMessageW(pb, BM_SETSTATE, FALSE, 0);
        CHECK(!(SendMessageW(pb, BM_GETSTATE, 0, 0) & BST_PUSHED));
        SendMessageW(pb, BM_SETSTYLE, BS_DEFPUSHBUTTON, TRUE);
        CHECK(SendMessageW(pb, WM_GETDLGCODE, 0, 0) == (DLGC_BUTTON | DLGC_DEFPUSHBUTTON));
        CHECK(SendMessageW(r1, WM_GETDLGCODE, 0, 0) == (DLGC_BUTTON | DLGC_RADIOBUTTON));
        EnableWindow(cb, FALSE); clicked_id = 0;
        SendMessageW(cb, BM_CLICK, 0, 0);
        CHECK(clicked_id == 0);                                                              /* disabled: no click */
        /* CheckRadioButton */
        SetLastError(0);
        CHECK(!CheckRadioButton(d, 900, 910, 905) && GetLastError() == ERROR_CONTROL_ID_NOT_FOUND);
        CHECK(CheckRadioButton(d, 401, 402, 401) && IsDlgButtonChecked(d, 401) && !IsDlgButtonChecked(d, 402));
        DestroyWindow(cb); DestroyWindow(r1); DestroyWindow(r2); DestroyWindow(t3); DestroyWindow(pb);
    }

    /* ---- STATIC ---- */
    {
        HWND st = CreateWindowExW(0, L"STATIC", L"label", WS_CHILD | SS_LEFT, 0, 0, 80, 20, d, (HMENU)500, inst, NULL);
        HWND ic = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | SS_ICON, 0, 0, 32, 32, d, (HMENU)501, inst, NULL);
        HICON icon = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
        CHECK(SendMessageW(st, STM_SETICON, (WPARAM)icon, 0) == 0 && SendMessageW(st, STM_GETICON, 0, 0) == 0);   /* not an icon static */
        CHECK(SendMessageW(ic, STM_SETICON, (WPARAM)icon, 0) == 0 && SendMessageW(ic, STM_GETICON, 0, 0) == (LRESULT)icon);
        CHECK(SendMessageW(ic, STM_GETIMAGE, IMAGE_ICON, 0) == (LRESULT)icon && SendMessageW(ic, STM_GETIMAGE, IMAGE_BITMAP, 0) == 0);
        CHECK(SendMessageW(st, WM_GETDLGCODE, 0, 0) == DLGC_STATIC);
        /* SetWindowText reaches the window procedure as WM_SETTEXT */
        old_static = (WNDPROC)SetWindowLongPtrW(st, GWLP_WNDPROC, (LONG_PTR)count_settext);
        SetLastError(0);
        CHECK(!SetWindowTextW((HWND)(ULONG_PTR)0xdead0, L"x") && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        CHECK(SetWindowTextW(st, L"changed") && settext_seen == 1);
        CHECK(SetWindowTextA(st, "ansi") && settext_seen == 2);
        WCHAR b[16]; CHECK(GetWindowTextW(st, b, 16) == 4 && !wcscmp(b, L"ansi"));
        /* nested children: GetWindowRect counts every ancestor's client origin (like ClientToScreen) */
        HWND panel = CreateWindowExW(0, L"STATIC", L"", WS_CHILD, 10, 20, 100, 100, d, NULL, inst, NULL);
        HWND inner = CreateWindowExW(0, L"STATIC", L"", WS_CHILD, 3, 4, 10, 10, panel, NULL, inst, NULL);
        RECT ir; POINT o = { 0, 0 };
        CHECK(GetWindowRect(inner, &ir) && ClientToScreen(panel, &o) && ir.left == o.x + 3 && ir.top == o.y + 4 && ir.right - ir.left == 10);
        SetLastError(0);
        CHECK(!GetWindowRect((HWND)(ULONG_PTR)0xdead0, &ir) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        DestroyWindow(panel);
        DestroyWindow(st); DestroyWindow(ic);
    }

    /* ---- EndDialog ---- */
    SetLastError(0);
    CHECK(!EndDialog((HWND)(ULONG_PTR)0xdead0, 1) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0);
    CHECK(!EndDialog(top, 1) && GetLastError() == ERROR_INVALID_PARAMETER);                  /* not a dialog */
    CHECK(EndDialog(d, 5) && IsWindow(d) && !IsWindowVisible(d));                            /* modeless: hidden, not destroyed */

    /* ---- GetWindow / GetTopWindow / SetWindowPos z-order ---- */
    {
        HWND many[8]; RECT wr;
        for (int i = 0; i < 8; i++) many[i] = CreateWindowExW(0, L"STATIC", L"", WS_CHILD, 0, 0, 10, 10, top, NULL, inst, NULL);
        for (int i = 0; i < 8; i++) { CHECK(many[i] != GetDesktopWindow()); GetWindowRect(many[i], &wr); CHECK(wr.right - wr.left == 10); DestroyWindow(many[i]); }
        SetLastError(0);
        CHECK(GetWindow((HWND)(ULONG_PTR)0xdead0, GW_CHILD) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        SetLastError(0);
        CHECK(GetWindow(d, 77) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(GetWindow(d, GW_CHILD) == ed && GetWindow(ed, GW_HWNDNEXT) == ok && GetWindow(ok, GW_HWNDNEXT) == cancel);
        CHECK(GetWindow(cancel, GW_HWNDNEXT) == NULL && GetWindow(ok, GW_HWNDPREV) == ed && GetWindow(ok, GW_HWNDFIRST) == ed);
        CHECK(GetWindow(ed, GW_HWNDLAST) == cancel && GetTopWindow(d) == ed && GetWindow(d, GW_OWNER) == top);
        SetWindowPos(ed, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
        CHECK(GetWindow(d, GW_CHILD) == ok && GetWindow(d, GW_CHILD) != ed && GetWindow(cancel, GW_HWNDNEXT) == ed);
        SetWindowPos(ed, ok, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);                           /* just below ok */
        CHECK(GetWindow(ok, GW_HWNDNEXT) == ed && GetWindow(ed, GW_HWNDNEXT) == cancel);
        SetLastError(0);
        CHECK(GetTopWindow((HWND)(ULONG_PTR)0xdead0) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    }
    DestroyWindow(d);

    /* ---- caret ---- */
    {
        POINT pt;
        SetLastError(0);
        CHECK(!CreateCaret((HWND)(ULONG_PTR)0xdead0, NULL, 1, 10) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        DestroyCaret();
        SetLastError(0);
        CHECK(!DestroyCaret() && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0);
        CHECK(!SetCaretPos(1, 2) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(!ShowCaret(top));
        CHECK(CreateCaret(top, NULL, 2, 14));
        CHECK(!HideCaret((HWND)(ULONG_PTR)0x12340));                                         /* another window */
        CHECK(ShowCaret(top) && !ShowCaret(top));                                            /* created hidden: one show allowed */
        CHECK(HideCaret(top) && ShowCaret(NULL));
        CHECK(SetCaretPos(7, 9) && GetCaretPos(&pt) && pt.x == 7 && pt.y == 9);
        CHECK(!GetCaretPos(NULL));
        CHECK(DestroyCaret());
        CHECK(!SetCaretBlinkTime(0) && SetCaretBlinkTime(400) && GetCaretBlinkTime() == 400);
        SetCaretBlinkTime(530);
    }
    DestroyWindow(top);

    if (!fails) printf("DIALOG OK\n");
    return fails;
}
