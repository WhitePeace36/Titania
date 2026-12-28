/* The dialog manager and the standard controls (src/dialog.cpp, src/stdctrls.cpp), plus the window
 * z-order (GetWindow) and SetWindowText -> WM_SETTEXT they rely on: an error case and a success
 * case per function. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static volatile DWORD g_dlg_exc = 0;
static volatile int g_dlg_expect = 0;
static LONG WINAPI dlg_null_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_dlg_expect) return EXCEPTION_CONTINUE_SEARCH;
    g_dlg_exc = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;
}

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
/* recheck M2: DLGPROC returning TRUE on WM_NCDESTROY must still let DefDlgProc clean up dialog state & owned HFONT */
static HFONT ncd_font;
static int ncd_seen, ncd_font_live, ncd_after_end_ok, ncd_after_font_freed;
static LRESULT ncd_def_ret;
static WNDPROC ncd_orig_proc;
static INT_PTR CALLBACK ncdestroy_true_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (m == WM_INITDIALOG) {
        ncd_font = (HFONT)SendMessageW(h, WM_GETFONT, 0, 0);
        ncd_font_live = (ncd_font && GetObjectType(ncd_font) == OBJ_FONT) ? 1 : 0;
        if (lp == 1) EndDialog(h, 77);
        return TRUE;
    }
    if (m == WM_NCDESTROY) {
        ncd_seen++;
        SetWindowLongPtrW(h, DWLP_MSGRESULT, 0x321);
        return TRUE;
    }
    return FALSE;
}
static LRESULT CALLBACK ncdestroy_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    LRESULT r = CallWindowProcW(ncd_orig_proc, h, m, wp, lp);
    if (m == WM_NCDESTROY) {
        ncd_def_ret = r;
        ncd_after_font_freed = (ncd_font && GetObjectType(ncd_font) == 0) ? 1 : 0;
        /* IsWindow(h) is still TRUE during WM_NCDESTROY: EndDialog fails with ERROR_INVALID_PARAMETER only if dialogs[h] was erased */
        SetLastError(0);
        ncd_after_end_ok = (!EndDialog(h, 1) && GetLastError() == ERROR_INVALID_PARAMETER) ? 1 : 0;
    }
    return r;
}
/* Review B-M2: owner destroys modal dialog synchronously inside WM_ENABLE(TRUE) during EndDialog / modal_loop */
static HWND en_dlg_hwnd;
static int en_destroy_seen;
static LRESULT CALLBACK en_owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ENABLE && wp == TRUE && en_dlg_hwnd && IsWindow(en_dlg_hwnd)) {
        en_destroy_seen++;
        DestroyWindow(en_dlg_hwnd);
    }
    return DefWindowProcW(h, m, wp, lp);
}
static INT_PTR CALLBACK en_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (m == WM_INITDIALOG) {
        en_dlg_hwnd = h;
        PostMessageW(h, WM_USER + 55, (WPARAM)lp, 0);
        return TRUE;
    }
    if (m == WM_USER + 55) {
        if (wp == 1) EndDialog(h, 99);
        else PostQuitMessage(0);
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

/* ---- MessageBox: a real modal dialog (TITANIA_MSGBOX=dialog), driven from a thread timer that runs
 * in the box's modal loop. Bug: MessageBox was a stub that logged and answered IDOK/IDYES at once. ---- */
static struct {
    const WCHAR *caption;
    int action;                /* 0: click `button`, 1: WM_CLOSE then click `button`, 2: WM_CLOSE only, 3: Help, then `button` */
    int button;
    HWND owner;                /* expected disabled while the box is up */
    HWND box, focus;
    int focus_id;              /* the focused control's ID (-1: not one of the box's) */
    BOOL seen, owner_disabled, open_after_close;
    DWORD exstyle, style;
    WCHAR text[256], cls[32], icon_seen;
    int has[12];               /* IDOK..IDCONTINUE present */
    WCHAR clip[512];
    int titania_props;         /* window properties named "Titania..." on the box (bug: TitaniaMsgBox, TitaniaMsgBoxProc) */
    RECT text_rect;
} mb;
static HWND mb_hidden; static BOOL mb_hidden_disabled;
static int td_seen, td_enabled;   /* the task-modal box's destruction: the thread's windows were enabled again */
static LRESULT CALLBACK cbt_box_destroy(int c, WPARAM w, LPARAM l)
{
    WCHAR cls[16], cap[32];
    if (c == HCBT_DESTROYWND && GetClassNameW((HWND)w, cls, 16) && !wcscmp(cls, L"#32770") && GetWindowTextW((HWND)w, cap, 32) && !wcscmp(cap, L"MB task3")) {
        td_seen++;
        td_enabled = IsWindowEnabled(mb_hidden) && IsWindowEnabled(mb.owner);
    }
    return CallNextHookEx(NULL, c, w, l);
}
static int help_seen;
static LRESULT CALLBACK help_owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_HELP && ((HELPINFO *)lp)->iCtrlId == IDHELP) help_seen++;
    return DefWindowProcW(h, m, wp, lp);
}
static void CALLBACK mb_timer(HWND h, UINT msg, UINT_PTR id, DWORD t)
{
    HWND d = FindWindowW(L"#32770", mb.caption);
    if (!d || mb.seen) return;
    KillTimer(NULL, id);
    mb.seen = TRUE; mb.box = d;
    mb.titania_props = (GetPropW(d, L"TitaniaMsgBox") != NULL) + (GetPropW(d, L"TitaniaMsgBoxProc") != NULL);
    mb.focus = GetFocus();
    mb.focus_id = mb.focus && GetParent(mb.focus) == d ? GetDlgCtrlID(mb.focus) : -1;
    mb.owner_disabled = mb.owner && !IsWindowEnabled(mb.owner);
    mb_hidden_disabled = mb_hidden && !IsWindowEnabled(mb_hidden);
    mb.exstyle = GetWindowLongW(d, GWL_EXSTYLE); mb.style = GetWindowLongW(d, GWL_STYLE);
    GetClassNameW(d, mb.cls, 32);
    mb.text[0] = 0; GetWindowTextW(GetDlgItem(d, 0xFFFF), mb.text, 256);
    GetClientRect(GetDlgItem(d, 0xFFFF), &mb.text_rect);
    mb.icon_seen = GetDlgItem(d, 20) != NULL;
    for (int i = 1; i < 12; i++) mb.has[i] = GetDlgItem(d, i) != NULL;
    if (mb.action == 4) {   /* Ctrl+C on the focused button, then OK */
        OpenClipboard(NULL); EmptyClipboard(); CloseClipboard();
        keybd_event(VK_CONTROL, 0x1D, 0, 0);
        pump();
        SendMessageW(GetFocus(), WM_KEYDOWN, 'C', 0x002E0001);
        keybd_event(VK_CONTROL, 0x1D, KEYEVENTF_KEYUP, 0);
        pump();
        mb.clip[0] = 0;
        if (OpenClipboard(NULL)) {
            HANDLE g = GetClipboardData(CF_UNICODETEXT);
            WCHAR *p = g ? GlobalLock(g) : NULL;
            if (p) { lstrcpynW(mb.clip, p, 512); GlobalUnlock(g); }
            CloseClipboard();
        }
    }
    if (mb.action == 1 || mb.action == 2) { SendMessageW(d, WM_CLOSE, 0, 0); SendMessageW(d, WM_KEYDOWN, VK_ESCAPE, 0); pump(); mb.open_after_close = IsWindow(d) && IsWindowVisible(d); }
    if (mb.action == 3) SendMessageW(GetDlgItem(d, IDHELP), BM_CLICK, 0, 0);
    if (mb.action != 2) SendMessageW(GetDlgItem(d, mb.button), BM_CLICK, 0, 0);
}
static int mb_run(const WCHAR *text, const WCHAR *caption, UINT type, HWND owner, int action, int button)
{
    memset(&mb, 0, sizeof mb);
    mb.caption = caption; mb.action = action; mb.button = button; mb.owner = owner;
    SetTimer(NULL, 0, 20, mb_timer);
    return MessageBoxW(owner, text, caption, type);
}
static int refuse_create(int c, WPARAM w, LPARAM l) { return c == HCBT_CREATEWND; }
static LRESULT CALLBACK cbt_refuse(int c, WPARAM w, LPARAM l) { return refuse_create(c, w, l) ? 1 : CallNextHookEx(NULL, c, w, l); }
static int creates;
static LRESULT CALLBACK cwp_count(int c, WPARAM w, LPARAM l) { if (((CWPSTRUCT *)l)->message == WM_CREATE) creates++; return CallNextHookEx(NULL, c, w, l); }
static void test_msgbox_auto(void)
{
    /* TITANIA_MSGBOX=auto: logged and answered at once, nothing created; the errors stay. Counted with WH_CALLWNDPROC:
     * a WH_CBT hook means the program closes its boxes itself, so they are shown (ea24b2e4) */
    HHOOK hk = SetWindowsHookExW(WH_CALLWNDPROC, cwp_count, NULL, GetCurrentThreadId());
    creates = 0;
    CHECK(MessageBoxW(NULL, L"t", L"auto", MB_OK) == IDOK);
    CHECK(MessageBoxW(NULL, L"t", L"auto", MB_OKCANCEL | MB_DEFBUTTON2) == IDOK);
    CHECK(MessageBoxW(NULL, L"t", L"auto", MB_ABORTRETRYIGNORE) == IDIGNORE);
    CHECK(MessageBoxW(NULL, L"t", L"auto", MB_YESNOCANCEL) == IDYES);
    CHECK(MessageBoxW(NULL, L"t", L"auto", MB_YESNO) == IDYES);
    CHECK(MessageBoxW(NULL, L"t", L"auto", MB_RETRYCANCEL) == IDCANCEL);   /* a retry loop ends */
    CHECK(MessageBoxA(NULL, "t", "auto", MB_CANCELTRYCONTINUE) == IDCONTINUE);
    CHECK(creates == 0);
    UnhookWindowsHookEx(hk);
    SetLastError(0);
    CHECK(MessageBoxW(NULL, L"t", L"auto", 7) == 0 && GetLastError() == ERROR_INVALID_MSGBOX_STYLE);
    SetLastError(0);
    CHECK(MessageBoxW((HWND)(ULONG_PTR)0xdead0, L"t", L"auto", MB_OK) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    if (!fails) printf("MSGBOX AUTO OK\n");
}
static void test_msgbox(void)
{
    WNDCLASSW wc = { 0, help_owner_proc, 0, 0, inst, NULL, NULL, NULL, NULL, L"MbOwner" };
    RegisterClassW(&wc);
    HWND owner = CreateWindowExW(0, L"MbOwner", L"mb owner", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 200, NULL, NULL, inst, NULL);
    const DWORD considered = WS_EX_CONTROLPARENT | WS_EX_WINDOWEDGE | WS_EX_DLGMODALFRAME | WS_EX_TOPMOST;

    /* MB_OKCANCEL with an icon and an owner: the controls, IDs and styles Windows has; the owner is
     * disabled while it is up; Cancel gives IDCANCEL */
    CHECK(mb_run(L"Text", L"MB one", MB_OKCANCEL | MB_ICONQUESTION, owner, 0, IDCANCEL) == IDCANCEL);
    CHECK(mb.seen && !wcscmp(mb.cls, L"#32770") && !wcscmp(mb.text, L"Text") && mb.icon_seen);
    CHECK(mb.titania_props == 0);
    CHECK(mb.has[IDOK] && mb.has[IDCANCEL] && !mb.has[IDYES] && !mb.has[IDNO] && !mb.has[IDABORT] && !mb.has[IDHELP]);
    CHECK((mb.exstyle & considered) == (WS_EX_CONTROLPARENT | WS_EX_WINDOWEDGE | WS_EX_DLGMODALFRAME));
    CHECK((mb.style & (WS_POPUP | WS_CAPTION | WS_SYSMENU)) == (WS_POPUP | WS_CAPTION | WS_SYSMENU));
    CHECK(mb.owner_disabled && IsWindowEnabled(owner) && !IsWindow(mb.box));
    CHECK(mb.focus_id == IDOK);   /* MB_DEFBUTTON1 */
    /* the default button has the focus: MB_DEFBUTTON2 on MB_YESNO is No; no icon without MB_ICON* */
    memset(&mb, 0, sizeof mb);
    {
        mb.caption = L"MB two"; mb.action = 0; mb.button = IDYES;
        SetTimer(NULL, 0, 20, mb_timer);
        int r = MessageBoxW(NULL, L"Second", L"MB two", MB_YESNO | MB_DEFBUTTON2);
        CHECK(r == IDYES && mb.seen && !mb.icon_seen && mb.has[IDYES] && mb.has[IDNO] && !mb.has[IDCANCEL] && !mb.has[IDOK]);
        CHECK(mb.focus_id == IDNO);
    }
    /* no Cancel button: the close box and Escape do nothing (MB_YESNO, MB_ABORTRETRYIGNORE) */
    CHECK(mb_run(L"t", L"MB three", MB_YESNO, NULL, 1, IDNO) == IDNO && mb.open_after_close);
    CHECK(mb_run(L"t", L"MB ari", MB_ABORTRETRYIGNORE | MB_DEFBUTTON3, NULL, 1, IDRETRY) == IDRETRY && mb.open_after_close);
    CHECK(mb.has[IDABORT] && mb.has[IDRETRY] && mb.has[IDIGNORE] && mb.focus_id == IDIGNORE);
    /* a lone OK button: closing gives IDOK; with Cancel: IDCANCEL */
    CHECK(mb_run(L"t", L"MB ok", MB_OK, NULL, 2, 0) == IDOK);
    CHECK(mb_run(L"t", L"MB ync", MB_YESNOCANCEL, NULL, 2, 0) == IDCANCEL);
    CHECK(mb_run(L"t", L"MB rc", MB_RETRYCANCEL, NULL, 0, IDRETRY) == IDRETRY && mb.has[IDRETRY] && mb.has[IDCANCEL]);
    CHECK(mb_run(L"t", L"MB ctc", MB_CANCELTRYCONTINUE, NULL, 0, IDTRYAGAIN) == IDTRYAGAIN && mb.has[IDCONTINUE] && mb.has[IDCANCEL]);
    /* MB_DEFBUTTON4 beyond the buttons: the first */
    CHECK(mb_run(L"t", L"MB def4", MB_OKCANCEL | MB_DEFBUTTON4, NULL, 0, IDOK) == IDOK && mb.focus_id == IDOK);
    /* topmost: MB_SYSTEMMODAL (no WS_EX_DLGMODALFRAME) and MB_TOPMOST */
    CHECK(mb_run(L"t", L"MB sys", MB_OKCANCEL | MB_SYSTEMMODAL, NULL, 0, IDCANCEL) == IDCANCEL);
    CHECK((mb.exstyle & considered) == (WS_EX_CONTROLPARENT | WS_EX_WINDOWEDGE | WS_EX_TOPMOST));
    CHECK(mb_run(L"t", L"MB top", MB_OKCANCEL | MB_TOPMOST, NULL, 0, IDCANCEL) == IDCANCEL);
    CHECK((mb.exstyle & considered) == (WS_EX_CONTROLPARENT | WS_EX_WINDOWEDGE | WS_EX_DLGMODALFRAME | WS_EX_TOPMOST));
    /* MB_TASKMODAL without an owner: the thread's windows are disabled meanwhile */
    CHECK(mb_run(L"t", L"MB task", MB_OK | MB_TASKMODAL, NULL, 0, IDOK) == IDOK);
    mb.owner = owner;
    memset(&mb, 0, sizeof mb); mb.caption = L"MB task2"; mb.button = IDOK; mb.owner = owner;
    SetTimer(NULL, 0, 20, mb_timer);
    CHECK(MessageBoxW(NULL, L"t", L"MB task2", MB_OK | MB_TASKMODAL) == IDOK && mb.owner_disabled && IsWindowEnabled(owner));
    /* review F6: every enabled window of the thread is disabled, hidden ones too, and they are enabled again
     * before the box is destroyed (Windows: activation returns to them), not after */
    {
        mb_hidden = CreateWindowExW(0, L"MbOwner", L"mb hidden", WS_POPUP, 0, 0, 50, 50, NULL, NULL, inst, NULL);
        HHOOK hk = SetWindowsHookExW(WH_CBT, cbt_box_destroy, NULL, GetCurrentThreadId());
        td_seen = td_enabled = 0;
        memset(&mb, 0, sizeof mb); mb.caption = L"MB task3"; mb.button = IDOK; mb.owner = owner;
        SetTimer(NULL, 0, 20, mb_timer);
        CHECK(MessageBoxW(NULL, L"t", L"MB task3", MB_OK | MB_TASKMODAL) == IDOK && mb.owner_disabled && mb_hidden_disabled);
        CHECK(td_seen == 1 && td_enabled);
        CHECK(IsWindowEnabled(owner) && IsWindowEnabled(mb_hidden));
        UnhookWindowsHookEx(hk);
        DestroyWindow(mb_hidden); mb_hidden = NULL;
    }
    /* MB_HELP: a Help button that sends WM_HELP to the owner and does not close the box */
    help_seen = 0;
    CHECK(mb_run(L"t", L"MB help", MB_OK | MB_HELP, owner, 3, IDOK) == IDOK && mb.has[IDHELP] && help_seen == 1);
    /* Ctrl+C: Windows' text form on the clipboard */
    CHECK(mb_run(L"Line one\nLine two", L"MB copy", MB_YESNOCANCEL, NULL, 4, IDNO) == IDNO);
    CHECK(!wcscmp(mb.clip, L"---------------------------\r\nMB copy\r\n---------------------------\r\nLine one\r\nLine two\r\n"
                           L"---------------------------\r\nYes   No   Cancel   \r\n---------------------------\r\n"));
    /* Overlong unspaced token wraps at workw * 3 / 5 (DT_EDITCONTROL matches SS_EDITCONTROL) */
    {
        WCHAR long_tok[256];
        for (int i = 0; i < 240; i++) long_tok[i] = L'W';
        long_tok[240] = 0;
        RECT work = { 0, 0, 1024, 768 };
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
        int max_tw = (work.right - work.left) * 3 / 5;
        CHECK(mb_run(long_tok, L"MB wrap", MB_OK, NULL, 0, IDOK) == IDOK && mb.seen);
        CHECK(mb.text_rect.right <= max_tw && mb.text_rect.bottom >= 26);
    }
    /* no caption: "Error"; the narrow and Ex entry points */
    CHECK(mb_run(NULL, L"Error", MB_OK, NULL, 0, IDOK) == IDOK && mb.seen && mb.text[0] == 0);
    memset(&mb, 0, sizeof mb); mb.caption = L"MB narrow"; mb.button = IDCANCEL;
    SetTimer(NULL, 0, 20, mb_timer);
    {
        WCHAR want[32]; MultiByteToWideChar(CP_ACP, 0, "Narrow \xe4", -1, want, 32);   /* the ANSI code page, as MessageBoxA's */
        CHECK(MessageBoxExA(NULL, "Narrow \xe4", "MB narrow", MB_OKCANCEL, 0) == IDCANCEL && mb.seen && !wcscmp(mb.text, want));
    }
    /* MessageBoxIndirect: text and caption from string resources, MB_USERICON */
    {
        MSGBOXPARAMSW p = { sizeof p, NULL, inst, MAKEINTRESOURCEW(200), MAKEINTRESOURCEW(201), MB_OK | MB_USERICON, (LPCWSTR)IDI_APPLICATION, 0, NULL, 0 };
        memset(&mb, 0, sizeof mb); mb.caption = L"Resource caption"; mb.button = IDOK;
        SetTimer(NULL, 0, 20, mb_timer);
        CHECK(MessageBoxIndirectW(&p) == IDOK && mb.seen && !wcscmp(mb.text, L"Resource text"));
        MSGBOXPARAMSA pa = { sizeof pa, NULL, NULL, "Indirect A", "MB indA", MB_OKCANCEL, NULL, 0, NULL, 0 };
        memset(&mb, 0, sizeof mb); mb.caption = L"MB indA"; mb.button = IDCANCEL;
        SetTimer(NULL, 0, 20, mb_timer);
        CHECK(MessageBoxIndirectA(&pa) == IDCANCEL && mb.seen && !wcscmp(mb.text, L"Indirect A"));
    }
    /* MessageBoxTimeout: IDTIMEOUT when nobody answers */
    {
        int (WINAPI *pTimeoutW)(HWND, LPCWSTR, LPCWSTR, UINT, WORD, DWORD) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "MessageBoxTimeoutW");
        int (WINAPI *pTimeoutA)(HWND, LPCSTR, LPCSTR, UINT, WORD, DWORD) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "MessageBoxTimeoutA");
        CHECK(pTimeoutW && pTimeoutA);
        if (pTimeoutW && pTimeoutA) {
            DWORD t0 = GetTickCount();
            CHECK(pTimeoutW(NULL, L"t", L"MB timeout", MB_OK, 0, 150) == 32000 /* IDTIMEOUT */);
            CHECK(GetTickCount() - t0 >= 100);
            memset(&mb, 0, sizeof mb); mb.caption = L"MB timeoutA"; mb.button = IDOK;
            SetTimer(NULL, 0, 20, mb_timer);
            CHECK(pTimeoutA(NULL, "t", "MB timeoutA", MB_OK, 0, 60000) == IDOK && mb.seen);
        }
    }
    /* errors: an unknown type, an owner that is no window, a box a CBT hook refuses */
    SetLastError(0);
    CHECK(MessageBoxW(NULL, L"t", L"bad", 7) == 0 && GetLastError() == ERROR_INVALID_MSGBOX_STYLE);
    SetLastError(0);
    CHECK(MessageBoxW((HWND)(ULONG_PTR)0xdead0, L"t", L"bad", MB_OK) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    HHOOK hk = SetWindowsHookExW(WH_CBT, cbt_refuse, NULL, GetCurrentThreadId());
    CHECK(MessageBoxW(NULL, L"t", L"refused", MB_OK) == 0);
    UnhookWindowsHookEx(hk);
    CHECK(MessageBoxIndirectW(NULL) == 0);
    DestroyWindow(owner);
    if (!fails) printf("MSGBOX OK\n");
}

static HWND destroy_in_idle_dlg;
static int destroy_in_idle_seen;
static int owner_enable_true_count;
static LRESULT CALLBACK idle_destroy_owner_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_ENABLE && w) owner_enable_true_count++;
    if (m == WM_ENTERIDLE && w == MSGF_DIALOGBOX && (HWND)l != NULL && !destroy_in_idle_seen) {
        destroy_in_idle_seen = 1;
        destroy_in_idle_dlg = (HWND)l;
        DestroyWindow((HWND)l);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static INT_PTR CALLBACK stay_open_dlg(HWND d, UINT m, WPARAM w, LPARAM l)
{
    (void)d; (void)w; (void)l;
    return m == WM_INITDIALOG ? TRUE : FALSE;
}
static int focus_destroy_seen;
static LRESULT CALLBACK focus_destroy_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_COMMAND && (HIWORD(w) == BN_SETFOCUS || HIWORD(w) == EN_SETFOCUS) && (HWND)l != NULL) {
        focus_destroy_seen++;
        DestroyWindow((HWND)l);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static int end_destroy_cmd_seen;
static INT_PTR CALLBACK end_and_destroy_cmd_dlg(HWND d, UINT m, WPARAM w, LPARAM l)
{
    (void)l;
    if (m == WM_INITDIALOG) {
        PostMessageW(d, WM_COMMAND, MAKEWPARAM(IDOK, 0), 0);
        return TRUE;
    }
    if (m == WM_COMMAND && LOWORD(w) == IDOK) {
        end_destroy_cmd_seen++;
        EndDialog(d, 42);
        DestroyWindow(d);
        return TRUE;
    }
    return FALSE;
}
static INT_PTR CALLBACK end_and_destroy_init_dlg(HWND d, UINT m, WPARAM w, LPARAM l)
{
    (void)w; (void)l;
    if (m == WM_INITDIALOG) {
        EndDialog(d, 77);
        DestroyWindow(d);
        return TRUE;
    }
    return FALSE;
}
static int lb_del_destroy_seen, ed_upd_destroy_seen, ed_chg_after_destroy;
static LRESULT CALLBACK ctrl_reent_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DELETEITEM && l) {
        DELETEITEMSTRUCT *di = (DELETEITEMSTRUCT *)l;
        if (!lb_del_destroy_seen && di->hwndItem && IsWindow(di->hwndItem)) {
            lb_del_destroy_seen++;
            DestroyWindow(di->hwndItem);
        }
        return TRUE;
    }
    if (m == WM_COMMAND && HIWORD(w) == EN_UPDATE && (HWND)l != NULL) {
        ed_upd_destroy_seen++;
        DestroyWindow((HWND)l);
        return 0;
    }
    if (m == WM_COMMAND && HIWORD(w) == EN_CHANGE) {
        ed_chg_after_destroy++;
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_reentrant_destroy_uaf(void)
{
    /* Audit 1.14: modal dialog destroyed by owner inside WM_ENTERIDLE must not UAF modal loop */
    WNDCLASSW wc = { 0, idle_destroy_owner_proc, 0, 0, inst, NULL, NULL, NULL, NULL, L"DlgIdleOwner" };
    RegisterClassW(&wc);
    HWND owner = CreateWindowExW(0, L"DlgIdleOwner", L"idle owner", WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, NULL, NULL, inst, NULL);
    CHECK(owner != NULL);
    destroy_in_idle_dlg = NULL; destroy_in_idle_seen = 0;
    DialogBoxIndirectParamW(inst, build_template(0), owner, stay_open_dlg, 0);
    CHECK(destroy_in_idle_seen == 1 && destroy_in_idle_dlg != NULL && !IsWindow(destroy_in_idle_dlg));
    /* Win11 26100 (user32:win:5765): destroying modal dialog without EndDialog leaves owner disabled */
    CHECK(!IsWindowEnabled(owner));
    EnableWindow(owner, TRUE);
    /* Topic 402: EndDialog + DestroyWindow inside modal WM_COMMAND and WM_INITDIALOG (and M1: single WM_ENABLE(TRUE)) */
    end_destroy_cmd_seen = 0; owner_enable_true_count = 0;
    CHECK(DialogBoxIndirectParamW(inst, build_template(0), owner, end_and_destroy_cmd_dlg, 0) == 42);
    CHECK(end_destroy_cmd_seen == 1 && IsWindowEnabled(owner) && owner_enable_true_count == 1);
    owner_enable_true_count = 0;
    CHECK(DialogBoxIndirectParamW(inst, build_template(0), owner, end_and_destroy_init_dlg, 0) == 77);
    CHECK(IsWindowEnabled(owner) && owner_enable_true_count == 1);
    DestroyWindow(owner);

    /* Audit 1.14: BUTTON (BS_NOTIFY) and EDIT destroyed by parent inside BN_SETFOCUS/EN_SETFOCUS during WM_LBUTTONDOWN */
    WNDCLASSW pc = { 0, focus_destroy_parent_proc, 0, 0, inst, NULL, NULL, NULL, NULL, L"CtrlFocusDestroyParent" };
    RegisterClassW(&pc);
    HWND p = CreateWindowExW(0, L"CtrlFocusDestroyParent", L"p", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 200, NULL, NULL, inst, NULL);
    CHECK(p != NULL);
    HWND btn = CreateWindowExW(0, L"BUTTON", L"Go", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | BS_NOTIFY, 10, 10, 80, 30, p, (HMENU)101, inst, NULL);
    HWND ed = CreateWindowExW(0, L"EDIT", L"hi", WS_CHILD | WS_VISIBLE | ES_LEFT, 10, 50, 100, 24, p, (HMENU)102, inst, NULL);
    CHECK(btn && ed);
    SetFocus(p);
    focus_destroy_seen = 0;
    SendMessageW(btn, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(5, 5));
    CHECK(focus_destroy_seen == 1 && !IsWindow(btn));
    SetFocus(p);
    SendMessageW(ed, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(5, 5));
    CHECK(focus_destroy_seen == 2 && !IsWindow(ed));
    DestroyWindow(p);

    /* Topic 402: LISTBOX destroyed inside WM_DELETEITEM and EDIT destroyed inside EN_UPDATE */
    WNDCLASSW rc = { 0, ctrl_reent_parent_proc, 0, 0, inst, NULL, NULL, NULL, NULL, L"CtrlReentParent" };
    RegisterClassW(&rc);
    HWND rp = CreateWindowExW(0, L"CtrlReentParent", L"rp", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, inst, NULL);
    CHECK(rp != NULL);
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS, 0, 0, 100, 100, rp, (HMENU)201, inst, NULL);
    CHECK(lb != NULL);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"one");
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"two");
    lb_del_destroy_seen = 0;
    SendMessageW(lb, LB_DELETESTRING, 0, 0);
    CHECK(lb_del_destroy_seen == 1 && !IsWindow(lb));
    /* Win11 SLCreate: non-empty single-line EDIT fires EN_UPDATE during WM_CREATE; destroy inside it returns NULL without EN_CHANGE/UAF */
    ed_upd_destroy_seen = ed_chg_after_destroy = 0;
    HWND ed_cre = CreateWindowExW(0, L"EDIT", L"abc", WS_CHILD | ES_LEFT, 0, 0, 100, 24, rp, (HMENU)202, inst, NULL);
    CHECK(ed_cre == NULL && ed_upd_destroy_seen == 1 && ed_chg_after_destroy == 0);
    /* Empty initial text skips WM_CREATE EN_UPDATE; test destroy inside WM_SETTEXT EN_UPDATE */
    ed_upd_destroy_seen = ed_chg_after_destroy = 0;
    HWND ed2 = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | ES_LEFT, 0, 0, 100, 24, rp, (HMENU)202, inst, NULL);
    CHECK(ed2 != NULL && ed_upd_destroy_seen == 0 && ed_chg_after_destroy == 0);
    SendMessageW(ed2, WM_SETTEXT, 0, (LPARAM)L"xyz");
    CHECK(ed_upd_destroy_seen == 1 && ed_chg_after_destroy == 0 && !IsWindow(ed2));
    DestroyWindow(rp);
}

int main(int argc, char **argv)
{
    inst = GetModuleHandleW(NULL);
    if (argc > 1 && !strcmp(argv[1], "msgbox")) { test_msgbox(); return fails; }
    if (argc > 1 && !strcmp(argv[1], "msgbox-auto")) { test_msgbox_auto(); return fails; }
    HWND top = CreateWindowExW(0, L"STATIC", L"owner", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, inst, NULL);
    CHECK(top != NULL);

    /* ---- DialogBoxIndirectParamW ---- */
    SetLastError(0);
    /* an invalid owner: 0, not -1 (Wine user32 dialog.c test_DialogBoxParam: -1 is broken()) */
    CHECK(DialogBoxIndirectParamW(inst, build_template(0), (HWND)(ULONG_PTR)0xdead0, end_in_init, 0) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    {
        PVOID veh = AddVectoredExceptionHandler(1, dlg_null_veh);
        g_dlg_exc = 0; g_dlg_expect = 1;
        DialogBoxIndirectParamW(inst, NULL, top, end_in_init, 0);
        g_dlg_expect = 0;
        if (veh) RemoveVectoredExceptionHandler(veh);
        CHECK(g_dlg_exc == 0xC0000005u);
    }
    /* review 300 H1: unmapped, invalid-version EX, or truncated templates fail cleanly instead of crashing */
    SetLastError(0);
    CHECK(DialogBoxIndirectParamW(inst, (const DLGTEMPLATE *)(ULONG_PTR)0xdead0000, top, end_in_init, 0) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
    {
        WORD bad_ex[16] = { 2, 0xFFFF };
        SetLastError(0);
        CHECK(DialogBoxIndirectParamW(inst, (const DLGTEMPLATE *)bad_ex, top, end_in_init, 0) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
        BYTE *g = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp = 0;
        CHECK(g && VirtualProtect(g + 4096, 4096, PAGE_NOACCESS, &oldp));
        if (g) {
            memcpy(g + 4096 - 16, build_template(0), 16);
            SetLastError(0);
            CHECK(DialogBoxIndirectParamW(inst, (const DLGTEMPLATE *)(g + 4096 - 16), top, end_in_init, 0) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
            VirtualFree(g, 0, MEM_RELEASE);
        }
    }
    CHECK(DialogBoxIndirectParamW(inst, build_template(0), top, end_in_init, 1234) == 42);
    CHECK(IsWindowEnabled(top));                            /* the owner is enabled again */
    /* recheck M2: DLGPROC returning TRUE on WM_NCDESTROY still frees dialog state and owned font (modal & modeless) */
    {
        ncd_font = NULL; ncd_seen = 0; ncd_font_live = 0;
        CHECK(DialogBoxIndirectParamW(inst, build_template(0), top, ncdestroy_true_proc, 1) == 77);
        CHECK(ncd_seen == 1 && ncd_font_live == 1 && GetObjectType(ncd_font) == 0);
        ncd_font = NULL; ncd_seen = 0; ncd_font_live = 0; ncd_after_end_ok = 0; ncd_after_font_freed = 0; ncd_def_ret = 0;
        HWND md = CreateDialogIndirectParamW(inst, build_template(0), top, ncdestroy_true_proc, 0);
        CHECK(md != NULL && ncd_font_live == 1);
        ncd_orig_proc = (WNDPROC)SetWindowLongPtrW(md, GWLP_WNDPROC, (LONG_PTR)ncdestroy_sub_proc);
        DestroyWindow(md);
        CHECK(ncd_seen == 1 && ncd_def_ret == 0x321 && ncd_after_font_freed == 1 && ncd_after_end_ok == 1);
    }
    CHECK(DialogBoxIndirectParamW(inst, build_template(0), top, keys_proc, 0) == IDCANCEL);
    CHECK(DialogBoxIndirectParamW(inst, build_template(0), top, enter_proc, 0) == 100 + IDOK);
    /* Review B-M2: owner destroys dialog inside WM_ENABLE(TRUE) during EndDialog and modal_loop teardown */
    {
        WNDCLASSW ewc = { 0 }; ewc.lpfnWndProc = en_owner_proc; ewc.hInstance = inst; ewc.lpszClassName = L"DlgEnOwner";
        RegisterClassW(&ewc);
        HWND eo = CreateWindowExW(0, L"DlgEnOwner", L"eo", WS_OVERLAPPEDWINDOW, 0, 0, 120, 100, NULL, NULL, inst, NULL);
        CHECK(eo != NULL);
        en_dlg_hwnd = NULL; en_destroy_seen = 0;
        DialogBoxIndirectParamW(inst, build_template(0), eo, en_dlg_proc, 1);
        CHECK(en_destroy_seen == 1 && !IsWindow(en_dlg_hwnd) && IsWindowEnabled(eo));
        en_dlg_hwnd = NULL; en_destroy_seen = 0;
        DialogBoxIndirectParamW(inst, build_template(0), eo, en_dlg_proc, 2);
        /* Win11 26100 (user32:win:5758): exiting modal loop via WM_QUIT without EndDialog leaves owner disabled */
        CHECK(en_destroy_seen == 0 && !IsWindow(en_dlg_hwnd) && !IsWindowEnabled(eo));
        EnableWindow(eo, TRUE);
        MSG qm;
        while (PeekMessageW(&qm, NULL, 0, 0, PM_REMOVE)) {}   /* consume re-posted WM_QUIT */
        DestroyWindow(eo);
    }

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
        CHECK(!MapDialogRect(top, &r) && GetLastError() == ERROR_WINDOW_NOT_DIALOG);         /* not a dialog */
        CHECK(MapDialogRect(d, &r));
        GetWindowRect(ok, &wr); MapWindowPoints(NULL, d, (POINT *)&wr, 2);
        CHECK(wr.left == r.left && wr.top == r.top && wr.right - wr.left == r.right - r.left && wr.bottom - wr.top == r.bottom - r.top);
        CHECK(r.right > r.left && r.bottom > r.top);
    }

    /* ---- GetNextDlgTabItem / GetNextDlgGroupItem ---- */
    SetLastError(0);
    CHECK(GetNextDlgTabItem(top, ok, FALSE) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);   /* ok is not top's child */
    /* from no control: forward the first tab stop, backward nothing (Wine dialog.c test_GetNextDlgItem tests 2 and 6) */
    CHECK(GetNextDlgTabItem(d, NULL, FALSE) == ed && GetNextDlgTabItem(d, NULL, TRUE) == NULL);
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
        CHECK(SendMessageW(ml, WM_GETDLGCODE, VK_RETURN, (LPARAM)&ret) & DLGC_WANTALLKEYS);      /* Win11: ES_MULTILINE always returns DLGC_WANTALLKEYS */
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
        /* SS_EDITCONTROL wraps an overlong single word onto line 2; plain SS_LEFT keeps it on line 1 */
        {
            const WCHAR *word = L"WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW";
            HWND sw_plain = CreateWindowExW(0, L"STATIC", word, WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX, 0, 0, 80, 40, d, NULL, inst, NULL);
            HWND sw_edit  = CreateWindowExW(0, L"STATIC", word, WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX | SS_EDITCONTROL, 90, 0, 80, 40, d, NULL, inst, NULL);
            CHECK(sw_plain && sw_edit);
            if (sw_plain && sw_edit) {
                HFONT gui = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
                SendMessageW(sw_plain, WM_SETFONT, (WPARAM)gui, FALSE);
                SendMessageW(sw_edit, WM_SETFONT, (WPARAM)gui, FALSE);
                UpdateWindow(sw_plain);
                UpdateWindow(sw_edit);
                COLORREF bg = GetSysColor(COLOR_BTNFACE);
                HDC dc_p = GetDC(sw_plain), dc_e = GetDC(sw_edit);
                int ink_plain = 0, ink_edit = 0;
                for (int y = 16; y < 32; y++) {
                    for (int x = 2; x < 76; x += 2) {
                        if (dc_p && GetPixel(dc_p, x, y) != bg) ink_plain++;
                        if (dc_e && GetPixel(dc_e, x, y) != bg) ink_edit++;
                    }
                }
                if (dc_p) ReleaseDC(sw_plain, dc_p);
                if (dc_e) ReleaseDC(sw_edit, dc_e);
                CHECK(ink_plain == 0 && ink_edit > 0);
                DestroyWindow(sw_plain);
                DestroyWindow(sw_edit);
            }
        }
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
        CHECK(GetWindow(d, 77) == NULL && GetLastError() == 1443 /* ERROR_INVALID_GW_COMMAND */);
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
        CHECK(ShowCaret(top) && ShowCaret(top));                                             /* Win11 26100: showing visible caret is a TRUE no-op */
        CHECK(HideCaret(top) && ShowCaret(NULL));
        CHECK(SetCaretPos(7, 9) && GetCaretPos(&pt) && pt.x == 7 && pt.y == 9);
        CHECK(!GetCaretPos(NULL));
        CHECK(DestroyCaret());
        CHECK(SetCaretBlinkTime(0) && GetCaretBlinkTime() == 0 && SetCaretBlinkTime(400) && GetCaretBlinkTime() == 400);
        SetCaretBlinkTime(530);
    }
    DestroyWindow(top);
    test_reentrant_destroy_uaf();

    if (!fails) printf("DIALOG OK\n");
    return fails;
}
