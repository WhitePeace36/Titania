/* user32 as Windows 11 26100 recorded it for programs marked for Vista or later (win-probe sweeps 69, 91 and 92):
 * window metrics, SetWindowLong(GWL_EXSTYLE), hidden windows, menus; and the clipboard a thread leaves open. */
#include <windows.h>
#include <commctrl.h>
#include <imm.h>
#include <stdio.h>
#include <string.h>

static int checks, fails;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("  FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static char trace[128];
static int draws, custom_draws;
static MINMAXINFO mm;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    char c = m == WM_NCCALCSIZE ? 'c' : m == WM_STYLECHANGING ? 'y' : m == WM_STYLECHANGED ? 'Y' : m == WM_SHOWWINDOW ? 'w'
           : m == WM_DESTROY ? 'x' : m == WM_NCDESTROY ? 'z' : 0;
    size_t n = strlen(trace);
    if (c && n + 2 < sizeof trace) { trace[n] = c; trace[n + 1] = 0; }
    if (m == WM_GETMINMAXINFO) mm = *(MINMAXINFO *)lp;
    if (m == WM_NOTIFY && ((NMHDR *)lp)->code == (UINT)NM_CUSTOMDRAW) custom_draws++;
    if (m == WM_DRAWCLIPBOARD) { draws++; return 0; }
    return DefWindowProcW(h, m, wp, lp);
}
static HWND make(DWORD st, DWORD ex, HWND parent, int w, int h)
{
    return CreateWindowExW(ex, L"Ctl1440", L"t", st, 100, 100, w, h, parent, NULL, GetModuleHandleW(NULL), NULL);
}
static void size_is(HWND h, int w, int ht, int line)
{
    RECT r = { 0 };
    GetWindowRect(h, &r);
    CHECK(r.right - r.left == w && r.bottom - r.top == ht, "(%d) %ldx%ld, want %dx%d", line, r.right - r.left, r.bottom - r.top, w, ht);
}

static void test_metrics(void)
{
    /* sweep 91: 005 and 008 (minimized 160x28), 147 (smallest 136x39 comes from these), 150 (tool window 42x39) */
    CHECK(GetSystemMetrics(SM_CXMINIMIZED) == 160 && GetSystemMetrics(SM_CYMINIMIZED) == 28, "minimized %dx%d",
          GetSystemMetrics(SM_CXMINIMIZED), GetSystemMetrics(SM_CYMINIMIZED));
    CHECK(GetSystemMetrics(SM_CXMINTRACK) == 136 && GetSystemMetrics(SM_CYMINTRACK) == 39, "min track %dx%d",
          GetSystemMetrics(SM_CXMINTRACK), GetSystemMetrics(SM_CYMINTRACK));
    HWND a = make(WS_OVERLAPPEDWINDOW, 0, NULL, 400, 300);
    HWND b = make(WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME, WS_EX_TOOLWINDOW, NULL, 300, 220);
    MoveWindow(a, 100, 100, 10, 10, FALSE); size_is(a, 136, 39, __LINE__);
    MoveWindow(b, 119, 186, 6, 34, FALSE);  size_is(b, 42, 39, __LINE__);

    /* 169: a new extended style changes neither a hidden window's client area nor sends WM_NCCALCSIZE before SWP_FRAMECHANGED */
    RECT c0, c1;
    MoveWindow(b, 150, 150, 300, 220, FALSE);
    GetClientRect(b, &c0);
    trace[0] = 0;
    SetWindowLongW(b, GWL_EXSTYLE, GetWindowLongW(b, GWL_EXSTYLE) | WS_EX_CLIENTEDGE);
    GetClientRect(b, &c1);
    CHECK(!strcmp(trace, "yY") && EqualRect(&c0, &c1), "GWL_EXSTYLE: %s, client %ldx%ld", trace, c1.right, c1.bottom);
    SetWindowPos(b, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    GetClientRect(b, &c1);
    CHECK(c1.right == c0.right - 4 && c1.bottom == c0.bottom - 4, "SWP_FRAMECHANGED: client %ldx%ld", c1.right, c1.bottom);

    /* sweep 136 metrics: WM_GETMINMAXINFO's defaults (the window's own clamp of a tool window is above) */
    RECT mon = { 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
    HWND cap = make(WS_OVERLAPPED | WS_CAPTION, 0, NULL, 300, 200), tool = make(WS_OVERLAPPEDWINDOW, WS_EX_TOOLWINDOW, NULL, 300, 200);
    mm.ptMinTrackSize.x = 0;
    MoveWindow(cap, 100, 100, 310, 200, FALSE);
    CHECK(mm.ptMinTrackSize.x == 136 && mm.ptMinTrackSize.y == 39 && mm.ptMaxPosition.x == -8 && mm.ptMaxPosition.y == -8 &&
          mm.ptMaxSize.x == mon.right + 16 && mm.ptMaxSize.y == mon.bottom + 16 && mm.ptMaxTrackSize.x == mon.right + 20,
          "WS_CAPTION: min %ldx%ld max %ldx%ld at %ld,%ld track %ld", mm.ptMinTrackSize.x, mm.ptMinTrackSize.y, mm.ptMaxSize.x,
          mm.ptMaxSize.y, mm.ptMaxPosition.x, mm.ptMaxPosition.y, mm.ptMaxTrackSize.x);
    MoveWindow(tool, 100, 100, 310, 200, FALSE);
    CHECK(mm.ptMinTrackSize.x == 16 && mm.ptMinTrackSize.y == 16, "tool window: min %ldx%ld", mm.ptMinTrackSize.x, mm.ptMinTrackSize.y);
    DestroyWindow(cap);
    DestroyWindow(tool);
    CHECK(GetSystemMetrics(SM_CXSIZE) == 36 && GetSystemMetrics(SM_CXFRAME) == 4 && GetSystemMetrics(SM_CXPADDEDBORDER) == 4 &&
          GetSystemMetrics(SM_CXFULLSCREEN) == mon.right && GetSystemMetrics(SM_CXMAXIMIZED) == mon.right + 16, "metrics %d %d %d %d %d",
          GetSystemMetrics(SM_CXSIZE), GetSystemMetrics(SM_CXFRAME), GetSystemMetrics(SM_CXPADDEDBORDER), GetSystemMetrics(SM_CXFULLSCREEN),
          GetSystemMetrics(SM_CXMAXIMIZED));

    /* sweep 136 exstyle: WS_EX_NOREDIRECTIONBITMAP is for creation; of a value that would change it only WS_EX_LAYERED is taken */
    for (int i = 0; i < 2; i++) {
        HWND n = make(WS_POPUP, i ? 0x280020 : 0, NULL, 50, 50);
        SetLastError(0xdead);
        LONG was = SetWindowLongW(n, GWL_EXSTYLE, i ? 0 : 0x280020), now = GetWindowLongW(n, GWL_EXSTYLE);
        CHECK(!was && GetLastError() == ERROR_INVALID_PARAMETER && now == (i ? 0x200020 : 0x80000), "NOREDIRECTIONBITMAP %d: %lx, now %lx, error %lu",
              i, was, now, GetLastError());
        DestroyWindow(n);
    }

    /* 191: a visible child moved under the message root is hidden before it goes */
    HWND m = make(WS_CHILD | WS_VISIBLE, 0, a, 50, 30);
    SetParent(m, HWND_MESSAGE);
    trace[0] = 0;
    DestroyWindow(m);
    CHECK(!strcmp(trace, "wxz"), "destroy below HWND_MESSAGE: %s", trace);

    /* sweep 92, 009, 105 and others: TBM_SETRANGE with redraw paints nothing in a hidden parent */
    MoveWindow(a, 100, 100, 400, 300, FALSE);
    HWND t = CreateWindowExW(0, TRACKBAR_CLASSW, NULL, WS_CHILD | WS_VISIBLE | TBS_AUTOTICKS, 0, 0, 200, 30, a, (HMENU)4, GetModuleHandleW(NULL), NULL);
    CHECK(t != NULL, "trackbar");
    custom_draws = 0;
    SendMessageW(t, TBM_SETRANGE, TRUE, MAKELPARAM(3, 72));
    CHECK(!custom_draws, "%d NM_CUSTOMDRAW of a trackbar in a hidden parent", custom_draws);
    ShowWindow(a, SW_SHOWNOACTIVATE);
    UpdateWindow(a);
    CHECK(custom_draws > 0, "shown: %d NM_CUSTOMDRAW", custom_draws);
    DestroyWindow(b);
    DestroyWindow(a);
}

static void insert(HMENU h, UINT mask, UINT type, UINT state, UINT id, const WCHAR *text, BOOL want, DWORD err)
{
    MENUITEMINFOW i = { sizeof i };
    i.fMask = mask; i.fType = type; i.fState = state; i.wID = id; i.dwTypeData = (WCHAR *)text;
    SetLastError(0xdead);
    BOOL r = InsertMenuItemW(h, 100, TRUE, &i);
    CHECK(r == want && (r || GetLastError() == err), "insert %u: %d, error %lu", id, r, GetLastError());
}
static void test_menu(void)
{
    HMENU h = CreatePopupMenu();
    MENUITEMINFOW i = { sizeof i };
    /* sweep 69, 036 and 044: an item without text is a separator, and MFT_RIGHTJUSTIFY is gone */
    insert(h, MIIM_FTYPE | MIIM_STATE | MIIM_ID, MFT_RIGHTJUSTIFY, MFS_GRAYED, 1, NULL, TRUE, 0);
    i.fMask = MIIM_FTYPE | MIIM_STATE;
    CHECK(GetMenuItemInfoW(h, 0, TRUE, &i) && i.fType == MFT_SEPARATOR, "textless item: type %x state %x", i.fType, i.fState);
    /* sweep 131, menu.*.type_*: nothing else of its type is left; only a separator that was asked for keeps MFT_RIGHTJUSTIFY */
    static const UINT ty[][3] = { { 0x20, 0, 0x800 }, { 0x40, 0, 0x800 }, { 0x2000, 0, 0x800 }, { 0x4200, 0, 0x800 }, { 0x4800, 0, 0x4800 }, { 0x2000, 1, 0x6000 } };
    for (unsigned k = 0; k < sizeof ty / sizeof *ty; k++) {
        HMENU h2 = CreatePopupMenu();
        MENUITEMINFOW q = { sizeof q };
        insert(h2, MIIM_FTYPE | MIIM_ID | (ty[k][1] ? MIIM_STRING : 0), ty[k][0], 0, 1, ty[k][1] ? L"text" : NULL, TRUE, 0);
        q.fMask = MIIM_FTYPE;
        CHECK(GetMenuItemInfoW(h2, 0, TRUE, &q) && q.fType == ty[k][2], "type %x: %x", ty[k][0], q.fType);
        CHECK(ty[k][1] || (InsertMenuW(h2, 1, MF_BYPOSITION | ty[k][0], 2, NULL) && GetMenuItemInfoW(h2, 1, TRUE, &q) && q.fType == ty[k][2]),
              "InsertMenu %x: %x", ty[k][0], q.fType);
        DestroyMenu(h2);
    }
    /* 054: only separators in the range */
    SetLastError(0xdead);
    CHECK(!CheckMenuRadioItem(h, 0, 0, 0, MF_BYPOSITION) && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND, "radio on a separator: error %lu", GetLastError());
    /* 081, 082, 160 and 183: no second default item */
    insert(h, MIIM_STRING | MIIM_STATE | MIIM_ID, 0, MFS_DEFAULT, 2, L"two", TRUE, 0);
    insert(h, MIIM_STRING | MIIM_STATE | MIIM_ID, 0, MFS_DEFAULT, 3, L"three", FALSE, ERROR_INVALID_PARAMETER);
    CHECK(GetMenuItemCount(h) == 2 && GetMenuDefaultItem(h, FALSE, 0) == 2, "%d items, default %u", GetMenuItemCount(h), GetMenuDefaultItem(h, FALSE, 0));
    DestroyMenu(h);
}

static BOOL fiber_open;
static void *main_fiber;
static void CALLBACK clip_fiber(void *p) { (void)p; fiber_open = OpenClipboard(NULL); SwitchToFiber(main_fiber); }
static DWORD WINAPI clip_thread(void *p)
{
    HWND v = make(WS_POPUP, 0, NULL, 10, 10);
    SetClipboardViewer(v);
    draws = 0;
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 4);
    memcpy(GlobalLock(g), "abc", 4);
    GlobalUnlock(g);
    *(BOOL *)p = OpenClipboard(NULL) && EmptyClipboard() && SetClipboardData(CF_TEXT, g);
    return 0;   /* the clipboard stays open, the viewer window goes with the thread */
}
static void test_clipboard(void)
{
    /* the program's FLS indexes are its own, and the clipboard belongs to the thread, not to a fiber */
    DWORD a = FlsAlloc(NULL);
    FlsFree(a);
    CHECK(OpenClipboard(NULL) && CloseClipboard(), "clipboard");
    DWORD b = FlsAlloc(NULL);
    CHECK(a == b, "OpenClipboard took FLS index %lu", a);
    FlsFree(b);
    main_fiber = ConvertThreadToFiber(NULL);
    void *f = CreateFiber(0, clip_fiber, NULL);
    SwitchToFiber(f);
    DeleteFiber(f);
    CHECK(fiber_open && CloseClipboard(), "a deleted fiber closed the clipboard, error %lu", GetLastError());
    ConvertFiberToThread();

    BOOL ok = FALSE;
    HANDLE t = CreateThread(NULL, 0, clip_thread, &ok, 0, NULL);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && ok, "clipboard thread");
    CloseHandle(t);
    CHECK(!draws, "%d WM_DRAWCLIPBOARD to the viewer of a thread that ends", draws);
    CHECK(OpenClipboard(NULL) && IsClipboardFormatAvailable(CF_TEXT), "the ended thread's clipboard is open, error %lu", GetLastError());
    EmptyClipboard();
    CloseClipboard();
}

static HWND other_top;
static HANDLE made, go;
static DWORD WINAPI parent_thread(void *p)
{
    (void)p;
    other_top = make(WS_POPUP, 0, NULL, 100, 100);
    SetEvent(made);
    WaitForSingleObject(go, 5000);
    return 0;
}
/* sweep 131, parent.user32_585.child_of_top: a hidden child of a window whose thread ends gets no message, also not WM_NCDESTROY */
static void test_thread_end(void)
{
    MSG m;
    made = CreateEventW(NULL, FALSE, FALSE, NULL);
    go = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, parent_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(made, 5000) == WAIT_OBJECT_0, "parent thread");
    HWND top = make(WS_POPUP, 0, NULL, 50, 50), ime = ImmGetDefaultIMEWnd(top);
    CHECK(ime != NULL, "default IME window");
    HWND c = make(WS_CHILD, 0, other_top, 50, 50);
    CHECK(c && GetParent(c) == other_top, "child of the other thread's window");
    trace[0] = 0;
    SetEvent(go);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "parent thread's end");
    for (int i = 0; i < 100 && IsWindow(c); i++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); }
    CHECK(!IsWindow(c) && !trace[0], "the child is %s, messages \"%s\"", IsWindow(c) ? "alive" : "gone", trace);
    /* only the other thread ended: this one keeps its input method state */
    CHECK(ImmGetDefaultIMEWnd(top) == ime && IsWindow(ime), "default IME window %p, was %p", ImmGetDefaultIMEWnd(top), ime);
    DestroyWindow(top);
    CloseHandle(t); CloseHandle(made); CloseHandle(go);
}
static void test_keyboard(void)
{
    /* sweep 131, kbstate.own_foreground_window: a key press toggles bit 0, whatever the key */
    HWND h = make(WS_POPUP | WS_VISIBLE, 0, NULL, 50, 50);
    BYTE k[256] = { 0 };
    MSG m;
    SetForegroundWindow(h);
    SetFocus(h);
    CHECK(SetKeyboardState(k), "SetKeyboardState");
    keybd_event('J', 0, 0, 0);
    CHECK(GetKeyboardState(k) && k['J'] == 0, "J before its message: %02x", k['J']);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    CHECK(GetKeyboardState(k) && k['J'] == 0x81, "J down: %02x", k['J']);
    keybd_event('J', 0, KEYEVENTF_KEYUP, 0);
    CHECK(GetKeyboardState(k) && k['J'] == 0x81, "J up before its message: %02x", k['J']);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    CHECK(GetKeyboardState(k) && !(k['J'] & 0x80), "J up: %02x", k['J']);
    DestroyWindow(h);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_BAR_CLASSES };
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Ctl1440";
    CHECK(RegisterClassW(&wc) && InitCommonControlsEx(&icc), "classes");
    test_metrics();
    test_menu();
    test_clipboard();
    test_thread_end();
    test_keyboard();
    printf("%s: %d checks, %d failed\n", fails ? "TEST_USER32_CONTROLS_1440 FAILED" : "TEST_USER32_CONTROLS_1440 OK", checks, fails);
    return fails != 0;
}
