/* The non-client area, scroll bars and menus (src/nonclient.cpp, src/scrollbar.cpp, src/menu.cpp):
 * frame geometry and WM_NCCALCSIZE, hit-testing and the routing of mouse input to child windows and
 * non-client messages, WM_NCPAINT drawing, the scroll bar API, scroll bar tracking, the SCROLLBAR
 * control, ScrollWindowEx and DrawFrameControl. Headless: pixels are read back from window DCs. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <setjmp.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
/* e raises an access violation */
static jmp_buf jb;
static volatile DWORD armed;
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || armed != GetCurrentThreadId()) return EXCEPTION_CONTINUE_SEARCH;
    armed = 0;
    longjmp(jb, 1);
}
#define RAISES(e) do { volatile int hit = 0; void *v_ = AddVectoredExceptionHandler(1, veh); \
    if (!setjmp(jb)) { armed = GetCurrentThreadId(); (void)(e); armed = 0; } else hit = 1; \
    RemoveVectoredExceptionHandler(v_); CHECK(hit && #e); } while (0)

/* ------------------------------------------------------------------ message log */

typedef struct { HWND hwnd; UINT msg; WPARAM wp; LPARAM lp; int trackpos; } logent;
static logent logv[256]; static int nlog;
static void log_clear(void) { nlog = 0; }
static void log_add(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (nlog >= 256) return;
    logv[nlog].hwnd = h; logv[nlog].msg = m; logv[nlog].wp = w; logv[nlog].lp = l; logv[nlog].trackpos = -1;
    if ((m == WM_VSCROLL || m == WM_HSCROLL) && LOWORD(w) == SB_THUMBTRACK && !l) {   /* nTrackPos follows the drag */
        SCROLLINFO si = { sizeof si, SIF_TRACKPOS };
        if (GetScrollInfo(h, m == WM_VSCROLL ? SB_VERT : SB_HORZ, &si)) logv[nlog].trackpos = si.nTrackPos;
    }
    nlog++;
}
static int log_find(HWND h, UINT m, int from) { for (int i = from; i < nlog; i++) if (logv[i].msg == m && (!h || logv[i].hwnd == h)) return i; return -1; }
static int log_count(HWND h, UINT m, WPARAM code) { int n = 0; for (int i = 0; i < nlog; i++) if (logv[i].msg == m && (!h || logv[i].hwnd == h) && LOWORD(logv[i].wp) == code) n++; return n; }
/* the scroll codes h received, in order, as a string of digits ("18": SB_LINEDOWN then SB_ENDSCROLL) */
static const char *scroll_codes(HWND h, UINT m)
{
    static char s[64]; int k = 0;
    for (int i = 0; i < nlog && k < 63; i++) if (logv[i].msg == m && logv[i].hwnd == h) s[k++] = (char)('0' + LOWORD(logv[i].wp));
    s[k] = 0;
    return s;
}

static HWND top;
static int nccalc_inset;   /* NcCustom: WM_NCCALCSIZE takes this much on every side */
static LRESULT menuchar_result;                       /* what WM_MENUCHAR answers */
static RECT sel_rect; static COLORREF sel_pixel;      /* at the last WM_MENUSELECT: the item's screen rectangle and its colour */
static int end_on_select, nested_result = -1, nested_error;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_VSCROLL: case WM_HSCROLL: case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_NCLBUTTONDOWN: case WM_SIZE: case WM_MOUSEMOVE: case WM_NCMOUSEMOVE:
    case WM_SYSCOMMAND: case WM_COMMAND: case WM_INITMENU: case WM_ENTERMENULOOP: case WM_EXITMENULOOP:
    case WM_UNINITMENUPOPUP: case WM_MENUCOMMAND:
        log_add(h, m, w, l);
        break;
    case WM_CONTEXTMENU:
        log_add(h, m, w, l);
        if (GetPropW(h, L"eat")) return 0;
        break;
    case WM_INITMENUPOPUP:
        log_add(h, m, w, l);
        if (nested_result == -2) { SetLastError(0xdeadbeef); nested_result = TrackPopupMenu((HMENU)w, 0, 0, 0, 0, h, NULL); nested_error = GetLastError(); }
        break;
    case WM_MENUSELECT:
        log_add(h, m, w, l);
        if (l && !(HIWORD(w) & MF_POPUP)) {
            int idx = -1;   /* the selected item, found by its id */
            for (int k = 0; k < GetMenuItemCount((HMENU)l); k++) if (GetMenuItemID((HMENU)l, k) == LOWORD(w)) idx = k;
            if (idx >= 0 && GetMenuItemRect(NULL, (HMENU)l, idx, &sel_rect)) {
                /* read back through the menu window: drawn into the owner's surface, or its own xdg_popup */
                HWND mw = FindWindowW(L"#32768", NULL);
                POINT p = { sel_rect.left + 2, sel_rect.top + 2 }; ScreenToClient(mw, &p);
                HDC dc = GetDC(mw); sel_pixel = GetPixel(dc, p.x, p.y); ReleaseDC(mw, dc);
            }
        }
        if (end_on_select) EndMenu();
        break;
    case WM_MENUCHAR:
        log_add(h, m, w, l);
        return menuchar_result;
    case WM_MEASUREITEM: {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)l;
        log_add(h, m, mi->itemID, (LPARAM)mi->itemData);
        if (mi->CtlType == ODT_MENU) { mi->itemWidth = 60; mi->itemHeight = 25; return TRUE; }
        break;
    }
    case WM_DRAWITEM: {
        DRAWITEMSTRUCT *di = (DRAWITEMSTRUCT *)l;
        log_add(h, m, di->itemID, (LPARAM)di->hwndItem);
        if (di->CtlType == ODT_MENU) return TRUE;
        break;
    }
    case WM_NCCALCSIZE:
        if (GetPropW(h, L"custom")) { RECT *r = (RECT *)l; InflateRect(r, -nccalc_inset, -nccalc_inset); return 0; }
        break;
    case WM_NCHITTEST:
        if (GetPropW(h, L"transparent")) return HTTRANSPARENT;
        break;
    }
    return DefWindowProcW(h, m, w, l);
}
/* on Wayland, menus and tooltips are xdg_popups that may leave their owner; headless they are drawn into it */
static int xdg_popups(void) { const char *w = getenv("WAYLAND_DISPLAY"), *x = getenv("TITANIA_XDG_POPUP"); return w && *w && strncmp(w, "titania-none-", 13) && !(x && x[0] == '0'); }   /* (run_tests.sh: headless is titania-none-<pid>) */
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } }
static HWND child(DWORD style, DWORD ex, int x, int y, int cx, int cy, HWND parent)
{
    return CreateWindowExW(ex, L"NcTest", L"child", WS_CHILD | WS_VISIBLE | style, x, y, cx, cy, parent ? parent : top, NULL, NULL, NULL);
}
static SIZE client_size(HWND h) { RECT r; GetClientRect(h, &r); SIZE s = { r.right - r.left, r.bottom - r.top }; return s; }
static COLORREF window_pixel(HWND h, int x, int y) { HDC dc = GetWindowDC(h); COLORREF c = GetPixel(dc, x, y); ReleaseDC(h, dc); return c; }
static COLORREF client_pixel(HWND h, int x, int y) { HDC dc = GetDC(h); COLORREF c = GetPixel(dc, x, y); ReleaseDC(h, dc); return c; }
static LPARAM screen_lp(HWND h, int wx, int wy) { RECT r; GetWindowRect(h, &r); return MAKELPARAM(r.left + wx, r.top + wy); }
static void click_at(int sx, int sy)
{
    SetCursorPos(sx, sy);
    INPUT in[2] = { { INPUT_MOUSE }, { INPUT_MOUSE } };
    in[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN; in[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    SendInput(2, in, sizeof in[0]);
}

/* ------------------------------------------------------------------ geometry and WM_NCCALCSIZE */

static void test_geometry(void)
{
    HWND b = child(WS_BORDER, 0, 10, 10, 100, 80, NULL);
    SIZE s = client_size(b); CHECK(s.cx == 98 && s.cy == 78);
    HWND e = child(0, WS_EX_CLIENTEDGE, 10, 10, 100, 80, NULL);
    s = client_size(e); CHECK(s.cx == 96 && s.cy == 76);
    HWND sb = child(WS_VSCROLL | WS_HSCROLL, 0, 10, 10, 100, 80, NULL);
    s = client_size(sb); CHECK(s.cx == 83 && s.cy == 63);
    HWND d = child(WS_DLGFRAME, 0, 10, 10, 100, 80, NULL);
    s = client_size(d); CHECK(s.cx == 94 && s.cy == 74);
    HWND st = child(0, WS_EX_STATICEDGE, 10, 10, 100, 80, NULL);
    s = client_size(st); CHECK(s.cx == 98 && s.cy == 78);
    HWND cap = child(WS_CAPTION, 0, 10, 10, 100, 80, NULL);   /* an MDI-style child: caption and dialog frame */
    s = client_size(cap); CHECK(s.cx == 94 && s.cy == 80 - 23 - 6);
    /* ClientToScreen and the client origin follow the frame */
    POINT o = { 0, 0 }; RECT wr; ClientToScreen(e, &o); GetWindowRect(e, &wr);
    CHECK(o.x == wr.left + 2 && o.y == wr.top + 2);
    /* AdjustWindowRectEx counts the client edge, as the window's frame does */
    RECT r = { 0, 0, 100, 50 };
    CHECK(AdjustWindowRectEx(&r, WS_CHILD | WS_BORDER, FALSE, WS_EX_CLIENTEDGE) && r.left == -3 && r.top == -3 && r.right == 103 && r.bottom == 53);
    HWND a = child(WS_BORDER, WS_EX_CLIENTEDGE, 0, 0, r.right - r.left, r.bottom - r.top, NULL);
    s = client_size(a); CHECK(s.cx == 100 && s.cy == 50);
    /* a frame change recomputes the client area */
    SetWindowLongW(b, GWL_STYLE, GetWindowLongW(b, GWL_STYLE) & ~WS_BORDER);
    SetWindowPos(b, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);
    s = client_size(b); CHECK(s.cx == 100 && s.cy == 80);
    /* WM_NCCALCSIZE decides: a window that takes 5 pixels on each side, scroll bar style or not */
    nccalc_inset = 5;
    HWND c = CreateWindowExW(0, L"NcTest", L"custom", WS_CHILD | WS_VSCROLL, 0, 0, 100, 80, top, NULL, NULL, NULL);
    SetPropW(c, L"custom", (HANDLE)1);
    SetWindowPos(c, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);
    s = client_size(c); CHECK(s.cx == 90 && s.cy == 70);
    o.x = o.y = 0; ClientToScreen(c, &o); GetWindowRect(c, &wr); CHECK(o.x == wr.left + 5 && o.y == wr.top + 5);
    DestroyWindow(b); DestroyWindow(e); DestroyWindow(sb); DestroyWindow(d); DestroyWindow(st); DestroyWindow(cap); DestroyWindow(a); DestroyWindow(c);
}

/* ------------------------------------------------------------------ hit-testing and mouse routing */

static void test_hittest(void)
{
    HWND c = child(WS_BORDER | WS_VSCROLL | WS_HSCROLL, 0, 20, 20, 120, 100, NULL);
    RECT wr; GetWindowRect(c, &wr);
#define HT(x, y) SendMessageW(c, WM_NCHITTEST, 0, MAKELPARAM(wr.left + (x), wr.top + (y)))
    CHECK(HT(10, 10) == HTCLIENT);
    CHECK(HT(0, 50) == HTBORDER);
    CHECK(HT(119 - 8, 30) == HTVSCROLL);
    CHECK(HT(30, 99 - 8) == HTHSCROLL);
    CHECK(HT(119 - 8, 99 - 8) == HTSIZE);
    CHECK(HT(-3, 10) == HTNOWHERE);
    CHECK(HT(130, 10) == HTNOWHERE);
#undef HT
    HWND t = child(WS_THICKFRAME, 0, 150, 20, 100, 100, NULL);
    GetWindowRect(t, &wr);
    CHECK(SendMessageW(t, WM_NCHITTEST, 0, MAKELPARAM(wr.left + 2, wr.top + 50)) == HTLEFT);
    CHECK(SendMessageW(t, WM_NCHITTEST, 0, MAKELPARAM(wr.right - 2, wr.bottom - 2)) == HTBOTTOMRIGHT);
    CHECK(SendMessageW(t, WM_NCHITTEST, 0, MAKELPARAM(wr.left + 50, wr.top + 1)) == HTTOP);
    /* the toplevel: its menu bar */
    HMENU m = CreateMenu();
    AppendMenuW(m, MF_STRING, 1, L"&File");
    SetMenu(top, m);
    RECT tr; GetWindowRect(top, &tr); POINT co = { 0, 0 }; ClientToScreen(top, &co);
    CHECK(SendMessageW(top, WM_NCHITTEST, 0, MAKELPARAM(co.x + 5, co.y - 5)) == HTMENU);
    CHECK(SendMessageW(top, WM_NCHITTEST, 0, MAKELPARAM(co.x + 5, co.y + 5)) == HTCLIENT);
    CHECK(SendMessageW(top, WM_NCHITTEST, 0, MAKELPARAM(co.x + 5, tr.top + 10)) == HTCAPTION);
    SetMenu(top, NULL);
    DestroyMenu(m);

    /* hardware input goes to the deepest child under the pointer, in its client coordinates */
    pump(); log_clear();
    POINT p = { 7, 9 }; ClientToScreen(c, &p);
    click_at(p.x, p.y);
    pump();
    int i = log_find(c, WM_LBUTTONDOWN, 0);
    CHECK(i >= 0 && logv[i].lp == MAKELPARAM(7, 9));
    CHECK(log_find(top, WM_LBUTTONDOWN, 0) < 0);
    /* a press on the child's vertical scroll bar: WM_NCLBUTTONDOWN with HTVSCROLL and screen
     * coordinates, then DefWindowProc tracks the bar (the release ends it): line down at the arrow */
    SetScrollRange(c, SB_VERT, 0, 50, FALSE);
    GetWindowRect(c, &wr);
    log_clear();
    click_at(wr.right - 1 - 8, wr.bottom - 1 - 17 - 5);   /* the down arrow sits above the size box */
    pump();
    i = log_find(c, WM_NCLBUTTONDOWN, 0);
    CHECK(i >= 0 && logv[i].wp == HTVSCROLL && logv[i].lp == MAKELPARAM(wr.right - 1 - 8, wr.bottom - 1 - 17 - 5));
    CHECK(log_find(c, WM_SYSCOMMAND, 0) >= 0 && logv[log_find(c, WM_SYSCOMMAND, 0)].wp == (SC_VSCROLL | HTVSCROLL));
    CHECK(!strcmp(scroll_codes(c, WM_VSCROLL), "18"));   /* SB_LINEDOWN, SB_ENDSCROLL */
    CHECK(GetCapture() == NULL);
    /* HTTRANSPARENT passes the input to the parent */
    HWND tp = child(0, 0, 300, 20, 40, 40, NULL);
    SetPropW(tp, L"transparent", (HANDLE)1);
    p.x = 5; p.y = 6; ClientToScreen(tp, &p);
    log_clear();
    click_at(p.x, p.y);
    pump();
    i = log_find(NULL, WM_LBUTTONDOWN, 0);
    CHECK(i >= 0 && logv[i].hwnd == top && logv[i].lp == MAKELPARAM(305, 26));
    /* posted mouse messages are not hit-tested */
    log_clear();
    PostMessageW(c, WM_LBUTTONDOWN, 0, MAKELPARAM(500, 500));
    pump();
    CHECK(log_find(c, WM_LBUTTONDOWN, 0) >= 0 && log_find(c, WM_NCLBUTTONDOWN, 0) < 0);
    DestroyWindow(c); DestroyWindow(t); DestroyWindow(tp);
}

/* ------------------------------------------------------------------ painting */

static void test_paint(void)
{
    /* Bug: a child window's DC pointed at the wrong place of its toplevel's surface (it subtracted
     * the toplevel's screen position): what a child draws must land at its place in the toplevel. */
    HWND c = child(0, 0, 30, 25, 50, 40, NULL);
    HDC dc = GetDC(c);
    SetPixel(dc, 3, 4, RGB(10, 200, 30));
    ReleaseDC(c, dc);
    CHECK(client_pixel(top, 33, 29) == RGB(10, 200, 30));
    DestroyWindow(c);

    HWND b = child(WS_BORDER, WS_EX_CLIENTEDGE, 10, 10, 60, 50, NULL);
    UpdateWindow(b);   /* BeginPaint sends WM_NCPAINT first */
    CHECK(window_pixel(b, 0, 0) == GetSysColor(COLOR_WINDOWFRAME));
    CHECK(window_pixel(b, 59, 30) == GetSysColor(COLOR_WINDOWFRAME));
    CHECK(window_pixel(b, 1, 1) == GetSysColor(COLOR_BTNSHADOW));       /* the sunken client edge: shadow outside */
    CHECK(window_pixel(b, 2, 2) == GetSysColor(COLOR_3DDKSHADOW));
    CHECK(window_pixel(b, 58, 48) == GetSysColor(COLOR_BTNHIGHLIGHT));
    HWND s = child(WS_VSCROLL, 0, 100, 10, 60, 100, NULL);
    SetScrollRange(s, SB_VERT, 0, 100, FALSE);
    SendMessageW(s, WM_NCPAINT, 1, 0);
    CHECK(window_pixel(s, 43 + 1, 1) == GetSysColor(COLOR_BTNHIGHLIGHT));   /* the up arrow's raised edge */
    CHECK(window_pixel(s, 43 + 8, 8) == GetSysColor(COLOR_BTNTEXT));        /* its glyph */
    CHECK(window_pixel(s, 43 + 8, 60) == GetSysColor(COLOR_SCROLLBAR));     /* the shaft below the thumb */
    CHECK(window_pixel(s, 43 + 8, 20) == GetSysColor(COLOR_BTNFACE));       /* the thumb at the top */
    /* moving the position redraws at once: the thumb leaves the top */
    SetScrollPos(s, SB_VERT, 100, TRUE);
    CHECK(window_pixel(s, 43 + 8, 20) == GetSysColor(COLOR_SCROLLBAR));
    CHECK(window_pixel(s, 43 + 8, 100 - 20) == GetSysColor(COLOR_BTNFACE));
    /* a disabled arrow draws its glyph grey */
    CHECK(EnableScrollBar(s, SB_VERT, ESB_DISABLE_UP));
    CHECK(window_pixel(s, 43 + 8, 8) == GetSysColor(COLOR_BTNSHADOW));
    DestroyWindow(b); DestroyWindow(s);
}

/* ------------------------------------------------------------------ the scroll bar API */

static void test_api(void)
{
    SCROLLINFO si = { sizeof si, SIF_ALL };
    int lo, hi;
    /* defaults: a window created with a scroll bar style has both bars at 0..100 */
    HWND w = child(WS_VSCROLL, 0, 0, 0, 100, 100, NULL);
    CHECK(GetScrollRange(w, SB_VERT, &lo, &hi) && lo == 0 && hi == 100);
    CHECK(GetScrollRange(w, SB_HORZ, &lo, &hi) && lo == 0 && hi == 100);
    CHECK(GetScrollInfo(w, SB_HORZ, &si) && si.nMin == 0 && si.nMax == 100 && si.nPage == 0 && si.nPos == 0);
    /* without one there is no state: GetScrollInfo fails, GetScrollRange reports 0..0 */
    HWND n = child(0, 0, 0, 0, 100, 100, NULL);
    SetLastError(0xdeadbeef);
    CHECK(!GetScrollInfo(n, SB_VERT, &si) && GetLastError() == ERROR_NO_SCROLLBARS);
    CHECK(GetScrollRange(n, SB_VERT, &lo, &hi) && lo == 0 && hi == 0);
    CHECK(GetScrollPos(n, SB_VERT) == 0);
    /* SetScrollInfo with a scrollable range shows the bar (the client area shrinks), an
     * unscrollable one hides it again */
    log_clear();
    SCROLLINFO set = { sizeof set, SIF_RANGE | SIF_PAGE, 0, 99, 10, 0 };
    CHECK(SetScrollInfo(n, SB_VERT, &set, TRUE) == 0);
    CHECK((GetWindowLongW(n, GWL_STYLE) & WS_VSCROLL) && client_size(n).cx == 83);
    CHECK(log_find(n, WM_SIZE, 0) >= 0);
    CHECK(GetScrollInfo(n, SB_HORZ, &si) && si.nMax == 100);   /* both bars have state now */
    set.nPage = 100;
    SetScrollInfo(n, SB_VERT, &set, TRUE);
    CHECK(!(GetWindowLongW(n, GWL_STYLE) & WS_VSCROLL) && client_size(n).cx == 100);
    /* SIF_DISABLENOSCROLL keeps it, disabled */
    set.fMask = SIF_RANGE | SIF_PAGE | SIF_DISABLENOSCROLL; set.nPage = 10;
    SetScrollInfo(n, SB_VERT, &set, TRUE);
    set.nPage = 200;
    SetScrollInfo(n, SB_VERT, &set, TRUE);
    CHECK(GetWindowLongW(n, GWL_STYLE) & WS_VSCROLL);
    SCROLLBARINFO sbi = { sizeof sbi };
    CHECK(GetScrollBarInfo(n, OBJID_VSCROLL, &sbi) && (sbi.rgstate[0] & STATE_SYSTEM_UNAVAILABLE));
    CHECK(GetScrollInfo(n, SB_VERT, &si) && si.nPage == 100);   /* the page never exceeds the range */
    /* positions clamp to max - page + 1; SetScrollPos returns the previous position */
    set.fMask = SIF_ALL; set.nMin = 0; set.nMax = 99; set.nPage = 10; set.nPos = 500;
    CHECK(SetScrollInfo(w, SB_VERT, &set, FALSE) == 90);
    CHECK(SetScrollPos(w, SB_VERT, 5, FALSE) == 90 && GetScrollPos(w, SB_VERT) == 5);
    CHECK(SetScrollPos(w, SB_VERT, -7, FALSE) == 5 && GetScrollPos(w, SB_VERT) == 0);
    /* an inverted range is empty at its minimum (Win11 26100); SetScrollRange refuses it */
    set.fMask = SIF_RANGE; set.nMin = 10; set.nMax = 5;
    SetScrollInfo(w, SB_HORZ, &set, FALSE);
    CHECK(GetScrollRange(w, SB_HORZ, &lo, &hi) && lo == 10 && hi == 10);
    SetLastError(0xdeadbeef);
    CHECK(!SetScrollRange(w, SB_HORZ, 10, 5, FALSE) && GetLastError() == ERROR_INVALID_SCROLLBAR_RANGE);
    CHECK(!(GetWindowLongW(w, GWL_STYLE) & WS_HSCROLL));
    /* bad structures and handles (Win11 SetScrollInfo ignores cbSize, rejects unknown fMask bits) */
    SCROLLINFO bad = { 12, SIF_POS, 0, 0, 0, 3 };
    CHECK(SetScrollInfo(w, SB_VERT, &bad, FALSE) == 3 && GetScrollPos(w, SB_VERT) == 3);
    CHECK(SetScrollPos(w, SB_VERT, 0, FALSE) == 3 && GetScrollPos(w, SB_VERT) == 0);
    bad.cbSize = sizeof bad; bad.fMask = 0x8000;
    CHECK(SetScrollInfo(w, SB_VERT, &bad, FALSE) == 0 && GetScrollPos(w, SB_VERT) == 0);
    SetLastError(0xdeadbeef);
    CHECK(!GetScrollInfo(w, SB_VERT, &bad) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(SetScrollPos((HWND)0x7654, SB_VERT, 1, FALSE) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!GetScrollInfo((HWND)0x7654, SB_VERT, &si) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!SetScrollRange((HWND)0x7654, SB_VERT, 0, 1, FALSE) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    /* SB_CTL on a window that is not a scroll bar control does nothing and sets no error */
    SetLastError(0xdeadbeef);
    CHECK(SetScrollPos(w, SB_CTL, 30, TRUE) == 0 && GetLastError() == 0xdeadbeef);
    CHECK(GetScrollPos(w, SB_CTL) == 0 && GetLastError() == 0xdeadbeef);
    /* EnableScrollBar: TRUE when something changed */
    CHECK(EnableScrollBar(w, SB_VERT, ESB_DISABLE_BOTH));
    CHECK(!EnableScrollBar(w, SB_VERT, ESB_DISABLE_BOTH));
    CHECK(GetScrollBarInfo(w, OBJID_VSCROLL, &sbi) && (sbi.rgstate[1] & STATE_SYSTEM_UNAVAILABLE) && (sbi.rgstate[5] & STATE_SYSTEM_UNAVAILABLE));
    CHECK(EnableScrollBar(w, SB_VERT, ESB_ENABLE_BOTH));
    SetLastError(0xdeadbeef);
    CHECK(!EnableScrollBar(w, SB_CTL, ESB_ENABLE_BOTH) && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!EnableScrollBar((HWND)0x7654, SB_VERT, ESB_ENABLE_BOTH) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    /* ShowScrollBar changes the frame */
    CHECK(ShowScrollBar(w, SB_HORZ, TRUE) && (GetWindowLongW(w, GWL_STYLE) & WS_HSCROLL) && client_size(w).cy == 83);
    CHECK(ShowScrollBar(w, SB_BOTH, FALSE) && client_size(w).cx == 100 && client_size(w).cy == 100);
    SetLastError(0xdeadbeef);
    CHECK(!ShowScrollBar((HWND)0x7654, SB_VERT, TRUE) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    /* GetScrollBarInfo: screen rectangle, arrow size, thumb */
    ShowScrollBar(w, SB_VERT, TRUE);
    set.fMask = SIF_ALL; set.nMin = 0; set.nMax = 99; set.nPage = 50; set.nPos = 0;
    SetScrollInfo(w, SB_VERT, &set, FALSE);
    RECT wr; GetWindowRect(w, &wr);
    CHECK(GetScrollBarInfo(w, OBJID_VSCROLL, &sbi));
    CHECK(sbi.rcScrollBar.left == wr.right - 17 && sbi.rcScrollBar.right == wr.right && sbi.rcScrollBar.top == wr.top && sbi.rcScrollBar.bottom == wr.bottom);
    CHECK(sbi.dxyLineButton == 17 && sbi.xyThumbTop == 17 && sbi.xyThumbBottom == 17 + 33);   /* half of the 66 pixel shaft */
    CHECK((sbi.rgstate[2] & STATE_SYSTEM_INVISIBLE) && !(sbi.rgstate[4] & STATE_SYSTEM_INVISIBLE));   /* nothing above the thumb */
    sbi.cbSize = 8;
    SetLastError(0xdeadbeef);
    CHECK(!GetScrollBarInfo(w, OBJID_VSCROLL, &sbi) && GetLastError() == ERROR_INVALID_PARAMETER);
    sbi.cbSize = sizeof sbi;
    SetLastError(0xdeadbeef);
    CHECK(!GetScrollBarInfo(w, OBJID_CLIENT, &sbi) && GetLastError() == ERROR_INVALID_PARAMETER);   /* not a control */
    DestroyWindow(w);
    /* Bug: scroll state outlived its window, and a later window with the same handle inherited it */
    HWND first = child(0, 0, 0, 0, 50, 50, NULL);
    SetScrollRange(first, SB_VERT, 3, 7, FALSE);
    DestroyWindow(first);
    HWND again = child(0, 0, 0, 0, 50, 50, NULL);
    CHECK(LOWORD((ULONG_PTR)again) == LOWORD((ULONG_PTR)first) && again != first);   /* the slot is reused, with a new generation (as on Windows) */
    SetLastError(0xdeadbeef);
    CHECK(!GetScrollInfo(again, SB_VERT, &si) && GetLastError() == ERROR_NO_SCROLLBARS);
    DestroyWindow(again); DestroyWindow(n);
}

/* ------------------------------------------------------------------ tracking */

static HWND release_target; static DWORD release_after;
static DWORD WINAPI releaser(void *p) { (void)p; Sleep(release_after); PostMessageW(release_target, WM_LBUTTONUP, 0, 0); return 0; }

static void test_tracking(void)
{
    HWND w = child(WS_VSCROLL, 0, 0, 0, 100, 117, NULL);   /* the bar is 117 high: 17 + 83 + 17 */
    SCROLLINFO set = { sizeof set, SIF_ALL, 0, 99, 0, 0 };
    SetScrollInfo(w, SB_VERT, &set, FALSE);   /* no page: a 17 pixel thumb in an 83 pixel shaft */
    pump();
    /* the down arrow: one line, then the end */
    log_clear();
    PostMessageW(w, WM_LBUTTONUP, 0, 0);
    SendMessageW(w, WM_NCLBUTTONDOWN, HTVSCROLL, screen_lp(w, 91, 110));
    CHECK(!strcmp(scroll_codes(w, WM_VSCROLL), "18") && logv[log_find(w, WM_VSCROLL, 0)].lp == 0);
    /* the shaft below the thumb pages down, the one above pages up */
    log_clear();
    PostMessageW(w, WM_LBUTTONUP, 0, 0);
    SendMessageW(w, WM_NCLBUTTONDOWN, HTVSCROLL, screen_lp(w, 91, 80));
    CHECK(!strcmp(scroll_codes(w, WM_VSCROLL), "38"));
    SetScrollPos(w, SB_VERT, 99, FALSE);
    log_clear();
    PostMessageW(w, WM_LBUTTONUP, 0, 0);
    SendMessageW(w, WM_NCLBUTTONDOWN, HTVSCROLL, screen_lp(w, 91, 30));
    CHECK(!strcmp(scroll_codes(w, WM_VSCROLL), "28"));
    /* dragging the thumb: SB_THUMBTRACK while moving (nTrackPos follows), SB_THUMBPOSITION at the
     * release; the position itself is the application's business */
    SetScrollPos(w, SB_VERT, 0, FALSE);
    log_clear();
    PostMessageW(w, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(91 - 83, 25 + 33));   /* client coordinates: 33 of the 66 free pixels */
    PostMessageW(w, WM_LBUTTONUP, 0, MAKELPARAM(91 - 83, 25 + 33));
    SendMessageW(w, WM_NCLBUTTONDOWN, HTVSCROLL, screen_lp(w, 91, 25));
    CHECK(!strcmp(scroll_codes(w, WM_VSCROLL), "548"));
    if (strcmp(scroll_codes(w, WM_VSCROLL), "548")) printf("codes %s\n", scroll_codes(w, WM_VSCROLL));
    int i = log_find(w, WM_VSCROLL, 0);
    CHECK(i >= 0 && HIWORD(logv[i].wp) == 50 && logv[i].trackpos == 50);
    i = log_find(w, WM_VSCROLL, i + 1);
    CHECK(i >= 0 && LOWORD(logv[i].wp) == SB_THUMBPOSITION && HIWORD(logv[i].wp) == 50);
    CHECK(GetScrollPos(w, SB_VERT) == 0);
    SCROLLINFO si = { sizeof si, SIF_TRACKPOS };
    CHECK(GetScrollInfo(w, SB_VERT, &si) && si.nTrackPos == 0);   /* after tracking: the position */
    /* holding the arrow repeats */
    log_clear();
    release_target = w; release_after = 450;
    CloseHandle(CreateThread(NULL, 0, releaser, NULL, 0, NULL));
    SendMessageW(w, WM_NCLBUTTONDOWN, HTVSCROLL, screen_lp(w, 91, 5));
    CHECK(log_count(w, WM_VSCROLL, SB_LINEUP) >= 3 && log_count(w, WM_VSCROLL, SB_ENDSCROLL) == 1);
    /* a disabled bar does not track */
    EnableScrollBar(w, SB_VERT, ESB_DISABLE_BOTH);
    log_clear();
    PostMessageW(w, WM_LBUTTONUP, 0, 0);
    SendMessageW(w, WM_NCLBUTTONDOWN, HTVSCROLL, screen_lp(w, 91, 110));
    CHECK(log_find(w, WM_VSCROLL, 0) < 0);
    pump();
    DestroyWindow(w);
}

/* ------------------------------------------------------------------ the SCROLLBAR control */

static void test_control(void)
{
    HWND s = CreateWindowExW(0, L"ScrollBar", NULL, WS_CHILD | WS_VISIBLE | SBS_VERT, 200, 10, 30, 117, top, (HMENU)77, NULL, NULL);
    CHECK(s != NULL);
    int lo = -1, hi = -1;
    CHECK(GetScrollRange(s, SB_CTL, &lo, &hi) && lo == 0 && hi == 0);   /* controls start at 0..0 */
    CHECK(SendMessageW(s, SBM_SETRANGE, 0, 20) == 0);
    CHECK(SendMessageW(s, SBM_GETRANGE, (WPARAM)&lo, (LPARAM)&hi) && lo == 0 && hi == 20);
    CHECK(SendMessageW(s, SBM_SETPOS, 7, TRUE) == 0 && SendMessageW(s, SBM_GETPOS, 0, 0) == 7);
    CHECK(SetScrollPos(s, SB_CTL, 30, TRUE) == 7 && GetScrollPos(s, SB_CTL) == 20);
    SCROLLINFO si = { sizeof si, SIF_ALL };
    CHECK(SendMessageW(s, SBM_GETSCROLLINFO, 0, (LPARAM)&si) && si.nMax == 20 && si.nPos == 20);
    /* the keyboard: the parent hears WM_VSCROLL with the control in lParam */
    log_clear();
    SendMessageW(s, WM_KEYDOWN, VK_DOWN, 0);
    SendMessageW(s, WM_KEYDOWN, VK_HOME, 0);
    CHECK(!strcmp(scroll_codes(top, WM_VSCROLL), "1868"));
    CHECK(logv[log_find(top, WM_VSCROLL, 0)].lp == (LPARAM)s);
    CHECK(SendMessageW(s, WM_GETDLGCODE, 0, 0) == DLGC_WANTARROWS);
    /* a click on the up arrow */
    log_clear();
    PostMessageW(s, WM_LBUTTONUP, 0, MAKELPARAM(5, 5));
    SendMessageW(s, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(5, 5));
    CHECK(!strcmp(scroll_codes(top, WM_VSCROLL), "08"));
    /* GetScrollBarInfo on a control: OBJID_CLIENT */
    SCROLLBARINFO sbi = { sizeof sbi };
    POINT o = { 0, 0 }; ClientToScreen(s, &o);
    CHECK(GetScrollBarInfo(s, OBJID_CLIENT, &sbi) && sbi.rcScrollBar.left == o.x && sbi.rcScrollBar.bottom == o.y + 117);
    /* ESB_DISABLE_BOTH on a control disables the window */
    CHECK(EnableScrollBar(s, SB_CTL, ESB_DISABLE_BOTH) && !IsWindowEnabled(s));
    CHECK(EnableScrollBar(s, SB_CTL, ESB_ENABLE_BOTH) && IsWindowEnabled(s));
    /* aligned bars take the standard width */
    HWND a = CreateWindowExW(0, L"ScrollBar", NULL, WS_CHILD | SBS_VERT | SBS_RIGHTALIGN, 0, 0, 100, 50, top, NULL, NULL, NULL);
    RECT r; GetWindowRect(a, &r); POINT tl = { 0, 0 }; ClientToScreen(top, &tl);
    CHECK(r.right - r.left == GetSystemMetrics(SM_CXVSCROLL) + 1 && r.right - tl.x == 100);
    /* the class is a system class */
    WNDCLASSW wc;
    CHECK(GetClassInfoW(NULL, L"SCROLLBAR", &wc) && wc.lpfnWndProc != NULL);
    DestroyWindow(s); DestroyWindow(a);
}

/* ------------------------------------------------------------------ ScrollWindowEx */

static void test_scrollwindow(void)
{
    HWND w = child(0, 0, 0, 0, 100, 100, NULL);
    HDC dc = GetDC(w);
    RECT top_half = { 0, 0, 100, 50 }, bottom_half = { 0, 50, 100, 100 };
    HBRUSH red = CreateSolidBrush(RGB(255, 0, 0)), blue = CreateSolidBrush(RGB(0, 0, 255));
    FillRect(dc, &top_half, red); FillRect(dc, &bottom_half, blue);
    ReleaseDC(w, dc);
    RECT upd; HRGN rgn = CreateRectRgn(0, 0, 0, 0);
    CHECK(ScrollWindowEx(w, 0, -10, NULL, NULL, rgn, &upd, 0) == SIMPLEREGION);
    CHECK(upd.left == 0 && upd.top == 90 && upd.right == 100 && upd.bottom == 100);
    RECT box; CHECK(GetRgnBox(rgn, &box) == SIMPLEREGION && EqualRect(&box, &upd));
    CHECK(client_pixel(w, 50, 39) == RGB(255, 0, 0) && client_pixel(w, 50, 40) == RGB(0, 0, 255));   /* the edge moved up */
    /* a scroll rectangle and a clip rectangle */
    RECT sr = { 10, 10, 50, 50 }, clip = { 0, 0, 40, 100 };
    CHECK(ScrollWindowEx(w, 5, 0, &sr, &clip, NULL, &upd, 0) == SIMPLEREGION && upd.left == 10 && upd.right == 15 && upd.top == 10 && upd.bottom == 50);
    /* scrolling everything out leaves the whole area to update */
    CHECK(ScrollWindowEx(w, 0, 200, NULL, NULL, NULL, &upd, 0) == SIMPLEREGION && upd.top == 0 && upd.bottom == 100);
    /* SW_SCROLLCHILDREN moves the children */
    HWND k = child(0, 0, 20, 30, 10, 10, w);
    CHECK(ScrollWindowEx(w, 4, -6, NULL, NULL, NULL, NULL, SW_SCROLLCHILDREN) != ERROR);
    RECT kr; GetWindowRect(k, &kr); POINT o = { 0, 0 }; ClientToScreen(w, &o);
    CHECK(kr.left - o.x == 24 && kr.top - o.y == 24);
    CHECK(ScrollWindow(w, 1, 1, NULL, NULL));
    SetLastError(0xdeadbeef);
    CHECK(ScrollWindowEx((HWND)0x7654, 0, 1, NULL, NULL, NULL, NULL, 0) == ERROR && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    /* ScrollDC: the same on a device context */
    BITMAPINFO bi = { { sizeof bi.bmiHeader, 50, -50, 1, 32, BI_RGB } };
    void *bits; HBITMAP bmp = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    HDC mem = CreateCompatibleDC(NULL); SelectObject(mem, bmp);
    RECT th = { 0, 0, 50, 25 }, bh = { 0, 25, 50, 50 };
    FillRect(mem, &th, red); FillRect(mem, &bh, blue);
    CHECK(ScrollDC(mem, 0, -10, NULL, NULL, rgn, &upd) && upd.left == 0 && upd.top == 40 && upd.right == 50 && upd.bottom == 50);
    CHECK(GetRgnBox(rgn, &box) == SIMPLEREGION && EqualRect(&box, &upd));
    CHECK(GetPixel(mem, 25, 14) == RGB(255, 0, 0) && GetPixel(mem, 25, 15) == RGB(0, 0, 255));
    RECT sc = { 0, 0, 20, 50 }, cl2 = { 0, 0, 50, 30 };
    CHECK(ScrollDC(mem, 5, 0, &sc, &cl2, NULL, &upd) && upd.left == 0 && upd.right == 5 && upd.top == 0 && upd.bottom == 30);
    SetLastError(0xdeadbeef);
    CHECK(!ScrollDC(NULL, 0, 1, NULL, NULL, NULL, &upd) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!ScrollDC((HDC)0x7654, 0, 1, NULL, NULL, NULL, &upd));
    DeleteDC(mem); DeleteObject(bmp);
    DeleteObject(rgn); DeleteObject(red); DeleteObject(blue);
    DestroyWindow(w);
}

/* ------------------------------------------------------------------ DrawFrameControl */

static void test_frame_control(void)
{
    BITMAPINFO bi = { { sizeof bi.bmiHeader, 17, -17, 1, 32, BI_RGB } };
    void *bits; HBITMAP bmp = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    HDC dc = CreateCompatibleDC(NULL); SelectObject(dc, bmp);
    RECT r = { 0, 0, 17, 17 };
    CHECK(DrawFrameControl(dc, &r, DFC_SCROLL, DFCS_SCROLLDOWN));
    CHECK(GetPixel(dc, 8, 8) == GetSysColor(COLOR_BTNTEXT));        /* the arrow */
    CHECK(GetPixel(dc, 8, 12) == GetSysColor(COLOR_BTNFACE));       /* below its tip */
    CHECK(GetPixel(dc, 1, 1) == GetSysColor(COLOR_BTNHIGHLIGHT));   /* raised */
    CHECK(GetPixel(dc, 16, 16) == GetSysColor(COLOR_3DDKSHADOW));
    CHECK(DrawFrameControl(dc, &r, DFC_SCROLL, DFCS_SCROLLLEFT | DFCS_INACTIVE));
    CHECK(GetPixel(dc, 8, 8) == GetSysColor(COLOR_BTNSHADOW));
    CHECK(DrawFrameControl(dc, &r, DFC_SCROLL, DFCS_SCROLLUP | DFCS_PUSHED | DFCS_FLAT));
    CHECK(GetPixel(dc, 0, 0) == GetSysColor(COLOR_BTNSHADOW) && GetPixel(dc, 9, 9) == GetSysColor(COLOR_BTNTEXT));   /* pressed: moved by one */
    CHECK(DrawFrameControl(dc, &r, DFC_MENU, DFCS_MENUARROW));
    CHECK(GetPixel(dc, 0, 0) == RGB(255, 255, 255) && GetPixel(dc, 8, 8) == RGB(0, 0, 0));
    CHECK(DrawFrameControl(dc, &r, DFC_MENU, DFCS_MENUCHECK));
    CHECK(GetPixel(dc, 0, 0) == RGB(255, 255, 255) && GetPixel(dc, 7, 10) == RGB(0, 0, 0));
    CHECK(!DrawFrameControl(dc, &r, 0, 0));
    RAISES(DrawFrameControl(dc, NULL, DFC_SCROLL, 0));   /* Windows 11 26100, both arches (run 5) */
    DeleteDC(dc); DeleteObject(bmp);
}

/* ------------------------------------------------------------------ menus */

static HMENU file_menu, edit_menu, more_menu, bar_menu;
static void build_bar(void)
{
    file_menu = CreatePopupMenu();
    AppendMenuW(file_menu, MF_STRING, 101, L"&Open\tCtrl+O");
    AppendMenuW(file_menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(file_menu, MF_STRING, 102, L"E&xit");
    more_menu = CreatePopupMenu();
    AppendMenuW(more_menu, MF_STRING, 301, L"&Deep");
    edit_menu = CreatePopupMenu();
    AppendMenuW(edit_menu, MF_STRING | MF_GRAYED, 201, L"&Copy");
    AppendMenuW(edit_menu, MF_STRING, 202, L"&Paste");
    AppendMenuW(edit_menu, MF_POPUP, (UINT_PTR)more_menu, L"&More");
    bar_menu = CreateMenu();
    AppendMenuW(bar_menu, MF_POPUP, (UINT_PTR)file_menu, L"&File");
    AppendMenuW(bar_menu, MF_POPUP, (UINT_PTR)edit_menu, L"&Edit");
    AppendMenuW(bar_menu, MF_STRING | MF_RIGHTJUSTIFY, 401, L"&Help");
}
static int command_id(void) { int i = log_find(top, WM_COMMAND, 0); return i < 0 ? -1 : (int)LOWORD(logv[i].wp); }
static int count_msg(HWND h, UINT m, WPARAM wp) { int n = 0; for (int i = 0; i < nlog; i++) if (logv[i].msg == m && logv[i].hwnd == h && logv[i].wp == wp) n++; return n; }
static void post_key(UINT msg, WPARAM vk, LPARAM lp) { PostMessageW(top, msg, vk, lp); }
static COLORREF top_pixel_at(int sx, int sy) { RECT wr; GetWindowRect(top, &wr); return window_pixel(top, sx - wr.left, sy - wr.top); }

static void test_menu_bar(void)
{
    build_bar();
    SIZE before = client_size(top);
    log_clear();
    CHECK(SetMenu(top, bar_menu));
    SIZE after = client_size(top);
    CHECK(after.cx == before.cx && after.cy == before.cy - GetSystemMetrics(SM_CYMENU));
    CHECK(log_find(top, WM_SIZE, 0) >= 0);
    UpdateWindow(top);
    /* geometry: the bar sits right above the client area, the right-justified item at its end */
    POINT co = { 0, 0 }; ClientToScreen(top, &co);
    RECT r0, r1, r2, rx;
    CHECK(GetMenuItemRect(top, bar_menu, 0, &r0) && r0.bottom == co.y - 1 && r0.top == co.y - 20 && r0.left == co.x);
    CHECK(GetMenuItemRect(top, bar_menu, 1, &r1) && r1.left == r0.right);
    CHECK(GetMenuItemRect(top, bar_menu, 2, &r2) && r2.right == co.x + after.cx);
    CHECK(!GetMenuItemRect(top, bar_menu, 3, &rx));
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuItemRect(top, (HMENU)0x7654, 0, &rx) && GetLastError() == ERROR_INVALID_MENU_HANDLE);
    POINT p = { (r1.left + r1.right) / 2, (r1.top + r1.bottom) / 2 };
    CHECK(MenuItemFromPoint(top, bar_menu, p) == 1);
    p.y = co.y + 30;
    CHECK(MenuItemFromPoint(top, bar_menu, p) == -1);
    MENUBARINFO mbi = { sizeof mbi };
    CHECK(GetMenuBarInfo(top, OBJID_MENU, 0, &mbi) && mbi.hMenu == bar_menu && mbi.rcBar.top == r0.top && mbi.rcBar.bottom == r0.bottom && !mbi.fBarFocused);
    CHECK(GetMenuBarInfo(top, OBJID_MENU, 2, &mbi) && EqualRect(&mbi.rcBar, &r1));
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuBarInfo(top, OBJID_MENU, 9, &mbi));
    MENUBARINFO small = { 8 };
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuBarInfo(top, OBJID_MENU, 0, &small) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* drawing: the bar's colour, a highlighted item */
    CHECK(top_pixel_at(r2.left - 5, r0.top + 2) == GetSysColor(COLOR_MENU));
    CHECK(HiliteMenuItem(top, bar_menu, 0, MF_BYPOSITION | MF_HILITE));
    CHECK(GetMenuState(bar_menu, 0, MF_BYPOSITION) & MF_HILITE);
    UpdateWindow(top);
    CHECK(top_pixel_at(r0.left + 1, r0.top + 1) == GetSysColor(COLOR_HIGHLIGHT));
    CHECK(HiliteMenuItem(top, bar_menu, 0, MF_BYPOSITION | MF_UNHILITE) && !(GetMenuState(bar_menu, 0, MF_BYPOSITION) & MF_HILITE));
    SetLastError(0xdeadbeef);
    CHECK(!HiliteMenuItem(top, (HMENU)0x7654, 0, MF_BYPOSITION) && GetLastError() == ERROR_INVALID_MENU_HANDLE);
    CHECK(HiliteMenuItem(top, bar_menu, 7, MF_BYPOSITION));
    UpdateWindow(top);

    /* the mouse: a click on File opens it, a click on Open chooses it */
    pump(); log_clear();
    click_at((r0.left + r0.right) / 2, (r0.top + r0.bottom) / 2);
    click_at(r0.left + 10, r0.bottom + 3 + 6);   /* the popup opens below the item: its first item */
    pump();
    int i = log_find(top, WM_NCLBUTTONDOWN, 0);
    CHECK(i >= 0 && logv[i].wp == HTMENU);
    i = log_find(top, WM_ENTERMENULOOP, 0); CHECK(i >= 0 && logv[i].wp == FALSE);
    i = log_find(top, WM_INITMENU, 0); CHECK(i >= 0 && logv[i].wp == (WPARAM)bar_menu);
    i = log_find(top, WM_INITMENUPOPUP, 0); CHECK(i >= 0 && logv[i].wp == (WPARAM)file_menu && logv[i].lp == MAKELPARAM(0, FALSE));
    i = log_find(top, WM_MENUSELECT, 0); CHECK(i >= 0 && logv[i].lp == (LPARAM)bar_menu && LOWORD(logv[i].wp) == 0 && (HIWORD(logv[i].wp) & MF_POPUP));
    i = log_find(top, WM_UNINITMENUPOPUP, 0); CHECK(i >= 0 && logv[i].wp == (WPARAM)file_menu);
    CHECK(log_find(top, WM_EXITMENULOOP, 0) >= 0);
    CHECK(command_id() == 101);
    CHECK(log_find(top, WM_COMMAND, 0) > log_find(top, WM_EXITMENULOOP, 0));   /* posted: it comes after the menu closed */
    CHECK(GetCapture() == NULL && FindWindowW(L"#32768", NULL) == NULL);

    /* the keyboard: Alt alone selects the bar, Right moves to Edit, Down opens it, Down, Enter */
    log_clear();
    post_key(WM_SYSKEYDOWN, VK_MENU, 1 << 29);
    post_key(WM_SYSKEYUP, VK_MENU, (1 << 29) | (1u << 30) | (1u << 31));
    post_key(WM_KEYDOWN, VK_RIGHT, 0);
    post_key(WM_KEYDOWN, VK_DOWN, 0);   /* opens Edit, its first item (Copy, greyed) selected */
    post_key(WM_KEYDOWN, VK_DOWN, 0);
    post_key(WM_KEYDOWN, VK_RETURN, 0);
    pump();
    i = log_find(top, WM_SYSCOMMAND, 0); CHECK(i >= 0 && logv[i].wp == SC_KEYMENU && logv[i].lp == 0);
    CHECK(command_id() == 202);
    i = log_find(top, WM_INITMENUPOPUP, 0); CHECK(i >= 0 && logv[i].wp == (WPARAM)edit_menu && LOWORD(logv[i].lp) == 1);
    /* choosing a greyed item ends the menu without a command (Wine user32 menu.c menu_tests: Alt, M, then D for
     * "&Disabled" leaves no menu) */
    log_clear();
    post_key(WM_SYSKEYDOWN, VK_MENU, 1 << 29);
    post_key(WM_SYSKEYUP, VK_MENU, (1 << 29) | (1u << 30) | (1u << 31));
    post_key(WM_KEYDOWN, VK_RIGHT, 0);
    post_key(WM_KEYDOWN, VK_DOWN, 0);   /* Copy, greyed */
    post_key(WM_KEYDOWN, VK_RETURN, 0);
    pump();
    CHECK(command_id() == -1 && log_find(top, WM_EXITMENULOOP, 0) >= 0 && FindWindowW(L"#32768", NULL) == NULL);
    /* Alt+letter opens that menu; a letter in it opens a submenu (selecting its first item), Enter chooses */
    log_clear();
    post_key(WM_SYSCHAR, 'e', 1 << 29);
    post_key(WM_CHAR, 'm', 0);
    post_key(WM_KEYDOWN, VK_RETURN, 0);
    pump();
    CHECK(command_id() == 301);
    i = log_find(top, WM_INITMENUPOPUP, 0); i = log_find(top, WM_INITMENUPOPUP, i + 1);
    CHECK(i >= 0 && logv[i].wp == (WPARAM)more_menu && LOWORD(logv[i].lp) == 2);
    CHECK(count_msg(top, WM_UNINITMENUPOPUP, (WPARAM)more_menu) == 1);
    /* F10, Down opens File, Escape closes the popup, Escape the bar */
    log_clear();
    post_key(WM_SYSKEYDOWN, VK_F10, 0);
    post_key(WM_SYSKEYUP, VK_F10, 0);
    post_key(WM_KEYDOWN, VK_DOWN, 0);
    post_key(WM_KEYDOWN, VK_ESCAPE, 0);
    post_key(WM_KEYDOWN, VK_ESCAPE, 0);
    pump();
    CHECK(command_id() == -1 && log_find(top, WM_INITMENUPOPUP, 0) >= 0 && log_find(top, WM_EXITMENULOOP, 0) >= 0);
    /* a letter no item has: WM_MENUCHAR decides (here: execute item 1 of the popup) */
    log_clear();
    menuchar_result = MAKELRESULT(1, MNC_EXECUTE);
    post_key(WM_SYSCHAR, 'e', 1 << 29);
    post_key(WM_CHAR, 'z', 0);
    pump();
    i = log_find(top, WM_MENUCHAR, 0);
    CHECK(i >= 0 && LOWORD(logv[i].wp) == 'z' && HIWORD(logv[i].wp) == MF_POPUP && logv[i].lp == (LPARAM)edit_menu);
    CHECK(command_id() == 202);
    menuchar_result = 0;
    /* a press outside the menus closes them without a command */
    log_clear();
    post_key(WM_SYSCHAR, 'f', 1 << 29);
    SetCursorPos(co.x + after.cx - 5, co.y + after.cy - 5);
    PostMessageW(top, WM_LBUTTONDOWN, MK_LBUTTON, 0);
    pump();
    CHECK(log_find(top, WM_INITMENUPOPUP, 0) >= 0 && command_id() == -1 && FindWindowW(L"#32768", NULL) == NULL);
    /* Alt+letter without a match does nothing */
    log_clear();
    post_key(WM_SYSCHAR, 'q', 1 << 29);
    pump();
    CHECK(log_find(top, WM_ENTERMENULOOP, 0) < 0);
    /* a window without a menu bar ignores the menu keys */
    SetMenu(top, NULL);
    CHECK(client_size(top).cy == before.cy);
    HWND plain = child(0, 0, 0, 0, 20, 20, NULL);
    log_clear();
    PostMessageW(plain, WM_SYSKEYDOWN, VK_MENU, 1 << 29);
    PostMessageW(plain, WM_SYSKEYUP, VK_MENU, (1 << 29) | (1u << 30) | (1u << 31));
    pump();
    CHECK(log_find(NULL, WM_ENTERMENULOOP, 0) < 0);
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuBarInfo(top, OBJID_MENU, 0, &mbi));   /* no menu now */
    DestroyWindow(plain);
}

static HANDLE wd_done;
static DWORD WINAPI escape_later(void *arg)
{
    (void)arg;
    if (WaitForSingleObject(wd_done, 3000) == WAIT_TIMEOUT) post_key(WM_KEYDOWN, VK_ESCAPE, 0);
    return 0;
}

static void test_popup(void)
{
    if (!wd_done) wd_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    HMENU pm = CreatePopupMenu();
    AppendMenuW(pm, MF_STRING, 11, L"&First");
    AppendMenuW(pm, MF_STRING | MF_CHECKED, 12, L"&Second");
    AppendMenuW(pm, MF_SEPARATOR, 0, NULL);
    AppendMenuW(pm, MF_POPUP, (UINT_PTR)more_menu, L"S&ub");
    AppendMenuW(pm, MF_OWNERDRAW, 14, (LPCWSTR)0x5150);
    POINT co = { 0, 0 }; ClientToScreen(top, &co);
    /* failures */
    SetLastError(0xdeadbeef);
    CHECK(!TrackPopupMenu((HMENU)0x7654, 0, co.x, co.y, 0, top, NULL) && GetLastError() == ERROR_INVALID_MENU_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!TrackPopupMenu(pm, 0, co.x, co.y, 0, (HWND)0x7654, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    TPMPARAMS tp = { 4 };
    SetLastError(0xdeadbeef);
    CHECK(!TrackPopupMenuEx(pm, 0, co.x, co.y, top, &tp) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* TPM_RETURNCMD: Down, Down, Enter chooses the second item; nothing is posted */
    pump(); log_clear();
    post_key(WM_KEYDOWN, VK_DOWN, 0); post_key(WM_KEYDOWN, VK_DOWN, 0); post_key(WM_KEYDOWN, VK_RETURN, 0);
    CHECK(TrackPopupMenu(pm, TPM_RETURNCMD, co.x + 20, co.y + 10, 0, top, NULL) == 12);
    CHECK(GetUpdateRect(top, NULL, FALSE));   /* the window under the popup repaints */
    pump();
    CHECK(command_id() == -1);
    int i = log_find(top, WM_ENTERMENULOOP, 0); CHECK(i >= 0 && logv[i].wp == TRUE);
    i = log_find(top, WM_INITMENU, 0); CHECK(i >= 0 && logv[i].wp == (WPARAM)pm);
    i = log_find(top, WM_INITMENUPOPUP, 0); CHECK(i >= 0 && logv[i].wp == (WPARAM)pm);
    i = log_find(top, WM_MEASUREITEM, 0); CHECK(i >= 0 && logv[i].wp == 14 && logv[i].lp == 0x5150);   /* the owner-drawn item */
    i = log_find(top, WM_DRAWITEM, 0); CHECK(i >= 0 && logv[i].wp == 14 && logv[i].lp == (LPARAM)pm);
    i = log_find(top, WM_MENUSELECT, 0); CHECK(i >= 0 && LOWORD(logv[i].wp) == 11 && (HIWORD(logv[i].wp) & MF_HILITE) && logv[i].lp == (LPARAM)pm);
    /* where it was: the point is its top-left corner, the selected item is drawn highlighted
     * (the popup is drawn into the owner's surface) */
    CHECK(sel_rect.left == co.x + 20 + 3 && sel_rect.top > co.y + 10 + 3);   /* the second item */
    CHECK(sel_pixel == GetSysColor(COLOR_HIGHLIGHT));
    CHECK(FindWindowW(L"#32768", NULL) == NULL);   /* gone afterwards */
    pump();
    /* without TPM_RETURNCMD the command is posted */
    log_clear();
    post_key(WM_KEYDOWN, VK_DOWN, 0); post_key(WM_KEYDOWN, VK_RETURN, 0);
    CHECK(TrackPopupMenu(pm, 0, co.x + 20, co.y + 10, 0, top, NULL) == TRUE);
    pump();
    CHECK(command_id() == 11);
    /* Escape cancels */
    post_key(WM_KEYDOWN, VK_ESCAPE, 0);
    CHECK(TrackPopupMenu(pm, TPM_RETURNCMD, co.x + 20, co.y + 10, 0, top, NULL) == 0);
    /* a mnemonic: the key's WM_CHAR, made by TranslateMessage in the menu loop, chooses "&First"
     * (bug: the loop did not translate, so no character came and the menu stayed open) */
    post_key(WM_KEYDOWN, 'F', 0);
    /* a watchdog ends the menu should the mnemonic be missed: an Escape posted with the key would
     * come first (posted messages are FIFO, the WM_CHAR is posted during the loop, after it) */
    HANDLE wd = CreateThread(NULL, 0, escape_later, NULL, 0, NULL);
    CHECK(TrackPopupMenu(pm, TPM_RETURNCMD, co.x + 20, co.y + 10, 0, top, NULL) == 11);
    SetEvent(wd_done); WaitForSingleObject(wd, INFINITE); CloseHandle(wd);
    pump();
    /* TPM_NONOTIFY: no notifications */
    log_clear();
    post_key(WM_KEYDOWN, VK_DOWN, 0); post_key(WM_KEYDOWN, VK_ESCAPE, 0);
    TrackPopupMenu(pm, TPM_RETURNCMD | TPM_NONOTIFY, co.x + 20, co.y + 10, 0, top, NULL);
    CHECK(log_find(top, WM_INITMENUPOPUP, 0) < 0 && log_find(top, WM_ENTERMENULOOP, 0) < 0 && log_find(top, WM_MENUSELECT, 0) < 0);
    /* a submenu: Right opens it with its first item, Left closes it, Enter chooses in it */
    log_clear();
    post_key(WM_KEYDOWN, VK_UP, 0);     /* from nothing: the last item... */
    post_key(WM_KEYDOWN, VK_UP, 0);     /* ...then Sub (the separator is skipped later) */
    post_key(WM_KEYDOWN, VK_RIGHT, 0);
    post_key(WM_KEYDOWN, VK_LEFT, 0);
    post_key(WM_KEYDOWN, VK_RIGHT, 0);
    post_key(WM_KEYDOWN, VK_RETURN, 0);
    CHECK(TrackPopupMenu(pm, TPM_RETURNCMD, co.x + 20, co.y + 10, 0, top, NULL) == 301);
    CHECK(count_msg(top, WM_UNINITMENUPOPUP, (WPARAM)more_menu) == 2);
    /* the mouse: hovering selects (MF_MOUSESELECT) */
    log_clear();
    SetCursorPos(co.x + 30, co.y + 13 + 6); PostMessageW(top, WM_MOUSEMOVE, 0, 0);   /* over First */
    post_key(WM_KEYDOWN, VK_ESCAPE, 0);
    CHECK(TrackPopupMenu(pm, TPM_RETURNCMD, co.x + 20, co.y + 10, 0, top, NULL) == 0);
    i = log_find(top, WM_MENUSELECT, 0); CHECK(i >= 0 && LOWORD(logv[i].wp) == 11 && (HIWORD(logv[i].wp) & MF_MOUSESELECT));
    /* a press and release on an item chooses it */
    SetCursorPos(co.x + 30, co.y + 13 + 6);
    PostMessageW(top, WM_LBUTTONDOWN, MK_LBUTTON, 0); PostMessageW(top, WM_LBUTTONUP, 0, 0);
    CHECK(TrackPopupMenu(pm, TPM_RETURNCMD, co.x + 20, co.y + 10, 0, top, NULL) == 11);
    /* a press outside the menu closes it */
    SetCursorPos(co.x + 380, co.y + 200); PostMessageW(top, WM_LBUTTONDOWN, MK_LBUTTON, 0);
    CHECK(TrackPopupMenu(pm, TPM_RETURNCMD, co.x + 20, co.y + 10, 0, top, NULL) == 0);
    /* near the window's right and bottom edges the menu opens to the left of and above the point */
    SIZE cs = client_size(top);
    post_key(WM_KEYDOWN, VK_DOWN, 0); post_key(WM_KEYDOWN, VK_ESCAPE, 0);
    TrackPopupMenu(pm, TPM_RETURNCMD, co.x + cs.cx - 5, co.y + cs.cy - 5, 0, top, NULL);
    if (!xdg_popups()) CHECK(sel_rect.right <= co.x + cs.cx - 5 && sel_rect.bottom < co.y + cs.cy - 5);
    /* as an xdg_popup it is not kept inside the owner; the compositor keeps it on screen (it may slide or flip it
     * where the window happens to be), so the screenshot check in run_tests.sh verifies that it leaves the owner */
    /* TPM_RIGHTALIGN | TPM_BOTTOMALIGN put the point at the bottom-right corner */
    post_key(WM_KEYDOWN, VK_DOWN, 0); post_key(WM_KEYDOWN, VK_ESCAPE, 0);
    TrackPopupMenu(pm, TPM_RETURNCMD | TPM_RIGHTALIGN | TPM_BOTTOMALIGN, co.x + 300, co.y + 200, 0, top, NULL);
    CHECK(sel_rect.right + 3 == co.x + 300 && sel_rect.bottom < co.y + 200);
    /* EndMenu from inside the loop */
    log_clear();
    end_on_select = 1;
    post_key(WM_KEYDOWN, VK_DOWN, 0);
    CHECK(TrackPopupMenu(pm, TPM_RETURNCMD, co.x + 20, co.y + 10, 0, top, NULL) == 0);
    end_on_select = 0;
    CHECK(log_find(top, WM_EXITMENULOOP, 0) >= 0);
    CHECK(EndMenu());   /* no menu: nothing to do */
    /* one menu at a time per thread */
    nested_result = -2;
    post_key(WM_KEYDOWN, VK_ESCAPE, 0);
    TrackPopupMenu(pm, TPM_RETURNCMD, co.x + 20, co.y + 10, 0, top, NULL);
    CHECK(nested_result == FALSE && nested_error == ERROR_POPUP_ALREADY_ACTIVE);
    nested_result = -1;
    /* MNS_NOTIFYBYPOS: WM_MENUCOMMAND with the position and the menu */
    MENUINFO mi = { sizeof mi, MIM_STYLE, MNS_NOTIFYBYPOS };
    CHECK(SetMenuInfo(pm, &mi));
    log_clear();
    post_key(WM_KEYDOWN, VK_DOWN, 0); post_key(WM_KEYDOWN, VK_DOWN, 0); post_key(WM_KEYDOWN, VK_RETURN, 0);
    CHECK(TrackPopupMenu(pm, 0, co.x + 20, co.y + 10, 0, top, NULL));
    pump();
    i = log_find(top, WM_MENUCOMMAND, 0);
    CHECK(i >= 0 && logv[i].wp == 1 && logv[i].lp == (LPARAM)pm && command_id() == -1);
    RemoveMenu(pm, 3, MF_BYPOSITION);   /* the submenu belongs to the edit menu */
    DestroyMenu(pm);
}

/* DefWindowProc asks for context menus: right button up, the menu key, Shift+F10; children pass it on */
static void test_contextmenu(void)
{
    HWND c = child(0, 0, 40, 30, 50, 50, NULL);
    POINT o = { 0, 0 }; ClientToScreen(c, &o);
    log_clear();
    SendMessageW(c, WM_RBUTTONUP, 0, MAKELPARAM(3, 4));
    int i = log_find(c, WM_CONTEXTMENU, 0);
    CHECK(i >= 0 && logv[i].wp == (WPARAM)c && logv[i].lp == MAKELPARAM(o.x + 3, o.y + 4));
    i = log_find(top, WM_CONTEXTMENU, 0);
    CHECK(i >= 0 && logv[i].wp == (WPARAM)c && logv[i].lp == MAKELPARAM(o.x + 3, o.y + 4));   /* the parent hears it too */
    log_clear();
    /* the menu key posts it, Shift+F10 sends it when F10 goes down (Windows 11 26100: user32:msg WmVkAppsSeq, WmShiftF10Seq) */
    SendMessageW(c, WM_KEYUP, VK_APPS, 0);
    CHECK(log_find(c, WM_CONTEXTMENU, 0) < 0);
    pump();
    i = log_find(c, WM_CONTEXTMENU, 0); CHECK(i >= 0 && logv[i].lp == -1);
    BYTE ks[256]; GetKeyboardState(ks); BYTE saved = ks[VK_SHIFT]; ks[VK_SHIFT] = 0x80; SetKeyboardState(ks);
    log_clear();
    SendMessageW(c, WM_SYSKEYDOWN, VK_F10, 0);
    i = log_find(c, WM_CONTEXTMENU, 0); CHECK(i >= 0 && logv[i].lp == -1);
    ks[VK_SHIFT] = saved; SetKeyboardState(ks);
    /* a child that handles it keeps it */
    SetPropW(c, L"eat", (HANDLE)1);
    log_clear();
    SendMessageW(c, WM_RBUTTONUP, 0, MAKELPARAM(3, 4));
    CHECK(log_find(c, WM_CONTEXTMENU, 0) >= 0 && log_find(top, WM_CONTEXTMENU, 0) < 0);
    log_clear();
    SendMessageW(c, WM_KEYUP, 'A', 0);   /* other keys ask for nothing */
    CHECK(log_find(c, WM_CONTEXTMENU, 0) < 0);
    DestroyWindow(c);
}

/* the smaller menu functions */
static void test_menu_api(void)
{
    CHECK(GetMenuCheckMarkDimensions() == MAKELONG(GetSystemMetrics(SM_CXMENUCHECK), GetSystemMetrics(SM_CYMENUCHECK)));
    HMENU m = CreatePopupMenu();
    AppendMenuA(m, MF_STRING, 5, "&Alpha");
    CHECK(SetMenuContextHelpId(m, 77) && GetMenuContextHelpId(m) == 77);
    SetLastError(0xdeadbeef);
    CHECK(!SetMenuContextHelpId((HMENU)0x7654, 1) && GetLastError() == ERROR_INVALID_MENU_HANDLE);
    CHECK(GetMenuContextHelpId((HMENU)0x7654) == 0);
    char buf[16];
    CHECK(GetMenuStringA(m, 5, buf, sizeof buf, MF_BYCOMMAND) == 6 && !strcmp(buf, "&Alpha"));
    CHECK(GetMenuStringA(m, 0, buf, 4, MF_BYPOSITION) == 3 && !strcmp(buf, "&Al"));
    CHECK(GetMenuStringA(m, 0, NULL, 0, MF_BYPOSITION) == 6);
    CHECK(GetMenuStringA(m, 9, buf, sizeof buf, MF_BYCOMMAND) == 0);
    CHECK(ModifyMenuA(m, 5, MF_BYCOMMAND | MF_STRING, 6, "Beta"));
    CHECK(GetMenuItemID(m, 0) == 6 && GetMenuStringA(m, 6, buf, sizeof buf, MF_BYCOMMAND) == 4 && !strcmp(buf, "Beta"));
    SetLastError(0xdeadbeef);
    CHECK(!ModifyMenuA(m, 99, MF_BYCOMMAND, 1, "x") && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND);
    HBITMAP a = CreateBitmap(8, 8, 1, 32, NULL), b = CreateBitmap(8, 8, 1, 32, NULL);
    CHECK(SetMenuItemBitmaps(m, 0, MF_BYPOSITION, a, b));
    MENUITEMINFOW ii = { sizeof ii, MIIM_CHECKMARKS };
    CHECK(GetMenuItemInfoW(m, 0, TRUE, &ii) && ii.hbmpUnchecked == a && ii.hbmpChecked == b);
    SetLastError(0xdeadbeef);
    CHECK(!SetMenuItemBitmaps(m, 3, MF_BYPOSITION, a, b) && GetLastError() == ERROR_MENU_ITEM_NOT_FOUND);
    /* LoadMenuIndirectA takes the same (Unicode) template */
    static const WORD tpl[] = { 0, 0, MF_END, 9, 'Z', 0 };
    HMENU t = LoadMenuIndirectA(tpl);
    CHECK(t && GetMenuItemCount(t) == 1 && GetMenuItemID(t, 0) == 9);
    DestroyMenu(t); DestroyMenu(m); DeleteObject(a); DeleteObject(b);
    /* Bug: ShowWindow(SW_SHOWNA) and SW_SHOWNOACTIVATE activated (and focused) the window */
    HWND act = GetActiveWindow(), foc = GetFocus();
    HWND pop = CreateWindowExW(0, L"NcTest", L"popup", WS_POPUP, 0, 0, 30, 30, top, NULL, NULL, NULL);
    ShowWindow(pop, SW_SHOWNA);
    CHECK(GetActiveWindow() == act && GetFocus() == foc && IsWindowVisible(pop));
    ShowWindow(pop, SW_HIDE);
    ShowWindow(pop, SW_SHOWNOACTIVATE);
    CHECK(GetActiveWindow() == act && GetFocus() == foc);
    DestroyWindow(pop);
}

/* the metrics the frame is built from */
static void test_metrics(void)
{
    CHECK(GetSystemMetrics(SM_CXVSCROLL) == 17 && GetSystemMetrics(SM_CYHSCROLL) == 17);
    CHECK(GetSystemMetrics(SM_CYVSCROLL) == 17 && GetSystemMetrics(SM_CXHSCROLL) == 17);   /* arrow buttons */
    CHECK(GetSystemMetrics(SM_CYVTHUMB) == 17 && GetSystemMetrics(SM_CXHTHUMB) == 17);
    CHECK(GetSystemMetrics(SM_CXEDGE) == 2 && GetSystemMetrics(SM_CYEDGE) == 2);
    /* Win11 26100 (Wine user32:sysparams): SM_CXMENUCHECK is derived from lfMenuFont metrics ((tmHeight + tmExternalLeading - 1) | 1) */
    NONCLIENTMETRICSW ncm = { sizeof ncm };
    int want_chk = 15;
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0)) {
        HDC dc = GetDC(NULL);
        HFONT hf = CreateFontIndirectW(&ncm.lfMenuFont);
        if (dc && hf) {
            HGDIOBJ old = SelectObject(dc, hf);
            TEXTMETRICW tm = { 0 };
            if (GetTextMetricsW(dc, &tm) && tm.tmHeight > 0)
                want_chk = ((tm.tmHeight + tm.tmExternalLeading - 1) | 1);
            SelectObject(dc, old);
        }
        if (hf) DeleteObject(hf);
        if (dc) ReleaseDC(NULL, dc);
    }
    CHECK(GetSystemMetrics(SM_CYMENU) == 20 && GetSystemMetrics(SM_CXMENUCHECK) == want_chk && GetSystemMetrics(SM_CYMENUSIZE) == 19);
    CHECK(GetSystemMetrics(-5) == 0 && GetSystemMetrics(100000) == 0);   /* unknown indices */
}

/* ------------------------------------------------------------------ WM_SETCURSOR, WM_MOUSEACTIVATE, WM_PARENTNOTIFY, double clicks */

static LRESULT CALLBACK mouse_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_SETCURSOR: case WM_MOUSEACTIVATE: case WM_PARENTNOTIFY: case WM_LBUTTONDOWN: case WM_LBUTTONDBLCLK: case WM_MOUSEMOVE:
    case WM_NCLBUTTONDOWN: case WM_NCLBUTTONDBLCLK: case WM_ACTIVATE: case WM_RBUTTONDOWN:
        log_add(h, m, w, l);
        if (m == WM_MOUSEACTIVATE && GetPropW(h, L"ma")) return (LRESULT)GetPropW(h, L"ma");
        if (m == WM_SETCURSOR && GetPropW(h, L"eatcursor")) return TRUE;
        break;
    case WM_NCHITTEST:
        if (GetPropW(h, L"nowhere")) return HTNOWHERE;
        break;
    }
    return DefWindowProcW(h, m, w, l);
}
static int log_index(HWND h, UINT m) { return log_find(h, m, 0); }
/* the WM_SETCURSOR h got for the mouse message `mouse` (SetCursorPos's WM_MOUSEMOVE brings one first) */
static int setcursor_for(HWND h, UINT mouse) { for (int i = 0; i < nlog; i++) if (logv[i].msg == WM_SETCURSOR && logv[i].hwnd == h && HIWORD(logv[i].lp) == mouse) return i; return -1; }
static void move_to(int x, int y) { SetCursorPos(x, y); INPUT in = { INPUT_MOUSE }; in.mi.dwFlags = MOUSEEVENTF_MOVE; SendInput(1, &in, sizeof in); }

static void test_mouse_messages(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = mouse_proc; wc.lpszClassName = L"MouseTest"; wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1); wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    RegisterClassW(&wc);
    wc.lpszClassName = L"MouseTestDbl"; wc.style = CS_DBLCLKS;
    RegisterClassW(&wc);
    wc.lpszClassName = L"MouseTestNoCursor"; wc.style = 0; wc.hCursor = NULL;
    RegisterClassW(&wc);
    HWND mt = CreateWindowExW(0, L"MouseTest", L"mouse test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 60, 60, 300, 200, NULL, NULL, NULL, NULL);
    HWND c = CreateWindowExW(0, L"MouseTest", L"", WS_CHILD | WS_VISIBLE, 20, 20, 100, 60, mt, (HMENU)7, NULL, NULL);
    pump();
    /* a click: WM_PARENTNOTIFY, WM_MOUSEACTIVATE (the child asks its parent), WM_SETCURSOR (the parent first), then the click */
    POINT p = { 5, 6 }; ClientToScreen(c, &p);
    log_clear();
    click_at(p.x, p.y);
    pump();
    int pn = log_index(mt, WM_PARENTNOTIFY), ma = log_index(c, WM_MOUSEACTIVATE), map = log_index(mt, WM_MOUSEACTIVATE), sc = setcursor_for(c, WM_LBUTTONDOWN),
        scp = setcursor_for(mt, WM_LBUTTONDOWN), down = log_index(c, WM_LBUTTONDOWN);
    CHECK(pn >= 0 && logv[pn].wp == MAKEWPARAM(WM_LBUTTONDOWN, 0) && logv[pn].lp == MAKELPARAM(25, 26));
    CHECK(ma > pn && logv[ma].wp == (WPARAM)mt && logv[ma].lp == MAKELPARAM(HTCLIENT, WM_LBUTTONDOWN) && map > ma);
    CHECK(sc > ma && logv[sc].wp == (WPARAM)c && logv[sc].lp == MAKELPARAM(HTCLIENT, WM_LBUTTONDOWN) && scp > sc && logv[scp].wp == (WPARAM)c);
    CHECK(down > sc && logv[down].lp == MAKELPARAM(5, 6));
    /* a move: WM_SETCURSOR with WM_MOUSEMOVE, no activation */
    log_clear();
    move_to(p.x + 3, p.y + 3);
    pump();
    sc = log_index(c, WM_SETCURSOR);
    CHECK(sc >= 0 && logv[sc].lp == MAKELPARAM(HTCLIENT, WM_MOUSEMOVE) && log_index(c, WM_MOUSEACTIVATE) < 0 && log_index(c, WM_MOUSEMOVE) > sc);
    /* MA_NOACTIVATEANDEAT: the click is dropped, WM_SETCURSOR still comes */
    SetPropW(c, L"ma", (HANDLE)MA_NOACTIVATEANDEAT);
    log_clear();
    click_at(p.x, p.y);
    pump();
    CHECK(log_index(c, WM_MOUSEACTIVATE) >= 0 && log_index(c, WM_SETCURSOR) >= 0 && log_index(c, WM_LBUTTONDOWN) < 0);
    RemovePropW(c, L"ma");
    /* activation: a click into an inactive toplevel activates it (WA_CLICKACTIVE); MA_NOACTIVATE does not */
    HWND other = CreateWindowExW(0, L"MouseTest", L"other", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 400, 60, 200, 100, NULL, NULL, NULL, NULL);
    pump();
    CHECK(GetActiveWindow() == other);
    SetPropW(c, L"ma", (HANDLE)MA_NOACTIVATE);
    click_at(p.x, p.y);
    pump();
    CHECK(GetActiveWindow() == other);
    RemovePropW(c, L"ma");
    log_clear();
    click_at(p.x, p.y);
    pump();
    int act = log_index(mt, WM_ACTIVATE);
    CHECK(GetActiveWindow() == mt && act >= 0 && LOWORD(logv[act].wp) == WA_CLICKACTIVE && logv[act].lp == (LPARAM)other);
    CHECK(log_index(c, WM_LBUTTONDOWN) > act);
    DestroyWindow(other);
    /* WS_EX_NOPARENTNOTIFY: no WM_PARENTNOTIFY */
    HWND quiet = CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"MouseTest", L"", WS_CHILD | WS_VISIBLE, 150, 20, 60, 40, mt, NULL, NULL, NULL);
    POINT q = { 4, 4 }; ClientToScreen(quiet, &q);
    log_clear();
    click_at(q.x, q.y);
    pump();
    CHECK(log_index(quiet, WM_LBUTTONDOWN) >= 0 && log_index(mt, WM_PARENTNOTIFY) < 0);
    /* double clicks: CS_DBLCLKS windows get WM_LBUTTONDBLCLK for the second press, others two presses */
    HWND dbl = CreateWindowExW(0, L"MouseTestDbl", L"", WS_CHILD | WS_VISIBLE, 20, 100, 60, 40, mt, NULL, NULL, NULL);
    POINT d = { 5, 5 }; ClientToScreen(dbl, &d);
    pump(); log_clear();
    click_at(d.x, d.y); click_at(d.x, d.y); click_at(d.x, d.y);
    pump();
    CHECK(log_count(dbl, WM_LBUTTONDOWN, LOWORD(MK_LBUTTON)) + log_count(dbl, WM_LBUTTONDOWN, 0) == 2 && log_find(dbl, WM_LBUTTONDBLCLK, 0) >= 0);
    int d1 = log_find(dbl, WM_LBUTTONDOWN, 0), d2 = log_find(dbl, WM_LBUTTONDBLCLK, 0), d3 = log_find(dbl, WM_LBUTTONDOWN, d1 + 1);
    CHECK(d1 >= 0 && d2 > d1 && d3 > d2);   /* down, double click, down again */
    sc = -1; for (int k = d2 - 1; k > d1 && sc < 0; k--) if (logv[k].hwnd == dbl && logv[k].msg == WM_SETCURSOR) sc = k;
    CHECK(sc >= 0 && sc < d2 && HIWORD(logv[sc].lp) == WM_LBUTTONDOWN);   /* WM_SETCURSOR carries the raw press */
    log_clear();
    click_at(p.x, p.y); click_at(p.x, p.y);
    pump();
    CHECK(log_find(c, WM_LBUTTONDBLCLK, 0) < 0 && log_find(c, WM_LBUTTONDOWN, log_find(c, WM_LBUTTONDOWN, 0) + 1) >= 0);
    /* non-client areas double-click without CS_DBLCLKS */
    HWND bordered = CreateWindowExW(0, L"MouseTest", L"", WS_CHILD | WS_VISIBLE | WS_THICKFRAME, 150, 90, 80, 60, mt, NULL, NULL, NULL);
    RECT br; GetWindowRect(bordered, &br);
    pump(); log_clear();
    click_at(br.left + 1, br.top + 30); click_at(br.left + 1, br.top + 30);
    pump();
    int n1 = log_find(bordered, WM_NCLBUTTONDOWN, 0), n2 = log_find(bordered, WM_NCLBUTTONDBLCLK, 0);
    CHECK(n1 >= 0 && n2 > n1 && logv[n2].wp == HTLEFT);
    sc = setcursor_for(bordered, WM_LBUTTONDOWN);
    CHECK(sc >= 0 && LOWORD(logv[sc].lp) == HTLEFT && HIWORD(logv[sc].lp) == WM_LBUTTONDOWN);
    /* DefWindowProc: the sizing cursors, the class cursor of wParam's window, FALSE without one */
    SendMessageW(c, WM_SETCURSOR, (WPARAM)c, MAKELPARAM(HTLEFT, WM_MOUSEMOVE));
    CHECK(GetCursor() == LoadCursorW(NULL, (LPCWSTR)IDC_SIZEWE));
    SendMessageW(c, WM_SETCURSOR, (WPARAM)c, MAKELPARAM(HTBOTTOMRIGHT, WM_MOUSEMOVE));
    CHECK(GetCursor() == LoadCursorW(NULL, (LPCWSTR)IDC_SIZENWSE));
    CHECK(SendMessageW(c, WM_SETCURSOR, (WPARAM)c, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE)) == TRUE && GetCursor() == LoadCursorW(NULL, (LPCWSTR)IDC_ARROW));
    HWND nc = CreateWindowExW(0, L"MouseTestNoCursor", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(DefWindowProcW(nc, WM_SETCURSOR, (WPARAM)nc, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE)) == FALSE);   /* no class cursor */
    DestroyWindow(nc);
    /* a parent that sets the cursor itself stops the child's default */
    SetPropW(mt, L"eatcursor", (HANDLE)1);
    SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_WAIT));
    CHECK(SendMessageW(c, WM_SETCURSOR, (WPARAM)c, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE)) == TRUE && GetCursor() == LoadCursorW(NULL, (LPCWSTR)IDC_WAIT));
    RemovePropW(mt, L"eatcursor");
    /* DefWindowProc WM_MOUSEACTIVATE: MA_ACTIVATE, MA_NOACTIVATE for a caption click */
    CHECK(DefWindowProcW(mt, WM_MOUSEACTIVATE, (WPARAM)mt, MAKELPARAM(HTCLIENT, WM_LBUTTONDOWN)) == MA_ACTIVATE);
    CHECK(DefWindowProcW(mt, WM_MOUSEACTIVATE, (WPARAM)mt, MAKELPARAM(HTCAPTION, WM_LBUTTONDOWN)) == MA_NOACTIVATE);
    SetPropW(mt, L"ma", (HANDLE)MA_ACTIVATEANDEAT);
    CHECK(DefWindowProcW(c, WM_MOUSEACTIVATE, (WPARAM)mt, MAKELPARAM(HTCLIENT, WM_LBUTTONDOWN)) == MA_ACTIVATEANDEAT);   /* the parent's answer */
    RemovePropW(mt, L"ma");
    /* HTNOWHERE: only WM_SETCURSOR, the click is dropped */
    SetPropW(c, L"nowhere", (HANDLE)1);
    log_clear();
    click_at(p.x, p.y);
    pump();
    sc = log_index(c, WM_SETCURSOR);
    CHECK(sc >= 0 && LOWORD(logv[sc].lp) == HTNOWHERE && log_index(c, WM_LBUTTONDOWN) < 0 && log_index(c, WM_NCLBUTTONDOWN) < 0 && log_index(c, WM_MOUSEACTIVATE) < 0);
    RemovePropW(c, L"nowhere");
    /* captured input gets no WM_SETCURSOR */
    SetCapture(c);
    log_clear();
    move_to(p.x + 1, p.y + 1);
    pump();
    CHECK(log_index(c, WM_MOUSEMOVE) >= 0 && log_index(c, WM_SETCURSOR) < 0);
    ReleaseCapture();
    DestroyWindow(mt);
}

/* "popupshot N": a small window opens a popup menu with one large orange owner-drawn item at its
 * bottom-right corner and keeps it open for N ms; the screenshot in run_tests.sh counts more orange
 * pixels than the window has, so the menu reached beyond its owner (an xdg_popup) */
static LRESULT CALLBACK shot_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_MEASUREITEM: { MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)l; mi->itemWidth = 300; mi->itemHeight = 200; return TRUE; }
    case WM_DRAWITEM: {
        DRAWITEMSTRUCT *di = (DRAWITEMSTRUCT *)l;
        HBRUSH b = CreateSolidBrush(RGB(0xFF, 0x80, 0x00)); FillRect(di->hDC, &di->rcItem, b); DeleteObject(b);
        return TRUE;
    }
    case WM_TIMER: EndMenu(); return 0;
    case WM_PAINT: { PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps); FillRect(dc, &ps.rcPaint, (HBRUSH)GetStockObject(WHITE_BRUSH)); EndPaint(h, &ps); return 0; }
    }
    return DefWindowProcW(h, m, w, l);
}
static int popup_shot(int ms)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = shot_proc; wc.lpszClassName = L"PopupShot";
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, L"PopupShot", L"popup shot", WS_POPUP | WS_VISIBLE, 0, 0, 160, 100, NULL, NULL, NULL, NULL);
    DWORD end = GetTickCount() + 300;
    while ((int)(end - GetTickCount()) > 0) { pump(); Sleep(10); }
    HMENU pm = CreatePopupMenu();
    AppendMenuW(pm, MF_OWNERDRAW, 1, (LPCWSTR)1);
    POINT p = { 140, 80 }; ClientToScreen(w, &p);
    SetTimer(w, 1, (UINT)ms, NULL);
    TrackPopupMenu(pm, TPM_RETURNCMD, p.x, p.y, 0, w, NULL);
    DestroyMenu(pm);
    DestroyWindow(w);
    printf("POPUPSHOT OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "popupshot")) return popup_shot(atoi(argv[2]));
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = proc; wc.lpszClassName = L"NcTest"; wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1); wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    RegisterClassW(&wc);
    top = CreateWindowExW(0, L"NcTest", L"non-client test", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 40, 400, 300, NULL, NULL, NULL, NULL);
    CHECK(top != NULL);
    pump();
    test_geometry();
    test_hittest();
    test_paint();
    test_api();
    test_tracking();
    test_control();
    test_scrollwindow();
    test_frame_control();
    test_metrics();
    test_menu_bar();
    test_popup();
    test_contextmenu();
    test_menu_api();
    test_mouse_messages();
    DestroyWindow(top);
    if (!fails) printf("NONCLIENT OK\n");
    return fails;
}
