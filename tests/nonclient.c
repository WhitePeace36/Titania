/* The non-client area, scroll bars and menus (src/nonclient.cpp, src/scrollbar.cpp, src/menu.cpp):
 * frame geometry and WM_NCCALCSIZE, hit-testing and the routing of mouse input to child windows and
 * non-client messages, WM_NCPAINT drawing, the scroll bar API, scroll bar tracking, the SCROLLBAR
 * control, ScrollWindowEx and DrawFrameControl. Headless: pixels are read back from window DCs. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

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

static int nccalc_inset;   /* NcCustom: WM_NCCALCSIZE takes this much on every side */
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_VSCROLL: case WM_HSCROLL: case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_NCLBUTTONDOWN: case WM_SIZE: case WM_MOUSEMOVE: case WM_NCMOUSEMOVE:
    case WM_SYSCOMMAND: case WM_COMMAND: case WM_INITMENU: case WM_INITMENUPOPUP: case WM_MENUSELECT: case WM_ENTERMENULOOP: case WM_EXITMENULOOP:
    case WM_UNINITMENUPOPUP: case WM_MENUCHAR: case WM_CONTEXTMENU: case WM_MENUCOMMAND:
        log_add(h, m, w, l);
        break;
    case WM_NCCALCSIZE:
        if (GetPropW(h, L"custom")) { RECT *r = (RECT *)l; InflateRect(r, -nccalc_inset, -nccalc_inset); return 0; }
        break;
    case WM_NCHITTEST:
        if (GetPropW(h, L"transparent")) return HTTRANSPARENT;
        break;
    }
    return DefWindowProcW(h, m, w, l);
}
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } }
static HWND top;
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
    /* an inverted range becomes 0..0 */
    set.fMask = SIF_RANGE; set.nMin = 10; set.nMax = 5;
    SetScrollInfo(w, SB_HORZ, &set, FALSE);
    CHECK(GetScrollRange(w, SB_HORZ, &lo, &hi) && lo == 0 && hi == 0);
    CHECK(!(GetWindowLongW(w, GWL_STYLE) & WS_HSCROLL));
    /* bad structures and handles */
    SCROLLINFO bad = { 12, SIF_POS, 0, 0, 0, 3 };
    CHECK(SetScrollInfo(w, SB_VERT, &bad, FALSE) == 0 && GetScrollPos(w, SB_VERT) == 0);
    bad.cbSize = sizeof bad; bad.fMask = 0x8000;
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
    CHECK(!EnableScrollBar(w, SB_CTL, ESB_ENABLE_BOTH) && GetLastError() == ERROR_INVALID_PARAMETER);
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
    CHECK(again == first);   /* the handle is reused */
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
    CHECK(!DrawFrameControl(dc, NULL, DFC_SCROLL, 0));
    DeleteDC(dc); DeleteObject(bmp);
}

/* the metrics the frame is built from */
static void test_metrics(void)
{
    CHECK(GetSystemMetrics(SM_CXVSCROLL) == 17 && GetSystemMetrics(SM_CYHSCROLL) == 17);
    CHECK(GetSystemMetrics(SM_CYVSCROLL) == 17 && GetSystemMetrics(SM_CXHSCROLL) == 17);   /* arrow buttons */
    CHECK(GetSystemMetrics(SM_CYVTHUMB) == 17 && GetSystemMetrics(SM_CXHTHUMB) == 17);
    CHECK(GetSystemMetrics(SM_CXEDGE) == 2 && GetSystemMetrics(SM_CYEDGE) == 2);
    CHECK(GetSystemMetrics(SM_CYMENU) == 20 && GetSystemMetrics(SM_CXMENUCHECK) == 15 && GetSystemMetrics(SM_CYMENUSIZE) == 19);
    CHECK(GetSystemMetrics(-5) == 0 && GetSystemMetrics(100000) == 0);   /* unknown indices */
}

int main(void)
{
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
    DestroyWindow(top);
    if (!fails) printf("NONCLIENT OK\n");
    return fails;
}
