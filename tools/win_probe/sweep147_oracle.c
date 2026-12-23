/*
 * sweep147_oracle.c - suite "q1440win2": windows (questions 97, 102, 109, 121) and what GetDIBits leaves in its own bitmap (136).
 *   dibits   which source pixel lands where when GetDIBits writes into the bits it reads
 *   paint    update regions of windows that are not shown, WS_EX_CLIENTEDGE on a visible window
 *   layered  layered children that were never set up, a first UpdateLayeredWindow with a dirty rectangle
 *   keys     the toggle bit of Shift, Ctrl, Alt and the mouse buttons
 *   gone     a child window whose thread ends in another way than by itself
 *   hit      WS_EX_TRANSPARENT without WS_EX_LAYERED under the mouse
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#endif

static void grp_dibits(int arg)
{
    static const int sh[] = { 1, 4, 16, -1, -4, -16, 64, -64 };
    static DWORD tmp[64 * 16];
    int s, top, i;
    (void)arg;
    for (top = 0; top < 2; top++) for (s = 0; s < 8; s++) {
        struct { BITMAPINFOHEADER h; DWORD c[4]; } b;
        DWORD *q = NULL;
        HDC dc;
        HBITMAP bm;
        char o[400] = "";
        int base, same = 0, n = 0;
        if (!CASE("GetDIBits.%s_section.shift_%d", top ? "top_down" : "bottom_up", sh[s])) continue;
        dc = CreateCompatibleDC(NULL);
        memset(&b, 0, sizeof b); b.h.biSize = sizeof b.h; b.h.biWidth = 64; b.h.biHeight = top ? -16 : 16; b.h.biPlanes = 1; b.h.biBitCount = 32;
        bm = CreateDIBSection(dc, (BITMAPINFO *)&b, DIB_RGB_COLORS, (void **)&q, NULL, 0);
        for (i = 0; i < 1024; i++) q[i] = (DWORD)i;
        GetDIBits(dc, bm, 4, 4, tmp, (BITMAPINFO *)&b, DIB_RGB_COLORS);
        base = (int)(tmp[0] & 0x3FF);
        if (base > 1024 - 256 - 64 || base < 64) base = 256;
        CALL(GetDIBits(dc, bm, 4, 4, q + base + sh[s], (BITMAPINFO *)&b, DIB_RGB_COLORS));
        GdiFlush();
        for (i = 0; i < 256; i++) same += q[base + sh[s] + i] == tmp[i];
        for (i = 0; i < 256; i += i < 5 ? 1 : i == 5 ? 11 : 48) n += snprintf(o + n, sizeof o - (size_t)n, " %d<-%ld", i, (long)q[base + sh[s] + i] - base);
        ROW("a_copy_gives %ld,%ld,%ld; right_pixels=%d of 256; place<-source (relative to the first row read):%s", (long)tmp[0] - base, (long)tmp[1] - base, (long)tmp[64] - base, same, o);
        DeleteObject(bm); DeleteDC(dc);
    }
}

static int g_paint, g_erase; static HBRUSH g_red; static UINT g_seen[64]; static int g_nseen;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (g_nseen < 64) g_seen[g_nseen++] = m;
    if (m == WM_PAINT) g_paint++;
    if (m == WM_ERASEBKGND) g_erase++;
    if (m == WM_USER + 7) { RECT r; return GetUpdateRect(h, &r, FALSE); }
    return DefWindowProcW(h, m, w, l);
}
/* keeps WM_PAINT for itself: the region stays */
static LRESULT CALLBACK lazy(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_PAINT) { g_paint++; return 0; } return DefWindowProcW(h, m, w, l); }
static void pump(DWORD ms) { MSG m; DWORD t0 = GetTickCount(); int n = 0; do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE) && n++ < 2000) DispatchMessageW(&m); Sleep(5); } while (GetTickCount() - t0 < ms); }
static void classes(void)
{
    WNDCLASSW c;
    memset(&c, 0, sizeof c);
    g_red = CreateSolidBrush(RGB(255, 0, 0));
    c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440w"; c.lpfnWndProc = proc; c.hbrBackground = g_red; RegisterClassW(&c);
    c.lpszClassName = L"q1440lazy"; c.lpfnWndProc = lazy; RegisterClassW(&c);
    c.lpszClassName = L"q1440blue"; c.lpfnWndProc = proc; c.hbrBackground = CreateSolidBrush(RGB(0, 0, 255)); RegisterClassW(&c);
}
static HWND win(const WCHAR *cl, DWORD ex, DWORD st, int x, int y, int w, int h, HWND par) { return CreateWindowExW(ex, cl, L"w", st, x, y, w, h, par, NULL, GetModuleHandleW(NULL), NULL); }
static int upd(HWND h) { RECT r; return GetUpdateRect(h, &r, FALSE); }
static void grp_paint(int arg)
{
    HWND h, c;
    RECT r;
    MSG m;
    int a, b, d, e;
    (void)arg;
    classes();
    if (CASE("InvalidateRect.never_shown_window")) { h = win(L"q1440w", 0, WS_POPUP, 50, 50, 100, 100, NULL); a = upd(h); CALL(InvalidateRect(h, NULL, TRUE)); b = upd(h); g_paint = 0; d = PeekMessageW(&m, h, WM_PAINT, WM_PAINT, PM_REMOVE); ROW("update_rect: before=%d after=%d WM_PAINT_in_the_queue=%d", a, b, d); DestroyWindow(h); }
    if (CASE("InvalidateRect.shown_then_hidden")) { h = win(L"q1440w", 0, WS_POPUP | WS_VISIBLE, 50, 50, 100, 100, NULL); pump(50); ShowWindow(h, SW_HIDE); a = upd(h); CALL(InvalidateRect(h, NULL, TRUE)); b = upd(h); d = PeekMessageW(&m, h, WM_PAINT, WM_PAINT, PM_REMOVE); ROW("update_rect: before=%d after=%d WM_PAINT_in_the_queue=%d", a, b, d); DestroyWindow(h); }
    if (CASE("DispatchMessageW.WM_PAINT.procedure_that_does_not_validate")) {
        h = win(L"q1440lazy", 0, WS_POPUP | WS_VISIBLE, 50, 50, 100, 100, NULL);
        InvalidateRect(h, NULL, TRUE); g_paint = 0;
        a = upd(h); d = PeekMessageW(&m, h, WM_PAINT, WM_PAINT, PM_REMOVE); b = upd(h);
        CALL(DispatchMessageW(&m)); e = upd(h);
        ROW("update_rect: before=%d after_PeekMessage=%d after_DispatchMessage=%d; got=%d paints=%d another_WM_PAINT=%d", a, b, e, d, g_paint, PeekMessageW(&m, h, WM_PAINT, WM_PAINT, PM_NOREMOVE));
        DestroyWindow(h);
    }
    for (a = 0; a < 4; a++) {
        static const char *const n[] = { "hidden_parent", "hidden_grandparent", "minimized_parent", "parent_behind_the_screen" };
        HWND g;
        if (!CASE("UpdateWindow.visible_child.%s", n[a])) continue;
        g = win(L"q1440w", 0, WS_OVERLAPPEDWINDOW | (a > 1 ? WS_VISIBLE : 0), a == 3 ? 5000 : 50, 50, 200, 200, NULL);
        h = a == 1 ? win(L"q1440w", 0, WS_CHILD | WS_VISIBLE, 0, 0, 150, 150, g) : g;
        c = win(L"q1440blue", 0, WS_CHILD | WS_VISIBLE, 10, 10, 50, 50, h);
        if (a == 2) ShowWindow(g, SW_SHOWMINNOACTIVE);
        pump(50);
        b = InvalidateRect(c, NULL, TRUE); d = upd(c); g_paint = g_erase = 0;
        CALL(UpdateWindow(c));
        ROW("IsWindowVisible=%d InvalidateRect=%d update_rect=%d paints=%d erases=%d update_rect_afterwards=%d", IsWindowVisible(c), b, d, g_paint, g_erase, upd(c));
        DestroyWindow(g);
    }
    for (a = 0; a < 3; a++) {
        static const char *const n[] = { "SetWindowPos_same_size", "SetWindowPos_FRAMECHANGED", "SetWindowPos_other_size" };
        RECT c0, c1, c2;
        if (!CASE("GWL_EXSTYLE.add_WS_EX_CLIENTEDGE.%s", n[a])) continue;
        h = win(L"q1440w", 0, WS_POPUP | WS_VISIBLE, 50, 50, 100, 100, NULL); pump(40);
        GetClientRect(h, &c0); g_nseen = 0;
        CALL(SetWindowLongW(h, GWL_EXSTYLE, GetWindowLongW(h, GWL_EXSTYLE) | WS_EX_CLIENTEDGE));
        GetClientRect(h, &c1); b = g_nseen; g_nseen = 0;
        SetWindowPos(h, NULL, 50, 50, a == 2 ? 120 : 100, 100, SWP_NOZORDER | SWP_NOACTIVATE | (a == 1 ? SWP_FRAMECHANGED : 0));
        GetClientRect(h, &c2);
        for (d = e = 0; d < g_nseen; d++) e |= g_seen[d] == WM_NCCALCSIZE;
        ROW("client: before=%ldx%ld after_SetWindowLong=%ldx%ld after_SetWindowPos=%ldx%ld WM_NCCALCSIZE_in_SetWindowPos=%d messages_of_SetWindowLong=%d", c0.right, c0.bottom, c1.right, c1.bottom, c2.right, c2.bottom, e, b);
        DestroyWindow(h);
    }
    if (CASE("frame.WS_CHILD_WS_THICKFRAME")) { h = win(L"q1440w", 0, WS_POPUP, 50, 50, 300, 300, NULL); c = win(L"q1440w", 0, WS_CHILD | WS_THICKFRAME, 0, 0, 100, 100, h); CALL(GetClientRect(c, &r)); ROW("client=%ldx%ld of 100x100", r.right, r.bottom); DestroyWindow(h); }
}

static COLORREF at(int x, int y) { HDC s = GetDC(NULL); COLORREF c; GdiFlush(); c = GetPixel(s, x, y); ReleaseDC(NULL, s); return c; }
static void grp_layered(int arg)
{
    static const char *const n[] = { "never_set_up", "SetLayeredWindowAttributes_255", "SetLayeredWindowAttributes_128", "UpdateLayeredWindow.full", "UpdateLayeredWindow.first_with_a_dirty_quarter", "UpdateLayeredWindow.full_then_a_dirty_quarter" };
    int k, clip, child;
    (void)arg;
    classes();
    for (child = 0; child < 2; child++) for (clip = 0; clip < (child ? 2 : 1); clip++) for (k = 0; k < 6; k++) {
        HWND p, c;
        HDC s, m;
        HBITMAP bm;
        BOOL ok = FALSE;
        DWORD ce;
        if (!CASE("%s.%s%s", child ? "child" : "popup", clip ? "parent_CLIPCHILDREN." : "", n[k])) continue;
        p = win(L"q1440w", WS_EX_TOPMOST, WS_POPUP | WS_VISIBLE | (clip ? WS_CLIPCHILDREN : 0), 100, 100, 200, 200, NULL);
        pump(60);
        SetLastError(0);
        c = win(L"q1440blue", WS_EX_LAYERED | (child ? 0 : WS_EX_TOPMOST), (child ? WS_CHILD : WS_POPUP) | WS_VISIBLE, child ? 50 : 150, child ? 50 : 150, 100, 100, child ? p : NULL);
        ce = GetLastError();
        CALL(1);
        if (k == 1 || k == 2) CALL(SetLayeredWindowAttributes(c, 0, k == 1 ? 255 : 128, LWA_ALPHA));
        if (k > 2) {
            int q;
            POINT z = { 0, 0 };
            SIZE sz = { 100, 100 };
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, 0 };
            RECT dirty = { 0, 0, 50, 50 }, all = { 0, 0, 100, 100 };
            PF(BOOL, (WINAPI *ind))(HWND, const UPDATELAYEREDWINDOWINFO *) = GET(GetModuleHandleW(L"user32.dll"), "UpdateLayeredWindowIndirect");
            s = GetDC(NULL); m = CreateCompatibleDC(s); bm = CreateCompatibleBitmap(s, 100, 100); SelectObject(m, bm);
            for (q = k == 5 ? 0 : 1; q < 2; q++) {
                UPDATELAYEREDWINDOWINFO u;
                HBRUSH br = CreateSolidBrush(q ? RGB(0, 255, 0) : RGB(255, 255, 0));
                memset(&u, 0, sizeof u); u.cbSize = sizeof u; u.hdcDst = s; u.psize = &sz; u.hdcSrc = m; u.pptSrc = &z; u.pblend = &bf; u.dwFlags = ULW_ALPHA; if (q && k != 3) u.prcDirty = &dirty;
                FillRect(m, &all, br); DeleteObject(br);
                CALL(ind(c, &u));
            }
            DeleteDC(m); DeleteObject(bm); ReleaseDC(NULL, s);
        }
        ok = c != NULL;
        { LONGLONG r = g_ret; DWORD e = g_err; pump(120); g_ret = r; g_err = e; }
        ROW("created=%d/%lu exstyle_layered=%d screen: parent=%06lX child_top_left=%06lX child_bottom_right=%06lX (colours are BBGGRR)", ok, ok ? 0 : ce, (GetWindowLongW(c, GWL_EXSTYLE) & WS_EX_LAYERED) != 0, at(110, 110), at(160, 160), at(240, 240));
        DestroyWindow(c); DestroyWindow(p); pump(30);
    }
}

static void press(WORD vk, int up) { INPUT i; memset(&i, 0, sizeof i); i.type = INPUT_KEYBOARD; i.ki.wVk = vk; i.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0; SendInput(1, &i, sizeof i); }
static void click(DWORD f) { INPUT i; memset(&i, 0, sizeof i); i.type = INPUT_MOUSE; i.mi.dwFlags = f; SendInput(1, &i, sizeof i); }
static void grp_keys(int arg)
{
    static const struct { const char *n; WORD vk, also; DWORD down, up; } c[] = { { "VK_SHIFT", VK_SHIFT, VK_LSHIFT, 0, 0 }, { "VK_CONTROL", VK_CONTROL, VK_LCONTROL, 0, 0 }, { "VK_F13", VK_F13, 0, 0, 0 }, { "VK_LBUTTON", VK_LBUTTON, 0, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP }, { "VK_MBUTTON", VK_MBUTTON, 0, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP }, { "VK_CAPITAL", VK_CAPITAL, 0, 0, 0 } };
    int i, j;
    (void)arg;
    classes();
    for (i = 0; i < 6; i++) {
        HWND h, h2;
        char o[200] = "";
        int n = 0;
        if (!CASE("toggle.%s", c[i].n)) continue;
        h = win(L"q1440w", WS_EX_TOPMOST, WS_POPUP | WS_VISIBLE, 100, 100, 200, 200, NULL);
        SetForegroundWindow(h); SetFocus(h); SetCursorPos(200, 200); pump(150);
        n += sprintf(o + n, "start=%04X", (USHORT)GetKeyState(c[i].vk));
        for (j = 0; j < 6; j++) {
            if (c[i].down) click(j & 1 ? c[i].up : c[i].down); else press(c[i].vk, j & 1);
            pump(60);
            n += sprintf(o + n, " %s=%04X", j & 1 ? "up" : "down", (USHORT)GetKeyState(c[i].vk));
            if (c[i].also) n += sprintf(o + n, "/%04X", (USHORT)GetKeyState(c[i].also));
        }
        h2 = win(L"q1440w", WS_EX_TOPMOST, WS_POPUP | WS_VISIBLE, 320, 100, 50, 50, NULL); SetFocus(h2); pump(80);
        sprintf(o + n, " after_a_focus_change=%04X", (USHORT)GetKeyState(c[i].vk));
        CALL(GetForegroundWindow() == h2 || GetForegroundWindow() == h);
        ROW("GetKeyState: %s", o);
        DestroyWindow(h); DestroyWindow(h2);
        if (GetKeyState(VK_CAPITAL) & 1) { press(VK_CAPITAL, 0); press(VK_CAPITAL, 1); }
        NEXT_PROCESS();
    }
}

static HWND g_par, g_child; static HANDLE g_up; static int g_kids;
static DWORD WINAPI child_thread(void *p) { int k = (int)(INT_PTR)p; g_child = win(L"q1440blue", 0, k == 2 ? WS_POPUP | WS_VISIBLE : WS_CHILD | WS_VISIBLE, k == 2 ? 150 : 50, k == 2 ? 150 : 50, 100, 100, g_par); UpdateWindow(g_child); SetEvent(g_up); if (k == 1) { pump(200); ExitThread(4); } pump(8000); return 0; }
static BOOL CALLBACK kid(HWND h, LPARAM l) { (void)h; (void)l; g_kids++; return TRUE; }
static void grp_gone(int arg)
{
    static const char *const n[] = { "child.TerminateThread", "child.ExitThread", "owned_popup.TerminateThread" };
    int k;
    (void)arg;
    for (k = 0; k < 3; k++) {
        HANDLE t;
        RECT u = { 0, 0, 0, 0 };
        COLORREF before;
        int i, pn = 0, visible;
        DWORD dt;
        LONGLONG r; DWORD e;
        if (!CASE("window_of_a_thread_that_ends.%s", n[k])) continue;
        classes();
        g_up = CreateEventW(NULL, FALSE, FALSE, NULL);
        g_par = win(L"q1440w", WS_EX_TOPMOST, WS_POPUP | WS_VISIBLE, 100, 100, 200, 200, NULL); pump(60);
        t = CreateThread(NULL, 0, child_thread, (void *)(INT_PTR)k, 0, NULL);
        for (i = 0; i < 40 && WaitForSingleObject(g_up, 0); i++) pump(20);
        pump(80);
        before = at(200, 200); g_nseen = 0; g_paint = 0;
        if (k != 1) TerminateThread(t, 3);
        dt = GetTickCount();
        for (i = 0; i < 60 && WaitForSingleObject(t, 0); i++) pump(10);
        CALL(IsWindow(g_child)); r = g_ret; e = g_err;
        visible = GetUpdateRect(g_par, &u, FALSE);
        pump(200);
        for (i = 0; i < g_nseen; i++) if (g_seen[i] == WM_PARENTNOTIFY) pn++;
        g_kids = 0; EnumChildWindows(g_par, kid, 0);
        g_ret = r; g_err = e;
        ROW("(IsWindow right after the end) screen_before=%06lX screen_afterwards=%06lX IsWindow_later=%d children_left=%d parent: update_region_at_once=%d WM_PAINT=%d WM_PARENTNOTIFY=%d", before, at(200, 200), IsWindow(g_child), g_kids, visible, g_paint, pn);
        (void)dt;
        DestroyWindow(g_par);
        NEXT_PROCESS();
    }
}

static HWND g_oth;
static LRESULT CALLBACK sink(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_LBUTTONDOWN) g_oth = h; return DefWindowProcW(h, m, w, l); }
/* <exe> over: a popup with WS_EX_TRANSPARENT of another process, for 3 s */
static int over(void)
{
    HWND c;
    WNDCLASSW w;
    memset(&w, 0, sizeof w); w.lpfnWndProc = sink; w.hInstance = GetModuleHandleW(NULL); w.lpszClassName = L"q1440over"; w.hbrBackground = CreateSolidBrush(RGB(0, 0, 255)); RegisterClassW(&w);
    c = CreateWindowExW(WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_NOACTIVATE, L"q1440over", L"", WS_POPUP | WS_VISIBLE, 150, 150, 100, 100, NULL, NULL, w.hInstance, NULL);
    SetWindowPos(c, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    pump(3000);
    return g_oth == c ? 7 : 0;
}
static DWORD WINAPI over_thread(void *z) { (void)z; return (DWORD)over(); }
static void grp_hit2(int arg)
{
    static const char *const n[] = { "another_thread", "another_process" };
    int k;
    (void)arg;
    classes();
    for (k = 0; k < 2; k++) {
        WCHAR me[MAX_PATH], a[MAX_PATH + 20], cn[32] = L"none";
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi;
        HWND p, f;
        WNDCLASSW w;
        HANDLE t;
        DWORD x = 0;
        POINT pt = { 200, 200 };
        if (!CASE("popup.TRANSPARENT.of_%s", n[k])) continue;
        memset(&w, 0, sizeof w); w.lpfnWndProc = sink; w.hInstance = GetModuleHandleW(NULL); w.lpszClassName = L"q1440sink"; w.hbrBackground = g_red; RegisterClassW(&w);
        p = win(L"q1440sink", WS_EX_TOPMOST, WS_POPUP | WS_VISIBLE, 100, 100, 200, 200, NULL);
        SetForegroundWindow(p); pump(100);
        if (k) { GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(a, MAX_PATH + 20, L"\"%ls\" over", me); CreateProcessW(me, a, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi); t = pi.hProcess; CloseHandle(pi.hThread); }
        else t = CreateThread(NULL, 0, over_thread, NULL, 0, NULL);
        pump(1200); SetCursorPos(200, 200); pump(100);
        g_oth = NULL; f = WindowFromPoint(pt); if (f) GetClassNameW(f, cn, 32);
        click(MOUSEEVENTF_LEFTDOWN); pump(60); click(MOUSEEVENTF_LEFTUP); pump(100);
        CALL(FindWindowW(L"q1440over", NULL) != NULL); g_err = SEED;
        ROW("(the popup exists) WindowFromPoint=%s click_went_to=%s", !wcscmp(cn, L"q1440over") ? "it" : f == p ? "the_one_below" : "other", g_oth == p ? "the_one_below" : g_oth ? "it" : "not_the_one_below");
        while (MsgWaitForMultipleObjects(1, &t, FALSE, 4000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) pump(10);
        if (k) GetExitCodeProcess(t, &x); else GetExitCodeThread(t, &x);
        INFO("popup_of_other_got_the_click", "%d", x == 7);
        CloseHandle(t); DestroyWindow(p); pump(30);
    }
}
static void grp_metrics(int arg)
{
    static const UINT dpi[] = { 96, 120, 144, 192, 288 };
    PF(BOOL, (WINAPI *spi))(UINT, UINT, void *, UINT, UINT) = GET(GetModuleHandleW(L"user32.dll"), "SystemParametersInfoForDpi");
    int i, k;
    (void)arg;
    for (k = 0; k < 2; k++) for (i = -1; i < 5; i++) {
        NONCLIENTMETRICSW m;
        if (i < 0 ? !CASE("SystemParametersInfoW.%s", k ? "old_size" : "new_size") : !CASE("SystemParametersInfoForDpi.%u.%s", dpi[i], k ? "old_size" : "new_size")) continue;
        memset(&m, 0xDD, sizeof m); m.cbSize = k ? (UINT)offsetof(NONCLIENTMETRICSW, iPaddedBorderWidth) : (UINT)sizeof m;
        if (i < 0) CALL(SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, m.cbSize, &m, 0)); else CALL(spi(SPI_GETNONCLIENTMETRICS, m.cbSize, &m, 0, dpi[i]));
        ROW("iBorderWidth=%d iPaddedBorderWidth=%d iScrollWidth=%d iCaptionHeight=%d iMenuHeight=%d", m.iBorderWidth, m.iPaddedBorderWidth, m.iScrollWidth, m.iCaptionHeight, m.iMenuHeight);
    }
}
static void grp_hit(int arg)
{
    static const char *const n[] = { "child.plain", "child.TRANSPARENT", "popup.TRANSPARENT", "popup.TRANSPARENT_LAYERED", "child.DISABLED" };
    int k;
    (void)arg;
    classes();
    for (k = 0; k < 5; k++) {
        HWND p, c;
        WNDCLASSW w;
        POINT pt = { 200, 200 };
        HWND f;
        int pop = k == 2 || k == 3;
        if (!CASE("click_on.%s", n[k])) continue;
        memset(&w, 0, sizeof w); w.lpfnWndProc = sink; w.hInstance = GetModuleHandleW(NULL); w.lpszClassName = L"q1440sink"; w.hbrBackground = g_red; RegisterClassW(&w);
        p = win(L"q1440sink", WS_EX_TOPMOST, WS_POPUP | WS_VISIBLE, 100, 100, 200, 200, NULL);
        c = win(L"q1440sink", (k && k != 4 ? WS_EX_TRANSPARENT : 0) | (pop ? WS_EX_TOPMOST : 0) | (k == 3 ? WS_EX_LAYERED : 0), (pop ? WS_POPUP : WS_CHILD) | WS_VISIBLE | (k == 4 ? WS_DISABLED : 0), pop ? 150 : 50, pop ? 150 : 50, 100, 100, pop ? NULL : p);
        if (k == 3) SetLayeredWindowAttributes(c, 0, 200, LWA_ALPHA);
        SetForegroundWindow(p); SetCursorPos(200, 200); pump(100);
        g_oth = NULL; f = WindowFromPoint(pt);
        click(MOUSEEVENTF_LEFTDOWN); pump(60); click(MOUSEEVENTF_LEFTUP); pump(60);
        CALL(1);
        ROW("WindowFromPoint=%s click_went_to=%s ChildWindowFromPointEx(SKIPTRANSPARENT)=%s", f == c ? "it" : f == p ? "the_one_below" : "other", g_oth == c ? "it" : g_oth == p ? "the_one_below" : "nobody", ChildWindowFromPointEx(p, (POINT){ 100, 100 }, CWP_SKIPTRANSPARENT) == c ? "it" : "the_one_below");
        DestroyWindow(c); DestroyWindow(p); pump(30);
    }
}

static void grp_manifest(int arg)
{
    static const char m[] = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">"
        "<application><supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/></application></compatibility>\r\n</assembly>\r\n";
    WCHAR p[MAX_PATH];
    HANDLE h;
    DWORD n = 0;
    (void)arg;
    if (!CASE("write")) return;
    h = CreateFileW(path_in(p, L"laa.exe.manifest"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CALL(WriteFile(h, m, sizeof m - 1, &n, NULL));
    CloseHandle(h);
    ROW("complete=%d", n == sizeof m - 1);
}

static const Group groups[] = {
    { "win2_env", grp_env, 0, 0, 5000 },
    { "dibits", grp_dibits, 0, 0, 5000 },
    { "paint", grp_paint, 0, 0, 12000 },
    { "layered", grp_layered, 0, 0, 20000 },
    { "manifest", grp_manifest, 0, 0, 5000 },
    { "layered.manifest", grp_layered, 0, 2, 20000 },
    { "keys", grp_keys, 0, 0, 15000 },
    { "gone", grp_gone, 0, 0, 12000 },
    { "hit", grp_hit, 0, 0, 10000 },
    { "hit2", grp_hit2, 0, 0, 15000 },
    { "metrics", grp_metrics, 0, 0, 5000 },
};
int main(int argc, char **argv) { if (argc == 2 && !strcmp(argv[1], "over")) { return over(); } return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440win2"); }
