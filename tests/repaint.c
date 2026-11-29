/* What paints again, and when (user32 invalidation) and mapping windows on Wayland, from the bugs
 * the 4Classic Inno Setup installer showed:
 *  - InvalidateRect on a parent without WS_CLIPCHILDREN, RedrawWindow with RDW_ALLCHILDREN /
 *    RDW_NOCHILDREN, showing a hidden page (its children paint), hiding or moving a child (its parent
 *    paints), children of a hidden parent do not paint and are not IsWindowVisible, WM_SETREDRAW.
 *  - keyboard input goes to the focus window (TitaniaInjectKey feeds the compositor's key path).
 *  - "reshow": a window shown, hidden and shown again, painted at once each time (on Wayland the
 *    hidden window's new xdg_surface must not get a buffer before its first configure: KWin ended
 *    the connection with "attached a buffer before configure event").
 *  - "combo N": a dialog-like window with a drop-down list combo above a coloured panel; the list
 *    opens and closes and the window stays N ms for a screenshot: the panel is whole again. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static int paints[8];
static LRESULT CALLBACK count_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        int i = (int)GetWindowLongPtrW(h, GWLP_USERDATA);
        if (i >= 0 && i < 8) paints[i]++;
        PAINTSTRUCT ps; BeginPaint(h, &ps); EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static void pump(void) { MSG m; for (int k = 0; k < 3; k++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } Sleep(5); } }
static void reset(void) { memset(paints, 0, sizeof paints); }
static HWND make(DWORD style, HWND parent, int idx, int x, int y, int w, int h)
{
    HWND r = CreateWindowExW(0, L"RepaintCount", NULL, style, x, y, w, h, parent, NULL, NULL, NULL);
    SetWindowLongPtrW(r, GWLP_USERDATA, idx);
    return r;
}

static void test_invalidation(void)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = count_proc; wc.lpszClassName = L"RepaintCount";
    RegisterClassW(&wc);
    HWND top = make(WS_POPUP | WS_VISIBLE, NULL, 0, 0, 0, 300, 200);
    HWND page = make(WS_CHILD | WS_VISIBLE, top, 1, 0, 0, 300, 150);
    HWND ctl = make(WS_CHILD | WS_VISIBLE, page, 2, 10, 10, 50, 20);
    pump(); reset();
    /* InvalidateRect: children too without WS_CLIPCHILDREN, only the window with it */
    CHECK(InvalidateRect(page, NULL, TRUE)); pump();
    CHECK(paints[1] == 1 && paints[2] == 1);
    SetWindowLongW(page, GWL_STYLE, GetWindowLongW(page, GWL_STYLE) | WS_CLIPCHILDREN);
    reset(); InvalidateRect(page, NULL, TRUE); pump();
    CHECK(paints[1] == 1 && paints[2] == 0);
    /* RedrawWindow: RDW_ALLCHILDREN overrides WS_CLIPCHILDREN, RDW_NOCHILDREN the other way */
    reset(); CHECK(RedrawWindow(page, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN)); pump();
    CHECK(paints[1] == 1 && paints[2] == 1);
    SetWindowLongW(page, GWL_STYLE, GetWindowLongW(page, GWL_STYLE) & ~WS_CLIPCHILDREN);
    reset(); RedrawWindow(page, NULL, NULL, RDW_INVALIDATE | RDW_NOCHILDREN); pump();
    CHECK(paints[1] == 1 && paints[2] == 0);
    CHECK(!RedrawWindow((HWND)0x1234, NULL, NULL, RDW_INVALIDATE));   /* failure: no window */
    /* a hidden page: its visible children do not paint and are not visible */
    ShowWindow(page, SW_HIDE);
    CHECK(!IsWindowVisible(ctl) && (GetWindowLongW(ctl, GWL_STYLE) & WS_VISIBLE));
    reset(); InvalidateRect(ctl, NULL, TRUE); pump();
    CHECK(paints[2] == 0 && paints[0] == 1);   /* bug: hidden pages' children painted; the parent paints where the page was */
    /* shown again: the page and its children paint (Inno's wizard pages stayed blank) */
    reset(); ShowWindow(page, SW_SHOW); pump();
    CHECK(paints[1] >= 1 && paints[2] >= 1 && IsWindowVisible(ctl));
    /* a child moved: its parent paints where it was */
    reset(); SetWindowPos(ctl, NULL, 100, 50, 0, 0, SWP_NOSIZE | SWP_NOZORDER); pump();
    CHECK(paints[1] >= 1);
    /* WM_SETREDRAW: FALSE takes WS_VISIBLE away without hiding, nothing paints; TRUE gives it back */
    SendMessageW(page, WM_SETREDRAW, FALSE, 0);
    CHECK(!(GetWindowLongW(page, GWL_STYLE) & WS_VISIBLE) && !IsWindowVisible(page));
    reset(); InvalidateRect(page, NULL, TRUE); pump();
    CHECK(paints[1] == 0 && paints[2] == 0);
    SendMessageW(page, WM_SETREDRAW, TRUE, 0);
    CHECK((GetWindowLongW(page, GWL_STYLE) & WS_VISIBLE) && IsWindowVisible(page));
    RedrawWindow(page, NULL, NULL, RDW_INVALIDATE | RDW_ALLCHILDREN); pump();
    CHECK(paints[1] >= 1 && paints[2] >= 1);
    DestroyWindow(top);
}

/* keyboard input reaches the focus window, not the toplevel */
static void test_key_focus(void)
{
    typedef BOOL (WINAPI *inject_t)(UINT evdev, BOOL down, UINT utf32);
    inject_t inject = (inject_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaInjectKey");
    if (!inject || !inject(0, FALSE, 0)) { printf("repaint: no key hook (TITANIA_TEST_HOOKS=1)\n"); return; }
    HWND top = CreateWindowExW(0, L"RepaintCount", L"keys", WS_POPUP | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND edit = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE, 10, 10, 100, 20, top, NULL, NULL, NULL);
    SetForegroundWindow(top);
    SetFocus(edit);
    pump();
    inject(30 /* KEY_A */, TRUE, 'a'); inject(30, FALSE, 0);
    pump();
    WCHAR buf[8] = { 0 };
    GetWindowTextW(edit, buf, 8);
    CHECK(!wcscmp(buf, L"a"));   /* bug: keys went to the toplevel window */
    DestroyWindow(top);
}

static LRESULT CALLBACK solid_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        RECT r; GetClientRect(h, &r);
        HBRUSH b = CreateSolidBrush((COLORREF)GetWindowLongPtrW(h, GWLP_USERDATA));
        FillRect(dc, &r, b); DeleteObject(b);
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static void wait_ms(int ms) { DWORD end = GetTickCount() + (DWORD)ms; while ((int)(end - GetTickCount()) > 0) { pump(); Sleep(10); } }
static HWND solid(DWORD style, HWND parent, COLORREF c, int x, int y, int w, int h)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = solid_proc; wc.lpszClassName = L"RepaintSolid";
    RegisterClassW(&wc);
    HWND r = CreateWindowExW(0, L"RepaintSolid", L"repaint", style, x, y, w, h, parent, NULL, NULL, NULL);
    SetWindowLongPtrW(r, GWLP_USERDATA, (LONG_PTR)c);
    InvalidateRect(r, NULL, TRUE);
    return r;
}
/* shown, painted, hidden, shown again (and resized while hidden) without waiting */
static int reshow(void)
{
    for (int round = 0; round < 3; round++) {
        HWND w = solid(WS_OVERLAPPEDWINDOW, NULL, RGB(0x20, 0x60, 0xA0), 50, 50, 300, 200);
        ShowWindow(w, SW_SHOW); UpdateWindow(w); wait_ms(300);
        ShowWindow(w, SW_HIDE);
        SetWindowPos(w, NULL, 0, 0, 320 + round * 10, 220, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        ShowWindow(w, SW_SHOW); UpdateWindow(w);   /* painted before the compositor configured it again */
        wait_ms(200);
        ShowWindow(w, SW_HIDE); ShowWindow(w, SW_SHOW); wait_ms(200);
        DestroyWindow(w);
    }
    printf("RESHOW OK\n");
    return 0;
}
/* a combo box's list opens over a coloured panel and closes again */
static int combo_shot(int ms)
{
    HWND top = solid(WS_POPUP | WS_VISIBLE, NULL, RGB(0xF0, 0xF0, 0xF0), 0, 0, 300, 220);
    HWND panel = solid(WS_CHILD | WS_VISIBLE, top, RGB(0x10, 0xB0, 0x50), 10, 60, 280, 150);
    HWND combo = CreateWindowExW(0, L"COMBOBOX", NULL, WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL, 10, 20, 280, 200, top, (HMENU)5, NULL, NULL);
    for (int i = 0; i < 12; i++) SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)L"item");
    SendMessageW(combo, CB_SETCURSEL, 0, 0);
    (void)panel;
    wait_ms(300);
    SendMessageW(combo, CB_SHOWDROPDOWN, TRUE, 0); wait_ms(300);
    SendMessageW(combo, CB_SHOWDROPDOWN, FALSE, 0);
    wait_ms(ms);
    DestroyWindow(top);
    printf("COMBOSHOT OK\n");
    return 0;
}

/* frames painted while the compositor holds every buffer reach the surface when it gives one back:
 * KWin holds buffers until its next frame, and Titania dropped such frames, so Inno Setup's wizard
 * page after Next stayed white or half-drawn until something else repainted the window */
static void test_held_buffers(void)
{
    typedef BOOL (WINAPI *hold_t)(HWND, BOOL);
    typedef DWORD (WINAPI *pixel_t)(HWND, int, int);
    HMODULE u = GetModuleHandleW(L"user32.dll");
    hold_t hold = (hold_t)GetProcAddress(u, "TitaniaWlTestHold");
    pixel_t pixel = (pixel_t)GetProcAddress(u, "TitaniaWlFramePixel");
    HWND top = solid(WS_POPUP | WS_VISIBLE, NULL, RGB(0xF0, 0xF0, 0xF0), 0, 0, 200, 120);
    HWND page1 = solid(WS_CHILD | WS_VISIBLE, top, RGB(0xFF, 0x00, 0x00), 0, 0, 200, 80);
    HWND page2 = solid(WS_CHILD, top, RGB(0x00, 0x00, 0xFF), 0, 0, 200, 80);
    wait_ms(300);
    if (!hold || !pixel || !hold(top, TRUE)) { printf("repaint: no buffer hook (Wayland and TITANIA_TEST_HOOKS=1)\n"); DestroyWindow(top); return; }
    hold(top, FALSE); wait_ms(100);
    CHECK(pixel(top, 50, 40) == 0xFF0000 && pixel(top, 50, 100) == 0xF0F0F0);   /* page 1 on screen */
    hold(top, TRUE);
    ShowWindow(page1, SW_HIDE); ShowWindow(page2, SW_SHOW);   /* the page swap of a wizard's Next */
    UpdateWindow(top); pump();
    CHECK(pixel(top, 50, 40) == 0xFF0000);   /* nothing could be committed yet */
    hold(top, FALSE); wait_ms(100);
    CHECK(pixel(top, 50, 40) == 0x0000FF && pixel(top, 50, 100) == 0xF0F0F0);   /* bug: the held frame was dropped */
    DestroyWindow(top);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "reshow")) return reshow();
    if (argc > 2 && !strcmp(argv[1], "combo")) return combo_shot(atoi(argv[2]));
    test_invalidation();
    test_key_focus();
    test_held_buffers();
    if (!fails) printf("REPAINT OK\n");
    return fails;
}
