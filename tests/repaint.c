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
 *    opens and closes and the window stays N ms for a screenshot: the panel is whole again.
 * and from 4Classic's launcher: update regions (the erase and the paint touch only what was
 * invalidated, WS_CLIPCHILDREN/WS_CLIPSIBLINGS), only finished frames presented (frame hook), dragging
 * a borderless window (xdg_toplevel.move/resize through the pointer hooks). */
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <windows.h>
#include <commctrl.h>
#include "test_hooks.h"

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
    if (!inject || !inject(0, FALSE, 0)) { CHECK(!test_hooks_on()); printf("repaint: no key hook (TITANIA_TEST_HOOKS=1)\n"); return; }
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

static int solid_paints;   /* WM_PAINTs of solid() windows */
static LRESULT CALLBACK solid_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        solid_paints++;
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
    printf("COMBOSHOT SHOWN\n"); fflush(stdout);   /* the runner takes its screenshot now */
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
    if (!hold || !pixel || !hold(top, TRUE)) { CHECK((hold && pixel) || !test_hooks_on()); printf("repaint: no buffer hook (Wayland and TITANIA_TEST_HOOKS=1)\n"); DestroyWindow(top); return; }
    hold(top, FALSE); wait_ms(100);
    CHECK(pixel(top, 50, 40) == 0xFF0000 && pixel(top, 50, 100) == 0xF0F0F0);   /* page 1 on screen */
    hold(top, TRUE);
    ShowWindow(page1, SW_HIDE); ShowWindow(page2, SW_SHOW);   /* the page swap of a wizard's Next */
    UpdateWindow(top); pump();
    CHECK(pixel(top, 50, 40) == 0xFF0000);   /* nothing could be committed yet */
    hold(top, FALSE); wait_ms(100);
    CHECK(pixel(top, 50, 40) == 0x0000FF && pixel(top, 50, 100) == 0xF0F0F0);   /* bug: the held frame was dropped */
    /* Topic 363 H1: gdi_buf::busy refcount — double hold requires two releases before draining pending frame */
    hold(top, TRUE);
    hold(top, TRUE);
    ShowWindow(page2, SW_HIDE); ShowWindow(page1, SW_SHOW);
    UpdateWindow(top); pump();
    CHECK(pixel(top, 50, 40) == 0x0000FF);   /* still held (busy == 2) */
    hold(top, FALSE); wait_ms(50);
    CHECK(pixel(top, 50, 40) == 0x0000FF);   /* first release decrements 2 -> 1; must NOT drain yet */
    hold(top, FALSE); wait_ms(100);
    CHECK(pixel(top, 50, 40) == 0xFF0000 && pixel(top, 50, 100) == 0xF0F0F0);   /* second release drains pending frame */
    /* 363-review H1: repeated resize/attach_background while buffer is busy must not bump busy++ and starve release */
    hold(top, TRUE);
    for (int i = 1; i <= 5; i++) SetWindowPos(top, NULL, 0, 0, 200 + i, 120, SWP_NOMOVE | SWP_NOZORDER);
    ShowWindow(page1, SW_HIDE); ShowWindow(page2, SW_SHOW);
    UpdateWindow(top); pump();
    hold(top, FALSE); wait_ms(100);
    CHECK(pixel(top, 50, 40) == 0x0000FF && pixel(top, 50, 100) == 0xF0F0F0);
    /* Destroying a window while buffers are busy must retire them cleanly without protocol error */
    hold(top, TRUE);
    DestroyWindow(top);
}

/* ---- update regions: what InvalidateRect/RedrawWindow mark, what BeginPaint erases and clips to */
static int erases, erase_paints;
static RECT last_paint;
static int paint_twice;   /* WM_PAINT calls BeginPaint/EndPaint a second time, as MFC's CDialog::OnPaint + Default() do */
static LRESULT CALLBACK region_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_ERASEBKGND) {
        erases++;
        RECT r; GetClientRect(h, &r);
        HBRUSH b = CreateSolidBrush(RGB(0xFF, 0, 0));   /* the "erased" colour */
        FillRect((HDC)w, &r, b); DeleteObject(b);
        return 1;
    }
    if (m == WM_PAINT) {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        last_paint = ps.rcPaint;
        if (ps.fErase) erase_paints++;
        RECT r; GetClientRect(h, &r);
        HBRUSH b = CreateSolidBrush((COLORREF)GetWindowLongPtrW(h, GWLP_USERDATA));
        FillRect(dc, &r, b); DeleteObject(b);
        EndPaint(h, &ps);
        if (paint_twice) { BeginPaint(h, &ps); last_paint = ps.rcPaint; EndPaint(h, &ps); }
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static HWND region_win(DWORD style, HWND parent, COLORREF c, int x, int y, int w, int h)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = region_proc; wc.lpszClassName = L"RepaintRegion";
    RegisterClassW(&wc);
    HWND r = CreateWindowExW(0, L"RepaintRegion", NULL, style, x, y, w, h, parent, NULL, NULL, NULL);
    SetWindowLongPtrW(r, GWLP_USERDATA, (LONG_PTR)c);
    return r;
}
static COLORREF px(HWND h, int x, int y) { HDC dc = GetDC(h); COLORREF c = GetPixel(dc, x, y); ReleaseDC(h, dc); return c; }
static void fill(HWND h, COLORREF c) { HDC dc = GetDC(h); RECT r; GetClientRect(h, &r); HBRUSH b = CreateSolidBrush(c); FillRect(dc, &r, b); DeleteObject(b); ReleaseDC(h, dc); }

static void test_update_region(void)
{
    const COLORREF blue = RGB(0, 0, 0xFF), green = RGB(0, 0xFF, 0), grey = RGB(0x80, 0x80, 0x80);
    HWND top = region_win(WS_POPUP | WS_VISIBLE, NULL, blue, 0, 0, 200, 150);
    pump(); pump();
    RECT r, u;
    /* InvalidateRect with a rectangle: the update region is that rectangle, BeginPaint's rcPaint too,
     * and the erase and the paint touch nothing else (bug: Titania repainted and erased the whole
     * window for every invalidation; 4Classic's launcher flickered all over at each progress step) */
    fill(top, grey); pump();
    SetRect(&r, 10, 20, 50, 60);
    CHECK(InvalidateRect(top, &r, TRUE));
    CHECK(GetUpdateRect(top, &u, FALSE) && EqualRect(&u, &r));
    HRGN rgn = CreateRectRgn(0, 0, 0, 0);
    CHECK(GetUpdateRgn(top, rgn, FALSE) == SIMPLEREGION);
    erases = 0; pump();
    CHECK(erases == 1 && EqualRect(&last_paint, &r));
    CHECK(px(top, 30, 40) == blue && px(top, 100, 100) == grey && px(top, 9, 40) == grey);
    CHECK(!GetUpdateRect(top, &u, FALSE) && IsRectEmpty(&u));
    CHECK(GetUpdateRgn(top, rgn, FALSE) == NULLREGION);
    /* two rectangles: a complex region; ValidateRect takes one of them away */
    RECT r2 = { 100, 100, 120, 120 };
    InvalidateRect(top, &r, FALSE); InvalidateRect(top, &r2, FALSE);
    CHECK(GetUpdateRgn(top, rgn, FALSE) == COMPLEXREGION);
    CHECK(ValidateRect(top, &r));
    CHECK(GetUpdateRect(top, &u, FALSE) && EqualRect(&u, &r2));
    /* bErase FALSE: no WM_ERASEBKGND, fErase FALSE */
    erases = erase_paints = 0; pump();
    CHECK(erases == 0 && erase_paints == 0 && EqualRect(&last_paint, &r2));
    /* InvalidateRgn: the region itself */
    HRGN two = CreateRectRgn(0, 0, 10, 10), b = CreateRectRgn(60, 60, 70, 70);
    CombineRgn(two, two, b, RGN_OR);
    fill(top, grey);
    CHECK(InvalidateRgn(top, two, TRUE));
    pump();
    CHECK(px(top, 5, 5) == blue && px(top, 65, 65) == blue && px(top, 30, 30) == grey);
    DeleteObject(two); DeleteObject(b);
    /* a second BeginPaint in the same WM_PAINT finds nothing to paint and erases nothing (bug: it
     * erased the whole window again after the first one had painted it, and that frame was shown) */
    paint_twice = 1; erases = 0;
    InvalidateRect(top, NULL, TRUE); pump();
    CHECK(erases == 1 && IsRectEmpty(&last_paint) && px(top, 100, 100) == blue);
    paint_twice = 0;
    /* RDW_INTERNALPAINT: a WM_PAINT with an empty update region; RDW_VALIDATE|RDW_NOINTERNALPAINT cancels it */
    SetRect(&last_paint, 1, 1, 2, 2);
    CHECK(RedrawWindow(top, NULL, NULL, RDW_INTERNALPAINT)); pump();
    CHECK(IsRectEmpty(&last_paint));
    SetRect(&last_paint, 1, 1, 2, 2);
    RedrawWindow(top, NULL, NULL, RDW_INTERNALPAINT); RedrawWindow(top, NULL, NULL, RDW_VALIDATE | RDW_NOINTERNALPAINT); pump();
    CHECK(last_paint.left == 1);
    /* RDW_ERASENOW erases at once and leaves the paint for later; RDW_UPDATENOW paints at once */
    erases = 0; SetRect(&last_paint, 1, 1, 2, 2);
    RedrawWindow(top, &r, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ERASENOW);
    CHECK(erases == 1 && last_paint.left == 1 && px(top, 30, 40) == RGB(0xFF, 0, 0));
    erases = 0;
    RedrawWindow(top, NULL, NULL, RDW_UPDATENOW);
    CHECK(erases == 0 && EqualRect(&last_paint, &r) && px(top, 30, 40) == blue);
    /* failures: no such window, no region handle */
    SetLastError(0);
    CHECK(!InvalidateRect((HWND)0xdead0, &r, TRUE) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0);
    CHECK(!GetUpdateRect((HWND)0xdead0, &u, FALSE) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    CHECK(GetUpdateRgn(top, (HRGN)0xdead0, FALSE) == ERROR);
    /* RedrawWindow/InvalidateRgn/ValidateRgn with a handle that is no region: FALSE and nothing changes
     * (Wine's NtUserRedrawWindow fails when it cannot read the region; ReactOS also sets
     * ERROR_INVALID_HANDLE). Bug: the bad handle counted as NULL, the whole window */
    ValidateRect(top, NULL);
    HBRUSH notrgn = CreateSolidBrush(0);
    SetLastError(0);
    CHECK(!RedrawWindow(top, NULL, (HRGN)0xdead0, RDW_INVALIDATE | RDW_ERASE) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!GetUpdateRect(top, NULL, FALSE));
    CHECK(!InvalidateRgn(top, (HRGN)notrgn, TRUE) && !GetUpdateRect(top, NULL, FALSE));
    InvalidateRect(top, NULL, FALSE);
    CHECK(!ValidateRgn(top, (HRGN)0xdead0) && GetUpdateRect(top, NULL, FALSE));
    ValidateRect(top, NULL);
    DeleteObject(notrgn);
    CHECK(!ValidateRect((HWND)0xdead0, NULL));

    /* WS_CLIPCHILDREN: the parent's erase and paint leave the child alone; without it they cover the
     * child, and the child paints again */
    HWND child = region_win(WS_CHILD | WS_VISIBLE, top, green, 40, 40, 60, 40);
    pump();
    SetWindowLongW(top, GWL_STYLE, GetWindowLongW(top, GWL_STYLE) | WS_CLIPCHILDREN);
    erases = 0; InvalidateRect(top, NULL, TRUE);
    CHECK(!GetUpdateRect(child, NULL, FALSE));
    pump();
    CHECK(px(child, 10, 10) == green && px(top, 50, 50) == CLR_INVALID && px(top, 10, 10) == blue);
    SetWindowLongW(top, GWL_STYLE, GetWindowLongW(top, GWL_STYLE) & ~WS_CLIPCHILDREN);
    SetRect(&r, 0, 0, 60, 60);   /* half over the child */
    InvalidateRect(top, &r, TRUE);
    CHECK(GetUpdateRect(child, &u, FALSE) && u.left == 0 && u.top == 0 && u.right == 20 && u.bottom == 20);   /* in the child's coordinates */
    pump();
    CHECK(px(top, 50, 50) == green && px(top, 90, 70) == green);
    /* GetDC clips the children away with WS_CLIPCHILDREN only */
    SetWindowLongW(top, GWL_STYLE, GetWindowLongW(top, GWL_STYLE) | WS_CLIPCHILDREN);
    fill(top, grey);
    CHECK(px(child, 10, 10) == green && px(top, 50, 50) == CLR_INVALID && px(top, 10, 10) == grey);
    SetWindowLongW(top, GWL_STYLE, GetWindowLongW(top, GWL_STYLE) & ~WS_CLIPCHILDREN);
    /* WS_CLIPSIBLINGS: a child does not draw over the sibling above it */
    HWND over = region_win(WS_CHILD | WS_VISIBLE, top, RGB(0xFF, 0xFF, 0), 70, 50, 50, 50);   /* created last: below `child` */
    SetWindowPos(over, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);                         /* now above it */
    pump();
    SetWindowLongW(child, GWL_STYLE, GetWindowLongW(child, GWL_STYLE) | WS_CLIPSIBLINGS);
    fill(child, grey);
    CHECK(px(top, 80, 60) == green && px(top, 50, 50) == grey);   /* Windows 11 26100: green, raising a window without WS_CLIPSIBLINGS repaints nothing */
    SetWindowLongW(child, GWL_STYLE, GetWindowLongW(child, GWL_STYLE) & ~WS_CLIPSIBLINGS);
    fill(child, grey);
    CHECK(px(top, 80, 60) == grey);   /* without the style it may */
    DestroyWindow(over);
    /* RDW_UPDATENOW paints the parent before its children, synchronously */
    InvalidateRect(child, NULL, TRUE); InvalidateRect(top, NULL, TRUE);
    RedrawWindow(top, NULL, NULL, RDW_UPDATENOW | RDW_ALLCHILDREN);
    CHECK(!GetUpdateRect(top, NULL, FALSE) && !GetUpdateRect(child, NULL, FALSE) && px(top, 50, 50) == green && px(top, 10, 10) == blue);
    DeleteObject(rgn);
    DestroyWindow(top);
}

/* ---- the update region read by another thread: GetDCEx(DCX_INTERSECTUPDATE) on one thread while the
 * window's own thread invalidates, validates and destroys it. Bug: the DC clip copied the window's update
 * region without user32's lock, racing with InvalidateRect growing it (pixman reallocates the rectangles)
 * and with DestroyWindow freeing it: a use after free that crashed or clipped to garbage. */
static volatile HWND race_win;
static volatile LONG race_stop, race_bad, race_dcs;
static DWORD WINAPI update_reader(void *arg)
{
    (void)arg;
    while (!race_stop) {
        HWND h = race_win;
        if (!h) continue;
        HDC dc = GetDCEx(h, NULL, DCX_INTERSECTUPDATE | DCX_CACHE);
        if (!dc) continue;
        RECT b;
        int k = GetClipBox(dc, &b);
        /* the clip is the update region inside the 300x200 client area, or empty */
        if (k == ERROR || (k != NULLREGION && (b.left < 0 || b.top < 0 || b.right > 300 || b.bottom > 200))) InterlockedIncrement(&race_bad);
        ReleaseDC(h, dc);
        InterlockedIncrement(&race_dcs);
    }
    return 0;
}
static void test_update_region_race(void)
{
    race_stop = race_bad = race_dcs = 0; race_win = NULL;
    HANDLE t[2];
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, update_reader, NULL, 0, NULL);
    DWORD end = GetTickCount() + 1500;
    int rounds = 0;
    while ((LONG)(GetTickCount() - end) < 0) {
        HWND h = region_win(WS_POPUP, NULL, RGB(0, 0, 0xFF), 0, 0, 300, 200);
        race_win = h;
        for (int k = 0; k < 4; k++) {
            /* many disjoint rectangles: the region's rectangle array grows (and moves) on every union */
            for (int y = 0; y < 200; y += 4) for (int x = (y / 4) & 1; x < 300; x += 12) { RECT r = { x, y, x + 3, y + 2 }; InvalidateRect(h, &r, FALSE); }
            ValidateRect(h, NULL);
        }
        for (int y = 0; y < 200; y += 4) { RECT r = { y, y, y + 2, y + 3 }; InvalidateRect(h, &r, FALSE); }
        DestroyWindow(h);   /* frees the update region while the readers may be copying it */
        rounds++;
    }
    race_win = NULL; race_stop = 1;
    WaitForMultipleObjects(2, t, TRUE, 5000);
    CloseHandle(t[0]); CloseHandle(t[1]);
    CHECK(race_bad == 0);
    if (rounds < 5 || race_dcs < 20) printf("race: %d rounds, %ld DCs\n", rounds, (long)race_dcs);
    CHECK(rounds >= 5 && race_dcs >= 20);   /* the race was run (Wayland windows are slower to make) */
}

/* ---- presentation: only finished frames reach the screen. The launcher's pattern: a dialog without
 * WS_CLIPCHILDREN whose WM_ERASEBKGND paints red, a child painted green over it, and on every
 * progress step RedrawWindow(dialog, rect over the child, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN
 * | RDW_UPDATENOW) or an InvalidateRect the message loop paints. Every frame committed to the surface
 * shows the child green: the erased, not yet painted state is never presented. */
typedef int (WINAPI *frames_t)(HWND, int, int, DWORD *, RECT *, int);
static void test_finished_frames(void)
{
    frames_t frames = (frames_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFrames");
    HWND top = region_win(WS_POPUP | WS_VISIBLE, NULL, RGB(0, 0, 0xFF), 0, 0, 240, 160);
    HWND bar = region_win(WS_CHILD | WS_VISIBLE, top, RGB(0, 0xFF, 0), 20, 100, 200, 20);
    wait_ms(300);
    if (!frames || frames(top, 30, 110, NULL, NULL, 0) < 0) { CHECK(frames || !test_hooks_on()); printf("repaint: no frame hook (Wayland and TITANIA_TEST_HOOKS=1)\n"); DestroyWindow(top); return; }
    DWORD pix[64]; RECT dmg[64];
    RECT area = { 10, 95, 230, 125 };
    int n, red = 0;
    /* RDW_UPDATENOW: one frame per step, damage only the invalidated area */
    for (int i = 0; i < 20; i++) {
        RedrawWindow(top, &area, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
        Sleep(5);
    }
    n = frames(top, -1, 0, pix, dmg, 64);
    for (int i = 0; i < n && i < 64; i++) if (pix[i] != 0x00FF00) red++;
    CHECK(n >= 1 && n <= 20);
    CHECK(red == 0);   /* bug: the dialog's erase was presented before the child painted again */
    for (int i = 0; i < n && i < 64; i++) CHECK(dmg[i].left >= 10 && dmg[i].top >= 95 && dmg[i].right <= 230 && dmg[i].bottom <= 125);
    /* the message loop paints: parent and child in one batch, one frame */
    red = 0;
    for (int i = 0; i < 10; i++) { InvalidateRect(top, NULL, TRUE); pump(); }
    n = frames(top, -1, 0, pix, dmg, 64);
    for (int i = 0; i < n && i < 64; i++) if (pix[i] != 0x00FF00) red++;
    CHECK(n >= 1 && n <= 10 && red == 0);
    /* MFC's double BeginPaint does not present an erased dialog */
    paint_twice = 1; red = 0;
    for (int i = 0; i < 10; i++) RedrawWindow(top, &area, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
    n = frames(top, -1, 0, pix, dmg, 64);
    for (int i = 0; i < n && i < 64; i++) if (pix[i] != 0x00FF00) red++;
    CHECK(n >= 1 && red == 0);
    paint_twice = 0;
    /* a single paint is presented when the queue is empty again (no added frame of latency) */
    wait_ms(100); frames(top, -1, 0, NULL, NULL, 0);
    InvalidateRect(bar, NULL, FALSE);
    MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    wait_ms(100);   /* the compositor may still hold the buffers: the frame is committed on their release */
    CHECK(frames(top, -1, 0, NULL, NULL, 0) == 1);
    /* a progress bar step repaints the bar (its whole client rect, as Windows: Wine comctl32 progress.c test_redraw,
     * last_paint_rect == client_rect), not the window around it */
    void (WINAPI *init_cc)(void) = (void (WINAPI *)(void))GetProcAddress(LoadLibraryW(L"comctl32.dll"), "InitCommonControls");
    if (init_cc) init_cc();
    HWND pb = CreateWindowExW(0, L"msctls_progress32", NULL, WS_CHILD | WS_VISIBLE | PBS_SMOOTH, 20, 20, 200, 20, top, NULL, NULL, NULL);
    SendMessageW(pb, PBM_SETPOS, 50, 0);
    wait_ms(100);
    frames(top, -1, 0, NULL, NULL, 0);
    SendMessageW(pb, PBM_SETPOS, 60, 0);
    wait_ms(100);   /* a frame the compositor's held buffers delayed */
    n = frames(top, -1, 0, pix, dmg, 64);
    CHECK(n == 1 && dmg[0].left >= 20 && dmg[0].right <= 220 && dmg[0].top >= 20 && dmg[0].bottom <= 40);   /* the bar at 20,20 200x20 */
    DestroyWindow(top);
}

/* ---- moving a borderless window: 4Classic's launcher sends WM_NCLBUTTONDOWN(HTCAPTION) from its
 * WM_LBUTTONDOWN. On Wayland the compositor moves the toplevel (xdg_toplevel.move with the press's
 * serial); the window got the Windows message sequence around it and no stuck button. */
typedef BOOL (WINAPI *ptr_t)(HWND, int, int, UINT, BOOL, UINT);
typedef int (WINAPI *grab_t)(UINT *, int *);
static ptr_t inject_ptr;
static int move_mode;   /* 0 HTCAPTION via WM_NCLBUTTONDOWN, 1 SetCapture + SetWindowPos tracking */
static UINT move_log[32]; static int move_n;
static POINT drag_from;
static LRESULT CALLBACK drag_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_ENTERSIZEMOVE: case WM_EXITSIZEMOVE: case WM_CAPTURECHANGED: case WM_LBUTTONUP:
        if (move_n < 32) move_log[move_n++] = m;
        break;
    case WM_LBUTTONDOWN:
        if (move_n < 32) move_log[move_n++] = m;
        if (move_mode == 0) SendMessageW(h, WM_NCLBUTTONDOWN, HTCAPTION, l);   /* as the launcher does */
        else { SetCapture(h); GetCursorPos(&drag_from); }
        return 0;
    case WM_MOUSEMOVE:
        if (move_mode == 1 && GetCapture() == h) {   /* moving the window by hand */
            POINT p; GetCursorPos(&p);
            RECT r; GetWindowRect(h, &r);
            if (p.x != drag_from.x || p.y != drag_from.y) SetWindowPos(h, NULL, r.left + p.x - drag_from.x, r.top + p.y - drag_from.y, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
            drag_from = p;
        }
        return 0;
    case WM_NCHITTEST: {
        LRESULT ht = DefWindowProcW(h, m, w, l);
        POINT p = { (short)LOWORD(l), (short)HIWORD(l) }; ScreenToClient(h, &p);
        RECT c; GetClientRect(h, &c);
        return ht == HTCLIENT && p.x >= c.right - 10 && p.y >= c.bottom - 10 ? HTBOTTOMRIGHT : ht;   /* a sizing grip of its own */
    }
    }
    return DefWindowProcW(h, m, w, l);
}
static HWND drag_win;
/* the compositor's move ends: the pointer is back, the release went to the compositor */
static DWORD WINAPI release_later(void *arg) { (void)arg; Sleep(200); inject_ptr(drag_win, 0, 0, 1, FALSE, 0); return 0; }
/* the compositor's resize: a configure with the resizing state, later one without it */
static DWORD WINAPI resize_ends_by_configure(void *arg) { (void)arg; Sleep(100); inject_ptr(drag_win, 0, 0, 2, FALSE, 0); Sleep(100); inject_ptr(drag_win, 0, 0, 3, FALSE, 0); return 0; }
static void test_move(void)
{
    HMODULE u = GetModuleHandleW(L"user32.dll");
    inject_ptr = (ptr_t)GetProcAddress(u, "TitaniaWlTestPointer");
    grab_t grab = (grab_t)GetProcAddress(u, "TitaniaWlTestGrab");
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = drag_proc; wc.lpszClassName = L"RepaintDrag";
    RegisterClassW(&wc);
    drag_win = CreateWindowExW(0, L"RepaintDrag", L"drag", WS_POPUP | WS_THICKFRAME | WS_VISIBLE, 100, 100, 200, 100, NULL, NULL, NULL, NULL);
    wait_ms(300);
    if (!inject_ptr || !grab || !inject_ptr(drag_win, 60, 60, 0, FALSE, 0)) { CHECK((inject_ptr && grab) || !test_hooks_on()); printf("repaint: no pointer hook (Wayland and TITANIA_TEST_HOOKS=1)\n"); DestroyWindow(drag_win); return; }
    RECT before; GetWindowRect(drag_win, &before);
    UINT serial = 0; int edges = -1;
    int g0 = grab(NULL, NULL);
    /* HTCAPTION: the press's serial goes to xdg_toplevel.move; WM_ENTERSIZEMOVE, the capture,
     * WM_CAPTURECHANGED and WM_EXITSIZEMOVE come around it, no WM_LBUTTONUP after it */
    move_mode = 0; move_n = 0;
    inject_ptr(drag_win, 60, 60, 0x110, TRUE, 4242);
    HANDLE t = CreateThread(NULL, 0, release_later, (void *)(UINT_PTR)4243, 0, NULL);
    wait_ms(400);
    WaitForSingleObject(t, 2000); CloseHandle(t);
    CHECK(grab(&serial, &edges) == g0 + 1 && serial == 4242 && edges == 0);   /* bug: nothing moved the window */
    CHECK(move_n == 4 && move_log[0] == WM_LBUTTONDOWN && move_log[1] == WM_ENTERSIZEMOVE && move_log[2] == WM_CAPTURECHANGED && move_log[3] == WM_EXITSIZEMOVE);
    CHECK(!(GetKeyState(VK_LBUTTON) & 0x8000) && !(GetAsyncKeyState(VK_LBUTTON) & 0x8000) && GetCapture() == NULL);
    RECT after; GetWindowRect(drag_win, &after);
    CHECK(EqualRect(&before, &after));   /* Wayland reports no position: what the app sees stays consistent */
    /* the sizing grip: SC_SIZE + WMSZ_BOTTOMRIGHT, xdg_toplevel.resize with the bottom-right edge */
    move_n = 0;
    RECT cr; GetClientRect(drag_win, &cr);
    inject_ptr(drag_win, cr.right - 5, cr.bottom - 5, 0x110, TRUE, 4300);
    t = CreateThread(NULL, 0, release_later, (void *)(UINT_PTR)4301, 0, NULL);
    wait_ms(400);
    WaitForSingleObject(t, 2000); CloseHandle(t);
    CHECK(grab(&serial, &edges) == g0 + 2 && serial == 4300 && edges == 10 /* XDG_TOPLEVEL_RESIZE_EDGE_BOTTOM_RIGHT */);
    CHECK(move_n == 3 && move_log[0] == WM_ENTERSIZEMOVE && move_log[2] == WM_EXITSIZEMOVE);   /* the grip is non-client: no WM_LBUTTONDOWN */
    /* a resize that ends with the pointer outside the window: no wl_pointer.enter comes back, the
     * configure without the resizing state ends it (bug: the modal loop kept running, WM_EXITSIZEMOVE
     * only came when the pointer next entered the window) */
    wait_ms(GetDoubleClickTime() + 100);   /* not a double click on the grip */
    move_n = 0;
    inject_ptr(drag_win, cr.right - 5, cr.bottom - 5, 0x110, TRUE, 4310);
    t = CreateThread(NULL, 0, resize_ends_by_configure, NULL, 0, NULL);
    wait_ms(400);
    WaitForSingleObject(t, 2000); CloseHandle(t);
    CHECK(grab(&serial, &edges) == g0 + 3 && serial == 4310 && edges == 10);
    CHECK(move_n == 3 && move_log[0] == WM_ENTERSIZEMOVE && move_log[2] == WM_EXITSIZEMOVE);
    inject_ptr(drag_win, 60, 60, 0x110, FALSE, 4311);   /* the release (it went to the compositor) */
    pump(); move_n = 0;
    /* no button held (a click already over, SC_MOVE from the keyboard): nothing starts */
    move_n = 0;
    SendMessageW(drag_win, WM_SYSCOMMAND, SC_MOVE | HTCAPTION, 0);
    CHECK(grab(NULL, NULL) == g0 + 3 && move_n == 0);
    /* an application dragging by hand (SetCapture, SetWindowPos on every mouse move): the first move
     * starts the compositor's move, and when it ends the capture window gets its WM_LBUTTONUP */
    move_mode = 1; move_n = 0;
    inject_ptr(drag_win, 60, 60, 0x110, TRUE, 4400);
    wait_ms(50);
    inject_ptr(drag_win, 70, 65, 0, FALSE, 0);
    wait_ms(50);
    CHECK(grab(&serial, NULL) == g0 + 4 && serial == 4400);
    GetWindowRect(drag_win, &after);
    CHECK(EqualRect(&before, &after));
    t = CreateThread(NULL, 0, release_later, (void *)(UINT_PTR)4401, 0, NULL);
    wait_ms(400);
    WaitForSingleObject(t, 2000); CloseHandle(t);
    int ups = 0; for (int i = 0; i < move_n; i++) if (move_log[i] == WM_LBUTTONUP) ups++;
    CHECK(ups == 1 && !(GetKeyState(VK_LBUTTON) & 0x8000));
    ReleaseCapture();
    DestroyWindow(drag_win);
    /* a window destroyed while the compositor moves it: the move ends with it. Bug: the Wayland layer
     * kept the dead window as the grab's owner, its end never reached user32, and the next window
     * an application dragged by hand never started a compositor move again */
    drag_win = CreateWindowExW(0, L"RepaintDrag", L"drag", WS_POPUP | WS_VISIBLE, 100, 100, 200, 100, NULL, NULL, NULL, NULL);
    wait_ms(300);
    move_mode = 1; move_n = 0;
    inject_ptr(drag_win, 60, 60, 0x110, TRUE, 4500);
    wait_ms(50);
    inject_ptr(drag_win, 70, 65, 0, FALSE, 0);
    wait_ms(50);
    CHECK(grab(&serial, NULL) == g0 + 5 && serial == 4500);
    DestroyWindow(drag_win);   /* mid-move */
    CHECK(GetCapture() == NULL);
    drag_win = CreateWindowExW(0, L"RepaintDrag", L"drag", WS_POPUP | WS_VISIBLE, 100, 100, 200, 100, NULL, NULL, NULL, NULL);
    wait_ms(300);
    inject_ptr(drag_win, 60, 60, 0x110, FALSE, 4501);   /* the release (it went to the compositor) */
    pump(); move_n = 0;
    inject_ptr(drag_win, 60, 60, 0x110, TRUE, 4502);
    wait_ms(50);
    inject_ptr(drag_win, 70, 65, 0, FALSE, 0);
    wait_ms(50);
    CHECK(grab(&serial, NULL) == g0 + 6 && serial == 4502);
    t = CreateThread(NULL, 0, release_later, NULL, 0, NULL);
    wait_ms(400);
    WaitForSingleObject(t, 2000); CloseHandle(t);
    ups = 0; for (int i = 0; i < move_n; i++) if (move_log[i] == WM_LBUTTONUP) ups++;
    CHECK(ups == 1 && !(GetKeyState(VK_LBUTTON) & 0x8000));
    ReleaseCapture();
    DestroyWindow(drag_win);
}

/* "layered": SetLayeredWindowAttributes / GetLayeredWindowAttributes / UpdateLayeredWindow(Indirect) and
 * SetWindowRgn / GetWindowRgn (topic 99; bug: stubs that returned success). The checks on what reaches the
 * surface need Wayland and TITANIA_TEST_HOOKS=1; TITANIA_TEST_NO_ALPHA_MODIFIER=1 hides wp_alpha_modifier_v1. */
typedef BOOL (WINAPI *compose_t)(HWND, int, int, DWORD *, DWORD *, int *);
static compose_t compose;
static DWORD lw_mult; static int lw_rects;
static DWORD lw_px(HWND h, int x, int y)   /* the pixel (ARGB) of the last frame; lw_mult, lw_rects: the rest */
{
    DWORD a = 0xDEADBEEF; lw_mult = 0; lw_rects = -2;
    if (!compose(h, x, y, &a, &lw_mult, &lw_rects)) a = 0xDEADBEEF;
    printf("  layered (%d,%d): %08lx multiplier %08lx input rects %d\n", x, y, (unsigned long)a, (unsigned long)lw_mult, lw_rects);
    return a;
}
static int layered(void)
{
    compose = (compose_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestCompose");
    const char *noam = getenv("TITANIA_TEST_NO_ALPHA_MODIFIER");
    BOOL may_modify = !(noam && noam[0] == '1');
    COLORREF key = 0; BYTE alpha = 0; DWORD flags = 0, argb = 0, dummy;
    int rects;
    /* the API rules (Wine's tests, run on Windows) */
    HWND h = solid(WS_POPUP | WS_VISIBLE, NULL, RGB(0x40, 0x80, 0xC0), 10, 10, 120, 80);
    SetLastError(0xdeadbeef);
    CHECK(!SetLayeredWindowAttributes(h, 0, 128, LWA_ALPHA) && GetLastError() == ERROR_INVALID_PARAMETER);   /* not layered */
    CHECK(!GetLayeredWindowAttributes(h, &key, &alpha, &flags));
    SetLastError(0xdeadbeef);
    CHECK(!SetLayeredWindowAttributes((HWND)(ULONG_PTR)0x1234560, 0, 1, LWA_ALPHA) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetWindowLongW(h, GWL_EXSTYLE, GetWindowLongW(h, GWL_EXSTYLE) | WS_EX_LAYERED);
    CHECK(!GetLayeredWindowAttributes(h, &key, &alpha, &flags));   /* layered, not set up yet */
    CHECK(SetLayeredWindowAttributes(h, 0x123456, 128, LWA_ALPHA));
    CHECK(GetLayeredWindowAttributes(h, &key, &alpha, &flags) && key == 0 && alpha == 128 && flags == LWA_ALPHA);   /* bug: 255 */
    CHECK(SetLayeredWindowAttributes(h, 0x00FF00, 33, LWA_COLORKEY));
    CHECK(GetLayeredWindowAttributes(h, &key, &alpha, &flags) && key == 0x00FF00 && alpha == 128 && flags == LWA_COLORKEY);   /* alpha kept */
    {
        HDC m = CreateCompatibleDC(NULL); SIZE sz = { 120, 80 }; POINT p0 = { 0, 0 };
        SetLastError(0xdeadbeef);
        CHECK(!UpdateLayeredWindow(h, NULL, NULL, &sz, m, &p0, 0, NULL, ULW_OPAQUE) && GetLastError() == ERROR_INVALID_PARAMETER);   /* set up by the other one */
        DeleteDC(m);
    }
    /* what reaches the surface: the constant alpha by the alpha modifier, or multiplied into the pixels */
    CHECK(SetLayeredWindowAttributes(h, 0, 128, LWA_ALPHA));
    wait_ms(300);
    if (compose && compose(h, 0, 0, &argb, &dummy, &rects)) {
        argb = lw_px(h, 60, 40);
        BOOL modifier = lw_mult != 0xFFFFFFFFu;
        if (modifier) { CHECK(may_modify && lw_mult == 0x80808080u && (argb & 0xFFFFFF) == 0x4080C0); printf("layered: alpha modifier\n"); }
        else { CHECK(argb == 0x80204060u); printf("layered: premultiplied pixels\n"); }   /* alpha 0x80, the colour halved */
        CHECK(lw_rects == -1);
        /* only the alpha changes (a fade): the compositor's multiplier, no repaint (review 99 L3: every call
         * repainted the whole window); without the modifier the pixels are composed again */
        solid_paints = 0;
        CHECK(SetLayeredWindowAttributes(h, 0, 0x60, LWA_ALPHA));
        wait_ms(300);
        argb = lw_px(h, 60, 40);
        if (modifier) CHECK(solid_paints == 0 && lw_mult == 0x60606060u && (argb & 0xFFFFFF) == 0x4080C0);
        else CHECK(argb == 0x60183048u);
        CHECK(SetLayeredWindowAttributes(h, 0, 128, LWA_ALPHA));
        wait_ms(300);
        /* hidden and shown through a new wl_surface (the replace path of a hide with a paced frame queued,
         * forced by the pace hook): the alpha comes back on the new surface and a later change reaches it
         * (review 99 H1: the multiplier object of the given-up surface was kept: the window came back
         * opaque, and the next change was a protocol error that ended the connection) */
        typedef int (WINAPI *pace_t)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);
        pace_t pace = (pace_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestPace");
        LONGLONG po[17] = { 0 };
        CHECK(pace && pace(h, 0, po, 17, NULL, NULL) == 17);
        LONGLONG replaced = po[9];
        CHECK(pace && pace(h, 3, po, 17, NULL, NULL) == 0);
        ShowWindow(h, SW_HIDE); wait_ms(100);
        ShowWindow(h, SW_SHOW); wait_ms(400);
        CHECK(pace(h, 0, po, 17, NULL, NULL) == 17 && po[9] == replaced + 1);
        argb = lw_px(h, 60, 40);
        if (modifier) CHECK(lw_mult == 0x80808080u && (argb & 0xFFFFFF) == 0x4080C0);
        else CHECK(argb == 0x80204060u);
        CHECK(SetLayeredWindowAttributes(h, 0, 0x40, LWA_ALPHA));
        wait_ms(300);
        argb = lw_px(h, 60, 40);
        if (modifier) CHECK(lw_mult == 0x40404040u);
        else CHECK(argb == 0x40102030u);
        CHECK(IsWindow(h) && SetLayeredWindowAttributes(h, 0, 128, LWA_ALPHA));
        wait_ms(300);
        /* colour key: those pixels become transparent */
        CHECK(SetLayeredWindowAttributes(h, RGB(0x40, 0x80, 0xC0), 0, LWA_COLORKEY));
        wait_ms(300);
        CHECK(lw_px(h, 60, 40) == 0 && lw_mult == 0xFFFFFFFFu);
        /* clearing WS_EX_LAYERED: everything starts over (opaque again) */
        SetWindowLongW(h, GWL_EXSTYLE, GetWindowLongW(h, GWL_EXSTYLE) & ~WS_EX_LAYERED);
        CHECK(!GetLayeredWindowAttributes(h, &key, &alpha, &flags));
        InvalidateRect(h, NULL, TRUE); wait_ms(300);
        CHECK((lw_px(h, 60, 40) & 0xFFFFFF) == 0x4080C0 && lw_mult == 0xFFFFFFFFu);
        /* window region: transparent and no input outside it */
        CHECK(SetWindowRgn(h, CreateEllipticRgn(0, 0, 120, 80), TRUE) == 1);
        wait_ms(300);
        CHECK(lw_px(h, 60, 40) == 0xFF4080C0u);                  /* the centre: inside, opaque */
        CHECK(lw_px(h, 1, 1) == 0 && lw_rects > 1);              /* a corner: outside */
        CHECK(SetWindowRgn(h, NULL, TRUE) == 1);
        wait_ms(300);
        CHECK((lw_px(h, 1, 1) & 0xFFFFFF) == 0x4080C0 && lw_rects == -1);
    } else { CHECK(compose || !test_hooks_on()); printf("layered: no compose hook (Wayland and TITANIA_TEST_HOOKS=1), the surface is not checked\n"); }
    /* GetWindowRgn / GetWindowRgnBox, hit testing (no Wayland needed) */
    {
        HRGN q = CreateRectRgn(0, 0, 1, 1);
        CHECK(GetWindowRgn(h, q) == ERROR);                       /* none */
        CHECK(SetWindowRgn(h, CreateRectRgn(10, 10, 50, 30), FALSE) == 1);
        CHECK(GetWindowRgn(h, q) == SIMPLEREGION);
        RECT b = { 0 };
        CHECK(GetRgnBox(q, &b) == SIMPLEREGION && b.left == 10 && b.top == 10 && b.right == 50 && b.bottom == 30);
        CHECK(GetWindowRgnBox(h, &b) == SIMPLEREGION && b.left == 10 && b.right == 50);
        HRGN two = CreateRectRgn(0, 0, 10, 10), t2 = CreateRectRgn(20, 20, 30, 30);
        CombineRgn(two, two, t2, RGN_OR); DeleteObject(t2);
        CHECK(SetWindowRgn(h, two, FALSE) == 1);
        CHECK(GetWindowRgn(h, q) == COMPLEXREGION);
        CHECK(GetWindowRgn(h, (HRGN)(ULONG_PTR)0x1234) == ERROR);   /* not a region */
        SetLastError(0xdeadbeef);
        CHECK(SetWindowRgn((HWND)(ULONG_PTR)0x1234560, NULL, FALSE) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        CHECK(SetWindowRgn(h, NULL, FALSE) == 1 && GetWindowRgn(h, q) == ERROR);
        /* a child with a region: hit testing goes through where the region is not (bug: the whole rect hit) */
        HWND c = solid(WS_CHILD | WS_VISIBLE, h, RGB(0, 0, 0), 0, 0, 120, 80);
        CHECK(SetWindowRgn(c, CreateRectRgn(0, 0, 40, 40), FALSE) == 1);
        POINT in = { 20, 20 }, out = { 80, 60 };
        CHECK(ChildWindowFromPoint(h, in) == c && ChildWindowFromPoint(h, out) == h);
        CHECK(SetWindowRgn(c, NULL, FALSE) == 1 && ChildWindowFromPoint(h, out) == c);
        DeleteObject(q);
    }
    DestroyWindow(h);
    /* UpdateLayeredWindow(Indirect): its own set of rules */
    h = solid(WS_POPUP | WS_VISIBLE, NULL, RGB(0, 0, 0), 10, 10, 64, 64);
    HDC m = CreateCompatibleDC(NULL);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 64, -64, 1, 32, BI_RGB } };
    DWORD *bits = NULL;
    HBITMAP bm = CreateDIBSection(m, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    SelectObject(m, bm);
    for (int i = 0; i < 64 * 64; i++) bits[i] = i < 64 * 32 ? 0x80400000u : 0xFF00FF00u;   /* top: premultiplied half red, bottom: opaque green */
    SIZE sz = { 64, 64 }; POINT p0 = { 0, 0 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    SetLastError(0xdeadbeef);
    CHECK(!UpdateLayeredWindow(h, NULL, NULL, &sz, m, &p0, 0, &bf, ULW_ALPHA) && GetLastError() == ERROR_INVALID_PARAMETER);   /* not layered */
    SetWindowLongW(h, GWL_EXSTYLE, GetWindowLongW(h, GWL_EXSTYLE) | WS_EX_LAYERED);
    CHECK(UpdateLayeredWindow(h, NULL, NULL, &sz, m, &p0, 0, &bf, ULW_ALPHA));
    CHECK(!GetLayeredWindowAttributes(h, &key, &alpha, &flags));   /* set up by UpdateLayeredWindow: nothing to tell */
    SetLastError(0xdeadbeef);
    CHECK(!UpdateLayeredWindow(h, NULL, NULL, &sz, m, &p0, 0, &bf, ULW_ALPHA | ULW_EX_NORESIZE) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!UpdateLayeredWindow(h, NULL, NULL, &sz, m, &p0, 0, &bf, 0x100) && GetLastError() == ERROR_INVALID_PARAMETER);
    {
        UPDATELAYEREDWINDOWINFO info = { sizeof info, NULL, NULL, &sz, m, &p0, 0, &bf, ULW_ALPHA | ULW_EX_NORESIZE, NULL };
        CHECK(UpdateLayeredWindowIndirect(h, &info));
        SIZE small = { 63, 64 }; info.psize = &small; SetLastError(0);
        CHECK(!UpdateLayeredWindowIndirect(h, &info) && GetLastError() != 0);   /* no resize allowed */
        info.psize = &sz; info.cbSize--; SetLastError(0xdeadbeef);
        CHECK(!UpdateLayeredWindowIndirect(h, &info) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(!UpdateLayeredWindowIndirect(h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    wait_ms(300);
    if (compose && compose(h, 0, 0, &argb, &dummy, &rects)) {
        CHECK(lw_px(h, 10, 10) == 0x80400000u);                  /* per-pixel alpha as given */
        CHECK(lw_px(h, 10, 50) == 0xFF00FF00u);
        bf.SourceConstantAlpha = 128;                            /* times a constant alpha */
        CHECK(UpdateLayeredWindow(h, NULL, NULL, NULL, m, &p0, 0, &bf, ULW_ALPHA));
        wait_ms(300);
        argb = lw_px(h, 10, 50);
        if (lw_mult != 0xFFFFFFFFu) CHECK(may_modify && argb == 0xFF00FF00u && lw_mult == 0x80808080u);
        else CHECK(argb == 0x80008000u);
        CHECK(UpdateLayeredWindow(h, NULL, NULL, NULL, m, &p0, 0x0000FF00 /* COLORREF green */, NULL, ULW_COLORKEY));
        wait_ms(300);
        CHECK(lw_px(h, 10, 50) == 0);                            /* keyed out */
    }
    DeleteDC(m); DeleteObject(bm);
    DestroyWindow(h);
    printf(fails ? "LAYERED FAILED (%d)\n" : "LAYERED OK\n", fails);
    return fails != 0;
}

static void fill_rect_dc(HWND h, int l, int t, int r, int b, COLORREF c)
{
    HDC dc = GetDC(h);
    RECT rc = { l, t, r, b };
    HBRUSH br = CreateSolidBrush(c);
    FillRect(dc, &rc, br);
    DeleteObject(br);
    ReleaseDC(h, dc);
}
/* Rotated triple-buffered SHM partial updates (Topic 379):
 *  - disjoint partial draws across rotated SHM slots preserve every prior region (no stale pixels from 2 frames ago)
 *  - IntersectClipRect clamps dirty damage to the clipped sub-rect
 *  - held-buffer backpressure drains merged partial updates cleanly without losing earlier rects
 *  - resize and compose_gen changes force full damage, and subsequent draws resume tight partial damage */
static void test_partial_shm_rotation(void)
{
    typedef BOOL (WINAPI *hold_t)(HWND, BOOL);
    typedef DWORD (WINAPI *pixel_t)(HWND, int, int);
    HMODULE u = GetModuleHandleW(L"user32.dll");
    frames_t frames = (frames_t)GetProcAddress(u, "TitaniaWlTestFrames");
    hold_t hold = (hold_t)GetProcAddress(u, "TitaniaWlTestHold");
    pixel_t pixel = (pixel_t)GetProcAddress(u, "TitaniaWlFramePixel");
    compose_t cmp = (compose_t)GetProcAddress(u, "TitaniaWlTestCompose");
    HWND top = solid(WS_POPUP | WS_VISIBLE, NULL, RGB(0x20, 0x20, 0x20), 0, 0, 240, 160);
    wait_ms(300);
    if (!frames || !hold || !pixel || !cmp || frames(top, 120, 80, NULL, NULL, 0) < 0) {
        CHECK((frames && hold && pixel && cmp) || !test_hooks_on());
        printf("repaint: no partial-shm hooks (Wayland and TITANIA_TEST_HOOKS=1)\n");
        DestroyWindow(top);
        return;
    }
    DWORD pix[64]; RECT dmg[64];
    /* 1. Four disjoint partial draws rotating across SHM buffers 0 -> 1 -> 2 -> 0 -> 1 */
    fill_rect_dc(top, 10, 10, 50, 50, RGB(0xFF, 0x00, 0x00)); wait_ms(40);
    fill_rect_dc(top, 180, 10, 220, 50, RGB(0x00, 0xFF, 0x00)); wait_ms(40);
    fill_rect_dc(top, 10, 100, 50, 140, RGB(0x00, 0x00, 0xFF)); wait_ms(40);
    fill_rect_dc(top, 180, 100, 220, 140, RGB(0xFF, 0xFF, 0x00)); wait_ms(40);
    int n = frames(top, -1, 0, pix, dmg, 64);
    CHECK(n >= 1 && n <= 4);
    for (int i = 0; i < n && i < 64; i++)
        CHECK(dmg[i].right - dmg[i].left <= 40 && dmg[i].bottom - dmg[i].top <= 40);
    CHECK(pixel(top, 30, 30) == 0xFF0000);
    CHECK(pixel(top, 200, 30) == 0x00FF00);
    CHECK(pixel(top, 30, 120) == 0x0000FF);
    CHECK(pixel(top, 200, 120) == 0xFFFF00);
    CHECK(pixel(top, 120, 80) == 0x202020);
    /* 1b. Back-to-back rapid burst (exercises pending-frame coalescing under KWin backpressure) */
    fill_rect_dc(top, 10, 10, 30, 30, RGB(0xCC, 0x11, 0x22));
    fill_rect_dc(top, 200, 10, 220, 30, RGB(0x22, 0xCC, 0x11));
    fill_rect_dc(top, 10, 120, 30, 140, RGB(0x11, 0x22, 0xCC));
    fill_rect_dc(top, 200, 120, 220, 140, RGB(0xCC, 0xCC, 0x11));
    wait_ms(100);
    CHECK(pixel(top, 20, 20) == 0xCC1122 && pixel(top, 40, 40) == 0xFF0000);
    CHECK(pixel(top, 210, 20) == 0x22CC11 && pixel(top, 190, 40) == 0x00FF00);
    CHECK(pixel(top, 20, 130) == 0x1122CC && pixel(top, 40, 110) == 0x0000FF);
    CHECK(pixel(top, 210, 130) == 0xCCCC11 && pixel(top, 190, 110) == 0xFFFF00);
    CHECK(pixel(top, 120, 80) == 0x202020);
    /* Restore the 4 corners for subsequent checks */
    fill_rect_dc(top, 10, 10, 50, 50, RGB(0xFF, 0x00, 0x00));
    fill_rect_dc(top, 180, 10, 220, 50, RGB(0x00, 0xFF, 0x00));
    fill_rect_dc(top, 10, 100, 50, 140, RGB(0x00, 0x00, 0xFF));
    fill_rect_dc(top, 180, 100, 220, 140, RGB(0xFF, 0xFF, 0x00));
    wait_ms(100);
    /* 2. Clipped GetDC draw: FillRect over entire client clipped to [60,60,90,90] reports tight damage */
    frames(top, -1, 0, NULL, NULL, 0);
    {
        HDC dc = GetDC(top);
        RECT full_rc; GetClientRect(top, &full_rc);
        IntersectClipRect(dc, 60, 60, 90, 90);
        HBRUSH br = CreateSolidBrush(RGB(0x00, 0xFF, 0xFF));
        FillRect(dc, &full_rc, br);
        DeleteObject(br);
        ReleaseDC(top, dc);
    }
    wait_ms(100);
    n = frames(top, -1, 0, pix, dmg, 64);
    CHECK(n == 1 && dmg[0].left == 60 && dmg[0].top == 60 && dmg[0].right == 90 && dmg[0].bottom == 90);
    CHECK(pixel(top, 75, 75) == 0x00FFFF && pixel(top, 120, 80) == 0x202020);
    /* 2b. Topic 379 M1: child window (origin > 0) with INT_MAX/INT_MIN "infinite" clip region must not overflow and drop damage */
    {
        HWND ch = CreateWindowExW(0, L"RepaintCount", NULL, WS_CHILD | WS_VISIBLE, 20, 60, 30, 30, top, NULL, NULL, NULL);
        ValidateRect(ch, NULL); ValidateRect(top, NULL);
        wait_ms(40);
        frames(top, -1, 0, NULL, NULL, 0);
        HDC dc = GetDC(ch);
        HRGN inf1 = CreateRectRgn(0, 0, INT_MAX, INT_MAX);
        SelectClipRgn(dc, inf1);
        RECT cr = { 0, 0, 30, 30 };
        HBRUSH br = CreateSolidBrush(RGB(0x33, 0xCC, 0x99));
        FillRect(dc, &cr, br);
        DeleteObject(br);
        DeleteObject(inf1);
        ReleaseDC(ch, dc);
        wait_ms(60);
        n = frames(top, -1, 0, pix, dmg, 64);
        CHECK(n == 1 && dmg[0].left == 20 && dmg[0].top == 60 && dmg[0].right == 50 && dmg[0].bottom == 90);
        CHECK(pixel(top, 35, 75) == 0x33CC99);
        /* Also test negative-origin + near-INT_MAX clip region */
        frames(top, -1, 0, NULL, NULL, 0);
        dc = GetDC(ch);
        HRGN inf2 = CreateRectRgn(-1000000, -1000000, INT_MAX - 1000000, INT_MAX - 1000000);
        SelectClipRgn(dc, inf2);
        br = CreateSolidBrush(RGB(0x99, 0x33, 0xCC));
        FillRect(dc, &cr, br);
        DeleteObject(br);
        DeleteObject(inf2);
        ReleaseDC(ch, dc);
        wait_ms(60);
        n = frames(top, -1, 0, pix, dmg, 64);
        CHECK(n == 1 && dmg[0].left == 20 && dmg[0].top == 60 && dmg[0].right == 50 && dmg[0].bottom == 90);
        CHECK(pixel(top, 35, 75) == 0x9933CC);
        DestroyWindow(ch);
        ValidateRect(top, NULL);
    }
    /* 3. Held-buffer backpressure with two partial draws: draining preserves all prior and new rects */
    hold(top, TRUE);
    fill_rect_dc(top, 100, 10, 140, 50, RGB(0xFF, 0x00, 0xFF));
    fill_rect_dc(top, 100, 100, 140, 140, RGB(0xFF, 0x80, 0x00));
    hold(top, FALSE);
    wait_ms(100);
    CHECK(pixel(top, 120, 30) == 0xFF00FF && pixel(top, 120, 120) == 0xFF8000);
    CHECK(pixel(top, 30, 30) == 0xFF0000 && pixel(top, 200, 30) == 0x00FF00);
    CHECK(pixel(top, 30, 120) == 0x0000FF && pixel(top, 200, 120) == 0xFFFF00);
    CHECK(pixel(top, 75, 75) == 0x00FFFF && pixel(top, 120, 80) == 0x202020);
    /* 4. Buffer resize forces full damage on first post-resize commit, then resumes tight partial damage */
    SetWindowPos(top, NULL, 0, 0, 260, 180, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    ValidateRect(top, NULL);   /* skip full WM_PAINT so our small GetDC draw is the first post-resize present */
    frames(top, -1, 0, NULL, NULL, 0);
    fill_rect_dc(top, 5, 5, 25, 25, RGB(0x11, 0x22, 0x33));
    wait_ms(100);
    n = frames(top, -1, 0, pix, dmg, 64);
    CHECK(n >= 1 && dmg[0].left == 0 && dmg[0].top == 0 && dmg[0].right == 260 && dmg[0].bottom == 180);
    frames(top, -1, 0, NULL, NULL, 0);
    fill_rect_dc(top, 5, 5, 25, 25, RGB(0x44, 0x55, 0x66));
    wait_ms(100);
    n = frames(top, -1, 0, pix, dmg, 64);
    CHECK(n == 1 && dmg[0].left == 5 && dmg[0].top == 5 && dmg[0].right == 25 && dmg[0].bottom == 25);
    CHECK(pixel(top, 15, 15) == 0x445566 && pixel(top, 200, 30) == 0x00FF00);
    /* 5. Pixel-affecting compose change (LWA_COLORKEY) forces full re-compose + full damage even on small partial draw */
    SetWindowLongW(top, GWL_EXSTYLE, GetWindowLongW(top, GWL_EXSTYLE) | WS_EX_LAYERED);
    CHECK(SetLayeredWindowAttributes(top, RGB(0x20, 0x20, 0x20), 0, LWA_COLORKEY));
    ValidateRect(top, NULL);
    frames(top, -1, 0, NULL, NULL, 0);
    fill_rect_dc(top, 5, 5, 25, 25, RGB(0x77, 0x88, 0x99));
    wait_ms(100);
    n = frames(top, -1, 0, pix, dmg, 64);
    CHECK(n >= 1 && dmg[0].left == 0 && dmg[0].top == 0 && dmg[0].right == 260 && dmg[0].bottom == 180);
    {
        DWORD argb = 0xDEADBEEF, mult = 0; int in_rects = -2;
        CHECK(cmp(top, 120, 80, &argb, &mult, &in_rects) && argb == 0);          /* keyed out outside partial rect */
        CHECK(cmp(top, 15, 15, &argb, &mult, &in_rects) && argb == 0xFF778899u); /* inside partial rect opaque */
        CHECK(cmp(top, 200, 30, &argb, &mult, &in_rects) && argb == 0xFF00FF00u);/* non-keyed old rect intact */
    }
    DestroyWindow(top);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "reshow")) return reshow();
    if (argc > 1 && !strcmp(argv[1], "layered")) return layered();
    if (argc > 2 && !strcmp(argv[1], "combo")) return combo_shot(atoi(argv[2]));
    test_invalidation();
    test_key_focus();
    test_held_buffers();
    test_partial_shm_rotation();
    test_update_region();
    test_update_region_race();
    test_finished_frames();
    test_move();
    if (!fails) printf("REPAINT OK\n");
    return fails;
}
