/*
 * Regression test for four Wuthering Waves launcher bugs:
 *  1. a WS_EX_LAYERED splash screen was opaque black from ShowWindow until its first UpdateLayeredWindow;
 *  2. GDI output (a white class brush) of WS_EX_NOREDIRECTIONBITMAP windows covered their content, both on a
 *     toplevel and on a child embedded in another process's window;
 *  3. nothing said which signal ended a child process, or why CreateProcess failed.
 * Found with them: a first UpdateLayeredWindowIndirect that covers a part of the window added white elsewhere, and the
 * background of an undrawn window ignored its constant alpha and style changes.
 *  4. hidden while the game started and shown again, its round corners were white: the never drawn (white) surface of the
 *     web view's child window, embedded in the UpdateLayeredWindow window, was put on screen when it became visible again.
 * Found with that: another thread could draw over the picture during an UpdateLayeredWindow, or make it draw nothing by
 * resizing; the picture was lost when something asked for a DC while the window was minimized; what a plain child of
 * another process draws in an UpdateLayeredWindow window showed; it stayed empty when that window got attributes.
 * Rows named q1440.* are recorded on Windows 11 26100, files sweep121_win26100_{x64,x86}.tsv (the same on both). Those of
 * children come from a program with a Windows 10 manifest: without one Windows creates no layered child, Titania does.
 * INFERRED: combinations of those rows that are not recorded themselves; also, this program having no manifest, the plain
 * and style children of another process below a parent with the style (the recording ran out of time there).
 * The surface checks need a compositor and TITANIA_TEST_HOOKS=1; the window state is checked without them too.
 * tests/run_tests.sh starts the parts (PART) one by one, without an argument all of them run.
 * "diag": tests/run_tests.sh sends the signals (SIGNALME lines) and checks the TITANIA_DEBUG=1 log.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"
#include "linux_id.h"

#define EX_NOREDIR 0x00200000u /* WS_EX_NOREDIRECTIONBITMAP */
#define NO_FRAME   0xDEADBEEFu /* TitaniaWlTestCompose: no GDI frame was ever presented */

#define FIRST  RGB(0x11, 0x22, 0x33)
#define SECOND RGB(0x44, 0x55, 0x66)

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef BOOL (WINAPI *compose_t)(HWND, int, int, DWORD *, DWORD *, int *);
typedef int (WINAPI *pace_t)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);
typedef long long (WINAPI *xembed_t)(HWND, int, int, unsigned long long *);
static compose_t p_compose;
static pace_t p_pace;
static xembed_t p_xembed;

static void pump_for(DWORD ms)
{
    DWORD start = GetTickCount();
    MSG m;
    for (;;) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if (GetTickCount() - start >= ms) return;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}
static BOOL wait_pumping(HANDLE h, DWORD ms)
{
    DWORD start = GetTickCount();
    while (WaitForSingleObject(h, 0) != WAIT_OBJECT_0) {
        if (GetTickCount() - start > ms) return FALSE;
        pump_for(10);
    }
    return TRUE;
}

/* the opaque regions declared on the window's surface so far: one more each time its content switches between
 * opaque and transparent. A new surface is transparent, so 0: nothing opaque was ever shown. -1: no compositor */
static int decls(HWND h)
{
    LONGLONG v[17] = { 0 };
    return p_pace && p_pace(h, 0, v, 17, NULL, NULL) >= 13 ? (int)v[12] : -1;
}
static BOOL wait_configured(HWND h)
{
    for (int i = 0; i < 300; i++) {
        LONGLONG v[17] = { 0 };
        if (p_pace(h, 0, v, 17, NULL, NULL) >= 13 && (v[10] & 3) == 3) return TRUE;   /* shown, configured */
        pump_for(10);
    }
    return FALSE;
}
static DWORD frame_at(HWND h, int x, int y)
{
    DWORD argb = 0, mult = 0;
    int rects = 0;
    return p_compose(h, x, y, &argb, &mult, &rects) ? argb : NO_FRAME;
}
static DWORD last_frame(HWND h) { return frame_at(h, 20, 20); }
static DWORD multiplier(HWND h)   /* the constant alpha the compositor applies; 0xFFFFFFFF: none */
{
    DWORD argb = 0, mult = 0;
    int rects = 0;
    p_compose(h, 0, 0, &argb, &mult, &rects);
    return mult;
}
static void fill_to(HWND h, COLORREF c, int size)
{
    HDC dc = GetDC(h);
    RECT r = { 0, 0, size, size };
    HBRUSH b = CreateSolidBrush(c);
    FillRect(dc, &r, b);
    DeleteObject(b);
    ReleaseDC(h, dc);
    GdiFlush();
}
static void fill(HWND h, COLORREF c) { fill_to(h, c, 4000); }

/* validates its paints and draws nothing: the surface has only its background */
static LRESULT CALLBACK blank_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_PAINT) { ValidateRect(h, NULL); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}

static COLORREF g_paint = FIRST;
static int g_paints;
/* draws only when it is asked to, as a web view does */
static LRESULT CALLBACK paint_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HBRUSH b = CreateSolidBrush(g_paint);
        FillRect(BeginPaint(h, &ps), &ps.rcPaint, b);
        EndPaint(h, &ps);
        DeleteObject(b);
        g_paints++;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_layered(BOOL wl)
{
    HWND h = CreateWindowExW(WS_EX_LAYERED, L"ww1440blank", L"splash", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "layered window");
    ShowWindow(h, SW_SHOWNA);
    pump_for(50);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) & WS_EX_LAYERED, "WS_EX_LAYERED lost");
    CHECK(!GetLayeredWindowAttributes(h, NULL, NULL, NULL), "attributes before any were set");
    if (wl) {
        CHECK(wait_configured(h), "layered window not mapped");
        CHECK(last_frame(h) == NO_FRAME, "a frame before UpdateLayeredWindow: %08lx", last_frame(h));
        CHECK(decls(h) == 0, "%d opaque regions before UpdateLayeredWindow, want 0: the background was opaque", decls(h));
    }

    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 200, -120, 1, 32, BI_RGB, 0, 0, 0, 0, 0 } };
    DWORD *bits = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(bm && bits, "CreateDIBSection");
    if (!bits) return;
    HGDIOBJ old = SelectObject(dc, bm);
    for (int i = 0; i < 200 * 120; i++) bits[i] = 0x40101010u;
    POINT src = { 0, 0 };
    SIZE sz = { 200, 120 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    CHECK(UpdateLayeredWindow(h, NULL, NULL, &sz, dc, &src, 0, &bf, ULW_ALPHA), "UpdateLayeredWindow");
    CHECK(!GetLayeredWindowAttributes(h, NULL, NULL, NULL), "attributes on an UpdateLayeredWindow window");
    pump_for(50);
    if (wl) {
        CHECK(last_frame(h) == 0x40101010u, "UpdateLayeredWindow pixel %08lx", last_frame(h));
        CHECK(decls(h) == 0, "%d opaque regions after UpdateLayeredWindow, want 0", decls(h));
    }
    ShowWindow(h, SW_HIDE); pump_for(50);
    ShowWindow(h, SW_SHOWNA); pump_for(50);
    CHECK(IsWindowVisible(h), "not shown again");
    if (wl) CHECK(wait_configured(h) && last_frame(h) == 0x40101010u, "content after hide and show %08lx", last_frame(h));
    DestroyWindow(h);

    /* the first picture covers only a part: the rest stays transparent (it was 00ffffff, added as white), also when
     * calls without a source, for the opacity (1) or a move (2), come before it */
    for (int pre = 0; pre < 3; pre++) {
        h = CreateWindowExW(WS_EX_LAYERED, L"ww1440blank", L"partial", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
        ShowWindow(h, SW_SHOWNA);
        pump_for(50);
        if (wl) CHECK(wait_configured(h), "partial window not mapped");
        POINT to = { 70, 70 };
        if (pre == 1) CHECK(UpdateLayeredWindow(h, NULL, NULL, NULL, NULL, NULL, 0, &bf, ULW_ALPHA), "opacity only");
        if (pre == 2) CHECK(UpdateLayeredWindow(h, NULL, &to, NULL, NULL, NULL, 0, NULL, 0), "move only");
        RECT dirty = { 10, 10, 100, 100 };
        struct { DWORD cb; HDC dst; const POINT *pt; const SIZE *sz; HDC src; const POINT *spt; COLORREF key; const BLENDFUNCTION *bf; DWORD flags; const RECT *dirty; }
            info = { sizeof info, NULL, NULL, &sz, dc, &src, 0, &bf, ULW_ALPHA, &dirty };
        BOOL (WINAPI *indirect)(HWND, const void *) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "UpdateLayeredWindowIndirect");
        CHECK(indirect && indirect(h, &info), "UpdateLayeredWindowIndirect");
        pump_for(50);
        /* q1440.top.UpdateLayeredWindow.first_partial_dirty */
        if (wl) CHECK(last_frame(h) == 0x40101010u && frame_at(h, 150, 50) == 0, "partial first picture after call %d: %08lx inside, %08lx outside", pre, last_frame(h), frame_at(h, 150, 50));
        DestroyWindow(h);
    }
    SelectObject(dc, old); DeleteObject(bm); DeleteDC(dc);

    /* SetLayeredWindowAttributes: redirected from then on, GDI content shows and is opaque */
    h = CreateWindowExW(WS_EX_LAYERED, L"ww1440blank", L"slwa", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
    ShowWindow(h, SW_SHOWNA);
    pump_for(50);
    if (wl) CHECK(wait_configured(h) && decls(h) == 0, "%d opaque regions before SetLayeredWindowAttributes, want 0", decls(h));
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "SetLayeredWindowAttributes");
    BYTE alpha = 0;
    DWORD flags = 0;
    CHECK(GetLayeredWindowAttributes(h, NULL, &alpha, &flags) && alpha == 255 && flags == LWA_ALPHA, "alpha %u flags %lu", alpha, flags);
    fill(h, RGB(0x11, 0x22, 0x33));
    pump_for(50);
    if (wl) {
        CHECK((last_frame(h) & 0xFFFFFF) == 0x112233, "content after SetLayeredWindowAttributes %08lx", last_frame(h));
        CHECK(decls(h) == 1, "%d opaque regions, want 1: its content", decls(h));
    }
    DestroyWindow(h);

    /* the same, but nothing is ever drawn: the background shows with the constant alpha */
    h = CreateWindowExW(WS_EX_LAYERED, L"ww1440blank", L"undrawn", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
    ShowWindow(h, SW_SHOWNA);
    pump_for(50);
    if (wl) CHECK(wait_configured(h) && decls(h) == 0, "%d opaque regions before SetLayeredWindowAttributes, want 0", decls(h));
    CHECK(SetLayeredWindowAttributes(h, 0, 128, LWA_ALPHA), "SetLayeredWindowAttributes 128");
    pump_for(50);
    if (wl) {   /* the compositor's multiplier on an opaque buffer, or without one a buffer with that alpha */
        DWORD m = multiplier(h);
        CHECK(last_frame(h) == NO_FRAME, "a frame %08lx of a window that draws nothing", last_frame(h));
        CHECK((m == 0x80808080u && decls(h) == 1) || (m == 0xFFFFFFFFu && decls(h) == 0),
              "undrawn at alpha 128: multiplier %08lx, %d opaque regions", m, decls(h));
    }
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "SetLayeredWindowAttributes 255");
    pump_for(50);
    if (wl) CHECK(multiplier(h) == 0xFFFFFFFFu && decls(h) == 1, "undrawn at alpha 255: multiplier %08lx, %d opaque regions, want 1", multiplier(h), decls(h));
    DestroyWindow(h);

    /* the background follows the state while nothing was drawn, at once and not with the next resize */
    h = CreateWindowExW(0, L"ww1440blank", L"plain", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
    ShowWindow(h, SW_SHOWNA);
    pump_for(50);
    if (wl) {
        CHECK(wait_configured(h) && last_frame(h) == NO_FRAME && decls(h) == 1, "plain window: %d opaque regions, want 1", decls(h));
        SetWindowPos(h, NULL, 0, 0, 210, 120, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); pump_for(50);
        CHECK(decls(h) == 1, "resized: %d opaque regions, want 1", decls(h));
        for (int i = 0, want = 1; i < 2; i++) {
            DWORD bit = WS_EX_LAYERED, ex = (DWORD)GetWindowLongW(h, GWL_EXSTYLE) ^ bit;
            SetWindowLongW(h, GWL_EXSTYLE, (LONG)ex);
            pump_for(50);
            CHECK(((DWORD)GetWindowLongW(h, GWL_EXSTYLE) & bit) == (ex & bit), "style %lx not changed", bit);
            CHECK(last_frame(h) == NO_FRAME && decls(h) == ++want, "style %lx %s: %d opaque regions, want %d", bit, ex & bit ? "set" : "cleared", decls(h), want);
            SetWindowPos(h, NULL, 0, 0, 220 + i * 10, 120, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); pump_for(50);
            CHECK(decls(h) == want, "style %lx %s and resized: %d opaque regions, want %d", bit, ex & bit ? "set" : "cleared", decls(h), want);
        }
    }
    DestroyWindow(h);
}

/* UpdateLayeredWindow with an opaque picture; cx 0: no size given; dirty: only this much is dirty */
static BOOL ulw(HWND h, COLORREF c, int cx, int cy, int dirty)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 200, -120, 1, 32, BI_RGB, 0, 0, 0, 0, 0 } };
    DWORD *bits = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    HGDIOBJ old = SelectObject(dc, bm);
    for (int i = 0; bits && i < 200 * 120; i++) bits[i] = 0xFF000000u | GetRValue(c) << 16 | GetGValue(c) << 8 | GetBValue(c);
    POINT src = { 0, 0 };
    SIZE sz = { cx, cy };
    RECT d = { 0, 0, dirty, dirty };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    struct { DWORD cb; HDC dst; const POINT *pt; const SIZE *sz; HDC src; const POINT *spt; COLORREF key; const BLENDFUNCTION *bf; DWORD flags; const RECT *dirty; }
        info = { sizeof info, NULL, NULL, cx ? &sz : NULL, dc, &src, 0, &bf, ULW_ALPHA, &d };
    BOOL (WINAPI *indirect)(HWND, const void *) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "UpdateLayeredWindowIndirect");
    BOOL r = dirty ? indirect(h, &info) : UpdateLayeredWindow(h, NULL, NULL, cx ? &sz : NULL, dc, &src, 0, &bf, ULW_ALPHA);
    DWORD e = GetLastError();
    SelectObject(dc, old); DeleteObject(bm); DeleteDC(dc);
    SetLastError(e);
    return r;
}
#define P_FIRST  0xFF112233u
#define P_SECOND 0xFF445566u
static DWORD shown_at(HWND h, int x, int y)   /* what the screen shows there: opaque colour, 0 for what is behind */
{
    DWORD p = frame_at(h, x, y);
    return p == NO_FRAME ? 0 : decls(h) > 0 ? p | 0xFF000000u : p;
}
static HWND top_window(DWORD ex, BOOL show)
{
    HWND h = CreateWindowExW(ex, L"ww1440blank", L"row", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindowEx %lx", ex);
    if (show) { ShowWindow(h, SW_SHOWNA); pump_for(50); }
    return h;
}
/* SetWindowLongPtr(GWL_EXSTYLE) that would set or clear WS_EX_NOREDIRECTIONBITMAP: 0, error 87, nothing changes */
static void change_noredir(HWND h, const char *row)
{
    LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
    SetLastError(0xBEEF);
    LONG_PTR r = SetWindowLongPtrW(h, GWL_EXSTYLE, ex ^ EX_NOREDIR);
    DWORD e = GetLastError();
    CHECK(r == 0 && e == ERROR_INVALID_PARAMETER, "%s: SetWindowLongPtr %#llx, error %lu", row, (long long)r, e);
    CHECK(GetWindowLongPtrW(h, GWL_EXSTYLE) == ex, "%s: ex style %#llx, was %#llx", row, (long long)GetWindowLongPtrW(h, GWL_EXSTYLE), (long long)ex);
}
#define SHOWS(want, what) do { pump_for(50); if (wl) CHECK(wait_configured(h) && shown_at(h, 20, 20) == (want), "%s, %s: %08lx, want %08lx", row, what, shown_at(h, 20, 20), (DWORD)(want)); } while (0)
static void test_top_rows(BOOL wl)
{
    static const char *const names[] = { "style_set_later", "style_cleared_later", "style_set_while_hidden", "style_cleared_while_hidden" };
    for (int i = 0; i < 4; i++) {
        char row[80];
        sprintf(row, "q1440.top.%s", names[i]);
        BOOL noredir = i & 1;
        HWND h = top_window(noredir ? EX_NOREDIR : 0, i < 2);
        if (i < 2) { fill(h, FIRST); SHOWS(noredir ? 0 : P_FIRST, "painted"); }
        change_noredir(h, row);
        if (i < 2) SHOWS(noredir ? 0 : P_FIRST, "changed");
        else ShowWindow(h, SW_SHOWNA);
        fill(h, SECOND); SHOWS(noredir ? 0 : P_SECOND, "painted after the change");
        SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        SHOWS(noredir ? 0 : P_SECOND, "frame changed");
        SetWindowPos(h, NULL, 0, 0, 190, 110, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); fill(h, FIRST);
        SHOWS(noredir ? 0 : P_FIRST, "resized and painted");
        ShowWindow(h, SW_HIDE); pump_for(50); ShowWindow(h, SW_SHOWNA); fill(h, SECOND);
        SHOWS(noredir ? 0 : P_SECOND, "hidden, shown and painted");
        DestroyWindow(h);
    }
    const char *row = "q1440.top.layered.no_attributes";
    HWND h = top_window(WS_EX_LAYERED, TRUE);
    HDC held = GetDC(h);
    fill(h, FIRST); SHOWS(0, "painted");
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "%s", row);
    pump_for(50);
    if (wl) CHECK(shown_at(h, 20, 20) != P_FIRST, "%s: what was painted before the attributes shows", row);
    fill(h, SECOND); SHOWS(P_SECOND, "painted after the attributes");
    RECT all = { 0, 0, 200, 120 };   /* INFERRED: a DC from before the attributes draws like a new one */
    HBRUSH b = CreateSolidBrush(FIRST);
    FillRect(held, &all, b); DeleteObject(b); ReleaseDC(h, held); GdiFlush();
    SHOWS(P_FIRST, "painted on a DC from before the attributes");
    DestroyWindow(h);

    row = "q1440.top.layered.style_set_later";
    h = top_window(0, TRUE);
    fill(h, FIRST); SHOWS(P_FIRST, "painted");
    CHECK(SetWindowLongPtrW(h, GWL_EXSTYLE, GetWindowLongPtrW(h, GWL_EXSTYLE) | WS_EX_LAYERED) == 0, "%s", row);
    SHOWS(P_FIRST, "set");
    fill(h, SECOND); SHOWS(P_SECOND, "painted without attributes");
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "%s", row); SHOWS(P_SECOND, "attributes");
    SetWindowLongPtrW(h, GWL_EXSTYLE, GetWindowLongPtrW(h, GWL_EXSTYLE) & ~(LONG_PTR)WS_EX_LAYERED); SHOWS(P_SECOND, "cleared");
    DestroyWindow(h);

    row = "q1440.top.layered.attributes_then_noredirection";
    h = top_window(WS_EX_LAYERED, TRUE);
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "%s", row);
    fill(h, FIRST); SHOWS(P_FIRST, "painted");
    change_noredir(h, row); SHOWS(P_FIRST, "set");
    fill(h, SECOND); SHOWS(P_SECOND, "painted");
    DestroyWindow(h);

    row = "q1440.top.layered_and_style.attributes";
    h = top_window(WS_EX_LAYERED | EX_NOREDIR, TRUE);
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "%s", row);
    fill(h, FIRST); SHOWS(0, "painted");
    DestroyWindow(h);

    row = "q1440.top.layered_and_style.UpdateLayeredWindow";
    h = top_window(WS_EX_LAYERED | EX_NOREDIR, TRUE);
    CHECK(ulw(h, FIRST, 200, 120, 0), "%s", row); SHOWS(P_FIRST, "updated");
    DestroyWindow(h);

    row = "q1440.top.UpdateLayeredWindow.full, .second_partial_dirty, .then_attributes";
    h = top_window(WS_EX_LAYERED, TRUE);
    CHECK(ulw(h, FIRST, 200, 120, 0), "%s", row); SHOWS(P_FIRST, "updated");
    fill(h, SECOND); SHOWS(P_FIRST, "painted");
    CHECK(ulw(h, SECOND, 200, 120, 40), "%s", row); SHOWS(P_SECOND, "a part updated");
    if (wl) CHECK(shown_at(h, 150, 100) == P_FIRST, "%s: %08lx outside the part, want the first picture", row, shown_at(h, 150, 100));
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "%s", row); SHOWS(P_SECOND, "attributes");
    fill(h, FIRST); SHOWS(P_FIRST, "painted after the attributes");
    DestroyWindow(h);

    row = "q1440.top.UpdateLayeredWindow.first_no_size";
    h = top_window(WS_EX_LAYERED, TRUE);
    CHECK(ulw(h, FIRST, 0, 0, 0), "%s", row); SHOWS(0, "updated");
    DestroyWindow(h);

    row = "q1440.top.attributes.then_UpdateLayeredWindow";
    h = top_window(WS_EX_LAYERED, TRUE);
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "%s", row);
    fill(h, FIRST); SHOWS(P_FIRST, "painted");
    SetLastError(0xBEEF);
    BOOL r = ulw(h, SECOND, 200, 120, 0);
    DWORD e = GetLastError();
    CHECK(!r && e == ERROR_INVALID_PARAMETER, "%s: %d, error %lu", row, r, e); SHOWS(P_FIRST, "updated");
    DestroyWindow(h);
}

static BOOL wait_shown(HWND h, int x, int y, DWORD want)   /* a frame may wait for the compositor to give a buffer back */
{
    for (DWORD start = GetTickCount(); shown_at(h, x, y) != want; pump_for(10)) if (GetTickCount() - start > 10000) return FALSE;
    return TRUE;
}
static void again(HWND h) { ShowWindow(h, SW_HIDE); pump_for(20); ShowWindow(h, SW_SHOWNA); pump_for(50); }
/* rows q1440.kept.aware.popup.minimize.GetDC_while_minimized, .GetDC_and_hide (sweep234, x64 and x86 the same): the picture
 * is kept; the next update is a small one, only to have a new frame */
static void test_picture_kept(BOOL wl)
{
    HWND h = top_window(WS_EX_LAYERED, TRUE);
    CHECK(ulw(h, FIRST, 200, 120, 0), "UpdateLayeredWindow");
    for (int hide = 0; hide < 2; hide++) {
        ShowWindow(h, SW_MINIMIZE); pump_for(20);
        ReleaseDC(h, GetDC(h));
        if (hide) { ShowWindow(h, SW_HIDE); pump_for(20); }
        ShowWindow(h, SW_RESTORE); pump_for(20);
        CHECK(ulw(h, FIRST, 200, 120, 10), "UpdateLayeredWindowIndirect");
        if (wl) CHECK(wait_configured(h) && wait_shown(h, 190, 110, P_FIRST), "picture after minimize%s and restore: %08lx", hide ? ", hide" : "", shown_at(h, 190, 110));
    }
    DestroyWindow(h);
    /* INFERRED: a larger picture handed over meanwhile is kept as a whole */
    h = top_window(WS_EX_LAYERED, TRUE);
    CHECK(ulw(h, FIRST, 100, 60, 0), "UpdateLayeredWindow, small");
    ShowWindow(h, SW_MINIMIZE); pump_for(20);
    CHECK(ulw(h, SECOND, 200, 120, 0), "UpdateLayeredWindow while minimized");
    ShowWindow(h, SW_RESTORE);
    CHECK(SetWindowPos(h, NULL, 0, 0, 200, 120, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE), "SetWindowPos");
    CHECK(ulw(h, SECOND, 200, 120, 10), "UpdateLayeredWindowIndirect");
    if (wl) CHECK(wait_configured(h) && wait_shown(h, 190, 110, P_SECOND), "larger picture handed over while minimized: %08lx", shown_at(h, 190, 110));
    DestroyWindow(h);
    /* INFERRED from q1440.kept.aware.popup.larger_and_back: a smaller one is all there is, the rest is transparent */
    h = top_window(WS_EX_LAYERED, TRUE);
    CHECK(ulw(h, FIRST, 200, 120, 0), "UpdateLayeredWindow");
    ShowWindow(h, SW_MINIMIZE); pump_for(20);
    CHECK(ulw(h, SECOND, 100, 60, 0), "UpdateLayeredWindow, smaller while minimized");
    ShowWindow(h, SW_RESTORE);
    CHECK(SetWindowPos(h, NULL, 0, 0, 200, 120, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE), "SetWindowPos");
    CHECK(ulw(h, FIRST, 200, 120, 10), "UpdateLayeredWindowIndirect");   /* the corner says that this frame is there */
    if (wl) CHECK(wait_configured(h) && wait_shown(h, 5, 5, P_FIRST) && shown_at(h, 50, 50) == P_SECOND && shown_at(h, 190, 110) == 0,
                  "smaller picture handed over while minimized: %08lx, %08lx outside it", shown_at(h, 50, 50), shown_at(h, 190, 110));
    DestroyWindow(h);
}
/* one thread hands over pictures (WPF's render thread) while the window's own thread paints into it or resizes it */
static HANDLE ut_go, ut_done;
static HWND ut_h;
static COLORREF ut_c;
static DWORD WINAPI updater(void *arg)
{
    (void)arg;
    while (WaitForSingleObject(ut_go, INFINITE) == WAIT_OBJECT_0 && ut_h) { if (!ulw(ut_h, ut_c, 0, 0, 0)) ut_c = 1; SetEvent(ut_done); }
    return 0;
}
static void test_update_threads(BOOL wl)
{
    if (!wl) return;
    ut_go = CreateEventA(NULL, FALSE, FALSE, NULL); ut_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    ut_h = top_window(WS_EX_LAYERED, TRUE);
    CHECK(ulw(ut_h, FIRST, 200, 120, 0) && wait_configured(ut_h), "UpdateLayeredWindow");
    HANDLE t = CreateThread(NULL, 0, updater, NULL, 0, NULL);
    HBRUSH white = (HBRUSH)GetStockObject(WHITE_BRUSH);
    RECT all = { 0, 0, 200, 120 };
    int bad[2] = { 0, 0 };
    for (int i = 0; i < 600; i++) {
        COLORREF c = ut_c = i & 1 ? FIRST : SECOND;
        SetEvent(ut_go);
        do {
            if (i < 300) { HDC dc = GetDC(ut_h); FillRect(dc, &all, white); ReleaseDC(ut_h, dc); }
            else SetWindowPos(ut_h, NULL, 0, 0, 200 + rand() % 9, 120, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        } while (WaitForSingleObject(ut_done, 0) != WAIT_OBJECT_0);
        CHECK(ut_c == c && ulw(ut_h, c, 0, 0, 5), "UpdateLayeredWindow, round %d", i);   /* what the window has now, on screen */
        DWORD want = i & 1 ? P_FIRST : P_SECOND;
        if (!wait_shown(ut_h, 100, 60, want)) { bad[i / 300]++; i = i / 300 * 300 + 299; }   /* one is enough: on to the next kind */
    }
    CHECK(!bad[0], "a picture was painted over by another thread");
    CHECK(!bad[1], "a picture was lost while the window was resized");
    HWND h = ut_h;
    ut_h = NULL; SetEvent(ut_go);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "updater");
    CloseHandle(t); CloseHandle(ut_go); CloseHandle(ut_done);
    DestroyWindow(h);
}

/* rows q1440.child.aware.{same,other}_process.{parent_plain,parent_style}.<name>: does the screen show the child? */
enum { C_NOTHING, C_SLWA, C_ULW };
static const struct { const char *name; DWORD ex; int call, shows[2]; } kids[] = {   /* shows: parent plain, with the style */
    { "plain",                                0,                          C_NOTHING, { 1, 0 } },
    { "style",                                EX_NOREDIR,                 C_NOTHING, { 1, 0 } },
    { "layered.attributes",                   WS_EX_LAYERED,              C_SLWA,    { 1, 1 } },
    { "layered_and_style.attributes",         WS_EX_LAYERED | EX_NOREDIR, C_SLWA,    { 0, 0 } },
    { "layered.UpdateLayeredWindow",          WS_EX_LAYERED,              C_ULW,     { 1, 0 } },
    { "layered_and_style.UpdateLayeredWindow", WS_EX_LAYERED | EX_NOREDIR, C_ULW,    { 1, 1 } },
    { "layered.no_attributes",                WS_EX_LAYERED,              C_NOTHING, { 0, 0 } },
};
#define N_KIDS (int)(sizeof kids / sizeof *kids)
static void draw_kid(HWND k, int i, COLORREF c)
{
    if (kids[i].call == C_ULW) CHECK(ulw(k, c, 60, 50, 0), "UpdateLayeredWindow, child %s", kids[i].name);
    else fill(k, c);
}
static HWND make_kid(HWND parent, int i, int x, int y)
{
    HWND k = CreateWindowExW(kids[i].ex, L"ww1440blank", L"child", WS_CHILD | WS_VISIBLE, x, y, 60, 50, parent, NULL, NULL, NULL);
    CHECK(k != NULL, "child %s", kids[i].name);
    if (kids[i].call == C_SLWA) CHECK(SetLayeredWindowAttributes(k, 0, 255, LWA_ALPHA), "SetLayeredWindowAttributes, child %s", kids[i].name);
    draw_kid(k, i, FIRST);
    return k;
}
static void test_child_rows(BOOL wl)
{
    for (int i = 0; i < 2 * N_KIDS; i++) {
        int k = i / 2, noredir = i & 1;
        BOOL shows = kids[k].shows[noredir];
        const char *name = kids[k].name, *pn = noredir ? "parent_style" : "parent_plain";
        DWORD behind = noredir ? 0 : 0xFF808080u;
        HWND h = top_window(noredir ? EX_NOREDIR : 0, TRUE), c;
        CreateWindowExW(0, L"ww1440white", L"sibling", WS_CHILD | WS_VISIBLE, 0, 60, 60, 50, h, NULL, NULL, NULL);
        fill(h, RGB(0x80, 0x80, 0x80));
        c = make_kid(h, k, 100, 10);
        pump_for(50);
        if (wl) {
            CHECK(wait_configured(h) && shown_at(h, 120, 30) == (shows ? P_FIRST : behind), "%s.%s: %08lx in the child, want %08lx", pn, name, shown_at(h, 120, 30), shows ? P_FIRST : behind);
            CHECK(shown_at(h, 20, 20) == behind, "%s.%s: %08lx in the parent, want %08lx", pn, name, shown_at(h, 20, 20), behind);
            if (noredir) CHECK(shown_at(h, 20, 80) == 0, "%s.%s: a plain sibling shows, %08lx", pn, name, shown_at(h, 20, 80));
        }
        SetWindowPos(c, NULL, 100, 60, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        draw_kid(c, k, SECOND);
        pump_for(50);
        if (wl) {
            CHECK(shown_at(h, 120, 80) == (shows ? P_SECOND : behind), "%s.%s: %08lx in the child moved and painted again, want %08lx", pn, name, shown_at(h, 120, 80), shows ? P_SECOND : behind);
            if (noredir) CHECK(shown_at(h, 120, 30) == 0, "%s.%s: %08lx where the child was", pn, name, shown_at(h, 120, 30));
        }
        DestroyWindow(h);
    }
    /* a child's first picture covers only a part: the parent shows beside it (it became black). INFERRED from
     * q1440.top.UpdateLayeredWindow.first_partial_dirty */
    HWND p = top_window(0, TRUE), k;
    fill(p, RGB(0x80, 0x80, 0x80));
    k = CreateWindowExW(WS_EX_LAYERED, L"ww1440blank", L"partial", WS_CHILD | WS_VISIBLE, 10, 10, 100, 80, p, NULL, NULL, NULL);
    CHECK(k && ulw(k, FIRST, 100, 80, 20), "first picture of a child, a part");
    pump_for(50);
    if (wl) CHECK(wait_configured(p) && shown_at(p, 20, 20) == P_FIRST && shown_at(p, 80, 70) == 0xFF808080u, "child's partial first picture: %08lx inside, %08lx outside", shown_at(p, 20, 20), shown_at(p, 80, 70));
    DestroyWindow(p);
    /* the same for a layered window that becomes a child after it was set up (INFERRED) */
    HWND h = top_window(EX_NOREDIR, TRUE), c = top_window(WS_EX_LAYERED, FALSE);
    CHECK(SetLayeredWindowAttributes(c, 0, 255, LWA_ALPHA), "SetLayeredWindowAttributes");
    SetWindowLongW(c, GWL_STYLE, WS_CHILD);
    CHECK(SetParent(c, h) != NULL, "SetParent");
    SetWindowPos(c, NULL, 0, 0, 60, 50, SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW);
    fill(c, FIRST);
    pump_for(50);
    if (wl) CHECK(wait_configured(h) && shown_at(h, 20, 20) == P_FIRST && shown_at(h, 120, 80) == 0, "layered child after SetParent: %08lx, beside it %08lx", shown_at(h, 20, 20), shown_at(h, 120, 80));
    DestroyWindow(h);
}

static void test_noredir(BOOL wl)
{
    for (int noredir = 0; noredir < 2; noredir++) {
        DWORD ex = noredir ? EX_NOREDIR : 0;
        HWND h = CreateWindowExW(ex, L"ww1440white", L"launcher", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
        CHECK(h != NULL, "window ex %lx", ex);
        ShowWindow(h, SW_SHOWNA);
        for (int shown = 0; shown < 2; shown++) {   /* the second time: hidden and shown again */
            if (shown) { ShowWindow(h, SW_HIDE); pump_for(50); CHECK(!IsWindowVisible(h), "still visible"); ShowWindow(h, SW_SHOWNA); }
            pump_for(50);
            CHECK(IsWindowVisible(h), "not visible (round %d)", shown);
            CHECK(((DWORD)GetWindowLongW(h, GWL_EXSTYLE) & EX_NOREDIR) == ex, "ex style %lx, want %lx (round %d)", GetWindowLongW(h, GWL_EXSTYLE), ex, shown);
            fill(h, RGB(255, 255, 255));
            pump_for(50);
            if (!wl) continue;
            CHECK(wait_configured(h), "not mapped (round %d)", shown);
            if (noredir && !shown) CHECK(decls(h) == 0, "%d opaque regions on a WS_EX_NOREDIRECTIONBITMAP window, want 0", decls(h));
            if (noredir) CHECK(last_frame(h) == NO_FRAME, "GDI frame %08lx on a WS_EX_NOREDIRECTIONBITMAP window (round %d)", last_frame(h), shown);
            else CHECK((last_frame(h) & 0xFFFFFF) == 0xFFFFFF, "plain window's GDI frame %08lx (round %d)", last_frame(h), shown);
        }
        DestroyWindow(h);
    }
}

/* a fullscreen window in a display mode of another shape: the bars beside its swapchain are the background, black */
static void test_fullscreen_bars(BOOL wl)
{
    if (!wl) return;
    DEVMODEW cur = { 0 }, d = { 0 };
    cur.dmSize = d.dmSize = sizeof d;
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &cur), "current mode");
    BOOL found = FALSE;
    for (DWORD i = 0; !found && EnumDisplaySettingsW(NULL, i, &d); i++)
        found = d.dmPelsWidth >= 640 && MulDiv(d.dmPelsWidth, 100, d.dmPelsHeight) * 10 < MulDiv(cur.dmPelsWidth, 100, cur.dmPelsHeight) * 9;
    CHECK(found, "no mode narrower than %lux%lu", cur.dmPelsWidth, cur.dmPelsHeight);
    if (!found) return;
    CHECK(ChangeDisplaySettingsW(&d, CDS_FULLSCREEN) == DISP_CHANGE_SUCCESSFUL, "mode %lux%lu", d.dmPelsWidth, d.dmPelsHeight);
    HWND h = CreateWindowExW(EX_NOREDIR, L"ww1440blank", L"game", WS_POPUP, 0, 0, d.dmPelsWidth, d.dmPelsHeight, NULL, NULL, NULL, NULL);
    ShowWindow(h, SW_SHOW);
    CHECK(wait_configured(h), "fullscreen window not mapped");
    for (int i = 0; i < 200 && decls(h) != 1; i++) pump_for(10);
    CHECK(decls(h) == 1, "%d opaque regions on a letterboxed window, want 1: its bars were transparent", decls(h));
    DestroyWindow(h);
    ChangeDisplaySettingsW(NULL, 0);
}

static BOOL start(const char *args, DWORD flags, PROCESS_INFORMATION *pi)
{
    char cmd[MAX_PATH + 128];
    cmd[0] = '"';
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    strcat(cmd, "\" ");
    strcat(cmd, args);
    STARTUPINFOA si = { sizeof si };
    return CreateProcessA(NULL, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, pi);
}

/* children of another process's window, one after the other. After those of kids[] two of the style with a layered child of
 * their own, which shows where they do not (INFERRED) */
#define N_EMBED (N_KIDS + 2)
static int kid(HWND plain, HWND noredir, int first, int end)
{
    HANDLE ready = OpenEventA(EVENT_ALL_ACCESS, FALSE, "ww1440-ready"), go = OpenEventA(EVENT_ALL_ACCESS, FALSE, "ww1440-go");
    if (!ready || !go) return 2;
    for (int i = first; i < end; i++) {
        int n = i / 2, k = n < N_KIDS ? n : n == N_KIDS ? 1 : 3;
        HWND e = make_kid(i & 1 ? noredir : plain, k, 10, 10);
        if (!e) return 3;
        if (n >= N_KIDS) {
            HWND c = make_kid(e, 2, 0, 0);
            SetWindowPos(c, NULL, 0, 0, 20, 20, SWP_NOMOVE | SWP_NOZORDER);
            fill(e, RGB(255, 255, 255)); fill(c, FIRST);
        }
        for (int j = 0; j < 3; j++) { pump_for(10); if (n < N_KIDS) draw_kid(e, k, FIRST); }
        SetEvent(ready);
        if (!wait_pumping(go, 20000)) return 4;
        DestroyWindow(e);
    }
    return g_fails ? 5 : 0;
}
static void test_embedded(BOOL wl, int quarter)
{
    int first = quarter * 2 * N_EMBED / 4, end = (quarter + 1) * 2 * N_EMBED / 4;
    HWND host[2];
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, "ww1440-ready"), go = CreateEventA(NULL, FALSE, FALSE, "ww1440-go");
    for (int i = 0; i < 2; i++) {
        host[i] = CreateWindowExW(i ? EX_NOREDIR : 0, L"ww1440white", L"host", WS_POPUP | WS_VISIBLE, 60, 60, 300, 200, NULL, NULL, NULL, NULL);
        CHECK(host[i] != NULL, "host window %d", i);
        if (wl) CHECK(wait_configured(host[i]), "host %d not mapped", i);
    }
    char args[64];
    PROCESS_INFORMATION pi;
    sprintf(args, "kid %lu %lu %d %d", (unsigned long)(ULONG_PTR)host[0], (unsigned long)(ULONG_PTR)host[1], first, end);
    BOOL ok = start(args, 0, &pi);
    CHECK(ok, "CreateProcess kid");
    if (!ok) return;
    for (int i = first; i < end; i++) {
        int n = i / 2;
        HWND h = host[i & 1];
        const char *name = n < N_KIDS ? kids[n].name : n == N_KIDS ? "style, with a layered child" : "layered_and_style.attributes, with a layered child";
        BOOL shows = n < N_KIDS ? kids[n].shows[i & 1] : TRUE, parts = n > N_KIDS || (n == N_KIDS && (i & 1));
        CHECK(wait_pumping(ready, 30000), "kid %s not ready", name);
        unsigned long long out[4] = { 0 };
        if (wl && p_xembed) {
            long long c = -1, rest = -1;
            for (int t = 0; t < 100; t++) {   /* (frames that show take a moment; none may come of the others) */
                c = p_xembed(h, 20, 20, out); rest = p_xembed(h, 60, 50, out);
                if (shows && c == 0x112233) break;
                pump_for(shows ? 10 : 2);
            }
            CHECK(out[0] == 1, "%d.%s: %llu embedded children, want 1", i & 1, name, out[0]);
            if (!shows) CHECK(out[1] == 0, "%d.%s: %llu GDI frames, want none", i & 1, name, out[1]);
            else CHECK(c == 0x112233 && rest == (n < N_KIDS ? 0x112233 : parts ? 0 : 0xFFFFFF), "%d.%s: %06llx, rest %06llx", i & 1, name, c, rest);
        }
        SetEvent(go);
        for (int t = 0; wl && p_xembed && t < 300; t++) { p_xembed(h, 0, 0, out); if (!out[0]) break; pump_for(10); }
    }
    DWORD code = 99;
    CHECK(wait_pumping(pi.hProcess, 30000) && GetExitCodeProcess(pi.hProcess, &code) && code == 0, "kid: exit code %lu", code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ready); CloseHandle(go);
    DestroyWindow(host[0]); DestroyWindow(host[1]);
}

/* Children of another process's windows that are hidden and shown again: rows q1440.kids.aware.plain_top.
 * child_of_another_process.plain_child.{GetDC_only,FillRect} and .UpdateLayeredWindow_top.child_of_another_process.
 * plain_child.{FillRect,FillRect.attributes_of_the_top,FillRect.attributes_then_style_off_and_on},
 * .layered_child.SetLayeredWindowAttributes (sweep234, x64 and x86 the same); INFERRED: the two that draw a part */
static const struct { int host, rounds; const char *what; long long want; } again_steps[] = {   /* want: pixel, -1: no GDI frame at all, 0: a transparent one */
    { 0, 2, "a child that asked for a DC and drew nothing", -1 },
    { 0, 1, "... that has drawn", 0x112233 },
    { 0, 1, "... that draws again after its parent was hidden and shown", 0x445566 },
    { 1, 2, "a plain child of an UpdateLayeredWindow window that has drawn", -1 },
    { 1, 1, "... after SetLayeredWindowAttributes on that window", -1 },
    { 1, 2, "... that draws again", 0x445566 },
    { 1, 1, "... after the style went off and on", 0x445566 },
    { 1, 2, "... that draws after UpdateLayeredWindow", 0 },
    { 1, 1, "... that draws a part before its process heard of SetLayeredWindowAttributes", 0x445566 },
    { 1, 1, "... that is a layered one of its own after UpdateLayeredWindow and draws a part", 0x112233 },
    { 1, 2, "a layered child of an UpdateLayeredWindow window, set up", 0x112233 },
};
#define N_AGAIN (int)(sizeof again_steps / sizeof *again_steps)
static int kid_again(HWND plain, HWND layered)
{
    HANDLE ready = OpenEventA(EVENT_ALL_ACCESS, FALSE, "ww1440-ready"), go = OpenEventA(EVENT_ALL_ACCESS, FALSE, "ww1440-go");
    HWND e = NULL;
    if (!ready || !go) return 2;
    for (int i = 0; i < N_AGAIN; i++) {
        if (i == 0) e = CreateWindowExW(0, L"ww1440blank", L"child", WS_CHILD | WS_VISIBLE, 10, 10, 60, 50, plain, NULL, NULL, NULL);
        if (i == 3) e = CreateWindowExW(0, L"ww1440blank", L"child", WS_CHILD | WS_VISIBLE, 10, 10, 60, 50, layered, NULL, NULL, NULL);
        if (i == 10) { DestroyWindow(e); e = make_kid(layered, 2, 10, 10); }
        if (!e) return 3;
        if (i == 0) ReleaseDC(e, GetDC(e));
        if (i == 1 || i == 3 || i == 7) fill(e, FIRST);
        if (i == 2 || i == 5) fill(e, SECOND);
        if (i == 7 || i == 9) { xembed_t x = (xembed_t)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXembedTest"); if (x) x(NULL, -8, i == 7 ? 200 : 0, NULL); }   /* for step 8 */
        if (i == 8) fill_to(e, SECOND, 20);
        if (i == 9) {
            SetWindowLongPtrW(e, GWL_EXSTYLE, GetWindowLongPtrW(e, GWL_EXSTYLE) | WS_EX_LAYERED);
            CHECK(SetLayeredWindowAttributes(e, 0, 255, LWA_ALPHA), "SetLayeredWindowAttributes in the child");
            fill_to(e, FIRST, 20);
        }
        SetEvent(ready);
        if (!wait_pumping(go, 60000)) return 4;
    }
    return g_fails ? 5 : 0;
}
static void style_off_and_on(HWND h)
{
    LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
    SetWindowLongPtrW(h, GWL_EXSTYLE, ex & ~(LONG_PTR)WS_EX_LAYERED);
    SetWindowLongPtrW(h, GWL_EXSTYLE, ex | WS_EX_LAYERED);
}
static void test_embedded_again(BOOL wl)
{
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, "ww1440-ready"), go = CreateEventA(NULL, FALSE, FALSE, "ww1440-go");
    HWND host[2] = { top_window(0, TRUE), top_window(WS_EX_LAYERED, TRUE) };
    CHECK(ulw(host[1], RGB(0x80, 0x80, 0x80), 200, 120, 0), "UpdateLayeredWindow");
    char args[64];
    PROCESS_INFORMATION pi;
    sprintf(args, "again %lu %lu", (unsigned long)(ULONG_PTR)host[0], (unsigned long)(ULONG_PTR)host[1]);
    BOOL ok = start(args, 0, &pi);
    CHECK(ok, "CreateProcess again");
    if (!ok) return;
    for (int i = 0; i < N_AGAIN; i++) {
        HWND h = host[again_steps[i].host];
        long long want = again_steps[i].want, c = -1;
        unsigned long long out[4] = { 0 };
        CHECK(wait_pumping(ready, 30000), "%s: not ready", again_steps[i].what);
        for (int round = 0; wl && p_xembed && round < again_steps[i].rounds; round++) {   /* 1: hidden and shown again */
            if (round) again(h);
            for (DWORD start = GetTickCount(); ; pump_for(10)) {
                c = p_xembed(h, 20, 20, out);
                if ((out[0] == 1 && (want < 0 || c == want)) || GetTickCount() - start > 10000) break;
            }
            if (want < 0) { pump_for(100); c = p_xembed(h, 20, 20, out); }   /* time for a frame that must not come */
            CHECK(out[0] == 1, "%s: %llu embedded children, want 1", again_steps[i].what, out[0]);
            CHECK(want < 0 ? out[1] == 0 : c == want, "%s%s: %llu GDI frames, pixel %06llx, want %06llx", again_steps[i].what, round ? ", shown again" : "", out[1], c & 0xFFFFFF, want & 0xFFFFFF);
        }
        if (wl && p_xembed && i >= 7 && i <= 9) {
            long long d = p_xembed(h, -7, 0, out);
            if (i > 7) CHECK(d == (60 << 16 | 50), "%s: damage %llx, want the whole child", again_steps[i].what, d);
        }
        if (i == 1) again(h);
        if (i == 3 || i == 7) CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "SetLayeredWindowAttributes");
        if (i == 5 || i == 6 || i == 8) style_off_and_on(h);
        if (i == 6 || i == 8) CHECK(ulw(h, RGB(0x80, 0x80, 0x80), 200, 120, 0), "UpdateLayeredWindow");
        if (i == 8 && wl && p_xembed) {   /* the picture covers it first */
            for (DWORD start = GetTickCount(); (c = p_xembed(h, 20, 20, out)) != 0 && GetTickCount() - start < 10000; ) pump_for(10);
            CHECK(c == 0, "still pixel %06llx after UpdateLayeredWindow", c & 0xFFFFFF);
            p_xembed(h, -7, 0, out);
        }
        SetEvent(go);
    }
    DWORD code = 99;
    CHECK(wait_pumping(pi.hProcess, 30000) && GetExitCodeProcess(pi.hProcess, &code) && code == 0, "again: exit code %lu", code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ready); CloseHandle(go);
    DestroyWindow(host[0]); DestroyWindow(host[1]);
}

/* A child that draws only in WM_PAINT: what it drew into an UpdateLayeredWindow window, or a layered one not set up yet, is
 * lost, so SetLayeredWindowAttributes asks it to paint, as it does the children of its own process (INFERRED: sweep234's
 * child answers no WM_PAINT) */
static int kid_paint(HWND hidden, HWND shown, HWND picture)
{
    HANDLE ready = OpenEventA(EVENT_ALL_ACCESS, FALSE, "ww1440-ready"), go = OpenEventA(EVENT_ALL_ACCESS, FALSE, "ww1440-go");
    HWND host[3] = { hidden, shown, picture }, e[3];
    if (!ready || !go) return 2;
    for (int i = 0; i < 3; i++) {
        e[i] = CreateWindowExW(0, L"ww1440paint", L"child", WS_CHILD | WS_VISIBLE, 10, 10, 60, 50, host[i], NULL, NULL, NULL);
        if (!e[i]) return 3;
        InvalidateRect(e[i], NULL, FALSE);
    }
    for (DWORD start = GetTickCount(); g_paints < 2 || GetTickCount() - start < 50; pump_for(10)) if (GetTickCount() - start > 10000) return 4;   /* (2: the one in the hidden window may wait) */
    SetEvent(ready);
    if (!wait_pumping(go, 60000)) return 5;
    g_paint = SECOND;
    InvalidateRect(e[0], NULL, FALSE);
    SetEvent(ready);
    if (!wait_pumping(go, 60000)) return 6;
    return g_fails ? 7 : 0;
}
/* places the embedded children while the other thread changes what they need to know: 300 ms between looking and telling */
static DWORD WINAPI placer(void *ev)
{
    HWND w = CreateWindowExW(0, L"ww1440blank", L"placer", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    p_xembed(NULL, -9, 300, NULL);
    SetWindowPos(w, NULL, 10, 10, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    SetEvent(((HANDLE *)ev)[0]);
    WaitForSingleObject(((HANDLE *)ev)[1], 60000);   /* the end of its window places them again */
    return 0;
}
static void test_embedded_paint(BOOL wl)
{
    static const char *const what[3] = { "a hidden window, then shown", "a window not set up yet", "a window after UpdateLayeredWindow" };
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, "ww1440-ready"), go = CreateEventA(NULL, FALSE, FALSE, "ww1440-go");
    HWND host[3] = { top_window(WS_EX_LAYERED, FALSE), top_window(WS_EX_LAYERED, TRUE), top_window(WS_EX_LAYERED, TRUE) };
    CHECK(ulw(host[2], RGB(0x80, 0x80, 0x80), 200, 120, 0), "UpdateLayeredWindow");
    char args[64];
    PROCESS_INFORMATION pi;
    unsigned long long out[4];
    sprintf(args, "paint %lu %lu %lu", (unsigned long)(ULONG_PTR)host[0], (unsigned long)(ULONG_PTR)host[1], (unsigned long)(ULONG_PTR)host[2]);
    BOOL ok = start(args, 0, &pi);
    CHECK(ok, "CreateProcess paint");
    if (!ok) return;
    CHECK(wait_pumping(ready, 30000), "paint: not ready");
    for (int i = 0; i < 3; i++) CHECK(SetLayeredWindowAttributes(host[i], 0, 255, LWA_ALPHA), "SetLayeredWindowAttributes on %s", what[i]);
    ShowWindow(host[0], SW_SHOWNA);
    if (wl && p_xembed) {
        DWORD start = GetTickCount();
        for (int i = 0; i < 3; i++) {
            long long c;
            while ((c = p_xembed(host[i], 20, 20, out)) != 0x112233 && GetTickCount() - start < 10000) pump_for(10);
            CHECK(c == 0x112233, "%s: %llu GDI frames of a child that draws in WM_PAINT, pixel %06llx", what[i], out[1], c & 0xFFFFFF);
        }
        /* SetLayeredWindowAttributes while another thread places the children: what that one read before may not count */
        HWND h = host[0];
        HANDLE ev[2] = { CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL) }, t;
        long long c;
        style_off_and_on(h);
        CHECK(ulw(h, RGB(0x80, 0x80, 0x80), 200, 120, 0), "UpdateLayeredWindow again");
        for (start = GetTickCount(); (c = p_xembed(h, 20, 20, out)) != 0 && GetTickCount() - start < 10000; ) pump_for(10);
        CHECK(c == 0, "still pixel %06llx after UpdateLayeredWindow", c & 0xFFFFFF);
        t = CreateThread(NULL, 0, placer, ev, 0, NULL);
        for (start = GetTickCount(); (c = p_xembed(NULL, -9, 0, NULL)) != -1 && GetTickCount() - start < 10000; ) Sleep(1);
        CHECK(c == -1, "the other thread did not place the children");
        CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "SetLayeredWindowAttributes again");
        CHECK(WaitForSingleObject(ev[0], 10000) == WAIT_OBJECT_0, "the other thread's SetWindowPos");
        SetEvent(go);
        CHECK(wait_pumping(ready, 30000), "paint: no second colour");
        for (start = GetTickCount(); (c = p_xembed(h, 20, 20, out)) != 0x445566 && GetTickCount() - start < 10000; ) Sleep(5);   /* (messages could place them again) */
        CHECK(c == 0x445566, "pixel %06llx of a child that was placed meanwhile, want 445566", c & 0xFFFFFF);
        SetEvent(ev[1]);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "the other thread");
        CloseHandle(t); CloseHandle(ev[0]); CloseHandle(ev[1]);
    } else {
        SetEvent(go);
        CHECK(wait_pumping(ready, 30000), "paint: no second colour");
    }
    SetEvent(go);
    DWORD code = 99;
    CHECK(wait_pumping(pi.hProcess, 30000) && GetExitCodeProcess(pi.hProcess, &code) && code == 0, "paint: exit code %lu", code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ready); CloseHandle(go);
    for (int i = 0; i < 3; i++) DestroyWindow(host[i]);
}

static void test_create_process_errors(void)
{
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    SetLastError(0);
    CHECK(!CreateProcessA("ww1440_missing.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_FILE_NOT_FOUND, "missing program");
    CHECK(!pi.hProcess && !pi.hThread, "handles of a failed CreateProcess");
    SetLastError(0);
    CHECK(!CreateProcessA("C:\\ww1440_nodir\\x.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_PATH_NOT_FOUND, "missing directory");
    HANDLE f = CreateFileA("ww1440_empty.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFile");
    CloseHandle(f);
    SetLastError(0);
    CHECK(!CreateProcessA("ww1440_empty.bin", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_BAD_EXE_FORMAT, "not a program");
    DeleteFileA("ww1440_empty.bin");
}

/* children ended by a signal from outside (the runner's kill) and one that exits by itself */
static int diag(void)
{
    static const struct { int sig; DWORD code; } t[] = { { 9, 1 }, { 6, 3 }, { 11, 0xC0000005 }, { 7, 0xC0000005 }, { 4, 0xC000001D }, { 8, 0xC0000094 } };
    PROCESS_INFORMATION pi;
    DWORD code;
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        BOOL ok = start("sleep", CREATE_SUSPENDED, &pi);
        CHECK(ok, "CreateProcess sleep");
        if (!ok) continue;
        printf("SIGNALME %lu %d end\n", linux_id(pi.dwProcessId), t[i].sig);
        fflush(stdout);
        code = 99;
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0, "signal %d: still running", t[i].sig);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == t[i].code, "signal %d: exit code %#lx, want %#lx", t[i].sig, code, t[i].code);
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    CHECK(start("exit42", 0, &pi), "CreateProcess exit42");
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 42, "exit code %lu, want 42", code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    test_create_process_errors();
    printf(g_fails ? "WW1440 DIAG FAILED\n" : "WW1440 DIAG OK\n");
    return g_fails != 0;
}

/* PART: the program's argument, none: every part */
static const char *g_part;
static int g_parts;
static BOOL part(const char *name)
{
    BOOL run = !g_part || !strcmp(g_part, name);
    g_parts += run;
    return run;
}

static HWND arg_window(const char *a) { return (HWND)(ULONG_PTR)strtoul(a, NULL, 10); }

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "sleep")) { Sleep(60000); return 0; }
    if (argc > 1 && !strcmp(argv[1], "exit42")) return 42;
    if (argc > 1 && !strcmp(argv[1], "diag")) return diag();

    WNDCLASSW wc = { 0 };
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpfnWndProc = blank_proc;
    wc.lpszClassName = L"ww1440blank";
    CHECK(RegisterClassW(&wc), "RegisterClass blank");
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"ww1440white";
    wc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    CHECK(RegisterClassW(&wc), "RegisterClass white");
    wc.lpfnWndProc = paint_proc;
    wc.lpszClassName = L"ww1440paint";
    wc.hbrBackground = NULL;
    CHECK(RegisterClassW(&wc), "RegisterClass paint");
    if (argc > 3 && !strcmp(argv[1], "again")) return kid_again(arg_window(argv[2]), arg_window(argv[3]));
    if (argc > 5 && !strcmp(argv[1], "kid")) return kid(arg_window(argv[2]), arg_window(argv[3]), atoi(argv[4]), atoi(argv[5]));
    if (argc > 4 && !strcmp(argv[1], "paint")) return kid_paint(arg_window(argv[2]), arg_window(argv[3]), arg_window(argv[4]));
    if (argc > 1) g_part = argv[1];

    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    p_compose = (compose_t)(void *)GetProcAddress(u32, "TitaniaWlTestCompose");
    p_pace = (pace_t)(void *)GetProcAddress(u32, "TitaniaWlTestPace");
    p_xembed = (xembed_t)(void *)GetProcAddress(u32, "TitaniaXembedTest");
    CHECK((p_compose && p_pace && p_xembed) || !test_hooks_on(), "a test hook is missing");
    HWND probe = CreateWindowExW(0, L"ww1440white", L"probe", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    BOOL wl = p_compose && decls(probe) >= 0;
    DestroyWindow(probe);
    if (getenv("WW1440_NEED_WAYLAND")) CHECK(wl, "no compositor or no TITANIA_TEST_HOOKS=1");

    if (part("windows")) { test_layered(wl); test_noredir(wl); test_fullscreen_bars(wl); test_create_process_errors(); }
    if (part("toplevels")) test_top_rows(wl);
    if (part("pictures")) { test_picture_kept(wl); test_update_threads(wl); }
    if (part("children")) test_child_rows(wl);
    if (part("embedded1")) test_embedded(wl, 0);
    if (part("embedded2")) test_embedded(wl, 1);
    if (part("embedded3")) test_embedded(wl, 2);
    if (part("embedded4")) test_embedded(wl, 3);
    if (part("embedded-again")) test_embedded_again(wl);
    if (part("embedded-paint")) test_embedded_paint(wl);
    CHECK(g_parts, "no part %s", g_part);
    if (g_fails) { printf("TEST_WW_LAYERED_NOREDIR_1440 FAILED (%d failures, wayland=%d)\n", g_fails, (int)wl); return 1; }
    printf("TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=%d)\n", (int)wl);
    return 0;
}
