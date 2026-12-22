#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

static int g_fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); g_fails++; } \
} while (0)

static int g_paint_count;
static int g_ncpaint_count;
static int g_erase_count;
static BOOL g_do_begin_paint;

static void reset_counts(void)
{
    g_paint_count = 0;
    g_ncpaint_count = 0;
    g_erase_count = 0;
}

static LRESULT CALLBACK splash_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_PAINT) {
        g_paint_count++;
        if (g_do_begin_paint) {
            PAINTSTRUCT ps;
            BeginPaint(hwnd, &ps);
            EndPaint(hwnd, &ps);
        }
        return 0; /* Arc Raiders splash WndProc returns 0 without BeginPaint/DefWindowProcW */
    }
    if (msg == WM_NCPAINT) {
        g_ncpaint_count++;
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    if (msg == WM_ERASEBKGND) {
        g_erase_count++;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int drain_messages(void)
{
    MSG msg;
    int iters = 0;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
        if (++iters >= 200) break;
    }
    return iters;
}

static HDC make_argb_dc(int w, int h, HBITMAP *out_bm)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB, 0, 0, 0, 0, 0 } };
    DWORD *bits = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    if (bm && bits) {
        SelectObject(dc, bm);
        for (int i = 0; i < w * h; i++) bits[i] = 0x80402010u;
    }
    *out_bm = bm;
    return dc;
}

int main(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = splash_proc;
    wc.hInstance = hi;
    wc.lpszClassName = L"ArcUlwSplash1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    HBITMAP bm = NULL;
    HDC src_dc = make_argb_dc(1200, 675, &bm);
    CHECK(src_dc && bm, "make_argb_dc 1200x675");

    /* 1. Exact Arc Raiders splash sequence: hidden WS_EX_LAYERED -> UpdateLayeredWindow -> ShowWindow(SW_SHOWDEFAULT) -> PeekMessageW drain */
    g_do_begin_paint = FALSE;
    reset_counts();
    HWND h = CreateWindowExW(WS_EX_LAYERED | WS_EX_APPWINDOW, wc.lpszClassName, L"",
                             WS_POPUP | WS_CLIPSIBLINGS, 0, 0, 0, 0, NULL, NULL, hi, NULL);
    CHECK(h != NULL, "CreateWindowExW Arc splash");

    POINT dst = { 100, 100 }, src = { 0, 0 };
    SIZE sz = { 1200, 675 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    CHECK(UpdateLayeredWindow(h, NULL, &dst, &sz, src_dc, &src, 0, &bf, ULW_ALPHA), "UpdateLayeredWindow 1200x675");
    ShowWindow(h, SW_SHOWDEFAULT);

    int iters = drain_messages();
    CHECK(iters < 200, "Arc splash PeekMessageW loop must terminate");
    CHECK(g_paint_count == 0, "Arc splash ULW window got unexpected WM_PAINT on ShowWindow");
    CHECK(g_ncpaint_count == 0, "Arc splash ULW window got unexpected WM_NCPAINT on ShowWindow");
    CHECK(g_erase_count == 0, "Arc splash ULW window got unexpected WM_ERASEBKGND on ShowWindow");
    CHECK(!GetUpdateRect(h, NULL, FALSE), "Arc splash ULW window has unexpected update rect after ShowWindow");

    /* 2. Sibling automatic invalidation / erase paths on lw_state == 2 */
    reset_counts();
    CHECK(SetWindowPos(h, NULL, 120, 120, 640, 360, SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED), "SetWindowPos resize+framechanged");
    CHECK(SetWindowPos(h, NULL, 120, 120, 640, 360, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED | SWP_DEFERERASE), "SetWindowPos defererase");
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 0 && g_ncpaint_count == 0 && g_erase_count == 0, "SetWindowPos must not dirty/erase ULW window");
    CHECK(!GetUpdateRect(h, NULL, FALSE), "SetWindowPos left update rect on ULW window");

    reset_counts();
    LONG_PTR st = GetWindowLongPtrW(h, GWL_STYLE);
    SetWindowLongPtrW(h, GWL_STYLE, st & ~(LONG_PTR)WS_VISIBLE);
    SetWindowLongPtrW(h, GWL_STYLE, (st | WS_VISIBLE | WS_BORDER));
    SetWindowLongPtrW(h, GWL_STYLE, st | WS_VISIBLE);
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 0 && g_ncpaint_count == 0 && g_erase_count == 0, "SetWindowLong(GWL_STYLE) must not dirty/erase ULW window");
    CHECK(!GetUpdateRect(h, NULL, FALSE), "SetWindowLong(GWL_STYLE) left update rect on ULW window");

    reset_counts();
    HRGN rgn = CreateRectRgn(0, 0, 300, 200);
    CHECK(SetWindowRgn(h, rgn, TRUE) != 0, "SetWindowRgn(rgn, TRUE)");
    CHECK(SetWindowRgn(h, NULL, TRUE) != 0, "SetWindowRgn(NULL, TRUE)");
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 0 && g_ncpaint_count == 0 && g_erase_count == 0, "SetWindowRgn must not dirty/erase ULW window");
    CHECK(!GetUpdateRect(h, NULL, FALSE), "SetWindowRgn left update rect on ULW window");

    reset_counts();
    CHECK(LockWindowUpdate(h), "LockWindowUpdate(h)");
    CHECK(LockWindowUpdate(NULL), "LockWindowUpdate(NULL)");
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 0 && g_ncpaint_count == 0 && g_erase_count == 0, "LockWindowUpdate(NULL) must not dirty ULW window");
    CHECK(!GetUpdateRect(h, NULL, FALSE), "LockWindowUpdate(NULL) left update rect on ULW window");

    reset_counts();
    CHECK(AnimateWindow(h, 0, AW_HIDE), "AnimateWindow(AW_HIDE)");
    CHECK(AnimateWindow(h, 0, AW_ACTIVATE), "AnimateWindow(AW_ACTIVATE)");
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 0 && g_ncpaint_count == 0 && g_erase_count == 0, "AnimateWindow must not dirty ULW window");
    CHECK(!GetUpdateRect(h, NULL, FALSE), "AnimateWindow left update rect on ULW window");

    reset_counts();
    CHECK(InvalidateRect(NULL, NULL, TRUE), "InvalidateRect(NULL) desktop broadcast");
    UpdateWindow(h);
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 0 && g_ncpaint_count == 0 && g_erase_count == 0, "Desktop InvalidateRect(NULL)/UpdateWindow must not dirty ULW window");
    CHECK(!GetUpdateRect(h, NULL, FALSE), "Desktop InvalidateRect(NULL) left update rect on ULW window");

    /* 3. Win11 user32:win:9511-9525 parity: explicit InvalidateRect still works and survives SetWindowPos & UpdateLayeredWindow */
    RECT dirty = { 10, 20, 50, 60 }, got = { 0 };
    g_do_begin_paint = TRUE;
    reset_counts();
    CHECK(InvalidateRect(h, &dirty, FALSE), "explicit InvalidateRect on ULW window");
    CHECK(SetWindowPos(h, NULL, 130, 130, 660, 380, SWP_NOZORDER | SWP_NOACTIVATE), "SetWindowPos after explicit InvalidateRect");
    CHECK(GetUpdateRect(h, &got, FALSE) && EqualRect(&got, &dirty), "explicit dirty rect preserved across SetWindowPos");
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 1, "explicit InvalidateRect delivers exactly one WM_PAINT when validated");
    CHECK(!GetUpdateRect(h, NULL, FALSE), "BeginPaint validated explicit dirty rect");

    CHECK(InvalidateRect(h, &dirty, FALSE), "explicit InvalidateRect before UpdateLayeredWindow");
    SIZE sz2 = { 660, 380 };
    CHECK(UpdateLayeredWindow(h, NULL, NULL, &sz2, src_dc, &src, 0, &bf, ULW_ALPHA), "UpdateLayeredWindow preserves explicit dirty rect");
    CHECK(GetUpdateRect(h, &got, FALSE) && EqualRect(&got, &dirty), "UpdateLayeredWindow preserved explicit dirty rect (win.c:9525)");
    CHECK(ValidateRect(h, NULL), "ValidateRect clears explicit dirty rect");
    CHECK(!GetUpdateRect(h, NULL, FALSE), "ValidateRect cleared dirty rect");

    /* 3b. Review regression #2: shrinking an explicitly-invalidated ULW window past its dirty rect clears needs_paint */
    RECT far_dirty = { 100, 100, 200, 200 };
    g_do_begin_paint = FALSE;
    reset_counts();
    CHECK(InvalidateRect(h, &far_dirty, FALSE), "explicit InvalidateRect far_dirty on ULW window");
    CHECK(SetWindowPos(h, NULL, 130, 130, 50, 50, SWP_NOZORDER | SWP_NOACTIVATE), "SetWindowPos shrink ULW window to 50x50");
    CHECK(!GetUpdateRect(h, NULL, FALSE), "shrinking past dirty rect empties update region");
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 0, "shrinking past dirty rect clears needs_paint (no spurious WM_PAINT)");

    /* 3c. Review regression #1: hidden explicit InvalidateRect survives PeekMessageW drain and delivers WM_PAINT on ShowWindow */
    ShowWindow(h, SW_HIDE);
    CHECK(SetWindowPos(h, NULL, 130, 130, 200, 200, SWP_NOZORDER | SWP_NOACTIVATE), "restore ULW window size while hidden");
    g_do_begin_paint = TRUE;
    reset_counts();
    CHECK(InvalidateRect(h, &dirty, FALSE), "explicit InvalidateRect while ULW window hidden");
    iters = drain_messages(); /* clears q->paint_hint while hidden */
    CHECK(iters < 200 && g_paint_count == 0, "hidden ULW window receives 0 WM_PAINT while hidden");
    ShowWindow(h, SW_SHOW);
    CHECK(GetUpdateRect(h, &got, FALSE) && EqualRect(&got, &dirty), "hidden dirty rect preserved on ShowWindow");
    CHECK((HIWORD(GetQueueStatus(QS_PAINT)) & QS_PAINT) != 0, "QS_PAINT re-armed on ShowWindow for explicitly dirty ULW window");
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 1, "explicit hidden InvalidateRect delivers WM_PAINT once on ShowWindow");
    CHECK(!GetUpdateRect(h, NULL, FALSE), "hidden dirty rect validated by BeginPaint");

    /* 4. Removing WS_EX_LAYERED restores normal ShowWindow WM_PAINT */
    ShowWindow(h, SW_HIDE);
    SetWindowLongPtrW(h, GWL_EXSTYLE, GetWindowLongPtrW(h, GWL_EXSTYLE) & ~(LONG_PTR)WS_EX_LAYERED);
    g_do_begin_paint = TRUE;
    reset_counts();
    ShowWindow(h, SW_SHOW);
    CHECK(GetUpdateRect(h, NULL, FALSE), "removing WS_EX_LAYERED restores ShowWindow invalidation");
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 1, "removing WS_EX_LAYERED restores WM_PAINT delivery");
    DestroyWindow(h);

    /* 5. Uninitialized WS_EX_LAYERED (lw_state == 0) created with WS_VISIBLE does not hang after UpdateLayeredWindow */
    g_do_begin_paint = FALSE;
    reset_counts();
    HWND h0 = CreateWindowExW(WS_EX_LAYERED, wc.lpszClassName, L"",
                              WS_POPUP | WS_VISIBLE, 10, 10, 200, 100, NULL, NULL, hi, NULL);
    CHECK(h0 != NULL, "CreateWindowExW WS_EX_LAYERED|WS_VISIBLE");
    CHECK(!GetUpdateRect(h0, NULL, FALSE), "lw_state==0 WS_EX_LAYERED|WS_VISIBLE not auto-invalidated");
    SIZE sz0 = { 200, 100 };
    CHECK(UpdateLayeredWindow(h0, NULL, NULL, &sz0, src_dc, &src, 0, &bf, ULW_ALPHA), "ULW on visible lw_state==0 window");
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 0 && g_ncpaint_count == 0 && g_erase_count == 0, "lw_state==0->2 splash loop terminates with 0 WM_PAINT");
    DestroyWindow(h0);

    /* 6. SetLayeredWindowAttributes (lw_state == 1) STILL receives WM_PAINT normally */
    g_do_begin_paint = TRUE;
    reset_counts();
    HWND h1 = CreateWindowExW(WS_EX_LAYERED, wc.lpszClassName, L"",
                              WS_POPUP | WS_VISIBLE, 10, 10, 200, 100, NULL, NULL, hi, NULL);
    CHECK(h1 != NULL, "CreateWindowExW for SLWA");
    CHECK(SetLayeredWindowAttributes(h1, 0, 200, LWA_ALPHA), "SetLayeredWindowAttributes");
    CHECK(GetUpdateRect(h1, NULL, FALSE), "SLWA window invalidated");
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 1, "SLWA window receives WM_PAINT");

    reset_counts();
    ShowWindow(h1, SW_HIDE);
    ShowWindow(h1, SW_SHOW);
    CHECK(GetUpdateRect(h1, NULL, FALSE), "SLWA window invalidated on re-show");
    iters = drain_messages();
    CHECK(iters < 200 && g_paint_count == 1, "SLWA window receives WM_PAINT on re-show");
    DestroyWindow(h1);

    /* 7. Parent RedrawWindow(RDW_ALLCHILDREN) does not auto-dirty an unredirected layered child */
    HWND parent = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP | WS_VISIBLE,
                                  10, 10, 200, 200, NULL, NULL, hi, NULL);
    HWND child = CreateWindowExW(WS_EX_LAYERED, wc.lpszClassName, L"", WS_CHILD | WS_VISIBLE,
                                 10, 10, 80, 80, parent, NULL, hi, NULL);
    CHECK(parent && child, "parent & layered child created");
    ValidateRect(parent, NULL);
    ValidateRect(child, NULL);
    CHECK(RedrawWindow(parent, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN), "RedrawWindow(parent, RDW_ALLCHILDREN)");
    CHECK(GetUpdateRect(parent, NULL, FALSE), "parent invalidated by RedrawWindow");
    CHECK(!GetUpdateRect(child, NULL, FALSE), "unredirected layered child not auto-dirtied by parent RedrawWindow");
    CHECK(InvalidateRect(child, &dirty, FALSE), "explicit InvalidateRect on layered child");
    CHECK(GetUpdateRect(child, &got, FALSE) && EqualRect(&got, &dirty), "explicit InvalidateRect works on layered child");
    DestroyWindow(parent);

    DeleteDC(src_dc);
    DeleteObject(bm);

    if (g_fails) {
        printf("TEST_ARC_ULW_PAINT_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_ARC_ULW_PAINT_1440 OK\n");
    return 0;
}
