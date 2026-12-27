/*
 * wave_1132_sweep91_u32_gdi.c - Regression test for Wave #16 sweep91 Win11 26100 parity
 * (fuzz.u32_winpos_zorder + fuzz.gdi_dc_clip_xform).
 *
 * Headless (hidden windows and memory DCs only).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks, g_fails;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

/* ---- Message trace helper for User32 tests ---- */
static char g_trace[128];
static size_t g_tlen;
static HWND g_slot[8];

static char slot_id(HWND h)
{
    for (int i = 0; i < 8; i++) if (g_slot[i] && g_slot[i] == h) return (char)('0' + i);
    return '?';
}

static void trace_clear(void) { g_tlen = 0; g_trace[0] = 0; }

static LRESULT CALLBACK trace_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    char ch = 0;
    switch (m) {
    case WM_GETMINMAXINFO: ch = 'g'; break;
    case WM_NCCALCSIZE: ch = 'c'; break;
    case WM_WINDOWPOSCHANGING: ch = 'i'; break;
    case WM_WINDOWPOSCHANGED: ch = 'd'; break;
    case WM_MOVE: ch = 'm'; break;
    case WM_SIZE: ch = 's'; break;
    case WM_SHOWWINDOW: ch = 'w'; break;
    case WM_STYLECHANGING: ch = 'y'; break;
    case WM_STYLECHANGED: ch = 'Y'; break;
    case WM_CHILDACTIVATE: ch = 'a'; break;
    default: break;
    }
    if (ch && g_tlen + 3 < sizeof(g_trace)) {
        g_trace[g_tlen++] = slot_id(h);
        g_trace[g_tlen++] = ch;
        g_trace[g_tlen] = 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

/* =========================================================================
 * PART 1: GDI (StretchDIBits, IntersectClipRect/OffsetClipRgn, MM_ISOTROPIC)
 * ========================================================================= */
static void test_gdi(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = -48;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP dib = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(dib != NULL && bits != NULL, "CreateDIBSection");
    HGDIOBJ old = SelectObject(dc, dib);

    /* 1. StretchDIBits: negative sh with sy + sh < 0 */
    {
        DWORD pat[8 * 8];
        for (int i = 0; i < 64; i++) pat[i] = (DWORD)(i * 0x030507u + 1);
        BITMAPINFO sbi;
        memset(&sbi, 0, sizeof(sbi));
        sbi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        sbi.bmiHeader.biWidth = 8;
        sbi.bmiHeader.biHeight = -8;
        sbi.bmiHeader.biPlanes = 1;
        sbi.bmiHeader.biBitCount = 32;
        sbi.bmiHeader.biCompression = BI_RGB;
        SetStretchBltMode(dc, COLORONCOLOR);
        int r1 = StretchDIBits(dc, 20, 7, 50, 18, 2, 3, 8, -4, pat, &sbi, DIB_RGB_COLORS, SRCINVERT);
        CHECK(r1 == -8, "StretchDIBits SRCINVERT sy+sh<0 ret=%d (want -8)", r1);
        int r2 = StretchDIBits(dc, -8, 15, 34, 28, 2, 0, 6, -3, pat, &sbi, DIB_RGB_COLORS, NOTSRCCOPY);
        CHECK(r2 == -8, "StretchDIBits NOTSRCCOPY sy+sh<0 ret=%d (want -8)", r2);
        int r3 = StretchDIBits(dc, 64, 3, -54, -9, 2, 0, 5, -4, pat, &sbi, DIB_RGB_COLORS, SRCCOPY);
        CHECK(r3 == 0, "StretchDIBits SRCCOPY sy+sh<0 ret=%d (want 0)", r3);
    }

    /* 2. IntersectClipRect off-surface when no clip selected, then OffsetClipRgn */
    {
        SelectClipRgn(dc, NULL);
        SetWindowOrgEx(dc, 3, 95, NULL);
        SetViewportOrgEx(dc, 0, 0, NULL);
        int r = IntersectClipRect(dc, -7, 54, 49, 30);
        RECT cb = { 1, 1, 1, 1 };
        int cbt = GetClipBox(dc, &cb);
        CHECK(r == COMPLEXREGION, "off-surface IntersectClipRect(no prior clip) ret=%d (want 3)", r);
        CHECK(cbt == NULLREGION && cb.left == 0 && cb.right == 0, "off-surface GetClipBox=%d", cbt);
        int ro = OffsetClipRgn(dc, -1, -19);
        CHECK(ro == SIMPLEREGION, "OffsetClipRgn on off-surface clip ret=%d (want 2)", ro);
    }

    /* 3. IntersectClipRect emptying a 1-rect clip: above-bottom -> COMPLEXREGION, below-bottom -> NULLREGION */
    {
        SetWindowOrgEx(dc, -95, 12, NULL);
        SetViewportOrgEx(dc, -84, -56, NULL);
        HRGN r1 = CreateRectRgn(0, 5, 38, 6);
        ExtSelectClipRgn(dc, r1, RGN_COPY);
        DeleteObject(r1);
        int r = IntersectClipRect(dc, 28, -8, 66, 33);
        CHECK(r == COMPLEXREGION, "IntersectClipRect emptying 1-rect clip above bottom ret=%d (want 3)", r);
        CHECK(ExcludeClipRect(dc, 22, -5, 31, 42) == NULLREGION, "clip is now empty");

        SetWindowOrgEx(dc, 0, 0, NULL);
        SetViewportOrgEx(dc, 0, 0, NULL);
        HRGN r2 = CreateRectRgn(5, 5, 20, 20);
        SelectClipRgn(dc, r2);
        DeleteObject(r2);
        int rb = IntersectClipRect(dc, 50, 50, 60, 60);
        CHECK(rb == COMPLEXREGION, "IntersectClipRect emptying 1-rect clip below bottom ret=%d (want 3)", rb);
        SelectClipRgn(dc, NULL);
    }

    /* 4. SetMapMode(MM_ISOTROPIC) initializes extents to MM_LOMETRIC, preserves if already MM_ISOTROPIC */
    {
        SetMapMode(dc, MM_LOMETRIC);
        SIZE lo_we = { 0, 0 }, lo_ve = { 0, 0 };
        GetWindowExtEx(dc, &lo_we);
        GetViewportExtEx(dc, &lo_ve);

        SetMapMode(dc, MM_TEXT);
        int prev = SetMapMode(dc, MM_ISOTROPIC);
        SIZE iso_we = { 0, 0 }, iso_ve = { 0, 0 };
        GetWindowExtEx(dc, &iso_we);
        GetViewportExtEx(dc, &iso_ve);
        CHECK(prev == MM_TEXT, "SetMapMode(MM_ISOTROPIC) prev=%d", prev);
        CHECK(iso_we.cx == lo_we.cx && iso_we.cy == lo_we.cy && iso_ve.cx == lo_ve.cx && iso_ve.cy == lo_ve.cy,
              "MM_ISOTROPIC init ext=(%ld,%ld)/(%ld,%ld) want (%ld,%ld)/(%ld,%ld)",
              (long)iso_we.cx, (long)iso_we.cy, (long)iso_ve.cx, (long)iso_ve.cy,
              (long)lo_we.cx, (long)lo_we.cy, (long)lo_ve.cx, (long)lo_ve.cy);

        SetWindowExtEx(dc, 50, 50, NULL);
        SetViewportExtEx(dc, 100, 100, NULL);
        SetMapMode(dc, MM_ISOTROPIC);
        GetWindowExtEx(dc, &iso_we);
        GetViewportExtEx(dc, &iso_ve);
        CHECK(iso_we.cx == 50 && iso_we.cy == 50 && iso_ve.cx == 100 && iso_ve.cy == 100,
              "MM_ISOTROPIC->MM_ISOTROPIC kept custom extents (%ld,%ld)/(%ld,%ld)",
              (long)iso_we.cx, (long)iso_we.cy, (long)iso_ve.cx, (long)iso_ve.cy);
        SetMapMode(dc, MM_TEXT);
    }

    SelectObject(dc, old);
    DeleteObject(dib);
    DeleteDC(dc);
}

/* =========================================================================
 * PART 2: User32 (z-order, message-only, SWP, DeferWindowPos, SetParent,
 *         DestroyWindow owned, MinMax, Placement, ShowWindow, SetWindowLong)
 * ========================================================================= */
static void test_user32(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = trace_proc;
    wc.hInstance = hi;
    wc.lpszClassName = L"W1132_CLS";
    CHECK(RegisterClassExW(&wc) != 0, "RegisterClassExW");

    memset(g_slot, 0, sizeof(g_slot));
    /* 0: overlapped, 1: tool popup, 2/3: popups owned by 0, 4/5: children of 0, 6: child of 4, 7: message-only */
    g_slot[0] = CreateWindowExW(0, L"W1132_CLS", NULL, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, 100, 100, 400, 300, NULL, NULL, hi, NULL);
    g_slot[1] = CreateWindowExW(WS_EX_TOOLWINDOW, L"W1132_CLS", NULL, WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME, 520, 140, 300, 220, NULL, NULL, hi, NULL);
    g_slot[2] = CreateWindowExW(0, L"W1132_CLS", NULL, WS_POPUP | WS_BORDER, 150, 150, 120, 90, g_slot[0], NULL, hi, NULL);
    g_slot[3] = CreateWindowExW(WS_EX_DLGMODALFRAME, L"W1132_CLS", NULL, WS_OVERLAPPED | WS_CAPTION, 180, 170, 160, 110, g_slot[0], NULL, hi, NULL);
    g_slot[4] = CreateWindowExW(0, L"W1132_CLS", NULL, WS_CHILD | WS_VISIBLE | WS_BORDER, 10, 10, 120, 80, g_slot[0], NULL, hi, NULL);
    g_slot[5] = CreateWindowExW(WS_EX_CLIENTEDGE, L"W1132_CLS", NULL, WS_CHILD | WS_CLIPSIBLINGS, 60, 40, 150, 100, g_slot[0], NULL, hi, NULL);
    g_slot[6] = CreateWindowExW(0, L"W1132_CLS", NULL, WS_CHILD | WS_VISIBLE, 5, 5, 50, 30, g_slot[4], NULL, hi, NULL);
    g_slot[7] = CreateWindowExW(0, L"W1132_CLS", NULL, 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, hi, NULL);
    for (int i = 0; i < 8; i++) CHECK(g_slot[i] != NULL, "create slot %d", i);

    /* 1. Message-only window excluded from desktop GetTopWindow / GW_HWNDNEXT walk */
    {
        int saw_msg = 0, saw_top0 = 0;
        for (HWND h = GetTopWindow(NULL); h; h = GetWindow(h, GW_HWNDNEXT)) {
            if (h == g_slot[7]) saw_msg = 1;
            if (h == g_slot[0]) saw_top0 = 1;
        }
        CHECK(!saw_msg && saw_top0, "desktop z-order: saw_msg=%d saw_top0=%d", saw_msg, saw_top0);
    }

    /* 2. SetWindowPos validation: self, cross-parent, child+HWND_TOPMOST/NOTOPMOST */
    {
        RECT wr_before, wr_after;
        GetWindowRect(g_slot[0], &wr_before);

        trace_clear();
        CHECK(SetWindowPos(g_slot[0], g_slot[0], 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "swp self");
        CHECK(g_trace[0] == 0, "swp self trace='%s' (want empty)", g_trace);

        trace_clear();
        CHECK(SetWindowPos(g_slot[4], HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "swp child topmost");
        CHECK(g_trace[0] == 0 && !(GetWindowLongW(g_slot[4], GWL_EXSTYLE) & WS_EX_TOPMOST),
              "swp child topmost trace='%s'", g_trace);

        trace_clear();
        CHECK(SetWindowPos(g_slot[4], HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED), "swp child notopmost");
        CHECK(g_trace[0] == 0, "swp child notopmost trace='%s'", g_trace);

        trace_clear();
        CHECK(SetWindowPos(g_slot[0], g_slot[6], 91, -2, 118, 8, SWP_NOMOVE | SWP_NOACTIVATE | SWP_FRAMECHANGED), "swp cross-parent");
        GetWindowRect(g_slot[0], &wr_after);
        CHECK(g_trace[0] == 0 && EqualRect(&wr_before, &wr_after),
              "swp cross-parent trace='%s' rect unchanged", g_trace);
    }

    /* 3. SetWindowPos SWP_HIDEWINDOW / SWP_SHOWWINDOW do NOT send WM_SHOWWINDOW */
    {
        trace_clear();
        CHECK(SetWindowPos(g_slot[4], NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOSENDCHANGING | SWP_HIDEWINDOW), "swp hide");
        CHECK(strcmp(g_trace, "4d") == 0, "swp hide trace='%s' (want '4d')", g_trace);

        trace_clear();
        CHECK(SetWindowPos(g_slot[4], NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW), "swp show");
        CHECK(strcmp(g_trace, "4i4d") == 0, "swp show trace='%s' (want '4i4d')", g_trace);
    }

    /* 4. SetWindowLong(GWL_EXSTYLE, WS_EX_TOOLWINDOW) on top-level sends no WM_NCCALCSIZE */
    {
        trace_clear();
        LONG old_ex = GetWindowLongW(g_slot[3], GWL_EXSTYLE);
        SetWindowLongW(g_slot[3], GWL_EXSTYLE, old_ex | WS_EX_TOOLWINDOW);
        CHECK(strcmp(g_trace, "3y3Y") == 0, "setlong TOOLWINDOW trace='%s' (want '3y3Y')", g_trace);
    }

    /* 5. DeferWindowPos mixed-parent batch is a no-op returning TRUE */
    {
        RECT r4_before, r6_before, r4_after, r6_after;
        GetWindowRect(g_slot[4], &r4_before);
        GetWindowRect(g_slot[6], &r6_before);
        trace_clear();
        HDWP dwp = BeginDeferWindowPos(2);
        dwp = DeferWindowPos(dwp, g_slot[4], HWND_TOP, 3, 4, 40, 30, SWP_NOACTIVATE);
        dwp = DeferWindowPos(dwp, g_slot[6], HWND_TOP, 10, 9, 50, 39, SWP_NOACTIVATE);
        CHECK(dwp != NULL && EndDeferWindowPos(dwp), "mixed-parent EndDeferWindowPos");
        GetWindowRect(g_slot[4], &r4_after);
        GetWindowRect(g_slot[6], &r6_after);
        CHECK(g_trace[0] == 0 && EqualRect(&r4_before, &r4_after) && EqualRect(&r6_before, &r6_after),
              "mixed-parent defer did nothing (trace='%s')", g_trace);
    }

    /* 6. BringWindowToTop on child: already-top -> 'ia', non-top -> 'iad' */
    {
        /* slot 4 is above slot 5 under slot 0 */
        trace_clear();
        CHECK(BringWindowToTop(g_slot[4]), "b2top already-top child");
        CHECK(strcmp(g_trace, "4i4a") == 0, "b2top already-top trace='%s' (want '4i4a')", g_trace);

        trace_clear();
        CHECK(BringWindowToTop(g_slot[5]), "b2top non-top child");
        CHECK(strcmp(g_trace, "5i5a5d") == 0, "b2top non-top trace='%s' (want '5i5a5d')", g_trace);
    }

    /* 7. SetParent messages: hidden -> iadm, visible same-parent -> wiaw, visible -> msg-only -> widmw */
    {
        /* slot 5 is hidden, parent is 0; reparent to slot 7 (message-only) */
        trace_clear();
        CHECK(SetParent(g_slot[5], g_slot[7]) == g_slot[0], "SetParent hidden 5->7");
        CHECK(strcmp(g_trace, "5i5a5d5m") == 0, "SetParent hidden trace='%s' (want '5i5a5d5m')", g_trace);

        /* Show slot 5 (child of hidden 7) via SW_SHOWNA -> only '5w' */
        trace_clear();
        ShowWindow(g_slot[5], SW_SHOWNA);
        CHECK(strcmp(g_trace, "5w") == 0, "ShowWindow hidden child SW_SHOWNA trace='%s' (want '5w')", g_trace);

        /* Already-visible slot 5 SW_SHOWNA still sends '5w' */
        trace_clear();
        ShowWindow(g_slot[5], SW_SHOWNA);
        CHECK(strcmp(g_trace, "5w") == 0, "ShowWindow already-vis child SW_SHOWNA trace='%s' (want '5w')", g_trace);

        /* Visible slot 5 reparented to SAME parent 7 (already top child) -> '5w5i5a5w' */
        trace_clear();
        CHECK(SetParent(g_slot[5], g_slot[7]) == g_slot[7], "SetParent same parent");
        CHECK(strcmp(g_trace, "5w5i5a5w") == 0, "SetParent same-parent trace='%s' (want '5w5i5a5w')", g_trace);

        /* Visible slot 5 reparented to HWND_MESSAGE -> '5w5i5d5m5w' (no WM_CHILDACTIVATE) and in msg-only sibling list */
        trace_clear();
        CHECK(SetParent(g_slot[5], HWND_MESSAGE) == g_slot[7], "SetParent to HWND_MESSAGE");
        CHECK(strcmp(g_trace, "5w5i5d5m5w") == 0, "SetParent to HWND_MESSAGE trace='%s' (want '5w5i5d5m5w')", g_trace);
        CHECK(GetWindow(g_slot[5], GW_HWNDNEXT) == g_slot[7], "msg-only child sibling GW_HWNDNEXT == slot 7");

        /* Restore slot 5 back under slot 0 */
        SetParent(g_slot[5], g_slot[0]);
    }

    /* 8. Child minimize / restore / maximize + WindowPlacement */
    {
        /* Minimize child 6 (child of 4) via SetWindowPlacement(SW_SHOWMINNOACTIVE) */
        WINDOWPLACEMENT wp;
        memset(&wp, 0, sizeof(wp));
        wp.length = sizeof(wp);
        wp.flags = WPF_SETMINPOSITION;
        wp.showCmd = SW_SHOWMINNOACTIVE;
        wp.ptMinPosition.x = 3; wp.ptMinPosition.y = 4;
        wp.rcNormalPosition.left = 10; wp.rcNormalPosition.top = 12;
        wp.rcNormalPosition.right = 90; wp.rcNormalPosition.bottom = 62;
        CHECK(SetWindowPlacement(g_slot[6], &wp), "SetWindowPlacement minimize child");
        RECT wr, cr;
        GetWindowRect(g_slot[6], &wr);
        GetClientRect(g_slot[6], &cr);
        CHECK(IsIconic(g_slot[6]) && (wr.right - wr.left) == 160 && (wr.bottom - wr.top) == 28 && cr.right == 0 && cr.bottom == 0,
              "minimized child: iconic=%d size=%ldx%ld client=%ldx%ld",
              IsIconic(g_slot[6]), (long)(wr.right - wr.left), (long)(wr.bottom - wr.top), (long)cr.right, (long)cr.bottom);

        WINDOWPLACEMENT gwp;
        memset(&gwp, 0, sizeof(gwp));
        gwp.length = sizeof(gwp);
        CHECK(GetWindowPlacement(g_slot[6], &gwp), "GetWindowPlacement child");
        CHECK((gwp.flags & WPF_SETMINPOSITION) && gwp.ptMinPosition.x == 3 && gwp.ptMinPosition.y == 4 && gwp.showCmd == SW_SHOWMINIMIZED,
              "child placement flags=%u min=%ld,%ld sc=%u", gwp.flags, (long)gwp.ptMinPosition.x, (long)gwp.ptMinPosition.y, gwp.showCmd);

        /* Restore child 6 with new rcNormalPosition */
        wp.flags = 0;
        wp.showCmd = SW_RESTORE;
        wp.rcNormalPosition.left = 20; wp.rcNormalPosition.top = 15;
        wp.rcNormalPosition.right = 100; wp.rcNormalPosition.bottom = 75;
        CHECK(SetWindowPlacement(g_slot[6], &wp), "SetWindowPlacement restore child");
        GetClientRect(g_slot[6], &cr);
        CHECK(!IsIconic(g_slot[6]) && cr.right == 80 && cr.bottom == 60,
              "restored child: iconic=%d client=%ldx%ld", IsIconic(g_slot[6]), (long)cr.right, (long)cr.bottom);

        /* Maximize child 6: fills parent 4's client area, sets WPF_RESTORETOMAXIMIZED */
        RECT p4cr;
        GetClientRect(g_slot[4], &p4cr);
        ShowWindow(g_slot[6], SW_MAXIMIZE);
        GetClientRect(g_slot[6], &cr);
        memset(&gwp, 0, sizeof(gwp));
        gwp.length = sizeof(gwp);
        GetWindowPlacement(g_slot[6], &gwp);
        CHECK(IsZoomed(g_slot[6]) && cr.right == p4cr.right && cr.bottom == p4cr.bottom && (gwp.flags & WPF_RESTORETOMAXIMIZED),
              "maximized child: zoomed=%d client=%ldx%ld want=%ldx%ld flags=%u",
              IsZoomed(g_slot[6]), (long)cr.right, (long)cr.bottom, (long)p4cr.right, (long)p4cr.bottom, gwp.flags);

        /* Maximized -> minimized -> SW_RESTORE restores child back to maximized geometry (not stuck at 160x28) */
        ShowWindow(g_slot[6], SW_MINIMIZE);
        GetWindowRect(g_slot[6], &wr);
        CHECK(IsIconic(g_slot[6]) && (wr.right - wr.left) == 160 && (wr.bottom - wr.top) == 28,
              "max->min child: iconic=%d size=%ldx%ld", IsIconic(g_slot[6]), (long)(wr.right - wr.left), (long)(wr.bottom - wr.top));
        ShowWindow(g_slot[6], SW_RESTORE);
        GetClientRect(g_slot[6], &cr);
        CHECK(IsZoomed(g_slot[6]) && !IsIconic(g_slot[6]) && cr.right == p4cr.right && cr.bottom == p4cr.bottom,
              "max->min->SW_RESTORE child: zoomed=%d iconic=%d client=%ldx%ld want=%ldx%ld",
              IsZoomed(g_slot[6]), IsIconic(g_slot[6]), (long)cr.right, (long)cr.bottom, (long)p4cr.right, (long)p4cr.bottom);

        ShowWindow(g_slot[6], SW_RESTORE);
    }

    /* 9. Top-level WM_GETMINMAXINFO default ptMinTrackSize */
    {
        RECT wr;
        MoveWindow(g_slot[0], 216, 13, 51, 34, FALSE);
        GetWindowRect(g_slot[0], &wr);
        CHECK((wr.right - wr.left) == 136 && (wr.bottom - wr.top) == 39,
              "overlapped MoveWindow min clamp: %ldx%ld (want 136x39)",
              (long)(wr.right - wr.left), (long)(wr.bottom - wr.top));

        MoveWindow(g_slot[1], 119, 186, 6, 34, FALSE);
        GetWindowRect(g_slot[1], &wr);
        CHECK((wr.right - wr.left) == 42 && (wr.bottom - wr.top) == 39,
              "toolwindow MoveWindow min clamp: %ldx%ld (want 42x39)",
              (long)(wr.right - wr.left), (long)(wr.bottom - wr.top));
    }

    /* 10. Topmost z-order promotion after lowest topmost & owner-owned z-order */
    {
        /* Make slot 2 topmost */
        trace_clear();
        CHECK(SetWindowPos(g_slot[2], HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "slot 2 topmost");
        CHECK((GetWindowLongW(g_slot[2], GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "slot 2 has WS_EX_TOPMOST");

        /* Insert non-topmost slot 0 after lowest topmost (slot 2) -> slot 0 becomes topmost too */
        CHECK(SetWindowPos(g_slot[0], g_slot[2], 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER), "slot 0 after topmost 2");
        CHECK((GetWindowLongW(g_slot[0], GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "slot 0 promoted to WS_EX_TOPMOST");
    }

    /* 11. DestroyWindow on top-level destroys direct owned popups, NOT popups owned by a child */
    {
        /* Set slot 2's owner to child slot 4; keep slot 3's owner as top-level slot 0 */
        HWND old_child4 = g_slot[4];
        SetWindowLongPtrW(g_slot[2], GWLP_HWNDPARENT, (LONG_PTR)old_child4);
        CHECK(DestroyWindow(g_slot[0]), "DestroyWindow(0)");
        CHECK(!IsWindow(g_slot[0]) && !IsWindow(g_slot[3]) && !IsWindow(old_child4), "0, 3, 4 destroyed");
        CHECK(IsWindow(g_slot[2]), "slot 2 (owned by child 4) survived DestroyWindow(0)");
        CHECK(GetParent(g_slot[2]) == old_child4 && GetAncestor(g_slot[2], GA_ROOTOWNER) == old_child4,
              "slot 2 stale child owner preserved: GetParent=%p GA_ROOTOWNER=%p want=%p",
              (void *)GetParent(g_slot[2]), (void *)GetAncestor(g_slot[2], GA_ROOTOWNER), (void *)old_child4);
    }

    for (int i = 7; i >= 0; i--) if (g_slot[i] && IsWindow(g_slot[i])) DestroyWindow(g_slot[i]);
    UnregisterClassW(L"W1132_CLS", hi);
}

int main(void)
{
    test_gdi();
    test_user32();
    printf("wave_1132_sweep91_u32_gdi: %d checks, %d failed\n", g_checks, g_fails);
    if (g_fails == 0) printf("WAVE_1132 OK\n");
    return g_fails ? 1 : 0;
}
