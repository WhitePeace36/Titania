/* Regression tests for G4 MONITORS on KWin virtual with two outputs (150% primary + 100% secondary):
 *  - WND-3: fractional-scale resizable window keeps exact client size without off-by-1 or extra WM_SIZE
 *  - WND-4: floating top-level window tracks real Wayland output in window_monitor (GetDpiForWindow,
 *           MonitorFromWindow, child DPI, initial WM_DPICHANGED on first enter, no spurious WM_DPICHANGED) */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <windows.h>

#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif
#ifndef WM_DPICHANGED_BEFOREPARENT
#define WM_DPICHANGED_BEFOREPARENT 0x02E2
#endif
#ifndef WM_DPICHANGED_AFTERPARENT
#define WM_DPICHANGED_AFTERPARENT 0x02E3
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static HRESULT (WINAPI *pGetDpiForMonitor)(HMONITOR, int, UINT *, UINT *);
static int (WINAPI *pPace)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);

struct mon_info {
    HMONITOR hm;
    RECT rc;
    UINT dpi;
    bool primary;
};
static struct mon_info g_mons[8];
static int g_nmons;

static BOOL CALLBACK enum_mon_cb(HMONITOR hm, HDC dc, LPRECT rc, LPARAM lp)
{
    (void)dc; (void)lp;
    if (g_nmons >= 8) return FALSE;
    MONITORINFO mi = { sizeof mi };
    if (!GetMonitorInfoW(hm, &mi)) return TRUE;
    UINT dx = 0, dy = 0;
    if (!pGetDpiForMonitor || pGetDpiForMonitor(hm, 0, &dx, &dy) != S_OK) dx = 96;
    g_mons[g_nmons].hm = hm;
    g_mons[g_nmons].rc = *rc;
    g_mons[g_nmons].dpi = dx;
    g_mons[g_nmons].primary = (mi.dwFlags & MONITORINFOF_PRIMARY) != 0;
    g_nmons++;
    return TRUE;
}

static int g_size_count;
static int g_last_cw, g_last_ch;
static int g_dpi_count;
static UINT g_dpi_x, g_dpi_y;
static UINT g_dpi_in_msg;
static HMONITOR g_hm_in_msg;
static int g_child_before, g_child_after;

static LRESULT CALLBACK main_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        if (dc) FillRect(dc, &ps.rcPaint, (HBRUSH)(COLOR_WINDOW + 1));
        EndPaint(h, &ps);
        return 0;
    }
    if (m == WM_SIZE) {
        g_size_count++;
        g_last_cw = LOWORD(lp);
        g_last_ch = HIWORD(lp);
        return 0;
    }
    if (m == WM_DPICHANGED) {
        g_dpi_count++;
        g_dpi_x = LOWORD(wp);
        g_dpi_y = HIWORD(wp);
        g_dpi_in_msg = GetDpiForWindow(h);
        g_hm_in_msg = MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DPICHANGED_BEFOREPARENT) g_child_before++;
    else if (m == WM_DPICHANGED_AFTERPARENT) g_child_after++;
    return DefWindowProcW(h, m, wp, lp);
}

static void pump_ms(DWORD ms)
{
    DWORD t0 = GetTickCount();
    MSG msg;
    for (;;) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (GetTickCount() - t0 >= ms) break;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}

static bool wait_configured(HWND h, DWORD max_ms)
{
    DWORD t0 = GetTickCount();
    MSG msg;
    for (;;) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (pPace) {
            LONGLONG v[16] = { 0 };
            if (pPace(h, 0, v, 11, NULL, NULL) >= 11 && (v[10] & 2)) return true;
        }
        if (GetTickCount() - t0 >= max_ms) return false;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}

static void test_wnd3(const struct mon_info *m150)
{
    static const int sizes[][2] = { { 600, 400 }, { 601, 401 }, { 1000, 601 }, { 584, 361 } };
    for (int i = 0; i < 4; i++) {
        int want_w = sizes[i][0], want_h = sizes[i][1];
        RECT wr = { 0, 0, want_w, want_h };
        CHECK(AdjustWindowRectEx(&wr, WS_OVERLAPPEDWINDOW, FALSE, 0));
        int ow = wr.right - wr.left, oh = wr.bottom - wr.top;
        g_size_count = 0;
        g_last_cw = g_last_ch = 0;
        HWND h = CreateWindowExW(0, L"Mon1440Main", L"wnd3", WS_OVERLAPPEDWINDOW,
                                 m150->rc.left + 20, m150->rc.top + 20, ow, oh,
                                 NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(h != NULL);
        if (!h) continue;
        RECT cr0 = { 0 };
        CHECK(GetClientRect(h, &cr0) && cr0.right == want_w && cr0.bottom == want_h);
        ShowWindow(h, SW_SHOW);
        UpdateWindow(h);
        CHECK(wait_configured(h, 1000));
        /* Wait for the post-first-commit echo configure from KWin to arrive and be processed. */
        pump_ms(150);
        RECT cr = { 0 };
        CHECK(GetClientRect(h, &cr));
        if (cr.right != want_w || cr.bottom != want_h || g_size_count != 1) {
            printf("WND-3 case %d: want %dx%d (1 WM_SIZE), got %ldx%ld (%d WM_SIZE, last=%dx%d)\n",
                   i, want_w, want_h, (long)cr.right, (long)cr.bottom, g_size_count, g_last_cw, g_last_ch);
        }
        CHECK(cr.right == want_w && cr.bottom == want_h);
        CHECK(g_size_count == 1);
        DestroyWindow(h);
    }
}

static void test_wnd4(const struct mon_info *m150, const struct mon_info *m100)
{
    /* 1. Floating top-level created with rectangle on the 100% secondary monitor, mapped by KWin onto 150% primary. */
    g_dpi_count = 0; g_dpi_x = g_dpi_y = g_dpi_in_msg = 0;
    g_hm_in_msg = NULL;
    g_child_before = g_child_after = 0;
    HWND h = CreateWindowExW(0, L"Mon1440Main", L"wnd4", WS_OVERLAPPEDWINDOW,
                             m100->rc.left + 80, m100->rc.top + 80, 480, 320,
                             NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL);
    HWND ch = CreateWindowExW(0, L"Mon1440Child", L"ch", WS_CHILD | WS_VISIBLE,
                              10, 10, 100, 40, h, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(ch != NULL);
    /* Before show: not mapped yet, follows its rectangle on m100. */
    CHECK(GetDpiForWindow(h) == 96);
    CHECK(GetDpiForWindow(ch) == 96);
    CHECK(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST) == m100->hm);
    CHECK(MonitorFromWindow(ch, MONITOR_DEFAULTTONEAREST) == m100->hm);
    CHECK(g_dpi_count == 0);

    ShowWindow(h, SW_SHOW);
    UpdateWindow(h);
    CHECK(wait_configured(h, 1000));
    DWORD t0 = GetTickCount();
    while (g_dpi_count == 0 && GetTickCount() - t0 < 800) pump_ms(20);
    pump_ms(120);   /* ensure no duplicate WM_DPICHANGED */

    UINT dpi_h = GetDpiForWindow(h), dpi_c = GetDpiForWindow(ch);
    HMONITOR hm_h = MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST);
    HMONITOR hm_null = MonitorFromWindow(h, MONITOR_DEFAULTTONULL);
    HMONITOR hm_c = MonitorFromWindow(ch, MONITOR_DEFAULTTONEAREST);
    if (dpi_h != 144 || dpi_c != 144 || hm_h != m150->hm || g_dpi_count != 1) {
        printf("WND-4 shown: dpi_h=%u dpi_c=%u dpi_in_msg=%u mon_ok=%d count=%d (%ux%u) child=%d/%d\n",
               dpi_h, dpi_c, g_dpi_in_msg, hm_h == m150->hm, g_dpi_count, g_dpi_x, g_dpi_y,
               g_child_before, g_child_after);
    }
    CHECK(g_dpi_count == 1);
    CHECK(g_dpi_x == 144 && g_dpi_y == 144);
    CHECK(g_dpi_in_msg == 144);
    CHECK(g_hm_in_msg == m150->hm);
    CHECK(g_child_before == 1 && g_child_after == 1);
    CHECK(dpi_h == 144);
    CHECK(dpi_c == 144);
    CHECK(hm_h == m150->hm);
    CHECK(hm_null == m150->hm);
    CHECK(hm_c == m150->hm);

    /* Monitor info queried from MonitorFromWindow gives the real 150% monitor (for fullscreen/maximize). */
    MONITORINFO mi = { sizeof mi };
    CHECK(GetMonitorInfoW(hm_h, &mi));
    CHECK(mi.rcMonitor.left == m150->rc.left && mi.rcMonitor.top == m150->rc.top &&
          mi.rcMonitor.right == m150->rc.right && mi.rcMonitor.bottom == m150->rc.bottom);

    /* Hiding falls back to rectangle; re-showing on m150 restores m150 without a duplicate WM_DPICHANGED. */
    ShowWindow(h, SW_HIDE);
    CHECK(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST) == m100->hm);
    CHECK(GetDpiForWindow(h) == 96);
    ShowWindow(h, SW_SHOW);
    UpdateWindow(h);
    CHECK(wait_configured(h, 1000));
    pump_ms(120);
    CHECK(GetDpiForWindow(h) == 144);
    CHECK(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST) == m150->hm);
    CHECK(g_dpi_count == 1);
    DestroyWindow(h);

    /* 2. Floating top-level created directly on m150: already 144 DPI, must get 0 spurious WM_DPICHANGED. */
    g_dpi_count = 0;
    HWND h2 = CreateWindowExW(0, L"Mon1440Main", L"wnd4-same", WS_OVERLAPPEDWINDOW,
                              m150->rc.left + 40, m150->rc.top + 40, 400, 260,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h2 != NULL);
    ShowWindow(h2, SW_SHOW);
    UpdateWindow(h2);
    CHECK(wait_configured(h2, 1000));
    pump_ms(120);
    CHECK(GetDpiForWindow(h2) == 144);
    CHECK(MonitorFromWindow(h2, MONITOR_DEFAULTTONEAREST) == m150->hm);
    CHECK(g_dpi_count == 0);
    DestroyWindow(h2);

    /* 3. Unaware window created on m100 and mapped on m150: stays 96 DPI and receives 0 WM_DPICHANGED. */
    g_dpi_count = 0;
    DPI_AWARENESS_CONTEXT prev_ctx = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_UNAWARE);
    HWND h3 = CreateWindowExW(0, L"Mon1440Main", L"wnd4-unaware", WS_OVERLAPPEDWINDOW,
                              m100->rc.left + 80, m100->rc.top + 80, 320, 200,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetThreadDpiAwarenessContext(prev_ctx);
    CHECK(h3 != NULL);
    ShowWindow(h3, SW_SHOW);
    UpdateWindow(h3);
    CHECK(wait_configured(h3, 1000));
    pump_ms(120);
    CHECK(GetDpiForWindow(h3) == 96);
    CHECK(g_dpi_count == 0);
    DestroyWindow(h3);

    /* 4. Toplevel -> hide -> passive layer transition (replace_surface): stale m150 output must clear immediately. */
    g_dpi_count = 0;
    HWND h5 = CreateWindowExW(WS_EX_TOOLWINDOW, L"Mon1440Main", L"wnd4-layer", WS_POPUP,
                              m100->rc.left + 60, m100->rc.top + 60, 240, 120,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h5 != NULL);
    ShowWindow(h5, SW_SHOW);
    UpdateWindow(h5);
    CHECK(wait_configured(h5, 1000));
    t0 = GetTickCount();
    while (MonitorFromWindow(h5, MONITOR_DEFAULTTONEAREST) != m150->hm && GetTickCount() - t0 < 800) pump_ms(20);
    CHECK(MonitorFromWindow(h5, MONITOR_DEFAULTTONEAREST) == m150->hm);
    CHECK(GetDpiForWindow(h5) == 144);
    ShowWindow(h5, SW_HIDE);
    ShowWindow(h5, SW_SHOWNOACTIVATE);
    /* Immediately after passive layer show (before any compositor event), must reflect m100, not stale m150. */
    CHECK(MonitorFromWindow(h5, MONITOR_DEFAULTTONEAREST) == m100->hm);
    CHECK(GetDpiForWindow(h5) == 96);
    pump_ms(120);
    CHECK(MonitorFromWindow(h5, MONITOR_DEFAULTTONEAREST) == m100->hm);
    CHECK(GetDpiForWindow(h5) == 96);
    DestroyWindow(h5);

    /* 5. WS_POPUP mapped on m150 then reparented via SetParent to a local window on m100 (w->wl becomes NULL):
     *    must not keep stale m150 output from win_real_mon. */
    HWND p6 = CreateWindowExW(0, L"Mon1440Main", L"wnd4-parent", WS_OVERLAPPEDWINDOW,
                              m100->rc.left + 20, m100->rc.top + 20, 360, 240,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND h6 = CreateWindowExW(0, L"Mon1440Main", L"wnd4-reparent", WS_POPUP,
                              m100->rc.left + 60, m100->rc.top + 60, 200, 120,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(p6 != NULL && h6 != NULL);
    ShowWindow(h6, SW_SHOW);
    UpdateWindow(h6);
    CHECK(wait_configured(h6, 1000));
    t0 = GetTickCount();
    while (MonitorFromWindow(h6, MONITOR_DEFAULTTONEAREST) != m150->hm && GetTickCount() - t0 < 800) pump_ms(20);
    CHECK(MonitorFromWindow(h6, MONITOR_DEFAULTTONEAREST) == m150->hm);
    CHECK(GetDpiForWindow(h6) == 144);
    CHECK(SetParent(h6, p6) != NULL);
    CHECK(MonitorFromWindow(h6, MONITOR_DEFAULTTONEAREST) == m100->hm);
    CHECK(GetDpiForWindow(h6) == 96);
    DestroyWindow(h6);
    DestroyWindow(p6);

    /* 6. Fullscreen window targeting secondary m100 (while primary m150 is 150%): stays 96 DPI, 0 spurious WM_DPICHANGED. */
    g_dpi_count = 0;
    HWND h4 = CreateWindowExW(0, L"Mon1440Main", L"wnd4-fs100", WS_POPUP,
                              m100->rc.left, m100->rc.top,
                              m100->rc.right - m100->rc.left, m100->rc.bottom - m100->rc.top,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h4 != NULL);
    ShowWindow(h4, SW_SHOW);
    UpdateWindow(h4);
    CHECK(wait_configured(h4, 1000));
    pump_ms(120);
    CHECK(GetDpiForWindow(h4) == 96);
    CHECK(MonitorFromWindow(h4, MONITOR_DEFAULTTONEAREST) == m100->hm);
    CHECK(g_dpi_count == 0);
    DestroyWindow(h4);
}

int main(void)
{
    CHECK(SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2));
    HMODULE sh = LoadLibraryA("shcore.dll");
    HMODULE u32 = GetModuleHandleA("user32.dll");
    *(FARPROC *)&pGetDpiForMonitor = sh ? GetProcAddress(sh, "GetDpiForMonitor") : NULL;
    *(FARPROC *)&pPace = u32 ? GetProcAddress(u32, "TitaniaWlTestPace") : NULL;
    CHECK(pGetDpiForMonitor != NULL);
    CHECK(pPace != NULL);

    CHECK(EnumDisplayMonitors(NULL, NULL, enum_mon_cb, 0));
    const struct mon_info *m150 = NULL, *m100 = NULL;
    for (int i = 0; i < g_nmons; i++) {
        printf("mon %d: rc=(%ld,%ld)-(%ld,%ld) dpi=%u primary=%d\n", i,
               (long)g_mons[i].rc.left, (long)g_mons[i].rc.top,
               (long)g_mons[i].rc.right, (long)g_mons[i].rc.bottom,
               g_mons[i].dpi, g_mons[i].primary);
        if (g_mons[i].dpi == 144 && g_mons[i].primary) m150 = &g_mons[i];
        else if (g_mons[i].dpi == 96) m100 = &g_mons[i];
    }
    CHECK(g_nmons == 2 && m150 != NULL && m100 != NULL);
    if (!m150 || !m100) {
        printf("MONITORS 1440 FAILED (%d)\n", fails);
        return 1;
    }

    WNDCLASSW wc = { 0, main_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"Mon1440Main" };
    WNDCLASSW wcc = { 0, child_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"Mon1440Child" };
    CHECK(RegisterClassW(&wc) && RegisterClassW(&wcc));

    test_wnd3(m150);
    test_wnd4(m150, m100);

    printf(fails ? "MONITORS 1440 FAILED (%d)\n" : "MONITORS 1440 OK\n", fails);
    return fails != 0;
}
