/*
 * wave_1140_sweep91_u32_spi_polish.c - Regression test for Wave #16 sweep91
 * u32_winpos_zorder + user32_display SPI Win11 26100 parity polish.
 *
 * Headless (hidden windows and SPI queries only).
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
    case WM_NCCALCSIZE: ch = 'c'; break;
    case WM_WINDOWPOSCHANGING: ch = 'i'; break;
    case WM_WINDOWPOSCHANGED: ch = 'd'; break;
    case WM_MOVE: ch = 'm'; break;
    case WM_SIZE: ch = 's'; break;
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

static void top_order(char *out, size_t n)
{
    size_t k = 0;
    int guard = 0;
    for (HWND h = GetTopWindow(NULL); h && guard < 4096 && k + 3 < n; h = GetWindow(h, GW_HWNDNEXT), guard++) {
        char id = slot_id(h);
        if (id < '0' || id > '7') continue;
        out[k++] = id;
        if (GetWindowLongW(h, GWL_EXSTYLE) & WS_EX_TOPMOST) out[k++] = 't';
    }
    out[k] = 0;
}

static void test_winpos_zorder_polish(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = trace_proc;
    wc.hInstance = hi;
    wc.lpszClassName = L"W1140_CLS";
    CHECK(RegisterClassExW(&wc) != 0, "RegisterClassExW");

    memset(g_slot, 0, sizeof(g_slot));
    g_slot[0] = CreateWindowExW(0, L"W1140_CLS", NULL, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, 100, 100, 400, 300, NULL, NULL, hi, NULL);
    g_slot[1] = CreateWindowExW(WS_EX_TOOLWINDOW, L"W1140_CLS", NULL, WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME, 520, 140, 300, 220, NULL, NULL, hi, NULL);
    g_slot[2] = CreateWindowExW(0, L"W1140_CLS", NULL, WS_POPUP | WS_BORDER, 150, 150, 120, 90, g_slot[0], NULL, hi, NULL);
    g_slot[3] = CreateWindowExW(WS_EX_DLGMODALFRAME, L"W1140_CLS", NULL, WS_OVERLAPPED | WS_CAPTION, 180, 170, 160, 110, g_slot[0], NULL, hi, NULL);
    g_slot[4] = CreateWindowExW(0, L"W1140_CLS", NULL, WS_CHILD | WS_VISIBLE | WS_BORDER, 10, 10, 120, 80, g_slot[0], NULL, hi, NULL);
    g_slot[5] = CreateWindowExW(WS_EX_CLIENTEDGE, L"W1140_CLS", NULL, WS_CHILD | WS_CLIPSIBLINGS, 60, 40, 150, 100, g_slot[0], NULL, hi, NULL);
    g_slot[6] = CreateWindowExW(0, L"W1140_CLS", NULL, WS_CHILD | WS_VISIBLE, 5, 5, 50, 30, g_slot[4], NULL, hi, NULL);
    for (int i = 0; i < 7; i++) CHECK(g_slot[i] != NULL, "create slot %d", i);

    char z[32];

    /* 1. Owned popups keep top-to-bottom relative order (3201, not 2301) and receive
     *    WM_WINDOWPOSCHANGING before their owner on child SW_RESTORE and SWP_NOSENDCHANGING. */
    {
        top_order(z, sizeof(z));
        CHECK(strcmp(z, "3210") == 0, "initial order='%s' (want '3210')", z);

        WINDOWPLACEMENT wp;
        memset(&wp, 0, sizeof(wp));
        wp.length = sizeof(wp);
        wp.showCmd = SW_SHOWMINNOACTIVE;
        wp.rcNormalPosition.left = 10; wp.rcNormalPosition.top = 10;
        wp.rcNormalPosition.right = 100; wp.rcNormalPosition.bottom = 80;
        CHECK(SetWindowPlacement(g_slot[6], &wp), "minimize child 6");

        trace_clear();
        wp.flags = WPF_RESTORETOMAXIMIZED;
        wp.showCmd = SW_RESTORE;
        wp.rcNormalPosition.left = 20; wp.rcNormalPosition.top = 20;
        wp.rcNormalPosition.right = 120; wp.rcNormalPosition.bottom = 100;
        CHECK(SetWindowPlacement(g_slot[6], &wp), "restore child 6");
        top_order(z, sizeof(z));
        CHECK(strcmp(z, "3201") == 0, "after child restore order='%s' (want '3201')", z);
        CHECK(strcmp(g_trace, "6i6c6a6d6m6s3i2i0i0d") == 0,
              "child restore trace='%s' (want '6i6c6a6d6m6s3i2i0i0d')", g_trace);

        trace_clear();
        CHECK(SetWindowPos(g_slot[0], HWND_TOP, 0, 0, 0, 0,
                           SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_NOSENDCHANGING),
              "swp owner HWND_TOP with SWP_NOSENDCHANGING");
        top_order(z, sizeof(z));
        CHECK(strcmp(z, "3201") == 0, "after swp HWND_TOP order='%s' (want '3201')", z);
        CHECK(strcmp(g_trace, "3i2i0c0d") == 0,
              "swp owner SWP_NOSENDCHANGING trace='%s' (want '3i2i0c0d')", g_trace);
    }

    /* 2. Topmost popup promotes owner under topmost band; recreated non-topmost siblings land below
     *    promoted owner; SWP_NOOWNERZORDER moves owner out without clearing owned WS_EX_TOPMOST. */
    {
        CHECK(SetWindowPos(g_slot[2], HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE),
              "promote slot 2 to topmost");
        CHECK((GetWindowLongW(g_slot[2], GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "slot 2 is topmost");
        CHECK((GetWindowLongW(g_slot[0], GWL_EXSTYLE) & WS_EX_TOPMOST) == 0, "owner 0 not topmost");

        /* Recreate slot 3 (non-topmost) -> lands below promoted owner 0 */
        DestroyWindow(g_slot[3]);
        g_slot[3] = CreateWindowExW(WS_EX_DLGMODALFRAME, L"W1140_CLS", NULL, WS_OVERLAPPED | WS_CAPTION,
                                    180, 170, 160, 110, g_slot[0], NULL, hi, NULL);
        CHECK(g_slot[3] != NULL, "recreate slot 3");
        top_order(z, sizeof(z));
        CHECK(strcmp(z, "2t031") == 0, "after recreate 3 under promoted owner: '%s' (want '2t031')", z);

        /* Recreate slot 1 (non-topmost, unowned) -> also lands below promoted owner 0 */
        DestroyWindow(g_slot[1]);
        g_slot[1] = CreateWindowExW(WS_EX_TOOLWINDOW, L"W1140_CLS", NULL,
                                    WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME,
                                    520, 140, 300, 220, NULL, NULL, hi, NULL);
        CHECK(g_slot[1] != NULL, "recreate slot 1");
        top_order(z, sizeof(z));
        CHECK(strcmp(z, "2t013") == 0, "after recreate 1 under promoted owner: '%s' (want '2t013')", z);

        /* Move owner 0 below 3 with SWP_NOOWNERZORDER -> 0 moves (0i0d) and owned 2 keeps WS_EX_TOPMOST */
        trace_clear();
        CHECK(SetWindowPos(g_slot[0], g_slot[3], 0, 0, 0, 0,
                           SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER),
              "swp owner 0 below 3 with SWP_NOOWNERZORDER");
        top_order(z, sizeof(z));
        CHECK(strcmp(z, "2t130") == 0, "after swp 0 below 3: '%s' (want '2t130')", z);
        CHECK(strcmp(g_trace, "0i0d") == 0, "swp 0 below 3 trace='%s' (want '0i0d')", g_trace);
        CHECK((GetWindowLongW(g_slot[2], GWL_EXSTYLE) & WS_EX_TOPMOST) != 0,
              "SWP_NOOWNERZORDER kept slot 2 WS_EX_TOPMOST");
    }

    /* 3. HWND_NOTOPMOST on an already non-topmost window is a no-op (no z-order change or WPC). */
    {
        /* Place 1 below 3 and 0: 2t, 3, 0, 1 */
        CHECK(SetWindowPos(g_slot[1], HWND_BOTTOM, 0, 0, 0, 0,
                           SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER),
              "move slot 1 to bottom");
        top_order(z, sizeof(z));
        CHECK(strcmp(z, "2t301") == 0, "before NOTOPMOST order='%s' (want '2t301')", z);

        trace_clear();
        CHECK(SetWindowPos(g_slot[1], HWND_NOTOPMOST, 0, 0, 0, 0,
                           SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER | SWP_NOSENDCHANGING),
              "swp non-topmost 1 HWND_NOTOPMOST");
        top_order(z, sizeof(z));
        CHECK(strcmp(z, "2t301") == 0 && g_trace[0] == 0,
              "HWND_NOTOPMOST on non-topmost: order='%s' trace='%s' (want '2t301' / empty)", z, g_trace);

        /* HWND_NOTOPMOST on an actually topmost window still demotes it */
        CHECK(SetWindowPos(g_slot[2], HWND_NOTOPMOST, 0, 0, 0, 0,
                           SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER),
              "demote topmost 2 via HWND_NOTOPMOST");
        CHECK((GetWindowLongW(g_slot[2], GWL_EXSTYLE) & WS_EX_TOPMOST) == 0,
              "slot 2 demoted from WS_EX_TOPMOST");
    }

    /* 4. SWP_NOOWNERZORDER when inserting owner after a topmost window does not promote owned popups. */
    {
        CHECK(SetWindowPos(g_slot[3], HWND_TOPMOST, 0, 0, 0, 0,
                           SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER),
              "make slot 3 topmost");
        CHECK(SetWindowPos(g_slot[0], g_slot[3], 0, 0, 0, 0,
                           SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER),
              "insert owner 0 after topmost 3 with SWP_NOOWNERZORDER");
        CHECK((GetWindowLongW(g_slot[0], GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "slot 0 became topmost");
        CHECK((GetWindowLongW(g_slot[2], GWL_EXSTYLE) & WS_EX_TOPMOST) == 0,
              "owned slot 2 stayed non-topmost with SWP_NOOWNERZORDER");
    }

    /* 5. SetWindowLongW(GWL_STYLE, WS_VSCROLL) without SWP_FRAMECHANGED does not send WM_NCCALCSIZE
     *    or shrink client rect (neither immediately nor on a subsequent move-only DeferWindowPos). */
    {
        RECT cr0, cr1, cr2, cr3;
        GetClientRect(g_slot[5], &cr0);
        LONG st0 = GetWindowLongW(g_slot[5], GWL_STYLE);

        trace_clear();
        SetWindowLongW(g_slot[5], GWL_STYLE, st0 | WS_VSCROLL);
        GetClientRect(g_slot[5], &cr1);
        CHECK(strcmp(g_trace, "5y5Y") == 0, "setlong WS_VSCROLL trace='%s' (want '5y5Y')", g_trace);
        CHECK(cr1.right == cr0.right && cr1.bottom == cr0.bottom,
              "client rect unchanged before SWP_FRAMECHANGED: %ldx%ld vs %ldx%ld",
              (long)cr1.right, (long)cr1.bottom, (long)cr0.right, (long)cr0.bottom);

        trace_clear();
        HDWP dwp = BeginDeferWindowPos(1);
        dwp = DeferWindowPos(dwp, g_slot[5], HWND_TOP, 70, 50, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        CHECK(dwp != NULL && EndDeferWindowPos(dwp), "DeferWindowPos move-only");
        GetClientRect(g_slot[5], &cr2);
        CHECK(strcmp(g_trace, "5i5d5m") == 0 && cr2.right == cr0.right && cr2.bottom == cr0.bottom,
              "move-only defer after WS_VSCROLL: trace='%s' client=%ldx%ld",
              g_trace, (long)cr2.right, (long)cr2.bottom);

        CHECK(SetWindowPos(g_slot[5], NULL, 0, 0, 0, 0,
                           SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED),
              "SWP_FRAMECHANGED applies WS_VSCROLL");
        GetClientRect(g_slot[5], &cr3);
        CHECK(cr3.right == cr0.right - GetSystemMetrics(SM_CXVSCROLL),
              "after SWP_FRAMECHANGED client width=%ld (want %ld)",
              (long)cr3.right, (long)(cr0.right - GetSystemMetrics(SM_CXVSCROLL)));
    }

    for (int i = 6; i >= 0; i--) if (g_slot[i] && IsWindow(g_slot[i])) DestroyWindow(g_slot[i]);
    UnregisterClassW(L"W1140_CLS", hi);
}

static void test_spi_polish(void)
{
    /* 1. SPI_GETFOCUSBORDERWIDTH (0x200E) / HEIGHT (0x2010): reject uiParam != 0 with ERROR_INVALID_PARAMETER */
    UINT v = 0xDEADBEEFu;
    SetLastError(0);
    BOOL r = SystemParametersInfoW(SPI_GETFOCUSBORDERWIDTH, 4, &v, 0);
    CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER && v == 0xDEADBEEFu,
          "SPI_GETFOCUSBORDERWIDTH uip=4: r=%d gle=%lu v=%u", r, GetLastError(), v);

    SetLastError(0);
    r = SystemParametersInfoW(SPI_GETFOCUSBORDERWIDTH, 8, &v, 0);
    CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER && v == 0xDEADBEEFu,
          "SPI_GETFOCUSBORDERWIDTH uip=8: r=%d gle=%lu v=%u", r, GetLastError(), v);

    SetLastError(0);
    r = SystemParametersInfoW(SPI_GETFOCUSBORDERWIDTH, 0, &v, 0);
    CHECK(r && v == (UINT)GetSystemMetrics(SM_CXFOCUSBORDER) && v == 1,
          "SPI_GETFOCUSBORDERWIDTH uip=0: r=%d v=%u", r, v);

    v = 0xCAFEBABEu;
    SetLastError(0);
    r = SystemParametersInfoW(SPI_GETFOCUSBORDERHEIGHT, 1, &v, 0);
    CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER && v == 0xCAFEBABEu,
          "SPI_GETFOCUSBORDERHEIGHT uip=1: r=%d gle=%lu", r, GetLastError());

    SetLastError(0);
    r = SystemParametersInfoW(SPI_GETFOCUSBORDERHEIGHT, 0, &v, 0);
    CHECK(r && v == (UINT)GetSystemMetrics(SM_CYFOCUSBORDER) && v == 1,
          "SPI_GETFOCUSBORDERHEIGHT uip=0: r=%d v=%u", r, v);

    /* 2. SPI_GET/SETFONTSMOOTHINGORIENTATION lives at 0x2012/0x2013 (separate from 0x200E/0x200F) */
    UINT orig_orient = 0;
    CHECK(SystemParametersInfoW(SPI_GETFONTSMOOTHINGORIENTATION, 0, &orig_orient, 0),
          "SPI_GETFONTSMOOTHINGORIENTATION uip=0");
    SetLastError(0);
    CHECK(!SystemParametersInfoW(SPI_GETFONTSMOOTHINGORIENTATION, 4, &v, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "SPI_GETFONTSMOOTHINGORIENTATION uip=4 fails");
    CHECK(SystemParametersInfoW(SPI_SETFONTSMOOTHINGORIENTATION, 0, (void *)(ULONG_PTR)0, 0),
          "SPI_SETFONTSMOOTHINGORIENTATION=0");
    UINT cur_orient = 99, cur_fbw = 99;
    CHECK(SystemParametersInfoW(SPI_GETFONTSMOOTHINGORIENTATION, 0, &cur_orient, 0) && cur_orient == 0,
          "orient updated to 0 (got %u)", cur_orient);
    CHECK(SystemParametersInfoW(SPI_GETFOCUSBORDERWIDTH, 0, &cur_fbw, 0) && cur_fbw == 1,
          "focus border width untouched by font smoothing orientation (got %u)", cur_fbw);
    CHECK(SystemParametersInfoW(SPI_SETFONTSMOOTHINGORIENTATION, 0, (void *)(ULONG_PTR)orig_orient, 0),
          "restore SPI_SETFONTSMOOTHINGORIENTATION");

    /* 3. SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS) at 96, 192, and 1000 DPI */
    typedef BOOL (WINAPI *fn_spi_dpi)(UINT, UINT, void *, UINT, UINT);
    fn_spi_dpi pSpiDpi = (fn_spi_dpi)(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "SystemParametersInfoForDpi");
    CHECK(pSpiDpi != NULL, "GetProcAddress(SystemParametersInfoForDpi)");
    if (pSpiDpi) {
        NONCLIENTMETRICSW n96, n192, n1000;
        memset(&n96, 0, sizeof(n96)); n96.cbSize = sizeof(n96);
        memset(&n192, 0, sizeof(n192)); n192.cbSize = sizeof(n192);
        memset(&n1000, 0, sizeof(n1000)); n1000.cbSize = sizeof(n1000);

        CHECK(pSpiDpi(SPI_GETNONCLIENTMETRICS, sizeof(n96), &n96, 0, 96), "SpiDpi 96");
        CHECK(n96.iBorderWidth == 1 && n96.iScrollWidth == 17 && n96.iScrollHeight == 17 &&
              n96.iCaptionWidth == 36 && n96.iCaptionHeight == 22 && n96.iSmCaptionHeight == 22 &&
              n96.iMenuHeight == 19 && n96.lfCaptionFont.lfHeight == -12 && n96.lfMessageFont.lfHeight == -12,
              "96 DPI NCM: b=%d sw=%d sh=%d cw=%d ch=%d sm=%d mh=%d cf=%ld mf=%ld",
              n96.iBorderWidth, n96.iScrollWidth, n96.iScrollHeight, n96.iCaptionWidth,
              n96.iCaptionHeight, n96.iSmCaptionHeight, n96.iMenuHeight,
              (long)n96.lfCaptionFont.lfHeight, (long)n96.lfMessageFont.lfHeight);

        CHECK(pSpiDpi(SPI_GETNONCLIENTMETRICS, sizeof(n192), &n192, 0, 192), "SpiDpi 192");
        CHECK(n192.iBorderWidth == 2 && n192.iScrollWidth == 34 && n192.iScrollHeight == 34 &&
              n192.iCaptionWidth == 72 && n192.iCaptionHeight == 44 && n192.iSmCaptionHeight == 44 &&
              n192.iMenuHeight == 38 && n192.iPaddedBorderWidth == 2 * n96.iPaddedBorderWidth &&
              n192.lfCaptionFont.lfHeight == -24 && n192.lfMessageFont.lfHeight == -24,
              "192 DPI NCM: b=%d sw=%d sh=%d cw=%d ch=%d sm=%d mh=%d pb=%d cf=%ld mf=%ld",
              n192.iBorderWidth, n192.iScrollWidth, n192.iScrollHeight, n192.iCaptionWidth,
              n192.iCaptionHeight, n192.iSmCaptionHeight, n192.iMenuHeight, n192.iPaddedBorderWidth,
              (long)n192.lfCaptionFont.lfHeight, (long)n192.lfMessageFont.lfHeight);

        CHECK(pSpiDpi(SPI_GETNONCLIENTMETRICS, sizeof(n1000), &n1000, 0, 1000), "SpiDpi 1000");
        CHECK(n1000.iBorderWidth == 10 && n1000.iScrollWidth == 17 && n1000.iScrollHeight == 17 &&
              n1000.iCaptionWidth == 377 && n1000.iCaptionHeight == 22 && n1000.iSmCaptionHeight == 22 &&
              n1000.iMenuHeight == 19 && n1000.iPaddedBorderWidth == n96.iPaddedBorderWidth &&
              n1000.lfCaptionFont.lfHeight == -12 && n1000.lfMessageFont.lfHeight == -125,
              "1000 DPI NCM: b=%d sw=%d sh=%d cw=%d ch=%d sm=%d mh=%d pb=%d cf=%ld mf=%ld",
              n1000.iBorderWidth, n1000.iScrollWidth, n1000.iScrollHeight, n1000.iCaptionWidth,
              n1000.iCaptionHeight, n1000.iSmCaptionHeight, n1000.iMenuHeight, n1000.iPaddedBorderWidth,
              (long)n1000.lfCaptionFont.lfHeight, (long)n1000.lfMessageFont.lfHeight);
    }
}

int main(void)
{
    test_winpos_zorder_polish();
    test_spi_polish();
    printf("wave_1140_sweep91_u32_spi_polish: %d checks, %d failed\n", g_checks, g_fails);
    if (g_fails == 0) printf("WAVE_1140 OK\n");
    return g_fails ? 1 : 0;
}
