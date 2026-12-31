/*
 * Regression test for Hunt 68 WSI fixes (dual-arch x64 + i386):
 *  - H68-WSI-01 (P1): host_get_monitor_info() populates rect[0..3] via tt_user_monitor_rect(idx)
 *    while preserving physical *w/*h display mode size, fixing multi-monitor HiDPI DesktopCoordinates
 *    overlap, non-zero primary origin translation, DPI-unaware fullscreen oversizing, and per-thread
 *    DPI context parity.
 *  - H68-WSI-02 (P2): gdi_commit() keeps tt_wl_lock() held across attach_background_impl(ww, false).
 *  - P3 cursor cache & topmost restore sanity checks.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails;
static volatile LONG g_checks;
#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef int32_t (WINAPI *mon_info_fn)(uint32_t, int32_t *, uint32_t *);
typedef int32_t (WINAPI *set_wnd_rect_fn)(HWND, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t);
typedef int32_t (WINAPI *fs_enter_fn)(HWND, uint32_t, uint32_t, uint32_t);
typedef BOOL (WINAPI *set_proc_dpi_ctx_fn)(void *);
typedef void *(WINAPI *set_thr_dpi_ctx_fn)(void *);

typedef struct {
    HMONITOR mons[8];
    int count;
} MonList;

static BOOL CALLBACK enum_mon_cb(HMONITOR h, HDC dc, LPRECT r, LPARAM lp)
{
    (void)dc; (void)r;
    MonList *ml = (MonList *)lp;
    if (ml->count < 8) ml->mons[ml->count++] = h;
    return TRUE;
}

static LRESULT CALLBACK h68_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static HCURSOR make_custom_cursor(BYTE pattern)
{
    DWORD xor_px[16 * 16];
    BYTE and_mask[16 * 2];
    for (int i = 0; i < 16 * 16; i++)
        xor_px[i] = 0xFF000000u | ((DWORD)pattern << 16) | ((DWORD)(i & 0xFF) << 8) | 0x40u;
    memset(and_mask, 0, sizeof(and_mask));

    BITMAPV5HEADER bi;
    memset(&bi, 0, sizeof(bi));
    bi.bV5Size = sizeof(bi);
    bi.bV5Width = 16;
    bi.bV5Height = -16;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00FF0000u;
    bi.bV5GreenMask = 0x0000FF00u;
    bi.bV5BlueMask = 0x000000FFu;
    bi.bV5AlphaMask = 0xFF000000u;

    void *bits = NULL;
    HDC dc = GetDC(NULL);
    HBITMAP hColor = CreateDIBSection(dc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
    ReleaseDC(NULL, dc);
    if (!hColor || !bits) {
        if (hColor) DeleteObject(hColor);
        return NULL;
    }
    memcpy(bits, xor_px, sizeof(xor_px));
    HBITMAP hMask = CreateBitmap(16, 16, 1, 1, and_mask);
    ICONINFO ii;
    memset(&ii, 0, sizeof(ii));
    ii.fIcon = FALSE;
    ii.xHotspot = 2;
    ii.yHotspot = 2;
    ii.hbmMask = hMask;
    ii.hbmColor = hColor;
    HCURSOR hc = (HCURSOR)CreateIconIndirect(&ii);
    DeleteObject(hColor);
    if (hMask) DeleteObject(hMask);
    return hc;
}

static void check_mon_parity(mon_info_fn p_mon, uint32_t idx, HMONITOR hm,
                             int32_t want_l, int32_t want_t, int32_t want_r, int32_t want_b,
                             uint32_t want_w, uint32_t want_h, const char *tag)
{
    MONITORINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.cbSize = sizeof(mi);
    CHECK(GetMonitorInfoW(hm, &mi), "%s mon%u GetMonitorInfoW failed", tag, idx);

    int32_t r[4] = { 0 };
    uint32_t wh[2] = { 0 };
    int32_t rc = p_mon(idx, r, wh);
    CHECK(rc == 0, "%s mon%u host_get_monitor_info rc=%ld", tag, idx, (long)rc);
    CHECK(r[0] == mi.rcMonitor.left && r[1] == mi.rcMonitor.top &&
          r[2] == mi.rcMonitor.right && r[3] == mi.rcMonitor.bottom,
          "%s mon%u rect=[%ld,%ld,%ld,%ld] != GetMonitorInfoW=[%ld,%ld,%ld,%ld]",
          tag, idx, (long)r[0], (long)r[1], (long)r[2], (long)r[3],
          (long)mi.rcMonitor.left, (long)mi.rcMonitor.top,
          (long)mi.rcMonitor.right, (long)mi.rcMonitor.bottom);
    CHECK(r[0] == want_l && r[1] == want_t && r[2] == want_r && r[3] == want_b,
          "%s mon%u rect=[%ld,%ld,%ld,%ld] want=[%ld,%ld,%ld,%ld]",
          tag, idx, (long)r[0], (long)r[1], (long)r[2], (long)r[3],
          (long)want_l, (long)want_t, (long)want_r, (long)want_b);
    CHECK(wh[0] == want_w && wh[1] == want_h,
          "%s mon%u phys=%ux%u want=%ux%u", tag, idx, wh[0], wh[1], want_w, want_h);
}

static void run_wayland_stress(HWND hwnd)
{
    /* Exercise rapid A<->B cached cursor swaps and >32-entry cache eviction (wayland_input.cpp P3). */
    HCURSOR cA = make_custom_cursor(0x11);
    HCURSOR cB = make_custom_cursor(0x22);
    CHECK(cA != NULL && cB != NULL, "make_custom_cursor A/B failed");
    if (cA && cB) {
        for (int i = 0; i < 64; i++) {
            SetCursor((i & 1) ? cB : cA);
            SetCursor((i & 1) ? cA : cB);
        }
        SetCursor(NULL);
        SetCursor(cA);
    }
    HCURSOR extra[40];
    memset(extra, 0, sizeof(extra));
    for (int i = 0; i < 40; i++) {
        extra[i] = make_custom_cursor((BYTE)(0x30 + i));
        if (extra[i]) SetCursor(extra[i]);
    }
    SetCursor(LoadCursorW(NULL, (LPCWSTR)MAKEINTRESOURCEW(32512)));
    for (int i = 0; i < 40; i++) {
        if (extra[i]) DestroyCursor(extra[i]);
    }
    if (cA) DestroyCursor(cA);
    if (cB) DestroyCursor(cB);

    /* Exercise layered alpha GDI paint + concurrent ShowWindow/DestroyWindow (H68-WSI-02 path). */
    HWND hAlpha = CreateWindowExW(WS_EX_LAYERED, L"H68WsiCls", L"h68_alpha",
                                  WS_POPUP | WS_VISIBLE, 0, 0, 320, 240,
                                  NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hAlpha != NULL, "CreateWindowExW(alpha) failed");
    if (hAlpha) {
        HDC scr = GetDC(NULL);
        HDC mem = CreateCompatibleDC(scr);
        BITMAPINFO bi;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = 320;
        bi.bmiHeader.biHeight = -240;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        void *px = NULL;
        HBITMAP bmp = CreateDIBSection(scr, &bi, DIB_RGB_COLORS, &px, NULL, 0);
        if (bmp && px) {
            memset(px, 0x80, 320u * 240u * 4u);
            HGDIOBJ old = SelectObject(mem, bmp);
            SIZE sz = { 320, 240 };
            POINT pt0 = { 0, 0 };
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 200, AC_SRC_ALPHA };
            for (int i = 0; i < 8; i++)
                UpdateLayeredWindow(hAlpha, scr, &pt0, &sz, mem, &pt0, 0, &bf, ULW_ALPHA);
            SelectObject(mem, old);
            DeleteObject(bmp);
        }
        DeleteDC(mem);
        ReleaseDC(NULL, scr);
        DestroyWindow(hAlpha);
    }
    (void)hwnd;
}

int main(int argc, char **argv)
{
    int wl_mode = (argc > 1 && strcmp(argv[1], "wl") == 0);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = h68_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H68WsiCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW failed");

    HWND hwnd = CreateWindowExW(0, L"H68WsiCls", L"h68_wsi",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                50, 50, 640, 480, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");
    if (!hwnd) return 1;

    if (wl_mode) {
        run_wayland_stress(hwnd);
        DestroyWindow(hwnd);
        if (g_fails == 0) {
            printf("TEST_H68_P1_WSI_1440 WL OK (%ld checks)\n", (long)g_checks);
            return 0;
        }
        return 1;
    }

    HMODULE dxgi = LoadLibraryA("dxgi.dll");
    CHECK(dxgi != NULL, "LoadLibraryA(dxgi.dll) failed");
    if (!dxgi) { DestroyWindow(hwnd); return 1; }

    mon_info_fn p_mon = (mon_info_fn)(void *)GetProcAddress(dxgi, "DXGIMockH68MonInfo1440");
    set_wnd_rect_fn p_setr = (set_wnd_rect_fn)(void *)GetProcAddress(dxgi, "DXGIMockH68SetWndRect1440");
    fs_enter_fn p_fs = (fs_enter_fn)(void *)GetProcAddress(dxgi, "DXGIMockSjP1FsEnter1440");
    CHECK(p_mon && p_setr && p_fs, "GetProcAddress(DXGIMockH68*) failed");
    if (!p_mon || !p_setr || !p_fs) { DestroyWindow(hwnd); return 1; }

    MonList ml;
    memset(&ml, 0, sizeof(ml));
    CHECK(EnumDisplayMonitors(NULL, NULL, enum_mon_cb, (LPARAM)&ml), "EnumDisplayMonitors failed");
    CHECK(ml.count == 2, "expected 2 synthetic monitors, got %d", ml.count);
    if (ml.count < 2) { DestroyWindow(hwnd); return 1; }

    /* 1. DPI-unaware process on 4K@150% primary (logical 2560x1440) + 1080p@100% secondary:
     *    host_get_monitor_info rect must be logical [0,0,2560,1440] and [2560,0,4480,1080]
     *    while *w/*h stay physical 3840x2160 and 1920x1080. */
    check_mon_parity(p_mon, 0, ml.mons[0], 0, 0, 2560, 1440, 3840, 2160, "unaware");
    check_mon_parity(p_mon, 1, ml.mons[1], 2560, 0, 4480, 1080, 1920, 1080, "unaware");

    int32_t r0[4] = { 0 }, r1[4] = { 0 };
    CHECK(p_mon(0, r0, NULL) == 0 && p_mon(1, r1, NULL) == 0, "unaware rect fetch failed");
    CHECK(p_setr(hwnd, r0[0], r0[1], r0[2] - r0[0], r0[3] - r0[1], 1, 1) == 0, "set_window_rect(mon0) failed");
    RECT wr;
    CHECK(GetWindowRect(hwnd, &wr) && wr.left == 0 && wr.top == 0 && wr.right == 2560 && wr.bottom == 1440,
          "unaware mon0 HWND=[%ld,%ld,%ld,%ld] want=[0,0,2560,1440] (must not oversize by 1.5x)",
          (long)wr.left, (long)wr.top, (long)wr.right, (long)wr.bottom);
    CHECK(p_setr(hwnd, r1[0], r1[1], r1[2] - r1[0], r1[3] - r1[1], 0, 1) == 0, "set_window_rect(mon1) failed");
    CHECK(GetWindowRect(hwnd, &wr) && wr.left == 2560 && wr.top == 0 && wr.right == 4480 && wr.bottom == 1080,
          "unaware mon1 HWND=[%ld,%ld,%ld,%ld] want=[2560,0,4480,1080]",
          (long)wr.left, (long)wr.top, (long)wr.right, (long)wr.bottom);
    CHECK(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) == ml.mons[1],
          "unaware mon1 MonitorFromWindow landed on wrong monitor");

    /* 2. Per-Monitor DPI-Aware v2:
     *    Mon 0 = [0, 0, 3840, 2160], Mon 1 = [3840, 0, 5760, 1080] (contiguous, NO overlap at x=2560). */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    set_proc_dpi_ctx_fn pSetProcDpi = (set_proc_dpi_ctx_fn)(void *)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
    set_thr_dpi_ctx_fn pSetThrDpi = (set_thr_dpi_ctx_fn)(void *)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
    CHECK(pSetProcDpi != NULL && pSetThrDpi != NULL, "missing DPI awareness context APIs");
    if (pSetProcDpi) {
        CHECK(pSetProcDpi((void *)(intptr_t)-4 /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */),
              "SetProcessDpiAwarenessContext(PMv2) failed");
        check_mon_parity(p_mon, 0, ml.mons[0], 0, 0, 3840, 2160, 3840, 2160, "pmv2");
        check_mon_parity(p_mon, 1, ml.mons[1], 3840, 0, 5760, 1080, 1920, 1080, "pmv2");

        CHECK(p_mon(1, r1, NULL) == 0, "pmv2 mon1 rect fetch failed");
        CHECK(p_setr(hwnd, r1[0], r1[1], r1[2] - r1[0], r1[3] - r1[1], 1, 1) == 0, "pmv2 set_window_rect(mon1) failed");
        CHECK(GetWindowRect(hwnd, &wr) && wr.left == 3840 && wr.top == 0 && wr.right == 5760 && wr.bottom == 1080,
              "pmv2 mon1 HWND=[%ld,%ld,%ld,%ld] want=[3840,0,5760,1080]",
              (long)wr.left, (long)wr.top, (long)wr.right, (long)wr.bottom);
        CHECK(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) == ml.mons[1],
              "pmv2 mon1 MonitorFromWindow landed on wrong monitor (overlap bug)");

        /* 3. Per-thread DPI context override (UNAWARE thread inside PMv2 process) stays in sync with GetMonitorInfoW. */
        if (pSetThrDpi) {
            void *prev = pSetThrDpi((void *)(intptr_t)-1 /* DPI_AWARENESS_CONTEXT_UNAWARE */);
            CHECK(prev != NULL, "SetThreadDpiAwarenessContext(UNAWARE) failed");
            MONITORINFO mi0, mi1;
            memset(&mi0, 0, sizeof(mi0)); mi0.cbSize = sizeof(mi0);
            memset(&mi1, 0, sizeof(mi1)); mi1.cbSize = sizeof(mi1);
            CHECK(GetMonitorInfoW(ml.mons[0], &mi0) && GetMonitorInfoW(ml.mons[1], &mi1),
                  "thr-unaware GetMonitorInfoW failed");
            int32_t tr0[4] = { 0 }, tr1[4] = { 0 };
            uint32_t tw0[2] = { 0 }, tw1[2] = { 0 };
            CHECK(p_mon(0, tr0, tw0) == 0 && p_mon(1, tr1, tw1) == 0, "thr-unaware host_get_monitor_info failed");
            CHECK(tr0[0] == mi0.rcMonitor.left && tr0[1] == mi0.rcMonitor.top &&
                  tr0[2] == mi0.rcMonitor.right && tr0[3] == mi0.rcMonitor.bottom,
                  "thr-unaware mon0 rect mismatch");
            CHECK(tr1[0] == mi1.rcMonitor.left && tr1[1] == mi1.rcMonitor.top &&
                  tr1[2] == mi1.rcMonitor.right && tr1[3] == mi1.rcMonitor.bottom,
                  "thr-unaware mon1 rect mismatch");
            CHECK(tw0[0] == 3840 && tw0[1] == 2160 && tw1[0] == 1920 && tw1[1] == 1080,
                  "thr-unaware physical mode changed (%ux%u, %ux%u)", tw0[0], tw0[1], tw1[0], tw1[1]);
            pSetThrDpi(prev);
        }

        /* 4. Mode emulation on Mon 1 updates both rect and physical mode, and DestroyWindow restores both. */
        HWND hFs = CreateWindowExW(WS_EX_TOPMOST, L"H68WsiCls", L"h68_fs",
                                   WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                   100, 100, 640, 480, NULL, NULL, wc.hInstance, NULL);
        CHECK(hFs != NULL, "CreateWindowExW(hFs) failed");
        if (hFs) {
            CHECK((GetWindowLongW(hFs, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "hFs missing WS_EX_TOPMOST");
            CHECK(p_fs(hFs, 1, 1280, 720) == 1, "p_fs(hFs, 1, 1280, 720) failed");
            check_mon_parity(p_mon, 1, ml.mons[1], 3840, 0, 5120, 720, 1280, 720, "pmv2-emu");
            DestroyWindow(hFs);
            check_mon_parity(p_mon, 1, ml.mons[1], 3840, 0, 5760, 1080, 1920, 1080, "pmv2-restored");
        }
    }

    run_wayland_stress(hwnd);
    DestroyWindow(hwnd);

    if (g_fails == 0) {
        printf("TEST_H68_P1_WSI_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    return 1;
}
