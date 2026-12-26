/*
 * Regression tests for Hades (1145360) Bug #1 + SIB-HADES-FS-1..5:
 *   FS-1 (user32.cpp): covers_monitor allows WS_MAXIMIZE on borderless windows (rejects minimized/captioned)
 *   FS-2 (user32_events.cpp): TT_WM_CONFIGURE preserves w->maximized / WS_MAXIMIZE while fs==1 and across fs->max
 *   FS-3 (user32_window.cpp, user32_misc.cpp, user32.cpp, wayland_popup.cpp, wayland_surface.cpp):
 *        skip conflicting set_maximized on fullscreen windows & sync maximize on fullscreen transitions
 *   FS-4 (user32_geom.cpp): SetWindowLong(GWL_STYLE) syncs w->maximized when WS_MAXIMIZE changes
 *   FS-5 (wayland_popup.cpp): arm fs/max wl_display.sync after initial wl_surface_commit in tt_wl_show
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        DWORD e_ = GetLastError(); \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)e_); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static HWND g_track_hwnd = NULL;
static int g_track_size_restored = 0;

static LRESULT CALLBACK fs_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SIZE && h == g_track_hwnd && wp == SIZE_RESTORED)
        g_track_size_restored++;
    return DefWindowProcW(h, m, wp, lp);
}

static void pump_for(DWORD ms)
{
    MSG msg;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < ms) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}

static void wire_mark(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    fflush(stdout);
    fprintf(stderr, "%s\n", buf);
    fflush(stderr);
}

static void get_primary_monitor(RECT *mr)
{
    POINT pt = { 0, 0 };
    HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi;
    memset(&mi, 0, sizeof mi);
    mi.cbSize = sizeof mi;
    CHECK(GetMonitorInfoW(hm, &mi), "GetMonitorInfoW primary failed");
    *mr = mi.rcMonitor;
}

static void register_cls(const WCHAR *name)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = fs_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = name;
    RegisterClassW(&wc);
}

static void test_headless(void)
{
    RECT mr;
    get_primary_monitor(&mr);
    int sw = mr.right - mr.left, sh = mr.bottom - mr.top;
    CHECK(sw >= 640 && sh >= 480, "monitor size %dx%d", sw, sh);

    register_cls(L"HadesFs1440");
    HINSTANCE hi = GetModuleHandleW(NULL);

    /* (a) Borderless monitor-sized WS_POPUP + ShowWindow(SW_MAXIMIZE) */
    DWORD fs_style = WS_POPUP | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN | WS_SYSMENU;
    HWND h = CreateWindowExW(0, L"HadesFs1440", L"hades_hl", fs_style,
                             mr.left, mr.top, sw, sh, NULL, NULL, hi, NULL);
    CHECK(h != NULL, "CreateWindowExW hades_hl");
    if (h) {
        ShowWindow(h, SW_MAXIMIZE);
        RECT rc;
        CHECK(IsZoomed(h), "expected IsZoomed after SW_MAXIMIZE on monitor-sized WS_POPUP");
        CHECK((GetWindowLongW(h, GWL_STYLE) & WS_MAXIMIZE) != 0, "expected WS_MAXIMIZE style bit");
        CHECK(GetWindowRect(h, &rc) && rc.left == mr.left && rc.top == mr.top &&
              rc.right == mr.right && rc.bottom == mr.bottom,
              "rect (%ld,%ld-%ld,%ld) != monitor", rc.left, rc.top, rc.right, rc.bottom);

        /* (b) SIB-HADES-FS-4: SetWindowLong strips WS_MAXIMIZE -> clears IsZoomed, SetWindowPos updates normal_rect, SW_SHOWNORMAL keeps 640x480 */
        SetWindowLongW(h, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
        CHECK(!IsZoomed(h), "SetWindowLong stripping WS_MAXIMIZE must clear IsZoomed");
        CHECK(SetWindowPos(h, NULL, 60, 60, 640, 480, SWP_FRAMECHANGED | SWP_NOZORDER), "SWP windowed");
        WINDOWPLACEMENT wp;
        memset(&wp, 0, sizeof wp);
        wp.length = sizeof wp;
        CHECK(GetWindowPlacement(h, &wp), "GetWindowPlacement windowed");
        CHECK(wp.rcNormalPosition.right - wp.rcNormalPosition.left == 640 &&
              wp.rcNormalPosition.bottom - wp.rcNormalPosition.top == 480,
              "rcNormalPosition (%ldx%ld) != 640x480 after SetWindowLong+SWP",
              wp.rcNormalPosition.right - wp.rcNormalPosition.left,
              wp.rcNormalPosition.bottom - wp.rcNormalPosition.top);
        ShowWindow(h, SW_SHOWNORMAL);
        CHECK(!IsZoomed(h), "expected !IsZoomed after SW_SHOWNORMAL");
        CHECK(GetWindowRect(h, &rc) && (rc.right - rc.left) == 640 && (rc.bottom - rc.top) == 480,
              "windowed rect (%ldx%ld) reverted after SW_SHOWNORMAL",
              rc.right - rc.left, rc.bottom - rc.top);

        /* (c) Toggle back to borderless fullscreen + SW_MAXIMIZE */
        SetWindowLongW(h, GWL_STYLE, fs_style);
        CHECK(SetWindowPos(h, HWND_TOP, mr.left, mr.top, sw, sh, SWP_FRAMECHANGED), "SWP back to fs");
        ShowWindow(h, SW_MAXIMIZE);
        CHECK(IsZoomed(h), "expected IsZoomed after re-entering fullscreen");
        CHECK(GetWindowRect(h, &rc) && rc.left == mr.left && rc.top == mr.top &&
              rc.right == mr.right && rc.bottom == mr.bottom, "re-entered fs rect mismatch");
        DestroyWindow(h);
    }

    /* (d) Small WS_POPUP -> SW_MAXIMIZE -> SW_RESTORE restores small rect */
    HWND p = CreateWindowExW(0, L"HadesFs1440", L"hades_pop_hl", WS_POPUP | WS_VISIBLE,
                             50, 50, 400, 300, NULL, NULL, hi, NULL);
    CHECK(p != NULL, "CreateWindowExW small popup");
    if (p) {
        ShowWindow(p, SW_MAXIMIZE);
        RECT rc;
        CHECK(IsZoomed(p), "small popup SW_MAXIMIZE IsZoomed");
        CHECK(GetWindowRect(p, &rc) && (rc.right - rc.left) == sw && (rc.bottom - rc.top) == sh,
              "small popup maximized rect %ldx%ld", rc.right - rc.left, rc.bottom - rc.top);
        ShowWindow(p, SW_RESTORE);
        CHECK(!IsZoomed(p), "small popup SW_RESTORE !IsZoomed");
        CHECK(GetWindowRect(p, &rc) && rc.left == 50 && rc.top == 50 &&
              rc.right == 450 && rc.bottom == 350,
              "small popup restored rect (%ld,%ld-%ld,%ld)", rc.left, rc.top, rc.right, rc.bottom);
        DestroyWindow(p);
    }

    /* (e) Normal captioned WS_OVERLAPPEDWINDOW maximize & restore */
    HWND c = CreateWindowExW(0, L"HadesFs1440", L"hades_cap_hl", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             60, 60, 400, 300, NULL, NULL, hi, NULL);
    CHECK(c != NULL, "CreateWindowExW captioned");
    if (c) {
        ShowWindow(c, SW_MAXIMIZE);
        CHECK(IsZoomed(c), "captioned IsZoomed");
        ShowWindow(c, SW_RESTORE);
        CHECK(!IsZoomed(c), "captioned !IsZoomed after restore");
        DestroyWindow(c);
    }

    /* (f) CreateWindow with WS_POPUP | WS_MAXIMIZE | WS_VISIBLE */
    HWND cm = CreateWindowExW(0, L"HadesFs1440", L"hades_cmax_hl", WS_POPUP | WS_MAXIMIZE | WS_VISIBLE,
                              40, 40, 300, 200, NULL, NULL, hi, NULL);
    CHECK(cm != NULL, "CreateWindowExW WS_POPUP|WS_MAXIMIZE");
    if (cm) {
        RECT rc;
        CHECK(IsZoomed(cm), "WS_POPUP|WS_MAXIMIZE IsZoomed");
        CHECK(GetWindowRect(cm, &rc) && (rc.right - rc.left) == sw && (rc.bottom - rc.top) == sh,
              "WS_POPUP|WS_MAXIMIZE rect %ldx%ld", rc.right - rc.left, rc.bottom - rc.top);
        DestroyWindow(cm);
    }
}

static void test_wayland(void)
{
    RECT mr;
    get_primary_monitor(&mr);
    int sw = mr.right - mr.left, sh = mr.bottom - mr.top;
    CHECK(sw >= 640 && sh >= 480, "monitor size %dx%d", sw, sh);

    register_cls(L"HadesFs1440Wl");
    HINSTANCE hi = GetModuleHandleW(NULL);
    DWORD fs_style = WS_POPUP | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN | WS_SYSMENU;

    /* (1) Hades startup: WS_OVERLAPPEDWINDOW -> strip caption + SWP(monitor) + immediate ShowWindow(SW_MAXIMIZE) */
    HWND h = CreateWindowExW(0, L"HadesFs1440Wl", L"hades_main", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             20, 20, 400, 300, NULL, NULL, hi, NULL);
    CHECK(h != NULL, "CreateWindowExW hades_main");
    if (h) {
        pump_for(120);
        SetWindowLongW(h, GWL_STYLE, fs_style);
        CHECK(SetWindowPos(h, HWND_TOP, mr.left, mr.top, sw, sh, SWP_FRAMECHANGED), "Hades SWP fs");
        ShowWindow(h, SW_MAXIMIZE);
        g_track_hwnd = h;
        g_track_size_restored = 0;
        pump_for(180);
        g_track_hwnd = NULL;

        RECT rc, cr;
        CHECK(IsZoomed(h), "Hades startup: IsZoomed lost after configure");
        CHECK((GetWindowLongW(h, GWL_STYLE) & WS_MAXIMIZE) != 0, "Hades startup: WS_MAXIMIZE stripped");
        CHECK(g_track_size_restored == 0, "Hades startup: spurious WM_SIZE(SIZE_RESTORED) x%d", g_track_size_restored);
        CHECK(GetWindowRect(h, &rc) && (rc.right - rc.left) == sw && (rc.bottom - rc.top) == sh,
              "Hades startup: window rect %ldx%ld != %dx%d", rc.right - rc.left, rc.bottom - rc.top, sw, sh);
        CHECK(GetClientRect(h, &cr) && cr.right == sw && cr.bottom == sh,
              "Hades startup: client %ldx%ld != %dx%d", cr.right, cr.bottom, sw, sh);
        wire_mark("HADES CHECK hades_main fs=1 max=0 max_reqs=0");

        /* (2) Settings toggle: Fullscreen -> Windowed (SetWindowLong + SetWindowPos + ShowWindow(SW_SHOWNORMAL)) */
        SetWindowLongW(h, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
        CHECK(!IsZoomed(h), "FS->Windowed: SetWindowLong must clear IsZoomed");
        CHECK(SetWindowPos(h, NULL, 60, 60, 640, 480, SWP_FRAMECHANGED | SWP_NOZORDER), "FS->Windowed SWP");
        ShowWindow(h, SW_SHOWNORMAL);
        pump_for(180);

        CHECK(!IsZoomed(h), "FS->Windowed: IsZoomed after configure");
        CHECK((GetWindowLongW(h, GWL_STYLE) & WS_MAXIMIZE) == 0, "FS->Windowed: WS_MAXIMIZE set");
        CHECK(GetWindowRect(h, &rc) && (rc.right - rc.left) == 640 && (rc.bottom - rc.top) == 480,
              "FS->Windowed: rect %ldx%ld != 640x480", rc.right - rc.left, rc.bottom - rc.top);
        wire_mark("HADES CHECK hades_main fs=0 max=0 max_reqs=0");

        /* (3) Settings toggle: Windowed -> Fullscreen + ShowWindow(SW_MAXIMIZE) (must engage immediately, no Alt-Tab) */
        SetWindowLongW(h, GWL_STYLE, fs_style);
        CHECK(SetWindowPos(h, HWND_TOP, mr.left, mr.top, sw, sh, SWP_FRAMECHANGED), "Windowed->FS SWP");
        ShowWindow(h, SW_MAXIMIZE);
        pump_for(180);

        CHECK(IsZoomed(h), "Windowed->FS: IsZoomed lost");
        CHECK((GetWindowLongW(h, GWL_STYLE) & WS_MAXIMIZE) != 0, "Windowed->FS: WS_MAXIMIZE lost");
        CHECK(GetClientRect(h, &cr) && cr.right == sw && cr.bottom == sh,
              "Windowed->FS: client %ldx%ld != %dx%d", cr.right, cr.bottom, sw, sh);
        wire_mark("HADES CHECK hades_main fs=1 max=0 max_reqs=0");

        /* (4) Hide + Reshow of fullscreen+maximized window (create_roles / state_before_show must not send set_maximized) */
        ShowWindow(h, SW_HIDE);
        pump_for(100);
        ShowWindow(h, SW_SHOW);
        pump_for(180);
        CHECK(IsZoomed(h), "Reshow FS+Max: IsZoomed lost");
        CHECK(GetClientRect(h, &cr) && cr.right == sw && cr.bottom == sh, "Reshow FS+Max: client mismatch");
        wire_mark("HADES CHECK hades_main fs=1 max=0 max_reqs=0");
        DestroyWindow(h);
    }

    /* (5) Small WS_POPUP -> SW_MAXIMIZE (enters fs without set_maximized) -> SW_RESTORE (exits fs) -> FS+Max to Captioned Max */
    HWND p = CreateWindowExW(0, L"HadesFs1440Wl", L"hades_pop", WS_POPUP | WS_VISIBLE,
                             50, 50, 400, 300, NULL, NULL, hi, NULL);
    CHECK(p != NULL, "CreateWindowExW hades_pop");
    if (p) {
        pump_for(120);
        ShowWindow(p, SW_MAXIMIZE);
        pump_for(180);
        RECT rc, cr;
        CHECK(IsZoomed(p), "small popup SW_MAXIMIZE IsZoomed");
        CHECK(GetClientRect(p, &cr) && cr.right == sw && cr.bottom == sh, "small popup SW_MAXIMIZE client");
        wire_mark("HADES CHECK hades_pop fs=1 max=0 max_reqs=0");

        ShowWindow(p, SW_RESTORE);
        pump_for(180);
        CHECK(!IsZoomed(p), "small popup SW_RESTORE !IsZoomed");
        CHECK(GetWindowRect(p, &rc) && rc.left == 50 && rc.top == 50 &&
              rc.right == 450 && rc.bottom == 350,
              "small popup SW_RESTORE rect (%ld,%ld-%ld,%ld)", rc.left, rc.top, rc.right, rc.bottom);
        wire_mark("HADES CHECK hades_pop fs=0 max=0");

        /* SIB-HADES-FS-2b + FS-3 #5: FS+Max -> captioned WS_OVERLAPPEDWINDOW|WS_MAXIMIZE preserves IsZoomed & sends set_maximized */
        ShowWindow(p, SW_MAXIMIZE);
        pump_for(150);
        wire_mark("HADES CHECK hades_pop fs=1 max=0");
        SetWindowLongW(p, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_MAXIMIZE | WS_VISIBLE);
        pump_for(180);
        CHECK(IsZoomed(p), "FS+Max -> Captioned Max: IsZoomed wiped by intermediate unfullscreen configure");
        CHECK((GetWindowLongW(p, GWL_STYLE) & WS_MAXIMIZE) != 0, "FS+Max -> Captioned Max: WS_MAXIMIZE wiped");
        wire_mark("HADES CHECK hades_pop fs=0 max=1");
        DestroyWindow(p);
    }

    /* (6) Normal captioned WS_OVERLAPPEDWINDOW + SW_MAXIMIZE maximizes without ever requesting fullscreen */
    HWND c = CreateWindowExW(0, L"HadesFs1440Wl", L"hades_cap", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             60, 60, 400, 300, NULL, NULL, hi, NULL);
    CHECK(c != NULL, "CreateWindowExW hades_cap");
    if (c) {
        pump_for(120);
        ShowWindow(c, SW_MAXIMIZE);
        pump_for(180);
        CHECK(IsZoomed(c), "captioned SW_MAXIMIZE IsZoomed");
        wire_mark("HADES CHECK hades_cap fs=0 max=1 fs_reqs=0");
        ShowWindow(c, SW_RESTORE);
        pump_for(150);
        CHECK(!IsZoomed(c), "captioned SW_RESTORE !IsZoomed");
        wire_mark("HADES CHECK hades_cap fs=0 max=0 fs_reqs=0");
        DestroyWindow(c);
    }

    /* (7) SIB-HADES-FS-3 #2 & FS-5: hidden WS_POPUP created with WS_MAXIMIZE|WS_VISIBLE sends set_fullscreen -> commit -> sync */
    wire_mark("HADES SYNC_WATCH hades_cmax");
    HWND cm = CreateWindowExW(0, L"HadesFs1440Wl", L"hades_cmax", WS_POPUP | WS_MAXIMIZE | WS_VISIBLE,
                              40, 40, 300, 200, NULL, NULL, hi, NULL);
    CHECK(cm != NULL, "CreateWindowExW hades_cmax");
    if (cm) {
        pump_for(180);
        RECT cr;
        CHECK(IsZoomed(cm), "hades_cmax IsZoomed");
        CHECK(GetClientRect(cm, &cr) && cr.right == sw && cr.bottom == sh, "hades_cmax client");
        wire_mark("HADES CHECK hades_cmax fs=1 max=0 max_reqs=0 sync_before_commit=0");
        DestroyWindow(cm);
    }

    /* (8) R1 review: borderless WS_POPUP|WS_MAXIMIZE shrunk via SetWindowPos (staying borderless, or SWP before SetWindowLong)
     * must NOT send xdg_toplevel.set_maximized or snap back to monitor size */
    HWND shw = CreateWindowExW(0, L"HadesFs1440Wl", L"hades_shrink", fs_style,
                               mr.left, mr.top, sw, sh, NULL, NULL, hi, NULL);
    CHECK(shw != NULL, "CreateWindowExW hades_shrink");
    if (shw) {
        ShowWindow(shw, SW_MAXIMIZE);
        pump_for(180);
        RECT rc;
        /* (8a) Shrink while staying borderless WS_POPUP|WS_MAXIMIZE */
        CHECK(SetWindowPos(shw, NULL, 60, 60, 640, 480, SWP_NOZORDER | SWP_FRAMECHANGED), "shrink borderless SWP");
        pump_for(180);
        CHECK(GetWindowRect(shw, &rc) && (rc.right - rc.left) == 640 && (rc.bottom - rc.top) == 480,
              "borderless shrink snapped to %ldx%ld != 640x480", rc.right - rc.left, rc.bottom - rc.top);
        wire_mark("HADES CHECK hades_shrink fs=0 max=0 max_reqs=0");

        /* (8b) Re-enter FS+Max, then SWP(640x480) BEFORE SetWindowLong(WS_OVERLAPPEDWINDOW|WS_VISIBLE) */
        CHECK(SetWindowPos(shw, HWND_TOP, mr.left, mr.top, sw, sh, SWP_FRAMECHANGED), "re-enter FS SWP");
        pump_for(180);
        CHECK(SetWindowPos(shw, NULL, 60, 60, 640, 480, SWP_NOZORDER | SWP_FRAMECHANGED), "SWP before SetWindowLong");
        SetWindowLongW(shw, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
        pump_for(180);
        CHECK(!IsZoomed(shw), "SWP-before-SetWindowLong: expected !IsZoomed");
        CHECK(GetWindowRect(shw, &rc) && (rc.right - rc.left) == 640 && (rc.bottom - rc.top) == 480,
              "SWP-before-SetWindowLong snapped to %ldx%ld != 640x480", rc.right - rc.left, rc.bottom - rc.top);
        wire_mark("HADES CHECK hades_shrink fs=0 max=0 max_reqs=0");
        DestroyWindow(shw);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "wayland") == 0) {
        test_wayland();
        if (g_fails) {
            fprintf(stderr, "TEST_HADES_FS_1440 WAYLAND FAIL (%d)\n", g_fails);
            return 1;
        }
        fprintf(stderr, "TEST_HADES_FS_1440 WAYLAND OK\n");
        return 0;
    }

    test_headless();
    if (g_fails) {
        printf("TEST_HADES_FS_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_HADES_FS_1440 OK\n");
    return 0;
}
