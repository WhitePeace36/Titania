/*
 * Focused dual-arch regression test for Bug Hunt 88 Wave 3 (w-h88-p2-wsi1):
 *   1. H88-WSI-03: Dynamic HiDPI GetDeviceCaps(LOGPIXELSX/Y) & HORZSIZE/VERTSIZE across
 *      unaware, PMv2 aware, thread-override unaware, and 150%/200% scale changes (slow & fast paths).
 *   2. H88-WSI-02: Cross-process Raw Input hardware relative mouse motion broadcast +
 *      foreground-first / remote_fg ordering for relative motion, mouse buttons, and wheel.
 *   3. H88-AV-05 #5: Cross-process FindWindowExW/A without artificial 1 MiB title cap.
 *   4. H88-WSI-01 & H88-WSI-05: Wayland SetWindowRgn input region scale/resize updates
 *      and late zwp_relative_pointer_manager_v1 binding (headless via TITANIA_TEST_HOOKS=1).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef RIDEV_EXINPUTSINK
#define RIDEV_EXINPUTSINK 0x00001000u
#endif
#ifndef DPI_AWARENESS_CONTEXT_UNAWARE
#define DPI_AWARENESS_CONTEXT_UNAWARE              ((DPI_AWARENESS_CONTEXT)-1)
#define DPI_AWARENESS_CONTEXT_SYSTEM_AWARE         ((DPI_AWARENESS_CONTEXT)-2)
#define DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 ((DPI_AWARENESS_CONTEXT)-4)
#endif

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

#define UNTIL(cond) do { \
    DWORD _t0 = GetTickCount(); \
    while (!(cond) && GetTickCount() - _t0 < 4000) { \
        MSG _m; \
        while (PeekMessageW(&_m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&_m); DispatchMessageW(&_m); } \
        Sleep(5); \
    } \
} while (0)

static void pump_for(DWORD ms)
{
    DWORD t0 = GetTickCount();
    do {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if (GetTickCount() - t0 >= ms) break;
        Sleep(5);
    } while (1);
}

/* ---- Shared cross-process Raw Input counters ---- */
enum { R_SINK = 0, R_EXSINK = 1, R_FG = 2, NROLES = 3 };
struct xpage {
    volatile LONG ready[NROLES];
    volatile LONG rel_cnt[NROLES], rel_dx[NROLES], rel_dy[NROLES], rel_hw[NROLES];
    volatile LONG btn_cnt[NROLES], wheel_cnt[NROLES];
    volatile LONG fg_mode;   /* 0 = registered, 1 = request remove, 2 = removed, 3 = request register, 4 = registered */
    volatile LONG quit;
};

static struct xpage *g_pg;
static LONG g_rel_cnt, g_rel_dx, g_rel_dy, g_rel_hw, g_btn_cnt, g_wheel_cnt;

static struct xpage *open_xpage(DWORD pid, BOOL create)
{
    char name[64];
    snprintf(name, sizeof name, "h88wsi1-%lu", (unsigned long)pid);
    HANDLE m = create
        ? CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, name)
        : OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name);
    return m ? (struct xpage *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
}

static LRESULT CALLBACK raw_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_MOUSEACTIVATE) return MA_NOACTIVATE;
    if (msg == WM_INPUT) {
        RAWINPUT ri;
        UINT sz = sizeof ri;
        if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) != (UINT)-1 &&
            ri.header.dwType == RIM_TYPEMOUSE) {
            if (ri.data.mouse.lLastX || ri.data.mouse.lLastY) {
                g_rel_cnt++;
                g_rel_dx += ri.data.mouse.lLastX;
                g_rel_dy += ri.data.mouse.lLastY;
                if (ri.header.hDevice == (HANDLE)(uintptr_t)1) g_rel_hw++;
            }
            if (ri.data.mouse.usButtonFlags & (RI_MOUSE_LEFT_BUTTON_DOWN | RI_MOUSE_LEFT_BUTTON_UP))
                g_btn_cnt++;
            if (ri.data.mouse.usButtonFlags & RI_MOUSE_WHEEL)
                g_wheel_cnt++;
        }
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static HWND make_win(const WCHAR *cls, const WCHAR *title, DWORD style, int x, int y)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = raw_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    RegisterClassW(&wc);
    return CreateWindowExW(0, cls, title, style, x, y, 160, 120, NULL, NULL, wc.hInstance, NULL);
}

/* ---- Child process for H88-WSI-02 raw input roles ---- */
static int run_raw_child(int role, DWORD ppid)
{
    g_pg = open_xpage(ppid, FALSE);
    if (!g_pg) return 2;
    HWND h = make_win(L"H88Wsi1RawChild", L"H88Child", WS_POPUP, 300 + 80 * role, 40);
    if (!h) return 3;
    if (role == R_FG) {
        ShowWindow(h, SW_SHOW);
        SetForegroundWindow(h);
    }
    DWORD flags = role == R_SINK ? RIDEV_INPUTSINK : role == R_EXSINK ? RIDEV_EXINPUTSINK : 0;
    RAWINPUTDEVICE rid = { 1, 2, flags, h };
    if (!RegisterRawInputDevices(&rid, 1, sizeof rid)) return 4;
    pump_for(40);
    g_pg->ready[role] = 1;
    while (!g_pg->quit) {
        pump_for(5);
        g_pg->rel_cnt[role] = g_rel_cnt;
        g_pg->rel_dx[role] = g_rel_dx;
        g_pg->rel_dy[role] = g_rel_dy;
        g_pg->rel_hw[role] = g_rel_hw;
        g_pg->btn_cnt[role] = g_btn_cnt;
        g_pg->wheel_cnt[role] = g_wheel_cnt;
        if (role == R_FG) {
            LONG fm = g_pg->fg_mode;
            if (fm == 1) {
                RAWINPUTDEVICE rem = { 1, 2, RIDEV_REMOVE, NULL };
                RegisterRawInputDevices(&rem, 1, sizeof rem);
                g_pg->fg_mode = 2;
            } else if (fm == 3) {
                RAWINPUTDEVICE add = { 1, 2, 0, h };
                RegisterRawInputDevices(&add, 1, sizeof add);
                g_pg->fg_mode = 4;
            }
        }
    }
    DestroyWindow(h);
    return 0;
}

/* ---- Child process for H88-AV-05 #5 cross-process FindWindowExW/A ---- */
static int run_find_child(DWORD ppid)
{
    char ev_ready[64], ev_quit[64];
    snprintf(ev_ready, sizeof ev_ready, "h88wsi1-fw-ready-%lu", (unsigned long)ppid);
    snprintf(ev_quit, sizeof ev_quit, "h88wsi1-fw-quit-%lu", (unsigned long)ppid);
    HANDLE hReady = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready);
    HANDLE hQuit = OpenEventA(SYNCHRONIZE, FALSE, ev_quit);
    if (!hReady || !hQuit) return 2;
    HWND h = make_win(L"H88Wsi1FindCls", L"H88Wsi1TargetTitle", WS_POPUP, 10, 10);
    if (!h) return 3;
    SetEvent(hReady);
    while (WaitForSingleObject(hQuit, 10) == WAIT_TIMEOUT) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
    }
    DestroyWindow(h);
    CloseHandle(hReady);
    CloseHandle(hQuit);
    return 0;
}

/* ---- 1. H88-WSI-03: Dynamic HiDPI GetDeviceCaps(LOGPIXELSX/Y & HORZSIZE/VERTSIZE) ---- */
static void test_hidpi_getdevicecaps(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef DWORD (WINAPI *hotplug_t)(int, int, int);
    typedef BOOL (WINAPI *spdac_t)(DPI_AWARENESS_CONTEXT);
    typedef DPI_AWARENESS_CONTEXT (WINAPI *stdac_t)(DPI_AWARENESS_CONTEXT);
    typedef UINT (WINAPI *gdfs_t)(void);
    hotplug_t hotplug = u32 ? (hotplug_t)(void *)GetProcAddress(u32, "TitaniaWlTestHotplug") : NULL;
    spdac_t pSpdac = u32 ? (spdac_t)(void *)GetProcAddress(u32, "SetProcessDpiAwarenessContext") : NULL;
    stdac_t pStdac = u32 ? (stdac_t)(void *)GetProcAddress(u32, "SetThreadDpiAwarenessContext") : NULL;
    gdfs_t pGdfs = u32 ? (gdfs_t)(void *)GetProcAddress(u32, "GetDpiForSystem") : NULL;
    CHECK(hotplug && pSpdac && pStdac && pGdfs, "DPI/hotplug exports missing");
    if (!hotplug || !pSpdac || !pStdac || !pGdfs) return;

    /* Install synthetic 200% (192 DPI) monitor: 2560x1440 native, 1280x720 logical. */
    hotplug(0, 0, 0);
    hotplug(1, 0, 0);
    hotplug(2, 2560, 1440);
    hotplug(4, 1280, 720);
    hotplug(3, 0, 0);

    HDC dc = GetDC(NULL);
    HDC mdc = CreateCompatibleDC(dc);
    CHECK(dc && mdc, "GetDC/CreateCompatibleDC failed");
    if (dc && mdc) {
        /* Unaware: must stay 96 DPI (both 1st slow call and 2nd fast-path call) and logical mm size. */
        int lx1 = GetDeviceCaps(dc, LOGPIXELSX), ly1 = GetDeviceCaps(dc, LOGPIXELSY);
        int lx2 = GetDeviceCaps(dc, LOGPIXELSX), ly2 = GetDeviceCaps(dc, LOGPIXELSY);
        int hz0 = GetDeviceCaps(dc, HORZSIZE), vz0 = GetDeviceCaps(dc, VERTSIZE);
        int hr0 = GetDeviceCaps(dc, HORZRES), vr0 = GetDeviceCaps(dc, VERTRES);
        CHECK(lx1 == 96 && ly1 == 96 && lx2 == 96 && ly2 == 96,
              "unaware LOGPIXELS want 96 got %d/%d (%d/%d)", lx1, ly1, lx2, ly2);
        CHECK(hr0 == 1280 && vr0 == 720, "unaware HORZRES/VERTRES want 1280x720 got %dx%d", hr0, vr0);
        CHECK(hz0 == (int)((1280LL * 254 + 480) / 960) && vz0 == (int)((720LL * 254 + 480) / 960),
              "unaware HORZSIZE/VERTSIZE got %dx%d", hz0, vz0);

        /* Switch process to Per-Monitor v2 aware -> 192 DPI. */
        CHECK(pSpdac(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) != FALSE, "SetProcessDpiAwarenessContext(PMv2)");
        CHECK(pGdfs() == 192, "GetDpiForSystem want 192 got %u", pGdfs());
        /* First call may already hit fast path (dc was published above); verify both screen DC and mem DC. */
        int alx = GetDeviceCaps(dc, LOGPIXELSX), aly = GetDeviceCaps(dc, LOGPIXELSY);
        int mlx = GetDeviceCaps(mdc, LOGPIXELSX), mly = GetDeviceCaps(mdc, LOGPIXELSY);
        int hz1 = GetDeviceCaps(dc, HORZSIZE), vz1 = GetDeviceCaps(dc, VERTSIZE);
        int hr1 = GetDeviceCaps(dc, HORZRES), vr1 = GetDeviceCaps(dc, VERTRES);
        CHECK(alx == 192 && aly == 192 && mlx == 192 && mly == 192,
              "aware 200%% LOGPIXELS want 192 got screen %d/%d mem %d/%d", alx, aly, mlx, mly);
        CHECK(hr1 == 2560 && vr1 == 1440, "aware 200%% HORZRES/VERTRES want 2560x1440 got %dx%d", hr1, vr1);
        /* Physical size in mm must stay invariant across 96 vs 192 DPI! */
        CHECK(hz1 == (int)((2560LL * 254 + 192LL * 5) / (192LL * 10)) && hz1 == hz0,
              "aware 200%% HORZSIZE want %d got %d", hz0, hz1);
        CHECK(vz1 == (int)((1440LL * 254 + 192LL * 5) / (192LL * 10)) && vz1 == vz0,
              "aware 200%% VERTSIZE want %d got %d", vz0, vz1);

        /* Thread-level override to UNAWARE must immediately drop fast-path LOGPIXELSX/Y back to 96. */
        DPI_AWARENESS_CONTEXT prev = pStdac(DPI_AWARENESS_CONTEXT_UNAWARE);
        CHECK(prev != NULL, "SetThreadDpiAwarenessContext(UNAWARE)");
        int ulx = GetDeviceCaps(dc, LOGPIXELSX), uly = GetDeviceCaps(dc, LOGPIXELSY);
        CHECK(ulx == 96 && uly == 96, "thread UNAWARE override LOGPIXELS want 96 got %d/%d", ulx, uly);
        pStdac(prev);
        CHECK(GetDeviceCaps(dc, LOGPIXELSX) == 192 && GetDeviceCaps(dc, LOGPIXELSY) == 192,
              "restored PMv2 LOGPIXELS want 192");

        /* Change monitor to 150% (144 DPI): 2880x1620 native, 1920x1080 logical. */
        hotplug(2, 2880, 1620);
        hotplug(4, 1920, 1080);
        hotplug(3, 0, 0);
        int lx150 = GetDeviceCaps(dc, LOGPIXELSX), ly150 = GetDeviceCaps(dc, LOGPIXELSY);
        int hz150 = GetDeviceCaps(dc, HORZSIZE), vz150 = GetDeviceCaps(dc, VERTSIZE);
        CHECK(lx150 == 144 && ly150 == 144, "150%% LOGPIXELS want 144 got %d/%d", lx150, ly150);
        CHECK(hz150 == (int)((2880LL * 254 + 144LL * 5) / (144LL * 10)) &&
              vz150 == (int)((1620LL * 254 + 144LL * 5) / (144LL * 10)),
              "150%% HORZSIZE/VERTSIZE got %dx%d", hz150, vz150);
    }
    if (mdc) DeleteDC(mdc);
    if (dc) ReleaseDC(NULL, dc);
    hotplug(0, 0, 0);
}

/* ---- 2. H88-WSI-02: Cross-process hardware relative mouse + button/wheel remote_fg ordering ---- */
static HANDLE spawn_self(const char *args)
{
    char cmd[MAX_PATH + 96];
    GetModuleFileNameA(NULL, cmd, MAX_PATH);
    snprintf(cmd + strlen(cmd), sizeof cmd - strlen(cmd), " %s", args);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(0, "CreateProcessA(%s) failed gle=%lu", args, (unsigned long)GetLastError());
        return NULL;
    }
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static void test_xproc_raw_mouse(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef BOOL (WINAPI *host_in_t)(HWND, int, int, int);
    host_in_t host = u32 ? (host_in_t)(void *)GetProcAddress(u32, "TitaniaTestHostInput") : NULL;
    CHECK(host != NULL, "TitaniaTestHostInput missing (TITANIA_TEST_HOOKS=1)");
    if (!host) return;

    DWORD pid = GetCurrentProcessId();
    g_pg = open_xpage(pid, TRUE);
    CHECK(g_pg != NULL, "open_xpage");
    if (!g_pg) return;

    HWND w = make_win(L"H88Wsi1Parent", L"H88Parent", WS_POPUP, 0, 0);
    CHECK(w != NULL, "parent window");
    if (!w) return;
    ShowWindow(w, SW_SHOWNOACTIVATE);
    pump_for(30);

    HANDLE kids[NROLES] = { NULL, NULL, NULL };
    for (int r = 0; r < NROLES; r++) {
        char arg[64];
        snprintf(arg, sizeof arg, "rawchild %d %lu", r, (unsigned long)pid);
        kids[r] = spawn_self(arg);
        if (kids[r]) {
            UNTIL(g_pg->ready[r]);
            CHECK(g_pg->ready[r] == 1, "rawchild %d ready", r);
        }
    }
    pump_for(80);

    /* Parent registers background RIDEV_EXINPUTSINK for mouse while R_FG holds foreground mouse raw input. */
    RAWINPUTDEVICE prid = { 1, 2, RIDEV_EXINPUTSINK, w };
    CHECK(RegisterRawInputDevices(&prid, 1, sizeof prid) != FALSE, "parent RIDEV_EXINPUTSINK");

    /* A. Hardware relative motion while R_FG has foreground mouse raw input:
     *    R_FG and R_SINK receive (13, -7) with hDevice == 1; R_EXSINK and parent's RIDEV_EXINPUTSINK get 0! */
    CHECK(host(w, 2 /* relative */, 13, -7) != FALSE, "host relative 1");
    UNTIL(g_pg->rel_cnt[R_FG] >= 1 && g_pg->rel_cnt[R_SINK] >= 1);
    pump_for(80);
    CHECK(g_pg->rel_cnt[R_FG] == 1 && g_pg->rel_dx[R_FG] == 13 && g_pg->rel_dy[R_FG] == -7 && g_pg->rel_hw[R_FG] == 1,
          "R_FG rel: cnt=%ld dx=%ld dy=%ld hw=%ld", g_pg->rel_cnt[R_FG], g_pg->rel_dx[R_FG], g_pg->rel_dy[R_FG], g_pg->rel_hw[R_FG]);
    CHECK(g_pg->rel_cnt[R_SINK] == 1 && g_pg->rel_dx[R_SINK] == 13 && g_pg->rel_dy[R_SINK] == -7 && g_pg->rel_hw[R_SINK] == 1,
          "R_SINK rel: cnt=%ld dx=%ld dy=%ld hw=%ld", g_pg->rel_cnt[R_SINK], g_pg->rel_dx[R_SINK], g_pg->rel_dy[R_SINK], g_pg->rel_hw[R_SINK]);
    CHECK(g_pg->rel_cnt[R_EXSINK] == 0 && g_rel_cnt == 0,
          "EXINPUTSINK must be suppressed by remote fg: child=%ld parent=%ld", g_pg->rel_cnt[R_EXSINK], g_rel_cnt);

    /* B. Hardware mouse button while R_FG has foreground mouse raw input:
     *    R_FG and R_SINK get down+up; R_EXSINK and parent's RIDEV_EXINPUTSINK get 0! */
    CHECK(host(w, 3 /* button */, 0x110, 1) != FALSE && host(w, 3, 0x110, 0) != FALSE, "host button 1");
    UNTIL(g_pg->btn_cnt[R_FG] >= 2 && g_pg->btn_cnt[R_SINK] >= 2);
    pump_for(80);
    CHECK(g_pg->btn_cnt[R_FG] == 2 && g_pg->btn_cnt[R_SINK] == 2,
          "btn with fg: fg=%ld sink=%ld", g_pg->btn_cnt[R_FG], g_pg->btn_cnt[R_SINK]);
    CHECK(g_pg->btn_cnt[R_EXSINK] == 0 && g_btn_cnt == 0,
          "btn EXINPUTSINK suppressed by remote fg: child=%ld parent=%ld", g_pg->btn_cnt[R_EXSINK], g_btn_cnt);

    /* C. Wheel via SendInput (exercises tt_user_on_pointer_axis) while R_FG has foreground mouse raw input. */
    INPUT wi;
    memset(&wi, 0, sizeof wi);
    wi.type = INPUT_MOUSE;
    wi.mi.dwFlags = MOUSEEVENTF_WHEEL;
    wi.mi.mouseData = (DWORD)WHEEL_DELTA;
    CHECK(SendInput(1, &wi, sizeof wi) == 1, "SendInput wheel 1");
    UNTIL(g_pg->wheel_cnt[R_FG] >= 1 && g_pg->wheel_cnt[R_SINK] >= 1);
    pump_for(80);
    CHECK(g_pg->wheel_cnt[R_FG] == 1 && g_pg->wheel_cnt[R_SINK] == 1,
          "wheel with fg: fg=%ld sink=%ld", g_pg->wheel_cnt[R_FG], g_pg->wheel_cnt[R_SINK]);
    CHECK(g_pg->wheel_cnt[R_EXSINK] == 0 && g_wheel_cnt == 0,
          "wheel EXINPUTSINK suppressed by remote fg: child=%ld parent=%ld", g_pg->wheel_cnt[R_EXSINK], g_wheel_cnt);

    /* Disable R_FG's mouse raw input -> now R_EXSINK and parent's RIDEV_EXINPUTSINK MUST receive all 3! */
    g_pg->fg_mode = 1;
    UNTIL(g_pg->fg_mode == 2);
    CHECK(g_pg->fg_mode == 2, "R_FG removed raw mouse");

    CHECK(host(w, 2, -5, 9) != FALSE, "host relative 2");
    CHECK(host(w, 3, 0x110, 1) != FALSE && host(w, 3, 0x110, 0) != FALSE, "host button 2");
    wi.mi.mouseData = (DWORD)(-(int)WHEEL_DELTA);
    CHECK(SendInput(1, &wi, sizeof wi) == 1, "SendInput wheel 2");

    UNTIL(g_pg->rel_cnt[R_EXSINK] >= 1 && g_rel_cnt >= 1 &&
          g_pg->btn_cnt[R_EXSINK] >= 2 && g_btn_cnt >= 2 &&
          g_pg->wheel_cnt[R_EXSINK] >= 1 && g_wheel_cnt >= 1);
    CHECK(g_pg->rel_cnt[R_EXSINK] == 1 && g_pg->rel_dx[R_EXSINK] == -5 && g_pg->rel_dy[R_EXSINK] == 9,
          "R_EXSINK rel after fg off: cnt=%ld dx=%ld dy=%ld", g_pg->rel_cnt[R_EXSINK], g_pg->rel_dx[R_EXSINK], g_pg->rel_dy[R_EXSINK]);
    CHECK(g_rel_cnt == 1 && g_rel_dx == -5 && g_rel_dy == 9,
          "parent EXINPUTSINK rel after fg off: cnt=%ld dx=%ld dy=%ld", g_rel_cnt, g_rel_dx, g_rel_dy);
    CHECK(g_pg->btn_cnt[R_EXSINK] == 2 && g_btn_cnt == 2,
          "EXINPUTSINK btn after fg off: child=%ld parent=%ld", g_pg->btn_cnt[R_EXSINK], g_btn_cnt);
    CHECK(g_pg->wheel_cnt[R_EXSINK] == 1 && g_wheel_cnt == 1,
          "EXINPUTSINK wheel after fg off: child=%ld parent=%ld", g_pg->wheel_cnt[R_EXSINK], g_wheel_cnt);

    g_pg->quit = 1;
    for (int r = 0; r < NROLES; r++) {
        if (kids[r]) {
            DWORD ec = 99;
            CHECK(WaitForSingleObject(kids[r], 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(kids[r], &ec) && ec == 0,
                  "rawchild %d exit=%lu", r, (unsigned long)ec);
            CloseHandle(kids[r]);
        }
    }
    RAWINPUTDEVICE rem = { 1, 2, RIDEV_REMOVE, NULL };
    RegisterRawInputDevices(&rem, 1, sizeof rem);
    DestroyWindow(w);
}

/* ---- 3. H88-AV-05 #5: Cross-process FindWindowExW/A with >1 MiB title ---- */
static void test_findwindow_long_title(void)
{
    DWORD pid = GetCurrentProcessId();
    char ev_ready[64], ev_quit[64];
    snprintf(ev_ready, sizeof ev_ready, "h88wsi1-fw-ready-%lu", (unsigned long)pid);
    snprintf(ev_quit, sizeof ev_quit, "h88wsi1-fw-quit-%lu", (unsigned long)pid);
    HANDLE hReady = CreateEventA(NULL, TRUE, FALSE, ev_ready);
    HANDLE hQuit = CreateEventA(NULL, TRUE, FALSE, ev_quit);
    CHECK(hReady && hQuit, "events");
    if (!hReady || !hQuit) return;

    char arg[64];
    snprintf(arg, sizeof arg, "findchild %lu", (unsigned long)pid);
    HANDLE child = spawn_self(arg);
    CHECK(child != NULL && WaitForSingleObject(hReady, 5000) == WAIT_OBJECT_0, "findchild ready");

    /* Normal match across processes succeeds. */
    HWND found = FindWindowExW(NULL, NULL, L"H88Wsi1FindCls", L"H88Wsi1TargetTitle");
    CHECK(found != NULL, "FindWindowExW cross-process target found");

    /* >1 MiB title string (1,050,000 chars) must not fail with cap error or crash on cross-process match. */
    const size_t n = 0x100000u + 2048u;
    WCHAR *wlong = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    char *along = (char *)malloc(n + 1);
    CHECK(wlong && along, "alloc >1 MiB title");
    if (wlong && along) {
        for (size_t i = 0; i < n; i++) {
            wlong[i] = L'Z';
            along[i] = 'Z';
        }
        wlong[n] = 0;
        along[n] = 0;
        SetLastError(0);
        HWND r1 = FindWindowExW(NULL, NULL, L"H88Wsi1FindCls", wlong);
        DWORD e1 = GetLastError();
        CHECK(r1 == NULL && e1 != ERROR_NOACCESS && e1 != ERROR_NOT_ENOUGH_MEMORY,
              "FindWindowExW(>1MiB) r=%p gle=%lu", (void *)r1, (unsigned long)e1);

        SetLastError(0);
        HWND r2 = FindWindowExA(NULL, NULL, "H88Wsi1FindCls", along);
        DWORD e2 = GetLastError();
        CHECK(r2 == NULL && e2 != ERROR_NOACCESS && e2 != ERROR_NOT_ENOUGH_MEMORY,
              "FindWindowExA(>1MiB) r=%p gle=%lu", (void *)r2, (unsigned long)e2);

        /* Local window with >1 MiB title must also be found by both W and A! */
        HWND lwin = make_win(L"H88Wsi1LongLocal", wlong, WS_POPUP, 0, 0);
        CHECK(lwin != NULL, "CreateWindowExW(>1MiB title)");
        if (lwin) {
            CHECK(FindWindowExW(NULL, NULL, L"H88Wsi1LongLocal", wlong) == lwin, "FindWindowExW local >1MiB");
            CHECK(FindWindowExA(NULL, NULL, "H88Wsi1LongLocal", along) == lwin, "FindWindowExA local >1MiB");
            DestroyWindow(lwin);
        }
    }
    free(wlong);
    free(along);

    SetEvent(hQuit);
    if (child) {
        DWORD ec = 99;
        CHECK(WaitForSingleObject(child, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(child, &ec) && ec == 0,
              "findchild exit=%lu", (unsigned long)ec);
        CloseHandle(child);
    }
    CloseHandle(hReady);
    CloseHandle(hQuit);
}

/* ---- 4. H88-WSI-01 & H88-WSI-05: Wayland input-region scale/resize & late relptr_mgr ---- */
static void test_wayland_input_rgn_and_relptr(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef DWORD (WINAPI *hotplug_t)(int, int, int);
    hotplug_t hotplug = u32 ? (hotplug_t)(void *)GetProcAddress(u32, "TitaniaWlTestHotplug") : NULL;
    CHECK(hotplug != NULL, "TitaniaWlTestHotplug missing");
    if (!hotplug) return;
    DWORD bits = hotplug(91, 0, 0);
    CHECK((bits & 0x3Fu) == 0x3Fu, "H88-WSI-01/05 Wayland self-test bits=0x%lx want 0x3f", (unsigned long)bits);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "rawchild"))
        return run_raw_child(atoi(argv[2]), (DWORD)strtoul(argv[3], NULL, 10));
    if (argc >= 3 && !strcmp(argv[1], "findchild"))
        return run_find_child((DWORD)strtoul(argv[2], NULL, 10));

    test_hidpi_getdevicecaps();
    test_xproc_raw_mouse();
    test_findwindow_long_title();
    test_wayland_input_rgn_and_relptr();

    if (g_fails) {
        fprintf(stderr, "TEST_H88_P2_WSI1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H88_P2_WSI1_1440 OK\n");
    return 0;
}
