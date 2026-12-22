/*
 * Wave BY (1439) user32:win / user32:input / user32:msg burn-down regression test (dual-arch):
 *  1. WM_NCMOUSELEAVE on SetCapture after NC caption hover (win.c:4782).
 *  2. Cross-process foreground (XM_U32_FG) + WM_INPUT RIM_INPUT/RIM_INPUTSINK + RIDEV_EXINPUTSINK
 *     + topmost foreign foreground obscuring local WM_MOUSEMOVE (input.c:3210,3213,3216).
 *  3. MDI child pre-HCBT_CREATEWND restore of maximized sibling without SWP_NOREDRAW (msg.c:4608,4651,4754),
 *     DestroyWindow 3x focus bounce (msg.c:4403,4622,4677,4865), minimized MDI child SW_RESTORE focus
 *     (msg.c:4513,4516), and child SetWindowPos EVENT_OBJECT_REORDER (msg.c:4769).
 *  4. Active minimized overlapped ShowWindow(SW_SHOWNOACTIVATE / SW_RESTORE) activation & single NCPAINT
 *     (msg.c:5335,5345,18496).
 *  5. Cross-thread top-level WM_ACTIVATEAPP(TRUE) without firing on reparented WS_POPUP (msg.c:5690,6338,19477).
 *  6. SetWindowPos update regions: WS_EX_COMPOSITED parent/child invalidation (msg.c:9542,9603) and
 *     CS_HREDRAW/CS_VREDRAW strip-only invalidation on top-level & child resize (msg.c:9874).
 *  7. SetFocus(child) on thread with no active window takes foreground from same-process fg thread
 *     (msg.c:20128) while SetFocus(attached_other_thread_hwnd) does not steal fg (input.c:5073-5079).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void pump_all(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

/* ---- 1. WM_NCMOUSELEAVE on SetCapture after NC caption hover (win.c:4782) ---- */
static int g_nc_leave = 0, g_nc_leave_before_up = 0, g_nc_lbtn_up = 0;
static LRESULT CALLBACK nc_leave_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_LBUTTONDBLCLK) {
        SetCapture(h);
        return 0;
    }
    if (m == WM_NCMOUSELEAVE) {
        g_nc_leave++;
        if (g_nc_lbtn_up == 0) g_nc_leave_before_up = 1;
        return 0;
    }
    if (m == WM_LBUTTONUP) {
        g_nc_lbtn_up++;
        ReleaseCapture();
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_nc_mouseleave_on_capture(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = nc_leave_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBYNcLeave";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, L"WaveBYNcLeave", L"nc", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             100, 100, 220, 180, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "nc window create");
    pump_all();

    g_nc_leave = 0; g_nc_leave_before_up = 0; g_nc_lbtn_up = 0;
    /* Place cursor over caption so DefWindowProc arms TME_NONCLIENT|TME_LEAVE without altering LastError. */
    SetCursorPos(150, 110);
    pump_all();
    SetLastError(0x13572468u);
    SendMessageW(h, WM_NCMOUSEMOVE, HTCAPTION, MAKELPARAM(150, 110));
    CHECK(GetLastError() == 0x13572468u, "WM_NCMOUSEMOVE preserved LastError: got 0x%lx", GetLastError());

    /* Client double-click sets capture; next input message while captured posts WM_NCMOUSELEAVE
     * before WM_LBUTTONUP (win.c:4782). */
    SendMessageW(h, WM_LBUTTONDBLCLK, MK_LBUTTON, MAKELPARAM(20, 20));
    CHECK(GetCapture() == h, "capture acquired on LBUTTONDBLCLK");
    mouse_event(MOUSEEVENTF_MOVE, 1, 0, 0, 0);
    pump_all();
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    pump_all();
    CHECK(g_nc_leave >= 1, "WM_NCMOUSELEAVE delivered after SetCapture (got %d)", g_nc_leave);
    CHECK(g_nc_leave_before_up == 1, "WM_NCMOUSELEAVE arrived before WM_LBUTTONUP (up=%d)", g_nc_lbtn_up);
    DestroyWindow(h);
}

/* ---- 2. Cross-process foreground & raw mouse (input.c:3210,3213,3216) ---- */
static int g_raw_fg = 0, g_raw_bg = 0, g_parent_mm = 0;
static LRESULT CALLBACK raw_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INPUT) {
        if (GET_RAWINPUT_CODE_WPARAM(wp) == RIM_INPUT) g_raw_fg++;
        else if (GET_RAWINPUT_CODE_WPARAM(wp) == RIM_INPUTSINK) g_raw_bg++;
        return 0;
    }
    if (m == WM_MOUSEMOVE) {
        g_parent_mm++;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_xproc_raw_child(const char *tag, int mode)
{
    char ev_ready_name[96], ev_done_name[96];
    snprintf(ev_ready_name, sizeof(ev_ready_name), "WaveBYRawReady_%s", tag);
    snprintf(ev_done_name, sizeof(ev_done_name), "WaveBYRawDone_%s", tag);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = raw_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBYRawChild";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(WS_EX_TOPMOST, L"WaveBYRawChild", L"rc",
                             WS_POPUP | WS_VISIBLE, 120, 120, 200, 200,
                             NULL, NULL, wc.hInstance, NULL);
    if (!h) return 2;
    /* mode 0: fg, no raw; mode 1: fg + INPUTSINK; mode 2: isolated desktop background INPUTSINK (no SetForegroundWindow). */
    if (mode != 2) SetForegroundWindow(h);
    pump_all();

    if (mode == 1 || mode == 2) {
        RAWINPUTDEVICE rid = { 1, 2, RIDEV_INPUTSINK, h };
        if (!RegisterRawInputDevices(&rid, 1, sizeof(rid))) return 3;
    }

    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    HANDLE ev_done = OpenEventA(SYNCHRONIZE, FALSE, ev_done_name);
    if (!ev_ready || !ev_done) return 4;
    SetEvent(ev_ready);

    DWORD start = GetTickCount();
    while (GetTickCount() - start < 4000) {
        if (WaitForSingleObject(ev_done, 0) == WAIT_OBJECT_0) break;
        pump_all();
        Sleep(10);
    }
    pump_all();
    CloseHandle(ev_ready);
    CloseHandle(ev_done);
    DestroyWindow(h);
    if (mode == 1) return (g_raw_fg >= 1) ? 0 : 10 + g_raw_fg;
    if (mode == 2) return (g_raw_bg == 0 && g_raw_fg == 0) ? 0 : 20 + g_raw_bg + g_raw_fg;
    return 0;
}

static void test_xproc_raw_mouse_and_topmost_occlusion(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = raw_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBYRawParent";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, L"WaveBYRawParent", L"rp",
                             WS_POPUP | WS_VISIBLE, 120, 120, 200, 200,
                             NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "raw parent window create");
    SetForegroundWindow(h);
    pump_all();

    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof(exe));

    /* Case A: child foreground registers mouse raw input; parent registers RIDEV_INPUTSINK.
     * Mouse move -> child gets RIM_INPUT, parent gets RIM_INPUTSINK, and parent's non-topmost
     * window under child's WS_EX_TOPMOST window does NOT receive spurious WM_MOUSEMOVE. */
    {
        char tag[48], ev_r[96], ev_d[96], cmd[MAX_PATH + 128];
        snprintf(tag, sizeof(tag), "%lu_a", (unsigned long)GetCurrentProcessId());
        snprintf(ev_r, sizeof(ev_r), "WaveBYRawReady_%s", tag);
        snprintf(ev_d, sizeof(ev_d), "WaveBYRawDone_%s", tag);
        HANDLE hr = CreateEventA(NULL, TRUE, FALSE, ev_r);
        HANDLE hd = CreateEventA(NULL, TRUE, FALSE, ev_d);

        RAWINPUTDEVICE rid = { 1, 2, RIDEV_INPUTSINK, h };
        CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)), "parent RegisterRawInputDevices INPUTSINK");

        STARTUPINFOA si = { 0 };
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = { 0 };
        snprintf(cmd, sizeof(cmd), "\"%s\" --xproc-raw-child %s 1", exe, tag);
        BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "spawn xproc raw child A");
        if (ok) {
            CHECK(WaitForSingleObject(hr, 5000) == WAIT_OBJECT_0, "child A ready");
            pump_all();
            SetCursorPos(180, 180);
            pump_all();
            g_raw_fg = 0; g_raw_bg = 0; g_parent_mm = 0;
            mouse_event(MOUSEEVENTF_MOVE, 6, 4, 0, 0);
            for (int i = 0; i < 20 && g_raw_bg == 0; i++) { pump_all(); Sleep(10); }
            CHECK(g_raw_bg >= 1 && g_raw_fg == 0,
                  "parent INPUTSINK got RIM_INPUTSINK=%d (want >=1) RIM_INPUT=%d (want 0)", g_raw_bg, g_raw_fg);
            CHECK(g_parent_mm == 0,
                  "parent non-topmost WM_MOUSEMOVE suppressed under foreign topmost fg (got %d)", g_parent_mm);
            SetEvent(hd);
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child A exit wait");
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "child A received RIM_INPUT (exit=%lu)", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(hr);
        CloseHandle(hd);
    }

    /* Case B: parent uses RIDEV_EXINPUTSINK while foreground child DOES register raw mouse ->
     * parent must NOT receive RIM_INPUTSINK (fg consumed it); when foreground child does NOT
     * register raw mouse -> parent MUST receive RIM_INPUTSINK. */
    {
        RAWINPUTDEVICE rid = { 1, 2, RIDEV_EXINPUTSINK, h };
        CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)), "parent RegisterRawInputDevices EXINPUTSINK");

        for (int fg_reg = 1; fg_reg >= 0; fg_reg--) {
            char tag[48], ev_r[96], ev_d[96], cmd[MAX_PATH + 128];
            snprintf(tag, sizeof(tag), "%lu_b%d", (unsigned long)GetCurrentProcessId(), fg_reg);
            snprintf(ev_r, sizeof(ev_r), "WaveBYRawReady_%s", tag);
            snprintf(ev_d, sizeof(ev_d), "WaveBYRawDone_%s", tag);
            HANDLE hr = CreateEventA(NULL, TRUE, FALSE, ev_r);
            HANDLE hd = CreateEventA(NULL, TRUE, FALSE, ev_d);

            STARTUPINFOA si = { 0 };
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi = { 0 };
            snprintf(cmd, sizeof(cmd), "\"%s\" --xproc-raw-child %s %d", exe, tag, fg_reg);
            BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            CHECK(ok, "spawn xproc raw child B(%d)", fg_reg);
            if (ok) {
                CHECK(WaitForSingleObject(hr, 5000) == WAIT_OBJECT_0, "child B(%d) ready", fg_reg);
                pump_all();
                g_raw_fg = 0; g_raw_bg = 0;
                mouse_event(MOUSEEVENTF_MOVE, 5, 5, 0, 0);
                for (int i = 0; i < 15; i++) { pump_all(); Sleep(10); }
                if (fg_reg)
                    CHECK(g_raw_bg == 0, "EXINPUTSINK suppressed when fg registered raw mouse (got %d)", g_raw_bg);
                else
                    CHECK(g_raw_bg >= 1, "EXINPUTSINK delivered when fg did not register raw mouse (got %d)", g_raw_bg);
                SetEvent(hd);
                CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child B(%d) exit wait", fg_reg);
                DWORD ec = 99;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(ec == 0, "child B(%d) exit=%lu", fg_reg, (unsigned long)ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            CloseHandle(hr);
            CloseHandle(hd);
        }
    }

    /* Case C (review #2): local activation (ShowWindow on a new window) clears stale foreign fg
     * while the peer window is still alive, so non-INPUTSINK foreground RIM_INPUT resumes locally. */
    {
        char tag[48], ev_r[96], ev_d[96], cmd[MAX_PATH + 128];
        snprintf(tag, sizeof(tag), "%lu_c", (unsigned long)GetCurrentProcessId());
        snprintf(ev_r, sizeof(ev_r), "WaveBYRawReady_%s", tag);
        snprintf(ev_d, sizeof(ev_d), "WaveBYRawDone_%s", tag);
        HANDLE hr = CreateEventA(NULL, TRUE, FALSE, ev_r);
        HANDLE hd = CreateEventA(NULL, TRUE, FALSE, ev_d);

        RAWINPUTDEVICE rid = { 1, 2, 0 /* fg-only, NO INPUTSINK */, h };
        CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)), "parent RegisterRawInputDevices fg-only");

        STARTUPINFOA si = { 0 };
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi = { 0 };
        snprintf(cmd, sizeof(cmd), "\"%s\" --xproc-raw-child %s 0", exe, tag);
        BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "spawn xproc raw child C");
        if (ok) {
            CHECK(WaitForSingleObject(hr, 5000) == WAIT_OBJECT_0, "child C ready");
            pump_all();
            /* Local activation via ShowWindow(SW_SHOWNORMAL) without calling SetForegroundWindow. */
            HWND h2 = CreateWindowExW(0, L"WaveBYRawParent", L"rp2", WS_POPUP,
                                      20, 20, 60, 60, NULL, NULL, wc.hInstance, NULL);
            ShowWindow(h2, SW_SHOWNORMAL);
            pump_all();
            g_raw_fg = 0; g_raw_bg = 0;
            mouse_event(MOUSEEVENTF_MOVE, 4, 4, 0, 0);
            for (int i = 0; i < 15 && g_raw_fg == 0; i++) { pump_all(); Sleep(10); }
            CHECK(g_raw_fg >= 1, "local ShowWindow activation cleared stale xproc_fg so fg RIM_INPUT resumed (%d)", g_raw_fg);
            DestroyWindow(h2);
            SetEvent(hd);
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child C exit wait");
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(hr);
        CloseHandle(hd);
    }

    /* Case D (review #4): child spawned on isolated desktop (lpDesktop = "WinSta0\\WaveBYOtherDesk")
     * with RIDEV_INPUTSINK must NOT receive cross-desktop RIM_INPUTSINK from parent on WinSta0\\Default. */
    {
        char tag[48], ev_r[96], ev_d[96], cmd[MAX_PATH + 128];
        char desk_name[] = "WinSta0\\WaveBYOtherDesk";
        snprintf(tag, sizeof(tag), "%lu_d", (unsigned long)GetCurrentProcessId());
        snprintf(ev_r, sizeof(ev_r), "WaveBYRawReady_%s", tag);
        snprintf(ev_d, sizeof(ev_d), "WaveBYRawDone_%s", tag);
        HANDLE hr = CreateEventA(NULL, TRUE, FALSE, ev_r);
        HANDLE hd = CreateEventA(NULL, TRUE, FALSE, ev_d);

        SetForegroundWindow(h);
        pump_all();
        STARTUPINFOA si = { 0 };
        si.cb = sizeof(si);
        si.lpDesktop = desk_name;
        PROCESS_INFORMATION pi = { 0 };
        snprintf(cmd, sizeof(cmd), "\"%s\" --xproc-raw-child %s 2", exe, tag);
        BOOL ok = CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "spawn xproc raw child D on isolated desktop");
        if (ok) {
            CHECK(WaitForSingleObject(hr, 5000) == WAIT_OBJECT_0, "child D ready");
            SetForegroundWindow(h);
            pump_all();
            mouse_event(MOUSEEVENTF_MOVE, 7, 3, 0, 0);
            Sleep(80);
            SetEvent(hd);
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "child D exit wait");
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "isolated lpDesktop child did not leak cross-desktop RIM_INPUTSINK (exit=%lu)", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(hr);
        CloseHandle(hd);
    }

    RAWINPUTDEVICE rm = { 1, 2, RIDEV_REMOVE, NULL };
    RegisterRawInputDevices(&rm, 1, sizeof(rm));
    DestroyWindow(h);
}

/* ---- 3. MDI fixes + DestroyWindow 3x focus bounce + child EVENT_OBJECT_REORDER ---- */
static HWND g_mdi_client = NULL;
static HWND g_mdi_c1 = NULL;
static int g_mdi_cbt_seen = 0;
static int g_mdi_pre_setredraw0 = 0, g_mdi_pre_setredraw1 = 0, g_mdi_pre_restore_noredraw = 0;

static LRESULT CALLBACK mdi_frame_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefFrameProcW(h, g_mdi_client, m, wp, lp);
}

static LRESULT CALLBACK mdi_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (h == g_mdi_c1 && !g_mdi_cbt_seen) {
        if (m == WM_SETREDRAW && wp == 0) g_mdi_pre_setredraw0++;
        if (m == WM_SETREDRAW && wp == 1) g_mdi_pre_setredraw1++;
        if (m == WM_WINDOWPOSCHANGING && lp) {
            WINDOWPOS *pos = (WINDOWPOS *)lp;
            if ((pos->flags & (0x8000u | SWP_FRAMECHANGED)) == (0x8000u | SWP_FRAMECHANGED) &&
                (pos->flags & SWP_NOREDRAW))
                g_mdi_pre_restore_noredraw++;
        }
    }
    return DefMDIChildProcW(h, m, wp, lp);
}

static LRESULT CALLBACK mdi_cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND && g_mdi_c1 != NULL) {
        g_mdi_cbt_seen++;
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static HWND g_bounce_child = NULL;
static int g_bounce_killfocus = 0;
static LRESULT CALLBACK bounce_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETFOCUS && g_bounce_child && IsWindow(g_bounce_child))
        SetFocus(g_bounce_child);
    return DefWindowProcW(h, m, wp, lp);
}
static LRESULT CALLBACK bounce_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KILLFOCUS) g_bounce_killfocus++;
    return DefWindowProcW(h, m, wp, lp);
}

static int g_reorder_seen = 0;
static HWND g_reorder_parent = NULL;
static void CALLBACK reorder_wev_proc(HWINEVENTHOOK hk, DWORD ev, HWND hwnd, LONG idObj, LONG idChild, DWORD tid, DWORD time)
{
    (void)hk; (void)idChild; (void)tid; (void)time;
    if (ev == EVENT_OBJECT_REORDER && hwnd == g_reorder_parent && idObj == OBJID_CLIENT)
        g_reorder_seen++;
}

static void test_mdi_and_child_focus_reorder(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wf = { 0 };
    wf.lpfnWndProc = mdi_frame_proc;
    wf.hInstance = inst;
    wf.lpszClassName = L"WaveBYMdiFrame";
    RegisterClassW(&wf);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = mdi_child_proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"WaveBYMdiChild";
    RegisterClassW(&wc);

    HWND frame = CreateWindowExW(0, L"WaveBYMdiFrame", L"frame",
                                 WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 50, 50, 500, 400, NULL, NULL, inst, NULL);
    CHECK(frame != NULL, "mdi frame create");
    CLIENTCREATESTRUCT ccs = { NULL, 100 };
    g_mdi_client = CreateWindowExW(0, L"MDICLIENT", NULL,
                                   WS_CHILD | WS_CLIPCHILDREN | WS_VISIBLE,
                                   0, 0, 480, 360, frame, NULL, inst, &ccs);
    CHECK(g_mdi_client != NULL, "mdi client create");

    g_mdi_c1 = CreateWindowExW(WS_EX_MDICHILD, L"WaveBYMdiChild", L"c1",
                               WS_CHILD | WS_VISIBLE | WS_OVERLAPPEDWINDOW,
                               10, 10, 200, 150, g_mdi_client, NULL, inst, NULL);
    CHECK(g_mdi_c1 != NULL, "mdi child 1 create");
    ShowWindow(g_mdi_c1, SW_MAXIMIZE);
    CHECK(IsZoomed(g_mdi_c1), "mdi child 1 maximized");

    /* Creating MDI child 2 while child 1 is maximized must restore child 1 BEFORE HCBT_CREATEWND
     * with WM_SETREDRAW(0) -> SW_SHOWNORMAL (without SWP_NOREDRAW) -> WM_SETREDRAW(1). */
    g_mdi_cbt_seen = 0; g_mdi_pre_setredraw0 = 0; g_mdi_pre_setredraw1 = 0; g_mdi_pre_restore_noredraw = 0;
    HHOOK hk = SetWindowsHookExW(WH_CBT, mdi_cbt_proc, NULL, GetCurrentThreadId());
    HWND c2 = CreateWindowExW(WS_EX_MDICHILD, L"WaveBYMdiChild", L"c2",
                              WS_CHILD | WS_VISIBLE | WS_OVERLAPPEDWINDOW,
                              20, 20, 200, 150, g_mdi_client, NULL, inst, NULL);
    UnhookWindowsHookEx(hk);
    CHECK(c2 != NULL, "mdi child 2 create");
    CHECK(g_mdi_cbt_seen >= 1, "HCBT_CREATEWND fired for child 2");
    CHECK(g_mdi_pre_setredraw0 >= 1 && g_mdi_pre_setredraw1 >= 1,
          "pre-HCBT_CREATEWND restore sent WM_SETREDRAW(0)=%d and (1)=%d",
          g_mdi_pre_setredraw0, g_mdi_pre_setredraw1);
    CHECK(g_mdi_pre_restore_noredraw == 0,
          "pre-HCBT_CREATEWND SW_SHOWNORMAL did not include SWP_NOREDRAW (%d)", g_mdi_pre_restore_noredraw);
    CHECK(!IsZoomed(g_mdi_c1), "mdi child 1 restored before child 2");

    /* Minimized MDI child ShowWindow(SW_RESTORE) must focus the child (msg.c:4513,4516). */
    ShowWindow(g_mdi_c1, SW_MINIMIZE);
    CHECK(IsIconic(g_mdi_c1), "mdi child 1 minimized");
    ShowWindow(g_mdi_c1, SW_RESTORE);
    CHECK(GetFocus() == g_mdi_c1, "SW_RESTORE on minimized MDI child focused child (got %p want %p)",
          (void *)GetFocus(), (void *)g_mdi_c1);

    /* Child SetWindowPos z-order change emits EVENT_OBJECT_REORDER on parent OBJID_CLIENT. */
    g_reorder_seen = 0;
    g_reorder_parent = g_mdi_client;
    HWINEVENTHOOK whk = SetWinEventHook(EVENT_OBJECT_REORDER, EVENT_OBJECT_REORDER,
                                        NULL, reorder_wev_proc, GetCurrentProcessId(),
                                        GetCurrentThreadId(), WINEVENT_OUTOFCONTEXT);
    SetWindowPos(c2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    pump_all();
    if (whk) UnhookWinEvent(whk);
    CHECK(g_reorder_seen >= 1, "child z-order SetWindowPos emitted EVENT_OBJECT_REORDER on parent (%d)", g_reorder_seen);

    DestroyWindow(c2);
    DestroyWindow(g_mdi_c1);
    DestroyWindow(frame);
    g_mdi_c1 = NULL; g_mdi_client = NULL;

    /* DestroyWindow 3x focus bounce when parent bounces focus back into dying child (msg.c:4403). */
    WNDCLASSW wbp = { 0 };
    wbp.lpfnWndProc = bounce_parent_proc;
    wbp.hInstance = inst;
    wbp.lpszClassName = L"WaveBYBouncePar";
    RegisterClassW(&wbp);
    WNDCLASSW wbc = { 0 };
    wbc.lpfnWndProc = bounce_child_proc;
    wbc.hInstance = inst;
    wbc.lpszClassName = L"WaveBYBounceChild";
    RegisterClassW(&wbc);

    HWND bp = CreateWindowExW(0, L"WaveBYBouncePar", L"bp", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              40, 40, 200, 150, NULL, NULL, inst, NULL);
    g_bounce_child = CreateWindowExW(0, L"WaveBYBounceChild", L"bc", WS_CHILD | WS_VISIBLE,
                                     10, 10, 80, 60, bp, NULL, inst, NULL);
    SetForegroundWindow(bp);
    SetFocus(g_bounce_child);
    g_bounce_killfocus = 0;
    DestroyWindow(g_bounce_child);
    g_bounce_child = NULL;
    CHECK(g_bounce_killfocus == 3, "DestroyWindow 3x focus bounce WM_KILLFOCUS count=%d (want 3)", g_bounce_killfocus);
    DestroyWindow(bp);
}

/* ---- 4. Active minimized overlapped ShowWindow(SW_SHOWNOACTIVATE / SW_RESTORE) (msg.c:5335,5345,18496) ---- */
static int g_min_ncact = 0, g_min_act = 0, g_min_ncpaint = 0, g_min_act_after_focus = 0, g_min_focus = 0;
static LRESULT CALLBACK min_rest_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCACTIVATE && wp) g_min_ncact++;
    if (m == WM_SETFOCUS) g_min_focus++;
    if (m == WM_ACTIVATE && LOWORD(wp) == WA_ACTIVE) {
        g_min_act++;
        if (g_min_focus > 0) g_min_act_after_focus++;
    }
    if (m == WM_NCPAINT) g_min_ncpaint++;
    return DefWindowProcW(h, m, wp, lp);
}

static void test_active_minimized_restore(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = min_rest_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBYMinRest";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, L"WaveBYMinRest", L"mr", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             80, 80, 200, 160, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(h);
    ShowWindow(h, SW_SHOWMINIMIZED);
    pump_all();
    CHECK(GetActiveWindow() == h && IsIconic(h), "window active & minimized");

    /* SW_RESTORE on active minimized overlapped window: WM_NCACTIVATE + WM_ACTIVATE(WA_ACTIVE)
     * after WM_SETFOCUS, and BeginPaint must not emit duplicate WM_NCPAINT (msg.c:5335,18496). */
    g_min_ncact = 0; g_min_act = 0; g_min_ncpaint = 0; g_min_focus = 0; g_min_act_after_focus = 0;
    ShowWindow(h, SW_RESTORE);
    CHECK(g_min_ncact >= 1, "active minimized SW_RESTORE sent WM_NCACTIVATE(TRUE) (%d)", g_min_ncact);
    CHECK(g_min_act_after_focus >= 1, "active minimized SW_RESTORE sent WM_ACTIVATE after WM_SETFOCUS (%d)", g_min_act_after_focus);
    int nc_before_bp = g_min_ncpaint;
    PAINTSTRUCT ps;
    BeginPaint(h, &ps);
    EndPaint(h, &ps);
    CHECK(g_min_ncpaint == nc_before_bp, "BeginPaint after SW_RESTORE did not emit duplicate WM_NCPAINT (%d -> %d)",
          nc_before_bp, g_min_ncpaint);
    DestroyWindow(h);
}

/* ---- 5. Cross-thread WM_ACTIVATEAPP(TRUE) & reparented WS_POPUP guard (msg.c:5690,6338,19477) ---- */
typedef struct {
    HANDLE ready;
    HANDLE stop;
    HWND hwnd;
} FgThreadCtx;

static DWORD WINAPI fg_helper_thread(LPVOID arg)
{
    FgThreadCtx *c = (FgThreadCtx *)arg;
    c->hwnd = CreateWindowExW(0, L"STATIC", L"fg", WS_POPUP | WS_VISIBLE,
                              10, 10, 40, 40, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetForegroundWindow(c->hwnd);
    SetEvent(c->ready);
    MSG m;
    while (WaitForSingleObject(c->stop, 0) != WAIT_OBJECT_0) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        Sleep(5);
    }
    DestroyWindow(c->hwnd);
    return 0;
}

static int g_actapp_true = 0;
static LRESULT CALLBACK actapp_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ACTIVATEAPP && wp) g_actapp_true++;
    return DefWindowProcW(h, m, wp, lp);
}

static void test_cross_thread_activateapp_and_reparent_popup(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = actapp_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBYActApp";
    RegisterClassW(&wc);

    FgThreadCtx ctx = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), NULL };
    HANDLE th = CreateThread(NULL, 0, fg_helper_thread, &ctx, 0, NULL);
    CHECK(WaitForSingleObject(ctx.ready, 5000) == WAIT_OBJECT_0, "fg helper ready");

    g_actapp_true = 0;
    HWND top = CreateWindowExW(0, L"WaveBYActApp", L"top", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               60, 60, 180, 140, NULL, NULL, wc.hInstance, NULL);
    pump_all();
    CHECK(g_actapp_true >= 1, "cross-thread top-level activation sent WM_ACTIVATEAPP(TRUE) (%d)", g_actapp_true);

    /* Reparented WS_POPUP (has parent != NULL) must NOT receive WM_ACTIVATEAPP when activated. */
    HWND pop = CreateWindowExW(0, L"WaveBYActApp", L"pop", WS_POPUP | WS_VISIBLE,
                               10, 10, 80, 80, NULL, NULL, wc.hInstance, NULL);
    SetParent(pop, top);
    SetForegroundWindow(ctx.hwnd);
    Sleep(30);
    g_actapp_true = 0;
    SetActiveWindow(pop);
    pump_all();
    CHECK(g_actapp_true == 0, "reparented WS_POPUP did not get spurious WM_ACTIVATEAPP(TRUE) (%d)", g_actapp_true);

    DestroyWindow(pop);
    DestroyWindow(top);
    SetEvent(ctx.stop);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ctx.ready);
    CloseHandle(ctx.stop);
}

/* ---- 6. SetWindowPos update regions: WS_EX_COMPOSITED & CS_HREDRAW strip invalidation (msg.c:9542,9603,9874) ---- */
static void test_swp_update_regions(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc = { 0 };
    wc.style = CS_HREDRAW; /* intentionally NO CS_VREDRAW */
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = inst;
    wc.lpszClassName = L"WaveBYHRedrawOnly";
    RegisterClassW(&wc);

    /* Top-level CS_HREDRAW-only: grow height only -> only newly exposed bottom strip invalidated. */
    HWND top = CreateWindowExW(0, L"WaveBYHRedrawOnly", L"hr",
                               WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE,
                               100, 100, 200, 150, NULL, NULL, inst, NULL);
    UpdateWindow(top);
    pump_all();
    RECT rc_old, rc_new;
    GetClientRect(top, &rc_old);
    SetWindowPos(top, HWND_TOP, 100, 100, 200, 180, SWP_NOACTIVATE);
    GetClientRect(top, &rc_new);
    HRGN actual = CreateRectRgn(0, 0, 0, 0);
    HRGN expect = CreateRectRgn(0, rc_old.bottom, rc_new.right, rc_new.bottom);
    CHECK(GetUpdateRgn(top, actual, FALSE) != ERROR, "top GetUpdateRgn");
    CHECK(EqualRgn(actual, expect), "top CS_HREDRAW height-only grow invalidated only bottom strip");

    /* Child CS_HREDRAW-only inside WS_CLIPCHILDREN parent: grow height only -> only bottom strip. */
    HWND ch = CreateWindowExW(0, L"WaveBYHRedrawOnly", L"ch",
                              WS_CHILD | WS_BORDER | WS_VISIBLE,
                              10, 10, 80, 60, top, NULL, inst, NULL);
    UpdateWindow(top);
    pump_all();
    GetClientRect(ch, &rc_old);
    SetWindowPos(ch, HWND_TOP, 10, 10, 80, 80, SWP_NOACTIVATE);
    GetClientRect(ch, &rc_new);
    SetRectRgn(expect, 0, rc_old.bottom, rc_new.right, rc_new.bottom);
    CHECK(GetUpdateRgn(ch, actual, FALSE) != ERROR, "child GetUpdateRgn");
    CHECK(EqualRgn(actual, expect), "child CS_HREDRAW height-only grow invalidated only bottom strip");

    /* Grow width -> CS_HREDRAW triggers full client invalidation. */
    UpdateWindow(top);
    pump_all();
    SetWindowPos(ch, HWND_TOP, 10, 10, 100, 80, SWP_NOACTIVATE);
    GetClientRect(ch, &rc_new);
    SetRectRgn(expect, 0, 0, rc_new.right, rc_new.bottom);
    CHECK(GetUpdateRgn(ch, actual, FALSE) != ERROR, "child width grow GetUpdateRgn");
    CHECK(EqualRgn(actual, expect), "child CS_HREDRAW width grow invalidated full client");

    DestroyWindow(ch);
    DestroyWindow(top);

    /* WS_EX_COMPOSITED parent with WS_CLIPCHILDREN: moving child invalidates parent (RGN_OR). */
    HWND comp = CreateWindowExW(WS_EX_COMPOSITED, L"STATIC", L"comp",
                                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE,
                                100, 100, 240, 200, NULL, NULL, inst, NULL);
    HWND cch = CreateWindowExW(0, L"STATIC", L"cch", WS_CHILD | WS_VISIBLE,
                               10, 10, 50, 50, comp, NULL, inst, NULL);
    UpdateWindow(comp);
    pump_all();
    SetWindowPos(cch, HWND_TOP, 40, 40, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE);
    int rtype = GetUpdateRgn(comp, actual, FALSE);
    CHECK(rtype != ERROR && rtype != NULLREGION,
          "WS_EX_COMPOSITED parent invalidated on child move despite WS_CLIPCHILDREN (rtype=%d)", rtype);
    DestroyWindow(cch);
    DestroyWindow(comp);

    DeleteObject(actual);
    DeleteObject(expect);
}

/* ---- 7. Same-process SetFocus(child) fg takeover (msg.c:20128) + AttachThreadInput guard (input.c:5073) ---- */
static int g_sf_fg_ev = 0, g_sf_actapp = 0, g_sf_wpc = 0;
static HWND g_sf_parent = NULL;
static void CALLBACK sf_fg_wev(HWINEVENTHOOK hk, DWORD ev, HWND hwnd, LONG idObj, LONG idChild, DWORD tid, DWORD time)
{
    (void)hk; (void)idObj; (void)idChild; (void)tid; (void)time;
    if (ev == EVENT_SYSTEM_FOREGROUND && hwnd == g_sf_parent) g_sf_fg_ev++;
}
static LRESULT CALLBACK sf_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ACTIVATEAPP && wp) g_sf_actapp++;
    if (m == WM_WINDOWPOSCHANGING) g_sf_wpc++;
    return DefWindowProcW(h, m, wp, lp);
}

typedef struct {
    HANDLE ready;
    HANDLE stop;
    HWND hwnd;
    BOOL activate;
} AttThreadCtx;

static DWORD WINAPI att_thread_proc(LPVOID arg)
{
    AttThreadCtx *c = (AttThreadCtx *)arg;
    c->hwnd = CreateWindowExW(0, L"STATIC", L"att", WS_OVERLAPPEDWINDOW | (c->activate ? WS_VISIBLE : 0),
                              20, 20, 80, 80, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (c->activate) SetForegroundWindow(c->hwnd);
    SetEvent(c->ready);
    MSG m;
    while (WaitForSingleObject(c->stop, 0) != WAIT_OBJECT_0) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        Sleep(5);
    }
    DestroyWindow(c->hwnd);
    return 0;
}

static void test_setfocus_local_fg_and_attach_guard(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = sf_parent_proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"WaveBYSfPar";
    RegisterClassW(&wc);

    FgThreadCtx fctx = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), NULL };
    HANDLE fth = CreateThread(NULL, 0, fg_helper_thread, &fctx, 0, NULL);
    CHECK(WaitForSingleObject(fctx.ready, 5000) == WAIT_OBJECT_0, "sf fg helper ready");

    g_sf_parent = CreateWindowExW(0, L"WaveBYSfPar", L"p", WS_OVERLAPPEDWINDOW,
                                  0, 0, 100, 100, NULL, NULL, inst, NULL);
    HWND child = CreateWindowExW(0, L"STATIC", L"c", WS_CHILD,
                                 0, 0, 50, 50, g_sf_parent, NULL, inst, NULL);
    SetFocus(NULL);
    SetActiveWindow(NULL);
    pump_all();
    CHECK(GetActiveWindow() == NULL && GetFocus() == NULL, "pre-SetFocus active/focus NULL");

    g_sf_fg_ev = 0; g_sf_actapp = 0; g_sf_wpc = 0;
    HWINEVENTHOOK hk = SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND,
                                       NULL, sf_fg_wev, GetCurrentProcessId(),
                                       GetCurrentThreadId(), WINEVENT_OUTOFCONTEXT);
    HWND old_f = SetFocus(child);
    pump_all();
    if (hk) UnhookWinEvent(hk);
    CHECK(old_f == g_sf_parent, "SetFocus(child) returned parent %p (got %p)", (void *)g_sf_parent, (void *)old_f);
    CHECK(GetActiveWindow() == g_sf_parent && GetFocus() == child,
          "SetFocus(child) active=%p focus=%p", (void *)GetActiveWindow(), (void *)GetFocus());
    CHECK(g_sf_fg_ev >= 1 && g_sf_actapp >= 1 && g_sf_wpc >= 1,
          "SetFocus(child) emitted fg=%d actapp=%d wpc=%d", g_sf_fg_ev, g_sf_actapp, g_sf_wpc);

    DestroyWindow(child);
    DestroyWindow(g_sf_parent);
    g_sf_parent = NULL;
    SetEvent(fctx.stop);
    WaitForSingleObject(fth, 5000);
    CloseHandle(fth);
    CloseHandle(fctx.ready);
    CloseHandle(fctx.stop);

    /* AttachThreadInput guard (input.c:5073-5079): SetFocus(t1.hwnd) on attached main->t1
     * must NOT steal foreground from unattached t3, so attaching t1->t3 adopts t3's fg/focus. */
    AttThreadCtx t1 = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), NULL, FALSE };
    AttThreadCtx t3 = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), NULL, TRUE };
    DWORD tid1 = 0, tid3 = 0;
    HANDLE h1 = CreateThread(NULL, 0, att_thread_proc, &t1, 0, &tid1);
    WaitForSingleObject(t1.ready, 5000);
    HANDLE h3 = CreateThread(NULL, 0, att_thread_proc, &t3, 0, &tid3);
    WaitForSingleObject(t3.ready, 5000);

    CHECK(AttachThreadInput(GetCurrentThreadId(), tid1, TRUE), "attach main->t1");
    SetFocus(t1.hwnd);
    SetActiveWindow(t1.hwnd);
    CHECK(GetActiveWindow() == t1.hwnd && GetFocus() == t1.hwnd, "attached main->t1 active/focus == t1");
    CHECK(AttachThreadInput(tid1, tid3, TRUE), "attach t1->t3");
    CHECK(GetActiveWindow() == t3.hwnd && GetFocus() == t3.hwnd,
          "merging t1->t3 preserves t3 foreground active=%p focus=%p (want %p)",
          (void *)GetActiveWindow(), (void *)GetFocus(), (void *)t3.hwnd);

    AttachThreadInput(tid1, tid3, FALSE);
    AttachThreadInput(GetCurrentThreadId(), tid1, FALSE);
    SetEvent(t1.stop);
    SetEvent(t3.stop);
    WaitForSingleObject(h1, 5000);
    WaitForSingleObject(h3, 5000);
    CloseHandle(h1); CloseHandle(t1.ready); CloseHandle(t1.stop);
    CloseHandle(h3); CloseHandle(t3.ready); CloseHandle(t3.stop);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "--xproc-raw-child") == 0)
        return run_xproc_raw_child(argv[2], atoi(argv[3]));

    test_nc_mouseleave_on_capture();
    test_xproc_raw_mouse_and_topmost_occlusion();
    test_mdi_and_child_focus_reorder();
    test_active_minimized_restore();
    test_cross_thread_activateapp_and_reparent_popup();
    test_swp_update_regions();
    test_setfocus_local_fg_and_attach_guard();

    if (g_fails == 0) {
        printf("TEST_WAVE_BY_U32_BURN3_1439 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_WAVE_BY_U32_BURN3_1439 FAILED (%d failures)\n", g_fails);
    return 1;
}
