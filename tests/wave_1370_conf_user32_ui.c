/* Wave 1370: Win11 10.0.26100 conformance fixes (user32_pointer dual-clock, win32u hooks/MDI/pointer,
 * user32:monitor DPI/DisplayConfig/HMONITOR, user32:sysparams metrics/SPI/DPI ctx, comctl32 UI).
 * Headless, dual-arch (x86_64 & i386). */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <windows.h>
#include <commctrl.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef BOOL (WINAPI *pNtUserGetPointerInfoList_t)(UINT32, UINT32, UINT32, UINT32, SIZE_T, UINT32 *, UINT32 *, void *);
typedef LRESULT (WINAPI *pNtUserMessageCall_t)(HWND, UINT, WPARAM, LPARAM, ULONG_PTR, DWORD, BOOL);
typedef BOOL (WINAPI *pGetDpiForMonitorInternal_t)(HMONITOR, UINT, UINT *, UINT *);
typedef DPI_AWARENESS_CONTEXT (WINAPI *pSetThreadDpiAwarenessContext_t)(DPI_AWARENESS_CONTEXT);
typedef DPI_AWARENESS_CONTEXT (WINAPI *pGetThreadDpiAwarenessContext_t)(void);
typedef BOOL (WINAPI *pSetProcessDpiAwarenessContext_t)(DPI_AWARENESS_CONTEXT);
typedef int (WINAPI *pGetSystemMetricsForDpi_t)(int, UINT);
typedef BOOL (WINAPI *pSystemParametersInfoForDpi_t)(UINT, UINT, void *, UINT, UINT);
typedef BOOL (WINAPI *pLogicalToPhysicalPointForPerMonitorDPI_t)(HWND, POINT *);
typedef BOOL (WINAPI *pPhysicalToLogicalPointForPerMonitorDPI_t)(HWND, POINT *);

/* ---- 1. Cross-process WM_MDICREATE child helper ---- */
static int run_mdi_child(const char *arg)
{
    HWND target = (HWND)(uintptr_t)_strtoui64(arg, NULL, 16);
    MDICREATESTRUCTW mcs;
    memset(&mcs, 0, sizeof mcs);
    mcs.szClass = L"Wave1370MdiClass";
    mcs.szTitle = L"Wave1370MdiTitle";
    mcs.x = 12; mcs.y = 34; mcs.cx = 56; mcs.cy = 78;
    mcs.style = 0x1234u;
    mcs.lParam = (LPARAM)0x4242;
    LRESULT r = SendMessageW(target, WM_MDICREATE, 0, (LPARAM)&mcs);
    return r == 0x7777 ? 0 : 1;
}

/* ---- 2. DPI process-flag child helper ---- */
static int run_dpi_proc_child(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pSetProcessDpiAwarenessContext_t pSetProc = (pSetProcessDpiAwarenessContext_t)(void *)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
    pGetThreadDpiAwarenessContext_t pGetThr = (pGetThreadDpiAwarenessContext_t)(void *)GetProcAddress(u32, "GetThreadDpiAwarenessContext");
    if (!pSetProc || !pGetThr) return 2;
    DPI_AWARENESS_CONTEXT want = (DPI_AWARENESS_CONTEXT)(uintptr_t)0x80006010u;
    if (!pSetProc(want)) return 3;
    if (pGetThr() != want) return 4;
    return 0;
}

/* ---- 3. Mouse-in-pointer + single-clock PerformanceCount/dwTime + NtUserGetPointerInfoList ---- */
static DWORD WINAPI cross_thread_ptr_proc(LPVOID arg)
{
    pNtUserGetPointerInfoList_t pGetList = (pNtUserGetPointerInfoList_t)arg;
    POINTER_INFO pi;
    memset(&pi, 0, sizeof pi);
    UINT32 ec = 1, pc = 1;
    SetLastError(0xdeadbeef);
    BOOL ok = pGetList(1, PT_POINTER, 0, 0, sizeof(POINTER_INFO), &ec, &pc, &pi);
    return (!ok && GetLastError() == ERROR_INVALID_PARAMETER) ? 0 : 1;
}

static void test_pointer_clock_and_list(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HMODULE w32u = LoadLibraryA("win32u.dll");
    CHECK(w32u != NULL);
    pNtUserGetPointerInfoList_t pGetList = w32u ? (pNtUserGetPointerInfoList_t)(void *)GetProcAddress(w32u, "NtUserGetPointerInfoList") : NULL;
    CHECK(pGetList != NULL);

    /* GetPointerDeviceRects(INVALID_HANDLE_VALUE) */
    RECT dev = {0}, disp = {0};
    CHECK(GetPointerDeviceRects(INVALID_HANDLE_VALUE, &dev, &disp));
    CHECK(disp.right > disp.left && disp.bottom > disp.top);
    CHECK(dev.right > dev.left && dev.bottom > dev.top);

    /* EnableMouseInPointer(TRUE) -> locks on, FALSE fails with ERROR_ACCESS_DENIED */
    CHECK(!IsMouseInPointerEnabled());
    CHECK(EnableMouseInPointer(TRUE));
    CHECK(IsMouseInPointerEnabled());
    SetLastError(0xdeadbeef);
    CHECK(!EnableMouseInPointer(FALSE));
    CHECK(GetLastError() == ERROR_ACCESS_DENIED);

    HWND hw = CreateWindowExW(0, L"STATIC", L"ptr", WS_POPUP | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL);

    LARGE_INTEGER qpc0 = {0}, qpc1 = {0};
    QueryPerformanceCounter(&qpc0);
    DWORD tc0 = GetTickCount();

    INPUT inp;
    memset(&inp, 0, sizeof inp);
    inp.type = INPUT_MOUSE;
    inp.mi.dx = (60 * 65535) / GetSystemMetrics(SM_CXSCREEN);
    inp.mi.dy = (60 * 65535) / GetSystemMetrics(SM_CYSCREEN);
    inp.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
    CHECK(SendInput(1, &inp, sizeof inp) == 1);

    DWORD tc1 = GetTickCount();
    QueryPerformanceCounter(&qpc1);

    POINTER_INFO pi;
    memset(&pi, 0, sizeof pi);
    UINT32 ec = 1, pc = 1;
    CHECK(pGetList && pGetList(1, PT_POINTER, 0, 0, sizeof(POINTER_INFO), &ec, &pc, &pi));
    CHECK(ec == 1 && pc == 1);
    CHECK(pi.pointerType == PT_MOUSE && pi.pointerId == 1);
    /* Wave 5 #5: PerformanceCount is in QPC domain, dwTime is in GetTickCount domain (single clock sample) */
    CHECK(pi.PerformanceCount >= (UINT64)qpc0.QuadPart && pi.PerformanceCount <= (UINT64)qpc1.QuadPart);
    CHECK((DWORD)(pi.dwTime - tc0) <= (DWORD)(tc1 - tc0) + 100u);

    /* PT_PEN / PT_TOUCH / PT_TOUCHPAD fallback + size validation */
    POINTER_PEN_INFO pen;
    memset(&pen, 0, sizeof pen);
    ec = pc = 1;
    CHECK(pGetList(1, PT_PEN, 0, 0, sizeof(POINTER_PEN_INFO), &ec, &pc, &pen));
    ec = pc = 1;
    SetLastError(0xdeadbeef);
    CHECK(!pGetList(1, PT_PEN, 0, 0, sizeof(POINTER_PEN_INFO) + 1, &ec, &pc, &pen));
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

    POINTER_TOUCH_INFO touch;
    memset(&touch, 0, sizeof touch);
    ec = pc = 1;
    CHECK(pGetList(1, PT_TOUCH, 0, 0, sizeof(POINTER_TOUCH_INFO), &ec, &pc, &touch));

    /* Cross-thread query must fail with ERROR_INVALID_PARAMETER */
    HANDLE th = CreateThread(NULL, 0, cross_thread_ptr_proc, (LPVOID)pGetList, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        DWORD rc = 99;
        GetExitCodeThread(th, &rc);
        CHECK(rc == 0);
        CloseHandle(th);
    }

    DestroyWindow(hw);
    (void)u32;
}

/* ---- 4. Cross-process WM_MDICREATE ---- */
static int g_mdi_ok;
static LRESULT WINAPI mdi_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MDICREATE) {
        const MDICREATESTRUCTW *mcs = (const MDICREATESTRUCTW *)lp;
        if (mcs && mcs->szClass && !wcscmp(mcs->szClass, L"Wave1370MdiClass") &&
            mcs->szTitle && !wcscmp(mcs->szTitle, L"Wave1370MdiTitle") &&
            mcs->x == 12 && mcs->y == 34 && mcs->cx == 56 && mcs->cy == 78 &&
            mcs->style == 0x1234u && mcs->lParam == (LPARAM)0x4242) {
            g_mdi_ok = 1;
            return 0x7777;
        }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void spawn_self_check(const wchar_t *args, HWND pump_hwnd)
{
    wchar_t exe[MAX_PATH], cmd[MAX_PATH + 128];
    CHECK(GetModuleFileNameW(NULL, exe, MAX_PATH) > 0);
    swprintf(cmd, MAX_PATH + 128, L"\"%ls\" %ls", exe, args);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    CHECK(CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    if (pi.hProcess) {
        DWORD start = GetTickCount();
        while (WaitForSingleObject(pi.hProcess, 10) == WAIT_TIMEOUT && GetTickCount() - start < 10000) {
            MSG msg;
            while (PeekMessageW(&msg, pump_hwnd, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        DWORD code = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static void test_xproc_mdicreate_and_dpi_proc(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = mdi_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave1370MdiParent";
    CHECK(RegisterClassW(&wc));
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"p", WS_POPUP, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL);
    wchar_t args[64];
    swprintf(args, 64, L"--mdi-child %Ix", (uintptr_t)hw);
    g_mdi_ok = 0;
    spawn_self_check(args, NULL);
    CHECK(g_mdi_ok == 1);
    DestroyWindow(hw);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);

    /* Separate child process for SetProcessDpiAwarenessContext(0x80006010) */
    spawn_self_check(L"--dpi-proc", NULL);
}

/* ---- 5. WH_CALLWNDPROC / WH_CALLWNDPROCRET lparam marshaling & isolation ---- */
static LPARAM g_h1_lp, g_h2_lp, g_wp_lp, g_r1_lp, g_r2_lp;
static int g_hook_poison_ok, g_ret_clean_ok, g_drawitem_called, g_bad_next_lp, g_bad_next_seen, g_huge_gettext_ok;
static UINT g_track_msg;

static LRESULT WINAPI cwp_hook2(int code, WPARAM wp, LPARAM lp)
{
    if (g_bad_next_lp) {
        if (lp == (LPARAM)0x1000) g_bad_next_seen = 1;
        return CallNextHookEx(NULL, code, wp, lp);
    }
    const CWPSTRUCT *c = (const CWPSTRUCT *)lp;
    if (c && c->message == g_track_msg) {
        g_h2_lp = c->lParam;
        if (g_track_msg == WM_NCCALCSIZE) {
            const RECT *r = (const RECT *)c->lParam;
            if (r && r->left == 1 && r->top == 2 && r->right == 100 && r->bottom == 200) g_hook_poison_ok = 1;
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT WINAPI cwp_hook1(int code, WPARAM wp, LPARAM lp)
{
    if (g_bad_next_lp) return CallNextHookEx(NULL, code, wp, (LPARAM)0x1000);
    const CWPSTRUCT *c = (const CWPSTRUCT *)lp;
    if (c && c->message == g_track_msg) {
        g_h1_lp = c->lParam;
        if (g_track_msg == WM_NCCALCSIZE && c->lParam) memset((void *)c->lParam, 0xCC, sizeof(RECT));
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT WINAPI cwpret_hook2(int code, WPARAM wp, LPARAM lp)
{
    const CWPRETSTRUCT *c = (const CWPRETSTRUCT *)lp;
    if (c && c->message == g_track_msg) {
        g_r2_lp = c->lParam;
        if (g_track_msg == WM_GETDLGCODE && c->lParam) {
            const MSG *mm = (const MSG *)c->lParam;
            if (mm->wParam == 0x11 && mm->lParam == 0x22) g_ret_clean_ok = 1;
        } else if (g_track_msg == CB_GETLBTEXT && c->lParam) {
            const unsigned char *b = (const unsigned char *)c->lParam;
            int zero = 1;
            for (int i = 0; i < 64; i++) if (b[i] != 0) zero = 0;
            g_ret_clean_ok = zero;
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT WINAPI cwpret_hook1(int code, WPARAM wp, LPARAM lp)
{
    const CWPRETSTRUCT *c = (const CWPRETSTRUCT *)lp;
    if (c && c->message == g_track_msg) g_r1_lp = c->lParam;
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT WINAPI hook_target_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DRAWITEM) { g_drawitem_called = 1; return 1; }
    if (m == WM_GETTEXT && wp == (WPARAM)0x80000001u) { g_huge_gettext_ok = 1; return 0; }
    if (m == WM_NCCALCSIZE && g_track_msg == WM_NCCALCSIZE) {
        g_wp_lp = lp;
        RECT *r = (RECT *)lp;
        if (r->left == 1 && r->top == 2) { r->left = 3; r->top = 4; r->right = 110; r->bottom = 220; }
        return 0;
    }
    if (m == WM_GETDLGCODE && g_track_msg == WM_GETDLGCODE) {
        g_wp_lp = lp;
        memset((void *)lp, 0xCC, sizeof(MSG));
        return 0;
    }
    if (m == CB_GETLBTEXTLEN) return 7;
    if (m == CB_GETLBTEXT && g_track_msg == CB_GETLBTEXT) {
        g_wp_lp = lp;
        if (wp == 0) {
            static const WCHAR s1[8] = L"abc\0defg";
            memcpy((void *)lp, s1, sizeof s1);
            return 7;
        }
        static const WCHAR s2[8] = L"abcdefgh";
        memcpy((void *)lp, s2, sizeof s2);
        return 9;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static DWORD WINAPI unhooked_drawitem_thread(LPVOID arg)
{
    (void)arg;
    HWND uw = CreateWindowExW(0, L"Wave1370HookTarget", L"u", WS_POPUP, 0, 0, 20, 20, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!uw) return 2;
    DRAWITEMSTRUCT udis;
    memset(&udis, 0, sizeof udis);
    udis.itemID = 7;
    LRESULT ur = SendMessageW(uw, WM_DRAWITEM, 0, (LPARAM)&udis);
    DestroyWindow(uw);
    return ur == 1 ? 0 : 1;
}

static void test_cwp_hooks(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = hook_target_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave1370HookTarget";
    CHECK(RegisterClassW(&wc));
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"h", WS_POPUP, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL);

    HHOOK h2 = SetWindowsHookExW(WH_CALLWNDPROC, cwp_hook2, NULL, GetCurrentThreadId());
    HHOOK h1 = SetWindowsHookExW(WH_CALLWNDPROC, cwp_hook1, NULL, GetCurrentThreadId());
    HHOOK r2 = SetWindowsHookExW(WH_CALLWNDPROCRET, cwpret_hook2, NULL, GetCurrentThreadId());
    HHOOK r1 = SetWindowsHookExW(WH_CALLWNDPROCRET, cwpret_hook1, NULL, GetCurrentThreadId());
    CHECK(h1 && h2 && r1 && r2);

    /* WM_NCCALCSIZE: per-hook isolation + writeback */
    RECT rc = { 1, 2, 100, 200 };
    g_track_msg = WM_NCCALCSIZE;
    g_h1_lp = g_h2_lp = g_wp_lp = g_r1_lp = g_r2_lp = 0;
    g_hook_poison_ok = 0;
    SendMessageW(hw, WM_NCCALCSIZE, 0, (LPARAM)&rc);
    CHECK(g_h1_lp != (LPARAM)&rc && g_h2_lp != g_h1_lp && g_wp_lp != (LPARAM)&rc);
    CHECK(g_hook_poison_ok == 1);
    CHECK(rc.left == 3 && rc.top == 4 && rc.right == 110 && rc.bottom == 220);

    /* WM_DRAWITEM rejected when hooked */
    DRAWITEMSTRUCT dis;
    memset(&dis, 0, sizeof dis);
    dis.itemID = 1;
    g_drawitem_called = 0;
    g_track_msg = WM_DRAWITEM;
    CHECK(SendMessageW(hw, WM_DRAWITEM, 0, (LPARAM)&dis) == 0);
    CHECK(g_drawitem_called == 0);

    /* WM_DRAWITEM on an UNHOOKED thread must NOT be dropped while main thread has WH_CALLWNDPROC */
    HANDLE uth = CreateThread(NULL, 0, unhooked_drawitem_thread, NULL, 0, NULL);
    CHECK(uth != NULL);
    if (uth) {
        CHECK(WaitForSingleObject(uth, 5000) == WAIT_OBJECT_0);
        DWORD urc = 99; GetExitCodeThread(uth, &urc);
        CHECK(urc == 0 && g_drawitem_called == 1);
        CloseHandle(uth);
    }

    /* Huge wParam WM_GETTEXT under WH_CALLWNDPROC (no 32-bit wrap / stack overflow) */
    WCHAR tiny[4] = {0};
    g_huge_gettext_ok = 0;
    g_track_msg = WM_GETTEXT;
    CHECK(SendMessageW(hw, WM_GETTEXT, (WPARAM)0x80000001u, (LPARAM)tiny) == 0);
    CHECK(g_huge_gettext_ok == 1);

    /* Bad CallNextHookEx lp (unreadable address) falls back cleanly without crashing */
    RECT rc_bad = { 1, 2, 10, 20 };
    g_bad_next_lp = 1; g_bad_next_seen = 0;
    g_track_msg = WM_NCCALCSIZE;
    SendMessageW(hw, WM_NCCALCSIZE, 0, (LPARAM)&rc_bad);
    g_bad_next_lp = 0;
    CHECK(g_bad_next_seen == 1);

    /* WM_GETDLGCODE (in-only): wndproc poison does not corrupt WH_CALLWNDPROCRET */
    MSG m_in;
    memset(&m_in, 0, sizeof m_in);
    m_in.wParam = 0x11; m_in.lParam = 0x22;
    g_track_msg = WM_GETDLGCODE;
    g_ret_clean_ok = 0;
    SendMessageW(hw, WM_GETDLGCODE, 0, (LPARAM)&m_in);
    CHECK(g_ret_clean_ok == 1);

    /* CB_GETLBTEXT: result clamped to copy_chars (4 for "abc\0", 8 for "abcdefgh") + zeroed ret buffer */
    WCHAR out[16];
    memset(out, 0x55, sizeof out);
    g_track_msg = CB_GETLBTEXT;
    g_ret_clean_ok = 0;
    CHECK(SendMessageW(hw, CB_GETLBTEXT, 0, (LPARAM)out) == 4);
    CHECK(!wcscmp(out, L"abc"));
    CHECK(g_ret_clean_ok == 1);
    CHECK(SendMessageW(hw, CB_GETLBTEXT, 1, (LPARAM)out) == 8);
    CHECK(memcmp(out, L"abcdefgh", 8 * sizeof(WCHAR)) == 0);

    UnhookWindowsHookEx(h1);
    UnhookWindowsHookEx(h2);
    UnhookWindowsHookEx(r1);
    UnhookWindowsHookEx(r2);

    /* Unhooked NtUserMessageCall CB_GETLBTEXT clamping */
    HMODULE w32u = GetModuleHandleA("win32u.dll");
    pNtUserMessageCall_t pNtMsg = w32u ? (pNtUserMessageCall_t)(void *)GetProcAddress(w32u, "NtUserMessageCall") : NULL;
    CHECK(pNtMsg != NULL);
    if (pNtMsg) {
        memset(out, 0x55, sizeof out);
        CHECK(pNtMsg(hw, CB_GETLBTEXT, 0, (LPARAM)out, 0, 0x02b1, FALSE) == 4);
        CHECK(!wcscmp(out, L"abc"));
    }

    DestroyWindow(hw);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ---- 6. user32:monitor (HMONITOR upper-32, QueryDisplayConfig, DPI scale, GetWindowRect/ClientRect/phys_map) ---- */
static void test_monitor_and_dpi(void)
{
    HMONITOR hm = MonitorFromPoint((POINT){0, 0}, MONITOR_DEFAULTTOPRIMARY);
    CHECK(hm != NULL);
#ifdef _WIN64
    HMONITOR hm_hi = (HMONITOR)((ULONG_PTR)hm | (0x12345678ULL << 32));
    MONITORINFO mi;
    memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi;
    CHECK(GetMonitorInfoW(hm_hi, &mi));
#endif

    /* QueryDisplayConfig(QDC_DATABASE_CURRENT) zeroes totalSize; QDC_VIRTUAL_MODE_AWARE emits DESKTOP_IMAGE */
    UINT32 np = 0, nm = 0;
    CHECK(GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS | QDC_VIRTUAL_MODE_AWARE, &np, &nm) == ERROR_SUCCESS);
    CHECK(np >= 1 && nm >= 3 * np);
    DISPLAYCONFIG_PATH_INFO *paths = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof(*paths));
    DISPLAYCONFIG_MODE_INFO *modes = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof(*modes));
    CHECK(paths && modes);
    if (paths && modes) {
        CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS | QDC_VIRTUAL_MODE_AWARE, &np, paths, &nm, modes, NULL) == ERROR_SUCCESS);
        int saw_desktop_img = 0;
        for (UINT32 i = 0; i < nm; i++) if (modes[i].infoType == DISPLAYCONFIG_MODE_INFO_TYPE_DESKTOP_IMAGE) saw_desktop_img = 1;
        CHECK(saw_desktop_img == 1);

        UINT32 np2 = np, nm2 = nm;
        DISPLAYCONFIG_TOPOLOGY_ID topo = DISPLAYCONFIG_TOPOLOGY_INTERNAL;
        CHECK(QueryDisplayConfig(QDC_DATABASE_CURRENT, &np2, paths, &nm2, modes, &topo) == ERROR_SUCCESS);
        int checked_tgt = 0;
        for (UINT32 i = 0; i < nm2; i++) {
            if (modes[i].infoType == DISPLAYCONFIG_MODE_INFO_TYPE_TARGET) {
                CHECK(modes[i].targetMode.targetVideoSignalInfo.totalSize.cx == 0);
                CHECK(modes[i].targetMode.targetVideoSignalInfo.totalSize.cy == 0);
                checked_tgt = 1;
            }
        }
        CHECK(checked_tgt == 1);

        /* GET/SET_SOURCE_DPI_SCALE (-3 / -4) + monitor_rect + GetWindowRect/GetClientRect + phys_map */
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER hdr; INT32 min_s, cur_s, max_s; } get_dpi;
        struct { DISPLAYCONFIG_DEVICE_INFO_HEADER hdr; INT32 rel_s; } set_dpi;
        memset(&get_dpi, 0, sizeof get_dpi);
        get_dpi.hdr.type = (DISPLAYCONFIG_DEVICE_INFO_TYPE)-3;
        get_dpi.hdr.size = sizeof get_dpi;
        get_dpi.hdr.adapterId = paths[0].sourceInfo.adapterId;
        get_dpi.hdr.id = paths[0].sourceInfo.id;
        CHECK(DisplayConfigGetDeviceInfo(&get_dpi.hdr) == ERROR_SUCCESS);
        CHECK(get_dpi.max_s >= 1);

        memset(&set_dpi, 0, sizeof set_dpi);
        set_dpi.hdr.type = (DISPLAYCONFIG_DEVICE_INFO_TYPE)-4;
        set_dpi.hdr.size = sizeof set_dpi;
        set_dpi.hdr.adapterId = paths[0].sourceInfo.adapterId;
        set_dpi.hdr.id = paths[0].sourceInfo.id;
        set_dpi.rel_s = 1; /* 125% = 120 DPI */
        CHECK(DisplayConfigSetDeviceInfo(&set_dpi.hdr) == ERROR_SUCCESS);

        HMODULE u32 = GetModuleHandleA("user32.dll");
        pSetThreadDpiAwarenessContext_t pSetThr = (pSetThreadDpiAwarenessContext_t)(void *)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
        pGetDpiForMonitorInternal_t pGetDpi = (pGetDpiForMonitorInternal_t)(void *)GetProcAddress(u32, "GetDpiForMonitorInternal");
        pLogicalToPhysicalPointForPerMonitorDPI_t pL2P = (pLogicalToPhysicalPointForPerMonitorDPI_t)(void *)GetProcAddress(u32, "LogicalToPhysicalPointForPerMonitorDPI");
        CHECK(pSetThr && pGetDpi && pL2P);

        if (pSetThr && pGetDpi && pL2P) {
            DPI_AWARENESS_CONTEXT old_ctx = pSetThr(DPI_AWARENESS_CONTEXT_UNAWARE);
            UINT dx = 0, dy = 0;
            CHECK(pGetDpi(hm, 1 /* MDT_ANGULAR_DPI */, &dx, &dy) && dx == 77 && dy == 77); /* MulDiv(96, 96, 120) = 77 */
            HWND w96 = CreateWindowExW(0, L"STATIC", L"u", WS_POPUP | WS_VISIBLE, 100, 100, 100, 100, NULL, NULL, NULL, NULL);
            CHECK(w96 != NULL);

            pSetThr(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE);
            RECT cr = {0}, wr = {0};
            CHECK(GetClientRect(w96, &cr) && cr.right == 125 && cr.bottom == 125);
            CHECK(GetWindowRect(w96, &wr) && wr.left == 125 && wr.top == 125 && wr.right == 250 && wr.bottom == 250);

            POINT pt = { 100, 100 };
            CHECK(!pL2P(w96, &pt) && pt.x == 100 && pt.y == 100);
            pt.x = 200; pt.y = 200;
            CHECK(pL2P(w96, &pt) && pt.x == 250 && pt.y == 250);

            DestroyWindow(w96);
            pSetThr(old_ctx);
        }

        /* Restore DPI step */
        set_dpi.rel_s = get_dpi.cur_s;
        CHECK(DisplayConfigSetDeviceInfo(&set_dpi.hdr) == ERROR_SUCCESS);
    }
    free(paths);
    free(modes);
}

/* ---- 7. user32:sysparams (SPI_GET/SETKEYBOARDCUES, BORDER, MINIMIZEDMETRICS, NONCLIENTMETRICS, ForDpi) ---- */
static void test_sysparams_metrics(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pGetSystemMetricsForDpi_t pGsmDpi = (pGetSystemMetricsForDpi_t)(void *)GetProcAddress(u32, "GetSystemMetricsForDpi");
    pSystemParametersInfoForDpi_t pSpiDpi = (pSystemParametersInfoForDpi_t)(void *)GetProcAddress(u32, "SystemParametersInfoForDpi");
    CHECK(pGsmDpi && pSpiDpi);

    /* Keyboard cues: default FALSE, round-trips */
    BOOL cues = 12345;
    CHECK(SystemParametersInfoW(SPI_GETKEYBOARDCUES, 0, &cues, 0) && cues == FALSE);
    CHECK(SystemParametersInfoW(SPI_SETKEYBOARDCUES, 0, (void *)1, 0));
    CHECK(SystemParametersInfoW(SPI_GETKEYBOARDCUES, 0, &cues, 0) && cues == TRUE);
    CHECK(SystemParametersInfoW(SPI_SETKEYBOARDCUES, 0, (void *)0, 0));
    CHECK(SystemParametersInfoW(SPI_GETKEYBOARDCUES, 0, &cues, 0) && cues == FALSE);

    /* Border: updates NCM.iBorderWidth and SM_CXFRAME/SM_CYFRAME, clamps 0 -> 1 */
    UINT orig_border = 1, cur_border = 0;
    CHECK(SystemParametersInfoW(SPI_GETBORDER, 0, &orig_border, 0));
    CHECK(SystemParametersInfoW(SPI_SETBORDER, 3, NULL, 0));
    CHECK(SystemParametersInfoW(SPI_GETBORDER, 0, &cur_border, 0) && cur_border == 3);
    CHECK(GetSystemMetrics(SM_CXFRAME) == 6 && GetSystemMetrics(SM_CYFRAME) == 6);
    CHECK(SystemParametersInfoW(SPI_SETBORDER, 0, NULL, 0));
    CHECK(SystemParametersInfoW(SPI_GETBORDER, 0, &cur_border, 0) && cur_border == 1);
    CHECK(SystemParametersInfoW(SPI_SETBORDER, orig_border, NULL, 0));

    /* Minimized metrics: live state, clamping, SM_* parity */
    MINIMIZEDMETRICS mm_orig = { sizeof(mm_orig) }, mm_new = { sizeof(mm_new) }, mm_cur = { sizeof(mm_cur) };
    CHECK(SystemParametersInfoW(SPI_GETMINIMIZEDMETRICS, sizeof(mm_orig), &mm_orig, 0));
    mm_new.iWidth = 180; mm_new.iHorzGap = 4; mm_new.iVertGap = 5; mm_new.iArrange = 5;
    CHECK(SystemParametersInfoW(SPI_SETMINIMIZEDMETRICS, sizeof(mm_new), &mm_new, 0));
    CHECK(SystemParametersInfoW(SPI_GETMINIMIZEDMETRICS, sizeof(mm_cur), &mm_cur, 0));
    CHECK(mm_cur.iWidth == 180 && mm_cur.iHorzGap == 4 && mm_cur.iVertGap == 5 && mm_cur.iArrange == 5);
    CHECK(GetSystemMetrics(SM_CXMINIMIZED) == 186);
    CHECK(GetSystemMetrics(SM_CXMINSPACING) == 190);
    CHECK(GetSystemMetrics(SM_ARRANGE) == 5);
    mm_new.iWidth = -1; mm_new.iHorzGap = -1; mm_new.iVertGap = -1; mm_new.iArrange = -1;
    CHECK(SystemParametersInfoW(SPI_SETMINIMIZEDMETRICS, sizeof(mm_new), &mm_new, 0));
    CHECK(SystemParametersInfoW(SPI_GETMINIMIZEDMETRICS, sizeof(mm_cur), &mm_cur, 0));
    CHECK(mm_cur.iWidth == 0 && mm_cur.iHorzGap == 0 && mm_cur.iVertGap == 0 && mm_cur.iArrange == 0xf);
    CHECK(SystemParametersInfoW(SPI_SETMINIMIZEDMETRICS, sizeof(mm_orig), &mm_orig, 0));

    /* NonClientMetrics: clamping + cooking + SM_CXVSCROLL/SM_CYHSCROLL parity */
    NONCLIENTMETRICSA ncm_orig, ncm_set, ncm_got;
    memset(&ncm_orig, 0, sizeof ncm_orig); ncm_orig.cbSize = sizeof(ncm_orig);
    CHECK(SystemParametersInfoA(SPI_GETNONCLIENTMETRICS, sizeof(ncm_orig), &ncm_orig, 0));
    ncm_set = ncm_orig;
    ncm_set.iScrollWidth = 0; ncm_set.iScrollHeight = 0; ncm_set.iCaptionHeight = 0;
    CHECK(SystemParametersInfoA(SPI_SETNONCLIENTMETRICS, 0, &ncm_set, 0));
    memset(&ncm_got, 0, sizeof ncm_got); ncm_got.cbSize = sizeof(ncm_got);
    CHECK(SystemParametersInfoA(SPI_GETNONCLIENTMETRICS, sizeof(ncm_got), &ncm_got, 0));
    CHECK(ncm_got.iScrollWidth == 8 && ncm_got.iScrollHeight == 8 && ncm_got.iCaptionHeight >= 10);
    CHECK(GetSystemMetrics(SM_CXVSCROLL) == 8 && GetSystemMetrics(SM_CYHSCROLL) == 8);
    CHECK(SystemParametersInfoA(SPI_SETNONCLIENTMETRICS, 0, &ncm_orig, 0));

    /* GetSystemMetricsForDpi: borders/dlgframe do NOT scale; SM_CXFRAME = MulDiv(iBorderWidth, d, 96) + 3 */
    if (pGsmDpi && pSpiDpi) {
        CHECK(pGsmDpi(SM_CXBORDER, 192) == 1 && pGsmDpi(SM_CYBORDER, 192) == 1);
        CHECK(pGsmDpi(SM_CXDLGFRAME, 192) == 3 && pGsmDpi(SM_CYDLGFRAME, 192) == 3);
        NONCLIENTMETRICSW ncm192;
        memset(&ncm192, 0, sizeof ncm192); ncm192.cbSize = sizeof(ncm192);
        CHECK(pSpiDpi(SPI_GETNONCLIENTMETRICS, sizeof(ncm192), &ncm192, 0, 192));
        CHECK(pGsmDpi(SM_CXFRAME, 192) == ncm192.iBorderWidth + 3);
        CHECK(pGsmDpi(SM_CXSIZE, 192) == ncm192.iCaptionWidth);
    }
}

/* ---- 8. comctl32 UI fixes (ListView, UpdateWindow subclass, ListBox/ComboBox/Button WM_CTLCOLOR) ---- */
static int g_ncpaint_cnt, g_erase_cnt, g_ctllb_cnt, g_ctledit_cnt, g_ctlbtn_cnt;

static LRESULT WINAPI nopaint_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) return 0; /* intentionally skip BeginPaint */
    if (m == WM_NCPAINT) g_ncpaint_cnt++;
    if (m == WM_ERASEBKGND) g_erase_cnt++;
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT WINAPI ctl_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CTLCOLORLISTBOX) { g_ctllb_cnt++; return (LRESULT)GetStockObject(WHITE_BRUSH); }
    if (m == WM_CTLCOLOREDIT) { g_ctledit_cnt++; return (LRESULT)GetStockObject(WHITE_BRUSH); }
    if (m == WM_CTLCOLORBTN) { g_ctlbtn_cnt++; return (LRESULT)GetStockObject(WHITE_BRUSH); }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_comctl32_ui(void)
{
    InitCommonControls();

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = ctl_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    wc.lpszClassName = L"Wave1370CtlParent";
    CHECK(RegisterClassW(&wc));
    HWND par = CreateWindowExW(0, wc.lpszClassName, L"p", WS_POPUP | WS_VISIBLE, 0, 0, 220, 220, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL);

    /* UpdateWindow still delivers pending WM_NCPAINT/WM_ERASEBKGND when WM_PAINT skips BeginPaint */
    WNDCLASSW sc;
    memset(&sc, 0, sizeof sc);
    sc.lpfnWndProc = nopaint_sub_proc;
    sc.hInstance = wc.hInstance;
    sc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    sc.lpszClassName = L"Wave1370NoPaint";
    CHECK(RegisterClassW(&sc));
    HWND np = CreateWindowExW(0, sc.lpszClassName, L"np", WS_CHILD | WS_VISIBLE | WS_BORDER, 0, 0, 60, 40, par, NULL, wc.hInstance, NULL);
    CHECK(np != NULL);
    g_ncpaint_cnt = g_erase_cnt = 0;
    RedrawWindow(np, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_UPDATENOW);
    CHECK(g_ncpaint_cnt >= 1 && g_erase_cnt >= 1);
    DestroyWindow(np);
    UnregisterClassW(sc.lpszClassName, wc.hInstance);

    /* ListView LVS_LIST LVM_GETCOUNTPERPAGE stability after LVM_INSERTITEM */
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_LIST | LVS_EDITLABELS, 0, 0, 150, 150, par, NULL, wc.hInstance, NULL);
    CHECK(lv != NULL);
    int cpp0 = (int)SendMessageW(lv, LVM_GETCOUNTPERPAGE, 0, 0);
    LVITEMW it;
    memset(&it, 0, sizeof it); it.mask = LVIF_TEXT; it.pszText = (LPWSTR)L"item0";
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0);
    int cpp1 = (int)SendMessageW(lv, LVM_GETCOUNTPERPAGE, 0, 0);
    CHECK(cpp0 > 0 && cpp1 == cpp0);
    SetFocus(lv);
    HWND ed = (HWND)SendMessageW(lv, LVM_EDITLABELW, 0, 0);
    CHECK(ed != NULL);
    RECT edr = {0};
    CHECK(GetWindowRect(ed, &edr) && (edr.right - edr.left) > 0 && (edr.bottom - edr.top) > 0);
    DestroyWindow(lv);

    /* ListBox sends WM_CTLCOLORLISTBOX on both WM_ERASEBKGND and WM_PAINT */
    HWND lb = CreateWindowExW(0, L"ListBox", L"", WS_CHILD | WS_VISIBLE, 0, 0, 80, 80, par, NULL, wc.hInstance, NULL);
    CHECK(lb != NULL);
    g_ctllb_cnt = 0;
    RedrawWindow(lb, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW);
    CHECK(g_ctllb_cnt >= 2);
    DestroyWindow(lb);

    /* ComboBox sends WM_CTLCOLOREDIT on paint */
    HWND cb = CreateWindowExW(0, L"ComboBox", L"", WS_CHILD | WS_VISIBLE, 0, 0, 100, 100, par, NULL, wc.hInstance, NULL);
    CHECK(cb != NULL);
    g_ctledit_cnt = 0;
    RedrawWindow(cb, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW);
    CHECK(g_ctledit_cnt >= 1);
    DestroyWindow(cb);

    /* BS_OWNERDRAW button sends WM_CTLCOLORBTN on WM_ERASEBKGND */
    HWND btn = CreateWindowExW(0, L"Button", L"od", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 0, 0, 60, 30, par, NULL, wc.hInstance, NULL);
    CHECK(btn != NULL);
    g_ctlbtn_cnt = 0;
    RedrawWindow(btn, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW | RDW_ERASENOW);
    CHECK(g_ctlbtn_cnt >= 1);
    DestroyWindow(btn);

    DestroyWindow(par);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--mdi-child")) return run_mdi_child(argv[2]);
    if (argc >= 2 && !strcmp(argv[1], "--dpi-proc")) return run_dpi_proc_child();

    test_pointer_clock_and_list();
    test_xproc_mdicreate_and_dpi_proc();
    test_cwp_hooks();
    test_monitor_and_dpi();
    test_sysparams_metrics();
    test_comctl32_ui();

    if (fails) {
        printf("WAVE_1370_CONF_USER32_UI FAIL (%d/%d failed)\n", fails, checks);
        return 1;
    }
    printf("WAVE_1370_CONF_USER32_UI OK (%d checks)\n", checks);
    return 0;
}
