/*
 * Wave BH 1439: user32 / UI / Session-0 Win11 26100 parity regressions.
 * Pins:
 *  1. FindWindowA(NULL, NULL) finds a window (Shell_TrayWnd) with none of the process's own (shell32:shlfileop:2304).
 *  2. A tracking tooltip (HWND_TOPMOST) does not raise its owner (SWP_NOOWNERZORDER).
 *  3. An MB_TOPMOST message box does not raise its owner (SWP_NOOWNERZORDER).
 *  4. HWND_TOPMOST on an owned popup keeps the owner's other owned popup above the owner (win.c:12224).
 *  5. Destroying a topmost owned popup ends its owner's promotion: a new window lands above the owner.
 *  6. A new hidden owned window lands below its promoted owner (Win11 "2t031").
 *  7. A service process: non-interactive window station (no WSF_VISIBLE, "Service-0x...$") and the one
 *     virtual "WinDisc" 1024x768 primary monitor (services:service:100,170-175).
 *  8. Mouse-in-pointer WM_POINTER* from SendInput: GetCurrentInputMessageSource is IMDT_MOUSE / IMO_INJECTED.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define SVC_NAME L"TitaniaBhSibsSvc"
static char g_marker[MAX_PATH];

static void pump_all(void)
{
    MSG m;
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageA(&m); }
}
/* a above b in z-order */
static BOOL above(HWND a, HWND b)
{
    for (HWND h = GetWindow(a, GW_HWNDNEXT); h; h = GetWindow(h, GW_HWNDNEXT)) if (h == b) return TRUE;
    return FALSE;
}
static HWND mk(const char *cls, DWORD ex, DWORD style, HWND owner)
{
    return CreateWindowExA(ex, cls, "bh", style, 20, 20, 120, 90, owner, NULL, GetModuleHandleA(NULL), NULL);
}

/* ---- 2. tooltip (both default-placed and TTN_SHOW owner-placed paths) ---- */
static int g_tt_owner_place;
static LRESULT CALLBACK tt_owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && g_tt_owner_place) {
        NMHDR *nm = (NMHDR *)lp;
        if (nm && nm->code == (UINT)TTN_SHOW) {
            SetWindowPos(nm->hwndFrom, NULL, 40, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
            return 1;
        }
    }
    return DefWindowProcA(h, m, wp, lp);
}
static void test_tooltip_owner(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_WIN95_CLASSES };
    InitCommonControlsEx(&icc);
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = tt_owner_proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "BhTtOwnerCls";
    RegisterClassA(&wc);
    for (int placed = 0; placed < 2; placed++) {
        g_tt_owner_place = placed;
        HWND o = mk("BhTtOwnerCls", 0, WS_POPUP | WS_VISIBLE, NULL);
        HWND x = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
        HWND tt = CreateWindowExA(WS_EX_TOPMOST, TOOLTIPS_CLASSA, NULL, WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
                                  0, 0, 0, 0, o, NULL, GetModuleHandleA(NULL), NULL);
        CHECK(o && x && tt, "tooltip windows (placed=%d)", placed);
        CHECK(above(x, o), "x above owner before (placed=%d)", placed);
        TTTOOLINFOA ti = { sizeof ti };
        ti.uFlags = TTF_TRACK | TTF_ABSOLUTE | TTF_IDISHWND;
        ti.hwnd = o; ti.uId = (UINT_PTR)o; ti.lpszText = (char *)"tip";
        CHECK(SendMessageA(tt, TTM_ADDTOOLA, 0, (LPARAM)&ti), "TTM_ADDTOOL (placed=%d)", placed);
        SendMessageA(tt, TTM_TRACKPOSITION, 0, MAKELPARAM(30, 30));
        SendMessageA(tt, TTM_TRACKACTIVATE, TRUE, (LPARAM)&ti);
        pump_all();
        CHECK(IsWindowVisible(tt), "tooltip shown (placed=%d)", placed);
        CHECK(above(tt, x), "tooltip above x (placed=%d)", placed);
        CHECK(above(x, o), "tooltip show must not raise its owner above x (placed=%d)", placed);
        DestroyWindow(tt); DestroyWindow(x); DestroyWindow(o);
    }
}

/* ---- 3. message box ---- */
static HWND g_mb_owner, g_mb_x;
static int g_mb_checked;
static void CALLBACK mb_timer(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    (void)h; (void)m; (void)t;
    HWND box = FindWindowA(NULL, "BhMsgBoxCap");
    if (!box) return;
    KillTimer(NULL, id);
    g_mb_checked = 1;
    CHECK(GetWindowLongA(box, GWL_EXSTYLE) & WS_EX_TOPMOST, "msgbox topmost");
    CHECK(above(g_mb_x, g_mb_owner), "MB_TOPMOST must not raise its owner above x");
    PostMessageA(box, WM_COMMAND, IDOK, 0);
}
static void test_msgbox_owner(void)
{
    g_mb_owner = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    g_mb_x = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    CHECK(above(g_mb_x, g_mb_owner), "x above owner before msgbox");
    SetTimer(NULL, 0, 50, mb_timer);
    MessageBoxA(g_mb_owner, "text", "BhMsgBoxCap", MB_OK | MB_TOPMOST);
    CHECK(g_mb_checked, "msgbox timer ran");
    DestroyWindow(g_mb_x); DestroyWindow(g_mb_owner);
}

/* ---- 4. sibling owned popup stays above the promoted owner ---- */
static void test_sibling_owned(void)
{
    HWND o = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    HWND p1 = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, o);
    HWND p2 = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, o);
    CHECK(o && p1 && p2, "sibling windows");
    CHECK(above(p2, p1) && above(p1, o), "initial p2 > p1 > owner");
    CHECK(SetWindowPos(p1, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "p1 topmost");
    CHECK(above(p1, p2), "topmost p1 above p2");
    CHECK(above(p2, o), "p2 must stay above its promoted owner");
    CHECK(!(GetWindowLongA(o, GWL_EXSTYLE) & WS_EX_TOPMOST), "owner not topmost");
    DestroyWindow(o);
}

/* ---- 5. promotion ends when the topmost owned popup is destroyed or demoted ---- */
static void test_promotion_cleared(void)
{
    /* 5a. destroy topmost owned popup */
    HWND o = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    HWND p = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, o);
    CHECK(SetWindowPos(p, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "p topmost");
    CHECK(DestroyWindow(p), "destroy p");
    HWND n = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    CHECK(n && above(n, o), "new window must land above the no longer promoted owner");
    HWND n2 = mk("BhCls", 0, WS_POPUP, NULL);
    CHECK(n2 && above(n2, o), "new hidden window must land above the no longer promoted owner");
    DestroyWindow(n2); DestroyWindow(n); DestroyWindow(o);

    /* 5b. demote topmost owned popup via HWND_NOTOPMOST */
    o = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    p = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, o);
    CHECK(SetWindowPos(p, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "p topmost (notopmost)");
    CHECK(SetWindowPos(p, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "p HWND_NOTOPMOST");
    n = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    CHECK(n && above(n, o), "new window must land above owner after HWND_NOTOPMOST");
    DestroyWindow(n); DestroyWindow(o);

    /* 5c. demote topmost owned popup via HWND_BOTTOM | SWP_NOOWNERZORDER */
    o = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    p = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, o);
    CHECK(SetWindowPos(p, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "p topmost (bottom)");
    CHECK(SetWindowPos(p, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER), "p HWND_BOTTOM");
    n = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    CHECK(n && above(n, o), "new window must land above owner after HWND_BOTTOM|SWP_NOOWNERZORDER");
    DestroyWindow(n); DestroyWindow(o);

    /* 5d. demote topmost owned popup via explicit non-topmost after */
    o = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    HWND b = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    p = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, o);
    CHECK(SetWindowPos(p, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "p topmost (after)");
    CHECK(SetWindowPos(p, b, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER), "p after non-topmost b");
    n = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    CHECK(n && above(n, o), "new window must land above owner after explicit non-topmost after");
    DestroyWindow(n); DestroyWindow(b); DestroyWindow(o);
}

/* ---- 6. new hidden owned window below its promoted owner ---- */
static void test_create_below_promoted(void)
{
    HWND o = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, NULL);
    HWND p = mk("BhCls", 0, WS_POPUP | WS_VISIBLE, o);
    CHECK(SetWindowPos(p, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "p topmost");
    CHECK(above(p, o), "topmost p above owner");
    HWND q = mk("BhCls", WS_EX_DLGMODALFRAME, WS_OVERLAPPED | WS_CAPTION, o);
    CHECK(q != NULL, "hidden owned window");
    CHECK(above(o, q), "hidden owned window must land below its promoted owner");
    DestroyWindow(o);
}

/* ---- 7. service process ---- */
static SERVICE_STATUS_HANDLE g_sh;
static HANDLE g_stop_ev;
static int g_mon_count, g_mon_ok;
static BOOL CALLBACK mon_proc(HMONITOR hm, HDC dc, LPRECT r, LPARAM lp)
{
    (void)dc; (void)lp;
    g_mon_count++;
    MONITORINFOEXA mi = { 0 }; mi.cbSize = sizeof mi;
    MONITORINFOEXW miw = { 0 }; miw.cbSize = sizeof miw;
    RECT wa = { 0 };
    BOOL wa_ok = SystemParametersInfoA(SPI_GETWORKAREA, 0, &wa, 0) &&
                 wa.left == 0 && wa.top == 0 && wa.right == 1024 && wa.bottom == 768;
    HWND w_on = CreateWindowExA(0, "STATIC", "", WS_POPUP, 100, 100, 100, 100, NULL, NULL, NULL, NULL);
    HWND w_off = CreateWindowExA(0, "STATIC", "", WS_POPUP, 1100, 100, 100, 100, NULL, NULL, NULL, NULL);
    BOOL mfw_ok = w_on && w_off &&
                  MonitorFromWindow(w_on, MONITOR_DEFAULTTONULL) == hm &&
                  MonitorFromWindow(w_off, MONITOR_DEFAULTTONULL) == NULL &&
                  MonitorFromWindow(w_off, MONITOR_DEFAULTTONEAREST) == hm;
    if (w_off) DestroyWindow(w_off);
    if (w_on) DestroyWindow(w_on);
    g_mon_ok = GetMonitorInfoA(hm, (MONITORINFO *)&mi) && GetMonitorInfoW(hm, (MONITORINFO *)&miw) &&
               r->left == 0 && r->top == 0 && r->right == 1024 && r->bottom == 768 &&
               mi.rcMonitor.right == 1024 && mi.rcMonitor.bottom == 768 && mi.rcWork.right == 1024 && mi.rcWork.bottom == 768 &&
               !strcmp(mi.szDevice, "WinDisc") && !wcscmp(miw.szDevice, L"WinDisc") && mi.dwFlags == MONITORINFOF_PRIMARY &&
               MonitorFromPoint((POINT){ 5000, 5000 }, MONITOR_DEFAULTTONEAREST) == hm &&
               MonitorFromPoint((POINT){ 100, 740 }, MONITOR_DEFAULTTONULL) == hm &&
               MonitorFromPoint((POINT){ 1100, 100 }, MONITOR_DEFAULTTONULL) == NULL &&
               GetSystemMetrics(SM_CXSCREEN) == 1024 && GetSystemMetrics(SM_CYSCREEN) == 768 &&
               GetSystemMetrics(SM_CMONITORS) == 1 && wa_ok && mfw_ok;
    return TRUE;
}
static DWORD WINAPI svc_handler(DWORD c, DWORD t, void *d, void *x)
{
    (void)t; (void)d; (void)x;
    if (c == SERVICE_CONTROL_STOP) {
        SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_STOP_PENDING, 0 };
        SetServiceStatus(g_sh, &st);
        SetEvent(g_stop_ev);
        return NO_ERROR;
    }
    return c == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}
static void WINAPI svc_main(DWORD argc, WCHAR **argv)
{
    (void)argc; (void)argv;
    g_sh = RegisterServiceCtrlHandlerExW(SVC_NAME, svc_handler, NULL);
    g_stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HWINSTA ws = GetProcessWindowStation();
    USEROBJECTFLAGS fl = { 0 };
    char name[128] = "";
    BOOL fok = GetUserObjectInformationA(ws, UOI_FLAGS, &fl, sizeof fl, NULL);
    BOOL nok = GetUserObjectInformationA(ws, UOI_NAME, name, sizeof name, NULL);
    EnumDisplayMonitors(NULL, NULL, mon_proc, 0);
    MONITORINFO mi = { sizeof mi };
    SetLastError(0xdeadbeef);
    BOOL bad = GetMonitorInfoA((HMONITOR)(ULONG_PTR)0xdead, &mi) || GetLastError() != ERROR_INVALID_MONITOR_HANDLE;
    FILE *f = fopen(g_marker, "w");
    if (f) {
        fprintf(f, "flags=%d visible=%lu name=%s monitors=%d monok=%d bad=%d\n", fok, fl.dwFlags & WSF_VISIBLE,
                nok ? name : "?", g_mon_count, g_mon_ok, bad);
        fclose(f);
    }
    SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP };
    SetServiceStatus(g_sh, &st);
    WaitForSingleObject(g_stop_ev, 10000);
    st.dwCurrentState = SERVICE_STOPPED;
    st.dwControlsAccepted = 0;
    SetServiceStatus(g_sh, &st);
}
static void test_service_winsta(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManager %lu", GetLastError());
    if (!scm) return;
    SC_HANDLE old = OpenServiceW(scm, SVC_NAME, SERVICE_ALL_ACCESS);
    if (old) { SERVICE_STATUS st; ControlService(old, SERVICE_CONTROL_STOP, &st); DeleteService(old); CloseServiceHandle(old); }
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" service", self);
    SC_HANDLE svc = CreateServiceW(scm, SVC_NAME, SVC_NAME, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                   SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL, "CreateService %lu", GetLastError());
    if (!svc) { CloseServiceHandle(scm); return; }
    DeleteFileA(g_marker);
    BOOL started = StartServiceW(svc, 0, NULL);
    CHECK(started, "StartService %lu", GetLastError());
    if (started) {
        SERVICE_STATUS st = { 0 };
        for (int i = 0; i < 100; i++) {
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) break;
            Sleep(50);
        }
        CHECK(st.dwCurrentState == SERVICE_RUNNING, "service running state=%lu", st.dwCurrentState);
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 100; i++) {
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(50);
        }
    }
    char line[256] = "";
    FILE *f = fopen(g_marker, "r");
    if (f) { if (!fgets(line, sizeof line, f)) line[0] = 0; fclose(f); }
    CHECK(strstr(line, "flags=1 visible=0 name=Service-0x") != NULL, "service winstation: '%s'", line);
    CHECK(strstr(line, "monitors=1 monok=1 bad=0") != NULL, "service WinDisc monitor: '%s'", line);
    CHECK(DeleteService(svc), "DeleteService %lu", GetLastError());
    CloseServiceHandle(svc); CloseServiceHandle(scm);
    DeleteFileA(g_marker);
}

/* ---- 8. mouse-in-pointer input source (last: EnableMouseInPointer cannot be undone) ---- */
typedef struct { int deviceType, originId; } ims_t;
static ims_t g_ptr_src;
static int g_ptr_msgs;
static LRESULT CALLBACK bh_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m >= 0x0245 /* WM_POINTERUPDATE */ && m <= 0x0247 /* WM_POINTERUP */ && !g_ptr_msgs++) {
        BOOL (WINAPI *get)(ims_t *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "GetCurrentInputMessageSource");
        if (get) get(&g_ptr_src);
    }
    return DefWindowProcA(h, m, wp, lp);
}
static void test_pointer_source(void)
{
    BOOL (WINAPI *mip)(BOOL) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "EnableMouseInPointer");
    CHECK(mip && mip(TRUE), "EnableMouseInPointer");
    HWND w = mk("BhCls", WS_EX_TOPMOST, WS_POPUP | WS_VISIBLE, NULL);
    SetWindowPos(w, HWND_TOPMOST, 10, 10, 100, 100, SWP_NOACTIVATE);
    pump_all();
    INPUT in = { 0 };
    in.type = INPUT_MOUSE;
    in.mi.dx = (60 * 65535) / GetSystemMetrics(SM_CXSCREEN);
    in.mi.dy = (60 * 65535) / GetSystemMetrics(SM_CYSCREEN);
    in.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
    CHECK(SendInput(1, &in, sizeof in) == 1, "SendInput");
    for (int i = 0; i < 50 && !g_ptr_msgs; i++) { pump_all(); Sleep(10); }
    CHECK(g_ptr_msgs > 0, "WM_POINTER* delivered");
    CHECK(g_ptr_src.deviceType == 2 /* IMDT_MOUSE */ && g_ptr_src.originId == 2 /* IMO_INJECTED */,
          "WM_POINTER* source dev=%d origin=%d (want 2/2)", g_ptr_src.deviceType, g_ptr_src.originId);
    DestroyWindow(w);
}

int main(int argc, char **argv)
{
    GetTempPathA(MAX_PATH, g_marker); strcat(g_marker, "titania-bh-sibs-svc.txt");
    if (argc > 1 && !strcmp(argv[1], "service")) {
        SERVICE_TABLE_ENTRYW table[] = { { (WCHAR *)SVC_NAME, svc_main }, { NULL, NULL } };
        return StartServiceCtrlDispatcherW(table) ? 0 : 1;
    }
    CHECK(FindWindowA(NULL, NULL) != NULL, "FindWindowA(NULL, NULL) found no window");
    CHECK(FindWindowW(NULL, NULL) != NULL, "FindWindowW(NULL, NULL) found no window");
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = bh_proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "BhCls";
    RegisterClassA(&wc);
    test_tooltip_owner();
    test_msgbox_owner();
    test_sibling_owned();
    test_promotion_cleared();
    test_create_below_promoted();
    test_service_winsta();
    test_pointer_source();
    if (!g_fails) printf("TEST_WAVE_BH_U32_SIBS_1439 OK\n");
    return g_fails != 0;
}
