/* Wave 1416: Win11 10.0.26100 Wine conformance burn-down Pass 2 (user32 + dinput).
 * Headless, dual-arch (x86_64 & i386). */
#define _WIN32_WINNT 0x0A00
#define DIRECTINPUT_VERSION 0x0800
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <dinput.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }

/* 1. DirectInput8 vs DI7 scancode=0 (keybd_event(vk, 0, ...)) */
static void test_dinput_scancode0(void)
{
    typedef HRESULT (WINAPI *di8c_t)(HINSTANCE, DWORD, REFIID, void **, LPUNKNOWN);
    typedef HRESULT (WINAPI *dicw_t)(HINSTANCE, DWORD, LPDIRECTINPUTW *, LPUNKNOWN);
    HMODULE m8 = LoadLibraryA("dinput8.dll");
    CHECK(m8 != NULL);
    di8c_t pDi8 = m8 ? (di8c_t)GetProcAddress(m8, "DirectInput8Create") : NULL;
    CHECK(pDi8 != NULL);
    if (!pDi8) return;

    IDirectInput8W *di8 = NULL;
    IDirectInputDevice8W *kbd8 = NULL;
    HRESULT hr = pDi8(GetModuleHandleW(NULL), 0x0800, &IID_IDirectInput8W, (void **)&di8, NULL);
    CHECK(hr == DI_OK && di8 != NULL);
    if (hr != DI_OK) return;

    hr = IDirectInput8_CreateDevice(di8, &GUID_SysKeyboard, &kbd8, NULL);
    CHECK(hr == DI_OK && kbd8 != NULL);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL);

    /* Case A: c_dfDIKeyboard with buffer — scancode=0 updates kbdata[0], buffers 0 elements, signals notify */
    DIPROPDWORD dp = { { sizeof(DIPROPDWORD), sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 16 };
    CHECK(IDirectInputDevice8_SetDataFormat(kbd8, &c_dfDIKeyboard) == DI_OK);
    CHECK(IDirectInputDevice8_SetCooperativeLevel(kbd8, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK);
    CHECK(IDirectInputDevice8_SetProperty(kbd8, DIPROP_BUFFERSIZE, &dp.diph) == DI_OK);
    CHECK(IDirectInputDevice8_SetEventNotification(kbd8, ev) == DI_OK);
    CHECK(IDirectInputDevice8_Acquire(kbd8) == DI_OK);

    ResetEvent(ev);
    keybd_event(VK_SPACE, 0, 0, 0);
    pump();
    CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0);
    DIDEVICEOBJECTDATA od[8];
    DWORD cnt = 8;
    CHECK(IDirectInputDevice8_GetDeviceData(kbd8, sizeof(DIDEVICEOBJECTDATA), od, &cnt, 0) == DI_OK);
    CHECK(cnt == 0);
    BYTE kb[256] = { 0 };
    CHECK(IDirectInputDevice8_GetDeviceState(kbd8, sizeof(kb), kb) == DI_OK);
    CHECK((kb[0] & 0x80) != 0);

    keybd_event(VK_SPACE, 0, KEYEVENTF_KEYUP, 0);
    pump();
    cnt = 8;
    CHECK(IDirectInputDevice8_GetDeviceData(kbd8, sizeof(DIDEVICEOBJECTDATA), od, &cnt, 0) == DI_OK);
    CHECK(cnt == 0);
    CHECK(IDirectInputDevice8_GetDeviceState(kbd8, sizeof(kb), kb) == DI_OK);
    CHECK(kb[0] == 0);
    CHECK(IDirectInputDevice8_Unacquire(kbd8) == DI_OK);

    /* Case B: custom format mapping DIK_Q at offset 0 — DI8 ignores VK when scancode=0 (key_state[0]==0) */
    DIOBJECTDATAFORMAT odf[] = {
        { &GUID_Key, 0, DIDFT_MAKEINSTANCE(DIK_Q) | DIDFT_BUTTON, 0 },
    };
    DIDATAFORMAT df = { sizeof(DIDATAFORMAT), sizeof(DIOBJECTDATAFORMAT), DIDF_RELAXIS, 4, 1, odf };
    CHECK(IDirectInputDevice8_SetDataFormat(kbd8, &df) == DI_OK);
    CHECK(IDirectInputDevice8_Acquire(kbd8) == DI_OK);
    ResetEvent(ev);
    keybd_event('Q', 0, 0, 0);
    pump();
    CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0);
    LONG ks = 0x55;
    CHECK(IDirectInputDevice8_GetDeviceState(kbd8, sizeof(ks), &ks) == DI_OK);
    CHECK(ks == 0);
    keybd_event('Q', 0, KEYEVENTF_KEYUP, 0);
    pump();
    CHECK(IDirectInputDevice8_Unacquire(kbd8) == DI_OK);
    IDirectInputDevice8_Release(kbd8);
    IDirectInput8_Release(di8);

    /* Case C: DI7 (0x700) falls back to VK when scancode=0 (ks == 0x80) */
    HMODULE m7 = LoadLibraryA("dinput.dll");
    dicw_t pDi7 = m7 ? (dicw_t)GetProcAddress(m7, "DirectInputCreateW") : NULL;
    if (pDi7) {
        LPDIRECTINPUTW di7 = NULL;
        LPDIRECTINPUTDEVICEW kbd7 = NULL;
        if (pDi7(GetModuleHandleW(NULL), 0x0700, &di7, NULL) == DI_OK && di7) {
            if (IDirectInput_CreateDevice(di7, &GUID_SysKeyboard, &kbd7, NULL) == DI_OK && kbd7) {
                CHECK(IDirectInputDevice_SetDataFormat(kbd7, &df) == DI_OK);
                CHECK(IDirectInputDevice_SetCooperativeLevel(kbd7, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK);
                CHECK(IDirectInputDevice_SetEventNotification(kbd7, ev) == DI_OK);
                CHECK(IDirectInputDevice_Acquire(kbd7) == DI_OK);
                ResetEvent(ev);
                keybd_event('Q', 0, 0, 0);
                pump();
                CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0);
                ks = 0;
                CHECK(IDirectInputDevice_GetDeviceState(kbd7, sizeof(ks), &ks) == DI_OK);
                CHECK(ks == 0x80);
                keybd_event('Q', 0, KEYEVENTF_KEYUP, 0);
                pump();
                IDirectInputDevice_Unacquire(kbd7);
                IDirectInputDevice_Release(kbd7);
            }
            IDirectInput_Release(di7);
        }
    }
    CloseHandle(ev);
}

/* 2. sysparams: SM_CXEDGE/SM_CYEDGE unscaled for DPI, raw ScrollWidth in reg, SPI_{GET,SET}DESKWALLPAPER */
static void test_sysparams(void)
{
    typedef int (WINAPI *gsm_dpi_t)(int, UINT);
    gsm_dpi_t pGsmDpi = (gsm_dpi_t)GetProcAddress(GetModuleHandleA("user32.dll"), "GetSystemMetricsForDpi");
    CHECK(pGsmDpi != NULL);
    if (pGsmDpi) {
        CHECK(pGsmDpi(SM_CXEDGE, 192) == GetSystemMetrics(SM_CXEDGE));
        CHECK(pGsmDpi(SM_CYEDGE, 192) == GetSystemMetrics(SM_CYEDGE));
    }

    NONCLIENTMETRICSW orig = { sizeof(orig) }, mod = { sizeof(mod) }, cur = { sizeof(cur) };
    CHECK(SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(orig), &orig, 0));
    mod = orig;
    mod.iScrollWidth = 0;
    CHECK(SystemParametersInfoW(SPI_SETNONCLIENTMETRICS, 0, &mod, SPIF_UPDATEINIFILE));
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\Desktop\\WindowMetrics", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        WCHAR buf[32] = { 0 };
        DWORD cb = sizeof(buf), ty = 0;
        CHECK(RegQueryValueExW(hk, L"ScrollWidth", NULL, &ty, (BYTE *)buf, &cb) == ERROR_SUCCESS);
        CHECK(wcscmp(buf, L"0") == 0);
        RegCloseKey(hk);
    }
    CHECK(SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(cur), &cur, 0));
    CHECK(cur.iScrollWidth == 8);
    CHECK(SystemParametersInfoW(SPI_SETNONCLIENTMETRICS, sizeof(orig), &orig, SPIF_UPDATEINIFILE));

    char old_wp[260] = { 0 }, got_wp[260] = { 0 };
    CHECK(SystemParametersInfoA(SPI_GETDESKWALLPAPER, sizeof(old_wp), old_wp, 0));
    CHECK(SystemParametersInfoA(SPI_SETDESKWALLPAPER, 0, (void *)"C:\\w1416.bmp", SPIF_UPDATEINIFILE));
    CHECK(SystemParametersInfoA(SPI_GETDESKWALLPAPER, sizeof(got_wp), got_wp, 0));
    CHECK(strcmp(got_wp, "C:\\w1416.bmp") == 0);
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Control Panel\\Desktop", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        char buf[260] = { 0 };
        DWORD cb = sizeof(buf), ty = 0;
        CHECK(RegQueryValueExA(hk, "Wallpaper", NULL, &ty, (BYTE *)buf, &cb) == ERROR_SUCCESS);
        CHECK(strcmp(buf, "C:\\w1416.bmp") == 0);
        RegCloseKey(hk);
    }
    CHECK(SystemParametersInfoA(SPI_SETDESKWALLPAPER, 0, old_wp, SPIF_UPDATEINIFILE));
}

/* 3. input: MAPVK_VSC_TO_VK_EX 0xE046, GetCurrentInputMessageSource, ClipCursor, GetMouseMovePointsEx, HTTRANSPARENT/layered, MouseInPointer */
typedef BOOL (WINAPI *gcims_t)(INPUT_MESSAGE_SOURCE *);
static gcims_t pGcims;
static INPUT_MESSAGE_SOURCE g_src_hook_kbd, g_src_hook_get, g_src_wnd_key, g_src_wnd_user, g_src_wnd_mm;
static int g_ll_zero_move_hits;

static LRESULT CALLBACK src_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    INPUT_MESSAGE_SOURCE s = { 99, 99 };
    if (pGcims) pGcims(&s);
    if (m == WM_KEYDOWN) {
        g_src_wnd_key = s;
        SendMessageW(h, WM_USER, 0, 0);
    } else if (m == WM_USER) {
        g_src_wnd_user = s;
    } else if (m == WM_MOUSEMOVE) {
        g_src_wnd_mm = s;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static LRESULT CALLBACK kbd_src_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && pGcims) pGcims(&g_src_hook_kbd);
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK get_src_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && pGcims) {
        MSG *m = (MSG *)lp;
        if (m->message == WM_KEYDOWN) pGcims(&g_src_hook_get);
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK ll_zero_move_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0 && wp == WM_MOUSEMOVE) g_ll_zero_move_hits++;
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK httrans_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCHITTEST) return HTTRANSPARENT;
    return DefWindowProcW(h, m, wp, lp);
}
static int g_click_hits;
static LRESULT CALLBACK click_target_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_LBUTTONDOWN) g_click_hits++;
    return DefWindowProcW(h, m, wp, lp);
}
static DWORD WINAPI clip_other_thread(void *arg)
{
    (void)arg;
    HWND w = CreateWindowW(L"static", L"", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    SetForegroundWindow(w);
    DestroyWindow(w);
    return 0;
}

static void test_input(void)
{
    /* MAPVK_VSC_TO_VK_EX 0xE046 -> VK_CANCEL */
    CHECK(MapVirtualKeyExW(0xE046, MAPVK_VSC_TO_VK_EX, NULL) == VK_CANCEL);

    /* GetCurrentInputMessageSource across SendMessage, SendInput, WH_KEYBOARD, WH_GETMESSAGE, SetCursorPos */
    pGcims = (gcims_t)GetProcAddress(GetModuleHandleA("user32.dll"), "GetCurrentInputMessageSource");
    CHECK(pGcims != NULL);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = src_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1416SrcCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"W1416SrcCls", L"", WS_POPUP | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL);
    SetForegroundWindow(hw);
    SetFocus(hw);
    pump();

    HHOOK hk1 = SetWindowsHookExW(WH_KEYBOARD, kbd_src_hook, NULL, GetCurrentThreadId());
    HHOOK hk2 = SetWindowsHookExW(WH_GETMESSAGE, get_src_hook, NULL, GetCurrentThreadId());
    INPUT in[2];
    memset(in, 0, sizeof(in));
    in[0].type = INPUT_KEYBOARD; in[0].ki.wVk = 'A'; in[0].ki.wScan = 0x1E;
    in[1] = in[0]; in[1].ki.dwFlags = KEYEVENTF_KEYUP;
    SendInput(2, in, sizeof(INPUT));
    pump();
    CHECK(g_src_hook_kbd.deviceType == IMDT_KEYBOARD && g_src_hook_kbd.originId == IMO_INJECTED);
    CHECK(g_src_hook_get.deviceType == IMDT_KEYBOARD && g_src_hook_get.originId == IMO_INJECTED);
    CHECK(g_src_wnd_key.deviceType == IMDT_KEYBOARD && g_src_wnd_key.originId == IMO_INJECTED);
    CHECK(g_src_wnd_user.deviceType == IMDT_UNAVAILABLE && g_src_wnd_user.originId == IMO_UNAVAILABLE);
    UnhookWindowsHookEx(hk1);
    UnhookWindowsHookEx(hk2);

    SetCursorPos(5, 5);
    pump();
    SetCursorPos(50, 50);
    pump();
    CHECK(g_src_wnd_mm.deviceType == IMDT_UNAVAILABLE && g_src_wnd_mm.originId == IMO_SYSTEM);
    DestroyWindow(hw);
    UnregisterClassW(L"W1416SrcCls", wc.hInstance);

    /* mouse_event(MOUSEEVENTF_MOVE, 0, 0) does not invoke WH_MOUSE_LL */
    g_ll_zero_move_hits = 0;
    HHOOK hm = SetWindowsHookExW(WH_MOUSE_LL, ll_zero_move_hook, GetModuleHandleW(NULL), 0);
    mouse_event(MOUSEEVENTF_MOVE, 0, 0, 0, 0);
    pump();
    CHECK(g_ll_zero_move_hits == 0);
    UnhookWindowsHookEx(hm);

    /* ClipCursor inverted rect succeeds on Win11 26100 without altering LastError (sweep121_win26100_{x64,x86}.tsv S121-OSS-32); cross-thread SetForegroundWindow resets clip */
    RECT inv = { 100, 100, 50, 50 };
    SetLastError(0xdeadbeef);
    CHECK(ClipCursor(&inv) && GetLastError() == 0xdeadbeef);
    RECT cr = { 20, 20, 40, 40 }, got = { 0 };
    CHECK(ClipCursor(&cr));
    CHECK(GetClipCursor(&got) && EqualRect(&got, &cr));
    HANDLE th = CreateThread(NULL, 0, clip_other_thread, NULL, 0, NULL);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CHECK(GetClipCursor(&got) && !EqualRect(&got, &cr));
    ClipCursor(NULL);

    /* GetMouseMovePointsEx returns 64 entries and rejects non-interactive window station */
    POINT cp = { 0 };
    GetCursorPos(&cp);
    MOUSEMOVEPOINT mmi = { cp.x, cp.y, 0, 0 }, mmo[64];
    int nmp = GetMouseMovePointsEx(sizeof(MOUSEMOVEPOINT), &mmi, mmo, 64, GMMP_USE_DISPLAY_POINTS);
    CHECK(nmp == 64);
    HWINSTA ws0 = GetProcessWindowStation();
    HDESK d0 = GetThreadDesktop(GetCurrentThreadId());
    HWINSTA ws1 = CreateWindowStationA("w1416_noninter", 0, WINSTA_ALL_ACCESS, NULL);
    if (ws1) {
        CHECK(SetProcessWindowStation(ws1));
        SetLastError(0xdeadbeef);
        CHECK(GetMouseMovePointsEx(sizeof(MOUSEMOVEPOINT), &mmi, mmo, 64, GMMP_USE_DISPLAY_POINTS) == -1);
        CHECK(GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(SetProcessWindowStation(ws0));
        SetThreadDesktop(d0);
        CloseWindowStation(ws1);
    }

    /* Top-level HTTRANSPARENT and LWA_ALPHA==0 click-through */
    WNDCLASSW wc2 = { 0 };
    wc2.lpfnWndProc = click_target_proc;
    wc2.hInstance = GetModuleHandleW(NULL);
    wc2.lpszClassName = L"W1416ClickTgt";
    RegisterClassW(&wc2);
    HWND base = CreateWindowExW(0, L"W1416ClickTgt", L"", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, wc2.hInstance, NULL);
    HWND over = CreateWindowExW(0, L"static", L"", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, wc2.hInstance, NULL);
    SetWindowLongPtrW(over, GWLP_WNDPROC, (LONG_PTR)httrans_proc);
    SetCursorPos(50, 50);
    pump();
    g_click_hits = 0;
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    pump();
    CHECK(g_click_hits == 1);
    DestroyWindow(over);

    over = CreateWindowExW(WS_EX_LAYERED, L"static", L"", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, wc2.hInstance, NULL);
    SetLayeredWindowAttributes(over, 0, 0, LWA_ALPHA);
    g_click_hits = 0;
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    pump();
    CHECK(g_click_hits == 1);
    DestroyWindow(over);
    DestroyWindow(base);
    UnregisterClassW(L"W1416ClickTgt", wc2.hInstance);

    /* EnableMouseInPointer + GetPointerInfo */
    typedef BOOL (WINAPI *emip_t)(BOOL);
    typedef BOOL (WINAPI *gpi_t)(UINT32, POINTER_INFO *);
    typedef BOOL (WINAPI *gpih_t)(UINT32, UINT32 *, POINTER_INFO *);
    HMODULE u32 = GetModuleHandleA("user32.dll");
    emip_t pEmip = (emip_t)GetProcAddress(u32, "EnableMouseInPointer");
    gpi_t pGpi = (gpi_t)GetProcAddress(u32, "GetPointerInfo");
    gpih_t pGpih = (gpih_t)GetProcAddress(u32, "GetPointerInfoHistory");
    if (pEmip && pGpi && pGpih) {
        CHECK(pEmip(TRUE));
        SetLastError(0);
        CHECK(!pGpi(1, (POINTER_INFO *)(uintptr_t)0xdeadbeef));
        CHECK(GetLastError() == ERROR_NOACCESS);
        HWND pw = CreateWindowExW(0, L"static", L"", WS_POPUP | WS_VISIBLE, 0, 0, 120, 120, NULL, NULL, NULL, NULL);
        SetCursorPos(60, 60);
        pump();
        mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
        mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
        pump();
        POINTER_INFO pi = { 0 };
        CHECK(pGpi(1, &pi));
        CHECK(pi.pointerFlags == (0x40000u | POINTER_MESSAGE_FLAG_INRANGE));
        CHECK(pi.ButtonChangeType == POINTER_CHANGE_FIRSTBUTTON_UP);
        UINT32 ec = 4;
        POINTER_INFO hist[4];
        CHECK(pGpih(1, &ec, hist) && ec == 1);
        DestroyWindow(pw);
    }
}

/* 4. win & msg: WM_NCDESTROY, IsChild, SetParent cycles, DeferWindowPos, thick child MMI,
 *    PeekMessage timer order, SetWinEventHook bad tid, GetSystemMenu, TrackMouseEvent, GetUpdateRect */
static int g_ncd_swp_ok, g_ncd_sp_ok, g_ncd_cw_ok, g_ncd_mw_ok;
static LRESULT CALLBACK ncd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCDESTROY) {
        SetLastError(0);
        g_ncd_swp_ok = (!SetWindowPos(h, HWND_TOPMOST, 0, 0, 50, 50, SWP_NOMOVE | SWP_NOSIZE) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        g_ncd_sp_ok = (!SetParent(h, GetDesktopWindow()) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        g_ncd_cw_ok = (!CreateWindowExW(0, L"static", L"", WS_CHILD, 0, 0, 10, 10, h, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        RECT r = { 0 };
        g_ncd_mw_ok = (MoveWindow(h, 11, 12, 20, 30, FALSE) && GetWindowRect(h, &r) && r.left == 11 && r.top == 12 && r.right == 31 && r.bottom == 42);
    }
    return DefWindowProcW(h, m, wp, lp);
}
static POINT g_thick_min, g_thick_maxpos;
static LRESULT CALLBACK thick_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETMINMAXINFO) {
        MINMAXINFO *mmi = (MINMAXINFO *)lp;
        g_thick_min = mmi->ptMinTrackSize;
        g_thick_maxpos = mmi->ptMaxPosition;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static int g_ncpaint_seen;
static LRESULT CALLBACK ncpaint_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCPAINT) g_ncpaint_seen++;
    return DefWindowProcW(h, m, wp, lp);
}
static void CALLBACK dummy_wev(HWINEVENTHOOK h, DWORD e, HWND w, LONG o, LONG c, DWORD t, DWORD tm)
{
    (void)h; (void)e; (void)w; (void)o; (void)c; (void)t; (void)tm;
}
static DWORD WINAPI tme_other_thread(void *arg)
{
    TRACKMOUSEEVENT *out = (TRACKMOUSEEVENT *)arg;
    out->cbSize = sizeof(*out);
    out->dwFlags = TME_QUERY;
    out->hwndTrack = (HWND)(uintptr_t)0xdead;
    out->dwHoverTime = 999;
    TrackMouseEvent(out);
    return 0;
}

static void test_win_and_msg(void)
{
    /* WM_NCDESTROY rejects SetWindowPos/SetParent/CreateWindowEx, allows MoveWindow */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = ncd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1416NcdCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"W1416NcdCls", L"", WS_POPUP, 10, 20, 100, 100, NULL, NULL, wc.hInstance, NULL);
    DestroyWindow(hw);
    CHECK(g_ncd_swp_ok && g_ncd_sp_ok && g_ncd_cw_ok && g_ncd_mw_ok);
    UnregisterClassW(L"W1416NcdCls", wc.hInstance);

    /* IsChild requires WS_CHILD along chain; SetParent rejects owner cycles */
    HWND p = CreateWindowExW(0, L"static", L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND owned = CreateWindowExW(0, L"static", L"", WS_POPUP, 0, 0, 50, 50, p, NULL, NULL, NULL);
    CHECK(!SetParent(p, owned));
    HWND pop = CreateWindowExW(0, L"static", L"", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK(SetParent(pop, p) != NULL);
    CHECK(!IsChild(p, pop));
    SetWindowLongW(pop, GWL_STYLE, WS_CHILD);
    CHECK(IsChild(p, pop));
    DestroyWindow(owned);
    DestroyWindow(p);

    /* DeferWindowPos bad hwnd keeps hdwp valid */
    HDWP dwp = BeginDeferWindowPos(2);
    CHECK(dwp != NULL);
    SetLastError(0);
    CHECK(DeferWindowPos(dwp, GetDesktopWindow(), NULL, 0, 0, 10, 10, 0) == NULL && GetLastError() == 0);
    CHECK(EndDeferWindowPos(dwp));

    /* Thick child WS_CHILD|WS_THICKFRAME gets 8x8 minTrack and (-4,-4) maxPosition */
    WNDCLASSW wct = { 0 };
    wct.lpfnWndProc = thick_child_proc;
    wct.hInstance = GetModuleHandleW(NULL);
    wct.lpszClassName = L"W1416ThickChild";
    RegisterClassW(&wct);
    HWND par = CreateWindowExW(0, L"static", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, wct.hInstance, NULL);
    HWND ch = CreateWindowExW(0, L"W1416ThickChild", L"", WS_CHILD | WS_VISIBLE | WS_THICKFRAME, 0, 0, 50, 50, par, NULL, wct.hInstance, NULL);
    SetWindowPos(ch, NULL, 0, 0, 4, 4, SWP_NOZORDER | SWP_NOACTIVATE);
    CHECK(g_thick_min.x == 8 && g_thick_min.y == 8);
    CHECK(g_thick_maxpos.x == -4 && g_thick_maxpos.y == -4);
    /* Minimizing focused child yields focus to parent */
    SetForegroundWindow(par);
    SetFocus(ch);
    CHECK(GetFocus() == ch);
    ShowWindow(ch, SW_MINIMIZE);
    CHECK(GetFocus() == par);
    ShowWindow(par, SW_SHOWMINIMIZED);
    CHECK(GetFocus() == NULL);
    DestroyWindow(par);
    UnregisterClassW(L"W1416ThickChild", wct.hInstance);

    /* PeekMessage(PM_NOREMOVE) timer priority ahead of later PostMessage(WM_USER) */
    HWND tw = CreateWindowExW(0, L"static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    SetTimer(tw, 7, 15, NULL);
    MSG msg;
    while (!PeekMessageW(&msg, tw, WM_TIMER, WM_TIMER, PM_NOREMOVE)) Sleep(5);
    CHECK(msg.message == WM_TIMER);
    PostMessageW(tw, WM_USER, 0, 0);
    CHECK(GetMessageW(&msg, tw, 0, 0) && msg.message == WM_TIMER);
    CHECK(GetMessageW(&msg, tw, 0, 0) && msg.message == WM_USER);
    KillTimer(tw, 7);
    DestroyWindow(tw);

    /* SetWinEventHook rejects bogus thread ID with ERROR_INVALID_THREAD_ID */
    SetLastError(0);
    CHECK(SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, dummy_wev, 0, 0xdeadbeef, WINEVENT_OUTOFCONTEXT) == NULL);
    CHECK(GetLastError() == ERROR_INVALID_THREAD_ID);

    /* GetSystemMenu: NULL without WS_SYSMENU, omits SC_CLOSE with CS_NOCLOSE */
    WNDCLASSW wnc = { 0 };
    wnc.style = CS_NOCLOSE;
    wnc.lpfnWndProc = DefWindowProcW;
    wnc.hInstance = GetModuleHandleW(NULL);
    wnc.lpszClassName = L"W1416NoClose";
    RegisterClassW(&wnc);
    HWND wn = CreateWindowExW(0, L"W1416NoClose", L"", WS_OVERLAPPEDWINDOW & ~WS_SYSMENU, 0, 0, 50, 50, NULL, NULL, wnc.hInstance, NULL);
    CHECK(GetSystemMenu(wn, FALSE) == NULL);
    DestroyWindow(wn);
    wn = CreateWindowExW(0, L"W1416NoClose", L"", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, wnc.hInstance, NULL);
    HMENU sm = GetSystemMenu(wn, FALSE);
    CHECK(sm != NULL && GetMenuState(sm, SC_CLOSE, MF_BYCOMMAND) == (UINT)-1);
    DestroyWindow(wn);
    UnregisterClassW(L"W1416NoClose", wnc.hInstance);

    /* TrackMouseEvent: cursor-outside hover doesn't arm, dwHoverTime==0 -> default, TME_QUERY is per-queue */
    HWND tmw = CreateWindowExW(0, L"static", L"", WS_POPUP | WS_VISIBLE, 10, 10, 80, 80, NULL, NULL, NULL, NULL);
    SetCursorPos(200, 200);
    pump();
    TRACKMOUSEEVENT tme = { sizeof(tme), TME_HOVER, tmw, 0 };
    CHECK(TrackMouseEvent(&tme));
    tme.dwFlags = TME_QUERY; tme.hwndTrack = NULL; tme.dwHoverTime = 0;
    CHECK(TrackMouseEvent(&tme) && tme.dwFlags == 0);
    SetCursorPos(40, 40);
    pump();
    tme.dwFlags = TME_HOVER; tme.hwndTrack = tmw; tme.dwHoverTime = 0;
    CHECK(TrackMouseEvent(&tme));
    tme.dwFlags = TME_QUERY; tme.hwndTrack = NULL; tme.dwHoverTime = 0;
    CHECK(TrackMouseEvent(&tme) && tme.dwFlags == TME_HOVER && tme.dwHoverTime > 0);
    TRACKMOUSEEVENT other_tme = { 0 };
    HANDLE tt = CreateThread(NULL, 0, tme_other_thread, &other_tme, 0, NULL);
    WaitForSingleObject(tt, 5000);
    CloseHandle(tt);
    CHECK(other_tme.dwFlags == 0 && other_tme.hwndTrack == NULL && other_tme.dwHoverTime == 0);
    DestroyWindow(tmw);

    /* GetUpdateRect(..., TRUE) sends WM_NCPAINT when only frame is dirty */
    WNDCLASSW wnp = { 0 };
    wnp.lpfnWndProc = ncpaint_proc;
    wnp.hInstance = GetModuleHandleW(NULL);
    wnp.lpszClassName = L"W1416NcPaint";
    RegisterClassW(&wnp);
    HWND npw = CreateWindowExW(0, L"W1416NcPaint", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, wnp.hInstance, NULL);
    ValidateRect(npw, NULL);
    pump();
    g_ncpaint_seen = 0;
    RedrawWindow(npw, NULL, NULL, RDW_INVALIDATE | RDW_FRAME);
    ValidateRect(npw, NULL);
    RedrawWindow(npw, NULL, NULL, RDW_FRAME);
    /* Force frame-only dirty via RDW_FRAME without RDW_ERASE */
    RECT ur = { 0 };
    GetUpdateRect(npw, &ur, TRUE);
    CHECK(g_ncpaint_seen > 0);
    /* frame and client area due: the frame is drawn, but the WM_PAINT that was waiting is not a new one */
    RedrawWindow(npw, NULL, NULL, RDW_INVALIDATE | RDW_FRAME);
    GetQueueStatus(QS_PAINT);
    g_ncpaint_seen = 0;
    CHECK(GetUpdateRect(npw, &ur, TRUE) && g_ncpaint_seen > 0);
    CHECK(GetQueueStatus(QS_PAINT) == MAKELONG(0, QS_PAINT));
    DestroyWindow(npw);
    UnregisterClassW(L"W1416NcPaint", wnp.hInstance);
}

/* 5. Review follow-ups (#622): desktop-parented WS_CHILD, cross-thread WM_NCDESTROY,
 *    SPI_GET/SETDESKWALLPAPER safety & ACP, timer QS/SetTimer reset, concurrent thread-exit
 *    style update, pointer query ERROR_NOACCESS, two-thread PT_MOUSE isolation & X-buttons. */
static HANDLE g_xncd_in, g_xncd_done;
static HWND g_xncd_hwnd;
static int g_xncd_swp_ok, g_xncd_sp_ok, g_xncd_cw_ok;
static LRESULT CALLBACK xncd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCDESTROY) {
        SetEvent(g_xncd_in);
        WaitForSingleObject(g_xncd_done, 5000);
    }
    return DefWindowProcW(h, m, wp, lp);
}
static DWORD WINAPI xncd_worker(void *arg)
{
    (void)arg;
    WaitForSingleObject(g_xncd_in, 5000);
    SetLastError(0);
    g_xncd_swp_ok = (!SetWindowPos(g_xncd_hwnd, HWND_TOPMOST, 0, 0, 20, 20, SWP_NOMOVE | SWP_NOSIZE) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    g_xncd_sp_ok = (!SetParent(g_xncd_hwnd, GetDesktopWindow()) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    g_xncd_cw_ok = (!CreateWindowExW(0, L"static", L"", WS_CHILD, 0, 0, 10, 10, g_xncd_hwnd, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetEvent(g_xncd_done);
    return 0;
}
struct te_ctx { HANDLE ready, go; HWND top; };
static DWORD WINAPI te_parent_thread(void *arg)
{
    struct te_ctx *c = (struct te_ctx *)arg;
    c->top = CreateWindowExW(0, L"static", L"", WS_POPUP | WS_VISIBLE, 0, 0, 60, 60, NULL, NULL, NULL, NULL);
    SetEvent(c->ready);
    WaitForSingleObject(c->go, 5000);
    return 0;
}
struct mip_t2_ctx { HANDLE go, done; HWND w2; BOOL ok; HWND target; };
static DWORD WINAPI mip_thread2(void *arg)
{
    struct mip_t2_ctx *c = (struct mip_t2_ctx *)arg;
    typedef BOOL (WINAPI *gpi_t)(UINT32, POINTER_INFO *);
    gpi_t pGpi = (gpi_t)GetProcAddress(GetModuleHandleA("user32.dll"), "GetPointerInfo");
    c->w2 = CreateWindowExW(0, L"static", L"", WS_POPUP | WS_VISIBLE, 300, 300, 100, 100, NULL, NULL, NULL, NULL);
    SetCursorPos(350, 350);
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    POINTER_INFO pi = { 0 };
    c->ok = pGpi && pGpi(1, &pi);
    c->target = pi.hwndTarget;
    SetEvent(c->done);
    WaitForSingleObject(c->go, 5000);
    DestroyWindow(c->w2);
    return 0;
}
static void CALLBACK dummy_tproc(HWND h, UINT m, UINT_PTR id, DWORD t) { (void)h; (void)m; (void)id; (void)t; }

static void test_review_followups(void)
{
    /* #1a: desktop-parented WS_CHILD is NOT unlinked */
    HWND dch = CreateWindowExW(0, L"static", L"", WS_CHILD, 5, 5, 40, 40, GetDesktopWindow(), NULL, NULL, NULL);
    CHECK(dch != NULL);
    CHECK(SetWindowPos(dch, NULL, 10, 10, 50, 50, SWP_NOZORDER | SWP_NOACTIVATE));
    HWND sub = CreateWindowExW(0, L"static", L"", WS_CHILD, 0, 0, 10, 10, dch, NULL, NULL, NULL);
    CHECK(sub != NULL);
    HWND host = CreateWindowExW(0, L"static", L"", WS_POPUP, 0, 0, 80, 80, NULL, NULL, NULL, NULL);
    CHECK(SetParent(dch, host) != NULL);
    DestroyWindow(sub);
    DestroyWindow(dch);
    DestroyWindow(host);

    /* #1b: cross-thread WM_NCDESTROY rejection */
    WNDCLASSW wxc = { 0 };
    wxc.lpfnWndProc = xncd_proc;
    wxc.hInstance = GetModuleHandleW(NULL);
    wxc.lpszClassName = L"W1416XNcd";
    RegisterClassW(&wxc);
    g_xncd_in = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_xncd_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_xncd_hwnd = CreateWindowExW(0, L"W1416XNcd", L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, wxc.hInstance, NULL);
    HANDLE xth = CreateThread(NULL, 0, xncd_worker, NULL, 0, NULL);
    DestroyWindow(g_xncd_hwnd);
    WaitForSingleObject(xth, 5000);
    CloseHandle(xth);
    CloseHandle(g_xncd_in);
    CloseHandle(g_xncd_done);
    UnregisterClassW(L"W1416XNcd", wxc.hInstance);
    CHECK(g_xncd_swp_ok && g_xncd_sp_ok && g_xncd_cw_ok);

    /* #2: SPI_GETDESKWALLPAPER short wide NUL, ACP round-trip, page-straddling fault guard */
    CHECK(SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, (void *)L"C:\\w1416_long.bmp", 0));
    WCHAR wshort[6];
    memset(wshort, 0xCC, sizeof(wshort));
    CHECK(SystemParametersInfoW(SPI_GETDESKWALLPAPER, 4, wshort, 0));
    CHECK(wshort[3] == 0 && wcscmp(wshort, L"C:\\") == 0);
    wshort[0] = L'X';
    CHECK(SystemParametersInfoW(SPI_GETDESKWALLPAPER, 1, wshort, 0));
    CHECK(wshort[0] == 0);
    /* Non-ASCII ACP -> UTF-16 round-trip (Windows-1252: 0xE9 == U+00E9 'é') */
    if (GetACP() == 1252) {
        CHECK(SystemParametersInfoA(SPI_SETDESKWALLPAPER, 0, (void *)"C:\\caf\xe9.bmp", 0));
        WCHAR wout[32] = { 0 };
        CHECK(SystemParametersInfoW(SPI_GETDESKWALLPAPER, 32, wout, 0));
        CHECK(wcscmp(wout, L"C:\\caf\u00e9.bmp") == 0);
        char aout[32] = { 0 };
        CHECK(SystemParametersInfoA(SPI_GETDESKWALLPAPER, 32, aout, 0));
        CHECK(strcmp(aout, "C:\\caf\xe9.bmp") == 0);
    }
    /* Page-straddling non-terminated string into PAGE_NOACCESS guard page */
    SYSTEM_INFO si; GetSystemInfo(&si);
    char *pages = (char *)VirtualAlloc(NULL, si.dwPageSize * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL);
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &oldp));
        memset(pages + si.dwPageSize - 8, 'A', 8);
        SetLastError(0);
        CHECK(!SystemParametersInfoA(SPI_SETDESKWALLPAPER, 0, pages + si.dwPageSize - 8, 0));
        CHECK(GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(!SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, pages + si.dwPageSize - 8, 0));
        CHECK(GetLastError() == ERROR_NOACCESS);
        VirtualFree(pages, 0, MEM_RELEASE);
    }
    CHECK(SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, (void *)L"", 0));

    /* #3: GetQueueStatus(QS_POSTMESSAGE|QS_TIMER) after PM_NOREMOVE + SetTimer interval/proc reset */
    HWND tw = CreateWindowExW(0, L"static", L"", WS_POPUP, 0, 0, 20, 20, NULL, NULL, NULL, NULL);
    pump();
    GetQueueStatus(QS_ALLINPUT);
    CHECK(SetTimer(tw, 99, 10, NULL) == 99);
    Sleep(35);
    MSG tm = { 0 };
    CHECK(PeekMessageW(&tm, tw, WM_TIMER, WM_TIMER, PM_NOREMOVE) && tm.wParam == 99);
    DWORD qs = GetQueueStatus(QS_POSTMESSAGE | QS_TIMER);
    /* GetQueueStatus: HIWORD = currently in queue, LOWORD = newly added since last look */
    CHECK(LOWORD(qs) == 0);
    CHECK((HIWORD(qs) & QS_TIMER) != 0 && (HIWORD(qs) & QS_POSTMESSAGE) == 0);
    /* Resetting existing timer with long interval + new proc purges materialized entry */
    CHECK(SetTimer(tw, 99, 60000, dummy_tproc) == 99);
    CHECK(!PeekMessageW(&tm, tw, WM_TIMER, WM_TIMER, PM_REMOVE));
    DWORD qs2 = GetQueueStatus(QS_POSTMESSAGE | QS_TIMER);
    CHECK((HIWORD(qs2) & QS_TIMER) == 0 && (LOWORD(qs2) & QS_TIMER) == 0);
    KillTimer(tw, 99);
    DestroyWindow(tw);

    /* #4: concurrent child style updates during parent thread exit */
    struct te_ctx tc = { CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL), NULL };
    HANDLE pth = CreateThread(NULL, 0, te_parent_thread, &tc, 0, NULL);
    WaitForSingleObject(tc.ready, 5000);
    HWND xch = CreateWindowExW(0, L"static", L"", WS_CHILD | WS_VISIBLE, 0, 0, 20, 20, tc.top, NULL, NULL, NULL);
    CHECK(xch != NULL);
    SetEvent(tc.go);
    while (WaitForSingleObject(pth, 0) == WAIT_TIMEOUT)
        SetWindowLongW(xch, GWL_STYLE, (GetWindowLongW(xch, GWL_STYLE) & ~(LONG)WS_BORDER) | WS_CLIPSIBLINGS);
    CloseHandle(pth);
    CloseHandle(tc.ready);
    CloseHandle(tc.go);
    CHECK(IsWindow(xch));
    /* Ensure PeekMessage reaps the orphaned child cleanly */
    MSG rm;
    PeekMessageW(&rm, xch, 0, 0, PM_REMOVE);
    CHECK(!IsWindow(xch));

    /* #6 & #7: pointer query ERROR_NOACCESS, two-thread PT_MOUSE isolation, X-button & combined flags */
    typedef BOOL (WINAPI *gpi_t)(UINT32, POINTER_INFO *);
    typedef BOOL (WINAPI *gpih_t)(UINT32, UINT32 *, POINTER_INFO *);
    typedef BOOL (WINAPI *gpfi_t)(UINT32, UINT32 *, POINTER_INFO *);
    typedef BOOL (WINAPI *gpfih_t)(UINT32, UINT32 *, UINT32 *, POINTER_INFO *);
    HMODULE u32 = GetModuleHandleA("user32.dll");
    gpi_t pGpi = (gpi_t)GetProcAddress(u32, "GetPointerInfo");
    gpih_t pGpih = (gpih_t)GetProcAddress(u32, "GetPointerInfoHistory");
    gpfi_t pGpfi = (gpfi_t)GetProcAddress(u32, "GetPointerFrameInfo");
    gpfih_t pGpfih = (gpfih_t)GetProcAddress(u32, "GetPointerFrameInfoHistory");
    if (pGpi && pGpih && pGpfi && pGpfih) {
        UINT32 ec = 1, pc = 1;
        POINTER_INFO *bad = (POINTER_INFO *)(uintptr_t)0xdeadbeef;
        SetLastError(0);
        CHECK(!pGpih(1, &ec, bad) && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(!pGpfi(1, &pc, bad) && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(!pGpfih(1, &ec, &pc, bad) && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(!pGpih(1, (UINT32 *)(uintptr_t)0xdeadbeef, NULL) && GetLastError() == ERROR_NOACCESS);

        /* Two-thread PT_MOUSE isolation */
        HWND w1 = CreateWindowExW(0, L"static", L"", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        SetCursorPos(50, 50);
        pump();
        mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
        mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
        pump();
        struct mip_t2_ctx m2 = { CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL), NULL, FALSE, NULL };
        HANDLE t2 = CreateThread(NULL, 0, mip_thread2, &m2, 0, NULL);
        WaitForSingleObject(m2.done, 5000);
        POINTER_INFO pi1 = { 0 };
        CHECK(m2.ok && m2.target == m2.w2);
        CHECK(pGpi(1, &pi1) && pi1.hwndTarget == w1);
        SetEvent(m2.go);
        WaitForSingleObject(t2, 5000);
        CloseHandle(t2);
        CloseHandle(m2.go);
        CloseHandle(m2.done);

        /* Combined button flags (LEFTDOWN | RIGHTDOWN) + XBUTTON1 down/up */
        SetCursorPos(50, 50);
        pump();
        INPUT inp[2] = { 0 };
        inp[0].type = INPUT_MOUSE;
        inp[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_RIGHTDOWN;
        inp[1].type = INPUT_MOUSE;
        inp[1].mi.dwFlags = MOUSEEVENTF_LEFTUP | MOUSEEVENTF_RIGHTUP;
        SendInput(1, &inp[0], sizeof(INPUT));
        pump();
        POINTER_INFO pic = { 0 };
        CHECK(pGpi(1, &pic));
        CHECK((pic.pointerFlags & (POINTER_FLAG_FIRSTBUTTON | POINTER_FLAG_SECONDBUTTON)) == (POINTER_FLAG_FIRSTBUTTON | POINTER_FLAG_SECONDBUTTON));
        SendInput(1, &inp[1], sizeof(INPUT));
        pump();
        INPUT xinp[2] = { 0 };
        xinp[0].type = INPUT_MOUSE;
        xinp[0].mi.dwFlags = MOUSEEVENTF_XDOWN;
        xinp[0].mi.mouseData = XBUTTON1;
        xinp[1].type = INPUT_MOUSE;
        xinp[1].mi.dwFlags = MOUSEEVENTF_XUP;
        xinp[1].mi.mouseData = XBUTTON1;
        SendInput(1, &xinp[0], sizeof(INPUT));
        pump();
        POINTER_INFO pix = { 0 };
        CHECK(pGpi(1, &pix));
        CHECK((pix.pointerFlags & POINTER_FLAG_FOURTHBUTTON) != 0 && pix.ButtonChangeType == POINTER_CHANGE_FOURTHBUTTON_DOWN);
        SendInput(1, &xinp[1], sizeof(INPUT));
        pump();
        CHECK(pGpi(1, &pix));
        CHECK((pix.pointerFlags & POINTER_FLAG_FOURTHBUTTON) == 0 && pix.ButtonChangeType == POINTER_CHANGE_FOURTHBUTTON_UP);
        DestroyWindow(w1);
    }
}

int main(void)
{
    test_dinput_scancode0();
    test_sysparams();
    test_input();
    test_win_and_msg();
    test_review_followups();
    if (fails) {
        printf("WAVE_1416_CONF_USER32_DINPUT FAIL (%d/%d failed)\n", fails, checks);
        return 1;
    }
    printf("WAVE_1416_CONF_USER32_DINPUT OK (%d checks)\n", checks);
    return 0;
}
