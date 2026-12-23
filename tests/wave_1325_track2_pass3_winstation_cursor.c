/*
 * Wave 1325 regression test: Track 2 Pass-3 P0/P1 audit fixes +
 * user32:winstation / ntdll:om / user32:cursoricon Win11 26100 parity.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <imm.h>
#include <shlobj.h>
#include <winspool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifndef DESKTOP_ALL_ACCESS
#define DESKTOP_ALL_ACCESS 0x01ff
#endif
typedef LONG (WINAPI *NtQueryObject_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef struct {
    ULONG Attributes;
    ULONG GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG Reserved[10];
} OBJ_BASIC_INFO;

static void test_p3_rawinput_display(void)
{
    UINT n = 0;
    CHECK(GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST)) == 0 && n >= 2,
          "GetRawInputDeviceList count=%u", n);
    RAWINPUTDEVICELIST *list = (RAWINPUTDEVICELIST *)calloc(n, sizeof(*list));
    CHECK(list != NULL, "calloc");
    UINT got = n;
    CHECK(GetRawInputDeviceList(list, &got, sizeof(RAWINPUTDEVICELIST)) == n, "list got=%u", got);
    int seen_mouse = 0, seen_kbd = 0;
    for (UINT i = 0; i < got; i++) {
        if (list[i].dwType == RIM_TYPEMOUSE || list[i].dwType == RIM_TYPEKEYBOARD) {
            char name[256] = { 0 };
            UINT sz = sizeof(name);
            SetLastError(0xdeadbeef);
            UINT r = GetRawInputDeviceInfoA(list[i].hDevice, RIDI_DEVICENAME, name, &sz);
            CHECK(r != (UINT)-1 && r > 4, "RIDI_DEVICENAME type=%lu r=%u", (unsigned long)list[i].dwType, r);
            CHECK(GetLastError() == 0xdeadbeef, "RIDI_DEVICENAME clobbered LastError=%lu", GetLastError());
            CHECK(strncmp(name, "\\\\?\\", 4) == 0, "RIDI_DEVICENAME prefix '%s'", name);
            CHECK(strstr(name, "VID_0000&PID_0001") == NULL && strstr(name, "VID_0000&PID_0002") == NULL,
                  "fabricated VID_0000 in '%s'", name);
            if (list[i].dwType == RIM_TYPEMOUSE) seen_mouse = 1;
            else seen_kbd = 1;
        }
    }
    CHECK(seen_mouse && seen_kbd, "seen_mouse=%d seen_kbd=%d", seen_mouse, seen_kbd);
    free(list);

    UINT np = 0, nm = 0;
    LONG rc = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm);
    CHECK(rc == ERROR_SUCCESS && np >= 1 && nm >= 2, "GetDisplayConfigBufferSizes rc=%ld np=%u nm=%u", rc, np, nm);
    DISPLAYCONFIG_PATH_INFO *pi = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof(*pi));
    DISPLAYCONFIG_MODE_INFO *mi = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof(*mi));
    rc = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL);
    CHECK(rc == ERROR_SUCCESS && np >= 1, "QueryDisplayConfig rc=%ld", rc);
    CHECK(pi[0].sourceInfo.adapterId.LowPart != 0 || pi[0].sourceInfo.adapterId.HighPart != 0, "adapter LUID zero");
    DISPLAYCONFIG_ADAPTER_NAME an;
    memset(&an, 0, sizeof(an));
    an.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_ADAPTER_NAME;
    an.header.size = sizeof(an);
    an.header.adapterId = pi[0].sourceInfo.adapterId;
    rc = DisplayConfigGetDeviceInfo(&an.header);
    CHECK(rc == ERROR_SUCCESS && an.adapterDevicePath[0] != 0, "DisplayConfigGetDeviceInfo rc=%ld", rc);
    free(pi);
    free(mi);
}

static void test_p3_probes_imm_gdi_cp(void)
{
    void *bad = (void *)(uintptr_t)0x1000;

    /* Toolbar bad-pointer probing (P3-S2) */
    InitCommonControls();
    HWND tb = CreateWindowExW(0, TOOLBARCLASSNAMEW, L"", WS_POPUP, 0, 0, 100, 30, NULL, NULL, NULL, NULL);
    CHECK(tb != NULL, "CreateWindowExW Toolbar");
    if (tb) {
        SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        TBBUTTON btn = { 0, 101, TBSTATE_ENABLED, BTNS_BUTTON, { 0 }, 0, 0 };
        SendMessageW(tb, TB_ADDBUTTONSW, 1, (LPARAM)&btn);
        CHECK(!SendMessageW(tb, TB_GETITEMRECT, 0, (LPARAM)bad), "TB_GETITEMRECT bad");
        CHECK(!SendMessageW(tb, TB_GETRECT, 101, (LPARAM)bad), "TB_GETRECT bad");
        SendMessageW(tb, TB_SETROWS, MAKEWPARAM(1, TRUE), (LPARAM)bad);
        CHECK(SendMessageW(tb, TB_HITTEST, 0, (LPARAM)bad) < 0, "TB_HITTEST bad");
        CHECK(!SendMessageW(tb, TB_MAPACCELERATORW, 'A', (LPARAM)bad), "TB_MAPACCELERATORW bad");
        SendMessageW(tb, TB_GETINSERTMARK, 0, (LPARAM)bad);
        SendMessageW(tb, TB_SETINSERTMARK, 0, (LPARAM)bad);
        CHECK(!SendMessageW(tb, TB_INSERTMARKHITTEST, (WPARAM)bad, (LPARAM)bad), "TB_INSERTMARKHITTEST bad");
        CHECK(!SendMessageW(tb, TB_GETMAXSIZE, 0, (LPARAM)bad), "TB_GETMAXSIZE bad");
        CHECK(!SendMessageW(tb, TB_GETIDEALSIZE, FALSE, (LPARAM)bad), "TB_GETIDEALSIZE bad");
        SendMessageW(tb, TB_GETMETRICS, 0, (LPARAM)bad);
        SendMessageW(tb, TB_SETMETRICS, 0, (LPARAM)bad);
        DestroyWindow(tb);
    }

    /* winspool bad-pointer probing (P3-S2) */
    DWORD sz = 16;
    CHECK(!GetDefaultPrinterW((LPWSTR)bad, &sz), "GetDefaultPrinterW bad buf");
    CHECK(!GetDefaultPrinterA((LPSTR)bad, &sz), "GetDefaultPrinterA bad buf");
    CHECK(!GetDefaultPrinterW(NULL, (LPDWORD)bad), "GetDefaultPrinterW bad sz");
    CHECK(!WritePrinter(NULL, bad, 16, (LPDWORD)bad), "WritePrinter bad");

    /* comdlg / shell32 SHGetPathFromIDList bad-pointer probing (P3-S2) */
    BYTE dummy_pidl[4] = { 0, 0, 0, 0 };
    CHECK(!SHGetPathFromIDListA((LPCITEMIDLIST)dummy_pidl, (LPSTR)bad), "SHGetPathFromIDListA bad");
    typedef BOOL (WINAPI *shgpex_t)(LPCITEMIDLIST, PWSTR, DWORD, UINT);
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    if (sh32) {
        shgpex_t fn = (shgpex_t)GetProcAddress(sh32, "SHGetPathFromIDListEx");
        if (fn) CHECK(!fn((LPCITEMIDLIST)dummy_pidl, (PWSTR)bad, 32, 0), "SHGetPathFromIDListEx bad");
    }

    /* imm.cpp unaligned RECONVERTSTRING size read (P3-S5) */
    HIMC himc = ImmCreateContext();
    CHECK(himc != NULL, "ImmCreateContext");
    if (himc) {
        typedef LRESULT (WINAPI *irm_t)(HIMC, WPARAM, LPARAM);
        irm_t pImmReq = (irm_t)GetProcAddress(GetModuleHandleA("imm32.dll"), "ImmRequestMessageW");
        CHECK(pImmReq != NULL, "ImmRequestMessageW export");
        if (pImmReq) {
            BYTE raw[64];
            memset(raw, 0, sizeof(raw));
            DWORD cb = 32;
            memcpy(raw + 1, &cb, sizeof(cb));
            pImmReq(himc, IMR_RECONVERTSTRING, (LPARAM)(raw + 1));
        }
        ImmDestroyContext(himc);
    }

    /* gdi_text.cpp unlock_scope font realization & enum (P3-L4) */
    HDC hdc = GetDC(NULL);
    CHECK(hdc != NULL, "GetDC");
    HFONT hf = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                           RUSSIAN_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                           DEFAULT_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"");
    CHECK(hf != NULL, "CreateFontW RUSSIAN_CHARSET");
    if (hf) {
        HGDIOBJ old = SelectObject(hdc, hf);
        TEXTMETRICW tm;
        CHECK(GetTextMetricsW(hdc, &tm) && tm.tmHeight > 0, "GetTextMetricsW");
        SelectObject(hdc, old);
        DeleteObject(hf);
    }
    ReleaseDC(NULL, hdc);

    /* W1323-B1: 0xFF leading byte in non-Static ANSI window title is NOT ordinal-escaped */
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "W1325RawTitleCls";
    RegisterClassA(&wc);
    const char title_ff[] = { (char)0xFF, 'a', 'b', 0 };
    HWND hw = CreateWindowExA(0, "W1325RawTitleCls", title_ff, WS_POPUP, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExA 0xFF title");
    if (hw) {
        WCHAR wbuf[16] = { 0 };
        int len = GetWindowTextW(hw, wbuf, 16);
        CHECK(len == 3 && wbuf[0] != 0xFFFF && wbuf[1] == L'a' && wbuf[2] == L'b',
              "0xFF title corrupted len=%d w0=%#x", len, (unsigned)wbuf[0]);
        DestroyWindow(hw);
    }
}

static BOOL CALLBACK enum_cb_val(LPSTR name, LPARAM lp) { (void)name; return (BOOL)lp; }
static BOOL CALLBACK enum_cb_count(LPSTR name, LPARAM lp) { (void)name; ++*(int *)lp; return TRUE; }

static void test_winstation_om(void)
{
    NtQueryObject_t pNtQueryObject = (NtQueryObject_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    CHECK(pNtQueryObject != NULL, "NtQueryObject");

    /* W1321-OM: zero-access rejection and OpenDesktop/OpenInputDesktop default rights */
    SetLastError(0xdeadbeef);
    HANDLE h = CreateWindowStationA("WinSta0", 0, 0, NULL);
    CHECK(!h && GetLastError() == ERROR_ACCESS_DENIED, "CreateWindowStation(0) h=%p err=%lu", h, GetLastError());
    SetLastError(0xdeadbeef);
    h = OpenWindowStationA("WinSta0", TRUE, 0);
    CHECK(!h && GetLastError() == ERROR_ACCESS_DENIED, "OpenWindowStation(0) h=%p err=%lu", h, GetLastError());
    SetLastError(0xdeadbeef);
    h = CreateDesktopA("Default", NULL, NULL, 0, 0, NULL);
    CHECK(!h && GetLastError() == ERROR_ACCESS_DENIED, "CreateDesktop(0) h=%p err=%lu", h, GetLastError());

    OBJ_BASIC_INFO bi;
    HDESK d = OpenDesktopA("Default", 0, TRUE, 0);
    CHECK(d != NULL, "OpenDesktop(0)");
    if (d) {
        memset(&bi, 0, sizeof(bi));
        CHECK(pNtQueryObject(d, 0, &bi, sizeof(bi), NULL) == 0 &&
              bi.GrantedAccess == (DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS),
              "OpenDesktop(0) access=%#lx", bi.GrantedAccess);
        CloseDesktop(d);
    }
    d = OpenDesktopA("Default", 0, TRUE, DESKTOP_CREATEWINDOW);
    CHECK(d != NULL, "OpenDesktop(CREATEWINDOW)");
    if (d) {
        memset(&bi, 0, sizeof(bi));
        CHECK(pNtQueryObject(d, 0, &bi, sizeof(bi), NULL) == 0 &&
              bi.GrantedAccess == (DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_CREATEWINDOW),
              "OpenDesktop(CREATEWINDOW) access=%#lx", bi.GrantedAccess);
        CloseDesktop(d);
    }
    HDESK id1 = OpenInputDesktop(0, FALSE, 0);
    HDESK id2 = OpenInputDesktop(0, FALSE, DESKTOP_ENUMERATE);
    CHECK(id1 && id2 && id1 != id2, "OpenInputDesktop distinct handles %p %p", id1, id2);
    if (id1) {
        memset(&bi, 0, sizeof(bi));
        CHECK(pNtQueryObject(id1, 0, &bi, sizeof(bi), NULL) == 0 &&
              bi.GrantedAccess == (DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS),
              "OpenInputDesktop(0) access=%#lx", bi.GrantedAccess);
        CloseDesktop(id1);
    }
    if (id2) {
        memset(&bi, 0, sizeof(bi));
        CHECK(pNtQueryObject(id2, 0, &bi, sizeof(bi), NULL) == 0 &&
              bi.GrantedAccess == (DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_ENUMERATE),
              "OpenInputDesktop(ENUM) access=%#lx", bi.GrantedAccess);
        CloseDesktop(id2);
    }

    /* Name validation */
    SetLastError(0xdeadbeef);
    CHECK(!CreateWindowStationA("a\\b", 0, WINSTA_ALL_ACCESS, NULL) && GetLastError() == ERROR_PATH_NOT_FOUND, "CreateWinsta bs");
    SetLastError(0xdeadbeef);
    CHECK(!OpenWindowStationA("a\\b", TRUE, WINSTA_ALL_ACCESS) && GetLastError() == ERROR_PATH_NOT_FOUND, "OpenWinsta bs");
    SetLastError(0xdeadbeef);
    CHECK(!CreateDesktopA("", NULL, NULL, 0, DESKTOP_ALL_ACCESS, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "CreateDesktop empty");
    SetLastError(0xdeadbeef);
    CHECK(!CreateDesktopA("a\\b", NULL, NULL, 0, DESKTOP_ALL_ACCESS, NULL) && GetLastError() == ERROR_BAD_PATHNAME, "CreateDesktop bs");
    SetLastError(0xdeadbeef);
    CHECK(!OpenDesktopA("a\\b", 0, TRUE, DESKTOP_ALL_ACCESS) && GetLastError() == ERROR_BAD_PATHNAME, "OpenDesktop bs");

    /* EnumWindowStations / EnumDesktops propagate callback return value */
    CHECK(EnumWindowStationsA(enum_cb_val, 0x12345) == 0x12345, "EnumWindowStationsA ret");
    CHECK(EnumDesktopsA(NULL, enum_cb_val, 0x12345) == 0x12345, "EnumDesktopsA ret");

    /* Non-input desktop SendInput & SwitchDesktop / OpenInputDesktop on non-interactive winstation */
    HDESK orig_d = GetThreadDesktop(GetCurrentThreadId());
    CHECK(!CloseDesktop(orig_d) && GetLastError() == ERROR_BUSY, "CloseDesktop(thread desk) busy");
    HDESK dnew = CreateDesktopA("w1325_desk", NULL, NULL, 0, DESKTOP_ALL_ACCESS, NULL);
    CHECK(dnew != NULL && SetThreadDesktop(dnew), "SetThreadDesktop(w1325_desk)");
    INPUT inp;
    memset(&inp, 0, sizeof(inp));
    inp.type = INPUT_KEYBOARD;
    inp.ki.wScan = 0x3c0;
    inp.ki.dwFlags = KEYEVENTF_UNICODE;
    SetLastError(0xdeadbeef);
    CHECK(SendInput(1, &inp, sizeof(inp)) == 0 && GetLastError() == ERROR_ACCESS_DENIED, "SendInput non-input desk");
    CHECK(SetThreadDesktop(orig_d), "restore orig_d");
    CHECK(CloseDesktop(dnew), "CloseDesktop(w1325_desk)");

    HWINSTA orig_ws = GetProcessWindowStation();
    HWINSTA ws2 = CreateWindowStationA("w1325_ws", 0, WINSTA_ALL_ACCESS, NULL);
    CHECK(ws2 != NULL && ws2 != orig_ws, "CreateWindowStation w1325_ws");
    CHECK(SetProcessWindowStation(ws2), "SetProcessWindowStation(ws2)");
    HDESK dws2 = CreateDesktopA("w1325_ws_desk", NULL, NULL, 0, DESKTOP_ALL_ACCESS, NULL);
    CHECK(dws2 != NULL, "CreateDesktop on ws2");
    SetLastError(0xdeadbeef);
    CHECK(OpenInputDesktop(0, FALSE, DESKTOP_ALL_ACCESS) == NULL && GetLastError() == ERROR_INVALID_FUNCTION, "OpenInputDesktop non-interactive");
    SetLastError(0xdeadbeef);
    CHECK(!SwitchDesktop(dws2) && GetLastError() == ERROR_ACCESS_DENIED, "SwitchDesktop non-interactive");
    CHECK(SetProcessWindowStation(orig_ws), "restore orig_ws");
    CHECK(CloseDesktop(dws2) && CloseWindowStation(ws2), "close ws2/dws2");

    /* #6: OpenWindowStationW(L"") -> ERROR_FILE_NOT_FOUND when no service station exists,
     * and closing a non-builtin station while its desktop stays open must not reuse its slot */
    SetLastError(0xdeadbeef);
    CHECK(!OpenWindowStationW(L"", TRUE, WINSTA_ALL_ACCESS) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "OpenWindowStationW(empty) before create err=%lu", GetLastError());
    HWINSTA ws_a = CreateWindowStationA("w1325_ws_a", 0, WINSTA_ALL_ACCESS, NULL);
    CHECK(ws_a != NULL && SetProcessWindowStation(ws_a), "create/set ws_a");
    HDESK desk_a = CreateDesktopA("w1325_desk_a", NULL, NULL, 0, DESKTOP_ALL_ACCESS, NULL);
    CHECK(desk_a != NULL, "create desk_a");
    CHECK(SetProcessWindowStation(orig_ws) && CloseWindowStation(ws_a), "close ws_a with open desk_a");
    HWINSTA ws_b = CreateWindowStationA("w1325_ws_b", 0, WINSTA_ALL_ACCESS, NULL);
    CHECK(ws_b != NULL, "create ws_b");
    int count_b = 0;
    /* no desktops: FALSE and no callback (own-tests wave_1325:290 and export_parity:542, x64 and x86) */
    CHECK(EnumDesktopsA(ws_b, enum_cb_count, (LPARAM)&count_b) == FALSE && count_b == 0, "ws_b must not inherit desk_a (count=%d)", count_b);
    SetLastError(0xdeadbeef);
    CHECK(!SwitchDesktop(desk_a) && GetLastError() == ERROR_ACCESS_DENIED, "SwitchDesktop(desk_a) still denied");
    CHECK(CloseDesktop(desk_a) && CloseWindowStation(ws_b), "close desk_a & ws_b");

    /* SendMessageW(GetDesktopWindow(), WM_NCHITTEST, 0, 0) == HTCLIENT */
    CHECK(SendMessageW(GetDesktopWindow(), WM_NCHITTEST, 0, 0) == HTCLIENT, "Desktop WM_NCHITTEST");
}

static DWORD g_main_tid = 0;
static HANDLE g_ev_ready = NULL, g_ev_done = NULL;
static DWORD WINAPI cursor_helper_thread(LPVOID arg)
{
    int mode = (int)(intptr_t)arg;
    MSG msg;
    PeekMessageA(&msg, NULL, 0, 0, PM_NOREMOVE);
    if (mode == 0) {
        return (DWORD)(uintptr_t)GetCursor();
    }
    AttachThreadInput(GetCurrentThreadId(), g_main_tid, TRUE);
    int c = ShowCursor(FALSE);
    SetEvent(g_ev_ready);
    WaitForSingleObject(g_ev_done, 2000);
    return (DWORD)c;
}

static void test_cursoricon(void)
{
    /* Initial thread cursor is IDC_WAIT */
    HCURSOR wait_c = LoadCursorA(NULL, (LPCSTR)IDC_WAIT);
    CHECK(GetCursor() == wait_c, "initial cursor %p != IDC_WAIT %p", GetCursor(), wait_c);

    /* Per-thread isolation & GetCursorInfo global cursor untouched without a window */
    CURSORINFO ci;
    ci.cbSize = sizeof(ci);
    CHECK(GetCursorInfo(&ci), "GetCursorInfo");
    HCURSOR global_c = ci.hCursor;
    BYTE bits[128] = { 0 };
    ICONINFO ii = { FALSE, 0, 0, CreateBitmap(32, 32, 1, 1, bits), CreateBitmap(32, 32, 1, 32, bits) };
    HCURSOR custom = CreateIconIndirect(&ii);
    DeleteObject(ii.hbmMask); DeleteObject(ii.hbmColor);
    CHECK(custom != NULL, "CreateIconIndirect custom");
    CHECK(SetCursor(custom) == wait_c && GetCursor() == custom, "SetCursor(custom)");
    CHECK(GetCursorInfo(&ci) && ci.hCursor == global_c, "GetCursorInfo changed without window");
    HANDLE th = CreateThread(NULL, 0, cursor_helper_thread, (LPVOID)0, 0, NULL);
    WaitForSingleObject(th, 2000);
    DWORD ec = 0;
    GetExitCodeThread(th, &ec);
    CloseHandle(th);
    CHECK(ec == (DWORD)(uintptr_t)wait_c, "other thread cursor %#lx != IDC_WAIT", (unsigned long)ec);
    SetCursor(wait_c);
#ifdef _WIN64
    {
        /* #4: bogus upper-32-bit x64 handle must not match via 32-bit truncation */
        HCURSOR bogus = (HCURSOR)((uintptr_t)custom | ((uintptr_t)1 << 32));
        ICONINFO bi;
        SetLastError(0xdeadbeef);
        CHECK(!GetIconInfo(bogus, &bi) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE,
              "GetIconInfo(bogus64) err=%lu", GetLastError());
        SetLastError(0xdeadbeef);
        CHECK(!DestroyCursor(bogus) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE,
              "DestroyCursor(bogus64) err=%lu", GetLastError());
    }
#endif
    DestroyCursor(custom);

    /* ShowCursor per-thread & AttachThreadInput delta sum + exit undo */
    g_main_tid = GetCurrentThreadId();
    g_ev_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_ev_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(ShowCursor(FALSE) == -1, "ShowCursor(-1)");
    CHECK(ShowCursor(FALSE) == -2, "ShowCursor(-2)");
    CHECK(GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING), "GetCursorInfo showing without window");
    th = CreateThread(NULL, 0, cursor_helper_thread, (LPVOID)1, 0, NULL);
    WaitForSingleObject(g_ev_ready, 2000);
    CHECK(ShowCursor(TRUE) == -2, "parent ShowCursor(+1) while attached child -1 => -2");
    SetEvent(g_ev_done);
    WaitForSingleObject(th, 2000);
    GetExitCodeThread(th, &ec);
    CloseHandle(th);
    CHECK((int)ec == -3, "attached child ShowCursor(-1) => -3, got %d", (int)ec);
    CHECK(ShowCursor(FALSE) == -2, "after child exit, ShowCursor(-1) => -2");
    ShowCursor(TRUE); ShowCursor(TRUE);
    CloseHandle(g_ev_ready); CloseHandle(g_ev_done);

    /* #5: ShowCursor(FALSE) before creating/activating a window must hide global cursor on activation */
    CHECK(ShowCursor(FALSE) == -1, "pre-window ShowCursor(FALSE)");
    WNDCLASSA wc_cur;
    memset(&wc_cur, 0, sizeof(wc_cur));
    wc_cur.lpfnWndProc = DefWindowProcA;
    wc_cur.hInstance = GetModuleHandleA(NULL);
    wc_cur.lpszClassName = "W1325ShowCurCls";
    RegisterClassA(&wc_cur);
    HWND hw_cur = CreateWindowExA(0, "W1325ShowCurCls", "cur", WS_POPUP | WS_VISIBLE,
                                  10, 10, 64, 64, NULL, NULL, wc_cur.hInstance, NULL);
    CHECK(hw_cur != NULL, "CreateWindowExA ShowCur");
    if (hw_cur) {
        SetForegroundWindow(hw_cur);
        CHECK(GetCursorInfo(&ci) && !(ci.flags & CURSOR_SHOWING),
              "GetCursorInfo still showing after pre-window ShowCursor(FALSE), flags=%#lx", (unsigned long)ci.flags);
        CHECK(ShowCursor(TRUE) == 0, "restore ShowCursor(TRUE)");
        CHECK(GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING),
              "GetCursorInfo hidden after ShowCursor(TRUE), flags=%#lx", (unsigned long)ci.flags);
        DestroyWindow(hw_cur);
    } else {
        ShowCursor(TRUE);
    }

    /* Odd-height 1x3 mono mask preserves bmHeight == 3 */
    ICONINFO odd = { TRUE, 0, 0, CreateBitmap(1, 3, 1, 1, bits), NULL };
    HICON hodd = CreateIconIndirect(&odd);
    DeleteObject(odd.hbmMask);
    CHECK(hodd != NULL, "CreateIconIndirect 1x3");
    if (hodd) {
        ICONINFO out;
        memset(&out, 0, sizeof(out));
        CHECK(GetIconInfo(hodd, &out) && out.hbmMask != NULL && out.hbmColor == NULL, "GetIconInfo 1x3");
        BITMAP bm;
        memset(&bm, 0, sizeof(bm));
        CHECK(GetObjectA(out.hbmMask, sizeof(bm), &bm) && bm.bmHeight == 3, "1x3 bmHeight=%ld", bm.bmHeight);
        DeleteObject(out.hbmMask);
        DestroyIcon(hodd);
    }

    /* CopyImage COLORONCOLOR for 8bpp 4x4->2x2 DIB section */
    struct { BITMAPINFOHEADER h; RGBQUAD colors[256]; } bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.h.biSize = sizeof(bmi.h);
    bmi.h.biWidth = 4; bmi.h.biHeight = 4; bmi.h.biPlanes = 1; bmi.h.biBitCount = 8; bmi.h.biCompression = BI_RGB;
    for (int i = 0; i < 256; i++) { bmi.colors[i].rgbRed = bmi.colors[i].rgbGreen = bmi.colors[i].rgbBlue = (BYTE)i; }
    BYTE *src_bits = NULL;
    HDC hdc = GetDC(NULL);
    HBITMAP hb = CreateDIBSection(hdc, (BITMAPINFO *)&bmi, DIB_RGB_COLORS, (void **)&src_bits, NULL, 0);
    CHECK(hb && src_bits, "CreateDIBSection 8bpp");
    static const BYTE pat8[16] = {
        0x00, 0xff, 0x00, 0xff,
        0x00, 0x00, 0x00, 0x00,
        0xff, 0x55, 0x00, 0xff,
        0x00, 0xff, 0xff, 0x00,
    };
    memcpy(src_bits, pat8, sizeof(pat8));
    HBITMAP hb2 = (HBITMAP)CopyImage(hb, IMAGE_BITMAP, 2, 2, LR_CREATEDIBSECTION);
    CHECK(hb2 != NULL, "CopyImage 8bpp 2x2");
    if (hb2) {
        DIBSECTION ds;
        memset(&ds, 0, sizeof(ds));
        CHECK(GetObjectA(hb2, sizeof(ds), &ds) && ds.dsBm.bmBits != NULL, "GetObject hb2");
        const BYTE *dst = (const BYTE *)ds.dsBm.bmBits;
        CHECK(dst[0] == 0xff && dst[1] == 0xff && dst[4] == 0x55 && dst[5] == 0xff,
              "CopyImage 8bpp COLORONCOLOR got %02x %02x / %02x %02x", dst[0], dst[1], dst[4], dst[5]);
        DeleteObject(hb2);
    }
    DeleteObject(hb);
    ReleaseDC(NULL, hdc);
}

int main(void)
{
    test_cursoricon();   /* first: checks initial thread cursor == IDC_WAIT */
    test_p3_rawinput_display();
    test_p3_probes_imm_gdi_cp();
    test_winstation_om();
    if (g_fail) {
        fprintf(stderr, "WAVE_1325_TRACK2_PASS3_WINSTATION_CURSOR FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1325_TRACK2_PASS3_WINSTATION_CURSOR OK\n");
    return 0;
}
