/*
 * Wave 890 regression tests (user32 Wine conformance + Matrix OK->EXC zero-kill):
 *  1. Matrix OK->EXC pointer probing & flag/handle precedence across user32 APIs.
 *  2. user32:resource & user32:text: builtin user32 string IDs 2/13, LoadStringA(0),
 *     CreateAcceleratorTableW fVirt masking, PrivateExtractIconsW edge cases, negative tab stops.
 *  3. user32:cursoricon: GetIconInfo returns DDB (bmBits == NULL), CopyImage 1bpp DIB -> DDB.
 *  4. user32:dce: GetDCEx screen-coord visrgn + CS_CLASSDC region preservation, CS_PARENTDC,
 *     WS_EX_LAYOUTRTL, DestroyWindow cache DC invalidation & ReleaseDC(destroyed) == 0.
 *  5. user32:win / dialog / winstation / class: WM_NCCALCSIZE clamp, GA_ROOTOWNER,
 *     non-child dialog WS_EX_CONTROLPARENT, WS_CHILD vs WS_EX_MDICHILD CW_USEDEFAULT,
 *     SetThreadDesktop ERROR_BUSY, RealGetWindowClassA FNIDs.
 *  6. user32:input / msg / combo / listbox: per-thread sync key state vs async key state,
 *     button WM_LBUTTONDOWN/UP BM_SETSTATE + WM_CTLCOLORBTN ordering, ComboBox dropdown height,
 *     ListBox frozen multi-sel styles.
 */
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#ifndef DCX_USESTYLE
#define DCX_USESTYLE 0x00010000
#endif

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

/* ---- 1. Matrix OK->EXC bad-pointer probing & validation order ---- */
static void test_matrix_probes(void)
{
    void *bad = (void *)(uintptr_t)0xdead0000u;
    DWORD err;

    /* CharToOemW / CharToOemBuffW */
    SetLastError(0);
    CHECK(!CharToOemW((LPCWSTR)bad, (LPSTR)bad), "CharToOemW(bad) should fail cleanly");
    CHECK(!CharToOemBuffW((LPCWSTR)bad, (LPSTR)bad, 4), "CharToOemBuffW(bad) should fail cleanly");

    /* MonitorFromWindow invalid flags -> ERROR_INVALID_FLAGS */
    SetLastError(0);
    CHECK(MonitorFromWindow(NULL, 99) == NULL && GetLastError() == ERROR_INVALID_FLAGS,
          "MonitorFromWindow(bad flags) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(MonitorFromRect((const RECT *)bad, 99) == NULL && GetLastError() == ERROR_INVALID_FLAGS,
          "MonitorFromRect(bad flags) gle=%lu", GetLastError());

    /* GetMonitorInfoW validates handle before probing pointer */
    SetLastError(0);
    CHECK(!GetMonitorInfoW((HMONITOR)(uintptr_t)0x123456, (LPMONITORINFO)bad),
          "GetMonitorInfoW(bad handle) should fail");
    err = GetLastError();
    CHECK(err == ERROR_INVALID_MONITOR_HANDLE, "GetMonitorInfoW bad handle gle=%lu", err);

    /* DisplayConfig */
    typedef LONG (WINAPI *pGetDisplayConfigBufferSizes)(UINT32, UINT32 *, UINT32 *);
    typedef LONG (WINAPI *pDisplayConfigGetDeviceInfo)(void *);
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pGetDisplayConfigBufferSizes fn_buf = (pGetDisplayConfigBufferSizes)GetProcAddress(u32, "GetDisplayConfigBufferSizes");
    pDisplayConfigGetDeviceInfo fn_info = (pDisplayConfigGetDeviceInfo)GetProcAddress(u32, "DisplayConfigGetDeviceInfo");
    if (fn_buf) CHECK(fn_buf(0x2, (UINT32 *)bad, (UINT32 *)bad) != ERROR_SUCCESS, "GetDisplayConfigBufferSizes(bad)");
    if (fn_info) CHECK(fn_info(bad) != ERROR_SUCCESS, "DisplayConfigGetDeviceInfo(bad)");

    /* GrayString / DrawState */
    HDC memdc = CreateCompatibleDC(NULL);
    SetLastError(0);
    CHECK(!GrayStringA((HDC)(uintptr_t)0xdead, NULL, NULL, (LPARAM)bad, 0, 0, 0, 10, 10), "GrayStringA(bad hdc)");
    CHECK(!GrayStringA(memdc, NULL, NULL, (LPARAM)bad, 0, 0, 0, 10, 10), "GrayStringA(bad str)");
    CHECK(!DrawStateA(memdc, NULL, NULL, (LPARAM)bad, 0, 0, 0, 10, 10, DST_TEXT), "DrawStateA(bad str)");
    CHECK(DrawStateW(memdc, NULL, NULL, 0, 0, 0, 0, 0, 0, DST_COMPLEX), "DrawStateW(DST_COMPLEX 0x0) should succeed");
    CHECK(!DrawStateW(memdc, NULL, NULL, 0, 0, 0, 0, 10, 10, 0x0007), "DrawStateW(invalid type)");
    DeleteDC(memdc);

    /* LookupIconIdFromDirectoryEx */
    CHECK(LookupIconIdFromDirectoryEx((PBYTE)bad, TRUE, 16, 16, 0) == 0, "LookupIconIdFromDirectoryEx(bad)");

    /* GetUpdatedClipboardFormats */
    typedef BOOL (WINAPI *pGetUpdatedClipboardFormats)(PUINT, UINT, PUINT);
    pGetUpdatedClipboardFormats fn_clip = (pGetUpdatedClipboardFormats)GetProcAddress(u32, "GetUpdatedClipboardFormats");
    if (fn_clip) CHECK(!fn_clip((PUINT)bad, 4, (PUINT)bad), "GetUpdatedClipboardFormats(bad)");

    /* SetSysColors */
    CHECK(SetSysColors(0, NULL, NULL), "SetSysColors(0) should succeed");
    CHECK(!SetSysColors(1, (const INT *)bad, (const COLORREF *)bad), "SetSysColors(bad)");

    /* Input & GUI queries with bad pointers */
    CHECK(!GetCaretPos((LPPOINT)bad), "GetCaretPos(bad)");
    CHECK(!GetKeyboardState((PBYTE)bad), "GetKeyboardState(bad)");
    CHECK(!SetKeyboardState((LPBYTE)bad), "SetKeyboardState(bad)");
    CHECK(GetKeyNameTextW(0x001E0000, (LPWSTR)bad, 16) == 0, "GetKeyNameTextW(bad)");
    SetLastError(0);
    CHECK(GetKeyNameTextA(0x001E0000, (LPSTR)bad, 16) == 0 && GetLastError() == ERROR_NOACCESS, "GetKeyNameTextA(bad)");
    CHECK(!GetCursorPos((LPPOINT)bad), "GetCursorPos(bad)");
    CHECK(!GetClipCursor((LPRECT)bad), "GetClipCursor(bad)");
    CHECK(!GetCursorInfo((PCURSORINFO)bad), "GetCursorInfo(bad)");
    CHECK(!GetGUIThreadInfo(0, (PGUITHREADINFO)bad), "GetGUIThreadInfo(bad)");
    CHECK(GetRegisteredRawInputDevices((PRAWINPUTDEVICE)bad, (PUINT)bad, sizeof(RAWINPUTDEVICE)) == (UINT)-1,
          "GetRegisteredRawInputDevices(bad)");
    CHECK(GetRawInputDeviceList((PRAWINPUTDEVICELIST)bad, (PUINT)bad, sizeof(RAWINPUTDEVICELIST)) == (UINT)-1,
          "GetRawInputDeviceList(bad)");
    CHECK(!TrackMouseEvent((LPTRACKMOUSEEVENT)bad), "TrackMouseEvent(bad)");
}

/* ---- 2. user32:resource & user32:text ---- */
static void test_resource_and_text(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    char buf[64];
    int len = LoadStringA(u32, 2, buf, sizeof(buf));
    CHECK(len == 5 && strcmp(buf, "Error") == 0, "user32 string 2 got len=%d '%s'", len, buf);
    len = LoadStringA(u32, 13, buf, sizeof(buf));
    CHECK(len > 0 && strcmp(buf, "&More Windows...") == 0, "user32 string 13 got len=%d '%s'", len, buf);
    CHECK(LoadStringA(u32, 2, buf, 0) == -1, "LoadStringA(buflen=0) should return -1");

    ACCEL acc = { 0xFF, 'A', 100 };
    HACCEL ha = CreateAcceleratorTableW(&acc, 1);
    CHECK(ha != NULL, "CreateAcceleratorTableW failed");
    if (ha) {
        ACCEL out = { 0 };
        CHECK(CopyAcceleratorTableW(ha, &out, 1) == 1 && (out.fVirt & 0x80) == 0,
              "CreateAcceleratorTableW fVirt mask got 0x%x", out.fVirt);
        DestroyAcceleratorTable(ha);
    }

    typedef UINT (WINAPI *pPrivateExtractIconsW)(LPCWSTR, int, int, int, HICON *, UINT *, UINT, UINT);
    pPrivateExtractIconsW fn_pei = (pPrivateExtractIconsW)GetProcAddress(u32, "PrivateExtractIconsW");
    if (fn_pei) {
        HICON ic = NULL;
        UINT id = 0;
        CHECK(fn_pei(L"", 0, 16, 16, &ic, &id, 1, 0) == (UINT)-1, "PrivateExtractIconsW(empty) should return -1");
        CHECK(fn_pei(L"user32.dll", 0, 16, 16, &ic, &id, 0, 0) == 0, "PrivateExtractIconsW(nIcons=0) should return 0");
    }

    HDC dc = CreateCompatibleDC(NULL);
    INT neg_tab = -80;
    DWORD ext = GetTabbedTextExtentW(dc, L"a\tb", 3, 1, &neg_tab);
    CHECK(LOWORD(ext) > 0 && HIWORD(ext) > 0, "GetTabbedTextExtentW negative tab got %u x %u", LOWORD(ext), HIWORD(ext));
    INT min_tabs[2] = { (INT)0x80000000u, 80 };
    DWORD ext2 = GetTabbedTextExtentW(dc, L"a\tb", 3, 2, min_tabs);
    CHECK(LOWORD(ext2) > 0 && HIWORD(ext2) > 0, "GetTabbedTextExtentW INT_MIN tab got %u x %u", LOWORD(ext2), HIWORD(ext2));
    TEXTMETRICW tm0 = { 0 };
    CHECK(GetTextMetricsW(dc, &tm0) &&
          GetTabbedTextExtentW(dc, L"abc", 0, 0, NULL) == (DWORD)MAKELONG(0, tm0.tmHeight),
          "GetTabbedTextExtentW(len=0) == MAKELONG(0, tmHeight)");

    WCHAR dts[32] = L"hello world test";
    RECT r = { 0, 0, 20, 20 };
    DRAWTEXTPARAMS dtp = { sizeof(dtp), 8, 0, 0, 0 };
    DrawTextExW(dc, dts, -1, &r, DT_SINGLELINE | DT_END_ELLIPSIS | DT_MODIFYSTRING | DT_CALCRECT, &dtp);
    CHECK(r.right > 0, "DrawTextExW DT_MODIFYSTRING failed");
    DeleteDC(dc);
}

/* ---- 3. user32:cursoricon ---- */
static void test_cursoricon(void)
{
    ICONINFO ii;
    HICON hico = LoadIconW(NULL, MAKEINTRESOURCEW(32512));
    CHECK(hico != NULL, "LoadIconW failed");
    if (hico && GetIconInfo(hico, &ii)) {
        if (ii.hbmColor) {
            DIBSECTION ds;
            memset(&ds, 0, sizeof(ds));
            int sz = GetObjectW(ii.hbmColor, sizeof(ds), &ds);
            CHECK(sz == sizeof(BITMAP) && ds.dsBm.bmBits == NULL,
                  "GetIconInfo hbmColor should be DDB, sz=%d bmBits=%p", sz, ds.dsBm.bmBits);
            DeleteObject(ii.hbmColor);
        }
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
    }

    struct { BITMAPINFOHEADER h; RGBQUAD c[2]; } bi;
    memset(&bi, 0, sizeof(bi));
    bi.h.biSize = sizeof(bi.h);
    bi.h.biWidth = 8;
    bi.h.biHeight = 8;
    bi.h.biPlanes = 1;
    bi.h.biBitCount = 1;
    bi.c[1].rgbRed = bi.c[1].rgbGreen = bi.c[1].rgbBlue = 255;
    void *bits = NULL;
    HBITMAP dib = CreateDIBSection(NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(dib != NULL, "CreateDIBSection 1bpp failed");
    if (dib) {
        HBITMAP ddb = (HBITMAP)CopyImage(dib, IMAGE_BITMAP, 0, 0, 0);
        CHECK(ddb != NULL, "CopyImage 1bpp DIB -> DDB failed");
        if (ddb) {
            DIBSECTION ds;
            memset(&ds, 0, sizeof(ds));
            int sz = GetObjectW(ddb, sizeof(ds), &ds);
            CHECK(sz == sizeof(BITMAP) && ds.dsBm.bmBitsPixel == 1 && ds.dsBm.bmBits == NULL,
                  "CopyImage 1bpp should yield 1bpp DDB, sz=%d bpp=%d", sz, ds.dsBm.bmBitsPixel);
            DeleteObject(ddb);
        }
        DeleteObject(dib);
    }
}

/* ---- 4. user32:dce ---- */
static void test_dce(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.style = CS_CLASSDC;
    wc.lpszClassName = "W890_ClassDC";
    RegisterClassA(&wc);

    wc.style = CS_PARENTDC;
    wc.lpszClassName = "W890_ParentDC";
    RegisterClassA(&wc);

    wc.style = 0;
    wc.lpszClassName = "W890_CacheDC";
    RegisterClassA(&wc);

    HWND h1 = CreateWindowExA(0, "W890_ClassDC", "", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND h2 = CreateWindowExA(0, "W890_ClassDC", "", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 120, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    RECT rc = { 20, 20, 30, 30 };
    MapWindowPoints(h1, NULL, (POINT *)&rc, 2);
    HRGN rgn2 = CreateRectRgnIndirect(&rc);
    HDC dc1 = GetDCEx(h1, rgn2, DCX_INTERSECTRGN | DCX_USESTYLE);
    RECT cb = { 0 };
    GetClipBox(dc1, &cb);
    CHECK(cb.left >= 20 && cb.top >= 20 && cb.right <= 30 && cb.bottom <= 30,
          "GetDCEx clip box (%ld,%ld)-(%ld,%ld)", cb.left, cb.top, cb.right, cb.bottom);

    /* Switching CS_CLASSDC to h2 preserves rgn2 even across DCX_EXCLUDERGN with NULL rgn */
    HDC dc2 = GetDCEx(h2, NULL, DCX_USESTYLE);
    CHECK(dc2 == dc1, "CS_CLASSDC should reuse HDC");
    CHECK(GetRgnBox(rgn2, &rc) != ERROR, "rgn2 must stay valid after switching classdc window");
    ReleaseDC(h2, dc2);
    dc2 = GetDCEx(h2, NULL, DCX_EXCLUDERGN | DCX_USESTYLE);
    CHECK(GetRgnBox(rgn2, &rc) != ERROR, "rgn2 must stay valid after DCX_EXCLUDERGN(NULL) on h2");
    ReleaseDC(h2, dc2);

    /* DestroyWindow(h2) clears classdc hwnd so ReleaseDC returns 0 */
    DestroyWindow(h2);
    CHECK(WindowFromDC(dc2) == NULL, "WindowFromDC after DestroyWindow(classdc) should be NULL");
    CHECK(!ReleaseDC(h2, dc2), "ReleaseDC on destroyed classdc window should return 0");
    DestroyWindow(h1);
    DeleteObject(rgn2);

    /* WS_EX_LAYOUTRTL */
    HWND hrtl = CreateWindowExA(WS_EX_LAYOUTRTL, "W890_CacheDC", "", WS_OVERLAPPED | WS_VISIBLE, 0, 0, 80, 80, NULL, NULL, wc.hInstance, NULL);
    HDC dcrtl = GetDC(hrtl);
    CHECK((GetLayout(dcrtl) & LAYOUT_RTL) != 0, "WS_EX_LAYOUTRTL DC should have LAYOUT_RTL");
    /* DestroyWindow invalidates cache DC */
    DestroyWindow(hrtl);
    CHECK(GetROP2(dcrtl) == 0, "cache DC should be invalidated on DestroyWindow");
    CHECK(!ReleaseDC(hrtl, dcrtl), "ReleaseDC on destroyed cache DC should return 0");

    /* CS_PARENTDC child draws outside child client area */
    HWND hp = CreateWindowExA(0, "W890_CacheDC", "", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 120, 120, NULL, NULL, wc.hInstance, NULL);
    HWND hc = CreateWindowExA(0, "W890_ParentDC", "", WS_CHILD | WS_VISIBLE, 50, 50, 10, 10, hp, NULL, wc.hInstance, NULL);
    HDC dcc = GetDC(hc);
    RECT crc = { 0 }, prc = { 0 };
    GetClipBox(dcc, &crc);
    MapWindowPoints(hc, hp, (POINT *)&crc, 2);
    ReleaseDC(hc, dcc);
    HDC dcp = GetDC(hp);
    GetClipBox(dcp, &prc);
    ReleaseDC(hp, dcp);
    CHECK(EqualRect(&crc, &prc), "CS_PARENTDC clip box (%ld,%ld)-(%ld,%ld) != parent (%ld,%ld)-(%ld,%ld)",
          crc.left, crc.top, crc.right, crc.bottom, prc.left, prc.top, prc.right, prc.bottom);
    DestroyWindow(hp);

    UnregisterClassA("W890_ClassDC", wc.hInstance);
    UnregisterClassA("W890_ParentDC", wc.hInstance);
    UnregisterClassA("W890_CacheDC", wc.hInstance);
}

/* ---- 5. user32:win / dialog / winstation / class ---- */
static INT_PTR CALLBACK empty_dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l) { (void)h; (void)m; (void)w; (void)l; return FALSE; }

static void test_win_dialog_winstation_class(void)
{
    HWND parent = CreateWindowExA(0, "STATIC", "", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    HWND child = CreateWindowExA(0, "STATIC", "", WS_CHILD, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, parent, NULL, NULL, NULL);
    RECT rc;
    GetWindowRect(child, &rc);
    CHECK(rc.right - rc.left == 0 && rc.bottom - rc.top == 0,
          "WS_CHILD CW_USEDEFAULT size should be 0x0, got %ldx%ld", rc.right - rc.left, rc.bottom - rc.top);

    /* WM_NCCALCSIZE clamps negative rect to non-negative */
    RECT tiny = { 10, 10, 10, 10 };
    DefWindowProcA(parent, WM_NCCALCSIZE, 0, (LPARAM)&tiny);
    CHECK(tiny.right >= tiny.left && tiny.bottom >= tiny.top,
          "WM_NCCALCSIZE negative rect (%ld,%ld)-(%ld,%ld)", tiny.left, tiny.top, tiny.right, tiny.bottom);

    /* GA_ROOTOWNER on style-stripped child returns child itself */
    CHECK(GetAncestor(child, GA_ROOTOWNER) == parent, "GA_ROOTOWNER of WS_CHILD should be parent");
    SetWindowLongA(child, GWL_STYLE, 0);
    CHECK(GetAncestor(child, GA_ROOTOWNER) == child, "GA_ROOTOWNER of style-0 child should be child");

    /* RealGetWindowClassA on standard controls */
    char cname[32] = { 0 };
    RealGetWindowClassA(parent, cname, sizeof(cname));
    CHECK(strcmp(cname, "Static") == 0, "RealGetWindowClassA(Static) got '%s'", cname);

    /* Non-child dialog gets WS_EX_CONTROLPARENT */
    struct { DLGTEMPLATE dt; WORD menu, cls, title; } tpl;
    memset(&tpl, 0, sizeof(tpl));
    tpl.dt.style = WS_POPUP;
    tpl.dt.cx = 50; tpl.dt.cy = 50;
    HWND dlg = CreateDialogIndirectParamA(GetModuleHandleA(NULL), &tpl.dt, parent, empty_dlg_proc, 0);
    CHECK(dlg != NULL, "CreateDialogIndirectParamA failed");
    if (dlg) {
        DWORD ex = (DWORD)GetWindowLongA(dlg, GWL_EXSTYLE);
        CHECK((ex & WS_EX_CONTROLPARENT) != 0, "non-child dialog missing WS_EX_CONTROLPARENT (ex=0x%lx)", ex);
        DestroyWindow(dlg);
    }

    /* SetThreadDesktop fails with ERROR_BUSY while thread owns windows */
    HDESK cur = GetThreadDesktop(GetCurrentThreadId());
    HDESK other = CreateDesktopA("W890_OtherDesk", NULL, NULL, 0, GENERIC_ALL, NULL);
    if (other) {
        SetLastError(0);
        CHECK(!SetThreadDesktop(other) && GetLastError() == ERROR_BUSY,
              "SetThreadDesktop with windows should fail ERROR_BUSY, gle=%lu", GetLastError());
        CloseDesktop(other);
    }
    (void)cur;
    DestroyWindow(parent);
}

/* ---- 6. user32:input / msg / combo / listbox ---- */
struct kstate_arg { HANDLE ev_ready, ev_go; int saw_c, saw_x; };
static DWORD WINAPI kstate_worker(void *p)
{
    struct kstate_arg *a = (struct kstate_arg *)p;
    MSG msg;
    PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE); /* ensure queue exists */
    SetEvent(a->ev_ready);
    WaitForSingleObject(a->ev_go, 2000);
    BYTE ks[256];
    GetKeyboardState(ks);
    a->saw_c = (ks['C'] & 0x80) != 0;
    a->saw_x = (GetKeyState('X') & 0x8000) != 0;
    return 0;
}

static int btn_seq[16], btn_seq_n = 0;
static WNDPROC orig_btn_proc = NULL;
static LRESULT CALLBACK btn_sub_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == BM_SETSTATE || m == WM_CAPTURECHANGED || m == WM_CTLCOLORBTN) {
        if (btn_seq_n < 16) btn_seq[btn_seq_n++] = (int)m;
    }
    return CallWindowProcA(orig_btn_proc, h, m, w, l);
}

static void test_input_msg_combo_listbox(void)
{
    /* Per-thread sync key state: SetKeyboardState does not leak to other thread;
     * keybd_event does not update foreground thread GetKeyState until PeekMessage(PM_REMOVE) */
    HWND w = CreateWindowExA(0, "STATIC", "", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    SetForegroundWindow(w);
    SetFocus(w);
    MSG msg;
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);

    struct kstate_arg arg = { CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL), -1, -1 };
    HANDLE th = CreateThread(NULL, 0, kstate_worker, &arg, 0, NULL);
    WaitForSingleObject(arg.ev_ready, 2000);

    BYTE ks[256] = { 0 };
    ks['C'] = 0x80;
    SetKeyboardState(ks);
    keybd_event('X', 0, 0, 0);
    CHECK((GetKeyState('X') & 0x8000) == 0, "main GetKeyState('X') should stay 0 before PeekMessage");
    SetEvent(arg.ev_go);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CloseHandle(arg.ev_ready);
    CloseHandle(arg.ev_go);
    CHECK(arg.saw_c == 0, "SetKeyboardState('C') leaked to worker thread");
    CHECK(arg.saw_x == 1, "worker GetKeyState('X') should pull async state");

    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    CHECK((GetKeyState('X') & 0x8000) != 0, "main GetKeyState('X') should be set after PeekMessage");
    keybd_event('X', 0, KEYEVENTF_KEYUP, 0);
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    CHECK((GetKeyState('X') & 0x8000) == 0, "main GetKeyState('X') should clear after KEYUP PeekMessage");
    DestroyWindow(w);

    /* Button WM_LBUTTONUP: BM_SETSTATE + WM_CTLCOLORBTN before WM_CAPTURECHANGED (even on parentless popup) */
    HWND btn = CreateWindowExA(0, "BUTTON", "ok", WS_POPUP | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 60, 24, NULL, NULL, NULL, NULL);
    orig_btn_proc = (WNDPROC)SetWindowLongPtrA(btn, GWLP_WNDPROC, (LONG_PTR)btn_sub_proc);
    SendMessageA(btn, WM_LBUTTONDOWN, 0, 0);
    btn_seq_n = 0;
    SendMessageA(btn, WM_LBUTTONUP, 0, 0);
    int idx_state = -1, idx_color = -1, idx_cap = -1;
    for (int i = 0; i < btn_seq_n; i++) {
        if (btn_seq[i] == BM_SETSTATE && idx_state < 0) idx_state = i;
        if (btn_seq[i] == WM_CTLCOLORBTN && idx_color < 0) idx_color = i;
        if (btn_seq[i] == WM_CAPTURECHANGED && idx_cap < 0) idx_cap = i;
    }
    CHECK(idx_state >= 0 && idx_color > idx_state && idx_cap > idx_color,
          "button WM_LBUTTONUP order state=%d color=%d cap=%d", idx_state, idx_color, idx_cap);
    DestroyWindow(btn);

    /* ComboBox: WM_LBUTTONDOWN returns 1, dropdown list height clamps to item count */
    HWND host = CreateWindowExA(0, "STATIC", "", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 300, 300, NULL, NULL, NULL, NULL);
    HWND cb = CreateWindowExA(0, "COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST, 10, 10, 120, 120, host, NULL, NULL, NULL);
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"one");
    COMBOBOXINFO cbi = { sizeof(cbi) };
    CHECK(GetComboBoxInfo(cb, &cbi), "GetComboBoxInfo failed");
    int bx = (cbi.rcButton.left + cbi.rcButton.right) / 2;
    int by = (cbi.rcButton.top + cbi.rcButton.bottom) / 2;
    CHECK(SendMessageA(cb, WM_LBUTTONDOWN, 0, MAKELPARAM(bx, by)) == 1, "ComboBox WM_LBUTTONDOWN should return 1");
    RECT lrc;
    GetClientRect(cbi.hwndList, &lrc);
    int ih = (int)SendMessageA(cbi.hwndList, LB_GETITEMHEIGHT, 0, 0);
    CHECK(lrc.bottom - lrc.top == ih, "ComboBox 1-item dropdown client height %ld != item height %d", lrc.bottom - lrc.top, ih);

    /* ListBox: LBS_MULTIPLESEL behavior preserved across SetWindowLong(GWL_STYLE) */
    HWND lb = CreateWindowExA(0, "LISTBOX", "", WS_CHILD | WS_VISIBLE | LBS_MULTIPLESEL, 10, 50, 100, 80, host, NULL, NULL, NULL);
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"item0");
    DWORD st = (DWORD)GetWindowLongA(lb, GWL_STYLE);
    SetWindowLongA(lb, GWL_STYLE, (LONG)(st & ~LBS_MULTIPLESEL));
    CHECK(SendMessageA(lb, LB_SETSEL, TRUE, 0) != LB_ERR, "LBS_MULTIPLESEL behavior should remain frozen across GWL_STYLE");
    DestroyWindow(host);
}

int main(void)
{
    test_matrix_probes();
    test_resource_and_text();
    test_cursoricon();
    test_dce();
    test_win_dialog_winstation_class();
    test_input_msg_combo_listbox();
    if (fails) {
        printf("WAVE_890 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_890 OK\n");
    return 0;
}
