/*
 * Wave 1242: Win11 26100 user32 conformance burn-down regression test.
 * Pins all regression fixes & high-leverage Win11 parity fixes across
 * user32:input, scroll, sysparams, winstation, class, win, and msg.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_pass, g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

#ifndef PW_CLIENTONLY
#define PW_CLIENTONLY 0x00000001
#endif
#ifndef PW_RENDERFULLCONTENT
#define PW_RENDERFULLCONTENT 0x00000002
#endif
#ifndef PRF_CHECKVISIBLE
#define PRF_CHECKVISIBLE 0x00000001L
#define PRF_NONCLIENT    0x00000002L
#define PRF_CLIENT       0x00000004L
#define PRF_ERASEBKGND   0x00000008L
#define PRF_CHILDREN     0x00000010L
#endif
#ifndef ICON_SMALL2
#define ICON_SMALL2 2
#endif
#ifndef SPI_GETFOREGROUNDLOCKTIMEOUT
#define SPI_GETFOREGROUNDLOCKTIMEOUT 0x2000
#define SPI_SETFOREGROUNDLOCKTIMEOUT 0x2001
#endif
#ifndef SPI_GETFONTSMOOTHINGTYPE
#define SPI_GETFONTSMOOTHINGTYPE        0x200A
#define SPI_SETFONTSMOOTHINGTYPE        0x200B
#define SPI_GETFONTSMOOTHINGCONTRAST    0x200C
#define SPI_SETFONTSMOOTHINGCONTRAST    0x200D
#define SPI_GETFONTSMOOTHINGORIENTATION 0x2012
#define SPI_SETFONTSMOOTHINGORIENTATION 0x2013
#endif
#ifndef STATE_SYSTEM_UNAVAILABLE
#define STATE_SYSTEM_UNAVAILABLE 0x00000001
#endif
#ifndef OBJID_HSCROLL
#define OBJID_HSCROLL ((LONG)0xFFFFFFFA)
#define OBJID_VSCROLL ((LONG)0xFFFFFFFB)
#endif

static int g_wm_print_got_clip, g_wm_print_calls;
static RECT g_wm_print_clip_rect;
static int g_print_wnd_bad_msg;
static int g_copydata_ok;

static LRESULT CALLBACK wm_print_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PRINT) {
        HDC dc = (HDC)wp;
        HRGN rgn = CreateRectRgn(0, 0, 1, 1);
        g_wm_print_got_clip = GetClipRgn(dc, rgn);
        if (g_wm_print_got_clip == 1) GetRgnBox(rgn, &g_wm_print_clip_rect);
        DeleteObject(rgn);
        HBRUSH br = CreateSolidBrush(RGB(255, 0, 0));
        RECT r = { 0, 0, 2, 2 };
        FillRect(dc, &r, br);
        DeleteObject(br);
        g_wm_print_calls++;
        return 0;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static LRESULT CALLBACK print_wnd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        RECT r;
        GetClientRect(h, &r);
        HBRUSH br = CreateSolidBrush(RGB(255, 0, 0));
        FillRect(dc, &r, br);
        DeleteObject(br);
        EndPaint(h, &ps);
        return 0;
    }
    if (m == WM_PRINT || m == WM_PRINTCLIENT) {
        g_print_wnd_bad_msg++;
    }
    if (m == WM_COPYDATA) {
        const COPYDATASTRUCT *cds = (const COPYDATASTRUCT *)lp;
        if (cds && cds->dwData == 0x1242u && cds->cbData == (64u << 20) && cds->lpData) {
            const BYTE *p = (const BYTE *)cds->lpData;
            if (p[0] == 0x5A && p[(64u << 20) - 1] == 0xA5 && p[12345] == 0x3C) {
                g_copydata_ok = 1;
                return 1;
            }
        }
        return 0;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static WNDPROC g_orig_btn_proc;
static LRESULT CALLBACK sub_btn_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return CallWindowProcA(g_orig_btn_proc, h, m, wp, lp);
}

static int run_child_mode(const char *mode, const char *arg)
{
    HWND target = (HWND)(uintptr_t)strtoull(arg, NULL, 16);
    if (!strcmp(mode, "scroll_read")) {
        SCROLLINFO si = { sizeof(si), SIF_ALL };
        if (!GetScrollInfo(target, SB_HORZ, &si)) return 10;
        if (si.nMin != 1 || si.nMax != 10 || si.nPage != 3 || si.nPos != 4) return 11;
        SCROLLBARINFO sbi = { sizeof(sbi) };
        if (!GetScrollBarInfo(target, OBJID_HSCROLL, &sbi)) return 12;
        if (sbi.rcScrollBar.right - sbi.rcScrollBar.left <= sbi.rcScrollBar.bottom - sbi.rcScrollBar.top) return 13;
        if (sbi.rgstate[0] != 0) return 14;
        return 0;
    }
    if (!strcmp(mode, "scroll_write")) {
        SCROLLINFO si = { sizeof(si), SIF_POS, 0, 0, 0, 7, 0 };
        if (!SetScrollInfo(target, SB_HORZ, &si, FALSE)) return 20;
        if (!EnableScrollBar(target, SB_HORZ, ESB_DISABLE_BOTH)) return 21;
        SCROLLBARINFO sbi = { sizeof(sbi) };
        if (!GetScrollBarInfo(target, OBJID_HSCROLL, &sbi)) return 22;
        if (sbi.rgstate[0] != STATE_SYSTEM_UNAVAILABLE) return 23;
        if (!ShowScrollBar(target, SB_VERT, FALSE)) return 24;
        return 0;
    }
    if (!strcmp(mode, "real_class")) {
        char buf[64] = { 0 };
        UINT n = RealGetWindowClassA(target, buf, sizeof(buf));
        if (n == 0 || strcmp(buf, "Button") != 0) return 30;
        return 0;
    }
    if (!strcmp(mode, "copydata_64m")) {
        size_t sz = 64u << 20;
        BYTE *buf = (BYTE *)malloc(sz);
        if (!buf) return 40;
        memset(buf, 0x11, sz);
        buf[0] = 0x5A; buf[12345] = 0x3C; buf[sz - 1] = 0xA5;
        COPYDATASTRUCT cds = { 0x1242u, (DWORD)sz, buf };
        LRESULT r = SendMessageA(target, WM_COPYDATA, 0, (LPARAM)&cds);
        free(buf);
        return r == 1 ? 0 : 41;
    }
    return 99;
}

static DWORD spawn_and_pump(const char *exe, const char *mode, HWND target, BOOL pump)
{
    char cmd[MAX_PATH * 2];
    snprintf(cmd, sizeof(cmd), "\"%s\" %s %p", exe, mode, (void *)target);
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return 0xFFFFFFFFu;
    if (pump) {
        DWORD t0 = GetTickCount();
        while (GetTickCount() - t0 < 15000) {
            DWORD w = MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 500, QS_ALLINPUT);
            if (w == WAIT_OBJECT_0) break;
            MSG msg;
            while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageA(&msg);
            }
        }
    } else {
        WaitForSingleObject(pi.hProcess, 15000);
    }
    DWORD ec = 0xFFFFFFFEu;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ec;
}

static void test_input_and_spi(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef INT (WINAPI *sdn_t)(HWND);
    sdn_t pSdn = (sdn_t)(void *)GetProcAddress(u32, (LPCSTR)2582);
    CHECK(pSdn != NULL, "ScheduleDispatchNotification ordinal 2582 exported");
    if (pSdn) {
        HWND h = CreateWindowA("Static", "", WS_POPUP, 0, 0, 20, 20, NULL, NULL, NULL, NULL);
        CHECK(pSdn(NULL) == 0, "ScheduleDispatchNotification(NULL) == 0");
        CHECK(pSdn(h) == 2, "ScheduleDispatchNotification(hwnd) == 2");
        DestroyWindow(h);
        CHECK(pSdn(h) == 0, "ScheduleDispatchNotification(destroyed) == 0");
    }

    /* SPI_GET/SETFOREGROUNDLOCKTIMEOUT */
    DWORD old_to = 0xdeadbeef, cur_to = 0xdeadbeef;
    CHECK(SystemParametersInfoA(SPI_GETFOREGROUNDLOCKTIMEOUT, 0, &old_to, 0) && old_to == 200000,
          "SPI_GETFOREGROUNDLOCKTIMEOUT default=%lu", (unsigned long)old_to);
    SetLastError(0);
    CHECK(!SystemParametersInfoA(SPI_GETFOREGROUNDLOCKTIMEOUT, 1, &cur_to, 0) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "SPI_GETFOREGROUNDLOCKTIMEOUT bad uiParam");
    CHECK(SystemParametersInfoA(SPI_SETFOREGROUNDLOCKTIMEOUT, 0, (void *)(uintptr_t)12345, SPIF_UPDATEINIFILE),
          "SPI_SETFOREGROUNDLOCKTIMEOUT 12345");
    CHECK(SystemParametersInfoA(SPI_GETFOREGROUNDLOCKTIMEOUT, 0, &cur_to, 0) && cur_to == 12345,
          "SPI_GETFOREGROUNDLOCKTIMEOUT readback=%lu", (unsigned long)cur_to);
    CHECK(SystemParametersInfoA(SPI_SETFOREGROUNDLOCKTIMEOUT, 0, (void *)(uintptr_t)old_to, SPIF_UPDATEINIFILE),
          "SPI_SETFOREGROUNDLOCKTIMEOUT restore");

    /* Font smoothing registry DWORD persistence & SPI_SETFONTSMOOTHINGORIENTATION non-zero uiParam */
    DWORD old_orient = 1;
    SystemParametersInfoA(SPI_GETFONTSMOOTHINGORIENTATION, 0, &old_orient, 0);
    CHECK(SystemParametersInfoA(SPI_SETFONTSMOOTHINGTYPE, 0, (void *)(uintptr_t)2, SPIF_UPDATEINIFILE),
          "SPI_SETFONTSMOOTHINGTYPE");
    CHECK(SystemParametersInfoA(SPI_SETFONTSMOOTHINGCONTRAST, 0, (void *)(uintptr_t)1400, SPIF_UPDATEINIFILE),
          "SPI_SETFONTSMOOTHINGCONTRAST");
    CHECK(SystemParametersInfoA(SPI_SETFONTSMOOTHINGORIENTATION, 0, (void *)(uintptr_t)1, SPIF_UPDATEINIFILE),
          "SPI_SETFONTSMOOTHINGORIENTATION");
    HKEY hk = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Control Panel\\Desktop", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        DWORD v = 0, ty = 0, cb = sizeof(v);
        CHECK(RegQueryValueExA(hk, "FontSmoothingType", NULL, &ty, (BYTE *)&v, &cb) == ERROR_SUCCESS &&
              ty == REG_DWORD && v == 2, "reg FontSmoothingType=%lu", (unsigned long)v);
        cb = sizeof(v);
        CHECK(RegQueryValueExA(hk, "FontSmoothingGamma", NULL, &ty, (BYTE *)&v, &cb) == ERROR_SUCCESS &&
              ty == REG_DWORD && v == 1400, "reg FontSmoothingGamma=%lu", (unsigned long)v);
        cb = sizeof(v);
        CHECK(RegQueryValueExA(hk, "FontSmoothingOrientation", NULL, &ty, (BYTE *)&v, &cb) == ERROR_SUCCESS &&
              ty == REG_DWORD && v == 1, "reg FontSmoothingOrientation=%lu", (unsigned long)v);
        RegCloseKey(hk);
    } else {
        CHECK(0, "open Control Panel\\Desktop");
    }
    CHECK(SystemParametersInfoA(SPI_SETFONTSMOOTHINGORIENTATION, old_orient, 0, SPIF_UPDATEINIFILE),
          "SPI_SETFONTSMOOTHINGORIENTATION restore with uiParam!=0");

    /* AdjustWindowRectExForDpi matches WM_NCCALCSIZE for subsystem < 6 */
    typedef BOOL (WINAPI *adjdpi_t)(LPRECT, DWORD, BOOL, DWORD, UINT);
    adjdpi_t pAdj = (adjdpi_t)(void *)GetProcAddress(u32, "AdjustWindowRectExForDpi");
    if (pAdj) {
        HWND hw = CreateWindowA("Static", "t", WS_OVERLAPPEDWINDOW, 100, 100, 295, 303, NULL, NULL, NULL, NULL);
        RECT wr, cr, adj = { 0, 0, 0, 0 };
        GetWindowRect(hw, &wr);
        GetClientRect(hw, &cr);
        pAdj(&adj, WS_OVERLAPPEDWINDOW, FALSE, 0, 96);
        LONG exp_w = (wr.right - wr.left) - (adj.right - adj.left);
        LONG exp_h = (wr.bottom - wr.top) - (adj.bottom - adj.top);
        CHECK(cr.right == exp_w && cr.bottom == exp_h,
              "AdjustWindowRectExForDpi client %ldx%ld vs %ldx%ld", cr.right, cr.bottom, exp_w, exp_h);
        DestroyWindow(hw);
    }

    /* SM_CXMAXTRACK / SM_CYMAXTRACK & HWND_MESSAGE root rect */
    int cxmax = GetSystemMetrics(SM_CXMAXTRACK), cymax = GetSystemMetrics(SM_CYMAXTRACK);
    int cxscr = GetSystemMetrics(SM_CXSCREEN), cyscr = GetSystemMetrics(SM_CYSCREEN);
    CHECK(cxmax > cxscr && cxmax <= cxscr + 32, "SM_CXMAXTRACK=%d (scr=%d)", cxmax, cxscr);
    CHECK(cymax > cyscr && cymax <= cyscr + 32, "SM_CYMAXTRACK=%d (scr=%d)", cymax, cyscr);
    HWND mw = CreateWindowA("Static", "m", WS_CHILD, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    RECT mrr = { 0 };
    CHECK(GetWindowRect(GetAncestor(mw, GA_PARENT), &mrr) &&
          mrr.left == 0 && mrr.top == 0 && mrr.right == 100 && mrr.bottom == 100,
          "HWND_MESSAGE rect (%ld,%ld)-(%ld,%ld)", mrr.left, mrr.top, mrr.right, mrr.bottom);
    DestroyWindow(mw);

    /* EnumDisplaySettingsExA/W invalid device preserves LastError & small dmSize */
    DEVMODEA dm = { 0 };
    dm.dmSize = sizeof(dm);
    SetLastError(0xdeadbeef);
    CHECK(!EnumDisplaySettingsA("no_such_device_xyz", ENUM_CURRENT_SETTINGS, &dm) &&
          GetLastError() == 0xdeadbeef, "EnumDisplaySettingsA invalid device GLE=%#lx", GetLastError());
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = (WORD)FIELD_OFFSET(DEVMODEA, dmFields);
    CHECK(EnumDisplaySettingsExA(NULL, ENUM_CURRENT_SETTINGS, &dm, 0) &&
          dm.dmSize == FIELD_OFFSET(DEVMODEA, dmFields) && dm.dmFields == 0,
          "EnumDisplaySettingsExA small dmSize=%u fields=%#lx", dm.dmSize, dm.dmFields);
    memset(&dm, 0, sizeof(dm));
    dm.dmSize = (WORD)(FIELD_OFFSET(DEVMODEA, dmFields) + 1);
    CHECK(EnumDisplaySettingsExA(NULL, ENUM_CURRENT_SETTINGS, &dm, 0) &&
          dm.dmSize == FIELD_OFFSET(DEVMODEA, dmFields) + 1 &&
          (dm.dmFields & (DM_POSITION | DM_DISPLAYORIENTATION | DM_PELSWIDTH)) == (DM_POSITION | DM_DISPLAYORIENTATION) &&
          dm.dmPelsWidth == 0,
          "EnumDisplaySettingsExA dmFields+1 fields=%#lx w=%lu", dm.dmFields, dm.dmPelsWidth);
}

static void test_scroll_and_xproc(const char *exe)
{
    /* CreateWindowEx clamps overlapped window to SM_CXMINTRACK so MoveWindow preserves scrollbar width */
    HWND h = CreateWindowExA(0, "Static", "sb", WS_OVERLAPPEDWINDOW | WS_HSCROLL | WS_VSCROLL,
                             60, 60, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "create scroll test window");
    RECT wr = { 0 };
    GetWindowRect(h, &wr);
    CHECK(wr.right - wr.left >= GetSystemMetrics(SM_CXMINTRACK),
          "CreateWindowEx clamped width=%ld min=%d", wr.right - wr.left, GetSystemMetrics(SM_CXMINTRACK));
    SCROLLBARINFO sbi1 = { sizeof(sbi1) }, sbi2 = { sizeof(sbi2) };
    ShowWindow(h, SW_SHOW);
    CHECK(GetScrollBarInfo(h, OBJID_HSCROLL, &sbi1), "GetScrollBarInfo before move");
    MoveWindow(h, wr.left + 5, wr.top + 5, wr.right - wr.left, wr.bottom - wr.top, TRUE);
    CHECK(GetScrollBarInfo(h, OBJID_HSCROLL, &sbi2), "GetScrollBarInfo after move");
    OffsetRect(&sbi1.rcScrollBar, 5, 5);
    CHECK(EqualRect(&sbi1.rcScrollBar, &sbi2.rcScrollBar), "GetScrollBarInfo shifted cleanly");

    SCROLLINFO si = { sizeof(si), SIF_RANGE | SIF_PAGE | SIF_POS, 1, 10, 3, 4, 0 };
    SetScrollInfo(h, SB_HORZ, &si, FALSE);
    HMENU hm = CreateMenu();
    AppendMenuA(hm, MF_STRING, 1, "File");
    SetMenu(h, hm);
    CHECK(spawn_and_pump(exe, "scroll_read", h, FALSE) == 0, "xproc scroll_read without message pump (with menu)");
    CHECK(spawn_and_pump(exe, "scroll_write", h, TRUE) == 0, "xproc scroll_write with message pump");
    SCROLLINFO si2 = { sizeof(si2), SIF_POS };
    CHECK(GetScrollInfo(h, SB_HORZ, &si2) && si2.nPos == 7, "xproc SetScrollInfo applied pos=%d", si2.nPos);
    CHECK((GetWindowLongA(h, GWL_STYLE) & WS_VSCROLL) == 0, "xproc ShowScrollBar(FALSE) hid VSCROLL");
    DestroyWindow(h);
}

static void test_classes(const char *exe)
{
    HINSTANCE hinst = GetModuleHandleA(NULL);
    HMODULE u32 = GetModuleHandleA("user32.dll");

    /* RegisterClass rejects user32 hInstance */
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = u32;
    wc.lpszClassName = "W1242BadU32Cls";
    SetLastError(0);
    CHECK(!RegisterClassA(&wc) && GetLastError() == ERROR_INVALID_PARAMETER,
          "RegisterClassA(user32) rejected gle=%lu", GetLastError());

    /* Class atom resolvable via GetClipboardFormatNameA until unregistered */
    wc.hInstance = hinst;
    wc.lpszClassName = "W1242AtomCls";
    ATOM a = RegisterClassA(&wc);
    CHECK(a != 0, "RegisterClassA W1242AtomCls");
    char namebuf[64] = { 0 };
    CHECK(GetClipboardFormatNameA(a, namebuf, sizeof(namebuf)) == (int)strlen("W1242AtomCls") &&
          strcmp(namebuf, "W1242AtomCls") == 0, "GetClipboardFormatNameA class atom='%s'", namebuf);
    CHECK(UnregisterClassA("W1242AtomCls", hinst), "UnregisterClassA W1242AtomCls");
    CHECK(GetClipboardFormatNameA(a, namebuf, sizeof(namebuf)) == 0, "unregistered class atom gone");

    /* Integral atom class (#1234) */
    wc.lpszClassName = MAKEINTRESOURCEA(1234);
    ATOM ai = RegisterClassA(&wc);
    CHECK(ai == 1234, "integral class atom=%u", ai);
    CHECK(UnregisterClassA("#1234", hinst), "unregister #1234");

    /* ActCtx versioned window class redirection */
    static const char manifest[] =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity version=\"4.3.2.1\" name=\"W1242.Test\" type=\"win32\" />"
        "<file name=\"w1242.exe\"><windowClass>W1242VerCls</windowClass></file>"
        "</assembly>";
    char path[MAX_PATH];
    GetTempPathA(sizeof(path) - 32, path);
    strcat(path, "w1242_actctx.manifest");
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(f, manifest, (DWORD)strlen(manifest), &nw, NULL);
        CloseHandle(f);
        ACTCTXA ac = { sizeof(ac) };
        ac.lpSource = path;
        HANDLE ctx = CreateActCtxA(&ac);
        DeleteFileA(path);
        CHECK(ctx != INVALID_HANDLE_VALUE, "CreateActCtxA");
        if (ctx != INVALID_HANDLE_VALUE) {
            ULONG_PTR cookie = 0;
            CHECK(ActivateActCtx(ctx, &cookie), "ActivateActCtx");
            wc.lpszClassName = "W1242VerCls";
            ATOM va = RegisterClassA(&wc);
            CHECK(va != 0, "RegisterClassA versioned");
            CHECK(GetClipboardFormatNameA(va, namebuf, sizeof(namebuf)) > 0 && strcmp(namebuf, "W1242VerCls") == 0,
                  "versioned atom base name='%s'", namebuf);
            WNDCLASSA out = { 0 };
            CHECK(GetClassInfoA(hinst, "W1242VerCls", &out) == va, "GetClassInfoA active base");
            CHECK(GetClassInfoA(hinst, "4.3.2.1!W1242VerCls", &out) == va, "GetClassInfoA active versioned");
            HWND vh = CreateWindowA("W1242VerCls", "vt", WS_POPUP, 0, 0, 10, 10, NULL, NULL, hinst, NULL);
            CHECK(vh != NULL, "CreateWindowA versioned");
            CHECK(FindWindowExA(NULL, NULL, "W1242VerCls", "vt") == vh, "FindWindowEx base");
            CHECK(FindWindowExA(NULL, NULL, "4.3.2.1!W1242VerCls", "vt") == NULL, "FindWindowEx versioned NULL");
            DestroyWindow(vh);
            CHECK(DeactivateActCtx(0, cookie), "DeactivateActCtx");
            CHECK(!GetClassInfoA(hinst, "W1242VerCls", &out), "GetClassInfoA inactive base fails");
            CHECK(GetClassInfoA(hinst, "4.3.2.1!W1242VerCls", &out) == va, "GetClassInfoA inactive versioned");
            CHECK(!UnregisterClassA("W1242VerCls", hinst), "UnregisterClassA inactive base fails");
            CHECK(UnregisterClassA("4.3.2.1!W1242VerCls", hinst), "UnregisterClassA inactive versioned");
            ReleaseActCtx(ctx);
        }
    }

    /* Cross-process RealGetWindowClass on subclassed Button */
    WNDCLASSA bwc = { 0 };
    CHECK(GetClassInfoA(NULL, "Button", &bwc), "GetClassInfoA Button");
    g_orig_btn_proc = bwc.lpfnWndProc;
    bwc.lpfnWndProc = sub_btn_proc;
    bwc.hInstance = hinst;
    bwc.lpszClassName = "W1242SubBtn";
    CHECK(RegisterClassA(&bwc) != 0, "RegisterClassA W1242SubBtn");
    HWND bh = CreateWindowA("W1242SubBtn", "b", WS_POPUP, 0, 0, 20, 20, NULL, NULL, hinst, NULL);
    CHECK(bh != NULL, "create W1242SubBtn");
    CHECK(spawn_and_pump(exe, "real_class", bh, FALSE) == 0, "xproc RealGetWindowClass Button");
    DestroyWindow(bh);
    UnregisterClassA("W1242SubBtn", hinst);
}

static void test_win_and_msg(const char *exe)
{
    HINSTANCE hinst = GetModuleHandleA(NULL);
    HMODULE u32 = GetModuleHandleA("user32.dll");

    /* InternalGetWindowIcon returns fresh copy + validates iconType */
    typedef HICON (WINAPI *igwi_t)(HWND, UINT);
    igwi_t pIgwi = (igwi_t)(void *)GetProcAddress(u32, "InternalGetWindowIcon");
    HWND h = CreateWindowA("Static", "ic", WS_OVERLAPPEDWINDOW, 100, 100, 200, 150, NULL, NULL, hinst, NULL);
    if (pIgwi) {
        HICON i1 = pIgwi(h, ICON_BIG), i2 = pIgwi(h, ICON_BIG);
        CHECK(i1 && i2 && i1 != i2, "InternalGetWindowIcon fresh copy");
        CHECK(DestroyIcon(i1) && DestroyIcon(i2), "DestroyIcon both copies");
        SetLastError(0);
        CHECK(!pIgwi(h, 0xdeadbeef) && GetLastError() == ERROR_INVALID_PARAMETER, "InternalGetWindowIcon bad type");
    }

    /* GetWindowWord / SetWindowWord GWLP_USERDATA vs invalid indices */
#ifdef _WIN64
    SetWindowLongPtrA(h, GWLP_USERDATA, ((LONG_PTR)1 << 32) | 123);
    CHECK(GetWindowWord(h, GWLP_USERDATA) == 123, "GetWindowWord USERDATA x64");
    CHECK(SetWindowWord(h, GWLP_USERDATA, 124) == 123, "SetWindowWord USERDATA x64 old");
    CHECK(GetWindowLongPtrA(h, GWLP_USERDATA) == 124, "SetWindowWord USERDATA clears upper 32 bits (Win11 26100 win.c:7241)");
#endif
    SetWindowLongPtrA(h, GWLP_USERDATA, (LONG_PTR)0x0001007Bu);
    CHECK(GetWindowWord(h, GWLP_USERDATA) == 0x007Bu, "GetWindowWord USERDATA");
    CHECK(SetWindowWord(h, GWLP_USERDATA, 0x007Cu) == 0x007Bu, "SetWindowWord USERDATA old");
    CHECK(GetWindowLongA(h, GWLP_USERDATA) == 0x0001007C, "GetWindowLongA USERDATA high word preserved");
    SetLastError(0);
    CHECK(GetWindowWord(h, GWL_ID) == 0 && GetLastError() == ERROR_INVALID_INDEX, "GetWindowWord GWL_ID invalid");
    SetLastError(0);
    CHECK(SetWindowWord(h, GWL_ID, 5) == 0 && GetLastError() == ERROR_INVALID_INDEX, "SetWindowWord GWL_ID invalid");

    /* Minimize / Maximize / Placement / SetForegroundWindow(desktop) */
    ShowWindow(h, SW_SHOW);
    SetForegroundWindow(h);
    CHECK(GetForegroundWindow() == h, "foreground is h");
    CHECK(SetForegroundWindow(GetDesktopWindow()) && GetForegroundWindow() != h,
          "SetForegroundWindow(desktop) succeeds and clears foreground");
    ShowWindow(h, SW_MINIMIZE);
    RECT mr = { 0 }, cr = { 0 };
    GetWindowRect(h, &mr); GetClientRect(h, &cr);
    CHECK(mr.left == -32000 && mr.top == -32000 && mr.right == -32000 + 160 && mr.bottom == -32000 + 28,
          "minimized rect (%ld,%ld)-(%ld,%ld)", mr.left, mr.top, mr.right, mr.bottom);
    CHECK(cr.right == 0 && cr.bottom == 0, "minimized client empty");
    SetWindowPos(h, NULL, 0, 0, 400, 400, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    GetWindowRect(h, &mr);
    CHECK(mr.right - mr.left == 160 && mr.bottom - mr.top == 28, "minimized SetWindowPos no resize");
    WINDOWPLACEMENT wp = { sizeof(wp) };
    CHECK(GetWindowPlacement(h, &wp) && wp.ptMinPosition.x == -32000 && wp.ptMinPosition.y == -32000,
          "GetWindowPlacement ptMinPosition");
    ShowWindow(h, SW_RESTORE);
    CHECK(GetWindowPlacement(h, &wp) && wp.ptMinPosition.x == -32000 && wp.ptMinPosition.y == -32000,
          "ptMinPosition persists after restore");
    DestroyWindow(h);

    /* SetFocus on child activates inactive parent + desktop error code */
    HWND par = CreateWindowA("Static", "p", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 200, 200, NULL, NULL, hinst, NULL);
    HWND ch  = CreateWindowA("Static", "c", WS_CHILD | WS_VISIBLE, 10, 10, 50, 50, par, NULL, hinst, NULL);
    SetFocus(NULL);
    SetActiveWindow(NULL);
    HWND oldf = SetFocus(ch);
    CHECK(oldf == NULL && GetActiveWindow() == par && GetFocus() == ch,
          "SetFocus(child) activated parent oldf=%p act=%p foc=%p", oldf, GetActiveWindow(), GetFocus());
    SetLastError(0);
    CHECK(SetFocus(GetDesktopWindow()) == NULL && GetLastError() == ERROR_ACCESS_DENIED,
          "SetFocus(desktop) ERROR_ACCESS_DENIED gle=%lu", GetLastError());
    SetLastError(0xdeadbeef);
    CHECK(SetActiveWindow(GetDesktopWindow()) == NULL && GetLastError() == 0xdeadbeef,
          "SetActiveWindow(desktop) preserves LastError=%#lx", GetLastError());
    DestroyWindow(par);

    /* DefWindowProc(WM_PRINT) + PrintWindow + 64 MiB WM_COPYDATA */
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = wm_print_child_proc;
    wc.hInstance = hinst;
    wc.lpszClassName = "W1242WmPrintChild";
    RegisterClassA(&wc);
    wc.lpfnWndProc = print_wnd_proc;
    wc.lpszClassName = "W1242PrintWnd";
    RegisterClassA(&wc);

    HWND pw = CreateWindowA("W1242PrintWnd", "pw", WS_POPUP, 0, 0, 100, 100, NULL, NULL, hinst, NULL);
    HWND pc = CreateWindowA("W1242WmPrintChild", "pc", WS_CHILD | WS_VISIBLE, 50, 50, 50, 50, pw, NULL, hinst, NULL);
    HDC sdc = GetDC(pw);
    HDC mdc = CreateCompatibleDC(sdc);
    HBITMAP bmp = CreateCompatibleBitmap(sdc, 100, 100);
    HGDIOBJ obmp = SelectObject(mdc, bmp);

    CHECK(DefWindowProcA(pw, WM_PRINT, (WPARAM)mdc, 0) == 1, "DefWindowProc WM_PRINT flags=0 -> 1");
    CHECK(DefWindowProcA(pw, WM_PRINT, (WPARAM)mdc, PRF_CHECKVISIBLE) == 0, "WM_PRINT invisible PRF_CHECKVISIBLE -> 0");
    g_wm_print_calls = 0; g_wm_print_got_clip = 0;
    PatBlt(mdc, 0, 0, 100, 100, BLACKNESS);
    CHECK(DefWindowProcA(pw, WM_PRINT, (WPARAM)mdc, PRF_CLIENT | PRF_CHILDREN) == 1 &&
          g_wm_print_calls == 1 && g_wm_print_got_clip == 1 &&
          g_wm_print_clip_rect.left == 50 && g_wm_print_clip_rect.top == 50 &&
          GetPixel(mdc, 50, 50) == RGB(255, 0, 0),
          "WM_PRINT PRF_CLIENT|PRF_CHILDREN clipped & drew child");
    DestroyWindow(pc);

    /* PrintWindow parameter checks & visible/invisible rendering */
    CHECK(!PrintWindow(NULL, mdc, 0), "PrintWindow NULL hwnd");
    CHECK(PrintWindow(pw, NULL, 0), "PrintWindow NULL dc");
    CHECK(!PrintWindow(pw, NULL, 0x4), "PrintWindow invalid flags 0x4");
    HBRUSH gbr = CreateSolidBrush(RGB(0, 255, 0));
    RECT full = { 0, 0, 100, 100 };
    FillRect(mdc, &full, gbr);
    CHECK(PrintWindow(pw, mdc, 0) && GetPixel(mdc, 50, 50) == RGB(0, 0, 0), "PrintWindow invisible -> black");
    ShowWindow(pw, SW_SHOW);
    FillRect(mdc, &full, gbr);
    g_print_wnd_bad_msg = 0;
    CHECK(PrintWindow(pw, mdc, PW_CLIENTONLY) && GetPixel(mdc, 10, 10) == RGB(255, 0, 0) && g_print_wnd_bad_msg == 0,
          "PrintWindow visible client red, no WM_PRINT");

    /* Cross-process 64 MiB WM_COPYDATA */
    g_copydata_ok = 0;
    CHECK(spawn_and_pump(exe, "copydata_64m", pw, TRUE) == 0 && g_copydata_ok == 1,
          "xproc 64 MiB WM_COPYDATA");

    DeleteObject(gbr);
    SelectObject(mdc, obmp);
    DeleteObject(bmp);
    DeleteDC(mdc);
    ReleaseDC(pw, sdc);
    DestroyWindow(pw);
    UnregisterClassA("W1242WmPrintChild", hinst);
    UnregisterClassA("W1242PrintWnd", hinst);
}

int main(int argc, char **argv)
{
    if (argc >= 3) return run_child_mode(argv[1], argv[2]);
    char exe[MAX_PATH] = { 0 };
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    test_input_and_spi();
    test_scroll_and_xproc(exe);
    test_classes(exe);
    test_win_and_msg(exe);
    if (g_fail) {
        fprintf(stderr, "WAVE_1242 FAILED (%d fail, %d pass)\n", g_fail, g_pass);
        return 1;
    }
    printf("WAVE_1242 OK (%d checks)\n", g_pass);
    return 0;
}
