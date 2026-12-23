/*
 * sweep131_oracle.c - suite "q1440gui3": the values behind the red test lines of windows, drawing, COM, media and network
 * (scans/red-tests-causes.md section 7, questions 17 to 28), and drawing into DIB sections whose pages are read-only,
 * not accessible or guarded, private and in a file mapping. Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <commctrl.h>
#include <ole2.h>
#include <oleauto.h>
#include <wininet.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "uuid.lib")
#endif
static void pump(DWORD ms)
{
    ULONGLONG end = GetTickCount64() + ms;
    MSG m;
    for (;;) {
        ULONGLONG now = GetTickCount64();
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if (now >= end) return;
        MsgWaitForMultipleObjects(0, NULL, FALSE, (DWORD)(end - now), QS_ALLINPUT);
    }
}

/* ==== 17. user32_585:81: what a child window sees when the thread of its parent ends ==== */
static volatile LONG g_n;
static struct { HWND h; UINT m; DWORD tid; } g_seen[64];
static struct { HWND top, child, owned, msgonly, grand; HANDLE made, go; int exit; } te;
static DWORD g_main;
static LRESULT CALLBACK log_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (te.go && WaitForSingleObject(te.go, 0) == 0 && m != WM_TIMER) { LONG i = InterlockedIncrement(&g_n) - 1; if (i < 64) { g_seen[i].h = h; g_seen[i].m = m; g_seen[i].tid = GetCurrentThreadId(); } }
    return DefWindowProcW(h, m, w, l);
}
static HWND mk(const WCHAR *c, DWORD style, HWND parent) { return CreateWindowExW(0, c, L"t", style, 0, 0, 100, 100, parent, NULL, NULL, NULL); }
static DWORD WINAPI windows_thread(void *a)
{
    (void)a;
    te.top = mk(L"q1440thread", WS_OVERLAPPEDWINDOW | WS_VISIBLE, NULL);
    te.child = mk(L"q1440thread", WS_CHILD | WS_VISIBLE, te.top);
    te.owned = mk(L"q1440thread", WS_POPUP, te.top);
    te.msgonly = mk(L"q1440thread", 0, HWND_MESSAGE);
    SetTimer(te.top, 1, 10, NULL);
    OpenClipboard(NULL);
    SetEvent(te.made);
    WaitForSingleObject(te.go, 10000);
    if (te.exit) ExitThread(3);
    return 0;
}
static void grp_parent(int arg)
{
    static const char *const n[] = { "user32_585.child_of_top", "visible_child", "child_of_child", "popup_owned_by_top", "child_of_top.ExitThread", "child_of_top.TerminateThread", "child_with_own_child", "child_of_top.no_pump" };
    WNDCLASSW c;
    int i;
    (void)arg;
    memset(&c, 0, sizeof c); c.lpfnWndProc = log_proc; c.hInstance = GetModuleHandleW(NULL);
    c.lpszClassName = L"q1440thread"; RegisterClassW(&c);
    c.lpszClassName = L"q1440child"; RegisterClassW(&c);
    g_main = GetCurrentThreadId();
    for (i = 0; i < 8; i++) {
        HANDLE t;
        HWND mine;
        char s[700] = "";
        int k, alive = 1, ms = 0;
        LONGLONG r;
        if (!CASE("%s", n[i])) continue;
        memset(&te, 0, sizeof te);
        te.exit = i == 4;
        te.made = CreateEventW(NULL, FALSE, FALSE, NULL); te.go = CreateEventW(NULL, TRUE, FALSE, NULL);
        t = CreateThread(NULL, 0, windows_thread, NULL, 0, NULL);
        WaitForSingleObject(te.made, 5000);
        mine = mk(L"q1440child", i == 3 ? WS_POPUP : i == 1 ? WS_CHILD | WS_VISIBLE : WS_CHILD, i == 2 ? te.child : te.top);
        if (i == 6) te.grand = mk(L"q1440child", WS_CHILD, mine);
        if (i != 7) pump(20);
        g_n = 0;
        if (i == 5) { TerminateThread(t, 5); SetEvent(te.go); } else SetEvent(te.go);
        CALL(WaitForSingleObject(t, 5000));
        r = g_ret;
        k = IsWindow(te.top) | IsWindow(te.child) << 1 | IsWindow(te.owned) << 2 | IsWindow(te.msgonly) << 3;
        snprintf(s, sizeof s, "windows_of_the_thread_alive=%X mine_alive_at_once=%d; ", k, IsWindow(mine));
        if (i == 7) Sleep(300); else for (; ms < 1000 && (alive = IsWindow(mine)) != 0; ms += 20) pump(20);
        alive = IsWindow(mine);
        snprintf(s + strlen(s), 200, "mine_alive_after_%s=%d parent=%s; messages: ", i == 7 ? "300ms_without_pump" : alive ? "1s_of_pump" : "pump", alive, !alive ? "-" : GetParent(mine) == te.top ? "old" : GetParent(mine) == NULL ? "none" : "other");
        for (k = 0; k < g_n && k < 64 && strlen(s) < 640; k++) snprintf(s + strlen(s), 40, "%s.%X%s ", g_seen[k].h == mine ? "mine" : g_seen[k].h == te.grand ? "grandchild" : g_seen[k].h == te.top ? "top" : g_seen[k].h == te.child ? "its_child" : "other", g_seen[k].m, g_seen[k].tid == g_main ? "" : "(ending_thread)");
        g_ret = r; g_err = SEED; g_exc = 0;
        ROW("%s", s);
        if (IsWindow(mine)) DestroyWindow(mine);
        CloseHandle(t); CloseHandle(te.made); CloseHandle(te.go);
        pump(10);
    }
}

/* ==== 18. wave_1152:632 ==== */
static void grp_kbstate(int arg)
{
    static const char *const n[] = { "wave_1152.no_window", "own_foreground_window", "SendInput.own_foreground_window", "GetKeyState_first.no_window" };
    int i;
    (void)arg;
    for (i = 0; i < 4; i++) {
        BYTE k0[256], a[256], b[256], c[256], d[256];
        HWND h = NULL;
        int set, async, async2, ks;
        if (!CASE("%s", n[i])) continue;
        if (i == 1 || i == 2) { h = CreateWindowExW(WS_EX_TOPMOST, L"STATIC", L"q", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL); SetForegroundWindow(h); SetFocus(h); pump(100); }
        memset(k0, 0, sizeof k0);
        memset(a, 0x77, 256); memset(b, 0x77, 256); memset(c, 0x77, 256); memset(d, 0x77, 256);
        set = SetKeyboardState(k0);
        if (i == 2) { INPUT in; memset(&in, 0, sizeof in); in.type = INPUT_KEYBOARD; in.ki.wVk = 'J'; SendInput(1, &in, sizeof in); } else keybd_event('J', 0, 0, 0);
        async = GetAsyncKeyState('J') < 0;
        ks = i == 3 ? GetKeyState('J') < 0 : -1;
        CALL(GetKeyboardState(a));
        Sleep(50); GetKeyboardState(b);
        pump(100); GetKeyboardState(c);
        keybd_event('J', 0, KEYEVENTF_KEYUP, 0);
        async2 = GetAsyncKeyState('J') < 0;
        GetKeyboardState(d);
        pump(50);
        ROW("SetKeyboardState=%d foreground=%d J_down: GetAsyncKeyState=%d GetKeyState=%d GetKeyboardState at_once=%02X after_50ms=%02X after_messages=%02X; after_key_up: GetAsyncKeyState=%d GetKeyboardState at_once=%02X", set, h && GetForegroundWindow() == h, async, ks, a['J'], b['J'], c['J'], async2, d['J']);
        if (h) DestroyWindow(h);
        NEXT_PROCESS();
    }
}

/* ==== 19. wave_1015:324 ==== */
static void grp_menu(int arg)
{
    static const UINT ft[] = { 0, 0x200, 0x4000, 0x4200, 0x800, 0x4800, 0x2000, 0x20, 0x40, 0x100 };
    static const char *const how[] = { "InsertMenuItem.no_text", "InsertMenuItem.text", "InsertMenuItem.string_null", "SetMenuItemInfo.on_a_text_item", "InsertMenuW.null_text", "bar.InsertMenuItem.no_text" };
    int i, k;
    (void)arg;
    for (k = 0; k < 6; k++) for (i = 0; i < 10; i++) {
        HMENU m;
        MENUITEMINFOW mi;
        BOOL r = 0;
        if (!CASE("%s.type_%X", how[k], ft[i])) continue;
        m = k == 5 ? CreateMenu() : CreatePopupMenu();
        AppendMenuW(m, MF_STRING, 100, L"a"); AppendMenuW(m, MF_STRING, 101, L"b"); AppendMenuW(m, MF_STRING, 102, L"c");
        memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi;
        mi.fMask = MIIM_FTYPE | MIIM_STATE | MIIM_ID | (k == 1 || k == 2 ? MIIM_STRING : 0); mi.fType = ft[i]; mi.wID = 106;
        mi.dwTypeData = k == 1 ? (WCHAR *)L"text" : NULL;
        SetLastError(SEED);
        if (k < 3 || k == 5) r = InsertMenuItemW(m, 3, TRUE, &mi);
        else if (k == 3) { AppendMenuW(m, MF_STRING, 106, L"d"); r = SetMenuItemInfoW(m, 106, FALSE, &mi); }
        else r = InsertMenuW(m, 3, MF_BYPOSITION | ft[i], 106, NULL);
        memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIIM_FTYPE | MIIM_STATE;
        CALL(GetMenuItemInfoW(m, 106, FALSE, &mi));
        ROW("made=%d fType=%X fState=%X GetMenuState=%X", r, mi.fType, mi.fState, GetMenuState(m, 106, MF_BYCOMMAND));
        DestroyMenu(m);
    }
}

/* ==== 20. wave_1351:1314 ==== */
static volatile LONG g_ev_all, g_ev_val;
static HWND g_dtp;
static int g_kill;
static void CALLBACK ev_proc(HWINEVENTHOOK k, DWORD ev, HWND h, LONG o, LONG c, DWORD t, DWORD ms)
{
    (void)k; (void)o; (void)c; (void)t; (void)ms;
    if (h != g_dtp) return;
    InterlockedIncrement(&g_ev_all);
    if (ev == EVENT_OBJECT_VALUECHANGE) { InterlockedIncrement(&g_ev_val); if (g_kill) DestroyWindow(h); }
}
static void grp_dtp(int arg)
{
    static const char *const n[] = { "DTM_SETFORMATW", "DTM_SETSYSTEMTIME", "WM_SETTEXT", "WM_CHAR" }, *const f[] = { "out_of_context", "in_context", "out_of_context.destroys" };
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_DATE_CLASSES };
    int i, k;
    (void)arg;
    InitCommonControlsEx(&icc);
    for (i = 0; i < 4; i++) for (k = 0; k < 3; k++) {
        HWND parent;
        HWINEVENTHOOK h;
        SYSTEMTIME st;
        LONG at, peek;
        MSG m;
        int al;
        if (!CASE("%s.%s", n[i], f[k])) continue;
        parent = CreateWindowExW(0, L"Static", L"p", WS_OVERLAPPEDWINDOW | (k == 1 ? WS_VISIBLE : 0), 0, 0, 200, 100, NULL, NULL, NULL, NULL);
        g_dtp = CreateWindowExW(0, DATETIMEPICK_CLASSW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 160, 24, parent, NULL, NULL, NULL);
        g_kill = k == 2; g_ev_all = g_ev_val = 0;
        h = SetWinEventHook(EVENT_MIN, EVENT_OBJECT_END, k == 1 ? GetModuleHandleW(NULL) : NULL, ev_proc, GetCurrentProcessId(), GetCurrentThreadId(), k == 1 ? WINEVENT_INCONTEXT : WINEVENT_OUTOFCONTEXT);
        memset(&st, 0, sizeof st); st.wYear = 2001; st.wMonth = 2; st.wDay = 3;
        if (i == 0) CALL(SendMessageW(g_dtp, DTM_SETFORMATW, 0, (LPARAM)L"yyyy-MM-dd"));
        if (i == 1) CALL(SendMessageW(g_dtp, DTM_SETSYSTEMTIME, GDT_VALID, (LPARAM)&st));
        if (i == 2) CALL(SendMessageW(g_dtp, WM_SETTEXT, 0, (LPARAM)L"x"));
        if (i == 3) CALL(SendMessageW(g_dtp, WM_CHAR, '5', 1));
        at = g_ev_val; al = IsWindow(g_dtp);
        PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
        peek = g_ev_val;
        pump(100);
        ROW("hook=%d value_changes: when_SendMessage_returns=%ld after_PeekMessage=%ld after_100ms=%ld all_events=%ld alive: at_once=%d later=%d", h != NULL, at, peek, g_ev_val, g_ev_all, al, IsWindow(g_dtp));
        if (h) UnhookWinEvent(h);
        DestroyWindow(parent);
        pump(10);
    }
}

/* ==== 21. wave_980:204-213 ==== */
static void grp_setdibits(int arg)
{
    static const struct { const char *n; int h; UINT start, lines; int ysrc; DWORD cy; } c[] = {
        { "wave_980", -8, 0, 100000, 0, 8 }, { "top_down.8", -8, 0, 8, 0, 8 }, { "top_down.9", -8, 0, 9, 0, 8 }, { "top_down.4", -8, 0, 4, 0, 8 }, { "top_down.start4.lines100000", -8, 4, 100000, 0, 8 }, { "top_down.start4.lines4", -8, 4, 4, 0, 8 }, { "top_down.7FFFFFFF", -8, 0, 0x7FFFFFFF, 0, 8 },
        { "top_down.FFFFFFFF", -8, 0, 0xFFFFFFFF, 0, 8 }, { "bottom_up.8", 8, 0, 8, 0, 8 }, { "bottom_up.9", 8, 0, 9, 0, 8 }, { "bottom_up.100000", 8, 0, 100000, 0, 8 }, { "bottom_up.start4.lines100000", 8, 4, 100000, 0, 8 }, { "top_down.100000.height4", -8, 0, 100000, 0, 4 }, { "top_down.100000.ysrc2", -8, 0, 100000, 2, 4 }, { "top_down.0", -8, 0, 0, 0, 8 } };
    int i, k, r, flood;
    (void)arg;
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (k = 0; k < 2; k++) {
        BITMAPINFO bi;
        DWORD *dst = NULL, *src, old;
        BYTE *mem;
        char rows[20] = "";
        HDC dc;
        HBITMAP bm;
        HBRUSH br;
        LONGLONG ret;
        DWORD e, x;
        COLORREF px;
        if (!CASE("SetDIBitsToDevice.%s.%s", c[i].n, k ? "all_readable" : "unreadable_page_behind")) continue;
        memset(&bi, 0, sizeof bi);
        bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 16; bi.bmiHeader.biHeight = -8; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        dc = CreateCompatibleDC(NULL);
        bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&dst, NULL, 0);
        SelectObject(dc, bm);
        mem = VirtualAlloc(NULL, 0x800000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!k) VirtualProtect(mem + 4096, 0x7FF000, PAGE_NOACCESS, &old);
        src = (DWORD *)(mem + 4096 - 16 * 8 * 4);
        for (r = 0; r < 16 * 8; r++) src[r] = 0x00336600u + (DWORD)(r / 16) + 1;
        bi.bmiHeader.biHeight = c[i].h;
        CALL(SetDIBitsToDevice(dc, 0, 0, 16, c[i].cy, 0, c[i].ysrc, c[i].start, c[i].lines, src, &bi, DIB_RGB_COLORS));
        ret = g_ret; e = g_err; x = g_exc;
        GdiFlush();
        for (r = 0; r < 8; r++) rows[r] = dst[r * 16] ? (char)('0' + (dst[r * 16] & 0xFF)) : '.';     /* which source line is in each row */
        br = CreateSolidBrush(RGB(0x11, 0x22, 0x33));
        SelectObject(dc, br);
        flood = ExtFloodFill(dc, 2, 2, GetPixel(dc, 2, 2), FLOODFILLSURFACE);
        px = GetPixel(dc, 2, 2);
        g_ret = ret; g_err = e; g_exc = x;
        ROW("source_line_in_rows_0_to_7=%s ExtFloodFill=%d,%06lX", rows, flood, px);
        DeleteDC(dc); DeleteObject(bm); DeleteObject(br); VirtualFree(mem, 0, MEM_RELEASE);
    }
}

/* ==== 22. wave_1404:63 ==== */
static void grp_curobj(int arg)
{
    static const char *const n[] = { "wave_1404.window_dc", "window_dc.visible", "GetWindowDC", "screen_dc", "GetDCEx_cache", "CreateDC_DISPLAY", "memory_dc", "memory_dc.selected", "BeginPaint", "class_CS_OWNDC", "information_context", "metafile_dc" };
    int i;
    (void)arg;
    for (i = 0; i < 12; i++) {
        HWND h;
        HDC dc = NULL, m;
        HGDIOBJ o;
        BITMAP b;
        PAINTSTRUCT ps;
        int type, sz, fit, sel;
        RECT rc;
        LONGLONG r;
        DWORD e;
        if (!CASE("%s", n[i])) continue;
        if (i == 9) { WNDCLASSW c; memset(&c, 0, sizeof c); c.lpfnWndProc = DefWindowProcW; c.lpszClassName = L"q1440own"; c.style = CS_OWNDC; RegisterClassW(&c); }
        h = CreateWindowExW(0, i == 9 ? L"q1440own" : L"STATIC", L"gdi", WS_OVERLAPPEDWINDOW | (i == 1 || i == 8 ? WS_VISIBLE : 0), 10, 10, 200, 150, NULL, NULL, NULL, NULL);
        if (i <= 1 || i == 9) dc = GetDC(h);
        if (i == 2) dc = GetWindowDC(h);
        if (i == 3) dc = GetDC(NULL);
        if (i == 4) dc = GetDCEx(h, NULL, DCX_CACHE);
        if (i == 5) dc = CreateDCW(L"DISPLAY", NULL, NULL, NULL);
        if (i == 6 || i == 7) dc = CreateCompatibleDC(NULL);
        if (i == 7) SelectObject(dc, CreateBitmap(20, 10, 1, 32, NULL));
        if (i == 8) dc = BeginPaint(h, &ps);
        if (i == 10) dc = CreateICW(L"DISPLAY", NULL, NULL, NULL);
        if (i == 11) dc = CreateMetaFileW(NULL);
        PCALL(o = GetCurrentObject(dc, OBJ_BITMAP));
        g_ret = g_ret != 0; r = g_ret; e = g_err;
        type = o ? (int)GetObjectType(o) : 0;
        memset(&b, 0, sizeof b);
        sz = o ? GetObjectW(o, sizeof b, &b) : 0;
        GetClientRect(h, &rc);
        m = CreateCompatibleDC(NULL); sel = o && SelectObject(m, o) != NULL; DeleteDC(m);
        fit = b.bmWidth == rc.right && b.bmHeight == rc.bottom ? 1 : b.bmWidth == GetSystemMetrics(SM_CXSCREEN) && b.bmHeight == GetSystemMetrics(SM_CYSCREEN) ? 2 : 0;
        g_ret = r; g_err = e;
        ROW("dc=%d type=%d GetObject=%d size=%s bpp=%d can_be_selected_elsewhere=%d", dc != NULL, type, sz, fit == 1 ? "client_area" : fit == 2 ? "screen" : b.bmWidth == 20 ? "20" : b.bmWidth == 1 ? "1" : b.bmWidth ? "other" : "0", b.bmBitsPixel, sel);
        DestroyWindow(h);
    }
}

/* ==== 23. wave_982:250 ==== */
static const GUID C_FG = { 0xE436EBB3u, 0x524F, 0x11CE, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } }, I_GB = { 0x56A868A9u, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
#define VT(p, i) ((*(void ***)(p))[i])
static void grp_addsource(int arg)
{
    static const WCHAR *const p[] = { L"C:\\__w982_missing_dir__\\missing.wav", L"C:\\missing_q1440.wav", L"C:\\Windows", L"C:\\Windows\\win.ini", L"", L"X:\\missing.wav", L"C:\\bad|name.wav", L"\\\\?\\C:\\missing_q1440.wav" };
    static const char *const n[] = { "missing_folder", "missing_file", "a_folder", "text_file", "empty", "missing_drive", "bad_name", "verbatim_missing" };
    void *g = NULL;
    HRESULT hr;
    int i, k;
    (void)arg;
    CoInitializeEx(NULL, 0);
    hr = CoCreateInstance(&C_FG, NULL, CLSCTX_INPROC_SERVER, &I_GB, &g);
    INFO("setup", "graph=%08lX", hr);
    if (!g) return;
    for (i = 0; i < 8; i++) for (k = 0; k < 2; k++) {
        void *s = (void *)1;
        if (!CASE("%s.%s", k ? "RenderFile" : "AddSourceFilter", n[i])) continue;
        if (k) CALL(((HRESULT (WINAPI *)(void *, const WCHAR *, const WCHAR *))VT(g, 13))(g, p[i], NULL));
        else CALL(((HRESULT (WINAPI *)(void *, const WCHAR *, const WCHAR *, void **))VT(g, 14))(g, p[i], L"S", &s));
        ROWST("filter=%s", k ? "-" : s == (void *)1 ? "untouched" : s ? "set" : "null");
    }
}

/* ==== 24. wave_1383:942-947 ==== */
static void grp_rotype(int arg)
{
    HMODULE m = LoadLibraryW(L"combase.dll");
    PF(HRESULT, (WINAPI *f))(UINT32, const WCHAR **, const void *, GUID *, HANDLE *) = GET(m, "RoGetParameterizedTypeInstanceIID");
    static const char *const n[] = { "iid_readonly", "extra_readonly", "n_0", "n_0.extra_null", "iid_null", "extra_null", "n_1", "elements_null", "iid_unreadable", "n_0.locator_set", "n_2_of_1" };
    int i;
    (void)arg;
    CoInitializeEx(NULL, 0);
    for (i = 0; i < 11; i++) {
        static const WCHAR *el[4] = { L"Int32", L"Int32", NULL, NULL };
        static void *loc_vtbl[3], *loc[1];
        BYTE *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, i == 8 ? PAGE_NOACCESS : PAGE_READONLY);
        GUID g, s;
        HANDLE x = SENT;
        loc[0] = loc_vtbl;
        if (!CASE("%s", n[i])) continue;
        if (!f) { SKIPROW("missing"); continue; }
        memset(&g, 0xA5, sizeof g); s = g;
        CALL(f(i == 2 || i == 3 || i == 9 ? 0 : i == 10 ? 2 : 1, i == 7 ? NULL : el, i == 9 ? loc : NULL, i == 0 || i == 8 ? (GUID *)ro : i == 4 ? NULL : &g, i == 1 ? (HANDLE *)ro : i == 0 || i == 3 || i == 5 ? NULL : &x));
        ROWST("iid=%s extra=%s", !memcmp(&g, &s, sizeof g) ? "untouched" : g.Data1 == 0 ? "zero" : "changed", x == SENT ? "untouched" : x ? "set" : "null");
    }
}

/* ==== 25. p1_closure_434:703 ==== */
static void grp_dpvoice(int arg)
{
    static const GUID ts = { 0xd26af734, 0x208b, 0x41da, { 0x82, 0x24, 0xe0, 0xce, 0x79, 0x81, 0x0b, 0xe1 } };
    HMODULE m;
    void *t = NULL;
    (void)arg;
    if (!CASE("CheckAudioSetup")) return;
    CoInitializeEx(NULL, 0);
    PCALL(m = LoadLibraryW(L"dpvoice.dll"));
    if (!m) { g_ret = 0; ROW("dpvoice.dll is not installed"); return; }
    CALL(((HRESULT (WINAPI *)(const GUID *, void **, void *))GET(m, "DirectPlayVoiceCreate"))(&ts, &t, NULL));
    if (t) CALL(((HRESULT (WINAPI *)(void *, const GUID *, const GUID *, HWND, DWORD))VT(t, 3))(t, NULL, NULL, NULL, 0));
    ROWST("object=%d", t != NULL);
}

/* ==== 26. wave_863:65 ==== */
static void grp_httpquery(int arg)
{
    static const char *const n[] = { "wave_863.first_wininet_call", "after_InternetCloseHandle", "after_InternetOpen", "null_handle", "session_handle", "A.first_call", "size_null", "level_unknown" };
    int i;
    (void)arg;
    for (i = 0; i < 8; i++) {
        char b[8];
        DWORD z = 8;
        HINTERNET h = (HINTERNET)(ULONG_PTR)0xdeadbeefu, s = NULL;
        if (!CASE("HttpQueryInfoW.%s", n[i])) continue;
        if (i == 1) { InternetCloseHandle(NULL); InternetCloseHandle(h); }
        if (i == 2 || i == 4) s = InternetOpenW(L"q", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
        if (i == 3) h = NULL;
        if (i == 4) h = s;
        if (i == 5) CALL(HttpQueryInfoA(h, 19, b, &z, NULL));
        else CALL(HttpQueryInfoW(h, i == 7 ? 0xFFFF : 19, b, i == 6 ? NULL : &z, NULL));
        ROW("size=%lu", z);
        NEXT_PROCESS();
    }
}

/* ==== 27. wave_1245:259 ==== */
typedef struct { const void *v; } Obj;
static HRESULT WINAPI ch_qi(void *s, const GUID *i, void **o) { (void)i; *o = s; return S_OK; }
static ULONG WINAPI ch_ref(void *s) { (void)s; return 1; }
static HRESULT WINAPI ch_1(void *s, void *a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI ch_0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ch_4(void *s, const WCHAR *a, int b, const WCHAR *c, int d) { (void)s; (void)a; (void)b; (void)c; (void)d; return S_OK; }
static HRESULT WINAPI ch_2(void *s, const WCHAR *a, int b) { (void)s; (void)a; (void)b; return S_OK; }
static void *g_reader;
static char g_inside[120];
static void prop_text(void *r, const WCHAR *name, char *out, int n)
{
    VARIANT v;
    HRESULT hr;
    VariantInit(&v);
    hr = ((HRESULT (WINAPI *)(void *, const WCHAR *, VARIANT *))VT(r, 5))(r, name, &v);
    snprintf(out, (size_t)n, "%08lX/vt%d/%ls", hr, v.vt, v.vt == VT_BSTR && v.bstrVal ? v.bstrVal : L"-");
}
static HRESULT WINAPI ch_start(void *s, const WCHAR *a, int b, const WCHAR *c, int d, const WCHAR *e, int f, void *g)
{ (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; prop_text(g_reader, L"xmldecl-encoding", g_inside, sizeof g_inside); return S_OK; }
static HRESULT WINAPI ch_end(void *s, const WCHAR *a, int b, const WCHAR *c, int d, const WCHAR *e, int f) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return S_OK; }
static const void *const ch_vtbl[] = { ch_qi, ch_ref, ch_ref, ch_1, ch_0, ch_0, ch_4, ch_2, ch_start, ch_end, ch_2, ch_2, ch_4, ch_2 };
static void grp_sax(int arg)
{
    static const GUID c30 = { 0x3124C396, 0xFB13, 0x4836, { 0xA6, 0xAD, 0x13, 0x17, 0xF1, 0x71, 0x36, 0x88 } }, c60 = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } }, ir = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81, 0xC0, 0xCD, 0xC7, 0xBD, 0x2A, 0x08, 0x02 } };
    static const char *const fn[] = { "utf16le_bom.says_utf-16", "utf16le_bom.says_UTF-16", "utf16le_bom.no_encoding", "utf16le_bom.no_declaration", "utf8.says_utf-8", "windows1252", "utf16be_bom.says_utf-16", "utf8.no_encoding" };
    static const WCHAR *const xw[] = { L"\xFEFF<?xml version=\"1.0\" encoding=\"utf-16\"?><r>u16ok</r>", L"\xFEFF<?xml version=\"1.0\" encoding=\"UTF-16\"?><r>x</r>", L"\xFEFF<?xml version=\"1.0\"?><r>x</r>", L"\xFEFF<r>x</r>", NULL, NULL, L"\xFEFF<?xml version=\"1.0\" encoding=\"utf-16\"?><r>x</r>", NULL };
    static const char *const xa[] = { NULL, NULL, NULL, NULL, "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?><r>x</r>", "<?xml version=\"1.0\" encoding=\"Windows-1252\"?><r>\xE4</r>", NULL, "<?xml version=\"1.0\"?><r>x</r>" };
    int v, i, k;
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (v = 0; v < 2; v++) for (i = 0; i < 8; i++) for (k = 0; k < 2; k++) {
        static Obj h = { ch_vtbl };
        WCHAR p[MAX_PATH], url[MAX_PATH + 20], swapped[200];
        char ver[120], enc[120], alone[120];
        DWORD n;
        HANDLE f;
        size_t j;
        if (k && !xw[i]) continue;
        if (!CASE("msxml%d.%s.%s", v ? 6 : 3, fn[i], k ? "parse_BSTR" : "parseURL")) continue;
        g_reader = NULL; strcpy(g_inside, "-");
        CoCreateInstance(v ? &c60 : &c30, NULL, CLSCTX_INPROC_SERVER, &ir, &g_reader);
        if (!g_reader) { SKIPROW("no_reader"); continue; }
        ((HRESULT (WINAPI *)(void *, void *))VT(g_reader, 10))(g_reader, &h);
        if (k) {
            VARIANT b;
            VariantInit(&b); b.vt = VT_BSTR; b.bstrVal = SysAllocString(xw[i] + 1);
            CALL(((HRESULT (WINAPI *)(void *, VARIANT))VT(g_reader, 19))(g_reader, b));
        } else {
            f = CreateFileW(path_in(p, L"sax.xml"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (xa[i]) WriteFile(f, xa[i], (DWORD)strlen(xa[i]), &n, NULL);
            else { for (j = 0; j < wcslen(xw[i]); j++) swapped[j] = i == 6 ? (WCHAR)(xw[i][j] << 8 | xw[i][j] >> 8) : xw[i][j]; WriteFile(f, swapped, (DWORD)(j * 2), &n, NULL); }
            CloseHandle(f);
            _snwprintf(url, MAX_PATH + 20, L"file:\\\\%ls", p);
            CALL(((HRESULT (WINAPI *)(void *, const WCHAR *))VT(g_reader, 20))(g_reader, url));
        }
        prop_text(g_reader, L"xmldecl-version", ver, sizeof ver);
        prop_text(g_reader, L"xmldecl-encoding", enc, sizeof enc);
        prop_text(g_reader, L"xmldecl-standalone", alone, sizeof alone);
        ROWST("encoding=%s in_startElement=%s version=%s standalone=%s", enc, g_inside, ver, alone);
    }
}

/* ==== 28. wave_1410:769 ==== */
typedef UINT (WINAPI *mo_t)(const WCHAR *, const WCHAR *, ULONG *);
typedef UINT (WINAPI *mu_t)(ULONG);
typedef UINT (WINAPI *mv_t)(ULONG, const WCHAR *, ULONG *);
typedef UINT (WINAPI *mx_t)(ULONG, ULONG);
static mo_t m_open; static mu_t m_commit, m_close; static mv_t m_view; static mx_t m_exec;
static UINT table(ULONG db, const WCHAR *name)
{
    WCHAR q[128];
    ULONG v = 0;
    UINT r;
    _snwprintf(q, 128, L"CREATE TABLE `%ls` (`K` CHAR(16) NOT NULL PRIMARY KEY `K`)", name);
    r = m_view(db, q, &v);
    if (!r) r = m_exec(v, 0);
    if (v) m_close(v);
    return r;
}
static WCHAR g_msi[MAX_PATH];
static struct { UINT open, tab[8], com[8]; } g_mr[2];
static HANDLE g_msigo;
static DWORD WINAPI msi_thread(void *a)
{
    int me = (int)(ULONG_PTR)a, i;
    ULONG db = 0;
    WaitForSingleObject(g_msigo, 5000);
    g_mr[me].open = m_open(g_msi, (const WCHAR *)1, &db);
    if (g_mr[me].open) return 0;
    for (i = 0; i < 8; i++) { WCHAR n[20]; _snwprintf(n, 20, L"T%d_%d", me, i); g_mr[me].tab[i] = table(db, n); g_mr[me].com[i] = m_commit(db); }
    m_close(db);
    return 0;
}
static void grp_msi(int arg)
{
    static const char *const md[] = { "readonly_0", "transact_1", "direct_2" };
    HMODULE m = LoadLibraryW(L"msi.dll");
    ULONG db, d1, d2;
    int i, k;
    (void)arg;
    m_open = (mo_t)GET(m, "MsiOpenDatabaseW"); m_commit = (mu_t)GET(m, "MsiDatabaseCommit"); m_close = (mu_t)GET(m, "MsiCloseHandle"); m_view = (mv_t)GET(m, "MsiDatabaseOpenViewW"); m_exec = (mx_t)GET(m, "MsiViewExecute");
    INFO("setup", "msi=%d", m_open && m_commit && m_close && m_view && m_exec);
    for (i = 0; i < 3; i++) for (k = 0; k < 3; k++) {
        UINT a, b, ta, tb, ca, cb;
        if (!CASE("first_%s.second_%s", md[i], md[k])) continue;
        path_in(g_msi, L"q.msi"); DeleteFileW(g_msi);
        db = d1 = d2 = 0;
        m_open(g_msi, (const WCHAR *)3, &db); m_commit(db); m_close(db);
        a = m_open(g_msi, (const WCHAR *)(ULONG_PTR)i, &d1);
        CALL(m_open(g_msi, (const WCHAR *)(ULONG_PTR)k, &d2)); b = (UINT)g_ret;
        ta = a ? 0 : table(d1, L"A"); tb = b ? 0 : table(d2, L"B");
        ca = a ? 0 : m_commit(d1); cb = b ? 0 : m_commit(d2);
        if (d1) m_close(d1);
        if (d2) m_close(d2);
        ROW("first_open=%u CREATE_TABLE=%u,%u commit=%u,%u", a, ta, tb, ca, cb);
    }
    for (k = 0; k < 3; k++) {
        HANDLE t[2];
        char s[300] = "";
        if (!CASE("wave_1410.two_threads.round_%d", k)) continue;
        path_in(g_msi, L"q.msi"); DeleteFileW(g_msi);
        db = 0; memset(g_mr, 0, sizeof g_mr);
        m_open(g_msi, (const WCHAR *)3, &db); m_commit(db); m_close(db);
        g_msigo = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, msi_thread, (void *)(ULONG_PTR)i, 0, NULL);
        SetEvent(g_msigo);
        CALL(WaitForMultipleObjects(2, t, TRUE, 12000));
        for (i = 0; i < 2; i++) {
            int bad_t = 0, bad_c = 0, j;
            UINT e = 0;
            for (j = 0; j < 8; j++) { bad_t += g_mr[i].tab[j] != 0; bad_c += g_mr[i].com[j] != 0; if (g_mr[i].com[j]) e = g_mr[i].com[j]; else if (g_mr[i].tab[j]) e = g_mr[i].tab[j]; }
            snprintf(s + strlen(s), 140, "thread%d: open=%u failed_tables=%d failed_commits=%d error=%u; ", i, g_mr[i].open, bad_t, bad_c, e);
        }
        ROW("%s", s);
    }
}

/* ==== question 7: drawing into protected pages ==== */
enum { DW = 1024, DH = 8 };      /* one row is one page at 32 bpp */
static const char *prot_name(DWORD p)
{
    static char b[12];
    if (p == PAGE_READWRITE) return "rw";
    if (p == PAGE_READONLY) return "ro";
    if (p == PAGE_NOACCESS) return "na";
    if (p == (PAGE_READWRITE | PAGE_GUARD)) return "rw+guard";
    if (p == (PAGE_READONLY | PAGE_GUARD)) return "ro+guard";
    snprintf(b, sizeof b, "%lX", p);
    return b;
}
static void grp_dibprot(int arg)
{
    static const char *const kn[] = { "private", "pagefile_mapping", "file_mapping", "readonly_mapping" }, *const pn[] = { "readwrite", "readonly", "noaccess", "guard" }, *const wn[] = { "all", "row_4" };
    static const char *const on[] = { "ExtTextOutW", "ExtTextOutW.opaque", "SetPixel", "GetPixel", "BitBlt.onto", "BitBlt.from", "FillRect", "GetDIBits" };
    static const DWORD pv[] = { PAGE_READWRITE, PAGE_READONLY, PAGE_NOACCESS, PAGE_READWRITE | PAGE_GUARD };
    static DWORD buf[DW * DH];
    BITMAPINFO bi;
    DWORD *b2 = NULL;
    HDC dc2 = CreateCompatibleDC(NULL);
    HBITMAP bm2;
    int k, p, w, o;
    WCHAR path[MAX_PATH];
    (void)arg;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = DW; bi.bmiHeader.biHeight = -DH; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    bm2 = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&b2, NULL, 0);
    SelectObject(dc2, bm2);
    for (k = 0; k < 4; k++) for (p = 0; p < 4; p++) for (w = 0; w < 2; w++) for (o = 0; o < 8; o++) {
        HANDLE f = NULL, m = NULL;
        BYTE *bits = NULL;
        HBITMAP bm;
        HDC dc;
        DWORD old = 0, e, x, fe, fx;
        LONGLONG r;
        MEMORY_BASIC_INFORMATION q0, q4;
        RECT rc = { 0, 0, DW, DH };
        char rows[12] = "", a0[12];
        int fl, i, j, other = 0, vp;
        if (!p && w) continue;
        if (!CASE("%s.%s_%s.%s", kn[k], pn[p], wn[w], on[o])) continue;
        if (k == 1 || k == 3) m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, k == 3 ? PAGE_READONLY : PAGE_READWRITE, 0, DW * DH * 4, NULL);
        if (k == 2) { f = CreateFileW(path_in(path, L"dib.bin"), GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, DW * DH * 4, NULL); }
        SetLastError(SEED);
        bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&bits, m, 0);
        if (!bm || !bits) { g_ret = 0; g_err = GetLastError(); g_exc = 0; ROW("CreateDIBSection failed, section=%d", m != NULL); if (m) CloseHandle(m); if (f) CloseHandle(f); continue; }
        dc = CreateCompatibleDC(NULL);
        if (o != 7) SelectObject(dc, bm);
        SetBkMode(dc, TRANSPARENT); SetTextColor(dc, RGB(255, 255, 255)); SetBkColor(dc, RGB(255, 0, 255));
        for (i = 0; i < DW * DH; i++) b2[i] = 0x00FFFFFF;
        memset(buf, 0x77, sizeof buf);
        GdiFlush();
        vp = VirtualProtect(bits + (w ? 4 * 4096 : 0), w ? 4096 : 4096 * DH, pv[p], &old);
        switch (o) {
        case 0: CALL(ExtTextOutW(dc, 10, -4, 0, NULL, L"Wave 1440 text", 14, NULL)); break;
        case 1: CALL(ExtTextOutW(dc, 10, -4, ETO_OPAQUE, &rc, L"Wave 1440 text", 14, NULL)); break;
        case 2: CALL(SetPixel(dc, 5, 4, RGB(255, 255, 255))); break;
        case 3: CALL(GetPixel(dc, 5, 4)); break;
        case 4: CALL(BitBlt(dc, 0, 0, DW, DH, dc2, 0, 0, SRCCOPY)); break;
        case 5: CALL(BitBlt(dc2, 0, 0, DW, DH, dc, 0, 0, SRCCOPY)); break;
        case 6: CALL(FillRect(dc, &rc, GetStockObject(WHITE_BRUSH))); break;
        case 7: CALL(GetDIBits(dc2, bm, 0, DH, buf, &bi, DIB_RGB_COLORS)); break;
        }
        r = g_ret; e = g_err; x = g_exc;
        CALL(GdiFlush()); fl = (int)g_ret; fe = g_err; fx = g_exc;
        VirtualQuery(bits, &q0, sizeof q0); VirtualQuery(bits + 4 * 4096, &q4, sizeof q4);
        VirtualProtect(bits, 4096 * DH, k == 3 ? PAGE_READONLY : PAGE_READWRITE, &old);
        for (i = 0; i < DH; i++) { rows[i] = '.'; for (j = 0; j < DW; j++) if (((DWORD *)bits)[i * DW + j]) { rows[i] = 'x'; break; } }
        for (i = 0; i < DW * DH; i++) other |= o == 5 ? b2[i] != 0x00FFFFFF : o == 7 ? buf[i] != 0x77777777 : 0;
        strcpy(a0, prot_name(q0.Protect));
        g_ret = r; g_err = e; g_exc = x;
        ROW("VirtualProtect=%d drawn_rows=%s read_reached_target=%d flush=%d/%ld/%08lX protection_afterwards: row_0=%s row_4=%s", vp, rows, other, fl, fe == SEED ? -1L : (long)fe, fx, a0, prot_name(q4.Protect));
        DeleteDC(dc); DeleteObject(bm);
        if (m) CloseHandle(m);
        if (f) CloseHandle(f);
    }
}

static const Group groups[] = {
    { "gui_env", grp_env, 0, 0, 5000 },
    { "parent", grp_parent, 0, 0, 14000 },
    { "kbstate", grp_kbstate, 0, 0, 8000 },
    { "menu", grp_menu, 0, 0, 5000 },
    { "dtp", grp_dtp, 0, 0, 10000 },
    { "setdibits", grp_setdibits, 0, 0, 8000 },
    { "curobj", grp_curobj, 0, 0, 5000 },
    { "addsource", grp_addsource, 0, 0, 10000 },
    { "rotype", grp_rotype, 0, 0, 5000 },
    { "dpvoice", grp_dpvoice, 0, 0, 5000 },
    { "httpquery", grp_httpquery, 0, 0, 10000 },
    { "sax", grp_sax, 0, 0, 10000 },
    { "msi", grp_msi, 0, 0, 25000 },
    { "dibprot", grp_dibprot, 0, 0, 15000 },
};
int main(int argc, char **argv) { return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440gui3"); }
