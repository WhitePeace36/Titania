/*
 * Regression test for three Wuthering Waves launcher bugs:
 *  1. a WS_EX_LAYERED splash screen was opaque black from ShowWindow until its first UpdateLayeredWindow;
 *  2. GDI output (a white class brush) of WS_EX_NOREDIRECTIONBITMAP windows covered their content, both on a
 *     toplevel and on a child embedded in another process's window;
 *  3. nothing said which signal ended a child process, or why CreateProcess failed.
 * Found with them: a first UpdateLayeredWindowIndirect that covers a part of the window added white elsewhere, and the
 * background of an undrawn window ignored its constant alpha and style changes.
 * The surface checks need a compositor and TITANIA_TEST_HOOKS=1; the window state is checked without them too.
 * "diag": tests/run_tests.sh sends the signals (SIGNALME lines) and checks the TITANIA_DEBUG=1 log.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EX_NOREDIR 0x00200000u /* WS_EX_NOREDIRECTIONBITMAP */
#define NO_FRAME   0xDEADBEEFu /* TitaniaWlTestCompose: no GDI frame was ever presented */

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef BOOL (WINAPI *compose_t)(HWND, int, int, DWORD *, DWORD *, int *);
typedef int (WINAPI *pace_t)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);
typedef long long (WINAPI *xembed_t)(HWND, int, int, unsigned long long *);
static compose_t p_compose;
static pace_t p_pace;
static xembed_t p_xembed;

static void pump_for(DWORD ms)
{
    DWORD start = GetTickCount();
    MSG m;
    for (;;) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if (GetTickCount() - start >= ms) return;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}
static BOOL wait_pumping(HANDLE h, DWORD ms)
{
    DWORD start = GetTickCount();
    while (WaitForSingleObject(h, 0) != WAIT_OBJECT_0) {
        if (GetTickCount() - start > ms) return FALSE;
        pump_for(10);
    }
    return TRUE;
}

/* the opaque regions declared on the window's surface so far: one more each time its content switches between
 * opaque and transparent. A new surface is transparent, so 0: nothing opaque was ever shown. -1: no compositor */
static int decls(HWND h)
{
    LONGLONG v[17] = { 0 };
    return p_pace && p_pace(h, 0, v, 17, NULL, NULL) >= 13 ? (int)v[12] : -1;
}
static BOOL wait_configured(HWND h)
{
    for (int i = 0; i < 300; i++) {
        LONGLONG v[17] = { 0 };
        if (p_pace(h, 0, v, 17, NULL, NULL) >= 13 && (v[10] & 3) == 3) return TRUE;   /* shown, configured */
        pump_for(10);
    }
    return FALSE;
}
static DWORD frame_at(HWND h, int x, int y)
{
    DWORD argb = 0, mult = 0;
    int rects = 0;
    return p_compose(h, x, y, &argb, &mult, &rects) ? argb : NO_FRAME;
}
static DWORD last_frame(HWND h) { return frame_at(h, 20, 20); }
static DWORD multiplier(HWND h)   /* the constant alpha the compositor applies; 0xFFFFFFFF: none */
{
    DWORD argb = 0, mult = 0;
    int rects = 0;
    p_compose(h, 0, 0, &argb, &mult, &rects);
    return mult;
}
static void fill_to(HWND h, COLORREF c, int size)
{
    HDC dc = GetDC(h);
    RECT r = { 0, 0, size, size };
    HBRUSH b = CreateSolidBrush(c);
    FillRect(dc, &r, b);
    DeleteObject(b);
    ReleaseDC(h, dc);
    GdiFlush();
}
static void fill(HWND h, COLORREF c) { fill_to(h, c, 4000); }

/* validates its paints and draws nothing: the surface has only its background */
static LRESULT CALLBACK blank_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_PAINT) { ValidateRect(h, NULL); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_layered(BOOL wl)
{
    HWND h = CreateWindowExW(WS_EX_LAYERED, L"ww1440blank", L"splash", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "layered window");
    ShowWindow(h, SW_SHOWNA);
    pump_for(50);
    CHECK(GetWindowLongW(h, GWL_EXSTYLE) & WS_EX_LAYERED, "WS_EX_LAYERED lost");
    CHECK(!GetLayeredWindowAttributes(h, NULL, NULL, NULL), "attributes before any were set");
    if (wl) {
        CHECK(wait_configured(h), "layered window not mapped");
        CHECK(last_frame(h) == NO_FRAME, "a frame before UpdateLayeredWindow: %08lx", last_frame(h));
        CHECK(decls(h) == 0, "%d opaque regions before UpdateLayeredWindow, want 0: the background was opaque", decls(h));
    }

    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 200, -120, 1, 32, BI_RGB, 0, 0, 0, 0, 0 } };
    DWORD *bits = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(bm && bits, "CreateDIBSection");
    if (!bits) return;
    HGDIOBJ old = SelectObject(dc, bm);
    for (int i = 0; i < 200 * 120; i++) bits[i] = 0x40101010u;
    POINT src = { 0, 0 };
    SIZE sz = { 200, 120 };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    CHECK(UpdateLayeredWindow(h, NULL, NULL, &sz, dc, &src, 0, &bf, ULW_ALPHA), "UpdateLayeredWindow");
    CHECK(!GetLayeredWindowAttributes(h, NULL, NULL, NULL), "attributes on an UpdateLayeredWindow window");
    pump_for(50);
    if (wl) {
        CHECK(last_frame(h) == 0x40101010u, "UpdateLayeredWindow pixel %08lx", last_frame(h));
        CHECK(decls(h) == 0, "%d opaque regions after UpdateLayeredWindow, want 0", decls(h));
    }
    ShowWindow(h, SW_HIDE); pump_for(50);
    ShowWindow(h, SW_SHOWNA); pump_for(50);
    CHECK(IsWindowVisible(h), "not shown again");
    if (wl) CHECK(wait_configured(h) && last_frame(h) == 0x40101010u, "content after hide and show %08lx", last_frame(h));
    DestroyWindow(h);

    /* the first picture covers only a part: the rest stays transparent (it was 00ffffff, added as white) */
    h = CreateWindowExW(WS_EX_LAYERED, L"ww1440blank", L"partial", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
    ShowWindow(h, SW_SHOWNA);
    pump_for(50);
    if (wl) CHECK(wait_configured(h), "partial window not mapped");
    RECT dirty = { 10, 10, 100, 100 };
    struct { DWORD cb; HDC dst; const POINT *pt; const SIZE *sz; HDC src; const POINT *spt; COLORREF key; const BLENDFUNCTION *bf; DWORD flags; const RECT *dirty; }
        info = { sizeof info, NULL, NULL, &sz, dc, &src, 0, &bf, ULW_ALPHA, &dirty };
    BOOL (WINAPI *indirect)(HWND, const void *) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "UpdateLayeredWindowIndirect");
    CHECK(indirect && indirect(h, &info), "UpdateLayeredWindowIndirect");
    pump_for(50);
    if (wl) CHECK(last_frame(h) == 0x40101010u && frame_at(h, 150, 50) == 0, "partial first picture: %08lx inside, %08lx outside", last_frame(h), frame_at(h, 150, 50));
    DestroyWindow(h);
    SelectObject(dc, old); DeleteObject(bm); DeleteDC(dc);

    /* SetLayeredWindowAttributes: redirected from then on, GDI content shows and is opaque */
    h = CreateWindowExW(WS_EX_LAYERED, L"ww1440blank", L"slwa", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
    ShowWindow(h, SW_SHOWNA);
    pump_for(50);
    if (wl) CHECK(wait_configured(h) && decls(h) == 0, "%d opaque regions before SetLayeredWindowAttributes, want 0", decls(h));
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "SetLayeredWindowAttributes");
    BYTE alpha = 0;
    DWORD flags = 0;
    CHECK(GetLayeredWindowAttributes(h, NULL, &alpha, &flags) && alpha == 255 && flags == LWA_ALPHA, "alpha %u flags %lu", alpha, flags);
    fill(h, RGB(0x11, 0x22, 0x33));
    pump_for(50);
    if (wl) {
        CHECK((last_frame(h) & 0xFFFFFF) == 0x112233, "content after SetLayeredWindowAttributes %08lx", last_frame(h));
        CHECK(decls(h) == 1, "%d opaque regions, want 1: its content", decls(h));
    }
    DestroyWindow(h);

    /* the same, but nothing is ever drawn: the background shows with the constant alpha */
    h = CreateWindowExW(WS_EX_LAYERED, L"ww1440blank", L"undrawn", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
    ShowWindow(h, SW_SHOWNA);
    pump_for(50);
    if (wl) CHECK(wait_configured(h) && decls(h) == 0, "%d opaque regions before SetLayeredWindowAttributes, want 0", decls(h));
    CHECK(SetLayeredWindowAttributes(h, 0, 128, LWA_ALPHA), "SetLayeredWindowAttributes 128");
    pump_for(50);
    if (wl) {   /* the compositor's multiplier on an opaque buffer, or without one a buffer with that alpha */
        DWORD m = multiplier(h);
        CHECK(last_frame(h) == NO_FRAME, "a frame %08lx of a window that draws nothing", last_frame(h));
        CHECK((m == 0x80808080u && decls(h) == 1) || (m == 0xFFFFFFFFu && decls(h) == 0),
              "undrawn at alpha 128: multiplier %08lx, %d opaque regions", m, decls(h));
    }
    CHECK(SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA), "SetLayeredWindowAttributes 255");
    pump_for(50);
    if (wl) CHECK(multiplier(h) == 0xFFFFFFFFu && decls(h) == 1, "undrawn at alpha 255: multiplier %08lx, %d opaque regions, want 1", multiplier(h), decls(h));
    DestroyWindow(h);

    /* the background follows the state while nothing was drawn, at once and not with the next resize */
    h = CreateWindowExW(0, L"ww1440blank", L"plain", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
    ShowWindow(h, SW_SHOWNA);
    pump_for(50);
    if (wl) {
        CHECK(wait_configured(h) && last_frame(h) == NO_FRAME && decls(h) == 1, "plain window: %d opaque regions, want 1", decls(h));
        SetWindowPos(h, NULL, 0, 0, 210, 120, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); pump_for(50);
        CHECK(decls(h) == 1, "resized: %d opaque regions, want 1", decls(h));
        static const DWORD bits[] = { WS_EX_LAYERED, EX_NOREDIR };
        for (int i = 0, want = 1; i < 4; i++) {
            DWORD bit = bits[i / 2], ex = (DWORD)GetWindowLongW(h, GWL_EXSTYLE) ^ bit;
            SetWindowLongW(h, GWL_EXSTYLE, (LONG)ex);
            pump_for(50);
            CHECK(((DWORD)GetWindowLongW(h, GWL_EXSTYLE) & bit) == (ex & bit), "style %lx not changed", bit);
            CHECK(last_frame(h) == NO_FRAME && decls(h) == ++want, "style %lx %s: %d opaque regions, want %d", bit, ex & bit ? "set" : "cleared", decls(h), want);
            SetWindowPos(h, NULL, 0, 0, 220 + i * 10, 120, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); pump_for(50);
            CHECK(decls(h) == want, "style %lx %s and resized: %d opaque regions, want %d", bit, ex & bit ? "set" : "cleared", decls(h), want);
        }
    }
    DestroyWindow(h);
}

static void test_noredir(BOOL wl)
{
    for (int noredir = 0; noredir < 2; noredir++) {
        DWORD ex = noredir ? EX_NOREDIR : 0;
        HWND h = CreateWindowExW(ex, L"ww1440white", L"launcher", WS_POPUP, 60, 60, 200, 120, NULL, NULL, NULL, NULL);
        CHECK(h != NULL, "window ex %lx", ex);
        ShowWindow(h, SW_SHOWNA);
        for (int shown = 0; shown < 2; shown++) {   /* the second time: hidden and shown again */
            if (shown) { ShowWindow(h, SW_HIDE); pump_for(50); CHECK(!IsWindowVisible(h), "still visible"); ShowWindow(h, SW_SHOWNA); }
            pump_for(50);
            CHECK(IsWindowVisible(h), "not visible (round %d)", shown);
            CHECK(((DWORD)GetWindowLongW(h, GWL_EXSTYLE) & EX_NOREDIR) == ex, "ex style %lx, want %lx (round %d)", GetWindowLongW(h, GWL_EXSTYLE), ex, shown);
            fill(h, RGB(255, 255, 255));
            pump_for(50);
            if (!wl) continue;
            CHECK(wait_configured(h), "not mapped (round %d)", shown);
            if (noredir && !shown) CHECK(decls(h) == 0, "%d opaque regions on a WS_EX_NOREDIRECTIONBITMAP window, want 0", decls(h));
            if (noredir) CHECK(last_frame(h) == NO_FRAME, "GDI frame %08lx on a WS_EX_NOREDIRECTIONBITMAP window (round %d)", last_frame(h), shown);
            else CHECK((last_frame(h) & 0xFFFFFF) == 0xFFFFFF, "plain window's GDI frame %08lx (round %d)", last_frame(h), shown);
        }
        DestroyWindow(h);
    }
}

/* a fullscreen window in a display mode of another shape: the bars beside its swapchain are the background, black */
static void test_fullscreen_bars(BOOL wl)
{
    if (!wl) return;
    DEVMODEW cur = { 0 }, d = { 0 };
    cur.dmSize = d.dmSize = sizeof d;
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &cur), "current mode");
    BOOL found = FALSE;
    for (DWORD i = 0; !found && EnumDisplaySettingsW(NULL, i, &d); i++)
        found = d.dmPelsWidth >= 640 && MulDiv(d.dmPelsWidth, 100, d.dmPelsHeight) * 10 < MulDiv(cur.dmPelsWidth, 100, cur.dmPelsHeight) * 9;
    CHECK(found, "no mode narrower than %lux%lu", cur.dmPelsWidth, cur.dmPelsHeight);
    if (!found) return;
    CHECK(ChangeDisplaySettingsW(&d, CDS_FULLSCREEN) == DISP_CHANGE_SUCCESSFUL, "mode %lux%lu", d.dmPelsWidth, d.dmPelsHeight);
    HWND h = CreateWindowExW(EX_NOREDIR, L"ww1440blank", L"game", WS_POPUP, 0, 0, d.dmPelsWidth, d.dmPelsHeight, NULL, NULL, NULL, NULL);
    ShowWindow(h, SW_SHOW);
    CHECK(wait_configured(h), "fullscreen window not mapped");
    for (int i = 0; i < 200 && decls(h) != 1; i++) pump_for(10);
    CHECK(decls(h) == 1, "%d opaque regions on a letterboxed window, want 1: its bars were transparent", decls(h));
    DestroyWindow(h);
    ChangeDisplaySettingsW(NULL, 0);
}

static BOOL start(const char *args, DWORD flags, PROCESS_INFORMATION *pi)
{
    char cmd[MAX_PATH + 128];
    cmd[0] = '"';
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    strcat(cmd, "\" ");
    strcat(cmd, args);
    STARTUPINFOA si = { sizeof si };
    return CreateProcessA(NULL, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, pi);
}

/* kid <parent> <ex> [toggle]: a white child of another process's window; ends when that window's process says so.
 * toggle: painted red while it has the style for a moment, then without it one corner green */
static int kid(HWND parent, DWORD ex, BOOL toggle)
{
    HANDLE ready = OpenEventA(EVENT_ALL_ACCESS, FALSE, "ww1440-ready"), go = OpenEventA(EVENT_ALL_ACCESS, FALSE, "ww1440-go");
    HWND e = CreateWindowExW(ex, L"ww1440white", L"kid", WS_CHILD | WS_VISIBLE, 10, 10, 100, 80, parent, NULL, NULL, NULL);
    if (!ready || !go || !e) return 2;
    if (((DWORD)GetWindowLongW(e, GWL_EXSTYLE) & EX_NOREDIR) != ex) return 3;
    for (int i = 0; i < 10; i++) { fill(e, RGB(255, 255, 255)); pump_for(30); }
    if (toggle) {
        for (int i = 0; i < 6; i++) { fill_to(e, RGB(255, 255, 255), 5); pump_for(30); }   /* until every buffer holds the white */
        SetWindowLongW(e, GWL_EXSTYLE, (LONG)EX_NOREDIR);
        fill(e, RGB(255, 0, 0)); pump_for(50);
        SetWindowLongW(e, GWL_EXSTYLE, 0);
        fill_to(e, RGB(0, 255, 0), 5);
    }
    SetEvent(ready);
    if (!wait_pumping(go, 20000)) return 4;
    DestroyWindow(e);
    return 0;
}
static void test_embedded(BOOL wl)
{
    HWND host = CreateWindowExW(0, L"ww1440white", L"host", WS_POPUP | WS_VISIBLE, 60, 60, 300, 200, NULL, NULL, NULL, NULL);
    CHECK(host != NULL, "host window");
    if (wl) CHECK(wait_configured(host), "host not mapped");
    for (int round = 0; round < 3; round++) {
        BOOL noredir = round == 1, toggle = round == 2;
        HANDLE ready = CreateEventA(NULL, FALSE, FALSE, "ww1440-ready"), go = CreateEventA(NULL, FALSE, FALSE, "ww1440-go");
        char args[64];
        PROCESS_INFORMATION pi;
        sprintf(args, "kid %lu %lu%s", (unsigned long)(ULONG_PTR)host, noredir ? (unsigned long)EX_NOREDIR : 0ul, toggle ? " toggle" : "");
        BOOL ok = start(args, 0, &pi);
        CHECK(ok, "CreateProcess kid");
        if (!ok) return;
        CHECK(wait_pumping(ready, 30000), "kid not ready");
        unsigned long long out[4] = { 0 };
        if (wl && p_xembed) {
            for (int i = 0; i < 100; i++) {   /* (the frames without the flag take a moment; none may come with it) */
                p_xembed(host, 20, 20, out);
                if (!noredir && out[1]) break;
                pump_for(noredir ? 3 : 10);
            }
            CHECK(out[0] == 1, "%llu embedded children, want 1", out[0]);
            if (noredir) CHECK(out[1] == 0, "%llu GDI frames of a WS_EX_NOREDIRECTIONBITMAP child", out[1]);
            else CHECK(out[1] >= 1, "no GDI frame of a plain child");
        }
        if (toggle && wl && p_xembed) {   /* what was drawn meanwhile comes with the next frame, not only its own damage */
            long long corner = -1, rest = -1;
            for (int i = 0; i < 100; i++) {
                corner = p_xembed(host, 11, 11, out) & 0xFFFFFF; rest = p_xembed(host, 60, 60, out) & 0xFFFFFF;
                if (corner == 0x00FF00) break;
                pump_for(10);
            }
            CHECK(corner == 0x00FF00 && rest == 0xFF0000, "style set and cleared: corner %06llx, rest %06llx, want 00ff00 and ff0000", corner, rest);
        }
        SetEvent(go);
        DWORD code = 99;
        CHECK(wait_pumping(pi.hProcess, 30000) && GetExitCodeProcess(pi.hProcess, &code) && code == 0, "kid's exit code %lu", code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ready); CloseHandle(go);
        for (int i = 0; wl && p_xembed && i < 300; i++) { p_xembed(host, 0, 0, out); if (!out[0]) break; pump_for(10); }
    }
    DestroyWindow(host);
}

static void test_create_process_errors(void)
{
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    SetLastError(0);
    CHECK(!CreateProcessA("ww1440_missing.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_FILE_NOT_FOUND, "missing program");
    CHECK(!pi.hProcess && !pi.hThread, "handles of a failed CreateProcess");
    SetLastError(0);
    CHECK(!CreateProcessA("C:\\ww1440_nodir\\x.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_PATH_NOT_FOUND, "missing directory");
    HANDLE f = CreateFileA("ww1440_empty.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFile");
    CloseHandle(f);
    SetLastError(0);
    CHECK(!CreateProcessA("ww1440_empty.bin", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) && GetLastError() == ERROR_BAD_EXE_FORMAT, "not a program");
    DeleteFileA("ww1440_empty.bin");
}

/* children ended by a signal from outside (the runner's kill) and one that exits by itself */
static int diag(void)
{
    static const struct { int sig; DWORD code; } t[] = { { 9, 1 }, { 6, 3 }, { 11, 0xC0000005 }, { 7, 0xC0000005 }, { 4, 0xC000001D }, { 8, 0xC0000094 } };
    PROCESS_INFORMATION pi;
    DWORD code;
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        BOOL ok = start("sleep", CREATE_SUSPENDED, &pi);
        CHECK(ok, "CreateProcess sleep");
        if (!ok) continue;
        printf("SIGNALME %lu %d end\n", pi.dwProcessId, t[i].sig);
        fflush(stdout);
        code = 99;
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0, "signal %d: still running", t[i].sig);
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == t[i].code, "signal %d: exit code %#lx, want %#lx", t[i].sig, code, t[i].code);
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    CHECK(start("exit42", 0, &pi), "CreateProcess exit42");
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 42, "exit code %lu, want 42", code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    test_create_process_errors();
    Sleep(200);   /* the children's monitor writes its line right after it woke us */
    printf(g_fails ? "WW1440 DIAG FAILED\n" : "WW1440 DIAG OK\n");
    return g_fails != 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "sleep")) { Sleep(60000); return 0; }
    if (argc > 1 && !strcmp(argv[1], "exit42")) return 42;
    if (argc > 1 && !strcmp(argv[1], "diag")) return diag();

    WNDCLASSW wc = { 0 };
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpfnWndProc = blank_proc;
    wc.lpszClassName = L"ww1440blank";
    CHECK(RegisterClassW(&wc), "RegisterClass blank");
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"ww1440white";
    wc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    CHECK(RegisterClassW(&wc), "RegisterClass white");
    if (argc > 3 && !strcmp(argv[1], "kid")) return kid((HWND)(ULONG_PTR)strtoul(argv[2], NULL, 10), (DWORD)strtoul(argv[3], NULL, 10), argc > 4);

    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    p_compose = (compose_t)(void *)GetProcAddress(u32, "TitaniaWlTestCompose");
    p_pace = (pace_t)(void *)GetProcAddress(u32, "TitaniaWlTestPace");
    p_xembed = (xembed_t)(void *)GetProcAddress(u32, "TitaniaXembedTest");
    HWND probe = CreateWindowExW(0, L"ww1440white", L"probe", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    BOOL wl = p_compose && decls(probe) >= 0;
    DestroyWindow(probe);
    if (getenv("WW1440_NEED_WAYLAND")) CHECK(wl, "no compositor or no TITANIA_TEST_HOOKS=1");

    test_layered(wl);
    test_noredir(wl);
    test_fullscreen_bars(wl);
    test_embedded(wl);
    test_create_process_errors();
    if (g_fails) { printf("TEST_WW_LAYERED_NOREDIR_1440 FAILED (%d failures, wayland=%d)\n", g_fails, (int)wl); return 1; }
    printf("TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=%d)\n", (int)wl);
    return 0;
}
