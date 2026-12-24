/* Windows of a launcher: flashing, WM_ACTIVATEAPP, the focus and the place of a child E in the window of another process.
 *   flash   WM_NCACTIVATE of FlashWindowEx (win-26100-q1440/run19/p33_sweep304_win26100_{x64,x86}.tsv, q1440.flash.*)
 *   app     WM_ACTIVATEAPP goes to every top-level window of the thread (run25/p54_sweep389_win26100_x64.tsv,
 *           focus.hidden_and_minimized_windows; run24/p51_sweep381_win26100_x64.tsv, capture.other_window_NOACTIVATE)
 *   embed   E takes the focus from its launcher (run18/p23_sweep255_win26100_x64.tsv, busy.another_process.focus.*: E:focus(T));
 *           a WH_CBT hook hears who takes it back; E stays in the client area when the parent's frame changes */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
#define N(h) ((unsigned long)(ULONG_PTR)(h))

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
}
static void pump_for(DWORD ms)
{
    for (DWORD t = GetTickCount(); GetTickCount() - t < ms; ) { MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); pump(); }
}
/* pumps until c, 3 s at most (more is only needed when it fails) */
#define UNTIL(c) do { for (DWORD t_ = GetTickCount(); !(c) && GetTickCount() - t_ < 3000; ) pump_for(5); } while (0)

typedef long long (WINAPI *xembed_t)(HWND, int, int, unsigned long long *);
static xembed_t xembed;
static int hold(int at) { return (int)xembed(NULL, -11, at, NULL); }   /* where our side stops (src/xwindow.cpp tt_xembed_test_focus); -1: asks */

/* ---- flash */
static char nc[64];
static int stop_at;          /* FLASHW_STOP inside this message */
static UINT stop_count;
static DWORD stopped;
static LRESULT CALLBACK flash_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCACTIVATE && strlen(nc) < sizeof nc - 1) {
        nc[strlen(nc)] = wp ? '1' : '0';
        if (stop_at && (int)strlen(nc) == stop_at) {
            FLASHWINFO f = { sizeof f, h, FLASHW_STOP, stop_count, 0 };
            stop_at = 0;
            stopped = FlashWindowEx(&f);
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void flashes(HWND h, DWORD flags, UINT count, DWORD ms, const char *want, BOOL ret, const char *what)
{
    FLASHWINFO f = { sizeof f, h, flags, count, ms };
    memset(nc, 0, sizeof nc);
    SetLastError(0xBEEF);
    BOOL r = FlashWindowEx(&f);
    CHECK(r == ret && GetLastError() == 0xBEEF, "%s: %#x, error %lu", what, r, GetLastError());
    UNTIL(strlen(nc) >= strlen(want));
    pump_for(3 * ms);        /* nothing more comes */
    CHECK(!strcmp(nc, want), "%s: WM_NCACTIVATE %s, want %s", what, nc, want);
}
static HWND in;
static DWORD CALLBACK stop_thread(void *p)
{
    FLASHWINFO f = { sizeof f, in, FLASHW_STOP, 0, 0 };
    FlashWindowEx(&f);       /* (its message waits for our loop) */
    return 0;
}
static DWORD CALLBACK stop_in_tick(void *p)   /* another thread stops the flashing while a flash of the timer is on its way */
{
    for (int i = 0; i < 3000 && hold(-1) != -4; i++) Sleep(1);
    BOOL held = hold(-1) == -4;
    HANDLE t = CreateThread(NULL, 0, stop_thread, NULL, 0, NULL);
    Sleep(100);
    hold(0);
    WaitForSingleObject(t, 5000); CloseHandle(t);
    return held;
}
static void test_flash(void)
{
    WNDCLASSW wc = { 0, flash_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"geom1440flash" };
    RegisterClassW(&wc);
    in = CreateWindowExW(0, wc.lpszClassName, L"in", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND act = CreateWindowExW(0, wc.lpszClassName, L"act", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 200, 200, 100, NULL, NULL, NULL, NULL);
    SetForegroundWindow(act);
    pump();
    CHECK(GetForegroundWindow() == act, "the second window is not active");

    flashes(in, FLASHW_ALL | FLASHW_TIMER, 3, 20, "0101010", 0x8000, "inactive ALL_TIMER 3");
    flashes(in, FLASHW_ALL, 1, 20, "010", 0x8000, "inactive ALL 1");
    flashes(in, FLASHW_ALL, 0, 20, "0", 0x8000, "inactive ALL 0");
    FlashWindow(in, FALSE); FlashWindow(in, FALSE);   /* the state of the row before ends */
    flashes(in, FLASHW_CAPTION | FLASHW_TIMER, 2, 20, "01010", 0x8000, "inactive CAPTION_TIMER 2");
    flashes(in, FLASHW_ALL | FLASHW_TIMERNOFG, 3, 20, "00", 0x8000, "inactive ALL_TIMERNOFG 3");
    DWORD t = GetTickCount();
    flashes(in, FLASHW_TRAY | FLASHW_TIMER, 3, 20, "0", 0, "inactive TRAY_TIMER 3");
    CHECK(GetTickCount() - t >= 6 * 20, "the end of the flashing in the task bar came after %lu ms", GetTickCount() - t);
    flashes(act, FLASHW_ALL | FLASHW_TIMER, 3, 20, "0101011", 0x8000, "active ALL_TIMER 3");
    flashes(act, FLASHW_ALL, 1, 20, "011", 0x8000, "active ALL 1");
    /* no end for a count of 0, until FLASHW_STOP: one more, at once */
    stop_at = 9; stopped = 99;
    flashes(in, FLASHW_ALL | FLASHW_TIMER, 0, 20, "0101010100", 0x8000, "ALL_TIMER 0, STOP");
    CHECK(!stopped, "FLASHW_STOP %#lx", stopped);
    /* a count with FLASHW_STOP (as many programs give) ends it as well: the real state comes last */
    stop_at = 8; stopped = 99; stop_count = 0xFFFFFFFF;
    flashes(in, FLASHW_ALL, 0xFFFFFFFF, 20, "010101010", 0x8000, "ALL -1, STOP -1");
    CHECK(stopped == 0x8000, "FLASHW_STOP -1 %#lx", stopped);
    {
        FLASHWINFO f = { sizeof f, in, FLASHW_ALL | FLASHW_TIMER, 0, 20 };
        DWORD held = 0;
        FlashWindowEx(&f);
        hold(4);
        HANDLE s = CreateThread(NULL, 0, stop_in_tick, NULL, 0, NULL);
        UNTIL(WaitForSingleObject(s, 0) == WAIT_OBJECT_0);
        CHECK(GetExitCodeThread(s, &held) && held == 1, "no flash of the timer to stop: %lu", held);
        CloseHandle(s);
        flashes(in, FLASHW_ALL, 0, 20, "0", 0x8000, "after a STOP of another thread");
        FlashWindow(in, FALSE); FlashWindow(in, FALSE);
    }
    /* FlashWindow meanwhile: count_0.FlashWindow_TRUE_after_1_s and _FALSE_: 1 0 and 0, then the end */
    for (int invert = 0; invert < 2; invert++) {
        FLASHWINFO f = { sizeof f, in, FLASHW_ALL | FLASHW_TIMER, 0, 60 };
        const char *want = invert ? "01010" "10" : "01010" "0";
        memset(nc, 0, sizeof nc);
        FlashWindowEx(&f);
        UNTIL(strlen(nc) >= 5);
        CHECK(FlashWindow(in, invert) == 0, "FlashWindow(%d) while it flashes", invert);
        UNTIL(strlen(nc) >= strlen(want));
        pump_for(150);
        CHECK(!strcmp(nc, want), "FlashWindow(%d): WM_NCACTIVATE %s, want %s", invert, nc, want);
    }
    /* a timeout of 0: the caret's blink time, about 530 ms */
    FLASHWINFO f = { sizeof f, in, FLASHW_ALL | FLASHW_TIMER, 1, 0 };
    memset(nc, 0, sizeof nc);
    t = GetTickCount();
    FlashWindowEx(&f);
    UNTIL(nc[1]);
    t = GetTickCount() - t;
    CHECK(nc[1] == '1' && t >= 450, "timeout 0: %s after %lu ms", nc, t);
    DestroyWindow(in);       /* while it flashes */
    pump_for(20);
    DestroyWindow(act);
}

/* ---- app */
static char said[512];
static HWND win[3];          /* A, B, D (hidden) */
static LRESULT CALLBACK app_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    const char *n = m == WM_ACTIVATEAPP ? "APP" : m == WM_NCACTIVATE ? "NC" : m == WM_ACTIVATE ? "ACT" : m == WM_SETFOCUS ? "SET" : m == WM_KILLFOCUS ? "KILL" : NULL;
    for (int i = 0; n && i < 3; i++) if (h == win[i] && strlen(said) < sizeof said - 32) sprintf(said + strlen(said), "%c:%s(%d) ", "ABD"[i], n, m == WM_ACTIVATE ? LOWORD(wp) : (int)wp);
    return DefWindowProcW(h, m, wp, lp);
}
static HANDLE up, end;
static HWND far_window;
static DWORD CALLBACK other_thread(void *p)
{
    MSG m; (void)p;
    far_window = CreateWindowExW(0, L"geom1440app", L"C", WS_POPUP, 300, 0, 50, 50, NULL, NULL, NULL, NULL);
    ShowWindow(far_window, SW_SHOWNA);
    SetEvent(up);
    while (MsgWaitForMultipleObjects(1, &end, FALSE, INFINITE, QS_ALLINPUT) != WAIT_OBJECT_0) while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    DestroyWindow(far_window);
    return 0;
}
static void heard(const char *want, const char *what)
{
    pump();
    CHECK(!strcmp(said, want), "%s:\n  got  %s\n  want %s", what, said, want);
    said[0] = 0;
}
static void test_app(void)
{
    WNDCLASSW wc = { 0, app_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"geom1440app" };
    RegisterClassW(&wc);
    win[2] = CreateWindowExW(0, wc.lpszClassName, L"D", WS_POPUP, 0, 300, 50, 50, NULL, NULL, NULL, NULL);
    win[0] = CreateWindowExW(0, wc.lpszClassName, L"A", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    win[1] = CreateWindowExW(0, wc.lpszClassName, L"B", WS_POPUP | WS_VISIBLE, 150, 0, 100, 100, NULL, NULL, NULL, NULL);
    SetForegroundWindow(win[1]);
    pump();
    CHECK(GetForegroundWindow() == win[1] && GetFocus() == win[1], "B is not active");
    said[0] = 0;
    SetForegroundWindow(GetDesktopWindow());   /* the shell's window: another program gets the foreground */
    heard("B:NC(0) B:ACT(0) B:APP(0) A:APP(0) D:APP(0) B:KILL(0) ", "the foreground goes to another program");
    SetForegroundWindow(win[1]);
    heard("B:APP(1) A:APP(1) D:APP(1) B:NC(1) B:ACT(1) B:SET(0) ", "it comes back");
    up = CreateEventW(NULL, FALSE, FALSE, NULL); end = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, other_thread, NULL, 0, NULL);
    WaitForSingleObject(up, 10000); pump(); said[0] = 0;
    SetForegroundWindow(far_window);   /* focus.own_SetForegroundWindow_of_another_thread */
    heard("B:NC(0) B:ACT(0) B:APP(0) B:KILL(0) ", "a window of another thread of the program");
    SetEvent(end); WaitForSingleObject(t, 10000); pump();
    for (int i = 0; i < 3; i++) { HWND h = win[i]; win[i] = NULL; DestroyWindow(h); }
}

/* ---- embed: E's side; the host asks with messages */
enum { M_FOCUS = WM_APP + 1, M_HEARD };
static int keys;
static HWND got, back, hook_to;   /* WM_SETFOCUS names, SetFocus returns; the hook's wParam when E loses it */
static LRESULT CALLBACK cbt(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_SETFOCUS && lp) hook_to = (HWND)wp;
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK kid_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DESTROY) PostQuitMessage(0);
    if (m == WM_SETFOCUS) got = (HWND)wp;
    if (m == M_FOCUS) { got = (HWND)-1; back = SetFocus(h); hook_to = (HWND)-1; return 1; }
    if (m == WM_KEYDOWN) keys++;
    if (m == M_HEARD && wp == 4) return keys;
    if (m == M_HEARD) return (LRESULT)(wp == 0 ? got : wp == 1 ? back : hook_to);
    return DefWindowProcW(h, m, wp, lp);
}
static int kid(HWND p, HANDLE ready)
{
    MSG m;
    WNDCLASSW wc = { 0, kid_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"geom1440kid" };
    RegisterClassW(&wc);
    if (!SetWindowsHookExW(WH_CBT, cbt, NULL, GetCurrentThreadId())) return 101;
    if (!CreateWindowExW(0, wc.lpszClassName, L"e", WS_CHILD | WS_VISIBLE, 10, 20, 100, 80, p, NULL, NULL, NULL)) return 100;
    SetEvent(ready);
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    return 0;
}
static HWND top, par, e;
static HWND at(int x, int y)   /* the embedded child that is placed at this point of P's client area */
{
    unsigned long long out[4] = { 0 };
    POINT p = { x, y };
    MapWindowPoints(par, top, &p, 1);
    xembed(top, p.x, p.y, out);
    return (HWND)(ULONG_PTR)out[3];
}
static BOOL in_place(void) { return at(12, 22) == e && at(108, 98) == e && at(8, 50) != e && at(112, 50) != e && at(50, 18) != e && at(50, 102) != e; }
static HWND says(int what) { return (HWND)(ULONG_PTR)(DWORD)SendMessageW(e, M_HEARD, what, 0); }
static void test_embed(void)
{
    char cmd[MAX_PATH + 100], ev[60];
    PROCESS_INFORMATION pi = { 0 };
    STARTUPINFOA si = { sizeof si };
    DWORD code = 99;
    void (WINAPI *wlfocus)(HWND, BOOL) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFocus");
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"geom1440host" };
    RegisterClassW(&wc);
    top = CreateWindowExW(0, wc.lpszClassName, L"t", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 50, 400, 300, NULL, NULL, NULL, NULL);
    par = CreateWindowExW(0, wc.lpszClassName, L"p", WS_CHILD | WS_VISIBLE, 20, 30, 300, 200, top, NULL, NULL, NULL);
    sprintf(ev, "geom1440-%lu", GetCurrentProcessId());
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, ev);
    cmd[0] = '"';
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    sprintf(cmd + strlen(cmd), "\" kid %lu %s", N(par), ev);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess %s", cmd);
    DWORD r;
    while ((r = MsgWaitForMultipleObjects(1, &ready, FALSE, 20000, QS_ALLINPUT)) == WAIT_OBJECT_0 + 1) pump();
    CHECK(r == WAIT_OBJECT_0, "the child's process does not come");
    e = FindWindowExW(par, NULL, L"geom1440kid", NULL);
    UNTIL(at(50, 60) == e);
    CHECK(e && in_place(), "the child is not where it was made");

    wlfocus(top, TRUE); pump();
    HWND from[2] = { top, par };
    for (int i = 0; i < 2; i++) {
        SetFocus(from[i]); pump();
        CHECK(GetFocus() == from[i], "the launcher has not got the focus");
        SendMessageW(e, M_FOCUS, 0, 0);
        UNTIL(GetFocus() == e);
        CHECK(GetFocus() == e, "the child has not got the focus");
        CHECK(says(0) == from[i], "its WM_SETFOCUS names %lx, want %lx", N(says(0)), N(from[i]));
        CHECK(says(1) == from[i], "its SetFocus returns %lx, want %lx", N(says(1)), N(from[i]));
        SetFocus(from[i]);
        UNTIL(says(3) != (HWND)(ULONG_PTR)(DWORD)-1);
        CHECK(says(3) == from[i], "HCBT_SETFOCUS names %lx, want %lx", N(says(3)), N(from[i]));
    }

    /* the child takes the focus, the user goes to another window and back: "took it" is read by our side after the first
     * change of the window and answered after the second, "gave it up" comes after that (the focus was nowhere from then on) */
    HWND b = CreateWindowExW(0, wc.lpszClassName, L"b", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 500, 50, 200, 100, NULL, NULL, NULL, NULL);
    pump(); wlfocus(top, TRUE); pump();
    SendMessageW(e, M_FOCUS, 0, 0); UNTIL(GetFocus() == e);
    wlfocus(top, FALSE); UNTIL(!says(3));
    SetWindowPos(e, NULL, 30, 20, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);   /* our side has read all it sent before */
    UNTIL(at(122, 50) == e);
    hold(1); wlfocus(top, TRUE);
    UNTIL(hold(-1) == -1);
    SendMessageW(e, M_FOCUS, 0, 0);
    CHECK(hold(-1) == -1 && GetFocus() == e && says(1) == e, "it did not get the focus back: %d, %lx, %lx", hold(-1), N(GetFocus()), N(says(1)));
    wlfocus(b, TRUE); UNTIL(!says(3));
    hold(2); UNTIL(hold(-1) == -2);
    CHECK(hold(-1) == -2 && !says(3) && GetFocus() == b, "the other window: %d, %lx, %lx", hold(-1), N(says(3)), N(GetFocus()));
    wlfocus(top, TRUE); hold(0);
    pump_for(300);
    CHECK(GetFocus() == e, "back, but the child has not got the focus again: %lx", N(GetFocus()));
    /* the claim is refused as the launcher is not active; the user comes back before our side has noted that.
     * i 1: the launcher had the focus when the user went away, 0: the child had it */
    for (int i = 1; i >= 0; i--) {
        if (i) { SetFocus(par); UNTIL(says(3) == par); }
        wlfocus(b, TRUE); if (!i) UNTIL(!says(3));
        SetWindowPos(e, NULL, i ? 10 : 30, 20, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        UNTIL((at(122, 50) == e) == !i);
        hold(3); SendMessageW(e, M_FOCUS, 0, 0);
        UNTIL(hold(-1) == -3);
        CHECK(hold(-1) == -3 && GetFocus() == b, "refused %d: %d, %lx", i, hold(-1), N(GetFocus()));
        wlfocus(top, TRUE); hold(0);
        pump_for(300);
        CHECK(GetFocus() == e, "claimed while the user comes back, %d: the focus is %lx", i, N(GetFocus()));
        INPUT k[2] = { { INPUT_KEYBOARD }, { INPUT_KEYBOARD } };
        k[0].ki.wVk = k[1].ki.wVk = 'Q'; k[1].ki.dwFlags = KEYEVENTF_KEYUP;
        SendInput(2, k, sizeof k[0]);
        UNTIL(says(4) == (HWND)(ULONG_PTR)(2 - i));
        CHECK(says(4) == (HWND)(ULONG_PTR)(2 - i), "%d: the child got %lu keys", i, N(says(4)));
    }
    /* the program activates the launcher itself, the child claims the focus, the launcher takes it back: it stays there
     * when the compositor's word of the activation comes */
    wlfocus(b, TRUE); UNTIL(!says(3));
    SetWindowPos(e, NULL, 10, 20, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    UNTIL(at(122, 50) != e);
    SetForegroundWindow(top);
    hold(3); SendMessageW(e, M_FOCUS, 0, 0);
    UNTIL(hold(-1) == -3);
    CHECK(hold(-1) == -3 && GetFocus() == e, "the child's claim: %d, %lx", hold(-1), N(GetFocus()));
    SetFocus(par); wlfocus(top, TRUE); hold(0);
    pump_for(300);
    CHECK(GetFocus() == par, "the launcher took the focus back, but it is %lx, want %lx", N(GetFocus()), N(par));
    DestroyWindow(b);
    SetWindowPos(e, NULL, 10, 20, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    UNTIL(in_place());

    RECT c0, c1;
    static const struct { int index; LONG bit; const char *name; } f[] = {
        { GWL_STYLE, WS_THICKFRAME, "WS_THICKFRAME" }, { GWL_EXSTYLE, WS_EX_CLIENTEDGE, "WS_EX_CLIENTEDGE" }, { GWL_STYLE, WS_CAPTION, "WS_CAPTION" } };
    for (int on = 1; on >= 0; on--)
        for (int i = 0; i < 3; i++) {
            POINT p0 = { 0, 0 }, p1 = { 0, 0 };
            GetClientRect(par, &c0); ClientToScreen(par, &p0);
            SetWindowLongW(par, f[i].index, (GetWindowLongW(par, f[i].index) & ~f[i].bit) | (on ? f[i].bit : 0));
            GetClientRect(par, &c1); ClientToScreen(par, &p1);
            CHECK(p0.x != p1.x || p0.y != p1.y, "%s %d does not move the client area", f[i].name, on);
            CHECK(in_place(), "%s %d: the child is not in its place in the client area", f[i].name, on);
        }
    PostMessageW(e, WM_CLOSE, 0, 0);
    while ((r = MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 20000, QS_ALLINPUT)) == WAIT_OBJECT_0 + 1) pump();
    CHECK(r == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && !code, "the child's process: exit code %lu", code);
    DestroyWindow(top);
}

int main(int argc, char **argv)
{
    if (argc > 3 && !strcmp(argv[1], "kid")) return kid((HWND)(ULONG_PTR)strtoul(argv[2], NULL, 10), OpenEventA(EVENT_ALL_ACCESS, FALSE, argv[3]));
    xembed = (xembed_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXembedTest");
    if (!xembed || !GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFocus") || !test_hooks_on()) { printf("FAIL: no test hook (TITANIA_TEST_HOOKS=1)\n"); return 1; }
    const char *part = argc > 1 ? argv[1] : "";   /* flash, windows; none: both */
    if (strcmp(part, "windows")) test_flash();
    if (strcmp(part, "flash")) { test_app(); test_embed(); }
    if (fails) { printf("TEST_WINDOW_GEOM_1440: %d failed\n", fails); return 1; }
    printf("TEST_WINDOW_GEOM_1440 OK\n");
    return 0;
}
