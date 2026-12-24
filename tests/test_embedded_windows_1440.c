/*
 * A child window E in the window P of another process (a launcher and the browser inside it): what the two processes tell
 * each other. T is P's top-level window, in this process; E's process is this program with "kid". Groups (argv[1]):
 *  place   two threads place E at once: the place read last counts (bug: the one written last)
 *  ask     DefWindowProc of E asks P first for the cursor and the activation (documented for WM_SETCURSOR, WM_MOUSEACTIVATE)
 *  focus   WM_KILLFOCUS of E names the window that gets the focus, none when T is deactivated (sweep255: E:unfocus(none))
 *  both    E draws with GDI while it has a swapchain too: both reach the compositor (needs one, and the test hooks)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); fflush(stdout); fails++; } } while (0)
#define N(h) ((unsigned long)(ULONG_PTR)(h))
typedef long long (WINAPI *xembed_t)(HWND, int, int, unsigned long long *);
static xembed_t xembed;

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
}
static BOOL wait_pumping(HANDLE h, DWORD ms)
{
    DWORD t = GetTickCount(), r;
    while ((r = MsgWaitForMultipleObjects(1, &h, FALSE, 10, QS_ALLINPUT)) != WAIT_OBJECT_0) {
        pump();
        if (r == WAIT_FAILED || GetTickCount() - t > ms) return FALSE;
    }
    return TRUE;
}
/* pumps until c, at most 10 s (more is only needed when it fails) */
#define UNTIL(c) do { for (DWORD t_ = GetTickCount(); !(c) && GetTickCount() - t_ < 10000; ) { MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); pump(); } } while (0)

/* ---- E's side; the host asks with messages */
enum { M_FILL = WM_APP + 1, M_SWAPCHAIN, M_FOCUS, M_KILLED, M_ACTIVATE, M_BORDER };
static HWND killed = (HWND)-1;
static unsigned long long chan[4];
static LRESULT CALLBACK kid_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_DESTROY: PostQuitMessage(0); break;
    case WM_KILLFOCUS: killed = (HWND)wp; break;
    case WM_CLOSE: DestroyWindow(h); return 0;
    case M_FILL: {
        HDC dc = GetDC(h);
        RECT r = { 0, 0, 100, 80 };
        HBRUSH b = CreateSolidBrush((COLORREF)wp);
        FillRect(dc, &r, b); DeleteObject(b); ReleaseDC(h, dc); GdiFlush();
        return 1;
    }
    case M_SWAPCHAIN:   /* the connection of a swapchain on E to P's process (vulkan.cpp makes the same), closed again */
        chan[0] = N(h); chan[1] = N(GetParent(h));
        return (LRESULT)xembed(NULL, -2, wp ? 12 : 10, chan) >= 0;
    case M_FOCUS: killed = (HWND)-1; SetFocus(h); return 1;
    case M_KILLED: return (LRESULT)killed;
    case M_ACTIVATE: return DefWindowProcW(h, WM_MOUSEACTIVATE, wp, MAKELPARAM(HTCLIENT, WM_LBUTTONDOWN));
    case M_BORDER: return DefWindowProcW(h, WM_SETCURSOR, (WPARAM)h, MAKELPARAM(HTLEFT, WM_MOUSEMOVE));
    }
    return DefWindowProcW(h, m, wp, lp);
}
static int kid(HWND p, HANDLE ready)
{
    WNDCLASSW wc = { 0, kid_proc, 0, 0, GetModuleHandleW(NULL), NULL, LoadCursorW(NULL, (LPCWSTR)IDC_IBEAM), NULL, NULL, L"ew1440kid" };
    RegisterClassW(&wc);
    HWND e = CreateWindowExW(0, L"ew1440kid", L"e", WS_CHILD | WS_VISIBLE, 10, 20, 100, 80, p, (HMENU)5, NULL, NULL);
    if (!e) return 100;
    SetEvent(ready);
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    return 0;
}

/* ---- the host's side */
static HWND top, par;
static int hand;            /* P's answer to WM_SETCURSOR for its child: 1 its hand and TRUE, 2 its arrow, but DefWindowProc answers (FALSE) */
static int asked, activated;
static HWND active_for;
static LRESULT CALLBACK host_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (h == par) switch (m) {
    case WM_SETCURSOR:
        if ((HWND)wp == h) break;
        asked++;
        if (hand == 2) SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_ARROW));
        if (hand == 1) { SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_HAND)); return TRUE; }
        break;
    case WM_MOUSEACTIVATE: activated++; active_for = (HWND)wp; return MA_NOACTIVATE;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static PROCESS_INFORMATION start(void)
{
    static int n;
    char cmd[MAX_PATH + 100], ev[60];
    PROCESS_INFORMATION pi = { 0 };
    STARTUPINFOA si = { sizeof si };
    sprintf(ev, "ew1440-%lu-%d", GetCurrentProcessId(), n++);
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, ev);
    cmd[0] = '"';
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    sprintf(cmd + strlen(cmd), "\" kid %lu %s", N(par), ev);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess %s", cmd);
    CHECK(wait_pumping(ready, 30000), "the child's process does not come");
    CloseHandle(ready);
    return pi;
}
static HWND child(HWND after) { return FindWindowExW(par, after, L"ew1440kid", NULL); }
static void end(PROCESS_INFORMATION pi, HWND e)
{
    DWORD code = 99;
    PostMessageW(e, WM_CLOSE, 0, 0);
    CHECK(wait_pumping(pi.hProcess, 30000) && GetExitCodeProcess(pi.hProcess, &code) && !code, "the child's process: exit code %lu", code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}
static HWND shown_child(int x, int y)   /* the embedded child that is placed at this point of P's client area */
{
    unsigned long long out[4] = { 0 };
    POINT p = { x, y };
    MapWindowPoints(par, top, &p, 1);
    xembed(top, p.x, p.y, out);
    return (HWND)(ULONG_PTR)out[3];
}

static DWORD WINAPI placer(void *arg)
{
    (void)arg;
    HWND w = CreateWindowExW(0, L"ew1440host", L"placer", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    xembed(NULL, -9, 300, NULL);   /* 300 ms between reading the places and writing them */
    SetWindowPos(w, NULL, 10, 10, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    return 0;   /* (its window goes without a relayout that would hide the fault: it was never shown) */
}
static void test_place(void)
{
    PROCESS_INFORMATION pi = start();
    HWND e = child(NULL);
    UNTIL(shown_child(60, 60) == e);
    CHECK(e && shown_child(60, 60) == e, "the child is not placed");
    HANDLE t = CreateThread(NULL, 0, placer, NULL, 0, NULL);
    long long c;
    for (DWORD s = GetTickCount(); (c = xembed(NULL, -9, 0, NULL)) != -1 && GetTickCount() - s < 10000; ) Sleep(1);
    CHECK(c == -1, "the other thread did not place the children");
    SetWindowPos(top, NULL, 0, 0, 500, 300, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(par, SW_HIDE);
    CHECK(shown_child(60, 60) == NULL, "the child shows in a hidden parent");
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "the other thread");
    CHECK(shown_child(60, 60) == NULL, "the other thread put the child back that was hidden meanwhile");
    CloseHandle(t);
    ShowWindow(par, SW_SHOW);
    CHECK(shown_child(60, 60) == e, "the child does not come back");
    end(pi, e);
}
static long long shape(void) { return xembed(NULL, -1, 0, NULL); }
static void over_child(int by, int answer, long long want, const char *what)
{
    POINT p = { 60 + by, 60 };
    hand = answer; asked = 0;
    ClientToScreen(par, &p);
    SetCursorPos(p.x, p.y);
    UNTIL(asked && shape() == want);
    CHECK(asked, "%s: P was not asked", what);
    CHECK(shape() == want, "%s: cursor %lld, want %lld", what, shape(), want);
}
static void test_ask(void)
{
    PROCESS_INFORMATION pi = start();
    HWND e = child(NULL);
    UNTIL(shown_child(60, 60) == e);
    LRESULT r = SendMessageW(e, M_ACTIVATE, (WPARAM)top, 0);
    CHECK(r == MA_NOACTIVATE && activated == 1 && active_for == top, "WM_MOUSEACTIVATE: %ld, P was asked %d times", (long)r, activated);
    over_child(0, TRUE, 32649, "P sets the hand");
    over_child(1, FALSE, 32513, "P leaves it to the child (I-beam)");
    over_child(2, TRUE, 32649, "P sets the hand again");      /* (P's process: its last cursor is not what shows) */
    over_child(3, FALSE, 32513, "the child's I-beam again");  /* (E's process: likewise) */
    over_child(4, 2, 32513, "P sets the arrow and answers FALSE");
    over_child(5, 2, 32513, "P sets the arrow and answers FALSE, second move");
    for (int i = 6; i < 8; i++) {
        SetCursor(LoadCursorW(NULL, (LPCWSTR)IDC_ARROW));
        CHECK(shape() == 32512, "cursor %lld, want the arrow P set on its own", shape());
        over_child(i, FALSE, 32513, i == 6 ? "P set the arrow on its own" : "P set the arrow on its own, second time");
    }
    POINT p = { 250, 150 };
    ClientToScreen(par, &p); SetCursorPos(p.x, p.y);
    UNTIL(shape() == 32512);
    CHECK(shape() == 32512, "cursor %lld over P, want its arrow", shape());
    asked = 0; hand = TRUE;
    SendMessageW(e, M_BORDER, 0, 0);
    CHECK(!asked, "P was asked for the cursor over a sizing border");
    hand = FALSE;
    end(pi, e);
}
static void takes(HWND e, HWND to, const char *what)
{
    SendMessageW(e, M_FOCUS, 0, 0);
    UNTIL(GetFocus() == e);
    CHECK(GetFocus() == e, "%s: the child has not got the focus", what);
    if (to) SetFocus(to);
}
static void lost(HWND e, HWND to, const char *what)
{
    HWND k = (HWND)-1;
    UNTIL((k = (HWND)(LONG_PTR)(LONG)SendMessageW(e, M_KILLED, 0, 0)) != (HWND)-1);
    CHECK(k == to, "%s: WM_KILLFOCUS names %lx, want %lx", what, N(k), N(to));
}
static void test_focus(void)
{
    BOOL (WINAPI *wlfocus)(HWND, BOOL) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFocus");
    PROCESS_INFORMATION one = start(), two;
    HWND e = child(NULL), g;
    UNTIL(shown_child(60, 60) == e);
    wlfocus(top, TRUE);
    takes(e, top, "top-level"); lost(e, top, "the top-level takes it");
    takes(e, par, "parent"); lost(e, par, "the parent takes it");
    takes(e, NULL, "NULL"); SetFocus(NULL); lost(e, NULL, "SetFocus(NULL)");
    two = start();
    g = child(NULL) == e ? child(e) : child(NULL);
    CHECK(g && g != e, "no second child");
    SetWindowPos(g, NULL, 150, 20, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    UNTIL(shown_child(200, 60) == g);
    takes(e, NULL, "third process");
    takes(g, NULL, "third process, its child"); lost(e, g, "a child of a third process takes it");
    takes(e, NULL, "deactivated"); wlfocus(top, FALSE); lost(e, NULL, "the top-level is deactivated");
    /* the compositor's keyboard goes to another window of the program and back, without a leave between them */
    HWND b = CreateWindowExW(0, L"ew1440host", L"b", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 500, 50, 200, 100, NULL, NULL, NULL, NULL);
    pump(); wlfocus(top, TRUE); pump();
    takes(e, NULL, "another window"); wlfocus(b, TRUE); lost(e, NULL, "another window of the program is activated");
    CHECK(GetFocus() == b, "the other window has not got the focus: %lx", N(GetFocus()));
    wlfocus(top, TRUE); UNTIL(GetFocus() == e);
    CHECK(GetFocus() == e, "back, but the child has not got the focus again: %lx", N(GetFocus()));
    DestroyWindow(b);
    end(two, g);
    end(one, e);
}
static void colour(DWORD want, const char *what)   /* in a frame that was committed since the last call (the buffer alone may be new) */
{
    static unsigned long long frames;
    unsigned long long out[4] = { 0 };
    POINT p = { 60, 60 };
    long long c = -9;
    MapWindowPoints(par, top, &p, 1);
    for (DWORD t = GetTickCount(); ((c = xembed(top, p.x, p.y, out)) != want || out[1] <= frames) && GetTickCount() - t < 5000; ) { MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); pump(); }
    CHECK(c == want && out[1] > frames, "%s: %06llx, want %06lx, %llu GDI frames, %llu before", what, c, want, out[1], frames);
    frames = out[1];
}
static long long second(void) { return xembed(top, -10, 0, (unsigned long long[4]){ 0 }); }   /* a swapchain's surface: 0 none, 1 there, 2 above the GDI frames' */
static void test_both(void)
{
    PROCESS_INFORMATION pi = start();
    HWND e = child(NULL);
    SendMessageW(e, M_FILL, RGB(0x11, 0x22, 0x33), 0);
    colour(0x112233, "before the swapchain");
    CHECK(second() == 0, "a second surface without a swapchain: %lld", second());
    CHECK(SendMessageW(e, M_SWAPCHAIN, 1, 0), "no connection for a swapchain");
    CHECK(second() == 2, "the swapchain's surface: %lld, want 2", second());
    SendMessageW(e, M_FILL, RGB(0x44, 0x55, 0x66), 0);
    colour(0x445566, "drawn while there is a swapchain");
    SetWindowPos(par, NULL, 40, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);   /* both go along */
    CHECK(xembed(top, -3, 0, NULL) == 0, "a surface of the child is not where it belongs");
    ShowWindow(par, SW_HIDE); ShowWindow(par, SW_SHOW);
    colour(0x445566, "hidden and shown again");
    CHECK(second() == 2, "the swapchain's surface after both came back: %lld, want 2", second());
    SendMessageW(e, M_SWAPCHAIN, 0, 0);
    SendMessageW(e, M_FILL, RGB(0x77, 0x88, 0x99), 0);
    colour(0x778899, "after the swapchain");
    UNTIL(second() == 0);
    CHECK(second() == 0, "the swapchain's surface stays without a swapchain: %lld", second());
    end(pi, e);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } groups[] = {
        { "place", test_place }, { "ask", test_ask }, { "focus", test_focus }, { "both", test_both } };
    xembed = (xembed_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXembedTest");
    if (argc > 3 && !strcmp(argv[1], "kid")) {
        HWND p = (HWND)(ULONG_PTR)strtoul(argv[2], NULL, 10);
        return kid(p, OpenEventA(EVENT_ALL_ACCESS, FALSE, argv[3]));
    }
    WNDCLASSW wc = { 0, host_proc, 0, 0, GetModuleHandleW(NULL), NULL, LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), (HBRUSH)(COLOR_WINDOW + 1), NULL, L"ew1440host" };
    RegisterClassW(&wc);
    top = CreateWindowExW(0, L"ew1440host", L"t", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 50, 400, 300, NULL, NULL, NULL, NULL);
    par = CreateWindowExW(0, L"ew1440host", L"p", WS_CHILD | WS_VISIBLE, 20, 30, 300, 200, top, NULL, NULL, NULL);
    CHECK(top && par, "host windows");
    pump();
    int ran = 0;
    for (int i = 0; i < (int)(sizeof groups / sizeof *groups); i++) {
        if (argc < 2 || strcmp(argv[1], groups[i].name)) continue;
        if (!xembed || !test_hooks_on()) { CHECK(0, "no test hook (TITANIA_TEST_HOOKS=1)"); break; }
        groups[i].run(); ran++;
    }
    CHECK(ran, "no such group");
    DestroyWindow(top);
    if (fails) { printf("TEST_EMBEDDED_WINDOWS_1440: %d failed\n", fails); return 1; }
    printf("TEST_EMBEDDED_WINDOWS_1440 OK\n");
    return 0;
}
