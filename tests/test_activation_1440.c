/* Activation and keyboard focus as the compositor changes them (WND-1, 2, 5, 10; SIB5-4, 5, 6).
 *   (none)  the messages at a change of the focus, without a compositor (test hooks)
 *   seat    a compositor that gives the newest window the keyboard (weston --fake-seat)
 *   layer   windows a full-screen program shows without activation, and its menus (KWin: zwlr_layer_shell_v1)
 *   program windows of a second program (the mode note) over it
 * The order at the loss and the return: win-26100-q1440/run24/p51_diff_381.txt, capture.active_window and
 * capture.other_window_NOACTIVATE, .other_window_owned (rows W); run25/p54_sweep389_win26100_x64.tsv,
 * focus.PeekMessage_all.no_dispatch (sent, never seen by PeekMessage), focus.hidden_and_minimized_windows: WM_ACTIVATEAPP
 * goes to every top-level window of the thread, hidden ones too, in their order on the screen. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static BOOL (WINAPI *wlfocus)(HWND, BOOL);
static BOOL (WINAPI *host)(HWND, int, int, int);
static int (WINAPI *hints)(HWND, int);
static LONG (WINAPI *wnf)(const ULONGLONG *, const void *, const void *, ULONG *, void *, ULONG *);

static char logs[2][2048];   /* [1]: a second thread's window */
static HWND win[4];          /* A, B, C (the second thread's), D (hidden) */
static void note(int l, const char *how, HWND h, UINT m, WPARAM wp)
{
    const char *n = m == WM_ACTIVATEAPP ? "APP" : m == WM_NCACTIVATE ? "NC" : m == WM_ACTIVATE ? "ACT" : m == WM_SETFOCUS ? "SET" : m == WM_KILLFOCUS ? "KILL"
                  : m == WM_CANCELMODE ? "CANCEL" : m == WM_CAPTURECHANGED ? "CAPCH" : NULL;
    int who = '?', to = 0;
    if (!n || strlen(logs[l]) > sizeof logs[l] - 64) return;
    for (int i = 0; i < 4; i++) { if (h == win[i]) who = 'A' + i; if (wp && (HWND)wp == win[i]) to = 'A' + i; }
    if ((m == WM_SETFOCUS || m == WM_KILLFOCUS) && to) sprintf(logs[l] + strlen(logs[l]), "%s%c:%s(%c) ", how, who, n, to);
    else sprintf(logs[l] + strlen(logs[l]), "%s%c:%s(%x) ", how, who, n, (unsigned)wp);
}
static int die_on_key, raws;
static DWORD app_tid[2];     /* the last WM_ACTIVATEAPP's lParam */
static HWND clicked;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    note(h == win[2], "", h, m, wp);
    if (m == WM_ACTIVATEAPP) app_tid[h == win[2]] = (DWORD)lp;
    if (m == WM_LBUTTONDOWN) clicked = h;
    if (m == WM_INPUT) raws++;
    if (m == WM_KEYDOWN && die_on_key) { die_on_key = 0; DestroyWindow(h); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}
static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { note(0, "posted ", m.hwnd, m.message, m.wParam); DispatchMessageW(&m); }
}
static void pump_for(DWORD ms)
{
    for (DWORD t = GetTickCount(); GetTickCount() - t < ms; ) { MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); pump(); }
}
/* pumps until c, 4 s at most; what must not come is looked for after a short pause behind the event it would follow */
#define UNTIL(c) for (DWORD t_ = GetTickCount(); !(c) && GetTickCount() - t_ < 4000; ) pump_for(5)
#define KEYS(h) (hints(h, 10) == 1)   /* the compositor's keyboard is on h */
static void is(int l, const char *want, const char *what)
{
    CHECK(!strcmp(logs[l], want), "%s:\n  got  %s\n  want %s", what, logs[l], want);
    logs[l][0] = 0;
}
static int count(const char *what) { int n = 0; for (const char *p = logs[0]; (p = strstr(p, what)); p++) n++; return n; }
static HWND make(DWORD ex, DWORD style, int x, int y, int w, int h) { return CreateWindowExW(ex, L"act1440", L"act", style, x, y, w, h, NULL, NULL, GetModuleHandleW(NULL), NULL); }

static HANDLE up, gone;
static volatile LONG u10_race_stop;
static DWORD CALLBACK u10_focus_race_thread(void *p)
{
    HWND h = (HWND)p;
    while (!InterlockedCompareExchange(&u10_race_stop, 0, 0)) {
        wlfocus(h, TRUE);
        SwitchToThread();
    }
    return 0;
}
static DWORD CALLBACK other_thread(void *p)
{
    MSG m; (void)p;
    win[2] = make(0, WS_POPUP, 300, 0, 50, 50);
    ShowWindow(win[2], SW_SHOWNA);
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    logs[1][0] = 0;
    SetEvent(up);
    while (GetMessageW(&m, NULL, 0, 0) > 0) { note(1, "posted ", m.hwnd, m.message, m.wParam); DispatchMessageW(&m); }
    DestroyWindow(win[2]);
    SetEvent(gone);
    return 0;
}
static DWORD foreground_pid(void)
{
    static const ULONGLONG name = 0x0D83063EA3BC7875ull;   /* WNF_SHEL, sequence 15 (src/wnf.cpp) */
    ULONG stamp = 0, pid = 0, n = sizeof pid;
    CHECK(!wnf(&name, NULL, NULL, &stamp, &pid, &n), "no foreground state");
    return pid;
}
static void messages(void)
{
    MSG m; DWORD tid;
    win[3] = make(0, WS_POPUP, 0, 300, 50, 50);
    win[0] = make(0, WS_POPUP, 0, 0, 100, 100); win[1] = make(0, WS_POPUP, 150, 0, 100, 100);
    ShowWindow(win[0], SW_SHOW); pump(); ShowWindow(win[1], SW_SHOW); pump();
    CHECK(GetForegroundWindow() == win[1], "the second window is not active");
    logs[0][0] = 0;

    wlfocus(win[0], FALSE); wlfocus(win[1], TRUE); pump();   /* the compositor follows what the program did */
    is(0, "", "a change the program made itself comes back from the compositor");
    CHECK(GetForegroundWindow() == win[1] && GetFocus() == win[1], "the second window is not active any more");

    /* U10 regression: concurrent wlfocus(win[1], TRUE) while win[1] is activating must not clobber focus_hwnd */
    {
        InterlockedExchange(&u10_race_stop, 0);
        HANDLE rth = CreateThread(NULL, 0, u10_focus_race_thread, win[1], 0, NULL);
        CHECK(rth != NULL, "u10 race thread");
        int clobbered = 0;
        for (int i = 0; i < 200; i++) {
            SetActiveWindow(win[0]);
            SetActiveWindow(win[1]);
            pump();
            if (GetForegroundWindow() != win[1] || GetFocus() != win[1]) clobbered++;
        }
        InterlockedExchange(&u10_race_stop, 1);
        if (rth) { WaitForSingleObject(rth, 5000); CloseHandle(rth); }
        SetActiveWindow(win[1]); pump();
        CHECK(clobbered == 0, "concurrent wlfocus(had==true) clobbered focus/active %d/200 times", clobbered);
        CHECK(GetForegroundWindow() == win[1] && GetFocus() == win[1], "post-race focus lost");
        logs[0][0] = 0;
    }

    wlfocus(win[1], FALSE); pump();
    is(0, "B:NC(0) B:ACT(0) B:APP(0) A:APP(0) D:APP(0) B:KILL(0) ", "another program takes the foreground");
    CHECK(!GetForegroundWindow() && !GetFocus() && foreground_pid() != GetCurrentProcessId(), "still in front");
    wlfocus(win[1], TRUE); pump();
    is(0, "B:APP(1) A:APP(1) D:APP(1) B:NC(1) B:ACT(1) B:SET(0) ", "it comes back");
    CHECK(GetForegroundWindow() == win[1] && GetFocus() == win[1] && foreground_pid() == GetCurrentProcessId(), "not in front");

    wlfocus(win[1], FALSE);
    CHECK(!PeekMessageW(&m, NULL, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE), "a key");
    is(0, "B:NC(0) B:ACT(0) B:APP(0) A:APP(0) D:APP(0) B:KILL(0) ", "a loop that takes only keys");
    wlfocus(win[1], TRUE); pump(); logs[0][0] = 0;

    wlfocus(win[0], TRUE); pump();   /* a click on the program's other window */
    is(0, "B:NC(0) B:ACT(0) A:NC(1) A:ACT(1) B:KILL(A) A:SET(B) ", "the other window of the program");
    CHECK(GetForegroundWindow() == win[0] && GetFocus() == win[0], "the first window is not active");

    SetCapture(win[1]); logs[0][0] = 0;
    wlfocus(win[0], FALSE); pump();
    is(0, "B:CANCEL(0) B:CAPCH(0) A:NC(0) A:ACT(0) B:APP(0) A:APP(0) D:APP(0) A:KILL(0) ", "the capture of the program's other window");
    CHECK(!GetCapture(), "the capture stayed");
    wlfocus(win[0], TRUE); pump(); logs[0][0] = 0;

    up = CreateEventW(NULL, FALSE, FALSE, NULL); gone = CreateEventW(NULL, FALSE, FALSE, NULL);
    CloseHandle(CreateThread(NULL, 0, other_thread, NULL, 0, &tid));
    WaitForSingleObject(up, 10000); SetCapture(win[0]); pump(); logs[0][0] = 0;
    wlfocus(win[2], TRUE); pump();
    SendMessageW(win[2], WM_NULL, 0, 0); SendMessageW(win[2], WM_NULL, 0, 0);
    for (int i = 0; i < 2000 && !strstr(logs[1], "SET"); i++) Sleep(1);
    is(0, "posted A:CAPCH(0) A:CAPCH(0) A:NC(0) A:ACT(0) A:APP(0) A:KILL(0) ", "a window of another thread: the first one");   /* focus.own_SetForegroundWindow_of_another_thread */
    is(1, "C:APP(1) C:NC(1) C:ACT(1) C:SET(0) ", "a window of another thread");
    CHECK(app_tid[0] == tid && app_tid[1] == GetCurrentThreadId(), "WM_ACTIVATEAPP names the threads %lu and %lu, not %lu and %lu", app_tid[0], app_tid[1], tid, GetCurrentThreadId());
    CHECK(!GetCapture(), "the capture stayed with a window that is not active");
    host(win[2], 4, 1, 0); host(win[2], 1, 5, 5); host(win[2], 3, 0x110, 1); host(win[2], 3, 0x110, 0);
    UNTIL(clicked);
    CHECK(clicked == win[2], "the click went to %p", clicked);
    PostThreadMessageW(tid, WM_QUIT, 0, 0);
    WaitForSingleObject(gone, 10000); pump();

    /* the program gives its activation up itself, then the compositor takes the keyboard */
    ShowWindow(win[1], SW_HIDE); wlfocus(win[0], TRUE); pump(); ShowWindow(win[0], SW_HIDE); pump(); logs[0][0] = 0;
    CHECK(!GetForegroundWindow(), "a hidden window is active");
    wlfocus(win[0], FALSE); pump();
    is(0, "", "hidden by the program, then left by the compositor");
    CHECK(foreground_pid() != GetCurrentProcessId(), "a program without an active window is the session's foreground process");
}

static void seat(void)
{
    win[0] = make(0, WS_OVERLAPPEDWINDOW, 0, 0, 300, 200);
    ShowWindow(win[0], SW_SHOW); UNTIL(KEYS(win[0])); pump_for(50);
    CHECK(KEYS(win[0]), "the compositor gives the first window no keyboard");
    CHECK(count("A:APP(1)") == 1 && count("A:ACT(1)") == 1 && count("A:SET") == 1 && !count("APP(0)") && !count("ACT(0)"), "the first show: %s", logs[0]);
    logs[0][0] = 0;
    win[1] = make(0, WS_OVERLAPPEDWINDOW, 0, 0, 200, 150);
    ShowWindow(win[1], SW_SHOW); UNTIL(KEYS(win[1])); pump_for(50);
    CHECK(!count("APP") && count("A:ACT(0)") == 1 && count("B:ACT(1)") == 1 && count("B:SET") == 1, "a second window: %s", logs[0]);
    logs[0][0] = 0;
    DestroyWindow(win[1]); UNTIL(KEYS(win[0])); pump_for(50);
    CHECK(!count("A:APP"), "the second window ends: %s", logs[0]);
    CHECK(GetForegroundWindow() == win[0], "the first window is not active again");

    /* a splash is active, the main window is shown without activation (and gets the compositor's keyboard), the splash ends */
    win[1] = make(0, WS_OVERLAPPEDWINDOW, 0, 0, 300, 200);
    ShowWindow(win[1], SW_SHOWNA); UNTIL(KEYS(win[1])); pump_for(50);
    CHECK(KEYS(win[1]) && GetForegroundWindow() == win[0], "shown without activation, and active");
    RAWINPUTDEVICE rid = { 1, 6, 0, NULL };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "no raw input");
    DestroyWindow(win[0]); pump_for(50);
    CHECK(GetForegroundWindow() == win[1] && GetFocus() == win[1], "the main window is not active after the splash");
    raws = 0; host(win[1], 0, 30, 1); host(win[1], 0, 30, 0);
    for (int n = 0; n < 100 && raws < 2; n++) pump_for(5);
    CHECK(raws == 2, "%d WM_INPUT for a key after the splash ended", raws);
    rid.dwFlags = RIDEV_REMOVE; RegisterRawInputDevices(&rid, 1, sizeof rid);

    /* a window that ends while Enter and the left button are down: nobody tells of their release */
    DestroyWindow(win[1]);
    HWND d = make(0, WS_OVERLAPPEDWINDOW, 0, 0, 300, 200);
    ShowWindow(d, SW_SHOW); UNTIL(KEYS(d));
    INPUT i = { INPUT_KEYBOARD }; i.ki.wVk = VK_F8;
    SendInput(1, &i, sizeof i); pump();
    die_on_key = 1;
    host(d, 3, 0x110, 1); host(d, 0, 28, 1);
    CHECK((GetAsyncKeyState(VK_RETURN) & 0x8000) && (GetAsyncKeyState(VK_LBUTTON) & 0x8000), "the input did not come");
    for (int n = 0; n < 200 && IsWindow(d); n++) { pump(); Sleep(5); }
    CHECK(!IsWindow(d), "the window lives");
    CHECK(GetAsyncKeyState(VK_F8) & 0x8000, "a key that SendInput pressed is up");
    d = make(0, WS_OVERLAPPEDWINDOW, 0, 0, 300, 200);
    ShowWindow(d, SW_SHOW); UNTIL(KEYS(d));
    CHECK(!(GetAsyncKeyState(VK_RETURN) & 0x8000) && !(GetKeyState(VK_RETURN) & 0x8000), "Enter stays down: %x %x", (WORD)GetAsyncKeyState(VK_RETURN), (WORD)GetKeyState(VK_RETURN));
    CHECK(!(GetAsyncKeyState(VK_LBUTTON) & 0x8000) && !(GetKeyState(VK_LBUTTON) & 0x8000), "the button stays down");
    i.ki.dwFlags = KEYEVENTF_KEYUP; SendInput(1, &i, sizeof i);
    DestroyWindow(d);
}

/* the full-screen program: how often it lost the foreground or the focus */
static LONG lost;
static LRESULT CALLBACK game_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if ((m == WM_ACTIVATEAPP && !wp) || m == WM_KILLFOCUS) lost++;
    if (m == WM_APP) return lost;
    return DefWindowProcW(h, m, wp, lp);
}
static const struct { const char *what; DWORD ex, style; int cmd; } kinds[] = {
    { "NOACTIVATE TOPMOST TOOLWINDOW", WS_EX_NOACTIVATE | WS_EX_TOPMOST | WS_EX_TOOLWINDOW, WS_POPUP, SW_SHOWNOACTIVATE },
    { "NOACTIVATE, SW_SHOW", WS_EX_NOACTIVATE | WS_EX_TOPMOST, WS_POPUP, SW_SHOW },
    { "NOACTIVATE TRANSPARENT over the monitor", WS_EX_NOACTIVATE | WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TRANSPARENT, WS_POPUP, SW_SHOWNA },
    { "NOACTIVATE", WS_EX_NOACTIVATE, WS_POPUP, SW_SHOWNOACTIVATE },
    { "TOPMOST TOOLWINDOW LAYERED", WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED, WS_POPUP, SW_SHOWNA },
    { "TOPMOST", WS_EX_TOPMOST, WS_POPUP, SW_SHOWNOACTIVATE },   /* the last one is clicked */
};
enum { NKINDS = sizeof kinds / sizeof *kinds };
static HWND show_kind(int i)
{
    BOOL all = (kinds[i].ex & WS_EX_TRANSPARENT) != 0;
    HWND h = make(kinds[i].ex, kinds[i].style, all ? 0 : 900, all ? 0 : 600 + 200 * (i == 0) /* the first comes from below the monitor */,
                  all ? GetSystemMetrics(SM_CXSCREEN) : 200, all ? GetSystemMetrics(SM_CYSCREEN) : 80);
    if (kinds[i].ex & WS_EX_LAYERED) SetLayeredWindowAttributes(h, 0, 200, LWA_ALPHA);
    ShowWindow(h, kinds[i].cmd);
    UNTIL(hints(h, 0x4A) & 4 /* configured */); pump_for(50);
    return h;
}
static int note_program(void)
{
    HWND game = FindWindowW(L"act1440game", NULL), h;
    CHECK(game != NULL, "no game");
    for (int i = 0; i < NKINDS; i++) {
        h = show_kind(i);
        SetWindowPos(h, NULL, 900, 500, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); pump_for(20);
        CHECK(!SendMessageW(game, WM_APP, 0, 0), "%s: the game lost the focus", kinds[i].what);
        CHECK(GetForegroundWindow() != h && GetActiveWindow() != h && !count("APP(1)"), "%s: became active: %s", kinds[i].what, logs[0]);
        CHECK(IsWindowVisible(h) && hints(h, 0x46) == (900 | 500 << 16), "%s: not where it was put: %x", kinds[i].what, hints(h, 0x46));
        if (i < NKINDS - 1) DestroyWindow(h);
    }
    win[0] = h; logs[0][0] = 0;
    host(h, 4, 1, 0); host(h, 1, 20, 20); host(h, 3, 0x110, 1); host(h, 3, 0x110, 0);   /* the user's click */
    for (int n = 0; n < 200 && !SendMessageW(game, WM_APP, 0, 0); n++) pump_for(10);
    CHECK(GetForegroundWindow() == h && SendMessageW(game, WM_APP, 0, 0) == 2, "a click does not activate it: %s", logs[0]);
    /* it covers the monitor: a full-screen window like any other */
    SetWindowPos(h, NULL, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), SWP_NOZORDER); UNTIL(!hints(h, 0x44));
    CHECK(hints(h, 0x44) == 0, "still a layer surface in full screen");
    DestroyWindow(h);
    /* activated by the program itself: a window like any other, the compositor decides about the keyboard */
    h = show_kind(NKINDS - 1);
    CHECK(hints(h, 0x44) == 1, "no layer surface");
    SetForegroundWindow(h); UNTIL(KEYS(h) || !hints(h, 0x44));
    CHECK(GetForegroundWindow() != h || hints(h, 10) == 1 || hints(h, 0x44) == 0, "active, but it can never get the keyboard");
    DestroyWindow(h);
    h = show_kind(0);
    CHECK(hints(h, 0x44) == 1, "no layer surface");
    ShowWindow(h, SW_MINIMIZE); UNTIL(!hints(h, 0x44));
    CHECK(hints(h, 0x44) == 0, "minimized, but still on the screen");
    DestroyWindow(h);
    printf(fails ? "NOTE FAILED\n" : "NOTE OK\n");
    return fails;
}
static HWND game(void)
{
    WNDCLASSW wc = { 0, game_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"act1440game" };
    RegisterClassW(&wc);
    HWND g = CreateWindowExW(0, L"act1440game", L"game", WS_POPUP | WS_VISIBLE, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), NULL, NULL, wc.hInstance, NULL);
    UNTIL(KEYS(g)); pump_for(50);
    CHECK(hints(NULL, 0x45) == 1, "the compositor has no zwlr_layer_shell_v1");
    CHECK(GetForegroundWindow() == g && !lost, "the game is not in front");
    return g;
}
static void program(void)
{
    char cmd[600]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 1;
    HWND g = game();
    GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " note");
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "no second program"); return; }
    while (MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 20000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) pump();
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 0, "the second program: %lu", code);
    DestroyWindow(g);
}
static void layer(void)
{
    HWND g = game(), h;
    for (int i = 0; i < NKINDS; i++) {   /* its own ones */
        h = show_kind(i);
        CHECK(!lost && GetForegroundWindow() == g && GetFocus() == g, "its own %s takes the focus", kinds[i].what);
        DestroyWindow(h);
    }
    h = make(0, WS_OVERLAPPEDWINDOW, 50, 50, 300, 200);   /* an ordinary window: the compositor gives it the keyboard */
    ShowWindow(h, SW_SHOWNOACTIVATE); UNTIL(KEYS(h)); pump_for(50);
    CHECK(!lost && GetForegroundWindow() == g && GetFocus() == g, "its own overlapped window, shown without activation, takes the focus");
    DestroyWindow(h); UNTIL(KEYS(g));
    /* the program activates one itself: what may be its main window belongs in the task bar, a tool window does not */
    h = show_kind(NKINDS - 1);
    CHECK(hints(h, 0x44) == 1, "no layer surface");
    SetForegroundWindow(h); for (int n = 0; n < 200 && (hints(h, 0x44) || !KEYS(h)); n++) pump_for(5);
    CHECK(!hints(h, 0x44) && KEYS(h) && GetForegroundWindow() == h, "activated by the program: layer %d, keyboard %d", hints(h, 0x44), KEYS(h));
    DestroyWindow(h); UNTIL(KEYS(g));
    h = show_kind(NKINDS - 2);
    SetForegroundWindow(h); UNTIL(KEYS(h));
    CHECK(hints(h, 0x44) == 1 && KEYS(h) && GetForegroundWindow() == h, "a tool window activated by the program: layer %d, keyboard %d", hints(h, 0x44), KEYS(h));
    DestroyWindow(h); UNTIL(KEYS(g) && GetForegroundWindow() == g); pump_for(50);
    lost = 0;
    /* the keyboard right after the show came by itself, later the user chose the window */
    h = show_kind(NKINDS - 1);
    CHECK(hints(h, 12) >= 0, "no surface"); pump_for(50);
    CHECK(!lost && GetForegroundWindow() == g, "new, and it takes the foreground");
    DestroyWindow(h); hints(g, 12);
    h = show_kind(NKINDS - 1); pump_for(1000);
    hints(h, 12); UNTIL(GetForegroundWindow() == h);
    CHECK(GetForegroundWindow() == h, "chosen by the user, but not active");
    DestroyWindow(h); hints(g, 12); UNTIL(GetForegroundWindow() == g); pump_for(50);
    /* the keyboard goes to a menu of the program that is gone already: it is still in front until that one's leave
     * (bug: it lost the foreground between two menus, and the second one closed at once) */
    lost = 0;
    CHECK(hints(g, 13) == 0, "no test hook"); pump_for(50);
    CHECK(!lost && GetForegroundWindow() == g, "a menu that is gone took the foreground");
    hints(NULL, 0x4F); UNTIL(lost && !GetActiveWindow());
    CHECK(lost && !GetActiveWindow(), "no window of the program has the keyboard, but it is in front");
    DestroyWindow(g);
    /* a menu of A has the keyboard, the user clicks the program's window B */
    win[1] = make(0, WS_OVERLAPPEDWINDOW, 500, 50, 300, 200); ShowWindow(win[1], SW_SHOW); UNTIL(KEYS(win[1]));
    win[0] = make(0, WS_OVERLAPPEDWINDOW, 50, 50, 300, 200); ShowWindow(win[0], SW_SHOW); UNTIL(KEYS(win[0]));
    HWND menu = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 80, 100, 140, 100, win[0], NULL, GetModuleHandleW(NULL), NULL);
    ShowWindow(menu, SW_SHOWNOACTIVATE); UNTIL((hints(menu, 0x4A) & 7) == 7);
    CHECK((hints(NULL, 0x4C) & 0xFF) == 1, "the menu has no grab: %x", hints(NULL, 0x4C));
    hints(win[0], 11); hints(menu, 12); pump(); logs[0][0] = 0;
    CHECK(hints(menu, 0x4E) == 0, "no test hook");
    hints(win[1], 12); UNTIL(count("B:SET")); pump_for(50);
    CHECK(count("B:ACT(1)") && count("A:ACT(0)") && !count("APP"), "from a menu to another window of the program: %s", logs[0]);
    DestroyWindow(menu); DestroyWindow(win[0]); DestroyWindow(win[1]);
}
int main(int argc, char **argv)
{
    HMODULE u = GetModuleHandleW(L"user32.dll");
    WNDCLASSW wc = { 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"act1440" };
    const char *mode = argc > 1 ? argv[1] : "messages";
    wlfocus = (void *)GetProcAddress(u, "TitaniaWlTestFocus");
    host = (void *)GetProcAddress(u, "TitaniaTestHostInput");
    hints = (void *)GetProcAddress(u, "TitaniaWlTestHints");
    wnf = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryWnfStateData");
    if (!wlfocus || !host || !hints || !wnf) { printf("FAIL: no test hooks\n"); return 1; }
    RegisterClassW(&wc);
    if (!strcmp(mode, "note")) return note_program();
    if (!strcmp(mode, "seat")) seat(); else if (!strcmp(mode, "layer")) layer(); else if (!strcmp(mode, "program")) program(); else messages();
    if (!fails) printf("ACTIVATION %s OK\n", mode);
    return fails != 0;
}
