/* The mouse wheel, WM_SETREDRAW, FlashWindow and a jump out of WM_PAINT (wave 1440: W2, WWC2-20, RT2-3, LEFT-2).
 *   (nothing)  the wheel goes to the window under the pointer: SPI_GETMOUSEWHEELROUTING is 2 on Windows 11 26100 (recorded, run 3,
 *              q1440.gui_env.*), which Microsoft documents as "the app under the mouse pointer"; bug: always to the focus window.
 *              Capture and a disabled window under the pointer: not recorded, here as Titania always did (the focus window).
 *              WM_SETREDRAW: a child invalidated meanwhile paints. WM_NCACTIVATE of FlashWindow(Ex): recorded, run 3, flash.*
 *   embed      the same in a window of another process inside ours
 *   jump       a longjmp and an exception out of WM_PAINT inside UpdateWindow: what is drawn later still appears (needs a compositor) */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)
#define N(h) ((LONG)(LONG_PTR)(h))

static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }
static BOOL pump_until(HANDLE h, DWORD ms)   /* messages go on; each one starts the time again */
{
    DWORD r;
    while ((r = MsgWaitForMultipleObjects(1, &h, FALSE, ms, QS_ALLINPUT)) == WAIT_OBJECT_0 + 1) pump();
    return r == WAIT_OBJECT_0;
}
static HANDLE event(void) { return CreateEventW(NULL, FALSE, FALSE, NULL); }

/* ==== the wheel ==== */
static volatile LONG got_hwnd, got_msg, got_n, hook_hwnd;
static volatile LPARAM got_lp;
static volatile WPARAM got_wp;
static HANDLE got_ev;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)   /* GWLP_USERDATA: 1 HTTRANSPARENT, 2 leaves the wheel to DefWindowProc */
{
    LONG_PTR kind = GetWindowLongPtrW(h, GWLP_USERDATA);
    if (m == WM_NCHITTEST && kind == 1) return HTTRANSPARENT;
    if ((m == WM_MOUSEWHEEL || m == WM_MOUSEHWHEEL) && !kind) {
        got_msg = (LONG)m; got_wp = wp; got_lp = lp; got_n++; got_hwnd = N(h);
        if (got_ev) SetEvent(got_ev);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static LRESULT CALLBACK mouse_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION && wp == WM_MOUSEWHEEL) hook_hwnd = N(((MOUSEHOOKSTRUCT *)lp)->hwnd);
    return CallNextHookEx(NULL, code, wp, lp);
}
static HWND make(DWORD style, HWND parent, int x, int y, int w, int h, LONG_PTR kind)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"Wheel1440";
    RegisterClassW(&wc);
    HWND r = CreateWindowExW(0, L"Wheel1440", L"w", style | WS_VISIBLE, x, y, w, h, parent, NULL, wc.hInstance, NULL);
    SetWindowLongPtrW(r, GWLP_USERDATA, kind);
    return r;
}
static void turn(UINT msg, int x, int y)   /* the wheel, one notch back, at a point of the screen */
{
    got_hwnd = 0; got_n = 0;
    SetCursorPos(x, y);
    pump();
    mouse_event(msg == WM_MOUSEWHEEL ? MOUSEEVENTF_WHEEL : MOUSEEVENTF_HWHEEL, 0, 0, (DWORD)-WHEEL_DELTA, 0);
    pump();
}
static void wheel_line(int line, UINT msg, int x, int y, HWND want, const char *what)
{
    turn(msg, x, y);
    if (got_hwnd != N(want) || got_n != 1 || got_msg != (LONG)msg || got_lp != MAKELPARAM(x, y) || (short)HIWORD(got_wp) != -WHEEL_DELTA) {
        printf("FAIL line %d: %s: %lx got it, not %lx; %ld times, message %lx, at %d,%d, delta %d\n", line, what, got_hwnd, N(want), got_n, got_msg,
               (short)LOWORD(got_lp), (short)HIWORD(got_lp), (short)HIWORD(got_wp));
        fails++;
    }
}
#define WHEEL(x, y, want, what) wheel_line(__LINE__, WM_MOUSEWHEEL, x, y, want, what)
static HANDLE t_ready, t_end;
static HWND t_wnd;
static LONG_PTR t_kind;
static DWORD WINAPI other_thread(void *top)
{
    t_wnd = top ? make(WS_CHILD, top, 300, 0, 100, 100, t_kind) : make(WS_POPUP, NULL, 600, 100, 100, 100, t_kind);
    pump();
    SetEvent(t_ready);
    pump_until(t_end, 5000);
    DestroyWindow(t_wnd);
    return 0;
}
static void test_wheel(void)
{
    UINT v = 0x5555;
    SetLastError(0xdead);
    CHECK(SystemParametersInfoW(0x201C /* SPI_GETMOUSEWHEELROUTING */, 0, &v, 0) && v == 2 && GetLastError() == 0xdead, "value %u, error %lu", v, GetLastError());
    v = 0x5555;
    CHECK(!SystemParametersInfoW(0x201C, 4, &v, 0) && GetLastError() == ERROR_INVALID_PARAMETER && v == 0x5555, "uiParam 4: value %u, error %lu", v, GetLastError());
    CHECK(!SystemParametersInfoW(0x201C, 0, NULL, 0) && GetLastError() == ERROR_NOACCESS, "null: error %lu", GetLastError());

    HWND top = make(WS_POPUP, NULL, 100, 100, 400, 300, 0);
    HWND f = make(WS_CHILD, top, 0, 0, 100, 100, 0);           /* has the focus */
    HWND list = make(WS_CHILD, top, 100, 0, 100, 100, 0);
    HWND item = make(WS_CHILD, list, 50, 50, 50, 50, 2);       /* a child of the list that does nothing with it */
    HWND box = make(WS_CHILD, top, 0, 100, 200, 100, 1);       /* a group box, over the list inside of it */
    HWND inner = make(WS_CHILD, top, 10, 110, 100, 80, 0);
    HWND off = make(WS_CHILD | WS_DISABLED, top, 200, 0, 100, 100, 0);
    CHECK(top && f && list && item && box && inner && off, "windows");
    SetForegroundWindow(top); SetFocus(f);
    pump();
    CHECK(GetFocus() == f, "no focus");

    WHEEL(110, 110, f, "over the focus window");
    WHEEL(210, 110, list, "a list beside the focus");
    wheel_line(__LINE__, WM_MOUSEHWHEEL, 210, 110, list, "the horizontal wheel over it");
    HHOOK hk = SetWindowsHookExW(WH_MOUSE, mouse_hook, NULL, GetCurrentThreadId());
    WHEEL(260, 160, list, "its child leaves it to DefWindowProc: the parent");
    CHECK(hook_hwnd == N(item), "WH_MOUSE saw %lx, not %lx", hook_hwnd, N(item));
    UnhookWindowsHookEx(hk);
    WHEEL(120, 220, inner, "a list under a group box (HTTRANSPARENT)");
    WHEEL(280, 280, top, "the group box itself: its parent");
    WHEEL(450, 350, top, "the window itself");
    ShowCursor(FALSE);
    RECT clip = { 100, 100, 500, 400 };
    ClipCursor(&clip);
    WHEEL(210, 110, list, "a hidden pointer kept in the window");
    ClipCursor(NULL); ShowCursor(TRUE);
    /* the focus window, as before */
    WHEEL(310, 110, f, "a disabled window (not recorded)");
    EnableWindow(inner, FALSE);
    WHEEL(120, 220, f, "a disabled list under a group box (not recorded)");
    EnableWindow(inner, TRUE);
    WHEEL(50, 50, f, "beside all windows");
    SetCapture(list);
    WHEEL(450, 350, f, "the mouse is captured (not recorded)");
    ReleaseCapture();
    pump();

    HWND bar = make(WS_OVERLAPPEDWINDOW, NULL, 600, 300, 200, 100, 0);
    SetForegroundWindow(top); SetFocus(f);
    WHEEL(680, 315, bar, "a caption: no other message there");
    EnableWindow(bar, FALSE);
    WHEEL(680, 380, f, "a disabled top-level window (not recorded)");
    HWND over = make(WS_POPUP, NULL, 600, 300, 200, 100, 1);
    SetForegroundWindow(top); SetFocus(f);
    WHEEL(680, 380, f, "a disabled window under one that answers HTTRANSPARENT (not recorded)");
    DestroyWindow(over); DestroyWindow(bar);

    got_ev = event(); t_ready = event(); t_end = event();
    for (int i = 0; i < 4; i++) {   /* a top-level window and a child, then both answer HTTRANSPARENT: the focus window, the parent (bug: nobody) */
        int child = i & 1;
        t_kind = i >> 1;
        HANDLE t = CreateThread(NULL, 0, other_thread, child ? top : NULL, 0, NULL);
        CHECK(pump_until(t_ready, 5000), "no window");
        SetForegroundWindow(top); SetFocus(f);
        pump();
        ResetEvent(got_ev);
        turn(WM_MOUSEWHEEL, child ? 450 : 650, 150);
        BOOL came = pump_until(got_ev, 2000);
        HWND want = !t_kind ? t_wnd : child ? top : f;
        SetEvent(t_end);
        pump_until(t, 5000);
        pump();
        CHECK(came && got_hwnd == N(want) && got_n == 1 && got_lp == MAKELPARAM(child ? 450 : 650, 150), "another thread's window (child %d, HTTRANSPARENT %d): %lx got it, not %lx; %ld times",
              child, (int)t_kind, got_hwnd, N(want), got_n);
        CloseHandle(t);
    }
    CloseHandle(got_ev); got_ev = NULL;
    DestroyWindow(top);
    pump();
}

/* ==== a child of another process ==== */
typedef struct { volatile LONG parent, e, f, list, got; } shared;
static void embed(const char *name, int kid)
{
    HANDLE map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(shared), name);
    shared *s = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    char ev[64];
    snprintf(ev, sizeof ev, "%s-ev", name);
    HANDLE e = CreateEventA(NULL, FALSE, FALSE, ev);
    if (kid) {
        HWND parent = (HWND)(LONG_PTR)s->parent, w = make(WS_CHILD, parent, 200, 0, 200, 200, 1);   /* HTTRANSPARENT, its parent is not of this process */
        HWND f = make(WS_CHILD, w, 0, 0, 100, 100, 0), list = make(WS_CHILD, w, 100, 0, 100, 200, 0);
        SetFocus(f);
        s->e = N(w); s->f = N(f); s->list = N(list);
        SetEvent(e);
        while (IsWindow(parent) && MsgWaitForMultipleObjects(0, NULL, FALSE, 100, QS_ALLINPUT) != WAIT_FAILED) {
            pump();
            if (got_hwnd) { s->got = got_hwnd; got_hwnd = 0; SetEvent(e); }
        }
        return;
    }
    HWND top = make(WS_POPUP, NULL, 100, 100, 400, 300, 0);
    SetForegroundWindow(top);
    pump();
    s->parent = N(top);
    char cmd[MAX_PATH + 80], exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" kid %s", exe, name);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "error %lu", GetLastError());
    CHECK(pump_until(e, 10000), "the other process has no window");
    for (int i = 0; i < 200 && N(GetFocus()) != s->f; i++) { pump(); Sleep(10); }
    CHECK(s->f && N(GetFocus()) == s->f, "the focus is at %lx, not in the other process (%lx)", N(GetFocus()), s->f);
    for (int i = 0; i < 3; i++) {
        s->got = 0;
        turn(WM_MOUSEWHEEL, i ? 350 : 450, i < 2 ? 150 : 250);
        CHECK(pump_until(e, 5000) && s->got == (i ? s->f : s->list), "%s: %lx got it (focus %lx, list %lx)", i == 2 ? "beside both (HTTRANSPARENT)" : i ? "over its focus window" : "over its list", s->got, s->f, s->list);
    }
    DestroyWindow(top);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "the other process stays");
}

/* ==== WM_SETREDRAW ==== */
static volatile LONG paints;   /* of the window `watch` */
static HWND volatile watch;
static LRESULT CALLBACK paint_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) { PAINTSTRUCT ps; BeginPaint(h, &ps); EndPaint(h, &ps); if (h == watch) InterlockedIncrement(&paints); return 0; }
    return DefWindowProcW(h, m, wp, lp);
}
static HWND painter(HWND parent)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = paint_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"Paint1440";
    RegisterClassW(&wc);
    return CreateWindowExW(0, L"Paint1440", L"p", (parent ? WS_CHILD : WS_POPUP) | WS_VISIBLE, 0, 0, 100, 100, parent, NULL, wc.hInstance, NULL);
}
static HANDLE r_go, r_done;
static DWORD WINAPI redraw_thread(void *top)
{
    HWND c = painter(top);
    pump();
    SetEvent(r_done);
    WaitForSingleObject(r_go, 5000);
    watch = c; paints = 0;
    InvalidateRect(c, NULL, FALSE);
    pump();                                                   /* looks for messages: nothing to paint now */
    SetEvent(r_done);
    WaitForSingleObject(r_go, 5000);                          /* the parent draws again */
    pump();
    SetEvent(r_done);
    WaitForSingleObject(r_go, 5000);
    DestroyWindow(c);
    return 0;
}
static void test_redraw(void)
{
    HWND top = painter(NULL), c = painter(top), g = painter(c);
    pump();
    watch = g; paints = 0;
    SendMessageW(top, WM_SETREDRAW, FALSE, 0);
    InvalidateRect(g, NULL, FALSE);
    pump();
    CHECK(paints == 0, "%ld paints while the parent does not draw", paints);
    SendMessageW(top, WM_SETREDRAW, TRUE, 0);
    pump();
    CHECK(paints == 1, "%ld paints after WM_SETREDRAW TRUE", paints);

    r_go = event(); r_done = event();
    HANDLE t = CreateThread(NULL, 0, redraw_thread, top, 0, NULL);
    CHECK(pump_until(r_done, 5000), "no window");
    pump();                                                   /* the parent has nothing to paint: a child waits for that */
    SendMessageW(top, WM_SETREDRAW, FALSE, 0);
    SetEvent(r_go);
    CHECK(pump_until(r_done, 5000) && paints == 0, "%ld paints of another thread while the parent does not draw", paints);
    SendMessageW(top, WM_SETREDRAW, TRUE, 0);
    pump();
    SetEvent(r_go);
    CHECK(pump_until(r_done, 5000) && paints == 1, "%ld paints of another thread's child after WM_SETREDRAW TRUE", paints);
    SetEvent(r_go);
    pump_until(t, 5000);
    CloseHandle(t);
    DestroyWindow(top);
}

/* ==== FlashWindow ==== */
static char nca[32];
static LRESULT CALLBACK flash_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    size_t n = strlen(nca);
    if (m == WM_NCACTIVATE && n < sizeof nca - 1) { nca[n] = wp ? '1' : '0'; nca[n + 1] = 0; }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_flash(void)
{
    static const struct { DWORD flags; UINT count; const char *on[2]; } seq[] = {   /* four calls, then FLASHW_STOP twice; active, inactive */
        { 0, 0, { "111111", "000000" } }, { 0, 3, { "11", "00" } }, { 1, 0, { "010111", "010100" } }, { 1, 3, { "010111", "010100" } },
        { 2, 0, { "11", "00" } }, { 2, 3, { "11", "00" } }, { 3, 0, { "010111", "010100" } }, { 3, 3, { "010111", "010100" } },
        { 4, 0, { "11", "00" } }, { 4, 3, { "11", "00" } }, { 7, 0, { "010111", "010100" } }, { 7, 3, { "010111", "010100" } },
        { 12, 0, { "1111", "0000" } }, { 12, 3, { "1111", "0000" } }, { 15, 0, { "010111", "000000" } }, { 15, 3, { "010111", "000000" } },
        { 16, 0, { "11", "00" } }, { 16, 3, { "11", "00" } } };
    static const char *const inv[2][8] = { { "1", "1", "11", "11", "01", "01", "011", "011" }, { "0", "0", "00", "00", "00", "00", "010", "010" } };
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = flash_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"Flash1440";
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, L"Flash1440", L"f", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL), other = NULL;
    for (int in = 0; in < 2; in++) {
        if (in) other = make(WS_OVERLAPPEDWINDOW, NULL, 300, 0, 100, 100, 0);
        pump();
        CHECK((GetActiveWindow() == w) == !in, "wrong active window");
        for (size_t i = 0; i < sizeof seq / sizeof *seq; i++) {
            nca[0] = 0;
            for (int k = 0; k < 6; k++) {
                FLASHWINFO fi = { sizeof fi, w, k < 4 ? seq[i].flags : FLASHW_STOP, k < 4 ? seq[i].count : 0, 100000 };
                FlashWindowEx(&fi);
            }
            CHECK(!strcmp(nca, seq[i].on[in]), "flags %lu count %u inactive %d: WM_NCACTIVATE %s, not %s", seq[i].flags, seq[i].count, in, nca, seq[i].on[in]);
        }
        for (int i = 0; i < 8; i++) {   /* the bits of i: three bInvert arguments */
            nca[0] = 0;
            for (int k = 2; k >= 0; k--) FlashWindow(w, i >> k & 1);
            CHECK(!strcmp(nca, inv[in][i]), "inverts %d inactive %d: WM_NCACTIVATE %s, not %s", i, in, nca, inv[in][i]);
        }
    }
    DestroyWindow(other); DestroyWindow(w);
}

/* ==== a jump out of WM_PAINT ==== */
static jmp_buf out;
static volatile int how;
static LRESULT CALLBACK jump_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT && how) {
        ValidateRect(h, NULL);
        if (how == 1) longjmp(out, 1);
        RaiseException(0xE0001440, 0, 0, NULL);
    }
    return DefWindowProcW(h, m, wp, lp);
}
static LONG CALLBACK jump_veh(EXCEPTION_POINTERS *e)   /* stands for a handler further up */
{
    if (e->ExceptionRecord->ExceptionCode == 0xE0001440) longjmp(out, 2);
    return EXCEPTION_CONTINUE_SEARCH;
}
static void wait_ms(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    int left;
    while ((left = (int)(end - GetTickCount())) > 0) { MsgWaitForMultipleObjects(0, NULL, FALSE, (DWORD)left, QS_ALLINPUT); pump(); }
}
static DWORD WINAPI test_jump(void *way)   /* on a thread of its own: what is left behind belongs to the thread */
{
    int i = (int)(INT_PTR)way;
    DWORD (WINAPI *pixel)(HWND, int, int) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlFramePixel");
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = jump_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"Jump1440"; wc.hbrBackground = GetStockObject(WHITE_BRUSH);
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, L"Jump1440", L"j", WS_POPUP | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(pixel != NULL, "no hook");
    if (!pixel) return 0;
    for (int k = 0; k < 100 && pixel(w, 50, 50) != 0xFFFFFF; k++) wait_ms(20);
    CHECK(pixel(w, 50, 50) == 0xFFFFFF, "the window is not on screen: %06lx", pixel(w, 50, 50));
    InvalidateRect(w, NULL, FALSE);
    int back = setjmp(out);
    if (!back) { how = (int)(INT_PTR)way; UpdateWindow(w); }
    how = 0;
    CHECK(back == i, "way %d: no jump (%d)", i, back);
    RECT r = { 0, 0, 200, 100 };
    HDC dc = GetDC(w);
    HBRUSH b = CreateSolidBrush(RGB(255, 0, 0));
    FillRect(dc, &r, b);
    ReleaseDC(w, dc); DeleteObject(b);
    for (int k = 0; k < 150 && pixel(w, 50, 50) != 0xFF0000; k++) wait_ms(20);   /* (3 s at most) */
    CHECK(pixel(w, 50, 50) == 0xFF0000, "way %d: what was drawn after it did not appear, %06lx on screen", i, pixel(w, 50, 50));
    DestroyWindow(w);
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 && !strcmp(argv[1], "kid")) { embed(argv[2], 1); return 0; }
    if (argc > 1 && !strcmp(argv[1], "embed")) {
        char name[32];
        snprintf(name, sizeof name, "wheel1440-%lu", GetCurrentProcessId());
        embed(name, 0);
    } else if (argc > 1 && !strcmp(argv[1], "jump")) {
        AddVectoredExceptionHandler(1, jump_veh);
        for (INT_PTR i = 1; i <= 2; i++) { HANDLE t = CreateThread(NULL, 0, test_jump, (void *)i, 0, NULL); WaitForSingleObject(t, 20000); CloseHandle(t); }
    }
    else { test_wheel(); test_redraw(); test_flash(); }
    if (!fails) printf("TEST_WHEEL_PAINT_1440 OK\n");
    return fails != 0;
}
