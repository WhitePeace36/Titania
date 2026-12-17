/* Wave 1110: a filtered PeekMessage and the focus-loss key sync (Black Desert: a held A/D read up in GetKeyState after a
 * focus bounce), and live Win11 26100 sweep88 u32_msg_hook parity:
 *  - a key pressed after the focus came back, taken by PeekMessage(WM_KEYFIRST..WM_KEYLAST) past a mouse button and the
 *    queued "keys released" call, stays down when that call runs later (and a key released so stays up for the "key held
 *    at wl_keyboard.enter" call) (TitaniaTestHostInput, TITANIA_TEST_HOOKS=1);
 *  - WH_CALLWNDPROC / WH_CALLWNDPROCRET wParam: 0 for a send from this thread, 1 from another one; no WH_CALLWNDPROCRET
 *    after ReplyMessage answered another thread's send;
 *  - CallMsgFilter hands the hooks the code's low word (-1: 0xFFFF);
 *  - EnumPropsEx goes oldest first; RemoveProp of a bad window looks the name up first (ERROR_INVALID_NAME for "",
 *    ERROR_FILE_NOT_FOUND for an unknown name, else ERROR_INVALID_WINDOW_HANDLE); GetProp(window, "") ERROR_INVALID_NAME;
 *  - GetWindowTextW / WM_GETTEXT of an ANSI window: the whole length, a text that does not fit fills the buffer without
 *    a NUL. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

enum { IN_KEY, IN_MOTION, IN_RELATIVE, IN_BUTTON, IN_ENTER, IN_FOCUS, IN_NUMLOCK, IN_FOCUS_HELD };
enum { KEY_A = 30, KEY_D = 32 };
enum { BTN_LEFT = 0x110 };
static BOOL (WINAPI *host)(HWND, int, int, int);
static HWND win, hw, ha;

static void pump(void)
{
    MSG m;
    for (int i = 0; i < 3; i++) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(10);
    }
}
static BOOL down(int vk) { BYTE st[256]; return GetKeyboardState(st) && (st[vk] & 0x80) && (GetKeyState(vk) & 0x8000); }
static BOOL up(int vk) { BYTE st[256]; return GetKeyboardState(st) && !(st[vk] & 0x80) && !(GetKeyState(vk) & 0x8000); }
static void key(int evdev, BOOL d) { CHECK(host(win, IN_KEY, evdev, d)); }
static void click(BOOL d) { CHECK(host(win, IN_BUTTON, BTN_LEFT, d)); }
static BOOL key_peek(UINT msg, WPARAM vk)
{
    MSG m;
    return PeekMessageW(&m, NULL, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE) && m.message == msg && m.wParam == vk;
}

static void test_filtered_focus_sync(void)
{
    CHECK(host(win, IN_ENTER, 1, 0) && host(win, IN_MOTION, 150, 120));
    key(KEY_D, TRUE); pump();
    CHECK(down('D'));
    /* a button waits in the queue, the focus goes (D released: the call behind the button) and comes back, A goes down */
    click(TRUE);
    CHECK(host(win, IN_FOCUS, FALSE, 0) && host(win, IN_FOCUS, TRUE, 0));
    key(KEY_A, TRUE);
    CHECK(key_peek(WM_KEYDOWN, 'A'));   /* past the button and the held-back call */
    CHECK(down('A'));
    pump();                             /* the button, then the call */
    CHECK(down('A'));                   /* bug: the call cleared it, a held A read up */
    CHECK(up('D'));
    key(KEY_A, FALSE); click(FALSE); pump();
    CHECK(up('A') && up(VK_LBUTTON));

    /* the mirror: D held when the focus comes back, then released; its key-up taken first */
    CHECK(host(win, IN_FOCUS, FALSE, 0)); pump();
    click(TRUE);
    CHECK(host(win, IN_FOCUS_HELD, KEY_D, 0));
    key(KEY_D, FALSE);
    CHECK(key_peek(WM_KEYUP, 'D'));
    pump();
    CHECK(up('D') && !(GetAsyncKeyState('D') & 0x8000));   /* bug: the held-key call set it down again for good */
    click(FALSE); pump();
    CHECK(up(VK_LBUTTON));
}

/* ---- hooks ---- */
static int cw_n, cr_n, mf_n, mf_code;
static WPARAM cw_wp, cr_wp;
static LRESULT CALLBACK cw_proc(int c, WPARAM w, LPARAM l)
{
    const CWPSTRUCT *s = (const CWPSTRUCT *)l;
    if (c >= 0 && s->hwnd == hw && s->message >= WM_APP && s->message < WM_APP + 8) { cw_n++; cw_wp = w; }
    return CallNextHookEx(NULL, c, w, l);
}
static LRESULT CALLBACK cr_proc(int c, WPARAM w, LPARAM l)
{
    const CWPRETSTRUCT *s = (const CWPRETSTRUCT *)l;
    if (c >= 0 && s->hwnd == hw && s->message >= WM_APP && s->message < WM_APP + 8) { cr_n++; cr_wp = w; }
    return CallNextHookEx(NULL, c, w, l);
}
static LRESULT CALLBACK mf_proc(int c, WPARAM w, LPARAM l) { mf_n++; mf_code = c; (void)w; (void)l; return 1; }
static LRESULT CALLBACK hw_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 2) { ReplyMessage(77); return 5; }
    if (m >= WM_APP && m < WM_APP + 8) return 1234;
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI sender(void *msg) { return (DWORD)SendMessageW(hw, (UINT)(UINT_PTR)msg, 0, 0); }
static DWORD send_from_thread(UINT msg)
{
    DWORD tid, r = 0;
    HANDLE t = CreateThread(NULL, 0, sender, (void *)(UINT_PTR)msg, 0, &tid);
    while (MsgWaitForMultipleObjects(1, &t, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) pump();
    CHECK(GetExitCodeThread(t, &r));
    CloseHandle(t);
    return r;
}
static void test_hooks(void)
{
    DWORD me = GetCurrentThreadId();
    HHOOK a = SetWindowsHookExW(WH_CALLWNDPROC, cw_proc, NULL, me), b = SetWindowsHookExW(WH_CALLWNDPROCRET, cr_proc, NULL, me);
    CHECK(a && b);
    cw_n = cr_n = 0; cw_wp = cr_wp = 9;
    CHECK(SendMessageW(hw, WM_APP + 1, 0, 0) == 1234 && cw_n == 1 && cw_wp == 0 && cr_n == 1 && cr_wp == 0);
    cw_wp = cr_wp = 9;
    CHECK(SendNotifyMessageW(hw, WM_APP + 1, 0, 0) && cw_n == 2 && cw_wp == 0 && cr_n == 2 && cr_wp == 0);
    cw_wp = cr_wp = 9;
    CHECK(send_from_thread(WM_APP + 1) == 1234 && cw_n == 3 && cw_wp == 1 && cr_n == 3 && cr_wp == 1);
    /* ReplyMessage answered the other thread: no WH_CALLWNDPROCRET (WH_CALLWNDPROC as before) */
    CHECK(send_from_thread(WM_APP + 2) == 77 && cw_n == 4 && cw_wp == 1 && cr_n == 3);
    /* this thread's send: ReplyMessage does nothing, the hook runs */
    CHECK(SendMessageW(hw, WM_APP + 2, 0, 0) == 5 && cw_n == 5 && cr_n == 4 && cr_wp == 0);
    CHECK(UnhookWindowsHookEx(a) && UnhookWindowsHookEx(b));

    HHOOK f = SetWindowsHookExW(WH_MSGFILTER, mf_proc, NULL, me);
    MSG m;
    memset(&m, 0, sizeof m); m.hwnd = hw; m.message = WM_APP;
    CHECK(f);
    mf_n = 0; mf_code = 7;
    CHECK(CallMsgFilterW(&m, -1) && mf_n == 1 && mf_code == 0xFFFF);
    CHECK(CallMsgFilterW(&m, MSGF_DIALOGBOX) && mf_n == 2 && mf_code == MSGF_DIALOGBOX);
    CHECK(UnhookWindowsHookEx(f));
    CHECK(!CallMsgFilterW(&m, -1));   /* no hook: FALSE */
}

/* ---- properties ---- */
static char order[64];
static BOOL CALLBACK prop_cb(HWND h, LPWSTR name, HANDLE data, ULONG_PTR lp)
{
    (void)h; (void)name; (void)lp;
    size_t n = strlen(order);
    if (n < sizeof order - 1) { order[n] = (char)(UINT_PTR)data; order[n + 1] = 0; }
    return TRUE;
}
static const char *props(HWND h) { order[0] = 0; EnumPropsExW(h, prop_cb, 0); return order; }
static void test_props(void)
{
    CHECK(SetPropW(hw, L"w1110 one", (HANDLE)(UINT_PTR)'1') && SetPropW(hw, L"w1110 two", (HANDLE)(UINT_PTR)'2') && SetPropW(hw, (LPCWSTR)0x1234, (HANDLE)(UINT_PTR)'3'));
    CHECK(!strcmp(props(hw), "123"));                       /* bug: newest first */
    CHECK(SetPropW(hw, L"W1110 ONE", (HANDLE)(UINT_PTR)'4') && !strcmp(props(hw), "423"));   /* changing one keeps its place */
    CHECK(RemovePropW(hw, L"w1110 one") == (HANDLE)(UINT_PTR)'4' && SetPropW(hw, L"w1110 one", (HANDLE)(UINT_PTR)'1') && !strcmp(props(hw), "231"));

    /* a bad window: the name's atom lookup comes first */
    SetLastError(0xdead); CHECK(!RemovePropW(NULL, L"") && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdead); CHECK(!RemovePropW(NULL, L"w1110 two") && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdead); CHECK(!RemovePropW(NULL, L"w1110 no such atom") && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdead); CHECK(!RemovePropW(NULL, (LPCWSTR)0x1234) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    SetLastError(0xdead); CHECK(!RemovePropA(NULL, "") && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdead); CHECK(!GetPropW(NULL, L"w1110 no such atom") && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);   /* window first */
    SetLastError(0xdead); CHECK(!GetPropW(hw, L"") && GetLastError() == ERROR_INVALID_NAME);
    SetLastError(0xdead); CHECK(!GetPropW(hw, L"w1110 no such atom") && GetLastError() == ERROR_FILE_NOT_FOUND);
    SetLastError(0xdead); CHECK(!RemovePropW(hw, L"") && GetLastError() == ERROR_INVALID_NAME);
    CHECK(GetPropW(hw, L"w1110 two") == (HANDLE)(UINT_PTR)'2');      /* nothing removed */
    CHECK(RemovePropW(hw, L"w1110 one") && RemovePropW(hw, L"w1110 two") && RemovePropW(hw, (LPCWSTR)0x1234));
    CHECK(EnumPropsExW(hw, prop_cb, 0) == -1);
}

/* ---- WM_GETTEXT of an ANSI window from a W caller ---- */
static void test_ansi_text(void)
{
    WCHAR b[16];
    char a[16];
    CHECK(SetWindowTextA(ha, "sw88 text"));
    for (int i = 0; i < 16; i++) b[i] = 0x7777;
    CHECK(GetWindowTextW(ha, b, 7) == 9 && !memcmp(b, L"sw88 te", 7 * sizeof(WCHAR)) && b[7] == 0x7777);   /* no NUL */
    for (int i = 0; i < 16; i++) b[i] = 0x7777;
    CHECK(GetWindowTextW(ha, b, 9) == 9 && !memcmp(b, L"sw88 text", 9 * sizeof(WCHAR)) && b[9] == 0x7777);
    for (int i = 0; i < 16; i++) b[i] = 0x7777;
    CHECK(GetWindowTextW(ha, b, 10) == 9 && !lstrcmpW(b, L"sw88 text"));   /* fits: NUL */
    for (int i = 0; i < 16; i++) b[i] = 0x7777;
    CHECK(SendMessageW(ha, WM_GETTEXT, 3, (LPARAM)b) == 5 && !memcmp(b, L"sw8", 3 * sizeof(WCHAR)) && b[3] == 0x7777);   /* 2*3 ANSI buf -> 5 chars */
    for (int i = 0; i < 16; i++) b[i] = 0x7777;
    CHECK(SendMessageW(ha, WM_GETTEXT, 7, (LPARAM)b) == 9 && !memcmp(b, L"sw88 te", 7 * sizeof(WCHAR)) && b[7] == 0x7777);
    CHECK(GetWindowTextW(ha, b, 0) == 0 && b[0] == 's');   /* nothing written */
    CHECK(SetWindowTextA(ha, "") && GetWindowTextW(ha, b, 4) == 0 && b[0] == 0);
    /* the other way (an A caller, a W window) still cuts with a NUL */
    CHECK(SetWindowTextW(hw, L"0123456789") && GetWindowTextA(hw, a, 4) == 3 && !strcmp(a, "012"));
}

int main(void)
{
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), NULL, NULL, L"wave1110" };
    WNDCLASSW wh = { 0, hw_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"wave1110h" };
    WNDCLASSA wa = { 0, DefWindowProcA, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, "wave1110a" };
    CHECK(RegisterClassW(&wc) && RegisterClassW(&wh) && RegisterClassA(&wa));
    win = CreateWindowExW(0, L"wave1110", L"wave 1110", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, NULL, NULL);
    hw = CreateWindowExW(0, L"wave1110h", L"h", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    ha = CreateWindowExA(0, "wave1110a", "a", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(win && hw && ha && !IsWindowUnicode(ha));
    host = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaTestHostInput");
    if (!win || !host || !host(win, IN_KEY, KEY_A, 0)) { printf("FAIL: no test hooks (TITANIA_TEST_HOOKS=1)\n"); return 1; }
    SetActiveWindow(win); SetFocus(win);
    CHECK(host(win, IN_FOCUS, TRUE, 0)); pump();
    CHECK(GetFocus() == win);

    test_filtered_focus_sync();
    test_hooks();
    test_props();
    test_ansi_text();

    DestroyWindow(ha); DestroyWindow(hw); DestroyWindow(win);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("WAVE_1110 OK\n");
    return 0;
}
