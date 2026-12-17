/* Wave 1052: keys and buttons across a focus change (Black Desert: A/D held across Alt+Tab did not move, and after
 * one a Ctrl+V pasted only sometimes). Keys as the compositor delivers them (TitaniaTestHostInput, TITANIA_TEST_HOOKS=1):
 *  - focus loss releases what is held in the thread's sync state too: GetKeyboardState, not only GetKeyState;
 *  - a left modifier released while another program had the input, then the right one pressed and released: VK_SHIFT /
 *    VK_CONTROL up (queue_input matched both sides' sequence: the generic key stuck down);
 *  - X buttons, double-clicks and non-client clicks reach the sync state (VK_XBUTTON1/2, VK_LBUTTON);
 *  - keys held when the focus comes (wl_keyboard.enter's keys) are down for GetAsyncKeyState, GetKeyboardState and
 *    DirectInput, without a WM_KEYDOWN;
 *  - DirectInput: a DISCL_BACKGROUND keyboard releases a held key on focus loss (buffered too), Acquire sees a held key. */
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <dinput.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

enum { IN_KEY, IN_MOTION, IN_RELATIVE, IN_BUTTON, IN_ENTER, IN_FOCUS, IN_NUMLOCK, IN_FOCUS_HELD };
enum { KEY_LEFTCTRL = 29, KEY_A = 30, KEY_D = 32, KEY_LEFTSHIFT = 42, KEY_RIGHTSHIFT = 54, KEY_RIGHTCTRL = 97 };
enum { BTN_LEFT = 0x110, BTN_SIDE = 0x113, BTN_EXTRA = 0x114 };
static BOOL (WINAPI *host)(HWND, int, int, int);
static HWND win;
static int keydowns[256];

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KEYDOWN || m == WM_SYSKEYDOWN) keydowns[wp & 0xFF]++;
    return DefWindowProcW(h, m, wp, lp);
}
static void pump(void)
{
    MSG m;
    for (int i = 0; i < 3; i++) {   /* a few rounds: what the event thread posts lands meanwhile */
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(10);
    }
}
static BOOL down(BYTE *st, int vk) { return (st[vk] & 0x80) != 0; }
static void key(int evdev, BOOL d) { CHECK(host(win, IN_KEY, evdev, d)); }
static void focus(BOOL f) { CHECK(host(win, IN_FOCUS, f, 0)); }

static void test_focus_loss_sync(void)
{
    BYTE st[256];
    key(KEY_A, TRUE); key(KEY_LEFTSHIFT, TRUE); pump();
    CHECK(GetKeyboardState(st) && down(st, 'A') && down(st, VK_SHIFT) && down(st, VK_LSHIFT));
    focus(FALSE); pump();
    CHECK(!(GetAsyncKeyState('A') & 0x8000) && !(GetAsyncKeyState(VK_SHIFT) & 0x8000));
    /* GetKeyboardState first: it reads the sync state as it is (bug: still down) */
    CHECK(GetKeyboardState(st) && !down(st, 'A') && !down(st, VK_SHIFT) && !down(st, VK_LSHIFT));
    CHECK(!(GetKeyState('A') & 0x8000) && !(GetKeyState(VK_SHIFT) & 0x8000));
    focus(TRUE); pump();
}
/* left side held into a focus loss, right side pressed and released after: the generic key is up */
static void test_other_side(int left, int right, int vk, int lvk, int rvk)
{
    BYTE st[256];
    key(left, TRUE); pump();
    CHECK(GetKeyState(vk) & 0x8000);
    focus(FALSE); focus(TRUE);
    key(right, TRUE); pump();
    CHECK(GetKeyboardState(st) && down(st, vk) && down(st, rvk) && !down(st, lvk));
    key(right, FALSE); pump();
    CHECK(!(GetKeyState(vk) & 0x8000) && !(GetKeyState(lvk) & 0x8000) && !(GetKeyState(rvk) & 0x8000));
    CHECK(GetKeyboardState(st) && !down(st, vk) && !down(st, lvk) && !down(st, rvk));
}
static void click(int b, BOOL d) { CHECK(host(win, IN_BUTTON, b, d)); }
static void test_buttons(void)
{
    BYTE st[256];
    CHECK(host(win, IN_ENTER, 1, 0) && host(win, IN_MOTION, 150, 120));
    pump();
    click(BTN_SIDE, TRUE); pump();
    CHECK(GetKeyboardState(st) && down(st, VK_XBUTTON1) && !down(st, VK_XBUTTON2));   /* bug: never set */
    click(BTN_SIDE, FALSE); click(BTN_EXTRA, TRUE); pump();
    CHECK(GetKeyboardState(st) && !down(st, VK_XBUTTON1) && down(st, VK_XBUTTON2));
    click(BTN_EXTRA, FALSE); pump();
    CHECK(GetKeyboardState(st) && !down(st, VK_XBUTTON2));
    /* the second press of a double-click is WM_LBUTTONDBLCLK: held all the same (bug: read up) */
    click(BTN_LEFT, TRUE); click(BTN_LEFT, FALSE); click(BTN_LEFT, TRUE); pump();
    CHECK(GetKeyboardState(st) && down(st, VK_LBUTTON));
    /* a button held into a focus loss: up */
    focus(FALSE); pump();
    CHECK(GetKeyboardState(st) && !down(st, VK_LBUTTON) && !(GetAsyncKeyState(VK_LBUTTON) & 0x8000));
    focus(TRUE); pump();
    /* queued click + focus loss before MsgWaitForMultipleObjects: release must not overtake WM_LBUTTONDOWN */
    click(BTN_LEFT, TRUE); focus(FALSE);
    MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_ALLINPUT);
    pump();
    CHECK(GetKeyboardState(st) && !down(st, VK_LBUTTON) && !(GetAsyncKeyState(VK_LBUTTON) & 0x8000));
    focus(TRUE); pump();
}
static void test_held_on_enter(void)
{
    BYTE st[256];
    focus(FALSE); pump();
    memset(keydowns, 0, sizeof keydowns);
    CHECK(host(win, IN_FOCUS_HELD, KEY_D, 0)); pump();
    CHECK(GetAsyncKeyState('D') & 0x8000);
    CHECK(GetKeyboardState(st) && down(st, 'D'));   /* bug: up until pressed again */
    CHECK(keydowns['D'] == 0);                      /* no message: it went down elsewhere */
    key(KEY_D, FALSE); pump();
    CHECK(GetKeyboardState(st) && !down(st, 'D') && !(GetAsyncKeyState('D') & 0x8000));
    /* Ctrl held while switching back, for a Ctrl+V */
    focus(FALSE); pump();
    CHECK(host(win, IN_FOCUS_HELD, KEY_LEFTCTRL, 0)); pump();
    CHECK(GetKeyboardState(st) && down(st, VK_CONTROL) && down(st, VK_LCONTROL) && !down(st, VK_RCONTROL));
    CHECK((GetKeyState(VK_CONTROL) & 0x8000) && (GetAsyncKeyState(VK_LCONTROL) & 0x8000));
    key(KEY_LEFTCTRL, FALSE); pump();
    CHECK(!(GetKeyState(VK_CONTROL) & 0x8000) && GetKeyboardState(st) && !down(st, VK_CONTROL) && !down(st, VK_LCONTROL));
}
static void test_dinput(void)
{
    IDirectInput8W *di; IDirectInputDevice8W *kb;
    if (FAILED(DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, NULL))) { CHECK(0); return; }
    if (FAILED(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kb, NULL))) { CHECK(0); IDirectInput8_Release(di); return; }
    DIPROPDWORD pd = { { sizeof pd, sizeof pd.diph, 0, DIPH_DEVICE }, 32 };
    CHECK(IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard) == DI_OK);
    CHECK(IDirectInputDevice8_SetCooperativeLevel(kb, win, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE) == DI_OK);
    CHECK(IDirectInputDevice8_SetProperty(kb, DIPROP_BUFFERSIZE, &pd.diph) == DI_OK);
    CHECK(IDirectInputDevice8_Acquire(kb) == DI_OK);
    BYTE st[256]; DIDEVICEOBJECTDATA od[8]; DWORD n;
    key(KEY_D, TRUE); pump();
    CHECK(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st) == DI_OK && st[DIK_D] == 0x80);
    n = 8; CHECK(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0) == DI_OK && n == 1 && od[0].dwOfs == DIK_D && od[0].dwData == 0x80);
    /* focus loss: released, buffered too (bug: a background device kept it down) */
    focus(FALSE); pump();
    CHECK(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st) == DI_OK && st[DIK_D] == 0);
    n = 8; CHECK(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0) == DI_OK && n == 1 && od[0].dwOfs == DIK_D && od[0].dwData == 0);
    /* held when the focus comes back: down, buffered too (wave 1105: after the buffered release, no press left it up) */
    CHECK(host(win, IN_FOCUS_HELD, KEY_D, 0)); pump();
    CHECK(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st) == DI_OK && st[DIK_D] == 0x80);
    n = 8; CHECK(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0) == DI_OK && n == 1 && od[0].dwOfs == DIK_D && od[0].dwData == 0x80);
    /* Acquire sees what is held (bug: up until pressed again) */
    CHECK(IDirectInputDevice8_Unacquire(kb) == DI_OK && IDirectInputDevice8_Acquire(kb) == DI_OK);
    CHECK(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st) == DI_OK && st[DIK_D] == 0x80 && st[DIK_A] == 0);
    key(KEY_D, FALSE); pump();
    CHECK(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st) == DI_OK && st[DIK_D] == 0);
    IDirectInputDevice8_Unacquire(kb);
    IDirectInputDevice8_Release(kb);
    IDirectInput8_Release(di);
}

int main(void)
{
    WNDCLASSW wc = { CS_DBLCLKS, proc, 0, 0, GetModuleHandleW(NULL), NULL, LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), NULL, NULL, L"wave1052" };
    CHECK(RegisterClassW(&wc));
    win = CreateWindowExW(0, L"wave1052", L"wave 1052", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, NULL, NULL);
    CHECK(win != NULL);
    host = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaTestHostInput");
    if (!win || !host || !host(win, IN_KEY, KEY_A, 0)) { printf("FAIL: no test hooks (TITANIA_TEST_HOOKS=1)\n"); return 1; }
    SetActiveWindow(win); SetFocus(win);
    focus(TRUE); pump();
    CHECK(GetFocus() == win);

    test_focus_loss_sync();
    test_other_side(KEY_LEFTSHIFT, KEY_RIGHTSHIFT, VK_SHIFT, VK_LSHIFT, VK_RSHIFT);
    test_other_side(KEY_LEFTCTRL, KEY_RIGHTCTRL, VK_CONTROL, VK_LCONTROL, VK_RCONTROL);
    test_buttons();
    test_held_on_enter();
    test_dinput();

    DestroyWindow(win);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("WAVE_1052 OK\n");
    return 0;
}
