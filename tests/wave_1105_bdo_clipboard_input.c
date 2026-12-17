/* Wave 1105: Black Desert, held A/D stop after a brief step. A DirectInput keyboard read through GetDeviceData (buffered)
 * got a release for a held key when the focus went (tt_dinput_focus_lost), but wl_keyboard.enter with the key still held
 * set only the device state: the buffer's last word was "up" and the key read up until pressed again. Keys as the
 * compositor delivers them (TitaniaTestHostInput, TITANIA_TEST_HOOKS=1):
 *  - focus back with the key held: down in the state and one buffered press;
 *  - a key the device has down already: no second press;
 *  - a held-key list with nothing that maps to a key: nothing;
 *  - GetDeviceData on a device that is not acquired: DIERR_NOTACQUIRED. */
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <dinput.h>
#include <stdio.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

enum { IN_KEY, IN_MOTION, IN_RELATIVE, IN_BUTTON, IN_ENTER, IN_FOCUS, IN_NUMLOCK, IN_FOCUS_HELD };
enum { KEY_A = 30, KEY_D = 32 };
static BOOL (WINAPI *host)(HWND, int, int, int);
static HWND win;

static void pump(void)
{
    MSG m;
    for (int i = 0; i < 3; i++) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(10);
    }
}
static void key(int evdev, BOOL d) { CHECK(host(win, IN_KEY, evdev, d)); pump(); }
static void focus(BOOL f) { CHECK(host(win, IN_FOCUS, f, 0)); pump(); }
static void held(int evdev) { CHECK(host(win, IN_FOCUS_HELD, evdev, 0)); pump(); }
/* the buffered events: n of them, the last one dik = data */
static void events(IDirectInputDevice8W *kb, DWORD want, DWORD dik, DWORD data)
{
    DIDEVICEOBJECTDATA od[8]; DWORD n = 8;
    CHECK(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0) == DI_OK);
    CHECK(n == want);
    if (n && n == want) CHECK(od[n - 1].dwOfs == dik && od[n - 1].dwData == data);
}
static BYTE state(IDirectInputDevice8W *kb, int dik)
{
    BYTE st[256] = { 0 };
    CHECK(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st) == DI_OK);
    return st[dik];
}

int main(void)
{
    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"wave1105" };
    CHECK(RegisterClassW(&wc));
    win = CreateWindowExW(0, L"wave1105", L"wave 1105", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 300, 200, NULL, NULL, NULL, NULL);
    host = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaTestHostInput");
    if (!win || !host || !host(win, IN_KEY, KEY_A, 0)) { printf("FAIL: no test hooks (TITANIA_TEST_HOOKS=1)\n"); return 1; }
    SetActiveWindow(win); SetFocus(win);
    focus(TRUE);

    IDirectInput8W *di; IDirectInputDevice8W *kb;
    if (FAILED(DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, NULL))) { printf("FAIL: DirectInput8Create\n"); return 1; }
    if (FAILED(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kb, NULL))) { printf("FAIL: CreateDevice\n"); return 1; }
    DIPROPDWORD pd = { { sizeof pd, sizeof pd.diph, 0, DIPH_DEVICE }, 32 };
    CHECK(IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard) == DI_OK);
    CHECK(IDirectInputDevice8_SetCooperativeLevel(kb, win, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE) == DI_OK);
    CHECK(IDirectInputDevice8_SetProperty(kb, DIPROP_BUFFERSIZE, &pd.diph) == DI_OK);
    /* misuse: not acquired */
    DIDEVICEOBJECTDATA od[1]; DWORD n = 1;
    CHECK(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0) == DIERR_NOTACQUIRED);
    CHECK(IDirectInputDevice8_Acquire(kb) == DI_OK);

    /* A held, the focus goes and comes back with A still held */
    key(KEY_A, TRUE);
    events(kb, 1, DIK_A, 0x80);
    focus(FALSE);
    CHECK(state(kb, DIK_A) == 0);
    events(kb, 1, DIK_A, 0);
    held(KEY_A);
    CHECK(state(kb, DIK_A) == 0x80);
    events(kb, 1, DIK_A, 0x80);   /* bug: none, A read up through GetDeviceData while held */
    CHECK(GetAsyncKeyState('A') & 0x8000);
    /* the device has A down already: no second press */
    held(KEY_A);
    events(kb, 0, 0, 0);
    /* nothing in the list maps to a key */
    held(0);
    events(kb, 0, 0, 0);
    CHECK(state(kb, DIK_D) == 0);
    key(KEY_A, FALSE);
    CHECK(state(kb, DIK_A) == 0);
    events(kb, 1, DIK_A, 0);
    /* a key pressed while another program had the input: a background device sees the press */
    focus(FALSE);
    events(kb, 0, 0, 0);
    held(KEY_D);
    CHECK(state(kb, DIK_D) == 0x80);
    events(kb, 1, DIK_D, 0x80);
    key(KEY_D, FALSE);
    events(kb, 1, DIK_D, 0);

    IDirectInputDevice8_Unacquire(kb);
    IDirectInputDevice8_Release(kb);
    IDirectInput8_Release(di);
    DestroyWindow(win);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("WAVE_1105 OK\n");
    return 0;
}
