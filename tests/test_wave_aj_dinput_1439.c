/* Wave AJ (1439): DirectInput keyboard SendInput / focus-held Acquire / ActionMap validation regressions.
 * Covers:
 *  1. Headless SendInput with scancode updates DI8 immediate state, buffered GetDeviceData, and event notify;
 *     scancode=0 updates DI8 state[0] without buffering while DI7 falls back to VK.
 *  2. Wayland wl_keyboard.enter held key (IN_FOCUS_HELD) is visible on first Acquire and across Unacquire+Acquire,
 *     and is cleared both by an explicit key release and by focus loss (IN_FOCUS=FALSE).
 *  3. Normal key press (keybd_event/SendInput with nonzero scancode) resets to 0 across Unacquire+Acquire
 *     matching Win11 10.0.26100 (dinput:device8:3177), and supersedes enter-held state.
 *  4. BuildActionMap / SetActionMap Win11 parameter validation: mutually exclusive/invalid DIDBAM_* flags,
 *     dwDataSize != dwNumActions*4, zero dwSemantic, DIDSAM_FORCESAVE|DIDSAM_NOUSER, and DIERR_ACQUIRED. */
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <dinput.h>

HRESULT WINAPI DirectInputCreateA(HINSTANCE, DWORD, IDirectInputA **, IUnknown *);

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT h_ = (e); if (h_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)h_, (unsigned long)(want)); fails++; } } while (0)

enum { IN_KEY = 0, IN_FOCUS = 5, IN_FOCUS_HELD = 7 };
enum { KEY_A = 30, KEY_D = 32, KEY_Q = 16 };
static BOOL (WINAPI *host_input)(HWND, int, int, int);

static void pump(void)
{
    MSG m;
    for (int i = 0; i < 3; i++) {
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(10);
    }
}

static void send_key_sc(WORD vk, WORD scan, DWORD flags)
{
    INPUT in = { 0 };
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = vk;
    in.ki.wScan = scan;
    in.ki.dwFlags = flags;
    CHECK(SendInput(1, &in, sizeof in) == 1);
}

static LRESULT CALLBACK wproc(HWND h, UINT m, WPARAM wp, LPARAM lp) { return DefWindowProcW(h, m, wp, lp); }

static void test_sendinput_and_unacquire_reset(HWND hwnd, IDirectInput8A *di8)
{
    IDirectInputDevice8A *kb = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di8, &GUID_SysKeyboard, &kb, NULL), DI_OK);
    if (!kb) return;
    CHECK_HR(IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, hwnd, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE), DI_OK);
    DIPROPDWORD pd = { { sizeof pd, sizeof pd.diph, 0, DIPH_DEVICE }, 32 };
    CHECK_HR(IDirectInputDevice8_SetProperty(kb, DIPROP_BUFFERSIZE, &pd.diph), DI_OK);
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL);
    CHECK_HR(IDirectInputDevice8_SetEventNotification(kb, ev), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_OK);

    /* Explicit scancode via SendInput: updates state, buffers event, signals notify */
    BYTE st[256];
    WORD sc_a = (WORD)MapVirtualKeyA('A', MAPVK_VK_TO_VSC);
    CHECK(sc_a == DIK_A);
    send_key_sc('A', sc_a, 0);
    CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DI_OK);
    CHECK(st[DIK_A] == 0x80 && st[DIK_D] == 0);
    DIDEVICEOBJECTDATA od[8];
    DWORD n = 8;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0), DI_OK);
    CHECK(n == 1 && od[0].dwOfs == DIK_A && od[0].dwData == 0x80);

    /* Win11 parity: normal key press resets to 0 across Unacquire + Acquire */
    CHECK_HR(IDirectInputDevice8_Unacquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_OK);
    memset(st, 0xCC, sizeof st);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DI_OK);
    CHECK(st[DIK_A] == 0);
    send_key_sc('A', sc_a, KEYEVENTF_KEYUP);

    /* Scancode 0 on DI8: updates state[0] only, buffers nothing, signals notify */
    ResetEvent(ev);
    n = 8;
    IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0);
    send_key_sc('Q', 0, 0);
    CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DI_OK);
    CHECK(st[0] == 0x80 && st[DIK_Q] == 0);
    n = 8;
    CHECK_HR(IDirectInputDevice8_GetDeviceData(kb, sizeof od[0], od, &n, 0), DI_OK);
    CHECK(n == 0);
    send_key_sc('Q', 0, KEYEVENTF_KEYUP);

    /* DI7 falls back to VK when scancode == 0 */
    IDirectInputA *di7 = NULL;
    if (SUCCEEDED(DirectInputCreateA(GetModuleHandleA(NULL), 0x0700, &di7, NULL)) && di7) {
        IDirectInputDeviceA *kb7 = NULL;
        CHECK_HR(IDirectInput_CreateDevice(di7, &GUID_SysKeyboard, &kb7, NULL), DI_OK);
        if (kb7) {
            CHECK_HR(IDirectInputDevice_SetDataFormat(kb7, &c_dfDIKeyboard), DI_OK);
            CHECK_HR(IDirectInputDevice_SetCooperativeLevel(kb7, hwnd, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE), DI_OK);
            CHECK_HR(IDirectInputDevice_Acquire(kb7), DI_OK);
            send_key_sc('Q', 0, 0);
            CHECK_HR(IDirectInputDevice_GetDeviceState(kb7, sizeof st, st), DI_OK);
            CHECK(st[DIK_Q] == 0x80);
            /* Unacquire + Acquire resets DI7 state too */
            CHECK_HR(IDirectInputDevice_Unacquire(kb7), DI_OK);
            CHECK_HR(IDirectInputDevice_Acquire(kb7), DI_OK);
            CHECK_HR(IDirectInputDevice_GetDeviceState(kb7, sizeof st, st), DI_OK);
            CHECK(st[DIK_Q] == 0);
            send_key_sc('Q', 0, KEYEVENTF_KEYUP);
            IDirectInputDevice_Unacquire(kb7);
            IDirectInputDevice_Release(kb7);
        }
        IDirectInput_Release(di7);
    }

    IDirectInputDevice8_Unacquire(kb);
    IDirectInputDevice8_Release(kb);
    CloseHandle(ev);
}

static void test_focus_held_acquire(HWND hwnd, IDirectInput8A *di8)
{
    IDirectInputDevice8A *kb = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di8, &GUID_SysKeyboard, &kb, NULL), DI_OK);
    if (!kb) return;
    CHECK_HR(IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, hwnd, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE), DI_OK);

    /* Case A: key held at wl_keyboard.enter BEFORE Acquire is visible on first Acquire AND across Unacquire+Acquire */
    CHECK(host_input(hwnd, IN_FOCUS, FALSE, 0)); pump();
    CHECK(host_input(hwnd, IN_FOCUS_HELD, KEY_D, 0)); pump();
    BYTE st[256];
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DI_OK);
    CHECK(st[DIK_D] == 0x80 && st[DIK_A] == 0);
    CHECK_HR(IDirectInputDevice8_Unacquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DI_OK);
    CHECK(st[DIK_D] == 0x80 && st[DIK_A] == 0);

    /* Releasing the key clears enter-held state so subsequent Acquire sees 0 */
    CHECK(host_input(hwnd, IN_KEY, KEY_D, FALSE)); pump();
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DI_OK);
    CHECK(st[DIK_D] == 0);
    CHECK_HR(IDirectInputDevice8_Unacquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DI_OK);
    CHECK(st[DIK_D] == 0);

    /* Case B: focus loss clears enter-held state even without an explicit key-up */
    CHECK(host_input(hwnd, IN_FOCUS, FALSE, 0)); pump();
    CHECK(host_input(hwnd, IN_FOCUS_HELD, KEY_D, 0)); pump();
    CHECK(host_input(hwnd, IN_FOCUS, FALSE, 0)); pump();
    CHECK_HR(IDirectInputDevice8_Unacquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof st, st), DI_OK);
    CHECK(st[DIK_D] == 0);

    /* Restore focus for any later tests */
    CHECK(host_input(hwnd, IN_FOCUS, TRUE, 0)); pump();
    IDirectInputDevice8_Unacquire(kb);
    IDirectInputDevice8_Release(kb);
}

static void test_action_map_validation(HWND hwnd, IDirectInput8A *di8)
{
    IDirectInputDevice8A *kb = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di8, &GUID_SysKeyboard, &kb, NULL), DI_OK);
    if (!kb) return;

    DIACTIONA acts[2] = {
        { 1, 0x810004c8, DIA_APPNOMAP, { 0 }, { 0 }, 0, 0 },
        { 2, 0x81000448, 0,            { 0 }, { 0 }, 0, 0 },
    };
    DIACTIONFORMATA af = { 0 };
    af.dwSize = sizeof af;
    af.dwActionSize = sizeof acts[0];
    af.dwNumActions = 2;
    af.dwDataSize = sizeof(DWORD) * 2;
    af.rgoAction = acts;
    af.dwGenre = 0x01000000;

    /* Invalid / mutually exclusive BuildActionMap flags */
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, NULL, 0xdeadbeef), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, NULL, DIDBAM_HWDEFAULTS | DIDBAM_INITIALIZE), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, NULL, DIDBAM_HWDEFAULTS | DIDBAM_PRESERVE), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, NULL, DIDBAM_INITIALIZE | DIDBAM_PRESERVE), DIERR_INVALIDPARAM);

    /* dwDataSize != dwNumActions * 4 */
    af.dwDataSize = 4;
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, NULL, DIDBAM_DEFAULT), DIERR_INVALIDPARAM);
    af.dwDataSize = 8;

    /* Zero dwSemantic rejected without mutating earlier entries */
    acts[1].dwSemantic = 0;
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, NULL, DIDBAM_INITIALIZE), DIERR_INVALIDPARAM);
    CHECK((acts[0].dwFlags & DIA_APPNOMAP) != 0);
    acts[1].dwSemantic = 0x81000448;

    /* Valid BuildActionMap */
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, NULL, DIDBAM_INITIALIZE), DI_OK);
    CHECK(acts[0].dwObjID == 0xc804 && acts[0].dwHow == DIAH_DEFAULT && acts[0].dwFlags == 0);
    CHECK(acts[1].dwObjID == 0x4804 && acts[1].dwHow == DIAH_DEFAULT);

    /* Invalid SetActionMap flags */
    CHECK_HR(IDirectInputDevice8_SetActionMap(kb, &af, NULL, DIDSAM_FORCESAVE | DIDSAM_NOUSER), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInputDevice8_SetActionMap(kb, &af, NULL, 0x80), DIERR_INVALIDPARAM);
    CHECK_HR(IDirectInputDevice8_SetActionMap(kb, &af, NULL, DIDSAM_FORCESAVE), DI_SETTINGSNOTSAVED);
    CHECK_HR(IDirectInputDevice8_SetActionMap(kb, &af, NULL, DIDSAM_DEFAULT), DI_OK);

    /* SetActionMap while acquired returns DIERR_ACQUIRED */
    CHECK_HR(IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, hwnd, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetActionMap(kb, &af, NULL, DIDSAM_DEFAULT), DIERR_ACQUIRED);
    CHECK_HR(IDirectInputDevice8_Unacquire(kb), DI_OK);

    IDirectInputDevice8_Release(kb);
}

static BOOL CALLBACK dummy_sem_cb_a(const DIDEVICEINSTANCEA *inst, IDirectInputDevice8A *dev, DWORD fl, DWORD rem, void *ctx)
{
    (void)inst; (void)dev; (void)fl; (void)rem; (void)ctx;
    return DIENUM_STOP;
}

static BOOL CALLBACK dummy_sem_cb_w(const DIDEVICEINSTANCEW *inst, IDirectInputDevice8W *dev, DWORD fl, DWORD rem, void *ctx)
{
    (void)inst; (void)dev; (void)fl; (void)rem; (void)ctx;
    return DIENUM_STOP;
}

static void test_action_map_probes(IDirectInput8A *di8)
{
    IDirectInputDevice8A *kb = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di8, &GUID_SysKeyboard, &kb, NULL), DI_OK);
    if (!kb) return;

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(noacc != NULL && ro != NULL);
    if (!noacc || !ro) {
        if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        IDirectInputDevice8_Release(kb);
        return;
    }
    DIACTIONA ro_act = { 1, 0x81000448, 0, { 0 }, { 0 }, 0, 0 };
    memcpy(ro, &ro_act, sizeof ro_act);
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp));

    DIACTIONA acts[2] = {
        { 1, 0x810004c8, 0, { 0 }, { 0 }, 0, 0 },
        { 2, 0x81000448, 0, { 0 }, { 0 }, 0, 0 },
    };
    DIACTIONFORMATA af = { 0 };
    af.dwSize = sizeof af;
    af.dwActionSize = sizeof acts[0];
    af.dwNumActions = 2;
    af.dwDataSize = 8;
    af.rgoAction = acts;
    af.dwGenre = 0x01000000;
    af.guidActionMap = GUID_SysKeyboard;

    /* PAGE_NOACCESS af / rgoAction / user and PAGE_READONLY rgoAction */
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, (DIACTIONFORMATA *)noacc, NULL, DIDBAM_DEFAULT), E_POINTER);
    af.rgoAction = (DIACTIONA *)noacc;
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, NULL, DIDBAM_DEFAULT), E_POINTER);
    af.rgoAction = (DIACTIONA *)ro;
    af.dwNumActions = 1;
    af.dwDataSize = 4;
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, NULL, DIDBAM_DEFAULT), E_POINTER);
    af.rgoAction = acts;
    af.dwNumActions = 2;
    af.dwDataSize = 8;
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, (LPCSTR)noacc, DIDBAM_DEFAULT), E_POINTER);

    /* Integer overflow guards: dwNumActions * 4 wrap (0x40000001) and dwNumActions * sizeof(DIACTION) wrap (0x06666667) */
    af.dwNumActions = 0x40000001u;
    af.dwDataSize = 4;
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, NULL, DIDBAM_DEFAULT), DIERR_INVALIDPARAM);
    af.dwNumActions = 0x06666667u;
    af.dwDataSize = 0x1999999cu;
    CHECK_HR(IDirectInputDevice8_BuildActionMap(kb, &af, NULL, DIDBAM_DEFAULT), E_POINTER);
    af.dwNumActions = 2;
    af.dwDataSize = 8;

    /* SetActionMapA probes */
    CHECK_HR(IDirectInputDevice8_SetActionMap(kb, (DIACTIONFORMATA *)noacc, NULL, DIDSAM_DEFAULT), E_POINTER);
    CHECK_HR(IDirectInputDevice8_SetActionMap(kb, &af, (LPCSTR)noacc, DIDSAM_DEFAULT), E_POINTER);
    CHECK_HR(IDirectInputDevice8_SetActionMap(kb, &af, (LPCSTR)noacc, DIDSAM_NOUSER), DI_OK);

    /* EnumDevicesBySemanticsA probes */
    CHECK_HR(IDirectInput8_EnumDevicesBySemantics(di8, NULL, (DIACTIONFORMATA *)noacc, dummy_sem_cb_a, NULL, 0), E_POINTER);
    CHECK_HR(IDirectInput8_EnumDevicesBySemantics(di8, (LPCSTR)noacc, &af, dummy_sem_cb_a, NULL, 0), E_POINTER);

    /* IDirectInput8W / IDirectInputDevice8W Wide username + probe checks */
    IDirectInput8W *di8w = NULL;
    CHECK_HR(IDirectInput8_QueryInterface(di8, &IID_IDirectInput8W, (void **)&di8w), S_OK);
    if (di8w) {
        IDirectInputDevice8W *kbw = NULL;
        CHECK_HR(IDirectInput8_CreateDevice(di8w, &GUID_SysKeyboard, &kbw, NULL), DI_OK);
        if (kbw) {
            DIACTIONW actsw[2] = {
                { 1, 0x810004c8, 0, { 0 }, { 0 }, 0, 0 },
                { 2, 0x81000448, 0, { 0 }, { 0 }, 0, 0 },
            };
            DIACTIONFORMATW afw = { 0 };
            afw.dwSize = sizeof afw;
            afw.dwActionSize = sizeof actsw[0];
            afw.dwNumActions = 2;
            afw.dwDataSize = 8;
            afw.rgoAction = actsw;
            afw.dwGenre = 0x01000000;
            afw.guidActionMap = GUID_SysKeyboard;

            CHECK_HR(IDirectInputDevice8_BuildActionMap(kbw, &afw, (LPCWSTR)noacc, DIDBAM_DEFAULT), E_POINTER);
            CHECK_HR(IDirectInputDevice8_BuildActionMap(kbw, &afw, L"WaveAJUser", DIDBAM_DEFAULT), DI_OK);
            CHECK_HR(IDirectInputDevice8_SetActionMap(kbw, &afw, (LPCWSTR)noacc, DIDSAM_DEFAULT), E_POINTER);
            CHECK_HR(IDirectInputDevice8_SetActionMap(kbw, &afw, L"WaveAJUser", DIDSAM_DEFAULT), DI_OK);

            DIPROPSTRING ps;
            memset(&ps, 0, sizeof ps);
            ps.diph.dwSize = sizeof ps;
            ps.diph.dwHeaderSize = sizeof ps.diph;
            ps.diph.dwHow = DIPH_DEVICE;
            CHECK_HR(IDirectInputDevice8_GetProperty(kbw, DIPROP_USERNAME, &ps.diph), DI_OK);
            CHECK(wcscmp(ps.wsz, L"WaveAJUser") == 0);

            /* EnumDevicesBySemanticsW probes */
            CHECK_HR(IDirectInput8_EnumDevicesBySemantics(di8w, NULL, (DIACTIONFORMATW *)noacc, dummy_sem_cb_w, NULL, 0), E_POINTER);
            CHECK_HR(IDirectInput8_EnumDevicesBySemantics(di8w, (LPCWSTR)noacc, &afw, dummy_sem_cb_w, NULL, 0), E_POINTER);

            /* Clear user owner so we leave global state tidy */
            CHECK_HR(IDirectInputDevice8_SetActionMap(kbw, &afw, NULL, DIDSAM_NOUSER), DI_OK);
            IDirectInputDevice8_Release(kbw);
        }
        IDirectInput8_Release(di8w);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);
    IDirectInputDevice8_Release(kb);
}

int main(void)
{
    WNDCLASSW wc = { 0, wproc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"wave_aj_dinput" };
    CHECK(RegisterClassW(&wc));
    HWND hwnd = CreateWindowExW(0, L"wave_aj_dinput", L"wave aj dinput", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                50, 50, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL);
    host_input = (BOOL (WINAPI *)(HWND, int, int, int))GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaTestHostInput");
    if (!hwnd || !host_input || !host_input(hwnd, IN_KEY, KEY_A, FALSE)) {
        printf("FAIL: TitaniaTestHostInput unavailable (TITANIA_TEST_HOOKS=1)\n");
        return 1;
    }
    SetActiveWindow(hwnd);
    SetFocus(hwnd);
    CHECK(host_input(hwnd, IN_FOCUS, TRUE, 0));
    pump();

    IDirectInput8A *di8 = NULL;
    CHECK_HR(DirectInput8Create(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di8, NULL), DI_OK);
    if (di8) {
        test_sendinput_and_unacquire_reset(hwnd, di8);
        test_focus_held_acquire(hwnd, di8);
        test_action_map_validation(hwnd, di8);
        test_action_map_probes(di8);
        IDirectInput8_Release(di8);
    }

    DestroyWindow(hwnd);
    if (fails) { printf("TEST_WAVE_AJ_DINPUT_1439 FAILED (%d)\n", fails); return 1; }
    printf("TEST_WAVE_AJ_DINPUT_1439 OK\n");
    return 0;
}
