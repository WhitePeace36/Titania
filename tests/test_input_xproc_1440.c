/* Regression tests for B24-INPUT-KEYS-XPROC:
 *   spe2   - SPE-2: Pause key -> DIK_PAUSE (0xC5), NumLock -> DIK_NUMLOCK (0x45) in DirectInput
 *   multi8 - MULTI-8: no cross-process mouse-move connection/thread storm or 200 ms hang on unrelated peers
 *   sts1   - STS-1: cross-process GetAsyncKeyState, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_HOTKEY, WM_INPUT sink
 *   sts2   - STS-2: cross-process SendInput / keybd_event / mouse_event delivery with dwExtraInfo
 */
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <windows.h>
#include <dinput.h>
#include "linux_id.h"

HRESULT WINAPI DirectInputCreateA(HINSTANCE, DWORD, IDirectInputA **, IUnknown *);

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef INT_PTR (WINAPI *xmtest_t)(int, HWND, const void *, UINT, void *, UINT, UINT_PTR, UINT_PTR);
typedef BOOL (WINAPI *inject_key_t)(UINT evdev, BOOL down, UINT utf32);

static xmtest_t get_xmtest(void)
{
    return (xmtest_t)(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaXmTest");
}

static void pump_until(HANDLE ev, DWORD timeout_ms)
{
    DWORD start = GetTickCount();
    for (;;) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        if (ev && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0) break;
        DWORD elapsed = GetTickCount() - start;
        if (elapsed >= timeout_ms) break;
        DWORD left = timeout_ms - elapsed;
        if (left > 20) left = 20;
        if (ev) MsgWaitForMultipleObjects(1, &ev, FALSE, left, QS_ALLINPUT);
        else MsgWaitForMultipleObjects(0, NULL, FALSE, left, QS_ALLINPUT);
    }
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static HANDLE spawn_self(const char *arg, PROCESS_INFORMATION *pi)
{
    char exe[MAX_PATH], cmd[MAX_PATH + 128];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, arg);
    STARTUPINFOA si = { sizeof si };
    memset(pi, 0, sizeof *pi);
    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi)) return NULL;
    return pi->hProcess;
}

/* ---------- SPE-2 ---------- */
static LRESULT CALLBACK spe2_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void test_spe2(void)
{
    inject_key_t inject = (inject_key_t)(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaInjectKey");
    CHECK(inject != NULL && inject(0, FALSE, 0));
    if (!inject) return;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = spe2_proc;
    wc.lpszClassName = L"Spe2Wnd";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"Spe2Wnd", L"spe2", WS_POPUP | WS_VISIBLE, 10, 10, 120, 120, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL);
    SetForegroundWindow(hw);
    SetFocus(hw);
    pump_until(NULL, 20);

    IDirectInput8W *di8 = NULL;
    IDirectInputDevice8W *kb8 = NULL;
    CHECK(DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di8, NULL) == DI_OK);
    CHECK(IDirectInput8_CreateDevice(di8, &GUID_SysKeyboard, &kb8, NULL) == DI_OK);
    CHECK(IDirectInputDevice8_SetDataFormat(kb8, &c_dfDIKeyboard) == DI_OK);
    CHECK(IDirectInputDevice8_SetCooperativeLevel(kb8, hw, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK);
    DIPROPDWORD dp = { { sizeof dp, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 64 };
    CHECK(IDirectInputDevice8_SetProperty(kb8, DIPROP_BUFFERSIZE, &dp.diph) == DI_OK);
    CHECK(IDirectInputDevice8_Acquire(kb8) == DI_OK);

    IDirectInputA *di7 = NULL;
    IDirectInputDeviceA *kb7 = NULL;
    CHECK(DirectInputCreateA(GetModuleHandleA(NULL), 0x0700, &di7, NULL) == DI_OK);
    CHECK(IDirectInput_CreateDevice(di7, &GUID_SysKeyboard, &kb7, NULL) == DI_OK);
    CHECK(IDirectInputDevice_SetDataFormat(kb7, &c_dfDIKeyboard) == DI_OK);
    CHECK(IDirectInputDevice_SetCooperativeLevel(kb7, hw, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK);
    CHECK(IDirectInputDevice_SetProperty(kb7, DIPROP_BUFFERSIZE, &dp.diph) == DI_OK);
    CHECK(IDirectInputDevice_Acquire(kb7) == DI_OK);

    BYTE st[256];
    DIDEVICEOBJECTDATA od[16];
    DWORD n = 16;
    IDirectInputDevice8_GetDeviceData(kb8, sizeof od[0], od, &n, 0);
    n = 16;
    IDirectInputDevice_GetDeviceData(kb7, sizeof od[0], od, &n, 0);

    /* 1. Real evdev KEY_PAUSE (119) -> DIK_PAUSE (0xC5), NOT DIK_NUMLOCK (0x45) */
    inject(119, TRUE, 0);
    memset(st, 0, sizeof st);
    CHECK(IDirectInputDevice8_GetDeviceState(kb8, sizeof st, st) == DI_OK);
    CHECK(st[DIK_PAUSE] == 0x80 && st[DIK_NUMLOCK] == 0);
    inject(119, FALSE, 0);
    memset(st, 0, sizeof st);
    CHECK(IDirectInputDevice8_GetDeviceState(kb8, sizeof st, st) == DI_OK);
    CHECK(st[DIK_PAUSE] == 0 && st[DIK_NUMLOCK] == 0);
    n = 16;
    CHECK(IDirectInputDevice8_GetDeviceData(kb8, sizeof od[0], od, &n, 0) == DI_OK);
    CHECK(n == 2 && od[0].dwOfs == DIK_PAUSE && od[0].dwData == 0x80 && od[1].dwOfs == DIK_PAUSE && od[1].dwData == 0);

    /* 2. Real evdev KEY_NUMLOCK (69) -> DIK_NUMLOCK (0x45), NOT DIK_PAUSE (0xC5) */
    inject(69, TRUE, 0);
    memset(st, 0, sizeof st);
    CHECK(IDirectInputDevice8_GetDeviceState(kb8, sizeof st, st) == DI_OK);
    CHECK(st[DIK_NUMLOCK] == 0x80 && st[DIK_PAUSE] == 0);
    inject(69, FALSE, 0);
    n = 16;
    CHECK(IDirectInputDevice8_GetDeviceData(kb8, sizeof od[0], od, &n, 0) == DI_OK);
    CHECK(n == 2 && od[0].dwOfs == DIK_NUMLOCK && od[0].dwData == 0x80 && od[1].dwOfs == DIK_NUMLOCK && od[1].dwData == 0);

    /* 3. keybd_event(VK_PAUSE, 0x45, ...) -> DI8 gets DIK_PAUSE (0xC5) */
    keybd_event(VK_PAUSE, 0x45, 0, 0);
    memset(st, 0, sizeof st);
    CHECK(IDirectInputDevice8_GetDeviceState(kb8, sizeof st, st) == DI_OK);
    CHECK(st[DIK_PAUSE] == 0x80 && st[DIK_NUMLOCK] == 0);
    keybd_event(VK_PAUSE, 0x45, KEYEVENTF_KEYUP, 0);
    n = 16;
    CHECK(IDirectInputDevice8_GetDeviceData(kb8, sizeof od[0], od, &n, 0) == DI_OK);
    CHECK(n == 2 && od[0].dwOfs == DIK_PAUSE && od[0].dwData == 0x80 && od[1].dwOfs == DIK_PAUSE && od[1].dwData == 0);

    /* 4. keybd_event(VK_PAUSE, 0, ...) -> DI7 fallback vk_dik gets DIK_PAUSE (0xC5) */
    n = 16;
    IDirectInputDevice_GetDeviceData(kb7, sizeof od[0], od, &n, 0);
    keybd_event(VK_PAUSE, 0, 0, 0);
    keybd_event(VK_PAUSE, 0, KEYEVENTF_KEYUP, 0);
    n = 16;
    CHECK(IDirectInputDevice_GetDeviceData(kb7, sizeof od[0], od, &n, 0) == DI_OK);
    CHECK(n == 2 && od[0].dwOfs == DIK_PAUSE && od[0].dwData == 0x80 && od[1].dwOfs == DIK_PAUSE && od[1].dwData == 0);

    /* 5. keybd_event(VK_NUMLOCK, 0x45, ...) -> DI8 gets DIK_NUMLOCK (0x45) */
    n = 16;
    IDirectInputDevice8_GetDeviceData(kb8, sizeof od[0], od, &n, 0);
    keybd_event(VK_NUMLOCK, 0x45, 0, 0);
    memset(st, 0, sizeof st);
    CHECK(IDirectInputDevice8_GetDeviceState(kb8, sizeof st, st) == DI_OK);
    CHECK(st[DIK_NUMLOCK] == 0x80 && st[DIK_PAUSE] == 0);
    keybd_event(VK_NUMLOCK, 0x45, KEYEVENTF_KEYUP, 0);

    IDirectInputDevice_Unacquire(kb7);
    IDirectInputDevice_Release(kb7);
    IDirectInput_Release(di7);
    IDirectInputDevice8_Unacquire(kb8);
    IDirectInputDevice8_Release(kb8);
    IDirectInput8_Release(di8);
    DestroyWindow(hw);
}

/* ---------- MULTI-8 ---------- */
static volatile LONG m8_raw_moves;
static volatile LONG m8_dx_sum;
static LRESULT CALLBACK m8_raw_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_INPUT) {
        RAWINPUT ri;
        UINT sz = sizeof ri;
        if (GetRawInputData((HRAWINPUT)l, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) != (UINT)-1 &&
            ri.header.dwType == RIM_TYPEMOUSE) {
            InterlockedIncrement(&m8_raw_moves);
            InterlockedExchangeAdd(&m8_dx_sum, ri.data.mouse.lLastX);
        }
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static int child_multi8_idle(const char *tag)
{
    char n_rdy[64], n_done[64];
    snprintf(n_rdy, sizeof n_rdy, "Local\\M8IdleRdy_%s", tag);
    snprintf(n_done, sizeof n_done, "Local\\M8IdleDone_%s", tag);
    HANDLE rdy = OpenEventA(EVENT_MODIFY_STATE, FALSE, n_rdy);
    HANDLE done = OpenEventA(SYNCHRONIZE, FALSE, n_done);
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = DefWindowProcW; wc.lpszClassName = L"M8Idle";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"M8Idle", L"idle", WS_POPUP | WS_VISIBLE, 500, 500, 80, 80, NULL, NULL, NULL, NULL);
    if (rdy) SetEvent(rdy);
    pump_until(done, 5000);
    xmtest_t xt = get_xmtest();
    int conns = xt ? (int)xt(7, NULL, NULL, 0, NULL, 0, 0, 0) : -1;
    if (hw) DestroyWindow(hw);
    if (rdy) CloseHandle(rdy);
    if (done) CloseHandle(done);
    return conns >= 0 ? conns : 99;
}

static int child_multi8_raw(const char *tag)
{
    char n_rdy[64], n_done[64];
    snprintf(n_rdy, sizeof n_rdy, "Local\\M8RawRdy_%s", tag);
    snprintf(n_done, sizeof n_done, "Local\\M8RawDone_%s", tag);
    HANDLE rdy = OpenEventA(EVENT_MODIFY_STATE, FALSE, n_rdy);
    HANDLE done = OpenEventA(SYNCHRONIZE, FALSE, n_done);
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = m8_raw_proc; wc.lpszClassName = L"M8Raw";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"M8Raw", L"raw", WS_POPUP, 500, 500, 80, 80, NULL, NULL, NULL, NULL);
    RAWINPUTDEVICE rid = { 1, 2, RIDEV_INPUTSINK, hw };
    if (!RegisterRawInputDevices(&rid, 1, sizeof rid)) return 101;
    if (rdy) SetEvent(rdy);
    xmtest_t xt = get_xmtest();
    int max_conns = 0;
    DWORD start = GetTickCount();
    while (GetTickCount() - start < 3000) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if (xt) {
            int c = (int)xt(7, NULL, NULL, 0, NULL, 0, 0, 0);
            if (c > max_conns) max_conns = c;
        }
        if (m8_raw_moves >= 50 && (!done || WaitForSingleObject(done, 0) == WAIT_OBJECT_0)) break;
        if (done) MsgWaitForMultipleObjects(1, &done, FALSE, 10, QS_ALLINPUT);
        else Sleep(5);
    }
    RAWINPUTDEVICE rem = { 1, 2, RIDEV_REMOVE, NULL };
    RegisterRawInputDevices(&rem, 1, sizeof rem);
    DestroyWindow(hw);
    if (rdy) CloseHandle(rdy);
    if (done) CloseHandle(done);
    /* Return encoded: 0 if OK (50 moves, sum == 100, max_conns <= 1), else error code */
    if (m8_raw_moves != 50) return 10 + (int)(m8_raw_moves & 0x3F);
    if (m8_dx_sum != 100) return 80;
    if (max_conns > 1) return 90 + max_conns;
    return 0;
}

static void test_multi8(void)
{
    xmtest_t xt = get_xmtest();
    CHECK(xt != NULL);
    char tag[32];
    snprintf(tag, sizeof tag, "%lu", (unsigned long)GetCurrentProcessId());
    char n_rdy[64], n_done[64], arg[96];
    snprintf(n_rdy, sizeof n_rdy, "Local\\M8IdleRdy_%s", tag);
    snprintf(n_done, sizeof n_done, "Local\\M8IdleDone_%s", tag);
    HANDLE rdy = CreateEventA(NULL, TRUE, FALSE, n_rdy);
    HANDLE done = CreateEventA(NULL, TRUE, FALSE, n_done);

    PROCESS_INFORMATION piA;
    snprintf(arg, sizeof arg, "child_m8_idle %s", tag);
    CHECK(spawn_self(arg, &piA) != NULL);
    CHECK(WaitForSingleObject(rdy, 3000) == WAIT_OBJECT_0);

    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = DefWindowProcW; wc.lpszClassName = L"M8Parent";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"M8Parent", L"p", WS_POPUP | WS_VISIBLE, 10, 10, 200, 200, NULL, NULL, NULL, NULL);
    SetForegroundWindow(hw);
    pump_until(NULL, 20);

    /* Part 1: SIGSTOP the unrelated window-owning peer (no raw mouse registered).
     * Before MULTI-8: each mouse move tries to connect and blocks 200 ms waiting for reply.
     * After MULTI-8: 1 atomic load sees 0 raw-mouse peers -> 20 moves finish in < 50 ms with 0 conns. */
    DWORD cpid_lin = (DWORD)linux_id(piA.dwProcessId);
    BOOL stopped = xt && xt(12, NULL, NULL, 0, NULL, 0, cpid_lin, 19 /* SIGSTOP */);
    CHECK(stopped);
    DWORD t0 = GetTickCount();
    for (int i = 0; i < 20; i++) {
        INPUT in = { 0 };
        in.type = INPUT_MOUSE;
        in.mi.dx = (i & 1) ? 1 : -1;
        in.mi.dy = 0;
        in.mi.dwFlags = MOUSEEVENTF_MOVE;
        SendInput(1, &in, sizeof in);
    }
    DWORD dt = GetTickCount() - t0;
    if (stopped) xt(12, NULL, NULL, 0, NULL, 0, cpid_lin, 18 /* SIGCONT */);
    SetEvent(done);
    CHECK(WaitForSingleObject(piA.hProcess, 3000) == WAIT_OBJECT_0);
    DWORD ecA = 99;
    GetExitCodeProcess(piA.hProcess, &ecA);
    CloseHandle(piA.hThread);
    CloseHandle(piA.hProcess);
    CloseHandle(rdy);
    CloseHandle(done);
    if (dt >= 100) printf("MULTI-8 stopped-peer 20 moves took %lu ms (want < 100 ms)\n", (unsigned long)dt);
    CHECK(dt < 100);
    CHECK(ecA == 0);

    /* Part 2: Spawn a peer WITH RIDEV_INPUTSINK raw mouse; send 50 moves -> all 50 arrive
     * over a single kept persistent connection (max_conns <= 1). */
    snprintf(n_rdy, sizeof n_rdy, "Local\\M8RawRdy_%s", tag);
    snprintf(n_done, sizeof n_done, "Local\\M8RawDone_%s", tag);
    rdy = CreateEventA(NULL, TRUE, FALSE, n_rdy);
    done = CreateEventA(NULL, TRUE, FALSE, n_done);
    PROCESS_INFORMATION piB;
    snprintf(arg, sizeof arg, "child_m8_raw %s", tag);
    CHECK(spawn_self(arg, &piB) != NULL);
    CHECK(WaitForSingleObject(rdy, 3000) == WAIT_OBJECT_0);
    SetForegroundWindow(hw);
    pump_until(NULL, 10);

    for (int i = 0; i < 50; i++) {
        INPUT in = { 0 };
        in.type = INPUT_MOUSE;
        in.mi.dx = 2;
        in.mi.dy = 0;
        in.mi.dwFlags = MOUSEEVENTF_MOVE;
        SendInput(1, &in, sizeof in);
    }
    SetEvent(done);
    CHECK(WaitForSingleObject(piB.hProcess, 3000) == WAIT_OBJECT_0);
    DWORD ecB = 99;
    GetExitCodeProcess(piB.hProcess, &ecB);
    CloseHandle(piB.hThread);
    CloseHandle(piB.hProcess);
    CloseHandle(rdy);
    CloseHandle(done);
    if (ecB != 0) printf("MULTI-8 raw child exit=%lu\n", (unsigned long)ecB);
    CHECK(ecB == 0);

    /* Part 3 (review #327 #2): SIGSTOP a raw-mouse WATCHING peer on cold connect.
     * Must NOT stall 5000 ms in hbroker; 10 moves must complete in < 100 ms. */
    snprintf(n_rdy, sizeof n_rdy, "Local\\M8RawRdy_%s", tag);
    snprintf(n_done, sizeof n_done, "Local\\M8RawDone_%s", tag);
    rdy = CreateEventA(NULL, TRUE, FALSE, n_rdy);
    done = CreateEventA(NULL, TRUE, FALSE, n_done);
    PROCESS_INFORMATION piC;
    snprintf(arg, sizeof arg, "child_m8_raw %s", tag);
    CHECK(spawn_self(arg, &piC) != NULL);
    CHECK(WaitForSingleObject(rdy, 3000) == WAIT_OBJECT_0);
    SetForegroundWindow(hw);
    pump_until(NULL, 10);
    DWORD cpidC_lin = (DWORD)linux_id(piC.dwProcessId);
    BOOL stoppedC = xt && xt(12, NULL, NULL, 0, NULL, 0, cpidC_lin, 19 /* SIGSTOP */);
    CHECK(stoppedC);
    t0 = GetTickCount();
    for (int i = 0; i < 10; i++) {
        INPUT in = { 0 };
        in.type = INPUT_MOUSE;
        in.mi.dx = 1;
        in.mi.dy = 0;
        in.mi.dwFlags = MOUSEEVENTF_MOVE;
        SendInput(1, &in, sizeof in);
    }
    dt = GetTickCount() - t0;
    if (stoppedC) xt(12, NULL, NULL, 0, NULL, 0, cpidC_lin, 18 /* SIGCONT */);
    TerminateProcess(piC.hProcess, 0);
    WaitForSingleObject(piC.hProcess, 3000);
    CloseHandle(piC.hThread);
    CloseHandle(piC.hProcess);
    CloseHandle(rdy);
    CloseHandle(done);
    if (dt >= 100) printf("MULTI-8 stopped watching-peer 10 moves took %lu ms (want < 100 ms)\n", (unsigned long)dt);
    CHECK(dt < 100);
    DestroyWindow(hw);
}

/* ---------- STS-1 ---------- */
static volatile LONG s1_llk_f14, s1_llk_b, s1_llk_b_extra, s1_llk_f15, s1_llk_inj;
static volatile LONG s1_llm_down, s1_llm_up, s1_llm_extra, s1_llm_inj;
static volatile LONG s1_hotkey_hits, s1_raw_kbd_f14, s1_raw_kbd_b, s1_raw_mouse_btn;
static LRESULT CALLBACK s1_kbd_ll(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION) {
        const KBDLLHOOKSTRUCT *k = (const KBDLLHOOKSTRUCT *)lp;
        if (wp == WM_KEYDOWN || wp == WM_SYSKEYDOWN) {
            if (k->flags & LLKHF_INJECTED) InterlockedIncrement(&s1_llk_inj);
            if (k->vkCode == VK_F14) InterlockedIncrement(&s1_llk_f14);
            if (k->vkCode == 'B') {
                InterlockedIncrement(&s1_llk_b);
                if (k->dwExtraInfo == 0x5678) InterlockedIncrement(&s1_llk_b_extra);
            }
            if (k->vkCode == VK_F15) {
                InterlockedIncrement(&s1_llk_f15);
                return 1; /* eat VK_F15 across processes! */
            }
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK s1_mouse_ll(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION) {
        const MSLLHOOKSTRUCT *m = (const MSLLHOOKSTRUCT *)lp;
        if (wp == WM_LBUTTONDOWN) {
            InterlockedIncrement(&s1_llm_down);
            if (m->flags & LLMHF_INJECTED) InterlockedIncrement(&s1_llm_inj);
            if (m->dwExtraInfo == 0x9ABC) InterlockedIncrement(&s1_llm_extra);
        } else if (wp == WM_LBUTTONUP) {
            InterlockedIncrement(&s1_llm_up);
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK s1_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_HOTKEY) {
        if (w == 42 && LOWORD(l) == MOD_CONTROL && HIWORD(l) == VK_F9)
            InterlockedIncrement(&s1_hotkey_hits);
        return 0;
    }
    if (m == WM_INPUT) {
        RAWINPUT ri;
        UINT sz = sizeof ri;
        if (GetRawInputData((HRAWINPUT)l, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) != (UINT)-1) {
            if (ri.header.dwType == RIM_TYPEKEYBOARD && !(ri.data.keyboard.Flags & RI_KEY_BREAK)) {
                if (ri.data.keyboard.VKey == VK_F14) InterlockedIncrement(&s1_raw_kbd_f14);
                if (ri.data.keyboard.VKey == 'B') InterlockedIncrement(&s1_raw_kbd_b);
            } else if (ri.header.dwType == RIM_TYPEMOUSE) {
                if (ri.data.mouse.usButtonFlags & RI_MOUSE_LEFT_BUTTON_DOWN)
                    InterlockedIncrement(&s1_raw_mouse_btn);
            }
        }
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static volatile LONG s1_child_got_f15;
static LRESULT CALLBACK s1_child_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_KEYDOWN && w == VK_F15) InterlockedIncrement(&s1_child_got_f15);
    return DefWindowProcW(h, m, w, l);
}

static int child_sts1(const char *tag)
{
    char n[64];
    snprintf(n, sizeof n, "Local\\S1Rdy_%s", tag); HANDLE ev_rdy = OpenEventA(EVENT_MODIFY_STATE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1S1_%s", tag);  HANDLE ev_s1  = OpenEventA(EVENT_MODIFY_STATE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1A1_%s", tag);  HANDLE ev_a1  = OpenEventA(SYNCHRONIZE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1S2_%s", tag);  HANDLE ev_s2  = OpenEventA(EVENT_MODIFY_STATE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1A2_%s", tag);  HANDLE ev_a2  = OpenEventA(SYNCHRONIZE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1S3_%s", tag);  HANDLE ev_s3  = OpenEventA(EVENT_MODIFY_STATE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1A3_%s", tag);  HANDLE ev_a3  = OpenEventA(SYNCHRONIZE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1Done_%s", tag);HANDLE ev_dn  = OpenEventA(EVENT_MODIFY_STATE, FALSE, n);

    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = s1_child_proc; wc.lpszClassName = L"S1Child";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"S1Child", L"c", WS_POPUP | WS_VISIBLE, 350, 10, 200, 200, NULL, NULL, NULL, NULL);
    SetForegroundWindow(hw);
    SetFocus(hw);
    pump_until(NULL, 10);
    if (ev_rdy) SetEvent(ev_rdy);

    /* Hold VK_F14 down for parent GetAsyncKeyState check */
    keybd_event(VK_F14, 0, 0, 0x1234);
    if (ev_s1) SetEvent(ev_s1);
    if (ev_a1) WaitForSingleObject(ev_a1, 3000);
    keybd_event(VK_F14, 0, KEYEVENTF_KEYUP, 0x1234);
    if (ev_s2) SetEvent(ev_s2);
    if (ev_a2) WaitForSingleObject(ev_a2, 3000);

    /* Send 'B', Ctrl+F9, and F15 (eaten by parent WH_KEYBOARD_LL) */
    keybd_event('B', 0x30, 0, 0x5678);
    keybd_event('B', 0x30, KEYEVENTF_KEYUP, 0x5678);
    keybd_event(VK_LCONTROL, 0x1D, 0, 0);
    keybd_event(VK_F9, 0x43, 0, 0);
    keybd_event(VK_F9, 0x43, KEYEVENTF_KEYUP, 0);
    keybd_event(VK_LCONTROL, 0x1D, KEYEVENTF_KEYUP, 0);
    keybd_event(VK_F15, 0, 0, 0);
    keybd_event(VK_F15, 0, KEYEVENTF_KEYUP, 0);

    /* Hold left mouse button down inside child window for parent GetAsyncKeyState + WH_MOUSE_LL + WM_INPUT */
    SetCursorPos(400, 60);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0x9ABC);
    if (ev_s3) SetEvent(ev_s3);
    if (ev_a3) WaitForSingleObject(ev_a3, 3000);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0x9ABC);
    pump_until(NULL, 30);

    if (ev_dn) SetEvent(ev_dn);
    DestroyWindow(hw);
    return s1_child_got_f15 ? 42 : 0;
}

static int child_sts1_fresh(void)
{
    /* Review #327 #5a: newly started process must NOT see phantom 0x0001 for already-consumed F14 */
    SHORT st = GetAsyncKeyState(VK_F14);
    return st == 0 ? 0 : (int)(USHORT)st;
}

static int child_sts1_hold_f16(const char *tag)
{
    char n[64];
    snprintf(n, sizeof n, "Local\\S1F16_%s", tag);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, n);
    keybd_event(VK_F16, 0, 0, 0);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    Sleep(10000);
    return 0;
}

static void test_sts1(void)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = s1_parent_proc; wc.lpszClassName = L"S1Parent";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"S1Parent", L"p", WS_POPUP, 10, 10, 120, 120, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL);
    HHOOK hk = SetWindowsHookExW(WH_KEYBOARD_LL, s1_kbd_ll, GetModuleHandleW(NULL), 0);
    HHOOK hm = SetWindowsHookExW(WH_MOUSE_LL, s1_mouse_ll, GetModuleHandleW(NULL), 0);
    CHECK(hk != NULL && hm != NULL);
    CHECK(RegisterHotKey(hw, 42, MOD_CONTROL, VK_F9));
    RAWINPUTDEVICE rids[2] = {
        { 1, 6, RIDEV_INPUTSINK, hw },
        { 1, 2, RIDEV_INPUTSINK, hw },
    };
    CHECK(RegisterRawInputDevices(rids, 2, sizeof rids[0]));

    char tag[32], n[64], arg[96];
    snprintf(tag, sizeof tag, "%lu", (unsigned long)GetCurrentProcessId());
    snprintf(n, sizeof n, "Local\\S1Rdy_%s", tag); HANDLE ev_rdy = CreateEventA(NULL, TRUE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1S1_%s", tag);  HANDLE ev_s1  = CreateEventA(NULL, TRUE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1A1_%s", tag);  HANDLE ev_a1  = CreateEventA(NULL, TRUE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1S2_%s", tag);  HANDLE ev_s2  = CreateEventA(NULL, TRUE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1A2_%s", tag);  HANDLE ev_a2  = CreateEventA(NULL, TRUE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1S3_%s", tag);  HANDLE ev_s3  = CreateEventA(NULL, TRUE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1A3_%s", tag);  HANDLE ev_a3  = CreateEventA(NULL, TRUE, FALSE, n);
    snprintf(n, sizeof n, "Local\\S1Done_%s", tag);HANDLE ev_dn  = CreateEventA(NULL, TRUE, FALSE, n);

    PROCESS_INFORMATION pi;
    snprintf(arg, sizeof arg, "child_sts1 %s", tag);
    CHECK(spawn_self(arg, &pi) != NULL);
    pump_until(ev_rdy, 3000);
    CHECK(WaitForSingleObject(ev_rdy, 0) == WAIT_OBJECT_0);

    /* Pump while child sends F14 down (child waits for our WH_KEYBOARD_LL reply!) */
    pump_until(ev_s1, 3000);
    CHECK(WaitForSingleObject(ev_s1, 0) == WAIT_OBJECT_0);
    SHORT f14_a = GetAsyncKeyState(VK_F14);
    SHORT f14_b = GetAsyncKeyState(VK_F14);
    CHECK((USHORT)f14_a == 0x8001u);
    CHECK((USHORT)f14_b == 0x8000u);
    SetEvent(ev_a1);

    pump_until(ev_s2, 3000);
    CHECK(WaitForSingleObject(ev_s2, 0) == WAIT_OBJECT_0);
    CHECK(GetAsyncKeyState(VK_F14) == 0);
    SetEvent(ev_a2);

    pump_until(ev_s3, 3000);
    CHECK(WaitForSingleObject(ev_s3, 0) == WAIT_OBJECT_0);
    SHORT lbtn = GetAsyncKeyState(VK_LBUTTON);
    CHECK((lbtn & 0x8000) != 0);
    SetEvent(ev_a3);

    pump_until(ev_dn, 3000);
    CHECK(WaitForSingleObject(pi.hProcess, 3000) == WAIT_OBJECT_0);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0); /* child must NOT have seen VK_F15 (eaten by our WH_KEYBOARD_LL) */

    CHECK(GetAsyncKeyState(VK_LBUTTON) == 0);
    CHECK(s1_llk_f14 >= 1 && s1_llk_b >= 1 && s1_llk_b_extra >= 1 && s1_llk_f15 >= 1 && s1_llk_inj >= 3);
    CHECK(s1_llm_down >= 1 && s1_llm_up >= 1 && s1_llm_extra >= 1 && s1_llm_inj >= 1);
    CHECK(s1_hotkey_hits == 1);
    CHECK(s1_raw_kbd_f14 >= 1 && s1_raw_kbd_b >= 1);
    CHECK(s1_raw_mouse_btn >= 1);

    /* Review #327 #5a: newly spawned process must NOT see phantom 0x0001 tap bit for consumed F14 */
    {
        PROCESS_INFORMATION piF;
        CHECK(spawn_self("child_sts1_fresh", &piF) != NULL);
        CHECK(WaitForSingleObject(piF.hProcess, 3000) == WAIT_OBJECT_0);
        DWORD ecF = 99;
        GetExitCodeProcess(piF.hProcess, &ecF);
        if (ecF != 0) printf("STS-1 fresh child saw phantom F14 state=0x%04lx\n", (unsigned long)ecF);
        CHECK(ecF == 0);
        CloseHandle(piF.hThread); CloseHandle(piF.hProcess);
    }

    /* Review #327 #5b: hard-killed child (unreaped zombie) holding VK_F16 must not leave key stuck down */
    {
        snprintf(n, sizeof n, "Local\\S1F16_%s", tag);
        HANDLE ev_f16 = CreateEventA(NULL, TRUE, FALSE, n);
        PROCESS_INFORMATION piZ;
        snprintf(arg, sizeof arg, "child_sts1_f16 %s", tag);
        CHECK(spawn_self(arg, &piZ) != NULL);
        pump_until(ev_f16, 3000);
        CHECK((GetAsyncKeyState(VK_F16) & 0x8000) != 0);
        TerminateProcess(piZ.hProcess, 9);
        /* Poll up to 200ms BEFORE reaping/closing handle so zombie detection is exercised */
        DWORD t0 = GetTickCount();
        SHORT st = (SHORT)0x8000;
        while (GetTickCount() - t0 < 250) {
            st = GetAsyncKeyState(VK_F16);
            if (!(st & 0x8000)) break;
            Sleep(15);
        }
        if (st & 0x8000) printf("STS-1 VK_F16 stuck down after TerminateProcess: 0x%04x\n", (unsigned)(USHORT)st);
        CHECK(!(st & 0x8000));
        WaitForSingleObject(piZ.hProcess, 3000);
        CloseHandle(piZ.hThread); CloseHandle(piZ.hProcess);
        CloseHandle(ev_f16);
    }

    UnhookWindowsHookEx(hk);
    UnhookWindowsHookEx(hm);
    UnregisterHotKey(hw, 42);
    RAWINPUTDEVICE rem[2] = { { 1, 6, RIDEV_REMOVE, NULL }, { 1, 2, RIDEV_REMOVE, NULL } };
    RegisterRawInputDevices(rem, 2, sizeof rem[0]);
    DestroyWindow(hw);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CloseHandle(ev_rdy); CloseHandle(ev_s1); CloseHandle(ev_a1); CloseHandle(ev_s2);
    CloseHandle(ev_a2); CloseHandle(ev_s3); CloseHandle(ev_a3); CloseHandle(ev_dn);
}

/* ---------- STS-2 ---------- */
static volatile LONG s2_kd_b, s2_ch_b, s2_ku_b, s2_kd_f9_ctrl, s2_lbtn_dn, s2_lbtn_up, s2_wheel_delta;
static volatile LONG s2_lbtn_x, s2_lbtn_y;
static volatile LONG s2_llk_b_cnt, s2_llk_b_extra, s2_llm_dn_cnt, s2_llm_dn_extra;

static LRESULT CALLBACK s2_kbd_ll(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION && wp == WM_KEYDOWN) {
        const KBDLLHOOKSTRUCT *k = (const KBDLLHOOKSTRUCT *)lp;
        if (k->vkCode == 'B') {
            InterlockedIncrement(&s2_llk_b_cnt);
            if ((k->flags & LLKHF_INJECTED) && k->dwExtraInfo == 0xBEEF)
                InterlockedIncrement(&s2_llk_b_extra);
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK s2_mouse_ll(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION && wp == WM_LBUTTONDOWN) {
        const MSLLHOOKSTRUCT *m = (const MSLLHOOKSTRUCT *)lp;
        InterlockedIncrement(&s2_llm_dn_cnt);
        if ((m->flags & LLMHF_INJECTED) && m->dwExtraInfo == 0xCAFE)
            InterlockedIncrement(&s2_llm_dn_extra);
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK s2_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_KEYDOWN:
        if (w == 'B') InterlockedIncrement(&s2_kd_b);
        if (w == VK_F9 && (GetKeyState(VK_CONTROL) & 0x8000)) InterlockedIncrement(&s2_kd_f9_ctrl);
        break;
    case WM_CHAR:
        if (w == 'b') InterlockedIncrement(&s2_ch_b);
        break;
    case WM_KEYUP:
        if (w == 'B') InterlockedIncrement(&s2_ku_b);
        break;
    case WM_LBUTTONDOWN:
        InterlockedIncrement(&s2_lbtn_dn);
        s2_lbtn_x = (short)LOWORD(l);
        s2_lbtn_y = (short)HIWORD(l);
        break;
    case WM_LBUTTONUP:
        InterlockedIncrement(&s2_lbtn_up);
        break;
    case WM_MOUSEWHEEL:
        InterlockedExchangeAdd(&s2_wheel_delta, (short)HIWORD(w));
        break;
    }
    return DefWindowProcW(h, m, w, l);
}

static int child_sts2(const char *tag)
{
    char n[64];
    snprintf(n, sizeof n, "Local\\S2Done_%s", tag);
    HANDLE ev_dn = OpenEventA(EVENT_MODIFY_STATE, FALSE, n);

    /* Headless helper: NO window created! Sends keys, Ctrl+F9, click at (60,60), and wheel */
    keybd_event('B', 0x30, 0, 0xBEEF);
    keybd_event('B', 0x30, KEYEVENTF_KEYUP, 0xBEEF);

    INPUT ki[4] = { { 0 }, { 0 }, { 0 }, { 0 } };
    ki[0].type = INPUT_KEYBOARD; ki[0].ki.wVk = VK_LCONTROL; ki[0].ki.wScan = 0x1D;
    ki[1].type = INPUT_KEYBOARD; ki[1].ki.wVk = VK_F9; ki[1].ki.wScan = 0x43;
    ki[2].type = INPUT_KEYBOARD; ki[2].ki.wVk = VK_F9; ki[2].ki.wScan = 0x43; ki[2].ki.dwFlags = KEYEVENTF_KEYUP;
    ki[3].type = INPUT_KEYBOARD; ki[3].ki.wVk = VK_LCONTROL; ki[3].ki.wScan = 0x1D; ki[3].ki.dwFlags = KEYEVENTF_KEYUP;
    if (SendInput(4, ki, sizeof ki[0]) != 4) return 11;

    SetCursorPos(60, 60);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0xCAFE);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0xCAFE);
    mouse_event(MOUSEEVENTF_WHEEL, 0, 0, 120, 0);

    if (ev_dn) SetEvent(ev_dn);
    if (ev_dn) CloseHandle(ev_dn);
    return 0;
}

/* Review #327 #3 & #4 helpers for sts2 */
static volatile LONG s2_bg_lbtn_dn;
static LRESULT CALLBACK s2_bg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_LBUTTONDOWN) InterlockedIncrement(&s2_bg_lbtn_dn);
    return DefWindowProcW(h, m, w, l);
}

static int child_sts2_bgwin(const char *tag)
{
    char n_rdy[64], n_done[64];
    snprintf(n_rdy, sizeof n_rdy, "Local\\S2BgRdy_%s", tag);
    snprintf(n_done, sizeof n_done, "Local\\S2BgDone_%s", tag);
    HANDLE rdy = OpenEventA(EVENT_MODIFY_STATE, FALSE, n_rdy);
    HANDLE done = OpenEventA(SYNCHRONIZE, FALSE, n_done);
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = s2_bg_proc; wc.lpszClassName = L"S2BgWnd";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"S2BgWnd", L"bg", WS_POPUP | WS_VISIBLE, 500, 10, 200, 200, NULL, NULL, NULL, NULL);
    if (rdy) SetEvent(rdy);
    pump_until(done, 4000);
    DestroyWindow(hw);
    if (rdy) CloseHandle(rdy);
    if (done) CloseHandle(done);
    return (int)s2_bg_lbtn_dn;
}

static volatile LONG s2_sender_ll_z, s2_sender_ll_z_extra, s2_sender_topmost_dn;
static LRESULT CALLBACK s2_sender_kbd_ll(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION && wp == WM_KEYDOWN) {
        const KBDLLHOOKSTRUCT *k = (const KBDLLHOOKSTRUCT *)lp;
        if (k->vkCode == 'Z') {
            InterlockedIncrement(&s2_sender_ll_z);
            if ((k->flags & LLKHF_INJECTED) && k->dwExtraInfo == 0x4321)
                InterlockedIncrement(&s2_sender_ll_z_extra);
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK s2_topmost_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_LBUTTONDOWN) InterlockedIncrement(&s2_sender_topmost_dn);
    return DefWindowProcW(h, m, w, l);
}

static int child_sts2_reentrant(const char *tag)
{
    char n_rdy[64], n_go[64], n_done[64];
    snprintf(n_rdy, sizeof n_rdy, "Local\\S2ReRdy_%s", tag);
    snprintf(n_go, sizeof n_go, "Local\\S2ReGo_%s", tag);
    snprintf(n_done, sizeof n_done, "Local\\S2ReDone_%s", tag);
    HANDLE ev_rdy = OpenEventA(EVENT_MODIFY_STATE, FALSE, n_rdy);
    HANDLE ev_go = OpenEventA(SYNCHRONIZE, FALSE, n_go);
    HANDLE ev_dn = OpenEventA(EVENT_MODIFY_STATE, FALSE, n_done);

    /* Create WS_EX_TOPMOST window overlapping Parent's (10,10)-(310,210), then let Parent take foreground */
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = s2_topmost_proc; wc.lpszClassName = L"S2Topmost";
    RegisterClassW(&wc);
    HWND tw = CreateWindowExW(WS_EX_TOPMOST, L"S2Topmost", L"top", WS_POPUP | WS_VISIBLE, 10, 10, 150, 150, NULL, NULL, NULL, NULL);
    HHOOK hk = SetWindowsHookExW(WH_KEYBOARD_LL, s2_sender_kbd_ll, GetModuleHandleW(NULL), 0);
    if (ev_rdy) SetEvent(ev_rdy);
    if (ev_go) pump_until(ev_go, 3000);

    /* Review #327 #3: SendInput from UI thread that owns WH_KEYBOARD_LL while Parent is foreground.
     * Must pump mq->sent during wait (no 300 ms deadlock) and fire our own WH_KEYBOARD_LL! */
    DWORD t0 = GetTickCount();
    keybd_event('Z', 0x2C, 0, 0x4321);
    keybd_event('Z', 0x2C, KEYEVENTF_KEYUP, 0x4321);
    DWORD dt = GetTickCount() - t0;

    /* Review #327 #4b: Click at (60, 60) over our own WS_EX_TOPMOST window -> must hit US, not non-topmost Parent */
    SetCursorPos(60, 60);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    pump_until(NULL, 30);

    UnhookWindowsHookEx(hk);
    DestroyWindow(tw);
    if (ev_dn) SetEvent(ev_dn);
    if (ev_rdy) CloseHandle(ev_rdy);
    if (ev_go) CloseHandle(ev_go);
    if (ev_dn) CloseHandle(ev_dn);

    if (dt >= 200) return 21;
    if (s2_sender_ll_z != 1 || s2_sender_ll_z_extra != 1) return 22;
    if (s2_sender_topmost_dn != 1) return 23;
    return 0;
}

static int child_sts2_click_bg(const char *tag)
{
    char n[64];
    snprintf(n, sizeof n, "Local\\S2ClickDone_%s", tag);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, n);
    /* Review #327 #4a: headless process clicks at (550, 60) over 3rd background process C while Parent B is foreground */
    SetCursorPos(550, 60);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    return 0;
}

static void test_sts2(void)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = s2_parent_proc; wc.lpszClassName = L"S2Parent";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"S2Parent", L"p", WS_POPUP | WS_VISIBLE, 10, 10, 300, 200, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL);
    SetForegroundWindow(hw);
    SetFocus(hw);
    HHOOK hk = SetWindowsHookExW(WH_KEYBOARD_LL, s2_kbd_ll, GetModuleHandleW(NULL), 0);
    HHOOK hm = SetWindowsHookExW(WH_MOUSE_LL, s2_mouse_ll, GetModuleHandleW(NULL), 0);
    CHECK(hk != NULL && hm != NULL);
    pump_until(NULL, 20);

    char tag[32], n[64], arg[96];
    snprintf(tag, sizeof tag, "%lu", (unsigned long)GetCurrentProcessId());
    snprintf(n, sizeof n, "Local\\S2Done_%s", tag);
    HANDLE ev_dn = CreateEventA(NULL, TRUE, FALSE, n);

    PROCESS_INFORMATION pi;
    snprintf(arg, sizeof arg, "child_sts2 %s", tag);
    CHECK(spawn_self(arg, &pi) != NULL);

    pump_until(ev_dn, 3000);
    CHECK(WaitForSingleObject(pi.hProcess, 3000) == WAIT_OBJECT_0);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0);
    pump_until(NULL, 50);

    CHECK(s2_kd_b == 1 && s2_ch_b == 1 && s2_ku_b == 1);
    CHECK(s2_kd_f9_ctrl == 1);
    CHECK(s2_lbtn_dn == 1 && s2_lbtn_up == 1);
    CHECK(s2_lbtn_x == 50 && s2_lbtn_y == 50);
    CHECK(s2_wheel_delta == 120);
    /* Verify single injected delivery with preserved dwExtraInfo */
    CHECK(s2_llk_b_cnt == 1 && s2_llk_b_extra == 1);
    CHECK(s2_llm_dn_cnt == 1 && s2_llm_dn_extra == 1);

    /* Review #327 #4a: 3-process click over background process C (500,10,200x200) while Parent B is foreground */
    {
        char n_rdy[64], n_done[64], n_cd[64];
        snprintf(n_rdy, sizeof n_rdy, "Local\\S2BgRdy_%s", tag);
        snprintf(n_done, sizeof n_done, "Local\\S2BgDone_%s", tag);
        snprintf(n_cd, sizeof n_cd, "Local\\S2ClickDone_%s", tag);
        HANDLE ev_br = CreateEventA(NULL, TRUE, FALSE, n_rdy);
        HANDLE ev_bd = CreateEventA(NULL, TRUE, FALSE, n_done);
        HANDLE ev_cd = CreateEventA(NULL, TRUE, FALSE, n_cd);
        PROCESS_INFORMATION piC, piClick;
        snprintf(arg, sizeof arg, "child_sts2_bg %s", tag);
        CHECK(spawn_self(arg, &piC) != NULL);
        pump_until(ev_br, 3000);
        SetForegroundWindow(hw);
        SetFocus(hw);
        pump_until(NULL, 15);
        LONG parent_dn_before = s2_lbtn_dn;
        snprintf(arg, sizeof arg, "child_sts2_click %s", tag);
        CHECK(spawn_self(arg, &piClick) != NULL);
        pump_until(ev_cd, 3000);
        WaitForSingleObject(piClick.hProcess, 3000);
        pump_until(NULL, 30);
        SetEvent(ev_bd);
        CHECK(WaitForSingleObject(piC.hProcess, 3000) == WAIT_OBJECT_0);
        DWORD ecC = 99;
        GetExitCodeProcess(piC.hProcess, &ecC);
        if (ecC != 1) printf("STS-2 3-process click: bg process C got %lu clicks (want 1), parent delta=%ld\n",
                             (unsigned long)ecC, (long)(s2_lbtn_dn - parent_dn_before));
        CHECK(ecC == 1 && s2_lbtn_dn == parent_dn_before);
        CloseHandle(piC.hThread); CloseHandle(piC.hProcess);
        CloseHandle(piClick.hThread); CloseHandle(piClick.hProcess);
        CloseHandle(ev_br); CloseHandle(ev_bd); CloseHandle(ev_cd);
    }

    /* Review #327 #3 & #4b: UI thread with WH_KEYBOARD_LL + WS_EX_TOPMOST sending to foreground Parent */
    {
        char n_rdy[64], n_go[64], n_done[64];
        snprintf(n_rdy, sizeof n_rdy, "Local\\S2ReRdy_%s", tag);
        snprintf(n_go, sizeof n_go, "Local\\S2ReGo_%s", tag);
        snprintf(n_done, sizeof n_done, "Local\\S2ReDone_%s", tag);
        HANDLE ev_rr = CreateEventA(NULL, TRUE, FALSE, n_rdy);
        HANDLE ev_rg = CreateEventA(NULL, TRUE, FALSE, n_go);
        HANDLE ev_rd = CreateEventA(NULL, TRUE, FALSE, n_done);
        PROCESS_INFORMATION piR;
        snprintf(arg, sizeof arg, "child_sts2_re %s", tag);
        CHECK(spawn_self(arg, &piR) != NULL);
        pump_until(ev_rr, 3000);
        SetForegroundWindow(hw);
        SetFocus(hw);
        pump_until(NULL, 15);
        LONG parent_dn_before = s2_lbtn_dn;
        SetEvent(ev_rg);
        pump_until(ev_rd, 3000);
        CHECK(WaitForSingleObject(piR.hProcess, 3000) == WAIT_OBJECT_0);
        DWORD ecR = 99;
        GetExitCodeProcess(piR.hProcess, &ecR);
        if (ecR != 0) printf("STS-2 reentrant/topmost child exit=%lu (21=deadlock, 22=missing LL hook, 23=topmost stolen)\n", (unsigned long)ecR);
        CHECK(ecR == 0 && s2_lbtn_dn == parent_dn_before);
        CloseHandle(piR.hThread); CloseHandle(piR.hProcess);
        CloseHandle(ev_rr); CloseHandle(ev_rg); CloseHandle(ev_rd);
    }

    UnhookWindowsHookEx(hk);
    UnhookWindowsHookEx(hm);
    DestroyWindow(hw);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    CloseHandle(ev_dn);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "child_m8_idle")) return child_multi8_idle(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "child_m8_raw"))  return child_multi8_raw(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "child_sts1"))    return child_sts1(argv[2]);
    if (argc >= 2 && !strcmp(argv[1], "child_sts1_fresh")) return child_sts1_fresh();
    if (argc >= 3 && !strcmp(argv[1], "child_sts1_f16"))   return child_sts1_hold_f16(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "child_sts2"))    return child_sts2(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "child_sts2_bg")) return child_sts2_bgwin(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "child_sts2_click")) return child_sts2_click_bg(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "child_sts2_re")) return child_sts2_reentrant(argv[2]);

    const char *mode = argc >= 2 ? argv[1] : "all";
    if (!strcmp(mode, "spe2")   || !strcmp(mode, "all")) test_spe2();
    if (!strcmp(mode, "multi8") || !strcmp(mode, "all")) test_multi8();
    if (!strcmp(mode, "sts1")   || !strcmp(mode, "all")) test_sts1();
    if (!strcmp(mode, "sts2")   || !strcmp(mode, "all")) test_sts2();

    if (fails) {
        printf("TEST_INPUT_XPROC_1440 %s FAILED (%d)\n", mode, fails);
        return 1;
    }
    printf("TEST_INPUT_XPROC_1440 %s OK\n", mode);
    return 0;
}
