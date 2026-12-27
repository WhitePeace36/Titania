/* Deadlock startup input races (Part 1: Findings #2 & #4):
 *  - Finding #2 (src/xinput.cpp): uninitialized EVIOCGABS value == 0 on unsigned [0, 255] / [0, 65535]
 *    stick axes centers instead of reporting -32768/+32767, while triggers rest at 0, genuinely
 *    held-at-startup axes/buttons stay exact, real EV_ABS edge events stay exact, and SYN_DROPPED
 *    resync preserves genuine 0.
 *  - Finding #4 (src/kbdlayout.cpp, src/user32_input.cpp): late wl_keyboard::keymap replaces old
 *    compositor layouts without leaving stale HKLs in thread_hkls, preserves non-compositor
 *    LoadKeyboardLayout layouts on other threads, and posts WM_INPUTLANGCHANGE to the focus window.
 *
 * usage: test_deadlock_axis_hkl_1440.exe DIR   (with fake_deadlock_axis_1440.py DIR, TITANIA_INPUT_DIR=DIR/input,
 *                                               XKB_DEFAULT_LAYOUT=us, TITANIA_TEST_HOOKS=1) */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <xinput.h>
#include <stdio.h>
#include <string.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

#define HKL_US ((HKL)(ULONG_PTR)0x04090409)
#define HKL_DE ((HKL)(ULONG_PTR)0x04070407)
#define HKL_FR ((HKL)(ULONG_PTR)0x040C040C)

static const char *pad_dir;
static DWORD (WINAPI *pXInputGetState)(DWORD, XINPUT_STATE *);
static DWORD (WINAPI *pXInputGetKeystroke)(DWORD, DWORD, XINPUT_KEYSTROKE *);

static void pad_step(int n)
{
    char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s/go%d", pad_dir, n);
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "step %d path %s", n, p);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

static char shown[128];
static const char *pad_state(DWORD user)
{
    XINPUT_STATE s;
    DWORD r = pXInputGetState(user, &s);
    if (r) snprintf(shown, sizeof shown, "error %lu", (unsigned long)r);
    else snprintf(shown, sizeof shown, "%04x %d %d %d,%d %d,%d", s.Gamepad.wButtons,
                  s.Gamepad.bLeftTrigger, s.Gamepad.bRightTrigger,
                  s.Gamepad.sThumbLX, s.Gamepad.sThumbLY, s.Gamepad.sThumbRX, s.Gamepad.sThumbRY);
    return shown;
}

static BOOL pad_becomes(DWORD user, const char *want)
{
    for (int i = 0; i < 150; i++) {
        if (!strcmp(pad_state(user), want)) return TRUE;
        Sleep(10);
    }
    return FALSE;
}

static void test_unsigned_axis_startup(void)
{
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    CHECK(xi != NULL, "LoadLibrary xinput1_4");
    if (!xi) return;
    pXInputGetState = (void *)GetProcAddress(xi, "XInputGetState");
    pXInputGetKeystroke = (void *)GetProcAddress(xi, "XInputGetKeystroke");
    CHECK(pXInputGetState && pXInputGetKeystroke, "xinput procs");
    if (!pXInputGetState || !pXInputGetKeystroke) return;

    for (DWORD u = 0; u < 4; u++)
        CHECK(pad_becomes(u, "error 1167"), "slot %lu initially disconnected: %s", (unsigned long)u, shown);

    /* Step 1: 4 pads open with initial .state files */
    pad_step(1);

    /* Pad 0: DualSense [0,255] all-zero uninit -> centered sticks (128,-128), zero triggers, no spurious keystroke */
    CHECK(pad_becomes(0, "0000 0 0 128,-128 128,-128"), "DualSense uninit centered: got %s", shown);
    XINPUT_KEYSTROKE ks;
    CHECK(pXInputGetKeystroke(0, 0, &ks) == ERROR_EMPTY, "no spurious startup keystroke on pad 0");

    /* WinMM joyGetPosEx sees centered absval[] on pad 0 (not 0) */
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL };
    CHECK(joyGetPosEx(0, &ji) == JOYERR_NOERROR && ji.dwXpos > 16000 && ji.dwXpos < 49000 && ji.dwYpos > 16000 && ji.dwYpos < 49000,
          "joyGetPosEx(0) centered: x=%lu y=%lu", (unsigned long)ji.dwXpos, (unsigned long)ji.dwYpos);

    /* Pad 1: Android/BT [0,65535] right_z sticks + GAS/BRAKE triggers, all-zero uninit -> exact 0,0 */
    CHECK(pad_becomes(1, "0000 0 0 0,0 0,0"), "BT [0,65535] uninit centered: got %s", shown);
    CHECK(pXInputGetKeystroke(1, 0, &ks) == ERROR_EMPTY, "no spurious startup keystroke on pad 1");

    /* Pad 2: genuinely held full-left (ABS_X=0, ABS_Y=128) -> preserved -32768 */
    CHECK(pad_becomes(2, "0000 0 0 -32768,-128 128,-128"), "held-left at startup preserved: got %s", shown);

    /* Pad 3: BTN_SOUTH held + all axes 0 -> preserved button + -32768 */
    CHECK(pad_becomes(3, "1000 0 0 -32768,32767 -32768,32767"), "held-button at startup preserved: got %s", shown);

    /* Step 2: real EV_ABS full-deflection + triggers work accurately after uninit startup */
    pad_step(2);
    CHECK(pad_becomes(0, "0000 255 128 -32768,-32767 32767,32767"), "DualSense real edge events: got %s", shown);
    CHECK(pad_becomes(1, "0000 255 255 32767,32767 32767,32767"), "BT real edge events: got %s", shown);

    /* Step 3: recenter pad 0 */
    pad_step(3);
    CHECK(pad_becomes(0, "0000 0 0 128,-128 128,-128"), "DualSense recentered: got %s", shown);

    /* Step 4: SYN_DROPPED with all-zero .state MUST preserve real 0 (initial == false) */
    pad_step(4);
    CHECK(pad_becomes(0, "0000 0 0 -32768,32767 -32768,32767"), "SYN_DROPPED preserves real 0: got %s", shown);

    pad_step(0);
}

static int lang_changes;
static HKL last_lang_hkl;

static LRESULT CALLBACK kbd_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_INPUTLANGCHANGE) {
        lang_changes++;
        last_lang_hkl = (HKL)l;
    }
    return DefWindowProcW(h, m, w, l);
}

static void pump_msgs(void)
{
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

struct worker_ctx {
    HANDLE ready_ev;
    HANDLE check_ev;
    HANDLE done_ev;
    HKL loaded;
    HKL after_hkl;
    UINT after_vk_q;
    int after_tu;
    WCHAR after_ch;
};

static DWORD WINAPI french_worker(LPVOID arg)
{
    struct worker_ctx *c = (struct worker_ctx *)arg;
    c->loaded = LoadKeyboardLayoutW(L"0000040C", KLF_ACTIVATE);
    SetEvent(c->ready_ev);
    WaitForSingleObject(c->check_ev, 5000);
    c->after_hkl = GetKeyboardLayout(0);
    c->after_vk_q = MapVirtualKeyExW(0x10, MAPVK_VSC_TO_VK, c->after_hkl);
    BYTE st[256] = { 0 };
    WCHAR buf[4] = { 0 };
    c->after_tu = ToUnicodeEx('A', 0x10, st, buf, 4, 0, c->after_hkl);
    c->after_ch = buf[0];
    SetEvent(c->done_ev);
    return 0;
}

static int hkl_in_list(HKL h)
{
    HKL list[16] = { 0 };
    int n = GetKeyboardLayoutList(16, list);
    for (int i = 0; i < n; i++) if (list[i] == h) return 1;
    return 0;
}

static void test_late_keymap_hkl(void)
{
    /* Baseline US layout invariants */
    HKL us = GetKeyboardLayout(0);
    CHECK(us == HKL_US, "initial HKL=%p want %p", us, HKL_US);
    CHECK(GetKeyboardLayoutList(0, NULL) == 1 && hkl_in_list(HKL_US), "initial layout list has US");
    CHECK(MapVirtualKeyExW(0x15, MAPVK_VSC_TO_VK, us) == 'Y', "US sc 0x15 -> Y");
    CHECK(MapVirtualKeyExW(0x2C, MAPVK_VSC_TO_VK, us) == 'Z', "US sc 0x2C -> Z");
    CHECK(MapVirtualKeyExW(0x11, MAPVK_VSC_TO_VK, us) == 'W' && MapVirtualKeyExW(0x1E, MAPVK_VSC_TO_VK, us) == 'A' &&
          MapVirtualKeyExW(0x1F, MAPVK_VSC_TO_VK, us) == 'S' && MapVirtualKeyExW(0x20, MAPVK_VSC_TO_VK, us) == 'D',
          "US WASD");
    BYTE st[256] = { 0 };
    WCHAR buf[8] = { 0 }, nm[32] = { 0 };
    CHECK(ToUnicodeEx('Y', 0x15, st, buf, 8, 0, us) == 1 && buf[0] == 'y', "US ToUnicodeEx Y");
    CHECK(GetKeyNameTextW(0x1D << 16, nm, 32) == 4 && !wcscmp(nm, L"Ctrl"), "US Ctrl name: %ls", nm);

    BOOL (WINAPI *pSetKeymap)(LPCSTR) =
        (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaTestSetKeymap");
    CHECK(!test_hooks_on() || pSetKeymap != NULL, "TitaniaTestSetKeymap present");
    if (!pSetKeymap) return;

    /* Create and focus a window so WM_INPUTLANGCHANGE delivery is verified */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = kbd_wnd_proc;
    wc.lpszClassName = L"DeadlockHklWnd";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"DeadlockHklWnd", L"hkl", WS_POPUP | WS_VISIBLE,
                              0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindow");
    SetForegroundWindow(hw);
    SetFocus(hw);
    pump_msgs();

    /* Pin main thread in thread_hkls to compositor US layout via ActivateKeyboardLayout */
    CHECK(ActivateKeyboardLayout(HKL_US, 0) == HKL_US, "ActivateKeyboardLayout(HKL_US)");
    CHECK(GetKeyboardLayout(0) == HKL_US, "pinned to US");

    /* Worker thread activates non-compositor French layout (0000040C) */
    struct worker_ctx wctx = { 0 };
    wctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wctx.check_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wctx.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, french_worker, &wctx, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(wctx.ready_ev, 5000) == WAIT_OBJECT_0, "worker ready");
    CHECK(wctx.loaded == HKL_FR, "worker loaded French %p", wctx.loaded);
    CHECK(GetKeyboardLayout(0) == HKL_US, "main thread still US before late keymap");

    /* Drain any WM_INPUTLANGCHANGE posted when worker activated French, then fire late keymap */
    pump_msgs();
    lang_changes = 0;
    last_lang_hkl = NULL;
    CHECK(pSetKeymap("de"), "TitaniaTestSetKeymap(de)");
    pump_msgs();

    CHECK(lang_changes == 1 && last_lang_hkl == HKL_DE,
          "WM_INPUTLANGCHANGE received: count=%d hkl=%p want %p", lang_changes, last_lang_hkl, HKL_DE);
    HKL cur = GetKeyboardLayout(0);
    CHECK(cur == HKL_DE, "main thread HKL updated to DE: got %p", cur);
    CHECK(hkl_in_list(HKL_DE) && hkl_in_list(HKL_FR) && !hkl_in_list(HKL_US),
          "layout list has DE+FR and dropped stale compositor US");

    /* Verify DE layout queries work with updated HKL */
    CHECK(MapVirtualKeyExW(0x15, MAPVK_VSC_TO_VK, cur) == 'Z' && MapVirtualKeyExW(0x2C, MAPVK_VSC_TO_VK, cur) == 'Y',
          "DE QWERTZ mapping");
    CHECK(MapVirtualKeyExW(0x11, MAPVK_VSC_TO_VK, cur) == 'W' && MapVirtualKeyExW(0x1E, MAPVK_VSC_TO_VK, cur) == 'A' &&
          MapVirtualKeyExW(0x1F, MAPVK_VSC_TO_VK, cur) == 'S' && MapVirtualKeyExW(0x20, MAPVK_VSC_TO_VK, cur) == 'D',
          "DE WASD symmetric");
    CHECK(ToUnicodeEx('Z', 0x15, st, buf, 8, 0, cur) == 1 && buf[0] == 'z', "DE ToUnicodeEx Z");
    BYTE altgr[256] = { 0 };
    altgr[VK_CONTROL] = altgr[VK_LCONTROL] = altgr[VK_MENU] = altgr[VK_RMENU] = 0x80;
    CHECK(ToUnicodeEx('Q', 0x10, altgr, buf, 8, 0, cur) == 1 && buf[0] == '@', "DE AltGr+Q -> @");
    CHECK(GetKeyNameTextW(0x1D << 16, nm, 32) == 4 && !wcscmp(nm, L"Strg"), "DE Ctrl name: %ls", nm);

    /* Verify worker thread's non-compositor French HKL remained intact */
    SetEvent(wctx.check_ev);
    CHECK(WaitForSingleObject(wctx.done_ev, 5000) == WAIT_OBJECT_0, "worker done");
    CHECK(wctx.after_hkl == HKL_FR, "worker kept French HKL=%p", wctx.after_hkl);
    CHECK(wctx.after_vk_q == 'A', "worker French sc 0x10 -> A (got 0x%X)", wctx.after_vk_q);
    CHECK(wctx.after_tu == 1 && wctx.after_ch == 'a', "worker French ToUnicodeEx -> a (n=%d ch=0x%X)", wctx.after_tu, wctx.after_ch);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(wctx.ready_ev);
    CloseHandle(wctx.check_ev);
    CloseHandle(wctx.done_ev);

    /* Same keymap reloaded ("de" -> "de") must not spam WM_INPUTLANGCHANGE */
    lang_changes = 0;
    CHECK(pSetKeymap("de"), "TitaniaTestSetKeymap(de) reload");
    pump_msgs();
    CHECK(lang_changes == 0, "no spurious WM_INPUTLANGCHANGE on identical keymap (got %d)", lang_changes);

    /* Multi-group late keymap ("us,de"): switches active to US, keeps DE valid, posts WM_INPUTLANGCHANGE */
    lang_changes = 0;
    last_lang_hkl = NULL;
    CHECK(pSetKeymap("us,de"), "TitaniaTestSetKeymap(us,de)");
    pump_msgs();
    CHECK(lang_changes == 1 && last_lang_hkl == HKL_US,
          "multi-group WM_INPUTLANGCHANGE: count=%d hkl=%p", lang_changes, last_lang_hkl);
    CHECK(GetKeyboardLayout(0) == HKL_US, "active is now US");
    CHECK(hkl_in_list(HKL_US) && hkl_in_list(HKL_DE) && hkl_in_list(HKL_FR), "list has US+DE+FR");
    CHECK(ActivateKeyboardLayout(HKL_DE, 0) == HKL_US && GetKeyboardLayout(0) == HKL_DE, "ActivateKeyboardLayout -> DE");
    CHECK(UnloadKeyboardLayout(HKL_FR), "UnloadKeyboardLayout(FR)");
    CHECK(!hkl_in_list(HKL_FR), "FR unloaded from list");

    DestroyWindow(hw);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 2) {
        pad_dir = argv[1];
        test_unsigned_axis_startup();
    }
    test_late_keymap_hkl();
    if (!fails) printf("TEST_DEADLOCK_AXIS_HKL_1440 OK\n");
    return fails != 0;
}
