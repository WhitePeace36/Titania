/* Deadlock startup input races (Part 2: Findings #1, #3, #5) and the input handoffs NH-24, NH-25, NH-33:
 *   seat   (weston --fake-seat, TITANIA_TEST_HOOKS=1) the compositor's keyboard moves between windows of the program:
 *          #1  keys released while a passive (WS_EX_NOACTIVATE) window took the keyboard, or while it hid or ended, reach
 *              the active window as WM_KEYUP and RI_KEY_BREAK; keys still held at the enter stay down without either;
 *              a real deactivation sends neither (WM_ACTIVATE tells it, as on Windows)
 *          #3  the keyboard goes to a surface of ours that is gone already: the program stays in front, its keys go up
 *          #5a after such a passive window hides or ends, non-RIDEV_INPUTSINK raw input still comes and another process
 *              finds the active window in front
 *          #5b SendInput's keys stay down across those moves and the end of a window, as on Windows, until SendInput's up
 *   menu   (KWin) #3 while our menu grabs the keyboard
 *   xproc  (no compositor) NH-24: another process's mouse raw input has hDevice 1 (GetRawInputDeviceInfo works), NULL when
 *          injected; NH-25: a background process's key reaches the foreground process's keyboard raw input first, so a
 *          background RIDEV_EXINPUTSINK (in another process and in the sender itself) gets nothing, RIDEV_INPUTSINK does
 *   pad DIR  NH-33: XInputEnable(FALSE) silences XInputSetState's vibration only, not one set through XUSB (as WGI's)
 * (NH-33's SendInput KEYEVENTF_UNICODE/SCANCODE to another process's embedded child: tests/xwindow.c embed) */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setupapi.h>
#include <xinput.h>
#include <stdio.h>
#include <string.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static BOOL (WINAPI *host)(HWND, int, int, int);
static int (WINAPI *hints)(HWND, int);
enum { IN_KEY = 0, IN_BUTTON = 3 };
enum { KEY_W = 17, KEY_E = 18, KEY_A = 30, KEY_S = 31, KEY_D = 32, BTN_LEFT = 0x110 };

static volatile LONG keyups[256], makes[256], breaks[256], deact, raw_mouse_hw, raw_mouse_inj, raw_mouse_bad, raw_kbd;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KEYUP || m == WM_SYSKEYUP) keyups[wp & 0xFF]++;
    if (m == WM_ACTIVATE && LOWORD(wp) == WA_INACTIVE) deact++;
    if (m == WM_INPUT) {
        RAWINPUT ri; UINT n = sizeof ri;
        if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, &ri, &n, sizeof ri.header) != (UINT)-1) {
            if (ri.header.dwType == RIM_TYPEKEYBOARD) {
                raw_kbd++;
                if (ri.data.keyboard.Flags & RI_KEY_BREAK) breaks[ri.data.keyboard.VKey & 0xFF]++; else makes[ri.data.keyboard.VKey & 0xFF]++;
            } else if (ri.header.dwType == RIM_TYPEMOUSE) {
                RID_DEVICE_INFO di = { sizeof di }; UINT dn = sizeof di;
                if (!ri.header.hDevice) raw_mouse_inj++;
                else if (ri.header.hDevice == (HANDLE)1 && GetRawInputDeviceInfoW(ri.header.hDevice, RIDI_DEVICEINFO, &di, &dn) != (UINT)-1 &&
                         di.dwType == RIM_TYPEMOUSE) raw_mouse_hw++;
                else raw_mouse_bad++;
            }
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void pump_for(DWORD ms)
{
    for (DWORD t = GetTickCount(); GetTickCount() - t < ms; ) {
        MSG m;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
    }
}
#define UNTIL(c) for (DWORD t_ = GetTickCount(); !(c) && GetTickCount() - t_ < 2000; ) pump_for(5)
#define KEYS(h) (hints(h, 10) == 1)   /* the compositor's keyboard is on h */
#define DOWN(vk) ((GetAsyncKeyState(vk) & 0x8000) != 0)
static HWND make(DWORD ex, DWORD style, int x, int y) { return CreateWindowExW(ex, L"dlf1440", L"dlf", style, x, y, 200, 150, NULL, NULL, GetModuleHandleW(NULL), NULL); }
static void key(HWND h, int evdev, BOOL down) { CHECK(host(h, IN_KEY, evdev, down), "host key %d", evdev); }
static HWND passive(int x)   /* a window shown without activation, its surface configured */
{
    HWND h = make(WS_EX_NOACTIVATE, WS_POPUP, x, 400);
    ShowWindow(h, SW_SHOWNOACTIVATE); UNTIL(hints(h, 0x4A) & 4);
    pump_for(100);   /* what the compositor does itself on the map comes first */
    return h;
}
static void to(HWND h, int held) { CHECK(hints(h, 0x7000 + held) >= 0, "no keyboard move hook"); pump_for(60); }

static void seat(void)
{
    HWND a = make(0, WS_OVERLAPPEDWINDOW, 0, 0);
    ShowWindow(a, SW_SHOW); UNTIL(KEYS(a)); pump_for(50);
    RAWINPUTDEVICE rid = { 1, 6, 0, a };   /* keyboard raw input in the foreground only */
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "keyboard raw input");
    HWND p = passive(300);
    to(a, 0);
    CHECK(KEYS(a) && GetForegroundWindow() == a, "the program's window has no keyboard");

    /* #1: A, D, W held; the passive window takes the keyboard with only W still held */
    deact = 0;
    key(a, KEY_A, TRUE); key(a, KEY_D, TRUE); key(a, KEY_W, TRUE); pump_for(30);
    CHECK(DOWN('A') && DOWN('D') && DOWN('W') && makes['A'] == 1 && makes['D'] == 1, "keys did not come down");
    to(p, KEY_W);
    CHECK(KEYS(p) && GetForegroundWindow() == a && !deact, "the passive window took the foreground");
    CHECK(keyups['A'] == 1 && keyups['D'] == 1, "released meanwhile, no WM_KEYUP: A %ld D %ld", keyups['A'], keyups['D']);
    CHECK(breaks['A'] == 1 && breaks['D'] == 1, "released meanwhile, no RI_KEY_BREAK: A %ld D %ld", breaks['A'], breaks['D']);
    CHECK(!DOWN('A') && !DOWN('D') && !(GetKeyState('A') & 0x8000) && !(GetKeyState('D') & 0x8000), "A or D still down");
    CHECK(DOWN('W') && (GetKeyState('W') & 0x8000) && !keyups['W'] && !breaks['W'], "W, still held, went up: %ld %ld", keyups['W'], breaks['W']);
    key(p, KEY_W, FALSE); pump_for(30);
    CHECK(!DOWN('W') && keyups['W'] == 1 && breaks['W'] == 1, "W's release: %ld %ld", keyups['W'], breaks['W']);

    /* #1, #5a: the passive window, which has the keyboard, hides with S held (focus_event of a window neither active nor focused) */
    INPUT in = { INPUT_KEYBOARD }; in.ki.wVk = VK_F8;
    CHECK(SendInput(1, &in, sizeof in) == 1, "SendInput"); pump_for(30);
    key(a, KEY_S, TRUE); pump_for(30);
    CHECK(DOWN('S'), "S did not come down");
    ShowWindow(p, SW_HIDE);
    hints(p, 11);   /* its leave (the compositor's, if it sent one, came first: then this is a second one) */
    pump_for(60);
    CHECK(keyups['S'] == 1 && breaks['S'] == 1 && !DOWN('S'), "the passive window hid: S %ld %ld %d", keyups['S'], breaks['S'], DOWN('S'));
    CHECK(GetForegroundWindow() == a && !deact, "the active window was deactivated");
    CHECK(DOWN(VK_F8) && !keyups[VK_F8], "the passive window hid: SendInput's F8 went up: %d %ld", DOWN(VK_F8), keyups[VK_F8]);
    in.ki.dwFlags = KEYEVENTF_KEYUP; SendInput(1, &in, sizeof in); in.ki.dwFlags = 0;
    key(a, KEY_E, TRUE); key(a, KEY_E, FALSE); pump_for(30);
    CHECK(makes['E'] == 1 && breaks['E'] == 1, "no raw input after the passive window hid: %ld %ld", makes['E'], breaks['E']);
    DestroyWindow(p); pump_for(30);

    /* #1, #5a: a passive window with the keyboard ends while A is held */
    p = passive(300);
    to(p, 0);
    key(a, KEY_A, TRUE); pump_for(30);
    DestroyWindow(p); pump_for(60);
    CHECK(keyups['A'] == 2 && breaks['A'] == 2 && !DOWN('A'), "the passive window ended: A %ld %ld", keyups['A'], breaks['A']);
    key(a, KEY_E, TRUE); key(a, KEY_E, FALSE); pump_for(30);
    CHECK(makes['E'] == 2 && breaks['E'] == 2, "no raw input after the passive window ended: %ld %ld", makes['E'], breaks['E']);
    {   /* another process finds the active window in front, and its SendInput comes to it */
        char cmd[MAX_PATH + 16]; GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " fgprobe");
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD fg = 0;
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn");
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &fg) && fg == (DWORD)(ULONG_PTR)a,
              "another process's GetForegroundWindow %lx, want %lx", fg, (DWORD)(ULONG_PTR)a);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        UNTIL(keyups[VK_F7]);
        CHECK(keyups[VK_F7] == 1, "another process's SendInput: %ld WM_KEYUP", keyups[VK_F7]);
    }

    /* #3: the keyboard goes to a surface of ours that is gone already, D held: in front, D up */
    to(a, 0);
    key(a, KEY_D, TRUE); pump_for(30);
    CHECK(hints(a, 13) == 0, "no dead-surface hook"); pump_for(60);
    CHECK(keyups['D'] == 2 && breaks['D'] == 2 && !DOWN('D'), "dead surface: D %ld %ld", keyups['D'], breaks['D']);
    CHECK(GetForegroundWindow() == a && !deact, "a surface that is gone took the foreground");
    to(a, 0);

    /* #5b: SendInput's F9 stays down across a move to a passive window and that window's end (Windows), until its up */
    in.ki.wVk = VK_F9; in.ki.dwFlags = 0;
    CHECK(SendInput(1, &in, sizeof in) == 1, "SendInput"); pump_for(30);
    p = passive(300);
    to(p, 0);
    DestroyWindow(p); pump_for(60);
    CHECK(DOWN(VK_F9) && !keyups[VK_F9], "SendInput's key went up: %d %ld", DOWN(VK_F9), keyups[VK_F9]);
    in.ki.dwFlags = KEYEVENTF_KEYUP;
    CHECK(SendInput(1, &in, sizeof in) == 1, "SendInput up"); pump_for(30);
    CHECK(!DOWN(VK_F9) && keyups[VK_F9] == 1, "SendInput's up: %d %ld", DOWN(VK_F9), keyups[VK_F9]);

    /* a real deactivation with A held: WM_ACTIVATE(WA_INACTIVE), no WM_KEYUP (as on Windows), A up */
    to(a, 0);
    key(a, KEY_A, TRUE); pump_for(30);
    hints(a, 11); pump_for(60);
    CHECK(deact == 1 && keyups['A'] == 2 && !DOWN('A'), "deactivation: %ld WM_ACTIVATE(0), %ld WM_KEYUP, A %d", deact, keyups['A'], DOWN('A'));
    rid.dwFlags = RIDEV_REMOVE; rid.hwndTarget = NULL; RegisterRawInputDevices(&rid, 1, sizeof rid);
    DestroyWindow(a);
}

/* #3 while our menu grabs (KWin: zwlr_layer_shell_v1 menus): the leave only marks the keyboard taken by the menu, the enter
 * of the menu that is gone already holds the program in front: A goes up at the batch's end all the same */
static void menu(void)
{
    HWND a = make(0, WS_OVERLAPPEDWINDOW, 0, 0);
    ShowWindow(a, SW_SHOW); UNTIL(KEYS(a)); pump_for(50);
    RAWINPUTDEVICE rid = { 1, 6, 0, a };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "keyboard raw input");
    HWND m = CreateWindowExW(0, L"#32768", L"", WS_POPUP, 40, 40, 100, 80, a, NULL, GetModuleHandleW(NULL), NULL);
    ShowWindow(m, SW_SHOWNOACTIVATE); UNTIL((hints(m, 0x4A) & 7) == 7);
    CHECK((hints(NULL, 0x4C) & 0xFF) == 1, "the menu has no grab: %x", hints(NULL, 0x4C));
    key(a, KEY_A, TRUE); pump_for(30);
    CHECK(DOWN('A'), "A did not come down");
    hints(a, 13); pump_for(60);
    CHECK(keyups['A'] == 1 && breaks['A'] == 1 && !DOWN('A'), "dead surface while a menu grabs: A %ld %ld %d", keyups['A'], breaks['A'], DOWN('A'));
    CHECK(GetForegroundWindow() == a && !deact, "a menu that is gone took the foreground");
    DestroyWindow(m); DestroyWindow(a);
}

/* xproc: the children (sink: mouse and keyboard RIDEV_INPUTSINK; exsink: keyboard RIDEV_EXINPUTSINK; fg: the foreground
 * window, keyboard raw input until told) count in a shared page */
enum { R_SINK, R_EXSINK, R_FG, NROLES };
struct page { volatile LONG ready[NROLES], kbd[NROLES], mouse_hw, mouse_inj, mouse_bad, fg_off, quit; };
static struct page *pg;
static struct page *open_page(DWORD pid, BOOL create)
{
    char n[64]; snprintf(n, sizeof n, "dlf1440-%lu", (unsigned long)pid);
    HANDLE m = create ? CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, n) : OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, n);
    return m ? MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
}
static int child(int role, DWORD ppid)
{
    pg = open_page(ppid, FALSE);
    if (!pg) return 2;
    HWND h = make(0, WS_POPUP, 500 + 60 * role, 0);
    if (role == R_FG) { ShowWindow(h, SW_SHOW); SetForegroundWindow(h); }
    RAWINPUTDEVICE r[2] = { { 1, 6, role == R_SINK ? RIDEV_INPUTSINK : role == R_EXSINK ? RIDEV_EXINPUTSINK : 0, h },
                            { 1, 2, RIDEV_INPUTSINK, h } };
    if (!RegisterRawInputDevices(r, role == R_SINK ? 2 : 1, sizeof *r)) return 3;
    pump_for(50);
    pg->ready[role] = 1;
    BOOL off = FALSE;
    while (!pg->quit) {
        pump_for(5);
        pg->kbd[role] = raw_kbd;
        if (role == R_SINK) { pg->mouse_hw = raw_mouse_hw; pg->mouse_inj = raw_mouse_inj; pg->mouse_bad = raw_mouse_bad; }
        if (role == R_FG && pg->fg_off && !off) { r[0].dwFlags = RIDEV_REMOVE; r[0].hwndTarget = NULL; RegisterRawInputDevices(r, 1, sizeof *r); off = TRUE; pg->fg_off = 2; }
    }
    return 0;
}
static HANDLE spawn(int role)
{
    char cmd[MAX_PATH + 64]; GetModuleFileNameA(NULL, cmd, MAX_PATH);
    sprintf(cmd + strlen(cmd), " child %d %lu", role, (unsigned long)GetCurrentProcessId());
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "spawn %d", role); return NULL; }
    CloseHandle(pi.hThread);
    UNTIL(pg->ready[role]);
    CHECK(pg->ready[role], "child %d not ready", role);
    return pi.hProcess;
}
static void xproc(void)
{
    pg = open_page(GetCurrentProcessId(), TRUE);
    CHECK(pg != NULL, "shared page");
    if (!pg) return;
    HWND w = make(0, WS_POPUP, 0, 0);
    ShowWindow(w, SW_SHOW); SetForegroundWindow(w); pump_for(30);
    HANDLE kids[NROLES] = { spawn(R_SINK) };

    /* NH-24: our mouse buttons to a RIDEV_INPUTSINK process: hDevice 1 (GetRawInputDeviceList's), NULL for SendInput's */
    host(w, IN_BUTTON, BTN_LEFT, 1); host(w, IN_BUTTON, BTN_LEFT, 0);
    UNTIL(pg->mouse_hw + pg->mouse_bad >= 2);
    CHECK(pg->mouse_hw == 2 && !pg->mouse_bad, "hardware buttons in another process: %ld with hDevice 1, %ld other", pg->mouse_hw, pg->mouse_bad);
    INPUT b[2] = { { INPUT_MOUSE }, { INPUT_MOUSE } };
    b[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN; b[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    CHECK(SendInput(2, b, sizeof *b) == 2, "SendInput");
    UNTIL(pg->mouse_inj >= 2);
    CHECK(pg->mouse_inj == 2 && pg->mouse_hw == 2 && !pg->mouse_bad, "SendInput's buttons: %ld NULL, %ld 1, %ld other", pg->mouse_inj, pg->mouse_hw, pg->mouse_bad);

    /* NH-25: RIDEV_EXINPUTSINK registered before the foreground process's keyboard raw input (in raw-input slot order), and ours */
    kids[R_EXSINK] = spawn(R_EXSINK);
    kids[R_FG] = spawn(R_FG);
    pump_for(100);
    RAWINPUTDEVICE rid = { 1, 6, RIDEV_EXINPUTSINK, w };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "our RIDEV_EXINPUTSINK");
    key(w, KEY_A, TRUE); key(w, KEY_A, FALSE);
    UNTIL(pg->kbd[R_FG] >= 2 && pg->kbd[R_SINK] >= 2);
    pump_for(100);
    CHECK(pg->kbd[R_FG] == 2 && pg->kbd[R_SINK] == 2, "foreground %ld, RIDEV_INPUTSINK %ld (want 2, 2)", pg->kbd[R_FG], pg->kbd[R_SINK]);
    CHECK(!pg->kbd[R_EXSINK] && !raw_kbd, "RIDEV_EXINPUTSINK while the foreground has keyboard raw input: theirs %ld, ours %ld", pg->kbd[R_EXSINK], raw_kbd);
    pg->fg_off = 1; UNTIL(pg->fg_off == 2);
    key(w, KEY_A, TRUE); key(w, KEY_A, FALSE);
    UNTIL(pg->kbd[R_EXSINK] >= 2 && raw_kbd >= 2 && pg->kbd[R_SINK] >= 4);
    CHECK(pg->kbd[R_EXSINK] == 2 && raw_kbd == 2 && pg->kbd[R_SINK] == 4 && pg->kbd[R_FG] == 2,
          "foreground without raw input: RIDEV_EXINPUTSINK theirs %ld ours %ld, RIDEV_INPUTSINK %ld, foreground %ld", pg->kbd[R_EXSINK], raw_kbd, pg->kbd[R_SINK], pg->kbd[R_FG]);
    pg->quit = 1;
    for (int i = 0; i < NROLES; i++) if (kids[i]) {
        DWORD ec = 99;
        CHECK(WaitForSingleObject(kids[i], 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(kids[i], &ec) && !ec, "child %d: %lu", i, ec);
        CloseHandle(kids[i]);
    }
    DestroyWindow(w);
}

/* pad: the last rumble a fake pad's motors got (its .ff log) */
static const char *pad_dir;
static BOOL last_rumble(const char *want, DWORD ms)
{
    char p[MAX_PATH], buf[8192], last[64] = "";
    snprintf(p, sizeof p, "Z:%s/input/event0.ff", pad_dir);
    for (DWORD t = GetTickCount(); ; Sleep(10)) {
        HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        DWORD n = 0;
        if (h != INVALID_HANDLE_VALUE) { ReadFile(h, buf, sizeof buf - 1, &n, NULL); CloseHandle(h); }
        buf[n] = 0;
        for (char *s = buf; (s = strstr(s, "rumble ")); s++) { size_t l = strcspn(s, "\n"); if (l < sizeof last) { memcpy(last, s, l); last[l] = 0; } }
        if (!strcmp(last, want) || GetTickCount() - t >= ms) break;
    }
    if (strcmp(last, want)) printf("last %s, want %s\n", last, want);
    return !strcmp(last, want);
}
static void pad(void)
{
    static const GUID xusb = { 0xEC87F1E3, 0xC13B, 0x4100, { 0xB5, 0xF7, 0x8B, 0x84, 0xD5, 0x42, 0x60, 0xCB } };
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    DWORD (WINAPI *get)(DWORD, XINPUT_STATE *) = xi ? (void *)GetProcAddress(xi, "XInputGetState") : NULL;
    DWORD (WINAPI *set)(DWORD, XINPUT_VIBRATION *) = xi ? (void *)GetProcAddress(xi, "XInputSetState") : NULL;
    void (WINAPI *enable)(BOOL) = xi ? (void *)GetProcAddress(xi, "XInputEnable") : NULL;
    CHECK(get && set && enable, "xinput1_4");
    if (!get || !set || !enable) return;
    XINPUT_STATE s;
    UNTIL(!get(0, &s));
    CHECK(!get(0, &s), "no pad");
    HANDLE hx = INVALID_HANDLE_VALUE;
    HDEVINFO set_ = SetupDiGetClassDevsW(&xusb, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    SP_DEVICE_INTERFACE_DATA ifd = { sizeof ifd };
    if (set_ != INVALID_HANDLE_VALUE && SetupDiEnumDeviceInterfaces(set_, NULL, &xusb, 0, &ifd)) {
        union { SP_DEVICE_INTERFACE_DETAIL_DATA_W d; char b[1024]; } u;
        u.d.cbSize = sizeof u.d;
        if (SetupDiGetDeviceInterfaceDetailW(set_, &ifd, &u.d, sizeof u, NULL, NULL))
            hx = CreateFileW(u.d.DevicePath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    }
    if (set_ != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(set_);
    CHECK(hx != INVALID_HANDLE_VALUE, "no XUSB device: %lu", GetLastError());
    if (hx == INVALID_HANDLE_VALUE) return;
    BYTE on[5] = { 0, 0, 0x80, 0x40, 2 }, off[5] = { 0, 0, 0, 0, 2 };
    DWORD n;
    /* the driver's vibration (XUSB, as WGI's tt_joy_rumble): XInputEnable(FALSE) leaves it */
    CHECK(DeviceIoControl(hx, 0x8000A010 /* IOCTL_XUSB_SET_STATE */, on, 5, NULL, 0, &n, NULL), "XUSB SET_STATE: %lu", GetLastError());
    CHECK(last_rumble("rumble 32896 16448", 1000), "XUSB vibration");
    enable(FALSE);
    pump_for(300);
    CHECK(last_rumble("rumble 32896 16448", 0), "XInputEnable(FALSE) stopped XUSB's vibration");
    enable(TRUE);
    /* XInput's own: silenced while disabled, back after */
    XINPUT_VIBRATION v = { 30000, 15000 };
    CHECK(!set(0, &v) && last_rumble("rumble 30000 15000", 1000), "XInputSetState vibration");
    enable(FALSE);
    CHECK(last_rumble("rumble 0 0", 1000), "XInputEnable(FALSE) left XInput's vibration on");
    enable(TRUE);
    CHECK(last_rumble("rumble 30000 15000", 1000), "XInputEnable(TRUE) did not restore it");
    CHECK(DeviceIoControl(hx, 0x8000A010, off, 5, NULL, 0, &n, NULL) && last_rumble("rumble 0 0", 1000), "XUSB stop");
    CloseHandle(hx);
}

int main(int argc, char **argv)
{
    HMODULE u = GetModuleHandleW(L"user32.dll");
    WNDCLASSW wc = { 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"dlf1440" };
    RegisterClassW(&wc);
    host = (void *)GetProcAddress(u, "TitaniaTestHostInput");
    hints = (void *)GetProcAddress(u, "TitaniaWlTestHints");
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "child") && argc > 3) return child(atoi(argv[2]), (DWORD)strtoul(argv[3], NULL, 10));
    if (!strcmp(mode, "fgprobe")) {   /* (seat) F7 to the foreground process, whose window is the exit code */
        INPUT k[2] = { { INPUT_KEYBOARD }, { INPUT_KEYBOARD } };
        k[0].ki.wVk = k[1].ki.wVk = VK_F7; k[1].ki.dwFlags = KEYEVENTF_KEYUP;
        SendInput(2, k, sizeof *k);
        return (int)(DWORD)(ULONG_PTR)GetForegroundWindow();
    }
    if (!strcmp(mode, "pad") && argc > 2) { pad_dir = argv[2]; pad(); }
    else if (!test_hooks_on() || !host || !hints) { printf("FAIL: no test hooks (TITANIA_TEST_HOOKS=1)\n"); return 1; }
    else if (!strcmp(mode, "seat")) seat();
    else if (!strcmp(mode, "xproc")) xproc();
    else if (!strcmp(mode, "menu")) menu();
    else { printf("usage: seat | menu | xproc | pad DIR\n"); return 1; }
    if (!fails) printf("TEST_DEADLOCK_FOCUS_1440 %s OK\n", mode);
    return fails != 0;
}
