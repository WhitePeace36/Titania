/* Regression tests for B21-CONTROLLERS-DINPUT-HID:
 *  - CTL-103: Xbox pad in DirectInput & joyGetPosEx exposes 5 axes (shared Z = LT - RT resting at
 *             center, X, Y, Rx, Ry; no Rz) and 10 buttons (Guide omitted; LThumb=8, RThumb=9)
 *  - SPE-1:   Buffered DirectInput joystick ignores events whose scaled/deadzoned value did not change
 *  - DINR-2:  Virtual pad (uinput, no uniq) reconnects on existing DirectInput object
 *  - PDL-3:   Exclusive DirectInput mouse lost on focus loss clears RIDEV_NOLEGACY immediately
 *  - DVA-1:   HID device of evdev-only pad opens with read/write access and ReadFile delivers reports
 *
 * usage: test_dinput_hid_1440.exe DIR   (tests/fake_dinput.py DIR; TITANIA_INPUT_DIR=DIR/input, TITANIA_HID_ROOT=DIR/hid) */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <initguid.h>
#include <dinput.h>
#include <mmsystem.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <setupapi.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (err=%lu)\n", GetLastError()); } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (want)) { fails++; printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); } } while (0)

static const char *dir;
static IDirectInput8A *di;

static const char *host(const char *name)
{
    static char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s%s", dir, name);
    for (char *q = p; *q; q++) if (*q == '/') *q = '\\';
    return p;
}
static void cmd(const char *fmt, ...)
{
    char line[384];
    va_list ap;
    va_start(ap, fmt); int n = vsnprintf(line, sizeof line - 3, fmt, ap); va_end(ap);
    strcpy(line + n, " .");
    HANDLE f = CreateFileA(host("/cmd"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, line, (DWORD)strlen(line), &w, NULL), "%s", line);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    for (int t = 0; t < 3000 && GetFileAttributesA(host("/cmd")) != INVALID_FILE_ATTRIBUTES; t++) Sleep(1);
    CHECK(GetFileAttributesA(host("/cmd")) == INVALID_FILE_ATTRIBUTES, "cmd timeout: %s", line);
}

struct found_dev { int n; GUID guids[8]; DWORD vid, pid; };
static BOOL CALLBACK enum_match(const DIDEVICEINSTANCEA *d, void *ctx)
{
    struct found_dev *f = (struct found_dev *)ctx;
    if (d->guidProduct.Data1 == MAKELONG(f->vid, f->pid) && f->n < 8)
        f->guids[f->n++] = d->guidInstance;
    return DIENUM_CONTINUE;
}
static int wait_devs(DWORD vid, DWORD pid, int want, GUID *out)
{
    struct found_dev f = { 0 };
    f.vid = vid; f.pid = pid;
    for (int t = 0; t < 300; t++) {
        f.n = 0;
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, enum_match, &f, DIEDFL_ATTACHEDONLY);
        if (f.n == want) break;
        Sleep(5);
    }
    if (out && f.n > 0) *out = f.guids[0];
    return f.n;
}
static IDirectInputDevice8A *open_joy(const GUID *g)
{
    IDirectInputDevice8A *j = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, g, &j, NULL), DI_OK);
    if (j) {
        CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &c_dfDIJoystick2), DI_OK);
        CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(j, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND), DI_OK);
    }
    return j;
}
static BOOL wait_state_z(IDirectInputDevice8A *j, LONG lo, LONG hi, DIJOYSTATE2 *out)
{
    for (int t = 0; t < 300; t++) {
        if (IDirectInputDevice8_GetDeviceState(j, sizeof *out, out) == DI_OK && out->lZ >= lo && out->lZ <= hi) return TRUE;
        Sleep(5);
    }
    return FALSE;
}
static BOOL wait_state_x(IDirectInputDevice8A *j, LONG x, DIJOYSTATE2 *out)
{
    for (int t = 0; t < 300; t++) {
        if (IDirectInputDevice8_GetDeviceState(j, sizeof *out, out) == DI_OK && out->lX == x) return TRUE;
        Sleep(5);
    }
    return FALSE;
}
static BOOL wait_btn(IDirectInputDevice8A *j, int idx, BYTE want, DIJOYSTATE2 *out)
{
    for (int t = 0; t < 300; t++) {
        if (IDirectInputDevice8_GetDeviceState(j, sizeof *out, out) == DI_OK && out->rgbButtons[idx] == want) return TRUE;
        Sleep(5);
    }
    return FALSE;
}

/* ---- CTL-103: Xbox DirectInput + joyGetPosEx layout ---- */
static void test_ctl103(void)
{
    printf("-- CTL-103 --\n");
    cmd("plug event1 xbox");
    GUID g = { 0 };
    CHECK(wait_devs(0x045e, 0x028e, 1, &g) == 1, "xbox pad not found");
    IDirectInputDevice8A *j = open_joy(&g);
    if (!j) return;

    DIDEVCAPS caps = { sizeof caps };
    CHECK_HR(IDirectInputDevice8_GetCapabilities(j, &caps), DI_OK);
    CHECK(caps.dwAxes == 5 && caps.dwButtons == 10 && caps.dwPOVs == 1,
          "xbox caps: axes=%lu buttons=%lu povs=%lu (want 5, 10, 1)", caps.dwAxes, caps.dwButtons, caps.dwPOVs);

    DIDEVICEOBJECTINSTANCEA oi = { sizeof oi };
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(j, &oi, DIJOFS_X, DIPH_BYOFFSET), DI_OK);
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(j, &oi, DIJOFS_Y, DIPH_BYOFFSET), DI_OK);
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(j, &oi, DIJOFS_Z, DIPH_BYOFFSET), DI_OK);
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(j, &oi, DIJOFS_RX, DIPH_BYOFFSET), DI_OK);
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(j, &oi, DIJOFS_RY, DIPH_BYOFFSET), DI_OK);
    CHECK_HR(IDirectInputDevice8_GetObjectInfo(j, &oi, DIJOFS_RZ, DIPH_BYOFFSET), DIERR_NOTFOUND);

    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    DIJOYSTATE2 s = { 0 };
    CHECK_HR(IDirectInputDevice8_GetDeviceState(j, sizeof s, &s), DI_OK);
    CHECK(s.lZ == 32767, "at rest lZ=%ld (want 32767)", s.lZ);

    /* LT (ABS_Z=2) -> +Z (65535); RT (ABS_RZ=5) -> -Z (0); both equal -> center */
    cmd("event event1 3 2 65535");
    CHECK(wait_state_z(j, 65535, 65535, &s), "LT full lZ=%ld (want 65535)", s.lZ);
    cmd("event event1 3 5 65535");
    CHECK(wait_state_z(j, 32767, 32768, &s), "LT+RT full lZ=%ld (want ~32767)", s.lZ);
    cmd("event event1 3 2 0");
    CHECK(wait_state_z(j, 0, 0, &s), "RT full lZ=%ld (want 0)", s.lZ);
    cmd("event event1 3 5 0");
    CHECK(wait_state_z(j, 32767, 32767, &s), "released lZ=%ld (want 32767)", s.lZ);

    /* Buttons: Guide (0x13c) omitted; LThumb (0x13d) is index 8, RThumb (0x13e) is index 9 */
    cmd("event event1 1 317 1");   /* BTN_THUMBL = 0x13d = 317 */
    CHECK(wait_btn(j, 8, 0x80, &s), "LThumb at btn[8]=%#x btn[9]=%#x", s.rgbButtons[8], s.rgbButtons[9]);
    cmd("event event1 1 318 1");   /* BTN_THUMBR = 0x13e = 318 */
    CHECK(wait_btn(j, 9, 0x80, &s), "RThumb at btn[9]=%#x", s.rgbButtons[9]);

    /* winmm joyGetDevCapsW + joyGetPosEx */
    DIPROPDWORD jid = { { sizeof jid, sizeof(DIPROPHEADER), 0, DIPH_DEVICE } };
    CHECK_HR(IDirectInputDevice8_GetProperty(j, DIPROP_JOYSTICKID, &jid.diph), DI_OK);
    JOYCAPSW jc = { 0 };
    CHECK(joyGetDevCapsW(jid.dwData, &jc, sizeof jc) == JOYERR_NOERROR, "joyGetDevCapsW");
    CHECK(jc.wNumAxes == 5 && jc.wNumButtons == 10, "winmm axes=%u buttons=%u (want 5, 10)", jc.wNumAxes, jc.wNumButtons);
    CHECK((jc.wCaps & (JOYCAPS_HASZ | JOYCAPS_HASR | JOYCAPS_HASU | JOYCAPS_HASV)) == (JOYCAPS_HASZ | JOYCAPS_HASU | JOYCAPS_HASV),
          "winmm wCaps=%#x (want HASZ|HASU|HASV, no HASR)", jc.wCaps);
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL };
    CHECK(joyGetPosEx(jid.dwData, &ji) == JOYERR_NOERROR, "joyGetPosEx rest");
    CHECK(ji.dwZpos == 32767, "winmm rest dwZpos=%lu (want 32767)", ji.dwZpos);
    CHECK((ji.dwButtons & ((1u << 8) | (1u << 9))) == ((1u << 8) | (1u << 9)), "winmm thumb bits=%#lx", ji.dwButtons);
    cmd("event event1 1 317 0");
    cmd("event event1 1 318 0");
    cmd("event event1 3 2 65535");
    CHECK(wait_state_z(j, 65535, 65535, &s), "LT for winmm");
    CHECK(joyGetPosEx(jid.dwData, &ji) == JOYERR_NOERROR && ji.dwZpos == 65535, "winmm LT dwZpos=%lu", ji.dwZpos);
    cmd("event event1 3 2 0");
    cmd("event event1 3 5 65535");
    CHECK(wait_state_z(j, 0, 0, &s), "RT for winmm");
    CHECK(joyGetPosEx(jid.dwData, &ji) == JOYERR_NOERROR && ji.dwZpos == 0, "winmm RT dwZpos=%lu", ji.dwZpos);
    cmd("event event1 3 5 0");

    IDirectInputDevice8_Unacquire(j);
    IDirectInputDevice8_Release(j);

    /* Also check Bluetooth Xbox layout (045e:0b13 gaspad: right stick on Z/RZ, triggers on BRAKE=10/GAS=9) */
    cmd("plug event2 gaspad");
    GUID g2 = { 0 };
    CHECK(wait_devs(0x045e, 0x0b13, 1, &g2) == 1, "gaspad not found");
    IDirectInputDevice8A *j2 = open_joy(&g2);
    if (j2) {
        DIDEVCAPS c2 = { sizeof c2 };
        CHECK_HR(IDirectInputDevice8_GetCapabilities(j2, &c2), DI_OK);
        CHECK(c2.dwAxes == 5 && c2.dwButtons == 10, "gaspad caps: axes=%lu buttons=%lu", c2.dwAxes, c2.dwButtons);
        CHECK_HR(IDirectInputDevice8_Acquire(j2), DI_OK);
        DIJOYSTATE2 s2 = { 0 };
        CHECK_HR(IDirectInputDevice8_GetDeviceState(j2, sizeof s2, &s2), DI_OK);
        CHECK(s2.lZ == 32767, "gaspad rest lZ=%ld (want 32767)", s2.lZ);
        cmd("event event2 3 10 65535");   /* ABS_BRAKE = LT */
        CHECK(wait_state_z(j2, 65535, 65535, &s2), "gaspad LT lZ=%ld", s2.lZ);
        cmd("event event2 3 10 0");
        cmd("event event2 3 9 65535");    /* ABS_GAS = RT */
        CHECK(wait_state_z(j2, 0, 0, &s2), "gaspad RT lZ=%ld", s2.lZ);
        IDirectInputDevice8_Unacquire(j2);
        IDirectInputDevice8_Release(j2);
    }
    cmd("unplug event2");
    wait_devs(0x045e, 0x0b13, 0, NULL);
    cmd("unplug event1");
    wait_devs(0x045e, 0x028e, 0, NULL);
}

/* ---- SPE-1: unchanged scaled/deadzoned values do not buffer or signal ---- */
static void test_spe1(void)
{
    printf("-- SPE-1 --\n");
    cmd("plug event1 xbox");
    GUID g = { 0 };
    CHECK(wait_devs(0x045e, 0x028e, 1, &g) == 1, "xbox for spe1");
    IDirectInputDevice8A *j = open_joy(&g);
    IDirectInputDevice8A *watch = open_joy(&g);
    if (!j || !watch) return;

    DIPROPDWORD bs = { { sizeof bs, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 16 };
    DIPROPDWORD dz = { { sizeof dz, sizeof(DIPROPHEADER), DIJOFS_X, DIPH_BYOFFSET }, 2000 };
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_BUFFERSIZE, &bs.diph), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_DEADZONE, &dz.diph), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetEventNotification(j, ev), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(watch), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);

    /* Center X, flush any initial event */
    cmd("set event1 32768");
    DIJOYSTATE2 ws = { 0 };
    CHECK(wait_state_x(watch, 32768, &ws), "center watch");
    DWORD n = INFINITE;
    IDirectInputDevice8_GetDeviceData(j, sizeof(DIDEVICEOBJECTDATA), NULL, &n, 0);
    ResetEvent(ev);

    /* Press button 0 -> 1 buffered event, signals ev */
    cmd("event event1 1 304 1");   /* BTN_SOUTH = 0x130 = 304 */
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "button 0 did not signal");
    ResetEvent(ev);

    /* 20 raw X values inside the 20% deadzone (32768 +- ~6553): all scale to center */
    for (int i = 0; i < 20; i++)
        cmd("set event1 %d", 32768 + (i % 2 ? 500 : -500) + i * 20);
    cmd("set event1 33500");   /* still well inside 20% deadzone */
    CHECK(wait_state_x(watch, 33500, &ws), "watch did not see final jitter value");

    /* Event MUST NOT have been signaled by deadzone noise */
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "deadzone noise signaled event");
    DIDEVICEOBJECTDATA od[16];
    n = 16;
    HRESULT hr = IDirectInputDevice8_GetDeviceData(j, sizeof od[0], od, &n, 0);
    CHECK(hr == DI_OK && n == 1 && od[0].dwOfs == DIJOFS_BUTTON0 && od[0].dwData == 0x80,
          "expected 1 button event with DI_OK, got hr=%#lx n=%lu ofs=%lu data=%#lx",
          (unsigned long)hr, n, n ? od[0].dwOfs : 0UL, n ? od[0].dwData : 0UL);

    /* Value outside deadzone MUST buffer and signal */
    ResetEvent(ev);
    cmd("set event1 65535");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "real move did not signal");
    n = 16;
    hr = IDirectInputDevice8_GetDeviceData(j, sizeof od[0], od, &n, 0);
    CHECK(hr == DI_OK && n == 1 && od[0].dwOfs == DIJOFS_X && od[0].dwData == 65535,
          "real move: hr=%#lx n=%lu ofs=%lu data=%lu", (unsigned long)hr, n, n ? od[0].dwOfs : 0UL, n ? od[0].dwData : 0UL);

    IDirectInputDevice8_Unacquire(j);
    IDirectInputDevice8_Unacquire(watch);
    IDirectInputDevice8_Release(j);
    IDirectInputDevice8_Release(watch);
    CloseHandle(ev);
    cmd("unplug event1");
    wait_devs(0x045e, 0x028e, 0, NULL);
}

/* ---- DINR-2: virtual pad (no uniq) reconnects on existing DirectInput object ---- */
static void test_dinr2(void)
{
    printf("-- DINR-2 --\n");
    cmd("plug event1 xbox devices/virtual/input/input1");
    cmd("plug event2 xbox devices/virtual/input/input2");
    struct found_dev f = { 0 };
    f.vid = 0x045e; f.pid = 0x028e;
    for (int t = 0; t < 300; t++) {
        f.n = 0;
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, enum_match, &f, DIEDFL_ATTACHEDONLY);
        if (f.n == 2) break;
        Sleep(5);
    }
    CHECK(f.n == 2, "expected 2 virtual pads, got %d", f.n);
    if (f.n != 2) return;

    IDirectInputDevice8A *j1 = open_joy(&f.guids[0]);
    IDirectInputDevice8A *j2 = open_joy(&f.guids[1]);
    if (!j1 || !j2) return;
    CHECK_HR(IDirectInputDevice8_Acquire(j1), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(j2), DI_OK);

    /* Identify which object corresponds to event1 */
    cmd("set event1 11111");
    DIJOYSTATE2 s1 = { 0 }, s2 = { 0 };
    for (int t = 0; t < 300; t++) {
        IDirectInputDevice8_GetDeviceState(j1, sizeof s1, &s1);
        IDirectInputDevice8_GetDeviceState(j2, sizeof s2, &s2);
        if (s1.lX == 11111 || s2.lX == 11111) break;
        Sleep(5);
    }
    if (s2.lX == 11111) { IDirectInputDevice8A *tmp = j1; j1 = j2; j2 = tmp; }
    CHECK(wait_state_x(j1, 11111, &s1), "j1 did not see 11111");

    /* Unplug event1 while equal virtual pad event2 stays connected */
    cmd("unplug event1");
    wait_devs(0x045e, 0x028e, 1, NULL);
    HRESULT hr = DI_OK;
    for (int t = 0; t < 200; t++) {
        hr = IDirectInputDevice8_GetDeviceState(j1, sizeof s1, &s1);
        if (hr == DIERR_INPUTLOST) break;
        Sleep(5);
    }
    CHECK(hr == DIERR_INPUTLOST, "unplugged j1 hr=%#lx", (unsigned long)hr);
    /* Must NOT hijack event2 (which was already connected before event1 went) */
    CHECK_HR(IDirectInputDevice8_Acquire(j1), DIERR_UNPLUGGED);
    /* event2 still works on j2 */
    cmd("set event2 44444");
    CHECK(wait_state_x(j2, 44444, &s2), "j2 broken after event1 unplug");

    /* Plug a new virtual pad (Steam Input reconnect): j1 must reattach to it */
    cmd("plug event3 xbox devices/virtual/input/input3");
    wait_devs(0x045e, 0x028e, 2, NULL);
    CHECK_HR(IDirectInputDevice8_Acquire(j1), DI_OK);
    cmd("set event3 22222");
    CHECK(wait_state_x(j1, 22222, &s1), "reconnected virtual pad j1 lX=%ld (want 22222)", s1.lX);

    /* Ambiguity safety: unplug event3, plug TWO equal virtual pads -> must NOT guess */
    cmd("unplug event3");
    wait_devs(0x045e, 0x028e, 1, NULL);
    for (int t = 0; t < 200; t++) {
        if (IDirectInputDevice8_GetDeviceState(j1, sizeof s1, &s1) == DIERR_INPUTLOST) break;
        Sleep(5);
    }
    cmd("plug event4 xbox devices/virtual/input/input4");
    cmd("plug event5 xbox devices/virtual/input/input5");
    wait_devs(0x045e, 0x028e, 3, NULL);
    CHECK_HR(IDirectInputDevice8_Acquire(j1), DIERR_UNPLUGGED);

    IDirectInputDevice8_Unacquire(j2);
    IDirectInputDevice8_Release(j1);
    IDirectInputDevice8_Release(j2);
    cmd("unplug event2");
    cmd("unplug event4");
    cmd("unplug event5");
    wait_devs(0x045e, 0x028e, 0, NULL);
}

/* ---- PDL-3: exclusive DI mouse lost on focus loss clears RIDEV_NOLEGACY ---- */
static int other_moves, other_clicks;
static LRESULT CALLBACK pdl3_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MOUSEMOVE) other_moves++;
    if (m == WM_LBUTTONDOWN) other_clicks++;
    return DefWindowProcA(h, m, wp, lp);
}
static void pump_msgs(void) { MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); }
static int raw_mouse_flags(DWORD *out_flags)
{
    RAWINPUTDEVICE r[8];
    UINT n = 8, k = GetRegisteredRawInputDevices(r, &n, sizeof r[0]);
    if (out_flags) *out_flags = 0;
    int mice = 0;
    for (UINT i = 0; k != (UINT)-1 && i < k; i++) {
        if (r[i].usUsagePage == 1 && r[i].usUsage == 2) {
            mice++;
            if (out_flags) *out_flags |= r[i].dwFlags;
        }
    }
    return mice;
}
static void test_pdl3(void)
{
    printf("-- PDL-3 --\n");
    BOOL (WINAPI *host_in)(HWND, int, int, int) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaTestHostInput");
    CHECK(host_in != NULL, "TitaniaTestHostInput missing");
    if (!host_in) return;

    WNDCLASSA wc = { 0, pdl3_proc, 0, 0, GetModuleHandleA(NULL), NULL, LoadCursorA(NULL, IDC_ARROW), NULL, NULL, "pdl3_cls" };
    RegisterClassA(&wc);
    HWND other = CreateWindowA("pdl3_cls", "other", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    HWND game = CreateWindowA("pdl3_cls", "game", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(host_in(game, 5, 1, 0), "focus game");
    pump_msgs();

    IDirectInputDevice8A *mouse = NULL, *bg = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysMouse, &mouse, NULL), DI_OK);
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysMouse, &bg, NULL), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(mouse, &c_dfDIMouse), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(bg, &c_dfDIMouse), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(mouse, game, DISCL_EXCLUSIVE | DISCL_FOREGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(bg, game, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND), DI_OK);

    /* Case 1: only exclusive foreground mouse acquired -> focus moves to other window */
    CHECK_HR(IDirectInputDevice8_Acquire(mouse), DI_OK);
    DWORD fl = 0;
    CHECK(raw_mouse_flags(&fl) == 1 && (fl & RIDEV_NOLEGACY), "while acquired: mice=%d flags=%#lx", raw_mouse_flags(NULL), fl);

    SetForegroundWindow(other);
    pump_msgs();
    /* Do NOT call Acquire/Unacquire/Release: RIDEV_NOLEGACY must already be cleared! */
    CHECK(raw_mouse_flags(&fl) == 0 && !(fl & RIDEV_NOLEGACY), "after SetForegroundWindow(other): mice=%d flags=%#lx", raw_mouse_flags(NULL), fl);
    other_moves = other_clicks = 0;
    host_in(other, 4, 1, 0);          /* pointer enter */
    host_in(other, 1, 50, 50);        /* motion */
    host_in(other, 3, 0x110, 1);      /* BTN_LEFT down */
    host_in(other, 3, 0x110, 0);      /* BTN_LEFT up */
    pump_msgs();
    CHECK(other_moves > 0 && other_clicks > 0, "legacy mouse msgs blocked: moves=%d clicks=%d", other_moves, other_clicks);

    /* Case 2: Alt+Tab / focus leaves process (host_in focus=0), with background DI mouse still acquired */
    SetForegroundWindow(game);
    pump_msgs();
    CHECK_HR(IDirectInputDevice8_Acquire(bg), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(mouse), DI_OK);
    CHECK(raw_mouse_flags(&fl) == 1 && (fl & RIDEV_NOLEGACY), "both acquired: flags=%#lx", fl);
    host_in(game, 5, 0, 0);           /* focus out */
    pump_msgs();
    /* Must downgrade to RIDEV_INPUTSINK without RIDEV_NOLEGACY */
    CHECK(raw_mouse_flags(&fl) == 1 && !(fl & RIDEV_NOLEGACY) && (fl & RIDEV_INPUTSINK),
          "after focus out with bg mouse: mice=%d flags=%#lx", raw_mouse_flags(NULL), fl);

    IDirectInputDevice8_Unacquire(bg);
    IDirectInputDevice8_Release(bg);
    IDirectInputDevice8_Release(mouse);
    DestroyWindow(game);
    DestroyWindow(other);
}

/* ---- DVA-1: evdev-only HID pad opens for read/write and ReadFile delivers reports ---- */
static const GUID hid_guid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
static BOOL find_hid_path(const char *part, char *out, size_t out_sz)
{
    for (int t = 0; t < 300; t++) {
        HDEVINFO s = SetupDiGetClassDevsA(&hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (s != INVALID_HANDLE_VALUE) {
            SP_DEVICE_INTERFACE_DATA d = { sizeof d };
            for (DWORD i = 0; SetupDiEnumDeviceInterfaces(s, NULL, &hid_guid, i, &d); i++) {
                union { SP_DEVICE_INTERFACE_DETAIL_DATA_A d; char b[600]; } u;
                u.d.cbSize = sizeof u.d;
                if (!SetupDiGetDeviceInterfaceDetailA(s, &d, &u.d, sizeof u, NULL, NULL)) continue;
                char up[600];
                snprintf(up, sizeof up, "%s", u.d.DevicePath);
                _strupr(up);
                if (strstr(up, part)) {
                    snprintf(out, out_sz, "%s", u.d.DevicePath);
                    SetupDiDestroyDeviceInfoList(s);
                    return TRUE;
                }
            }
            SetupDiDestroyDeviceInfoList(s);
        }
        Sleep(5);
    }
    return FALSE;
}
static void test_dva1(void)
{
    printf("-- DVA-1 --\n");
    cmd("plug event1 xbox");
    char path[512] = "";
    CHECK(find_hid_path("VID_045E&PID_028E&IG_00", path, sizeof path), "evdev HID path not found");
    if (!path[0]) return;

    /* CreateFile with GENERIC_READ | GENERIC_WRITE must succeed (was ERROR_ACCESS_DENIED) */
    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFile(R|W) failed on %s", path);
    if (h == INVALID_HANDLE_VALUE) { cmd("unplug event1"); return; }

    PHIDP_PREPARSED_DATA pp = NULL;
    HIDP_CAPS caps = { 0 };
    CHECK(HidD_GetPreparsedData(h, &pp) && HidP_GetCaps(pp, &caps) == HIDP_STATUS_SUCCESS && caps.InputReportByteLength > 1,
          "caps InputReportByteLength=%u", caps.InputReportByteLength);
    /* Control transfers on evdev-only handle fail cleanly without calling ioctl(-1) */
    {
        BYTE ir[128] = { 0 };
        SetLastError(0xdeadbeef);
        CHECK(!HidD_GetInputReport(h, ir, caps.InputReportByteLength) && GetLastError() == ERROR_INVALID_FUNCTION,
              "evdev HidD_GetInputReport err=%lu (want 1)", GetLastError());
    }

    /* Overlapped ReadFile receives synthetic report on pad input */
    BYTE rbuf[128] = { 0 };
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD nread = 0;
    BOOL ok = ReadFile(h, rbuf, caps.InputReportByteLength, &nread, &ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "overlapped ReadFile ok=%d", ok);
    cmd("event event1 1 304 1");   /* BTN_SOUTH = button 1 */
    cmd("set event1 50000");       /* ABS_X = 50000 */
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0, "overlapped ReadFile timed out");
    CHECK(GetOverlappedResult(h, &ov, &nread, FALSE) && nread == caps.InputReportByteLength, "GetOverlappedResult n=%lu", nread);
    CHECK(rbuf[0] == 0, "report id=%u", rbuf[0]);
    USAGE us[16]; ULONG nu = 16;
    CHECK(HidP_GetUsages(HidP_Input, 9, 0, us, &nu, pp, (PCHAR)rbuf, nread) == HIDP_STATUS_SUCCESS && nu >= 1 && us[0] == 1,
          "button usage nu=%lu u0=%u", nu, nu ? us[0] : 0);

    /* Wait for second report with X=50000 */
    ResetEvent(ov.hEvent);
    ok = ReadFile(h, rbuf, caps.InputReportByteLength, &nread, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0, "2nd overlapped ReadFile timed out");
        ok = GetOverlappedResult(h, &ov, &nread, FALSE);
    }
    ULONG xval = 0;
    CHECK(ok && HidP_GetUsageValue(HidP_Input, 1, 0, 0x30, &xval, pp, (PCHAR)rbuf, nread) == HIDP_STATUS_SUCCESS && xval == 50000,
          "X usage value=%lu (want 50000)", xval);

    /* Synchronous handle also receives reports and sees ERROR_DEVICE_NOT_CONNECTED on unplug */
    HANDLE hs = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "sync CreateFile(R) failed");
    if (hs != INVALID_HANDLE_VALUE) {
        cmd("event event1 1 305 1");   /* BTN_EAST = button 2 */
        BYTE sbuf[128] = { 0 };
        DWORD sn = 0;
        CHECK(ReadFile(hs, sbuf, caps.InputReportByteLength, &sn, NULL) && sn == caps.InputReportByteLength, "sync ReadFile");
        nu = 16;
        BOOL has2 = FALSE;
        if (HidP_GetUsages(HidP_Input, 9, 0, us, &nu, pp, (PCHAR)sbuf, sn) == HIDP_STATUS_SUCCESS)
            for (ULONG i = 0; i < nu; i++) if (us[i] == 2) has2 = TRUE;
        CHECK(has2, "sync ReadFile missing button 2");

        /* Flush the BTN_EAST report queued on h, then unplug completes pending overlapped ReadFile */
        CHECK(HidD_FlushQueue(h), "HidD_FlushQueue");
        ResetEvent(ov.hEvent);
        ok = ReadFile(h, rbuf, caps.InputReportByteLength, &nread, &ov);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "pending read before unplug ok=%d", ok);
        cmd("unplug event1");
        CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0, "unplug did not wake overlapped read");
        CHECK(!GetOverlappedResult(h, &ov, &nread, FALSE) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED,
              "unplug error=%lu (want 1167)", GetLastError());
        CloseHandle(hs);
    } else {
        cmd("unplug event1");
    }

    if (pp) HidD_FreePreparsedData(pp);
    CloseHandle(ov.hEvent);
    CloseHandle(h);
    wait_devs(0x045e, 0x028e, 0, NULL);

    /* Review #189.2: replug evdev-only pad on same port and reopen saved HID path without a new SetupDi scan */
    cmd("plug event1 xbox");
    CHECK(wait_devs(0x045e, 0x028e, 1, NULL) == 1, "replugged xbox not seen");
    HANDLE hr2 = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hr2 != INVALID_HANDLE_VALUE, "reopen after replug without SetupDi failed on %s", path);
    if (hr2 != INVALID_HANDLE_VALUE) {
        cmd("event event1 1 304 1");   /* BTN_SOUTH */
        BYTE r2[128] = { 0 };
        DWORD n2 = 0;
        CHECK(ReadFile(hr2, r2, caps.InputReportByteLength, &n2, NULL) && n2 == caps.InputReportByteLength, "replugged ReadFile");
        CloseHandle(hr2);
    }
    cmd("unplug event1");
    wait_devs(0x045e, 0x028e, 0, NULL);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) { printf("usage: %s DIR\n", argv[0]); return 2; }
    dir = argv[1];
    CHECK_HR(DirectInput8Create(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL), DI_OK);
    if (!di) return 1;
    test_ctl103();
    test_spe1();
    test_dinr2();
    test_pdl3();
    test_dva1();
    cmd("quit");
    IDirectInput8_Release(di);
    if (!fails) printf("TEST_DINPUT_HID_1440 OK\n");
    return fails != 0;
}
