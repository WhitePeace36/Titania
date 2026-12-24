/* Controllers through DirectInput, joy* and HID that are unplugged and plugged in again, or whose program is in the background.
 *  - PLUG-2: a device object found its controller by the number of its connection: plugged in again, Acquire said DIERR_UNPLUGGED for ever
 *  - PLUG-10: force feedback went on after Unacquire and after Alt+Tab
 *  - PLUG-11: an overlapped WriteFile to a USB HID device lasted as long as the transfer
 *  - PLUG-16: a gamepad with ABS_GAS and ABS_BRAKE was a steering wheel
 *  - PLUG-17: joySetCapture failed for ever once the window that had the joystick was destroyed
 *  - PLUG-18: effects of less than 1 ms were endless, those over 32.767 s ended there
 *  - PLUG-19: DIPROP_JOYSTICKID counted connections
 *
 * usage: test_dinput_replug_1440.exe pads|force|write|close DIR   (tests/fake_dinput.py DIR; TITANIA_INPUT_DIR=DIR/input,
 *        TITANIA_HID_ROOT=DIR/hid, TITANIA_TEST_HOOKS=1; close: TITANIA_TEST_HID_CLOSE_MS=100) */
#define _WIN32_WINNT 0x0A00
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#include <windows.h>
#include <mmsystem.h>
#include <dinput.h>
#include <setupapi.h>
#include <hidsdi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (want)) { fails++; printf("FAIL line %d: %s = %#lx, not %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); } } while (0)

static const char *dir;
static const char *host(const char *name)
{
    static char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s/%s", dir, name);
    for (char *q = p; *q; q++) if (*q == '/') *q = '\\';
    return p;
}
static void cmd(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt); int n = vsnprintf(line, sizeof line - 3, fmt, ap); va_end(ap);
    strcpy(line + n, " .");
    const char *p = host("cmd");
    HANDLE f = CreateFileA(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w;
    WriteFile(f, line, (DWORD)strlen(line), &w, NULL);
    CloseHandle(f);
    for (int t = 0; t < 3000 && GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; t++) Sleep(1);
}
static char text[65536];
static const char *file_text(const char *name)
{
    HANDLE f = CreateFileA(host(name), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n = 0;
    if (f != INVALID_HANDLE_VALUE) { ReadFile(f, text, sizeof text - 1, &n, NULL); CloseHandle(f); }
    text[n] = 0;
    return text;
}

/* ---- DirectInput */
static IDirectInput8A *di;
static struct { DWORD product; int n; DWORD type; GUID guid; } want;
static BOOL CALLBACK on_device(const DIDEVICEINSTANCEA *i, void *ctx)
{
    (void)ctx;
    if (i->guidProduct.Data1 == want.product && !want.n++) { want.type = i->dwDevType; want.guid = i->guidInstance; }
    return DIENUM_CONTINUE;
}
/* waits until n controllers of that kind are there; the first one's instance and type */
static void wait_pads(DWORD vid, DWORD pid, int n)
{
    want.product = vid | pid << 16;
    for (int t = 0; t < 600; t++) {
        want.n = 0;
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, on_device, NULL, DIEDFL_ATTACHEDONLY);
        if (want.n == n) return;
        Sleep(5);
    }
    CHECK(want.n == n, "%d of %d controllers %04lx:%04lx", want.n, n, vid, pid);
}
static IDirectInputDevice8A *device(void)
{
    IDirectInputDevice8A *j = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, &want.guid, &j, NULL), DI_OK);
    if (!j) exit(1);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &c_dfDIJoystick2), DI_OK);
    return j;
}
static HRESULT state_x(IDirectInputDevice8A *j, LONG *x)
{
    DIJOYSTATE2 s = { 0 };
    HRESULT hr = IDirectInputDevice8_GetDeviceState(j, sizeof s, &s);
    *x = s.lX;
    return hr;
}
static void wait_x(IDirectInputDevice8A *j, LONG to, int line)
{
    LONG x = -1;
    HRESULT hr = 0;
    for (int t = 0; t < 400; t++) { hr = state_x(j, &x); if (hr || x == to) break; Sleep(5); }
    if (hr || x != to) { fails++; printf("FAIL line %d: X = %ld, not %ld (%#lx)\n", line, x, to, (unsigned long)hr); }
}
/* the controller of j was unplugged: lost once, then not acquired, then unplugged */
static void lost(IDirectInputDevice8A *j, int line)
{
    HRESULT hr = DI_OK;
    LONG x;
    for (int t = 0; t < 600 && hr == DI_OK; t++) { hr = state_x(j, &x); if (hr == DI_OK) Sleep(5); }
    HRESULT then = state_x(j, &x), acq = IDirectInputDevice8_Acquire(j);
    if (hr != DIERR_INPUTLOST || then != DIERR_NOTACQUIRED || acq != DIERR_UNPLUGGED) {
        fails++;
        printf("FAIL line %d: unplugged: %#lx, then %#lx, Acquire %#lx\n", line, (unsigned long)hr, (unsigned long)then, (unsigned long)acq);
    }
}
static DWORD joystick_id(IDirectInputDevice8A *j)
{
    DIPROPDWORD p = { { sizeof p, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 99 };
    CHECK_HR(IDirectInputDevice8_GetProperty(j, DIPROP_JOYSTICKID, &p.diph), DI_OK);
    return p.dwData;
}
static BOOL attached(IDirectInputDevice8A *j)
{
    DIDEVCAPS c = { sizeof c };
    CHECK_HR(IDirectInputDevice8_GetCapabilities(j, &c), DI_OK);
    return (c.dwFlags & DIDC_ATTACHED) != 0;
}

/* two equal controllers a and b: a's object finds a again and never takes b */
static void test_twins(const char *kind, DWORD vid, DWORD pid, const char *a, const char *b, const char *a_again)
{
    LONG x;
    cmd("plug event1 %s %s", kind, a);
    wait_pads(vid, pid, 1);
    IDirectInputDevice8A *j = device();
    cmd("plug event2 %s %s", kind, b);
    wait_pads(vid, pid, 2);
    cmd("set event1 1000"); cmd("set event2 2000");
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    wait_x(j, 1000, __LINE__);
    cmd("unplug event1");
    lost(j, __LINE__);
    CHECK(!attached(j), "%s", kind);
    cmd("plug event3 %s %s", kind, a_again);
    wait_pads(vid, pid, 2);
    CHECK(attached(j), "%s", kind);
    HRESULT hr = IDirectInputDevice8_Acquire(j);
    CHECK(hr == DI_OK, "%s: plugged in again, Acquire = %#lx", kind, (unsigned long)hr);
    if (hr == DI_OK) {
        cmd("set event3 3000");
        wait_x(j, 3000, __LINE__);
        cmd("set event2 2500");
        cmd("set event3 3001");
        wait_x(j, 3001, __LINE__);
        CHECK_HR(state_x(j, &x), DI_OK);
        CHECK(x == 3001, "%s: X = %ld, the other controller's", kind, x);
    }
    IDirectInputDevice8_Release(j);
    cmd("unplug event2"); cmd("unplug event3");
    wait_pads(vid, pid, 0);
}
static void test_pads(void)
{
    /* PLUG-16: the pedals of a gamepad are its triggers; a wheel stays one */
    cmd("plug event5 gaspad"); cmd("plug event6 wheel");
    wait_pads(0x045e, 0x0b13, 1);
    CHECK(GET_DIDEVICE_TYPE(want.type) == DI8DEVTYPE_GAMEPAD, "gamepad with GAS and BRAKE: %#lx", want.type);
    wait_pads(0x046d, 0xc24f, 1);
    CHECK(GET_DIDEVICE_TYPE(want.type) == DI8DEVTYPE_DRIVING, "wheel: %#lx", want.type);
    cmd("unplug event5"); cmd("unplug event6");
    wait_pads(0x045e, 0x0b13, 0); wait_pads(0x046d, 0xc24f, 0);

    /* PLUG-2, PLUG-19: a controller alone */
    cmd("plug event1 stick");
    wait_pads(0x046d, 0xc215, 1);
    IDirectInputDevice8A *j = device();
    DWORD id = joystick_id(j);
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL };
    CHECK(id < 16 && joyGetPosEx(id, &ji) == JOYERR_NOERROR, "DIPROP_JOYSTICKID %lu is not joyGetPosEx's", id);
    for (int i = 0; i < 2; i++) {
        CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
        cmd("unplug event1");
        lost(j, __LINE__);
        CHECK(joystick_id(j) == id, "unplugged: DIPROP_JOYSTICKID %lu, not %lu", joystick_id(j), id);
        cmd("plug event1 stick");
        wait_pads(0x046d, 0xc215, 1);
    }
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    cmd("set event1 7000");
    wait_x(j, 7000, __LINE__);
    CHECK(joystick_id(j) == id, "plugged in again: DIPROP_JOYSTICKID %lu, not %lu", joystick_id(j), id);
    IDirectInputDevice8_Release(j);
    cmd("unplug event1");
    wait_pads(0x046d, 0xc215, 0);

    /* two equal ones: on the interfaces of one receiver (one USB device), and with Bluetooth addresses */
    test_twins("receiver", 0x045e, 0x0719, "usb/1-7/1-7:1.0/input/input20", "usb/1-7/1-7:1.2/input/input21", "usb/1-7/1-7:1.0/input/input22");
    test_twins("bluetooth", 0x054c, 0x09cc, "devices/virtual/misc/uhid/0005:054C:09CC.0003/input/input30 a0:b1:c2:d3:e4:01",
               "devices/virtual/misc/uhid/0005:054C:09CC.0004/input/input31 a0:b1:c2:d3:e4:02",
               "devices/virtual/misc/uhid/0005:054C:09CC.0005/input/input32 a0:b1:c2:d3:e4:01");
}

/* ---- force feedback: the synthetic stick writes down what it is told */
static int told(const char *what)
{
    int n = 0;
    for (const char *p = file_text("input/event1.ff"); (p = strstr(p, what)); p++) n++;
    return n;
}
static BOOL (WINAPI *input)(HWND, int, int, int);
static IDirectInputDevice8A *stick;
static IDirectInputEffect *pull;
static int stops;
/* the pad has been told once since then that the force ends (without a DirectInput call of the program) */
#define STOPPED(what) do { int n_ = told("play 0 0\n") - stops; CHECK(n_ == 1, "%s %d: %d stops", what, i, n_); } while (0)
static void start_for(HWND h)                      /* h has the keyboard focus and the stick, which pulls */
{
    IDirectInputDevice8_Unacquire(stick);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(stick, h, DISCL_EXCLUSIVE | DISCL_FOREGROUND), DI_OK);
    input(h, 5, 1, 0);
    CHECK_HR(IDirectInputDevice8_Acquire(stick), DI_OK);
    CHECK_HR(IDirectInputEffect_Start(pull, 1, 0), DI_OK);
    stops = told("play 0 0\n");
}
static WNDPROC static_proc;
static LRESULT CALLBACK starts_late(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DESTROY) start_for(h);
    return CallWindowProcA(static_proc, h, m, wp, lp);
}
static void test_force(void)
{
    input = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaTestHostInput");
    HWND w[2];
    for (int i = 0; i < 2; i++) w[i] = CreateWindowA("static", "dinput", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    cmd("plug event1 stick");
    wait_pads(0x046d, 0xc215, 1);

    /* PLUG-17 */
    CHECK(joySetCapture(w[1], 0, 1000, FALSE) == JOYERR_NOERROR, "first");
    DestroyWindow(w[1]);
    MMRESULT mr = joySetCapture(w[0], 0, 1000, FALSE);
    CHECK(mr == JOYERR_NOERROR, "the first window is gone: %u", mr);
    mr = joySetCapture(w[0], 0, 1000, FALSE);
    CHECK(mr == JOYERR_NOCANDO, "captured: %u", mr);
    CHECK(joyReleaseCapture(0) == JOYERR_NOERROR, "release");

    IDirectInputDevice8A *j = device();
    DIPROPDWORD p = { { sizeof p, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 5000 };
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_FFGAIN, &p.diph), DI_OK);
    p.dwData = DIPROPAUTOCENTER_OFF;
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_AUTOCENTER, &p.diph), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(j, w[0], DISCL_EXCLUSIVE | DISCL_BACKGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    DWORD axes[1] = { DIJOFS_X }; LONG to[1] = { 1 };
    DICONSTANTFORCE cf = { 5000 };
    DIEFFECT e = { sizeof e, DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, INFINITE, 0, DI_FFNOMINALMAX, DIEB_NOTRIGGER, 0, 1, axes, to, NULL, sizeof cf, &cf, 0 };
    IDirectInputEffect *f = NULL;
    CHECK_HR(IDirectInputDevice8_CreateEffect(j, &GUID_ConstantForce, &e, &f, NULL), DI_OK);
    if (!f) return;

    /* PLUG-10: Unacquire ends the force, and the effect can be started again afterwards */
    CHECK_HR(IDirectInputEffect_Start(f, 1, 0), DI_OK);
    CHECK(told("play 0 1\n") == 1 && !told("play 0 0\n"), "Start: %s", text);
    CHECK_HR(IDirectInputDevice8_Unacquire(j), DI_OK);
    CHECK(told("play 0 0\n") == 1, "Unacquire: %s", text);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    DWORD st = 99;
    CHECK_HR(IDirectInputEffect_GetEffectStatus(f, &st), DI_OK);
    CHECK(st == 0, "status after Unacquire: %#lx", st);
    CHECK_HR(IDirectInputEffect_Start(f, 1, 0), DI_OK);
    CHECK(told("play 0 1\n") == 2, "Start again: %s", text);
    CHECK_HR(IDirectInputDevice8_Unacquire(j), DI_OK);

    /* the keyboard focus goes to another program: the force ends without a call of this one, which then loses the device */
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(j, w[0], DISCL_EXCLUSIVE | DISCL_FOREGROUND), DI_OK);
    CHECK(input && input(w[0], 5, 1, 0), "TitaniaTestHostInput");
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    CHECK_HR(IDirectInputEffect_Start(f, 1, 0), DI_OK);
    stops = told("play 0 0\n");
    LONG x;
    /* it leaves another window of the program: this one is still active */
    HWND splash = CreateWindowA("static", "splash", WS_POPUP | WS_VISIBLE | WS_DISABLED, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    SetActiveWindow(w[0]);
    CHECK(GetActiveWindow() == w[0], "%p", (void *)GetActiveWindow());
    input(splash, 5, 0, 0);
    CHECK_HR(state_x(j, &x), DI_OK);
    CHECK(told("play 0 0\n") == stops, "focus out of another window: %s", text);
    DestroyWindow(splash);
    input(w[0], 5, 0, 0);
    CHECK(told("play 0 0\n") > stops, "Alt+Tab: %s", text);
    CHECK_HR(IDirectInputEffect_Start(f, 1, 0), DIERR_NOTEXCLUSIVEACQUIRED);
    CHECK_HR(state_x(j, &x), DIERR_INPUTLOST);
    CHECK_HR(state_x(j, &x), DIERR_NOTACQUIRED);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DIERR_OTHERAPPHASPRIO);
    input(w[0], 5, 1, 0);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    CHECK_HR(state_x(j, &x), DI_OK);
    /* back before the program looked: acquired again, not lost a second time */
    input(w[0], 5, 0, 0); input(w[0], 5, 1, 0);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    CHECK_HR(state_x(j, &x), DI_OK);

    /* the program gives up the active window itself, before the focus leaves it */
    static const int away[] = { SW_MINIMIZE, SW_HIDE };
    stick = j; pull = f;
    for (int i = 0; i < 2; i++) {
        start_for(w[0]);
        ShowWindow(w[0], away[i]);
        CHECK(GetActiveWindow() != w[0], "ShowWindow %d", away[i]);
        input(w[0], 5, 0, 0);
        STOPPED("ShowWindow");
        ShowWindow(w[0], SW_RESTORE);
    }
    /* the window is destroyed and another one gets active; the second one was active again in its WM_DESTROY */
    for (int i = 0; i < 2; i++) {
        w[1] = CreateWindowA("static", "game", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        if (i) static_proc = (WNDPROC)SetWindowLongPtrA(w[1], GWLP_WNDPROC, (LONG_PTR)starts_late);
        else start_for(w[1]);
        DestroyWindow(w[1]);
        STOPPED("destroyed");
    }
    /* the program makes another of its windows the active one (DINV-8) */
    w[1] = CreateWindowA("static", "dialog", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    for (int i = 0; i < 3; i++) {
        start_for(w[0]);
        if (i == 0) SetActiveWindow(w[1]); else if (i == 1) SetForegroundWindow(w[1]); else SetFocus(w[1]);
        CHECK(GetActiveWindow() == w[1], "the other window is not active: %d", i);
        STOPPED("another window active");
    }
    DestroyWindow(w[1]);
    start_for(w[0]);
    CHECK_HR(IDirectInputEffect_Stop(f), DI_OK);

    /* PLUG-18: evdev takes 1 to 32767 ms, 0 is endless */
    static const struct { DWORD us, n; const char *upload, *play; } len[] = {
        { 500, 1, "len 1 ", "play 0 1\n" }, { 32767000, 1, "len 32767 ", "play 0 1\n" }, { 100000000, 2, "len 25000 ", "play 0 8\n" } };
    for (int i = 0; i < 3; i++) {
        e.dwDuration = len[i].us;
        int up = told(len[i].upload), play = told(len[i].play);
        CHECK_HR(IDirectInputEffect_SetParameters(f, &e, DIEP_DURATION), DI_OK);
        CHECK_HR(IDirectInputEffect_Start(f, len[i].n, 0), DI_OK);
        CHECK(told(len[i].upload) == up + 1 && told(len[i].play) == play + 1, "%lu us, %lu times: %s", len[i].us, len[i].n, text);
        CHECK_HR(IDirectInputEffect_Stop(f), DI_OK);
    }
    /* a fade out belongs to the end only: such an effect is not put together from several */
    DIENVELOPE env = { sizeof env, 0, 0, 0, 1000000 };
    e.lpEnvelope = &env;
    CHECK_HR(IDirectInputEffect_SetParameters(f, &e, DIEP_ENVELOPE), DI_OK);
    CHECK(told("len 32767 ") == 2, "fade: %s", text);
    e.lpEnvelope = NULL;
    CHECK_HR(IDirectInputEffect_SetParameters(f, &e, DIEP_ENVELOPE), DI_OK);

    /* plugged in again: the controller has forgotten the effect, the gain and the auto-centre setting */
    cmd("unplug event1");
    lost(j, __LINE__);
    int gain = told("gain 32767\n"), center = told("autocenter 0\n"), up = told("upload 0 ");
    cmd("plug event1 stick");
    wait_pads(0x046d, 0xc215, 1);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    CHECK(told("gain 32767\n") == gain + 1 && told("autocenter 0\n") == center + 1, "after the replug: %s", text);
    CHECK_HR(IDirectInputEffect_GetEffectStatus(f, &st), DI_OK);
    CHECK(st == 0, "status after the replug: %#lx", st);
    CHECK_HR(IDirectInputEffect_Start(f, 1, 0), DI_OK);
    CHECK(told("upload 0 ") == up + 1, "Start after the replug: %s", text);
    /* the last window is destroyed */
    stops = told("play 0 0\n");
    DestroyWindow(w[0]);
    int i = 2;
    STOPPED("destroyed");
    IDirectInputEffect_Release(f);
    IDirectInputDevice8_Release(j);
}

/* ---- PLUG-11: the synthetic HID pad takes no report until it is told to */
#define REPORTS 4096
static OVERLAPPED ov[REPORTS];
static HANDLE hid;
static uint32_t sent;                              /* number of the next report */
static DWORD write_ms = INFINITE;                  /* the quickest WriteFile whose report had to wait: a busy PC delays one, not all */
static DWORD WINAPI watchdog(void *done)
{
    if (WaitForSingleObject(done, 2000) == WAIT_TIMEOUT) {
        printf("FAIL: WriteFile with an OVERLAPPED waits for the device (report %u)\n", sent);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 3);
    }
    return 0;
}
static void open_pad(void)
{
    GUID g;
    HidD_GetHidGuid(&g);
    HDEVINFO set = SetupDiGetClassDevsW(&g, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    SP_DEVICE_INTERFACE_DATA i = { sizeof i };
    BYTE buf[1024];
    SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (void *)buf;
    det->cbSize = sizeof *det;
    hid = INVALID_HANDLE_VALUE;
    for (DWORD n = 0; hid == INVALID_HANDLE_VALUE && SetupDiEnumDeviceInterfaces(set, NULL, &g, n, &i); n++)
        if (SetupDiGetDeviceInterfaceDetailW(set, &i, det, sizeof buf, NULL, NULL) && wcsstr(det->DevicePath, L"vid_1209&pid_0003"))
            hid = CreateFileW(det->DevicePath, GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    SetupDiDestroyDeviceInfoList(set);
    CHECK(hid != INVALID_HANDLE_VALUE, "error %lu", GetLastError());
    if (hid == INVALID_HANDLE_VALUE) exit(1);
}
static BYTE report[4097];
static DWORD put(void)                             /* one report; the error, 0 when it is sent */
{
    memcpy(report + 1, &sent, 4);
    ov[sent].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD n = 0, t = GetTickCount(), e = WriteFile(hid, report, sizeof report, &n, &ov[sent]) ? 0 : GetLastError();
    memset(report, 0xEE, sizeof report);           /* (the buffer is the test's again only later; Titania has its own copy) */
    report[0] = 0;
    t = GetTickCount() - t;
    if (e == ERROR_IO_PENDING) {
        CHECK(ov[sent].Internal == STATUS_PENDING, "report %u: WriteFile came back after the pad took it: %#lx", sent, (unsigned long)ov[sent].Internal);
        if (t < write_ms) write_ms = t;
    }
    sent++;
    return e;
}
static uint32_t fill(void)                         /* until a report has to wait: its number */
{
    HANDLE done = CreateEventA(NULL, TRUE, FALSE, NULL), th = CreateThread(NULL, 0, watchdog, done, 0, NULL);
    DWORD e = 0;
    while (sent < REPORTS - 16 && !(e = put())) ;
    CHECK(e == ERROR_IO_PENDING, "report %u: error %lu", sent - 1, e);
    SetEvent(done);
    WaitForSingleObject(th, INFINITE);
    return sent - 1;
}
static DWORD result(uint32_t i, BOOL wait)         /* the error of report i, 0 when it was sent */
{
    DWORD n = 0;
    if (!wait || WaitForSingleObject(ov[i].hEvent, 3000) == WAIT_OBJECT_0)
        return GetOverlappedResult(hid, &ov[i], &n, FALSE) ? n == sizeof report ? 0 : 1 : GetLastError();
    return WAIT_TIMEOUT;
}
/* the pad has got the reports 0 to n-1 in that order, without the one called `not` */
static void arrived(uint32_t n, uint32_t not, int line)
{
    const char *p = file_text("got");
    char *end;
    uint32_t want_n = 0;
    for (;; p = end) {
        uint32_t v = strtoul(p, &end, 10);
        if (end == p) break;
        if (want_n == not) want_n++;
        if (v != want_n++) { fails++; printf("FAIL line %d: report %u came as number %u\n", line, v, want_n - 1); return; }
    }
    if (want_n != n) { fails++; printf("FAIL line %d: %u reports came, not %u\n", line, want_n, n); }
}
static volatile LONG apcs;
static void CALLBACK written(DWORD e, DWORD n, OVERLAPPED *o) { (void)o; if (!e && n == sizeof report) apcs++; }
static DWORD WINAPI ends_with_write(void *i) { (void)i; return put(); }
static void test_write(void)
{
    open_pad();
    /* at once, in order, and the program sees when it is over */
    uint32_t first = fill();
    CHECK(put() == ERROR_IO_PENDING && put() == ERROR_IO_PENDING, "behind a waiting report");
    CHECK(result(first, FALSE) == ERROR_IO_INCOMPLETE, "%lu", GetLastError());
    /* CancelIoEx takes one out that was not sent, and says so before it returns */
    CHECK(CancelIoEx(hid, &ov[first + 1]), "error %lu", GetLastError());
    CHECK(result(first + 1, FALSE) == ERROR_OPERATION_ABORTED, "cancelled: %lu", GetLastError());
    CHECK(!CancelIoEx(hid, &ov[first + 1]) && GetLastError() == ERROR_NOT_FOUND, "twice: %lu", GetLastError());
    cmd("read 0");
    CHECK(result(first, TRUE) == 0 && result(first + 2, TRUE) == 0, "sent");
    cmd("read 0");
    arrived(first + 3, first + 1, __LINE__);
    uint32_t gone = first + 1;

    /* WriteFileEx: its routine runs when the report is sent */
    fill();
    memcpy(report + 1, &sent, 4);
    CHECK(WriteFileEx(hid, report, sizeof report, &ov[sent], written), "error %lu", GetLastError());
    sent++;
    CHECK(SleepEx(0, TRUE) == 0 && !apcs, "too early");
    cmd("read 0");
    for (int t = 0; t < 600 && !apcs; t++) SleepEx(5, TRUE);
    CHECK(apcs == 1, "%ld", apcs);
    cmd("read 0");
    arrived(sent, gone, __LINE__);

    /* a thread that ends takes its report along */
    fill();
    HANDLE th = CreateThread(NULL, 0, ends_with_write, NULL, 0, NULL);
    DWORD e = 0;
    WaitForSingleObject(th, 3000);
    GetExitCodeThread(th, &e);
    CHECK(e == ERROR_IO_PENDING && result(sent - 1, TRUE) == ERROR_OPERATION_ABORTED, "thread: %lu, %lu", e, GetLastError());

    /* unplugged while reports wait */
    uint32_t last = sent - 2;
    cmd("drop");
    e = result(last, TRUE);
    CHECK(e == ERROR_DEVICE_NOT_CONNECTED, "unplugged: %lu", e);
    CloseHandle(hid);

    /* the last CloseHandle: what was written before still goes out */
    open_pad();
    uint32_t from = sent;
    fill(); put();
    uint32_t n = sent - from;
    cmd("read 100");
    CloseHandle(hid);
    CHECK(WaitForSingleObject(ov[sent - 1].hEvent, 0) == WAIT_OBJECT_0 && ov[sent - 1].Internal == 0, "closed: %#lx", (unsigned long)ov[sent - 1].Internal);
    cmd("read 0");
    uint32_t have = 0;
    for (char *p = strtok((char *)file_text("got"), " \n"); p; p = strtok(NULL, " \n")) have += strtoul(p, NULL, 10) >= from;
    CHECK(have == n, "%u of %u reports came", have, n);
    CHECK(write_ms < 500, "each WriteFile took %lu ms or more", write_ms);
}
/* the pad is slower than the program: CloseHandle sends for a limited time (5 s, here 100 ms), the rest is cancelled */
static void test_close(void)
{
    open_pad();
    uint32_t first = fill();
    for (int i = 0; i < 20; i++) put();
    cmd("read 1000");
    CloseHandle(hid);
    CHECK(ov[first].Internal == 0, "the report on its way: %#lx", (unsigned long)ov[first].Internal);
    for (uint32_t i = first + 1; i < sent; i++)
        CHECK(WaitForSingleObject(ov[i].hEvent, 0) == WAIT_OBJECT_0 && ov[i].Internal == 0xC0000120u /* STATUS_CANCELLED */,
              "report %u of %u: %#lx", i, sent, (unsigned long)ov[i].Internal);
    cmd("read 0");
    arrived(first + 1, ~0u, __LINE__);
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    dir = argv[2];
    DirectInput8Create(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL);
    if (!di) { printf("FAIL: DirectInput8Create\n"); return 1; }
    if (!strcmp(argv[1], "pads")) test_pads();
    if (!strcmp(argv[1], "force")) test_force();
    if (!strcmp(argv[1], "write")) test_write();
    if (!strcmp(argv[1], "close")) test_close();
    cmd("quit");
    if (!fails) printf("TEST_DINPUT_REPLUG_1440 OK\n");
    return fails != 0;
}
