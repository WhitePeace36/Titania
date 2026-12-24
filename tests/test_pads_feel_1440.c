/* What a player feels in the hands and hears from a MIDI keyboard.
 *  - CTL-101: the direction of a DirectInput force went to Linux turned by 180 degrees: a wheel pulled to the wrong side
 *  - CTL-105: while the motors of one pad were written (Steam's virtual pads: until Steam answers) no pad was read
 *  - CTL-106: a D-pad made of buttons kept the direction it had before Unacquire; it shared its state with ABS_HAT1
 *  - CTL-107: SetParameters played an effect again that had ended by itself
 *  - CTL-108: the low FF_GAIN of a program stayed for the next one
 *  - CTL-113: Acquire overwrote an event that came while it read the pad
 *  - CTL-117: a keyboard's notes after the first came without their status byte; a 14 bit controller or an NRPN did not come
 *  - HPM-1: a FOREGROUND device that nobody asked while another window was active kept what was held when the player left
 *  - PDV-1: the same for a key or a mouse button released over a splash screen of another thread; PDV-2: a dialog opened then
 *  - HPM-9: a thread that read the pad while another one acquired it saw all axes 0
 *
 * usage: test_pads_feel_1440.exe force|dpad|acquire|lost DIR   (tests/fake_dinput.py DIR, TITANIA_INPUT_DIR=DIR/input;
 *                                                         acquire, lost: TITANIA_TEST_HOOKS=1)
 *        test_pads_feel_1440.exe motors FILE   (LD_PRELOAD=fake_evdev.so, TT_FAKE_PAD=FILE, TITANIA_INPUT_DIR: its folder)
 *        test_pads_feel_1440.exe midi          (tests/fake_asound.c as libasound.so.2 in LD_LIBRARY_PATH) */
#define _WIN32_WINNT 0x0A00
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#include <windows.h>
#include <mmsystem.h>
#include <dinput.h>
#include <xinput.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "thread_wakes.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (want)) { fails++; printf("FAIL line %d: %s = %#lx, not %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); } } while (0)

static const char *dir;
static const char *host(const char *name)
{
    static char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s%s", dir, name);
    for (char *q = p; *q; q++) if (*q == '/') *q = '\\';
    return p;
}
static void put_file(const char *name, const char *data)
{
    HANDLE f = CreateFileA(host(name), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, data, (DWORD)strlen(data), &w, NULL), "%s", name);
    CloseHandle(f);
}
static void cmd(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt); int n = vsnprintf(line, sizeof line - 3, fmt, ap); va_end(ap);
    strcpy(line + n, " .");
    put_file("/cmd", line);
    for (int t = 0; t < 3000 && GetFileAttributesA(host("/cmd")) != INVALID_FILE_ATTRIBUTES; t++) Sleep(1);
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
static int count(const char *name, const char *what)
{
    int n = 0;
    for (const char *p = file_text(name); (p = strstr(p, what)); p++) n++;
    return n;
}
static const char *last(const char *name, const char *what)   /* the last line that begins with it */
{
    char *l = NULL;
    file_text(name);
    for (char *p = text; (p = strstr(p, what)); p++) if (p == text || p[-1] == '\n') l = p;
    if (l && strchr(l, '\n')) *strchr(l, '\n') = 0;
    return l ? l : "";
}

/* ---- DirectInput */
static IDirectInput8A *di;
static struct { DWORD product; GUID guid; BOOL there; } pad;
static BOOL CALLBACK on_device(const DIDEVICEINSTANCEA *i, void *ctx)
{
    (void)ctx;
    if (i->guidProduct.Data1 == pad.product) { pad.guid = i->guidInstance; pad.there = TRUE; }
    return DIENUM_CONTINUE;
}
static void plug(const char *node, const char *kind, DWORD vid, DWORD pid)
{
    DirectInput8Create(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL);
    if (!di) { printf("FAIL: DirectInput8Create\n"); exit(1); }
    cmd("plug %s %s", node, kind);
    pad.product = vid | pid << 16;
    for (int t = 0; t < 600 && !pad.there; t++) {
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, on_device, NULL, DIEDFL_ATTACHEDONLY);
        if (!pad.there) Sleep(5);
    }
    if (!pad.there) { printf("FAIL: the pad does not come\n"); exit(1); }
}
static IDirectInputDevice8A *device(void)
{
    IDirectInputDevice8A *j = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, &pad.guid, &j, NULL), DI_OK);
    if (!j) exit(1);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &c_dfDIJoystick2), DI_OK);
    return j;
}
static DIJOYSTATE2 state(IDirectInputDevice8A *j)
{
    DIJOYSTATE2 s;
    memset(&s, 0x55, sizeof s);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(j, sizeof s, &s), DI_OK);
    return s;
}
static BOOL pov_becomes(IDirectInputDevice8A *j, int i, DWORD want)
{
    for (int t = 0; t < 200; t++) { if (state(j).rgdwPOV[i] == want) return TRUE; Sleep(5); }
    return FALSE;
}

#define FF "/input/event1.ff"
static DWORD xy[2] = { DIJOFS_X, DIJOFS_Y }, y_only[1] = { DIJOFS_Y }, y_id[1] = { DIDFT_ABSAXIS | DIDFT_MAKEINSTANCE(1) };
static void test_force(void)
{
    static const struct { DWORD flags, n, *axes; LONG d[2]; int deg100; } dirs[] = {
        /* linux/input.h: "0 deg -> 0x0000 (down), 90 deg -> 0x4000 (left), 180 deg -> 0x8000 (up), 270 deg -> 0xC000 (right)", where
         * the force pushes to. DirectInput: where it comes from, 9000 is east (+x): the same number. Windows 26100 recorded
         * (dinput:force_feedback, a PID wheel): spherical 3000 is 0x55 of 256 = 120 degrees, polar 9000 0x3f, cartesian 6000,7000 0x63 */
        { DIEFF_CARTESIAN, 1, xy, { 1 }, 9000 }, { DIEFF_CARTESIAN, 1, xy, { -1 }, 27000 }, { DIEFF_CARTESIAN, 1, xy, { 0 }, 9000 },
        { DIEFF_SPHERICAL, 1, xy, { 0 }, 9000 },
        { DIEFF_CARTESIAN, 2, xy, { 1, 0 }, 9000 }, { DIEFF_CARTESIAN, 2, xy, { -1, 0 }, 27000 },
        { DIEFF_CARTESIAN, 2, xy, { 0, -1 }, 0 }, { DIEFF_CARTESIAN, 2, xy, { 0, 1 }, 18000 },
        { DIEFF_CARTESIAN, 2, xy, { 6000, 7000 }, 13940 },
        { DIEFF_POLAR, 2, xy, { 9000, 0 }, 9000 }, { DIEFF_POLAR, 2, xy, { 0, 0 }, 0 }, { DIEFF_POLAR, 2, xy, { 18000, 0 }, 18000 },
        { DIEFF_POLAR, 2, xy, { -9000, 0 }, 27000 }, { DIEFF_POLAR, 2, xy, { 45000, 0 }, 9000 }, { DIEFF_POLAR, 2, xy, { -216009000, 0 }, 27000 },
        { DIEFF_SPHERICAL, 2, xy, { 3000, 0 }, 12000 }, { DIEFF_SPHERICAL, 2, xy, { 0, 0 }, 9000 }, { DIEFF_SPHERICAL, 2, xy, { -12000, 0 }, 33000 },
        /* one axis that is y: the force is along it */
        { DIEFF_CARTESIAN, 1, y_only, { 1 }, 18000 }, { DIEFF_CARTESIAN, 1, y_only, { -1 }, 0 }, { DIEFF_SPHERICAL, 1, y_only, { 0 }, 18000 },
        { DIEFF_CARTESIAN | DIEFF_OBJECTIDS, 1, y_id, { 1 }, 18000 },
    };
    plug("event1", "stick", 0x046d, 0xc215);
    HWND w = CreateWindowA("static", "game", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    IDirectInputDevice8A *j = device();
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(j, w, DISCL_EXCLUSIVE | DISCL_BACKGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    DICONSTANTFORCE cf = { 5000 };
    DIPERIODIC per = { 5000, 0, 0, 20000 };
    DIRAMPFORCE ramp = { 1000, 5000 };
    DICONDITION cond[2] = { { 0, 5000, 5000, 10000, 10000, 0 }, { 0, 5000, 5000, 10000, 10000, 0 } };
    LONG d[2] = { 1, 0 };
    DIEFFECT e = { sizeof e, DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, INFINITE, 0, DI_FFNOMINALMAX, DIEB_NOTRIGGER, 0, 1, xy, d, NULL, sizeof cf, &cf, 0 };
    IDirectInputEffect *f = NULL;

    /* CTL-108: whatever gain the last program left, the first effect is played with the full one */
    CHECK_HR(IDirectInputDevice8_CreateEffect(j, &GUID_ConstantForce, &e, &f, NULL), DI_OK);
    if (!f) return;
    CHECK(!strncmp(file_text(FF), "gain 65535\nupload 0 ", 20), "%s", text);

    /* CTL-101 */
    for (unsigned i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        e.dwFlags = dirs[i].flags | (dirs[i].flags & DIEFF_OBJECTIDS ? 0 : DIEFF_OBJECTOFFSETS);
        e.cAxes = dirs[i].n; e.rgdwAxes = dirs[i].axes; memcpy(d, dirs[i].d, sizeof d);
        CHECK_HR(IDirectInputEffect_SetParameters(f, &e, DIEP_AXES | DIEP_DIRECTION | DIEP_TYPESPECIFICPARAMS), DI_OK);
        int got = -1;
        sscanf(last(FF, "upload "), "upload 0 type 82 dir %d", &got);
        int want = (int)(dirs[i].deg100 * 65536LL / 36000);
        CHECK(got == want, "row %u: direction %d, not %d", i, got, want);
    }
    e.dwFlags = DIEFF_SPHERICAL | DIEFF_OBJECTOFFSETS; e.cAxes = 2; e.rgdwAxes = xy; d[0] = 3000; d[1] = 0;
    cf.lMagnitude = -10000;   /* the same direction, the level says the rest */
    CHECK_HR(IDirectInputEffect_SetParameters(f, &e, DIEP_AXES | DIEP_DIRECTION | DIEP_TYPESPECIFICPARAMS), DI_OK);
    CHECK(!strncmp(last(FF, "upload "), "upload 0 type 82 dir 21845 len 0 delay 0 level -32767", 53), "%s", last(FF, "upload "));
    const struct { const GUID *g; void *p; DWORD n; const char *line; } kinds[] = {
        { &GUID_Sine, &per, sizeof per, " type 81 dir 21845 " }, { &GUID_RampForce, &ramp, sizeof ramp, " type 87 dir 21845 " },
        { &GUID_Spring, cond, sizeof cond, " type 83 dir 21845 " }, { &GUID_Damper, cond, sizeof cond, " type 85 dir 21845 " } };
    e.dwDuration = 1000000;
    for (int i = 0; i < 4; i++) {
        IDirectInputEffect *k = NULL;
        e.lpvTypeSpecificParams = kinds[i].p; e.cbTypeSpecificParams = kinds[i].n;
        CHECK_HR(IDirectInputDevice8_CreateEffect(j, kinds[i].g, &e, &k, NULL), DI_OK);
        CHECK(strstr(last(FF, "upload "), kinds[i].line), "%s: %s", kinds[i].line, last(FF, "upload "));
        if (k) IDirectInputEffect_Release(k);
    }

    /* CTL-107: its 20 ms are over (nobody asked GetEffectStatus): new parameters do not play it again */
    e.lpvTypeSpecificParams = &cf; e.cbTypeSpecificParams = sizeof cf; e.dwDuration = 20000;
    DWORD st = 0;
    CHECK_HR(IDirectInputEffect_SetParameters(f, &e, DIEP_DURATION), DI_OK);
    int plays = count(FF, "play 0 1\n");
    CHECK_HR(IDirectInputEffect_Start(f, 1, 0), DI_OK);
    Sleep(60);
    CHECK_HR(IDirectInputEffect_SetParameters(f, &e, DIEP_TYPESPECIFICPARAMS), DI_OK);
    CHECK(count(FF, "play 0 1\n") == plays + 1, "played again: %s", text);
    CHECK_HR(IDirectInputEffect_Start(f, 1, 0), DI_OK);
    Sleep(60);
    CHECK_HR(IDirectInputDevice8_GetForceFeedbackState(j, &st), DI_OK);
    CHECK(st & DIGFFS_STOPPED, "the state after its end: %#lx", st);
    CHECK_HR(IDirectInputEffect_Start(f, 1, 0), DI_OK);
    Sleep(60);
    e.dwDuration = 30000000;   /* it was started with 20 ms */
    CHECK_HR(IDirectInputEffect_SetParameters(f, &e, DIEP_DURATION), DI_OK);
    CHECK(count(FF, "play 0 1\n") == plays + 3, "played again: %s", text);
    CHECK_HR(IDirectInputEffect_Start(f, 1, 0), DI_OK);   /* one that plays is still restarted */
    CHECK_HR(IDirectInputEffect_SetParameters(f, &e, DIEP_TYPESPECIFICPARAMS), DI_EFFECTRESTARTED);
    CHECK(count(FF, "play 0 1\n") == plays + 5, "restarted: %s", text);
    CHECK_HR(IDirectInputEffect_Stop(f), DI_OK);
    IDirectInputEffect_Release(f);

    /* CTL-108: the gain of the object goes with it, unless another one works with the pad */
    IDirectInputDevice8A *other = device();
    DIPROPDWORD p = { { sizeof p, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 2500 };
    CHECK_HR(IDirectInputDevice8_SetProperty(other, DIPROP_FFGAIN, &p.diph), DI_OK);
    CHECK(!strcmp(last(FF, "gain "), "gain 16383"), "%s", last(FF, "gain "));
    IDirectInputDevice8_Release(other);
    CHECK(!strcmp(last(FF, "gain "), "gain 16383"), "the first object still works with the pad: %s", last(FF, "gain "));
    CHECK_HR(IDirectInputDevice8_SendForceFeedbackCommand(j, DISFFC_PAUSE), DI_OK);
    CHECK(!strcmp(last(FF, "gain "), "gain 0"), "%s", last(FF, "gain "));
    IDirectInputDevice8_Release(j);
    CHECK(!strcmp(last(FF, "gain "), "gain 65535"), "after the last release: %s", last(FF, "gain "));

    /* PDR-1: an exclusive Acquire resets the device and sends the object's gain (Windows 26100, dinput:force_feedback expect_acquire),
     * whatever another object left there */
    j = device(); other = device();
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(j, w, DISCL_EXCLUSIVE | DISCL_BACKGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetProperty(j, DIPROP_FFGAIN, &p.diph), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetProperty(other, DIPROP_FFGAIN, &p.diph), DI_OK);
    IDirectInputDevice8_Release(other);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    CHECK(!strcmp(last(FF, "gain "), "gain 16383"), "Acquire after another object's release: %s", last(FF, "gain "));
    static const DWORD off[] = { DISFFC_PAUSE, DISFFC_SETACTUATORSOFF };
    for (int i = 0; i < 2; i++) {
        CHECK_HR(IDirectInputDevice8_SendForceFeedbackCommand(j, off[i]), DI_OK);
        CHECK(!strcmp(last(FF, "gain "), "gain 0"), "command %lu: %s", off[i], last(FF, "gain "));
        CHECK_HR(IDirectInputDevice8_Unacquire(j), DI_OK);
        CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
        CHECK(!strcmp(last(FF, "gain "), "gain 16383"), "Acquire after command %lu: %s", off[i], last(FF, "gain "));
        CHECK_HR(IDirectInputDevice8_GetForceFeedbackState(j, &st), DI_OK);
        CHECK((st & DIGFFS_ACTUATORSON) && !(st & (DIGFFS_PAUSED | DIGFFS_ACTUATORSOFF)), "state after Acquire: %#lx", st);
        /* PDR-2: so does DISFFC_RESET (the same recording, expect_reset and the gain behind it) */
        CHECK_HR(IDirectInputDevice8_SendForceFeedbackCommand(j, off[i]), DI_OK);
        CHECK_HR(IDirectInputDevice8_SendForceFeedbackCommand(j, DISFFC_RESET), DI_OK);
        CHECK(!strcmp(last(FF, "gain "), "gain 16383"), "DISFFC_RESET after command %lu: %s", off[i], last(FF, "gain "));
    }
    IDirectInputDevice8_Release(j);
}

enum { UP = 0x220, DOWN, LEFT, RIGHT };
static void test_dpad(void)
{
    plug("event1", "dpad", 0x1209, 0x0d9a);
    IDirectInputDevice8A *j = device(), *watch = device();   /* watch: has seen what j does not */
    CHECK_HR(IDirectInputDevice8_Acquire(watch), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    cmd("event event1 1 %d 1", DOWN);
    CHECK(pov_becomes(j, 0, 18000), "down: %lu", state(j).rgdwPOV[0]);
    CHECK_HR(IDirectInputDevice8_Unacquire(j), DI_OK);
    cmd("event event1 1 %d 0", DOWN);
    CHECK(pov_becomes(watch, 0, ~0ul), "released: %lu", state(watch).rgdwPOV[0]);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    CHECK(state(j).rgdwPOV[0] == ~0ul, "released before Acquire: %lu", state(j).rgdwPOV[0]);
    cmd("event event1 1 %d 1", RIGHT);
    CHECK(pov_becomes(j, 0, 9000), "right: %lu", state(j).rgdwPOV[0]);
    CHECK_HR(IDirectInputDevice8_Unacquire(j), DI_OK);
    cmd("event event1 1 %d 1", UP);
    CHECK(pov_becomes(watch, 0, 4500), "right and up: %lu", state(watch).rgdwPOV[0]);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    CHECK(state(j).rgdwPOV[0] == 4500, "held at Acquire: %lu", state(j).rgdwPOV[0]);
    cmd("event event1 1 %d 0", RIGHT); cmd("event event1 1 %d 0", UP);
    CHECK(pov_becomes(j, 0, ~0ul), "nothing pressed: %lu", state(j).rgdwPOV[0]);
    IDirectInputDevice8_Release(j); IDirectInputDevice8_Release(watch);
    cmd("unplug event1");

    /* the second POV is the D-pad, the first one is ABS_HAT1 */
    pad.there = FALSE;
    plug("event2", "dpadhat", 0x1209, 0x0d9b);
    j = device();
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    cmd("event event2 1 %d 1", DOWN);
    CHECK(pov_becomes(j, 1, 18000), "D-pad down: %lu", state(j).rgdwPOV[1]);
    cmd("event event2 3 18 1");   /* ABS_HAT1X */
    CHECK(pov_becomes(j, 0, 9000), "HAT1 right: %lu", state(j).rgdwPOV[0]);
    CHECK_HR(IDirectInputDevice8_Unacquire(j), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    CHECK(state(j).rgdwPOV[0] == 9000 && state(j).rgdwPOV[1] == 18000, "%lu %lu", state(j).rgdwPOV[0], state(j).rgdwPOV[1]);
}

static DWORD WINAPI acquire(void *j) { return (DWORD)IDirectInputDevice8_Acquire((IDirectInputDevice8A *)j); }
/* CTL-113: the button is released after Acquire has read the pad and before it uses that */
static void test_acquire(void)
{
    plug("event1", "stick", 0x046d, 0xc215);
    BOOL (WINAPI *hook)(volatile LONG *) = (void *)GetProcAddress(GetModuleHandleA("dinput8.dll"), "TitaniaDinputTest");
    IDirectInputDevice8A *j = device(), *watch = device();
    CHECK_HR(IDirectInputDevice8_Acquire(watch), DI_OK);
    cmd("set event1 40000");
    cmd("event event1 1 %d 1", 0x120);
    for (int t = 0; t < 200 && !state(watch).rgbButtons[0]; t++) Sleep(5);
    CHECK(state(watch).rgbButtons[0] == 0x80, "pressed");
    static volatile LONG gap = 10;
    CHECK(hook && hook(&gap), "TitaniaDinputTest");
    HANDLE th = CreateThread(NULL, 0, acquire, j, 0, NULL);
    for (int t = 0; t < 400 && gap != 11; t++) Sleep(5);
    CHECK(gap == 11, "Acquire between reading and using: %ld", gap);
    /* HPM-9: another thread that reads the device meanwhile saw all axes 0, the upper left corner */
    DIJOYSTATE2 s = state(j);
    CHECK(s.lX == 40000 && s.rgbButtons[0] == 0x80, "while Acquire runs: X = %ld, button %#x", s.lX, s.rgbButtons[0]);
    cmd("event event1 1 %d 0", 0x120);
    for (int t = 0; t < 200 && state(watch).rgbButtons[0]; t++) Sleep(5);
    CHECK(state(watch).rgbButtons[0] == 0, "released");
    gap = 12;
    DWORD hr = 99;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &hr) && hr == DI_OK, "Acquire = %#lx", hr);
    CHECK(state(j).rgbButtons[0] == 0, "the button is stuck");
    hook(NULL);
}

/* ---- XInput: a pad whose motors are slow */
static DWORD (WINAPI *get)(DWORD, XINPUT_STATE *);
static DWORD (WINAPI *set)(DWORD, XINPUT_VIBRATION *);
static BOOL pad_becomes(DWORD error, WORD buttons)
{
    for (int t = 0; t < 200; t++) {
        XINPUT_STATE s = { 0 };
        if (get(0, &s) == error && s.Gamepad.wButtons == buttons) return TRUE;
        Sleep(5);
    }
    return FALSE;
}
static BOOL log_becomes(const char *what, int n)
{
    for (int t = 0; t < 200; t++) { if (count(".log", what) == n) return TRUE; Sleep(5); }
    return FALSE;
}
static DWORD motors(WORD strong, WORD weak) { XINPUT_VIBRATION v = { strong, weak }; return set(0, &v); }
static int motor_threads(void)
{
    static struct thread_wakes t[256];
    int n = thread_wakes_now(t, 256), k = 0;
    for (int i = 0; i < n; i++) k += !strcmp(t[i].name, "tt-motors");
    return n < 1 ? -1 : k;
}
static void test_motors(void)
{
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    get = (void *)GetProcAddress(xi, "XInputGetState");
    set = (void *)GetProcAddress(xi, "XInputSetState");
    CHECK(pad_becomes(0, 0), "the pad");
    CHECK(motor_threads() == 0, "%d threads for motors without vibration", motor_threads());

    /* A is pressed while the write of the motors waits */
    CHECK(motors(0x1111, 1) == 0, "vibration");
    CHECK(pad_becomes(0, XINPUT_GAMEPAD_A), "no button comes while the motors are written");
    CHECK(motor_threads() == 1, "%d threads for motors", motor_threads());
    for (int i = 0; i < 300; i++) motors((WORD)(500 + i), 2);
    motors(0x3333, 7);
    CHECK(count(".log", "upload ") == 1, "%s", text);
    put_file(".go1", "");
    CHECK(log_becomes("upload 13107 7\nplay 0 1\n", 1), "the newest value: %s", text);
    CHECK(!strcmp(file_text(".log"), "gain 65535\nupload 4369 1\nplay 0 1\nupload 13107 7\nplay 0 1\n"), "the newest value only, full gain first (CTL-108): %s", text);
    CHECK(motors(0, 0) == 0 && log_becomes("play 0 0\n", 1), "off: %s", text);

    /* unplugged while the write waits: gone at once, and its descriptor is not closed before the write is back */
    CHECK(motors(0x2222, 1) == 0, "vibration");
    CHECK(pad_becomes(ERROR_DEVICE_NOT_CONNECTED, 0), "unplugged while the motors are written");
    CHECK(motors(1, 1) == ERROR_DEVICE_NOT_CONNECTED, "vibration without a pad");
    CHECK(count(".log", "close") == 0, "%s", text);
    put_file(".go2", "");
    CHECK(log_becomes("close\n", 1), "%s", text);
    CHECK(count(".log", "gain ") == 1 && motor_threads() == 1, "%d threads for motors, %s", motor_threads(), text);
}

/* ---- MIDI input */
static volatile LONG n_in;
static DWORD in[64];
static void CALLBACK on_midi(HMIDIIN h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p2;
    if (msg == MIM_DATA && n_in < 64) { in[n_in] = (DWORD)p1; InterlockedIncrement(&n_in); }
}
static void test_midi(void)
{
    static const DWORD sent[] = { 0x643C90, 0x643D90, 0x643E90, 0xF8, 0x003C90, 0xFE, 0x003D90, 0x1001B0, 0x1101B0, 0x1201B0, 0x05C0, 0x06C0, 0x4000E0, 0x4100E0, 0x64C0 };
    static const DWORD want[] = { 0x643C90, 0x643D90, 0x643E90, 0xF8, 0x003C90, 0xFE, 0x003D90, 0x1001B0, 0x1101B0, 0x1201B0, 0x05C0, 0x06C0, 0x4000E0, 0x4100E0,
        /* NRPN 0x81 = 0x102, controller 1 = 0x183 in 14 bits */
        0x0163B0, 0x0162B0, 0x0206B0, 0x0226B0, 0x0301B0, 0x0321B0,
        /* midiOutLongMsg with running status */
        0x643C90, 0x643D90 };
    enum { WANT = sizeof want / sizeof *want };
    HMIDIIN hi = NULL; HMIDIOUT ho = NULL;
    MIDIOUTCAPSA c = { 0 };
    CHECK(midiInGetNumDevs() == 1 && midiOutGetNumDevs() == 2, "%u inputs, %u outputs", midiInGetNumDevs(), midiOutGetNumDevs());
    CHECK(!midiOutGetDevCapsA(1, &c, sizeof c) && !strcmp(c.szPname, "Fake Keyboard"), "%s", c.szPname);
    CHECK(!midiInOpen(&hi, 0, (DWORD_PTR)on_midi, 0, CALLBACK_FUNCTION) && !midiInStart(hi), "midiInOpen");
    CHECK(!midiOutOpen(&ho, 1, 0, 0, CALLBACK_NULL), "midiOutOpen");
    if (!hi || !ho) return;
    for (unsigned i = 0; i < sizeof sent / sizeof *sent; i++) CHECK(!midiOutShortMsg(ho, sent[i]), "message %u", i);
    char bytes[] = "\x90\x3C\x64\x3D\x64";
    MIDIHDR h = { .lpData = bytes, .dwBufferLength = 5 };
    CHECK(!midiOutPrepareHeader(ho, &h, sizeof h) && !midiOutLongMsg(ho, &h, sizeof h), "midiOutLongMsg");
    for (int t = 0; t < 300 && n_in < WANT; t++) Sleep(5);
    CHECK(n_in == WANT, "%ld messages of %d", n_in, WANT);
    for (int i = 0; i < n_in && i < WANT; i++) CHECK(in[i] == want[i], "message %d: %06lx, not %06lx", i, in[i], want[i]);
    midiOutUnprepareHeader(ho, &h, sizeof h);
    midiInClose(hi); midiOutClose(ho);
}

/* ---- HPM-1: a FOREGROUND device is unacquired when its window goes to the background, also when the program makes no call
 * until it is back. What was released meanwhile stayed pressed, without DIERR_INPUTLOST. */
static BOOL (WINAPI *input)(HWND, int, int, int);
static HWND game, other, apart;
static IDirectInputDevice8A *on_activate;          /* the program that calls Acquire in WM_ACTIVATE and nowhere else */
static LRESULT CALLBACK game_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ACTIVATE && LOWORD(wp) != WA_INACTIVE && on_activate) IDirectInputDevice8_Acquire(on_activate);
    if (m >= WM_NCMOUSEMOVE && m <= WM_NCMBUTTONDBLCLK) return 0;     /* a click on the title bar moves no window (a loop until the button is up) */
    return DefWindowProcA(h, m, wp, lp);
}
static void pump(void) { MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); }
static HWND window(const char *name) { return CreateWindowA("lost1440", name, WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, NULL, NULL); }
static HANDLE idle_go;
static DWORD WINAPI idle_thread(void *ready)       /* has a window and does not look at its messages */
{
    apart = CreateWindowA("lost1440", "apart", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    SetEvent(ready);
    WaitForSingleObject(idle_go, 10000);
    return !DestroyWindow(apart);
}
static DWORD WINAPI steal(void *h) { return SetForegroundWindow(h); }
static HANDLE splash_up, splash_end, splash;
static HWND dialog;
static DWORD WINAPI splash_thread(void *unused)    /* a splash screen with a thread of its own, while the game's thread loads */
{
    (void)unused;
    HWND h = window("splash");
    SetForegroundWindow(h);
    pump();
    SetEvent(splash_up);
    WaitForSingleObject(splash_end, 10000);
    return !DestroyWindow(h);
}
static void away(int way)
{
    HANDLE t;
    switch (way) {
    case 0: SetForegroundWindow(other); break;                                    /* another window of the program */
    case 1: input(game, 5, 0, 0); break;                                          /* another program */
    case 2: ShowWindow(game, SW_MINIMIZE); break;
    case 3: t = CreateThread(NULL, 0, steal, apart, 0, NULL); WaitForSingleObject(t, 5000); CloseHandle(t); break;   /* a third thread; its window never gets active */
    case 4: case 5: case 6: case 7: splash = CreateThread(NULL, 0, splash_thread, NULL, 0, NULL); WaitForSingleObject(splash_up, 5000); if (way == 6) pump(); break;
    }
    if (way == 7) dialog = CreateWindowA("lost1440", "error", WS_POPUP | WS_VISIBLE, 0, 0, 90, 90, game, NULL, NULL, NULL);   /* the game's own, before it looks at its messages */
    CHECK(GetForegroundWindow() != game, "way %d", way);
    if (way >= 3 && way < 6) CHECK(GetActiveWindow() == game, "way %d: this thread was not told yet: %p", way, (void *)GetActiveWindow());
}
static void back(int way)
{
    if (way == 0 || way == 5) SetForegroundWindow(game); else if (way == 2) ShowWindow(game, SW_RESTORE);
    if (way >= 4) { SetEvent(splash_end); WaitForSingleObject(splash, 5000); CloseHandle(splash); }
    if (way == 7) DestroyWindow(dialog);
    if (way == 1 || way == 3 || way == 4 || way == 6) input(game, 5, 1, 0);
    pump();
    CHECK(GetForegroundWindow() == game && GetActiveWindow() == game, "way %d: %p, %p, not %p", way, (void *)GetForegroundWindow(), (void *)GetActiveWindow(), (void *)game);
}
/* lost once, then not acquired, then the device works */
#define LOST(dev, buf, what) do { \
        HRESULT a_ = IDirectInputDevice8_GetDeviceState(dev, sizeof buf, &buf), b_ = IDirectInputDevice8_GetDeviceState(dev, sizeof buf, &buf); \
        CHECK(a_ == DIERR_INPUTLOST && b_ == DIERR_NOTACQUIRED, "%s: %#lx, then %#lx", what, a_, b_); \
        HRESULT c_ = IDirectInputDevice8_Acquire(dev); \
        CHECK(c_ == DI_OK, "%s: Acquire = %#lx", what, c_); \
        CHECK_HR(IDirectInputDevice8_GetDeviceState(dev, sizeof buf, &buf), DI_OK); } while (0)
static void stick_to(IDirectInputDevice8A *watch, int x, int down)
{
    cmd("set event1 %d", x);
    cmd("event event1 1 %d %d", 0x120, down);
    for (int t = 0; t < 400 && (state(watch).lX != x || state(watch).rgbButtons[0] != (down ? 0x80 : 0)); t++) Sleep(5);
    CHECK(state(watch).lX == x && state(watch).rgbButtons[0] == (down ? 0x80 : 0), "a background device sees everything");
}
static int raw_mice(void)
{
    RAWINPUTDEVICE r[8];
    UINT n = 8, k = GetRegisteredRawInputDevices(r, &n, sizeof r[0]);
    int mice = 0;
    for (UINT i = 0; k != (UINT)-1 && i < k; i++) mice += r[i].usUsagePage == 1 && r[i].usUsage == 2;
    return mice;
}
static void test_lost(void)
{
    input = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaTestHostInput");
    WNDCLASSA c = { .lpfnWndProc = game_proc, .lpszClassName = "lost1440", .hCursor = LoadCursorA(NULL, IDC_ARROW) };
    RegisterClassA(&c);
    other = window("other");
    game = window("game");
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    idle_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    splash_up = CreateEventA(NULL, FALSE, FALSE, NULL);
    splash_end = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE idle = CreateThread(NULL, 0, idle_thread, ready, 0, NULL);
    WaitForSingleObject(ready, 5000);
    CHECK(input && input(game, 5, 1, 0), "TitaniaTestHostInput");
    pump();
    plug("event1", "stick", 0x046d, 0xc215);
    IDirectInputDevice8A *watch = device(), *j = device();
    on_activate = device();
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(watch, game, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(j, game, DISCL_NONEXCLUSIVE | DISCL_FOREGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(on_activate, game, DISCL_NONEXCLUSIVE | DISCL_FOREGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(watch), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(on_activate), DI_OK);
    IDirectInputDevice8A *keyb = NULL, *mou = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &keyb, NULL), DI_OK);
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysMouse, &mou, NULL), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(keyb, &c_dfDIKeyboard), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(mou, &c_dfDIMouse), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(keyb, game, DISCL_NONEXCLUSIVE | DISCL_FOREGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(mou, game, DISCL_NONEXCLUSIVE | DISCL_FOREGROUND), DI_OK);
    DIJOYSTATE2 s;
    DIMOUSESTATE r;
    BYTE k[256];
    char what[64];
    for (int i = 0; i < 16; i++) {                  /* each way: released outside, then held all the time */
        int way = i / 2, held = i & 1;
        snprintf(what, sizeof what, "way %d, %s", way, held ? "held" : "released outside");
        stick_to(watch, 50000, 1);
        CHECK(state(j).rgbButtons[0] == 0x80 && state(on_activate).lX == 50000, "%s: before", what);
        BOOL kept = way >= 3 && way < 6;           /* PDV-1: the devices of a window whose thread was not told */
        if (kept) {
            CHECK_HR(IDirectInputDevice8_Acquire(keyb), DI_OK);
            CHECK_HR(IDirectInputDevice8_Acquire(mou), DI_OK);
            input(game, 0, 30, 1);                 /* KEY_A */
            input(game, 3, 0x110, 1);
            keybd_event('C', 0, 0, 0);             /* scan code 0 */
            CHECK_HR(IDirectInputDevice8_GetDeviceState(keyb, sizeof k, k), DI_OK);
            CHECK_HR(IDirectInputDevice8_GetDeviceState(mou, sizeof r, &r), DI_OK);
            CHECK(k[DIK_A] == 0x80 && k[0] == 0x80 && r.rgbButtons[0] == 0x80, "%s: pressed: %#x, %#x, %#x", what, k[DIK_A], k[0], r.rgbButtons[0]);
        }
        away(way);
        if (!held) stick_to(watch, 32000, 0);
        if (kept && !held) { input(other, 0, 30, 0); input(other, 3, 0x110, 0); keybd_event('C', 0, KEYEVENTF_KEYUP, 0); }
        if (kept) { input(other, 0, 48, 1); input(other, 3, 0x111, 1); input(other, 2, 5, 5); }   /* pressed and moved over the other window: not the game's */
        back(way);
        BYTE b = held ? 0x80 : 0;
        LONG x = held ? 50000 : 32000;
        CHECK_HR(IDirectInputDevice8_GetDeviceState(on_activate, sizeof s, &s), DI_OK);
        CHECK(s.rgbButtons[0] == b && s.lX == x, "%s, Acquire in WM_ACTIVATE: %#x, X = %ld", what, s.rgbButtons[0], s.lX);
        if (kept) {
            CHECK_HR(IDirectInputDevice8_GetDeviceState(keyb, sizeof k, k), DI_OK);
            CHECK_HR(IDirectInputDevice8_GetDeviceState(mou, sizeof r, &r), DI_OK);
            CHECK(k[DIK_A] == b && k[0] == b && r.rgbButtons[0] == b, "%s: %#x, %#x, %#x", what, k[DIK_A], k[0], r.rgbButtons[0]);
            CHECK(!k[DIK_B] && !r.rgbButtons[1] && !r.lX, "%s: input of the other window: %#x, %#x, %ld", what, k[DIK_B], r.rgbButtons[1], r.lX);
            input(game, 0, 48, 0); input(game, 3, 0x111, 0);
            if (held) { input(game, 0, 30, 0); input(game, 3, 0x110, 0); keybd_event('C', 0, KEYEVENTF_KEYUP, 0); }
            IDirectInputDevice8_Unacquire(keyb);
            IDirectInputDevice8_Unacquire(mou);
        }
        if (!kept) LOST(j, s, what);
        else CHECK_HR(IDirectInputDevice8_GetDeviceState(j, sizeof s, &s), DI_OK);   /* its thread was not told: not lost, but true */
        CHECK(s.rgbButtons[0] == b && s.lX == x, "%s: %#x, X = %ld", what, s.rgbButtons[0], s.lX);
        CHECK(state(watch).rgbButtons[0] == b, "%s, background", what);
    }
    IDirectInputDevice8_Release(keyb);
    IDirectInputDevice8_Release(mou);
    /* what is no loss: the focus in a child window, the focus that leaves another window of the program */
    HWND child = CreateWindowA("lost1440", "page", WS_CHILD | WS_VISIBLE, 0, 0, 50, 50, game, NULL, NULL, NULL);
    SetFocus(child);
    CHECK(GetFocus() == child, "%p", (void *)GetFocus());
    input(other, 5, 0, 0);
    pump();
    stick_to(watch, 1234, 0);
    CHECK(state(j).lX == 1234, "the window is still active: X = %ld", state(j).lX);

    /* DINR-6: a force ends when another window of the program gets active */
    IDirectInputDevice8A *pull = device();
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(pull, game, DISCL_EXCLUSIVE | DISCL_FOREGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(pull), DI_OK);
    LONG to[1] = { 1 };
    DICONSTANTFORCE cf = { 5000 };
    DIEFFECT e = { sizeof e, DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, INFINITE, 0, DI_FFNOMINALMAX, DIEB_NOTRIGGER, 0, 1, xy, to, NULL, sizeof cf, &cf, 0 };
    IDirectInputEffect *f = NULL;
    CHECK_HR(IDirectInputDevice8_CreateEffect(pull, &GUID_ConstantForce, &e, &f, NULL), DI_OK);
    CHECK_HR(f ? IDirectInputEffect_Start(f, 1, 0) : E_FAIL, DI_OK);
    int stops = count("/input/event1.ff", "play 0 0\n");
    away(0);
    int ended = count("/input/event1.ff", "play 0 0\n") - stops;
    CHECK(ended == 1, "the force goes on: %d", ended);
    back(0);
    if (f) IDirectInputEffect_Release(f);
    IDirectInputDevice8_Release(pull);

    /* keyboard and mouse */
    IDirectInputDevice8A *kb = NULL, *mouse = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kb, NULL), DI_OK);
    CHECK_HR(IDirectInput8_CreateDevice(di, &GUID_SysMouse, &mouse, NULL), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(kb, &c_dfDIKeyboard), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetDataFormat(mouse, &c_dfDIMouse), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(kb, game, DISCL_NONEXCLUSIVE | DISCL_FOREGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(mouse, game, DISCL_EXCLUSIVE | DISCL_FOREGROUND), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(kb), DI_OK);
    CHECK_HR(IDirectInputDevice8_Acquire(mouse), DI_OK);
    BYTE keys[256] = { 0 };
    DIMOUSESTATE ms = { 0 };
    input(game, 4, 1, 0);
    input(game, 0, 30, 1);                         /* KEY_A */
    input(game, 3, 0x110, 1);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(kb, sizeof keys, keys), DI_OK);
    CHECK_HR(IDirectInputDevice8_GetDeviceState(mouse, sizeof ms, &ms), DI_OK);
    CHECK(keys[DIK_A] == 0x80 && ms.rgbButtons[0] == 0x80, "pressed: %#x, %#x", keys[DIK_A], ms.rgbButtons[0]);
    POINT p, q;
    GetCursorPos(&p); input(game, 2, 9, 0); GetCursorPos(&q);
    CHECK(q.x == p.x + 9, "the exclusive mouse has the pointer: %ld, %ld", p.x, q.x);
    away(0);
    pump();
    input(other, 4, 1, 0);
    GetCursorPos(&p); input(other, 2, 9, 0); GetCursorPos(&q);
    CHECK(q.x == p.x, "the pointer is still held in the other window: %ld, %ld", p.x, q.x);
    input(other, 0, 30, 0);
    input(other, 3, 0x110, 0);
    back(0);
    LOST(kb, keys, "keyboard");
    LOST(mouse, ms, "mouse");
    CHECK(keys[DIK_A] == 0 && ms.rgbButtons[0] == 0, "stuck: %#x, %#x", keys[DIK_A], ms.rgbButtons[0]);
    /* lost, then given back or released: the raw input that belongs to it ends as well */
    CHECK(raw_mice() == 1, "acquired: %d", raw_mice());
    away(1);
    CHECK_HR(IDirectInputDevice8_Unacquire(mouse), DI_NOEFFECT);
    CHECK(raw_mice() == 0, "Unacquire after the loss: %d", raw_mice());
    back(1);
    CHECK_HR(IDirectInputDevice8_Acquire(mouse), DI_OK);
    away(1);
    IDirectInputDevice8_Release(mouse);
    CHECK(raw_mice() == 0, "Release after the loss: %d", raw_mice());
    back(1);
    IDirectInputDevice8_Release(kb);
    SetEvent(idle_go);
    WaitForSingleObject(idle, 5000);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2 || (strcmp(argv[1], "midi") && argc < 3)) { printf("usage: see the source\n"); return 2; }
    dir = argv[2];
    if (!strcmp(argv[1], "force")) test_force();
    if (!strcmp(argv[1], "dpad")) test_dpad();
    if (!strcmp(argv[1], "acquire")) test_acquire();
    if (!strcmp(argv[1], "lost")) test_lost();
    if (!strcmp(argv[1], "motors")) test_motors();
    if (!strcmp(argv[1], "midi")) test_midi();
    if (di) cmd("quit");
    if (!fails) printf("TEST_PADS_FEEL_1440 OK\n");
    return fails != 0;
}
