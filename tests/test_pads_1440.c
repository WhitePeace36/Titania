/* XInput and the kinds of controllers, with the devices of tests/fake_controllers.py.
 *  - PLUG-1: a pad whose right stick is ABS_Z/ABS_RZ and whose triggers are ABS_GAS/ABS_BRAKE (Android's layout, most pads
 *    over Bluetooth) or buttons had both triggers half pressed at rest, its right stick and triggers did nothing
 *  - PLUG-3: flight sticks, wheels and pedals took the four users of XInput
 *  - PLUG-9: a pad that came when all four users were taken never got one that became free
 *  - PLUG-12: every input device was opened to learn that it is no controller, and closed again: 8 ms and more each
 *  - PLUG-13: after SYN_DROPPED older events were applied over the state read from the device: a button stayed pressed
 *
 * usage: test_pads_1440.exe DIR   (tests/fake_controllers.py DIR, TITANIA_INPUT_DIR=DIR/input, TITANIA_SYSFS=DIR) */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <xinput.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

static const char *dir;
static DWORD (WINAPI *get)(DWORD, XINPUT_STATE *);
static DWORD (WINAPI *key)(DWORD, DWORD, XINPUT_KEYSTROKE *);

static void step(int n)
{
    char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s/go%d", dir, n);
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "%s", p);
    CloseHandle(h);
}
static int devices(void)   /* controllers of every kind: raw input lists them all, after a mouse and a keyboard */
{
    RAWINPUTDEVICELIST l[32]; UINT n = 32;
    return (int)GetRawInputDeviceList(l, &n, sizeof *l) - 2;
}
static BOOL devices_become(int n)
{
    for (int i = 0; i < 200; i++) { if (devices() == n) return TRUE; Sleep(10); }
    return FALSE;
}
static char shown[128];
static const char *state(DWORD user)   /* "buttons LT RT LX,LY RX,RY" */
{
    XINPUT_STATE s;
    DWORD r = get(user, &s);
    if (r) snprintf(shown, sizeof shown, "error %lu", r);
    else snprintf(shown, sizeof shown, "%04x %d %d %d,%d %d,%d", s.Gamepad.wButtons, s.Gamepad.bLeftTrigger, s.Gamepad.bRightTrigger,
                  s.Gamepad.sThumbLX, s.Gamepad.sThumbLY, s.Gamepad.sThumbRX, s.Gamepad.sThumbRY);
    return shown;
}
static BOOL becomes(DWORD user, const char *want)
{
    for (int i = 0; i < 100; i++) { if (!strcmp(state(user), want)) return TRUE; Sleep(10); }
    return FALSE;
}
#define STATE(user, want, what) CHECK(becomes(user, want), "%s: %s instead of %s", what, shown, want)

int main(int argc, char **argv)
{
    XINPUT_KEYSTROKE k;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) { printf("usage: see the source\n"); return 2; }
    dir = argv[1];
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    get = (void *)GetProcAddress(xi, "XInputGetState");
    key = (void *)GetProcAddress(xi, "XInputGetKeystroke");
    for (DWORD u = 0; u < 4; u++) STATE(u, "error 1167", "nothing is plugged in");
    CHECK(devices() == 0, "%d controllers", devices());

    /* PLUG-1, and the layouts that were right */
    step(1);
    CHECK(devices_become(5), "5 pads came, listed %d", devices());
    STATE(0, "0000 0 0 0,0 0,0", "Android's layout at rest");
    STATE(1, "0000 0 0 128,-128 128,-128", "trigger buttons at rest");
    STATE(2, "0000 0 0 128,-128 128,-128", "Rx/Ry, accelerator and brake at rest");
    STATE(3, "0000 0 0 128,-128 128,-128", "Rx/Ry, Z/Rz at rest");
    step(2);
    STATE(0, "0000 0 255 0,0 32767,32767", "Android's layout, right trigger");
    STATE(1, "0000 0 255 128,-128 32767,32767", "trigger buttons, right trigger");
    STATE(2, "0000 0 255 128,-128 32767,32767", "Rx/Ry, accelerator and brake, right trigger");
    STATE(3, "0000 0 255 128,-128 32767,32767", "Rx/Ry, Z/Rz, right trigger");
    step(3);
    STATE(0, "0000 255 0 0,0 -32768,-32767", "Android's layout, left trigger");
    STATE(1, "0000 255 0 128,-128 -32768,-32767", "trigger buttons, left trigger");
    STATE(2, "0000 255 0 128,-128 -32768,-32767", "Rx/Ry, accelerator and brake, left trigger");
    STATE(3, "0000 255 0 128,-128 -32768,-32767", "Rx/Ry, Z/Rz, left trigger");

    /* PLUG-9 */
    while (!key(XUSER_INDEX_ANY, 0, &k)) {}
    step(4);   /* user 1 goes */
    CHECK(devices_become(4), "a pad went, listed %d", devices());
    STATE(1, "2000 0 0 128,-128 0,0", "the fifth pad, one stick, B held");
    STATE(0, "0000 255 0 0,0 -32768,-32767", "the first pad keeps its number");
    step(5);
    STATE(1, "3000 255 0 128,-128 0,0", "the fifth pad, one stick, left trigger and A");
    DWORD vk = 0;   /* each of the three is reported down, for user 1 */
    while (!key(1, 0, &k)) { CHECK(k.Flags == XINPUT_KEYSTROKE_KEYDOWN && k.UserIndex == 1, "keystroke %x flags %x user %u", k.VirtualKey, k.Flags, k.UserIndex); vk |= 1u << (k.VirtualKey & 31); }
    CHECK(vk == (1u << (VK_PAD_A & 31) | 1u << (VK_PAD_B & 31) | 1u << (VK_PAD_LTRIGGER & 31)), "keystrokes %lx", vk);
    step(6);
    CHECK(devices_become(0), "all pads went, listed %d", devices());
    for (DWORD u = 0; u < 4; u++) STATE(u, "error 1167", "all pads went");

    /* PLUG-3 */
    step(7);
    CHECK(devices_become(4), "a stick, a wheel, pedals and a joystick came, listed %d", devices());
    for (DWORD u = 0; u < 4; u++) STATE(u, "error 1167", "no gamepads");
    int joys = 0;
    for (UINT i = 0; i < joyGetNumDevs(); i++) { JOYINFOEX ji = { sizeof ji, JOY_RETURNALL }; joys += !joyGetPosEx(i, &ji); }
    CHECK(joys == 4, "joyGetPosEx reads %d of the 4", joys);

    /* PLUG-12 */
    step(8);
    STATE(0, "0000 0 0 128,-128 128,-128", "a pad beside four joysticks");
    CHECK(devices() == 5, "%d controllers: a device that is none was opened", devices());
    char p[MAX_PATH], opened[3] = "";   /* PADR-1: a node's name may be the number of another device (a link, a container) */
    DWORD n;
    snprintf(p, sizeof p, "Z:%s/opened", dir);
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 100 && h == INVALID_HANDLE_VALUE; i++) { h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) Sleep(10); }
    CHECK(ReadFile(h, opened, 2, &n, NULL) && !strcmp(opened, "10"), "opened (a pad with a keyboard's number, a keyboard with a pad's number): %s", opened);
    CloseHandle(h);

    /* PLUG-13 */
    step(9);
    STATE(0, "2000 0 0 32767,-128 128,-128", "the state after SYN_DROPPED");
    step(10);
    STATE(0, "2010 0 0 32767,-128 128,-128", "and the next event");
    step(0);
    if (!fails) printf("TEST_PADS_1440 OK\n");
    return fails != 0;
}
