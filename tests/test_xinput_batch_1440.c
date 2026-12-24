/* Regression tests for B20-CONTROLLERS-XINPUT (7 bugs in src/xinput.cpp):
 *  - CTRL-1440-7: Steam Input toggled on/off while running (hidden on arrival -> unhidden later;
 *    visible -> hidden later drops XInput slot & stops rumble; env toggle updates XInput immediately)
 *  - PADS-2: vibrating pad displaced from slot 0 by Steam Virtual Gamepad stops vibrating cleanly
 *  - PADS-1: DS4/DualSense on hid-generic (6 axes, report_descriptor Z/Rz before Rx/Ry) vs hid-playstation
 *  - PADR-2: contiguous generic HID buttons (10-13 btns) & <10-btn dual-stick Z/Rz pad
 *  - PADR-5: controllers with BTN_SOUTH without ABS_X (dance mat, SNES pad, right Joy-Con)
 *  - CTL-104: XInputGetKeystroke thumbstick directions (VK_PAD_LTHUMB_* and RTHUMB_*) & held repeat
 *  - HPM-5: button presses during XInputEnable(FALSE) do not queue stale keystrokes for later
 *
 * usage: test_xinput_batch_1440.exe DIR   (fake_xinput_batch_1440.py DIR) */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <xinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

typedef struct {
    XINPUT_CAPABILITIES Capabilities;
    WORD VendorId, ProductId, VersionNumber, unk1;
    DWORD unk2;
} MY_XINPUT_CAPS_EX;

static const char *dir;
static DWORD (WINAPI *pGetState)(DWORD, XINPUT_STATE *);
static DWORD (WINAPI *pSetState)(DWORD, XINPUT_VIBRATION *);
static DWORD (WINAPI *pGetKeystroke)(DWORD, DWORD, XINPUT_KEYSTROKE *);
static void  (WINAPI *pEnable)(BOOL);
static DWORD (WINAPI *pGetCapsEx)(DWORD, DWORD, DWORD, MY_XINPUT_CAPS_EX *);

static void put_file(const char *rel, const char *data)
{
    char p[MAX_PATH];
    DWORD w = 0, n = (DWORD)strlen(data);
    snprintf(p, sizeof p, "Z:%s/%s", dir, rel);
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, data, n, &w, NULL) && w == n, "%s", p);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}
static void step(int n)
{
    char rel[32];
    snprintf(rel, sizeof rel, "go%d", n);
    put_file(rel, "");
}
static int raw_pads(void)
{
    RAWINPUTDEVICELIST l[32];
    UINT n = 32;
    return (int)GetRawInputDeviceList(l, &n, sizeof *l) - 2;
}
static BOOL wait_state(DWORD user, DWORD want_rc, WORD want_btn, int ms)
{
    XINPUT_STATE s;
    for (int i = 0; i < ms / 10; i++) {
        DWORD r = pGetState(user, &s);
        if (r == want_rc && (want_rc != 0 || want_btn == 0xFFFF || s.Gamepad.wButtons == want_btn)) return TRUE;
        Sleep(10);
    }
    return FALSE;
}
static BOOL wait_caps_vid(DWORD user, WORD vid, WORD pid, int ms)
{
    MY_XINPUT_CAPS_EX c;
    for (int i = 0; i < ms / 10; i++) {
        memset(&c, 0, sizeof c);
        if (pGetCapsEx(1, user, 0, &c) == 0 && c.VendorId == vid && c.ProductId == pid) return TRUE;
        Sleep(10);
    }
    return FALSE;
}
static BOOL last_ff_is(const char *node, const char *want, int ms)
{
    char p[MAX_PATH], buf[4096];
    snprintf(p, sizeof p, "Z:%s/input/%s.ff", dir, node);
    for (int i = 0; i < ms / 10; i++) {
        HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD n = 0;
            BOOL ok = ReadFile(h, buf, sizeof buf - 1, &n, NULL);
            CloseHandle(h);
            if (ok && n > 0) {
                buf[n] = 0;
                while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
                char *last = strrchr(buf, '\n');
                last = last ? last + 1 : buf;
                if (!strcmp(last, want)) return TRUE;
            }
        }
        Sleep(10);
    }
    return FALSE;
}
static char shown[128];
static const char *fmt_state(DWORD user)
{
    XINPUT_STATE s;
    DWORD r = pGetState(user, &s);
    if (r) snprintf(shown, sizeof shown, "error %lu", r);
    else snprintf(shown, sizeof shown, "%04x %d %d %d,%d %d,%d", s.Gamepad.wButtons,
                  s.Gamepad.bLeftTrigger, s.Gamepad.bRightTrigger,
                  s.Gamepad.sThumbLX, s.Gamepad.sThumbLY, s.Gamepad.sThumbRX, s.Gamepad.sThumbRY);
    return shown;
}
static BOOL becomes(DWORD user, const char *want, int ms)
{
    for (int i = 0; i < ms / 10; i++) {
        if (!strcmp(fmt_state(user), want)) return TRUE;
        Sleep(10);
    }
    return FALSE;
}
#define STATE(u, want, what) CHECK(becomes(u, want, 800), "%s: got '%s', want '%s'", what, shown, want)

static const char vdf_ds[] = "\"controllers\"\n{\n  \"0\" { \"VID\" \"0x054c\" \"PID\" \"0x0ce6\" }\n}\n";
static const char vdf_none[] = "\"controllers\"\n{\n}\n";

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) { printf("usage: test_xinput_batch_1440.exe DIR\n"); return 2; }
    dir = argv[1];

    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    pGetState = (void *)GetProcAddress(xi, "XInputGetState");
    pSetState = (void *)GetProcAddress(xi, "XInputSetState");
    pGetKeystroke = (void *)GetProcAddress(xi, "XInputGetKeystroke");
    pEnable = (void *)GetProcAddress(xi, "XInputEnable");
    pGetCapsEx = (void *)GetProcAddress(xi, (LPCSTR)108);

    /* ---- 1. CTRL-1440-7: Steam Input toggled on/off while running ---- */
    char vdf_path[MAX_PATH];
    snprintf(vdf_path, sizeof vdf_path, "%s/vg.vdf", dir);
    put_file("vg.vdf", vdf_ds);
    SetEnvironmentVariableA("SteamVirtualGamepadInfo", vdf_path);

    XINPUT_STATE st;
    CHECK(pGetState(0, &st) == ERROR_DEVICE_NOT_CONNECTED, "initial empty");
    step(1);   /* DualSense arrives while hidden by vg.vdf */
    Sleep(80);
    CHECK(pGetState(0, &st) == ERROR_DEVICE_NOT_CONNECTED, "CTRL-1440-7: hidden pad must not have XInput slot");
    CHECK(raw_pads() == 0, "CTRL-1440-7: hidden pad not listed (%d)", raw_pads());

    /* Unhide via vg.vdf without replugging: pad MUST appear in XInput and RawInput! */
    put_file("vg.vdf", vdf_none);
    CHECK(wait_caps_vid(0, 0x054C, 0x0CE6, 1000), "CTRL-1440-7: unhidden pad appears in XInput slot 0");
    CHECK(raw_pads() == 1, "CTRL-1440-7: unhidden pad listed (%d)", raw_pads());
    step(2);   /* press A on unhidden pad */
    CHECK(wait_state(0, 0, XINPUT_GAMEPAD_A, 800), "CTRL-1440-7: unhidden pad delivers button A");

    /* Start vibrating DualSense, then re-hide via vg.vdf + plug Steam Virtual Gamepad */
    XINPUT_VIBRATION vib = { 30000, 15000 };
    CHECK(pSetState(0, &vib) == 0 && last_ff_is("event1", "rumble 30000 15000", 500), "CTRL-1440-7: rumble started");
    put_file("vg.vdf", vdf_ds);
    step(3);   /* Steam Virtual Gamepad arrives */
    CHECK(wait_caps_vid(0, 0x28DE, 0x11FF, 1000), "CTRL-1440-7: Steam VG takes slot 0");
    CHECK(wait_state(1, ERROR_DEVICE_NOT_CONNECTED, 0, 800), "CTRL-1440-7: newly hidden DualSense dropped from slot 1");
    CHECK(last_ff_is("event1", "rumble 0 0", 500), "CTRL-1440-7: newly hidden pad stops vibrating");

    /* Unplug Steam VG first (DualSense still hidden -> slot 0 empty), then unhide via vg.vdf -> DualSense returns to slot 0 */
    step(4);
    CHECK(wait_state(0, ERROR_DEVICE_NOT_CONNECTED, 0, 1000), "CTRL-1440-7: slot 0 empty while DualSense still hidden");
    put_file("vg.vdf", vdf_none);
    CHECK(wait_caps_vid(0, 0x054C, 0x0CE6, 1000), "CTRL-1440-7: DualSense returns after Steam VG leaves");

    /* Review #107 #3: MoveFileA (IN_MOVED_FROM) unhides pad; immediate post-env VDF edit closes watch-after-read race */
    put_file("vg.vdf", vdf_ds);
    CHECK(wait_state(0, ERROR_DEVICE_NOT_CONNECTED, 0, 800), "CTRL-1440-7: hidden before MoveFileA");
    {
        char src_z[MAX_PATH], dst_z[MAX_PATH], vdf2[MAX_PATH];
        snprintf(src_z, sizeof src_z, "Z:%s/vg.vdf", dir);
        snprintf(dst_z, sizeof dst_z, "Z:%s/vg_moved.vdf", dir);
        CHECK(MoveFileA(src_z, dst_z), "CTRL-1440-7: MoveFileA vg.vdf");
        CHECK(wait_caps_vid(0, 0x054C, 0x0CE6, 1000), "CTRL-1440-7: MoveFileA (IN_MOVED_FROM) unhides DualSense");
        DeleteFileA(dst_z);

        /* Immediate post-env VDF edit (0 ms sleep): must not miss edit between refresh_filter and inotify_add_watch */
        put_file("vg2.vdf", vdf_ds);
        snprintf(vdf2, sizeof vdf2, "%s/vg2.vdf", dir);
        SetEnvironmentVariableA("SteamVirtualGamepadInfo", vdf2);
        CHECK(pGetState(0, &st) == ERROR_DEVICE_NOT_CONNECTED, "CTRL-1440-7: vg2 hides immediately");
        put_file("vg2.vdf", vdf_none);
        CHECK(wait_caps_vid(0, 0x054C, 0x0CE6, 1000), "CTRL-1440-7: immediate post-env VDF edit unhides DualSense");

        /* Review #122: dirA -> nonexistent -> dirA must still re-arm inotify watch on dirA */
        char vdf_bad[MAX_PATH];
        snprintf(vdf_bad, sizeof vdf_bad, "%s/no_such_dir_1440/vg.vdf", dir);
        SetEnvironmentVariableA("SteamVirtualGamepadInfo", vdf_bad);
        CHECK(pGetState(0, &st) == 0, "CTRL-1440-7: nonexistent VDF dir keeps pad visible");
        Sleep(30);
        SetEnvironmentVariableA("SteamVirtualGamepadInfo", vdf2);
        CHECK(pGetState(0, &st) == 0, "CTRL-1440-7: returned to dirA");
        Sleep(30);
        put_file("vg2.vdf", vdf_ds);
        CHECK(wait_state(0, ERROR_DEVICE_NOT_CONNECTED, 0, 1000), "CTRL-1440-7: dirA -> nonexistent -> dirA still watches VDF");
        put_file("vg2.vdf", vdf_none);
        CHECK(wait_caps_vid(0, 0x054C, 0x0CE6, 1000), "CTRL-1440-7: dirA unhide after re-arm");
    }

    /* Review #107 #4: trailing-slash VDF dir aliasing xi.dir preserves IN_ATTRIB hotplug */
    {
        char vdf_in[MAX_PATH], vdf_in_z[MAX_PATH];
        put_file("input/vg_in.vdf", vdf_none);
        snprintf(vdf_in, sizeof vdf_in, "%s/input//vg_in.vdf", dir);
        SetEnvironmentVariableA("SteamVirtualGamepadInfo", vdf_in);
        CHECK(pGetState(0, &st) == 0, "CTRL-1440-7: trailing-slash VDF dir armed");
        Sleep(30);
        step(5);   /* creates event3 mode 0000, waits 40ms, then chmod 0600 (IN_ATTRIB only) */
        CHECK(wait_caps_vid(1, 0x1209, 0x0099, 1000), "CTRL-1440-7: IN_ATTRIB hotplug preserved when VDF dir aliases xi.dir");
        SetEnvironmentVariableA("SteamVirtualGamepadInfo", NULL);
        snprintf(vdf_in_z, sizeof vdf_in_z, "Z:%s/input/vg_in.vdf", dir);
        DeleteFileA(vdf_in_z);
    }

    /* Env-var toggle (SDL_GAMECONTROLLER_IGNORE_DEVICES) reflected immediately in XInputGetState */
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", "0x054C/0x0CE6");
    CHECK(pGetState(0, &st) == ERROR_DEVICE_NOT_CONNECTED, "CTRL-1440-7: env hide drops XInput slot immediately");
    SetEnvironmentVariableA("SDL_GAMECONTROLLER_IGNORE_DEVICES", NULL);
    CHECK(pGetState(0, &st) == 0, "CTRL-1440-7: env unhide restores XInput slot immediately");

    /* ---- 2. PADS-2: vibrating pad displaced from slot 0 with all 4 taken ---- */
    step(6);   /* 4 pads fill slots 0..3 */
    CHECK(wait_caps_vid(0, 0x1209, 0x0011, 1000) && wait_caps_vid(3, 0x1209, 0x0014, 1000), "PADS-2: 4 pads ready");
    XINPUT_VIBRATION vib2 = { 40000, 20000 };
    CHECK(pSetState(0, &vib2) == 0 && last_ff_is("event1", "rumble 40000 20000", 500), "PADS-2: slot 0 vibrating");
    step(7);   /* Steam VG arrives, pushes event1 out (slot -1) */
    CHECK(wait_caps_vid(0, 0x28DE, 0x11FF, 1000), "PADS-2: Steam VG took slot 0");
    CHECK(last_ff_is("event1", "rumble 0 0", 500), "PADS-2: displaced pad stops vibrating");

    /* ---- 3. PADS-1: DS4 on hid-generic vs hid-playstation (all 6 axes) ---- */
    step(8);
    CHECK(wait_caps_vid(0, 0x1209, 0x0401, 1000) && wait_caps_vid(1, 0x054C, 0x09CC, 1000), "PADS-1: both DS4 pads ready");
    STATE(0, "0000 0 0 128,-128 128,-128", "PADS-1: hid-generic DS4 at rest");
    STATE(1, "0000 0 0 128,-128 128,-128", "PADS-1: hid-playstation DS4 at rest");
    step(9);
    STATE(0, "0000 255 128 128,-128 32767,32767", "PADS-1: hid-generic DS4 Z/Rz stick + Rx/Ry triggers");
    STATE(1, "0000 0 255 128,-128 32767,32767", "PADS-1: hid-playstation DS4 Rx/Ry stick + Z/Rz triggers");

    /* ---- 4. PADR-2: contiguous generic HID buttons (12-btn and 8-btn) ---- */
    step(10);
    CHECK(wait_caps_vid(0, 0x1209, 0x0402, 1000) && wait_caps_vid(1, 0x1209, 0x0403, 1000), "PADR-2: contiguous pads ready");
    STATE(0, "0000 0 0 128,-128 128,-128", "PADR-2: 12-btn pad at rest");
    STATE(1, "0000 0 0 128,-128 128,-128", "PADR-2: 8-btn pad at rest (triggers NOT half-pressed)");
    step(11);
    /* 12-btn: C->X(4000), WEST->LB(0100), Z->RB(0200), TL->LT(255), TR->RT(255) => 0x4300 255 255 */
    STATE(0, "4300 255 255 128,-128 128,-128", "PADR-2: 12-btn face/shoulders/triggers");
    /* 8-btn: TL->BACK(0020), TR->START(0010), Z=255/RZ=0 -> RX=32767,RY=32767 */
    STATE(1, "0030 0 0 128,-128 32767,32767", "PADR-2: 8-btn back/start + right stick");
    step(12);
    /* 12-btn: TL2->BACK(0020), TR2->START(0010), SELECT->L3(0040), START->R3(0080) => 0x00f0, triggers 0 0! */
    STATE(0, "00f0 0 0 128,-128 128,-128", "PADR-2: 12-btn back/start/L3/R3 without pulling triggers");

    /* ---- 5. PADR-5: BTN_SOUTH without ABS_X (dance mat, SNES pad, right Joy-Con) ---- */
    step(13);
    CHECK(wait_caps_vid(0, 0x1209, 0x0501, 1000), "PADR-5: dance mat detected");
    CHECK(wait_caps_vid(1, 0x1209, 0x0502, 1000), "PADR-5: SNES pad detected");
    CHECK(wait_caps_vid(2, 0x1209, 0x0503, 1000), "PADR-5: right Joy-Con detected");
    CHECK(pGetState(3, &st) == ERROR_DEVICE_NOT_CONNECTED, "PADR-5: touchpad & non-controller rejected");
    STATE(0, "1001 0 0 0,0 0,0", "PADR-5: dance mat A + DPAD_UP");
    STATE(1, "2004 0 0 0,0 0,0", "PADR-5: SNES pad B + HAT0X left");
    STATE(2, "1000 0 0 0,0 32767,-128", "PADR-5: right Joy-Con A + RX right");

    /* ---- 6. CTL-104: XInputGetKeystroke thumbsticks & held repeat ---- */
    step(14);
    CHECK(wait_caps_vid(0, 0x045E, 0x028E, 1000), "CTL-104: Xbox pad ready");
    XINPUT_KEYSTROKE ks;
    while (pGetKeystroke(0, 0, &ks) == 0) {}

    step(15);   /* L UP -> L UPRIGHT -> neutral, R DOWNLEFT -> neutral */
    static const WORD want_vk[6] = {
        VK_PAD_LTHUMB_UP, VK_PAD_LTHUMB_UP,
        VK_PAD_LTHUMB_UPRIGHT, VK_PAD_LTHUMB_UPRIGHT,
        VK_PAD_RTHUMB_DOWNLEFT, VK_PAD_RTHUMB_DOWNLEFT
    };
    static const WORD want_fl[6] = {
        XINPUT_KEYSTROKE_KEYDOWN, XINPUT_KEYSTROKE_KEYUP,
        XINPUT_KEYSTROKE_KEYDOWN, XINPUT_KEYSTROKE_KEYUP,
        XINPUT_KEYSTROKE_KEYDOWN, XINPUT_KEYSTROKE_KEYUP
    };
    XINPUT_KEYSTROKE got[16];
    int ngot = 0;
    for (int i = 0; i < 60 && ngot < 6; i++) {
        while (ngot < 16 && pGetKeystroke(0, 0, &got[ngot]) == 0) ngot++;
        if (ngot < 6) Sleep(10);
    }
    CHECK(ngot == 6, "CTL-104: stick keystroke count %d (want 6)", ngot);
    for (int k = 0; k < ngot && k < 6; k++) {
        CHECK(got[k].VirtualKey == want_vk[k] && got[k].Flags == want_fl[k],
              "CTL-104: stroke[%d] vk=0x%04x fl=0x%x (want 0x%04x fl=0x%x)",
              k, got[k].VirtualKey, got[k].Flags, want_vk[k], want_fl[k]);
    }

    /* Held button repeat */
    step(16);   /* hold DPAD_DOWN */
    int saw_down = 0, saw_rep = 0;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 650) {
        while (pGetKeystroke(0, 0, &ks) == 0) {
            if (ks.VirtualKey == VK_PAD_DPAD_DOWN && ks.Flags == XINPUT_KEYSTROKE_KEYDOWN) saw_down++;
            else if (ks.VirtualKey == VK_PAD_DPAD_DOWN && ks.Flags == (XINPUT_KEYSTROKE_KEYDOWN | XINPUT_KEYSTROKE_REPEAT)) saw_rep++;
        }
        if (saw_down >= 1 && saw_rep >= 2) break;
        Sleep(15);
    }
    CHECK(saw_down == 1 && saw_rep >= 1, "CTL-104: DPAD_DOWN down=%d repeat=%d", saw_down, saw_rep);
    step(17);   /* release DPAD_DOWN */
    int saw_up = 0;
    for (int i = 0; i < 50 && !saw_up; i++) {
        while (pGetKeystroke(0, 0, &ks) == 0)
            if (ks.VirtualKey == VK_PAD_DPAD_DOWN && ks.Flags == XINPUT_KEYSTROKE_KEYUP) saw_up++;
        if (!saw_up) Sleep(10);
    }
    CHECK(saw_up == 1, "CTL-104: DPAD_DOWN up=%d", saw_up);
    CHECK(pGetKeystroke(0, 0, &ks) == ERROR_EMPTY, "CTL-104: empty after release");

    /* ---- 7. HPM-5: no stale keystrokes queued during XInputEnable(FALSE) ---- */
    pEnable(FALSE);
    step(18);   /* press/release A and B while disabled */
    Sleep(80);
    CHECK(pGetKeystroke(0, 0, &ks) == ERROR_EMPTY, "HPM-5: empty while disabled");
    pEnable(TRUE);
    int stale = 0;
    while (pGetKeystroke(0, 0, &ks) == 0) stale++;
    CHECK(stale == 0, "HPM-5: %d stale keystrokes replayed after XInputEnable(TRUE)", stale);
    step(19);   /* press/release X while enabled -> must arrive cleanly */
    int x_down = 0, x_up = 0;
    for (int i = 0; i < 50 && (x_down < 1 || x_up < 1); i++) {
        while (pGetKeystroke(0, 0, &ks) == 0) {
            if (ks.VirtualKey == VK_PAD_X && ks.Flags == XINPUT_KEYSTROKE_KEYDOWN) x_down++;
            if (ks.VirtualKey == VK_PAD_X && ks.Flags == XINPUT_KEYSTROKE_KEYUP) x_up++;
        }
        if (x_down < 1 || x_up < 1) Sleep(10);
    }
    CHECK(x_down == 1 && x_up == 1, "HPM-5: live strokes after re-enable (down=%d up=%d)", x_down, x_up);

    step(0);
    if (!fails) printf("TEST_XINPUT_BATCH_1440 OK\n");
    return fails != 0;
}
