/* XInput over evdev, driven by tests/fake_pad.py through TITANIA_INPUT_DIR. */
#include <windows.h>
#include <xinput.h>
#include <stdio.h>

static int ok = 1;
#define CHECK(c, ...) do { if (!(c)) { ok = 0; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)
typedef DWORD (WINAPI *get_state_fn)(DWORD, XINPUT_STATE *);
static get_state_fn get_state_ex;

/* wait until pad i satisfies cond (up to 5 s) */
#define WAIT(i, st, cond, what) do { DWORD t0_ = GetTickCount(), r_; int hit_ = 0; \
    while (GetTickCount() - t0_ < 5000) { r_ = get_state_ex(i, &st); if (r_ == 0 && (cond)) { hit_ = 1; break; } Sleep(1); } \
    CHECK(hit_, "timeout waiting for %s (buttons %04x LX %d LY %d LT %d)", what, st.Gamepad.wButtons, st.Gamepad.sThumbLX, st.Gamepad.sThumbLY, st.Gamepad.bLeftTrigger); \
    if (hit_) printf("ok: %s\n", what); } while (0)

int main(void) {
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    get_state_ex = (get_state_fn)GetProcAddress(xi, (LPCSTR)100);
    CHECK(get_state_ex != NULL, "XInputGetStateEx (ordinal 100)");
    if (!get_state_ex) { printf("XINPUT FAIL\n"); return 1; }
    XINPUT_STATE st = { 0 };
    CHECK(XInputGetState(4, &st) == ERROR_BAD_ARGUMENTS, "index 4");
    CHECK(XInputGetState(0, &st) == ERROR_DEVICE_NOT_CONNECTED, "no pad yet");

    WAIT(0, st, 1, "pad 0 hotplugged");
    XINPUT_CAPABILITIES caps;
    CHECK(XInputGetCapabilities(0, XINPUT_FLAG_GAMEPAD, &caps) == 0 && caps.Type == XINPUT_DEVTYPE_GAMEPAD && (caps.Flags & XINPUT_CAPS_FFB_SUPPORTED), "capabilities");
    DWORD pkt = st.dwPacketNumber;
    WAIT(0, st, st.Gamepad.wButtons == XINPUT_GAMEPAD_A, "A pressed");
    CHECK(st.dwPacketNumber > pkt, "packet number advances");
    XINPUT_KEYSTROKE ks;
    CHECK(XInputGetKeystroke(0, 0, &ks) == 0 && ks.VirtualKey == VK_PAD_A && (ks.Flags & XINPUT_KEYSTROKE_KEYDOWN), "keystroke VK_PAD_A down");
    WAIT(0, st, st.Gamepad.wButtons == XINPUT_GAMEPAD_X && st.Gamepad.sThumbLX == 32767 && st.Gamepad.sThumbLY == 32767 && st.Gamepad.bLeftTrigger == 255,
         "X (xpad 0x133), left stick up-right, left trigger");
    WAIT(0, st, (st.Gamepad.wButtons & (XINPUT_GAMEPAD_DPAD_LEFT | XINPUT_GAMEPAD_DPAD_DOWN)) == (XINPUT_GAMEPAD_DPAD_LEFT | XINPUT_GAMEPAD_DPAD_DOWN), "d-pad left+down (hat)");
    CHECK(st.Gamepad.wButtons & 0x0400, "guide button in XInputGetStateEx");
    XINPUT_STATE plain; XInputGetState(0, &plain);
    CHECK(!(plain.Gamepad.wButtons & 0x0400), "guide button hidden from XInputGetState");
    WAIT(0, st, st.Gamepad.wButtons == 0 && st.Gamepad.sThumbLX == 0, "neutral");

    WAIT(1, st, 1, "pad 1 (DualSense) hotplugged");
    WAIT(1, st, st.Gamepad.wButtons == XINPUT_GAMEPAD_Y, "triangle -> Y (gamepad-spec layout)");
    CHECK(st.Gamepad.sThumbLX >= -128 && st.Gamepad.sThumbLX <= 128 && st.Gamepad.sThumbLY >= -128 && st.Gamepad.sThumbLY <= 128, "0..255 stick centred (%d,%d)", st.Gamepad.sThumbLX, st.Gamepad.sThumbLY);
    XINPUT_VIBRATION vib = { 40000, 20000 };
    CHECK(XInputSetState(0, &vib) == 0, "XInputSetState");
    WAIT(1, st, st.Gamepad.wButtons == XINPUT_GAMEPAD_START, "rumble delivered (fake pad answered with START)");
    DWORD t0 = GetTickCount(), r = 0;
    while (GetTickCount() - t0 < 5000 && (r = XInputGetState(0, &st)) == 0) Sleep(5);
    CHECK(r == ERROR_DEVICE_NOT_CONNECTED, "pad 0 unplugged");
    CHECK(XInputGetState(1, &st) == 0, "pad 1 keeps its user index");
    printf("%s\n", ok ? "XINPUT OK" : "XINPUT FAIL");
    return !ok;
}
