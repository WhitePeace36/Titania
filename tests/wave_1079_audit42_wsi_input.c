/* Audit #42 (WSI / input): XInputGetKeystroke under TITANIA_XINPUT=0 (XInput sees no pads, DirectInput and winmm
 * still do). Bug: XInputGetKeystroke read the slots without that check, so a pad XInputGetState called not
 * connected still delivered its button presses as keystrokes (double input next to DirectInput).
 * Driven by tests/fake_pad.py through TITANIA_INPUT_DIR: pad 0 is plugged, then A / Y / guide pressed and released. */
#include <windows.h>
#include <mmsystem.h>
#include <xinput.h>
#include <stdio.h>
#include <string.h>

static int ok = 1;
#define CHECK(c, ...) do { if (!(c)) { ok = 0; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

int main(void)
{
    /* the pad arrives (winmm's joystick API is not affected by TITANIA_XINPUT=0) */
    JOYINFOEX ji = { sizeof ji, JOY_RETURNALL };
    int seen = 0;
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 8000 && !seen; Sleep(10))
        seen = joyGetPosEx(JOYSTICKID1, &ji) == JOYERR_NOERROR;
    CHECK(seen, "fake pad 0 never appeared through winmm");
    Sleep(1500);   /* fake_pad.py's presses and releases on pad 0 (0.3 s after the plug, 0.15 s apart) */

    XINPUT_STATE st;
    CHECK(XInputGetState(0, &st) == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState(0) with TITANIA_XINPUT=0");
    XINPUT_KEYSTROKE ks;
    memset(&ks, 0xCC, sizeof ks);
    DWORD r = XInputGetKeystroke(0, 0, &ks);
    CHECK(r == ERROR_DEVICE_NOT_CONNECTED, "XInputGetKeystroke(0) = %lu (vk %#x), want ERROR_DEVICE_NOT_CONNECTED", r, ks.VirtualKey);
    CHECK(ks.VirtualKey == 0xCCCC, "XInputGetKeystroke(0) wrote the keystroke of a hidden pad");
    r = XInputGetKeystroke(XUSER_INDEX_ANY, 0, &ks);
    CHECK(r == ERROR_EMPTY, "XInputGetKeystroke(XUSER_INDEX_ANY) = %lu (vk %#x), want ERROR_EMPTY", r, ks.VirtualKey);
    for (DWORD i = 1; i < 4; i++)
        CHECK(XInputGetKeystroke(i, 0, &ks) == ERROR_DEVICE_NOT_CONNECTED, "XInputGetKeystroke(%lu) on an empty slot", i);
    /* misuse: unchanged */
    CHECK(XInputGetKeystroke(4, 0, &ks) == ERROR_BAD_ARGUMENTS, "XInputGetKeystroke(4)");
    CHECK(XInputGetKeystroke(0, 0, NULL) == ERROR_BAD_ARGUMENTS, "XInputGetKeystroke(0, NULL)");
    CHECK(XInputGetKeystroke(XUSER_INDEX_ANY, 0, NULL) == ERROR_BAD_ARGUMENTS, "XInputGetKeystroke(ANY, NULL)");

    printf(ok ? "WAVE_1079 OK\n" : "WAVE_1079 FAILED\n");
    return ok ? 0 : 1;
}
