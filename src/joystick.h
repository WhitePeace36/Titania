/*
 * Game controllers from evdev, shared by XInput (src/xinput.cpp, which owns discovery and the input
 * thread) and DirectInput (src/dinput.cpp). Devices are identified by a connection id that is never
 * reused. Listeners run on the input thread with the joystick lock held: they must not call back into
 * this API, and nothing may hold a listener's own lock while calling tt_joy_* functions.
 */
#pragma once
#include <linux/input.h>
#include <stdint.h>

struct tt_joy_axis { int min, max, fuzz, flat; bool present; };
struct tt_joy_info {
    uint32_t id;
    char name[128];
    char path[256];
    uint16_t bustype, vendor, product, version;
    tt_joy_axis abs[ABS_CNT];
    uint8_t keys[KEY_CNT / 8 + 1];
    uint8_t ff_bits[FF_CNT / 8 + 1];
    int ff_effects;                  /* simultaneous effects the device can hold; 0: no force feedback */
    int xinput_slot;                 /* XInput user index serving this device, -1 if none (HID paths get "&IG_0N") */
};
static inline bool tt_joy_bit(const uint8_t *bits, int b) { return bits[b / 8] & (1 << (b % 8)); }

/* connected devices (starts discovery on first use); returns the count, fills up to max */
int tt_joy_list(tt_joy_info *out, int max);
bool tt_joy_info_of(uint32_t id, tt_joy_info *out);
/* current raw values: abs[ABS_CNT] and key bits; false once the device is gone */
bool tt_joy_state(uint32_t id, int *abs, uint8_t *keys);

/* type EV_KEY / EV_ABS / EV_SYN (SYN_REPORT), or -1 when the device disconnects */
typedef void (*tt_joy_listener)(void *ctx, uint32_t id, int type, int code, int value);
void tt_joy_listen(tt_joy_listener fn, void *ctx);
/* the HID device path Windows would show for a controller ("\\?\hid#vid_..&pid_..[&ig_0N]#...#{hid class}") */
void tt_joy_hid_path(const tt_joy_info *j, char *out, size_t n);

/* force feedback: effect upload (e->id -1 for a new slot; returns the slot or -errno), playback
 * (count 0 stops), erase, and the device-wide FF_GAIN / FF_AUTOCENTER (0..0xffff) */
int tt_joy_ff_upload(uint32_t id, struct ff_effect *e);
int tt_joy_ff_play(uint32_t id, int effect, int count);
int tt_joy_ff_erase(uint32_t id, int effect);
int tt_joy_ff_set(uint32_t id, int code, int value);
