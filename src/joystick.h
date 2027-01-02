/*
 * Game controllers from evdev, shared by XInput (src/xinput.cpp, which owns discovery and the input
 * thread) and DirectInput (src/dinput.cpp). Devices are identified by a connection id that is never
 * reused. Listeners run on the input thread with the joystick lock held: they must not call back into
 * this API, and nothing may hold a listener's own lock while calling tt_joy_* functions (lock order: the joystick
 * lock first, then the listeners' locks: dinput's di_lock, rawinput's pads_lock (user32_rawpads.cpp) and the window queues, xusb's
 * xs.wake, an event object for wgi; a listener's lock held around a tt_joy_* call deadlocks the input thread).
 * Listeners are never removed, so the function and its context stay valid while the input thread calls them.
 */
#pragma once
#include <linux/input.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
#include <memory>
#include <new>
#endif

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
    char syspath[256];               /* sysfs directory of the input device (resolved), "" when unknown */
};
static inline bool tt_joy_bit(const uint8_t *bits, int b) { return bits[b / 8] & (1 << (b % 8)); }

/* connected devices (starts discovery on first use); returns the count, fills up to max */
int tt_joy_list(tt_joy_info *out, int max);
#ifdef __cplusplus
/* heap-backed snapshot of connected devices (avoids 32-66 KiB stack frames on 64 KiB fiber stacks).
 * max == 0: dynamically enumerate all devices without cap; max > 0: cap at max while sizing to live count. */
struct tt_joy_list_buf {
    std::unique_ptr<tt_joy_info[]> data;
    int n = 0;
    bool oom = false;
    explicit tt_joy_list_buf(int max = 0)
    {
        if (max < 0) return;
        int cap = tt_joy_list(nullptr, 0);
        if (cap <= 0) return;
        for (int attempt = 0; attempt < 4; attempt++) {
            if (max > 0 && cap > max) cap = max;
            std::unique_ptr<tt_joy_info[]> buf(new (std::nothrow) tt_joy_info[(size_t)cap]);
            if (!buf) { oom = true; return; }
            int got = tt_joy_list(buf.get(), cap);
            if (got <= 0) return;
            if (got <= cap || (max > 0 && cap >= max) || attempt == 3) {
                data = std::move(buf);
                n = got > cap ? cap : got;
                return;
            }
            cap = got;
        }
    }
    const tt_joy_info &operator[](int i) const { return data[(size_t)i]; }
};
#endif
bool tt_joy_info_of(uint32_t id, tt_joy_info *out);
/* monotonic generation counter bumped whenever visible controllers are added, removed, or filtered; 0-spill WINAPI */
uint64_t WINAPI tt_joy_hotplug_gen(void);
/* current raw values: abs[ABS_CNT] and key bits; false once the device is gone */
bool tt_joy_state(uint32_t id, int *abs, uint8_t *keys);
bool WINAPI tt_joy_state_ms(uint32_t id, int *abs, uint8_t *keys);

/* type EV_KEY / EV_ABS / EV_SYN (SYN_REPORT), TT_JOY_ADDED when a device connects (after the listener
 * registered; code 1 if it is a gamepad, BTN_GAMEPAD), or -1 when the device disconnects */
#define TT_JOY_ADDED 0x100
struct tt_joy_event { uint32_t id; int type, code, value; };
typedef void (*tt_joy_listener)(void *ctx, uint32_t id, int type, int code, int value);
typedef void (*tt_joy_batch_listener)(void *ctx, const struct tt_joy_event *evs, size_t n);
void tt_joy_listen(tt_joy_listener fn, void *ctx);
void tt_joy_listen_batch(tt_joy_batch_listener fn, void *ctx);
/* devenum.cpp: the HID interface path of a controller's game collection, as SetupDi lists it
 * ("\\?\hid#vid_..&pid_..[&ig_00]#...#{hid class}"), stable for the physical device */
void tt_joy_hid_path(const tt_joy_info *j, char *out, size_t n);
/* the controller behind winmm joystick id `id` (joyGetPosEx numbering, also IDirectInputJoyConfig8's), 0 if none */
uint32_t tt_joy_winmm_id(unsigned id);
/* the other way round: the winmm joystick id of a controller, also while it is unplugged; -1 if it has none */
int tt_joy_winmm_index(uint32_t joy_id);
/* devenum.cpp: a hash of the controller's physical position, vendor and product (stable across replugs and runs) */
uint32_t tt_joy_identity(const tt_joy_info *j);

/* the battery of a controller (its evdev node path): the power supply whose device is the input
 * device or one of its ancestors (hid-sony, hid-playstation, hid-nintendo, xpadneo, hid-steam, ...);
 * false for wired controllers. status is Windows' BatteryStatus (1 discharging, 2 idle, 3 charging);
 * remaining/full/design in mWh when the driver has energy values, else a percentage as remaining of
 * full = design = 100. TITANIA_SYSFS prefixes the sysfs paths (tests). */
struct tt_joy_battery_info { int status, remaining, full, design, rate; bool has_rate; };
bool tt_joy_battery(const char *dev_path, tt_joy_battery_info *out);
/* XInputGetBatteryInformation's view of a controller (BATTERY_TYPE_*, BATTERY_LEVEL_*): the last reading,
 * never sysfs on the caller's thread; false if the device is gone */
bool tt_joy_xinput_battery(uint32_t id, uint8_t *type, uint8_t *level);
/* Windows.Gaming.Input's battery report (src/wgi.cpp) from the same cache: the last full reading, never
 * sysfs or HID on the caller's thread (a stale one is refreshed in the background); false if the device is gone */
bool tt_joy_battery_cached(uint32_t id, tt_joy_battery_info *out);

/* force feedback: effect upload (e->id -1 for a new slot; returns the slot or -errno), playback
 * (count 0 stops), erase, and the device-wide FF_GAIN / FF_AUTOCENTER (0..0xffff). The ioctl or write runs
 * without the joystick lock (it may take a USB round trip); a FF_GAIN below 0xffff is restored when the pad closes, and one
 * that another program left is set to full before the first effect of this process. */
int tt_joy_ff_upload(uint32_t id, struct ff_effect *e);
int WINAPI tt_joy_ff_play(uint32_t id, int effect, int count);
int tt_joy_ff_erase(uint32_t id, int effect);
int tt_joy_ff_set(uint32_t id, int code, int value);

/* gamepads (BTN_SOUTH plus sticks): the XInput mapping of the current state (buttons in XINPUT_GAMEPAD
 * bits, triggers 0..255, sticks -32768..32767 with up positive); false if the device is gone */
struct tt_joy_pad { uint16_t buttons; uint8_t lt, rt; int16_t lx, ly, rx, ry; bool guide; uint32_t packet; };
bool tt_joy_is_gamepad(const tt_joy_info *j);
bool tt_joy_gamepad(uint32_t id, tt_joy_pad *out);
/* the rumble motors (0..65535, low-frequency strong and high-frequency weak), independent of
 * XInputEnable; 0 or -ENODEV */
int WINAPI tt_joy_rumble(uint32_t id, uint16_t strong, uint16_t weak);

/* the Windows (HID) numbering of a device's controls, as DirectInput and winmm present them: axes X,
 * Y, Z, Rx, Ry, Rz, then sliders; hats as POVs (a d-pad made of buttons as one more); buttons from
 * the joystick/gamepad range, then misc and trigger-happy buttons (BTN_DPAD_* when they are no hat) */
struct tt_joy_layout { int axes[16]; int naxes; int hats[4]; int nhats; bool dpad_hat; int buttons[128]; int nbuttons; };
void tt_joy_layout_of(const tt_joy_info *j, tt_joy_layout *l);
/* a hat (index into l->hats, or the d-pad hat) from the current state: x, y in -1..1 */
void tt_joy_hat_state(const tt_joy_layout *l, int hat, const int *abs, const uint8_t *keys, int *x, int *y);
