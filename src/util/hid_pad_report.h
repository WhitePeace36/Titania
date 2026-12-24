/*
 * Synthetic HID input report encoder for evdev-only gamepads (matching tt_hid_describe_pad).
 * Shared by src/user32_rawpads.cpp (WM_INPUT) and src/hid.cpp (ReadFile on evdev HID handles).
 */
#pragma once
#include "../joystick.h"
#include <algorithm>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

constexpr size_t TT_HID_PAD_REPORT_MAX = 1 + 2 * 16 + 128 / 8 + 4 / 2;

/* Encodes the current evdev state into `out` (returns `len` on success, 0 if invalid/too large). */
static inline size_t tt_hid_pad_report(const tt_joy_info &info, const tt_joy_layout &l,
                                       const int *abs, const uint8_t *keys,
                                       size_t len, uint8_t *out, size_t cap)
{
    if (!len || len > cap) return 0;
    memset(out, 0, len);
    size_t at = 1;
    for (int i = 0; i < l.naxes && at + 2 <= len; i++) {
        const tt_joy_axis &a = info.abs[l.axes[i]];
        int64_t span = (int64_t)a.max - a.min;
        int64_t v = span > 0 ? ((int64_t)std::clamp(abs[l.axes[i]], a.min, a.max) - a.min) * 65535 / span : 0;
        out[at++] = (uint8_t)v;
        out[at++] = (uint8_t)(v >> 8);
    }
    for (int i = 0; i < l.nbuttons && at + (size_t)i / 8 < len; i++)
        if (tt_joy_bit(keys, l.buttons[i])) out[at + (size_t)i / 8] |= (uint8_t)(1u << (i % 8));
    at += ((size_t)l.nbuttons + 7) / 8;
    static const uint8_t dir[9] = { 8, 1, 2, 7, 0, 3, 6, 5, 4 };
    for (int i = 0; i < l.nhats && at + (size_t)i / 2 < len; i++) {
        int x, y;
        tt_joy_hat_state(&l, i, abs, keys, &x, &y);
        out[at + (size_t)i / 2] |= (uint8_t)(dir[(y + 1) * 3 + x + 1] << (4 * (i % 2)));
    }
    return len;
}
