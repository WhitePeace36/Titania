/*
 * Synthetic HID input report encoder for evdev-only gamepads (matching tt_hid_describe_pad).
 * Shared by src/user32_rawpads.cpp (WM_INPUT) and src/hid.cpp (ReadFile on evdev HID handles).
 */
#pragma once
#include "pad_layout.h"
#include <algorithm>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct tt_hid_coll;
bool tt_hid_describe_pad(uint16_t usage, const tt_joy_layout &l, const tt_pad_layout &play, tt_hid_coll *out);

constexpr size_t TT_HID_PAD_REPORT_MAX = 1 + 2 * 16 + 128 / 8 + 4 / 2;

/* Encodes the current evdev state into `out` (returns `len` on success, 0 if invalid/too large). */
static inline size_t tt_hid_pad_report(const tt_joy_info &info, const tt_joy_layout &l,
                                       const tt_pad_layout &play,
                                       const int *abs, const uint8_t *keys,
                                       size_t len, uint8_t *out, size_t cap)
{
    if (!len || len > cap) return 0;
    memset(out, 0, len);
    size_t at = 1;
    auto put_axis = [&](int code) {
        if (at + 2 > len) return;
        int64_t v = 0;
        if (code == TT_PAD_COMBINED_Z) {
            v = tt_pad_combined_z(info, play.lt_code, play.rt_code, abs[play.lt_code], abs[play.rt_code]);
        } else {
            const tt_joy_axis &a = info.abs[code];
            int64_t span = (int64_t)a.max - a.min;
            v = span > 0 ? ((int64_t)std::clamp(abs[code], a.min, a.max) - a.min) * 65535 / span : 0;
        }
        out[at++] = (uint8_t)v;
        out[at++] = (uint8_t)(v >> 8);
    };
    if (play.xbox) {
        for (int i = 0; i < 5; i++) if (play.ax[i] != -1) put_axis(play.ax[i]);
    } else {
        for (int i = 0; i < l.naxes; i++) put_axis(l.axes[i]);
    }
    const int *btns = play.xbox ? play.buttons : l.buttons;
    int nbuttons = play.xbox ? play.nbuttons : l.nbuttons;
    for (int i = 0; i < nbuttons && at + (size_t)i / 8 < len; i++)
        if (tt_joy_bit(keys, btns[i])) out[at + (size_t)i / 8] |= (uint8_t)(1u << (i % 8));
    at += ((size_t)nbuttons + 7) / 8;
    static const uint8_t dir[9] = { 8, 1, 2, 7, 0, 3, 6, 5, 4 };
    int hi = 0;
    for (int i = 0; i < l.nhats && at + (size_t)hi / 2 < len; i++) {
        if (tt_pad_skip_hat(play, l.hats[i])) continue;
        int x, y;
        tt_joy_hat_state(&l, i, abs, keys, &x, &y);
        out[at + (size_t)hi / 2] |= (uint8_t)(dir[(y + 1) * 3 + x + 1] << (4 * (hi % 2)));
        hi++;
    }
    return len;
}
