/*
 * Windows xusb22 / xinputhid layout for Xbox / XInput-class gamepads (CTL-103).
 *
 * On Windows (xusb22 / xinputhid), XInput-class controllers expose 5 axes (X, Y, shared Z = LT - RT
 * resting at center, Rx, Ry; no Rz) and 10 buttons (A, B, X, Y, LB, RB, Back, Start, LThumb, RThumb;
 * Guide omitted so stick clicks are indices 8 and 9), rather than Linux's 6 axes and 11-15 buttons
 * (which include unused descriptor gaps like BTN_C/BTN_Z/BTN_TL2/BTN_TR2 and BTN_MODE).
 * Shared by dinput.cpp, winmm_joy.cpp, hid.cpp, user32_rawpads.cpp, and wgi.cpp.
 */
#pragma once
#include "../joystick.h"
#include <algorithm>
#include <stdint.h>

constexpr int TT_PAD_COMBINED_Z = -2;

struct tt_pad_layout {
    bool xbox = false;
    int ax[6] = { -1, -1, -1, -1, -1, -1 };   /* X, Y, Z, Rx, Ry, Rz (-1 absent, TT_PAD_COMBINED_Z shared triggers) */
    int lt_code = -1, rt_code = -1;
    int buttons[16] = {};
    int nbuttons = 0;
};

static inline void tt_pad_layout_of(const tt_joy_info *j, tt_pad_layout *out, uint16_t eff_vid = 0)
{
    *out = {};
    if (!j) return;
    uint16_t vid = eff_vid ? eff_vid : j->vendor;
    if (vid == 0x054c || vid == 0x057e || !tt_joy_is_gamepad(j)) return;
    auto has = [&](int c) { return c >= 0 && c < ABS_CNT && j->abs[c].present; };
    if (!has(ABS_X) || !has(ABS_Y)) return;
    int rx = -1, ry = -1, lt = -1, rt = -1;
    if (has(ABS_RX) && has(ABS_RY)) {
        rx = ABS_RX; ry = ABS_RY;
        if (has(ABS_Z) && has(ABS_RZ)) { lt = ABS_Z; rt = ABS_RZ; }
        else if (has(ABS_HAT2Y) && has(ABS_HAT2X)) { lt = ABS_HAT2Y; rt = ABS_HAT2X; }
    } else if (has(ABS_Z) && has(ABS_RZ) && has(ABS_BRAKE) && has(ABS_GAS)) {
        /* Bluetooth / Android Xbox layout: right stick on Z/RZ, triggers on BRAKE/GAS */
        rx = ABS_Z; ry = ABS_RZ; lt = ABS_BRAKE; rt = ABS_GAS;
    }
    if (lt < 0 || rt < 0) return;
    out->xbox = true;
    out->ax[0] = ABS_X; out->ax[1] = ABS_Y; out->ax[2] = TT_PAD_COMBINED_Z;
    out->ax[3] = rx;    out->ax[4] = ry;    out->ax[5] = -1;
    out->lt_code = lt;  out->rt_code = rt;
    /* Standard Windows Xbox 10-button order (Guide / BTN_MODE omitted so LThumb=8, RThumb=9).
     * Mirrors src/xinput.cpp key_bit() for both standard and seq_buttons pads, plus KEY_BACK fallback. */
    bool seq = tt_joy_bit(j->keys, BTN_C) && tt_joy_bit(j->keys, BTN_Z) && !tt_joy_bit(j->keys, BTN_THUMBR);
    if (seq) {
        bool has_trig = tt_joy_bit(j->keys, BTN_TL2) && tt_joy_bit(j->keys, BTN_TR2);
        const int seq_btns[10] = {
            BTN_SOUTH, BTN_EAST, BTN_C, BTN_NORTH,
            BTN_WEST, BTN_Z,
            has_trig ? BTN_TL2 : BTN_TL, has_trig ? BTN_TR2 : BTN_TR,
            BTN_SELECT, BTN_START,
        };
        for (int k : seq_btns) if (tt_joy_bit(j->keys, k)) out->buttons[out->nbuttons++] = k;
    } else {
        int back = tt_joy_bit(j->keys, BTN_SELECT) ? BTN_SELECT : KEY_BACK;
        const int xbox_btns[10] = {
            BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST,
            BTN_TL, BTN_TR, back, BTN_START, BTN_THUMBL, BTN_THUMBR,
        };
        for (int k : xbox_btns) if (tt_joy_bit(j->keys, k)) out->buttons[out->nbuttons++] = k;
    }
}

static inline bool tt_pad_skip_hat(const tt_pad_layout &play, int h)
{
    return play.xbox && h == 2 && play.lt_code == ABS_HAT2Y;
}

static inline int tt_pad_trig_part(const tt_joy_axis &a, int v, int scale)
{
    int64_t span = (int64_t)a.max - a.min;
    if (span <= 0) return 0;
    int64_t c = std::clamp<int64_t>(v, a.min, a.max) - a.min;
    return (int)((c * scale + span / 2) / span);
}

/* Shared Z axis in 0..65535: 32767 at rest, 65535 full LT, 0 full RT, ~center when both pressed equally. */
static inline int tt_pad_combined_z(const tt_joy_info &j, int lt_code, int rt_code, int lt_raw, int rt_raw)
{
    int lt = tt_pad_trig_part(j.abs[lt_code], lt_raw, 32768);
    int rt = tt_pad_trig_part(j.abs[rt_code], rt_raw, 32767);
    return std::clamp(32767 + lt - rt, 0, 65535);
}
