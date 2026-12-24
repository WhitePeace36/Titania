/* user32_rawpads.h: game controllers as raw input devices (user32_rawpads.cpp), for user32_rawinput.cpp and user32_events.cpp */
#pragma once
#include "user32_internal.h"
#include "hid.h"
#include <memory>

/* What WM_INPUT's RAWINPUT has for a controller (RIM_TYPEHID): this begins RAWINPUT::d in the ring; dwSizeHid * dwCount bytes
 * (bRawData) follow it on Windows and are in tt_user32::raw_hid here, so that an entry of the mouse stays as small as it is */
struct raw_hid_head { DWORD dwSizeHid, dwCount; };
static_assert(sizeof(raw_hid_head) == 8 && offsetof(RAWINPUT, d) == (TT_64 ? 24 : 16), "RAWHID::bRawData");
static inline raw_hid_head raw_hid_head_of(const RAWINPUT &ri) { raw_hid_head h; memcpy(&h, &ri.d, sizeof h); return h; }

struct raw_pad {
    uint32_t id = 0;                         /* its joystick id */
    USHORT usage = 0;                        /* on the generic desktop page */
    DWORD vid = 0, pid = 0, ver = 0;
    const tt_hid_coll *coll = nullptr;       /* its reports: of the HID device `dev`, or `made` from what evdev knows */
    int dev = -1;
    HANDLE last = nullptr;                   /* its newest entry in the ring (the queue's lock and raw_lock) */
    int last_at = 0;                         /* where in the queue that was put */
    /* the reader's (under the pads' lock) */
    int fd = -1;
    bool dead = false;                       /* the hidraw node is gone or refused */
    /* without a HID device: the state as evdev reports it */
    tt_hid_coll made = {};
    tt_joy_info info = {};
    tt_joy_layout layout = {};
    bool live = false, synced = false;       /* takes events; has the state from before them too */
    int abs[ABS_CNT] = {};
    uint8_t keys[KEY_CNT / 8 + 1] = {}, seen_keys[KEY_CNT / 8 + 1] = {};
    uint64_t seen_abs = 0;
    std::vector<uint8_t> report;             /* the last one sent */
    raw_pad() = default;
    raw_pad(const raw_pad &) = delete;
    raw_pad &operator=(const raw_pad &) = delete;
    ~raw_pad();
};
typedef std::shared_ptr<raw_pad> raw_pad_ref;

namespace tt_user32 {
constexpr uintptr_t RAW_JOY_BASE = 0x100;    /* hDevice of a controller: this + its joystick id */
constexpr USHORT raw_pad_usages[] = { 4 /* joystick */, 5 /* gamepad */, 8 /* multi-axis controller */ };
static inline bool raw_is_pad_usage(USHORT u) { return u == raw_pad_usages[0] || u == raw_pad_usages[1] || u == raw_pad_usages[2]; }
extern uint64_t raw_pad_rt[3];               /* their routes, words like raw_mouse_rt */
void raw_pads_look(void);                    /* before a registration counts: the controllers there are known, and followed from now on */
void raw_pads_changed(void);                 /* the routes changed: the reader starts, stops or looks again */
std::vector<raw_pad_ref> raw_pads_known(void);
/* null: no such controller. Without `described` at once, maybe only with usage, vid, pid and ver; with it also what its reports are,
 * which is open for up to half a second after the pad came (the caller sleeps, without a lock) */
raw_pad_ref raw_pad_of(const tt_joy_info &j, bool described);
/* user32_events.cpp */
extern uint8_t *raw_hid[RAW_RING];           /* the bytes of the HID entries of raw_ring (raw_lock); an entry's stay until the next one */
void post_raw_hid(const raw_route &rt, raw_pad &p, const uint8_t *report);
}
