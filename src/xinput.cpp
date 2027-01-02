/*
 * XInput on Linux evdev.
 *
 * Gamepads are read straight from /dev/input/event* (logind's uaccess rules give the seat
 * user access to joystick nodes, so this works under any Wayland compositor without root).
 * Steam Input's virtual pads, xpad (Xbox), hid-playstation, hid-nintendo, xone/xpadneo
 * all show up here, so one backend covers them.
 *
 *  - discovery: initial scan + inotify on the directory (IN_ATTRIB too: udev fixes the
 *    permissions after the node appears); a node is a controller if it has BTN_SOUTH or
 *    BTN_JOYSTICK plus ABS_X, so the motion/touchpad sub-devices of a DualSense are skipped.
 *    Only one with BTN_SOUTH (BTN_GAMEPAD) is an XInput pad, the others are for DirectInput
 *  - mapping (positional, as XInput games expect): face buttons by position; xpad reports
 *    the left button as 0x133, while Sony/Nintendo drivers follow the kernel gamepad spec
 *    (0x133 = BTN_NORTH, top). Sticks are rescaled from their ABS ranges, Y inverted;
 *    right stick and analog triggers: find_axes(), digital BTN_TL2/TR2 otherwise; the d-pad
 *    from HAT0 or BTN_DPAD_*
 *  - rumble: FF_RUMBLE effect, left motor = strong (low frequency), right = weak. Requests are coalesced: a value the
 *    pad already has is not sent again, and one that comes within RUMBLE_MIN_MS of the last write waits for the
 *    input thread, which has the latest such value sent then (games set the motors every frame, through XInput, XUSB
 *    and Windows.Gaming.Input; each write is an EVIOCSFF and an output report, on Bluetooth a radio packet). A
 *    change after a quiet spell goes out at once. A thread of its own does the writes (motor_thread): while one waits for
 *    a slow device, all pads are still read.
 *  - user indices 0..3 are assigned on connect and kept until that pad disconnects; then the first pad without one gets it
 *
 * The node is never grabbed, so Steam and the desktop keep seeing it. For testing,
 * TITANIA_INPUT_DIR points the scanner somewhere else and a FIFO (or a stream socket, which several processes
 * can open) there acts as a synthetic
 * device (text capability header, then struct input_event records; see tests/fake_pad.py).
 */
#include "titania.h"
#include "joystick.h"
#include "hid.h"
#include "util/stdcall_takes.h"
#include "util/fd_io.h"
#include "util/sysv_lock.h"
#include "util/readlink_str.h"
#include "util/open_eintr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/poll_eintr.h"
#include "util/steam_input_filter.h"
#include "util/try_shared.h"
#include "util/try_alloc.h"
#include "util/readlink_str.h"
#include "util/io_threads.h"
extern bool tt_trace_budget(unsigned *n, const char *what);   /* process.cpp */
#define TT_NOSP __attribute__((no_stack_protector))
#include "util/keep_errno.h"
#include <linux/input.h>
#include <sys/inotify.h>
#include <sys/eventfd.h>
#include <algorithm>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <poll.h>
#include <dirent.h>
#include <limits.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdarg.h>
#include <bitset>
#include <deque>
#include <memory>
#include <string>
#include <vector>

namespace {

template <class T>
static int evdev_ioctl(int fd, unsigned long req, T arg)
{
    int r;
    do { r = ioctl(fd, req, arg); } while (r < 0 && errno == EINTR);
    return r;
}

struct XINPUT_GAMEPAD { WORD wButtons; BYTE bLeftTrigger, bRightTrigger; SHORT sThumbLX, sThumbLY, sThumbRX, sThumbRY; };
struct XINPUT_STATE { DWORD dwPacketNumber; XINPUT_GAMEPAD Gamepad; };
struct XINPUT_VIBRATION { WORD wLeftMotorSpeed, wRightMotorSpeed; };
struct XINPUT_CAPABILITIES { BYTE Type, SubType; WORD Flags; XINPUT_GAMEPAD Gamepad; XINPUT_VIBRATION Vibration; };
struct XINPUT_CAPABILITIES_EX { XINPUT_CAPABILITIES Capabilities; WORD VendorId, ProductId, VersionNumber, unk1; DWORD unk2; };
struct XINPUT_BATTERY_INFORMATION { BYTE BatteryType, BatteryLevel; };
struct XINPUT_KEYSTROKE { WORD VirtualKey; WCHAR Unicode; WORD Flags; BYTE UserIndex, HidCode; };
static_assert(sizeof(XINPUT_STATE) == 16 && sizeof(XINPUT_CAPABILITIES) == 20 && sizeof(XINPUT_KEYSTROKE) == 8);

enum : WORD {
    DPAD_UP = 0x0001, DPAD_DOWN = 0x0002, DPAD_LEFT = 0x0004, DPAD_RIGHT = 0x0008, START = 0x0010, BACK = 0x0020,
    LEFT_THUMB = 0x0040, RIGHT_THUMB = 0x0080, LEFT_SHOULDER = 0x0100, RIGHT_SHOULDER = 0x0200, GUIDE = 0x0400,
    BTN_A_ = 0x1000, BTN_B_ = 0x2000, BTN_X_ = 0x4000, BTN_Y_ = 0x8000,
};
#define ERROR_DEVICE_NOT_CONNECTED 1167
#define ERROR_EMPTY 4306
#define ERROR_BAD_ARGUMENTS 160
#define TRIGGER_THRESHOLD 30

struct Pad {
    uint32_t id = 0;                 /* connection id for the joystick API (src/joystick.h) */
    int absval[ABS_CNT] = {};
    std::bitset<KEY_CNT> down;
    uint8_t down_bits[KEY_CNT / 8 + 1] = {};
    uint8_t ffbits[FF_CNT / 8 + 1] = {};
    int ff_max = 0;
    int synth_ff_next = 0;
    int fd = -1;
    dev_t rdev = 0; ino_t ino = 0;   /* the node it was opened from: another device may get its name */
    bool synthetic = false;
    bool hidden = false;             /* Steam's filter hides it now (xi.filter): not for the joystick API's lists */
    std::string path, name, syspath;
    FILE *fflog = nullptr;
    uint16_t vendor = 0, product = 0, version = 0;
    struct { int min = 0, max = 0; bool present = false; } abs[ABS_CNT];
    std::bitset<KEY_CNT> keys;
    bool ff = false, spec_layout = false, seq_buttons = false, analog_lt = false, analog_rt = false;
    bool right_z = false, gas_brake = false, trig_rx_ry = false;   /* find_axes */
    int ff_id = -1;
    int ff_pins = 0;                 /* tt_joy_ff_* calls using fd outside xi.lock; closed: freed by the last one */
    bool closed = false, ff_gain_low = false;   /* ff_gain_low: FF_GAIN set below 0xFFFF */
    bool ff_gain_known = false;      /* this process has written FF_GAIN (take_full_gain) */
    XINPUT_VIBRATION vib = {};
    bool vib_from_xinput = true;     /* vib set by XInputSetState, not by WGI/XUSB (tt_joy_rumble): only it obeys XInputEnable and the overlay */
    UINT64 ff_armed_at = 0;
    bool ff_sent = false;            /* the motors have ff_s/ff_w, written at ff_sent_at */
    WORD ff_s = 0, ff_w = 0;
    UINT64 ff_sent_at = 0;
    bool ff_pend = false, ff_busy = false; /* ff_ps/ff_pw wait for the input thread (RUMBLE_MIN_MS or in-flight ioctl) */
    WORD ff_ps = 0, ff_pw = 0;
    int slot = -1, last_slot = -1;
    int slot_prio = 0;               /* 2: Steam Virtual Gamepad, 1: BTN_GAMEPAD pad, 0: stick, wheel or pedals, never a slot */
    /* staged by events, published at SYN_REPORT */
    XINPUT_GAMEPAD pend = {};
    WORD pend_btn = 0;
    int hat_x = 0, hat_y = 0;
    bool guide_pend = false;
    /* published */
    XINPUT_GAMEPAD cur = {};
    bool guide = false;
    uint32_t ks_down = 0;            /* XInputGetKeystroke: bits 0..15 buttons/triggers, 16..23 L-stick, 24..31 R-stick */
    int8_t ks_rep_bit = -1;          /* most recently pressed key bit for XINPUT_KEYSTROKE_REPEAT, -1 if none */
    UINT64 ks_rep_at = 0;            /* tt_qpc_fast_100ns() when next repeat fires */
    DWORD packet = 0;
    uint16_t bus = BUS_VIRTUAL;      /* EVIOCGID's bus type (synthetic devices: "bus N", else virtual) */
    /* XInputGetBatteryInformation: the power supply is found by the input thread (bat_resolve_at: when
     * to look, 0: done; a second look 3 s later, as some drivers add the supply after the input node),
     * read by the battery thread (bat_req: a reading is wanted); never on the caller's thread */
    std::string bat_dir;
    int bat_tries = 0;
    UINT64 bat_resolve_at = 0;
    bool bat_req = false;
    BYTE bat_type = 1, bat_level = 3; /* BATTERY_TYPE_WIRED, BATTERY_LEVEL_FULL until a reading says otherwise */
    bool bat_has_info = false;
    tt_joy_battery_info bat_info = {};
    UINT64 bat_qpc = 0;              /* when it was read (tt_qpc_fast_100ns(), 0 = never) */
};

struct {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t bat_cond = PTHREAD_COND_INITIALIZER;
    pthread_cond_t guide_cond = PTHREAD_COND_INITIALIZER;
    uint64_t guide_gen[4] = {};
    uint64_t guide_cancel[4] = {};
    pthread_once_t once = PTHREAD_ONCE_INIT;
    std::string dir;
    int ino = -1, dir_wd = -1;
    int wake = -1;                   /* eventfd: a coalesced rumble value or filter watch update waits (input thread's poll) */
    std::string filter_watch_file;   /* SteamVirtualGamepadInfo file path last signalled to input_thread */
    uint64_t filter_watch_gen = 0;   /* bumped under xi.lock whenever filter_watch_file changes */
    std::vector<Pad *> pads;
    Pad *slot[4] = {};
    bool enabled = true;
    uint32_t overlay_seen = 0;   /* tt_steam_overlay_gen the motors follow (input thread) */
    bool overlay_unwatched = false;   /* no pad vibrates: the input thread does not look at the overlay */
    std::shared_ptr<const tt_si_source> filter;   /* what every Pad::hidden was decided from; none: decide again */
    std::deque<XINPUT_KEYSTROKE> keyq[4];
    bool xinput_off = false;         /* TITANIA_XINPUT=0: XInput sees no pads; DirectInput still does */
    uint32_t next_id = 0;
    std::vector<std::pair<tt_joy_listener, void *>> listeners;
    std::vector<std::pair<tt_joy_batch_listener, void *>> batch_listeners;
} xi;
/* what XInputGetState(Ex) reads, per user index, published under xi.lock with a sequence count
 * (odd while written) so a poll takes no lock: games poll all four slots every frame, and the
 * input thread holds xi.lock while it applies a batch of events (a lock per poll was ~40-50 ns
 * and could wait behind that batch) */
struct alignas(64) Snap { uint32_t seq; bool connected, guide, ff; DWORD packet; XINPUT_GAMEPAD pad; };
static_assert(alignof(Snap) == 64 && sizeof(Snap) == 64, "Snap cache-line padded");
Snap snap[4];
/* cached battery snapshot per slot, published under xi.lock so XInputGetBatteryInformation stays lock-free and 0-spill */
struct alignas(64) BatSnap {
    uint32_t seq;
    bool connected, has_dir, req;
    BYTE type, level;
    uint64_t qpc;
};
static_assert(alignof(BatSnap) == 64 && sizeof(BatSnap) == 64, "BatSnap cache-line padded");
BatSnap bat_snap[4];
constexpr UINT64 BAT_REFRESH_100NS = 10000000ULL;   /* 1 s in QPC 100 ns ticks */
extern "C" WINAPI uint64_t tt_qpc_fast_100ns(void);
uint8_t xi_slot_mask, xi_keyq_mask;   /* bit s: slot connected / has queued keystroke or held repeat (published under xi.lock) */
alignas(8) uint64_t ks_rep_due[4] = { UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX };   /* 0=queued, UINT64_MAX=idle, else next repeat 100ns QPC */
alignas(8) uint64_t xi_vib_fast[4];   /* atomic: bit32=valid, bits33..63=overlay_gen, bits0..15=strong, bits16..31=weak */
void *xi_filter_env, *xi_filter_ver;  /* published under xi.lock: fast-path check for PEB env changes */
uint8_t xi_filter_active;
uint8_t xi_filter_has_file;            /* 1 if xi.filter->file is non-empty */
uint64_t xi_filter_want_gen;           /* latest filter_watch_gen published under xi.lock */
uint64_t xi_filter_watched_gen;        /* filter_watch_gen armed in input_thread's inotify watch (0 = unwatched) */
alignas(64) uint64_t g_joy_hotplug_gen = 0;   /* bumped under xi.lock on visible pad add/remove/filter change and at start() end */
alignas(64) uint64_t g_joy_rumble_gen = 1;    /* bumped under xi.lock on every rumble or hotplug mutation (0 = invalid/uncached) */
static inline void bump_hotplug_gen()
{
    __atomic_add_fetch(&g_joy_hotplug_gen, 1, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_joy_rumble_gen, 1, __ATOMIC_RELEASE);
}
void publish_key_masks()   /* xi.lock held */
{
    uint8_t sm = 0, km = 0;
    for (int s = 0; s < 4; s++) {
        uint64_t due = UINT64_MAX;
        if (!xi.xinput_off && xi.slot[s]) {
            sm |= (uint8_t)(1u << s);
            if (xi.enabled) {
                if (!xi.keyq[s].empty()) { km |= (uint8_t)(1u << s); due = 0; }
                else if (xi.slot[s]->ks_rep_bit >= 0) { km |= (uint8_t)(1u << s); due = xi.slot[s]->ks_rep_at; }
            }
        }
        __atomic_store_n(&ks_rep_due[s], due, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&xi_slot_mask, sm, __ATOMIC_RELEASE);
    __atomic_store_n(&xi_keyq_mask, km, __ATOMIC_RELEASE);
}
void publish_vib_fast_locked(int i)   /* xi.lock held */
{
    if (i < 0 || i >= 4) return;
    Pad *p = !xi.xinput_off ? xi.slot[i] : nullptr;
    uint64_t v = 0;
    if (p && p->vib_from_xinput && !p->ff_busy && p->ff_sent && !p->ff_pend) {
        uint32_t ov = __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED);
        bool on = xi.enabled && !(ov & 1u);
        WORD strong = on ? p->vib.wLeftMotorSpeed : 0;
        WORD weak = on ? p->vib.wRightMotorSpeed : 0;
        if (strong == p->ff_s && weak == p->ff_w &&
            (!xi.overlay_unwatched || (!p->vib.wLeftMotorSpeed && !p->vib.wRightMotorSpeed))) {
            v = (1ULL << 32) | ((uint64_t)(ov & 0x7FFFFFFFu) << 33)
              | (uint32_t)p->vib.wLeftMotorSpeed | ((uint64_t)p->vib.wRightMotorSpeed << 16);
        }
    }
    __atomic_store_n(&xi_vib_fast[i], v, __ATOMIC_RELEASE);
}
void publish_bat_locked(int i)   /* xi.lock held */
{
    if (i < 0 || i >= 4) return;
    BatSnap &bs = bat_snap[i];
    Pad *p = xi.xinput_off ? nullptr : xi.slot[i];
    bool conn = p != nullptr;
    bool has_dir = p && !p->bat_dir.empty();
    bool req = p && p->bat_req;
    BYTE type = p ? p->bat_type : 0;
    BYTE level = p ? p->bat_level : 0;
    uint64_t qpc = p ? p->bat_qpc : 0;
    if (bs.connected == conn && bs.has_dir == has_dir && bs.req == req &&
        bs.type == type && bs.level == level && bs.qpc == qpc)
        return;
    uint32_t q = __atomic_load_n(&bs.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&bs.seq, q + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    bs.connected = conn;
    bs.has_dir = has_dir;
    bs.req = req;
    bs.type = type;
    bs.level = level;
    bs.qpc = qpc;
    __atomic_store_n(&bs.seq, q + 2, __ATOMIC_RELEASE);
}
void publish(int i)   /* xi.lock held */
{
    if (i < 0 || i >= 4) return;
    Snap &s = snap[i];
    Pad *p = xi.xinput_off ? nullptr : xi.slot[i];
    uint32_t q = __atomic_load_n(&s.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&s.seq, q + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    s.connected = p != nullptr;
    s.packet = p ? p->packet : 0;
    s.guide = p && xi.enabled && p->guide;
    s.ff = p && p->ff;
    if (p && xi.enabled) s.pad = p->cur; else memset(&s.pad, 0, sizeof s.pad);   /* XInputEnable(FALSE): neutral state */
    __atomic_store_n(&s.seq, q + 2, __ATOMIC_RELEASE);
    publish_bat_locked(i);
    publish_key_masks();
    publish_vib_fast_locked(i);
    if (!p) pthread_cond_broadcast(&xi.guide_cond);
}
/* xi.lock held: hotplug notifications (TT_JOY_ADDED / -1). High-rate input_thread EV_ABS/EV_KEY/EV_SYN
 * batches are staged under xi.lock and dispatched after dropping xi.lock via dispatch_staged(). */
void notify(Pad &p, int type, int code, int v)
{
    for (auto &l : xi.listeners) l.first(l.second, p.id, type, code, v);
    if (!xi.batch_listeners.empty()) {
        tt_joy_event ev = { p.id, type, code, v };
        for (auto &b : xi.batch_listeners) b.first(b.second, &ev, 1);
    }
}
void dispatch_staged(const std::vector<tt_joy_event> &evs,
                     const std::pair<tt_joy_listener, void *> *ls, size_t nls,
                     const std::pair<tt_joy_batch_listener, void *> *bls, size_t nbls)
{
    if (evs.empty()) return;
    for (size_t i = 0; i < nls; i++)
        for (const tt_joy_event &e : evs)
            ls[i].first(ls[i].second, e.id, e.type, e.code, e.value);
    for (size_t i = 0; i < nbls; i++)
        bls[i].first(bls[i].second, evs.data(), evs.size());
}

UINT64 now_ms() { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (UINT64)t.tv_sec * 1000u + (uint32_t)t.tv_nsec / 1000000u; }

/* ------------------------------------------------------------------ mapping */

SHORT stick(const Pad &p, int code, int v, bool invert)
{
    int lo = p.abs[code].min, hi = p.abs[code].max;
    if (hi <= lo) return 0;
    long long n = (((long long)v - lo) * 65535) / ((long long)hi - lo) - 32768;
    if (invert) n = -n;   /* evdev: down is positive; XInput: up is positive */
    if (n < -32768) n = -32768;
    if (n > 32767) n = 32767;
    return (SHORT)n;
}
BYTE trigger(const Pad &p, int code, int v)
{
    int lo = p.abs[code].min, hi = p.abs[code].max;
    if (hi <= lo) return 0;
    long long n = (((long long)v - lo) * 255) / ((long long)hi - lo);
    return (BYTE)(n < 0 ? 0 : n > 255 ? 255 : n);
}

WORD key_bit(const Pad &p, int code)
{
    if (p.seq_buttons) {
        /* generic HID pads with contiguous buttons (no BTN_THUMBR, with BTN_C and BTN_Z):
         * 1..4 face, 5..6 shoulders, 7..8 L2/R2 (or Back/Start if <10 buttons), 9..10 Back/Start, 11..13 L3/R3/Guide */
        bool has_trig_btns = p.keys.test(BTN_TL2) && p.keys.test(BTN_TR2);
        switch (code) {
        case BTN_SOUTH: return BTN_A_;
        case BTN_EAST: return BTN_B_;
        case BTN_C: return BTN_X_;
        case BTN_NORTH: return BTN_Y_;
        case BTN_WEST: return LEFT_SHOULDER;
        case BTN_Z: return RIGHT_SHOULDER;
        case BTN_TL: return has_trig_btns ? 0 : BACK;
        case BTN_TR: return has_trig_btns ? 0 : START;
        case BTN_TL2: return BACK;
        case BTN_TR2: return START;
        case BTN_SELECT: return LEFT_THUMB;
        case BTN_START: return RIGHT_THUMB;
        case BTN_MODE: return GUIDE;
        case BTN_DPAD_UP: return DPAD_UP;
        case BTN_DPAD_DOWN: return DPAD_DOWN;
        case BTN_DPAD_LEFT: return DPAD_LEFT;
        case BTN_DPAD_RIGHT: return DPAD_RIGHT;
        }
        return 0;
    }
    switch (code) {
    case BTN_SOUTH: return BTN_A_;
    case BTN_EAST: return BTN_B_;
    case 0x133: return p.spec_layout ? BTN_Y_ : BTN_X_;   /* BTN_NORTH / xpad's BTN_X */
    case 0x134: return p.spec_layout ? BTN_X_ : BTN_Y_;   /* BTN_WEST / xpad's BTN_Y */
    case BTN_TL: return LEFT_SHOULDER;
    case BTN_TR: return RIGHT_SHOULDER;
    case BTN_SELECT: return BACK;
    case KEY_BACK: return p.keys.test(BTN_SELECT) ? 0 : BACK;
    case BTN_START: return START;
    case BTN_MODE: return GUIDE;
    case KEY_HOMEPAGE: return p.keys.test(BTN_MODE) ? 0 : GUIDE;
    case BTN_THUMBL: return LEFT_THUMB;
    case BTN_THUMBR: return RIGHT_THUMB;
    case BTN_DPAD_UP: return DPAD_UP;
    case BTN_DPAD_DOWN: return DPAD_DOWN;
    case BTN_DPAD_LEFT: return DPAD_LEFT;
    case BTN_DPAD_RIGHT: return DPAD_RIGHT;
    }
    return 0;
}

/* DS4 / DualSense generic HID report descriptors declare Generic Desktop Z/Rz (right stick) before Rx/Ry (triggers). */
bool hid_desc_z_rz_before_rx_ry(const uint8_t *d, size_t n)
{
    uint32_t page = 0, rcount = 0;
    struct { uint32_t page, rcount; } stk[8] = {};
    int sp = 0, ord = 0;
    int pos_z = -1, pos_rx = -1, pos_ry = -1, pos_rz = -1;
    uint32_t usages[256];
    size_t nusages = 0;
    uint32_t umin = 0, umax = 0;
    bool has_min = false, has_max = false;
    auto record = [&](uint32_t full) {
        if ((full >> 16) == 0x01) {
            uint32_t u = full & 0xFFFF;
            if (u == 0x32 && pos_z < 0) pos_z = ord;
            else if (u == 0x33 && pos_rx < 0) pos_rx = ord;
            else if (u == 0x34 && pos_ry < 0) pos_ry = ord;
            else if (u == 0x35 && pos_rz < 0) pos_rz = ord;
        }
        ord++;
    };
    for (size_t i = 0; i < n;) {
        uint8_t b = d[i++];
        if (b == 0xFE) {
            if (i >= n) break;
            size_t len = d[i];
            if (i + 2 + len > n) break;
            i += 2 + len;
            continue;
        }
        unsigned sz = b & 3;
        if (sz == 3) sz = 4;
        if (i + sz > n) break;
        uint32_t val = 0;
        for (unsigned k = 0; k < sz; k++) val |= (uint32_t)d[i + k] << (8 * k);
        i += sz;
        unsigned type = (b >> 2) & 3, tag = (b >> 4) & 15;
        if (type == 1) {
            if (tag == 0) page = val;
            else if (tag == 9) rcount = val;
            else if (tag == 10) { if (sp < 8) stk[sp++] = { page, rcount }; }
            else if (tag == 11) { if (sp > 0) { --sp; page = stk[sp].page; rcount = stk[sp].rcount; } }
        } else if (type == 2) {
            uint32_t full = sz == 4 ? val : ((page << 16) | (val & 0xFFFF));
            if (tag == 0) { if (nusages < 256) usages[nusages++] = full; }
            else if (tag == 1) { umin = full; has_min = true; }
            else if (tag == 2) { umax = full; has_max = true; }
        } else if (type == 0) {
            if (tag == 8 && (val & 2) && !(val & 1)) {   /* Input (Data, Variable) */
                uint32_t cnt = std::min<uint32_t>(rcount, 256);
                if (has_min && has_max && umax >= umin) {
                    for (uint32_t k = 0; k < cnt; k++) record(k <= umax - umin ? umin + k : umax);
                } else if (nusages > 0) {
                    for (uint32_t k = 0; k < cnt; k++) record(k < nusages ? usages[k] : usages[nusages - 1]);
                }
            }
            nusages = 0; has_min = has_max = false;
        }
    }
    return pos_z >= 0 && pos_rz >= 0 && pos_rx >= 0 && pos_ry >= 0 &&
           pos_z < pos_rx && pos_z < pos_ry && pos_rz < pos_rx && pos_rz < pos_ry;
}

bool hid_generic_ds_axes(const Pad &p)
{
    if (p.syspath.empty()) return false;
    std::string dir = p.syspath;
    int fd = tt_open_eintr((dir + "/report_descriptor").c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        char *real = realpath((p.syspath + "/device").c_str(), nullptr);
        if (!real) return false;
        dir = real;
        free(real);
        fd = tt_open_eintr((dir + "/report_descriptor").c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
    }
    std::string drv;
    if (tt_readlink_str((dir + "/driver").c_str(), drv)) {
        size_t sl = drv.rfind('/');
        const char *base = sl != std::string::npos ? drv.c_str() + sl + 1 : drv.c_str();
        if (strcmp(base, "hid-generic")) { close(fd); return false; }
    }
    std::unique_ptr<uint8_t[]> buf(new (std::nothrow) uint8_t[4096]);
    if (!buf) { close(fd); return false; }
    size_t n = 0;
    bool ok = tt_read_all_fd(fd, buf.get(), 4096, &n);
    close(fd);
    return ok && hid_desc_z_rz_before_rx_ry(buf.get(), n);
}

/* Which axes are the right stick and the triggers. The kernel's gamepad specification has the stick on RX/RY and the
 * triggers on HAT2 (most drivers: Z/RZ). A HID pad without a driver of its own has the stick on Z/RZ and its triggers are
 * accelerator and brake (Android's layout, most Bluetooth pads), Rx/Ry (DS4/DualSense on hid-generic), or only buttons.
 * Without a Y axis it is no pad with sticks: a wheel's Z/RZ and GAS/BRAKE are pedals. */
void find_axes(Pad &p)
{
    p.seq_buttons = p.keys.test(BTN_C) && p.keys.test(BTN_Z) && !p.keys.test(BTN_THUMBR);
    auto both = [&](int a, int b) { return p.abs[a].present && p.abs[b].present; };
    bool y = p.abs[ABS_Y].present, pedals = y && both(ABS_GAS, ABS_BRAKE);
    bool all6 = y && both(ABS_Z, ABS_RZ) && both(ABS_RX, ABS_RY);
    p.trig_rx_ry = all6 && hid_generic_ds_axes(p);
    p.right_z = p.trig_rx_ry ||
                (y && both(ABS_Z, ABS_RZ) && !both(ABS_RX, ABS_RY) &&
                 (pedals || p.seq_buttons || (p.keys.test(BTN_TL2) && p.keys.test(BTN_TR2))));
    p.analog_lt = p.trig_rx_ry || (p.abs[ABS_Z].present && !p.right_z) || p.abs[ABS_HAT2Y].present;
    p.analog_rt = p.trig_rx_ry || (p.abs[ABS_RZ].present && !p.right_z) || p.abs[ABS_HAT2X].present;
    p.gas_brake = pedals && !p.analog_lt && !p.analog_rt;
    if (p.gas_brake) p.analog_lt = p.analog_rt = true;
}

void apply(Pad &p, int type, int code, int v, std::vector<tt_joy_event> *staged = nullptr)
{
    if (type == EV_KEY && code >= 0 && code < KEY_CNT) {
        p.down.set((size_t)code, v != 0);
        if (v) p.down_bits[code / 8] |= (uint8_t)(1u << (code % 8));
        else p.down_bits[code / 8] &= (uint8_t)~(1u << (code % 8));
    }
    else if (type == EV_ABS && code >= 0 && code < ABS_CNT) p.absval[code] = v;
    else return;
    if (p.id && !p.hidden) {
        if (staged) {
            if (tt::try_vec_grow(*staged, staged->size() + 1u)) staged->push_back({ p.id, type, code, v });
        } else notify(p, type, code, v);
    }
    if (type == EV_KEY) {
        if (p.seq_buttons) {
            if (p.keys.test(BTN_TL2) && p.keys.test(BTN_TR2)) {
                if (code == BTN_TL) { if (!p.analog_lt) p.pend.bLeftTrigger = v ? 255 : 0; return; }
                if (code == BTN_TR) { if (!p.analog_rt) p.pend.bRightTrigger = v ? 255 : 0; return; }
            }
        } else {
            if (code == BTN_TL2 && !p.analog_lt) { p.pend.bLeftTrigger = v ? 255 : 0; return; }
            if (code == BTN_TR2 && !p.analog_rt) { p.pend.bRightTrigger = v ? 255 : 0; return; }
        }
        WORD b = key_bit(p, code);
        if (b == GUIDE) p.guide_pend = v;
        else if (b) p.pend_btn = v ? (p.pend_btn | b) : (p.pend_btn & ~b);
    } else if (type == EV_ABS) {
        switch (code) {
        case ABS_X: p.pend.sThumbLX = stick(p, code, v, false); break;
        case ABS_Y: p.pend.sThumbLY = stick(p, code, v, true); break;
        case ABS_RX:
            if (p.trig_rx_ry) p.pend.bLeftTrigger = trigger(p, code, v);
            else p.pend.sThumbRX = stick(p, code, v, false);
            break;
        case ABS_RY:
            if (p.trig_rx_ry) p.pend.bRightTrigger = trigger(p, code, v);
            else p.pend.sThumbRY = stick(p, code, v, true);
            break;
        case ABS_Z: if (p.right_z) { p.pend.sThumbRX = stick(p, code, v, false); break; } [[fallthrough]];
        case ABS_HAT2Y: if (p.analog_lt && !p.trig_rx_ry) p.pend.bLeftTrigger = trigger(p, code, v); break;
        case ABS_RZ: if (p.right_z) { p.pend.sThumbRY = stick(p, code, v, true); break; } [[fallthrough]];
        case ABS_HAT2X: if (p.analog_rt && !p.trig_rx_ry) p.pend.bRightTrigger = trigger(p, code, v); break;
        case ABS_BRAKE: if (p.gas_brake) p.pend.bLeftTrigger = trigger(p, code, v); break;
        case ABS_GAS: if (p.gas_brake) p.pend.bRightTrigger = trigger(p, code, v); break;
        case ABS_HAT0X: p.hat_x = v < 0 ? -1 : v > 0; break;
        case ABS_HAT0Y: p.hat_y = v < 0 ? -1 : v > 0; break;
        }
    }
}

constexpr int THUMB_KS_THRESHOLD = 20000;
constexpr UINT64 KS_REPEAT_DELAY_100NS = 400ULL * 10000;
constexpr UINT64 KS_REPEAT_PERIOD_100NS = 100ULL * 10000;
const WORD vk_for_bit[32] = {
    0x5810, 0x5811, 0x5812, 0x5813, 0x5814, 0x5815, 0x5816, 0x5817,
    0x5805, 0x5804, 0x5806, 0x5807, 0x5800, 0x5801, 0x5802, 0x5803,
    0x5820, 0x5821, 0x5822, 0x5823, 0x5824, 0x5825, 0x5826, 0x5827,
    0x5830, 0x5831, 0x5832, 0x5833, 0x5834, 0x5835, 0x5836, 0x5837,
};

uint32_t thumb_dir_bit(SHORT x, SHORT y, int shift)
{
    int dx = (x > THUMB_KS_THRESHOLD) - (x < -THUMB_KS_THRESHOLD);
    int dy = (y > THUMB_KS_THRESHOLD) - (y < -THUMB_KS_THRESHOLD);
    if (!dx && !dy) return 0;
    int d;
    if (!dx) d = dy > 0 ? 0 : 1;
    else if (!dy) d = dx > 0 ? 2 : 3;
    else if (dy > 0) d = dx < 0 ? 4 : 5;
    else d = dx > 0 ? 6 : 7;
    return 1u << (shift + d);
}
uint32_t pad_ks_bits(const XINPUT_GAMEPAD &g)
{
    uint32_t b = (uint32_t)(g.wButtons & ~0x0C00);
    if (g.bLeftTrigger > TRIGGER_THRESHOLD) b |= 0x0400u;
    if (g.bRightTrigger > TRIGGER_THRESHOLD) b |= 0x0800u;
    b |= thumb_dir_bit(g.sThumbLX, g.sThumbLY, 16);
    b |= thumb_dir_bit(g.sThumbRX, g.sThumbRY, 24);
    return b;
}

void push_key(int slot, WORD vk, bool down)
{
    auto &q = xi.keyq[slot];
    if (!tt::try_deque_push_ok(q)) return;
    q.push_back({ vk, 0, (WORD)(down ? 1 : 2), (BYTE)slot, 0 });
}

void commit(Pad &p, bool syn = true, std::vector<tt_joy_event> *staged = nullptr)
{
    XINPUT_GAMEPAD n = p.pend;
    n.wButtons = p.pend_btn;
    if (p.hat_x < 0) n.wButtons |= DPAD_LEFT;
    if (p.hat_x > 0) n.wButtons |= DPAD_RIGHT;
    if (p.hat_y < 0) n.wButtons |= DPAD_UP;
    if (p.hat_y > 0) n.wButtons |= DPAD_DOWN;
    if (memcmp(&n, &p.cur, sizeof n) || p.guide != p.guide_pend) {
        if (p.slot >= 0) {   /* XInputGetKeystroke events; disabled: do not queue; Steam overlay: releases only */
            uint32_t now = pad_ks_bits(n);
            if (!xi.enabled) {
                p.ks_down = now;
                p.ks_rep_bit = -1;
            } else {
                bool overlay = __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED) & 1;
                uint32_t diff = now ^ p.ks_down;
                if (overlay) diff &= p.ks_down;
                if (diff) {
                    UINT64 t = 0;
                    for (int b = 0; b < 32; b++) {
                        uint32_t m = 1u << b;
                        if ((diff & m) && !(now & m)) {
                            push_key(p.slot, vk_for_bit[b], false);
                            p.ks_down &= ~m;
                            if (p.ks_rep_bit == b) p.ks_rep_bit = -1;
                        }
                    }
                    for (int b = 0; b < 32; b++) {
                        uint32_t m = 1u << b;
                        if ((diff & m) && (now & m)) {
                            push_key(p.slot, vk_for_bit[b], true);
                            p.ks_down |= m;
                            if (!t) t = tt_qpc_fast_100ns();
                            p.ks_rep_bit = (int8_t)b;
                            p.ks_rep_at = t + KS_REPEAT_DELAY_100NS;
                        }
                    }
                }
            }
        }
        bool guide_changed = (p.guide != p.guide_pend);
        p.cur = n;
        p.guide = p.guide_pend;
        p.packet++;
        if (guide_changed && p.slot >= 0 && p.slot < 4) {
            xi.guide_gen[p.slot]++;
            pthread_cond_broadcast(&xi.guide_cond);
        }
        publish(p.slot);
    }
    /* Notify listeners of SYN_REPORT even when XINPUT_GAMEPAD did not change, so non-XInput axes/buttons
     * on wheels and flight sticks are not starved. */
    if (p.id && syn && !p.hidden) {
        if (staged) {
            if (tt::try_vec_grow(*staged, staged->size() + 1u)) staged->push_back({ p.id, EV_SYN, SYN_REPORT, 0 });
        } else notify(p, EV_SYN, SYN_REPORT, 0);
    }
}

/* ------------------------------------------------------------------ rumble */

constexpr UINT64 RUMBLE_MIN_MS = 8;   /* at most one motor write per pad in this time (125 Hz, a USB pad's output rate) */

struct RumbleJob {
    Pad *p;
    int fd;
    int ff_id;
    WORD strong, weak;
    bool full_gain;
};
struct RumbleJobs {
    RumbleJob sbuf[2];
    size_t scount = 0;
    std::vector<RumbleJob> hbuf;
    bool reserve_one()
    {
        return scount < 2 || tt::try_vec_grow(hbuf, hbuf.size() + 1u);
    }
    void push_back(const RumbleJob &j)
    {
        if (scount < 2) sbuf[scount++] = j;
        else hbuf.push_back(j);
    }
    bool empty() const { return scount == 0; }
};
void free_pad(Pad *p);
int ff_write(int fd, int code, int value);

/* The kernel keeps a device's FF_GAIN when a program ends, also one that crashed with a low one: before its first effect a
 * process that has not chosen a gain itself sets it to full. true: the caller does that now (xi.lock held) */
bool take_full_gain(Pad &p)
{
    if (p.ff_gain_known || !(p.ffbits[FF_GAIN / 8] & (1 << (FF_GAIN % 8)))) return false;
    return p.ff_gain_known = true;
}

/* stage a motor write (xi.lock held); real evdev ioctl/write runs unlocked in run_rumble_jobs() */
void send_rumble_locked(Pad &p, WORD strong, WORD weak, RumbleJobs &jobs)
{
    if (p.ff_busy) {
        p.ff_pend = true; p.ff_ps = strong; p.ff_pw = weak;
        publish_vib_fast_locked(p.slot);
        return;
    }
    if (!p.synthetic && p.ff && (strong || weak || p.ff_id >= 0) && !jobs.reserve_one()) {
        p.ff_pend = true; p.ff_ps = strong; p.ff_pw = weak; p.ff_sent_at = now_ms();
        publish_vib_fast_locked(p.slot);
        return;
    }
    p.ff_sent = true; p.ff_s = strong; p.ff_w = weak; p.ff_sent_at = now_ms(); p.ff_pend = false;
    if (p.synthetic) {
        if (p.fflog) { fprintf(p.fflog, "%srumble %u %u\n", (strong || weak) && take_full_gain(p) ? "gain 65535\n" : "", strong, weak); fflush(p.fflog); }
        publish_vib_fast_locked(p.slot);
        return;
    }
    if (!p.ff) { publish_vib_fast_locked(p.slot); return; }
    if (!strong && !weak && p.ff_id < 0) { p.ff_armed_at = 0; publish_vib_fast_locked(p.slot); return; }
    p.ff_busy = true;
    p.ff_pins++;
    publish_vib_fast_locked(p.slot);
    jobs.push_back({ &p, p.fd, p.ff_id, strong, weak, (strong || weak) && take_full_gain(p) });
}
/* execute staged rumble ioctl/write outside xi.lock so slow Bluetooth/HID drivers never stall input */
void wake_signal(int fd)
{
    if (fd < 0) return;
    tt::KeepErrno ke;
    uint64_t one = 1;
    ssize_t w;
    do { w = write(fd, &one, sizeof one); } while (w < 0 && errno == EINTR);
}
void run_one_rumble_job(const RumbleJob &j)
{
    int new_id = j.ff_id;
    bool ok = true;
    bool stop = !j.strong && !j.weak;
    if (stop) {
        if (j.ff_id >= 0) {
            struct input_event e = {}; e.type = EV_FF; e.code = (uint16_t)j.ff_id; e.value = 0;
            ssize_t w;
            do { w = write(j.fd, &e, sizeof e); } while (w < 0 && errno == EINTR);
        }
    } else {
        if (j.full_gain) ff_write(j.fd, FF_GAIN, 0xFFFF);
        struct ff_effect fe = {};
        fe.type = FF_RUMBLE;
        fe.id = (int16_t)j.ff_id;
        fe.u.rumble.strong_magnitude = j.strong;
        fe.u.rumble.weak_magnitude = j.weak;
        fe.replay.length = 0xFFFF;   /* re-armed by the input thread while active: XInput vibration lasts until changed */
        if (evdev_ioctl(j.fd, EVIOCSFF, &fe) < 0) {
            if (__builtin_expect(tt_debug, 0)) {
                int er = errno;
                static unsigned xi_ff_n;
                if (::tt_trace_budget(&xi_ff_n, "xinput EVIOCSFF failures"))
                    TT_TRACE("xinput: EVIOCSFF failed on fd %d: %s\n", j.fd, strerror(er));
            }
            ok = false;
        } else {
            new_id = fe.id;
            struct input_event e = {}; e.type = EV_FF; e.code = (uint16_t)fe.id; e.value = 1;
            ssize_t w;
            do { w = write(j.fd, &e, sizeof e); } while (w < 0 && errno == EINTR);
        }
    }
    int wake_fd = -1;
    Pad *dead = nullptr;
    {
        tt::SysvScopedLock lk(xi.lock);
        Pad *p = j.p;
        p->ff_busy = false;
        bool kick = false;
        if (!p->closed) {
            if (stop) p->ff_armed_at = 0;
            else if (!ok) p->ff_sent = false;
            else { p->ff_id = new_id; p->ff_armed_at = now_ms(); }
            kick = p->ff_pend && xi.wake >= 0;
            publish_vib_fast_locked(p->slot);
        }
        wake_fd = kick ? xi.wake : -1;
        dead = (!--p->ff_pins && p->closed) ? p : nullptr;
    }
    if (dead) free_pad(dead);
    wake_signal(wake_fd);
}
void run_rumble_jobs(const RumbleJobs &jobs)
{
    for (size_t i = 0; i < jobs.scount; i++) run_one_rumble_job(jobs.sbuf[i]);
    for (const RumbleJob &j : jobs.hbuf) run_one_rumble_job(j);
}
/* the thread that writes the motors for the input thread, started with the first vibration. At most one job per pad is here
 * (Pad::ff_busy); what a program asks for meanwhile replaces Pad::ff_ps/ff_pw. The pad's pin keeps its descriptor open. */
struct { pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER; pthread_cond_t cond = PTHREAD_COND_INITIALIZER; bool started = false; std::vector<RumbleJob> jobs; } motor;
void *motor_thread(void *)
{
    pthread_setname_np(pthread_self(), "tt-motors");
    std::vector<RumbleJob> jobs;
    for (;;) {
        pthread_mutex_lock(&motor.lock);
        while (motor.jobs.empty()) pthread_cond_wait(&motor.cond, &motor.lock);
        jobs.swap(motor.jobs);
        pthread_mutex_unlock(&motor.lock);
        for (const RumbleJob &j : jobs) run_one_rumble_job(j);
        jobs.clear();
    }
    return nullptr;
}
bool hand_to_motors(const RumbleJobs &jobs)   /* no lock held; false: there is no such thread */
{
    tt::SysvScopedLock l(motor.lock);
    if (!motor.started) {
        pthread_t th;
        if (!pthread_create(&th, nullptr, motor_thread, nullptr)) { pthread_detach(th); motor.started = true; }
    }
    bool ok = motor.started;
    if (ok) {
        size_t add = (size_t)jobs.scount + jobs.hbuf.size();
        if (add && !tt::try_vec_grow(motor.jobs, motor.jobs.size() + add)) {
            ok = false;
        } else {
            motor.jobs.insert(motor.jobs.end(), jobs.sbuf, jobs.sbuf + jobs.scount);
            motor.jobs.insert(motor.jobs.end(), jobs.hbuf.begin(), jobs.hbuf.end());
            pthread_cond_signal(&motor.cond);
        }
    }
    return ok;
}
/* the pad's vibration changed (xi.lock held): dropped when the motors already have it, else left to the input thread
 * (a real pad's EVIOCSFF can block: on a uinput pad, Steam's virtual ones, it waits for the owning process; bug:
 * XInputSetState stalled the game thread there). Written now (via jobs) only without an input thread to wake. */
void rumble_locked(Pad &p, RumbleJobs &jobs)
{
    __atomic_add_fetch(&g_joy_rumble_gen, 1, __ATOMIC_RELEASE);
    /* XInputEnable(FALSE) and the Steam overlay only silence XInput's own requests; the game's value stays in p.vib (bug: they
     * also stopped a WGI vibration, whose later rumble_locked calls took it for XInput's) */
    bool on = !p.vib_from_xinput || (xi.enabled && !(__atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED) & 1));
    WORD strong = on ? p.vib.wLeftMotorSpeed : 0, weak = on ? p.vib.wRightMotorSpeed : 0;
    if (xi.overlay_unwatched && (p.vib.wLeftMotorSpeed || p.vib.wRightMotorSpeed)) {
        xi.overlay_unwatched = false;
        wake_signal(xi.wake);
    }
    if (!p.ff_busy && p.ff_sent && strong == p.ff_s && weak == p.ff_w) { p.ff_pend = false; publish_vib_fast_locked(p.slot); return; }
    if (p.ff_busy || (p.ff_sent && now_ms() - p.ff_sent_at < RUMBLE_MIN_MS) || (p.ff && !p.synthetic && xi.wake >= 0)) {
        bool kick = !p.ff_pend && !p.ff_busy;
        p.ff_pend = true; p.ff_ps = strong; p.ff_pw = weak;
        publish_vib_fast_locked(p.slot);
        if (kick) wake_signal(xi.wake);
        return;
    }
    send_rumble_locked(p, strong, weak, jobs);
}

/* ------------------------------------------------------------------ device probing */

#define TEST_BIT(a, b) ((a)[(b) / 8] & (1 << ((b) % 8)))

bool probe_evdev(Pad &p)
{
    uint8_t keyb[KEY_CNT / 8 + 1] = {}, absb[ABS_CNT / 8 + 1] = {}, ffb[FF_CNT / 8 + 1] = {};
    if (evdev_ioctl(p.fd, EVIOCGBIT(EV_KEY, sizeof keyb), keyb) < 0) return false;
    evdev_ioctl(p.fd, EVIOCGBIT(EV_ABS, sizeof absb), absb);
    bool south = TEST_BIT(keyb, BTN_SOUTH);
    bool has_ctrl = TEST_BIT(absb, ABS_X) || (south && (TEST_BIT(absb, ABS_RX) || TEST_BIT(absb, ABS_HAT0X) || TEST_BIT(keyb, BTN_DPAD_UP)));
    if (!(south || TEST_BIT(keyb, BTN_JOYSTICK)) || !has_ctrl) return false;
    for (int k = 0; k < KEY_CNT; k++) if (TEST_BIT(keyb, k)) p.keys.set(k);
    for (int a = 0; a < ABS_CNT; a++) {
        struct input_absinfo ai;
        if (TEST_BIT(absb, a) && evdev_ioctl(p.fd, EVIOCGABS(a), &ai) >= 0) { p.abs[a].min = ai.minimum; p.abs[a].max = ai.maximum; p.abs[a].present = true; }
    }
    if (evdev_ioctl(p.fd, EVIOCGBIT(EV_FF, sizeof ffb), ffb) >= 0) {
        p.ff = TEST_BIT(ffb, FF_RUMBLE);
        memcpy(p.ffbits, ffb, sizeof ffb);
        int n = 0;
        if (evdev_ioctl(p.fd, EVIOCGEFFECTS, &n) >= 0) p.ff_max = n;
    }
    struct input_id id;
    if (evdev_ioctl(p.fd, EVIOCGID, &id) >= 0) { p.vendor = id.vendor; p.product = id.product; p.version = id.version; p.bus = id.bustype; }
    char name[128] = "";
    evdev_ioctl(p.fd, EVIOCGNAME(sizeof name - 1), name);
    p.name = name;
    /* the input device in sysfs (its parents: the HID device, USB interface, ...), for device enumeration */
    std::string node = p.path.substr(p.path.rfind('/') + 1);
    if (char *real = realpath(("/sys/class/input/" + node + "/device").c_str(), nullptr)) {
        p.syspath = real;
        free(real);
    }
    return true;
}

bool is_stick_axis(const Pad &p, int code)
{
    switch (code) {
    case ABS_X: case ABS_Y: return true;
    case ABS_RX: case ABS_RY: return !p.trig_rx_ry;
    case ABS_Z: case ABS_RZ: return p.right_z;
    default: return false;
    }
}

/* current state of an evdev node, so pads held at startup report correctly */
void sync_evdev(Pad &p, std::vector<tt_joy_event> *staged = nullptr, bool initial = false)
{
    bool abs_has[ABS_CNT] = {};
    int abs_v[ABS_CNT] = {};
    if (p.synthetic) {   /* tests: lines "type code value" in <path>.state */
        FILE *f = fopen((p.path + ".state").c_str(), "re");
        if (!f) return;
        for (int t, c, v; fscanf(f, "%d %d %d", &t, &c, &v) == 3;) {
            if (t == EV_KEY) apply(p, EV_KEY, c, v, staged);
            else if (t == EV_ABS && c >= 0 && c < ABS_CNT) { abs_has[c] = true; abs_v[c] = v; }
        }
        fclose(f);
    } else {
        uint8_t keys[KEY_CNT / 8 + 1] = {};
        if (evdev_ioctl(p.fd, EVIOCGKEY(sizeof keys), keys) >= 0) {
            for (int k : { KEY_BACK, KEY_HOMEPAGE }) if (p.keys.test(k)) apply(p, EV_KEY, k, TEST_BIT(keys, k) ? 1 : 0, staged);
            for (int k = BTN_MISC; k < KEY_CNT; k++) if (p.keys.test(k)) apply(p, EV_KEY, k, TEST_BIT(keys, k) ? 1 : 0, staged);
        }
        for (int a = 0; a < ABS_CNT; a++) {
            struct input_absinfo ai;
            if (p.abs[a].present && evdev_ioctl(p.fd, EVIOCGABS(a), &ai) >= 0) { abs_has[a] = true; abs_v[a] = ai.value; }
        }
    }
    /* Linux initializes input_absinfo.value to 0 until the hardware's first report; on unsigned
     * stick axes (min >= 0) that maps to full deflection (-32768/+32767). Seed them to center
     * when initial startup state has every axis and button at 0. */
    bool any_abs_nz = false;
    for (int a = 0; a < ABS_CNT; a++) if (abs_has[a] && abs_v[a] != 0) { any_abs_nz = true; break; }
    bool seed_center = initial && p.keys.test(BTN_GAMEPAD) && !p.down.any() && !any_abs_nz;
    for (int a = 0; a < ABS_CNT; a++) {
        if (!abs_has[a]) continue;
        int v = abs_v[a];
        if (seed_center && is_stick_axis(p, a) && p.abs[a].present && p.abs[a].min >= 0 && p.abs[a].max > p.abs[a].min)
            v = (int)(((long long)p.abs[a].min + p.abs[a].max + 1) / 2);
        apply(p, EV_ABS, a, v, staged);
    }
}

/* synthetic test device: text header up to "end", then input_event records */
bool probe_synthetic(Pad &p)
{
    std::string hdr;
    UINT64 deadline = now_ms() + 3000;
    while (hdr.size() < 4096 && (hdr.size() < 4 || hdr.compare(hdr.size() - 4, 4, "end\n"))) {
        UINT64 now = now_ms();
        if (now > deadline) return false;
        int rem = (int)std::min<UINT64>(100, deadline - now);
        if (tt_poll_fd_eintr(p.fd, POLLIN, rem) <= 0) continue;
        char c;
        ssize_t r;
        do { r = read(p.fd, &c, 1); } while (r < 0 && errno == EINTR);
        if (r == 1) hdr += c;
        else if (r == 0) usleep(10000);   /* writer not connected yet */
        else if (errno != EAGAIN) return false;
    }
    if (hdr.compare(0, 11, "TITANIA-PAD")) return false;
    size_t pos = 0;
    while (pos < hdr.size()) {
        size_t e = hdr.find('\n', pos);
        std::string line = hdr.substr(pos, e - pos);
        pos = e + 1;
        unsigned a, b; int lo, hi;
        if (!line.compare(0, 5, "name ")) p.name = line.substr(5);
        else if (!line.compare(0, 4, "sys ")) { char *r = realpath(line.c_str() + 4, nullptr); p.syspath = r ? r : line.substr(4); free(r); }
        else if (sscanf(line.c_str(), "id %x %x", &a, &b) == 2) { p.vendor = (uint16_t)a; p.product = (uint16_t)b; }
        else if (sscanf(line.c_str(), "bus %i", (int *)&a) == 1) p.bus = (uint16_t)a;
        else if (sscanf(line.c_str(), "abs %i %i %i", (int *)&a, &lo, &hi) == 3 && a < ABS_CNT) { p.abs[a].min = lo; p.abs[a].max = hi; p.abs[a].present = true; }
        else if (!line.compare(0, 4, "key ")) {
            const char *s = line.c_str() + 4; char *end;
            for (long k; (k = strtol(s, &end, 0)), end != s; s = end) if (k >= 0 && k < KEY_CNT) p.keys.set(k);
        } else if (line == "ff" || line == "ff nogain") {
            p.ff = true;                   /* a synthetic pad with force feedback has every effect type */
            for (int t : { FF_RUMBLE, FF_PERIODIC, FF_CONSTANT, FF_SPRING, FF_FRICTION, FF_DAMPER, FF_INERTIA, FF_RAMP,
                           FF_SQUARE, FF_TRIANGLE, FF_SINE, FF_SAW_UP, FF_SAW_DOWN, FF_GAIN, FF_AUTOCENTER })
                if (t != FF_GAIN || line == "ff") p.ffbits[t / 8] |= (uint8_t)(1 << (t % 8));
            p.ff_max = 16;
        }
    }
    if (p.ff) p.fflog = fopen((p.path + ".ff").c_str(), "ae");
    return true;
}

static const char *xinput_sysfs_root(void);
/* Linux sysfs input capabilities/{key,abs} always format hex words using the kernel's
 * BITS_PER_LONG (64-bit on x86_64/aarch64 even for a 32-bit i386 process), highest word first. */
unsigned kernel_cap_bits()
{
    if (sizeof(long) >= 8) return 64u;
    static unsigned bits = 0;
    unsigned b = __atomic_load_n(&bits, __ATOMIC_RELAXED);
    if (b) return b;
    struct utsname u = {};
    b = (uname(&u) == 0 && (strstr(u.machine, "64") || !strcmp(u.machine, "s390x"))) ? 64u : (unsigned)LONG_BIT;
    __atomic_store_n(&bits, b, __ATOMIC_RELAXED);
    return b;
}
bool read_caps_stack(const char *dev, const char *what, uint64_t *w, size_t max_w, size_t *out_n, unsigned *word_bits)
{
    tt::KeepErrno ke;
    *out_n = 0;
    unsigned bits = kernel_cap_bits();
    const char *r = xinput_sysfs_root();
    char sp[PATH_MAX];
    snprintf(sp, sizeof sp, "%s/sys/%s/device/capabilities/%s", (r && *r) ? r : "", dev, what);
    int fd;
    do { fd = open(sp, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    char buf[512];
    ssize_t n;
    do { n = read(fd, buf, sizeof buf - 1); } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    size_t count = 0;
    const char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (!*p) break;
        uint64_t v = 0;
        size_t len = 0;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') {
            char c = *p++;
            unsigned d;
            if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
            else return false;
            if (++len > 16) return false;
            v = (v << 4) | d;
        }
        if (v > 0xffffffffULL) bits = 64u;
        if (count >= max_w) return false;
        w[count++] = v;
    }
    *out_n = count;
    *word_bits = bits;
    return count > 0;
}
bool cap_bit_arr(const uint64_t *w, size_t n, unsigned word_bits, unsigned b)
{
    size_t idx = b / word_bits;
    return idx < n && ((w[n - 1 - idx] >> (b % word_bits)) & 1ULL) != 0;
}
bool may_be_controller(const char *dev)
{
    uint64_t ew[4], kw[32], aw[8];
    size_t en = 0, kn = 0, an = 0;
    unsigned ebits = 64u, kbits = 64u, abits = 64u;
    if (read_caps_stack(dev, "ev", ew, 4, &en, &ebits) && !cap_bit_arr(ew, en, ebits, EV_KEY))
        return false;
    bool has_k = read_caps_stack(dev, "key", kw, 32, &kn, &kbits);
    bool south = !has_k || cap_bit_arr(kw, kn, kbits, BTN_SOUTH);
    bool joy = !has_k || cap_bit_arr(kw, kn, kbits, BTN_JOYSTICK);
    if (!south && !joy) return false;
    bool has_a = read_caps_stack(dev, "abs", aw, 8, &an, &abits);
    if (!has_a || cap_bit_arr(aw, an, abits, ABS_X)) return true;
    return south && (cap_bit_arr(aw, an, abits, ABS_RX) || cap_bit_arr(aw, an, abits, ABS_HAT0X) || !has_k || cap_bit_arr(kw, kn, kbits, BTN_DPAD_UP));
}

int pad_prio(const Pad &p, const tt_si_policy &pol)
{
    return tt_si_is_steam_virtual_gamepad(p.vendor, p.product, p.name.c_str(), &pol.steam_vg_virt) ? 2
         : p.keys.test(BTN_GAMEPAD) ? 1 : 0;
}
void stop_pad_rumble_locked(Pad &p, RumbleJobs &rjobs)   /* xi.lock held */
{
    if (p.vib.wLeftMotorSpeed || p.vib.wRightMotorSpeed) {
        p.vib = {};
        rumble_locked(p, rjobs);
    }
}
void assign_slot_locked(Pad *p, RumbleJobs &rjobs)   /* xi.lock held */
{
    if (p->slot >= 0 || !p->slot_prio || p->hidden) return;
    if (xi.slot[0] && p->slot_prio > xi.slot[0]->slot_prio) {
        /* Steam's virtual gamepad is user 0 */
        int free_s = -1;
        for (int i = 1; i < 4; i++) if (!xi.slot[i]) { free_s = i; break; }
        Pad *prev = xi.slot[0];
        stop_pad_rumble_locked(*prev, rjobs);   /* PADS-2: XInputSetState(0) goes to the new pad */
        prev->ks_rep_bit = -1;
        if (free_s >= 0) {
            xi.slot[free_s] = prev;
            prev->slot = prev->last_slot = free_s;
            xi.keyq[free_s].clear();
            publish(free_s);
        } else {
            prev->slot = -1;
        }
        xi.slot[0] = p;
        p->slot = p->last_slot = 0;
        xi.keyq[0].clear();
        p->ks_rep_bit = -1;
    } else if (p->last_slot >= 0 && p->last_slot < 4 && !xi.slot[p->last_slot]) {
        int s = p->last_slot;
        xi.slot[s] = p; p->slot = s; xi.keyq[s].clear(); p->ks_rep_bit = -1;
    } else {
        for (int i = 0; i < 4; i++)
            if (!xi.slot[i]) { xi.slot[i] = p; p->slot = p->last_slot = i; xi.keyq[i].clear(); p->ks_rep_bit = -1; break; }
    }
}
void publish_filter_meta_locked()   /* xi.lock held */
{
    void *env = xi.filter ? xi.filter->env : nullptr;
    void *ver = xi.filter ? xi.filter->version : nullptr;
    __atomic_store_n(&xi_filter_env, env, __ATOMIC_RELEASE);
    __atomic_store_n(&xi_filter_ver, ver, __ATOMIC_RELEASE);
    __atomic_store_n(&xi_filter_active, (env && !xi.pads.empty()) ? 1 : 0, __ATOMIC_RELEASE);
    const char *want_s = xi.filter ? xi.filter->file.data() : "";
    const size_t want_n = xi.filter ? xi.filter->file.size() : 0;
    __atomic_store_n(&xi_filter_has_file, want_n ? 1 : 0, __ATOMIC_RELEASE);
    if (xi.filter_watch_file.size() != want_n || (want_n && memcmp(xi.filter_watch_file.data(), want_s, want_n) != 0)) {
        if (!tt::try_str_reserve(xi.filter_watch_file, want_n)) return;
        xi.filter_watch_file.assign(want_s, want_n);
        xi.filter_watch_gen++;
        __atomic_store_n(&xi_filter_want_gen, xi.filter_watch_gen, __ATOMIC_RELEASE);
        wake_signal(xi.wake);
    }
}
void apply_filter_locked(const tt_si_policy &pol, std::shared_ptr<const tt_si_source> src, RumbleJobs &rjobs)   /* xi.lock held */
{
    bool vis_changed = false;
    for (Pad *p : xi.pads) {
        p->slot_prio = pad_prio(*p, pol);
        bool hide = tt_si_device_hidden(pol, TT_SI_EVDEV, p->vendor, p->product, p->name.c_str(), true);
        if (hide && !p->hidden) {
            p->hidden = true;
            vis_changed = true;
            stop_pad_rumble_locked(*p, rjobs);
            if (p->slot >= 0) {
                int s = p->slot;
                xi.slot[s] = nullptr;
                p->slot = -1;
                p->ks_rep_bit = -1;
                xi.keyq[s].clear();
                publish(s);
            }
            notify(*p, -1, 0, 0);
        }
    }
    auto unhide_pad = [&](Pad *p) {
        p->hidden = false;
        vis_changed = true;
        p->ks_down = pad_ks_bits(p->cur);
        p->ks_rep_bit = -1;
        assign_slot_locked(p, rjobs);
        if (p->slot >= 0) publish(p->slot);
        notify(*p, TT_JOY_ADDED, p->keys.test(BTN_GAMEPAD) ? 1 : 0, 0);
    };
    std::vector<Pad *> unhide;
    for (Pad *p : xi.pads) {
        if (!p->hidden || tt_si_device_hidden(pol, TT_SI_EVDEV, p->vendor, p->product, p->name.c_str(), true)) continue;
        if (tt::try_vec_grow(unhide, unhide.size() + 1)) unhide.push_back(p);
        else unhide_pad(p);
    }
    if (unhide.size() > 1)
        std::sort(unhide.begin(), unhide.end(), [](const Pad *a, const Pad *b) { return a->id < b->id; });
    for (Pad *p : unhide) unhide_pad(p);
    for (int s = 0; s < 4; s++) {
        if (xi.slot[s]) continue;
        Pad *best = nullptr;
        for (Pad *q : xi.pads)
            if (!q->hidden && q->slot < 0 && q->slot_prio > 0 &&
                (!best || q->slot_prio > best->slot_prio || (q->slot_prio == best->slot_prio && q->id < best->id)))
                best = q;
        if (best) {
            xi.slot[s] = best;
            best->slot = best->last_slot = s;
            best->ks_down = 0;
            best->ks_rep_bit = -1;
            xi.keyq[s].clear();
            publish(s);
        }
    }
    xi.filter = std::move(src);
    publish_filter_meta_locked();
    if (vis_changed) bump_hotplug_gen();
}
/* Non-COMDAT Steam Input source snapshot/check (avoids COMDAT tt_si_source::now tt_peek_table relocs). */
static bool xinput_si_read_env(void **env, void **version)
{
    void *pp = nullptr;
    return tt_peb && tt_probe_peek_copy(&pp, tt_peb + PEB_ProcessParameters, sizeof(pp)) && pp &&
           tt_probe_peek_copy(env, &((RTL_USER_PROCESS_PARAMETERS *)pp)->Environment, sizeof(*env)) &&
           tt_probe_peek_copy(version, &((RTL_USER_PROCESS_PARAMETERS *)pp)->EnvironmentVersion, sizeof(*version));
}
static tt_si_source xinput_si_source_now()
{
    tt_si_source s;
    if (!xinput_si_read_env(&s.env, &s.version)) s.env = nullptr;
    if (tt_si_getenv("SteamVirtualGamepadInfo", s.file)) s.file_id = tt_si_file_id_of(s.file.c_str());
    return s;
}
static bool xinput_si_source_same(const tt_si_source &s)
{
    void *e = nullptr, *v = nullptr;
    return s.env && xinput_si_read_env(&e, &v) && e == s.env && v == s.version &&
           (s.file.empty() || tt_si_file_id_of(s.file.c_str()) == s.file_id);
}

void refresh_filter(bool force = false)   /* no lock held */
{
    bool empty = false;
    std::shared_ptr<const tt_si_source> src;
    {
        tt::SysvScopedLock lk(xi.lock);
        empty = xi.pads.empty();
        src = xi.filter;
    }
    if (empty) return;
    if (!force && src && xinput_si_source_same(*src)) return;
    src = tt::try_make_shared<const tt_si_source>(xinput_si_source_now());
    if (!src) return;
    tt_si_policy pol;
    tt_si_load_policy(pol);
    RumbleJobs rjobs;
    {
        tt::SysvScopedLock lk(xi.lock);
        apply_filter_locked(pol, std::move(src), rjobs);
    }
    if (!rjobs.empty()) { if (!hand_to_motors(rjobs)) run_rumble_jobs(rjobs); }
}

static pthread_once_t xinput_sysfs_once = PTHREAD_ONCE_INIT;
static const char *xinput_sysfs_val = nullptr;
static bool xinput_sysfs_ready = false;
static void xinput_sysfs_init(void)
{
    xinput_sysfs_val = getenv("TITANIA_SYSFS");
    __atomic_store_n(&xinput_sysfs_ready, true, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static const char *xinput_sysfs_slow(void)
{
    pthread_once(&xinput_sysfs_once, xinput_sysfs_init);
    return xinput_sysfs_val;
}
static inline const char *xinput_sysfs_root(void)
{
    return __builtin_expect(__atomic_load_n(&xinput_sysfs_ready, __ATOMIC_ACQUIRE), 1)
           ? xinput_sysfs_val : xinput_sysfs_slow();
}

void open_device(const std::string &path,
                 const std::shared_ptr<const tt_si_source> *batch_src = nullptr,
                 const tt_si_policy *batch_pol = nullptr)
{
    for (Pad *q : xi.pads) if (q->path == path) return;
    struct stat st;
    if (stat(path.c_str(), &st) < 0) return;
    bool synthetic = S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode);
    /* keyboards, mice and unreadable nodes are rejected before allocating Pad or opening evdev
     * (the close of an evdev node waits for the kernel RCU grace period on the calling thread) */
    if (!synthetic || xinput_sysfs_root()) {
        if (access(path.c_str(), R_OK)) return;
        char dev[128];
        if (synthetic) {
            size_t sl = path.rfind('/');
            snprintf(dev, sizeof dev, "class/input/%s", sl != std::string::npos ? path.c_str() + sl + 1 : path.c_str());
        } else {
            snprintf(dev, sizeof dev, "dev/char/%u:%u", (unsigned)major(st.st_rdev), (unsigned)minor(st.st_rdev));
        }
        if (!may_be_controller(dev)) return;
    }
    Pad *p = new (std::nothrow) Pad();
    if (!p) return;
    if (!tt::try_str_reserve(p->path, path.size())) { delete p; return; }
    p->path.assign(path);
    p->rdev = st.st_rdev; p->ino = st.st_ino;
    p->synthetic = synthetic;
    if (S_ISSOCK(st.st_mode)) {   /* a socket: like the FIFO, but every process that connects gets the device */
        p->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (p->fd >= 0) {
            struct sockaddr_un a = {}; a.sun_family = AF_UNIX;
            snprintf(a.sun_path, sizeof a.sun_path, "%s", path.c_str());
            int rc;
            do { rc = connect(p->fd, (struct sockaddr *)&a, sizeof a); } while (rc < 0 && errno == EINTR);
            if (rc < 0 && errno != EISCONN) { close(p->fd); p->fd = -1; }
        }
    } else if (p->synthetic) p->fd = tt_open_eintr(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    else {
        p->fd = tt_open_eintr(path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);   /* write access is only needed for rumble */
        if (p->fd < 0) p->fd = tt_open_eintr(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    }
    if (p->fd < 0 || !(p->synthetic ? probe_synthetic(*p) : probe_evdev(*p))) {
        if (p->fd >= 0) close(p->fd);
        delete p;
        return;
    }
    /* Bluetooth/uhid Xbox pads often report EVIOCGID 0000:0000; recover real VID/PID from parent HID uevent. */
    if (!p->vendor && !p->product && !p->syspath.empty()) {
        size_t up_len = p->syspath.size();
        for (int depth = 0; depth < 3; depth++) {
            size_t sl = p->syspath.rfind('/', up_len ? up_len - 1 : 0);
            if (sl == std::string::npos || sl == 0) break;
            up_len = sl;
            char uev[PATH_MAX];
            snprintf(uev, sizeof uev, "%.*s/uevent", (int)up_len, p->syspath.c_str());
            FILE *f = fopen(uev, "re");
            if (!f) continue;
            std::string line;
            unsigned b, v, prod;
            bool found = false;
            while (tt_getline_str(f, line)) {
                if (sscanf(line.c_str(), "HID_ID=%x:%x:%x", &b, &v, &prod) == 3 && (v || prod)) {
                    p->vendor = (uint16_t)v;
                    p->product = (uint16_t)prod;
                    if (!p->bus) p->bus = (uint16_t)b;
                    found = true;
                    break;
                }
            }
            fclose(f);
            if (found) break;
        }
    }
    std::shared_ptr<const tt_si_source> src = (batch_src && *batch_src)
        ? *batch_src
        : tt::try_make_shared<const tt_si_source>(xinput_si_source_now());
    if (!src) {
        if (p->fd >= 0) close(p->fd);
        delete p;
        return;
    }
    tt_si_policy local_pol;
    const tt_si_policy *pol_p = batch_pol;
    if (!pol_p) {
        tt_si_load_policy(local_pol);
        pol_p = &local_pol;
    }
    const tt_si_policy &pol = *pol_p;
    p->hidden = tt_si_device_hidden(pol, TT_SI_EVDEV, p->vendor, p->product, p->name.c_str(), true);
    p->slot_prio = pad_prio(*p, pol);
    /* Sony and Nintendo drivers follow the kernel gamepad spec (0x133 = top button) */
    p->spec_layout = p->vendor == 0x054C || p->vendor == 0x057E;
    find_axes(*p);
    sync_evdev(*p, nullptr, true);
    if (!p->synthetic || xinput_sysfs_root()) p->bat_resolve_at = 1;   /* the input thread looks for its battery */
    RumbleJobs rjobs;
    {
        tt::SysvScopedLock l(xi.lock);
        if (!tt::try_vec_grow(xi.pads, xi.pads.size() + 1u)) {
            l.unlock();
            free_pad(p);
            return;
        }
        apply_filter_locked(pol, std::move(src), rjobs);
        if (!p->hidden) assign_slot_locked(p, rjobs);
        p->id = ++xi.next_id;
        commit(*p, false);
        if (p->slot >= 0) publish(p->slot);   /* commit publishes only a change */
        xi.pads.push_back(p);
        publish_filter_meta_locked();
        if (!p->hidden) {
            notify(*p, TT_JOY_ADDED, p->keys.test(BTN_GAMEPAD) ? 1 : 0, 0);   /* code: a gamepad (raw input usage 5) */
            bump_hotplug_gen();
        }
    }
    if (!rjobs.empty()) { if (!hand_to_motors(rjobs)) run_rumble_jobs(rjobs); }
    TT_TRACE("xinput: %s \"%s\" (%04x:%04x%s%s) -> user %d\n", path.c_str(), p->name.c_str(), p->vendor, p->product,
             p->ff ? ", rumble" : "", p->hidden ? ", hidden" : "", p->slot);
}

int ff_write(int fd, int code, int value)
{
    struct input_event ev = {}; ev.type = EV_FF; ev.code = (uint16_t)code; ev.value = value;
    ssize_t w;
    do { w = write(fd, &ev, sizeof ev); } while (w < 0 && errno == EINTR);
    return w == (ssize_t)sizeof ev ? 0 : -errno;
}
/* No lock held: evdev FF_GAIN write and close() (which flushes FF effects in the kernel driver)
 * must not run while holding xi.lock. */
void free_pad(Pad *p)
{
    if (p->ff_gain_low && !p->synthetic) ff_write(p->fd, FF_GAIN, 0xFFFF);
    if (p->fflog) fclose(p->fflog);
    close(p->fd);
    delete p;
}
/* Returns p if the caller must free_pad(p) after releasing xi.lock, else nullptr. */
Pad *close_device(Pad *p)   /* xi.lock held */
{
    TT_TRACE("xinput: user %d disconnected (%s)\n", p->slot, p->path.c_str());
    if (!p->hidden) notify(*p, -1, 0, 0);
    if (p->slot >= 0) {
        xi.slot[p->slot] = nullptr;
        xi.keyq[p->slot].clear();
        Pad *best = nullptr;
        for (Pad *q : xi.pads)
            if (q != p && !q->hidden && q->slot < 0 && q->slot_prio > 0 &&
                (!best || q->slot_prio > best->slot_prio || (q->slot_prio == best->slot_prio && q->id < best->id)))
                best = q;
        if (best) { xi.slot[p->slot] = best; best->slot = best->last_slot = p->slot; best->ks_down = 0; best->ks_rep_bit = -1; }   /* it came when all four were taken */
        publish(p->slot);
    }
    for (size_t i = 0; i < xi.pads.size(); i++)
        if (xi.pads[i] == p) { xi.pads[i] = xi.pads.back(); xi.pads.pop_back(); break; }
    if (xi.pads.empty()) __atomic_store_n(&xi_filter_active, 0, __ATOMIC_RELEASE);
    p->closed = true;
    if (!p->hidden) bump_hotplug_gen();
    pthread_cond_broadcast(&xi.bat_cond);
    return !p->ff_pins ? p : nullptr;   /* else the last force feedback call in flight frees it */
}

void scan_dir()
{
    DIR *d = opendir(xi.dir.c_str());
    if (!d) return;
    std::vector<std::string> names;
    while (struct dirent *e = readdir(d)) {
        if (!strncmp(e->d_name, "event", 5) && !strchr(e->d_name, '.')) {
            std::string nm;
            if (!tt::try_str_reserve(nm, strlen(e->d_name)) || !tt::try_vec_grow(names, names.size() + 1)) continue;
            nm.assign(e->d_name);
            names.push_back(std::move(nm));
        }
    }
    closedir(d);
    std::sort(names.begin(), names.end(), [](const std::string &a, const std::string &b) { return atoi(a.c_str() + 5) < atoi(b.c_str() + 5); });
    if (names.empty()) return;
    std::shared_ptr<const tt_si_source> src = tt::try_make_shared<const tt_si_source>(xinput_si_source_now());
    tt_si_policy pol;
    tt_si_load_policy(pol);
    std::string full;
    for (auto &n : names) {
        size_t need = 0;
        if (__builtin_add_overflow(xi.dir.size(), n.size() + 1, &need) || !tt::try_str_reserve(full, need)) continue;
        full.assign(xi.dir);
        full.push_back('/');
        full.append(n);
        open_device(full, src ? &src : nullptr, &pol);
    }
}

bool find_supply(const char *dev_path, std::string *dir);
void bat_kick();
/* find the power supplies of new pads (outside xi.lock: sysfs directory scans) */
void resolve_batteries(const std::vector<std::pair<uint32_t, std::string>> &todo)
{
    if (todo.empty()) return;
    std::vector<std::string> dirs;
    std::vector<uint8_t> found;
    if (!tt::try_vec_grow(dirs, todo.size()) || !tt::try_vec_grow(found, todo.size())) return;
    dirs.resize(todo.size());
    found.assign(todo.size(), 0);
    for (size_t k = 0; k < todo.size(); k++) found[k] = find_supply(todo[k].second.c_str(), &dirs[k]) ? 1u : 0u;
    bool kick = false;
    pthread_mutex_lock(&xi.lock);
    UINT64 now = now_ms();
    for (size_t k = 0; k < todo.size(); k++) {
        Pad *p = nullptr;
        for (Pad *q : xi.pads) if (q->id == todo[k].first) p = q;
        if (!p) continue;
        if (found[k]) {
            p->bat_dir = std::move(dirs[k]); p->bat_resolve_at = 0; p->bat_req = kick = true;
            if (p->slot >= 0) publish_bat_locked(p->slot);
        }
        else p->bat_resolve_at = ++p->bat_tries < 2 ? now + 3000 : 0;   /* wired: one more look, then never again */
    }
    pthread_cond_broadcast(&xi.bat_cond);
    pthread_mutex_unlock(&xi.lock);
    if (kick) bat_kick();
}

void *input_thread(void *)
{
    std::vector<pollfd> pf;
    std::vector<Pad *> who;
    std::vector<std::pair<uint32_t, std::string>> resolve;
    std::vector<tt_joy_event> ev_batch;
    (void)tt::try_vec_grow(ev_batch, 64);
    std::vector<std::pair<tt_joy_listener, void *>> ls_snap;
    std::vector<std::pair<tt_joy_batch_listener, void *>> bls_snap;
    int filter_wd = -1;
    std::string filter_dir, filter_base;
    uint64_t seen_filter_gen = 0;
    for (;;) {
        pf.clear(); who.clear(); resolve.clear();
        bool filter_watch_dirty = false;
        uint64_t next_filter_gen = seen_filter_gen;
        std::string cur_filter_file;
        pthread_mutex_lock(&xi.lock);
        for (Pad *p : xi.pads) {
            if (tt::try_vec_grow(pf, pf.size() + 1u) && tt::try_vec_grow(who, who.size() + 1u)) {
                pf.push_back({ p->fd, POLLIN, 0 }); who.push_back(p);
            }
        }
        if (__builtin_expect(xi.filter_watch_gen != seen_filter_gen, 0)) {
            if (tt::try_str_reserve(cur_filter_file, xi.filter_watch_file.size())) {
                cur_filter_file = xi.filter_watch_file;
                next_filter_gen = xi.filter_watch_gen;
                filter_watch_dirty = true;
            }
        }
        /* keep vibration going: effects are uploaded with a 65 s duration; send the coalesced rumble values due */
        UINT64 now = now_ms();
        int wait_ms = xi.pads.empty() || xi.wake >= 0 ? -1 : 250;   /* only pads have anything due; a new one comes through inotify */
        auto due = [&](UINT64 at) { int ms = at > now ? (int)(at - now) : 0; if (wait_ms < 0 || ms < wait_ms) wait_ms = ms; };
        RumbleJobs rjobs;
        /* the Steam overlay opened or closed (seen within one wait): motors off, or the game's vibration again */
        uint32_t ov = __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED);
        if (ov != xi.overlay_seen) { xi.overlay_seen = ov; for (Pad *p : xi.pads) if (!p->hidden) rumble_locked(*p, rjobs); }
        for (Pad *p : xi.pads) {
            if (p->ff_pend && !p->ff_busy) {
                if (now - p->ff_sent_at >= RUMBLE_MIN_MS) send_rumble_locked(*p, p->ff_ps, p->ff_pw, rjobs);
                else due(p->ff_sent_at + RUMBLE_MIN_MS);
            }
            if (p->ff_armed_at && !p->ff_busy) {
                UINT64 at = std::max(p->ff_armed_at + 30001, p->ff_sent_at + 250);   /* 250: a driver that refused it is asked again */
                if (now >= at) send_rumble_locked(*p, p->ff_s, p->ff_w, rjobs);
                else due(at);
            }
        }
        xi.overlay_unwatched = xi.wake >= 0;
        for (Pad *p : xi.pads) {
            if (p->bat_resolve_at && now >= p->bat_resolve_at) {
                if (tt::try_vec_grow(resolve, resolve.size() + 1u) && tt::try_alloc_probe(p->path.size() + 32u))
                    resolve.push_back({ p->id, p->path });
            } else if (p->bat_resolve_at) due(p->bat_resolve_at);
            /* the overlay stops and starts the motors, and nothing tells when it opens or closes (bug: also looked for without
             * vibration, four times a second for the life of the process) */
            if (p->vib.wLeftMotorSpeed || p->vib.wRightMotorSpeed) { xi.overlay_unwatched = false; due(now + 250); }
        }
        pthread_mutex_unlock(&xi.lock);
        if (__builtin_expect(filter_watch_dirty && xi.ino >= 0, 0)) {   /* watch SteamVirtualGamepadInfo's directory so runtime VDF edits unhide/hide pads without polling */
            std::string want_dir, want_base;
            size_t sl = cur_filter_file.rfind('/');
            bool ok_str = true;
            if (sl != std::string::npos) {
                size_t dlen = sl ? sl : 1u, blen = cur_filter_file.size() - (sl + 1u);
                if (!tt::try_str_reserve(want_dir, dlen) || !tt::try_str_reserve(want_base, blen)) ok_str = false;
                else { want_dir.assign(sl ? cur_filter_file.data() : "/", dlen); want_base.assign(cur_filter_file.data() + sl + 1u, blen); }
            }
            if (ok_str) {
                seen_filter_gen = next_filter_gen;
                bool armed = want_dir != filter_dir || want_base != filter_base;
                if (want_dir != filter_dir) {
                    if (filter_wd >= 0 && filter_wd != xi.dir_wd) inotify_rm_watch(xi.ino, filter_wd);
                    filter_wd = -1;
                    filter_dir.clear();
                    if (!want_dir.empty()) {
                        uint32_t m = IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_CREATE | IN_DELETE | IN_MASK_ADD;
                        filter_wd = inotify_add_watch(xi.ino, want_dir.c_str(), m);
                    }
                    if (filter_wd >= 0) filter_dir = std::move(want_dir);
                }
                filter_base = std::move(want_base);
                if (armed && filter_wd >= 0) { refresh_filter(true); wait_ms = 0; }
                __atomic_store_n(&xi_filter_watched_gen, (filter_wd >= 0 && !filter_base.empty()) ? seen_filter_gen : 0ull, __ATOMIC_RELEASE);
            }
        }
        if (!rjobs.empty()) { if (!hand_to_motors(rjobs)) run_rumble_jobs(rjobs); wait_ms = 0; }   /* what is due next has changed */
        if (!resolve.empty()) { resolve_batteries(resolve); wait_ms = 0; }

        /* Poll inotify AFTER active pad fds so unplug POLLHUPs release XInput slots before same-batch replugs open. */
        if (xi.ino >= 0 && tt::try_vec_grow(pf, pf.size() + 1u) && tt::try_vec_grow(who, who.size() + 1u)) { pf.push_back({ xi.ino, POLLIN, 0 }); who.push_back(nullptr); }
        if (xi.wake >= 0 && tt::try_vec_grow(pf, pf.size() + 1u) && tt::try_vec_grow(who, who.size() + 1u)) { pf.push_back({ xi.wake, POLLIN, 0 }); who.push_back(nullptr); }
        if (tt_poll_eintr(pf.data(), pf.size(), wait_ms) <= 0) continue;
        for (size_t i = 0; i < pf.size(); i++) {
            if (!pf[i].revents) continue;
            if (pf[i].fd == xi.wake) {
                uint64_t v;
                ssize_t dr;
                do { dr = read(xi.wake, &v, sizeof v); } while (dr < 0 && errno == EINTR);
                continue;
            }
            if (!who[i]) {   /* inotify: new or changed nodes, or SteamVirtualGamepadInfo file changed */
                /* Clear watched_gen (SEQ_CST) before draining xi.ino so with_filtered_lock cannot slip past an in-flight refresh. */
                __atomic_store_n(&xi_filter_watched_gen, 0ull, __ATOMIC_SEQ_CST);
                alignas(struct inotify_event) char buf[4096];
                ssize_t n = tt_read_some_fd(xi.ino, buf, sizeof buf);
                bool filter_changed = false;
                for (ssize_t off = 0; off < n;) {
                    auto *ev = (struct inotify_event *)(buf + off);
                    if (ev->mask & IN_Q_OVERFLOW) filter_changed = true;
                    if (filter_wd >= 0 && ev->wd == filter_wd && (ev->mask & IN_IGNORED)) {
                        filter_wd = -1;
                        filter_dir.clear();
                        filter_changed = true;
                    }
                    if (ev->wd == xi.dir_wd && ev->len && !strncmp(ev->name, "event", 5) && !strchr(ev->name, '.') && (ev->mask & (IN_CREATE | IN_ATTRIB | IN_MOVED_TO))) {
                        std::string path;
                        size_t elen = strnlen(ev->name, ev->len), plen = 0;
                        if (tt::checked_add(xi.dir.size(), elen + 1u, &plen) && tt::try_str_reserve(path, plen)) {
                            path.assign(xi.dir);
                            path.push_back('/');
                            path.append(ev->name, elen);
                            /* the pad that had this node goes first (bug: its end was not read yet, so the pad that took its name,
                             * or came back, was never opened) */
                            struct stat st;
                            Pad *old = nullptr;
                            for (Pad *q : xi.pads) if (q->path == path) old = q;
                            if (old && !stat(path.c_str(), &st) && (st.st_ino != old->ino || st.st_rdev != old->rdev)) {
                                for (size_t k = 0; k < who.size(); k++) if (who[k] == old) pf[k].revents = 0;
                                pthread_mutex_lock(&xi.lock);
                                Pad *dead = close_device(old);
                                pthread_mutex_unlock(&xi.lock);
                                if (dead) free_pad(dead);
                            }
                            open_device(path);
                        }
                    }
                    if (filter_wd >= 0 && ev->wd == filter_wd && ev->len && !filter_base.empty() && !strcmp(ev->name, filter_base.c_str()))
                        filter_changed = true;
                    off += (ssize_t)sizeof *ev + ev->len;
                }
                if (filter_changed) refresh_filter(true);
                __atomic_store_n(&xi_filter_watched_gen, (filter_wd >= 0 && !filter_base.empty()) ? seen_filter_gen : 0ull, __ATOMIC_RELEASE);
                continue;
            }
            Pad *p = who[i];
            struct input_event evs[64];
            ssize_t r = tt_read_some_fd(p->fd, evs, sizeof evs);
            pthread_mutex_lock(&xi.lock);
            bool alive = false;
            for (Pad *q : xi.pads) alive = alive || q == p;
            if (!alive) { pthread_mutex_unlock(&xi.lock); continue; }
            if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) {
                Pad *dead = close_device(p);
                pthread_mutex_unlock(&xi.lock);
                if (dead) free_pad(dead);
                refresh_filter(false);
                continue;
            }
            ev_batch.clear();
            ls_snap.clear();
            bls_snap.clear();
            for (ssize_t k = 0; k < r / (ssize_t)sizeof *evs; k++) {
                const input_event &e = evs[k];
                if (e.type == EV_SYN && e.code == SYN_REPORT) commit(*p, true, &ev_batch);
                else if (e.type == EV_SYN && e.code == SYN_DROPPED) {
                    /* the rest of the queue is older than the state read now, and EVIOCGKEY takes the newer key events out of
                     * it: applied afterwards it left a button pressed */
                    for (;;) {
                        ssize_t dr = read(p->fd, evs, sizeof evs);
                        if (dr > 0 || (dr < 0 && errno == EINTR)) continue;
                        break;
                    }
                    sync_evdev(*p, &ev_batch);
                    commit(*p, true, &ev_batch);
                    break;
                }
                else apply(*p, e.type, e.code, e.value, &ev_batch);
            }
            if (!ev_batch.empty()) {
                if (tt::try_vec_grow(ls_snap, xi.listeners.size())) ls_snap = xi.listeners;
                if (tt::try_vec_grow(bls_snap, xi.batch_listeners.size())) bls_snap = xi.batch_listeners;
            }
            pthread_mutex_unlock(&xi.lock);
            if (!ev_batch.empty()) dispatch_staged(ev_batch, ls_snap.data(), ls_snap.size(), bls_snap.data(), bls_snap.size());
        }
    }
    return nullptr;
}

void start()
{
    const char *off = getenv("TITANIA_XINPUT");
    xi.xinput_off = off && !strcmp(off, "0");
    const char *joy = getenv("TITANIA_JOYSTICK");
    if (joy && !strcmp(joy, "0")) { bump_hotplug_gen(); return; }
    xi.dir = tt_joy_dev_dir();
    xi.ino = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (xi.ino >= 0 && (xi.dir_wd = inotify_add_watch(xi.ino, xi.dir.c_str(), IN_CREATE | IN_ATTRIB | IN_MOVED_TO)) < 0) {
        TT_TRACE("xinput: cannot watch %s (%s); hotplug disabled\n", xi.dir.c_str(), strerror(errno));
        close(xi.ino); xi.ino = -1;
    }
    xi.wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    scan_dir();
    pthread_t th;
    if (pthread_create(&th, nullptr, input_thread, nullptr)) { if (xi.wake >= 0) close(xi.wake); xi.wake = -1; }   /* rumble then written directly */
    else pthread_detach(th);
    bump_hotplug_gen();
}

inline __attribute__((always_inline)) bool filter_env_stale()
{
    if (!__atomic_load_n(&xi_filter_active, __ATOMIC_ACQUIRE)) return false;
    void *pp, *e, *v;
    if (!tt_peb || !tt_peek_ptr(tt_peb + PEB_ProcessParameters, &pp) || !pp) return false;
    if (!tt_peek_ptr(&((RTL_USER_PROCESS_PARAMETERS *)pp)->Environment, &e) ||
        !tt_peek_ptr(&((RTL_USER_PROCESS_PARAMETERS *)pp)->EnvironmentVersion, &v)) return false;
    return e != __atomic_load_n(&xi_filter_env, __ATOMIC_ACQUIRE) ||
           v != __atomic_load_n(&xi_filter_ver, __ATOMIC_ACQUIRE);
}
WINAPI __attribute__((noinline, cold)) void refresh_filter_slow() { refresh_filter(false); }

uint8_t xi_started;
WINAPI __attribute__((noinline, cold)) void start_slow()
{
    pthread_once(&xi.once, start);
    __atomic_store_n(&xi_started, 1, __ATOMIC_RELEASE);
}

WINAPI TT_NOSP void prepare_xinput()
{
    if (__builtin_expect(!__atomic_load_n(&xi_started, __ATOMIC_ACQUIRE), 0)) start_slow();
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter_slow();
}
Pad *slot_locked(DWORD i)
{
    return i < 4 && !xi.xinput_off ? xi.slot[i] : nullptr;
}
Pad *by_id_locked(uint32_t id, bool allow_hidden = false)
{
    for (Pad *p : xi.pads) if (p->id == id) return (!allow_hidden && p->hidden) ? nullptr : p;
    return nullptr;
}
void fill_info(const Pad &p, tt_joy_info *o)
{
    memset(o, 0, sizeof *o);
    o->id = p.id;
    snprintf(o->name, sizeof o->name, "%s", p.name.c_str());
    snprintf(o->path, sizeof o->path, "%s", p.path.c_str());
    o->vendor = p.vendor; o->product = p.product; o->version = p.version;
    o->bustype = p.bus;
    for (int a = 0; a < ABS_CNT; a++) { o->abs[a].min = p.abs[a].min; o->abs[a].max = p.abs[a].max; o->abs[a].present = p.abs[a].present; }
    for (int k = 0; k < KEY_CNT; k++) if (p.keys.test((size_t)k)) o->keys[k / 8] |= (uint8_t)(1 << (k % 8));
    memcpy(o->ff_bits, p.ffbits, sizeof o->ff_bits);
    o->ff_effects = p.ff ? (p.ff_max ? p.ff_max : 1) : 0;
    o->xinput_slot = xi.xinput_off ? -1 : p.slot;
    snprintf(o->syspath, sizeof o->syspath, "%s", p.syspath.c_str());
}
/* force feedback writes: real devices take ioctls/EV_FF events, synthetic ones log a line */
void synth_log(Pad &p, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void synth_log(Pad &p, const char *fmt, ...)
{
    if (!p.fflog) return;
    va_list ap; va_start(ap, fmt); vfprintf(p.fflog, fmt, ap); va_end(ap);
    fflush(p.fflog);
}

/* XInputGetState(Ex) takes no lock and calls no SysV code on its path (an ms_abi function that may
 * call SysV code saves xmm6-15 on every call): the first call starts discovery and a reader that
 * keeps finding the snapshot half-written (its writer preempted in the middle) reads it under the
 * lock, both through ms_abi trampolines (bug: pthread_once on every poll, the xmm spills, and an
 * unbounded spin) */
/* an empty slot: xinput1_4's device lookup leaves the last error 0 (oracle), only the bad-argument check comes before it */
WINAPI __attribute__((noinline, cold)) DWORD no_pad() { tt_set_last_error(0); return ERROR_DEVICE_NOT_CONNECTED; }
WINAPI __attribute__((noinline, cold)) DWORD state_locked(DWORD i, XINPUT_STATE *s, bool ex)
{
    Snap c;
    {
        tt::ScopedLock lk(xi.lock);                            /* publish() runs under it: never half-written here */
        c = snap[i];
    }
    if (!c.connected) return no_pad();
    /* the overlay's opens and closes count as packets: a game that skips unchanged packets sees the neutral pad */
    uint32_t ov = __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED);
    if (__builtin_expect(ov & 1, 0)) {
        s->dwPacketNumber = c.packet + ov;
        s->Gamepad = {};
        return 0;
    }
    s->dwPacketNumber = c.packet + ov;
    s->Gamepad = c.pad;
    if (ex && c.guide) s->Gamepad.wButtons |= GUIDE;
    return 0;
}
inline __attribute__((always_inline)) DWORD get_state(DWORD i, XINPUT_STATE *s, bool ex)
{
    if (i >= 4 || !s) return ERROR_BAD_ARGUMENTS;
    if (__builtin_expect(!__atomic_load_n(&xi_started, __ATOMIC_ACQUIRE), 0)) start_slow();
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter_slow();
    const Snap &sn = snap[i];
    Snap c;
    for (int spin = 0;; spin++) {
        uint32_t q = __atomic_load_n(&sn.seq, __ATOMIC_ACQUIRE);
        if (!(q & 1)) {
            /* the data loads stay between the two loads of seq (the kernel's seqlock barriers): the
             * fields are plain, so without them only today's codegen kept them there */
            __asm__ __volatile__("" ::: "memory");
            c.connected = sn.connected; c.guide = sn.guide; c.packet = sn.packet; c.pad = sn.pad;
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            __asm__ __volatile__("" ::: "memory");
            if (__atomic_load_n(&sn.seq, __ATOMIC_RELAXED) == q) break;
        }
        if (spin >= 100) return state_locked(i, s, ex);   /* no local's address escapes: no stack protector call either */
        __builtin_ia32_pause();
    }
    if (!c.connected) return no_pad();
    /* the overlay's opens and closes count as packets: a game that skips unchanged packets sees the neutral pad */
    uint32_t ov = __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED);
    if (__builtin_expect(ov & 1, 0)) {
        s->dwPacketNumber = c.packet + ov;
        s->Gamepad = {};
        return 0;
    }
    s->dwPacketNumber = c.packet + ov;
    s->Gamepad = c.pad;
    if (ex && c.guide) s->Gamepad.wButtons |= GUIDE;
    return 0;
}

} // namespace

static WINAPI DWORD tt_XInputGetState(DWORD i, XINPUT_STATE *s) { return get_state(i, s, false); }
static WINAPI DWORD tt_XInputGetStateEx(DWORD i, XINPUT_STATE *s) { return get_state(i, s, true); }

static __attribute__((noinline)) void run_rumble_jobs_slow(const RumbleJobs &jobs) { run_rumble_jobs(jobs); }
static WINAPI __attribute__((noinline)) DWORD set_state_slow(DWORD i, XINPUT_VIBRATION vib)
{
    RumbleJobs rjobs;
    DWORD r = ERROR_DEVICE_NOT_CONNECTED;
    {
        tt::SysvScopedLock lk(xi.lock);
        Pad *p = !xi.xinput_off ? xi.slot[i] : nullptr;
        if (p) {
            p->vib = vib; p->vib_from_xinput = true;
            rumble_locked(*p, rjobs);
            r = 0;
        }
    }
    if (__builtin_expect(!rjobs.empty(), 0)) run_rumble_jobs_slow(rjobs);
    return r;
}
static WINAPI __attribute__((no_stack_protector)) DWORD tt_XInputSetState(DWORD i, XINPUT_VIBRATION *v)
{
    if (__builtin_expect(i >= 4 || !v, 0)) return ERROR_BAD_ARGUMENTS;
    XINPUT_VIBRATION vib = *v;
    if (__builtin_expect(!__atomic_load_n(&xi_started, __ATOMIC_ACQUIRE), 0)) start_slow();
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter_slow();
    if (__builtin_expect(!(__atomic_load_n(&xi_slot_mask, __ATOMIC_ACQUIRE) & (1u << i)), 0))
        return ERROR_DEVICE_NOT_CONNECTED;
    uint32_t ov = __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED);
    uint64_t want = (1ULL << 32) | ((uint64_t)(ov & 0x7FFFFFFFu) << 33)
                  | (uint32_t)vib.wLeftMotorSpeed | ((uint64_t)vib.wRightMotorSpeed << 16);
    if (__builtin_expect(__atomic_load_n(&xi_vib_fast[i], __ATOMIC_ACQUIRE) == want, 1))
        return 0;
    return set_state_slow(i, vib);
}

static inline void fill_caps_inline(bool ff, XINPUT_CAPABILITIES *c)
{
    XINPUT_CAPABILITIES v = {};
    v.Type = 1;      /* XINPUT_DEVTYPE_GAMEPAD */
    v.SubType = 1;   /* XINPUT_DEVSUBTYPE_GAMEPAD */
    v.Flags = ff ? 0x0001 : 0;   /* XINPUT_CAPS_FFB_SUPPORTED */
    v.Gamepad.wButtons = 0xF3FF;
    v.Gamepad.bLeftTrigger = v.Gamepad.bRightTrigger = 0xFF;
    v.Gamepad.sThumbLX = v.Gamepad.sThumbLY = v.Gamepad.sThumbRX = v.Gamepad.sThumbRY = (SHORT)0xFFC0;
    if (ff) v.Vibration.wLeftMotorSpeed = v.Vibration.wRightMotorSpeed = 0xFFFF;
    *c = v;
}
static void fill_caps(const Pad *p, XINPUT_CAPABILITIES *c) { fill_caps_inline(p->ff, c); }

static WINAPI __attribute__((noinline, cold)) DWORD caps_locked(DWORD i, XINPUT_CAPABILITIES *c)
{
    Snap s;
    {
        tt::ScopedLock lk(xi.lock);
        s = snap[i];
    }
    if (!s.connected) return ERROR_DEVICE_NOT_CONNECTED;
    fill_caps_inline(s.ff, c);
    return 0;
}

static WINAPI __attribute__((no_stack_protector)) DWORD tt_XInputGetCapabilities(DWORD i, DWORD flags, XINPUT_CAPABILITIES *c)
{
    if (__builtin_expect(i >= 4 || !c || (flags & ~1u), 0)) return ERROR_BAD_ARGUMENTS;
    if (__builtin_expect(!__atomic_load_n(&xi_started, __ATOMIC_ACQUIRE), 0)) start_slow();
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter_slow();
    const Snap &sn = snap[i];
    bool connected = false, ff = false;
    for (int spin = 0;; spin++) {
        uint32_t q = __atomic_load_n(&sn.seq, __ATOMIC_ACQUIRE);
        if (!(q & 1)) {
            __asm__ __volatile__("" ::: "memory");
            connected = sn.connected; ff = sn.ff;
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            __asm__ __volatile__("" ::: "memory");
            if (__atomic_load_n(&sn.seq, __ATOMIC_RELAXED) == q) break;
        }
        if (spin >= 100) return caps_locked(i, c);
        __builtin_ia32_pause();
    }
    if (!connected) return ERROR_DEVICE_NOT_CONNECTED;
    fill_caps_inline(ff, c);
    return 0;
}

static WINAPI TT_NOSP DWORD tt_XInputGetCapabilitiesEx(DWORD unk, DWORD i, DWORD flags, XINPUT_CAPABILITIES_EX *c)
{
    (void)unk;
    if (i >= 4 || !c || (flags & ~1u) || !tt_mem_writable(c, sizeof(*c))) return ERROR_BAD_ARGUMENTS;
    XINPUT_CAPABILITIES_EX caps;
    prepare_xinput();
    DWORD r = ERROR_DEVICE_NOT_CONNECTED;
    {
        tt::ScopedLock lk(xi.lock);
        Pad *p = slot_locked(i);
        if (p) {
            memset(&caps, 0, sizeof caps);
            fill_caps(p, &caps.Capabilities);
            caps.VendorId = p->vendor; caps.ProductId = p->product; caps.VersionNumber = p->version;
            r = 0;
        }
    }
    if (r == 0 && !tt_poke_copy(c, &caps, sizeof caps)) return ERROR_BAD_ARGUMENTS;
    return r;
}

namespace {
bool read_line(const char *path, std::string *out)
{
    if (!path) return false;
    FILE *f = fopen(path, "re");
    if (!f) return false;
    bool ok = tt_getline_str(f, *out);
    fclose(f);
    if (ok) while (!out->empty() && (out->back() == '\n' || out->back() == ' ')) out->pop_back();
    return ok;
}
bool read_num(const char *path, long long *v) { std::string s; if (!read_line(path, &s) || s.empty()) return false; *v = atoll(s.c_str()); return true; }

/* the power supply of a controller (its evdev node path): a battery whose device is the input device or
 * one of its ancestors, not the system's own; only static attributes are read (type, scope, links) */
bool find_supply(const char *dev_path, std::string *out)
{
    const char *base = strrchr(dev_path, '/');
    base = base ? base + 1 : dev_path;
    const char *r = xinput_sysfs_root();
    const char *pfx = (r && *r) ? r : "";
    char sp[PATH_MAX];
    int n = snprintf(sp, sizeof sp, "%s/sys/class/input/%s/device", pfx, base);
    if (n < 0 || (size_t)n >= sizeof sp) return false;
    std::unique_ptr<char, decltype(&free)> in(realpath(sp, nullptr), free);
    if (!in) return false;
    char root[PATH_MAX];
    n = snprintf(root, sizeof root, "%s/sys/class/power_supply", pfx);
    if (n < 0 || (size_t)n >= sizeof root) return false;
    DIR *d = opendir(root);
    if (!d) return false;
    bool found = false;
    while (struct dirent *e = readdir(d)) {
        if (e->d_name[0] == '.') continue;
        char dir[PATH_MAX], sub[PATH_MAX];
        int dn = snprintf(dir, sizeof dir, "%s/%s/", root, e->d_name);
        if (dn < 0 || (size_t)dn >= sizeof dir) continue;
        std::string type, scope;
        int sn = snprintf(sub, sizeof sub, "%stype", dir);
        if (sn >= 0 && (size_t)sn < sizeof sub && read_line(sub, &type) && type != "Battery") continue;
        sn = snprintf(sub, sizeof sub, "%sscope", dir);
        if (sn >= 0 && (size_t)sn < sizeof sub && read_line(sub, &scope) && scope == "System") continue;   /* the laptop's own battery */
        sn = snprintf(sub, sizeof sub, "%sdevice", dir);
        if (sn < 0 || (size_t)sn >= sizeof sub) continue;
        std::unique_ptr<char, decltype(&free)> ps(realpath(sub, nullptr), free);
        if (!ps) continue;
        size_t plen = strlen(ps.get());
        if (strncmp(in.get(), ps.get(), plen) || (in.get()[plen] && in.get()[plen] != '/')) continue;
        if (tt::try_str_reserve(*out, (size_t)dn)) {
            out->assign(dir, (size_t)dn);
            found = true;
        }
        break;
    }
    closedir(d);
    return found;
}
/* a reading of a power supply directory; status_text: its status as the driver says it. The
 * properties may be slow (the generic HID battery asks the device with a GET_REPORT until it sent a
 * battery report itself): never on a game's thread */
bool read_supply(const std::string &dir, tt_joy_battery_info *out, std::string *status_text = nullptr)
{
    char sub[PATH_MAX];
    auto sub_path = [&](const char *leaf) -> const char * {
        int n = snprintf(sub, sizeof sub, "%s%s", dir.c_str(), leaf);
        return (n >= 0 && (size_t)n < sizeof sub) ? sub : nullptr;
    };
    tt_joy_battery_info r = {};
    std::string st;
    read_line(sub_path("status"), &st);
    r.status = st == "Charging" ? 3 : st == "Discharging" ? 1 : 2;   /* BatteryStatus: Full, Not charging, unknown: idle */
    if (status_text) *status_text = std::move(st);
    long long now, full, design, power, cap;
    if (read_num(sub_path("energy_now"), &now) && read_num(sub_path("energy_full"), &full)) {   /* uWh */
        r.remaining = (int)(now / 1000); r.full = (int)(full / 1000);
        r.design = read_num(sub_path("energy_full_design"), &design) ? (int)(design / 1000) : r.full;
        if (read_num(sub_path("power_now"), &power)) { r.rate = (int)((r.status == 1 ? -power : power) / 1000); r.has_rate = true; }
    } else {   /* most controllers only give a percentage (or a level) */
        std::string level;
        if (read_num(sub_path("capacity"), &cap)) r.remaining = (int)cap;
        else if (read_line(sub_path("capacity_level"), &level))
            r.remaining = level == "Full" ? 100 : level == "High" ? 75 : level == "Normal" ? 50 : level == "Low" ? 25 : level == "Critical" ? 5 : 0;
        else return false;
        r.full = r.design = 100;
    }
    *out = r;
    return true;
}
}

bool tt_joy_battery(const char *dev_path, tt_joy_battery_info *out)
{
    std::string dir;
    return find_supply(dev_path, &dir) && read_supply(dir, out);
}

namespace {
/* the battery thread: reads the power supplies of the pads that want a reading, so a
 * slow property read stalls neither a game thread nor the input thread. Started with the first pad
 * that has a battery (wired pads never start it). */
struct { pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER; pthread_cond_t cond = PTHREAD_COND_INITIALIZER; bool started = false, wake = false; } bat;
void *battery_thread(void *)
{
    std::vector<std::pair<uint32_t, std::string>> todo;
    for (;;) {
        pthread_mutex_lock(&bat.lock);
        while (!bat.wake) pthread_cond_wait(&bat.cond, &bat.lock);
        bat.wake = false;
        pthread_mutex_unlock(&bat.lock);
        todo.clear();
        pthread_mutex_lock(&xi.lock);
        for (Pad *p : xi.pads) {
            if (p->bat_req && !p->bat_dir.empty() &&
                tt::try_vec_grow(todo, todo.size() + 1u) && tt::try_alloc_probe(p->bat_dir.size() + 32u))
                todo.push_back({ p->id, p->bat_dir });
        }
        pthread_mutex_unlock(&xi.lock);
        for (auto &t : todo) {
            tt_joy_battery_info bi; std::string st;
            bool ok = read_supply(t.second, &bi, &st) && bi.full > 0;
            int pct = ok ? (int)((long long)bi.remaining * 100 / bi.full) : -1;
            pthread_mutex_lock(&xi.lock);
            Pad *p = by_id_locked(t.first, true);
            if (p) {
                if (ok) { p->bat_info = bi; p->bat_has_info = true; }
                else p->bat_has_info = false;
                /* a pad charging (or full) on a USB cable is a wired one to XInput, as on Windows */
                bool cabled = p->bus == BUS_USB && (st == "Charging" || st == "Full");
                if (pct < 0 || cabled) { p->bat_type = 1; p->bat_level = 3; }   /* BATTERY_TYPE_WIRED, BATTERY_LEVEL_FULL */
                else {
                    p->bat_type = 3;                                             /* BATTERY_TYPE_NIMH */
                    p->bat_level = pct <= 5 ? 0 : pct <= 33 ? 1 : pct <= 66 ? 2 : 3;   /* EMPTY, LOW, MEDIUM, FULL */
                }
                UINT64 now = tt_qpc_fast_100ns();
                p->bat_qpc = now ? now : 1;
                p->bat_req = false;
                if (p->slot >= 0) publish_bat_locked(p->slot);
                pthread_cond_broadcast(&xi.bat_cond);
            }
            pthread_mutex_unlock(&xi.lock);
        }
    }
    return nullptr;
}
void bat_kick()   /* no lock held */
{
    tt::SysvScopedLock l(bat.lock);
    bat.wake = true;
    if (!bat.started) {
        pthread_t th;
        if (!pthread_create(&th, nullptr, battery_thread, nullptr)) { pthread_detach(th); bat.started = true; }
    }
    pthread_cond_signal(&bat.cond);
}
}

/* the last battery reading of a pad (xi.lock held); true: the caller asks the battery thread for a new one */
static bool battery_locked(Pad &p, BYTE *type, BYTE *level)
{
    *type = p.bat_type; *level = p.bat_level;
    if (p.bat_dir.empty() || p.bat_req ||
        (p.bat_qpc != 0 && (int64_t)(tt_qpc_fast_100ns() - p.bat_qpc) < (int64_t)BAT_REFRESH_100NS))
        return false;
    p.bat_req = true;
    if (p.slot >= 0) publish_bat_locked(p.slot);
    return true;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_battery_slow(DWORD i, BYTE type, XINPUT_BATTERY_INFORMATION *b)
{
    BYTE bt = 0, bl = 0;                                     /* a headset: BATTERY_TYPE_DISCONNECTED */
    bool kick = false;
    {
        tt::SysvScopedLock lk(xi.lock);
        Pad *p = slot_locked(i);
        if (!p) return ERROR_DEVICE_NOT_CONNECTED;
        kick = type == 0 && battery_locked(*p, &bt, &bl);
    }
    if (kick) bat_kick();
    XINPUT_BATTERY_INFORMATION info = { bt, bl };
    if (!tt_poke_copy(b, &info, sizeof info)) return ERROR_BAD_ARGUMENTS;
    return 0;
}
/* XInputGetBatteryInformation: a controller with a battery (its power supply) is BATTERY_TYPE_NIMH with
 * the level from its charge (<= 5% empty, <= 33% low, <= 66% medium, else full), or wired and full
 * while it charges on a USB cable; without one it is wired and full. The call only returns the last
 * reading; one older than a second asks the battery thread for a new one (bug: the caller's thread
 * scanned sysfs and read the properties, which can block on the device; earlier still: always wired
 * and full). A headset (BATTERY_DEVTYPE_HEADSET) is never there. */
static WINAPI TT_NOSP DWORD tt_XInputGetBatteryInformation(DWORD i, BYTE type, XINPUT_BATTERY_INFORMATION *b)
{
    if (__builtin_expect(i >= 4 || !b || !tt_probe_write(b, sizeof(*b)), 0)) return ERROR_BAD_ARGUMENTS;
    if (__builtin_expect(!__atomic_load_n(&xi_started, __ATOMIC_ACQUIRE), 0)) start_slow();
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter_slow();
    const BatSnap &bs = bat_snap[i];
    bool conn = false, has_dir = false, req = false;
    BYTE bt = 0, bl = 0;
    uint64_t qpc = 0;
    for (int spin = 0;; spin++) {
        uint32_t q = __atomic_load_n(&bs.seq, __ATOMIC_ACQUIRE);
        if (!(q & 1u)) {
            __asm__ __volatile__("" ::: "memory");
            conn = bs.connected;
            has_dir = bs.has_dir;
            req = bs.req;
            bt = bs.type;
            bl = bs.level;
            qpc = bs.qpc;
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            __asm__ __volatile__("" ::: "memory");
            if (__atomic_load_n(&bs.seq, __ATOMIC_RELAXED) == q) break;
        }
        if (spin >= 100) return get_battery_slow(i, type, b);
        __builtin_ia32_pause();
    }
    if (!conn) return ERROR_DEVICE_NOT_CONNECTED;
    if (type != 0) {
        bt = 0; bl = 0;
    } else if (has_dir && !req) {
        uint64_t now = tt_qpc_fast_100ns();
        if (qpc == 0 || (int64_t)(now - qpc) >= (int64_t)BAT_REFRESH_100NS)
            return get_battery_slow(i, type, b);
    }
    XINPUT_BATTERY_INFORMATION info = { bt, bl };
    if (!tt_poke_copy(b, &info, sizeof info)) return ERROR_BAD_ARGUMENTS;
    return 0;
}
bool tt_joy_xinput_battery(uint32_t id, uint8_t *type, uint8_t *level)
{
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter(false);
    bool found = false, kick = false;
    {
        tt::SysvScopedLock lk(xi.lock);
        Pad *p = by_id_locked(id);
        found = p != nullptr;
        kick = p && battery_locked(*p, type, level);
    }
    if (kick) bat_kick();
    return found;
}
static bool wait_bat_snapshot_locked(uint32_t id, tt_joy_battery_info *out, bool *kick)
{
    Pad *p = by_id_locked(id);
    if (p && p->bat_qpc == 0 && (p->bat_resolve_at == 1 || !p->bat_dir.empty())) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        int64_t deadline_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec + 100000000LL;
        while (p && p->bat_qpc == 0 && (p->bat_resolve_at == 1 || !p->bat_dir.empty()) &&
               !tt_process_only_exiter()) {
            bool waited = tt_cond_wait_look(&xi.bat_cond, &xi.lock, deadline_ns);
            p = by_id_locked(id);
            if (!waited) break;
        }
    }
    bool ok = false;
    if (p) {
        if (p->bat_qpc != 0 && p->bat_has_info) { *out = p->bat_info; ok = true; }
        if (!p->bat_dir.empty() && !p->bat_req &&
            (p->bat_qpc == 0 || (int64_t)(tt_qpc_fast_100ns() - p->bat_qpc) >= (int64_t)BAT_REFRESH_100NS)) {
            p->bat_req = true;
            if (p->slot >= 0) publish_bat_locked(p->slot);
            *kick = true;
        }
    }
    return ok;
}
/* Cached battery snapshot for WGI TryGetBatteryReport: never performs synchronous sysfs or
 * HID GET_REPORT on the game thread; triggers an async refresh on battery_thread when stale. */
bool tt_joy_battery_cached(uint32_t id, tt_joy_battery_info *out)
{
    if (!out) return false;
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter(false);
    int wake_fd = -1;
    bool pre_kick = false, ok = false, kick = false, need_wake = false;
    {
        tt::SysvScopedLock lk(xi.lock);
        Pad *p = by_id_locked(id);
        if (!p) return false;
        if (p->bat_qpc == 0 && (p->bat_resolve_at == 1 || !p->bat_dir.empty())) {
            /* Initial async resolve/read just after hotplug: wake input_thread / battery_thread and
             * wait briefly (<= 100 ms on CLOCK_MONOTONIC) for the first snapshot. */
            wake_fd = (p->bat_resolve_at == 1) ? xi.wake : -1;
            if (!p->bat_dir.empty() && !p->bat_req) {
                p->bat_req = true;
                if (p->slot >= 0) publish_bat_locked(p->slot);
                pre_kick = true;
            }
            need_wake = pre_kick || wake_fd >= 0;
        }
        if (!need_wake)
            ok = wait_bat_snapshot_locked(id, out, &kick);
    }
    if (need_wake) {
        wake_signal(wake_fd);
        if (pre_kick) bat_kick();
        tt::SysvScopedLock lk(xi.lock);
        ok = wait_bat_snapshot_locked(id, out, &kick);
    }
    if (kick) bat_kick();
    return ok;
}

static WINAPI __attribute__((noinline, cold)) DWORD get_keystroke_slow(DWORD i, XINPUT_KEYSTROKE *k)
{
    XINPUT_KEYSTROKE ks = {};
    DWORD r;
    for (bool pop = false;; pop = true) {
        prepare_xinput();
        {
            tt::SysvScopedLock lk(xi.lock);
            r = (i == 0xFF) ? ERROR_EMPTY : ERROR_DEVICE_NOT_CONNECTED;
            bool overlay = __atomic_load_n(&tt_steam_overlay_gen, __ATOMIC_RELAXED) & 1;
            for (DWORD s = (i == 0xFF ? 0 : i); s < (i == 0xFF ? 4 : i + 1); s++) {
                if (xi.xinput_off || !xi.slot[s]) continue;   /* TITANIA_XINPUT=0: no pad here, as for XInputGetState */
                if (r == ERROR_DEVICE_NOT_CONNECTED) r = ERROR_EMPTY;
                if (!xi.enabled) continue;
                if (!xi.keyq[s].empty()) {
                    ks = xi.keyq[s].front();
                    if (pop) {
                        xi.keyq[s].pop_front();
                        publish_key_masks();
                    }
                    r = 0;
                    break;
                }
                Pad *p = xi.slot[s];
                if (!overlay && p->ks_rep_bit >= 0) {
                    UINT64 now = tt_qpc_fast_100ns();
                    if (now >= p->ks_rep_at) {
                        ks = { vk_for_bit[p->ks_rep_bit], 0, 5 /* KEYDOWN | REPEAT */, (BYTE)s, 0 };
                        if (pop) {
                            p->ks_rep_at = now + KS_REPEAT_PERIOD_100NS;
                            publish_key_masks();
                        }
                        r = 0;
                        break;
                    }
                }
            }
        }
        if (r || pop) break;
        /* a keystroke is there: touch k first (no-op ORs, off the lock), so that a fault, PAGE_GUARD's too, reaches the
         * program with the keystroke still queued; then take it (ERROR_EMPTY if another thread was quicker) */
        __atomic_fetch_or((uint8_t *)k, 0, __ATOMIC_RELAXED);
        __atomic_fetch_or((uint8_t *)k + sizeof *k - 1, 0, __ATOMIC_RELAXED);
    }
    if (r == 0) *k = ks;
    return r;
}
static WINAPI __attribute__((no_stack_protector)) DWORD tt_XInputGetKeystroke(DWORD i, DWORD reserved, XINPUT_KEYSTROKE *k)
{
    (void)reserved;
    if (__builtin_expect(!k || (i >= 4 && i != 0xFF), 0)) return ERROR_BAD_ARGUMENTS;
    if (__builtin_expect(!__atomic_load_n(&xi_started, __ATOMIC_ACQUIRE), 0)) start_slow();
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter_slow();
    uint8_t km = __atomic_load_n(&xi_keyq_mask, __ATOMIC_ACQUIRE);
    if (i == 0xFF) {
        if (__builtin_expect(km == 0, 1)) return ERROR_EMPTY;
        uint64_t now = 0;
        bool ready = false;
        for (DWORD s = 0; s < 4; s++) {
            if (!(km & (uint8_t)(1u << s))) continue;
            uint64_t due = __atomic_load_n(&ks_rep_due[s], __ATOMIC_ACQUIRE);
            if (due == 0) { ready = true; break; }
            if (due != UINT64_MAX) {
                if (!now) now = tt_qpc_fast_100ns();
                if (now >= due) { ready = true; break; }
            }
        }
        if (__builtin_expect(!ready, 1)) return ERROR_EMPTY;
    } else {
        uint8_t bit = (uint8_t)(1u << i);
        if (__builtin_expect(!(km & bit), 1))
            return (__atomic_load_n(&xi_slot_mask, __ATOMIC_ACQUIRE) & bit) ? ERROR_EMPTY : ERROR_DEVICE_NOT_CONNECTED;
        uint64_t due = __atomic_load_n(&ks_rep_due[i], __ATOMIC_ACQUIRE);
        if (due != 0 && (due == UINT64_MAX || tt_qpc_fast_100ns() < due))
            return (__atomic_load_n(&xi_slot_mask, __ATOMIC_ACQUIRE) & bit) ? ERROR_EMPTY : ERROR_DEVICE_NOT_CONNECTED;
    }
    return get_keystroke_slow(i, k);
}

static WINAPI void tt_XInputEnable(BOOL e)
{
    RumbleJobs rjobs;
    prepare_xinput();
    {
        tt::SysvScopedLock lk(xi.lock);
        bool prev = xi.enabled;
        xi.enabled = e != 0;
        if (!xi.enabled) {
            for (int i = 0; i < 4; i++) {
                xi.keyq[i].clear();
                if (xi.slot[i]) xi.slot[i]->ks_rep_bit = -1;
            }
        } else if (!prev) {
            for (int i = 0; i < 4; i++) {
                xi.keyq[i].clear();
                if (xi.slot[i]) {
                    xi.slot[i]->ks_down = pad_ks_bits(xi.slot[i]->cur);
                    xi.slot[i]->ks_rep_bit = -1;
                }
            }
        }
        for (int i = 0; i < 4; i++) publish(i);
        for (Pad *p : xi.pads) if (!p->hidden) rumble_locked(*p, rjobs);   /* disabling stops motors; enabling restores the last vibration */
    }
    run_rumble_jobs(rjobs);
}

struct GUID_ { DWORD a; WORD b, c; BYTE d[8]; };
static WINAPI TT_NOSP DWORD tt_XInputGetDSoundAudioDeviceGuids(DWORD i, GUID_ *render, GUID_ *capture)
{
    if (i >= 4 || !render || !capture || !tt_mem_writable(render, sizeof(*render)) || !tt_mem_writable(capture, sizeof(*capture)))
        return ERROR_BAD_ARGUMENTS;
    prepare_xinput();
    bool connected;
    {
        tt::ScopedLock lk(xi.lock);
        connected = slot_locked(i) != nullptr;
    }
    if (!connected) return ERROR_DEVICE_NOT_CONNECTED;
    GUID_ zero = {};
    if (!tt_poke_copy(render, &zero, sizeof zero) || !tt_poke_copy(capture, &zero, sizeof zero)) return ERROR_BAD_ARGUMENTS;   /* no headset */
    return 0;
}
static WINAPI TT_NOSP DWORD tt_XInputGetAudioDeviceIds(DWORD i, LPWSTR render, UINT *rn, LPWSTR capture, UINT *cn)
{
    (void)render; (void)capture;
    if (i >= 4) return ERROR_BAD_ARGUMENTS;
    if ((rn && !tt_mem_writable(rn, sizeof(*rn))) || (cn && !tt_mem_writable(cn, sizeof(*cn)))) return ERROR_BAD_ARGUMENTS;
    prepare_xinput();
    bool connected;
    {
        tt::ScopedLock lk(xi.lock);
        connected = slot_locked(i) != nullptr;
    }
    if (!connected) return ERROR_DEVICE_NOT_CONNECTED;
    UINT zero = 0;
    if ((rn && !tt_poke_copy(rn, &zero, sizeof zero)) || (cn && !tt_poke_copy(cn, &zero, sizeof zero))) return ERROR_BAD_ARGUMENTS;
    return 0;
}
static WINAPI DWORD tt_XInputWaitForGuideButton(DWORD i, DWORD flags, void *ev)
{
    if (i >= 4 || (flags & ~1u)) return ERROR_BAD_ARGUMENTS;
    if ((flags & 1u) && !ev) return ERROR_BAD_ARGUMENTS;
    prepare_xinput();
    tt::ScopedLock lk(xi.lock);
    Pad *p = slot_locked(i);
    if (!p) return ERROR_DEVICE_NOT_CONNECTED;
    if (flags & 1u) return ERROR_SUCCESS;
    uint64_t start_gen = xi.guide_gen[i];
    uint64_t start_cancel = xi.guide_cancel[i];
    Pad *orig = p;
    while (!xi.xinput_off && xi.slot[i] == orig &&
           xi.guide_gen[i] == start_gen && xi.guide_cancel[i] == start_cancel &&
           !tt_process_only_exiter()) {
        tt_cond_wait_look(&xi.guide_cond, &xi.lock);
    }
    if (xi.xinput_off || xi.slot[i] != orig)
        return ERROR_DEVICE_NOT_CONNECTED;
    if (xi.guide_cancel[i] != start_cancel || tt_process_only_exiter())
        return 1223 /* ERROR_CANCELLED */;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_XInputCancelGuideButtonWait(DWORD i)
{
    if (i >= 4) return ERROR_BAD_ARGUMENTS;
    prepare_xinput();
    tt::ScopedLock lk(xi.lock);
    if (!slot_locked(i)) return ERROR_DEVICE_NOT_CONNECTED;
    xi.guide_cancel[i]++;
    pthread_cond_broadcast(&xi.guide_cond);
    return ERROR_SUCCESS;
}
/* (audit 5.5: returned ERROR_SUCCESS for any index; a pad cannot be switched off from here, a connected one succeeds) */
static WINAPI DWORD tt_XInputPowerOffController(DWORD i)
{
    if (i >= 4) return ERROR_BAD_ARGUMENTS;
    prepare_xinput();
    tt::ScopedLock lk(xi.lock);
    return slot_locked(i) ? ERROR_SUCCESS : ERROR_DEVICE_NOT_CONNECTED;
}
static WINAPI TT_NOSP DWORD tt_XInputGetBaseBusInformation(DWORD i, void *info)
{
    if (!info || !tt_mem_writable(info, 16)) return ERROR_BAD_ARGUMENTS;
    if (i >= 4) return ERROR_DEVICE_NOT_CONNECTED;
    struct {
        uint16_t vendor;
        uint16_t product;
        uint16_t input_id;
        uint16_t field6;
        uint32_t field8;
        uint8_t  field_c[4];
    } out = {};
    static_assert(sizeof(out) == 16);
    prepare_xinput();
    {
        tt::ScopedLock lk(xi.lock);
        Pad *p = slot_locked(i);
        if (!p) return ERROR_DEVICE_NOT_CONNECTED;
        out.vendor = p->vendor;
        out.product = p->product;
        out.input_id = (uint16_t)p->id;
        out.field6 = p->bus;
    }
    if (!tt_poke_copy(info, &out, sizeof out)) return ERROR_BAD_ARGUMENTS;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_xinput14_ord109(DWORD i, void *out)
{
    if (!out || i >= 4) return ERROR_BAD_ARGUMENTS;
    prepare_xinput();
    tt::ScopedLock lk(xi.lock);
    return slot_locked(i) ? 50 /* ERROR_NOT_SUPPORTED */ : ERROR_DEVICE_NOT_CONNECTED;
}

/* ------------------------------------------------------------------ joystick API (src/joystick.h) */

/* Runs fn() under xi.lock, with Pad::hidden as the environment and Steam's file say now: decided again only when one of them
 * changed or a pad came. Files and environment are read without the lock, which the input thread needs. */
template <class F> static auto with_filtered_lock(F &&fn)
{
    pthread_once(&xi.once, start);
    if (__builtin_expect(!filter_env_stale(), 1)) {
        bool has_file = __atomic_load_n(&xi_filter_has_file, __ATOMIC_ACQUIRE) != 0;
        bool fast_ok = !has_file;
        if (has_file && xi.ino >= 0) {
            uint64_t wg = __atomic_load_n(&xi_filter_want_gen, __ATOMIC_ACQUIRE);
            if (wg && __atomic_load_n(&xi_filter_watched_gen, __ATOMIC_ACQUIRE) == wg) {
                /* If inotify fd has no unread events AND input_thread is not mid-refresh, SteamVirtualGamepadInfo is unchanged. */
                struct pollfd pfd = { xi.ino, POLLIN, 0 };
                if (poll(&pfd, 1, 0) == 0 && __atomic_load_n(&xi_filter_watched_gen, __ATOMIC_SEQ_CST) == wg)
                    fast_ok = true;
            }
        }
        if (fast_ok) {
            tt::SysvScopedLock lk(xi.lock);
            if (xi.pads.empty() || (xi.filter && (xi.filter->file.empty() == !has_file))) return fn();
        }
    }
    for (std::shared_ptr<const tt_si_source> checked;;) {
        std::shared_ptr<const tt_si_source> src;
        {
            tt::SysvScopedLock lk(xi.lock);
            if (xi.pads.empty() || (xi.filter && xi.filter == checked)) return fn();
            src = xi.filter;
        }
        if (src && xinput_si_source_same(*src)) { checked = std::move(src); continue; }
        src = tt::try_make_shared<const tt_si_source>(xinput_si_source_now());
        if (!src) {
            tt::SysvScopedLock lk(xi.lock);
            return fn();
        }
        tt_si_policy pol;
        tt_si_load_policy(pol);
        RumbleJobs rjobs;
        {
            tt::SysvScopedLock lk(xi.lock);
            apply_filter_locked(pol, std::move(src), rjobs);
            if (rjobs.empty()) return fn();
        }
        if (!hand_to_motors(rjobs)) run_rumble_jobs(rjobs);
    }
}
static pthread_once_t joy_dev_dir_once = PTHREAD_ONCE_INIT;
static const char *joy_dev_dir_val = nullptr;
static void joy_dev_dir_init(void)
{
    const char *d = getenv("TITANIA_INPUT_DIR");
    __atomic_store_n(&joy_dev_dir_val, d && *d ? d : "/dev/input", __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static const char *joy_dev_dir_slow(void)
{
    pthread_once(&joy_dev_dir_once, joy_dev_dir_init);
    return __atomic_load_n(&joy_dev_dir_val, __ATOMIC_ACQUIRE);
}
const char *tt_joy_dev_dir(void)
{
    const char *d = __atomic_load_n(&joy_dev_dir_val, __ATOMIC_ACQUIRE);
    return __builtin_expect(d != nullptr, 1) ? d : joy_dev_dir_slow();
}
int tt_joy_list(tt_joy_info *out, int max)
{
    return with_filtered_lock([&] {
        int n = 0;
        for (Pad *p : xi.pads) {
            if (p->hidden) continue;
            if (n < max && out) fill_info(*p, &out[n]);
            n++;
        }
        return n;
    });
}
bool tt_joy_info_of(uint32_t id, tt_joy_info *out)
{
    return with_filtered_lock([&] {
        Pad *p = by_id_locked(id);
        if (p && out) fill_info(*p, out);
        return p != nullptr;
    });
}
static WINAPI __attribute__((noinline, cold)) void sync_filter_file_slow()
{
    with_filtered_lock([] {});
}
uint64_t WINAPI TT_NOSP tt_joy_hotplug_gen(void)
{
    if (__builtin_expect(!__atomic_load_n(&xi_started, __ATOMIC_ACQUIRE), 0)) start_slow();
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter_slow();
    if (__builtin_expect(__atomic_load_n(&xi_filter_has_file, __ATOMIC_ACQUIRE) != 0, 0)) sync_filter_file_slow();
    return __atomic_load_n(&g_joy_hotplug_gen, __ATOMIC_ACQUIRE);
}
extern "C" uint64_t WINAPI TT_NOSP tt_joy_rumble_gen(void)
{
    if (__builtin_expect(!__atomic_load_n(&xi_started, __ATOMIC_ACQUIRE), 0)) start_slow();
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter_slow();
    if (__builtin_expect(__atomic_load_n(&xi_filter_has_file, __ATOMIC_ACQUIRE) != 0, 0)) sync_filter_file_slow();
    return __atomic_load_n(&g_joy_rumble_gen, __ATOMIC_ACQUIRE);
}
bool tt_joy_state(uint32_t id, int *abs, uint8_t *keys)
{
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter(false);
    tt::SysvScopedLock lk(xi.lock);
    Pad *p = by_id_locked(id);
    if (p) {
        if (abs) memcpy(abs, p->absval, sizeof p->absval);
        if (keys) memcpy(keys, p->down_bits, sizeof p->down_bits);
    }
    return p != nullptr;
}
bool WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
tt_joy_state_ms(uint32_t id, int *abs, uint8_t *keys)
{
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter_slow();
    tt::ScopedLock lk(xi.lock);
    Pad *p = nullptr;
    for (size_t i = 0, n = xi.pads.size(); i < n; i++) {
        Pad *q = xi.pads[i];
        if (q->id == id) { p = q->hidden ? nullptr : q; break; }
    }
    if (!p) return false;
    if (abs) {
        for (size_t i = 0; i < ABS_CNT; i++) abs[i] = p->absval[i];
    }
    if (keys) {
        for (size_t i = 0; i < KEY_CNT / 8 + 1; i++) keys[i] = p->down_bits[i];
    }
    return true;
}
void tt_joy_listen(tt_joy_listener fn, void *ctx)
{
    pthread_once(&xi.once, start);
    tt::SysvScopedLock lk(xi.lock);
    if (tt::try_vec_grow(xi.listeners, xi.listeners.size() + 1))
        xi.listeners.push_back({ fn, ctx });
}
void tt_joy_listen_batch(tt_joy_batch_listener fn, void *ctx)
{
    pthread_once(&xi.once, start);
    tt::SysvScopedLock lk(xi.lock);
    if (tt::try_vec_grow(xi.batch_listeners, xi.batch_listeners.size() + 1))
        xi.batch_listeners.push_back({ fn, ctx });
}
/* one force feedback call on pad id. locked(pad) runs under xi.lock and returns the result, or FF_OUTSIDE: then
 * io(fd) runs on the pinned pad without xi.lock, so a slow driver (a wheel's USB round trip) never stalls the input
 * thread or XInputGetState. The pad's own fd, not a dup: closing a dup would flush (erase) the file's effects. */
constexpr int FF_OUTSIDE = INT_MIN;
template <class L, class IO> int ff_call(uint32_t id, L locked, IO io)
{
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter(false);
    Pad *p = nullptr;
    int r;
    {
        tt::SysvScopedLock lk(xi.lock);
        p = by_id_locked(id);
        r = p ? locked(*p) : -ENODEV;
        if (r == FF_OUTSIDE) p->ff_pins++;
    }
    if (r == FF_OUTSIDE) {
        r = io(p->fd);
        Pad *dead = nullptr;
        {
            tt::SysvScopedLock lk(xi.lock);
            if (!--p->ff_pins && p->closed) dead = p;
        }
        if (dead) free_pad(dead);
    }
    return r;
}
int tt_joy_ff_upload(uint32_t id, struct ff_effect *e)
{
    bool full_gain = false;
    return ff_call(id, [&](Pad &p) {
        full_gain = take_full_gain(p);
        if (!p.synthetic) return FF_OUTSIDE;
        if (full_gain) synth_log(p, "gain 65535\n");
        if (e->id < 0) e->id = (int16_t)p.synth_ff_next++;
        synth_log(p, "upload %d type %d dir %u len %u delay %u", e->id, e->type, e->direction, e->replay.length, e->replay.delay);
        if (e->type == FF_CONSTANT) synth_log(p, " level %d", e->u.constant.level);
        else if (e->type == FF_PERIODIC) synth_log(p, " wave %d period %u phase %u mag %d off %d", e->u.periodic.waveform, e->u.periodic.period, e->u.periodic.phase, e->u.periodic.magnitude, e->u.periodic.offset);
        else if (e->type == FF_RAMP) synth_log(p, " start %d end %d", e->u.ramp.start_level, e->u.ramp.end_level);
        else if (e->type >= FF_SPRING && e->type <= FF_INERTIA) synth_log(p, " coeff %d %d center %d", e->u.condition[0].right_coeff, e->u.condition[0].left_coeff, e->u.condition[0].center);
        synth_log(p, "\n");
        return (int)e->id;
    }, [&](int fd) {
        if (full_gain) ff_write(fd, FF_GAIN, 0xFFFF);
        int rc = evdev_ioctl(fd, EVIOCSFF, e);
        return rc < 0 ? -errno : (int)e->id;
    });
}
int WINAPI tt_joy_ff_play(uint32_t id, int effect, int count)
{
    return ff_call(id, [&](Pad &p) {
        if (!p.synthetic) return FF_OUTSIDE;
        synth_log(p, "play %d %d\n", effect, count);
        return 0;
    }, [&](int fd) { return ff_write(fd, effect, count); });
}
int tt_joy_ff_erase(uint32_t id, int effect)
{
    return ff_call(id, [&](Pad &p) {
        if (!p.synthetic) return FF_OUTSIDE;
        synth_log(p, "erase %d\n", effect);
        return 0;
    }, [&](int fd) {
        int rc = evdev_ioctl(fd, EVIOCRMFF, effect);
        return rc < 0 ? -errno : 0;
    });
}
int tt_joy_ff_set(uint32_t id, int code, int value)
{
    return ff_call(id, [&](Pad &p) {
        if (code == FF_GAIN) { p.ff_gain_low = value != 0xFFFF; p.ff_gain_known = true; }   /* low: restored when the pad closes */
        if (!p.synthetic) return FF_OUTSIDE;
        synth_log(p, "%s %d\n", code == FF_GAIN ? "gain" : "autocenter", value);
        return 0;
    }, [&](int fd) { return ff_write(fd, code, value); });
}

bool tt_joy_is_gamepad(const tt_joy_info *j)
{
    return tt_joy_bit(j->keys, BTN_SOUTH) &&
           ((j->abs[ABS_X].present && j->abs[ABS_Y].present) ||
            (j->abs[ABS_RX].present && j->abs[ABS_RY].present) ||
            j->abs[ABS_HAT0X].present || tt_joy_bit(j->keys, BTN_DPAD_UP));
}
bool tt_joy_gamepad(uint32_t id, tt_joy_pad *out)
{
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter(false);
    tt::SysvScopedLock lk(xi.lock);
    Pad *p = by_id_locked(id);
    if (p) {
        out->buttons = p->cur.wButtons; out->lt = p->cur.bLeftTrigger; out->rt = p->cur.bRightTrigger;
        out->lx = p->cur.sThumbLX; out->ly = p->cur.sThumbLY; out->rx = p->cur.sThumbRX; out->ry = p->cur.sThumbRY;
        out->guide = p->guide; out->packet = p->packet;
    }
    return p != nullptr;
}
extern "C" int WINAPI tt_joy_rumble_stamped(uint32_t id, uint16_t strong, uint16_t weak, uint64_t *gen_out)
{
    RumbleJobs rjobs;
    if (__builtin_expect(filter_env_stale(), 0)) refresh_filter(false);
    bool found = false;
    uint64_t stamped = 0;
    {
        tt::SysvScopedLock lk(xi.lock);
        Pad *p = by_id_locked(id);
        if (p) {
            found = true;
            p->vib.wLeftMotorSpeed = strong; p->vib.wRightMotorSpeed = weak; p->vib_from_xinput = false;
            rumble_locked(*p, rjobs);
            stamped = __atomic_load_n(&g_joy_rumble_gen, __ATOMIC_RELAXED);
        }
    }
    run_rumble_jobs(rjobs);
    if (found && gen_out) *gen_out = stamped;
    return found ? 0 : -ENODEV;
}
int WINAPI tt_joy_rumble(uint32_t id, uint16_t strong, uint16_t weak)
{
    return tt_joy_rumble_stamped(id, strong, weak, nullptr);
}
void tt_joy_layout_of(const tt_joy_info *j, tt_joy_layout *l)
{
    static const int axes[] = { ABS_X, ABS_Y, ABS_Z, ABS_RX, ABS_RY, ABS_RZ, ABS_THROTTLE, ABS_RUDDER, ABS_WHEEL, ABS_GAS, ABS_BRAKE };
    memset(l, 0, sizeof *l);
    for (int a : axes) if (j->abs[a].present && l->naxes < 16) l->axes[l->naxes++] = a;
    for (int h = 0; h < 4; h++) if (j->abs[ABS_HAT0X + 2 * h].present || j->abs[ABS_HAT0Y + 2 * h].present) l->hats[l->nhats++] = h;
    bool dpad = tt_joy_bit(j->keys, BTN_DPAD_UP) && tt_joy_bit(j->keys, BTN_DPAD_DOWN);
    if (dpad && !j->abs[ABS_HAT0X].present && l->nhats < 4) { l->dpad_hat = true; l->hats[l->nhats++] = -1; }
    auto add = [&](int k) { if (tt_joy_bit(j->keys, k) && l->nbuttons < 128) l->buttons[l->nbuttons++] = k; };
    for (int k = BTN_JOYSTICK; k < BTN_DIGI; k++) add(k);
    for (int k = BTN_MISC; k < BTN_MOUSE; k++) add(k);
    for (int k = BTN_TRIGGER_HAPPY; k < KEY_CNT; k++) add(k);
    if (!l->dpad_hat) for (int k = BTN_DPAD_UP; k <= BTN_DPAD_RIGHT; k++) add(k);
}
void tt_joy_hat_state(const tt_joy_layout *l, int hat, const int *abs, const uint8_t *keys, int *x, int *y)
{
    *x = *y = 0;
    if (hat < 0 || hat >= l->nhats) return;
    int h = l->hats[hat];
    if (h < 0) {   /* the d-pad's buttons */
        *x = tt_joy_bit(keys, BTN_DPAD_LEFT) ? -1 : tt_joy_bit(keys, BTN_DPAD_RIGHT) ? 1 : 0;
        *y = tt_joy_bit(keys, BTN_DPAD_UP) ? -1 : tt_joy_bit(keys, BTN_DPAD_DOWN) ? 1 : 0;
        return;
    }
    int vx = abs[ABS_HAT0X + 2 * h], vy = abs[ABS_HAT0Y + 2 * h];
    *x = vx < 0 ? -1 : vx > 0; *y = vy < 0 ? -1 : vy > 0;
}

TT_EXPORTS("xinput9_1_0", xinput9_1_0,
    TT_X(XInputGetState), TT_X(XInputSetState), TT_X(XInputGetCapabilities), TT_X(XInputGetDSoundAudioDeviceGuids))

TT_EXPORTS("xinput1_1", xinput1_1,
    TT_X(XInputGetState), TT_X(XInputSetState), TT_X(XInputGetCapabilities), TT_X(XInputEnable),
    TT_X(XInputGetDSoundAudioDeviceGuids))

TT_EXPORTS("xinput1_2", xinput1_2,
    TT_X(XInputGetState), TT_X(XInputSetState), TT_X(XInputGetCapabilities), TT_X(XInputEnable),
    TT_X(XInputGetDSoundAudioDeviceGuids))

TT_EXPORTS("xinput1_3", xinput1_3,
    TT_X(XInputGetState), TT_X(XInputSetState), TT_X(XInputGetCapabilities), TT_X(XInputEnable),
    TT_X(XInputGetDSoundAudioDeviceGuids), TT_X(XInputGetBatteryInformation), TT_X(XInputGetKeystroke),
    TT_X(XInputGetStateEx),
    { "#100", (void *)tt_XInputGetStateEx }, { "#101", (void *)tt_XInputWaitForGuideButton },
    { "#102", (void *)tt_XInputCancelGuideButtonWait }, { "#103", (void *)tt_XInputPowerOffController })

static WINAPI BOOL tt_xinput14_DllMain(HINSTANCE, DWORD, void *) { return TRUE; }

TT_EXPORTS("xinput1_4", xinput1_4,
    { "DllMain", (void *)tt_xinput14_DllMain },
    TT_X(XInputGetState), TT_X(XInputSetState), TT_X(XInputGetCapabilities), TT_X(XInputEnable),
    TT_X(XInputGetBatteryInformation), TT_X(XInputGetKeystroke), TT_X(XInputGetAudioDeviceIds),
    /* Windows has no names for these numbers (xinput1_3 above is not part of Windows 11) */
    { "#100", (void *)tt_XInputGetStateEx }, { "#101", (void *)tt_XInputWaitForGuideButton },
    { "#102", (void *)tt_XInputCancelGuideButtonWait }, { "#103", (void *)tt_XInputPowerOffController },
    { "#104", (void *)tt_XInputGetBaseBusInformation }, { "#108", (void *)tt_XInputGetCapabilitiesEx },
    { "#109", (void *)tt_xinput14_ord109 })

TT_EXPORTS("xinputuap", xinputuap,
    TT_X(XInputGetState), TT_X(XInputSetState), TT_X(XInputGetCapabilities), TT_X(XInputEnable),
    TT_X(XInputGetBatteryInformation), TT_X(XInputGetKeystroke), TT_X(XInputGetAudioDeviceIds))
