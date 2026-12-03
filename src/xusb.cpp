/*
 * XUSB: XInput pads as the XUSB driver (xusb22.sys, xinputhid.sys) shows them.
 *
 * Windows' XInput 1.4 and Microsoft's GameInput (its XInput provider) do not use the XInput API: they
 * enumerate the device interface GUID_DEVINTERFACE_XUSB {ec87f1e3-c13b-4100-b5f7-8b84d54260cb}, open it
 * and send IOCTL_XUSB_* control codes. src/devenum.cpp lists an XUSB interface for every gamepad that
 * Titania's XInput serves (src/xinput.cpp, evdev); this file answers the control codes from the same
 * state, so GameInput sees each XInput pad as an Xbox pad (a Gamepad device) with XInput's mapping.
 *
 * The control codes are METHOD_BUFFERED (FILE_DEVICE 0x8000, functions 0x800...). Their buffers are
 * packed little-endian structures; the layouts follow the public reverse-engineering notes of
 * OpenXinput (github.com/Nemirtingas/OpenXinput, src/OpenXinput.cpp: IOCTL_XINPUT_* and the
 * In.../Gamepad...0101/0102 structures) and what GameInputRedist.dll 4.1 sends (buffer sizes and
 * versions read from its calls):
 *   GET_INFORMATION      0x80006000  out 12: WORD version, BYTE device count, BYTE 0, BYTE flags (0x80: not
 *                                    ready), BYTE 0, WORD 0, WORD vendor, WORD product
 *   GET_CAPABILITIES     0x8000E004  in 3 {WORD version, BYTE index}; out 24 (1.1) or 36 (1.2 and later)
 *   GET_LED_STATE        0x8000E008  in 3; out 3 {WORD version, BYTE LED pattern (6 + user index: "on, n")}
 *   GET_STATE            0x8000E00C  in 1 {BYTE index} (1.0) or 3; out 20 (1.0) or 29 (1.1 and later)
 *   SET_STATE            0x8000A010  in 5 {BYTE index, LED, low-frequency motor, high-frequency motor,
 *                                    flags: 1 LED, 2 motors} (GameInput: 9, trigger motors appended)
 *   WAIT_GUIDE_BUTTON    0x8000A014  in 3; out 29 (the state); pends until the guide button is down
 *   GET_BATTERY_INFO     0x8000E018  in 4 {WORD version, BYTE index, BYTE device type}; out 4 {WORD version,
 *                                    BYTE battery type, BYTE level}
 *   POWER_DOWN           0x8000A01C  in 3
 *   WAIT_FOR_INPUT       0x8000E3AC  in 4 {WORD version, BYTE index, BYTE 0}; out 29; pends until the state
 *                                    differs from the last one this handle returned
 *   0x8000E388           in 4 {WORD 0x103, BYTE index, ...}, out 24: GameInput's wait for a system-button
 *                                    event (layout not public): pends until cancelled or unplugged
 * Every device is one pad (index 0). Errors: ERROR_INVALID_PARAMETER (buffer sizes, versions),
 * ERROR_DEVICE_NOT_CONNECTED (index not 0, unplugged), ERROR_ACCESS_DENIED (the code's access bits against the
 * handle's), ERROR_INVALID_FUNCTION (other codes). A wait on a handle without FILE_FLAG_OVERLAPPED blocks until
 * its condition holds or the pad goes (it cannot be cancelled).
 */
#include "hid.h"
#include "joystick.h"
#include <pthread.h>
#include <string.h>
#include <vector>

#define GENERIC_READ  0x80000000u
#define GENERIC_WRITE 0x40000000u
#define GENERIC_ALL   0x10000000u

namespace {
constexpr DWORD ST_PENDING = 0x103, ST_CANCELLED = 0xC0000120, ST_NOT_CONNECTED = 0xC000009D;
constexpr DWORD ERROR_DEVICE_NOT_CONNECTED_ = 1167, ERROR_INVALID_FUNCTION_ = 1;
constexpr WORD XUSB_VERSION = 0x0103;
enum : DWORD {
    IOCTL_XUSB_GET_INFORMATION = 0x80006000, IOCTL_XUSB_GET_CAPABILITIES = 0x8000E004, IOCTL_XUSB_GET_LED_STATE = 0x8000E008,
    IOCTL_XUSB_GET_STATE = 0x8000E00C, IOCTL_XUSB_SET_STATE = 0x8000A010, IOCTL_XUSB_WAIT_GUIDE_BUTTON = 0x8000A014,
    IOCTL_XUSB_GET_BATTERY_INFORMATION = 0x8000E018, IOCTL_XUSB_POWER_DOWN = 0x8000A01C,
    IOCTL_XUSB_WAIT_SYSTEM_EVENT = 0x8000E388, IOCTL_XUSB_WAIT_FOR_INPUT = 0x8000E3AC,
};
enum Wait { W_NONE, W_INPUT, W_GUIDE, W_EVENT };
typedef struct { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; } OVL;
}

struct tt_xusbh {
    uint32_t joy;
    tt_object *obj;                  /* not owned: the handle owns us */
    bool rd, wr;
    bool have_last; uint32_t last;   /* the packet number this handle last returned (WAIT_FOR_INPUT) */
    struct pend { void *ov; uint8_t *out; DWORD out_len; WORD ver; Wait w; uint64_t issuer; };
    std::vector<pend> pending;
};

namespace {
/* lock order: xs.lock is never held while calling the joystick API (whose listeners run under its lock);
 * the listener only touches wake */
struct {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt_xusbh *> handles;
    struct { uint32_t joy; BYTE led; } leds[16];   /* LED patterns set with SET_STATE, by joystick id */
    int nleds;
    bool worker;
    pthread_mutex_t wake = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
    uint64_t gen;                    /* bumped by every input report and hotplug event */
    bool listening;
} xs;

void listener(void *, uint32_t, int type, int code, int)
{
    if (type != EV_SYN && type != TT_JOY_ADDED && type != -1) return;
    (void)code;
    pthread_mutex_lock(&xs.wake);
    xs.gen++;
    pthread_cond_broadcast(&xs.cond);
    pthread_mutex_unlock(&xs.wake);
}
void listen_once() { static pthread_once_t o = PTHREAD_ONCE_INIT; pthread_once(&o, [] { tt_joy_listen(listener, nullptr); }); }

inline void put16(uint8_t *p, WORD v) { memcpy(p, &v, 2); }
inline void put32(uint8_t *p, DWORD v) { memcpy(p, &v, 4); }

/* the 1.1 state record (29 bytes) or 1.0 (20 bytes) */
DWORD fill_state(uint8_t *o, WORD ver, const tt_joy_pad &s)
{
    WORD b = (WORD)(s.buttons | (s.guide ? 0x0400 : 0));
    if (ver == 0x0100) {
        memset(o, 0, 20);
        o[0] = 1; /* connected */ put32(o + 3, s.packet); put16(o + 8, b); o[10] = s.lt; o[11] = s.rt;
        put16(o + 12, (WORD)s.lx); put16(o + 14, (WORD)s.ly); put16(o + 16, (WORD)s.rx); put16(o + 18, (WORD)s.ry);
        return 20;
    }
    memset(o, 0, 29);
    put16(o, ver); o[2] = 1; put32(o + 5, s.packet); put16(o + 11, b); o[13] = s.lt; o[14] = s.rt;
    put16(o + 15, (WORD)s.lx); put16(o + 17, (WORD)s.ly); put16(o + 19, (WORD)s.rx); put16(o + 21, (WORD)s.ry);
    return 29;
}
DWORD state_size(WORD ver) { return ver == 0x0100 ? 20 : 29; }

/* a wait's condition against the current state: true when it is satisfied or the pad is gone (!ok) */
bool wait_done(const tt_xusbh *h, Wait w, bool ok, const tt_joy_pad &s)
{
    if (!ok) return true;
    if (w == W_INPUT) return !h->have_last || s.packet != h->last;
    if (w == W_GUIDE) return s.guide;
    return false;   /* W_EVENT: only cancellation or removal */
}

/* the worker: completes the overlapped waits whose condition holds (a native thread) */
void *worker(void *)
{
    uint64_t seen = 0;
    for (;;) {
        pthread_mutex_lock(&xs.wake);
        while (xs.gen == seen) pthread_cond_wait(&xs.cond, &xs.wake);
        seen = xs.gen;
        pthread_mutex_unlock(&xs.wake);
        /* the pads with waits, then their states without xs.lock */
        std::vector<uint32_t> joys;
        pthread_mutex_lock(&xs.lock);
        for (tt_xusbh *h : xs.handles) if (!h->pending.empty()) joys.push_back(h->joy);
        pthread_mutex_unlock(&xs.lock);
        std::vector<std::pair<bool, tt_joy_pad>> st(joys.size());
        for (size_t i = 0; i < joys.size(); i++) st[i].first = tt_joy_gamepad(joys[i], &st[i].second);
        /* complete under xs.lock, so a handle being released (it takes xs.lock) is not completed after */
        pthread_mutex_lock(&xs.lock);
        for (tt_xusbh *h : xs.handles) {
            size_t k = 0;
            while (k < joys.size() && joys[k] != h->joy) k++;
            if (k == joys.size()) continue;
            bool ok = st[k].first;
            const tt_joy_pad &s = st[k].second;
            for (size_t i = 0; i < h->pending.size(); ) {
                tt_xusbh::pend p = h->pending[i];
                if (!wait_done(h, p.w, ok, s)) { i++; continue; }
                h->pending.erase(h->pending.begin() + (long)i);
                if (!ok) { tt_overlapped_complete(h->obj, p.ov, ST_NOT_CONNECTED, 0, false); continue; }
                DWORD n = fill_state(p.out, p.ver, s);
                if (p.w == W_INPUT) { h->have_last = true; h->last = s.packet; }
                tt_overlapped_complete(h->obj, p.ov, 0, n, false);
            }
        }
        pthread_mutex_unlock(&xs.lock);
    }
    return nullptr;
}

BOOL fail(DWORD e) { tt_set_last_error(e); return FALSE; }

/* a synchronous wait (a handle without FILE_FLAG_OVERLAPPED): blocks until the condition holds */
BOOL wait_sync(tt_xusbh *h, Wait w, WORD ver, uint8_t *out, DWORD *ret)
{
    for (;;) {
        pthread_mutex_lock(&xs.wake);
        uint64_t g = xs.gen;
        pthread_mutex_unlock(&xs.wake);
        tt_joy_pad s;
        bool ok = tt_joy_gamepad(h->joy, &s);
        pthread_mutex_lock(&xs.lock);
        bool done = wait_done(h, w, ok, s);
        if (done && ok && w == W_INPUT) { h->have_last = true; h->last = s.packet; }
        pthread_mutex_unlock(&xs.lock);
        if (done) {
            if (!ok) return fail(ERROR_DEVICE_NOT_CONNECTED_);
            *ret = fill_state(out, ver, s);
            return TRUE;
        }
        pthread_mutex_lock(&xs.wake);
        while (xs.gen == g) pthread_cond_wait(&xs.cond, &xs.wake);
        pthread_mutex_unlock(&xs.wake);
    }
}

BYTE led_of(uint32_t joy, int slot)
{
    tt::ScopedLock l(xs.lock);
    for (int i = 0; i < xs.nleds; i++) if (xs.leds[i].joy == joy) return xs.leds[i].led;
    return (BYTE)(slot >= 0 && slot < 4 ? 6 + slot : 0);   /* XINPUT_LED: 6..9 "on, player 1..4" */
}
void set_led(uint32_t joy, BYTE led)
{
    tt::ScopedLock l(xs.lock);
    int i = 0;
    while (i < xs.nleds && xs.leds[i].joy != joy) i++;
    if (i == xs.nleds) { if (xs.nleds == 16) { memmove(xs.leds, xs.leds + 1, sizeof xs.leds[0] * 15); i = 15; } else xs.nleds++; }
    xs.leds[i] = { joy, led };
}

/* the version and device index of a request ({WORD version, BYTE index, ...}); false: a bad buffer */
bool request(const void *in, DWORD in_len, DWORD min_len, WORD *ver, BYTE *index)
{
    if (!in || in_len < min_len) return false;
    const uint8_t *b = (const uint8_t *)in;
    memcpy(ver, b, 2);
    *index = b[2];
    return *ver >= 0x0101 && *ver <= XUSB_VERSION;
}

BOOL xusb_ioctl(tt_xusbh *h, DWORD code, void *in, DWORD in_len, void *out_, DWORD out_len, DWORD *ret, void *ov)
{
    uint8_t *out = (uint8_t *)out_;
    *ret = 0;
    if ((code >> 16) != 0x8000) return fail(ERROR_INVALID_FUNCTION_);
    DWORD acc = (code >> 14) & 3;   /* FILE_READ_ACCESS 1, FILE_WRITE_ACCESS 2 */
    if (((acc & 1) && !h->rd) || ((acc & 2) && !h->wr)) return fail(ERROR_ACCESS_DENIED);
    tt_joy_info j;
    bool present = tt_joy_info_of(h->joy, &j) && j.xinput_slot >= 0;
    WORD ver = 0; BYTE index = 0;
    switch (code) {
    case IOCTL_XUSB_GET_INFORMATION:
        if (!out || out_len < 12) return fail(ERROR_INVALID_PARAMETER);
        if (!present) return fail(ERROR_DEVICE_NOT_CONNECTED_);
        memset(out, 0, 12);
        put16(out, XUSB_VERSION); out[2] = 1; put16(out + 8, j.vendor); put16(out + 10, j.product);
        *ret = 12;
        return TRUE;
    case IOCTL_XUSB_GET_CAPABILITIES: {
        if (!request(in, in_len, 3, &ver, &index)) return fail(ERROR_INVALID_PARAMETER);
        DWORD need = ver == 0x0101 ? 24 : 36;
        if (!out || out_len < need) return fail(ERROR_INVALID_PARAMETER);
        if (!present || index) return fail(ERROR_DEVICE_NOT_CONNECTED_);
        bool ff = j.ff_effects && tt_joy_bit(j.ff_bits, FF_RUMBLE);
        memset(out, 0, need);
        put16(out, ver); out[2] = 1; out[3] = 1;   /* XINPUT_DEVTYPE_GAMEPAD, XINPUT_DEVSUBTYPE_GAMEPAD */
        uint8_t *g;
        if (ver == 0x0101) g = out + 4;
        else {
            put16(out + 4, ff ? 1 : 0);   /* XINPUT_CAPS_FFB_SUPPORTED, as XInputGetCapabilities */
            put16(out + 6, j.vendor); put16(out + 8, j.product); put16(out + 10, j.version);
            g = out + 16;
        }
        /* the XINPUT_GAMEPAD resolution XInput reports: every button but the guide button, 8-bit triggers,
         * 10-bit sticks; then 6 bytes (1.1) or 4+2 (1.2), then the two motors */
        put16(g, 0xF3FF); g[2] = g[3] = 0xFF;
        for (int a = 0; a < 4; a++) put16(g + 4 + 2 * a, 0xFFC0);
        if (ff) out[need - 2] = out[need - 1] = 0xFF;
        *ret = need;
        return TRUE;
    }
    case IOCTL_XUSB_GET_LED_STATE:
        if (!request(in, in_len, 3, &ver, &index)) return fail(ERROR_INVALID_PARAMETER);
        if (!out || out_len < 3) return fail(ERROR_INVALID_PARAMETER);
        if (!present || index) return fail(ERROR_DEVICE_NOT_CONNECTED_);
        put16(out, ver); out[2] = led_of(h->joy, j.xinput_slot);
        *ret = 3;
        return TRUE;
    case IOCTL_XUSB_GET_STATE:
    case IOCTL_XUSB_WAIT_FOR_INPUT:
    case IOCTL_XUSB_WAIT_GUIDE_BUTTON: {
        if (code == IOCTL_XUSB_GET_STATE && in && in_len == 1) { ver = 0x0100; index = *(const uint8_t *)in; }   /* 1.0 requests */
        else if (!request(in, in_len, code == IOCTL_XUSB_WAIT_FOR_INPUT ? 4 : 3, &ver, &index)) return fail(ERROR_INVALID_PARAMETER);
        if (!out || out_len < state_size(ver)) return fail(ERROR_INVALID_PARAMETER);
        if (!present || index) return fail(ERROR_DEVICE_NOT_CONNECTED_);
        Wait w = code == IOCTL_XUSB_GET_STATE ? W_NONE : code == IOCTL_XUSB_WAIT_FOR_INPUT ? W_INPUT : W_GUIDE;
        tt_joy_pad s;
        if (w == W_NONE) {
            if (!tt_joy_gamepad(h->joy, &s)) return fail(ERROR_DEVICE_NOT_CONNECTED_);
            *ret = fill_state(out, ver, s);
            tt::ScopedLock l(xs.lock);
            h->have_last = true; h->last = s.packet;
            return TRUE;
        }
        listen_once();
        if (!ov || !h->obj->u.file.overlapped) return wait_sync(h, w, ver, out, ret);
        bool ok = tt_joy_gamepad(h->joy, &s);
        pthread_mutex_lock(&xs.lock);
        if (wait_done(h, w, ok, s)) {
            if (ok && w == W_INPUT) { h->have_last = true; h->last = s.packet; }
            pthread_mutex_unlock(&xs.lock);
            if (!ok) return fail(ERROR_DEVICE_NOT_CONNECTED_);
            *ret = fill_state(out, ver, s);
            return TRUE;
        }
        goto pend;
    }
    case IOCTL_XUSB_WAIT_SYSTEM_EVENT:
        if (!in || in_len < 3 || !out || out_len < 24) return fail(ERROR_INVALID_PARAMETER);
        if (!present || ((const uint8_t *)in)[2]) return fail(ERROR_DEVICE_NOT_CONNECTED_);
        listen_once();
        if (!ov || !h->obj->u.file.overlapped) return wait_sync(h, W_EVENT, 0x0103, out, ret);
        pthread_mutex_lock(&xs.lock);
        goto pend;
    case IOCTL_XUSB_SET_STATE: {
        if (!in || in_len < 5) return fail(ERROR_INVALID_PARAMETER);
        const uint8_t *b = (const uint8_t *)in;
        if (!present || b[0]) return fail(ERROR_DEVICE_NOT_CONNECTED_);
        if (b[4] & 1) set_led(h->joy, b[1]);
        if ((b[4] & 2) && tt_joy_rumble(h->joy, (uint16_t)(b[2] * 257), (uint16_t)(b[3] * 257)) < 0) return fail(ERROR_DEVICE_NOT_CONNECTED_);
        return TRUE;
    }
    case IOCTL_XUSB_GET_BATTERY_INFORMATION: {
        if (!request(in, in_len, 4, &ver, &index)) return fail(ERROR_INVALID_PARAMETER);
        if (!out || out_len < 4) return fail(ERROR_INVALID_PARAMETER);
        if (!present || index) return fail(ERROR_DEVICE_NOT_CONNECTED_);
        uint8_t type = 0, level = 0;   /* a headset (device type 1): BATTERY_TYPE_DISCONNECTED */
        if (((const uint8_t *)in)[3] == 0 && !tt_joy_xinput_battery(h->joy, &type, &level)) return fail(ERROR_DEVICE_NOT_CONNECTED_);
        put16(out, ver); out[2] = type; out[3] = level;
        *ret = 4;
        return TRUE;
    }
    case IOCTL_XUSB_POWER_DOWN:
        if (!request(in, in_len, 3, &ver, &index)) return fail(ERROR_INVALID_PARAMETER);
        if (!present || index) return fail(ERROR_DEVICE_NOT_CONNECTED_);
        return TRUE;   /* evdev cannot turn a pad off; as XInputPowerOffController */
    default:
        return fail(ERROR_INVALID_FUNCTION_);
    }
pend:   /* xs.lock held */
    {
        OVL *o = (OVL *)ov;
        Wait w = code == IOCTL_XUSB_WAIT_FOR_INPUT ? W_INPUT : code == IOCTL_XUSB_WAIT_GUIDE_BUTTON ? W_GUIDE : W_EVENT;
        tt_overlapped_start(ov);   /* its event is reset, as for any operation that pends */
        o->InternalHigh = 0;
        __atomic_store_n(&o->Internal, (ULONG_PTR)ST_PENDING, __ATOMIC_RELEASE);
        h->pending.push_back({ ov, out, out_len, w == W_EVENT ? (WORD)0x0103 : ver, w, tt_issuer() });
        if (!xs.worker) {
            pthread_t t;
            pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setstacksize(&a, 128 << 10);
            pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
            xs.worker = pthread_create(&t, &a, worker, nullptr) == 0;
            pthread_attr_destroy(&a);
        }
        pthread_mutex_unlock(&xs.lock);
        /* a report that came between the check and the queueing: let the worker look again */
        listener(nullptr, 0, EV_SYN, 0, 0);
        return fail(997 /* ERROR_IO_PENDING */);
    }
}
} // namespace

static const char XUSB_SUFFIX[] = "#{ec87f1e3-c13b-4100-b5f7-8b84d54260cb}";

HANDLE tt_xusb_open(const char *path, DWORD access, DWORD flags)
{
    size_t n = strlen(path), k = sizeof XUSB_SUFFIX - 1;
    if (n < 4 + k || (strncmp(path, "\\\\?\\", 4) && strncmp(path, "\\\\.\\", 4)) || strcasecmp(path + n - k, XUSB_SUFFIX)) return NULL;
    uint32_t joy;
    if (!tt_xusb_path_lookup(path, &joy)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    tt_xusbh *h = new tt_xusbh();
    h->joy = joy;
    h->rd = access & (GENERIC_READ | GENERIC_ALL | 1);
    h->wr = access & (GENERIC_WRITE | GENERIC_ALL | 2);
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    o->u.file.fd = -1;
    o->u.file.path = strdup(path);
    o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
    o->u.file.xusb = h;
    h->obj = o;
    {
        tt::ScopedLock l(xs.lock);
        xs.handles.push_back(h);
    }
    TT_TRACE("xusb: open %s (pad %u, access %#x, flags %#x)\n", path, joy, (unsigned)access, (unsigned)flags);
    tt_set_last_error(0);
    return tt_handle_alloc(o);
}

void tt_xusb_release(tt_object *o)
{
    tt_xusbh *h = o->u.file.xusb;
    if (!h) return;
    std::vector<tt_xusbh::pend> left;
    {
        tt::ScopedLock l(xs.lock);
        for (size_t i = 0; i < xs.handles.size(); i++) if (xs.handles[i] == h) { xs.handles.erase(xs.handles.begin() + (long)i); break; }
        left.swap(h->pending);
    }
    for (auto &p : left) tt_overlapped_complete(o, p.ov, ST_CANCELLED, 0, false);
    delete h;
    o->u.file.xusb = NULL;
}

int tt_xusb_handle_joy(tt_object *o) { return o && o->type == TT_OBJ_FILE && o->u.file.xusb ? (int)o->u.file.xusb->joy : -1; }

bool tt_xusb_cancel(tt_object *o, void *ov, tt_thread *only)
{
    tt_xusbh *h = o->u.file.xusb;
    std::vector<tt_xusbh::pend> hit;
    {
        tt::ScopedLock l(xs.lock);
        for (size_t i = 0; i < h->pending.size(); )
            if ((!ov || h->pending[i].ov == ov) && (!only || h->pending[i].issuer == only->serial)) { hit.push_back(h->pending[i]); h->pending.erase(h->pending.begin() + (long)i); }
            else i++;
    }
    for (auto &p : hit) tt_overlapped_complete(o, p.ov, ST_CANCELLED, 0, false);
    return !hit.empty();
}

BOOL tt_xusb_ioctl(tt_object *o, DWORD code, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *ret, void *ov)
{
    DWORD n = 0;
    BOOL ok = xusb_ioctl(o->u.file.xusb, code, in, in_len, out, out_len, &n, ov);
    TT_TRACE("xusb: ioctl %#x in %u out %u ov %p%s -> %d (%u bytes, error %u)\n", (unsigned)code, (unsigned)in_len, (unsigned)out_len, ov,
             o->u.file.overlapped ? " (overlapped handle)" : "", ok, (unsigned)n, ok ? 0u : (unsigned)tt_get_last_error());
    if (ret) *ret = n;
    if (ok && ov) tt_overlapped_complete(o, ov, 0, n, true);
    return ok;
}
