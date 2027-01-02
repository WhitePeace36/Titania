/*
 * winmm joysticks (joyGetNumDevs, joyGetDevCaps, joyGetPos(Ex), joySetCapture, thresholds) on the
 * evdev game controller layer (src/joystick.h), with the numbering DirectInput uses.
 *
 * There are 16 joystick ids; a controller takes the lowest free id when it is first seen and keeps
 * it while connected (a vanished one leaves its id "unplugged" until another controller takes it).
 * Axes: X, Y, Z (Z, else throttle, else accelerator), R (Rz, else rudder, else brake), U (Rx),
 * V (Ry), scaled to 0..65535; the first hat (or a d-pad) is the POV; buttons are the first 32.
 * joySetCapture polls on a window timer and sends MM_JOY1/2 messages like Windows.
 */
#include "com.h"
#include "joystick.h"
#include "util/guest_copy.h"
#include "util/pad_layout.h"
#include "util/plain_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {

#pragma pack(push, 4)
struct JOYCAPSW {
    WORD wMid, wPid; WCHAR szPname[32];
    UINT wXmin, wXmax, wYmin, wYmax, wZmin, wZmax, wNumButtons, wPeriodMin, wPeriodMax, wRmin, wRmax, wUmin, wUmax, wVmin, wVmax, wCaps,
        wMaxAxes, wNumAxes, wMaxButtons;
    WCHAR szRegKey[32], szOEMVxD[260];
};
struct JOYCAPS2W { JOYCAPSW c; GUID ManufacturerGuid, ProductGuid, NameGuid; };
struct JOYCAPSA {
    WORD wMid, wPid; char szPname[32];
    UINT wXmin, wXmax, wYmin, wYmax, wZmin, wZmax, wNumButtons, wPeriodMin, wPeriodMax, wRmin, wRmax, wUmin, wUmax, wVmin, wVmax, wCaps,
        wMaxAxes, wNumAxes, wMaxButtons;
    char szRegKey[32], szOEMVxD[260];
};
struct JOYCAPS2A { JOYCAPSA c; GUID ManufacturerGuid, ProductGuid, NameGuid; };
struct JOYINFOEX { DWORD dwSize, dwFlags, dwXpos, dwYpos, dwZpos, dwRpos, dwUpos, dwVpos, dwButtons, dwButtonNumber, dwPOV, dwReserved1, dwReserved2; };
struct JOYINFO { UINT wXpos, wYpos, wZpos, wButtons; };
#pragma pack(pop)
static_assert(sizeof(JOYCAPSW) == 728 && sizeof(JOYCAPSA) == 404 && sizeof(JOYCAPS2W) == 776 && sizeof(JOYCAPS2A) == 452 && sizeof(JOYINFOEX) == 52);

enum : UINT { JOYERR_NOERROR = 0, MMSYSERR_NODRIVER = 6, MMSYSERR_INVALPARAM = 11, JOYERR_PARMS = 165, JOYERR_NOCANDO = 166, JOYERR_UNPLUGGED = 167 };
enum : DWORD {
    JOY_RETURNX = 0x1, JOY_RETURNY = 0x2, JOY_RETURNZ = 0x4, JOY_RETURNR = 0x8, JOY_RETURNU = 0x10, JOY_RETURNV = 0x20, JOY_RETURNPOV = 0x40,
    JOY_RETURNBUTTONS = 0x80, JOY_RETURNRAWDATA = 0x100, JOY_RETURNPOVCTS = 0x200, JOY_RETURNCENTERED = 0x400, JOY_USEDEADZONE = 0x800,
    JOYCAPS_HASZ = 0x1, JOYCAPS_HASR = 0x2, JOYCAPS_HASU = 0x4, JOYCAPS_HASV = 0x8, JOYCAPS_HASPOV = 0x10, JOYCAPS_POV4DIR = 0x20, JOYCAPS_POVCTS = 0x40,
};
constexpr UINT MM_JOY1MOVE = 0x3A0, MM_JOY1ZMOVE = 0x3A2, MM_JOY1BUTTONDOWN = 0x3B5, MM_JOY1BUTTONUP = 0x3B7;
constexpr UINT MAX_JOY = 16, PERIOD_MIN = 10, PERIOD_MAX = 1000;

template <size_t N> struct ApiLit {
    char s[N];
    constexpr ApiLit(const char (&p)[N]) { for (size_t i = 0; i < N; i++) s[i] = p[i]; }
};
template <ApiLit Dll, ApiLit Name> inline void *api_slot_raw()
{
    static void *slot = nullptr;
    return tt_cached_builtin(&slot, Dll.s, Name.s);
}
template <class F, ApiLit Dll, ApiLit Name> inline F api() { return (F)api_slot_raw<Dll, Name>(); }

struct Slot {
    uint32_t id;
    bool unplugged;
    bool capturing;
    UINT threshold;
    HWND capture;
    UINT_PTR timer;
    BOOL changed;
    JOYINFO last;
    tt_joy_layout lay;
    tt_pad_layout play;
    int ax[6];
    tt_joy_axis abs[ABS_CNT];
};
Slot slots[MAX_JOY];
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t slots_gen = 0;

void axis_codes(const tt_joy_info &j, const tt_pad_layout &play, int *ax);

/* assigns ids to controllers (lock held) */
void refresh()
{
    uint64_t cur = tt_joy_hotplug_gen();
    if (cur == __atomic_load_n(&slots_gen, __ATOMIC_RELAXED)) return;
    tt_joy_list_buf list((int)(MAX_JOY * 2));
    if (list.oom) return;
    int n = list.n;
    for (Slot &s : slots) {
        if (!s.id || s.unplugged) continue;
        bool there = false;
        for (int i = 0; i < n; i++) there = there || list[i].id == s.id;
        if (!there) s.unplugged = true;
    }
    for (int i = 0; i < n; i++) {
        bool known = false;
        for (Slot &s : slots) known = known || (s.id == list[i].id && !s.unplugged);
        if (known) continue;
        for (Slot &s : slots) if (!s.id || s.unplugged) {
            s.id = list[i].id;
            s.unplugged = false;
            tt_joy_layout_of(&list[i], &s.lay);
            tt_pad_layout_of(&list[i], &s.play);
            axis_codes(list[i], s.play, s.ax);
            memcpy(s.abs, list[i].abs, sizeof s.abs);
            break;
        }
    }
    __atomic_store_n(&slots_gen, cur, __ATOMIC_RELEASE);
}

WINAPI __attribute__((noinline, cold)) void refresh_ms()
{
    tt::SysvScopedLock l(lock);
    refresh();
}

/* the evdev codes behind X Y Z R U V (-1: absent) */
void axis_codes(const tt_joy_info &j, const tt_pad_layout &play, int *ax)
{
    if (play.xbox) {
        ax[0] = play.ax[0]; ax[1] = play.ax[1]; ax[2] = play.ax[2];
        ax[3] = play.ax[5]; ax[4] = play.ax[3]; ax[5] = play.ax[4];
        return;
    }
    auto pick = [&](std::initializer_list<int> c) { for (int k : c) if (j.abs[k].present) return k; return -1; };
    ax[0] = pick({ ABS_X }); ax[1] = pick({ ABS_Y }); ax[2] = pick({ ABS_Z, ABS_THROTTLE, ABS_GAS });
    ax[3] = pick({ ABS_RZ, ABS_RUDDER, ABS_BRAKE }); ax[4] = pick({ ABS_RX }); ax[5] = pick({ ABS_RY });
}

UINT caps_w(UINT_PTR id, JOYCAPSW *c, UINT size)
{
    if (!c) return MMSYSERR_INVALPARAM;
    if (size != sizeof(JOYCAPSW) && size != sizeof(JOYCAPS2W)) return JOYERR_PARMS;
    if (!tt_mem_writable(c, size)) return MMSYSERR_INVALPARAM;
    JOYCAPS2W out = {};
    static const char16_t key[] = u"DINPUT.DLL";
    memcpy(out.c.szRegKey, key, sizeof key);
    if (id == (UINT_PTR)-1) return tt_poke_copy(c, &out, size) ? JOYERR_NOERROR : MMSYSERR_INVALPARAM;   /* only the registry key */
    if (id >= MAX_JOY) return tt_poke_copy(c, &out, size) ? MMSYSERR_NODRIVER : MMSYSERR_INVALPARAM;
    tt_joy_info j;
    {
        tt::SysvScopedLock l(lock);
        refresh();
        if (!slots[id].id || slots[id].unplugged || !tt_joy_info_of(slots[id].id, &j))
            return tt_poke_copy(c, &out, size) ? JOYERR_PARMS : MMSYSERR_INVALPARAM;
    }
    tt_joy_layout lay;
    tt_joy_layout_of(&j, &lay);
    tt_pad_layout play;
    tt_pad_layout_of(&j, &play);
    int ax[6];
    axis_codes(j, play, ax);
    out.c.wMid = j.vendor; out.c.wPid = j.product;
    WCHAR *w = tt_u2w(j.name, -1);
    if (w) {
        for (int i = 0; i < 31 && w[i]; i++) out.c.szPname[i] = w[i];
        free(w);
    }
    out.c.wXmax = out.c.wYmax = out.c.wZmax = out.c.wRmax = out.c.wUmax = out.c.wVmax = 0xFFFF;
    int nbtn = play.xbox ? play.nbuttons : lay.nbuttons;
    out.c.wNumButtons = nbtn < 32 ? nbtn : 32;
    out.c.wPeriodMin = PERIOD_MIN; out.c.wPeriodMax = PERIOD_MAX;
    if (ax[2] != -1) out.c.wCaps |= JOYCAPS_HASZ;
    if (ax[3] != -1) out.c.wCaps |= JOYCAPS_HASR;
    if (ax[4] != -1) out.c.wCaps |= JOYCAPS_HASU;
    if (ax[5] != -1) out.c.wCaps |= JOYCAPS_HASV;
    if (lay.nhats) out.c.wCaps |= JOYCAPS_HASPOV | JOYCAPS_POV4DIR | JOYCAPS_POVCTS;
    out.c.wMaxAxes = 6;
    for (int a : ax) if (a != -1) out.c.wNumAxes++;
    out.c.wMaxButtons = 32;
    return tt_poke_copy(c, &out, size) ? JOYERR_NOERROR : MMSYSERR_INVALPARAM;
}

struct PollSnap {
    uint32_t joy;
    UINT threshold;
    int ax[6];
    int ax_min[6], ax_max[6];
    int lt_code, rt_code;
    tt_joy_axis lt_axis, rt_axis;
    bool has_pov;
    int pov_hat;
    int nbtn;
    int btns[32];
};

static WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
UINT pos_ex_fill_ms(UINT id, JOYINFOEX *snap)
{
    uint64_t gen = tt_joy_hotplug_gen();
    if (__builtin_expect(__atomic_load_n(&slots_gen, __ATOMIC_ACQUIRE) < gen, 0)) refresh_ms();
    PollSnap ps;
    {
        tt::ScopedLock l(lock);
        const Slot &s = slots[id];
        if (!s.id) return JOYERR_PARMS;
        if (s.unplugged) return JOYERR_UNPLUGGED;
        ps.joy = s.id;
        ps.threshold = s.threshold;
        for (int a = 0; a < 6; a++) {
            int c = s.ax[a];
            ps.ax[a] = c;
            if (c >= 0 && c < ABS_CNT) { ps.ax_min[a] = s.abs[c].min; ps.ax_max[a] = s.abs[c].max; }
            else { ps.ax_min[a] = 0; ps.ax_max[a] = 0; }
        }
        ps.lt_code = s.play.lt_code;
        ps.rt_code = s.play.rt_code;
        if (ps.lt_code >= 0 && ps.lt_code < ABS_CNT) ps.lt_axis = s.abs[ps.lt_code];
        else ps.lt_axis = {};
        if (ps.rt_code >= 0 && ps.rt_code < ABS_CNT) ps.rt_axis = s.abs[ps.rt_code];
        else ps.rt_axis = {};
        ps.has_pov = s.lay.nhats > 0;
        ps.pov_hat = ps.has_pov ? s.lay.hats[0] : 0;
        const int *src_btns = s.play.xbox ? s.play.buttons : s.lay.buttons;
        int nb = s.play.xbox ? s.play.nbuttons : s.lay.nbuttons;
        if (nb > 32) nb = 32;
        ps.nbtn = nb;
        for (int b = 0; b < nb; b++) ps.btns[b] = src_btns[b];
    }
    int abs[ABS_CNT];
    uint8_t keys[KEY_CNT / 8 + 1];
    if (!tt_joy_state_ms(ps.joy, abs, keys)) return JOYERR_UNPLUGGED;
    DWORD fl = snap->dwFlags, *out[6] = { &snap->dwXpos, &snap->dwYpos, &snap->dwZpos, &snap->dwRpos, &snap->dwUpos, &snap->dwVpos };
    for (int a = 0; a < 6; a++) {
        if (!(fl & (JOY_RETURNX << a))) continue;
        DWORD v = 32767;
        if (ps.ax[a] == TT_PAD_COMBINED_Z) {
            auto tpart = [](const tt_joy_axis &r, int val, int scale) -> int {
                int64_t span = (int64_t)r.max - r.min;
                if (span <= 0) return 0;
                int64_t c = (int64_t)(val < r.min ? r.min : val > r.max ? r.max : val) - r.min;
                return (int)((c * scale + span / 2) / span);
            };
            int lt = tpart(ps.lt_axis, abs[ps.lt_code], 32768);
            int rt = tpart(ps.rt_axis, abs[ps.rt_code], 32767);
            int cz = 32767 + lt - rt;
            v = (DWORD)(cz < 0 ? 0 : cz > 65535 ? 65535 : cz);
        } else if (ps.ax[a] >= 0) {
            long long raw = (long long)abs[ps.ax[a]] - (long long)ps.ax_min[a];
            long long span = (long long)ps.ax_max[a] - (long long)ps.ax_min[a];
            if (fl & JOY_RETURNRAWDATA) v = (DWORD)(raw < 0 ? 0 : raw);
            else if (span > 0) {
                long long s = raw * 65535 / span;
                v = (DWORD)(s < 0 ? 0 : s > 65535 ? 65535 : s);
                long long dz = ps.threshold ? ps.threshold : 3276;   /* JOY_USEDEADZONE: the neutral band of X and Y */
                if ((fl & JOY_USEDEADZONE) && a < 2 && (long long)v - 32767 < dz && 32767 - (long long)v < dz) v = 32767;
            }
        }
        *out[a] = v;
    }
    if (fl & JOY_RETURNPOV) {
        int x = 0, y = 0;
        if (ps.has_pov) {
            if (ps.pov_hat < 0) {
                x = tt_joy_bit(keys, BTN_DPAD_LEFT) ? -1 : tt_joy_bit(keys, BTN_DPAD_RIGHT) ? 1 : 0;
                y = tt_joy_bit(keys, BTN_DPAD_UP) ? -1 : tt_joy_bit(keys, BTN_DPAD_DOWN) ? 1 : 0;
            } else {
                int vx = abs[ABS_HAT0X + 2 * ps.pov_hat], vy = abs[ABS_HAT0Y + 2 * ps.pov_hat];
                x = vx < 0 ? -1 : vx > 0;
                y = vy < 0 ? -1 : vy > 0;
            }
        }
        static const DWORD cts[3][3] = { { 31500, 0, 4500 }, { 27000, 0xFFFF, 9000 }, { 22500, 18000, 13500 } };
        static const DWORD dir4[3][3] = { { 27000, 0, 0 }, { 27000, 0xFFFF, 9000 }, { 18000, 18000, 9000 } };   /* diagonals: the preceding direction clockwise */
        snap->dwPOV = (fl & JOY_RETURNPOVCTS) ? cts[y + 1][x + 1] : dir4[y + 1][x + 1];
    }
    if (fl & JOY_RETURNBUTTONS) {
        snap->dwButtons = snap->dwButtonNumber = 0;
        for (int b = 0; b < ps.nbtn; b++)
            if (tt_joy_bit(keys, ps.btns[b])) { snap->dwButtons |= 1u << b; snap->dwButtonNumber++; }
    }
    return JOYERR_NOERROR;
}

static WINAPI TT_NOSP UINT pos_ex(UINT id, JOYINFOEX *info)
{
    JOYINFOEX snap;
    if (!info || id >= MAX_JOY || !tt_mem_writable(info, sizeof(JOYINFOEX)) ||
        !tt_peek_copy(&snap, info, sizeof snap) || snap.dwSize < sizeof(JOYINFOEX))
        return JOYERR_PARMS;
    UINT r = pos_ex_fill_ms(id, &snap);
    if (r) return r;
    return tt_poke_copy(info, &snap, sizeof snap) ? JOYERR_NOERROR : JOYERR_PARMS;
}

static WINAPI TT_NOSP UINT pos(UINT id, JOYINFO *info)
{
    if (!info || !tt_mem_writable(info, sizeof(JOYINFO))) return MMSYSERR_INVALPARAM;
    if (id >= MAX_JOY) return JOYERR_PARMS;
    JOYINFOEX ex;
    ex.dwSize = sizeof ex;
    ex.dwFlags = JOY_RETURNX | JOY_RETURNY | JOY_RETURNZ | JOY_RETURNBUTTONS;
    UINT r = pos_ex_fill_ms(id, &ex);
    if (r) return r;
    JOYINFO out = { ex.dwXpos, ex.dwYpos, ex.dwZpos, ex.dwButtons & 0xF };
    return tt_poke_copy(info, &out, sizeof out) ? JOYERR_NOERROR : MMSYSERR_INVALPARAM;
}

bool near(UINT a, UINT b, UINT t) { return (a > b ? a - b : b - a) <= t; }

/* the capture timer: MM_JOYnMOVE / ZMOVE / BUTTONDOWN / BUTTONUP to the window (its thread) */
void WINAPI capture_timer(HWND hwnd, UINT, UINT_PTR timer, DWORD)
{
    auto send = api<LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), "user32", "SendMessageW">();
    for (UINT id = 0; id < 2; id++) {
        JOYINFO now, before;
        BOOL changed;
        UINT t;
        {
            tt::SysvScopedLock l(lock);
            Slot &s = slots[id];
            if (s.capture != hwnd || s.timer != timer) continue;
            before = s.last; changed = s.changed; t = s.threshold;
        }
        if (pos(id, &now)) continue;
        LPARAM xy = (LPARAM)(DWORD)((now.wXpos & 0xFFFF) | (now.wYpos & 0xFFFF) << 16);
        if (!changed || !near(now.wXpos, before.wXpos, t) || !near(now.wYpos, before.wYpos, t)) send(hwnd, MM_JOY1MOVE + id, now.wButtons, xy);
        else now.wXpos = before.wXpos, now.wYpos = before.wYpos;
        if (!changed || !near(now.wZpos, before.wZpos, t)) send(hwnd, MM_JOY1ZMOVE + id, now.wButtons, (LPARAM)(now.wZpos & 0xFFFF));
        else now.wZpos = before.wZpos;
        UINT diff = (now.wButtons ^ before.wButtons) & 0xF;
        if (diff & now.wButtons) send(hwnd, MM_JOY1BUTTONDOWN + id, (WPARAM)((diff & now.wButtons) << 8 | now.wButtons), xy);
        if (diff & before.wButtons) send(hwnd, MM_JOY1BUTTONUP + id, (WPARAM)((diff & before.wButtons) << 8 | now.wButtons), xy);
        tt::SysvScopedLock l(lock);
        if (slots[id].capture == hwnd) slots[id].last = now;
    }
}

} // namespace

uint32_t tt_joy_winmm_id(unsigned id)
{
    if (id >= MAX_JOY) return 0;
    tt::SysvScopedLock l(lock);
    refresh();
    return slots[id].unplugged ? 0 : slots[id].id;
}
int tt_joy_winmm_index(uint32_t joy_id)
{
    tt::SysvScopedLock l(lock);
    refresh();
    for (unsigned i = 0; i < MAX_JOY; i++) if (slots[i].id == joy_id) return (int)i;
    return -1;
}

static WINAPI UINT tt_joyGetNumDevs(void) { return MAX_JOY; }
static WINAPI UINT tt_joyGetDevCapsW(UINT_PTR id, JOYCAPSW *c, UINT size) { return caps_w(id, c, size); }
static WINAPI UINT tt_joyGetDevCapsA(UINT_PTR id, JOYCAPSA *c, UINT size)
{
    if (!c) return MMSYSERR_INVALPARAM;
    if (size != sizeof(JOYCAPSA) && size != sizeof(JOYCAPS2A)) return JOYERR_PARMS;
    if (!tt_mem_writable(c, size)) return MMSYSERR_INVALPARAM;
    JOYCAPS2W w;
    UINT r = caps_w(id, &w.c, size == sizeof(JOYCAPSA) ? sizeof(JOYCAPSW) : sizeof(JOYCAPS2W));
    if (r) return r;
    JOYCAPS2A out = {};
    auto narrow = [](const WCHAR *src, char *dst, int n) {
        api<int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *), "kernel32", "WideCharToMultiByte">()(0, 0, src, -1, dst, n, nullptr, nullptr);
        dst[n - 1] = 0;
    };
    out.c.wMid = w.c.wMid; out.c.wPid = w.c.wPid;
    narrow(w.c.szPname, out.c.szPname, 32);
    memcpy(&out.c.wXmin, &w.c.wXmin, sizeof(UINT) * 19);
    narrow(w.c.szRegKey, out.c.szRegKey, 32);
    narrow(w.c.szOEMVxD, out.c.szOEMVxD, 260);
    if (size == sizeof(JOYCAPS2A)) { out.ManufacturerGuid = w.ManufacturerGuid; out.ProductGuid = w.ProductGuid; out.NameGuid = w.NameGuid; }
    return tt_poke_copy(c, &out, size) ? JOYERR_NOERROR : MMSYSERR_INVALPARAM;
}
static WINAPI TT_NOSP UINT tt_joyGetPosEx(UINT id, JOYINFOEX *info) { return pos_ex(id, info); }
static WINAPI TT_NOSP UINT tt_joyGetPos(UINT id, JOYINFO *info) { return pos(id, info); }
static WINAPI UINT tt_joyGetThreshold(UINT id, UINT *t)
{
    if (!t || !tt_mem_writable(t, sizeof *t)) return MMSYSERR_INVALPARAM;
    if (id >= MAX_JOY) return MMSYSERR_INVALPARAM;
    UINT out = 0;
    {
        tt::SysvScopedLock l(lock);
        refresh();
        if (slots[id].unplugged) return MMSYSERR_INVALPARAM;
        out = slots[id].threshold;
    }
    return tt_poke_copy(t, &out, sizeof out) ? JOYERR_NOERROR : MMSYSERR_INVALPARAM;
}
static WINAPI UINT tt_joySetThreshold(UINT id, UINT t)
{
    if (id >= MAX_JOY || t > 0xFFFF) return MMSYSERR_INVALPARAM;
    tt::SysvScopedLock l(lock);
    refresh();
    if (slots[id].unplugged) return MMSYSERR_INVALPARAM;
    slots[id].threshold = t;
    return JOYERR_NOERROR;
}
static WINAPI UINT tt_joySetCapture(HWND hwnd, UINT id, UINT period, BOOL changed)
{
    if (id >= 2 || !hwnd) return JOYERR_PARMS;   /* the messages exist for joysticks 1 and 2 */
    if (period < PERIOD_MIN) period = PERIOD_MIN;
    if (period > PERIOD_MAX) period = PERIOD_MAX;
    auto is_window = api<BOOL (WINAPI *)(HWND), "user32", "IsWindow">();
    if (!is_window(hwnd)) return JOYERR_PARMS;
    HWND before;
    { tt::SysvScopedLock l(lock); before = slots[id].capture; }
    bool gone = before && !is_window(before);   /* "or destroy the window to release the joystick automatically" (learn.microsoft.com, joySetCapture) */
    tt::UnwindUndo cap_undo(nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock l(lock);
        static_cast<Slot *>(p)->capturing = false;
    }, /*at_end=*/true);
    {
        tt::SysvScopedLock l(lock);
        if (gone && slots[id].capture == before) slots[id].capture = nullptr;
        if (slots[id].capture || slots[id].capturing) return JOYERR_NOCANDO;
        slots[id].capturing = true;
        cap_undo.held(&slots[id]);
    }
    JOYINFO first;
    if (pos(id, &first)) {
        tt::SysvScopedLock l(lock);
        slots[id].capturing = false;
        cap_undo.end();
        return JOYERR_UNPLUGGED;
    }
    UINT_PTR t = api<UINT_PTR (WINAPI *)(HWND, UINT_PTR, UINT, void (WINAPI *)(HWND, UINT, UINT_PTR, DWORD)), "user32", "SetTimer">()(
        hwnd, 0x7A4A0 + id, period, capture_timer);
    if (!t) {
        tt::SysvScopedLock l(lock);
        slots[id].capturing = false;
        cap_undo.end();
        return JOYERR_NOCANDO;
    }
    {
        tt::SysvScopedLock l(lock);
        slots[id].capturing = false;
        cap_undo.end();
        if (!slots[id].capture) {
            slots[id].capture = hwnd; slots[id].timer = t; slots[id].changed = changed; slots[id].last = first;
            return JOYERR_NOERROR;
        }
    }
    api<BOOL (WINAPI *)(HWND, UINT_PTR), "user32", "KillTimer">()(hwnd, t);
    return JOYERR_NOCANDO;
}
static WINAPI UINT tt_joyReleaseCapture(UINT id)
{
    if (id >= MAX_JOY) return JOYERR_PARMS;
    HWND h; UINT_PTR t;
    {
        tt::ScopedLock l(lock);
        refresh();
        if (slots[id].unplugged && !slots[id].capture) return MMSYSERR_INVALPARAM;
        h = slots[id].capture; t = slots[id].timer;
        slots[id].capture = nullptr; slots[id].timer = 0;
    }
    if (h) api<BOOL (WINAPI *)(HWND, UINT_PTR), "user32", "KillTimer">()(h, t);
    return JOYERR_NOERROR;
}
static WINAPI UINT tt_joyConfigChanged(DWORD flags) { return flags ? JOYERR_PARMS : JOYERR_NOERROR; }

TT_EXPORTS("winmm", winmm_joy, TT_X(joyGetNumDevs), TT_X(joyGetDevCapsW), TT_X(joyGetDevCapsA), TT_X(joyGetPosEx), TT_X(joyGetPos),
    TT_X(joyGetThreshold), TT_X(joySetThreshold), TT_X(joySetCapture), TT_X(joyReleaseCapture), TT_X(joyConfigChanged))
