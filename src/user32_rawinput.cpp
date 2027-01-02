/* user32_rawinput.cpp: raw input, thread exit, test hooks, TrackMouseEvent, SendInput (split from user32.cpp) */
#include "user32_internal.h"
#include "util/guest_copy.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "util/steam_input_filter.h"
#include "util/tls_pointer.h"
#include "util/try_alloc.h"
#include "user32_rawpads.h"
#include <memory>

namespace tt_user32 { extern uint32_t raw_seq[RAW_RING]; }

extern "C" {
void tt_shm_ensure_init(void);
void tt_shm_watch_set(int kind, bool on);
bool tt_shm_watch_has_other(int kind);
unsigned tt_evdev_to_dik(uint32_t evdev, uint8_t scan, bool ext);
void tt_emit_raw_key(uint8_t scan, bool ext, uint8_t vk, bool down, HWND w);
bool tt_xproc_ll_key_eaten(uint8_t vk, DWORD scan, bool ext, bool down, bool sys, bool alt, bool injected, uint64_t extra);
bool tt_xproc_ll_mouse_eaten(UINT msg, LONG x, LONG y, DWORD mouse_data, bool injected, uint64_t extra);
bool tt_xproc_send_input_key(pid_t pid, HWND hwnd, WORD vk, WORD scan, DWORD flags, DWORD time_ms, uint64_t extra);
bool tt_xproc_send_input_mouse(pid_t pid, HWND hwnd, LONG dx, LONG dy, DWORD data, DWORD flags, DWORD time_ms, uint64_t extra, LONG tx, LONG ty, bool require_hit);
bool tt_xproc_send_input_mouse_any(pid_t skip_pid, LONG dx, LONG dy, DWORD data, DWORD flags, DWORD time_ms, uint64_t extra, LONG tx, LONG ty);
}
static void sync_raw_watch(const raw_route &mouse, const raw_route &kbd)
{
    tt_shm_watch_set(0, mouse.on);
    tt_shm_watch_set(1, kbd.on);
}
/* raw input */
typedef struct { USHORT usUsagePage, usUsage; DWORD dwFlags; HWND hwndTarget; } RAWINPUTDEVICE;
/* the process's registrations, sorted by usage page and usage as GetRegisteredRawInputDevices reports them;
 * app_raw_regs tracks non-DInput registrations so DInput Acquire/Unacquire never starves app WM_INPUT delivery */
static std::vector<RAWINPUTDEVICE> raw_regs, app_raw_regs;
static uint32_t raw_targeted_live = 0;   /* atomic flag: any raw_regs/app_raw_regs entry has non-null hwndTarget */
static void raw_sync_targeted_locked(void)
{
    uint32_t live = 0;
    for (const RAWINPUTDEVICE &r : raw_regs) if (r.hwndTarget) { live = 1; break; }
    if (!live) for (const RAWINPUTDEVICE &r : app_raw_regs) if (r.hwndTarget) { live = 1; break; }
    __atomic_store_n(&raw_targeted_live, live, __ATOMIC_RELEASE);
}
/* the route of the generic desktop usage u (2 mouse, 6 keyboard): its own registration, else a
 * RIDEV_PAGEONLY registration of the page unless the usage has RIDEV_EXCLUDE (under raw_lock) */
static raw_route raw_route_of(const std::vector<RAWINPUTDEVICE> &regs, USHORT u)
{
    raw_route r = {};
    const RAWINPUTDEVICE *page = nullptr;
    for (const RAWINPUTDEVICE &d : regs) {
        if (d.usUsagePage != 1) continue;
        if (d.usUsage == u) {
            if ((d.dwFlags & 0x30) == RIDEV_EXCLUDE) return r;
            r.on = true; r.flags = d.dwFlags; r.target = d.hwndTarget;
            return r;
        }
        if (d.usUsage == 0 && (d.dwFlags & 0x30) == RIDEV_PAGEONLY) page = &d;
    }
    if (page) { r.on = true; r.flags = page->dwFlags & ~(DWORD)0x30; r.target = page->hwndTarget; }
    return r;
}
static bool raw_apply_entry(std::vector<RAWINPUTDEVICE> &regs, const RAWINPUTDEVICE &e)
{
    size_t pos = 0;
    while (pos < regs.size() && (regs[pos].usUsagePage < e.usUsagePage ||
           (regs[pos].usUsagePage == e.usUsagePage && regs[pos].usUsage < e.usUsage))) pos++;
    bool same = pos < regs.size() && regs[pos].usUsagePage == e.usUsagePage && regs[pos].usUsage == e.usUsage;
    if (e.dwFlags & RIDEV_REMOVE) { if (same) regs.erase(regs.begin() + (ptrdiff_t)pos); return true; }
    if (same) { regs[pos] = e; return true; }
    if (!tt::try_vec_grow(regs, regs.size() + 1)) return false;
    regs.insert(regs.begin() + (ptrdiff_t)pos, e);
    return true;
}
static raw_route raw_effective_route(USHORT u)
{
    raw_route cur = raw_route_of(raw_regs, u), app = raw_route_of(app_raw_regs, u);
    if (!app.on) return cur;
    if (cur.on && (cur.flags & 0x30) == RIDEV_NOLEGACY) app.flags = (app.flags & ~(DWORD)0x30) | RIDEV_NOLEGACY;
    return app;
}
/* the routes of the controllers' usages (raw_lock held); true: one changed */
static bool raw_pad_routes_locked(void)
{
    bool changed = false;
    for (int i = 0; i < 3; i++)
        if (uint64_t w = raw_route_word(raw_route_of(raw_regs, raw_pad_usages[i])); w != raw_pad_rt[i]) {
            __atomic_store_n(&raw_pad_rt[i], w, __ATOMIC_RELEASE);
            changed = true;
        }
    return changed;
}
/* RIDEV_DEVNOTIFY with a target: WM_INPUT_DEVICE_CHANGE (GIDC_ARRIVAL) for every device of the usage that is there already, posted to
 * the target. Controllers that come and go later: user32_rawpads.cpp; the mouse and the keyboard are one device each that never does */
/* Bits 0..4 of page_mask: whether RIDEV_PAGEONLY covers mouse(2), kbd(6), joy(4), pad(5), multiaxis(8). */
static void raw_notify_present(const RAWINPUTDEVICE &d, uint8_t page_mask)
{
    tt_window *w = tt_window_get(d.hwndTarget);
    if (!w || d.usUsagePage != 1) return;
    if (d.usUsage == 0 && (d.dwFlags & 0x30) == RIDEV_PAGEONLY) {
        if (page_mask & 1u) queue_post(w->thread, w->hwnd, 0x00FE /* WM_INPUT_DEVICE_CHANGE */, 1 /* GIDC_ARRIVAL */, (LPARAM)1);
        if (page_mask & 2u) queue_post(w->thread, w->hwnd, 0x00FE, 1, (LPARAM)2);
        if (page_mask & 0x1Cu)
            for (const raw_pad_ref &p : raw_pads_known()) {
                uint8_t bit = p->usage == 4 ? 4u : p->usage == 5 ? 8u : p->usage == 8 ? 16u : 0u;
                if (page_mask & bit) queue_post(w->thread, w->hwnd, 0x00FE, 1, (LPARAM)(RAW_JOY_BASE + p->id));
            }
    } else if (d.usUsage == 2) queue_post(w->thread, w->hwnd, 0x00FE /* WM_INPUT_DEVICE_CHANGE */, 1 /* GIDC_ARRIVAL */, (LPARAM)1);
    else if (d.usUsage == 6) queue_post(w->thread, w->hwnd, 0x00FE, 1, (LPARAM)2);
    else if (raw_is_pad_usage(d.usUsage))
        for (const raw_pad_ref &p : raw_pads_known())
            if (p->usage == d.usUsage) queue_post(w->thread, w->hwnd, 0x00FE, 1, (LPARAM)(RAW_JOY_BASE + p->id));
}
/* RegisterRawInputDevices: every entry is checked before any is applied, a usage registered again
 * replaces its entry, RIDEV_REMOVE drops it. The checks are the documented RAWINPUTDEVICE rules (Wine
 * checks only the first two, the rest is from the docs, not verified on Windows): RIDEV_INPUTSINK and
 * RIDEV_EXINPUTSINK need a target, RIDEV_REMOVE and RIDEV_EXCLUDE must not have one, usage page 0,
 * RIDEV_PAGEONLY with a usage, RIDEV_NOLEGACY on anything but the mouse or the keyboard are
 * ERROR_INVALID_PARAMETER; unknown flags, RIDEV_CAPTUREMOUSE (mouse) or RIDEV_APPKEYS without
 * RIDEV_NOLEGACY are ERROR_INVALID_FLAGS (bug: no checks, nothing kept per usage, the last target for
 * every device, no RIDEV_NOLEGACY / RIDEV_DEVNOTIFY / RIDEV_PAGEONLY / RIDEV_EXCLUDE; (1, 0, NOLEGACY)
 * was taken and then silently did nothing). The entries are copied before raw_lock is taken: a
 * caller's buffer that faults must not leave the lock held (all raw input would stop). */
static DWORD raw_check(const RAWINPUTDEVICE &d)
{
    DWORD f = d.dwFlags, mode = f & 0x30;
    bool mouse = d.usUsagePage == 1 && d.usUsage == 2, kbd = d.usUsagePage == 1 && d.usUsage == 6;
    if (f & ~(DWORD)0x3731) return 1004 /* ERROR_INVALID_FLAGS */;
    if (f & RIDEV_REMOVE) return d.hwndTarget || !d.usUsagePage ? ERROR_INVALID_PARAMETER : 0;
    if ((f & (RIDEV_INPUTSINK | RIDEV_EXINPUTSINK)) && !d.hwndTarget) return ERROR_INVALID_PARAMETER;
    if (!d.usUsagePage) return ERROR_INVALID_PARAMETER;
    if (mode == RIDEV_PAGEONLY && d.usUsage) return ERROR_INVALID_PARAMETER;
    if (mode == RIDEV_EXCLUDE && d.hwndTarget) return ERROR_INVALID_PARAMETER;
    if (mode == RIDEV_NOLEGACY && !mouse && !kbd) return ERROR_INVALID_PARAMETER;
    if ((f & RIDEV_CAPTUREMOUSE) && mouse && mode != RIDEV_NOLEGACY) return 1004;   /* 0x200 is RIDEV_NOHOTKEYS for a keyboard */
    if ((f & RIDEV_APPKEYS) && !(kbd && mode == RIDEV_NOLEGACY)) return 1004;
    return 0;
}
static WINAPI BOOL tt_RegisterRawInputDevices(const RAWINPUTDEVICE *d, UINT n, UINT sz)
{
    if (sz != sizeof(RAWINPUTDEVICE)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!n || !d) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    NTSTATUS probe_st = 0;
    size_t in_bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof *d, &in_bytes) || !tt_probe_read_range(d, in_bytes, &probe_st)) {
        tt_set_last_error(ERROR_NOACCESS_);
        return FALSE;
    }
    if (!tt::try_alloc_probe(in_bytes)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::vector<RAWINPUTDEVICE> in(n);
    if (!tt_peek_copy(in.data(), d, in_bytes)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    size_t n_notify = 0, n_add = 0;
    for (const RAWINPUTDEVICE &e : in) {
        if (DWORD err = raw_check(e)) { tt_set_last_error(err); return FALSE; }
        if (!(e.dwFlags & RIDEV_REMOVE)) {
            n_add++;
            if ((e.dwFlags & RIDEV_DEVNOTIFY) && e.hwndTarget) n_notify++;
        }
    }
    desktop_init_for_rawinput();
    std::vector<RAWINPUTDEVICE> notify;
    if (n_notify) {
        size_t nbytes = 0;
        if (!tt::checked_mul(n_notify, sizeof(RAWINPUTDEVICE), &nbytes) || !tt::try_alloc_probe(nbytes)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        notify.reserve(n_notify);
    }
    bool pads = false, pads_changed;
    bool drop_coalesced_mm = false;
    HWND mm_target = nullptr;
    for (const RAWINPUTDEVICE &e : in)
        pads |= e.usUsagePage == 1 && !(e.dwFlags & RIDEV_REMOVE) && (e.usUsage == 0 || raw_is_pad_usage(e.usUsage));
    if (pads) raw_pads_look();
    tt_shm_ensure_init();
    pthread_mutex_lock(&raw_lock);
    auto reserve_regs = [&](std::vector<RAWINPUTDEVICE> &regs) -> bool {
        size_t want = 0;
        if (!tt::checked_add(regs.size(), n_add, &want)) return false;
        const size_t cap = regs.capacity();
        if (want <= cap) return true;
        const size_t max_sz = regs.max_size();
        if (want > max_sz) return false;
        size_t grow = (cap && cap <= max_sz / 2 && cap * 2 > want) ? cap * 2 : want;
        auto probe = [](size_t count) -> bool {
            size_t rbytes = 0;
            return tt::checked_mul(count, sizeof(RAWINPUTDEVICE), &rbytes) && tt::try_alloc_probe(rbytes);
        };
        if (!probe(grow)) {
            if (grow == want || !probe(want)) return false;
            grow = want;
        }
        regs.reserve(grow);
        return true;
    };
    if (n_add && (!reserve_regs(raw_regs) || !reserve_regs(app_raw_regs))) {
        pthread_mutex_unlock(&raw_lock);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    bool was_mouse_nolegacy = raw_nolegacy(raw_mouse_rt);
    for (const RAWINPUTDEVICE &e : in) {
        if (!(e.dwFlags & RIDEV_REMOVE) && (e.dwFlags & RIDEV_DEVNOTIFY) && e.hwndTarget) notify.push_back(e);
        raw_apply_entry(raw_regs, e);
        raw_apply_entry(app_raw_regs, e);
    }
    raw_route mouse = raw_effective_route(2), kbd = raw_effective_route(6);
    __atomic_store_n(&raw_mouse_rt, raw_route_word(mouse), __ATOMIC_RELEASE);
    __atomic_store_n(&raw_kbd_rt, raw_route_word(kbd), __ATOMIC_RELEASE);
    sync_raw_watch(mouse, kbd);
    pads_changed = raw_pad_routes_locked();
    raw_sync_targeted_locked();
    drop_coalesced_mm = !was_mouse_nolegacy && mouse.on && (mouse.flags & 0x30) == RIDEV_NOLEGACY;
    mm_target = mouse.target;
    uint8_t page_mask = 0x1Fu;
    bool has_page = false;
    for (const RAWINPUTDEVICE &x : app_raw_regs) {
        if (x.usUsagePage != 1) continue;
        if (x.usUsage == 0 && (x.dwFlags & 0x30) == RIDEV_PAGEONLY) has_page = true;
        else if (x.usUsage == 2) page_mask &= ~(uint8_t)1u;
        else if (x.usUsage == 6) page_mask &= ~(uint8_t)2u;
        else if (x.usUsage == 4) page_mask &= ~(uint8_t)4u;
        else if (x.usUsage == 5) page_mask &= ~(uint8_t)8u;
        else if (x.usUsage == 8) page_mask &= ~(uint8_t)16u;
    }
    if (!has_page) page_mask = 0;
    pthread_mutex_unlock(&raw_lock);
    if (drop_coalesced_mm) {
        /* Win11: enabling RIDEV_NOLEGACY for mouse discards pending coalescible WM_MOUSEMOVE. */
        tt_window *tw = mm_target ? tt_window_get(mm_target) : nullptr;
        tt_thread *th = (tw && tw->thread) ? tw->thread : tt_current();
        if (th && __atomic_load_n(&th->msgq, __ATOMIC_ACQUIRE)) {
            queue_ref ref(th);
            struct tt_msgq *q = ref.q;
            if (q && q != &dead_queue) {
                msgq_lock(q);
                int idx = q->coalesce_mm_idx;
                if (idx >= 0 && !q->coalesce_mm_peeked && q->head != q->tail && q->e[idx].msg.message == WM_MOUSEMOVE) {
                    msgq_drop_if(q, [&](int r) { return r == idx; });
                    if (!msgq_n(q, QS_MOUSEMOVE_)) __atomic_and_fetch(&q->changed, ~(uint32_t)QS_MOUSEMOVE_, __ATOMIC_ACQ_REL);
                }
                msgq_unlock(q);
            }
        }
    }
    for (const RAWINPUTDEVICE &r : notify) raw_notify_present(r, page_mask);
    if (pads_changed) raw_pads_changed();
    TT_TRACE("raw input: mouse=%d (%#x) keyboard=%d (%#x)\n", mouse.on, (unsigned)mouse.flags, kbd.on, (unsigned)kbd.flags);
    return TRUE;
}
/* DirectInput8 internal RawInput registration: updates raw_regs for GetRegisteredRawInputDevices parity
 * without overwriting app_raw_regs so an app's own WM_INPUT target keeps receiving keyboard/mouse events. */
extern "C" void tt_user_dinput_raw_input(USHORT usage, DWORD flags, HWND target)
{
    RAWINPUTDEVICE e = { 1, usage, flags, target };
    if (raw_check(e)) return;
    tt_shm_ensure_init();
    pthread_mutex_lock(&raw_lock);
    raw_apply_entry(raw_regs, e);
    if (flags & RIDEV_REMOVE) {
        for (const RAWINPUTDEVICE &a : app_raw_regs) {
            if (a.usUsagePage == 1 && a.usUsage == usage) {
                raw_apply_entry(raw_regs, a);
                break;
            }
        }
    }
    raw_route mouse = raw_effective_route(2), kbd = raw_effective_route(6);
    __atomic_store_n(&raw_mouse_rt, raw_route_word(mouse), __ATOMIC_RELEASE);
    __atomic_store_n(&raw_kbd_rt, raw_route_word(kbd), __ATOMIC_RELEASE);
    sync_raw_watch(mouse, kbd);
    raw_sync_targeted_locked();
    pthread_mutex_unlock(&raw_lock);
}
void tt_user32::rawinput_window_destroyed(HWND h)
{
    if (!h || !__atomic_load_n(&raw_targeted_live, __ATOMIC_ACQUIRE)) return;
    tt_shm_ensure_init();
    pthread_mutex_lock(&raw_lock);
    bool erased = false, pads_changed = false;
    size_t rw = 0;
    for (size_t i = 0; i < raw_regs.size(); i++) {
        if (raw_regs[i].hwndTarget == h) continue;
        if (rw != i) raw_regs[rw] = raw_regs[i];
        rw++;
    }
    if (rw != raw_regs.size()) { raw_regs.resize(rw); erased = true; }
    size_t aw = 0;
    for (size_t i = 0; i < app_raw_regs.size(); i++) {
        if (app_raw_regs[i].hwndTarget == h) continue;
        if (aw != i) app_raw_regs[aw] = app_raw_regs[i];
        aw++;
    }
    if (aw != app_raw_regs.size()) { app_raw_regs.resize(aw); erased = true; }
    if (erased) {
        for (const RAWINPUTDEVICE &a : app_raw_regs) {
            bool present = false;
            for (const RAWINPUTDEVICE &r : raw_regs)
                if (r.usUsagePage == a.usUsagePage && r.usUsage == a.usUsage) { present = true; break; }
            if (!present) raw_apply_entry(raw_regs, a);
        }
        raw_route mouse = raw_effective_route(2), kbd = raw_effective_route(6);
        __atomic_store_n(&raw_mouse_rt, raw_route_word(mouse), __ATOMIC_RELEASE);
        __atomic_store_n(&raw_kbd_rt, raw_route_word(kbd), __ATOMIC_RELEASE);
        sync_raw_watch(mouse, kbd);
        pads_changed = raw_pad_routes_locked();
        raw_sync_targeted_locked();
    }
    pthread_mutex_unlock(&raw_lock);
    if (pads_changed) raw_pads_changed();
}
static WINAPI UINT tt_GetRegisteredRawInputDevices(RAWINPUTDEVICE *d, UINT *n, UINT sz)
{
    if (sz != sizeof(RAWINPUTDEVICE)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    NTSTATUS pst = 0;
    UINT cap = 0;
    if (!n || !tt_peek_copy(&cap, n, sizeof cap) || !tt_probe_write_range(n, sizeof *n, &pst)) {
        tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1;
    }
    if (d && !cap && !TT_64) d = NULL;   /* the WoW64 thunk passes no buffer for a count of 0 */
    if (d && !cap) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    std::vector<RAWINPUTDEVICE> regs;
    UINT count = 0;
    bool oom = false;
    pthread_mutex_lock(&raw_lock);
    count = (UINT)raw_regs.size();
    if (d && cap >= count && count) {
        if (!tt::try_vec_grow(regs, count)) oom = true;
        else regs.assign(raw_regs.begin(), raw_regs.end());
    }
    pthread_mutex_unlock(&raw_lock);
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (UINT)-1; }
    if (!d || cap < count) {
        if (!tt_poke_copy(n, &count, sizeof count)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
    }
    if (d && cap >= count) {
        if (count) {
            if (!tt_poke_copy(d, regs.data(), (size_t)count * sizeof *d)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        } else if (!TT_64 && cap) {   /* WoW64 thunk writes back to the 32-bit buffer even for 0 devices */
            if (!tt_poke_zero(d, sizeof *d)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        }
    }
    if (!d) return 0;
    if (cap < count) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (UINT)-1; }
    return count;
}
#define TT_NOSP __attribute__((no_stack_protector))
static UINT raw_data_size(const RAWINPUT &ri)   /* RAWMOUSE, RAWKEYBOARD, RAWHID with its reports */
{
    if (__builtin_expect(ri.dwType == 0, 1)) return 24u;
    if (ri.dwType == 1) return 16u;
    raw_hid_head h = raw_hid_head_of(ri);
    return (UINT)sizeof h + h.dwSizeHid * h.dwCount;
}
/* bRawData of the controller's entry h, n bytes, to o (1: ok, 0: missing/oom, -1: fault) */
static WINAPI __attribute__((noinline)) int ms_raw_hid_bytes(HANDLE h, uint8_t *o, UINT n)
{
    uint8_t sbo[256];                        /* (a fault in the program's buffer must not happen under the lock) */
    uint8_t *b = n <= sizeof sbo ? sbo : (uint8_t *)malloc(n);
    if (!b) return 0;
    bool ok = false;
    {
        tt::SysvScopedLock l(raw_lock);
        int i = raw_index_locked((uintptr_t)h);
        if (i >= 0 && raw_hid[i]) {
            if (n) memcpy(b, raw_hid[i], n);
            ok = true;
        }
    }
    int res = ok ? 1 : 0;
    if (ok && n && !tt_poke_copy(o, b, n)) res = -1;
    if (b != sbo) free(b);
    return res;
}
static WINAPI __attribute__((noinline, cold)) bool ms_raw_get_slow(HANDLE h, RAWINPUT *out) { return raw_get(h, out); }
static inline __attribute__((always_inline)) bool raw_get_fast(HANDLE h, RAWINPUT *out)
{
    uintptr_t hv = (uintptr_t)h;
    if (__builtin_expect((hv & ~(uintptr_t)0xFFFFFF) != 0x52000000u || !(hv & 0xFFFFFF), 0)) return false;
    uint32_t seq = (uint32_t)(hv & 0xFFFFFF), i = seq % RAW_RING;
    uint32_t s1 = __atomic_load_n(&raw_seq[i], __ATOMIC_ACQUIRE);
    if (__builtin_expect((s1 & 1u) == 0, 1)) {
        if (__builtin_expect(__atomic_load_n(&raw_tag[i], __ATOMIC_ACQUIRE) != seq, 0)) {
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&raw_seq[i], __ATOMIC_RELAXED) == s1, 1)) return false;
        } else {
            *out = raw_ring[i];
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&raw_seq[i], __ATOMIC_RELAXED) == s1, 1)) return true;
        }
    }
    return ms_raw_get_slow(h, out);
}
static WINAPI TT_NOSP UINT tt_GetRawInputData(HANDLE h, UINT cmd, void *data, UINT *size, UINT hdr)
{
    /* sizes of this architecture's RAWINPUTHEADER (16/24 bytes) and RAWMOUSE/RAWKEYBOARD; a wrong
     * cbSizeHeader is ERROR_INVALID_PARAMETER (checked before handle lookup, matching Windows;
     * unknown command checked after handle lookup) */
    const UINT hsize = (UINT)offsetof(RAWINPUT, d);
    /* Win11 WoW64 accepts both sizeof(RAWINPUTHEADER32) (16) and sizeof(RAWINPUTHEADER64) (24). */
    if (__builtin_expect(hdr != hsize && (TT_64 || hdr != 24u), 0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return (UINT)-1;
    }
    RAWINPUT ri;
    if (__builtin_expect(!raw_get_fast(h, &ri), 0)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return (UINT)-1;
    }
    if (__builtin_expect(cmd != 0x10000005 /* RID_HEADER */ && cmd != 0x10000003 /* RID_INPUT */, 0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return (UINT)-1;
    }
    /* bad size / data pointers are ERROR_NOACCESS, like win32k's probe and GetRawInputBuffer below (zero-syscall) */
    NTSTATUS pst;
    UINT cap = 0;
    if (__builtin_expect(!size || !tt_peek_u32(size, &cap) || !tt_probe_write_range(size, sizeof *size, &pst), 0)) {
        tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1;
    }
    UINT dsz = raw_data_size(ri), full = hsize + dsz, need = cmd == 0x10000005 ? hsize : full;
    if (!data) {
        if (__builtin_expect(!tt_poke(size, need), 0)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        return 0;
    }
    if (__builtin_expect(cap < need, 0)) {
        if (__builtin_expect(!tt_poke(size, need), 0)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return (UINT)-1;
    }
    ri.dwSize = full;                                        /* the whole event's size, also in RID_HEADER */
    /* Fault-safe ms_abi copies (0 XMM6-15 spills). */
    if (cmd == 0x10000005) {
        if (__builtin_expect(!tt_poke_copy(data, &ri, hsize), 0)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
    } else if (ri.dwType == 0) {
        if (__builtin_expect(!tt_poke_copy(data, &ri, hsize + 24u), 0)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
    } else if (ri.dwType == 1) {
        if (__builtin_expect(!tt_poke_copy(data, &ri, hsize + 16u), 0)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
    } else {
        if (__builtin_expect(!tt_probe_write_range(data, need, &pst), 0)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        const UINT head = hsize + (UINT)sizeof(raw_hid_head);
        int hr = ms_raw_hid_bytes(h, (uint8_t *)data + head, full - head);
        if (__builtin_expect(hr <= 0, 0)) {
            tt_set_last_error(hr < 0 ? ERROR_NOACCESS_ : ERROR_INVALID_HANDLE);
            return (UINT)-1;
        }
        if (__builtin_expect(!tt_poke_copy(data, &ri, TT_64 ? 32u : 24u), 0)) {
            tt_set_last_error(ERROR_NOACCESS_);
            return (UINT)-1;
        }
    }
    return need;
}
/* GetRawInputBuffer: the WM_INPUT messages of the calling thread's queue, oldest first, taken out of
 * the queue as they are copied. As on Windows (Wine's tests and server): the blocks always have the
 * 64-bit layout (a 24-byte header; 32-bit processes are WOW64 ones here), each 8-byte aligned; without
 * a buffer *size is the size of the first block; a block that does not fit stops the copy, and the
 * call fails with ERROR_INSUFFICIENT_BUFFER (the block's size in *size) if *size is not larger than
 * it, even when blocks were copied, which are gone then; when everything was copied, *size must
 * exceed sizeof(RAWINPUT) of 64-bit Windows (48), the same quirk; GetMessageTime becomes the last
 * block's time (bug: a stub that returned nothing, so SDL3's raw input thread and other batched
 * readers never saw mouse input). The blocks are gathered in a per-thread buffer under the queue and
 * ring locks and copied to the caller's buffer after both are released: a bad buffer faults in the
 * caller's code without leaving them held (bug: copied under both locks, a fault the program's SEH
 * swallowed stopped all input for good). */
static __thread uint8_t *rib_buf;
static __thread UINT rib_cap;
static WINAPI __attribute__((noinline)) UINT get_raw_input_buffer_slow(void *data, UINT *size, UINT max)
{
    const UINT ohdr = 24, big = 48;                          /* RAWINPUTHEADER and sizeof(RAWINPUT) of 64-bit Windows */
    struct tt_msgq *q = my_queue();
    if (__atomic_load_n(&q->head, __ATOMIC_ACQUIRE) == __atomic_load_n(&q->tail, __ATOMIC_ACQUIRE)) {
        if (!tt_poke(size, 0u)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (UINT)-1; }
        return 0;
    }
    NTSTATUS probe_st = 0;
    UINT total = 0, next = 0, count = 0;
    if (data && !tt_probe_write_range(data, max ? (size_t)max : 1, &probe_st)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (UINT)-1; }
    DWORD time = 0;
    bool found = false, oom = false;
    uintptr_t taken_stack[64];
    tt::TryBuf taken_buf;
    size_t taken_n = 0;
    msgq_lock(q);
    pthread_mutex_lock(&raw_lock);                           /* the ring, once for the whole scan (lock order: queue, ring) */
    msgq_drop_if(q, [&](int r) {
        bool keep = true;
        if (q->e[r].msg.message == WM_INPUT && (q->e[r].qs & QS_RAWINPUT_) && !next && !oom) {
            uintptr_t lp = (uintptr_t)q->e[r].msg.lParam;
            int i = raw_index_locked(lp);
            if (!data) {                                     /* the size of the first block only */
                if (i >= 0 && (raw_ring[i].dwType != 2 || raw_hid[i])) { next = ohdr + raw_data_size(raw_ring[i]); found = true; }
            } else if (i < 0 || (raw_ring[i].dwType == 2 && !raw_hid[i])) keep = false;   /* its data is gone: drop it */
            else {
                const RAWINPUT &ri = raw_ring[i];
                UINT bsize = ohdr + raw_data_size(ri);
                uint64_t pos = ((uint64_t)total + 7u) & ~(uint64_t)7u;
                uint64_t end = pos + bsize;
                if (end > max) next = bsize;
                else {
                    if (taken_n >= 64) {
                        size_t want_n = taken_n + 1u, want_b = 0;
                        if (!tt::checked_mul(want_n, sizeof(uintptr_t), &want_b) || !taken_buf.reserve(want_b)) {
                            oom = true;
                            return false;
                        }
                    }
                    if (end > rib_cap) {
                        uint64_t ncap = rib_cap ? (uint64_t)rib_cap : 4096u;
                        while (ncap < end) ncap = ncap <= (UINT_MAX / 2u) ? ncap * 2 : end;
                        uint64_t lim = max > 4096u ? (uint64_t)max : 4096u;
                        if (ncap > lim) ncap = lim;
                        if (ncap < end) ncap = end;
                        uint8_t *nb = (uint8_t *)realloc(rib_buf, (size_t)ncap);
                        if (!nb) { oom = true; return false; }
                        rib_buf = nb; rib_cap = (UINT)ncap;
                    }
                    if (pos > total) memset(rib_buf + total, 0, (size_t)(pos - total));
                    uint8_t *o = rib_buf + pos;
                    DWORD hd[2] = { ri.dwType, bsize };
                    uint64_t dev = (uint64_t)(uintptr_t)ri.hDevice, wp = (uint64_t)ri.wParam;
                    memcpy(o, hd, 8); memcpy(o + 8, &dev, 8); memcpy(o + 16, &wp, 8);
                    if (ri.dwType != 2) memcpy(o + ohdr, &ri.d, bsize - ohdr);
                    else {
                        UINT hlen = bsize - ohdr - 8;
                        memcpy(o + ohdr, &ri.d, 8);
                        if (hlen) memcpy(o + ohdr + 8, raw_hid[i], hlen);
                    }
                    if (taken_n < 64) {
                        taken_stack[taken_n] = lp;
                    } else {
                        if (taken_buf.empty()) (void)taken_buf.assign(taken_stack, sizeof(taken_stack));
                        (void)taken_buf.append(&lp, sizeof(lp));
                    }
                    taken_n++;
                    total = (UINT)end;
                    time = q->e[r].msg.time;
                    count++;
                }
            }
        }
        return !keep;
    });
    pthread_mutex_unlock(&raw_lock);
    if (data && !taken_n && !msgq_n(q, QS_RAWINPUT_)) __atomic_and_fetch(&q->changed, ~(uint32_t)QS_RAWINPUT_, __ATOMIC_ACQ_REL);
    msgq_unlock(q);
    if (!data) {
        if (!tt_poke(size, found ? next : 0u)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (UINT)-1; }
        return 0;
    }
    if (oom && !count) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return (UINT)-1; }
    if (total && !tt_poke_copy(data, rib_buf, total)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (UINT)-1; }
    if (taken_n) {
        const uintptr_t *tptr = taken_buf.empty() ? taken_stack : reinterpret_cast<const uintptr_t *>(taken_buf.data());
        size_t ti = 0;
        msgq_lock(q);
        pthread_mutex_lock(&raw_lock);
        msgq_drop_if(q, [&](int r) {
            if (ti < taken_n && q->e[r].msg.message == WM_INPUT && (q->e[r].qs & QS_RAWINPUT_)) {
                uintptr_t lp = (uintptr_t)q->e[r].msg.lParam;
                if (lp == tptr[ti]) {
                    int i = raw_index_locked(lp);
                    if (i >= 0) __atomic_store_n(&raw_tag[i], 0, __ATOMIC_RELEASE);
                    ti++;
                    return true;
                }
            }
            return false;
        });
        if (__builtin_expect(ti < taken_n, 0)) {
            msgq_drop_if(q, [&](int r) {
                if (q->e[r].msg.message == WM_INPUT && (q->e[r].qs & QS_RAWINPUT_)) {
                    uintptr_t lp = (uintptr_t)q->e[r].msg.lParam;
                    for (size_t k = ti; k < taken_n; k++) {
                        if (lp == tptr[k]) {
                            int i = raw_index_locked(lp);
                            if (i >= 0) __atomic_store_n(&raw_tag[i], 0, __ATOMIC_RELEASE);
                            return true;
                        }
                    }
                }
                return false;
            });
        }
        pthread_mutex_unlock(&raw_lock);
        if (!msgq_n(q, QS_RAWINPUT_)) __atomic_and_fetch(&q->changed, ~(uint32_t)QS_RAWINPUT_, __ATOMIC_ACQ_REL);
        msgq_unlock(q);
    }
    /* Win11 26100: GetRawInputBuffer does not advance GetMessageTime() (user32:input 2612/2673) */
    (void)time;
    if (oom) return count;
    if (!next) {
        if (!count) {
            if (!tt_poke(size, 0u)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (UINT)-1; }
            return 0;
        }
        next = big;
    }
    if (!count || max <= next) {
        if (!tt_poke(size, next)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (UINT)-1; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return (UINT)-1;
    }
    return count;
}
static WINAPI TT_NOSP UINT tt_GetRawInputBuffer(void *data, UINT *size, UINT hdr)
{
    if (__builtin_expect(hdr != (UINT)offsetof(RAWINPUT, d) || !size, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    /* a bad size or buffer is ERROR_NOACCESS, found before anything is taken out of the queue (Windows probes
     * them; bug: a fault, review 85). Zero-syscall tt_probe_write_range avoids per-page process_vm_readv/writev. */
    NTSTATUS probe_st = 0;
    UINT cap = 0;
    if (__builtin_expect(!tt_peek_u32(size, &cap) || !tt_probe_write_range(size, sizeof *size, &probe_st), 0)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */); return (UINT)-1;
    }
    tt_thread *me = tt_current();
    struct tt_msgq *q = me ? __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE) : NULL;
    if (__builtin_expect(q && q != &dead_queue &&
        __atomic_load_n(&q->head, __ATOMIC_ACQUIRE) == __atomic_load_n(&q->tail, __ATOMIC_ACQUIRE), 1)) {
        if (__builtin_expect(!tt_poke(size, 0u), 0)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (UINT)-1; }
        return 0;
    }
    return get_raw_input_buffer_slow(data, size, cap);
}
/* a thread ends (process.cpp, on the thread, after DLL_THREAD_DETACH): its raw input scratch goes, and its
 * message queue when no window of it is left (bug: that of every thread that ever looked at messages was
 * never freed; SDL restarts its raw input thread per relative-mode toggle, review 85). Later posts to the
 * thread fail on the dead queue. Other threads hold a queue while they use it (queue_ref): a retired
 * queue is freed once nobody does, by this or a later thread end. */
static struct retired_q { struct tt_msgq *q; struct retired_q *next; } *retired;
static pthread_mutex_t retired_lock = PTHREAD_MUTEX_INITIALIZER;
static void free_queue(struct tt_msgq *q)
{
    msgq_aux_free(q);
    /* sent messages nobody will handle (review 99 L1: the list leaked). Those somebody waits for were given back when the thread ended
     * (sent_drop_waiting) */
    for (tt_sent *x = q->sent; x; ) { tt_sent *n = x->next; sent_free_unwaited(x); x = n; }
    if (q->xwait_fd1 > 0) close(q->xwait_fd1 - 1);
    free(q->e);
    free(q);
    __atomic_sub_fetch(&queues_live, 1, __ATOMIC_RELAXED);
}
static void repush_retired_q(void *p)
{
    auto *list = static_cast<struct retired_q *>(p);
    if (!list) return;
    struct retired_q *tail = list;
    while (tail->next) tail = tail->next;
    tt::PlainLock l(retired_lock);
    tail->next = retired;
    __atomic_store_n(&retired, list, __ATOMIC_RELEASE);
}
static void reap_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    tt::UnwindUndo repush(nullptr, repush_retired_q, /*at_end=*/true);
    struct retired_q *gone = nullptr;
    {
        tt::SysvScopedLock l(retired_lock);
        /* no lookup in progress: whoever loaded a retired queue's pointer counts in its users */
        if (__atomic_load_n(&q_lookups, __ATOMIC_SEQ_CST) == 0)
            for (struct retired_q **pp = &retired; *pp; ) {
                if (__atomic_load_n(&(*pp)->q->users, __ATOMIC_ACQUIRE) == 0) {
                    struct retired_q *r = *pp;
                    if (pp == &retired) __atomic_store_n(&retired, r->next, __ATOMIC_RELEASE);
                    else *pp = r->next;
                    r->next = gone; gone = r;
                } else pp = &(*pp)->next;
            }
        repush.held(gone);
    }
    while (gone) {
        struct retired_q *r = gone;
        {
            tt::NoStop ns;
            gone = r->next;
            r->next = nullptr;
            repush.held(gone);
        }
        free_queue(r->q);
        free(r);
    }
    repush.end();
}
static DWORD tt_block_input_owner_tid = 0;
struct tt_msgq *tt_user_thread_msgq_peek(tt_thread *t)
{
    if (!t) return nullptr;
    struct tt_msgq *q = __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE);
    return (q && q != &dead_queue) ? q : nullptr;
}
struct tt_msgq *tt_user_cur_msgq_peek(void)
{
    return tt_thread_has_teb() ? tt_user_thread_msgq_peek(tt_current()) : nullptr;
}
struct tt_msgq *tt_user_cur_msgq_pin_existing(void)
{
    struct tt_msgq *q = tt_user_cur_msgq_peek();
    if (q) __atomic_add_fetch(&q->users, 1, __ATOMIC_SEQ_CST);
    return q;
}
void tt_user_msgq_unpin(struct tt_msgq *q)
{
    if (q) __atomic_sub_fetch(&q->users, 1, __ATOMIC_RELEASE);
}
void *tt_user_msgq_get_menu(struct tt_msgq *q)
{
    return q ? __atomic_load_n(&q->active_menu, __ATOMIC_ACQUIRE) : nullptr;
}
void tt_user_msgq_set_menu(struct tt_msgq *q, void *p)
{
    if (q) __atomic_store_n(&q->active_menu, p, __ATOMIC_RELEASE);
}
static __attribute__((noinline)) void user_thread_exit(tt_thread *t)
{
    if (t && t->tid) {
        DWORD owner = (DWORD)t->tid;
        __atomic_compare_exchange_n(&tt_block_input_owner_tid, &owner, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        tt_user32_ui_ext_thread_exit((DWORD)t->tid);
    }
    free(rib_buf); rib_buf = nullptr; rib_cap = 0;
    windows_thread_exit(t);
    { extern void tt_clip_thread_exit(tt_thread *); tt_clip_thread_exit(t); }   /* (a viewer window of this thread is gone and gets no message) */
    { extern void tt_uia_thread_exit(tt_thread *); tt_uia_thread_exit(t); }   /* detach UIA WinEvent hook before wehooks_thread_exit frees it */
    tt_xm_thread_exit();   /* its connections to other processes */
    wehooks_thread_exit(t);   /* its WinEvent hooks */
    kbd_thread_exit(t);
    desktop_thread_exit(t);
    hooks_thread_exit(t);
    sent_frames_ended(t);
    { extern void tt_menu_thread_ended(tt_thread *); tt_menu_thread_ended(t); }
    { extern void tt_user32_sent_tls_cleanup(void); tt_user32_sent_tls_cleanup(); }
    reap_retired();
    /* Remove attach edges after t->msgq becomes &dead_queue so no racing AttachThreadInput can insert a zombie edge */
    struct attach_exit_guard { DWORD tid; ~attach_exit_guard() { if (tid) attach_thread_exit(tid); } } ag{ t ? (DWORD)t->tid : 0 };
    for (;;) {
        struct tt_msgq *q = __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE);
        if (q == &dead_queue) return;
        if (!q) {   /* never had one: later lookups find it dead instead of making one */
            struct tt_msgq *expected = nullptr;
            if (__atomic_compare_exchange_n(&t->msgq, &expected, &dead_queue, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) return;
            continue;
        }
        FOR_WINDOWS(c) if (c->thread == t && !c->destroyed) return;   /* its windows still post to it */
        struct retired_q *r = (struct retired_q *)malloc(sizeof *r);
        {
            tt::NoSuspend whole;   /* terminated in between, tt_user_thread_terminated would find the queue dead and leave its senders waiting */
            msgq_lock(q);   /* a poster inside queue_post finishes first */
            __atomic_store_n(&t->msgq, &dead_queue, __ATOMIC_SEQ_CST);
            msgq_unlock(q);
            sent_drop_waiting(q, NULL);
        }
        if (!r) return;   /* (no memory: the queue stays) */
        r->q = q;
        pthread_mutex_lock(&retired_lock);
        r->next = __atomic_load_n(&retired, __ATOMIC_RELAXED);
        __atomic_store_n(&retired, r, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&retired_lock);
        reap_retired();
        return;
    }
}
/* (bug: tt_xm_thread_exit's loop over an array of the thread had its end from the wrong pointer and wrote over what follows) */
void tt_user_thread_exit(tt_thread *t) { tt_tls_pointer_check(); user_thread_exit(t); }
/* TerminateThread stopped t for good, wherever it was, or t left its own end by another ExitThread: its windows and its queue stay, but
 * nobody waits for an answer of it any more. Runs no program code; may come twice */
void tt_user_thread_terminated(tt_thread *t)
{
    struct tt_msgq *q = __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE);
    if (!q || q == &dead_queue) return;
    sent_frames_ended(t);
    { extern void tt_menu_thread_ended(tt_thread *); tt_menu_thread_ended(t); }
    sent_drop_waiting(q, NULL);
}
static WINAPI BOOL tt_TitaniaTestXwinSteal(HWND h) { return test_hooks_on() && tt_xwin_test_steal(h); }
int tt_xm_test_packet(pid_t pid, const tt_xm_hdr *hdr, const void *data, size_t n, uint64_t memfd_size, tt_xm_hdr *rep, std::vector<uint8_t> *out, int timeout_ms);
int tt_xm_test_conns(pid_t pid, int count);
int tt_xm_test_flood(pid_t pid, const tt_xm_hdr *hdr, int count);
void tt_xm_test_broker_path(char *out, size_t n);
bool tt_xm_test_abstract(pid_t pid);
bool tt_atom_test_lock(uint32_t *word, const uint32_t *set, uint32_t *cookie_out);
void tt_atom_test_claim(uint32_t fake_cookie);
/* test hook (TITANIA_TEST_HOOKS=1): messages and session tables across processes (tests/xwindow.c)
 *   0: a packet of our own making to h's owner: in = tt_xm_hdr + payload (n bytes), a = the size of a sparse memfd
 *      sent instead of the payload (0: inline), b = ms to wait -> out = the reply's header + payload (outmax);
 *      1 replied, 0 no reply (closed), -1 no connection
 *   1: a connections to h's owner, kept open -> how many are served; a = 0 closes them (and 2's)
 *   2: in = a request header, a copies of it on one connection whose replies are never read -> how many went
 *   3: HWND table slot a -> out = uint64_t[2] (word, tid | tag << 32); in (uint64_t[2]) is stored first if given
 *   4: the check a process makes of the table when it opens it, again
 *   5: atom table lock word: in = a value to store (or NULL) -> out = uint32_t[2] (word, instance); 1: shared table
 *   6: atom table: a = an instance to store (a dead namespace's table); 0: the check made when it is opened, again
 *   7: connections this process serves now
 *   8: tt_pid_alive(a)   9: tt_proc_alive_tag(a, b)   15: tt_proc_tag of process a's start
 *  10: this process's broker socket -> out (char[outmax])   11: is pid a reachable at the old abstract address
 *  12: kill(a, b)   13: getuid()   14: 1 in the first pid namespace
 *  16: in = a /dev/shm table name ("/titania-..."): a = 1 holds it as a user does, 0 lets it go */
static WINAPI INT_PTR tt_TitaniaXmTest(int what, HWND h, const void *in, UINT n, void *out, UINT outmax, UINT_PTR a, UINT_PTR b)
{
    if (!test_hooks_on()) return -1;
    pid_t pid = h ? tt_xwin_owner(h, NULL) : 0;
    switch (what) {
    case 0: {
        if (!pid || !in || n < sizeof(tt_xm_hdr)) return -1;
        tt_xm_hdr q, rep = {}; memcpy(&q, in, sizeof q);
        std::vector<uint8_t> o;
        int r = tt_xm_test_packet(pid, &q, (const uint8_t *)in + sizeof q, n - sizeof q, a, &rep, &o, (int)b);
        if (r == 1 && out && outmax >= sizeof rep) { memcpy(out, &rep, sizeof rep); size_t k = o.size() < outmax - sizeof rep ? o.size() : outmax - sizeof rep; memcpy((uint8_t *)out + sizeof rep, o.data(), k); }
        return r;
    }
    case 1: return a ? (pid ? tt_xm_test_conns(pid, (int)a) : -1) : tt_xm_test_conns(0, 0);
    case 2: { if (!pid || !in) return -1; tt_xm_hdr q; memcpy(&q, in, sizeof q); return tt_xm_test_flood(pid, &q, (int)a); }
    case 3: return out && tt_xwin_test_slot((int)a, (uint64_t *)out, (const uint64_t *)in);
    case 4: tt_xwin_test_reclaim(); return 1;
    case 5: { uint32_t *o = (uint32_t *)out; return o && tt_atom_test_lock(&o[0], (const uint32_t *)in, &o[1]); }
    case 6: tt_atom_test_claim((uint32_t)a); return 1;
    case 7: return tt_xm_live_connections();
    case 8: return tt_pid_alive((pid_t)a);
    case 9: return tt_proc_alive_tag((pid_t)a, (uint32_t)b);
    case 10: if (!out || !outmax) return -1; tt_xm_test_broker_path((char *)out, outmax); return 1;
    case 11: return tt_xm_test_abstract((pid_t)a);
    case 12: {
        if (kill((pid_t)a, (int)b) != 0) return 0;
        if ((int)b == SIGSTOP)
            for (int i = 0; i < 200 && !tt_proc_stopped((pid_t)a); i++) usleep(1000);
        return 1;
    }
    case 13: return (INT_PTR)getuid();
    case 14: return tt_pidns_id() == 0xEFFFFFFCull;
    case 15: return (INT_PTR)tt_proc_tag(tt_proc_start((pid_t)a));
    case 16: {   /* in = a /dev/shm name: a = 1 opens it as a table user does (flocked), 0 lets it go */
        static int held = -1;
        if (held >= 0) { close(held); held = -1; }
        if (a && in) held = tt_session_shm_open((const char *)in);
        return a ? held >= 0 : 1;
    }
    case 17: { extern int tt_xm_test_late_post(bool arm); return tt_xm_test_late_post(a != 0); }
    }
    return -1;
}
/* the PC "slept" ms now (a TITANIA_TEST_SUSPEND_OFFSET_MS the test sets off itself, once everything waits) */
static WINAPI BOOL tt_TitaniaTestSlept(int ms) { if (!test_hooks_on()) return FALSE; __atomic_store_n(&tt_suspend_test_ms, ms, __ATOMIC_RELAXED); return TRUE; }
static WINAPI int tt_TitaniaTestQueues(void) { return test_hooks_on() ? __atomic_load_n(&queues_live, __ATOMIC_RELAXED) : -1; }
typedef struct { HANDLE hDevice; DWORD dwType; } RAWINPUTDEVICELIST;
/* Compact cached joystick ID list keyed by tt_joy_hotplug_gen() so steady-state GetRawInputDeviceList
 * polls avoid per-call tt_joy_list_buf heap allocs and xi.lock contention (H90-PRF-10). */
static pthread_mutex_t raw_joy_ids_lock = PTHREAD_MUTEX_INITIALIZER;
static bool raw_joy_ids_valid = false;
static uint64_t raw_joy_ids_gen = 0;
static std::vector<uint32_t> raw_joy_ids;
static WINAPI __attribute__((noinline, cold)) bool raw_joy_ids_refresh(uint64_t gen)
{
    for (int attempt = 0; attempt < 4; attempt++) {
        uint64_t g0 = gen;
        tt_joy_list_buf js;
        if (js.oom) return false;
        uint64_t g1 = tt_joy_hotplug_gen();
        if (g1 != g0 && attempt < 3) { gen = g1; continue; }
        std::vector<uint32_t> ids;
        if (js.n > 0) {
            if (!tt::try_vec_grow(ids, (size_t)js.n)) return false;
            for (int i = 0; i < js.n; i++) ids.push_back(js[i].id);
        }
        tt::SysvScopedLock lk(raw_joy_ids_lock);
        if (!raw_joy_ids_valid || g0 > raw_joy_ids_gen) {
            raw_joy_ids = std::move(ids);
            raw_joy_ids_gen = g0;
            raw_joy_ids_valid = true;
        }
        return true;
    }
    return true;
}
static WINAPI __attribute__((noinline, cold)) UINT raw_device_list_large(RAWINPUTDEVICELIST *l, UINT *n, UINT cap)
{
    std::vector<uint32_t> ids;
    {
        tt::SysvScopedLock lk(raw_joy_ids_lock);
        if (!tt::try_vec_grow(ids, raw_joy_ids.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (UINT)-1; }
        ids = raw_joy_ids;
    }
    UINT count = 2 + (UINT)ids.size();
    if (!l) {
        if (!tt_poke_copy(n, &count, sizeof count)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        return 0;
    }
    if (cap < count) {
        if (!tt_poke_copy(n, &count, sizeof count)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return (UINT)-1;
    }
    std::unique_ptr<RAWINPUTDEVICELIST[]> hbuf(new (std::nothrow) RAWINPUTDEVICELIST[count]);
    if (!hbuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (UINT)-1; }
    hbuf[0] = (RAWINPUTDEVICELIST){ (HANDLE)1, 0 /* RIM_TYPEMOUSE */ };
    hbuf[1] = (RAWINPUTDEVICELIST){ (HANDLE)2, 1 /* RIM_TYPEKEYBOARD */ };
    for (size_t i = 0; i < ids.size(); i++) hbuf[2 + i] = (RAWINPUTDEVICELIST){ (HANDLE)(uintptr_t)(RAW_JOY_BASE + ids[i]), 2 /* RIM_TYPEHID */ };
    if (!tt_poke_copy(l, hbuf.get(), (size_t)count * sizeof *hbuf.get())) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
    return count;
}
/* raw input devices: the mouse (1), the keyboard (2) and every game controller as a HID device
 * (RAW_JOY_BASE + its joystick id), named like Windows names them (XInput pads with "IG_") */
static WINAPI __attribute__((no_stack_protector)) UINT tt_GetRawInputDeviceList(RAWINPUTDEVICELIST *l, UINT *n, UINT sz)
{
    if (sz != sizeof(RAWINPUTDEVICELIST)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    NTSTATUS pst = 0;
    UINT cap = 0;
    if (!n || !tt_peek_copy(&cap, n, sizeof cap) || !tt_probe_write_range(n, sizeof *n, &pst)) {
        tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1;
    }
    RAWINPUTDEVICELIST sbuf[32];
    UINT count = 0;
    for (int tries = 0; ; tries++) {
        uint64_t gen = tt_joy_hotplug_gen();
        bool need_refresh = false;
        bool too_many = false;
        {
            tt::ScopedLock lk(raw_joy_ids_lock);
            if (__builtin_expect(!raw_joy_ids_valid || raw_joy_ids_gen != gen, 0)) {
                need_refresh = true;
            } else {
                const size_t jn = raw_joy_ids.size();
                count = 2u + (UINT)jn;
                if (l && cap >= count) {
                    if (__builtin_expect(count > 32u, 0)) {
                        too_many = true;
                    } else {
                        sbuf[0] = (RAWINPUTDEVICELIST){ (HANDLE)1, 0 /* RIM_TYPEMOUSE */ };
                        sbuf[1] = (RAWINPUTDEVICELIST){ (HANDLE)2, 1 /* RIM_TYPEKEYBOARD */ };
                        const uint32_t *jp = raw_joy_ids.data();
                        for (size_t i = 0; i < jn; i++)
                            sbuf[2 + i] = (RAWINPUTDEVICELIST){ (HANDLE)(uintptr_t)(RAW_JOY_BASE + jp[i]), 2 /* RIM_TYPEHID */ };
                    }
                }
            }
        }
        if (__builtin_expect(!need_refresh, 1)) {
            if (__builtin_expect(too_many, 0)) return raw_device_list_large(l, n, cap);
            break;
        }
        if (!raw_joy_ids_refresh(gen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (UINT)-1; }
        if (__builtin_expect(tries >= 3, 0)) return raw_device_list_large(l, n, cap);
    }
    if (!l) {
        if (!tt_poke_copy(n, &count, sizeof count)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        return 0;
    }
    if (cap < count) {
        if (!tt_poke_copy(n, &count, sizeof count)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return (UINT)-1;
    }
    if (!tt_poke_copy(l, sbuf, (size_t)count * sizeof *sbuf)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
    return count;
}
struct raw_guid { uint32_t d1; uint16_t d2, d3; uint8_t d4[8]; };
static bool raw_pnp_instance(const raw_guid &cls, char *out, size_t n)
{
    DWORD saved_le = tt_get_last_error();
    struct devinfo { DWORD cb; raw_guid cls; DWORD inst; ULONG_PTR res; };
    typedef HANDLE (WINAPI *gcd_t)(const raw_guid *, const char *, HWND, DWORD);
    typedef BOOL (WINAPI *edi_t)(HANDLE, DWORD, devinfo *);
    typedef BOOL (WINAPI *gid_t)(HANDLE, devinfo *, char *, DWORD, DWORD *);
    typedef BOOL (WINAPI *dil_t)(HANDLE);
    static void *gcd_slot, *edi_slot, *gid_slot, *dil_slot;
    auto gcd = (gcd_t)tt_cached_builtin(&gcd_slot, "setupapi", "SetupDiGetClassDevsA");
    auto edi = (edi_t)tt_cached_builtin(&edi_slot, "setupapi", "SetupDiEnumDeviceInfo");
    auto gid = (gid_t)tt_cached_builtin(&gid_slot, "setupapi", "SetupDiGetDeviceInstanceIdA");
    auto dil = (dil_t)tt_cached_builtin(&dil_slot, "setupapi", "SetupDiDestroyDeviceInfoList");
    if (!gcd || !edi || !gid || !dil) { tt_set_last_error(saved_le); return false; }
    HANDLE h = gcd(&cls, nullptr, nullptr, 2 /* DIGCF_PRESENT */);
    if (h == INVALID_HANDLE_VALUE) { tt_set_last_error(saved_le); return false; }
    devinfo d = {}; d.cb = sizeof d;
    bool ok = edi(h, 0, &d) && gid(h, &d, out, (DWORD)n, nullptr) && out[0] != 0;
    dil(h);
    tt_set_last_error(saved_le);
    return ok;
}
/* the names of the mouse and the keyboard, kept until a device comes or goes (the directory of the nodes) or something changes
 * that hides one (bug: the list of all devices was built for each GetRawInputDeviceInfo) */
static pthread_mutex_t raw_names_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { tt_si_source src; tt_si_file_id nodes; char name[256]; } raw_names[2];
static bool raw_device_name(HANDLE dev, char *out, size_t n, const tt_joy_info *loaded_j = nullptr)
{
    uintptr_t v = (uintptr_t)dev;
    if (v == 1 || v == 2) {
        auto &kept = raw_names[v - 1];
        tt_si_file_id nodes = tt_si_file_id_of(tt_hid_dev_dir());
        {
            tt::SysvScopedLock l(raw_names_lock);
            if (kept.nodes == nodes && kept.src.same()) { snprintf(out, n, "%s", kept.name); return true; }
        }
        tt_si_source src = tt_si_source::now();
        tt_devenum_kick();   /* SetupDi's list may be older than the change */
        static const raw_guid mouse_cls = { 0x4d36e96f, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
        static const raw_guid kbd_cls   = { 0x4d36e96b, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
        char inst[256] = {};
        if (!raw_pnp_instance(v == 1 ? mouse_cls : kbd_cls, inst, sizeof inst)) {
            snprintf(inst, sizeof inst, "%s",
                     v == 1 ? "HID\\VID_045E&PID_00CB\\6&1A2B3C4D&0&0000"
                            : "HID\\VID_045E&PID_0750\\6&1A2B3C4D&0&0000");
        }
        for (char *p = inst; *p; p++) if (*p == '\\') *p = '#';
        snprintf(out, n, "\\\\?\\%s#{%s}", inst,
                 v == 1 ? "378de44c-56ef-11d1-bc8c-00a0c91405dd"
                        : "884b96c3-56ef-11d1-bc8c-00a0c91405dd");
        tt::SysvScopedLock l(raw_names_lock);
        kept.src = std::move(src);
        kept.nodes = nodes;
        snprintf(kept.name, sizeof kept.name, "%s", out);
        return true;
    }
    if (v < RAW_JOY_BASE) return false;
    std::unique_ptr<tt_joy_info> owned;
    const tt_joy_info *ji = loaded_j;
    if (!ji) {
        owned.reset(new (std::nothrow) tt_joy_info{});
        if (!owned || !tt_joy_info_of((uint32_t)(v - RAW_JOY_BASE), owned.get())) return false;
        ji = owned.get();
    }
    tt_joy_hid_path(ji, out, n);
    /* raw input names are upper case up to the instance part, as on Windows ("\\?\HID#VID_..&PID_..&IG_00#..."):
     * SDL looks for "IG_" there to recognise XInput pads */
    int hashes = 0;
    for (char *c = out; *c && hashes < 2; c++) { if (*c == '#') hashes++; else *c = (char)toupper((unsigned char)*c); }
    return true;
}
static WINAPI UINT raw_device_info(HANDLE dev, UINT cmd, void *data, UINT *size, bool wide)
{
    NTSTATUS pst;
    UINT cap = 0;
    if (!size || !tt_peek_copy(&cap, size, sizeof cap) || !tt_probe_write_range(size, sizeof *size, &pst)) {
        tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1;
    }
    uintptr_t v = (uintptr_t)dev;
    bool joy = false;
    raw_pad_ref pad;
    std::unique_ptr<tt_joy_info> j;
    if (v >= RAW_JOY_BASE) {
        j.reset(new (std::nothrow) tt_joy_info{});
        if (j && tt_joy_info_of((uint32_t)(v - RAW_JOY_BASE), j.get())) {
            joy = true;
            if (cmd != 0x20000007) { pad = raw_pad_of(*j, cmd == 0x20000005); joy = pad != nullptr; }   /* unplugged this moment */
        }
    }
    if (v != 1 && v != 2 && !joy) { tt_set_last_error(ERROR_INVALID_HANDLE); return (UINT)-1; }
    if (cmd == 0x20000007 /* RIDI_DEVICENAME */) {                  /* size in characters */
        char name[256] = {};
        if (!raw_device_name(dev, name, sizeof name, j.get())) { tt_set_last_error(ERROR_INVALID_HANDLE); return (UINT)-1; }
        UINT need = (UINT)strlen(name) + 1;
        if (!data || cap < need) {
            if (!tt_poke_copy(size, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
            if (!data) return 0;
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return (UINT)-1;
        }
        if (wide) {
            WCHAR wname[256] = {};
            tt_utf8_to_utf16(name, -1, wname, (int)need);
            if (!tt_poke_copy(data, wname, (size_t)need * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        } else {
            if (!tt_poke_copy(data, name, need)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        }
        return need;
    }
    if (cmd == 0x2000000b /* RIDI_DEVICEINFO */) {
        struct RID_DEVICE_INFO_ { DWORD cbSize, dwType; union { struct { DWORD dwId, dwNumberOfButtons, dwSampleRate; BOOL fHasHorizontalWheel; } mouse;
            struct { DWORD dwType, dwSubType, dwKeyboardMode, dwNumberOfFunctionKeys, dwNumberOfIndicators, dwNumberOfKeysTotal; } keyboard;
            struct { DWORD dwVendorId, dwProductId, dwVersionNumber; USHORT usUsagePage, usUsage; } hid; }; };
        static_assert(sizeof(RID_DEVICE_INFO_) == 32);
        UINT need = sizeof(RID_DEVICE_INFO_);
        if (!data || cap < need) {
            if (!tt_poke_copy(size, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
            if (!data) return 0;
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return (UINT)-1;
        }
        RID_DEVICE_INFO_ o = {};
        o.cbSize = sizeof o;
        if (v == 1) { o.dwType = 0; o.mouse.dwId = 256; o.mouse.dwNumberOfButtons = 5; o.mouse.dwSampleRate = 1000; o.mouse.fHasHorizontalWheel = TRUE; }
        else if (v == 2) { o.dwType = 1; o.keyboard.dwType = 4; o.keyboard.dwSubType = 0; o.keyboard.dwKeyboardMode = 1; o.keyboard.dwNumberOfFunctionKeys = 12;
                           o.keyboard.dwNumberOfIndicators = 3; o.keyboard.dwNumberOfKeysTotal = 101; }
        else { o.dwType = 2; o.hid.dwVendorId = pad->vid; o.hid.dwProductId = pad->pid; o.hid.dwVersionNumber = pad->ver;
               o.hid.usUsagePage = 1; o.hid.usUsage = pad->usage; }
        if (!tt_poke_copy(data, &o, sizeof o) || !tt_poke_copy(size, &need, sizeof need)) {
            tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1;
        }
        return sizeof o;
    }
    if (cmd == 0x20000005 /* RIDI_PREPARSEDDATA */) {               /* as HidD_GetPreparsedData; the mouse and the keyboard have none here */
        UINT need = pad && pad->coll ? pad->coll->pp_len : 0;
        if (!data || !need || cap < need) {
            bool small = data && need;
            if (!tt_poke_copy(size, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
            if (!small) return 0;
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return (UINT)-1;
        }
        if (!tt_poke_copy(data, pad->coll->pp, need)) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
        return need;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return (UINT)-1;
}
static WINAPI UINT tt_GetRawInputDeviceInfoW(HANDLE dev, UINT cmd, void *data, UINT *size) { return raw_device_info(dev, cmd, data, size, true); }
static WINAPI UINT tt_GetRawInputDeviceInfoA(HANDLE dev, UINT cmd, void *data, UINT *size) { return raw_device_info(dev, cmd, data, size, false); }
/* DefRawInputProc frees nothing here (raw input data lives in the ring); a wrong header size is -1,
 * without an error code (Wine's Windows-verified test; bug: always 0) */
static WINAPI LRESULT tt_DefRawInputProc(void *p, int n, UINT h) { (void)p; (void)n; return h == (UINT)offsetof(RAWINPUT, d) ? 0 : -1; }
/* TrackMouseEvent: WM_MOUSELEAVE when the cursor leaves the tracked window (checked on every cursor move),
 * WM_MOUSEHOVER via a WM_SYSTIMER (ID_TME_TIMER) on the tracked window, as on Windows. */
struct TRACKMOUSEEVENT_ { DWORD cbSize, dwFlags; HWND hwndTrack; DWORD dwHoverTime; };
enum : DWORD { TME_HOVER = 1, TME_LEAVE = 2, TME_NONCLIENT = 0x10, TME_QUERY = 0x40000000, TME_CANCEL = 0x80000000 };
static constexpr UINT_PTR ID_TME_TIMER_ = 0xFFFAu;
static pthread_mutex_t track_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { HWND hwnd; DWORD flags, hover_ms; POINT pt; uint32_t gen; } track;
static bool cursor_inside(tt_window *w, bool nonclient)
{
    if (nonclient && __atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE) != NULL) return false;
    POINT cur = cursor_pos_get();
    LONG ox, oy; client_origin(w, &ox, &oy);
    POINT cp = { cur.x - ox, cur.y - oy };
    RECT cr = { 0, 0, w->client.right - w->client.left, w->client.bottom - w->client.top };
    if (pt_in(cr, cp) == nonclient) return false;
    HWND at = window_from_point_geom(cur);
    return at == w->hwnd;
}
void WINAPI tt_user32::tme_hover_timer_proc(HWND h, UINT, UINT_PTR, DWORD)
{
    track_hover_timer(h);
}
/* the hover timer, armed and killed under track_lock (a cancel cannot slip between) from any thread: the Wayland
 * thread has no TEB, and SetCursorPos / SendInput keep their LastError (track_lock -> queue lock, as queue_post) */
static void hover_timer_locked(HWND h, bool arm) { window_timer(h, ID_TME_TIMER_, track.hover_ms, (void *)tme_hover_timer_proc, true, arm); }
static void clear_track_locked(void)
{
    if ((track.flags & TME_HOVER) && track.hwnd) hover_timer_locked(track.hwnd, false);
    __atomic_store_n(&track.flags, (DWORD)0, __ATOMIC_RELEASE);
    track.hwnd = NULL;
    track.gen++;
}
/* every cursor move (Wayland, SendInput, SetCursorPos) */
void tt_user32::track_motion(void)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* Dekker with tt_TrackMouseEvent: cursor_pos visible before flags load */
    if (!__atomic_load_n(&track.flags, __ATOMIC_RELAXED)) return;
    HWND th = NULL;
    DWORD tf = 0;
    uint32_t tgen = 0;
    POINT tpt = {};
    tt_window *w = nullptr;
    pthread_mutex_lock(&track_lock);
    tf = track.flags;
    if (tf) {
        th = track.hwnd;
        tgen = track.gen;
        tpt = track.pt;
        w = tt_window_get(th);
        if (!w) {   /* (its timers went with it) */
            __atomic_store_n(&track.flags, (DWORD)0, __ATOMIC_RELEASE);
            track.hwnd = NULL;
            track.gen++;
            tf = 0;
        }
    }
    pthread_mutex_unlock(&track_lock);
    if (!tf || !w) return;

    if ((tf & TME_LEAVE) && !cursor_inside(w, (tf & TME_NONCLIENT) != 0)) {
        tt_thread *post_th = nullptr;
        HWND post_hw = NULL;
        DWORD post_f = 0;
        pthread_mutex_lock(&track_lock);
        if (track.gen == tgen && track.hwnd == th && (track.flags & TME_LEAVE)) {
            tt_window *w2 = tt_window_get(th);
            if (!w2) {
                __atomic_store_n(&track.flags, (DWORD)0, __ATOMIC_RELEASE);
                track.hwnd = NULL;
                track.gen++;
            } else {
                post_f = track.flags;
                post_th = w2->thread;
                post_hw = w2->hwnd;
                clear_track_locked();
            }
        }
        pthread_mutex_unlock(&track_lock);
        if (post_th)
            queue_post(post_th, post_hw, (post_f & TME_NONCLIENT) ? 0x02A2 /* WM_NCMOUSELEAVE */ : 0x02A3 /* WM_MOUSELEAVE */, 0, 0);
        return;
    }

    if (tf & TME_HOVER) {
        POINT cur = cursor_pos_get();
        if (labs(cur.x - tpt.x) > 2 || labs(cur.y - tpt.y) > 2) {
            pthread_mutex_lock(&track_lock);
            if (track.gen == tgen && track.hwnd == th && (track.flags & TME_HOVER)) {
                cur = cursor_pos_get();
                if (labs(cur.x - track.pt.x) > 2 || labs(cur.y - track.pt.y) > 2) {
                    track.pt = cur;
                    hover_timer_locked(th, true);
                }
            }
            pthread_mutex_unlock(&track_lock);
        }
    }
}
void tt_user32::track_hover_timer(HWND h)
{
    DWORD f = 0;
    bool fire = false;
    pthread_mutex_lock(&track_lock);
    if (track.hwnd == h && (track.flags & TME_HOVER)) {
        f = track.flags;
        DWORD nf = f & ~TME_HOVER;
        if (!(nf & (TME_HOVER | TME_LEAVE))) { nf = 0; track.hwnd = NULL; track.gen++; }
        __atomic_store_n(&track.flags, nf, __ATOMIC_RELEASE);
        fire = true;
    }
    hover_timer_locked(h, false);
    pthread_mutex_unlock(&track_lock);
    if (!fire) return;
    tt_window *w = tt_window_get(h);
    if (!w || w->destroyed || !cursor_inside(w, (f & TME_NONCLIENT) != 0)) return;
    POINT cur = cursor_pos_get();
    if (f & TME_NONCLIENT)
        queue_post(w->thread, w->hwnd, 0x02A0 /* WM_NCMOUSEHOVER */, 1 /* HTCLIENT */, (LPARAM)(((cur.y & 0xFFFF) << 16) | (cur.x & 0xFFFF)));
    else {
        LONG ox, oy; client_origin(w, &ox, &oy);
        queue_post(w->thread, w->hwnd, 0x02A1 /* WM_MOUSEHOVER */, mouse_keys(), (LPARAM)((((cur.y - oy) & 0xFFFF) << 16) | ((cur.x - ox) & 0xFFFF)));
    }
}
void tt_user32::track_pointer_left(void)                    /* the pointer left Titania's surfaces */
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* Dekker with tt_TrackMouseEvent: pointer_window visible before flags load */
    if (!__atomic_load_n(&track.flags, __ATOMIC_RELAXED)) return;
    pthread_mutex_lock(&track_lock);
    tt_window *w = tt_window_get(track.hwnd);
    if (w && (track.flags & TME_LEAVE)) {
        DWORD f = track.flags;
        clear_track_locked();
        queue_post(w->thread, w->hwnd, (f & TME_NONCLIENT) ? 0x02A2 /* WM_NCMOUSELEAVE */ : 0x02A3 /* WM_MOUSELEAVE */, 0, 0);
    }
    pthread_mutex_unlock(&track_lock);
}
static WINAPI [[gnu::noinline, gnu::cold]] BOOL track_mouse_query_cold(TRACKMOUSEEVENT_ *arg)
{
    TRACKMOUSEEVENT_ req = {};
    req.cbSize = sizeof(req);
    DWORD my_tid = (DWORD)tt_ensure_thread()->tid;
    {
        tt::ScopedLock l(track_lock);
        tt_window *tw = track.flags ? tt_window_get(track.hwnd) : nullptr;
        bool mine = tw && tw->thread && same_input_queue(my_tid, (DWORD)tw->thread->tid);
        req.dwFlags = mine ? track.flags : 0;
        req.hwndTrack = mine ? track.hwnd : NULL;
        req.dwHoverTime = (mine && (track.flags & TME_HOVER)) ? track.hover_ms : 0;
    }
    if (!tt_poke_copy(arg, &req, sizeof(req))) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    return TRUE;
}
static WINAPI [[gnu::noinline, gnu::cold]] UINT track_mouse_hover_default_cold(void)
{
    UINT hover_ht = 400;
    typedef BOOL (WINAPI *spi_t)(UINT, UINT, void *, UINT);
    static void *spi_s;
    if (auto pSpi = (spi_t)tt_cached_builtin(&spi_s, "user32", "SystemParametersInfoW"))
        pSpi(0x0066 /* SPI_GETMOUSEHOVERTIME */, 0, &hover_ht, 0);
    return hover_ht;
}
static WINAPI [[gnu::noinline, gnu::cold]] void hover_timer_locked_cold(HWND h, bool arm)
{
    hover_timer_locked(h, arm);
}
static WINAPI [[gnu::noinline, gnu::cold]] void track_post_leave_cold(tt_thread *th, HWND hw, DWORD want)
{
    queue_post(th, hw, (want & TME_NONCLIENT) ? 0x02A2 /* WM_NCMOUSELEAVE */ : 0x02A3 /* WM_MOUSELEAVE */, 0, 0);
}
static WINAPI [[gnu::noinline, gnu::cold]] HWND window_from_point_geom_cold(LONG x, LONG y)
{
    return window_from_point_geom(POINT{ x, y });
}
static WINAPI [[gnu::noinline, gnu::cold]] bool cursor_inside_cold(tt_window *w, bool nonclient)
{
    return cursor_inside(w, nonclient);
}
static WINAPI TT_NOSP BOOL tt_TrackMouseEvent(TRACKMOUSEEVENT_ *arg)
{
    DWORD cb = 0;
    if (__builtin_expect(!arg || !tt_peek_copy(&cb, &arg->cbSize, sizeof(cb)), 0)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    if (__builtin_expect(cb != sizeof *arg, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    TRACKMOUSEEVENT_ req;
    if (__builtin_expect(!tt_peek_copy(&req, arg, sizeof(req)), 0)) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    if (__builtin_expect((req.dwFlags & TME_QUERY) != 0, 0))
        return track_mouse_query_cold(arg);
    UINT hover_ht = 400;
    if (__builtin_expect((req.dwFlags & TME_HOVER) && !(req.dwFlags & TME_CANCEL), 0)) {
        if (req.dwHoverTime == 0 || req.dwHoverTime == 0xFFFFFFFF /* HOVER_DEFAULT */)
            hover_ht = track_mouse_hover_default_cold();
        else
            hover_ht = req.dwHoverTime;
    }
    tt::ScopedLock l(track_lock);
    tt_window *w = tt_window_get(req.hwndTrack);
    if (__builtin_expect(!w, 0)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (__builtin_expect((req.dwFlags & TME_CANCEL) != 0, 0)) {
        if (track.hwnd == req.hwndTrack) {
            if ((req.dwFlags & TME_HOVER) && (track.flags & TME_HOVER)) hover_timer_locked_cold(track.hwnd, false);
            DWORD nf = track.flags & ~(req.dwFlags & (TME_HOVER | TME_LEAVE));
            if (!(nf & (TME_HOVER | TME_LEAVE))) { nf = 0; track.hwnd = NULL; }
            if ((req.dwFlags & TME_LEAVE) || !nf) track.gen++;
            __atomic_store_n(&track.flags, nf, __ATOMIC_RELEASE);
        }
        return TRUE;
    }
    bool nonclient = (req.dwFlags & TME_NONCLIENT) != 0;
    bool inside;
    if (nonclient && __atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE) != NULL) {
        inside = false;
    } else if (__builtin_expect(!w->parent, 1)) {
        POINT cur = cursor_pos_get();
        LONG ox = w->rect.left + w->client.left;
        LONG oy = w->rect.top + w->client.top;
        LONG cx = cur.x - ox, cy = cur.y - oy;
        bool in_client = cx >= 0 && cx < (w->client.right - w->client.left) &&
                         cy >= 0 && cy < (w->client.bottom - w->client.top);
        inside = (in_client != nonclient) && (window_from_point_geom_cold(cur.x, cur.y) == w->hwnd);
    } else {
        inside = cursor_inside_cold(w, nonclient);
    }
    DWORD want = req.dwFlags & (TME_HOVER | TME_LEAVE | TME_NONCLIENT);
    if (!inside) {
        /* Win11: tracking a window the cursor is not in posts WM_MOUSELEAVE immediately without
         * disturbing an existing active track on another window (msg.c:15440). */
        if (track.hwnd == req.hwndTrack) {
            if ((track.flags & TME_HOVER) && track.hwnd) hover_timer_locked_cold(track.hwnd, false);
            __atomic_store_n(&track.flags, (DWORD)0, __ATOMIC_RELEASE);
            track.hwnd = NULL;
            track.gen++;
        }
        if (want & TME_LEAVE)
            track_post_leave_cold(w->thread, w->hwnd, want);
        return TRUE;
    }
    if (track.hwnd && track.hwnd != req.hwndTrack && (track.flags & TME_HOVER)) hover_timer_locked_cold(track.hwnd, false);
    DWORD nf = (track.hwnd == req.hwndTrack ? track.flags : 0) | want;
    if (!(nf & (TME_HOVER | TME_LEAVE))) nf = 0;
    if (nf) track.hwnd = req.hwndTrack;
    track.gen++;
    __atomic_store_n(&track.flags, nf, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* Dekker with track_motion: flags visible before cursor_pos_get() */
    if (__builtin_expect((want & TME_HOVER) != 0, 0)) {
        track.hover_ms = hover_ht;
        track.pt = cursor_pos_get();
        hover_timer_locked_cold(w->hwnd, true);
    }
    return TRUE;
}
void tt_user32::track_nc_leave_if_idle(HWND h)
{
    pthread_mutex_lock(&track_lock);
    if (!track.flags) {
        if (tt_window *w = tt_window_get(h); w && !w->destroyed && cursor_inside(w, true)) {
            track.hwnd = h;
            track.gen++;
            __atomic_store_n(&track.flags, (DWORD)(TME_NONCLIENT | TME_LEAVE), __ATOMIC_RELEASE);
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
        }
    }
    pthread_mutex_unlock(&track_lock);
}
UINT tt_double_click_time = 500;   /* SetDoubleClickTime (user32_more.cpp) */
WINAPI UINT tt_user32::tt_GetDoubleClickTime(void) { return __atomic_load_n(&tt_double_click_time, __ATOMIC_RELAXED); }
int tt_mouse_buttons_swapped = 0;   /* SM_SWAPBUTTON (user32_display.cpp) */
static WINAPI BOOL tt_SwapMouseButton(BOOL s)
{
    return __atomic_exchange_n(&tt_mouse_buttons_swapped, s ? 1 : 0, __ATOMIC_RELAXED) ? TRUE : FALSE;
}
/* SendInput: injected events take the path of real input (window messages, raw input, DirectInput) */
struct KEYBDINPUT_ { WORD wVk, wScan; DWORD dwFlags, time; ULONG_PTR dwExtraInfo; };
struct MOUSEINPUT_ { LONG dx, dy; DWORD mouseData, dwFlags, time; ULONG_PTR dwExtraInfo; };
struct INPUT_ { DWORD type; union { MOUSEINPUT_ mi; KEYBDINPUT_ ki; struct { DWORD uMsg; WORD l, h; } hi; }; };
static_assert(sizeof(INPUT_) == (TT_64 ? 40 : 28));
void tt_dinput_keyboard(unsigned dik, bool down);
void tt_dinput_keyboard_ex(unsigned raw_dik, unsigned vk_dik, bool down);
static tt::FiberVal<bool> in_remote_send_input;
static inline tt_window *local_root_window(HWND h)
{
    tt_window *w = tt_window_get(h);
    for (int d = 0; w && d < 64 && tt_is_child(w); d++) {
        tt_window *p = tt_window_get(w->parent);
        if (!p) break;
        w = p;
    }
    return w;
}
static inline uint32_t raw_desk_hash(tt_window *w)
{
    return tt_thread_has_teb() ? get_thread_desktop_hash(tt_ensure_thread()) : desktop_window_hash(w ? w->hwnd : active_hwnd);
}
static inline bool any_ll_key_eaten(uint8_t vk, DWORD scan, bool ext, bool down, bool sys, bool alt)
{
    if (hooked(WH_KEYBOARD_LL_) && ll_key_eaten(vk, scan, ext, down, sys, alt)) return true;
    return tt_shm_watch_has_other(2) && tt_xproc_ll_key_eaten(vk, scan, ext, down, sys, alt, in_send_input, (uint64_t)injected_extra);
}
static void inject_key(const KEYBDINPUT_ &k, bool synth_altgr = false)
{
    if (!in_remote_send_input.get() && !synth_altgr) {
        HWND rfg = NULL; pid_t rpid = 0;
        if (xproc_other_fg_active(&rfg, &rpid) && rpid > 0) {
            if (tt_xproc_send_input_key(rpid, rfg, k.wVk, k.wScan, k.dwFlags, k.time, (uint64_t)k.dwExtraInfo))
                return;
        }
    }
    bool up = k.dwFlags & 0x2 /* KEYEVENTF_KEYUP */, ext = k.dwFlags & 0x1 /* EXTENDEDKEY */;
    bool down = !up;
    tt_window *w = tt_window_get(focus_hwnd);
    if (!w) w = tt_window_get(active_hwnd);
    /* the two paths without a physical key make raw input too and no window messages under a
     * RIDEV_NOLEGACY keyboard (bug: they queued WM_KEYDOWN/UP directly, past both) */
    if ((k.dwFlags & 0x4 /* KEYEVENTF_UNICODE */) && (k.wVk == 0 || k.wVk == 0xE7 /* VK_PACKET */)) {
        WCHAR ch = (k.wVk == 0xE7) ? (WCHAR)(BYTE)k.wScan : (WCHAR)k.wScan;
        tt_emit_raw_key(0, false, 0xE7 /* VK_PACKET */, down, w ? w->hwnd : NULL);
        bool ctrl_now = (__atomic_load_n(&key_state[0x11], __ATOMIC_RELAXED) & 0x80) != 0;
        bool alt_now = (__atomic_load_n(&key_state[0x12], __ATOMIC_RELAXED) & 0x80) != 0;
        bool sys = alt_now && !ctrl_now;
        if (any_ll_key_eaten(0xE7, ch, false, down, sys, sys)) return;
        bool was = (__atomic_load_n(&key_state[0xE7], __ATOMIC_RELAXED) & 0x80) != 0;
        set_key_state(0xE7, down);
        if (sys) __atomic_store_n(&alt_alone, false, __ATOMIC_RELAXED);
        tt_window *f = tt_window_get(focus_hwnd);
        if (!f) f = w;
        if (!f || raw_nolegacy(raw_kbd_rt)) return;
        LPARAM lp = 1 | ((LPARAM)(alt_now ? 1 : 0) << 29) | ((LPARAM)(was ? 1 : 0) << 30) | ((LPARAM)(down ? 0 : 1) << 31);
        UINT km = down ? (sys ? WM_SYSKEYDOWN : WM_KEYDOWN) : (sys ? WM_SYSKEYUP : WM_KEYUP);
        uint64_t xc = down ? key_chars_pack(&ch, 1, false, sys) : 0;
        if (tt_xembed_route_key(focus_hwnd, km, 0xE7, lp, xc)) return;   /* the focus is in a child of another process */
        queue_input(f->thread, f->hwnd, km, 0xE7, lp, false, xc);
        return;
    }
    HANDLE hkl = w ? thread_hkl_of(w->thread) : (tt_thread_has_teb() ? thread_hkl_of(tt_ensure_thread()) : NULL);
    if (k.dwFlags & 0x8 /* KEYEVENTF_SCANCODE */) {
        int evdev = -1;
        uint8_t sc = (uint8_t)k.wScan;
        for (int i = 0; i < 256 && evdev < 0; i++) { uint8_t s; bool x; if (tt_kbd_scan((uint32_t)i, &s, &x) && s == sc && x == ext && tt_kbd_vk(hkl, (uint32_t)i)) evdev = i; }
        if (evdev >= 0) {
            uint8_t vk = tt_kbd_vk(hkl, (uint32_t)evdev);
            if (vk == 0xA1 && !ext) {
                /* KEYEVENTF_SCANCODE for 0x36 without EXTENDEDKEY: hook sees VK_RSHIFT, state sets VK_LSHIFT */
                tt_emit_raw_key(sc, false, 0x10, down, w ? w->hwnd : NULL);
                if (any_ll_key_eaten(0xA1, sc, false, down, false, false)) return;
                bool was = (__atomic_load_n(&key_state[0x10], __ATOMIC_RELAXED) & 0x80) != 0;
                set_key_state(0xA0, down);
                tt_window *f = tt_window_get(focus_hwnd);
                if (!f) f = w;
                if (f && !raw_nolegacy(raw_kbd_rt)) {
                    LPARAM lp = 1 | ((LPARAM)sc << 16) | ((LPARAM)(was ? 1 : 0) << 30) | ((LPARAM)(down ? 0 : 1) << 31);
                    if (!tt_xembed_route_key(focus_hwnd, down ? WM_KEYDOWN : WM_KEYUP, 0x10, lp, 0))
                        queue_input(f->thread, f->hwnd, down ? WM_KEYDOWN : WM_KEYUP, 0x10, lp, false, 0);
                }
                return;
            }
            bool was = (__atomic_load_n(&key_state[vk], __ATOMIC_RELAXED) & 0x80) != 0;
            key_input(w, (uint32_t)evdev, down, 0, down && was, 0);
            return;
        }
        if (k.wVk && k.wVk < 256) tt_emit_raw_key((uint8_t)k.wScan, ext, (uint8_t)k.wVk, down, w ? w->hwnd : NULL);
        if (k.wVk && k.wVk < 256 &&
            any_ll_key_eaten((uint8_t)k.wVk, k.wScan, ext, down, false, (__atomic_load_n(&key_state[0x12], __ATOMIC_RELAXED) & 0x80) != 0)) return;
        if (k.wVk && k.wVk < 256) set_key_state((uint8_t)k.wVk, down);
        LPARAM lp = 1 | ((LPARAM)k.wScan << 16) | (up ? ((LPARAM)3 << 30) : 0);
        if (w && k.wVk && !raw_nolegacy(raw_kbd_rt) && !tt_xembed_route_key(focus_hwnd, up ? WM_KEYUP : WM_KEYDOWN, k.wVk, lp, 0))
            queue_input(w->thread, w->hwnd, up ? WM_KEYUP : WM_KEYDOWN, k.wVk, lp);
        return;
    }

    /* Virtual-key SendInput: preserve caller-supplied wScan and extended flag, and match
     * Windows' modifier rules between WH_KEYBOARD_LL, key_state[], and WM_(SYS)KEY*. */
    WORD wvk = k.wVk;
    if (!wvk || wvk >= 256) return;
    uint8_t hook_vk = (uint8_t)wvk;
    uint8_t state_vk = (uint8_t)wvk;
    if (wvk == 0x10) { hook_vk = 0xA0; state_vk = ext ? 0xA1 : 0xA0; }
    else if (wvk == 0xA0) { state_vk = ext ? 0xA1 : 0xA0; }
    else if (wvk == 0xA1) { state_vk = 0xA1; }
    else if (wvk == 0x11) { hook_vk = ext ? 0xA3 : 0xA2; state_vk = hook_vk; }
    else if (wvk == 0xA2 || wvk == 0xA3) { state_vk = ext ? 0xA3 : 0xA2; }
    else if (wvk == 0x12) { hook_vk = ext ? 0xA5 : 0xA4; state_vk = hook_vk; }
    else if (wvk == 0xA4 || wvk == 0xA5) { state_vk = ext ? 0xA5 : 0xA4; }

    auto gen_vk = [](uint8_t v) -> uint8_t {
        return (v == 0xA0 || v == 0xA1) ? 0x10 : (v == 0xA2 || v == 0xA3) ? 0x11 : (v == 0xA4 || v == 0xA5) ? 0x12 : v;
    };
    uint8_t msg_vk = gen_vk(state_vk);
    if (state_vk == 0xA5 && (down ? tt_kbd_altgr(hkl) : __atomic_load_n(&altgr_ctrl, __ATOMIC_RELAXED))) {
        __atomic_store_n(&altgr_ctrl, down, __ATOMIC_RELAXED);
        KEYBDINPUT_ ck = {};
        ck.wVk = 0xA2; ck.wScan = 0x1D; ck.dwFlags = down ? 0 : 0x2;
        inject_key(ck, true);
    }
    bool ll_ext = ext || (hook_vk == 0xA1);
    bool msg_ext = (msg_vk == 0x10) ? false : ext;
    uint8_t scan = (uint8_t)k.wScan;

    unsigned vk_dik = 0;
    int evdev = tt_kbd_evdev(hkl, state_vk, ext);
    if (evdev >= 0) {
        uint8_t psc = 0; bool pex = false;
        if (tt_kbd_scan((uint32_t)evdev, &psc, &pex)) vk_dik = tt_evdev_to_dik((uint32_t)evdev, psc, pex);
    }
    unsigned raw_dik = scan ? ((state_vk == 0x13 /* VK_PAUSE */ && scan == 0x45 && !ext) ? 0xC5u : (unsigned)(scan | (ext ? 0x80u : 0u))) : 0u;
    if (raw_dik || vk_dik) {
        bool was_ev = (__atomic_load_n(&key_state[state_vk], __ATOMIC_RELAXED) & 0x80) != 0;
        if (!down || !was_ev) tt_dinput_keyboard_ex(raw_dik, vk_dik, down);
    }
    tt_emit_raw_key(scan, msg_ext, msg_vk, down, w ? w->hwnd : NULL);

    bool ctrl_now = (__atomic_load_n(&key_state[0x11], __ATOMIC_RELAXED) & 0x80) != 0;
    bool alt_now = (__atomic_load_n(&key_state[0x12], __ATOMIC_RELAXED) & 0x80) != 0;
    bool hook_alt = (msg_vk == 0x12) ? (down && !ctrl_now)
                  : (msg_vk == 0x11) ? (!down && alt_now)
                  : (alt_now && !ctrl_now);
    bool hook_sys = hook_alt || msg_vk == 0x79;
    if (any_ll_key_eaten(hook_vk, scan, ll_ext, down, hook_sys, hook_alt)) return;

    bool was = (__atomic_load_n(&key_state[msg_vk], __ATOMIC_RELAXED) & 0x80) != 0;
    set_key_state(state_vk, down);
    /* Releasing one Shift/Ctrl/Alt while the other side is still held does not emit WM_KEYUP for Shift */
    if (!down && msg_vk == 0x10 && (__atomic_load_n(&key_state[0x10], __ATOMIC_RELAXED) & 0x80)) return;
    bool alt_after = (__atomic_load_n(&key_state[0x12], __ATOMIC_RELAXED) & 0x80) != 0;
    bool ctrl_after = (__atomic_load_n(&key_state[0x11], __ATOMIC_RELAXED) & 0x80) != 0;
    bool sys = (msg_vk == 0x12) ? (down ? !ctrl_after : __atomic_load_n(&alt_alone, __ATOMIC_RELAXED))
             : (msg_vk == 0x11) ? (!down && alt_after)
             : ((alt_after && !ctrl_after) || msg_vk == 0x79);
    if (msg_vk != 0x12) { if (sys) __atomic_store_n(&alt_alone, false, __ATOMIC_RELAXED); }
    else if (!down) __atomic_store_n(&alt_alone, false, __ATOMIC_RELAXED);
    else if (sys) __atomic_store_n(&alt_alone, true, __ATOMIC_RELAXED);
    if (down && !synth_altgr && hotkey_pressed(state_vk, was)) return;

    tt_window *f = tt_window_get(focus_hwnd);
    if (!f) f = w;
    if (!f || raw_nolegacy(raw_kbd_rt)) return;

    uint64_t xc = 0;
    if (down && !synth_altgr) {
        WCHAR c[2]; bool dead = false;
        uint8_t ksnap[256];
        for (int i = 0; i < 256; i++) ksnap[i] = __atomic_load_n(&key_state[i], __ATOMIC_RELAXED);
        int n = evdev >= 0 ? tt_kbd_key_chars(hkl, (uint32_t)evdev, msg_vk, ksnap, c, &dead) : 0;
        if (n > 0) {
            if (dead) {
                WCHAR prev = __atomic_exchange_n(&input_dead, (WCHAR)0, __ATOMIC_ACQ_REL);
                if (prev) { WCHAR both[2] = { prev, c[0] }; xc = key_chars_pack(both, 2, false, sys); }
                else { __atomic_store_n(&input_dead, c[0], __ATOMIC_RELEASE); xc = key_chars_pack(c, 1, true, sys); }
            } else if (WCHAR d = __atomic_exchange_n(&input_dead, (WCHAR)0, __ATOMIC_ACQ_REL)) {
                WCHAR comp = (n == 1) ? tt_kbd_compose(d, c[0]) : 0;
                if (comp) xc = key_chars_pack(&comp, 1, false, sys);
                else { WCHAR all[3] = { d, c[0], n > 1 ? c[1] : (WCHAR)0 }; xc = key_chars_pack(all, n + 1, false, sys); }
            } else {
                xc = key_chars_pack(c, n, false, sys);
            }
        }
    }
    LPARAM lp = 1 | ((LPARAM)scan << 16) | ((LPARAM)(msg_ext ? 1 : 0) << 24)
              | ((LPARAM)(alt_after ? 1 : 0) << 29) | ((LPARAM)(was ? 1 : 0) << 30) | ((LPARAM)(down ? 0 : 1) << 31);
    UINT km = down ? (sys ? WM_SYSKEYDOWN : WM_KEYDOWN) : (sys ? WM_SYSKEYUP : WM_KEYUP);
    if (tt_xembed_route_key(focus_hwnd, km, msg_vk, lp, xc)) return;
    queue_input(f->thread, f->hwnd, km, msg_vk, lp, false, xc);
}
extern "C" {
void tt_shm_cursor_publish(LONG x, LONG y);
void tt_shm_cursor_sync(POINT *out);
void tt_shm_clip_sync(void);
}
static POINT compute_mouse_dest(const MOUSEINPUT_ &m, POINT cur)
{
    DWORD f = m.dwFlags;
    if (!((f & 0x1) && ((f & 0x8000) || m.dx || m.dy))) return cur;
    if (f & 0x8000 /* ABSOLUTE */) {
        RECT r;
        if (f & 0x4000 /* VIRTUALDESK */) {
            r.left = r.top = 0x7FFFFFFF; r.right = r.bottom = -0x7FFFFFFF - 1;
            for (int i = 0; i < tt_wl_monitor_count(); i++) {
                RECT mr = monitor_rect(i);
                if (mr.left < r.left) r.left = mr.left;
                if (mr.top < r.top) r.top = mr.top;
                if (mr.right > r.right) r.right = mr.right;
                if (mr.bottom > r.bottom) r.bottom = mr.bottom;
            }
        } else r = monitor_rect(0);
        return { r.left + (LONG)(((long long)m.dx * (r.right - r.left) + 32768) / 65536),
                 r.top + (LONG)(((long long)m.dy * (r.bottom - r.top) + 32768) / 65536) };
    }
    return { cur.x + m.dx, cur.y + m.dy };
}
static void inject_mouse(const MOUSEINPUT_ &m)
{
    DWORD f = m.dwFlags;
    tt_window *w = tt_window_get(capture_hwnd);
    bool have_pre = false;
    POINT pre_cur = {}, pre_dst = {};
    tt_window *pre_root = nullptr;
    if (!in_remote_send_input.get() && !w) {
        bool has_btn_or_wheel = (f & (0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x800 | 0x1000)) != 0;
        tt_shm_cursor_sync(&pre_cur);
        pre_dst = compute_mouse_dest(m, pre_cur);
        HWND local_under = tt_thread_has_teb() ? window_from_point(pre_dst) : window_from_point_geom(pre_dst);
        pre_root = local_under ? (tt_thread_has_teb() ? tt_window_get(tt_GetAncestor(local_under, 2 /* GA_ROOT */)) : local_root_window(local_under)) : nullptr;
        bool local_topmost = pre_root && (pre_root->exstyle & 0x8u /* WS_EX_TOPMOST */) != 0;
        HWND rfg = NULL; pid_t rpid = 0;
        bool other_fg = xproc_other_fg_active(&rfg, &rpid) && rpid > 0;
        bool did_xproc = false;
        if (other_fg) {
            bool rfg_can_beat_local = true;
            if (local_topmost) {
                tt_xwin_info xi = {};
                rfg_can_beat_local = tt_xwin_query(rfg, &xi) && xi.visible && (xi.exstyle & 0x8u) != 0;
            }
            bool req_hit = (local_under != NULL) || has_btn_or_wheel;
            if (rfg_can_beat_local) {
                did_xproc = true;
                if (tt_xproc_send_input_mouse(rpid, rfg, m.dx, m.dy, m.mouseData, f, m.time, (uint64_t)m.dwExtraInfo, pre_dst.x, pre_dst.y, req_hit))
                    return;
            }
        }
        if (has_btn_or_wheel && !local_under) {
            did_xproc = true;
            if (tt_xproc_send_input_mouse_any(rpid, m.dx, m.dy, m.mouseData, f, m.time, (uint64_t)m.dwExtraInfo, pre_dst.x, pre_dst.y))
                return;
            if (other_fg &&
                tt_xproc_send_input_mouse(rpid, rfg, m.dx, m.dy, m.mouseData, f, m.time, (uint64_t)m.dwExtraInfo, pre_dst.x, pre_dst.y, false))
                return;
        }
        have_pre = !did_xproc;
    }
    bool did_move = (f & 0x1 /* MOUSEEVENTF_MOVE */) && ((f & 0x8000 /* ABSOLUTE */) || m.dx || m.dy);
    if (did_move) {
        POINT cur, dst;
        if (have_pre) {
            cur = pre_cur;
            dst = pre_dst;
        } else {
            tt_shm_cursor_sync(&cur);
            dst = compute_mouse_dest(m, cur);
        }
        tt_shm_clip_sync();
        LONG nx = dst.x, ny = dst.y;
        LONG ddx = (f & 0x8000) ? nx - cur.x : m.dx, ddy = (f & 0x8000) ? ny - cur.y : m.dy;
        if (!w) {
            if (have_pre) {
                w = (pre_root && !pre_root->destroyed) ? pre_root : nullptr;
            } else {
                POINT np = { nx, ny };
                HWND under = tt_thread_has_teb() ? window_from_point(np) : window_from_point_geom(np);
                if (under) w = tt_thread_has_teb() ? tt_window_get(tt_GetAncestor(under, 2 /* GA_ROOT */)) : local_root_window(under);
            }
            HWND rfg = NULL;
            if (!in_remote_send_input.get() && w && xproc_other_fg_active(&rfg)) {
                tt_xwin_info xi = {};
                if (tt_xwin_query(rfg, &xi) && xi.visible &&
                    nx >= xi.window.left && nx < xi.window.right && ny >= xi.window.top && ny < xi.window.bottom &&
                    ((xi.exstyle & 0x8u /* WS_EX_TOPMOST */) || !(w->exstyle & 0x8u)))
                    w = nullptr;
            }
        }   /* the window under the cursor */
        if (!(f & (0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100)))
            pointer_record_mouse(w ? w->hwnd : nullptr, { nx, ny }, 0x1u);
        if (w) { LONG ox, oy; surface_origin(w, &ox, &oy); tt_user_on_pointer_motion(w, nx - ox, ny - oy); }
        else if (!((hooked(WH_MOUSE_LL_) && ll_mouse_eaten(WM_MOUSEMOVE, { nx, ny }, 0)) ||
                   (tt_shm_watch_has_other(3) && tt_xproc_ll_mouse_eaten(WM_MOUSEMOVE, nx, ny, 0, in_send_input, (uint64_t)injected_extra)))) {
            pthread_mutex_lock(&input_state_lock);
            vcur_x = nx; vcur_y = ny; clamp_clip();
            cursor_pos_store((LONG)vcur_x, (LONG)vcur_y);
            pthread_mutex_unlock(&input_state_lock);
            track_motion();
        }
        POINT after = cursor_pos_get();
        if (after.x != cur.x || after.y != cur.y) tt_shm_cursor_publish(after.x, after.y);
        tt_dinput_mouse_move(ddx, ddy);
        if (ddx || ddy) {
            bool local_fg_consumed = raw_foreground_active() && raw_on(raw_mouse_rt);
            USHORT rflags = (f & 0x8000u) ? (USHORT)(1u /* MOUSE_MOVE_ABSOLUTE */ | ((f & 0x4000u) ? 2u /* MOUSE_VIRTUAL_DESKTOP */ : 0u)) : 0u;
            bool remote_fg_consumed = xproc_broadcast_raw_mouse((f & 0x8000) ? m.dx : ddx, (f & 0x8000) ? m.dy : ddy,
                                                                rflags, in_send_input, (ULONG)injected_extra,
                                                                local_fg_consumed, raw_desk_hash(w));
            if (raw_on(raw_mouse_rt)) {
                RAWINPUT ri = { 0, sizeof(RAWINPUT), NULL, 0, { 0 } };
                ri.d.mouse.usFlags = rflags;
                ri.d.mouse.lLastX = (f & 0x8000) ? m.dx : ddx; ri.d.mouse.lLastY = (f & 0x8000) ? m.dy : ddy;
                post_raw(&ri, remote_fg_consumed);
            }
        }
    }
    if (!w) {
        if (!did_move && have_pre) {
            w = (pre_root && !pre_root->destroyed) ? pre_root : nullptr;
        } else {
            POINT cp = cursor_pos_get();
            HWND under = tt_thread_has_teb() ? window_from_point(cp) : window_from_point_geom(cp);
            if (under) w = tt_thread_has_teb() ? tt_window_get(tt_GetAncestor(under, 2 /* GA_ROOT */)) : local_root_window(under);
        }
    }
    if (!w) { pthread_mutex_lock(&input_state_lock); w = pointer_window; pthread_mutex_unlock(&input_state_lock); }
    if (!w) w = tt_window_get(active_hwnd);
    if (f & (0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100))
        pointer_record_mouse(w ? w->hwnd : nullptr, cursor_pos_get(), f, m.mouseData);
    static const struct { DWORD flag; uint32_t button; bool down; } buttons[] = {
        { 0x2, 0x110, true }, { 0x4, 0x110, false }, { 0x8, 0x111, true }, { 0x10, 0x111, false }, { 0x20, 0x112, true }, { 0x40, 0x112, false } };
    for (auto &b : buttons) if (f & b.flag) tt_user_on_pointer_button(w, b.button, b.down);
    if (f & (0x80 | 0x100)) {                                /* XBUTTONDOWN / XBUTTONUP: mouseData says which */
        if (m.mouseData & 1) tt_user_on_pointer_button(w, 0x113, f & 0x80);
        if (m.mouseData & 2) tt_user_on_pointer_button(w, 0x114, f & 0x80);
    }
    if (f & 0x800) tt_user_on_pointer_axis(w, false, (int)m.mouseData);
    if (f & 0x1000) tt_user_on_pointer_axis(w, true, (int)m.mouseData);
}
template <class Fn>
static inline __attribute__((always_inline)) void with_remote_send_input(uint64_t extra, Fn &&fn)
{
    if (tt_thread_has_teb()) {
        bool prev_in = false, prev_rem = false;
        ULONG_PTR prev_extra = 0;
        tt::UnwindUndo on_flags([&] {
            prev_in = in_send_input; prev_rem = in_remote_send_input.get();
            return (void *)(uintptr_t)((prev_in ? 1u : 0u) | (prev_rem ? 2u : 0u));
        }, [](void *p) {
            uintptr_t v = (uintptr_t)p;
            in_send_input = (v & 1u) != 0;
            in_remote_send_input.set((v & 2u) != 0);
        });
        tt::UnwindUndo on_extra([&] { return (void *)(prev_extra = injected_extra); }, [](void *p) { injected_extra = (ULONG_PTR)p; });
        in_send_input = true;
        in_remote_send_input.set(true);
        injected_extra = (ULONG_PTR)extra;
        fn();
        on_extra.back();
        in_send_input = prev_in;
        in_remote_send_input.set(prev_rem);
        injected_extra = prev_extra;
        return;
    }
    bool prev_in = in_send_input, prev_rem = in_remote_send_input.get();
    ULONG_PTR prev_extra = injected_extra;
    in_send_input = true;
    in_remote_send_input.set(true);
    injected_extra = (ULONG_PTR)extra;
    fn();
    in_send_input = prev_in;
    in_remote_send_input.set(prev_rem);
    injected_extra = prev_extra;
}
extern "C" bool tt_user_remote_send_input_key(HWND target, WORD vk, WORD scan, DWORD flags, DWORD time_ms, uint64_t extra)
{
    if (!tt_window_get(focus_hwnd) && !tt_window_get(active_hwnd) && (!target || !tt_window_get(target)))
        return false;
    note_input();
    KEYBDINPUT_ ki = { vk, scan, flags, time_ms, (ULONG_PTR)extra };
    with_remote_send_input(extra, [&] { inject_key(ki); });
    return true;
}
extern "C" bool tt_user_remote_send_input_mouse(HWND target, LONG dx, LONG dy, DWORD data, DWORD flags, DWORD time_ms,
                                                uint64_t extra, LONG tx, LONG ty, bool require_hit)
{
    tt_window *cap = tt_window_get(capture_hwnd);
    HWND hit = window_from_point_geom(POINT{ tx, ty });
    if (require_hit && !cap && !hit) return false;
    if (!cap && !hit && !tt_window_get(active_hwnd) && (!target || !tt_window_get(target))) return false;
    note_input();
    /* Sync shared cursor before injecting so button/wheel lands at sender's SetCursorPos coords */
    POINT cur;
    tt_shm_cursor_sync(&cur);
    MOUSEINPUT_ mi = { dx, dy, data, flags, time_ms, (ULONG_PTR)extra };
    with_remote_send_input(extra, [&] { inject_mouse(mi); });
    return true;
}
static UINT send_input_impl(UINT n, const INPUT_ *in)
{
    if (__builtin_expect(__atomic_load_n(&tt_user32::has_custom_desktop, __ATOMIC_ACQUIRE), 0) &&
        !tt_user32::thread_on_input_desktop()) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0; }
    /* Win11 refuses the whole batch when any entry is INPUT_HARDWARE, before injecting (user32:input:5753) */
    for (UINT i = 0; i < n; i++)
        if (in[i].type == 2 /* INPUT_HARDWARE */) { tt_set_last_error(120 /* ERROR_CALL_NOT_IMPLEMENTED */); return 0; }
    note_input();
    bool prev_in = false;
    ULONG_PTR prev_extra = 0;
    tt::UnwindUndo on_in([&] { return (void *)(uintptr_t)(prev_in = in_send_input); }, [](void *p) { in_send_input = p != nullptr; });
    tt::UnwindUndo on_extra([&] { return (void *)(prev_extra = injected_extra); }, [](void *p) { injected_extra = (ULONG_PTR)p; });
    in_send_input = true;
    for (UINT i = 0; i < n; i++) {
        if (in[i].type == 1 /* INPUT_KEYBOARD */) { injected_extra = in[i].ki.dwExtraInfo; inject_key(in[i].ki); }
        else if (in[i].type == 0 /* INPUT_MOUSE */) { injected_extra = in[i].mi.dwExtraInfo; inject_mouse(in[i].mi); }
    }
    on_extra.back();
    in_send_input = prev_in;
    injected_extra = prev_extra;
    return n;
}
static WINAPI UINT tt_SendInput(UINT n, INPUT_ *in, int sz)
{
    if (!n || sz != (int)sizeof(INPUT_)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    size_t total = 0;
    NTSTATUS pst = 0;
    if (!in || __builtin_mul_overflow((size_t)n, sizeof(INPUT_), &total) || !tt_probe_read_range(in, total, &pst)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return 0;
    }
    if (n <= 16) {
        INPUT_ sbo[16];
        if (!tt_peek_copy(sbo, in, total)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
        return send_input_impl(n, sbo);
    }
    INPUT_ *heap = (INPUT_ *)malloc(total);
    if (!heap) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!tt_peek_copy(heap, in, total)) {
        free(heap);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return 0;
    }
    tt::UnwindUndo free_snap(heap, free);
    UINT r = send_input_impl(n, heap);
    free_snap.end();
    free(heap);
    return r;
}
static WINAPI void tt_keybd_event(BYTE vk, BYTE scan, DWORD f, ULONG_PTR e)
{
    INPUT_ i = {}; i.type = 1; i.ki.wVk = vk; i.ki.wScan = scan; i.ki.dwFlags = f; i.ki.dwExtraInfo = e;
    send_input_impl(1, &i);
}
static WINAPI void tt_mouse_event(DWORD f, DWORD x, DWORD y, DWORD d, ULONG_PTR e)
{
    INPUT_ i = {}; i.type = 0; i.mi.dx = (LONG)x; i.mi.dy = (LONG)y; i.mi.mouseData = d; i.mi.dwFlags = f; i.mi.dwExtraInfo = e;
    send_input_impl(1, &i);
}
static WINAPI BOOL tt_BlockInput(BOOL b)
{
    DWORD tid = tt_thread_has_teb() ? (DWORD)tt_current()->tid : 1u;
    if (!tid) tid = 1u;
    if (b) {
        DWORD expected = 0;
        if (__atomic_compare_exchange_n(&tt_block_input_owner_tid, &expected, tid, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return TRUE;
        if (expected != tid) tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    DWORD owner = __atomic_load_n(&tt_block_input_owner_tid, __ATOMIC_ACQUIRE);
    if (owner == 0) return TRUE;
    if (owner != tid) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    __atomic_compare_exchange_n(&tt_block_input_owner_tid, &owner, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    return TRUE;
}

TT_EXPORTS("user32", user32_testhooks_rawinput, TT_X(TitaniaTestQueues), TT_X(TitaniaTestSlept), TT_X(TitaniaTestXwinSteal), TT_X(TitaniaXmTest))
TT_EXPORTS("user32", user32_rawinput, TT_X(RegisterRawInputDevices), TT_X(GetRawInputData), TT_X(GetRawInputBuffer), TT_X(GetRawInputDeviceList),
    TT_X(GetRawInputDeviceInfoW), TT_X(GetRawInputDeviceInfoA), TT_X(GetRegisteredRawInputDevices), TT_X(DefRawInputProc), TT_X(TrackMouseEvent),
    TT_X(GetDoubleClickTime), TT_X(SwapMouseButton), TT_X(mouse_event), TT_X(keybd_event), TT_X(SendInput), TT_X(BlockInput))
