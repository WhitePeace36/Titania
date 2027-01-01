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
 *                                    flags: 1 LED, 2 motors} (OpenXinput's InSetState_t, XInput 1.4's request); longer
 *                                    requests (GameInput: 9) are read as those 5 bytes, the rest is ignored (unverified:
 *                                    no GameInput probe has sent one yet)
 *   WAIT_GUIDE_BUTTON    0x8000A014  in 3; out 29 (the state); pends until the guide button is down
 *   GET_BATTERY_INFO     0x8000E018  in 4 {WORD version, BYTE index, BYTE device type}; out 4 {WORD version,
 *                                    BYTE battery type, BYTE level}
 *   POWER_DOWN           0x8000A01C  in 3
 *   WAIT_FOR_INPUT       0x8000E3AC  in 4 {WORD version, BYTE index, BYTE 0}; out 29; pends until the state
 *                                    differs from the last one this handle returned
 *   0x8000E388           in 4 {WORD 0x103, BYTE index, ...}, out 24: GameInput's wait for a system-button
 *                                    event (layout not public): pends until cancelled or unplugged, never
 *                                    succeeds (so nothing is written to its out buffer)
 * Every device is one pad (index 0). Errors: ERROR_INVALID_PARAMETER (buffer sizes, versions),
 * ERROR_DEVICE_NOT_CONNECTED (index not 0, unplugged), ERROR_ACCESS_DENIED (the code's access bits against the
 * handle's), ERROR_INVALID_FUNCTION (other codes).
 * Waits, as for any driver's I/O on Windows: on a handle without FILE_FLAG_OVERLAPPED the call blocks until its
 * condition holds or the pad goes; CancelSynchronousIo (the thread) and CancelIoEx(handle, NULL) end it with
 * ERROR_OPERATION_ABORTED. Closing the handle does not (Windows' CloseHandle waits for a synchronous handle's I/O).
 * On an overlapped handle the wait pends, also through NtDeviceIoControlFile (STATUS_PENDING; the IO_STATUS_BLOCK,
 * event, APC or completion port get the result); CancelIo/CancelIoEx, the last CloseHandle and the exit of the
 * issuing thread (unless the handle is bound to a completion port) cancel it.
 */
#include "hid.h"
#include "nt_io.h"
#include "iocp_post.h"
#include "joystick.h"
#include "util/completing.h"
#include "util/apc_hold.h"
#include "util/code_ptr.h"
#include "util/io_closed.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <vector>

extern bool tt_process_is_shutting_down(void);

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

/* an NtDeviceIoControlFile request on an overlapped handle: where its result goes */
struct xusb_nt { void *io; tt_object *ev; void (WINAPI *apc)(void *, void *, ULONG); void *apc_ctx; };
struct tt_xusbh {
    uint32_t joy;
    tt_object *obj;                  /* not owned: the handle owns us */
    bool rd, wr;
    bool have_last; uint32_t last;   /* the packet number this handle last returned (WAIT_FOR_INPUT) */
    /* ov: the OVERLAPPED, or the IO_STATUS_BLOCK of an NtDeviceIoControlFile request (nt: its event, APC; references
     * to the event and, for an APC, the issuing thread's object) */
    struct pend { void *ov; uint8_t *out; DWORD out_len; WORD ver; Wait w; uint64_t issuer; bool is_nt; xusb_nt nt; tt_object *thread; bool busy = false; };
    std::vector<pend> pending;
    struct sync { tt_object *obj; tt_xusbh *h; uint64_t issuer; bool cancelled; bool linked; int refs; sync *next_drop; };   /* heap-allocated refcounted synchronous wait */
    std::vector<sync *> syncs;
    tt_completing completing;
};

namespace {
/* lock order: xs.lock is never held while calling the joystick API (whose listeners run under its lock);
 * the listener only touches wake */
struct {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t drain_cond = PTHREAD_COND_INITIALIZER;
    std::vector<tt_xusbh *> handles;
    struct { uint32_t joy; BYTE led; } leds[16];   /* LED patterns set with SET_STATE, by joystick id */
    int nleds;
    bool worker;
    pthread_mutex_t wake = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
    uint64_t gen;                    /* bumped by every input report and hotplug event (and cancellations) */
    bool listening;
    int open;                        /* handles (atomic): thread exits skip the lock while there are none */
    tt_xusbh::sync *deferred_syncs;  /* sync nodes dropped inside at_end=true sync_undo; drained off-lock */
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

struct nt_apc { void (WINAPI *fn)(void *, void *, ULONG); void *ctx, *io; };
WINAPI void nt_apc_tramp(ULONG_PTR a)
{
    nt_apc p = *(nt_apc *)a;
    free((void *)a);
    if (p.fn && tt_code_callable((const void *)p.fn)) p.fn(p.ctx, p.io, 0);
}
/* a pending request ends (any thread, no TEB access); sync_success: it succeeded at once (no packet for a handle with
 * FILE_SKIP_COMPLETION_PORT_ON_SUCCESS) */
void xusb_clear_busy(tt_object *o, bool busy)
{
    if (!busy || !o) return;
    tt_obj_lock(o);
    if (__atomic_sub_fetch(&o->nt_busy, 1u, __ATOMIC_ACQ_REL) == 0) tt_obj_wake_locked(o);
    tt_obj_unlock(o);
}
void complete(tt_object *o, const tt_xusbh::pend &p, DWORD status, ULONG_PTR n, bool sync_success = false)
{
    if (!p.is_nt) {
        tt_overlapped_complete(o, p.ov, status, n, sync_success);
        xusb_clear_busy(o, p.busy);
        return;
    }
    ULONG_PTR *io = (ULONG_PTR *)p.ov;   /* IO_STATUS_BLOCK { Status (pointer-sized), Information } */
    /* the port before the status says done, as tt_overlapped_complete: then io is the program's again (it may be an
     * OVERLAPPED whose next request binds the handle to a port) */
    tt_object *port = nullptr;
    ULONG_PTR key = 0;
    if (!(p.nt.apc && p.thread) && p.nt.apc_ctx && !(sync_success && (__atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & 1)))
        tt_iocp_load_binding(o, &port, &key);
    tt_thread *t = p.nt.apc && p.thread ? p.thread->u.thread.t : nullptr;
    struct tt_apc *a = tt_apc_hold(t, nt_apc_tramp, nt_apc{ p.nt.apc, p.nt.apc_ctx, p.ov });
    tt_iocp_announce(port);
    if (tt_poke(&io[1], n)) tt_poke<true>(&io[0], (ULONG_PTR)status);
    /* GetOverlappedResult(TRUE) on io as an OVERLAPPED (kernel32's DeviceIoControl on Windows) sleeps on it */
    tt_ov_wake_if_needed(p.ov);
    xusb_clear_busy(o, p.busy);
    if (p.nt.ev) { tt_event_set(p.nt.ev); tt_object_release(p.nt.ev); }
    tt_apc_let_go(t, a);
    if (port) tt_iocp_post_announced(port, key, p.nt.apc_ctx, status, n);
    if (p.thread) tt_object_release(p.thread);
}
void wake_all() { pthread_mutex_lock(&xs.wake); xs.gen++; pthread_cond_broadcast(&xs.cond); pthread_mutex_unlock(&xs.wake); }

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
        for (tt_xusbh *h : xs.handles)
            if (!h->pending.empty() && tt::try_vec_grow(joys, joys.size() + 1u)) joys.push_back(h->joy);
        pthread_mutex_unlock(&xs.lock);
        std::vector<std::pair<bool, tt_joy_pad>> st;
        if (!tt::try_vec_grow(st, joys.size())) continue;
        st.resize(joys.size());
        for (size_t i = 0; i < joys.size(); i++) st[i].first = tt_joy_gamepad(joys[i], &st[i].second);
        /* Collect ready completions under xs.lock (pinning h->obj), then complete outside xs.lock */
        struct ReadyItem { tt_object *obj; tt_xusbh *h; tt_xusbh::pend p; DWORD status; DWORD n; uint8_t data[32]; };
        std::vector<ReadyItem> ready;
        pthread_mutex_lock(&xs.lock);
        for (tt_xusbh *h : xs.handles) {
            size_t k = 0;
            while (k < joys.size() && joys[k] != h->joy) k++;
            if (k == joys.size()) continue;
            bool ok = st[k].first;
            const tt_joy_pad &s = st[k].second;
            size_t pw = 0;
            for (size_t i = 0; i < h->pending.size(); i++) {
                tt_xusbh::pend p = h->pending[i];
                /* (a system-event wait never succeeds: no 29-byte state into its 24-byte buffer, whatever wait_done says) */
                if (!wait_done(h, p.w, ok, s) || (ok && p.w == W_EVENT) ||
                    !tt::try_vec_grow(ready, ready.size() + 1u) || !tt_object_try_ref(h->obj)) {
                    if (pw != i) h->pending[pw] = h->pending[i];
                    pw++;
                    continue;
                }
                h->completing.begin();
                ReadyItem item = { h->obj, h, p, ok ? 0u : ST_NOT_CONNECTED, 0u, {} };
                if (ok) {
                    item.n = fill_state(item.data, p.ver, s);
                    if (p.w == W_INPUT) { h->have_last = true; h->last = s.packet; }
                }
                ready.push_back(item);
            }
            h->pending.erase(h->pending.begin() + (ptrdiff_t)pw, h->pending.end());
        }
        pthread_mutex_unlock(&xs.lock);
        for (const ReadyItem &item : ready) {
            DWORD cst = item.status, cn = item.n;
            if (!cst && cn > 0 && !tt_poke_copy(item.p.out, item.data, cn)) {
                cst = 0xC0000005u; /* STATUS_ACCESS_VIOLATION */
                cn = 0;
            }
            complete(item.obj, item.p, cst, cn);
            pthread_mutex_lock(&xs.lock);
            item.h->completing.end(&xs.drain_cond);
            pthread_mutex_unlock(&xs.lock);
            tt_object_release(item.obj);
        }
    }
    return nullptr;
}

BOOL fail(DWORD e) { tt_set_last_error(e); return FALSE; }
bool test_hooks() { static const bool on = [] { const char *e = getenv("TITANIA_TEST_HOOKS"); return e && *e == '1'; }(); return on; }

/* a synchronous wait (a handle without FILE_FLAG_OVERLAPPED): blocks until the condition holds or it is cancelled
 * (CancelSynchronousIo, CancelIoEx; bug: nothing could end it but input or an unplug) */
void unlist_sync(tt_xusbh *h, tt_xusbh::sync *me)
{
    for (size_t i = 0; i < h->syncs.size(); i++) if (h->syncs[i] == me) { h->syncs.erase(h->syncs.begin() + (long)i); break; }
}
constexpr unsigned XUSB_SYNC_POOL_CAP = 64;
tt_xusbh::sync *g_xusb_sync_pool[XUSB_SYNC_POOL_CAP];
int32_t g_xusb_sync_pool_n = 0;
uint32_t g_xusb_sync_pool_hint = 0;

tt_xusbh::sync *xusb_sync_pool_try_pop()
{
    if (__atomic_load_n(&g_xusb_sync_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_xusb_sync_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < XUSB_SYNC_POOL_CAP; i++) {
        unsigned idx = (start + i) & (XUSB_SYNC_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_xusb_sync_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (tt_xusbh::sync *s = __atomic_exchange_n(&g_xusb_sync_pool[idx], (tt_xusbh::sync *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_xusb_sync_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_xusb_sync_pool_hint, idx, __ATOMIC_RELAXED);
            return s;
        }
    }
    return nullptr;
}

bool xusb_sync_pool_try_push(tt_xusbh::sync *s)
{
    if (!s || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_xusb_sync_pool_n, __ATOMIC_RELAXED) >= (int32_t)XUSB_SYNC_POOL_CAP) return false;
    *s = { nullptr, nullptr, 0, false, false, 0, nullptr };
    unsigned start = __atomic_load_n(&g_xusb_sync_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < XUSB_SYNC_POOL_CAP; i++) {
        unsigned idx = (start + i) & (XUSB_SYNC_POOL_CAP - 1u);
        if (__atomic_load_n(&g_xusb_sync_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        tt_xusbh::sync *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_xusb_sync_pool[idx], &exp, s, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_xusb_sync_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_xusb_sync_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}

void drain_deferred_syncs();
TT_RETIRE_DRAIN_HOOK(g_xusb_sync_drain_hook, drain_deferred_syncs)
static void repush_deferred_syncs(void *p)
{
    auto *list = static_cast<tt_xusbh::sync *>(p);
    if (!list) return;
    tt_xusbh::sync *tail = list;
    while (tail->next_drop) tail = tail->next_drop;
    {
        tt::PlainLock l(xs.lock);
        tail->next_drop = xs.deferred_syncs;
        __atomic_store_n(&xs.deferred_syncs, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_xusb_sync_drain_hook);
}
void drain_deferred_syncs()
{
    if (__builtin_expect(!__atomic_load_n(&xs.deferred_syncs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_xusb_sync_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_deferred_syncs, /*at_end=*/true);
    tt_xusbh::sync *list = nullptr;
    {
        tt::ScopedLock l(xs.lock);
        list = xs.deferred_syncs;
        __atomic_store_n(&xs.deferred_syncs, (tt_xusbh::sync *)nullptr, __ATOMIC_RELAXED);
        repush.held(list);
    }
    while (list) {
        tt_xusbh::sync *cur = list;
        if (tt_object *drop = cur->obj) {
            cur->obj = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_object_release(drop);
        }
        bool pushed = false;
        {
            tt::NoStop ns;
            list = cur->next_drop;
            cur->next_drop = nullptr;
            repush.held(list);
            pushed = xusb_sync_pool_try_push(cur);
        }
        if (!pushed) delete cur;
    }
    repush.end();
}
void sync_undo(void *p)
{
    auto *s = (tt_xusbh::sync *)p;
    if (!s) return;
    /* at_end=true: PlainLock only, defer delete + tt_object_release off-lock outside tt_nosuspend / TLS teardown */
    bool mark = false;
    {
        tt::PlainLock l(xs.lock);
        if (s->linked) {
            unlist_sync(s->h, s);
            s->linked = false;
            s->refs--;
        }
        if (--s->refs == 0) {
            s->next_drop = xs.deferred_syncs;
            __atomic_store_n(&xs.deferred_syncs, s, __ATOMIC_RELEASE);
            mark = true;
        }
    }
    if (mark) tt_retire_drain_mark(&g_xusb_sync_drain_hook);
}
BOOL wait_sync(tt_xusbh *h, Wait w, WORD ver, uint8_t *out, DWORD out_len, DWORD *ret)
{
    tt::UnwindUndo undo((void *)nullptr, sync_undo, true);
    tt_xusbh::sync *me = nullptr;
    {
        tt::ScopedLock l(xs.lock);
        if (tt::try_vec_grow(h->syncs, h->syncs.size() + 1)) {
            tt::NoStop ns;
            me = xusb_sync_pool_try_pop();
            if (!me) me = new (std::nothrow) tt_xusbh::sync{};
            if (me) {
                *me = { h->obj, h, tt_issuer(), tt_io_closed(h->obj), true, 2, nullptr };
                __atomic_add_fetch(&h->obj->refs, 1, __ATOMIC_ACQ_REL);
                h->syncs.push_back(me);
                undo.held(me);
            }
        }
    }
    if (!me) return fail(ERROR_NOT_ENOUGH_MEMORY);
    for (;;) {
        uint64_t g;
        {
            tt::ScopedLock wl(xs.wake);
            g = xs.gen;
        }
        tt_joy_pad s;
        bool ok = tt_joy_gamepad(h->joy, &s);
        bool cancelled = false, done = false;
        bool need_drain = false;
        {
            tt::ScopedLock l(xs.lock);
            cancelled = me->cancelled || tt_process_only_exiter();
            done = cancelled || wait_done(h, w, ok, s);
            if (done && !cancelled && ok && w == W_INPUT) { h->have_last = true; h->last = s.packet; }
            if (done) {
                if (me->linked) {
                    unlist_sync(h, me);
                    me->linked = false;
                    me->refs--;
                }
                {
                    tt::NoStop ns;
                    undo.end();
                    if (--me->refs == 0) {
                        me->next_drop = xs.deferred_syncs;
                        __atomic_store_n(&xs.deferred_syncs, me, __ATOMIC_RELEASE);
                        tt_retire_drain_mark(&g_xusb_sync_drain_hook);
                        need_drain = true;
                    }
                }
            }
        }
        if (need_drain) drain_deferred_syncs();
        if (done) {
            if (cancelled) return fail(995 /* ERROR_OPERATION_ABORTED */);
            if (!ok) return fail(ERROR_DEVICE_NOT_CONNECTED_);
            if (w == W_EVENT || out_len < state_size(ver)) return fail(ERROR_DEVICE_NOT_CONNECTED_);   /* (not reached: see wait_done) */
            uint8_t tmp[32];
            DWORD n = fill_state(tmp, ver, s);
            if (!tt_poke_copy(out, tmp, n)) return fail(998 /* ERROR_NOACCESS */);
            *ret = n;
            return TRUE;
        }
        {
            tt::ScopedLock wl(xs.wake);
            while (xs.gen == g && !tt_process_only_exiter()) tt_cond_wait_look(&xs.cond, &xs.wake);
        }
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

BOOL xusb_ioctl(tt_xusbh *h, DWORD code, void *in, DWORD in_len, void *out_, DWORD out_len, DWORD *ret, void *ov, const xusb_nt *nt)
{
    drain_deferred_syncs();
    uint8_t *out = (uint8_t *)out_;
    *ret = 0;
    if ((code >> 16) != 0x8000) return fail(ERROR_INVALID_FUNCTION_);
    DWORD acc = (code >> 14) & 3;   /* FILE_READ_ACCESS 1, FILE_WRITE_ACCESS 2 */
    if (((acc & 1) && !h->rd) || ((acc & 2) && !h->wr)) return fail(ERROR_ACCESS_DENIED);
    NTSTATUS pst = 0;   /* the I/O manager probes the buffers after the access check (bug: DeviceIoControl faulted in here) */
    if ((in && in_len && !tt_probe_read_range(in, in_len, &pst)) || (out && out_len && !tt_probe_write_range(out, out_len, &pst))) return fail(998 /* ERROR_NOACCESS */);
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
        tt_test_until_closed(h->obj);
        if (!ov || !h->obj->u.file.overlapped) return wait_sync(h, w, ver, out, out_len, ret);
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
    case IOCTL_XUSB_WAIT_SYSTEM_EVENT:   /* in 4, as GameInput sends it (bug: 3 was accepted, the header said 4) */
        if (!in || in_len < 4 || !out || out_len < 24) return fail(ERROR_INVALID_PARAMETER);
        if (!present || ((const uint8_t *)in)[2]) return fail(ERROR_DEVICE_NOT_CONNECTED_);
        listen_once();
        tt_test_until_closed(h->obj);
        if (!ov || !h->obj->u.file.overlapped) return wait_sync(h, W_EVENT, 0x0103, out, out_len, ret);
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
        if (in_len >= 4 && test_hooks()) {   /* test hook: holds xs.lock 10 * in[3] ms (a thread stopped or killed in there) */
            tt::ScopedLock l(xs.lock);
            usleep(((const uint8_t *)in)[3] * 10000u);
        }
        return TRUE;   /* evdev cannot turn a pad off; as XInputPowerOffController */
    default:
        return fail(ERROR_INVALID_FUNCTION_);
    }
pend:   /* xs.lock held */
    if (tt_io_closed(h->obj)) {   /* nobody would end it any more (bug: it waited for ever) */
        pthread_mutex_unlock(&xs.lock);
        return fail(995 /* ERROR_OPERATION_ABORTED */);
    }
    if (!tt::try_vec_grow(h->pending, h->pending.size() + 1)) {
        pthread_mutex_unlock(&xs.lock);
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    {
        OVL *o = (OVL *)ov;
        void *hev = nullptr;
        /* Fault-safe guest OVERLAPPED/IO_STATUS_BLOCK access under xs.lock (H10M-9): concurrent unmap/protect must not fault under lock. */
        if (!nt && !tt_is_nt_req(ov) && !tt_peek_ptr(&o->hEvent, &hev)) {
            pthread_mutex_unlock(&xs.lock);
            return fail(998 /* ERROR_NOACCESS */);
        }
        if (!tt_poke(&o->InternalHigh, (ULONG_PTR)0) || !tt_poke<true>(&o->Internal, (ULONG_PTR)ST_PENDING)) {
            pthread_mutex_unlock(&xs.lock);
            return fail(998 /* ERROR_NOACCESS */);
        }
        Wait w = code == IOCTL_XUSB_WAIT_FOR_INPUT ? W_INPUT : code == IOCTL_XUSB_WAIT_GUIDE_BUTTON ? W_GUIDE : W_EVENT;
        tt_xusbh::pend p = { ov, out, out_len, w == W_EVENT ? (WORD)0x0103 : ver, w, tt_issuer(), nt != nullptr, {}, nullptr, false };
        if (nt) {   /* its event is reset as the request pends; it keeps references to the event and the APC's thread */
            p.nt = *nt;
            if (p.nt.ev) { tt_event_reset(p.nt.ev); __atomic_add_fetch(&p.nt.ev->refs, 1, __ATOMIC_ACQ_REL); }
            if (p.nt.apc && tt_thread_has_teb() && (p.thread = tt_current()->handle_obj)) __atomic_add_fetch(&p.thread->refs, 1, __ATOMIC_ACQ_REL);
        } else if (HANDLE evh = (HANDLE)((uintptr_t)hev & ~(uintptr_t)1)) {
            tt::Ref e = tt::handle(evh, TT_OBJ_EVENT);
            if (e) tt_event_reset(e.get());
        }
        {
            bool evless = !(__atomic_load_n(&h->obj->port_flags, __ATOMIC_ACQUIRE) & 2u /* FILE_SKIP_SET_EVENT_ON_HANDLE */) &&
                          (nt ? !nt->ev : (!tt_is_nt_req(ov) && !((uintptr_t)hev & ~(uintptr_t)1)));
            if (evless) {
                __atomic_and_fetch(&h->obj->port_flags, (uint8_t)~0x20u, __ATOMIC_RELEASE);
                __atomic_add_fetch(&h->obj->nt_busy, 1u, __ATOMIC_ACQ_REL);
                p.busy = true;
            }
        }
        h->pending.push_back(p);
        if (!xs.worker) {
            pthread_t t;
            pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setstacksize(&a, 128 << 10);
            pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
            xs.worker = pthread_create(&t, &a, worker, nullptr) == 0;
            pthread_attr_destroy(&a);
            if (!xs.worker) {
                h->pending.pop_back();
                pthread_mutex_unlock(&xs.lock);
                xusb_clear_busy(h->obj, p.busy);
                if (p.is_nt) {
                    if (p.nt.ev) tt_object_release(p.nt.ev);
                    if (p.thread) tt_object_release(p.thread);
                }
                tt_poke<true>(&o->Internal, (ULONG_PTR)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */);
                tt_ov_wake_if_needed(ov);
                return fail(ERROR_NOT_ENOUGH_MEMORY);
            }
        }
        pthread_mutex_unlock(&xs.lock);
        /* a report that came between the check and the queueing: let the worker look again */
        wake_all();
        return fail(997 /* ERROR_IO_PENDING */);
    }
}
} // namespace

static const char XUSB_SUFFIX[] = "#{ec87f1e3-c13b-4100-b5f7-8b84d54260cb}";

HANDLE tt_xusb_open(const char *path, DWORD access, DWORD flags)
{
    drain_deferred_syncs();
    size_t n = strlen(path), k = sizeof XUSB_SUFFIX - 1;
    if (n < 4 + k || (strncmp(path, "\\\\?\\", 4) && strncmp(path, "\\\\.\\", 4)) || strcasecmp(path + n - k, XUSB_SUFFIX)) return NULL;
    uint32_t joy;
    if (!tt_xusb_path_lookup(path, &joy)) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
    tt_joy_info ji;
    if (!tt_joy_info_of(joy, &ji)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    tt_xusbh *h = new (std::nothrow) tt_xusbh();
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    h->joy = joy;
    h->rd = access & (GENERIC_READ | GENERIC_ALL | 1);
    h->wr = access & (GENERIC_WRITE | GENERIC_ALL | 2);
    o->u.file.fd = -1;
    o->u.file.path = strdup(path);
    o->u.file.overlapped = (flags & 0x40000000 /* FILE_FLAG_OVERLAPPED */) != 0;
    o->u.file.xusb = h;
    h->obj = o;
    bool listed = false;
    {
        tt::ScopedLock l(xs.lock);
        if (tt::try_vec_grow(xs.handles, xs.handles.size() + 1u)) {
            xs.handles.push_back(h);
            __atomic_add_fetch(&xs.open, 1, __ATOMIC_RELAXED);
            listed = true;
        }
    }
    if (!listed) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    TT_TRACE("xusb: open %s (pad %u, access %#x, flags %#x)\n", path, joy, (unsigned)access, (unsigned)flags);
    HANDLE hh = tt_handle_alloc(o);
    if (!hh) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }   /* handle table full (unlists h) */
    tt_set_last_error(0);
    return hh;
}

void tt_xusb_release(tt_object *o)
{
    tt_xusbh *h = o->u.file.xusb;
    if (!h) return;
    std::vector<tt_xusbh::pend> left;
    {
        tt::ScopedLock l(xs.lock);
        bool erased = false;
        for (size_t i = 0; i < xs.handles.size(); i++) if (xs.handles[i] == h) { xs.handles.erase(xs.handles.begin() + (long)i); erased = true; break; }
        if (erased) __atomic_sub_fetch(&xs.open, 1, __ATOMIC_RELAXED);
        left.swap(h->pending);
    }
    for (auto &p : left) complete(o, p, ST_CANCELLED, 0);
    delete h;
    o->u.file.xusb = NULL;
    drain_deferred_syncs();
}

int tt_xusb_handle_joy(tt_object *o) { return o && o->type == TT_OBJ_FILE && o->u.file.xusb ? (int)o->u.file.xusb->joy : -1; }

/* the pending requests that match (all, the one with ov, or those `only` issued) end with STATUS_CANCELLED; with
 * syncs also the synchronous waits that match (CancelIoEx(h, NULL), not the last CloseHandle) */
bool tt_xusb_cancel(tt_object *o, void *ov, tt_thread *only, bool syncs)
{
    tt_xusbh *h = o->u.file.xusb;
    bool any = false, any_async = false, began = false, woke = false;
    for (;;) {
        tt_xusbh::pend batch[16];
        size_t n = 0;
        {
            tt::ScopedLock l(xs.lock);
            if (!woke && syncs && !ov) {
                for (tt_xusbh::sync *s : h->syncs) if (!s->cancelled && (!only || s->issuer == only->serial)) { s->cancelled = true; any = true; }
            }
            size_t pw = 0;
            for (size_t i = 0; i < h->pending.size(); i++) {
                if (n < 16 && (!ov || h->pending[i].ov == ov) && (!only || h->pending[i].issuer == only->serial)) {
                    batch[n++] = h->pending[i];
                } else {
                    if (pw != i) h->pending[pw] = h->pending[i];
                    pw++;
                }
            }
            h->pending.erase(h->pending.begin() + (ptrdiff_t)pw, h->pending.end());
            if (n > 0 && !began) { h->completing.begin(); began = true; }
            if (n == 0) {
                if (began) h->completing.end(&xs.drain_cond);
                h->completing.wait(&xs.drain_cond, &xs.lock);
                break;
            }
        }
        any_async = true;
        for (size_t i = 0; i < n; i++) complete(o, batch[i], ST_CANCELLED, 0);
        if (any && !woke) { wake_all(); woke = true; }
    }
    if (any && !woke) wake_all();
    return any || any_async;
}

/* CancelSynchronousIo: the synchronous wait the thread (its serial) is in */
bool tt_xusb_cancel_sync(uint64_t thread)
{
    if (!thread || !__atomic_load_n(&xs.open, __ATOMIC_RELAXED)) return false;
    bool any = false;
    {
        tt::ScopedLock l(xs.lock);
        for (tt_xusbh *h : xs.handles)
            for (tt_xusbh::sync *s : h->syncs) if (s->issuer == thread && !s->cancelled) { s->cancelled = true; any = true; }
    }
    if (any) wake_all();
    return any;
}

/* a thread ended (or was terminated): its requests end with STATUS_CANCELLED unless their handle is bound to a
 * completion port (Windows cancels a thread's I/O when it exits; I/O on a port's handles is not tied to a thread);
 * a terminated thread's synchronous wait is unlisted (the thread never comes back to it) */
void tt_xusb_thread_gone(uint64_t thread)
{
    if (!thread || !__atomic_load_n(&xs.open, __ATOMIC_RELAXED)) return;
    /* collected under xs.lock in zero-alloc stack batches, completed after it with a reference on the handle
     * (it cannot be released meanwhile): completing drops the event's and thread's references, whose destroy may
     * come back here (bug: completed under xs.lock, a self-deadlock); a handle already being destroyed completes
     * its own in tt_xusb_release */
    tt_xusbh::sync *sync_drops = nullptr;
    for (;;) {
        std::pair<tt_object *, tt_xusbh::pend> batch[16];
        size_t n = 0;
        bool more = false;
        {
            tt::ScopedLock l(xs.lock);
            for (tt_xusbh *h : xs.handles) {
                size_t sw = 0;
                for (size_t i = 0; i < h->syncs.size(); i++) {
                    tt_xusbh::sync *s = h->syncs[i];
                    if (s->issuer == thread) {
                        s->cancelled = true;
                        s->linked = false;
                        if (--s->refs == 0) { s->next_drop = sync_drops; sync_drops = s; }
                    } else {
                        h->syncs[sw++] = s;
                    }
                }
                h->syncs.erase(h->syncs.begin() + (ptrdiff_t)sw, h->syncs.end());
                if (__atomic_load_n(&h->obj->port, __ATOMIC_ACQUIRE)) continue;
                size_t pw = 0;
                for (size_t i = 0; i < h->pending.size(); i++) {
                    if (h->pending[i].issuer != thread) {
                        if (pw != i) h->pending[pw] = h->pending[i];
                        pw++;
                        continue;
                    }
                    /* before the ref: a dying handle completes it in tt_xusb_release, also without the APC (the thread never
                     * runs it; bug: queued anyway, it and its record leaked. Windows does not deliver it either) */
                    h->pending[i].nt.apc = nullptr;
                    if (n < 16 && tt_object_try_ref(h->obj)) {
                        batch[n++] = { h->obj, h->pending[i] };
                        h->completing.begin();
                        continue;
                    }
                    if (n >= 16) more = true;
                    if (pw != i) h->pending[pw] = h->pending[i];
                    pw++;
                }
                h->pending.erase(h->pending.begin() + (ptrdiff_t)pw, h->pending.end());
            }
        }
        for (size_t i = 0; i < n; i++) {
            complete(batch[i].first, batch[i].second, ST_CANCELLED, 0);
            tt_xusbh *h = batch[i].first->u.file.xusb;
            {
                tt::ScopedLock l(xs.lock);
                h->completing.end(&xs.drain_cond);
            }
            tt_object_release(batch[i].first);
        }
        if (!more) break;
    }
    uintptr_t after = 0;
    for (;;) {
        uintptr_t keys[16];
        tt_object *drain[16];
        size_t dn = 0;
        {
            tt::ScopedLock l(xs.lock);
            for (tt_xusbh *h : xs.handles) {
                if (__atomic_load_n(&h->obj->port, __ATOMIC_ACQUIRE) || !h->completing.under_way) continue;
                uintptr_t k = (uintptr_t)h->obj;
                if (k <= after) continue;
                if (dn == 16 && k >= keys[15]) continue;
                size_t pos = dn < 16 ? dn++ : 15;
                while (pos > 0 && keys[pos - 1] > k) {
                    keys[pos] = keys[pos - 1];
                    drain[pos] = drain[pos - 1];
                    pos--;
                }
                keys[pos] = k;
                drain[pos] = h->obj;
            }
            for (size_t i = 0; i < dn; i++)
                if (!tt_object_try_ref(drain[i])) drain[i] = nullptr;
        }
        if (!dn) break;
        after = keys[dn - 1];
        for (size_t i = 0; i < dn; i++) {
            if (!drain[i]) continue;
            tt_xusbh *h = drain[i]->u.file.xusb;
            {
                tt::ScopedLock l(xs.lock);
                h->completing.wait(&xs.drain_cond, &xs.lock);
            }
            tt_object_release(drain[i]);
        }
    }
    while (sync_drops) {
        tt_xusbh::sync *cur = sync_drops;
        sync_drops = cur->next_drop;
        tt_object *o = cur->obj;
        if (!xusb_sync_pool_try_push(cur)) delete cur;
        if (o) tt_object_release(o);
    }
    drain_deferred_syncs();
}

BOOL tt_xusb_ioctl(tt_object *o, DWORD code, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *ret, void *ov)
{
    DWORD n = 0;
    BOOL ok = xusb_ioctl(o->u.file.xusb, code, in, in_len, out, out_len, &n, ov, nullptr);
    TT_TRACE("xusb: ioctl %#x in %u out %u ov %p%s -> %d (%u bytes, error %u)\n", (unsigned)code, (unsigned)in_len, (unsigned)out_len, ov,
             o->u.file.overlapped ? " (overlapped handle)" : "", ok, (unsigned)n, ok ? 0u : (unsigned)tt_get_last_error());
    if (ret) *ret = n;
    if (ok && ov) tt_overlapped_complete(o, ov, 0, n, true);
    return ok;
}

/* NtDeviceIoControlFile on an overlapped XUSB handle: a wait pends (STATUS_PENDING) with the IO_STATUS_BLOCK as its
 * key; the result goes to io, ev, the APC or the handle's completion port (apc_ctx) when it ends. Bug: the call
 * blocked as on a synchronous handle, and nothing could end it. false: an immediate result (*n, the last error). */
bool tt_xusb_nt_ioctl(tt_object *o, DWORD code, void *in, DWORD in_len, void *out, DWORD out_len, void *io, tt_object *ev,
                      void (WINAPI *apc)(void *, void *, ULONG), void *apc_ctx, DWORD *n, bool *pending)
{
    xusb_nt nt = { io, ev, apc, apc_ctx };
    *n = 0;
    if (ev) tt_event_reset(ev);   /* at the start of every request, as Windows (bug: only when it pended) */
    BOOL ok = xusb_ioctl(o->u.file.xusb, code, in, in_len, out, out_len, n, io, &nt);
    *pending = !ok && tt_get_last_error() == 997;
    if (ok) {
        /* a success at once ends as a pended one does: io, the event, the APC or the port's packet (unless the handle
         * has FILE_SKIP_COMPLETION_PORT_ON_SUCCESS). Bug: no APC and no packet, so a threadpool I/O never got its
         * callback. (An error at once queues nothing.) */
        tt_xusbh::pend p = { io, (uint8_t *)out, out_len, 0, W_NONE, 0, true, nt, nullptr };
        if (ev) __atomic_add_fetch(&ev->refs, 1, __ATOMIC_ACQ_REL);
        if (apc && tt_thread_has_teb() && (p.thread = tt_current()->handle_obj)) __atomic_add_fetch(&p.thread->refs, 1, __ATOMIC_ACQ_REL);
        complete(o, p, 0, *n, true);
    }
    TT_TRACE("xusb: NtDeviceIoControlFile %#x in %u out %u -> %d%s\n", (unsigned)code, (unsigned)in_len, (unsigned)out_len, ok, *pending ? " (pending)" : "");
    return ok;
}
