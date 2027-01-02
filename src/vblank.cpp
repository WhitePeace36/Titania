/*
 * Vertical blank timing per output, for the Windows timing APIs games pace frames with
 * (DwmFlush, DwmGetCompositionTimingInfo, D3DKMTGetScanLine, D3DKMTWaitForVerticalBlankEvent).
 *
 * Source of truth: wp_presentation feedback (wayland.cpp requests it on the surfaces Titania and
 * the Vulkan WSI commit). Each "presented" event gives the time the frame turned to light on an
 * output (converted to CLOCK_MONOTONIC), the output's refresh period and its vblank counter; it
 * becomes that output's anchor. Between feedback events, and when there never was any (headless,
 * an idle window, a compositor without presentation-time), the vblanks are a grid on
 * CLOCK_MONOTONIC: anchor + k * period. The period is the last feedback's, or the wl_output
 * mode's refresh from a mode change on (and before any feedback). Without any feedback the grid's
 * phase is CLOCK_MONOTONIC zero (as Wine's DwmFlush).
 *
 * The vblank counter (DWM_TIMING_INFO.cRefresh) is Titania's own and only ever increases: it
 * starts at now / period and advances by the compositor's counter difference between two
 * feedback events when both carry one, else by the elapsed periods. Everything the counter is
 * computed from (anchor, count at the anchor, period) lives in the output's slot, so a mode
 * change rebases it: the count so far stays, the new period counts on from the last vblank.
 *
 * Feedback is not trusted blindly: a refresh period outside [500 us, 1 s] means "use the one in
 * effect", a timestamp ahead of now is moved back by whole periods (the anchor never lies in the
 * future), one more than a second ahead is no vblank of this clock at all.
 * Refresh 0 is the protocol's "no constant refresh rate" (variable refresh): such a frame was shown when it
 * was ready, so it is a present but no vblank, and the grid keeps its phase and period (the mode's, which is
 * the monitor's highest rate) until a feedback with a constant rate anchors it again.
 *
 * Writers (the Wayland event thread, a reader that finds the mode changed, test hooks) serialise
 * on a mutex; readers use a seqlock, so D3DKMTGetScanLine in a spin loop takes no lock. Waiters
 * sleep on a futex until the grid's vblank (absolute CLOCK_MONOTONIC deadline, 1 us timer slack
 * as the timer thread uses) or until new feedback or a mode change moves the grid; they never spin.
 */
#include "user.h"
#include "display.h"
#include "frame_trace.h"
#include "util/plain_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <limits.h>
#include <time.h>
#include <pthread.h>
#include <new>

extern "C" WINAPI uint64_t tt_awake_fast_100ns(void);
extern void tt_wl_pres_rearm_now(bool force);   /* wayland.cpp */
extern int  tt_display_connector_vrr_enabled(const char *output_name);   /* display.cpp */

namespace {

struct slot {
    void *output;                  /* struct wl_output*, NULL: the headless monitor */
    bool used;                     /* claimed (released by tt_vblank_remove on output hot-unplug) */
    uint32_t seq;                  /* seqlock: odd while a writer updates */
    bool anchored;                 /* a real feedback event set the anchor */
    bool vsync_seen;               /* this output has sent vsync-flagged feedback (others are tearing presents) */
    int64_t anchor_ns;             /* CLOCK_MONOTONIC time of a vblank of the grid, never in the future: the last
                                    * real one, else phase zero or the vblank a mode change rebased the grid on */
    uint64_t anchor_count;         /* Titania's vblank counter at anchor_ns */
    uint64_t floor_count;          /* the count every reader got before the grid last moved: none gets less after */
    uint64_t anchor_msc;           /* the compositor's counter at anchor_ns (0: none) */
    int64_t period_ns;             /* the refresh period in effect */
    int mode_mhz;                  /* the output's mode refresh the grid was last set up for */
    int64_t frac_ns;               /* time before anchor_ns not yet counted as a period (anchors without vsync) */
    int64_t present_ns;            /* the last compositor present seen */
    uint64_t presents;             /* feedback events taken */
    uint8_t vrr_active;            /* 1: VRR active on this output, 0: fixed refresh (read lock-free) */
    uint8_t vrr_fb_seen;           /* 1: wp_presentation_feedback has reported refresh for this output */
    uint8_t vrr_drm_probed;        /* 1: initial DRM CRTC VRR_ENABLED probe has run for this output */
    uint32_t gen;                  /* bumped on claim/remove so cold DRM probes never ABA a recycled slot */
};

struct slot_block {
    slot items[17];                /* first 16 monitors + headless in static block; extra blocks allocated on demand */
    slot_block *next;
};
slot_block first_slots;
pthread_mutex_t write_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t vrr_probe_lock = PTHREAD_MUTEX_INITIALIZER;   /* serializes cold DRM VRR probes (order: vrr_probe_lock -> write_lock) */
uint32_t wake_word;                /* bumped (and futex-woken) by every feedback event and mode change */
uint32_t vblank_waiters;           /* threads currently blocked in tt_vblank_wait (Dekker-ordered with wake_word) */
pthread_mutex_t ev_wait_lock = PTHREAD_MUTEX_INITIALIZER;
tt_vblank_ev_reg *ev_wait_head = nullptr;
uint32_t ev_wait_count = 0;        /* D3DKMTWaitForVerticalBlankEvent2 waiters needing event wakeup on re-anchor */
int64_t vblank_last_wait_ns;       /* CLOCK_MONOTONIC timestamp of last tt_vblank_wait entry (0: never) */
/* Lock-free per-monitor snapshot for 0-spill WINAPI tt_vblank_scanline_ms (invalidated on mode/remove/forget). */
struct ScanlineSnap {
    uint32_t seq;
    uint32_t gen;
    void *output;
    int mode_mhz;
    uint32_t vactive, vtotal;
    slot *sl;
};
ScanlineSnap scanline_snap[16];
uint32_t vblank_snap_gen = 1;

const int64_t min_period_ns = 500000, max_period_ns = 1000000000;   /* 2 kHz .. 1 Hz */

int64_t mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
int64_t floor_div(int64_t a, int64_t b) { int64_t q = a / b; return (a % b != 0 && (a < 0) != (b < 0)) ? q - 1 : q; }

/* a mode's refresh in mHz; unknown (0, virtual outputs) or outside 1 Hz .. 2 kHz: 60 Hz */
int sane_mhz(int mhz) { return mhz >= 1000 && mhz <= 2000000 ? mhz : 60000; }
int64_t mhz_period(int mhz) { return (1000000000000LL + mhz / 2) / mhz; }

slot *find_slot(void *output)
{
    for (slot_block *b = &first_slots; b; b = __atomic_load_n(&b->next, __ATOMIC_ACQUIRE))
        for (auto &s : b->items) {
            uint32_t sq = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
            if (sq & 1u) continue;
            if (__atomic_load_n(&s.used, __ATOMIC_ACQUIRE) &&
                __atomic_load_n(&s.output, __ATOMIC_RELAXED) == output) {
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                if (__atomic_load_n(&s.seq, __ATOMIC_RELAXED) == sq) return &s;
            }
        }
    return nullptr;
}
void write_begin(slot *s) { __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_RELAXED); __atomic_thread_fence(__ATOMIC_RELEASE); }
void write_end(slot *s) { __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_RELEASE); }
/* under write_lock: a new slot is the mode's grid at phase zero, counting from CLOCK_MONOTONIC zero */
slot *claim_slot(void *output, int mhz)
{
    slot_block *tail = &first_slots;
    for (slot_block *b = &first_slots; b; b = b->next) {
        tail = b;
        for (auto &s : b->items) {
            if (s.used) continue;
            write_begin(&s);
            __atomic_store_n(&s.output, output, __ATOMIC_RELAXED);
            s.anchored = s.vsync_seen = false;
            s.anchor_ns = 0; s.anchor_count = s.floor_count = s.anchor_msc = 0;
            s.frac_ns = 0; s.present_ns = 0; s.presents = 0;
            s.vrr_active = 0; s.vrr_fb_seen = 0; s.vrr_drm_probed = 0;
            s.gen++;
            s.period_ns = mhz_period(mhz); s.mode_mhz = mhz;
            __atomic_store_n(&s.used, true, __ATOMIC_RELEASE);
            write_end(&s);
            return &s;
        }
    }
    slot_block *blk = new (std::nothrow) slot_block{};
    if (!blk) return nullptr;
    slot &s = blk->items[0];
    s.output = output;
    s.gen = 1;
    s.period_ns = mhz_period(mhz); s.mode_mhz = mhz;
    s.used = true;
    __atomic_store_n(&tail->next, blk, __ATOMIC_RELEASE);
    return &s;
}

struct snapshot { bool anchored; int64_t anchor_ns; uint64_t anchor_count, floor_count; int64_t period_ns; int mode_mhz; int64_t present_ns; uint64_t presents; };
void read_slot(slot *s, snapshot *o)
{
    for (;;) {
        uint32_t a = __atomic_load_n(&s->seq, __ATOMIC_ACQUIRE);
        if (a & 1) { __builtin_ia32_pause(); continue; }
        o->anchored = s->anchored; o->anchor_ns = s->anchor_ns; o->anchor_count = s->anchor_count; o->floor_count = s->floor_count;
        o->period_ns = s->period_ns; o->mode_mhz = s->mode_mhz;
        o->present_ns = s->present_ns; o->presents = s->presents;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&s->seq, __ATOMIC_RELAXED) == a) return;
    }
}
void wake_waiters(void)
{
    __atomic_add_fetch(&wake_word, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&vblank_waiters, __ATOMIC_SEQ_CST) > 0)
        syscall(SYS_futex, &wake_word, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    if (__builtin_expect(__atomic_load_n(&ev_wait_count, __ATOMIC_SEQ_CST) > 0, 0)) {
        tt_nosuspend_enter();
        pthread_mutex_lock(&ev_wait_lock);
        for (tt_vblank_ev_reg *n = ev_wait_head; n; n = (tt_vblank_ev_reg *)n->next)
            if (n->ev) tt_event_set((tt_object *)n->ev);
        pthread_mutex_unlock(&ev_wait_lock);
        tt_nosuspend_leave();
    }
}

/* under write_lock: the output's mode changed. The vblanks counted so far stay counted: the grid
 * continues from its last vblank at or before now with the new mode's period.
 * Bug: readers divided the time since the (old) anchor by the new mode's period, so cRefresh
 * dropped by uptime * (old rate - new rate) on a switch to a lower rate. */
void rebase_mode(slot *s, int mhz, int64_t now)
{
    snapshot old; read_slot(s, &old);
    int64_t k = floor_div(now - old.anchor_ns, old.period_ns);
    if (k < 0) k = 0;
    write_begin(s);
    s->anchor_ns = old.anchor_ns + k * old.period_ns; s->anchor_count = s->floor_count = old.anchor_count + (uint64_t)k;
    s->anchor_msc = 0; s->frac_ns = 0;   /* the compositor's counter belonged to the old anchor */
    s->period_ns = mhz_period(mhz); s->mode_mhz = mhz;
    write_end(s);
}

/* the slot of an output whose mode refresh is mhz: claimed on first use, rebased when the mode is
 * another than the slot's (a reader may see the monitor's new mode before the event thread's
 * tt_vblank_mode; whoever comes first rebases). Lock-free when nothing changed. NULL: no slot left. */
slot *slot_for(void *output, int mhz)
{
    slot *s = find_slot(output);
    if (s && __atomic_load_n(&s->mode_mhz, __ATOMIC_RELAXED) == mhz) return s;
    bool rebased = false;
    {
        tt::SysvScopedLock l(write_lock);
        s = find_slot(output);
        if (!s) s = claim_slot(output, mhz);
        if (s && s->mode_mhz != mhz) { rebase_mode(s, mhz, mono_ns()); rebased = true; }
    }
    if (rebased) {
        if (s && !__atomic_load_n(&s->vrr_fb_seen, __ATOMIC_ACQUIRE))
            __atomic_store_n(&s->vrr_drm_probed, 0u, __ATOMIC_RELEASE);
        wake_waiters();
        tt_wl_pres_rearm_now(true);
    }
    return s;
}

}   /* namespace */

/* wayland.cpp: an output appeared (its slot starts counting) or its current mode changed */
void tt_vblank_mode(void *output, int refresh_mhz)
{
    slot_for(output, sane_mhz(refresh_mhz));
    __atomic_add_fetch(&vblank_snap_gen, 1u, __ATOMIC_RELEASE);
}

/* wayland.cpp: an output was removed; recycle its slot while keeping period_ns valid for concurrent readers */
void tt_vblank_remove(void *output)
{
    if (!output) return;
    bool removed = false;
    {
        tt::SysvScopedLock l(write_lock);
        if (slot *s = find_slot(output)) {
            write_begin(s);
            __atomic_store_n(&s->used, false, __ATOMIC_RELEASE);   /* clear used before output so concurrent output==NULL readers cannot match */
            __atomic_store_n(&s->output, (void *)nullptr, __ATOMIC_RELAXED);
            s->anchored = s->vsync_seen = false;
            s->anchor_ns = 0; s->anchor_count = s->floor_count = s->anchor_msc = 0;
            s->frac_ns = 0; s->present_ns = 0; s->presents = 0;
            __atomic_store_n(&s->vrr_active, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&s->vrr_fb_seen, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&s->vrr_drm_probed, 0u, __ATOMIC_RELEASE);
            s->gen++;
            s->period_ns = mhz_period(60000);
            s->mode_mhz = 60000;
            write_end(s);
            removed = true;
        }
    }
    __atomic_add_fetch(&vblank_snap_gen, 1u, __ATOMIC_RELEASE);
    if (removed) wake_waiters();
}

/* test hook: forget the output's feedback (unanchored, no vsync seen, no presents); the grid and
 * its counter go on as they are */
void tt_vblank_test_forget(void *output)
{
    {
        tt::SysvScopedLock l(write_lock);
        if (slot *s = find_slot(output)) {
            write_begin(s);
            s->anchored = s->vsync_seen = false; s->anchor_msc = 0; s->frac_ns = 0; s->present_ns = 0; s->presents = 0;
            __atomic_store_n(&s->vrr_active, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&s->vrr_fb_seen, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&s->vrr_drm_probed, 0u, __ATOMIC_RELEASE);
            write_end(s);
        }
    }
    __atomic_add_fetch(&vblank_snap_gen, 1u, __ATOMIC_RELEASE);
    tt_wl_pres_rearm_now(true);
}

void tt_vblank_feedback(void *output, int64_t ns, int64_t refresh_ns, uint64_t msc, bool vsync)
{
    int mhz = 60000;
    for (int i = 0; i < tt_wl_monitor_count(); i++) if (tt_wl_monitor(i)->output == output) { mhz = sane_mhz(tt_wl_monitor(i)->refresh_mhz); break; }
    const bool constant = refresh_ns != 0;
    /* nonsense (a compositor bug) or 0 (not constant): the period in effect stays.
     * Bug: a refresh of 1 ns was taken, DwmFlush returned at once (a busy loop) and the rate
     * overflowed an int. */
    if (refresh_ns < min_period_ns || refresh_ns > max_period_ns) refresh_ns = 0;
    {
        tt::SysvScopedLock l(write_lock);
        int64_t now = mono_ns();
        slot *s = find_slot(output);
        if (!s) s = claim_slot(output, mhz);
        if (!s) return;
        if (s->mode_mhz != mhz) rebase_mode(s, mhz, now);
        snapshot old; read_slot(s, &old);
        int64_t op = old.period_ns, np = refresh_ns > 0 ? refresh_ns : op;
        /* once an output sent vsync-aligned feedback, presents without the flag are tearing (async)
         * flips at arbitrary times: they count as presents but do not move the grid */
        bool anchor = vsync || !s->vsync_seen;
        /* Bug: with VRR each feedback (four a second) moved the grid to wherever that frame fell: a program paced by
         * DwmFlush or D3DKMTWaitForVerticalBlankEvent waited 8.1 to 8.4 ms instead of 6.06 there (165 Hz) */
        if (!constant) anchor = false;
        if (ns < 0 || ns > now + max_period_ns) anchor = false;             /* not this clock's time: no vblank of ours */
        if (anchor && old.anchored && ns < old.anchor_ns) anchor = false;   /* out of order: keep the newer anchor */
        int64_t pres = ns > now ? now : ns;
        uint64_t count = 0, new_msc = msc, seen_floor = old.floor_count; int64_t frac = 0;
        if (anchor) {
            int64_t d = ns - old.anchor_ns;
            if (!old.anchored) {
                /* continue the counter readers saw on the unanchored grid */
                int64_t c = (int64_t)old.anchor_count + floor_div(d, op);
                count = c > 0 ? (uint64_t)c : 0;
            } else if (msc && s->anchor_msc && msc >= s->anchor_msc && msc - s->anchor_msc < (1ull << 40)) count = old.anchor_count + (msc - s->anchor_msc);
            else if (vsync) count = old.anchor_count + (uint64_t)((d + op / 2) / op);   /* vblanks: whole periods apart, with jitter */
            else {
                /* presents at arbitrary times (an output that never flags vsync): whole periods count,
                 * the rest is carried to the next anchor.
                 * Bug: the rounded difference was 0 for anchors less than half a period apart, so
                 * with feedback faster than twice the refresh rate the counter stood still. */
                int64_t t = d + s->frac_ns;
                count = old.anchor_count + (uint64_t)(t / op); frac = t % op;
            }
            /* a timestamp ahead of now (a predicted present): the same grid, anchored at its last
             * vblank at or before now.
             * Bug: with the anchor in the future, readers got the count at the anchor minus the
             * periods until then, less than they had seen before. */
            if (ns > now) {
                uint64_t j = (uint64_t)((ns - now + np - 1) / np);
                ns -= (int64_t)j * np;
                count = count > j ? count - j : 0;
                new_msc = msc > j ? msc - j : 0;
            }
            /* readers may already have seen the old grid's count for now; the new grid (another phase,
             * another period) must not report less at now */
            uint64_t seen = old.anchor_count + (uint64_t)floor_div(now - old.anchor_ns, op);   /* anchors are never ahead of now */
            if (seen < old.floor_count) seen = old.floor_count;
            uint64_t k_now = (uint64_t)floor_div(now - ns, np);
            if (count + k_now < seen) { count = seen - k_now; frac = 0; }
            seen_floor = seen;
        }
        write_begin(s);
        if (vsync) s->vsync_seen = true;
        if (anchor) {
            s->anchored = true; s->anchor_ns = ns; s->anchor_count = count; s->anchor_msc = new_msc; s->frac_ns = frac;
            s->period_ns = np; s->floor_count = seen_floor;
        }
        if (pres > s->present_ns) s->present_ns = pres;
        s->presents++;
        __atomic_store_n(&s->vrr_active, constant ? 0u : 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&s->vrr_fb_seen, 1u, __ATOMIC_RELEASE);
        write_end(s);
    }
    wake_waiters();
}

void tt_vblank_query(int mon, int64_t now_ns, tt_vblank_info *out)
{
    tt_monitor *m = tt_wl_monitor(mon);
    int mhz = sane_mhz(m->refresh_mhz);
    /* the count comes from the slot alone (its period, its base), never from the monitor's mode */
    snapshot s = {};
    if (slot *sl = slot_for(__atomic_load_n(&m->output, __ATOMIC_ACQUIRE), mhz)) read_slot(sl, &s);
    else { s.period_ns = mhz_period(mhz); s.mode_mhz = mhz; }   /* no slot left: the mode's grid at phase zero */
    int64_t p = s.period_ns;
    int64_t k = floor_div(now_ns - s.anchor_ns, p);
    out->period_ns = p;
    out->last_ns = s.anchor_ns + k * p;
    /* a reader that took its time before the grid moved (a re-anchor, a mode change) and reads it
     * after may land before the new anchor: it gets what the old grid had counted, not less */
    int64_t c = (int64_t)s.anchor_count + k;
    out->count = c > 0 && (uint64_t)c > s.floor_count ? (uint64_t)c : s.floor_count;
    out->present_ns = s.present_ns;
    out->presents = s.presents;
    out->anchored = s.anchored;
    /* the rate: the mode's when it agrees with the period (within 0.1%), else the period's
     * (at most 2 kHz: the period is at least min_period_ns) */
    int64_t mp = mhz_period(s.mode_mhz);
    out->refresh_mhz = (p > mp ? p - mp : mp - p) * 1000 <= mp ? s.mode_mhz : (int)((1000000000000LL + p / 2) / p);
}

int64_t tt_vblank_next(int mon, int64_t after_ns)
{
    tt_vblank_info v;
    tt_vblank_query(mon, after_ns, &v);
    return v.last_ns + v.period_ns;
}

int64_t tt_vblank_now(void) { return mono_ns(); }

/* Returns at the first vblank the counter counts after after_ns: when the count at now exceeds the count at
 * after_ns. On a grid that does not move that is the first grid vblank later than after_ns.
 * Bug: the wait was on the time alone (the first vblank of the grid in effect later than after_ns). Feedback
 * that moved the grid later while a waiter slept (the previous grid ran early) made that the vblank the
 * previous wait had already returned on: the wait returned at once, within the same counted vblank, and a
 * DwmFlush-paced loop rendered an extra frame at every such re-anchor. */
void tt_vblank_wait(int mon, int64_t after_ns)
{
    static __thread bool slack_low = false;
    if (__builtin_expect(!slack_low, 0)) {
        int slack = prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0);
        if (slack > 1000) prctl(PR_SET_TIMERSLACK, 1000UL, 0, 0, 0);
        slack_low = true;
    }
    tt_vblank_info v;
    void *orig_out = __atomic_load_n(&tt_wl_monitor(mon)->output, __ATOMIC_ACQUIRE);
    tt_vblank_query(mon, after_ns, &v);
    const uint64_t count0 = v.count;
    /* Guard vblank_waiters across interruptible futex wait so TerminateThread unwind never leaks it */
    tt::UnwindUndo waiter_undo((void *)nullptr,
        [](void *p) { if (p) __atomic_sub_fetch((uint32_t *)p, 1u, __ATOMIC_RELEASE); },
        /*at_end=*/true);
    tt_nosuspend_enter();
    uint32_t prev_waiters = __atomic_fetch_add(&vblank_waiters, 1, __ATOMIC_SEQ_CST);
    waiter_undo.held(&vblank_waiters);
    tt_nosuspend_leave();
    __atomic_store_n(&vblank_last_wait_ns, after_ns, __ATOMIC_RELEASE);
    if (prev_waiters == 0) tt_wl_pres_rearm_now(false);
    for (;;) {
        uint32_t w = __atomic_load_n(&wake_word, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&tt_wl_monitor(mon)->output, __ATOMIC_ACQUIRE) != orig_out) break;
        int64_t now = mono_ns();
        tt_vblank_query(mon, now, &v);
        if (v.count > count0) break;
        int64_t next = v.last_ns + v.period_ns;   /* later than now */
        struct timespec abs = { (time_t)(next / 1000000000), (long)(next % 1000000000) };
        tt_wait_syscall(SYS_futex, &wake_word, FUTEX_WAIT_BITSET_PRIVATE, w, &abs, NULL, FUTEX_BITSET_MATCH_ANY);
    }
    tt_nosuspend_enter();
    waiter_undo.end();
    __atomic_sub_fetch(&vblank_waiters, 1, __ATOMIC_RELEASE);
    tt_nosuspend_leave();
}

void tt_vblank_ev_register(tt_vblank_ev_reg *node, void *ev_obj)
{
    if (!node || !ev_obj) return;
    tt_nosuspend_enter();
    pthread_mutex_lock(&ev_wait_lock);
    node->ev = ev_obj;
    node->prev = nullptr;
    node->next = ev_wait_head;
    if (ev_wait_head) ev_wait_head->prev = node;
    ev_wait_head = node;
    uint32_t prev = __atomic_fetch_add(&ev_wait_count, 1u, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&ev_wait_lock);
    tt_nosuspend_leave();
    __atomic_store_n(&vblank_last_wait_ns, mono_ns(), __ATOMIC_RELEASE);
    if (prev == 0) tt_wl_pres_rearm_now(false);
}

static void vblank_ev_unlink_locked(tt_vblank_ev_reg *node)
{
    if (node->ev) {
        auto *p = (tt_vblank_ev_reg *)node->prev;
        auto *nx = (tt_vblank_ev_reg *)node->next;
        if (p) p->next = nx;
        else if (ev_wait_head == node) ev_wait_head = nx;
        if (nx) nx->prev = p;
        node->ev = node->prev = node->next = nullptr;
        __atomic_sub_fetch(&ev_wait_count, 1u, __ATOMIC_RELEASE);
    }
}

void tt_vblank_ev_unregister_plain(tt_vblank_ev_reg *node)
{
    if (!node) return;
    tt::PlainLock l(ev_wait_lock);
    vblank_ev_unlink_locked(node);
}

void tt_vblank_ev_unregister(tt_vblank_ev_reg *node)
{
    if (!node) return;
    if (tt_unwind_ending || tt_nosuspend) {
        tt::PlainLock l(ev_wait_lock);
        vblank_ev_unlink_locked(node);
        return;
    }
    tt::SysvScopedLock l(ev_wait_lock);
    vblank_ev_unlink_locked(node);
}

bool tt_vblank_has_waiters(int64_t now_ns)
{
    if (__atomic_load_n(&vblank_waiters, __ATOMIC_ACQUIRE) > 0 ||
        __atomic_load_n(&ev_wait_count, __ATOMIC_ACQUIRE) > 0) return true;
    int64_t last = __atomic_load_n(&vblank_last_wait_ns, __ATOMIC_ACQUIRE);
    return last != 0 && now_ns - last < 1000000000LL;
}

/* Unified vertical timing + scanline computation (TIME-11: shared by D3DKMTGetScanLine and DirectDraw).
 * The vblank grid's instant (v.last_ns, where tt_vblank_wait returns) fires inside vertical blank with
 * post_vsync lines remaining before active line 0: [0..post_vsync) maps to [vtotal - post_vsync..vtotal)
 * (in_vb = true), then [0..vactive) active scan and [vactive..vtotal - post_vsync) front porch (in_vb = true).
 * Packed timing cache: vactive 16 | vtotal 16 | mhz 20 | name hash 12. */
static uint64_t vtiming_cache[16];
static void vblank_vtiming(int mon, uint32_t vactive_override, uint32_t *vactive, uint32_t *vtotal)
{
    tt_monitor *m = tt_wl_monitor(mon);
    uint32_t nh_mode = m->native_h > 0 ? (uint32_t)m->native_h : 1080u;
    uint32_t h = vactive_override > 0 ? vactive_override : nh_mode;
    if (h > UINT32_MAX - 13u) h = UINT32_MAX - 13u;
    int mhz = sane_mhz(m->refresh_mhz);
    bool native = (h == nh_mode);
    uint32_t nh = 0;
    for (const char *c = m->name; *c; c++) nh = nh * 31 + (uint8_t)*c;
    uint64_t key = (uint64_t)(h & 0xffffu) | (uint64_t)(mhz & 0xfffff) << 32 | (uint64_t)(nh & 0xfff) << 52;
    const uint64_t key_mask = 0xffff | 0xfffffull << 32 | 0xfffull << 52;
    uint64_t c = native && h <= 0xffffu && mon >= 0 && mon < 16 ? __atomic_load_n(&vtiming_cache[mon], __ATOMIC_RELAXED) : 0;
    if (c && (c & key_mask) == key) { *vactive = h; *vtotal = (uint32_t)(c >> 16 & 0xffffu); return; }
    uint64_t vt = 0;
    if (native) {
        tt_display_mon dm;
        tt_display_monitor(mon, &dm);
        if (dm.pref_w == m->native_w && dm.pref_h > 0 && (uint32_t)dm.pref_h == h &&
            dm.pref_pixel_rate && dm.pref_htotal > 0 && dm.pref_vtotal > 0 && (uint32_t)dm.pref_vtotal > h) {
            uint64_t r = dm.pref_pixel_rate * 1000 / ((uint64_t)dm.pref_htotal * (uint64_t)dm.pref_vtotal);
            if (r * 200 >= (uint64_t)mhz * 199 && r * 200 <= (uint64_t)mhz * 201) vt = (uint64_t)dm.pref_vtotal;
        }
    }
    if (!vt) {
        uint64_t frame_ns = 1000000000000ULL / (uint64_t)mhz;
        uint64_t active_ns = frame_ns > 460000ULL ? frame_ns - 460000ULL : 0;
        if (active_ns > frame_ns / 4)
            vt = (uint64_t)h + ((uint64_t)h * 460000ULL + active_ns - 1ULL) / active_ns;
        else
            vt = (uint64_t)h * 4ULL / 3ULL;
        if (vt < (uint64_t)h + 13ULL) vt = (uint64_t)h + 13ULL;
    }
    if (vt > UINT32_MAX) vt = UINT32_MAX;
    *vactive = h; *vtotal = (uint32_t)vt;
    if (native && h <= 0xffffu && vt <= 0xffffu && mon >= 0 && mon < 16)
        __atomic_store_n(&vtiming_cache[mon], key | vt << 16, __ATOMIC_RELAXED);
}

static void vblank_warm_snap(int mon)
{
    if (mon < 0 || mon >= 16 || mon >= tt_wl_monitor_count()) return;
    uint32_t g = __atomic_load_n(&vblank_snap_gen, __ATOMIC_ACQUIRE);
    tt_monitor *m = tt_wl_monitor(mon);
    void *out = __atomic_load_n(&m->output, __ATOMIC_ACQUIRE);
    int mhz = sane_mhz(m->refresh_mhz);
    uint32_t va = 0, vt = 0;
    vblank_vtiming(mon, 0, &va, &vt);
    slot *sl = slot_for(out, mhz);
    if (sl && vt > va) {
        tt::SysvScopedLock l(write_lock);
        ScanlineSnap &sn = scanline_snap[mon];
        uint32_t sq = __atomic_load_n(&sn.seq, __ATOMIC_RELAXED);
        __atomic_store_n(&sn.seq, sq + 1u, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        sn.gen = g;
        sn.output = out;
        sn.mode_mhz = mhz;
        sn.vactive = va;
        sn.vtotal = vt;
        sn.sl = sl;
        __atomic_store_n(&sn.seq, sq + 2u, __ATOMIC_RELEASE);
    }
}

static WINAPI __attribute__((noinline, cold)) void vblank_scanline_slow(int mon, uint32_t vactive_override, uint32_t *line, bool *in_vb)
{
    uint32_t vactive, vtotal;
    vblank_vtiming(mon, vactive_override, &vactive, &vtotal);
    tt_vblank_info v;
    int64_t now = mono_ns();
    tt_vblank_query(mon, now, &v);
    uint64_t pos = 0;
    if (v.period_ns > 0 && now > v.last_ns) {
        uint64_t dt = (uint64_t)(now - v.last_ns);
        uint64_t per = (uint64_t)v.period_ns;
        if (dt >= per) {
            pos = vtotal - 1;
        } else {
            uint64_t prod = 0;
            if (tt::checked_mul(dt, (uint64_t)vtotal, &prod))
                pos = prod / per;
            else
                pos = (uint64_t)((double)dt * (double)vtotal / (double)per);
            if (pos >= vtotal) pos = vtotal - 1;
        }
    }
    uint32_t blank = vtotal - vactive;
    uint32_t post_vsync = vtotal / 60;
    if (post_vsync < 1) post_vsync = 1;
    if (post_vsync > blank) post_vsync = blank;
    if (pos < post_vsync) {
        *in_vb = true;
        *line = vtotal - post_vsync + (uint32_t)pos;
    } else {
        *line = (uint32_t)pos - post_vsync;
        *in_vb = (*line >= vactive);
    }
    vblank_warm_snap(mon);
}

static inline __attribute__((always_inline)) bool vblank_scanline_fast(int mon, uint32_t vactive_override, uint32_t *line, bool *in_vb)
{
    if (__builtin_expect((unsigned)mon < 16u, 1)) {
        uint32_t gen = __atomic_load_n(&vblank_snap_gen, __ATOMIC_ACQUIRE);
        const ScanlineSnap &sn = scanline_snap[mon];
        uint32_t s1 = __atomic_load_n(&sn.seq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(!(s1 & 1u), 1)) {
            uint32_t sgen = sn.gen;
            void *out = sn.output;
            int mhz = sn.mode_mhz;
            uint32_t vactive = sn.vactive, vtotal = sn.vtotal;
            slot *sl = sn.sl;
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&sn.seq, __ATOMIC_RELAXED) == s1 && sgen == gen && sl != nullptr, 1)) {
                uint32_t a1 = __atomic_load_n(&sl->seq, __ATOMIC_ACQUIRE);
                if (__builtin_expect(!(a1 & 1u) && __atomic_load_n(&sl->used, __ATOMIC_RELAXED), 1)) {
                    void *sout = sl->output;
                    int smhz = sl->mode_mhz;
                    int64_t anchor_ns = sl->anchor_ns;
                    int64_t period_ns = sl->period_ns;
                    __atomic_thread_fence(__ATOMIC_ACQUIRE);
                    if (__builtin_expect(__atomic_load_n(&sl->seq, __ATOMIC_RELAXED) == a1 &&
                                         sout == out && smhz == mhz && period_ns > 0 && vtotal > vactive, 1)) {
                        if (vactive_override != 0 && vactive_override != vactive) {
                            uint32_t h = vactive_override > UINT32_MAX - 13u ? UINT32_MAX - 13u : vactive_override;
                            uint64_t frame_ns = 1000000000000ULL / (uint64_t)mhz;
                            uint64_t active_ns = frame_ns > 460000ULL ? frame_ns - 460000ULL : 0;
                            uint64_t vt = active_ns > frame_ns / 4
                                ? (uint64_t)h + ((uint64_t)h * 460000ULL + active_ns - 1ULL) / active_ns
                                : (uint64_t)h * 4ULL / 3ULL;
                            if (vt < (uint64_t)h + 13ULL) vt = (uint64_t)h + 13ULL;
                            if (vt > UINT32_MAX) vt = UINT32_MAX;
                            vactive = h;
                            vtotal = (uint32_t)vt;
                            if (__builtin_expect(vtotal <= vactive, 0)) return false;
                        }
                        int64_t now = (int64_t)tt_awake_fast_100ns() * 100;
                        int64_t diff = now - anchor_ns;
                        int64_t rem = diff % period_ns;
                        if (rem < 0) rem += period_ns;
                        uint64_t prod = 0;
                        if (__builtin_expect(!tt::checked_mul((uint64_t)rem, (uint64_t)vtotal, &prod), 0))
                            return false;
                        uint64_t pos = prod / (uint64_t)period_ns;
                        if (pos >= vtotal) pos = vtotal - 1u;
                        uint32_t blank = vtotal - vactive;
                        uint32_t post_vsync = vtotal / 60u;
                        if (post_vsync < 1u) post_vsync = 1u;
                        if (post_vsync > blank) post_vsync = blank;
                        if (pos < post_vsync) {
                            *in_vb = true;
                            *line = vtotal - post_vsync + (uint32_t)pos;
                        } else {
                            *line = (uint32_t)pos - post_vsync;
                            *in_vb = (*line >= vactive);
                        }
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

WINAPI __attribute__((no_stack_protector)) void tt_vblank_scanline(int mon, uint32_t vactive_override, uint32_t *line, bool *in_vb)
{
    if (__builtin_expect(vblank_scanline_fast(mon, vactive_override, line, in_vb), 1))
        return;
    vblank_scanline_slow(mon, vactive_override, line, in_vb);
}

static WINAPI __attribute__((noinline, cold)) bool vblank_scanline_cold(int mon, uint32_t *line, bool *in_vb)
{
    if (mon < 0 || mon >= tt_wl_monitor_count()) return false;
    vblank_scanline_slow(mon, 0, line, in_vb);
    return true;
}

/* 0-spill WINAPI scanline fast path for D3DKMTGetScanLine (H11G-7): seqlock snapshot + invariant-TSC monotonic clock. */
WINAPI __attribute__((no_stack_protector)) bool tt_vblank_scanline_ms(int mon, uint32_t *line, bool *in_vb)
{
    if (__builtin_expect(vblank_scanline_fast(mon, 0, line, in_vb), 1))
        return true;
    return vblank_scanline_cold(mon, line, in_vb);
}

void tt_vblank_vrr_invalidate_drm(void *output)
{
    tt::SysvScopedLock l(write_lock);
    if (slot *s = find_slot(output)) {
        if (!__atomic_load_n(&s->vrr_fb_seen, __ATOMIC_ACQUIRE)) {
            s->gen++;
            __atomic_store_n(&s->vrr_drm_probed, 0u, __ATOMIC_RELEASE);
        }
    }
}

static WINAPI __attribute__((noinline, cold)) uint32_t vblank_vrr_probe_slow_ms(void *output, const char *output_name)
{
    tt::SysvScopedLock pl(vrr_probe_lock);
    uint32_t slot_gen = 0;
    {
        tt::SysvScopedLock l(write_lock);
        slot *s = find_slot(output);
        if (!s) {
            if (output != nullptr) return 0u;   /* removed/unknown wl_output*: never resurrect a dead slot */
            s = claim_slot(nullptr, 60000);
            if (!s) return 0u;
        }
        if (__atomic_load_n(&s->vrr_fb_seen, __ATOMIC_ACQUIRE) ||
            __atomic_load_n(&s->vrr_drm_probed, __ATOMIC_ACQUIRE))
            return __atomic_load_n(&s->vrr_active, __ATOMIC_RELAXED) ? 1u : 0u;
        slot_gen = s->gen;
    }
    int vrr = (output_name && *output_name) ? tt_display_connector_vrr_enabled(output_name) : -1;
    tt::SysvScopedLock l(write_lock);
    slot *s = find_slot(output);
    if (!s || s->gen != slot_gen) return vrr > 0 ? 1u : 0u;
    if (!__atomic_load_n(&s->vrr_fb_seen, __ATOMIC_ACQUIRE))
        __atomic_store_n(&s->vrr_active, vrr > 0 ? 1u : 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->vrr_drm_probed, 1u, __ATOMIC_RELEASE);
    return __atomic_load_n(&s->vrr_active, __ATOMIC_RELAXED) ? 1u : 0u;
}

/* Lock-free, 0-spill per-output VRR state query: wp_presentation_feedback (refresh == 0 vs > 0)
 * wins live; cold one-time DRM CRTC VRR_ENABLED probe seeds initial state before first feedback. */
WINAPI __attribute__((no_stack_protector)) uint32_t tt_vblank_vrr_active_ms(void *output, const char *output_name)
{
    for (slot_block *b = &first_slots; b; b = __atomic_load_n(&b->next, __ATOMIC_ACQUIRE)) {
        for (const auto &s : b->items) {
            uint32_t sq = __atomic_load_n(&s.seq, __ATOMIC_ACQUIRE);
            if (__builtin_expect(sq & 1u, 0)) continue;
            if (__atomic_load_n(&s.used, __ATOMIC_ACQUIRE) &&
                __atomic_load_n(&s.output, __ATOMIC_RELAXED) == output) {
                uint8_t fb = __atomic_load_n(&s.vrr_fb_seen, __ATOMIC_ACQUIRE);
                uint8_t dp = __atomic_load_n(&s.vrr_drm_probed, __ATOMIC_ACQUIRE);
                uint8_t act = __atomic_load_n(&s.vrr_active, __ATOMIC_RELAXED);
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                if (__builtin_expect(__atomic_load_n(&s.seq, __ATOMIC_RELAXED) != sq, 0))
                    return vblank_vrr_probe_slow_ms(output, output_name);
                if (__builtin_expect(fb || dp, 1))
                    return act ? 1u : 0u;
                return vblank_vrr_probe_slow_ms(output, output_name);
            }
        }
    }
    return vblank_vrr_probe_slow_ms(output, output_name);
}
