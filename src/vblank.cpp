/*
 * Vertical blank timing per output, for the Windows timing APIs games pace frames with
 * (DwmFlush, DwmGetCompositionTimingInfo, D3DKMTGetScanLine, D3DKMTWaitForVerticalBlankEvent).
 *
 * Source of truth: wp_presentation feedback (wayland.cpp requests it on the surfaces Titania and
 * the Vulkan WSI commit). Each "presented" event gives the time the frame turned to light on an
 * output (converted to CLOCK_MONOTONIC), the output's refresh period and its vblank counter; it
 * becomes that output's anchor. Between feedback events, and when there never was any (headless,
 * an idle window, a compositor without presentation-time), the vblanks are a grid on
 * CLOCK_MONOTONIC: anchor + k * period, the period from the feedback while the output's mode is
 * the one the feedback came with, else from the wl_output mode's refresh. Without any feedback
 * the grid's phase is CLOCK_MONOTONIC zero (as Wine's DwmFlush).
 *
 * The vblank counter (DWM_TIMING_INFO.cRefresh) is Titania's own and only ever increases: it
 * starts at now / period and advances by the compositor's counter difference between two
 * feedback events when both carry one, else by the elapsed periods.
 *
 * Writers (the Wayland event thread, test hooks) serialise on a mutex; readers use a seqlock,
 * so D3DKMTGetScanLine in a spin loop takes no lock. Waiters sleep on a futex until the grid's
 * vblank (absolute CLOCK_MONOTONIC deadline, 1 us timer slack as the timer thread uses) or until
 * new feedback moves the grid; they never spin.
 */
#include "user.h"
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <limits.h>
#include <time.h>
#include <pthread.h>

namespace {

struct slot {
    void *output;                  /* struct wl_output*, NULL: the headless monitor */
    uint32_t seq;                  /* seqlock: odd while a writer updates */
    bool anchored;                 /* a real feedback event set the anchor */
    bool vsync_seen;               /* this output has sent vsync-flagged feedback (others are tearing presents) */
    int64_t anchor_ns;             /* CLOCK_MONOTONIC time of the last real vblank */
    uint64_t anchor_count;         /* Titania's vblank counter at anchor_ns */
    uint64_t anchor_msc;           /* the compositor's counter at anchor_ns (0: none) */
    int64_t fb_period_ns;          /* refresh period from the feedback (0: not reported) */
    int fb_mode_mhz;               /* the output's mode refresh when that feedback came */
    int64_t present_ns;            /* the last compositor present seen */
    uint64_t presents;             /* feedback events taken */
};

slot slots[17];
pthread_mutex_t write_lock = PTHREAD_MUTEX_INITIALIZER;
uint32_t wake_word;                /* bumped (and futex-woken) by every feedback event */

int64_t mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
int64_t floor_div(int64_t a, int64_t b) { int64_t q = a / b; return (a % b != 0 && (a < 0) != (b < 0)) ? q - 1 : q; }

slot *find_slot(void *output, bool create)
{
    for (auto &s : slots) {
        void *o = __atomic_load_n(&s.output, __ATOMIC_ACQUIRE);
        if (o == output && (o || s.presents || s.anchored)) return &s;
    }
    if (!create) return nullptr;
    for (auto &s : slots)   /* under write_lock: claim a free one */
        if (!s.output && !s.presents && !s.anchored) { __atomic_store_n(&s.output, output, __ATOMIC_RELEASE); return &s; }
    return nullptr;
}

struct snapshot { bool anchored; int64_t anchor_ns; uint64_t anchor_count; int64_t fb_period_ns; int fb_mode_mhz; int64_t present_ns; uint64_t presents; };
void read_slot(slot *s, snapshot *o)
{
    if (!s) { *o = {}; return; }
    for (;;) {
        uint32_t a = __atomic_load_n(&s->seq, __ATOMIC_ACQUIRE);
        if (a & 1) { __builtin_ia32_pause(); continue; }
        o->anchored = s->anchored; o->anchor_ns = s->anchor_ns; o->anchor_count = s->anchor_count;
        o->fb_period_ns = s->fb_period_ns; o->fb_mode_mhz = s->fb_mode_mhz;
        o->present_ns = s->present_ns; o->presents = s->presents;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&s->seq, __ATOMIC_RELAXED) == a) return;
    }
}

int mode_mhz(tt_monitor *m) { return m->refresh_mhz > 0 ? m->refresh_mhz : 60000; }
int64_t mhz_period(int mhz) { return (1000000000000LL + mhz / 2) / mhz; }

/* the period in effect: the feedback's while the mode is unchanged */
int64_t period_of(const snapshot &s, int mhz) { return s.fb_period_ns > 0 && s.fb_mode_mhz == mhz ? s.fb_period_ns : mhz_period(mhz); }

}   /* namespace */

void tt_vblank_feedback(void *output, int64_t ns, int64_t refresh_ns, uint64_t msc, bool vsync)
{
    int mhz = 60000;
    for (int i = 0; i < tt_wl_monitor_count(); i++) if (tt_wl_monitor(i)->output == output) { mhz = mode_mhz(tt_wl_monitor(i)); break; }
    if (refresh_ns < 0 || refresh_ns > 1000000000) refresh_ns = 0;   /* nonsense: use the mode */
    pthread_mutex_lock(&write_lock);
    slot *s = find_slot(output, true);
    if (!s) { pthread_mutex_unlock(&write_lock); return; }
    /* once an output sent vsync-aligned feedback, presents without the flag are tearing (async)
     * flips at arbitrary times: they count as presents but do not move the grid */
    bool anchor = vsync || !s->vsync_seen;
    snapshot old; read_slot(s, &old);
    if (anchor && old.anchored && ns < old.anchor_ns) anchor = false;   /* out of order: keep the newer anchor */
    __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    if (vsync) s->vsync_seen = true;
    if (anchor) {
        uint64_t count;
        if (old.anchored) {
            int64_t p = period_of(old, mhz);
            if (msc && s->anchor_msc && msc >= s->anchor_msc && msc - s->anchor_msc < (1ull << 40)) count = old.anchor_count + (msc - s->anchor_msc);
            else count = old.anchor_count + (uint64_t)((ns - old.anchor_ns + p / 2) / p);
        } else {
            /* continue the counter readers saw on the unanchored grid (ns / the mode's period), so
             * cRefresh never goes back even when the feedback's period is longer than the mode's */
            int64_t p = period_of(old, mhz);
            count = (uint64_t)(ns > 0 ? ns / p : 0);
        }
        /* readers may already have seen the old grid's count for now; the new grid (another phase,
         * another period) must not report less at now */
        int64_t now = mono_ns(), op = period_of(old, mhz);
        int64_t np = refresh_ns > 0 ? refresh_ns : op;
        uint64_t seen = old.anchored ? old.anchor_count + (uint64_t)floor_div(now - old.anchor_ns, op) : (uint64_t)floor_div(now, op);
        int64_t k_now = floor_div(now - ns, np);
        if (k_now >= 0 && count + (uint64_t)k_now < seen) count = seen - (uint64_t)k_now;
        s->anchored = true; s->anchor_ns = ns; s->anchor_count = count; s->anchor_msc = msc;
        if (refresh_ns > 0) { s->fb_period_ns = refresh_ns; s->fb_mode_mhz = mhz; }
    }
    if (ns > s->present_ns) s->present_ns = ns;
    s->presents++;
    __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&write_lock);
    __atomic_add_fetch(&wake_word, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &wake_word, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}

void tt_vblank_query(int mon, int64_t now_ns, tt_vblank_info *out)
{
    tt_monitor *m = tt_wl_monitor(mon);
    int mhz = mode_mhz(m);
    snapshot s; read_slot(find_slot(m->output, false), &s);
    int64_t p = period_of(s, mhz);
    int64_t base = s.anchored ? s.anchor_ns : 0;
    int64_t k = floor_div(now_ns - base, p);
    out->period_ns = p;
    out->last_ns = base + k * p;
    out->count = s.anchored ? s.anchor_count + (uint64_t)k : (uint64_t)k;
    out->present_ns = s.present_ns;
    out->presents = s.presents;
    out->anchored = s.anchored;
    /* the rate: the mode's when it agrees with the period (within 0.1%), else the period's */
    int64_t mp = mhz_period(mhz);
    out->refresh_mhz = (p > mp ? p - mp : mp - p) * 1000 <= mp ? mhz : (int)((1000000000000LL + p / 2) / p);
}

int64_t tt_vblank_next(int mon, int64_t after_ns)
{
    tt_vblank_info v;
    tt_vblank_query(mon, after_ns, &v);
    return v.last_ns + v.period_ns;
}

int64_t tt_vblank_now(void) { return mono_ns(); }

void tt_vblank_wait(int mon, int64_t after_ns)
{
    int slack = prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0);
    if (slack > 1000) prctl(PR_SET_TIMERSLACK, 1000UL, 0, 0, 0);
    for (;;) {
        uint32_t w = __atomic_load_n(&wake_word, __ATOMIC_ACQUIRE);
        int64_t next = tt_vblank_next(mon, after_ns), now = mono_ns();
        if (next <= now) break;
        struct timespec abs = { (time_t)(next / 1000000000), (long)(next % 1000000000) };
        syscall(SYS_futex, &wake_word, FUTEX_WAIT_BITSET_PRIVATE, w, &abs, NULL, FUTEX_BITSET_MATCH_ANY);
    }
    if (slack > 1000) prctl(PR_SET_TIMERSLACK, (unsigned long)slack, 0, 0, 0);
}
