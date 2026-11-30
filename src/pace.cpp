/*
 * Commit pacing for the frames Titania commits itself (GDI window content): which commits wait
 * for the previous frame to be shown (wp_fifo_v1.wait_barrier) and when they are meant to turn to
 * light (wp_commit_timer_v1.set_timestamp, on the output's vblank grid from vblank.cpp).
 *
 * A window's GDI content reaches the compositor whenever the application flushes it. Without a
 * constraint the compositor shows whatever arrived last before its latching deadline (mailbox):
 * two frames of an animation that fall into the same refresh cycle, because a timer fired a bit
 * early or the frame before a bit late, cost the first one (never shown) and leave the cycle after
 * without a new frame. That is the judder of a timer-driven animation at about the refresh rate.
 *
 * So a commit that looks like a new frame (at least half a refresh period after the commit
 * before) and finds one or two commits not yet presented queues behind them: it becomes visible
 * one refresh after its predecessor. (Two is the normal state of an animation at the refresh rate
 * on a compositor that latches a refresh ahead: one frame latched and on its way to the screen,
 * one just committed. "Not presented" does not tell "not latched"; the barrier does, in the
 * compositor: a predecessor that is latched already holds nobody up.) Everything else stays mailbox:
 *   - commits in quick succession (a frame drawn in several flushes, mouse-driven redraws faster
 *     than the display): the newest replaces what is not on screen yet, as before;
 *   - a frame that finds three commits not yet presented (the application is faster than the
 *     display): it replaces the queued one, so the queue never grows past one waiting frame;
 *   - nothing presented for four periods (occluded, minimised, a compositor without feedback):
 *     the bookkeeping starts over and nothing is constrained.
 *
 * The logic is pure (times and the grid come in, a plan goes out); wayland.cpp applies the plan
 * and reports each commit's wp_presentation feedback back.
 */
#include "user.h"

static const int64_t min_period_ns = 500000, max_period_ns = 1000000000;   /* as vblank.cpp: 2 kHz .. 1 Hz */

void tt_pace_commit(tt_pace *p, int64_t now_ns, int64_t period_ns, int64_t next_vblank_ns, bool anchored, unsigned modes, tt_pace_plan *out)
{
    out->wait = false; out->target_ns = 0;
    bool grid = period_ns >= min_period_ns && period_ns <= max_period_ns;
    int64_t gap = now_ns - p->last_commit_ns;
    /* the first commit, a long pause, a clock that went back, no usable grid: start over */
    if (!p->commits || !grid || gap < 0 || gap >= 4 * period_ns) {
        tt_pace_restart(p);
        gap = -1;
    }
    out->epoch = p->epoch;
    if (grid) {
        /* the vblank this commit can reach at best: the next one, behind what is queued before it */
        if (next_vblank_ns <= now_ns) next_vblank_ns += ((now_ns - next_vblank_ns) / period_ns + 1) * period_ns;
        int64_t target = next_vblank_ns;
        bool frame = gap >= 0 && gap * 2 >= period_ns;
        if (frame && p->outstanding >= 1 && p->outstanding <= 2 && (modes & (TT_PACE_FIFO | TT_PACE_TIME))) {
            /* one refresh after the predecessor; a predecessor whose vblank has passed unseen
             * (it missed the deadline) is on screen at the next one at the earliest */
            if (p->last_target_ns + period_ns > target) target = p->last_target_ns + period_ns;
            /* never further ahead than the queue is deep */
            if (target > next_vblank_ns + period_ns) target = next_vblank_ns + period_ns;
            out->wait = true;
            /* a timestamp only on a grid that is phase-locked to the compositor: the target is
             * "not before", so half a period early means "at this vblank" whichever way the
             * grid is off by less than that */
            if ((modes & TT_PACE_TIME) && anchored) out->target_ns = target - period_ns / 2;
            p->waits++;
            if (out->target_ns) p->stamps++;
        } else if (p->outstanding && p->last_target_ns > target) target = p->last_target_ns;   /* behind a queued frame: with it */
        p->last_target_ns = target;
    }
    p->last_commit_ns = now_ns;
    p->outstanding++;
    p->commits++;
}

/* the commits so far no longer count (their surface is gone, or they are too old to be queued):
 * their feedback, when it comes, is counted but holds nobody up */
void tt_pace_restart(tt_pace *p)
{
    p->epoch++; p->outstanding = 0; p->last_target_ns = 0;
}

void tt_pace_resolved(tt_pace *p, uint32_t epoch, bool presented)
{
    if (presented) p->presented++; else p->discarded++;
    if (epoch == p->epoch && p->outstanding > 0) p->outstanding--;
}
