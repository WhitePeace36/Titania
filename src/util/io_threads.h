/*
 * The threads inside a blocking operation of an object. A close has to wait until they are out, and a thread that was ended
 * with TerminateThread never gets out: a plain count would make that wait endless.
 *
 *   enter/leave   under the object's lock; leave does nothing, and says false, for a thread that was already dropped
 *   drop_ended    under the object's lock: forgets the threads that have ended, calls gone(tid) for each
 *   wait_out      under the object's lock: until every thread has left or ended
 *   wait_others   the same, but no wait at all for a thread that is in it itself (a call out of the program's callback)
 *   tt_cond_wait_look   the wait of a loop that calls drop_ended: an ended thread signals nothing, so look now and then
 */
#ifndef TT_IO_THREADS_H
#define TT_IO_THREADS_H

#include "titania.h"
#include <algorithm>
#include <vector>

extern bool tt_thread_tid_stopped(pid_t tid, bool suspended_too);
static inline bool tt_cond_wait_look(pthread_cond_t *c, pthread_mutex_t *m, int64_t deadline_ns = -1);

struct tt_io_threads {
    std::vector<pid_t> tids;   /* (a thread may be in it more than once) */

    bool idle() const { return tids.empty(); }
    void enter() { tids.push_back(tt_current()->tid); }
    bool leave(pid_t tid)
    {
        auto it = std::find(tids.begin(), tids.end(), tid);
        if (it == tids.end()) return false;
        tids.erase(it);
        return true;
    }
    template <typename F> void drop_ended(F gone)
    {
        for (size_t i = 0; i < tids.size();) {
            pid_t tid = tids[i];
            if (!tt_thread_tid_stopped(tid, false)) { i++; continue; }
            tids.erase(tids.begin() + (ptrdiff_t)i);
            gone(tid);
        }
    }
    void wait_out(pthread_cond_t *c, pthread_mutex_t *m)
    {
        for (;; tt_cond_wait_look(c, m)) {
            drop_ended([](pid_t) {});
            if (idle()) return;
        }
    }
    void wait_others(pthread_cond_t *c, pthread_mutex_t *m)
    {
        if (std::find(tids.begin(), tids.end(), tt_current()->tid) == tids.end()) wait_out(c, m);
    }
};

/* false: deadline_ns (CLOCK_MONOTONIC, negative: none) has passed. true: signalled, or 50 ms are over */
static inline bool tt_cond_wait_look(pthread_cond_t *c, pthread_mutex_t *m, int64_t deadline_ns)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec, until = now + 50000000;
    if (deadline_ns >= 0) {
        if (now >= deadline_ns) return false;
        until = std::min(until, deadline_ns);
    }
    ts = { (time_t)(until / 1000000000LL), (long)(until % 1000000000LL) };
    pthread_cond_clockwait(c, m, CLOCK_MONOTONIC, &ts);
    return true;
}

#endif
