/*
 * The threads inside a blocking operation of an object. A close has to wait until they are out, and a thread that was ended
 * with TerminateThread never gets out: a plain count would make that wait endless.
 *
 *   enter/leave   under the object's lock; leave does nothing, and says false, for a thread that was already dropped
 *   drop_ended    under the object's lock: forgets the threads that have ended, calls gone(tid) for each
 *   wait_out      under the object's lock: until every thread has left or ended
 *   tt_cond_wait_look   wait on c until signalled, deadline passes, or a thread ends/suspends or ExitProcess runs
 */
#ifndef TT_IO_THREADS_H
#define TT_IO_THREADS_H

#include "titania.h"
#include <algorithm>
#include <vector>

extern bool tt_thread_tid_stopped(pid_t tid, bool suspended_too);
/* false: deadline_ns (CLOCK_MONOTONIC, negative: none) has passed. true: signalled, or a thread/exit state changed */
extern WINAPI bool tt_cond_wait_look(pthread_cond_t *c, pthread_mutex_t *m, int64_t deadline_ns = -1) __attribute__((cold));

struct tt_io_threads {
    std::vector<pid_t> tids;   /* (a thread may be in it more than once) */

    bool idle() const { return tids.empty(); }
    void enter() { tids.push_back(tt_current()->tid); }
    bool leave(pid_t tid)
    {
        auto it = std::find(tids.begin(), tids.end(), tid);
        if (it == tids.end()) return false;
        *it = tids.back();
        tids.pop_back();
        return true;
    }
    template <typename F> void drop_ended(F gone)
    {
        for (size_t i = 0; i < tids.size();) {
            pid_t tid = tids[i];
            if (!tt_thread_tid_stopped(tid, false)) { i++; continue; }
            tids[i] = tids.back();
            tids.pop_back();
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
};

#endif
