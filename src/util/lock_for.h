/* A pthread mutex with a time limit: a no-suspend region from the lock on, as pthread_mutex_lock is (titania.h), so the usual
 * pthread_mutex_unlock ends it. (Bug: pthread_mutex_clocklock itself is not redirected: the unlock took the region count below 0,
 * for good, and from then on the thread could be stopped inside any lock of ours.) */
#pragma once
#include "titania.h"
bool tt_stop_due(void);   /* process_suspend.cpp */

/* waits at most ms; 0: locked, ETIMEDOUT and the like: not */
static inline int tt_mutex_lock_for(pthread_mutex_t *m, unsigned ms)
{
    int r = pthread_mutex_trylock(m);
    if (r != EBUSY) return r;
    struct timespec until;
    clock_gettime(CLOCK_MONOTONIC, &until);
    until.tv_sec += ms / 1000;
    if ((until.tv_nsec += (long)(ms % 1000) * 1000000) >= 1000000000) { until.tv_sec++; until.tv_nsec -= 1000000000; }
    if (!tt_mutex_is_region(m)) return pthread_mutex_clocklock(m, CLOCK_MONOTONIC, &until);
    tt_nosuspend_enter();
    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    while (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {   /* (as tt_mutex_lock_blocked) */
        tt_ns_blocked--;
        tt_nosuspend_leave(); tt_nosuspend_enter();
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    r = pthread_mutex_clocklock(m, CLOCK_MONOTONIC, &until);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    if (r && r != EOWNERDEAD) tt_nosuspend_leave();
    return r;
}
