/* A pthread mutex with a time limit: a no-suspend region from the lock on, as pthread_mutex_lock is (titania.h), so the usual
 * pthread_mutex_unlock ends it. (Bug: pthread_mutex_clocklock itself is not redirected: the unlock took the region count below 0,
 * for good, and from then on the thread could be stopped inside any lock of ours.) */
#pragma once
#include "titania.h"
#include "nested_suspend.h"
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */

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
    const uintptr_t futex = (uintptr_t)&m->__data.__lock | ((m->__data.__kind & 128) ? 1u : 0u);
    const uintptr_t prev_futex = tt_blocked_futex;
    tt_blocked_futex = futex;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked++;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    while (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {   /* (as tt_mutex_lock_blocked) */
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_blocked_futex = prev_futex;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_nosuspend_leave(); tt_nosuspend_enter();
        tt_blocked_futex = futex;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    tt_promote_nested_suspend();
    r = pthread_mutex_clocklock(m, CLOCK_MONOTONIC, &until);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked--;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_blocked_futex = prev_futex;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (r && r != EOWNERDEAD) tt_nosuspend_leave();
    return r;
}
