#pragma once
/* Waiter-count futex locks (bit 0: held, bits 1..31: sleepers, +2 each): the sleeping part of the contended path, shared by
 * the object and handle-table locks (sync.cpp) and the port lock (iocp.cpp). Called in a no-suspend region, the lock not
 * held. A thread that is stopped in this sleep does not count while it is stopped (suspend_handler, process_suspend.cpp):
 * TerminateThread would leave its count behind for good, and then no lock and unlock could ever take the fast path again. */
#include "titania.h"
#include "nested_suspend.h"

extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uint32_t *tt_count_lock_wait;   /* the lock this thread sleeps for */
WINAPI bool tt_count_lock_stop(uint32_t *l) __attribute__((cold));   /* process_suspend.cpp */

static inline __attribute__((always_inline)) void tt_count_lock_sleep(uint32_t *l, int (WINAPI *futex_wait)(uint32_t *, uint32_t, const struct timespec *))
{
    uint32_t v = __atomic_add_fetch(l, 2u, __ATOMIC_RELAXED);
    for (;;) {
        if (!(v & 1u)) {
            if (__atomic_compare_exchange_n(l, &v, (v - 2u) | 1u, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
            continue;
        }
        tt_count_lock_wait = l;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_count_lock_stop(l)) { v = __atomic_load_n(l, __ATOMIC_RELAXED); continue; }
        tt_promote_nested_suspend();
        futex_wait(l, v, NULL);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_count_lock_wait = NULL;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        v = __atomic_load_n(l, __ATOMIC_RELAXED);
    }
}
