#pragma once
/* Suspend-safe RAII guards for pthread_rwlock_t:
 * - enters tt_nosuspend before acquiring so SuspendThread never parks a thread holding the lock,
 * - brackets contended blocking waits with tt_ns_blocked++ / -- (safe under outer locks since tt_nosuspend >= 2),
 * - supports optional early unlock() (idempotent; destructor is a no-op after unlock()). */
#include "titania.h"

namespace tt {

class ScopedRdLock {
    pthread_rwlock_t *l_;
public:
    explicit ScopedRdLock(pthread_rwlock_t &l) : l_(&l)
    {
        tt_nosuspend_enter();
        if (__builtin_expect(pthread_rwlock_tryrdlock(l_) != 0, 0)) {
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            pthread_rwlock_rdlock(l_);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
        }
    }
    ~ScopedRdLock() { if (l_) { pthread_rwlock_unlock(l_); tt_nosuspend_leave(); } }
    void unlock() { if (l_) { pthread_rwlock_unlock(l_); tt_nosuspend_leave(); l_ = nullptr; } }
    ScopedRdLock(const ScopedRdLock &) = delete;
    ScopedRdLock &operator=(const ScopedRdLock &) = delete;
};

static inline void tt_rwlock_wrlock_ns(pthread_rwlock_t *l)
{
    tt_nosuspend_enter();
    if (__builtin_expect(pthread_rwlock_trywrlock(l) != 0, 0)) {
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        pthread_rwlock_wrlock(l);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    }
}

static inline void tt_rwlock_unlock_ns(pthread_rwlock_t *l)
{
    pthread_rwlock_unlock(l);
    tt_nosuspend_leave();
}

class ScopedWrLock {
    pthread_rwlock_t *l_;
public:
    explicit ScopedWrLock(pthread_rwlock_t &l) : l_(&l) { tt_rwlock_wrlock_ns(l_); }
    ~ScopedWrLock() { if (l_) tt_rwlock_unlock_ns(l_); }
    void unlock() { if (l_) { tt_rwlock_unlock_ns(l_); l_ = nullptr; } }
    ScopedWrLock(const ScopedWrLock &) = delete;
    ScopedWrLock &operator=(const ScopedWrLock &) = delete;
};

} // namespace tt
