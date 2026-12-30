#pragma once
/* Suspend-safe RAII guards for pthread_rwlock_t:
 * - enters tt_nosuspend before acquiring so SuspendThread never parks a thread holding the lock,
 * - nests a second tt_nosuspend_enter() around contended pthread_rwlock_{rd,wr}lock() with tt_ns_blocked++
 *   (tt_nosuspend >= 2): glibc's rwlock mutates shared __readers/WRLOCKED ownership BEFORE entering
 *   futex(FUTEX_WAIT), so suspend_handler must NEVER park a thread inside that futex (it instead sets
 *   susp_in=4 + susp_ack immediately and defers parking until tt_nosuspend_leave() after unlock),
 * - supports optional early unlock() (idempotent; destructor is a no-op after unlock()). */
#include "titania.h"

WINAPI void tt_rwlock_rdlock_ns_ms(pthread_rwlock_t *l);
WINAPI void tt_rwlock_wrlock_ns_ms(pthread_rwlock_t *l);
WINAPI void tt_rwlock_unlock_ns_ms(pthread_rwlock_t *l);

namespace tt {

static inline __attribute__((always_inline)) void tt_rwlock_rdlock_ns(pthread_rwlock_t *l)
{
    ::tt_rwlock_rdlock_ns_ms(l);
}

static inline __attribute__((always_inline)) void tt_rwlock_wrlock_ns(pthread_rwlock_t *l)
{
    ::tt_rwlock_wrlock_ns_ms(l);
}

static inline __attribute__((always_inline)) void tt_rwlock_unlock_ns(pthread_rwlock_t *l)
{
    ::tt_rwlock_unlock_ns_ms(l);
}

class ScopedRdLock {
    pthread_rwlock_t *l_;
public:
    __attribute__((always_inline)) explicit ScopedRdLock(pthread_rwlock_t &l) : l_(&l) { ::tt_rwlock_rdlock_ns_ms(l_); }
    __attribute__((always_inline)) ~ScopedRdLock() { if (l_) ::tt_rwlock_unlock_ns_ms(l_); }
    __attribute__((always_inline)) void unlock() { if (l_) { ::tt_rwlock_unlock_ns_ms(l_); l_ = nullptr; } }
    ScopedRdLock(const ScopedRdLock &) = delete;
    ScopedRdLock &operator=(const ScopedRdLock &) = delete;
};

class ScopedWrLock {
    pthread_rwlock_t *l_;
public:
    __attribute__((always_inline)) explicit ScopedWrLock(pthread_rwlock_t &l) : l_(&l) { ::tt_rwlock_wrlock_ns_ms(l_); }
    __attribute__((always_inline)) ~ScopedWrLock() { if (l_) ::tt_rwlock_unlock_ns_ms(l_); }
    __attribute__((always_inline)) void unlock() { if (l_) { ::tt_rwlock_unlock_ns_ms(l_); l_ = nullptr; } }
    ScopedWrLock(const ScopedWrLock &) = delete;
    ScopedWrLock &operator=(const ScopedWrLock &) = delete;
};

} // namespace tt
