#pragma once
/* Inline suspend-safe scoped locks for SysV and already-spilling WINAPI functions.
 * Unlike tt::ScopedLock / tt::Scoped{Rd,Wr}Lock (which call WINAPI *_ms helpers
 * that each spill XMM6-15), these inline the uncontended fast path so SysV
 * callers pay 0 spills and spilling WINAPI callers pay only their own BB0 spill.
 * Do NOT use in 0-spill WINAPI fast paths. */
#include "titania.h"

WINAPI void tt_rwlock_rdlock_ns_ms(pthread_rwlock_t *l);
WINAPI void tt_rwlock_wrlock_ns_ms(pthread_rwlock_t *l);

namespace tt {

class SysvScopedLock {
    pthread_mutex_t *m_;
public:
    __attribute__((always_inline)) explicit SysvScopedLock(pthread_mutex_t &m) : m_(&m) { ::tt_mutex_lock_ns(m_); }
    __attribute__((always_inline)) ~SysvScopedLock() { if (m_) ::tt_mutex_unlock_ns(m_); }
    __attribute__((always_inline)) void unlock() { if (m_) { ::tt_mutex_unlock_ns(m_); m_ = nullptr; } }
    SysvScopedLock(const SysvScopedLock &) = delete;
    SysvScopedLock &operator=(const SysvScopedLock &) = delete;
};

static inline __attribute__((always_inline)) void tt_rwlock_rdlock_sysv(pthread_rwlock_t *l)
{
    tt_nosuspend_enter();
    if (__builtin_expect(pthread_rwlock_tryrdlock(l) != 0, 0)) {
        tt_nosuspend_leave();
        ::tt_rwlock_rdlock_ns_ms(l);
    }
}

static inline __attribute__((always_inline)) void tt_rwlock_wrlock_sysv(pthread_rwlock_t *l)
{
    tt_nosuspend_enter();
    if (__builtin_expect(pthread_rwlock_trywrlock(l) != 0, 0)) {
        tt_nosuspend_leave();
        ::tt_rwlock_wrlock_ns_ms(l);
    }
}

static inline __attribute__((always_inline)) void tt_rwlock_unlock_sysv(pthread_rwlock_t *l)
{
    pthread_rwlock_unlock(l);
    tt_nosuspend_leave();
}

class SysvScopedRdLock {
    pthread_rwlock_t *l_;
public:
    __attribute__((always_inline)) explicit SysvScopedRdLock(pthread_rwlock_t &l) : l_(&l) { tt_rwlock_rdlock_sysv(l_); }
    __attribute__((always_inline)) ~SysvScopedRdLock() { if (l_) tt_rwlock_unlock_sysv(l_); }
    __attribute__((always_inline)) void unlock() { if (l_) { tt_rwlock_unlock_sysv(l_); l_ = nullptr; } }
    SysvScopedRdLock(const SysvScopedRdLock &) = delete;
    SysvScopedRdLock &operator=(const SysvScopedRdLock &) = delete;
};

class SysvScopedWrLock {
    pthread_rwlock_t *l_;
public:
    __attribute__((always_inline)) explicit SysvScopedWrLock(pthread_rwlock_t &l) : l_(&l) { tt_rwlock_wrlock_sysv(l_); }
    __attribute__((always_inline)) ~SysvScopedWrLock() { if (l_) tt_rwlock_unlock_sysv(l_); }
    __attribute__((always_inline)) void unlock() { if (l_) { tt_rwlock_unlock_sysv(l_); l_ = nullptr; } }
    SysvScopedWrLock(const SysvScopedWrLock &) = delete;
    SysvScopedWrLock &operator=(const SysvScopedWrLock &) = delete;
};

} // namespace tt
