/* RAII wrapper around tt_mutex_lock_plain / tt_mutex_unlock_plain (no tt_nosuspend nesting or tt_ns_blocked).
 * Use inside at_end=true UnwindUndo callbacks, which run under tt_nosuspend >= 1 (tt_undo_take /
 * tt_undo_thread_ended) or during glibc TLS teardown (free_at_thread_end). */
#pragma once
#include "titania.h"

namespace tt {
class PlainLock {
    pthread_mutex_t *m_;
public:
    explicit PlainLock(pthread_mutex_t &m) : m_(&m) { tt_mutex_lock_plain(m_); }
    ~PlainLock() { if (m_) tt_mutex_unlock_plain(m_); }
    void unlock() { if (m_) { tt_mutex_unlock_plain(m_); m_ = nullptr; } }
    PlainLock(const PlainLock &) = delete;
    PlainLock &operator=(const PlainLock &) = delete;
};
}
