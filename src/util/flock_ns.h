#pragma once
/* Suspend-safe flock() helpers:
 * - tt_flock_eintr_blocked(): wraps blocking flock() in nested tt_nosuspend_enter() + tt_ns_blocked++
 *   (safe whether or not caller already holds a region lock / outer tt_nosuspend).
 * - tt_flock_lock_ns() / tt_flock_unlock_ns() / tt_flock_close_ns(): holds tt_nosuspend across the
 *   flock critical section so SuspendThread never parks a thread holding a cross-process flock.
 * - tt::ScopedFlockFd: RAII owning fd + flock + tt_nosuspend guard. */
#include "titania.h"
#include <errno.h>
#include <sys/file.h>
#include <unistd.h>

static inline int tt_flock_eintr_blocked(int fd, int op)
{
    int r;
    if (op & LOCK_NB) {
        do r = flock(fd, op); while (r < 0 && errno == EINTR);
        return r;
    }
    tt_nosuspend_enter();
    tt_ns_blocked++;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    do r = flock(fd, op); while (r < 0 && errno == EINTR);
    int saved = errno;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked--;
    tt_nosuspend_leave();
    if (r != 0) errno = saved;
    return r;
}

static inline int tt_flock_lock_ns(int fd, int op)
{
    tt_nosuspend_enter();
    int r = tt_flock_eintr_blocked(fd, op);
    if (r != 0) {
        int saved = errno;
        tt_nosuspend_leave();
        errno = saved;
    }
    return r;
}

static inline void tt_flock_unlock_ns(int fd)
{
    int saved = errno;
    if (fd >= 0) flock(fd, LOCK_UN);
    tt_nosuspend_leave();
    errno = saved;
}

static inline int tt_flock_close_ns(int fd)
{
    int saved = errno;
    int r = fd >= 0 ? close(fd) : 0;
    tt_nosuspend_leave();
    if (r == 0) errno = saved;
    return r;
}

namespace tt {

class ScopedFlockFd {
    int fd_ = -1;
    bool locked_ = false;
public:
    ScopedFlockFd() = default;
    explicit ScopedFlockFd(int fd) : fd_(fd) {}
    ~ScopedFlockFd() { close(); }
    ScopedFlockFd(const ScopedFlockFd &) = delete;
    ScopedFlockFd &operator=(const ScopedFlockFd &) = delete;

    int fd() const { return fd_; }
    bool locked() const { return locked_; }
    void reset(int fd) { close(); fd_ = fd; }
    int lock(int op)
    {
        if (fd_ < 0) { errno = EBADF; return -1; }
        if (locked_) return tt_flock_eintr_blocked(fd_, op);
        int r = tt_flock_lock_ns(fd_, op);
        if (r == 0) locked_ = true;
        return r;
    }
    void unlock()
    {
        if (locked_) {
            locked_ = false;
            tt_flock_unlock_ns(fd_);
        }
    }
    void close()
    {
        if (fd_ >= 0) {
            int f = fd_;
            fd_ = -1;
            if (locked_) {
                locked_ = false;
                tt_flock_close_ns(f);
            } else {
                ::close(f);
            }
        }
    }
};

} // namespace tt
