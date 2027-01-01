#pragma once
/* One byte of a file as a lock that the kernel drops with the process (F_OFD_SETLK / F_OFD_SETLKW: it belongs
 * to the open file, so a second open() of the same process conflicts with the first). */
#include "titania.h"
#include "nested_suspend.h"
#include <errno.h>
#include <fcntl.h>

/* type: F_RDLCK (shared), F_WRLCK, F_UNLCK. Non-blocking; false with errno EAGAIN or EACCES if held */
static inline bool tt_byte_lock(int fd, off_t at, short type)
{
    struct flock f = {};
    f.l_type = type; f.l_whence = SEEK_SET; f.l_start = at; f.l_len = 1;
    int r;
    do r = fcntl(fd, F_OFD_SETLK, &f); while (r < 0 && errno == EINTR);
    return r == 0;
}
/* Blocking suspend-safe byte lock (F_OFD_SETLKW): nests tt_nosuspend + tt_ns_blocked and retries EINTR.
 * Preserves errno across tt_nosuspend_leave(). Callers keeping the lock must hold an outer tt_nosuspend_enter(). */
static inline bool tt_byte_lock_wait(int fd, off_t at, short type)
{
    if (type == F_UNLCK) return tt_byte_lock(fd, at, F_UNLCK);
    struct flock f = {};
    f.l_type = type; f.l_whence = SEEK_SET; f.l_start = at; f.l_len = 1;
    int r;
    tt_nosuspend_enter();
    tt_ns_blocked++;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    do r = fcntl(fd, F_OFD_SETLKW, &f); while (r < 0 && errno == EINTR);
    int saved = errno;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked--;
    tt_nosuspend_leave();
    if (r != 0) errno = saved;
    return r == 0;
}
/* does another open file hold it, shared or not? */
static inline bool tt_byte_held(int fd, off_t at)
{
    struct flock f = {};
    f.l_type = F_WRLCK; f.l_whence = SEEK_SET; f.l_start = at; f.l_len = 1;
    int r;
    do r = fcntl(fd, F_OFD_GETLK, &f); while (r < 0 && errno == EINTR);
    return r == 0 && f.l_type != F_UNLCK;
}
