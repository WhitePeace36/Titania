/* Sleeps until one of two words of this process no longer has its value and is woken, or until the time comes (CLOCK_MONOTONIC in
 * 100 ns, ~0: none). May return early: look again. false: the kernel cannot do it (before 5.16, or a seccomp filter): wait in short pieces */
#pragma once
#include "titania.h"
#include "../frame_trace.h"
#include <linux/futex.h>
#include <sys/syscall.h>
#include <errno.h>

static inline bool tt_futex_wait_two(const uint32_t *a, uint32_t a_val, const uint32_t *b, uint32_t b_val, uint64_t end_100ns)
{
    struct { uint64_t val, uaddr; uint32_t flags, reserved; } w[2] = {
        { a_val, (uintptr_t)a, 2 /* FUTEX_32 */ | FUTEX_PRIVATE_FLAG, 0 }, { b_val, (uintptr_t)b, 2 | FUTEX_PRIVATE_FLAG, 0 } };
    int64_t end[2] = { (int64_t)(end_100ns / 10000000), (int64_t)(end_100ns % 10000000) * 100 };   /* __kernel_timespec, 32-bit processes too */
    return tt_wait_syscall(SYS_futex_waitv, w, 2, 0, end_100ns != ~0ull ? end : NULL, CLOCK_MONOTONIC) >= 0
        || errno == EAGAIN || errno == EINTR || errno == ETIMEDOUT;
}
