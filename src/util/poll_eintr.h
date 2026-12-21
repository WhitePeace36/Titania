/* poll_eintr.h: EINTR-safe poll() that preserves remaining CLOCK_MONOTONIC deadline. */
#pragma once
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <time.h>

static inline int tt_poll_eintr(struct pollfd *fds, nfds_t nfds, int timeout_ms)
{
    if (timeout_ms <= 0) {
        int r;
        do r = poll(fds, nfds, timeout_ms); while (r < 0 && errno == EINTR);
        return r;
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t deadline_ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + (uint64_t)timeout_ms * 1000000ull;
    int rem = timeout_ms;
    for (;;) {
        int r = poll(fds, nfds, rem);
        if (r >= 0 || errno != EINTR) return r;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
        if (now_ns >= deadline_ns) return 0;
        uint64_t left = (deadline_ns - now_ns + 999999ull) / 1000000ull;
        rem = left > (uint64_t)INT_MAX ? INT_MAX : (int)left;
    }
}

static inline int tt_poll_fd_eintr(int fd, short events, int timeout_ms, short *revents_out = nullptr)
{
    struct pollfd pfd = { fd, events, 0 };
    int r = tt_poll_eintr(&pfd, 1, timeout_ms);
    if (revents_out) *revents_out = (r > 0) ? pfd.revents : 0;
    return r;
}
