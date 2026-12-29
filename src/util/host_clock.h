#pragma once
/* One reading of a Linux clock for the calls that programs make thousands of times per frame: no function around libc's, and on
 * i386 libc's 64-bit call (clock_gettime converts its answer once more, and has none after January 2038). */
#include "titania.h"
#include <time.h>

struct tt_host_time { int64_t sec; uint32_t nsec; };
#ifdef __i386__
extern "C" int __clock_gettime64(clockid_t, void *) noexcept;   /* libc's headers name it only with a 64-bit time_t for the whole file */
#endif
static inline __attribute__((no_stack_protector)) tt_host_time tt_host_clock(clockid_t id)
{
#ifdef __i386__
    struct { int64_t tv_sec; uint32_t tv_nsec, pad; } t;
    __clock_gettime64(id, &t);
#else
    struct timespec t;
    clock_gettime(id, &t);
#endif
    return { t.tv_sec, (uint32_t)t.tv_nsec };
}
static inline __attribute__((no_stack_protector)) uint64_t tt_host_monotonic_100ns(void)
{
    tt_host_time t = tt_host_clock(CLOCK_MONOTONIC);
    return (uint64_t)t.sec * 10000000ull + t.nsec / 100;
}
/* a simulated suspend of N ms lasts N ms and 51 ns: a real one is no multiple of QPC's 100 ns tick either, and
 * the tests should see how CLOCK_MONOTONIC times convert then (never ahead of QPC) */
enum { tt_suspend_test_sub_ns = 51 };
static inline __attribute__((no_stack_protector)) uint64_t tt_host_boottime_100ns(void)
{
    tt_host_time t = tt_host_clock(CLOCK_BOOTTIME);
    int32_t ms = __atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED);
    return (uint64_t)t.sec * 10000000ull + (t.nsec + (ms ? tt_suspend_test_sub_ns : 0)) / 100 + (uint64_t)((int64_t)ms * 10000);
}
