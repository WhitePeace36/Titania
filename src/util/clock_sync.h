#pragma once
#include "titania.h"
#include "filetime.h"
#include "muldiv64.h"
#include <stdint.h>

extern "C" {
WINAPI uint64_t tt_qpc_fast_100ns(void);   /* kernel32.cpp: shared leaf invariant-TSC QPC */
}
extern uint32_t tt_suspend_bias_epoch;     /* process.cpp: bumped around suspend_bias updates */

/* Single-read coherent QPC / InterruptTime / UnbiasedInterruptTime snapshot (100 ns units).
 * Derives unbiased time from ONE biased read (tt_qpc_fast_100ns() + tt_tick_offset_100ns) minus
 * the cached suspend bias (tt_suspend_bias_ns()) so biased and unbiased values never straddle a
 * 100 ns tick boundary or a live suspend/resume transition. */
struct tt_clock_sample {
    uint64_t qpc;          /* QPC (100 ns, CLOCK_BOOTTIME / invariant TSC, unshifted) */
    uint64_t intr;         /* biased InterruptTime = qpc + tt_tick_offset_100ns */
    uint64_t unbiased;     /* unbiased InterruptTime derived from the same intr read */
    uint64_t bias_100ns;   /* unsigned suspend bias in 100 ns (0 when <= 0) */
    int64_t  bias_ns;      /* signed CLOCK_BOOTTIME - CLOCK_MONOTONIC in ns */
};

static inline uint64_t tt_suspend_bias_100ns(void)
{
    int64_t b = tt_suspend_bias_ns();
    if (b <= 0) return 0;
    uint32_t rem;
    return tt_div64_32((uint64_t)b, 100u, &rem);
}

static inline uint64_t tt_interrupt_time_precise_100ns(void)
{
    return tt_qpc_fast_100ns() + tt_tick_offset_100ns;
}

static inline tt_clock_sample tt_clock_sample_now(bool signed_bias = false)
{
    int64_t bias_ns = 0;
    uint64_t qpc = 0;
    for (int tries = 0; ; tries++) {
        uint32_t ep1 = __atomic_load_n(&tt_suspend_bias_epoch, __ATOMIC_ACQUIRE);
        qpc = tt_qpc_fast_100ns();
        bias_ns = tt_suspend_bias_ns();
        uint32_t ep2 = __atomic_load_n(&tt_suspend_bias_epoch, __ATOMIC_ACQUIRE);
        if (__builtin_expect(ep1 == ep2 || tries >= 4, 1)) break;
    }
    uint64_t intr = qpc + tt_tick_offset_100ns;
    uint32_t rem;
    uint64_t bias_100ns = bias_ns > 0 ? tt_div64_32((uint64_t)bias_ns, 100u, &rem) : 0;
    uint64_t unbiased;
    if (bias_ns >= 0)
        unbiased = intr >= bias_100ns ? intr - bias_100ns : 0;
    else if (signed_bias)
        unbiased = intr + tt_div64_32(0ull - (uint64_t)bias_ns, 100u, &rem);
    else
        unbiased = intr;
    return { qpc, intr, unbiased, bias_100ns, bias_ns };
}

static inline uint64_t tt_unbiased_interrupt_time_precise_100ns(void)
{
    return tt_clock_sample_now(true).unbiased;
}

static inline uint64_t tt_boot_filetime_measure(void)
{
    uint64_t best_span = UINT64_MAX, best_boot = 0;
    for (int i = 0; i < 6; i++) {
        uint64_t b1 = tt_boottime_100ns();
        uint64_t real = tt_now_ft100();
        uint64_t b2 = tt_boottime_100ns();
        uint64_t span = b2 >= b1 ? b2 - b1 : UINT64_MAX;
        if (span < best_span) {
            best_span = span;
            uint64_t mid = b1 + span / 2;
            best_boot = real >= mid ? real - mid : 0;
            if (span <= 2) break;   /* <= 200 ns bracket */
        }
    }
    return best_boot;
}

/* Process-wide cached boot FILETIME (CLOCK_REALTIME - tt_boottime_100ns(), bracketed once and
 * refreshed only when the wall-clock/boot offset steps by more than 10 ms). */
inline uint64_t tt_boot_filetime_100ns_at(uint64_t real)
{
    static uint64_t cached = 0;
    auto diff100 = [](uint64_t a, uint64_t b) { return a >= b ? a - b : b - a; };
    uint64_t c = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    uint64_t up = tt_qpc_fast_100ns();
    uint64_t est = real >= up ? real - up : 0;
    if (__builtin_expect(c != 0 && diff100(est, c) <= 100000ull /* 10 ms */, 1))
        return c;
    uint64_t fresh = tt_boot_filetime_measure();
    if (c != 0 && diff100(fresh, c) <= 100000ull)
        return c;
    if (__atomic_compare_exchange_n(&cached, &c, fresh, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
        return fresh;
    return (c != 0 && diff100(c, fresh) <= 100000ull) ? c : fresh;
}
inline uint64_t tt_boot_filetime_100ns(void)
{
    return tt_boot_filetime_100ns_at(tt_now_ft100());
}
