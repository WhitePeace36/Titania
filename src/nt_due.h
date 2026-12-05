/* NT due times and timeouts (NULL infinite, negative relative 100 ns, positive absolute UTC FILETIME, 0 now) as
 * host deadlines, saturating: one conversion for waitable timers, threadpool timers/waits and the ntdll waits
 * (audit2 9.10/9.11/9.14, bug: `now + (-due) * 100` negated INT64_MIN and wrapped for due times past ~29 years,
 * so a "never" due time such as 0x7FFFFFFFFFFFFFFF fired at once). */
#pragma once
#include <stdint.h>
#include <time.h>

/* 100 ns from now until v (0: due already); unsigned, so INT64_MIN ("forever") has its positive counterpart */
static inline uint64_t tt_due_100ns(int64_t v, uint64_t ft_now)
{
    if (v < 0) return 0 - (uint64_t)v;
    return (uint64_t)v > ft_now ? (uint64_t)v - ft_now : 0;
}
/* d (100 ns) after mono_now as a CLOCK_MONOTONIC deadline in ns; INT64_MAX: beyond what int64 ns hold (never) */
static inline int64_t tt_due_mono_ns(uint64_t d, int64_t mono_now)
{
    if (d >= (uint64_t)(INT64_MAX - mono_now) / 100) return INT64_MAX;
    return mono_now + (int64_t)(d * 100);
}
/* d (100 ns) in ms, rounded up, at most cap (INFINITE: as long as no timeout) */
static inline uint32_t tt_due_ms(uint64_t d, uint32_t cap)
{
    uint64_t ms = d / 10000 + (d % 10000 != 0);
    return ms >= cap ? cap : (uint32_t)ms;
}
/* a host wait's absolute CLOCK_MONOTONIC deadline must fit its timespec (32-bit time_t on i386): timer threads
 * sleep at most this long at a time and look again, a far-future deadline costs one wake-up a day */
static const int64_t TT_DUE_MAX_SLEEP_NS = 86400LL * 1000000000;
/* sync.cpp: the wall clock timers convert absolute due times with (FILETIME; the test hook can skew it), and the
 * clock-set watcher: fn runs on a native thread after every wall-clock set */
uint64_t tt_timer_ft_now(void);
void tt_clock_watch(void (*fn)(void));
/* changes with every clock set, before the handlers run: read it before converting an absolute due time and again
 * once the result is where the handler looks (under its lock); changed: convert again */
uint32_t tt_clock_set_seq(void);
/* an ntdll timeout (NULL: INFINITE) in ms for a wait that takes one, at most INFINITE - 1. The wall clock is read for
 * absolute ones only. Limits (audit2 L3): an absolute timeout is converted once, so it neither follows a clock set
 * nor lasts beyond ~49.7 days */
static inline uint32_t tt_nt_timeout_val_ms(int64_t v)
{
    uint64_t ft = 0;
    if (v > 0) { struct timespec n; clock_gettime(CLOCK_REALTIME, &n); ft = (uint64_t)n.tv_sec * 10000000 + (uint64_t)n.tv_nsec / 100 + 116444736000000000ULL; }
    return tt_due_ms(tt_due_100ns(v, ft), 0xFFFFFFFEu);   /* (bug, audit2 9.14: -INT64_MIN overflowed) */
}
static inline uint32_t tt_nt_timeout_ms(const int64_t *t)
{
    return t ? tt_nt_timeout_val_ms(*t) : 0xFFFFFFFFu;
}
