/* sleep_flag.h: "a thread may sleep on this futex word", for a waker that makes a system call only then. A flag, not a count: a
 * thread that TerminateThread ends in its sleep never takes a count back, and every later wake would be a system call that
 * wakes nobody. Each waiter sets it before it looks at the word (again) on every round; the first waker takes it and wakes all.
 * Only for words that count up: with one that returns to an old value a waiter can sleep on after its flag was taken. */
#pragma once
#include <stdint.h>

static inline __attribute__((always_inline)) void tt_sleep_flag_set(uint32_t *f) { __atomic_store_n(f, 1u, __ATOMIC_SEQ_CST); }
/* after the word has changed: whether to wake (all of them) */
static inline __attribute__((always_inline)) bool tt_sleep_flag_take(uint32_t *f)
{
    return __atomic_load_n(f, __ATOMIC_SEQ_CST) && __atomic_exchange_n(f, 0u, __ATOMIC_SEQ_CST);
}
