/* known_wait.h: the waits of the program's threads that the clock of KUSER_SHARED_DATA knows (kuser.cpp).
 * The clock slows down only while every thread of the program is in one of them; a thread in any other wait (a
 * driver's, DNS, a lock) keeps it at its pace. A wait that nobody marks therefore costs wake-ups, never a late time.
 * Put it around the system call that sleeps and nothing else: no code of the program's may run before it ends. errno
 * stays. Host threads without a TEB run none of the program's code and are not counted. */
#pragma once
#include "titania.h"

namespace tt_process { extern __thread tt_thread *bound_thread; }
extern bool tt_kuser_mapped;   /* false: the clock is slow (or there is none) */
void tt_kuser_woke(void);      /* kuser.cpp: the page is brought up to date and the clock runs again */

/* 1 while the thread is in a known wait: in the page of its TEB, which no other thread writes to */
static inline uint32_t *tt_wait_mark(const tt_thread *t) { return (uint32_t *)(t->teb + 0x1FF0); }

struct tt_known_wait {
    uint32_t *const mark = tt_process::bound_thread ? tt_wait_mark(tt_process::bound_thread) : nullptr;
    tt_known_wait() { if (mark) __atomic_store_n(mark, 1, __ATOMIC_RELEASE); }
    ~tt_known_wait()
    {
        if (!mark) return;
        __atomic_store_n(mark, 0, __ATOMIC_RELEASE);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* the processor's barrier is the updater's (kuser.cpp slow_down) */
        if (__builtin_expect(!__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 0)) tt_kuser_woke();
    }
    tt_known_wait(const tt_known_wait &) = delete;
};
