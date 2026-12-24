/* known_wait.h: the waits of the program's threads that the clock of KUSER_SHARED_DATA knows (kuser.cpp).
 * The clock slows down only while every thread of the program is in one of them; a thread in any other wait (a
 * driver's, DNS, a lock) keeps it at its pace. A wait that nobody marks therefore costs wake-ups, never a late time.
 * Put it around the system call that sleeps and nothing else: no code of the program's may run before it ends. errno
 * stays. Host threads without a TEB run none of the program's code and are not counted.
 * A thread of ours with a TEB (a sound engine's) that runs our code only is not counted either: tt_own_thread around its loop,
 * tt_program_call around each call of the program's code in it (bug: a waveOut handle without work kept the clock at 900
 * ticks a second). */
#pragma once
#include "titania.h"

namespace tt_process { extern __thread tt_thread *bound_thread; }
extern bool tt_kuser_mapped;   /* false: the clock is slow (or there is none) */
void tt_kuser_woke(void);      /* kuser.cpp: the page is brought up to date and the clock runs again */
void tt_kuser_own_thread(bool begins);   /* kuser.cpp: the CPU time of this thread is not the program's */

/* 1 while the thread is in a known wait, TT_WAIT_OWN in our own code: in the page of its TEB, which no other thread writes to */
constexpr uint32_t TT_WAIT_OWN = 2;
static inline uint32_t *tt_wait_mark(const tt_thread *t) { return (uint32_t *)(t->teb + 0x1FF0); }

static inline uint32_t *tt_own_wait_mark(void) { return tt_process::bound_thread ? tt_wait_mark(tt_process::bound_thread) : nullptr; }
static inline void tt_wait_mark_clear(uint32_t *mark)   /* the program's code runs from here on */
{
    __atomic_store_n(mark, 0, __ATOMIC_RELEASE);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* the processor's barrier is the updater's (kuser.cpp slow_down) */
    if (__builtin_expect(!__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 0)) tt_kuser_woke();
}

struct tt_known_wait {
    uint32_t *mark = tt_own_wait_mark();
    tt_known_wait()
    {
        if (mark && *mark == TT_WAIT_OWN) mark = nullptr;
        if (mark) __atomic_store_n(mark, 1, __ATOMIC_RELEASE);
    }
    ~tt_known_wait() { if (mark) tt_wait_mark_clear(mark); }
    tt_known_wait(const tt_known_wait &) = delete;
};

struct tt_own_thread {
    uint32_t *const mark = tt_own_wait_mark();
    tt_own_thread() { if (mark) { tt_kuser_own_thread(true); __atomic_store_n(mark, TT_WAIT_OWN, __ATOMIC_RELEASE); } }
    ~tt_own_thread() { if (mark) { tt_kuser_own_thread(false); tt_wait_mark_clear(mark); } }
    tt_own_thread(const tt_own_thread &) = delete;
};

/* (nothing in a thread of the program's) */
struct tt_program_call {
    uint32_t *mark = tt_own_wait_mark();
    tt_program_call()
    {
        if (mark && *mark != TT_WAIT_OWN) mark = nullptr;
        if (mark) tt_wait_mark_clear(mark);
    }
    ~tt_program_call() { if (mark) __atomic_store_n(mark, TT_WAIT_OWN, __ATOMIC_RELEASE); }
    tt_program_call(const tt_program_call &) = delete;
};
