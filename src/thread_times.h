/* When a thread ended and the CPU time it used, taken as it ends: Linux forgets both with the thread, Windows keeps them
 * as long as a handle is open. It lies behind the tt_thread (process.cpp thread_alloc), so it comes and goes with it:
 * nothing to allocate or to look up while a thread ends. Read it only once t->finished is set. */
#pragma once
#include "titania.h"

struct rusage;
struct tt_thread_end {
    uint64_t exit_ft;        /* FILETIME, 0: not ended */
    uint64_t kernel, user;   /* 100 ns; valid with cpu */
    bool cpu;                /* false: another thread ended it, and it stays parked: /proc still has its times */
};
static_assert(alignof(tt_thread_end) <= alignof(tt_thread) && sizeof(tt_thread) % alignof(tt_thread_end) == 0, "tt_thread_end behind tt_thread");
static inline tt_thread_end *tt_thread_end_of(tt_thread *t) { return (tt_thread_end *)(t + 1); }
/* before t->finished is set; the first call counts (sync.cpp). cpu: its getrusage(RUSAGE_THREAD), NULL: ended by another
 * thread. No lock, no allocation. */
void tt_thread_end_stamp(tt_thread *t, const struct rusage *cpu);
void tt_thread_end_self(tt_thread *t);   /* t: the calling thread */
uint64_t tt_thread_cycles(tt_thread *t);   /* its CPU time as QueryThreadCycleTime reports it, also after its end (ntdll.cpp) */
/* our primary thread t ends with this code (stamped before): what its creator's handle says of it. The creator's waits
 * end at tt_spawn_main_ended (spawn.cpp). */
void tt_spawn_main_ending(tt_thread *t, DWORD code);
