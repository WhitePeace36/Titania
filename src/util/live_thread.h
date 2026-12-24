#pragma once
/* The running thread of this process with an id, without a walk through all threads each time (a wake by thread id costs the same with
 * 4 and with 500 threads). tt_threads_lock is held, shared is enough; the result is valid until it is dropped, for longer take
 * tt_thread_ref. NULL: no such thread on the list, or it has ended.
 * Each slot remembers the last thread found for the ids that share it. It is only believed when that thread is what it was then: its
 * memory is never given back (process.cpp thread_pool), serial tells one use of it from the next, and handle_obj is taken away
 * under the exclusive lock, so while it is there the thread object keeps the thread. Anything else is looked up in the list. */
#include "titania.h"

struct tt_live_thread_slot { tt_thread *t; uint64_t serial; };
inline tt_live_thread_slot tt_live_thread_slots[1024];

static inline tt_thread *tt_live_thread_by_id(pid_t tid)
{
    tt_live_thread_slot *s = &tt_live_thread_slots[(uint32_t)tid % 1024];
    tt_thread *t = __atomic_load_n(&s->t, __ATOMIC_ACQUIRE);
    if (t && __atomic_load_n(&s->serial, __ATOMIC_RELAXED) == t->serial && t->tid == tid && t->handle_obj && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return t;
    for (t = tt_threads; t; t = t->next)
        if (t->tid == tid && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&s->serial, t->serial, __ATOMIC_RELAXED);   /* (two finders at once: a mixed slot matches no thread) */
            __atomic_store_n(&s->t, t, __ATOMIC_RELEASE);
            return t;
        }
    return NULL;
}
