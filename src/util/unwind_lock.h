/* Mutex guards that unlock on normal scope exit, on a guest SEH unwind or longjmp, and when the thread ends in the call. */
#pragma once
#include "titania.h"
#include <pthread.h>

void tt_unwind_locks_end(void);   /* process_suspend.cpp: the thread ends in the middle of a call: its entries are dropped */
extern __thread bool tt_unwind_ending;   /* ... meanwhile: a drop gives back locks only, it must not call the program (a last Release) */
WINAPI void tt_unwind_leave_ms(void) __attribute__((noinline, cold));   /* tt_nosuspend_leave_slow, sparing the caller's XMM registers */
WINAPI void tt_unwind_wait_ms(void) __attribute__((noinline, cold));    /* tt::may_end: a thread that was ended does end here */

namespace tt {

/* takes or gives back a lock and notes it in one step for a stop */
struct NoStop {
    __attribute__((always_inline)) NoStop() { tt_nosuspend_enter(); }
    __attribute__((always_inline)) ~NoStop() { __atomic_signal_fence(__ATOMIC_SEQ_CST); if (--tt_nosuspend == 0 && __builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms(); }
    NoStop(const NoStop &) = delete;
    NoStop &operator=(const NoStop &) = delete;
};

/* a safe place in a long call: the lock's object is whole here, so a thread that was ended does not go on to the end */
__attribute__((always_inline)) inline void may_end() { if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_wait_ms(); }

/* The entry of a call that finishes when its thread is ended by TerminateThread or ExitProcess (process_suspend.cpp,
 * term_deferred_entry), as if the lock were a no-suspend region, which it cannot be: the program's memory is used under
 * it, or the program called (tt::AppCall: an ended thread ends there). Only from mark() on, with the lock held and the
 * object perhaps half changed: a thread that waits for the lock ends at once. drop gets NULL until held(). */
struct CallEntry : tt_unwind_entry {
    __attribute__((always_inline)) explicit CallEntry(void (*drop)(void *)) : tt_unwind_entry(nullptr, drop) {}
    __attribute__((always_inline)) void held(void *obj) { if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) tt_unwind_locks.e[at].obj = obj; }
    __attribute__((always_inline)) void mark() { if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) tt_unwind_locks.e[at].frame |= 1; }
    __attribute__((always_inline)) void pop() { if (at < tt_unwind_locks.n) tt_unwind_locks.n = at; }
    /* obj: for drop. m: NULL: no lock */
    __attribute__((always_inline)) void lock(pthread_mutex_t *m, void *obj, bool finish = true)
    {
        {
            NoStop s;
            if (!m || !pthread_mutex_trylock(m)) { held(obj); if (finish) mark(); return; }
        }
        may_end();
        { NoStop s; if (tt_mutex_is_region(m)) pthread_mutex_lock(m); else tt_mutex_lock_blocked(m); held(obj); }   /* (ended while it waited: here, nothing is changed yet) */
        if (finish) mark();
    }
    /* the entry goes with the lock: the object may be gone right after */
    __attribute__((always_inline)) void unlock(pthread_mutex_t *m) { NoStop s; if (m) pthread_mutex_unlock(m); pop(); }
};
/* in a drop: the entry was marked */
inline bool entry_marked() { return tt_unwind_locks.e[tt_unwind_locks.n].frame & 1; }

inline void unlock_held(void *m) { if (m) tt_mutex_unlock_unwind((pthread_mutex_t *)m); }

struct UnwindLock {
    pthread_mutex_t &m;
    CallEntry entry;
    __attribute__((always_inline)) explicit UnwindLock(pthread_mutex_t &x) : m(x), entry(unlock_held) { entry.lock(&x, &x, false); }
    ~UnwindLock() { entry.unlock(&m); }
    UnwindLock(const UnwindLock &) = delete;
    UnwindLock &operator=(const UnwindLock &) = delete;
};

/* For calls that never run the program's code (cryptography), or only in a tt::AppCall. m: a recursive mutex, or NULL */
struct CallLock {
    pthread_mutex_t *m;
    CallEntry entry;
    __attribute__((always_inline)) explicit CallLock(pthread_mutex_t *x) : m(x), entry(unlock_held) { entry.lock(x, x); }
    ~CallLock() { entry.unlock(m); }
    CallLock(const CallLock &) = delete;
    CallLock &operator=(const CallLock &) = delete;
};

}
