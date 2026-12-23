/* Mutex guards that unlock on normal scope exit, on a guest SEH unwind or longjmp, and when the thread ends in the call. */
#pragma once
#include "titania.h"
#include <pthread.h>

void tt_unwind_locks_end(void);   /* process_suspend.cpp: the thread ends in the middle of a call: its entries are dropped */
extern __thread bool tt_unwind_ending;   /* ... meanwhile: a drop gives back locks only, it must not call the program (a last Release) */

namespace tt {

/* The entry stands before the mutex is taken and until it is released (a thread can be stopped for good in between):
 * unlocked only when this thread has it. */
inline void unlock_owned(void *p)
{
    pthread_mutex_t *m = (pthread_mutex_t *)p;
    if (m && m->__data.__owner == (int)gettid()) tt_mutex_unlock_unwind(m);
}

struct UnwindLock {
    tt_unwind_entry on_unwind;
    ScopedLock hold;
    __attribute__((always_inline)) explicit UnwindLock(pthread_mutex_t &m) : on_unwind(&m, unlock_owned), hold(m) {}
    UnwindLock(const UnwindLock &) = delete;
    UnwindLock &operator=(const UnwindLock &) = delete;
};

/* For calls that never run the program's code (cryptography): a thread that TerminateThread or ExitProcess stops in one
 * finishes it first (process_suspend.cpp, term_deferred_entry), as if the lock were a no-suspend region, which it cannot
 * be: the program's memory is used under it. CallEnd is the first member (the thread ends there), CallEntry the second. */
struct CallEnd { ~CallEnd() { if (__builtin_expect(tt_suspend_pending != 0, 0) && !tt_nosuspend) tt_nosuspend_leave_slow(); } };
struct CallEntry : tt_unwind_entry {
    __attribute__((always_inline)) CallEntry(void *obj, void (*drop)(void *), bool finish = true) : tt_unwind_entry(obj, drop)
    {
        if (!finish) return;
        unsigned n = tt_unwind_locks.n;   /* (the array may be full: then the last entry is another one) */
        if (n && tt_unwind_locks.e[n - 1].obj == obj && tt_unwind_locks.e[n - 1].drop == drop) tt_unwind_locks.e[n - 1].frame |= 1;
    }
};
/* m: a recursive mutex, or NULL. finish false: this call may run the program's code, it is an UnwindLock */
struct CallLock {
    CallEnd end;
    CallEntry on_unwind;
    struct Hold {
        pthread_mutex_t *m;
        explicit Hold(pthread_mutex_t *p) : m(p) { if (m) pthread_mutex_lock(m); }
        Hold(const Hold &) = delete;
        ~Hold() { if (m) pthread_mutex_unlock(m); }
    } hold;
    __attribute__((always_inline)) explicit CallLock(pthread_mutex_t *m, bool finish = true) : on_unwind(m, unlock_owned, finish), hold(m) {}
    CallLock(const CallLock &) = delete;
    CallLock &operator=(const CallLock &) = delete;
};

}
