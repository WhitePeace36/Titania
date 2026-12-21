/* SEH-unwind-safe mutex guard: unlocks on normal scope exit or guest SEH unwind. */
#pragma once
#include "titania.h"
#include <pthread.h>

namespace tt {

struct UnwindLock {
    ScopedLock hold;
    tt_unwind_entry on_unwind;
    __attribute__((always_inline)) explicit UnwindLock(pthread_mutex_t &m)
        : hold(m), on_unwind(&m, [](void *p) { pthread_mutex_unlock((pthread_mutex_t *)p); }) {}
    UnwindLock(const UnwindLock &) = delete;
    UnwindLock &operator=(const UnwindLock &) = delete;
};

}
