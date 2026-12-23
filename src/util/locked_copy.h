/* A field read under its lock and stored in the program's memory after it: `*out = tt::locked_copy(lock_, x_);`
 * (a bad `out` then faults with no lock held: an exception for the program, not the end of the process). */
#pragma once
#include "titania.h"

namespace tt {

template <class T> static inline T locked_copy(pthread_mutex_t &m, const T &v)
{
    ScopedLock l(m);
    return v;
}

}
