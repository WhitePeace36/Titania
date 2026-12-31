#pragma once
#include "titania.h"

/* uring.cpp: is an older request of the object for the same direction waiting there? Then a new one does not try at once, it has its
 * turn behind it (URING-2: it took the older one's data). Has the older one just ended, this returns when its completion can be seen. */
bool tt_uring_queued(const tt_object *o, bool write);
void tt_uring_wait_behind(const tt_object *o, bool write, int cancel_fd, const bool *cancelled);
static inline __attribute__((always_inline)) bool tt_async_behind(const tt_object *o, bool write)
{
    return __builtin_expect(__atomic_load_n(&o->async_io_inflight, __ATOMIC_RELAXED) != 0, 0) && tt_uring_queued(o, write);
}
