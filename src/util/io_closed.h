/*
 * A request that comes while the last handle of its file closes. tt_io_last_close (iocp.cpp) marks the object first, then it
 * takes the lock of each queue and ends what is in there. So whoever queues a request looks at the mark under that same lock,
 * before the request goes in: later nobody would end it (it waited for ever, or wrote into memory the program had freed).
 */
#ifndef TT_IO_CLOSED_H
#define TT_IO_CLOSED_H

#include "titania.h"

constexpr uint8_t TT_PORT_IO_CLOSED = 8u;   /* bit 3 of tt_object::port_flags */
static inline bool tt_io_closed(const tt_object *o) { return __atomic_load_n(&o->port_flags, __ATOMIC_ACQUIRE) & TT_PORT_IO_CLOSED; }
void tt_test_io_pause(int when);   /* iocp.cpp: test hook; 2: before a request is queued */

#endif
