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
/* iocp.cpp, test hook (TITANIA_TEST_IO_PAUSE=0,0,0,0,0,0,0,0,0,0,<ms>): a request waits here, before it is queued, until the last handle of
 * its file closes, at most ms */
void tt_test_until_closed(const tt_object *o);

#endif
