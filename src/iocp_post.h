/* A completion's packet, for a completer that first shows the program the result (status, event) and then queues the
 * packet. On Windows a program that has seen the result finds the packet in the port (q1440.port.*); here the port knows
 * from the announcement on that a packet is on its way, and a look that would find nothing waits for it. */
#pragma once
#include "titania.h"

/* before the status is stored; port may be NULL. Exactly one tt_iocp_post_announced follows on the same thread, which
 * cannot be suspended or ended in between */
void tt_iocp_announce(tt_object *port);
void tt_iocp_post_announced(tt_object *port, ULONG_PTR key, void *ov, DWORD status, ULONG_PTR bytes);
