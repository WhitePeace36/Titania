/* Best-effort page-stepping rollback wipe: zeroes every writable byte in [dst, dst + n),
 * never aborting early when a trailing or interior page is read-only or unmapped. */
#ifndef TT_POKE_ROLLBACK_H
#define TT_POKE_ROLLBACK_H

#include "guest_copy.h"
#include <stddef.h>
#include <stdint.h>

[[gnu::noinline, gnu::cold, gnu::no_stack_protector]]
static WINAPI void tt_poke_zero_rollback(void *dst, size_t n)
{
    if (!dst || !n) return;
    uintptr_t cur = (uintptr_t)dst;
    size_t rem = n;
    while (rem) {
        size_t done = 0;
        if (tt_poke_zero_ms(reinterpret_cast<void *>(cur), rem, &done)) break;
        if (done >= rem || cur > UINTPTR_MAX - done) break;
        cur += done;
        rem -= done;
        size_t skip = 4096u - (cur & 4095u);
        if (skip >= rem || cur > UINTPTR_MAX - skip) break;
        cur += skip;
        rem -= skip;
    }
}

#endif
