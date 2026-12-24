#pragma once
#include <stdint.h>

/* Whether the frame `other` lies on the stack this thread runs on, which `mine` is a frame of: "a frame at a lower address is gone"
 * holds on one stack only, and a program has several (fibers, coroutines that switch the stack and the TEB's bounds themselves).
 * True, too, when the TEB does not describe the stack of `mine`. */
static inline bool tt_same_stack(uintptr_t mine, uintptr_t other)
{
    const uintptr_t lo = TEB_FIELD(uintptr_t, TEB_DeallocationStack), hi = TEB_FIELD(uintptr_t, TEB_StackBase);
    return mine < lo || mine >= hi || (other >= lo && other < hi);
}
