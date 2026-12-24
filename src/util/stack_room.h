#pragma once
/* For a function that calls itself as deep as the program's data goes (nested expressions, blocks, lists): the end of the stack is
 * the limit, not a number of levels. */
#include "titania.h"

/* true: less than `keep` bytes are left (of a small stack, as fibers have: less than a quarter). A native thread and a stack that the
 * TEB does not describe are not checked. */
static inline bool tt_stack_ends(size_t keep)
{
    if (!tt_thread_has_teb()) return false;
    const uintptr_t lo = TEB_FIELD(uintptr_t, TEB_DeallocationStack), hi = TEB_FIELD(uintptr_t, TEB_StackBase);
    const uintptr_t here = (uintptr_t)__builtin_frame_address(0);
    if (!lo || here < lo || here >= hi) return false;
    return here - lo < (keep < (hi - lo) / 4 ? keep : (hi - lo) / 4);
}
