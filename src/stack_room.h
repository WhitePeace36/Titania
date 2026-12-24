#pragma once
/* The stacks of the program's threads (kernel32_vm.cpp): laid out as Windows lays them out, and the room below one where only
 * the code of the runtime and of the host's libraries may go on. */
#include "thread_times.h"
struct tt_win_stack {
    uint8_t *base;   /* NULL: a host thread, on the host's stack */
    SIZE_T size, commit;
    bool idle;       /* its last stop (process_suspend.cpp) was in the program's code or in a plain wait that it called, without locks */
};
static_assert(sizeof(tt_thread_end) % alignof(tt_win_stack) == 0);
static inline tt_win_stack *tt_win_stack_of(tt_thread *t) { return (tt_win_stack *)(tt_thread_end_of(t) + 1); }   /* (thread_alloc) */
constexpr SIZE_T TT_STACK_ROOM_LEAST = 0x40000u;   /* the smallest room but none */
NTSTATUS tt_vm_stack_alloc(void **base, SIZE_T rsv, SIZE_T com, ULONG_PTR zero_bits, SIZE_T room);
void tt_vm_stack_free(void *base);
void tt_vm_stack_trim(uint8_t *lo, uint8_t *lim);
