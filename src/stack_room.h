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
constexpr SIZE_T TT_STACK_ROOM_LEAST = 0x40000u;   /* the smallest room of a thread's stack */
/* The last part of a room, all there is of a fiber's: opened page by page. A program that runs down there itself, in a callback, has its
 * STATUS_STACK_OVERFLOW there (tt_vm_stack_host: 3) */
constexpr SIZE_T TT_STACK_ROOM_LAST = 0x20000u;
NTSTATUS tt_vm_stack_alloc(void **base, SIZE_T rsv, SIZE_T com, ULONG_PTR zero_bits, SIZE_T room);
void tt_vm_stack_free(void *base);
void tt_vm_stack_trim(uint8_t *lo, uint8_t *lim);
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_stack_room_of, tt_stack_room_floor;   /* kernel32_vm.cpp */
/* The program's code runs in the room, called back by a call that had used up the stack: another call from there may never return, so
 * the overflow that is pending cannot wait for that. */
extern "C" WINAPI uintptr_t tt_stack_room_low(uintptr_t lo, uintptr_t here);
/* lo, the low end of this thread's stack for the dispatchers, or the end of the room when their own code runs in there */
static inline __attribute__((always_inline)) uintptr_t tt_low_in_room(uintptr_t lo)
{
    const uintptr_t here = (uintptr_t)__builtin_dwarf_cfa();
    return __builtin_expect(here < lo, 0) ? tt_stack_room_low(lo, here) : lo;
}
extern "C" bool tt_stack_room_told_at(tt_thread *t, uintptr_t at, uintptr_t sp);
extern "C" void tt_stack_room_open(tt_thread *t);
extern "C" bool tt_stack_room_spent(void);
extern "C" void tt_stack_room_pend(tt_thread *t, void **slot);
/* May the overflow leave the runtime's code at pc? Where SuspendThread may stop it: none of its locks is held. Not in libc or a
 * driver, whose locks nobody sees (shortcut: OpenSSL is linked in and its locks are not seen either, until it has a mark). */
static inline bool tt_stack_room_leave(uintptr_t pc) { return tt_code_is_titania((const void *)pc) && tt_nosuspend == 0; }
