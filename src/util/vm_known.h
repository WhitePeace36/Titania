/* What a thread last learned about a range of its memory, so that a call that gets the same buffer again (a receive, a thousand times
 * a frame) asks the tables of the program's memory only once: a few comparisons, no lock and no touch. Good while no VirtualAlloc,
 * VirtualFree or VirtualProtect ran in the process (vm_region_gen). tt_vm_range_writable fills it (src/kernel32_vm.cpp). */
#pragma once
#include <stddef.h>
#include <stdint.h>
enum {
    TT_MEM_HOST = 1,       /* in no region: heap and stacks of the host, or nothing at all; only a touch or the kernel can tell */
    TT_MEM_WRITABLE = 2,   /* the program may write it */
    TT_MEM_READY = 3,      /* and the host's system calls can too, without a touch before (tt_vm_cow_materialize, tt_vm_ws_materialize) */
};
struct tt_vm_known { uint64_t gen; uintptr_t lo, hi; int level; };
extern __thread tt_vm_known tt_vm_last;
extern uint64_t vm_region_gen;
/* 1: the program may write all of it. 0: a part is not committed, not writable or a guard page. -1: it is in no region (TT_MEM_HOST) */
int tt_vm_range_writable(const void *addr, size_t len);

static inline __attribute__((always_inline)) bool tt_vm_known_as(const void *p, size_t n, int level)
{
    uintptr_t a = (uintptr_t)p;
    const tt_vm_known &k = tt_vm_last;
    return __builtin_expect(k.gen == __atomic_load_n(&vm_region_gen, __ATOMIC_ACQUIRE) && a >= k.lo && a < k.hi && n <= k.hi - a && k.level >= level, 1);
}
