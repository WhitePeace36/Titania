/*
 * Copies from and to the program's memory that raise in the program where Windows' own code faults: C0000005, or 80000001
 * for a guard page. A handler that continues the program's thread (it made the page accessible) lets the copy go on.
 * Only with no lock of ours held and nothing in the frame that needs a destructor: a __try of the program skips our frames.
 * Where the fault must become an error code: util/guest_copy.h.
 */
#ifndef TT_GUEST_RAISE_H
#define TT_GUEST_RAISE_H

#include "guest_copy.h"

extern __thread uintptr_t tt_peek_fault_addr;   /* kernel32_heap.cpp */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

/* raises the fault that the tt_peek_*, tt_poke_* or tt_mem_* just before met */
static WINAPI __attribute__((noinline, cold, unused)) void tt_raise_guest_fault(bool write)
{
    const bool gp = tt_peek_fault_vm < 0;   /* a non-canonical address: Windows says a read of ~0 */
    const ULONG_PTR info[2] = { !gp && write, gp ? ~(ULONG_PTR)0 : (ULONG_PTR)tt_peek_fault_addr };
    tt_RaiseException(tt_peek_fault_vm == 1 ? 0x80000001u /* STATUS_GUARD_PAGE_VIOLATION */ : (DWORD)STATUS_ACCESS_VIOLATION, 0, 2, info);
}
static inline void tt_guest_read(void *dst, const void *src, size_t n)
{
    while (__builtin_expect(!tt_peek_copy(dst, src, n), 0)) tt_raise_guest_fault(false);
}
static inline void tt_guest_write(void *dst, const void *src, size_t n)
{
    while (__builtin_expect(!tt_poke_copy(dst, src, n), 0)) tt_raise_guest_fault(true);
}
/* n > 0 bytes that must be readable */
static inline void tt_guest_need(const void *p, size_t n)
{
    const uintptr_t a = (uintptr_t)p, last = a + n - 1 < a ? ~(uintptr_t)0 : a + n - 1;
    for (uintptr_t at = a;; at = (at | 4095u) + 1) {
        uint8_t b;
        while (__builtin_expect(!tt_peek_u8((const void *)at, &b), 0)) tt_raise_guest_fault(false);
        if ((at | 4095u) >= last) return;
    }
}
template <class C> static inline void tt_guest_need_str(const C *s)
{
    for (C c = 1; c; s++) tt_guest_read(&c, s, sizeof c);
}
/* n > 0 bytes that must be writable, untouched */
static inline void tt_guest_touch(void *p, size_t n)
{
    const uintptr_t a = (uintptr_t)p, last = a + n - 1 < a ? ~(uintptr_t)0 : a + n - 1;
    for (uintptr_t at = a;; at = (at | 4095u) + 1) {
        while (__builtin_expect(!tt_touch_write_byte((void *)at), 0)) tt_raise_guest_fault(true);
        if ((at | 4095u) >= last) return;
    }
}

#endif
