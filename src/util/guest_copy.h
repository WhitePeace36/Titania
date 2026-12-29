/*
 * Loads and stores the program's memory may refuse: they return false where a plain access would raise an access violation.
 * For program memory touched with one of our locks held or from one of our own threads, where another thread may free or
 * protect it at any moment (a probe before the lock does not help) and the fault would end the process.
 * No system call, no signal unless it faults. tt_peek_u8/u16/u32/ptr (titania.h) are the single-value loads.
 */
#ifndef TT_GUEST_COPY_H
#define TT_GUEST_COPY_H

#include "titania.h"

/* release: in order with everything before and after it (what an "operation is over" word needs) */
template <bool release = false, typename T> static inline __attribute__((always_inline)) bool tt_poke(T *p, T v)
{
    static_assert(sizeof(T) == 4 || sizeof(T) == sizeof(void *));
    if constexpr (release)
        __asm__ goto("1: xchg %0, (%1)\n"
                     ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                     : "+r"(v) : "r"(p) : "memory" : fault);
    else
        __asm__ goto("1: mov %1, (%0)\n"
                     ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                     : : "r"(p), "r"(v) : "memory" : fault);
    return true;
fault:
    return false;
}
/* Raw fault-safe copy without pre-probing dst; used by tt_peek_copy and done-tracking/pre-checked callers. */
static inline bool tt_poke_copy_raw(void *dst, const void *src, size_t n, size_t *done = nullptr)
{
    size_t rem = n;
    int ok = 1;
    if (n)
        __asm__ volatile(
            "cld\n\t"
            "1: rep movsb\n\t"
            "movl $1, %0\n\t"
            "jmp 3f\n\t"
            "2: xorl %0, %0\n\t"
            "3:\n\t"
            ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long 2b - .\n.popsection\n"
            : "=&r"(ok), "+S"(src), "+D"(dst), "+c"(rem)
            :
            : "memory", "cc");
    if (done) *done = n - rem;
    return ok != 0;
}
extern WINAPI bool tt_mem_writable_ms(void *p, size_t n);   /* ntdll_rtl_ext.cpp: ms_abi write-probe (0 XMM6-15 spills in WINAPI callers) */
/* a copy into the program's memory. Either side may fault (tt_peek_fault_addr/tt_peek_fault_vm say where); done: the bytes copied.
 * When !done, pre-check multi-page or wrapping dst ranges before writing so bad lengths cannot corrupt leading pages. */
static inline bool tt_poke_copy(void *dst, const void *src, size_t n, size_t *done = nullptr)
{
    if (!done && n > 4096u - ((uintptr_t)dst & 4095u) && !tt_mem_writable_ms(dst, n)) return false;
    return tt_poke_copy_raw(dst, src, n, done);
}
/* zeros into the program's memory, as tt_poke_copy */
static inline bool tt_poke_zero(void *dst, size_t n, size_t *done = nullptr)
{
    if (!done && n && !tt_mem_writable_ms(dst, n)) return false;
    alignas(64) static const uint8_t zeros[4096] = {};
    size_t at = 0, part = 0;
    bool ok = true;
    for (; ok && at < n; at += part) ok = tt_poke_copy_raw((uint8_t *)dst + at, zeros, n - at < sizeof zeros ? n - at : sizeof zeros, &part);
    if (done) *done = at;
    return ok;
}
/* a copy from the program's memory into ours. dst may be a fresh stack page: its guard page must grow the stack, not count as the
 * program's fault, so touch it first */
static inline bool tt_peek_copy(void *dst, const void *src, size_t n, size_t *done = nullptr)
{
    if (n) {
        *(volatile uint8_t *)dst = 0;
        *((volatile uint8_t *)dst + n - 1) = 0;
    }
    return tt_poke_copy_raw(dst, src, n, done);
}

#endif
