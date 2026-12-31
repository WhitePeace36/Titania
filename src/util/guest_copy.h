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
/* Out-of-line WINAPI fault-safe copy entry points (ntdll_rtl_ext.cpp): keep tt_peek_table
 * entries in non-COMDAT .text and avoid BB0 XMM6-15 spills & duplicate .constprop copies. */
extern "C" WINAPI bool tt_poke_copy_raw_ms(void *dst, const void *src, size_t n, size_t *done);
extern "C" WINAPI bool tt_poke_copy_ms(void *dst, const void *src, size_t n, size_t *done);
extern "C" WINAPI bool tt_poke_zero_ms(void *dst, size_t n, size_t *done);
extern "C" WINAPI bool tt_peek_copy_ms(void *dst, const void *src, size_t n, size_t *done);
extern "C" WINAPI bool tt_copy_guest_backwards_ms(void *dst, const void *src, size_t n);

/* Raw fault-safe copy without pre-probing dst; used by tt_peek_copy and done-tracking/pre-checked callers. */
static inline __attribute__((always_inline)) bool tt_poke_copy_raw(void *dst, const void *src, size_t n, size_t *done = nullptr)
{
    return tt_poke_copy_raw_ms(dst, src, n, done);
}
/* a copy into the program's memory. Either side may fault (tt_peek_fault_addr/tt_peek_fault_vm say where); done: the bytes copied.
 * When !done, pre-check multi-page or wrapping dst ranges before writing so bad lengths cannot corrupt leading pages. */
static inline __attribute__((always_inline)) bool tt_poke_copy(void *dst, const void *src, size_t n, size_t *done = nullptr)
{
    return tt_poke_copy_ms(dst, src, n, done);
}
/* zeros into the program's memory, as tt_poke_copy */
static inline __attribute__((always_inline)) bool tt_poke_zero(void *dst, size_t n, size_t *done = nullptr)
{
    return tt_poke_zero_ms(dst, n, done);
}
/* a copy from the program's memory into ours. dst may be a fresh stack page: its guard page must grow the stack, not count as the
 * program's fault, so touch it first */
static inline __attribute__((always_inline)) bool tt_peek_copy(void *dst, const void *src, size_t n, size_t *done = nullptr)
{
    return tt_peek_copy_ms(dst, src, n, done);
}
static inline __attribute__((always_inline)) bool tt_copy_guest_backwards(void *dst, const void *src, size_t n)
{
    return tt_copy_guest_backwards_ms(dst, src, n);
}
/* a copy between two program buffers: pre-probes both sides before writing so a mid-copy src fault
 * cannot partially corrupt dst, and copies backwards in chunks when dst > src overlaps */
static inline __attribute__((always_inline)) bool tt_copy_guest(void *dst, const void *src, size_t n)
{
    if (!n) return true;
    if (!dst || !src || !tt_mem_readable(src, n) || !tt_mem_writable(dst, n)) return false;
    if (dst == src) return true;
    return (uintptr_t)dst - (uintptr_t)src < n ? tt_copy_guest_backwards_ms(dst, src, n) : tt_poke_copy_raw_ms(dst, src, n, nullptr);
}

#endif
