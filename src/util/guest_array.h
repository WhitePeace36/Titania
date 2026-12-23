/*
 * n elements of our own memory for what a program's array holds: up to N on the stack, more from the heap. For arrays used with one
 * of our locks held, where another thread can free or protect the program's memory at any time and the fault would end the process.
 */
#ifndef TT_GUEST_ARRAY_H
#define TT_GUEST_ARRAY_H

#include <memory>
#include <new>
#include "guest_copy.h"

/* tt_poke_copy for up to a few KB (a row of pixels, some points), where `rep movsb` takes longer to start than to copy. A fault: the
 * rest by tt_poke_copy, which copies up to the very byte. Like there, a fresh stack page as dst must have been touched before */
static inline bool tt_copy_short(void *dst, const void *src, size_t n)
{
    const uint8_t *s = (const uint8_t *)src;
    uint8_t *d = (uint8_t *)dst;
    size_t left = n / 32;
    if (left && n < 8192)
        __asm__ volatile(
            "1: movdqu (%0), %%xmm0\n\t"
            "2: movdqu 16(%0), %%xmm1\n\t"
            "3: movdqu %%xmm0, (%1)\n\t"
            "4: movdqu %%xmm1, 16(%1)\n\t"
            "add $32, %0\n\t"
            "add $32, %1\n\t"
            "dec %2\n\t"
            "jnz 1b\n"
            "5:\n\t"
            ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - ., 5b - .\n.long 2b - ., 5b - .\n.long 3b - ., 5b - .\n.long 4b - ., 5b - .\n.popsection\n"
            : "+r"(s), "+r"(d), "+r"(left)
            :
            : "xmm0", "xmm1", "memory", "cc");
    size_t rest = n - (size_t)(s - (const uint8_t *)src);
    for (uint32_t v; !left && rest >= 4 && rest < 32 && tt_peek_u32(s, &v) && tt_poke((uint32_t *)d, v); rest -= 4) { s += 4; d += 4; }
    return !rest || tt_poke_copy(d, s, rest);
}
/* a small struct (a POINT, a RECT) into the program's memory, word by word: false where a plain store would fault */
template <class T> static inline bool tt_poke_struct(T *p, const T &v)
{
    static_assert(sizeof(T) % 4 == 0);
    uint32_t w[sizeof(T) / 4];
    memcpy(w, &v, sizeof w);
    for (size_t i = 0; i < sizeof(T) / 4; i++) if (!tt_poke((uint32_t *)p + i, w[i])) return false;
    return true;
}

namespace tt {
template <class T, size_t N = 256> struct guest_array {
    T fixed[N];
    std::unique_ptr<T[]> heap;
    T *p;   /* NULL: out of memory */
    explicit guest_array(size_t n) : heap(n > N ? new (std::nothrow) T[n] : nullptr), p(n > N ? heap.get() : fixed) {}
    /* false where a plain copy would fault */
    bool read(const void *from, size_t n)
    {
        if (!n) return true;
        *(volatile uint8_t *)p = 0; *(volatile uint8_t *)((uint8_t *)(p + n) - 1) = 0;   /* as tt_peek_copy does */
        return tt_copy_short(p, from, n * sizeof(T));
    }
    bool write(void *to, size_t n) const { return tt_copy_short(to, p, n * sizeof(T)); }
};
}

#endif
