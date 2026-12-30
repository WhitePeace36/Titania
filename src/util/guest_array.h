/*
 * n elements of our own memory for what a program's array holds: up to N on the stack, more from the heap. For arrays used with one
 * of our locks held, where another thread can free or protect the program's memory at any time and the fault would end the process.
 */
#ifndef TT_GUEST_ARRAY_H
#define TT_GUEST_ARRAY_H

#include <memory>
#include <new>
#include "guest_copy.h"

/* memmove's part for tt_copy_short: dst begins inside src, so from the end. What the vectors leave goes through a buffer, which copies
 * the rest or finds the fault again */
static inline WINAPI __attribute__((noinline, cold, no_stack_protector)) bool tt_copy_backwards(void *dst, const void *src, size_t n)
{
    const uint8_t *s = (const uint8_t *)src + n;
    uint8_t *d = (uint8_t *)dst + n;
    ptrdiff_t left = (ptrdiff_t)(n / 32);
    if (left) {
        __asm__ volatile(   /* the first 32 bytes are read before anything is written and written last */
            "1: movdqu (%4), %%xmm2\n\t"
            "2: movdqu 16(%4), %%xmm3\n\t"
            "3: movdqu -16(%0), %%xmm0\n\t"
            "4: movdqu -32(%0), %%xmm1\n\t"
            "5: movdqu %%xmm0, -16(%1)\n\t"
            "6: movdqu %%xmm1, -32(%1)\n\t"
            "sub $32, %0\n\t"
            "sub $32, %1\n\t"
            "dec %2\n\t"
            "jnz 3b\n\t"
            "7: movdqu %%xmm3, 16(%1,%3)\n\t"
            "8: movdqu %%xmm2, (%1,%3)\n\t"
            "dec %2\n"
            "9:\n\t"
            ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - ., 9b - .\n.long 2b - ., 9b - .\n.long 3b - ., 9b - .\n.long 4b - ., 9b - .\n.long 5b - ., 9b - .\n.long 6b - ., 9b - .\n.long 7b - ., 9b - .\n.long 8b - ., 9b - .\n.popsection\n"
            : "+r"(s), "+r"(d), "+r"(left)
            : "r"(-(ptrdiff_t)(n % 32)), "r"(src)
            : "xmm0", "xmm1", "xmm2", "xmm3", "memory", "cc");
        if (left < 0) return true;
    }
    size_t rest = (size_t)(s - (const uint8_t *)src);
    uint8_t part[256];
    while (rest) {
        size_t c = rest < sizeof part ? rest : sizeof part;
        rest -= c;
        if (!tt_peek_copy(part, (const uint8_t *)src + rest, c) || !tt_poke_copy((uint8_t *)dst + rest, part, c)) return false;
    }
    return true;
}
/* tt_poke_copy for up to a few KB (a row of pixels, some points), where `rep movsb` takes longer to start than to copy. A fault: the
 * rest by tt_poke_copy, which copies up to the very byte. Like there, a fresh stack page as dst must have been touched before.
 * The two may overlap, as for memmove: a program scrolls its own DIB section with the section as the source */
static inline WINAPI __attribute__((noinline)) bool tt_copy_short(void *dst, const void *src, size_t n)
{
    if (__builtin_expect((uintptr_t)dst - (uintptr_t)src < n && dst != src, 0)) return tt_copy_backwards(dst, src, n);
    const uint8_t *s = (const uint8_t *)src;
    uint8_t *d = (uint8_t *)dst;
    ptrdiff_t left = (ptrdiff_t)(n / 32);
    if (left && n < 8192) {
        __asm__ volatile(   /* the last 32 bytes are read before anything is written and written last */
            "1: movdqu (%4), %%xmm2\n\t"
            "2: movdqu 16(%4), %%xmm3\n\t"
            "3: movdqu (%0), %%xmm0\n\t"
            "4: movdqu 16(%0), %%xmm1\n\t"
            "5: movdqu %%xmm0, (%1)\n\t"
            "6: movdqu %%xmm1, 16(%1)\n\t"
            "add $32, %0\n\t"
            "add $32, %1\n\t"
            "dec %2\n\t"
            "jnz 3b\n\t"
            "7: movdqu %%xmm2, -32(%1,%3)\n\t"
            "8: movdqu %%xmm3, -16(%1,%3)\n\t"
            "dec %2\n"
            "9:\n\t"
            ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - ., 9b - .\n.long 2b - ., 9b - .\n.long 3b - ., 9b - .\n.long 4b - ., 9b - .\n.long 5b - ., 9b - .\n.long 6b - ., 9b - .\n.long 7b - ., 9b - .\n.long 8b - ., 9b - .\n.popsection\n"
            : "+r"(s), "+r"(d), "+r"(left)
            : "r"(n % 32), "r"((const uint8_t *)src + n - 32)
            : "xmm0", "xmm1", "xmm2", "xmm3", "memory", "cc");
        if (__builtin_expect(left < 0, 1)) return true;
    }
    size_t rest = n - (size_t)(s - (const uint8_t *)src);
    for (uint32_t v; !left && rest >= 4 && tt_peek_u32(s, &v) && tt_poke((uint32_t *)d, v); rest -= 4) { s += 4; d += 4; }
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
