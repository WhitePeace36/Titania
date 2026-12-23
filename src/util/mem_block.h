/* mem_block.h: copies and fills of up to TT_BLOCK_MAX bytes inside a WINAPI/CDECL function, without a call: glibc's memmove and
 * memset are SysV functions, before which GCC saves the Windows ABI's xmm6-15. Fewer than six vector registers here, so that
 * nothing has to be saved. Longer blocks go to glibc through a noinline function of the caller, behind __builtin_expect(, 0):
 * GCC then gives only that path a stack frame. */
#pragma once
#include <emmintrin.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define TT_BLOCK_INLINE static inline __attribute__((always_inline))
/* a function that calls glibc for a longer block: apart on x64, where it saves xmm6-15; on i386 it would only be a second frame */
#ifdef __x86_64__
#define TT_BLOCK_LONG static CDECL __attribute__((noinline))
#else
#define TT_BLOCK_LONG TT_BLOCK_INLINE
#endif
enum : size_t { TT_BLOCK_MAX = 256 };   /* from about 350 bytes on glibc's wider registers win, call included (Ryzen 7 5800X) */

TT_BLOCK_INLINE __m128i tt_block_get(const uint8_t *p) { return _mm_loadu_si128((const __m128i *)p); }
TT_BLOCK_INLINE void tt_block_put(uint8_t *p, __m128i v) { _mm_storeu_si128((__m128i *)p, v); }

/* both ends of a block of sizeof(T) to 2 * sizeof(T) bytes, read before anything is written */
template <class T> TT_BLOCK_INLINE void tt_block_ends(uint8_t *d, const uint8_t *s, size_t n)
{
    T a, b;
    memcpy(&a, s, sizeof a); memcpy(&b, s + n - sizeof b, sizeof b);
    memcpy(d, &a, sizeof a); memcpy(d + n - sizeof b, &b, sizeof b);
}
/* memmove for n <= TT_BLOCK_MAX: the blocks may overlap */
TT_BLOCK_INLINE void tt_block_move(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (n < 16) {
        if (n >= 8) {                                       /* (not uint64_t: i386 would make four words of it, in any order) */
            __m128i a = _mm_loadl_epi64((const __m128i *)s), b = _mm_loadl_epi64((const __m128i *)(s + n - 8));
            _mm_storel_epi64((__m128i *)d, a); _mm_storel_epi64((__m128i *)(d + n - 8), b);
        }
        else if (n >= 4) tt_block_ends<uint32_t>(d, s, n);
        else if (n >= 2) tt_block_ends<uint16_t>(d, s, n);
        else if (n) *d = *s;
        return;
    }
    if (n <= 32) {
        __m128i a = tt_block_get(s), b = tt_block_get(s + n - 16);
        tt_block_put(d, a); tt_block_put(d + n - 16, b);
        return;
    }
    if (n <= 64) {
        __m128i a = tt_block_get(s), b = tt_block_get(s + 16), y = tt_block_get(s + n - 32), z = tt_block_get(s + n - 16);
        tt_block_put(d, a); tt_block_put(d + 16, b); tt_block_put(d + n - 32, y); tt_block_put(d + n - 16, z);
        return;
    }
    /* 32 at a time; the 32 at the far end are read first and written last */
    if ((uintptr_t)d - (uintptr_t)s >= n) {                 /* d is before s or behind its end: upwards */
        __m128i y = tt_block_get(s + n - 32), z = tt_block_get(s + n - 16);
        size_t i = 0;
        do {
            __m128i a = tt_block_get(s + i), b = tt_block_get(s + i + 16);
            tt_block_put(d + i, a); tt_block_put(d + i + 16, b);
            i += 32;
        } while (i < n - 32);
        tt_block_put(d + n - 32, y); tt_block_put(d + n - 16, z);
    } else {
        __m128i y = tt_block_get(s), z = tt_block_get(s + 16);
        size_t i = n;
        do {
            i -= 32;
            __m128i a = tt_block_get(s + i), b = tt_block_get(s + i + 16);
            tt_block_put(d + i, a); tt_block_put(d + i + 16, b);
        } while (i > 32);
        tt_block_put(d, y); tt_block_put(d + 16, z);
    }
}
/* memset for n <= TT_BLOCK_MAX */
TT_BLOCK_INLINE void tt_block_fill(void *dst, uint8_t c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    if (n < 16) {
        uint32_t w = c * 0x01010101u;
        if (n >= 8) { memcpy(d, &w, 4); memcpy(d + 4, &w, 4); memcpy(d + n - 8, &w, 4); memcpy(d + n - 4, &w, 4); }
        else if (n >= 4) { memcpy(d, &w, 4); memcpy(d + n - 4, &w, 4); }
        else if (n >= 2) { memcpy(d, &w, 2); memcpy(d + n - 2, &w, 2); }
        else if (n) *d = c;
        return;
    }
    __m128i v = _mm_set1_epi8((char)c);
    if (n > 32) {
        size_t i = 0;
        do { tt_block_put(d + i, v); tt_block_put(d + i + 16, v); i += 32; } while (i < n - 32);
        tt_block_put(d + n - 32, v);
    } else tt_block_put(d, v);
    tt_block_put(d + n - 16, v);
}
