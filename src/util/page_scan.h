/* page_scan.h: strings and short blocks 16 bytes at a time (SSE2, on every CPU we run on) without touching a page the
 * plain loop would not have touched: the page behind the end may be unreadable or a guard page */
#pragma once
#include <emmintrin.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* for these and every function that uses them: they read past the end on purpose, inside the same page (make asan/tsan) */
#define TT_SCAN_FN __attribute__((no_stack_protector, no_sanitize_address, no_sanitize_thread))
#define TT_SCAN_INLINE static inline __attribute__((always_inline)) TT_SCAN_FN

/* C is a character of 1 or 2 bytes; two-byte ones may stand at odd addresses */
template <class C> TT_SCAN_INLINE __m128i tt_scan_eq(__m128i a, __m128i b) { return sizeof(C) == 1 ? _mm_cmpeq_epi8(a, b) : _mm_cmpeq_epi16(a, b); }
template <class C> TT_SCAN_INLINE __m128i tt_scan_all(C c) { return sizeof(C) == 1 ? _mm_set1_epi8((char)c) : _mm_set1_epi16((short)c); }
template <class C> TT_SCAN_INLINE __m128i tt_scan_one(const C *p) { C c; memcpy(&c, p, sizeof c); return _mm_cvtsi32_si128((int)c); }

/* A-Z in lower case, as the CRT's "C" locale */
template <class C> TT_SCAN_INLINE __m128i tt_scan_lower(__m128i v)
{
    __m128i up;                                             /* 'A'..'Z' moved to the 26 lowest signed values */
    if constexpr (sizeof(C) == 1) up = _mm_cmplt_epi8(_mm_add_epi8(v, _mm_set1_epi8((char)(0x80 - 'A'))), _mm_set1_epi8((char)(0x80 + 26)));
    else up = _mm_cmplt_epi16(_mm_add_epi16(v, _mm_set1_epi16((short)(0x8000 - 'A'))), _mm_set1_epi16((short)(0x8000 + 26)));
    return _mm_or_si128(v, _mm_and_si128(up, tt_scan_all<C>(0x20)));
}

/* the first i < n where stop(16 bytes of s) has set the character's lane, n if there is none */
template <class C, class F> TT_SCAN_INLINE size_t tt_scan(const C *s, size_t n, F stop)
{
    if (!n) return 0;
    size_t off = (uintptr_t)s & 15;
    if (off % sizeof(C)) {
        for (size_t i = 0; i < n; i++) if (_mm_movemask_epi8(stop(tt_scan_one(s + i))) & 1) return i;
        return n;
    }
    __asm__ volatile("" : : "r"(*(const volatile C *)s));   /* a bad pointer faults at its own address, not at the block's */
    const char *b = (const char *)s - off;
    unsigned m = (unsigned)_mm_movemask_epi8(stop(_mm_load_si128((const __m128i *)b))) >> off << off;
    for (size_t at = 0;;) {
        if (m) { size_t i = (at + (size_t)__builtin_ctz(m) - off) / sizeof(C); return i < n ? i : n; }
        at += 16;
        if ((at - off) / sizeof(C) >= n) return n;
        m = (unsigned)_mm_movemask_epi8(stop(_mm_load_si128((const __m128i *)(b + at))));
    }
}
/* the last c in the string s (its terminator belongs to it), or NULL */
template <class C> TT_SCAN_INLINE const C *tt_scan_last(const C *s, C c)
{
    const C *last = nullptr;
    size_t off = (uintptr_t)s & 15;
    if (off % sizeof(C)) {
        for (;; s++) { C x; memcpy(&x, s, sizeof x); if (x == c) last = s; if (!x) return last; }
    }
    __asm__ volatile("" : : "r"(*(const volatile C *)s));
    unsigned keep = ~0u << off;
    for (const char *b = (const char *)s - off;; b += 16, keep = ~0u) {
        __m128i v = _mm_load_si128((const __m128i *)b);
        unsigned end = (unsigned)_mm_movemask_epi8(tt_scan_eq<C>(v, _mm_setzero_si128())) & keep;
        unsigned hit = (unsigned)_mm_movemask_epi8(tt_scan_eq<C>(v, tt_scan_all(c))) & keep;
        if (end) hit &= end ^ (end - 1);                    /* up to the terminator */
        if (hit) last = (const C *)(b + ((31u - (unsigned)__builtin_clz(hit)) & ~(unsigned)(sizeof(C) - 1)));
        if (end) return last;
    }
}
/* the first i < n where same(16 bytes of a, 16 bytes of b) has not set the character's lane, n if there is none */
template <class C, class F> TT_SCAN_INLINE size_t tt_mismatch(const C *a, const C *b, size_t n, F same)
{
    for (size_t i = 0; i < n;) {
        const C *x = a + i, *y = b + i;
        if (__builtin_expect(((uintptr_t)x & 4095) <= 4080 && ((uintptr_t)y & 4095) <= 4080, 1)) {
            unsigned m = (unsigned)_mm_movemask_epi8(same(_mm_loadu_si128((const __m128i *)x), _mm_loadu_si128((const __m128i *)y))) ^ 0xffff;
            if (m) { i += (size_t)__builtin_ctz(m) / sizeof(C); return i < n ? i : n; }
            i += 16 / sizeof(C);
        } else {                                            /* one by one over the end of the page */
            if (!(_mm_movemask_epi8(same(tt_scan_one(x), tt_scan_one(y))) & 1)) return i;
            i++;
        }
    }
    return n;
}
/* where two strings part or both end, n if they do not before; compares mostly end at the first character: looked at alone,
 * before the vector work */
template <class C> TT_SCAN_INLINE size_t tt_scan_cmp(const C *a, const C *b, size_t n)
{
    C x = 0, y = 0;
    if (n) { memcpy(&x, a, sizeof x); memcpy(&y, b, sizeof y); if (x != y || !x) return 0; }
    return tt_mismatch(a, b, n, [](__m128i u, __m128i v) TT_SCAN_FN { return _mm_andnot_si128(tt_scan_eq<C>(u, _mm_setzero_si128()), tt_scan_eq<C>(u, v)); });
}
/* _wcsnicmp with A-Z as the only letters: the difference of the first two characters that differ, in lower case. The loop that
 * folds needs more vector registers than an x64 function may use here without saving them: equal text and a real difference go
 * without (which is the cheaper order for short text on i386 too) */
TT_SCAN_INLINE int tt_scan_lower_diff(const uint16_t *a, const uint16_t *b)
{
    int x, y; uint16_t c;
    memcpy(&c, a, 2); x = c >= 'A' && c <= 'Z' ? c + 32 : c;
    memcpy(&c, b, 2); y = c >= 'A' && c <= 'Z' ? c + 32 : c;
    return x - y;
}
#ifdef __x86_64__
__attribute__((ms_abi))
#endif
[[maybe_unused]] static TT_SCAN_FN __attribute__((noinline)) int tt_scan_wcsnicmp_fold(const uint16_t *a, const uint16_t *b, size_t n)
{
    size_t i = tt_mismatch(a, b, n, [](__m128i u, __m128i v) TT_SCAN_FN {
        return _mm_andnot_si128(_mm_cmpeq_epi16(u, _mm_setzero_si128()), _mm_cmpeq_epi16(tt_scan_lower<uint16_t>(u), tt_scan_lower<uint16_t>(v))); });
    return i < n ? tt_scan_lower_diff(a + i, b + i) : 0;
}
TT_SCAN_INLINE int tt_scan_wcsnicmp(const uint16_t *a, const uint16_t *b, size_t n)
{
    size_t i = tt_scan_cmp(a, b, n);
    if (i == n) return 0;
    int d = tt_scan_lower_diff(a + i, b + i);
    uint16_t c;
    if (d || (memcpy(&c, a + i, 2), !c)) return d;         /* a difference, or the end of both */
    return tt_scan_wcsnicmp_fold(a + i, b + i, n - i);
}
