/*
 * Lock-protected counting Bloom filter with lock-free read fast paths.
 *
 * Word-blocked 2-bit-per-key layout (Bits = 64 * WORDS, power of 2):
 *   - Writers hold the table's lock and call add_locked / remove_locked (paired
 *     1:1 per entry) in O(1), clearing bits as soon as their counter reaches 0
 *     so the filter never latches to ~0ull or rescans the table.
 *   - Readers call may_match() (acquire) or may_match_seq_cst() (Dekker SEQ_CST
 *     pair with a flag store, paired with add_seq_cst_locked()) in O(1) with at
 *     most 2 atomic loads (1 cache line when empty).
 *   - *_hash_* methods accept a pre-mixed 64-bit hash (e.g. shifted past a shard
 *     index) without re-multiplying.
 *
 * Header-only, -fno-exceptions -fno-rtti clean, zero allocations/calls on hot path.
 */
#ifndef TT_UTIL_COUNTING_BLOOM_H
#define TT_UTIL_COUNTING_BLOOM_H

#include <stddef.h>
#include <stdint.h>

namespace tt {

template <size_t Bits = 2048>
struct CountingBloom {
    static_assert(Bits >= 64 && (Bits & (Bits - 1)) == 0, "Bits must be a power of 2 >= 64");
    static constexpr size_t WORDS = Bits / 64u;
    static constexpr size_t WORD_MASK = WORDS - 1u;

    alignas(64) uint64_t count = 0;
    uint64_t words[WORDS] = {};
    uint32_t cnt[Bits] = {};

    static inline __attribute__((always_inline)) uint64_t hash_key(uint64_t k)
    {
        uint64_t x = k * 0x9e3779b97f4a7c15ull;
        x ^= x >> 33;
        x *= 0xff51afd7ed558ccdull;
        x ^= x >> 33;
        return x;
    }

    static inline __attribute__((always_inline)) size_t word_of(uint64_t h) { return (size_t)((h >> 12) & WORD_MASK); }
    static inline __attribute__((always_inline)) unsigned bit0_of(uint64_t h) { return (unsigned)(h & 63u); }
    static inline __attribute__((always_inline)) unsigned bit1_of(uint64_t h) { return (unsigned)((h >> 6) & 63u); }
    static inline __attribute__((always_inline)) uint64_t mask_of(uint64_t h) { return (1ull << bit0_of(h)) | (1ull << bit1_of(h)); }

    inline __attribute__((always_inline)) bool empty() const
    {
        return __atomic_load_n(&count, __ATOMIC_ACQUIRE) == 0;
    }

    inline __attribute__((always_inline)) bool may_match_hash(uint64_t h) const
    {
        if (!__atomic_load_n(&count, __ATOMIC_ACQUIRE)) return false;
        uint64_t m = mask_of(h);
        return (__atomic_load_n(&words[word_of(h)], __ATOMIC_ACQUIRE) & m) == m;
    }

    inline __attribute__((always_inline)) bool may_match_hash_seq_cst(uint64_t h) const
    {
        if (!__atomic_load_n(&count, __ATOMIC_SEQ_CST)) return false;
        uint64_t m = mask_of(h);
        return (__atomic_load_n(&words[word_of(h)], __ATOMIC_ACQUIRE) & m) == m;
    }

    inline __attribute__((always_inline)) bool may_match(uint64_t k) const
    {
        if (!__atomic_load_n(&count, __ATOMIC_ACQUIRE)) return false;
        uint64_t h = hash_key(k);
        uint64_t m = mask_of(h);
        return (__atomic_load_n(&words[word_of(h)], __ATOMIC_ACQUIRE) & m) == m;
    }

    inline __attribute__((always_inline)) bool may_match_seq_cst(uint64_t k) const
    {
        if (!__atomic_load_n(&count, __ATOMIC_SEQ_CST)) return false;
        uint64_t h = hash_key(k);
        uint64_t m = mask_of(h);
        return (__atomic_load_n(&words[word_of(h)], __ATOMIC_ACQUIRE) & m) == m;
    }

    template <int CountOrder = __ATOMIC_RELEASE>
    inline void add_hash_impl(uint64_t h)
    {
        size_t w = word_of(h);
        unsigned b0 = bit0_of(h), b1 = bit1_of(h);
        size_t base = w * 64u;
        uint64_t old = __atomic_load_n(&words[w], __ATOMIC_RELAXED);
        uint64_t nb = old;
        if (++cnt[base + b0] == 1u) nb |= (1ull << b0);
        if (b1 != b0 && ++cnt[base + b1] == 1u) nb |= (1ull << b1);
        if (nb != old) __atomic_store_n(&words[w], nb, __ATOMIC_RELEASE);
        uint64_t c = __atomic_load_n(&count, __ATOMIC_RELAXED);
        __atomic_store_n(&count, c + 1u, CountOrder);
    }

    inline void add_hash_locked(uint64_t h) { add_hash_impl<__ATOMIC_RELEASE>(h); }
    inline void add_hash_seq_cst_locked(uint64_t h) { add_hash_impl<__ATOMIC_SEQ_CST>(h); }
    inline void add_locked(uint64_t k) { add_hash_impl<__ATOMIC_RELEASE>(hash_key(k)); }
    inline void add_seq_cst_locked(uint64_t k) { add_hash_impl<__ATOMIC_SEQ_CST>(hash_key(k)); }

    inline void remove_hash_locked(uint64_t h)
    {
        size_t w = word_of(h);
        unsigned b0 = bit0_of(h), b1 = bit1_of(h);
        size_t base = w * 64u;
        uint64_t old = __atomic_load_n(&words[w], __ATOMIC_RELAXED);
        uint64_t nb = old;
        if (cnt[base + b0] && --cnt[base + b0] == 0u) nb &= ~(1ull << b0);
        if (b1 != b0 && cnt[base + b1] && --cnt[base + b1] == 0u) nb &= ~(1ull << b1);
        if (nb != old) __atomic_store_n(&words[w], nb, __ATOMIC_RELEASE);
        uint64_t c = __atomic_load_n(&count, __ATOMIC_RELAXED);
        if (c) __atomic_store_n(&count, c - 1u, __ATOMIC_RELEASE);
    }

    inline void remove_locked(uint64_t k) { remove_hash_locked(hash_key(k)); }
};

} /* namespace tt */

#endif
