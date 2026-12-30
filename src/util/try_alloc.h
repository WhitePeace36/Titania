/* A growing byte buffer for sizes that a program or a server chooses: append answers false when there is no room. A std
 * container ends the process then (no exceptions), and in a 32-bit program one block of 100 MB is often not to be had. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysinfo.h>

#ifdef __x86_64__
#define TT_TA_WINAPI __attribute__((ms_abi))
#else
#define TT_TA_WINAPI __attribute__((stdcall))
#endif
extern "C" TT_TA_WINAPI bool tt_can_alloc_hw_slow_ms(size_t bytes) noexcept;
extern "C" TT_TA_WINAPI bool tt_try_alloc_probe_ms(size_t bytes) noexcept;
extern "C" TT_TA_WINAPI bool tt_try_buf_reserve_ms(char **p, size_t *cap, size_t need) noexcept;

namespace tt {
/* Guard against Linux vm.overcommit_memory=1 lazily granting impossible multi-GiB requests. */
static inline __attribute__((always_inline)) bool can_alloc_hw(size_t bytes) noexcept {
    if (__builtin_expect(bytes > (size_t)PTRDIFF_MAX, 0)) return false;
    if (__builtin_expect(bytes >= (16u << 20), 0)) return tt_can_alloc_hw_slow_ms(bytes);
    return true;
}

/* Non-elidable OOM probe before throwing STL container allocations (-fno-exceptions). */
static inline __attribute__((always_inline)) bool try_alloc_probe(size_t bytes) noexcept {
    return tt_try_alloc_probe_ms(bytes);
}

/* Reserve >= want chars on std::basic_string safely under -fno-exceptions:
 * - Empty strings allocate exact want (at least 2*sso, matching libstdc++ _M_create).
 * - Non-empty strings grow geometrically (>= 2*cap, amortized O(N)), falling back to
 *   exact want via a temporary on tight memory without libstdc++ doubling past the probe. */
template <typename S>
static inline bool try_str_reserve(S &s, size_t want) noexcept {
    if (want <= s.capacity()) return true;
    const size_t max_sz = s.max_size();
    if (want > max_sz) return false;
    S tmp;
    const size_t sso = tmp.capacity();
    if (s.empty() && s.capacity() > sso) S().swap(s);
    const size_t cap = s.capacity();
    auto probe_chars = [&](size_t n) noexcept -> bool {
        size_t elems, bytes;
        return n <= max_sz &&
               !__builtin_add_overflow(n, (size_t)1, &elems) &&
               !__builtin_mul_overflow(elems, sizeof(typename S::value_type), &bytes) &&
               try_alloc_probe(bytes);
    };
    size_t grow = want;
    if (!s.empty()) {
        const size_t dbl = (cap <= max_sz / 2) ? cap * 2 : max_sz;
        if (dbl > grow) grow = dbl;
    } else if (want < 2 * sso) {
        grow = 2 * sso;
    }
    if (probe_chars(grow)) {
        s.reserve(grow);
        return true;
    }
    const size_t exact_cap = want < 2 * sso ? 2 * sso : want;
    if (s.empty() || grow <= exact_cap || !probe_chars(exact_cap))
        return false;
    if (want / 2 < cap) {
        tmp.reserve(want);
        tmp.assign(s);
        s.swap(tmp);
    } else {
        s.reserve(want);
    }
    return true;
}

/* Reserve >= want elements on std::vector safely under -fno-exceptions:
 * - Enforces want <= v.max_size() (PTRDIFF_MAX / sizeof(T)) and overflow-checked byte probe.
 * - Grows geometrically (2*cap, amortized O(N)) when non-empty/allocated, falling back to exact want on tight memory. */
template <typename V>
static inline bool try_vec_grow(V &v, size_t want) noexcept {
    if (want <= v.capacity()) return true;
    const size_t max_sz = v.max_size();
    if (want > max_sz) return false;
    const size_t cap = v.capacity();
    size_t grow = want;
    if (cap) {
        const size_t dbl = (cap <= max_sz / 2) ? cap * 2 : max_sz;
        if (dbl > grow) grow = dbl;
    }
    auto probe = [&](size_t n) noexcept -> bool {
        size_t bytes = 0;
        return !__builtin_mul_overflow(n, sizeof(typename V::value_type), &bytes) &&
               try_alloc_probe(bytes);
    };
    if (!probe(grow)) {
        if (grow == want || !probe(want)) return false;
        grow = want;
    }
    v.reserve(grow);
    return true;
}

/* Clear s and resize to n chars with overflow/max_size/OOM probing and retained-capacity drop. */
template <typename S>
static inline bool try_str_reset_resize(S &s, size_t n) noexcept {
    s.clear();
    if (!n) return true;
    if (!try_str_reserve(s, n)) return false;
    s.resize(n);
    return true;
}

/* Overflow-checked byte estimate for pushing `add` elements to a std::deque under -fno-exceptions
 * (chunk = max(512, sizeof(T)), libstdc++ map reallocation slack = (chunks + 8) * 4 * sizeof(void*)). */
template <typename D>
static inline bool deque_push_probe_bytes(const D &dq, size_t add, size_t *out) noexcept {
    using T = typename D::value_type;
    if (!add) { *out = 0; return true; }
    constexpr size_t chunk_bytes = sizeof(T) > 512u ? sizeof(T) : 512u;
    constexpr size_t per_chunk = sizeof(T) < 512u ? (512u / sizeof(T)) : 1u;
    const size_t new_chunks = (add - 1u) / per_chunk + 1u;
    size_t chunks = 0, map_slots = 0, chunk_total = 0, map_bytes = 0;
    if (__builtin_add_overflow(new_chunks, (size_t)1u, &chunks) ||
        __builtin_add_overflow(dq.size() / per_chunk, chunks, &chunks) ||
        __builtin_add_overflow(chunks, (size_t)8u, &map_slots) ||
        __builtin_mul_overflow(new_chunks, chunk_bytes, &chunk_total) ||
        __builtin_mul_overflow(map_slots, (size_t)(4u * sizeof(void *)), &map_bytes) ||
        __builtin_add_overflow(chunk_total, map_bytes, out))
        return false;
    return true;
}

template <typename D>
static inline bool try_deque_push_n_ok(const D &dq, size_t add, size_t extra_bytes = 0) noexcept {
    size_t need = 0;
    if (!deque_push_probe_bytes(dq, add, &need) ||
        __builtin_add_overflow(need, extra_bytes, &need))
        return false;
    return !need || try_alloc_probe(need);
}

template <typename D>
static inline bool try_deque_push_ok(const D &dq, size_t extra_bytes = 0) noexcept {
    return try_deque_push_n_ok(dq, 1u, extra_bytes);
}

/* Overflow-checked single combined probe for inserting one entry into std::unordered_map/set
 * (node + 64B slack + prime-rehash bucket table with bc >= 16 and 3*sizeof(void*) per bucket). */
template <typename M>
static inline bool hash_insert_probe_bytes(const M &m, size_t *out, size_t extra_bytes = 0) noexcept {
    size_t next_sz = 0, need = 0;
    if (__builtin_add_overflow(m.size(), (size_t)1u, &next_sz) ||
        __builtin_add_overflow(sizeof(typename M::value_type), (size_t)64u, &need) ||
        __builtin_add_overflow(need, extra_bytes, &need))
        return false;
    if (next_sz >= m.bucket_count()) {
        size_t bc = m.bucket_count() < 16u ? 16u : m.bucket_count();
        size_t rb = 0;
        if (__builtin_mul_overflow(bc, (size_t)(3u * sizeof(void *)), &rb) ||
            __builtin_add_overflow(need, rb, &need))
            return false;
    }
    *out = need;
    return true;
}

template <typename M>
static inline bool try_hash_insert_probe(const M &m, size_t extra_bytes = 0) noexcept {
    size_t need = 0;
    return hash_insert_probe_bytes(m, &need, extra_bytes) && try_alloc_probe(need);
}

class TryBuf {
    char *p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
public:
    TryBuf() = default;
    TryBuf(TryBuf &&o) noexcept { swap(o); }
    TryBuf &operator=(TryBuf &&o) noexcept { TryBuf t(static_cast<TryBuf &&>(o)); swap(t); return *this; }
    ~TryBuf() { free(p_); }
    void swap(TryBuf &o) noexcept
    {
        char *p = p_; size_t n = n_, c = cap_;
        p_ = o.p_; n_ = o.n_; cap_ = o.cap_;
        o.p_ = p; o.n_ = n; o.cap_ = c;
    }
    char *data() noexcept { return p_; }
    const char *data() const noexcept { return p_; }
    uint8_t *bytes() noexcept { return reinterpret_cast<uint8_t *>(p_); }
    const uint8_t *bytes() const noexcept { return reinterpret_cast<const uint8_t *>(p_); }
    size_t size() const noexcept { return n_; }
    size_t capacity() const noexcept { return cap_; }
    bool empty() const noexcept { return n_ == 0; }
    void clear() noexcept { n_ = 0; }
    void reset() noexcept { free(p_); p_ = nullptr; n_ = 0; cap_ = 0; }
    /* false: nothing has changed */
    __attribute__((always_inline)) bool reserve(size_t need) noexcept
    {
        if (__builtin_expect(need <= cap_, 1)) return true;
        return tt_try_buf_reserve_ms(&p_, &cap_, need);
    }
    /* false: nothing has changed */
    bool resize(size_t n) noexcept
    {
        if (n > cap_ && !reserve(n)) return false;
        if (n > n_) memset(p_ + n_, 0, n - n_);
        n_ = n;
        return true;
    }
    /* false: nothing has changed */
    bool assign(const void *s, size_t k) noexcept
    {
        if (!k) { n_ = 0; return true; }
        if (k > cap_ && !reserve(k)) return false;
        memmove(p_, s, k);
        n_ = k;
        return true;
    }
    /* false: nothing has changed */
    bool append(const void *s, size_t k) noexcept
    {
        size_t need;
        if (!k) return true;
        if (__builtin_add_overflow(n_, k, &need)) return false;
        if (need > cap_ && !reserve(need)) return false;
        memcpy(p_ + n_, s, k);
        n_ = need;
        return true;
    }
    /* takes the first k bytes out; costs what is left behind them */
    void drop_front(size_t k) noexcept
    {
        if (k >= n_) { n_ = 0; return; }
        memmove(p_, p_ + k, n_ - k);
        n_ -= k;
    }
};
}
