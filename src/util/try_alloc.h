/* A growing byte buffer for sizes that a program or a server chooses: append answers false when there is no room. A std
 * container ends the process then (no exceptions), and in a 32-bit program one block of 100 MB is often not to be had. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysinfo.h>

namespace tt {
/* Guard against Linux vm.overcommit_memory=1 lazily granting impossible multi-GiB requests. */
static inline bool can_alloc_hw(size_t bytes) noexcept {
    if (bytes > (size_t)PTRDIFF_MAX) return false;
    if (bytes >= (16u << 20)) {
        struct sysinfo si;
        if (!sysinfo(&si) && si.mem_unit) {
            uint64_t units = 0, total_mem = 0;
            if (!__builtin_add_overflow((uint64_t)si.totalram, (uint64_t)si.totalswap, &units) &&
                !__builtin_mul_overflow(units, (uint64_t)si.mem_unit, &total_mem) &&
                total_mem && (uint64_t)bytes > total_mem)
                return false;
        }
    }
    return true;
}

/* Non-elidable OOM probe before throwing STL container allocations (-fno-exceptions). */
static inline bool try_alloc_probe(size_t bytes) noexcept {
    if (!can_alloc_hw(bytes)) return false;
    void *p = malloc(bytes ? bytes : 1);
    __asm__ volatile("" : "+r"(p) :: "memory");
    if (!p) return false;
    free(p);
    return true;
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
    [[gnu::noinline]] bool reserve(size_t need) noexcept
    {
        if (need <= cap_) return true;
        if (!can_alloc_hw(need)) return false;
        size_t c = need;
        if (cap_ && cap_ <= SIZE_MAX - cap_ / 2) {
            size_t grown = cap_ + cap_ / 2;
            if (grown > c && can_alloc_hw(grown)) c = grown;   /* (the first piece gets exactly its size) */
        }
        char *q = (char *)realloc(p_, c);
        if (!q && c > need) q = (char *)realloc(p_, c = need);
        if (!q) return false;
        p_ = q; cap_ = c;
        return true;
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
