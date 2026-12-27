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

/* Reserve >= want chars on std::basic_string without libstdc++ _M_create doubling past the
 * probed size (when want / 2 < s.capacity()) or aborting on max_size()/OOM (-fno-exceptions). */
template <typename S>
static inline bool try_str_reserve(S &s, size_t want) noexcept {
    if (want <= s.capacity()) return true;
    if (want > s.max_size()) return false;
    S tmp;
    const size_t sso = tmp.capacity();
    const bool use_tmp = !s.empty() && want / 2 < s.capacity();
    if (s.empty() && s.capacity() > sso) S().swap(s);
    const size_t cap = (s.empty() || use_tmp) && want < 2 * sso ? 2 * sso : want;
    size_t elems, bytes;
    if (cap > s.max_size() ||
        __builtin_add_overflow(cap, (size_t)1, &elems) ||
        __builtin_mul_overflow(elems, sizeof(typename S::value_type), &bytes) ||
        !try_alloc_probe(bytes))
        return false;
    if (use_tmp) {
        tmp.reserve(want);
        tmp.assign(s);
        s.swap(tmp);
    } else {
        s.reserve(want);
    }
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
    void swap(TryBuf &o)
    {
        char *p = p_; size_t n = n_, c = cap_;
        p_ = o.p_; n_ = o.n_; cap_ = o.cap_;
        o.p_ = p; o.n_ = n; o.cap_ = c;
    }
    const char *data() const { return p_; }
    size_t size() const { return n_; }
    /* false: nothing has changed */
    bool append(const void *s, size_t k)
    {
        size_t need;
        if (!k) return true;
        if (__builtin_add_overflow(n_, k, &need)) return false;
        if (need > cap_) {
            size_t c = need;
            if (cap_ && need < cap_ + cap_ / 2) c = cap_ + cap_ / 2;   /* (the first piece gets exactly its size) */
            char *q = (char *)realloc(p_, c);
            if (!q && c > need) q = (char *)realloc(p_, c = need);
            if (!q) return false;
            p_ = q; cap_ = c;
        }
        memcpy(p_ + n_, s, k);
        n_ = need;
        return true;
    }
    /* takes the first k bytes out; costs what is left behind them */
    void drop_front(size_t k)
    {
        if (k >= n_) { n_ = 0; return; }
        memmove(p_, p_ + k, n_ - k);
        n_ -= k;
    }
};
}
