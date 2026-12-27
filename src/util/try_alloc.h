/* A growing byte buffer for sizes that a program or a server chooses: append answers false when there is no room. A std
 * container ends the process then (no exceptions), and in a 32-bit program one block of 100 MB is often not to be had. */
#pragma once
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

namespace tt {
/* Non-elidable OOM probe before throwing STL container allocations (-fno-exceptions). */
static inline bool try_alloc_probe(size_t bytes) noexcept {
    void *p = malloc(bytes ? bytes : 1);
    __asm__ volatile("" : "+r"(p) :: "memory");
    if (!p) return false;
    free(p);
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
