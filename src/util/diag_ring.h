/* Per-thread lock-free diagnostic ring table: static slot pool, zero heap allocation, async-signal/crash-safe. */
#pragma once
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace tt {

template <typename Rec, size_t N, size_t MaxSlots>
struct DiagRing {
    static_assert(N > 0 && (N & (N - 1)) == 0, "DiagRing N must be a power of 2");
    static_assert(MaxSlots > 0 && MaxSlots <= 0x7FFFFFFFu, "DiagRing MaxSlots out of range");

    struct alignas(64) Slot {
        uint32_t tid;
        volatile sig_atomic_t writing;
        uint32_t seq;
        Rec ent[N];
    };

    Slot slots[MaxSlots];
    uint32_t next;
    static inline thread_local int tls_slot = -1;

    int cur_slot() const { return tls_slot; }
    const Slot &slot(uint32_t idx) const { return slots[idx]; }

    uint32_t slot_count() const
    {
        uint32_t n = __atomic_load_n(&next, __ATOMIC_ACQUIRE);
        return n < MaxSlots ? n : (uint32_t)MaxSlots;
    }

    Slot *claim()
    {
        if (__builtin_expect(tls_slot >= 0, 1)) return &slots[tls_slot];
        if (tls_slot == -2) return nullptr;
        uint32_t idx = __atomic_load_n(&next, __ATOMIC_RELAXED);
        if (idx < MaxSlots) idx = __atomic_fetch_add(&next, 1u, __ATOMIC_RELAXED);
        if (idx < MaxSlots) {
            Slot *r = &slots[idx];
            __atomic_store_n(&r->tid, (uint32_t)syscall(SYS_gettid), __ATOMIC_RELEASE);
            tls_slot = (int)idx;
            return r;
        }
        tls_slot = -2;
        return nullptr;
    }

    template <typename F>
    void record(F &&fill)
    {
        Slot *r = claim();
        if (!r) return;
        uint32_t seq = r->seq;
        __atomic_store_n(&r->writing, 1, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        fill(r->ent[seq & (N - 1)], seq);
        __atomic_store_n(&r->seq, seq + 1, __ATOMIC_RELEASE);
        __atomic_store_n(&r->writing, 0, __ATOMIC_RELEASE);
    }

    const Rec *peek_cur(uint32_t *start, uint32_t *count) const
    {
        const Slot *r = tls_slot >= 0 ? &slots[tls_slot] : nullptr;
        if (!r) { *start = 0; *count = 0; return nullptr; }
        uint32_t total = r->seq, n = total < N ? total : (uint32_t)N;
        if (r->writing && n == N) n = (uint32_t)(N - 1);
        *start = total - n;
        *count = n;
        return r->ent;
    }

    const Rec *peek_slot(uint32_t idx, uint32_t *tid_out, uint32_t *start, uint32_t *count,
                         uint32_t *snap_total, const volatile sig_atomic_t **writing_ptr,
                         const uint32_t **seq_ptr) const
    {
        if (idx >= MaxSlots) return nullptr;
        const Slot *r = &slots[idx];
        uint32_t tid = __atomic_load_n(&r->tid, __ATOMIC_ACQUIRE);
        if (!tid || __atomic_load_n(&r->writing, __ATOMIC_ACQUIRE)) return nullptr;
        uint32_t total = __atomic_load_n(&r->seq, __ATOMIC_ACQUIRE);
        if (!total) return nullptr;
        uint32_t n = total < N ? total : (uint32_t)N;
        *tid_out = tid;
        *start = total - n;
        *count = n;
        *snap_total = total;
        *writing_ptr = &r->writing;
        *seq_ptr = &r->seq;
        return r->ent;
    }
};

}
