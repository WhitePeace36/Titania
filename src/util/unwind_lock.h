/* Mutex guards that unlock on normal scope exit, on a guest SEH unwind or longjmp, and when the thread ends in the call. */
#pragma once
#include "titania.h"
#include <pthread.h>
#include <atomic>

void tt_unwind_locks_end(void);   /* process_suspend.cpp: the thread ends in the middle of a call: its entries are dropped */
extern __thread bool tt_unwind_ending;   /* ... meanwhile: a drop gives back locks only, it must not call the program (a last Release) */
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uint64_t tt_cur_fiber_id;
extern "C" WINAPI __attribute__((visibility("hidden"), noinline, cold)) uint64_t tt_fiber_id_init_slow(void);
static inline __attribute__((always_inline)) uint64_t tt_cur_fiber_id_get(void)
{
    uint64_t id = tt_cur_fiber_id;
    return __builtin_expect(id != 0, 1) ? id : tt_fiber_id_init_slow();
}
WINAPI void tt_unwind_leave_ms(void) __attribute__((noinline, cold));   /* tt_nosuspend_leave_slow, sparing the caller's XMM registers */
WINAPI void tt_unwind_wait_ms(void) __attribute__((noinline, cold));    /* tt::may_end: a thread that was ended does end here */

namespace tt {

/* takes or gives back a lock and notes it in one step for a stop */
struct NoStop {
    __attribute__((always_inline)) NoStop() { tt_nosuspend_enter(); }
    __attribute__((always_inline)) ~NoStop()
    {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(--tt_nosuspend == 0, 1)) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms();
        }
    }
    NoStop(const NoStop &) = delete;
    NoStop &operator=(const NoStop &) = delete;
};

/* A fiber-keyed recursive lock for the entries below, cheaper than a pthread mutex: a free one is a compare-and-swap,
 * inline. No no-suspend region. Its owner is named by the monotonic per-fiber ID (swapped on SwitchToFiber). */
struct CallMutex {
    /* futex word: 0 free, 1 held, 2 held with waiters, 4 free, but for those that waited */
    std::atomic<uint32_t> state{0};
    std::atomic<uint64_t> owner{0};
    unsigned depth = 0;
    std::atomic<uint32_t> late{0};   /* +2 for each that has waited for long and sleeps (tt_count_lock_wait: not one that is stopped) */
    __attribute__((always_inline)) bool owned_by_self() const
    {
        uint64_t id = tt_cur_fiber_id;
        return id != 0 && owner.load(std::memory_order_relaxed) == id;
    }
    __attribute__((always_inline)) unsigned self_depth() const
    {
        return owned_by_self() ? depth : 0;
    }
    __attribute__((always_inline)) bool try_lock()
    {
        uint64_t self = tt_cur_fiber_id_get();
        if (__builtin_expect(owner.load(std::memory_order_relaxed) == self, 0)) { depth++; return true; }
        uint32_t c = 0;
        if (__builtin_expect(state.load(std::memory_order_relaxed) != 0 ||
                             !state.compare_exchange_strong(c, 1, std::memory_order_acquire, std::memory_order_relaxed), 0)) return false;
        owner.store(self, std::memory_order_relaxed);
        depth = 1;
        return true;
    }
    __attribute__((always_inline)) void lock_blocking()
    {
        if (__builtin_expect(try_lock(), 1)) return;
        lock_blocking_slow();
    }
    __attribute__((always_inline)) void unlock()
    {
        if (__builtin_expect(--depth != 0, 0)) return;
        owner.store(0, std::memory_order_relaxed);
        uint32_t c = 1;
        if (__builtin_expect(!state.compare_exchange_strong(c, 0, std::memory_order_release, std::memory_order_relaxed), 0)) unlock_waited();
    }
    __attribute__((always_inline)) void lock_plain()
    {
        if (__builtin_expect(try_lock(), 1)) return;
        wait_plain();
    }
    WINAPI __attribute__((noinline, cold)) void lock_blocking_slow();
    WINAPI __attribute__((noinline, cold)) bool wait();   /* takes it. false: a stop came first and is due (tt_stop_due) */
    WINAPI __attribute__((noinline, cold)) bool wait_for_ms(unsigned ms);   /* bounded wait (ExitProcess loader-lock reclaim) */
    WINAPI __attribute__((noinline, cold)) void wait_plain();   /* at_end=true unwind callback lock without tt_nosuspend/tt_stop_due */
    WINAPI __attribute__((noinline, cold)) void unlock_waited();
};

/* a safe place in a long call: the lock's object is whole here, so a thread that was ended does not go on to the end */
__attribute__((always_inline)) inline void may_end() { if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_wait_ms(); }

/* The entry of a call that finishes when its thread is ended by TerminateThread or ExitProcess (process_suspend.cpp,
 * term_deferred_entry), as if the lock were a no-suspend region, which it cannot be: the program's memory is used under
 * it, or the program called (tt::CallOut: an ended thread ends there). Only from mark() on, with the lock held and the
 * object perhaps half changed: a thread that waits for the lock ends at once. drop gets NULL until held(). */
struct CallEntry : tt_unwind_entry {
    __attribute__((always_inline)) explicit CallEntry(void (*drop)(void *)) : tt_unwind_entry(nullptr, drop) {}
    __attribute__((always_inline)) ~CallEntry() = default;
    __attribute__((always_inline)) void held(void *obj) { if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) tt_unwind_locks.e[at].obj = obj; }
    __attribute__((always_inline)) void mark() { if (at < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) tt_unwind_locks.e[at].frame |= 1; }
    __attribute__((always_inline)) void pop() { if (at < tt_unwind_locks.n) tt_unwind_locks.n = at; }
    /* obj: for drop. m: a CallMutex or a pthread mutex; NULL: no lock */
    template <class M> __attribute__((always_inline)) void lock(M *m, void *obj, bool finish = true)
    {
        {
            NoStop s;
            if (!m || try_lock(m)) {
                held(obj);
                if (m && is_region(m)) set_region(true);
                if (finish) mark();
                return;
            }
        }
        may_end();
        wait(m, obj);
        if (finish) mark();
    }
    /* the entry goes with the lock: the object may be gone right after */
    template <class M> __attribute__((always_inline)) void unlock(M *m) { NoStop s; if (m) give(m); pop(); }
private:
    static __attribute__((always_inline)) bool is_region(CallMutex *) { return false; }
    static __attribute__((always_inline)) bool is_region(pthread_mutex_t *m) { return tt_mutex_is_region(m); }
    static __attribute__((always_inline)) bool try_lock(CallMutex *m) { return m->try_lock(); }
    static __attribute__((always_inline)) bool try_lock(pthread_mutex_t *m) { int r = pthread_mutex_trylock(m); return !r || r == EOWNERDEAD; }
    static __attribute__((always_inline)) void give(CallMutex *m) { m->unlock(); }
    static __attribute__((always_inline)) void give(pthread_mutex_t *m) { pthread_mutex_unlock(m); }
    __attribute__((always_inline)) void wait(CallMutex *m, void *obj) { for (bool got = false; !got; ) { NoStop s; if ((got = m->wait())) held(obj); } }
    __attribute__((always_inline)) void wait(pthread_mutex_t *m, void *obj)
    {
        /* (ended while it waited: here, nothing is changed yet. A region counts for itself: in a NoStop too, the waiter would
         * count as one that holds a lock, and go on with it) */
        if (tt_mutex_is_region(m)) {
            int r = pthread_mutex_lock(m);
            if (!r || r == EOWNERDEAD) { held(obj); set_region(true); }
        } else {
            NoStop s;
            int r = tt_mutex_lock_blocked(m);
            if (!r || r == EOWNERDEAD) held(obj);
        }
    }
};
/* a call of the program in such a call: tt::AppCall, and from before its look for a stop on the thread ends where it is.
 * (One that was stopped after that look, before the program's first instruction, was let on, into the program's function.) */
class CallOut {
    struct Out {
        uintptr_t *f = nullptr;
        __attribute__((always_inline)) Out()
        {
            unsigned n = tt_unwind_locks.n;
            if (n && (tt_unwind_locks.e[n - 1].frame & 3) == 1) { f = &tt_unwind_locks.e[n - 1].frame; *f |= 2; __atomic_signal_fence(__ATOMIC_SEQ_CST); }
        }
        __attribute__((always_inline)) ~Out() { if (f) { __atomic_signal_fence(__ATOMIC_SEQ_CST); *f &= ~(uintptr_t)2; } }
    } out;
    AppCall app;
public:
    __attribute__((always_inline)) CallOut() = default;
    __attribute__((always_inline)) ~CallOut() = default;
};
/* in a drop: the entry was marked */
inline bool entry_marked() { return tt_unwind_locks.e[tt_unwind_locks.n].frame & 1; }

}
extern "C" void tt_call_mutex_unlock_unwind(void *v);      /* process_suspend.cpp */
extern "C" void tt_call_mutex_ns_unlock_unwind(void *v);   /* process_suspend.cpp: registered in tt_regions_undone() */
extern "C" WINAPI __attribute__((noinline, cold)) void tt_call_mutex_ns_wait_ms(tt::CallMutex *m);
namespace tt {

inline void unlock_held(void *m) { if (m) tt_mutex_unlock_unwind((pthread_mutex_t *)m); }
inline void unlock_held(CallMutex *m) { tt_call_mutex_unlock_unwind(m); }
inline void unlock_held(pthread_mutex_t *m) { unlock_held((void *)m); }

template <class M> struct UnwindDrop;
template <> struct UnwindDrop<pthread_mutex_t> { static constexpr void (*fn)(void *) = unlock_held; };
template <> struct UnwindDrop<CallMutex>       { static constexpr void (*fn)(void *) = tt_call_mutex_unlock_unwind; };

template <class M = pthread_mutex_t> struct UnwindLock {
    M &m;
    CallEntry entry;
    __attribute__((always_inline)) explicit UnwindLock(M &x) : m(x), entry(UnwindDrop<M>::fn) { entry.lock(&x, &x, false); }
    __attribute__((always_inline)) ~UnwindLock() { entry.unlock(&m); }
    UnwindLock(const UnwindLock &) = delete;
    UnwindLock &operator=(const UnwindLock &) = delete;
};
template <class M> UnwindLock(M &) -> UnwindLock<M>;

/* For calls that never run the program's code (cryptography), or only in a tt::CallOut. m: a CallMutex, a recursive pthread mutex, or NULL */
template <class M> struct CallLock {
    M *m;
    CallEntry entry;
    __attribute__((always_inline)) explicit CallLock(M *x) : m(x), entry(UnwindDrop<M>::fn) { entry.lock(x, x); }
    __attribute__((always_inline)) ~CallLock() { entry.unlock(m); }
    CallLock(const CallLock &) = delete;
    CallLock &operator=(const CallLock &) = delete;
};

/* Short pure-host critical section on a CallMutex: holds tt_nosuspend + CallEntry(finish=true), matching
 * LoaderScopedLock/MsxCallLock and registered in tt_regions_undone(). */
struct HostCallLock {
    CallMutex *m;
    CallEntry entry;
    __attribute__((always_inline)) explicit HostCallLock(CallMutex *x) : m(x), entry(tt_call_mutex_ns_unlock_unwind)
    {
        if (!m) return;
        tt_nosuspend_enter();
        if (__builtin_expect(!m->try_lock(), 0))
            tt_call_mutex_ns_wait_ms(m);
        entry.held(m);
        entry.set_region(true);
        entry.mark();
    }
    __attribute__((always_inline)) ~HostCallLock()
    {
        if (!m) return;
        entry.pop();
        m->unlock();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(--tt_nosuspend == 0, 1)) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms();
        }
    }
    HostCallLock(const HostCallLock &) = delete;
    HostCallLock &operator=(const HostCallLock &) = delete;
};

/* Plain lock for at_end=true unwind callbacks (supports both CallMutex and pthread_mutex_t). */
template <class M> struct PlainAnyLock;
template <> struct PlainAnyLock<CallMutex> {
    CallMutex &m;
    __attribute__((always_inline)) explicit PlainAnyLock(CallMutex &x) : m(x) { m.lock_plain(); }
    __attribute__((always_inline)) ~PlainAnyLock() { m.unlock(); }
    PlainAnyLock(const PlainAnyLock &) = delete;
    PlainAnyLock &operator=(const PlainAnyLock &) = delete;
};
template <> struct PlainAnyLock<pthread_mutex_t> {
    pthread_mutex_t &m;
    __attribute__((always_inline)) explicit PlainAnyLock(pthread_mutex_t &x) : m(x) { tt_mutex_lock_plain(&m); }
    __attribute__((always_inline)) ~PlainAnyLock() { tt_mutex_unlock_plain(&m); }
    PlainAnyLock(const PlainAnyLock &) = delete;
    PlainAnyLock &operator=(const PlainAnyLock &) = delete;
};
template <class M> PlainAnyLock(M &) -> PlainAnyLock<M>;

/* Unwind-safe temporary full unlock of a recursive CallMutex tracked in tt_unwind_locks.
 * Clears matching tt_unwind_locks entries atomically under NoStop while unlocked and restores
 * full recursion depth + entries atomically on relock(). */
struct CallMutexTempUnlock {
    static constexpr unsigned kCap = sizeof(tt_unwind_locks.e) / sizeof(*tt_unwind_locks.e);
    static_assert(kCap <= 32);
    CallMutex *m_ = nullptr;
    unsigned depth_ = 0;
    unsigned saved_[kCap];
    unsigned nsaved_ = 0;
    uint32_t saved_reg_ = 0;
    void unlock(CallMutex *m)
    {
        if (!m || !m->owned_by_self()) return;
        m_ = m;
        depth_ = 0;
        nsaved_ = 0;
        saved_reg_ = 0;
        NoStop ns;
        unsigned n = tt_unwind_locks.n;
        if (n > kCap) n = kCap;
        for (unsigned i = 0; i < n; i++) {
            if (tt_unwind_locks.e[i].obj == (void *)m) {
                if (tt_unwind_locks.e[i].seq & TT_UNWIND_REGION) {
                    saved_reg_ |= 1u << nsaved_;
                    tt_unwind_locks.e[i].seq &= ~TT_UNWIND_REGION;
                }
                tt_unwind_locks.e[i].obj = nullptr;
                saved_[nsaved_++] = i;
            }
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        depth_ = m->depth;
        m->depth = 1;
        m->unlock();
    }
    void relock()
    {
        if (!m_ || !depth_) return;
        unsigned d = depth_;
        depth_ = 0;
        may_end();
        for (bool got = false; !got; ) {
            NoStop ns;
            if (m_->try_lock() || m_->wait()) {
                got = true;
                m_->depth += d - 1;
                for (unsigned k = 0; k < nsaved_; k++)
                    if (saved_[k] < tt_unwind_locks.n) {
                        tt_unwind_locks.e[saved_[k]].obj = (void *)m_;
                        if (saved_reg_ & (1u << k)) tt_unwind_locks.e[saved_[k]].seq |= TT_UNWIND_REGION;
                    }
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
            }
        }
        nsaved_ = 0;
        saved_reg_ = 0;
    }
};

}
