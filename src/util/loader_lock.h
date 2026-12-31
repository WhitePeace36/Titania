/* Fiber-keyed recursive loader lock backed by tt::CallMutex (avoids glibc PTHREAD_MUTEX_RECURSIVE EPERM
 * on cross-thread DeleteFiber and OS-thread sibling-fiber reentrancy). */
#pragma once
#include "unwind_lock.h"
#include <sys/syscall.h>
#include <unistd.h>

extern tt::CallMutex tt_loader_cm;
extern pid_t tt_loader_owner_tid;

namespace tt {

static inline __attribute__((always_inline)) void loader_note_tid()
{
    if (tt_loader_cm.depth == 1)
        __atomic_store_n(&tt_loader_owner_tid, (pid_t)syscall(SYS_gettid), __ATOMIC_RELEASE);
}
static inline __attribute__((always_inline)) void loader_clear_tid_if_last()
{
    if (tt_loader_cm.depth == 1)
        __atomic_store_n(&tt_loader_owner_tid, (pid_t)0, __ATOMIC_RELEASE);
}
static inline __attribute__((always_inline)) bool loader_trylock()
{
    if (!tt_loader_cm.try_lock()) return false;
    loader_note_tid();
    return true;
}
static inline __attribute__((always_inline)) void loader_lock()
{
    tt_loader_cm.lock_blocking();
    loader_note_tid();
}
static inline __attribute__((always_inline)) bool loader_lock_for_ms(unsigned ms)
{
    if (!tt_loader_cm.wait_for_ms(ms)) return false;
    loader_note_tid();
    return true;
}
static inline __attribute__((always_inline)) void loader_unlock()
{
    loader_clear_tid_if_last();
    tt_loader_cm.unlock();
}
static inline void loader_unlock_cb(void *) { loader_unlock(); }
static inline void loader_scoped_unlock_cb(void *v)
{
    if (!v) return;
    loader_unlock();
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (tt_nosuspend > 0 && --tt_nosuspend == 0) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms();
    }
}
static WINAPI __attribute__((noinline, cold)) void loader_scoped_wait_ms(void)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (--tt_nosuspend == 0) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms();
    }
    may_end();
    for (bool got = false; !got; ) {
        NoStop s;
        if ((got = tt_loader_cm.wait())) tt_nosuspend_enter();
    }
}

/* Short host-only loader critical section: holds tt_nosuspend + CallEntry(finish=true), matching
 * former named_regions SuspendThread/TerminateThread safety across host-only loader sections. */
struct LoaderScopedLock {
    CallEntry entry;
    bool locked = false;
    struct TryTag {};
    struct DeferTag {};
    __attribute__((always_inline)) LoaderScopedLock() : entry(loader_scoped_unlock_cb) { lock(); }
    __attribute__((always_inline)) explicit LoaderScopedLock(TryTag) : entry(loader_scoped_unlock_cb)
    {
        tt_nosuspend_enter();
        if (loader_trylock()) {
            entry.held(&tt_loader_cm);
            entry.mark();
            locked = true;
        } else {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (--tt_nosuspend == 0) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms();
            }
        }
    }
    __attribute__((always_inline)) explicit LoaderScopedLock(DeferTag) : entry(loader_scoped_unlock_cb) {}
    __attribute__((always_inline)) void lock()
    {
        if (locked) return;
        tt_nosuspend_enter();
        if (__builtin_expect(!tt_loader_cm.try_lock(), 0))
            loader_scoped_wait_ms();
        loader_note_tid();
        entry.held(&tt_loader_cm);
        entry.mark();
        locked = true;
    }
    __attribute__((always_inline)) ~LoaderScopedLock()
    {
        if (!locked) return;
        locked = false;
        entry.pop();
        loader_unlock();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(--tt_nosuspend == 0, 1)) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms();
        }
    }
    LoaderScopedLock(const LoaderScopedLock &) = delete;
    LoaderScopedLock &operator=(const LoaderScopedLock &) = delete;
};

/* Loader critical section spanning guest callbacks (DllMain/LdrEnumerateLoadedModules): finish=false. */
struct LoaderUnwindLock {
    CallEntry entry;
    __attribute__((always_inline)) LoaderUnwindLock() : entry(loader_unlock_cb)
    {
        entry.lock(&tt_loader_cm, &tt_loader_cm, /*finish=*/false);
        loader_note_tid();
    }
    __attribute__((always_inline)) ~LoaderUnwindLock()
    {
        NoStop s;
        loader_clear_tid_if_last();
        tt_loader_cm.unlock();
        entry.pop();
    }
    LoaderUnwindLock(const LoaderUnwindLock &) = delete;
    LoaderUnwindLock &operator=(const LoaderUnwindLock &) = delete;
};

}
