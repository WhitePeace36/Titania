/* Fiber-keyed recursive loader lock backed by tt::CallMutex (avoids glibc PTHREAD_MUTEX_RECURSIVE EPERM
 * on cross-thread DeleteFiber and OS-thread sibling-fiber reentrancy). */
#pragma once
#include "unwind_lock.h"
#include <sys/syscall.h>
#include <unistd.h>

extern tt::CallMutex tt_loader_cm;
extern pid_t tt_loader_owner_tid;
extern "C" void tt_loader_unlock_unwind(void *v);   /* loader.cpp: single external address for tt_regions_undone() */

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
static inline __attribute__((always_inline)) void loader_ns_leave()
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0)) tt_unwind_leave_ms();
    }
}
static WINAPI __attribute__((noinline, cold)) void loader_wait_ms(bool may_end_check)
{
    loader_ns_leave();
    if (may_end_check) may_end();
    for (bool got = false; !got; ) {
        NoStop s;
        if ((got = tt_loader_cm.wait())) tt_nosuspend_enter();
    }
}
/* Plain (non-region) helpers: ONLY for guest-held LdrLockLoaderLock/LdrUnlockLoaderLock and ExitThread drain. */
static inline __attribute__((always_inline)) bool loader_trylock_plain()
{
    if (!tt_loader_cm.try_lock()) return false;
    loader_note_tid();
    return true;
}
static inline __attribute__((always_inline)) void loader_lock_plain()
{
    tt_loader_cm.lock_blocking();
    loader_note_tid();
}
static inline __attribute__((always_inline)) void loader_unlock_plain()
{
    loader_clear_tid_if_last();
    tt_loader_cm.unlock();
}
/* Region-safe raw helpers: enter/leave tt_nosuspend on every acquisition/release (matching former named_regions). */
static inline __attribute__((always_inline)) bool loader_trylock()
{
    tt_nosuspend_enter();
    if (!tt_loader_cm.try_lock()) {
        loader_ns_leave();
        return false;
    }
    loader_note_tid();
    return true;
}
static inline __attribute__((always_inline)) void loader_lock()
{
    tt_nosuspend_enter();
    if (__builtin_expect(!tt_loader_cm.try_lock(), 0))
        loader_wait_ms(false);
    loader_note_tid();
}
static inline __attribute__((always_inline)) bool loader_lock_for_ms(unsigned ms)
{
    tt_nosuspend_enter();
    if (!tt_loader_cm.wait_for_ms(ms)) {
        loader_ns_leave();
        return false;
    }
    loader_note_tid();
    return true;
}
static inline __attribute__((always_inline)) void loader_unlock()
{
    loader_clear_tid_if_last();
    tt_loader_cm.unlock();
    loader_ns_leave();
}

/* Short host-only loader critical section: holds tt_nosuspend + CallEntry(finish=true), matching
 * former named_regions SuspendThread/TerminateThread safety across host-only loader sections. */
struct LoaderScopedLock {
    CallEntry entry;
    bool locked = false;
    struct TryTag {};
    struct DeferTag {};
    __attribute__((always_inline)) LoaderScopedLock() : entry(tt_loader_unlock_unwind) { lock(); }
    __attribute__((always_inline)) explicit LoaderScopedLock(TryTag) : entry(tt_loader_unlock_unwind)
    {
        if (loader_trylock()) {
            entry.held(&tt_loader_cm);
            entry.set_region(true);
            entry.mark();
            locked = true;
        }
    }
    __attribute__((always_inline)) explicit LoaderScopedLock(DeferTag) : entry(tt_loader_unlock_unwind) {}
    __attribute__((always_inline)) void lock()
    {
        if (locked) return;
        tt_nosuspend_enter();
        if (__builtin_expect(!tt_loader_cm.try_lock(), 0))
            loader_wait_ms(true);
        loader_note_tid();
        entry.held(&tt_loader_cm);
        entry.set_region(true);
        entry.mark();
        locked = true;
    }
    __attribute__((always_inline)) ~LoaderScopedLock()
    {
        if (!locked) return;
        locked = false;
        entry.pop();
        loader_unlock();
    }
    LoaderScopedLock(const LoaderScopedLock &) = delete;
    LoaderScopedLock &operator=(const LoaderScopedLock &) = delete;
};

/* Loader critical section spanning guest callbacks (DllMain/LdrEnumerateLoadedModules): holds tt_nosuspend
 * across host code (guest callbacks use tt::AppCall) with finish=false unwind entry. */
struct LoaderUnwindLock {
    CallEntry entry;
    __attribute__((always_inline)) LoaderUnwindLock() : entry(tt_loader_unlock_unwind)
    {
        tt_nosuspend_enter();
        if (__builtin_expect(!tt_loader_cm.try_lock(), 0))
            loader_wait_ms(true);
        loader_note_tid();
        entry.held(&tt_loader_cm);
        entry.set_region(true);
    }
    __attribute__((always_inline)) ~LoaderUnwindLock()
    {
        entry.pop();
        loader_unlock();
    }
    LoaderUnwindLock(const LoaderUnwindLock &) = delete;
    LoaderUnwindLock &operator=(const LoaderUnwindLock &) = delete;
};

}
