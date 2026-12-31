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

/* Short host-only loader critical section: finish=true defers TerminateThread until scope exit. */
struct LoaderScopedLock {
    CallEntry entry;
    __attribute__((always_inline)) LoaderScopedLock() : entry(loader_unlock_cb)
    {
        entry.lock(&tt_loader_cm, &tt_loader_cm, /*finish=*/true);
        loader_note_tid();
    }
    __attribute__((always_inline)) ~LoaderScopedLock()
    {
        NoStop s;
        loader_clear_tid_if_last();
        tt_loader_cm.unlock();
        entry.pop();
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
