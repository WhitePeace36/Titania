/* Fiber-keyed recursive loader lock backed by tt::CallMutex (avoids glibc PTHREAD_MUTEX_RECURSIVE EPERM
 * on cross-thread DeleteFiber and OS-thread sibling-fiber reentrancy). */
#pragma once
#include "unwind_lock.h"
#include "unwind_undo.h"
#include <sys/syscall.h>
#include <unistd.h>

extern tt::CallMutex tt_loader_cm;
extern pid_t tt_loader_owner_tid;
extern "C" void tt_loader_unlock_unwind(void *v);   /* loader.cpp: single external address for tt_regions_undone() */
extern "C" void *tt_loader_callout_save(void);
extern "C" void tt_loader_callout_undo(void *p);
extern "C" void *tt_loader_frames_save(void);
extern "C" void tt_loader_frames_undo(void *p);
extern "C" void *tt_loader_fwd_visited_save(void);
extern "C" void tt_loader_fwd_visited_undo(void *p);
extern "C" void *tt_loader_fwd_owner_save(void);
extern "C" void tt_loader_fwd_owner_undo(void *p);
extern "C" void tt_loader_refs_unsettled_undo(void *p);
extern "C" uintptr_t tt_loader_refs_unsettled_inc(void);
extern "C" void tt_loader_refs_unsettled_dec(uintptr_t id);
extern "C" void *tt_loader_notif_snap_alloc(size_t payload_bytes);
extern "C" void tt_loader_notif_snap_free(void *payload);
extern __thread uintptr_t tt_loader_active_ru_id;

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

/* Hoisted outer unwind guard for loader callouts/attaching/forwarders/refs_unsettled: activates only
 * when tt_nosuspend == 0 (strictly before acquiring tt_loader_cm + tt_nosuspend and destroyed strictly
 * after releasing them), so no UnwindUndo ctor/.back()/dtor ever runs under tt_loader_cm + tt_nosuspend >= 1. */
struct LoaderUnwindSlot {
    union { UnwindUndo u; };
    bool live = false;
    __attribute__((always_inline)) LoaderUnwindSlot() noexcept {}
    __attribute__((always_inline)) ~LoaderUnwindSlot() noexcept { reset(); }
    template <class Obj> __attribute__((always_inline)) void emplace(Obj get, void (*undo)(void *), bool at_end = false)
    {
        new (&u) UnwindUndo(get, undo, at_end);
        live = true;
    }
    __attribute__((always_inline)) void reset() noexcept
    {
        if (live) {
            live = false;
            u.~UnwindUndo();
        }
    }
    LoaderUnwindSlot(const LoaderUnwindSlot &) = delete;
    LoaderUnwindSlot &operator=(const LoaderUnwindSlot &) = delete;
};

struct LoaderUnwindGuard {
    LoaderUnwindSlot u_callout_;
    LoaderUnwindSlot u_frames_;
    LoaderUnwindSlot u_fwd_v_;
    LoaderUnwindSlot u_fwd_o_;
    LoaderUnwindSlot u_ru_;
    void *saved_callout_ = nullptr;
    void *saved_frames_ = nullptr;
    void *saved_fwd_v_ = nullptr;
    void *saved_fwd_o_ = nullptr;
    uintptr_t prev_ru_id_ = 0;
    bool active_ = false;
    bool ru_entered_ = false;
    __attribute__((always_inline)) explicit LoaderUnwindGuard(bool enable = true)
    {
        if (!enable || tt_nosuspend != 0) return;
        active_ = true;
        u_callout_.emplace([this]() -> void * { return (saved_callout_ = tt_loader_callout_save()); }, tt_loader_callout_undo);
        u_frames_.emplace([this]() -> void * { return (saved_frames_ = tt_loader_frames_save()); }, tt_loader_frames_undo);
        u_fwd_v_.emplace([this]() -> void * { return (saved_fwd_v_ = tt_loader_fwd_visited_save()); }, tt_loader_fwd_visited_undo);
        u_fwd_o_.emplace([this]() -> void * { return (saved_fwd_o_ = tt_loader_fwd_owner_save()); }, tt_loader_fwd_owner_undo);
        u_ru_.emplace((void *)nullptr, tt_loader_refs_unsettled_undo, /*at_end=*/true);
    }
    __attribute__((always_inline)) void enter_ru()
    {
        if (!active_ || ru_entered_) return;
        ru_entered_ = true;
        prev_ru_id_ = tt_loader_active_ru_id;
        tt_loader_active_ru_id = (uintptr_t)&u_ru_.u;
    }
    __attribute__((always_inline)) void leave_ru()
    {
        if (!ru_entered_) return;
        ru_entered_ = false;
        tt_loader_active_ru_id = prev_ru_id_;
    }
    __attribute__((always_inline)) ~LoaderUnwindGuard()
    {
        if (ru_entered_) leave_ru();
        if (!active_) return;
        active_ = false;
        bool stale = (tt_undos.top[-1].self != (uintptr_t)&u_ru_.u);
        u_ru_.reset();
        u_fwd_o_.reset();
        u_fwd_v_.reset();
        u_frames_.reset();
        u_callout_.reset();
        if (__builtin_expect(stale, 0)) {
            tt_loader_fwd_owner_undo(saved_fwd_o_);
            tt_loader_fwd_visited_undo(saved_fwd_v_);
            tt_loader_frames_undo(saved_frames_);
            tt_loader_callout_undo(saved_callout_);
        }
    }
    LoaderUnwindGuard(const LoaderUnwindGuard &) = delete;
    LoaderUnwindGuard &operator=(const LoaderUnwindGuard &) = delete;
};

/* Loader critical section spanning guest callbacks (DllMain/LdrEnumerateLoadedModules): holds tt_nosuspend
 * across host code (guest callbacks use tt::AppCall) with finish=false unwind entry. */
struct LoaderUnwindLock {
    LoaderUnwindGuard guard;
    CallEntry entry;
    __attribute__((always_inline)) LoaderUnwindLock() : guard(true), entry(tt_loader_unlock_unwind)
    {
        tt_nosuspend_enter();
        if (__builtin_expect(!tt_loader_cm.try_lock(), 0))
            loader_wait_ms(true);
        loader_note_tid();
        entry.held(&tt_loader_cm);
        entry.set_region(true);
        guard.enter_ru();
    }
    __attribute__((always_inline)) ~LoaderUnwindLock()
    {
        guard.leave_ru();
        entry.pop();
        loader_unlock();
    }
    LoaderUnwindLock(const LoaderUnwindLock &) = delete;
    LoaderUnwindLock &operator=(const LoaderUnwindLock &) = delete;
};

}
