/*
 * The handle table and device lock of the DXGI and Direct3D 9 video device managers
 * (src/video_device_handles.h).
 */
#include "video_device_handles.h"
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <new>

extern bool tt_process_is_shutting_down(void);

static constexpr unsigned LOCK_UNDO_POOL_CAP = 64;
static void *g_lock_undo_pool[LOCK_UNDO_POOL_CAP];
static int32_t g_lock_undo_pool_n = 0;
static uint32_t g_lock_undo_pool_hint = 0;

static void *lock_undo_pool_try_pop()
{
    if (__atomic_load_n(&g_lock_undo_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_lock_undo_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < LOCK_UNDO_POOL_CAP; i++) {
        unsigned idx = (start + i) & (LOCK_UNDO_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_lock_undo_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (void *u = __atomic_exchange_n(&g_lock_undo_pool[idx], (void *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_lock_undo_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_lock_undo_pool_hint, idx, __ATOMIC_RELAXED);
            return u;
        }
    }
    return nullptr;
}

static bool lock_undo_pool_try_push(void *u)
{
    if (!u || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_lock_undo_pool_n, __ATOMIC_RELAXED) >= (int32_t)LOCK_UNDO_POOL_CAP) return false;
    unsigned start = __atomic_load_n(&g_lock_undo_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < LOCK_UNDO_POOL_CAP; i++) {
        unsigned idx = (start + i) & (LOCK_UNDO_POOL_CAP - 1u);
        if (__atomic_load_n(&g_lock_undo_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        void *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_lock_undo_pool[idx], &exp, u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_lock_undo_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_lock_undo_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}

enum : unsigned { H_OPEN = 1, H_INVALID = 2, H_LOCKED = 4 };

template <class Box> static void unpin_dev(Box *b)
{
    if (!b) return;
    if (__atomic_sub_fetch(&b->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        tt::IUnknown *p = b->p;
        delete b;
        if (!tt_unwind_ending) tt::com_release_safe(p);
    }
}
template <class Box> static void unpin_dev_host_only(Box *b)
{
    if (!b) return;
    LONG r = __atomic_load_n(&b->refs, __ATOMIC_ACQUIRE);
    while (r > 1 && !__atomic_compare_exchange_n(&b->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
}

static DWORD current_tid(void)
{
    typedef DWORD (WINAPI *gcti_t)(void);
    auto f = (gcti_t)TT_CACHED_FN("kernel32", "GetCurrentThreadId");
    return f();
}

VideoDeviceHandles::~VideoDeviceHandles()
{
    std::vector<Slot> hs;
    hs.swap(handles_);
    DevBox *dev = device_;
    device_ = nullptr;
    pthread_cond_destroy(&unlocked_);
    pthread_mutex_destroy(&lock_);
    if (tt_unwind_ending || (hs.empty() && !dev)) return;
    struct Drain {
        std::vector<Slot> handles;
        DevBox *device = nullptr;
        static void run(void *p)
        {
            auto *d = static_cast<Drain *>(p);
            if (!d || tt_unwind_ending) return;
            {
                tt::UnwindUndo rearm(d, run);
                while (!d->handles.empty()) {
                    auto &back = d->handles.back();
                    if (tt::IUnknown *st = back.state) {
                        back.state = nullptr;
                        tt::com_release_safe(st);
                        continue;
                    }
                    if (tt::IUnknown *rst = back.retired_state) {
                        back.retired_state = nullptr;
                        tt::com_release_safe(rst);
                        continue;
                    }
                    d->handles.pop_back();
                }
                if (DevBox *cur = d->device) {
                    d->device = nullptr;
                    unpin_dev(cur);
                }
                rearm.end();
            }
            delete d;
        }
    };
    if (auto *d = new (std::nothrow) Drain()) {
        d->handles.swap(hs);
        d->device = dev;
        Drain::run(d);
    } else {
        for (auto &s : hs) {
            if (s.state) { tt::IUnknown *st = s.state; s.state = nullptr; tt::com_release_safe(st); }
            if (s.retired_state) { tt::IUnknown *rst = s.retired_state; s.retired_state = nullptr; tt::com_release_safe(rst); }
        }
        unpin_dev(dev);
    }
}
VideoDeviceHandles::Slot *VideoDeviceHandles::handle(HANDLE h)
{
    uintptr_t i = (uintptr_t)h;
    return i && i <= handles_.size() ? &handles_[i - 1] : nullptr;
}
void VideoDeviceHandles::unlock_handle(Slot *s)
{
    if (!(s->flags & H_LOCKED)) return;
    s->flags &= ~H_LOCKED;
    if (!--locks_) { locking_tid_ = 0; pthread_cond_broadcast(&unlocked_); }
}
HRESULT VideoDeviceHandles::open(HANDLE *h)
{
    if (!h) return E_POINTER;
    *h = nullptr;
    HANDLE res = nullptr;
    {
        tt::SysvScopedLock l(lock_);
        if (!device_) return E_NOT_INITIALIZED;
        for (size_t i = 0; i < handles_.size(); i++)
            if (!handles_[i].flags && !handles_[i].retired_state) { handles_[i] = { H_OPEN, nullptr, nullptr, ++next_gen_, 0 }; res = (HANDLE)(uintptr_t)(i + 1); break; }
        if (!res) {
            if (!tt::try_vec_grow(handles_, handles_.size() + 1u)) return E_OUTOFMEMORY;
            handles_.push_back({ H_OPEN, nullptr, nullptr, ++next_gen_, 0 });
            res = (HANDLE)(uintptr_t)handles_.size();
        }
    }
    *h = res;
    return S_OK;
}
HRESULT VideoDeviceHandles::close(HANDLE h)
{
    drain_retired();
    tt::IUnknown *state = nullptr, *retired = nullptr;
    {
        tt::SysvScopedLock l(lock_);
        Slot *s = handle(h);
        if (!s || !(s->flags & H_OPEN)) return E_HANDLE_INVALID;
        unlock_handle(s);   /* closing unlocks */
        state = s->state;
        retired = s->retired_state;
        *s = { 0, nullptr, nullptr, 0, 0 };
        while (!handles_.empty() && !handles_.back().flags && !handles_.back().retired_state) handles_.pop_back();
        pthread_cond_broadcast(&unlocked_);
    }
    if (state && retired) {
        tt::UnwindUndo ru(retired, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        tt::com_release_safe(state);
        ru.end();
        tt::com_release_safe(retired);
    } else if (state) {
        tt::com_release_safe(state);   /* outside lock_: the device is not called under it */
    } else if (retired) {
        tt::com_release_safe(retired);
    }
    return S_OK;
}
HRESULT VideoDeviceHandles::test(HANDLE h)
{
    tt::SysvScopedLock l(lock_);
    Slot *s = handle(h);
    if (!s) return E_HANDLE_INVALID;
    if (s->flags & H_INVALID) return E_NEW_VIDEO_DEVICE;
    return s->flags & H_OPEN ? S_OK : E_HANDLE_INVALID;
}
HRESULT VideoDeviceHandles::device(HANDLE h, tt::IUnknown **dev)
{
    *dev = nullptr;
    drain_retired();
    DevBox *b = nullptr;
    tt::UnwindUndo pin_u(nullptr, [](void *p) { if (p) unpin_dev(static_cast<DevBox *>(p)); });
    {
        tt::SysvScopedLock l(lock_);
        if (!device_) return E_NOT_INITIALIZED;
        Slot *s = handle(h);
        if (!s) return E_HANDLE_INVALID;
        if (s->flags & H_INVALID) return E_NEW_VIDEO_DEVICE;
        if (!(s->flags & H_OPEN)) return E_HANDLE_INVALID;
        b = device_;
        b->pin();
        pin_u.held(b);
    }
    if (!tt_probe_com_slots(b->p, { 1 }, false)) {
        pin_u.end();
        unpin_dev(b);
        return E_FAIL;
    }
    { tt::AppCall app; b->p->AddRef(); }
    pin_u.end();
    *dev = b->p;
    unpin_dev(b);
    return S_OK;
}
HRESULT VideoDeviceHandles::lock(HANDLE h, BOOL block, const GUID &iid, void **out, tt::IUnknown **state)
{
    if (state) *state = nullptr;
    drain_retired();
    struct LockUndo {
        VideoDeviceHandles *self;
        HANDLE h;
        DevBox *b;
        tt::IUnknown *saved_state;
        uint64_t saved_gen;
        uint64_t saved_lock_gen;
        bool newly_locked;
        void restore_locked()
        {
            Slot *s = self->handle(h);
            if (self->device_ == b && s && (s->flags & H_OPEN) && s->gen == saved_gen) {
                if (newly_locked && s->lock_gen == saved_lock_gen) self->unlock_handle(s);
                if (saved_state && !s->state) { s->state = saved_state; saved_state = nullptr; }
            }
        }
        void reset()
        {
            self = nullptr;
            h = nullptr;
            b = nullptr;
            saved_state = nullptr;
            saved_gen = 0;
            saved_lock_gen = 0;
            newly_locked = false;
        }
        static bool try_recycle(LockUndo *u)
        {
            if (!u || tt_process_is_shutting_down()) return false;
            u->reset();
            return lock_undo_pool_try_push(u);
        }
    };
    auto rollback_host = [](void *arg) {
        auto *u = static_cast<LockUndo *>(arg);
        if (!u) return;
        if (u->b) {
            {
                tt::PlainLock l(u->self->lock_);
                u->restore_locked();
            }
            if (tt_unwind_ending) {
                DevBox *b = u->b;
                u->b = nullptr;
                unpin_dev_host_only(b);
            }
        }
        if (tt_unwind_ending) LockUndo::try_recycle(u);
    };
    auto rollback_guest = [](void *arg) {
        auto *u = static_cast<LockUndo *>(arg);
        if (!u) return;
        DevBox *b = nullptr;
        tt::IUnknown *drop_state = nullptr;
        bool pushed = false;
        {
            tt::NoStop ns;
            b = u->b;
            drop_state = u->saved_state;
            pushed = LockUndo::try_recycle(u);
        }
        if (!pushed) delete u;
        if (drop_state) {
            tt::UnwindUndo b_u(b, [](void *p) { if (p) unpin_dev(static_cast<DevBox *>(p)); });
            tt::com_release_safe(drop_state);
            b_u.end();
        }
        unpin_dev(b);
    };
    DWORD tid = current_tid();
    tt::UnwindUndo guest_u(nullptr, rollback_guest);
    tt::UnwindUndo host_u(nullptr, rollback_host, true);
    LockUndo *u = nullptr;
    {
        tt::NoStop ns;
        u = static_cast<LockUndo *>(lock_undo_pool_try_pop());
        if (!u) u = new (std::nothrow) LockUndo{};
        if (u) {
            *u = { this, h, nullptr, nullptr, 0, 0, false };
            guest_u.held(u);
            host_u.held(u);
        }
    }
    if (!u) return E_OUTOFMEMORY;
    HRESULT early = S_OK;
    {
        tt::SysvScopedLock l(lock_);
        if (!device_) { early = E_NOT_INITIALIZED; }   /* Windows checks the device before the handle */
        else {
            Slot *s = handle(h);
            if (!s || !(s->flags & H_OPEN)) { early = E_HANDLE_INVALID; }
            else {
                auto busy = [&] { return locks_ && (per_handle_ || locking_tid_ != tid); };
                if (busy()) {
                    if (!block) { early = E_VIDEO_DEVICE_LOCKED; }
                    else {
                        while (busy() && !tt_process_only_exiter()) tt_cond_wait_look(&unlocked_, &lock_);
                        if (busy()) early = E_VIDEO_DEVICE_LOCKED;
                        else if (!device_) early = E_NOT_INITIALIZED;
                        else {
                            s = handle(h);   /* the handle may have been closed (or the device reset) meanwhile */
                            if (!s || !(s->flags & H_OPEN)) early = E_HANDLE_INVALID;
                        }
                    }
                }
                if (early == S_OK && (s->flags & H_INVALID)) early = E_NEW_VIDEO_DEVICE;
                if (early == S_OK) {
                    u->b = device_;
                    u->b->pin();
                    u->saved_gen = s->gen;
                    locking_tid_ = tid;
                    if (!(s->flags & H_LOCKED)) {
                        s->flags |= H_LOCKED;
                        s->lock_gen = ++next_gen_;
                        u->saved_lock_gen = s->lock_gen;
                        locks_++;
                        u->newly_locked = true;
                    }
                    if (state) { u->saved_state = s->state; s->state = nullptr; }
                }
            }
        }
    }
    if (early < 0) {
        bool pushed = false;
        {
            tt::NoStop ns;
            host_u.end();
            guest_u.end();
            pushed = LockUndo::try_recycle(u);
        }
        if (!pushed) delete u;
        return early;
    }
    auto cancel_lock = [&] {
        {
            tt::SysvScopedLock l(lock_);
            u->restore_locked();
            host_u.end();
            guest_u.end();
        }
        rollback_guest(u);
    };
    /* QueryInterface runs off-lock on the pinned DevBox; roll back lock state on failure or unwind */
    if (!tt_probe_com_slots(u->b->p, { 0 }, false)) {
        cancel_lock();
        return E_FAIL;
    }
    HRESULT hr;
    { tt::AppCall app; hr = u->b->p->QueryInterface(iid, out); }
    if (hr < 0) {
        cancel_lock();
        return hr;
    }
    DevBox *b = nullptr;
    tt::IUnknown *st = nullptr;
    bool pushed = false;
    {
        tt::NoStop ns;
        host_u.end();
        guest_u.end();
        b = u->b;
        st = u->saved_state;
        pushed = LockUndo::try_recycle(u);
    }
    if (!pushed) delete u;
    if (st) {
        tt::UnwindUndo su(st, [](void *p) { if (!tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        unpin_dev(b);
        su.end();
    } else {
        unpin_dev(b);
    }
    if (state) *state = st;
    return S_OK;
}
HRESULT VideoDeviceHandles::unlock(HANDLE h, tt::IUnknown *state)
{
    tt::IUnknown *old = nullptr, *old_retired = nullptr;
    {
        tt::SysvScopedLock l(lock_);
        Slot *s = handle(h);
        if (!s) return E_HANDLE_INVALID;
        if (!(s->flags & H_LOCKED)) return E_INVALIDARG;
        unlock_handle(s);
        old = s->state;
        old_retired = s->retired_state;
        s->state = state;
        s->retired_state = nullptr;
    }
    if (old && old_retired) {
        tt::UnwindUndo ru(old_retired, [](void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        tt::com_release_safe(old);
        ru.end();
        tt::com_release_safe(old_retired);
    } else if (old) {
        tt::com_release_safe(old);
    } else if (old_retired) {
        tt::com_release_safe(old_retired);
    }
    drain_retired();
    return S_OK;
}
void VideoDeviceHandles::unlock_at_end(HANDLE h)
{
    tt::PlainLock l(lock_);
    Slot *s = handle(h);
    if (!s || !(s->flags & H_LOCKED)) return;
    unlock_handle(s);
    if (s->state && !s->retired_state) {
        s->retired_state = s->state;
        s->state = nullptr;
        __atomic_store_n(&has_retired_, true, __ATOMIC_RELEASE);
    }
}
void VideoDeviceHandles::drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&has_retired_, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_unwind_ending || tt_nosuspend != 0, 0)) return;
    for (;;) {
        tt::IUnknown *st = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!__atomic_load_n(&has_retired_, __ATOMIC_RELAXED)) return;
            for (auto &s : handles_) {
                if (s.retired_state) { st = s.retired_state; s.retired_state = nullptr; break; }
            }
            if (!st) {
                while (!handles_.empty() && !handles_.back().flags && !handles_.back().retired_state)
                    handles_.pop_back();
                __atomic_store_n(&has_retired_, false, __ATOMIC_RELEASE);
                return;
            }
        }
        tt::com_release_safe(st);
    }
}
void VideoDeviceHandles::reset(tt::IUnknown *dev)
{
    DevBox *nb = dev ? new (std::nothrow) DevBox(dev) : nullptr;
    if (dev && !nb) tt::com_release_safe(dev);
    DevBox *old = nullptr;
    std::vector<tt::IUnknown *> states;   /* saved for the old device: released with it */
    bool more_states = false;
    {
        tt::SysvScopedLock l(lock_);
        size_t nstates = 0;
        for (auto &s : handles_) {
            if (s.state) nstates++;
            if (s.retired_state) nstates++;
        }
        bool can_batch = !nstates || tt::try_vec_grow(states, nstates);
        for (auto &s : handles_) {
            if (s.flags) { s.flags |= H_INVALID; s.flags &= ~H_LOCKED; }
            if (s.state) {
                if (can_batch) { states.push_back(s.state); s.state = nullptr; }
                else more_states = true;
            }
            if (s.retired_state) {
                if (can_batch) { states.push_back(s.retired_state); s.retired_state = nullptr; }
                else more_states = true;
            }
        }
        if (!more_states) __atomic_store_n(&has_retired_, false, __ATOMIC_RELEASE);
        locks_ = 0; locking_tid_ = 0;
        old = device_;
        device_ = nb;
        pthread_cond_broadcast(&unlocked_);
    }
    tt::UnwindUndo old_u(old, [](void *p) { if (p) unpin_dev(static_cast<DevBox *>(p)); });
    if (more_states) {
        for (;;) {
            tt::IUnknown *st = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                for (auto &s : handles_) {
                    if ((s.flags & H_INVALID) && s.state) { st = s.state; s.state = nullptr; break; }
                    if (s.retired_state) { st = s.retired_state; s.retired_state = nullptr; break; }
                }
                if (!st) __atomic_store_n(&has_retired_, false, __ATOMIC_RELEASE);
            }
            if (!st) break;
            tt::com_release_safe(st);
        }
    }
    if (!states.empty()) {
        struct StatesClean {
            std::vector<tt::IUnknown *> v;
            size_t next = 0;
            void drain()
            {
                while (next < v.size()) {
                    tt::IUnknown *u = v[next++];
                    tt::com_release_safe(u);
                }
            }
            static void cleanup(void *p)
            {
                auto *c = static_cast<StatesClean *>(p);
                if (!c) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(c, cleanup);
                    c->drain();
                    rearm.end();
                }
                delete c;
            }
        };
        auto *sc = new (std::nothrow) StatesClean{ std::move(states), 0 };
        if (sc) {
            tt::UnwindUndo sc_u(sc, StatesClean::cleanup);
            sc->drain();
            sc_u.end();
            delete sc;
        } else {
            for (auto *s : states) tt::com_release_safe(s);
        }
    }
    old_u.end();
    unpin_dev(old);
}
