/*
 * The handle table and device lock of the DXGI and Direct3D 9 video device managers
 * (src/video_device_handles.h).
 */
#include "video_device_handles.h"
#include <new>

enum : unsigned { H_OPEN = 1, H_INVALID = 2, H_LOCKED = 4 };

static DWORD current_tid(void)
{
    typedef DWORD (WINAPI *gcti_t)(void);
    static gcti_t fn;   /* set once; a racing second lookup writes the same pointer */
    gcti_t f = __atomic_load_n(&fn, __ATOMIC_ACQUIRE);
    if (!f) { f = (gcti_t)tt_builtin_lookup("kernel32", "GetCurrentThreadId"); __atomic_store_n(&fn, f, __ATOMIC_RELEASE); }
    return f();
}

VideoDeviceHandles::~VideoDeviceHandles()
{
    for (auto &s : handles_) if (s.state) s.state->Release();
    if (device_) device_->unpin();
    pthread_cond_destroy(&unlocked_);
    pthread_mutex_destroy(&lock_);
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
        tt::ScopedLock l(lock_);
        if (!device_) return E_NOT_INITIALIZED;
        for (size_t i = 0; i < handles_.size(); i++)
            if (!handles_[i].flags) { handles_[i] = { H_OPEN, nullptr, ++next_gen_, 0 }; res = (HANDLE)(uintptr_t)(i + 1); break; }
        if (!res) {
            handles_.push_back({ H_OPEN, nullptr, ++next_gen_, 0 });
            res = (HANDLE)(uintptr_t)handles_.size();
        }
    }
    *h = res;
    return S_OK;
}
HRESULT VideoDeviceHandles::close(HANDLE h)
{
    tt::IUnknown *state;
    {
        tt::ScopedLock l(lock_);
        Slot *s = handle(h);
        if (!s || !(s->flags & H_OPEN)) return E_HANDLE_INVALID;
        unlock_handle(s);   /* closing unlocks */
        state = s->state;
        *s = { 0, nullptr, 0, 0 };
        while (!handles_.empty() && !handles_.back().flags) handles_.pop_back();
        pthread_cond_broadcast(&unlocked_);
    }
    if (state) state->Release();   /* outside lock_: the device is not called under it */
    return S_OK;
}
HRESULT VideoDeviceHandles::test(HANDLE h)
{
    tt::ScopedLock l(lock_);
    Slot *s = handle(h);
    if (!s) return E_HANDLE_INVALID;
    if (s->flags & H_INVALID) return E_NEW_VIDEO_DEVICE;
    return s->flags & H_OPEN ? S_OK : E_HANDLE_INVALID;
}
HRESULT VideoDeviceHandles::device(HANDLE h, tt::IUnknown **dev)
{
    *dev = nullptr;
    DevBox *b = nullptr;
    {
        tt::ScopedLock l(lock_);
        if (!device_) return E_NOT_INITIALIZED;
        Slot *s = handle(h);
        if (!s) return E_HANDLE_INVALID;
        if (s->flags & H_INVALID) return E_NEW_VIDEO_DEVICE;
        if (!(s->flags & H_OPEN)) return E_HANDLE_INVALID;
        b = device_;
        b->pin();
    }
    b->p->AddRef();
    *dev = b->p;
    b->unpin();
    return S_OK;
}
HRESULT VideoDeviceHandles::lock(HANDLE h, BOOL block, const GUID &iid, void **out, tt::IUnknown **state)
{
    if (state) *state = nullptr;
    DevBox *b = nullptr;
    tt::IUnknown *saved_state = nullptr;
    bool newly_locked = false;
    uint64_t saved_gen = 0, saved_lock_gen = 0;
    DWORD tid = current_tid();
    {
        tt::ScopedLock l(lock_);
        if (!device_) return E_NOT_INITIALIZED;   /* Windows checks the device before the handle */
        Slot *s = handle(h);
        if (!s || !(s->flags & H_OPEN)) return E_HANDLE_INVALID;
        auto busy = [&] { return locks_ && (per_handle_ || locking_tid_ != tid); };
        if (busy()) {
            if (!block) return E_VIDEO_DEVICE_LOCKED;
            while (busy()) pthread_cond_wait(&unlocked_, &lock_);
            if (!device_) return E_NOT_INITIALIZED;
            s = handle(h);   /* the handle may have been closed (or the device reset) meanwhile */
            if (!s || !(s->flags & H_OPEN)) return E_HANDLE_INVALID;
        }
        if (s->flags & H_INVALID) return E_NEW_VIDEO_DEVICE;
        b = device_;
        b->pin();
        saved_gen = s->gen;
        locking_tid_ = tid;
        if (!(s->flags & H_LOCKED)) {
            s->flags |= H_LOCKED;
            s->lock_gen = ++next_gen_;
            saved_lock_gen = s->lock_gen;
            locks_++;
            newly_locked = true;
        }
        if (state) { saved_state = s->state; s->state = nullptr; }
    }
    /* QueryInterface runs off-lock on the pinned DevBox; roll back lock state on failure */
    HRESULT hr = b->p->QueryInterface(iid, out);
    if (hr < 0) {
        tt::IUnknown *drop_state = nullptr;
        {
            tt::ScopedLock l(lock_);
            Slot *s = handle(h);
            if (device_ == b && s && (s->flags & H_OPEN) && s->gen == saved_gen) {
                if (newly_locked && s->lock_gen == saved_lock_gen) unlock_handle(s);
                if (saved_state) {
                    if (!s->state) { s->state = saved_state; saved_state = nullptr; }
                    else { drop_state = saved_state; saved_state = nullptr; }
                }
            } else {
                drop_state = saved_state;
                saved_state = nullptr;
            }
        }
        if (drop_state) drop_state->Release();
        b->unpin();
        return hr;
    }
    b->unpin();
    if (state) *state = saved_state;
    return S_OK;
}
HRESULT VideoDeviceHandles::unlock(HANDLE h, tt::IUnknown *state)
{
    tt::IUnknown *old;
    {
        tt::ScopedLock l(lock_);
        Slot *s = handle(h);
        if (!s) return E_HANDLE_INVALID;
        if (!(s->flags & H_LOCKED)) return E_INVALIDARG;
        unlock_handle(s);
        old = s->state;
        s->state = state;
    }
    if (old) old->Release();
    return S_OK;
}
void VideoDeviceHandles::reset(tt::IUnknown *dev)
{
    DevBox *nb = dev ? new (std::nothrow) DevBox(dev) : nullptr;
    if (dev && !nb) dev->Release();
    DevBox *old = nullptr;
    std::vector<tt::IUnknown *> states;   /* saved for the old device: released with it */
    {
        tt::ScopedLock l(lock_);
        for (auto &s : handles_) {
            if (s.flags) { s.flags |= H_INVALID; s.flags &= ~H_LOCKED; }
            if (s.state) { states.push_back(s.state); s.state = nullptr; }
        }
        locks_ = 0; locking_tid_ = 0;
        old = device_;
        device_ = nb;
        pthread_cond_broadcast(&unlocked_);
    }
    for (auto *s : states) s->Release();
    if (old) old->unpin();
}
