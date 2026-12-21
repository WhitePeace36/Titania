/*
 * Intrusive refcounted state helper for Win32 controls and dialogs.
 *
 * Eliminates WM_NCDESTROY re-entrancy use-after-free bugs:
 *   - State is created in WM_NCCREATE/create with refs = 1 (window/map ownership).
 *   - Every WndProc / modal loop turn pins CtlRef<T> (++refs) on the stack.
 *   - WM_NCDESTROY sets dead = true, clears the window extra-byte slot (or map
 *     entry), and drops the window's ref. The object is deleted only when the
 *     last active frame's CtlRef<T> unwinds.
 *   - After synchronous notifications (WM_COMMAND, WM_NOTIFY, WM_DELETEITEM,
 *     WM_DRAWITEM, WM_MEASUREITEM, WM_COMPAREITEM, WM_ENTERIDLE, SetFocus,
 *     DefWindowProc, etc.), callers check `s->dead` before touching state or
 *     emitting further notifications.
 *
 * Designed for -fno-rtti -fno-exceptions with zero virtual dispatch.
 */
#pragma once
#include "titania.h"
#include "user.h"

namespace tt {

struct ctl_base {
    uint32_t refs = 1;
    bool dead = false;
};

template <class T>
struct CtlRef {
    T *p = nullptr;
    struct adopt_t {};

    CtlRef() = default;
    explicit CtlRef(T *x) : p(x)
    {
        if (p) __atomic_add_fetch(&p->refs, 1u, __ATOMIC_RELAXED);
    }
    CtlRef(T *x, adopt_t) : p(x) {}
    CtlRef(const CtlRef &) = delete;
    CtlRef &operator=(const CtlRef &) = delete;
    CtlRef(CtlRef &&o) noexcept : p(o.p) { o.p = nullptr; }
    CtlRef &operator=(CtlRef &&o) noexcept
    {
        if (this != &o) {
            reset();
            p = o.p;
            o.p = nullptr;
        }
        return *this;
    }
    ~CtlRef() { reset(); }

    void reset()
    {
        if (p) {
            T *q = p;
            p = nullptr;
            if (__atomic_sub_fetch(&q->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete q;
        }
    }

    explicit operator bool() const { return p != nullptr; }
    bool alive() const { return p && !p->dead; }
    T *operator->() const { return p; }
    T *get() const { return p; }
};

bool tt_ctl_extra_xthread(tt_window *w, void **out);   /* user32_geom.cpp: w->extra under win_lock (its thread frees it) */
template <class T>
inline T *ctl_state(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w || !w->extra || !w->ctl_attached) return nullptr;
    void *s = nullptr;
    if (__builtin_expect(tt_thread_has_teb() && w->thread == tt_current(), 1)) s = *(void **)w->extra;
    else tt_ctl_extra_xthread(w, &s);
    return (T *)s;
}

template <class T>
inline CtlRef<T> ctl_pin(HWND h)
{
    return CtlRef<T>(ctl_state<T>(h));
}

template <class T>
inline T *ctl_attach(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w || !w->extra) return nullptr;
    /* what a superclass procedure stored in the slot before the control saw the window is no state pointer
     * (bug: it was taken for one: SetWindowLong(h, 0, 1) in a superclass's WM_NCCREATE crashed the control) */
    if (w->ctl_attached && *(T **)w->extra) return *(T **)w->extra;
    T *s = new T();
    *(T **)w->extra = s;
    w->ctl_attached = true;
    return s;
}

template <class T>
inline void ctl_detach(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w || !w->extra || !w->ctl_attached) return;
    T *s = *(T **)w->extra;
    *(T **)w->extra = nullptr;
    if (s) {
        s->dead = true;
        if (__atomic_sub_fetch(&s->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete s;
    }
}

template <class T>
inline void ctl_release(T *s)
{
    if (s && __atomic_sub_fetch(&s->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete s;
}

} // namespace tt
