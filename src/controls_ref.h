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
#include "util/unwind_undo.h"
#include <new>

namespace tt {

struct ctl_base {
    uint32_t refs = 1;
    bool dead = false;
};

struct ctl_ops {
    void (*addref)(void *);
    void (*detach)(void *);
};

template <class T>
inline const ctl_ops *ctl_ops_for()
{
    static constexpr ctl_ops ops = {
        [](void *p) { __atomic_add_fetch(&static_cast<T *>(p)->refs, 1u, __ATOMIC_RELAXED); },
        [](void *p) {
            T *s = static_cast<T *>(p);
            __atomic_store_n(&s->dead, true, __ATOMIC_RELEASE);
            if (__atomic_sub_fetch(&s->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete s;
        },
    };
    return &ops;
}

template <class T>
struct CtlRef {
    T *p = nullptr;
    UnwindUndo u;
    struct adopt_t {};

    static void unwind_release(void *q)
    {
        if (q) {
            T *s = static_cast<T *>(q);
            if (__atomic_sub_fetch(&s->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete s;
        }
    }
    static inline __attribute__((always_inline)) T *addref_ret(T *x)
    {
        if (x) __atomic_add_fetch(&x->refs, 1u, __ATOMIC_RELAXED);
        return x;
    }

    __attribute__((always_inline)) CtlRef() : p(nullptr), u(nullptr, unwind_release, false) {}
    __attribute__((always_inline)) explicit CtlRef(T *x) : p(addref_ret(x)), u(p, unwind_release, false) {}
    __attribute__((always_inline)) CtlRef(T *x, adopt_t) : p(x), u(x, unwind_release, false) {}
    CtlRef(const CtlRef &) = delete;
    CtlRef &operator=(const CtlRef &) = delete;
    __attribute__((always_inline)) CtlRef(CtlRef &&o) noexcept : p(o.p), u(o.p, unwind_release, false)
    {
        o.p = nullptr;
        o.u.held(nullptr);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    __attribute__((always_inline)) CtlRef &operator=(CtlRef &&o) noexcept
    {
        if (this != &o) {
            reset();
            p = o.p;
            o.p = nullptr;
            o.u.held(nullptr);
            u.held(p);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
        }
        return *this;
    }
    __attribute__((always_inline)) ~CtlRef() { reset(); }

    __attribute__((always_inline)) void reset()
    {
        if (p) {
            T *q = p;
            p = nullptr;
            u.held(nullptr);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__atomic_sub_fetch(&q->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete q;
        }
    }

    explicit operator bool() const { return p != nullptr; }
    bool alive() const { return p && !__atomic_load_n(&p->dead, __ATOMIC_ACQUIRE); }
    T *operator->() const { return p; }
    T *get() const { return p; }
};

extern const ctl_ops *tt_ctl_ops_slots[65536];                                           /* user32_geom.cpp: atomic per-HWND-slot type tag (indexed by hwnd & 0xFFFF) */
bool tt_ctl_extra_xthread(tt_window *w, const ctl_ops *expected_ops, void **out);        /* user32_geom.cpp: w->extra + type-check under win_lock */
bool tt_ctl_attach_extra(tt_window *w, void *s, const ctl_ops *ops);                     /* user32_geom.cpp: publish slot 0 + ctl_ops + ctl_attached under win_lock */
void *tt_ctl_pin_xthread(HWND h, const ctl_ops *expected_ops);                           /* user32_geom.cpp: resolve h + type-check + addref under win_lock */
void *tt_ctl_detach_extra(tt_window *w, const ctl_ops *expected_ops, const ctl_ops **ops_out); /* user32_geom.cpp: type-check + take + clear slot 0 under win_lock */
void tt_ctl_destroy_locked(tt_window *w, void **s_out, const ctl_ops **ops_out);         /* user32_geom.cpp: caller holds win_lock */

template <class T>
inline T *ctl_state(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w || !w->extra || !__atomic_load_n(&w->ctl_attached, __ATOMIC_ACQUIRE)) return nullptr;
    const ctl_ops *want = ctl_ops_for<T>();
    void *s = nullptr;
    if (__builtin_expect(tt_thread_has_teb() && w->thread == tt_current(), 1)) {
        uint32_t idx = (uint32_t)(uintptr_t)w->hwnd & 0xFFFFu;
        if (__atomic_load_n(&tt_ctl_ops_slots[idx], __ATOMIC_ACQUIRE) == want)
            s = __atomic_load_n(reinterpret_cast<void *const *>(w->extra), __ATOMIC_ACQUIRE);
    } else {
        tt_ctl_extra_xthread(w, want, &s);
    }
    return static_cast<T *>(s);
}

template <class T>
inline __attribute__((always_inline)) CtlRef<T> ctl_pin(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) return CtlRef<T>();
    const ctl_ops *want = ctl_ops_for<T>();
    if (__builtin_expect(tt_thread_has_teb() && w->thread == tt_current(), 1)) {
        if (!w->extra || !__atomic_load_n(&w->ctl_attached, __ATOMIC_ACQUIRE)) return CtlRef<T>();
        uint32_t idx = (uint32_t)(uintptr_t)w->hwnd & 0xFFFFu;
        if (__atomic_load_n(&tt_ctl_ops_slots[idx], __ATOMIC_ACQUIRE) != want) return CtlRef<T>();
        void *p = __atomic_load_n(reinterpret_cast<void *const *>(w->extra), __ATOMIC_ACQUIRE);
        return CtlRef<T>(static_cast<T *>(p));
    }
    return CtlRef<T>(static_cast<T *>(tt_ctl_pin_xthread(h, want)), typename CtlRef<T>::adopt_t{});
}

template <class T>
inline T *ctl_attach(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w || !w->extra) return nullptr;
    /* what a superclass procedure stored in the slot before the control saw the window is no state pointer
     * (bug: it was taken for one: SetWindowLong(h, 0, 1) in a superclass's WM_NCCREATE crashed the control) */
    if (__atomic_load_n(&w->ctl_attached, __ATOMIC_ACQUIRE)) {
        if (T *cur = ctl_state<T>(h)) return cur;
        return nullptr;
    }
    T *s = new (std::nothrow) T();
    if (!s) return nullptr;
    if (!tt_ctl_attach_extra(w, s, ctl_ops_for<T>())) {
        delete s;
        return ctl_state<T>(h);
    }
    return s;
}

template <class T>
inline void ctl_detach(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) return;
    const ctl_ops *ops = nullptr;
    void *p = tt_ctl_detach_extra(w, ctl_ops_for<T>(), &ops);
    if (p) {
        if (ops) ops->detach(p);
        else {
            T *s = static_cast<T *>(p);
            __atomic_store_n(&s->dead, true, __ATOMIC_RELEASE);
            if (__atomic_sub_fetch(&s->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete s;
        }
    }
}

template <class T>
inline void ctl_release(T *s)
{
    if (s && __atomic_sub_fetch(&s->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete s;
}

} // namespace tt
