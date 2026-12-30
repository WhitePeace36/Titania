/* Lock-free intrusive retire queue for tt_object* refs (and optional owned HANDLE+pin pairs)
 * held across blocking waits so at_end=true UnwindUndo callbacks never call delete,
 * tt_handle_close, tt_object_release, or ScopedLock under tt_nosuspend / TLS teardown. */
#pragma once
#include "titania.h"
#include "unwind_undo.h"

struct tt_retire_obj_node {
    tt_object *obj;
    HANDLE h;   /* if non-null, tt_handle_close_if(h, obj) before tt_object_release(obj) */
    tt_retire_obj_node *next;
};

extern WINAPI tt_retire_obj_node *tt_retire_obj_alloc(tt_object *o, HANDLE h = nullptr);
extern WINAPI void tt_retire_obj_free(tt_retire_obj_node *n);
extern WINAPI void tt_retire_obj_push(tt_retire_obj_node *n);
extern void tt_retire_obj_at_end(void *p);
extern void tt_retire_obj_defer_enter(void);
extern void tt_retire_obj_defer_leave(void);
extern WINAPI void tt_retire_obj_drain(void);

namespace tt {
/* The node is allocated+armed and ended+freed under tt_nosuspend: a TerminateThread between them leaked the node (H48-TER-04). */
class ObjRetireGuard {
    tt_retire_obj_node *n_ = nullptr;
    UnwindUndo u_;
public:
    __attribute__((always_inline)) explicit ObjRetireGuard(tt_object *o, HANDLE h = nullptr)
        : u_(nullptr, tt_retire_obj_at_end, /*at_end=*/true)
    {
        if (!o) return;
        tt_nosuspend_enter();
        if ((n_ = tt_retire_obj_alloc(o, h))) u_.held(n_);
        tt_nosuspend_leave();
    }
    __attribute__((always_inline)) ~ObjRetireGuard() { disarm(); }
    /* Transfer ownership of h under a held lock while keeping obj ref guarded until scope exit. */
    void clear_handle_under_lock() { if (n_) __atomic_store_n(&n_->h, (HANDLE)nullptr, __ATOMIC_RELEASE); }
    __attribute__((always_inline)) void disarm()
    {
        if (n_) {
            tt_nosuspend_enter();
            u_.end();
            tt_retire_obj_free(n_);
            n_ = nullptr;
            tt_nosuspend_leave();
        }
    }
    ObjRetireGuard(const ObjRetireGuard &) = delete;
    ObjRetireGuard &operator=(const ObjRetireGuard &) = delete;
};

/* Owning at_end=true pin for a tt_object* (and optional owned HANDLE) across blocking calls:
 * CAS-decrements non-last refs inside tt_nosuspend and defers last-ref destroy / handle close
 * outside tt_nosuspend via tt_retire_obj_drain() so object destructors never run under NoStop. */
class RetireObjPin {
    tt_object *o_ = nullptr;
    HANDLE h_ = nullptr;
    tt_retire_obj_node *n_ = nullptr;
    UnwindUndo u_;
public:
    __attribute__((always_inline)) explicit RetireObjPin(tt_object *o = nullptr, HANDLE h = nullptr)
        : u_(nullptr, tt_retire_obj_at_end, /*at_end=*/true)
    {
        if (o) {
            tt_nosuspend_enter();
            take_locked(o, h);
            tt_nosuspend_leave();
        }
    }
    __attribute__((always_inline)) ~RetireObjPin() { reset(); }
    __attribute__((always_inline)) void take_locked(tt_object *o, HANDLE h = nullptr)
    {
        if (!o) return;
        o_ = o;
        h_ = h;
        if ((n_ = tt_retire_obj_alloc(o, h))) u_.held(n_);
    }
    __attribute__((always_inline)) void adopt_under_nostop(Ref &r, HANDLE h = nullptr)
    {
        take_locked(r.release(), h);
    }
    __attribute__((always_inline)) tt_object *get() const { return o_; }
    __attribute__((always_inline)) tt_object *operator->() const { return o_; }
    __attribute__((always_inline)) explicit operator bool() const { return o_ != nullptr; }
    __attribute__((always_inline)) void reset()
    {
        if (!o_) return;
        bool last = false;
        HANDLE h = h_;
        h_ = nullptr;
        tt_nosuspend_enter();
        if (!h) {
            int r = __atomic_load_n(&o_->refs, __ATOMIC_RELAXED);
            while (r > 1 && !__atomic_compare_exchange_n(&o_->refs, &r, r - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
            u_.end();
            if (r > 1) {
                if (n_) { tt_retire_obj_free(n_); n_ = nullptr; }
                o_ = nullptr;
            } else if (n_) {
                tt_retire_obj_push(n_);
                n_ = nullptr;
                o_ = nullptr;
                last = true;
            }
        } else {
            u_.end();
            if (n_) {
                tt_retire_obj_push(n_);
                n_ = nullptr;
                o_ = nullptr;
                last = true;
            }
        }
        tt_nosuspend_leave();
        if (o_) {
            tt_object *drop = o_;
            o_ = nullptr;
            if (h) tt_handle_close_if(h, drop);
            tt_object_release(drop);
        } else if (last) {
            tt_retire_obj_drain();
        }
    }
    RetireObjPin(const RetireObjPin &) = delete;
    RetireObjPin &operator=(const RetireObjPin &) = delete;
};
}
