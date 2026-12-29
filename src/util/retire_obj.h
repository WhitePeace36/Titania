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

extern tt_retire_obj_node *tt_retire_obj_alloc(tt_object *o, HANDLE h = nullptr);
extern void tt_retire_obj_free(tt_retire_obj_node *n);
extern void tt_retire_obj_at_end(void *p);
extern void tt_retire_obj_defer_enter(void);
extern void tt_retire_obj_defer_leave(void);
extern void tt_retire_obj_drain(void);

namespace tt {
class ObjRetireGuard {
    tt_retire_obj_node *n_;
    UnwindUndo u_;
public:
    __attribute__((always_inline)) explicit ObjRetireGuard(tt_object *o, HANDLE h = nullptr)
        : n_(o ? tt_retire_obj_alloc(o, h) : nullptr),
          u_(n_, tt_retire_obj_at_end, /*at_end=*/true) {}
    __attribute__((always_inline)) ~ObjRetireGuard()
    {
        if (n_) {
            u_.end();
            tt_retire_obj_free(n_);
            n_ = nullptr;
        }
    }
    /* Transfer ownership of h under a held lock while keeping obj ref guarded until scope exit. */
    void clear_handle_under_lock() { if (n_) __atomic_store_n(&n_->h, (HANDLE)nullptr, __ATOMIC_RELEASE); }
    void disarm()
    {
        if (n_) {
            u_.end();
            tt_retire_obj_free(n_);
            n_ = nullptr;
        }
    }
    ObjRetireGuard(const ObjRetireGuard &) = delete;
    ObjRetireGuard &operator=(const ObjRetireGuard &) = delete;
};
}
