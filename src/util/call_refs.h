/* What a call into the program's objects has to undo: references, buffer locks. */
#pragma once
#include "titania.h"
#include "unwind_lock.h"
#include <vector>

namespace tt {

/* Undone last first when the scope ends, and also when an exception the program raised (in its own method, or for its
 * memory) unwinds the call: then no destructor runs, and a reference held in a local would leak. Declare it before the
 * lock of the call, so that the lock is free when the program's Release runs. A thread that ends in the call leaves it all:
 * it runs no code of the program any more. */
class CallRefs {
    struct Ref { void *obj; void (*undo)(void *obj); };
    typedef std::vector<Ref> Refs;
    Refs *refs_;   /* on the heap: tt_unwind_entry keeps no stack address */
    tt_unwind_entry on_unwind_;
    static void undo_all(void *p)
    {
        if (tt_unwind_ending) return;
        Refs *r = (Refs *)p;
        while (!r->empty()) { Ref x = r->back(); r->pop_back(); x.undo(x.obj); }
        delete r;
    }
    bool take(void *obj, Ref *out)
    {
        for (size_t i = refs_->size(); i--;)
            if ((*refs_)[i].obj == obj) { *out = (*refs_)[i]; refs_->erase(refs_->begin() + (ptrdiff_t)i); return true; }
        return false;
    }
public:
    __attribute__((always_inline)) CallRefs() : refs_(new Refs), on_unwind_(refs_, undo_all) {}
    ~CallRefs() { undo_all(refs_); }
    CallRefs(const CallRefs &) = delete;
    CallRefs &operator=(const CallRefs &) = delete;

    void hold(void *obj, void (*undo)(void *obj))
    {
        refs_->push_back({ obj, undo });
        __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* it is there before the next load can fault */
    }
    template <class T> void hold(T *obj) { hold(obj, [](void *p) { ((T *)p)->Release(); }); }   /* takes over a reference */
    template <class T> void locked(T *buf) { hold(buf, [](void *p) { ((T *)p)->Unlock(); }); }
    template <class T> void locked2d(T *buf) { hold(buf, [](void *p) { ((T *)p)->Unlock2D(); }); }
    void undo(void *obj) { Ref x; if (take(obj, &x)) x.undo(x.obj); }   /* the latest entry of obj, now */
    void give(void *obj) { Ref x; take(obj, &x); }                      /* the latest entry of obj belongs to someone else now */
};

}
