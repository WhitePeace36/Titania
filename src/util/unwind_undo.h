/* What a builtin changed for the time of a call into the program (a count, a thread-local mark, a pin) is put back when an
 * exception or a longjmp leaves the call: no destructor runs then. After a normal return the builtin does it itself.
 * A list of its own beside tt_unwind_locks (locks: tt::UnwindLock): those entries also run when the thread ends in the
 * call, where nothing may call the program or wait; these never do, and take none of its few places. */
#pragma once
#include "titania.h"
#include <algorithm>

/* obj is nothing on the stack and is never freed while the entry can be there (see tt_unwind_list). The list grows: a jump
 * nobody reports (__builtin_longjmp) out of a callback leaves its entries until the thread's next unwind, and they cannot be
 * told from live ones here (bug: 64 of them filled the list, the next call's state was left behind for good). */
struct tt_undo_list { unsigned n, cap; struct entry { uintptr_t frame; void *obj; void (*undo)(void *obj); } *e; };
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread tt_undo_list tt_undos;   /* seh_host_unwind.cpp; outermost first */
extern "C" WINAPI __attribute__((visibility("hidden"))) bool tt_undo_grow(void);

namespace tt {

class UnwindUndo {
    unsigned at;
public:
    __attribute__((always_inline)) UnwindUndo(void *obj, void (*undo)(void *)) : at(tt_undos.n)
    {
        if (__builtin_expect(at < tt_undos.cap, 1) || tt_undo_grow()) { tt_undos.e[at] = { (uintptr_t)__builtin_frame_address(0), obj, undo }; tt_undos.n = at + 1; }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* the entry is there before the next load can fault */
    }
    /* the entry is over: call it before a put-back that calls the program again (else an exception there runs it twice) */
    void end()
    {
        if (at < tt_undos.n) tt_undos.e[at].undo = [](void *) {};   /* (entries made after it stay) */
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    __attribute__((always_inline)) ~UnwindUndo()
    {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (at < tt_undos.n) tt_undos.n = at;
    }
    UnwindUndo(const UnwindUndo &) = delete;
    UnwindUndo &operator=(const UnwindUndo &) = delete;
};

}
/* an unwind or longjmp is at the frame sp: the innermost entry first, whichever list it is in; left(frame, sp): the frame is gone */
template <class Locks, class Left> static inline void tt_unwind_entries_drop(Locks &locks, uintptr_t sp, Left left)
{
    for (;;) {
        uintptr_t lock_frame = locks.n ? locks.e[locks.n - 1].frame & ~(uintptr_t)1 : 0;   /* (bit 0 is a mark of tt::CallLock) */
        bool lock = locks.n && left(lock_frame, sp), undo = tt_undos.n && left(tt_undos.e[tt_undos.n - 1].frame, sp);
        if (undo && !(lock && lock_frame < tt_undos.e[tt_undos.n - 1].frame)) {
            auto e = tt_undos.e[--tt_undos.n];
            e.undo(e.obj);
        } else if (lock) {
            auto e = locks.e[--locks.n];
            e.drop(e.obj);
        } else return;
    }
}
