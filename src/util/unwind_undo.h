/* What a builtin changed for the time of a call into the program (a count, a thread-local mark, a pin) is put back when an
 * exception or a longjmp leaves the call: no destructor runs then. After a normal return the builtin does it itself.
 * A list of its own beside tt_unwind_locks (locks: tt::UnwindLock), which has few places. When the thread ends in the call
 * only the entries made for that run (at_end): nothing may call the program or wait there. */
#pragma once
#include "titania.h"
#include <algorithm>
#include <type_traits>

/* obj is nothing on the stack and is never freed while the entry can be there (see tt_unwind_list). A jump nobody reports
 * (__builtin_longjmp) out of a callback leaves its entries: the thread's next unwind runs them, tt_undo_left, or the next
 * entry (bug: only a list that got long, so a call read what the jump had left): those of a frame below the new one, and the
 * one an earlier call made with the same object (self) of the same frame. seq: entries can go from the
 * middle, so a call knows its own by a number, not by the place. */
struct tt_undo_list {
    unsigned n, room, cap;   /* room: without a look for what jumps left */
    struct entry { uintptr_t frame; void *obj; void (*undo)(void *obj); uintptr_t self; unsigned seq; bool at_end;
#if !TT_64
        uintptr_t next;   /* fs:0 before self's registration record; 0: it has none */
#endif
    } *e;
};
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread tt_undo_list tt_undos;   /* seh_host_unwind.cpp; outermost first */
extern "C" WINAPI __attribute__((visibility("hidden"))) bool tt_undo_grow(uintptr_t frame, uintptr_t self);
extern "C" WINAPI __attribute__((visibility("hidden"))) void tt_undo_left_slow(uintptr_t sp);
/* Ends what jumps out of callbacks left on this stack, below the function that asks: for one that waits until calls into
 * the program are over (bug: it waited for its own thread's), or that refuses while one is in progress (bug: it refused
 * from then on). Not under a lock that an undo takes. */
static inline __attribute__((always_inline)) void tt_undo_left(void)
{
    if (__builtin_expect(tt_undos.n != 0, 0)) tt_undo_left_slow((uintptr_t)__builtin_dwarf_cfa());
}
#if !TT_64
extern "C" __attribute__((cdecl, visibility("hidden"))) int tt_undo_record_handler(void *, void *, void *, void *);   /* seh32.cpp */
static inline __attribute__((always_inline)) uintptr_t tt_undo_chain(void) { uintptr_t p; __asm__ volatile("movl %%fs:0, %0" : "=r"(p)); return p; }
static inline __attribute__((always_inline)) void tt_undo_chain_set(uintptr_t p) { __asm__ volatile("movl %0, %%fs:0" : : "r"(p) : "memory"); }
#endif
/* What this thread (all its fibers) keeps from going away while it calls the program; who waits for the end of such calls
 * must not wait for these. false: no memory. */
struct tt_pin_list { unsigned n, cap; void **e; };
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread tt_pin_list tt_pins;   /* seh_host_unwind.cpp */
extern "C" __attribute__((visibility("hidden"))) bool tt_pin_grow(void);
extern "C" __attribute__((visibility("hidden"))) void tt_pin_drop_older(void *what);
extern "C" __attribute__((visibility("hidden"))) unsigned tt_pin_count(const void *what);
static inline bool tt_pin_add(void *what)
{
    if (__builtin_expect(tt_pins.n == tt_pins.cap, 0) && !tt_pin_grow()) return false;
    tt_pins.e[tt_pins.n++] = what;
    return true;
}
static inline void tt_pin_drop(void *what)
{
    if (__builtin_expect(tt_pins.n && tt_pins.e[tt_pins.n - 1] == what, 1)) tt_pins.n--;
    else tt_pin_drop_older(what);
}

namespace tt {

class UnwindUndo {
#if !TT_64
    /* i386: a registration record { Next, Handler, frame } as well. A setjmp in the callback keeps fs:0, and longjmp calls RtlUnwind
     * up to there: the record tells a jump that stays inside the call from one that leaves it (bug: a jump inside a window
     * procedure ended the SendMessage around it), and Microsoft's static C runtime calls RtlUnwind only when fs:0 changed (bug: a
     * close waited for a call that was gone). Next 0: not in the chain, which must ascend: a record of the same frame, lower
     * on the stack, is there. First member: the entry's self is its address. x64 has no need: longjmp names its target. */
    uintptr_t rec_[3];
#endif
    unsigned at;
public:
    /* Declare it before the change it undoes: older entries can run here, which put back what they know. So a value
     * that is to be put back comes from a function: it reads (and keeps) the value once they ran (bug: read before, the
     * value a jump had left behind came back for good). at_end: the thread may end in the call, somebody waits for this. */
    template <class Obj> __attribute__((always_inline)) UnwindUndo(Obj get, void (*undo)(void *), bool at_end = false)
    {
        unsigned n = tt_undos.n;
        at = n ? tt_undos.e[n - 1].seq + 1 : 0;
        bool room = __builtin_expect(n < tt_undos.room && (!n || tt_undos.e[n - 1].frame > (uintptr_t)__builtin_frame_address(0)), 1) ||
                    tt_undo_grow((uintptr_t)__builtin_frame_address(0), (uintptr_t)this);
        void *obj;
        if constexpr (std::is_invocable_v<Obj &>) obj = get(); else obj = get;
#if !TT_64
        uintptr_t next = tt_undo_chain();
        rec_[1] = (uintptr_t)tt_undo_record_handler; rec_[2] = (uintptr_t)__builtin_frame_address(0);
        if (__builtin_expect(next <= (uintptr_t)this, 0)) next = 0;
        rec_[0] = next;
#endif
        if (room) {
            n = tt_undos.n;
            tt_undos.e[n] = { (uintptr_t)__builtin_frame_address(0), obj, undo, (uintptr_t)this, at, at_end
#if !TT_64
                              , next
#endif
            };
            tt_undos.n = n + 1;
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* the entry is there before the next load can fault */
#if !TT_64
        if (next) tt_undo_chain_set((uintptr_t)this);
#endif
    }
    /* the entry is over: call it before a put-back that calls the program again (else an exception there runs it twice) */
    void end()
    {
        for (unsigned i = tt_undos.n; i-- && tt_undos.e[i].seq >= at;)
            if (tt_undos.e[i].seq == at) tt_undos.e[i].undo = [](void *) {};   /* (entries made after it stay) */
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    __attribute__((always_inline)) ~UnwindUndo()
    {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
#if !TT_64
        if (rec_[0]) tt_undo_chain_set(rec_[0]);
#endif
        while (tt_undos.n && tt_undos.e[tt_undos.n - 1].seq >= at) tt_undos.n--;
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
