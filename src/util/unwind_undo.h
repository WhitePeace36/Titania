/* What a builtin changed for the time of a call into the program (a count, a thread-local mark, a pin) is put back when an
 * exception or a longjmp leaves the call: no destructor runs then. After a normal return the builtin does it itself.
 * A list of its own beside tt_unwind_locks (locks: tt::UnwindLock), which has few places. When the thread ends in the call
 * only the entries made for that run (at_end): nothing may call the program or wait there. */
#pragma once
#include "titania.h"
#include <algorithm>
#include <type_traits>
#include <stdlib.h>

/* Which entries run:
 * - at a return (~UnwindUndo, back): what lies below the call's own frame on the stack it runs on; then only its own entry goes,
 *   wherever it stands in the list (bug: every newer one ran, also those of calls in progress on another stack).
 * - at an unwind, a longjmp or the next entry: what lies below the target on that stack; entries of another stack do not end the search.
 * - at the thread's end: every entry of its list made with at_end, on whichever stack: none of them goes on.
 * A program that switches stacks by hand has one list for all of them, and the TEB's bounds tell them apart; with SwitchToFiber each
 * fiber has its own list, which stays with it; else there is one stack.
 * shortcut: what the TEB's bounds do not say stays unknown:
 * - on a stack entered without its bounds in the TEB only the return and the thread's end count;
 * - a stack that is a piece of another one's memory (an array in main) counts as part of that one: what returns, is left or is
 *   made there above the piece ends the calls in progress on it;
 * - a call that goes on on another thread by hand is given back when the first thread ends, too early, and again when it returns:
 *   what it was made for may be freed by then (use after free). A list per stack, when a program is found that does it. */

/* obj is nothing on the stack and is never freed while the entry can be there (see tt_unwind_list). A jump nobody reports
 * (__builtin_longjmp) out of a callback leaves its entries: the thread's next unwind runs them, tt_undo_left, the return of the
 * call around it (bug: that threw them away: a close waited for good), or the next
 * entry (bug: only a list that got long, so a call read what the jump had left): those of a frame below the new one, and the
 * one an earlier call made with the same object (self) of the same frame. */
struct tt_undo_list {
    struct entry { uintptr_t frame; void *obj; void (*undo)(void *obj); uintptr_t self; uint64_t seq; bool at_end, value;
#if !TT_64
        uintptr_t next;   /* what follows self's registration record in the chain; 0: it is not in the chain */
        bool quiet;       /* made without a record: RtlUnwind cannot tell whether it leaves the call and leaves the entry to the next one, the return or tt_undo_left */
#endif
    } *top, *limit, *e;   /* e: the outermost, behind a stop whose frame is above all; top: behind the innermost; from limit on tt_undo_grow has a look */
    unsigned cap;
    uint64_t seq;   /* saved tt_unwind_seq across SwitchToFiber */
    unsigned n() const { return (unsigned)(top - e); }
    void drop() { if (cap) free(e - 1); }
};
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread tt_undo_list tt_undos;   /* seh_host_unwind.cpp */
extern "C" WINAPI __attribute__((visibility("hidden"))) tt_undo_list::entry *tt_undo_grow(uintptr_t frame, uintptr_t self);   /* the place for the entry; NULL: no memory */
extern "C" WINAPI __attribute__((visibility("hidden"))) void tt_undo_back(uintptr_t self, bool pop);
extern "C" __attribute__((visibility("hidden"))) void tt_undo_take(unsigned i, bool below);   /* entry i goes and runs; below: all below its record is gone */
extern "C" WINAPI __attribute__((visibility("hidden"))) void tt_undo_left_slow(uintptr_t sp);
/* Ends what jumps out of callbacks left on this stack, below the function that asks: for one that waits until calls into
 * the program are over (bug: it waited for its own thread's), or that refuses while one is in progress (bug: it refused
 * from then on). Not under a lock that an undo takes, and must run before any same-frame UnwindUndo/KernelCallback
 * (CFA drains same-depth sibling calls too; use tt_undo_left_below() when this frame already holds an entry). */
static inline __attribute__((always_inline)) void tt_undo_left(void)
{
    if (__builtin_expect(tt_undos.top != tt_undos.e, 0)) tt_undo_left_slow((uintptr_t)__builtin_dwarf_cfa());
}
/* Same as tt_undo_left(), when the calling frame already holds a live UnwindUndo/KernelCallback (preserves e.frame == live). */
static inline __attribute__((always_inline)) void tt_undo_left_below(void)
{
    if (__builtin_expect(tt_undos.top != tt_undos.e, 0)) tt_undo_left_slow((uintptr_t)__builtin_frame_address(0));
}
#if !TT_64
namespace tt_process { extern __thread tt_thread *bound_thread; }
extern "C" __attribute__((cdecl, visibility("hidden"))) int tt_undo_record_handler(void *, void *, void *, void *);   /* seh32.cpp */
/* e came off the list and its call is over: whatever still names its record names what follows it. below: so is all below the record */
extern "C" __attribute__((visibility("hidden"))) void tt_undo_unlink(const tt_undo_list::entry *e, bool below);
static inline __attribute__((always_inline)) uintptr_t tt_undo_chain(void) { uintptr_t p; __asm__ volatile("movl %%fs:0, %0" : "=r"(p)); return p; }
static inline __attribute__((always_inline)) void tt_undo_chain_set(uintptr_t p) { __asm__ volatile("movl %0, %%fs:0" : : "r"(p) : "memory"); }
#endif
/* the lowest address of the stack that the TEB describes. A program that switches stacks by hand may set StackBase and StackLimit
 * only (bug: up to DeallocationStack, the other stack counted as part of this one); a thread's own StackLimit goes down with its use,
 * and x64: above the stack pointer when the program sets a guard page there (bug: the live frames below it had no handlers) */
static inline __attribute__((always_inline)) uintptr_t tt_stack_low(const uint8_t *teb)
{
    uintptr_t lo = *(const uintptr_t *)(teb + TEB_StackLimit), alloc = *(const uintptr_t *)(teb + TEB_DeallocationStack);
    uintptr_t here = (uintptr_t)__builtin_dwarf_cfa();
    return alloc && alloc < lo && (lo - alloc <= 0x10000 || (here < lo && here >= alloc)) ? alloc : lo;
}
/* a fiber switch: not stopped halfway, tt_undo_thread_ended may read the list of a thread that was ended there */
static inline void tt_undo_swap(tt_undo_list &other)
{
    tt_nosuspend_enter();
    tt_undos.seq = tt_unwind_seq;
    std::swap(tt_undos, other);
    if (tt_undos.seq > tt_unwind_seq) tt_unwind_seq = tt_undos.seq;
    tt_nosuspend_leave();
}
/* What this fiber (swapped on SwitchToFiber) keeps from going away while it calls the program; who waits for the end of
 * such calls must not wait for these. false: no memory. */
struct tt_pin_list { unsigned n, cap; void **e; };
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread tt_pin_list tt_pins;   /* seh_host_unwind.cpp */
static inline void tt_pin_swap(tt_pin_list &other)
{
    tt_nosuspend_enter();
    std::swap(tt_pins, other);
    tt_nosuspend_leave();
}
__attribute__((visibility("hidden"))) void tt_undo_run_at_end(tt_undo_list &l, tt_pin_list &pins, tt_unwind_list &locks);
extern "C" __attribute__((visibility("hidden"))) bool tt_pin_grow(void);
extern "C" __attribute__((visibility("hidden"))) void tt_pin_drop_older(void *what);
extern "C" __attribute__((visibility("hidden"))) unsigned tt_pin_count(const void *what);
static inline bool tt_pin_add(void *what)
{
    if (__builtin_expect(tt_pins.n == tt_pins.cap, 0) && !tt_pin_grow()) return false;
    unsigned n = tt_pins.n;
    tt_pins.e[n] = what;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_pins.n = n + 1;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    return true;
}
static inline void tt_pin_drop(void *what)
{
    if (__builtin_expect(tt_pins.n && tt_pins.e[tt_pins.n - 1] == what, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_pins.n--;
    } else tt_pin_drop_older(what);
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
    static void nothing(void *) {}
public:
    /* Declare it before the change it undoes: older entries can run here, which put back what they know. So a value
     * that is to be put back comes from a function: it reads (and keeps) the value once they ran (bug: read before, the
     * value a jump had left behind came back for good). at_end: the thread may end in the call, somebody waits for this: such an
     * undo runs on the thread that ended this one, too, and must not look at its TEB, stack or thread-locals (tt_pins: see
     * tt_undo_thread_ended). record: false where Windows shows the program its own fs:0 after a jump out of the callback. */
    template <class Obj> __attribute__((always_inline)) UnwindUndo(Obj get, void (*undo)(void *), bool at_end = false, [[maybe_unused]] bool record = true)
    {
        tt_undo_list::entry *t = tt_undos.top;
        if (__builtin_expect(t >= tt_undos.limit || t[-1].frame <= (uintptr_t)__builtin_frame_address(0), 0)) t = tt_undo_grow((uintptr_t)__builtin_frame_address(0), (uintptr_t)this);
        void *obj;
        if constexpr (std::is_invocable_v<Obj &>) obj = get(); else obj = get;
#if !TT_64
        uintptr_t next = (record && __builtin_expect(tt_process::bound_thread != nullptr, 1)) ? tt_undo_chain() : 0;
        rec_[1] = (uintptr_t)tt_undo_record_handler; rec_[2] = (uintptr_t)__builtin_frame_address(0);
        if (__builtin_expect(next <= (uintptr_t)this, 0)) next = 0;
        rec_[0] = next;
#endif
        if (__builtin_expect(t != nullptr, 1)) {
            *t = { (uintptr_t)__builtin_frame_address(0), obj, undo, (uintptr_t)this, ++tt_unwind_seq, at_end, std::is_invocable_v<Obj &>
#if !TT_64
                   , next, !record
#endif
            };
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_undos.top = t + 1;
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* the entry is there before the next load can fault */
#if !TT_64
        if (next) tt_undo_chain_set((uintptr_t)this);
#endif
    }
    /* For what another thread waits for: make the entry with nullptr, then count and call this under one lock, and give back and end()
     * under it too. A thread that is ended stops outside of the lock: it has both or neither (bug: a count given back while the entry
     * was still listed, or taken before it was, went back twice or never). */
    __attribute__((always_inline)) void held(void *obj)
    {
        for (auto *t = tt_undos.top; t-- != tt_undos.e;)
            if (t->self == (uintptr_t)this) { t->obj = obj; break; }
    }
    /* the entry is over: call it before a put-back that calls the program again (else an exception there runs it twice) */
    __attribute__((always_inline)) void end()
    {
        for (auto *t = tt_undos.top; t-- != tt_undos.e;)
            if (t->self == (uintptr_t)this) { t->undo = nothing; break; }   /* (entries made after it stay) */
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    /* The program returned: what jumps inside the callback left is put back now, not after the builtin's own put-back. Only
     * where the order matters: the destructor does it too, and then puts a value (made with a function) back once more. */
    __attribute__((always_inline)) void back() { if (__builtin_expect(tt_undos.top[-1].self != (uintptr_t)this, 0)) tt_undo_back((uintptr_t)this, false); }
    __attribute__((always_inline)) ~UnwindUndo()
    {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
#if !TT_64
        if (rec_[0]) tt_undo_chain_set(rec_[0]);
#endif
        if (tt_undo_list::entry *t = tt_undos.top - 1; __builtin_expect(t->self == (uintptr_t)this, 1)) tt_undos.top = t;
        else tt_undo_back((uintptr_t)this, true);
    }
    UnwindUndo(const UnwindUndo &) = delete;
    UnwindUndo &operator=(const UnwindUndo &) = delete;
};

}
/* an unwind or longjmp is at the frame sp: the innermost entry first, whichever list it is in; left(frame, sp): the frame is gone */
template <class Locks, class Left> static inline void tt_unwind_entries_drop(Locks &locks, uintptr_t sp, Left left)
{
    for (;;) {
        uintptr_t lock_frame = locks.n ? locks.e[locks.n - 1].frame & ~(uintptr_t)3 : 0;   /* (marks of tt::CallEntry and tt::CallOut) */
        bool lock = locks.n && left(lock_frame, sp);
        unsigned i = tt_undos.n();
#if TT_64
        while (i && !left(tt_undos.e[i - 1].frame, sp)) i--;
#else
        while (i && (tt_undos.e[i - 1].quiet || !left(tt_undos.e[i - 1].frame, sp))) i--;
#endif
        if (i && !(lock && (lock_frame < tt_undos.e[i - 1].frame ||
            (lock_frame == tt_undos.e[i - 1].frame && (locks.e[locks.n - 1].seq & ~TT_UNWIND_REGION) > tt_undos.e[i - 1].seq))))
            tt_undo_take(i - 1, false);
        else if (lock) {
            auto e = locks.e[--locks.n];
            e.drop(e.obj);
        } else return;
    }
}
