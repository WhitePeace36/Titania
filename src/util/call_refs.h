/* What a call into the program's objects has to undo: references, buffer locks. */
#pragma once
#include "titania.h"
#include "retire_drain.h"
#include "unwind_lock.h"
#include "unwind_undo.h"
#include <new>
#include <stdlib.h>
#include <string.h>
#include <vector>

namespace tt {

/* Undone last first when the scope ends, and also when an exception the program raised (in its own method, or for its
 * memory) unwinds the call: then no destructor runs, and a reference held in a local would leak. Declare it before the
 * lock of the call, so that the lock is free when the program's Release runs. A thread that ends in the call leaves it all:
 * it runs no code of the program any more. */
class CallRefs {
    struct Ref { void *obj; void (*undo)(void *obj); };
    struct Refs {
        Ref inline_buf[4];
        Ref *heap = nullptr;
        size_t n = 0, cap = 0;
        Refs *next_retired = nullptr;
        ~Refs() { free(heap); }
        Ref *buf() { return heap ? heap : inline_buf; }
        void erase_at(size_t i)
        {
            Ref *b = buf();
            if (i + 1 < n) memmove(b + i, b + i + 1, (n - i - 1) * sizeof(Ref));
            n--;
        }
    };
    Refs *refs_ = nullptr;   /* on the heap: tt_unwind_entry keeps no stack address */
    CallEntry on_unwind_;
    static tt_retire_drain_hook drain_hook_;
    static void drain_retired();
    static void tls_dtor(void *);
    static void retire(Refs *r);
    static void recycle(Refs *r);
    static void undo_all(void *p);
    bool take(void *obj, Ref *out);
    static WINAPI __attribute__((noinline, cold)) Refs *alloc_slow_ms(CallRefs *self);
    static WINAPI __attribute__((noinline, cold)) void push_slow_ms(Refs *r, void *obj, void (*undo)(void *obj));
    static WINAPI __attribute__((noinline, no_stack_protector)) void destroy_ms(CallRefs *self);
    static WINAPI __attribute__((noinline, no_stack_protector)) void hold_ms(CallRefs *self, void *obj, void (*undo)(void *obj));
    static WINAPI __attribute__((noinline)) void undo_ms(CallRefs *self, void *obj);
    static WINAPI __attribute__((noinline)) void give_ms(CallRefs *self, void *obj);
public:
    [[gnu::always_inline]] CallRefs() : on_unwind_(undo_all) {}
    [[gnu::always_inline, gnu::no_stack_protector]] ~CallRefs()
    {
        if (__builtin_expect(refs_ != nullptr, 0)) destroy_ms(this);
    }
    CallRefs(const CallRefs &) = delete;
    CallRefs &operator=(const CallRefs &) = delete;

    [[gnu::always_inline]] void hold(void *obj, void (*undo)(void *obj)) { hold_ms(this, obj, undo); }
    template <class T> [[gnu::always_inline]] void hold(T *obj) { hold_ms(this, obj, [](void *p) { ((T *)p)->Release(); }); }   /* takes over a reference */
    template <class T> [[gnu::always_inline]] void locked(T *buf) { hold_ms(this, buf, [](void *p) { ((T *)p)->Unlock(); }); }
    template <class T> [[gnu::always_inline]] void locked2d(T *buf) { hold_ms(this, buf, [](void *p) { ((T *)p)->Unlock2D(); }); }
    [[gnu::always_inline]] void undo(void *obj) { if (refs_) undo_ms(this, obj); }   /* the latest entry of obj, now */
    [[gnu::always_inline]] void give(void *obj) { if (refs_) give_ms(this, obj); }   /* the latest entry of obj belongs to someone else now */
    static void init_tls_key();
};

}
