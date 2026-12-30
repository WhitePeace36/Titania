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
        void push(Ref x)
        {
            if (n < 4 && !heap) { inline_buf[n++] = x; return; }
            if (n >= cap) {
                size_t nc = cap ? cap * 2 : 8;
                if (nc < cap || nc > SIZE_MAX / sizeof(Ref)) return;
                Ref *p = (Ref *)malloc(nc * sizeof(Ref));
                if (!p) return;
                Ref *old = heap;
                memcpy(p, old ? old : inline_buf, n * sizeof(Ref));
                {
                    NoStop s;
                    heap = p;
                    cap = nc;
                }
                free(old);
            }
            heap[n++] = x;
        }
        void erase_at(size_t i)
        {
            Ref *b = buf();
            if (i + 1 < n) memmove(b + i, b + i + 1, (n - i - 1) * sizeof(Ref));
            n--;
        }
    };
    Refs *refs_ = nullptr;   /* on the heap: tt_unwind_entry keeps no stack address */
    CallEntry on_unwind_;
    static inline Refs *retired_head_ = nullptr;
    static void drain_retired()
    {
        if (__builtin_expect(!__atomic_load_n(&retired_head_, __ATOMIC_RELAXED), 1)) return;
        Refs *list = __atomic_exchange_n(&retired_head_, (Refs *)nullptr, __ATOMIC_ACQ_REL);
        while (list) { Refs *n = list->next_retired; delete list; list = n; }
    }
    static inline tt_retire_drain_hook drain_hook_ = { drain_retired, nullptr, 0u, 0u };
    static void retire(Refs *r)
    {
        Refs *h = __atomic_load_n(&retired_head_, __ATOMIC_RELAXED);
        do { r->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_head_, &h, r, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&drain_hook_);
    }
    static void undo_all(void *p)
    {
        Refs *r = (Refs *)p;
        if (!r) return;
        if (tt_unwind_ending) {
            retire(r);
            return;
        }
        if (r->n) {
            UnwindUndo retry(r, undo_all, false, true);
            UnwindUndo end_retire(r, [](void *q) { if (q && tt_unwind_ending) retire((Refs *)q); }, true, true);
            while (r->n) {
                Ref x = r->buf()[--r->n];
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                x.undo(x.obj);
            }
            end_retire.end();
            retry.end();
        }
        delete r;
    }
    bool take(void *obj, Ref *out)
    {
        if (!refs_) return false;
        Ref *b = refs_->buf();
        for (size_t i = refs_->n; i--;)
            if (b[i].obj == obj) { *out = b[i]; refs_->erase_at(i); return true; }
        return false;
    }
    static WINAPI __attribute__((noinline, cold, no_stack_protector)) void destroy_cold_ms(CallRefs *self)
    {
        Refs *r = self->refs_;
        if (!r) return;
        while (r->n) {
            Ref x = r->buf()[--r->n];
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            x.undo(x.obj);
        }
        /* Pop unwind entry and detach Refs atomically w.r.t. SIG_SUSPEND so TerminateThread cannot double-free r. */
        {
            NoStop s;
            self->refs_ = nullptr;
            self->on_unwind_.pop();
        }
        delete r;
    }
    static WINAPI __attribute__((noinline)) void hold_ms(CallRefs *self, void *obj, void (*undo)(void *obj))
    {
        if (!self->refs_) {
            Refs *r = new (std::nothrow) Refs;
            if (!r) return;
            NoStop s;
            self->refs_ = r;
            self->on_unwind_.held(r);
        }
        self->refs_->push({ obj, undo });
        __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* it is there before the next load can fault */
    }
    static WINAPI __attribute__((noinline)) void undo_ms(CallRefs *self, void *obj)
    {
        Ref x;
        if (self->take(obj, &x)) x.undo(x.obj);
    }
    static WINAPI __attribute__((noinline)) void give_ms(CallRefs *self, void *obj)
    {
        Ref x;
        self->take(obj, &x);
    }
public:
    [[gnu::always_inline]] CallRefs() : on_unwind_(undo_all) {}
    [[gnu::always_inline, gnu::no_stack_protector]] ~CallRefs()
    {
        if (__builtin_expect(refs_ != nullptr, 0)) destroy_cold_ms(this);
    }
    CallRefs(const CallRefs &) = delete;
    CallRefs &operator=(const CallRefs &) = delete;

    [[gnu::always_inline]] void hold(void *obj, void (*undo)(void *obj)) { hold_ms(this, obj, undo); }
    template <class T> [[gnu::always_inline]] void hold(T *obj) { hold_ms(this, obj, [](void *p) { ((T *)p)->Release(); }); }   /* takes over a reference */
    template <class T> [[gnu::always_inline]] void locked(T *buf) { hold_ms(this, buf, [](void *p) { ((T *)p)->Unlock(); }); }
    template <class T> [[gnu::always_inline]] void locked2d(T *buf) { hold_ms(this, buf, [](void *p) { ((T *)p)->Unlock2D(); }); }
    [[gnu::always_inline]] void undo(void *obj) { if (refs_) undo_ms(this, obj); }   /* the latest entry of obj, now */
    [[gnu::always_inline]] void give(void *obj) { if (refs_) give_ms(this, obj); }   /* the latest entry of obj belongs to someone else now */
};

}
