/* What a call into the program's objects has to undo: references, buffer locks. */
#pragma once
#include "titania.h"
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
        ~Refs() { free(heap); }
        Ref *buf() { return heap ? heap : inline_buf; }
        void push(Ref x)
        {
            if (n < 4 && !heap) { inline_buf[n++] = x; return; }
            if (n >= cap) {
                size_t nc = cap ? cap * 2 : 8;
                if (nc < cap || nc > SIZE_MAX / sizeof(Ref)) return;
                NoStop s;
                Ref *p = (Ref *)realloc(heap, nc * sizeof(Ref));
                if (!p) return;
                if (!heap) memcpy(p, inline_buf, n * sizeof(Ref));
                heap = p;
                cap = nc;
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
    static void undo_all(void *p)
    {
        Refs *r = (Refs *)p;
        if (!r) return;
        if (!tt_unwind_ending && r->n) {
            UnwindUndo retry(r, undo_all, false, true);
            while (r->n) {
                Ref x = r->buf()[--r->n];
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                x.undo(x.obj);
            }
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
public:
    [[gnu::always_inline]] CallRefs() : on_unwind_(undo_all) {}
    ~CallRefs()
    {
        if (!refs_) return;
        while (refs_->n) {
            Ref x = refs_->buf()[--refs_->n];
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            x.undo(x.obj);
        }
        /* Pop unwind entry and free Refs atomically w.r.t. SIG_SUSPEND so TerminateThread cannot double-free r. */
        NoStop s;
        Refs *r = refs_;
        refs_ = nullptr;
        on_unwind_.pop();
        delete r;
    }
    CallRefs(const CallRefs &) = delete;
    CallRefs &operator=(const CallRefs &) = delete;

    void hold(void *obj, void (*undo)(void *obj))
    {
        if (!refs_) {
            NoStop s;
            refs_ = new (std::nothrow) Refs;
            if (!refs_) return;
            on_unwind_.held(refs_);
        }
        refs_->push({ obj, undo });
        __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* it is there before the next load can fault */
    }
    template <class T> void hold(T *obj) { hold(obj, [](void *p) { ((T *)p)->Release(); }); }   /* takes over a reference */
    template <class T> void locked(T *buf) { hold(buf, [](void *p) { ((T *)p)->Unlock(); }); }
    template <class T> void locked2d(T *buf) { hold(buf, [](void *p) { ((T *)p)->Unlock2D(); }); }
    void undo(void *obj) { Ref x; if (take(obj, &x)) x.undo(x.obj); }   /* the latest entry of obj, now */
    void give(void *obj) { Ref x; take(obj, &x); }                      /* the latest entry of obj belongs to someone else now */
};

}
