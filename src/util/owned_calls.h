/*
 * Calls posted to a window thread (tt_post_thread_call) that own something: a pipe, an answer someone waits for. A thread that
 * ends drops its queue without running it; at its end the poster takes back what is still there and answers for it.
 */
#pragma once
#include "titania.h"

bool tt_post_thread_call(tt_thread *t, void (*fn)(void *), void *arg);   /* user32_events.cpp */

namespace tt {

struct OwnedCall { OwnedCall *next = nullptr; tt_thread *thread = nullptr; };   /* the first base of the call's data */

/* One lock of the caller around every function. fn begins with take(p). The end of a thread (its windows are gone) takes its
 * calls with take_from until there is none; nothing may be posted to it any more after that. */
class OwnedCalls {
    OwnedCall *head_ = nullptr;
    OwnedCall *unlink(OwnedCall **pp)
    {
        OwnedCall *c = *pp;
        __atomic_store_n(pp, c->next, __ATOMIC_RELEASE);
        return c;
    }
public:
    bool empty() const { return !__atomic_load_n(&head_, __ATOMIC_ACQUIRE); }   /* also without the lock */
    bool post(tt_thread *t, void (*fn)(void *), OwnedCall *c)   /* false: the call is the caller's again */
    {
        c->thread = t; c->next = head_;
        __atomic_store_n(&head_, c, __ATOMIC_RELEASE);
        if (tt_post_thread_call(t, fn, c)) return true;
        unlink(&head_);
        return false;
    }
    OwnedCall *take(void *p) { for (OwnedCall **pp = &head_; *pp; pp = &(*pp)->next) if (*pp == p) return unlink(pp); return nullptr; }
    OwnedCall *take_from(tt_thread *t) { for (OwnedCall **pp = &head_; *pp; pp = &(*pp)->next) if ((*pp)->thread == t) return unlink(pp); return nullptr; }
};

}
