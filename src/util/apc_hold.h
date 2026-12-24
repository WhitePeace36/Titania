/*
 * The user APC of an operation that another thread completes. On Windows status, event and APC appear in one step of the issuing
 * thread, so whoever has seen the result finds the APC with SleepEx(0, TRUE). Here the completer links the APC first, but held:
 *
 *   tt_apc *a = tt_apc_hold(thread, thunk, args{ ... });   NULL: the thread has ended, or no memory
 *   status, event
 *   tt_apc_let_go(thread, a);
 *
 * A thread that comes to a held APC waits for tt_apc_let_go, so the routine never runs before the result is there. In between the
 * completer cannot be suspended or ended (util/completing.h: no call of the program, its memory only with tt_poke & co).
 * A completion on the issuing thread itself needs none of this: tt_queue_apc.
 */
#ifndef TT_APC_HOLD_H
#define TT_APC_HOLD_H

#include "titania.h"

struct tt_apc *tt_apc_hold_raw(tt_thread *t, void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg);   /* sync.cpp; arg: from malloc, freed if the APC never runs */
void tt_apc_let_go(tt_thread *t, struct tt_apc *a);

template <typename T> struct tt_apc *tt_apc_hold(tt_thread *t, void (WINAPI *thunk)(ULONG_PTR), const T &args)
{
    T *p = tt_apc_closed(t) ? nullptr : (T *)malloc(sizeof args);
    if (!p) return nullptr;
    *p = args;
    return tt_apc_hold_raw(t, thunk, (ULONG_PTR)p);
}

#endif
