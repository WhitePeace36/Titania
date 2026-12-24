/* apc_due.h - whether an APC ends an alertable wait of this thread: t is the calling thread. */
#pragma once
#include "titania.h"

#ifdef __x86_64__
/* seh.cpp: the thread is inside the routine of a special APC, further in than sp (0: here) or on another stack; the next one waits until it returns */
extern "C" WINAPI bool tt_special_apc_busy(uintptr_t sp);
#else
static inline bool tt_special_apc_busy(uintptr_t) { return false; }   /* (i386 has no special APCs: ERROR_NOT_SUPPORTED) */
#endif

static inline __attribute__((always_inline)) bool tt_apc_due(tt_thread *t)
{
    if (__atomic_load_n(&t->apcs, __ATOMIC_SEQ_CST)) return true;
    return TT_64 && __builtin_expect(__atomic_load_n(&t->special_apcs, __ATOMIC_SEQ_CST) != NULL, 0) && !tt_special_apc_busy(0);
}
