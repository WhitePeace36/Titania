#pragma once
/* TT_COLD_CALL of titania.h, where the reasons are, for the longer way of a hot export that is not cold (cold: compiled for size):
 *   static TT_FAR_FN uintptr_t fn(uintptr_t, uintptr_t);   ...   return TT_COLD_CALL(fn, a, b);
 * TT_FAR_PICK(cond, fn1, fn2, a, b) calls one of two. x64: GCC makes the stack frame for the call only, not for the fast path, when
 * the fast path needs no callee-saved register (rbx, rsi, rdi, rbp, r12 to r15) and there is one call in all: with two, or none,
 * all of a WINAPI function gets a frame. So there it is one call by pointer. */
#include "titania.h"
#ifdef __x86_64__
#define TT_FAR_FN __attribute__((ms_abi, noinline))
#define TT_FAR_PICK(cond, fn1, fn2, a, b) (((cond) ? (fn1) : (fn2))((uintptr_t)(a), (uintptr_t)(b)))
#else
#define TT_FAR_FN __attribute__((regparm(2), noinline, used))
#define TT_FAR_PICK(cond, fn1, fn2, a, b) ((cond) ? TT_COLD_CALL(fn1, a, b) : TT_COLD_CALL(fn2, a, b))
#endif
