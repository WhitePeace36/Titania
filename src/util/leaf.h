#pragma once
/* TT_LEAF(): first statement of a WINAPI function that calls nothing. GCC realigns the stack at entry of an ms_abi leaf
 * (-mincoming-stack-boundary=3: push rbp, and rsp, leave), even one that never touches the stack. A call that is never
 * reached makes it no leaf: the frame moves to that cold block, the function itself has none. Costs no instruction. */
#ifdef __x86_64__
__attribute__((ms_abi, noinline, cold, unused)) static void tt_leaf_never(void) { __asm__ volatile(""); }
#define TT_LEAF() do { __label__ tt_never_; __asm__ goto("" : : : : tt_never_); \
        if (0) { tt_never_: __attribute__((cold)); tt_leaf_never(); __builtin_unreachable(); } } while (0)
#else
#define TT_LEAF() ((void)0)
#endif
