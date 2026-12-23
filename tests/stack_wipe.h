/* What a protected program does before it hides (Wuthering Waves): it clears its stack from TEB.StackBase down with plain
 * stores. Here everything above wipe_around's own frame, while fn runs; then it is put back, so that the callers can go on. */
#ifndef STACK_WIPE_H
#define STACK_WIPE_H
#include <windows.h>
#ifdef _WIN64
#define TIB_PTR(o64, o32) (*(char *volatile *)((char *)NtCurrentTeb() + (o64)))
#else
#define TIB_PTR(o64, o32) (*(char *volatile *)((char *)NtCurrentTeb() + (o32)))
#endif
#define STACK_BASE    TIB_PTR(0x08, 0x04)
#define STACK_LIMIT   TIB_PTR(0x10, 0x08)
#define STACK_DEALLOC TIB_PTR(0x1478, 0xE0C)

/* the lowest byte cleared: above our return address and the arguments (or the space the caller keeps for them) */
static __attribute__((noinline)) BOOL wipe_around(void (*fn)(void))
{
    static char *lo, *hi, *saved;   /* (one thread at a time) */
    static SIZE_T i;
    lo = (char *)__builtin_frame_address(0) + 64;
    hi = STACK_BASE;
    saved = VirtualAlloc(NULL, hi - lo, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!saved) return FALSE;
    for (i = 0; i < (SIZE_T)(hi - lo); i++) saved[i] = ((volatile char *)lo)[i];
    for (i = (SIZE_T)(hi - lo); i; i--) ((volatile char *)lo)[i - 1] = 0;
    fn();
    for (i = 0; i < (SIZE_T)(hi - lo); i++) ((volatile char *)lo)[i] = saved[i];
    VirtualFree(saved, 0, MEM_RELEASE);
    return TRUE;
}
#endif
