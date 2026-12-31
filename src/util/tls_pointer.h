/* tls_pointer.h: the program's store at fs:[0] (i386: gs:[0]) found before the host's code uses what it left there.
 *
 * That word is libc's pointer to the thread's data (util/sig_entry.h). Code that takes the address of a thread-local variable or of errno
 * starts from it, and a function that does so more than once, or keeps the address on its stack, is not helped by the fault handler: it puts
 * right the one address that faulted. By their value the others cannot be told from the program's own numbers (bug: a null pointer raised
 * nothing, registers of the program changed). So in front of such a function: tt_tls_pointer_check().
 * It belongs in a caller of it: the compiler takes the word for a constant. What a function further out has already made from the wrong one
 * stays wrong, so only where the function always uses its thread data: there the first fault would have put the pointer right as well.
 * errno needs none, __errno_location has it (process.cpp). Two loads and a compare. */
#pragma once

#ifdef __x86_64__
__attribute__((ms_abi))
#else
__attribute__((stdcall))
#endif
void tt_tls_pointer_back(void);   /* debugapi.cpp */
/* the pointer, from libc's other copy of it. false: the two are not the same */
[[gnu::always_inline]] static inline bool tt_tls_pointer_same(void **p)
{
    bool same;
#ifdef __x86_64__
    __asm__ volatile("movq %%fs:16, %1\n\tcmpq %%fs:0, %1" : "=@cce"(same), "=&r"(*p) : : "memory");
#else
    __asm__ volatile("movl %%gs:8, %1\n\tcmpl %%gs:0, %1" : "=@cce"(same), "=&r"(*p) : : "memory");
#endif
    return same;
}
[[gnu::always_inline]] static inline void tt_tls_pointer_check(void)
{
    void *p;
    if (__builtin_expect(!tt_tls_pointer_same(&p), 0)) tt_tls_pointer_back();
}
/* ... and the pointer after that, as libc takes it */
[[gnu::always_inline]] static inline void *tt_tls_pointer(void)
{
    void *p;
#ifdef __x86_64__
    __asm__ volatile("movq %%fs:0, %0" : "=r"(p));
#else
    __asm__ volatile("movl %%gs:0, %0" : "=r"(p));
#endif
    return p;
}
