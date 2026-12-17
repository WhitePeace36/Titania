/* tt_hooked_nt: call a program's hook on an ntdll export (tt_ntdll_hooked) from inside kernelbase's .text, where
 * Windows' kernelbase calls ntdll from: the hook sees a return address in a listed MEM_IMAGE module with .pdata. */
#pragma once
#include "titania.h"

extern void *tt_kb_nt_call_pc;   /* src/loader.cpp: kernelbase's kb_ntcall_code once mapped, else NULL */

/* Every argument is an integer or pointer of at most pointer size (all Nt* parameters are), so passing each as
 * uintptr_t is ABI-identical on x86-64 and i386 stdcall. */
template <class... A> inline NTSTATUS tt_hooked_nt(void *fn, A... a)
{
    static_assert(sizeof...(A) <= 11, "an Nt* export takes at most 11 arguments");
    static_assert(((sizeof(A) <= sizeof(uintptr_t)) && ...), "Nt* args must fit uintptr_t");
    if (void *t = __atomic_load_n(&tt_kb_nt_call_pc, __ATOMIC_ACQUIRE)) {
        const uintptr_t args[11] = { (uintptr_t)a... };
        return (NTSTATUS)((uintptr_t (WINAPI *)(void *, const uintptr_t *))t)(fn, args);
    }
    return ((NTSTATUS (WINAPI *)(decltype((uintptr_t)a)...))fn)((uintptr_t)a...);
}
