/* tt_hooked_nt: call a program's hook on an ntdll export (tt_ntdll_hooked) from inside kernelbase's .text, where
 * Windows' kernelbase calls ntdll from: the hook sees a return address in a listed MEM_IMAGE module with .pdata.
 * x86-64: the Win32 exports that get there go through TT_NT_BRIDGE, so that .pdata unwinds on into the Win32 caller. */
#pragma once
#include "titania.h"

extern void *tt_kb_nt_call_pc;   /* src/loader.cpp: kernelbase's mapped kb_ntcall_code, once placed */

#ifdef __x86_64__
/* The innermost live record of seh_asm.S's tt_ntb_bridge (the Win32 caller's registers below its return address);
 * bit 0 set while a hook runs: the runtime calls it makes are not that caller's. tt_seh_frames_left drops dead ones. */
extern __attribute__((visibility("hidden"))) __thread void *tt_ntb_frame __attribute__((tls_model("local-exec")));
extern "C" char tt_ntb_bridge_ret[];
enum : unsigned { TT_NTB_PREV = 0xa0, TT_NTB_RET = 0xe8 };   /* the record's previous tt_ntb_frame, return address */
/* __builtin_return_address(0) of an export behind TT_NT_BRIDGE: the Win32 caller's, not the bridge's */
static inline const void *tt_ntb_caller(const void *ra)
{
    return ra == tt_ntb_bridge_ret ? *(void *const *)((char *)tt_ntb_frame + TT_NTB_RET) : ra;
}
/* Export n (tt_##n) as tt_ntb_##n (TT_XNT): straight to tt_##n while ntdll is unpatched, else through tt_ntb_bridge.
 * At most 8 arguments. */
#define TT_NT_BRIDGE(n)                                                                                         \
    extern "C" void *const tt_ntb_##n##_impl = (void *)tt_##n;                                                \
    extern "C" void tt_ntb_##n(void);                                                                          \
    __asm__(".pushsection .text\n\t.globl tt_ntb_" #n "\n\t.type tt_ntb_" #n ", @function\ntt_ntb_" #n ":\n\t" \
            ".cfi_startproc\n\tcmpb $0, tt_ntdll_patched(%rip)\n\tjne 1f\n\tjmp *tt_ntb_" #n "_impl(%rip)\n"    \
            "1:\tmovq tt_ntb_" #n "_impl(%rip), %rax\n\tjmp tt_ntb_bridge\n\t.cfi_endproc\n\t"                  \
            ".size tt_ntb_" #n ", .-tt_ntb_" #n "\n\t.popsection");
#define TT_XNT(n) { #n, (void *)tt_ntb_##n }
/* rec for kb_ntcall: a record of this stack above this frame (not one a hook's fiber switch left behind) */
static inline void *tt_ntb_live(void *rec)
{
    uintptr_t r = (uintptr_t)rec;
    return !(r & 1) && r > (uintptr_t)__builtin_frame_address(0) && r < TEB_FIELD(uintptr_t, TEB_StackBase) ? rec : nullptr;
}
#else
static inline const void *tt_ntb_caller(const void *ra) { return ra; }
#define TT_NT_BRIDGE(n)
#define TT_XNT(n) TT_X(n)
#endif

/* Every argument is an integer or pointer of at most pointer size (all Nt* parameters are), so passing each as
 * uintptr_t is ABI-identical on x86-64 and i386 stdcall. */
template <class... A> inline NTSTATUS tt_hooked_nt(void *fn, A... a)
{
    static_assert(sizeof...(A) <= 11, "an Nt* export takes at most 11 arguments");
    static_assert(((sizeof(A) <= sizeof(uintptr_t)) && ...), "Nt* args must fit uintptr_t");
    if (void *t = __atomic_load_n(&tt_kb_nt_call_pc, __ATOMIC_ACQUIRE)) {
        const uintptr_t args[11] = { (uintptr_t)a... };
#ifdef __x86_64__
        void *rec = tt_ntb_frame;
        if (rec) tt_ntb_frame = (void *)((uintptr_t)rec | 1);
        NTSTATUS st = (NTSTATUS)((uintptr_t (WINAPI *)(void *, const uintptr_t *, void *))t)(fn, args, tt_ntb_live(rec));
        tt_ntb_frame = rec;
        return st;
#else
        return (NTSTATUS)((uintptr_t (WINAPI *)(void *, const uintptr_t *))t)(fn, args);
#endif
    }
    return ((NTSTATUS (WINAPI *)(decltype((uintptr_t)a)...))fn)((uintptr_t)a...);
}
