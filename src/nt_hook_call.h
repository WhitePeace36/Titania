/* tt_hooked_nt: call a program's hook on an ntdll export (tt_ntdll_hooked) from inside kernelbase's .text, where
 * Windows' kernelbase calls ntdll from: the hook sees a return address in a listed MEM_IMAGE module with .pdata.
 * x86-64: the Win32 exports that get there go through TT_NT_BRIDGE, so that .pdata unwinds on into the Win32 caller. */
#pragma once
#include "titania.h"

extern void *tt_kb_nt_call_pc;    /* src/loader.cpp: kernelbase's mapped kb_ntcall_code, once placed */
extern void *tt_ntdll_call5_pc;   /* src/loader.cpp: ntdll's mapped NT_BODY_CALL5_OFF trampoline, once placed */
/* Invoke a 5-arg ntdll export from inside ntdll.dll's .text (LdrFindEntryForAddress(ra) -> ntdll.dll). */
NTSTATUS tt_ntdll_call5(void *fn, uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4);
bool tt_ntdll_hooked_qip_slow(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret, NTSTATUS *out_st);
static inline bool tt_ntdll_hooked_qip(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret, NTSTATUS *out_st)
{
    if (__builtin_expect(!__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED), 1)) return false;
    return tt_ntdll_hooked_qip_slow(h, cls, buf, len, ret, out_st);
}

#ifdef __x86_64__
/* Host-side record pushed on the per-thread host bridge stack by seh_asm.S's tt_ntb_bridge so the guest
 * stack carries ZERO host or internal pointers (only the Win32 caller's saved non-volatile registers
 * and zeroed guest-stack scratch [guest_rec - TT_NTB_SCRATCH_SZ .. guest_rec)). */
struct tt_ntb_host_frame {
    void *prev_ntb_frame;            /* +0x00: previous tt_ntb_frame */
    uintptr_t prev_stack_cur;        /* +0x08: previous tt_ntb_stack_cur watermark */
    tt_ntb_host_frame *prev_host;    /* +0x10: enclosing tt_ntb_host_frame on host bridge stack */
    void *guest_rec;                 /* +0x18: this bridge call's guest rec (matching tt_ntb_frame & ~1) */
    uint32_t scratch_off;            /* +0x20: bump offset in [guest_rec - TT_NTB_SCRATCH_SZ .. guest_rec) */
    uint32_t pad0;                   /* +0x24 */
    uintptr_t kb_host_rsp;           /* +0x28: host bridge rsp saved by kb_ntcall while running on guest stack */
};
static_assert(sizeof(tt_ntb_host_frame) == 0x30 && offsetof(tt_ntb_host_frame, guest_rec) == 0x18 &&
              offsetof(tt_ntb_host_frame, kb_host_rsp) == 0x28, "tt_ntb_host_frame matches seh_asm.S offsets");
/* The innermost live guest record of seh_asm.S's tt_ntb_bridge (the Win32 caller's registers below its return address);
 * bit 0 set while a hook runs: the runtime calls it makes are not that caller's. tt_seh_frames_left drops dead ones. */
extern __attribute__((visibility("hidden"))) __thread void *tt_ntb_frame __attribute__((tls_model("local-exec")));
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_ntb_stack_lo __attribute__((tls_model("local-exec")));
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_ntb_stack_top __attribute__((tls_model("local-exec")));
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_ntb_stack_cur __attribute__((tls_model("local-exec")));
extern __attribute__((visibility("hidden"))) __thread tt_ntb_host_frame *tt_ntb_host_rec __attribute__((tls_model("local-exec")));
extern __attribute__((visibility("hidden"))) __thread int tt_ntb_fiber_parked __attribute__((tls_model("local-exec")));
extern "C" char tt_ntb_bridge_ret[];
extern "C" void tt_kb_ntcall_ret(void);
enum : unsigned {
    TT_NTB_RET = 0xe8,             /* saved Win32 caller return address in guest rec */
    TT_NTB_SCRATCH_SZ = 0x180,     /* zeroed guest-stack scratch right below guest rec */
    TT_NTB_GUEST_FRAME_SZ = 0x1e0, /* scratch (0x180) + kb_ntcall shadow/args (0x60) */
};
static inline bool tt_ntb_on_stack(uintptr_t sp)
{
    uintptr_t lo = tt_ntb_stack_lo, top = tt_ntb_stack_top;
    return lo && top > lo && sp >= lo && sp <= top;
}
static inline bool tt_ntb_stack_bounds(uintptr_t *lo, uintptr_t *top)
{
    uintptr_t l = tt_ntb_stack_lo, t = tt_ntb_stack_top;
    if (!l || t <= l) return false;
    if (lo) *lo = l;
    if (top) *top = t;
    return true;
}
/* __builtin_return_address(0) of an export behind TT_NT_BRIDGE: the Win32 caller's, not the bridge's */
static inline const void *tt_ntb_caller(const void *ra)
{
    return ra == tt_ntb_bridge_ret ? *(void *const *)((char *)tt_ntb_frame + TT_NTB_RET) : ra;
}
/* Export n (tt_##n) as tt_ntb_##n (TT_XNT): straight to tt_##n while ntdll is unpatched, else through tt_ntb_bridge.
 * At most 8 arguments. */
#define TT_NT_BRIDGE(n)                                                                                         \
    extern "C" __attribute__((used)) void *const tt_ntb_##n##_impl = (void *)tt_##n;                            \
    extern "C" void tt_ntb_##n(void);                                                                          \
    __asm__(".pushsection .text\n\t.globl tt_ntb_" #n "\n\t.type tt_ntb_" #n ", @function\ntt_ntb_" #n ":\n\t" \
            ".cfi_startproc\n\tcmpb $0, tt_ntdll_patched(%rip)\n\tjne 1f\n\tjmp *tt_ntb_" #n "_impl(%rip)\n"    \
            "1:\tmovq tt_ntb_" #n "_impl(%rip), %rax\n\tjmp tt_ntb_bridge\n\t.cfi_endproc\n\t"                  \
            ".size tt_ntb_" #n ", .-tt_ntb_" #n "\n\t.popsection");
#define TT_XNT(n) { #n, (void *)tt_ntb_##n }
/* rec for kb_ntcall: a live guest-stack record of this fiber/thread (not one a hook's fiber switch left behind) */
static inline void *tt_ntb_live(void *rec)
{
    uintptr_t r = (uintptr_t)rec;
    if (!r || (r & 1)) return nullptr;
    uintptr_t lo = TEB_FIELD(uintptr_t, TEB_DeallocationStack), hi = TEB_FIELD(uintptr_t, TEB_StackBase);
    if (lo && hi && (r < lo || r >= hi)) return nullptr;
    uintptr_t here = (uintptr_t)__builtin_frame_address(0);
    if (tt_ntb_on_stack(here)) return rec;
    return r > here ? rec : nullptr;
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
        void *live = tt_ntb_live(rec);
        tt_ntb_host_frame *hf = tt_ntb_host_rec;
        if (live && (!hf || hf->guest_rec != live)) live = nullptr;
        uintptr_t *save_rsp = live ? &hf->kb_host_rsp : nullptr;
        uintptr_t prev_cur = tt_ntb_stack_cur, lowered = 0;
        if (rec) tt_ntb_frame = (void *)((uintptr_t)rec | 1);
        if (live) {
            uintptr_t cur_sp;
            __asm__("movq %%rsp, %0" : "=r"(cur_sp));
            if (tt_ntb_on_stack(cur_sp)) {
                uintptr_t nxt = (cur_sp - 0x200u) & ~(uintptr_t)15u;
                if (nxt >= tt_ntb_stack_lo && nxt < prev_cur) {
                    tt_ntb_stack_cur = nxt;
                    lowered = nxt;
                }
            }
        }
        NTSTATUS st = (NTSTATUS)((uintptr_t (WINAPI *)(void *, const uintptr_t *, void *, uintptr_t *))t)(fn, args, live, save_rsp);
        if (lowered && !tt_ntb_fiber_parked && tt_ntb_stack_cur == lowered) tt_ntb_stack_cur = prev_cur;
        tt_ntb_frame = rec;
        return st;
#else
        return (NTSTATUS)((uintptr_t (WINAPI *)(void *, const uintptr_t *))t)(fn, args);
#endif
    }
    return ((NTSTATUS (WINAPI *)(decltype((uintptr_t)a)...))fn)((uintptr_t)a...);
}
