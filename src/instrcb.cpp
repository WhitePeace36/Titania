/*
 * ProcessInstrumentationCallback (NtSetInformationProcess class 40), x86-64.
 *
 * Windows 10 sends a thread that returns from the kernel to user mode to the process's instrumentation callback
 * instead, with r10 = where it would have gone on (the callback ends with "jmp r10"), rax = the system call's
 * NTSTATUS, rcx = the callback's address and r11 = the flags (sysret's registers). The kernel neither reads nor
 * writes the TEB's InstrumentationCallbackSp/PreviousPc/PreviousSp/Disabled (0x2d0-0x2ec): they are the callback's
 * own (it sets Disabled while it makes system calls of its own and keeps PreviousPc/Sp there), so Titania leaves
 * them alone too and never filters what the callback sees. Titania's transitions to user mode:
 *  - a system call stub of ntdll (the Nt/Zw exports): while a callback is set, the table page behind the stubs
 *    (syscall.cpp) sends every system call to tt_instr_nt_entry, which calls the builtin and goes on in the callback
 *    with r10 = the stub's "ret" after its "syscall" (stub + 0x14), as Windows' kernel returns there. Without a
 *    callback the table is the plain one: no cost at all. NtContinue keeps its entry (Windows does not call the
 *    callback for it); the stubs of exports that are no system calls on Windows (NtQuerySystemTime) too;
 *  - a "syscall" or "int 0x2e" in the program's own code (syscall.cpp tt_sud_nt_entry): r10 = the address after it;
 *  - an exception the hardware raised: the thread goes to ntdll!KiUserExceptionDispatcher with the CONTEXT at rsp
 *    and the EXCEPTION_RECORD at rsp + 0x4f0, Windows' layout (seh.cpp), through the callback (r10 = the dispatcher);
 *  - a user APC: ntdll!KiUserApcDispatcher with the CONTEXT at rsp (P1Home-P3Home the arguments, P4Home the routine),
 *    which calls it and NtContinue; a new thread: ntdll!LdrInitializeThunk with rcx = the CONTEXT and rsp = rcx - 8
 *    (8 mod 16 as after a call, Windows' entry: its prologue and a callback's locals rely on it; the CONTEXT's Rcx, Rdx,
 *    Rip and Rsp the initial context's, RtlUserThreadStart and the start routine and argument or what a SetThreadContext
 *    before the first resume set; a hook's change of them takes effect), before DLL_THREAD_ATTACH. Both always, callback or
 *    not: a program's hook on either export fires as on Windows (cost: one RtlCaptureContext and NtContinue, ~10 ns
 *    per APC). The APC's CONTEXT shows Rip inside the runtime (the wait that ran it), not ntdll's stub as Windows'.
 * Not here: KiUserCallbackDispatcher (window procedures: Titania's user32 makes no win32k system calls), the
 * Win32 functions (kernel32's calls of ntdll functions are direct calls inside the runtime, no system calls), a copy
 * of a stub outside ntdll (its jump through the table cannot tell where it came from: r10 is ntdll's own stub),
 * NtRaiseException/RtlRaiseException (Windows re-enters user mode through KiUserExceptionDispatcher and so the
 * callback; here the dispatch stays in user mode), the main thread's start (no LdrInitializeThunk for it).
 * 32-bit processes (recorded, q1440.cb32.*): every return into a system call stub goes to the callback with ecx = the
 * address in the stub, eax = the NTSTATUS, edx = 0 and the stub's stack (syscall.cpp tt_wow64_transition; no cost
 * without a callback). Exceptions, APCs and thread starts are not recorded there and do not go through it.
 */
#include "titania.h"
#include <pthread.h>

extern "C" {
/* the process's callback (NULL: none); ntdll's and win32u's system call stubs; read by the assembly below, syscall.cpp, seh.cpp */
__attribute__((visibility("hidden"))) void *tt_instr_callback;
__attribute__((visibility("hidden"))) uint8_t *tt_instr_stub_base;
__attribute__((visibility("hidden"))) uint8_t *tt_instr_w32_stub_base;
}
#ifdef __x86_64__
extern "C" WINAPI NTSTATUS tt_NtContinue(CONTEXT *ctx, BOOLEAN alert);   /* seh.cpp */
/* what the dispatchers below call for NtContinue: ntdll's NtContinue stub once it exists (loader.cpp; an inline hook on
 * the NtContinue/ZwContinue export sees the call, as Windows' dispatchers call ZwContinue), before that the builtin */
extern "C" {
extern char tt_KiUserApcDispatcher[], tt_LdrInitializeThunk[];
__attribute__((visibility("hidden"))) void *tt_instr_continue = (void *)tt_NtContinue;
__attribute__((visibility("hidden"))) void *tt_instr_kuad = (void *)tt_KiUserApcDispatcher;
__attribute__((visibility("hidden"))) void *tt_instr_ldr = (void *)tt_LdrInitializeThunk;
}
#endif

#ifdef __x86_64__
extern "C" {
extern char tt_instr_nt_entry[], tt_KiUserApcDispatcher[], tt_LdrInitializeThunk[];
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_last_caller __attribute__((tls_model("local-exec")));
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_last_guest_rsp __attribute__((tls_model("local-exec")));
WINAPI void tt_instr_kiuser_call(void *entry, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR *regs);
}
/* active LdrInitializeThunk state on this thread: tt_instr_kiuser_call captures an untouched host resume CONTEXT
 * alongside a clean guest CONTEXT passed to LdrInitializeThunk, so hooks on LdrInitializeThunk or NtContinue can
 * inspect real Rip/Rsp, edit/copy CONTEXT, or zero Rbp/callee-saved regs/set TF without corrupting the host frame */
struct ldr_init_state {
    CONTEXT *guest_ctx;
    ULONG_PTR *regs;
    uintptr_t frame_sp;
    void (*on_enter)(void *);
    void *on_enter_arg;
};
__thread CONTEXT *tt_ldr_init_host;
static __thread ldr_init_state ldr_init;
void tt_instr_ldr_clear(void)
{
    tt_ldr_init_host = nullptr;
    ldr_init = {};
}
static __thread ULONG tl_apc_flags;
extern "C" __attribute__((visibility("hidden"))) void tt_instr_apc_setup(uint8_t *base, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    /* Win11 10.0.26100 KiUserApcDispatcher stack layout (0x530 bytes before MACHINE_FRAME):
     *   0x000 CONTEXT (0x4D0)
     *   0x4D0 CONTEXT_EX (0x20)
     *   0x4F0 KCONTINUE_ARGUMENT (0x18) + 0x08 pad
     *   0x510 APC_CALLBACK_DATA (0x20)
     *   0x530 MACHINE_FRAME (0x28) */
    struct CONTEXT_CHUNK_ { LONG Offset; ULONG Length; };
    struct CONTEXT_EX_ { CONTEXT_CHUNK_ All, Legacy, XState; ULONG64 Align; };
    struct KCONTINUE_ARG_ { ULONG ContinueType, ContinueFlags; ULONG64 Reserved[2]; };
    struct APC_CB_DATA_ { ULONG_PTR Parameter; CONTEXT *ContextRecord; ULONG_PTR Reserved0, Reserved1; };
    struct MACH_FRAME_ { ULONG64 Rip, Cs, EFlags, Rsp, Ss; };
    static_assert(sizeof(CONTEXT) == 0x4D0, "CONTEXT");
    static_assert(sizeof(CONTEXT_EX_) == 0x20, "CONTEXT_EX");
    static_assert(sizeof(KCONTINUE_ARG_) == 0x18, "KCONTINUE_ARGUMENT");
    static_assert(sizeof(APC_CB_DATA_) == 0x20, "APC_CALLBACK_DATA");
    static_assert(sizeof(MACH_FRAME_) == 0x28, "MACHINE_FRAME");

    ULONG flags = tl_apc_flags;
    tl_apc_flags = 0;

    CONTEXT *ctx = (CONTEXT *)base;
    CONTEXT_EX_ *xctx = (CONTEXT_EX_ *)(base + 0x4D0);
    KCONTINUE_ARG_ *carg = (KCONTINUE_ARG_ *)(base + 0x4F0);
    APC_CB_DATA_ *cbd = (APC_CB_DATA_ *)(base + 0x510);
    MACH_FRAME_ *mf = (MACH_FRAME_ *)(base + 0x530);

    memset(xctx, 0, 0x88);
    xctx->All.Offset = -(LONG)sizeof(CONTEXT);
    xctx->All.Length = sizeof(CONTEXT) + sizeof(CONTEXT_EX_);
    xctx->Legacy.Offset = -(LONG)sizeof(CONTEXT);
    xctx->Legacy.Length = sizeof(CONTEXT);

    carg->ContinueType = 1 /* KCONTINUE_RESUME */;
    carg->ContinueFlags = (flags & 1u /* SPECIAL_USER_APC */)
                          ? 2u /* KCONTINUE_FLAG_DELIVER_APC */
                          : 3u /* KCONTINUE_FLAG_TEST_ALERT | KCONTINUE_FLAG_DELIVER_APC */;

    cbd->Parameter = a2;
    cbd->ContextRecord = ctx;

    ULONG_PTR eff_a2 = (flags & 0x00010000u /* QUEUE_USER_APC_CALLBACK_DATA_CONTEXT */)
                       ? (ULONG_PTR)cbd : a2;
    ctx->P1Home = ctx->Rcx = a1;
    ctx->P2Home = ctx->Rdx = eff_a2;
    ctx->P3Home = a3;
    ctx->P4Home = (ULONG_PTR)fn;

    mf->Rip = ctx->Rip;
    mf->Cs = ctx->SegCs;
    mf->EFlags = ctx->EFlags;
    mf->Rsp = ctx->Rsp;
    mf->Ss = ctx->SegSs;
}
extern "C" __attribute__((visibility("hidden"))) void tt_instr_ldr_setup(CONTEXT *guest_ctx, CONTEXT *host_ctx, ULONG_PTR *regs)
{
    static_assert(sizeof(CONTEXT) == 0x4d0, "tt_instr_kiuser_call assumes sizeof(CONTEXT) == 0x4d0");
    host_ctx->EFlags &= ~0x10100u;   /* never trap/RF inside host tt_instr_kiuser_resume */
    memset(guest_ctx, 0, sizeof *guest_ctx);
    guest_ctx->ContextFlags = CONTEXT_FULL | CONTEXT_AMD64 | 0x4 | 0x10;
    guest_ctx->P1Home = guest_ctx->Rcx = regs[0];
    guest_ctx->P2Home = guest_ctx->Rdx = regs[1];
    guest_ctx->Rip = regs[2];
    guest_ctx->Rsp = regs[3];
    guest_ctx->SegCs = host_ctx->SegCs;
    guest_ctx->SegDs = host_ctx->SegDs;
    guest_ctx->SegEs = host_ctx->SegEs;
    guest_ctx->SegFs = host_ctx->SegFs;
    guest_ctx->SegGs = host_ctx->SegGs;
    guest_ctx->SegSs = host_ctx->SegSs;
    guest_ctx->EFlags = 0x202;
    guest_ctx->MxCsr = 0x1F80;
    guest_ctx->FltSave.ControlWord = 0x27F;
    guest_ctx->FltSave.MxCsr = 0x1F80;
    ldr_init.guest_ctx = guest_ctx;
    ldr_init.regs = regs;
    ldr_init.frame_sp = (uintptr_t)guest_ctx;
    tt_ldr_init_host = host_ctx;
}
extern "C" __attribute__((visibility("hidden"))) CONTEXT *tt_instr_ldr_enter(CONTEXT *ctx)
{
    CONTEXT *saved_host = tt_ldr_init_host;
    if (saved_host) {
        ldr_init.guest_ctx = ctx;
        if (void (*fn)(void *) = ldr_init.on_enter) {
            void *arg = ldr_init.on_enter_arg;
            ldr_init.on_enter = nullptr;
            ldr_init.on_enter_arg = nullptr;
            tt_ldr_init_host = nullptr;
            fn(arg);
            tt_ldr_init_host = saved_host;
        }
    }
    return ctx;
}
extern "C" char tt_instr_kiuser_resume[];
WINAPI CONTEXT *tt_instr_ldr_continue(const CONTEXT *ctx, uintptr_t cur_sp, int ddepth)
{
    CONTEXT *host_ctx = tt_ldr_init_host;
    if (!host_ctx) return nullptr;
    if (tt_syscall_on_stack(cur_sp)) {
        uintptr_t gsp = tt_sud_last_guest_rsp;
        if (gsp && !tt_syscall_on_stack(gsp)) cur_sp = gsp;
        else cur_sp = TEB_FIELD(uintptr_t, TEB_DeallocationStack);
    }
    ULONG_PTR rip, rsp;
    memcpy(&rip, (const uint8_t *)ctx + offsetof(CONTEXT, Rip), sizeof rip);
    memcpy(&rsp, (const uint8_t *)ctx + offsetof(CONTEXT, Rsp), sizeof rsp);
    /* nested APC/exception/local NtContinue inside a hook resumes a frame in (cur_sp, frame_sp] */
    bool nested = ddepth > 0
        || rip == (ULONG_PTR)tt_instr_kiuser_resume
        || (rsp > cur_sp && rsp <= ldr_init.frame_sp);
    if (ctx != ldr_init.guest_ctx && nested) return nullptr;
    ULONG_PTR *regs = ldr_init.regs;
    memcpy(&regs[0], (const uint8_t *)ctx + offsetof(CONTEXT, Rcx), sizeof regs[0]);
    memcpy(&regs[1], (const uint8_t *)ctx + offsetof(CONTEXT, Rdx), sizeof regs[1]);
    regs[2] = rip;
    regs[3] = rsp;
    tt_instr_ldr_clear();
    return host_ctx;
}
WINAPI void tt_instr_ldr_restore_check(const CONTEXT *ctx, uintptr_t sp, uintptr_t cur_sp, uintptr_t lo, uintptr_t hi)
{
    if (!tt_ldr_init_host) return;
    if (tt_syscall_on_stack(cur_sp)) {
        if (tt_syscall_on_stack(sp) && sp > cur_sp) return;   /* resuming an outer SYSSTACK frame (e.g. APC) stays inside LdrInitializeThunk */
        uintptr_t gsp = tt_sud_last_guest_rsp;
        cur_sp = (gsp && !tt_syscall_on_stack(gsp)) ? gsp : lo;
    }
    /* clear active state if RtlRestoreContext bypasses NtContinue or unwinds out of tt_instr_kiuser_call's frame */
    if (ctx == ldr_init.guest_ctx || !lo || !hi || sp < lo || sp > hi || sp <= cur_sp || sp > ldr_init.frame_sp)
        tt_instr_ldr_clear();
}
/* tt_instr_nt_entry: the table page's entry for every system call stub while a callback is set. Entered by the stub's
 * jump with the stub caller's registers (eax the number, rcx = r10 rdx r8 r9 the first arguments, the rest at
 * [rsp + 0x28], [rsp] the return address): captures exact guest RFLAGS via the 16-byte per-thread scratch slot at
 * the top of SYSSTACK BEFORE any flag-modifying instruction (ZERO writes below guest RSP), switches to the active
 * SYSSTACK watermark (tt_sys_stack_cur, protecting live outer frames across fiber switches / stack pivots), saves
 * XMM0-XMM5, copies stack args 5..N, calls the builtin, restores XMM0-XMM5, scrubs volatile scratch regs, restores
 * RFLAGS on the host stack, switches back to guest RSP, and transfers to the callback (or returns via ret if cleared). */
__asm__(".pushsection .text\n"
        ".globl tt_instr_nt_entry\n.hidden tt_instr_nt_entry\n.type tt_instr_nt_entry,@function\n"
        "tt_instr_nt_entry:\n"
        "    .cfi_startproc\n"
        "    movq %rsp, %r10\n"                  /* guest_rsp (does not alter flags) */
        "    movq %fs:tt_sys_stack_scratch@tpoff, %rsp\n" /* 16B scratch at top of SYSSTACK (does not alter flags) */
        "    pushfq\n"                           /* exact guest RFLAGS, 0 writes below guest_rsp */
        "    popq %r11\n"                        /* r11 = exact guest RFLAGS */
        "    movq %fs:tt_sys_stack_cur@tpoff, %rsp\n"
        "    cmpq %fs:tt_sys_stack_top@tpoff, %r10\n"
        "    ja 12f\n"
        "    cmpq %fs:tt_sys_stack_lo@tpoff, %r10\n"
        "    jb 12f\n"
        "    leaq -256(%r10), %rsp\n"
        "    andq $-16, %rsp\n"
        "    cmpq %fs:tt_sys_stack_cur@tpoff, %rsp\n"
        "    jbe 12f\n"
        "    movq %fs:tt_sys_stack_cur@tpoff, %rsp\n"
        "12: pushq %r10\n"                       /* [rbp + 8]: guest_rsp */
        "    pushq %rbp\n"                       /* [rbp + 0]: saved rbp */
        "    movq %rsp, %rbp\n"                  /* rbp = 0 mod 16 */
        "    .cfi_escape 0x0f,0x05,0x76,0x08,0x06,0x23,0x08\n" /* CFA = *(rbp + 8) + 8 = guest_rsp + 8 */
        "    .cfi_escape 0x10,0x06,0x02,0x76,0x00\n"           /* rbp saved at rbp + 0 */
        "    movl %eax, %eax\n"
        "    pushq %rax\n"                       /* -8(%rbp): the number */
        "    pushq %r11\n"                       /* -16(%rbp): exact guest RFLAGS */
        "    subq $0x70, %rsp\n"                 /* rsp = rbp - 0x80 (16-byte aligned): XMM0-XMM5 + rsi scratch */
        "    movaps %xmm0, 0x00(%rsp)\n"         /* -0x80(%rbp) */
        "    movaps %xmm1, 0x10(%rsp)\n"         /* -0x70(%rbp) */
        "    movaps %xmm2, 0x20(%rsp)\n"         /* -0x60(%rbp) */
        "    movaps %xmm3, 0x30(%rsp)\n"         /* -0x50(%rbp) */
        "    movaps %xmm4, 0x40(%rsp)\n"         /* -0x40(%rbp) */
        "    movaps %xmm5, 0x50(%rsp)\n"         /* -0x30(%rbp) */
        "    cld\n"                              /* System V / Win64 ABI requires DF=0 before C calls */
        "    cmpl $0x1000, %eax\n"               /* bit 12: win32u's table */
        "    jae 7f\n"
        "    leaq tt_nt_syscall_fn(%rip), %r11\n"
        "    leaq tt_nt_syscall_nargs(%rip), %r10\n"
        "8:  movq (%r11,%rax,8), %r11\n"
        "    movzbl (%r10,%rax), %eax\n"
        "    subl $4, %eax\n"                    /* stack arguments */
        "    jbe 2f\n"
        "    leaq 0x20(,%rax,8), %r10\n"
        "    subq %r10, %rsp\n"
        "    andq $-16, %rsp\n"
        "    movq %rsi, -0x18(%rbp)\n"
        "    movq 8(%rbp), %rsi\n"               /* guest_rsp */
        "1:  movq 0x20(%rsi,%rax,8), %r10\n"     /* argument 4+n: [guest_rsp + 0x28 + 8*(n-1)] */
        "    movq %r10, 0x18(%rsp,%rax,8)\n"
        "    decl %eax\n"
        "    jnz 1b\n"
        "    movq -0x18(%rbp), %rsi\n"
        "    jmp 3f\n"
        "2:  subq $0x20, %rsp\n"                 /* rsp is already rbp - 0x80 (16-byte aligned) */
        "3:  testq %r11, %r11\n"
        "    jz 4f\n"
        "    call *%r11\n"
        "    jmp 5f\n"
        "7:  leaq tt_w32_syscall_fn-0x8000(%rip), %r11\n"
        "    leaq tt_w32_syscall_nargs-0x1000(%rip), %r10\n"
        "    jmp 8b\n"
        "4:  movl -8(%rbp), %ecx\n"              /* a number without a builtin */
        "    call tt_syscall_unimplemented\n"
        "5:  movaps -0x80(%rbp), %xmm0\n"
        "    movaps -0x70(%rbp), %xmm1\n"
        "    movaps -0x60(%rbp), %xmm2\n"
        "    movaps -0x50(%rbp), %xmm3\n"
        "    movaps -0x40(%rbp), %xmm4\n"
        "    movaps -0x30(%rbp), %xmm5\n"
        "    movq -8(%rbp), %r10\n"
        "    movq -16(%rbp), %r11\n"             /* guest RFLAGS */
        "    movq %rbp, %rsp\n"
        "    popq %rbp\n"                        /* 0(%rsp) = guest_rsp on host stack */
        "    .cfi_escape 0x0f,0x05,0x77,0x00,0x06,0x23,0x08\n" /* CFA = *(rsp + 0) + 8 */
        "    .cfi_same_value %rbp\n"
        "    cmpq $0x1000, %r10\n"
        "    jae 9f\n"
        "    shlq $5, %r10\n"
        "    addq tt_instr_stub_base(%rip), %r10\n"
        "10: addq $0x14, %r10\n"                 /* the stub's \"ret\" after its \"syscall\" */
        "    movq tt_instr_callback(%rip), %rcx\n"
        "    testq %rcx, %rcx\n"
        "    jz 6f\n"
        "    testl $0x44500, %r11d\n"            /* TF | DF | NT | AC ? */
        "    jnz 13f\n"
        "    xorl %r9d, %r9d\n"
        "    movq %rax, %r8\n"                   /* save NTSTATUS */
        "    movl %r11d, %edx\n"
        "    movb %dl, %ah\n"                    /* low 8 bits of RFLAGS into AH (no REX prefix) */
        "    shrl $11, %edx\n"
        "    andl $1, %edx\n"
        "    addb $0x7f, %dl\n"                  /* OF = (r11 >> 11) & 1 */
        "    sahf\n"                             /* restores SF, ZF, AF, PF, CF; preserves OF */
        "    movq %r8, %rax\n"                   /* restore NTSTATUS */
        "    movl $0, %edx\n"
        "    movl $0, %r8d\n"
        "    movq 0(%rsp), %rsp\n"               /* restore guest_rsp without altering flags */
        "    .cfi_def_cfa %rsp, 8\n"
        "    jmp *%rcx\n"
        "13: .cfi_escape 0x0f,0x05,0x77,0x00,0x06,0x23,0x08\n"
        "    xorl %edx, %edx\n"
        "    xorl %r8d, %r8d\n"
        "    xorl %r9d, %r9d\n"
        "    pushq %r11\n"                       /* on host syscall stack */
        "    .cfi_escape 0x0f,0x05,0x77,0x08,0x06,0x23,0x08\n"
        "    popfq\n"
        "    .cfi_escape 0x0f,0x05,0x77,0x00,0x06,0x23,0x08\n"
        "    movq 0(%rsp), %rsp\n"               /* restore guest_rsp without altering flags */
        "    .cfi_def_cfa %rsp, 8\n"
        "    jmp *%rcx\n"
        "9:  .cfi_escape 0x0f,0x05,0x77,0x00,0x06,0x23,0x08\n"
        "    subq $0x1000, %r10\n"
        "    shlq $5, %r10\n"
        "    addq tt_instr_w32_stub_base(%rip), %r10\n"
        "    jmp 10b\n"
        "6:  movq %r10, %rcx\n"                  /* sysretq parity: RCX = stub's post-syscall ret, R11 = RFLAGS */
        "    .cfi_escape 0x0f,0x05,0x77,0x00,0x06,0x23,0x08\n"
        "    testl $0x44500, %r11d\n"            /* TF | DF | NT | AC ? */
        "    jnz 14f\n"
        "    xorl %r8d, %r8d\n"
        "    xorl %r9d, %r9d\n"
        "    movq %rax, %r10\n"                  /* save NTSTATUS */
        "    movl %r11d, %edx\n"
        "    movb %dl, %ah\n"
        "    shrl $11, %edx\n"
        "    andl $1, %edx\n"
        "    addb $0x7f, %dl\n"                  /* OF = (r11 >> 11) & 1 */
        "    sahf\n"
        "    movq %r10, %rax\n"                  /* restore NTSTATUS */
        "    movl $0, %edx\n"
        "    movl $0, %r10d\n"
        "    movq 0(%rsp), %rsp\n"               /* restore guest_rsp without altering flags */
        "    .cfi_def_cfa %rsp, 8\n"
        "    ret\n"
        "14: .cfi_escape 0x0f,0x05,0x77,0x00,0x06,0x23,0x08\n"
        "    xorl %edx, %edx\n"
        "    xorl %r8d, %r8d\n"
        "    xorl %r9d, %r9d\n"
        "    xorl %r10d, %r10d\n"
        "    pushq %r11\n"                       /* on host syscall stack */
        "    .cfi_escape 0x0f,0x05,0x77,0x08,0x06,0x23,0x08\n"
        "    popfq\n"
        "    .cfi_escape 0x0f,0x05,0x77,0x00,0x06,0x23,0x08\n"
        "    movq 0(%rsp), %rsp\n"               /* restore guest_rsp without altering flags */
        "    .cfi_def_cfa %rsp, 8\n"
        "    ret\n"
        "    .cfi_endproc\n"
        ".globl tt_instr_nt_entry_end\n.hidden tt_instr_nt_entry_end\n"
        "tt_instr_nt_entry_end:\n"
        ".size tt_instr_nt_entry, .-tt_instr_nt_entry\n"
        /* tt_instr_kiuser_call(entry, fn, a1, a2, a3, regs) (ms_abi): a transition to user mode at entry
         * (KiUserApcDispatcher, LdrInitializeThunk) through the callback. For APCs (regs == NULL), the caller's state
         * is captured into a CONTEXT on the stack (P1Home-P4Home a1, a2, a3, fn; Rcx, Rdx a1, a2) and KiUserApcDispatcher
         * calls NtContinue on it to come back here once more (the flag at [rbp - 8]). For LdrInitializeThunk (regs !=
         * NULL), the host frame is captured into an untouched host CONTEXT at [rsp + 0x4d0] while a clean initial guest
         * CONTEXT at [rsp] carries regs (Rcx, Rdx, Rip, Rsp) and the entry is made with rsp 8 below it (8 mod 16, a
         * function's entry: a callback or hook compiled for Windows keeps its locals aligned); tt_NtContinue (seh.cpp)
         * copies hook edits to those four registers into regs and restores the untouched host CONTEXT to resume here. */
        ".globl tt_instr_kiuser_call\n.hidden tt_instr_kiuser_call\n.type tt_instr_kiuser_call,@function\n"
        "tt_instr_kiuser_call:\n"
        "    .cfi_startproc\n"
        "    pushq %rbp\n"
        "    .cfi_adjust_cfa_offset 8\n"
        "    .cfi_rel_offset %rbp, 0\n"
        "    movq %rsp, %rbp\n"
        "    .cfi_def_cfa_register %rbp\n"
        "    subq $0x30, %rsp\n"
        "    movq $0, -0x08(%rbp)\n"
        "    movq %rcx, -0x10(%rbp)\n"
        "    movq %rdx, -0x18(%rbp)\n"
        "    movq %r8, -0x20(%rbp)\n"
        "    movq %r9, -0x28(%rbp)\n"
        "    movq 0x30(%rbp), %rax\n"            /* a3: [entry rsp + 0x28] */
        "    movq %rax, -0x30(%rbp)\n"
        "    cmpq $0, 0x38(%rbp)\n"              /* regs: [entry rsp + 0x30] */
        "    jne 5f\n"
        "    subq $0x560, %rsp\n"                /* CONTEXT + CONTEXT_EX + KCONTINUE_ARG + APC_CALLBACK_DATA + MACHINE_FRAME */
        "    andq $-16, %rsp\n"
        "    movq %rsp, %rcx\n"
        "    jmp 6f\n"
        "5:  subq $0x9a0, %rsp\n"                /* guest CONTEXT at rsp, untouched host CONTEXT at rsp + 0x4d0 */
        "    andq $-16, %rsp\n"
        "    leaq 0x4d0(%rsp), %rcx\n"
        "6:  call tt_RtlCaptureContext\n"
        ".globl tt_instr_kiuser_resume\n.hidden tt_instr_kiuser_resume\n"
        "tt_instr_kiuser_resume:\n"             /* the captured Rip */
        "    cmpq $0, -0x08(%rbp)\n"             /* back from NtContinue */
        "    jne 2f\n"
        "    movq $1, -0x08(%rbp)\n"
        "    movq 0x38(%rbp), %rdx\n"            /* regs: [entry rsp + 0x30] */
        "    testq %rdx, %rdx\n"
        "    jnz 3f\n"
        "    movq %rsp, %rdi\n"                  /* base (CONTEXT) */
        "    movq -0x18(%rbp), %rsi\n"           /* fn */
        "    movq -0x20(%rbp), %rdx\n"           /* a1 */
        "    movq -0x28(%rbp), %rcx\n"           /* a2 */
        "    movq -0x30(%rbp), %r8\n"            /* a3 */
        "    call tt_instr_apc_setup\n"
        "    jmp 4f\n"
        "3:  movq %rsp, %rdi\n"                  /* guest_ctx */
        "    leaq 0x4d0(%rsp), %rsi\n"           /* host_ctx */
        "    call tt_instr_ldr_setup\n"
        "    movq %rsp, %rcx\n"
        "    movq $0, -8(%rsp)\n"              /* no return address there (the call above left the host's: a stack walk saw it, a "ret" looped) */
        "    leaq -8(%rsp), %rsp\n"             /* Windows enters LdrInitializeThunk as if called: rsp = CONTEXT - 8 */
        "    jmp 7f\n"
        "4:  movq %rsp, %rcx\n"
        "7:  movq -0x10(%rbp), %r10\n"
        "    movq tt_instr_callback(%rip), %rax\n"
        "    testq %rax, %rax\n"
        "    jz 1f\n"
        "    jmp *%rax\n"
        "1:  jmp *%r10\n"
        "2:  movq %rbp, %rsp\n"
        "    popq %rbp\n"
        "    .cfi_def_cfa %rsp, 8\n"
        "    .cfi_same_value %rbp\n"
        "    ret\n"
        "    .cfi_endproc\n"
        ".size tt_instr_kiuser_call, .-tt_instr_kiuser_call\n"
        /* ntdll!KiUserApcDispatcher: routine(P1Home, P2Home, P3Home, CONTEXT *), then NtContinue(CONTEXT, FALSE) (the next
         * APC comes from the caller's loop, not from inside NtContinue: no nesting per queued APC). Its unwind information
         * leads through the CONTEXT into tt_instr_kiuser_call as KiUserExceptionDispatcher's does (seh_asm.S): host walks
         * (gdb, stack dumps) go on through an APC. */
        ".globl tt_KiUserApcDispatcher\n.hidden tt_KiUserApcDispatcher\n.type tt_KiUserApcDispatcher,@function\n"
        "tt_KiUserApcDispatcher:\n"
        "    .cfi_startproc\n"
        "    .cfi_signal_frame\n"
        "    .cfi_escape 0x0f,0x04,0x77,0x98,0x01,0x06\n"   /* CFA: [rsp + 0x98] (Rsp) */
        "    .cfi_escape 0x10,0x10,0x03,0x77,0xf8,0x01\n"   /* rip: rsp + 0xf8 */
        "    .cfi_escape 0x10,0x03,0x03,0x77,0x90,0x01\n"   /* rbx */
        "    .cfi_escape 0x10,0x06,0x03,0x77,0xa0,0x01\n"   /* rbp */
        "    .cfi_escape 0x10,0x04,0x03,0x77,0xa8,0x01\n"   /* rsi */
        "    .cfi_escape 0x10,0x05,0x03,0x77,0xb0,0x01\n"   /* rdi */
        "    .cfi_escape 0x10,0x0c,0x03,0x77,0xd8,0x01\n"   /* r12 */
        "    .cfi_escape 0x10,0x0d,0x03,0x77,0xe0,0x01\n"   /* r13 */
        "    .cfi_escape 0x10,0x0e,0x03,0x77,0xe8,0x01\n"   /* r14 */
        "    .cfi_escape 0x10,0x0f,0x03,0x77,0xf0,0x01\n"   /* r15 */
        "    cld\n"
        "    movq 0x00(%rsp), %rcx\n"
        "    movq 0x08(%rsp), %rdx\n"
        "    movq 0x10(%rsp), %r8\n"
        "    movq 0x18(%rsp), %rax\n"
        "    movq %rsp, %r9\n"
        "    call *%rax\n"
        ".globl tt_instr_apc_called\n.hidden tt_instr_apc_called\n"
        "tt_instr_apc_called:\n"            /* (process_suspend.cpp pe_frame: the routine is a function of ours) */
        "    movq %rsp, %rcx\n"
        "    xorl %edx, %edx\n"
        "    call *tt_instr_continue(%rip)\n"
        "    ud2\n"
        "    .cfi_endproc\n"
        ".size tt_KiUserApcDispatcher, .-tt_KiUserApcDispatcher\n"
        /* ntdll!LdrInitializeThunk(CONTEXT *): the thread's initialisation runs after it (process.cpp); NtContinue of the
         * CONTEXT with its real Rip (RtlUserThreadStart) and Rsp intact so hooks on NtContinue see Windows' values, then
         * tt_NtContinue (seh.cpp) transfers any hook edits to regs and restores the saved host frame. */
        ".globl tt_LdrInitializeThunk\n.hidden tt_LdrInitializeThunk\n.type tt_LdrInitializeThunk,@function\n"
        "tt_LdrInitializeThunk:\n"
        "    .cfi_startproc\n"
        "    .cfi_undefined %rip\n"
        "    cld\n"
        "    subq $0x20, %rsp\n"                /* Win64 shadow space below CONTEXT */
        "    andq $-16, %rsp\n"                 /* align stack even if a hook entered via call instead of tail jmp */
        "    movq %rcx, %rdi\n"                 /* update active guest_ctx if a hook forwarded a copy */
        "    call tt_instr_ldr_enter\n"
        "    movq %rax, %rcx\n"
        "    xorl %edx, %edx\n"
        "    call *tt_instr_continue(%rip)\n"
        "    ud2\n"
        "    .cfi_endproc\n"
        ".size tt_LdrInitializeThunk, .-tt_LdrInitializeThunk\n"
        ".popsection\n");

static pthread_mutex_t instr_lock = PTHREAD_MUTEX_INITIALIZER;
/* the process's callback, NULL to take it away: from NtSetInformationProcess, or another process's through the handle
 * broker (ntdll.cpp tt_process_info_serve: no TEB there). STATUS_NOT_SUPPORTED without ntdll's stubs (the table page
 * at 0x7FFE1000 was not available): system calls could not reach the callback, and taking it would hide them. */
LONG tt_instr_set(void *cb)
{
    extern uint8_t *tt_ntdll_stubs(void);
    extern bool tt_syscall_instrument(bool on);
    extern void tt_sud_hooks_set_instr(bool on);
    uint8_t *stubs = tt_ntdll_stubs();
    if (!stubs) return (LONG)0xC00000BB;   /* STATUS_NOT_SUPPORTED */
    pthread_mutex_lock(&instr_lock);
    __atomic_store_n(&tt_instr_stub_base, stubs, __ATOMIC_RELEASE);
    /* on: hooks flag before callback before table; off: callback goes first, then hooks flag */
    if (cb) tt_sud_hooks_set_instr(true);
    void *old = __atomic_exchange_n(&tt_instr_callback, cb, __ATOMIC_SEQ_CST);
    LONG st = 0;
    if (!old != !cb && !tt_syscall_instrument(cb != NULL)) {
        __atomic_store_n(&tt_instr_callback, old, __ATOMIC_SEQ_CST);
        tt_sud_hooks_set_instr(old != NULL);
        st = (LONG)0xC00000BB;
    } else if (!cb) {
        tt_sud_hooks_set_instr(false);
    }
    pthread_mutex_unlock(&instr_lock);
    return st;
}
/* sync.cpp run_apcs: a user APC through KiUserApcDispatcher. When invoked while running on
 * SYSSTACK (e.g. an alertable direct syscall or instrumented ntdll stub), lower tt_sys_stack_cur
 * below tt_instr_kiuser_call's CONTEXT + frame so a guest APC that pivots RSP off SYSSTACK or
 * switches fibers cannot clobber the live outer syscall frame (H-1). */
struct tt_apc_dstack_guard { int prev_ddepth; CONTEXT *prev_continue_ctx; CONTEXT caller; };
extern "C" __attribute__((visibility("hidden"))) bool tt_seh_apc_enter(tt_apc_dstack_guard *g);
extern "C" __attribute__((visibility("hidden"))) void tt_seh_apc_push_lazy(tt_apc_dstack_guard *g);
extern "C" __attribute__((visibility("hidden"))) void tt_seh_apc_leave(tt_apc_dstack_guard *g);
extern "C" WINAPI void tt_RtlCaptureContext(CONTEXT *ctx);
void tt_instr_apc(void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg)
{
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t prev_cur = 0, prev_caller = 0, prev_gsp = 0;
    bool on_sys = tt_syscall_on_stack(sp);
    if (on_sys) {
        prev_cur = tt_sys_stack_cur;
        prev_caller = tt_sud_last_caller;
        prev_gsp = tt_sud_last_guest_rsp;
        uintptr_t nxt = (sp - 0x1000u) & ~(uintptr_t)15u;
        if (nxt >= tt_sys_stack_lo && nxt < prev_cur) tt_sys_stack_cur = nxt;
    }
    alignas(16) tt_apc_dstack_guard apc_guard;
    if (!tt_seh_apc_enter(&apc_guard)) {
        tt_RtlCaptureContext(&apc_guard.caller);
        apc_guard.caller.ContextFlags &= ~0x40u;
        tt_seh_apc_push_lazy(&apc_guard);
    }
    extern bool tt_apc3_unwrap(void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg,
                               void **real_fn, ULONG_PTR *a1, ULONG_PTR *a2, ULONG_PTR *a3, ULONG *flags_out);
    void *real_fn = (void *)fn;
    ULONG_PTR a1 = arg, a2 = 0, a3 = 0;
    ULONG apc_flags = 0;
    tt_apc3_unwrap(fn, arg, &real_fn, &a1, &a2, &a3, &apc_flags);
    ULONG prev_apc_flags = tl_apc_flags;
    tl_apc_flags = apc_flags;
    tt_instr_kiuser_call(__atomic_load_n(&tt_instr_kuad, __ATOMIC_ACQUIRE), real_fn, a1, a2, a3, NULL);
    tl_apc_flags = prev_apc_flags;
    tt_seh_apc_leave(&apc_guard);
    if (on_sys) {
        tt_sud_last_caller = prev_caller;
        tt_sud_last_guest_rsp = prev_gsp;
        if (prev_cur) tt_sys_stack_cur = prev_cur;
    }
}
/* process.cpp: a new thread's first way into user mode (LdrInitializeThunk -> on_enter(DLL_THREAD_ATTACH + NtTestAlert)
 * -> NtContinue); regs: its initial Rcx, Rdx, Rip and Rsp in, the ones LdrInitializeThunk continued with out */
void tt_instr_thread_start(ULONG_PTR regs[4], void (*on_enter)(void *), void *arg)
{
    ldr_init.on_enter = on_enter;
    ldr_init.on_enter_arg = arg;
    tt_instr_kiuser_call(__atomic_load_n(&tt_instr_ldr, __ATOMIC_ACQUIRE), NULL, regs[0], regs[1], 0, regs);
    tt_instr_ldr_clear();
}
TT_EXPORTS("ntdll", instrcb, { "KiUserApcDispatcher", (void *)tt_KiUserApcDispatcher },
           { "LdrInitializeThunk", (void *)tt_LdrInitializeThunk })
#else
extern void tt_wow64_after_callback(bool on);   /* syscall.cpp */
LONG tt_instr_set(void *cb)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* (callback and flag belong together) */
    tt::ScopedLock l(lock);
    __atomic_store_n(&tt_instr_callback, cb, __ATOMIC_RELEASE);
    tt_wow64_after_callback(cb);
    return 0;
}
extern void *tt_ntdll_export(const char *name);   /* debugapi.cpp */
extern void tt_capture_fp_context32(CONTEXT *ctx);   /* seh32.cpp */
/* User APCs of a 32-bit program, as Windows delivers them (exception.c:2286-2404): KiUserApcDispatcher is entered with this at esp,
 * calls the routine and goes on with NtContinue(&ctx, alertable), which comes back to tt_instr_apc_call. */
struct apc_cb_data { ULONG_PTR Parameter; CONTEXT *ContextRecord; ULONG_PTR Reserved0, Reserved1; };   /* QUEUE_USER_APC_CALLBACK_DATA_CONTEXT */
struct apc_frame { void *fn; ULONG_PTR a[3]; ULONG alertable; CONTEXT ctx; LONG ex[8]; /* CONTEXT_EX */ apc_cb_data cb_data; };
static_assert(sizeof(apc_frame) == 0x310 && offsetof(apc_frame, alertable) == 0x10 && offsetof(apc_frame, ctx) == 0x14, "the assembly below");
extern "C" {
extern __attribute__((visibility("hidden"))) char tt_KiUserApcDispatcher[], tt_instr_apc_resume[];
/* true: the next queued one may follow (the alertable flag that NtContinue got, seh32.cpp) */
__attribute__((visibility("hidden"))) bool tt_instr_apc_call(void *entry, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG has_data, uintptr_t guest_esp);
/* r: tt_instr_apc_call's frame, edi, esi, ebx, ebp, return address and arguments */
__attribute__((visibility("hidden"), used)) void tt_instr_apc_setup(apc_frame *f, const DWORD *r)
{
    CONTEXT &c = f->ctx;
    tt_capture_fp_context32(&c);
    c.ContextFlags = CONTEXT_FULL | 0x2Cu;   /* segments, x87 and XMM */
    c.Dr0 = c.Dr1 = c.Dr2 = c.Dr3 = c.Dr6 = c.Dr7 = 0;
    __asm__("movl %%gs, %0\n movl %%fs, %1\n movl %%es, %2\n movl %%ds, %3\n movl %%cs, %4\n movl %%ss, %5"
            : "=r"(c.SegGs), "=r"(c.SegFs), "=r"(c.SegEs), "=r"(c.SegDs), "=r"(c.SegCs), "=r"(c.SegSs));
    c.Edi = r[0]; c.Esi = r[1]; c.Ebx = r[2];
    c.Edx = c.Ecx = c.Eax = 0;               /* Eax: tt_instr_apc_call's result */
    c.Ebp = (DWORD)(uintptr_t)(r + 3); c.Eip = (DWORD)(uintptr_t)tt_instr_apc_resume; c.Esp = (DWORD)(uintptr_t)r;
    c.EFlags = __builtin_ia32_readeflags_u32();
    const LONG size = sizeof c;
    const LONG ex[8] = { -size, size + 0x20, -size, size, 0x21, 0, 0, 0 };   /* All, Legacy, no XState (RtlInitializeExtendedContext) */
    memcpy(f->ex, ex, sizeof ex);
    f->fn = (void *)(uintptr_t)r[6]; memcpy(f->a, r + 7, sizeof f->a);
    f->alertable = 1;
    /* Keep APC_CALLBACK_DATA inside the relocated guest-stack apc_frame so non-LAA i386 never sees >2 GiB SYSSTACK. */
    f->cb_data = { f->a[1], &c, 0, 0 };
    if (r[10]) f->a[1] = (ULONG_PTR)&f->cb_data;
}
/* through ntdll's export: a hook on NtContinue sees it, as Windows' dispatcher calls ZwContinue */
__attribute__((visibility("hidden"), used)) void tt_instr_apc_continue(CONTEXT *ctx, ULONG alertable)
{
    static void *const cont = tt_ntdll_export("NtContinue");
    ((LONG (WINAPI *)(CONTEXT *, ULONG))cont)(ctx, alertable);
}
}
__asm__(".pushsection .text\n"
        ".globl tt_instr_apc_call\n.hidden tt_instr_apc_call\n.type tt_instr_apc_call,@function\n"
        "tt_instr_apc_call:\n"
        "    .cfi_startproc\n"
        "    pushl %ebp\n"
        "    .cfi_def_cfa_offset 8\n"
        "    .cfi_offset %ebp, -8\n"
        "    movl %esp, %ebp\n"
        "    .cfi_def_cfa_register %ebp\n"
        "    pushl %ebx\n"
        "    .cfi_offset %ebx, -12\n"
        "    pushl %esi\n"
        "    .cfi_offset %esi, -16\n"
        "    pushl %edi\n"
        "    .cfi_offset %edi, -20\n"
        "    movl %esp, %eax\n"
        "    movl 32(%ebp), %edx\n"         /* guest_esp (when running on SYSSTACK, place apc_frame on guest stack) */
        "    testl %edx, %edx\n"
        "    jnz 1f\n"
        "    subl $0x310, %esp\n"
        "    andl $-16, %esp\n"
        "    movl %esp, %edx\n"
        "    jmp 2f\n"
        "1:  subl $0x310, %edx\n"
        "    andl $-16, %edx\n"
        "2:  andl $-16, %esp\n"
        "    subl $8, %esp\n"
        "    pushl %eax\n"
        "    pushl %edx\n"
        "    call tt_instr_apc_setup\n"
        "    movl (%esp), %edx\n"
        "    addl $16, %esp\n"
        "    movl 8(%ebp), %eax\n"
        "    movl %edx, %esp\n"
        "    jmp *%eax\n"
        ".globl tt_instr_apc_resume\n.hidden tt_instr_apc_resume\n"
        "tt_instr_apc_resume:\n"
        "    leal -12(%ebp), %esp\n"
        "    popl %edi\n"
        "    .cfi_same_value %edi\n"
        "    popl %esi\n"
        "    .cfi_same_value %esi\n"
        "    popl %ebx\n"
        "    .cfi_same_value %ebx\n"
        "    popl %ebp\n"
        "    .cfi_def_cfa %esp, 4\n"
        "    .cfi_same_value %ebp\n"
        "    ret\n"
        "    .cfi_endproc\n"
        ".size tt_instr_apc_call, .-tt_instr_apc_call\n"
        /* ntdll!KiUserApcDispatcher: a routine of one argument (QueueUserAPC's) leaves two of the three: edi finds the rest.
         * Unwind info leads through apc_frame::ctx into tt_instr_apc_resume (mirror of x64 tt_KiUserApcDispatcher). */
        ".globl tt_KiUserApcDispatcher\n.hidden tt_KiUserApcDispatcher\n.type tt_KiUserApcDispatcher,@function\n"
        "tt_KiUserApcDispatcher:\n"
        "    .cfi_startproc\n"
        "    .cfi_signal_frame\n"
        "    .cfi_escape 0x0f,0x04,0x74,0xd8,0x01,0x06\n"   /* CFA: [esp + 0x14 + 0xc4] (Esp) */
        "    .cfi_escape 0x10,0x08,0x03,0x74,0xcc,0x01\n"   /* eip: esp + 0x14 + 0xb8 */
        "    .cfi_escape 0x10,0x03,0x03,0x74,0xb8,0x01\n"   /* ebx */
        "    .cfi_escape 0x10,0x05,0x03,0x74,0xc8,0x01\n"   /* ebp */
        "    .cfi_escape 0x10,0x06,0x03,0x74,0xb4,0x01\n"   /* esi */
        "    .cfi_escape 0x10,0x07,0x03,0x74,0xb0,0x01\n"   /* edi */
        "    popl %eax\n"
        "    .cfi_escape 0x0f,0x04,0x74,0xd4,0x01,0x06\n"   /* CFA: [esp + 0x10 + 0xc4] (Esp) */
        "    .cfi_escape 0x10,0x08,0x03,0x74,0xc8,0x01\n"   /* eip: esp + 0x10 + 0xb8 */
        "    .cfi_escape 0x10,0x03,0x03,0x74,0xb4,0x01\n"   /* ebx */
        "    .cfi_escape 0x10,0x05,0x03,0x74,0xc4,0x01\n"   /* ebp */
        "    .cfi_escape 0x10,0x06,0x03,0x74,0xb0,0x01\n"   /* esi */
        "    .cfi_escape 0x10,0x07,0x03,0x74,0xac,0x01\n"   /* edi */
        "    movl %esp, %edi\n"
        "    .cfi_escape 0x0f,0x04,0x77,0xd4,0x01,0x06\n"   /* CFA: [edi + 0x10 + 0xc4] (Esp) */
        "    .cfi_escape 0x10,0x08,0x03,0x77,0xc8,0x01\n"   /* eip: edi + 0x10 + 0xb8 */
        "    .cfi_escape 0x10,0x03,0x03,0x77,0xb4,0x01\n"   /* ebx */
        "    .cfi_escape 0x10,0x05,0x03,0x77,0xc4,0x01\n"   /* ebp */
        "    .cfi_escape 0x10,0x06,0x03,0x77,0xb0,0x01\n"   /* esi */
        "    .cfi_escape 0x10,0x07,0x03,0x77,0xac,0x01\n"   /* edi */
        "    cld\n"
        "    call *%eax\n"
        "    leal 0x10(%edi), %eax\n"       /* &ctx */
        "    pushl 0x0c(%edi)\n"            /* alertable */
        "    pushl %eax\n"
        "    call tt_instr_apc_continue\n"
        "    ud2\n"
        "    .cfi_endproc\n"
        ".size tt_KiUserApcDispatcher, .-tt_KiUserApcDispatcher\n"
        ".popsection\n");
extern "C" {
uintptr_t tt_syscall_stack_lower(uintptr_t below, uintptr_t *lowered_out);
void tt_syscall_stack_restore(uintptr_t prev, uintptr_t expected);
uintptr_t tt_wow64_active_guest_esp(void);
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_wow64_last_ebp __attribute__((tls_model("initial-exec")));
}
bool tt_instr_apc(void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg)
{
    extern bool tt_apc3_unwrap(void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg,
                               void **real_fn, ULONG_PTR *a1, ULONG_PTR *a2, ULONG_PTR *a3, ULONG *flags_out);
    static void *const kuad = tt_ntdll_export("KiUserApcDispatcher");   /* (a hook writes its jump there) */
    void *real = (void *)fn;
    ULONG_PTR a1 = arg, a2 = 0, a3 = 0;
    ULONG flags = 0;
    tt_apc3_unwrap(fn, arg, &real, &a1, &a2, &a3, &flags);
    const bool data = (flags & 0x00010000u) != 0;
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t prev_cur = 0, lowered_cur = 0, guest_esp = 0;
    const uintptr_t prev_wow_ebp = tt_wow64_last_ebp;
    if (tt_syscall_on_stack(sp)) {
        prev_cur = tt_syscall_stack_lower(sp - 0x400u, &lowered_cur);
        uintptr_t gsp = tt_wow64_active_guest_esp();
        if (gsp >= sizeof(apc_frame) + 0x100u) {
            uintptr_t f = (gsp - sizeof(apc_frame)) & ~(uintptr_t)15u;
            uint8_t *teb = tt_teb();
            uintptr_t dlo = *(uintptr_t *)(teb + TEB_DeallocationStack), dhi = *(uintptr_t *)(teb + TEB_StackBase);
            if (!dlo) dlo = *(uintptr_t *)(teb + TEB_StackLimit);
            if ((!dlo || !dhi || (f >= dlo + 0x1000u && gsp <= dhi)) && tt_touch_write_byte((void *)f) && tt_touch_write_byte((void *)(f + sizeof(apc_frame) - 1u)))
                guest_esp = gsp;
        }
    }
    bool r = tt_instr_apc_call(kuad, real, a1, a2, a3, data ? 1u : 0u, guest_esp);
    tt_wow64_last_ebp = prev_wow_ebp;
    if (prev_cur) tt_syscall_stack_restore(prev_cur, lowered_cur);
    return r;
}
/* Win11 26100 i386 ntdll!LdrInitializeThunk (@8 = 2 args). */
static WINAPI void tt_LdrInitializeThunk_i386(void *ctx, void *base)
{
    (void)base;
    typedef LONG (WINAPI *nt_cont_t)(void *, uint8_t);
    static void *slot_;
    if (auto fn = (nt_cont_t)tt_cached_builtin(&slot_, "ntdll", "NtContinue")) fn(ctx, 0);
}
TT_EXPORTS("ntdll", instrcb,
    { "KiUserApcDispatcher", (void *)tt_KiUserApcDispatcher },
    { "LdrInitializeThunk", (void *)tt_LdrInitializeThunk_i386 })
#endif
