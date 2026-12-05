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
 *    which calls it and NtContinue; a new thread: ntdll!LdrInitializeThunk with rcx = rsp = the CONTEXT (its Rcx, Rdx,
 *    Rip and Rsp the initial context's, RtlUserThreadStart and the start routine and argument or what a SetThreadContext
 *    before the first resume set; a hook's change of them takes effect), before DLL_THREAD_ATTACH. Both always, callback or
 *    not: a program's hook on either export fires as on Windows (cost: one RtlCaptureContext and NtContinue, ~10 ns
 *    per APC). The APC's CONTEXT shows Rip inside the runtime (the wait that ran it), not ntdll's stub as Windows'.
 * Not here: KiUserCallbackDispatcher (window procedures: Titania's user32 makes no win32k system calls), the
 * Win32 functions (kernel32's calls of ntdll functions are direct calls inside the runtime, no system calls), a copy
 * of a stub outside ntdll (its jump through the table cannot tell where it came from: r10 is ntdll's own stub),
 * NtRaiseException/RtlRaiseException (Windows re-enters user mode through KiUserExceptionDispatcher and so the
 * callback; here the dispatch stays in user mode), the main thread's start (no LdrInitializeThunk for it).
 * 32-bit processes: WOW64 has no defined 32-bit callback (Windows takes a 64-bit one there), so class 40 stays
 * STATUS_NOT_SUPPORTED (ntdll.cpp).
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
extern "C" { __attribute__((visibility("hidden"))) void *tt_instr_continue = (void *)tt_NtContinue; }
#endif

#ifdef __x86_64__
extern "C" {
extern char tt_instr_nt_entry[], tt_KiUserApcDispatcher[], tt_LdrInitializeThunk[];
WINAPI void tt_instr_kiuser_call(void *entry, void *fn, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR *regs);
}
/* active LdrInitializeThunk CONTEXT on this thread: read by tt_NtContinue (seh.cpp) so LdrInitializeThunk passes
 * the real initial Rip (RtlUserThreadStart) and Rsp through NtContinue untouched instead of an internal host address */
__thread CONTEXT *tt_ldr_init_ctx;
extern "C" __attribute__((visibility("hidden"))) void tt_instr_ldr_ctx_set(void *ctx) { tt_ldr_init_ctx = (CONTEXT *)ctx; }
/* tt_instr_nt_entry: the table page's entry for every system call stub while a callback is set. Entered by the stub's
 * jump with the stub caller's registers (eax the number, rcx = r10 rdx r8 r9 the first arguments, the rest at
 * [rsp + 0x28], [rsp] the return address): the stack arguments are copied below an aligned frame (as tt_sud_nt_entry
 * does), the builtin is called, and with a callback (read after the call: one set meanwhile is called, one taken away
 * is not, as on Windows) the thread goes on in it, the stack as the stub's "ret" expects it. */
__asm__(".pushsection .text\n"
        ".globl tt_instr_nt_entry\n.hidden tt_instr_nt_entry\n.type tt_instr_nt_entry,@function\n"
        "tt_instr_nt_entry:\n"
        "    .cfi_startproc\n"
        "    pushq %rbp\n"
        "    .cfi_adjust_cfa_offset 8\n"
        "    .cfi_rel_offset %rbp, 0\n"
        "    movq %rsp, %rbp\n"
        "    .cfi_def_cfa_register %rbp\n"
        "    movl %eax, %eax\n"
        "    pushq %rax\n"                       /* [rbp - 8]: the number */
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
        "1:  movq 0x28(%rbp,%rax,8), %r10\n"     /* argument 4+n: [entry rsp + 0x28 + 8 (n-1)] = [rbp + 0x28 + 8n] */
        "    movq %r10, 0x18(%rsp,%rax,8)\n"
        "    decl %eax\n"
        "    jnz 1b\n"
        "    jmp 3f\n"
        "2:  subq $0x20, %rsp\n"
        "    andq $-16, %rsp\n"
        "3:  testq %r11, %r11\n"
        "    jz 4f\n"
        "    call *%r11\n"
        "    jmp 5f\n"
        "7:  leaq tt_w32_syscall_fn-0x8000(%rip), %r11\n"
        "    leaq tt_w32_syscall_nargs-0x1000(%rip), %r10\n"
        "    jmp 8b\n"
        "4:  movl -8(%rbp), %ecx\n"              /* a number without a builtin */
        "    call tt_syscall_unimplemented\n"
        "5:  movq -8(%rbp), %r10\n"
        "    movq %rbp, %rsp\n"
        "    popq %rbp\n"
        "    .cfi_def_cfa %rsp, 8\n"
        "    movq tt_instr_callback(%rip), %rcx\n"
        "    testq %rcx, %rcx\n"
        "    jz 6f\n"
        "    cmpq $0x1000, %r10\n"
        "    jae 9f\n"
        "    shlq $5, %r10\n"
        "    addq tt_instr_stub_base(%rip), %r10\n"
        "10: addq $0x14, %r10\n"                 /* the stub's \"ret\" after its \"syscall\" */
        "    pushfq\n"
        "    popq %r11\n"
        "    jmp *%rcx\n"
        "9:  subq $0x1000, %r10\n"
        "    shlq $5, %r10\n"
        "    addq tt_instr_w32_stub_base(%rip), %r10\n"
        "    jmp 10b\n"
        "6:  ret\n"
        "    .cfi_endproc\n"
        ".size tt_instr_nt_entry, .-tt_instr_nt_entry\n"
        /* tt_instr_kiuser_call(entry, fn, a1, a2, a3, regs) (ms_abi): a transition to user mode at entry
         * (KiUserApcDispatcher, LdrInitializeThunk) through the callback. The caller's state is captured into a CONTEXT
         * on the stack (its P1Home-P4Home a1, a2, a3, fn; its Rcx, Rdx a1, a2; with regs (Rcx, Rdx, Rip, Rsp) its Rip
         * and Rsp regs[2], regs[3]), the thread goes to the callback (none any more: to entry) with r10 = entry and
         * rcx = rsp = the CONTEXT; entry ends in NtContinue of that CONTEXT, which comes back here once more (the flag
         * at [rbp - 8]) and returns to the caller. LdrInitializeThunk keeps the Rip and Rsp it was to go on at in
         * P6Home and P5Home and puts tt_instr_kiuser_resume back: regs gets Rcx, Rdx and those, what a hook changed. */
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
        "    subq $0x4d0, %rsp\n"                /* sizeof (CONTEXT) */
        "    andq $-16, %rsp\n"
        "    movq %rsp, %rcx\n"
        "    call tt_RtlCaptureContext\n"
        ".globl tt_instr_kiuser_resume\n.hidden tt_instr_kiuser_resume\n"
        "tt_instr_kiuser_resume:\n"             /* the captured Rip */
        "    cmpq $0, -0x08(%rbp)\n"             /* back from NtContinue */
        "    jne 2f\n"
        "    movq $1, -0x08(%rbp)\n"
        "    movq -0x20(%rbp), %rax\n"
        "    movq %rax, 0x00(%rsp)\n"            /* P1Home */
        "    movq %rax, 0x80(%rsp)\n"            /* Rcx */
        "    movq -0x28(%rbp), %rax\n"
        "    movq %rax, 0x08(%rsp)\n"            /* P2Home */
        "    movq %rax, 0x88(%rsp)\n"            /* Rdx */
        "    movq -0x30(%rbp), %rax\n"
        "    movq %rax, 0x10(%rsp)\n"            /* P3Home */
        "    movq -0x18(%rbp), %rax\n"
        "    movq %rax, 0x18(%rsp)\n"            /* P4Home */
        "    movq 0x38(%rbp), %rax\n"            /* regs: [entry rsp + 0x30] */
        "    testq %rax, %rax\n"
        "    jz 3f\n"
        "    movq 0x10(%rax), %r10\n"
        "    movq %r10, 0xf8(%rsp)\n"           /* Rip */
        "    movq 0x18(%rax), %r10\n"
        "    movq %r10, 0x98(%rsp)\n"           /* Rsp */
        "    movq %rsp, %rdi\n"
        "    call tt_instr_ldr_ctx_set\n"       /* seh.cpp tt_NtContinue resumes here after hooks see real Rip/Rsp */
        "3:  movq -0x10(%rbp), %r10\n"
        "    movq %rsp, %rcx\n"
        "    movq tt_instr_callback(%rip), %rax\n"
        "    testq %rax, %rax\n"
        "    jz 1f\n"
        "    jmp *%rax\n"
        "1:  jmp *%r10\n"
        "2:  movq 0x38(%rbp), %rax\n"            /* rsp: the CONTEXT LdrInitializeThunk continued */
        "    testq %rax, %rax\n"
        "    jz 4f\n"
        "    movq 0x80(%rsp), %r10\n"
        "    movq %r10, 0x00(%rax)\n"           /* Rcx */
        "    movq 0x88(%rsp), %r10\n"
        "    movq %r10, 0x08(%rax)\n"           /* Rdx */
        "    movq 0x28(%rsp), %r10\n"
        "    movq %r10, 0x10(%rax)\n"           /* P6Home: Rip */
        "    movq 0x20(%rsp), %r10\n"
        "    movq %r10, 0x18(%rax)\n"           /* P5Home: Rsp */
        "4:  movq %rbp, %rsp\n"
        "    popq %rbp\n"
        "    .cfi_def_cfa %rsp, 8\n"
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
        "    movq %rsp, %rcx\n"
        "    xorl %edx, %edx\n"
        "    call *tt_instr_continue(%rip)\n"
        "    ud2\n"
        "    .cfi_endproc\n"
        ".size tt_KiUserApcDispatcher, .-tt_KiUserApcDispatcher\n"
        /* ntdll!LdrInitializeThunk(CONTEXT *): the thread's initialisation runs after it (process.cpp); NtContinue of the
         * CONTEXT with its real Rip (RtlUserThreadStart) and Rsp intact so hooks on NtContinue see Windows' values, then
         * tt_NtContinue (seh.cpp) stashes any hook edits in P6Home/P5Home and resumes tt_instr_kiuser_call. */
        ".globl tt_LdrInitializeThunk\n.hidden tt_LdrInitializeThunk\n.type tt_LdrInitializeThunk,@function\n"
        "tt_LdrInitializeThunk:\n"
        "    .cfi_startproc\n"
        "    .cfi_undefined %rip\n"
        "    cld\n"
        "    subq $0x20, %rsp\n"                /* Win64 shadow space below CONTEXT, keeping rsp 16-byte aligned */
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
    uint8_t *stubs = tt_ntdll_stubs();
    if (!stubs) return (LONG)0xC00000BB;   /* STATUS_NOT_SUPPORTED */
    pthread_mutex_lock(&instr_lock);
    __atomic_store_n(&tt_instr_stub_base, stubs, __ATOMIC_RELEASE);
    /* on: the callback before the table (a call the table sends to tt_instr_nt_entry finds it); off: the callback goes
     * first, calls already in tt_instr_nt_entry return plainly */
    void *old = __atomic_exchange_n(&tt_instr_callback, cb, __ATOMIC_SEQ_CST);
    LONG st = 0;
    if (!old != !cb && !tt_syscall_instrument(cb != NULL)) {
        __atomic_store_n(&tt_instr_callback, old, __ATOMIC_SEQ_CST);
        st = (LONG)0xC00000BB;
    }
    pthread_mutex_unlock(&instr_lock);
    return st;
}
/* sync.cpp run_apcs: a user APC through KiUserApcDispatcher */
void tt_instr_apc(void (WINAPI *fn)(ULONG_PTR), ULONG_PTR arg)
{
    tt_instr_kiuser_call((void *)tt_KiUserApcDispatcher, (void *)fn, arg, 0, 0, NULL);
}
/* process.cpp: a new thread's first way into user mode, before its DLL_THREAD_ATTACH calls; regs: its initial Rcx, Rdx,
 * Rip and Rsp in, the ones LdrInitializeThunk continued with out */
void tt_instr_thread_start(ULONG_PTR regs[4])
{
    tt_instr_kiuser_call((void *)tt_LdrInitializeThunk, NULL, regs[0], regs[1], 0, regs);
    tt_ldr_init_ctx = nullptr;
}
TT_EXPORTS("ntdll", instrcb, { "KiUserApcDispatcher", (void *)tt_KiUserApcDispatcher },
           { "LdrInitializeThunk", (void *)tt_LdrInitializeThunk })
#else
LONG tt_instr_set(void *) { return (LONG)0xC00000BB; }
#endif
