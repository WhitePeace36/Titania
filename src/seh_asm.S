/*
 * Context capture/restore and SEH entry points (Microsoft x64 calling convention).
 * CONTEXT offsets: Rax 0x78 Rcx 0x80 Rdx 0x88 Rbx 0x90 Rsp 0x98 Rbp 0xa0 Rsi 0xa8 Rdi 0xb0
 *                  R8 0xb8 .. R15 0xf0, Rip 0xf8, FltSave 0x100, MxCsr 0x34, EFlags 0x44
 */
#ifdef __x86_64__
    .text

/* save callee-saved + argument registers of the caller into CONTEXT at %rax (uses %r10/%r11) */
.macro SAVE_REGS
    movq %rbx, 0x90(%rax)
    movq %rbp, 0xa0(%rax)
    movq %rsi, 0xa8(%rax)
    movq %rdi, 0xb0(%rax)
    movq %r12, 0xd8(%rax)
    movq %r13, 0xe0(%rax)
    movq %r14, 0xe8(%rax)
    movq %r15, 0xf0(%rax)
    movq %rcx, 0x80(%rax)
    movq %rdx, 0x88(%rax)
    movq %r8,  0xb8(%rax)
    movq %r9,  0xc0(%rax)
    movq $0,   0x78(%rax)
    movq $0,   0xc8(%rax)
    movq $0,   0xd0(%rax)
    fxsave 0x100(%rax)
    stmxcsr 0x34(%rax)
    movl $0x10000f, 0x30(%rax)
    movw %cs, 0x38(%rax)
    movl $0x002b002b, 0x3a(%rax)       /* SegDs, SegEs, SegFs, SegGs: Windows' (RtlCaptureContext) */
    movl $0x002b0053, 0x3e(%rax)
    movw %ss, 0x42(%rax)
    pushfq
    popq %r10
    movl %r10d, 0x44(%rax)
.endm

/* void RtlCaptureContext(CONTEXT *ctx) -- context of the caller, as if RtlCaptureContext returned (the runtime's
 * own capture, tt_capture_context_self, is the same on x64; i386 differs) */
    .globl tt_RtlCaptureContext
    .type tt_RtlCaptureContext, @function
    .globl tt_capture_context_self
    .type tt_capture_context_self, @function
tt_RtlCaptureContext:
tt_capture_context_self:
    pushfq
    movq %rax, 0x78(%rcx)
    movq %rcx, 0x80(%rcx)
    movq %rdx, 0x88(%rcx)
    movq %rbx, 0x90(%rcx)
    leaq 16(%rsp), %rax
    movq %rax, 0x98(%rcx)
    movq %rbp, 0xa0(%rcx)
    movq %rsi, 0xa8(%rcx)
    movq %rdi, 0xb0(%rcx)
    movq %r8,  0xb8(%rcx)
    movq %r9,  0xc0(%rcx)
    movq %r10, 0xc8(%rcx)
    movq %r11, 0xd0(%rcx)
    movq %r12, 0xd8(%rcx)
    movq %r13, 0xe0(%rcx)
    movq %r14, 0xe8(%rcx)
    movq %r15, 0xf0(%rcx)
    movq 8(%rsp), %rax
    movq %rax, 0xf8(%rcx)
    movq (%rsp), %rax
    movl %eax, 0x44(%rcx)
    movw %cs, 0x38(%rcx)
    movl $0x002b002b, 0x3a(%rcx)       /* SegDs, SegEs: Windows' selectors (Linux' are 0 here; nothing loads them back) */
    movl $0x002b0053, 0x3e(%rcx)       /* SegFs, SegGs */
    movw %ss, 0x42(%rcx)
    testb $15, %cl
    jnz 1f
    fxsave 0x100(%rcx)
    jmp 2f
1:  /* unaligned CONTEXT *: fxsave onto a 16-aligned stack buffer, copy 464 bytes, zero Reserved4 (464..511) */
    pushq %rbp
    movq %rsp, %rbp
    andq $-16, %rsp
    subq $0x200, %rsp
    fxsave (%rsp)
    leaq 0x100(%rcx), %rax
    movq %rsp, %r10
    movl $58, %r11d
3:  movq (%r10), %rdx
    movq %rdx, (%rax)
    addq $8, %r10
    addq $8, %rax
    decl %r11d
    jnz 3b
    xorl %edx, %edx
    movq %rdx, 0(%rax)
    movq %rdx, 8(%rax)
    movq %rdx, 16(%rax)
    movq %rdx, 24(%rax)
    movq %rdx, 32(%rax)
    movq %rdx, 40(%rax)
    movq %rbp, %rsp
    popq %rbp
    movq 0x88(%rcx), %rdx
    movq 0xc8(%rcx), %r10
    movq 0xd0(%rcx), %r11
2:
    stmxcsr 0x34(%rcx)
    movl $0x10000f, 0x30(%rcx)
    movq 0x78(%rcx), %rax
    addq $8, %rsp                      /* the flags slot last, as Windows': the caller gets the flags of this add */
    ret

/* void RtlRestoreContext(CONTEXT *ctx, EXCEPTION_RECORD *rec) -- never returns */
    .globl tt_restore_context_asm
    .type tt_restore_context_asm, @function
tt_restore_context_asm:
    /* FltSave first: CONTEXT::MxCsr is the MXCSR that counts (an exception handler that masks the
     * exception it handles changes that one; fxrstor afterwards undid it and the fault repeated forever) */
    testb $15, %cl
    jnz 1f
    fxrstor 0x100(%rcx)
    jmp 2f
1:
    movq %rsp, %r11
    andq $-16, %rsp
    subq $0x200, %rsp
    leaq 0x100(%rcx), %rsi
    movq %rsp, %rdi
    movl $64, %eax
3:  movq (%rsi), %r10
    movq %r10, (%rdi)
    addq $8, %rsi
    addq $8, %rdi
    decl %eax
    jnz 3b
    fxrstor (%rsp)
    movq %r11, %rsp
2:
    ldmxcsr 0x34(%rcx)
    movq 0x98(%rcx), %r11
    subq $32, %r11                     /* [r11][rax][rflags][rip] below target rsp */
    movq 0x88(%rcx), %rdx
    movq 0x90(%rcx), %rbx
    movq 0xa0(%rcx), %rbp
    movq 0xa8(%rcx), %rsi
    movq 0xb0(%rcx), %rdi
    movq 0xb8(%rcx), %r8
    movq 0xc0(%rcx), %r9
    movq 0xc8(%rcx), %r10
    movq 0xd8(%rcx), %r12
    movq 0xe0(%rcx), %r13
    movq 0xe8(%rcx), %r14
    movq 0xf0(%rcx), %r15
    pushq 0xf8(%rcx)                   /* 24(%rsp): rip */
    movl 0x44(%rcx), %eax
    andl $0x250fd5, %eax               /* CF PF AF ZF SF TF DF OF RF AC ID */
    orl $0x202, %eax                   /* bit 1, IF */
    pushq %rax                         /* 16(%rsp): rflags */
    pushq 0x78(%rcx)                   /*  8(%rsp): rax */
    pushq 0xd0(%rcx)                   /*  0(%rsp): r11 */
    movq 0x80(%rcx), %rcx              /* done reading ctx before writing target stack */
    cmpq %rsp, %r11
    ja 4f
    movq  0(%rsp), %rax; movq %rax,  0(%r11)
    movq  8(%rsp), %rax; movq %rax,  8(%r11)
    movq 16(%rsp), %rax; movq %rax, 16(%r11)
    movq 24(%rsp), %rax; movq %rax, 24(%r11)
    jmp 5f
4:
    movq 24(%rsp), %rax; movq %rax, 24(%r11)
    movq 16(%rsp), %rax; movq %rax, 16(%r11)
    movq  8(%rsp), %rax; movq %rax,  8(%r11)
    movq  0(%rsp), %rax; movq %rax,  0(%r11)
5:
    movq %r11, %rsp
    popq %r11
    popq %rax
    popfq
    ret

/* void tt_restore_context_iret(CONTEXT *ctx, bool step_at_rip) (SysV: rdi, esi) -- returns only when a SetThreadContext came first. As
 * tt_restore_context_asm, with the flags: iretq loads TF and RF, so a single step traps after the first instruction
 * at Rip and a hardware execute breakpoint lets that instruction run once. step_at_rip (the caller: only with TF in
 * the context): a popfq of the new flags right before the iretq, whose trap then comes after the iretq, at Rip. */
    .globl tt_restore_context_iret
    .type tt_restore_context_iret, @function
tt_restore_context_iret:
    cmpb $0, %fs:tt_pe_new@tpoff       /* (seh.cpp pe_look) */
    jne 7f
    movq %rdi, %rcx
    movzbl %sil, %r8d                  /* step_at_rip: kept until r8 is loaded */
    testb $15, %cl
    jnz 1f
    fxrstor 0x100(%rcx)
    jmp 2f
1:
    movq %rsp, %r11
    andq $-16, %rsp
    subq $0x200, %rsp
    leaq 0x100(%rcx), %rsi
    movq %rsp, %rdi
    movl $64, %eax
3:  movq (%rsi), %r10
    movq %r10, (%rdi)
    addq $8, %rsi
    addq $8, %rdi
    decl %eax
    jnz 3b
    fxrstor (%rsp)
    movq %r11, %rsp
2:
    ldmxcsr 0x34(%rcx)
    subq $56, %rsp                     /* the iretq frame and, above it, step_at_rip */
    andq $-16, %rsp
    pushfq
    andq $~0x4000, (%rsp)              /* clear current RFLAGS.NT: iretq with NT=1 raises #GP(0) in 64-bit mode */
    popfq
    movq %r8, 40(%rsp)
    movq 0xf8(%rcx), %rax
    movq %rax, (%rsp)                  /* rip */
    movq 0x98(%rcx), %rdx
    movq %rdx, 24(%rsp)                /* rsp */
    orq %rdx, %rax                     /* 32-bit compat (CS=0x23) requires Rip and Rsp < 4 GiB */
    shrq $32, %rax
    jnz 4f
    cmpw $0x23, 0x38(%rcx)             /* CONTEXT::SegCs */
    jne 4f
    movl $0x23, %eax
    jmp 5f
4:
    xorl %eax, %eax
    movw %cs, %ax
5:
    movq %rax, 8(%rsp)                 /* cs */
    movl 0x44(%rcx), %eax
    andl $0x250fd5, %eax               /* CF PF AF ZF SF TF DF OF RF AC ID: what a program may set */
    orl $0x202, %eax                   /* (bit 1, IF) */
    movq %rax, 16(%rsp)                /* rflags */
    xorl %eax, %eax
    movw %ss, %ax
    movq %rax, 32(%rsp)                /* ss */
    movq 0x78(%rcx), %rax
    movq 0x88(%rcx), %rdx
    movq 0x90(%rcx), %rbx
    movq 0xa0(%rcx), %rbp
    movq 0xa8(%rcx), %rsi
    movq 0xb0(%rcx), %rdi
    movq 0xb8(%rcx), %r8
    movq 0xc0(%rcx), %r9
    movq 0xc8(%rcx), %r10
    movq 0xd0(%rcx), %r11
    movq 0xd8(%rcx), %r12
    movq 0xe0(%rcx), %r13
    movq 0xe8(%rcx), %r14
    movq 0xf0(%rcx), %r15
    movq 0x80(%rcx), %rcx
    cmpq $0, 40(%rsp)
    je 6f
    pushq 16(%rsp)
    popfq
6:  iretq
7:  ret
    .globl tt_restore_context_iret_end
tt_restore_context_iret_end:

/* Nt{Get,Set}ContextThread and kernel32's Get/SetThreadContext: impl(h, ctx, tt_self_context *self) with the caller's
 * frame in self (titania.h): the non-volatile registers as the call found them, Rsp = the slot of the return address
 * (where Windows' stub stands at its "syscall"), Rip = the return address (tt_self_context_init makes the address
 * the program sees of it), rax and the volatile registers 0. That is the calling thread's own context as the call
 * returns: read by Get, changed by Set, which then leaves through it (tt_self_context_leave). tt_self_ctx_ret: the
 * "ret" such a context names when ntdll has no system call stubs. With AVX (tt_xstate_avx bit 0) self->ymmh holds the
 * YMM upper halves as the call found them, and the call returns with what is there then (a Set's, or the same): a
 * system call keeps them, the runtime's code between does not (glibc's vzeroupper). */
.macro YMMH op, base
    \op $1, %ymm0, 0x000+\base
    \op $1, %ymm1, 0x010+\base
    \op $1, %ymm2, 0x020+\base
    \op $1, %ymm3, 0x030+\base
    \op $1, %ymm4, 0x040+\base
    \op $1, %ymm5, 0x050+\base
    \op $1, %ymm6, 0x060+\base
    \op $1, %ymm7, 0x070+\base
    \op $1, %ymm8, 0x080+\base
    \op $1, %ymm9, 0x090+\base
    \op $1, %ymm10, 0x0a0+\base
    \op $1, %ymm11, 0x0b0+\base
    \op $1, %ymm12, 0x0c0+\base
    \op $1, %ymm13, 0x0d0+\base
    \op $1, %ymm14, 0x0e0+\base
    \op $1, %ymm15, 0x0f0+\base
.endm
.macro YMMH_LOAD base
    vinsertf128 $1, 0x000+\base, %ymm0, %ymm0
    vinsertf128 $1, 0x010+\base, %ymm1, %ymm1
    vinsertf128 $1, 0x020+\base, %ymm2, %ymm2
    vinsertf128 $1, 0x030+\base, %ymm3, %ymm3
    vinsertf128 $1, 0x040+\base, %ymm4, %ymm4
    vinsertf128 $1, 0x050+\base, %ymm5, %ymm5
    vinsertf128 $1, 0x060+\base, %ymm6, %ymm6
    vinsertf128 $1, 0x070+\base, %ymm7, %ymm7
    vinsertf128 $1, 0x080+\base, %ymm8, %ymm8
    vinsertf128 $1, 0x090+\base, %ymm9, %ymm9
    vinsertf128 $1, 0x0a0+\base, %ymm10, %ymm10
    vinsertf128 $1, 0x0b0+\base, %ymm11, %ymm11
    vinsertf128 $1, 0x0c0+\base, %ymm12, %ymm12
    vinsertf128 $1, 0x0d0+\base, %ymm13, %ymm13
    vinsertf128 $1, 0x0e0+\base, %ymm14, %ymm14
    vinsertf128 $1, 0x0f0+\base, %ymm15, %ymm15
.endm
.macro SELF_CTX_ENTRY name, impl
    .globl \name
    .type \name, @function
\name:
    .cfi_startproc
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    andq $-16, %rsp
    subq $0x610, %rsp                  /* 0x20 home, 0x10 free, tt_self_context (0x4d0 + 0x10 + ymmh 0x100) */
    testb $1, tt_xstate_avx(%rip)
    jz 1f
    YMMH vextractf128, 0x510(%rsp)
1:  leaq 0x30(%rsp), %rax
    SAVE_REGS
    movq $0, 0x80(%rax)
    movq $0, 0x88(%rax)
    movq $0, 0xb8(%rax)
    movq $0, 0xc0(%rax)
    movq (%rbp), %r10
    movq %r10, 0xa0(%rax)
    leaq 8(%rbp), %r10
    movq %r10, 0x98(%rax)
    movq 8(%rbp), %r10
    movq %r10, 0xf8(%rax)
    movq %rax, %r8
    call \impl
    testb $1, tt_xstate_avx(%rip)
    jz 2f
    YMMH_LOAD 0x510(%rsp)
2:  movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc
    .size \name, .-\name
.endm
SELF_CTX_ENTRY tt_NtGetContextThread, tt_nt_get_context_entry
    .globl tt_self_ctx_ret
    .hidden tt_self_ctx_ret
    .set tt_self_ctx_ret, . - 1
SELF_CTX_ENTRY tt_NtSetContextThread, tt_nt_set_context_entry
SELF_CTX_ENTRY tt_GetThreadContext, tt_get_thread_context_entry
SELF_CTX_ENTRY tt_SetThreadContext, tt_set_thread_context_entry

/* Save all 16 caller GP and XMM regs and MXCSR before any C++ prologue into CONTEXT at 0x30(%rsp); keeps %rcx, %rdx intact,
 * passes &CONTEXT in %r8 and caller %rbp in %r9 (ms_abi). */
.macro NT_CONT_PROLOGUE
    .cfi_startproc
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    andq $-16, %rsp
    subq $0x510, %rsp
    movq %rax, 0x30+0x78(%rsp)
    movq %rcx, 0x30+0x80(%rsp)
    movq %rdx, 0x30+0x88(%rsp)
    movq %rbx, 0x30+0x90(%rsp)
    movq %rsi, 0x30+0xa8(%rsp)
    movq %rdi, 0x30+0xb0(%rsp)
    movq %r8,  0x30+0xb8(%rsp)
    movq %r9,  0x30+0xc0(%rsp)
    movq %r10, 0x30+0xc8(%rsp)
    movq %r11, 0x30+0xd0(%rsp)
    movq %r12, 0x30+0xd8(%rsp)
    movq %r13, 0x30+0xe0(%rsp)
    movq %r14, 0x30+0xe8(%rsp)
    movq %r15, 0x30+0xf0(%rsp)
    stmxcsr 0x30+0x34(%rsp)
    movaps %xmm0, 0x30+0x1a0(%rsp)
    movaps %xmm1, 0x30+0x1b0(%rsp)
    movaps %xmm2, 0x30+0x1c0(%rsp)
    movaps %xmm3, 0x30+0x1d0(%rsp)
    movaps %xmm4, 0x30+0x1e0(%rsp)
    movaps %xmm5, 0x30+0x1f0(%rsp)
    movaps %xmm6, 0x30+0x200(%rsp)
    movaps %xmm7, 0x30+0x210(%rsp)
    movaps %xmm8, 0x30+0x220(%rsp)
    movaps %xmm9, 0x30+0x230(%rsp)
    movaps %xmm10, 0x30+0x240(%rsp)
    movaps %xmm11, 0x30+0x250(%rsp)
    movaps %xmm12, 0x30+0x260(%rsp)
    movaps %xmm13, 0x30+0x270(%rsp)
    movaps %xmm14, 0x30+0x280(%rsp)
    movaps %xmm15, 0x30+0x290(%rsp)
    movq (%rbp), %rax
    movq %rax, 0x30+0xa0(%rsp)
    leaq 16(%rbp), %rax
    movq %rax, 0x30+0x98(%rsp)
    movq 8(%rbp), %rax
    movq %rax, 0x30+0xf8(%rsp)
    leaq 0x30(%rsp), %r8
    movq %rbp, %r9
.endm

    .globl tt_NtContinue
    .hidden tt_NtContinue
    .type tt_NtContinue, @function
tt_NtContinue:
    NT_CONT_PROLOGUE
    call tt_nt_continue_c
    movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc

    .globl tt_NtContinueEx
    .type tt_NtContinueEx, @function
tt_NtContinueEx:
    NT_CONT_PROLOGUE
    call tt_nt_continue_ex_c
    movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc

/* void RtlRestoreContext(CONTEXT *ctx, EXCEPTION_RECORD *rec): tt_rtl_restore_context_c(ctx, rec, live). live, the
 * registers at this entry, only for a context without CONTEXT_FLOATING_POINT (0x100008): it keeps the program's. */
    .globl tt_RtlRestoreContext
    .type tt_RtlRestoreContext, @function
tt_RtlRestoreContext:
    .cfi_startproc
    movl 0x30(%rcx), %eax
    notl %eax
    xorl %r8d, %r8d
    testl $0x100008, %eax
    jz tt_rtl_restore_context_c
    .cfi_endproc
    NT_CONT_PROLOGUE
    call tt_rtl_restore_context_c
    .cfi_endproc

/* void RaiseException(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args) */
    .globl tt_RaiseException
    .type tt_RaiseException, @function
tt_RaiseException:
    /* unwind information: a raise from the runtime's own code is walked back to the program (tt_host_call_caller) */
    .cfi_startproc
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    andq $-16, %rsp
    subq $0x6a0, %rsp                  /* CONTEXT at 0x30, its CONTEXT_EX and XSTATE behind it (tt_xstate_raise) */
    leaq 0x30(%rsp), %rax
    SAVE_REGS
    movq (%rbp), %r10
    movq %r10, 0xa0(%rax)
    leaq 16(%rbp), %r10
    movq %r10, 0x98(%rax)
    movq 8(%rbp), %r10
    movq %r10, 0xf8(%rax)
    movq %rax, 0x20(%rsp)
    call tt_raise_exception_impl
    movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc

/* Tail-jumped from a builtin wrapper whose (%rbp) is caller's rbp, 8(%rbp) caller's rip, 16(%rbp) caller's rsp,
 * and all ms_abi callee-saved regs hold caller's values. %rax = state, %r11 = WINAPI handler(state, &caller_ctx). */
    .globl tt_seh_fault_tramp
    .type tt_seh_fault_tramp, @function
tt_seh_fault_tramp:
    .cfi_startproc
    .cfi_def_cfa %rbp, 16
    .cfi_offset %rbp, -16
    .cfi_offset %rip, -8
    andq $-16, %rsp
    subq $0x500, %rsp
    movq %rax, 0x20(%rsp)
    movq %r11, 0x28(%rsp)
    leaq 0x30(%rsp), %rax
    SAVE_REGS
    movq (%rbp), %r10
    movq %r10, 0xa0(%rax)
    leaq 16(%rbp), %r10
    movq %r10, 0x98(%rax)
    movq 8(%rbp), %r10
    movq %r10, 0xf8(%rax)
    movq 0x20(%rsp), %rcx
    movq %rax, %rdx
    call *0x28(%rsp)
    movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc
    .size tt_seh_fault_tramp, . - tt_seh_fault_tramp

/* void _CxxThrowException(void *object, const ThrowInfo *type): raised with the caller's context, so the
 * dispatch starts in the throwing PE frame (src/cxx_eh64.cpp) */
    .globl tt__CxxThrowException
    .type tt__CxxThrowException, @function
tt__CxxThrowException:
    .cfi_startproc
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    andq $-16, %rsp
    subq $0x6a0, %rsp                  /* CONTEXT at 0x30, its CONTEXT_EX and XSTATE behind it (tt_xstate_raise) */
    leaq 0x30(%rsp), %rax
    SAVE_REGS
    movq (%rbp), %r10
    movq %r10, 0xa0(%rax)
    leaq 16(%rbp), %r10
    movq %r10, 0x98(%rax)
    movq 8(%rbp), %r10
    movq %r10, 0xf8(%rax)
    movq %rax, %r8
    call tt_cxx_throw_impl
    movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc
    .size tt__CxxThrowException, . - tt__CxxThrowException

/* TT_SEH_PASS_API exports (titania.h): the caller's context (as RaiseException's) goes on the dispatcher stack while
 * <name>_body runs (tt_seh_host_call_enter), so an exception from the program's callback walks on into the caller. Up to
 * six arguments (5 and 6 copied from the caller's frame, unused ones harmlessly); the return value in rax. */
.macro SEH_PASS name
    .globl \name
    .type \name, @function
\name:
    .cfi_startproc
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    andq $-16, %rsp
    subq $0x510, %rsp                  /* home, arguments 5-6, depth, result; the CONTEXT at 0x40 */
    leaq 0x40(%rsp), %rax
    SAVE_REGS
    movq (%rbp), %r10
    movq %r10, 0xa0(%rax)
    leaq 16(%rbp), %r10
    movq %r10, 0x98(%rax)
    movq 8(%rbp), %r10
    movq %r10, 0xf8(%rax)
    movq %rax, %rcx
    call tt_seh_host_call_enter
    movl %eax, 0x30(%rsp)
    leaq 0x40(%rsp), %rax
    movq 0x80(%rax), %rcx
    movq 0x88(%rax), %rdx
    movq 0xb8(%rax), %r8
    movq 0xc0(%rax), %r9
    movq 0x30(%rbp), %r10
    movq %r10, 0x20(%rsp)
    movq 0x38(%rbp), %r10
    movq %r10, 0x28(%rsp)
    call \name\()_body
    movq %rax, 0x38(%rsp)
    movl 0x30(%rsp), %ecx
    call tt_seh_host_call_leave
    movq 0x38(%rsp), %rax
    movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc
    .size \name, .-\name
.endm
SEH_PASS tt_qsort
SEH_PASS tt_qsort_s
SEH_PASS tt_bsearch
SEH_PASS tt_bsearch_s
SEH_PASS tt__lfind
SEH_PASS tt__lfind_s
SEH_PASS tt__lsearch
SEH_PASS tt__lsearch_s

/* tt_ntb_bridge: a Win32 export that may call a program's hook on an ntdll export (nt_hook_call.h TT_NT_BRIDGE: only
 * while ntdll is patched) saves the Win32 caller's non-volatile registers on the guest stack right below its return
 * address in the layout of kernelbase's kb_ntcall frame (loader.cpp): xmm6-15 at +0, zero pad at +0xa0 (ZERO host or
 * internal pointers on the guest stack), r15..rbp at +0xa8, return address at +0xe8; then switches %rsp to the
 * per-thread host bridge stack (tt_ntb_stack_cur, lazily allocated via tt_ntb_stack_ensure) to run the C++
 * implementation (%rax). When tt_hooked_nt calls kb_ntcall, kb_ntcall switches %rsp back to the guest stack right
 * below the zeroed 0x180-byte guest scratch area [(rec & -16) - 0x1e0 .. rec), so the hook sees zero host ELF frames
 * anywhere on the guest stack and its .pdata walk goes hook -> kernelbase -> Win32 caller. Up to 8 args; return in rax. */
    .globl tt_ntb_bridge
    .type tt_ntb_bridge, @function
tt_ntb_bridge:
    .cfi_startproc
    pushq %rbp
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %rbp, 0
    pushq %rbx
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %rbx, 0
    pushq %rsi
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %rsi, 0
    pushq %rdi
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %rdi, 0
    pushq %r12
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %r12, 0
    pushq %r13
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %r13, 0
    pushq %r14
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %r14, 0
    pushq %r15
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %r15, 0
    subq $0xa8, %rsp
    .cfi_adjust_cfa_offset 0xa8
    movups %xmm6, 0x00(%rsp)
    .cfi_offset %xmm6, -0xf0
    movups %xmm7, 0x10(%rsp)
    .cfi_offset %xmm7, -0xe0
    movups %xmm8, 0x20(%rsp)
    .cfi_offset %xmm8, -0xd0
    movups %xmm9, 0x30(%rsp)
    .cfi_offset %xmm9, -0xc0
    movups %xmm10, 0x40(%rsp)
    .cfi_offset %xmm10, -0xb0
    movups %xmm11, 0x50(%rsp)
    .cfi_offset %xmm11, -0xa0
    movups %xmm12, 0x60(%rsp)
    .cfi_offset %xmm12, -0x90
    movups %xmm13, 0x70(%rsp)
    .cfi_offset %xmm13, -0x80
    movups %xmm14, 0x80(%rsp)
    .cfi_offset %xmm14, -0x70
    movups %xmm15, 0x90(%rsp)
    .cfi_offset %xmm15, -0x60
    movq $0, 0xa0(%rsp)                 /* keep +0xa0 zero: no host/internal pointers on guest stack */
    movq %rsp, %rbx                     /* %rbx = guest rec (preserved across ms_abi call) */
    .cfi_def_cfa_register %rbx
    /* If already running on the host bridge stack (internal bridged call), stay on it */
    movq %fs:tt_ntb_stack_lo@tpoff, %r10
    testq %r10, %r10
    jz .Lntb_alloc_stack
    cmpq %r10, %rbx
    jb .Lntb_check_room
    cmpq %fs:tt_ntb_stack_top@tpoff, %rbx
    jbe .Lntb_host_fallback
.Lntb_check_room:
    movq %fs:tt_ntb_stack_cur@tpoff, %r11
    addq $0x4000, %r10
    cmpq %r10, %r11
    jb .Lntb_guest_fallback
    jmp .Lntb_use_host
.Lntb_alloc_stack:
    /* Cold path (once per thread): lazily allocate the guard-bounded host bridge stack */
    andq $-16, %rsp
    subq $0x30, %rsp
    movq %rax, 0x00(%rsp)
    movq %rcx, 0x08(%rsp)
    movq %rdx, 0x10(%rsp)
    movq %r8,  0x18(%rsp)
    movq %r9,  0x20(%rsp)
    call tt_ntb_stack_ensure
    movq %rax, %r11
    movq 0x00(%rsp), %rax
    movq 0x08(%rsp), %rcx
    movq 0x10(%rsp), %rdx
    movq 0x18(%rsp), %r8
    movq 0x20(%rsp), %r9
    movq %rbx, %rsp
    testq %r11, %r11
    jz .Lntb_guest_fallback
.Lntb_use_host:
    /* Switch %rsp to host bridge stack (%r11, 16-byte aligned) and build tt_ntb_host_frame at %r12 */
    movq %r11, %rsp
    subq $0x30, %rsp
    movq %rsp, %r12
    movq %fs:tt_ntb_frame@tpoff, %r10
    movq %r10, 0x00(%r12)               /* prev_ntb_frame */
    movq %r11, 0x08(%r12)               /* prev_stack_cur */
    movq %fs:tt_ntb_host_rec@tpoff, %r10
    movq %r10, 0x10(%r12)               /* prev_host */
    movq %rbx, 0x18(%r12)               /* guest_rec */
    movq $0,   0x20(%r12)               /* scratch_off = 0 */
    movq $0,   0x28(%r12)
    movq %rbx, %fs:tt_ntb_frame@tpoff
    movq %r12, %fs:tt_ntb_host_rec@tpoff
    /* Zero [(%rbx & -16) - 0x1e0 .. %rbx) on guest stack (0x180 guest scratch + 0x60 kb_ntcall args/shadow)
     * so zero stale host ELF return addresses from earlier non-bridged calls remain on the guest stack. */
    movq %rbx, %r13
    andq $-16, %r13
    subq $0x1e0, %r13
    xorl %r14d, %r14d
1:  movq %r14, (%r13)
    addq $8, %r13
    cmpq %rbx, %r13
    jb 1b
    jmp .Lntb_call
.Lntb_host_fallback:
    /* Already on host bridge stack: keep outer guest_rec and inherit prev_host->scratch_off so
     * nested bridged calls never overwrite the outer call's live GuestScratch. */
    andq $-16, %rsp
    subq $0x30, %rsp
    movq %rsp, %r12
    movq %fs:tt_ntb_frame@tpoff, %r10
    movq %r10, 0x00(%r12)
    movq %fs:tt_ntb_stack_cur@tpoff, %r11
    movq %r11, 0x08(%r12)
    movq %fs:tt_ntb_host_rec@tpoff, %r11
    movq %r11, 0x10(%r12)
    andq $-2, %r10
    movq %r10, 0x18(%r12)
    xorl %r10d, %r10d
    testq %r11, %r11
    jz 2f
    movl 0x20(%r11), %r10d
2:  movq %r10, 0x20(%r12)
    movq $0,   0x28(%r12)
    movq %r12, %fs:tt_ntb_host_rec@tpoff
    jmp .Lntb_call
.Lntb_guest_fallback:
    /* Running on guest stack (OOM or < 16 KiB host bridge stack left): guest_rec = NULL so
     * tt_ntb_frames_left pops via frame_left(hf, sp), and mask tt_ntb_frame with bit 0 so
     * tt_ntb_live() returns NULL (kb_ntcall stays on current stack instead of pivoting rsp). */
    andq $-16, %rsp
    subq $0x30, %rsp
    movq %rsp, %r12
    movq %fs:tt_ntb_frame@tpoff, %r10
    movq %r10, 0x00(%r12)
    movq %fs:tt_ntb_stack_cur@tpoff, %r11
    movq %r11, 0x08(%r12)
    movq %fs:tt_ntb_host_rec@tpoff, %r11
    movq %r11, 0x10(%r12)
    movq $0,   0x18(%r12)
    movq $0,   0x20(%r12)
    movq $0,   0x28(%r12)
    testq %r10, %r10
    jz 2f
    orq $1, %r10
    movq %r10, %fs:tt_ntb_frame@tpoff
2:  movq %r12, %fs:tt_ntb_host_rec@tpoff
.Lntb_call:
    subq $0x40, %rsp                   /* home, arguments 5-8 (the caller's, past its home area at +0xf0) */
    movq 0x110(%rbx), %r10
    movq %r10, 0x20(%rsp)
    movq 0x118(%rbx), %r10
    movq %r10, 0x28(%rsp)
    movq 0x120(%rbx), %r10
    movq %r10, 0x30(%rsp)
    movq 0x128(%rbx), %r10
    movq %r10, 0x38(%rsp)
    call *%rax                         /* ms_abi: keeps rbx, r12, and xmm6-15 */
    .globl tt_ntb_bridge_ret
tt_ntb_bridge_ret:
    movq 0x00(%r12), %r10
    movq %r10, %fs:tt_ntb_frame@tpoff
    movq 0x10(%r12), %r10
    movq %r10, %fs:tt_ntb_host_rec@tpoff
    cmpl $0, %fs:tt_ntb_fiber_parked@tpoff
    jne 3f
    testq %r10, %r10
    movq 0x08(%r12), %r10
    cmovzq %fs:tt_ntb_stack_top@tpoff, %r10
    movq %r10, %fs:tt_ntb_stack_cur@tpoff
3:  movq %rbx, %rsp
    .cfi_def_cfa_register %rsp
    movups 0x00(%rsp), %xmm6
    .cfi_restore %xmm6
    movups 0x10(%rsp), %xmm7
    .cfi_restore %xmm7
    movups 0x20(%rsp), %xmm8
    .cfi_restore %xmm8
    movups 0x30(%rsp), %xmm9
    .cfi_restore %xmm9
    movups 0x40(%rsp), %xmm10
    .cfi_restore %xmm10
    movups 0x50(%rsp), %xmm11
    .cfi_restore %xmm11
    movups 0x60(%rsp), %xmm12
    .cfi_restore %xmm12
    movups 0x70(%rsp), %xmm13
    .cfi_restore %xmm13
    movups 0x80(%rsp), %xmm14
    .cfi_restore %xmm14
    movups 0x90(%rsp), %xmm15
    .cfi_restore %xmm15
    addq $0xa8, %rsp
    .cfi_adjust_cfa_offset -0xa8
    popq %r15
    .cfi_adjust_cfa_offset -8
    popq %r14
    .cfi_adjust_cfa_offset -8
    popq %r13
    .cfi_adjust_cfa_offset -8
    popq %r12
    .cfi_adjust_cfa_offset -8
    popq %rdi
    .cfi_adjust_cfa_offset -8
    popq %rsi
    .cfi_adjust_cfa_offset -8
    popq %rbx
    .cfi_adjust_cfa_offset -8
    popq %rbp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size tt_ntb_bridge, .-tt_ntb_bridge

/* Tail of kernelbase.dll's kb_ntcall (loader.cpp): jumped to via kernelbase .data+KB_DATA_PTRS_OFF
 * after call [rip + iat_slot] returns. Restores host rsp from tt_ntb_host_rec->kb_host_rsp when
 * kb_ntcall pivoted onto the guest stack (tt_ntb_host_rec->guest_rec == rbp), or uses rbp directly
 * when kb_ntcall stayed on its caller's stack (live == NULL); then restores host xmm6-15 and GP
 * non-volatiles and returns rax (NTSTATUS) to tt_hooked_nt. */
    .globl tt_kb_ntcall_ret
    .type tt_kb_ntcall_ret, @function
tt_kb_ntcall_ret:
    .cfi_startproc
    movq %rbp, %rcx
    movq %fs:tt_ntb_host_rec@tpoff, %rdx
    testq %rdx, %rdx
    jz 1f
    cmpq 0x18(%rdx), %rbp
    jne 1f
    movq 0x28(%rdx), %rcx
    movq $0, 0x28(%rdx)
1:  movq %rcx, %rsp
    movups 0x00(%rsp), %xmm6
    .cfi_restore %xmm6
    movups 0x10(%rsp), %xmm7
    .cfi_restore %xmm7
    movups 0x20(%rsp), %xmm8
    .cfi_restore %xmm8
    movups 0x30(%rsp), %xmm9
    .cfi_restore %xmm9
    movups 0x40(%rsp), %xmm10
    .cfi_restore %xmm10
    movups 0x50(%rsp), %xmm11
    .cfi_restore %xmm11
    movups 0x60(%rsp), %xmm12
    .cfi_restore %xmm12
    movups 0x70(%rsp), %xmm13
    .cfi_restore %xmm13
    movups 0x80(%rsp), %xmm14
    .cfi_restore %xmm14
    movups 0x90(%rsp), %xmm15
    .cfi_restore %xmm15
    addq $0xa8, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
    popq %rbp
    ret
    .cfi_endproc
    .size tt_kb_ntcall_ret, .-tt_kb_ntcall_ret

/* void RtlRaiseException(EXCEPTION_RECORD *rec) */
    .globl tt_RtlRaiseException
    .type tt_RtlRaiseException, @function
tt_RtlRaiseException:
    .cfi_startproc      /* as tt_RaiseException */
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    andq $-16, %rsp
    subq $0x6a0, %rsp                  /* CONTEXT at 0x30, its CONTEXT_EX and XSTATE behind it (tt_xstate_raise) */
    leaq 0x30(%rsp), %rax
    SAVE_REGS
    movq (%rbp), %r10
    movq %r10, 0xa0(%rax)
    leaq 16(%rbp), %r10
    movq %r10, 0x98(%rax)
    movq 8(%rbp), %r10
    movq %r10, 0xf8(%rax)
    movq %rax, %rdx
    call tt_rtl_raise_impl
    movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc

/* void RtlUnwindEx(PVOID frame, PVOID ip, EXCEPTION_RECORD *rec, PVOID retval, CONTEXT *ctx, void *hist) */
    .globl tt_RtlUnwindEx
    .type tt_RtlUnwindEx, @function
tt_RtlUnwindEx:
    .cfi_startproc      /* as tt_RtlRaiseException: lets host_raise_caller unwind out of direct __C_specific_handler calls */
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    andq $-16, %rsp
    subq $0x510, %rsp
    leaq 0x40(%rsp), %rax
    SAVE_REGS
    movq (%rbp), %r10
    movq %r10, 0xa0(%rax)
    leaq 16(%rbp), %r10
    movq %r10, 0x98(%rax)
    movq 8(%rbp), %r10
    movq %r10, 0xf8(%rax)
    movq 0x30(%rbp), %r10
    movq %r10, 0x20(%rsp)
    movq 0x38(%rbp), %r10
    movq %r10, 0x28(%rsp)
    movq %rax, 0x30(%rsp)
    call tt_rtl_unwind_impl
    movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc

/* void RtlUnwind(PVOID frame, PVOID ip, EXCEPTION_RECORD *rec, PVOID retval) */
    .globl tt_RtlUnwind
    .type tt_RtlUnwind, @function
tt_RtlUnwind:
    .cfi_startproc
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    andq $-16, %rsp
    subq $0x510, %rsp
    leaq 0x40(%rsp), %rax
    SAVE_REGS
    movq (%rbp), %r10
    movq %r10, 0xa0(%rax)
    leaq 16(%rbp), %r10
    movq %r10, 0x98(%rax)
    movq 8(%rbp), %r10
    movq %r10, 0xf8(%rax)
    movq $0, 0x20(%rsp)
    movq $0, 0x28(%rsp)
    movq %rax, 0x30(%rsp)
    call tt_rtl_unwind_impl
    movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc

/* void longjmp(jmp_buf, int), the builtin CRT's: its caller's context, taken as RtlUnwind takes it, for the unwind to
 * the setjmp frame (seh.cpp tt_longjmp_c): the walk starts in the program's frame, not in host code */
    .globl tt_longjmp
    .type tt_longjmp, @function
tt_longjmp:
    .cfi_startproc
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    andq $-16, %rsp
    subq $0x510, %rsp
    leaq 0x40(%rsp), %rax
    SAVE_REGS
    movq (%rbp), %r10
    movq %r10, 0xa0(%rax)
    leaq 16(%rbp), %r10
    movq %r10, 0x98(%rax)
    movq 8(%rbp), %r10
    movq %r10, 0xf8(%rax)
    movq %rax, %r8                     /* ms_abi: buf, v, ctx */
    call tt_longjmp_c
    ud2
    .cfi_endproc

/* ntdll!KiUserExceptionDispatcher: entered from the fault handler (by rewriting the signal frame; seh.cpp) with
 * Windows' layout, the CONTEXT at rsp (16-byte aligned) and the EXCEPTION_RECORD at rsp + 0x4f0. SysV C call.
 * Its unwind information (DWARF: the host's walkers, gdb) leads into the faulting frame through the CONTEXT, as
 * Windows' (a machine frame) and Wine's do: CFA = the CONTEXT's Rsp, rip and the non-volatile registers from it. It
 * is a signal frame: the faulting Rip is no return address. (Builtin code has no .pdata: a program's
 * RtlVirtualUnwind continues at host frames as seh.cpp's header describes.) */
    .globl tt_KiUserExceptionDispatcher
    .type tt_KiUserExceptionDispatcher, @function
tt_KiUserExceptionDispatcher:
    .cfi_startproc
    .cfi_signal_frame
    .cfi_escape 0x0f,0x04,0x77,0x98,0x01,0x06   /* DW_CFA_def_cfa_expression: [rsp + 0x98] (Rsp) */
    .cfi_escape 0x10,0x10,0x03,0x77,0xf8,0x01   /* DW_CFA_expression rip: rsp + 0xf8 */
    .cfi_escape 0x10,0x03,0x03,0x77,0x90,0x01   /* rbx: rsp + 0x90 */
    .cfi_escape 0x10,0x06,0x03,0x77,0xa0,0x01   /* rbp: rsp + 0xa0 */
    .cfi_escape 0x10,0x04,0x03,0x77,0xa8,0x01   /* rsi: rsp + 0xa8 */
    .cfi_escape 0x10,0x05,0x03,0x77,0xb0,0x01   /* rdi: rsp + 0xb0 */
    .cfi_escape 0x10,0x0c,0x03,0x77,0xd8,0x01   /* r12: rsp + 0xd8 */
    .cfi_escape 0x10,0x0d,0x03,0x77,0xe0,0x01   /* r13: rsp + 0xe0 */
    .cfi_escape 0x10,0x0e,0x03,0x77,0xe8,0x01   /* r14: rsp + 0xe8 */
    .cfi_escape 0x10,0x0f,0x03,0x77,0xf0,0x01   /* r15: rsp + 0xf0 */
    cld
    leaq 0x4f0(%rsp), %rdi
    movq %rsp, %rsi
    call tt_dispatch_signal
    ud2
    .cfi_endproc

/* In-image RtlDispatchException target called via `E8 rel32` from x64 ntdll!KiUserExceptionDispatcher:
 * Win64 ABI on entry (RCX = ExceptionRecord, RDX = Context, [rsp] = return address, [rsp+8] = Context,
 * rsp % 16 == 8). Aligns RSP to 16 bytes for the SysV C call into tt_dispatch_signal. */
    .globl tt_RtlDispatchException
    .type tt_RtlDispatchException, @function
tt_RtlDispatchException:
    .cfi_startproc
    .cfi_signal_frame
    cld
    subq $8, %rsp
    .cfi_escape 0x0f,0x04,0x77,0xa8,0x01,0x06   /* DW_CFA_def_cfa_expression: [rsp + 0xa8] (Context.Rsp at rsp+0x10+0x98) */
    .cfi_escape 0x10,0x10,0x03,0x77,0x88,0x02   /* DW_CFA_expression rip: rsp + 0x108 */
    .cfi_escape 0x10,0x03,0x03,0x77,0xa0,0x01   /* rbx: rsp + 0xa0 */
    .cfi_escape 0x10,0x06,0x03,0x77,0xb0,0x01   /* rbp: rsp + 0xb0 */
    .cfi_escape 0x10,0x04,0x03,0x77,0xb8,0x01   /* rsi: rsp + 0xb8 */
    .cfi_escape 0x10,0x05,0x03,0x77,0xc0,0x01   /* rdi: rsp + 0xc0 */
    .cfi_escape 0x10,0x0c,0x03,0x77,0xe8,0x01   /* r12: rsp + 0xe8 */
    .cfi_escape 0x10,0x0d,0x03,0x77,0xf0,0x01   /* r13: rsp + 0xf0 */
    .cfi_escape 0x10,0x0e,0x03,0x77,0xf8,0x01   /* r14: rsp + 0xf8 */
    .cfi_escape 0x10,0x0f,0x03,0x77,0x80,0x02   /* r15: rsp + 0x100 */
    movq %rcx, %rdi
    movq %rdx, %rsi
    call tt_dispatch_signal
    ud2
    .cfi_endproc

/* Jump to KiUserExceptionDispatcher (or an inline hook on it) from NtRaiseException/RtlRaiseException
 * with Windows x64 entry state: %rsp = &ff.ctx (16-byte aligned), %r12 = ctx.R12. */
    .globl tt_jump_kued
    .type tt_jump_kued, @function
tt_jump_kued:
    movq %rdx, %r12
    movq %rsi, %rsp
    jmpq *%rdi
    .globl tt_jump_kued_end
tt_jump_kued_end:

/* SIGTRAP from the kernel (seh.cpp tt_trap_handler, util/sig_entry.h tt_sig_top): notes its ucontext first, for the signals that come into
 * the handler. Up to tt_trap_noted %rdx is that ucontext (tt_sig_wait). */
    .globl tt_trap_entry, tt_trap_noted
    .type tt_trap_entry, @function
tt_trap_entry:
    .cfi_startproc
    movq 16(%rdx), %rax                /* uc_stack.ss_sp */
    movq 32(%rdx), %r8                 /* ss_size: tt_sig_top_of */
    cmpq $0xffc0, %r8
    jne tt_trap_noted
    movabsq $0x6B63615453676953, %r9
    cmpq %r9, 8(%rax,%r8)
    jne tt_trap_noted
    movq 56(%rax,%r8), %rcx            /* the one this one interrupted, for the end */
    movq %rdx, 56(%rax,%r8)
tt_trap_noted:
    jmp tt_trap_handler
    .cfi_endproc
/* void tt_trap_go(ucontext_t *uc, tt_sig_top *top): out of SIGTRAP's handler to tt_trap_target with uc's registers, as rt_sigreturn does it.
 * Returns when a signal waits (uc_link). A signal in here goes to rt_sigreturn instead (tt_sig_wait), with uc in %rdi, from tt_trap_go_sp on in
 * %rsp: until the last instruction nothing at uc or above may be below the stack pointer. */
    .globl tt_trap_go, tt_trap_go_sp, tt_trap_go_end
    .type tt_trap_go, @function
tt_trap_go:
    cmpq $0, 8(%rdi)
    jne 1f
    movq 224(%rdi), %rcx               /* fpregs, all the parts the kernel saved: _fpx_sw_bytes.xfeatures */
    movl 472(%rcx), %eax
    movl 476(%rcx), %edx
    xrstor64 (%rcx)
    pushq 176(%rdi)
    popfq
    movq 40(%rdi), %r8
    movq 48(%rdi), %r9
    movq 56(%rdi), %r10
    movq 64(%rdi), %r11
    movq 72(%rdi), %r12
    movq 80(%rdi), %r13
    movq 88(%rdi), %r14
    movq 96(%rdi), %r15
    movq 120(%rdi), %rbp
    movq 128(%rdi), %rbx
    movq 136(%rdi), %rdx
    movq 144(%rdi), %rax
    movq 152(%rdi), %rcx
    movq %rdi, %rsp
tt_trap_go_sp:
    movq 104(%rsp), %rdi
    movq $0, 56(%rsi)
    movq 112(%rsp), %rsi
    movq 160(%rsp), %rsp
tt_trap_go_end:
    jmpq *%fs:tt_trap_target@tpoff
1:  ret

/* Off-signal trampoline for __fastfail (int 0x29) when a debugger is attached: %rsp = &ff.ctx. */
    .globl tt_fastfail_trampoline
    .type tt_fastfail_trampoline, @function
tt_fastfail_trampoline:
    cld
    leaq 0x4f0(%rsp), %rdi
    movq %rsp, %rsi
    call tt_fastfail_dispatch
    ud2

/* MS x64 _JUMP_BUFFER: Frame Rbx Rsp Rbp Rsi Rdi R12-R15 Rip MxCsr FpCsr Spare Xmm6-15 */
    .globl tt__setjmp
    .type tt__setjmp, @function
tt__setjmp:
    movq %rdx, 0x00(%rcx)
    movq %rbx, 0x08(%rcx)
    leaq 8(%rsp), %rax
    movq %rax, 0x10(%rcx)
    movq %rbp, 0x18(%rcx)
    movq %rsi, 0x20(%rcx)
    movq %rdi, 0x28(%rcx)
    movq %r12, 0x30(%rcx)
    movq %r13, 0x38(%rcx)
    movq %r14, 0x40(%rcx)
    movq %r15, 0x48(%rcx)
    movq (%rsp), %rax
    movq %rax, 0x50(%rcx)
    stmxcsr 0x58(%rcx)
    fnstcw 0x5c(%rcx)
    movdqu %xmm6,  0x60(%rcx)
    movdqu %xmm7,  0x70(%rcx)
    movdqu %xmm8,  0x80(%rcx)
    movdqu %xmm9,  0x90(%rcx)
    movdqu %xmm10, 0xa0(%rcx)
    movdqu %xmm11, 0xb0(%rcx)
    movdqu %xmm12, 0xc0(%rcx)
    movdqu %xmm13, 0xd0(%rcx)
    movdqu %xmm14, 0xe0(%rcx)
    movdqu %xmm15, 0xf0(%rcx)
    xorl %eax, %eax
    ret

    .globl tt_longjmp_raw
    .type tt_longjmp_raw, @function
tt_longjmp_raw:                        /* (seh.cpp tt_longjmp: Winsock records first) */
    cmpb $0, %fs:tt_pe_new@tpoff       /* (seh.cpp pe_look) */
    jne 2f
    movl %edx, %eax
    testl %eax, %eax
    jnz 1f
    movl $1, %eax
1:  movq 0x08(%rcx), %rbx
    movq 0x18(%rcx), %rbp
    movq 0x20(%rcx), %rsi
    movq 0x28(%rcx), %rdi
    movq 0x30(%rcx), %r12
    movq 0x38(%rcx), %r13
    movq 0x40(%rcx), %r14
    movq 0x48(%rcx), %r15
    ldmxcsr 0x58(%rcx)
    fldcw 0x5c(%rcx)
    movdqu 0x60(%rcx), %xmm6
    movdqu 0x70(%rcx), %xmm7
    movdqu 0x80(%rcx), %xmm8
    movdqu 0x90(%rcx), %xmm9
    movdqu 0xa0(%rcx), %xmm10
    movdqu 0xb0(%rcx), %xmm11
    movdqu 0xc0(%rcx), %xmm12
    movdqu 0xd0(%rcx), %xmm13
    movdqu 0xe0(%rcx), %xmm14
    movdqu 0xf0(%rcx), %xmm15
    movq 0x10(%rcx), %rsp
    jmp *0x50(%rcx)
2:  ret
    .globl tt_longjmp_raw_end
tt_longjmp_raw_end:



/* USHORT RtlCaptureStackBackTrace(ULONG skip, ULONG n, void **frames, ULONG *hash): the caller's context
 * (registers as at the call, Rip = return address, Rsp = after the return) -> tt_backtrace_from */
    .globl tt_RtlCaptureStackBackTrace
    .type tt_RtlCaptureStackBackTrace, @function
tt_RtlCaptureStackBackTrace:
    .cfi_startproc
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    andq $-16, %rsp
    subq $0x520, %rsp                  /* shadow 0x20, 5th arg 0x20, CONTEXT at 0x30 (16-aligned), saved args 0x500..0x51f */
    movq %rcx, 0x500(%rsp)
    movq %rdx, 0x508(%rsp)
    movq %r8,  0x510(%rsp)
    movq %r9,  0x518(%rsp)
    leaq 0x30(%rsp), %rcx
    call tt_RtlCaptureContext
    movq (%rbp), %rax
    movq %rax, 0x30+0xa0(%rsp)         /* Rbp */
    movq 8(%rbp), %rax
    movq %rax, 0x30+0xf8(%rsp)         /* Rip */
    leaq 16(%rbp), %rax
    movq %rax, 0x30+0x98(%rsp)         /* Rsp */
    leaq 0x30(%rsp), %rcx
    movl 0x500(%rsp), %edx
    movl 0x508(%rsp), %r8d
    movq 0x510(%rsp), %r9
    movq 0x518(%rsp), %rax
    movq %rax, 0x20(%rsp)
    call tt_backtrace_from
    movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc
    .size tt_RtlCaptureStackBackTrace, . - tt_RtlCaptureStackBackTrace

/* FARPROC tt_gpa_wine_entry(HMODULE, LPCSTR): GetProcAddress's wine-name path (loader_api.cpp), reached by a tail
 * call, so the registers are GetProcAddress's caller's: its context (Rip = return address, Rsp = after the
 * return) -> tt_gpa_wine(h, name, &context), which walks the frames above a GetProcAddress hook.
 * Re-aligns rsp explicitly: inline API hooks (AION 2) can enter GetProcAddress with rsp 0 mod 16, where a fixed
 * subq $0x508 leaves CONTEXT 8-byte aligned and faults fxsave in RtlCaptureContext. */
    .globl tt_gpa_wine_entry
    .type tt_gpa_wine_entry, @function
tt_gpa_wine_entry:
    .cfi_startproc
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    andq $-16, %rsp
    subq $0x510, %rsp                  /* shadow 0x20, CONTEXT at 0x30 (16-aligned), saved args 0x500..0x50f */
    movq %rcx, 0x500(%rsp)
    movq %rdx, 0x508(%rsp)
    leaq 0x30(%rsp), %rcx
    call tt_RtlCaptureContext
    movq (%rbp), %rax
    movq %rax, 0x30+0xa0(%rsp)         /* Rbp */
    movq 8(%rbp), %rax
    movq %rax, 0x30+0xf8(%rsp)         /* Rip */
    leaq 16(%rbp), %rax
    movq %rax, 0x30+0x98(%rsp)         /* Rsp */
    movq 0x500(%rsp), %rcx
    movq 0x508(%rsp), %rdx
    leaq 0x30(%rsp), %r8
    call tt_gpa_wine
    movq %rbp, %rsp
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc
    .size tt_gpa_wine_entry, . - tt_gpa_wine_entry

.macro GPA_CMPB imm, mem, fallback
99: cmpb \imm, \mem
    .pushsection tt_peek_table,"aR"
    .balign 4
    .long 99b - .
    .long \fallback - .
    .popsection
.endm

/* FARPROC WINAPI tt_gpa_entry64(HMODULE rcx, LPCSTR rdx): GetProcAddress (loader_api.cpp): gated opengl32
 * names starting with "wglWine" go to tt_gpa_wine_entry with the caller's registers; public Wine APIs and
 * everything else go to tt_GetProcAddress. Byte compares: the name may end at the end of a page; tt_peek_table
 * catches unreadable pointers or page-edge faults and forwards to tt_GetProcAddress -> gpa_slow.
 * Needed because -mincoming-stack-boundary=3 prevents musttail. */
    .globl tt_gpa_entry64
    .type tt_gpa_entry64, @function
tt_gpa_entry64:
    movq %rdx, %rax
    shrq $16, %rax
    jz .Lgpa64_fallback                /* an ordinal */
    movq %rdx, %rax
    GPA_CMPB $'w', (%rax), .Lgpa64_fallback     /* "wglWine": Proton's GL dmabuf channel (opengl32) */
    jne .Lgpa64_fallback
    GPA_CMPB $'g', 1(%rax), .Lgpa64_fallback
    jne .Lgpa64_fallback
    GPA_CMPB $'l', 2(%rax), .Lgpa64_fallback
    jne .Lgpa64_fallback
    GPA_CMPB $'W', 3(%rax), .Lgpa64_fallback
    jne .Lgpa64_fallback
    GPA_CMPB $'i', 4(%rax), .Lgpa64_fallback
    jne .Lgpa64_fallback
    GPA_CMPB $'n', 5(%rax), .Lgpa64_fallback
    jne .Lgpa64_fallback
    GPA_CMPB $'e', 6(%rax), .Lgpa64_fallback
    je tt_gpa_wine_entry
.Lgpa64_fallback:
    jmp tt_GetProcAddress

/* ntdll!__chkstk (x86-64): RAX = stack frame size to probe before caller's `sub rsp, rax`.
 * Probes every 4096-byte page from caller's RSP down to max(0, RSP - RAX) without modifying
 * memory or RSP, preserving all registers (RAX, RCX, RDX, R8-R11, etc.) and RFLAGS.
 * Faults in [tt___chkstk, tt___chkstk_end) are classified directly by seh.cpp's fault_handler:
 * PAGE_GUARD (vm == 1) lifts and retries; stack_guard / fiber guard / unmapped faults unwind
 * the small prologue frame here and raise STATUS_STACK_OVERFLOW / STATUS_ACCESS_VIOLATION at
 * the caller's return address with all registers restored. */
    .globl tt___chkstk
    .globl tt___chkstk_p1
    .globl tt___chkstk_p2
    .globl tt___chkstk_p3
    .globl tt___chkstk_u1
    .globl tt___chkstk_u2
    .globl tt___chkstk_u3
    .globl tt___chkstk_end
    .type tt___chkstk, @function
tt___chkstk:
    .cfi_startproc
    pushfq
    .cfi_adjust_cfa_offset 8
tt___chkstk_p1:
    pushq %r10
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %r10, 0
tt___chkstk_p2:
    pushq %r11
    .cfi_adjust_cfa_offset 8
    .cfi_rel_offset %r11, 0
tt___chkstk_p3:
    leaq 32(%rsp), %r11                /* caller's RSP before call */
    movq %r11, %r10
    subq %rax, %r10                    /* target = caller_rsp - rax */
    jae 1f
    xorl %r10d, %r10d                  /* underflow (rax > caller_rsp): clamp to 0 */
1:
    andq $-4096, %r11
    andq $-4096, %r10
    cmpq %r11, %r10
    jae 4f                             /* same page (or rax == 0): nothing to probe */
3:
    subq $4096, %r11
    testb $0, (%r11)
    cmpq %r10, %r11
    ja 3b
4:
    popq %r11
    .cfi_adjust_cfa_offset -8
    .cfi_restore %r11
tt___chkstk_u1:
    popq %r10
    .cfi_adjust_cfa_offset -8
    .cfi_restore %r10
tt___chkstk_u2:
    popfq
    .cfi_adjust_cfa_offset -8
tt___chkstk_u3:
    ret
    .cfi_endproc
tt___chkstk_end:

/* Topic 525: host-syscall-stack trampoline entered from seh.cpp's fault_handler via tt_manual_builtin_fault when a
 * hand-mapped x64 builtin copy executes `jmp qword ptr [rip + disp]` through a sentinel slot in .data.
 * Entry: %rsp points to a 16-byte-aligned 64-byte manual_builtin_frame {slot, pad0, rip, cs, rflags, rsp, ss, pad1}.
 * Saves all 9 SysV volatile GPRs + XMM0..15/x87/MXCSR (fxsave on 16-byte-aligned stack), calls tt_fill_manual_builtin(f)
 * in normal thread context, restores every register and returns to f->rip (resolved host target, or original jmp_rip to
 * raise real Windows SEH #GP on failure) via iretq with zero red-zone reads and zero bytes written to the guest stack. */
    .globl tt_manual_builtin_tramp
    .type tt_manual_builtin_tramp, @function
tt_manual_builtin_tramp:
    .cfi_startproc
    pushq %rbp                         /* [rbp] = guest rbp; manual_builtin_frame *f is at 8(%rbp) */
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    pushq %rax                         /* -8(%rbp)  */
    pushq %rcx                         /* -16(%rbp) */
    pushq %rdx                         /* -24(%rbp) */
    pushq %rsi                         /* -32(%rbp) */
    pushq %rdi                         /* -40(%rbp) */
    pushq %r8                          /* -48(%rbp) */
    pushq %r9                          /* -56(%rbp) */
    pushq %r10                         /* -64(%rbp) */
    pushq %r11                         /* -72(%rbp) */
    andq $-16, %rsp                    /* guarantee 16-byte alignment for fxsave and SysV call */
    subq $0x200, %rsp
    fxsave (%rsp)
    cld
    pushfq
    andq $~0x4000, (%rsp)              /* clear current RFLAGS.NT before iretq */
    popfq
    leaq 8(%rbp), %rdi                 /* arg1: manual_builtin_frame *f */
    call tt_fill_manual_builtin
    fxrstor (%rsp)
    leaq -72(%rbp), %rsp               /* back to saved r11 (no red-zone dependency) */
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    popq %rbp
    .cfi_restore %rbp
    .cfi_def_cfa %rsp, 8
    addq $16, %rsp                     /* point %rsp at f->rip (40-byte iretq frame) */
    iretq
    .cfi_endproc
#else   /* ======================================================================= i386 */
/*
 * x86: stdcall entry points that capture their caller's context and continue in C.
 * CONTEXT offsets: Edi 0x9c Esi 0xa0 Ebx 0xa4 Edx 0xa8 Ecx 0xac Eax 0xb0 Ebp 0xb4 Eip 0xb8
 *                  SegCs 0xbc EFlags 0xc0 Esp 0xc4 SegSs 0xc8, segments Gs 0x8c Fs 0x90 Es 0x94 Ds 0x98
 */
    .text

/* fill the CONTEXT at %eax with the current registers (Eip/Esp are fixed up by the caller);
 * clobbers %ecx */
.macro SAVE32 cfi=0
    movl $0x10007, 0x00(%eax)          /* CONTEXT_FULL */
    movl %edi, 0x9c(%eax)
    movl %esi, 0xa0(%eax)
    movl %ebx, 0xa4(%eax)
    movl %edx, 0xa8(%eax)
    movl %ebp, 0xb4(%eax)
    pushfl
.if \cfi
    .cfi_adjust_cfa_offset 4
.endif
    popl 0xc0(%eax)
.if \cfi
    .cfi_adjust_cfa_offset -4
.endif
    movl $0, %ecx                      /* (not xorl: RtlCaptureContext leaves the caller's flags alone, as Windows') */
    movw %cs, %cx;  movl %ecx, 0xbc(%eax)
    movw %ss, %cx;  movl %ecx, 0xc8(%eax)
    movw %ds, %cx;  movl %ecx, 0x98(%eax)
    movw %es, %cx;  movl %ecx, 0x94(%eax)
    /* Windows' TEB and data selectors (WOW64: 0x53, 0x2b), not the host's TLS ones (0x6b, 0x63): nothing loads a
     * CONTEXT's FS/GS back, GetThreadSelectorEntry knows 0x53 */
    movl $0x53, 0x90(%eax)
    movl $0x2b, 0x8c(%eax)
.endm

/* void WINAPI tt_capture_context_self(CONTEXT *): the runtime's own capture, as if it returned to its caller
 * (GetThreadContext of the current thread, StackWalk's: host callers keep no EBP frame) */
    .globl tt_capture_context_self
    .type tt_capture_context_self, @function
tt_capture_context_self:
    pushl %eax
    movl 8(%esp), %eax
    movl %ecx, 0xac(%eax)
    popl %ecx                          /* the caller's eax */
    movl %ecx, 0xb0(%eax)
    pushl %ecx
    SAVE32
    movl 0xac(%eax), %ecx              /* restore ecx */
    movl 4(%esp), %edx
    movl %edx, 0xb8(%eax)              /* Eip: the return address */
    leal 12(%esp), %edx
    movl %edx, 0xc4(%eax)              /* Esp after "ret 4" */
    movl 0xa8(%eax), %edx
    popl %eax
    ret $4

/* void WINAPI RtlCaptureContext(CONTEXT *): Windows' i386 one reports the caller's caller through the caller's EBP
 * frame (Ebp [ebp], Eip [ebp+4], Esp ebp+8; Win11 WOW64), stores 16-bit segment selectors (preserving upper 16 bits
 * of each Seg* field; bug: FS and GS were the host's 0x6b and 0x63), and leaves EFLAGS alone. */
    .globl tt_RtlCaptureContext
    .type tt_RtlCaptureContext, @function
tt_RtlCaptureContext:
    pushl %eax
    movl 8(%esp), %eax
    movl %ecx, 0xac(%eax)
    popl %ecx                          /* the caller's eax */
    movl %ecx, 0xb0(%eax)
    pushl %ecx
    movl $0x10007, 0x00(%eax)          /* CONTEXT_FULL */
    movl %edi, 0x9c(%eax)
    movl %esi, 0xa0(%eax)
    movl %ebx, 0xa4(%eax)
    movl %edx, 0xa8(%eax)
    pushfl
    popl 0xc0(%eax)
    movw %cs, 0xbc(%eax)
    movw %ss, 0xc8(%eax)
    movw %ds, 0x98(%eax)
    movw %es, 0x94(%eax)
    movw $0x53, 0x90(%eax)             /* Windows' TEB and data selectors, as SAVE32's */
    movw $0x2b, 0x8c(%eax)
    movl 0(%ebp), %ecx;  movl %ecx, 0xb4(%eax)
    movl 4(%ebp), %ecx;  movl %ecx, 0xb8(%eax)
    leal 8(%ebp), %ecx;  movl %ecx, 0xc4(%eax)
    movl 0xac(%eax), %ecx              /* restore ecx */
    popl %eax
    ret $4

/* the same through iretl (TF/RF in EFlags: the trap comes after the first instruction at Eip) */
    .globl tt_restore_context32_iret
    .type tt_restore_context32_iret, @function
tt_restore_context32_iret:
    movl 4(%esp), %eax
    pushfl
    andl $~0x4000, (%esp)              /* clear current EFLAGS.NT: iretl with NT=1 raises #GP(0) in ring 3 */
    popfl
    movl 0xc4(%eax), %edx
    subl $24, %edx                     /* [eax][ecx][edx][eip][cs][eflags] below the target esp */
    /* Read all fields from ctx before writing to (%edx) so a target esp overlapping ctx
     * (including ctx+0x9c..0xc8) cannot corrupt unread registers, and handle overlap with (%esp). */
    movl 0x9c(%eax), %edi
    movl 0xa0(%eax), %esi
    movl 0xa4(%eax), %ebx
    movl 0xb4(%eax), %ebp
    movl 0xc0(%eax), %ecx
    andl $0x250fd5, %ecx
    orl $0x202, %ecx
    pushl %ecx                         /* 20(%esp): eflags */
    xorl %ecx, %ecx
    movw %cs, %cx
    pushl %ecx                         /* 16(%esp): cs */
    pushl 0xb8(%eax)                   /* 12(%esp): eip */
    pushl 0xa8(%eax)                   /*  8(%esp): edx */
    pushl 0xac(%eax)                   /*  4(%esp): ecx */
    pushl 0xb0(%eax)                   /*  0(%esp): eax */
    cmpl %esp, %edx
    ja 1f
    movl  0(%esp), %ecx; movl %ecx,  0(%edx)
    movl  4(%esp), %ecx; movl %ecx,  4(%edx)
    movl  8(%esp), %ecx; movl %ecx,  8(%edx)
    movl 12(%esp), %ecx; movl %ecx, 12(%edx)
    movl 16(%esp), %ecx; movl %ecx, 16(%edx)
    movl 20(%esp), %ecx; movl %ecx, 20(%edx)
    jmp 2f
1:
    movl 20(%esp), %ecx; movl %ecx, 20(%edx)
    movl 16(%esp), %ecx; movl %ecx, 16(%edx)
    movl 12(%esp), %ecx; movl %ecx, 12(%edx)
    movl  8(%esp), %ecx; movl %ecx,  8(%edx)
    movl  4(%esp), %ecx; movl %ecx,  4(%edx)
    movl  0(%esp), %ecx; movl %ecx,  0(%edx)
2:
    movl %edx, %esp
    popl %eax
    popl %ecx
    popl %edx
    iretl

/* noreturn: jump into a context (cdecl, CONTEXT * at 4(%esp)). Restores the integer and
 * control registers; the FPU/SSE state is restored by the C caller beforehand. */
    .globl tt_restore_context32
    .type tt_restore_context32, @function
tt_restore_context32:
    movl 4(%esp), %eax
    movl 0xc4(%eax), %edx
    subl $20, %edx                     /* [eax][ecx][edx][eflags][eip] below the target esp */
    movl 0x9c(%eax), %edi
    movl 0xa0(%eax), %esi
    movl 0xa4(%eax), %ebx
    movl 0xb4(%eax), %ebp
    pushl 0xb8(%eax)                   /* 16(%esp): eip */
    movl 0xc0(%eax), %ecx
    andl $0x250fd5, %ecx
    orl $0x202, %ecx
    pushl %ecx                         /* 12(%esp): eflags */
    pushl 0xa8(%eax)                   /*  8(%esp): edx */
    pushl 0xac(%eax)                   /*  4(%esp): ecx */
    pushl 0xb0(%eax)                   /*  0(%esp): eax */
    cmpl %esp, %edx
    ja 1f
    movl  0(%esp), %ecx; movl %ecx,  0(%edx)
    movl  4(%esp), %ecx; movl %ecx,  4(%edx)
    movl  8(%esp), %ecx; movl %ecx,  8(%edx)
    movl 12(%esp), %ecx; movl %ecx, 12(%edx)
    movl 16(%esp), %ecx; movl %ecx, 16(%edx)
    jmp 2f
1:
    movl 16(%esp), %ecx; movl %ecx, 16(%edx)
    movl 12(%esp), %ecx; movl %ecx, 12(%edx)
    movl  8(%esp), %ecx; movl %ecx,  8(%edx)
    movl  4(%esp), %ecx; movl %ecx,  4(%edx)
    movl  0(%esp), %ecx; movl %ecx,  0(%edx)
2:
    movl %edx, %esp
    popl %eax
    popl %ecx
    popl %edx
    popfl
    ret
    .globl tt_restore_context32_end
tt_restore_context32_end:

/* a CONTEXT on the stack for the stdcall entries below, with room behind it for its CONTEXT_EX and XSTATE (a raise's,
 * tt_xstate_raise: up to 0x460) and the saved ebp at CTX-4 (tt_raise_exception_impl32) */
#define CTX 0x470

/* Snapshot caller GP and XMM regs and MXCSR before any C++ prologue for NtContinue/NtContinueEx (stdcall 2 args =
 * ret $8), NtSetContextThread and SetThreadContext (the same), and RtlRestoreContext (cdecl). */
.macro NT_CONT32_BODY target, pop=8
    .cfi_startproc
    pushl %ebp
    .cfi_def_cfa_offset 8
    .cfi_offset %ebp, -8
    movl %esp, %ebp
    .cfi_def_cfa_register %ebp
    andl $-16, %esp
    subl $0x2e0, %esp
    movl %edi, 0x9c(%esp)
    movl %esi, 0xa0(%esp)
    movl %ebx, 0xa4(%esp)
    movl %edx, 0xa8(%esp)
    movl %ecx, 0xac(%esp)
    movl %eax, 0xb0(%esp)
    stmxcsr 0xe4(%esp)
    movups %xmm0, 0x16c(%esp)
    movups %xmm1, 0x17c(%esp)
    movups %xmm2, 0x18c(%esp)
    movups %xmm3, 0x19c(%esp)
    movups %xmm4, 0x1ac(%esp)
    movups %xmm5, 0x1bc(%esp)
    movups %xmm6, 0x1cc(%esp)
    movups %xmm7, 0x1dc(%esp)
    movl (%ebp), %eax
    movl %eax, 0xb4(%esp)
    movl 4(%ebp), %eax
    movl %eax, 0xb8(%esp)
    leal 16(%ebp), %eax
    movl %eax, 0xc4(%esp)
    movl %esp, %edx
    subl $4, %esp                      /* 16-byte align before 3 pushes (12 bytes) */
    pushl %edx                         /* const CONTEXT *caller */
    pushl 12(%ebp)                     /* alert / arg / rec; ctx */
    pushl 8(%ebp)                      /* ctx; thread handle */
    call \target
    movl %ebp, %esp
    popl %ebp
    .cfi_def_cfa %esp, 4
    ret $\pop
    .cfi_endproc
.endm

    .globl tt_NtContinue
    .hidden tt_NtContinue
    .type tt_NtContinue, @function
tt_NtContinue:
    NT_CONT32_BODY tt_nt_continue_c

    .globl tt_NtContinueEx
    .type tt_NtContinueEx, @function
tt_NtContinueEx:
    NT_CONT32_BODY tt_nt_continue_ex_c

    .globl tt_RtlRestoreContext
    .type tt_RtlRestoreContext, @function
tt_RtlRestoreContext:
    NT_CONT32_BODY tt_rtl_restore_context_c, 0

    .globl tt_NtSetContextThread
    .hidden tt_NtSetContextThread
    .type tt_NtSetContextThread, @function
tt_NtSetContextThread:
    NT_CONT32_BODY tt_nt_set_context_c

    .globl tt_SetThreadContext
    .hidden tt_SetThreadContext
    .type tt_SetThreadContext, @function
tt_SetThreadContext:
    NT_CONT32_BODY tt_set_thread_context_c

/* void WINAPI RaiseException(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args) */
    .globl tt_RaiseException
    .type tt_RaiseException, @function
tt_RaiseException:
    .cfi_startproc
    subl $CTX, %esp
    .cfi_def_cfa_offset CTX + 4
    movl %eax, 0xb0(%esp)
    movl %ecx, 0xac(%esp)
    movl %esp, %eax
    SAVE32 1
    movl CTX(%esp), %ecx;    movl %ecx, 0xb8(%esp)     /* Eip: our return address */
    leal CTX+20(%esp), %ecx; movl %ecx, 0xc4(%esp)     /* Esp after "ret 16" */
    movl %esp, %edx
    .cfi_def_cfa %edx, CTX + 4
    andl $-16, %esp
    subl $12, %esp
    pushl %edx                                         /* ctx */
    pushl CTX+16(%edx)                                 /* args */
    pushl CTX+12(%edx)                                 /* nargs */
    pushl CTX+8(%edx)                                  /* flags */
    pushl CTX+4(%edx)                                  /* code */
    .cfi_escape 0x0f,0x06,0x74,0x10,0x06,0x23,0xf4,0x08   /* CFA: [ctx pushed above] + CTX + 4 */
    call tt_raise_exception_impl32                     /* does not return */
    ud2
    leave; ret $16                                     /* never reached: what it takes off the stack (process_suspend.cpp ret_pop) */
    .cfi_endproc

/* void WINAPI RtlRaiseException(EXCEPTION_RECORD *rec) */
    .globl tt_RtlRaiseException
    .type tt_RtlRaiseException, @function
tt_RtlRaiseException:
    .cfi_startproc
    subl $CTX, %esp
    .cfi_def_cfa_offset CTX + 4
    movl %eax, 0xb0(%esp)
    movl %ecx, 0xac(%esp)
    movl %esp, %eax
    SAVE32 1
    movl CTX(%esp), %ecx;    movl %ecx, 0xb8(%esp)
    leal CTX+8(%esp), %ecx;  movl %ecx, 0xc4(%esp)     /* Esp after "ret 4" */
    movl %esp, %edx
    .cfi_def_cfa %edx, CTX + 4
    andl $-16, %esp
    subl $8, %esp
    pushl %edx
    pushl CTX+4(%edx)
    .cfi_escape 0x0f,0x06,0x74,0x04,0x06,0x23,0xf4,0x08   /* CFA: [ctx pushed above] + CTX + 4 */
    call tt_rtl_raise_impl32
    ud2
    leave; ret $4
    .cfi_endproc

/* void WINAPI RtlUnwind(void *frame, void *ip, EXCEPTION_RECORD *rec, void *retval):
 * calls the handlers of the frames above 'frame' with EXCEPTION_UNWINDING, removes them from
 * fs:[0] and returns to the caller with eax = retval (callee-saved registers as they were) */
    .globl tt_RtlUnwind
    .type tt_RtlUnwind, @function
tt_RtlUnwind:
    .cfi_startproc
    subl $CTX, %esp
    .cfi_def_cfa_offset CTX + 4
    movl %eax, 0xb0(%esp)
    movl %ecx, 0xac(%esp)
    movl %esp, %eax
    SAVE32 1
    movl CTX(%esp), %ecx;    movl %ecx, 0xb8(%esp)
    leal CTX+20(%esp), %ecx; movl %ecx, 0xc4(%esp)     /* Esp after "ret 16" */
    movl %esp, %edx
    .cfi_def_cfa %edx, CTX + 4
    andl $-16, %esp
    subl $12, %esp
    pushl %edx
    pushl CTX+16(%edx)
    pushl CTX+12(%edx)
    pushl CTX+8(%edx)
    pushl CTX+4(%edx)
    .cfi_escape 0x0f,0x06,0x74,0x10,0x06,0x23,0xf4,0x08   /* CFA: [ctx pushed above] + CTX + 4 */
    call tt_rtl_unwind_impl32
    ud2
    leave; ret $16
    .cfi_endproc
    .globl tt_raise32_end
tt_raise32_end:

/* ntdll!KiUserExceptionDispatcher (i386): entered from the fault handler (by rewriting the signal frame; seh32.cpp)
 * with Windows' i386 layout: [esp+0] = EXCEPTION_RECORD *, [esp+4] = CONTEXT * (no return address). Aligns %esp
 * to 16 bytes for the SysV C call into tt_dispatch_signal; DWARF CFI leads through CONTEXT into the faulting frame. */
    .globl tt_KiUserExceptionDispatcher
    .type tt_KiUserExceptionDispatcher, @function
tt_KiUserExceptionDispatcher:
    .cfi_startproc
    .cfi_signal_frame
    cld
    movl %esp, %ebp
    .cfi_escape 0x0f,0x07,0x75,0x04,0x06,0x23,0xc4,0x01,0x06   /* DW_CFA_def_cfa_expression: [ctx + 0xc4] (Esp) */
    .cfi_escape 0x10,0x08,0x06,0x75,0x04,0x06,0x23,0xb8,0x01   /* DW_CFA_expression eip: ctx + 0xb8 */
    .cfi_escape 0x10,0x03,0x06,0x75,0x04,0x06,0x23,0xa4,0x01   /* ebx: ctx + 0xa4 */
    .cfi_escape 0x10,0x05,0x06,0x75,0x04,0x06,0x23,0xb4,0x01   /* ebp: ctx + 0xb4 */
    .cfi_escape 0x10,0x06,0x06,0x75,0x04,0x06,0x23,0xa0,0x01   /* esi: ctx + 0xa0 */
    .cfi_escape 0x10,0x07,0x06,0x75,0x04,0x06,0x23,0x9c,0x01   /* edi: ctx + 0x9c */
    movl 0(%ebp), %eax                                         /* EXCEPTION_RECORD * */
    movl 4(%ebp), %ecx                                         /* CONTEXT * */
    andl $-16, %esp
    subl $8, %esp
    pushl %ecx
    pushl %eax
    call tt_dispatch_signal
    ud2
    .cfi_endproc

/* Jump to KiUserExceptionDispatcher (or an inline hook on it) from NtRaiseException/RtlRaiseException (i386). */
    .globl tt_jump_kued32
    .type tt_jump_kued32, @function
tt_jump_kued32:
    movl 4(%esp), %eax
    movl 8(%esp), %edx
    movl %edx, %esp
    jmpl *%eax
    .globl tt_jump_kued32_end
tt_jump_kued32_end:

/* Off-signal trampoline for __fastfail (int 0x29) when a debugger is attached (i386). */
    .globl tt_fastfail_trampoline32
    .type tt_fastfail_trampoline32, @function
tt_fastfail_trampoline32:
    cld
    movl 0(%esp), %eax
    movl 4(%esp), %ecx
    andl $-16, %esp
    subl $8, %esp
    pushl %ecx
    pushl %eax
    call tt_fastfail_dispatch32
    ud2

/* MSVC x86 jmp_buf: Ebp, Ebx, Edi, Esi, Esp, Eip, Registration, TryLevel, Cookie, UnwindFunc, ... */
    .globl tt__setjmp
    .type tt__setjmp, @function
tt__setjmp:
    movl 4(%esp), %ecx
    movl %ebp, 0(%ecx)
    movl %ebx, 4(%ecx)
    movl %edi, 8(%ecx)
    movl %esi, 12(%ecx)
    leal 4(%esp), %eax
    movl %eax, 16(%ecx)                /* esp after the (cdecl) return */
    movl (%esp), %eax
    movl %eax, 20(%ecx)
    movl %fs:0, %eax
    movl %eax, 24(%ecx)
    movl $0, 28(%ecx)
    movl $0, 32(%ecx)
    xorl %eax, %eax
    ret

/* int _setjmp3(jmp_buf, int count, ...): the same, with the "VC20" cookie */
    .globl tt__setjmp3
    .type tt__setjmp3, @function
tt__setjmp3:
    movl 4(%esp), %ecx
    movl %ebp, 0(%ecx)
    movl %ebx, 4(%ecx)
    movl %edi, 8(%ecx)
    movl %esi, 12(%ecx)
    leal 4(%esp), %eax
    movl %eax, 16(%ecx)
    movl (%esp), %eax
    movl %eax, 20(%ecx)
    movl %fs:0, %eax
    movl %eax, 24(%ecx)
    movl $-1, 28(%ecx)
    movl $0x56433230, 32(%ecx)
    movl $0, 36(%ecx)
    movl $0, 40(%ecx)
    movl $0, 44(%ecx)
    movl $0, 48(%ecx)
    movl $0, 52(%ecx)
    movl $0, 56(%ecx)
    movl $0, 60(%ecx)
    /* the compiler's arguments: UnwindFunc, TryLevel, UnwindData[0..5] (__CxxLongjmpUnwind, the state,
     * the FuncInfo for C++ frames; _seh_longjmp_unwind(4) and Registration->TryLevel/try level for SEH).
     * When %fs:0 is -1 (chain end) or 0, leave TryLevel = -1 and UnwindFunc = 0 as MSVC _setjmp3 does. */
    testl %eax, %eax
    jz 2f
    cmpl $-1, %eax
    je 2f
    movl 8(%esp), %edx
    cmpl $1, %edx
    jl 1f
    movl 12(%esp), %eax
    movl %eax, 36(%ecx)
    cmpl $2, %edx
    jl 1f
    movl 16(%esp), %eax
    movl %eax, 28(%ecx)
    subl $2, %edx
    jle 2f
    cmpl $6, %edx
    jle 3f
    movl $6, %edx
3:  movl 16(%esp,%edx,4), %eax
    movl %eax, 36(%ecx,%edx,4)
    decl %edx
    jnz 3b
    jmp 2f
1:  movl 24(%ecx), %eax
    movl 12(%eax), %eax
    movl %eax, 28(%ecx)
2:  xorl %eax, %eax
    ret

/* void longjmp(jmp_buf, int): back to the setjmp frame. The frames registered since are unwound
 * (__finally blocks, destructors) and the setjmp frame's own objects through the buffer's UnwindFunc
 * (tt_longjmp_unwind, src/msvcrt_eh32.cpp), as Windows' longjmp does */
    .globl tt_longjmp
    .type tt_longjmp, @function
tt_longjmp:
    .cfi_startproc
    pushl %ebp
    .cfi_def_cfa_offset 8
    .cfi_offset %ebp, -8
    movl %esp, %ebp
    .cfi_def_cfa_register %ebp
    movl 8(%ebp), %ecx
    andl $-16, %esp
    subl $12, %esp
    pushl %ecx
    call tt_longjmp_unwind
    movl 8(%ebp), %ecx
    movl 12(%ebp), %eax
    testl %eax, %eax
    jnz 1f
    incl %eax
1:  movl 24(%ecx), %edx
    movl %edx, %fs:0
    movl 0(%ecx), %ebp
    movl 4(%ecx), %ebx
    movl 8(%ecx), %edi
    movl 12(%ecx), %esi
    movl 16(%ecx), %esp
    jmp *20(%ecx)
    .cfi_endproc
    .size tt_longjmp, . - tt_longjmp

/* USHORT __stdcall RtlCaptureStackBackTrace(ULONG skip, ULONG n, void **frames, ULONG *hash) */
    .globl tt_RtlCaptureStackBackTrace
    .type tt_RtlCaptureStackBackTrace, @function
tt_RtlCaptureStackBackTrace:
    .cfi_startproc
    pushl %ebp                         /* {ebp, ret} at (%ebp) */
    .cfi_def_cfa_offset 8
    .cfi_offset %ebp, -8
    movl %esp, %ebp
    .cfi_def_cfa_register %ebp
    andl $-16, %esp
    subl $12, %esp
    pushl 20(%ebp)                     /* hash */
    pushl 16(%ebp)                     /* frames */
    pushl 12(%ebp)                     /* n */
    pushl 8(%ebp)                      /* skip */
    pushl %ebp
    call tt_backtrace_from             /* stdcall: pops its 20 bytes */
    movl %ebp, %esp
    popl %ebp
    .cfi_def_cfa %esp, 4
    ret $16
    .cfi_endproc
    .size tt_RtlCaptureStackBackTrace, . - tt_RtlCaptureStackBackTrace

/* FARPROC __stdcall tt_gpa_wine_entry(HMODULE, LPCSTR): GetProcAddress's wine-name path, reached by a tail call
 * (EBP and the return address are GetProcAddress's caller's) -> tt_gpa_wine(h, name, {ebp, ret}) */
    .globl tt_gpa_wine_entry
    .type tt_gpa_wine_entry, @function
tt_gpa_wine_entry:
    .cfi_startproc
    pushl %ebp                         /* {ebp, ret} at (%ebp) */
    .cfi_def_cfa_offset 8
    .cfi_offset %ebp, -8
    movl %esp, %ebp
    .cfi_def_cfa_register %ebp
    andl $-16, %esp
    subl $4, %esp
    pushl %ebp
    pushl 12(%ebp)                     /* name */
    pushl 8(%ebp)                      /* h */
    call tt_gpa_wine                   /* stdcall: pops its 12 bytes */
    movl %ebp, %esp
    popl %ebp
    .cfi_def_cfa %esp, 4
    ret $8
    .cfi_endproc
    .size tt_gpa_wine_entry, . - tt_gpa_wine_entry

.macro GPA_CMPB32 imm, mem, fallback
99: cmpb \imm, \mem
    .pushsection tt_peek_table,"aR"
    .balign 4
    .long 99b - .
    .long \fallback - .
    .popsection
.endm

/* FARPROC __stdcall tt_gpa_entry32(HMODULE, LPCSTR name): GetProcAddress (loader_api.cpp): gated opengl32
 * names starting with "wglWine" go to tt_gpa_wine_entry with the caller's registers; public Wine APIs and
 * everything else go to tt_GetProcAddress. Byte compares: the name may end at the end of a page; tt_peek_table
 * catches unreadable pointers or page-edge faults and forwards to tt_GetProcAddress -> gpa_slow. */
    .globl tt_gpa_entry32
    .type tt_gpa_entry32, @function
tt_gpa_entry32:
    movl 8(%esp), %eax
    cmpl $0xffff, %eax
    jbe .Lgpa32_fallback               /* an ordinal */
    GPA_CMPB32 $'w', (%eax), .Lgpa32_fallback   /* "wglWine": Proton's GL dmabuf channel (opengl32) */
    jne .Lgpa32_fallback
    GPA_CMPB32 $'g', 1(%eax), .Lgpa32_fallback
    jne .Lgpa32_fallback
    GPA_CMPB32 $'l', 2(%eax), .Lgpa32_fallback
    jne .Lgpa32_fallback
    GPA_CMPB32 $'W', 3(%eax), .Lgpa32_fallback
    jne .Lgpa32_fallback
    GPA_CMPB32 $'i', 4(%eax), .Lgpa32_fallback
    jne .Lgpa32_fallback
    GPA_CMPB32 $'n', 5(%eax), .Lgpa32_fallback
    jne .Lgpa32_fallback
    GPA_CMPB32 $'e', 6(%eax), .Lgpa32_fallback
    je tt_gpa_wine_entry
.Lgpa32_fallback:
    jmp tt_GetProcAddress

/* ntdll!_chkstk and ntdll!_alloca_probe (i386): EAX = bytes to allocate on the stack.
 * Probes every 4096-byte page from caller's ESP down to max(0, ESP - EAX), then returns with
 * ESP = caller_ESP - EAX, preserving EAX, ECX, EDX, EFLAGS, and all callee-saved registers.
 * Never writes below min(target, S - 16) (for size >= 12, never writes below target at all)
 * and never reads below ESP.
 * Faults in [tt__chkstk, tt__chkstk_u3) are classified directly by seh32.cpp's fault_handler:
 * PAGE_GUARD (vm == 1) lifts and retries; stack_guard / fiber guard / unmapped / read-only faults
 * unwind the frame and raise STATUS_STACK_OVERFLOW / STATUS_ACCESS_VIOLATION at the caller's
 * return address with all registers restored. */
    .globl tt__alloca_probe
    .type tt__alloca_probe, @function
    .globl tt__chkstk
    .type tt__chkstk, @function
    .globl tt__chkstk_p1
    .globl tt__chkstk_p2
    .globl tt__chkstk_p3
    .globl tt__chkstk_u1
    .globl tt__chkstk_u2
    .globl tt__chkstk_u3
    .globl tt__chkstk_end
tt__alloca_probe:
tt__chkstk:
    .cfi_startproc
    pushl %edx                         /* [S-8] = old_edx (preserves EFLAGS) */
    .cfi_adjust_cfa_offset 4
    .cfi_rel_offset %edx, 0
tt__chkstk_p1:
    pushl %ecx                         /* [S-12] = old_ecx (preserves EFLAGS) */
    .cfi_adjust_cfa_offset 4
    .cfi_rel_offset %ecx, 0
tt__chkstk_p2:
    pushfl                             /* [S-16] = old_efl */
    .cfi_adjust_cfa_offset 4
tt__chkstk_p3:
    /* [esp+0]=eflags, [esp+4]=ecx, [esp+8]=edx, [esp+12]=RET; caller ESP (S) = esp+16 */
    testl %eax, %eax
    jz 9f                              /* size == 0: nothing to probe or adjust */
    leal 16(%esp), %edx                /* edx = S */
    movl %edx, %ecx
    subl %eax, %ecx                    /* ecx = target = S - size */
    jae 1f
    xorl %ecx, %ecx                    /* underflow: clamp target to 0 (probe loop will fault) */
1:
    andl $-4096, %edx
    andl $-4096, %ecx
    cmpl %edx, %ecx
    jae 4f                             /* same page: no probe needed */
3:
    subl $4096, %edx
    testb $0, (%edx)
    cmpl %ecx, %edx
    ja 3b
4:
    /* Recompute exact target = S - eax (if eax > S, loop 3 above already faulted on page 0). */
    leal 16(%esp), %ecx
    subl %eax, %ecx
    cmpl $12, %eax
    jb 6f
    /* size >= 12 (target <= S - 12): swap ESP to target before copying [old_ecx, old_edx, RET]
     * from [ecx+0/4/8] to [esp+0/4/8] so no write ever lands below ESP and any read-only
     * target write fault stays inside [tt__chkstk, tt__chkstk_u3). */
    popfl
    .cfi_adjust_cfa_offset -4
tt__chkstk_u1:
    xchgl %ecx, %esp                   /* esp = target, ecx = S - 12 (preserves EFLAGS) */
    .cfi_def_cfa %ecx, 12
tt__chkstk_u2:
    movl 0(%ecx), %edx                 /* old_ecx */
    movl %edx, 0(%esp)
    movl 4(%ecx), %edx                 /* old_edx */
    movl %edx, 4(%esp)
    movl 8(%ecx), %edx                 /* RET */
    movl %edx, 8(%esp)
tt__chkstk_u3:
    .cfi_def_cfa %esp, 12
    movl 4(%esp), %edx                 /* restore edx */
    movl 0(%esp), %ecx                 /* restore ecx */
    jmp *8(%esp)                       /* jump to RET with esp == target */
6:
    .cfi_def_cfa %esp, 16
    cmpl $4, %eax
    jbe 7f
    cmpl $8, %eax
    jbe 8f
    /* 9 <= size <= 11 (target in [S-11, S-9]): stash old_ecx at [S-16], copy [old_edx, RET]
     * to [target+0, target+4]. Never writes below S - 16, never reads below ESP. */
    popfl
    .cfi_adjust_cfa_offset -4
    leal -4(%esp), %esp                /* esp = S - 16 (preserves EFLAGS) */
    .cfi_adjust_cfa_offset 4
    movl 4(%esp), %edx                 /* old_ecx */
    movl %edx, 0(%esp)                 /* [S-16] = old_ecx */
    movl 8(%esp), %edx                 /* old_edx */
    movl %edx, 0(%ecx)                 /* [target+0] = old_edx */
    movl 12(%esp), %edx                /* RET */
    movl %edx, 4(%ecx)                 /* [target+4] = RET */
    movl %ecx, %edx                    /* edx = target */
    movl 0(%esp), %ecx                 /* restore ecx from [S-16] */
    movl %edx, %esp                    /* esp = target */
    movl 0(%esp), %edx                 /* restore edx */
    jmp *4(%esp)                       /* jump to RET with esp == target */
7:
    .cfi_def_cfa_offset 16
    /* 1 <= size <= 4 (target-12 in [S-16, S-13]): copy [old_ecx, old_edx, RET] low-to-high
     * to [target-12, target-8, target-4], keeping ESP == S - 16 so no write lands below ESP. */
    popfl
    .cfi_adjust_cfa_offset -4
    leal -4(%esp), %esp                /* esp = S - 16 (preserves EFLAGS) */
    .cfi_adjust_cfa_offset 4
    movl 4(%esp), %edx                 /* old_ecx */
    movl %edx, -12(%ecx)
    movl 8(%esp), %edx                 /* old_edx */
    movl %edx, -8(%ecx)
    movl 12(%esp), %edx                /* RET */
    movl %edx, -4(%ecx)
    leal -12(%ecx), %esp
    popl %ecx
    popl %edx
    ret
8:
    .cfi_def_cfa_offset 16
    /* 5 <= size <= 8 (target-4 in [S-12, S-8]): stash old_ecx at [S-16], copy [old_edx, RET]
     * to [target-4, target+0], then popl %edx leaves esp == target, jmp *0(%esp). */
    popfl
    .cfi_adjust_cfa_offset -4
    leal -4(%esp), %esp                /* esp = S - 16 (preserves EFLAGS) */
    .cfi_adjust_cfa_offset 4
    movl 4(%esp), %edx                 /* old_ecx */
    movl %edx, 0(%esp)                 /* [S-16] = old_ecx */
    movl 8(%esp), %edx                 /* old_edx */
    movl %edx, -4(%ecx)                /* [target-4] = old_edx */
    movl 12(%esp), %edx                /* RET */
    movl %edx, 0(%ecx)                 /* [target+0] = RET */
    leal -4(%ecx), %edx                /* edx = target - 4 */
    movl 0(%esp), %ecx                 /* restore ecx from [S-16] */
    movl %edx, %esp                    /* esp = target - 4 */
    popl %edx                          /* restore edx; esp = target */
    jmp *0(%esp)                       /* jump to RET with esp == target */
9:
    .cfi_def_cfa_offset 16
    popfl
    .cfi_adjust_cfa_offset -4
    popl %ecx
    .cfi_adjust_cfa_offset -4
    .cfi_restore %ecx
    popl %edx
    .cfi_adjust_cfa_offset -4
    .cfi_restore %edx
    ret
    .cfi_endproc
tt__chkstk_end:
#endif

    .section .note.GNU-stack,"",@progbits
