/*
 * Context capture/restore and SEH entry points (Microsoft x64 calling convention).
 * CONTEXT offsets: Rax 0x78 Rcx 0x80 Rdx 0x88 Rbx 0x90 Rsp 0x98 Rbp 0xa0 Rsi 0xa8 Rdi 0xb0
 *                  R8 0xb8 .. R15 0xf0, Rip 0xf8, FltSave 0x100, MxCsr 0x34, EFlags 0x44
 */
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
    movw %ss, 0x42(%rax)
    pushfq
    popq %r10
    movl %r10d, 0x44(%rax)
.endm

/* void RtlCaptureContext(CONTEXT *ctx) -- context of the caller, as if RtlCaptureContext returned */
    .globl tt_RtlCaptureContext
    .type tt_RtlCaptureContext, @function
tt_RtlCaptureContext:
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
    popq %rax
    movl %eax, 0x44(%rcx)
    movw %cs, 0x38(%rcx)
    movw %ds, 0x3a(%rcx)
    movw %es, 0x3c(%rcx)
    movw %fs, 0x3e(%rcx)
    movw %gs, 0x40(%rcx)
    movw %ss, 0x42(%rcx)
    fxsave 0x100(%rcx)
    stmxcsr 0x34(%rcx)
    movl $0x10000f, 0x30(%rcx)
    movq 0x78(%rcx), %rax
    ret

/* void RtlRestoreContext(CONTEXT *ctx, EXCEPTION_RECORD *rec) -- never returns */
    .globl tt_restore_context_asm
    .type tt_restore_context_asm, @function
tt_restore_context_asm:
    ldmxcsr 0x34(%rcx)
    fxrstor 0x100(%rcx)
    movq 0x98(%rcx), %r11
    subq $16, %r11
    movq 0x80(%rcx), %rax
    movq %rax, (%r11)
    movq 0xf8(%rcx), %rax
    movq %rax, 8(%r11)
    movq 0x78(%rcx), %rax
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
    movq %r11, %rsp
    movq 0xd0(%rcx), %r11
    popq %rcx
    ret

/* void RaiseException(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args) */
    .globl tt_RaiseException
    .type tt_RaiseException, @function
tt_RaiseException:
    subq $0x508, %rsp
    leaq 0x30(%rsp), %rax
    SAVE_REGS
    leaq 0x510(%rsp), %r10
    movq %r10, 0x98(%rax)
    movq 0x508(%rsp), %r10
    movq %r10, 0xf8(%rax)
    movq %rax, 0x20(%rsp)
    call tt_raise_exception_impl
    addq $0x508, %rsp
    ret

/* void RtlRaiseException(EXCEPTION_RECORD *rec) */
    .globl tt_RtlRaiseException
    .type tt_RtlRaiseException, @function
tt_RtlRaiseException:
    subq $0x508, %rsp
    leaq 0x30(%rsp), %rax
    SAVE_REGS
    leaq 0x510(%rsp), %r10
    movq %r10, 0x98(%rax)
    movq 0x508(%rsp), %r10
    movq %r10, 0xf8(%rax)
    movq %rax, %rdx
    call tt_rtl_raise_impl
    addq $0x508, %rsp
    ret

/* void RtlUnwindEx(PVOID frame, PVOID ip, EXCEPTION_RECORD *rec, PVOID retval, CONTEXT *ctx, void *hist) */
    .globl tt_RtlUnwindEx
    .type tt_RtlUnwindEx, @function
tt_RtlUnwindEx:
    subq $0x518, %rsp
    leaq 0x40(%rsp), %rax
    SAVE_REGS
    leaq 0x520(%rsp), %r10
    movq %r10, 0x98(%rax)
    movq 0x518(%rsp), %r10
    movq %r10, 0xf8(%rax)
    movq 0x540(%rsp), %r10
    movq %r10, 0x20(%rsp)
    movq 0x548(%rsp), %r10
    movq %r10, 0x28(%rsp)
    movq %rax, 0x30(%rsp)
    call tt_rtl_unwind_impl
    addq $0x518, %rsp
    ret

/* void RtlUnwind(PVOID frame, PVOID ip, EXCEPTION_RECORD *rec, PVOID retval) */
    .globl tt_RtlUnwind
    .type tt_RtlUnwind, @function
tt_RtlUnwind:
    subq $0x518, %rsp
    leaq 0x40(%rsp), %rax
    SAVE_REGS
    leaq 0x520(%rsp), %r10
    movq %r10, 0x98(%rax)
    movq 0x518(%rsp), %r10
    movq %r10, 0xf8(%rax)
    movq $0, 0x20(%rsp)
    movq $0, 0x28(%rsp)
    movq %rax, 0x30(%rsp)
    call tt_rtl_unwind_impl
    addq $0x518, %rsp
    ret

/* Signal dispatch trampoline: entered (by rewriting the signal frame) with
 * %rdi = EXCEPTION_RECORD*, %rsi = CONTEXT*, stack 16-byte aligned. SysV C call. */
    .globl tt_signal_trampoline
    .type tt_signal_trampoline, @function
tt_signal_trampoline:
    call tt_dispatch_signal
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

    .globl tt_longjmp
    .type tt_longjmp, @function
tt_longjmp:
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

    .section .note.GNU-stack,"",@progbits
