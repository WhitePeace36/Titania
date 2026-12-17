; trap_x64.asm - ml64 trap points and unwind torture functions for trap_oracle.c.
;
; Every TRAP_BEGIN/TRAP_END pair is one case: the prologue saves all nonvolatile state (with full
; .PROC FRAME unwind info so __except can unwind through it), seeds every GPR (except rsp), xmm0-15,
; RFLAGS and MXCSR from trap_blk, records rsp in trap_blk.pre and falls into <case>_ip. The VEH in
; trap_oracle.c redirects Rip to <case>_cont (or the case falls through to it); <case>_cont dumps
; every register into trap_blk without touching flags, then restores the caller's state.
; Registers are addressed RIP-relative through trap_blk, so the seeded registers carry no pointer.

OPTION CASEMAP:NONE

EXTERN trap_blk:BYTE

; trap_blk layout (pinned by _Static_assert in trap_oracle.c)
B_SEED   EQU 000h               ; 16 qwords: rax rcx rdx rbx rsp rbp rsi rdi r8..r15
B_OUT    EQU 080h               ; 16 qwords: same order, dumped at <case>_cont
B_XSEED  EQU 100h               ; 16 x 16 bytes: xmm0..xmm15 seeds
B_XOUT   EQU 200h               ; 16 x 16 bytes: xmm0..xmm15 at <case>_cont
B_PRE    EQU 300h               ; rsp right before <case>_ip
B_FRAME  EQU 308h               ; rsp after the prologue
B_OFLAGS EQU 310h               ; rflags at <case>_cont
B_FN     EQU 318h               ; callee for the capture case
B_SFLAGS EQU 320h               ; rflags image loaded before <case>_ip
B_OMXCSR EQU 328h               ; mxcsr at <case>_cont
B_SMXCSR EQU 32Ch               ; mxcsr loaded before <case>_ip
B_CMXCSR EQU 330h               ; caller's mxcsr

; 20h shadow + xmm6-15 (0A0h) + 8: entry rsp is 8 mod 16, 8 pushes keep it, 0C8h makes it 0.
TRAP_ALLOC EQU 0C8h

TRAP_BEGIN MACRO name
PUBLIC name&_ip
PUBLIC name&_cont
name PROC FRAME
    push rbp
    .pushreg rbp
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, TRAP_ALLOC
    .allocstack TRAP_ALLOC
    movaps xmmword ptr [rsp+020h], xmm6
    .savexmm128 xmm6, 020h
    movaps xmmword ptr [rsp+030h], xmm7
    .savexmm128 xmm7, 030h
    movaps xmmword ptr [rsp+040h], xmm8
    .savexmm128 xmm8, 040h
    movaps xmmword ptr [rsp+050h], xmm9
    .savexmm128 xmm9, 050h
    movaps xmmword ptr [rsp+060h], xmm10
    .savexmm128 xmm10, 060h
    movaps xmmword ptr [rsp+070h], xmm11
    .savexmm128 xmm11, 070h
    movaps xmmword ptr [rsp+080h], xmm12
    .savexmm128 xmm12, 080h
    movaps xmmword ptr [rsp+090h], xmm13
    .savexmm128 xmm13, 090h
    movaps xmmword ptr [rsp+0A0h], xmm14
    .savexmm128 xmm14, 0A0h
    movaps xmmword ptr [rsp+0B0h], xmm15
    .savexmm128 xmm15, 0B0h
    .endprolog
    mov qword ptr [trap_blk+B_FRAME], rsp
    stmxcsr dword ptr [trap_blk+B_CMXCSR]
    ldmxcsr dword ptr [trap_blk+B_SMXCSR]
    movdqu xmm0, xmmword ptr [trap_blk+B_XSEED+000h]
    movdqu xmm1, xmmword ptr [trap_blk+B_XSEED+010h]
    movdqu xmm2, xmmword ptr [trap_blk+B_XSEED+020h]
    movdqu xmm3, xmmword ptr [trap_blk+B_XSEED+030h]
    movdqu xmm4, xmmword ptr [trap_blk+B_XSEED+040h]
    movdqu xmm5, xmmword ptr [trap_blk+B_XSEED+050h]
    movdqu xmm6, xmmword ptr [trap_blk+B_XSEED+060h]
    movdqu xmm7, xmmword ptr [trap_blk+B_XSEED+070h]
    movdqu xmm8, xmmword ptr [trap_blk+B_XSEED+080h]
    movdqu xmm9, xmmword ptr [trap_blk+B_XSEED+090h]
    movdqu xmm10, xmmword ptr [trap_blk+B_XSEED+0A0h]
    movdqu xmm11, xmmword ptr [trap_blk+B_XSEED+0B0h]
    movdqu xmm12, xmmword ptr [trap_blk+B_XSEED+0C0h]
    movdqu xmm13, xmmword ptr [trap_blk+B_XSEED+0D0h]
    movdqu xmm14, xmmword ptr [trap_blk+B_XSEED+0E0h]
    movdqu xmm15, xmmword ptr [trap_blk+B_XSEED+0F0h]
    push qword ptr [trap_blk+B_SFLAGS]
    popfq
    mov rax, qword ptr [trap_blk+B_SEED+000h]
    mov rcx, qword ptr [trap_blk+B_SEED+008h]
    mov rdx, qword ptr [trap_blk+B_SEED+010h]
    mov rbx, qword ptr [trap_blk+B_SEED+018h]
    mov rbp, qword ptr [trap_blk+B_SEED+028h]
    mov rsi, qword ptr [trap_blk+B_SEED+030h]
    mov rdi, qword ptr [trap_blk+B_SEED+038h]
    mov r8, qword ptr [trap_blk+B_SEED+040h]
    mov r9, qword ptr [trap_blk+B_SEED+048h]
    mov r10, qword ptr [trap_blk+B_SEED+050h]
    mov r11, qword ptr [trap_blk+B_SEED+058h]
    mov r12, qword ptr [trap_blk+B_SEED+060h]
    mov r13, qword ptr [trap_blk+B_SEED+068h]
    mov r14, qword ptr [trap_blk+B_SEED+070h]
    mov r15, qword ptr [trap_blk+B_SEED+078h]
    mov qword ptr [trap_blk+B_PRE], rsp
name&_ip::
ENDM

; rsp is stored before pushfq moves it; mov/movdqu/stmxcsr leave the flags alone.
TRAP_END MACRO name
name&_cont::
    mov qword ptr [trap_blk+B_OUT+020h], rsp
    pushfq
    pop qword ptr [trap_blk+B_OFLAGS]
    mov qword ptr [trap_blk+B_OUT+000h], rax
    mov qword ptr [trap_blk+B_OUT+008h], rcx
    mov qword ptr [trap_blk+B_OUT+010h], rdx
    mov qword ptr [trap_blk+B_OUT+018h], rbx
    mov qword ptr [trap_blk+B_OUT+028h], rbp
    mov qword ptr [trap_blk+B_OUT+030h], rsi
    mov qword ptr [trap_blk+B_OUT+038h], rdi
    mov qword ptr [trap_blk+B_OUT+040h], r8
    mov qword ptr [trap_blk+B_OUT+048h], r9
    mov qword ptr [trap_blk+B_OUT+050h], r10
    mov qword ptr [trap_blk+B_OUT+058h], r11
    mov qword ptr [trap_blk+B_OUT+060h], r12
    mov qword ptr [trap_blk+B_OUT+068h], r13
    mov qword ptr [trap_blk+B_OUT+070h], r14
    mov qword ptr [trap_blk+B_OUT+078h], r15
    movdqu xmmword ptr [trap_blk+B_XOUT+000h], xmm0
    movdqu xmmword ptr [trap_blk+B_XOUT+010h], xmm1
    movdqu xmmword ptr [trap_blk+B_XOUT+020h], xmm2
    movdqu xmmword ptr [trap_blk+B_XOUT+030h], xmm3
    movdqu xmmword ptr [trap_blk+B_XOUT+040h], xmm4
    movdqu xmmword ptr [trap_blk+B_XOUT+050h], xmm5
    movdqu xmmword ptr [trap_blk+B_XOUT+060h], xmm6
    movdqu xmmword ptr [trap_blk+B_XOUT+070h], xmm7
    movdqu xmmword ptr [trap_blk+B_XOUT+080h], xmm8
    movdqu xmmword ptr [trap_blk+B_XOUT+090h], xmm9
    movdqu xmmword ptr [trap_blk+B_XOUT+0A0h], xmm10
    movdqu xmmword ptr [trap_blk+B_XOUT+0B0h], xmm11
    movdqu xmmword ptr [trap_blk+B_XOUT+0C0h], xmm12
    movdqu xmmword ptr [trap_blk+B_XOUT+0D0h], xmm13
    movdqu xmmword ptr [trap_blk+B_XOUT+0E0h], xmm14
    movdqu xmmword ptr [trap_blk+B_XOUT+0F0h], xmm15
    stmxcsr dword ptr [trap_blk+B_OMXCSR]
    mov rsp, qword ptr [trap_blk+B_FRAME]
    ldmxcsr dword ptr [trap_blk+B_CMXCSR]
    cld
    movaps xmm6, xmmword ptr [rsp+020h]
    movaps xmm7, xmmword ptr [rsp+030h]
    movaps xmm8, xmmword ptr [rsp+040h]
    movaps xmm9, xmmword ptr [rsp+050h]
    movaps xmm10, xmmword ptr [rsp+060h]
    movaps xmm11, xmmword ptr [rsp+070h]
    movaps xmm12, xmmword ptr [rsp+080h]
    movaps xmm13, xmmword ptr [rsp+090h]
    movaps xmm14, xmmword ptr [rsp+0A0h]
    movaps xmm15, xmmword ptr [rsp+0B0h]
    add rsp, TRAP_ALLOC
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    pop rbp
    ret
name ENDP
ENDM

PUBLIC unw_handler_at
PUBLIC unw_small_at
PUBLIC unw_large_at
PUBLIC unw_frame_at
PUBLIC unw_xmm_at
PUBLIC unw_huge_at
PUBLIC unw_mframe_at
PUBLIC unw_mframe_code_at

.CODE

; ---- trap cases (seeds per case are set up by trap_oracle.c) ----

TRAP_BEGIN trap_av_read                 ; rsi = PAGE_NOACCESS page + off
    mov rax, qword ptr [rsi]
TRAP_END trap_av_read

TRAP_BEGIN trap_av_write                ; rsi = PAGE_READONLY page + off
    mov qword ptr [rsi], rax
TRAP_END trap_av_write

TRAP_BEGIN trap_av_exec                 ; rsi = PAGE_READWRITE (NX) page filled with ud2
    call rsi
TRAP_END trap_av_exec

TRAP_BEGIN trap_guard_read              ; rsi = PAGE_GUARD page + off
    mov rax, qword ptr [rsi]
TRAP_END trap_guard_read

TRAP_BEGIN trap_guard_write             ; rsi = PAGE_GUARD page + off
    mov qword ptr [rsi], rax
TRAP_END trap_guard_write

TRAP_BEGIN trap_ud2
    ud2
TRAP_END trap_ud2

TRAP_BEGIN trap_int3                    ; assembles to CC
    int 3
TRAP_END trap_int3

TRAP_BEGIN trap_int3_cd                 ; long form CD 03
    db 0CDh, 003h
TRAP_END trap_int3_cd

TRAP_BEGIN trap_div0                    ; rcx = 0
    idiv rcx
TRAP_END trap_div0

TRAP_BEGIN trap_int_min_div             ; rdx:rax = INT64_MIN, rcx = -1
    idiv rcx
TRAP_END trap_int_min_div

TRAP_BEGIN trap_hlt
    hlt
TRAP_END trap_hlt

TRAP_BEGIN trap_cli
    cli
TRAP_END trap_cli

TRAP_BEGIN trap_sse_xm                  ; mxcsr ZM clear, xmm0 = 1.0f, xmm1 = 0.0f
    divss xmm0, xmm1
TRAP_END trap_sse_xm

; popfq sets TF: the first trap lands after nop, the second after pushfq (whose image carries TF).
TRAP_BEGIN trap_tf_step
    pushfq
    or qword ptr [rsp], 100h
    popfq
    nop
    pushfq
    popfq
TRAP_END trap_tf_step

TRAP_BEGIN trap_ctx_restore             ; the VEH rewrites the context and resumes at _cont
    ud2
TRAP_END trap_ctx_restore

TRAP_BEGIN trap_capture                 ; rcx = CONTEXT buffer, B_FN = RtlCaptureContext
    call qword ptr [trap_blk+B_FN]
TRAP_END trap_capture

TRAP_BEGIN trap_fastfail                ; child only: FAST_FAIL_FATAL_APP_EXIT
    mov ecx, 7
    int 29h
TRAP_END trap_fastfail

; Single-steps through every torture function; the VEH unwinds each step back into this frame.
TRAP_BEGIN trap_unwlive
    pushfq
    or qword ptr [rsp], 100h
    popfq
    call unw_small
    call unw_large
    call unw_frame
    call unw_xmm
TRAP_END trap_unwlive

; ---- unwind torture functions: each changes only nonvolatiles it saved, and restores them ----

unw_handler PROC                        ; language handler named by unw_frame; never called
unw_handler_at::
    mov eax, 1                          ; ExceptionContinueSearch
    ret
unw_handler ENDP

unw_small PROC FRAME                    ; PUSH_NONVOL + ALLOC_SMALL
unw_small_at::
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, 0B0B0B0B0B0B0B001h
    mov qword ptr [rsp], rbx
    add rsp, 20h
    pop rbx
    ret
unw_small ENDP

unw_large PROC FRAME                    ; ALLOC_LARGE (16-bit form) + SAVE_NONVOL
unw_large_at::
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 218h
    .allocstack 218h
    mov qword ptr [rsp+200h], r12
    .savereg r12, 200h
    .endprolog
    mov rsi, 0B1B1B1B1B1B1B101h
    mov rdi, 0B1B1B1B1B1B1B102h
    mov r12, 0B1B1B1B1B1B1B103h
    mov qword ptr [rsp+100h], rsi
    mov r12, qword ptr [rsp+200h]
    add rsp, 218h
    pop rdi
    pop rsi
    ret
unw_large ENDP

; SET_FPREG with offset, a body alloca that moves rsp away from the fixed frame, lea-rsp epilogue.
unw_frame PROC FRAME:unw_handler
unw_frame_at::
    push rbp
    .pushreg rbp
    push r13
    .pushreg r13
    sub rsp, 38h
    .allocstack 38h
    lea rbp, [rsp+20h]
    .setframe rbp, 20h
    .endprolog
    mov r13, 0B2B2B2B2B2B2B201h
    sub rsp, 40h
    mov qword ptr [rsp], r13
    lea rsp, [rbp+18h]
    pop r13
    pop rbp
    ret
unw_frame ENDP

unw_xmm PROC FRAME                      ; SAVE_XMM128 x2 + SAVE_NONVOL + three pushes
unw_xmm_at::
    push rbx
    .pushreg rbx
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 60h
    .allocstack 60h
    movaps xmmword ptr [rsp+20h], xmm6
    .savexmm128 xmm6, 20h
    movaps xmmword ptr [rsp+30h], xmm7
    .savexmm128 xmm7, 30h
    mov qword ptr [rsp+40h], r12
    .savereg r12, 40h
    .endprolog
    mov rbx, 0B3B3B3B3B3B3B301h
    mov r14, 0B3B3B3B3B3B3B302h
    mov r15, 0B3B3B3B3B3B3B303h
    mov r12, 0B3B3B3B3B3B3B304h
    pcmpeqd xmm6, xmm6
    xorps xmm7, xmm7
    movaps xmm6, xmmword ptr [rsp+20h]
    movaps xmm7, xmmword ptr [rsp+30h]
    mov r12, qword ptr [rsp+40h]
    add rsp, 60h
    pop r15
    pop r14
    pop rbx
    ret
unw_xmm ENDP

; Never executed (no stack probe): ALLOC_LARGE 32-bit form, SAVE_NONVOL_FAR, SAVE_XMM128_FAR.
unw_huge PROC FRAME
unw_huge_at::
    push rbx
    .pushreg rbx
    sub rsp, 100018h
    .allocstack 100018h
    mov qword ptr [rsp+80000h], rsi
    .savereg rsi, 80000h
    movaps xmmword ptr [rsp+100000h], xmm8
    .savexmm128 xmm8, 100000h
    .endprolog
    nop
    movaps xmm8, xmmword ptr [rsp+100000h]
    mov rsi, qword ptr [rsp+80000h]
    add rsp, 100018h
    pop rbx
    ret
unw_huge ENDP

unw_mframe PROC FRAME                   ; never executed: PUSH_MACHFRAME without error code
unw_mframe_at::
    .pushframe
    .endprolog
    nop
    ud2
unw_mframe ENDP

unw_mframe_code PROC FRAME              ; never executed: PUSH_MACHFRAME with error code
unw_mframe_code_at::
    .pushframe code
    .endprolog
    nop
    ud2
unw_mframe_code ENDP

END
