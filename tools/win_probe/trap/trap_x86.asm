; trap_x86.asm - ml (x86) trap points for trap_oracle.c; same protocol as trap_x64.asm.
;
; TRAP_BEGIN saves the callee-saved registers, seeds eax..edi (except esp), xmm0-7, EFLAGS and
; MXCSR from trap_blk, records esp in trap_blk.pre and falls into <case>_ip. <case>_cont dumps
; everything into trap_blk without touching flags, then restores the caller's state.
; No handler is written in asm, so assembling with /safeseh needs no .SAFESEH directive; the
; object is still marked SafeSEH-compatible for link /SAFESEH.

.686P
.XMM
.MODEL FLAT, C
OPTION CASEMAP:NONE

EXTERN trap_blk:BYTE

; trap_blk layout (pinned by _Static_assert in trap_oracle.c); GPR slots are qwords on both arches
B_SEED   EQU 000h               ; eax ecx edx ebx esp ebp esi edi
B_OUT    EQU 080h
B_XSEED  EQU 100h               ; xmm0..xmm7
B_XOUT   EQU 200h
B_PRE    EQU 300h
B_FRAME  EQU 308h
B_OFLAGS EQU 310h
B_FN     EQU 318h
B_SFLAGS EQU 320h
B_OMXCSR EQU 328h
B_SMXCSR EQU 32Ch
B_CMXCSR EQU 330h

TRAP_BEGIN MACRO name
PUBLIC name&_ip
PUBLIC name&_cont
name PROC
    push ebp
    push ebx
    push esi
    push edi
    mov dword ptr [trap_blk+B_FRAME], esp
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
    push dword ptr [trap_blk+B_SFLAGS]
    popfd
    mov eax, dword ptr [trap_blk+B_SEED+000h]
    mov ecx, dword ptr [trap_blk+B_SEED+008h]
    mov edx, dword ptr [trap_blk+B_SEED+010h]
    mov ebx, dword ptr [trap_blk+B_SEED+018h]
    mov ebp, dword ptr [trap_blk+B_SEED+028h]
    mov esi, dword ptr [trap_blk+B_SEED+030h]
    mov edi, dword ptr [trap_blk+B_SEED+038h]
    mov dword ptr [trap_blk+B_PRE], esp
name&_ip::
ENDM

; esp is stored before pushfd moves it; mov/movdqu/stmxcsr leave the flags alone.
TRAP_END MACRO name
name&_cont::
    mov dword ptr [trap_blk+B_OUT+020h], esp
    pushfd
    pop dword ptr [trap_blk+B_OFLAGS]
    mov dword ptr [trap_blk+B_OUT+000h], eax
    mov dword ptr [trap_blk+B_OUT+008h], ecx
    mov dword ptr [trap_blk+B_OUT+010h], edx
    mov dword ptr [trap_blk+B_OUT+018h], ebx
    mov dword ptr [trap_blk+B_OUT+028h], ebp
    mov dword ptr [trap_blk+B_OUT+030h], esi
    mov dword ptr [trap_blk+B_OUT+038h], edi
    movdqu xmmword ptr [trap_blk+B_XOUT+000h], xmm0
    movdqu xmmword ptr [trap_blk+B_XOUT+010h], xmm1
    movdqu xmmword ptr [trap_blk+B_XOUT+020h], xmm2
    movdqu xmmword ptr [trap_blk+B_XOUT+030h], xmm3
    movdqu xmmword ptr [trap_blk+B_XOUT+040h], xmm4
    movdqu xmmword ptr [trap_blk+B_XOUT+050h], xmm5
    movdqu xmmword ptr [trap_blk+B_XOUT+060h], xmm6
    movdqu xmmword ptr [trap_blk+B_XOUT+070h], xmm7
    stmxcsr dword ptr [trap_blk+B_OMXCSR]
    mov esp, dword ptr [trap_blk+B_FRAME]
    ldmxcsr dword ptr [trap_blk+B_CMXCSR]
    cld
    pop edi
    pop esi
    pop ebx
    pop ebp
    ret
name ENDP
ENDM

.CODE

TRAP_BEGIN trap_av_read                 ; esi = PAGE_NOACCESS page + off
    mov eax, dword ptr [esi]
TRAP_END trap_av_read

TRAP_BEGIN trap_av_write                ; esi = PAGE_READONLY page + off
    mov dword ptr [esi], eax
TRAP_END trap_av_write

TRAP_BEGIN trap_av_exec                 ; esi = PAGE_READWRITE (NX) page filled with ud2
    call esi
TRAP_END trap_av_exec

TRAP_BEGIN trap_guard_read              ; esi = PAGE_GUARD page + off
    mov eax, dword ptr [esi]
TRAP_END trap_guard_read

TRAP_BEGIN trap_guard_write             ; esi = PAGE_GUARD page + off
    mov dword ptr [esi], eax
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

TRAP_BEGIN trap_div0                    ; ecx = 0
    idiv ecx
TRAP_END trap_div0

TRAP_BEGIN trap_int_min_div             ; edx:eax = INT32_MIN, ecx = -1
    idiv ecx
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

; popfd sets TF: the first trap lands after nop, the second after pushfd (whose image carries TF).
TRAP_BEGIN trap_tf_step
    pushfd
    or dword ptr [esp], 100h
    popfd
    nop
    pushfd
    popfd
TRAP_END trap_tf_step

TRAP_BEGIN trap_ctx_restore             ; the VEH rewrites the context and resumes at _cont
    ud2
TRAP_END trap_ctx_restore

TRAP_BEGIN trap_capture                 ; ecx = CONTEXT buffer, B_FN = RtlCaptureContext (stdcall)
    push ecx
    call dword ptr [trap_blk+B_FN]
TRAP_END trap_capture

TRAP_BEGIN trap_fastfail                ; child only: FAST_FAIL_FATAL_APP_EXIT
    mov ecx, 7
    int 29h
TRAP_END trap_fastfail

END
