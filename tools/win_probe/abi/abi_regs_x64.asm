; abi_regs_x64.asm - Windows x64 nonvolatile-register preservation stub + callback alignment probe
; for abi_oracle.cpp (ml64; build_msvc.cmd).
;
; uint64_t abi_call_check_regs_n(void *fn, uint64_t nargs, const uint64_t *args, uint64_t *ret_out)
;   Seeds rbx rbp rdi rsi r12-r15 xmm6-xmm15, MXCSR and the x87 control word with unique patterns,
;   clears DF, calls fn(args[0..nargs-1]) with the Windows x64 convention (32-byte shadow space,
;   rsp % 16 == 0 at the call so the callee sees rsp % 16 == 8; args 0-3 in rcx/rdx/r8/r9 and
;   mirrored into xmm0-3 so double arguments work too), stores rax into *ret_out and returns a
;   bitmask of everything the callee failed to preserve (0 = ABI clean). The caller's own
;   registers are restored either way. MXCSR sticky exception bits 0-5 are volatile and ignored.
;
; void abi_cb_thunk(void)
;   Callback entry for Windows APIs: records (rsp & 15) at entry into abi_cb_seen (bit set) and
;   tail-jumps to abi_cb_target with every argument register and the stack untouched.

OPTION CASEMAP:NONE

PUBLIC abi_call_check_regs_n
PUBLIC abi_cb_thunk
PUBLIC abi_cb_seen
PUBLIC abi_cb_target

MAXARGS   EQU 16
X_SAVE    EQU MAXARGS * 8         ; caller xmm6-15 save area (16-aligned)
L_FN      EQU X_SAVE + 160
L_NARGS   EQU L_FN + 8
L_ARGS    EQU L_FN + 16
L_RETOUT  EQU L_FN + 24
L_MXCSR   EQU L_FN + 32           ; caller MXCSR
L_FPUCW   EQU L_FN + 36           ; caller x87 CW
L_SMXCSR  EQU L_FN + 40           ; seeded MXCSR as read back
L_SFPUCW  EQU L_FN + 44           ; seeded x87 CW as read back
L_AMXCSR  EQU L_FN + 48           ; after the call
L_AFPUCW  EQU L_FN + 52
L_RET     EQU L_FN + 56
L_SELF    EQU L_FN + 64           ; holds its own address: detects a moved rsp
FRAME_SZ  EQU L_FN + 72           ; 360: 8 pushes + 360 + return address keep rsp % 16 == 0

BIT_MXCSR EQU 40000h
BIT_FPUCW EQU 80000h
BIT_DF    EQU 100000h
BIT_SP    EQU 200000h
BIT_BADARGS EQU 80000000h

.data
abi_cb_seen   DWORD 0
ALIGN 8
abi_cb_target QWORD 0
rsp_slot      QWORD 0             ; recovery only when the callee moved rsp (frame is lost then)
seed_mxcsr DWORD 9FC0h            ; all exceptions masked + FTZ + DAZ (what games set)
seed_fpucw WORD  007Fh            ; masked, 24-bit precision (D3D9 FPU setup), never the default
xpat  QWORD 0C3C3060000003C06h, 05A5A06A5A5A5A506h
      QWORD 0C3C3070000003C07h, 05A5A07A5A5A5A507h
      QWORD 0C3C3080000003C08h, 05A5A08A5A5A5A508h
      QWORD 0C3C3090000003C09h, 05A5A09A5A5A5A509h
      QWORD 0C3C30A0000003C0Ah, 05A5A0AA5A5A5A50Ah
      QWORD 0C3C30B0000003C0Bh, 05A5A0BA5A5A5A50Bh
      QWORD 0C3C30C0000003C0Ch, 05A5A0CA5A5A5A50Ch
      QWORD 0C3C30D0000003C0Dh, 05A5A0DA5A5A5A50Dh
      QWORD 0C3C30E0000003C0Eh, 05A5A0EA5A5A5A50Eh
      QWORD 0C3C30F0000003C0Fh, 05A5A0FA5A5A5A50Fh

; 64-bit seeds as text: substituted into mov r64, imm64 (no 64-bit EQU arithmetic)
SEED_RBX TEXTEQU <0A5A5010000005A01h>
SEED_RBP TEXTEQU <0A5A5020000005A02h>
SEED_RDI TEXTEQU <0A5A5030000005A03h>
SEED_RSI TEXTEQU <0A5A5040000005A04h>
SEED_R12 TEXTEQU <0A5A5050000005A05h>
SEED_R13 TEXTEQU <0A5A5060000005A06h>
SEED_R14 TEXTEQU <0A5A5070000005A07h>
SEED_R15 TEXTEQU <0A5A5080000005A08h>

CHKGPR MACRO reg, seed, bit
    mov r10, seed
    cmp reg, r10
    je @F
    or eax, bit
@@:
ENDM

CHKXMM MACRO reg, idx
    movdqu xmm0, xmmword ptr [xpat + idx * 16]
    pcmpeqb xmm0, reg
    pmovmskb ecx, xmm0
    cmp ecx, 0FFFFh
    je @F
    or eax, 100h SHL idx
@@:
ENDM

.code

abi_call_check_regs_n PROC FRAME
    push rbx
    .pushreg rbx
    push rbp
    .pushreg rbp
    push rdi
    .pushreg rdi
    push rsi
    .pushreg rsi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, FRAME_SZ
    .allocstack FRAME_SZ
    movdqa xmmword ptr [rsp + X_SAVE + 0], xmm6
    .savexmm128 xmm6, X_SAVE + 0
    movdqa xmmword ptr [rsp + X_SAVE + 16], xmm7
    .savexmm128 xmm7, X_SAVE + 16
    movdqa xmmword ptr [rsp + X_SAVE + 32], xmm8
    .savexmm128 xmm8, X_SAVE + 32
    movdqa xmmword ptr [rsp + X_SAVE + 48], xmm9
    .savexmm128 xmm9, X_SAVE + 48
    movdqa xmmword ptr [rsp + X_SAVE + 64], xmm10
    .savexmm128 xmm10, X_SAVE + 64
    movdqa xmmword ptr [rsp + X_SAVE + 80], xmm11
    .savexmm128 xmm11, X_SAVE + 80
    movdqa xmmword ptr [rsp + X_SAVE + 96], xmm12
    .savexmm128 xmm12, X_SAVE + 96
    movdqa xmmword ptr [rsp + X_SAVE + 112], xmm13
    .savexmm128 xmm13, X_SAVE + 112
    movdqa xmmword ptr [rsp + X_SAVE + 128], xmm14
    .savexmm128 xmm14, X_SAVE + 128
    movdqa xmmword ptr [rsp + X_SAVE + 144], xmm15
    .savexmm128 xmm15, X_SAVE + 144
    .endprolog

    mov [rsp + L_FN], rcx
    mov [rsp + L_NARGS], rdx
    mov [rsp + L_ARGS], r8
    mov [rsp + L_RETOUT], r9
    stmxcsr dword ptr [rsp + L_MXCSR]
    fnstcw word ptr [rsp + L_FPUCW]
    mov eax, BIT_BADARGS
    cmp rdx, MAXARGS
    ja restore
    test rdx, rdx
    jz args_done
    test r8, r8
    jz restore

    ; outgoing argument i lives at [rsp + i*8]; slots 0-3 are the shadow space
    xor eax, eax
copy_args:
    mov r10, [r8 + rax * 8]
    mov [rsp + rax * 8], r10
    inc rax
    cmp rax, rdx
    jb copy_args
args_done:
    ldmxcsr seed_mxcsr
    fldcw seed_fpucw
    stmxcsr dword ptr [rsp + L_SMXCSR]
    fnstcw word ptr [rsp + L_SFPUCW]
    mov [rsp + L_SELF], rsp
    mov rsp_slot, rsp

    mov rcx, [rsp]
    mov rdx, [rsp + 8]
    mov r8, [rsp + 16]
    mov r9, [rsp + 24]
    movq xmm0, rcx
    movq xmm1, rdx
    movq xmm2, r8
    movq xmm3, r9
    mov rbx, SEED_RBX
    mov rbp, SEED_RBP
    mov rdi, SEED_RDI
    mov rsi, SEED_RSI
    mov r12, SEED_R12
    mov r13, SEED_R13
    mov r14, SEED_R14
    mov r15, SEED_R15
    movdqu xmm6, xmmword ptr [xpat + 0]
    movdqu xmm7, xmmword ptr [xpat + 16]
    movdqu xmm8, xmmword ptr [xpat + 32]
    movdqu xmm9, xmmword ptr [xpat + 48]
    movdqu xmm10, xmmword ptr [xpat + 64]
    movdqu xmm11, xmmword ptr [xpat + 80]
    movdqu xmm12, xmmword ptr [xpat + 96]
    movdqu xmm13, xmmword ptr [xpat + 112]
    movdqu xmm14, xmmword ptr [xpat + 128]
    movdqu xmm15, xmmword ptr [xpat + 144]
    mov r11, [rsp + L_FN]
    cld
    call r11

    xor ecx, ecx
    cmp rsp, [rsp + L_SELF]
    je rsp_ok
    mov rsp, rsp_slot
    mov ecx, BIT_SP
rsp_ok:
    mov [rsp + L_RET], rax
    mov eax, ecx
    pushfq
    pop rcx
    test ecx, 400h
    jz @F
    or eax, BIT_DF
@@:
    CHKGPR rbx, SEED_RBX, 1h
    CHKGPR rbp, SEED_RBP, 2h
    CHKGPR rdi, SEED_RDI, 4h
    CHKGPR rsi, SEED_RSI, 8h
    CHKGPR r12, SEED_R12, 10h
    CHKGPR r13, SEED_R13, 20h
    CHKGPR r14, SEED_R14, 40h
    CHKGPR r15, SEED_R15, 80h
    CHKXMM xmm6, 0
    CHKXMM xmm7, 1
    CHKXMM xmm8, 2
    CHKXMM xmm9, 3
    CHKXMM xmm10, 4
    CHKXMM xmm11, 5
    CHKXMM xmm12, 6
    CHKXMM xmm13, 7
    CHKXMM xmm14, 8
    CHKXMM xmm15, 9

    stmxcsr dword ptr [rsp + L_AMXCSR]
    mov ecx, [rsp + L_AMXCSR]
    xor ecx, [rsp + L_SMXCSR]
    and ecx, 0FFC0h
    jz @F
    or eax, BIT_MXCSR
@@:
    fnstcw word ptr [rsp + L_AFPUCW]
    mov cx, [rsp + L_AFPUCW]
    cmp cx, [rsp + L_SFPUCW]
    je @F
    or eax, BIT_FPUCW
@@:
    mov rcx, [rsp + L_RETOUT]
    test rcx, rcx
    jz restore
    mov rdx, [rsp + L_RET]
    mov [rcx], rdx

restore:
    ldmxcsr dword ptr [rsp + L_MXCSR]
    fldcw word ptr [rsp + L_FPUCW]
    cld
    movdqa xmm6, xmmword ptr [rsp + X_SAVE + 0]
    movdqa xmm7, xmmword ptr [rsp + X_SAVE + 16]
    movdqa xmm8, xmmword ptr [rsp + X_SAVE + 32]
    movdqa xmm9, xmmword ptr [rsp + X_SAVE + 48]
    movdqa xmm10, xmmword ptr [rsp + X_SAVE + 64]
    movdqa xmm11, xmmword ptr [rsp + X_SAVE + 80]
    movdqa xmm12, xmmword ptr [rsp + X_SAVE + 96]
    movdqa xmm13, xmmword ptr [rsp + X_SAVE + 112]
    movdqa xmm14, xmmword ptr [rsp + X_SAVE + 128]
    movdqa xmm15, xmmword ptr [rsp + X_SAVE + 144]
    add rsp, FRAME_SZ
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    ret
abi_call_check_regs_n ENDP

; Leaf without a prolog: needs no unwind data ([rsp] is the return address throughout).
abi_cb_thunk PROC
    mov eax, esp
    and eax, 15
    lock bts dword ptr [abi_cb_seen], eax
    jmp qword ptr [abi_cb_target]
abi_cb_thunk ENDP

END
