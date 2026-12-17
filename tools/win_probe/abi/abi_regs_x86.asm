; abi_regs_x86.asm - Windows i386 nonvolatile-register preservation stub + callback alignment probe
; for abi_oracle.cpp (ml /safeseh; build_msvc.cmd).
;
; uint32_t abi_call_check_regs_stdcall(void *fn, uint32_t nargs, const uint32_t *args, uint32_t *ret_out)
;   (cdecl itself) Seeds ebx esi edi ebp, MXCSR and the x87 control word with unique patterns,
;   clears DF, pushes args right to left and calls the __stdcall fn, stores eax into *ret_out and
;   returns a bitmask of everything the callee failed to preserve (0 = ABI clean), including the
;   __stdcall stack cleanup (esp after == esp before the pushes). The caller's own registers are
;   restored either way. MXCSR sticky exception bits 0-5 are volatile and ignored.
;
; void abi_cb_thunk(void)
;   Callback entry for Windows APIs: records (esp & 15) at entry into abi_cb_seen (bit set) and
;   tail-jumps to abi_cb_target with the stack and ecx/edx untouched.

.686p
.xmm
.model flat, c
OPTION CASEMAP:NONE

PUBLIC abi_call_check_regs_stdcall
PUBLIC abi_cb_thunk
PUBLIC abi_cb_seen
PUBLIC abi_cb_target

MAXARGS   EQU 32
L_MXCSR   EQU 0                   ; caller MXCSR
L_FPUCW   EQU 4                   ; caller x87 CW
L_SMXCSR  EQU 8                   ; seeded MXCSR as read back
L_SFPUCW  EQU 12                  ; seeded x87 CW as read back
L_AMXCSR  EQU 16                  ; after the call
L_AFPUCW  EQU 20
L_RET     EQU 24
L_SELF    EQU 28                  ; holds its own address: detects a wrong __stdcall cleanup
L_SIZE    EQU 32
A_FN      EQU L_SIZE + 20         ; 4 pushes + return address
A_NARGS   EQU L_SIZE + 24
A_ARGS    EQU L_SIZE + 28
A_RETOUT  EQU L_SIZE + 32

SEED_EBX  EQU 0A5A55A01h
SEED_EBP  EQU 0A5A55A02h
SEED_EDI  EQU 0A5A55A03h
SEED_ESI  EQU 0A5A55A04h

BIT_MXCSR EQU 40000h
BIT_FPUCW EQU 80000h
BIT_DF    EQU 100000h
BIT_SP    EQU 200000h
BIT_BADARGS EQU 80000000h

.data
abi_cb_seen   DWORD 0
abi_cb_target DWORD 0
esp_slot      DWORD 0             ; recovery only after a wrong cleanup (one thread at a time)
seed_mxcsr    DWORD 9FC0h         ; all exceptions masked + FTZ + DAZ (what games set)
seed_fpucw    WORD  007Fh         ; masked, 24-bit precision (D3D9 FPU setup), never the default

CHKGPR MACRO reg, seed, bit
    cmp reg, seed
    je @F
    or eax, bit
@@:
ENDM

.code

abi_call_check_regs_stdcall PROC
    push ebp
    push ebx
    push esi
    push edi
    sub esp, L_SIZE
    stmxcsr dword ptr [esp + L_MXCSR]
    fnstcw word ptr [esp + L_FPUCW]
    mov eax, BIT_BADARGS
    mov ecx, [esp + A_NARGS]
    mov edx, [esp + A_ARGS]
    cmp ecx, MAXARGS
    ja restore
    test ecx, ecx
    jz @F
    test edx, edx
    jz restore
@@:
    ldmxcsr seed_mxcsr
    fldcw seed_fpucw
    stmxcsr dword ptr [esp + L_SMXCSR]
    fnstcw word ptr [esp + L_SFPUCW]
    mov [esp + L_SELF], esp
    mov esp_slot, esp
    mov eax, [esp + A_FN]
    test ecx, ecx
    jz args_done
push_args:
    push dword ptr [edx + ecx * 4 - 4]
    dec ecx
    jnz push_args
args_done:
    mov ebx, SEED_EBX
    mov ebp, SEED_EBP
    mov edi, SEED_EDI
    mov esi, SEED_ESI
    cld
    call eax

    xor ecx, ecx
    cmp esp, [esp + L_SELF]
    je esp_ok
    mov esp, esp_slot
    mov ecx, BIT_SP
esp_ok:
    mov [esp + L_RET], eax
    mov eax, ecx
    pushfd
    pop ecx
    test ecx, 400h
    jz @F
    or eax, BIT_DF
@@:
    CHKGPR ebx, SEED_EBX, 1h
    CHKGPR ebp, SEED_EBP, 2h
    CHKGPR edi, SEED_EDI, 4h
    CHKGPR esi, SEED_ESI, 8h

    stmxcsr dword ptr [esp + L_AMXCSR]
    mov ecx, [esp + L_AMXCSR]
    xor ecx, [esp + L_SMXCSR]
    and ecx, 0FFC0h
    jz @F
    or eax, BIT_MXCSR
@@:
    fnstcw word ptr [esp + L_AFPUCW]
    mov cx, [esp + L_AFPUCW]
    cmp cx, [esp + L_SFPUCW]
    je @F
    or eax, BIT_FPUCW
@@:
    mov ecx, [esp + A_RETOUT]
    test ecx, ecx
    jz restore
    mov edx, [esp + L_RET]
    mov [ecx], edx

restore:
    ldmxcsr dword ptr [esp + L_MXCSR]
    fldcw word ptr [esp + L_FPUCW]
    cld
    add esp, L_SIZE
    pop edi
    pop esi
    pop ebx
    pop ebp
    ret
abi_call_check_regs_stdcall ENDP

abi_cb_thunk PROC
    mov eax, esp
    and eax, 15
    lock bts abi_cb_seen, eax
    jmp dword ptr [abi_cb_target]
abi_cb_thunk ENDP

END
