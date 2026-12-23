/* What NtContinue, RtlRestoreContext and NtSetContextThread (the calling thread) take from a CONTEXT: the parts its
 * ContextFlags name; the thread keeps its own registers for the others.
 * Bugs: RtlRestoreContext with a STATUS_LONGJUMP record loaded XMM6-15, MXCSR and the x87 control word from the jump buffer
 * without CONTEXT_FLOATING_POINT (test_wave_916 has the check that passes on Windows 10.0.26100); x64: XMM6-15 came back from
 * NtContinue and RtlRestoreContext as the runtime's own code had left them; i386: the same for XMM0-1 with the debug registers,
 * and for EBX, ESI and EDI after NtSetContextThread and SetThreadContext with CONTEXT_CONTROL alone.
 * CONTEXT_INTEGER: NtContinue only, RtlRestoreContext takes the context's registers either way (test_wave_1366). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN64
#define ARCH 0x100000u
#define NXMM 10             /* XMM6-15 */
#else
#define ARCH 0x10000u
#define NXMM 8              /* XMM0-7 */
#endif
#define CONTROL (ARCH | 1u)
#define INTEGER (ARCH | 2u)
#define FLOATING (ARCH | 8u)
#define DEBUGREGS (ARCH | 0x10u)
#define EXTENDED (ARCH | 0x20u)     /* i386 */
enum { LIVE = 0x77, CTX = 0xCC, JB = 0xBB };
enum { MX_LIVE = 0x3f80, MX_CTX = 0x5f80, MX_JB = 0x7f80, CW_LIVE = 0x0c7f, CW_CTX = 0x067f, CW_JB = 0x0e7f };

static int fails;
static const char *cur = "-";
#define CHECKX(v, want) do { ULONG_PTR v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d (%s): %s = %#llx, want %#llx\n", __LINE__, cur, #v, (unsigned long long)v_, (unsigned long long)w_); fails++; } } while (0)

typedef struct { BYTE xmm[NXMM][16]; ULONG_PTR bx, si; DWORD mxcsr; WORD fpcw; } OUTREGS;
struct jump_buffer64 { DWORD64 Frame, Rbx, Rsp, Rbp, Rsi, Rdi, R12, R13, R14, R15, Rip; DWORD MxCsr; WORD FpCsr, Spare; BYTE Xmm[10][16]; };
OUTREGS out __attribute__((aligned(16)));
BYTE live[16] __attribute__((aligned(16)));
void *saved_sp;
/* fn(a1, a2) with bx = si = 0x1111, every XMM register of the ABI's kept (i386: all) = live, MXCSR and the x87 control word the
 * LIVE ones; c (and jb) name the instruction behind the call. out: the registers there. */
void go(void *fn, void *a1, void *a2, CONTEXT *c, struct jump_buffer64 *jb);
#ifdef _WIN64
__asm__(".text\n.globl go\ngo:\n"
    " pushq %rbx\n pushq %rsi\n pushq %rdi\n pushq %rbp\n pushq %r12\n pushq %r13\n pushq %r14\n pushq %r15\n movq 0x68(%rsp), %r10\n subq $0xd8, %rsp\n"
    " movups %xmm6, 0x20(%rsp)\n movups %xmm7, 0x30(%rsp)\n movups %xmm8, 0x40(%rsp)\n movups %xmm9, 0x50(%rsp)\n movups %xmm10, 0x60(%rsp)\n"
    " movups %xmm11, 0x70(%rsp)\n movups %xmm12, 0x80(%rsp)\n movups %xmm13, 0x90(%rsp)\n movups %xmm14, 0xa0(%rsp)\n movups %xmm15, 0xb0(%rsp)\n"
    " leaq 1f(%rip), %rax\n movq %rax, 0xf8(%r9)\n movq %rsp, 0x98(%r9)\n movq %rsp, saved_sp(%rip)\n movq %rsp, 0x10(%r10)\n movq %rax, 0x50(%r10)\n"
    " movq %rcx, %rax\n movq %rdx, %rcx\n movq %r8, %rdx\n"
    " movaps live(%rip), %xmm6\n movaps %xmm6, %xmm7\n movaps %xmm6, %xmm8\n movaps %xmm6, %xmm9\n movaps %xmm6, %xmm10\n movaps %xmm6, %xmm11\n"
    " movaps %xmm6, %xmm12\n movaps %xmm6, %xmm13\n movaps %xmm6, %xmm14\n movaps %xmm6, %xmm15\n"
    " movl $0x1111, %ebx\n movl $0x1111, %esi\n movl $0x3f80, 0xc0(%rsp)\n ldmxcsr 0xc0(%rsp)\n movw $0x0c7f, 0xc0(%rsp)\n fldcw 0xc0(%rsp)\n"
    " call *%rax\n"
    "1: movq saved_sp(%rip), %rsp\n leaq out(%rip), %rax\n movaps %xmm6, (%rax)\n movaps %xmm7, 0x10(%rax)\n movaps %xmm8, 0x20(%rax)\n movaps %xmm9, 0x30(%rax)\n"
    " movaps %xmm10, 0x40(%rax)\n movaps %xmm11, 0x50(%rax)\n movaps %xmm12, 0x60(%rax)\n movaps %xmm13, 0x70(%rax)\n movaps %xmm14, 0x80(%rax)\n movaps %xmm15, 0x90(%rax)\n"
    " movq %rbx, 0xa0(%rax)\n movq %rsi, 0xa8(%rax)\n stmxcsr 0xb0(%rax)\n fnstcw 0xb4(%rax)\n"
    " movl $0x1f80, 0xc0(%rsp)\n ldmxcsr 0xc0(%rsp)\n movw $0x27f, 0xc0(%rsp)\n fldcw 0xc0(%rsp)\n"
    " movups 0x20(%rsp), %xmm6\n movups 0x30(%rsp), %xmm7\n movups 0x40(%rsp), %xmm8\n movups 0x50(%rsp), %xmm9\n movups 0x60(%rsp), %xmm10\n"
    " movups 0x70(%rsp), %xmm11\n movups 0x80(%rsp), %xmm12\n movups 0x90(%rsp), %xmm13\n movups 0xa0(%rsp), %xmm14\n movups 0xb0(%rsp), %xmm15\n"
    " addq $0xd8, %rsp\n popq %r15\n popq %r14\n popq %r13\n popq %r12\n popq %rbp\n popq %rdi\n popq %rsi\n popq %rbx\n ret\n");
#else
__asm__(".text\n.globl _go\n_go:\n pushl %ebx\n pushl %esi\n pushl %edi\n pushl %ebp\n subl $16, %esp\n"
    " movl 48(%esp), %ecx\n movl $1f, 0xb8(%ecx)\n movl %esp, 0xc4(%ecx)\n movl %esp, _saved_sp\n movl %ebp, 0xb4(%ecx)\n"
    " movl 36(%esp), %eax\n movl 40(%esp), %edx\n movl 44(%esp), %edi\n"
    " movaps _live, %xmm0\n movaps %xmm0, %xmm1\n movaps %xmm0, %xmm2\n movaps %xmm0, %xmm3\n movaps %xmm0, %xmm4\n movaps %xmm0, %xmm5\n movaps %xmm0, %xmm6\n movaps %xmm0, %xmm7\n"
    " movl $0x3f80, (%esp)\n ldmxcsr (%esp)\n movw $0x0c7f, (%esp)\n fldcw (%esp)\n pushl %edi\n pushl %edx\n movl $0x1111, %ebx\n movl $0x1111, %esi\n call *%eax\n"
    "1: movl _saved_sp, %esp\n movaps %xmm0, _out\n movaps %xmm1, _out+16\n movaps %xmm2, _out+32\n movaps %xmm3, _out+48\n movaps %xmm4, _out+64\n movaps %xmm5, _out+80\n movaps %xmm6, _out+96\n movaps %xmm7, _out+112\n"
    " movl %ebx, _out+128\n movl %esi, _out+132\n stmxcsr _out+136\n fnstcw _out+140\n movl $0x1f80, (%esp)\n ldmxcsr (%esp)\n movw $0x27f, (%esp)\n fldcw (%esp)\n"
    " addl $16, %esp\n popl %ebp\n popl %edi\n popl %esi\n popl %ebx\n ret\n");
#endif

/* the byte that fills all the XMM registers, 0 when they differ */
static BYTE xmm_fill(void)
{
    for (size_t i = 0; i < sizeof out.xmm; i++) if (((BYTE *)out.xmm)[i] != out.xmm[0][0]) return 0;
    return out.xmm[0][0];
}

enum fn { CONTINUE, RESTORE, LONGJUMP, SET_SELF, SET_SELF_K32, NFN };
static const char *const names[] = { "NtContinue", "RtlRestoreContext", "RtlRestoreContext(STATUS_LONGJUMP)", "NtSetContextThread(self)", "SetThreadContext(self)" };
static void *fns[NFN];
static void run(enum fn k, DWORD flags)
{
    static BYTE raw[sizeof(CONTEXT) + 1024] __attribute__((aligned(64)));
    static struct jump_buffer64 jb __attribute__((aligned(16)));
    CONTEXT *c = (CONTEXT *)raw;
    EXCEPTION_RECORD rec = { 0 };
    char label[96];
    sprintf(label, "%s, ContextFlags %#lx", names[k], (unsigned long)flags);
    cur = label;
    memset(raw, 0, sizeof raw);
    memset(&out, 0, sizeof out);
    memset(&jb, 0, sizeof jb);
    RtlCaptureContext(c);
    c->ContextFlags = flags;
    c->Dr0 = (ULONG_PTR)live; c->Dr7 = 0x401;   /* an execute breakpoint on data: never hit */
#ifdef _WIN64
    c->Rbx = c->Rsi = 0x2222;
    memset(&c->Xmm6, CTX, 160);
    c->MxCsr = c->FltSave.MxCsr = MX_CTX; c->FltSave.ControlWord = CW_CTX;
    jb.Rbx = jb.Rsi = 0x3333; jb.MxCsr = MX_JB; jb.FpCsr = CW_JB;
    memset(jb.Xmm, JB, sizeof jb.Xmm);
    rec.ExceptionCode = 0x80000026u;   /* STATUS_LONGJUMP */
    rec.NumberParameters = 1;
    rec.ExceptionInformation[0] = (ULONG_PTR)&jb;
#else
    c->Ebx = c->Esi = 0x2222;
    c->FloatSave.ControlWord = CW_CTX; c->FloatSave.TagWord = 0xffff;
    WORD cw = CW_CTX; DWORD mx = MX_CTX;
    memcpy(c->ExtendedRegisters, &cw, 2); memcpy(c->ExtendedRegisters + 24, &mx, 4); memset(c->ExtendedRegisters + 160, CTX, 128);
#endif
    if (k >= SET_SELF) go(fns[k], GetCurrentThread(), c, c, &jb);
    else go(fns[k], c, k == LONGJUMP ? &rec : NULL, c, &jb);

    BYTE fill = LIVE; DWORD mxcsr = MX_LIVE; WORD fpcw = CW_LIVE;
    if ((flags & FLOATING) == FLOATING) {
        fpcw = k == LONGJUMP ? CW_JB : CW_CTX;
        if (sizeof(void *) == 8) { fill = k == LONGJUMP ? JB : CTX; mxcsr = k == LONGJUMP ? MX_JB : MX_CTX; }
    }
    if (sizeof(void *) == 4 && (flags & EXTENDED) == EXTENDED) { fill = CTX; mxcsr = MX_CTX; }
    if (fill != xmm_fill())
        for (int i = 0; i < NXMM; i++) if (out.xmm[i][0] != fill) printf("  register %d of the %d: %02x %02x %02x %02x ...\n", i, NXMM, out.xmm[i][0], out.xmm[i][1], out.xmm[i][2], out.xmm[i][3]);
    CHECKX(xmm_fill(), fill);
    CHECKX(out.mxcsr, mxcsr);
    CHECKX(out.fpcw, fpcw);
    ULONG_PTR gp = k == LONGJUMP ? 0x3333 : (flags & INTEGER) == INTEGER || k == RESTORE ? 0x2222 : 0x1111;
    CHECKX(out.bx, gp);
    CHECKX(out.si, gp);
    if (flags & 0x10) {
        CONTEXT dr; memset(&dr, 0, sizeof dr);
        dr.ContextFlags = DEBUGREGS;
        CHECKX(SetThreadContext(GetCurrentThread(), &dr), TRUE);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    setvbuf(stdout, NULL, _IONBF, 0);
    fns[CONTINUE] = (void *)GetProcAddress(nt, "NtContinue");
    fns[RESTORE] = fns[LONGJUMP] = (void *)GetProcAddress(nt, "RtlRestoreContext");
    fns[SET_SELF] = (void *)GetProcAddress(nt, "NtSetContextThread");
    fns[SET_SELF_K32] = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetThreadContext");
    memset(live, LIVE, sizeof live);
    for (int k = CONTINUE; k < NFN; k++) {
        if (!fns[k]) { printf("FAIL: no %s\n", names[k]); return 1; }
        if (sizeof(void *) == 4 && k == LONGJUMP) continue;   /* i386: the record is not looked at */
        run(k, CONTROL);
        run(k, CONTROL | FLOATING);
        run(k, CONTROL | INTEGER);
        run(k, CONTROL | INTEGER | FLOATING);
        run(k, CONTROL | INTEGER | DEBUGREGS);
        if (sizeof(void *) == 4) run(k, CONTROL | INTEGER | FLOATING | EXTENDED);
    }
    if (fails) { printf("TEST_CONTEXT_FLAGS_1440 FAILED (%d)\n", fails); return 1; }
    printf("TEST_CONTEXT_FLAGS_1440 OK\n");
    return 0;
}
