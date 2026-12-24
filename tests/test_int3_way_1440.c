/* Wave 1440, AI1-1 / INT3-1 (Aion 2: 61,700 int3 a second): the way of an int3 to the program's handler and back, and stops in dispatch.
 *   count N   N int3 and nothing else: run_tests.sh counts the system calls (bug: the kernel's signal mask was changed twice and the handler
 *             left by a system call for each one)
 *   regs      all registers, the flags, the vector and floating-point state in the handler's CONTEXT, in the handler and behind the int3
 *   stops     SuspendThread, GetThreadContext, SetThreadContext and TerminateThread against threads that do nothing but int3
 *   dispatch  the same with 60 more handlers, so that it stops in the dispatcher more often, and SetThreadContext sends it elsewhere from there
 *             (bugs: such a stop showed the thread's start address and registers of the runtime; one of the handlers was gone afterwards)
 *   flags     SetThreadContext sets only the trap flag at the dispatcher's entry, the int3 had CF, ZF, SF and OF set and many SEH frames are asked
 *             behind the vectored handlers (bug: the dispatcher went on with the program's flags and the exception was unhandled)
 *   late      a trap flag set behind the last frame's answer raises a single step, too. RED, 32-bit nearly always, 64-bit about 1 in 100 such stops, and
 *             so not in run_tests.sh yet: row SDV-1, older than the parts above (the exception's CONTEXT is loaded and the trap flag is gone)
 *   raise     stops as in dispatch with RaiseException (bug, 32-bit: nearly every stop showed the start address)
 *   calls     a thread that calls GetProcessHeap all the time (bug, 32-bit: some stops showed the start address)
 *   apcs      special APCs into such a thread (x64)
 *   hang      the handler of an int3 faults in the runtime and the report of that hangs: the watchdog ends the process (x64, TITANIA_TEST_HOOKS=1)
 *   nested    an int3 in the handler, three deep; a data breakpoint on the memory of the CONTEXT
 *   overflow  int3 on the last bytes of a stack: the overflow comes, and as an overflow
 *   speed N   microseconds for an int3 with N threads (no check) */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <malloc.h>

static int fails;
#define CHECK(c, ...) do { int ok_ = !!(c); printf("%s ", ok_ ? "    " : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!ok_) fails++; } while (0)
static LONGLONG now_us(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return c.QuadPart * 1000000 / f.QuadPart; }

/* int3_regs(in, out): loads everything from in, int3, stores everything to out. avx: the YMM registers whole */
#ifdef _WIN64
enum { AX, CX, DX, BX, BP, SI, DI, R8, R9, R10, R11, R12, R13, R14, R15, GPRS, VECS = 16 };
#define IP Rip
#define SP Rsp
#else
enum { AX, CX, DX, BX, BP, SI, DI, GPRS, VECS = 8 };
#define IP Eip
#define SP Esp
#endif
struct regs { ULONG_PTR g[15], flags; double st; DWORD mxcsr; WORD cw, pad; DWORD avx, pad2[11]; BYTE v[16][32]; };
_Static_assert(offsetof(struct regs, st) == 16 * sizeof(ULONG_PTR) && sizeof(double) == 8, "in int3_regs");
void int3_regs(const struct regs *in, struct regs *out);
extern char int3_at[];
#ifdef _WIN64
_Static_assert(offsetof(struct regs, v) == 0xc0 && offsetof(struct regs, avx) == 0x90, "in int3_regs");
__asm__(".text\n.globl int3_regs, int3_at\nint3_regs:\n"
        "    push %rbx\n    push %rbp\n    push %rsi\n    push %rdi\n    push %r12\n    push %r13\n    push %r14\n    push %r15\n    sub $0xb8, %rsp\n"
        ".irp n,6,7,8,9,10,11,12,13,14,15\n    movups %xmm\\n, (\\n-6)*16(%rsp)\n.endr\n"
        "    mov %rdx, 0xa0(%rsp)\n    stmxcsr 0xa8(%rsp)\n    fnstcw 0xac(%rsp)\n"
        "    ldmxcsr 0x88(%rcx)\n    fldcw 0x8c(%rcx)\n    fldl 0x80(%rcx)\n"
        "    cmpl $0, 0x90(%rcx)\n    je 1f\n"
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n    vmovups 0xc0+\\n*32(%rcx), %ymm\\n\n.endr\n    jmp 2f\n1:\n"
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n    movups 0xc0+\\n*32(%rcx), %xmm\\n\n.endr\n2:\n"
        "    push 0x78(%rcx)\n    popfq\n"
        "    mov 0x00(%rcx), %rax\n    mov 0x10(%rcx), %rdx\n    mov 0x18(%rcx), %rbx\n    mov 0x20(%rcx), %rbp\n    mov 0x28(%rcx), %rsi\n    mov 0x30(%rcx), %rdi\n"
        "    mov 0x38(%rcx), %r8\n    mov 0x40(%rcx), %r9\n    mov 0x48(%rcx), %r10\n    mov 0x50(%rcx), %r11\n    mov 0x58(%rcx), %r12\n    mov 0x60(%rcx), %r13\n    mov 0x68(%rcx), %r14\n    mov 0x70(%rcx), %r15\n"
        "    mov 0x08(%rcx), %rcx\n"
        "int3_at:\n    int3\n"
        "    pushfq\n    push %rcx\n    mov 0xb0(%rsp), %rcx\n    mov %rax, 0x00(%rcx)\n    pop 0x08(%rcx)\n    pop 0x78(%rcx)\n    cld\n    push $0x202\n    popfq\n"
        "    mov %rdx, 0x10(%rcx)\n    mov %rbx, 0x18(%rcx)\n    mov %rbp, 0x20(%rcx)\n    mov %rsi, 0x28(%rcx)\n    mov %rdi, 0x30(%rcx)\n"
        "    mov %r8, 0x38(%rcx)\n    mov %r9, 0x40(%rcx)\n    mov %r10, 0x48(%rcx)\n    mov %r11, 0x50(%rcx)\n    mov %r12, 0x58(%rcx)\n    mov %r13, 0x60(%rcx)\n    mov %r14, 0x68(%rcx)\n    mov %r15, 0x70(%rcx)\n"
        "    cmpl $0, 0x90(%rcx)\n    je 1f\n"
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n    vmovups %ymm\\n, 0xc0+\\n*32(%rcx)\n.endr\n    vzeroupper\n    jmp 2f\n1:\n"
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n    movups %xmm\\n, 0xc0+\\n*32(%rcx)\n.endr\n2:\n"
        "    stmxcsr 0x88(%rcx)\n    fnstcw 0x8c(%rcx)\n    fstpl 0x80(%rcx)\n    ldmxcsr 0xa8(%rsp)\n    fldcw 0xac(%rsp)\n"
        ".irp n,6,7,8,9,10,11,12,13,14,15\n    movups (\\n-6)*16(%rsp), %xmm\\n\n.endr\n"
        "    add $0xb8, %rsp\n    pop %r15\n    pop %r14\n    pop %r13\n    pop %r12\n    pop %rdi\n    pop %rsi\n    pop %rbp\n    pop %rbx\n    ret\n");
#else
_Static_assert(offsetof(struct regs, st) == 0x40 && offsetof(struct regs, mxcsr) == 0x48 && offsetof(struct regs, avx) == 0x50 && offsetof(struct regs, v) == 0x80, "in int3_regs");
__asm__(".text\n.globl _int3_regs, _int3_at\n_int3_regs:\n"
        "    push %ebx\n    push %ebp\n    push %esi\n    push %edi\n    sub $8, %esp\n    mov 28(%esp), %ecx\n"
        "    stmxcsr (%esp)\n    fnstcw 4(%esp)\n    ldmxcsr 0x48(%ecx)\n    fldcw 0x4c(%ecx)\n    fldl 0x40(%ecx)\n"
        "    cmpl $0, 0x50(%ecx)\n    je 1f\n"
        ".irp n,0,1,2,3,4,5,6,7\n    vmovups 0x80+\\n*32(%ecx), %ymm\\n\n.endr\n    jmp 2f\n1:\n"
        ".irp n,0,1,2,3,4,5,6,7\n    movups 0x80+\\n*32(%ecx), %xmm\\n\n.endr\n2:\n"
        "    pushl 0x3c(%ecx)\n    popfl\n"
        "    mov 0x00(%ecx), %eax\n    mov 0x08(%ecx), %edx\n    mov 0x0c(%ecx), %ebx\n    mov 0x10(%ecx), %ebp\n    mov 0x14(%ecx), %esi\n    mov 0x18(%ecx), %edi\n    mov 0x04(%ecx), %ecx\n"
        "_int3_at:\n    int3\n"
        "    pushfl\n    push %ecx\n    mov 40(%esp), %ecx\n    mov %eax, 0x00(%ecx)\n    popl 0x04(%ecx)\n    popl 0x3c(%ecx)\n    cld\n    pushl $0x202\n    popfl\n"
        "    mov %edx, 0x08(%ecx)\n    mov %ebx, 0x0c(%ecx)\n    mov %ebp, 0x10(%ecx)\n    mov %esi, 0x14(%ecx)\n    mov %edi, 0x18(%ecx)\n"
        "    cmpl $0, 0x50(%ecx)\n    je 1f\n"
        ".irp n,0,1,2,3,4,5,6,7\n    vmovups %ymm\\n, 0x80+\\n*32(%ecx)\n.endr\n    vzeroupper\n    jmp 2f\n1:\n"
        ".irp n,0,1,2,3,4,5,6,7\n    movups %xmm\\n, 0x80+\\n*32(%ecx)\n.endr\n2:\n"
        "    stmxcsr 0x48(%ecx)\n    fnstcw 0x4c(%ecx)\n    fstpl 0x40(%ecx)\n    ldmxcsr (%esp)\n    fldcw 4(%esp)\n"
        "    add $8, %esp\n    pop %edi\n    pop %esi\n    pop %ebp\n    pop %ebx\n    ret\n");
#endif
/* where SetThreadContext sends a stopped thread: changes no register and goes back to where it was */
void detour(void);
volatile ULONG_PTR detour_to, detoured;
#ifdef _WIN64
__asm__(".text\n.globl detour\ndetour:\n    movq $1, detoured(%rip)\n    jmp *detour_to(%rip)\n");
#else
__asm__(".text\n.globl _detour\n_detour:\n    movl $1, _detoured\n    jmp *_detour_to\n");
#endif
static struct regs in;
static void fill(void)
{
    in.avx = IsProcessorFeaturePresent(39);   /* PF_AVX_INSTRUCTIONS_AVAILABLE */
    for (int i = 0; i < GPRS; i++) in.g[i] = (ULONG_PTR)0x1122334455667788ull * (ULONG_PTR)(2 * i + 3);
    in.flags = 0x8d7 | 0x400 | 0x200;   /* OF SF ZF AF PF CF, DF */
    in.mxcsr = 0x7fa5;   /* rounds to zero, two flags set */
    in.cw = 0xe7f;       /* 53 bits, rounds to zero */
    in.st = 1234.5;
    for (int i = 0; i < VECS; i++) for (int k = 0; k < (in.avx ? 32 : 16); k++) in.v[i][k] = (BYTE)(i * 37 + k + 1);
}
/* one int3; how many of the registers were not the same behind it */
static int once(void)
{
    struct regs out;
    int bad = 0;
    memset(&out, 0, sizeof out);
    out.avx = in.avx;
    int3_regs(&in, &out);
    for (int i = 0; i < GPRS; i++) bad += out.g[i] != in.g[i];
    bad += ((out.flags ^ in.flags) & 0xed5) != 0;
    bad += out.mxcsr != in.mxcsr; bad += out.cw != in.cw; bad += out.st != in.st;
    for (int i = 0; i < VECS; i++) bad += memcmp(out.v[i], in.v[i], 32) != 0;
    return bad;
}
static int context_wrong(const CONTEXT *c)
{
#ifdef _WIN64
    const ULONG_PTR g[GPRS] = { c->Rax, c->Rcx, c->Rdx, c->Rbx, c->Rbp, c->Rsi, c->Rdi, c->R8, c->R9, c->R10, c->R11, c->R12, c->R13, c->R14, c->R15 };
    const BYTE *x = (const BYTE *)c->FltSave.XmmRegisters;
    int bad = c->MxCsr != in.mxcsr || c->FltSave.ControlWord != in.cw;
#else
    const ULONG_PTR g[GPRS] = { c->Eax, c->Ecx, c->Edx, c->Ebx, c->Ebp, c->Esi, c->Edi };
    const BYTE *x = c->ExtendedRegisters + 160;
    int bad = *(const DWORD *)(c->ExtendedRegisters + 24) != in.mxcsr || (WORD)c->FloatSave.ControlWord != in.cw;
#endif
    for (int i = 0; i < GPRS; i++) bad += g[i] != in.g[i];
    for (int i = 0; i < VECS; i++) bad += memcmp(x + 16 * i, in.v[i], 16) != 0;
    return bad + (((c->EFlags ^ in.flags) & 0xed5) != 0);
}
enum { RAISED = 0xE0001234 };
static volatile LONG hits, other, ctx_bad, live_bad, look, steps, overflows, handled;   /* handled: the last of the handlers has seen this int3 */
static volatile ULONG_PTR ctx_at, arm;
static volatile DWORD seen_mx[1024];   /* of the last of the handlers, by hits */
static volatile WORD seen_cw[1024];
static volatile LONG framed, asked;   /* part flags: the frames get the int3; how many were asked */
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    CONTEXT *c = e->ContextRecord;
    const DWORD code = e->ExceptionRecord->ExceptionCode;
    if (code == STATUS_STACK_OVERFLOW) { InterlockedIncrement(&overflows); ExitThread(77); }
    if (code == STATUS_SINGLE_STEP) { steps++; return EXCEPTION_CONTINUE_EXECUTION; }
    if (code == RAISED) { hits++; return EXCEPTION_CONTINUE_EXECUTION; }
    if (code != STATUS_BREAKPOINT) { other++; return EXCEPTION_CONTINUE_SEARCH; }
    if (framed) return EXCEPTION_CONTINUE_SEARCH;
    if (look) {
        DWORD mx; WORD cw;
        __asm__ volatile("stmxcsr %0\n    fnstcw %1" : "=m"(mx), "=m"(cw));
        live_bad += mx != in.mxcsr || cw != in.cw;
        ctx_bad += context_wrong(c) || c->IP != (ULONG_PTR)int3_at || e->ExceptionRecord->ExceptionAddress != (void *)int3_at || e->ExceptionRecord->NumberParameters != 1;
        ctx_at = (ULONG_PTR)c;
    }
    if (arm) {
        c->ContextFlags |= CONTEXT_DEBUG_REGISTERS;
        c->Dr0 = arm == 1 ? 0 : arm; c->Dr6 = 0; c->Dr7 = arm == 1 ? 0 : 0x10001 | (sizeof(void *) == 8 ? 0x80000 : 0xc0000);   /* a write */
        arm = 0;
    }
    __asm__ volatile("stmxcsr %0\n    fnstcw %1" : "=m"(seen_mx[(hits + 1) & 1023]), "=m"(seen_cw[(hits + 1) & 1023]));
    handled = 1;
    c->IP = (ULONG_PTR)e->ExceptionRecord->ExceptionAddress + 1;   /* (twice for one int3 with a detour) */
    InterlockedIncrement(&hits);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static volatile LONG stop;
static volatile LONG_PTR lost;
static volatile ULONG_PTR stack_lo, stack_hi;   /* of the thread */
static DWORD WINAPI storm(void *p)
{
    MEMORY_BASIC_INFORMATION m;
    VirtualQuery(&p, &m, sizeof m);
    stack_lo = (ULONG_PTR)m.AllocationBase; stack_hi = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackBase;
    while (!stop) { handled = 0; InterlockedExchangeAdd((volatile LONG *)&lost, once()); }
    return 0;
}
static HANDLE start_storm(LPTHREAD_START_ROUTINE storm)
{
    LONG seen = hits;
    HANDLE t = CreateThread(NULL, 0, storm, NULL, 0, NULL);
    while (hits < seen + 10) Sleep(0);
    return t;
}
static void end_storm(HANDLE t, const char *what)
{
    stop = 1;
    DWORD w = WaitForSingleObject(t, 3000);
    CHECK(!w && !lost && !other, "%s: the thread ends %lx, registers lost %ld, other exceptions %ld", what, w, (LONG)lost, other);
    CloseHandle(t);
    stop = 0; lost = 0;
}

static void test_regs(void)
{
    int bad = 0;
    look = 1;
    for (int i = 0; i < 100; i++) bad += once();
    CHECK(hits == 100 && !bad && !ctx_bad && !live_bad, "100 int3: %ld in the handler, registers lost %d, wrong in the CONTEXT %ld, MXCSR or control word wrong in the handler %ld", hits, bad, ctx_bad, live_bad);
#ifdef _WIN64
    DWORD a, b, c, d;
    __asm__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(7), "c"(0));
    if (c >> 4 & 1) {   /* OSPKE: the protection keys of the thread */
        DWORD was, now;
        __asm__ volatile("rdpkru" : "=a"(was), "=d"(d) : "c"(0));
        const DWORD want = was ^ 0x0000cc00;
        __asm__ volatile("wrpkru" :: "a"(want), "c"(0), "d"(0));
        bad = once();
        __asm__ volatile("rdpkru" : "=a"(now), "=d"(d) : "c"(0));
        __asm__ volatile("wrpkru" :: "a"(was), "c"(0), "d"(0));
        CHECK(now == want && !bad, "PKRU behind an int3 %lx, was %lx", now, want);
    }
#endif
}
static void set_fp(CONTEXT *c, DWORD mxcsr, WORD cw)
{
#ifdef _WIN64
    c->MxCsr = c->FltSave.MxCsr = mxcsr; c->FltSave.ControlWord = cw;
#else
    *(DWORD *)(c->ExtendedRegisters + 24) = mxcsr; *(WORD *)c->ExtendedRegisters = cw; c->FloatSave.ControlWord = 0xffff0000u | cw;
#endif
}
static LONG CALLBACK idle(EXCEPTION_POINTERS *e) { (void)e; return EXCEPTION_CONTINUE_SEARCH; }
static volatile LONG called;
static LONG CALLBACK mark(EXCEPTION_POINTERS *e) { (void)e; called++; return EXCEPTION_CONTINUE_SEARCH; }
/* shown at the first instruction of KiUserExceptionDispatcher: its CONTEXT is on the stack */
static int dispatcher_wrong(const CONTEXT *c)
{
#ifdef _WIN64
    const CONTEXT *x = (const CONTEXT *)c->Rsp;
#else
    const CONTEXT *x = ((const CONTEXT **)c->Esp)[1];
#endif
    return context_wrong(x) + (x->IP != (ULONG_PTR)int3_at && x->IP != (ULONG_PTR)int3_at + 1);
}
static void test_stops(int more)
{
    const ULONG_PTR kued = (ULONG_PTR)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserExceptionDispatcher");
    struct { void *next, *prev; ULONG_PTR *count; } *h[2][30];
    for (int i = 0; i < more; i++) { h[0][i] = AddVectoredExceptionHandler(1, idle); h[1][i] = AddVectoredContinueHandler(1, idle); }
    LONG in_kued = 0, kued_wrong = 0, detours = 0, kicks = 0, kicks_lost = 0;
    HANDLE t = start_storm(storm);
    LONG stops = 0, failed = 0, wrong = 0, at = 0, outside = 0, start = 0, before = hits;
    LONGLONG longest = 0;
    for (LONGLONG from = now_us(); now_us() - from < 500000; stops++) {
        CONTEXT __attribute__((aligned(16))) c;
        memset(&c, 0, sizeof c);
        c.ContextFlags = CONTEXT_FULL | CONTEXT_FLOATING_POINT | (sizeof(void *) == 4 ? 0x20 /* CONTEXT_EXTENDED_REGISTERS */ : 0);
        LONGLONG s = now_us();
        failed += SuspendThread(t) != 0;
        s = now_us() - s;
        if (s > longest) longest = s;
        failed += !GetThreadContext(t, &c);
        if (c.IP == (ULONG_PTR)int3_at || c.IP == (ULONG_PTR)int3_at + 1) { at++; wrong += context_wrong(&c) != 0; }
        if (c.IP == kued) {   /* entered with the registers of the int3, the direction flag clear */
            CONTEXT x = c;
            x.EFlags ^= 0x400;
            in_kued++; kued_wrong += (context_wrong(&x) || dispatcher_wrong(&c)) != 0;
        }
        const BOOL send = more && stops % 2 && (c.IP == kued || c.IP == (ULONG_PTR)int3_at + 1);
        outside += !c.IP || c.SP < stack_lo || c.SP > stack_hi;
        start += c.IP == (ULONG_PTR)storm;
        LONG seen = hits;
        if (send) { detours++; detour_to = c.IP; detoured = 0; c.IP = (ULONG_PTR)detour; }
        /* still before the last handler: that one runs with the MXCSR and the control word set here; the trap flag raises a single step */
        const LONG stepped = steps;
        const int kick = more && c.IP == kued && !handled ? stops % 4 == 0 ? 1 : stops % 4 == 2 ? 2 : 0 : 0;
        if (kick == 1) c.EFlags |= 0x100;
        if (kick == 2) set_fp(&c, in.mxcsr ^ 0x8000, in.cw ^ 0x100);
        failed += !SetThreadContext(t, &c) || ResumeThread(t) != 1;
        while (send && !detoured && now_us() - from < 1000000) YieldProcessor();
        failed += send && !detoured;
        while (hits == seen && now_us() - from < 1000000) YieldProcessor();
        const DWORD kick_mx = seen_mx[(seen + 1) & 1023];
        const WORD kick_cw = seen_cw[(seen + 1) & 1023];
        kicks += kick != 0;
        kicks_lost += (kick == 1 && steps == stepped) || (kick == 2 && (kick_mx != (in.mxcsr ^ 0x8000) || kick_cw != (in.cw ^ 0x100)));
        for (int i = stops % 97; i > 0; i--) YieldProcessor();   /* (to another place each time) */
    }
    CHECK(stops > 100 && hits - before >= stops && !failed && !wrong && !start && !kued_wrong && !outside && longest < 400000, "%s, %ld calls failed, %ld stops at the int3 with other registers, %ld at the start address, %ld of %ld in the dispatcher with other registers, %ld outside its stack, longest SuspendThread %s", stops > 100 ? "stopped all the time" : "hardly stopped", failed, wrong, start, kued_wrong, in_kued, outside, longest < 400000 ? "short" : "too long");
    CHECK(!more || (in_kued && detours), "%ld stops in the dispatcher, sent elsewhere %ld times", in_kued, detours);
    printf("     %ld stops, %ld at the int3, longest %lld us, %ld int3\n", stops, at, longest, hits);
    end_storm(t, "SuspendThread and SetThreadContext");
    CHECK(!kicks_lost && (!more || kicks), "MXCSR, control word or trap flag set in the dispatcher %ld times, without effect %ld times", kicks, kicks_lost);
    int gone = 0, counts = 0;
    for (int i = 0; i < more; i++) {
        counts += (*h[0][i]->count != 1) + (*h[1][i]->count != 1);
        gone += !RemoveVectoredExceptionHandler(h[0][i]) + !RemoveVectoredContinueHandler(h[1][i]);
    }
    CHECK(!gone && !counts, "of %d handlers %d are gone, %d have another count of references than 1", 2 * more, gone, counts);
    int ended = 0;
    for (int i = 0; i < 30; i++) {
        t = start_storm(storm);
        ended += TerminateThread(t, 5) && !WaitForSingleObject(t, 1000);
        CloseHandle(t);
    }
    CHECK(ended == 30, "TerminateThread ended %d of 30", ended);
}
/* flags_int3: an int3 (int3_done behind it) with CF, PF, AF, ZF, SF and OF set, returns the flags behind it. framed_int3: the same below depth frames with on_frame */
enum { FRAMES = 200, FLAGS = 0x8d5 };
static int depth;   /* up to FRAMES, so many that a stop comes while they are still asked */
extern char int3_done[];
ULONG_PTR flags_int3(void);
int on_frame(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, void *d)
{
    (void)frame; (void)d;
    if (r->ExceptionCode != STATUS_BREAKPOINT || ++asked < depth) return 1;   /* ExceptionContinueSearch */
    c->IP = (ULONG_PTR)r->ExceptionAddress + 1;
    InterlockedIncrement(&hits);
    return 0;
}
#ifdef _WIN64
__asm__(".text\n.globl flags_int3\nflags_int3:\n    pushq $0xad7\n    popfq\n    int3\n.globl int3_done\nint3_done:\n    pushfq\n    pop %rax\n    ret\n"
        ".globl frames\n.seh_proc frames\nframes:\n    sub $0x28, %rsp\n    .seh_stackalloc 0x28\n    .seh_handler on_frame, @except\n    .seh_endprologue\n"
        "    dec %ecx\n    jz 1f\n    call frames\n    jmp 2f\n1:  call flags_int3\n2:  nop\n    add $0x28, %rsp\n    ret\n    .seh_endproc\n");
ULONG_PTR frames(int n);
static ULONG_PTR framed_int3(void) { return frames(depth); }
#else
__asm__(".text\n.globl _flags_int3\n_flags_int3:\n    pushl $0xad7\n    popfl\n    int3\n.globl _int3_done\n_int3_done:\n    pushfl\n    pop %eax\n    ret\n");
static ULONG_PTR framed_int3(void)
{
    struct { void *next, *handler; } volatile f[FRAMES];
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    void *old = tib->ExceptionList;
    for (int i = 0; i < depth; i++) { f[i].next = i + 1 < depth ? (void *)&f[i + 1] : old; f[i].handler = on_frame; }
    *(void *volatile *)&tib->ExceptionList = (void *)&f[0];
    const ULONG_PTR flags = flags_int3();
    *(void *volatile *)&tib->ExceptionList = old;
    return flags;
}
#endif
static DWORD WINAPI framed_storm(void *p)
{
    (void)p;
    while (!stop) { asked = 0; lost += (framed_int3() & FLAGS) != FLAGS || asked != depth; }
    return 0;
}
static void test_flags(void)
{
    const ULONG_PTR kued = (ULONG_PTR)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserExceptionDispatcher");
    for (int i = 0; i < 30; i++) AddVectoredExceptionHandler(1, mark);
    framed = 1;
    depth = sizeof(void *) == 4 ? FRAMES : 12;
    HANDLE t = start_storm(framed_storm);
    LONG stops = 0, failed = 0, kicks = 0, kicks_lost = 0;
    for (LONGLONG from = now_us(); now_us() - from < 500000; stops++) {
        CONTEXT __attribute__((aligned(16))) c;
        memset(&c, 0, sizeof c);
        c.ContextFlags = CONTEXT_FULL;
        volatile LONG *const at = stops % 3 == 1 ? &called : &asked;   /* two of three to where handlers are called, one of them to the frames */
        for (LONG was = *at; stops % 3 && *at == was && now_us() - from < 1000000; ) YieldProcessor();
        for (int i = stops % 31; i > 0; i--) YieldProcessor();
        failed += SuspendThread(t) != 0 || !GetThreadContext(t, &c);
        const LONG seen = hits, stepped = steps;
        const BOOL kick = c.IP == kued && asked < depth;   /* (behind the last frame: part late) */
        if (kick) { c.EFlags |= 0x100; kicks++; }
        failed += !SetThreadContext(t, &c) || ResumeThread(t) != 1;
        while (hits == seen && now_us() - from < 1000000) YieldProcessor();
        kicks_lost += kick && steps == stepped;
        for (int i = stops % 97; i > 0; i--) YieldProcessor();
    }
    CHECK(stops > 100 && kicks && !failed && !kicks_lost, "%ld stops, trap flag set in the dispatcher %ld times, %ld times no single step, %ld calls failed", stops, kicks, kicks_lost, failed);
    end_storm(t, "trap flag in the dispatcher");
}
static void test_late(void)
{
    const ULONG_PTR kued = (ULONG_PTR)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserExceptionDispatcher");
    framed = 1;
    depth = FRAMES;
    HANDLE t = start_storm(framed_storm);
    LONG stops = 0, failed = 0, late = 0, late_lost = 0;
    for (LONGLONG from = now_us(); now_us() - from < 1000000; stops++) {
        CONTEXT __attribute__((aligned(16))) c;
        memset(&c, 0, sizeof c);
        c.ContextFlags = CONTEXT_FULL;
        /* the stop takes a while to come: from a frame that wanders to the last one */
        for (const LONG at = FRAMES - stops % FRAMES; asked < at && now_us() - from < 1500000; ) YieldProcessor();
        for (int i = stops / FRAMES % 31; i > 0; i--) YieldProcessor();
        failed += SuspendThread(t) != 0 || !GetThreadContext(t, &c);
        const LONG seen = hits, stepped = steps;
        /* not in on_frame itself: a step over its "hits" is counted behind it. framed_storm: what a stop in the runtime's code has shown */
        const BOOL kick = asked == depth && (c.IP == kued || c.IP == (ULONG_PTR)int3_done || c.IP == (ULONG_PTR)framed_storm);
        if (kick) { c.EFlags |= 0x100; late++; }
        failed += !SetThreadContext(t, &c) || ResumeThread(t) != 1;
        while (hits == seen && now_us() - from < 1500000) YieldProcessor();
        late_lost += kick && steps == stepped;
        for (int i = stops % 97; i > 0; i--) YieldProcessor();
    }
    CHECK(stops > 100 && late && !failed && !late_lost, "%ld stops, trap flag set behind the last frame %ld times, %ld times no single step, %ld calls failed", stops, late, late_lost, failed);
    end_storm(t, "trap flag behind the last frame");
}
/* raise_once: RaiseException with a value in each nonvolatile register; 1: one of them is another behind it, at raise_back */
int raise_once(void);
extern char raise_back[];
void (WINAPI *raise_fn)(DWORD, DWORD, DWORD, const ULONG_PTR *) = RaiseException;
#ifdef _WIN64
__asm__(".text\n.globl raise_once, raise_back\nraise_once:\n    push %rbx\n    push %rbp\n    push %rsi\n    push %rdi\n    push %r12\n    push %r13\n    push %r14\n    push %r15\n    sub $0x28, %rsp\n"
        "    mov $0x11111101, %ebx\n    mov $0x11111102, %ebp\n    mov $0x11111103, %esi\n    mov $0x11111104, %edi\n    mov $0x11111105, %r12d\n    mov $0x11111106, %r13d\n    mov $0x11111107, %r14d\n    mov $0x11111108, %r15d\n"
        "    mov $0xE0001234, %ecx\n    xor %edx, %edx\n    xor %r8d, %r8d\n    xor %r9d, %r9d\n    call *raise_fn(%rip)\nraise_back:\n    mov $1, %eax\n"
        "    cmp $0x11111101, %rbx\n    jne 1f\n    cmp $0x11111102, %rbp\n    jne 1f\n    cmp $0x11111103, %rsi\n    jne 1f\n    cmp $0x11111104, %rdi\n    jne 1f\n"
        "    cmp $0x11111105, %r12\n    jne 1f\n    cmp $0x11111106, %r13\n    jne 1f\n    cmp $0x11111107, %r14\n    jne 1f\n    cmp $0x11111108, %r15\n    jne 1f\n    xor %eax, %eax\n"
        "1:  add $0x28, %rsp\n    pop %r15\n    pop %r14\n    pop %r13\n    pop %r12\n    pop %rdi\n    pop %rsi\n    pop %rbp\n    pop %rbx\n    ret\n");
static BOOL raise_wrong(const CONTEXT *c) { return c->Rbx != 0x11111101 || c->Rbp != 0x11111102 || c->Rsi != 0x11111103 || c->Rdi != 0x11111104 || c->R12 != 0x11111105 || c->R13 != 0x11111106 || c->R14 != 0x11111107 || c->R15 != 0x11111108; }
#else
__asm__(".text\n.globl _raise_once, _raise_back\n_raise_once:\n    push %ebx\n    push %ebp\n    push %esi\n    push %edi\n"
        "    mov $0x11111101, %ebx\n    mov $0x11111102, %ebp\n    mov $0x11111103, %esi\n    mov $0x11111104, %edi\n"
        "    push $0\n    push $0\n    push $0\n    push $0xE0001234\n    call *_raise_fn\n_raise_back:\n    mov $1, %eax\n"
        "    cmp $0x11111101, %ebx\n    jne 1f\n    cmp $0x11111102, %ebp\n    jne 1f\n    cmp $0x11111103, %esi\n    jne 1f\n    cmp $0x11111104, %edi\n    jne 1f\n    xor %eax, %eax\n"
        "1:  pop %edi\n    pop %esi\n    pop %ebp\n    pop %ebx\n    ret\n");
static BOOL raise_wrong(const CONTEXT *c) { return c->Ebx != 0x11111101 || c->Ebp != 0x11111102 || c->Esi != 0x11111103 || c->Edi != 0x11111104; }
#endif
static DWORD WINAPI raises(void *p) { (void)p; while (!stop) lost += raise_once(); return 0; }
static DWORD WINAPI calls(void *p) { (void)p; while (!stop) { GetProcessHeap(); hits++; } return 0; }
static void test_shown(LPTHREAD_START_ROUTINE fn, const char *what)
{
    HANDLE t = start_storm(fn);
    LONG stops = 0, failed = 0, start = 0, back = 0, wrong = 0, detours = 0;
    for (LONGLONG from = now_us(); now_us() - from < 500000; stops++) {
        CONTEXT __attribute__((aligned(16))) c;
        memset(&c, 0, sizeof c);
        c.ContextFlags = CONTEXT_FULL | CONTEXT_FLOATING_POINT;
        failed += SuspendThread(t) != 0 || !GetThreadContext(t, &c);
        start += c.IP == (ULONG_PTR)fn;
        if (c.IP == (ULONG_PTR)raise_back) { back++; wrong += raise_wrong(&c); }
        const BOOL send = stops % 2 && c.IP != (ULONG_PTR)fn;
        if (send) { detours++; detour_to = c.IP; detoured = 0; c.IP = (ULONG_PTR)detour; }
        const LONG seen = hits;
        failed += !SetThreadContext(t, &c) || ResumeThread(t) != 1;
        while (((send && !detoured) || hits == seen) && now_us() - from < 1000000) YieldProcessor();
        failed += send && !detoured;
        for (int i = stops % 97; i > 0; i--) YieldProcessor();
    }
    CHECK(stops > 100 && detours && !failed && !start && !wrong && (back || fn != raises), "%s: %s, %ld calls failed, %ld at the start address, %ld of %ld behind RaiseException with other registers", what, stops > 100 ? "stopped all the time" : "hardly stopped", failed, start, wrong, back);
    printf("     %ld stops, sent elsewhere %ld times, %ld calls\n", stops, detours, hits);
    end_storm(t, what);
}
#ifdef _WIN64
static volatile LONG ran;
static void CALLBACK routine(ULONG_PTR p) { if (p == 7) InterlockedIncrement(&ran); }
/* false: APCs are waiting and none ran for two seconds */
static BOOL goes_on(LONG sent)
{
    const LONG seen = ran;
    for (LONGLONG from = now_us(); ran == seen && ran < sent; YieldProcessor()) if (now_us() - from > 2000000) return FALSE;
    return TRUE;
}
static void test_apcs(void)
{
    BOOL (WINAPI *apc2)(PAPCFUNC, HANDLE, ULONG_PTR, ULONG) = (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "QueueUserAPC2");
    HANDLE t = start_storm(storm);
    LONG sent = 0;
    while (sent < 1500 && (sent % 3 || goes_on(sent))) {
        if (!apc2(routine, t, 7, 1)) break;
        sent++;
    }
    while (ran < sent && goes_on(sent)) {}
    CHECK(sent == 1500 && ran == sent, "%ld special APCs into the thread: %ld ran", sent, ran);
    end_storm(t, "special APCs");
}
#endif
static volatile LONG ndepth, deepest;
static LONG CALLBACK nesting(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT || ndepth >= 3) return EXCEPTION_CONTINUE_SEARCH;
    if (++ndepth > deepest) deepest = ndepth;
    LONG_PTR bad = once();
    lost += bad;
    ndepth--;
    return EXCEPTION_CONTINUE_SEARCH;
}
static void test_nested(void)
{
    void *h = AddVectoredExceptionHandler(1, nesting);
    look = 1;
    int bad = once();
    RemoveVectoredExceptionHandler(h);
    CHECK(hits == 4 && deepest == 3 && !bad && !lost && !ctx_bad, "int3 in the handler: %ld handled, %ld deep, registers lost %d, %ld, wrong CONTEXTs %ld", hits, deepest, bad, (LONG)lost, ctx_bad);
    hits = 0;
#ifdef _WIN64
    arm = ctx_at + offsetof(CONTEXT, R12);
#else
    arm = ctx_at + offsetof(CONTEXT, Ebx);
#endif
    bad = once();
    for (int i = 0; i < 50; i++) bad += once();
    arm = 1;
    bad += once();
    CHECK(hits == 52 && !bad && !ctx_bad && !other, "a data breakpoint on the CONTEXT's memory: %ld handled, registers lost %d, wrong CONTEXTs %ld", hits, bad, ctx_bad);
    printf("     %ld single steps\n", steps);
}
static __attribute__((noinline)) int deeper(int n)
{
    volatile char room[600];
    room[0] = (char)n;
    int bad = once();
    return bad + deeper(n + 1) + room[0];
}
static DWORD WINAPI down(void *p)
{
    volatile char *pad = _alloca((size_t)p * 112 + 16);
    pad[0] = 1;
    ULONG room = 20000;
    SetThreadStackGuarantee(&room);
    return (DWORD)deeper(0) + pad[0];
}
static void test_overflow(void)
{
    int right = 0;
    for (int i = 0; i < 40; i++) {
        DWORD code = 0;
        HANDLE t = CreateThread(NULL, 256 * 1024, down, (void *)(INT_PTR)i, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        right += !WaitForSingleObject(t, 3000) && GetExitCodeThread(t, &code) && code == 77;
        CloseHandle(t);
    }
    CHECK(right == 40 && overflows == 40 && !other && hits > 40 * 50, "int3 down to the end of 40 stacks: %d ended with the overflow, %ld overflows, %ld other exceptions, %s", right, overflows, other, hits > 40 * 50 ? "many int3" : "few int3");
}
static volatile LONG many;
static DWORD WINAPI speed_thread(void *p)
{
    InterlockedDecrement(&many);
    while (many) YieldProcessor();
    for (int i = (int)(INT_PTR)p; i > 0; i--) __asm__ volatile("int3");
    return 0;
}
static LONG CALLBACK next(EXCEPTION_POINTERS *e) { e->ContextRecord->IP++; return EXCEPTION_CONTINUE_EXECUTION; }
int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    const int n = argc > 2 ? atoi(argv[2]) : 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    fill();
    void *h = AddVectoredExceptionHandler(1, !strcmp(part, "speed") ? next : veh);
    if (!strcmp(part, "count")) { for (int i = 0; i < n; i++) __asm__ volatile("int3"); CHECK(hits == n, "%ld int3 of %d handled", hits, n); }
    else if (!strcmp(part, "regs")) test_regs();
    else if (!strcmp(part, "stops")) test_stops(0);
    else if (!strcmp(part, "dispatch")) test_stops(30);
    else if (!strcmp(part, "flags")) test_flags();
    else if (!strcmp(part, "late")) test_late();
    else if (!strcmp(part, "raise")) test_shown(raises, "RaiseException");
    else if (!strcmp(part, "calls")) test_shown(calls, "GetProcessHeap");
#ifdef _WIN64
    else if (!strcmp(part, "apcs")) test_apcs();
    else if (!strcmp(part, "hang")) {
        DWORD (WINAPI *guard)(void *, void *, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
        if (!guard || guard(NULL, NULL, 0x7E57000C)) { printf("no TITANIA_TEST_HOOKS=1\n"); return 2; }
        __asm__ volatile("movl $16, %esp\n    int3");
    }
#endif
    else if (!strcmp(part, "nested")) test_nested();
    else if (!strcmp(part, "overflow")) test_overflow();
    else if (!strcmp(part, "speed") && n > 0 && n <= 64) {
        enum { EACH = 60000 };
        HANDLE t[64];
        many = n + 1;
        for (int i = 0; i < n; i++) t[i] = CreateThread(NULL, 0, speed_thread, (void *)(INT_PTR)EACH, 0, NULL);
        while (many > 1) YieldProcessor();
        LONGLONG from = now_us();
        many = 0;
        WaitForMultipleObjects(n, t, TRUE, INFINITE);
        printf("%d threads: %.2f us for an int3\n", n, (double)(now_us() - from) / EACH);
    }
    else { printf("which part?\n"); return 2; }
    RemoveVectoredExceptionHandler(h);
    if (!fails) printf("INT3 WAY %s OK\n", part);
    return fails != 0;
}
