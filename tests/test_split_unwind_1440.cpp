/* Exceptions and stack walks through a function that the compiler split into parts with chained unwind information (EXC2), x64:
 *   steps  RtlVirtualUnwind at every instruction of such functions while they run, against the caller's state seen at their start:
 *          a call directly followed by a jmp into another part (primary to part, part to part, two levels, back to the primary; 8 and
 *          32 bit), epilogues that end in a tail call, a jmp [rip+x], a rep ret or a jmp to the function's own start. Once with the
 *          tables of the image and once with a copy of the code behind RtlAddFunctionTable
 *   raise  RaiseException, longjmp and a C++ throw out of each call of those functions reach the frame above, registers right
 *   broken chains that are a circle or lead out of the image: an answer, no fault
 *   cost   instructions of an exception for each frame it passes (under tests/step_count.py)
 * both architectures:
 *   denormal  the code of an unmasked denormal operand, and of an underflow */
#include <windows.h>
#include <csetjmp>
#include <cstdint>
#include <cstdio>
#include <cstring>

static int failures;
#define CHECK(c, ...) do { if (!(c)) { failures++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

#ifdef __x86_64__
typedef void (*callback)(int *arg);
extern "C" {
extern char sp_begin[], sp_end[], sp_p[], sp_tab[], sp_tab_end[], __ImageBase[];
int sp_catch(void (*fn)(callback, int *), callback cb, int *arg);   /* 0: came back, 1: an exception was caught, else registers wrong */
extern char sp_catch_land[];
EXCEPTION_DISPOSITION sp_catch_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    if (rec->ExceptionCode == 0xE0001111 && !(rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)))
        RtlUnwindEx(frame, sp_catch_land, rec, (void *)1, ctx, dc->HistoryTable);
    return ExceptionContinueSearch;
}
}
/* sp_p(cb, int arg[3]): arg[0], arg[1] = how often sp_p and sp_q run, arg[2] = how sp_r ends. The unwind information lies beside the
 * code, so that a copy of all of it works at any address (its image base moves with it). */
#define PART(name) ".rva " #name ", " #name "_end, " #name "_info\n"
#define JMP32(to) ".byte 0xE9\n.long " #to " - . - 4\n"
#define JMP8(to) ".byte 0xEB, " #to " - . - 1\n"
#define CALL_CB "movq %rsi, %rcx\ncall *%rbx\n"
__asm__(".text\n.globl sp_begin, sp_end, sp_p, sp_tab, sp_tab_end\n.balign 16\nsp_begin:\n"
    "sp_p:   pushq %rbx\npushq %rsi\nsubq $0x38, %rsp\n"
    "        movq %rcx, %rbx\nmovq %rdx, %rsi\n"
             CALL_CB JMP32(sp_c1)
    "sp_pb:  movq %rbx, %rcx\nmovq %rsi, %rdx\ndecl (%rsi)\njz 1f\n"
    "        addq $0x38, %rsp\npopq %rsi\npopq %rbx\n" JMP8(sp_p)      /* a recursive tail call */
    "1:      addq $0x38, %rsp\npopq %rsi\npopq %rbx\n" JMP32(sp_q)     /* a tail call */
    "sp_p_end:\n"
    "sp_c1:  movq %rdi, 0x20(%rsp)\nmovl $0x2222, %edi\n" CALL_CB JMP32(sp_c2)
    "sp_c1b: movq 0x20(%rsp), %rdi\n" CALL_CB JMP8(sp_pb)
    "sp_c1_end:\n"
    "sp_c2:  movq %rbp, 0x28(%rsp)\nmovl $0x3333, %ebp\n" CALL_CB JMP8(sp_c3)
    "sp_c2_end:\nint3\n"
    "sp_c3:  movq 0x28(%rsp), %rbp\n" JMP32(sp_c1b)
    "sp_c3_end:\nint3\n"
    "sp_q:   pushq %rbp\npushq %rbx\npushq %rsi\nsubq $0x30, %rsp\nleaq 0x20(%rsp), %rbp\n"
    "        movq %rcx, %rbx\nmovq %rdx, %rsi\n" CALL_CB
    "        movq %rbx, %rcx\nmovq %rsi, %rdx\ndecl 4(%rsi)\njz 1f\n"
    "        leaq 0x10(%rbp), %rsp\npopq %rsi\npopq %rbx\npopq %rbp\n" JMP32(sp_q)
    "1:      leaq 0x10(%rbp), %rsp\npopq %rsi\npopq %rbx\npopq %rbp\njmp *sp_r_at(%rip)\n"
    "sp_q_end:\n"
    "sp_r:   pushq %rbx\nsubq $0x20, %rsp\nmovq %rdx, %rbx\nxchgq %rcx, %rdx\ncall *%rdx\n"
    "        testl $1, 8(%rbx)\njz 1f\naddq $0x20, %rsp\npopq %rbx\nrep ret\n"
    "1:      addq $0x20, %rsp\npopq %rbx\n" JMP32(sp_leaf)
    "sp_r_end:\nint3\n"
    "sp_leaf: movl $77, %eax\nret\n"
    ".balign 8\nsp_r_at: .quad sp_r\n"
    "sp_p_info:  .byte 1, 6, 3, 0,  6, 0x62, 2, 0x60, 1, 0x30, 0, 0\n"
    "sp_c1_info: .byte 0x21, 5, 2, 0,  5, 0x74, 4, 0\n" PART(sp_p)
    "sp_c2_info: .byte 0x22, 5, 2, 0,  5, 0x54, 5, 0\n" PART(sp_c1)    /* version 2 */
    "sp_c3_info: .byte 0x21, 0, 0, 0\n" PART(sp_c2)
    "sp_q_info:  .byte 1, 12, 5, 0x25,  12, 0x03, 7, 0x52, 3, 0x60, 2, 0x30, 1, 0x50, 0, 0\n"
    "sp_r_info:  .byte 1, 5, 2, 0,  5, 0x32, 1, 0x30\n"
    "sp_tab:\n" PART(sp_p) PART(sp_c1) PART(sp_c2) PART(sp_c3) PART(sp_q) PART(sp_r) "sp_tab_end:\n"
    "sp_end:\n"
    ".section .pdata,\"dr\"\n" PART(sp_p) PART(sp_c1) PART(sp_c2) PART(sp_c3) PART(sp_q) PART(sp_r) ".text\n"
    ".globl sp_catch, sp_catch_land\n.def sp_catch; .scl 2; .type 32; .endef\n.seh_proc sp_catch\nsp_catch:\n"
    "pushq %rbx\n.seh_pushreg %rbx\npushq %rsi\n.seh_pushreg %rsi\npushq %rdi\n.seh_pushreg %rdi\npushq %rbp\n.seh_pushreg %rbp\n"
    "subq $0x28, %rsp\n.seh_stackalloc 0x28\n.seh_endprologue\n.seh_handler sp_catch_handler, @except\n"
    "movq %rcx, %rax\nmovq %rdx, %rcx\nmovq %r8, %rdx\nmovl $0xB1, %ebx\nmovl $0xB2, %esi\nmovl $0xB3, %edi\nmovl $0xB4, %ebp\n"
    "call *%rax\nxorl %eax, %eax\n"
    "sp_catch_land:\n"
    "cmpq $0xB1, %rbx\njne 1f\ncmpq $0xB2, %rsi\njne 1f\ncmpq $0xB3, %rdi\njne 1f\ncmpq $0xB4, %rbp\nje 2f\n1: orl $0x100, %eax\n2:\n"
    "addq $0x28, %rsp\npopq %rbp\npopq %rdi\npopq %rsi\npopq %rbx\nret\n.seh_endproc\n");

static const DWORD64 image = (DWORD64)__ImageBase;
static struct { DWORD64 lo, hi; } code[2];
static DWORD64 start, stop, at_start[5];
static int steps, seen, wrong;
static LONG CALLBACK stepper(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *now = ep->ContextRecord;
    DWORD64 pc = now->Rip;
    if (pc == start && !stop) {
        stop = *(DWORD64 *)now->Rsp;
        DWORD64 s[5] = { now->Rsp + 8, now->Rbx, now->Rsi, now->Rdi, now->Rbp };
        memcpy(at_start, s, sizeof s);
    }
    if (pc == stop) return EXCEPTION_CONTINUE_EXECUTION;   /* back in the caller: no more steps */
    now->EFlags |= 0x100;
    for (auto &c : code) if (pc >= c.lo && pc < c.hi) {
        CONTEXT u = *now;
        DWORD64 base = 0, frame = 0;
        void *data = NULL;
        RUNTIME_FUNCTION *fe = RtlLookupFunctionEntry(pc, &base, NULL);
        if (fe) RtlVirtualUnwind(0, base, pc, fe, &u, &data, &frame, NULL);
        else { u.Rip = *(DWORD64 *)u.Rsp; u.Rsp += 8; }
        DWORD64 s[5] = { u.Rsp, u.Rbx, u.Rsi, u.Rdi, u.Rbp };
        steps++;
        if (u.Rip != stop || memcmp(s, at_start, sizeof s)) {
            wrong++;
            printf("at +%#x: caller rip %s, rsp off by %lld, registers%s%s%s%s\n", (unsigned)(pc - c.lo), u.Rip == stop ? "right" : "WRONG",
                   (long long)(s[0] - at_start[0]), s[1] == at_start[1] ? "" : " rbx", s[2] == at_start[2] ? "" : " rsi",
                   s[3] == at_start[3] ? "" : " rdi", s[4] == at_start[4] ? "" : " rbp");
        }
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void count_calls(int *) { seen++; }

/* the same code outside every image, with a table of its own */
static char *copy_of_code()
{
    size_t len = sp_end - sp_begin;
    char *m = (char *)VirtualAlloc(NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    memcpy(m, sp_begin, len);
    DWORD n = (DWORD)((sp_tab_end - sp_tab) / sizeof(RUNTIME_FUNCTION));
    if (!RtlAddFunctionTable((RUNTIME_FUNCTION *)(m + (sp_tab - sp_begin)), n, (DWORD64)m - ((DWORD64)sp_begin - image))) return NULL;
    return m;
}
static void test_steps()
{
    char *copy = copy_of_code();
    CHECK(copy, "RtlAddFunctionTable");
    if (!copy) return;
    code[0] = { (DWORD64)sp_begin, (DWORD64)sp_end };
    code[1] = { (DWORD64)copy, (DWORD64)copy + (sp_end - sp_begin) };
    void *veh = AddVectoredExceptionHandler(1, stepper);
    for (int round = 0; round < 4; round++) {
        int arg[3] = { 2, 2, round & 1 };
        start = code[round >> 1].lo + (sp_p - sp_begin);
        stop = 0; steps = seen = wrong = 0;
        auto fn = (void (*)(callback, int *))start;
        __asm__ volatile("pushfq; orl $0x100, (%%rsp); popfq" ::: "cc", "memory");
        fn(count_calls, arg);
        CHECK(!wrong, "%s, ends %d: %d of %d places wrong", round >> 1 ? "table of the program" : "image", round & 1, wrong, steps);
        CHECK(seen == 11 && steps >= 110, "%d calls, %d steps", seen, steps);
    }
    RemoveVectoredExceptionHandler(veh);
}

static int leave_at, how;
static jmp_buf back;
static void leave(int *)
{
    if (seen++ != leave_at) return;
    if (how == 0) RaiseException(0xE0001111, 0, 0, NULL);
    else if (how == 1) longjmp(back, 5);
    else throw 42;
}
static void test_raise()
{
    char *copy = copy_of_code();
    CHECK(copy, "RtlAddFunctionTable");
    if (!copy) return;
    for (int c = 0; c < 2; c++) for (how = 0; how < 3; how++) for (leave_at = 0; leave_at < 11; leave_at++) {
        auto fn = (void (*)(callback, int *))((c ? copy : sp_begin) + (sp_p - sp_begin));
        int arg[3] = { 2, 2, 1 };
        volatile int got = 0;
        seen = 0;
        printf("%s %d %d\n", c ? "table" : "image", how, leave_at); fflush(stdout);   /* the last line names the exception that ended the program */
        if (how == 0) got = sp_catch(fn, leave, arg) == 1;
        else if (how == 1) { if (int r = setjmp(back)) got = r == 5; else fn(leave, arg); }
        else try { fn(leave, arg); } catch (int v) { got = v == 42; }
        CHECK(got && seen == leave_at + 1, "not caught or registers wrong: %d, calls %d", got, seen);
    }
}

static int faults;
static LONG CALLBACK count_faults(EXCEPTION_POINTERS *) { faults++; return EXCEPTION_CONTINUE_SEARCH; }
/* a jmp behind a call in part A [0x100, 0x140) with the target `to`, part B is [0x200, 0x240): A's caller */
static void test_broken()
{
    uint8_t *m = (uint8_t *)VirtualAlloc(NULL, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    RUNTIME_FUNCTION *t = (RUNTIME_FUNCTION *)m;
    t[0].BeginAddress = 0x100; t[0].EndAddress = 0x140; t[0].UnwindData = 0x1000;
    t[1].BeginAddress = 0x200; t[1].EndAddress = 0x240; t[1].UnwindData = 0x1100;
    CHECK(RtlAddFunctionTable(t, 2, (DWORD64)m), "RtlAddFunctionTable");
    void *veh = AddVectoredExceptionHandler(1, count_faults);
    static const struct { const char *what; int prolog, a, b; DWORD to; bool gone; } row[] = {   /* a, b: 0 a function of its own, 1 chained to A, 2 to B, 3 to an address outside, 4 the chain itself leads outside; gone: a tail call */
        { "a part of the function",           1, 0, 1, 0x210, false },
        { "another function",                 1, 0, 0, 0x210, true },
        { "its own start",                    1, 0, 0, 0x100, true },
        { "its own middle",                   1, 0, 0, 0x120, false },
        { "the start of a loop that begins the entry (its frame was set up before)", 0, 0, 0, 0x100, false },
        { "code without an entry",            1, 0, 0, 0x300, true },
        { "a part chained to itself",         1, 0, 2, 0x210, true },
        { "a part chained to an entry outside", 1, 0, 3, 0x210, true },
        { "a part whose chain lies outside",  1, 0, 4, 0x210, true },
    };
    for (auto &r : row) for (int wide = 0; wide < 2; wide++) {
        if (!wide && r.to - 0x112 > 127 && r.to > 0x112) continue;
        m[0x110] = wide ? 0xE9 : 0xEB;
        int32_t rel = (int32_t)(r.to - (wide ? 0x115 : 0x112));
        memcpy(m + 0x111, &rel, wide ? 4 : 1);
        for (int i = 0; i < 2; i++) {
            int chain = i ? r.b : r.a;
            uint8_t info[8] = { (uint8_t)(chain ? 0x21 : 1), (uint8_t)(i ? 1 : r.prolog), 1, 0, (uint8_t)(i ? 1 : r.prolog), 0x30, 0, 0 };   /* push rbx */
            RUNTIME_FUNCTION to = t[0];
            if (chain == 2) to = t[1];
            if (chain == 3) to = { 0x7fff0000, 0x7fff0100, { 0x7ffffff0 } };
            memcpy(m + 0x1000 + i * 0x100, info, 8);
            memcpy(m + 0x1008 + i * 0x100, &to, sizeof to);
        }
        t[1].UnwindData = r.b == 4 ? 0x2ffc : 0x1100;
        m[0x2ffc] = 0x21;   /* no codes: the entry it is chained to would begin at the end of the memory */
        DWORD64 stack[4] = { 0xB0B, 0x7770, 0x7771, 0 }, base = 0, frame = 0;
        CONTEXT c = {};
        c.Rip = (DWORD64)m + 0x110; c.Rsp = (DWORD64)stack; c.Rbx = 1;
        void *data = NULL;
        RUNTIME_FUNCTION *fe = RtlLookupFunctionEntry(c.Rip, &base, NULL);
        CHECK(fe == t && base == (DWORD64)m, "entry %p", (void *)fe);
        RtlVirtualUnwind(0, (DWORD64)m, c.Rip, t, &c, &data, &frame, NULL);
        bool gone = c.Rip == 0xB0B && c.Rsp == (DWORD64)(stack + 1) && c.Rbx == 1, live = c.Rip == 0x7770 && c.Rsp == (DWORD64)(stack + 2) && c.Rbx == 0xB0B;
        CHECK(r.gone ? gone : live, "%s, %d bit: rip %#llx rsp +%lld rbx %#llx", r.what, wide ? 32 : 8, c.Rip, (long long)(c.Rsp - (DWORD64)stack), c.Rbx);
    }
    /* two parts that name each other as the primary one: only that it ends */
    memcpy(m + 0x1008, &t[1], sizeof t[1]); m[0x1000] = 0x21;
    memcpy(m + 0x1108, &t[0], sizeof t[0]); m[0x1100] = 0x21;
    DWORD64 stack[200] = {}, frame = 0;
    CONTEXT c = {};
    c.Rip = (DWORD64)m + 0x110; c.Rsp = (DWORD64)stack;
    void *data = NULL;
    RtlVirtualUnwind(0, (DWORD64)m, c.Rip, t, &c, &data, &frame, NULL);
    CHECK(!faults, "%d exceptions", faults);
    RemoveVectoredExceptionHandler(veh);
}

__attribute__((noinline)) static int deep(int n, callback cb, int *arg)
{
    if (!n) { cb(arg); return 1; }
    int r = deep(n - 1, cb, arg);
    __asm__ volatile("" : "+r"(r));
    return r + 1;
}
static int frames;
static void go_deep(callback cb, int *arg) { deep(frames, cb, arg); __asm__ volatile(""); }
static void raise_now(int *) { RaiseException(0xE0001111, 0, 0, NULL); }
static unsigned cost_of(int depth)
{
    unsigned n = 0, locked = 0;
    frames = depth;
    sp_catch(go_deep, raise_now, NULL);
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    int r = sp_catch(go_deep, raise_now, NULL);
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    CHECK(r == 1, "depth %d: not caught (%d)", depth, r);
    return n;
}
static void test_cost()
{
    /* (stepped code that reads the flags reads the trap flag of step_count.py, and RtlRestoreContext sets what was read) */
    AddVectoredExceptionHandler(1, [](EXCEPTION_POINTERS *ep) WINAPI -> LONG { return ep->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH; });
    unsigned a = cost_of(1), b = cost_of(5), c = cost_of(20);
    unsigned each = (c - b) / 15;
    printf("instructions: depth 1 %u, 5 %u, 20 %u: %u for each frame\n", a, b, c, each);
    CHECK(each > 100 && each < 1950 /* (was 2178; 1712 now) */, "%u instructions for each frame", each);
}
#endif

static DWORD fp_code;
static LONG CALLBACK fp_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if ((c < 0xC000008D || c > 0xC0000093) && c != 0xC00002B4 && c != 0xC00002B5) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *x = ep->ContextRecord;
    fp_code = c;
    /* mask everything and drop what is pending */
#ifdef __x86_64__
    x->MxCsr = x->FltSave.MxCsr = 0x1f80;
    x->FltSave.StatusWord &= ~0x80ff; x->FltSave.ControlWord |= 0x3f;
#else
    DWORD m = 0x1f80;
    memcpy(x->ExtendedRegisters + 24, &m, 4);
    WORD *fx = (WORD *)x->ExtendedRegisters;
    fx[1] &= ~0x80ff; fx[0] |= 0x3f;
    x->FloatSave.StatusWord &= ~0x80ffu; x->FloatSave.ControlWord |= 0x3f;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
__attribute__((target("sse2"))) static void test_denormal()
{
    void *veh = AddVectoredExceptionHandler(1, fp_veh);
    static const float tiny = 1e-30f, denormal = 1e-41f, two = 2.0f;
    static const long double small = 1e-4940L;   /* denormal */
    static const long double least = 3.4e-4932L; /* normal */
    const bool x64 = sizeof(void *) == 8;
    /* mask: of MXCSR >> 7 and the control word: 1 invalid, 2 denormal, 4 zero divide, 8 overflow, 0x10 underflow, 0x20 inexact */
    static const struct { const char *what; const float *a, *b; unsigned mask; DWORD code64, code32; unsigned old; } sse[] = {   /* old: flags set before */
        /* a denormal operand: run23 sweep358 q1440.insn.denormal.mulss.only_denormal_unmasked, .all_unmasked, .fmul.only_denormal_unmasked */
        { "sse denormal operand, only that unmasked",         &denormal, &two,  0x3d, 0xC0000090, 0xC00002B5, 0 },   /* x64 code=C0000090 mxcsr=1E82, x86 code=C00002B5 mxcsr=1E82 */
        { "sse denormal operand, all unmasked",               &denormal, &two,  0,    0xC0000090, 0xC00002B5, 0 },   /* x64 code=C0000090 mxcsr=2, x86 code=C00002B5 mxcsr=2 */
        { "sse underflow, all unmasked",                      &tiny,     &tiny, 0,    0xC0000093, 0xC00002B4, 0 },
        { "sse underflow, an old denormal flag, all unmasked", &tiny,    &tiny, 0,    0xC0000093, 0xC00002B4, 2 },
        { "sse underflow of a denormal operand, that masked", &denormal, &tiny, 0x2f, 0xC0000093, 0xC00002B4, 0 },
    };
    for (auto &t : sse) {
        unsigned csr = t.mask << 7 | t.old, normal = 0x1f80;
        fp_code = 0;
        __asm__ volatile("ldmxcsr %0\n\tmovss %1, %%xmm0\n\tmulss %2, %%xmm0\n\tldmxcsr %3" : : "m"(csr), "m"(*t.a), "m"(*t.b), "m"(normal) : "xmm0", "memory");
        CHECK(fp_code == (x64 ? t.code64 : t.code32), "%s: %#lx", t.what, fp_code);
    }
    static const struct { const char *what; const long double *a, *b; unsigned short cw; DWORD code; } x87[] = {
        { "x87 denormal operand, only that unmasked",         &small, &least, 0x37d, 0xC0000090 },   /* x64 and x86 code=C0000090 status=B882 control=37D */
        { "x87 underflow, only that unmasked",                &least, &least, 0x36f, 0xC0000093 },
        { "x87 underflow of a denormal operand, that masked", &small, &least, 0x36f, 0xC0000093 },
    };
    for (auto &t : x87) {
        fp_code = 0;
        __asm__ volatile("fninit\n\tfldt %0\n\tfldt %1\n\tfldcw %2\n\tfmulp\n\tfwait\n\tfninit" : : "m"(*t.a), "m"(*t.b), "m"(t.cw) : "memory");
        CHECK(fp_code == t.code, "%s: %#lx", t.what, fp_code);
    }
    RemoveVectoredExceptionHandler(veh);
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    if (!strcmp(part, "denormal")) test_denormal();
#ifdef __x86_64__
    else if (!strcmp(part, "steps")) test_steps();
    else if (!strcmp(part, "raise")) test_raise();
    else if (!strcmp(part, "broken")) test_broken();
    else if (!strcmp(part, "cost")) test_cost();
#endif
    else CHECK(0, "no such part: %s", part);
    if (!failures) printf("SPLIT UNWIND %s OK\n", part);
    fflush(stdout);
    return failures != 0;
}
