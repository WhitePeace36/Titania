/* 32-bit structured exception handling (src/seh32.cpp): fs:[0] handler frames see hardware faults
 * with the codes, parameters, addresses and contexts 32-bit Windows (WOW64) gives, and continue with
 * the context they changed. The fault code runs from executable memory, as in Wine's
 * ntdll/tests/exception.c (whose byte sequences and expected values these are). i386 only. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static BYTE *code_mem;
/* RaiseException called from a function with an ebp frame: returns that ebp */
__attribute__((noinline, optimize("no-omit-frame-pointer"))) static ULONG_PTR raise_in_frame(const ULONG_PTR *args)
{
    ULONG_PTR ebp;
    __asm__ volatile("movl %%ebp, %0" : "=r"(ebp));
    RaiseException(0xE0001234, 0, 3, args);
    return ebp;
}
struct info { DWORD code, nparams, addr_off, eip_off, mxcsr; ULONG_PTR p0, p1, addr, ret, ebp, esp, prev_ebp; int skip, count; };
struct frame { EXCEPTION_REGISTRATION_RECORD rec; struct info *info; };

static EXCEPTION_DISPOSITION __cdecl handler(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)disp;
    struct info *i = ((struct frame *)fr)->info;
    i->count++;
    i->code = rec->ExceptionCode; i->nparams = rec->NumberParameters;
    i->p0 = rec->ExceptionInformation[0]; i->p1 = rec->ExceptionInformation[1];
    i->addr_off = (DWORD)((BYTE *)rec->ExceptionAddress - code_mem);
    i->eip_off = ctx->Eip - (DWORD)(ULONG_PTR)code_mem;
    i->mxcsr = ((XSAVE_FORMAT *)ctx->ExtendedRegisters)->MxCsr;
    i->addr = (ULONG_PTR)rec->ExceptionAddress;
    if (rec->ExceptionCode == 0xE0001234) {   /* RaiseException: an ebp frame, as Windows' */
        i->ebp = ctx->Ebp; i->esp = ctx->Esp;
        i->ret = ((ULONG_PTR *)(ULONG_PTR)ctx->Ebp)[1]; i->prev_ebp = ((ULONG_PTR *)(ULONG_PTR)ctx->Ebp)[0];
    }
    if (i->skip < 0) { ctx->Eip = *(DWORD *)(ULONG_PTR)ctx->Esp; ctx->Esp += 4; }   /* a call that faulted at its target: return */
    else ctx->Eip += i->skip;
    return ExceptionContinueExecution;
}
static void run(const BYTE *code, size_t n, struct info *i, int skip)
{
    struct frame f;
    memset(i, 0, sizeof *i); i->skip = skip;
    memcpy(code_mem, code, n);
    FlushInstructionCache(GetCurrentProcess(), code_mem, n);
    f.rec.Handler = (PEXCEPTION_ROUTINE)handler; f.info = i;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    f.rec.Next = tib->ExceptionList;
    tib->ExceptionList = &f.rec;
    ((void (*)(void))code_mem)();
    tib->ExceptionList = f.rec.Next;
}

/* x87: the cause comes from the status word; the address is the faulting x87 instruction
 * (FloatSave.ErrorOffset), the context is at the fwait that reported it */
static const BYTE x87_ie[] = {
    0x83, 0xec, 0x04,                   /* sub $0x4,%esp        */
    0x66, 0xc7, 0x04, 0x24, 0xfe, 0x03, /* movw $0x3fe,(%esp)   */
    0x9b, 0xd9, 0x7c, 0x24, 0x02,       /* fstcw 0x2(%esp)      */
    0xd9, 0x2c, 0x24,                   /* fldcw (%esp)         */
    0xd9, 0xee,                         /* fldz                 */
    0xd9, 0xe8,                         /* fld1                 */
    0xde, 0xf1,                         /* fdivp                */
    0xdd, 0xd8,                         /* fstp %st(0)          */
    0xdd, 0xd8,                         /* fstp %st(0)          */
    0x9b,                               /* fwait                */
    0xdb, 0xe2,                         /* fnclex               */
    0xd9, 0x6c, 0x24, 0x02,             /* fldcw 0x2(%esp)      */
    0x83, 0xc4, 0x04,                   /* add $0x4,%esp        */
    0xc3,                               /* ret                  */
};
static const BYTE x87_de[] = {
    0x83, 0xec, 0x04,                   /* sub $0x4,%esp        */
    0x66, 0xc7, 0x04, 0x24, 0xfb, 0x03, /* movw $0x3fb,(%esp)   */
    0x9b, 0xd9, 0x7c, 0x24, 0x02,       /* fstcw 0x2(%esp)      */
    0xd9, 0x2c, 0x24,                   /* fldcw (%esp)         */
    0xdd, 0xd8,                         /* fstp %st(0)          */
    0xd9, 0xee,                         /* fldz                 */
    0xd9, 0xe8,                         /* fld1                 */
    0xde, 0xf1,                         /* fdivp                */
    0x9b,                               /* fwait                */
    0xdb, 0xe2,                         /* fnclex               */
    0xdd, 0xd8,                         /* fstp %st(0)          */
    0xdd, 0xd8,                         /* fstp %st(0)          */
    0xd9, 0x6c, 0x24, 0x02,             /* fldcw 0x2(%esp)      */
    0x83, 0xc4, 0x04,                   /* add $0x4,%esp        */
    0xc3,                               /* ret                  */
};
/* SSE: WOW64 reports STATUS_FLOAT_MULTIPLE_TRAPS (divide by zero, invalid) or _FAULTS (overflow,
 * underflow, inexact) with { 0, MXCSR } */
static const BYTE sse_zm[] = {
    0x83, 0xec, 0x4,                     /* sub $0x4, %esp       */
    0x0f, 0xae, 0x1c, 0x24,              /* stmxcsr (%esp)       */
    0x8b, 0x04, 0x24,                    /* mov    (%esp),%eax   */
    0x66, 0x81, 0x24, 0x24, 0xff, 0xfd,  /* andw $0xfdff,(%esp)  */
    0x0f, 0xae, 0x14, 0x24,              /* ldmxcsr (%esp)       */
    0x6a, 0x01, 0x6a, 0x01, 0x6a, 0x01, 0x6a, 0x01,   /* push $1 x4 */
    0x0f, 0x10, 0x0c, 0x24,              /* movups (%esp),%xmm1  */
    0x0f, 0x57, 0xc0,                    /* xorps  %xmm0,%xmm0   */
    0x0f, 0x5e, 0xc8,                    /* divps  %xmm0,%xmm1   (offset 0x23) */
    0x83, 0xc4, 0x10,                    /* add    $0x10,%esp    */
    0x89, 0x04, 0x24,                    /* mov    %eax,(%esp)   */
    0x0f, 0xae, 0x14, 0x24,              /* ldmxcsr (%esp)       */
    0x83, 0xc4, 0x04,                    /* add    $0x4,%esp     */
    0xc3,
};
static const BYTE sse_im[] = {
    0x83, 0xec, 0x4,                     /* sub $0x4, %esp       */
    0x0f, 0xae, 0x1c, 0x24,              /* stmxcsr (%esp)       */
    0x8b, 0x04, 0x24,                    /* mov    (%esp),%eax   */
    0x66, 0x81, 0x24, 0x24, 0x7f, 0xff,  /* andw $0xff7f,(%esp)  */
    0x0f, 0xae, 0x14, 0x24,              /* ldmxcsr (%esp)       */
    0x0f, 0x57, 0xc9,                    /* xorps  %xmm1,%xmm1   */
    0x0f, 0x57, 0xc0,                    /* xorps  %xmm0,%xmm0   */
    0x0f, 0x5e, 0xc8,                    /* divps  %xmm0,%xmm1   (offset 0x1a) */
    0x89, 0x04, 0x24,                    /* mov    %eax,(%esp)   */
    0x0f, 0xae, 0x14, 0x24,              /* ldmxcsr (%esp)       */
    0x83, 0xc4, 0x04,                    /* add    $0x4,%esp     */
    0xc3,
};
static const BYTE sse_om[] = {
    0x83, 0xec, 0x04,                    /* sub    $4,%esp        */
    0x0f, 0xae, 0x1c, 0x24,              /* stmxcsr (%esp)        */
    0x8b, 0x04, 0x24,                    /* mov    (%esp),%eax    */
    0x66, 0x81, 0x24, 0x24, 0xff, 0xfb,  /* andw   $0xfbff,(%esp) */
    0x0f, 0xae, 0x14, 0x24,              /* ldmxcsr (%esp)        */
    0x68, 0xff, 0xff, 0x7f, 0x7f, 0x68, 0xff, 0xff, 0x7f, 0x7f,
    0x68, 0xff, 0xff, 0x7f, 0x7f, 0x68, 0xff, 0xff, 0x7f, 0x7f,   /* push 0x7f7fffff x4 */
    0x0f, 0x10, 0x0c, 0x24,              /* movups (%esp),%xmm1   */
    0x0f, 0x59, 0xc9,                    /* mulps  %xmm1,%xmm1    (offset 0x2c) */
    0x83, 0xc4, 0x10,                    /* add    $16,%esp       */
    0x89, 0x04, 0x24,                    /* mov    %eax,(%esp)    */
    0x0f, 0xae, 0x14, 0x24,              /* ldmxcsr (%esp)        */
    0x83, 0xc4, 0x04,                    /* add    $4,%esp        */
    0xc3
};
/* access violation and integer division */
static const BYTE av_write[] = {
    0xc7, 0x05, 0x10, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00,   /* movl $42,0x10 (10 bytes) */
    0xc3,
};
static const BYTE int_div[] = {
    0x31, 0xc9,                          /* xor %ecx,%ecx */
    0xb8, 0x0a, 0x00, 0x00, 0x00,        /* mov $10,%eax  */
    0x99,                                /* cltd          */
    0xf7, 0xf9,                          /* idiv %ecx     (offset 8) */
    0xc3,
};

/* a call into memory that cannot run: STATUS_ACCESS_VIOLATION at the target with { 8 (execute), target }.
 * Bug: the fault handler read the faulting instruction (its __fastfail check), which faulted again
 * inside the handler and killed the process. */
static void exec_fault(const char *what, void *target)
{
    struct info i;
    BYTE call[] = { 0xb8, 0, 0, 0, 0,   /* mov $target, %eax */
                    0xff, 0xd0,         /* call *%eax         */
                    0xc3 };
    DWORD t = (DWORD)(ULONG_PTR)target;
    memcpy(call + 1, &t, 4);
    run(call, sizeof call, &i, -1);
    printf("execute %s: code %#lx params %lu { %lu, %#lx } at %#lx\n", what, i.code, i.nparams, (unsigned long)i.p0, (unsigned long)i.p1, (unsigned long)i.addr);
    CHECK(i.count == 1 && i.code == STATUS_ACCESS_VIOLATION && i.nparams == 2 && i.p0 == 8 && i.p1 == t && i.addr == t);
}

/* tt_seh_guard (src/seh32.cpp), the catch point builtins put around program callbacks (RPC server routines), through
 * kernel32's TitaniaSehGuardTest(callback, arg, only code or 0): an exception the program does not handle becomes the
 * guard's result after the records in between are unwound, not the end of the process */
typedef DWORD (WINAPI *guard_test_t)(void (WINAPI *)(void *), void *, DWORD);
static guard_test_t guard_test;
static int g_unwound, g_after;
static DWORD g_inner;
static EXCEPTION_DISPOSITION __cdecl count_unwind(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)fr; (void)ctx; (void)disp;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) g_unwound++;
    return ExceptionContinueSearch;
}
static void WINAPI g_ok(void *p) { (*(int *)p)++; }
static void WINAPI g_raise(void *p)   /* with a record of its own that declines and sees the unwind */
{
    EXCEPTION_REGISTRATION_RECORD r;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    r.Handler = (PEXCEPTION_ROUTINE)count_unwind; r.Next = tib->ExceptionList; tib->ExceptionList = &r;
    if (p) RaiseException((DWORD)(ULONG_PTR)p, 0, 0, NULL);
    else *(volatile int *)0x18 = 1;
    g_after++;
    tib->ExceptionList = r.Next;
}
static void WINAPI g_handled(void *p)   /* the program's own handler continues it */
{
    struct frame f; struct info i; memset(&i, 0, sizeof i);
    f.rec.Handler = (PEXCEPTION_ROUTINE)handler; f.info = &i;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    f.rec.Next = tib->ExceptionList; tib->ExceptionList = &f.rec;
    RaiseException(0xE0000004, 0, 0, NULL);
    tib->ExceptionList = f.rec.Next;
    if (i.count == 1) (*(int *)p)++;
}
static void WINAPI g_nested(void *p)
{
    (void)p;
    g_inner = guard_test(g_raise, (void *)0xE0000002, 0);
    RaiseException(0xE0000003, 0, 0, NULL);
    g_after++;
}
static int g_uef_n;
static LONG WINAPI g_uef(EXCEPTION_POINTERS *ep) { (void)ep; g_uef_n++; return EXCEPTION_CONTINUE_EXECUTION; }
static void guard_tests(void)
{
    int n = 0;
    guard_test = (guard_test_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
    CHECK(guard_test != NULL);
    if (!guard_test) return;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    void *head = tib->ExceptionList;
    CHECK(guard_test(g_ok, &n, 0) == 0 && n == 1);
    g_unwound = g_after = 0;
    CHECK(guard_test(g_raise, (void *)0xE0000001, 0) == 0xE0000001 && g_unwound == 1 && !g_after);
    CHECK(tib->ExceptionList == head);
    g_unwound = g_after = 0;
    CHECK(guard_test(g_raise, NULL, 0) == STATUS_ACCESS_VIOLATION && g_unwound == 1 && !g_after);
    n = 0;
    CHECK(guard_test(g_handled, &n, 0) == 0 && n == 1);
    g_unwound = g_after = 0; g_inner = 0;
    CHECK(guard_test(g_nested, NULL, 0) == 0xE0000003 && g_inner == 0xE0000002 && g_unwound == 1 && !g_after);
    CHECK(guard_test(g_raise, (void *)0xE0000005, 0xE0000005) == 0xE0000005);
    CHECK(tib->ExceptionList == head);
    /* review 165 M2: a lock held between the guard and the program code (test hook): not taken, the walk goes on */
    LPTOP_LEVEL_EXCEPTION_FILTER old = SetUnhandledExceptionFilter(g_uef);
    g_unwound = g_after = g_uef_n = 0;
    DWORD c = guard_test(g_raise, (void *)0xE00000C7, 0x7E570001);
    if (c == 0xFFFFFFFF) printf("guard: lock case skipped (TITANIA_TEST_HOOKS=1)\n");
    else CHECK(c == 0 && g_uef_n == 1 && g_after == 1 && !g_unwound);
    SetUnhandledExceptionFilter(old);
    CHECK(tib->ExceptionList == head);
    /* a code the filter declines is not taken: unhandled, the process ends with it */
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" guardreject", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    WaitForSingleObject(pi.hProcess, 20000);
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0xE0000006);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "guardreject")) {
        guard_test = (guard_test_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
        if (guard_test) guard_test(g_raise, (void *)0xE0000006, 0xE0000007);
        return 1;
    }
    struct info i;
    code_mem = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(code_mem != NULL);

    run(av_write, sizeof av_write, &i, 10);
    CHECK(i.count == 1 && i.code == STATUS_ACCESS_VIOLATION && i.nparams == 2 && i.p0 == 1 && i.p1 == 0x10 && i.addr_off == 0 && i.eip_off == 0);
    run(int_div, sizeof int_div, &i, 2);
    CHECK(i.count == 1 && i.code == STATUS_INTEGER_DIVIDE_BY_ZERO && i.addr_off == 8 && i.eip_off == 8);

    /* bug: every x87 and SSE fault was reported as STATUS_FLOAT_DIVIDE_BY_ZERO without parameters */
    run(x87_ie, sizeof x87_ie, &i, 1);
    printf("x87 IE: code %#lx addr +%#lx eip +%#lx\n", i.code, i.addr_off, i.eip_off);
    CHECK(i.count == 1 && i.code == STATUS_FLOAT_STACK_CHECK);
    CHECK(i.addr_off == 0x19 || i.addr_off == i.eip_off);
    CHECK(i.eip_off == 0x1b);
    run(x87_de, sizeof x87_de, &i, 1);
    printf("x87 ZE: code %#lx addr +%#lx eip +%#lx\n", i.code, i.addr_off, i.eip_off);
    CHECK(i.count == 1 && i.code == STATUS_FLOAT_DIVIDE_BY_ZERO);
    CHECK(i.addr_off == 0x17 || i.addr_off == i.eip_off);
    CHECK(i.eip_off == 0x19);

    run(sse_zm, sizeof sse_zm, &i, 3);
    printf("SSE ZM: code %#lx params %lu %#lx %#lx mxcsr %#lx eip +%#lx\n", i.code, i.nparams, (unsigned long)i.p0, (unsigned long)i.p1, i.mxcsr, i.eip_off);
    CHECK(i.count == 1 && i.code == STATUS_FLOAT_MULTIPLE_TRAPS && i.nparams == 2 && i.p0 == 0 && i.p1 == i.mxcsr && i.eip_off == 0x23);
    run(sse_im, sizeof sse_im, &i, 3);
    printf("SSE IM: code %#lx params %lu %#lx %#lx mxcsr %#lx eip +%#lx\n", i.code, i.nparams, (unsigned long)i.p0, (unsigned long)i.p1, i.mxcsr, i.eip_off);
    CHECK(i.count == 1 && i.code == STATUS_FLOAT_MULTIPLE_TRAPS && i.nparams == 2 && i.p0 == 0 && i.p1 == i.mxcsr && i.eip_off == 0x1a);
    run(sse_om, sizeof sse_om, &i, 3);
    printf("SSE OM: code %#lx params %lu %#lx %#lx mxcsr %#lx eip +%#lx\n", i.code, i.nparams, (unsigned long)i.p0, (unsigned long)i.p1, i.mxcsr, i.eip_off);
    CHECK(i.count == 1 && i.code == STATUS_FLOAT_MULTIPLE_FAULTS && i.nparams == 2 && i.p0 == 0 && i.p1 == i.mxcsr && i.eip_off == 0x2c);

    /* RaiseException: code, flags and parameters arrive as given; a non-continuable one cannot continue */
    {
        ULONG_PTR args[3] = { 1, 2, 3 };
        struct frame f; memset(&i, 0, sizeof i);
        f.rec.Handler = (PEXCEPTION_ROUTINE)handler; f.info = &i;
        NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
        f.rec.Next = tib->ExceptionList; tib->ExceptionList = &f.rec;
        ULONG_PTR caller_ebp = 0;
        for (int k = 0; k < 3; k++) caller_ebp = raise_in_frame(args);   /* continued: back here, stack balanced */
        tib->ExceptionList = f.rec.Next;
        CHECK(i.count == 3 && i.code == 0xE0001234 && i.nparams == 3 && i.p0 == 1 && i.p1 == 2);
        /* raised from inside KERNELBASE as on Windows: ExceptionAddress and Eip there, in an ebp frame whose
         * return address is the caller's, so ebp stack walks see the caller (bugs: walks skipped it; the caller's
         * address: the caller's address; the .NET Framework's clr.dll took that
         * for a fault of its own and failed fast) */
        BYTE *kb = (BYTE *)GetModuleHandleA("kernelbase.dll"), *me = (BYTE *)GetModuleHandleA(NULL);
        IMAGE_NT_HEADERS *kn = kb ? (IMAGE_NT_HEADERS *)(kb + ((IMAGE_DOS_HEADER *)kb)->e_lfanew) : NULL;
        IMAGE_NT_HEADERS *mn = (IMAGE_NT_HEADERS *)(me + ((IMAGE_DOS_HEADER *)me)->e_lfanew);
        printf("RaiseException: address %#lx (kernelbase %p) eip %#lx return %#lx\n", (unsigned long)i.addr, kb,
               (unsigned long)(i.eip_off + (DWORD)(ULONG_PTR)code_mem), (unsigned long)i.ret);
        CHECK(kn && i.addr >= (ULONG_PTR)kb && i.addr < (ULONG_PTR)kb + kn->OptionalHeader.SizeOfImage);
        CHECK(i.eip_off + (DWORD)(ULONG_PTR)code_mem == (DWORD)i.addr);
        CHECK(i.ret > (ULONG_PTR)me && i.ret < (ULONG_PTR)me + mn->OptionalHeader.SizeOfImage);
        CHECK(i.ebp == i.esp && i.prev_ebp == caller_ebp);
    }

    {
        BYTE *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        DWORD old;
        p[0] = 0xc3;   /* ret */
        ((void (*)(void))p)();
        CHECK(VirtualProtect(p, 0x1000, PAGE_NOACCESS, &old));
        exec_fault("PAGE_NOACCESS", p);
        VirtualFree(p, 0, MEM_RELEASE);
        exec_fault("freed memory", p);
        exec_fault("NULL", NULL);
    }

    guard_tests();
    VirtualFree(code_mem, 0, MEM_RELEASE);
    if (!fails) printf("SEH32 OK\n");
    return fails;
}
