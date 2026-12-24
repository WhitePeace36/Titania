/* 32-bit structured exception handling (src/seh32.cpp): fs:[0] handler frames see hardware faults
 * with the codes, parameters, addresses and contexts 32-bit Windows (WOW64) gives, and continue with
 * the context they changed. The fault code runs from executable memory, as in Wine's
 * ntdll/tests/exception.c (whose byte sequences and expected values these are). i386 only. */
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <windows.h>
#include <delayimp.h>
#include "test_hooks.h"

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

/* review 584 C2: EnterCriticalSection on a contended section whose LockSemaphore is not Titania's raises
 * STATUS_INVALID_HANDLE (noncontinuable); a frame handler that unwinds to its own frame, as __except does, gets it
 * through the cold path's and RaiseException's host frames */
static void *cs_jmp[5];
static DWORD cs_code, cs_flags;
static EXCEPTION_DISPOSITION __cdecl cs_handler(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)ctx; (void)disp;
    if (rec->ExceptionFlags & 6 /* unwinding */) return ExceptionContinueSearch;
    cs_code = rec->ExceptionCode; cs_flags = rec->ExceptionFlags;
    RtlUnwind(fr, NULL, rec, NULL);
    ((NT_TIB *)NtCurrentTeb())->ExceptionList = ((EXCEPTION_REGISTRATION_RECORD *)fr)->Next;
    __builtin_longjmp(cs_jmp, 1);
}
__attribute__((noinline)) static void bad_lock_semaphore(void)
{
    static CRITICAL_SECTION cs;
    EXCEPTION_REGISTRATION_RECORD rec;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    InitializeCriticalSection(&cs);
    cs.LockSemaphore = (HANDLE)(ULONG_PTR)0xdeadbeef; cs.LockCount = 0;
    if (!__builtin_setjmp(cs_jmp)) {
        rec.Handler = (PEXCEPTION_ROUTINE)cs_handler; rec.Next = tib->ExceptionList;
        tib->ExceptionList = &rec;
        EnterCriticalSection(&cs);
        tib->ExceptionList = rec.Next;
        CHECK(!"EnterCriticalSection returned");
    }
    CHECK(cs_code == 0xC0000008 && (cs_flags & EXCEPTION_NONCONTINUABLE) && cs.LockCount);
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
    if (c == 0xFFFFFFFF) { CHECK(!test_hooks_on()); printf("guard: lock case skipped (TITANIA_TEST_HOOKS=1)\n"); }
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

static LONG WINAPI diag_continue_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c == (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_PROC_NOT_FOUND) ||
        c == (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_MOD_NOT_FOUND) ||
        c == 0xE06D7363u || c == 0x0EEDFADEu)
        return EXCEPTION_CONTINUE_EXECUTION;
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD run_child_tail(const char *mode, char *out, DWORD cap)
{
    char self[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, mode);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (out && !CreatePipe(&rd, &wr, &sa, 0)) return 0xFFFFFFFF;
    if (rd) SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0xFFFFFFFF;
    if (out) { si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = wr; si.hStdError = wr; }
    if (!CreateProcessA(NULL, cmd, NULL, NULL, out != NULL, 0, NULL, NULL, &si, &pi)) {
        if (out) { CloseHandle(rd); CloseHandle(wr); }
        return 0xFFFFFFFF;
    }
    if (out) {
        CloseHandle(wr);
        DWORD got = 0, n;
        char chunk[4096];
        while (ReadFile(rd, chunk, sizeof chunk, &n, NULL) && n) {
            if (got + n < cap) { memcpy(out + got, chunk, n); got += n; }
            else if (n >= cap - 1) { memcpy(out, chunk + n - (cap - 1), cap - 1); got = cap - 1; }
            else { DWORD keep = (cap - 1) - n; memmove(out, out + got - keep, keep); memcpy(out + keep, chunk, n); got = cap - 1; }
        }
        out[got] = 0;
        CloseHandle(rd);
    }
    if (WaitForSingleObject(pi.hProcess, 20000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 0xDEAD);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}

/* M2 regression helper (i386): trigger a caught AV with ESP 32 bytes below a PAGE_GUARD page */
void fault_on_alt_esp(void *new_esp);
extern char fault_on_alt_esp_resume[];
__asm__(".text\n"
    ".globl _fault_on_alt_esp\n"
    "_fault_on_alt_esp:\n"
    "\tmovl 4(%esp), %ecx\n"
    "\tmovl %esp, %edx\n"
    "\tmovl %ecx, %esp\n"
    "\tmovl $0x28, %eax\n"
    "\tmovl (%eax), %eax\n"
    ".globl _fault_on_alt_esp_resume\n"
    "_fault_on_alt_esp_resume:\n"
    "\tmovl %edx, %esp\n"
    "\tret\n");
static volatile int guard_av_hits, guard_page_hits;
static LONG WINAPI guard_av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        ep->ExceptionRecord->ExceptionInformation[1] == 0x28) {
        guard_av_hits++;
        ep->ContextRecord->Eip = (DWORD)(ULONG_PTR)fault_on_alt_esp_resume;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
        guard_page_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int child_diag_mode(const char *mode)
{
    SetErrorMode(SEM_NOGPFAULTERRORBOX);
    const DWORD EXC_MOD = (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_MOD_NOT_FOUND);
    const DWORD EXC_PROC = (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_PROC_NOT_FOUND);
    DelayLoadInfo dli;
    memset(&dli, 0, sizeof dli);
    dli.cb = sizeof dli;
    ULONG_PTR arg = (ULONG_PTR)&dli;

    if (!strcmp(mode, "raiseunhandled")) {
        RaiseException(0xE0000C21, 0, 0, NULL);
        return 1;
    }
    if (!strcmp(mode, "dl_proc_name")) {
        dli.szDll = "user32.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "CallMsgFilterW";
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_proc_ord")) {
        dli.szDll = "user32.dll";
        dli.dlp.fImportByName = FALSE;
        dli.dlp.dwOrdinal = 42;
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_mod_name")) {
        dli.szDll = "missing_mod.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "MissingApi";
        dli.dwLastError = ERROR_MOD_NOT_FOUND;
        RaiseException(EXC_MOD, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_mod_only")) {
        dli.szDll = "missing_only.dll";
        dli.dlp.fImportByName = FALSE;
        dli.dlp.dwOrdinal = 0;
        dli.dwLastError = ERROR_MOD_NOT_FOUND;
        RaiseException(EXC_MOD, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_caught")) {
        PVOID vh = AddVectoredExceptionHandler(1, diag_continue_veh);
        /* 1. Caught delay-load failure under TITANIA_DEBUG=1 */
        dli.szDll = "caught.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "CaughtProc";
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        /* 2. Page-boundary test */
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *pages2 = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!pages || !pages2) return 2;
        DWORD old = 0;
        VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &old);
        VirtualProtect(pages2 + 0x1000, 0x1000, PAGE_NOACCESS, &old);
        const char edge_dll[] = "edge.dll";
        char *dll_at_end = (char *)(pages + 0x1000 - sizeof edge_dll);
        memcpy(dll_at_end, edge_dll, sizeof edge_dll);
        char *unterm_at_end = (char *)(pages2 + 0x1000 - 4);
        memcpy(unterm_at_end, "ABCD", 4);
        dli.szDll = dll_at_end;
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = unterm_at_end;
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        /* 3. Forged 0xE06D7363 and forged + valid 0x0EEDFADE (Delphi) */
        ULONG_PTR bad_cxx[3] = { 0x19930520, 0x1234, 0x1234 };
        RaiseException(0xE06D7363, 0, 3, bad_cxx);
        ULONG_PTR bad_delphi1[2] = { 0, 0x1234 };
        RaiseException(0x0EEDFADE, 0, 2, bad_delphi1);
        struct { void *vmt; const WCHAR *msg; } dobj = { NULL, (const WCHAR *)(ULONG_PTR)0x1234 };
        ULONG_PTR bad_delphi2[2] = { 0, (ULONG_PTR)&dobj };
        RaiseException(0x0EEDFADE, 0, 2, bad_delphi2);
        dobj.msg = L"delphi boom";
        RaiseException(0x0EEDFADE, 0, 2, bad_delphi2);
        /* 4. Sanitization (C0/C1/non-ASCII/surrogates) and truncated NumberParameters */
        dli.szDll = "a\rb\nc\x1b.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "p\x01\x7f\x80q";
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        static const WCHAR delphi_san[] = { 'h', 'i', 0x0007, 0x0085, 0x009B, 0x00E9, 0xD800, '!', 0 };
        dobj.msg = delphi_san;
        RaiseException(0x0EEDFADE, 0, 2, bad_delphi2);
        RaiseException(0xE06D7363, 0, 1, &arg);
        RaiseException(0x0EEDFADE, 0, 1, &arg);
        /* 5. PAGE_GUARD preservation under TITANIA_DEBUG */
        BYTE *gmem = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        BYTE *stk = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!gmem || !stk) return 2;
        VirtualProtect(gmem + 0x1000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
        dli.szDll = "guard_dl.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = (LPCSTR)(gmem + 0x1000);
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        RemoveVectoredExceptionHandler(vh);

        guard_av_hits = 0; guard_page_hits = 0;
        PVOID gvh = AddVectoredExceptionHandler(1, guard_av_veh);
        (void)*(volatile BYTE *)(gmem + 0x1000);
        int g1 = guard_page_hits;
        VirtualProtect(stk + 0xF000, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old);
        fault_on_alt_esp(stk + 0xF000 - 32);
        (void)*(volatile BYTE *)(stk + 0xF000);
        int g2 = guard_page_hits;
        RemoveVectoredExceptionHandler(gvh);
        VirtualFree(stk, 0, MEM_RELEASE);
        VirtualFree(gmem, 0, MEM_RELEASE);
        VirtualFree(pages2, 0, MEM_RELEASE);
        VirtualFree(pages, 0, MEM_RELEASE);
        if (g1 != 1 || guard_av_hits != 1 || g2 != 2) return 3;
        return 0;
    }
    if (!strcmp(mode, "dl_noparam")) { RaiseException(EXC_PROC, 0, 0, NULL); return 1; }
    if (!strcmp(mode, "dl_nullinfo")) { ULONG_PTR p = 0; RaiseException(EXC_PROC, 0, 1, &p); return 1; }
    if (!strcmp(mode, "dl_badinfo")) { ULONG_PTR p = 0x1234; RaiseException(EXC_PROC, 0, 1, &p); return 1; }
    if (!strcmp(mode, "dl_baddll")) {
        dli.szDll = (LPCSTR)(ULONG_PTR)0x1234;
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "RealProc";
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_badproc")) {
        dli.szDll = "user32.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = (LPCSTR)(ULONG_PTR)0x1234;
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_tinycb")) {
        dli.cb = sizeof(DelayLoadInfo) - 1;
        dli.szDll = "user32.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "ShouldNotRead";
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "dl_bigcb")) {
        dli.cb = 4097;
        dli.szDll = "user32.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "ShouldNotRead";
        RaiseException(EXC_PROC, 0, 1, &arg);
        return 1;
    }
    if (!strcmp(mode, "failfast_bad")) {
        RaiseFailFastException((EXCEPTION_RECORD *)(ULONG_PTR)0x1234, NULL, 0);
        return 1;
    }
    if (!strcmp(mode, "failfast_dl")) {
        dli.szDll = "ff.dll";
        dli.dlp.fImportByName = TRUE;
        dli.dlp.szProcName = "FfProc";
        dli.dwLastError = ERROR_PROC_NOT_FOUND;
        EXCEPTION_RECORD rec;
        memset(&rec, 0, sizeof rec);
        rec.ExceptionCode = EXC_PROC;
        rec.NumberParameters = 1;
        rec.ExceptionInformation[0] = arg;
        RaiseFailFastException(&rec, NULL, 0);
        return 1;
    }
    if (!strcmp(mode, "cxx_valid") || !strcmp(mode, "cxx_badwhat")) {
        struct {
            DWORD ti[4];
            DWORD cta[2];
            DWORD ct[2];
            struct { void *vt; void *spare; char name[32]; } td;
            struct { void *vt; const char *what; } obj;
        } fx;
        memset(&fx, 0, sizeof fx);
        fx.ti[3] = (DWORD)(ULONG_PTR)fx.cta;
        fx.cta[0] = 1;
        fx.cta[1] = (DWORD)(ULONG_PTR)fx.ct;
        fx.ct[1] = (DWORD)(ULONG_PTR)&fx.td;
        if (!strcmp(mode, "cxx_valid")) {
            strcpy(fx.td.name, ".?AVtest_exception@@");
            fx.obj.what = "boom";
        } else {
            strcpy(fx.td.name, ".?AVbad_exception@@");
            fx.obj.what = (const char *)(ULONG_PTR)0x42;
        }
        ULONG_PTR args[3] = { 0x19930520, (ULONG_PTR)&fx.obj, (ULONG_PTR)fx.ti };
        RaiseException(0xE06D7363, 0, 3, args);
        return 1;
    }
    return -1;
}

static void diag_tests(void)
{
    static char out[32768];
    const DWORD EXC_MOD = (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_MOD_NOT_FOUND);
    const DWORD EXC_PROC = (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_PROC_NOT_FOUND);
    struct { const char *mode; DWORD expect_code; const char *want1; const char *want2; } cases[] = {
        { "raiseunhandled", 0xE0000C21, "unhandled exception 0xe0000c21", ", raised by seh32.exe+" },
        { "dl_proc_name",   EXC_PROC, "delay-load failure (proc not found): user32.dll!CallMsgFilterW (err=127)", "unhandled exception 0xc06d007f" },
        { "dl_proc_ord",    EXC_PROC, "delay-load failure (proc not found): user32.dll!#42 (err=127)", NULL },
        { "dl_mod_name",    EXC_MOD,  "delay-load failure (module not found): missing_mod.dll!MissingApi (err=126)", NULL },
        { "dl_mod_only",    EXC_MOD,  "delay-load failure (module not found): missing_only.dll (err=126)", NULL },
        { "dl_caught",      0,        NULL, NULL },
        { "dl_noparam",     EXC_PROC, "delay-load failure (proc not found): <no DelayLoadInfo>", NULL },
        { "dl_nullinfo",    EXC_PROC, "delay-load failure (proc not found): <null DelayLoadInfo>", NULL },
        { "dl_badinfo",     EXC_PROC, "delay-load failure (proc not found): <unreadable DelayLoadInfo>", NULL },
        { "dl_baddll",      EXC_PROC, "delay-load failure (proc not found): <unreadable>!RealProc (err=127)", NULL },
        { "dl_badproc",     EXC_PROC, "delay-load failure (proc not found): user32.dll!<unreadable> (err=127)", NULL },
        { "dl_tinycb",      EXC_PROC, "delay-load failure (proc not found): <invalid DelayLoadInfo cb=35>", NULL },
        { "dl_bigcb",       EXC_PROC, "delay-load failure (proc not found): <invalid DelayLoadInfo cb=4097>", NULL },
        { "failfast_bad",   0xC0000409, "RaiseFailFastException(0)", NULL },
        { "failfast_dl",    0xC0000409, "delay-load failure (proc not found): ff.dll!FfProc (err=127)", NULL },
        { "cxx_valid",      0xE06D7363, "C++ exception .?AVtest_exception@@: boom", "unhandled exception 0xe06d7363" },
        { "cxx_badwhat",    0xE06D7363, "C++ exception .?AVbad_exception@@\n", "unhandled exception 0xe06d7363" },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        out[0] = 0;
        DWORD code = run_child_tail(cases[i].mode, out, sizeof out);
        int pass = code == cases[i].expect_code
                   && (!cases[i].want1 || strstr(out, cases[i].want1) != NULL)
                   && (!cases[i].want2 || strstr(out, cases[i].want2) != NULL)
                   && strstr(out, "dispatching exception") == NULL;
        printf("diag32 %s: code=%#lx: %s\n", cases[i].mode, code, pass ? "ok" : "FAIL");
        if (!pass) printf("  output: %.800s\n", out);
        CHECK(pass);
    }
}

static int diag_debug_tests(void)
{
    static char out[32768];
    const DWORD EXC_PROC = (DWORD)VcppException(ERROR_SEVERITY_ERROR, ERROR_PROC_NOT_FOUND);
    int ok = 1;
    out[0] = 0;
    DWORD code = run_child_tail("dl_proc_name", out, sizeof out);
    const char *want = "delay-load failure (proc not found): user32.dll!CallMsgFilterW (err=127)";
    const char *first = strstr(out, want);
    int pass = code == EXC_PROC && strstr(out, "dispatching exception") != NULL
               && strstr(out, "unhandled exception 0xc06d007f") != NULL
               && first && strstr(first + 1, want) != NULL;
    printf("diagdbg32 dl_proc_name: code=%#lx: %s\n", code, pass ? "ok" : "FAIL");
    if (!pass) { printf("  output: %.800s\n", out); ok = 0; }

    out[0] = 0;
    code = run_child_tail("dl_caught", out, sizeof out);
    pass = code == 0
           && strstr(out, "delay-load failure (proc not found): caught.dll!CaughtProc (err=127)") != NULL
           && strstr(out, "delay-load failure (proc not found): edge.dll!<unreadable> (err=127)") != NULL
           && strstr(out, "delay-load failure (proc not found): a?b?c?.dll!p???q (err=127)") != NULL
           && strstr(out, "delay-load failure (proc not found): guard_dl.dll!<unreadable> (err=127)") != NULL
           && strstr(out, "Delphi exception: delphi boom") != NULL
           && strstr(out, "Delphi exception: hi???\xC3\xA9?!") != NULL;
    printf("diagdbg32 dl_caught: code=%#lx: %s\n", code, pass ? "ok" : "FAIL");
    if (!pass) { printf("  output: %.800s\n", out); ok = 0; }
    if (ok) printf("SEH32 DIAG OK\n");
    return ok ? 0 : 1;
}

struct md5_unwind_ctx { struct info *i; void *jb[5]; void *fix_page; };
static EXCEPTION_DISPOSITION __cdecl md5_seh32_handler(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)ctx; (void)disp;
    if (rec->ExceptionFlags & 6) return ExceptionContinueSearch;   /* EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND */
    struct md5_unwind_ctx *u = (struct md5_unwind_ctx *)((struct frame *)fr)->info;
    u->i->count++;
    u->i->code = rec->ExceptionCode; u->i->nparams = rec->NumberParameters;
    u->i->p0 = rec->ExceptionInformation[0]; u->i->p1 = rec->ExceptionInformation[1];
    if (u->fix_page) {
        if (rec->ExceptionCode == STATUS_ACCESS_VIOLATION) {
            DWORD oldp = 0;
            VirtualProtect(u->fix_page, 4096, PAGE_READWRITE, &oldp);
        }
        return ExceptionContinueExecution;
    }
    RtlUnwind(fr, NULL, rec, NULL);
    __builtin_longjmp(u->jb, 1);
    return ExceptionContinueSearch;
}

/* VEH self-removal & peer-removal + concurrent mutation regression test on i386 (audit Critical #5) */
static PVOID veh32_hA, veh32_hB, veh32_hC;
static volatile LONG veh32_hitsA, veh32_hitsB, veh32_hitsC, veh32_churn_stop;
static LONG WINAPI veh32_cb_A(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE000BEEF) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&veh32_hitsA);
    RemoveVectoredExceptionHandler(veh32_hA); veh32_hA = NULL;
    RemoveVectoredExceptionHandler(veh32_hB); veh32_hB = NULL;
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG WINAPI veh32_cb_B(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE000BEEF) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&veh32_hitsB);
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG WINAPI veh32_cb_C(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE000BEEF) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&veh32_hitsC);
    RemoveVectoredExceptionHandler(veh32_hC); veh32_hC = NULL;
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG WINAPI veh32_cb_dummy(EXCEPTION_POINTERS *ep) { (void)ep; return EXCEPTION_CONTINUE_SEARCH; }
static DWORD WINAPI veh32_churn_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&veh32_churn_stop, 0, 0)) {
        PVOID h = AddVectoredExceptionHandler(0, veh32_cb_dummy);
        if (h) RemoveVectoredExceptionHandler(h);
    }
    return 0;
}

/* ---- Topic 345: NtContinue/ZwContinue/RtlRestoreContext/KiUserExceptionDispatcher,
 *      Dr0-Dr7 & FloatSave SEH edits, and i386 PEB.LoaderLock ---- */
static volatile ULONG_PTR t345_apc_ran, t345_apc_arg;
static void CALLBACK t345_apc_cb(ULONG_PTR p) { t345_apc_ran++; t345_apc_arg = p; }

typedef NTSTATUS (WINAPI *nt_continue_t)(CONTEXT *, BOOLEAN);
typedef void (__cdecl *rtl_restore_ctx_t)(CONTEXT *, EXCEPTION_RECORD *);

static NTSTATUS call_ntcontinue_syscall(CONTEXT *ctx, BOOLEAN alert)
{
    /* Direct WOW64 syscall 0x43 (NtContinue): fs:[0xC0] expects [esp]=stub_ret, [esp+4]=caller_ret, [esp+8..]=args. */
    NTSTATUS st = 0;
    __asm__ volatile(
        "pushl %2\n\t"
        "pushl %1\n\t"
        "pushl $0\n\t"
        "movl $0x43, %%eax\n\t"
        "call *%%fs:0xC0\n\t"
        "addl $12, %%esp\n\t"
        : "=a"(st)
        : "r"(ctx), "r"((DWORD)alert)
        : "ecx", "edx", "memory", "cc");
    return st;
}

/* Pure-asm landing pads for NtContinue / ZwContinue / RtlRestoreContext so GCC register allocation never interferes. */
static __attribute__((used)) volatile DWORD t345_got_regs[8];   /* eax, ebx, ecx, edx, esi, edi, eflags, esp */
static __attribute__((used)) volatile DWORD t345_saved_sp;
static __attribute__((used)) volatile WORD  t345_orig_cw, t345_got_cw;
static __attribute__((used)) volatile double t345_got_st0;
static __attribute__((used)) DWORD t345_got_xmm0[4], t345_in_xmm0[4];
extern void t345_cont_land(void);
extern void t345_fp_land(void);
extern void t345_invoke_continue(void *fn, CONTEXT *ctx, int mode);
__asm__(
    ".text\n"
    ".globl _t345_cont_land\n"
    "_t345_cont_land:\n"
    "    movl %eax, _t345_got_regs+0\n"
    "    movl %ebx, _t345_got_regs+4\n"
    "    movl %ecx, _t345_got_regs+8\n"
    "    movl %edx, _t345_got_regs+12\n"
    "    movl %esi, _t345_got_regs+16\n"
    "    movl %edi, _t345_got_regs+20\n"
    "    pushfl\n"
    "    popl _t345_got_regs+24\n"
    "    movl %esp, _t345_got_regs+28\n"
    "    movl _t345_saved_sp, %esp\n"
    "    popl %ebp\n"
    "    popl %edi\n"
    "    popl %esi\n"
    "    popl %ebx\n"
    "    ret\n"
    ".globl _t345_fp_land\n"
    "_t345_fp_land:\n"
    "    fnstcw _t345_got_cw\n"
    "    fstpl _t345_got_st0\n"
    "    movups %xmm0, _t345_got_xmm0\n"
    "    fldcw _t345_orig_cw\n"
    "    movl _t345_saved_sp, %esp\n"
    "    popl %ebp\n"
    "    popl %edi\n"
    "    popl %esi\n"
    "    popl %ebx\n"
    "    ret\n"
    ".globl _t345_invoke_continue\n"
    "_t345_invoke_continue:\n"
    "    pushl %ebx\n"
    "    pushl %esi\n"
    "    pushl %edi\n"
    "    pushl %ebp\n"
    "    movl %esp, _t345_saved_sp\n"
    "    movl 20(%esp), %eax\n"        /* fn */
    "    movl 24(%esp), %ecx\n"        /* ctx */
    "    movl 28(%esp), %edx\n"        /* mode: 0=Zw(F), 1=Nt(T), 2=syscall(F), 3=RtlRestore, 4=load xmm0 + Nt(F) */
    "    cmpl $4, %edx\n"
    "    jne 1f\n"
    "    movups _t345_in_xmm0, %xmm0\n"
    "    xorl %edx, %edx\n"
    "1:\n"
    "    cmpl $2, %edx\n"
    "    je 2f\n"
    "    cmpl $3, %edx\n"
    "    je 3f\n"
    "    pushl %edx\n"                 /* alert (0 or 1) */
    "    pushl %ecx\n"                 /* ctx */
    "    call *%eax\n"
    "    jmp 9f\n"
    "2:\n"
    "    pushl $0\n"                   /* alert = FALSE */
    "    pushl %ecx\n"                 /* ctx */
    "    pushl $0\n"                   /* fake caller return address */
    "    movl $0x43, %eax\n"           /* NtContinue syscall */
    "    call *%fs:0xC0\n"
    "    addl $12, %esp\n"
    "    jmp 9f\n"
    "3:\n"
    "    pushl $0\n"                   /* rec = NULL */
    "    pushl %ecx\n"                 /* ctx */
    "    call *%eax\n"
    "    addl $8, %esp\n"
    "9:\n"
    "    movl _t345_saved_sp, %esp\n"
    "    popl %ebp\n"
    "    popl %edi\n"
    "    popl %esi\n"
    "    popl %ebx\n"
    "    ret\n");

static volatile DWORD t345_dr_watch;
static volatile DWORD t345_dr_flags_seen;
static volatile int t345_dr_step_hits;
static volatile DWORD t345_dr_dr6_seen;
static EXCEPTION_DISPOSITION __cdecl t345_dr_set_handler(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)rec; (void)fr; (void)disp;
    t345_dr_flags_seen = ctx->ContextFlags;
    /* Deliberately do NOT OR CONTEXT_DEBUG_REGISTERS into ctx->ContextFlags: Windows already sets it! */
    ctx->Dr0 = (DWORD)(ULONG_PTR)&t345_dr_watch;
    ctx->Dr7 = 0x000D0001u;   /* L0=1, R/W0=01 (write), LEN0=11 (4 bytes) */
    ctx->Eip += 10;           /* skip av_write (10 bytes) */
    return ExceptionContinueExecution;
}
static EXCEPTION_DISPOSITION __cdecl t345_dr_trap_handler(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)fr; (void)disp;
    if (rec->ExceptionCode == STATUS_SINGLE_STEP) {
        t345_dr_step_hits++;
        t345_dr_dr6_seen = ctx->Dr6;
        ctx->Dr0 = 0; ctx->Dr7 = 0;
        return ExceptionContinueExecution;
    }
    return ExceptionContinueSearch;
}

static volatile DWORD t345_fp_flags_seen;
static volatile WORD t345_fp_new_cw;
static EXCEPTION_DISPOSITION __cdecl t345_fp_edit_handler(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)rec; (void)fr; (void)disp;
    t345_fp_flags_seen = ctx->ContextFlags;
    /* Edit ONLY legacy FloatSave (ControlWord rounding mode -> round-down 0x0400, ST(0) -> 42.0L),
     * leaving ExtendedRegisters and ContextFlags completely untouched! */
    WORD cw = (WORD)ctx->FloatSave.ControlWord;
    cw = (WORD)((cw & ~0x0C00u) | 0x0400u);
    t345_fp_new_cw = cw;
    ctx->FloatSave.ControlWord = (ctx->FloatSave.ControlWord & 0xFFFF0000u) | cw;
    long double v42 = 42.0L;
    memcpy(ctx->FloatSave.RegisterArea, &v42, 10);
    ctx->Eip += 10;           /* skip av_write (10 bytes) */
    return ExceptionContinueExecution;
}

static volatile DWORD t345_kued_hits;
static volatile DWORD t345_kued_code;
static __attribute__((used)) void *t345_kued_tramp;
static void __attribute__((used)) t345_kued_record(EXCEPTION_RECORD *rec, CONTEXT *ctx)
{
    if (rec && ctx) {
        t345_kued_hits++;
        t345_kued_code = rec->ExceptionCode;
    }
}
extern void t345_kued_hook(void);
__asm__(
    ".text\n"
    ".globl _t345_kued_hook\n"
    "_t345_kued_hook:\n"
    "    pushal\n"
    "    pushfl\n"
    "    movl 36(%esp), %eax\n"        /* [orig esp + 0] = EXCEPTION_RECORD * */
    "    movl 40(%esp), %ecx\n"        /* [orig esp + 4] = CONTEXT * */
    "    pushl %ecx\n"
    "    pushl %eax\n"
    "    call _t345_kued_record\n"
    "    addl $8, %esp\n"
    "    popfl\n"
    "    popal\n"
    "    jmp *_t345_kued_tramp\n");

static volatile DWORD t345_bp_code;
static void *volatile t345_bp_addr;
static EXCEPTION_DISPOSITION __cdecl t345_bp_handler(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    (void)fr; (void)disp;
    if (rec->ExceptionCode == STATUS_BREAKPOINT) {
        t345_bp_code = rec->ExceptionCode;
        t345_bp_addr = rec->ExceptionAddress;
        ctx->Eip += 1;   /* past int3 to ret */
        return ExceptionContinueExecution;
    }
    return ExceptionContinueSearch;
}

static void topic345_tests(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(nt != NULL && k32 != NULL);
    nt_continue_t pNtContinue = (nt_continue_t)GetProcAddress(nt, "NtContinue");
    nt_continue_t pZwContinue = (nt_continue_t)GetProcAddress(nt, "ZwContinue");
    rtl_restore_ctx_t pRtlRestore = (rtl_restore_ctx_t)GetProcAddress(nt, "RtlRestoreContext");
    SetLastError(0);
    rtl_restore_ctx_t pK32Restore = (rtl_restore_ctx_t)GetProcAddress(k32, "RtlRestoreContext");
    DWORD k32_error = GetLastError();
    BYTE *pKued = (BYTE *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    BYTE *pDbgBp = (BYTE *)GetProcAddress(nt, "DbgBreakPoint");
    BYTE *pDbgUserBp = (BYTE *)GetProcAddress(nt, "DbgUserBreakPoint");
    CHECK(pNtContinue != NULL && pZwContinue == pNtContinue);
    /* 32-bit Windows 26100 has it in ntdll alone (recorded: win-26100-q1440/run13/q1440_exports_x86.tsv, "ntdll.dll 1474 RtlRestoreContext") */
    CHECK(pRtlRestore != NULL && pK32Restore == NULL && k32_error == ERROR_PROC_NOT_FOUND);
    CHECK(pKued != NULL && pDbgBp != NULL && pDbgUserBp != NULL);

    /* All 4 SEH exports + Dbg*BreakPoint lie inside ntdll's MEM_IMAGE PAGE_EXECUTE_READ image */
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)nt + ((IMAGE_DOS_HEADER *)nt)->e_lfanew);
    void *nt_syms[] = { (void *)pNtContinue, (void *)pRtlRestore, (void *)pKued, (void *)pDbgBp, (void *)pDbgUserBp };
    for (unsigned k = 0; k < sizeof nt_syms / sizeof nt_syms[0]; k++) {
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(nt_syms[k] && (BYTE *)nt_syms[k] >= (BYTE *)nt && (BYTE *)nt_syms[k] < (BYTE *)nt + nth->OptionalHeader.SizeOfImage);
        CHECK(VirtualQuery(nt_syms[k], &mbi, sizeof mbi) == sizeof mbi && mbi.Type == MEM_IMAGE && mbi.AllocationBase == nt && mbi.Protect == PAGE_EXECUTE_READ);
    }
    /* DbgBreakPoint / DbgUserBreakPoint are real in-image int3; ret stubs (L3: both recognized by tt_is_dbg_bp_addr) */
    CHECK(pDbgBp[0] == 0xCC && pDbgBp[1] == 0xC3);
    CHECK(pDbgUserBp[0] == 0xCC && pDbgUserBp[1] == 0xC3);
    {
        struct frame f;
        NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
        f.rec.Handler = (PEXCEPTION_ROUTINE)t345_bp_handler; f.info = NULL;
        f.rec.Next = tib->ExceptionList; tib->ExceptionList = &f.rec;
        t345_bp_code = 0; t345_bp_addr = NULL;
        ((void (WINAPI *)(void))pDbgBp)();
        CHECK(t345_bp_code == STATUS_BREAKPOINT && t345_bp_addr == (void *)pDbgBp);
        t345_bp_code = 0; t345_bp_addr = NULL;
        ((void (WINAPI *)(void))pDbgUserBp)();
        CHECK(t345_bp_code == STATUS_BREAKPOINT && t345_bp_addr == (void *)pDbgUserBp);
        tib->ExceptionList = f.rec.Next;
    }

    /* NtContinue / ZwContinue invalid pointers -> STATUS_ACCESS_VIOLATION (API + direct WOW64 syscall 0x43) */
    CHECK(pNtContinue(NULL, FALSE) == (NTSTATUS)0xC0000005);
    CHECK(pNtContinue((CONTEXT *)(ULONG_PTR)0x100, FALSE) == (NTSTATUS)0xC0000005);
    CHECK(pZwContinue(NULL, TRUE) == (NTSTATUS)0xC0000005);
    CHECK(call_ntcontinue_syscall(NULL, FALSE) == (NTSTATUS)0xC0000005);

    /* NtContinue(TRUE) + queued APC, ZwContinue(FALSE), direct syscall 0x43, RtlRestoreContext */
    {
        static BYTE alt_stack[4096];
        DWORD target_esp = (DWORD)(((ULONG_PTR)alt_stack + sizeof alt_stack - 64u) & ~15u);
        for (int mode = 0; mode < 4; mode++) {
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            memset((void *)t345_got_regs, 0, sizeof t345_got_regs);
            ctx.ContextFlags = CONTEXT_FULL;
            RtlCaptureContext(&ctx);
            ctx.Eip = (DWORD)(ULONG_PTR)t345_cont_land;
            ctx.Esp = target_esp;
            ctx.Eax = 0x11110001u + (DWORD)mode;
            ctx.Ebx = 0x22220002u + (DWORD)mode;
            ctx.Ecx = 0x33330003u + (DWORD)mode;
            ctx.Edx = 0x44440004u + (DWORD)mode;
            ctx.Esi = 0x55550005u + (DWORD)mode;
            ctx.Edi = 0x66660006u + (DWORD)mode;
            ctx.EFlags = (ctx.EFlags & ~0x00004CD5u) | 0x00000041u;   /* CF=1, ZF=1, DF=0, NT=0 */
            if (mode == 1) {
                t345_apc_ran = 0; t345_apc_arg = 0;
                CHECK(QueueUserAPC(t345_apc_cb, GetCurrentThread(), 0xCAFE345u) != 0);
            }
            void *fn = mode == 0 ? (void *)pZwContinue : mode == 1 ? (void *)pNtContinue : mode == 3 ? (void *)pRtlRestore : NULL;
            t345_invoke_continue(fn, &ctx, mode);
            CHECK(t345_got_regs[0] == 0x11110001u + (DWORD)mode);
            CHECK(t345_got_regs[1] == 0x22220002u + (DWORD)mode);
            CHECK(t345_got_regs[2] == 0x33330003u + (DWORD)mode);
            CHECK(t345_got_regs[3] == 0x44440004u + (DWORD)mode);
            CHECK(t345_got_regs[4] == 0x55550005u + (DWORD)mode);
            CHECK(t345_got_regs[5] == 0x66660006u + (DWORD)mode);
            CHECK((t345_got_regs[6] & 0x0441u) == 0x0041u);
            CHECK(t345_got_regs[7] == target_esp);
            if (mode == 1) CHECK(t345_apc_ran == 1 && t345_apc_arg == 0xCAFE345u);
        }

        /* L1: NtContinue with target Esp sweeping downward across tt_NtContinue's own local_ctx /
         * restore_context / tt_restore_context32* stack frames (both normal and iretl via RF=0x10000) */
        static CONTEXT ov_ctx;
        DWORD cur_sp = 0;
        __asm__ volatile("movl %%esp, %0" : "=r"(cur_sp));
        int ov_bad = 0;
        for (int use_iret = 0; use_iret < 2; use_iret++) {
            for (DWORD off = 0x80u; off <= 0x440u; off += 8u) {
                DWORD tsp = (cur_sp - off) & ~3u;
                memset(&ov_ctx, 0, sizeof ov_ctx);
                memset((void *)t345_got_regs, 0, sizeof t345_got_regs);
                ov_ctx.ContextFlags = CONTEXT_FULL;
                RtlCaptureContext(&ov_ctx);
                ov_ctx.Eip = (DWORD)(ULONG_PTR)t345_cont_land;
                ov_ctx.Esp = tsp;
                ov_ctx.Eax = 0xA1000000u | off;
                ov_ctx.Ebx = 0xB2000000u | off;
                ov_ctx.Ecx = 0xC3000000u | off;
                ov_ctx.Edx = 0xD4000000u | off;
                ov_ctx.Esi = 0xE5000000u | off;
                ov_ctx.Edi = 0xF6000000u | off;
                ov_ctx.EFlags = (ov_ctx.EFlags & ~0x00014CD5u) | 0x00000041u | (use_iret ? 0x00010000u : 0u);
                t345_invoke_continue((void *)pZwContinue, &ov_ctx, 0);
                if (t345_got_regs[0] != (0xA1000000u | off) || t345_got_regs[1] != (0xB2000000u | off) ||
                    t345_got_regs[2] != (0xC3000000u | off) || t345_got_regs[3] != (0xD4000000u | off) ||
                    t345_got_regs[4] != (0xE5000000u | off) || t345_got_regs[5] != (0xF6000000u | off) ||
                    (t345_got_regs[6] & 0x0441u) != 0x0041u || t345_got_regs[7] != tsp)
                    ov_bad++;
            }
        }
        CHECK(ov_bad == 0);

        /* L2: NtContinue with bare 0x10 bit in ContextFlags (WITHOUT CONTEXT_i386) applies Dr0/Dr7: recorded on 26100 x86, p28_sweep277
         * q1440.handler.NtContinue.0x10_without_architecture (Dr0 and Dr7 armed there; this line expected that nothing is applied) */
        CONTEXT dr_set, dr_chk;
        memset(&dr_set, 0, sizeof dr_set);
        dr_set.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        dr_set.Dr0 = (DWORD)(ULONG_PTR)&t345_dr_watch;
        dr_set.Dr7 = 0x000D0001u;
        CHECK(SetThreadContext(GetCurrentThread(), &dr_set));
        memset(&ov_ctx, 0, sizeof ov_ctx);
        ov_ctx.ContextFlags = CONTEXT_FULL;
        RtlCaptureContext(&ov_ctx);
        ov_ctx.ContextFlags = 0x10u;   /* missing CONTEXT_i386 (0x10000) */
        ov_ctx.Dr0 = 0; ov_ctx.Dr7 = 0;
        ov_ctx.Eip = (DWORD)(ULONG_PTR)t345_cont_land;
        ov_ctx.Esp = target_esp;
        t345_invoke_continue((void *)pZwContinue, &ov_ctx, 0);
        memset(&dr_chk, 0, sizeof dr_chk);
        dr_chk.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        CHECK(GetThreadContext(GetCurrentThread(), &dr_chk));
        CHECK(dr_chk.Dr0 == 0 && (dr_chk.Dr7 & 0x000F0003u) == 0);
        dr_set.Dr0 = 0; dr_set.Dr7 = 0;
        CHECK(SetThreadContext(GetCurrentThread(), &dr_set));
    }

    /* Inline-hook KiUserExceptionDispatcher (5-byte jmp rel32 over 14-byte hook-safe prologue) */
    {
        CHECK(pKued[0] == 0x8B && pKued[1] == 0xFF && pKued[14] == 0xFF && pKued[15] == 0x25);
        BYTE *tr = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(tr != NULL);
        if (tr) {
            BYTE saved[6];
            memcpy(saved, pKued, 6);
            memcpy(tr, saved, 6);
            tr[6] = 0xE9;
            DWORD back = (DWORD)((pKued + 6) - (tr + 11));
            memcpy(tr + 7, &back, 4);
            FlushInstructionCache(GetCurrentProcess(), tr, 16);
            t345_kued_tramp = tr;
            t345_kued_hits = 0; t345_kued_code = 0;
            DWORD oldp = 0, tmp = 0;
            CHECK(VirtualProtect(pKued, 6, PAGE_EXECUTE_READWRITE, &oldp));
            pKued[0] = 0xE9;
            DWORD rel = (DWORD)((BYTE *)(void *)t345_kued_hook - (pKued + 5));
            memcpy(pKued + 1, &rel, 4);
            pKued[5] = 0x90;
            FlushInstructionCache(GetCurrentProcess(), pKued, 6);
            struct info hi;
            run(av_write, sizeof av_write, &hi, 10);
            memcpy(pKued, saved, 6);
            FlushInstructionCache(GetCurrentProcess(), pKued, 6);
            CHECK(VirtualProtect(pKued, 6, oldp, &tmp));
            CHECK(hi.count == 1 && hi.code == STATUS_ACCESS_VIOLATION);
            CHECK(t345_kued_hits == 1 && t345_kued_code == STATUS_ACCESS_VIOLATION);
            VirtualFree(tr, 0, MEM_RELEASE);
        }
    }

    /* SEH handler modifying Dr0/Dr7 without manually setting CONTEXT_DEBUG_REGISTERS */
    {
        struct frame f;
        NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
        t345_dr_flags_seen = 0; t345_dr_watch = 0;
        memcpy(code_mem, av_write, sizeof av_write);
        FlushInstructionCache(GetCurrentProcess(), code_mem, sizeof av_write);
        f.rec.Handler = (PEXCEPTION_ROUTINE)t345_dr_set_handler; f.info = NULL;
        f.rec.Next = tib->ExceptionList; tib->ExceptionList = &f.rec;
        ((void (*)(void))code_mem)();
        tib->ExceptionList = f.rec.Next;
        CHECK((t345_dr_flags_seen & CONTEXT_DEBUG_REGISTERS) == CONTEXT_DEBUG_REGISTERS);

        CONTEXT dc;
        memset(&dc, 0, sizeof dc);
        dc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        CHECK(GetThreadContext(GetCurrentThread(), &dc));
        CHECK(dc.Dr0 == (DWORD)(ULONG_PTR)&t345_dr_watch && (dc.Dr7 & 0x000F0003u) == 0x000D0001u);

        /* Trigger write watchpoint (if kernel permits perf_event hardware breakpoints, catch STATUS_SINGLE_STEP) */
        struct frame tf;
        t345_dr_step_hits = 0; t345_dr_dr6_seen = 0;
        tf.rec.Handler = (PEXCEPTION_ROUTINE)t345_dr_trap_handler; tf.info = NULL;
        tf.rec.Next = tib->ExceptionList; tib->ExceptionList = &tf.rec;
        t345_dr_watch = 0x12345678u;
        tib->ExceptionList = tf.rec.Next;
        if (t345_dr_step_hits) CHECK(t345_dr_step_hits == 1 && (t345_dr_dr6_seen & 1u));

        /* Clear debug registers */
        dc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        dc.Dr0 = dc.Dr1 = dc.Dr2 = dc.Dr3 = dc.Dr6 = dc.Dr7 = 0;
        CHECK(SetThreadContext(GetCurrentThread(), &dc));
    }

    /* SEH handler modifying legacy FloatSave (ControlWord + ST(0)) without touching ExtendedRegisters */
    {
        WORD orig_cw = 0, got_cw = 0;
        double init_v = 1.5, got_v = 0.0;
        struct frame f;
        NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
        t345_fp_flags_seen = 0; t345_fp_new_cw = 0;
        memcpy(code_mem, av_write, sizeof av_write);
        FlushInstructionCache(GetCurrentProcess(), code_mem, sizeof av_write);
        f.rec.Handler = (PEXCEPTION_ROUTINE)t345_fp_edit_handler; f.info = NULL;
        f.rec.Next = tib->ExceptionList; tib->ExceptionList = &f.rec;
        __asm__ volatile(
            "fnstcw %0\n\t"
            "fldl %3\n\t"
            "call *%4\n\t"
            "fnstcw %1\n\t"
            "fstpl %2\n\t"
            "fldcw %0\n\t"
            : "=m"(orig_cw), "=m"(got_cw), "=m"(got_v)
            : "m"(init_v), "r"(code_mem)
            : "eax", "ecx", "edx", "st", "memory", "cc");
        tib->ExceptionList = f.rec.Next;
        CHECK((t345_fp_flags_seen & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT);
        CHECK((t345_fp_flags_seen & CONTEXT_EXTENDED_REGISTERS) == CONTEXT_EXTENDED_REGISTERS);
        CHECK(got_cw == t345_fp_new_cw && (got_cw & 0x0C00u) == 0x0400u);
        CHECK(got_v == 42.0);
    }

    /* NtContinue with CONTEXT_FLOATING_POINT only (no CONTEXT_EXTENDED_REGISTERS) restores FloatSave
     * without clobbering XMM0! */
    {
        static BYTE fp_stack[4096];
        DWORD xmm_in[4] = { 0x11223344u, 0x55667788u, 0x99AABBCCu, 0xDDEEFF00u };
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_FULL;
        RtlCaptureContext(&ctx);
        __asm__ volatile("fnstcw %0" : "=m"(t345_orig_cw));
        double seven = 7.0;
        __asm__ volatile(
            "fldl %1\n\t"
            "fnsave %0\n\t"
            "fwait\n\t"
            "fldcw %2\n\t"
            : "=m"(ctx.FloatSave)
            : "m"(seven), "m"(t345_orig_cw)
            : "st", "memory");
        WORD want_cw = (WORD)((t345_orig_cw & ~0x0C00u) | 0x0800u);
        ctx.FloatSave.ControlWord = (ctx.FloatSave.ControlWord & 0xFFFF0000u) | want_cw;
        ctx.ContextFlags = CONTEXT_FULL | CONTEXT_FLOATING_POINT;   /* explicitly NO CONTEXT_EXTENDED_REGISTERS */
        ctx.Eip = (DWORD)(ULONG_PTR)t345_fp_land;
        ctx.Esp = (DWORD)(((ULONG_PTR)fp_stack + sizeof fp_stack - 64u) & ~15u);
        t345_got_cw = 0; t345_got_st0 = 0.0; memset(t345_got_xmm0, 0, sizeof t345_got_xmm0);
        memcpy(t345_in_xmm0, xmm_in, sizeof xmm_in);
        __asm__ volatile("" : : : "memory");
        t345_invoke_continue((void *)pNtContinue, &ctx, 4);
        CHECK(t345_got_cw == want_cw && t345_got_st0 == 7.0);
        CHECK(!memcmp(xmm_in, t345_got_xmm0, sizeof xmm_in));
    }

    /* i386 PEB->LoaderLock at offset 0x0A0 points to a valid RTL_CRITICAL_SECTION */
    {
        BYTE *peb = (BYTE *)((void **)NtCurrentTeb())[0x30 / 4];
        CHECK(peb != NULL);
        RTL_CRITICAL_SECTION *ll = peb ? *(RTL_CRITICAL_SECTION **)(peb + 0x0A0) : NULL;
        CHECK(ll != NULL);
        if (ll) {
            CHECK(ll->LockCount == -1 && ll->RecursionCount == 0 && ll->OwningThread == NULL);
            NTSTATUS (WINAPI *pLock)(ULONG, ULONG *, ULONG_PTR *) = (void *)GetProcAddress(nt, "LdrLockLoaderLock");
            NTSTATUS (WINAPI *pUnlock)(ULONG, ULONG_PTR) = (void *)GetProcAddress(nt, "LdrUnlockLoaderLock");
            CHECK(pLock && pUnlock);
            if (pLock && pUnlock) {
                ULONG disp = 0; ULONG_PTR cookie = 0;
                CHECK(pLock(0, &disp, &cookie) == 0 && disp == 1 && cookie != 0);
                CHECK(ll->OwningThread == (HANDLE)(ULONG_PTR)GetCurrentThreadId() && ll->RecursionCount == 1 && ll->LockCount == -2);
                CHECK(pUnlock(0, cookie) == 0);
                CHECK(ll->OwningThread == NULL && ll->RecursionCount == 0 && ll->LockCount == -1);
            }
        }
    }
}

static volatile LONG h6_32_ready, h6_32_stop;
static volatile DWORD h6_32_eflags;

static volatile int t369_uef32_hits;
static volatile ULONG_PTR t369_uef32_expect, t369_uef32_addr;
static LONG WINAPI t369_uef32(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress == t369_uef32_expect) {
        t369_uef32_hits++;
        t369_uef32_addr = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress;
        ep->ContextRecord->Eip += 2;   /* skip 8b 00 (mov eax, [eax]) */
        ep->ContextRecord->Eax = 0x13572468u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI h6_32_spin_thread(LPVOID arg)
{
    (void)arg;
    DWORD efl = 0;
    __asm__ volatile(
        "movl $1, %[ready]\n"
        "1:\n"
        "pause\n"
        "cmpl $0, %[stop]\n"
        "je 1b\n"
        "pushfl\n"
        "popl %[efl]\n"
        : [efl] "=&r"(efl), [ready] "+m"(h6_32_ready)
        : [stop] "m"(h6_32_stop)
        : "cc", "memory"
    );
    h6_32_eflags = efl;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "guardreject")) {
        guard_test = (guard_test_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
        if (guard_test) guard_test(g_raise, (void *)0xE0000006, 0xE0000007);
        return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "diagdbg")) return diag_debug_tests();
    if (argc > 1) { int r = child_diag_mode(argv[1]); if (r >= 0) return r; }
    struct info i;
    code_mem = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(code_mem != NULL);

    bad_lock_semaphore();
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
    diag_tests();
    topic345_tests();

    /* fs:[0] SEH frame catching STATUS_ACCESS_VIOLATION / STATUS_GUARD_PAGE_VIOLATION from ntdll!MD5* */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        void (WINAPI *pInit)(void *) = (void *)GetProcAddress(nt, "MD5Init");
        void (WINAPI *pUpdate)(void *, const unsigned char *, unsigned int) = (void *)GetProcAddress(nt, "MD5Update");
        void (WINAPI *pFinal)(void *) = (void *)GetProcAddress(nt, "MD5Final");
        CHECK(pInit && pUpdate && pFinal);
        unsigned char *pg = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pg != NULL);
        if (pInit && pUpdate && pFinal && pg) {
            struct frame f;
            struct md5_unwind_ctx u;
            NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
            u.i = &i; u.fix_page = NULL;
            f.rec.Handler = (PEXCEPTION_ROUTINE)md5_seh32_handler; f.info = (struct info *)&u;
            f.rec.Next = tib->ExceptionList; tib->ExceptionList = &f.rec;

            /* Unfixable bad/NULL pointers caught via RtlUnwind */
            memset(&i, 0, sizeof i);
            if (!__builtin_setjmp(u.jb)) { pInit((void *)(ULONG_PTR)0x4); CHECK(0); }
            CHECK(i.count == 1 && i.code == STATUS_ACCESS_VIOLATION && i.nparams == 2 && i.p0 == 1 && i.p1 == 0x4);

            memset(&i, 0, sizeof i);
            if (!__builtin_setjmp(u.jb)) { pInit(NULL); CHECK(0); }
            CHECK(i.count == 1 && i.code == STATUS_ACCESS_VIOLATION && i.nparams == 2 && i.p0 == 1 && i.p1 == 0);

            unsigned char sample[4] = { 'a', 'b', 'c', 0 };
            memset(&i, 0, sizeof i);
            if (!__builtin_setjmp(u.jb)) { pUpdate((void *)(ULONG_PTR)0x4, sample, 3); CHECK(0); }
            CHECK(i.count == 1 && i.code == STATUS_ACCESS_VIOLATION && i.nparams == 2 && i.p0 == 0 && i.p1 == 0x4);

            memset(&i, 0, sizeof i);
            if (!__builtin_setjmp(u.jb)) { pFinal(NULL); CHECK(0); }
            CHECK(i.count == 1 && i.code == STATUS_ACCESS_VIOLATION && i.nparams == 2 && i.p0 == 0 && i.p1 == 0);

            /* M1: ExceptionContinueExecution on PAGE_GUARD + PAGE_READONLY fixed via VirtualProtect completes exact MD5("abc") */
            DWORD oldp = 0;
            u.fix_page = pg;
            CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
            memset(&i, 0, sizeof i);
            pInit(pg);
            CHECK(i.count == 1 && i.code == STATUS_GUARD_PAGE_VIOLATION && i.nparams == 2 && i.p0 == 1 && i.p1 == (ULONG_PTR)pg);

            CHECK(VirtualProtect(pg, 4096, PAGE_READONLY, &oldp));
            memset(&i, 0, sizeof i);
            pUpdate(pg, sample, 3);
            CHECK(i.count == 1 && i.code == STATUS_ACCESS_VIOLATION && i.nparams == 2 && i.p0 == 1 && i.p1 == (ULONG_PTR)pg);

            CHECK(VirtualProtect(pg, 4096, PAGE_READONLY, &oldp));
            memset(&i, 0, sizeof i);
            pFinal(pg);
            CHECK(i.count == 1 && i.code == STATUS_ACCESS_VIOLATION && i.nparams == 2 && i.p0 == 1 && i.p1 == (ULONG_PTR)pg);

            static const unsigned char exp_abc[16] = {
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
                0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72
            };
            CHECK(!memcmp(pg + 88, exp_abc, 16));

            tib->ExceptionList = f.rec.Next;
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    /* VEH self-removal & peer-removal + concurrent add/remove stress (audit Critical #5) */
    {
        veh32_churn_stop = 0;
        HANDLE th = CreateThread(NULL, 0, veh32_churn_thread, NULL, 0, NULL);
        for (int iter = 0; iter < 100; iter++) {
            veh32_hitsA = veh32_hitsB = veh32_hitsC = 0;
            veh32_hA = AddVectoredExceptionHandler(1, veh32_cb_A);
            veh32_hB = AddVectoredExceptionHandler(0, veh32_cb_B);
            veh32_hC = AddVectoredExceptionHandler(0, veh32_cb_C);
            CHECK(veh32_hA && veh32_hB && veh32_hC);
            struct info vi = { 0 };
            struct frame vf;
            NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
            vf.rec.Next = tib->ExceptionList;
            vf.rec.Handler = (PEXCEPTION_ROUTINE)handler;
            vf.info = &vi;
            tib->ExceptionList = &vf.rec;
            RaiseException(0xE000BEEF, 0, 0, NULL);
            tib->ExceptionList = vf.rec.Next;
            CHECK(vi.count == 1 && vi.code == 0xE000BEEF);
            CHECK(veh32_hitsA == 1 && veh32_hitsB == 0 && veh32_hitsC == 1);
            if (veh32_hitsA != 1 || veh32_hitsB != 0 || veh32_hitsC != 1) break;
        }
        InterlockedExchange(&veh32_churn_stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    }

    /* Topic 364 H6: i386 tt_context_to_ucontext sanitizes EFlags on SetThreadContext(CONTEXT_CONTROL) */
    {
        h6_32_ready = h6_32_stop = 0;
        h6_32_eflags = 0;
        HANDLE th = CreateThread(NULL, 0, h6_32_spin_thread, NULL, 0, NULL);
        CHECK(th != NULL);
        if (th) {
            while (!h6_32_ready) Sleep(1);
            Sleep(5);
            CHECK(SuspendThread(th) != (DWORD)-1);
            CONTEXT sc;
            memset(&sc, 0, sizeof sc);
            sc.ContextFlags = CONTEXT_CONTROL;
            CHECK(GetThreadContext(th, &sc));
            sc.EFlags |= 0x7000u; /* bogus IOPL=3, NT=1 */
            CHECK(SetThreadContext(th, &sc));
            CHECK(ResumeThread(th) != (DWORD)-1);
            InterlockedExchange(&h6_32_stop, 1);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
            CloseHandle(th);
            CHECK((h6_32_eflags & 0x7000u) == 0 && (h6_32_eflags & 0x202u) == 0x202u);
        }
    }

    /* Topic 369: ntdll!RtlSetUnhandledExceptionFilter (i386 stdcall, not on kernel32) */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        void (WINAPI *pRtlSetUef)(LPTOP_LEVEL_EXCEPTION_FILTER) = (void *)GetProcAddress(nt, "RtlSetUnhandledExceptionFilter");
        CHECK(pRtlSetUef != NULL);
        CHECK(GetProcAddress(k32, "RtlSetUnhandledExceptionFilter") == NULL);
        if (pRtlSetUef) {
            /* xor eax, eax; mov eax, [eax]; ret */
            code_mem[0] = 0x31; code_mem[1] = 0xC0;
            code_mem[2] = 0x8B; code_mem[3] = 0x00;
            code_mem[4] = 0xC3;
            FlushInstructionCache(GetCurrentProcess(), code_mem, 16);
            LPTOP_LEVEL_EXCEPTION_FILTER orig = SetUnhandledExceptionFilter(NULL);
            /* Repeated stdcall invocations confirm 4-byte stack cleanup (ret 4) */
            for (int iter = 0; iter < 8; iter++) pRtlSetUef(t369_uef32);
            t369_uef32_hits = 0; t369_uef32_addr = 0; t369_uef32_expect = (ULONG_PTR)(code_mem + 2);
            DWORD res = ((DWORD (*)(void))code_mem)();
            LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(orig);
            CHECK(t369_uef32_hits == 1 && t369_uef32_addr == (ULONG_PTR)(code_mem + 2));
            CHECK(res == 0x13572468u);
            CHECK(prev == t369_uef32);
        }
    }

    /* Topic 388: i386 RtlWalkFrameChain & RtlGetCallersAddress */
    {
        typedef ULONG (WINAPI *walk_t)(void **, ULONG, ULONG);
        typedef void  (WINAPI *callers_t)(void **, void **);
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        walk_t pWalk = (walk_t)GetProcAddress(nt, "RtlWalkFrameChain");
        callers_t pCallers = (callers_t)GetProcAddress(nt, "RtlGetCallersAddress");
        CHECK(pWalk != NULL && pCallers != NULL);
        if (pWalk && pCallers) {
            void *bt[16] = { 0 }, *wc0[16] = { 0 }, *wc1[16] = { 0 }, *wskip[16] = { 0 };
            USHORT nbt = RtlCaptureStackBackTrace(0, 16, bt, NULL);
            ULONG n0 = pWalk(wc0, 16, 0);
            ULONG n1 = pWalk(wc1, 16, 1);
            CHECK(nbt >= 2 && n0 == nbt && n1 == nbt);
            for (ULONG i = 1; i < n0 && i < nbt; i++) {
                CHECK(wc0[i] == bt[i] && wc1[i] == bt[i]);
            }
            ULONG ns = pWalk(wskip, 16, 1u << 8);
            CHECK(ns + 1 == n0 && (ns == 0 || wskip[0] == bt[1]));
            CHECK(pWalk(NULL, 16, 0) == 0);
            CHECK(pWalk(wc0, 0, 0) == 0);
            CHECK(pWalk(wc0, 1, 1u << 8) == 0);
            CHECK(pWalk((void **)0x1000, 4, 0) == 0);

            void *c1 = (void *)0xdead, *c2 = (void *)0xbeef;
            pCallers(&c1, &c2);
            CHECK(c1 == (nbt > 1 ? bt[1] : NULL));
            CHECK(c2 == (nbt > 2 ? bt[2] : NULL));
            pCallers(NULL, NULL);
            void *o1 = NULL, *o2 = NULL;
            pCallers(&o1, NULL);
            pCallers(NULL, &o2);
            CHECK(o1 == c1 && o2 == c2);
        }
    }

    VirtualFree(code_mem, 0, MEM_RELEASE);
    if (!fails) printf("SEH32 OK\n");
    return fails;
}
