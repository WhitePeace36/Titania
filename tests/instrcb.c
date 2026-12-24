/* ProcessInstrumentationCallback (NtSetInformationProcess class 40; src/instrcb.cpp). Windows 10 sends every return
 * from the kernel to user mode to the process's callback, r10 = where the thread goes on, rax = the system call's
 * status; the callback ends with "jmp r10". Here: after ntdll's system call stubs (r10 = the stub's "ret"), a
 * "syscall" or "int 0x2e" of the program's own (r10 = after it), KiUserExceptionDispatcher (the CONTEXT at rsp, the
 * EXCEPTION_RECORD at rsp + 0x4f0), KiUserApcDispatcher, a new thread's LdrInitializeThunk; never after NtContinue.
 * The TEB's InstrumentationCallback* fields are the callback's own. Bug: class 40 was STATUS_NOT_SUPPORTED (and in
 * Wine's WOW64 a success that never calls it). 32-bit: main in the #else part below. Also:
 * The trap flag: one EXCEPTION_SINGLE_STEP, callback or not. LdrInitializeThunk and KiUserApcDispatcher are on the
 * path without a callback too (inline hooks on them fire). Also: "instrcb.exe bench" (10M NtQueryPerformanceCounter
 * without and with a callback, APC and thread start costs), "instrcb.exe child <pid>". */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKX(v, want) do { ULONG_PTR v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d: %s = %#llx, want %#llx\n", __LINE__, #v, (unsigned long long)v_, (unsigned long long)w_); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *sip_fn)(HANDLE, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *qip_fn)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *yield_fn)(void);
typedef NTSTATUS (WINAPI *close_fn)(HANDLE);
typedef NTSTATUS (WINAPI *qpc_fn)(LARGE_INTEGER *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *cont_fn)(CONTEXT *, BOOLEAN);
typedef void (WINAPI *cap_fn)(CONTEXT *);
typedef void (WINAPI *restore_fn)(CONTEXT *, EXCEPTION_RECORD *);
static sip_fn sip; static qip_fn qip; static yield_fn yield; static close_fn nclose; static qpc_fn nqpc;
static cont_fn ncontinue; static cap_fn capture; static restore_fn restore_ctx;
static HMODULE nt;
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define ST_INVALID_INFO_CLASS ((NTSTATUS)0xC0000003)
#define ST_NOT_SUPPORTED ((NTSTATUS)0xC00000BB)
#define ST_INVALID_HANDLE ((NTSTATUS)0xC0000008)
typedef struct { ULONG version, reserved; void *cb; } ICB;

static void resolve(void)
{
    nt = GetModuleHandleA("ntdll.dll");
    sip = (sip_fn)GetProcAddress(nt, "NtSetInformationProcess");
    qip = (qip_fn)GetProcAddress(nt, "NtQueryInformationProcess");
    yield = (yield_fn)GetProcAddress(nt, "NtYieldExecution");
    nclose = (close_fn)GetProcAddress(nt, "NtClose");
    nqpc = (qpc_fn)GetProcAddress(nt, "NtQueryPerformanceCounter");
    ncontinue = (cont_fn)GetProcAddress(nt, "NtContinue");
    capture = (cap_fn)GetProcAddress(nt, "RtlCaptureContext");
    restore_ctx = (restore_fn)GetProcAddress(nt, "RtlRestoreContext");
}

#ifdef _WIN64
/* the callback: counts and records r10, rax, rcx, rsp (at its entry) and the thread of each call in 256 slots;
 * with the TEB's InstrumentationCallbackDisabled set it only counts in cb_skipped, as callbacks do */
volatile LONG cb_count, cb_skipped;
volatile ULONG_PTR cb_r10[256], cb_rax[256], cb_rcx[256], cb_r11[256], cb_efl[256], cb_rsp[256], cb_tid[256];
volatile LONG cb_raise_count, cb_raise_arm;
volatile ULONG_PTR ldr_raise_target;
volatile ULONG_PTR ctx_entry_slot;   /* [CONTEXT - 8] = [rsp] at LdrInitializeThunk's entry */
void instr_cb(void);
void instr_cb_raise(void);
void instr_cb_ldr_raise(void);
void instr_cb_pass(void);
void instr_cb_ctx(void);
void instr_ctx_probe(void);
__asm__(".text\n.globl instr_cb\ninstr_cb:\n"
        "    pushfq\n"
        "    cmpb $0, %gs:0x2ec\n"
        "    jne 8f\n"
        "    pushq %rax\n"
        "    pushq %rdx\n"
        "    pushq %rcx\n"
        "    movl $1, %edx\n"
        "    lock xaddl %edx, cb_count(%rip)\n"
        "    andl $255, %edx\n"
        "    leaq cb_r10(%rip), %rcx\n"
        "    movq %r10, (%rcx,%rdx,8)\n"
        "    leaq cb_r11(%rip), %rcx\n"
        "    movq %r11, (%rcx,%rdx,8)\n"
        "    movq 24(%rsp), %rax\n"
        "    leaq cb_efl(%rip), %rcx\n"
        "    movq %rax, (%rcx,%rdx,8)\n"
        "    movq 16(%rsp), %rax\n"
        "    leaq cb_rax(%rip), %rcx\n"
        "    movq %rax, (%rcx,%rdx,8)\n"
        "    movq 0(%rsp), %rax\n"
        "    leaq cb_rcx(%rip), %rcx\n"
        "    movq %rax, (%rcx,%rdx,8)\n"
        "    leaq 32(%rsp), %rax\n"
        "    leaq cb_rsp(%rip), %rcx\n"
        "    movq %rax, (%rcx,%rdx,8)\n"
        "    movq %gs:0x48, %rax\n"
        "    leaq cb_tid(%rip), %rcx\n"
        "    movq %rax, (%rcx,%rdx,8)\n"
        "    popq %rcx\n"
        "    popq %rdx\n"
        "    popq %rax\n"
        "    popfq\n"
        "    jmp *%r10\n"
        "8:  lock incl cb_skipped(%rip)\n"
        "    popfq\n"
        "    jmp *%r10\n"
        /* a callback that raises a breakpoint inside itself once armed (InstrumentationCallbackDisabled set around it:
         * the exception's own transition passes through) */
        ".globl instr_cb_raise\ninstr_cb_raise:\n"
        "    cmpb $0, %gs:0x2ec\n"
        "    jne 9f\n"
        "    movb $1, %gs:0x2ec\n"
        "    lock incl cb_raise_count(%rip)\n"
        "    cmpl $0, cb_raise_arm(%rip)\n"
        "    je 1f\n"
        "    movl $0, cb_raise_arm(%rip)\n"
        ".globl instr_cb_int3\ninstr_cb_int3:\n"
        "    int3\n"
        "1:  movb $0, %gs:0x2ec\n"
        "9:  jmp *%r10\n"
        ".globl instr_cb_ldr_raise\ninstr_cb_ldr_raise:\n"
        "    cmpb $0, %gs:0x2ec\n"
        "    jne 9f\n"
        "    cmpq ldr_raise_target(%rip), %r10\n"
        "    jne 9f\n"
        "    movb $1, %gs:0x2ec\n"
        "    cmpl $0, cb_raise_arm(%rip)\n"
        "    je 1f\n"
        "    movl $0, cb_raise_arm(%rip)\n"
        ".globl instr_cb_ldr_int3\ninstr_cb_ldr_int3:\n"
        "    int3\n"
        "1:  movb $0, %gs:0x2ec\n"
        "9:  jmp *%r10\n"
        /* a callback as a packer's: at a new thread's LdrInitializeThunk it calls a compiled function with no
         * realignment of its own (pushes for an entry with rsp = 8 mod 16, Windows' for every transition) */
        ".globl instr_cb_ctx\ninstr_cb_ctx:\n"
        "    cmpb $0, %gs:0x2ec\n"
        "    jne 9f\n"
        "    cmpq ldr_raise_target(%rip), %r10\n"
        "    jne 9f\n"
        "    movb $1, %gs:0x2ec\n"
        "    movq -8(%rcx), %rax\n"
        "    movq %rax, ctx_entry_slot(%rip)\n"
        "    pushq %r10\n"
        "    pushq %rcx\n"
        "    subq $0x28, %rsp\n"
        "    call instr_ctx_probe\n"
        "    addq $0x28, %rsp\n"
        "    popq %rcx\n"
        "    popq %r10\n"
        "    movb $0, %gs:0x2ec\n"
        "9:  jmp *%r10\n"
        ".globl instr_cb_pass\ninstr_cb_pass:\n"
        "    jmp *%r10\n");
extern char instr_cb_int3[], instr_cb_ldr_int3[];

static NTSTATUS set_cb(void *cb) { ICB i = { 0, 0, cb }; return sip(GetCurrentProcess(), 40, &i, sizeof i); }
static void reset(void) { cb_count = 0; cb_skipped = 0; memset((void *)cb_r10, 0xCC, sizeof cb_r10); }
static char *stub_ret(void *stub) { return (char *)stub + 0x14; }   /* the stub's "ret" after its "syscall" */

/* the edge cases of the call itself */
static void test_args(void)
{
    ICB i = { 0, 0, NULL };
    BYTE big[32]; memset(big, 0, sizeof big);
    void *p = NULL;
    CHECK(sip(GetCurrentProcess(), 40, &i, 0) == ST_INFO_LENGTH_MISMATCH);
    CHECK(sip(GetCurrentProcess(), 40, &i, 4) == ST_INFO_LENGTH_MISMATCH);
    /* the pointer or the structure, no other length (Windows 11 26100: q1440.cb40.*, x64) */
    CHECK(sip(GetCurrentProcess(), 40, &i, 12) == ST_INFO_LENGTH_MISMATCH);
    CHECK(sip(GetCurrentProcess(), 40, big, sizeof i + 8) == ST_INFO_LENGTH_MISMATCH);
    CHECK(sip(GetCurrentProcess(), 40, big, sizeof big) == ST_INFO_LENGTH_MISMATCH);
    CHECK(sip(GetCurrentProcess(), 40, NULL, sizeof i) == (NTSTATUS)0xC0000005);
    CHECK(sip(GetCurrentProcess(), 40, NULL, sizeof p) == (NTSTATUS)0xC0000005);
    CHECK(sip(GetCurrentProcess(), 40, NULL, 4) == ST_INFO_LENGTH_MISMATCH);
    CHECK(sip(GetCurrentProcess(), 40, &i, 0xFFFFFFFF) == ST_INFO_LENGTH_MISMATCH);
    CHECK(sip(GetCurrentProcess(), 40, &i, sizeof i) == 0);   /* none set: taking none away succeeds */
    CHECK(sip(GetCurrentProcess(), 40, &p, sizeof p) == 0);
    CHECK(sip((HANDLE)(ULONG_PTR)0x1234, 40, &i, sizeof i) == ST_INVALID_HANDLE);
    ULONG ret = 77; char out[16]; memset(out, 0x5A, sizeof out);
    CHECK(qip(GetCurrentProcess(), 40, out, sizeof out, &ret) == ST_INVALID_INFO_CLASS);   /* set only */
}

static void test_stubs(void)
{
    /* the call that sets it is not called back (it was not set when the call came in), as on Windows */
    reset();
    CHECK(set_cb((void *)instr_cb) == 0);
    CHECK(cb_count == 0);
    /* the next one is: r10 the stub's "ret", rax the status */
    reset();
    char out[16]; ULONG ret;
    NTSTATUS st = qip(GetCurrentProcess(), 40, out, sizeof out, &ret);
    CHECK(st == ST_INVALID_INFO_CLASS);
    CHECK(cb_count == 1);
    CHECKX(cb_r10[0], stub_ret((void *)qip));
    CHECKX(cb_rax[0], (ULONG)ST_INVALID_INFO_CLASS);
    CHECK(cb_rcx[0] != cb_r10[0]);
    CHECKX(cb_tid[0], GetCurrentThreadId());
    CHECK((cb_rsp[0] & 15) == 8);   /* the stub's caller's return address at rsp, as after a call */
    /* setting it again: called on the way out of that call */
    reset();
    CHECK(set_cb((void *)instr_cb) == 0);
    CHECK(cb_count == 1 && cb_r10[0] == (ULONG_PTR)stub_ret((void *)sip) && cb_rax[0] == 0);
    /* every call, the right status; an error status too */
    reset();
    for (int k = 0; k < 100; k++) yield();
    CHECK(cb_count == 100);
    CHECKX(cb_r10[99], stub_ret((void *)yield));
    reset();
    CHECK(nclose((HANDLE)(ULONG_PTR)0x7FF0) == ST_INVALID_HANDLE);
    CHECK(cb_count == 1 && cb_rax[0] == (ULONG)ST_INVALID_HANDLE && cb_r10[0] == (ULONG_PTR)stub_ret((void *)nclose));
    /* the Zw export is the same stub */
    reset();
    yield_fn zw = (yield_fn)GetProcAddress(nt, "ZwYieldExecution");
    CHECK(zw == yield);
    /* a stub with stack arguments (NtQueryInformationProcess: 5) gets them all */
    reset();
    struct { LONG exit; void *peb; ULONG_PTR aff; LONG prio; ULONG_PTR pid, ppid; } pbi;
    ret = 0;
    CHECK(qip(GetCurrentProcess(), 0, &pbi, sizeof pbi, &ret) == 0 && ret == sizeof pbi && pbi.pid == GetCurrentProcessId());
    CHECK(cb_count == 1);
    /* six (NtAllocateVirtualMemory: two on the stack, the type and the protection) */
    typedef NTSTATUS (WINAPI *nalloc_fn)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *nfree_fn)(HANDLE, void **, SIZE_T *, ULONG);
    nalloc_fn nalloc = (nalloc_fn)GetProcAddress(nt, "NtAllocateVirtualMemory");
    nfree_fn nfree = (nfree_fn)GetProcAddress(nt, "NtFreeVirtualMemory");
    void *va = NULL; SIZE_T vs = 0x2000;
    MEMORY_BASIC_INFORMATION mbi = { 0 };
    reset();
    CHECK(nalloc(GetCurrentProcess(), &va, 0, &vs, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY) == 0 && va && vs == 0x2000);
    CHECK(cb_count == 1 && cb_rax[0] == 0);
    CHECK(VirtualQuery(va, &mbi, sizeof mbi) && mbi.Protect == PAGE_READONLY && mbi.State == MEM_COMMIT);
    vs = 0;
    CHECK(nfree(GetCurrentProcess(), &va, &vs, MEM_RELEASE) == 0);
    /* NtQueryPerformanceCounter's two arguments, its result */
    LARGE_INTEGER c = { 0 }, f = { 0 };
    reset();
    CHECK(nqpc(&c, &f) == 0 && c.QuadPart > 0 && f.QuadPart > 0);
    CHECK(cb_count == 1);
    /* a Win32 call is no system call here: no transition (kernel32 calls ntdll's functions inside the runtime) */
    reset();
    SwitchToThread();
    CHECK(cb_count == 0);
    /* InstrumentationCallbackDisabled is the callback's: the call still goes to it, it passes it on */
    BYTE *teb = (BYTE *)NtCurrentTeb();
    reset();
    teb[0x2ec] = 1;
    yield();
    CHECK(cb_count == 0 && cb_skipped == 1);
    CHECK(teb[0x2ec] == 1);   /* left alone */
    teb[0x2ec] = 0;
    /* nor does the runtime write InstrumentationCallbackSp/PreviousPc/PreviousSp */
    CHECK(*(ULONG_PTR *)(teb + 0x2d0) == 0 && *(ULONG_PTR *)(teb + 0x2d8) == 0 && *(ULONG_PTR *)(teb + 0x2e0) == 0);
}

/* "syscall" and "int 0x2e" of the program's own: r10 = the address after the instruction */
static void test_direct(void)
{
    unsigned char *code = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(code != NULL);
    if (!code) return;
    DWORD n_yield = *(DWORD *)((char *)yield + 4);   /* the number from the stub's "mov eax, n" */
    static const unsigned char sc[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    static const unsigned char i2e[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0xCD, 0x2E, 0xC3 };
    memcpy(code, sc, sizeof sc); memcpy(code + 4, &n_yield, 4);
    memcpy(code + 64, i2e, sizeof i2e); memcpy(code + 68, &n_yield, 4);
    DWORD n_close = *(DWORD *)((char *)nclose + 4);
    memcpy(code + 128, sc, sizeof sc); memcpy(code + 132, &n_close, 4);
    FlushInstructionCache(GetCurrentProcess(), code, 0x1000);
    reset();
    NTSTATUS st = ((yield_fn)code)();
    CHECK(cb_count == 1);
    CHECKX(cb_r10[0], code + 10);
    CHECKX(cb_rax[0], (ULONG)st);
    reset();
    st = ((yield_fn)(code + 64))();
    CHECK(cb_count == 1);
    CHECKX(cb_r10[0], code + 74);
    CHECKX(cb_rax[0], (ULONG)st);
    reset();
    CHECK(((close_fn)(code + 128))((HANDLE)(ULONG_PTR)0x7FF0) == ST_INVALID_HANDLE);
    CHECK(cb_count == 1 && cb_rax[0] == (ULONG)ST_INVALID_HANDLE && cb_r10[0] == (ULONG_PTR)(code + 138));
    /* Topic 369: direct syscall with callback installed delivers guest RFLAGS in both R11 and RFLAGS
     * (and RCX = callback, R10 = return RIP), and restores guest RFLAGS after callback's jmp *r10 */
    {
        const ULONG_PTR mask = 0x08D5u; /* CF(0) PF(2) AF(4) ZF(6) SF(7) OF(11) */
        const ULONG_PTR want_f = 0x0845u; /* CF=1 PF=1 ZF=1 OF=1 */
        ULONG_PTR want_rip = 0, got_efl = 0;
        NTSTATUS dst = 0;
        reset();
        __asm__ volatile(
            "pushfq\n\t"
            "popq %%rsi\n\t"
            "movq %%rsi, %%rdi\n\t"
            "andq $~0x08D5, %%rdi\n\t"
            "orq %[wf], %%rdi\n\t"
            "leaq 1f(%%rip), %[wrip]\n\t"
            "movq $0x7FF0, %%r10\n\t"
            "movl %[ssn], %%eax\n\t"
            "pushq %%rdi\n\t"
            "popfq\n\t"
            "syscall\n\t"
            "1:\n\t"
            "pushfq\n\t"
            "popq %[efl]\n\t"
            "movl %%eax, %[st]\n\t"
            "pushq %%rsi\n\t"
            "popfq\n\t"
            : [st] "=&r"(dst), [efl] "=&r"(got_efl), [wrip] "=&r"(want_rip)
            : [ssn] "rm"(n_close), [wf] "rm"(want_f)
            : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "cc", "memory");
        CHECKX((ULONG)dst, (ULONG)ST_INVALID_HANDLE);
        CHECK(cb_count == 1);
        CHECKX(cb_r10[0], want_rip);
        CHECKX(cb_rcx[0], (ULONG_PTR)instr_cb);
        CHECKX(cb_r11[0] & mask, want_f);
        CHECKX(cb_efl[0] & mask, want_f);
        CHECKX(got_efl & mask, want_f);
    }
    /* a jump to the "syscall" inside ntdll's stub (an indirect system call) comes back to the stub's "ret" */
    VirtualFree(code, 0, MEM_RELEASE);
}

/* Topic 369: when tt_instr_callback is cleared mid-syscall inside tt_instr_nt_entry (jz 6f),
 * the fallback return preserves sysretq registers: RCX = stub + 0x14 (post-syscall ret) and R11 = RFLAGS. */
static void test_instr_clear_sysret(void)
{
    CHECK(set_cb((void *)instr_cb) == 0);
    reset();
    ICB clr = { 0, 0, NULL };
    HANDLE proc = GetCurrentProcess();
    ULONG_PTR got_rcx = 0, got_r11 = 0, got_efl = 0;
    NTSTATUS st = 1;
    register HANDLE r_h __asm__("rcx") = proc;
    register ULONG_PTR r_cls __asm__("rdx") = 40;
    register void *r_buf __asm__("r8") = &clr;
    register ULONG_PTR r_len __asm__("r9") = sizeof clr;
    register void *r_fn __asm__("rax") = (void *)sip;
    register ULONG_PTR r_r11 __asm__("r11");
    __asm__ volatile(
        "subq $0x20, %%rsp\n\t"
        "call *%%rax\n\t"
        "pushfq\n\t"
        "popq %[efl]\n\t"
        "addq $0x20, %%rsp\n\t"
        : "+r"(r_fn), "+r"(r_h), "=&r"(r_r11), [efl] "=&r"(got_efl), "+r"(r_cls), "+r"(r_buf), "+r"(r_len)
        :
        : "r10", "cc", "memory");
    st = (NTSTATUS)(ULONG_PTR)r_fn;
    got_rcx = (ULONG_PTR)r_h;
    got_r11 = r_r11;
    CHECKX(st, 0);
    CHECK(cb_count == 0);
    CHECKX(got_rcx, stub_ret((void *)sip));
    CHECKX(got_r11 & 0x202u, 0x202u);
    CHECKX(got_r11, got_efl);
}

/* KiUserExceptionDispatcher: once per exception, Windows' stack layout */
static volatile LONG veh_hits, veh_layout_ok, veh_ctx_same, veh_ctx_ex_ok;
static LONG CALLBACK bp_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    veh_hits++;
    if (cb_count >= 1) {
        CONTEXT *c = (CONTEXT *)cb_rsp[0];
        EXCEPTION_RECORD *r = (EXCEPTION_RECORD *)((char *)c + 0x4f0);
        veh_layout_ok = ((ULONG_PTR)c & 15) == 0 && c->Rip == ep->ContextRecord->Rip && r->ExceptionCode == EXCEPTION_BREAKPOINT
                        && r->ExceptionAddress == ep->ExceptionRecord->ExceptionAddress;
        veh_ctx_same = c == ep->ContextRecord && r == ep->ExceptionRecord;
        /* the CONTEXT_EX after it, as Windows' kernel fills it: All, Legacy, XState (offset, length). Without XSTATE
         * (no AVX) an empty XState; with it (CONTEXT_XSTATE, Wine's test_extended_context_handler) the 64-aligned
         * XSTATE behind the EXCEPTION_RECORD, with room for the AVX area */
        const LONG *x = (const LONG *)(c + 1);
        if ((c->ContextFlags & 0x100040) == 0x100040)
            veh_ctx_ex_ok = x[0] == -0x4d0 && x[1] == 0x4d0 + x[4] + x[5] && x[2] == -0x4d0 && x[3] == 0x4d0 &&
                            x[4] >= 0x20 + 0x98 && !(((ULONG_PTR)(c + 1) + x[4]) & 63) && x[5] >= 64 + 256;
        else
            veh_ctx_ex_ok = x[0] == -0x4d0 && x[1] == 0x4d0 + 24 && x[2] == -0x4d0 && x[3] == 0x4d0 && x[4] == 0 && x[5] == 25;
    }
    ep->ContextRecord->Rip++;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_exception(void)
{
    void *kued = (void *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    CHECK(kued != NULL);
    void *h = AddVectoredExceptionHandler(1, bp_veh);
    reset(); veh_hits = 0; veh_layout_ok = 0;
    __debugbreak();
    CHECK(veh_hits == 1);
    CHECK(cb_count == 1);   /* the dispatch only: going on after the handler is NtContinue's way */
    CHECKX(cb_r10[0], kued);
    CHECK(veh_layout_ok);
    CHECK(veh_ctx_same);
    CHECK(veh_ctx_ex_ok);
    RemoveVectoredExceptionHandler(h);
}

/* the trap flag: one EXCEPTION_SINGLE_STEP after the instruction that follows the popfq, TF off in the CONTEXT and
 * off in the dispatcher and the callback (bug: with a callback the thread stepped through the callback, each step
 * another exception through it, until the stack was gone); without a callback the same */
static volatile LONG ss_hits, ss_tf; static void *volatile ss_addr;
void tf_step(void);
extern char tf_after[];
__asm__(".text\n.globl tf_step\ntf_step:\n"
        "    pushfq\n"
        "    orq $0x100, (%rsp)\n"
        "    popfq\n"
        "    nop\n"
        ".globl tf_after\ntf_after:\n"
        "    nop\n"
        "    nop\n"
        "    ret\n");
static LONG CALLBACK ss_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    if (++ss_hits > 8) ep->ContextRecord->Rip = (ULONG_PTR)tf_after + 2;   /* (stepping on: end it) */
    ss_addr = ep->ExceptionRecord->ExceptionAddress;
    ss_tf |= ep->ContextRecord->EFlags & 0x100;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_trap_flag(int with_cb)
{
    void *kued = (void *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    void *h = AddVectoredExceptionHandler(1, ss_veh);
    CHECK(set_cb(with_cb ? (void *)instr_cb : NULL) == 0);
    reset(); ss_hits = 0; ss_tf = 0; ss_addr = NULL;
    tf_step();
    LONG n = cb_count;
    CHECK(set_cb(NULL) == 0);
    CHECK(ss_hits == 1);
    CHECKX(ss_addr, tf_after);
    CHECK(ss_tf == 0);
    if (with_cb) CHECK(n >= 1 && cb_r10[0] == (ULONG_PTR)kued);
    else CHECK(n == 0);
    RemoveVectoredExceptionHandler(h);
}

/* NtContinue: never called back */
static void test_continue(void)
{
    static CONTEXT ctx;
    static volatile LONG pass;
    pass = 0;
    capture(&ctx);
    if (InterlockedIncrement(&pass) == 1) {
        reset();
        ncontinue(&ctx, FALSE);
        CHECK(0);   /* not reached */
    }
    CHECK(pass == 2);
    CHECK(cb_count == 0);
}

/* NtSetContextThread on the calling thread is a system call that returns, with the new context: the callback is
 * called with r10 = the new Rip and rax = STATUS_SUCCESS (bug: not called, as after NtContinue) */
static void test_self_set(void)
{
    static CONTEXT ctx;
    static volatile LONG pass;
    NTSTATUS (WINAPI *setctx)(HANDLE, CONTEXT *) = (void *)GetProcAddress(nt, "NtSetContextThread");
    pass = 0;
    capture(&ctx);
    if (InterlockedIncrement(&pass) == 1) {
        ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        reset();
        setctx(GetCurrentThread(), &ctx);
        CHECK(0);   /* not reached */
    }
    CHECK(pass == 2);
    CHECK(cb_count == 1);
    CHECKX(cb_r10[0], ctx.Rip);
    CHECKX(cb_rax[0], 0);
}

/* user APCs: KiUserApcDispatcher with its arguments; a system call inside the APC is called back as well */
static volatile ULONG_PTR apc_arg; static volatile LONG apc_calls;
static void WINAPI apc_fn(ULONG_PTR a) { apc_arg = a; apc_calls++; yield(); }
static void test_apc(void)
{
    void *kuad = (void *)GetProcAddress(nt, "KiUserApcDispatcher");
    CHECK(kuad != NULL);
    apc_calls = 0;
    CHECK(QueueUserAPC(apc_fn, GetCurrentThread(), 0x1234));
    reset();
    CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION);
    CHECK(apc_calls == 1 && apc_arg == 0x1234);
    CHECK(cb_count == 2);
    CHECKX(cb_r10[0], kuad);
    CHECK((cb_rsp[0] & 15) == 0);   /* the CONTEXT at rsp */
    CHECKX(cb_r10[1], stub_ret((void *)yield));
    /* two queued: two transitions (and the yields inside) */
    apc_calls = 0;
    CHECK(QueueUserAPC(apc_fn, GetCurrentThread(), 1) && QueueUserAPC(apc_fn, GetCurrentThread(), 2));
    reset();
    CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION);
    CHECK(apc_calls == 2 && apc_arg == 2);
    CHECK(cb_count == 4 && cb_r10[0] == (ULONG_PTR)kuad && cb_r10[2] == (ULONG_PTR)kuad);
}

/* a thread created afterwards: LdrInitializeThunk before its start routine, then its own system calls */
static volatile LONG thr_found_ldr, thr_found_yield;
static DWORD WINAPI thread_fn(void *p)
{
    void *ldr = (void *)GetProcAddress(nt, "LdrInitializeThunk");
    ULONG_PTR me = GetCurrentThreadId();
    LONG n = cb_count < 256 ? cb_count : 256;
    for (LONG i = 0; i < n; i++) if (cb_tid[i] == me && cb_r10[i] == (ULONG_PTR)ldr) thr_found_ldr = 1;
    LONG before = cb_count;
    yield();
    for (LONG i = before; i < cb_count && i < 256; i++) if (cb_tid[i] == me && cb_r10[i] == (ULONG_PTR)stub_ret((void *)yield)) thr_found_yield = 1;
    return (DWORD)(ULONG_PTR)p;
}
static void test_thread(void)
{
    CHECK(GetProcAddress(nt, "LdrInitializeThunk") != NULL);
    reset();
    HANDLE t = CreateThread(NULL, 0, thread_fn, (void *)7, 0, NULL);
    DWORD code = 0;
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 7);
    CloseHandle(t);
    CHECK(thr_found_ldr);
    CHECK(thr_found_yield);
}

/* hooks on ntdll!LdrInitializeThunk and KiUserApcDispatcher fire without a callback too (anti-cheat hooks them to see
 * new threads and APC injection), and on NtContinue for the APC's continue (Windows' dispatcher calls ZwContinue): a
 * one-shot inline hook (mov rax, imm64; jmp rax) that records the CONTEXT (LdrInitializeThunk's and NtContinue's rcx,
 * KiUserApcDispatcher's rsp), puts the bytes back and jumps to the export. LdrInitializeThunk's hook can change the
 * CONTEXT's Rcx, Rdx and Rip (hook_edit, 0: kept): the thread starts as changed, as on Windows. */
static unsigned char hook_saved[3][12]; void *hook_target[3]; static volatile LONG hook_hits[3];
static CONTEXT hook_ctx[3]; static ULONG_PTR hook_rsp[3]; static ULONG_PTR hook_edit[3];
void hook_ldr(void); void hook_apc(void); void hook_cont(void);
void hook_c(int which, CONTEXT *c)
{
    DWORD old;
    hook_hits[which]++;
    hook_ctx[which] = *c;
    hook_rsp[which] = (ULONG_PTR)c;
    if (which == 0 || which == 2) {
        if (hook_edit[0]) c->Rcx = hook_edit[0];
        if (hook_edit[1]) c->Rdx = hook_edit[1];
        if (hook_edit[2]) c->Rip = hook_edit[2];
    }
    VirtualProtect(hook_target[which], 12, PAGE_EXECUTE_READWRITE, &old);
    memcpy(hook_target[which], hook_saved[which], 12);
    VirtualProtect(hook_target[which], 12, old, &old);
    FlushInstructionCache(GetCurrentProcess(), hook_target[which], 12);
}
__asm__(".text\n.globl hook_ldr\nhook_ldr:\n"
        "    pushq %rcx\n    movq %rcx, %rdx\n    xorl %ecx, %ecx\n    subq $0x20, %rsp\n    call hook_c\n    addq $0x20, %rsp\n"
        "    popq %rcx\n    jmp *hook_target(%rip)\n"   /* (entered with rsp = 8 mod 16, as a called function) */
        ".globl hook_cont\nhook_cont:\n"
        "    pushq %rcx\n    pushq %rdx\n    movq %rcx, %rdx\n    movl $2, %ecx\n    subq $0x28, %rsp\n    call hook_c\n"
        "    addq $0x28, %rsp\n    popq %rdx\n    popq %rcx\n    jmp *hook_target+16(%rip)\n"
        ".globl hook_apc\nhook_apc:\n"
        "    movq %rsp, %rdx\n    movl $1, %ecx\n    subq $0x20, %rsp\n    call hook_c\n    addq $0x20, %rsp\n"
        "    jmp *hook_target+8(%rip)\n");
static int hook_set(int which, const char *name, void (*fn)(void))
{
    unsigned char *t = (unsigned char *)GetProcAddress(nt, name);
    DWORD old;
    if (!t || !VirtualProtect(t, 12, PAGE_EXECUTE_READWRITE, &old)) return 0;
    hook_target[which] = t; hook_hits[which] = 0;
    memcpy(hook_saved[which], t, 12);
    t[0] = 0x48; t[1] = 0xB8; memcpy(t + 2, &fn, 8); t[10] = 0xFF; t[11] = 0xE0;
    VirtualProtect(t, 12, old, &old);
    FlushInstructionCache(GetCurrentProcess(), t, 12);
    return 1;
}
static DWORD WINAPI start_a(void *p) { return (DWORD)(ULONG_PTR)p; }
static DWORD WINAPI start_b(void *p) { return (DWORD)(ULONG_PTR)p + 100; }
static DWORD WINAPI start_c(void *p) { return (DWORD)(ULONG_PTR)p + 200; }   /* entered through a changed Rip */
static DWORD hook_run(DWORD (WINAPI *fn)(void *), ULONG_PTR arg)
{
    DWORD code = 0;
    HANDLE t = CreateThread(NULL, 0, fn, (void *)arg, 0, NULL);
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code));
    if (t) CloseHandle(t);
    return code;
}
static void test_hooks(void)
{
    CHECK(set_cb(NULL) == 0);
    void *uts = (void *)GetProcAddress(nt, "RtlUserThreadStart");
    /* a plain thread: the CONTEXT has the start routine and argument, Rip RtlUserThreadStart */
    CHECK(hook_set(0, "LdrInitializeThunk", hook_ldr));
    HANDLE t = CreateThread(NULL, 0, start_a, (void *)5, 0, NULL);
    DWORD code = 0;
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 5);
    CloseHandle(t);
    CHECK(hook_hits[0] == 1);
    CHECKX(hook_ctx[0].Rcx, start_a);
    CHECKX(hook_ctx[0].Rdx, 5);
    CHECK((hook_rsp[0] & 15) == 0);
    if (uts) CHECKX(hook_ctx[0].Rip, uts);
    /* created suspended and given another start routine and argument: the CONTEXT has those, and the thunk runs
     * below the stack pointer the program's context has (what the program put above it stays) */
    CHECK(hook_set(0, "LdrInitializeThunk", hook_ldr));
    t = CreateThread(NULL, 0, start_a, (void *)6, CREATE_SUSPENDED, NULL);
    CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
    CHECK(t && GetThreadContext(t, &c));
    DWORD64 init_rip = c.Rip;
    c.Rcx = (DWORD64)(ULONG_PTR)start_b; c.Rdx = 7;
    CHECK(SetThreadContext(t, &c));
    CHECK(ResumeThread(t) == 1);
    code = 0;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 107);
    CloseHandle(t);
    CHECK(hook_hits[0] == 1);
    CHECKX(hook_ctx[0].Rcx, start_b);
    CHECKX(hook_ctx[0].Rdx, 7);
    CHECKX(hook_ctx[0].Rip, init_rip);
    CHECKX(hook_ctx[0].Rsp, c.Rsp);
    CHECK(hook_rsp[0] < c.Rsp);
    /* given another Rip (the way to inject code into a suspended thread): the CONTEXT shows it, the thread goes there */
    CHECK(hook_set(0, "LdrInitializeThunk", hook_ldr));
    t = CreateThread(NULL, 0, start_a, (void *)6, CREATE_SUSPENDED, NULL);
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
    CHECK(t && GetThreadContext(t, &c));
    c.Rip = (DWORD64)(ULONG_PTR)start_c; c.Rcx = 8;
    CHECK(SetThreadContext(t, &c));
    CHECK(ResumeThread(t) == 1);
    code = 0;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 208);
    CloseHandle(t);
    CHECK(hook_hits[0] == 1);
    CHECKX(hook_ctx[0].Rip, start_c);
    CHECKX(hook_ctx[0].Rsp, c.Rsp);
    CHECKX(hook_ctx[0].Rcx, 8);
    /* the hook changes the CONTEXT before it calls the original: the start routine and argument, then the Rip */
    CHECK(hook_set(0, "LdrInitializeThunk", hook_ldr));
    hook_edit[0] = (ULONG_PTR)start_b; hook_edit[1] = 9;
    CHECKX(hook_run(start_a, 5), 109);
    CHECK(hook_hits[0] == 1);
    CHECK(hook_set(0, "LdrInitializeThunk", hook_ldr));
    hook_edit[0] = 10; hook_edit[1] = 0; hook_edit[2] = (ULONG_PTR)start_c;
    CHECKX(hook_run(start_a, 5), 210);
    CHECK(hook_hits[0] == 1);
    memset(hook_edit, 0, sizeof hook_edit);
    CHECKX(hook_run(start_a, 5), 5);   /* (no hook left) */
    /* 256b L2: an NtContinue hook on thread start sees Rip == RtlUserThreadStart and the thread's real initial
     * Rsp (not an internal runtime resume address or the CONTEXT pointer), and its CONTEXT edits redirect start */
    CHECK(hook_set(2, "NtContinue", hook_cont));
    CHECKX(hook_run(start_a, 11), 11);
    CHECK(hook_hits[2] == 1);
    CHECKX(hook_ctx[2].Rcx, start_a);
    CHECKX(hook_ctx[2].Rdx, 11);
    if (uts) CHECKX(hook_ctx[2].Rip, uts);
    CHECK(hook_ctx[2].Rsp != hook_rsp[2]);
    /* suspended thread: NtContinue hook sees the exact GetThreadContext Rip and Rsp */
    CHECK(hook_set(2, "NtContinue", hook_cont));
    t = CreateThread(NULL, 0, start_a, (void *)14, CREATE_SUSPENDED, NULL);
    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FULL;
    CHECK(t && GetThreadContext(t, &c));
    CHECK(ResumeThread(t) == 1);
    code = 0;
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 14);
    CloseHandle(t);
    CHECK(hook_hits[2] == 1);
    CHECKX(hook_ctx[2].Rip, c.Rip);
    CHECKX(hook_ctx[2].Rsp, c.Rsp);
    CHECK(hook_set(2, "NtContinue", hook_cont));
    hook_edit[0] = (ULONG_PTR)start_b; hook_edit[1] = 12;
    CHECKX(hook_run(start_a, 5), 112);
    CHECK(hook_hits[2] == 1);
    CHECK(hook_set(2, "NtContinue", hook_cont));
    hook_edit[0] = 13; hook_edit[1] = 0; hook_edit[2] = (ULONG_PTR)start_c;
    CHECKX(hook_run(start_a, 5), 213);
    CHECK(hook_hits[2] == 1);
    memset(hook_edit, 0, sizeof hook_edit);
    /* a user APC: P1Home the argument, P4Home the routine */
    CHECK(hook_set(1, "KiUserApcDispatcher", hook_apc));
    CHECK(hook_set(2, "NtContinue", hook_cont));
    apc_calls = 0;
    CHECK(QueueUserAPC(apc_fn, GetCurrentThread(), 0x77));
    CHECK(SleepEx(0, TRUE) == WAIT_IO_COMPLETION);
    CHECK(apc_calls == 1 && apc_arg == 0x77);
    CHECK(hook_hits[1] == 1);
    CHECKX(hook_ctx[1].P1Home, 0x77);
    CHECKX(hook_ctx[1].P4Home, apc_fn);
    CHECK((hook_rsp[1] & 15) == 0);
    /* the dispatcher's continue goes through ntdll!NtContinue: its hook sees that CONTEXT */
    CHECK(hook_hits[2] == 1);
    CHECKX(hook_rsp[2], hook_rsp[1]);
    CHECKX(hook_ctx[2].P4Home, apc_fn);
}

/* Review 311 regression tests (H1, M1, M2, L1):
 * - TLS callback + implicit PE TLS verify thread_attach_calls (TLS / DLL_THREAD_ATTACH) actually ran;
 * - H1: LdrInitializeThunk and NtContinue hooks forwarding a STACK COPY or HEAP COPY of CONTEXT (with edited
 *   Rcx/Rdx/Rip/Rsp) still complete thread initialization and exit cleanly without killing the process;
 * - M1: NtContinue hook clobbering Rbp, callee-saved regs (Rbx/Rsi/Rdi/R12-R15), and EFlags.TF never crashes
 *   or corrupts the host frame (tt_instr_kiuser_resume);
 * - M2: LdrInitializeThunk hook bypassing NtContinue via RtlRestoreContext clears thread-init state so a later
 *   normal NtContinue on the same thread succeeds cleanly (and ExitThread still exits only that thread);
 * - Nested user APC inside an LdrInitializeThunk hook is not mistaken for the thread-start NtContinue. */
static volatile LONG tls_attach_count;
static __thread DWORD tls_magic = 0x13579BDFu;
static void NTAPI instr_tls_cb(void *module, DWORD reason, void *reserved)
{
    (void)module; (void)reserved;
    if (reason == DLL_THREAD_ATTACH) InterlockedIncrement(&tls_attach_count);
}
static PIMAGE_TLS_CALLBACK instr_tls_entry __attribute__((section(".CRT$XLB"), used)) = (PIMAGE_TLS_CALLBACK)instr_tls_cb;

static void hook_unhook(int which)
{
    DWORD old;
    VirtualProtect(hook_target[which], 12, PAGE_EXECUTE_READWRITE, &old);
    memcpy(hook_target[which], hook_saved[which], 12);
    VirtualProtect(hook_target[which], 12, old, &old);
    FlushInstructionCache(GetCurrentProcess(), hook_target[which], 12);
}

static volatile LONG tls_magic_ok;
static DWORD WINAPI start_tls(void *p)
{
    if (tls_magic == 0x13579BDFu) InterlockedIncrement(&tls_magic_ok);
    return (DWORD)(ULONG_PTR)p + 300;
}

static unsigned char *custom_stack_lo, *custom_stack_hi;
static volatile LONG custom_sp_ok;
static DWORD WINAPI start_custom_sp(void *p)
{
    volatile unsigned char marker = 0;
    if (tls_magic == 0x13579BDFu) InterlockedIncrement(&tls_magic_ok);
    if (&marker >= custom_stack_lo && &marker < custom_stack_hi) InterlockedIncrement(&custom_sp_ok);
    return (DWORD)(ULONG_PTR)p + 400;
}

/* H1 + M1 configurable NtContinue hook: supports stack copy, heap copy, Rsp edit, and M1 host-frame clobbering */
static int cont_copy_mode;   /* 0 = in-place, 1 = stack copy, 2 = heap copy */
static int cont_clobber_m1;  /* 1 = zero Rbp + clobber callee-saved + set TF; 2 = unmapped Rbp + clobber + TF */
static ULONG_PTR cont_edit_rsp;
static CONTEXT *cont_heap_buf;
static NTSTATUS WINAPI hook_cont_robust(CONTEXT *ctx, BOOLEAN alert)
{
    hook_hits[2]++;
    hook_ctx[2] = *ctx;
    hook_rsp[2] = (ULONG_PTR)ctx;
    hook_unhook(2);
    CONTEXT stack_copy;
    CONTEXT *target = ctx;
    if (cont_copy_mode == 1) {
        stack_copy = *ctx;
        target = &stack_copy;
    } else if (cont_copy_mode == 2) {
        cont_heap_buf = (CONTEXT *)HeapAlloc(GetProcessHeap(), 0, sizeof(CONTEXT));
        *cont_heap_buf = *ctx;
        target = cont_heap_buf;
    }
    if (hook_edit[0]) target->Rcx = hook_edit[0];
    if (hook_edit[1]) target->Rdx = hook_edit[1];
    if (hook_edit[2]) target->Rip = hook_edit[2];
    if (cont_edit_rsp) target->Rsp = cont_edit_rsp;
    if (cont_clobber_m1) {
        target->Rbp = cont_clobber_m1 == 2 ? 0x1000 : 0;
        target->Rbx = 0xDEAD0001u;
        target->Rsi = 0xDEAD0002u;
        target->Rdi = 0xDEAD0003u;
        target->R12 = 0xDEAD0004u;
        target->R13 = 0xDEAD0005u;
        target->R14 = 0xDEAD0006u;
        target->R15 = 0xDEAD0007u;
        target->EFlags |= 0x100u;   /* TF: must NOT trap inside host tt_instr_kiuser_resume */
    }
    return ((cont_fn)hook_target[2])(target, alert);
}

/* LdrInitializeThunk C hooks are jumped to directly: Windows enters the export with rsp = 8 mod 16 (rcx - 8), a
 * function's entry (bug: rsp = rcx, 0 mod 16, so a compiled hook's or callback's locals were misaligned) */
/* H1 + L1: LdrInitializeThunk hook forwarding a stack copy via C call (enters tt_LdrInitializeThunk with rsp = 8 mod 16) */
static void WINAPI hook_ldr_stack_copy(CONTEXT *ctx)
{
    hook_hits[0]++;
    hook_ctx[0] = *ctx;
    hook_unhook(0);
    CONTEXT copy = *ctx;
    copy.Rcx = (DWORD64)(ULONG_PTR)start_tls;
    copy.Rdx = 21;
    copy.Rbp = 0x2000;
    copy.EFlags |= 0x100u;
    ((void (WINAPI *)(CONTEXT *))hook_target[0])(&copy);
}

/* M2: LdrInitializeThunk hook bypassing NtContinue via RtlRestoreContext */
static volatile LONG bypass_hits;
static void WINAPI hook_ldr_bypass_rtlrestore(CONTEXT *ctx)
{
    InterlockedIncrement(&bypass_hits);
    hook_unhook(0);
    restore_ctx(ctx, NULL);
}
static volatile LONG bypass_ntcont_resumed;
static DWORD WINAPI start_after_bypass(void *p)
{
    volatile int pass = 0;
    CONTEXT lc;
    capture(&lc);
    if (++pass == 1) {
        ncontinue(&lc, FALSE);
        return 0xEE;
    }
    if (pass == 2) InterlockedIncrement(&bypass_ntcont_resumed);
    return (DWORD)(ULONG_PTR)p + 0x50;
}

/* Nested APC inside LdrInitializeThunk hook (verifies nested NtContinue is not misclassified,
 * both via SleepEx and via direct ntdll!NtTestAlert on SYSSTACK under native SUD stubs) */
static volatile LONG nested_apc_hits;
static volatile int nested_apc_use_nttestalert;
static void WINAPI nested_apc_fn(ULONG_PTR a) { if (a == 0x5A) InterlockedIncrement(&nested_apc_hits); }
static void WINAPI hook_ldr_nested_apc(CONTEXT *ctx)
{
    hook_hits[0]++;
    hook_unhook(0);
    QueueUserAPC(nested_apc_fn, GetCurrentThread(), 0x5A);
    if (nested_apc_use_nttestalert) {
        typedef LONG (WINAPI *ta_fn)(void);
        ta_fn pTa = (ta_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtTestAlert");
        if (pTa) pTa();
    } else {
        SleepEx(0, TRUE);
    }
    CONTEXT copy = *ctx;
    copy.Rcx = (DWORD64)(ULONG_PTR)start_tls;
    copy.Rdx = 44;
    ((void (WINAPI *)(CONTEXT *))hook_target[0])(&copy);
}

static volatile LONG unexpected_ss_hits;
static LONG CALLBACK m1_ss_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&unexpected_ss_hits);
    ep->ContextRecord->EFlags &= ~0x100u;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static volatile LONG ldr_raise_hits, ldr_raise_sp_ok;
static int ldr_raise_use_ntcont;
static LONG CALLBACK ldr_frame_sp_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT || ep->ExceptionRecord->ExceptionAddress != instr_cb_ldr_int3)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&ldr_raise_hits);
    if (ep->ContextRecord->Rsp + 8 == ep->ContextRecord->Rcx) InterlockedIncrement(&ldr_raise_sp_ok);
    ep->ContextRecord->Rip++;
    if (ldr_raise_use_ntcont) ncontinue(ep->ContextRecord, FALSE);
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void test_hooks_robustness(void)
{
    CHECK(set_cb(NULL) == 0);
    CHECK(restore_ctx != NULL);
    LONG attach_before;

    /* H1a: NtContinue hook forwarding a STACK COPY of CONTEXT */
    attach_before = tls_attach_count;
    tls_magic_ok = 0;
    cont_copy_mode = 1; cont_clobber_m1 = 0; cont_edit_rsp = 0;
    hook_edit[0] = (ULONG_PTR)start_tls; hook_edit[1] = 17; hook_edit[2] = 0;
    CHECK(hook_set(2, "NtContinue", (void (*)(void))hook_cont_robust));
    CHECKX(hook_run(start_a, 5), 317);
    CHECK(hook_hits[2] == 1);
    CHECK(tls_attach_count == attach_before + 1);
    CHECK(tls_magic_ok == 1);
    CHECKX(hook_ctx[2].Rbp, 0);   /* clean initial guest CONTEXT */

    /* H1b: NtContinue hook forwarding a STACK COPY with edited Rip (start_c) */
    attach_before = tls_attach_count;
    cont_copy_mode = 1; cont_clobber_m1 = 0; cont_edit_rsp = 0;
    hook_edit[0] = 18; hook_edit[1] = 0; hook_edit[2] = (ULONG_PTR)start_c;
    CHECK(hook_set(2, "NtContinue", (void (*)(void))hook_cont_robust));
    CHECKX(hook_run(start_a, 5), 218);
    CHECK(hook_hits[2] == 1);
    CHECK(tls_attach_count == attach_before + 1);

    /* H1c: NtContinue hook forwarding a STACK COPY with edited Rsp (custom stack) */
    custom_stack_lo = (unsigned char *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(custom_stack_lo != NULL);
    if (custom_stack_lo) {
        custom_stack_hi = custom_stack_lo + 65536;
        attach_before = tls_attach_count;
        tls_magic_ok = 0; custom_sp_ok = 0;
        cont_copy_mode = 1; cont_clobber_m1 = 0;
        cont_edit_rsp = (ULONG_PTR)(custom_stack_hi - 0x108);   /* 8 mod 16: Win64 function entry */
        hook_edit[0] = (ULONG_PTR)start_custom_sp; hook_edit[1] = 19; hook_edit[2] = 0;
        CHECK(hook_set(2, "NtContinue", (void (*)(void))hook_cont_robust));
        CHECKX(hook_run(start_a, 5), 419);
        CHECK(hook_hits[2] == 1);
        CHECK(tls_attach_count == attach_before + 1);
        CHECK(tls_magic_ok == 1);
        CHECK(custom_sp_ok == 1);
        VirtualFree(custom_stack_lo, 0, MEM_RELEASE);
    }

    /* H1d: NtContinue hook forwarding a HEAP COPY of CONTEXT */
    attach_before = tls_attach_count;
    tls_magic_ok = 0;
    cont_copy_mode = 2; cont_clobber_m1 = 0; cont_edit_rsp = 0; cont_heap_buf = NULL;
    hook_edit[0] = (ULONG_PTR)start_tls; hook_edit[1] = 22; hook_edit[2] = 0;
    CHECK(hook_set(2, "NtContinue", (void (*)(void))hook_cont_robust));
    CHECKX(hook_run(start_a, 5), 322);
    CHECK(hook_hits[2] == 1);
    CHECK(tls_attach_count == attach_before + 1);
    CHECK(tls_magic_ok == 1);
    if (cont_heap_buf) { HeapFree(GetProcessHeap(), 0, cont_heap_buf); cont_heap_buf = NULL; }

    /* H1e + L1: LdrInitializeThunk hook forwarding a STACK COPY via C call (rsp = 8 mod 16) */
    attach_before = tls_attach_count;
    tls_magic_ok = 0;
    CHECK(hook_set(0, "LdrInitializeThunk", (void (*)(void))hook_ldr_stack_copy));
    CHECKX(hook_run(start_a, 5), 321);
    CHECK(hook_hits[0] == 1);
    CHECK(tls_attach_count == attach_before + 1);
    CHECK(tls_magic_ok == 1);

    /* M1: NtContinue hook clobbering Rbp (0 and unmapped 0x1000), Rbx/Rsi/Rdi/R12-R15, and EFlags.TF */
    void *vh = AddVectoredExceptionHandler(1, m1_ss_veh);
    unexpected_ss_hits = 0;
    for (int mode = 0; mode <= 1; mode++) {   /* 0 = in-place, 1 = stack copy */
        attach_before = tls_attach_count;
        tls_magic_ok = 0;
        cont_copy_mode = mode;
        cont_clobber_m1 = mode + 1;   /* 1: Rbp = 0; 2: Rbp = 0x1000 */
        cont_edit_rsp = 0;
        hook_edit[0] = (ULONG_PTR)start_tls; hook_edit[1] = (ULONG_PTR)(33 + mode); hook_edit[2] = 0;
        CHECK(hook_set(2, "NtContinue", (void (*)(void))hook_cont_robust));
        CHECKX(hook_run(start_a, 5), 333 + mode);
        CHECK(hook_hits[2] == 1);
        CHECK(tls_attach_count == attach_before + 1);
        CHECK(tls_magic_ok == 1);
    }
    CHECK(unexpected_ss_hits == 0);
    RemoveVectoredExceptionHandler(vh);
    cont_copy_mode = 0; cont_clobber_m1 = 0; cont_edit_rsp = 0;
    memset(hook_edit, 0, sizeof hook_edit);

    /* M2: LdrInitializeThunk hook bypassing NtContinue via RtlRestoreContext, followed by a normal NtContinue */
    attach_before = tls_attach_count;
    bypass_hits = 0; bypass_ntcont_resumed = 0;
    CHECK(hook_set(0, "LdrInitializeThunk", (void (*)(void))hook_ldr_bypass_rtlrestore));
    CHECKX(hook_run(start_after_bypass, 5), 0x55);
    CHECK(bypass_hits == 1);
    CHECK(bypass_ntcont_resumed == 1);
    CHECK(tls_attach_count == attach_before);   /* bypassed LdrInitializeThunk skipped DLL_THREAD_ATTACH */

    /* Nested APC inside LdrInitializeThunk hook + stack copy forward (SleepEx and NtTestAlert on SYSSTACK) */
    for (int ta = 0; ta <= 1; ta++) {
        attach_before = tls_attach_count;
        nested_apc_hits = 0; tls_magic_ok = 0;
        nested_apc_use_nttestalert = ta;
        CHECK(hook_set(0, "LdrInitializeThunk", (void (*)(void))hook_ldr_nested_apc));
        CHECKX(hook_run(start_a, 5), 344);
        CHECK(hook_hits[0] == 1);
        CHECK(nested_apc_hits == 1);
        CHECK(tls_attach_count == attach_before + 1);
        CHECK(tls_magic_ok == 1);
    }
    nested_apc_use_nttestalert = 0;

    /* Breakpoint at the entry %rsp = ldr_init.frame_sp - 8 (zero-push callback at LdrInitializeThunk entry),
     * resumed both via EXCEPTION_CONTINUE_EXECUTION and via VEH NtContinue(ep->ContextRecord, FALSE) */
    ldr_raise_target = (ULONG_PTR)GetProcAddress(nt, "LdrInitializeThunk");
    CHECK(ldr_raise_target != 0);
    vh = AddVectoredExceptionHandler(1, ldr_frame_sp_veh);
    CHECK(set_cb((void *)instr_cb_ldr_raise) == 0);
    for (int mode = 0; mode <= 1; mode++) {
        attach_before = tls_attach_count;
        tls_magic_ok = 0; ldr_raise_hits = 0; ldr_raise_sp_ok = 0;
        ldr_raise_use_ntcont = mode;
        cb_raise_arm = 1;
        CHECKX(hook_run(start_tls, (ULONG_PTR)(50 + mode)), 350 + mode);
        CHECK(ldr_raise_hits == 1);
        CHECK(ldr_raise_sp_ok == 1);
        CHECK(tls_attach_count == attach_before + 1);
        CHECK(tls_magic_ok == 1);
    }
    CHECK(set_cb(NULL) == 0);
    RemoveVectoredExceptionHandler(vh);
}

/* ARC Raiders / THE FINALS (bug): the packer's callback reads and sets its own debug registers at a new thread's first
 * entry to user mode, with a CONTEXT that is a local of a compiled function. LdrInitializeThunk was entered with rsp =
 * 0 mod 16, the local was misaligned and NtSetContextThread answered STATUS_DATATYPE_MISALIGNMENT, as it must. */
typedef NTSTATUS (WINAPI *ctxthr_fn)(HANDLE, CONTEXT *);
static volatile LONG ctx_probe_hits; static volatile NTSTATUS ctx_probe_get, ctx_probe_set; static volatile ULONG_PTR ctx_probe_addr;
__attribute__((noinline, used)) void instr_ctx_probe(void)
{
    CONTEXT c;
    ctxthr_fn get = (ctxthr_fn)GetProcAddress(nt, "NtGetContextThread"), set = (ctxthr_fn)GetProcAddress(nt, "NtSetContextThread");
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    ctx_probe_addr = (ULONG_PTR)&c;
    ctx_probe_get = get(GetCurrentThread(), &c);
    c.Dr0 = c.Dr1 = c.Dr2 = c.Dr3 = 0; c.Dr7 = 0;
    ctx_probe_set = set(GetCurrentThread(), &c);
    InterlockedIncrement(&ctx_probe_hits);
}
static void test_thread_start_context(void)
{
    ctxthr_fn get = (ctxthr_fn)GetProcAddress(nt, "NtGetContextThread"), set = (ctxthr_fn)GetProcAddress(nt, "NtSetContextThread");
    ldr_raise_target = (ULONG_PTR)GetProcAddress(nt, "LdrInitializeThunk");
    ctx_probe_hits = 0; ctx_probe_get = ctx_probe_set = -1; ctx_entry_slot = ~(ULONG_PTR)0;
    LONG attach_before = tls_attach_count;
    CHECK(set_cb((void *)instr_cb_ctx) == 0);
    CHECKX(hook_run(start_tls, 60), 360);
    CHECK(set_cb(NULL) == 0);
    CHECK(ctx_probe_hits == 1);
    CHECKX(ctx_probe_addr & 15, 0);
    CHECKX(ctx_entry_slot, 0);   /* no return address at the entry (bug: one into the runtime's host code) */
    CHECKX(ctx_probe_get, 0);
    CHECKX(ctx_probe_set, 0);
    CHECK(tls_attach_count == attach_before + 1);
    /* the alignment rule itself stays Windows': a CONTEXT that is not 16-aligned is STATUS_DATATYPE_MISALIGNMENT */
    static char buf[sizeof(CONTEXT) + 32];
    CONTEXT *mis = (CONTEXT *)((((ULONG_PTR)buf + 15) & ~(ULONG_PTR)15) + 8);
    mis->ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECKX((ULONG)get(GetCurrentThread(), mis), 0x80000002);
    CHECKX((ULONG)set(GetCurrentThread(), mis), 0x80000002);
    /* a real handle to the current thread reads as the pseudo handle does (bug: ERROR_NOT_SUPPORTED) */
    HANDLE me = NULL;
    CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &me, 0, FALSE, DUPLICATE_SAME_ACCESS));
    c.Dr7 = 0x1234;
    CHECK(GetThreadContext(me, &c) && c.ContextFlags == (CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS) && c.Dr7 == 0);
    CHECKX(get(me, &c), 0);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECKX(set(me, &c), 0);
    if (me) CloseHandle(me);
}

/* a callback that raises an exception inside itself (Disabled set: the exception's transition passes through) */
static volatile LONG raise_veh_hits;
static LONG CALLBACK raise_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT || ep->ExceptionRecord->ExceptionAddress != instr_cb_int3)
        return EXCEPTION_CONTINUE_SEARCH;
    raise_veh_hits++;
    ep->ContextRecord->Rip++;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_raise(void)
{
    void *h = AddVectoredExceptionHandler(1, raise_veh);
    CHECK(set_cb((void *)instr_cb_raise) == 0);
    cb_raise_count = 0; raise_veh_hits = 0; cb_raise_arm = 1;
    NTSTATUS st = nclose((HANDLE)(ULONG_PTR)0x7FF0);
    CHECK(st == ST_INVALID_HANDLE);   /* rax kept across the exception */
    CHECK(raise_veh_hits == 1);
    CHECK(cb_raise_count == 1);
    CHECK(((BYTE *)NtCurrentTeb())[0x2ec] == 0);
    RemoveVectoredExceptionHandler(h);
}

/* a callback in memory that is gone: the program gets the access violation at its address (not the callback again,
 * for ever); a handler that takes it away and goes on at r10 continues the system call's caller */
static volatile LONG gone_hits; static void *gone_at;
static LONG CALLBACK gone_veh(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || r->ExceptionAddress != gone_at) return EXCEPTION_CONTINUE_SEARCH;
    gone_hits++;
    if (r->NumberParameters != 2 || r->ExceptionInformation[0] != 8 || r->ExceptionInformation[1] != (ULONG_PTR)gone_at) gone_hits += 100;
    set_cb(NULL);
    ep->ContextRecord->Rip = ep->ContextRecord->R10;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_gone(void)
{
    unsigned char *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(p != NULL);
    if (!p) return;
    p[0] = 0x41; p[1] = 0xFF; p[2] = 0xE2;   /* jmp r10 */
    FlushInstructionCache(GetCurrentProcess(), p, 3);
    CHECK(set_cb(p) == 0);
    CHECK(nclose((HANDLE)(ULONG_PTR)0x7FF0) == ST_INVALID_HANDLE);
    CHECK(VirtualFree(p, 0, MEM_RELEASE));
    gone_at = p; gone_hits = 0;
    void *h = AddVectoredExceptionHandler(1, gone_veh);
    CHECK(nclose((HANDLE)(ULONG_PTR)0x7FF0) == ST_INVALID_HANDLE);
    CHECK(gone_hits == 1);
    RemoveVectoredExceptionHandler(h);
}

/* another process: through its handle broker, with SeDebugPrivilege; the address is the child's */
static int enable_privilege(const char *name, BOOL on)
{
    HANDLE tok; TOKEN_PRIVILEGES tp = { 1, { { { 0, 0 }, on ? SE_PRIVILEGE_ENABLED : 0 } } };
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok)) return 0;
    int ok = LookupPrivilegeValueA(NULL, name, &tp.Privileges[0].Luid) && AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL)
             && GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}
static void names(DWORD pid, char *ready, char *go, char *map)
{
    sprintf(ready, "Local\\instrcb_ready_%lu", pid); sprintf(go, "Local\\instrcb_go_%lu", pid); sprintf(map, "Local\\instrcb_map_%lu", pid);
}
static int child_main(DWORD ppid)
{
    char rn[64], gn[64], mn[64]; names(ppid, rn, gn, mn);
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, rn), go = OpenEventA(SYNCHRONIZE, FALSE, gn);
    HANDLE map = OpenFileMappingA(FILE_MAP_WRITE, FALSE, mn);
    if (!ready || !go || !map) return 10;
    void **v = MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, 16);
    if (!v) return 11;
    v[0] = (void *)instr_cb;
    reset();
    SetEvent(ready);
    if (WaitForSingleObject(go, 10000)) return 12;
    LONG before = cb_count;
    yield(); yield(); yield();
    if (cb_count - before != 3) return 13;
    if (cb_r10[(cb_count - 1) & 255] != (ULONG_PTR)stub_ret((void *)yield)) return 14;
    if (set_cb(NULL)) return 15;
    before = cb_count;
    yield();
    return cb_count == before ? 0 : 16;
}
static void test_other_process(void)
{
    char rn[64], gn[64], mn[64]; names(GetCurrentProcessId(), rn, gn, mn);
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, rn), go = CreateEventA(NULL, TRUE, FALSE, gn);
    HANDLE map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, mn);
    CHECK(ready && go && map);
    void **v = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 16);
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child %lu", exe, GetCurrentProcessId());
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    if (!pi.hProcess) return;
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    void *cb = v ? v[0] : NULL;
    CHECK(cb != NULL);
    enable_privilege("SeDebugPrivilege", FALSE);
    CHECK(sip(pi.hProcess, 40, &cb, sizeof cb) == (NTSTATUS)0xC0000061);   /* STATUS_PRIVILEGE_NOT_HELD */
    CHECK(sip(pi.hProcess, 40, &cb, 3) == ST_INFO_LENGTH_MISMATCH);
    if (enable_privilege("SeDebugPrivilege", TRUE)) {
        CHECK(sip(pi.hProcess, 40, &cb, sizeof cb) == 0);
        enable_privilege("SeDebugPrivilege", FALSE);
    } else printf("instrcb: no SeDebugPrivilege, another process's callback not tested\n");
    SetEvent(go);
    DWORD code = 99;
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code));
    if (code) printf("instrcb: child exit code %lu\n", code);
    CHECK(code == 0);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    if (v) UnmapViewOfFile(v);
    CloseHandle(map); CloseHandle(ready); CloseHandle(go);
}

static void WINAPI bench_apc(ULONG_PTR a) { (void)a; }
static DWORD WINAPI bench_thread(void *p) { (void)p; return 0; }
static double bench_once(void)
{
    LARGE_INTEGER c, f, t0, t1;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < 10000000; i++) nqpc(&c, NULL);
    QueryPerformanceCounter(&t1);
    return (double)(t1.QuadPart - t0.QuadPart) * 1e9 / f.QuadPart / 1e7;
}
static int bench(void)
{
    double off = 1e9, on = 1e9, on2 = 1e9;
    for (int r = 0; r < 3; r++) { double v = bench_once(); if (v < off) off = v; }
    set_cb((void *)instr_cb_pass);
    for (int r = 0; r < 3; r++) { double v = bench_once(); if (v < on) on = v; }
    set_cb(NULL);
    for (int r = 0; r < 3; r++) { double v = bench_once(); if (v < on2) on2 = v; }
    printf("INSTRCB BENCH NtQueryPerformanceCounter: %.2f ns without a callback, %.2f ns with \"jmp r10\", %.2f ns after taking it away\n", off, on, on2);
    /* the paths that always go through KiUserApcDispatcher / LdrInitializeThunk: a user APC, a thread's start */
    double apc = 1e9, thr = 1e9;
    for (int r = 0; r < 3; r++) {
        LARGE_INTEGER f, t0, t1;
        QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < 1000000; i++) { QueueUserAPC(bench_apc, GetCurrentThread(), 0); SleepEx(0, TRUE); }
        QueryPerformanceCounter(&t1);
        double v = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / f.QuadPart / 1e6; if (v < apc) apc = v;
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < 2000; i++) { HANDLE h = CreateThread(NULL, 0, bench_thread, NULL, 0, NULL); WaitForSingleObject(h, INFINITE); CloseHandle(h); }
        QueryPerformanceCounter(&t1);
        v = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / f.QuadPart / 2000; if (v < thr) thr = v;
    }
    printf("INSTRCB BENCH QueueUserAPC + SleepEx: %.1f ns, CreateThread + wait: %.0f ns\n", apc, thr);
    return 0;
}

/* win32u.dll system call stubs through ProcessInstrumentationCallback (review 271 L1, M2):
 * both when the callback is installed BEFORE win32u is first loaded (lazy init sees instr_active) and
 * when toggled off/on AFTER win32u is loaded. */
static void test_win32u_instr(void)
{
    CHECK(GetModuleHandleA("win32u.dll") == NULL);
    CHECK(set_cb((void *)instr_cb) == 0);
    HMODULE w = LoadLibraryA("win32u.dll");
    CHECK(w != NULL);
    if (!w) { set_cb(NULL); return; }
    typedef SHORT (WINAPI *ks_t)(int);
    typedef HWND (WINAPI *fwe_t)(HWND, HWND, void *, void *, ULONG);
    typedef ULONG_PTR (WINAPI *u0_t)(void);
    typedef NTSTATUS (WINAPI *s0_t)(void);
    ks_t ks = (ks_t)GetProcAddress(w, "NtUserGetKeyState");
    fwe_t fwe = (fwe_t)GetProcAddress(w, "NtUserFindWindowEx");
    u0_t zap = (u0_t)GetProcAddress(w, "NtUserZapActiveAndFocus");
    s0_t dcomp = (s0_t)GetProcAddress(w, "NtDCompositionBeginFrame");
    CHECK(ks && fwe && zap && dcomp);
    if (ks && fwe && zap && dcomp) {
        reset();
        SHORT kv = ks(VK_SHIFT);
        CHECK(cb_count == 1 && cb_r10[0] == (ULONG_PTR)stub_ret((void *)ks) && (SHORT)cb_rax[0] == kv);
        /* 5-arg win32u call (stack argument copied by tt_instr_nt_entry) */
        struct { USHORT len, max; WCHAR *buf; } none = { 24, 24, L"NoSuchInstrW" };
        reset();
        CHECK(fwe(NULL, NULL, &none, NULL, 0) == NULL);
        CHECK(cb_count == 1 && cb_r10[0] == (ULONG_PTR)stub_ret((void *)fwe) && cb_rax[0] == 0);
        /* unimplemented win32u: 0 vs ST_NOT_IMPLEMENTED */
        reset();
        CHECK(zap() == 0);
        CHECK(cb_count == 1 && cb_r10[0] == (ULONG_PTR)stub_ret((void *)zap) && cb_rax[0] == 0);
        reset();
        CHECK(dcomp() == (NTSTATUS)0xC0000002);
        CHECK(cb_count == 1 && cb_r10[0] == (ULONG_PTR)stub_ret((void *)dcomp) && cb_rax[0] == 0xC0000002u);
        /* off: win32u stubs no longer call the callback */
        CHECK(set_cb(NULL) == 0);
        reset();
        ks(VK_SHIFT);
        zap();
        CHECK(cb_count == 0);
        /* back on with win32u already loaded */
        CHECK(set_cb((void *)instr_cb) == 0);
        reset();
        ks(VK_SHIFT);
        CHECK(cb_count == 1 && cb_r10[0] == (ULONG_PTR)stub_ret((void *)ks));
    }
    CHECK(set_cb(NULL) == 0);
    FreeLibrary(w);
}

int main(int argc, char **argv)
{
    resolve();
    if (argc > 2 && !strcmp(argv[1], "child")) return child_main((DWORD)strtoul(argv[2], NULL, 10));
    if (argc > 1 && !strcmp(argv[1], "bench")) return bench();
    test_args();
    test_stubs();
    test_direct();
    test_exception();
    test_trap_flag(1);
    test_trap_flag(0);
    CHECK(set_cb((void *)instr_cb) == 0);
    test_continue();
    test_self_set();
    test_apc();
    test_thread();
    /* the bare pointer form, and taking it away: no call on the way out of that call, none after */
    void *p = (void *)instr_cb;
    reset();
    CHECK(sip(GetCurrentProcess(), 40, &p, sizeof p) == 0 && cb_count == 1);
    reset();
    CHECK(set_cb(NULL) == 0);
    CHECK(cb_count == 0);
    yield(); yield();
    CHECK(cb_count == 0);
    test_raise();
    CHECK(set_cb(NULL) == 0);
    test_gone();
    CHECK(set_cb(NULL) == 0);
    reset();
    yield();
    CHECK(cb_count == 0);
    test_hooks();
    test_hooks_robustness();
    test_thread_start_context();
    test_other_process();
    test_win32u_instr();
    test_instr_clear_sysret();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("INSTRCB OK\n");
    return 0;
}
#else
/* as Windows calls it (q1440.cb32.callback.instrcb_1290.pointer.length_4): ecx = the address to go on at, eax = the result of the call */
extern char callback32[];
__attribute__((used)) volatile ULONG cb32_n, cb32_eax, cb32_ecx;
__asm__(".globl _callback32\n_callback32:\n incl _cb32_n\n movl %eax, _cb32_eax\n movl %ecx, _cb32_ecx\n jmp *%ecx\n");
int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    resolve();
    /* the first DWORD is the callback, whatever the length from 4 on, 0 takes it away (Windows 11 26100: q1440.cb32.*,
     * q1440.cb40.*, x86), and it is called from then on, first by the return of the call that set it */
    void *cb = (void *)callback32; HMODULE in = NULL;
    ICB i = { 0, 0, cb };
    BYTE big[32]; memset(big, 0, sizeof big);
    cb32_eax = 77;
    NTSTATUS set = sip(GetCurrentProcess(), 40, &cb, sizeof cb); ULONG n = cb32_n, eax = cb32_eax, ecx = cb32_ecx;
    CHECK(set == 0);
    CHECK(n > 0 && eax == 0);
    CHECK(sip(GetCurrentProcess(), 40, big, 4) == 0);
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (char *)(ULONG_PTR)ecx, &in) && in == GetModuleHandleA("ntdll"));
    CHECK(sip(GetCurrentProcess(), 40, &i, sizeof i) == 0);
    CHECK(sip(GetCurrentProcess(), 40, big, 8) == 0);
    CHECK(sip(GetCurrentProcess(), 40, big, 16) == 0);
    CHECK(sip(GetCurrentProcess(), 40, big, sizeof big) == 0);
    CHECK(sip(GetCurrentProcess(), 40, &i, 2) == ST_INFO_LENGTH_MISMATCH);
    CHECK(sip(GetCurrentProcess(), 40, &i, 0) == ST_INFO_LENGTH_MISMATCH);
    CHECK(sip(GetCurrentProcess(), 40, NULL, 4) == (NTSTATUS)0xC0000005);
    CHECK(sip((HANDLE)(ULONG_PTR)0x1234, 40, &cb, sizeof cb) == ST_INVALID_HANDLE);
    char out[16]; ULONG ret;
    CHECK(qip(GetCurrentProcess(), 40, out, sizeof out, &ret) == ST_INVALID_INFO_CLASS);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("INSTRCB OK\n");
    return 0;
}
#endif
