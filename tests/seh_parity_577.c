/* Topic 577 (ARC Raiders / THE FINALS): what a program sees of the CPU's traps and of its own context, as Windows
 * shows them (the values are Windows', as Wine's ntdll exception tests record them):
 *  - the trap flag survives a system call: the single step is reported at the instruction after "syscall", with
 *    the call's result in rax, rcx = that address and r11 = the flags with TF (bug: the step was lost);
 *  - "int 2d" is the debug service: STATUS_BREAKPOINT, ExceptionAddress 3 bytes on, the context 2 bytes on, one
 *    parameter (rax); "int 2c" is STATUS_ASSERTION_FAILURE at the instruction (bug: both access violations);
 *  - ICEBP (F1) is a single step after the instruction (bug: a breakpoint one byte back); int3 as CC and CD 03;
 *  - NtSetContextThread / SetThreadContext on the calling thread apply the context when the call returns
 *    (bug: ERROR_NOT_SUPPORTED for anything but the debug registers alone). */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKX(a, b) do { ULONG_PTR a_ = (ULONG_PTR)(a), b_ = (ULONG_PTR)(b); if (a_ != b_) { \
    printf("FAIL line %d: %s = %#llx, want %#llx\n", __LINE__, #a, (unsigned long long)a_, (unsigned long long)b_); fails++; } } while (0)

#ifdef _WIN64
#define IP(c) ((c)->Rip)
#define AX(c) ((c)->Rax)
#else
#define IP(c) ((c)->Eip)
#define AX(c) ((c)->Eax)
#endif

static unsigned char *page;
struct event { DWORD code, n, efl; ULONG_PTR addr, ip, info0, ax, cx, r11; };
static struct event ev[64];
static volatile LONG nev;
static volatile ULONG_PTR resume;      /* the handler goes on there (0: where the context says) */
static volatile ULONG_PTR step_until;  /* single steps go on (TF set again) until the context reaches this address */
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    CONTEXT *c = ep->ContextRecord;
    if (!step_until && ((ULONG_PTR)r->ExceptionAddress < (ULONG_PTR)page || (ULONG_PTR)r->ExceptionAddress >= (ULONG_PTR)page + 4096))
        return EXCEPTION_CONTINUE_SEARCH;
    if (nev < 64) {
        struct event *e = &ev[nev];
        e->code = r->ExceptionCode; e->n = r->NumberParameters; e->efl = c->EFlags;
        e->addr = (ULONG_PTR)r->ExceptionAddress; e->ip = IP(c); e->info0 = r->ExceptionInformation[0]; e->ax = AX(c);
#ifdef _WIN64
        e->cx = c->Rcx; e->r11 = c->R11;
#endif
    }
    nev++;
    if (r->ExceptionCode == 0x80000004u && step_until) {
        if (IP(c) != step_until && nev < 64) c->EFlags |= 0x100;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (resume) IP(c) = resume;
    return EXCEPTION_CONTINUE_EXECUTION;
}
/* the code at offset 16 of the page, a "ret" at offset 0 for the handler to resume at; arg in rcx / ecx */
static ULONG_PTR run(const unsigned char *code, size_t n, ULONG_PTR arg)
{
    memset(page, 0xCC, 4096);
    memcpy(page + 16, code, n);
    page[0] = 0xC3;
    FlushInstructionCache(GetCurrentProcess(), page, 4096);
    nev = 0; memset(ev, 0, sizeof ev);
#ifdef _WIN64
    return ((ULONG_PTR (*)(ULONG_PTR))(page + 16))(arg);
#else
    return ((ULONG_PTR (__fastcall *)(ULONG_PTR))(page + 16))(arg);
#endif
}
#define P16 ((ULONG_PTR)page + 16)

static void test_int2d(void)
{
    /* mov eax, <arg>; int 2d; then: resumed 2 bytes on -> "jmp +2" -> returns 0x77; 3 bytes on -> "add al, cl" (cl = 0)
     * -> returns eax */
    static const unsigned char code[] = { 0x89, 0xC8,                    /* +0  mov eax, ecx */
                                          0x31, 0xC9,                    /* +2  xor ecx, ecx */
                                          0xCD, 0x2D,                    /* +4  int 2d */
                                          0xEB, 0x02,                    /* +6  jmp +10 (the 02 with the next byte: add al, cl) */
                                          0xC1,                          /* +8 */
                                          0xC3,                          /* +9  ret */
                                          0xB8, 0x77, 0, 0, 0, 0xC3 };   /* +10 mov eax, 0x77; ret */
    BOOL wow = FALSE;
    IsWow64Process(GetCurrentProcess(), &wow);
    resume = 0; step_until = 0;
    static const DWORD raises[] = { 0, 2, 6, 0xB8B8B8B8u };   /* BREAKPOINT_BREAK, _PROMPT, an invalid one */
    for (unsigned i = 0; i < 4; i++) {
        ULONG_PTR r = run(code, sizeof code, raises[i]);
        CHECK(nev == 1);
        CHECKX(ev[0].code, 0x80000003u);
        CHECKX(ev[0].addr, P16 + 4 + 3);
        CHECKX(ev[0].ip, P16 + 4 + 2);
        CHECKX(ev[0].n, sizeof(void *) == 8 || wow ? 1 : 3);
        CHECKX(ev[0].info0, raises[i]);
        CHECKX(r, 0x77);   /* the context's address: the byte after the instruction runs */
    }
    /* the debug print and symbol services: nothing is raised in a 64-bit process, the byte after the instruction is
     * skipped; a 32-bit process on 64-bit Windows gets the breakpoint for these too */
    static const DWORD quiet[] = { 1, 3, 4, 5 };
    for (unsigned i = 0; i < 4; i++) {
        ULONG_PTR r = run(code, sizeof code, quiet[i]);
        if (sizeof(void *) == 8 || !wow) { CHECK(nev == 0); CHECKX(r, quiet[i]); }
        else { CHECK(nev == 1); CHECKX(ev[0].code, 0x80000003u); CHECKX(ev[0].n, 1); CHECKX(ev[0].info0, quiet[i]); CHECKX(r, 0x77); }
    }
}

static void test_soft_ints(void)
{
    resume = (ULONG_PTR)page; step_until = 0;
    static const unsigned char int2c[] = { 0xCD, 0x2C, 0xC3 };
    run(int2c, sizeof int2c, 0);
    CHECK(nev == 1); CHECKX(ev[0].code, 0xC0000420u); CHECKX(ev[0].addr, P16); CHECKX(ev[0].ip, P16); CHECKX(ev[0].n, 0);
    /* with prefixes the addresses count from the instruction's CD byte (bug: from its first prefix) */
    static const unsigned char pfx2c[] = { 0xF3, 0xCD, 0x2C, 0xC3 };
    run(pfx2c, sizeof pfx2c, 0);
    CHECK(nev == 1); CHECKX(ev[0].code, 0xC0000420u); CHECKX(ev[0].addr, P16 + 1); CHECKX(ev[0].ip, P16 + 1);
    static const unsigned char pfx2d[] = { 0x31, 0xC0, 0x66, 0x66, 0xCD, 0x2D, 0x90, 0x90, 0xC3 };   /* xor eax, eax; 66 66 int 2d */
    resume = 0;
    run(pfx2d, sizeof pfx2d, 0);
    CHECK(nev == 1); CHECKX(ev[0].code, 0x80000003u); CHECKX(ev[0].addr, P16 + 4 + 3); CHECKX(ev[0].ip, P16 + 4 + 2);
    resume = (ULONG_PTR)page;
    /* any other "int n" a program may not use: an access violation { 0, -1 } at the instruction */
    static const unsigned char ints[] = { 0x01, 0x02, 0x05, 0x20, 0x2F, 0x30, 0xFF,
#ifdef _WIN64   /* (the 32-bit runtime has no system call interception: there int 0x80 is still Linux's) */
                                          0x80,
#endif
    };
    for (unsigned i = 0; i < sizeof ints; i++) {
        unsigned char code[] = { 0xCD, ints[i], 0xC3 };
        run(code, sizeof code, 0);
        CHECK(nev == 1); CHECKX(ev[0].code, 0xC0000005u); CHECKX(ev[0].addr, P16); CHECKX(ev[0].ip, P16);
        CHECKX(ev[0].n, 2); CHECKX(ev[0].info0, 0);
        if (ev[0].code != 0xC0000005u) printf("  int %#x\n", ints[i]);
    }
    /* int3, both encodings: the breakpoint one byte before where the CPU stopped, the context there too */
    resume = 0;
    static const unsigned char cc[] = { 0x90, 0xCC, 0xC3 };
    resume = P16 + 2;
    run(cc, sizeof cc, 0);
    CHECK(nev == 1); CHECKX(ev[0].code, 0x80000003u); CHECKX(ev[0].addr, P16 + 1); CHECKX(ev[0].ip, P16 + 1); CHECKX(ev[0].info0, 0);
    static const unsigned char cd03[] = { 0x90, 0xCD, 0x03, 0xC3 };
    resume = P16 + 3;
    run(cd03, sizeof cd03, 0);
    CHECK(nev == 1); CHECKX(ev[0].code, 0x80000003u); CHECKX(ev[0].addr, P16 + 2); CHECKX(ev[0].ip, P16 + 2);
    /* ICEBP: a single step, reported after the instruction, which then goes on there */
    static const unsigned char icebp[] = { 0xF1, 0xB8, 0x55, 0, 0, 0, 0xC3 };
    resume = 0;
    CHECKX(run(icebp, sizeof icebp, 0), 0x55);
    CHECK(nev == 1); CHECKX(ev[0].code, 0x80000004u); CHECKX(ev[0].addr, P16 + 1); CHECKX(ev[0].ip, P16 + 1); CHECKX(ev[0].n, 0);
    CHECK(!(ev[0].efl & 0x100));
    /* the trap flag set by popf: one step after the instruction that follows, the context's flags without TF */
    static const unsigned char popf[] = { 0x9C, 0x81, 0x0C, 0x24, 0, 1, 0, 0, 0x9D, 0x90, 0xB8, 0x66, 0, 0, 0, 0xC3 };
    CHECKX(run(popf, sizeof popf, 0), 0x66);
    CHECK(nev == 1); CHECKX(ev[0].code, 0x80000004u); CHECKX(ev[0].addr, P16 + 10); CHECKX(ev[0].ip, P16 + 10); CHECK(!(ev[0].efl & 0x100));
}

/* SetThreadContext on the calling thread with no part asked for: success, nothing changes (bug: ERROR_NOT_SUPPORTED,
 * STATUS_NOT_SUPPORTED: a packer's NtSetContextThread with ContextFlags 0 failed and it gave up). The debug
 * registers alone are its hardware breakpoints. */
static void test_set_context_no_parts(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *set)(HANDLE, CONTEXT *) = (LONG (WINAPI *)(HANDLE, CONTEXT *))GetProcAddress(nt, "NtSetContextThread");
    LONG (WINAPI *zwset)(HANDLE, CONTEXT *) = (LONG (WINAPI *)(HANDLE, CONTEXT *))GetProcAddress(nt, "ZwSetContextThread");
    CHECK(set && zwset);
    if (!set || !zwset) return;
#ifdef _WIN64
    const DWORD arch = CONTEXT_AMD64;
    unsigned char *raw = page + 0x400;   /* mov r10, rcx; mov eax, n; syscall; ret */
    static const unsigned char tpl[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    memcpy(raw, tpl, sizeof tpl); memcpy(raw + 4, (unsigned char *)set + 4, 4);
    FlushInstructionCache(GetCurrentProcess(), raw, sizeof tpl);
#else
    const DWORD arch = CONTEXT_i386;
#endif
    static const DWORD flags[] = { 0, 1 /* the architecture bit, below */, 0x10 /* + debug registers */, 0x80000000u };
    volatile ULONG_PTR canary = 0x1234567;
    for (unsigned i = 0; i < sizeof flags / sizeof flags[0]; i++) {
        static CONTEXT c;
        memset(&c, 0x5A, sizeof c);   /* registers that must never be applied */
        c.Dr0 = c.Dr1 = c.Dr2 = c.Dr3 = 0; c.Dr6 = 0; c.Dr7 = 0;
        c.ContextFlags = i == 1 ? arch : i == 2 ? arch | 0x10 : flags[i];
        CHECKX((DWORD)set(GetCurrentThread(), &c), 0);
        CHECKX((DWORD)zwset(GetCurrentThread(), &c), 0);
        SetLastError(0xdead);
        CHECK(SetThreadContext(GetCurrentThread(), &c));
        CHECKX(GetLastError(), 0xdead);
#ifdef _WIN64
        CHECKX((DWORD)((LONG (WINAPI *)(HANDLE, CONTEXT *))raw)(GetCurrentThread(), &c), 0);
#endif
        HANDLE self = OpenThread(THREAD_SET_CONTEXT, FALSE, GetCurrentThreadId());
        CHECK(self != NULL);
        if (self) { CHECKX((DWORD)set(self, &c), 0); CHECK(SetThreadContext(self, &c)); CloseHandle(self); }
    }
    CHECKX(canary, 0x1234567);
    /* what keeps failing whatever the flags say */
    static CONTEXT z;
    memset(&z, 0, sizeof z);
    CHECKX((DWORD)set(GetCurrentThread(), NULL), 0xC0000005u);
    CHECKX((DWORD)set((HANDLE)(ULONG_PTR)0x7FFFFFF0, &z), 0xC0000008u);
    CHECKX((DWORD)set(GetCurrentThread(), (CONTEXT *)((char *)&z + 1)), 0x80000002u);   /* STATUS_DATATYPE_MISALIGNMENT */
    /* kernel32 with a pointer that cannot be read or written (bug: read unprobed, a fault in the runtime) */
    SetLastError(0);
    CHECK(!SetThreadContext(GetCurrentThread(), (CONTEXT *)(ULONG_PTR)16) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!GetThreadContext(GetCurrentThread(), (CONTEXT *)(ULONG_PTR)16) && GetLastError() == ERROR_NOACCESS);
    HANDLE weak = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(weak != NULL);
    if (weak) {
        CHECKX((DWORD)set(weak, &z), 0xC0000022u);   /* no THREAD_SET_CONTEXT */
        SetLastError(0);
        CHECK(!SetThreadContext(weak, &z) && GetLastError() == ERROR_ACCESS_DENIED);
        CloseHandle(weak);
    }
}

/* the other CPU exceptions Linux hands over as SIGSEGV / SIGBUS (bug: all of them access violations) */
static void test_other_traps(void)
{
    step_until = 0;
    /* #OF: "int 4" (into in 32-bit code): STATUS_INTEGER_OVERFLOW, a trap (the context is after the instruction),
     * reported one byte back */
    static const unsigned char int4[] = { 0xCD, 0x04, 0xC3 };
    resume = (ULONG_PTR)page;
    run(int4, sizeof int4, 0);
    CHECK(nev == 1); CHECKX(ev[0].code, 0xC0000095u); CHECKX(ev[0].n, 0); CHECKX(ev[0].ip, P16 + 2); CHECKX(ev[0].addr, P16 + 1);
#ifndef _WIN64
    static const unsigned char into[] = { 0xB0, 0x7F, 0xFE, 0xC0, 0xCE, 0xC3 };   /* mov al, 0x7f; inc al; into; ret */
    resume = 0;
    run(into, sizeof into, 0);
    CHECK(nev == 1); CHECKX(ev[0].code, 0xC0000095u); CHECKX(ev[0].n, 0); CHECKX(ev[0].ip, P16 + 5); CHECKX(ev[0].addr, P16 + 4);
    /* #BR: bound with the index outside [1, 2]: STATUS_ARRAY_BOUNDS_EXCEEDED at the instruction */
    static const unsigned char bound[] = { 0x6A, 0x02, 0x6A, 0x01, 0xB8, 5, 0, 0, 0, 0x62, 0x04, 0x24, 0x83, 0xC4, 0x08, 0xC3 };
    resume = P16 + 12;
    run(bound, sizeof bound, 0);
    CHECK(nev == 1); CHECKX(ev[0].code, 0xC000008Cu); CHECKX(ev[0].n, 0); CHECKX(ev[0].ip, P16 + 9); CHECKX(ev[0].addr, P16 + 9);
#endif
    /* #AC: an unaligned read with EFLAGS.AC set. 64-bit Windows: one exception per thread, AC in its context, the
     * read goes through after it and a second one raises nothing; 32-bit code: none at all (Wine's ntdll exception
     * tests; they do not pin the code, nor does this). Bug: SIGBUS, an access violation each time. */
    static const unsigned char ac[] = { 0x9C, 0x81, 0x0C, 0x24, 0, 0, 4, 0, 0x9D,          /* pushf; or [sp], AC; popf */
                                        0x8B, 0x44, 0x24, 0x01,                            /* +9 mov eax, [sp + 1] */
                                        0x9C, 0x81, 0x24, 0x24, 0xFF, 0xFF, 0xFB, 0xFF, 0x9D, 0xC3 };
    resume = 0;
    run(ac, sizeof ac, 0);
#ifdef _WIN64
    CHECK(nev == 1); CHECKX(ev[0].ip, P16 + 9); CHECKX(ev[0].addr, P16 + 9); CHECKX(ev[0].n, 0); CHECK(ev[0].efl & 0x40000);
    run(ac, sizeof ac, 0);
#endif
    CHECK(nev == 0);
}

#ifdef _WIN64
/* pushfq; or dword [rsp], 0x100; popfq */
#define SET_TF 0x9C, 0x81, 0x0C, 0x24, 0, 1, 0, 0, 0x9D
static void test_tf_syscall(void)
{
    /* stepping over a system call the program makes itself: a step at every instruction boundary, the one after
     * "syscall" with the call's result and the registers the kernel's return leaves */
    static const unsigned char raw[] = { SET_TF,                         /* +0 */
                                         0xB8, 0xFF, 0x0F, 0, 0,         /* +9  mov eax, 0xFFF (no such service) */
                                         0x0F, 0x05,                     /* +14 syscall */
                                         0x90,                           /* +16 nop */
                                         0xC3 };                         /* +17 ret */
    resume = 0; step_until = P16 + 17;
    CHECKX(run(raw, sizeof raw, 0), 0xC000001Cu);
    CHECK(nev == 3);
    CHECKX(ev[0].code, 0x80000004u); CHECKX(ev[0].addr, P16 + 14);
    CHECKX(ev[1].code, 0x80000004u); CHECKX(ev[1].addr, P16 + 16); CHECKX(ev[1].ip, P16 + 16);
    CHECKX(ev[1].ax, 0xC000001Cu); CHECKX(ev[1].cx, P16 + 16); CHECK(ev[1].r11 & 0x100); CHECK(!(ev[1].efl & 0x100));
    CHECKX(ev[2].code, 0x80000004u); CHECKX(ev[2].addr, P16 + 17);
    /* a real service, and no step once the flag is gone: NtClose of a handle that is none */
    static const unsigned char rawclose[] = { 0x49, 0x89, 0xCA,          /* +0  mov r10, rcx */
                                              SET_TF,                    /* +3 */
                                              0xB8, 0x0F, 0, 0, 0,       /* +12 mov eax, 0xF (NtClose) */
                                              0x0F, 0x05,                /* +17 syscall */
                                              0x90, 0x90, 0xC3 };        /* +19 */
    step_until = P16 + 19;
    CHECKX(run(rawclose, sizeof rawclose, 0x7FFFFFF0), 0xC0000008u);
    CHECK(nev == 2);
    CHECKX(ev[1].addr, P16 + 19); CHECKX(ev[1].ax, 0xC0000008u); CHECKX(ev[1].cx, P16 + 19); CHECK(ev[1].r11 & 0x100);
    /* int 2e, Windows' other way in */
    static const unsigned char int2e[] = { SET_TF, 0xB8, 0xFF, 0x0F, 0, 0, 0xCD, 0x2E, 0x90, 0xC3 };
    step_until = P16 + 17;
    CHECKX(run(int2e, sizeof int2e, 0), 0xC000001Cu);
    CHECK(nev == 3);
    CHECKX(ev[1].code, 0x80000004u); CHECKX(ev[1].addr, P16 + 16); CHECKX(ev[1].ax, 0xC000001Cu);
    CHECKX(ev[2].addr, P16 + 17);
    /* through ntdll's stub: the step after the stub's system call is at its "ret" (stub + 0x14), then at the caller */
    unsigned char *stub = (unsigned char *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose");
    CHECK(stub != NULL);
    if (stub) {
        unsigned char viastub[64], *p = viastub;
        static const unsigned char head[] = { 0x48, 0x83, 0xEC, 0x28,    /* +0  sub rsp, 0x28 */
                                              0x48, 0xB8 };              /* +4  mov rax, <stub> */
        static const unsigned char tail[] = { SET_TF,                    /* +14 */
                                              0xFF, 0xD0,                /* +23 call rax */
                                              0x48, 0x83, 0xC4, 0x28,    /* +25 add rsp, 0x28 */
                                              0xC3 };                    /* +29 ret */
        memcpy(p, head, sizeof head); p += sizeof head;
        memcpy(p, &stub, 8); p += 8;
        memcpy(p, tail, sizeof tail); p += sizeof tail;
        step_until = P16 + 29;
        CHECKX(run(viastub, (size_t)(p - viastub), 0x7FFFFFF0), 0xC0000008u);
        int at_ret = -1;
        for (int i = 0; i < nev && i < 64; i++) if (ev[i].addr == (ULONG_PTR)stub + 0x14) at_ret = i;
        CHECK(at_ret > 0 && at_ret + 2 < 64);
        if (at_ret > 0 && at_ret + 2 < 64) {
            CHECKX(ev[at_ret].code, 0x80000004u); CHECKX(ev[at_ret].ax, 0xC0000008u);
            CHECKX(ev[at_ret].cx, (ULONG_PTR)stub + 0x14); CHECK(ev[at_ret].r11 & 0x100);
            CHECKX(ev[at_ret + 1].addr, P16 + 25);
            CHECKX(ev[at_ret + 2].addr, P16 + 29);
            CHECK(nev == at_ret + 3);
        }
        CHECKX(ev[0].addr, (ULONG_PTR)stub);   /* the step after "call rax" */
    }
    step_until = 0;
    /* without the flag nothing is raised */
    static const unsigned char plain[] = { 0xB8, 0xFF, 0x0F, 0, 0, 0x0F, 0x05, 0xC3 };
    CHECKX(run(plain, sizeof plain, 0), 0xC000001Cu);
    CHECK(nev == 0);
}

typedef LONG (WINAPI *ctx_fn)(HANDLE, CONTEXT *);
static ULONG_PTR landed[6];
static CONTEXT back;
static volatile int phase;
/* where a redirected thread lands: rax, rbx, r12, rsp, rcx, r11 into landed[], then back through RtlRestoreContext */
static unsigned char *make_landing(unsigned char *at)
{
    unsigned char *p = at;
    static void (WINAPI *restore)(CONTEXT *, EXCEPTION_RECORD *);
    restore = (void (WINAPI *)(CONTEXT *, EXCEPTION_RECORD *))GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlRestoreContext");
    ULONG_PTR l = (ULONG_PTR)landed, b = (ULONG_PTR)&back, r = (ULONG_PTR)restore;
    *p++ = 0x49; *p++ = 0xBA; memcpy(p, &l, 8); p += 8;             /* mov r10, landed */
    static const unsigned char store[] = { 0x49, 0x89, 0x02,          /* mov [r10], rax */
                                           0x49, 0x89, 0x5A, 0x08,    /* mov [r10+8], rbx */
                                           0x4D, 0x89, 0x62, 0x10,    /* mov [r10+16], r12 */
                                           0x49, 0x89, 0x62, 0x18,    /* mov [r10+24], rsp */
                                           0x49, 0x89, 0x4A, 0x20,    /* mov [r10+32], rcx */
                                           0x4D, 0x89, 0x5A, 0x28 };  /* mov [r10+40], r11 */
    memcpy(p, store, sizeof store); p += sizeof store;
    *p++ = 0x48; *p++ = 0xB9; memcpy(p, &b, 8); p += 8;             /* mov rcx, &back */
    *p++ = 0x31; *p++ = 0xD2;                                       /* xor edx, edx */
    *p++ = 0x48; *p++ = 0xB8; memcpy(p, &r, 8); p += 8;             /* mov rax, RtlRestoreContext */
    *p++ = 0x48; *p++ = 0x83; *p++ = 0xE4; *p++ = 0xF0;             /* and rsp, -16 */
    *p++ = 0x48; *p++ = 0x83; *p++ = 0xEC; *p++ = 0x20;             /* sub rsp, 0x20 */
    *p++ = 0xFF; *p++ = 0xD0;                                       /* call rax */
    return p;
}
static LONG WINAPI k32_get(HANDLE h, CONTEXT *c) { return GetThreadContext(h, c) ? 0 : (LONG)GetLastError(); }
static LONG WINAPI k32_set(HANDLE h, CONTEXT *c) { return SetThreadContext(h, c) ? 0 : (LONG)GetLastError(); }
static __attribute__((noinline)) void context_roundtrip(const char *how, ctx_fn get, ctx_fn set, ULONG_PTR want_rip)
{
    static CONTEXT c;
    static volatile int gets;
    static unsigned char stack[0x4000];
    printf("self context: %s\n", how);
    /* what the call reports of its own thread is the return from the system call; setting that again goes on there:
     * the same "ret", which now returns from the set (a call from the same stack depth), once */
    gets = 0;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_ALL;
    LONG st = get(GetCurrentThread(), &c);
    gets++;
    CHECKX(st, 0);
    CHECK(gets == 1);
    if (want_rip) CHECKX(c.Rip, want_rip);
    CHECK(c.Rsp > (ULONG_PTR)&st - 0x1000 && c.Rsp < (ULONG_PTR)&st + 0x1000);
    if (gets == 1 && !st) {
        st = set(GetCurrentThread(), &c);
        CHECKX(st, 0);
        CHECK(gets == 1);
    }
    /* another place, stack and registers: the thread goes on there with rax = STATUS_SUCCESS and the non-volatile
     * registers of the context */
    make_landing(page + 0x800);
    memset(landed, 0xEE, sizeof landed);
    phase = 0;
    RtlCaptureContext(&back);
    if (phase == 0) {
        phase = 1;
        c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        c.Rip = (ULONG_PTR)page + 0x800;
        c.Rsp = (ULONG_PTR)stack + sizeof stack - 0x108;
        c.Rax = 0xAAAA; c.Rbx = 0x1111222233334444ull; c.R12 = 0x5555666677778888ull;
        st = set(GetCurrentThread(), &c);
        CHECK(!"the thread went on after a context with a new Rip");
    } else {
        CHECKX(landed[0], 0);
        CHECKX(landed[1], 0x1111222233334444ull);
        CHECKX(landed[2], 0x5555666677778888ull);
        CHECKX(landed[3], (ULONG_PTR)stack + sizeof stack - 0x108);
    }
    /* with the trap flag in the context the step is reported at the new Rip itself, before its first instruction
     * (bug: one instruction later, as NtContinue does it) */
    phase = 0;
    RtlCaptureContext(&back);
    if (phase == 0) {
        phase = 1;
        c.EFlags |= 0x100;
        nev = 0;
        st = set(GetCurrentThread(), &c);
        CHECK(!"the thread went on after a context with a new Rip and the trap flag");
    } else {
        CHECK(nev == 1); CHECKX(ev[0].code, 0x80000004u); CHECKX(ev[0].addr, (ULONG_PTR)page + 0x800); CHECKX(ev[0].ip, (ULONG_PTR)page + 0x800);
        CHECKX(ev[0].ax, 0);
        CHECKX(landed[1], 0x1111222233334444ull);
    }
}
#define BAD_RIP 0x8000000000001000ull
static volatile LONG badrip_hits;
static LONG CALLBACK badrip_veh(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    if ((ULONG_PTR)r->ExceptionAddress != BAD_RIP) return EXCEPTION_CONTINUE_SEARCH;
    if (r->ExceptionCode == 0xC0000005u && r->NumberParameters == 2 && !r->ExceptionInformation[0] && r->ExceptionInformation[1] == ~(ULONG_PTR)0
        && ep->ContextRecord->Rip == BAD_RIP) badrip_hits++;
    RtlRestoreContext(&back, NULL);
    return EXCEPTION_CONTINUE_SEARCH;
}
static void test_self_context(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    unsigned char *sget = (unsigned char *)GetProcAddress(nt, "NtGetContextThread"), *sset = (unsigned char *)GetProcAddress(nt, "NtSetContextThread");
    CHECK(sget && sset);
    if (!sget || !sset) return;
    resume = 0; step_until = 0;
    context_roundtrip("ntdll's stubs", (ctx_fn)sget, (ctx_fn)sset, (ULONG_PTR)sget + 0x14);
    context_roundtrip("Zw names", (ctx_fn)GetProcAddress(nt, "ZwGetContextThread"), (ctx_fn)GetProcAddress(nt, "ZwSetContextThread"), 0);
    context_roundtrip("kernel32", k32_get, k32_set, 0);
    /* the program's own system calls: mov r10, rcx; mov eax, n; syscall; ret */
    unsigned char *raw = page + 0x400;
    static const unsigned char tpl[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    memcpy(raw, tpl, sizeof tpl); memcpy(raw + 4, sget + 4, 4);
    memcpy(raw + 16, tpl, sizeof tpl); memcpy(raw + 20, sset + 4, 4);
    FlushInstructionCache(GetCurrentProcess(), page, 4096);
    context_roundtrip("direct system calls", (ctx_fn)raw, (ctx_fn)(raw + 16), (ULONG_PTR)raw + 10);

    /* what must keep failing, or do nothing */
    NTSTATUS (WINAPI *set)(HANDLE, CONTEXT *) = (NTSTATUS (WINAPI *)(HANDLE, CONTEXT *))sset;
    static CONTEXT c;
    memset(&c, 0, sizeof c);
    CHECKX((DWORD)set(GetCurrentThread(), &c), 0);                      /* no part asked for */
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECKX((DWORD)set(GetCurrentThread(), &c), 0);                      /* the debug registers alone (all off) */
    c.ContextFlags = CONTEXT_CONTROL;
    CHECKX((DWORD)set(GetCurrentThread(), (CONTEXT *)((char *)&c + 8)), 0x80000002u);   /* STATUS_DATATYPE_MISALIGNMENT */
    CHECKX((DWORD)set(GetCurrentThread(), NULL), 0xC0000005u);
    CHECKX((DWORD)set((HANDLE)(ULONG_PTR)0x7FFFFFF0, &c), 0xC0000008u);
    HANDLE weak = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(weak != NULL);
    if (weak) {
        c.Rip = 1; c.Rsp = 1;   /* never applied */
        CHECKX((DWORD)set(weak, &c), 0xC0000022u);                      /* no THREAD_SET_CONTEXT: STATUS_ACCESS_DENIED */
        SetLastError(0);
        CHECK(!SetThreadContext(weak, &c) && GetLastError() == ERROR_ACCESS_DENIED);
        CloseHandle(weak);
    }
    /* a Rip that is no address (not canonical), set or continued to: the program's access violation { 0, -1 } at
     * that Rip (bug: a fault at the runtime's own iretq) */
    static volatile int which;
    void *bh = AddVectoredExceptionHandler(1, badrip_veh);
    for (which = 0; which < 2; which++) {
        badrip_hits = 0; phase = 0;
        RtlCaptureContext(&back);
        if (phase == 0) {
            phase = 1;
            c = back;
            c.ContextFlags = CONTEXT_CONTROL;
            c.Rip = BAD_RIP;
            if (which) ((NTSTATUS (WINAPI *)(CONTEXT *, BOOLEAN))GetProcAddress(nt, "NtContinue"))(&c, FALSE);
            else set(GetCurrentThread(), &c);
            CHECK(!"the thread went on after a context whose Rip is no address");
        } else CHECK(badrip_hits == 1);
    }
    RemoveVectoredExceptionHandler(bh);
    /* a real handle to itself works as the pseudo handle does */
    HANDLE self = OpenThread(THREAD_ALL_ACCESS, FALSE, GetCurrentThreadId());
    CHECK(self != NULL);
    if (self) {
        static CONTEXT g;
        static volatile int n;
        n = 0;
        g.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        CHECK(GetThreadContext(self, &g));
        n++;
        if (n == 1) CHECK(SetThreadContext(self, &g));
        CHECK(n == 1);
        CloseHandle(self);
    }
}
#endif

int main(void)
{
    page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!page) { printf("FAIL VirtualAlloc\n"); return 1; }
    void *h = AddVectoredExceptionHandler(1, veh);
    test_set_context_no_parts();
    test_int2d();
    test_soft_ints();
    test_other_traps();
#ifdef _WIN64
    test_tf_syscall();
    test_self_context();
#endif
    RemoveVectoredExceptionHandler(h);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("SEH_PARITY_577 OK\n");
    return 0;
}
