/*
 * test_wave_ag_ntdll_seh_1439.c — Dual-arch regression tests for Wave AG SEH/exception Win11 parity:
 *   1. __fastfail (int 0x29 and msvcrt!__fastfail) second-chance debugger notification
 *   2. RtlRaiseException / NtRaiseException -> KiUserExceptionDispatcher routing, STATUS_BREAKPOINT IP fixup, x64 R12
 *   3. Debugger first-chance context isolation on RtlRaiseException (DBG_EXCEPTION_NOT_HANDLED)
 *   4. XSTATE AVX INIT_STATE reset on exception continuation and compacted CompactionMask handling
 *   5. i386 RtlUnwind context->Eax visibility and handler-mutated return value
 *   6. i386 RtlCaptureContext 16-bit segment stores preserving upper 16 bits and live %fs/%gs
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtRaiseException_t)(EXCEPTION_RECORD *, CONTEXT *, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtContinue_t)(CONTEXT *, BOOLEAN);
typedef VOID (WINAPI *pRtlRaiseException_t)(EXCEPTION_RECORD *);
typedef ULONG64 (WINAPI *pRtlGetEnabledExtendedFeatures_t)(ULONG64);
typedef VOID (WINAPI *pRtlUnwind_t)(PVOID, PVOID, PEXCEPTION_RECORD, PVOID);
typedef VOID (__cdecl *pFastFail_t)(unsigned int);

static pNtRaiseException_t pNtRaiseException;
static pNtContinue_t pNtContinue;
static pRtlRaiseException_t pRtlRaiseException;
static pRtlGetEnabledExtendedFeatures_t pRtlGetEnabledExtendedFeatures;
static pRtlUnwind_t pRtlUnwind;
static BYTE *pKiUserExceptionDispatcher;
static BYTE *g_code_mem;

/* ==========================================================================
 * Child modes: "fastfail <hex>" / "fastfail_crt <hex>" / "dbg_isolate"
 * ========================================================================== */
static void child_fastfail(unsigned int code, int via_crt)
{
    if (via_crt) {
        HMODULE crt = LoadLibraryA("msvcrt.dll");
        pFastFail_t ff = crt ? (pFastFail_t)GetProcAddress(crt, "__fastfail") : NULL;
        if (ff) ff(code);
        ExitProcess(99);
    }
#ifdef __x86_64__
    __asm__ volatile("int $0x29" : : "c"((uint64_t)code));
#else
    __asm__ volatile("int $0x29" : : "c"(code));
#endif
    ExitProcess(98);
}

static volatile int g_iso_hits;
static volatile DWORD g_iso_code;
static volatile ULONG_PTR g_iso_ip;
static volatile ULONG_PTR g_iso_ax;
static volatile DWORD g_iso_flags;
static volatile void *g_iso_addr;

static LONG CALLBACK iso_veh(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    CONTEXT *c = ep->ContextRecord;
    if (r->ExceptionCode != 0x12345u && r->ExceptionCode != EXCEPTION_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    g_iso_hits++;
    g_iso_code = r->ExceptionCode;
    g_iso_addr = r->ExceptionAddress;
    g_iso_flags = c->ContextFlags;
#ifdef __x86_64__
    g_iso_ip = (ULONG_PTR)c->Rip;
    g_iso_ax = (ULONG_PTR)c->Rax;
    if (r->ExceptionCode == EXCEPTION_BREAKPOINT && c->Rip == (ULONG_PTR)r->ExceptionAddress - 1)
        c->Rip += 1;
#else
    g_iso_ip = (ULONG_PTR)c->Eip;
    g_iso_ax = (ULONG_PTR)c->Eax;
    if (r->ExceptionCode == EXCEPTION_BREAKPOINT && c->Eip == (ULONG_PTR)r->ExceptionAddress - 1)
        c->Eip += 1;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static int child_dbg_isolate(void)
{
    void *vh = AddVectoredExceptionHandler(TRUE, iso_veh);
    if (!vh) return 10;

#ifdef __x86_64__
    /* sub $0x28,%rsp; mov %rdx,%rcx; call *%r8; nop; nop; add $0x28,%rsp; ret */
    static const BYTE thunk[] = {
        0x48, 0x83, 0xec, 0x28,
        0x49, 0x89, 0xc8,             /* mov %rcx,%r8  (arg1 = fn) */
        0x48, 0x89, 0xd1,             /* mov %rdx,%rcx (arg2 = rec) */
        0x41, 0xff, 0xd0,             /* call *%r8  -> ret at +0x0d */
        0x90, 0x90, 0x90,
        0x48, 0x83, 0xc4, 0x28,
        0xc3
    };
    const size_t ret_off = 0x0d;
#else
    /* mov 8(%esp),%eax; push %eax; mov 8(%esp),%eax; call *%eax; nop; nop; ret */
    static const BYTE thunk[] = {
        0x8b, 0x44, 0x24, 0x08,
        0x50,
        0x8b, 0x44, 0x24, 0x08,
        0xff, 0xd0,                   /* call *%eax -> ret at +0x0b */
        0x90, 0x90, 0x90,
        0xc3
    };
    const size_t ret_off = 0x0b;
#endif
    memcpy(g_code_mem, thunk, sizeof thunk);
    FlushInstructionCache(GetCurrentProcess(), g_code_mem, sizeof thunk);
    void (__cdecl *call_fn)(void *, EXCEPTION_RECORD *) = (void (__cdecl *)(void *, EXCEPTION_RECORD *))(void *)g_code_mem;
    ULONG_PTR expected_addr = (ULONG_PTR)(g_code_mem + ret_off);

    DWORD codes[2] = { 0x12345u, EXCEPTION_BREAKPOINT };
    for (int i = 0; i < 2; i++) {
        EXCEPTION_RECORD rec;
        memset(&rec, 0, sizeof rec);
        rec.ExceptionCode = codes[i];
        g_iso_hits = 0;
        g_iso_ip = 0;
        g_iso_ax = 0;
        g_iso_flags = 0;
        call_fn((void *)pRtlRaiseException, &rec);
        if (g_iso_hits != 1) { RemoveVectoredExceptionHandler(vh); return 20 + i; }
        if ((ULONG_PTR)g_iso_addr != expected_addr) { RemoveVectoredExceptionHandler(vh); return 30 + i; }
        ULONG_PTR want_ip = (codes[i] == EXCEPTION_BREAKPOINT) ? expected_addr - 1 : expected_addr;
        if (g_iso_ip != want_ip) { RemoveVectoredExceptionHandler(vh); return 40 + i; }
        if (g_iso_ax == (ULONG_PTR)0xf00f00f1u) { RemoveVectoredExceptionHandler(vh); return 50 + i; }
        if (g_iso_flags & 0xF8000000u) { RemoveVectoredExceptionHandler(vh); return 60 + i; }
    }
    RemoveVectoredExceptionHandler(vh);
    return 0x42;
}

/* ==========================================================================
 * Test 1: __fastfail debugger second-chance delivery
 * ========================================================================== */
static void test_fastfail_debugger(const char *exe)
{
    static const struct { const char *mode; unsigned int code; } cases[] = {
        { "fastfail",     0x00000000u },
        { "fastfail",     0x00000002u },
        { "fastfail",     0xdeadbeefu },
        { "fastfail_crt", 0x00000005u },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char cmd[MAX_PATH + 64];
        snprintf(cmd, sizeof cmd, "\"%s\" %s %x", exe, cases[i].mode, cases[i].code);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_PROCESS, NULL, NULL, &si, &pi);
        CHECK(ok, "fastfail[%zu]: CreateProcessA failed (%lu)", i, GetLastError());
        if (!ok) continue;

        BOOL got_ff = FALSE;
        DEBUG_EVENT de;
        while (WaitForDebugEvent(&de, 10000)) {
            DWORD cont = DBG_CONTINUE;
            if (de.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                const EXCEPTION_RECORD *r = &de.u.Exception.ExceptionRecord;
                if (r->ExceptionCode == 0xC0000409u) {
                    CHECK(!de.u.Exception.dwFirstChance, "fastfail[%zu]: must be second-chance", i);
                    CHECK((r->ExceptionFlags & EXCEPTION_NONCONTINUABLE) != 0, "fastfail[%zu]: must be noncontinuable", i);
                    CHECK(r->NumberParameters == 1, "fastfail[%zu]: NumberParameters=%lu want 1", i, r->NumberParameters);
                    if (r->NumberParameters >= 1)
                        CHECK(r->ExceptionInformation[0] == cases[i].code,
                              "fastfail[%zu]: info[0]=%#lx want %#x", i, (unsigned long)r->ExceptionInformation[0], cases[i].code);
                    got_ff = TRUE;
                }
                if (de.u.Exception.dwFirstChance) {
                    cont = DBG_EXCEPTION_NOT_HANDLED;
                } else {
                    TerminateProcess(pi.hProcess, 0);
                }
            }
            ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
            if (de.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
        }
        CHECK(got_ff, "fastfail[%zu] (%s %#x): did not receive STATUS_STACK_BUFFER_OVERRUN", i, cases[i].mode, cases[i].code);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* ==========================================================================
 * Test 2: KiUserExceptionDispatcher routing on RtlRaiseException / NtRaiseException
 * ========================================================================== */
static volatile int g_kued_hook_called;
static volatile ULONG_PTR g_kued_hook_ip;
static volatile void *g_kued_hook_exc_addr;
static volatile int g_kued_veh_hits;
#ifdef __x86_64__
static BYTE g_kued_saved[12];
static volatile ULONG64 g_kued_saved_r12;
static volatile ULONG64 g_kued_seen_p1home;

typedef struct {
    LONG Offset;
    ULONG Length;
} CHUNK_T;
typedef struct {
    CHUNK_T All;
    CHUNK_T Legacy;
    CHUNK_T XState;
    ULONG64 align;
} CTX_EX_T;
typedef struct {
    ULONG64 Rip, Cs, EFlags, Rsp, Ss;
} MACH_FRAME_T;

static void *WINAPI kued_hook64(EXCEPTION_RECORD *rec, CONTEXT *ctx)
{
    CTX_EX_T *xctx = (CTX_EX_T *)(ctx + 1);
    MACH_FRAME_T *mf = (MACH_FRAME_T *)(((ULONG_PTR)(rec + 1) + 0x0f) & ~(ULONG_PTR)0x0f);
    g_kued_hook_called++;
    g_kued_hook_ip = (ULONG_PTR)ctx->Rip;
    g_kued_hook_exc_addr = rec->ExceptionAddress;
    CHECK(((ULONG_PTR)ctx & 15) == 0, "kued64: unaligned ctx %p", (void *)ctx);
    CHECK(xctx->All.Offset == -(LONG)sizeof(CONTEXT), "kued64: All.Offset=%ld", xctx->All.Offset);
    CHECK(xctx->Legacy.Offset == -(LONG)sizeof(CONTEXT) && xctx->Legacy.Length == sizeof(CONTEXT),
          "kued64: Legacy=%ld/%lu", xctx->Legacy.Offset, xctx->Legacy.Length);
    CHECK((void *)(xctx + 1) == (void *)rec, "kued64: rec ptr mismatch %p vs %p", (void *)(xctx + 1), (void *)rec);
    CHECK(mf->Rip == ctx->Rip && mf->Rsp == ctx->Rsp, "kued64: machframe mismatch");
    memcpy(pKiUserExceptionDispatcher, g_kued_saved, sizeof g_kued_saved);
    FlushInstructionCache(GetCurrentProcess(), pKiUserExceptionDispatcher, sizeof g_kued_saved);
    return pKiUserExceptionDispatcher;
}

static LONG CALLBACK kued_veh64(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    CONTEXT *c = ep->ContextRecord;
    if (r->ExceptionCode == 0xceadbeefu) {
        g_kued_veh_hits++;
        g_kued_seen_p1home = c->P1Home;
        c->R12 = g_kued_saved_r12;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (r->ExceptionCode == EXCEPTION_BREAKPOINT) {
        g_kued_veh_hits++;
        if ((ULONG_PTR)r->ExceptionAddress == c->Rip + 1)
            c->Rip += 1;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static BYTE *get_peb_being_debugged_ptr(void)
{
    BYTE *peb = NULL;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    return peb + 2;
}

static void test_kued_routing(void)
{
    static BYTE tramp[] = {
        0x48, 0x89, 0xe2,                                   /* mov %rsp,%rdx */
        0x48, 0x8d, 0x8c, 0x24, 0xf0, 0x04, 0x00, 0x00,     /* lea 0x4f0(%rsp),%rcx */
        0x4c, 0x89, 0x22,                                   /* mov %r12,(%rdx) */
        0x48, 0xb8, 0,0,0,0,0,0,0,0,                        /* movabs hook,%rax */
        0xff, 0xd0,                                         /* call *%rax */
        0x48, 0x31, 0xc9,                                   /* xor %rcx,%rcx */
        0x48, 0x31, 0xd2,                                   /* xor %rdx,%rdx */
        0xff, 0xe0                                          /* jmp *%rax */
    };
    BYTE *tramp_mem = g_code_mem + 1024;
    void *hook_fn = (void *)kued_hook64;
    memcpy(tramp + 16, &hook_fn, 8);
    memcpy(tramp_mem, tramp, sizeof tramp);
    FlushInstructionCache(GetCurrentProcess(), tramp_mem, sizeof tramp);

    DWORD oldp = 0, tmp = 0;
    CHECK(VirtualProtect(pKiUserExceptionDispatcher, sizeof g_kued_saved, PAGE_EXECUTE_READWRITE, &oldp),
          "VirtualProtect(KUED) failed");
    memcpy(g_kued_saved, pKiUserExceptionDispatcher, sizeof g_kued_saved);

    BYTE patch[12];
    patch[0] = 0x48; patch[1] = 0xb8;
    memcpy(patch + 2, &tramp_mem, 8);
    patch[10] = 0xff; patch[11] = 0xe0;

    void *vh = AddVectoredExceptionHandler(TRUE, kued_veh64);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");

    /* (a) BeingDebugged == 0: RtlRaiseException stays in user mode (hook NOT called) */
    BYTE *bd = get_peb_being_debugged_ptr();
    BYTE orig_bd = *bd;
    *bd = 0;
    memcpy(pKiUserExceptionDispatcher, patch, sizeof patch);
    FlushInstructionCache(GetCurrentProcess(), pKiUserExceptionDispatcher, sizeof patch);
    g_kued_hook_called = 0; g_kued_veh_hits = 0;
    EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = EXCEPTION_BREAKPOINT;
    pRtlRaiseException(&rec);
    CHECK(g_kued_veh_hits == 1, "kued64(bd=0): VEH hits=%d", g_kued_veh_hits);
    CHECK(g_kued_hook_called == 0, "kued64(bd=0): hook should NOT be called (got %d)", g_kued_hook_called);

    /* (b) BeingDebugged == 1: RtlRaiseException goes through KUED and decrements Rip for breakpoint */
    *bd = 1;
    memcpy(pKiUserExceptionDispatcher, patch, sizeof patch);
    FlushInstructionCache(GetCurrentProcess(), pKiUserExceptionDispatcher, sizeof patch);
    g_kued_hook_called = 0; g_kued_veh_hits = 0; g_kued_hook_ip = 0; g_kued_hook_exc_addr = NULL;
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = EXCEPTION_BREAKPOINT;
    pRtlRaiseException(&rec);
    *bd = orig_bd;
    CHECK(g_kued_veh_hits == 1, "kued64(bd=1): VEH hits=%d", g_kued_veh_hits);
    CHECK(g_kued_hook_called == 1, "kued64(bd=1): hook WAS NOT called");
    CHECK((BYTE *)g_kued_hook_exc_addr == (BYTE *)g_kued_hook_ip + 1,
          "kued64(bd=1): exc_addr=%p vs hook_rip+1=%p", g_kued_hook_exc_addr, (BYTE *)g_kued_hook_ip + 1);

    /* (c) NtRaiseException(first_chance=TRUE): always routes through KUED with %r12 = ctx.R12 */
    CONTEXT ctx;
    volatile LONG pass = 0;
    InterlockedIncrement(&pass);
    RtlCaptureContext(&ctx);
    if (InterlockedIncrement(&pass) == 2) {
        memcpy(pKiUserExceptionDispatcher, patch, sizeof patch);
        FlushInstructionCache(GetCurrentProcess(), pKiUserExceptionDispatcher, sizeof patch);
        g_kued_hook_called = 0; g_kued_veh_hits = 0; g_kued_seen_p1home = 0;
        memset(&rec, 0, sizeof rec);
        rec.ExceptionCode = 0xceadbeefu;
        g_kued_saved_r12 = ctx.R12;
        ctx.R12 = 0xdeadbeeffeedcafeULL;
        __asm__ volatile("movq $0xdeadcafe, %%r12" : : : "r12");
        pNtRaiseException(&rec, &ctx, TRUE);
        CHECK(0, "NtRaiseException should not return");
    }
    CHECK(pass == 3, "kued64(NtRaiseException): pass=%ld want 3", pass);
    CHECK(g_kued_hook_called == 1, "kued64(NtRaiseException): hook not called");
    CHECK(g_kued_veh_hits == 1, "kued64(NtRaiseException): VEH hits=%d", g_kued_veh_hits);
    CHECK(g_kued_seen_p1home == 0xdeadbeeffeedcafeULL,
          "kued64(NtRaiseException): R12 via P1Home=%#llx", (unsigned long long)g_kued_seen_p1home);

    memcpy(pKiUserExceptionDispatcher, g_kued_saved, sizeof g_kued_saved);
    FlushInstructionCache(GetCurrentProcess(), pKiUserExceptionDispatcher, sizeof g_kued_saved);
    VirtualProtect(pKiUserExceptionDispatcher, sizeof g_kued_saved, oldp, &tmp);
    RemoveVectoredExceptionHandler(vh);
}
#else
static BYTE g_kued_saved[7];
static void *g_kued_hook_fn_ptr;

typedef struct {
    LONG Offset;
    ULONG Length;
} CHUNK_T;
typedef struct {
    CHUNK_T All;
    CHUNK_T Legacy;
    CHUNK_T XState;
} CTX_EX_T;

static void *__cdecl kued_hook32(EXCEPTION_RECORD *rec, CONTEXT *ctx)
{
    CTX_EX_T *xctx = (CTX_EX_T *)(ctx + 1);
    g_kued_hook_called++;
    g_kued_hook_ip = (ULONG_PTR)ctx->Eip;
    g_kued_hook_exc_addr = rec->ExceptionAddress;
    CHECK((char *)rec->ExceptionInformation <= (char *)ctx && (char *)(rec + 1) >= (char *)ctx,
          "kued32: bad rec/ctx layout %p/%p", (void *)rec, (void *)ctx);
    CHECK(xctx->All.Offset == -(LONG)sizeof(CONTEXT), "kued32: All.Offset=%ld", xctx->All.Offset);
    CHECK(xctx->Legacy.Offset == -(LONG)sizeof(CONTEXT) && xctx->Legacy.Length == sizeof(CONTEXT),
          "kued32: Legacy=%ld/%lu", xctx->Legacy.Offset, xctx->Legacy.Length);
    memcpy(pKiUserExceptionDispatcher, g_kued_saved, sizeof g_kued_saved);
    FlushInstructionCache(GetCurrentProcess(), pKiUserExceptionDispatcher, sizeof g_kued_saved);
    return pKiUserExceptionDispatcher;
}

static LONG CALLBACK kued_veh32(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    CONTEXT *c = ep->ContextRecord;
    if (r->ExceptionCode == EXCEPTION_BREAKPOINT) {
        g_kued_veh_hits++;
        if ((ULONG_PTR)r->ExceptionAddress == c->Eip + 1)
            c->Eip += 1;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_kued_routing(void)
{
    static BYTE tramp[] = {
        0xff, 0x15, 0,0,0,0,    /* call *g_kued_hook_fn_ptr */
        0xff, 0xe0              /* jmp *%eax */
    };
    g_kued_hook_fn_ptr = (void *)kued_hook32;
    void *ptr_addr = (void *)&g_kued_hook_fn_ptr;
    memcpy(tramp + 2, &ptr_addr, 4);
    BYTE *tramp_mem = g_code_mem + 1024;
    memcpy(tramp_mem, tramp, sizeof tramp);
    FlushInstructionCache(GetCurrentProcess(), tramp_mem, sizeof tramp);

    DWORD oldp = 0, tmp = 0;
    CHECK(VirtualProtect(pKiUserExceptionDispatcher, sizeof g_kued_saved, PAGE_EXECUTE_READWRITE, &oldp),
          "VirtualProtect(KUED32) failed");
    memcpy(g_kued_saved, pKiUserExceptionDispatcher, sizeof g_kued_saved);

    BYTE patch[7];
    patch[0] = 0xb8;
    memcpy(patch + 1, &tramp_mem, 4);
    patch[5] = 0xff; patch[6] = 0xe0;

    void *vh = AddVectoredExceptionHandler(TRUE, kued_veh32);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");

    /* On i386, RtlRaiseException always routes through KUED and decrements Eip for breakpoint */
    memcpy(pKiUserExceptionDispatcher, patch, sizeof patch);
    FlushInstructionCache(GetCurrentProcess(), pKiUserExceptionDispatcher, sizeof patch);
    g_kued_hook_called = 0; g_kued_veh_hits = 0; g_kued_hook_ip = 0; g_kued_hook_exc_addr = NULL;
    EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = EXCEPTION_BREAKPOINT;
    pRtlRaiseException(&rec);
    CHECK(g_kued_veh_hits == 1, "kued32: VEH hits=%d", g_kued_veh_hits);
    CHECK(g_kued_hook_called == 1, "kued32: hook was NOT called");
    CHECK((BYTE *)g_kued_hook_exc_addr == (BYTE *)g_kued_hook_ip + 1,
          "kued32: exc_addr=%p vs hook_eip+1=%p", g_kued_hook_exc_addr, (BYTE *)g_kued_hook_ip + 1);

    memcpy(pKiUserExceptionDispatcher, g_kued_saved, sizeof g_kued_saved);
    FlushInstructionCache(GetCurrentProcess(), pKiUserExceptionDispatcher, sizeof g_kued_saved);
    VirtualProtect(pKiUserExceptionDispatcher, sizeof g_kued_saved, oldp, &tmp);
    RemoveVectoredExceptionHandler(vh);
}
#endif

/* ==========================================================================
 * Test 3: Debugger first-chance context isolation on RtlRaiseException
 * ========================================================================== */
static void test_debugger_isolation(const char *exe)
{
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" dbg_isolate", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "dbg_isolate: CreateProcessA failed (%lu)", GetLastError());
    if (!ok) return;

    int exc_count = 0;
    int seen_custom = 0, seen_bp = 0;
    DEBUG_EVENT de;
    while (WaitForDebugEvent(&de, 10000)) {
        DWORD cont = DBG_CONTINUE;
        if (de.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            exc_count++;
            DWORD code = de.u.Exception.ExceptionRecord.ExceptionCode;
            if (exc_count > 1 && (code == 0x12345u || code == EXCEPTION_BREAKPOINT)) {
                if (code == 0x12345u) seen_custom++;
                else seen_bp++;
                CONTEXT c;
                memset(&c, 0, sizeof c);
                c.ContextFlags = CONTEXT_FULL | 0x40000000u; /* CONTEXT_EXCEPTION_REQUEST */
                CHECK(GetThreadContext(pi.hThread, &c), "dbg_isolate: GetThreadContext failed");
#ifdef __x86_64__
                CHECK((void *)c.Rip == de.u.Exception.ExceptionRecord.ExceptionAddress,
                      "dbg_isolate: first-chance Rip=%p != ExcAddr=%p", (void *)c.Rip, de.u.Exception.ExceptionRecord.ExceptionAddress);
                c.Rip += 2;
                c.Rax = 0xf00f00f1u;
#else
                CHECK((void *)(ULONG_PTR)c.Eip == de.u.Exception.ExceptionRecord.ExceptionAddress,
                      "dbg_isolate: first-chance Eip=%p != ExcAddr=%p", (void *)(ULONG_PTR)c.Eip, de.u.Exception.ExceptionRecord.ExceptionAddress);
                c.Eip += 2;
                c.Eax = 0xf00f00f1u;
#endif
                CHECK(SetThreadContext(pi.hThread, &c), "dbg_isolate: SetThreadContext failed");
                cont = DBG_EXCEPTION_NOT_HANDLED;
            }
        }
        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
        if (de.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
    }
    DWORD exit_code = 0;
    WaitForSingleObject(pi.hProcess, 5000);
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CHECK(seen_custom == 1 && seen_bp == 1, "dbg_isolate: seen custom=%d bp=%d", seen_custom, seen_bp);
    CHECK(exit_code == 0x42u, "dbg_isolate: child exit=%#lx (want 0x42)", exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ==========================================================================
 * Test 4: XSTATE AVX INIT_STATE reset on exception continuation
 * ========================================================================== */
static const uint32_t g_spoil_ctx[8]  = { 0x11, 0x21, 0x31, 0x41, 0x51, 0x61, 0x71, 0x81 };
static const uint32_t g_spoil_live[8] = { 0x15, 0x25, 0x35, 0x45, 0x55, 0x65, 0x75, 0x85 };
static volatile int g_xs_veh_hits;

static LONG CALLBACK xstate_reset_veh(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    CONTEXT *c = ep->ContextRecord;
    if (r->ExceptionCode != EXCEPTION_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    g_xs_veh_hits++;
#ifdef __x86_64__
    const DWORD xs_flag = CONTEXT_AMD64 | 0x40u;
#else
    const DWORD xs_flag = CONTEXT_i386 | 0x40u;
#endif
    CHECK((c->ContextFlags & xs_flag) == xs_flag, "xstate_veh: ContextFlags=%#lx missing CONTEXT_XSTATE", c->ContextFlags);
    if ((c->ContextFlags & xs_flag) == xs_flag) {
        struct { LONG off; ULONG len; } *chunks = (void *)(c + 1);
        uint64_t *xs_hdr = (uint64_t *)((BYTE *)chunks + chunks[2].off);
        xs_hdr[0] = 0; /* clear Mask -> AVX INIT_STATE */
        memcpy((BYTE *)xs_hdr + 64, g_spoil_ctx + 4, 16);
    }
    /* Spoil live YMM0 with non-zero upper half; restore must zero it back to INIT_STATE */
    __asm__ volatile("vmovups (%0), %%ymm0" : : "r"(g_spoil_live));
#ifdef __x86_64__
    c->Rip += 1;
#else
    c->Eip += 1;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void test_xstate_init_reset(void)
{
    if (!pRtlGetEnabledExtendedFeatures || !(pRtlGetEnabledExtendedFeatures(1ULL << 2) & (1ULL << 2)))
        return;

#ifdef __x86_64__
    /* movabs $data,%rax; vzeroupper; xorps %xmm0,%xmm0; int3; vmovups %ymm0,(%rax); ret */
    static BYTE stub[] = {
        0x48, 0xb8, 0,0,0,0,0,0,0,0,
        0xc5, 0xf8, 0x77,
        0x0f, 0x57, 0xc0,
        0xcc,
        0xc5, 0xfc, 0x11, 0x00,
        0xc3
    };
    const size_t data_off = 2;
#else
    static BYTE stub[] = {
        0xb8, 0,0,0,0,
        0xc5, 0xf8, 0x77,
        0x0f, 0x57, 0xc0,
        0xcc,
        0xc5, 0xfc, 0x11, 0x00,
        0xc3
    };
    const size_t data_off = 1;
#endif
    uint32_t data[8];
    memset(data, 0xff, sizeof data);
    void *data_ptr = data;
    memcpy(stub + data_off, &data_ptr, sizeof data_ptr);
    memcpy(g_code_mem, stub, sizeof stub);
    FlushInstructionCache(GetCurrentProcess(), g_code_mem, sizeof stub);

    void *vh = AddVectoredExceptionHandler(TRUE, xstate_reset_veh);
    CHECK(vh != NULL, "xstate: AddVectoredExceptionHandler failed");
    g_xs_veh_hits = 0;
    ((void (__cdecl *)(void))(void *)g_code_mem)();
    RemoveVectoredExceptionHandler(vh);

    CHECK(g_xs_veh_hits == 1, "xstate: VEH hits=%d", g_xs_veh_hits);
    for (int i = 0; i < 8; i++)
        CHECK(data[i] == 0, "xstate: data[%d]=%#x want 0 (AVX INIT_STATE)", i, data[i]);
}

#ifndef __x86_64__
/* ==========================================================================
 * Test 5 (i386): RtlUnwind context->Eax visibility and handler mutation
 * ========================================================================== */
typedef struct _EXC_REG {
    struct _EXC_REG *Prev;
    void *Handler;
} EXC_REG;

static volatile DWORD g_unwind_seen_eax;
static DWORD __cdecl test_unwind_handler(EXCEPTION_RECORD *rec, EXC_REG *frame, CONTEXT *ctx, EXC_REG **disp)
{
    (void)rec; (void)frame; (void)disp;
    g_unwind_seen_eax = ctx->Eax;
    ctx->Eax += 1;
    return 1; /* ExceptionContinueSearch */
}

static void test_i386_rtl_unwind_eax(void)
{
    static const BYTE call_unwind[] = {
        0x55, 0x53, 0x56, 0x57,
        0xe8, 0x00, 0x00, 0x00, 0x00,
        0x58,
        0x05, 0x1e, 0x00, 0x00, 0x00,
        0xff, 0x74, 0x24, 0x20,
        0xff, 0x74, 0x24, 0x20,
        0x50,
        0xff, 0x74, 0x24, 0x24,
        0x8b, 0x44, 0x24, 0x24,
        0xff, 0xd0,
        0x5f, 0x5e, 0x5b, 0x5d,
        0xc3, 0xcc
    };
    memcpy(g_code_mem, call_unwind, sizeof call_unwind);
    FlushInstructionCache(GetCurrentProcess(), g_code_mem, sizeof call_unwind);
    DWORD (__cdecl *fn)(void *, EXC_REG *, EXCEPTION_RECORD *, DWORD) =
        (DWORD (__cdecl *)(void *, EXC_REG *, EXCEPTION_RECORD *, DWORD))(void *)g_code_mem;

    EXC_REG frames[2];
    EXC_REG *orig;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(orig));
    frames[1].Handler = (void *)test_unwind_handler;
    frames[1].Prev = orig;
    frames[0].Handler = (void *)test_unwind_handler;
    frames[0].Prev = &frames[1];
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&frames[0]));

    g_unwind_seen_eax = 0;
    DWORD r1 = fn((void *)pRtlUnwind, &frames[0], NULL, 0xDEAD0000u);
    CHECK(r1 == 0xDEAD0000u, "i386 RtlUnwind(same frame): ret=%#lx want 0xDEAD0000", r1);
    CHECK(g_unwind_seen_eax == 0, "i386 RtlUnwind(same frame): handler should not run");

    DWORD r2 = fn((void *)pRtlUnwind, &frames[1], NULL, 0xDEAD0000u);
    CHECK(g_unwind_seen_eax == 0xDEAD0000u, "i386 RtlUnwind: handler saw Eax=%#lx want 0xDEAD0000", g_unwind_seen_eax);
    CHECK(r2 == 0xDEAD0001u, "i386 RtlUnwind: ret=%#lx want 0xDEAD0001", r2);

    __asm__ volatile("movl %0, %%fs:0" : : "r"(orig));
}

/* ==========================================================================
 * Test 6 (i386): RtlCaptureContext 16-bit segment stores & live %fs/%gs
 * ========================================================================== */
static void test_i386_capture_segments(void)
{
    CONTEXT ctx;
    memset(&ctx, 0xcc, sizeof ctx);
    WORD cs = 0, ds = 0, es = 0, fs = 0, gs = 0, ss = 0;
    __asm__ volatile("movw %%cs,%0; movw %%ds,%1; movw %%es,%2; movw %%fs,%3; movw %%gs,%4; movw %%ss,%5"
                     : "=m"(cs), "=m"(ds), "=m"(es), "=m"(fs), "=m"(gs), "=m"(ss));
    RtlCaptureContext(&ctx);
    CHECK(ctx.SegCs == (0xcccc0000u | cs), "SegCs=%#08lx want %#08x", ctx.SegCs, 0xcccc0000u | cs);
    CHECK(ctx.SegDs == (0xcccc0000u | ds), "SegDs=%#08lx want %#08x", ctx.SegDs, 0xcccc0000u | ds);
    CHECK(ctx.SegEs == (0xcccc0000u | es), "SegEs=%#08lx want %#08x", ctx.SegEs, 0xcccc0000u | es);
    CHECK(ctx.SegFs == (0xcccc0000u | fs), "SegFs=%#08lx want %#08x", ctx.SegFs, 0xcccc0000u | fs);
    CHECK(ctx.SegGs == (0xcccc0000u | gs), "SegGs=%#08lx want %#08x", ctx.SegGs, 0xcccc0000u | gs);
    CHECK(ctx.SegSs == (0xcccc0000u | ss), "SegSs=%#08lx want %#08x", ctx.SegSs, 0xcccc0000u | ss);
}
#endif

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtRaiseException = (pNtRaiseException_t)GetProcAddress(nt, "NtRaiseException");
    pNtContinue = (pNtContinue_t)GetProcAddress(nt, "NtContinue");
    pRtlRaiseException = (pRtlRaiseException_t)GetProcAddress(nt, "RtlRaiseException");
    pRtlGetEnabledExtendedFeatures = (pRtlGetEnabledExtendedFeatures_t)GetProcAddress(nt, "RtlGetEnabledExtendedFeatures");
    pRtlUnwind = (pRtlUnwind_t)GetProcAddress(nt, "RtlUnwind");
    pKiUserExceptionDispatcher = (BYTE *)GetProcAddress(nt, "KiUserExceptionDispatcher");

    g_code_mem = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!g_code_mem) return 101;

    if (argc >= 3 && strcmp(argv[1], "fastfail") == 0)
        child_fastfail((unsigned int)strtoul(argv[2], NULL, 16), 0);
    if (argc >= 3 && strcmp(argv[1], "fastfail_crt") == 0)
        child_fastfail((unsigned int)strtoul(argv[2], NULL, 16), 1);
    if (argc >= 2 && strcmp(argv[1], "dbg_isolate") == 0)
        return child_dbg_isolate();

    CHECK(pNtRaiseException && pNtContinue && pRtlRaiseException && pKiUserExceptionDispatcher,
          "missing ntdll SEH exports");

    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);

    test_fastfail_debugger(exe);
    test_kued_routing();
    test_debugger_isolation(exe);
    test_xstate_init_reset();
#ifndef __x86_64__
    test_i386_rtl_unwind_eax();
    test_i386_capture_segments();
#endif

    VirtualFree(g_code_mem, 0, MEM_RELEASE);
    if (g_fail) {
        printf("TEST_WAVE_AG_NTDLL_SEH_1439 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_AG_NTDLL_SEH_1439 OK\n");
    return 0;
}
