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
typedef BOOL (WINAPI *pInitializeContext_t)(PVOID, DWORD, PCONTEXT *, PDWORD);
typedef PVOID (WINAPI *pLocateXStateFeature_t)(PCONTEXT, DWORD, PDWORD);
typedef BOOL (WINAPI *pSetXStateFeaturesMask_t)(PCONTEXT, DWORD64);
typedef VOID (__cdecl *pFastFail_t)(unsigned int);

static pNtRaiseException_t pNtRaiseException;
static pNtContinue_t pNtContinue;
static pRtlRaiseException_t pRtlRaiseException;
static pRtlGetEnabledExtendedFeatures_t pRtlGetEnabledExtendedFeatures;
static pRtlUnwind_t pRtlUnwind;
static pInitializeContext_t pInitializeContext;
static pLocateXStateFeature_t pLocateXStateFeature;
static pSetXStateFeaturesMask_t pSetXStateFeaturesMask;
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
 * Child mode: "dbg_xstate" — verifies Finding 1(a)/(b)/(c) + Finding 2 under DEBUG_PROCESS + DBG_CONTINUE:
 *  (1) RtlRaiseException(0x5e5e4321) with live non-zero YMM0: debugger calls Get/SetThreadContext(CONTEXT_XSTATE)
 *      updating Rax/Eax and replies DBG_CONTINUE -> child verifies live YMM0 upper halves preserved & new Rax/Eax.
 *  (2) NtRaiseException(0x5e5e4322, xctx with Mask=0 INIT_STATE, TRUE) + DBG_CONTINUE -> YMM0 high half reset to 0.
 *  (3) NtRaiseException(0x5e5e4323, xctx with Mask=4 custom YMM 0x99999999, TRUE) + DBG_CONTINUE -> YMM0 high half == 0x99999999.
 * ========================================================================== */
static void run_ymm_transition(void *api_fn, void *arg1, void *arg2, void *arg3, int nargs,
                               CONTEXT *target_ctx, const uint32_t in_ymm[8], uint32_t out_ymm[8]);

static int child_dbg_xstate(void)
{
    uint32_t in_ymm[8]  = { 0x11111111u, 0x22222222u, 0x33333333u, 0x44444444u,
                            0x55555555u, 0x66666666u, 0x77777777u, 0x88888888u };
    uint32_t out_ymm[8] = { 0 };
    EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = 0x5e5e4321u;

#ifdef __x86_64__
    /* ULONG_PTR fn(void *rtl_raise, EXCEPTION_RECORD *rec, uint32_t *in_ymm, uint32_t *out_ymm) */
    static const BYTE stub[] = {
        0x53,                         /* push %rbx */
        0x48, 0x83, 0xec, 0x20,       /* sub $0x20,%rsp */
        0x4c, 0x89, 0xcb,             /* mov %r9,%rbx (save out_ymm) */
        0x48, 0x89, 0xc8,             /* mov %rcx,%rax (rtl_raise) */
        0x48, 0x89, 0xd1,             /* mov %rdx,%rcx (rec) */
        0xc4, 0xc1, 0x7c, 0x10, 0x00, /* vmovups (%r8),%ymm0 */
        0xff, 0xd0,                   /* call *%rax */
        0xc5, 0xfc, 0x11, 0x03,       /* vmovups %ymm0,(%rbx) */
        0x48, 0x83, 0xc4, 0x20,       /* add $0x20,%rsp */
        0x5b,                         /* pop %rbx */
        0xc3                          /* ret (returns %rax set by debugger) */
    };
#else
    static const BYTE stub[] = {
        0x53,                         /* push %ebx */
        0x8b, 0x44, 0x24, 0x08,       /* mov 8(%esp),%eax (rtl_raise) */
        0x8b, 0x4c, 0x24, 0x0c,       /* mov 12(%esp),%ecx (rec) */
        0x8b, 0x54, 0x24, 0x10,       /* mov 16(%esp),%edx (in_ymm) */
        0x8b, 0x5c, 0x24, 0x14,       /* mov 20(%esp),%ebx (out_ymm) */
        0x51,                         /* push %ecx (rec) */
        0xc5, 0xfc, 0x10, 0x02,       /* vmovups (%edx),%ymm0 */
        0xff, 0xd0,                   /* call *%eax */
        0xc5, 0xfc, 0x11, 0x03,       /* vmovups %ymm0,(%ebx) */
        0x5b,                         /* pop %ebx */
        0xc3                          /* ret (returns %eax set by debugger) */
    };
#endif
    memcpy(g_code_mem, stub, sizeof stub);
    FlushInstructionCache(GetCurrentProcess(), g_code_mem, sizeof stub);
    ULONG_PTR got_ax = ((ULONG_PTR (__cdecl *)(void *, EXCEPTION_RECORD *, uint32_t *, uint32_t *))(void *)g_code_mem)(
        (void *)pRtlRaiseException, &rec, in_ymm, out_ymm);
    if (got_ax != 0x13572468u) return 65;
    for (int i = 4; i < 8; i++)
        if (out_ymm[i] != in_ymm[i]) return 70 + i;

    /* Phase 2: NtRaiseException(0x5e5e4322, xctx with Mask=0 INIT_STATE, TRUE) + DBG_CONTINUE
     * must reset YMM upper halves to 0 (INIT_STATE) instead of keeping live in_ymm. */
    BYTE cbuf[4096];
    DWORD clen = sizeof cbuf;
    CONTEXT *xctx = NULL;
#ifdef __x86_64__
    DWORD xf = CONTEXT_FULL | CONTEXT_AMD64 | 0x40u;
#else
    DWORD xf = CONTEXT_FULL | CONTEXT_i386 | 0x40u;
#endif
    if (!pInitializeContext(cbuf, xf, &xctx, &clen) || !xctx) return 80;
    xctx->ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(GetCurrentThread(), xctx)) return 81;
    xctx->ContextFlags = xf;
    struct { LONG off; ULONG len; } *chunks = (void *)(xctx + 1);
    uint64_t *xs_hdr = (uint64_t *)((BYTE *)chunks + chunks[2].off);
    xs_hdr[0] = 0; /* Mask.AVX == 0 -> INIT_STATE */
    xs_hdr[1] = 0; /* uncompacted -> AVX covered */
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = 0x5e5e4322u;
    memset(out_ymm, 0xff, sizeof out_ymm);
    run_ymm_transition((void *)pNtRaiseException, &rec, xctx, (void *)(ULONG_PTR)1, 3,
                       xctx, in_ymm, out_ymm);
    for (int i = 4; i < 8; i++)
        if (out_ymm[i] != 0) return 90 + i;

    /* Phase 3: NtRaiseException(0x5e5e4323, xctx with Mask=4 active custom YMM, TRUE) + DBG_CONTINUE
     * must restore xctx's custom YMM upper halves (0x99999999). */
    xs_hdr[0] = 4; /* Mask.AVX == 1 -> Active */
    xs_hdr[1] = 0;
    uint32_t *xymm = (uint32_t *)((BYTE *)xs_hdr + 64);
    xymm[0] = xymm[1] = xymm[2] = xymm[3] = 0x99999999u;
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = 0x5e5e4323u;
    memset(out_ymm, 0, sizeof out_ymm);
    run_ymm_transition((void *)pNtRaiseException, &rec, xctx, (void *)(ULONG_PTR)1, 3,
                       xctx, in_ymm, out_ymm);
    for (int i = 4; i < 8; i++)
        if (out_ymm[i] != 0x99999999u) return 100 + i;
    return 0x43;
}

/* ==========================================================================
 * Test 1: __fastfail debugger second-chance delivery
 * ========================================================================== */
static void test_fastfail_debugger(const char *exe)
{
    static const struct { const char *mode; unsigned int code; int let_continue; } cases[] = {
        { "fastfail",     0x00000000u, 0 },
        { "fastfail",     0x00000002u, 0 },
        { "fastfail",     0xdeadbeefu, 1 },
        { "fastfail_crt", 0x00000005u, 0 },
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
                } else if (!cases[i].let_continue) {
                    TerminateProcess(pi.hProcess, 0);
                }
            }
            ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
            if (de.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
        }
        CHECK(got_ff, "fastfail[%zu] (%s %#x): did not receive STATUS_STACK_BUFFER_OVERRUN", i, cases[i].mode, cases[i].code);
        WaitForSingleObject(pi.hProcess, 5000);
        if (cases[i].let_continue) {
            DWORD exit_code = 0;
            GetExitCodeProcess(pi.hProcess, &exit_code);
            CHECK(exit_code == 0xC0000409u, "fastfail[%zu](DBG_CONTINUE): exit_code=%#lx want 0xC0000409", i, exit_code);
        }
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

/* ==========================================================================
 * Test 4b: Findings 1-3 XSTATE edge cases (NtContinue invalid CONTEXT_EX,
 * compacted CompactionMask without/with AVX bit 2, plain-CONTEXT NtRaiseException
 * preserving live YMM, and debugger Get/SetThreadContext(CONTEXT_XSTATE) + DBG_CONTINUE)
 * ========================================================================== */
static volatile int g_plain_raise_veh_hits;
static LONG CALLBACK plain_raise_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0x5e5e1234u)
        return EXCEPTION_CONTINUE_SEARCH;
    g_plain_raise_veh_hits++;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void run_ymm_transition(void *api_fn, void *arg1, void *arg2, void *arg3, int nargs,
                               CONTEXT *target_ctx, const uint32_t in_ymm[8], uint32_t out_ymm[8])
{
    /* Build a tiny RWX trampoline that:
     *   1) Saves callee-saved registers and stores resume address + stack ptr into target_ctx
     *   2) Loads in_ymm into %ymm0 with zero intervening host/compiler code
     *   3) Calls api_fn(arg1, arg2[, arg3])
     *   4) At resume:, stores %ymm0 into out_ymm and returns cleanly. */
#ifdef __x86_64__
    /* Offsets in CONTEXT (x64): Rbx=0x90, Rsp=0x98, Rbp=0xa0, Rsi=0xa8, Rdi=0xb0,
     * R12=0xd8, R13=0xe0, R14=0xe8, R15=0xf0, Rip=0xf8 */
    (void)nargs;
    static BYTE code[256];
    BYTE *p = code;
    /* Save all Win64 callee-saved GPRs (8 pushes + return addr = odd, sub $0x28 -> 16B aligned) */
    *p++ = 0x55; *p++ = 0x53; *p++ = 0x56; *p++ = 0x57;             /* push rbp,rbx,rsi,rdi */
    *p++ = 0x41; *p++ = 0x54; *p++ = 0x41; *p++ = 0x55;             /* push r12,r13 */
    *p++ = 0x41; *p++ = 0x56; *p++ = 0x41; *p++ = 0x57;             /* push r14,r15 */
    *p++ = 0x48; *p++ = 0x83; *p++ = 0xec; *p++ = 0x28;             /* sub $0x28,%rsp */
    /* movabs target_ctx, %rax */
    *p++ = 0x48; *p++ = 0xb8; memcpy(p, &target_ctx, 8); p += 8;
    /* store rbx,rsp,rbp,rsi,rdi,r12,r13,r14,r15 into target_ctx */
    *p++ = 0x48; *p++ = 0x89; *p++ = 0x98; { DWORD o = 0x90; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x48; *p++ = 0x89; *p++ = 0xa0; { DWORD o = 0x98; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x48; *p++ = 0x89; *p++ = 0xa8; { DWORD o = 0xa0; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x48; *p++ = 0x89; *p++ = 0xb0; { DWORD o = 0xa8; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x48; *p++ = 0x89; *p++ = 0xb8; { DWORD o = 0xb0; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x4c; *p++ = 0x89; *p++ = 0xa0; { DWORD o = 0xd8; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x4c; *p++ = 0x89; *p++ = 0xa8; { DWORD o = 0xe0; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x4c; *p++ = 0x89; *p++ = 0xb0; { DWORD o = 0xe8; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x4c; *p++ = 0x89; *p++ = 0xb8; { DWORD o = 0xf0; memcpy(p, &o, 4); p += 4; }
    /* movabs $resume_addr, %rcx; mov %rcx, 0xf8(%rax) */
    *p++ = 0x48; *p++ = 0xb9;
    size_t resume_patch = (size_t)(p - code);
    p += 8;
    *p++ = 0x48; *p++ = 0x89; *p++ = 0x88; { DWORD o = 0xf8; memcpy(p, &o, 4); p += 4; }
    /* Load args + in_ymm + call api_fn */
    *p++ = 0x48; *p++ = 0xb9; memcpy(p, &arg1, 8); p += 8;          /* movabs arg1,%rcx */
    *p++ = 0x48; *p++ = 0xba; memcpy(p, &arg2, 8); p += 8;          /* movabs arg2,%rdx */
    *p++ = 0x49; *p++ = 0xb8; memcpy(p, &arg3, 8); p += 8;          /* movabs arg3,%r8 */
    *p++ = 0x48; *p++ = 0xb8; memcpy(p, &in_ymm, 8); p += 8;        /* movabs in_ymm,%rax */
    *p++ = 0xc5; *p++ = 0xfc; *p++ = 0x10; *p++ = 0x00;             /* vmovups (%rax),%ymm0 */
    *p++ = 0x48; *p++ = 0xb8; memcpy(p, &api_fn, 8); p += 8;        /* movabs api_fn,%rax */
    *p++ = 0xff; *p++ = 0xd0;                                       /* call *%rax */
    /* resume: */
    ULONG64 resume_addr = (ULONG64)(ULONG_PTR)(g_code_mem + (p - code));
    memcpy(code + resume_patch, &resume_addr, 8);
    *p++ = 0x48; *p++ = 0xb8; memcpy(p, &out_ymm, 8); p += 8;       /* movabs out_ymm,%rax */
    *p++ = 0xc5; *p++ = 0xfc; *p++ = 0x11; *p++ = 0x00;             /* vmovups %ymm0,(%rax) */
    *p++ = 0x48; *p++ = 0x83; *p++ = 0xc4; *p++ = 0x28;             /* add $0x28,%rsp */
    *p++ = 0x41; *p++ = 0x5f; *p++ = 0x41; *p++ = 0x5e;             /* pop r15,r14 */
    *p++ = 0x41; *p++ = 0x5d; *p++ = 0x41; *p++ = 0x5c;             /* pop r13,r12 */
    *p++ = 0x5f; *p++ = 0x5e; *p++ = 0x5b; *p++ = 0x5d; *p++ = 0xc3;
    memcpy(g_code_mem, code, (size_t)(p - code));
    FlushInstructionCache(GetCurrentProcess(), g_code_mem, (size_t)(p - code));
    ((void (*)(void))(void *)g_code_mem)();
#else
    /* Offsets in CONTEXT (i386): Edi=0x9c, Esi=0xa0, Ebx=0xa4, Ebp=0xb4, Eip=0xb8, Esp=0xc4 */
    static BYTE code[128];
    BYTE *p = code;
    *p++ = 0x55; *p++ = 0x53; *p++ = 0x56; *p++ = 0x57; /* push ebp,ebx,esi,edi */
    /* mov target_ctx, %eax */
    *p++ = 0xb8; memcpy(p, &target_ctx, 4); p += 4;
    /* save edi,esi,ebx,ebp,esp into target_ctx */
    *p++ = 0x89; *p++ = 0xb8; { DWORD o = 0x9c; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x89; *p++ = 0xb0; { DWORD o = 0xa0; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x89; *p++ = 0x98; { DWORD o = 0xa4; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x89; *p++ = 0xa8; { DWORD o = 0xb4; memcpy(p, &o, 4); p += 4; }
    *p++ = 0x89; *p++ = 0xa0; { DWORD o = 0xc4; memcpy(p, &o, 4); p += 4; }
    /* mov $resume_addr, 0xb8(%eax) — patch after knowing offset */
    *p++ = 0xc7; *p++ = 0x80; { DWORD o = 0xb8; memcpy(p, &o, 4); p += 4; }
    size_t resume_patch = (size_t)(p - code);
    p += 4;
    if (nargs == 3) { *p++ = 0x68; memcpy(p, &arg3, 4); p += 4; }
    *p++ = 0x68; memcpy(p, &arg2, 4); p += 4;
    *p++ = 0x68; memcpy(p, &arg1, 4); p += 4;
    /* mov in_ymm, %eax; vmovups (%eax), %ymm0 */
    *p++ = 0xb8; memcpy(p, &in_ymm, 4); p += 4;
    *p++ = 0xc5; *p++ = 0xfc; *p++ = 0x10; *p++ = 0x00;
    /* mov api_fn, %eax; call *%eax */
    *p++ = 0xb8; memcpy(p, &api_fn, 4); p += 4;
    *p++ = 0xff; *p++ = 0xd0;
    /* resume: */
    DWORD resume_addr = (DWORD)(ULONG_PTR)(g_code_mem + (p - code));
    memcpy(code + resume_patch, &resume_addr, 4);
    /* mov out_ymm, %eax; vmovups %ymm0, (%eax) */
    *p++ = 0xb8; memcpy(p, &out_ymm, 4); p += 4;
    *p++ = 0xc5; *p++ = 0xfc; *p++ = 0x11; *p++ = 0x00;
    *p++ = 0x5f; *p++ = 0x5e; *p++ = 0x5b; *p++ = 0x5d; *p++ = 0xc3;
    memcpy(g_code_mem, code, (size_t)(p - code));
    FlushInstructionCache(GetCurrentProcess(), g_code_mem, (size_t)(p - code));
    ((void (*)(void))(void *)g_code_mem)();
#endif
}

static void test_xstate_edge_cases(const char *exe)
{
    if (!pRtlGetEnabledExtendedFeatures || !(pRtlGetEnabledExtendedFeatures(1ULL << 2) & (1ULL << 2)))
        return;

    const uint32_t live_pat[8] = { 0x10101010u, 0x20202020u, 0x30303030u, 0x40404040u,
                                   0x51525354u, 0x61626364u, 0x71727374u, 0x81828384u };
    uint32_t out_ymm[8];

    /* (a) Plain-CONTEXT NtRaiseException(..., TRUE) preserves live non-zero YMM across VEH */
    {
        CONTEXT plain;
        memset(&plain, 0, sizeof plain);
        plain.ContextFlags = CONTEXT_FULL;
        CHECK(GetThreadContext(GetCurrentThread(), &plain), "plain NtRaise: GetThreadContext failed");
        EXCEPTION_RECORD rec;
        memset(&rec, 0, sizeof rec);
        rec.ExceptionCode = 0x5e5e1234u;
        memset(out_ymm, 0, sizeof out_ymm);
        void *vh = AddVectoredExceptionHandler(TRUE, plain_raise_veh);
        g_plain_raise_veh_hits = 0;
        run_ymm_transition((void *)pNtRaiseException, &rec, &plain, (void *)(ULONG_PTR)1, 3,
                           &plain, live_pat, out_ymm);
        RemoveVectoredExceptionHandler(vh);
        CHECK(g_plain_raise_veh_hits == 1, "plain NtRaise: VEH hits=%d", g_plain_raise_veh_hits);
        for (int i = 4; i < 8; i++)
            CHECK(out_ymm[i] == live_pat[i],
                  "plain NtRaise: out_ymm[%d]=%#x want %#x (live YMM must be preserved)", i, out_ymm[i], live_pat[i]);
    }

    /* (b) Plain CONTEXT with CONTEXT_XSTATE bit set (NO valid CONTEXT_EX behind it) passed to NtContinue:
     * must NOT spuriously zero live YMM upper halves */
    {
        struct {
            CONTEXT ctx;
            BYTE garbage[512];
        } bad_buf;
        memset(&bad_buf, 0xaa, sizeof bad_buf);
        bad_buf.ctx.ContextFlags = CONTEXT_FULL;
        CHECK(GetThreadContext(GetCurrentThread(), &bad_buf.ctx), "bad XSTATE NtContinue: GetThreadContext failed");
#ifdef __x86_64__
        bad_buf.ctx.ContextFlags = CONTEXT_FULL | CONTEXT_AMD64 | 0x40u;
#else
        bad_buf.ctx.ContextFlags = CONTEXT_FULL | CONTEXT_i386 | 0x40u;
#endif
        memset(out_ymm, 0, sizeof out_ymm);
        run_ymm_transition((void *)pNtContinue, &bad_buf.ctx, (void *)0, NULL, 2,
                           &bad_buf.ctx, live_pat, out_ymm);
        for (int i = 4; i < 8; i++)
            CHECK(out_ymm[i] == live_pat[i],
                  "bad XSTATE NtContinue: out_ymm[%d]=%#x want %#x (invalid CONTEXT_EX must not zero YMM)",
                  i, out_ymm[i], live_pat[i]);
    }

    /* (c) Compacted CompactionMask without AVX bit 2 + Mask=0 -> preserves live YMM;
     * with AVX bit 2 + Mask=0 -> zeroes YMM upper half (INIT_STATE) */
    if (pInitializeContext && pLocateXStateFeature && pSetXStateFeaturesMask) {
        BYTE cbuf[4096];
        DWORD clen = sizeof cbuf;
        CONTEXT *xctx = NULL;
#ifdef __x86_64__
        DWORD want_flags = CONTEXT_FULL | CONTEXT_AMD64 | 0x40u;
#else
        DWORD want_flags = CONTEXT_FULL | CONTEXT_i386 | 0x40u;
#endif
        if (pInitializeContext(cbuf, want_flags, &xctx, &clen) && xctx) {
            xctx->ContextFlags = CONTEXT_FULL;
            CHECK(GetThreadContext(GetCurrentThread(), xctx), "compacted NtContinue: GetThreadContext failed");
            xctx->ContextFlags = want_flags;
            struct { LONG off; ULONG len; } *chunks = (void *)(xctx + 1);
            uint64_t *xs_hdr = (uint64_t *)((BYTE *)chunks + chunks[2].off);
            /* Compacted without bit 2 (only bit 5 = opmask): must NOT touch YMM */
            xs_hdr[0] = 0;
            xs_hdr[1] = 0x8000000000000000ULL | (1ULL << 5);
            memset(out_ymm, 0, sizeof out_ymm);
            run_ymm_transition((void *)pNtContinue, xctx, (void *)0, NULL, 2, xctx, live_pat, out_ymm);
            for (int i = 4; i < 8; i++)
                CHECK(out_ymm[i] == live_pat[i],
                      "compacted(no AVX) NtContinue: out_ymm[%d]=%#x want %#x", i, out_ymm[i], live_pat[i]);

            /* Compacted WITH bit 2 (AVX) + Mask=0: MUST zero YMM upper half to INIT_STATE */
            xs_hdr[0] = 0;
            xs_hdr[1] = 0x8000000000000000ULL | 4ULL;
            memset(out_ymm, 0xff, sizeof out_ymm);
            run_ymm_transition((void *)pNtContinue, xctx, (void *)0, NULL, 2, xctx, live_pat, out_ymm);
            for (int i = 4; i < 8; i++)
                CHECK(out_ymm[i] == 0,
                      "compacted(with AVX, Mask=0) NtContinue: out_ymm[%d]=%#x want 0", i, out_ymm[i]);
        }
    }

    /* (d) Debugger GetThreadContext/SetThreadContext(CONTEXT_XSTATE) + DBG_CONTINUE across all 3 XSTATE cases:
     * RtlRaiseException (live YMM preserved + dbg reg edit), NtRaiseException(INIT_STATE), NtRaiseException(Active) */
    if (pInitializeContext && pLocateXStateFeature && pSetXStateFeaturesMask) {
        char cmd[MAX_PATH + 32];
        snprintf(cmd, sizeof cmd, "\"%s\" dbg_xstate", exe);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_PROCESS, NULL, NULL, &si, &pi);
        CHECK(ok, "dbg_xstate: CreateProcessA failed (%lu)", GetLastError());
        if (ok) {
            int seen_exc1 = 0, seen_exc2 = 0, seen_exc3 = 0;
            DEBUG_EVENT de;
            while (WaitForDebugEvent(&de, 10000)) {
                DWORD cont = DBG_CONTINUE;
                if (de.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                    DWORD code = de.u.Exception.ExceptionRecord.ExceptionCode;
                    if (code == 0x5e5e4321u) {
                        seen_exc1++;
                        BYTE xbuf[4096];
                        DWORD xlen = sizeof xbuf;
                        CONTEXT *xctx = NULL;
#ifdef __x86_64__
                        DWORD xf = CONTEXT_FULL | CONTEXT_AMD64 | 0x40u;
#else
                        DWORD xf = CONTEXT_FULL | CONTEXT_i386 | 0x40u;
#endif
                        CHECK(pInitializeContext(xbuf, xf, &xctx, &xlen), "dbg_xstate: InitializeContext failed");
                        if (xctx) {
                            CHECK(pSetXStateFeaturesMask(xctx, 4ULL), "dbg_xstate: SetXStateFeaturesMask failed");
                            CHECK(GetThreadContext(pi.hThread, xctx), "dbg_xstate: GetThreadContext failed");
#ifdef __x86_64__
                            xctx->Rax = 0x13572468u;
#else
                            xctx->Eax = 0x13572468u;
#endif
                            CHECK(SetThreadContext(pi.hThread, xctx), "dbg_xstate: SetThreadContext failed");
                        }
                        cont = DBG_CONTINUE;
                    } else if (code == 0x5e5e4322u) {
                        seen_exc2++;
                        cont = DBG_CONTINUE;
                    } else if (code == 0x5e5e4323u) {
                        seen_exc3++;
                        cont = DBG_CONTINUE;
                    }
                }
                ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
                if (de.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
            }
            DWORD exit_code = 0;
            WaitForSingleObject(pi.hProcess, 5000);
            GetExitCodeProcess(pi.hProcess, &exit_code);
            CHECK(seen_exc1 == 1 && seen_exc2 == 1 && seen_exc3 == 1,
                  "dbg_xstate: seen exc1=%d exc2=%d exc3=%d", seen_exc1, seen_exc2, seen_exc3);
            CHECK(exit_code == 0x43u, "dbg_xstate: child exit=%#lx want 0x43", exit_code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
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
 * Test 6 (i386): RtlCaptureContext 16-bit segment stores & Win11 SegFs/SegGs
 * ========================================================================== */
static void test_i386_capture_segments(void)
{
    CONTEXT ctx;
    memset(&ctx, 0xcc, sizeof ctx);
    WORD cs = 0, ds = 0, es = 0, ss = 0;
    __asm__ volatile("movw %%cs,%0; movw %%ds,%1; movw %%es,%2; movw %%ss,%3"
                     : "=m"(cs), "=m"(ds), "=m"(es), "=m"(ss));
    RtlCaptureContext(&ctx);
    CHECK(ctx.SegCs == (0xcccc0000u | cs), "SegCs=%#08lx want %#08x", ctx.SegCs, 0xcccc0000u | cs);
    CHECK(ctx.SegDs == (0xcccc0000u | ds), "SegDs=%#08lx want %#08x", ctx.SegDs, 0xcccc0000u | ds);
    CHECK(ctx.SegEs == (0xcccc0000u | es), "SegEs=%#08lx want %#08x", ctx.SegEs, 0xcccc0000u | es);
    /* Win11 WOW64 reports TEB selector 0x53 and data selector 0x2b (commit c7b325adf), preserving upper 16 bits. */
    CHECK(ctx.SegFs == 0xcccc0053u, "SegFs=%#08lx want 0xcccc0053", ctx.SegFs);
    CHECK(ctx.SegGs == 0xcccc002bu, "SegGs=%#08lx want 0xcccc002b", ctx.SegGs);
    CHECK(ctx.SegSs == (0xcccc0000u | ss), "SegSs=%#08lx want %#08x", ctx.SegSs, 0xcccc0000u | ss);
}
#endif

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pNtRaiseException = (pNtRaiseException_t)GetProcAddress(nt, "NtRaiseException");
    pNtContinue = (pNtContinue_t)GetProcAddress(nt, "NtContinue");
    pRtlRaiseException = (pRtlRaiseException_t)GetProcAddress(nt, "RtlRaiseException");
    pRtlGetEnabledExtendedFeatures = (pRtlGetEnabledExtendedFeatures_t)GetProcAddress(nt, "RtlGetEnabledExtendedFeatures");
    pRtlUnwind = (pRtlUnwind_t)GetProcAddress(nt, "RtlUnwind");
    pKiUserExceptionDispatcher = (BYTE *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    pInitializeContext = (pInitializeContext_t)GetProcAddress(k32, "InitializeContext");
    pLocateXStateFeature = (pLocateXStateFeature_t)GetProcAddress(k32, "LocateXStateFeature");
    pSetXStateFeaturesMask = (pSetXStateFeaturesMask_t)GetProcAddress(k32, "SetXStateFeaturesMask");

    g_code_mem = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!g_code_mem) return 101;

    if (argc >= 3 && strcmp(argv[1], "fastfail") == 0)
        child_fastfail((unsigned int)strtoul(argv[2], NULL, 16), 0);
    if (argc >= 3 && strcmp(argv[1], "fastfail_crt") == 0)
        child_fastfail((unsigned int)strtoul(argv[2], NULL, 16), 1);
    if (argc >= 2 && strcmp(argv[1], "dbg_isolate") == 0)
        return child_dbg_isolate();
    if (argc >= 2 && strcmp(argv[1], "dbg_xstate") == 0)
        return child_dbg_xstate();

    CHECK(pNtRaiseException && pNtContinue && pRtlRaiseException && pKiUserExceptionDispatcher,
          "missing ntdll SEH exports");

    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);

    test_fastfail_debugger(exe);
    test_kued_routing();
    test_debugger_isolation(exe);
    test_xstate_init_reset();
    test_xstate_edge_cases(exe);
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
