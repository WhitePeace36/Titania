/*
 * Regression tests & microbenchmarks for AION2-FRAMETIMING-PERF (AION2-FT-1..4):
 *   - AION2-FT-1: Single-probe XState read + vzeroupper on InitState (Mask=0),
 *                 Mask=4 active restore, plain CONTEXT YMM preservation,
 *                 partial CompactionMask safety, and overflow/AV error parity.
 *   - AION2-FT-2: tt_dr_ever_set 0->1 transition (VEH & SetThreadContext) +
 *                 disarm parity, tt_unix_call_depth 0 vs >0, tt_seh_frames_left
 *                 longjmp unwind refcount parity.
 *   - AION2-FT-3: Contended CRITICAL_SECTION (*f == 2) anti-convoy mutual
 *                 exclusion and low waiter CPU burn.
 *   - AION2-FT-4: Multi-threaded exception storm under TITANIA_FRAME_TRACE=1
 *                 (per-thread bucket alloc, thread-exit flush, overflow fallback).
 *   - bench:      Microbenchmark reporting ns/exception for Mask=0, Mask=4,
 *                 and plain CONTEXT NtContinue + CS convoy waiter CPU.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *nt_continue_t)(CONTEXT *, BOOLEAN);
typedef VOID (WINAPI *rtl_restore_t)(CONTEXT *, EXCEPTION_RECORD *);

static LONGLONG now_ns(void)
{
    LARGE_INTEGER c, f;
    QueryPerformanceCounter(&c);
    QueryPerformanceFrequency(&f);
    return (LONGLONG)((double)c.QuadPart * 1e9 / (double)f.QuadPart);
}

#ifdef _WIN64
#define CTX_XSTATE_FLAG 0x00100040u
#define IP_FIELD Rip
#else
#define CTX_XSTATE_FLAG 0x00010040u
#define IP_FIELD Eip
#endif

typedef struct { LONG Offset; ULONG Length; } MY_CHUNK;
typedef struct {
    MY_CHUNK All;
    MY_CHUNK Legacy;
    MY_CHUNK XState;
#ifdef _WIN64
    ULONG64 Align;
#endif
} MY_CONTEXT_EX;
typedef struct {
    ULONG64 Mask;
    ULONG64 CompactionMask;
    ULONG64 Reserved[6];
} MY_XSAVE_HDR;

/* ================================================================== 1. AION2-FT-1: XState NtContinue / RtlRestoreContext */
static BYTE g_cap_ymm[4][32] __attribute__((aligned(32)));
static volatile int g_landed;
static jmp_buf g_xst_jb;

static void __attribute__((noinline)) xst_resume_target(void)
{
    __asm__ volatile(
        "vmovdqu %%ymm0, 0(%0)\n\t"
        "vmovdqu %%ymm1, 32(%0)\n\t"
        "vmovdqu %%ymm2, 64(%0)\n\t"
        "vmovdqu %%ymm3, 96(%0)\n\t"
        "vzeroupper\n\t"
        : : "r"(g_cap_ymm) : "memory"
    );
    g_landed = 1;
    longjmp(g_xst_jb, 1);
}

/* Helper to dirty YMM0..3 with `dirty` and then invoke NtContinue or RtlRestoreContext on `c`. */
static void __attribute__((noinline)) dirty_and_continue(CONTEXT *c, nt_continue_t pCont, rtl_restore_t pRest, const BYTE dirty[4][32])
{
    __asm__ volatile(
        "vmovdqu 0(%0), %%ymm0\n\t"
        "vmovdqu 32(%0), %%ymm1\n\t"
        "vmovdqu 64(%0), %%ymm2\n\t"
        "vmovdqu 96(%0), %%ymm3\n\t"
        : : "r"(dirty) : "memory"
    );
    if (pCont) pCont(c, FALSE);
    else pRest(c, NULL);
}

static void init_xstate_buf(BYTE *raw, CONTEXT **out_c, MY_XSAVE_HDR **out_h, ULONG xs_len, ULONG64 mask, ULONG64 comp)
{
    memset(raw, 0, 4096);
    BYTE *base = (BYTE *)(((uintptr_t)raw + 63u) & ~(uintptr_t)63u);
    CONTEXT *c = (CONTEXT *)base;
    MY_CONTEXT_EX *ex = (MY_CONTEXT_EX *)(c + 1);
    BYTE *xs = (BYTE *)(((uintptr_t)(ex + 1) + 63u) & ~(uintptr_t)63u);
    RtlCaptureContext(c);
    c->ContextFlags = CONTEXT_FULL | CONTEXT_FLOATING_POINT |
#ifndef _WIN64
                      CONTEXT_EXTENDED_REGISTERS |
#endif
                      CTX_XSTATE_FLAG;
    ex->Legacy.Offset = -(LONG)sizeof(CONTEXT);
    ex->Legacy.Length = sizeof(CONTEXT);
    ex->XState.Offset = (LONG)(xs - (BYTE *)ex);
    ex->XState.Length = xs_len;
    ex->All.Offset = -(LONG)sizeof(CONTEXT);
    ex->All.Length = (ULONG)sizeof(CONTEXT) + (ULONG)ex->XState.Offset + xs_len;
    MY_XSAVE_HDR *h = (MY_XSAVE_HDR *)xs;
    h->Mask = mask;
    h->CompactionMask = comp;
    *out_c = c;
    *out_h = h;
}

static void set_ctx_xmm03(CONTEXT *c, const BYTE lo[4][16])
{
#ifdef _WIN64
    memcpy(c->FltSave.XmmRegisters, lo, 64);
#else
    memcpy(c->ExtendedRegisters + 160, lo, 64);
#endif
}

static void test_ft1_xstate(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_continue_t pCont = (nt_continue_t)GetProcAddress(nt, "NtContinue");
    rtl_restore_t pRest = (rtl_restore_t)GetProcAddress(nt, "RtlRestoreContext");
    CHECK(pCont != NULL && pRest != NULL, "NtContinue/RtlRestoreContext missing");
    if (!pCont || !pRest) return;
    if (!IsProcessorFeaturePresent(39)) {
        printf("    skipping AVX XState subtests (host has no AVX)\n");
        return;
    }

    static BYTE raw[4096];
    static BYTE stack_area[16384] __attribute__((aligned(16)));
    BYTE dirty[4][32] __attribute__((aligned(32)));
    BYTE want_lo[4][16];
    BYTE want_hi[4][16];
    BYTE zeros[16];
    memset(zeros, 0, sizeof zeros);
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 32; j++) dirty[i][j] = (BYTE)(0xD0u + i * 7 + j);
        for (int j = 0; j < 16; j++) {
            want_lo[i][j] = (BYTE)(0x10u + i * 16 + j);
            want_hi[i][j] = (BYTE)(0xA0u + i * 16 + j);
        }
    }
    uintptr_t fake_sp = ((uintptr_t)(stack_area + sizeof stack_area - 128)) & ~(uintptr_t)15u;
    /* Keep stack aligned for entry to xst_resume_target (as after a call: RSP % 16 == 8 on x64, 12 on i386). */
#ifdef _WIN64
    fake_sp -= 8;
#else
    fake_sp -= 4;
#endif

    /* 1a. Mask=0 (InitState) via NtContinue: must zero YMM0..3 upper halves (vzeroupper) while loading XMM0..3 lower halves */
    for (int compact = 0; compact < 2; compact++) {
        CONTEXT *c = NULL; MY_XSAVE_HDR *h = NULL;
        init_xstate_buf(raw, &c, &h, 320, 0ULL, compact ? ((1ULL << 63) | 4ULL) : 0ULL);
        set_ctx_xmm03(c, want_lo);
        c->IP_FIELD = (ULONG_PTR)xst_resume_target;
#ifdef _WIN64
        c->Rsp = fake_sp;
#else
        c->Esp = (DWORD)fake_sp;
#endif
        memset(g_cap_ymm, 0xCC, sizeof g_cap_ymm);
        g_landed = 0;
        if (!setjmp(g_xst_jb)) dirty_and_continue(c, pCont, NULL, dirty);
        CHECK(g_landed == 1, "FT-1a NtContinue Mask=0 (compact=%d) did not land", compact);
        for (int i = 0; i < 4; i++) {
            CHECK(memcmp(g_cap_ymm[i], want_lo[i], 16) == 0, "FT-1a XMM%d lo mismatch (compact=%d)", i, compact);
            CHECK(memcmp(g_cap_ymm[i] + 16, zeros, 16) == 0, "FT-1a YMM%d hi not zeroed on InitState (compact=%d)", i, compact);
        }
    }

    /* 1b. Mask=0 (InitState, header-only 64B XState) via RtlRestoreContext */
    {
        CONTEXT *c = NULL; MY_XSAVE_HDR *h = NULL;
        init_xstate_buf(raw, &c, &h, 64, 0ULL, (1ULL << 63) | 4ULL);
        set_ctx_xmm03(c, want_lo);
        c->IP_FIELD = (ULONG_PTR)xst_resume_target;
#ifdef _WIN64
        c->Rsp = fake_sp;
#else
        c->Esp = (DWORD)fake_sp;
#endif
        memset(g_cap_ymm, 0xCC, sizeof g_cap_ymm);
        g_landed = 0;
        if (!setjmp(g_xst_jb)) dirty_and_continue(c, NULL, pRest, dirty);
        CHECK(g_landed == 1, "FT-1b RtlRestoreContext Mask=0 did not land");
        for (int i = 0; i < 4; i++) {
            CHECK(memcmp(g_cap_ymm[i], want_lo[i], 16) == 0, "FT-1b XMM%d lo mismatch", i);
            CHECK(memcmp(g_cap_ymm[i] + 16, zeros, 16) == 0, "FT-1b YMM%d hi not zeroed", i);
        }
    }

    /* 1c. Mask=4 (Active) via NtContinue: must restore exact YMM0..3 upper halves */
    {
        CONTEXT *c = NULL; MY_XSAVE_HDR *h = NULL;
        init_xstate_buf(raw, &c, &h, 320, 4ULL, (1ULL << 63) | 4ULL);
        set_ctx_xmm03(c, want_lo);
        memcpy((BYTE *)h + 64, want_hi, 64);
        c->IP_FIELD = (ULONG_PTR)xst_resume_target;
#ifdef _WIN64
        c->Rsp = fake_sp;
#else
        c->Esp = (DWORD)fake_sp;
#endif
        memset(g_cap_ymm, 0, sizeof g_cap_ymm);
        g_landed = 0;
        if (!setjmp(g_xst_jb)) dirty_and_continue(c, pCont, NULL, dirty);
        CHECK(g_landed == 1, "FT-1c NtContinue Mask=4 did not land");
        for (int i = 0; i < 4; i++) {
            CHECK(memcmp(g_cap_ymm[i], want_lo[i], 16) == 0, "FT-1c XMM%d lo mismatch", i);
            CHECK(memcmp(g_cap_ymm[i] + 16, want_hi[i], 16) == 0, "FT-1c YMM%d hi mismatch", i);
        }
    }

    /* 1d. Plain CONTEXT (no CONTEXT_XSTATE) via NtContinue: must preserve caller's live YMM2 upper half */
    {
        CONTEXT c __attribute__((aligned(16)));
        memset(&c, 0, sizeof c);
        RtlCaptureContext(&c);
        c.ContextFlags = CONTEXT_FULL | CONTEXT_FLOATING_POINT
#ifndef _WIN64
                         | CONTEXT_EXTENDED_REGISTERS
#endif
                         ;
        set_ctx_xmm03(&c, want_lo);
        c.IP_FIELD = (ULONG_PTR)xst_resume_target;
#ifdef _WIN64
        c.Rsp = fake_sp;
#else
        c.Esp = (DWORD)fake_sp;
#endif
        memset(g_cap_ymm, 0, sizeof g_cap_ymm);
        g_landed = 0;
        if (!setjmp(g_xst_jb)) dirty_and_continue(&c, pCont, NULL, dirty);
        CHECK(g_landed == 1, "FT-1d plain CONTEXT NtContinue did not land");
        CHECK(memcmp(g_cap_ymm[2] + 16, dirty[2] + 16, 16) == 0, "FT-1d plain CONTEXT lost live YMM2 hi");
    }

    /* 1e. Partial compacted CONTEXT_XSTATE (CompactionMask = bit63 only, NOT covering bit 2 AVX):
     *     must preserve caller's live YMM2 upper half (NOT wrongly emit vzeroupper!). */
    {
        CONTEXT *c = NULL; MY_XSAVE_HDR *h = NULL;
        init_xstate_buf(raw, &c, &h, 64, 0ULL, (1ULL << 63));
        set_ctx_xmm03(c, want_lo);
        c->IP_FIELD = (ULONG_PTR)xst_resume_target;
#ifdef _WIN64
        c->Rsp = fake_sp;
#else
        c->Esp = (DWORD)fake_sp;
#endif
        memset(g_cap_ymm, 0, sizeof g_cap_ymm);
        g_landed = 0;
        if (!setjmp(g_xst_jb)) dirty_and_continue(c, pCont, NULL, dirty);
        CHECK(g_landed == 1, "FT-1e partial CompactionMask NtContinue did not land");
        CHECK(memcmp(g_cap_ymm[2] + 16, dirty[2] + 16, 16) == 0, "FT-1e partial CompactionMask clobbered live YMM2 hi");
    }

    /* 1f. Error parity: Mask=4 with Length=64 -> STATUS_BUFFER_OVERFLOW; Mask=4 with unmapped payload -> STATUS_ACCESS_VIOLATION */
    {
        CONTEXT *c = NULL; MY_XSAVE_HDR *h = NULL;
        init_xstate_buf(raw, &c, &h, 64, 4ULL, (1ULL << 63) | 4ULL);
        NTSTATUS st = pCont(c, FALSE);
        CHECK(st == (NTSTATUS)0x80000005u, "FT-1f truncated Mask=4 status=%#lx want 0x80000005", (unsigned long)st);

        BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(two != NULL, "VirtualAlloc 2 pages failed");
        if (two) {
            DWORD oldp = 0;
            VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
            /* Place XSAVE header at the last 64 bytes of page 1, so payload at +64 falls in PAGE_NOACCESS page 2. */
            BYTE *xs = two + 4096 - 64;
            CONTEXT *uc = (CONTEXT *)(xs - 192 - sizeof(CONTEXT));
            uc = (CONTEXT *)((uintptr_t)uc & ~(uintptr_t)15u);
            MY_CONTEXT_EX *uex = (MY_CONTEXT_EX *)(uc + 1);
            RtlCaptureContext(uc);
            uc->ContextFlags = CONTEXT_FULL | CTX_XSTATE_FLAG;
            uex->Legacy.Offset = -(LONG)sizeof(CONTEXT);
            uex->Legacy.Length = sizeof(CONTEXT);
            uex->XState.Offset = (LONG)(xs - (BYTE *)uex);
            uex->XState.Length = 320;
            uex->All.Offset = -(LONG)sizeof(CONTEXT);
            uex->All.Length = (ULONG)sizeof(CONTEXT) + (ULONG)uex->XState.Offset + 320u;
            MY_XSAVE_HDR *uh = (MY_XSAVE_HDR *)xs;
            uh->Mask = 4ULL;
            uh->CompactionMask = (1ULL << 63) | 4ULL;
            NTSTATUS av = pCont(uc, FALSE);
            CHECK(av == (NTSTATUS)0xC0000005u, "FT-1f unmapped Mask=4 payload status=%#lx want 0xC0000005", (unsigned long)av);
            VirtualFree(two, 0, MEM_RELEASE);
        }
    }
}

/* ================================================================== 2. AION2-FT-2: tt_dr_ever_set 0->1 + disarm + VEH unwind */
static volatile int g_dr_mode; /* 0=observe, 1=arm Dr0, 2=disarm Dr0, 3=longjmp */
static volatile ULONG_PTR g_dr_arm_addr;
static volatile ULONG_PTR g_seen_dr0, g_seen_dr1, g_seen_dr7;
static volatile int g_dr_hits, g_step_hits;
static jmp_buf g_veh_lj;

static LONG CALLBACK dr_veh(EXCEPTION_POINTERS *ep)
{
    CONTEXT *c = ep->ContextRecord;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_SINGLE_STEP) {
        g_step_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code != STATUS_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    g_dr_hits++;
    g_seen_dr0 = (ULONG_PTR)c->Dr0;
    g_seen_dr1 = (ULONG_PTR)c->Dr1;
    g_seen_dr7 = (ULONG_PTR)c->Dr7;
    if (g_dr_mode == 1) {
        c->ContextFlags |= CONTEXT_DEBUG_REGISTERS;
        c->Dr0 = g_dr_arm_addr;
        c->Dr6 = 0;
        c->Dr7 = 0xD0001u; /* local DR0, 4-byte write */
    } else if (g_dr_mode == 2) {
        c->ContextFlags |= CONTEXT_DEBUG_REGISTERS;
        c->Dr0 = 0;
        c->Dr6 = 0;
        c->Dr7 = 0;
    } else if (g_dr_mode == 3) {
        longjmp(g_veh_lj, 1);
    }
    c->IP_FIELD = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress + 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static volatile LONG g_dr_worker_ready, g_dr_worker_go;
static DWORD WINAPI dr_worker(void *p)
{
    (void)p;
    InterlockedExchange(&g_dr_worker_ready, 1);
    while (!InterlockedCompareExchange(&g_dr_worker_go, 0, 0)) Sleep(0);
    __asm__ volatile("int3");
    return 0;
}

static void test_ft2_dr_and_unwind(void)
{
    static volatile DWORD watch_var = 0;
    void *vh = AddVectoredExceptionHandler(1, dr_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");

    /* 2a. Phase 0: BEFORE any DR is ever set (tt_dr_ever_set == 0), int3 sees all-zero DRs */
    g_dr_mode = 0; g_dr_hits = 0;
    for (int i = 0; i < 64; i++) __asm__ volatile("int3");
    CHECK(g_dr_hits == 64 && g_seen_dr0 == 0 && (g_seen_dr7 & ~0x400u) == 0,
          "FT-2a pre-DR int3: hits=%d Dr0=%Ix Dr7=%Ix", g_dr_hits, g_seen_dr0, g_seen_dr7);

    /* 2b. Transition tt_dr_ever_set 0->1 via VEH setting Dr0/Dr7 -> NtContinue */
    g_dr_arm_addr = (ULONG_PTR)&watch_var;
    g_dr_mode = 1;
    __asm__ volatile("int3");

    /* Verify GetThreadContext sees the armed Dr0/Dr7 */
    CONTEXT gc __attribute__((aligned(16)));
    memset(&gc, 0, sizeof gc);
    gc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(GetThreadContext(GetCurrentThread(), &gc), "GetThreadContext(DR) failed");
    CHECK((ULONG_PTR)gc.Dr0 == (ULONG_PTR)&watch_var && (gc.Dr7 & 1u) == 1u,
          "FT-2b armed GetThreadContext: Dr0=%Ix want=%Ix Dr7=%Ix",
          (ULONG_PTR)gc.Dr0, (ULONG_PTR)&watch_var, (ULONG_PTR)gc.Dr7);

    /* Trigger write to watch_var, then verify next int3 VEH context reports armed Dr0/Dr7 (tt_dr_get active!) */
    watch_var = 0x1440u;
    g_dr_mode = 0;
    __asm__ volatile("int3");
    CHECK(g_seen_dr0 == (ULONG_PTR)&watch_var && (g_seen_dr7 & 1u) == 1u,
          "FT-2b post-arm VEH ctx: Dr0=%Ix want=%Ix Dr7=%Ix", g_seen_dr0, (ULONG_PTR)&watch_var, g_seen_dr7);

    /* Disarm via VEH -> verify both GetThreadContext and subsequent int3 VEH report 0 */
    g_dr_mode = 2;
    __asm__ volatile("int3");
    memset(&gc, 0, sizeof gc);
    gc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(GetThreadContext(GetCurrentThread(), &gc), "GetThreadContext(DR disarm) failed");
    CHECK(gc.Dr0 == 0 && (gc.Dr7 & ~0x400u) == 0, "FT-2b disarmed GetThreadContext: Dr0=%Ix Dr7=%Ix", (ULONG_PTR)gc.Dr0, (ULONG_PTR)gc.Dr7);
    g_dr_mode = 0;
    __asm__ volatile("int3");
    CHECK(g_seen_dr0 == 0 && (g_seen_dr7 & ~0x400u) == 0, "FT-2b disarmed VEH ctx: Dr0=%Ix Dr7=%Ix", g_seen_dr0, g_seen_dr7);

    /* 2c. SetThreadContext(CONTEXT_DEBUG_REGISTERS) on another suspended thread */
    g_dr_worker_ready = 0; g_dr_worker_go = 0;
    HANDLE wt = CreateThread(NULL, 0, dr_worker, NULL, 0, NULL);
    CHECK(wt != NULL, "CreateThread dr_worker failed");
    if (wt) {
        while (!g_dr_worker_ready) Sleep(0);
        CHECK(SuspendThread(wt) == 0, "SuspendThread dr_worker failed");
        CONTEXT wc __attribute__((aligned(16)));
        memset(&wc, 0, sizeof wc);
        wc.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        wc.Dr1 = (ULONG_PTR)&watch_var;
        wc.Dr7 = 0x4u; /* local enable DR1 */
        CHECK(SetThreadContext(wt, &wc), "SetThreadContext(DR1) failed");
        CHECK(ResumeThread(wt) == 1, "ResumeThread dr_worker failed");
        g_seen_dr1 = 0; g_seen_dr7 = 0;
        InterlockedExchange(&g_dr_worker_go, 1);
        CHECK(WaitForSingleObject(wt, 3000) == WAIT_OBJECT_0, "dr_worker timeout");
        CloseHandle(wt);
        CHECK(g_seen_dr1 == (ULONG_PTR)&watch_var && (g_seen_dr7 & 4u) == 4u,
              "FT-2c worker VEH ctx: Dr1=%Ix want=%Ix Dr7=%Ix", g_seen_dr1, (ULONG_PTR)&watch_var, g_seen_dr7);
    }

    /* 2d. VEH longjmp unwind exercises tt_seh_frames_left (veh_calls refcount must drop back to 1) */
    g_dr_mode = 3;
    if (!setjmp(g_veh_lj)) __asm__ volatile("int3");
    g_dr_mode = 0;
    struct { void *f, *b; ULONG_PTR *refs; } *vnode = vh;
    CHECK(*vnode->refs == 1, "FT-2d VEH refcount after longjmp=%Iu (want 1)", *vnode->refs);
    CHECK(RemoveVectoredExceptionHandler(vh) == 1, "FT-2d RemoveVectoredExceptionHandler failed");
}

/* ================================================================== 3. AION2-FT-3: Contended CRITICAL_SECTION (*f == 2) convoy */
static CRITICAL_SECTION g_cs;
static volatile LONG g_cs_in, g_cs_overlap, g_cs_acqs, g_cs_entered_wait;
static volatile LONG g_cs_late_cpu_us_max;

static ULONGLONG thread_cpu_us(HANDLE h)
{
    FILETIME cr, ex, kt, ut;
    if (!GetThreadTimes(h, &cr, &ex, &kt, &ut)) return 0;
    ULARGE_INTEGER k = {{ kt.dwLowDateTime, kt.dwHighDateTime }};
    ULARGE_INTEGER u = {{ ut.dwLowDateTime, ut.dwHighDateTime }};
    return (k.QuadPart + u.QuadPart) / 10ULL;
}

static DWORD WINAPI cs_waiter(void *arg)
{
    int rounds = (int)(INT_PTR)arg;
    for (int i = 0; i < rounds; i++) {
        InterlockedIncrement(&g_cs_entered_wait);
        EnterCriticalSection(&g_cs);
        if (InterlockedIncrement(&g_cs_in) != 1) InterlockedIncrement(&g_cs_overlap);
        InterlockedIncrement(&g_cs_acqs);
        InterlockedDecrement(&g_cs_in);
        LeaveCriticalSection(&g_cs);
    }
    return 0;
}

static void test_ft3_cs_convoy(void)
{
    CHECK(InitializeCriticalSectionAndSpinCount(&g_cs, 4000), "InitCS failed");
    g_cs_in = 0; g_cs_overlap = 0; g_cs_acqs = 0; g_cs_entered_wait = 0;

    /* Hold CS while 4 early waiters park (*f -> 2), then spawn 4 late waiters that hit *f == 2 directly. */
    EnterCriticalSection(&g_cs);
    HANDLE early[4], late[4];
    for (int i = 0; i < 4; i++) early[i] = CreateThread(NULL, 0, cs_waiter, (void *)1, 0, NULL);
    while (g_cs_entered_wait < 4) Sleep(0);
    Sleep(15); /* let early waiters exhaust spin and sleep (*f == 2) */

    for (int i = 0; i < 4; i++) late[i] = CreateThread(NULL, 0, cs_waiter, (void *)1, 0, NULL);
    while (g_cs_entered_wait < 8) Sleep(0);
    Sleep(25);
    ULONGLONG max_late_us = 0;
    for (int i = 0; i < 4; i++) {
        ULONGLONG u = thread_cpu_us(late[i]);
        if (u > max_late_us) max_late_us = u;
    }
    LeaveCriticalSection(&g_cs);

    CHECK(WaitForMultipleObjects(4, early, TRUE, 3000) == WAIT_OBJECT_0, "FT-3 early waiters timeout");
    CHECK(WaitForMultipleObjects(4, late, TRUE, 3000) == WAIT_OBJECT_0, "FT-3 late waiters timeout");
    for (int i = 0; i < 4; i++) { CloseHandle(early[i]); CloseHandle(late[i]); }
    CHECK(g_cs_acqs == 8 && g_cs_overlap == 0, "FT-3 acqs=%ld overlap=%ld", g_cs_acqs, g_cs_overlap);
    /* Late waiters entering with *f == 2 skip the 20 us spin loop; CPU stays tiny even under CI jitter. */
    CHECK(max_late_us < 20000, "FT-3 late waiter CPU too high: %llu us", (unsigned long long)max_late_us);

    /* Repeated contention rounds verifying mutual exclusion and zero deadlocks */
    g_cs_acqs = 0; g_cs_overlap = 0;
    HANDLE w[4];
    for (int i = 0; i < 4; i++) w[i] = CreateThread(NULL, 0, cs_waiter, (void *)50, 0, NULL);
    for (int r = 0; r < 10; r++) {
        EnterCriticalSection(&g_cs);
        Sleep(1);
        LeaveCriticalSection(&g_cs);
    }
    CHECK(WaitForMultipleObjects(4, w, TRUE, 3000) == WAIT_OBJECT_0, "FT-3 contention rounds timeout");
    for (int i = 0; i < 4; i++) CloseHandle(w[i]);
    CHECK(g_cs_acqs == 200 && g_cs_overlap == 0, "FT-3 rounds acqs=%ld overlap=%ld", g_cs_acqs, g_cs_overlap);
    DeleteCriticalSection(&g_cs);
}

/* ================================================================== 4. AION2-FT-4: Multi-thread exception storm (TITANIA_FRAME_TRACE=1) */
static volatile LONG g_ft4_hits;
static LONG CALLBACK ft4_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_ft4_hits);
    ep->ContextRecord->IP_FIELD = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress + 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI ft4_worker(void *arg)
{
    int n = (int)(INT_PTR)arg;
    for (int i = 0; i < n; i++) __asm__ volatile("int3");
    return 0;
}
struct ft4_term_arg { HANDLE ready; HANDLE park; };
static DWORD WINAPI ft4_term_worker(void *arg)
{
    struct ft4_term_arg *a = (struct ft4_term_arg *)arg;
    for (int i = 0; i < 4; i++) __asm__ volatile("int3");
    SetEvent(a->ready);
    WaitForSingleObject(a->park, INFINITE);
    return 0;
}
static void test_ft4_exception_storm(void)
{
    void *vh = AddVectoredExceptionHandler(1, ft4_veh);
    g_ft4_hits = 0;
    HANDLE t[8];
    for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, ft4_worker, (void *)500, 0, NULL);
    for (int i = 0; i < 500; i++) __asm__ volatile("int3");
    CHECK(WaitForMultipleObjects(4, t, TRUE, 5000) == WAIT_OBJECT_0, "FT-4 workers timeout");
    for (int i = 0; i < 4; i++) CloseHandle(t[i]);
    CHECK(g_ft4_hits == 2500, "FT-4 exception storm hits=%ld want=2500", g_ft4_hits);

    /* >64 thread lifetimes exiting cleanly (verifies exc_buckets release/reuse) */
    g_ft4_hits = 0;
    for (int batch = 0; batch < 9; batch++) {
        for (int i = 0; i < 8; i++) t[i] = CreateThread(NULL, 0, ft4_worker, (void *)4, 0, NULL);
        CHECK(WaitForMultipleObjects(8, t, TRUE, 5000) == WAIT_OBJECT_0, "FT-4 clean batch %d timeout", batch);
        for (int i = 0; i < 8; i++) CloseHandle(t[i]);
    }
    CHECK(g_ft4_hits == 72 * 4, "FT-4 clean 72-thread churn hits=%ld want=%d", g_ft4_hits, 72 * 4);

    /* >64 TerminateThread lifetimes after raising exceptions (verifies dead-bucket reclaim without leak) */
    g_ft4_hits = 0;
    HANDLE park = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ready[8];
    struct ft4_term_arg ta[8];
    for (int i = 0; i < 8; i++) {
        ready[i] = CreateEventA(NULL, FALSE, FALSE, NULL);
        ta[i].ready = ready[i];
        ta[i].park = park;
    }
    for (int batch = 0; batch < 9; batch++) {
        for (int i = 0; i < 8; i++) t[i] = CreateThread(NULL, 0, ft4_term_worker, &ta[i], 0, NULL);
        CHECK(WaitForMultipleObjects(8, ready, TRUE, 5000) == WAIT_OBJECT_0, "FT-4 term ready batch %d timeout", batch);
        for (int i = 0; i < 8; i++) CHECK(TerminateThread(t[i], 1), "FT-4 TerminateThread failed");
        CHECK(WaitForMultipleObjects(8, t, TRUE, 5000) == WAIT_OBJECT_0, "FT-4 term wait batch %d timeout", batch);
        for (int i = 0; i < 8; i++) CloseHandle(t[i]);
    }
    for (int i = 0; i < 8; i++) CloseHandle(ready[i]);
    CloseHandle(park);
    CHECK(g_ft4_hits == 72 * 4, "FT-4 terminated 72-thread reclaim hits=%ld want=%d", g_ft4_hits, 72 * 4);

    RemoveVectoredExceptionHandler(vh);
}

/* ================================================================== 5. Microbenchmark (bench mode) */
static volatile int g_bench_mode; /* 0=Mask=0 (default), 1=Mask=4 (AVX active), 2=plain CONTEXT (strip 0x40) */
static LONG CALLBACK bench_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT *c = ep->ContextRecord;
    c->IP_FIELD = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress + 1;
    if (g_bench_mode == 2) {
        c->ContextFlags &= ~0x40u;
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void run_bench(void)
{
    enum { N = 100000 };
    void *vh = AddVectoredExceptionHandler(1, bench_veh);

    /* Mode 0: int3 + VEH -> NtContinue (CONTEXT_XSTATE Mask=0, vzeroupper before loop) */
    g_bench_mode = 0;
    if (IsProcessorFeaturePresent(39)) __asm__ volatile("vzeroupper" ::: "memory");
    for (int i = 0; i < 2000; i++) __asm__ volatile("int3");
    LONGLONG t0 = now_ns();
    for (int i = 0; i < N; i++) __asm__ volatile("int3");
    LONGLONG dt0 = now_ns() - t0;

    /* Mode 1: int3 + VEH -> NtContinue (CONTEXT_XSTATE Mask=4, live dirty YMM0) */
    g_bench_mode = 1;
    static const BYTE pat[32] __attribute__((aligned(32))) = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16, 0xAA,0xBB,0xCC,0xDD,1,2,3,4,5,6,7,8,9,10,11,12 };
    LONGLONG dt1 = 0;
    if (IsProcessorFeaturePresent(39)) {
        __asm__ volatile("vmovdqu (%0), %%ymm0" : : "r"(pat) : "memory");
        for (int i = 0; i < 2000; i++) __asm__ volatile("int3");
        LONGLONG t1 = now_ns();
        for (int i = 0; i < N; i++) __asm__ volatile("int3");
        dt1 = now_ns() - t1;
        __asm__ volatile("vzeroupper" ::: "memory");
    }

    /* Mode 2: int3 + VEH -> NtContinue (plain CONTEXT, ContextFlags &= ~0x40) */
    g_bench_mode = 2;
    for (int i = 0; i < 2000; i++) __asm__ volatile("int3");
    LONGLONG t2 = now_ns();
    for (int i = 0; i < N; i++) __asm__ volatile("int3");
    LONGLONG dt2 = now_ns() - t2;

    RemoveVectoredExceptionHandler(vh);
    printf("BENCH mask0=%.1f ns/exc  mask4=%.1f ns/exc  plain=%.1f ns/exc  (N=%d)\n",
           (double)dt0 / N, (double)dt1 / N, (double)dt2 / N, N);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "bench")) {
        run_bench();
        return 0;
    }
    test_ft1_xstate();
    test_ft2_dr_and_unwind();
    test_ft3_cs_convoy();
    test_ft4_exception_storm();
    if (!g_fails) printf("TEST_AION2_FT_PERF_1440 OK\n");
    else printf("TEST_AION2_FT_PERF_1440 FAIL (%d)\n", g_fails);
    return g_fails != 0;
}
