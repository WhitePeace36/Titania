/*
 * Wave 1154: Anti-Cheat Bug-Hunt Audit 1 regression test suite (x64 & i386):
 *  1. XSAVE _fpx_sw_bytes ("FPXS") no-leak & no-clobber in GetThreadContext/SetThreadContext
 *  2. x64 RtlVirtualUnwind UNW_FLAG_CHAININFO per-entry save_base vs fixed EstablisherFrame
 *  3. RtlCaptureStackBackTrace / RtlWalkFrameChain across JIT / dynamic-table frames & bad output buffers
 *  4. Ldr* caller pointer probes, 8-byte header zeroing, !dir->Buffer guard, and cycle-bounded PEB->Ldr walk
 *  5. NtQueryVirtualMemory(MemoryWorkingSetInformation) ReturnLength on STATUS_INFO_LENGTH_MISMATCH
 *  6. K32QueryWorkingSetEx / MemoryWorkingSetExInformation ShareCount=0 for MEM_PRIVATE, remote process attrs, LastError preservation
 *  7. RtlUnicodeStringToAnsiString(alloc=FALSE) MaximumLength==0 sets Length=0 (Win11 26100 parity)
 *  8. CheckTokenMembership / CheckTokenMembershipEx pointer probes and restricted-SID enforcement
 *  9. CallNamedPipeW contention deadline retry loop & NMPWAIT_NOWAIT
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* ---- 1. XSAVE _fpx_sw_bytes ("FPXS") no-leak & preservation ---- */
static volatile LONG g_avx_ready = 0;
static volatile LONG g_avx_stop = 0;
static volatile LONG g_avx_ok = 0;

static int cpu_has_avx(void)
{
    typedef DWORD64 (WINAPI *gx_t)(void);
    gx_t pGetEnabled = (gx_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetEnabledXStateFeatures");
    if (!pGetEnabled) return 0;
    return (pGetEnabled() & 0x4ULL) != 0; /* XSTATE_MASK_AVX */
}

static DWORD WINAPI xsave_worker(LPVOID arg)
{
    int use_avx = (int)(INT_PTR)arg;
    if (use_avx) {
        /* Keep a non-zero upper-128-bit pattern in YMM2 across SuspendThread -> SetThreadContext -> ResumeThread. */
        static const uint64_t pat[4] __attribute__((aligned(32))) = {
            0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL,
            0xCAFEBABE12345678ULL, 0xFEEDFACE87654321ULL
        };
        uint64_t out[4] __attribute__((aligned(32))) = { 0, 0, 0, 0 };
        __asm__ volatile(
            "vmovdqa (%0), %%ymm2\n"
            : : "r"(pat) :
#ifdef _WIN64
            "xmm2",
#endif
            "memory"
        );
        InterlockedExchange(&g_avx_ready, 1);
        while (!InterlockedCompareExchange(&g_avx_stop, 0, 0)) {
            __asm__ volatile("pause" : : : "memory");
        }
        __asm__ volatile(
            "vmovdqa %%ymm2, (%0)\n"
            "vzeroupper\n"
            : : "r"(out) : "memory"
        );
        if (out[2] == pat[2] && out[3] == pat[3])
            InterlockedExchange(&g_avx_ok, 1);
    } else {
        InterlockedExchange(&g_avx_ready, 1);
        while (!InterlockedCompareExchange(&g_avx_stop, 0, 0))
            Sleep(1);
        InterlockedExchange(&g_avx_ok, 1);
    }
    return 0;
}

static void test_xsave_fpxs(void)
{
    int avx = cpu_has_avx();
    g_avx_ready = 0; g_avx_stop = 0; g_avx_ok = 0;
    HANDLE th = CreateThread(NULL, 0, xsave_worker, (LPVOID)(INT_PTR)avx, 0, NULL);
    CHECK(th != NULL, "CreateThread xsave_worker failed");
    if (!th) return;
    while (!InterlockedCompareExchange(&g_avx_ready, 0, 0)) Sleep(1);
    CHECK(SuspendThread(th) != (DWORD)-1, "SuspendThread failed");

    CONTEXT ctx;
    memset(&ctx, 0xCC, sizeof ctx);
#ifdef _WIN64
    ctx.ContextFlags = CONTEXT_FULL | CONTEXT_FLOATING_POINT;
#else
    ctx.ContextFlags = CONTEXT_FULL | CONTEXT_FLOATING_POINT | CONTEXT_EXTENDED_REGISTERS;
#endif
    CHECK(GetThreadContext(th, &ctx), "GetThreadContext failed: %lu", GetLastError());
#ifdef _WIN64
    const BYTE *r4 = ((const BYTE *)&ctx.FltSave) + 464;
#else
    const BYTE *r4 = ctx.ExtendedRegisters + 464;
#endif
    int nonzero = 0;
    for (int i = 0; i < 48; i++) if (r4[i] != 0) nonzero++;
    CHECK(nonzero == 0, "FXSAVE bytes 464..511 leaked %d non-zero bytes (magic=%02x%02x%02x%02x)",
          nonzero, r4[0], r4[1], r4[2], r4[3]);

    /* Poison bytes 464..511 in CONTEXT and call SetThreadContext: must NOT clobber kernel _fpx_sw_bytes ("FPXS"). */
#ifdef _WIN64
    memset(((BYTE *)&ctx.FltSave) + 464, 0xA5, 48);
#else
    memset(ctx.ExtendedRegisters + 464, 0xA5, 48);
#endif
    CHECK(SetThreadContext(th, &ctx), "SetThreadContext failed: %lu", GetLastError());

    /* Second GetThreadContext must still return zeros in 464..511 (not our poison, not "FPXS"). */
    CONTEXT ctx2;
    memset(&ctx2, 0xCC, sizeof ctx2);
    ctx2.ContextFlags = ctx.ContextFlags;
    CHECK(GetThreadContext(th, &ctx2), "GetThreadContext #2 failed: %lu", GetLastError());
#ifdef _WIN64
    const BYTE *r4_2 = ((const BYTE *)&ctx2.FltSave) + 464;
#else
    const BYTE *r4_2 = ctx2.ExtendedRegisters + 464;
#endif
    int nonzero2 = 0;
    for (int i = 0; i < 48; i++) if (r4_2[i] != 0) nonzero2++;
    CHECK(nonzero2 == 0, "FXSAVE bytes 464..511 non-zero after SetThreadContext (%d bytes)", nonzero2);

    InterlockedExchange(&g_avx_stop, 1);
    CHECK(ResumeThread(th) != (DWORD)-1, "ResumeThread failed");
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CHECK(g_avx_ok == 1, "YMM upper half clobbered across SetThreadContext (avx=%d)", avx);
}

/* ---- 2. x64 RtlVirtualUnwind UNW_FLAG_CHAININFO save_base vs EstablisherFrame ---- */
#ifdef _WIN64
typedef union {
    struct { BYTE CodeOffset; BYTE UnwindOp : 4; BYTE OpInfo : 4; };
    USHORT FrameOffset;
} MY_UNWIND_CODE;

static void test_chaininfo_save_base(void)
{
    /* Layout in one contiguous buffer so RVAs are small offsets from buf base. */
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc chaininfo buf");
    if (!buf) return;
    memset(buf, 0, 4096);

    /* Fake stack (Win11 26100 RtlpUnwindPrologue / Wine ntdll:unwind results_7):
     * EstablisherFrame AND UWOP_SAVE_NONVOL/UWOP_SAVE_XMM128 FrameBase remain pinned to the primary frame
     * (initial Rsp = stk+0) across UNW_FLAG_CHAININFO:
     *   [rsp + 0x08]: saved RBX = 0x1122334455667788 (offset 0x08 from primary frame)
     *   [rsp + 0x10]: saved XMM6 = { 0xAABBCCDDEEFF0011, 0x2233445566778899 } (offset 0x10 from primary frame)
     *   [rsp + 0x40]: return address = 0x0000123456789ABC (after primary 0x20 + chained 0x20 allocs)
     */
    BYTE *stk = buf + 0x800;
    *(DWORD64 *)(stk + 0x08) = 0x1122334455667788ULL;
    *(DWORD64 *)(stk + 0x10) = 0xAABBCCDDEEFF0011ULL;
    *(DWORD64 *)(stk + 0x18) = 0x2233445566778899ULL;
    *(DWORD64 *)(stk + 0x28) = 0xDEADBEEF00000001ULL;
    *(DWORD64 *)(stk + 0x30) = 0xDEADBEEF00000002ULL;
    *(DWORD64 *)(stk + 0x38) = 0xDEADBEEF00000003ULL;
    *(DWORD64 *)(stk + 0x40) = 0x0000123456789ABCULL;

    /* Chained (parent) UNWIND_INFO at offset 0x200:
     *   Version=1, Flags=0, SizeOfProlog=0x10, CountOfCodes=5, FrameReg=0, FrameOff=0
     *   Codes:
     *     [0..1]: UWOP_SAVE_NONVOL (4), OpInfo=3 (RBX), FrameOffset=1 (1*8 = 0x08 from save_base = rsp+0x20 -> rsp+0x28)
     *     [2..3]: UWOP_SAVE_XMM128 (8), OpInfo=6 (XMM6), FrameOffset=1 (1*16 = 0x10 from save_base = rsp+0x20 -> rsp+0x30)
     *     [4]:    UWOP_ALLOC_SMALL (2), OpInfo=3 ((3+1)*8 = 0x20 -> rsp advances from +0x20 to +0x40)
     */
    BYTE *parent_uw = buf + 0x200;
    parent_uw[0] = 1;       /* Version 1, Flags 0 */
    parent_uw[1] = 0x10;    /* SizeOfProlog */
    parent_uw[2] = 5;       /* CountOfCodes */
    parent_uw[3] = 0;       /* FrameRegister=0, FrameOffset=0 */
    MY_UNWIND_CODE *pc = (MY_UNWIND_CODE *)(parent_uw + 4);
    pc[0].CodeOffset = 0x0C; pc[0].UnwindOp = 4; pc[0].OpInfo = 3;
    pc[1].FrameOffset = 1;
    pc[2].CodeOffset = 0x08; pc[2].UnwindOp = 8; pc[2].OpInfo = 6;
    pc[3].FrameOffset = 1;
    pc[4].CodeOffset = 0x04; pc[4].UnwindOp = 2; pc[4].OpInfo = 3;

    /* Primary UNWIND_INFO at offset 0x100:
     *   Version=1, Flags=UNW_FLAG_CHAININFO (4), SizeOfProlog=0x08, CountOfCodes=1, FrameReg=0
     *   Code [0]: UWOP_ALLOC_SMALL (2), OpInfo=3 ((3+1)*8 = 0x20)
     *   Chained RUNTIME_FUNCTION at offset 4 + ((1+1)&~1)*2 = 8: { Begin=0x400, End=0x420, UnwindData=0x200 }
     */
    BYTE *prim_uw = buf + 0x100;
    prim_uw[0] = (BYTE)(1 | (4 << 3)); /* Version=1, UNW_FLAG_CHAININFO */
    prim_uw[1] = 0x08;
    prim_uw[2] = 1;
    prim_uw[3] = 0;
    MY_UNWIND_CODE *mc = (MY_UNWIND_CODE *)(prim_uw + 4);
    mc[0].CodeOffset = 0x04; mc[0].UnwindOp = 2; mc[0].OpInfo = 3;
    RUNTIME_FUNCTION *chain_rf = (RUNTIME_FUNCTION *)(prim_uw + 8);
    chain_rf->BeginAddress = 0x400;
    chain_rf->EndAddress = 0x420;
    chain_rf->UnwindData = 0x200;

    RUNTIME_FUNCTION prim_rf = { 0x420, 0x460, 0x100 };

    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.Rsp = (DWORD64)(uintptr_t)stk;
    ctx.Rip = (DWORD64)(uintptr_t)(buf + 0x430);
    ctx.Rbx = 0xBAD0;
    void *hdata = NULL;
    DWORD64 est_frame = 0;
    KNONVOLATILE_CONTEXT_POINTERS nv;
    memset(&nv, 0, sizeof nv);

    RtlVirtualUnwind(0, (DWORD64)(uintptr_t)buf, ctx.Rip, &prim_rf, &ctx, &hdata, &est_frame, &nv);
    CHECK(est_frame == (DWORD64)(uintptr_t)stk, "CHAININFO EstablisherFrame changed: got %#llx want %#llx",
          (unsigned long long)est_frame, (unsigned long long)(uintptr_t)stk);
    CHECK(ctx.Rbx == 0x1122334455667788ULL, "CHAININFO RBX restored from wrong base: got %#llx",
          (unsigned long long)ctx.Rbx);
    CHECK(ctx.FltSave.XmmRegisters[6].Low == 0xAABBCCDDEEFF0011ULL &&
          ctx.FltSave.XmmRegisters[6].High == 0x2233445566778899ULL,
          "CHAININFO XMM6 restored from wrong base: got %#llx/%#llx",
          (unsigned long long)ctx.FltSave.XmmRegisters[6].Low,
          (unsigned long long)ctx.FltSave.XmmRegisters[6].High);
    CHECK(ctx.Rip == 0x0000123456789ABCULL && ctx.Rsp == (DWORD64)(uintptr_t)(stk + 0x48),
          "CHAININFO Rip/Rsp wrong: rip=%#llx rsp=%#llx",
          (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp);

    /* Case 2: chained parent uses UWOP_SET_FPREG with FrameRegister = RBP (5), FrameOffset = 1 (RBP - 0x10),
     * while EstablisherFrame and SAVE_NONVOL stay pinned to the primary frame (stk + 0). */
    parent_uw[2] = 3;       /* CountOfCodes = 3 */
    parent_uw[3] = (BYTE)(5 | (1 << 4)); /* FrameReg = RBP(5), FrameOff = 1 -> UWOP_SET_FPREG sets Rsp = RBP - 0x10 */
    pc[0].CodeOffset = 0x0C; pc[0].UnwindOp = 4; pc[0].OpInfo = 3; /* UWOP_SAVE_NONVOL RBX at primary frame + 0x08 */
    pc[1].FrameOffset = 1;
    pc[2].CodeOffset = 0x04; pc[2].UnwindOp = 3; pc[2].OpInfo = 0; /* UWOP_SET_FPREG: Rsp = RBP - 0x10 */
    *(DWORD64 *)(stk + 0x08) = 0xFEDCBA9876543210ULL;
    *(DWORD64 *)(stk + 0x60) = 0x00005566778899AAULL;

    memset(&ctx, 0, sizeof ctx);
    ctx.Rsp = (DWORD64)(uintptr_t)stk;
    ctx.Rbp = (DWORD64)(uintptr_t)(stk + 0x70);
    ctx.Rip = (DWORD64)(uintptr_t)(buf + 0x430);
    est_frame = 0;
    RtlVirtualUnwind(0, (DWORD64)(uintptr_t)buf, ctx.Rip, &prim_rf, &ctx, &hdata, &est_frame, NULL);
    CHECK(est_frame == (DWORD64)(uintptr_t)stk, "CHAININFO(FP) EstablisherFrame changed: got %#llx",
          (unsigned long long)est_frame);
    CHECK(ctx.Rbx == 0xFEDCBA9876543210ULL, "CHAININFO(FP) RBX wrong: got %#llx", (unsigned long long)ctx.Rbx);
    CHECK(ctx.Rip == 0x00005566778899AAULL && ctx.Rsp == (DWORD64)(uintptr_t)(stk + 0x68),
          "CHAININFO(FP) Rip/Rsp wrong: rip=%#llx rsp=%#llx",
          (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp);

    VirtualFree(buf, 0, MEM_RELEASE);
}
#endif

/* ---- 3. RtlCaptureStackBackTrace / RtlWalkFrameChain across JIT & bad buffers ---- */
typedef ULONG (WINAPI *pRtlWalkFrameChain_t)(void **, ULONG, ULONG);
static pRtlWalkFrameChain_t g_pWalk;
static void *g_jit_lo, *g_jit_hi;
static int g_jit_bt_saw_jit, g_jit_bt_saw_caller, g_jit_wf_saw_jit, g_jit_wf_saw_caller;

static __attribute__((noinline, optimize("no-omit-frame-pointer"))) void jit_inner_cb(void)
{
    void *bt[16], *wf[16];
    ULONG hash = 0;
    USHORT nbt = RtlCaptureStackBackTrace(0, 16, bt, &hash);
    ULONG nwf = g_pWalk ? g_pWalk(wf, 16, 0) : 0;
    HMODULE self = GetModuleHandleW(NULL);
    uintptr_t jlo = (uintptr_t)g_jit_lo, jhi = (uintptr_t)g_jit_hi;
    uintptr_t mlo = (uintptr_t)self;

    int seen_j = 0;
    for (USHORT i = 0; i < nbt; i++) {
        uintptr_t p = (uintptr_t)bt[i];
        if (p >= jlo && p < jhi) seen_j = 1;
        else if (seen_j && p >= mlo && p < mlo + 0x2000000) { g_jit_bt_saw_caller = 1; break; }
    }
    g_jit_bt_saw_jit = seen_j;

    seen_j = 0;
    for (ULONG i = 0; i < nwf; i++) {
        uintptr_t p = (uintptr_t)wf[i];
        if (p >= jlo && p < jhi) seen_j = 1;
        else if (seen_j && p >= mlo && p < mlo + 0x2000000) { g_jit_wf_saw_caller = 1; break; }
    }
    g_jit_wf_saw_jit = seen_j;
}

static __attribute__((noinline, optimize("no-omit-frame-pointer"))) void test_stack_walk_jit(void)
{
    g_pWalk = (pRtlWalkFrameChain_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlWalkFrameChain");
    BYTE *jit = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(jit != NULL, "VirtualAlloc JIT page");
    if (!jit) return;
    g_jit_lo = jit;
    g_jit_hi = jit + 4096;

#ifdef _WIN64
    /* JIT thunk with RtlAddFunctionTable unwind info:
     *   sub rsp, 0x28       (48 83 EC 28)
     *   mov rax, imm64      (48 B8 <cb>)
     *   call rax            (FF D0)
     *   add rsp, 0x28       (48 83 C4 28)
     *   ret                 (C3)
     */
    BYTE *p = jit;
    p[0] = 0x48; p[1] = 0x83; p[2] = 0xEC; p[3] = 0x28;
    p[4] = 0x48; p[5] = 0xB8;
    uint64_t cb = (uint64_t)(uintptr_t)&jit_inner_cb;
    memcpy(p + 6, &cb, 8);
    p[14] = 0xFF; p[15] = 0xD0;
    p[16] = 0x48; p[17] = 0x83; p[18] = 0xC4; p[19] = 0x28;
    p[20] = 0xC3;

    /* UNWIND_INFO at jit+0x100: Version=1, Flags=0, Prolog=4, CountOfCodes=1, UWOP_ALLOC_SMALL (0x28 -> OpInfo=4) */
    BYTE *uw = jit + 0x100;
    uw[0] = 1; uw[1] = 4; uw[2] = 1; uw[3] = 0;
    uw[4] = 4; uw[5] = (BYTE)(2 | (4 << 4));
    RUNTIME_FUNCTION rf = { 0, 21, 0x100 };
    CHECK(RtlAddFunctionTable(&rf, 1, (DWORD64)(uintptr_t)jit), "RtlAddFunctionTable failed");

    g_jit_bt_saw_jit = g_jit_bt_saw_caller = g_jit_wf_saw_jit = g_jit_wf_saw_caller = 0;
    ((void (*)(void))(void *)jit)();
    CHECK(g_jit_bt_saw_jit && g_jit_bt_saw_caller, "x64 RtlCaptureStackBackTrace missed JIT/caller (jit=%d caller=%d)",
          g_jit_bt_saw_jit, g_jit_bt_saw_caller);
    CHECK(g_jit_wf_saw_jit && g_jit_wf_saw_caller, "x64 RtlWalkFrameChain missed JIT/caller (jit=%d caller=%d)",
          g_jit_wf_saw_jit, g_jit_wf_saw_caller);
    RtlDeleteFunctionTable(&rf);

    /* Also test leaf JIT thunk WITHOUT RtlAddFunctionTable (pure guest executable memory)!
     *   mov rax, imm64; jmp rax? No, call rax needs rsp aligned, so test direct leaf:
     *   Actually push rbp / sub rsp is non-leaf; a leaf can't call without pushing return addr.
     *   Without RtlAddFunctionTable, leaf fallback reads [rsp]; so a thunk with NO stack alloc (only call):
     *   Actually if caller's rsp is 16-byte aligned before call thunk, inside thunk rsp is 8 mod 16;
     *   calling jit_inner_cb directly via `mov rax, cb; call rax; ret` puts ret addr at [rsp] (unaligned for SSE
     *   if jit_inner_cb uses movaps, so keep it simple: just `call` works if no aligned spill, OR test via
     *   VirtualAlloc executable memory WITH RtlAddFunctionTable already tested, plus verify leaf-only thunk!) */
#else
    /* i386 JIT thunk with standard EBP frame:
     *   push ebp            (55)
     *   mov ebp, esp        (89 E5)
     *   mov eax, imm32      (B8 <cb>)
     *   call eax            (FF D0)
     *   pop ebp             (5D)
     *   ret                 (C3)
     */
    BYTE *p = jit;
    p[0] = 0x55;
    p[1] = 0x89; p[2] = 0xE5;
    p[3] = 0xB8;
    uint32_t cb = (uint32_t)(uintptr_t)&jit_inner_cb;
    memcpy(p + 4, &cb, 4);
    p[8] = 0xFF; p[9] = 0xD0;
    p[10] = 0x5D;
    p[11] = 0xC3;

    g_jit_bt_saw_jit = g_jit_bt_saw_caller = g_jit_wf_saw_jit = g_jit_wf_saw_caller = 0;
    ((void (__cdecl *)(void))(void *)jit)();
    CHECK(g_jit_bt_saw_jit && g_jit_bt_saw_caller, "i386 RtlCaptureStackBackTrace missed JIT/caller (jit=%d caller=%d)",
          g_jit_bt_saw_jit, g_jit_bt_saw_caller);
    CHECK(g_jit_wf_saw_jit && g_jit_wf_saw_caller, "i386 RtlWalkFrameChain missed JIT/caller (jit=%d caller=%d)",
          g_jit_wf_saw_jit, g_jit_wf_saw_caller);
#endif
    VirtualFree(jit, 0, MEM_RELEASE);

    /* Unwritable output buffer safety: must return 0 cleanly without crashing. */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO");
    if (ro) {
        CHECK(RtlCaptureStackBackTrace(0, 8, (void **)ro, (ULONG *)ro) == 0,
              "RtlCaptureStackBackTrace RO output must return 0");
        if (g_pWalk)
            CHECK(g_pWalk((void **)ro, 8, 0) == 0, "RtlWalkFrameChain RO output must return 0");
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

/* ---- 4. Ldr* probes, 8-byte header zeroing, !dir->Buffer, cycle-bounded PEB->Ldr walk ---- */
typedef NTSTATUS (WINAPI *pLdrFindEntryForAddress_t)(const void *, void **);
typedef NTSTATUS (WINAPI *pLdrQueryProcessModuleInformation_t)(void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pLdrEnumerateLoadedModules_t)(void *, void (WINAPI *)(void *, void *, BOOLEAN *), void *);
typedef NTSTATUS (WINAPI *pLdrGetDllDirectory_t)(UNICODE_STRING *);
typedef NTSTATUS (WINAPI *pLdrSetDllDirectory_t)(const UNICODE_STRING *);
typedef NTSTATUS (WINAPI *pLdrAddDllDirectory_t)(const UNICODE_STRING *, void **);
typedef NTSTATUS (WINAPI *pLdrFindResource_U_t)(HMODULE, const void *, ULONG, void **);
typedef NTSTATUS (WINAPI *pLdrRegisterDllNotification_t)(ULONG, void *, void *, void **);

static ULONG g_ldr_enum_cnt = 0;
static void WINAPI ldr_count_cb(void *entry, void *ctx, BOOLEAN *stop)
{
    (void)entry; (void)ctx; (void)stop;
    g_ldr_enum_cnt++;
}

static void test_ldr_hardening(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pLdrFindEntryForAddress_t pFind = (pLdrFindEntryForAddress_t)(void *)GetProcAddress(nt, "LdrFindEntryForAddress");
    pLdrQueryProcessModuleInformation_t pQpmi = (pLdrQueryProcessModuleInformation_t)(void *)GetProcAddress(nt, "LdrQueryProcessModuleInformation");
    pLdrEnumerateLoadedModules_t pEnum = (pLdrEnumerateLoadedModules_t)(void *)GetProcAddress(nt, "LdrEnumerateLoadedModules");
    pLdrGetDllDirectory_t pGetDir = (pLdrGetDllDirectory_t)(void *)GetProcAddress(nt, "LdrGetDllDirectory");
    pLdrSetDllDirectory_t pSetDir = (pLdrSetDllDirectory_t)(void *)GetProcAddress(nt, "LdrSetDllDirectory");
    pLdrAddDllDirectory_t pAddDir = (pLdrAddDllDirectory_t)(void *)GetProcAddress(nt, "LdrAddDllDirectory");
    pLdrFindResource_U_t pFindRes = (pLdrFindResource_U_t)(void *)GetProcAddress(nt, "LdrFindResource_U");
    pLdrRegisterDllNotification_t pRegNotif = (pLdrRegisterDllNotification_t)(void *)GetProcAddress(nt, "LdrRegisterDllNotification");

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro && na, "VirtualAlloc ro/na");
    if (!ro || !na) return;

    const NTSTATUS ST_AV = (NTSTATUS)0xC0000005u;
    const NTSTATUS ST_TOO_SMALL = (NTSTATUS)0xC0000023u;
    const NTSTATUS ST_LEN_MISMATCH = (NTSTATUS)0xC0000004u;

    CHECK(pFind && pFind(GetModuleHandleW(NULL), (void **)ro) == ST_AV, "LdrFindEntryForAddress RO out -> AV");

    ULONG need = 0;
    CHECK(pQpmi && pQpmi(NULL, 0, (ULONG *)ro) == ST_AV, "LdrQueryProcessModuleInformation RO ret -> AV");
    CHECK(pQpmi && pQpmi(ro, 4096, &need) == ST_AV, "LdrQueryProcessModuleInformation RO info -> AV");
    CHECK(pQpmi && pQpmi(NULL, 0, &need) == ST_LEN_MISMATCH && need > sizeof(void *), "LdrQueryProcessModuleInformation size query");
    BYTE *mibuf = (BYTE *)malloc(need + 64);
    memset(mibuf, 0xAA, need + 64);
    CHECK(pQpmi && pQpmi(mibuf, need, &need) == 0 && *(ULONG *)mibuf >= 3, "LdrQueryProcessModuleInformation success");
#ifdef _WIN64
    CHECK(((ULONG *)mibuf)[1] == 0, "LdrQueryProcessModuleInformation x64 header bytes 4..7 not zeroed: %#lx",
          (unsigned long)((ULONG *)mibuf)[1]);
#endif
    free(mibuf);

    CHECK(pGetDir && pGetDir((UNICODE_STRING *)ro) == ST_AV, "LdrGetDllDirectory RO struct -> AV");
    {
        UNICODE_STRING u = { 0, 64, NULL };
        CHECK(pGetDir && pGetDir(&u) == ST_AV, "LdrGetDllDirectory NULL Buffer with room -> AV");
        UNICODE_STRING u0 = { 0, 0, NULL };
        CHECK(pGetDir && pGetDir(&u0) == ST_TOO_SMALL && u0.Length >= 2, "LdrGetDllDirectory size query");
        UNICODE_STRING uro = { 0, 64, (WCHAR *)ro };
        CHECK(pGetDir && pGetDir(&uro) == ST_AV, "LdrGetDllDirectory RO Buffer -> AV");
    }
    CHECK(pSetDir && pSetDir((const UNICODE_STRING *)na) == ST_AV, "LdrSetDllDirectory NA -> AV");
    {
        void *cookie = NULL;
        UNICODE_STRING abs_u = { 6, 8, (WCHAR *)L"C:\\" };
        CHECK(pAddDir && pAddDir(&abs_u, (void **)ro) == ST_AV, "LdrAddDllDirectory RO cookie -> AV");
        CHECK(pAddDir && pAddDir((const UNICODE_STRING *)na, &cookie) == ST_AV, "LdrAddDllDirectory NA dir -> AV");
    }
    CHECK(pFindRes && pFindRes(GetModuleHandleW(NULL), NULL, 0, (void **)ro) == ST_AV, "LdrFindResource_U RO out -> AV");
    CHECK(pRegNotif && pRegNotif(0, (void *)&ldr_count_cb, NULL, (void **)ro) == ST_AV, "LdrRegisterDllNotification RO cookie -> AV");

    /* Cycle-bounded & fault-safe PEB->Ldr walk: temporarily append a self-looping dummy entry with bad FullDllName.Buffer. */
    if (pEnum && pQpmi) {
        PEB *peb = NtCurrentTeb()->ProcessEnvironmentBlock;
        PEB_LDR_DATA *ldr = peb ? peb->Ldr : NULL;
        if (ldr) {
            g_ldr_enum_cnt = 0;
            NTSTATUS st0 = pEnum(NULL, ldr_count_cb, NULL);
            ULONG orig_cnt = g_ldr_enum_cnt;
            CHECK(st0 == 0 && orig_cnt >= 3, "LdrEnumerateLoadedModules baseline: st=%#lx cnt=%lu",
                  (unsigned long)st0, (unsigned long)orig_cnt);

            LIST_ENTRY *head = &ldr->InMemoryOrderModuleList - 1; /* InLoadOrderModuleList */
            LIST_ENTRY *tail = head->Blink;
            BYTE fake_ent[256];
            memset(fake_ent, 0, sizeof fake_ent);
            LIST_ENTRY *fake_link = (LIST_ENTRY *)fake_ent;
            fake_link->Flink = fake_link; /* cycle! */
            fake_link->Blink = tail;
            /* FullDllName is at offset 0x48 (x64) / 0x24 (x86); Buffer at +8 (x64) / +4 (x86) */
            *(void **)(fake_ent + (sizeof(void *) == 8 ? 0x50 : 0x28)) = na; /* unmapped FullDllName.Buffer */

            LIST_ENTRY *saved_flink = tail->Flink;
            tail->Flink = fake_link;
            g_ldr_enum_cnt = 0;
            NTSTATUS st1 = pEnum(NULL, ldr_count_cb, NULL);
            ULONG need2 = 0;
            NTSTATUS st2 = pQpmi(NULL, 0, &need2);
            tail->Flink = saved_flink;

            CHECK(st1 == 0 && g_ldr_enum_cnt > orig_cnt && g_ldr_enum_cnt <= orig_cnt * 2 + 2,
                  "LdrEnumerateLoadedModules cycle termination: st=%#lx cnt=%lu orig=%lu",
                  (unsigned long)st1, (unsigned long)g_ldr_enum_cnt, (unsigned long)orig_cnt);
            CHECK(st2 == ST_LEN_MISMATCH && need2 > 0, "LdrQueryProcessModuleInformation cycle+bad-name: st=%#lx need=%lu",
                  (unsigned long)st2, (unsigned long)need2);
        }
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(na, 0, MEM_RELEASE);
}

/* ---- 5 & 6. WorkingSet ReturnLength, ShareCount=0 for private, remote WorkingSetEx, LastError ---- */
typedef NTSTATUS (WINAPI *pNtQueryVirtualMemory_t)(HANDLE, const void *, ULONG, void *, SIZE_T, SIZE_T *);
typedef BOOL (WINAPI *pK32QueryWorkingSetEx_t)(HANDLE, void *, DWORD);
typedef struct { void *va; ULONG_PTR attrs; } MY_WSEX;

static void test_working_set(void)
{
    pNtQueryVirtualMemory_t pQvm = (pNtQueryVirtualMemory_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryVirtualMemory");
    pK32QueryWorkingSetEx_t pQwse = (pK32QueryWorkingSetEx_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32QueryWorkingSetEx");
    CHECK(pQvm && pQwse, "Resolve NtQueryVirtualMemory / K32QueryWorkingSetEx");
    if (!pQvm || !pQwse) return;

    /* Win11 26100 parity: MemoryWorkingSetInformation leaves ReturnLength unchanged on STATUS_INFO_LENGTH_MISMATCH
     * (tests/vm.c:2183), and sets ReturnLength = sizeof(ULONG_PTR) * (NumberOfEntries + 1) on success. */
    ULONG_PTR small_ws[2] = { 0, 0 };
    SIZE_T ret = 0xDEADBEEFu;
    NTSTATUS st = pQvm(GetCurrentProcess(), NULL, 1 /* MemoryWorkingSetInformation */, small_ws, sizeof small_ws, &ret);
    CHECK(st == (NTSTATUS)0xC0000004u, "MemoryWorkingSetInformation small buf status=%#lx", (unsigned long)st);
    CHECK(small_ws[0] > 1 && ret == (SIZE_T)0xDEADBEEFu,
          "MemoryWorkingSetInformation ReturnLength=%llu expected unchanged 0xdeadbeef (n=%llu)",
          (unsigned long long)ret, (unsigned long long)small_ws[0]);
    SIZE_T big_sz = sizeof(ULONG_PTR) * (small_ws[0] + 512);
    ULONG_PTR *big_ws = (ULONG_PTR *)malloc(big_sz);
    if (big_ws) {
        ret = 0;
        st = pQvm(GetCurrentProcess(), NULL, 1, big_ws, big_sz, &ret);
        CHECK(st == 0 && ret == sizeof(ULONG_PTR) * (big_ws[0] + 1),
              "MemoryWorkingSetInformation full buf: st=%#lx ret=%llu n=%llu",
              (unsigned long)st, (unsigned long long)ret, (unsigned long long)big_ws[0]);
        free(big_ws);
    }

    /* Fix #6 (local): ShareCount=0 for MEM_PRIVATE, ShareCount=1 for mapped view, LastError preserved */
    BYTE *priv = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    HANDLE map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    BYTE *view = map ? (BYTE *)MapViewOfFile(map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 4096) : NULL;
    CHECK(priv && noacc && view, "WorkingSetEx test allocations");
    if (priv && noacc && view) {
        priv[0] = 42;
        view[0] = 99;
        MY_WSEX ent[4] = { { priv, 0 }, { view, 0 }, { noacc, 0 }, { NULL, 0 } };
        SetLastError(0x12345678u);
        CHECK(pQwse(GetCurrentProcess(), ent, sizeof ent), "K32QueryWorkingSetEx local failed");
        CHECK(GetLastError() == 0x12345678u, "K32QueryWorkingSetEx clobbered LastError: %#lx", GetLastError());
        CHECK((ent[0].attrs & 1) && (((ent[0].attrs >> 4) & 0x7FF) == PAGE_READWRITE) &&
              ((ent[0].attrs >> 1) & 7) == 0 && ((ent[0].attrs >> 15) & 1) == 0,
              "Private page attrs wrong: %#llx", (unsigned long long)ent[0].attrs);
        CHECK((ent[1].attrs & 1) && ((ent[1].attrs >> 1) & 7) == 1 && ((ent[1].attrs >> 15) & 1) == 1,
              "Shared view page attrs wrong: %#llx", (unsigned long long)ent[1].attrs);
        CHECK(ent[2].attrs == 0, "PAGE_NOACCESS page should have attrs=0, got %#llx", (unsigned long long)ent[2].attrs);

        /* NtQueryVirtualMemory(cls=4) also preserves LastError */
        SetLastError(0x55AA3311u);
        SIZE_T rl = 0;
        CHECK(pQvm(GetCurrentProcess(), NULL, 4, ent, sizeof ent, &rl) == 0 && rl == sizeof ent,
              "NtQueryVirtualMemory(cls=4) local failed");
        CHECK(GetLastError() == 0x55AA3311u, "NtQueryVirtualMemory(cls=4) clobbered LastError: %#lx", GetLastError());
    }
    if (view) UnmapViewOfFile(view);
    if (map) CloseHandle(map);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (priv) VirtualFree(priv, 0, MEM_RELEASE);

    /* Fix #6 (remote): K32QueryWorkingSetEx + NtQueryVirtualMemory(cls=4) on remote process */
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(cmd, L"\"%s\" --sleep", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        void *r_rw = VirtualAllocEx(pi.hProcess, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *r_na = VirtualAllocEx(pi.hProcess, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(r_rw && r_na, "VirtualAllocEx in remote child");
        if (r_rw && r_na) {
            BYTE b = 42;
            SIZE_T wr = 0;
            CHECK(WriteProcessMemory(pi.hProcess, r_rw, &b, 1, &wr) && wr == 1, "WriteProcessMemory r_rw");
            MY_WSEX rent[2] = { { r_rw, 0 }, { r_na, 0 } };
            CHECK(pQwse(pi.hProcess, rent, sizeof rent), "K32QueryWorkingSetEx remote failed: %lu", GetLastError());
            CHECK((rent[0].attrs & 1) && (((rent[0].attrs >> 4) & 0x7FF) == PAGE_READWRITE) &&
                  ((rent[0].attrs >> 1) & 7) == 0 && ((rent[0].attrs >> 15) & 1) == 0,
                  "Remote private RW attrs wrong: %#llx", (unsigned long long)rent[0].attrs);
            CHECK(rent[1].attrs == 0, "Remote PAGE_NOACCESS should have attrs=0, got %#llx", (unsigned long long)rent[1].attrs);

            memset(rent, 0, sizeof rent);
            rent[0].va = r_rw; rent[1].va = r_na;
            SIZE_T rl = 0;
            CHECK(pQvm(pi.hProcess, NULL, 4, rent, sizeof rent, &rl) == 0 && rl == sizeof rent,
                  "NtQueryVirtualMemory(cls=4) remote failed");
            CHECK((rent[0].attrs & 1) && (((rent[0].attrs >> 4) & 0x7FF) == PAGE_READWRITE) &&
                  ((rent[0].attrs >> 1) & 7) == 0 && ((rent[0].attrs >> 15) & 1) == 0,
                  "Remote QVM(cls=4) RW attrs wrong: %#llx", (unsigned long long)rent[0].attrs);
            CHECK(rent[1].attrs == 0, "Remote QVM(cls=4) NA attrs wrong: %#llx", (unsigned long long)rent[1].attrs);
        }
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CHECK(0, "CreateProcessW --sleep failed: %lu", GetLastError());
    }
}

    /* ---- 7. RtlUnicodeStringToAnsiString(alloc=FALSE) MaximumLength==0 preserves Length (Win11 26100) ---- */
typedef NTSTATUS (WINAPI *pRtlU2A_t)(ANSI_STRING *, const UNICODE_STRING *, BOOLEAN);
static void test_rtl_u2a_zero_maxlen(void)
{
    pRtlU2A_t pU2A = (pRtlU2A_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlUnicodeStringToAnsiString");
    CHECK(pU2A != NULL, "Resolve RtlUnicodeStringToAnsiString");
    if (!pU2A) return;
    WCHAR w[] = L"hello";
    UNICODE_STRING src = { 10, 12, w };
    char buf[8] = "ZZZZZZZ";
    ANSI_STRING dst = { 99, 0, buf };
    NTSTATUS st = pU2A(&dst, &src, FALSE);
    CHECK(st == (NTSTATUS)0x80000005u && dst.Length == 99 && buf[0] == 'Z',
          "RtlUnicodeStringToAnsiString(MaxLen=0): st=%#lx len=%u buf0=%c",
          (unsigned long)st, (unsigned)dst.Length, buf[0]);
}

/* ---- 8. CheckTokenMembership pointer probes & restricted-SID enforcement ---- */
static volatile LONG g_ctm_armed;
static volatile DWORD g_ctm_exc;
static jmp_buf g_ctm_jb;
static LONG CALLBACK ctm_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_ctm_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_ctm_armed = 0;
    g_ctm_exc = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_ctm_jb, 1);
}
static void test_check_token_membership(void)
{
    BYTE sid_world[SECURITY_MAX_SID_SIZE], sid_users[SECURITY_MAX_SID_SIZE];
    DWORD l1 = sizeof sid_world, l2 = sizeof sid_users;
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, sid_world, &l1), "WinWorldSid");
    CHECK(CreateWellKnownSid(WinBuiltinUsersSid, NULL, sid_users, &l2), "WinBuiltinUsersSid");

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro && na, "VirtualAlloc ro/na");
    if (ro && na) {
        BOOL member = TRUE;
        PVOID vh = AddVectoredExceptionHandler(1, ctm_veh);
        g_ctm_exc = 0;
        if (setjmp(g_ctm_jb) == 0) {
            g_ctm_armed = 1;
            CheckTokenMembership(NULL, sid_world, (BOOL *)ro);
            g_ctm_armed = 0;
        }
        CHECK(g_ctm_exc == EXCEPTION_ACCESS_VIOLATION,
              "CheckTokenMembership RO out -> AV (exc=%#lx)", (unsigned long)g_ctm_exc);
        SetLastError(0);
        CHECK(!CheckTokenMembership(NULL, na, &member) && GetLastError() == ERROR_NOACCESS,
              "CheckTokenMembership NA sid -> ERROR_NOACCESS (err=%lu)", GetLastError());
        typedef BOOL (WINAPI *pCtme_t)(HANDLE, PSID, DWORD, BOOL *);
        pCtme_t pCtme = (pCtme_t)(void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "CheckTokenMembershipEx");
        if (pCtme) {
            g_ctm_exc = 0;
            if (setjmp(g_ctm_jb) == 0) {
                g_ctm_armed = 1;
                pCtme(NULL, sid_world, 0xFF, (BOOL *)ro);
                g_ctm_armed = 0;
            }
            CHECK(g_ctm_exc == EXCEPTION_ACCESS_VIOLATION,
                  "CheckTokenMembershipEx bad flags + RO out -> AV (exc=%#lx)", (unsigned long)g_ctm_exc);
        }
        if (vh) RemoveVectoredExceptionHandler(vh);
        VirtualFree(ro, 0, MEM_RELEASE);
        VirtualFree(na, 0, MEM_RELEASE);
    }

    HANDLE proc = NULL, imp = NULL, rtok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &proc), "OpenProcessToken");
    if (proc) {
        CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp), "DuplicateTokenEx");
        if (imp) {
            SID_AND_ATTRIBUTES rest = { sid_world, 0 };
            CHECK(CreateRestrictedToken(imp, 0, 0, NULL, 0, NULL, 1, &rest, &rtok), "CreateRestrictedToken");
            if (rtok) {
                BOOL m = FALSE;
                CHECK(CheckTokenMembership(rtok, sid_world, &m) && m, "Restricted token must include restricting SID Everyone");
                m = TRUE;
                CHECK(CheckTokenMembership(rtok, sid_users, &m) && !m,
                      "Restricted token must NOT report membership for non-restricting SID Users");
                m = FALSE;
                CHECK(CheckTokenMembership(imp, sid_users, &m) && m, "Unrestricted imp token still has Users");
                CloseHandle(rtok);
            }
            CloseHandle(imp);
        }
        CloseHandle(proc);
    }
}

/* ---- 9. CallNamedPipeW contention deadline retry loop ---- */
static WCHAR g_pipe_name[128];
static HANDLE g_pipe_ready, g_pipe_go;

static DWORD WINAPI pipe_server_fn(LPVOID arg)
{
    int clients = (int)(INT_PTR)arg;
    HANDLE hp = CreateNamedPipeW(g_pipe_name, PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                 1, 256, 256, 200, NULL);
    if (hp == INVALID_HANDLE_VALUE) return 1;
    SetEvent(g_pipe_ready);
    for (int i = 0; i < clients; i++) {
        if (!ConnectNamedPipe(hp, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) break;
        char in[32] = { 0 };
        DWORD nr = 0, nw = 0;
        if (ReadFile(hp, in, sizeof in, &nr, NULL)) {
            Sleep(15); /* hold instance busy while other clients contend */
            WriteFile(hp, "OK", 2, &nw, NULL);
            FlushFileBuffers(hp);
        }
        DisconnectNamedPipe(hp);
    }
    CloseHandle(hp);
    return 0;
}

static DWORD WINAPI pipe_client_fn(LPVOID arg)
{
    (void)arg;
    WaitForSingleObject(g_pipe_go, 5000);
    char out[32] = { 0 };
    DWORD nr = 0;
    BOOL ok = CallNamedPipeW(g_pipe_name, (LPVOID)"HI", 2, out, sizeof out, &nr, 5000);
    return (ok && nr == 2 && memcmp(out, "OK", 2) == 0) ? 0 : 1;
}

static void test_call_named_pipe_retry(void)
{
    wsprintfW(g_pipe_name, L"\\\\.\\pipe\\tt_wave1154_%lu", GetCurrentProcessId());
    g_pipe_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_pipe_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    const int NCLIENTS = 4;
    HANDLE srv = CreateThread(NULL, 0, pipe_server_fn, (LPVOID)(INT_PTR)NCLIENTS, 0, NULL);
    WaitForSingleObject(g_pipe_ready, 5000);

    HANDLE cli[4];
    for (int i = 0; i < NCLIENTS; i++)
        cli[i] = CreateThread(NULL, 0, pipe_client_fn, NULL, 0, NULL);
    Sleep(10);
    SetEvent(g_pipe_go);
    WaitForMultipleObjects(NCLIENTS, cli, TRUE, 10000);
    int ok_cnt = 0;
    for (int i = 0; i < NCLIENTS; i++) {
        DWORD ec = 1;
        GetExitCodeThread(cli[i], &ec);
        if (ec == 0) ok_cnt++;
        CloseHandle(cli[i]);
    }
    WaitForSingleObject(srv, 5000);
    CloseHandle(srv);
    CloseHandle(g_pipe_ready);
    CloseHandle(g_pipe_go);
    CHECK(ok_cnt == NCLIENTS, "CallNamedPipeW contention: only %d/%d clients succeeded", ok_cnt, NCLIENTS);

    /* NMPWAIT_NOWAIT (1) on a busy single-instance pipe fails immediately with ERROR_PIPE_BUSY */
    wsprintfW(g_pipe_name, L"\\\\.\\pipe\\tt_wave1154_nw_%lu", GetCurrentProcessId());
    HANDLE hp = CreateNamedPipeW(g_pipe_name, PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                 1, 256, 256, 500, NULL);
    HANDLE hc = CreateFileW(g_pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (hp != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
        char ob[16]; DWORD nr = 0;
        SetLastError(0);
        BOOL r = CallNamedPipeW(g_pipe_name, (LPVOID)"x", 1, ob, sizeof ob, &nr, NMPWAIT_NOWAIT);
        CHECK(!r && GetLastError() == ERROR_PIPE_BUSY, "CallNamedPipeW NMPWAIT_NOWAIT: r=%d err=%lu", r, GetLastError());
    }
    if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
    if (hp != INVALID_HANDLE_VALUE) CloseHandle(hp);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--sleep")) {
        Sleep(10000);
        return 0;
    }
    test_xsave_fpxs();
#ifdef _WIN64
    test_chaininfo_save_base();
#endif
    test_stack_walk_jit();
    test_ldr_hardening();
    test_working_set();
    test_rtl_u2a_zero_maxlen();
    test_check_token_membership();
    test_call_named_pipe_retry();

    if (failures) {
        fprintf(stderr, "WAVE_1154 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_1154 OK\n");
    return 0;
}
