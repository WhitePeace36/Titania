/* Regression tests for VM-HBROKER-P2P3:
 *   xthread  W19-189: 64->32 CreateRemoteThread(Ex)/NtCreateThreadEx/RtlCreateUserThread work;
 *                     32->64 fail with ERROR_ACCESS_DENIED (5) / STATUS_ACCESS_DENIED (0xC0000022)
 *                     and 32->64 GetThreadContext fails with ERROR_INVALID_PARAMETER (87).
 *   nonlaa   W11-3g & non-LAA boundaries: VirtualAlloc2 with LowestStartingAddress and no
 *                     HighestEndingAddress stays below 2 GiB (0x7FFF0000 -> NULL/87).
 *   vqbatch  ANTI-13: batched cross-process VirtualQueryEx coherence across protect/commit/decommit/
 *                     release/guard-lift/COW/map/exit + RPC speedup vs unbatched broker RPC.
 *   turn     LPF-9:   concurrent HB_TTHREAD turn_enter/turn_leave with waiter-gated condvar.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { HANDLE UniqueProcess; HANDLE UniqueThread; } CLIENT_ID_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes;
    void *SecurityDescriptor; void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef NTSTATUS_ (WINAPI *pNtCreateThreadEx_t)(
    HANDLE *ThreadHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES_ *ObjectAttributes,
    HANDLE ProcessHandle, void *StartRoutine, void *Argument, ULONG CreateFlags,
    SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize, void *AttributeList);
typedef NTSTATUS_ (WINAPI *pRtlCreateUserThread_t)(
    HANDLE ProcessHandle, void *SecurityDescriptor, BOOLEAN CreateSuspended,
    ULONG StackZeroBits, SIZE_T StackReserved, SIZE_T StackCommit,
    void *StartAddress, void *StartParameter, HANDLE *ThreadHandle, CLIENT_ID_ *ClientId);
typedef NTSTATUS_ (WINAPI *pNtQueryVirtualMemory_t)(
    HANDLE ProcessHandle, const void *BaseAddress, int InfoClass,
    void *Buffer, SIZE_T BufferLen, SIZE_T *ReturnLen);

typedef struct {
    void *LowestStartingAddress;
    void *HighestEndingAddress;
    SIZE_T Alignment;
} MEM_ADDR_REQ_;

typedef struct {
    struct {
        ULONG64 Type : 8;
        ULONG64 Reserved : 56;
    } DUMMYSTRUCTNAME;
    union {
        ULONG64 ULong64;
        void *Pointer;
        SIZE_T Size;
        HANDLE Handle;
        ULONG ULong;
    } DUMMYUNIONNAME;
} MEM_EXT_PARAM_;

typedef void * (WINAPI *pVirtualAlloc2_t)(
    HANDLE Process, void *BaseAddress, SIZE_T Size, ULONG AllocationType,
    ULONG PageProtection, MEM_EXT_PARAM_ *ExtendedParameters, ULONG ParameterCount);

/* ---- Pipe-based child launcher ---- */
typedef struct {
    PROCESS_INFORMATION pi;
    HANDLE in_wr;
    HANDLE out_rd;
} child_proc;

static BOOL spawn_child(const char *exe, const char *args, child_proc *cp)
{
    memset(cp, 0, sizeof *cp);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE in_rd = NULL, in_wr = NULL, out_rd = NULL, out_wr = NULL;
    if (!CreatePipe(&in_rd, &in_wr, &sa, 0)) return FALSE;
    if (!CreatePipe(&out_rd, &out_wr, &sa, 0)) { CloseHandle(in_rd); CloseHandle(in_wr); return FALSE; }
    SetHandleInformation(in_wr, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_rd;
    si.hStdOutput = out_wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    char cmd[2048];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &cp->pi);
    CloseHandle(in_rd);
    CloseHandle(out_wr);
    if (!ok) {
        CloseHandle(in_wr);
        CloseHandle(out_rd);
        return FALSE;
    }
    cp->in_wr = in_wr;
    cp->out_rd = out_rd;
    return TRUE;
}

static BOOL read_line(HANDLE rd, char *buf, size_t cap)
{
    size_t n = 0;
    while (n + 1 < cap) {
        char c = 0;
        DWORD got = 0;
        if (!ReadFile(rd, &c, 1, &got, NULL) || got == 0) break;
        if (c == '\r') continue;
        if (c == '\n') { buf[n] = '\0'; return TRUE; }
        buf[n++] = c;
    }
    buf[n] = '\0';
    return n > 0;
}

static void close_child(child_proc *cp, BOOL expect_zero)
{
    if (cp->in_wr) { CloseHandle(cp->in_wr); cp->in_wr = NULL; }
    if (cp->out_rd) { CloseHandle(cp->out_rd); cp->out_rd = NULL; }
    if (cp->pi.hProcess) {
        DWORD w = WaitForSingleObject(cp->pi.hProcess, 4000);
        CHECK(w == WAIT_OBJECT_0, "child wait=%lu", w);
        if (w != WAIT_OBJECT_0) TerminateProcess(cp->pi.hProcess, 99);
        if (expect_zero && w == WAIT_OBJECT_0) {
            DWORD ec = 999;
            GetExitCodeProcess(cp->pi.hProcess, &ec);
            CHECK(ec == 0, "child exit=%lu", ec);
        }
        CloseHandle(cp->pi.hProcess);
        cp->pi.hProcess = NULL;
    }
    if (cp->pi.hThread) { CloseHandle(cp->pi.hThread); cp->pi.hThread = NULL; }
}

/* ============================================================================
 * 1. W19-189: cross-bitness remote threads & GetThreadContext
 * ============================================================================ */
static int run_child_xthread(void)
{
    unsigned char *stub = (unsigned char *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!stub) return 2;
#ifdef _WIN64
    /* lea eax, [rcx+1]; ret */
    static const unsigned char code[] = { 0x8D, 0x41, 0x01, 0xC3 };
#else
    /* mov eax, [esp+4]; inc eax; ret 4 */
    static const unsigned char code[] = { 0x8B, 0x44, 0x24, 0x04, 0x40, 0xC2, 0x04, 0x00 };
#endif
    memcpy(stub, code, sizeof code);
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof code);
    printf("STUB %llx\n", (unsigned long long)(uintptr_t)stub);
    fflush(stdout);
    char b = 0;
    DWORD got = 0;
    ReadFile(GetStdHandle(STD_INPUT_HANDLE), &b, 1, &got, NULL);
    VirtualFree(stub, 0, MEM_RELEASE);
    return 0;
}

static int run_xthread(const char *other_exe)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtCreateThreadEx_t pNtCTE = (pNtCreateThreadEx_t)(void *)GetProcAddress(ntdll, "NtCreateThreadEx");
    pRtlCreateUserThread_t pRtlCUT = (pRtlCreateUserThread_t)(void *)GetProcAddress(ntdll, "RtlCreateUserThread");
    CHECK(pNtCTE && pRtlCUT, "ntdll exports missing");
    if (!pNtCTE || !pRtlCUT) return 1;

    child_proc cp;
    if (!spawn_child(other_exe, "child_xthread", &cp)) {
        CHECK(0, "spawn_child(%s) failed err=%lu", other_exe, GetLastError());
        return 1;
    }

    char line[128] = "";
    CHECK(read_line(cp.out_rd, line, sizeof line), "failed reading STUB line");
    unsigned long long stub_u64 = 0;
    CHECK(sscanf(line, "STUB %llx", &stub_u64) == 1 && stub_u64 != 0, "bad STUB line: '%s'", line);

#ifdef _WIN64
    /* 64-bit caller -> 32-bit target: all 4 APIs MUST SUCCEED and run 32-bit stub */
    void *stub = (void *)(uintptr_t)stub_u64;
    CHECK(stub_u64 < 0x100000000ULL, "32-bit child stub above 4 GiB: %llx", stub_u64);

    /* 1a. CreateRemoteThread immediate */
    {
        DWORD tid = 0, ec = 0;
        SetLastError(0xdeadbeef);
        HANDLE h = CreateRemoteThread(cp.pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)stub, (void *)(uintptr_t)7, 0, &tid);
        CHECK(h != NULL && tid != 0, "64->32 CreateRemoteThread failed h=%p tid=%lu err=%lu", h, tid, GetLastError());
        if (h) {
            CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "64->32 CreateRemoteThread wait timeout");
            CHECK(GetExitCodeThread(h, &ec) && ec == 8, "64->32 CreateRemoteThread exit=%lu want 8", ec);
            CloseHandle(h);
        }
    }

    /* 1b. CreateRemoteThread CREATE_SUSPENDED + Wow64GetThreadContext + GetThreadContext + Resume */
    {
        DWORD tid = 0, ec = 0;
        HANDLE h = CreateRemoteThread(cp.pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)stub, (void *)(uintptr_t)7, CREATE_SUSPENDED, &tid);
        CHECK(h != NULL && tid != 0, "64->32 CreateRemoteThread(SUSP) failed err=%lu", GetLastError());
        if (h) {
            WOW64_CONTEXT wc;
            memset(&wc, 0, sizeof wc);
            wc.ContextFlags = WOW64_CONTEXT_FULL;
            CHECK(Wow64GetThreadContext(h, &wc), "64->32 Wow64GetThreadContext failed err=%lu", GetLastError());
            CHECK((wc.SegCs & 0xFFFF) == 0x23, "64->32 Wow64GetThreadContext SegCs=%#lx want 0x23", (unsigned long)wc.SegCs);
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_FULL;
            CHECK(GetThreadContext(h, &ctx), "64->32 GetThreadContext failed err=%lu", GetLastError());
            DWORD prev = ResumeThread(h);
            CHECK(prev == 1, "64->32 ResumeThread prev=%lu want 1", prev);
            CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "64->32 suspended wait timeout");
            CHECK(GetExitCodeThread(h, &ec) && ec == 8, "64->32 suspended exit=%lu want 8", ec);
            CloseHandle(h);
        }
    }

    /* 1c. CreateRemoteThreadEx */
    {
        DWORD tid = 0, ec = 0;
        HANDLE h = CreateRemoteThreadEx(cp.pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)stub, (void *)(uintptr_t)9, 0, NULL, &tid);
        CHECK(h != NULL && tid != 0, "64->32 CreateRemoteThreadEx failed err=%lu", GetLastError());
        if (h) {
            CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "64->32 CreateRemoteThreadEx wait timeout");
            CHECK(GetExitCodeThread(h, &ec) && ec == 10, "64->32 CreateRemoteThreadEx exit=%lu want 10", ec);
            CloseHandle(h);
        }
    }

    /* 1d. NtCreateThreadEx immediate */
    {
        HANDLE h = NULL;
        DWORD ec = 0;
        NTSTATUS_ st = pNtCTE(&h, THREAD_ALL_ACCESS, NULL, cp.pi.hProcess, stub, (void *)(uintptr_t)11, 0, 0, 0, 0, NULL);
        CHECK(st == 0 && h != NULL, "64->32 NtCreateThreadEx st=%#lx h=%p", (unsigned long)st, h);
        if (h) {
            CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "64->32 NtCreateThreadEx wait timeout");
            CHECK(GetExitCodeThread(h, &ec) && ec == 12, "64->32 NtCreateThreadEx exit=%lu want 12", ec);
            CloseHandle(h);
        }
    }

    /* 1e. NtCreateThreadEx suspended */
    {
        HANDLE h = NULL;
        DWORD ec = 0;
        NTSTATUS_ st = pNtCTE(&h, THREAD_ALL_ACCESS, NULL, cp.pi.hProcess, stub, (void *)(uintptr_t)13, 1 /* CREATE_SUSPENDED */, 0, 0, 0, NULL);
        CHECK(st == 0 && h != NULL, "64->32 NtCreateThreadEx(SUSP) st=%#lx h=%p", (unsigned long)st, h);
        if (h) {
            WOW64_CONTEXT wc;
            memset(&wc, 0, sizeof wc);
            wc.ContextFlags = WOW64_CONTEXT_FULL;
            CHECK(Wow64GetThreadContext(h, &wc), "64->32 NtCTE(SUSP) Wow64GetThreadContext err=%lu", GetLastError());
            CHECK(ResumeThread(h) == 1, "64->32 NtCTE(SUSP) ResumeThread");
            CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "64->32 NtCTE(SUSP) wait timeout");
            CHECK(GetExitCodeThread(h, &ec) && ec == 14, "64->32 NtCTE(SUSP) exit=%lu want 14", ec);
            CloseHandle(h);
        }
    }

    /* 1f. RtlCreateUserThread */
    {
        HANDLE h = NULL;
        CLIENT_ID_ cid = { NULL, NULL };
        DWORD ec = 0;
        NTSTATUS_ st = pRtlCUT(cp.pi.hProcess, NULL, FALSE, 0, 0, 0, stub, (void *)(uintptr_t)15, &h, &cid);
        CHECK(st == 0 && h != NULL && cid.UniqueThread != NULL, "64->32 RtlCreateUserThread st=%#lx h=%p", (unsigned long)st, h);
        if (h) {
            CHECK(WaitForSingleObject(h, 3000) == WAIT_OBJECT_0, "64->32 RtlCreateUserThread wait timeout");
            CHECK(GetExitCodeThread(h, &ec) && ec == 16, "64->32 RtlCreateUserThread exit=%lu want 16", ec);
            CloseHandle(h);
        }
    }
#else
    /* 32-bit caller -> 64-bit target: remote thread creation MUST fail with ACCESS_DENIED (5 / 0xC0000022),
     * and GetThreadContext on 64-bit target primary thread MUST fail with ERROR_INVALID_PARAMETER (87). */
    void *stub = (void *)(uintptr_t)(stub_u64 & 0xFFFFFFFFu);

    {
        DWORD tid = 0x1234;
        SetLastError(0xdeadbeef);
        HANDLE h = CreateRemoteThread(cp.pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)stub, (void *)7, 0, &tid);
        CHECK(h == NULL && GetLastError() == ERROR_ACCESS_DENIED, "32->64 CreateRemoteThread h=%p err=%lu want NULL/5", h, GetLastError());
        if (h) CloseHandle(h);
    }
    {
        DWORD tid = 0;
        SetLastError(0xdeadbeef);
        HANDLE h = CreateRemoteThread(cp.pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)stub, (void *)7, CREATE_SUSPENDED, &tid);
        CHECK(h == NULL && GetLastError() == ERROR_ACCESS_DENIED && tid == 0,
              "32->64 CreateRemoteThread(SUSP) h=%p err=%lu tid=%lu want NULL/5/0", h, GetLastError(), tid);
        if (h) CloseHandle(h);
    }
    {
        DWORD tid = 0;
        SetLastError(0xdeadbeef);
        HANDLE h = CreateRemoteThreadEx(cp.pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)stub, (void *)7, 0, NULL, &tid);
        CHECK(h == NULL && GetLastError() == ERROR_ACCESS_DENIED && tid == 0,
              "32->64 CreateRemoteThreadEx h=%p err=%lu tid=%lu want NULL/5/0", h, GetLastError(), tid);
        if (h) CloseHandle(h);
    }
    {
        HANDLE h = NULL;
        NTSTATUS_ st = pNtCTE(&h, THREAD_ALL_ACCESS, NULL, cp.pi.hProcess, stub, (void *)7, 0, 0, 0, 0, NULL);
        CHECK(st == (NTSTATUS_)0xC0000022 && h == NULL, "32->64 NtCreateThreadEx st=%#lx want 0xC0000022", (unsigned long)st);
        if (h) CloseHandle(h);
    }
    {
        HANDLE h = NULL;
        NTSTATUS_ st = pNtCTE(&h, THREAD_ALL_ACCESS, NULL, cp.pi.hProcess, stub, (void *)7, 1, 0, 0, 0, NULL);
        CHECK(st == (NTSTATUS_)0xC0000022 && h == NULL, "32->64 NtCreateThreadEx(SUSP) st=%#lx want 0xC0000022", (unsigned long)st);
        if (h) CloseHandle(h);
    }
    {
        HANDLE h = NULL;
        CLIENT_ID_ cid = { NULL, NULL };
        NTSTATUS_ st = pRtlCUT(cp.pi.hProcess, NULL, FALSE, 0, 0, 0, stub, (void *)7, &h, &cid);
        CHECK(st == (NTSTATUS_)0xC0000022 && h == NULL, "32->64 RtlCreateUserThread st=%#lx want 0xC0000022", (unsigned long)st);
        if (h) CloseHandle(h);
    }
    {
        DWORD sp = SuspendThread(cp.pi.hThread);
        CHECK(sp == 0, "32->64 SuspendThread(first) prev=%lu want 0", sp);
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_FULL;
        SetLastError(0xdeadbeef);
        BOOL gok = GetThreadContext(cp.pi.hThread, &ctx);
        CHECK(!gok && GetLastError() == ERROR_INVALID_PARAMETER,
              "32->64 GetThreadContext(first) ok=%d err=%lu want 0/87", gok, GetLastError());
        DWORD rp = ResumeThread(cp.pi.hThread);
        CHECK(rp == 1, "32->64 ResumeThread(first) prev=%lu want 1", rp);
    }
#endif

    CHECK(WaitForSingleObject(cp.pi.hProcess, 0) == WAIT_TIMEOUT, "child died unexpectedly");
    close_child(&cp, TRUE);
    if (g_fail) return 1;
    printf("TEST_VM_HBROKER_P2P3_1440 XTHREAD OK\n");
    return 0;
}

/* ============================================================================
 * 2. W11-3g & non-LAA address visibility (< 2 GiB, boundary 0x7FFF0000)
 * ============================================================================ */
static int run_nonlaa(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pVirtualAlloc2_t pVA2 = kb ? (pVirtualAlloc2_t)(void *)GetProcAddress(kb, "VirtualAlloc2") : NULL;
    CHECK(pVA2 != NULL, "VirtualAlloc2 missing");
    if (!pVA2) return 1;

    /* Plain VirtualAlloc + MEM_TOP_DOWN must stay below 0x7FFF0000 */
    void *p1 = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *p2 = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE);
    CHECK(p1 && (uintptr_t)p1 < 0x7FFF0000u, "VirtualAlloc p1=%p >= 2GiB", p1);
    CHECK(p2 && (uintptr_t)p2 < 0x7FFF0000u, "VirtualAlloc(TOP_DOWN) p2=%p >= 2GiB", p2);
    if (p1) VirtualFree(p1, 0, MEM_RELEASE);
    if (p2) VirtualFree(p2, 0, MEM_RELEASE);

    /* VirtualAlloc2 with LowestStartingAddress and no HighestEndingAddress:
     * Win11 26100 (RUN21 EE 3) keeps non-LAA allocations below 2 GiB (even with MEM_TOP_DOWN),
     * and fails with ERROR_INVALID_PARAMETER (87) for LowestStartingAddress >= 0x7FFF0000. */
    static const uintptr_t ok_lows[] = { 0, 0x10000u, 0x10000000u, 0x7F000000u };
    for (int td = 0; td < 2; td++) {
        ULONG fl = MEM_RESERVE | (td ? MEM_TOP_DOWN : 0);
        for (size_t i = 0; i < sizeof ok_lows / sizeof ok_lows[0]; i++) {
            MEM_ADDR_REQ_ req = { (void *)ok_lows[i], NULL, 0 };
            MEM_EXT_PARAM_ ep;
            memset(&ep, 0, sizeof ep);
            ep.Type = 1; /* MemExtendedParameterAddressRequirements */
            ep.Pointer = &req;
            void *p = pVA2(NULL, NULL, 0x10000, fl, PAGE_READWRITE, &ep, 1);
            CHECK(p != NULL && (uintptr_t)p >= ok_lows[i] && (uintptr_t)p + 0x10000 <= 0x7FFF0000u,
                  "VA2 td=%d lo=%#lx -> %p err=%lu", td, (unsigned long)ok_lows[i], p, GetLastError());
            if (p) VirtualFree(p, 0, MEM_RELEASE);
        }

        static const uintptr_t bad_lows[] = {
            0x7FFF0000u, 0x80000000u, 0x90000000u
#ifdef _WIN64
            , (uintptr_t)0x100000000ULL, (uintptr_t)0x200000000ULL
#endif
        };
        for (size_t i = 0; i < sizeof bad_lows / sizeof bad_lows[0]; i++) {
            MEM_ADDR_REQ_ req = { (void *)bad_lows[i], NULL, 0 };
            MEM_EXT_PARAM_ ep;
            memset(&ep, 0, sizeof ep);
            ep.Type = 1;
            ep.Pointer = &req;
            SetLastError(0xdeadbeef);
            void *p = pVA2(NULL, NULL, 0x10000, fl, PAGE_READWRITE, &ep, 1);
            CHECK(p == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "VA2 td=%d bad lo=%#llx -> %p err=%lu want NULL/87",
                  td, (unsigned long long)bad_lows[i], p, GetLastError());
            if (p) VirtualFree(p, 0, MEM_RELEASE);
        }
    }

    /* Unaligned LowestStartingAddress with 1 MiB alignment -> NULL/87 on both x64 & i386 (RUN21 EE 3) */
    {
        MEM_ADDR_REQ_ req = { (void *)0x10000u, NULL, 0x100000u };
        MEM_EXT_PARAM_ ep;
        memset(&ep, 0, sizeof ep);
        ep.Type = 1;
        ep.Pointer = &req;
        SetLastError(0xdeadbeef);
        void *p = pVA2(NULL, NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE, &ep, 1);
        CHECK(p == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "VA2 unaligned lo=0x10000 align=1M -> %p err=%lu want NULL/87", p, GetLastError());
        if (p) VirtualFree(p, 0, MEM_RELEASE);
    }

#ifdef _WIN64
    /* Explicit HighestEndingAddress above 2 GiB:
     * - [0x7FFF0000, 0x8FFEFFFF] lies inside reserved [0x7FFF0000, 0xFFFFFFFF] -> NULL/8
     * - [0x100000000, 0x10FFFFFFF] succeeds above 2 GiB (RUN21 sweep327 x64 lines 25-29)
     * - [0x100000000, 0x7FFFFFFEFFFF] (explicit tt_max_app_address) succeeds above 2 GiB (review #672 F4) */
    {
        MEM_ADDR_REQ_ req = { (void *)(uintptr_t)0x7FFF0000ULL, (void *)(uintptr_t)0x8FFEFFFFULL, 0 };
        MEM_EXT_PARAM_ ep;
        memset(&ep, 0, sizeof ep);
        ep.Type = 1;
        ep.Pointer = &req;
        SetLastError(0xdeadbeef);
        void *p = pVA2(NULL, NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE, &ep, 1);
        CHECK(p == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
              "VA2 [7FFF0000, 8FFEFFFF] -> %p err=%lu want NULL/8", p, GetLastError());
        if (p) VirtualFree(p, 0, MEM_RELEASE);
    }
    {
        MEM_ADDR_REQ_ req = { (void *)(uintptr_t)0x100000000ULL, (void *)(uintptr_t)0x10FFFFFFFULL, 0 };
        MEM_EXT_PARAM_ ep;
        memset(&ep, 0, sizeof ep);
        ep.Type = 1;
        ep.Pointer = &req;
        void *p = pVA2(NULL, NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE, &ep, 1);
        CHECK(p != NULL && (uintptr_t)p >= (uintptr_t)0x100000000ULL && (uintptr_t)p <= (uintptr_t)0x10FFFFFFFULL,
              "VA2 [100000000, 10FFFFFFF] -> %p err=%lu", p, GetLastError());
        if (p) VirtualFree(p, 0, MEM_RELEASE);
    }
    {
        MEM_ADDR_REQ_ req = { (void *)(uintptr_t)0x100000000ULL, (void *)(uintptr_t)0x7FFFFFFEFFFFULL, 0 };
        MEM_EXT_PARAM_ ep;
        memset(&ep, 0, sizeof ep);
        ep.Type = 1;
        ep.Pointer = &req;
        void *p = pVA2(NULL, NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE, &ep, 1);
        CHECK(p != NULL && (uintptr_t)p >= (uintptr_t)0x100000000ULL && (uintptr_t)p <= (uintptr_t)0x7FFFFFFEFFFFULL,
              "VA2 [100000000, 7FFFFFFEFFFF] -> %p err=%lu", p, GetLastError());
        if (p) VirtualFree(p, 0, MEM_RELEASE);
    }
#else
    /* 32-bit non-LAA boundary 0x7FFF0000 / 0x7FFF1000 */
    {
        MEMORY_BASIC_INFORMATION m;
        SetLastError(0xdeadbeef);
        CHECK(VirtualQuery((void *)0x7FFF0000u, &m, sizeof m) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "i386 VirtualQuery(0x7FFF0000) err=%lu", GetLastError());
        CHECK(VirtualQuery((void *)0x7FFF1000u, &m, sizeof m) == sizeof m &&
              m.State == MEM_RESERVE && m.AllocationBase == (void *)0x7FFF0000u &&
              m.RegionSize == 0xFFFF0000u - 0x7FFF1000u,
              "i386 VirtualQuery(0x7FFF1000) state=%#lx ab=%p sz=%#lx",
              (unsigned long)m.State, m.AllocationBase, (unsigned long)m.RegionSize);
    }
#endif

    if (g_fail) return 1;
    printf("TEST_VM_HBROKER_P2P3_1440 NONLAA OK\n");
    return 0;
}

/* ============================================================================
 * 3. ANTI-13: batched cross-process VirtualQueryEx coherence + speedup
 * ============================================================================ */
#define VQ_NREG 200
#define VQ_STEP 0x10000u

static LONG WINAPI guard_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION)
        return EXCEPTION_CONTINUE_EXECUTION;
    return EXCEPTION_CONTINUE_SEARCH;
}

static int run_child_vq(const char *self_exe)
{
    PVOID veh = AddVectoredExceptionHandler(1, guard_veh);
    unsigned char *base = (unsigned char *)VirtualAlloc(NULL, (SIZE_T)VQ_NREG * VQ_STEP, MEM_RESERVE, PAGE_READWRITE);
    if (!base) return 2;
    for (int i = 0; i < VQ_NREG; i++) {
        if (i == 70) continue; /* leave chunk #70 MEM_RESERVE for live commit test */
        DWORD prot = (i & 1) ? PAGE_READONLY : PAGE_READWRITE;
        if (!VirtualAlloc(base + (SIZE_T)i * VQ_STEP, VQ_STEP, MEM_COMMIT, prot)) return 3;
    }
    unsigned char *free_blk = (unsigned char *)VirtualAlloc(NULL, VQ_STEP, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    unsigned char *guard_blk = (unsigned char *)VirtualAlloc(NULL, VQ_STEP, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
    HANDLE hmap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, VQ_STEP, NULL);
    unsigned char *cow_blk = hmap ? (unsigned char *)MapViewOfFile(hmap, FILE_MAP_COPY, 0, 0, VQ_STEP) : NULL;
    HANDLE hmap2 = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, VQ_STEP, NULL);
    unsigned char *view2 = NULL;
    /* Review #672 F1: separate PE copy loaded AS_DATAFILE uses tt_vm_mmap_user + synchronous munmap in FreeLibrary */
    char tmp_dir[MAX_PATH] = "", df_path[MAX_PATH] = "";
    GetTempPathA(sizeof tmp_dir, tmp_dir);
    snprintf(df_path, sizeof df_path, "%stt_vq_df_%lu.dll", tmp_dir, (unsigned long)GetCurrentProcessId());
    CopyFileA(self_exe, df_path, FALSE);
    HMODULE df_mod = LoadLibraryExA(df_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    uintptr_t df_addr = df_mod ? ((uintptr_t)df_mod & ~(uintptr_t)0xFFF) : 0;
    /* Review #672 F2: unnamed SEC_RESERVE section with two views (entry-0 REG_F_RVIEW must not be cached) */
    HANDLE hrsec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, VQ_STEP, NULL);
    unsigned char *rview1 = hrsec ? (unsigned char *)MapViewOfFile(hrsec, FILE_MAP_ALL_ACCESS, 0, 0, VQ_STEP) : NULL;
    unsigned char *rview2 = hrsec ? (unsigned char *)MapViewOfFile(hrsec, FILE_MAP_ALL_ACCESS, 0, 0, VQ_STEP) : NULL;
    if (!free_blk || !guard_blk || !cow_blk || !hmap2 || !df_mod || !rview1 || !rview2) return 4;

    printf("VQ %llx %llx %llx %llx %llx %llx\n",
           (unsigned long long)(uintptr_t)base,
           (unsigned long long)(uintptr_t)free_blk,
           (unsigned long long)(uintptr_t)guard_blk,
           (unsigned long long)(uintptr_t)cow_blk,
           (unsigned long long)df_addr,
           (unsigned long long)(uintptr_t)rview1);
    fflush(stdout);

    HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
    for (;;) {
        char cmd = 0;
        DWORD got = 0;
        if (!ReadFile(hin, &cmd, 1, &got, NULL) || got == 0 || cmd == 'q') break;
        if (cmd == 'p') {
            DWORD old = 0;
            VirtualProtect(base + 50u * VQ_STEP, VQ_STEP, PAGE_READONLY, &old);
            printf("K 0\n");
        } else if (cmd == 'd') {
            VirtualFree(base + 60u * VQ_STEP, VQ_STEP, MEM_DECOMMIT);
            printf("K 0\n");
        } else if (cmd == 'c') {
            VirtualAlloc(base + 70u * VQ_STEP, VQ_STEP, MEM_COMMIT, PAGE_READWRITE);
            printf("K 0\n");
        } else if (cmd == 'f') {
            VirtualFree(free_blk, 0, MEM_RELEASE);
            free_blk = NULL;
            printf("K 0\n");
        } else if (cmd == 'g') {
            volatile unsigned char v = guard_blk[0];
            (void)v;
            printf("K 0\n");
        } else if (cmd == 'w') {
            cow_blk[0] = 0x5A;
            printf("K 0\n");
        } else if (cmd == 'm') {
            view2 = (unsigned char *)MapViewOfFile(hmap2, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, VQ_STEP);
            printf("K %llx\n", (unsigned long long)(uintptr_t)view2);
        } else if (cmd == 'u') {
            if (df_mod) { FreeLibrary(df_mod); df_mod = NULL; }
            printf("K 0\n");
        } else if (cmd == 'r') {
            VirtualAlloc(rview2, VQ_STEP, MEM_COMMIT, PAGE_READWRITE);
            printf("K 0\n");
        }
        fflush(stdout);
    }
    if (rview2) UnmapViewOfFile(rview2);
    if (rview1) UnmapViewOfFile(rview1);
    if (hrsec) CloseHandle(hrsec);
    if (df_mod) FreeLibrary(df_mod);
    if (df_path[0]) DeleteFileA(df_path);
    if (view2) UnmapViewOfFile(view2);
    if (cow_blk) UnmapViewOfFile(cow_blk);
    if (hmap) CloseHandle(hmap);
    if (hmap2) CloseHandle(hmap2);
    if (guard_blk) VirtualFree(guard_blk, 0, MEM_RELEASE);
    if (free_blk) VirtualFree(free_blk, 0, MEM_RELEASE);
    VirtualFree(base, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);
    return 0;
}

static unsigned long long send_vq_cmd(child_proc *cp, char cmd)
{
    DWORD wr = 0;
    CHECK(WriteFile(cp->in_wr, &cmd, 1, &wr, NULL) && wr == 1, "write cmd '%c'", cmd);
    char line[128] = "";
    CHECK(read_line(cp->out_rd, line, sizeof line), "read ack for '%c'", cmd);
    unsigned long long val = 0;
    CHECK(sscanf(line, "K %llx", &val) == 1, "bad ack '%s' for '%c'", line, cmd);
    return val;
}

static int run_vqbatch(const char *self_exe)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtQueryVirtualMemory_t pNtQVM = (pNtQueryVirtualMemory_t)(void *)GetProcAddress(ntdll, "NtQueryVirtualMemory");
    CHECK(pNtQVM != NULL, "NtQueryVirtualMemory missing");

    child_proc cp;
    if (!spawn_child(self_exe, "child_vq", &cp)) {
        CHECK(0, "spawn_child(child_vq) failed err=%lu", GetLastError());
        return 1;
    }

    char line[256] = "";
    CHECK(read_line(cp.out_rd, line, sizeof line), "read VQ header");
    unsigned long long base_u = 0, free_u = 0, guard_u = 0, cow_u = 0, df_u = 0, rview_u = 0;
    CHECK(sscanf(line, "VQ %llx %llx %llx %llx %llx %llx", &base_u, &free_u, &guard_u, &cow_u, &df_u, &rview_u) == 6 && base_u != 0,
          "bad VQ header: '%s'", line);

    uintptr_t base = (uintptr_t)base_u;
    uintptr_t free_blk = (uintptr_t)free_u;
    uintptr_t guard_blk = (uintptr_t)guard_u;
    uintptr_t cow_blk = (uintptr_t)cow_u;
    uintptr_t df_blk = (uintptr_t)df_u;
    uintptr_t rview_blk = (uintptr_t)rview_u;
    MEMORY_BASIC_INFORMATION mbi;

    /* Walk 200 regions once to populate batch cache and verify initial state */
    for (int i = 0; i < VQ_NREG; i++) {
        uintptr_t a = base + (uintptr_t)i * VQ_STEP;
        SIZE_T r = VirtualQueryEx(cp.pi.hProcess, (const void *)a, &mbi, sizeof mbi);
        CHECK(r == sizeof mbi && (uintptr_t)mbi.BaseAddress == a && mbi.RegionSize == VQ_STEP,
              "init walk i=%d r=%lu base=%p sz=%#lx", i, (unsigned long)r, mbi.BaseAddress, (unsigned long)mbi.RegionSize);
        if (i == 70) {
            CHECK(mbi.State == MEM_RESERVE, "init i=70 state=%#lx want RESERVE", (unsigned long)mbi.State);
        } else {
            DWORD want = (i & 1) ? PAGE_READONLY : PAGE_READWRITE;
            CHECK(mbi.State == MEM_COMMIT && mbi.Protect == want,
                  "init i=%d state=%#lx prot=%#lx want %#lx", i, (unsigned long)mbi.State, (unsigned long)mbi.Protect, (unsigned long)want);
        }
    }
    /* Prime cache around free_blk, guard_blk, cow_blk too */
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)free_blk, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_COMMIT,
          "init free_blk");
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)guard_blk, &mbi, sizeof mbi) == sizeof mbi && (mbi.Protect & PAGE_GUARD),
          "init guard_blk prot=%#lx", (unsigned long)mbi.Protect);
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)cow_blk, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_WRITECOPY,
          "init cow_blk prot=%#lx", (unsigned long)mbi.Protect);

    /* Measure batched walk speed BEFORE mutating: 5 walks of 200 regions (1000 VQ calls)
     * vs 1000 unbatched single-RPC GetProcessHandleCount calls on the same child. */
    LARGE_INTEGER freq, t0, t1, t2;
    QueryPerformanceFrequency(&freq);
    DWORD hcnt = 0;
    GetProcessHandleCount(cp.pi.hProcess, &hcnt); /* warm connection */

    QueryPerformanceCounter(&t0);
    for (int w = 0; w < 5; w++) {
        for (int i = 0; i < VQ_NREG; i++) {
            uintptr_t a = base + (uintptr_t)i * VQ_STEP;
            if (VirtualQueryEx(cp.pi.hProcess, (const void *)a, &mbi, sizeof mbi) != sizeof mbi) {
                CHECK(0, "bench walk fail w=%d i=%d", w, i);
                break;
            }
        }
    }
    QueryPerformanceCounter(&t1);
    for (int i = 0; i < 5 * VQ_NREG; i++) {
        if (!GetProcessHandleCount(cp.pi.hProcess, &hcnt)) {
            CHECK(0, "GetProcessHandleCount fail i=%d", i);
            break;
        }
    }
    QueryPerformanceCounter(&t2);

    double vq_us = (double)(t1.QuadPart - t0.QuadPart) * 1e6 / (double)freq.QuadPart;
    double rpc_us = (double)(t2.QuadPart - t1.QuadPart) * 1e6 / (double)freq.QuadPart;
    double speedup = vq_us > 0.0 ? rpc_us / vq_us : 0.0;
    /* Batched VirtualQueryEx (~24 regions/RPC) must be dramatically faster than 1 RPC/call */
    CHECK(speedup >= 3.5, "ANTI-13 batch speedup too low: vq=%.0f us vs rpc=%.0f us (%.2fx, want >=3.5x)",
          vq_us, rpc_us, speedup);

    /* Coherence test 1: VirtualProtect inside cached batch (chunk #50: RW -> RO, merges with #49/#51) */
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)(base + 48u * VQ_STEP), &mbi, sizeof mbi) == sizeof mbi, "prime #48");
    send_vq_cmd(&cp, 'p');
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)(base + 50u * VQ_STEP), &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READONLY,
          "coherence VirtualProtect #50 prot=%#lx want RO", (unsigned long)mbi.Protect);

    /* Coherence test 2: VirtualFree(MEM_DECOMMIT) inside cached batch (chunk #60: COMMIT -> RESERVE) */
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)(base + 58u * VQ_STEP), &mbi, sizeof mbi) == sizeof mbi, "prime #58");
    send_vq_cmd(&cp, 'd');
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)(base + 60u * VQ_STEP), &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_RESERVE,
          "coherence MEM_DECOMMIT #60 state=%#lx want RESERVE", (unsigned long)mbi.State);

    /* Coherence test 3: VirtualAlloc(MEM_COMMIT) inside cached batch (chunk #70: RESERVE -> COMMIT) */
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)(base + 68u * VQ_STEP), &mbi, sizeof mbi) == sizeof mbi, "prime #68");
    send_vq_cmd(&cp, 'c');
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)(base + 70u * VQ_STEP), &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE,
          "coherence MEM_COMMIT #70 state=%#lx prot=%#lx", (unsigned long)mbi.State, (unsigned long)mbi.Protect);

    /* Coherence test 4: VirtualFree(MEM_RELEASE) -> MEM_FREE */
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)free_blk, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_COMMIT, "prime free_blk");
    send_vq_cmd(&cp, 'f');
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)free_blk, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_FREE,
          "coherence MEM_RELEASE state=%#lx want FREE", (unsigned long)mbi.State);

    /* Coherence test 5: PAGE_GUARD touch -> PAGE_GUARD lifted */
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)guard_blk, &mbi, sizeof mbi) == sizeof mbi && (mbi.Protect & PAGE_GUARD), "prime guard_blk");
    send_vq_cmd(&cp, 'g');
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)guard_blk, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE,
          "coherence PAGE_GUARD lift prot=%#lx want RW", (unsigned long)mbi.Protect);

    /* Coherence test 6: FILE_MAP_COPY write -> COW flips PAGE_WRITECOPY to PAGE_READWRITE */
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)cow_blk, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_WRITECOPY, "prime cow_blk");
    send_vq_cmd(&cp, 'w');
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)cow_blk, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE,
          "coherence COW prot=%#lx want RW", (unsigned long)mbi.Protect);

    /* Coherence test 7: new MapViewOfFile -> immediately visible as MEM_MAPPED */
    unsigned long long view2_u = send_vq_cmd(&cp, 'm');
    CHECK(view2_u != 0, "child MapViewOfFile failed");
    if (view2_u) {
        CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)(uintptr_t)view2_u, &mbi, sizeof mbi) == sizeof mbi &&
              mbi.State == MEM_COMMIT && mbi.Type == MEM_MAPPED,
              "coherence MapViewOfFile state=%#lx type=%#lx", (unsigned long)mbi.State, (unsigned long)mbi.Type);
    }

    /* Coherence test 7b (review #672 F1): raw munmap via FreeLibrary(LOAD_LIBRARY_AS_DATAFILE) -> MEM_FREE */
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)df_blk, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_COMMIT,
          "prime df_blk state=%#lx", (unsigned long)mbi.State);
    send_vq_cmd(&cp, 'u');
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)df_blk, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_FREE,
          "coherence munmap(datafile) state=%#lx want FREE", (unsigned long)mbi.State);

    /* Coherence test 7c (review #672 F2): entry-0 SEC_RESERVE MEM_MAPPED committed via sibling view */
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)rview_blk, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_RESERVE && mbi.Type == MEM_MAPPED,
          "prime rview_blk state=%#lx type=%#lx", (unsigned long)mbi.State, (unsigned long)mbi.Type);
    send_vq_cmd(&cp, 'r');
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)rview_blk, &mbi, sizeof mbi) == sizeof mbi &&
          mbi.State == MEM_COMMIT && mbi.Type == MEM_MAPPED,
          "coherence SEC_RESERVE sibling-view commit state=%#lx want COMMIT", (unsigned long)mbi.State);

    /* NtQueryVirtualMemory(cls=0) matches VirtualQueryEx */
    if (pNtQVM) {
        MEMORY_BASIC_INFORMATION mbi2;
        SIZE_T retl = 0;
        NTSTATUS_ st = pNtQVM(cp.pi.hProcess, (const void *)(base + 10u * VQ_STEP), 0, &mbi2, sizeof mbi2, &retl);
        CHECK(st == 0 && retl == sizeof mbi2 && (uintptr_t)mbi2.BaseAddress == base + 10u * VQ_STEP &&
              mbi2.State == MEM_COMMIT && mbi2.Protect == PAGE_READWRITE,
              "NtQueryVirtualMemory st=%#lx prot=%#lx", (unsigned long)st, (unsigned long)mbi2.Protect);
    }

    /* Coherence test 8: child exits -> VirtualQueryEx on cached address MUST fail (no stale hit) */
    CHECK(VirtualQueryEx(cp.pi.hProcess, (const void *)(base + 10u * VQ_STEP), &mbi, sizeof mbi) == sizeof mbi, "prime before exit");
    {
        char q = 'q';
        DWORD wr = 0;
        WriteFile(cp.in_wr, &q, 1, &wr, NULL);
        CloseHandle(cp.in_wr);
        cp.in_wr = NULL;
        CHECK(WaitForSingleObject(cp.pi.hProcess, 4000) == WAIT_OBJECT_0, "child exit timeout");
        SetLastError(0xdeadbeef);
        SIZE_T dead_r = VirtualQueryEx(cp.pi.hProcess, (const void *)(base + 10u * VQ_STEP), &mbi, sizeof mbi);
        CHECK(dead_r == 0, "VirtualQueryEx on exited child returned stale %lu", (unsigned long)dead_r);
    }

    close_child(&cp, TRUE);
    if (g_fail) return 1;
    printf("TEST_VM_HBROKER_P2P3_1440 VQBATCH OK (vq=%.0fus rpc=%.0fus %.2fx)\n", vq_us, rpc_us, speedup);
    return 0;
}

/* ============================================================================
 * 4. LPF-9: concurrent HB_TTHREAD turn_enter/turn_leave stress
 * ============================================================================ */
static DWORD WINAPI turn_child_worker(LPVOID arg)
{
    WaitForSingleObject((HANDLE)arg, 10000);
    return 0;
}

static int run_child_turn(void)
{
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD tid = 0;
    HANDLE th = CreateThread(NULL, 0, turn_child_worker, ev, 0, &tid);
    if (!ev || !th) return 2;
    printf("TID %lu\n", (unsigned long)tid);
    fflush(stdout);
    char b = 0;
    DWORD got = 0;
    ReadFile(GetStdHandle(STD_INPUT_HANDLE), &b, 1, &got, NULL);
    SetEvent(ev);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    CloseHandle(ev);
    return 0;
}

typedef struct {
    HANDLE hThread;
    volatile LONG fail;
} turn_arg;

static DWORD WINAPI turn_hammer(LPVOID p)
{
    turn_arg *a = (turn_arg *)p;
    for (int i = 0; i < 30; i++) {
        DWORD s = SuspendThread(a->hThread);
        if (s == (DWORD)-1) { InterlockedIncrement(&a->fail); break; }
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(a->hThread, &ctx)) InterlockedIncrement(&a->fail);
        DWORD r = ResumeThread(a->hThread);
        if (r == (DWORD)-1) { InterlockedIncrement(&a->fail); break; }
    }
    return 0;
}

static int run_turn(const char *self_exe)
{
    child_proc cp;
    if (!spawn_child(self_exe, "child_turn", &cp)) {
        CHECK(0, "spawn_child(child_turn) failed err=%lu", GetLastError());
        return 1;
    }
    char line[128] = "";
    CHECK(read_line(cp.out_rd, line, sizeof line), "read TID");
    unsigned long tid = 0;
    CHECK(sscanf(line, "TID %lu", &tid) == 1 && tid != 0, "bad TID '%s'", line);

    HANDLE ht = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)tid);
    CHECK(ht != NULL, "OpenThread(%lu) err=%lu", tid, GetLastError());
    if (ht) {
        turn_arg ta = { ht, 0 };
        HANDLE workers[4];
        for (int i = 0; i < 4; i++)
            workers[i] = CreateThread(NULL, 0, turn_hammer, &ta, 0, NULL);
        DWORD w = WaitForMultipleObjects(4, workers, TRUE, 4000);
        CHECK(w == WAIT_OBJECT_0, "turn hammer wait=%lu", w);
        CHECK(ta.fail == 0, "turn hammer failures=%ld", (long)ta.fail);
        for (int i = 0; i < 4; i++) if (workers[i]) CloseHandle(workers[i]);
        CloseHandle(ht);
    }

    close_child(&cp, TRUE);
    if (g_fail) return 1;
    printf("TEST_VM_HBROKER_P2P3_1440 TURN OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <xthread <other>|nonlaa|vqbatch|turn>\n", argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "child_xthread")) return run_child_xthread();
    if (!strcmp(argv[1], "child_vq")) return run_child_vq(argv[0]);
    if (!strcmp(argv[1], "child_turn")) return run_child_turn();
    if (!strcmp(argv[1], "xthread") && argc >= 3) return run_xthread(argv[2]);
    if (!strcmp(argv[1], "nonlaa")) return run_nonlaa();
    if (!strcmp(argv[1], "vqbatch")) return run_vqbatch(argv[0]);
    if (!strcmp(argv[1], "turn")) return run_turn(argv[0]);
    fprintf(stderr, "unknown mode: %s\n", argv[1]);
    return 2;
}
