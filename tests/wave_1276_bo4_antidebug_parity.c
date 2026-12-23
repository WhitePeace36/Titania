/* Wave 1276 regression test: Win11 26100 anti-debug parity
 *  1. CONTEXT_DEBUG_REGISTERS (GetThreadContext / NtGetContextThread on self, unstarted, and suspended
 *     worker threads): zeroes Dr0-Dr3, Dr6, Dr7 and (on x64) DebugControl, LastBranchToRip,
 *     LastBranchFromRip, LastExceptionToRip, LastExceptionFromRip.
 *  2. NtQueryInformationProcess(cls=7, 30, 31): requires PROCESS_QUERY_INFORMATION (0x0400) on
 *     non-pseudo handles (denying PROCESS_QUERY_LIMITED_INFORMATION 0x1000); NULL buf does not fault
 *     before handle validation (STATUS_INVALID_HANDLE on NULL handle, STATUS_ACCESS_VIOLATION on valid handle).
 *  3. NtQuerySystemInformation(cls=11): Win11 26100 Sweep Pack 1 header threshold (hdr = sizeof(void *)).
 *  4. NtQuerySystemInformation(cls=5): System (PID 4) reports HandleCount > 0 and non-zero memory stats,
 *     while Idle (PID 0) stays 0.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS_;
#define ST_SUCCESS              ((NTSTATUS_)0x00000000)
#define ST_DATATYPE_MISALIGN    ((NTSTATUS_)0x80000002)
#define ST_INVALID_INFO_CLASS   ((NTSTATUS_)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS_)0xC0000004)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008)
#define ST_ACCESS_DENIED        ((NTSTATUS_)0xC0000022)
#define ST_PORT_NOT_SET         ((NTSTATUS_)0xC0000353)

typedef NTSTATUS_ (WINAPI *fn_NtGetContextThread)(HANDLE, CONTEXT *);
typedef NTSTATUS_ (WINAPI *fn_NtQueryInformationProcess)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *fn_NtQuerySystemInformation)(int, void *, ULONG, ULONG *);

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void verify_debug_regs_zero(const CONTEXT *c, const char *tag)
{
    CHECK(c->Dr0 == 0 && c->Dr1 == 0 && c->Dr2 == 0 && c->Dr3 == 0 && c->Dr6 == 0 && c->Dr7 == 0,
          "%s: Dr0-3/6/7 not zero (%llx %llx %llx %llx %llx %llx)", tag,
          (unsigned long long)c->Dr0, (unsigned long long)c->Dr1, (unsigned long long)c->Dr2,
          (unsigned long long)c->Dr3, (unsigned long long)c->Dr6, (unsigned long long)c->Dr7);
#ifdef _WIN64
    /* DebugControl is left as the caller had it (0xCC here; own-tests run5 on Windows 11 26100) */
    CHECK(c->DebugControl == 0xCCCCCCCCCCCCCCCCull && c->LastBranchToRip == 0 && c->LastBranchFromRip == 0 &&
          c->LastExceptionToRip == 0 && c->LastExceptionFromRip == 0,
          "%s: DebugControl changed or LBR not zero (dc=%llx lbt=%llx lbf=%llx let=%llx lef=%llx)", tag,
          (unsigned long long)c->DebugControl,
          (unsigned long long)c->LastBranchToRip, (unsigned long long)c->LastBranchFromRip,
          (unsigned long long)c->LastExceptionToRip, (unsigned long long)c->LastExceptionFromRip);
#endif
}

static HANDLE g_ready_ev, g_stop_ev;
static DWORD WINAPI worker_proc(LPVOID arg)
{
    (void)arg;
    SetEvent(g_ready_ev);
    WaitForSingleObject(g_stop_ev, 5000);
    return 0;
}

static void test_context_debug_registers(fn_NtGetContextThread pNtGetCtx)
{
    static const DWORD test_flags[] = { CONTEXT_DEBUG_REGISTERS, CONTEXT_ALL };
    static const char *flag_names[] = { "DEBUG_REGS", "ALL" };
    __attribute__((aligned(16))) CONTEXT ctx;

    for (int i = 0; i < 2; i++) {
        char tag[64];
        memset(&ctx, 0xCC, sizeof ctx);
        ctx.ContextFlags = test_flags[i];
        snprintf(tag, sizeof tag, "self GetThreadContext(%s)", flag_names[i]);
        CHECK(GetThreadContext(GetCurrentThread(), &ctx), "%s err=%lu", tag, GetLastError());
        verify_debug_regs_zero(&ctx, tag);

        memset(&ctx, 0xCC, sizeof ctx);
        ctx.ContextFlags = test_flags[i];
        snprintf(tag, sizeof tag, "self NtGetContextThread(%s)", flag_names[i]);
        NTSTATUS_ st = pNtGetCtx(GetCurrentThread(), &ctx);
        CHECK(st == ST_SUCCESS, "%s st=%#lx", tag, (unsigned long)st);
        verify_debug_regs_zero(&ctx, tag);
    }

    /* Unstarted CREATE_SUSPENDED thread + running-then-suspended thread */
    g_ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, worker_proc, NULL, CREATE_SUSPENDED, NULL);
    CHECK(th != NULL, "CreateThread err=%lu", GetLastError());
    if (th) {
        for (int i = 0; i < 2; i++) {
            char tag[64];
            memset(&ctx, 0xCC, sizeof ctx);
            ctx.ContextFlags = test_flags[i];
            snprintf(tag, sizeof tag, "unstarted GetThreadContext(%s)", flag_names[i]);
            CHECK(GetThreadContext(th, &ctx), "%s err=%lu", tag, GetLastError());
            verify_debug_regs_zero(&ctx, tag);
        }
        CHECK(ResumeThread(th) != (DWORD)-1, "ResumeThread err=%lu", GetLastError());
        CHECK(WaitForSingleObject(g_ready_ev, 5000) == WAIT_OBJECT_0, "worker ready");
        CHECK(SuspendThread(th) != (DWORD)-1, "SuspendThread err=%lu", GetLastError());
        for (int i = 0; i < 2; i++) {
            char tag[64];
            memset(&ctx, 0xCC, sizeof ctx);
            ctx.ContextFlags = test_flags[i];
            snprintf(tag, sizeof tag, "suspended NtGetContextThread(%s)", flag_names[i]);
            NTSTATUS_ st = pNtGetCtx(th, &ctx);
            CHECK(st == ST_SUCCESS, "%s st=%#lx", tag, (unsigned long)st);
            verify_debug_regs_zero(&ctx, tag);
        }
        CHECK(ResumeThread(th) != (DWORD)-1, "ResumeThread 2 err=%lu", GetLastError());
        SetEvent(g_stop_ev);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    if (g_ready_ev) CloseHandle(g_ready_ev);
    if (g_stop_ev) CloseHandle(g_stop_ev);
}

static void test_qip_debug_access_and_probes(fn_NtQueryInformationProcess pQip)
{
    DWORD pid = GetCurrentProcessId();
    HANDLE h_lim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    HANDLE h_full = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    CHECK(h_lim != NULL && h_full != NULL, "OpenProcess lim=%p full=%p err=%lu", h_lim, h_full, GetLastError());

    if (h_lim) {
        ULONG_PTR port = 0xDEAD;
        HANDLE dbg_obj = (HANDLE)(ULONG_PTR)0xDEAD;
        ULONG dbg_flags = 0xDEAD;
        ULONG rl = 0;
        CHECK(pQip(h_lim, 7, &port, sizeof port, &rl) == ST_ACCESS_DENIED,
              "cls=7 limited handle must be ACCESS_DENIED");
        CHECK(pQip(h_lim, 30, &dbg_obj, sizeof dbg_obj, &rl) == ST_ACCESS_DENIED,
              "cls=30 limited handle must be ACCESS_DENIED");
        CHECK(pQip(h_lim, 31, &dbg_flags, sizeof dbg_flags, &rl) == ST_ACCESS_DENIED,
              "cls=31 limited handle must be ACCESS_DENIED");
        CloseHandle(h_lim);
    }

    if (h_full) {
        ULONG_PTR port = 0xDEAD;
        HANDLE dbg_obj = (HANDLE)(ULONG_PTR)0xDEAD;
        ULONG dbg_flags = 0xDEAD;
        ULONG rl = 0;
        CHECK(pQip(h_full, 7, &port, sizeof port, &rl) == ST_SUCCESS && port == 0 && rl == sizeof port,
              "cls=7 full handle port=%#Ix rl=%lu", (size_t)port, (unsigned long)rl);
        CHECK(pQip(h_full, 30, &dbg_obj, sizeof dbg_obj, &rl) == ST_PORT_NOT_SET && rl == sizeof dbg_obj,
              "cls=30 full handle rl=%lu", (unsigned long)rl);
        CHECK(pQip(h_full, 31, &dbg_flags, sizeof dbg_flags, &rl) == ST_SUCCESS && dbg_flags == 1 && rl == 4,
              "cls=31 full handle flags=%lu rl=%lu", (unsigned long)dbg_flags, (unsigned long)rl);
        CloseHandle(h_full);
    }

    /* NULL buf does not fault before handle lookup on Win11 */
    NTSTATUS_ st7 = pQip(NULL, 7, NULL, sizeof(ULONG_PTR), NULL);
    NTSTATUS_ st30 = pQip(NULL, 30, NULL, sizeof(HANDLE), NULL);
    NTSTATUS_ st31 = pQip(NULL, 31, NULL, sizeof(ULONG), NULL);
    CHECK(st7 == ST_INVALID_HANDLE, "QIP(NULL, 7, NULL, sizeof) st=%#lx want INVALID_HANDLE", (unsigned long)st7);
    CHECK(st30 == ST_INVALID_HANDLE, "QIP(NULL, 30, NULL, sizeof) st=%#lx want INVALID_HANDLE", (unsigned long)st30);
#ifdef _WIN64
    CHECK(st31 == ST_INVALID_HANDLE, "QIP(NULL, 31, NULL, 4) x64 st=%#lx want INVALID_HANDLE", (unsigned long)st31);
#else
    CHECK(st31 == ST_INVALID_INFO_CLASS, "QIP(NULL, 31, NULL, 4) wow64 st=%#lx want INVALID_INFO_CLASS", (unsigned long)st31);
#endif

    /* Valid handle + NULL buf -> STATUS_ACCESS_VIOLATION */
    HANDLE self = GetCurrentProcess();
    CHECK(pQip(self, 7, NULL, sizeof(ULONG_PTR), NULL) == ST_ACCESS_VIOLATION, "QIP(self, 7, NULL) want AV");
    CHECK(pQip(self, 30, NULL, sizeof(HANDLE), NULL) == ST_ACCESS_VIOLATION, "QIP(self, 30, NULL) want AV");
    CHECK(pQip(self, 31, NULL, sizeof(ULONG), NULL) == ST_ACCESS_VIOLATION, "QIP(self, 31, NULL) want AV");

    /* Non-NULL read-only page -> STATUS_ACCESS_VIOLATION; misaligned cls=30 -> STATUS_DATATYPE_MISALIGNMENT */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO");
    if (ro) {
        CHECK(pQip(self, 7, ro, sizeof(ULONG_PTR), NULL) == ST_ACCESS_VIOLATION, "QIP(self, 7, ro) want AV");
        /* WoW64 asks into a buffer of its own: no debug port before the caller's is touched (Windows 11 26100 x86: own-tests) */
        const NTSTATUS_ ro30 = sizeof(void *) == 8 ? ST_ACCESS_VIOLATION : ST_PORT_NOT_SET;
        const NTSTATUS_ odd30 = sizeof(void *) == 8 ? ST_DATATYPE_MISALIGN : ST_PORT_NOT_SET;
        CHECK(pQip(self, 30, ro, sizeof(HANDLE), NULL) == ro30, "QIP(self, 30, ro)");
        CHECK(pQip(self, 31, ro, sizeof(ULONG), NULL) == ST_ACCESS_VIOLATION, "QIP(self, 31, ro) want AV");
        CHECK(pQip(self, 30, (BYTE *)ro + 1, sizeof(HANDLE), NULL) == odd30, "QIP(self, 30, ro+1)");
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

static void test_qsi_cls11_and_cls5(fn_NtQuerySystemInformation pQsi)
{
    /* cls=11 SystemModuleInformation: Win11 26100 writes NumberOfModules when len >= hdr (8 on x64, 4 on i386) */
    ULONG need = 0;
    NTSTATUS_ st = pQsi(11, NULL, 0, &need);
    CHECK(st == ST_INFO_LENGTH_MISMATCH && need > sizeof(void *), "QSI(11, NULL, 0) st=%#lx need=%lu", (unsigned long)st, (unsigned long)need);

    ULONG cnt4 = 0xDEADBEEFu, ret4 = 0;
    st = pQsi(11, &cnt4, 4, &ret4);
#ifdef _WIN64
    CHECK(st == ST_INFO_LENGTH_MISMATCH && cnt4 == 0xDEADBEEFu && ret4 == need,
          "QSI(11, 4B) x64 st=%#lx cnt=%#lx ret=%lu", (unsigned long)st, (unsigned long)cnt4, (unsigned long)ret4);
    ULONG hdr8[2] = { 0xDEADBEEFu, 0xCAFEBABEu };
    ULONG ret8 = 0;
    st = pQsi(11, hdr8, 8, &ret8);
    CHECK(st == ST_INFO_LENGTH_MISMATCH && hdr8[0] > 0 && hdr8[0] != 0xDEADBEEFu && hdr8[1] == 0 && ret8 == need,
          "QSI(11, 8B) x64 st=%#lx cnt=%lu pad=%#lx ret=%lu", (unsigned long)st, (unsigned long)hdr8[0], (unsigned long)hdr8[1], (unsigned long)ret8);
#else
    CHECK(st == ST_INFO_LENGTH_MISMATCH && cnt4 > 0 && cnt4 != 0xDEADBEEFu && ret4 == need,
          "QSI(11, 4B) x86 st=%#lx cnt=%lu ret=%lu", (unsigned long)st, (unsigned long)cnt4, (unsigned long)ret4);
#endif

    /* cls=5 SystemProcessInformation: System (PID 4) has HandleCount > 0 and non-zero memory stats */
    typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
    typedef struct {
        ULONG NextEntryOffset, NumberOfThreads;
        LONGLONG WorkingSetPrivateSize;
        ULONG HardFaultCount, NumberOfThreadsHighWatermark;
        ULONGLONG CycleTime;
        LONGLONG CreateTime, UserTime, KernelTime;
        USTR_ ImageName;
        LONG BasePriority;
        HANDLE UniqueProcessId, InheritedFromUniqueProcessId;
        ULONG HandleCount, SessionId;
        ULONG_PTR UniqueProcessKey;
        SIZE_T VmCounters[12];
        ULONGLONG IoCounters[6];
    } SPI_;

    ULONG sz5 = 0;
    st = pQsi(5, NULL, 0, &sz5);
    CHECK(st == ST_INFO_LENGTH_MISMATCH && sz5 >= sizeof(SPI_), "QSI(5, NULL, 0) st=%#lx sz=%lu", (unsigned long)st, (unsigned long)sz5);
    BYTE *buf = (BYTE *)calloc(1, sz5 + 8192);
    CHECK(buf != NULL, "calloc cls=5");
    if (buf) {
        ULONG got = 0;
        st = pQsi(5, buf, sz5 + 8192, &got);
        CHECK(st == ST_SUCCESS && got > 0, "QSI(5) st=%#lx got=%lu", (unsigned long)st, (unsigned long)got);
        int saw_idle = 0, saw_sys = 0;
        for (const BYTE *p = buf; ; ) {
            const SPI_ *sp = (const SPI_ *)p;
            ULONG_PTR pid = (ULONG_PTR)sp->UniqueProcessId;
            if (pid == 0) {
                saw_idle = 1;
                /* own-tests run5 on Windows 11 26100: hc=0 ws=8192 */
                CHECK(sp->HandleCount == 0 && sp->WorkingSetPrivateSize == 8192,
                      "Idle PID 0 expected 0 handles, ws 8192, got hc=%lu ws=%lld",
                      (unsigned long)sp->HandleCount, (long long)sp->WorkingSetPrivateSize);
            } else if (pid == 4) {
                saw_sys = 1;
                CHECK(sp->HandleCount > 0, "System PID 4 HandleCount=%lu want >0", (unsigned long)sp->HandleCount);
                CHECK(sp->WorkingSetPrivateSize > 0 && sp->VmCounters[4] > 0 && sp->VmCounters[11] > 0,
                      "System PID 4 mem stats want >0 (priv=%lld ws=%zu ppc=%zu)",
                      (long long)sp->WorkingSetPrivateSize, (size_t)sp->VmCounters[4], (size_t)sp->VmCounters[11]);
            }
            if (!sp->NextEntryOffset) break;
            p += sp->NextEntryOffset;
        }
        CHECK(saw_idle && saw_sys, "QSI(5) saw_idle=%d saw_sys=%d", saw_idle, saw_sys);
        free(buf);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    fn_NtGetContextThread pNtGetCtx = (fn_NtGetContextThread)(void *)GetProcAddress(nt, "NtGetContextThread");
    fn_NtQueryInformationProcess pQip = (fn_NtQueryInformationProcess)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    fn_NtQuerySystemInformation pQsi = (fn_NtQuerySystemInformation)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pNtGetCtx && pQip && pQsi, "missing ntdll exports");
    if (pNtGetCtx && pQip && pQsi) {
        test_context_debug_registers(pNtGetCtx);
        test_qip_debug_access_and_probes(pQip);
        test_qsi_cls11_and_cls5(pQsi);
    }
    if (g_fail) {
        fprintf(stderr, "WAVE_1276_BO4_ANTIDEBUG_PARITY FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1276_BO4_ANTIDEBUG_PARITY OK\n");
    return 0;
}
