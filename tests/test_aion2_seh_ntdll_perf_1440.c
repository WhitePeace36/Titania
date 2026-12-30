/*
 * Regression test for Aion 2 SEH/VEH/NtContinue + ntdll/sync/loader/file perf & ABI wave (w1440):
 *  (a) 10,000 multi-site (7-PC) int3 (0x80000003) VEH -> NtContinue loop (trap_leave fast return,
 *      XMM/YMM preservation, RemoveVectoredExceptionHandler non-deadlock after RCU unwind,
 *      and ucontext_to_context zeroed gaps).
 *  (b) NtDeviceIoControlFile / NtFsControlFile probe-before-handle precedence (H52-ABI-06).
 *  (c) H52-ABI-05 invalid access bits (DuplicateHandle/NtDuplicateObject, NtCreateKeyedEvent,
 *      NtCreatePartition), NtQueryInformationProcess class 2/3 kept-fd self reads,
 *      and NtGetNextProcess / NtOpenThread single-scope open paths.
 *  (d) TITANIA_DEBUG=2 post-budget smoke on NtQueryVirtualMemory / OpenMutexW / GetProcAddress /
 *      GetModuleHandleW / NtQueryInformationFile / Sleep(0).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS_;
#define ST_OK_             ((NTSTATUS_)0x00000000L)
#define ST_AV_             ((NTSTATUS_)0xC0000005L)
#define ST_INV_HANDLE_     ((NTSTATUS_)0xC0000008L)
#define ST_INV_CID_        ((NTSTATUS_)0xC000000BL)
#define ST_ACCESS_DENIED_  ((NTSTATUS_)0xC0000022L)
#define ST_NO_MORE_        ((NTSTATUS_)0x8000001AL)

typedef struct {
    union { NTSTATUS_ Status; PVOID Pointer; };
    ULONG_PTR Information;
} IOSB_;

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;

typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_;

typedef NTSTATUS_ (WINAPI *pNtContinue)(CONTEXT *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pNtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS_ (WINAPI *pNtFsControlFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS_ (WINAPI *pNtDuplicateObject)(HANDLE, HANDLE, HANDLE, HANDLE *, ACCESS_MASK, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pNtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, const OA_ *, ULONG);
#ifdef _WIN64
typedef NTSTATUS_ (WINAPI *pNtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, const OA_ *, ULONG);
#else
typedef NTSTATUS_ (WINAPI *pNtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, const OA_ *);
#endif
typedef NTSTATUS_ (WINAPI *pNtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtGetNextProcess)(HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);
typedef NTSTATUS_ (WINAPI *pNtOpenThread)(HANDLE *, ACCESS_MASK, const OA_ *, const CID_ *);
typedef NTSTATUS_ (WINAPI *pNtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, SIZE_T *);
typedef NTSTATUS_ (WINAPI *pNtQueryInformationFile)(HANDLE, IOSB_ *, PVOID, ULONG, ULONG);

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- (a) 10,000 multi-site int3 VEH -> NtContinue + trap_leave + XMM/YMM + zeroed gaps ---- */

static pNtContinue g_nt_continue = NULL;
static volatile LONG g_veh_hits = 0;
static volatile LONG g_veh_use_continue = 1;
static volatile LONG g_gap_errors = 0;
static volatile LONG g_dr_errors = 0;

static void check_context_gaps(const CONTEXT *c)
{
#ifdef _WIN64
    if (c->P1Home || c->P2Home || c->P3Home || c->P4Home || c->P5Home || c->P6Home)
        InterlockedIncrement(&g_gap_errors);
    if (c->Dr0 || c->Dr1 || c->Dr2 || c->Dr3 || c->Dr6 || c->Dr7)
        InterlockedIncrement(&g_dr_errors);
    /* Tail of FltSave (464..511) must be zero (never leak Linux FPXS magic). */
    const uint8_t *flt_tail = (const uint8_t *)&c->FltSave + 464;
    for (int i = 0; i < 48; i++) {
        if (flt_tail[i] != 0) { InterlockedIncrement(&g_gap_errors); break; }
    }
    const uint8_t *vec = (const uint8_t *)c->VectorRegister;
    size_t tail_sz = sizeof(*c) - offsetof(CONTEXT, VectorRegister);
    for (size_t i = 0; i < tail_sz; i++) {
        if (vec[i] != 0) { InterlockedIncrement(&g_gap_errors); break; }
    }
#else
    if (c->Dr0 || c->Dr1 || c->Dr2 || c->Dr3 || c->Dr6 || c->Dr7)
        InterlockedIncrement(&g_dr_errors);
    if (c->FloatSave.Cr0NpxState != 0)
        InterlockedIncrement(&g_gap_errors);
    if (c->ContextFlags & CONTEXT_EXTENDED_REGISTERS) {
        for (int i = 464; i < 512; i++) {
            if (c->ExtendedRegisters[i] != 0) { InterlockedIncrement(&g_gap_errors); break; }
        }
    }
#endif
}

static LONG CALLBACK int3_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    LONG hit = InterlockedIncrement(&g_veh_hits);
    if (hit <= 32 || (hit & 1023) == 0)
        check_context_gaps(ep->ContextRecord);
#ifdef _WIN64
    ep->ContextRecord->Rip += 1;
#else
    ep->ContextRecord->Eip += 1;
#endif
    if (g_veh_use_continue && g_nt_continue) {
        g_nt_continue(ep->ContextRecord, FALSE);
        return EXCEPTION_CONTINUE_SEARCH; /* unreachable */
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}

static __attribute__((noinline)) void fire_int3_site(int site)
{
    switch (site) {
    case 0: __asm__ __volatile__("int3" ::: "memory"); break;
    case 1: __asm__ __volatile__("int3" ::: "memory"); break;
    case 2: __asm__ __volatile__("int3" ::: "memory"); break;
    case 3: __asm__ __volatile__("int3" ::: "memory"); break;
    case 4: __asm__ __volatile__("int3" ::: "memory"); break;
    case 5: __asm__ __volatile__("int3" ::: "memory"); break;
    default: __asm__ __volatile__("int3" ::: "memory"); break;
    }
}

static int cpu_has_avx(void)
{
    unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1), "c"(0));
    /* OSXSAVE (bit 27) + AVX (bit 28) */
    if ((ecx & ((1u << 27) | (1u << 28))) != ((1u << 27) | (1u << 28))) return 0;
    unsigned xcr0_lo = 0, xcr0_hi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0));
    return (xcr0_lo & 0x6u) == 0x6u;
}

static __attribute__((noinline, target("sse2"))) int check_xmm_int3_preserve(void)
{
    uint64_t in_v[2] = { 0x1122334455667788ULL, 0x99AABBCCDDEEFF01ULL };
    uint64_t out_v[2] = { 0, 0 };
#ifdef _WIN64
    __asm__ __volatile__(
        "movdqu (%1), %%xmm7\n\t"
        "int3\n\t"
        "movdqu %%xmm7, (%0)\n\t"
        :
        : "r"(out_v), "r"(in_v)
        : "xmm7", "memory");
#else
    __asm__ __volatile__(
        "movdqu (%1), %%xmm3\n\t"
        "int3\n\t"
        "movdqu %%xmm3, (%0)\n\t"
        :
        : "r"(out_v), "r"(in_v)
        : "xmm3", "memory");
#endif
    return out_v[0] == in_v[0] && out_v[1] == in_v[1];
}

static __attribute__((noinline, target("avx"))) int check_ymm_int3_preserve(void)
{
    uint64_t in_v[4] = {
        0x0102030405060708ULL, 0x1112131415161718ULL,
        0xA1A2A3A4A5A6A7A8ULL, 0xF1F2F3F4F5F6F7F8ULL
    };
    uint64_t out_v[4] = { 0, 0, 0, 0 };
    __asm__ __volatile__(
        "vmovdqu (%1), %%ymm2\n\t"
        "int3\n\t"
        "vmovdqu %%ymm2, (%0)\n\t"
        "vzeroupper\n\t"
        :
        : "r"(out_v), "r"(in_v)
        : "ymm2", "memory");
    return memcmp(in_v, out_v, sizeof in_v) == 0;
}

static void test_seh_veh_ntcontinue(HMODULE nt)
{
    g_nt_continue = (pNtContinue)(void *)GetProcAddress(nt, "NtContinue");
    CHECK(g_nt_continue != NULL, "NtContinue export");

    PVOID hveh = AddVectoredExceptionHandler(1, int3_veh);
    CHECK(hveh != NULL, "AddVectoredExceptionHandler");
    if (!hveh) return;

    /* 10,000 multi-site (7-PC) int3 -> VEH -> NtContinue iterations */
    g_veh_hits = 0;
    g_gap_errors = 0;
    g_dr_errors = 0;
    g_veh_use_continue = 1;
    for (int i = 0; i < 10000; i++)
        fire_int3_site(i % 7);
    CHECK(g_veh_hits == 10000, "10000 VEH->NtContinue hits (got %ld)", (long)g_veh_hits);
    CHECK(g_gap_errors == 0, "ucontext_to_context zeroed gaps (errors=%ld)", (long)g_gap_errors);
    CHECK(g_dr_errors == 0, "ucontext_to_context zeroed DRs (errors=%ld)", (long)g_dr_errors);

    /* XMM/YMM preservation across int3 -> VEH -> NtContinue */
    CHECK(check_xmm_int3_preserve(), "XMM preserved across VEH->NtContinue");
    if (cpu_has_avx())
        CHECK(check_ymm_int3_preserve(), "YMM upper halves preserved across VEH->NtContinue");

    /* Also verify EXCEPTION_CONTINUE_EXECUTION path (trap_leave fast return on x64) */
    g_veh_use_continue = 0;
    LONG before = g_veh_hits;
    for (int i = 0; i < 200; i++)
        fire_int3_site(i % 7);
    CHECK(g_veh_hits == before + 200, "200 VEH CONTINUE_EXECUTION hits (got %ld)", (long)(g_veh_hits - before));
    CHECK(check_xmm_int3_preserve(), "XMM preserved across VEH CONTINUE_EXECUTION");
    if (cpu_has_avx())
        CHECK(check_ymm_int3_preserve(), "YMM preserved across VEH CONTINUE_EXECUTION");

    /* Must not deadlock after 10k VEH->NtContinue RCU unwinds! */
    ULONG removed = RemoveVectoredExceptionHandler(hveh);
    CHECK(removed != 0, "RemoveVectoredExceptionHandler returned non-zero without deadlock");
}

/* ---- (b) NtDeviceIoControlFile / NtFsControlFile probe-before-handle (H52-ABI-06) ---- */

static void test_ioctl_probe_before_handle(HMODULE nt)
{
    pNtDeviceIoControlFile fDev = (pNtDeviceIoControlFile)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    pNtFsControlFile fFs = (pNtFsControlFile)(void *)GetProcAddress(nt, "NtFsControlFile");
    CHECK(fDev && fFs, "NtDeviceIoControlFile / NtFsControlFile exports");
    if (!fDev || !fFs) return;

    HANDLE bad_h = (HANDLE)(ULONG_PTR)0xDEAD;
    IOSB_ io = { { 0 }, 0 };
    void *bad_ptr = (void *)(ULONG_PTR)0x10;

    CHECK(fDev(bad_h, NULL, NULL, NULL, NULL, 0, NULL, 0, NULL, 0) == ST_AV_,
          "NtDeviceIoControlFile bad_h + NULL io -> STATUS_ACCESS_VIOLATION");
    CHECK(fDev(bad_h, NULL, NULL, NULL, &io, 0, bad_ptr, 4, NULL, 0) == ST_AV_,
          "NtDeviceIoControlFile bad_h + bad in -> STATUS_ACCESS_VIOLATION");
    CHECK(fDev(bad_h, NULL, NULL, NULL, &io, 0, NULL, 0, bad_ptr, 4) == ST_AV_,
          "NtDeviceIoControlFile bad_h + bad out -> STATUS_ACCESS_VIOLATION");
    CHECK(fDev(bad_h, NULL, NULL, NULL, &io, 0, NULL, 0, NULL, 0) == ST_INV_HANDLE_,
          "NtDeviceIoControlFile bad_h + valid io -> STATUS_INVALID_HANDLE");

    CHECK(fFs(bad_h, NULL, NULL, NULL, NULL, 0, NULL, 0, NULL, 0) == ST_AV_,
          "NtFsControlFile bad_h + NULL io -> STATUS_ACCESS_VIOLATION");
    CHECK(fFs(bad_h, NULL, NULL, NULL, &io, 0, bad_ptr, 4, NULL, 0) == ST_AV_,
          "NtFsControlFile bad_h + bad in -> STATUS_ACCESS_VIOLATION");
    CHECK(fFs(bad_h, NULL, NULL, NULL, &io, 0, NULL, 0, bad_ptr, 4) == ST_AV_,
          "NtFsControlFile bad_h + bad out -> STATUS_ACCESS_VIOLATION");
    CHECK(fFs(bad_h, NULL, NULL, NULL, &io, 0, NULL, 0, NULL, 0) == ST_INV_HANDLE_,
          "NtFsControlFile bad_h + valid io -> STATUS_INVALID_HANDLE");
}

/* ---- (c) H52-ABI-05 invalid access bits + NtQueryInformationProcess 2/3 + NtGetNextProcess / NtOpenThread ---- */

static void test_abi05_and_proc_thread(HMODULE nt)
{
    pNtDuplicateObject fDup = (pNtDuplicateObject)(void *)GetProcAddress(nt, "NtDuplicateObject");
    pNtCreateKeyedEvent fKeyed = (pNtCreateKeyedEvent)(void *)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtCreatePartition fPart = (pNtCreatePartition)(void *)GetProcAddress(nt, "NtCreatePartition");
    pNtQueryInformationProcess fQip = (pNtQueryInformationProcess)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    pNtGetNextProcess fGnp = (pNtGetNextProcess)(void *)GetProcAddress(nt, "NtGetNextProcess");
    pNtOpenThread fOt = (pNtOpenThread)(void *)GetProcAddress(nt, "NtOpenThread");
    CHECK(fDup && fKeyed && fPart && fQip && fGnp && fOt, "ntdll exports present");
    if (!fDup || !fKeyed || !fPart || !fQip || !fGnp || !fOt) return;

    /* H52-ABI-05: DuplicateHandle / NtDuplicateObject on Process & Thread with reserved bits 0x0CE00000 */
    HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
    HANDLE hThr = OpenThread(THREAD_ALL_ACCESS, FALSE, GetCurrentThreadId());
    CHECK(hProc && hThr, "OpenProcess/OpenThread self");
    if (hProc && hThr) {
        const DWORD bad_masks[] = { 0x00200000u, 0x00400000u, 0x04000000u, 0x08000000u, 0x0CE00000u };
        for (size_t i = 0; i < sizeof bad_masks / sizeof bad_masks[0]; i++) {
            HANDLE dup = NULL;
            NTSTATUS_ st = fDup(GetCurrentProcess(), hProc, GetCurrentProcess(), &dup, bad_masks[i], 0, 0);
            CHECK(st == ST_ACCESS_DENIED_ && !dup, "NtDuplicateObject(proc, 0x%08lx) -> 0x%08lx",
                  (unsigned long)bad_masks[i], (unsigned long)st);
            dup = NULL;
            st = fDup(GetCurrentProcess(), hThr, GetCurrentProcess(), &dup, bad_masks[i], 0, 0);
            CHECK(st == ST_ACCESS_DENIED_ && !dup, "NtDuplicateObject(thr, 0x%08lx) -> 0x%08lx",
                  (unsigned long)bad_masks[i], (unsigned long)st);
        }
        HANDLE ok_dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), hProc, GetCurrentProcess(), &ok_dup, PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0) && ok_dup,
              "DuplicateHandle(proc, valid) succeeds");
        if (ok_dup) CloseHandle(ok_dup);
        ok_dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), hThr, GetCurrentProcess(), &ok_dup, 0, FALSE, DUPLICATE_SAME_ACCESS) && ok_dup,
              "DuplicateHandle(thr, DUPLICATE_SAME_ACCESS) succeeds");
        if (ok_dup) CloseHandle(ok_dup);
        CloseHandle(hProc);
        CloseHandle(hThr);
    }

    /* H52-ABI-05: NtCreateKeyedEvent reserved mask rejection */
    {
        HANDLE h = NULL;
        CHECK(fKeyed(&h, 0x00200000u, NULL, 0) == ST_ACCESS_DENIED_ && !h, "NtCreateKeyedEvent(0x00200000) denied");
        CHECK(fKeyed(&h, 0x0CE00000u, NULL, 0) == ST_ACCESS_DENIED_ && !h, "NtCreateKeyedEvent(0x0CE00000) denied");
        CHECK(fKeyed(&h, 0x000F0003u, NULL, 0) == ST_OK_ && h, "NtCreateKeyedEvent(ALL) ok");
        if (h) CloseHandle(h);
        h = NULL;
        CHECK(fKeyed(&h, 0, NULL, 0) == ST_OK_ && h, "NtCreateKeyedEvent(0) ok");
        if (h) CloseHandle(h);
    }

    /* H52-ABI-05: NtCreatePartition reserved mask rejection */
    {
        HANDLE h = NULL;
        OA_ oa = { sizeof(OA_), NULL, NULL, 0, NULL, NULL };
#ifdef _WIN64
        CHECK(fPart(NULL, &h, 0x00200000u, &oa, 0) == ST_ACCESS_DENIED_ && !h, "NtCreatePartition(0x00200000) denied");
        CHECK(fPart(NULL, &h, 0x0CE00000u, &oa, 0) == ST_ACCESS_DENIED_ && !h, "NtCreatePartition(0x0CE00000) denied");
        CHECK(fPart(NULL, &h, 0x000F0003u, &oa, 0) == ST_OK_ && h, "NtCreatePartition(ALL) ok");
#else
        CHECK(fPart(NULL, &h, 0x00200000u, &oa) == ST_ACCESS_DENIED_ && !h, "NtCreatePartition(0x00200000) denied");
        CHECK(fPart(NULL, &h, 0x0CE00000u, &oa) == ST_ACCESS_DENIED_ && !h, "NtCreatePartition(0x0CE00000) denied");
        CHECK(fPart(NULL, &h, 0x000F0003u, &oa) == ST_OK_ && h, "NtCreatePartition(ALL) ok");
#endif
        if (h) CloseHandle(h);
    }

    /* NtQueryInformationProcess class 2 (ProcessIoCounters) & class 3 (ProcessVmCounters) repeated self calls */
    {
        uint64_t io[6] = { 0 };
        ULONG ret = 0;
        for (int i = 0; i < 4; i++) {
            memset(io, 0, sizeof io);
            CHECK(fQip(GetCurrentProcess(), 2, io, sizeof io, &ret) == ST_OK_ && ret == sizeof io,
                  "NtQueryInformationProcess(cls=2) iter %d", i);
            CHECK(io[2] > 0, "ProcessIoCounters OtherOperationCount > 0");
        }
        struct {
            SIZE_T PeakVirtualSize, VirtualSize;
            ULONG PageFaultCount;
            SIZE_T PeakWorkingSetSize, WorkingSetSize;
            SIZE_T QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage;
            SIZE_T QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage;
            SIZE_T PagefileUsage, PeakPagefileUsage;
        } vmc;
        for (int i = 0; i < 4; i++) {
            memset(&vmc, 0, sizeof vmc);
            CHECK(fQip(GetCurrentProcess(), 3, &vmc, sizeof vmc, &ret) == ST_OK_ && ret == sizeof vmc,
                  "NtQueryInformationProcess(cls=3) iter %d", i);
            CHECK(vmc.VirtualSize > 0 && vmc.WorkingSetSize > 0, "ProcessVmCounters non-zero");
        }
    }

    /* NtGetNextProcess: finds self, rejects reserved mask */
    {
        HANDLE h = NULL;
        CHECK(fGnp(NULL, 0x0CE00000u, 0, 0, &h) == ST_ACCESS_DENIED_ && !h, "NtGetNextProcess reserved mask denied");
        HANDLE cur = NULL;
        int found_self = 0;
        DWORD self_pid = GetCurrentProcessId();
        for (int n = 0; n < 256; n++) {
            HANDLE nxt = NULL;
            NTSTATUS_ st = fGnp(cur, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, &nxt);
            if (cur) CloseHandle(cur);
            if (st == ST_NO_MORE_) break;
            CHECK(st == ST_OK_ && nxt, "NtGetNextProcess step %d st=0x%08lx", n, (unsigned long)st);
            if (st != ST_OK_ || !nxt) break;
            if (GetProcessId(nxt) == self_pid) found_self = 1;
            cur = nxt;
        }
        CHECK(found_self, "NtGetNextProcess enumerated self pid=%lu", (unsigned long)self_pid);
    }

    /* NtOpenThread: self with/without UniqueProcess, bad CID, mismatched PID, bad access mask */
    {
        OA_ oa = { sizeof(OA_), NULL, NULL, 0, NULL, NULL };
        CID_ cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), (HANDLE)(ULONG_PTR)GetCurrentThreadId() };
        HANDLE h = NULL;
        CHECK(fOt(&h, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_OK_ && h, "NtOpenThread(self pid+tid) ok");
        if (h) CloseHandle(h);

        CID_ cid_tid_only = { NULL, (HANDLE)(ULONG_PTR)GetCurrentThreadId() };
        h = NULL;
        CHECK(fOt(&h, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid_tid_only) == ST_OK_ && h, "NtOpenThread(self tid only) ok");
        if (h) CloseHandle(h);

        h = NULL;
        CHECK(fOt(&h, 0x00200000u, &oa, &cid) == ST_ACCESS_DENIED_ && !h, "NtOpenThread(self, bad mask) denied");

        CID_ cid_bad_pid = { (HANDLE)(ULONG_PTR)0x7FFFFFF0u, (HANDLE)(ULONG_PTR)GetCurrentThreadId() };
        h = NULL;
        CHECK(fOt(&h, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid_bad_pid) == ST_INV_CID_ && !h, "NtOpenThread(mismatched pid) -> STATUS_INVALID_CID");

        CID_ cid_bad_tid = { NULL, (HANDLE)(ULONG_PTR)0x7FFFFFF0u };
        h = NULL;
        CHECK(fOt(&h, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid_bad_tid) == ST_INV_CID_ && !h, "NtOpenThread(bad tid) -> STATUS_INVALID_CID");
        CHECK(fOt(&h, 0x00200000u, &oa, &cid_bad_tid) == ST_INV_CID_ && !h, "NtOpenThread(bad tid + bad mask) -> STATUS_INVALID_CID");
    }
}

/* ---- (d) TITANIA_DEBUG=2 post-budget smoke ---- */

static void test_debug2_post_budget_smoke(HMODULE nt)
{
    pNtQueryVirtualMemory fQvm = (pNtQueryVirtualMemory)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    pNtQueryInformationFile fQif = (pNtQueryInformationFile)(void *)GetProcAddress(nt, "NtQueryInformationFile");
    CHECK(fQvm && fQif, "NtQueryVirtualMemory / NtQueryInformationFile exports");
    if (!fQvm || !fQif) return;

    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T rlen = 0;
    for (int i = 0; i < 2200; i++) {
        NTSTATUS_ st = fQvm(GetCurrentProcess(), (PVOID)&test_debug2_post_budget_smoke, 0, &mbi, sizeof mbi, &rlen);
        if (st != ST_OK_ || rlen != sizeof mbi) {
            CHECK(0, "NtQueryVirtualMemory failed at iter %d st=0x%08lx", i, (unsigned long)st);
            break;
        }
    }

    for (int i = 0; i < 2200; i++) {
        HANDLE hm = OpenMutexW(SYNCHRONIZE, FALSE, L"Local\\TitaniaAion2PerfMissingMutex_1440");
        if (hm) { CloseHandle(hm); CHECK(0, "unexpected mutex"); break; }
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(k32 != NULL, "GetModuleHandleW(kernel32.dll)");
    for (int i = 0; i < 2200; i++) {
        FARPROC p = GetProcAddress(k32, "GetCurrentProcessId");
        if (!p) { CHECK(0, "GetProcAddress failed at iter %d", i); break; }
    }
    for (int i = 0; i < 2100; i++) {
        if (GetModuleHandleW(L"no_such_dll_1440.dll") != NULL) { CHECK(0, "unexpected dll"); break; }
    }

    for (int i = 0; i < 200; i++) {
        Sleep(0);
        CHECK(SleepEx(0, TRUE) == 0, "SleepEx(0, TRUE)");
    }

    /* NtQueryInformationFile past 512-line trace cap (FileAccessInformation = 8) */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"a2p", 0, tmp_file)) {
        HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
        if (hf != INVALID_HANDLE_VALUE) {
            for (int i = 0; i < 600; i++) {
                IOSB_ iosb = { { 0 }, 0 };
                ULONG acc = 0;
                NTSTATUS_ st = fQif(hf, &iosb, &acc, sizeof acc, 8 /* FileAccessInformation */);
                if (st != ST_OK_ || !acc) {
                    CHECK(0, "NtQueryInformationFile(cls=8) failed at iter %d st=0x%08lx acc=0x%lx",
                          i, (unsigned long)st, (unsigned long)acc);
                    break;
                }
            }
            CloseHandle(hf);
        }
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleW(ntdll.dll)");
    if (!nt) return 1;

    test_seh_veh_ntcontinue(nt);
    test_ioctl_probe_before_handle(nt);
    test_abi05_and_proc_thread(nt);
    test_debug2_post_budget_smoke(nt);

    if (g_fails) {
        fprintf(stderr, "TEST_AION2_SEH_NTDLL_PERF_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_AION2_SEH_NTDLL_PERF_1440 OK\n");
    return 0;
}
