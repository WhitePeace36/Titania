/* Regression test for Hunt-13 Wave 6A-1 (H13K-1, H13K-2, H13K-3, H13K-12):
 *   - H13K-1 (sync.cpp): DuplicateHandle fast/slow-path handle-slot ABA race on handle_access/handle_flags
 *     + DUPLICATE_SAME_ACCESS socket rights preservation
 *   - H13K-2 (ntdll_vm.cpp): awe_alloc_probed direct guest writes under g_awe_lock (concurrent PAGE_NOACCESS)
 *   - H13K-3 (ntdll_vm.cpp): NtFreeUserPhysicalPages / NtMapUserPhysicalPages / NtMapUserPhysicalPagesScatter
 *     unbounded throwing STL allocations & concurrent PAGE_NOACCESS reads
 *   - H13K-12 (kernel32_vm.cpp, ntdll_vm.cpp): hot VM WINAPI exports XMM6-15 preservation & fast-path parity
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

typedef LONG NTSTATUS;
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS              ((NTSTATUS)0x00000000)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER    ((NTSTATUS)0xC000000D)
#endif
#ifndef STATUS_NO_MEMORY
#define STATUS_NO_MEMORY            ((NTSTATUS)0xC0000017)
#endif
#ifndef STATUS_INVALID_ADDRESS
#define STATUS_INVALID_ADDRESS      ((NTSTATUS)0xC0000141)
#endif
#ifndef STATUS_GUARD_PAGE_VIOLATION
#define STATUS_GUARD_PAGE_VIOLATION ((NTSTATUS)0x80000001)
#endif

typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO;

typedef NTSTATUS (WINAPI *pNtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtAllocateVirtualMemory)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtAllocateVirtualMemoryEx)(HANDLE, PVOID *, PSIZE_T, ULONG, ULONG, PVOID, ULONG);
typedef PVOID    (WINAPI *pVirtualAlloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, PVOID, ULONG);
typedef PVOID    (WINAPI *pVirtualAlloc2FromApp)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtAllocateUserPhysicalPages)(HANDLE, PULONG_PTR, PULONG_PTR);
typedef NTSTATUS (WINAPI *pNtAllocateUserPhysicalPagesEx)(HANDLE, PULONG_PTR, PULONG_PTR, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtFreeUserPhysicalPages)(HANDLE, PULONG_PTR, const ULONG_PTR *);
typedef NTSTATUS (WINAPI *pNtMapUserPhysicalPages)(PVOID, ULONG_PTR, const ULONG_PTR *);
typedef NTSTATUS (WINAPI *pNtMapUserPhysicalPagesScatter)(PVOID const *, ULONG_PTR, const ULONG_PTR *);

static pNtQueryObject                fn_NtQueryObject;
static pNtAllocateVirtualMemory      fn_NtAllocateVirtualMemory;
static pNtAllocateVirtualMemoryEx    fn_NtAllocateVirtualMemoryEx;
static pVirtualAlloc2                fn_VirtualAlloc2;
static pVirtualAlloc2FromApp         fn_VirtualAlloc2FromApp;
static pNtAllocateUserPhysicalPages  fn_NtAllocateUserPhysicalPages;
static pNtAllocateUserPhysicalPagesEx fn_NtAllocateUserPhysicalPagesEx;
static pNtFreeUserPhysicalPages      fn_NtFreeUserPhysicalPages;
static pNtMapUserPhysicalPages       fn_NtMapUserPhysicalPages;
static pNtMapUserPhysicalPagesScatter fn_NtMapUserPhysicalPagesScatter;

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL (%s:%d): ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int check_xmm6_15_preserved(void (*fn)(void *), void *ctx)
{
    uint64_t want[20], got[20];
    for (int i = 0; i < 20; i++)
        want[i] = 0x1122334455667788ULL ^ ((uint64_t)(i + 1) * 0x0101010101010101ULL);
    __asm__ __volatile__(
        "movdqu   0(%0), %%xmm6\n\t"
        "movdqu  16(%0), %%xmm7\n\t"
        "movdqu  32(%0), %%xmm8\n\t"
        "movdqu  48(%0), %%xmm9\n\t"
        "movdqu  64(%0), %%xmm10\n\t"
        "movdqu  80(%0), %%xmm11\n\t"
        "movdqu  96(%0), %%xmm12\n\t"
        "movdqu 112(%0), %%xmm13\n\t"
        "movdqu 128(%0), %%xmm14\n\t"
        "movdqu 144(%0), %%xmm15\n\t"
        "movq %2, %%rcx\n\t"
        "subq $32, %%rsp\n\t"
        "call *%3\n\t"
        "addq $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%1)\n\t"
        "movdqu %%xmm7,   16(%1)\n\t"
        "movdqu %%xmm8,   32(%1)\n\t"
        "movdqu %%xmm9,   48(%1)\n\t"
        "movdqu %%xmm10,  64(%1)\n\t"
        "movdqu %%xmm11,  80(%1)\n\t"
        "movdqu %%xmm12,  96(%1)\n\t"
        "movdqu %%xmm13, 112(%1)\n\t"
        "movdqu %%xmm14, 128(%1)\n\t"
        "movdqu %%xmm15, 144(%1)\n\t"
        :
        : "r"(want), "r"(got), "r"(ctx), "r"(fn)
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "memory"
    );
    return memcmp(want, got, sizeof want) == 0;
}
#else
static int check_xmm6_15_preserved(void (*fn)(void *), void *ctx) { fn(ctx); return 1; }
#endif

/* ================================================================ H13K-1 */

static volatile HANDLE g_aba_h = NULL;
static volatile LONG   g_aba_stop = 0;
static volatile LONG   g_aba_opts = DUPLICATE_SAME_ACCESS | 0x00000004 /* DUPLICATE_SAME_ATTRIBUTES */;
static volatile LONG   g_aba_bad_flags = 0;
static volatile LONG   g_aba_bad_access = 0;
static volatile LONG   g_aba_dups = 0;

static DWORD WINAPI aba_duplicator_thread(LPVOID unused)
{
    (void)unused;
    HANDLE self = GetCurrentProcess();
    while (!InterlockedCompareExchange(&g_aba_stop, 0, 0)) {
        HANDLE h = g_aba_h;
        if (!h) continue;
        HANDLE dup = NULL;
        DWORD opts = (DWORD)g_aba_opts;
        DWORD req_acc = (opts & DUPLICATE_SAME_ACCESS) ? 0 : SYNCHRONIZE;
        if (!DuplicateHandle(self, h, self, &dup, req_acc, FALSE, opts)) continue;
        InterlockedIncrement(&g_aba_dups);
        DWORD wr = WaitForSingleObject(dup, 0);
        DWORD fl = 0xDEAD;
        BOOL gok = GetHandleInformation(dup, &fl);
        if (wr == WAIT_TIMEOUT) {
            /* E_restricted: unsignaled, SYNCHRONIZE-only, non-inheritable (flags == 0) */
            if (!gok || (fl & HANDLE_FLAG_INHERIT))
                InterlockedIncrement(&g_aba_bad_flags);
            SetLastError(0);
            if (SetEvent(dup)) {
                ResetEvent(dup);
                InterlockedIncrement(&g_aba_bad_access);
            } else if (GetLastError() != ERROR_ACCESS_DENIED) {
                InterlockedIncrement(&g_aba_bad_access);
            }
        } else if (wr == WAIT_OBJECT_0) {
            /* E_priv: signaled, EVENT_ALL_ACCESS, inheritable (flags == HANDLE_FLAG_INHERIT) */
            if (!gok || !(fl & HANDLE_FLAG_INHERIT))
                InterlockedIncrement(&g_aba_bad_flags);
        }
        CloseHandle(dup);
    }
    return 0;
}

static void test_h13k1_dup_aba(void)
{
    /* 1a. Socket DuplicateHandle(DUPLICATE_SAME_ACCESS) preserves access and clean flags */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(s != INVALID_SOCKET, "H13K-1: socket() failed err=%d", WSAGetLastError());
        if (s != INVALID_SOCKET) {
            OBJ_BASIC_INFO bi_src = {0}, bi_dup = {0};
            NTSTATUS q1 = fn_NtQueryObject((HANDLE)s, 0, &bi_src, sizeof bi_src, NULL);
            HANDLE dup = NULL;
            BOOL ok = DuplicateHandle(GetCurrentProcess(), (HANDLE)s, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
            CHECK(ok && dup != NULL, "H13K-1: DuplicateHandle(socket, SAME_ACCESS) failed err=%lu", (unsigned long)GetLastError());
            if (ok && dup) {
                DWORD fl = 0xDEAD;
                CHECK(GetHandleInformation(dup, &fl) && fl == 0, "H13K-1: dup socket flags=0x%lx", (unsigned long)fl);
                NTSTATUS q2 = fn_NtQueryObject(dup, 0, &bi_dup, sizeof bi_dup, NULL);
                CHECK(q1 == STATUS_SUCCESS && q2 == STATUS_SUCCESS && bi_dup.GrantedAccess == bi_src.GrantedAccess,
                      "H13K-1: socket GrantedAccess mismatch src=0x%lx dup=0x%lx",
                      (unsigned long)bi_src.GrantedAccess, (unsigned long)bi_dup.GrantedAccess);
                int stype = 0, slen = (int)sizeof stype;
                CHECK(getsockopt((SOCKET)dup, SOL_SOCKET, SO_TYPE, (char *)&stype, &slen) == 0 && stype == SOCK_STREAM,
                      "H13K-1: getsockopt on duplicated socket failed");
                closesocket((SOCKET)dup);
            }
            closesocket(s);
        }
        WSACleanup();
    }

    /* 1b. Concurrent handle-slot ABA hammer (both fast path and slow path) */
    WCHAR ev_name[64];
    swprintf(ev_name, 64, L"Local\\tt_h13k1_aba_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev_owner = CreateEventW(NULL, TRUE, FALSE, ev_name);
    CHECK(ev_owner != NULL, "H13K-1: CreateEventW owner failed");
    if (!ev_owner) return;

    SECURITY_ATTRIBUTES sa_inh = { sizeof sa_inh, NULL, TRUE };
    /* Prime stripe free ring with >64 closed slots so reused slots recycle immediately */
    HANDLE prime[72];
    for (int i = 0; i < 72; i++) prime[i] = CreateEventW(&sa_inh, TRUE, TRUE, NULL);
    for (int i = 0; i < 72; i++) if (prime[i]) CloseHandle(prime[i]);

    for (int mode = 0; mode < 2; mode++) {
        g_aba_h = NULL;
        g_aba_stop = 0;
        g_aba_bad_flags = 0;
        g_aba_bad_access = 0;
        g_aba_dups = 0;
        g_aba_opts = (mode == 0)
            ? (DUPLICATE_SAME_ACCESS | 0x00000004 /* DUPLICATE_SAME_ATTRIBUTES */)
            : 0x00000004 /* slow path: DUPLICATE_SAME_ATTRIBUTES without SAME_ACCESS */;

        HANDLE th = CreateThread(NULL, 0, aba_duplicator_thread, NULL, 0, NULL);
        CHECK(th != NULL, "H13K-1: CreateThread failed");
        if (!th) break;

        DWORD t0 = GetTickCount();
        for (int iter = 0; iter < 4000 && (GetTickCount() - t0) < 250; iter++) {
            /* Open restricted unsignaled event (SYNCHRONIZE only, non-inheritable) */
            HANDLE hr = OpenEventW(SYNCHRONIZE, FALSE, ev_name);
            if (!hr) continue;
            g_aba_h = hr;
            /* Brief spin so duplicator sees hr, then close & churn slots with inheritable signaled events */
            for (volatile int s = 0; s < 12; s++) {}
            CloseHandle(hr);
            HANDLE churn[66];
            for (int k = 0; k < 66; k++)
                churn[k] = CreateEventW(&sa_inh, TRUE, TRUE, NULL);
            for (int k = 0; k < 66; k++)
                if (churn[k]) CloseHandle(churn[k]);
            g_aba_h = NULL;
        }
        InterlockedExchange(&g_aba_stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);

        CHECK(g_aba_bad_flags == 0 && g_aba_bad_access == 0,
              "H13K-1 mode=%d: ABA leak! bad_flags=%ld bad_access=%ld dups=%ld",
              mode, (long)g_aba_bad_flags, (long)g_aba_bad_access, (long)g_aba_dups);
    }
    CloseHandle(ev_owner);
}

/* ================================================================ H13K-2 */

typedef struct {
    void *page;
    volatile LONG stop;
} flip_ctx;

static DWORD WINAPI prot_flip_thread(LPVOID arg)
{
    flip_ctx *fc = (flip_ctx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, PAGE_NOACCESS, &old);
        for (volatile int k = 0; k < 4; k++) {}
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_h13k2_awe_alloc_lock_fault(void)
{
    if (!fn_NtAllocateUserPhysicalPages || !fn_NtFreeUserPhysicalPages) {
        CHECK(0, "H13K-2: AWE ntdll exports missing");
        return;
    }
    HANDLE self = GetCurrentProcess();
    /* 4 pages so 2048 ULONG_PTRs span 4 pages on x64 (16 KiB) and 2 pages on i386 (8 KiB) */
    uint8_t *pfn_mem = (uint8_t *)VirtualAlloc(NULL, 4 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    ULONG_PTR *safe_copy = (ULONG_PTR *)VirtualAlloc(NULL, 4 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    ULONG_PTR *cnt_mem = (ULONG_PTR *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pfn_mem && safe_copy && cnt_mem, "H13K-2: VirtualAlloc buffers failed");
    if (!pfn_mem || !safe_copy || !cnt_mem) return;

    /* Phase 1: flip 2nd page of pfn_array while NtAllocateUserPhysicalPages runs */
    flip_ctx fc = { pfn_mem + 4096, 0 };
    HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
    CHECK(th != NULL, "H13K-2: CreateThread phase 1 failed");
    if (th) {
        int saw_ok = 0, saw_av = 0, saw_other = 0;
        DWORD t0 = GetTickCount();
        for (int i = 0; i < 600 && (GetTickCount() - t0) < 350; i++) {
            ULONG_PTR n = 2048;
            NTSTATUS st = fn_NtAllocateUserPhysicalPages(self, &n, (ULONG_PTR *)pfn_mem);
            if (st == STATUS_SUCCESS) {
                saw_ok++;
                /* Free immediately: temporarily pause isn't needed if we copy safely via SEH or just free from pfn_mem after retry */
                DWORD old = 0;
                VirtualProtect(pfn_mem + 4096, 4096, PAGE_READWRITE, &old);
                /* Retry free until pfn_mem is readable (flipper might flip mid-free too, which also exercises H13K-3!) */
                ULONG_PTR fn = n;
                NTSTATUS fst = fn_NtFreeUserPhysicalPages(self, &fn, (const ULONG_PTR *)pfn_mem);
                while (fst == STATUS_ACCESS_VIOLATION) {
                    VirtualProtect(pfn_mem + 4096, 4096, PAGE_READWRITE, &old);
                    fn = n;
                    fst = fn_NtFreeUserPhysicalPages(self, &fn, (const ULONG_PTR *)pfn_mem);
                }
                CHECK(fst == STATUS_SUCCESS && fn == n, "H13K-2: phase1 free st=0x%lx fn=%lu", (unsigned long)fst, (unsigned long)fn);
            } else if (st == STATUS_ACCESS_VIOLATION) {
                saw_av++;
            } else {
                saw_other++;
            }
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(saw_other == 0, "H13K-2 phase1: unexpected status count=%d (ok=%d av=%d)", saw_other, saw_ok, saw_av);
    }

    /* Phase 2: flip cnt_mem while NtAllocateUserPhysicalPagesEx runs (both small want and >64K want) */
    if (fn_NtAllocateUserPhysicalPagesEx) {
        flip_ctx fc2 = { cnt_mem, 0 };
        HANDLE th2 = CreateThread(NULL, 0, prot_flip_thread, &fc2, 0, NULL);
        CHECK(th2 != NULL, "H13K-2: CreateThread phase 2 failed");
        if (th2) {
            int saw_other = 0;
            DWORD t0 = GetTickCount();
            for (int i = 0; i < 600 && (GetTickCount() - t0) < 250; i++) {
                DWORD old = 0;
                VirtualProtect(cnt_mem, 4096, PAGE_READWRITE, &old);
                ULONG_PTR val = (i & 1) ? 32 : 70000;
                SIZE_T written = 0;
                if (!WriteProcessMemory(self, cnt_mem, &val, sizeof val, &written)) continue;
                NTSTATUS st = fn_NtAllocateUserPhysicalPagesEx(self, cnt_mem, (ULONG_PTR *)pfn_mem, NULL, 0);
                if (st == STATUS_SUCCESS) {
                    ULONG_PTR fn = 32;
                    NTSTATUS fst = fn_NtFreeUserPhysicalPages(self, &fn, (const ULONG_PTR *)pfn_mem);
                    CHECK(fst == STATUS_SUCCESS, "H13K-2: phase2 free st=0x%lx", (unsigned long)fst);
                } else if (st != STATUS_ACCESS_VIOLATION && st != STATUS_NO_MEMORY) {
                    saw_other++;
                }
            }
            InterlockedExchange(&fc2.stop, 1);
            WaitForSingleObject(th2, 5000);
            CloseHandle(th2);
            CHECK(saw_other == 0, "H13K-2 phase2: unexpected status count=%d", saw_other);
        }
    }

    /* Verify pool still healthy and no leak prevented allocating 2048 pages */
    ULONG_PTR n = 2048;
    NTSTATUS st = fn_NtAllocateUserPhysicalPages(self, &n, (ULONG_PTR *)pfn_mem);
    CHECK(st == STATUS_SUCCESS && n == 2048, "H13K-2: post-race alloc st=0x%lx n=%lu", (unsigned long)st, (unsigned long)n);
    if (st == STATUS_SUCCESS) {
        ULONG_PTR fn = n;
        CHECK(fn_NtFreeUserPhysicalPages(self, &fn, (const ULONG_PTR *)pfn_mem) == STATUS_SUCCESS && fn == n,
              "H13K-2: post-race free failed");
    }

    VirtualFree(cnt_mem, 0, MEM_RELEASE);
    VirtualFree(safe_copy, 0, MEM_RELEASE);
    VirtualFree(pfn_mem, 0, MEM_RELEASE);
}

/* ================================================================ H13K-3 */

static void test_h13k3_awe_huge_and_racy(void)
{
    HANDLE self = GetCurrentProcess();
    ULONG_PTR tiny[4] = { 0, 0, 0, 0 };

    /* 3a. Huge / overflowing NumberOfPages with small stack buffer -> clean STATUS_ACCESS_VIOLATION / STATUS_INVALID_PARAMETER */
    ULONG_PTR huge_vals[] = {
        (ULONG_PTR)0x10000000u,
        (ULONG_PTR)0x40000000u,
        (ULONG_PTR)-1,
        ((ULONG_PTR)1 << (sizeof(ULONG_PTR) * 8 - 1)),
    };
    for (int i = 0; i < 4; i++) {
        ULONG_PTR n = huge_vals[i];
        NTSTATUS st = fn_NtFreeUserPhysicalPages(self, &n, tiny);
        CHECK(st == STATUS_ACCESS_VIOLATION || st == STATUS_INVALID_PARAMETER || st == STATUS_NO_MEMORY,
              "H13K-3: NtFreeUserPhysicalPages(huge[%d]) st=0x%lx", i, (unsigned long)st);

        st = fn_NtMapUserPhysicalPages((void *)(uintptr_t)0x10000000u, huge_vals[i], tiny);
        CHECK(st == STATUS_ACCESS_VIOLATION || st == STATUS_INVALID_PARAMETER || st == STATUS_INVALID_ADDRESS || st == STATUS_NO_MEMORY,
              "H13K-3: NtMapUserPhysicalPages(huge[%d]) st=0x%lx", i, (unsigned long)st);

        st = fn_NtMapUserPhysicalPagesScatter((void *const *)tiny, huge_vals[i], tiny);
        CHECK(st == STATUS_ACCESS_VIOLATION || st == STATUS_INVALID_PARAMETER || st == STATUS_NO_MEMORY,
              "H13K-3: NtMapUserPhysicalPagesScatter(huge[%d]) st=0x%lx", i, (unsigned long)st);
    }

    /* 3b. Valid readable PAGE_READONLY buffer exceeding AWE_MAX_CAP (262144): must fail cleanly with 0 OOM abort */
    const ULONG_PTR over_cap = 300000;
    size_t ro_bytes = (size_t)over_cap * sizeof(ULONG_PTR);
    ULONG_PTR *ro_buf = (ULONG_PTR *)VirtualAlloc(NULL, ro_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro_buf != NULL, "H13K-3: VirtualAlloc ro_buf (%zu bytes) failed", ro_bytes);
    if (ro_buf) {
        ULONG_PTR n = over_cap;
        NTSTATUS st = fn_NtFreeUserPhysicalPages(self, &n, ro_buf);
        CHECK(st == STATUS_INVALID_PARAMETER && n == 0,
              "H13K-3: NtFreeUserPhysicalPages(over_cap) st=0x%lx n=%lu", (unsigned long)st, (unsigned long)n);

        void *awe_win = VirtualAlloc(NULL, 4 * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
        CHECK(awe_win != NULL, "H13K-3: VirtualAlloc MEM_PHYSICAL failed");
        if (awe_win) {
            st = fn_NtMapUserPhysicalPages(awe_win, over_cap, ro_buf);
            CHECK(st == STATUS_INVALID_ADDRESS || st == STATUS_INVALID_PARAMETER || st == STATUS_NO_MEMORY,
                  "H13K-3: NtMapUserPhysicalPages(over_cap) st=0x%lx", (unsigned long)st);

            st = fn_NtMapUserPhysicalPagesScatter((void *const *)ro_buf, over_cap, NULL);
            CHECK(st == STATUS_INVALID_PARAMETER || st == STATUS_NO_MEMORY,
                  "H13K-3: NtMapUserPhysicalPagesScatter(over_cap, NULL) st=0x%lx", (unsigned long)st);

            st = fn_NtMapUserPhysicalPagesScatter((void *const *)ro_buf, over_cap, ro_buf);
            CHECK(st == STATUS_INVALID_PARAMETER || st == STATUS_NO_MEMORY,
                  "H13K-3: NtMapUserPhysicalPagesScatter(over_cap, ro_buf) st=0x%lx", (unsigned long)st);

            /* 3c. End-to-end AWE functional parity: alloc -> map -> scatter reverse -> unmap -> free */
            ULONG_PTR pfns[4] = {0};
            ULONG_PTR got = 4;
            st = fn_NtAllocateUserPhysicalPages(self, &got, pfns);
            CHECK(st == STATUS_SUCCESS && got == 4, "H13K-3: alloc 4 st=0x%lx got=%lu", (unsigned long)st, (unsigned long)got);
            if (st == STATUS_SUCCESS && got == 4) {
                /* Duplicate PFN must fail STATUS_INVALID_PARAMETER */
                ULONG_PTR dup_pfns[2] = { pfns[0], pfns[0] };
                CHECK(fn_NtMapUserPhysicalPages(awe_win, 2, dup_pfns) == STATUS_INVALID_PARAMETER,
                      "H13K-3: duplicate PFN map must fail");
                ULONG_PTR dfn = 2;
                CHECK(fn_NtFreeUserPhysicalPages(self, &dfn, dup_pfns) == STATUS_INVALID_PARAMETER && dfn == 0,
                      "H13K-3: duplicate PFN free must fail");

                st = fn_NtMapUserPhysicalPages(awe_win, 4, pfns);
                CHECK(st == STATUS_SUCCESS, "H13K-3: map 4 st=0x%lx", (unsigned long)st);
                if (st == STATUS_SUCCESS) {
                    for (int k = 0; k < 4; k++)
                        *(uint32_t *)((uint8_t *)awe_win + k * 4096) = 0xA5000000u | (uint32_t)k;
                    void *vas[4] = {
                        (uint8_t *)awe_win + 0 * 4096,
                        (uint8_t *)awe_win + 1 * 4096,
                        (uint8_t *)awe_win + 2 * 4096,
                        (uint8_t *)awe_win + 3 * 4096,
                    };
                    ULONG_PTR rev[4] = { pfns[3], pfns[2], pfns[1], pfns[0] };
                    st = fn_NtMapUserPhysicalPagesScatter(vas, 4, rev);
                    CHECK(st == STATUS_SUCCESS, "H13K-3: scatter reverse st=0x%lx", (unsigned long)st);
                    if (st == STATUS_SUCCESS) {
                        for (int k = 0; k < 4; k++) {
                            uint32_t v = *(uint32_t *)vas[k];
                            CHECK(v == (0xA5000000u | (uint32_t)(3 - k)), "H13K-3: scatter page %d got=0x%x", k, v);
                        }
                    }
                    CHECK(fn_NtMapUserPhysicalPagesScatter(vas, 4, NULL) == STATUS_SUCCESS, "H13K-3: scatter unmap failed");
                }
                ULONG_PTR fn = 4;
                CHECK(fn_NtFreeUserPhysicalPages(self, &fn, pfns) == STATUS_SUCCESS && fn == 4, "H13K-3: free 4 failed");
            }
            VirtualFree(awe_win, 0, MEM_RELEASE);
        }
        VirtualFree(ro_buf, 0, MEM_RELEASE);
    }
}

/* ================================================================ H13K-12 */

typedef struct {
    void *base;
    SIZE_T size;
    DWORD type;
    DWORD prot;
    DWORD old_prot;
    void *ret_ptr;
    BOOL ret_bool;
    NTSTATUS ret_nt;
} vm_call_ctx;

static void call_valloc(void *p)         { vm_call_ctx *c = (vm_call_ctx *)p; c->ret_ptr = VirtualAlloc(c->base, c->size, c->type, c->prot); }
static void call_valloc_ex(void *p)      { vm_call_ctx *c = (vm_call_ctx *)p; c->ret_ptr = VirtualAllocEx(GetCurrentProcess(), c->base, c->size, c->type, c->prot); }
static void call_vprotect(void *p)       { vm_call_ctx *c = (vm_call_ctx *)p; c->ret_bool = VirtualProtect(c->base, c->size, c->prot, &c->old_prot); }
static void call_vprotect_ex(void *p)    { vm_call_ctx *c = (vm_call_ctx *)p; c->ret_bool = VirtualProtectEx(GetCurrentProcess(), c->base, c->size, c->prot, &c->old_prot); }
static void call_vfree(void *p)          { vm_call_ctx *c = (vm_call_ctx *)p; c->ret_bool = VirtualFree(c->base, c->size, c->type); }
static void call_vfree_ex(void *p)       { vm_call_ctx *c = (vm_call_ctx *)p; c->ret_bool = VirtualFreeEx(GetCurrentProcess(), c->base, c->size, c->type); }
static void call_nt_alloc(void *p)       { vm_call_ctx *c = (vm_call_ctx *)p; c->ret_nt = fn_NtAllocateVirtualMemory(GetCurrentProcess(), &c->base, 0, &c->size, c->type, c->prot); }
static void call_nt_alloc_ex(void *p)    { vm_call_ctx *c = (vm_call_ctx *)p; c->ret_nt = fn_NtAllocateVirtualMemoryEx(GetCurrentProcess(), &c->base, &c->size, c->type, c->prot, NULL, 0); }
static void call_valloc2(void *p)        { vm_call_ctx *c = (vm_call_ctx *)p; c->ret_ptr = fn_VirtualAlloc2(GetCurrentProcess(), c->base, c->size, c->type, c->prot, NULL, 0); }
static void call_valloc2_app(void *p)    { vm_call_ctx *c = (vm_call_ctx *)p; c->ret_ptr = fn_VirtualAlloc2FromApp(GetCurrentProcess(), c->base, c->size, c->type, c->prot, NULL, 0); }

static void test_h13k12_vm_xmm_and_parity(void)
{
    vm_call_ctx c;
    MEMORY_BASIC_INFORMATION mbi;

    /* 1. VirtualAlloc reserve 128 KiB + fast-path sub-region MEM_COMMIT + already-committed + unaligned commit */
    memset(&c, 0, sizeof c);
    c.size = 128 * 1024; c.type = MEM_RESERVE; c.prot = PAGE_READWRITE;
    CHECK(check_xmm6_15_preserved(call_valloc, &c) && c.ret_ptr != NULL, "H13K-12: VirtualAlloc reserve failed");
    uint8_t *rgn = (uint8_t *)c.ret_ptr;
    if (rgn) {
        /* Commit middle 8 KiB via fast path */
        c.base = rgn + 4096; c.size = 8192; c.type = MEM_COMMIT; c.prot = PAGE_READWRITE;
        CHECK(check_xmm6_15_preserved(call_valloc, &c) && c.ret_ptr == rgn + 4096, "H13K-12: VirtualAlloc sub-commit failed");
        *(volatile uint32_t *)(rgn + 4096) = 0x12345678u;

        /* Re-commit already-committed page (0-syscall fast path) with unaligned pointer */
        c.base = rgn + 4096 + 123; c.size = 100; c.type = MEM_COMMIT; c.prot = PAGE_READWRITE;
        CHECK(check_xmm6_15_preserved(call_valloc, &c) && c.ret_ptr == rgn + 4096, "H13K-12: VirtualAlloc re-commit unaligned failed");
        CHECK(*(volatile uint32_t *)(rgn + 4096) == 0x12345678u, "H13K-12: data lost on re-commit");

        /* VirtualProtect fast path: whole region & sub-region split + re-merge */
        c.base = rgn + 4096; c.size = 4096; c.prot = PAGE_EXECUTE_READ; c.old_prot = 0;
        CHECK(check_xmm6_15_preserved(call_vprotect, &c) && c.ret_bool && c.old_prot == PAGE_READWRITE,
              "H13K-12: VirtualProtect RW->RX failed old=0x%lx", (unsigned long)c.old_prot);
        CHECK(VirtualQuery(rgn + 4096, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_EXECUTE_READ && mbi.RegionSize == 4096,
              "H13K-12: VirtualQuery after split prot=0x%lx sz=%zu", (unsigned long)mbi.Protect, (size_t)mbi.RegionSize);

        /* Re-merge back to PAGE_READWRITE via VirtualProtectEx(self) */
        c.base = rgn + 4096; c.size = 4096; c.prot = PAGE_READWRITE; c.old_prot = 0;
        CHECK(check_xmm6_15_preserved(call_vprotect_ex, &c) && c.ret_bool && c.old_prot == PAGE_EXECUTE_READ,
              "H13K-12: VirtualProtectEx RX->RW failed old=0x%lx", (unsigned long)c.old_prot);
        CHECK(VirtualQuery(rgn + 4096, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_READWRITE && mbi.RegionSize == 8192,
              "H13K-12: VirtualQuery after merge prot=0x%lx sz=%zu", (unsigned long)mbi.Protect, (size_t)mbi.RegionSize);

        /* VirtualProtect PAGE_NOACCESS -> PAGE_READWRITE (ws_evict slow path) */
        c.base = rgn + 4096; c.size = 4096; c.prot = PAGE_NOACCESS; c.old_prot = 0;
        CHECK(check_xmm6_15_preserved(call_vprotect, &c) && c.ret_bool && c.old_prot == PAGE_READWRITE,
              "H13K-12: VirtualProtect RW->NA failed");
        c.base = rgn + 4096; c.size = 4096; c.prot = PAGE_READWRITE; c.old_prot = 0;
        CHECK(check_xmm6_15_preserved(call_vprotect, &c) && c.ret_bool && c.old_prot == PAGE_NOACCESS,
              "H13K-12: VirtualProtect NA->RW failed");
        CHECK(*(volatile uint32_t *)(rgn + 4096) == 0x12345678u, "H13K-12: data lost across NA->RW");

        /* VirtualProtect error cases (NULL old, invalid prot) */
        SetLastError(0);
        CHECK(!VirtualProtect(rgn + 4096, 4096, PAGE_READONLY, NULL) && GetLastError() == ERROR_NOACCESS,
              "H13K-12: VirtualProtect(NULL old) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!VirtualProtect(rgn + 4096, 4096, 0x12345678u, &c.old_prot) && GetLastError() == ERROR_INVALID_PARAMETER,
              "H13K-12: VirtualProtect(bad prot) err=%lu", (unsigned long)GetLastError());

        /* VirtualFree MEM_DECOMMIT + MEM_RELEASE */
        c.base = rgn + 4096; c.size = 8192; c.type = MEM_DECOMMIT;
        CHECK(check_xmm6_15_preserved(call_vfree, &c) && c.ret_bool, "H13K-12: VirtualFree decommit failed");
        c.base = rgn; c.size = 0; c.type = MEM_RELEASE;
        CHECK(check_xmm6_15_preserved(call_vfree_ex, &c) && c.ret_bool, "H13K-12: VirtualFreeEx release failed");
    }

    /* 2. VirtualAllocEx(self) + VirtualFree(MEM_RELEASE) */
    memset(&c, 0, sizeof c);
    c.size = 64 * 1024; c.type = MEM_RESERVE | MEM_COMMIT; c.prot = PAGE_READWRITE;
    CHECK(check_xmm6_15_preserved(call_valloc_ex, &c) && c.ret_ptr != NULL, "H13K-12: VirtualAllocEx failed");
    if (c.ret_ptr) {
        c.base = c.ret_ptr; c.size = 0; c.type = MEM_RELEASE;
        CHECK(check_xmm6_15_preserved(call_vfree, &c) && c.ret_bool, "H13K-12: VirtualFree failed");
    }

    /* 3. NtAllocateVirtualMemory + NtAllocateVirtualMemoryEx */
    if (fn_NtAllocateVirtualMemory) {
        memset(&c, 0, sizeof c);
        c.size = 16384; c.type = MEM_RESERVE; c.prot = PAGE_READWRITE;
        CHECK(check_xmm6_15_preserved(call_nt_alloc, &c) && c.ret_nt == STATUS_SUCCESS && c.base != NULL,
              "H13K-12: NtAllocateVirtualMemory reserve st=0x%lx", (unsigned long)c.ret_nt);
        if (c.ret_nt == STATUS_SUCCESS && c.base) {
            void *rb = c.base;
            c.size = 4096; c.type = MEM_COMMIT; c.prot = PAGE_READWRITE;
            CHECK(check_xmm6_15_preserved(call_nt_alloc, &c) && c.ret_nt == STATUS_SUCCESS && c.size == 4096,
                  "H13K-12: NtAllocateVirtualMemory commit st=0x%lx", (unsigned long)c.ret_nt);
            VirtualFree(rb, 0, MEM_RELEASE);
        }
    }
    if (fn_NtAllocateVirtualMemoryEx) {
        memset(&c, 0, sizeof c);
        c.size = 8192; c.type = MEM_RESERVE | MEM_COMMIT; c.prot = PAGE_READWRITE;
        CHECK(check_xmm6_15_preserved(call_nt_alloc_ex, &c) && c.ret_nt == STATUS_SUCCESS && c.base != NULL,
              "H13K-12: NtAllocateVirtualMemoryEx st=0x%lx", (unsigned long)c.ret_nt);
        if (c.ret_nt == STATUS_SUCCESS && c.base) VirtualFree(c.base, 0, MEM_RELEASE);
    }

    /* 4. VirtualAlloc2 + VirtualAlloc2FromApp */
    if (fn_VirtualAlloc2) {
        memset(&c, 0, sizeof c);
        c.size = 8192; c.type = MEM_RESERVE | MEM_COMMIT; c.prot = PAGE_READWRITE;
        CHECK(check_xmm6_15_preserved(call_valloc2, &c) && c.ret_ptr != NULL, "H13K-12: VirtualAlloc2 failed");
        if (c.ret_ptr) VirtualFree(c.ret_ptr, 0, MEM_RELEASE);
    }
    if (fn_VirtualAlloc2FromApp) {
        memset(&c, 0, sizeof c);
        c.size = 8192; c.type = MEM_RESERVE | MEM_COMMIT; c.prot = PAGE_READWRITE;
        CHECK(check_xmm6_15_preserved(call_valloc2_app, &c) && c.ret_ptr != NULL, "H13K-12: VirtualAlloc2FromApp RW failed");
        if (c.ret_ptr) VirtualFree(c.ret_ptr, 0, MEM_RELEASE);

        memset(&c, 0, sizeof c);
        c.size = 8192; c.type = MEM_RESERVE | MEM_COMMIT; c.prot = PAGE_EXECUTE_READWRITE;
        SetLastError(0);
        CHECK(check_xmm6_15_preserved(call_valloc2_app, &c) && c.ret_ptr == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "H13K-12: VirtualAlloc2FromApp RWX must fail ERROR_INVALID_PARAMETER, err=%lu", (unsigned long)GetLastError());
    }
}

/* ================================================================ H13K-12 review: mem_lock fault-handler contention & errno */

static volatile LONG g_guard_hits = 0;
static volatile LONG g_mlock_stop = 0;

static LONG CALLBACK guard_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
        InterlockedIncrement(&g_guard_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    uint8_t *page;
    DWORD_PTR proc_mask;
} mlock_hammer_ctx;

static DWORD WINAPI mem_lock_hammer_thread(LPVOID arg)
{
    mlock_hammer_ctx *ctx = (mlock_hammer_ctx *)arg;
    DWORD old = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&g_mlock_stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, (iter & 1) ? PAGE_READONLY : PAGE_READWRITE, &old);
        if ((iter & 63) == 0 && ctx->proc_mask) {
            /* Resets wait_spin (<0) in sync.cpp to exercise startup/affinity-reset path under fault contention */
            SetProcessAffinityMask(GetCurrentProcess(), ctx->proc_mask);
        }
        if ((iter & 31) == 0) {
            void *p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (p) VirtualFree(p, 0, MEM_RELEASE);
        }
        iter++;
    }
    return 0;
}

static void test_h13k12_mem_lock_fault_contention(void)
{
    uint8_t *guard_pg = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    uint8_t *hammer_pg = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard_pg && hammer_pg, "H13K-12-fault: VirtualAlloc failed");
    if (!guard_pg || !hammer_pg) return;

    DWORD_PTR pm = 0, sm = 0;
    GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm);
    mlock_hammer_ctx hctx = { hammer_pg, pm };
    g_guard_hits = 0;
    g_mlock_stop = 0;

    PVOID veh = AddVectoredExceptionHandler(1, guard_veh);
    CHECK(veh != NULL, "H13K-12-fault: AddVectoredExceptionHandler failed");
    HANDLE th = CreateThread(NULL, 0, mem_lock_hammer_thread, &hctx, 0, NULL);
    CHECK(th != NULL, "H13K-12-fault: CreateThread failed");

    if (veh && th) {
        DWORD t0 = GetTickCount();
        int armed = 0;
        for (int i = 0; i < 400 && (GetTickCount() - t0) < 250; i++) {
            DWORD old = 0;
            errno = EACCES;
            if (!VirtualProtect(guard_pg, 4096, PAGE_READWRITE | PAGE_GUARD, &old)) {
                CHECK(0, "H13K-12-fault: VirtualProtect PAGE_GUARD failed err=%lu", (unsigned long)GetLastError());
                break;
            }
            CHECK(errno == EACCES, "H13K-12-fault: errno clobbered during contended VirtualProtect (%d)", errno);
            armed++;
            volatile uint8_t v = *guard_pg;
            (void)v;
        }
        InterlockedExchange(&g_mlock_stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        RemoveVectoredExceptionHandler(veh);
        CHECK(armed > 0 && g_guard_hits == armed,
              "H13K-12-fault: guard hits=%ld expected=%d", (long)g_guard_hits, armed);
    } else {
        if (th) { InterlockedExchange(&g_mlock_stop, 1); WaitForSingleObject(th, 5000); CloseHandle(th); }
        if (veh) RemoveVectoredExceptionHandler(veh);
    }

    VirtualFree(hammer_pg, 0, MEM_RELEASE);
    VirtualFree(guard_pg, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE kbase = GetModuleHandleA("kernelbase.dll");
    fn_NtQueryObject                 = (pNtQueryObject)GetProcAddress(ntdll, "NtQueryObject");
    fn_NtAllocateVirtualMemory       = (pNtAllocateVirtualMemory)GetProcAddress(ntdll, "NtAllocateVirtualMemory");
    fn_NtAllocateVirtualMemoryEx     = (pNtAllocateVirtualMemoryEx)GetProcAddress(ntdll, "NtAllocateVirtualMemoryEx");
    fn_NtAllocateUserPhysicalPages   = (pNtAllocateUserPhysicalPages)GetProcAddress(ntdll, "NtAllocateUserPhysicalPages");
    fn_NtAllocateUserPhysicalPagesEx = (pNtAllocateUserPhysicalPagesEx)GetProcAddress(ntdll, "NtAllocateUserPhysicalPagesEx");
    fn_NtFreeUserPhysicalPages       = (pNtFreeUserPhysicalPages)GetProcAddress(ntdll, "NtFreeUserPhysicalPages");
    fn_NtMapUserPhysicalPages        = (pNtMapUserPhysicalPages)GetProcAddress(ntdll, "NtMapUserPhysicalPages");
    fn_NtMapUserPhysicalPagesScatter = (pNtMapUserPhysicalPagesScatter)GetProcAddress(ntdll, "NtMapUserPhysicalPagesScatter");
    fn_VirtualAlloc2                 = (pVirtualAlloc2)GetProcAddress(kbase, "VirtualAlloc2");
    fn_VirtualAlloc2FromApp          = (pVirtualAlloc2FromApp)GetProcAddress(kbase, "VirtualAlloc2FromApp");

    test_h13k1_dup_aba();
    test_h13k2_awe_alloc_lock_fault();
    test_h13k3_awe_huge_and_racy();
    test_h13k12_vm_xmm_and_parity();
    test_h13k12_mem_lock_fault_contention();

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W6A1_VM_SYNC_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W6A1_VM_SYNC_1440 OK\n");
    return 0;
}
