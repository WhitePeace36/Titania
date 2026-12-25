/* Wave 965: HeapAlloc/HeapFree L1 tcache + reciprocal lfh_valid_slot, Nt* sync fast paths,
 * O(1) FIFO handle allocator, FlsSetValue chunk allocation, and IOCP ring/handoff stress. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "k32_names.h"

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtSetEvent)(HANDLE, LONG *);
typedef NTSTATUS (WINAPI *pNtResetEvent)(HANDLE, LONG *);
typedef NTSTATUS (WINAPI *pNtClearEvent)(HANDLE);
typedef NTSTATUS (WINAPI *pNtPulseEvent)(HANDLE, LONG *);
typedef NTSTATUS (WINAPI *pNtSetEventBoostPriority)(HANDLE);
typedef NTSTATUS (WINAPI *pNtReleaseSemaphore)(HANDLE, LONG, LONG *);
typedef NTSTATUS (WINAPI *pNtReleaseMutant)(HANDLE, LONG *);
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_;
typedef struct { ULONG_PTR Key; ULONG_PTR Value; IO_STATUS_BLOCK_ Iosb; } FIOCI_;
typedef NTSTATUS (WINAPI *pNtSetIoCompletion)(HANDLE, ULONG_PTR, PVOID, NTSTATUS, ULONG_PTR);
typedef NTSTATUS (WINAPI *pNtRemoveIoCompletion)(HANDLE, ULONG_PTR *, PVOID *, IO_STATUS_BLOCK_ *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtRemoveIoCompletionEx)(HANDLE, FIOCI_ *, ULONG, ULONG *, LARGE_INTEGER *, BOOLEAN);
typedef BOOL (WINAPI *pFlsSetValue2)(DWORD, PVOID);
typedef PVOID (WINAPI *pFlsGetValue2)(DWORD);

static void test_heap_lfh_and_valid_slot(void)
{
    HANDLE h = GetProcessHeap();
    CHECK(h != NULL, "GetProcessHeap NULL");

    /* Exercise every LFH size class from 1..16384 plus boundary sizes */
    static const SIZE_T sizes[] = {
        1, 8, 16, 17, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256,
        257, 288, 320, 352, 384, 416, 448, 480, 512,
        576, 640, 704, 768, 832, 896, 960, 1024,
        1152, 1280, 1408, 1536, 1664, 1792, 1920, 2048,
        2304, 2560, 2816, 3072, 3328, 3584, 3840, 4096,
        4608, 5120, 5632, 6144, 6656, 7168, 7680, 8192,
        9216, 10240, 11264, 12288, 13312, 14336, 15360, 16384,
        20000 /* xheap > LFH_MAX_SIZE */
    };
    const int ns = (int)(sizeof(sizes) / sizeof(sizes[0]));
    void *ptrs[80];
    for (int i = 0; i < ns; i++) {
        ptrs[i] = HeapAlloc(h, HEAP_ZERO_MEMORY, sizes[i]);
        CHECK(ptrs[i] != NULL, "HeapAlloc(%zu) failed", (size_t)sizes[i]);
        if (!ptrs[i]) continue;
        /* 20000 on x86: 8, see below */
        CHECK(((uintptr_t)ptrs[i] & (sizeof(void *) == 4 && sizes[i] == 20000 ? 7 : 15)) == 0, "HeapAlloc(%zu) unaligned %p", (size_t)sizes[i], ptrs[i]);
        CHECK(HeapSize(h, 0, ptrs[i]) == sizes[i], "HeapSize(%zu) got %zu", (size_t)sizes[i], (size_t)HeapSize(h, 0, ptrs[i]));
        CHECK(HeapValidate(h, 0, ptrs[i]), "HeapValidate(%zu) failed", (size_t)sizes[i]);
        unsigned char *b = (unsigned char *)ptrs[i];
        CHECK(b[0] == 0 && b[sizes[i] - 1] == 0, "HEAP_ZERO_MEMORY dirty for %zu", (size_t)sizes[i]);
        memset(b, (int)(0xA0 + (i & 0x3F)), sizes[i]);
    }
    /* Eight live blocks of 20000 bytes: bit n is set when one has (address & 15) == n. Recorded on 10.0.26100: sweep111
     * q1440.heap.HeapAlloc.process.20000, x64 1 (all 16-aligned), x86 101 (8-aligned, both kinds seen) */
    {
        void *live[8];
        unsigned seen = 0;
        for (int i = 0; i < 8; i++) if ((live[i] = HeapAlloc(h, 0, 20000))) seen |= 1u << ((uintptr_t)live[i] & 15);
        CHECK(seen == (sizeof(void *) == 4 ? 0x101u : 1u), "HeapAlloc(20000) alignments seen: %x", seen);
        for (int i = 0; i < 8; i++) if (live[i]) CHECK(HeapFree(h, 0, live[i]), "HeapFree(20000)");
    }
    /* Test bogus interior pointers (both unaligned and 16-byte-aligned with forged header) */
    {
        unsigned char *big = (unsigned char *)HeapAlloc(h, 0, 2048);
        CHECK(big != NULL, "HeapAlloc(2048) failed");
        if (big) {
            /* Unaligned interior */
            SetLastError(0);
            CHECK(!HeapFree(h, 0, big + 1), "HeapFree(interior+1) succeeded");
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "interior+1 err=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!HeapFree(h, 0, big + 8), "HeapFree(interior+8) succeeded");
            /* 16-byte aligned interior with forged heap magic word copied from real header */
            size_t real_magic = ((size_t *)big)[-1];
            uintptr_t forged_p = (uintptr_t)(big + 64);
            ((size_t *)forged_p)[-2] = 64;
            ((size_t *)forged_p)[-1] = real_magic ^ (size_t)(uintptr_t)big ^ (size_t)forged_p;
            SetLastError(0);
            CHECK(!HeapFree(h, 0, (void *)forged_p), "HeapFree(forged interior+64) succeeded");
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "forged interior err=%lu", (unsigned long)GetLastError());
            CHECK(!HeapValidate(h, 0, (void *)forged_p), "HeapValidate(forged interior) succeeded");
            CHECK(HeapFree(h, 0, big), "HeapFree(big) failed");
            /* Double free */
            SetLastError(0);
            CHECK(!HeapFree(h, 0, big), "HeapFree(double free) succeeded");
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "double free err=%lu", (unsigned long)GetLastError());
        }
        /* Unmapped pointer (+64 so header peek at p-sizeof(size_t) stays inside PAGE_NOACCESS) */
        void *bad_hp = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(bad_hp != NULL, "VirtualAlloc PAGE_NOACCESS");
        if (bad_hp) {
            SetLastError(0);
            CHECK(!HeapFree(h, 0, (char *)bad_hp + 64), "HeapFree(unmapped) succeeded");
            CHECK(GetLastError() == ERROR_NOACCESS || GetLastError() == ERROR_INVALID_PARAMETER,
                  "unmapped err=%lu", (unsigned long)GetLastError());
            VirtualFree(bad_hp, 0, MEM_RELEASE);
        }
    }
    /* Free all classes to populate tcache, then reallocate with HEAP_ZERO_MEMORY to confirm zeroing on tcache hit */
    for (int i = 0; i < ns; i++) {
        if (ptrs[i]) CHECK(HeapFree(h, 0, ptrs[i]), "HeapFree(%zu) failed", (size_t)sizes[i]);
    }
    for (int i = 0; i < ns; i++) {
        void *q = HeapAlloc(h, HEAP_ZERO_MEMORY, sizes[i]);
        CHECK(q != NULL, "HeapAlloc2(%zu) failed", (size_t)sizes[i]);
        if (q) {
            unsigned char *b = (unsigned char *)q;
            int nz = 0;
            for (SIZE_T k = 0; k < sizes[i]; k++) if (b[k] != 0) { nz = 1; break; }
            CHECK(!nz, "tcache HEAP_ZERO_MEMORY left non-zero byte for %zu", (size_t)sizes[i]);
            CHECK(HeapFree(h, 0, q), "HeapFree2(%zu) failed", (size_t)sizes[i]);
        }
    }
    /* Hot L1 tcache churn loop */
    for (int iter = 0; iter < 50000; iter++) {
        void *p = HeapAlloc(h, 0, 64);
        if (!p) { CHECK(0, "churn alloc failed"); break; }
        *(volatile uint32_t *)p = (uint32_t)iter;
        if (!HeapFree(h, 0, p)) { CHECK(0, "churn free failed"); break; }
    }
}

static void test_nt_sync_fastpaths(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll handle NULL");
    pNtSetEvent fnSetEv = (pNtSetEvent)GetProcAddress(nt, "NtSetEvent");
    pNtResetEvent fnRstEv = (pNtResetEvent)GetProcAddress(nt, "NtResetEvent");
    pNtClearEvent fnClrEv = (pNtClearEvent)GetProcAddress(nt, "NtClearEvent");
    pNtPulseEvent fnPlsEv = (pNtPulseEvent)GetProcAddress(nt, "NtPulseEvent");
    pNtSetEventBoostPriority fnBoostEv = (pNtSetEventBoostPriority)GetProcAddress(nt, "NtSetEventBoostPriority");
    pNtReleaseSemaphore fnRelSem = (pNtReleaseSemaphore)GetProcAddress(nt, "NtReleaseSemaphore");
    pNtReleaseMutant fnRelMut = (pNtReleaseMutant)GetProcAddress(nt, "NtReleaseMutant");
    CHECK(fnSetEv && fnRstEv && fnClrEv && fnPlsEv && fnBoostEv && fnRelSem && fnRelMut, "missing Nt* sync exports");
    if (!fnSetEv || !fnRstEv || !fnClrEv || !fnPlsEv || !fnBoostEv || !fnRelSem || !fnRelMut) return;

    const DWORD SENTINEL = 0x13572468u;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE sem = CreateSemaphoreW(NULL, 1, 5, NULL);
    HANDLE mut = CreateMutexW(NULL, TRUE, NULL);
    CHECK(ev && sem && mut, "create sync objects failed");

    /* Restricted handles (query only, no MODIFY_STATE) */
    HANDLE ev_ro = NULL, sem_ro = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &ev_ro, 0x0001 /* EVENT_QUERY_STATE */, FALSE, 0), "dup ev_ro");
    CHECK(DuplicateHandle(GetCurrentProcess(), sem, GetCurrentProcess(), &sem_ro, 0x0001 /* SEMAPHORE_QUERY_STATE */, FALSE, 0), "dup sem_ro");

    /* Events */
    LONG prev = -99;
    SetLastError(SENTINEL);
    CHECK(fnSetEv(ev, &prev) == 0 && prev == 0, "NtSetEvent 0->1 prev=%ld", (long)prev);
    CHECK(GetLastError() == SENTINEL, "NtSetEvent clobbered LastError=%lu", (unsigned long)GetLastError());
    CHECK(fnSetEv(ev, &prev) == 0 && prev == 1, "NtSetEvent 1->1 prev=%ld", (long)prev);
    CHECK(fnRstEv(ev, &prev) == 0 && prev == 1, "NtResetEvent 1->0 prev=%ld", (long)prev);
    CHECK(fnRstEv(ev, &prev) == 0 && prev == 0, "NtResetEvent 0->0 prev=%ld", (long)prev);
    CHECK(fnBoostEv(ev) == 0, "NtSetEventBoostPriority failed");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "BoostPriority did not signal");
    CHECK(fnClrEv(ev) == 0, "NtClearEvent failed");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "NtClearEvent did not reset");
    CHECK(fnPlsEv(ev, &prev) == 0 && prev == 0, "NtPulseEvent prev=%ld", (long)prev);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "NtPulseEvent left signaled");

    /* Event error cases + LastError preservation */
    char misbuf[16] = {0};
    LONG *mis = (LONG *)(misbuf + 1);
    LONG *bad = (LONG *)(uintptr_t)0x1000;
    SetLastError(SENTINEL);
    CHECK(fnSetEv(ev, mis) == (NTSTATUS)0x80000002, "NtSetEvent misaligned=%08lX", (unsigned long)fnSetEv(ev, mis));
    CHECK(fnSetEv(ev, bad) == (NTSTATUS)0xC0000005, "NtSetEvent badptr=%08lX", (unsigned long)fnSetEv(ev, bad));
    CHECK(fnSetEv(ev_ro, &prev) == (NTSTATUS)0xC0000022, "NtSetEvent ro=%08lX", (unsigned long)fnSetEv(ev_ro, &prev));
    CHECK(fnSetEv(sem, &prev) == (NTSTATUS)0xC0000024, "NtSetEvent wrong type=%08lX", (unsigned long)fnSetEv(sem, &prev));
    CHECK(fnSetEv((HANDLE)(LONG_PTR)-1, &prev) == (NTSTATUS)0xC0000024, "NtSetEvent -1");
    CHECK(fnSetEv((HANDLE)(LONG_PTR)-2, &prev) == (NTSTATUS)0xC0000024, "NtSetEvent -2");
    CHECK(fnSetEv((HANDLE)(uintptr_t)0x3FFF0, &prev) == (NTSTATUS)0xC0000008, "NtSetEvent invalid");
    CHECK(GetLastError() == SENTINEL, "NtSetEvent errors clobbered LastError=%lu", (unsigned long)GetLastError());

    /* Semaphores */
    SetLastError(SENTINEL);
    CHECK(fnRelSem(sem, 0, bad) == (NTSTATUS)0xC000000D, "NtReleaseSemaphore n=0 precedence");
    CHECK(fnRelSem(sem, -1, bad) == (NTSTATUS)0xC000000D, "NtReleaseSemaphore n=-1 precedence");
    CHECK(fnRelSem(sem, 1, mis) == (NTSTATUS)0x80000002, "NtReleaseSemaphore misaligned");
    CHECK(fnRelSem(sem, 1, bad) == (NTSTATUS)0xC0000005, "NtReleaseSemaphore badptr");
    CHECK(fnRelSem(sem_ro, 1, &prev) == (NTSTATUS)0xC0000022, "NtReleaseSemaphore ro");
    CHECK(fnRelSem(ev, 1, &prev) == (NTSTATUS)0xC0000024, "NtReleaseSemaphore wrong type");
    CHECK(fnRelSem((HANDLE)(LONG_PTR)-1, 1, &prev) == (NTSTATUS)0xC0000024, "NtReleaseSemaphore -1");
    CHECK(fnRelSem((HANDLE)(uintptr_t)0x3FFF0, 1, &prev) == (NTSTATUS)0xC0000008, "NtReleaseSemaphore invalid");
    prev = -99;
    CHECK(fnRelSem(sem, 2, &prev) == 0 && prev == 1, "NtReleaseSemaphore 1->3 prev=%ld", (long)prev);
    prev = 777;
    CHECK(fnRelSem(sem, 3, &prev) == (NTSTATUS)0xC0000047 && prev == 777, "NtReleaseSemaphore overflow prev=%ld", (long)prev);
    CHECK(GetLastError() == SENTINEL, "NtReleaseSemaphore clobbered LastError=%lu", (unsigned long)GetLastError());

    /* Mutants (recursive acquire -> release twice -> third fails NOT_OWNED) */
    CHECK(WaitForSingleObject(mut, 0) == WAIT_OBJECT_0, "recursive mutex wait failed");
    SetLastError(SENTINEL);
    CHECK(fnRelMut(mut, mis) == (NTSTATUS)0x80000002, "NtReleaseMutant misaligned");
    CHECK(fnRelMut(mut, bad) == (NTSTATUS)0xC0000005, "NtReleaseMutant badptr");
    CHECK(fnRelMut(ev, &prev) == (NTSTATUS)0xC0000024, "NtReleaseMutant wrong type");
    CHECK(fnRelMut((HANDLE)(LONG_PTR)-2, &prev) == (NTSTATUS)0xC0000024, "NtReleaseMutant -2");
    CHECK(fnRelMut((HANDLE)(uintptr_t)0x3FFF0, &prev) == (NTSTATUS)0xC0000008, "NtReleaseMutant invalid");
    prev = -99;
    CHECK(fnRelMut(mut, &prev) == 0 && prev == -1, "NtReleaseMutant rec2 prev=%ld", (long)prev);
    CHECK(fnRelMut(mut, &prev) == 0 && prev == 0, "NtReleaseMutant rec1 prev=%ld", (long)prev);
    prev = 555;
    CHECK(fnRelMut(mut, &prev) == (NTSTATUS)0xC0000046 && prev == 555, "NtReleaseMutant unowned prev=%ld", (long)prev);
    CHECK(GetLastError() == SENTINEL, "NtReleaseMutant clobbered LastError=%lu", (unsigned long)GetLastError());

    CloseHandle(ev_ro); CloseHandle(sem_ro);
    CloseHandle(ev); CloseHandle(sem); CloseHandle(mut);
}

static void test_fifo_handle_allocator(void)
{
    /* 1. Fresh-slot-first check: closing 64 handles must NOT immediately reuse them while fresh slots exist */
    HANDLE batch1[64], batch2[64];
    for (int i = 0; i < 64; i++) {
        batch1[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(batch1[i] != NULL, "batch1[%d] failed", i);
    }
    for (int i = 0; i < 64; i++) CloseHandle(batch1[i]);
    for (int i = 0; i < 64; i++) {
        batch2[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(batch2[i] != NULL, "batch2[%d] failed", i);
        for (int j = 0; j < 64; j++) {
            CHECK(batch2[i] != batch1[j], "premature reuse batch2[%d]==batch1[%d]=%p", i, j, batch2[i]);
        }
    }
    for (int i = 0; i < 64; i++) CloseHandle(batch2[i]);

    /* 2. Fill handle table to exhaustion, then verify strict FIFO reuse order */
    const int CAP = 65536;
    HANDLE *all = (HANDLE *)calloc(CAP, sizeof(HANDLE));
    CHECK(all != NULL, "calloc handles");
    if (!all) return;
    int count = 0;
    while (count < CAP) {
        HANDLE h = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (!h) break;
        all[count++] = h;
    }
    CHECK(count > 65000 && count < CAP, "unexpected exhaustion count=%d", count);
    /* Next alloc must fail cleanly */
    CHECK(CreateEventW(NULL, FALSE, FALSE, NULL) == NULL, "alloc after exhaustion succeeded");

    /* Close 16 handles in a known order: indices 100..115, then verify FIFO reuse returns them in exact same order */
    HANDLE closed_seq[16];
    for (int i = 0; i < 16; i++) {
        closed_seq[i] = all[100 + i];
        CHECK(CloseHandle(all[100 + i]), "CloseHandle(%d) failed", 100 + i);
        all[100 + i] = NULL;
    }
    for (int i = 0; i < 16; i++) {
        HANDLE h = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(h == closed_seq[i], "FIFO mismatch[%d]: got %p want %p", i, h, closed_seq[i]);
        all[100 + i] = h;
    }
    /* Close all handles and confirm table recovers completely */
    for (int i = 0; i < count; i++) {
        if (all[i]) CHECK(CloseHandle(all[i]), "final CloseHandle(%d)", i);
    }
    free(all);
    HANDLE post = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(post != NULL, "alloc after full drain failed");
    if (post) CloseHandle(post);
}

struct fls_ctx { DWORD *slots; int n; int ok; };
static DWORD WINAPI fls_worker(LPVOID arg)
{
    struct fls_ctx *c = (struct fls_ctx *)arg;
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pFlsSetValue2 fnSet2 = k32 ? (pFlsSetValue2)k32_fn("FlsSetValue2") : NULL;
    pFlsGetValue2 fnGet2 = k32 ? (pFlsGetValue2)GetProcAddress(k32, "FlsGetValue2") : NULL;
    if (!fnSet2 || !fnGet2) { c->ok = 0; printf("FlsSetValue2 %p, FlsGetValue2 %p\n", (void *)fnSet2, (void *)fnGet2); return 1; }
    c->ok = 1;
    /* Fresh thread: TEB::FlsSlots is NULL initially -> exercises ms_fls_block_new + ms_fls_chunk_new for chunks 0, 1, 2 */
    for (int i = 0; i < c->n; i++) {
        void *val = (void *)(uintptr_t)(0x550000u + (uintptr_t)i * 7u);
        BOOL r = (fnSet2 && (i & 1)) ? fnSet2(c->slots[i], val) : FlsSetValue(c->slots[i], val);
        if (!r) { c->ok = 0; return 1; }
    }
    for (int i = 0; i < c->n; i++) {
        void *want = (void *)(uintptr_t)(0x550000u + (uintptr_t)i * 7u);
        void *got = (fnGet2 && (i & 1)) ? fnGet2(c->slots[i]) : FlsGetValue(c->slots[i]);
        if (got != want) { c->ok = 0; return 2; }
    }
    return 0;
}

static void test_fls_high_chunks(void)
{
    /* Allocate 70 FLS slots: spans chunk 0 (1..15), chunk 1 (16..47), chunk 2 (48..111) */
    const int N = 70;
    DWORD slots[70];
    for (int i = 0; i < N; i++) {
        slots[i] = FlsAlloc(NULL);
        CHECK(slots[i] != FLS_OUT_OF_INDEXES, "FlsAlloc[%d] failed", i);
    }
    for (int i = 0; i < N; i++) {
        void *val = (void *)(uintptr_t)(0x123400u + (uintptr_t)i);
        CHECK(FlsSetValue(slots[i], val), "main FlsSetValue[%d] idx=%lu", i, (unsigned long)slots[i]);
    }
    for (int i = 0; i < N; i++) {
        void *want = (void *)(uintptr_t)(0x123400u + (uintptr_t)i);
        CHECK(FlsGetValue(slots[i]) == want, "main FlsGetValue[%d] mismatch", i);
    }
    /* Invalid FLS index */
    SetLastError(0);
    CHECK(!FlsSetValue(0, (void *)1) && GetLastError() == ERROR_INVALID_PARAMETER, "FlsSetValue(0)");
    SetLastError(0);
    CHECK(!FlsSetValue(999999, (void *)1) && GetLastError() == ERROR_INVALID_PARAMETER, "FlsSetValue(oob)");

    struct fls_ctx ctx = { slots, N, 0 };
    HANDLE th = CreateThread(NULL, 0, fls_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread fls_worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "fls_worker wait");
        CHECK(ctx.ok == 1, "fls_worker failed");
        CloseHandle(th);
    }
    for (int i = 0; i < N; i++) {
        if (slots[i] != FLS_OUT_OF_INDEXES) CHECK(FlsFree(slots[i]), "FlsFree[%d]", i);
    }
}

struct iocp_stress_ctx {
    HANDLE port;
    volatile LONG received;
    int target;
};
static DWORD WINAPI iocp_consumer(LPVOID arg)
{
    struct iocp_stress_ctx *c = (struct iocp_stress_ctx *)arg;
    for (;;) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov = NULL;
        if (!GetQueuedCompletionStatus(c->port, &bytes, &key, &ov, 10000)) return 1;
        if (key == 0xDEADu) return 0;
        if (bytes != (DWORD)(key & 0xFFFFu)) return 2;
        InterlockedIncrement(&c->received);
    }
}

static void test_iocp_hotpaths(void)
{
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL, "CreateIoCompletionPort failed");
    if (!port) return;

    /* 1. In-memory ring hit burst (1024 packets, exceeding initial 64-entry ring) */
    for (DWORD i = 0; i < 1024; i++) {
        CHECK(PostQueuedCompletionStatus(port, i, (ULONG_PTR)(0x1000u + i), (LPOVERLAPPED)(uintptr_t)(0x2000u + i * 8u)),
              "PostQueued[%lu]", (unsigned long)i);
    }
    /* Drain first 512 with GetQueuedCompletionStatus, next 512 with GetQueuedCompletionStatusEx */
    for (DWORD i = 0; i < 512; i++) {
        DWORD b = 0; ULONG_PTR k = 0; LPOVERLAPPED ov = NULL;
        CHECK(GetQueuedCompletionStatus(port, &b, &k, &ov, 0), "GQCS[%lu]", (unsigned long)i);
        CHECK(b == i && k == (ULONG_PTR)(0x1000u + i) && ov == (LPOVERLAPPED)(uintptr_t)(0x2000u + i * 8u),
              "GQCS mismatch[%lu]", (unsigned long)i);
    }
    DWORD got_total = 0;
    while (got_total < 512) {
        OVERLAPPED_ENTRY entries[32];
        ULONG rem = 0;
        CHECK(GetQueuedCompletionStatusEx(port, entries, 32, &rem, 0, FALSE) && rem > 0, "GQCSEx failed");
        for (ULONG j = 0; j < rem; j++) {
            DWORD idx = 512 + got_total++;
            CHECK(entries[j].dwNumberOfBytesTransferred == idx &&
                  entries[j].lpCompletionKey == (ULONG_PTR)(0x1000u + idx),
                  "GQCSEx mismatch[%lu]", (unsigned long)idx);
        }
    }
    /* Timeout=0 on empty port */
    {
        DWORD b = 0; ULONG_PTR k = 0; LPOVERLAPPED ov = (LPOVERLAPPED)1;
        SetLastError(0);
        CHECK(!GetQueuedCompletionStatus(port, &b, &k, &ov, 0) && ov == NULL && GetLastError() == WAIT_TIMEOUT,
              "empty GQCS timeout");
    }

    /* 2. NtSetIoCompletion / NtRemoveIoCompletion / NtRemoveIoCompletionEx */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtSetIoCompletion fnSetIo = (pNtSetIoCompletion)GetProcAddress(nt, "NtSetIoCompletion");
    pNtRemoveIoCompletion fnRemIo = (pNtRemoveIoCompletion)GetProcAddress(nt, "NtRemoveIoCompletion");
    pNtRemoveIoCompletionEx fnRemIoEx = (pNtRemoveIoCompletionEx)GetProcAddress(nt, "NtRemoveIoCompletionEx");
    CHECK(fnSetIo && fnRemIo && fnRemIoEx, "missing Nt*IoCompletion");
    if (fnSetIo && fnRemIo && fnRemIoEx) {
        CHECK(fnSetIo(port, 0xABCD, (PVOID)0x42, 0, 123) == 0, "NtSetIoCompletion");
        ULONG_PTR k = 0; PVOID ctx = NULL; IO_STATUS_BLOCK_ iosb = {0};
        LARGE_INTEGER zero_to = {0};
        CHECK(fnRemIo(port, &k, &ctx, &iosb, &zero_to) == 0 && k == 0xABCD && ctx == (PVOID)0x42 && iosb.Information == 123,
              "NtRemoveIoCompletion");
        CHECK(fnSetIo(port, 0x1111, (PVOID)0x22, 0, 44) == 0, "NtSetIoCompletion2");
        FIOCI_ fi[4] = {0}; ULONG wr = 0;
        CHECK(fnRemIoEx(port, fi, 4, &wr, &zero_to, FALSE) == 0 && wr == 1 && fi[0].Key == 0x1111 && fi[0].Iosb.Information == 44,
              "NtRemoveIoCompletionEx");
        /* Restricted handle check */
        HANDLE ro = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), port, GetCurrentProcess(), &ro, 0x1 /* IO_COMPLETION_QUERY_STATE */, FALSE, 0), "dup iocp ro");
        CHECK(fnSetIo(ro, 1, NULL, 0, 0) == (NTSTATUS)0xC0000022, "NtSetIoCompletion ro");
        SetLastError(0);
        CHECK(!PostQueuedCompletionStatus(ro, 0, 0, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "PQCS ro");
        CloseHandle(ro);
    }

    /* 3. Multi-threaded direct waiter handoff stress (2 consumers, 20,000 packets) */
    struct iocp_stress_ctx sc = { port, 0, 20000 };
    HANDLE t1 = CreateThread(NULL, 0, iocp_consumer, &sc, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, iocp_consumer, &sc, 0, NULL);
    CHECK(t1 && t2, "CreateThread iocp_consumer");
    for (int i = 0; i < sc.target; i++) {
        ULONG_PTR k = 0x10000u | (ULONG_PTR)(i & 0xFFFFu);
        CHECK(PostQueuedCompletionStatus(port, (DWORD)(i & 0xFFFFu), k, NULL), "stress post %d", i);
    }
    PostQueuedCompletionStatus(port, 0, 0xDEADu, NULL);
    PostQueuedCompletionStatus(port, 0, 0xDEADu, NULL);
    if (t1) { DWORD ec = 99; CHECK(WaitForSingleObject(t1, 10000) == WAIT_OBJECT_0, "t1 wait"); GetExitCodeThread(t1, &ec); CHECK(ec == 0, "t1 ec=%lu", (unsigned long)ec); CloseHandle(t1); }
    if (t2) { DWORD ec = 99; CHECK(WaitForSingleObject(t2, 10000) == WAIT_OBJECT_0, "t2 wait"); GetExitCodeThread(t2, &ec); CHECK(ec == 0, "t2 ec=%lu", (unsigned long)ec); CloseHandle(t2); }
    CHECK(sc.received == sc.target, "stress received=%ld want=%d", (long)sc.received, sc.target);
    CloseHandle(port);
}

int main(void)
{
    test_heap_lfh_and_valid_slot();
    test_nt_sync_fastpaths();
    test_fifo_handle_allocator();
    test_fls_high_chunks();
    test_iocp_hotpaths();
    if (failures) {
        printf("WAVE_965 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_965 OK\n");
    return 0;
}
