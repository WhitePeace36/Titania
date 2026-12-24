/* Focused regression tests for H7-VM-LOCK-XMM:
 *   lpf1   LPF-1: >= 1 MiB / 2 MiB VirtualAlloc/VirtualFree must not starve VirtualQuery; MEM_WRITE_WATCH + placeholder parity
 *   lpf2   LPF-2: concurrent VirtualProtect / MEM_COMMIT / MEM_DECOMMIT / placeholder map-unmap must not starve VirtualQuery + race/rollback stress
 *   h7s1   H7S-1: RtlQueryEnvironmentVariable_U guest value->Length TOCTOU race + normal/edge-case parity
 *   hpp78  HPP-4, HPP-7, HPP-8: VirtualQuery/NtQueryVirtualMemory parity + XMM6-15 preservation, NtQuery[Full]AttributesFile, NtQueryInformationByName, NtQueryDirectoryFile (cls=12/2/3/37/60)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define PG 4096u

typedef LONG NTSTATUS_;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;
typedef struct {
    union { NTSTATUS_ Status; PVOID Pointer; };
    ULONG_PTR Information;
} IOSB_;
typedef struct {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    ULONG FileAttributes;
    ULONG Pad;
} FBASIC_;
typedef struct {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG FileAttributes;
    ULONG Pad;
} FNETOPEN_;
typedef struct {
    LARGE_INTEGER FileId;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG FileAttributes;
    ULONG ReparseTag;
    ULONG NumberOfLinks;
    ULONG EffectiveAccess;
} FSTAT_;

typedef NTSTATUS_ (NTAPI *RtlQueryEnvironmentVariable_U_fn)(const WCHAR *, const USTR_ *, USTR_ *);
typedef NTSTATUS_ (NTAPI *NtQueryVirtualMemory_fn)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS_ (NTAPI *NtQueryAttributesFile_fn)(OA_ *, FBASIC_ *);
typedef NTSTATUS_ (NTAPI *NtQueryFullAttributesFile_fn)(OA_ *, FNETOPEN_ *);
typedef NTSTATUS_ (NTAPI *NtQueryInformationByName_fn)(OA_ *, IOSB_ *, void *, ULONG, int);
typedef NTSTATUS_ (NTAPI *NtQueryDirectoryFile_fn)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, int, BOOLEAN, USTR_ *, BOOLEAN);
typedef PVOID (WINAPI *VirtualAlloc2_fn)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, void *, ULONG);
typedef PVOID (WINAPI *MapViewOfFile3_fn)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG, void *, ULONG);
typedef BOOL (WINAPI *UnmapViewOfFile2_fn)(HANDLE, PVOID, ULONG);

static double qpc_us(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq)
{
    return (double)(t1.QuadPart - t0.QuadPart) * 1000000.0 / (double)freq.QuadPart;
}

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void **alloc_fillers(int n)
{
    void **arr = (void **)calloc((size_t)n, sizeof(void *));
    for (int i = 0; i < n; i++)
        arr[i] = VirtualAlloc(NULL, PG, MEM_RESERVE, PAGE_READWRITE);
    return arr;
}

static void free_fillers(void **arr, int n)
{
    if (!arr) return;
    for (int i = 0; i < n; i++)
        if (arr[i]) VirtualFree(arr[i], 0, MEM_RELEASE);
    free(arr);
}

/* ======================== LPF-1 ======================== */
typedef struct {
    volatile LONG stop;
    volatile LONG ops;
    HANDLE ready;
} lpf1_ctx;

static DWORD WINAPI lpf1_worker(LPVOID arg)
{
    lpf1_ctx *c = (lpf1_ctx *)arg;
    LONG n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        SIZE_T sz = (n & 3) == 0 ? (4u << 20) : (n & 1) ? (2u << 20) : (1u << 20);
        char *p = (char *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (p) {
            p[0] = (char)(n & 0xFF);
            p[sz - PG] = (char)(n & 0xFF);
            VirtualFree(p, 0, MEM_RELEASE);
        }
        n = InterlockedIncrement(&c->ops);
        if (n == 16 && c->ready) SetEvent(c->ready);
    }
    return 0;
}

static void test_lpf1(void)
{
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    void **fillers = alloc_fillers(1200);
    char *target1 = (char *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    char *target2 = (char *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(target1 != NULL && target2 != NULL);
    if (target1) target1[0] = 42;
    if (target2) target2[0] = 43;

    lpf1_ctx ctx = { 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE th[2];
    for (int i = 0; i < 2; i++) {
        th[i] = CreateThread(NULL, 0, lpf1_worker, &ctx, 0, NULL);
        CHECK(th[i] != NULL);
    }
    WaitForSingleObject(ctx.ready, 3000);

    enum { VQ_N = 4000 };
    double lats[VQ_N];
    int bad = 0;
    LONG ops0 = InterlockedCompareExchange(&ctx.ops, 0, 0);
    LARGE_INTEGER w0, w1;
    QueryPerformanceCounter(&w0);
    for (int i = 0; i < VQ_N; i++) {
        MEMORY_BASIC_INFORMATION m = { 0 };
        char *tgt = (i & 1) ? target2 : target1;
        LARGE_INTEGER a, b;
        QueryPerformanceCounter(&a);
        SIZE_T r = VirtualQuery(tgt + ((SIZE_T)((i >> 1) & 15) * PG), &m, sizeof m);
        QueryPerformanceCounter(&b);
        lats[i] = qpc_us(a, b, freq);
        if (r != sizeof m || m.State != MEM_COMMIT || m.Protect != PAGE_READWRITE || m.Type != MEM_PRIVATE) bad++;
    }
    QueryPerformanceCounter(&w1);
    LONG ops1 = InterlockedCompareExchange(&ctx.ops, 0, 0);

    InterlockedExchange(&ctx.stop, 1);
    WaitForMultipleObjects(2, th, TRUE, 5000);
    CloseHandle(th[0]);
    CloseHandle(th[1]);
    CloseHandle(ctx.ready);

    qsort(lats, VQ_N, sizeof lats[0], cmp_double);
    double p50 = lats[VQ_N / 2], p99 = lats[(VQ_N * 99) / 100], mx = lats[VQ_N - 1];
    double total_ms = qpc_us(w0, w1, freq) / 1000.0;
    printf("lpf1: vq4000=%.2f ms p50=%.2f us p99=%.2f us max=%.2f us ops=%ld bad=%d\n",
           total_ms, p50, p99, mx, (long)(ops1 - ops0), bad);
    CHECK(bad == 0);
    CHECK(ops1 >= ops0);
    /* Under LPF-1 golden holds mem_lock across >=1 MiB mmap(MAP_FIXED)/madvise/PAGEMAP_SCAN -> p99 > 200 us & total > 25 ms */
    CHECK(p99 < 150.0);
    CHECK(total_ms < 25.0);

    /* Large MEM_WRITE_WATCH (>= 2 MiB) parity + clean free + re-alloc zero-fill */
    char *ww = (char *)VirtualAlloc(NULL, 2u << 20, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (ww) {
        ww[0] = 0x5A;
        ww[1u << 20] = 0xA5;
        void *addrs[64];
        ULONG_PTR cnt = 64;
        DWORD gran = 0;
        CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 2u << 20, addrs, &cnt, &gran) == 0);
        CHECK(cnt == 2);
        CHECK(VirtualFree(ww, 0, MEM_RELEASE));
        /* Re-allocate 2 MiB and verify zero-filled */
        char *ww2 = (char *)VirtualAlloc(NULL, 2u << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(ww2 != NULL);
        if (ww2) {
            CHECK(ww2[0] == 0 && ww2[1u << 20] == 0);
            CHECK(VirtualFree(ww2, 0, MEM_RELEASE));
        }
    }

    /* Replaced placeholder >= 2 MiB release parity */
    HMODULE kbase = GetModuleHandleW(L"kernelbase.dll");
    VirtualAlloc2_fn va2 = kbase ? (VirtualAlloc2_fn)GetProcAddress(kbase, "VirtualAlloc2") : NULL;
    CHECK(va2 != NULL);
    if (va2) {
        char *ph = (char *)va2(NULL, NULL, 2u << 20, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
        CHECK(ph != NULL);
        if (ph) {
            char *rp = (char *)va2(NULL, ph, 2u << 20, MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
            CHECK(rp == ph);
            if (rp) {
                rp[0] = 0x33;
                rp[(2u << 20) - 1] = 0x77;
                CHECK(VirtualFree(rp, 0, MEM_RELEASE));
            }
        }
    }

    if (target1) VirtualFree(target1, 0, MEM_RELEASE);
    if (target2) VirtualFree(target2, 0, MEM_RELEASE);
    free_fillers(fillers, 1200);
}

/* ======================== LPF-2 ======================== */
typedef struct {
    volatile LONG stop;
    volatile LONG ops;
    HANDLE ready;
    char *prot_blk;
    char *comm_blk;
} lpf2_ctx;

static DWORD WINAPI lpf2_worker(LPVOID arg)
{
    lpf2_ctx *c = (lpf2_ctx *)arg;
    LONG n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD old = 0;
        VirtualProtect(c->prot_blk, 2u << 20, (n & 1) ? PAGE_READONLY : PAGE_READWRITE, &old);
        if (VirtualAlloc(c->comm_blk, 1u << 20, MEM_COMMIT, PAGE_READWRITE)) {
            c->comm_blk[0] = (char)(n & 0xFF);
            c->comm_blk[(1u << 20) - PG] = (char)(n & 0xFF);
            VirtualFree(c->comm_blk, 1u << 20, MEM_DECOMMIT);
        }
        n = InterlockedIncrement(&c->ops);
        if (n == 8 && c->ready) SetEvent(c->ready);
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    volatile LONG errs;
    char *shared;
    int tid;
} stress2_ctx;

static volatile LONG g_lpf2_guard_hits;
static LONG CALLBACK lpf2_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_GUARD_PAGE) {
        InterlockedIncrement(&g_lpf2_guard_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    volatile LONG stop;
    char *blk;
} race_ws_ctx;

static DWORD WINAPI lpf2_ws_mutator(LPVOID arg)
{
    race_ws_ctx *c = (race_ws_ctx *)arg;
    DWORD old = 0;
    for (int i = 0; i < 600 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        /* Cycle PAGE_NOACCESS -> PAGE_READWRITE (arms ws_evict) -> PAGE_NOACCESS / PAGE_GUARD */
        VirtualProtect(c->blk, 4 * PG, PAGE_NOACCESS, &old);
        VirtualProtect(c->blk, 4 * PG, PAGE_READWRITE, &old);
        if ((i & 3) == 0) VirtualProtect(c->blk, PG, PAGE_READWRITE | PAGE_GUARD, &old);
        if ((i & 7) == 0) {
            VirtualFree(c->blk + 2 * PG, 2 * PG, MEM_DECOMMIT);
            VirtualAlloc(c->blk + 2 * PG, 2 * PG, MEM_COMMIT, PAGE_READWRITE);
        }
    }
    return 0;
}

static DWORD WINAPI lpf2_stress_worker(LPVOID arg)
{
    stress2_ctx *c = (stress2_ctx *)arg;
    char *my_slice = c->shared + (SIZE_T)c->tid * 65536u;
    for (int i = 0; i < 400 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        DWORD old = 0;
        if (!VirtualProtect(my_slice, 65536u, (i & 1) ? PAGE_READONLY : PAGE_READWRITE, &old))
            InterlockedIncrement(&c->errs);
        if ((i & 7) == 0) {
            if (!VirtualProtect(my_slice, PG, PAGE_READWRITE | PAGE_GUARD, &old))
                InterlockedIncrement(&c->errs);
            volatile char v = my_slice[0];
            (void)v;
        }
        MEMORY_BASIC_INFORMATION m = { 0 };
        if (VirtualQuery(my_slice, &m, sizeof m) != sizeof m || m.State != MEM_COMMIT)
            InterlockedIncrement(&c->errs);
    }
    return 0;
}

static void test_lpf2(void)
{
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    void **fillers = alloc_fillers(1200);
    char *target = (char *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    char *prot_blk = (char *)VirtualAlloc(NULL, 2u << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    char *comm_blk = (char *)VirtualAlloc(NULL, 1u << 20, MEM_RESERVE, PAGE_READWRITE);
    CHECK(target && prot_blk && comm_blk);
    if (prot_blk) {
        for (SIZE_T off = 0; off < (2u << 20); off += PG) prot_blk[off] = 1;
    }

    lpf2_ctx ctx = { 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL), prot_blk, comm_blk };
    HANDLE th = CreateThread(NULL, 0, lpf2_worker, &ctx, 0, NULL);
    CHECK(th != NULL);
    WaitForSingleObject(ctx.ready, 3000);

    enum { VQ_N = 2000 };
    double lats[VQ_N];
    int bad = 0;
    LONG ops0 = InterlockedCompareExchange(&ctx.ops, 0, 0);
    LARGE_INTEGER w0, w1;
    QueryPerformanceCounter(&w0);
    for (int i = 0; i < VQ_N; i++) {
        MEMORY_BASIC_INFORMATION m = { 0 };
        LARGE_INTEGER a, b;
        QueryPerformanceCounter(&a);
        SIZE_T r = VirtualQuery(target + ((SIZE_T)(i & 15) * PG), &m, sizeof m);
        QueryPerformanceCounter(&b);
        lats[i] = qpc_us(a, b, freq);
        if (r != sizeof m || m.State != MEM_COMMIT || m.Protect != PAGE_READWRITE || m.Type != MEM_PRIVATE) bad++;
    }
    QueryPerformanceCounter(&w1);
    LONG ops1 = InterlockedCompareExchange(&ctx.ops, 0, 0);

    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ctx.ready);

    qsort(lats, VQ_N, sizeof lats[0], cmp_double);
    double p50 = lats[VQ_N / 2], p99 = lats[(VQ_N * 99) / 100], mx = lats[VQ_N - 1];
    double total_ms = qpc_us(w0, w1, freq) / 1000.0;
    printf("lpf2: vq2000=%.2f ms p50=%.2f us p99=%.2f us max=%.2f us ops=%ld bad=%d\n",
           total_ms, p50, p99, mx, (long)(ops1 - ops0), bad);
    CHECK(bad == 0);
    CHECK(ops1 >= ops0);
    CHECK(p99 < 150.0);
    CHECK(total_ms < 25.0);

    /* Verify decommit -> recommit zero-fill and VirtualProtect multi-region + rollback parity */
    char *rb = (char *)VirtualAlloc(NULL, 4 * PG, MEM_RESERVE, PAGE_READWRITE);
    CHECK(rb != NULL);
    if (rb) {
        CHECK(VirtualAlloc(rb, 2 * PG, MEM_COMMIT, PAGE_READWRITE) == rb);
        rb[0] = 0x11; rb[PG] = 0x22;
        DWORD old = 0;
        CHECK(VirtualProtect(rb, PG, PAGE_READONLY, &old) && old == PAGE_READWRITE);
        /* Multi-region VirtualProtect crossing committed(RO)+committed(RW)+uncommitted(RESERVE) must fail and keep page 0 RO, page 1 RW */
        CHECK(!VirtualProtect(rb, 3 * PG, PAGE_EXECUTE_READ, &old));
        MEMORY_BASIC_INFORMATION m = { 0 };
        CHECK(VirtualQuery(rb, &m, sizeof m) == sizeof m && m.Protect == PAGE_READONLY);
        CHECK(VirtualQuery(rb + PG, &m, sizeof m) == sizeof m && m.Protect == PAGE_READWRITE);
        /* Multi-region VirtualProtect over committed(RO)+committed(RW) succeeds */
        CHECK(VirtualProtect(rb, 2 * PG, PAGE_READWRITE, &old) && old == PAGE_READONLY);
        /* Decommit + recommit must zero-fill */
        CHECK(VirtualFree(rb, 2 * PG, MEM_DECOMMIT));
        CHECK(VirtualAlloc(rb, 2 * PG, MEM_COMMIT, PAGE_READWRITE) == rb);
        CHECK(rb[0] == 0 && rb[PG] == 0);
        CHECK(VirtualFree(rb, 0, MEM_RELEASE));
    }

    /* Placeholder map/unmap preserve parity */
    HMODULE kbase = GetModuleHandleW(L"kernelbase.dll");
    VirtualAlloc2_fn va2 = kbase ? (VirtualAlloc2_fn)GetProcAddress(kbase, "VirtualAlloc2") : NULL;
    MapViewOfFile3_fn mv3 = kbase ? (MapViewOfFile3_fn)GetProcAddress(kbase, "MapViewOfFile3") : NULL;
    UnmapViewOfFile2_fn uv2 = kbase ? (UnmapViewOfFile2_fn)GetProcAddress(kbase, "UnmapViewOfFile2") : NULL;
    CHECK(va2 && mv3 && uv2);
    if (va2 && mv3 && uv2) {
        HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 128 * 1024, NULL);
        char *ph = (char *)va2(NULL, NULL, 128 * 1024, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
        CHECK(sec && ph);
        if (sec && ph) {
            char *v = (char *)mv3(sec, NULL, ph, 0, 128 * 1024, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
            CHECK(v == ph);
            if (v) {
                v[0] = 0x44;
                CHECK(uv2(GetCurrentProcess(), v, MEM_PRESERVE_PLACEHOLDER));
                /* Placeholder restored: map again */
                char *v2 = (char *)mv3(sec, NULL, ph, 0, 128 * 1024, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
                CHECK(v2 == ph && v2[0] == 0x44);
                CHECK(uv2(GetCurrentProcess(), v2, 0));
            }
        }
        if (sec) CloseHandle(sec);
    }

    /* 3-thread concurrent VirtualProtect + PAGE_GUARD + VirtualQuery stress on same allocation */
    char *shared = (char *)VirtualAlloc(NULL, 3 * 65536u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(shared != NULL);
    if (shared) {
        g_lpf2_guard_hits = 0;
        PVOID veh = AddVectoredExceptionHandler(1, lpf2_veh);
        stress2_ctx sc[3];
        HANDLE st[3];
        for (int i = 0; i < 3; i++) {
            sc[i].stop = 0; sc[i].errs = 0; sc[i].shared = shared; sc[i].tid = i;
            st[i] = CreateThread(NULL, 0, lpf2_stress_worker, &sc[i], 0, NULL);
            CHECK(st[i] != NULL);
        }
        WaitForMultipleObjects(3, st, TRUE, 5000);
        for (int i = 0; i < 3; i++) {
            CloseHandle(st[i]);
            CHECK(sc[i].errs == 0);
        }
        RemoveVectoredExceptionHandler(veh);
        CHECK(g_lpf2_guard_hits == 3 * 50);
        CHECK(VirtualFree(shared, 0, MEM_RELEASE));
    }

    /* Review #1 regression: concurrent VirtualProtect(PAGE_NOACCESS/PAGE_READWRITE/PAGE_GUARD) + MEM_DECOMMIT
     * vs touching pages (ws_evict & PAGE_GUARD faults) must never leave RW kernel PTEs under PAGE_NOACCESS. */
    char *ws_blk = (char *)VirtualAlloc(NULL, 4 * PG, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ws_blk != NULL);
    if (ws_blk) {
        for (int p = 0; p < 4; p++) ws_blk[p * PG] = (char)(p + 1);
        race_ws_ctx rc = { 0, ws_blk };
        HANDLE mt = CreateThread(NULL, 0, lpf2_ws_mutator, &rc, 0, NULL);
        CHECK(mt != NULL);
        for (int i = 0; i < 800; i++) {
            /* Safe probe of page 0 & 2 via IsBadReadPtr (consumes PAGE_GUARD / triggers ws_evict fault path). */
            (void)IsBadReadPtr(ws_blk + ((i & 1) ? 2 * PG : 0), 1);
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(mt, 5000);
        CloseHandle(mt);
        /* Final strict check: set PAGE_NOACCESS and verify kernel PTE is truly PROT_NONE (IsBadReadPtr == TRUE). */
        DWORD old = 0;
        CHECK(VirtualProtect(ws_blk, 4 * PG, PAGE_NOACCESS, &old));
        for (int p = 0; p < 4; p++) CHECK(IsBadReadPtr(ws_blk + p * PG, 1) != 0);
        CHECK(VirtualFree(ws_blk, 0, MEM_RELEASE));
    }

    if (comm_blk) VirtualFree(comm_blk, 0, MEM_RELEASE);
    if (prot_blk) VirtualFree(prot_blk, 0, MEM_RELEASE);
    if (target) VirtualFree(target, 0, MEM_RELEASE);
    free_fillers(fillers, 1200);
}

/* ======================== H7S-1 ======================== */
typedef struct {
    volatile LONG stop;
    USTR_ *val;
} h7s1_racer_ctx;

static DWORD WINAPI h7s1_racer(LPVOID arg)
{
    h7s1_racer_ctx *c = (h7s1_racer_ctx *)arg;
    volatile USHORT *lp = &c->val->Length;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *lp = 0;
    }
    return 0;
}

static void test_h7s1(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    RtlQueryEnvironmentVariable_U_fn qev = nt ? (RtlQueryEnvironmentVariable_U_fn)GetProcAddress(nt, "RtlQueryEnvironmentVariable_U") : NULL;
    CHECK(qev != NULL);
    if (!qev) return;

    /* Normal & edge-case parity */
    WCHAR val200[201];
    for (int i = 0; i < 200; i++) val200[i] = (WCHAR)(L'A' + (i % 26));
    val200[200] = 0;
    CHECK(SetEnvironmentVariableW(L"H7S1_RACE_VAR", val200));

    USTR_ name = { (USHORT)(13 * 2), (USHORT)(14 * 2), (PWSTR)L"H7S1_RACE_VAR" };
    WCHAR exact[200];
    USTR_ vu = { 0, sizeof exact, exact };
    NTSTATUS_ st = qev(NULL, &name, &vu);
    CHECK(st == 0 && vu.Length == 400 && memcmp(exact, val200, 400) == 0);

    WCHAR with_nul[201];
    with_nul[200] = 0x5555;
    USTR_ vu2 = { 0, sizeof with_nul, with_nul };
    st = qev(NULL, &name, &vu2);
    CHECK(st == 0 && vu2.Length == 400 && with_nul[200] == 0);

    WCHAR small[8];
    USTR_ vu3 = { 0, sizeof small, small };
    st = qev(NULL, &name, &vu3);
    CHECK(st == (NTSTATUS_)0xC0000023 && vu3.Length == 400);

    /* TOCTOU race: exact-fit buffer (MaximumLength == 400) followed immediately by a 0xBEEF canary.
     * On golden, re-reading value->Length after writing 400 lets the racer writing 0 either skip
     * memcpy while returning STATUS_SUCCESS (buf[0] != 'A'), or pass value->Length < MaximumLength
     * and overwrite buf[200] (past MaximumLength!) with a NUL terminator. */
    WCHAR race_buf[202];
    USTR_ race_val = { 0, 400, race_buf };
    h7s1_racer_ctx rc = { 0, &race_val };
    HANDLE th = CreateThread(NULL, 0, h7s1_racer, &rc, 0, NULL);
    CHECK(th != NULL);

    int bad_status = 0, skipped_copy = 0, canary_clobber = 0;
    for (int i = 0; i < 60000; i++) {
        race_buf[0] = 0xCCCC;
        race_buf[200] = 0xBEEF;
        NTSTATUS_ rs = qev(NULL, &name, &race_val);
        if (rs != 0) { bad_status++; break; }
        if (race_buf[0] != L'A') { skipped_copy++; break; }
        if (race_buf[200] != 0xBEEF) { canary_clobber++; break; }
    }
    InterlockedExchange(&rc.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);

    printf("h7s1: bad_status=%d skipped_copy=%d canary_clobber=%d\n", bad_status, skipped_copy, canary_clobber);
    CHECK(bad_status == 0);
    CHECK(skipped_copy == 0);
    CHECK(canary_clobber == 0);
    SetEnvironmentVariableW(L"H7S1_RACE_VAR", NULL);
}

/* ======================== HPP-4 / HPP-7 / HPP-8 ======================== */
static void make_nt_path(const WCHAR *win_path, WCHAR *out, size_t cap)
{
    _snwprintf(out, cap, L"\\??\\%s", win_path);
    out[cap - 1] = 0;
}

static void test_hpp78(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NtQueryVirtualMemory_fn qvm = nt ? (NtQueryVirtualMemory_fn)GetProcAddress(nt, "NtQueryVirtualMemory") : NULL;
    NtQueryAttributesFile_fn qaf = nt ? (NtQueryAttributesFile_fn)GetProcAddress(nt, "NtQueryAttributesFile") : NULL;
    NtQueryFullAttributesFile_fn qfaf = nt ? (NtQueryFullAttributesFile_fn)GetProcAddress(nt, "NtQueryFullAttributesFile") : NULL;
    NtQueryInformationByName_fn qibn = nt ? (NtQueryInformationByName_fn)GetProcAddress(nt, "NtQueryInformationByName") : NULL;
    NtQueryDirectoryFile_fn qdf = nt ? (NtQueryDirectoryFile_fn)GetProcAddress(nt, "NtQueryDirectoryFile") : NULL;
    CHECK(qvm && qaf && qfaf && qibn && qdf);
    if (!qvm || !qaf || !qfaf || !qibn || !qdf) return;

    /* HPP-4: VirtualQuery / VirtualQueryEx / NtQueryVirtualMemory parity (unaligned, bad, high addr, XMM6-15 preservation) */
    char *blk = (char *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(blk != NULL);
    if (blk) {
        unsigned char unaligned[sizeof(MEMORY_BASIC_INFORMATION) + 16];
        MEMORY_BASIC_INFORMATION *um = (MEMORY_BASIC_INFORMATION *)(unaligned + 3);
        memset(unaligned, 0xAA, sizeof unaligned);
        CHECK(VirtualQuery(blk, um, sizeof *um) == sizeof *um);
        MEMORY_BASIC_INFORMATION aligned;
        memcpy(&aligned, um, sizeof aligned);
        CHECK(aligned.BaseAddress == blk && aligned.State == MEM_COMMIT && aligned.Protect == PAGE_READWRITE && aligned.RegionSize == 65536);

        memset(unaligned, 0xBB, sizeof unaligned);
        CHECK(VirtualQueryEx(GetCurrentProcess(), blk + PG, um, sizeof *um) == sizeof *um);
        memcpy(&aligned, um, sizeof aligned);
        CHECK(aligned.BaseAddress == blk + PG && aligned.AllocationBase == blk && aligned.RegionSize == 65536 - PG);

        SIZE_T rlen = 0;
        memset(unaligned, 0xCC, sizeof unaligned);
        CHECK(qvm(GetCurrentProcess(), blk, 0, um, sizeof *um, &rlen) == 0 && rlen == sizeof *um);
        memcpy(&aligned, um, sizeof aligned);
        CHECK(aligned.BaseAddress == blk && aligned.Protect == PAGE_READWRITE);

        /* Short buffer & NULL buffer errors */
        SetLastError(0);
        CHECK(VirtualQuery(blk, &aligned, sizeof(aligned) - 1) == 0 && GetLastError() == ERROR_BAD_LENGTH);
        CHECK(qvm(GetCurrentProcess(), blk, 0, &aligned, sizeof(aligned) - 1, &rlen) == (NTSTATUS_)0xC0000004);
        CHECK(qvm(GetCurrentProcess(), blk, 0, NULL, sizeof(aligned), &rlen) == (NTSTATUS_)0xC0000005);
#ifdef _WIN64
        /* Review #5 regression: x64 MEMORY_BASIC_INFORMATION padding bytes (+20..23 and +44..47) must be 0
         * (no uninitialized host stack leak) on both cache miss and cache hit for VirtualQuery & NtQueryVirtualMemory. */
        {
            unsigned char raw[sizeof(MEMORY_BASIC_INFORMATION)];
            /* First call (cache miss after fresh alloc) + second call (cache hit) */
            for (int iter = 0; iter < 4; iter++) {
                memset(raw, 0xA5, sizeof raw);
                const void *qaddr = (iter & 1) ? (blk + PG) : blk;
                if (iter < 2) {
                    CHECK(VirtualQuery(qaddr, (MEMORY_BASIC_INFORMATION *)raw, sizeof raw) == sizeof raw);
                } else {
                    CHECK(qvm(GetCurrentProcess(), qaddr, 0, raw, sizeof raw, &rlen) == 0 && rlen == sizeof raw);
                }
                uint32_t pad0 = 0, pad1 = 0;
                memcpy(&pad0, raw + 20, 4);
                memcpy(&pad1, raw + 44, 4);
                CHECK(pad0 == 0 && pad1 == 0);
            }
        }
        /* High address beyond user space */
        CHECK(qvm(GetCurrentProcess(), (const void *)(uintptr_t)0x7FFFFFFF0000ULL, 0, &aligned, sizeof(aligned), &rlen) == (NTSTATUS_)0xC000000D);
        /* Verify XMM6..XMM15 are preserved across VirtualQuery & NtQueryVirtualMemory */
        uint64_t xmm_in[20], xmm_out[20];
        for (int i = 0; i < 20; i++) xmm_in[i] = 0x1122334455667700ULL + (uint64_t)i;
        __asm__ volatile(
            "movups 0x00(%0), %%xmm6\n\t"  "movups 0x10(%0), %%xmm7\n\t"
            "movups 0x20(%0), %%xmm8\n\t"  "movups 0x30(%0), %%xmm9\n\t"
            "movups 0x40(%0), %%xmm10\n\t" "movups 0x50(%0), %%xmm11\n\t"
            "movups 0x60(%0), %%xmm12\n\t" "movups 0x70(%0), %%xmm13\n\t"
            "movups 0x80(%0), %%xmm14\n\t" "movups 0x90(%0), %%xmm15\n\t"
            : : "r"(xmm_in) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15");
        CHECK(VirtualQuery(blk, &aligned, sizeof aligned) == sizeof aligned);
        CHECK(qvm(GetCurrentProcess(), blk, 0, &aligned, sizeof aligned, &rlen) == 0);
        __asm__ volatile(
            "movups %%xmm6,  0x00(%0)\n\t" "movups %%xmm7,  0x10(%0)\n\t"
            "movups %%xmm8,  0x20(%0)\n\t" "movups %%xmm9,  0x30(%0)\n\t"
            "movups %%xmm10, 0x40(%0)\n\t" "movups %%xmm11, 0x50(%0)\n\t"
            "movups %%xmm12, 0x60(%0)\n\t" "movups %%xmm13, 0x70(%0)\n\t"
            "movups %%xmm14, 0x80(%0)\n\t" "movups %%xmm15, 0x90(%0)\n\t"
            : : "r"(xmm_out) : "memory");
        CHECK(memcmp(xmm_in, xmm_out, sizeof xmm_in) == 0);
#endif
        VirtualFree(blk, 0, MEM_RELEASE);
    }

    /* HPP-7 & HPP-8: temp directory with 80 files (regular, readonly, non-ASCII, subdir) */
    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0);
    _snwprintf(dir, MAX_PATH, L"%sh7_vm_perf_%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL));

    WCHAR fpath[MAX_PATH], ntpath[MAX_PATH + 16];
    for (int i = 0; i < 80; i++) {
        if (i == 79) _snwprintf(fpath, MAX_PATH, L"%s\\caf\x00E9_file_%02d.txt", dir, i);
        else _snwprintf(fpath, MAX_PATH, L"%s\\item_%03d_longname.dat", dir, i);
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE);
        if (hf != INVALID_HANDLE_VALUE) {
            char data[128];
            memset(data, 'a' + (i % 26), sizeof data);
            DWORD wr = 0;
            WriteFile(hf, data, (DWORD)(i + 1), &wr, NULL);
            CloseHandle(hf);
        }
        if (i == 5) CHECK(SetFileAttributesW(fpath, FILE_ATTRIBUTE_READONLY));
    }
    WCHAR sub[MAX_PATH];
    _snwprintf(sub, MAX_PATH, L"%s\\subdir_alpha", dir);
    CHECK(CreateDirectoryW(sub, NULL));

    /* HPP-7: NtQueryAttributesFile, NtQueryFullAttributesFile, NtQueryInformationByName */
    _snwprintf(fpath, MAX_PATH, L"%s\\item_005_longname.dat", dir);
    make_nt_path(fpath, ntpath, MAX_PATH + 16);
    USTR_ u = { (USHORT)(wcslen(ntpath) * 2), (USHORT)((wcslen(ntpath) + 1) * 2), ntpath };
    OA_ oa = { sizeof oa, NULL, &u, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    FBASIC_ fb = { 0 };
    CHECK(qaf(&oa, &fb) == 0);
    CHECK((fb.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0);
    CHECK(fb.CreationTime.QuadPart > 0 && fb.LastWriteTime.QuadPart > 0);

    FNETOPEN_ fn = { 0 };
    CHECK(qfaf(&oa, &fn) == 0);
    CHECK(fn.EndOfFile.QuadPart == 6 && (fn.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0);
    CHECK(fn.CreationTime.QuadPart == fb.CreationTime.QuadPart);

    /* Compare against GetFileInformationByHandle */
    HANDLE h5 = CreateFileW(fpath, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h5 != INVALID_HANDLE_VALUE);
    if (h5 != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION bhfi = { 0 };
        CHECK(GetFileInformationByHandle(h5, &bhfi));
        LARGE_INTEGER ct;
        ct.LowPart = bhfi.ftCreationTime.dwLowDateTime;
        ct.HighPart = (LONG)bhfi.ftCreationTime.dwHighDateTime;
        CHECK(ct.QuadPart == fb.CreationTime.QuadPart);
        CloseHandle(h5);
    }

    /* NtQueryInformationByName (cls=68 FileStatInformation) */
    IOSB_ iosb = { 0 };
    FSTAT_ fs = { 0 };
    CHECK(qibn(&oa, &iosb, &fs, sizeof fs, 68) == 0 && fs.EndOfFile.QuadPart == 6);

    /* Trailing slash on regular file -> STATUS_OBJECT_NAME_INVALID (0xC0000033) */
    WCHAR trail[MAX_PATH + 20];
    _snwprintf(trail, MAX_PATH + 20, L"%s\\", ntpath);
    USTR_ ut = { (USHORT)(wcslen(trail) * 2), (USHORT)((wcslen(trail) + 1) * 2), trail };
    OA_ oat = { sizeof oat, NULL, &ut, 0x40, NULL, NULL };
    CHECK(qaf(&oat, &fb) == (NTSTATUS_)0xC0000033);

    /* Missing file in existing dir -> STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034) */
    _snwprintf(fpath, MAX_PATH, L"%s\\does_not_exist_12345.bin", dir);
    make_nt_path(fpath, ntpath, MAX_PATH + 16);
    u.Length = (USHORT)(wcslen(ntpath) * 2); u.MaximumLength = (USHORT)(u.Length + 2);
    CHECK(qaf(&oa, &fb) == (NTSTATUS_)0xC0000034);
    CHECK(qfaf(&oa, &fn) == (NTSTATUS_)0xC0000034);
    CHECK(qibn(&oa, &iosb, &fs, sizeof fs, 68) == (NTSTATUS_)0xC0000034);

    /* Missing file in missing parent -> STATUS_OBJECT_PATH_NOT_FOUND (0xC000003A) */
    _snwprintf(fpath, MAX_PATH, L"%s\\no_such_parent\\child.bin", dir);
    make_nt_path(fpath, ntpath, MAX_PATH + 16);
    u.Length = (USHORT)(wcslen(ntpath) * 2); u.MaximumLength = (USHORT)(u.Length + 2);
    CHECK(qaf(&oa, &fb) == (NTSTATUS_)0xC000003A);

    /* HPP-8: NtQueryDirectoryFile across cls=12 (FileNamesInformation), cls=3 (FileBoth), cls=37 (FileIdBoth), cls=60 (FileIdExtd) */
    HANDLE hd = CreateFileW(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE);
    if (hd != INVALID_HANDLE_VALUE) {
        static BYTE dbuf[32768];
        int classes[4] = { 12, 3, 37, 60 };
        for (int ci = 0; ci < 4; ci++) {
            int cls = classes[ci];
            int total_entries = 0, seen_cafe = 0, seen_ro = 0, seen_sub = 0;
            BOOLEAN restart = 1;
            for (;;) {
                IOSB_ io = { 0 };
                NTSTATUS_ st = qdf(hd, NULL, NULL, NULL, &io, dbuf, sizeof dbuf, cls, 0, NULL, restart);
                restart = 0;
                if (st == (NTSTATUS_)0x80000006 /* STATUS_NO_MORE_FILES */) break;
                CHECK(st == 0 && io.Information > 0);
                if (st != 0) break;
                BYTE *p = dbuf;
                for (;;) {
                    ULONG next_off = *(ULONG *)p;
                    ULONG name_len = 0;
                    const WCHAR *nm = NULL;
                    if (cls == 12) {
                        name_len = *(ULONG *)(p + 8);
                        nm = (const WCHAR *)(p + 12);
                    } else {
                        ULONG attrs = *(ULONG *)(p + 56);
                        name_len = *(ULONG *)(p + 60);
                        ULONG fixed = cls == 3 ? 94 : cls == 37 ? 104 : 88;
                        nm = (const WCHAR *)(p + fixed);
                        if (name_len == 21 * 2 && !wcsncmp(nm, L"item_005_longname.dat", 21)) {
                            if ((attrs & FILE_ATTRIBUTE_READONLY) && *(int64_t *)(p + 40) == 6) seen_ro++;
                        }
                        if (name_len == 12 * 2 && !wcsncmp(nm, L"subdir_alpha", 12)) {
                            if (attrs & FILE_ATTRIBUTE_DIRECTORY) seen_sub++;
                        }
                    }
                    if (name_len == 16 * 2 && nm[0] == L'c' && nm[3] == 0x00E9) seen_cafe++;
                    if (cls == 12 && name_len == 12 * 2 && !wcsncmp(nm, L"subdir_alpha", 12)) seen_sub++;
                    total_entries++;
                    if (!next_off) break;
                    p += next_off;
                }
            }
            /* 80 files + 1 subdir + "." + ".." = 83 entries */
            CHECK(total_entries == 83);
            CHECK(seen_cafe == 1);
            CHECK(seen_sub == 1);
            if (cls != 12) CHECK(seen_ro == 1);
        }
        CloseHandle(hd);
    }

    /* Cleanup temp directory */
    _snwprintf(fpath, MAX_PATH, L"%s\\item_005_longname.dat", dir);
    SetFileAttributesW(fpath, FILE_ATTRIBUTE_NORMAL);
    for (int i = 0; i < 80; i++) {
        if (i == 79) _snwprintf(fpath, MAX_PATH, L"%s\\caf\x00E9_file_%02d.txt", dir, i);
        else _snwprintf(fpath, MAX_PATH, L"%s\\item_%03d_longname.dat", dir, i);
        DeleteFileW(fpath);
    }
    RemoveDirectoryW(sub);
    RemoveDirectoryW(dir);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "all";
    if (!strcmp(mode, "lpf1") || !strcmp(mode, "all")) test_lpf1();
    if (!strcmp(mode, "lpf2") || !strcmp(mode, "all")) test_lpf2();
    if (!strcmp(mode, "h7s1") || !strcmp(mode, "all")) test_h7s1();
    if (!strcmp(mode, "hpp78") || !strcmp(mode, "all")) test_hpp78();
    if (fails) {
        printf("H7_VM_PERF %s FAIL (%d failures)\n", mode, fails);
        return 1;
    }
    printf("H7_VM_PERF %s OK\n", mode);
    return 0;
}
