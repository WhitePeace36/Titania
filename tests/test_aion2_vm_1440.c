/* Focused regression tests for Aion 2 VM & mem_lock fixes:
 *   starve   AI2-1 + AI1-4: concurrent VirtualAlloc/VirtualFree burst must not starve VirtualQuery or non-module int3
 *   cache    AI2-2: REG_F_RVIEW + per-thread vm_region_gen-validated VirtualQuery & tt_vm_program_prot cache parity/invalidation
 *   vqcost   AI2-2: instruction-count benchmark for ordinary MEM_MAPPED VirtualQuery with nrviews > 0
 *   stress   AI1-4 + AI2-1: concurrent pooled 64 KiB alloc/free/protect zero-fill and race safety
 *   bench    (manual only) before/after timing suite matching analysis-ai2-aion2.md */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define PG 4096u
#define FILLER_N 2000

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq)
{
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static volatile LONG g_bp_count;
static volatile LONG g_av_count;
static volatile LONG g_expect_av;
static void *volatile g_av_target;
static void *volatile g_vq_reenter_b;
static volatile LONG g_guard_hits;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    CONTEXT *ctx = ep->ContextRecord;
    if (code == EXCEPTION_GUARD_PAGE && g_vq_reenter_b) {
        InterlockedIncrement(&g_guard_hits);
        MEMORY_BASIC_INFORMATION inner_m = { 0 };
        VirtualQuery(g_vq_reenter_b, &inner_m, sizeof inner_m);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_BREAKPOINT) {
        InterlockedIncrement(&g_bp_count);
#ifdef _WIN64
        ctx->Rip += 1;
#else
        ctx->Eip += 1;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_ACCESS_VIOLATION && g_expect_av) {
#ifdef _WIN64
        if ((void *)ctx->Rip == g_av_target) {
            InterlockedIncrement(&g_av_count);
            ctx->Rip = *(ULONG_PTR *)ctx->Rsp;
            ctx->Rsp += sizeof(ULONG_PTR);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
#else
        if ((void *)ctx->Eip == g_av_target) {
            InterlockedIncrement(&g_av_count);
            ctx->Eip = *(ULONG_PTR *)ctx->Esp;
            ctx->Esp += sizeof(ULONG_PTR);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
#endif
    }
    return EXCEPTION_CONTINUE_SEARCH;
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

typedef struct {
    volatile LONG stop;
    volatile LONG pairs;
    HANDLE ready;
    SIZE_T alloc_sz;
} burst_ctx;

static DWORD WINAPI burst_worker(LPVOID arg)
{
    burst_ctx *c = (burst_ctx *)arg;
    SIZE_T sz = c->alloc_sz ? c->alloc_sz : 65536u;
    LONG n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        char *p = (char *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (p) {
            p[0] = (char)(n & 0xFF);
            VirtualFree(p, 0, MEM_RELEASE);
        }
        n = InterlockedIncrement(&c->pairs);
        if (n == 50 && c->ready) SetEvent(c->ready);
    }
    return 0;
}

/* ---- starve (AI2-1 + AI1-4) */
static void test_starve(void)
{
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);

    void **fillers = alloc_fillers(FILLER_N);
    char *priv = (char *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(priv != NULL);

    /* Ordinary SEC_COMMIT MEM_MAPPED 4 MiB executable view (like Aion 2's 0x18716800000). */
    HANDLE hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE | SEC_COMMIT, 0, 4u << 20, NULL);
    CHECK(hmap != NULL);
    unsigned char *mview = hmap ? (unsigned char *)MapViewOfFile(hmap, FILE_MAP_READ | FILE_MAP_WRITE | FILE_MAP_EXECUTE, 0, 0, 4u << 20) : NULL;
    CHECK(mview != NULL);
    if (mview) {
        mview[0x1000] = 0xCC; /* int3 */
        mview[0x1001] = 0xC3; /* ret */
        DWORD old = 0;
        CHECK(VirtualProtect(mview, 4u << 20, PAGE_EXECUTE_READ, &old));
    }

    /* Active SEC_RESERVE view so nrviews >= 1. */
    HANDLE hrsec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 65536, NULL);
    CHECK(hrsec != NULL);
    void *rview = hrsec ? MapViewOfFile(hrsec, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 65536) : NULL;
    CHECK(rview != NULL);

    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL);

    burst_ctx bc = { 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 65536 };
    HANDLE th = CreateThread(NULL, 0, burst_worker, &bc, 0, NULL);
    CHECK(th != NULL);
    WaitForSingleObject(bc.ready, 5000);

    /* Phase 1: 2000 MEM_PRIVATE + 2000 ordinary MEM_MAPPED VirtualQuery calls beside live VA/VF burst. */
    LONG pairs0 = InterlockedCompareExchange(&bc.pairs, 0, 0);
    int vq_bad = 0;
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < 2000; i++) {
        MEMORY_BASIC_INFORMATION m = { 0 };
        SIZE_T r1 = VirtualQuery(priv + ((SIZE_T)(i & 15) * PG), &m, sizeof m);
        if (r1 != sizeof m || m.State != MEM_COMMIT || m.Protect != PAGE_READWRITE || m.Type != MEM_PRIVATE) vq_bad++;
        SIZE_T r2 = VirtualQuery(mview + ((SIZE_T)(i & 255) * PG), &m, sizeof m);
        if (r2 != sizeof m || m.State != MEM_COMMIT || m.Protect != PAGE_EXECUTE_READ || m.Type != MEM_MAPPED) vq_bad++;
    }
    QueryPerformanceCounter(&t1);
    LONG pairs1 = InterlockedCompareExchange(&bc.pairs, 0, 0);
    double vq_ms = qpc_ms(t0, t1, freq);

    /* Phase 2: 2000 non-module MEM_MAPPED int3 exceptions beside live VA/VF burst. */
    g_bp_count = 0;
    void (*fn)(void) = (void (*)(void))(mview + 0x1000);
    LONG pairs2 = InterlockedCompareExchange(&bc.pairs, 0, 0);
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < 2000; i++) fn();
    QueryPerformanceCounter(&t1);
    LONG pairs3 = InterlockedCompareExchange(&bc.pairs, 0, 0);
    double int3_ms = qpc_ms(t0, t1, freq);

    InterlockedExchange(&bc.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(bc.ready);
    RemoveVectoredExceptionHandler(veh);

    printf("starve: vq4000=%.2f ms (pairs=%ld) int3_2000=%.2f ms (pairs=%ld) bad=%d bp=%ld\n",
           vq_ms, (long)(pairs1 - pairs0), int3_ms, (long)(pairs3 - pairs2), vq_bad, (long)g_bp_count);
    CHECK(vq_bad == 0);
    CHECK(g_bp_count == 2000);
    CHECK(pairs1 > pairs0 || pairs3 > pairs2);
    /* Golden 35e425609 starves mem_lock: vq4000 ~ 500-1100 ms, int3_2000 ~ 350-550 ms.
     * Fixed runtime runs locklessly: vq4000 ~ 1-15 ms, int3_2000 ~ 5-35 ms. */
    CHECK(vq_ms < 80.0);
    CHECK(int3_ms < 120.0);

    if (rview) UnmapViewOfFile(rview);
    if (hrsec) CloseHandle(hrsec);
    if (mview) UnmapViewOfFile(mview);
    if (hmap) CloseHandle(hmap);
    if (priv) VirtualFree(priv, 0, MEM_RELEASE);
    free_fillers(fillers, FILLER_N);
}

typedef struct {
    MEMORY_BASIC_INFORMATION *mbi_page;
    HANDLE target_thread;
    volatile LONG stop;
} guard_race_ctx;

static DWORD WINAPI guard_race_worker(LPVOID p)
{
    guard_race_ctx *c = (guard_race_ctx *)p;
    DWORD old = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        /* Alternate PAGE_GUARD arming on mbi_page and bounded SuspendThread/ResumeThread (SIGUSR1)
         * to exercise both fault/VEH and async-signal re-entrancy against vm_vq_cache without
         * starving the target thread. */
        VirtualProtect(c->mbi_page, PG, PAGE_READWRITE | PAGE_GUARD, &old);
        if ((++iter & 31) == 0 && iter <= 640 && c->target_thread) {
            if (SuspendThread(c->target_thread) != (DWORD)-1) {
                CONTEXT ctx;
                ctx.ContextFlags = CONTEXT_CONTROL;
                GetThreadContext(c->target_thread, &ctx);
                ResumeThread(c->target_thread);
            }
            Sleep(1);
        } else {
            SwitchToThread();
        }
    }
    return 0;
}

/* ---- cache (AI2-2 correctness & invalidation) */
static void test_cache(void)
{
    void **fillers = alloc_fillers(512);

    /* 1. Ordinary MEM_MAPPED view alongside two views of a SEC_RESERVE section. */
    HANDLE hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE | SEC_COMMIT, 0, 256 * 1024, NULL);
    CHECK(hmap != NULL);
    char *mview = hmap ? (char *)MapViewOfFile(hmap, FILE_MAP_READ | FILE_MAP_WRITE | FILE_MAP_EXECUTE, 0, 0, 256 * 1024) : NULL;
    CHECK(mview != NULL);

    HANDLE hrsec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 65536, NULL);
    CHECK(hrsec != NULL);
    char *rv1 = hrsec ? (char *)MapViewOfFile(hrsec, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 65536) : NULL;
    char *rv2 = hrsec ? (char *)MapViewOfFile(hrsec, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 65536) : NULL;
    CHECK(rv1 != NULL && rv2 != NULL);

    /* Query multiple pages inside ordinary MEM_MAPPED (populates vq_cache) and verify exact BaseAddress/RegionSize. */
    MEMORY_BASIC_INFORMATION m = { 0 };
    CHECK(VirtualQuery(mview + 0x123, &m, sizeof m) == sizeof m);
    CHECK(m.BaseAddress == mview && m.AllocationBase == mview && m.RegionSize == 256 * 1024);
    CHECK(m.State == MEM_COMMIT && m.Protect == PAGE_EXECUTE_READWRITE && m.Type == MEM_MAPPED);

    CHECK(VirtualQuery(mview + 0x10456, &m, sizeof m) == sizeof m);
    CHECK(m.BaseAddress == mview + 0x10000 && m.AllocationBase == mview && m.RegionSize == 256 * 1024 - 0x10000);
    CHECK(m.State == MEM_COMMIT && m.Protect == PAGE_EXECUTE_READWRITE && m.Type == MEM_MAPPED);

    /* Split ordinary MEM_MAPPED via VirtualProtect: vq_cache must invalidate immediately. */
    DWORD old = 0;
    CHECK(VirtualProtect(mview + 0x10000, PG, PAGE_READONLY, &old));
    CHECK(VirtualQuery(mview + 0x10000, &m, sizeof m) == sizeof m);
    CHECK(m.BaseAddress == mview + 0x10000 && m.RegionSize == PG && m.Protect == PAGE_READONLY);
    CHECK(VirtualQuery(mview, &m, sizeof m) == sizeof m);
    CHECK(m.BaseAddress == mview && m.RegionSize == 0x10000 && m.Protect == PAGE_EXECUTE_READWRITE);
    CHECK(VirtualQuery(mview + 0x11000, &m, sizeof m) == sizeof m);
    CHECK(m.BaseAddress == mview + 0x11000 && m.RegionSize == 256 * 1024 - 0x11000 && m.Protect == PAGE_EXECUTE_READWRITE);

    /* SEC_RESERVE view (REG_F_RVIEW): committing page in rv2 MUST immediately show in rv1 VirtualQuery! */
    CHECK(VirtualQuery(rv1, &m, sizeof m) == sizeof m);
    CHECK(m.State == MEM_RESERVE && m.Type == MEM_MAPPED && m.RegionSize == 65536);
    CHECK(VirtualAlloc(rv2 + PG, PG, MEM_COMMIT, PAGE_READWRITE) == rv2 + PG);
    CHECK(VirtualQuery(rv1 + PG, &m, sizeof m) == sizeof m);
    CHECK(m.State == MEM_COMMIT && m.Protect == PAGE_READWRITE && m.RegionSize == PG);
    CHECK(VirtualQuery(rv1, &m, sizeof m) == sizeof m);
    CHECK(m.State == MEM_RESERVE && m.RegionSize == PG);

    /* 2. MEM_PRIVATE VirtualQuery + tt_vm_program_prot cache invalidation across VirtualProtect/decommit/release/realloc. */
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL);

    unsigned char *code = (unsigned char *)VirtualAlloc(NULL, 3 * PG, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(code != NULL);
    if (code) {
        code[0] = 0xCC; code[1] = 0xC3; /* int3; ret */
        g_bp_count = 0;
        ((void (*)(void))code)();
        CHECK(g_bp_count == 1);
        /* Repeat to hit prot_cache. */
        ((void (*)(void))code)();
        CHECK(g_bp_count == 2);

        /* Populate vq_cache on code. */
        CHECK(VirtualQuery(code, &m, sizeof m) == sizeof m);
        CHECK(m.RegionSize == 3 * PG && m.State == MEM_COMMIT && m.Protect == PAGE_EXECUTE_READWRITE);

        /* VirtualProtect to PAGE_READONLY: both vq_cache and prot_cache must invalidate! */
        CHECK(VirtualProtect(code, PG, PAGE_READONLY, &old));
        CHECK(VirtualQuery(code, &m, sizeof m) == sizeof m);
        CHECK(m.RegionSize == PG && m.State == MEM_COMMIT && m.Protect == PAGE_READONLY);

        g_av_count = 0;
        g_av_target = code;
        g_expect_av = 1;
        ((void (*)(void))code)();
        g_expect_av = 0;
        CHECK(g_av_count == 1);

        /* VirtualProtect PAGE_GUARD then restore PAGE_EXECUTE_READWRITE. */
        CHECK(VirtualProtect(code, PG, PAGE_READWRITE | PAGE_GUARD, &old));
        CHECK(VirtualQuery(code, &m, sizeof m) == sizeof m);
        CHECK(m.Protect == (PAGE_READWRITE | PAGE_GUARD));

        CHECK(VirtualProtect(code, PG, PAGE_EXECUTE_READWRITE, &old));
        ((void (*)(void))code)();
        CHECK(g_bp_count == 3);

        /* Decommit page 1 -> VirtualQuery must see MEM_RESERVE immediately. */
        CHECK(VirtualFree(code + PG, PG, MEM_DECOMMIT));
        CHECK(VirtualQuery(code + PG, &m, sizeof m) == sizeof m);
        CHECK(m.State == MEM_RESERVE && m.Protect == 0 && m.RegionSize == PG);

        /* Release -> VirtualQuery must see MEM_FREE immediately; re-alloc at same address sees new prot. */
        void *saved = code;
        CHECK(VirtualFree(code, 0, MEM_RELEASE));
        CHECK(VirtualQuery(saved, &m, sizeof m) == sizeof m);
        CHECK(m.State == MEM_FREE);

        void *re = VirtualAlloc(saved, PG, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        if (re == saved) {
            CHECK(VirtualQuery(re, &m, sizeof m) == sizeof m);
            CHECK(m.State == MEM_COMMIT && m.Protect == PAGE_READONLY && m.AllocationProtect == PAGE_READONLY);
            CHECK(VirtualFree(re, 0, MEM_RELEASE));
        }
    }

    /* 3. Fault/VEH and async-signal re-entrant VirtualQuery on a cache hit must never tear outer MBI with B. */
    MEMORY_BASIC_INFORMATION *mbi_guard = (MEMORY_BASIC_INFORMATION *)VirtualAlloc(NULL, PG, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *other_b = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(mbi_guard != NULL && other_b != NULL);
    if (mbi_guard && other_b && mview) {
        /* 3a: Synchronous VEH re-entry via guard page right after warming vm_vq_cache with mview. */
        CHECK(VirtualProtect(mbi_guard, PG, PAGE_READWRITE | PAGE_GUARD, &old));
        CHECK(VirtualQuery(mview, &m, sizeof m) == sizeof m);
        CHECK(m.AllocationBase == mview && m.Type == MEM_MAPPED && m.Protect == PAGE_EXECUTE_READWRITE);
        g_guard_hits = 0;
        g_vq_reenter_b = other_b;
        *(volatile char *)mbi_guard = 1; /* fires VEH -> VirtualQuery(other_b) -> overwrites vm_vq_cache with B */
        CHECK(g_guard_hits == 1);
        CHECK(VirtualQuery(mview + PG, mbi_guard, sizeof *mbi_guard) == sizeof *mbi_guard);
        CHECK(mbi_guard->BaseAddress == mview + PG && mbi_guard->AllocationBase == mview &&
              mbi_guard->RegionSize == 0x10000 - PG && mbi_guard->State == MEM_COMMIT &&
              mbi_guard->Protect == PAGE_EXECUTE_READWRITE && mbi_guard->Type == MEM_MAPPED);

        /* 3b: Concurrent PAGE_GUARD on mbi_guard + SuspendThread/SIGUSR1 racing hot VirtualQuery(mview) hits. */
        HANDLE self_dup = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_dup,
                        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, 0);
        guard_race_ctx gc = { mbi_guard, self_dup, 0 };
        HANDLE gth = CreateThread(NULL, 0, guard_race_worker, &gc, 0, NULL);
        CHECK(gth != NULL);
        int torn = 0, ok_cnt = 0;
        for (int i = 0; i < 4000; i++) {
            SIZE_T r = VirtualQuery(mview + PG, mbi_guard, sizeof *mbi_guard);
            if (r == sizeof *mbi_guard) {
                ok_cnt++;
                if (mbi_guard->BaseAddress != mview + PG || mbi_guard->AllocationBase != mview ||
                    mbi_guard->RegionSize != 0x10000 - PG || mbi_guard->State != MEM_COMMIT ||
                    mbi_guard->Protect != PAGE_EXECUTE_READWRITE || mbi_guard->Type != MEM_MAPPED)
                    torn++;
            }
        }
        InterlockedExchange(&gc.stop, 1);
        WaitForSingleObject(gth, 5000);
        CloseHandle(gth);
        if (self_dup) CloseHandle(self_dup);
        g_vq_reenter_b = NULL;
        CHECK(torn == 0);
        CHECK(ok_cnt > 0);
    }
    if (other_b) VirtualFree(other_b, 0, MEM_RELEASE);
    if (mbi_guard) VirtualFree(mbi_guard, 0, MEM_RELEASE);

    /* 4. Builtin DLL (kernel32.dll) VirtualQuery still works and materializes lazy export dir cleanly. */
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(k32 != NULL);
    if (k32) {
        CHECK(VirtualQuery(k32, &m, sizeof m) == sizeof m);
        CHECK(m.State == MEM_COMMIT && m.Type == MEM_IMAGE && m.AllocationBase == k32);
    }

    RemoveVectoredExceptionHandler(veh);
    if (rv1) UnmapViewOfFile(rv1);
    if (rv2) UnmapViewOfFile(rv2);
    if (hrsec) CloseHandle(hrsec);
    if (mview) UnmapViewOfFile(mview);
    if (hmap) CloseHandle(hmap);
    free_fillers(fillers, 512);
}

/* ---- vqcost (AI2-2 instruction count benchmark for ordinary MEM_MAPPED VirtualQuery with nrviews > 0) */
static void test_vqcost(int iters)
{
    void **fillers = alloc_fillers(FILLER_N);
    HANDLE hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE | SEC_COMMIT, 0, 4u << 20, NULL);
    CHECK(hmap != NULL);
    char *mview = hmap ? (char *)MapViewOfFile(hmap, FILE_MAP_READ | FILE_MAP_WRITE | FILE_MAP_EXECUTE, 0, 0, 4u << 20) : NULL;
    CHECK(mview != NULL);
    HANDLE hrsec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 65536, NULL);
    CHECK(hrsec != NULL);
    void *rview = hrsec ? MapViewOfFile(hrsec, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 65536) : NULL;
    CHECK(rview != NULL);

    SIZE_T acc = 0;
    MEMORY_BASIC_INFORMATION m = { 0 };
    if (mview) {
        VirtualQuery(mview, &m, sizeof m); /* warm */
        for (int i = 0; i < iters; i++) {
            VirtualQuery(mview + ((SIZE_T)(i & 255) * PG), &m, sizeof m);
            acc += m.RegionSize;
        }
    }
    if (iters > 0) CHECK(acc > 0);
    if (rview) UnmapViewOfFile(rview);
    if (hrsec) CloseHandle(hrsec);
    if (mview) UnmapViewOfFile(mview);
    if (hmap) CloseHandle(hmap);
    free_fillers(fillers, FILLER_N);
}

/* ---- stress (AI1-4 + AI2-1 concurrent pooled 64 KiB alloc/free/protect + zero-fill + VirtualLock) */
typedef struct {
    int tid;
    LONG bad_zero;
    LONG bad_data;
    LONG bad_vq;
} stress_arg;

static DWORD WINAPI stress_worker(LPVOID p)
{
    stress_arg *a = (stress_arg *)p;
    static const SIZE_T sizes[4] = { 4096, 16384, 65536, 131072 };
    for (int i = 0; i < 400; i++) {
        SIZE_T sz = sizes[(i + a->tid) & 3];
        uint64_t *mem = (uint64_t *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!mem) { a->bad_vq++; continue; }
        /* Every fresh allocation MUST be strictly zero-filled (no stale pages across off-lock release). */
        SIZE_T nq = sz / sizeof(uint64_t);
        for (SIZE_T pg = 0; pg < sz / PG; pg++) {
            SIZE_T idx0 = (pg * PG) / sizeof(uint64_t);
            SIZE_T idx1 = idx0 + (PG / sizeof(uint64_t)) - 1;
            if (mem[idx0] != 0 || mem[idx1] != 0) {
                a->bad_zero++;
                break;
            }
        }
        uint64_t tag = ((uint64_t)(a->tid + 1) << 32) | (uint64_t)(i + 1);
        for (SIZE_T pg = 0; pg < sz / PG; pg++) {
            SIZE_T idx0 = (pg * PG) / sizeof(uint64_t);
            SIZE_T idx1 = idx0 + (PG / sizeof(uint64_t)) - 1;
            mem[idx0] = tag;
            mem[idx1] = ~tag;
        }
        MEMORY_BASIC_INFORMATION m = { 0 };
        if (VirtualQuery(mem, &m, sizeof m) != sizeof m || m.State != MEM_COMMIT || m.Protect != PAGE_READWRITE || m.RegionSize < sz)
            a->bad_vq++;
        DWORD old = 0;
        if (!VirtualProtect(mem, PG, PAGE_READONLY, &old) || old != PAGE_READWRITE) a->bad_vq++;
        if (mem[0] != tag || mem[(PG / sizeof(uint64_t)) - 1] != ~tag) a->bad_data++;
        if (!VirtualProtect(mem, PG, PAGE_READWRITE, &old) || old != PAGE_READONLY) a->bad_vq++;
        if (mem[nq - 1] != ~tag) a->bad_data++;
        if (!VirtualFree(mem, 0, MEM_RELEASE)) a->bad_vq++;
    }
    return 0;
}

typedef struct {
    void *volatile addr;
    volatile LONG phase;
    volatile LONG stop;
    LONG bad_zero;
} race_explicit_ctx;

static DWORD WINAPI explicit_racer(LPVOID p)
{
    race_explicit_ctx *c = (race_explicit_ctx *)p;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *a = c->addr;
        if (!a) continue;
        uint64_t *got = (uint64_t *)VirtualAlloc(a, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (got) {
            if (got != (uint64_t *)a || got[0] != 0 || got[65536 / 8 - 1] != 0)
                InterlockedIncrement(&c->bad_zero);
            got[0] = 0xCAFEBABE12345678ULL;
            VirtualFree(got, 0, MEM_RELEASE);
        }
    }
    return 0;
}

static void test_stress(void)
{
    stress_arg args[4];
    HANDLE ths[4];
    memset(args, 0, sizeof args);
    for (int i = 0; i < 4; i++) {
        args[i].tid = i;
        ths[i] = CreateThread(NULL, 0, stress_worker, &args[i], 0, NULL);
        CHECK(ths[i] != NULL);
    }
    WaitForMultipleObjects(4, ths, TRUE, 30000);
    for (int i = 0; i < 4; i++) {
        CloseHandle(ths[i]);
        CHECK(args[i].bad_zero == 0);
        CHECK(args[i].bad_data == 0);
        CHECK(args[i].bad_vq == 0);
    }

    /* VirtualLock + VirtualFree + re-alloc at same address must still zero-fill cleanly via mmap(MAP_FIXED). */
    uint64_t *lk = (uint64_t *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(lk != NULL);
    if (lk) {
        lk[0] = 0xDEADBEEFCAFEBABEULL;
        (void)VirtualLock(lk, PG); /* best-effort under sandbox RLIMIT_MEMLOCK */
        CHECK(VirtualFree(lk, 0, MEM_RELEASE));
        uint64_t *lk2 = (uint64_t *)VirtualAlloc(lk, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (lk2 == lk) {
            CHECK(lk2[0] == 0);
            CHECK(VirtualFree(lk2, 0, MEM_RELEASE));
        }
    }

    /* Explicit-address VirtualAlloc racing concurrent VirtualFree on the same 64 KiB unit. */
    race_explicit_ctx rc = { NULL, 0, 0, 0 };
    HANDLE rth = CreateThread(NULL, 0, explicit_racer, &rc, 0, NULL);
    CHECK(rth != NULL);
    for (int i = 0; i < 300; i++) {
        uint64_t *p = (uint64_t *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!p) continue;
        p[0] = 0x1122334455667788ULL;
        p[65536 / 8 - 1] = 0x8877665544332211ULL;
        rc.addr = p;
        VirtualFree(p, 0, MEM_RELEASE);
    }
    InterlockedExchange(&rc.stop, 1);
    WaitForSingleObject(rth, 10000);
    CloseHandle(rth);
    CHECK(rc.bad_zero == 0);
}

/* ---- bench (manual measurements matching analysis-ai2-aion2.md) */
typedef struct {
    HANDLE go;
    int iters;
} mt_vavf_arg;

static DWORD WINAPI mt_vavf_worker(LPVOID p)
{
    mt_vavf_arg *a = (mt_vavf_arg *)p;
    WaitForSingleObject(a->go, INFINITE);
    for (int i = 0; i < a->iters; i++) {
        char *m = (char *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (m) {
            m[0] = (char)i;
            VirtualFree(m, 0, MEM_RELEASE);
        }
    }
    return 0;
}

static void pe_int3_fn(void)
{
    __asm__ __volatile__("int3");
}

static void run_bench(void)
{
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    void **fillers = alloc_fillers(FILLER_N);
    char *priv = (char *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    HANDLE hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE | SEC_COMMIT, 0, 4u << 20, NULL);
    unsigned char *mview = (unsigned char *)MapViewOfFile(hmap, FILE_MAP_READ | FILE_MAP_WRITE | FILE_MAP_EXECUTE, 0, 0, 4u << 20);
    mview[0x1000] = 0xCC; mview[0x1001] = 0xC3;
    DWORD old = 0;
    VirtualProtect(mview, 4u << 20, PAGE_EXECUTE_READ, &old);
    HANDLE hrsec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 65536, NULL);
    void *rview = MapViewOfFile(hrsec, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 65536);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    void (*mfn)(void) = (void (*)(void))(mview + 0x1000);

    /* 1. VA+touch+VF alone (2800 x 65536) */
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < 2800; i++) {
        char *p = (char *)VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        p[0] = 1;
        VirtualFree(p, 0, MEM_RELEASE);
    }
    QueryPerformanceCounter(&t1);
    printf("bench VA+touch+VF 1T (2800x64K): %.2f ms\n", qpc_ms(t0, t1, freq));

    /* 2. 8-thread VA+touch+VF (8 x 1000 x 64K) */
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
    mt_vavf_arg ma = { go, 1000 };
    HANDLE ths[8];
    for (int i = 0; i < 8; i++) ths[i] = CreateThread(NULL, 0, mt_vavf_worker, &ma, 0, NULL);
    Sleep(10);
    QueryPerformanceCounter(&t0);
    SetEvent(go);
    WaitForMultipleObjects(8, ths, TRUE, 30000);
    QueryPerformanceCounter(&t1);
    for (int i = 0; i < 8; i++) CloseHandle(ths[i]);
    CloseHandle(go);
    printf("bench VA+touch+VF 8T (8x1000x64K): %.2f ms\n", qpc_ms(t0, t1, freq));

    /* 3. 7400 int3 cases beside VA/VF burst */
    const char *names[4] = { "1a:int3_PE", "1b:int3_MAPPED", "1c:int3_PE+VQ_PRIV", "1d:int3_PE+VQ_MAP" };
    for (int mode = 0; mode < 4; mode++) {
        MEMORY_BASIC_INFORMATION m = { 0 };
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < 7400; i++) {
            if (mode == 1) mfn();
            else pe_int3_fn();
            if (mode == 2) VirtualQuery(priv, &m, sizeof m);
            else if (mode == 3) VirtualQuery(mview + ((SIZE_T)(i & 255) * PG), &m, sizeof m);
        }
        QueryPerformanceCounter(&t1);
        double alone_ms = qpc_ms(t0, t1, freq);

        burst_ctx bc = { 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 65536 };
        HANDLE th = CreateThread(NULL, 0, burst_worker, &bc, 0, NULL);
        WaitForSingleObject(bc.ready, 5000);
        LONG p0 = InterlockedCompareExchange(&bc.pairs, 0, 0);
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < 7400; i++) {
            if (mode == 1) mfn();
            else pe_int3_fn();
            if (mode == 2) VirtualQuery(priv, &m, sizeof m);
            else if (mode == 3) VirtualQuery(mview + ((SIZE_T)(i & 255) * PG), &m, sizeof m);
        }
        QueryPerformanceCounter(&t1);
        LONG p1 = InterlockedCompareExchange(&bc.pairs, 0, 0);
        double beside_ms = qpc_ms(t0, t1, freq);
        InterlockedExchange(&bc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CloseHandle(bc.ready);
        printf("bench %-18s alone=%.2f ms  beside=%.2f ms  delta=%+.2f ms  pairs=%ld\n",
               names[mode], alone_ms, beside_ms, beside_ms - alone_ms, (long)(p1 - p0));
    }

    RemoveVectoredExceptionHandler(veh);
    UnmapViewOfFile(rview); CloseHandle(hrsec);
    UnmapViewOfFile(mview); CloseHandle(hmap);
    VirtualFree(priv, 0, MEM_RELEASE);
    free_fillers(fillers, FILLER_N);
}

int main(int argc, char **argv)
{
    const char *sub = argc > 1 ? argv[1] : "all";
    if (!strcmp(sub, "bench")) {
        run_bench();
        return 0;
    }
    if (!strcmp(sub, "vqcost")) {
        int n = argc > 2 ? atoi(argv[2]) : 20000;
        test_vqcost(n);
        if (!fails) printf("AION2 VM vqcost OK\n");
        return fails ? 1 : 0;
    }
    if (!strcmp(sub, "starve") || !strcmp(sub, "all")) test_starve();
    if (!strcmp(sub, "cache") || !strcmp(sub, "all")) test_cache();
    if (!strcmp(sub, "stress") || !strcmp(sub, "all")) test_stress();
    if (fails) { printf("AION2 VM %s FAILED (%d)\n", sub, fails); return 1; }
    printf("AION2 VM %s OK\n", sub);
    return 0;
}
