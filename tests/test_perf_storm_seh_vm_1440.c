/* Wave 1440: Performance Storm Benchmark Suite 1 (SEH/VEH & Virtual Memory).
 *
 * Measures 1T and 8T throughput, wall latency, and p50/p99 per-op latency with strict
 * correctness assertions across 8 SEH/VEH and VM hot paths on both x86_64 and i386.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    MAX_THREADS = 8,
    MAX_SAMPLES_PER_THREAD = 512,
    QUERY_REGIONS = 256,
    DYN_FN_COUNT = 64,
};
#define NOACC_MAGIC 0x1440A102u
#define RAISE_CODE  0xE0001440u

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
#define CTX_IP(c) ((c)->Rip)
#define CTX_AX(c) ((c)->Rax)
#define CTX_DX(c) ((c)->Rdx)
#else
#define CTX_IP(c) ((c)->Eip)
#define CTX_AX(c) ((c)->Eax)
#define CTX_DX(c) ((c)->Edx)
#endif

typedef LONG (NTAPI *pNtContinue_t)(CONTEXT *, BOOLEAN);
static pNtContinue_t pNtContinue;
static double g_qpc_to_ns = 1.0;

static inline int64_t qpc_now(void)
{
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

/* ---- Generic multi-thread storm harness ---- */
typedef struct storm_worker_ctx storm_worker_ctx_t;
typedef void (*storm_fn_t)(storm_worker_ctx_t *w);

struct storm_worker_ctx {
    int tid;
    int nthreads;
    int ops_per_thread;
    int batch_size;
    int nsamples;
    int errs;
    void *shared;
    storm_fn_t fn;
    volatile LONG *ready_cnt;
    HANDLE start_ev;
    uint64_t samples[MAX_SAMPLES_PER_THREAD];
} __attribute__((aligned(64)));

static DWORD WINAPI storm_thread_entry(LPVOID arg)
{
    storm_worker_ctx_t *w = (storm_worker_ctx_t *)arg;
    InterlockedIncrement(w->ready_cnt);
    WaitForSingleObject(w->start_ev, 30000);
    w->fn(w);
    return 0;
}

static void record_sample(storm_worker_ctx_t *w, int64_t dt_qpc, int ops_in_batch)
{
    if (w->nsamples < MAX_SAMPLES_PER_THREAD && ops_in_batch > 0) {
        double ns = (double)dt_qpc * g_qpc_to_ns / (double)ops_in_batch;
        w->samples[w->nsamples++] = ns > 0.0 ? (uint64_t)(ns + 0.5) : 0u;
    }
}

static void run_storm(const char *name, int nthreads, int ops_per_thread, int batch_size,
                      storm_fn_t fn, void *shared)
{
    static storm_worker_ctx_t ctxs[MAX_THREADS];
    static uint64_t all_samples[MAX_THREADS * MAX_SAMPLES_PER_THREAD];
    HANDLE threads[MAX_THREADS];
    volatile LONG ready_cnt = 0;
    HANDLE start_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(start_ev != NULL, "%s CreateEvent", name);
    if (!start_ev) return;

    for (int t = 0; t < nthreads; t++) {
        memset(&ctxs[t], 0, sizeof(ctxs[t]));
        ctxs[t].tid = t;
        ctxs[t].nthreads = nthreads;
        ctxs[t].ops_per_thread = ops_per_thread;
        ctxs[t].batch_size = batch_size;
        ctxs[t].shared = shared;
        ctxs[t].fn = fn;
        ctxs[t].ready_cnt = &ready_cnt;
        ctxs[t].start_ev = start_ev;
    }

    int64_t t0, t1;
    if (nthreads == 1) {
        t0 = qpc_now();
        fn(&ctxs[0]);
        t1 = qpc_now();
    } else {
        for (int t = 0; t < nthreads; t++) {
            threads[t] = CreateThread(NULL, 0, storm_thread_entry, &ctxs[t], 0, NULL);
            CHECK(threads[t] != NULL, "%s CreateThread %d", name, t);
        }
        while (InterlockedCompareExchange(&ready_cnt, 0, 0) < nthreads)
            SwitchToThread();
        t0 = qpc_now();
        SetEvent(start_ev);
        DWORD wr = WaitForMultipleObjects((DWORD)nthreads, threads, TRUE, 120000);
        t1 = qpc_now();
        CHECK(wr == WAIT_OBJECT_0, "%s WaitForMultipleObjects=%lu", name, (unsigned long)wr);
        for (int t = 0; t < nthreads; t++)
            if (threads[t]) CloseHandle(threads[t]);
    }
    CloseHandle(start_ev);

    int total_samples = 0;
    int total_errs = 0;
    for (int t = 0; t < nthreads; t++) {
        total_errs += ctxs[t].errs;
        for (int s = 0; s < ctxs[t].nsamples; s++)
            all_samples[total_samples++] = ctxs[t].samples[s];
    }
    CHECK(total_errs == 0, "%s (%dT) worker errors=%d", name, nthreads, total_errs);

    uint64_t p50 = 0, p99 = 0;
    if (total_samples > 0) {
        qsort(all_samples, (size_t)total_samples, sizeof(uint64_t), cmp_u64);
        p50 = all_samples[(size_t)total_samples * 50u / 100u];
        size_t i99 = (size_t)total_samples * 99u / 100u;
        if (i99 >= (size_t)total_samples) i99 = (size_t)total_samples - 1u;
        p99 = all_samples[i99];
    }

    uint64_t total_ops = (uint64_t)nthreads * (uint64_t)ops_per_thread;
    double wall_ns = (double)(t1 - t0) * g_qpc_to_ns;
    if (wall_ns < 1.0) wall_ns = 1.0;
    double wall_ms = wall_ns / 1e6;
    double ns_op = wall_ns / (double)total_ops;
    double ops_s = (double)total_ops * 1e9 / wall_ns;

    printf("STORM %s threads=%d ops=%" PRIu64 " wall_ms=%.2f ns_op=%.1f p50_ns=%" PRIu64
           " p99_ns=%" PRIu64 " ops_s=%.0f\n",
           name, nthreads, total_ops, wall_ms, ns_op, p50, p99, ops_s);
    fflush(stdout);
}

/* ---- Storm 1: INT3 -> VEH EXCEPTION_CONTINUE_EXECUTION (single & multi i>=1) ---- */
static __attribute__((noinline)) uintptr_t trigger_int3_check(void)
{
    uintptr_t res = 0;
#ifdef _WIN64
    __asm__ volatile(
        "xor %%eax, %%eax\n\t"
        "int3\n\t"
        "mov %%rax, %0\n\t"
        : "=r"(res)
        :
        : "rax", "cc", "memory"
    );
#else
    __asm__ volatile(
        "xor %%eax, %%eax\n\t"
        "int3\n\t"
        "mov %%eax, %0\n\t"
        : "=r"(res)
        :
        : "eax", "cc", "memory"
    );
#endif
    return res;
}

static LONG CALLBACK noop_veh(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK int3_storm_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    CTX_AX(ep->ContextRecord) = 0x5A5Au;
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void worker_int3(storm_worker_ctx_t *w)
{
    int rem = w->ops_per_thread;
    int b = w->batch_size;
    while (rem > 0) {
        int n = rem < b ? rem : b;
        int64_t t0 = qpc_now();
        for (int i = 0; i < n; i++) {
            if (trigger_int3_check() != 0x5A5Au) w->errs++;
        }
        record_sample(w, qpc_now() - t0, n);
        rem -= n;
    }
}

static void bench_seh_int3(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, int3_storm_veh);
    CHECK(vh != NULL, "int3 AddVEH");
    if (!vh) return;
    for (int i = 0; i < 64; i++) CHECK(trigger_int3_check() == 0x5A5Au, "int3 warmup");
    run_storm("seh_int3_veh", 1, 4000, 16, worker_int3, NULL);
    run_storm("seh_int3_veh", 8, 2000, 16, worker_int3, NULL);
    CHECK(RemoveVectoredExceptionHandler(vh) != 0, "int3 RemoveVEH");

    /* Multi-handler (3 noop handlers ahead -> active handler at i=3 >= 1) */
    PVOID n0 = AddVectoredExceptionHandler(0, noop_veh);
    PVOID n1 = AddVectoredExceptionHandler(0, noop_veh);
    PVOID n2 = AddVectoredExceptionHandler(0, noop_veh);
    PVOID act = AddVectoredExceptionHandler(0, int3_storm_veh);
    CHECK(n0 && n1 && n2 && act, "int3_multi AddVEH");
    if (n0 && n1 && n2 && act) {
        for (int i = 0; i < 64; i++) CHECK(trigger_int3_check() == 0x5A5Au, "int3_multi warmup");
        run_storm("seh_int3_veh_multi", 1, 4000, 16, worker_int3, NULL);
        run_storm("seh_int3_veh_multi", 8, 2000, 16, worker_int3, NULL);
    }
    if (act) CHECK(RemoveVectoredExceptionHandler(act) != 0, "int3_multi rm act");
    if (n2) CHECK(RemoveVectoredExceptionHandler(n2) != 0, "int3_multi rm n2");
    if (n1) CHECK(RemoveVectoredExceptionHandler(n1) != 0, "int3_multi rm n1");
    if (n0) CHECK(RemoveVectoredExceptionHandler(n0) != 0, "int3_multi rm n0");
}

/* ---- Storm 2: PAGE_GUARD write fault -> VEH re-arm VirtualProtect(PAGE_GUARD) -> continue ---- */
static __attribute__((noinline)) uintptr_t trigger_guard_write(volatile uint8_t *dst, uint8_t val)
{
    uintptr_t res = 0;
#ifdef _WIN64
    /* 0x88 0x11 = mov byte ptr [rcx], dl (exact 2 bytes, no REX prefix) */
    __asm__ volatile(
        "xor %%eax, %%eax\n\t"
        ".byte 0x88, 0x11\n\t"
        "mov %%rax, %0\n\t"
        : "=r"(res)
        : "c"(dst), "d"((uintptr_t)val)
        : "rax", "cc", "memory"
    );
#else
    /* 0x88 0x11 = mov byte ptr [ecx], dl (exact 2 bytes) */
    __asm__ volatile(
        "xor %%eax, %%eax\n\t"
        ".byte 0x88, 0x11\n\t"
        "mov %%eax, %0\n\t"
        : "=r"(res)
        : "c"(dst), "d"((uintptr_t)val)
        : "eax", "cc", "memory"
    );
#endif
    return res;
}

static LONG CALLBACK page_guard_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_GUARD_PAGE_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->NumberParameters < 2)
        return EXCEPTION_CONTINUE_SEARCH;
    uintptr_t fa = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
    uintptr_t page = fa & ~(uintptr_t)0xFFFu;
    /* Perform the guarded byte store on the now-unguarded page, then re-arm PAGE_GUARD. */
    *(volatile uint8_t *)fa = (uint8_t)CTX_DX(ep->ContextRecord);
    DWORD old = 0;
    if (!VirtualProtect((void *)page, 4096, PAGE_READWRITE | PAGE_GUARD, &old))
        return EXCEPTION_CONTINUE_SEARCH;
    CTX_AX(ep->ContextRecord) = 0x5A5Bu;
    CTX_IP(ep->ContextRecord) += 2;
    return EXCEPTION_CONTINUE_EXECUTION;
}

typedef struct {
    uint8_t *pages[MAX_THREADS];
} guard_shared_t;

static void worker_page_guard(storm_worker_ctx_t *w)
{
    guard_shared_t *sh = (guard_shared_t *)w->shared;
    volatile uint8_t *p = sh->pages[w->tid];
    int done = 0;
    int b = w->batch_size;
    while (done < w->ops_per_thread) {
        int n = w->ops_per_thread - done;
        if (n > b) n = b;
        int64_t t0 = qpc_now();
        for (int i = 0; i < n; i++) {
            uint8_t v = (uint8_t)((done + i + 1) & 0xFFu);
            if (trigger_guard_write(p, v) != 0x5A5Bu) w->errs++;
        }
        record_sample(w, qpc_now() - t0, n);
        done += n;
    }
}

static void bench_seh_page_guard(void)
{
    guard_shared_t sh;
    memset(&sh, 0, sizeof(sh));
    for (int t = 0; t < MAX_THREADS; t++) {
        sh.pages[t] = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE,
                                              PAGE_READWRITE | PAGE_GUARD);
        CHECK(sh.pages[t] != NULL, "page_guard alloc %d", t);
    }
    PVOID vh = AddVectoredExceptionHandler(1, page_guard_veh);
    CHECK(vh != NULL, "page_guard AddVEH");
    if (vh && sh.pages[0]) {
        for (int i = 0; i < 16; i++)
            CHECK(trigger_guard_write(sh.pages[0], (uint8_t)i) == 0x5A5Bu, "page_guard warmup");
        run_storm("seh_page_guard", 1, 2000, 16, worker_page_guard, &sh);
        run_storm("seh_page_guard", 8, 1000, 16, worker_page_guard, &sh);
    }
    if (vh) CHECK(RemoveVectoredExceptionHandler(vh) != 0, "page_guard RemoveVEH");
    for (int t = 0; t < MAX_THREADS; t++) {
        if (sh.pages[t]) {
            DWORD old = 0;
            CHECK(VirtualProtect(sh.pages[t], 4096, PAGE_READWRITE, &old), "page_guard disarm %d", t);
            CHECK((old & PAGE_GUARD) != 0, "page_guard %d lost PAGE_GUARD (old=0x%lx)",
                  t, (unsigned long)old);
            uint8_t want = (uint8_t)(1000 & 0xFFu);
            CHECK(sh.pages[t][0] == want, "page_guard %d byte=0x%02x want 0x%02x",
                  t, sh.pages[t][0], want);
            VirtualFree(sh.pages[t], 0, MEM_RELEASE);
        }
    }
}

/* ---- Storm 3: PAGE_NOACCESS exec fault -> VEH flips to RX -> ret -> restore NOACCESS ---- */
typedef uint32_t (__cdecl *exec_stub_t)(void);
static uint8_t *g_noacc_pages[MAX_THREADS];
static int g_noacc_count = 0;

static LONG CALLBACK noaccess_exec_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->NumberParameters < 2 ||
        ep->ExceptionRecord->ExceptionInformation[0] != 8)
        return EXCEPTION_CONTINUE_SEARCH;
    uintptr_t fa = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
    for (int i = 0; i < g_noacc_count; i++) {
        if (fa == (uintptr_t)g_noacc_pages[i]) {
            DWORD old = 0;
            if (!VirtualProtect(g_noacc_pages[i], 4096, PAGE_EXECUTE_READ, &old))
                return EXCEPTION_CONTINUE_SEARCH;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void worker_noaccess_exec(storm_worker_ctx_t *w)
{
    uint8_t *page = g_noacc_pages[w->tid];
    exec_stub_t fn = (exec_stub_t)(void *)page;
    int rem = w->ops_per_thread;
    int b = w->batch_size;
    while (rem > 0) {
        int n = rem < b ? rem : b;
        int64_t t0 = qpc_now();
        for (int i = 0; i < n; i++) {
            uint32_t r = fn();
            DWORD old = 0;
            BOOL ok = VirtualProtect(page, 4096, PAGE_NOACCESS, &old);
            if (r != NOACC_MAGIC || !ok || old != PAGE_EXECUTE_READ)
                w->errs++;
        }
        record_sample(w, qpc_now() - t0, n);
        rem -= n;
    }
}

static void bench_seh_noaccess_exec(void)
{
    /* mov eax, 0x1440A102; ret — identical encoding on x86_64 and i386 */
    static const uint8_t stub[6] = { 0xB8, 0x02, 0xA1, 0x40, 0x14, 0xC3 };
    g_noacc_count = MAX_THREADS;
    for (int t = 0; t < MAX_THREADS; t++) {
        uint8_t *p = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(p != NULL, "noacc alloc %d", t);
        if (p) {
            memcpy(p, stub, sizeof(stub));
            DWORD old = 0;
            CHECK(VirtualProtect(p, 4096, PAGE_NOACCESS, &old), "noacc protect %d", t);
        }
        g_noacc_pages[t] = p;
    }
    PVOID vh = AddVectoredExceptionHandler(1, noaccess_exec_veh);
    CHECK(vh != NULL, "noacc AddVEH");
    if (vh && g_noacc_pages[0]) {
        for (int i = 0; i < 16; i++) {
            uint32_t r = ((exec_stub_t)(void *)g_noacc_pages[0])();
            DWORD old = 0;
            CHECK(r == NOACC_MAGIC, "noacc warmup ret=0x%lx", (unsigned long)r);
            CHECK(VirtualProtect(g_noacc_pages[0], 4096, PAGE_NOACCESS, &old) &&
                  old == PAGE_EXECUTE_READ, "noacc warmup restore old=0x%lx", (unsigned long)old);
        }
        run_storm("seh_noaccess_exec", 1, 1500, 16, worker_noaccess_exec, NULL);
        run_storm("seh_noaccess_exec", 8, 750, 16, worker_noaccess_exec, NULL);
    }
    if (vh) CHECK(RemoveVectoredExceptionHandler(vh) != 0, "noacc RemoveVEH");
    for (int t = 0; t < MAX_THREADS; t++) {
        if (g_noacc_pages[t]) {
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(VirtualQuery(g_noacc_pages[t], &mbi, sizeof(mbi)) == sizeof(mbi) &&
                  mbi.Protect == PAGE_NOACCESS, "noacc %d final prot=0x%lx",
                  t, (unsigned long)mbi.Protect);
            VirtualFree(g_noacc_pages[t], 0, MEM_RELEASE);
            g_noacc_pages[t] = NULL;
        }
    }
    g_noacc_count = 0;
}

/* ---- Storm 4: RaiseException -> VEH NtContinue ---- */
static LONG CALLBACK raise_ntcont_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != RAISE_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->NumberParameters >= 1) {
        volatile uint32_t *cnt = (volatile uint32_t *)(uintptr_t)ep->ExceptionRecord->ExceptionInformation[0];
        (*cnt)++;
    }
    CONTEXT c = *ep->ContextRecord;
    c.ContextFlags &= ~0x40u;
    pNtContinue(&c, FALSE);
    return EXCEPTION_CONTINUE_SEARCH;
}

static void worker_raise_except(storm_worker_ctx_t *w)
{
    volatile uint32_t hits = 0;
    ULONG_PTR arg = (ULONG_PTR)(uintptr_t)&hits;
    int rem = w->ops_per_thread;
    int b = w->batch_size;
    while (rem > 0) {
        int n = rem < b ? rem : b;
        int64_t t0 = qpc_now();
        for (int i = 0; i < n; i++)
            RaiseException(RAISE_CODE, 0, 1, &arg);
        record_sample(w, qpc_now() - t0, n);
        rem -= n;
    }
    if ((int)hits != w->ops_per_thread) w->errs++;
}

static void bench_seh_raise_except(void)
{
    CHECK(pNtContinue != NULL, "raise pNtContinue");
    if (!pNtContinue) return;
    PVOID vh = AddVectoredExceptionHandler(1, raise_ntcont_veh);
    CHECK(vh != NULL, "raise AddVEH");
    if (vh) {
        volatile uint32_t wh = 0;
        ULONG_PTR arg = (ULONG_PTR)(uintptr_t)&wh;
        for (int i = 0; i < 32; i++) RaiseException(RAISE_CODE, 0, 1, &arg);
        CHECK(wh == 32u, "raise warmup hits=%u", wh);
        run_storm("seh_raise_except", 1, 3000, 16, worker_raise_except, NULL);
        run_storm("seh_raise_except", 8, 1500, 16, worker_raise_except, NULL);
        CHECK(RemoveVectoredExceptionHandler(vh) != 0, "raise RemoveVEH");
    }
}

/* ---- Storm 5: RtlLookupFunctionEntry across module + dynamic function table (x86_64 only) ---- */
#ifdef _WIN64
typedef struct {
    DWORD64 mod_pc;
    DWORD64 mod_base;
    DWORD64 dyn_base;
    DWORD64 dyn_pcs[DYN_FN_COUNT];
} lookup_shared_t;

static __attribute__((noinline)) int pdata_anchor(int x)
{
    volatile int buf[8];
    buf[0] = x + 1;
    buf[7] = buf[0] * 3;
    return buf[7];
}

static void worker_lookup_fn(storm_worker_ctx_t *w)
{
    const lookup_shared_t *sh = (const lookup_shared_t *)w->shared;
    int done = 0;
    int b = w->batch_size;
    while (done < w->ops_per_thread) {
        int n = w->ops_per_thread - done;
        if (n > b) n = b;
        int64_t t0 = qpc_now();
        for (int i = 0; i < n; i++) {
            DWORD64 base = 0;
            PRUNTIME_FUNCTION rf;
            if (((done + i) & 1) == 0) {
                rf = RtlLookupFunctionEntry(sh->mod_pc, &base, NULL);
                if (!rf || base != sh->mod_base) w->errs++;
            } else {
                DWORD idx = (DWORD)((done + i) >> 1) & (DYN_FN_COUNT - 1);
                rf = RtlLookupFunctionEntry(sh->dyn_pcs[idx], &base, NULL);
                if (!rf || base != sh->dyn_base) w->errs++;
            }
        }
        record_sample(w, qpc_now() - t0, n);
        done += n;
    }
}

static void bench_seh_lookup_fn(void)
{
    uint8_t *dyn = (uint8_t *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(dyn != NULL, "lookup dyn alloc");
    if (!dyn) return;

    RUNTIME_FUNCTION *rfs = (RUNTIME_FUNCTION *)(void *)(dyn + 0x8000);
    uint8_t *uw = dyn + 0x9000;
    uw[0] = 1; /* UNWIND_INFO version 1, flags 0, prolog 0, codes 0 */
    uw[1] = 0; uw[2] = 0; uw[3] = 0;

    lookup_shared_t sh;
    sh.mod_pc = (DWORD64)(uintptr_t)&pdata_anchor;
    sh.mod_base = 0;
    PRUNTIME_FUNCTION mrf = RtlLookupFunctionEntry(sh.mod_pc, &sh.mod_base, NULL);
    CHECK(mrf != NULL && sh.mod_base != 0, "lookup mod pdata_anchor");

    sh.dyn_base = (DWORD64)(uintptr_t)dyn;
    for (int i = 0; i < DYN_FN_COUNT; i++) {
        DWORD off = (DWORD)(0x100 + i * 0x40);
        rfs[i].BeginAddress = off;
        rfs[i].EndAddress = off + 0x30;
        rfs[i].UnwindData = 0x9000;
        sh.dyn_pcs[i] = sh.dyn_base + off + 8;
    }
    BOOLEAN added = RtlAddFunctionTable(rfs, DYN_FN_COUNT, sh.dyn_base);
    CHECK(added != 0, "RtlAddFunctionTable");
    if (added && mrf) {
        DWORD64 lb = 0;
        PRUNTIME_FUNCTION drf = RtlLookupFunctionEntry(sh.dyn_pcs[0], &lb, NULL);
        CHECK(drf != NULL && lb == sh.dyn_base, "lookup dyn verify");
        run_storm("seh_lookup_fn", 1, 40000, 128, worker_lookup_fn, &sh);
        run_storm("seh_lookup_fn", 8, 20000, 128, worker_lookup_fn, &sh);
        CHECK(RtlDeleteFunctionTable(rfs) != 0, "RtlDeleteFunctionTable");
    }
    VirtualFree(dyn, 0, MEM_RELEASE);
}
#else
static void bench_seh_lookup_fn(void)
{
    printf("STORM seh_lookup_fn SKIPPED (x86_64 only)\n");
    fflush(stdout);
}
#endif

/* ---- Storm 6: VirtualProtect churn (distinct pages & shared-region pages) ---- */
typedef struct {
    uint8_t *pages[MAX_THREADS];
} protect_shared_t;

static void worker_vm_protect(storm_worker_ctx_t *w)
{
    protect_shared_t *sh = (protect_shared_t *)w->shared;
    void *page = sh->pages[w->tid];
    /* Each cycle performs 4 VirtualProtect calls: RW->RX->RW->GUARD->RW */
    int rem = w->ops_per_thread;
    int b = w->batch_size;
    while (rem > 0) {
        int n = rem < b ? rem : b;
        int cycles = n / 4;
        int64_t t0 = qpc_now();
        for (int i = 0; i < cycles; i++) {
            DWORD old = 0;
            if (!VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &old) || old != PAGE_READWRITE) w->errs++;
            if (!VirtualProtect(page, 4096, PAGE_READWRITE, &old) || old != PAGE_EXECUTE_READ) w->errs++;
            if (!VirtualProtect(page, 4096, PAGE_READWRITE | PAGE_GUARD, &old) || old != PAGE_READWRITE) w->errs++;
            if (!VirtualProtect(page, 4096, PAGE_READWRITE, &old) || old != (PAGE_READWRITE | PAGE_GUARD)) w->errs++;
        }
        record_sample(w, qpc_now() - t0, cycles * 4);
        rem -= cycles * 4;
    }
}

static void bench_vm_protect(void)
{
    /* 6a. Distinct per-thread VirtualAlloc pages */
    protect_shared_t dist;
    memset(&dist, 0, sizeof(dist));
    for (int t = 0; t < MAX_THREADS; t++) {
        dist.pages[t] = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(dist.pages[t] != NULL, "vm_protect dist alloc %d", t);
        if (dist.pages[t]) dist.pages[t][0] = (uint8_t)(t + 1);
    }
    run_storm("vm_protect_distinct", 1, 4000, 32, worker_vm_protect, &dist);
    run_storm("vm_protect_distinct", 8, 2000, 32, worker_vm_protect, &dist);
    for (int t = 0; t < MAX_THREADS; t++)
        if (dist.pages[t]) VirtualFree(dist.pages[t], 0, MEM_RELEASE);

    /* 6b. Distinct pages inside ONE shared 256 KB VirtualAlloc region (splits/coalesces shared region) */
    uint8_t *region = (uint8_t *)VirtualAlloc(NULL, 256 * 1024, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(region != NULL, "vm_protect shared region alloc");
    if (region) {
        protect_shared_t shared;
        for (int t = 0; t < MAX_THREADS; t++) {
            /* Stride by 2 pages so adjacent threads sit inside the same allocation with RW neighbors */
            shared.pages[t] = region + (size_t)(t * 2 + 1) * 4096u;
            shared.pages[t][0] = (uint8_t)(0xA0 + t);
        }
        run_storm("vm_protect_shared", 1, 4000, 32, worker_vm_protect, &shared);
        run_storm("vm_protect_shared", 8, 2000, 32, worker_vm_protect, &shared);
        VirtualFree(region, 0, MEM_RELEASE);
    }
}

/* ---- Storm 7: VirtualQuery sweep across 256+ distinct allocations ---- */
typedef struct {
    void *addrs[QUERY_REGIONS];
    DWORD prots[QUERY_REGIONS];
} query_shared_t;

static void worker_vm_query(storm_worker_ctx_t *w)
{
    const query_shared_t *sh = (const query_shared_t *)w->shared;
    int sweeps = w->ops_per_thread / QUERY_REGIONS;
    for (int s = 0; s < sweeps; s++) {
        int64_t t0 = qpc_now();
        for (int i = 0; i < QUERY_REGIONS; i++) {
            MEMORY_BASIC_INFORMATION mbi;
            SIZE_T r = VirtualQuery(sh->addrs[i], &mbi, sizeof(mbi));
            if (r != sizeof(mbi) || mbi.BaseAddress != sh->addrs[i] ||
                mbi.State != MEM_COMMIT || mbi.Protect != sh->prots[i])
                w->errs++;
        }
        record_sample(w, qpc_now() - t0, QUERY_REGIONS);
    }
}

static void bench_vm_query(void)
{
    static query_shared_t sh;
    memset(&sh, 0, sizeof(sh));
    for (int i = 0; i < QUERY_REGIONS; i++) {
        DWORD prot = (i & 1) ? PAGE_READONLY : PAGE_READWRITE;
        sh.addrs[i] = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, prot);
        sh.prots[i] = prot;
        CHECK(sh.addrs[i] != NULL, "vm_query alloc %d", i);
    }
    run_storm("vm_query_sweep", 1, 100 * QUERY_REGIONS, QUERY_REGIONS, worker_vm_query, &sh);
    run_storm("vm_query_sweep", 8, 40 * QUERY_REGIONS, QUERY_REGIONS, worker_vm_query, &sh);
    for (int i = 0; i < QUERY_REGIONS; i++)
        if (sh.addrs[i]) VirtualFree(sh.addrs[i], 0, MEM_RELEASE);
}

/* ---- Storm 8: VirtualAlloc + touch 1 page + VirtualFree (64 KB regions) ---- */
static void worker_vm_alloc_free(storm_worker_ctx_t *w)
{
    int rem = w->ops_per_thread;
    int b = w->batch_size;
    while (rem > 0) {
        int n = rem < b ? rem : b;
        int64_t t0 = qpc_now();
        for (int i = 0; i < n; i++) {
            volatile uint32_t *p = (volatile uint32_t *)VirtualAlloc(
                NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!p) { w->errs++; continue; }
            p[0] = (uint32_t)(0x14400000u + (uint32_t)i);
            if (p[0] != (uint32_t)(0x14400000u + (uint32_t)i)) w->errs++;
            if (!VirtualFree((void *)p, 0, MEM_RELEASE)) w->errs++;
        }
        record_sample(w, qpc_now() - t0, n);
        rem -= n;
    }
}

static void bench_vm_alloc_free(void)
{
    /* Warmup */
    for (int i = 0; i < 16; i++) {
        void *p = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(p != NULL, "vm_alloc warmup");
        if (p) { ((volatile uint8_t *)p)[0] = 1; CHECK(VirtualFree(p, 0, MEM_RELEASE), "vm_free warmup"); }
    }
    run_storm("vm_alloc_free", 1, 2000, 16, worker_vm_alloc_free, NULL);
    run_storm("vm_alloc_free", 8, 1000, 16, worker_vm_alloc_free, NULL);
}

int main(void)
{
    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QPF");
    g_qpc_to_ns = 1e9 / (double)freq.QuadPart;

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtContinue = ntdll ? (pNtContinue_t)(void *)GetProcAddress(ntdll, "NtContinue") : NULL;
    CHECK(pNtContinue != NULL, "GetProcAddress(NtContinue)");

    bench_seh_int3();
    bench_seh_page_guard();
    bench_seh_noaccess_exec();
    bench_seh_raise_except();
    bench_seh_lookup_fn();
    bench_vm_protect();
    bench_vm_query();
    bench_vm_alloc_free();

    if (g_fail) {
        printf("TEST_PERF_STORM_SEH_VM_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_PERF_STORM_SEH_VM_1440 OK\n");
    return 0;
}
