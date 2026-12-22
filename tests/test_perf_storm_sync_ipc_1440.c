/* Performance Storm Benchmark Suite 2 (Sync, Wait, Handles, IOCP & Syscalls).
 * Measures 1T and 8T throughput + p50/p99 latency with strict correctness assertions.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_THREADS 8
#define MAX_SAMPLES 512

static volatile LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        LONG n = InterlockedIncrement(&g_fail); \
        if (n <= 32) { \
            fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                    __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        } \
    } \
} while (0)

static int64_t g_qpc_freq = 0;
static double g_ns_per_tsc = 0.0;

static inline uint64_t rdtsc_now(void)
{
    return __builtin_ia32_rdtsc();
}

static inline int64_t qpc_now(void)
{
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

static void calibrate_tsc(void)
{
    LARGE_INTEGER f;
    CHECK(QueryPerformanceFrequency(&f) && f.QuadPart > 0, "QueryPerformanceFrequency");
    g_qpc_freq = f.QuadPart;

    int64_t q0 = qpc_now();
    uint64_t c0 = rdtsc_now();
    int64_t target = q0 + g_qpc_freq / 50; /* 20 ms */
    while (qpc_now() < target)
        YieldProcessor();
    int64_t q1 = qpc_now();
    uint64_t c1 = rdtsc_now();

    double wall_ns = (double)(q1 - q0) * 1e9 / (double)g_qpc_freq;
    CHECK(q1 > q0 && c1 > c0, "TSC calibration monotonic");
    g_ns_per_tsc = wall_ns / (double)(c1 - c0);
    CHECK(g_ns_per_tsc > 0.05 && g_ns_per_tsc < 10.0, "TSC scale plausible: %.4f", g_ns_per_tsc);
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static uint32_t sample_mask_for(uint32_t iters)
{
    uint32_t stride = iters / MAX_SAMPLES;
    uint32_t p = 1;
    while (p < stride && p < (1u << 24))
        p <<= 1;
    return p - 1u;
}

/* ---- Shared storm runner ---- */
typedef struct StormWorker StormWorker;
typedef void (*StormFn)(StormWorker *w);

typedef struct {
    volatile LONG ready;
    volatile LONG go;
    volatile LONG done;
    int nthreads;
    int64_t t_end;
    StormFn fn;
    void *shared;
} StormGate;

struct __attribute__((aligned(64))) StormWorker {
    StormGate *gate;
    int tid;
    uint32_t iters;
    uint32_t mask;
    uint32_t nsamp;
    uint64_t sum_a;
    uint64_t sum_b;
    uint64_t sum_c;
    uint64_t exp_a;
    uint64_t exp_b;
    uint64_t exp_c;
    uint64_t samples[MAX_SAMPLES];
};

static DWORD WINAPI storm_thread_proc(LPVOID param)
{
    StormWorker *w = (StormWorker *)param;
    StormGate *g = w->gate;

    InterlockedIncrement(&g->ready);
    while (!InterlockedCompareExchange(&g->go, 0, 0))
        SwitchToThread();

    g->fn(w);

    if (InterlockedIncrement(&g->done) == g->nthreads)
        g->t_end = qpc_now();
    return 0;
}

static void run_storm(const char *name, int nthreads, uint32_t iters, uint64_t total_ops,
                      StormFn fn, void *shared, StormWorker *workers_out)
{
    StormGate gate;
    memset(&gate, 0, sizeof(gate));
    gate.nthreads = nthreads;
    gate.fn = fn;
    gate.shared = shared;

    static StormWorker local_workers[MAX_THREADS];
    StormWorker *workers = workers_out ? workers_out : local_workers;
    HANDLE threads[MAX_THREADS];
    uint32_t mask = sample_mask_for(iters);

    for (int i = 0; i < nthreads; i++) {
        memset(&workers[i], 0, sizeof(workers[i]));
        workers[i].gate = &gate;
        workers[i].tid = i;
        workers[i].iters = iters;
        workers[i].mask = mask;
        threads[i] = CreateThread(NULL, 0, storm_thread_proc, &workers[i], 0, NULL);
        CHECK(threads[i] != NULL, "CreateThread %s tid=%d", name, i);
    }

    while (InterlockedCompareExchange(&gate.ready, 0, 0) < nthreads)
        SwitchToThread();

    int64_t t_start = qpc_now();
    MemoryBarrier();
    InterlockedExchange(&gate.go, 1);

    DWORD wres = WaitForMultipleObjects((DWORD)nthreads, threads, TRUE, 30000);
    CHECK(wres == WAIT_OBJECT_0, "join %s (wres=%lu)", name, (unsigned long)wres);
    for (int i = 0; i < nthreads; i++)
        CloseHandle(threads[i]);

    int64_t dt = gate.t_end - t_start;
    if (dt <= 0) dt = 1;
    double wall_ns = (double)dt * 1e9 / (double)g_qpc_freq;
    double wall_ms = wall_ns / 1e6;
    double ns_op = wall_ns / (double)total_ops;
    double ops_s = (double)total_ops * 1e9 / wall_ns;

    static uint64_t merged[MAX_THREADS * MAX_SAMPLES];
    size_t ntotal = 0;
    for (int i = 0; i < nthreads; i++) {
        uint32_t n = workers[i].nsamp;
        if (n > MAX_SAMPLES) n = MAX_SAMPLES;
        memcpy(merged + ntotal, workers[i].samples, n * sizeof(uint64_t));
        ntotal += n;
    }

    double p50_ns = 0.0, p99_ns = 0.0;
    if (ntotal > 0) {
        qsort(merged, ntotal, sizeof(uint64_t), cmp_u64);
        p50_ns = (double)merged[ntotal / 2] * g_ns_per_tsc;
        p99_ns = (double)merged[(ntotal * 99) / 100] * g_ns_per_tsc;
    }

    printf("STORM %s threads=%d ops=%llu wall_ms=%.2f ns_op=%.1f p50_ns=%.1f p99_ns=%.1f ops_s=%.0f\n",
           name, nthreads, (unsigned long long)total_ops, wall_ms, ns_op, p50_ns, p99_ns, ops_s);
    fflush(stdout);
}

/* ---- 1. sync_event_uncontended ---- */
static void fn_event_uncont(StormWorker *w)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "event initially nonsignaled");

    for (uint32_t i = 0; i < w->iters; i++) {
        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;

        BOOL ok1 = SetEvent(ev);
        DWORD r = WaitForSingleObject(ev, 0);
        BOOL ok2 = ResetEvent(ev);

        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
        if (!ok1 || r != WAIT_OBJECT_0 || !ok2)
            CHECK(0, "event_uncont op failed ok1=%d r=%lu ok2=%d", ok1, (unsigned long)r, ok2);
    }

    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "event reset after loop");
    CloseHandle(ev);
}

static void storm_event_uncontended(void)
{
    run_storm("sync_event_uncontended", 1, 300000, 300000u, fn_event_uncont, NULL, NULL);
    run_storm("sync_event_uncontended", 8, 200000, 200000u * 8u, fn_event_uncont, NULL, NULL);
}

/* ---- 2. sync_event_pingpong ---- */
typedef struct __attribute__((aligned(64))) {
    HANDLE ev_a;
    HANDLE ev_b;
    volatile LONG seq;
} PingPair;

typedef struct {
    int npairs;
    PingPair pairs[4];
} PingPongCtx;

static void fn_event_pingpong(StormWorker *w)
{
    PingPongCtx *ctx = (PingPongCtx *)w->gate->shared;
    int is_pong = (w->tid >= ctx->npairs);
    PingPair *p = &ctx->pairs[is_pong ? (w->tid - ctx->npairs) : w->tid];

    if (!is_pong) {
        for (uint32_t i = 0; i < w->iters; i++) {
            int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
            uint64_t s0 = samp ? rdtsc_now() : 0;

            BOOL ok = SetEvent(p->ev_a);
            DWORD r = WaitForSingleObject(p->ev_b, INFINITE);

            if (samp) w->samples[w->nsamp++] = (rdtsc_now() - s0) / 2u; /* 1-way wake latency */
            if (!ok || r != WAIT_OBJECT_0)
                CHECK(0, "ping failed ok=%d r=%lu", ok, (unsigned long)r);
        }
    } else {
        for (uint32_t i = 0; i < w->iters; i++) {
            DWORD r = WaitForSingleObject(p->ev_a, INFINITE);
            InterlockedIncrement(&p->seq);
            BOOL ok = SetEvent(p->ev_b);
            if (r != WAIT_OBJECT_0 || !ok)
                CHECK(0, "pong failed r=%lu ok=%d", (unsigned long)r, ok);
        }
    }
}

static void run_pingpong(int npairs, uint32_t roundtrips)
{
    PingPongCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.npairs = npairs;
    for (int i = 0; i < npairs; i++) {
        ctx.pairs[i].ev_a = CreateEventW(NULL, FALSE, FALSE, NULL);
        ctx.pairs[i].ev_b = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(ctx.pairs[i].ev_a && ctx.pairs[i].ev_b, "pingpong CreateEventW");
    }

    /* Count 1-way wakes: 2 wakes per round-trip per pair. */
    run_storm("sync_event_pingpong", npairs * 2, roundtrips,
              (uint64_t)npairs * roundtrips * 2u, fn_event_pingpong, &ctx, NULL);

    for (int i = 0; i < npairs; i++) {
        CHECK(ctx.pairs[i].seq == (LONG)roundtrips,
              "pingpong pair %d seq=%ld expected=%u", i, (long)ctx.pairs[i].seq, roundtrips);
        CloseHandle(ctx.pairs[i].ev_a);
        CloseHandle(ctx.pairs[i].ev_b);
    }
}

static void storm_event_pingpong(void)
{
    run_pingpong(1, 25000);
    run_pingpong(4, 15000);
}

/* ---- 3. sync_wfmo_64 ---- */
static void fn_wfmo_64(StormWorker *w)
{
    HANDLE handles[64];
    for (int i = 0; i < 64; i++) {
        handles[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(handles[i] != NULL, "wfmo64 CreateEventW %d", i);
    }
    CHECK(WaitForMultipleObjects(64, handles, FALSE, 0) == WAIT_TIMEOUT, "wfmo64 all nonsignaled");
    CHECK(SetEvent(handles[63]) != 0, "wfmo64 SetEvent(63)");

    for (uint32_t i = 0; i < w->iters; i++) {
        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;

        DWORD r = WaitForMultipleObjects(64, handles, FALSE, 0);

        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
        if (r != WAIT_OBJECT_0 + 63u)
            CHECK(0, "wfmo64 expected WAIT_OBJECT_0+63 got %lu", (unsigned long)r);
    }

    for (int i = 0; i < 64; i++)
        CloseHandle(handles[i]);
}

static void storm_wfmo_64(void)
{
    run_storm("sync_wfmo_64", 1, 40000, 40000u, fn_wfmo_64, NULL, NULL);
    run_storm("sync_wfmo_64", 8, 40000, 40000u * 8u, fn_wfmo_64, NULL, NULL);
}

/* ---- 4. sync_mutex_sem ---- */
typedef struct {
    HANDLE mtx;
    HANDLE sem;
    uint64_t counter;
} MutexSemShared;

static void fn_mutex_sem_uncont(StormWorker *w)
{
    HANDLE mtx = CreateMutexW(NULL, FALSE, NULL);
    HANDLE sem = CreateSemaphoreW(NULL, 0, 16, NULL);
    CHECK(mtx && sem, "CreateMutex/Semaphore uncont");

    uint64_t local = 0;
    for (uint32_t i = 0; i < w->iters; i++) {
        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;

        DWORD r1 = WaitForSingleObject(mtx, INFINITE);
        local++;
        BOOL ok1 = ReleaseMutex(mtx);
        LONG prev = -1;
        BOOL ok2 = ReleaseSemaphore(sem, 1, &prev);
        DWORD r2 = WaitForSingleObject(sem, INFINITE);

        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
        if (r1 != WAIT_OBJECT_0 || !ok1 || !ok2 || prev != 0 || r2 != WAIT_OBJECT_0)
            CHECK(0, "mutex_sem_uncont r1=%lu ok1=%d ok2=%d prev=%ld r2=%lu",
                  (unsigned long)r1, ok1, ok2, (long)prev, (unsigned long)r2);
    }

    CHECK(local == w->iters, "mutex_sem_uncont local=%llu", (unsigned long long)local);
    CHECK(WaitForSingleObject(sem, 0) == WAIT_TIMEOUT, "sem empty after uncont");
    CloseHandle(mtx);
    CloseHandle(sem);
}

static void fn_mutex_sem_cont(StormWorker *w)
{
    MutexSemShared *s = (MutexSemShared *)w->gate->shared;
    for (uint32_t i = 0; i < w->iters; i++) {
        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;

        DWORD r1 = WaitForSingleObject(s->mtx, INFINITE);
        s->counter++;
        BOOL ok1 = ReleaseMutex(s->mtx);
        BOOL ok2 = ReleaseSemaphore(s->sem, 1, NULL);
        DWORD r2 = WaitForSingleObject(s->sem, INFINITE);

        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
        if (r1 != WAIT_OBJECT_0 || !ok1 || !ok2 || r2 != WAIT_OBJECT_0)
            CHECK(0, "mutex_sem_cont r1=%lu ok1=%d ok2=%d r2=%lu",
                  (unsigned long)r1, ok1, ok2, (unsigned long)r2);
    }
}

static void storm_mutex_sem(void)
{
    run_storm("sync_mutex_sem_uncont", 1, 200000, 200000u, fn_mutex_sem_uncont, NULL, NULL);
    run_storm("sync_mutex_sem_uncont", 8, 150000, 150000u * 8u, fn_mutex_sem_uncont, NULL, NULL);

    MutexSemShared sh;
    memset(&sh, 0, sizeof(sh));
    sh.mtx = CreateMutexW(NULL, FALSE, NULL);
    sh.sem = CreateSemaphoreW(NULL, 0, 1000000, NULL);
    CHECK(sh.mtx && sh.sem, "CreateMutex/Semaphore cont");

    const uint32_t iters_c = 5000;
    run_storm("sync_mutex_sem_cont", 8, iters_c, (uint64_t)iters_c * 8u, fn_mutex_sem_cont, &sh, NULL);
    CHECK(sh.counter == (uint64_t)iters_c * 8u, "mutex_sem_cont counter=%llu", (unsigned long long)sh.counter);
    CHECK(WaitForSingleObject(sh.sem, 0) == WAIT_TIMEOUT, "sem empty after cont");
    CloseHandle(sh.mtx);
    CloseHandle(sh.sem);
}

/* ---- 5. sync_srw_cs ---- */
typedef struct {
    SRWLOCK srw;
    CRITICAL_SECTION cs;
    uint64_t val_a;
    uint64_t val_b;
    uint64_t counter;
} SrwCsShared;

static void fn_srw_shared(StormWorker *w)
{
    SrwCsShared *s = (SrwCsShared *)w->gate->shared;
    uint64_t sink = 0;
    for (uint32_t i = 0; i < w->iters; i++) {
        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;

        if ((i & 255u) == 0u) {
            AcquireSRWLockExclusive(&s->srw);
            s->val_a++;
            s->val_b++;
            ReleaseSRWLockExclusive(&s->srw);
        } else {
            AcquireSRWLockShared(&s->srw);
            uint64_t a = s->val_a;
            uint64_t b = s->val_b;
            ReleaseSRWLockShared(&s->srw);
            if (a != b)
                CHECK(0, "srw_shared torn read a=%llu b=%llu", (unsigned long long)a, (unsigned long long)b);
            sink += a;
        }

        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
    }
    w->sum_a = sink;
}

static void fn_srw_excl(StormWorker *w)
{
    SrwCsShared *s = (SrwCsShared *)w->gate->shared;
    for (uint32_t i = 0; i < w->iters; i++) {
        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;

        AcquireSRWLockExclusive(&s->srw);
        s->counter++;
        ReleaseSRWLockExclusive(&s->srw);

        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
    }
}

static void fn_cs(StormWorker *w)
{
    SrwCsShared *s = (SrwCsShared *)w->gate->shared;
    for (uint32_t i = 0; i < w->iters; i++) {
        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;

        EnterCriticalSection(&s->cs);
        s->counter++;
        LeaveCriticalSection(&s->cs);

        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
    }
}

static void storm_srw_cs(void)
{
    SrwCsShared sh;
    const uint32_t iters_sh1 = 524288;
    const uint32_t iters_sh8 = 131072;
    const uint32_t iters_ex1 = 500000;
    const uint32_t iters_ex8 = 50000;

    memset(&sh, 0, sizeof(sh));
    InitializeSRWLock(&sh.srw);
    run_storm("sync_srw_shared", 1, iters_sh1, (uint64_t)iters_sh1, fn_srw_shared, &sh, NULL);
    CHECK(sh.val_a == sh.val_b && sh.val_a == (iters_sh1 / 256u),
          "srw_shared 1T writes=%llu", (unsigned long long)sh.val_a);

    memset(&sh, 0, sizeof(sh));
    InitializeSRWLock(&sh.srw);
    run_storm("sync_srw_shared", 8, iters_sh8, (uint64_t)iters_sh8 * 8u, fn_srw_shared, &sh, NULL);
    CHECK(sh.val_a == sh.val_b && sh.val_a == (uint64_t)(iters_sh8 / 256u) * 8u,
          "srw_shared 8T writes=%llu", (unsigned long long)sh.val_a);

    memset(&sh, 0, sizeof(sh));
    InitializeSRWLock(&sh.srw);
    run_storm("sync_srw_excl", 1, iters_ex1, (uint64_t)iters_ex1, fn_srw_excl, &sh, NULL);
    CHECK(sh.counter == iters_ex1, "srw_excl 1T counter=%llu", (unsigned long long)sh.counter);

    memset(&sh, 0, sizeof(sh));
    InitializeSRWLock(&sh.srw);
    run_storm("sync_srw_excl", 8, iters_ex8, (uint64_t)iters_ex8 * 8u, fn_srw_excl, &sh, NULL);
    CHECK(sh.counter == (uint64_t)iters_ex8 * 8u, "srw_excl 8T counter=%llu", (unsigned long long)sh.counter);

    memset(&sh, 0, sizeof(sh));
    InitializeCriticalSection(&sh.cs);
    run_storm("sync_cs", 1, iters_ex1, (uint64_t)iters_ex1, fn_cs, &sh, NULL);
    CHECK(sh.counter == iters_ex1, "cs 1T counter=%llu", (unsigned long long)sh.counter);
    DeleteCriticalSection(&sh.cs);

    memset(&sh, 0, sizeof(sh));
    InitializeCriticalSection(&sh.cs);
    run_storm("sync_cs", 8, iters_ex8, (uint64_t)iters_ex8 * 8u, fn_cs, &sh, NULL);
    CHECK(sh.counter == (uint64_t)iters_ex8 * 8u, "cs 8T counter=%llu", (unsigned long long)sh.counter);
    DeleteCriticalSection(&sh.cs);
}

/* ---- 6. sync_iocp ---- */
static void fn_iocp(StormWorker *w)
{
    HANDLE iocp = *(HANDLE *)w->gate->shared;
    uint64_t post_b = 0, post_k = 0, post_o = 0;
    uint64_t got_b = 0, got_k = 0, got_o = 0;

    for (uint32_t i = 0; i < w->iters; i++) {
        DWORD bytes = 0x1000u + ((DWORD)w->tid << 4) + (i & 0xFu);
        ULONG_PTR key = (ULONG_PTR)(0xCAFE0000u + (uint32_t)w->tid);
        LPOVERLAPPED ov = (LPOVERLAPPED)(uintptr_t)(0x10000u + ((i & 0xFFu) << 3));

        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;

        BOOL ok1 = PostQueuedCompletionStatus(iocp, bytes, key, ov);
        DWORD rb = 0;
        ULONG_PTR rk = 0;
        LPOVERLAPPED rov = NULL;
        BOOL ok2 = GetQueuedCompletionStatus(iocp, &rb, &rk, &rov, INFINITE);

        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
        if (!ok1 || !ok2)
            CHECK(0, "iocp failed ok1=%d ok2=%d", ok1, ok2);

        post_b += bytes;
        post_k += (uint64_t)key;
        post_o += (uint64_t)(uintptr_t)ov;
        got_b += rb;
        got_k += (uint64_t)rk;
        got_o += (uint64_t)(uintptr_t)rov;
    }

    w->exp_a = post_b; w->exp_b = post_k; w->exp_c = post_o;
    w->sum_a = got_b;  w->sum_b = got_k;  w->sum_c = got_o;
}

static void run_iocp(int nthreads, uint32_t iters)
{
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort");

    static StormWorker workers[MAX_THREADS];
    run_storm("sync_iocp", nthreads, iters, (uint64_t)iters * (uint64_t)nthreads, fn_iocp, &iocp, workers);

    uint64_t eb = 0, ek = 0, eo = 0, gb = 0, gk = 0, go = 0;
    for (int i = 0; i < nthreads; i++) {
        eb += workers[i].exp_a; ek += workers[i].exp_b; eo += workers[i].exp_c;
        gb += workers[i].sum_a; gk += workers[i].sum_b; go += workers[i].sum_c;
    }
    CHECK(eb == gb && ek == gk && eo == go,
          "iocp %dT checksum mismatch b=%llu/%llu k=%llu/%llu o=%llu/%llu",
          nthreads, (unsigned long long)gb, (unsigned long long)eb,
          (unsigned long long)gk, (unsigned long long)ek,
          (unsigned long long)go, (unsigned long long)eo);

    DWORD rb = 0; ULONG_PTR rk = 0; LPOVERLAPPED rov = NULL;
    SetLastError(0);
    BOOL extra = GetQueuedCompletionStatus(iocp, &rb, &rk, &rov, 0);
    CHECK(!extra && GetLastError() == WAIT_TIMEOUT, "iocp drained after %dT", nthreads);
    CloseHandle(iocp);
}

static void storm_iocp(void)
{
    run_iocp(1, 200000);
    run_iocp(8, 25000);
}

/* ---- 7. handle_dup_close ---- */
static void fn_dup_close(StormWorker *w)
{
    HANDLE base = *(HANDLE *)w->gate->shared;
    HANDLE self = GetCurrentProcess();

    for (uint32_t i = 0; i < w->iters; i++) {
        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;

        HANDLE dup = NULL;
        BOOL ok1 = DuplicateHandle(self, base, self, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
        BOOL ok2 = ok1 ? CloseHandle(dup) : FALSE;

        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
        if (!ok1 || !dup || dup == base || !ok2)
            CHECK(0, "dup_close failed ok1=%d dup=%p ok2=%d", ok1, dup, ok2);
    }
}

static void storm_dup_close(void)
{
    HANDLE base = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(base != NULL, "dup_close CreateEventW");

    run_storm("handle_dup_close", 1, 30000, 30000u, fn_dup_close, &base, NULL);
    run_storm("handle_dup_close", 8, 20000, 20000u * 8u, fn_dup_close, &base, NULL);

    CHECK(WaitForSingleObject(base, 0) == WAIT_OBJECT_0, "base handle valid after dup_close storm");
    CloseHandle(base);
}

/* ---- 8. nt_query_info ---- */
typedef LONG (NTAPI *pNtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *pNtQueryInformationThread_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *pNtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);

typedef struct {
    LONG ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} MyPBI;
_Static_assert(sizeof(MyPBI) == sizeof(void *) * 6, "PROCESS_BASIC_INFORMATION size");

typedef struct {
    LONG ExitStatus;
    PVOID TebBaseAddress;
    ULONG_PTR UniqueProcess;
    ULONG_PTR UniqueThread;
    ULONG_PTR AffinityMask;
    LONG Priority;
    LONG BasePriority;
} MyTBI;
_Static_assert(sizeof(MyTBI) == (sizeof(void *) == 8 ? 48 : 28), "THREAD_BASIC_INFORMATION size");

typedef struct {
    int64_t BootTime;
    int64_t CurrentTime;
    int64_t TimeZoneBias;
    ULONG TimeZoneId;
    ULONG Reserved;
    uint64_t BootTimeBias;
    uint64_t SleepTimeBias;
} MyTOD;
_Static_assert(sizeof(MyTOD) == 48, "SYSTEM_TIMEOFDAY_INFORMATION size");

typedef struct {
    pNtQueryInformationProcess_t qip;
    pNtQueryInformationThread_t qit;
    pNtQuerySystemInformation_t qsi;
    DWORD pid;
} NtQueryCtx;

static void fn_nt_query_info(StormWorker *w)
{
    NtQueryCtx *ctx = (NtQueryCtx *)w->gate->shared;
    HANDLE cur_proc = GetCurrentProcess();
    HANDLE cur_thr = GetCurrentThread();
    DWORD tid = GetCurrentThreadId();
    uint64_t sink = 0;

    for (uint32_t i = 0; i < w->iters; i++) {
        ULONG_PTR dbg_port = 0xDEADBEEFu;
        MyPBI pbi;
        MyTBI tbi;
        MyTOD tod;
        ULONG r1 = 0, r2 = 0, r3 = 0, r4 = 0;

        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;

        LONG st1 = ctx->qip(cur_proc, 7u /* ProcessDebugPort */, &dbg_port, sizeof(dbg_port), &r1);
        LONG st2 = ctx->qip(cur_proc, 0u /* ProcessBasicInformation */, &pbi, sizeof(pbi), &r2);
        LONG st3 = ctx->qit(cur_thr, 0u /* ThreadBasicInformation */, &tbi, sizeof(tbi), &r3);
        LONG st4 = ctx->qsi(3u /* SystemTimeOfDayInformation */, &tod, sizeof(tod), &r4);

        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;

        if (st1 != 0 || dbg_port != 0 || r1 != sizeof(dbg_port) ||
            st2 != 0 || pbi.PebBaseAddress == NULL || pbi.UniqueProcessId != (ULONG_PTR)ctx->pid ||
            st3 != 0 || tbi.TebBaseAddress == NULL || tbi.UniqueThread != (ULONG_PTR)tid ||
            st4 != 0 || tod.CurrentTime <= 0 || tod.BootTime <= 0 || tod.CurrentTime < tod.BootTime) {
            CHECK(0, "nt_query_info failed st=%08lx/%08lx/%08lx/%08lx",
                  (unsigned long)st1, (unsigned long)st2, (unsigned long)st3, (unsigned long)st4);
        }
        sink += (uint64_t)tod.CurrentTime ^ (uint64_t)(uintptr_t)pbi.PebBaseAddress ^ (uint64_t)(uintptr_t)tbi.TebBaseAddress;
    }
    w->sum_a = sink;
}

static void storm_nt_query_info(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleW(ntdll)");

    NtQueryCtx ctx;
    ctx.qip = (pNtQueryInformationProcess_t)(void *)GetProcAddress(ntdll, "NtQueryInformationProcess");
    ctx.qit = (pNtQueryInformationThread_t)(void *)GetProcAddress(ntdll, "NtQueryInformationThread");
    ctx.qsi = (pNtQuerySystemInformation_t)(void *)GetProcAddress(ntdll, "NtQuerySystemInformation");
    ctx.pid = GetCurrentProcessId();
    CHECK(ctx.qip && ctx.qit && ctx.qsi, "resolve NtQuery*");

    run_storm("nt_query_info", 1, 30000, 30000u, fn_nt_query_info, &ctx, NULL);
    run_storm("nt_query_info", 8, 20000, 20000u * 8u, fn_nt_query_info, &ctx, NULL);
}

/* ---- 9. clock_qpc_gtc ---- */
typedef VOID (WINAPI *pGetSystemTimePreciseAsFileTime_t)(LPFILETIME);

static void fn_clock_qpc_gtc(StormWorker *w)
{
    pGetSystemTimePreciseAsFileTime_t pGSTP = (pGetSystemTimePreciseAsFileTime_t)w->gate->shared;
    int64_t prev_q = 0;
    ULONGLONG prev_g = 0;
    uint64_t prev_ft = 0;
    uint64_t sink = 0;

    for (uint32_t i = 0; i < w->iters; i++) {
        LARGE_INTEGER q;
        FILETIME ft;

        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;

        BOOL ok = QueryPerformanceCounter(&q);
        ULONGLONG g = GetTickCount64();
        pGSTP(&ft);

        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;

        uint64_t ft64 = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
        if (!ok || q.QuadPart < prev_q || g < prev_g || ft64 == 0 || ft64 < prev_ft) {
            CHECK(0, "clock non-monotonic q=%lld/%lld g=%llu/%llu ft=%llu/%llu",
                  (long long)q.QuadPart, (long long)prev_q,
                  (unsigned long long)g, (unsigned long long)prev_g,
                  (unsigned long long)ft64, (unsigned long long)prev_ft);
        }
        prev_q = q.QuadPart;
        prev_g = g;
        prev_ft = ft64;
        sink += (uint64_t)q.QuadPart ^ g ^ ft64;
    }
    w->sum_a = sink;
}

static void storm_clock_qpc_gtc(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    pGetSystemTimePreciseAsFileTime_t pGSTP =
        (pGetSystemTimePreciseAsFileTime_t)(void *)GetProcAddress(k32, "GetSystemTimePreciseAsFileTime");
    CHECK(pGSTP != NULL, "resolve GetSystemTimePreciseAsFileTime");

    const uint32_t iters = 300000;
    run_storm("clock_qpc_gtc", 1, iters, (uint64_t)iters, fn_clock_qpc_gtc, (void *)pGSTP, NULL);
    run_storm("clock_qpc_gtc", 8, iters, (uint64_t)iters * 8u, fn_clock_qpc_gtc, (void *)pGSTP, NULL);
}

int main(void)
{
    int64_t suite_t0;
    calibrate_tsc();
    suite_t0 = qpc_now();

    storm_event_uncontended();
    storm_event_pingpong();
    storm_wfmo_64();
    storm_mutex_sem();
    storm_srw_cs();
    storm_iocp();
    storm_dup_close();
    storm_nt_query_info();
    storm_clock_qpc_gtc();

    double total_ms = (double)(qpc_now() - suite_t0) * 1e3 / (double)g_qpc_freq;
    printf("SUITE_WALL_MS %.2f\n", total_ms);
    if (g_fail != 0) {
        fprintf(stderr, "TEST_PERF_STORM_SYNC_IPC_1440 FAILED (%ld errors)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_PERF_STORM_SYNC_IPC_1440 OK\n");
    return 0;
}
