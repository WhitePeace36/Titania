/* Performance Storm Benchmark Suite 5 (Threadpool, Threads, Timers, Input, Toolhelp, Crypto, NLS & anti-cheat scan).
 * Measures 1T and 8T throughput + p50/p99 latency with strict correctness assertions.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <bcrypt.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <xinput.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_THREADS 8
#define MAX_SAMPLES 4096 /* p99 of the 1-worker ac_scan runs needs more than Suite 2's 512 */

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

typedef struct { double p50_ns, p99_ns; } StormResult;

static StormResult run_storm(const char *name, int nthreads, uint32_t iters, uint64_t total_ops,
                             StormFn fn, void *shared)
{
    StormGate gate;
    memset(&gate, 0, sizeof(gate));
    gate.nthreads = nthreads;
    gate.fn = fn;
    gate.shared = shared;

    static StormWorker workers[MAX_THREADS];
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
    return (StormResult){ p50_ns, p99_ns };
}

/* Every worker loop: time one op out of mask+1 */
#define SAMPLE_BEGIN(w, i) \
    int samp = (((i) & (w)->mask) == 0 && (w)->nsamp < MAX_SAMPLES); \
    uint64_t s0 = samp ? rdtsc_now() : 0
#define SAMPLE_END(w, div) do { \
    if (samp) (w)->samples[(w)->nsamp++] = (rdtsc_now() - s0) / (div); \
} while (0)

static void storm_1t_8t(const char *name, uint32_t iters1, uint32_t iters8, uint32_t ops_per_iter,
                        StormFn fn, void *shared)
{
    run_storm(name, 1, iters1, (uint64_t)iters1 * ops_per_iter, fn, shared);
    run_storm(name, 8, iters8, (uint64_t)iters8 * ops_per_iter * 8u, fn, shared);
}

/* ---- 1. tp_submit_work / 2. tp_try_submit: one iteration = TP_BATCH callbacks; latency is per callback ---- */
#define TP_BATCH 64

typedef struct __attribute__((aligned(64))) {
    volatile LONG count;
    HANDLE drained;
} TpCtx;

static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID param, PTP_WORK work)
{
    (void)inst; (void)work;
    InterlockedIncrement(&((TpCtx *)param)->count);
}

static void fn_tp_submit_work(StormWorker *w)
{
    TpCtx ctx = { 0, NULL };
    PTP_WORK work = CreateThreadpoolWork(tp_work_cb, &ctx, NULL);
    CHECK(work != NULL, "CreateThreadpoolWork");
    if (!work) return;

    for (uint32_t i = 0; i < w->iters; i++) {
        SAMPLE_BEGIN(w, i);
        for (int k = 0; k < TP_BATCH; k++)
            SubmitThreadpoolWork(work);
        WaitForThreadpoolWorkCallbacks(work, FALSE);
        SAMPLE_END(w, TP_BATCH);

        LONG got = InterlockedCompareExchange(&ctx.count, 0, 0);
        if (got != (LONG)((i + 1) * TP_BATCH))
            CHECK(0, "tp_submit_work count=%ld expected=%u", (long)got, (i + 1) * TP_BATCH);
    }
    CloseThreadpoolWork(work);
}

static VOID CALLBACK tp_simple_cb(PTP_CALLBACK_INSTANCE inst, PVOID param)
{
    TpCtx *ctx = (TpCtx *)param;
    (void)inst;
    if (InterlockedIncrement(&ctx->count) % TP_BATCH == 0 && !SetEvent(ctx->drained))
        CHECK(0, "tp_try_submit SetEvent");
}

static void fn_tp_try_submit(StormWorker *w)
{
    TpCtx ctx = { 0, CreateEventW(NULL, FALSE, FALSE, NULL) };
    CHECK(ctx.drained != NULL, "tp_try_submit CreateEventW");

    for (uint32_t i = 0; i < w->iters; i++) {
        int submitted = 0;
        SAMPLE_BEGIN(w, i);
        for (int k = 0; k < TP_BATCH; k++)
            submitted += TrySubmitThreadpoolCallback(tp_simple_cb, &ctx, NULL) != 0;
        DWORD r = WaitForSingleObject(ctx.drained, 10000);
        SAMPLE_END(w, TP_BATCH);

        LONG got = InterlockedCompareExchange(&ctx.count, 0, 0);
        if (submitted != TP_BATCH || r != WAIT_OBJECT_0 || got != (LONG)((i + 1) * TP_BATCH)) {
            /* callbacks may still hold &ctx: this stack frame must not go away under them */
            fprintf(stderr, "FATAL tp_try_submit submitted=%d r=%lu count=%ld expected=%u\n",
                    submitted, (unsigned long)r, (long)got, (i + 1) * TP_BATCH);
            ExitProcess(1);
        }
    }
    CloseHandle(ctx.drained);
}

/* ---- 3. thread_churn ---- */
static DWORD WINAPI churn_proc(LPVOID param)
{
    return (DWORD)(uintptr_t)param ^ 0x5A5A0000u;
}

static void fn_thread_churn(StormWorker *w)
{
    for (uint32_t i = 0; i < w->iters; i++) {
        uint32_t arg = ((uint32_t)w->tid << 16) | i;
        DWORD code = 0;
        SAMPLE_BEGIN(w, i);
        HANDLE t = CreateThread(NULL, 64 * 1024, churn_proc, (LPVOID)(uintptr_t)arg,
                                STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        DWORD r = t ? WaitForSingleObject(t, 10000) : WAIT_FAILED;
        BOOL ok1 = t && GetExitCodeThread(t, &code);
        BOOL ok2 = t && CloseHandle(t);
        SAMPLE_END(w, 1);
        if (r != WAIT_OBJECT_0 || !ok1 || !ok2 || code != (arg ^ 0x5A5A0000u))
            CHECK(0, "thread_churn t=%p r=%lu code=%08lx arg=%08x", t, (unsigned long)r, (unsigned long)code, arg);
    }
}

/* ---- 4. yield_sleep0 / 6. clock_nt ---- */
typedef LONG (NTAPI *pNtDelayExecution_t)(BOOLEAN, const LARGE_INTEGER *);
typedef LONG (NTAPI *pNtQuerySystemTime_t)(PLARGE_INTEGER);
typedef LONG (NTAPI *pNtQueryPerformanceCounter_t)(PLARGE_INTEGER, PLARGE_INTEGER);

static pNtDelayExecution_t pNtDelayExecution;
static pNtQuerySystemTime_t pNtQuerySystemTime;
static pNtQueryPerformanceCounter_t pNtQueryPerformanceCounter;

static void fn_yield_sleep0(StormWorker *w)
{
    const LARGE_INTEGER zero = { .QuadPart = 0 };
    for (uint32_t i = 0; i < w->iters; i++) {
        SAMPLE_BEGIN(w, i);
        SwitchToThread();
        Sleep(0);
        LONG st = pNtDelayExecution(FALSE, &zero);
        SAMPLE_END(w, 1);
        if (st != 0 && st != 0x40000024 /* STATUS_NO_YIELD_PERFORMED */)
            CHECK(0, "NtDelayExecution(0) st=%08lx", (unsigned long)st);
    }
}

static void fn_clock_nt(StormWorker *w)
{
    int64_t prev_q = 0;
    DWORD prev_t = timeGetTime();
    for (uint32_t i = 0; i < w->iters; i++) {
        LARGE_INTEGER st = { .QuadPart = 0 }, q = { .QuadPart = 0 }, f = { .QuadPart = 0 };
        SAMPLE_BEGIN(w, i);
        LONG r1 = pNtQuerySystemTime(&st);
        DWORD t = timeGetTime();
        LONG r2 = pNtQueryPerformanceCounter(&q, &f);
        SAMPLE_END(w, 1);
        /* system time may be stepped by the host clock; timeGetTime wraps, so compare its difference */
        if (r1 != 0 || st.QuadPart <= 0 || (LONG)(t - prev_t) < 0 ||
            r2 != 0 || q.QuadPart < prev_q || q.QuadPart <= 0 || f.QuadPart != g_qpc_freq)
            CHECK(0, "clock_nt r=%08lx/%08lx st=%lld t=%lu/%lu q=%lld/%lld f=%lld",
                  (unsigned long)r1, (unsigned long)r2, (long long)st.QuadPart,
                  (unsigned long)t, (unsigned long)prev_t,
                  (long long)q.QuadPart, (long long)prev_q, (long long)f.QuadPart);
        prev_q = q.QuadPart;
        prev_t = t;
    }
}

/* ---- 5. timer_waitable ---- */
static void fn_timer_waitable(StormWorker *w)
{
    const LARGE_INTEGER due = { .QuadPart = -1 }; /* 100 ns from now */
    for (uint32_t i = 0; i < w->iters; i++) {
        SAMPLE_BEGIN(w, i);
        HANDLE t = CreateWaitableTimerW(NULL, FALSE, NULL);
        BOOL ok1 = t && SetWaitableTimer(t, &due, 0, NULL, NULL, FALSE);
        DWORD r = ok1 ? WaitForSingleObject(t, 10000) : WAIT_FAILED;
        BOOL ok2 = t && CloseHandle(t);
        SAMPLE_END(w, 1);
        if (!ok1 || r != WAIT_OBJECT_0 || !ok2)
            CHECK(0, "timer_waitable t=%p set=%d r=%lu close=%d", t, ok1, (unsigned long)r, ok2);
    }
}

/* ---- 7. input_kbd_xinput ---- */
static void fn_input_kbd_xinput(StormWorker *w)
{
    for (uint32_t i = 0; i < w->iters; i++) {
        BYTE keys[256];
        XINPUT_STATE xs;
        int bad = 0;
        keys[0] = keys[255] = 0x55; /* no key state has these bits: proves the whole array is written */
        SAMPLE_BEGIN(w, i);
        BOOL ok = GetKeyboardState(keys);
        for (DWORD pad = 0; pad < 4; pad++) {
            DWORD r = XInputGetState(pad, &xs);
            bad += r != ERROR_DEVICE_NOT_CONNECTED && r != ERROR_SUCCESS; /* the host may have a pad */
        }
        SAMPLE_END(w, 1);
        if (!ok || keys[0] == 0x55 || keys[255] == 0x55 || bad)
            CHECK(0, "input_kbd_xinput ok=%d keys=%02x/%02x bad_pads=%d", ok, keys[0], keys[255], bad);
    }
}

/* ---- 8. th32_module / th32_thread ---- */
static int walk_modules(void)
{
    HMODULE self = GetModuleHandleW(NULL);
    MODULEENTRY32W me = { .dwSize = sizeof(me) };
    int found = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return 0;
    for (BOOL ok = Module32FirstW(snap, &me); ok; ok = Module32NextW(snap, &me))
        found += me.hModule == self;
    int ended = GetLastError() == ERROR_NO_MORE_FILES;
    return CloseHandle(snap) && ended && found == 1;
}

static int walk_threads(void)
{
    DWORD pid = GetCurrentProcessId(), tid = GetCurrentThreadId();
    THREADENTRY32 te = { .dwSize = sizeof(te) };
    int found = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te))
        found += te.th32OwnerProcessID == pid && te.th32ThreadID == tid;
    int ended = GetLastError() == ERROR_NO_MORE_FILES;
    return CloseHandle(snap) && ended && found == 1;
}

static void fn_th32_module(StormWorker *w)
{
    for (uint32_t i = 0; i < w->iters; i++) {
        SAMPLE_BEGIN(w, i);
        int ok = walk_modules();
        SAMPLE_END(w, 1);
        if (!ok) CHECK(0, "th32_module: own module not found exactly once");
    }
}

static void fn_th32_thread(StormWorker *w)
{
    for (uint32_t i = 0; i < w->iters; i++) {
        SAMPLE_BEGIN(w, i);
        int ok = walk_threads();
        SAMPLE_END(w, 1);
        if (!ok) CHECK(0, "th32_thread: own TID not found exactly once");
    }
}

/* ---- 9. capture_bt: 8 frames of this program, kept apart by noipa and the asm after each call (no tail call) ---- */
#define BT_FRAME(name, callee) \
    static __attribute__((noipa)) USHORT name(void **frames) \
    { \
        USHORT n = callee; \
        __asm__ volatile("" : "+r"(n)); \
        return n; \
    }
BT_FRAME(bt_frame1, RtlCaptureStackBackTrace(0, 32, frames, NULL))
BT_FRAME(bt_frame2, bt_frame1(frames))
BT_FRAME(bt_frame3, bt_frame2(frames))
BT_FRAME(bt_frame4, bt_frame3(frames))
BT_FRAME(bt_frame5, bt_frame4(frames))
BT_FRAME(bt_frame6, bt_frame5(frames))
BT_FRAME(bt_frame7, bt_frame6(frames))
BT_FRAME(bt_frame8, bt_frame7(frames))

/* x64 unwinds by .pdata; i386 follows EBP, which -O2 code does not keep */
#define BT_MIN (sizeof(void *) == 8 ? 8 : 1)

static uintptr_t g_img_lo, g_img_hi;

static int backtrace_ok(void)
{
    void *frames[32];
    USHORT n = bt_frame8(frames);
    if (n < BT_MIN) return 0;
    for (int k = 0; k < BT_MIN; k++)
        if ((uintptr_t)frames[k] < g_img_lo || (uintptr_t)frames[k] >= g_img_hi) return 0;
    return 1;
}

static void fn_capture_bt(StormWorker *w)
{
    for (uint32_t i = 0; i < w->iters; i++) {
        SAMPLE_BEGIN(w, i);
        int ok = backtrace_ok();
        SAMPLE_END(w, 1);
        if (!ok) CHECK(0, "capture_bt: fewer than %d frames in this image", (int)BT_MIN);
    }
}

/* ---- 10. bcrypt_rng / bcrypt_sha256 ---- */
static void fn_bcrypt_rng(StormWorker *w)
{
    UCHAR buf[2][32] = { { 0 } };
    for (uint32_t i = 0; i < w->iters; i++) {
        SAMPLE_BEGIN(w, i);
        NTSTATUS st = BCryptGenRandom(NULL, buf[i & 1], 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        SAMPLE_END(w, 1);
        if (st != 0 || memcmp(buf[0], buf[1], 32) == 0)
            CHECK(0, "bcrypt_rng st=%08lx or repeated output", (unsigned long)st);
    }
}

static UCHAR g_sha_input[4096]; /* byte i = i * 31 + 7 */
static const UCHAR g_sha_digest[32] = { /* computed with Python hashlib */
    0xd4, 0x1d, 0x43, 0x8c, 0x37, 0x91, 0x10, 0xc7, 0xf7, 0xb2, 0xc5, 0x61, 0xb1, 0xf0, 0x4f, 0x26,
    0xc1, 0xb4, 0x54, 0x91, 0x10, 0x79, 0x1f, 0x8e, 0x02, 0x2f, 0x48, 0x97, 0x42, 0x80, 0xc1, 0x3e,
};

static void fn_bcrypt_sha256(StormWorker *w)
{
    BCRYPT_ALG_HANDLE alg = (BCRYPT_ALG_HANDLE)w->gate->shared;
    for (uint32_t i = 0; i < w->iters; i++) {
        BCRYPT_HASH_HANDLE h = NULL;
        UCHAR digest[32] = { 0 };
        SAMPLE_BEGIN(w, i);
        NTSTATUS st1 = BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0);
        NTSTATUS st2 = BCryptHashData(h, g_sha_input, sizeof(g_sha_input), 0);
        NTSTATUS st3 = BCryptFinishHash(h, digest, sizeof(digest), 0);
        NTSTATUS st4 = BCryptDestroyHash(h);
        SAMPLE_END(w, 1);
        if (st1 || st2 || st3 || st4 || memcmp(digest, g_sha_digest, sizeof(digest)) != 0)
            CHECK(0, "bcrypt_sha256 st=%08lx/%08lx/%08lx/%08lx digest=%02x%02x%02x%02x...",
                  (unsigned long)st1, (unsigned long)st2, (unsigned long)st3, (unsigned long)st4,
                  digest[0], digest[1], digest[2], digest[3]);
    }
}

static void storm_bcrypt_sha256(void)
{
    BCRYPT_ALG_HANDLE alg = NULL;
    for (size_t i = 0; i < sizeof(g_sha_input); i++)
        g_sha_input[i] = (UCHAR)(i * 31u + 7u);
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0, "open SHA256");
    storm_1t_8t("bcrypt_sha256", 10000, 5000, 1, fn_bcrypt_sha256, alg);
    CHECK(BCryptCloseAlgorithmProvider(alg, 0) == 0, "close SHA256");
}

/* ---- 11. str_utf8 ---- */
static void fn_str_utf8(StormWorker *w)
{
    /* 1-, 2-, 3- and 4-byte sequences (the last a surrogate pair) */
    static const char u8[] = "C:\\Games\\Titania\\save_01.dat Gr\xC3\xBC\xC3\x9F" "e \xE6\x97\xA5\xE6\x9C\xAC \xF0\x9F\x8E\xAE end";
    static const WCHAR u16[] = L"C:\\Games\\Titania\\save_01.dat Gr\x00FC\x00DF" L"e \x65E5\x672C \xD83C\xDFAE end";
    for (uint32_t i = 0; i < w->iters; i++) {
        WCHAR wide[96];
        char back[128];
        SAMPLE_BEGIN(w, i);
        int nw = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, u8, (int)sizeof(u8), wide, 96);
        int nb = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, nw, back, (int)sizeof(back), NULL, NULL);
        SAMPLE_END(w, 1);
        if (nw != (int)(sizeof(u16) / sizeof(WCHAR)) || memcmp(wide, u16, sizeof(u16)) != 0 ||
            nb != (int)sizeof(u8) || memcmp(back, u8, sizeof(u8)) != 0)
            CHECK(0, "str_utf8 round trip nw=%d nb=%d", nw, nb);
    }
}

/* ---- 12. nls_cmp_map ---- */
static void fn_nls_cmp_map(StormWorker *w)
{
    static const WCHAR upper[] = L"TITANIA \x00C9\x00DC 1440";
    for (uint32_t i = 0; i < w->iters; i++) {
        WCHAR out[32];
        SAMPLE_BEGIN(w, i);
        int eq = CompareStringEx(L"en-US", NORM_IGNORECASE, L"Hello World", -1, L"hELLO wORLD", -1, NULL, NULL, 0);
        int lt = CompareStringEx(L"en-US", 0, L"apple", -1, L"Banana", -1, NULL, NULL, 0);
        int len = LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"Titania \x00E9\x00FC 1440", -1, out, 32, NULL, NULL, 0);
        SAMPLE_END(w, 1);
        if (eq != CSTR_EQUAL || lt != CSTR_LESS_THAN ||
            len != (int)(sizeof(upper) / sizeof(WCHAR)) || memcmp(out, upper, sizeof(upper)) != 0)
            CHECK(0, "nls_cmp_map eq=%d lt=%d len=%d", eq, lt, len);
    }
}

/* ---- 13. env_get ---- */
static const WCHAR g_env_value[] = L"storm-runtime-value-1440";

static void fn_env_get(StormWorker *w)
{
    const DWORD len = sizeof(g_env_value) / sizeof(WCHAR) - 1;
    for (uint32_t i = 0; i < w->iters; i++) {
        WCHAR buf[64];
        SAMPLE_BEGIN(w, i);
        DWORD hit = GetEnvironmentVariableW(L"TT_STORM_ENV_HIT", buf, 64);
        SetLastError(0);
        DWORD miss = GetEnvironmentVariableW(L"TT_STORM_ENV_MISS", buf + 32, 32);
        DWORD gle = GetLastError();
        SAMPLE_END(w, 1);
        if (hit != len || memcmp(buf, g_env_value, sizeof(g_env_value)) != 0 ||
            miss != 0 || gle != ERROR_ENVVAR_NOT_FOUND)
            CHECK(0, "env_get hit=%lu miss=%lu gle=%lu", (unsigned long)hit, (unsigned long)miss, (unsigned long)gle);
    }
}

/* ---- 14. ac_scan_mixed: the same hot workers alone, then against one anti-cheat-like scanner thread ---- */
#define AC_WORKERS 7
#define AC_ROUNDS 3

/* A lock per worker: the difference between the two runs is then the scanner's, not worker-vs-worker contention. */
typedef struct __attribute__((aligned(64))) {
    SRWLOCK srw;
    uint64_t counter;
} AcSlot;

typedef struct {
    AcSlot slots[AC_WORKERS];
    HMODULE k32;
} AcShared;

typedef struct {
    HANDLE ready;
    volatile LONG stop;
    volatile LONG scans;
} AcScanner;

static void fn_ac_worker(StormWorker *w)
{
    AcShared *s = (AcShared *)w->gate->shared;
    AcSlot *slot = &s->slots[w->tid];
    HANDLE heap = GetProcessHeap();
    for (uint32_t i = 0; i < w->iters; i++) {
        size_t size = 32u + (i & 31u) * 32u;
        SAMPLE_BEGIN(w, i);
        volatile BYTE *p = (volatile BYTE *)HeapAlloc(heap, 0, size);
        if (p) p[0] = p[size - 1] = (BYTE)i;
        AcquireSRWLockExclusive(&slot->srw);
        slot->counter++;
        ReleaseSRWLockExclusive(&slot->srw);
        HMODULE m = GetModuleHandleW(L"kernel32.dll");
        int intact = p && p[0] == (BYTE)i && p[size - 1] == (BYTE)i;
        BOOL freed = p && HeapFree(heap, 0, (void *)p);
        SAMPLE_END(w, 1);
        if (!intact || !freed || m != s->k32)
            CHECK(0, "ac_worker p=%p intact=%d freed=%d m=%p", (void *)p, intact, freed, (void *)m);
    }
}

static int scan_modules_psapi(void)
{
    HMODULE mods[256];
    DWORD need = 0;
    return EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &need) &&
           need >= sizeof(HMODULE) && mods[0] == GetModuleHandleW(NULL);
}

static int scan_address_space(void)
{
    uintptr_t self = (uintptr_t)GetModuleHandleW(NULL), addr = 0;
    MEMORY_BASIC_INFORMATION mbi;
    int found = 0;
    while (VirtualQueryEx(GetCurrentProcess(), (LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        found |= (uintptr_t)mbi.AllocationBase == self && mbi.Type == MEM_IMAGE;
        if (next <= addr) break; /* end of the address space */
        addr = next;
    }
    return found;
}

static DWORD WINAPI ac_scanner_proc(LPVOID param)
{
    AcScanner *sc = (AcScanner *)param;
    do {
        int m = walk_modules(), t = walk_threads(), e = scan_modules_psapi();
        int v = scan_address_space(), b = backtrace_ok();
        if (!m || !t || !e || !v || !b)
            CHECK(0, "ac_scanner modules=%d threads=%d psapi=%d vquery=%d backtrace=%d", m, t, e, v, b);
        if (InterlockedIncrement(&sc->scans) == 1)
            SetEvent(sc->ready);
    } while (!InterlockedCompareExchange(&sc->stop, 0, 0));
    return 0;
}

static StormResult run_ac_workers(const char *name, int nworkers, uint32_t iters, AcShared *sh)
{
    for (int i = 0; i < nworkers; i++)
        sh->slots[i].counter = 0;
    StormResult r = run_storm(name, nworkers, iters, (uint64_t)iters * (uint64_t)nworkers, fn_ac_worker, sh);
    for (int i = 0; i < nworkers; i++)
        CHECK(sh->slots[i].counter == iters, "%s worker %d counter=%llu", name, i,
              (unsigned long long)sh->slots[i].counter);
    return r;
}

static void keep_best(StormResult *best, StormResult r)
{
    if (best->p50_ns == 0.0 || r.p50_ns < best->p50_ns) best->p50_ns = r.p50_ns;
    if (best->p99_ns == 0.0 || r.p99_ns < best->p99_ns) best->p99_ns = r.p99_ns;
}

/* Alternating rounds, best of each side: other load on the host then hits both, not just one of them. */
static void run_ac_scan(int nworkers, uint32_t iters)
{
    static AcShared sh;
    StormResult base = { 0.0, 0.0 }, scan = { 0.0, 0.0 };
    LONG scans = 0;
    double us = 0.0;
    sh.k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(sh.k32 != NULL, "GetModuleHandleW(kernel32)");

    for (int round = 0; round < AC_ROUNDS; round++) {
        keep_best(&base, run_ac_workers("ac_scan_baseline", nworkers, iters, &sh));

        AcScanner sc = { CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
        HANDLE t = CreateThread(NULL, 0, ac_scanner_proc, &sc, 0, NULL);
        CHECK(sc.ready && t, "ac_scanner start");
        CHECK(WaitForSingleObject(sc.ready, 30000) == WAIT_OBJECT_0, "ac_scanner first scan");

        LONG scans0 = InterlockedCompareExchange(&sc.scans, 0, 0);
        int64_t q0 = qpc_now();
        keep_best(&scan, run_ac_workers("ac_scan_mixed", nworkers, iters, &sh));
        scans += InterlockedCompareExchange(&sc.scans, 0, 0) - scans0;
        us += (double)(qpc_now() - q0) * 1e6 / (double)g_qpc_freq;

        InterlockedExchange(&sc.stop, 1);
        CHECK(WaitForSingleObject(t, INFINITE) == WAIT_OBJECT_0, "ac_scanner join"); /* it uses sc on this stack */
        CloseHandle(t);
        CloseHandle(sc.ready);
    }
    CHECK(scans >= 1, "ac_scan_mixed: no scan completed while the workers ran");

    printf("AC_SCAN workers=%d base_p50_ns=%.1f scan_p50_ns=%.1f p50_x=%.2f base_p99_ns=%.1f scan_p99_ns=%.1f "
           "p99_x=%.2f scans=%ld us_scan=%.1f\n",
           nworkers, base.p50_ns, scan.p50_ns, scan.p50_ns / base.p50_ns, base.p99_ns, scan.p99_ns,
           scan.p99_ns / base.p99_ns, (long)scans, scans > 0 ? us / (double)scans : 0.0);
    fflush(stdout);
}

int main(void)
{
    int64_t suite_t0;
    calibrate_tsc();
    suite_t0 = qpc_now();

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtDelayExecution = (pNtDelayExecution_t)(void *)GetProcAddress(ntdll, "NtDelayExecution");
    pNtQuerySystemTime = (pNtQuerySystemTime_t)(void *)GetProcAddress(ntdll, "NtQuerySystemTime");
    pNtQueryPerformanceCounter =
        (pNtQueryPerformanceCounter_t)(void *)GetProcAddress(ntdll, "NtQueryPerformanceCounter");
    if (!pNtDelayExecution || !pNtQuerySystemTime || !pNtQueryPerformanceCounter) {
        fprintf(stderr, "TEST_PERF_STORM_RUNTIME_1440 FAILED (ntdll exports missing)\n");
        return 1;
    }
    MODULEINFO mi = { 0 };
    CHECK(GetModuleInformation(GetCurrentProcess(), GetModuleHandleW(NULL), &mi, sizeof(mi)), "GetModuleInformation");
    g_img_lo = (uintptr_t)mi.lpBaseOfDll;
    g_img_hi = g_img_lo + mi.SizeOfImage;
    CHECK(SetEnvironmentVariableW(L"TT_STORM_ENV_HIT", g_env_value), "SetEnvironmentVariableW");
    CHECK(SetEnvironmentVariableW(L"TT_STORM_ENV_MISS", NULL) || GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "unset TT_STORM_ENV_MISS");

    storm_1t_8t("tp_submit_work", 100, 25, TP_BATCH, fn_tp_submit_work, NULL);
    storm_1t_8t("tp_try_submit", 100, 25, TP_BATCH, fn_tp_try_submit, NULL);
    storm_1t_8t("thread_churn", 200, 50, 1, fn_thread_churn, NULL);
    storm_1t_8t("yield_sleep0", 2000, 500, 1, fn_yield_sleep0, NULL);
    storm_1t_8t("timer_waitable", 1000, 500, 1, fn_timer_waitable, NULL);
    storm_1t_8t("clock_nt", 300000, 300000, 1, fn_clock_nt, NULL);
    storm_1t_8t("input_kbd_xinput", 50000, 20000, 1, fn_input_kbd_xinput, NULL);
    storm_1t_8t("th32_module", 500, 200, 1, fn_th32_module, NULL);
    storm_1t_8t("th32_thread", 250, 50, 1, fn_th32_thread, NULL);
    storm_1t_8t("capture_bt", 30000, 20000, 1, fn_capture_bt, NULL);
    storm_1t_8t("bcrypt_rng", 20000, 10000, 1, fn_bcrypt_rng, NULL);
    storm_bcrypt_sha256();
    storm_1t_8t("str_utf8", 200000, 100000, 1, fn_str_utf8, NULL);
    storm_1t_8t("nls_cmp_map", 100000, 50000, 1, fn_nls_cmp_map, NULL);
    storm_1t_8t("env_get", 5000, 2500, 1, fn_env_get, NULL);
    run_ac_scan(1, 65536);
    run_ac_scan(AC_WORKERS, 65536);

    double total_ms = (double)(qpc_now() - suite_t0) * 1e3 / (double)g_qpc_freq;
    printf("SUITE_WALL_MS %.2f\n", total_ms);
    if (g_fail != 0) {
        fprintf(stderr, "TEST_PERF_STORM_RUNTIME_1440 FAILED (%ld errors)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_PERF_STORM_RUNTIME_1440 OK\n");
    return 0;
}
