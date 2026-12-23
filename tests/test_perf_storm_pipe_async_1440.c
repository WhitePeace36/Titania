/* Performance Storm: named pipes, overlapped I/O & IOCP (1T/8T), with strict payload/OVERLAPPED checks, plus the
 * wake-up edge cases of a blocked pipe read (two readers, FlushFileBuffers, oversized writes, cancel, close).
 * With TITANIA_IO_URING=always every overlapped file read goes through the ring (submission contention).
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

    DWORD wres = WaitForMultipleObjects((DWORD)nthreads, threads, TRUE, 60000);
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

#define ST_PENDING ((ULONG_PTR)0x103)
#define PIPE_MSG 64u
#define FILE_BLK 4096u
#define FILE_BLKS 256u

static void pipe_name(char *out, size_t n, const char *tag, int i)
{
    snprintf(out, n, "\\\\.\\pipe\\tt_storm1440_%s_%lu_%d", tag, (unsigned long)GetCurrentProcessId(), i);
}

/* A connected pair in this process. */
static void pipe_pair(const char *tag, int i, DWORD mode, DWORD quota, DWORD ovl, HANDLE *srv, HANDLE *cli)
{
    char name[128];
    pipe_name(name, sizeof name, tag, i);
    *srv = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | ovl, mode | PIPE_WAIT, 1, quota, quota, 0, NULL);
    CHECK(*srv != INVALID_HANDLE_VALUE, "CreateNamedPipe %s", name);
    *cli = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, ovl, NULL);
    CHECK(*cli != INVALID_HANDLE_VALUE, "open client %s", name);
    if (mode & PIPE_READMODE_MESSAGE) {
        DWORD m = PIPE_READMODE_MESSAGE;
        CHECK(SetNamedPipeHandleState(*cli, &m, NULL, NULL), "client message mode");
    }
}

static void fill_msg(uint32_t *m, uint32_t words, uint32_t seed)
{
    for (uint32_t i = 0; i < words; i++) m[i] = seed * 2654435761u + i;
}
static int msg_ok(const uint32_t *m, uint32_t words, uint32_t seed)
{
    uint32_t bad = 0;
    for (uint32_t i = 0; i < words; i++) bad |= m[i] ^ (seed * 2654435761u + i);
    return bad == 0;
}

/* ---- 1. pipe_pingpong: blocking request/reply between two threads ---- */
typedef struct { HANDLE srv[MAX_THREADS], cli[MAX_THREADS]; } PipeCtx;

static DWORD WINAPI echo_thread(LPVOID param)
{
    HANDLE h = (HANDLE)param;
    uint32_t m[PIPE_MSG / 4];
    DWORD got, put;
    while (ReadFile(h, m, sizeof m, &got, NULL)) {
        for (uint32_t i = 0; i < got / 4; i++) m[i] ^= 0xA5A5A5A5u;
        if (!WriteFile(h, m, got, &put, NULL) || put != got) { CHECK(0, "echo write"); return 1; }
    }
    CHECK(GetLastError() == ERROR_BROKEN_PIPE, "echo ends with the client");
    return 0;
}

static void fn_pipe_pingpong(StormWorker *w)
{
    HANDLE h = ((PipeCtx *)w->gate->shared)->cli[w->tid];
    uint32_t q[PIPE_MSG / 4], a[PIPE_MSG / 4];
    for (uint32_t i = 0; i < w->iters; i++) {
        uint32_t seed = ((uint32_t)w->tid << 24) ^ i;
        DWORD put = 0, got = 0;
        fill_msg(q, PIPE_MSG / 4, seed);
        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;
        BOOL ok1 = WriteFile(h, q, sizeof q, &put, NULL);
        BOOL ok2 = ReadFile(h, a, sizeof a, &got, NULL);
        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
        for (uint32_t k = 0; k < PIPE_MSG / 4; k++) a[k] ^= 0xA5A5A5A5u;
        if (!ok1 || !ok2 || put != sizeof q || got != sizeof a || !msg_ok(a, PIPE_MSG / 4, seed)) {
            CHECK(0, "pingpong tid=%d i=%u ok=%d/%d put=%lu got=%lu", w->tid, i, ok1, ok2,
                  (unsigned long)put, (unsigned long)got);
            break;
        }
    }
}

static void storm_pipe_pingpong(int nthreads, uint32_t iters)
{
    PipeCtx c;
    HANDLE echo[MAX_THREADS];
    for (int i = 0; i < nthreads; i++) {
        pipe_pair("pp", i, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 4096, 0, &c.srv[i], &c.cli[i]);
        echo[i] = CreateThread(NULL, 0, echo_thread, c.srv[i], 0, NULL);
        CHECK(echo[i] != NULL, "echo thread");
    }
    run_storm("pipe_pingpong", nthreads, iters, (uint64_t)iters * (uint64_t)nthreads, fn_pipe_pingpong, &c, NULL);
    for (int i = 0; i < nthreads; i++) CloseHandle(c.cli[i]);
    CHECK(WaitForMultipleObjects((DWORD)nthreads, echo, TRUE, 30000) == WAIT_OBJECT_0, "echo threads end at EOF");
    for (int i = 0; i < nthreads; i++) { CloseHandle(echo[i]); CloseHandle(c.srv[i]); }
}

/* ---- 2. io_overlapped_pipe: a pending read, the write that satisfies it, both packets from the port ---- */
typedef struct { HANDLE srv[MAX_THREADS], cli[MAX_THREADS], port[MAX_THREADS]; } OvPipeCtx;

static int ov_done(const OVERLAPPED *ov, DWORD bytes)
{
    ULONG_PTR st = *(const volatile ULONG_PTR *)&ov->Internal;
    return st != ST_PENDING && st == 0 && ov->InternalHigh == bytes;
}

static void fn_ov_pipe(StormWorker *w)
{
    OvPipeCtx *c = (OvPipeCtx *)w->gate->shared;
    HANDLE srv = c->srv[w->tid], cli = c->cli[w->tid], port = c->port[w->tid];
    uint32_t q[PIPE_MSG / 4], a[PIPE_MSG / 4];
    for (uint32_t i = 0; i < w->iters; i++) {
        uint32_t seed = ((uint32_t)w->tid << 24) ^ i;
        OVERLAPPED rd, wr;
        memset(&rd, 0, sizeof rd); memset(&wr, 0, sizeof wr);
        memset(a, 0xEE, sizeof a);
        fill_msg(q, PIPE_MSG / 4, seed);
        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;
        BOOL r = ReadFile(srv, a, sizeof a, NULL, &rd);
        DWORD re = GetLastError();
        int pended = !r && re == ERROR_IO_PENDING && *(volatile ULONG_PTR *)&rd.Internal == ST_PENDING;
        BOOL wok = WriteFile(cli, q, sizeof q, NULL, &wr);
        if (!wok && GetLastError() == ERROR_IO_PENDING) wok = TRUE;
        unsigned seen = 0;
        for (int k = 0; k < 2 && pended && wok; k++) {
            DWORD n = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
            BOOL g = GetQueuedCompletionStatus(port, &n, &key, &ov, 30000);
            if (g && n == PIPE_MSG && key == 1 && ov == &rd && ov_done(&rd, PIPE_MSG)) seen |= 1;
            else if (g && n == PIPE_MSG && key == 2 && ov == &wr && ov_done(&wr, PIPE_MSG)) seen |= 2;
            else break;
        }
        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
        if (seen != 3 || !msg_ok(a, PIPE_MSG / 4, seed)) {
            CHECK(0, "ov pipe tid=%d i=%u pended=%d wok=%d seen=%u", w->tid, i, pended, wok, seen);
            break;
        }
    }
}

static void storm_ov_pipe(int nthreads, uint32_t iters)
{
    OvPipeCtx c;
    for (int i = 0; i < nthreads; i++) {
        pipe_pair("ov", i, PIPE_TYPE_BYTE, 4096, FILE_FLAG_OVERLAPPED, &c.srv[i], &c.cli[i]);
        c.port[i] = CreateIoCompletionPort(c.srv[i], NULL, 1, 0);
        CHECK(c.port[i] != NULL, "port for the server end");
        CHECK(CreateIoCompletionPort(c.cli[i], c.port[i], 2, 0) == c.port[i], "port for the client end");
    }
    run_storm("io_overlapped_pipe", nthreads, iters, (uint64_t)iters * (uint64_t)nthreads, fn_ov_pipe, &c, NULL);
    for (int i = 0; i < nthreads; i++) { CloseHandle(c.cli[i]); CloseHandle(c.srv[i]); CloseHandle(c.port[i]); }
}

/* ---- 3./4. io_overlapped_file_cached / _uncached ---- */
typedef struct { HANDLE file[MAX_THREADS], port[MAX_THREADS]; int unbuffered; } FileCtx;
static char g_path[MAX_PATH];
static uint32_t *g_image;   /* what the file holds */

static void make_file(void)
{
    char dir[MAX_PATH];
    CHECK(GetTempPathA(sizeof dir, dir) != 0, "GetTempPath");
    CHECK(GetTempFileNameA(dir, "ps5", 0, g_path) != 0, "GetTempFileName");
    g_image = (uint32_t *)VirtualAlloc(NULL, FILE_BLK * FILE_BLKS, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_image != NULL, "VirtualAlloc image");
    fill_msg(g_image, FILE_BLK * FILE_BLKS / 4, 0x1440);
    HANDLE f = CreateFileA(g_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD put = 0;
    CHECK(f != INVALID_HANDLE_VALUE, "create %s", g_path);
    CHECK(WriteFile(f, g_image, FILE_BLK * FILE_BLKS, &put, NULL) && put == FILE_BLK * FILE_BLKS, "write the file");
    CHECK(FlushFileBuffers(f), "FlushFileBuffers");
    CloseHandle(f);
}

static void fn_ov_file(StormWorker *w)
{
    FileCtx *c = (FileCtx *)w->gate->shared;
    HANDLE f = c->file[w->tid], port = c->port[w->tid];
    uint64_t *buf = (uint64_t *)VirtualAlloc(NULL, FILE_BLK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc buffer");
    if (!buf) return;
    for (uint32_t i = 0; i < w->iters; i++) {
        uint32_t blk = (i * 37u + (uint32_t)w->tid * 31u) % FILE_BLKS;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.Offset = blk * FILE_BLK;
        buf[0] = buf[FILE_BLK / 8 - 1] = ~0ull;
        int samp = ((i & w->mask) == 0 && w->nsamp < MAX_SAMPLES);
        uint64_t s0 = samp ? rdtsc_now() : 0;
        BOOL r = ReadFile(f, buf, FILE_BLK, NULL, &ov);
        DWORD e = GetLastError(), n = 0;
        /* an unbuffered read never completes inside the call on Windows */
        int started = c->unbuffered ? !r && e == ERROR_IO_PENDING : r || e == ERROR_IO_PENDING;
        ULONG_PTR key = 0; LPOVERLAPPED got = NULL;
        BOOL g = started && GetQueuedCompletionStatus(port, &n, &key, &got, 30000);
        if (samp) w->samples[w->nsamp++] = rdtsc_now() - s0;
        const uint64_t *want = (const uint64_t *)g_image + (size_t)blk * (FILE_BLK / 8);
        uint64_t bad = 0;
        for (uint32_t k = 0; k < FILE_BLK / 8; k++) bad |= buf[k] ^ want[k];
        if (!g || n != FILE_BLK || key != (ULONG_PTR)(w->tid + 1) || got != &ov || !ov_done(&ov, FILE_BLK) || bad) {
            CHECK(0, "ov file tid=%d i=%u r=%d e=%lu g=%d n=%lu bad=%d", w->tid, i, r, (unsigned long)e, g,
                  (unsigned long)n, bad != 0);
            break;
        }
    }
    VirtualFree(buf, 0, MEM_RELEASE);
}

static void storm_ov_file(const char *name, int unbuffered, int nthreads, uint32_t iters)
{
    FileCtx c;
    c.unbuffered = unbuffered;
    for (int i = 0; i < nthreads; i++) {
        c.file[i] = CreateFileA(g_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                                FILE_FLAG_OVERLAPPED | (unbuffered ? FILE_FLAG_NO_BUFFERING : 0), NULL);
        CHECK(c.file[i] != INVALID_HANDLE_VALUE, "open %s", name);
        c.port[i] = CreateIoCompletionPort(c.file[i], NULL, (ULONG_PTR)(i + 1), 0);
        CHECK(c.port[i] != NULL, "port %s", name);
    }
    run_storm(name, nthreads, iters, (uint64_t)iters * (uint64_t)nthreads, fn_ov_file, &c, NULL);
    for (int i = 0; i < nthreads; i++) {
        DWORD n; ULONG_PTR key; LPOVERLAPPED ov = NULL;
        CHECK(!GetQueuedCompletionStatus(c.port[i], &n, &key, &ov, 0) && !ov && GetLastError() == WAIT_TIMEOUT,
              "%s: one packet per request", name);
        CloseHandle(c.file[i]); CloseHandle(c.port[i]);
    }
}

/* ---- 5. wake-ups around a blocked read ---- */
typedef struct {
    HANDLE h;
    HANDLE started;
    BYTE *buf;
    DWORD cap, got, err;
    BOOL ok;
} Reader;

static DWORD WINAPI reader_thread(LPVOID param)
{
    Reader *r = (Reader *)param;
    SetEvent(r->started);
    r->ok = ReadFile(r->h, r->buf, r->cap, &r->got, NULL);
    r->err = r->ok ? 0 : GetLastError();
    return 0;
}

static HANDLE reader_start(Reader *r, HANDLE h, void *buf, DWORD cap)
{
    memset(r, 0, sizeof *r);
    r->h = h; r->buf = (BYTE *)buf; r->cap = cap;
    r->started = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, reader_thread, r, 0, NULL);
    CHECK(t != NULL, "reader thread");
    CHECK(WaitForSingleObject(r->started, 10000) == WAIT_OBJECT_0, "reader started");
    CloseHandle(r->started);
    Sleep(20);   /* into the wait (a read that is late still has to pass every check) */
    CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT, "the read waits");
    return t;
}

static int joined(HANDLE t)
{
    int ok = WaitForSingleObject(t, 10000) == WAIT_OBJECT_0;
    if (ok) CloseHandle(t);
    return ok;
}

static DWORD WINAPI write_flush_thread(LPVOID param)
{
    HANDLE h = (HANDLE)param;
    uint32_t m[PIPE_MSG / 4];
    DWORD put = 0;
    fill_msg(m, PIPE_MSG / 4, 77);
    return WriteFile(h, m, sizeof m, &put, NULL) && put == sizeof m && FlushFileBuffers(h) ? 0 : 1;
}

static void test_blocked_read_wakes(void)
{
    static uint32_t big[65536 / 4], bigr[65536 / 4], bigr2[65536 / 4];
    const DWORD msg = PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE;
    uint32_t m[PIPE_MSG / 4], b1[PIPE_MSG / 4];
    HANDLE srv, cli, t1, t2;
    Reader r1, r2;
    DWORD put = 0;

    /* two blocked readers of one end: each message goes to exactly one, neither sleeps through it */
    for (int round = 0; round < 8; round++) {
        pipe_pair("two", round, msg, 4096, 0, &srv, &cli);
        t1 = reader_start(&r1, srv, bigr, sizeof bigr);
        t2 = reader_start(&r2, srv, bigr2, sizeof bigr2);
        /* over the quota the second message never enters the socket: only the reader's own wake-up tells it */
        DWORD len2 = round & 2 ? sizeof big : PIPE_MSG;
        fill_msg(m, PIPE_MSG / 4, 1);
        CHECK(WriteFile(cli, m, sizeof m, &put, NULL) && put == sizeof m, "first message");
        HANDLE both[2] = { t1, t2 };
        DWORD first = WaitForMultipleObjects(2, both, FALSE, 10000);
        CHECK(first <= WAIT_OBJECT_0 + 1, "one reader returns");
        Sleep(5);
        CHECK(WaitForSingleObject(both[first == WAIT_OBJECT_0 ? 1 : 0], 0) == WAIT_TIMEOUT, "the other one still waits");
        if (round & 1) {   /* the second reader gets the next message, */
            fill_msg(big, len2 / 4, 2);
            CHECK(WriteFile(cli, big, len2, &put, NULL) && put == len2, "second message");
        } else CloseHandle(cli);   /* or the end of the pipe */
        int j1 = joined(t1), j2 = joined(t2);
        CHECK(j1 && j2, "both readers return (round %d)", round);
        Reader *a = first == WAIT_OBJECT_0 ? &r1 : &r2, *b = a == &r1 ? &r2 : &r1;
        CHECK(a->ok && a->got == PIPE_MSG && msg_ok((uint32_t *)a->buf, PIPE_MSG / 4, 1), "first reader's message");
        if (round & 1) {
            CHECK(b->ok && b->got == len2 && msg_ok((uint32_t *)b->buf, len2 / 4, 2), "second reader's message");
            CloseHandle(cli);
        } else CHECK(!b->ok && b->err == ERROR_BROKEN_PIPE, "second reader at EOF: err=%lu", (unsigned long)b->err);
        CloseHandle(srv);
    }

    /* a write larger than the quota wakes the blocked read and is released by it */
    pipe_pair("big", 0, msg, 4096, 0, &srv, &cli);
    fill_msg(big, sizeof big / 4, 3);
    t1 = reader_start(&r1, srv, bigr, sizeof bigr);
    CHECK(WriteFile(cli, big, sizeof big, &put, NULL) && put == sizeof big, "oversized write");
    CHECK(joined(t1) && r1.ok && r1.got == sizeof bigr && !memcmp(big, bigr, sizeof big), "oversized message");

    /* FlushFileBuffers returns when the read that was already waiting took the data */
    for (int i = 0; i < 50; i++) {
        t1 = i & 1 ? reader_start(&r1, srv, b1, sizeof b1) : NULL;
        t2 = CreateThread(NULL, 0, write_flush_thread, cli, 0, NULL);
        if (!t1) {
            Sleep(2);
            CHECK(WaitForSingleObject(t2, 0) == WAIT_TIMEOUT, "the flush waits for the reader");
            CHECK(ReadFile(srv, b1, sizeof b1, &put, NULL) && put == sizeof b1, "read what is being flushed");
        } else CHECK(joined(t1) && r1.ok && r1.got == sizeof b1, "read before the flush");
        DWORD rc = 1;
        CHECK(WaitForSingleObject(t2, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t2, &rc) && rc == 0, "flush %d returns", i);
        CloseHandle(t2);
        CHECK(msg_ok(b1, PIPE_MSG / 4, 77), "flushed payload");
    }

    /* cancelled, then the next blocked reads on the same end work (no lost or stale wake-up) */
    for (int i = 0; i < 6; i++) {
        t1 = reader_start(&r1, srv, b1, sizeof b1);
        CHECK(i & 1 ? CancelIoEx(srv, NULL) : CancelSynchronousIo(t1), "cancel the blocked read %d", i);
        CHECK(joined(t1) && !r1.ok && r1.err == ERROR_OPERATION_ABORTED && r1.got == 0, "cancelled read %d err=%lu", i, (unsigned long)r1.err);
        t1 = reader_start(&r1, srv, b1, sizeof b1);
        fill_msg(m, PIPE_MSG / 4, 100u + (uint32_t)i);
        CHECK(WriteFile(cli, m, sizeof m, &put, NULL) && put == sizeof m, "write after cancel");
        CHECK(joined(t1) && r1.ok && r1.got == sizeof b1 && msg_ok(b1, PIPE_MSG / 4, 100u + (uint32_t)i), "read after cancel %d", i);
    }

    /* DisconnectNamedPipe ends the client's blocked read */
    t1 = reader_start(&r1, cli, b1, sizeof b1);
    CHECK(DisconnectNamedPipe(srv), "DisconnectNamedPipe");
    CHECK(joined(t1) && !r1.ok && r1.err == ERROR_PIPE_NOT_CONNECTED, "disconnected read err=%lu", (unsigned long)r1.err);
    CloseHandle(cli); CloseHandle(srv);
}

/* ---- 6. overlapped edge cases ---- */
static void expect_failed(HANDLE port, OVERLAPPED *ov, ULONG_PTR st, DWORD err, const char *what)
{
    DWORD n = 99; ULONG_PTR key = 0; LPOVERLAPPED got = NULL;
    BOOL g = GetQueuedCompletionStatus(port, &n, &key, &got, 10000);
    DWORD e = GetLastError();
    CHECK(!g && got == ov && e == err && n == 0, "%s: g=%d e=%lu n=%lu", what, g, (unsigned long)e, (unsigned long)n);
    CHECK(ov->Internal == st, "%s: Internal=%#lx", what, (unsigned long)ov->Internal);
    CHECK(!GetQueuedCompletionStatus(port, &n, &key, &got, 0) && !got, "%s: one packet only", what);
}

/* The peer's last CloseHandle against a read, or a write larger than the quota, issued at the same moment: the request
 * must end, whichever comes first */
typedef struct { HANDLE cli; volatile LONG round, closed; } Closer;
enum { CLOSE_ROUNDS = 3000 };

static DWORD WINAPI closer_thread(LPVOID param)
{
    Closer *c = (Closer *)param;
    for (LONG i = 1; i <= CLOSE_ROUNDS; i++) {
        while (InterlockedCompareExchange(&c->round, 0, 0) < i) YieldProcessor();
        CloseHandle(c->cli);
        InterlockedExchange(&c->closed, i);
    }
    return 0;
}

static void test_close_races(int write)
{
    static Closer c;   /* (after a failure the closer thread still uses it) */
    static char big[65536];
    memset(&c, 0, sizeof c);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL), t = CreateThread(NULL, 0, closer_thread, &c, 0, NULL);
    int lost = 0;
    for (LONG i = 1; i <= CLOSE_ROUNDS; i++) {
        HANDLE srv;
        BYTE b[16], hi[2];
        DWORD n = 0;
        OVERLAPPED ov;
        pipe_pair("race", 0, PIPE_TYPE_BYTE, 4096, FILE_FLAG_OVERLAPPED, &srv, &c.cli);
        /* both ends have done I/O, as in a real connection */
        memset(&ov, 0, sizeof ov); ov.hEvent = ev;
        CHECK(WriteFile(c.cli, "hi", 2, NULL, &ov) && ReadFile(srv, hi, 2, NULL, &ov), "race: greeting");
        memset(&ov, 0, sizeof ov); ov.hEvent = ev;
        InterlockedExchange(&c.round, i);
        for (int k = i % 64 * 8; k; k--) YieldProcessor();
        BOOL r = write ? WriteFile(srv, big, sizeof big, NULL, &ov) : ReadFile(srv, b, sizeof b, NULL, &ov);
        DWORD e = GetLastError();
        if (!r && e == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ev, lost ? 100 : 5000) != WAIT_OBJECT_0) { lost++; CancelIoEx(srv, &ov); }
            r = GetOverlappedResult(srv, &ov, &n, TRUE);
            e = GetLastError();
        }
        CHECK(!r && (e == ERROR_BROKEN_PIPE || (write && e == ERROR_NO_DATA) || lost), "race: write=%d r=%d err=%lu", write, r, (unsigned long)e);
        while (InterlockedCompareExchange(&c.closed, 0, 0) < i) YieldProcessor();
        CloseHandle(srv);
        if (lost > 2) break;   /* (failed: the closer thread waits until the process ends) */
    }
    CHECK(!lost, "race: %d %s never ended", lost, write ? "writes" : "reads");
    if (!lost) CHECK(joined(t), "closer thread");
    CloseHandle(ev);
}

static void test_overlapped_edges(void)
{
    HANDLE srv, cli, port;
    OVERLAPPED ov, ov2;
    BYTE a[16], b[16];
    DWORD n = 0;

    pipe_pair("edge", 0, PIPE_TYPE_BYTE, 4096, FILE_FLAG_OVERLAPPED, &srv, &cli);
    port = CreateIoCompletionPort(srv, NULL, 5, 0);
    CHECK(port != NULL, "edge port");

    /* CancelIoEx takes the request it names; the one behind it still gets the data */
    memset(&ov, 0, sizeof ov); memset(&ov2, 0, sizeof ov2);
    CHECK(!ReadFile(srv, a, sizeof a, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "read 1 pends");
    CHECK(!ReadFile(srv, b, sizeof b, NULL, &ov2) && GetLastError() == ERROR_IO_PENDING, "read 2 pends");
    CHECK(ov.Internal == ST_PENDING && ov2.Internal == ST_PENDING, "both pending");
    CHECK(CancelIoEx(srv, &ov), "CancelIoEx");
    expect_failed(port, &ov, 0xC0000120u, ERROR_OPERATION_ABORTED, "cancelled read");
    CHECK(!CancelIoEx(srv, &ov) && GetLastError() == ERROR_NOT_FOUND, "nothing left to cancel");
    CHECK(ov2.Internal == ST_PENDING, "read 2 untouched");
    CHECK(WriteFile(cli, "0123456789abcdef", 16, &n, &ov) || GetLastError() == ERROR_IO_PENDING, "write");
    ULONG_PTR key = 0; LPOVERLAPPED got = NULL;
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &got, 10000) && got == &ov2 && n == 16 && key == 5, "read 2 completes");
    CHECK(ov_done(&ov2, 16) && !memcmp(b, "0123456789abcdef", 16), "read 2 payload");

    /* waits on the events of overlapped reads */
    HANDLE ev[2] = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE srv2, cli2;
    pipe_pair("edge", 1, PIPE_TYPE_BYTE, 4096, FILE_FLAG_OVERLAPPED, &srv2, &cli2);
    memset(&ov, 0, sizeof ov); memset(&ov2, 0, sizeof ov2);
    ov.hEvent = ev[0]; ov2.hEvent = ev[1];
    CHECK(!ReadFile(srv2, a, 4, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "event read 1");
    CHECK(!ReadFile(srv2, b, 4, NULL, &ov2) && GetLastError() == ERROR_IO_PENDING, "event read 2");
    CHECK(WaitForMultipleObjects(2, ev, FALSE, 0) == WAIT_TIMEOUT, "no event yet");
    OVERLAPPED w; memset(&w, 0, sizeof w);
    CHECK(WriteFile(cli2, "abcd", 4, NULL, &w) || GetLastError() == ERROR_IO_PENDING, "event write 1");
    CHECK(WaitForMultipleObjects(2, ev, FALSE, 10000) == WAIT_OBJECT_0, "first read's event");
    CHECK(WaitForMultipleObjects(2, ev, TRUE, 0) == WAIT_TIMEOUT, "second read pends");
    CHECK(WriteFile(cli2, "efgh", 4, NULL, &w) || GetLastError() == ERROR_IO_PENDING, "event write 2");
    CHECK(WaitForMultipleObjects(2, ev, TRUE, 10000) == WAIT_OBJECT_0, "both events");
    CHECK(ov_done(&ov, 4) && ov_done(&ov2, 4) && !memcmp(a, "abcd", 4) && !memcmp(b, "efgh", 4), "event payloads");
    CloseHandle(ev[0]); CloseHandle(ev[1]); CloseHandle(cli2); CloseHandle(srv2);

    /* the peer closes: the pending read ends with ERROR_BROKEN_PIPE */
    memset(&ov, 0, sizeof ov);
    CHECK(!ReadFile(srv, a, sizeof a, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "read before close");
    CloseHandle(cli);
    expect_failed(port, &ov, 0xC000014Bu, ERROR_BROKEN_PIPE, "peer closed");
    CloseHandle(srv);

    /* the file's own handle closes with a read pending: nothing stays pending */
    pipe_pair("edge", 2, PIPE_TYPE_BYTE, 4096, FILE_FLAG_OVERLAPPED, &srv, &cli);
    CHECK(CreateIoCompletionPort(srv, port, 6, 0) == port, "bind");
    memset(&ov, 0, sizeof ov);
    CHECK(!ReadFile(srv, a, sizeof a, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "read before own close");
    CloseHandle(srv);
    got = NULL;
    CHECK(!GetQueuedCompletionStatus(port, &n, &key, &got, 10000) && got == &ov, "own close completes the read");
    CHECK(ov.Internal != ST_PENDING && (LONG)ov.Internal < 0, "own close: Internal=%#lx", (unsigned long)ov.Internal);
    CloseHandle(cli); CloseHandle(port);

    /* files: at the end of the file; many requests in flight, then the handle closes before the packets are taken */
    HANDLE f = CreateFileA(g_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
    port = CreateIoCompletionPort(f, NULL, 7, 0);
    CHECK(f != INVALID_HANDLE_VALUE && port, "open unbuffered");
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 64 * FILE_BLK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    static OVERLAPPED many[64];
    memset(&ov, 0, sizeof ov);
    ov.Offset = FILE_BLK * FILE_BLKS;
    CHECK(!ReadFile(f, buf, FILE_BLK, NULL, &ov) && GetLastError() == ERROR_IO_PENDING, "read at EOF pends");
    expect_failed(port, &ov, 0xC0000011u, ERROR_HANDLE_EOF, "read at EOF");
    for (int round = 0; round < 20; round++) {
        memset(buf, 0xEE, 64 * FILE_BLK);
        for (uint32_t i = 0; i < 64; i++) {
            memset(&many[i], 0, sizeof many[i]);
            many[i].Offset = ((i * 5u + (uint32_t)round) % FILE_BLKS) * FILE_BLK;
            CHECK(!ReadFile(f, buf + i * FILE_BLK, FILE_BLK, NULL, &many[i]) && GetLastError() == ERROR_IO_PENDING, "many %u", i);
        }
        uint64_t seen = 0;
        for (int i = 0; i < 64; i++) {
            got = NULL;
            BOOL g = GetQueuedCompletionStatus(port, &n, &key, &got, 10000);
            ptrdiff_t k = got ? got - many : -1;
            CHECK(g && k >= 0 && k < 64 && n == FILE_BLK && key == 7 && !(seen >> k & 1), "many: packet %d", i);
            if (!g || k < 0 || k > 63) break;
            seen |= 1ull << k;
            CHECK(ov_done(got, FILE_BLK) &&
                  !memcmp(buf + k * FILE_BLK, (BYTE *)g_image + got->Offset, FILE_BLK), "many: payload %d", (int)k);
        }
        CHECK(seen == ~0ull, "many: every request once");
    }
    for (uint32_t i = 0; i < 64; i++) {
        memset(&many[i], 0, sizeof many[i]);
        many[i].Offset = i * FILE_BLK;
        CHECK(!ReadFile(f, buf + i * FILE_BLK, FILE_BLK, NULL, &many[i]) && GetLastError() == ERROR_IO_PENDING, "close: read %u", i);
    }
    CloseHandle(f);
    for (int i = 0; i < 64; i++)
        CHECK(many[i].Internal != ST_PENDING, "CloseHandle left request %d pending", i);
    VirtualFree(buf, 0, MEM_RELEASE);
    CloseHandle(port);
}

/* CloseHandle right after the completion was seen: the file is closed when it returns (bug: io_uring's thread still held
 * it for a moment, up to milliseconds on a busy machine). From 8 threads, so that that thread gets preempted. */
static volatile LONG g_still_there, g_still_shared, g_not_found, g_not_final;
static DWORD WINAPI close_after_thread(LPVOID param)
{
    char path[MAX_PATH + 16];
    snprintf(path, sizeof path, "%s.close%d", g_path, (int)(intptr_t)param);
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    for (int i = 0; i < 400; i++) {
        HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | (i & 1 ? FILE_FLAG_DELETE_ON_CLOSE : 0), NULL);
        if (f == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION) { InterlockedIncrement(&g_still_shared); Sleep(1); continue; }
        CHECK(f != INVALID_HANDLE_VALUE && CreateIoCompletionPort(f, port, 9, 0) == port, "close after: open");
        OVERLAPPED ov; memset(&ov, 0, sizeof ov);
        CHECK(WriteFile(f, path, 64, NULL, &ov) || GetLastError() == ERROR_IO_PENDING, "close after: write");
        DWORD n = 0; ULONG_PTR key = 0; LPOVERLAPPED got = NULL;
        CHECK(GetQueuedCompletionStatus(port, &n, &key, &got, 10000) && got == &ov && n == 64, "close after: packet");
        CloseHandle(f);
        if (i & 1 && GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) InterlockedIncrement(&g_still_there);
    }
    CloseHandle(port);

    /* CancelIoEx finds nothing to cancel: the request is complete, not about to be */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && ev, "cancel after: open");
    for (int i = 0; i < 2000; i++) {
        OVERLAPPED ov; memset(&ov, 0, sizeof ov); ov.hEvent = ev;
        CHECK(WriteFile(f, path, 64, NULL, &ov) || GetLastError() == ERROR_IO_PENDING, "cancel after: write");
        for (int k = i % 64 * 16; k; k--) YieldProcessor();
        if (!CancelIoEx(f, &ov) && GetLastError() == ERROR_NOT_FOUND) {
            InterlockedIncrement(&g_not_found);
            if (*(volatile ULONG_PTR *)&ov.Internal == ST_PENDING) InterlockedIncrement(&g_not_final);
        }
        CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "cancel after: event");
    }
    CloseHandle(f); CloseHandle(ev);
    return 0;
}

static void test_close_after_completion(int ring)
{
    HANDLE t[MAX_THREADS];
    for (int i = 0; i < MAX_THREADS; i++) t[i] = CreateThread(NULL, 0, close_after_thread, (void *)(intptr_t)i, 0, NULL);
    CHECK(WaitForMultipleObjects(MAX_THREADS, t, TRUE, 60000) == WAIT_OBJECT_0, "close after: threads");
    for (int i = 0; i < MAX_THREADS; i++) CloseHandle(t[i]);
    CHECK(!g_still_there && !g_still_shared, "after CloseHandle %ld files still existed, %ld were still open",
          (long)g_still_there, (long)g_still_shared);
    if (ring) CHECK(g_not_found > 0, "no CancelIoEx came too late");
    CHECK(!g_not_final, "%ld of %ld ERROR_NOT_FOUND requests were still pending", (long)g_not_final, (long)g_not_found);
}

/* argv: [ring] any of edges, pingpong, ovpipe, cached, uncached (default: all). ring: a fifth of the file reads, for
 * TITANIA_IO_URING=always, where each costs some 10x */
static int wanted(int argc, char **argv, const char *what)
{
    int first = argc > 1 && !strcmp(argv[1], "ring") ? 2 : 1;
    for (int i = first; i < argc; i++) if (!strcmp(argv[i], what)) return 1;
    return argc <= first;
}

int main(int argc, char **argv)
{
    calibrate_tsc();
    int64_t suite_t0 = qpc_now();
    uint32_t div = argc > 1 && !strcmp(argv[1], "ring") ? 5 : 1;

    make_file();
    if (wanted(argc, argv, "edges")) { test_blocked_read_wakes(); test_close_races(0); test_close_races(1); test_overlapped_edges(); test_close_after_completion(div != 1); }
    if (wanted(argc, argv, "pingpong")) { storm_pipe_pingpong(1, 20000); storm_pipe_pingpong(8, 5000); }
    if (wanted(argc, argv, "ovpipe")) { storm_ov_pipe(1, 50000); storm_ov_pipe(8, 20000); }
    if (wanted(argc, argv, "cached")) {
        storm_ov_file("io_overlapped_file_cached", 0, 1, 100000 / div);
        storm_ov_file("io_overlapped_file_cached", 0, 8, 30000 / div);
    }
    if (wanted(argc, argv, "uncached")) {
        storm_ov_file("io_overlapped_file_uncached", 1, 1, 50000 / div);
        storm_ov_file("io_overlapped_file_uncached", 1, 8, 20000 / div);
    }
    CHECK(DeleteFileA(g_path), "delete the file");

    printf("SUITE_WALL_MS %.2f\n", (double)(qpc_now() - suite_t0) * 1e3 / (double)g_qpc_freq);
    if (g_fail != 0) {
        fprintf(stderr, "TEST_PERF_STORM_PIPE_ASYNC_1440 FAILED (%ld errors)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_PERF_STORM_PIPE_ASYNC_1440 OK\n");
    return 0;
}
