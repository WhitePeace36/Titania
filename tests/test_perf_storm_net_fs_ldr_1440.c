/*
 * Wave 1440 Performance Storm Benchmark Suite 8a: UDP & name lookup, file mutation & locks, loader & crypto.
 * Measures 1T & 8T throughput + p50/p99 latency with strict correctness checks.
 *   STORM <name> threads=<N> ops=<K> wall_ms=<M> ns_op=<X> p50_ns=<P50> p99_ns=<P99> ops_s=<R>
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define MAX_THREADS 8
#define SAMPLES_PER_THREAD 256
#define WAIT_MS 5000              /* for one packet, completion or notification */

static double g_qpc_ns_per_tick = 0.0;
static volatile LONG g_fail = 0;
static WCHAR g_dir[MAX_PATH];

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, msg, (unsigned long)GetLastError()); \
    } \
} while (0)

static inline int64_t qpc_now(void)
{
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return (int64_t)li.QuadPart;
}

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da < db) ? -1 : (da > db) ? 1 : 0;
}

typedef struct StormCtx StormCtx;
typedef void (*storm_worker_fn)(StormCtx *ctx, int tid);
typedef int (*storm_op_fn)(void *state, int i);   /* one operation; 0 = a check failed */

struct StormCtx {
    const char *name;
    int nthreads;
    int ops_per_thread;
    HANDLE ready_ev[MAX_THREADS];
    HANDLE start_ev;
    HANDLE done_ev;
    volatile LONG done_count;
    storm_worker_fn fn;
    double samples[MAX_THREADS][SAMPLES_PER_THREAD];
    int nsamples[MAX_THREADS];
};

typedef struct {
    StormCtx *ctx;
    int tid;
} ThreadArg;

static DWORD WINAPI storm_thread_entry(void *arg)
{
    ThreadArg *ta = (ThreadArg *)arg;
    ta->ctx->fn(ta->ctx, ta->tid);
    return 0;
}

/* The timed loop between the start and done barriers. A worker whose setup failed still passes both.
 * Samples are single operations, spread over the whole run. The first failed operation ends the loop:
 * the ones after it could each wait WAIT_MS for a packet that is lost. */
static void storm_loop(StormCtx *ctx, int tid, int setup_ok, storm_op_fn op, void *state)
{
    int ops = ctx->ops_per_thread;
    int stride = (ops + SAMPLES_PER_THREAD - 1) / SAMPLES_PER_THREAD;
    int ok = 1;

    SetEvent(ctx->ready_ev[tid]);
    DWORD wr = WaitForSingleObject(ctx->start_ev, 30000);
    CHECK(wr == WAIT_OBJECT_0, "start barrier wait");

    for (int i = 0; setup_ok && ok && i < ops; i++) {
        if (i % stride) {
            ok = op(state, i);
        } else {
            int64_t s0 = qpc_now();
            ok = op(state, i);
            int64_t s1 = qpc_now();
            ctx->samples[tid][ctx->nsamples[tid]++] = (double)(s1 - s0) * g_qpc_ns_per_tick;
        }
    }
    CHECK(ok, ctx->name);
    CHECK(setup_ok, ctx->name);
    if (InterlockedIncrement(&ctx->done_count) == ctx->nthreads)
        SetEvent(ctx->done_ev);
}

static void print_storm_line(const char *name, int reported_threads, int64_t total_ops,
                             int64_t wall_ticks, double *samples, int n)
{
    double wall_ns = (double)wall_ticks * g_qpc_ns_per_tick;
    if (wall_ns < 1.0) wall_ns = 1.0;
    double ns_op = wall_ns / (double)total_ops;
    double p50 = ns_op, p99 = ns_op;
    if (n > 0) {
        qsort(samples, (size_t)n, sizeof(double), cmp_double);
        p50 = samples[n / 2];
        p99 = samples[(n * 99) / 100];
    }
    printf("STORM %s threads=%d ops=%lld wall_ms=%.2f ns_op=%.1f p50_ns=%.1f p99_ns=%.1f ops_s=%.0f\n",
           name, reported_threads, (long long)total_ops, wall_ns / 1e6, ns_op, p50, p99,
           (double)total_ops * 1e9 / wall_ns);
    fflush(stdout);
}

static void run_storm(const char *name, int nthreads, int ops_per_thread, storm_worker_fn fn)
{
    StormCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.name = name;
    ctx.nthreads = nthreads;
    ctx.ops_per_thread = ops_per_thread;
    ctx.fn = fn;
    ctx.start_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ctx.start_ev != NULL && ctx.done_ev != NULL, "CreateEvent start/done");

    HANDLE th[MAX_THREADS];
    ThreadArg args[MAX_THREADS];
    for (int i = 0; i < nthreads; i++) {
        ctx.ready_ev[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ctx.ready_ev[i] != NULL, "CreateEvent ready_ev");
        args[i].ctx = &ctx;
        args[i].tid = i;
        th[i] = CreateThread(NULL, 0, storm_thread_entry, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread worker");
    }

    DWORD wr = WaitForMultipleObjects((DWORD)nthreads, ctx.ready_ev, TRUE, 30000);
    CHECK(wr == WAIT_OBJECT_0, "WaitForMultipleObjects ready");

    int64_t t0 = qpc_now();
    SetEvent(ctx.start_ev);
    wr = WaitForSingleObject(ctx.done_ev, 60000);
    int64_t t1 = qpc_now();
    CHECK(wr == WAIT_OBJECT_0, "WaitForSingleObject done_ev");

    wr = WaitForMultipleObjects((DWORD)nthreads, th, TRUE, 60000);
    CHECK(wr == WAIT_OBJECT_0, "WaitForMultipleObjects finish");
    if (wr != WAIT_OBJECT_0) {   /* the workers still use this frame */
        printf("TEST_PERF_STORM_NET_FS_LDR_1440 FAILED (%s hangs)\n", name);
        fflush(stdout);
        ExitProcess(1);
    }

    double merged[MAX_THREADS * SAMPLES_PER_THREAD];
    int total_samples = 0;
    for (int i = 0; i < nthreads; i++) {
        for (int j = 0; j < ctx.nsamples[i]; j++)
            merged[total_samples++] = ctx.samples[i][j];
        CloseHandle(th[i]);
        CloseHandle(ctx.ready_ev[i]);
    }
    CloseHandle(ctx.done_ev);
    CloseHandle(ctx.start_ev);

    print_storm_line(name, nthreads, (int64_t)nthreads * (int64_t)ops_per_thread,
                     t1 - t0, merged, total_samples);
}

static BOOL write_file(const WCHAR *path, const void *data, DWORD size)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(f, data, size, &w, NULL) && w == size;
    return CloseHandle(f) && ok;
}

/* ================================================================== 1. ws2_udp_rtt & ws2_udp_overlapped_iocp */
typedef struct {
    int tid, seq;
    BYTE fill[120];
} UdpMsg;

static void udp_msg(UdpMsg *m, int tid, int seq)
{
    m->tid = tid;
    m->seq = seq;
    memset(m->fill, seq ^ (tid << 4), sizeof(m->fill));
}

/* a UDP socket on a free loopback port */
static SOCKET udp_bound(struct sockaddr_in *sa)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return s;
    DWORD tmo = WAIT_MS;
    int len = sizeof(*sa);
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr *)sa, sizeof(*sa)) == 0
        && getsockname(s, (struct sockaddr *)sa, &len) == 0
        && setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof(tmo)) == 0)
        return s;
    int err = WSAGetLastError();
    closesocket(s);
    WSASetLastError(err);
    return INVALID_SOCKET;
}

static int same_addr(const struct sockaddr_in *a, const struct sockaddr_in *b)
{
    return a->sin_family == b->sin_family && a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
}

typedef struct {
    int tid;
    SOCKET s[2];
    struct sockaddr_in sa[2];
} UdpPair;

static int udp_hop(const UdpPair *p, int from, const UdpMsg *m)
{
    UdpMsg got;
    struct sockaddr_in src;
    int srclen = sizeof(src);
    return sendto(p->s[from], (const char *)m, sizeof(*m), 0, (const struct sockaddr *)&p->sa[!from], sizeof(p->sa[0])) == (int)sizeof(*m)
        && recvfrom(p->s[!from], (char *)&got, sizeof(got), 0, (struct sockaddr *)&src, &srclen) == (int)sizeof(got)
        && memcmp(&got, m, sizeof(got)) == 0 && same_addr(&src, &p->sa[from]);
}

/* There and back on the worker's own two sockets: the calls' cost, not the scheduler's (Suite 3's ws2_tcp_rtt has that) */
static int op_udp_rtt(void *state, int i)
{
    const UdpPair *p = (const UdpPair *)state;
    UdpMsg m;
    udp_msg(&m, p->tid, i);
    return udp_hop(p, 0, &m) && udp_hop(p, 1, &m);
}

static void fn_udp_rtt(StormCtx *ctx, int tid)
{
    UdpPair p;
    p.tid = tid;
    p.s[0] = udp_bound(&p.sa[0]);
    p.s[1] = udp_bound(&p.sa[1]);
    storm_loop(ctx, tid, p.s[0] != INVALID_SOCKET && p.s[1] != INVALID_SOCKET, op_udp_rtt, &p);
    for (int k = 0; k < 2; k++)
        if (p.s[k] != INVALID_SOCKET) closesocket(p.s[k]);
}

/* The buffers live here, not in the operation: a failed one may leave its receive pending until closesocket */
typedef struct {
    int tid;
    SOCKET s;
    struct sockaddr_in sa, src;
    int srclen;
    HANDLE port;
    OVERLAPPED rx, tx;
    UdpMsg out, in;
} UdpIocp;

static int op_udp_iocp(void *state, int i)
{
    UdpIocp *u = (UdpIocp *)state;
    WSABUF rb = { sizeof(u->in), (char *)&u->in }, tb = { sizeof(u->out), (char *)&u->out };
    DWORD flags = 0;
    udp_msg(&u->out, u->tid, i);
    memset(&u->rx, 0, sizeof(u->rx));
    memset(&u->tx, 0, sizeof(u->tx));
    memset(&u->src, 0, sizeof(u->src));
    u->srclen = sizeof(u->src);
    if (WSARecvFrom(u->s, &rb, 1, NULL, &flags, (struct sockaddr *)&u->src, &u->srclen, &u->rx, NULL) != 0
        && WSAGetLastError() != WSA_IO_PENDING) return 0;
    if (WSASendTo(u->s, &tb, 1, NULL, 0, (const struct sockaddr *)&u->sa, sizeof(u->sa), &u->tx, NULL) != 0
        && WSAGetLastError() != WSA_IO_PENDING) return 0;
    int seen = 0;
    for (int k = 0; k < 2; k++) {
        DWORD n = 0;
        ULONG_PTR key = 0;
        OVERLAPPED *ov = NULL;
        if (!GetQueuedCompletionStatus(u->port, &n, &key, &ov, WAIT_MS)
            || key != (ULONG_PTR)u->tid + 1 || n != sizeof(UdpMsg)) return 0;
        seen |= ov == &u->rx ? 1 : ov == &u->tx ? 2 : 4;
    }
    return seen == 3 && memcmp(&u->in, &u->out, sizeof(u->in)) == 0 && same_addr(&u->src, &u->sa);
}

static void fn_udp_iocp(StormCtx *ctx, int tid)
{
    UdpIocp u;
    memset(&u, 0, sizeof(u));
    u.tid = tid;
    u.s = udp_bound(&u.sa);
    u.port = u.s == INVALID_SOCKET ? NULL : CreateIoCompletionPort((HANDLE)u.s, NULL, (ULONG_PTR)tid + 1, 1);
    storm_loop(ctx, tid, u.port != NULL, op_udp_iocp, &u);
    if (u.s != INVALID_SOCKET) closesocket(u.s);
    if (u.port) CloseHandle(u.port);
}

/* ================================================================== 2. ws2_poll_dns */
#define POLL_FDS 8

/* every socket but the last has a datagram waiting */
static int op_wsapoll(void *state, int i)
{
    WSAPOLLFD *fds = (WSAPOLLFD *)state;
    (void)i;
    for (int k = 0; k < POLL_FDS; k++) fds[k].revents = POLLERR;
    int ok = WSAPoll(fds, POLL_FDS, 0) == POLL_FDS - 1;
    for (int k = 0; k < POLL_FDS; k++) ok &= fds[k].revents == (k < POLL_FDS - 1 ? POLLRDNORM : 0);
    return ok;
}

static void fn_wsapoll(StormCtx *ctx, int tid)
{
    WSAPOLLFD fds[POLL_FDS];
    int ok = 1;
    for (int k = 0; k < POLL_FDS; k++) {
        struct sockaddr_in sa;
        fds[k].fd = udp_bound(&sa);
        fds[k].events = POLLRDNORM;
        ok &= fds[k].fd != INVALID_SOCKET;
        if (k < POLL_FDS - 1) {
            ok = ok && sendto(fds[k].fd, "x", 1, 0, (const struct sockaddr *)&sa, sizeof(sa)) == 1
                && WSAPoll(&fds[k], 1, WAIT_MS) == 1;
        }
    }
    storm_loop(ctx, tid, ok, op_wsapoll, fds);
    for (int k = 0; k < POLL_FDS; k++)
        if (fds[k].fd != INVALID_SOCKET) closesocket(fds[k].fd);
}

static int op_getaddrinfo(void *state, int i)
{
    (void)state; (void)i;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo("localhost", "443", &hints, &res) != 0 || !res) return 0;
    const struct sockaddr_in *sa = (const struct sockaddr_in *)res->ai_addr;
    int ok = res->ai_family == AF_INET && res->ai_socktype == SOCK_STREAM && res->ai_addrlen == sizeof(*sa)
        && sa->sin_addr.s_addr == htonl(INADDR_LOOPBACK) && sa->sin_port == htons(443);
    freeaddrinfo(res);
    return ok;
}

static void fn_getaddrinfo(StormCtx *ctx, int tid)
{
    storm_loop(ctx, tid, 1, op_getaddrinfo, NULL);
}

static void storm_net(void)
{
    WSADATA wsa;
    int wr = WSAStartup(MAKEWORD(2, 2), &wsa);
    CHECK(wr == 0, "WSAStartup");
    if (wr != 0) return;

    /* one packet: without a loopback device either bind or sendto fails */
    UdpPair p;
    UdpMsg m;
    int up = 0, err = 0;
    p.s[1] = INVALID_SOCKET;
    p.s[0] = udp_bound(&p.sa[0]);
    if (p.s[0] != INVALID_SOCKET) p.s[1] = udp_bound(&p.sa[1]);
    udp_msg(&m, 0, 0);
    if (p.s[1] != INVALID_SOCKET) up = udp_hop(&p, 0, &m);
    if (!up) err = WSAGetLastError();
    for (int k = 0; k < 2; k++)
        if (p.s[k] != INVALID_SOCKET) closesocket(p.s[k]);

    if (up) {
        run_storm("ws2_udp_rtt", 1, 5000, fn_udp_rtt);
        run_storm("ws2_udp_rtt", 8, 2000, fn_udp_rtt);
        run_storm("ws2_udp_overlapped_iocp", 1, 3000, fn_udp_iocp);
        run_storm("ws2_udp_overlapped_iocp", 8, 1000, fn_udp_iocp);
        run_storm("ws2_poll_dns_wsapoll", 1, 20000, fn_wsapoll);
        run_storm("ws2_poll_dns_wsapoll", 8, 5000, fn_wsapoll);
        run_storm("ws2_poll_dns_getaddrinfo", 1, 2000, fn_getaddrinfo);
        run_storm("ws2_poll_dns_getaddrinfo", 8, 1000, fn_getaddrinfo);
    } else if (err == WSAENETUNREACH || err == WSAEADDRNOTAVAIL) {
        static const char *const names[] = { "ws2_udp_rtt", "ws2_udp_overlapped_iocp", "ws2_poll_dns" };
        for (int k = 0; k < 3; k++) printf("STORM %s SKIPPED (loopback unavailable, wsa=%d)\n", names[k], err);
        fflush(stdout);
    } else {
        WSASetLastError(err);
        CHECK(0, "UDP loopback probe");
    }
    WSACleanup();
}

/* ================================================================== 3. fs_shader_cache_mut */
#define BLOB_DWORDS 1024   /* 4 KiB */

typedef struct {
    int tid;
    WCHAR tmp[MAX_PATH], bin[MAX_PATH];
} CacheFile;

static int cache_put(const CacheFile *c, DWORD *blob, DWORD seed)
{
    for (DWORD j = 0; j < BLOB_DWORDS; j++) blob[j] = seed + j;
    return write_file(c->tmp, blob, BLOB_DWORDS * sizeof(DWORD))
        && MoveFileExW(c->tmp, c->bin, MOVEFILE_REPLACE_EXISTING);
}

/* A cache entry's life: written, replaced by a newer one, read back, evicted */
static int op_shader_cache(void *state, int i)
{
    const CacheFile *c = (const CacheFile *)state;
    DWORD blob[BLOB_DWORDS], got[BLOB_DWORDS + 1], n = 0;
    DWORD seed = ((DWORD)c->tid << 24) + ((DWORD)i << 12);
    if (!cache_put(c, blob, ~seed) || !cache_put(c, blob, seed)) return 0;
    HANDLE f = CreateFileW(c->bin, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    int ok = ReadFile(f, got, sizeof(got), &n, NULL) && n == sizeof(blob) && memcmp(got, blob, sizeof(blob)) == 0;
    ok &= CloseHandle(f) && DeleteFileW(c->bin);
    return ok && GetFileAttributesW(c->bin) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND;
}

static void fn_shader_cache(StormCtx *ctx, int tid)
{
    CacheFile c;
    c.tid = tid;
    swprintf(c.tmp, MAX_PATH, L"%ls\\pso_%d.tmp", g_dir, tid);
    swprintf(c.bin, MAX_PATH, L"%ls\\pso_%d.bin", g_dir, tid);
    storm_loop(ctx, tid, 1, op_shader_cache, &c);
}

/* ================================================================== 4. fs_lockfile_ex */
static WCHAR g_db[MAX_PATH];
static volatile LONG g_locked_count;   /* only the file lock guards it */

/* All workers want SQLite's pending byte, beyond the end of the file, each through its own handle */
static int op_lockfile(void *state, int i)
{
    OVERLAPPED ov;
    (void)i;
    memset(&ov, 0, sizeof(ov));
    ov.Offset = 0x40000000;
    if (!LockFileEx((HANDLE)state, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov)) return 0;
    g_locked_count = g_locked_count + 1;
    return UnlockFileEx((HANDLE)state, 0, 1, 0, &ov);
}

static void fn_lockfile(StormCtx *ctx, int tid)
{
    HANDLE f = CreateFileW(g_db, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    storm_loop(ctx, tid, f != INVALID_HANDLE_VALUE, op_lockfile, f);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
}

static void storm_lockfile(int nthreads, int ops)
{
    g_locked_count = 0;
    run_storm("fs_lockfile_ex", nthreads, ops, fn_lockfile);
    CHECK(g_locked_count == nthreads * ops, "LockFileEx excludes the other handles");
}

/* ================================================================== 5. fs_read_dir_changes */
#define WATCH_MAX_OPS 2000

static struct {
    HANDLE dir, armed, stop, seen[MAX_THREADS];
    BYTE stage[MAX_THREADS][WATCH_MAX_OPS];   /* notifications so far for this worker's i-th file */
    volatile LONG bad;
} g_watch;

/* "T_IIII.a" is created, renamed to "T_IIII.b" and deleted: exactly these notifications, in this order */
static int watch_record(const FILE_NOTIFY_INFORMATION *r)
{
    static const DWORD want[4] = { FILE_ACTION_ADDED, FILE_ACTION_RENAMED_OLD_NAME, FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_REMOVED };
    const WCHAR *s = r->FileName;
    if (r->FileNameLength != 8 * sizeof(WCHAR)) return 0;
    int tid = s[0] - L'0', i = (s[2] - L'0') * 1000 + (s[3] - L'0') * 100 + (s[4] - L'0') * 10 + (s[5] - L'0');
    if (tid < 0 || tid >= MAX_THREADS || i < 0 || i >= WATCH_MAX_OPS) return 0;
    int stage = g_watch.stage[tid][i]++;
    if (stage >= 4 || r->Action != want[stage] || s[7] != (stage < 2 ? L'a' : L'b')) return 0;
    return stage < 3 || SetEvent(g_watch.seen[tid]);
}

static DWORD WINAPI watch_proc(void *arg)
{
    static DWORD buf[16384];
    OVERLAPPED ov;
    (void)arg;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE w[2] = { ov.hEvent, g_watch.stop };
    for (;;) {
        DWORD n = 0;
        BOOL pending = ReadDirectoryChangesW(g_watch.dir, buf, sizeof(buf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
        SetEvent(g_watch.armed);
        if (!pending) { InterlockedIncrement(&g_watch.bad); break; }
        if (WaitForMultipleObjects(2, w, FALSE, INFINITE) != WAIT_OBJECT_0) {
            CancelIoEx(g_watch.dir, &ov);
            if (GetOverlappedResult(g_watch.dir, &ov, &n, TRUE) || GetLastError() != ERROR_OPERATION_ABORTED)
                InterlockedIncrement(&g_watch.bad);   /* a notification nobody waits for */
            break;
        }
        if (!GetOverlappedResult(g_watch.dir, &ov, &n, FALSE) || n == 0) {   /* 0 bytes: notifications were lost */
            InterlockedIncrement(&g_watch.bad);
            break;
        }
        const BYTE *p = (const BYTE *)buf;
        for (;;) {
            const FILE_NOTIFY_INFORMATION *r = (const FILE_NOTIFY_INFORMATION *)p;
            if (!watch_record(r) && InterlockedIncrement(&g_watch.bad) == 1)
                fprintf(stderr, "first unexpected notification: action %lu for %.*ls\n", (unsigned long)r->Action,
                        (int)(r->FileNameLength / sizeof(WCHAR)), r->FileName);
            if (!r->NextEntryOffset) break;
            p += r->NextEntryOffset;
        }
    }
    CloseHandle(ov.hEvent);
    return 0;
}

/* Three changes and the wait until the watcher has seen them all */
static int op_dir_changes(void *state, int i)
{
    int tid = *(const int *)state;
    WCHAR a[MAX_PATH], b[MAX_PATH];
    swprintf(a, MAX_PATH, L"%ls\\watched\\%d_%04d.a", g_dir, tid, i);
    swprintf(b, MAX_PATH, L"%ls\\watched\\%d_%04d.b", g_dir, tid, i);
    HANDLE f = CreateFileW(a, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    return f != INVALID_HANDLE_VALUE && CloseHandle(f) && MoveFileExW(a, b, 0) && DeleteFileW(b)
        && WaitForSingleObject(g_watch.seen[tid], WAIT_MS) == WAIT_OBJECT_0;
}

static void fn_dir_changes(StormCtx *ctx, int tid)
{
    storm_loop(ctx, tid, 1, op_dir_changes, &tid);
}

static void storm_dir_changes(int nthreads, int ops)
{
    WCHAR dir[MAX_PATH];
    swprintf(dir, MAX_PATH, L"%ls\\watched", g_dir);
    CHECK(ops <= WATCH_MAX_OPS && CreateDirectoryW(dir, NULL), "create the watched directory");
    memset(&g_watch, 0, sizeof(g_watch));
    g_watch.dir = CreateFileW(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                              OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    g_watch.armed = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_watch.stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < nthreads; i++) g_watch.seen[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, watch_proc, NULL, 0, NULL);
    CHECK(g_watch.dir != INVALID_HANDLE_VALUE && th && WaitForSingleObject(g_watch.armed, WAIT_MS) == WAIT_OBJECT_0, "watcher start");

    run_storm("fs_read_dir_changes", nthreads, ops, fn_dir_changes);

    SetEvent(g_watch.stop);
    CHECK(WaitForSingleObject(th, 30000) == WAIT_OBJECT_0, "watcher end");
    CHECK(g_watch.bad == 0, "every change notified once and in order");
    CloseHandle(th);
    for (int i = 0; i < nthreads; i++) CloseHandle(g_watch.seen[i]);
    CloseHandle(g_watch.stop);
    CloseHandle(g_watch.armed);
    CloseHandle(g_watch.dir);
    CHECK(RemoveDirectoryW(dir), "remove the watched directory");
}

/* ================================================================== 6. ldr_load_free_hot & ldr_actctx_find */
static const WCHAR *const g_dll[2] = { L"version.dll", L"shlwapi.dll" };
static HMODULE g_dll_base[2];

/* both DLLs in one operation, so that every sample has the same mix */
static int op_load_free(void *state, int i)
{
    int ok = 1;
    (void)state; (void)i;
    for (int k = 0; k < 2; k++) {
        HMODULE h = LoadLibraryW(g_dll[k]);
        ok &= h != NULL && h == g_dll_base[k] && FreeLibrary(h);
    }
    return ok;
}

static void fn_load_free(StormCtx *ctx, int tid)
{
    storm_loop(ctx, tid, 1, op_load_free, NULL);
}

static void storm_load_free(void)
{
    BOOL absent[2];
    for (int k = 0; k < 2; k++) {
        absent[k] = GetModuleHandleW(g_dll[k]) == NULL;
        g_dll_base[k] = LoadLibraryW(g_dll[k]);
        CHECK(g_dll_base[k] != NULL, "LoadLibraryW");
    }
    run_storm("ldr_load_free_hot", 1, 2000, fn_load_free);
    run_storm("ldr_load_free_hot", 8, 300, fn_load_free);
    for (int k = 0; k < 2; k++) {
        CHECK(GetModuleHandleW(g_dll[k]) == g_dll_base[k], "still loaded: our reference is left");
        CHECK(FreeLibrary(g_dll_base[k]), "FreeLibrary of the last reference");
        if (absent[k]) CHECK(GetModuleHandleW(g_dll[k]) == NULL, "no reference leaked");
    }
}

static HANDLE g_actctx;

/* a <file> of the active context's manifest, then a name no context has */
static int op_actctx_find(void *state, int i)
{
    ACTCTX_SECTION_KEYED_DATA kd;
    (void)state; (void)i;
    memset(&kd, 0, sizeof(kd));
    kd.cbSize = sizeof(kd);
    if (!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"storm8a_1440.dll", &kd)
        || kd.ulDataFormatVersion != 1 || !kd.lpData || kd.ulAssemblyRosterIndex != 1) return 0;
    return !FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"storm8a_none.dll", &kd)
        && GetLastError() == ERROR_SXS_KEY_NOT_FOUND;
}

static void fn_actctx_find(StormCtx *ctx, int tid)
{
    ULONG_PTR cookie = 0;
    BOOL active = ActivateActCtx(g_actctx, &cookie);
    storm_loop(ctx, tid, active, op_actctx_find, NULL);
    if (active) CHECK(DeactivateActCtx(0, cookie), "DeactivateActCtx");
}

static void storm_actctx(void)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"Titania.Storm8a\" version=\"1.0.0.0\"/>\r\n"
        "  <file name=\"storm8a_1440.dll\"/>\r\n"
        "</assembly>\r\n";
    WCHAR path[MAX_PATH];
    ACTCTXW ac;
    swprintf(path, MAX_PATH, L"%ls\\storm8a.manifest", g_dir);
    CHECK(write_file(path, xml, sizeof(xml) - 1), "write manifest");
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = path;
    g_actctx = CreateActCtxW(&ac);
    CHECK(g_actctx != INVALID_HANDLE_VALUE, "CreateActCtxW");
    CHECK(DeleteFileW(path), "delete manifest");
    if (g_actctx == INVALID_HANDLE_VALUE) return;
    run_storm("ldr_actctx_find", 1, 40000, fn_actctx_find);
    run_storm("ldr_actctx_find", 8, 20000, fn_actctx_find);
    ReleaseActCtx(g_actctx);
}

/* ================================================================== 7. sec_dpapi_cert */
static int op_dpapi(void *state, int i)
{
    int tid = *(const int *)state;
    BYTE plain[256];
    DATA_BLOB in = { sizeof(plain), plain }, key = { 7, (BYTE *)"storm8a" }, enc = { 0, NULL }, out = { 0, NULL };
    WCHAR *desc = NULL;
    for (int j = 0; j < 256; j++) plain[j] = (BYTE)(i * 7 + tid * 31 + j);
    if (!CryptProtectData(&in, L"cookie key", &key, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &enc)) return 0;
    int ok = CryptUnprotectData(&enc, &desc, &key, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out)
        && out.cbData == sizeof(plain) && memcmp(out.pbData, plain, sizeof(plain)) == 0
        && desc && wcscmp(desc, L"cookie key") == 0;
    LocalFree(desc);
    LocalFree(out.pbData);
    LocalFree(enc.pbData);
    return ok;
}

static void fn_dpapi(StormCtx *ctx, int tid)
{
    storm_loop(ctx, tid, 1, op_dpapi, &tid);
}

/* the blob is really bound to its key: another entropy does not open it */
static void check_dpapi_entropy(void)
{
    DATA_BLOB in = { 6, (BYTE *)"secret" }, key = { 7, (BYTE *)"storm8a" }, other = { 7, (BYTE *)"storm8b" };
    DATA_BLOB enc = { 0, NULL }, out = { 0, NULL };
    CHECK(CryptProtectData(&in, NULL, &key, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &enc), "CryptProtectData");
    CHECK(!CryptUnprotectData(&enc, NULL, &other, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out), "wrong entropy accepted");
    LocalFree(enc.pbData);
}

static BYTE g_cert_sha1[20];

static int op_cert_store(void *state, int i)
{
    CRYPT_HASH_BLOB want = { sizeof(g_cert_sha1), g_cert_sha1 };
    BYTE sha1[20];
    DWORD n = sizeof(sha1);
    (void)state; (void)i;
    HCERTSTORE st = CertOpenSystemStoreW(0, L"ROOT");
    if (!st) return 0;
    PCCERT_CONTEXT c = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &want, NULL);
    int ok = c && CryptHashCertificate(0, CALG_SHA1, 0, c->pbCertEncoded, c->cbCertEncoded, sha1, &n)
        && n == sizeof(sha1) && memcmp(sha1, g_cert_sha1, sizeof(sha1)) == 0;
    if (c) CertFreeCertificateContext(c);
    return CertCloseStore(st, CERT_CLOSE_STORE_CHECK_FLAG) && ok;
}

static void fn_cert_store(StormCtx *ctx, int tid)
{
    storm_loop(ctx, tid, 1, op_cert_store, NULL);
}

/* this program has no signature: a definite answer that needs no certificate of the test's own */
static int op_wintrust(void *state, int i)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO fi;
    WINTRUST_DATA wd;
    (void)i;
    memset(&fi, 0, sizeof(fi));
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = (const WCHAR *)state;
    memset(&wd, 0, sizeof(wd));
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG r = WinVerifyTrust(NULL, &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    return WinVerifyTrust(NULL, &action, &wd) == ERROR_SUCCESS && r == TRUST_E_NOSIGNATURE;
}

static void fn_wintrust(StormCtx *ctx, int tid)
{
    WCHAR self[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, self, MAX_PATH);
    storm_loop(ctx, tid, n > 0 && n < MAX_PATH, op_wintrust, self);
}

static void storm_sec(void)
{
    check_dpapi_entropy();
    run_storm("sec_dpapi_cert_protect", 1, 1000, fn_dpapi);
    run_storm("sec_dpapi_cert_protect", 8, 500, fn_dpapi);

    HCERTSTORE st = CertOpenSystemStoreW(0, L"ROOT");
    PCCERT_CONTEXT c = st ? CertEnumCertificatesInStore(st, NULL) : NULL;
    DWORD n = sizeof(g_cert_sha1);
    BOOL have = c && CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, g_cert_sha1, &n) && n == sizeof(g_cert_sha1);
    CHECK(have, "a certificate in the ROOT store");
    if (c) CertFreeCertificateContext(c);
    if (st) CertCloseStore(st, 0);
    if (have) {
        run_storm("sec_dpapi_cert_store", 1, 500, fn_cert_store);
        run_storm("sec_dpapi_cert_store", 8, 100, fn_cert_store);
    }

    run_storm("sec_dpapi_cert_wintrust", 1, 200, fn_wintrust);
    run_storm("sec_dpapi_cert_wintrust", 8, 50, fn_wintrust);
}

int main(void)
{
    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QueryPerformanceFrequency");
    g_qpc_ns_per_tick = 1e9 / (double)freq.QuadPart;

    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 60, "GetTempPathW");
    swprintf(g_dir, MAX_PATH, L"%lstt_storm8a_1440_%lu", tmp, (unsigned long)GetCurrentProcessId());
    if (n == 0 || n >= MAX_PATH - 60 || !CreateDirectoryW(g_dir, NULL)) {
        printf("TEST_PERF_STORM_NET_FS_LDR_1440 FAILED (no temp directory, gle=%lu)\n", (unsigned long)GetLastError());
        return 1;
    }

    int64_t suite_t0 = qpc_now();

    storm_net();

    run_storm("fs_shader_cache_mut", 1, 200, fn_shader_cache);
    run_storm("fs_shader_cache_mut", 8, 50, fn_shader_cache);

    swprintf(g_db, MAX_PATH, L"%ls\\storm.db", g_dir);
    CHECK(write_file(g_db, "SQLite", 6), "create database file");
    storm_lockfile(1, 10000);
    storm_lockfile(8, 1000);
    CHECK(DeleteFileW(g_db), "delete database file");

    storm_dir_changes(1, 300);
    storm_dir_changes(8, 60);

    storm_load_free();
    storm_actctx();
    storm_sec();

    int64_t suite_t1 = qpc_now();
    CHECK(RemoveDirectoryW(g_dir), "remove temp directory");
    printf("SUITE_WALL_MS=%.2f FAIL=%ld\n", (double)(suite_t1 - suite_t0) * g_qpc_ns_per_tick / 1e6, (long)g_fail);

    if (g_fail != 0) {
        printf("TEST_PERF_STORM_NET_FS_LDR_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_PERF_STORM_NET_FS_LDR_1440 OK\n");
    return 0;
}
