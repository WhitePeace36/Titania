/* Performance Storm Benchmark Suite 3: Loader, Heap, Filesystem, Registry, Winsock & TLS/FLS
 * Structured output per storm:
 *   STORM <name> threads=<N> ops=<K> wall_ms=<M> ns_op=<X> p50_ns=<P50> p99_ns=<P99> ops_s=<R>
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_THREADS 8
#define MAX_SAMPLES 256

static volatile LONG g_checks;
static volatile LONG g_fails;
static volatile LONG g_fail_prints;
static double g_qpc_ns_per_tick;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        if (InterlockedIncrement(&g_fail_prints) <= 32) { \
            printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        } \
    } \
} while (0)

static inline LONGLONG qpc_now(void)
{
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return c.QuadPart;
}

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

typedef void (*storm_fn_t)(int tid, int iter_start, int count, void *ctx);

typedef struct {
    storm_fn_t fn;
    void *ctx;
    int tid;
    int iters;
    int ops_per_iter;
    int batch;
    volatile LONG *ready;
    volatile LONG *go;
    double samples[MAX_SAMPLES];
    int nsamples;
} storm_worker_t;

static DWORD WINAPI storm_worker_proc(LPVOID param)
{
    storm_worker_t *w = (storm_worker_t *)param;
    int batch = w->batch > 0 ? w->batch : 1;
    int chunks = (w->iters + batch - 1) / batch;
    int stride = chunks / MAX_SAMPLES;
    if (stride < 1) stride = 1;

    /* 1-batch warmup before timed barrier */
    w->fn(w->tid, 0, batch < w->iters ? batch : w->iters, w->ctx);

    InterlockedIncrement(w->ready);
    while (InterlockedCompareExchange(w->go, 0, 0) == 0)
        YieldProcessor();

    int done = 0;
    int chunk = 0;
    int nsamples = 0;
    while (done < w->iters) {
        int n = w->iters - done;
        if (n > batch) n = batch;
        if ((chunk % stride) == 0 && nsamples < MAX_SAMPLES) {
            LONGLONG t0 = qpc_now();
            w->fn(w->tid, done, n, w->ctx);
            LONGLONG t1 = qpc_now();
            double dt_ns = (double)(t1 - t0) * g_qpc_ns_per_tick;
            w->samples[nsamples++] = dt_ns / (double)(n * w->ops_per_iter);
        } else {
            w->fn(w->tid, done, n, w->ctx);
        }
        done += n;
        chunk++;
    }
    w->nsamples = nsamples;
    return 0;
}

static void print_storm(const char *name, int nthreads, unsigned long total_ops,
                        double wall_ns, double *samples, int nsamples)
{
    double p50 = 0.0, p99 = 0.0;
    if (nsamples > 0) {
        qsort(samples, (size_t)nsamples, sizeof(double), cmp_double);
        int i50 = (nsamples * 50) / 100;
        int i99 = (nsamples * 99) / 100;
        if (i50 >= nsamples) i50 = nsamples - 1;
        if (i99 >= nsamples) i99 = nsamples - 1;
        p50 = samples[i50];
        p99 = samples[i99];
    }
    double wall_ms = wall_ns / 1e6;
    double ns_op = (total_ops > 0) ? (wall_ns / (double)total_ops) : 0.0;
    double ops_s = (wall_ns > 0.0) ? ((double)total_ops * 1e9 / wall_ns) : 0.0;
    printf("STORM %-20s threads=%d ops=%lu wall_ms=%.2f ns_op=%.1f p50_ns=%.1f p99_ns=%.1f ops_s=%.0f\n",
           name, nthreads, total_ops, wall_ms, ns_op, p50, p99, ops_s);
    fflush(stdout);
}

static void run_storm(const char *name, int nthreads, int iters_per_thread,
                      int ops_per_iter, int batch, storm_fn_t fn, void *ctx)
{
    storm_worker_t workers[MAX_THREADS];
    HANDLE th[MAX_THREADS];
    volatile LONG ready = 0;
    volatile LONG go = 0;

    for (int i = 0; i < nthreads; i++) {
        memset(&workers[i], 0, sizeof(workers[i]));
        workers[i].fn = fn;
        workers[i].ctx = ctx;
        workers[i].tid = i;
        workers[i].iters = iters_per_thread;
        workers[i].ops_per_iter = ops_per_iter;
        workers[i].batch = batch;
        workers[i].ready = &ready;
        workers[i].go = &go;
        th[i] = CreateThread(NULL, 0, storm_worker_proc, &workers[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread failed for %s tid=%d", name, i);
    }

    while (InterlockedCompareExchange(&ready, 0, 0) < nthreads)
        Sleep(0);

    LONGLONG t0 = qpc_now();
    InterlockedExchange(&go, 1);
    DWORD wr = WaitForMultipleObjects((DWORD)nthreads, th, TRUE, INFINITE);
    LONGLONG t1 = qpc_now();
    CHECK(wr == WAIT_OBJECT_0, "WaitForMultipleObjects failed for %s wr=%lu", name, (unsigned long)wr);

    double all_samples[MAX_THREADS * MAX_SAMPLES];
    int nsamples = 0;
    for (int i = 0; i < nthreads; i++) {
        CloseHandle(th[i]);
        for (int j = 0; j < workers[i].nsamples; j++)
            all_samples[nsamples++] = workers[i].samples[j];
    }

    unsigned long total_ops = (unsigned long)nthreads * (unsigned long)iters_per_thread * (unsigned long)ops_per_iter;
    double wall_ns = (double)(t1 - t0) * g_qpc_ns_per_tick;
    print_storm(name, nthreads, total_ops, wall_ns, all_samples, nsamples);
}

/* ================================================================ 1. ldr_getmod */
typedef struct {
    HMODULE k32;
    HMODULE apiset_mod;
} ldr_getmod_ctx_t;

static void fn_ldr_getmod(int tid, int start, int count, void *vctx)
{
    (void)tid; (void)start;
    ldr_getmod_ctx_t *c = (ldr_getmod_ctx_t *)vctx;
    int bad = 0;
    for (int i = 0; i < count; i++) {
        HMODULE h1 = GetModuleHandleW(L"kernel32.dll");
        HMODULE h2 = GetModuleHandleA("api-ms-win-crt-string-l1-1-0.dll");
        HMODULE h3 = GetModuleHandleW(L"no_such_dll_1440.dll");
        if (h1 != c->k32 || h2 != c->apiset_mod || h3 != NULL) bad++;
    }
    if (bad) CHECK(0, "ldr_getmod mismatch count=%d", bad);
}

/* ================================================================ 2. ldr_getproc */
typedef struct {
    HMODULE k32;
    FARPROC by_name;
    WORD ord;
    FARPROC by_ord;
} ldr_getproc_ctx_t;

static void fn_ldr_getproc(int tid, int start, int count, void *vctx)
{
    (void)tid; (void)start;
    ldr_getproc_ctx_t *c = (ldr_getproc_ctx_t *)vctx;
    int bad = 0;
    for (int i = 0; i < count; i++) {
        FARPROC p1 = GetProcAddress(c->k32, "GetTickCount");
        FARPROC p2 = GetProcAddress(c->k32, MAKEINTRESOURCEA(c->ord));
        FARPROC p3 = GetProcAddress(c->k32, "NoSuchExport_1440_Perf");
        if (p1 != c->by_name || p2 != c->by_ord || p3 != NULL) bad++;
    }
    if (bad) CHECK(0, "ldr_getproc mismatch count=%d", bad);
}

/* ================================================================ 3. ldr_find_addr */
typedef struct {
    LPCWSTR addrs[3];
    HMODULE mods[3];
} ldr_find_addr_ctx_t;

static void fn_ldr_find_addr(int tid, int start, int count, void *vctx)
{
    (void)tid;
    ldr_find_addr_ctx_t *c = (ldr_find_addr_ctx_t *)vctx;
    int bad = 0;
    for (int i = 0; i < count; i++) {
        int idx = (start + i) % 3;
        HMODULE hm = NULL;
        BOOL ok = GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            c->addrs[idx], &hm);
        if (!ok || hm != c->mods[idx]) bad++;
    }
    if (bad) CHECK(0, "ldr_find_addr mismatch count=%d", bad);
}

/* ================================================================ 4. heap_alloc_free */
typedef struct {
    HANDLE heap;
    SIZE_T size;
} heap_ctx_t;

#define HEAP_BATCH 8

static void fn_heap_alloc_free(int tid, int start, int count, void *vctx)
{
    heap_ctx_t *c = (heap_ctx_t *)vctx;
    int bad = 0;
    BYTE tag = (BYTE)(0x40 + tid);
    volatile BYTE *ptrs[HEAP_BATCH];
    for (int i = 0; i < count; i++) {
        for (int j = 0; j < HEAP_BATCH; j++) {
            volatile BYTE *p = (volatile BYTE *)HeapAlloc(c->heap, 0, c->size);
            ptrs[j] = p;
            if (!p) { bad++; continue; }
            p[0] = tag;
            p[c->size - 1] = (BYTE)(start + i + j);
            if (p[0] != tag) bad++;
        }
        for (int j = 0; j < HEAP_BATCH; j++) {
            if (ptrs[j] && !HeapFree(c->heap, 0, (LPVOID)ptrs[j])) bad++;
        }
    }
    if (bad) CHECK(0, "heap_alloc_free size=%lu bad=%d", (unsigned long)c->size, bad);
}

/* ================================================================ 5. fs_stat_open */
#define FS_NUM_FILES 200
#define FS_FILE_SIZE 4096

typedef struct {
    WCHAR dir[MAX_PATH];
    WCHAR exact[FS_NUM_FILES][MAX_PATH];
    WCHAR mixed[FS_NUM_FILES][MAX_PATH];
    WCHAR miss[MAX_THREADS][MAX_PATH];
} fs_ctx_t;

static void fn_fs_stat(int tid, int start, int count, void *vctx)
{
    fs_ctx_t *c = (fs_ctx_t *)vctx;
    int bad = 0;
    for (int i = 0; i < count; i++) {
        int idx = (start + i + tid * 17) % FS_NUM_FILES;
        DWORD a1 = GetFileAttributesW(c->exact[idx]);
        DWORD a2 = GetFileAttributesW(c->mixed[idx]);
        DWORD a3 = GetFileAttributesW(c->miss[tid]);
        if (a1 == INVALID_FILE_ATTRIBUTES || (a1 & FILE_ATTRIBUTE_DIRECTORY)) bad++;
        if (a2 == INVALID_FILE_ATTRIBUTES || (a2 & FILE_ATTRIBUTE_DIRECTORY)) bad++;
        if (a3 != INVALID_FILE_ATTRIBUTES) bad++;
    }
    if (bad) CHECK(0, "fs_stat mismatch count=%d", bad);
}

static void fn_fs_open_read(int tid, int start, int count, void *vctx)
{
    fs_ctx_t *c = (fs_ctx_t *)vctx;
    BYTE buf[FS_FILE_SIZE];
    int bad = 0;
    for (int i = 0; i < count; i++) {
        int idx = (start + i + tid * 23) % FS_NUM_FILES;
        HANDLE hf = CreateFileW(c->exact[idx], GENERIC_READ, FILE_SHARE_READ,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf == INVALID_HANDLE_VALUE) { bad++; continue; }
        DWORD got = 0;
        BOOL ok = ReadFile(hf, buf, FS_FILE_SIZE, &got, NULL);
        BYTE want = (BYTE)(idx ^ 0xA5);
        if (!ok || got != FS_FILE_SIZE || buf[0] != want || buf[FS_FILE_SIZE - 1] != want) bad++;
        if (!CloseHandle(hf)) bad++;
    }
    if (bad) CHECK(0, "fs_open_read mismatch count=%d", bad);
}

/* NtOpenFile of "\\??\\C:\\...", as the CRT-less loaders and anti-cheats open files */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } nt_us_t;
typedef struct { ULONG Length; HANDLE RootDirectory; nt_us_t *ObjectName; ULONG Attributes; void *sd, *qos; } nt_oa_t;
static LONG (WINAPI *nt_open_file)(HANDLE *, ACCESS_MASK, nt_oa_t *, ULONG_PTR *, ULONG, ULONG);
static void fn_fs_nt_open(int tid, int start, int count, void *vctx)
{
    fs_ctx_t *c = (fs_ctx_t *)vctx;
    int bad = 0;
    for (int i = 0; i < count; i++) {
        WCHAR name[MAX_PATH + 4];
        int n = swprintf(name, MAX_PATH + 4, L"\\??\\%ls", c->exact[(start + i + tid * 23) % FS_NUM_FILES]);
        nt_us_t us = { (USHORT)(n * 2), (USHORT)(n * 2), name };
        nt_oa_t oa = { sizeof oa, NULL, &us, 0x40, NULL, NULL };
        ULONG_PTR io[2];
        HANDLE h = NULL;
        if (nt_open_file(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, io, 7, 0x60) || !CloseHandle(h)) bad++;
    }
    if (bad) CHECK(0, "fs_nt_open mismatch count=%d", bad);
}

/* ================================================================ 6. reg_open_query */
#define REG_TEST_SUBKEY L"Software\\TitaniaStorm1440\\Level1\\Level2"
#define REG_TEST_DWORD  0x1440CAFEu

static void fn_reg_open_query(int tid, int start, int count, void *vctx)
{
    (void)tid; (void)start; (void)vctx;
    int bad = 0;
    WCHAR sbuf[64];
    for (int i = 0; i < count; i++) {
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_TEST_SUBKEY, 0, KEY_READ, &hk) != ERROR_SUCCESS || !hk) {
            bad++;
            continue;
        }
        DWORD type = 0, val = 0, cb = sizeof(val);
        LONG r1 = RegQueryValueExW(hk, L"Count", NULL, &type, (LPBYTE)&val, &cb);
        DWORD stype = 0, scb = sizeof(sbuf);
        LONG r2 = RegQueryValueExW(hk, L"Label", NULL, &stype, (LPBYTE)sbuf, &scb);
        LONG r3 = RegCloseKey(hk);
        if (r1 != ERROR_SUCCESS || type != REG_DWORD || val != REG_TEST_DWORD) bad++;
        if (r2 != ERROR_SUCCESS || stype != REG_SZ || wcscmp(sbuf, L"TitaniaPerfStorm") != 0) bad++;
        if (r3 != ERROR_SUCCESS) bad++;
    }
    if (bad) CHECK(0, "reg_open_query mismatch count=%d", bad);
}

/* ================================================================ 7. ws2_loopback_tcp */
static int send_all(SOCKET s, const char *buf, int len)
{
    int off = 0;
    while (off < len) {
        int r = send(s, buf + off, len - off, 0);
        if (r <= 0) return -1;
        off += r;
    }
    return 0;
}

static int recv_all(SOCKET s, char *buf, int len)
{
    int off = 0;
    while (off < len) {
        int r = recv(s, buf + off, len - off, 0);
        if (r <= 0) return -1;
        off += r;
    }
    return 0;
}

static int make_loopback_pair(SOCKET *out_cli, SOCKET *out_srv, int *out_wsa_err)
{
    *out_cli = INVALID_SOCKET;
    *out_srv = INVALID_SOCKET;
    *out_wsa_err = 0;

    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (lst == INVALID_SOCKET) { *out_wsa_err = WSAGetLastError(); return -1; }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;

    if (bind(lst, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        listen(lst, 4) != 0) {
        *out_wsa_err = WSAGetLastError();
        closesocket(lst);
        return -1;
    }
    int slen = sizeof(sa);
    if (getsockname(lst, (struct sockaddr *)&sa, &slen) != 0) {
        *out_wsa_err = WSAGetLastError();
        closesocket(lst);
        return -1;
    }

    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (cli == INVALID_SOCKET) {
        *out_wsa_err = WSAGetLastError();
        closesocket(lst);
        return -1;
    }
    if (connect(cli, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        *out_wsa_err = WSAGetLastError();
        closesocket(cli);
        closesocket(lst);
        return -1;
    }
    SOCKET srv = accept(lst, NULL, NULL);
    closesocket(lst);
    if (srv == INVALID_SOCKET) {
        *out_wsa_err = WSAGetLastError();
        closesocket(cli);
        return -1;
    }

    int one = 1;
    setsockopt(cli, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    setsockopt(srv, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    *out_cli = cli;
    *out_srv = srv;
    return 0;
}

typedef struct {
    SOCKET cli;
    SOCKET srv;
    int iters;
    int pair_id;
    volatile LONG *ready;
    volatile LONG *go;
    double samples[MAX_SAMPLES];
    int nsamples;
} tcp_pair_t;

static DWORD WINAPI tcp_server_proc(LPVOID param)
{
    tcp_pair_t *p = (tcp_pair_t *)param;
    char buf[64];
    InterlockedIncrement(p->ready);
    for (int i = 0; i < p->iters; i++) {
        if (recv_all(p->srv, buf, sizeof(buf)) != 0 ||
            send_all(p->srv, buf, sizeof(buf)) != 0) {
            CHECK(0, "tcp_server pair=%d iter=%d failed wsa=%d", p->pair_id, i, WSAGetLastError());
            break;
        }
    }
    return 0;
}

static DWORD WINAPI tcp_client_proc(LPVOID param)
{
    tcp_pair_t *p = (tcp_pair_t *)param;
    char tx[64], rx[64];
    memset(tx, 0x33 + p->pair_id, sizeof(tx));
    int stride = p->iters / MAX_SAMPLES;
    if (stride < 1) stride = 1;
    int nsamples = 0;

    InterlockedIncrement(p->ready);
    while (InterlockedCompareExchange(p->go, 0, 0) == 0)
        YieldProcessor();

    int bad = 0;
    for (int i = 0; i < p->iters; i++) {
        tx[0] = (char)(i & 0xFF);
        tx[63] = (char)((i >> 8) & 0xFF);
        int do_sample = ((i % stride) == 0 && nsamples < MAX_SAMPLES);
        LONGLONG t0 = do_sample ? qpc_now() : 0;
        if (send_all(p->cli, tx, sizeof(tx)) != 0 ||
            recv_all(p->cli, rx, sizeof(rx)) != 0) {
            bad++;
            break;
        }
        if (do_sample) {
            LONGLONG t1 = qpc_now();
            p->samples[nsamples++] = (double)(t1 - t0) * g_qpc_ns_per_tick;
        }
        if (rx[0] != tx[0] || rx[63] != tx[63]) bad++;
    }
    if (bad) CHECK(0, "tcp_client pair=%d bad=%d", p->pair_id, bad);
    p->nsamples = nsamples;
    return 0;
}

static void run_ws2_tcp_storm(const char *name, int npairs, int iters_per_pair)
{
    tcp_pair_t pairs[4];
    HANDLE th[8];
    volatile LONG ready = 0;
    volatile LONG go = 0;

    for (int i = 0; i < npairs; i++) {
        memset(&pairs[i], 0, sizeof(pairs[i]));
        int werr = 0;
        int rc = make_loopback_pair(&pairs[i].cli, &pairs[i].srv, &werr);
        CHECK(rc == 0, "make_loopback_pair failed wsa=%d", werr);
        if (rc != 0) return;
        pairs[i].iters = iters_per_pair;
        pairs[i].pair_id = i;
        pairs[i].ready = &ready;
        pairs[i].go = &go;
        th[i * 2] = CreateThread(NULL, 0, tcp_server_proc, &pairs[i], 0, NULL);
        th[i * 2 + 1] = CreateThread(NULL, 0, tcp_client_proc, &pairs[i], 0, NULL);
        CHECK(th[i * 2] != NULL && th[i * 2 + 1] != NULL, "CreateThread tcp failed");
    }

    while (InterlockedCompareExchange(&ready, 0, 0) < npairs * 2)
        Sleep(0);

    LONGLONG t0 = qpc_now();
    InterlockedExchange(&go, 1);
    DWORD wr = WaitForMultipleObjects((DWORD)(npairs * 2), th, TRUE, INFINITE);
    LONGLONG t1 = qpc_now();
    CHECK(wr == WAIT_OBJECT_0, "tcp wait failed wr=%lu", (unsigned long)wr);

    double all_samples[4 * MAX_SAMPLES];
    int nsamples = 0;
    for (int i = 0; i < npairs; i++) {
        CloseHandle(th[i * 2]);
        CloseHandle(th[i * 2 + 1]);
        closesocket(pairs[i].cli);
        closesocket(pairs[i].srv);
        for (int j = 0; j < pairs[i].nsamples; j++)
            all_samples[nsamples++] = pairs[i].samples[j];
    }

    unsigned long total_ops = (unsigned long)npairs * (unsigned long)iters_per_pair;
    double wall_ns = (double)(t1 - t0) * g_qpc_ns_per_tick;
    print_storm(name, npairs * 2, total_ops, wall_ns, all_samples, nsamples);
}

typedef struct {
    SOCKET cli[MAX_THREADS];
    SOCKET srv[MAX_THREADS];
} ws2_select_ctx_t;

static void fn_ws2_select(int tid, int start, int count, void *vctx)
{
    (void)start;
    ws2_select_ctx_t *c = (ws2_select_ctx_t *)vctx;
    SOCKET s = c->srv[tid];
    int bad = 0;
    for (int i = 0; i < count; i++) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        struct timeval tv = { 0, 0 };
        int r = select(0, &rfds, NULL, NULL, &tv);
        if (r != 1 || !FD_ISSET(s, &rfds)) bad++;
    }
    if (bad) CHECK(0, "ws2_select tid=%d bad=%d", tid, bad);
}

/* ================================================================ 8. tls_fls_ops */
typedef struct {
    DWORD slot;
} slot_ctx_t;

static void fn_tls_ops(int tid, int start, int count, void *vctx)
{
    slot_ctx_t *c = (slot_ctx_t *)vctx;
    int bad = 0;
    uintptr_t base = (uintptr_t)(tid + 1) << 20;
    for (int i = 0; i < count; i++) {
        LPVOID v = (LPVOID)(base | (uintptr_t)(start + i + 1));
        if (!TlsSetValue(c->slot, v) || TlsGetValue(c->slot) != v) bad++;
    }
    if (bad) CHECK(0, "tls_ops tid=%d bad=%d", tid, bad);
}

static void fn_fls_ops(int tid, int start, int count, void *vctx)
{
    slot_ctx_t *c = (slot_ctx_t *)vctx;
    int bad = 0;
    uintptr_t base = (uintptr_t)(tid + 1) << 20;
    for (int i = 0; i < count; i++) {
        LPVOID v = (LPVOID)(base | (uintptr_t)(start + i + 1));
        if (!FlsSetValue(c->slot, v) || FlsGetValue(c->slot) != v) bad++;
    }
    if (bad) CHECK(0, "fls_ops tid=%d bad=%d", tid, bad);
}

/* ================================================================ main */
int main(void)
{
    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QPF failed");
    g_qpc_ns_per_tick = 1e9 / (double)freq.QuadPart;

    /* 1. ldr_getmod */
    {
        HMODULE h_api_load = LoadLibraryA("api-ms-win-crt-string-l1-1-0.dll");
        CHECK(h_api_load != NULL, "LoadLibraryA(api-ms-win-crt-string-l1-1-0.dll) failed gle=%lu",
              (unsigned long)GetLastError());
        ldr_getmod_ctx_t ctx;
        ctx.k32 = GetModuleHandleW(L"kernel32.dll");
        ctx.apiset_mod = GetModuleHandleA("api-ms-win-crt-string-l1-1-0.dll");
        CHECK(ctx.k32 != NULL && ctx.apiset_mod != NULL, "ldr_getmod setup failed");
        SetLastError(0);
        CHECK(GetModuleHandleW(L"no_such_dll_1440.dll") == NULL &&
              GetLastError() == ERROR_MOD_NOT_FOUND, "ldr_getmod miss gle=%lu", (unsigned long)GetLastError());

        run_storm("ldr_getmod", 1, 80000, 3, 16, fn_ldr_getmod, &ctx);
        run_storm("ldr_getmod", 8, 80000, 3, 16, fn_ldr_getmod, &ctx);
        if (h_api_load) FreeLibrary(h_api_load);
    }

    /* 2. ldr_getproc */
    {
        ldr_getproc_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.k32 = GetModuleHandleW(L"kernel32.dll");
        ctx.by_name = GetProcAddress(ctx.k32, "GetTickCount");
        for (WORD ord = 1; ord < 2000; ord++) {
            FARPROC p = GetProcAddress(ctx.k32, MAKEINTRESOURCEA(ord));
            if (p) { ctx.ord = ord; ctx.by_ord = p; break; }
        }
        CHECK(ctx.by_name != NULL && ctx.by_ord != NULL && ctx.ord != 0,
              "ldr_getproc setup failed ord=%u", (unsigned)ctx.ord);
        SetLastError(0);
        CHECK(GetProcAddress(ctx.k32, "NoSuchExport_1440_Perf") == NULL &&
              GetLastError() == ERROR_PROC_NOT_FOUND, "ldr_getproc miss gle=%lu", (unsigned long)GetLastError());

        run_storm("ldr_getproc", 1, 600000, 3, 32, fn_ldr_getproc, &ctx);
        run_storm("ldr_getproc", 8, 400000, 3, 32, fn_ldr_getproc, &ctx);
    }

    /* 3. ldr_find_addr */
    {
        ldr_find_addr_ctx_t ctx;
        HMODULE h_k32 = GetModuleHandleW(L"kernel32.dll");
        HMODULE h_nt = GetModuleHandleW(L"ntdll.dll");
        HMODULE h_exe = GetModuleHandleW(NULL);
        FARPROC p_k32 = GetProcAddress(h_k32, "GetTickCount");
        FARPROC p_nt = GetProcAddress(h_nt, "RtlGetVersion");
        ctx.addrs[0] = (LPCWSTR)(const void *)p_k32;
        ctx.mods[0] = h_k32;
        ctx.addrs[1] = (LPCWSTR)(const void *)p_nt;
        ctx.mods[1] = h_nt;
        ctx.addrs[2] = (LPCWSTR)(const void *)&fn_ldr_find_addr;
        ctx.mods[2] = h_exe;
        CHECK(h_k32 && h_nt && h_exe && p_k32 && p_nt, "ldr_find_addr setup failed");
        HMODULE bogus = (HMODULE)(uintptr_t)0x1;
        CHECK(!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCWSTR)(uintptr_t)0x1000, &bogus), "ldr_find_addr bogus addr unexpectedly succeeded");

        run_storm("ldr_find_addr", 1, 2000000, 1, 64, fn_ldr_find_addr, &ctx);
        run_storm("ldr_find_addr", 8, 1000000, 1, 64, fn_ldr_find_addr, &ctx);
    }

    /* 4. heap_alloc_free (64B & 4KB on default process heap) */
    {
        heap_ctx_t c64 = { GetProcessHeap(), 64 };
        heap_ctx_t c4k = { GetProcessHeap(), 4096 };
        CHECK(c64.heap != NULL, "GetProcessHeap failed");

        run_storm("heap_alloc_free_64", 1, 200000, HEAP_BATCH, 16, fn_heap_alloc_free, &c64);
        run_storm("heap_alloc_free_64", 8, 100000, HEAP_BATCH, 16, fn_heap_alloc_free, &c64);
        run_storm("heap_alloc_free_4k", 1, 100000, HEAP_BATCH, 16, fn_heap_alloc_free, &c4k);
        run_storm("heap_alloc_free_4k", 8,  50000, HEAP_BATCH, 16, fn_heap_alloc_free, &c4k);
    }

    /* 5. fs_stat_open (200 sibling files) */
    {
        fs_ctx_t *fs = (fs_ctx_t *)calloc(1, sizeof(*fs));
        CHECK(fs != NULL, "calloc fs_ctx failed");
        if (fs) {
            WCHAR tmp[MAX_PATH];
            DWORD n = GetTempPathW(MAX_PATH, tmp);
            CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW failed");
            swprintf(fs->dir, MAX_PATH, L"%stt_storm_1440_%lu", tmp, (unsigned long)GetCurrentProcessId());
            CreateDirectoryW(fs->dir, NULL);
            DWORD dattr = GetFileAttributesW(fs->dir);
            CHECK(dattr != INVALID_FILE_ATTRIBUTES && (dattr & FILE_ATTRIBUTE_DIRECTORY), "temp dir create failed");

            BYTE fbuf[FS_FILE_SIZE];
            for (int i = 0; i < FS_NUM_FILES; i++) {
                swprintf(fs->exact[i], MAX_PATH, L"%s\\File_%03d.dat", fs->dir, i);
                swprintf(fs->mixed[i], MAX_PATH, L"%s\\fIlE_%03d.DaT", fs->dir, i);
                memset(fbuf, (BYTE)(i ^ 0xA5), sizeof(fbuf));
                HANDLE hf = CreateFileW(fs->exact[i], GENERIC_WRITE, 0, NULL,
                                        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                DWORD wr = 0;
                CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, fbuf, FS_FILE_SIZE, &wr, NULL) &&
                      wr == FS_FILE_SIZE, "create sibling file %d failed", i);
                if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            }
            for (int t = 0; t < MAX_THREADS; t++)
                swprintf(fs->miss[t], MAX_PATH, L"%s\\no_such_1440_%d.dat", fs->dir, t);

            run_storm("fs_stat",      1, 2500, 3, 1, fn_fs_stat,      fs);
            run_storm("fs_stat",      8, 2500, 3, 1, fn_fs_stat,      fs);
            run_storm("fs_open_read", 1, 1800, 1, 1, fn_fs_open_read, fs);
            run_storm("fs_open_read", 8, 1000, 1, 1, fn_fs_open_read, fs);
            *(FARPROC *)&nt_open_file = GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtOpenFile");
            run_storm("fs_nt_open",   1, 1800, 1, 1, fn_fs_nt_open,   fs);
            run_storm("fs_nt_open",   8, 1000, 1, 1, fn_fs_nt_open,   fs);

            for (int i = 0; i < FS_NUM_FILES; i++)
                DeleteFileW(fs->exact[i]);
            RemoveDirectoryW(fs->dir);
            free(fs);
        }
    }

    /* 6. reg_open_query */
    {
        HKEY hk = NULL;
        LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, REG_TEST_SUBKEY, 0, NULL, 0,
                                  KEY_READ | KEY_WRITE, NULL, &hk, NULL);
        CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW failed rc=%ld", rc);
        if (rc == ERROR_SUCCESS && hk) {
            DWORD val = REG_TEST_DWORD;
            const WCHAR *lbl = L"TitaniaPerfStorm";
            CHECK(RegSetValueExW(hk, L"Count", 0, REG_DWORD, (const BYTE *)&val, sizeof(val)) == ERROR_SUCCESS,
                  "RegSetValueExW Count failed");
            CHECK(RegSetValueExW(hk, L"Label", 0, REG_SZ, (const BYTE *)lbl,
                                 (DWORD)((wcslen(lbl) + 1) * sizeof(WCHAR))) == ERROR_SUCCESS,
                  "RegSetValueExW Label failed");
            RegCloseKey(hk);

            run_storm("reg_open_query", 1, 100000, 1, 4, fn_reg_open_query, NULL);
            run_storm("reg_open_query", 8,  25000, 1, 4, fn_reg_open_query, NULL);

            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaStorm1440\\Level1\\Level2");
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaStorm1440\\Level1");
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaStorm1440");
        }
    }

    /* 7. ws2_loopback_tcp (4 pairs = 8T + 1 pair = 2T) & ws2_select (1T & 8T) */
    {
        WSADATA wsa;
        int wr = WSAStartup(MAKEWORD(2, 2), &wsa);
        CHECK(wr == 0, "WSAStartup failed=%d", wr);
        if (wr == 0) {
            SOCKET probe_c = INVALID_SOCKET, probe_s = INVALID_SOCKET;
            int werr = 0;
            if (make_loopback_pair(&probe_c, &probe_s, &werr) != 0 &&
                (werr == WSAENETUNREACH || werr == WSAEADDRNOTAVAIL)) {
                printf("STORM ws2_loopback_tcp     SKIPPED (loopback unavailable, wsa=%d)\n", werr);
                fflush(stdout);
            } else {
                CHECK(probe_c != INVALID_SOCKET && probe_s != INVALID_SOCKET,
                      "loopback probe failed wsa=%d", werr);
                if (probe_c != INVALID_SOCKET) closesocket(probe_c);
                if (probe_s != INVALID_SOCKET) closesocket(probe_s);

                run_ws2_tcp_storm("ws2_tcp_rtt", 1, 3000);
                run_ws2_tcp_storm("ws2_tcp_rtt", 4, 2500);

                ws2_select_ctx_t sctx;
                int ok = 1;
                for (int i = 0; i < MAX_THREADS; i++) {
                    sctx.cli[i] = INVALID_SOCKET;
                    sctx.srv[i] = INVALID_SOCKET;
                    if (make_loopback_pair(&sctx.cli[i], &sctx.srv[i], &werr) != 0) {
                        CHECK(0, "ws2_select pair %d failed wsa=%d", i, werr);
                        ok = 0;
                        break;
                    }
                    char b = 'X';
                    CHECK(send(sctx.cli[i], &b, 1, 0) == 1, "ws2_select prime send failed");
                }
                if (ok) {
                    /* wait briefly until each srv socket reports readable */
                    for (int i = 0; i < MAX_THREADS; i++) {
                        fd_set rfds;
                        FD_ZERO(&rfds);
                        FD_SET(sctx.srv[i], &rfds);
                        struct timeval tv = { 1, 0 };
                        CHECK(select(0, &rfds, NULL, NULL, &tv) == 1, "ws2_select prime wait failed");
                    }
                    run_storm("ws2_select", 1, 80000, 1, 8, fn_ws2_select, &sctx);
                    run_storm("ws2_select", 8, 60000, 1, 8, fn_ws2_select, &sctx);
                }
                for (int i = 0; i < MAX_THREADS; i++) {
                    if (sctx.cli[i] != INVALID_SOCKET) closesocket(sctx.cli[i]);
                    if (sctx.srv[i] != INVALID_SOCKET) closesocket(sctx.srv[i]);
                }
            }
            WSACleanup();
        }
    }

    /* 8. tls_fls_ops */
    {
        slot_ctx_t tctx = { TlsAlloc() };
        slot_ctx_t fctx = { FlsAlloc(NULL) };
        CHECK(tctx.slot != TLS_OUT_OF_INDEXES, "TlsAlloc failed");
        CHECK(fctx.slot != FLS_OUT_OF_INDEXES, "FlsAlloc failed");
        if (tctx.slot != TLS_OUT_OF_INDEXES) {
            run_storm("tls_ops", 1, 3000000, 1, 128, fn_tls_ops, &tctx);
            run_storm("tls_ops", 8, 2500000, 1, 128, fn_tls_ops, &tctx);
            CHECK(TlsFree(tctx.slot), "TlsFree failed");
        }
        if (fctx.slot != FLS_OUT_OF_INDEXES) {
            run_storm("fls_ops", 1, 2500000, 1, 128, fn_fls_ops, &fctx);
            run_storm("fls_ops", 8, 2000000, 1, 128, fn_fls_ops, &fctx);
            CHECK(FlsFree(fctx.slot), "FlsFree failed");
        }
    }

    printf("checks=%ld fails=%ld\n", (long)g_checks, (long)g_fails);
    if (g_fails == 0) {
        printf("TEST_PERF_STORM_LOADER_IO_1440 OK\n");
        return 0;
    }
    return 1;
}
