/*
 * Wave 1440 Performance Storm Benchmark Suite 4: User32, GDI & COM.
 * Measures 1T & 8T throughput + p50/p99 latency with strict correctness checks.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define MAX_THREADS 8
#define SAMPLES_PER_THREAD 256
#define WM_STORM_POST (WM_USER + 1)
#define WM_STORM_SEND (WM_USER + 2)
#define WM_STORM_STOP (WM_USER + 99)

static double g_qpc_ns_per_tick = 0.0;
static volatile LONG g_fail = 0;
static volatile LONG_PTR g_sink = 0;
static HINSTANCE g_hinst = NULL;
static const WCHAR g_wnd_class[] = L"TitaniaPerfStorm1440Wnd";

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

typedef struct {
    volatile LONG post_count;
    volatile LONG send_count;
} WndState;

static LRESULT CALLBACK storm_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_STORM_POST) {
        WndState *st = (WndState *)(intptr_t)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
        if (st) st->post_count++;
        return (LRESULT)(lp + 1);
    }
    if (msg == WM_STORM_SEND) {
        WndState *st = (WndState *)(intptr_t)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
        if (st) InterlockedIncrement(&st->send_count);
        return (LRESULT)(wp ^ 0x5A5A);
    }
    if (msg == WM_STORM_STOP) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

typedef struct StormCtx StormCtx;
typedef void (*storm_worker_fn)(StormCtx *ctx, int tid, double *samples, int *nsamples);

struct StormCtx {
    int nthreads;
    int ops_per_thread;
    int sample_batch;
    int mode;
    HANDLE ready_ev[MAX_THREADS];
    HANDLE start_ev;
    HANDLE done_ev;
    volatile LONG done_count;
    storm_worker_fn fn;
    double samples[MAX_THREADS][SAMPLES_PER_THREAD];
    int nsamples[MAX_THREADS];
    /* extra fields for xthread send */
    HWND rx_hwnd[4];
    WndState rx_state[4];
    HANDLE rx_ready_ev[4];
};

typedef struct {
    StormCtx *ctx;
    int tid;
} ThreadArg;

static DWORD WINAPI storm_thread_entry(void *arg)
{
    ThreadArg *ta = (ThreadArg *)arg;
    StormCtx *ctx = ta->ctx;
    int tid = ta->tid;
    ctx->nsamples[tid] = 0;
    ctx->fn(ctx, tid, ctx->samples[tid], &ctx->nsamples[tid]);
    return 0;
}

static inline void barrier_ready_and_wait(StormCtx *ctx, int tid)
{
    SetEvent(ctx->ready_ev[tid]);
    DWORD wr = WaitForSingleObject(ctx->start_ev, 30000);
    CHECK(wr == WAIT_OBJECT_0, "start barrier wait");
}

static inline void barrier_loop_done(StormCtx *ctx)
{
    if (InterlockedIncrement(&ctx->done_count) == ctx->nthreads)
        SetEvent(ctx->done_ev);
}

static inline void record_sample(double *samples, int *nsamples, int64_t t0, int64_t t1, int batch)
{
    if (*nsamples < SAMPLES_PER_THREAD) {
        double dt_ns = (double)(t1 - t0) * g_qpc_ns_per_tick;
        if (dt_ns < 0.0) dt_ns = 0.0;
        samples[(*nsamples)++] = dt_ns / (double)batch;
    }
}

static void print_storm_line(const char *name, int reported_threads, int64_t total_ops,
                             int64_t wall_ticks, const double *all_samples, int total_samples)
{
    double wall_ns = (double)wall_ticks * g_qpc_ns_per_tick;
    if (wall_ns < 1.0) wall_ns = 1.0;
    double wall_ms = wall_ns / 1e6;
    double ns_op = wall_ns / (double)total_ops;
    double ops_s = (double)total_ops * 1e9 / wall_ns;
    double p50 = ns_op, p99 = ns_op;
    if (total_samples > 0) {
        double sorted[MAX_THREADS * SAMPLES_PER_THREAD];
        int n = total_samples;
        if (n > MAX_THREADS * SAMPLES_PER_THREAD) n = MAX_THREADS * SAMPLES_PER_THREAD;
        memcpy(sorted, all_samples, (size_t)n * sizeof(double));
        qsort(sorted, (size_t)n, sizeof(double), cmp_double);
        p50 = sorted[n / 2];
        p99 = sorted[(n * 99) / 100];
    }
    printf("STORM %s threads=%d ops=%lld wall_ms=%.2f ns_op=%.1f p50_ns=%.1f p99_ns=%.1f ops_s=%.0f\n",
           name, reported_threads, (long long)total_ops, wall_ms, ns_op, p50, p99, ops_s);
    fflush(stdout);
}

static void run_storm(const char *name, int nthreads, int ops_per_thread, int sample_batch,
                      int mode, storm_worker_fn fn)
{
    StormCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.nthreads = nthreads;
    ctx.ops_per_thread = ops_per_thread;
    ctx.sample_batch = sample_batch > 0 ? sample_batch : 1;
    ctx.mode = mode;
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

static HWND make_hidden_window(int x, int y, int w, int h, LONG_PTR userdata)
{
    HWND hwnd = CreateWindowExW(0, g_wnd_class, L"s", WS_OVERLAPPEDWINDOW,
                                x, y, w, h, NULL, NULL, g_hinst, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");
    if (hwnd && userdata)
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, userdata);
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {}
    return hwnd;
}

/* ================================================================== 1. u32_peek_empty */
static void fn_u32_peek_empty(StormCtx *ctx, int tid, double *samples, int *nsamples)
{
    HWND hwnd = make_hidden_window(0, 0, 128, 128, 0);
    int ops = ctx->ops_per_thread;
    int batch = ctx->sample_batch;
    int stride = ops / SAMPLES_PER_THREAD;
    if (stride < batch) stride = batch;

    barrier_ready_and_wait(ctx, tid);

    MSG msg;
    int unexpected = 0;
    for (int i = 0; i < ops; ) {
        if ((i % stride) == 0 && (i + batch) <= ops) {
            int64_t s0 = qpc_now();
            for (int b = 0; b < batch; b++) {
                if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
                    unexpected++;
            }
            int64_t s1 = qpc_now();
            record_sample(samples, nsamples, s0, s1, batch);
            i += batch;
        } else {
            if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
                unexpected++;
            i++;
        }
    }
    barrier_loop_done(ctx);
    CHECK(unexpected == 0, "u32_peek_empty unexpected message");
    CHECK(DestroyWindow(hwnd), "DestroyWindow peek_empty");
}

/* ================================================================== 2. u32_post_dispatch */
static void fn_u32_post_dispatch(StormCtx *ctx, int tid, double *samples, int *nsamples)
{
    WndState st = { 0, 0 };
    HWND hwnd = make_hidden_window(0, 0, 128, 128, (LONG_PTR)(intptr_t)&st);
    int ops = ctx->ops_per_thread;
    int batch = ctx->sample_batch;
    int stride = ops / SAMPLES_PER_THREAD;
    if (stride < batch) stride = batch;

    barrier_ready_and_wait(ctx, tid);

    MSG msg;
    int ok_all = 1;
    for (int i = 0; i < ops; ) {
        if ((i % stride) == 0 && (i + batch) <= ops) {
            int64_t s0 = qpc_now();
            for (int b = 0; b < batch; b++) {
                int idx = i + b;
                if (!PostMessageW(hwnd, WM_STORM_POST, (WPARAM)idx, (LPARAM)idx) ||
                    !PeekMessageW(&msg, hwnd, WM_STORM_POST, WM_STORM_POST, PM_REMOVE) ||
                    msg.wParam != (WPARAM)idx ||
                    DispatchMessageW(&msg) != (LRESULT)(idx + 1)) {
                    ok_all = 0;
                    break;
                }
            }
            int64_t s1 = qpc_now();
            record_sample(samples, nsamples, s0, s1, batch);
            i += batch;
        } else {
            if (!PostMessageW(hwnd, WM_STORM_POST, (WPARAM)i, (LPARAM)i) ||
                !PeekMessageW(&msg, hwnd, WM_STORM_POST, WM_STORM_POST, PM_REMOVE) ||
                msg.wParam != (WPARAM)i ||
                DispatchMessageW(&msg) != (LRESULT)(i + 1)) {
                ok_all = 0;
                break;
            }
            i++;
        }
        if (!ok_all) break;
    }
    barrier_loop_done(ctx);
    CHECK(ok_all && st.post_count == ops, "u32_post_dispatch count/result mismatch");
    CHECK(DestroyWindow(hwnd), "DestroyWindow post_dispatch");
}

/* ================================================================== 3. u32_send_xthread */
static DWORD WINAPI rx_thread_entry(void *arg)
{
    ThreadArg *ta = (ThreadArg *)arg;
    StormCtx *ctx = ta->ctx;
    int id = ta->tid;
    HWND hwnd = make_hidden_window(0, 0, 128, 128, (LONG_PTR)(intptr_t)&ctx->rx_state[id]);
    ctx->rx_hwnd[id] = hwnd;
    SetEvent(ctx->rx_ready_ev[id]);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        DispatchMessageW(&msg);
    }
    CHECK(DestroyWindow(hwnd), "DestroyWindow send_xthread rx");
    return 0;
}

static DWORD WINAPI tx_thread_entry(void *arg)
{
    ThreadArg *ta = (ThreadArg *)arg;
    StormCtx *ctx = ta->ctx;
    int id = ta->tid;

    DWORD wr = WaitForSingleObject(ctx->rx_ready_ev[id], 30000);
    CHECK(wr == WAIT_OBJECT_0, "tx wait rx_ready");
    HWND dst = ctx->rx_hwnd[id];

    /* Warmup SendMessageW guarantees receiver is inside GetMessageW loop. */
    LRESULT wr_res = SendMessageW(dst, WM_STORM_SEND, 0x1234, 0);
    CHECK(wr_res == (LRESULT)(0x1234 ^ 0x5A5A), "send_xthread warmup");

    barrier_ready_and_wait(ctx, id);

    int ops = ctx->ops_per_thread;
    int batch = ctx->sample_batch;
    int stride = ops / SAMPLES_PER_THREAD;
    if (stride < batch) stride = batch;

    int ok_all = 1;
    for (int i = 0; i < ops; ) {
        if ((i % stride) == 0 && (i + batch) <= ops) {
            int64_t s0 = qpc_now();
            for (int b = 0; b < batch; b++) {
                WPARAM wp = (WPARAM)(i + b);
                if (SendMessageW(dst, WM_STORM_SEND, wp, 0) != (LRESULT)(wp ^ 0x5A5A)) {
                    ok_all = 0;
                    break;
                }
            }
            int64_t s1 = qpc_now();
            record_sample(ctx->samples[id], &ctx->nsamples[id], s0, s1, batch);
            i += batch;
        } else {
            WPARAM wp = (WPARAM)i;
            if (SendMessageW(dst, WM_STORM_SEND, wp, 0) != (LRESULT)(wp ^ 0x5A5A)) {
                ok_all = 0;
                break;
            }
            i++;
        }
        if (!ok_all) break;
    }
    CHECK(ok_all, "u32_send_xthread return value");
    return 0;
}

static void run_u32_send_xthread(int ops_per_sender)
{
    StormCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.nthreads = 4;
    ctx.ops_per_thread = ops_per_sender;
    ctx.sample_batch = 1;
    ctx.start_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ctx.start_ev != NULL, "xthread start_ev");

    HANDLE rx_th[4], tx_th[4];
    ThreadArg rx_args[4], tx_args[4];
    for (int i = 0; i < 4; i++) {
        ctx.rx_ready_ev[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx.ready_ev[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        rx_args[i].ctx = &ctx; rx_args[i].tid = i;
        tx_args[i].ctx = &ctx; tx_args[i].tid = i;
        rx_th[i] = CreateThread(NULL, 0, rx_thread_entry, &rx_args[i], 0, NULL);
        tx_th[i] = CreateThread(NULL, 0, tx_thread_entry, &tx_args[i], 0, NULL);
        CHECK(rx_th[i] != NULL && tx_th[i] != NULL, "xthread CreateThread");
    }

    DWORD wr = WaitForMultipleObjects(4, ctx.ready_ev, TRUE, 30000);
    CHECK(wr == WAIT_OBJECT_0, "xthread senders ready");

    int64_t t0 = qpc_now();
    SetEvent(ctx.start_ev);
    wr = WaitForMultipleObjects(4, tx_th, TRUE, 60000);
    int64_t t1 = qpc_now();
    CHECK(wr == WAIT_OBJECT_0, "xthread senders finish");

    for (int i = 0; i < 4; i++)
        CHECK(PostMessageW(ctx.rx_hwnd[i], WM_STORM_STOP, 0, 0), "xthread post stop");
    wr = WaitForMultipleObjects(4, rx_th, TRUE, 30000);
    CHECK(wr == WAIT_OBJECT_0, "xthread receivers finish");

    double merged[4 * SAMPLES_PER_THREAD];
    int total_samples = 0;
    for (int i = 0; i < 4; i++) {
        CHECK(ctx.rx_state[i].send_count == ops_per_sender + 1, "xthread rx count mismatch");
        for (int j = 0; j < ctx.nsamples[i]; j++)
            merged[total_samples++] = ctx.samples[i][j];
        CloseHandle(rx_th[i]);
        CloseHandle(tx_th[i]);
        CloseHandle(ctx.rx_ready_ev[i]);
        CloseHandle(ctx.ready_ev[i]);
    }
    CloseHandle(ctx.start_ev);

    print_storm_line("u32_send_xthread", 8, (int64_t)4 * (int64_t)ops_per_sender,
                     t1 - t0, merged, total_samples);
}

/* ================================================================== 4. u32_win_props */
static void fn_u32_win_props(StormCtx *ctx, int tid, double *samples, int *nsamples)
{
    LONG_PTR tag = (LONG_PTR)(0x14400000 + tid);
    HWND hwnd = make_hidden_window(100, 100, 320, 240, tag);
    int ops = ctx->ops_per_thread;
    int batch = ctx->sample_batch;
    int stride = ops / SAMPLES_PER_THREAD;
    if (stride < batch) stride = batch;

    barrier_ready_and_wait(ctx, tid);

    int ok_all = 1;
    RECT cr, wr;
    for (int i = 0; i < ops; ) {
        if ((i % stride) == 0 && (i + batch) <= ops) {
            int64_t s0 = qpc_now();
            for (int b = 0; b < batch; b++) {
                if (!IsWindow(hwnd) ||
                    GetWindowLongPtrW(hwnd, GWLP_USERDATA) != tag ||
                    !GetClientRect(hwnd, &cr) ||
                    !GetWindowRect(hwnd, &wr) ||
                    (wr.right - wr.left) != 320 || (wr.bottom - wr.top) != 240) {
                    ok_all = 0;
                    break;
                }
            }
            int64_t s1 = qpc_now();
            record_sample(samples, nsamples, s0, s1, batch);
            i += batch;
        } else {
            if (!IsWindow(hwnd) ||
                GetWindowLongPtrW(hwnd, GWLP_USERDATA) != tag ||
                !GetClientRect(hwnd, &cr) ||
                !GetWindowRect(hwnd, &wr) ||
                (wr.right - wr.left) != 320 || (wr.bottom - wr.top) != 240) {
                ok_all = 0;
                break;
            }
            i++;
        }
        if (!ok_all) break;
    }
    barrier_loop_done(ctx);
    CHECK(ok_all, "u32_win_props check failed");
    CHECK(DestroyWindow(hwnd), "DestroyWindow win_props");
}

/* ================================================================== 5. u32_swp_noop & u32_swp_move */
static void fn_u32_swp(StormCtx *ctx, int tid, double *samples, int *nsamples)
{
    HWND hwnd = make_hidden_window(100, 100, 200, 150, 0);
    int ops = ctx->ops_per_thread;
    int batch = ctx->sample_batch;
    int stride = ops / SAMPLES_PER_THREAD;
    if (stride < batch) stride = batch;
    int do_move = ctx->mode;

    barrier_ready_and_wait(ctx, tid);

    int ok_all = 1;
    int last_x = 100, last_y = 100;
    for (int i = 0; i < ops; ) {
        if ((i % stride) == 0 && (i + batch) <= ops) {
            int64_t s0 = qpc_now();
            for (int b = 0; b < batch; b++) {
                int idx = i + b;
                BOOL ok;
                if (!do_move) {
                    ok = SetWindowPos(hwnd, NULL, 0, 0, 0, 0,
                                      SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
                } else {
                    last_x = 100 + (idx & 15);
                    last_y = 100 + ((idx >> 4) & 15);
                    ok = SetWindowPos(hwnd, NULL, last_x, last_y, 0, 0,
                                      SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
                }
                if (!ok) { ok_all = 0; break; }
            }
            int64_t s1 = qpc_now();
            record_sample(samples, nsamples, s0, s1, batch);
            i += batch;
        } else {
            BOOL ok;
            if (!do_move) {
                ok = SetWindowPos(hwnd, NULL, 0, 0, 0, 0,
                                  SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
            } else {
                last_x = 100 + (i & 15);
                last_y = 100 + ((i >> 4) & 15);
                ok = SetWindowPos(hwnd, NULL, last_x, last_y, 0, 0,
                                  SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
            }
            if (!ok) { ok_all = 0; break; }
            i++;
        }
        if (!ok_all) break;
    }
    barrier_loop_done(ctx);
    CHECK(ok_all, do_move ? "u32_swp_move SetWindowPos" : "u32_swp_noop SetWindowPos");
    if (do_move) {
        RECT wr;
        CHECK(GetWindowRect(hwnd, &wr) && wr.left == last_x && wr.top == last_y,
              "u32_swp_move final rect");
    }
    CHECK(DestroyWindow(hwnd), "DestroyWindow swp");
}

/* ================================================================== 6. u32_input_poll */
static void fn_u32_input_poll(StormCtx *ctx, int tid, double *samples, int *nsamples)
{
    int ops = ctx->ops_per_thread;
    int batch = ctx->sample_batch;
    int stride = ops / SAMPLES_PER_THREAD;
    if (stride < batch) stride = batch;

    barrier_ready_and_wait(ctx, tid);

    LONG_PTR acc = 0;
    int ok_all = 1;
    POINT pt;
    for (int i = 0; i < ops; ) {
        if ((i % stride) == 0 && (i + batch) <= ops) {
            int64_t s0 = qpc_now();
            for (int b = 0; b < batch; b++) {
                SHORT a = GetAsyncKeyState(VK_SPACE);
                SHORT k = GetKeyState(VK_SHIFT);
                if (!GetCursorPos(&pt)) { ok_all = 0; break; }
                acc ^= (LONG_PTR)a ^ ((LONG_PTR)k << 16) ^ pt.x ^ pt.y;
            }
            int64_t s1 = qpc_now();
            record_sample(samples, nsamples, s0, s1, batch);
            i += batch;
        } else {
            SHORT a = GetAsyncKeyState(VK_SPACE);
            SHORT k = GetKeyState(VK_SHIFT);
            if (!GetCursorPos(&pt)) { ok_all = 0; break; }
            acc ^= (LONG_PTR)a ^ ((LONG_PTR)k << 16) ^ pt.x ^ pt.y;
            i++;
        }
        if (!ok_all) break;
    }
    barrier_loop_done(ctx);
    g_sink ^= acc;
    CHECK(ok_all, "u32_input_poll GetCursorPos");
}

/* ================================================================== 7. u32_timer_churn */
static void fn_u32_timer_churn(StormCtx *ctx, int tid, double *samples, int *nsamples)
{
    HWND hwnd = make_hidden_window(0, 0, 128, 128, 0);
    for (UINT_PTR id = 1; id <= 64; id++) {
        UINT_PTR r = SetTimer(hwnd, id, 60000, NULL);
        CHECK(r == id, "u32_timer_churn pre-install");
    }

    int ops = ctx->ops_per_thread;
    int batch = ctx->sample_batch;
    int stride = ops / SAMPLES_PER_THREAD;
    if (stride < batch) stride = batch;

    barrier_ready_and_wait(ctx, tid);

    int ok_all = 1;
    for (int i = 0; i < ops; ) {
        if ((i % stride) == 0 && (i + batch) <= ops) {
            int64_t s0 = qpc_now();
            for (int b = 0; b < batch; b++) {
                UINT_PTR id = (UINT_PTR)(1 + ((i + b) & 63));
                if (!KillTimer(hwnd, id) || SetTimer(hwnd, id, 60000, NULL) != id) {
                    ok_all = 0;
                    break;
                }
            }
            int64_t s1 = qpc_now();
            record_sample(samples, nsamples, s0, s1, batch);
            i += batch;
        } else {
            UINT_PTR id = (UINT_PTR)(1 + (i & 63));
            if (!KillTimer(hwnd, id) || SetTimer(hwnd, id, 60000, NULL) != id) {
                ok_all = 0;
                break;
            }
            i++;
        }
        if (!ok_all) break;
    }
    barrier_loop_done(ctx);
    CHECK(ok_all, "u32_timer_churn KillTimer/SetTimer");
    for (UINT_PTR id = 1; id <= 64; id++)
        CHECK(KillTimer(hwnd, id), "u32_timer_churn cleanup KillTimer");
    CHECK(DestroyWindow(hwnd), "DestroyWindow timer_churn");
}

/* ================================================================== 8. gdi_dc_blt */
static HBITMAP make_dib64(HDC dc, uint32_t **out_bits, uint32_t fill)
{
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 64;
    bmi.bmiHeader.biHeight = -64;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP hb = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(hb != NULL && bits != NULL, "CreateDIBSection 64x64");
    if (bits) {
        uint32_t *px = (uint32_t *)bits;
        for (int i = 0; i < 64 * 64; i++) px[i] = fill;
        *out_bits = px;
    }
    return hb;
}

static void fn_gdi_dc_blt(StormCtx *ctx, int tid, double *samples, int *nsamples)
{
    HDC src_dc = CreateCompatibleDC(NULL);
    CHECK(src_dc != NULL, "gdi src CreateCompatibleDC");
    uint32_t *src_bits = NULL, *dst_bits = NULL;
    uint32_t magic = 0x00112233u ^ (uint32_t)(tid * 0x010101u);
    HBITMAP src_bmp = make_dib64(src_dc, &src_bits, magic);
    HBITMAP dst_bmp = make_dib64(src_dc, &dst_bits, 0x00000000u);
    HGDIOBJ old_src = SelectObject(src_dc, src_bmp);
    CHECK(old_src != NULL && old_src != HGDI_ERROR, "gdi SelectObject src");

    int cached = ctx->mode;
    HDC dst_dc = NULL;
    HGDIOBJ old_dst = NULL;
    if (cached) {
        dst_dc = CreateCompatibleDC(NULL);
        CHECK(dst_dc != NULL, "gdi dst CreateCompatibleDC");
        old_dst = SelectObject(dst_dc, dst_bmp);
        CHECK(old_dst != NULL && old_dst != HGDI_ERROR, "gdi SelectObject dst");
    }

    int ops = ctx->ops_per_thread;
    int batch = ctx->sample_batch;
    int stride = ops / SAMPLES_PER_THREAD;
    if (stride < batch) stride = batch;

    barrier_ready_and_wait(ctx, tid);

    int ok_all = 1;
    for (int i = 0; i < ops; ) {
        if ((i % stride) == 0 && (i + batch) <= ops) {
            int64_t s0 = qpc_now();
            for (int b = 0; b < batch; b++) {
                if (cached) {
                    if (!BitBlt(dst_dc, 0, 0, 64, 64, src_dc, 0, 0, SRCCOPY)) { ok_all = 0; break; }
                } else {
                    HDC tmp = CreateCompatibleDC(NULL);
                    if (!tmp) { ok_all = 0; break; }
                    HGDIOBJ o = SelectObject(tmp, dst_bmp);
                    BOOL blt = (o && o != HGDI_ERROR) && BitBlt(tmp, 0, 0, 64, 64, src_dc, 0, 0, SRCCOPY);
                    SelectObject(tmp, o);
                    BOOL del = DeleteDC(tmp);
                    if (!blt || !del) { ok_all = 0; break; }
                }
            }
            int64_t s1 = qpc_now();
            record_sample(samples, nsamples, s0, s1, batch);
            i += batch;
        } else {
            if (cached) {
                if (!BitBlt(dst_dc, 0, 0, 64, 64, src_dc, 0, 0, SRCCOPY)) { ok_all = 0; break; }
            } else {
                HDC tmp = CreateCompatibleDC(NULL);
                if (!tmp) { ok_all = 0; break; }
                HGDIOBJ o = SelectObject(tmp, dst_bmp);
                BOOL blt = (o && o != HGDI_ERROR) && BitBlt(tmp, 0, 0, 64, 64, src_dc, 0, 0, SRCCOPY);
                SelectObject(tmp, o);
                BOOL del = DeleteDC(tmp);
                if (!blt || !del) { ok_all = 0; break; }
            }
            i++;
        }
        if (!ok_all) break;
    }
    barrier_loop_done(ctx);
    CHECK(ok_all, cached ? "gdi_dc_blt_cached BitBlt" : "gdi_dc_blt_churn BitBlt");
    CHECK(dst_bits && (dst_bits[0] & 0x00FFFFFFu) == (magic & 0x00FFFFFFu) &&
          (dst_bits[64 * 64 - 1] & 0x00FFFFFFu) == (magic & 0x00FFFFFFu),
          "gdi_dc_blt pixel verification");

    if (cached) {
        SelectObject(dst_dc, old_dst);
        CHECK(DeleteDC(dst_dc), "DeleteDC dst");
    }
    SelectObject(src_dc, old_src);
    CHECK(DeleteDC(src_dc), "DeleteDC src");
    CHECK(DeleteObject(src_bmp), "DeleteObject src_bmp");
    CHECK(DeleteObject(dst_bmp), "DeleteObject dst_bmp");
}

/* ================================================================== 9. com_qi_create */
static void fn_com_qi_create(StormCtx *ctx, int tid, double *samples, int *nsamples)
{
    DWORD coinit = ctx->mode ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED;
    HRESULT hr = CoInitializeEx(NULL, coinit);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    int ops = ctx->ops_per_thread;
    int batch = ctx->sample_batch;
    int stride = ops / SAMPLES_PER_THREAD;
    if (stride < batch) stride = batch;

    barrier_ready_and_wait(ctx, tid);

    int ok_all = 1;
    for (int i = 0; i < ops; ) {
        if ((i % stride) == 0 && (i + batch) <= ops) {
            int64_t s0 = qpc_now();
            for (int b = 0; b < batch; b++) {
                IStream *stm = NULL;
                ISequentialStream *seq = NULL;
                IGlobalInterfaceTable *git = NULL;
                if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) || !stm) { ok_all = 0; break; }
                if (FAILED(IStream_QueryInterface(stm, &IID_ISequentialStream, (void **)&seq)) || !seq) {
                    IStream_Release(stm); ok_all = 0; break;
                }
                ULONG r = ISequentialStream_AddRef(seq);
                if (r < 2) ok_all = 0;
                ISequentialStream_Release(seq);
                ISequentialStream_Release(seq);
                IStream_Release(stm);
                if (FAILED(CoCreateInstance(&CLSID_StdGlobalInterfaceTable, NULL, CLSCTX_INPROC_SERVER,
                                            &IID_IGlobalInterfaceTable, (void **)&git)) || !git) {
                    ok_all = 0; break;
                }
                IGlobalInterfaceTable_Release(git);
            }
            int64_t s1 = qpc_now();
            record_sample(samples, nsamples, s0, s1, batch);
            i += batch;
        } else {
            IStream *stm = NULL;
            ISequentialStream *seq = NULL;
            IGlobalInterfaceTable *git = NULL;
            if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) || !stm) { ok_all = 0; break; }
            if (FAILED(IStream_QueryInterface(stm, &IID_ISequentialStream, (void **)&seq)) || !seq) {
                IStream_Release(stm); ok_all = 0; break;
            }
            ULONG r = ISequentialStream_AddRef(seq);
            if (r < 2) ok_all = 0;
            ISequentialStream_Release(seq);
            ISequentialStream_Release(seq);
            IStream_Release(stm);
            if (FAILED(CoCreateInstance(&CLSID_StdGlobalInterfaceTable, NULL, CLSCTX_INPROC_SERVER,
                                        &IID_IGlobalInterfaceTable, (void **)&git)) || !git) {
                ok_all = 0; break;
            }
            IGlobalInterfaceTable_Release(git);
            i++;
        }
        if (!ok_all) break;
    }
    barrier_loop_done(ctx);
    CHECK(ok_all, "com_qi_create loop");
    CoUninitialize();
}

int main(void)
{
    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QueryPerformanceFrequency");
    g_qpc_ns_per_tick = 1e9 / (double)freq.QuadPart;

    g_hinst = GetModuleHandleW(NULL);
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = storm_wndproc;
    wc.hInstance = g_hinst;
    wc.lpszClassName = g_wnd_class;
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    int64_t suite_t0 = qpc_now();

    /* 1. PeekMessageW on empty queue */
    run_storm("u32_peek_empty", 1, 500000, 16, 0, fn_u32_peek_empty);
    run_storm("u32_peek_empty", 8, 500000, 16, 0, fn_u32_peek_empty);

    /* 2. PostMessageW + PeekMessageW + DispatchMessageW */
    run_storm("u32_post_dispatch", 1, 150000, 8, 0, fn_u32_post_dispatch);
    run_storm("u32_post_dispatch", 8, 150000, 8, 0, fn_u32_post_dispatch);

    /* 3. Cross-thread SendMessageW (4 senders -> 4 receivers = 8T) */
    run_u32_send_xthread(8000);

    /* 4. Window property / rect queries */
    run_storm("u32_win_props", 1, 400000, 16, 0, fn_u32_win_props);
    run_storm("u32_win_props", 8, 400000, 16, 0, fn_u32_win_props);

    /* 5. SetWindowPos noop and small-move */
    run_storm("u32_swp_noop", 1, 200000, 8, 0, fn_u32_swp);
    run_storm("u32_swp_noop", 8, 200000, 8, 0, fn_u32_swp);
    run_storm("u32_swp_move", 1, 100000, 4, 1, fn_u32_swp);
    run_storm("u32_swp_move", 8, 100000, 4, 1, fn_u32_swp);

    /* 6. Input polling hot path */
    run_storm("u32_input_poll", 1, 500000, 16, 0, fn_u32_input_poll);
    run_storm("u32_input_poll", 8, 500000, 16, 0, fn_u32_input_poll);

    /* 7. Timer churn with 64 active timers/thread */
    run_storm("u32_timer_churn", 1, 120000, 4, 0, fn_u32_timer_churn);
    run_storm("u32_timer_churn", 8, 120000, 4, 0, fn_u32_timer_churn);

    /* 8. GDI DC create/select/blt/delete churn AND cached-DC BitBlt */
    run_storm("gdi_dc_blt_churn", 1, 15000, 4, 0, fn_gdi_dc_blt);
    run_storm("gdi_dc_blt_churn", 8, 15000, 4, 0, fn_gdi_dc_blt);
    run_storm("gdi_dc_blt_cached", 1, 30000, 8, 1, fn_gdi_dc_blt);
    run_storm("gdi_dc_blt_cached", 8, 30000, 8, 1, fn_gdi_dc_blt);

    /* 9. COM CreateStreamOnHGlobal + QI/AddRef/Release + CoCreateInstance (STA 1T & MTA 8T) */
    run_storm("com_qi_create", 1, 15000, 4, 0, fn_com_qi_create);
    run_storm("com_qi_create", 8, 15000, 4, 1, fn_com_qi_create);

    int64_t suite_t1 = qpc_now();
    printf("SUITE_WALL_MS=%.2f SINK=%lld FAIL=%ld\n",
           (double)(suite_t1 - suite_t0) * g_qpc_ns_per_tick / 1e6,
           (long long)g_sink, (long)g_fail);

    if (g_fail != 0) {
        printf("TEST_PERF_STORM_UI_COM_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_PERF_STORM_UI_COM_1440 OK\n");
    return 0;
}
