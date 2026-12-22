/*
 * Wave 1440 Performance Storm Benchmark Suite 7a: asset streaming & font/text.
 * Measures 1T & 8T throughput + p50/p99 latency with strict correctness checks.
 *   STORM <name> threads=<N> ops=<K> wall_ms=<M> ns_op=<X> p50_ns=<P50> p99_ns=<P99> ops_s=<R>
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <dwrite.h>
#include <gdiplus.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define MAX_THREADS 8
#define SAMPLES_PER_THREAD 256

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
    int mode;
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
 * Every operation here takes microseconds, so samples are single operations, spread over the whole run. */
static void storm_loop(StormCtx *ctx, int tid, int setup_ok, storm_op_fn op, void *state)
{
    int ops = ctx->ops_per_thread;
    int stride = (ops + SAMPLES_PER_THREAD - 1) / SAMPLES_PER_THREAD;
    int bad = 0;

    SetEvent(ctx->ready_ev[tid]);
    DWORD wr = WaitForSingleObject(ctx->start_ev, 30000);
    CHECK(wr == WAIT_OBJECT_0, "start barrier wait");

    for (int i = 0; setup_ok && i < ops; i++) {
        if (i % stride) {
            bad += !op(state, i);
        } else {
            int64_t s0 = qpc_now();
            bad += !op(state, i);
            int64_t s1 = qpc_now();
            ctx->samples[tid][ctx->nsamples[tid]++] = (double)(s1 - s0) * g_qpc_ns_per_tick;
        }
    }
    if (InterlockedIncrement(&ctx->done_count) == ctx->nthreads)
        SetEvent(ctx->done_ev);
    CHECK(setup_ok, ctx->name);
    CHECK(bad == 0, ctx->name);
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

static void run_storm(const char *name, int nthreads, int ops_per_thread, int mode, storm_worker_fn fn)
{
    StormCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.name = name;
    ctx.nthreads = nthreads;
    ctx.ops_per_thread = ops_per_thread;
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
    if (wr != WAIT_OBJECT_0) {   /* the workers still use this frame */
        printf("TEST_PERF_STORM_ASSETS_TEXT_1440 FAILED (%s hangs)\n", name);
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

/* ================================================================== 1. mmap_view_churn */
#define PAGE 4096u
#define MAP_FILE_SIZE (4u << 20)
#define MAP_VIEW_SIZE (256u << 10)
#define MAP_GRANULARITY (64u << 10)
#define MAP_OFFSETS ((MAP_FILE_SIZE - MAP_VIEW_SIZE) / MAP_GRANULARITY + 1)
#define MAP_TAG(page) (0x14400000u ^ (uint32_t)(page))

static HANDLE g_map_file = INVALID_HANDLE_VALUE;

static int op_mmap_view(void *state, int i)
{
    uint32_t off = (uint32_t)(i + *(int *)state * 7) % MAP_OFFSETS * MAP_GRANULARITY;
    HANDLE m = CreateFileMappingW(g_map_file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!m) return 0;
    const volatile uint8_t *v = (const volatile uint8_t *)MapViewOfFile(m, FILE_MAP_READ, 0, off, MAP_VIEW_SIZE);
    int ok = v != NULL;
    for (uint32_t p = 0; v && p < MAP_VIEW_SIZE; p += PAGE)
        ok &= *(const volatile uint32_t *)(v + p) == MAP_TAG((off + p) / PAGE);
    if (v) ok &= UnmapViewOfFile((LPCVOID)v) != 0;
    return (CloseHandle(m) != 0) & ok;
}

static void fn_mmap_view(StormCtx *ctx, int tid)
{
    storm_loop(ctx, tid, 1, op_mmap_view, &tid);
}

static void storm_mmap(void)
{
    WCHAR path[MAX_PATH];
    swprintf(path, MAX_PATH, L"%ls\\map.bin", g_dir);
    uint8_t *data = (uint8_t *)calloc(1, MAP_FILE_SIZE);
    CHECK(data != NULL, "calloc map data");
    if (!data) return;
    for (uint32_t p = 0; p < MAP_FILE_SIZE / PAGE; p++) {
        uint32_t tag = MAP_TAG(p);
        memcpy(data + p * PAGE, &tag, sizeof tag);
    }
    CHECK(write_file(path, data, MAP_FILE_SIZE), "write map.bin");
    free(data);
    g_map_file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(g_map_file != INVALID_HANDLE_VALUE, "open map.bin");
    if (g_map_file != INVALID_HANDLE_VALUE) {
        run_storm("mmap_view_churn", 1, 2000, 0, fn_mmap_view);
        run_storm("mmap_view_churn", 8, 500, 0, fn_mmap_view);
        CloseHandle(g_map_file);
    }
    CHECK(DeleteFileW(path), "delete map.bin");
}

/* ================================================================== 2. dir_walk_large */
#define WALK_FILES 500

static int op_dir_walk(void *state, int i)
{
    (void)i;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((const WCHAR *)state, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int files = 0;
    do {
        files += !(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
    } while (FindNextFileW(h, &fd));
    int ok = GetLastError() == ERROR_NO_MORE_FILES && files == WALK_FILES;
    return (FindClose(h) != 0) & ok;
}

static void fn_dir_walk(StormCtx *ctx, int tid)
{
    WCHAR pattern[MAX_PATH];
    swprintf(pattern, MAX_PATH, L"%ls\\walk\\*", g_dir);
    storm_loop(ctx, tid, 1, op_dir_walk, pattern);
}

static void storm_dir_walk(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    swprintf(dir, MAX_PATH, L"%ls\\walk", g_dir);
    CHECK(CreateDirectoryW(dir, NULL), "create walk dir");
    int bad = 0;
    for (int i = 0; i < WALK_FILES; i++) {
        swprintf(path, MAX_PATH, L"%ls\\Asset_%03d.pak", dir, i);
        bad += !write_file(path, &i, sizeof i);
    }
    CHECK(bad == 0, "create walk files");
    run_storm("dir_walk_large", 1, 60, 0, fn_dir_walk);
    run_storm("dir_walk_large", 8, 25, 0, fn_dir_walk);
    for (int i = 0; i < WALK_FILES; i++) {
        swprintf(path, MAX_PATH, L"%ls\\Asset_%03d.pak", dir, i);
        bad += !DeleteFileW(path);
    }
    CHECK(bad == 0, "delete walk files");
    CHECK(RemoveDirectoryW(dir), "remove walk dir");
}

/* ================================================================== 3. dstorage_batch / dstorage_gdeflate
 * The part of the DirectStorage 1.2 ABI used here (all of it: test_p6c_dstorage_1440.c). */
#define DS_COMP_GDEFLATE 1
#define DS_MIN_QUEUE_CAP 0x80

typedef struct { UINT64 SourceType; UINT16 Capacity; INT8 Priority; const char *Name; void *Device; } DS_QUEUE_DESC;
typedef struct { UINT8 CompressionFormat, GaclTransformType, Reserved1[6]; UINT64 Types; } DS_REQ_OPTIONS;
typedef struct {
    DS_REQ_OPTIONS Options;   /* Types 0: file to memory */
    struct { void *Source; UINT64 Offset; UINT32 Size; } File;
    union { struct { void *Buffer; UINT32 Size; } Memory; UINT64 largest[5]; } Destination;
    UINT32 UncompressedSize;
    UINT64 CancellationTag;
    const char *Name;
} DS_REQUEST;
_Static_assert(sizeof(DS_REQUEST) == 104, "DS_REQUEST size");

#define IUNK(T) \
    HRESULT (WINAPI *QueryInterface)(T *, REFIID, void **); \
    ULONG   (WINAPI *AddRef)(T *); \
    ULONG   (WINAPI *Release)(T *);

typedef struct DsFile { const struct { IUNK(struct DsFile)
    void (WINAPI *Close)(struct DsFile *);
} *lpVtbl; } DsFile;
typedef struct DsStatus { const struct { IUNK(struct DsStatus)
    BOOLEAN (WINAPI *IsComplete)(struct DsStatus *, UINT32);
    HRESULT (WINAPI *GetHResult)(struct DsStatus *, UINT32);
} *lpVtbl; } DsStatus;
typedef struct DsQueue { const struct { IUNK(struct DsQueue)
    void (WINAPI *EnqueueRequest)(struct DsQueue *, const DS_REQUEST *);
    void (WINAPI *EnqueueStatus)(struct DsQueue *, DsStatus *, UINT32);
    void *EnqueueSignal;
    void (WINAPI *Submit)(struct DsQueue *);
    void *CancelRequestsWithTag;
    void (WINAPI *Close)(struct DsQueue *);
    void *GetErrorEvent, *RetrieveErrorRecord, *Query;
    void (WINAPI *EnqueueSetEvent)(struct DsQueue *, HANDLE);   /* IDStorageQueue1 */
} *lpVtbl; } DsQueue;
typedef struct DsFactory { const struct { IUNK(struct DsFactory)
    HRESULT (WINAPI *CreateQueue)(struct DsFactory *, const DS_QUEUE_DESC *, REFIID, void **);
    HRESULT (WINAPI *OpenFile)(struct DsFactory *, const WCHAR *, REFIID, void **);
    HRESULT (WINAPI *CreateStatusArray)(struct DsFactory *, UINT32, const char *, REFIID, void **);
} *lpVtbl; } DsFactory;
typedef struct DsCodec { const struct { IUNK(struct DsCodec)
    HRESULT (WINAPI *CompressBuffer)(struct DsCodec *, const void *, size_t, INT32, void *, size_t, size_t *);
    void *DecompressBuffer;
    size_t (WINAPI *CompressBufferBound)(struct DsCodec *, size_t);
} *lpVtbl; } DsCodec;

static const IID IID_DsFactory = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const IID IID_DsFile    = { 0x5de95e7b, 0x955a, 0x4868, { 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda } };
static const IID IID_DsQueue1  = { 0xdd2f482c, 0x5eff, 0x41e8, { 0x9c, 0x9e, 0xd2, 0x37, 0x4b, 0x27, 0x81, 0x28 } };
static const IID IID_DsStatus  = { 0x82397587, 0x7cd5, 0x453b, { 0xa0, 0x2e, 0x31, 0x37, 0x9b, 0xd6, 0x46, 0x56 } };
static const IID IID_DsCodec   = { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d } };

/* one batch = 256 KiB of assets: 16 plain 16 KiB reads, or 4 GDeflate streams of 64 KiB each */
#define DS_TOTAL   (256u << 10)
#define DS_CHUNK   (16u << 10)
#define DS_TILE    (64u << 10)
#define DS_TILES   (DS_TOTAL / DS_TILE)

static DsFactory *g_ds_factory;
static DsFile *g_ds_file;             /* the plain bytes, then the compressed tiles */
static uint8_t *g_ds_data;
static uint32_t g_ds_comp_off[DS_TILES], g_ds_comp_size[DS_TILES];

typedef struct {
    DsQueue *q;
    DsStatus *st;
    HANDLE ev;
    uint8_t *dst;
    int gdeflate;
} DsState;

static int op_dstorage(void *state, int i)
{
    DsState *s = (DsState *)state;
    (void)i;
    memset(s->dst, 0xCC, DS_TOTAL);
    uint32_t step = s->gdeflate ? DS_TILE : DS_CHUNK;
    for (uint32_t off = 0; off < DS_TOTAL; off += step) {
        DS_REQUEST r;
        memset(&r, 0, sizeof r);
        r.File.Source = g_ds_file;
        r.File.Offset = s->gdeflate ? g_ds_comp_off[off / DS_TILE] : off;
        r.File.Size = s->gdeflate ? g_ds_comp_size[off / DS_TILE] : step;
        r.Options.CompressionFormat = s->gdeflate ? DS_COMP_GDEFLATE : 0;
        r.Destination.Memory.Buffer = s->dst + off;
        r.Destination.Memory.Size = step;
        r.UncompressedSize = step;
        s->q->lpVtbl->EnqueueRequest(s->q, &r);
    }
    s->q->lpVtbl->EnqueueStatus(s->q, s->st, 0);
    s->q->lpVtbl->EnqueueSetEvent(s->q, s->ev);
    s->q->lpVtbl->Submit(s->q);
    return WaitForSingleObject(s->ev, 10000) == WAIT_OBJECT_0
        && s->st->lpVtbl->IsComplete(s->st, 0) && s->st->lpVtbl->GetHResult(s->st, 0) == S_OK
        && !memcmp(s->dst, g_ds_data, DS_TOTAL);
}

static void fn_dstorage(StormCtx *ctx, int tid)
{
    DsState s = { NULL, NULL, CreateEventW(NULL, FALSE, FALSE, NULL), (uint8_t *)malloc(DS_TOTAL), ctx->mode };
    DS_QUEUE_DESC qd = { 0, DS_MIN_QUEUE_CAP, 0, "storm", NULL };
    int ok = s.ev && s.dst
        && g_ds_factory->lpVtbl->CreateQueue(g_ds_factory, &qd, &IID_DsQueue1, (void **)&s.q) == S_OK
        && g_ds_factory->lpVtbl->CreateStatusArray(g_ds_factory, 1, "storm", &IID_DsStatus, (void **)&s.st) == S_OK;
    storm_loop(ctx, tid, ok, op_dstorage, &s);
    if (s.q) { s.q->lpVtbl->Close(s.q); s.q->lpVtbl->Release(s.q); }
    if (s.st) s.st->lpVtbl->Release(s.st);
    if (s.ev) CloseHandle(s.ev);
    free(s.dst);
}

static void storm_dstorage(void)
{
    HMODULE m = LoadLibraryW(L"dstorage.dll");
    if (!m && GetLastError() == ERROR_MOD_NOT_FOUND) {
        printf("STORM dstorage_batch SKIPPED (no dstorage.dll)\nSTORM dstorage_gdeflate SKIPPED (no dstorage.dll)\n");
        return;
    }
    CHECK(m != NULL, "LoadLibrary dstorage.dll");
    if (!m) return;
    HRESULT (WINAPI *get_factory)(REFIID, void **) = (void *)GetProcAddress(m, "DStorageGetFactory");
    HRESULT (WINAPI *create_codec)(UINT8, UINT32, REFIID, void **) = (void *)GetProcAddress(m, "DStorageCreateCompressionCodec");
    CHECK(get_factory && get_factory(&IID_DsFactory, (void **)&g_ds_factory) == S_OK, "DStorageGetFactory");
    if (!g_ds_factory) return;

    DsCodec *codec = NULL;
    HRESULT chr = create_codec ? create_codec(DS_COMP_GDEFLATE, 0, &IID_DsCodec, (void **)&codec) : E_NOTIMPL;
    CHECK(chr == S_OK || chr == E_NOTIMPL, "DStorageCreateCompressionCodec");
    size_t bound = codec ? codec->lpVtbl->CompressBufferBound(codec, DS_TILE) : 0;
    uint8_t *file = (uint8_t *)malloc(DS_TOTAL + DS_TILES * bound);
    CHECK(file != NULL, "malloc dstorage data");
    if (!file) return;

    /* 2 KiB runs of noise, text and ramps: compressible, but not trivially */
    uint32_t rnd = 0x1440u, size = DS_TOTAL;
    for (uint32_t i = 0; i < DS_TOTAL; i++) {
        rnd ^= rnd << 13; rnd ^= rnd >> 17; rnd ^= rnd << 5;
        uint32_t kind = (i >> 11) % 3;
        file[i] = kind == 0 ? (uint8_t)rnd : kind == 1 ? (uint8_t)"Titania asset streaming storm "[i % 30] : (uint8_t)(i / 5);
    }
    for (uint32_t t = 0; codec && t < DS_TILES; t++) {
        size_t n = 0;
        CHECK(codec->lpVtbl->CompressBuffer(codec, file + t * DS_TILE, DS_TILE, 0, file + size, bound, &n) == S_OK
              && n > 0 && n < DS_TILE, "GDeflate CompressBuffer");
        g_ds_comp_off[t] = size;
        g_ds_comp_size[t] = (uint32_t)n;
        size += (uint32_t)n;
    }
    if (codec) codec->lpVtbl->Release(codec);

    WCHAR path[MAX_PATH];
    swprintf(path, MAX_PATH, L"%ls\\dstorage.bin", g_dir);
    g_ds_data = file;
    CHECK(write_file(path, file, size), "write dstorage.bin");
    CHECK(g_ds_factory->lpVtbl->OpenFile(g_ds_factory, path, &IID_DsFile, (void **)&g_ds_file) == S_OK, "OpenFile dstorage.bin");
    if (g_ds_file) {
        run_storm("dstorage_batch", 1, 400, 0, fn_dstorage);
        run_storm("dstorage_batch", 8, 150, 0, fn_dstorage);
        if (codec) {
            run_storm("dstorage_gdeflate", 1, 100, 1, fn_dstorage);
            run_storm("dstorage_gdeflate", 8, 25, 1, fn_dstorage);
        } else {
            printf("STORM dstorage_gdeflate SKIPPED (no GDeflate codec)\n");
        }
        g_ds_file->lpVtbl->Close(g_ds_file);
        g_ds_file->lpVtbl->Release(g_ds_file);
    }
    g_ds_factory->lpVtbl->Release(g_ds_factory);
    CHECK(DeleteFileW(path), "delete dstorage.bin");
    free(file);
}

/* ================================================================== 4. gdi_text_shape */
#define TEXT_W 512
#define TEXT_H 64

static const WCHAR *const g_text[4] = {
    L"Loading shaders 42%", L"The quick brown fox jumps over the lazy dog",
    L"HP 1234/5678  MP 90", L"AVAWATA Tofu fi fl \x00C4\x00D6\x00DC\x00DF",
};

typedef struct {
    HDC dc;
    uint32_t *px;
    SIZE want[4];
} TextState;

static int op_gdi_text(void *state, int i)
{
    TextState *s = (TextState *)state;
    const WCHAR *t = g_text[i & 3];
    int n = (int)wcslen(t);
    SIZE sz = { 0, 0 };
    RECT top = { 0, 0, TEXT_W, TEXT_H / 2 }, bottom = { 0, TEXT_H / 2, TEXT_W, TEXT_H };
    return GetTextExtentPoint32W(s->dc, t, n, &sz) && sz.cx == s->want[i & 3].cx && sz.cy == s->want[i & 3].cy
        && ExtTextOutW(s->dc, 2, 2, ETO_OPAQUE, &top, t, (UINT)n, NULL)
        && DrawTextW(s->dc, t, n, &bottom, DT_CENTER | DT_VCENTER | DT_SINGLELINE) > 0;
}

/* render g_text[0] on black; the lit pixels of the ExtTextOutW and the DrawTextW half */
static int render_lit(TextState *s, int lit[2])
{
    int ok = PatBlt(s->dc, 0, 0, TEXT_W, TEXT_H, BLACKNESS) && op_gdi_text(s, 0) && GdiFlush();
    lit[0] = lit[1] = 0;
    for (int i = 0; i < TEXT_W * TEXT_H; i++)
        lit[i >= TEXT_W * TEXT_H / 2] += (s->px[i] & 0xFFFFFFu) != 0;
    return ok && lit[0] > 0 && lit[1] > 0;
}

static void fn_gdi_text(StormCtx *ctx, int tid)
{
    TextState s;
    memset(&s, 0, sizeof s);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = TEXT_W;
    bi.bmiHeader.biHeight = -TEXT_H;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    s.dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateDIBSection(s.dc, &bi, DIB_RGB_COLORS, (void **)&s.px, NULL, 0);
    HFONT font = CreateFontW(-18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                             CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Arial");
    int ok = s.dc && bmp && s.px && font;
    HGDIOBJ old_bmp = SelectObject(s.dc, bmp), old_font = SelectObject(s.dc, font);
    SetTextColor(s.dc, RGB(255, 255, 255));
    SetBkColor(s.dc, RGB(0, 0, 0));
    for (int k = 0; k < 4; k++)
        ok = ok && GetTextExtentPoint32W(s.dc, g_text[k], (int)wcslen(g_text[k]), &s.want[k])
            && s.want[k].cx > 0 && s.want[k].cy > 0;
    int before[2] = { 0, 0 }, after[2] = { 0, 0 };
    ok = ok && render_lit(&s, before);

    storm_loop(ctx, tid, ok, op_gdi_text, &s);

    CHECK(ok && render_lit(&s, after) && !memcmp(before, after, sizeof before), "gdi_text_shape rendered pixels");
    SelectObject(s.dc, old_font);
    SelectObject(s.dc, old_bmp);
    CHECK(DeleteObject(font) && DeleteObject(bmp) && DeleteDC(s.dc), "gdi_text_shape cleanup");
}

/* ================================================================== 5. dwrite_layout */
static const IID IID_DwFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static IDWriteFactory *g_dw;

static int layout_metrics(int i, DWRITE_TEXT_METRICS *m)
{
    IDWriteTextFormat *fmt = NULL;
    IDWriteTextLayout *l = NULL;
    const WCHAR *t = g_text[i & 3];
    memset(m, 0, sizeof *m);
    int ok = IDWriteFactory_CreateTextFormat(g_dw, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL,
                                             DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-US", &fmt) == S_OK && fmt
        && IDWriteFactory_CreateTextLayout(g_dw, t, (UINT32)wcslen(t), fmt, 200.0f, 400.0f, &l) == S_OK && l
        && IDWriteTextLayout_GetMetrics(l, m) == S_OK
        && m->width > 0.0f && m->height > 0.0f && m->lineCount > 0;
    if (l) IDWriteTextLayout_Release(l);
    if (fmt) IDWriteTextFormat_Release(fmt);
    return ok;
}

static int op_dwrite_layout(void *state, int i)
{
    const DWRITE_TEXT_METRICS *want = (const DWRITE_TEXT_METRICS *)state + (i & 3);
    DWRITE_TEXT_METRICS m;
    return layout_metrics(i, &m) && m.width == want->width && m.height == want->height && m.lineCount == want->lineCount;
}

static void fn_dwrite_layout(StormCtx *ctx, int tid)
{
    DWRITE_TEXT_METRICS want[4];
    int ok = 1;
    for (int k = 0; k < 4; k++) ok &= layout_metrics(k, &want[k]);
    storm_loop(ctx, tid, ok, op_dwrite_layout, want);
}

static void storm_dwrite(void)
{
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_DwFactory, (IUnknown **)&g_dw) == S_OK && g_dw,
          "DWriteCreateFactory");
    if (!g_dw) return;
    run_storm("dwrite_layout", 1, 1000, 0, fn_dwrite_layout);
    run_storm("dwrite_layout", 8, 250, 0, fn_dwrite_layout);
    IDWriteFactory_Release(g_dw);
}

/* ================================================================== 6. gdiplus_font_enum */
static volatile LONG g_families;      /* what the first enumeration found: every later one must agree */

static int op_font_enum(void *state, int i)
{
    (void)state; (void)i;
    GdiplusStartupInput in = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok = 0;
    if (GdiplusStartup(&tok, &in, NULL) != Ok) return 0;
    GpFontCollection *coll = NULL;
    INT n = 0, found = 0;
    int ok = GdipNewInstalledFontCollection(&coll) == Ok && coll
        && GdipGetFontCollectionFamilyCount(coll, &n) == Ok && n > 0;
    GpFontFamily **fam = ok ? (GpFontFamily **)calloc((size_t)n, sizeof *fam) : NULL;
    ok = ok && fam && GdipGetFontCollectionFamilyList(coll, n, fam, &found) == Ok && found == n;
    for (INT k = 0; k < found; k++) {
        WCHAR name[LF_FACESIZE] = { 0 };
        ok &= GdipGetFamilyName(fam[k], name, LANG_NEUTRAL) == Ok && name[0];
        ok &= GdipDeleteFontFamily(fam[k]) == Ok;
    }
    free(fam);
    GdiplusShutdown(tok);
    LONG first = InterlockedCompareExchange(&g_families, n, 0);
    return ok && (first == 0 || first == n);
}

static void fn_font_enum(StormCtx *ctx, int tid)
{
    storm_loop(ctx, tid, 1, op_font_enum, NULL);
}

int main(void)
{
    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QueryPerformanceFrequency");
    g_qpc_ns_per_tick = 1e9 / (double)freq.QuadPart;

    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 60, "GetTempPathW");
    swprintf(g_dir, MAX_PATH, L"%lstt_storm7a_1440_%lu", tmp, (unsigned long)GetCurrentProcessId());
    if (n == 0 || n >= MAX_PATH - 60 || !CreateDirectoryW(g_dir, NULL)) {
        printf("TEST_PERF_STORM_ASSETS_TEXT_1440 FAILED (no temp directory, gle=%lu)\n", (unsigned long)GetLastError());
        return 1;
    }

    int64_t suite_t0 = qpc_now();

    /* GDI+ first: the process's first enumeration is the splash stall, and any earlier font use would warm it up */
    run_storm("gdiplus_font_enum_cold", 1, 1, 0, fn_font_enum);
    run_storm("gdiplus_font_enum", 1, 5, 0, fn_font_enum);
    run_storm("gdiplus_font_enum", 8, 2, 0, fn_font_enum);
    printf("INFO gdiplus families=%ld\n", (long)g_families);

    storm_mmap();
    storm_dir_walk();
    storm_dstorage();

    run_storm("gdi_text_shape", 1, 1500, 0, fn_gdi_text);
    run_storm("gdi_text_shape", 8, 400, 0, fn_gdi_text);
    storm_dwrite();

    int64_t suite_t1 = qpc_now();
    CHECK(RemoveDirectoryW(g_dir), "remove temp directory");
    printf("SUITE_WALL_MS=%.2f FAIL=%ld\n", (double)(suite_t1 - suite_t0) * g_qpc_ns_per_tick / 1e6, (long)g_fail);

    if (g_fail != 0) {
        printf("TEST_PERF_STORM_ASSETS_TEXT_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_PERF_STORM_ASSETS_TEXT_1440 OK\n");
    return 0;
}
