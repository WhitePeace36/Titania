/*
 * Wave 1440 Performance Storm Benchmark Suite 8b: windows, imaging, OLE automation, COM apartments & Media Foundation.
 * Measures 1T & 4T/8T throughput + p50/p99 latency with strict correctness checks.
 *   STORM <name> threads=<N> ops=<K> wall_ms=<M> ns_op=<X> p50_ns=<P50> p99_ns=<P99> ops_s=<R>
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wincodec.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mftransform.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define MAX_THREADS 8
#define SAMPLES_PER_THREAD 256

static double g_qpc_ns_per_tick = 0.0;
static volatile LONG g_fail = 0;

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
        printf("TEST_PERF_STORM_UI_MEDIA_OLE_1440 FAILED (%s hangs)\n", name);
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

/* ================================================================== 1. u32_wnd_lifecycle */
#define WND_CLASS L"TTStorm8bWindow"

typedef struct { LONG created, destroyed; } WndCount;

static LRESULT CALLBACK wnd_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NCCREATE)
        SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)((CREATESTRUCTW *)lp)->lpCreateParams);
    WndCount *c = (WndCount *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (c) {
        c->created += msg == WM_CREATE;
        c->destroyed += msg == WM_NCDESTROY;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static int op_wnd_lifecycle(void *state, int i)
{
    WndCount *c = (WndCount *)state;
    int x = 10 + i % 64, w = 320 + i % 32;
    RECT r;
    HWND h = CreateWindowExW(0, WND_CLASS, L"storm", WS_OVERLAPPEDWINDOW, x, 20, w, 200, NULL, NULL,
                             GetModuleHandleW(NULL), c);
    if (!h) return 0;
    int ok = GetWindowRect(h, &r) && r.left == x && r.top == 20 && r.right == x + w && r.bottom == 220;
    ok &= DestroyWindow(h) != 0;
    return ok & !IsWindow(h) & (c->created == i + 1) & (c->destroyed == i + 1);
}

static void fn_wnd_lifecycle(StormCtx *ctx, int tid)
{
    WndCount c = { 0, 0 };
    storm_loop(ctx, tid, 1, op_wnd_lifecycle, &c);
}

/* ================================================================== 2. u32_setwindowpos_ulw */
#define ULW_DIM 128
#define ULW_FRAMES 4

typedef struct { HWND h; HDC dc; HBITMAP bmp; HGDIOBJ old; uint32_t *px; } UlwState;

static HDC dib_dc(int w, int h, uint32_t **px, HBITMAP *bmp, HGDIOBJ *old)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    HDC dc = CreateCompatibleDC(NULL);
    *px = NULL;
    *bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)px, NULL, 0);
    *old = *bmp ? SelectObject(dc, *bmp) : NULL;
    return dc;
}

static void dib_free(HDC dc, HBITMAP bmp, HGDIOBJ old)
{
    if (old) SelectObject(dc, old);
    if (bmp) DeleteObject(bmp);
    if (dc) DeleteDC(dc);
}

/* premultiplied: alpha is above every colour channel */
static uint32_t ulw_pixel(int x, int y, int frame)
{
    return (uint32_t)(160 + frame * 24) << 24 | (uint32_t)(x + 1) << 16 | (uint32_t)(y + 1) << 8 | (uint32_t)(frame * 40 + 7);
}

static SIZE ulw_size(int i)
{
    SIZE sz = { ULW_DIM - i % 3 * 16, ULW_DIM - i % 5 * 16 };
    return sz;
}

static int rect_is(HWND h, int x, int y, int w, int hh)
{
    RECT r;
    return GetWindowRect(h, &r) && r.left == x && r.top == y && r.right == x + w && r.bottom == y + hh;
}

static int op_swp_ulw(void *state, int i)
{
    UlwState *s = (UlwState *)state;
    int x = 40 + i % 50, y = 30 + i % 40, w = 200 + i % 60, h = 150 + i % 30;
    int ok = SetWindowPos(s->h, NULL, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE) && rect_is(s->h, x, y, w, h);
    POINT to = { x + 5, y + 7 }, src = { 0, i % ULW_FRAMES * ULW_DIM };
    SIZE sz = ulw_size(i);
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    ok &= UpdateLayeredWindow(s->h, NULL, &to, &sz, s->dc, &src, 0, &bf, ULW_ALPHA) != 0;
    return ok & rect_is(s->h, to.x, to.y, sz.cx, sz.cy);
}

/* the window shows operation i's size and picture */
static int ulw_shows(UlwState *s, int i)
{
    uint32_t *px;
    HBITMAP bmp;
    HGDIOBJ old;
    SIZE sz = ulw_size(i);
    RECT r;
    HDC dc = dib_dc(ULW_DIM, ULW_DIM, &px, &bmp, &old);
    int ok = px && GetClientRect(s->h, &r) && r.right == sz.cx && r.bottom == sz.cy &&
             PrintWindow(s->h, dc, PW_RENDERFULLCONTENT) && GdiFlush();
    for (int y = 0; ok && y < sz.cy; y++)
        for (int x = 0; ok && x < sz.cx; x++)
            ok = ((px[y * ULW_DIM + x] ^ ulw_pixel(x, y, i % ULW_FRAMES)) & 0xFFFFFF) == 0;
    dib_free(dc, bmp, old);
    return ok;
}

static void fn_swp_ulw(StormCtx *ctx, int tid)
{
    UlwState s;
    memset(&s, 0, sizeof s);
    s.dc = dib_dc(ULW_DIM, ULW_DIM * ULW_FRAMES, &s.px, &s.bmp, &s.old);
    for (int y = 0; s.px && y < ULW_DIM * ULW_FRAMES; y++)
        for (int x = 0; x < ULW_DIM; x++)
            s.px[y * ULW_DIM + x] = ulw_pixel(x, y % ULW_DIM, y / ULW_DIM);
    s.h = CreateWindowExW(WS_EX_LAYERED | WS_EX_TOOLWINDOW, WND_CLASS, L"ulw", WS_POPUP, 0, 0, 64, 64, NULL, NULL,
                          GetModuleHandleW(NULL), NULL);
    int ok = s.px && s.h;
    if (ok) {
        ShowWindow(s.h, SW_SHOWNA);
        ok = op_swp_ulw(&s, 1) && ulw_shows(&s, 1);
    }
    storm_loop(ctx, tid, ok, op_swp_ulw, &s);
    CHECK(!ok || ulw_shows(&s, ctx->ops_per_thread - 1), "layered window shows the last picture");
    if (s.h) CHECK(DestroyWindow(s.h), "destroy layered window");
    dib_free(s.dc, s.bmp, s.old);
}

/* ================================================================== 3. img_wic_png_decode */
#define PNG_DIM 64

/* 64x64 RGBA, (R,G,B,A) = (4x, 4y, 2(x+y), 255-x-y); rows cycle the Sub, Up and Paeth filters. Made with Python's
 * zlib, so the expected pixels do not come from the codec under test. */
static const BYTE k_png[] = {
    0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,0x00,0x00,0x00,0x40,
    0x00,0x00,0x00,0x40,0x08,0x06,0x00,0x00,0x00,0xaa,0x69,0x71,0xde,0x00,0x00,0x00,0xee,0x49,0x44,0x41,
    0x54,0x78,0xda,0xed,0xd3,0x21,0x0a,0xc2,0x00,0x18,0x86,0xe1,0x7f,0x63,0x98,0x96,0x4c,0x4b,0xa6,0x25,
    0xd3,0x92,0x69,0xc9,0xb4,0x64,0x5a,0x32,0x2d,0x99,0x96,0x4c,0x4b,0x26,0x0f,0xe0,0x01,0x3c,0x80,0x07,
    0xf0,0x00,0x03,0x41,0x10,0x06,0x82,0x20,0x0c,0x04,0x41,0x18,0x08,0x82,0x30,0x10,0x04,0x61,0x30,0x0f,
    0xf2,0xbd,0xe1,0x39,0xc2,0xe3,0x98,0x59,0xef,0x99,0x2b,0xcb,0x35,0xcf,0xed,0x95,0x79,0xe6,0xb9,0xbd,
    0x99,0x2e,0xc7,0xfc,0x41,0x47,0x01,0x0a,0x28,0x17,0x08,0xfc,0x1f,0x05,0x28,0xa0,0x5c,0x20,0x1c,0x7e,
    0x29,0x40,0x01,0xe5,0x02,0x51,0xf0,0xa1,0x00,0x05,0x94,0x0b,0xc4,0xa3,0x96,0x02,0x14,0x50,0x2e,0x90,
    0x84,0x6f,0x0a,0x50,0x40,0xb9,0x40,0x3a,0x7e,0x51,0x80,0x02,0xca,0x05,0xb2,0xe8,0x49,0x01,0x0a,0x28,
    0x17,0xc8,0x27,0x0d,0x05,0x28,0xa0,0x5c,0xa0,0x88,0x1f,0x14,0xa0,0x80,0x72,0x81,0xf5,0xf4,0x4e,0x01,
    0x0a,0x28,0x17,0xd8,0x24,0x37,0x0a,0x50,0x40,0xb9,0xc0,0x76,0x56,0x53,0x80,0x02,0xca,0x05,0x76,0xe9,
    0x95,0x02,0x14,0x50,0x2e,0xb0,0x9f,0x5f,0x28,0x40,0x01,0xe5,0x02,0x65,0x76,0xa6,0x00,0x05,0x94,0x0b,
    0x54,0x8b,0x8a,0x02,0x14,0x50,0x2e,0x50,0xe7,0x27,0x0a,0x50,0x40,0xb9,0x40,0xb3,0x3c,0x52,0x80,0x02,
    0xca,0x05,0xda,0xe2,0x40,0x01,0x0a,0x28,0x17,0xe8,0x56,0xa5,0x72,0x81,0x3f,0xbb,0x90,0x49,0xde,0x23,
    0x34,0x6f,0xaf,0x00,0x00,0x00,0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82,
};

static int op_wic_png(void *state, int i)
{
    (void)i;
    IWICImagingFactory *f = (IWICImagingFactory *)state;
    IWICStream *st = NULL;
    IWICBitmapDecoder *dec = NULL;
    IWICBitmapFrameDecode *fr = NULL;
    WICPixelFormatGUID fmt;
    UINT w = 0, h = 0;
    BYTE px[PNG_DIM * PNG_DIM * 4];
    memset(px, 0, sizeof px);
    int ok = IWICImagingFactory_CreateStream(f, &st) == S_OK &&
             IWICStream_InitializeFromMemory(st, (BYTE *)k_png, sizeof k_png) == S_OK &&
             IWICImagingFactory_CreateDecoderFromStream(f, (IStream *)st, NULL, WICDecodeMetadataCacheOnDemand, &dec) == S_OK &&
             IWICBitmapDecoder_GetFrame(dec, 0, &fr) == S_OK &&
             IWICBitmapFrameDecode_GetSize(fr, &w, &h) == S_OK && w == PNG_DIM && h == PNG_DIM &&
             IWICBitmapFrameDecode_GetPixelFormat(fr, &fmt) == S_OK && IsEqualGUID(&fmt, &GUID_WICPixelFormat32bppBGRA) &&
             IWICBitmapFrameDecode_CopyPixels(fr, NULL, PNG_DIM * 4, sizeof px, px) == S_OK;
    for (int y = 0; y < PNG_DIM; y++)
        for (int x = 0; x < PNG_DIM; x++) {
            const BYTE *p = px + (y * PNG_DIM + x) * 4;
            ok &= (p[2] == x * 4) & (p[1] == y * 4) & (p[0] == (x + y) * 2) & (p[3] == 255 - x - y);
        }
    if (fr) IWICBitmapFrameDecode_Release(fr);
    if (dec) IWICBitmapDecoder_Release(dec);
    if (st) IWICStream_Release(st);
    return ok;
}

static void fn_wic_png(StormCtx *ctx, int tid)
{
    IWICImagingFactory *f = NULL;
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx MTA");
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&f);
    storm_loop(ctx, tid, hr == S_OK && f, op_wic_png, f);
    if (f) IWICImagingFactory_Release(f);
    CoUninitialize();
}

/* ================================================================== 4. gdi_alpha_stretch_blt */
#define BLT_DIM 64

/* [0], [1]: the two pictures blended in turn; [2]: background; [3]: blend target; [4]: 2x stretch target */
typedef struct {
    HDC dc[5];
    HBITMAP bmp[5];
    HGDIOBJ old[5];
    uint32_t *px[5];
    uint32_t want[2][4 * BLT_DIM * BLT_DIM];
} BltState;

static int op_alpha_stretch(void *state, int i)
{
    BltState *s = (BltState *)state;
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    int ok = BitBlt(s->dc[3], 0, 0, BLT_DIM, BLT_DIM, s->dc[2], 0, 0, SRCCOPY) &&
             GdiAlphaBlend(s->dc[3], 0, 0, BLT_DIM, BLT_DIM, s->dc[i & 1], 0, 0, BLT_DIM, BLT_DIM, bf) &&
             StretchBlt(s->dc[4], 0, 0, 2 * BLT_DIM, 2 * BLT_DIM, s->dc[3], 0, 0, BLT_DIM, BLT_DIM, SRCCOPY) &&
             GdiFlush();
    return ok && memcmp(s->px[4], s->want[i & 1], sizeof s->want[0]) == 0;
}

static void fn_alpha_stretch(StormCtx *ctx, int tid)
{
    BltState *s = (BltState *)calloc(1, sizeof *s);
    int ok = s != NULL;
    for (int k = 0; s && k < 5; k++) {
        int dim = k == 4 ? 2 * BLT_DIM : BLT_DIM;
        s->dc[k] = dib_dc(dim, dim, &s->px[k], &s->bmp[k], &s->old[k]);
        ok &= s->px[k] != NULL;
    }
    /* Alpha is a fifth's multiple (51a) and the background a multiple of 5, so src + dst*(255-51a)/255 is an integer
     * and no rounding rule shows. The pictures differ at every pixel: a missed blend or stretch cannot pass. */
    for (int y = 0; ok && y < BLT_DIM; y++)
        for (int x = 0; x < BLT_DIM; x++) {
            s->px[2][y * BLT_DIM + x] = 0xFFC86432;   /* 200, 100, 50 */
            for (int v = 0; v < 2; v++) {
                uint32_t a = (uint32_t)(x + y + v) % 6;
                s->px[v][y * BLT_DIM + x] = (51 * a) << 24 | (45 * a) << 16 | (15 * a) << 8 | 5 * a;
                uint32_t want = 0xFF000000 | (200 + 5 * a) << 16 | (100 - 5 * a) << 8 | (50 - 5 * a);
                for (int q = 0; q < 4; q++)
                    s->want[v][(2 * y + q / 2) * 2 * BLT_DIM + 2 * x + q % 2] = want;
            }
        }
    if (ok) ok = SetStretchBltMode(s->dc[4], COLORONCOLOR) != 0;
    storm_loop(ctx, tid, ok, op_alpha_stretch, s);
    for (int k = 0; s && k < 5; k++) dib_free(s->dc[k], s->bmp[k], s->old[k]);
    free(s);
}

/* ================================================================== 5. ole_bstr_variant */
#define VEC_LEN 64

static int op_bstr_variant(void *state, int i)
{
    int n = i * 37 - 5000 + *(int *)state;
    WCHAR text[16];
    wsprintfW(text, L"%d", n);
    VARIANT str, num, back;
    VariantInit(&num);
    VariantInit(&back);
    V_VT(&str) = VT_BSTR;
    V_BSTR(&str) = SysAllocString(text);
    int ok = V_BSTR(&str) && SysStringLen(V_BSTR(&str)) == (UINT)lstrlenW(text) &&
             VariantChangeType(&num, &str, 0, VT_I4) == S_OK && V_VT(&num) == VT_I4 && V_I4(&num) == n &&
             VariantChangeType(&back, &num, 0, VT_BSTR) == S_OK && V_VT(&back) == VT_BSTR && !wcscmp(V_BSTR(&back), text);
    SysFreeString(V_BSTR(&str));

    /* a fraction through text and back: the decimal separator is the user's locale's */
    V_VT(&num) = VT_R8;
    V_R8(&num) = n + 0.25;
    ok = ok && VariantChangeType(&back, &num, 0, VT_BSTR) == S_OK && V_VT(&back) == VT_BSTR &&
         VariantChangeType(&num, &back, 0, VT_R8) == S_OK && V_VT(&num) == VT_R8 && V_R8(&num) == n + 0.25;
    ok &= VariantClear(&back) == S_OK;

    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 1, VEC_LEN);
    LONG *data = NULL, ub = 0;
    if (!sa) return 0;
    ok &= SafeArrayGetUBound(sa, 1, &ub) == S_OK && ub == VEC_LEN;
    if (SafeArrayAccessData(sa, (void **)&data) == S_OK) {
        for (int k = 0; k < VEC_LEN; k++) {
            ok &= data[k] == 0;   /* a new vector is zeroed, whatever the last one held */
            data[k] = n + k;
        }
        ok &= SafeArrayUnaccessData(sa) == S_OK;
    } else ok = 0;
    LONG ix = VEC_LEN, last = 0;
    ok &= SafeArrayGetElement(sa, &ix, &last) == S_OK && last == n + VEC_LEN - 1;
    return (SafeArrayDestroy(sa) == S_OK) & ok;
}

static void fn_bstr_variant(StormCtx *ctx, int tid)
{
    storm_loop(ctx, tid, 1, op_bstr_variant, &tid);
}

/* ================================================================== 6. com_sta_mta_marshal */
/* Each worker is an STA that owns an object; its partner thread lives in the MTA. One operation marshals the object
 * into a stream, and the partner unmarshals it, calls it (the call runs on the STA) and releases the proxy. */
typedef struct {
    IClassFactory iface;
    volatile LONG refs, calls, bad_calls;
    DWORD sta_tid;
    HANDLE go, done, th;
    IStream *stream;   /* NULL: the partner leaves */
    int partner_ok;
} StaObject;

static HRESULT STDMETHODCALLTYPE so_qi(IClassFactory *This, REFIID iid, void **out)
{
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IClassFactory)) {
        *out = NULL;
        return E_NOINTERFACE;
    }
    *out = This;
    IClassFactory_AddRef(This);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE so_addref(IClassFactory *This) { return (ULONG)InterlockedIncrement(&((StaObject *)This)->refs); }
static ULONG STDMETHODCALLTYPE so_release(IClassFactory *This) { return (ULONG)InterlockedDecrement(&((StaObject *)This)->refs); }
static HRESULT STDMETHODCALLTYPE so_create(IClassFactory *This, IUnknown *outer, REFIID iid, void **out)
{
    (void)This; (void)outer; (void)iid;
    *out = NULL;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE so_lock(IClassFactory *This, BOOL lock)
{
    StaObject *o = (StaObject *)This;
    if (GetCurrentThreadId() != o->sta_tid || !lock) InterlockedIncrement(&o->bad_calls);
    InterlockedIncrement(&o->calls);
    return S_OK;
}
static IClassFactoryVtbl g_so_vtbl = { so_qi, so_addref, so_release, so_create, so_lock };

static DWORD WINAPI mta_partner(void *arg)
{
    StaObject *o = (StaObject *)arg;
    HRESULT init = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    while (WaitForSingleObject(o->go, 30000) == WAIT_OBJECT_0 && o->stream) {
        IClassFactory *proxy = NULL;
        HRESULT hr = CoGetInterfaceAndReleaseStream(o->stream, &IID_IClassFactory, (void **)&proxy);
        o->partner_ok = init == S_OK && hr == S_OK && proxy && proxy != &o->iface &&
                        IClassFactory_LockServer(proxy, TRUE) == S_OK;
        if (proxy) IClassFactory_Release(proxy);
        SetEvent(o->done);
    }
    if (SUCCEEDED(init)) CoUninitialize();
    return 0;
}

static int op_sta_mta(void *state, int i)
{
    StaObject *o = (StaObject *)state;
    DWORD idx;
    o->stream = NULL;
    if (CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&o->iface, &o->stream) != S_OK || !o->stream)
        return 0;
    o->partner_ok = 0;
    SetEvent(o->go);
    /* waits and runs the partner's incoming call */
    return CoWaitForMultipleHandles(0, 10000, 1, &o->done, &idx) == S_OK && o->partner_ok && o->calls == i + 1;
}

static void fn_sta_mta(StormCtx *ctx, int tid)
{
    StaObject o;
    DWORD idx;
    memset(&o, 0, sizeof o);
    o.iface.lpVtbl = &g_so_vtbl;
    o.refs = 1;
    o.sta_tid = GetCurrentThreadId();
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx STA");
    o.go = CreateEventW(NULL, FALSE, FALSE, NULL);
    o.done = CreateEventW(NULL, FALSE, FALSE, NULL);
    o.th = CreateThread(NULL, 0, mta_partner, &o, 0, NULL);
    storm_loop(ctx, tid, o.go && o.done && o.th, op_sta_mta, &o);
    o.stream = NULL;
    SetEvent(o.go);
    HRESULT hr = CoWaitForMultipleHandles(0, 30000, 1, &o.th, &idx);
    CHECK(hr == S_OK, "MTA partner leaves");
    if (hr != S_OK) ExitProcess(1);   /* it still uses this frame */
    CoDisconnectObject((IUnknown *)&o.iface, 0);
    CoUninitialize();
    CHECK(o.bad_calls == 0, "every call ran on the object's STA with its argument");
    CHECK(o.refs == 1, "marshalling left no reference behind");
    CloseHandle(o.th);
    CloseHandle(o.done);
    CloseHandle(o.go);
}

/* ================================================================== 7. mf_mft_decode */
/* H.264 IDR pictures of I_PCM macroblocks: lossless, so every decoded pixel is known. They measure the MFT path (parser,
 * samples, picture output, NV12 conversion), not entropy decoding or transforms. */
#define VID_DIM 128
#define VID_MBS (VID_DIM / 16)
#define VID_FRAMES 4
#define VID_NV12 (VID_DIM * VID_DIM * 3 / 2)
#define VID_FRAME_TIME 333333

typedef struct { BYTE data[VID_NV12 + VID_MBS * VID_MBS * 2 + 64]; DWORD bits; } BitWriter;

static BitWriter g_h264[VID_FRAMES];          /* SPS + PPS + IDR slice, Annex B */
static BYTE g_nv12[VID_FRAMES][VID_NV12];

static void put_bits(BitWriter *w, uint32_t v, int n)
{
    while (n--) {
        w->data[w->bits / 8] |= (BYTE)((v >> n & 1) << (7 - w->bits % 8));
        w->bits++;
    }
}

static void put_ue(BitWriter *w, uint32_t v)
{
    int len = 0;
    while ((v + 1) >> (len + 1)) len++;
    put_bits(w, v + 1, 2 * len + 1);
}

static void put_nal(BitWriter *w, BYTE type)
{
    put_bits(w, 1, 32);
    put_bits(w, type, 8);
}

static void put_trailing(BitWriter *w)
{
    put_bits(w, 1, 1);
    w->bits = (w->bits + 7) & ~7u;
}

/* never 0, so no emulation prevention bytes are needed */
static BYTE vid_y(int x, int y, int f) { return (BYTE)(16 + (x + 3 * y + 37 * f) % 220); }
static BYTE vid_c(int x, int y, int f, int v) { return (BYTE)(16 + (2 * x + y + 11 * f + 90 * v) % 224); }

static void make_h264(int f)
{
    BitWriter *w = &g_h264[f];
    put_nal(w, 0x67);                 /* SPS */
    put_bits(w, 0x42C01E, 24);        /* Constrained Baseline, level 3 */
    put_ue(w, 0);                     /* seq_parameter_set_id */
    put_ue(w, 0);                     /* log2_max_frame_num - 4 */
    put_ue(w, 2);                     /* pic_order_cnt_type: output order is decoding order */
    put_ue(w, 1);                     /* max_num_ref_frames */
    put_bits(w, 0, 1);
    put_ue(w, VID_MBS - 1);
    put_ue(w, VID_MBS - 1);
    put_bits(w, 0xC, 4);              /* frame_mbs_only, direct_8x8_inference, no cropping, no VUI */
    put_trailing(w);
    put_nal(w, 0x68);                 /* PPS */
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 2);                /* CAVLC */
    put_ue(w, 0);                     /* one slice group */
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 3);                /* no weighted prediction */
    put_ue(w, 0);                     /* pic_init_qp - 26, pic_init_qs - 26, chroma_qp_index_offset */
    put_ue(w, 0);
    put_ue(w, 0);
    put_bits(w, 0, 3);
    put_trailing(w);
    put_nal(w, 0x65);                 /* IDR slice */
    put_ue(w, 0);                     /* first_mb_in_slice */
    put_ue(w, 7);                     /* I */
    put_ue(w, 0);
    put_bits(w, 0, 4);                /* frame_num */
    put_ue(w, (uint32_t)f & 1);       /* idr_pic_id: differs between consecutive IDR pictures */
    put_bits(w, 0, 2);
    put_ue(w, 0);                     /* slice_qp_delta */
    for (int mb = 0; mb < VID_MBS * VID_MBS; mb++) {
        int mx = mb % VID_MBS, my = mb / VID_MBS;
        put_ue(w, 25);                /* I_PCM */
        w->bits = (w->bits + 7) & ~7u;
        for (int k = 0; k < 256; k++) put_bits(w, vid_y(mx * 16 + k % 16, my * 16 + k / 16, f), 8);
        for (int k = 0; k < 128; k++) put_bits(w, vid_c(mx * 8 + k % 8, my * 8 + k % 64 / 8, f, k / 64), 8);
    }
    put_trailing(w);
    for (int y = 0; y < VID_DIM; y++)
        for (int x = 0; x < VID_DIM; x++) {
            g_nv12[f][y * VID_DIM + x] = vid_y(x, y, f);
            if (y < VID_DIM / 2) g_nv12[f][(VID_DIM + y) * VID_DIM + x] = vid_c(x / 2, y, f, x & 1);
        }
}

/* the number of registered synchronous H.264 -> NV12 decoders; *mft: a new instance of the first */
static UINT32 h264_decoder(IMFTransform **mft)
{
    MFT_REGISTER_TYPE_INFO in = { MFMediaType_Video, MFVideoFormat_H264 }, out = { MFMediaType_Video, MFVideoFormat_NV12 };
    IMFActivate **act = NULL;
    UINT32 n = 0;
    *mft = NULL;
    HRESULT hr = MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER, &in, &out, &act, &n);
    CHECK(hr == S_OK, "MFTEnumEx H.264 decoder");
    if (hr != S_OK) return 0;
    if (n) CHECK(IMFActivate_ActivateObject(act[0], &IID_IMFTransform, (void **)mft) == S_OK && *mft, "activate H.264 decoder");
    for (UINT32 k = 0; k < n; k++) IMFActivate_Release(act[k]);
    CoTaskMemFree(act);
    return n;
}

static HRESULT set_video_type(IMFTransform *mft, const GUID *subtype, int input)
{
    IMFMediaType *t = NULL;
    UINT64 dim = (UINT64)VID_DIM << 32 | VID_DIM;
    HRESULT hr = MFCreateMediaType(&t);
    if (hr != S_OK) return hr;
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, subtype);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, dim);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_RATE, (UINT64)30 << 32 | 1);
    IMFMediaType_SetUINT32(t, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    hr = input ? IMFTransform_SetInputType(mft, 0, t, 0) : IMFTransform_SetOutputType(mft, 0, t, 0);
    IMFMediaType_Release(t);
    return hr;
}

typedef struct { IMFTransform *mft; DWORD out_size; int shown; } MftState;

/* takes every picture that is ready: each is the next one, with its own time and pixels */
static int mft_pull(MftState *s)
{
    for (;;) {
        MFT_OUTPUT_DATA_BUFFER odb;
        IMFMediaBuffer *b = NULL;
        DWORD status = 0, len = 0;
        LONGLONG t = -1;
        BYTE *p = NULL;
        memset(&odb, 0, sizeof odb);
        if (MFCreateSample(&odb.pSample) != S_OK) return 0;
        if (MFCreateMemoryBuffer(s->out_size, &b) != S_OK) {
            IMFSample_Release(odb.pSample);
            return 0;
        }
        IMFSample_AddBuffer(odb.pSample, b);
        HRESULT hr = IMFTransform_ProcessOutput(s->mft, 0, 1, &odb, &status);
        int ok = 1;
        if (hr == S_OK) {
            ok = IMFSample_GetSampleTime(odb.pSample, &t) == S_OK && t == (LONGLONG)s->shown * VID_FRAME_TIME &&
                 IMFMediaBuffer_Lock(b, &p, NULL, &len) == S_OK;
            if (ok) {
                ok = len == VID_NV12 && !memcmp(p, g_nv12[s->shown % VID_FRAMES], VID_NV12);
                IMFMediaBuffer_Unlock(b);
            }
            s->shown++;
        } else if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
            ok = set_video_type(s->mft, &MFVideoFormat_NV12, 0) == S_OK;
        }
        if (odb.pEvents) IMFCollection_Release(odb.pEvents);
        IMFMediaBuffer_Release(b);
        IMFSample_Release(odb.pSample);
        if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) return 1;
        if (!ok || (hr != S_OK && hr != MF_E_TRANSFORM_STREAM_CHANGE)) return 0;
    }
}

static int op_mft_decode(void *state, int i)
{
    MftState *s = (MftState *)state;
    const BitWriter *pic = &g_h264[i % VID_FRAMES];
    IMFSample *in = NULL;
    IMFMediaBuffer *b = NULL;
    BYTE *p = NULL;
    int ok = MFCreateSample(&in) == S_OK && MFCreateMemoryBuffer(pic->bits / 8, &b) == S_OK &&
             IMFMediaBuffer_Lock(b, &p, NULL, NULL) == S_OK;
    if (ok) {
        memcpy(p, pic->data, pic->bits / 8);
        ok = IMFMediaBuffer_Unlock(b) == S_OK && IMFMediaBuffer_SetCurrentLength(b, pic->bits / 8) == S_OK &&
             IMFSample_AddBuffer(in, b) == S_OK && IMFSample_SetSampleTime(in, (LONGLONG)i * VID_FRAME_TIME) == S_OK &&
             IMFSample_SetSampleDuration(in, VID_FRAME_TIME) == S_OK &&
             IMFTransform_ProcessInput(s->mft, 0, in, 0) == S_OK;
    }
    if (b) IMFMediaBuffer_Release(b);
    if (in) IMFSample_Release(in);
    return ok && mft_pull(s);
}

static void fn_mft_decode(StormCtx *ctx, int tid)
{
    MftState s;
    MFT_OUTPUT_STREAM_INFO osi;
    memset(&s, 0, sizeof s);
    memset(&osi, 0, sizeof osi);
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx MTA");
    int ok = h264_decoder(&s.mft) && s.mft && set_video_type(s.mft, &MFVideoFormat_H264, 1) == S_OK &&
             set_video_type(s.mft, &MFVideoFormat_NV12, 0) == S_OK &&
             IMFTransform_GetOutputStreamInfo(s.mft, 0, &osi) == S_OK &&
             IMFTransform_ProcessMessage(s.mft, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0) == S_OK;
    s.out_size = osi.cbSize > VID_NV12 ? osi.cbSize : VID_NV12;
    storm_loop(ctx, tid, ok, op_mft_decode, &s);
    if (ok) {   /* a decoder may hold pictures back until it is drained; none may be lost */
        CHECK(IMFTransform_ProcessMessage(s.mft, MFT_MESSAGE_COMMAND_DRAIN, 0) == S_OK, "drain decoder");
        CHECK(mft_pull(&s), "drained pictures");
        CHECK(s.shown == ctx->ops_per_thread, "one picture out per picture in");
    }
    if (s.mft) IMFTransform_Release(s.mft);
    CoUninitialize();
}

static void storm_mft(void)
{
    IMFTransform *mft = NULL;
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx MTA");
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_LITE);
    CHECK(hr == S_OK, "MFStartup");
    if (hr == S_OK) {
        LONG fails = g_fail;
        UINT32 n = h264_decoder(&mft);
        if (mft) IMFTransform_Release(mft);
        if (n) {
            for (int f = 0; f < VID_FRAMES; f++) make_h264(f);
            run_storm("mf_mft_decode", 1, 3000, 0, fn_mft_decode);
            run_storm("mf_mft_decode", 4, 2000, 0, fn_mft_decode);
        } else if (g_fail == fails) {
            printf("STORM mf_mft_decode SKIPPED (no H.264 decoder MFT registered)\n");
        }
        CHECK(MFShutdown() == S_OK, "MFShutdown");
    }
    CoUninitialize();
}

int main(void)
{
    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QueryPerformanceFrequency");
    g_qpc_ns_per_tick = 1e9 / (double)freq.QuadPart;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = WND_CLASS;
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    int64_t suite_t0 = qpc_now();

    /* the process's first window pays for one-time setup: its own storm, or it hides the baseline */
    run_storm("u32_wnd_lifecycle_cold", 1, 1, 0, fn_wnd_lifecycle);
    run_storm("u32_wnd_lifecycle", 1, 4000, 0, fn_wnd_lifecycle);
    run_storm("u32_wnd_lifecycle", 8, 1500, 0, fn_wnd_lifecycle);
    run_storm("u32_setwindowpos_ulw", 1, 10000, 0, fn_swp_ulw);
    run_storm("u32_setwindowpos_ulw", 8, 2000, 0, fn_swp_ulw);
    run_storm("img_wic_png_decode", 1, 1000, 0, fn_wic_png);
    run_storm("img_wic_png_decode", 8, 400, 0, fn_wic_png);
    run_storm("gdi_alpha_stretch_blt", 1, 1200, 0, fn_alpha_stretch);
    run_storm("gdi_alpha_stretch_blt", 8, 400, 0, fn_alpha_stretch);
    run_storm("ole_bstr_variant", 1, 25000, 0, fn_bstr_variant);
    run_storm("ole_bstr_variant", 8, 10000, 0, fn_bstr_variant);
    run_storm("com_sta_mta_marshal", 1, 3000, 0, fn_sta_mta);
    run_storm("com_sta_mta_marshal", 4, 1500, 0, fn_sta_mta);
    storm_mft();

    int64_t suite_t1 = qpc_now();
    CHECK(UnregisterClassW(WND_CLASS, GetModuleHandleW(NULL)), "UnregisterClassW");
    printf("SUITE_WALL_MS=%.2f FAIL=%ld\n", (double)(suite_t1 - suite_t0) * g_qpc_ns_per_tick / 1e6, (long)g_fail);

    if (g_fail != 0) {
        printf("TEST_PERF_STORM_UI_MEDIA_OLE_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_PERF_STORM_UI_MEDIA_OLE_1440 OK\n");
    return 0;
}
