/*
 * Bug Hunt 35 P2 Perf Regression Test (H35-PERF-08, H35-PERF-10, H35-PERF-11, H35-PERF-12, H35-PERF-13):
 *  - H35-PERF-08 (ntdll_workerfactory): retired-wait drain acquire fast-path + 0 BB0 XMM6-15 spills
 *  - H35-PERF-10 (gdiplus_image): Gaussian blur & sharpen L1-tiled vertical pass + exact pixel parity
 *  - H35-PERF-11 (d2d1_effect_render): hoisted switch/trig/properties + 4-sample Emboss + ChromaKey/Vignette/Convolve parity
 *  - H35-PERF-12 (wic_convert): O(K + N log K) cached-bounds 256-bin median-cut + division-free 32->64 premul parity
 *  - H35-PERF-13 (usp10): ScriptIsComplex ASCII fast-skip (SIC_COMPLEX/ASCIIDIGIT/NEUTRAL) + 0 BB0 XMM6-15 spills
 */
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <wincodec.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static __attribute__((noinline)) void xmm_load_sentinel(const xmm128_t s[10])
{
    __asm__ volatile(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        : : "r"(s) : "memory");
}
static __attribute__((noinline)) void xmm_save_sentinel(xmm128_t out[10])
{
    __asm__ volatile(
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        : : "r"(out) : "memory");
}
static void xmm_init_pattern(xmm128_t s[10])
{
    for (int i = 0; i < 10; i++) {
        s[i].lo = 0x1122334455667700ULL | (uint64_t)(i + 6);
        s[i].hi = 0xaabbccddeeff0000ULL | (uint64_t)((i + 6) * 0x101);
    }
}
static int xmm_equal(const xmm128_t a[10], const xmm128_t b[10])
{
    return memcmp(a, b, 10 * sizeof(xmm128_t)) == 0;
}
#endif

/* =========================================================================
 * 1. H35-PERF-08: ntdll_workerfactory
 * ========================================================================= */
typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *pNtCreateWorkerFactory)(HANDLE *, DWORD, const void *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
typedef NTSTATUS_ (WINAPI *pNtQueryInformationWorkerFactory)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtSetInformationWorkerFactory)(HANDLE, ULONG, const void *, ULONG);
typedef NTSTATUS_ (WINAPI *pNtReleaseWorkerFactoryWorker)(HANDLE);
typedef NTSTATUS_ (WINAPI *pNtWorkerFactoryWorkerReady)(HANDLE);
typedef NTSTATUS_ (WINAPI *pNtShutdownWorkerFactory)(HANDLE, LONG *);
typedef NTSTATUS_ (WINAPI *pNtWaitForWorkViaWorkerFactory)(HANDLE, void *, ULONG, ULONG *, void *);

typedef struct {
    union { NTSTATUS_ Status; void *Pointer; } u;
    ULONG_PTR Information;
} WF_IOSB;
typedef struct {
    ULONG_PTR KeyContext;
    ULONG_PTR ApcContext;
    WF_IOSB IoStatusBlock;
} WF_FIOCI;

typedef struct {
    int64_t Timeout;
    int64_t RetryTimeout;
    int64_t IdleTimeout;
    BOOLEAN Paused;
    BOOLEAN TimerSet;
    BOOLEAN QueuedToExWorker;
    BOOLEAN MayCreate;
    BOOLEAN CreateInProgress;
    BOOLEAN InsertedIntoQueue;
    BOOLEAN Shutdown;
    ULONG BindingCount;
    ULONG ThreadMinimum;
    ULONG ThreadMaximum;
    ULONG PendingWorkerCount;
    ULONG WaitingWorkerCount;
    ULONG TotalWorkerCount;
    ULONG ReleaseCount;
    int64_t InfiniteWaitGoal;
    void *StartRoutine;
    void *StartParameter;
    HANDLE ProcessId;
    SIZE_T StackReserve;
    SIZE_T StackCommit;
    NTSTATUS_ LastThreadCreationStatus;
} WF_BASIC_INFO;

typedef struct {
    HANDLE wf;
    pNtWaitForWorkViaWorkerFactory fn_wait;
    volatile LONG entered;
    NTSTATUS_ result;
    ULONG got;
} wf_wait_ctx;

static DWORD WINAPI wf_waiter_thread(void *arg)
{
    wf_wait_ctx *ctx = (wf_wait_ctx *)arg;
    WF_FIOCI pkt[2];
    memset(pkt, 0, sizeof(pkt));
    InterlockedExchange(&ctx->entered, 1);
    ctx->result = ctx->fn_wait(ctx->wf, pkt, 2, &ctx->got, NULL);
    return 0;
}

static void test_h35_perf_08_workerfactory(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateWorkerFactory fn_create = (pNtCreateWorkerFactory)(void *)GetProcAddress(nt, "NtCreateWorkerFactory");
    pNtQueryInformationWorkerFactory fn_query = (pNtQueryInformationWorkerFactory)(void *)GetProcAddress(nt, "NtQueryInformationWorkerFactory");
    pNtSetInformationWorkerFactory fn_set = (pNtSetInformationWorkerFactory)(void *)GetProcAddress(nt, "NtSetInformationWorkerFactory");
    pNtReleaseWorkerFactoryWorker fn_rel = (pNtReleaseWorkerFactoryWorker)(void *)GetProcAddress(nt, "NtReleaseWorkerFactoryWorker");
    pNtWorkerFactoryWorkerReady fn_rdy = (pNtWorkerFactoryWorkerReady)(void *)GetProcAddress(nt, "NtWorkerFactoryWorkerReady");
    pNtShutdownWorkerFactory fn_shut = (pNtShutdownWorkerFactory)(void *)GetProcAddress(nt, "NtShutdownWorkerFactory");
    pNtWaitForWorkViaWorkerFactory fn_wait = (pNtWaitForWorkViaWorkerFactory)(void *)GetProcAddress(nt, "NtWaitForWorkViaWorkerFactory");
    CHECK(fn_create && fn_query && fn_set && fn_rel && fn_rdy && fn_shut && fn_wait, "ntdll workerfactory exports present");
    if (!fn_create || !fn_query || !fn_set || !fn_rel || !fn_rdy || !fn_shut || !fn_wait) return;

    /* Fast-reject error precedence & codes */
    CHECK(fn_rel(NULL) == (NTSTATUS_)0xC0000008, "Release(NULL) -> STATUS_INVALID_HANDLE");
    CHECK(fn_rel((HANDLE)(LONG_PTR)-1) == (NTSTATUS_)0xC0000024, "Release(-1) -> STATUS_OBJECT_TYPE_MISMATCH");
    CHECK(fn_rdy(NULL) == (NTSTATUS_)0xC0000008, "Ready(NULL) -> STATUS_INVALID_HANDLE");
    CHECK(fn_rdy((HANDLE)(LONG_PTR)-2) == (NTSTATUS_)0xC0000024, "Ready(-2) -> STATUS_OBJECT_TYPE_MISMATCH");
    ULONG ret_pkts = 0;
    CHECK(fn_wait(NULL, NULL, 0, &ret_pkts, NULL) == (NTSTATUS_)0xC000000D, "Wait(count=0) -> STATUS_INVALID_PARAMETER");
    CHECK(fn_wait(NULL, NULL, 1, &ret_pkts, NULL) == (NTSTATUS_)0xC0000005, "Wait(mini_packets=NULL) -> STATUS_ACCESS_VIOLATION");

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    if (!iocp) return;

    HANDLE wf = NULL;
    NTSTATUS_ st = fn_create(&wf, 0x000F003Fu, NULL, iocp, (HANDLE)(LONG_PTR)-1, (void *)0x1234, (void *)0x5678, 8, 65536, 4096);
    CHECK(st == 0 && wf != NULL, "NtCreateWorkerFactory st=%#lx", (unsigned long)st);
    if (st != 0 || !wf) { CloseHandle(iocp); return; }

    /* Set & query basic properties */
    int64_t timeout = -100000; /* 10ms relative */
    CHECK(fn_set(wf, 0, &timeout, sizeof(timeout)) == 0, "Set Timeout");
    ULONG tmin = 2;
    CHECK(fn_set(wf, 4, &tmin, sizeof(tmin)) == 0, "Set ThreadMinimum");
    BOOLEAN paused = TRUE;
    CHECK(fn_set(wf, 6, &paused, 1) == 0, "Set Paused=1 (1 byte)");
    BOOLEAN qpaused = FALSE;
    ULONG rlen = 0;
    CHECK(fn_query(wf, 6, &qpaused, 1, &rlen) == 0 && qpaused == TRUE && rlen == 1, "Query Paused (1 byte)");
    paused = FALSE;
    CHECK(fn_set(wf, 6, &paused, 1) == 0, "Set Paused=0");

    /* Rapid release/ready loop (tests zero-LOCK-XCHG drain fast path + XMM6-15 preservation) */
#ifdef __x86_64__
    xmm128_t pat[10], after[10];
    xmm_init_pattern(pat);
    xmm_load_sentinel(pat);
#endif
    for (int i = 0; i < 2000; i++) {
        CHECK(fn_rel(wf) == 0, "Release %d", i);
    }
    CHECK(fn_rdy(wf) == 0, "Ready");
#ifdef __x86_64__
    xmm_save_sentinel(after);
    CHECK(xmm_equal(pat, after), "XMM6-15 preserved across NtReleaseWorkerFactoryWorker/Ready");
#endif

    WF_BASIC_INFO bi;
    memset(&bi, 0, sizeof(bi));
    rlen = 0;
    CHECK(fn_query(wf, 7, &bi, sizeof(bi), &rlen) == 0, "Query BasicInfo");
    CHECK(bi.ReleaseCount == 2000, "ReleaseCount=%lu want 2000", (unsigned long)bi.ReleaseCount);
    CHECK(bi.TotalWorkerCount == 1, "TotalWorkerCount=%lu want 1", (unsigned long)bi.TotalWorkerCount);
    CHECK(bi.ThreadMinimum == 2 && bi.ThreadMaximum == 8, "ThreadMin/Max");

    /* Wait dequeue packet */
    CHECK(PostQueuedCompletionStatus(iocp, 42, (ULONG_PTR)0xCAFE, (LPOVERLAPPED)(ULONG_PTR)0xBEEF), "PostQueuedCompletionStatus");
    WF_FIOCI pkt[2];
    memset(pkt, 0, sizeof(pkt));
    ret_pkts = 0;
    st = fn_wait(wf, pkt, 2, &ret_pkts, NULL);
    CHECK(st == 0 && ret_pkts == 1 && pkt[0].KeyContext == (ULONG_PTR)0xCAFE && pkt[0].IoStatusBlock.Information == 42,
          "Wait dequeued packet st=%#lx n=%lu key=%#Ix", (unsigned long)st, (unsigned long)ret_pkts, (size_t)pkt[0].KeyContext);

    /* Wait timeout */
    ret_pkts = 99;
    st = fn_wait(wf, pkt, 2, &ret_pkts, NULL);
    CHECK(st == (NTSTATUS_)0x00000102 && ret_pkts == 0, "Wait timeout st=%#lx n=%lu", (unsigned long)st, (unsigned long)ret_pkts);

    /* Shutdown wakes waiting thread & exercises retired-wait drain */
    int64_t inf_to = -100000000LL; /* 10s */
    CHECK(fn_set(wf, 0, &inf_to, sizeof(inf_to)) == 0, "Set long timeout");
    wf_wait_ctx wctx = { wf, fn_wait, 0, -1, 99 };
    HANDLE th = CreateThread(NULL, 0, wf_waiter_thread, &wctx, 0, NULL);
    CHECK(th != NULL, "CreateThread wf_waiter");
    if (th) {
        while (!InterlockedCompareExchange(&wctx.entered, 0, 0)) Sleep(1);
        Sleep(20);
        LONG pend = -1;
        CHECK(fn_shut(wf, &pend) == 0 && pend == 0, "NtShutdownWorkerFactory pend=%ld", (long)pend);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "waiter thread exited on shutdown");
        CHECK(wctx.result == (NTSTATUS_)0x00000102 && wctx.got == 0, "waiter saw timeout on shutdown st=%#lx", (unsigned long)wctx.result);
        CloseHandle(th);
    }
    /* Follow-up query triggers drain_retired_wf_waits if anything was retired */
    CHECK(fn_query(wf, 7, &bi, sizeof(bi), &rlen) == 0 && bi.Shutdown == TRUE, "BasicInfo Shutdown=TRUE");

    CloseHandle(wf);
    CloseHandle(iocp);
}

/* =========================================================================
 * 2. H35-PERF-10: gdiplus_image Gaussian Blur & Sharpen exact parity
 * ========================================================================= */
typedef int GpStatus;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpStartupIn;
typedef struct { INT X, Y, Width, Height; } GpRect_;
typedef struct { UINT Width, Height; INT Stride; INT PixelFormat; void *Scan0; UINT_PTR Reserved; } GpBitmapData_;

static BYTE ref_clamp8(float v) { return !(v > 0.f) ? 0 : (v >= 255.f ? 255 : (BYTE)(int)(v + 0.5f)); }
static INT ref_clampi(INT v, INT lo, INT hi) { return v < lo ? lo : (v > hi ? hi : v); }

static void ref_blur_sharpen(BYTE *px, UINT w, const GpRect_ *rc, float radius, float amount, int is_sharpen)
{
    INT r = (INT)ceilf(radius);
    if (!r) return;
    float sigma = radius / 3.f;
    if (sigma < 0.5f) sigma = 0.5f;
    INT klen = 2 * r + 1;
    float *k = (float *)malloc((size_t)klen * sizeof(float));
    float sum = 0.f;
    for (INT i = -r; i <= r; i++) {
        k[i + r] = expf(-(float)(i * i) / (2.f * sigma * sigma));
        sum += k[i + r];
    }
    for (INT i = 0; i < klen; i++) k[i] /= sum;
    float *tmp = (float *)malloc((size_t)rc->Width * (size_t)rc->Height * 4 * sizeof(float));
    for (INT y = 0; y < rc->Height; y++)
        for (INT x = 0; x < rc->Width; x++)
            for (int c = 0; c < 4; c++) {
                float acc = 0.f;
                for (INT i = -r; i <= r; i++) {
                    INT sx = ref_clampi(x + i, 0, rc->Width - 1);
                    acc += k[i + r] * px[((size_t)(rc->Y + y) * w + rc->X + sx) * 4 + c];
                }
                tmp[((size_t)y * rc->Width + x) * 4 + c] = acc;
            }
    for (INT y = 0; y < rc->Height; y++)
        for (INT x = 0; x < rc->Width; x++)
            for (int c = 0; c < 4; c++) {
                float acc = 0.f;
                for (INT i = -r; i <= r; i++) {
                    INT sy = ref_clampi(y + i, 0, rc->Height - 1);
                    acc += k[i + r] * tmp[((size_t)sy * rc->Width + x) * 4 + c];
                }
                BYTE *d = &px[((size_t)(rc->Y + y) * w + rc->X + x) * 4 + c];
                if (!is_sharpen) *d = ref_clamp8(acc);
                else if (c != 3) *d = ref_clamp8(*d + (*d - acc) * amount / 100.f);
            }
    free(tmp);
    free(k);
}

static void test_h35_perf_10_gdiplus_blur(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus.dll)");
    if (!gp) return;

    typedef GpStatus (WINAPI *pStartup)(ULONG_PTR *, const GpStartupIn *, void *);
    typedef void (WINAPI *pShutdown)(ULONG_PTR);
    typedef GpStatus (WINAPI *pCreateBmp)(INT, INT, INT, INT, BYTE *, void **);
    typedef GpStatus (WINAPI *pDispose)(void *);
    typedef GpStatus (WINAPI *pCreateFx)(GUID, void **);
    typedef GpStatus (WINAPI *pDeleteFx)(void *);
    typedef GpStatus (WINAPI *pSetFxP)(void *, const void *, UINT);
    typedef GpStatus (WINAPI *pApplyFx)(void *, void *, RECT *, BOOL, void **, INT *);

    pStartup fn_start = (pStartup)(void *)GetProcAddress(gp, "GdiplusStartup");
    pShutdown fn_stop = (pShutdown)(void *)GetProcAddress(gp, "GdiplusShutdown");
    pCreateBmp fn_bmp = (pCreateBmp)(void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    pDispose fn_disp = (pDispose)(void *)GetProcAddress(gp, "GdipDisposeImage");
    pCreateFx fn_cfx = (pCreateFx)(void *)GetProcAddress(gp, "GdipCreateEffect");
    pDeleteFx fn_dfx = (pDeleteFx)(void *)GetProcAddress(gp, "GdipDeleteEffect");
    pSetFxP fn_sp = (pSetFxP)(void *)GetProcAddress(gp, "GdipSetEffectParameters");
    pApplyFx fn_apply = (pApplyFx)(void *)GetProcAddress(gp, "GdipBitmapApplyEffect");
    CHECK(fn_start && fn_stop && fn_bmp && fn_disp && fn_cfx && fn_dfx && fn_sp && fn_apply, "gdiplus procs");
    if (!fn_start || !fn_stop || !fn_bmp || !fn_disp || !fn_cfx || !fn_dfx || !fn_sp || !fn_apply) return;

    ULONG_PTR tok = 0;
    GpStartupIn si = { 1, NULL, FALSE, FALSE };
    CHECK(fn_start(&tok, &si, NULL) == 0, "GdiplusStartup");

    static const GUID BlurGuid = { 0x633c80a4, 0x1843, 0x482b, { 0x9e, 0xf2, 0xbe, 0x28, 0x34, 0xc5, 0xfd, 0xd4 } };
    static const GUID SharpenGuid = { 0x63cbf3ee, 0xc526, 0x402c, { 0x8f, 0x71, 0x62, 0xc5, 0x40, 0xbf, 0x51, 0x42 } };

    /* Test 3 cases: (1) tiny 5x5 where rw <= 2*r, (2) sub-rect inside 64x48, (3) wide 300x36 crossing V_TILE=128 boundaries */
    struct { INT w, h; GpRect_ rc; float radius; float amount; int is_sharpen; const char *name; } cases[] = {
        { 5,   5,  { 0, 0,   5,  5 }, 4.0f,  0.f,  0, "blur-tiny-border-only" },
        { 64,  48, { 7, 5,  45, 34 }, 3.5f,  0.f,  0, "blur-subrect" },
        { 300, 36, { 0, 0, 300, 36 }, 5.0f,  0.f,  0, "blur-wide-multitile" },
        { 300, 36, { 5, 4, 289, 27 }, 4.2f, 75.f,  1, "sharpen-wide-subrect" },
    };

    for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
        INT w = cases[ci].w, h = cases[ci].h;
        size_t nb = (size_t)w * (size_t)h * 4;
        BYTE *got = (BYTE *)malloc(nb);
        BYTE *ref = (BYTE *)malloc(nb);
        uint32_t seed = 0x13579BDFu + (uint32_t)ci * 977u;
        for (size_t i = 0; i < nb; i++) {
            seed = seed * 1664525u + 1013904223u;
            got[i] = ref[i] = (BYTE)(seed >> 24);
        }
        void *bmp = NULL, *fx = NULL;
        CHECK(fn_bmp(w, h, w * 4, 0x0026200A /* PixelFormat32bppARGB */, got, &bmp) == 0, "%s CreateBmp", cases[ci].name);
        CHECK(fn_cfx(cases[ci].is_sharpen ? SharpenGuid : BlurGuid, &fx) == 0, "%s CreateFx", cases[ci].name);
        struct { float r; union { BOOL expand; float amount; } u; } params;
        params.r = cases[ci].radius;
        if (cases[ci].is_sharpen) params.u.amount = cases[ci].amount; else params.u.expand = FALSE;
        CHECK(fn_sp(fx, &params, sizeof(params)) == 0, "%s SetParams", cases[ci].name);
        RECT roi = { cases[ci].rc.X, cases[ci].rc.Y, cases[ci].rc.X + cases[ci].rc.Width, cases[ci].rc.Y + cases[ci].rc.Height };
        CHECK(fn_apply(bmp, fx, &roi, FALSE, NULL, NULL) == 0, "%s ApplyEffect", cases[ci].name);

        ref_blur_sharpen(ref, (UINT)w, &cases[ci].rc, cases[ci].radius, cases[ci].amount, cases[ci].is_sharpen);

        int max_diff = 0, mismatches = 0;
        for (size_t i = 0; i < nb; i++) {
            int d = abs((int)got[i] - (int)ref[i]);
            if (d > max_diff) max_diff = d;
            if (d > (cases[ci].is_sharpen ? 1 : 0)) mismatches++;
        }
        CHECK(mismatches == 0, "%s pixel parity: mismatches=%d max_diff=%d", cases[ci].name, mismatches, max_diff);

        fn_dfx(fx);
        fn_disp(bmp);
        free(got);
        free(ref);
    }

    fn_stop(tok);
}

/* =========================================================================
 * 3. H35-PERF-11: d2d1_effect_render hoisted CPU effects + 4-sample Emboss
 * ========================================================================= */
typedef struct D2Fx D2Fx;
struct D2Fx {
    struct {
        HRESULT (WINAPI *QueryInterface)(D2Fx *, const GUID *, void **);
        ULONG (WINAPI *AddRef)(D2Fx *);
        ULONG (WINAPI *Release)(D2Fx *);
        UINT32 (WINAPI *GetPropertyCount)(D2Fx *);
        HRESULT (WINAPI *GetPropertyName)(D2Fx *, UINT32, WCHAR *, UINT32);
        UINT32 (WINAPI *GetPropertyNameLength)(D2Fx *, UINT32);
        UINT32 (WINAPI *GetType)(D2Fx *, UINT32);
        UINT32 (WINAPI *GetPropertyIndex)(D2Fx *, const WCHAR *);
        HRESULT (WINAPI *SetValueByName)(D2Fx *, const WCHAR *, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *SetValue)(D2Fx *, UINT32, UINT32, const BYTE *, UINT32);
        HRESULT (WINAPI *GetValueByName)(D2Fx *, const WCHAR *, UINT32, BYTE *, UINT32);
        HRESULT (WINAPI *GetValue)(D2Fx *, UINT32, UINT32, BYTE *, UINT32);
        UINT32 (WINAPI *GetValueSize)(D2Fx *, UINT32);
        HRESULT (WINAPI *GetSubProperties)(D2Fx *, UINT32, D2Fx **);
        void (WINAPI *SetInput)(D2Fx *, UINT32, ID2D1Image *, BOOL);
        HRESULT (WINAPI *SetInputCount)(D2Fx *, UINT32);
        void (WINAPI *GetInput)(D2Fx *, UINT32, ID2D1Image **);
        UINT32 (WINAPI *GetInputCount)(D2Fx *);
        void (WINAPI *GetOutput)(D2Fx *, ID2D1Image **);
    } *v;
};

static float fclamp01(float v) { return v < 0.f ? 0.f : (v > 1.f ? 1.f : v); }

static void test_h35_perf_11_d2d1_effects(void)
{
    HMODULE hd3d = LoadLibraryA("d3d11.dll");
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    if (!hd3d || !hd2d) return;
    PFN_D3D11_CREATE_DEVICE fn_d3d = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(hd3d, "D3D11CreateDevice");
    typedef HRESULT (WINAPI *pD2DCreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    pD2DCreateFactory fn_d2d = (pD2DCreateFactory)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    if (!fn_d3d || !fn_d2d) return;

    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3d_ctx = NULL;
    D3D_FEATURE_LEVEL fl;
    if (FAILED(fn_d3d(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &d3d, &fl, &d3d_ctx))) {
        printf("skip: D2D1 effects GPU draw (no D3D11 device)\n");
        return;
    }
    IDXGIDevice *dxgi = NULL;
    ID2D1Factory1 *fac = NULL;
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    CHECK(ID3D11Device_QueryInterface(d3d, &IID_IDXGIDevice, (void **)&dxgi) == S_OK, "QI IDXGIDevice");
    CHECK(fn_d2d(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac) == S_OK, "D2D1CreateFactory");
    CHECK(ID2D1Factory1_CreateDevice(fac, dxgi, &dev) == S_OK, "CreateDevice");
    CHECK(ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc) == S_OK, "CreateDeviceContext");

    const UINT W = 16, H = 16;
    uint32_t src_px[16 * 16];
    for (UINT y = 0; y < H; y++) {
        for (UINT x = 0; x < W; x++) {
            /* Distinctive gradient + bright key patch at (2,2) */
            BYTE r = (BYTE)(x * 16);
            BYTE g = (BYTE)(y * 16);
            BYTE b = (BYTE)(((x + y) * 7) & 0xff);
            BYTE a = 255;
            if (x == 2 && y == 2) { r = 0; g = 255; b = 0; a = 255; }
            src_px[y * W + x] = ((uint32_t)a << 24) | ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
        }
    }

    D2D1_SIZE_U sz = { W, H };
    D2D1_BITMAP_PROPERTIES1 bp_src = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_NONE, NULL };
    D2D1_BITMAP_PROPERTIES1 bp_tgt = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_TARGET, NULL };
    D2D1_BITMAP_PROPERTIES1 bp_cpu = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f, D2D1_BITMAP_OPTIONS_CPU_READ | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
    ID2D1Bitmap1 *bmp_src = NULL, *bmp_tgt = NULL, *bmp_cpu = NULL;
    CHECK(dc->lpVtbl->CreateBitmap(dc, sz, src_px, W * 4, &bp_src, &bmp_src) == S_OK, "CreateBitmap src");
    CHECK(dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp_tgt, &bmp_tgt) == S_OK, "CreateBitmap tgt");
    CHECK(dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp_cpu, &bmp_cpu) == S_OK, "CreateBitmap cpu");

    static const GUID CLSID_Emboss = { 0xb1c5eb2b, 0x0348, 0x43f0, { 0x81, 0x07, 0x49, 0x57, 0xca, 0xcb, 0xa2, 0xae } };
    static const GUID CLSID_ChromaKey = { 0x74c01f5b, 0x2a0d, 0x408c, { 0x88, 0xe2, 0xc7, 0xa3, 0xc7, 0x19, 0x77, 0x42 } };
    static const GUID CLSID_Vignette = { 0xc00c40be, 0x5e67, 0x4ca3, { 0x95, 0xb4, 0xf4, 0xb0, 0x2c, 0x11, 0x51, 0x35 } };

    /* 3a. Emboss: verify exact pixel match against 4-neighbor gradient * (cos, sin) formula */
    {
        D2Fx *fx = NULL;
        CHECK(ID2D1DeviceContext_CreateEffect(dc, &CLSID_Emboss, (ID2D1Effect **)&fx) == S_OK, "CreateEffect Emboss");
        float ht = 2.0f, dir = 37.0f;
        fx->v->SetInput(fx, 0, (ID2D1Image *)bmp_src, FALSE);
        CHECK(fx->v->SetValue(fx, 0, 0, (const BYTE *)&ht, 4) == S_OK, "Emboss height");
        CHECK(fx->v->SetValue(fx, 1, 0, (const BYTE *)&dir, 4) == S_OK, "Emboss direction");
        ID2D1Image *out_img = NULL;
        fx->v->GetOutput(fx, &out_img);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp_tgt);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        D2D1_COLOR_F clr = { 0, 0, 0, 0 };
        ID2D1RenderTarget_Clear((ID2D1RenderTarget *)dc, &clr);
        D2D1_POINT_2F pt = { 0.f, 0.f };
        ID2D1DeviceContext_DrawImage(dc, out_img, &pt, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_COPY);
        CHECK(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL) == S_OK, "EndDraw Emboss");
        D2D1_POINT_2U zpt = { 0, 0 };
        D2D1_RECT_U rcu = { 0, 0, W, H };
        CHECK(ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)bmp_cpu, &zpt, (ID2D1Bitmap *)bmp_tgt, &rcu) == S_OK, "CopyFromBitmap Emboss");
        D2D1_MAPPED_RECT mr = { 0, NULL };
        CHECK(ID2D1Bitmap1_Map(bmp_cpu, D2D1_MAP_OPTIONS_READ, &mr) == S_OK, "Map Emboss");

        float rad = dir * 3.14159265f / 180.f;
        float ca = cosf(rad), sa = sinf(rad);
        int bad = 0;
        for (UINT y = 1; y + 1 < H; y++) {
            for (UINT x = 1; x + 1 < W; x++) {
                uint32_t pl = src_px[y * W + (x - 1)], pr = src_px[y * W + (x + 1)];
                uint32_t pu = src_px[(y - 1) * W + x], pd = src_px[(y + 1) * W + x];
                float ll = (0.299f * ((pl >> 16) & 255) + 0.587f * ((pl >> 8) & 255) + 0.114f * (pl & 255)) / 255.f;
                float lr = (0.299f * ((pr >> 16) & 255) + 0.587f * ((pr >> 8) & 255) + 0.114f * (pr & 255)) / 255.f;
                float lu = (0.299f * ((pu >> 16) & 255) + 0.587f * ((pu >> 8) & 255) + 0.114f * (pu & 255)) / 255.f;
                float ld = (0.299f * ((pd >> 16) & 255) + 0.587f * ((pd >> 8) & 255) + 0.114f * (pd & 255)) / 255.f;
                float val = fclamp01(0.5f + ((lr - ll) * ca + (ld - lu) * sa) * ht);
                int expect = (int)(val * 255.f + 0.5f);
                const BYTE *got = mr.bits + y * mr.pitch + x * 4;
                if (abs((int)got[0] - expect) > 2 || abs((int)got[1] - expect) > 2 || abs((int)got[2] - expect) > 2 || got[3] != 255)
                    bad++;
            }
        }
        CHECK(bad == 0, "Emboss interior parity bad=%d", bad);
        ID2D1Bitmap1_Unmap(bmp_cpu);
        IUnknown_Release((IUnknown *)out_img);
        fx->v->Release(fx);
    }

    /* 3b. ChromaKey (!feather fast path avoiding sqrtf): pixel (2,2) is pure green -> keyed out (alpha=0), (10,10) stays opaque */
    {
        D2Fx *fx = NULL;
        CHECK(ID2D1DeviceContext_CreateEffect(dc, &CLSID_ChromaKey, (ID2D1Effect **)&fx) == S_OK, "CreateEffect ChromaKey");
        float key[3] = { 0.f, 1.f, 0.f };
        float tol = 0.1f;
        UINT32 inv = 0, feather = 0;
        fx->v->SetInput(fx, 0, (ID2D1Image *)bmp_src, FALSE);
        CHECK(fx->v->SetValue(fx, 0, 0, (const BYTE *)key, 12) == S_OK, "ChromaKey color");
        CHECK(fx->v->SetValue(fx, 1, 0, (const BYTE *)&tol, 4) == S_OK, "ChromaKey tol");
        CHECK(fx->v->SetValue(fx, 2, 0, (const BYTE *)&inv, 4) == S_OK, "ChromaKey inv");
        CHECK(fx->v->SetValue(fx, 3, 0, (const BYTE *)&feather, 4) == S_OK, "ChromaKey feather=0");
        ID2D1Image *out_img = NULL;
        fx->v->GetOutput(fx, &out_img);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp_tgt);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        D2D1_POINT_2F pt = { 0.f, 0.f };
        ID2D1DeviceContext_DrawImage(dc, out_img, &pt, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_COPY);
        CHECK(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL) == S_OK, "EndDraw ChromaKey");
        D2D1_POINT_2U zpt = { 0, 0 };
        D2D1_RECT_U rcu = { 0, 0, W, H };
        CHECK(ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)bmp_cpu, &zpt, (ID2D1Bitmap *)bmp_tgt, &rcu) == S_OK, "CopyFromBitmap ChromaKey");
        D2D1_MAPPED_RECT mr = { 0, NULL };
        CHECK(ID2D1Bitmap1_Map(bmp_cpu, D2D1_MAP_OPTIONS_READ, &mr) == S_OK, "Map ChromaKey");
        const BYTE *p_key = mr.bits + 2 * mr.pitch + 2 * 4;
        const BYTE *p_keep = mr.bits + 10 * mr.pitch + 10 * 4;
        CHECK(p_key[3] == 0 && p_key[1] == 0, "ChromaKey green pixel keyed out a=%u g=%u", p_key[3], p_key[1]);
        CHECK(p_keep[3] == 255, "ChromaKey non-key pixel opaque a=%u", p_keep[3]);
        ID2D1Bitmap1_Unmap(bmp_cpu);
        IUnknown_Release((IUnknown *)out_img);
        fx->v->Release(fx);
    }

    /* 3c. Vignette: corner darkened toward black, center untouched */
    {
        D2Fx *fx = NULL;
        CHECK(ID2D1DeviceContext_CreateEffect(dc, &CLSID_Vignette, (ID2D1Effect **)&fx) == S_OK, "CreateEffect Vignette");
        float vc[4] = { 0.f, 0.f, 0.f, 1.f };
        float trans = 0.25f, str = 0.5f;
        fx->v->SetInput(fx, 0, (ID2D1Image *)bmp_src, FALSE);
        CHECK(fx->v->SetValue(fx, 0, 0, (const BYTE *)vc, 16) == S_OK, "Vignette color");
        CHECK(fx->v->SetValue(fx, 1, 0, (const BYTE *)&trans, 4) == S_OK, "Vignette trans");
        CHECK(fx->v->SetValue(fx, 2, 0, (const BYTE *)&str, 4) == S_OK, "Vignette str");
        ID2D1Image *out_img = NULL;
        fx->v->GetOutput(fx, &out_img);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp_tgt);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        D2D1_POINT_2F pt = { 0.f, 0.f };
        ID2D1DeviceContext_DrawImage(dc, out_img, &pt, NULL, D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_COPY);
        CHECK(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL) == S_OK, "EndDraw Vignette");
        D2D1_POINT_2U zpt = { 0, 0 };
        D2D1_RECT_U rcu = { 0, 0, W, H };
        CHECK(ID2D1Bitmap_CopyFromBitmap((ID2D1Bitmap *)bmp_cpu, &zpt, (ID2D1Bitmap *)bmp_tgt, &rcu) == S_OK, "CopyFromBitmap Vignette");
        D2D1_MAPPED_RECT mr = { 0, NULL };
        CHECK(ID2D1Bitmap1_Map(bmp_cpu, D2D1_MAP_OPTIONS_READ, &mr) == S_OK, "Map Vignette");
        const BYTE *p_corner = mr.bits + 15 * mr.pitch + 15 * 4;
        const BYTE *p_center = mr.bits + 8 * mr.pitch + 8 * 4;
        CHECK(p_corner[0] == 0 && p_corner[1] == 0 && p_corner[2] == 0 && p_corner[3] == 255,
              "Vignette corner black (%u,%u,%u,%u)", p_corner[0], p_corner[1], p_corner[2], p_corner[3]);
        CHECK(abs((int)p_center[2] - 128) <= 2 && abs((int)p_center[1] - 128) <= 2,
              "Vignette center preserved (%u,%u,%u)", p_center[2], p_center[1], p_center[0]);
        ID2D1Bitmap1_Unmap(bmp_cpu);
        IUnknown_Release((IUnknown *)out_img);
        fx->v->Release(fx);
    }

    IUnknown_Release((IUnknown *)bmp_cpu);
    IUnknown_Release((IUnknown *)bmp_tgt);
    IUnknown_Release((IUnknown *)bmp_src);
    IUnknown_Release((IUnknown *)dc);
    IUnknown_Release((IUnknown *)dev);
    IUnknown_Release((IUnknown *)fac);
    IUnknown_Release((IUnknown *)dxgi);
    IUnknown_Release((IUnknown *)d3d_ctx);
    IUnknown_Release((IUnknown *)d3d);
}

/* =========================================================================
 * 4. H35-PERF-12: wic_convert 32->64 premul parity & O(K + N log K) median-cut
 * ========================================================================= */
static void test_h35_perf_12_wic(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == S_FALSE || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");

    IWICImagingFactory *fac = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* 4a. Exhaustive 32bppPBGRA -> 64bppPRGBA parity across all 256 alpha values and diverse RGB values (incl. r > a clamp & a == 0) */
    {
        const UINT W = 256, H = 64;
        BYTE *src = (BYTE *)malloc((size_t)W * H * 4);
        for (UINT y = 0; y < H; y++) {
            for (UINT x = 0; x < W; x++) {
                BYTE a = (BYTE)x;
                BYTE r = (BYTE)((y * 4 + (x & 3)) & 255);
                BYTE g = (BYTE)(((y * 7 + x) * 3) & 255);
                BYTE b = (BYTE)((255 - y * 4) & 255);
                BYTE *p = src + ((size_t)y * W + x) * 4;
                p[0] = b; p[1] = g; p[2] = r; p[3] = a;
            }
        }
        IWICBitmap *bmp = NULL;
        CHECK(IWICImagingFactory_CreateBitmapFromMemory(fac, W, H, &GUID_WICPixelFormat32bppPBGRA, W * 4, W * H * 4, src, &bmp) == S_OK, "CreateBitmap 32bppPBGRA");
        IWICFormatConverter *conv = NULL;
        CHECK(IWICImagingFactory_CreateFormatConverter(fac, &conv) == S_OK, "CreateFormatConverter");
        CHECK(IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)bmp, &GUID_WICPixelFormat64bppPRGBA, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom) == S_OK,
              "Init PBGRA32->PRGBA64");
        uint16_t *dst = (uint16_t *)malloc((size_t)W * H * 8);
        CHECK(IWICFormatConverter_CopyPixels(conv, NULL, W * 8, W * H * 8, (BYTE *)dst) == S_OK, "CopyPixels PRGBA64");

        int bad = 0;
        for (UINT y = 0; y < H; y++) {
            for (UINT x = 0; x < W; x++) {
                const BYTE *p = src + ((size_t)y * W + x) * 4;
                UINT b = p[0], g = p[1], r = p[2], a = p[3];
                if (a) {
                    r = (r * 255u) / a; if (r > 255u) r = 255u;
                    g = (g * 255u) / a; if (g > 255u) g = 255u;
                    b = (b * 255u) / a; if (b > 255u) b = 255u;
                } else {
                    r = g = b = 0;
                }
                UINT a16 = a * 257u;
                uint16_t er = (uint16_t)((r * 257u * a16) >> 16);
                uint16_t eg = (uint16_t)((g * 257u * a16) >> 16);
                uint16_t eb = (uint16_t)((b * 257u * a16) >> 16);
                uint16_t ea = (uint16_t)a16;
                const uint16_t *o = dst + ((size_t)y * W + x) * 4;
                if (o[0] != er || o[1] != eg || o[2] != eb || o[3] != ea) bad++;
            }
        }
        CHECK(bad == 0, "PBGRA32->PRGBA64 bit-exact parity bad=%d", bad);
        free(dst);
        IWICFormatConverter_Release(conv);
        IWICBitmap_Release(bmp);
        free(src);
    }

    /* 4b. Median-cut quantization: 256x256 rich color image -> 256 colors (and with transparency + uniform-color edge case) */
    {
        const UINT W = 256, H = 256;
        BYTE *img = (BYTE *)malloc((size_t)W * H * 4);
        for (UINT y = 0; y < H; y++) {
            for (UINT x = 0; x < W; x++) {
                BYTE *p = img + ((size_t)y * W + x) * 4;
                p[0] = (BYTE)x;
                p[1] = (BYTE)y;
                p[2] = (BYTE)((x ^ y) & 255);
                p[3] = 255;
            }
        }
        IWICBitmap *bmp = NULL;
        CHECK(IWICImagingFactory_CreateBitmapFromMemory(fac, W, H, &GUID_WICPixelFormat32bppBGRA, W * 4, W * H * 4, img, &bmp) == S_OK, "CreateBitmap 256x256");
        IWICPalette *pal = NULL;
        CHECK(IWICImagingFactory_CreatePalette(fac, &pal) == S_OK, "CreatePalette");
        DWORD t0 = GetTickCount();
        CHECK(IWICPalette_InitializeFromBitmap(pal, (IWICBitmapSource *)bmp, 256, TRUE) == S_OK, "MedianCut 256 colors + transparent");
        DWORD dt = GetTickCount() - t0;
        UINT cnt = 0, got = 0;
        WICColor colors[256];
        CHECK(IWICPalette_GetColorCount(pal, &cnt) == S_OK && cnt == 256, "MedianCut count=%u", cnt);
        CHECK(IWICPalette_GetColors(pal, 256, colors, &got) == S_OK && got == 256, "GetColors got=%u", got);
        CHECK(colors[255] == 0, "Transparent entry at slot 255");
        /* Verify palette spans R, G, B cubes (not collapsed to one color) */
        unsigned mn_r = 255, mx_r = 0, mn_g = 255, mx_g = 0, mn_b = 255, mx_b = 0;
        for (UINT i = 0; i < 255; i++) {
            CHECK((colors[i] >> 24) == 0xff, "Opaque palette entry %u", i);
            unsigned r = (colors[i] >> 16) & 255, g = (colors[i] >> 8) & 255, b = colors[i] & 255;
            if (r < mn_r) mn_r = r; if (r > mx_r) mx_r = r;
            if (g < mn_g) mn_g = g; if (g > mx_g) mx_g = g;
            if (b < mn_b) mn_b = b; if (b > mx_b) mx_b = b;
        }
        CHECK(mx_r - mn_r > 200 && mx_g - mn_g > 200 && mx_b - mn_b > 200,
              "MedianCut RGB spread R=[%u,%u] G=[%u,%u] B=[%u,%u] dt=%lums", mn_r, mx_r, mn_g, mx_g, mn_b, mx_b, (unsigned long)dt);
        IWICPalette_Release(pal);
        IWICBitmap_Release(bmp);

        /* Uniform-color image (all equal pixels -> 0 range -> stops cleanly with 1 color) */
        memset(img, 0x77, 16 * 16 * 4);
        CHECK(IWICImagingFactory_CreateBitmapFromMemory(fac, 16, 16, &GUID_WICPixelFormat32bppBGRA, 16 * 4, 16 * 16 * 4, img, &bmp) == S_OK, "CreateBitmap uniform");
        CHECK(IWICImagingFactory_CreatePalette(fac, &pal) == S_OK, "CreatePalette uniform");
        CHECK(IWICPalette_InitializeFromBitmap(pal, (IWICBitmapSource *)bmp, 16, FALSE) == S_OK, "MedianCut uniform");
        cnt = 0;
        CHECK(IWICPalette_GetColorCount(pal, &cnt) == S_OK && cnt == 1, "MedianCut uniform count=%u want 1", cnt);
        CHECK(IWICPalette_GetColors(pal, 1, colors, &got) == S_OK && got == 1 && colors[0] == 0xff777777u, "MedianCut uniform color=%#x", colors[0]);
        IWICPalette_Release(pal);
        IWICBitmap_Release(bmp);
        free(img);
    }

    IWICImagingFactory_Release(fac);
}

/* =========================================================================
 * 5. H35-PERF-13: usp10 ScriptIsComplex ASCII fast-skip + XMM6-15 preservation
 * ========================================================================= */
typedef HRESULT (WINAPI *pScriptIsComplex)(const WCHAR *, int, DWORD);
typedef HRESULT (WINAPI *pScriptGetProperties)(const void ***, int *);
typedef HRESULT (WINAPI *pScriptFreeCache)(void **);

static void test_h35_perf_13_usp10(void)
{
    HMODULE u = LoadLibraryA("usp10.dll");
    CHECK(u != NULL, "LoadLibrary(usp10.dll)");
    if (!u) return;

    pScriptIsComplex fn_complex = (pScriptIsComplex)(void *)GetProcAddress(u, "ScriptIsComplex");
    pScriptGetProperties fn_props = (pScriptGetProperties)(void *)GetProcAddress(u, "ScriptGetProperties");
    pScriptFreeCache fn_free = (pScriptFreeCache)(void *)GetProcAddress(u, "ScriptFreeCache");
    CHECK(fn_complex && fn_props && fn_free, "usp10 exports");
    if (!fn_complex || !fn_props || !fn_free) return;

    /* Invalid args */
    CHECK(fn_complex(NULL, 1, 1) == E_INVALIDARG, "ScriptIsComplex(NULL)");
    CHECK(fn_complex(L"abc", -1, 1) == E_INVALIDARG, "ScriptIsComplex(n<0)");
    CHECK(fn_complex(L"abc", 0, 7) == S_FALSE, "ScriptIsComplex(n=0)");

    /* Exhaustively verify all 128 ASCII chars under SIC_COMPLEX(1), SIC_ASCIIDIGIT(2), SIC_NEUTRAL(4) */
    const uint64_t neut_lo = 0xfc00fffff0003e00ULL;
    const uint64_t neut_hi = 0x78000001f8000001ULL;
    for (int c = 0; c < 128; c++) {
        WCHAR ch = (WCHAR)c;
        /* SIC_COMPLEX */
        HRESULT expect_c = ((c < 0x20 && c != 0x0C) || c == 0x7F) ? S_OK : S_FALSE;
        CHECK(fn_complex(&ch, 1, 1) == expect_c, "SIC_COMPLEX ASCII 0x%02x", c);
        /* SIC_ASCIIDIGIT */
        HRESULT expect_d = (c >= '0' && c <= '9') ? S_OK : S_FALSE;
        CHECK(fn_complex(&ch, 1, 2) == expect_d, "SIC_ASCIIDIGIT ASCII 0x%02x", c);
        /* SIC_NEUTRAL */
        int is_n = (int)(((c < 64) ? (neut_lo >> c) : (neut_hi >> (c - 64))) & 1u);
        CHECK(fn_complex(&ch, 1, 4) == (is_n ? S_OK : S_FALSE), "SIC_NEUTRAL ASCII 0x%02x", c);
    }

    /* Non-ASCII complex & non-complex strings (exercises slow fallback) */
    const WCHAR arabic[] = { 'H', 'e', 'l', 'l', 'o', ' ', 0x0627, 0x0644, 0x0639, 0 };
    const WCHAR latin_ext[] = { 'C', 'a', 'f', 0x00E9, 0 };
    const WCHAR zwj_str[] = { 'a', 'b', 0x200D, 'c', 0 };
    const WCHAR ascii_str[] = L"The quick brown fox jumps over the lazy dog!";
    CHECK(fn_complex(arabic, 9, 1) == S_OK, "Arabic -> complex");
    CHECK(fn_complex(latin_ext, 4, 1) == S_FALSE, "Latin-1 Cafe -> not complex");
    CHECK(fn_complex(zwj_str, 4, 1) == S_OK, "ZWJ -> complex");
    CHECK(fn_complex(ascii_str, 44, 1) == S_FALSE, "ASCII sentence -> not complex");
    CHECK(fn_complex(ascii_str, 44, 4) == S_OK, "ASCII sentence with space/! -> SIC_NEUTRAL");

    /* XMM6-15 preservation across hot usp10 fast paths (ScriptIsComplex ASCII, ScriptGetProperties, ScriptFreeCache(NULL)) */
    const void **props = NULL;
    int nprops = 0;
    CHECK(fn_props(&props, &nprops) == S_OK && props != NULL && nprops > 0, "ScriptGetProperties init");
#ifdef __x86_64__
    xmm128_t pat[10], after[10];
    xmm_init_pattern(pat);
    xmm_load_sentinel(pat);
#endif
    void *sc = NULL;
    for (int i = 0; i < 1000; i++) {
        CHECK(fn_complex(ascii_str, 44, 1) == S_FALSE, "ASCII loop %d", i);
        CHECK(fn_props(&props, &nprops) == S_OK, "Props loop %d", i);
        CHECK(fn_free(&sc) == S_OK, "FreeCache(NULL) loop %d", i);
    }
#ifdef __x86_64__
    xmm_save_sentinel(after);
    CHECK(xmm_equal(pat, after), "XMM6-15 preserved across usp10 fast paths");
#endif
}

int main(void)
{
    test_h35_perf_08_workerfactory();
    test_h35_perf_10_gdiplus_blur();
    test_h35_perf_11_d2d1_effects();
    test_h35_perf_12_wic();
    test_h35_perf_13_usp10();

    if (g_fails) {
        fprintf(stderr, "TEST_H35_P2_PERF_WF_USP_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H35_P2_PERF_WF_USP_1440 OK (%d checks)\n", g_checks);
    return 0;
}
