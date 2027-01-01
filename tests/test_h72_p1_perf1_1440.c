/*
 * Focused dual-arch regression test for Bug Hunt 72 Domain-3 Perf (Part A):
 *   - H72-PRF-01: Lock-free NoStop reuse pools (PlayState via DrawImage(CommandList),
 *                 GDeflate DecompBatch via multi-tile >=8-tile decompression)
 *   - H72-PRF-02: Pure-canary TT_NOSP Win32/NT/COM entry points (Toolhelp *Next*,
 *                 SafeArrayAccessData, VariantTime/VarDec/VarCy/ErrorInfo QI,
 *                 Rtl*MemoryStream, XmlReader Get*, IsImmersiveProcess, GetThreadIOPendingFlag)
 *   - H72-PRF-03: xmllite XmlReaderInput/XmlWriterOutput/OutputIface AddRef/Release 0-spill gate
 *   - H72-PRF-04: ntdll_syscalls_ext ALPC live TEB ClientId & cached NtTraceEvent lookup
 *   - H72-PRF-06: SuspendThread/ResumeThread inline temp-resume drain & GetNumaHighestNodeNumber fast path
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <objbase.h>
#include <oleauto.h>
#include <xmllite.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <initguid.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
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
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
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
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", (label)); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { (void)(label); call_stmt; } while (0)
#endif

/* =========================================================================
 * 1. H72-PRF-01 #1: D2D1 PlayState pool via DrawImage(CommandList) replay
 * ========================================================================= */
static const GUID kIID_ID3D11Device_h72  = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID kIID_ID3D11Device1_h72 = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID kIID_IDXGIDevice_h72   = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID kIID_ID3D11DevCtx1_h72 = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };

typedef struct { void **vtbl; LONG refs; int kind; } MockD3D72;
static void *g_m72_dev_vt[52];
static void *g_m72_ctx_vt[136];
static void *g_m72_res_vt[16];

static MockD3D72 *m72_new(void **vt, int kind)
{
    MockD3D72 *o = (MockD3D72 *)calloc(1, sizeof(*o));
    o->vtbl = vt; o->refs = 1; o->kind = kind;
    return o;
}
static ULONG WINAPI m72_addref(MockD3D72 *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI m72_release(MockD3D72 *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    return (ULONG)r;
}
static HRESULT WINAPI m72_qi(MockD3D72 *o, REFIID iid, void **out)
{
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown)) { m72_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (IsEqualIID(iid, &kIID_ID3D11Device_h72) || IsEqualIID(iid, &kIID_ID3D11Device1_h72) || IsEqualIID(iid, &kIID_IDXGIDevice_h72))) {
        m72_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && IsEqualIID(iid, &kIID_ID3D11DevCtx1_h72)) { m72_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}
static void WINAPI m72_noop(void) {}
static HRESULT WINAPI m72_ok(void) { return S_OK; }
static HRESULT WINAPI m72_create4(MockD3D72 *d, const void *a, const void *b, void **out) { (void)d; (void)a; (void)b; *out = m72_new(g_m72_res_vt, 3); return S_OK; }
static HRESULT WINAPI m72_create5(MockD3D72 *d, const void *a, SIZE_T b, void *c, void **out) { (void)d; (void)a; (void)b; (void)c; *out = m72_new(g_m72_res_vt, 3); return S_OK; }
static HRESULT WINAPI m72_create3(MockD3D72 *d, const void *a, void **out) { (void)d; (void)a; *out = m72_new(g_m72_res_vt, 3); return S_OK; }
static UINT WINAPI m72_fl(MockD3D72 *d) { (void)d; return 0xb000; }
static HRESULT WINAPI m72_removed(MockD3D72 *d) { (void)d; return S_OK; }
static void WINAPI m72_imm_ctx(MockD3D72 *d, void **out) { (void)d; *out = m72_new(g_m72_ctx_vt, 2); }
static HRESULT WINAPI m72_ctx_state(MockD3D72 *d, UINT f, const UINT *fl, UINT n, UINT sdk, REFIID iid, UINT *ch, void **out)
{
    (void)d; (void)f; (void)fl; (void)n; (void)sdk; (void)iid;
    if (ch) *ch = 0xb000;
    *out = m72_new(g_m72_res_vt, 3);
    return S_OK;
}
static uint32_t g_m72_map_buf[64 * 64];
typedef struct { void *pData; UINT RowPitch; UINT DepthPitch; } D3D11_MAPPED_SUBRESOURCE_;
static HRESULT WINAPI m72_map(MockD3D72 *c, void *res, UINT sub, UINT ty, UINT fl, D3D11_MAPPED_SUBRESOURCE_ *out)
{
    (void)c; (void)res; (void)sub; (void)ty; (void)fl;
    if (out) { out->pData = g_m72_map_buf; out->RowPitch = 64 * 4; out->DepthPitch = sizeof(g_m72_map_buf); }
    return S_OK;
}

static void test_d2d1_play_state_pool(void)
{
    for (int i = 0; i < 16; i++) g_m72_res_vt[i] = (void *)m72_noop;
    for (int i = 0; i < 52; i++) g_m72_dev_vt[i] = (void *)m72_ok;
    for (int i = 0; i < 136; i++) g_m72_ctx_vt[i] = (void *)m72_noop;

    g_m72_res_vt[0] = (void *)m72_qi; g_m72_res_vt[1] = (void *)m72_addref; g_m72_res_vt[2] = (void *)m72_release;
    g_m72_dev_vt[0] = (void *)m72_qi; g_m72_dev_vt[1] = (void *)m72_addref; g_m72_dev_vt[2] = (void *)m72_release;
    g_m72_dev_vt[3] = (void *)m72_create4; g_m72_dev_vt[5] = (void *)m72_create4;
    g_m72_dev_vt[7] = (void *)m72_create4; g_m72_dev_vt[9] = (void *)m72_create4;
    g_m72_dev_vt[12] = (void *)m72_create5; g_m72_dev_vt[15] = (void *)m72_create5;
    g_m72_dev_vt[20] = (void *)m72_create3; g_m72_dev_vt[22] = (void *)m72_create3; g_m72_dev_vt[23] = (void *)m72_create3;
    g_m72_dev_vt[37] = (void *)m72_fl; g_m72_dev_vt[39] = (void *)m72_removed;
    g_m72_dev_vt[40] = (void *)m72_imm_ctx; g_m72_dev_vt[47] = (void *)m72_ctx_state;
    g_m72_ctx_vt[0] = (void *)m72_qi; g_m72_ctx_vt[1] = (void *)m72_addref; g_m72_ctx_vt[2] = (void *)m72_release;
    g_m72_ctx_vt[14] = (void *)m72_map;

    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hd2d) return;

    typedef HRESULT (WINAPI *d2d_cf_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d2d_cf_t pCreateFactory = (d2d_cf_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL, "D2D1CreateFactory");
    if (!pCreateFactory) { FreeLibrary(hd2d); return; }

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pCreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hd2d); return; }

    MockD3D72 *mdev = m72_new(g_m72_dev_vt, 1);
    ID2D1Device *d2dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &d2dev);
    CHECK(hr == S_OK && d2dev != NULL, "ID2D1Factory1::CreateDevice hr=0x%lx", (unsigned long)hr);
    if (d2dev) {
        ID2D1DeviceContext *dc = NULL;
        hr = ID2D1Device_CreateDeviceContext(d2dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
        CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=0x%lx", (unsigned long)hr);
        if (dc) {
            D2D1_SIZE_U sz = { 64, 64 };
            D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.0f, 96.0f, D2D1_BITMAP_OPTIONS_TARGET, NULL };
            ID2D1Bitmap1 *target = NULL;
            hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &target);
            CHECK(hr == S_OK && target != NULL, "CreateBitmap(TARGET) hr=0x%lx", (unsigned long)hr);

            ID2D1SolidColorBrush *brush = NULL;
            D2D1_COLOR_F col = { 0.25f, 0.5f, 0.75f, 1.0f };
            hr = ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &col, NULL, &brush);
            CHECK(hr == S_OK && brush != NULL, "CreateSolidColorBrush hr=0x%lx", (unsigned long)hr);

            ID2D1CommandList *inner = NULL, *outer = NULL;
            hr = ID2D1DeviceContext_CreateCommandList(dc, &inner);
            CHECK(hr == S_OK && inner != NULL, "CreateCommandList(inner)");
            hr = ID2D1DeviceContext_CreateCommandList(dc, &outer);
            CHECK(hr == S_OK && outer != NULL, "CreateCommandList(outer)");

            if (target && brush && inner && outer) {
                typedef HRESULT (WINAPI *cl_close_t)(ID2D1CommandList *);
                #define CL_CLOSE(cl) (((cl_close_t)(*(void ***)(cl))[5])(cl))

                ID2D1DeviceContext_SetTarget(dc, (struct ID2D1Image *)inner);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                D2D1_RECT_F r_in = { 4.0f, 4.0f, 24.0f, 24.0f };
                ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &r_in, (ID2D1Brush *)brush);
                CHECK(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL) == S_OK, "inner EndDraw");
                CHECK(CL_CLOSE(inner) == S_OK, "inner Close");

                ID2D1DeviceContext_SetTarget(dc, (struct ID2D1Image *)outer);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                D2D1_POINT_2F off = { 8.0f, 8.0f };
                ID2D1DeviceContext_DrawImage(dc, (struct ID2D1Image *)inner, &off, NULL,
                                             D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                CHECK(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL) == S_OK, "outer EndDraw");
                CHECK(CL_CLOSE(outer) == S_OK, "outer Close");

                /* Replay outer (nested CommandList) 80 times (> 64-slot pool cap) onto bitmap target */
                ID2D1DeviceContext_SetTarget(dc, (struct ID2D1Image *)target);
                for (int i = 0; i < 80; i++) {
                    ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                    D2D1_POINT_2F p = { (float)(i & 3), (float)((i >> 2) & 3) };
                    ID2D1DeviceContext_DrawImage(dc, (struct ID2D1Image *)outer, &p, NULL,
                                                 D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                    hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                    CHECK(hr == S_OK, "DrawImage(CommandList) replay iter %d hr=0x%lx", i, (unsigned long)hr);
                }
                ID2D1DeviceContext_SetTarget(dc, NULL);
                #undef CL_CLOSE
            }
            if (outer) IUnknown_Release((IUnknown *)outer);
            if (inner) IUnknown_Release((IUnknown *)inner);
            if (brush) IUnknown_Release((IUnknown *)brush);
            if (target) IUnknown_Release((IUnknown *)target);
            IUnknown_Release((IUnknown *)dc);
        }
        IUnknown_Release((IUnknown *)d2dev);
    }
    m72_release(mdev);
    IUnknown_Release((IUnknown *)fac);
    FreeLibrary(hd2d);
}

/* =========================================================================
 * 2. H72-PRF-01 #2: GDeflate DecompBatch pool reuse (multi-tile >= 8 tiles)
 * ========================================================================= */
typedef struct IDStorageCompressionCodec72 {
    const struct {
        HRESULT (WINAPI *QueryInterface)(struct IDStorageCompressionCodec72 *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(struct IDStorageCompressionCodec72 *);
        ULONG   (WINAPI *Release)(struct IDStorageCompressionCodec72 *);
        HRESULT (WINAPI *CompressBuffer)(struct IDStorageCompressionCodec72 *, const void *, size_t, INT32, void *, size_t, size_t *);
        HRESULT (WINAPI *DecompressBuffer)(struct IDStorageCompressionCodec72 *, const void *, size_t, void *, size_t, size_t *);
        size_t  (WINAPI *CompressBufferBound)(struct IDStorageCompressionCodec72 *, size_t);
    } *lpVtbl;
} IDStorageCompressionCodec72;

static const GUID kIID_IDStorageCompressionCodec72 = { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d } };

typedef struct {
    IDStorageCompressionCodec72 *codec;
    const uint8_t *comp;
    size_t comp_sz;
    const uint8_t *orig;
    size_t orig_sz;
    int iters;
} GDeflateWorkerCtx;

static DWORD WINAPI gdeflate_worker(void *arg)
{
    GDeflateWorkerCtx *c = (GDeflateWorkerCtx *)arg;
    uint8_t *out = (uint8_t *)malloc(c->orig_sz);
    CHECK(out != NULL, "gdeflate worker malloc");
    if (!out) return 1;
    for (int i = 0; i < c->iters; i++) {
        memset(out, (i & 1) ? 0x55 : 0xAA, c->orig_sz);
        size_t got = 0;
        HRESULT hr = c->codec->lpVtbl->DecompressBuffer(c->codec, c->comp, c->comp_sz, out, c->orig_sz, &got);
        CHECK(hr == S_OK && got == c->orig_sz && memcmp(out, c->orig, c->orig_sz) == 0,
              "GDeflate concurrent batch iter %d hr=0x%lx got=%zu", i, (unsigned long)hr, got);
    }
    free(out);
    return 0;
}

static void test_gdeflate_batch_pool(void)
{
    HMODULE m_ds = LoadLibraryA("dstorage.dll");
    CHECK(m_ds != NULL, "LoadLibraryA(dstorage.dll)");
    if (!m_ds) return;
    typedef HRESULT (WINAPI *create_codec_t)(UINT8, UINT32, REFIID, void **);
    create_codec_t pCreateCodec = (create_codec_t)(void *)GetProcAddress(m_ds, "DStorageCreateCompressionCodec");
    CHECK(pCreateCodec != NULL, "DStorageCreateCompressionCodec");
    if (!pCreateCodec) { FreeLibrary(m_ds); return; }

    IDStorageCompressionCodec72 *codec = NULL;
    HRESULT hr = pCreateCodec(1 /* GDEFLATE */, 4, &kIID_IDStorageCompressionCodec72, (void **)&codec);
    CHECK(hr == S_OK && codec != NULL, "CreateCompressionCodec(GDEFLATE, 4) hr=0x%lx", (unsigned long)hr);
    if (!codec) { FreeLibrary(m_ds); return; }

    /* 9 tiles = 576 KiB -> guarantees num_tiles >= 8 and max_threads > 1 -> DecompBatch path */
    const size_t orig_sz = 9u * 65536u;
    uint8_t *orig = (uint8_t *)malloc(orig_sz);
    size_t bound = codec->lpVtbl->CompressBufferBound(codec, orig_sz);
    uint8_t *comp = (uint8_t *)malloc(bound);
    uint8_t *out = (uint8_t *)malloc(orig_sz);
    CHECK(orig && comp && out, "gdeflate buffers alloc");
    if (orig && comp && out) {
        for (size_t i = 0; i < orig_sz; i++)
            orig[i] = (uint8_t)(((i * 31u) ^ (i >> 8) ^ (i >> 16)) & 0xFFu);
        size_t comp_sz = 0;
        hr = codec->lpVtbl->CompressBuffer(codec, orig, orig_sz, 2 /* DEFAULT */, comp, bound, &comp_sz);
        CHECK(hr == S_OK && comp_sz > 0 && comp_sz <= bound, "CompressBuffer(576K) hr=0x%lx sz=%zu", (unsigned long)hr, comp_sz);

        if (hr == S_OK) {
            /* 80 sequential batches (> 64-slot pool cap) */
            for (int i = 0; i < 80; i++) {
                size_t got = 0;
                hr = codec->lpVtbl->DecompressBuffer(codec, comp, comp_sz, out, orig_sz, &got);
                CHECK(hr == S_OK && got == orig_sz && memcmp(out, orig, orig_sz) == 0,
                      "GDeflate seq batch %d hr=0x%lx got=%zu", i, (unsigned long)hr, got);
            }
            /* Concurrent multi-thread reuse */
            GDeflateWorkerCtx wctx = { codec, comp, comp_sz, orig, orig_sz, 16 };
            HANDLE th[4];
            for (int t = 0; t < 4; t++) th[t] = CreateThread(NULL, 0, gdeflate_worker, &wctx, 0, NULL);
            for (int t = 0; t < 4; t++) {
                if (th[t]) { WaitForSingleObject(th[t], 15000); CloseHandle(th[t]); }
            }
        }
    }
    free(out); free(comp); free(orig);
    codec->lpVtbl->Release(codec);
    FreeLibrary(m_ds);
}

/* =========================================================================
 * 3. H72-PRF-02: Toolhelp *Next* (Process32NextW/Module32NextW/Thread32Next/Heap32ListNext)
 * ========================================================================= */
static void test_toolhelp_next(void)
{
    DWORD my_pid = GetCurrentProcessId();
    DWORD my_tid = GetCurrentThreadId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD | TH32CS_SNAPMODULE | TH32CS_SNAPHEAPLIST, my_pid);
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot");
    if (snap == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32W pe;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    BOOL ok = Process32FirstW(snap, &pe);
    int found_proc = 0;
    while (ok) {
        if (pe.th32ProcessID == my_pid) found_proc = 1;
        XMM_CHECK("Process32NextW", ok = Process32NextW(snap, &pe));
    }
    CHECK(found_proc && GetLastError() == ERROR_NO_MORE_FILES, "Process32NextW found=%d", found_proc);
    pe.dwSize = 4;
    CHECK(!Process32NextW(snap, &pe) && GetLastError() == ERROR_BAD_LENGTH, "Process32NextW bad dwSize");

    MODULEENTRY32W me;
    memset(&me, 0, sizeof(me));
    me.dwSize = sizeof(me);
    ok = Module32FirstW(snap, &me);
    int mod_cnt = 0;
    while (ok) {
        mod_cnt++;
        XMM_CHECK("Module32NextW", ok = Module32NextW(snap, &me));
    }
    CHECK(mod_cnt > 0 && GetLastError() == ERROR_NO_MORE_FILES, "Module32NextW cnt=%d", mod_cnt);

    THREADENTRY32 te;
    memset(&te, 0, sizeof(te));
    te.dwSize = sizeof(te);
    ok = Thread32First(snap, &te);
    int found_tid = 0;
    while (ok) {
        if (te.th32ThreadID == my_tid) found_tid = 1;
        XMM_CHECK("Thread32Next", ok = Thread32Next(snap, &te));
    }
    CHECK(found_tid && GetLastError() == ERROR_NO_MORE_FILES, "Thread32Next found=%d", found_tid);

    HEAPLIST32 hl;
    memset(&hl, 0, sizeof(hl));
    hl.dwSize = sizeof(hl);
    ok = Heap32ListFirst(snap, &hl);
    int heap_cnt = 0;
    while (ok) {
        heap_cnt++;
        XMM_CHECK("Heap32ListNext", ok = Heap32ListNext(snap, &hl));
    }
    CHECK(heap_cnt > 0 && GetLastError() == ERROR_NO_MORE_FILES, "Heap32ListNext cnt=%d", heap_cnt);

    CloseHandle(snap);
}

/* =========================================================================
 * 4. H72-PRF-02: oleaut32 SafeArrayAccessData, VariantTime, VarDec/VarCy, ErrorInfo QI
 * ========================================================================= */
static void test_oleaut32_nosp(void)
{
    SAFEARRAY *sa = SafeArrayCreateVector(VT_UI4, 0, 8);
    CHECK(sa != NULL, "SafeArrayCreateVector");
    if (sa) {
        void *pv = NULL;
        HRESULT hr = E_FAIL;
        XMM_CHECK("SafeArrayAccessData", hr = SafeArrayAccessData(sa, &pv));
        CHECK(hr == S_OK && pv != NULL, "SafeArrayAccessData hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && pv) {
            ((DWORD *)pv)[0] = 0x72721440u;
            CHECK(SafeArrayUnaccessData(sa) == S_OK, "SafeArrayUnaccessData");
        }
        CHECK(SafeArrayAccessData(NULL, &pv) == E_INVALIDARG, "SafeArrayAccessData(NULL)");
        SafeArrayDestroy(sa);
    }

    SYSTEMTIME st = { 2026, 7, 0, 15, 12, 30, 0, 0 }, st2;
    DATE dt = 0.0;
    INT ok1 = 0, ok2 = 0, ok3 = 0;
    XMM_CHECK("SystemTimeToVariantTime", ok1 = SystemTimeToVariantTime(&st, &dt));
    CHECK(ok1 == TRUE && dt > 40000.0, "SystemTimeToVariantTime ok=%d dt=%f", ok1, dt);
    memset(&st2, 0, sizeof(st2));
    XMM_CHECK("VariantTimeToSystemTime", ok2 = VariantTimeToSystemTime(dt, &st2));
    CHECK(ok2 == TRUE && st2.wYear == 2026 && st2.wMonth == 7 && st2.wDay == 15 && st2.wHour == 12 && st2.wMinute == 30,
          "VariantTimeToSystemTime roundtrip %u-%u-%u %u:%u", st2.wYear, st2.wMonth, st2.wDay, st2.wHour, st2.wMinute);
    DATE dt_dos = 0.0;
    USHORT dd = (USHORT)(((2026 - 1980) << 9) | (7 << 5) | 15);
    USHORT dtm = (USHORT)((12 << 11) | (30 << 5) | 0);
    XMM_CHECK("DosDateTimeToVariantTime", ok3 = DosDateTimeToVariantTime(dd, dtm, &dt_dos));
    CHECK(ok3 == TRUE && fabs(dt_dos - dt) < 1e-6, "DosDateTimeToVariantTime ok=%d diff=%g", ok3, fabs(dt_dos - dt));

    DECIMAL dec_in, dec_neg, dec_abs;
    memset(&dec_in, 0, sizeof(dec_in));
    dec_in.Lo32 = 12345;
    dec_in.scale = 2;
    HRESULT hr = E_FAIL;
    XMM_CHECK("VarDecNeg", hr = VarDecNeg(&dec_in, &dec_neg));
    CHECK(hr == S_OK && dec_neg.Lo32 == 12345 && (dec_neg.sign & DECIMAL_NEG) != 0, "VarDecNeg hr=0x%lx", (unsigned long)hr);
    XMM_CHECK("VarDecAbs", hr = VarDecAbs(&dec_neg, &dec_abs));
    CHECK(hr == S_OK && dec_abs.Lo32 == 12345 && (dec_abs.sign & DECIMAL_NEG) == 0, "VarDecAbs hr=0x%lx", (unsigned long)hr);

    CY cy_in, cy_out;
    cy_in.int64 = 123456; /* 12.3456 */
    cy_out.int64 = 0;
    XMM_CHECK("VarCyRound", hr = VarCyRound(cy_in, 2, &cy_out));
    CHECK(hr == S_OK && cy_out.int64 == 123500, "VarCyRound hr=0x%lx got=%lld", (unsigned long)hr, (long long)cy_out.int64);

    ICreateErrorInfo *cei = NULL;
    hr = CreateErrorInfo(&cei);
    CHECK(hr == S_OK && cei != NULL, "CreateErrorInfo hr=0x%lx", (unsigned long)hr);
    if (cei) {
        IErrorInfo *ei = NULL;
        XMM_CHECK("CreateErrorInfo::QI", hr = ICreateErrorInfo_QueryInterface(cei, &IID_IErrorInfo, (void **)&ei));
        CHECK(hr == S_OK && ei != NULL, "CEI::QI(IErrorInfo) hr=0x%lx", (unsigned long)hr);
        if (ei) {
            ICreateErrorInfo *cei2 = NULL;
            XMM_CHECK("ErrorInfo::QI", hr = IErrorInfo_QueryInterface(ei, &IID_ICreateErrorInfo, (void **)&cei2));
            CHECK(hr == S_OK && cei2 == cei, "EI::QI(ICreateErrorInfo) hr=0x%lx", (unsigned long)hr);
            if (cei2) ICreateErrorInfo_Release(cei2);
            IErrorInfo_Release(ei);
        }
        ICreateErrorInfo_Release(cei);
    }
}

/* =========================================================================
 * 5. H72-PRF-02: ntdll Rtl*MemoryStream (6 TT_NOSP IStream exports)
 * ========================================================================= */
typedef struct RTL_MEMORY_STREAM_72 {
    const void *Vtbl;
    LONG RefCount;
    ULONG Flags;
    BYTE *Current;
    BYTE *Begin;
    BYTE *End;
    void (WINAPI *FinalRelease)(struct RTL_MEMORY_STREAM_72 *);
    HANDLE ProcessHandle;
} RTL_MEMORY_STREAM_72;

static int g_ms_final_called = 0;
static void WINAPI test_ms_final_release(RTL_MEMORY_STREAM_72 *s)
{
    (void)s;
    g_ms_final_called++;
}

static void test_rtl_memstream(HMODULE ntdll)
{
    typedef void    (WINAPI *init_t)(RTL_MEMORY_STREAM_72 *);
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    typedef ULONG   (WINAPI *addref_t)(void *);
    typedef ULONG   (WINAPI *rel_t)(void *);
    typedef HRESULT (WINAPI *write_t)(void *, const void *, ULONG, ULONG *);
    typedef HRESULT (WINAPI *seek_t)(void *, int64_t, DWORD, uint64_t *);
    typedef HRESULT (WINAPI *stat_t)(void *, STATSTG *, DWORD);
    typedef HRESULT (WINAPI *clone_t)(void *, void **);

    init_t   pInit  = (init_t)(void *)GetProcAddress(ntdll, "RtlInitMemoryStream");
    qi_t     pQI    = (qi_t)(void *)GetProcAddress(ntdll, "RtlQueryInterfaceMemoryStream");
    addref_t pAdd   = (addref_t)(void *)GetProcAddress(ntdll, "RtlAddRefMemoryStream");
    rel_t    pRel   = (rel_t)(void *)GetProcAddress(ntdll, "RtlReleaseMemoryStream");
    write_t  pWr    = (write_t)(void *)GetProcAddress(ntdll, "RtlWriteMemoryStream");
    seek_t   pSeek  = (seek_t)(void *)GetProcAddress(ntdll, "RtlSeekMemoryStream");
    stat_t   pStat  = (stat_t)(void *)GetProcAddress(ntdll, "RtlStatMemoryStream");
    clone_t  pClone = (clone_t)(void *)GetProcAddress(ntdll, "RtlCloneMemoryStream");
    CHECK(pInit && pQI && pAdd && pRel && pWr && pSeek && pStat && pClone, "Rtl*MemoryStream exports");
    if (!pInit || !pQI || !pAdd || !pRel || !pWr || !pSeek || !pStat || !pClone) return;

    BYTE data[32] = "Hunt72MemoryStreamTestPayload!!";
    RTL_MEMORY_STREAM_72 ms;
    memset(&ms, 0, sizeof(ms));
    pInit(&ms);
    ms.RefCount = 1;
    ms.Begin = data;
    ms.Current = data;
    ms.End = data + sizeof(data);
    ms.FinalRelease = test_ms_final_release;
    g_ms_final_called = 0;

    void *pv = NULL;
    HRESULT hr = E_FAIL;
    XMM_CHECK("RtlQueryInterfaceMemoryStream", hr = pQI(&ms, &IID_IStream, &pv));
    CHECK(hr == S_OK && pv == &ms && ms.RefCount == 2, "RtlQI hr=0x%lx refs=%ld", (unsigned long)hr, (long)ms.RefCount);

    ULONG bw = 99;
    XMM_CHECK("RtlWriteMemoryStream", hr = pWr(&ms, data, 4, &bw));
    CHECK(hr == E_NOTIMPL && bw == 0, "RtlWrite hr=0x%lx bw=%lu", (unsigned long)hr, (unsigned long)bw);

    uint64_t pos = 0;
    XMM_CHECK("RtlSeekMemoryStream", hr = pSeek(&ms, 10, STREAM_SEEK_SET, &pos));
    CHECK(hr == S_OK && pos == 10 && ms.Current == data + 10, "RtlSeek hr=0x%lx pos=%llu", (unsigned long)hr, (unsigned long long)pos);

    STATSTG st;
    memset(&st, 0, sizeof(st));
    XMM_CHECK("RtlStatMemoryStream", hr = pStat(&ms, &st, STATFLAG_NONAME));
    CHECK(hr == S_OK && st.type == STGTY_STREAM && st.cbSize.QuadPart == sizeof(data),
          "RtlStat hr=0x%lx sz=%llu", (unsigned long)hr, (unsigned long long)st.cbSize.QuadPart);

    void *cloned = (void *)(uintptr_t)0xdead;
    XMM_CHECK("RtlCloneMemoryStream", hr = pClone(&ms, &cloned));
    CHECK(hr == E_NOTIMPL && cloned == NULL, "RtlClone hr=0x%lx", (unsigned long)hr);

    ULONG r1 = 0, r2 = 0;
    XMM_CHECK("RtlReleaseMemoryStream(1)", r1 = pRel(&ms));
    XMM_CHECK("RtlReleaseMemoryStream(0)", r2 = pRel(&ms));
    CHECK(r1 == 1 && r2 == 0 && g_ms_final_called == 1, "RtlRelease r1=%lu r2=%lu final=%d",
          (unsigned long)r1, (unsigned long)r2, g_ms_final_called);
}

/* =========================================================================
 * 6. H72-PRF-02 + H72-PRF-03: xmllite AddRef/Release + XmlReaderObj::Get*
 * ========================================================================= */
static void test_xmllite(void)
{
    HMODULE hx = LoadLibraryA("xmllite.dll");
    CHECK(hx != NULL, "LoadLibraryA(xmllite.dll)");
    if (!hx) return;

    typedef HRESULT (WINAPI *cr_t)(REFIID, void **, IMalloc *);
    typedef HRESULT (WINAPI *in_t)(IUnknown *, IMalloc *, LPCWSTR, BOOL, LPCWSTR, IXmlReaderInput **);
    typedef HRESULT (WINAPI *out_t)(IUnknown *, IMalloc *, LPCWSTR, IXmlWriterOutput **);
    cr_t  pCR  = (cr_t)(void *)GetProcAddress(hx, "CreateXmlReader");
    in_t  pIn  = (in_t)(void *)GetProcAddress(hx, "CreateXmlReaderInputWithEncodingName");
    cr_t  pCW  = (cr_t)(void *)GetProcAddress(hx, "CreateXmlWriter");
    out_t pOut = (out_t)(void *)GetProcAddress(hx, "CreateXmlWriterOutputWithEncodingName");
    CHECK(pCR && pIn && pCW && pOut, "xmllite exports");
    if (!pCR || !pIn || !pCW || !pOut) { FreeLibrary(hx); return; }

    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL, "CreateStreamOnHGlobal");
    if (!stm) { FreeLibrary(hx); return; }

    IXmlWriter *w = NULL;
    IXmlWriterOutput *wout = NULL;
    CHECK(pCW(&IID_IXmlWriter, (void **)&w, NULL) == S_OK && w != NULL, "CreateXmlWriter");
    CHECK(pOut((IUnknown *)stm, NULL, L"UTF-8", &wout) == S_OK && wout != NULL, "CreateXmlWriterOutput");
    if (w && wout) {
        /* Exercise XmlWriterOutputObj::AddRef/Release + OutputIface::AddRef/Release with XMM_CHECK */
        ULONG r_add = 0, r_rel = 0;
        XMM_CHECK("XmlWriterOutput::AddRef", r_add = IUnknown_AddRef(wout));
        XMM_CHECK("XmlWriterOutput::Release", r_rel = IUnknown_Release(wout));
        CHECK(r_add == 2 && r_rel == 1, "XmlWriterOutput refcount add=%lu rel=%lu", (unsigned long)r_add, (unsigned long)r_rel);

        IUnknown *wout_unk = NULL;
        if (IUnknown_QueryInterface(wout, &IID_IUnknown, (void **)&wout_unk) == S_OK && wout_unk) {
            XMM_CHECK("XmlWriterOutput::Unk::AddRef", r_add = IUnknown_AddRef(wout_unk));
            XMM_CHECK("XmlWriterOutput::Unk::Release", r_rel = IUnknown_Release(wout_unk));
            CHECK(r_add == 3 && r_rel == 2, "XmlWriterOutput Unk add=%lu rel=%lu", (unsigned long)r_add, (unsigned long)r_rel);
            IUnknown_Release(wout_unk);
        }

        CHECK(IXmlWriter_SetOutput(w, wout) == S_OK, "IXmlWriter::SetOutput");
        CHECK(IXmlWriter_WriteStartElement(w, NULL, L"root", NULL) == S_OK, "WriteStartElement(root)");
        CHECK(IXmlWriter_WriteAttributeString(w, NULL, L"a", NULL, L"1") == S_OK, "WriteAttr(a)");
        CHECK(IXmlWriter_WriteAttributeString(w, NULL, L"b", NULL, L"2") == S_OK, "WriteAttr(b)");
        CHECK(IXmlWriter_WriteStartElement(w, NULL, L"child", NULL) == S_OK, "WriteStartElement(child)");
        CHECK(IXmlWriter_WriteString(w, L"hello") == S_OK, "WriteString");
        CHECK(IXmlWriter_WriteEndElement(w) == S_OK, "WriteEndElement(child)");
        CHECK(IXmlWriter_WriteEndElement(w) == S_OK, "WriteEndElement(root)");
        CHECK(IXmlWriter_Flush(w) == S_OK, "Flush");
    }
    if (wout) IUnknown_Release(wout);
    if (w) IXmlWriter_Release(w);

    LARGE_INTEGER z = { { 0, 0 } };
    CHECK(IStream_Seek(stm, z, STREAM_SEEK_SET, NULL) == S_OK, "IStream::Seek(0)");

    IXmlReader *r = NULL;
    IXmlReaderInput *rin = NULL;
    CHECK(pCR(&IID_IXmlReader, (void **)&r, NULL) == S_OK && r != NULL, "CreateXmlReader");
    CHECK(pIn((IUnknown *)stm, NULL, L"UTF-8", TRUE, NULL, &rin) == S_OK && rin != NULL, "CreateXmlReaderInput");
    if (r && rin) {
        ULONG r_add = 0, r_rel = 0;
        XMM_CHECK("XmlReaderInput::AddRef", r_add = IUnknown_AddRef(rin));
        XMM_CHECK("XmlReaderInput::Release", r_rel = IUnknown_Release(rin));
        CHECK(r_add == 2 && r_rel == 1, "XmlReaderInput refcount add=%lu rel=%lu", (unsigned long)r_add, (unsigned long)r_rel);

        CHECK(IXmlReader_SetInput(r, rin) == S_OK, "IXmlReader::SetInput");
        XmlNodeType nt = XmlNodeType_None;
        int elem_seen = 0;
        while (IXmlReader_Read(r, &nt) == S_OK) {
            XmlNodeType nt2 = XmlNodeType_None;
            UINT ac = 99, depth = 99, line = 0, col = 0;
            HRESULT hr1, hr2, hr3, hr4, hr5;
            XMM_CHECK("XmlReader::GetNodeType", hr1 = IXmlReader_GetNodeType(r, &nt2));
            XMM_CHECK("XmlReader::GetAttributeCount", hr2 = IXmlReader_GetAttributeCount(r, &ac));
            XMM_CHECK("XmlReader::GetDepth", hr3 = IXmlReader_GetDepth(r, &depth));
            XMM_CHECK("XmlReader::GetLineNumber", hr4 = IXmlReader_GetLineNumber(r, &line));
            XMM_CHECK("XmlReader::GetLinePosition", hr5 = IXmlReader_GetLinePosition(r, &col));
            CHECK(hr1 == S_OK && nt2 == nt && hr2 == S_OK && hr3 == S_OK && hr4 == S_OK && hr5 == S_OK,
                  "XmlReader::Get* hr=(%lx,%lx,%lx,%lx,%lx)", (unsigned long)hr1, (unsigned long)hr2,
                  (unsigned long)hr3, (unsigned long)hr4, (unsigned long)hr5);
            if (nt == XmlNodeType_Element && elem_seen == 0) {
                CHECK(ac == 2 && depth == 0 && line >= 1 && col >= 1,
                      "root ac=%u depth=%u line=%u col=%u", ac, depth, line, col);
                elem_seen++;
            } else if (nt == XmlNodeType_Element && elem_seen == 1) {
                CHECK(ac == 0 && depth == 1, "child ac=%u depth=%u", ac, depth);
                elem_seen++;
            }
        }
        CHECK(elem_seen == 2, "XmlReader saw %d elements", elem_seen);
    }
    if (rin) IUnknown_Release(rin);
    if (r) IXmlReader_Release(r);
    IStream_Release(stm);
    FreeLibrary(hx);
}

/* =========================================================================
 * 7. H72-PRF-06 + H72-PRF-02: SuspendThread/ResumeThread, GetNumaHighestNodeNumber,
 *    GetThreadIOPendingFlag, IsImmersiveProcess
 * ========================================================================= */
static DWORD WINAPI susp_target_worker(void *ev)
{
    WaitForSingleObject((HANDLE)ev, 10000);
    return 0;
}

static void test_suspend_numa_misc(void)
{
    HANDLE stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, susp_target_worker, stop_ev, 0, NULL);
    CHECK(th != NULL, "CreateThread for suspend/resume");
    if (th) {
        Sleep(10);
        for (int i = 0; i < 8; i++) {
            DWORD s1 = 0, s2 = 0, r1 = 0, r2 = 0;
            XMM_CHECK("SuspendThread(1)", s1 = SuspendThread(th));
            XMM_CHECK("SuspendThread(2)", s2 = SuspendThread(th));
            XMM_CHECK("ResumeThread(2->1)", r1 = ResumeThread(th));
            XMM_CHECK("ResumeThread(1->0)", r2 = ResumeThread(th));
            CHECK(s1 == 0 && s2 == 1 && r1 == 2 && r2 == 1,
                  "Suspend/Resume counts iter %d: %lu %lu %lu %lu", i,
                  (unsigned long)s1, (unsigned long)s2, (unsigned long)r1, (unsigned long)r2);
        }
        SetEvent(stop_ev);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(stop_ev);

    /* Invalid handle error parity */
    SetLastError(0);
    DWORD bad_r = 0;
    XMM_CHECK("ResumeThread(invalid)", bad_r = ResumeThread((HANDLE)(uintptr_t)0x123456));
    CHECK(bad_r == (DWORD)-1 && GetLastError() == ERROR_INVALID_HANDLE, "ResumeThread invalid");

    /* GetThreadIOPendingFlag */
    BOOL io_pend = TRUE, io_ok = FALSE;
    XMM_CHECK("GetThreadIOPendingFlag", io_ok = GetThreadIOPendingFlag(GetCurrentThread(), &io_pend));
    CHECK(io_ok == TRUE && io_pend == FALSE, "GetThreadIOPendingFlag ok=%d pend=%d", io_ok, io_pend);

    /* IsImmersiveProcess */
    HMODULE hu32 = LoadLibraryA("user32.dll");
    if (hu32) {
        typedef BOOL (WINAPI *imm_t)(HANDLE);
        imm_t pImm = (imm_t)(void *)GetProcAddress(hu32, "IsImmersiveProcess");
        CHECK(pImm != NULL, "IsImmersiveProcess resolved");
        if (pImm) {
            SetLastError(ERROR_INVALID_PARAMETER);
            BOOL imm = TRUE;
            XMM_CHECK("IsImmersiveProcess", imm = pImm(GetCurrentProcess()));
            CHECK(imm == FALSE && GetLastError() == 0, "IsImmersiveProcess imm=%d", imm);
        }
        FreeLibrary(hu32);
    }

    /* GetNumaHighestNodeNumber (cold + warm fast path) */
    ULONG node0 = 0xFFFFFFFFu, node1 = 0xFFFFFFFFu;
    BOOL n0 = FALSE, n1 = FALSE;
    XMM_CHECK("GetNumaHighestNodeNumber(cold)", n0 = GetNumaHighestNodeNumber(&node0));
    for (int i = 0; i < 32; i++) {
        XMM_CHECK("GetNumaHighestNodeNumber(warm)", n1 = GetNumaHighestNodeNumber(&node1));
        CHECK(n0 == TRUE && n1 == TRUE && node0 == node1 && node0 < 1024u,
              "GetNumaHighestNodeNumber iter %d: n0=%d n1=%d v0=%lu v1=%lu",
              i, n0, n1, (unsigned long)node0, (unsigned long)node1);
    }
    CHECK(!GetNumaHighestNodeNumber(NULL), "GetNumaHighestNodeNumber(NULL) fails");
}

/* =========================================================================
 * 8. H72-PRF-04: ALPC live TEB ClientId & cached NtTraceEvent lookup
 * ========================================================================= */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR72_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR72_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA72_;
typedef struct {
    union { struct { SHORT DataLength; SHORT TotalLength; } s1; ULONG Length; } u1;
    union { struct { SHORT Type; SHORT DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
    ULONG MessageId;
    SIZE_T ClientViewSize;
} PORT_MSG72_;
typedef struct { PORT_MSG72_ hdr; uint32_t seq; uint32_t pad; } ALPC_BUF72_;

typedef NTSTATUS (WINAPI *alpc_create72_t)(HANDLE *, OA72_ *, void *);
typedef NTSTATUS (WINAPI *alpc_connect72_t)(HANDLE *, USTR72_ *, OA72_ *, void *, DWORD, void *, void *, SIZE_T *, void *, void *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *alpc_accept72_t)(HANDLE *, HANDLE, DWORD, OA72_ *, void *, void *, void *, void *, BOOLEAN);
typedef NTSTATUS (WINAPI *alpc_swr72_t)(HANDLE, DWORD, void *, void *, void *, SIZE_T *, void *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *alpc_disc72_t)(HANDLE, ULONG);

typedef struct {
    HANDLE srv_port;
    HANDLE ready_ev;
    DWORD expect_pid;
    DWORD expect_tid;
    int cid_ok;
    alpc_accept72_t pAcc;
    alpc_swr72_t pSWR;
} AlpcCidCtx;

static DWORD WINAPI alpc_cid_server(void *arg)
{
    AlpcCidCtx *c = (AlpcCidCtx *)arg;
    SetEvent(c->ready_ev);
    ALPC_BUF72_ msg;
    memset(&msg, 0, sizeof(msg));
    SIZE_T sz = sizeof(msg);
    if (c->pSWR(c->srv_port, 0, NULL, NULL, &msg, &sz, NULL, NULL) != 0) return 1;
    if ((DWORD)(uintptr_t)msg.hdr.ClientId.UniqueProcess == c->expect_pid &&
        (DWORD)(uintptr_t)msg.hdr.ClientId.UniqueThread == c->expect_tid)
        c->cid_ok++;
    HANDLE comm = NULL;
    if (c->pAcc(&comm, c->srv_port, 0, NULL, NULL, (void *)(uintptr_t)0x72, &msg.hdr, NULL, TRUE) != 0 || !comm)
        return 2;
    for (int i = 0; i < 4; i++) {
        memset(&msg, 0, sizeof(msg));
        sz = sizeof(msg);
        if (c->pSWR(c->srv_port, 0, NULL, NULL, &msg, &sz, NULL, NULL) != 0) break;
        if ((DWORD)(uintptr_t)msg.hdr.ClientId.UniqueProcess == c->expect_pid &&
            (DWORD)(uintptr_t)msg.hdr.ClientId.UniqueThread == c->expect_tid)
            c->cid_ok++;
        if (c->pSWR(c->srv_port, 0, &msg.hdr, NULL, NULL, NULL, NULL, NULL) != 0) break;
    }
    CloseHandle(comm);
    return 0;
}

static void test_alpc_and_trace_event(HMODULE ntdll)
{
    alpc_create72_t  pCreate  = (alpc_create72_t)(void *)GetProcAddress(ntdll, "NtAlpcCreatePort");
    alpc_connect72_t pConnect = (alpc_connect72_t)(void *)GetProcAddress(ntdll, "NtAlpcConnectPort");
    alpc_accept72_t  pAccept  = (alpc_accept72_t)(void *)GetProcAddress(ntdll, "NtAlpcAcceptConnectPort");
    alpc_swr72_t     pSWR     = (alpc_swr72_t)(void *)GetProcAddress(ntdll, "NtAlpcSendWaitReceivePort");
    alpc_disc72_t    pDisc    = (alpc_disc72_t)(void *)GetProcAddress(ntdll, "NtAlpcDisconnectPort");
    CHECK(pCreate && pConnect && pAccept && pSWR && pDisc, "ALPC syscalls resolved");
    if (pCreate && pConnect && pAccept && pSWR && pDisc) {
        WCHAR pname_buf[80];
        swprintf(pname_buf, 80, L"\\RPC Control\\TestH72Perf1Alpc_%lu", (unsigned long)GetCurrentProcessId());
        USTR72_ pname = { (USHORT)(wcslen(pname_buf) * 2), (USHORT)((wcslen(pname_buf) + 1) * 2), pname_buf };
        OA72_ oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.ObjectName = &pname;
        oa.Attributes = 0x40;

        HANDLE srv = NULL;
        CHECK(pCreate(&srv, &oa, NULL) == 0 && srv != NULL, "NtAlpcCreatePort");
        if (srv) {
            AlpcCidCtx ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.srv_port = srv;
            ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            ctx.expect_pid = GetCurrentProcessId();
            ctx.expect_tid = GetCurrentThreadId();
            ctx.pAcc = pAccept;
            ctx.pSWR = pSWR;
            HANDLE th = CreateThread(NULL, 0, alpc_cid_server, &ctx, 0, NULL);
            if (th) {
                WaitForSingleObject(ctx.ready_ev, 5000);
                HANDLE cli = NULL;
                CHECK(pConnect(&cli, &pname, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && cli != NULL,
                      "NtAlpcConnectPort");
                if (cli) {
                    for (int i = 0; i < 4; i++) {
                        ALPC_BUF72_ tx, rx;
                        memset(&tx, 0, sizeof(tx));
                        memset(&rx, 0, sizeof(rx));
                        tx.hdr.u1.s1.DataLength = 8;
                        tx.hdr.u1.s1.TotalLength = (SHORT)(sizeof(PORT_MSG72_) + 8);
                        tx.seq = (uint32_t)(i + 1);
                        SIZE_T rsz = sizeof(rx);
                        CHECK(pSWR(cli, 0x20000, &tx.hdr, NULL, &rx.hdr, &rsz, NULL, NULL) == 0 && rx.seq == (uint32_t)(i + 1),
                              "ALPC msg %d", i);
                    }
                    pDisc(cli, 0);
                    CloseHandle(cli);
                }
                WaitForSingleObject(th, 5000);
                CHECK(ctx.cid_ok == 5, "ALPC live TEB ClientId matched %d/5 times", ctx.cid_ok);
                CloseHandle(th);
            }
            CloseHandle(ctx.ready_ev);
            CloseHandle(srv);
        }
    }

    /* NtTraceEvent cached EtwLogTraceEvent lookup */
    typedef NTSTATUS (WINAPI *nt_trace_t)(HANDLE, ULONG, ULONG, const void *);
    nt_trace_t pTrace = (nt_trace_t)(void *)GetProcAddress(ntdll, "NtTraceEvent");
    CHECK(pTrace != NULL, "NtTraceEvent resolved");
    if (pTrace) {
        BYTE hdr[64];
        memset(hdr, 0, sizeof(hdr));
        *(USHORT *)hdr = 48; /* sizeof(EVENT_TRACE_HEADER) */
        for (int i = 0; i < 16; i++) {
            NTSTATUS st = 0;
            XMM_CHECK("NtTraceEvent", st = pTrace((HANDLE)(uintptr_t)0xdeadbeef, 1 /* ETW_NT_FLAGS_TRACE_HEADER */, 0, hdr));
            CHECK(st == (NTSTATUS)0xC0000008 /* STATUS_INVALID_HANDLE */ || st == (NTSTATUS)0xC000000D,
                  "NtTraceEvent iter %d st=0x%lx", i, (unsigned long)st);
        }
    }
}

int main(void)
{
    HRESULT co_hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll handle");

    test_d2d1_play_state_pool();
    test_gdeflate_batch_pool();
    test_toolhelp_next();
    test_oleaut32_nosp();
    if (ntdll) test_rtl_memstream(ntdll);
    test_xmllite();
    test_suspend_numa_misc();
    if (ntdll) test_alpc_and_trace_event(ntdll);

    if (SUCCEEDED(co_hr)) CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H72_P1_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    printf("TEST_H72_P1_PERF1_1440 FAIL (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
