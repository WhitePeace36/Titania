/*
 * Bug Hunt 90 P0+P1 AV/Overflow/TOCTOU Batch 1 regression test:
 *  - H90-AV-02 (src/wic.cpp): FormatConverter::CopyPixels unsigned UINT y/x stepping
 *    (multi-tile Width > 65536, multi-band non-divisible Height, partial unwritable dst).
 *  - H90-AV-03 (src/xaudio2_fx.cpp): FXReverb, FXEq (FxXapo), and VolumeMeter Process
 *    clamped chunk pointer advancement (guard-page immediately after frame n) + fault-safe
 *    out->ValidFrameCount / out->BufferFlags pokes.
 *  - H90-AV-05 (src/ndr_call.cpp): server_call single snapshot of msg->Buffer /
 *    msg->BufferLength (unmapped/misaligned rejection + concurrent TOCTOU stress).
 *  - H90-AV-06 (src/mfformat.cpp): MFValidateMediaTypeSize probed reads across all 6
 *    format types (unmapped, wrapping pointer, split-page tail, valid & invalid sizes).
 *  - H90-AV-12 (src/perflib.cpp): PerfAddCounters / PerfDeleteCounters fault-safe
 *    tt_peek_copy / tt_poke_copy (unmapped/RO + concurrent VirtualProtect TOCTOU stress).
 *  - H90-AV-13 (src/bluetooth_bth.cpp): BluetoothAuthenticateDevice{,Ex} + siblings
 *    tt_peek_u32 / tt_peek_copy dwSize checks (NULL/unmapped/wrong dwSize/concurrent TOCTOU).
 *  - H90-AV-14 (src/uri_handler.cpp): >32 KiB URI validation tested by run_tests.sh wrapper.
 *  - x64 XMM6-15 callee-saved preservation across touched WINAPI entry points.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <math.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

static void *g_noaccess = NULL;
static void *g_ro_page = NULL;

#ifdef __x86_64__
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
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_BEGIN() xmm128_t xmm_saved_[10]; load_xmm_canary(xmm_saved_)
#define XMM_END(tag) CHECK(check_and_restore_xmm(xmm_saved_), "%s: x64 XMM6-15 clobbered", (tag))
#else
#define XMM_BEGIN() do {} while (0)
#define XMM_END(tag) do { (void)(tag); } while (0)
#endif

/* ---- VEH-based SEH helper (works in both x64 and i386 mingw-w64) ---- */
static __thread jmp_buf g_veh_jb;
static __thread volatile int g_veh_active = 0;
static __thread DWORD g_veh_code = 0;

static LONG CALLBACK h90_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_active) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        g_veh_active = 0;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int run_guarded(void (*fn)(void *), void *arg, DWORD *code_out)
{
    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_active = 1;
        fn(arg);
        g_veh_active = 0;
        if (code_out) *code_out = 0;
        return 0;
    }
    if (code_out) *code_out = g_veh_code;
    return 1;
}

/* ============================================================================
 * 1. H90-AV-02: WIC FormatConverter::CopyPixels unsigned y/x loop stepping
 * ============================================================================ */
typedef struct { INT X, Y, Width, Height; } WICRect_;

typedef struct IWICBitmapSource_t IWICBitmapSource_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWICBitmapSource_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IWICBitmapSource_t *);
    ULONG   (WINAPI *Release)(IWICBitmapSource_t *);
    HRESULT (WINAPI *GetSize)(IWICBitmapSource_t *, UINT *, UINT *);
    HRESULT (WINAPI *GetPixelFormat)(IWICBitmapSource_t *, GUID *);
    HRESULT (WINAPI *GetResolution)(IWICBitmapSource_t *, double *, double *);
    HRESULT (WINAPI *CopyPalette)(IWICBitmapSource_t *, void *);
    HRESULT (WINAPI *CopyPixels)(IWICBitmapSource_t *, const WICRect_ *, UINT, UINT, BYTE *);
} IWICBitmapSourceVtbl_;

struct IWICBitmapSource_t { const IWICBitmapSourceVtbl_ *lpVtbl; };

typedef struct IWICFormatConverter_t IWICFormatConverter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWICFormatConverter_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IWICFormatConverter_t *);
    ULONG   (WINAPI *Release)(IWICFormatConverter_t *);
    HRESULT (WINAPI *GetSize)(IWICFormatConverter_t *, UINT *, UINT *);
    HRESULT (WINAPI *GetPixelFormat)(IWICFormatConverter_t *, GUID *);
    HRESULT (WINAPI *GetResolution)(IWICFormatConverter_t *, double *, double *);
    HRESULT (WINAPI *CopyPalette)(IWICFormatConverter_t *, void *);
    HRESULT (WINAPI *CopyPixels)(IWICFormatConverter_t *, const WICRect_ *, UINT, UINT, BYTE *);
    HRESULT (WINAPI *Initialize)(IWICFormatConverter_t *, IWICBitmapSource_t *, const GUID *, DWORD, void *, double, DWORD);
    HRESULT (WINAPI *CanConvert)(IWICFormatConverter_t *, const GUID *, const GUID *, BOOL *);
} IWICFormatConverterVtbl_;

struct IWICFormatConverter_t { const IWICFormatConverterVtbl_ *lpVtbl; };

static const GUID kPF_32bppBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };
static const GUID kPF_24bppBGR  = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0c } };
static const GUID kPF_8bppGray  = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x08 } };

typedef struct {
    IWICBitmapSource_t iface;
    LONG refs;
    UINT w, h;
    GUID fmt;
    int bad_rect;
    UINT total_pixels_copied;
    UINT calls;
} MockWicSrc;

static HRESULT WINAPI mock_wic_qi(IWICBitmapSource_t *self, const GUID *riid, void **out)
{
    (void)riid;
    *out = self;
    InterlockedIncrement(&((MockWicSrc *)self)->refs);
    return S_OK;
}
static ULONG WINAPI mock_wic_addref(IWICBitmapSource_t *self)
{
    return (ULONG)InterlockedIncrement(&((MockWicSrc *)self)->refs);
}
static ULONG WINAPI mock_wic_release(IWICBitmapSource_t *self)
{
    return (ULONG)InterlockedDecrement(&((MockWicSrc *)self)->refs);
}
static HRESULT WINAPI mock_wic_getsize(IWICBitmapSource_t *self, UINT *w, UINT *h)
{
    MockWicSrc *m = (MockWicSrc *)self;
    *w = m->w; *h = m->h;
    return S_OK;
}
static HRESULT WINAPI mock_wic_getfmt(IWICBitmapSource_t *self, GUID *g)
{
    *g = ((MockWicSrc *)self)->fmt;
    return S_OK;
}
static HRESULT WINAPI mock_wic_getres(IWICBitmapSource_t *self, double *x, double *y)
{
    (void)self; *x = 96.0; *y = 96.0;
    return S_OK;
}
static HRESULT WINAPI mock_wic_copypal(IWICBitmapSource_t *self, void *pal)
{
    (void)self; (void)pal;
    return (HRESULT)0x88982F45;
}
static HRESULT WINAPI mock_wic_copypx(IWICBitmapSource_t *self, const WICRect_ *rc, UINT stride, UINT size, BYTE *buf)
{
    MockWicSrc *m = (MockWicSrc *)self;
    if (!rc || rc->X < 0 || rc->Y < 0 || rc->Width <= 0 || rc->Height <= 0 ||
        (UINT)rc->X + (UINT)rc->Width > m->w || (UINT)rc->Y + (UINT)rc->Height > m->h) {
        m->bad_rect = 1;
        return E_INVALIDARG;
    }
    m->calls++;
    m->total_pixels_copied += (UINT)rc->Width * (UINT)rc->Height;
    if (memcmp(&m->fmt, &kPF_32bppBGRA, sizeof(GUID)) == 0) {
        for (INT ry = 0; ry < rc->Height; ry++) {
            BYTE *row = buf + (size_t)ry * stride;
            for (INT rx = 0; rx < rc->Width; rx++) {
                UINT gx = (UINT)(rc->X + rx), gy = (UINT)(rc->Y + ry);
                row[rx * 4 + 0] = (BYTE)(gx & 0xFF);
                row[rx * 4 + 1] = (BYTE)(gy & 0xFF);
                row[rx * 4 + 2] = (BYTE)((gx + gy) & 0xFF);
                row[rx * 4 + 3] = 0xFF;
            }
        }
    } else {
        for (INT ry = 0; ry < rc->Height; ry++) {
            BYTE *row = buf + (size_t)ry * stride;
            if ((size_t)ry * stride + (size_t)rc->Width > size) { m->bad_rect = 1; return E_INVALIDARG; }
            for (INT rx = 0; rx < rc->Width; rx++) {
                row[rx] = (BYTE)(((UINT)(rc->X + rx) ^ (UINT)(rc->Y + ry)) & 0xFF);
            }
        }
    }
    return S_OK;
}
static const IWICBitmapSourceVtbl_ kMockWicVtbl = {
    mock_wic_qi, mock_wic_addref, mock_wic_release,
    mock_wic_getsize, mock_wic_getfmt, mock_wic_getres,
    mock_wic_copypal, mock_wic_copypx
};

static void test_h90_av02_wic(void)
{
    HMODULE hWic = LoadLibraryA("windowscodecs.dll");
    CHECK(hWic != NULL, "H90-AV-02: load windowscodecs.dll");
    if (!hWic) return;
    typedef HRESULT (WINAPI *create_fac_t)(UINT, void **);
    typedef HRESULT (WINAPI *create_conv_t)(void *, IWICFormatConverter_t **);
    create_fac_t pCreateFac = (create_fac_t)(void *)GetProcAddress(hWic, "WICCreateImagingFactory_Proxy");
    create_conv_t pCreateConv = (create_conv_t)(void *)GetProcAddress(hWic, "IWICImagingFactory_CreateFormatConverter_Proxy");
    CHECK(pCreateFac && pCreateConv, "H90-AV-02: WIC proxy exports");
    if (!pCreateFac || !pCreateConv) return;

    void *fac = NULL;
    HRESULT hr = pCreateFac(0x236, &fac);
    CHECK(SUCCEEDED(hr) && fac, "H90-AV-02: WICCreateImagingFactory_Proxy hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    /* 1a. Multi-tile (Width = 65540 > 65536 tile width) & 3 rows -> exercises x += n and y += rows */
    {
        MockWicSrc src = { { &kMockWicVtbl }, 1, 65540, 3, kPF_8bppGray, 0, 0, 0 };
        IWICFormatConverter_t *conv = NULL;
        hr = pCreateConv(fac, &conv);
        CHECK(SUCCEEDED(hr) && conv, "H90-AV-02: CreateFormatConverter hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && conv) {
            hr = conv->lpVtbl->Initialize(conv, &src.iface, &kPF_24bppBGR, 0, NULL, 0.0, 0);
            CHECK(SUCCEEDED(hr), "H90-AV-02: Initialize(8bppGray->24bppBGR) hr=0x%08lx", (unsigned long)hr);
            UINT stride = 65540u * 3u;
            UINT total = stride * 3u;
            BYTE *dst = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(dst != NULL, "H90-AV-02: VirtualAlloc dst");
            if (dst) {
                XMM_BEGIN();
                hr = conv->lpVtbl->CopyPixels(conv, NULL, stride, total, dst);
                XMM_END("H90-AV-02: WIC CopyPixels");
                CHECK(hr == S_OK && !src.bad_rect && src.calls >= 2 && src.total_pixels_copied == 65540u * 3u,
                      "H90-AV-02: multi-tile CopyPixels hr=0x%08lx bad=%d calls=%u px=%u",
                      (unsigned long)hr, src.bad_rect, src.calls, src.total_pixels_copied);
                /* Check pixel at x=0, y=0 and x=65539, y=2 */
                BYTE p0 = (BYTE)(0 ^ 0);
                BYTE p1 = (BYTE)((65539u ^ 2u) & 0xFF);
                CHECK(dst[0] == p0 && dst[1] == p0 && dst[2] == p0, "H90-AV-02: tile0 pixel mismatch");
                size_t off1 = (size_t)2 * stride + (size_t)65539 * 3;
                CHECK(dst[off1] == p1 && dst[off1 + 1] == p1 && dst[off1 + 2] == p1, "H90-AV-02: tile1 pixel mismatch");
                VirtualFree(dst, 0, MEM_RELEASE);
            }
            conv->lpVtbl->Release(conv);
        }
    }

    /* 1b. Multi-band (Height = 1300, Width = 512, 32bppBGRA->24bppBGR: >1 MiB -> multiple bands, non-divisible) */
    {
        MockWicSrc src = { { &kMockWicVtbl }, 1, 512, 1300, kPF_32bppBGRA, 0, 0, 0 };
        IWICFormatConverter_t *conv = NULL;
        hr = pCreateConv(fac, &conv);
        if (SUCCEEDED(hr) && conv) {
            hr = conv->lpVtbl->Initialize(conv, &src.iface, &kPF_24bppBGR, 0, NULL, 0.0, 0);
            CHECK(SUCCEEDED(hr), "H90-AV-02: Initialize(32bppBGRA->24bppBGR) hr=0x%08lx", (unsigned long)hr);
            UINT stride = 512u * 3u + 4u;
            UINT total = stride * 1300u;
            BYTE *dst = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (dst) {
                WICRect_ rc = { 5, 7, 500, 1285 };
                hr = conv->lpVtbl->CopyPixels(conv, &rc, stride, total, dst);
                CHECK(hr == S_OK && !src.bad_rect && src.calls >= 2 && src.total_pixels_copied == 500u * 1285u,
                      "H90-AV-02: multi-band CopyPixels hr=0x%08lx bad=%d calls=%u px=%u",
                      (unsigned long)hr, src.bad_rect, src.calls, src.total_pixels_copied);
                /* Check last row pixel (rx=499 -> gx=504, ry=1284 -> gy=1291) */
                size_t off = (size_t)1284 * stride + (size_t)499 * 3;
                CHECK(dst[off + 0] == (BYTE)(504 & 0xFF) &&
                      dst[off + 1] == (BYTE)(1291 & 0xFF) &&
                      dst[off + 2] == (BYTE)((504 + 1291) & 0xFF),
                      "H90-AV-02: multi-band last pixel mismatch");
                VirtualFree(dst, 0, MEM_RELEASE);
            }
            /* Partially unwritable dst -> E_INVALIDARG cleanly */
            BYTE *split = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (split) {
                DWORD oldp = 0;
                VirtualProtect(split + 4096, 4096, PAGE_NOACCESS, &oldp);
                WICRect_ rc = { 0, 0, 512, 4 };
                hr = conv->lpVtbl->CopyPixels(conv, &rc, 512 * 3, 512 * 3 * 4, split);
                CHECK(hr == E_INVALIDARG, "H90-AV-02: split unwritable dst hr=0x%08lx (want E_INVALIDARG)", (unsigned long)hr);
                VirtualFree(split, 0, MEM_RELEASE);
            }
            conv->lpVtbl->Release(conv);
        }
    }

    /* 1c. Signed INT overflow guard in r.Y + y and r.X + x when custom source has > INT_MAX dimensions */
    {
        const HRESULT kWicOverflow = (HRESULT)0x80070216;
        /* r.Y + r.Height > INT_MAX + 1 */
        MockWicSrc src_y = { { &kMockWicVtbl }, 1, 65536u, 0x80000100u, kPF_32bppBGRA, 0, 0, 0 };
        IWICFormatConverter_t *conv = NULL;
        hr = pCreateConv(fac, &conv);
        if (SUCCEEDED(hr) && conv) {
            hr = conv->lpVtbl->Initialize(conv, &src_y.iface, &kPF_24bppBGR, 0, NULL, 0.0, 0);
            CHECK(SUCCEEDED(hr), "H90-AV-02: Initialize(overflow Y) hr=0x%08lx", (unsigned long)hr);
            UINT stride = 65536u * 3u;
            WICRect_ rc = { 0, 0x7FFFFF00, 65536, 512 };
            BYTE dummy[16] = { 0 };
            hr = conv->lpVtbl->CopyPixels(conv, &rc, stride, stride * 512u, dummy);
            CHECK(hr == kWicOverflow && src_y.calls == 0 && !src_y.bad_rect,
                  "H90-AV-02: Y+Height>INT_MAX+1 hr=0x%08lx calls=%u (want 0x80070216)",
                  (unsigned long)hr, src_y.calls);
            conv->lpVtbl->Release(conv);
        }
        /* r.X + r.Width > INT_MAX + 1 */
        MockWicSrc src_x = { { &kMockWicVtbl }, 1, 0x80020000u, 1u, kPF_8bppGray, 0, 0, 0 };
        conv = NULL;
        hr = pCreateConv(fac, &conv);
        if (SUCCEEDED(hr) && conv) {
            hr = conv->lpVtbl->Initialize(conv, &src_x.iface, &kPF_24bppBGR, 0, NULL, 0.0, 0);
            CHECK(SUCCEEDED(hr), "H90-AV-02: Initialize(overflow X) hr=0x%08lx", (unsigned long)hr);
            UINT stride = 0x20000u * 3u;
            WICRect_ rc = { 0x7FFF0000, 0, 0x20000, 1 };
            BYTE dummy[16] = { 0 };
            hr = conv->lpVtbl->CopyPixels(conv, &rc, stride, stride, dummy);
            CHECK(hr == kWicOverflow && src_x.calls == 0 && !src_x.bad_rect,
                  "H90-AV-02: X+Width>INT_MAX+1 hr=0x%08lx calls=%u (want 0x80070216)",
                  (unsigned long)hr, src_x.calls);
            conv->lpVtbl->Release(conv);
        }
    }

    ((IWICBitmapSource_t *)fac)->lpVtbl->Release((IWICBitmapSource_t *)fac);
}

/* ============================================================================
 * 2. H90-AV-03: XAudio2 FXReverb, FXEq (FxXapo), VolumeMeter clamped step & pokes
 * ============================================================================ */
typedef struct {
    WORD wFormatTag, nChannels;
    DWORD nSamplesPerSec, nAvgBytesPerSec;
    WORD nBlockAlign, wBitsPerSample, cbSize;
} WFX_;

typedef struct { const WFX_ *pFormat; UINT32 MaxFrameCount; } XAPO_LOCK_PARAM_;
typedef struct { void *pBuffer; int BufferFlags; UINT32 ValidFrameCount; } XAPO_PROC_PARAM_;

typedef struct IXAPO_t IXAPO_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXAPO_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IXAPO_t *);
    ULONG   (WINAPI *Release)(IXAPO_t *);
    HRESULT (WINAPI *GetRegistrationProperties)(IXAPO_t *, void **);
    HRESULT (WINAPI *IsInputFormatSupported)(IXAPO_t *, const WFX_ *, const WFX_ *, WFX_ **);
    HRESULT (WINAPI *IsOutputFormatSupported)(IXAPO_t *, const WFX_ *, const WFX_ *, WFX_ **);
    HRESULT (WINAPI *Initialize)(IXAPO_t *, const void *, UINT32);
    void    (WINAPI *Reset)(IXAPO_t *);
    HRESULT (WINAPI *LockForProcess)(IXAPO_t *, UINT32, const XAPO_LOCK_PARAM_ *, UINT32, const XAPO_LOCK_PARAM_ *);
    void    (WINAPI *UnlockForProcess)(IXAPO_t *);
    void    (WINAPI *Process)(IXAPO_t *, UINT32, const XAPO_PROC_PARAM_ *, UINT32, XAPO_PROC_PARAM_ *, BOOL);
    UINT32  (WINAPI *CalcInputFrames)(IXAPO_t *, UINT32);
    UINT32  (WINAPI *CalcOutputFrames)(IXAPO_t *, UINT32);
} IXAPOVtbl_;
struct IXAPO_t { const IXAPOVtbl_ *lpVtbl; };

typedef struct IXAPOParams_t IXAPOParams_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXAPOParams_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IXAPOParams_t *);
    ULONG   (WINAPI *Release)(IXAPOParams_t *);
    void    (WINAPI *SetParameters)(IXAPOParams_t *, const void *, UINT32);
    void    (WINAPI *GetParameters)(IXAPOParams_t *, void *, UINT32);
} IXAPOParamsVtbl_;
struct IXAPOParams_t { const IXAPOParamsVtbl_ *lpVtbl; };

static const GUID kIID_IXAPO       = { 0xA410B984, 0x9839, 0x4819, { 0xA0, 0xBE, 0x28, 0x56, 0xAE, 0x6B, 0x3A, 0xDB } };
static const GUID kIID_IXAPOParams = { 0x26D95C66, 0x80F2, 0x499A, { 0xAD, 0x54, 0x5A, 0xE7, 0xF0, 0x1C, 0x6D, 0x98 } };
static const GUID kCLSID_FXEQ      = { 0xF5E01117, 0xD6C4, 0x485A, { 0xA3, 0xF5, 0x69, 0x51, 0x96, 0xF3, 0xDB, 0xFA } };
static const GUID kCLSID_FXReverb  = { 0x7D9ACA56, 0xCB68, 0x4807, { 0xB6, 0x32, 0xB1, 0x37, 0x35, 0x2E, 0x85, 0x96 } };

typedef struct {
    float f0, g0, b0, f1, g1, b1, f2, g2, b2, f3, g3, b3;
} FXEQ_PARAMS_;

static void exercise_xapo(IXAPO_t *xapo, const char *name)
{
    WFX_ fmt = { 3 /* IEEE_FLOAT */, 2, 48000, 48000 * 8, 8, 32, 0 };
    XAPO_LOCK_PARAM_ lp = { &fmt, 512 };
    HRESULT hr = xapo->lpVtbl->LockForProcess(xapo, 1, &lp, 1, &lp);
    CHECK(hr == S_OK, "H90-AV-03: %s LockForProcess hr=0x%08lx", name, (unsigned long)hr);
    if (hr != S_OK) return;

    /* Allocate 2 pages + guard page right after so any OOB read/write past frame n faults */
    BYTE *in_mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *out_mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(in_mem && out_mem, "H90-AV-03: %s VirtualAlloc", name);
    if (in_mem && out_mem) {
        DWORD oldp = 0;
        VirtualProtect(in_mem + 4096, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(out_mem + 4096, 4096, PAGE_NOACCESS, &oldp);

        const UINT32 counts[] = { 1, 7, 127, 128, 129, 257 };
        for (size_t ci = 0; ci < sizeof(counts) / sizeof(counts[0]); ci++) {
            UINT32 n = counts[ci];
            size_t bytes = (size_t)n * 2u * sizeof(float);
            /* Place buffers flush against the NOACCESS guard page */
            float *ibuf = (float *)(in_mem + 4096 - bytes);
            float *obuf = (float *)(out_mem + 4096 - bytes);
            for (UINT32 i = 0; i < n * 2u; i++) {
                ibuf[i] = 0.25f * sinf((float)i * 0.1f);
                obuf[i] = 0.0f;
            }
            XAPO_PROC_PARAM_ ip = { ibuf, 1 /* VALID */, n };
            XAPO_PROC_PARAM_ op = { obuf, 0, 0 };
            XMM_BEGIN();
            xapo->lpVtbl->Process(xapo, 1, &ip, 1, &op, TRUE);
            XMM_END(name);
            CHECK(op.ValidFrameCount == n && op.BufferFlags == 1,
                  "H90-AV-03: %s Process(n=%u) out vfc=%u flags=%d", name, n, op.ValidFrameCount, op.BufferFlags);
            int finite_ok = 1;
            for (UINT32 i = 0; i < n * 2u; i++) {
                if (!isfinite(obuf[i])) { finite_ok = 0; break; }
            }
            CHECK(finite_ok, "H90-AV-03: %s Process(n=%u) produced non-finite sample", name, n);
        }

        /* Read-only / noaccess out descriptor must fail cleanly without crashing */
        XAPO_PROC_PARAM_ ip = { in_mem, 1, 16 };
        xapo->lpVtbl->Process(xapo, 1, &ip, 1, (XAPO_PROC_PARAM_ *)g_ro_page, TRUE);
        xapo->lpVtbl->Process(xapo, 1, &ip, 1, (XAPO_PROC_PARAM_ *)g_noaccess, TRUE);
        xapo->lpVtbl->Process(xapo, 1, (const XAPO_PROC_PARAM_ *)g_noaccess, 1, &ip, TRUE);
        VirtualFree(in_mem, 0, MEM_RELEASE);
        VirtualFree(out_mem, 0, MEM_RELEASE);
    }
    xapo->lpVtbl->UnlockForProcess(xapo);
}

static void test_h90_av03_xaudio2_fx(void)
{
    HMODULE hXa = LoadLibraryA("xaudio2_9.dll");
    CHECK(hXa != NULL, "H90-AV-03: load xaudio2_9.dll");
    if (!hXa) return;
    typedef HRESULT (__cdecl *create_fx_t)(const GUID *, void **, const void *, UINT32);
    typedef HRESULT (WINAPI *create_reverb_t)(void **);
    typedef HRESULT (WINAPI *create_vm_t)(void **);
    create_fx_t pCreateFX = (create_fx_t)(void *)GetProcAddress(hXa, "CreateFX");
    create_reverb_t pCreateReverb = (create_reverb_t)(void *)GetProcAddress(hXa, "CreateAudioReverb");
    create_vm_t pCreateVM = (create_vm_t)(void *)GetProcAddress(hXa, "CreateAudioVolumeMeter");
    CHECK(pCreateFX && pCreateReverb && pCreateVM, "H90-AV-03: XAudio2 FX exports");
    if (!pCreateFX || !pCreateReverb || !pCreateVM) return;

    /* 2a. AudioReverb (FXReverb::Process + render_buf) */
    void *unk = NULL;
    if (SUCCEEDED(pCreateReverb(&unk)) && unk) {
        IXAPO_t *xapo = NULL;
        HRESULT hr = ((IXAPO_t *)unk)->lpVtbl->QueryInterface((IXAPO_t *)unk, &kIID_IXAPO, (void **)&xapo);
        CHECK(hr == S_OK && xapo, "H90-AV-03: AudioReverb QI IXAPO");
        if (xapo) { exercise_xapo(xapo, "AudioReverb"); xapo->lpVtbl->Release(xapo); }
        ((IXAPO_t *)unk)->lpVtbl->Release((IXAPO_t *)unk);
    }

    /* 2b. FXReverbFx + FXEQ (FxXapo::Process non-idle path) */
    unk = NULL;
    if (SUCCEEDED(pCreateFX(&kCLSID_FXEQ, &unk, NULL, 0)) && unk) {
        IXAPO_t *xapo = NULL;
        IXAPOParams_t *params = NULL;
        ((IXAPO_t *)unk)->lpVtbl->QueryInterface((IXAPO_t *)unk, &kIID_IXAPO, (void **)&xapo);
        ((IXAPO_t *)unk)->lpVtbl->QueryInterface((IXAPO_t *)unk, &kIID_IXAPOParams, (void **)&params);
        if (params) {
            /* Non-unity gain so FXEq::idle() returns false and runs the chunked loop */
            FXEQ_PARAMS_ eq = { 100.0f, 2.0f, 1.0f, 800.0f, 0.5f, 1.0f, 2000.0f, 1.5f, 1.0f, 10000.0f, 1.0f, 1.0f };
            params->lpVtbl->SetParameters(params, &eq, sizeof(eq));
            params->lpVtbl->Release(params);
        }
        if (xapo) { exercise_xapo(xapo, "FXEQ"); xapo->lpVtbl->Release(xapo); }
        ((IXAPO_t *)unk)->lpVtbl->Release((IXAPO_t *)unk);
    }

    /* 2c. VolumeMeter (sibling out-> pokes) */
    unk = NULL;
    if (SUCCEEDED(pCreateVM(&unk)) && unk) {
        IXAPO_t *xapo = NULL;
        ((IXAPO_t *)unk)->lpVtbl->QueryInterface((IXAPO_t *)unk, &kIID_IXAPO, (void **)&xapo);
        if (xapo) { exercise_xapo(xapo, "VolumeMeter"); xapo->lpVtbl->Release(xapo); }
        ((IXAPO_t *)unk)->lpVtbl->Release((IXAPO_t *)unk);
    }
}

/* ============================================================================
 * 3. H90-AV-05: NDR server_call msg->Buffer / msg->BufferLength TOCTOU
 * ============================================================================ */
typedef struct {
    GUID SyntaxGUID;
    struct { USHORT MajorVersion, MinorVersion; } SyntaxVersion;
} RPC_SYNTAX_ID_;

typedef struct {
    void *Handle;
    ULONG DataRepresentation;
    void *Buffer;
    unsigned BufferLength, ProcNum;
    RPC_SYNTAX_ID_ *TransferSyntax;
    void *RpcInterfaceInformation, *ReservedForRuntime, *ManagerEpv, *ImportContext;
    ULONG RpcFlags;
} RPC_MSG_;

typedef void (WINAPI *RPC_DISP_FN_)(RPC_MSG_ *);
typedef struct { unsigned DispatchTableCount; RPC_DISP_FN_ *DispatchTable; LONG_PTR Reserved; } RPC_DISP_TBL_;
typedef struct {
    unsigned Length;
    RPC_SYNTAX_ID_ InterfaceId, TransferSyntax;
    RPC_DISP_TBL_ *DispatchTable;
    unsigned RpcProtseqEndpointCount;
    void *RpcProtseqEndpoint;
    void *DefaultManagerEpv;
    const void *InterpreterInfo;
    unsigned Flags;
} RPC_SRV_IF_;

typedef struct {
    void *RpcInterfaceInformation;
    void *(WINAPI *pfnAllocate)(size_t);
    void (WINAPI *pfnFree)(void *);
    void *IMPLICIT_HANDLE_INFO;
    void *apfnNdrRundownRoutines;
    void *aGenericBindingRoutinePairs;
    void *apfnExprEval;
    void *aXmitQuintuple;
    const unsigned char *pFormatTypes;
    int fCheckBounds;
    ULONG Version;
    void *pMallocFreeStruct;
    long MIDLVersion;
    void *CommFaultOffsets;
    void *aUserMarshalQuadruple;
    void *NotifyRoutineTable;
    ULONG_PTR mFlags;
    void *CsRoutineTables;
    void *ProxyServerInfo;
    void *pExprInfo;
} MIDL_STUB_DESC_;

typedef struct {
    const MIDL_STUB_DESC_ *pStubDesc;
    void **DispatchTable;
    const unsigned char *ProcString;
    const unsigned short *FmtStringOffset;
    void *ThunkTable;
    void *pTransferSyntax;
    ULONG_PTR nCount;
    void *pSyntaxInfo;
} MIDL_SERVER_INFO_;

static void *(WINAPI *g_ndr_alloc_impl)(size_t) = NULL;
static void *WINAPI ndr_test_alloc(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n ? n : 1); }
static void WINAPI ndr_test_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

static volatile LONG g_ndr_srv_hits = 0;
static LONG WINAPI ndr_add_one(LONG x)
{
    InterlockedIncrement(&g_ndr_srv_hits);
    return x + 1;
}

typedef void (WINAPI *ndr_srv2_t)(RPC_MSG_ *);
static ndr_srv2_t g_pNdrServerCall2 = NULL;

static void call_ndr_srv2_thunk(void *arg) { g_pNdrServerCall2((RPC_MSG_ *)arg); }

typedef struct {
    RPC_MSG_ *msg;
    void *good_buf;
    void *bad_buf;
    volatile LONG stop;
} NdrRaceCtx;

static DWORD WINAPI ndr_toctou_thread(void *arg)
{
    NdrRaceCtx *rc = (NdrRaceCtx *)arg;
    unsigned flip = 0;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        if (++flip & 1u) {
            rc->msg->Buffer = rc->bad_buf;
            rc->msg->BufferLength = 0x10000000u;
        } else {
            rc->msg->Buffer = rc->good_buf;
            rc->msg->BufferLength = 4u;
        }
    }
    return 0;
}

static void test_h90_av05_ndr(void)
{
    (void)g_ndr_alloc_impl;
    HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hRpc != NULL, "H90-AV-05: load rpcrt4.dll");
    if (!hRpc) return;
    g_pNdrServerCall2 = (ndr_srv2_t)(void *)GetProcAddress(hRpc, "NdrServerCall2");
    CHECK(g_pNdrServerCall2 != NULL, "H90-AV-05: NdrServerCall2 export");
    if (!g_pNdrServerCall2) return;

    /* /Oicf proc 0: LONG ndr_add_one([in] LONG x) */
    const unsigned short psize = (unsigned short)sizeof(void *);
    unsigned char proc_fmt[24];
    memset(proc_fmt, 0, sizeof(proc_fmt));
    proc_fmt[0] = 0x33; /* FC_AUTO_HANDLE */
    proc_fmt[1] = 0x00;
    proc_fmt[4] = (unsigned char)(psize * 2u); /* stack size */
    proc_fmt[10] = 0x04; /* Oi2: HasReturn */
    proc_fmt[11] = 2;    /* nparams: x + return */
    /* param 0: [in] LONG at offset 0 */
    proc_fmt[12] = 0x48; proc_fmt[13] = 0x00;
    proc_fmt[14] = 0x00; proc_fmt[15] = 0x00;
    proc_fmt[16] = 0x08; proc_fmt[17] = 0x00; /* FC_LONG */
    /* param 1: [out, return] LONG at offset psize */
    proc_fmt[18] = 0x70; proc_fmt[19] = 0x00; /* P_OUT|P_RETURN|P_BASE */
    proc_fmt[20] = (unsigned char)psize; proc_fmt[21] = 0x00;
    proc_fmt[22] = 0x08; proc_fmt[23] = 0x00; /* FC_LONG */

    static const unsigned char type_fmt[] = { 0x5b };
    static const unsigned short fmt_offs[1] = { 0 };
    void *srv_routines[1] = { (void *)ndr_add_one };

    MIDL_STUB_DESC_ desc;
    memset(&desc, 0, sizeof(desc));
    desc.pfnAllocate = ndr_test_alloc;
    desc.pfnFree = ndr_test_free;
    desc.Version = 0x50002;
    desc.pFormatTypes = type_fmt;

    MIDL_SERVER_INFO_ sinfo;
    memset(&sinfo, 0, sizeof(sinfo));
    sinfo.pStubDesc = &desc;
    sinfo.DispatchTable = srv_routines;
    sinfo.ProcString = proc_fmt;
    sinfo.FmtStringOffset = fmt_offs;

    RPC_DISP_FN_ disp_fns[1] = { g_pNdrServerCall2 };
    RPC_DISP_TBL_ disp_tbl = { 1, disp_fns, 0 };
    RPC_SRV_IF_ srv_if;
    memset(&srv_if, 0, sizeof(srv_if));
    srv_if.Length = sizeof(srv_if);
    srv_if.DispatchTable = &disp_tbl;
    srv_if.InterpreterInfo = &sinfo;

    __attribute__((aligned(8))) uint64_t wire_in = 41u;
    /* 3a. Valid aligned call */
    {
        RPC_MSG_ msg;
        memset(&msg, 0, sizeof(msg));
        msg.Buffer = &wire_in;
        msg.BufferLength = 4;
        msg.DataRepresentation = 0x10;
        msg.RpcInterfaceInformation = &srv_if;
        g_ndr_srv_hits = 0;
        DWORD code = 0;
        int raised = run_guarded(call_ndr_srv2_thunk, &msg, &code);
        CHECK(!raised && g_ndr_srv_hits == 1 && msg.Buffer && msg.BufferLength == 4 && *(LONG *)msg.Buffer == 42,
              "H90-AV-05: valid NdrServerCall2 raised=%d code=0x%lx hits=%ld", raised, (unsigned long)code, (long)g_ndr_srv_hits);
    }

    /* 3b. Unmapped msg->Buffer -> clean RPC_X_BAD_STUB_DATA (1783) */
    {
        RPC_MSG_ msg;
        memset(&msg, 0, sizeof(msg));
        msg.Buffer = g_noaccess;
        msg.BufferLength = 4;
        msg.DataRepresentation = 0x10;
        msg.RpcInterfaceInformation = &srv_if;
        DWORD code = 0;
        int raised = run_guarded(call_ndr_srv2_thunk, &msg, &code);
        CHECK(raised && code == 1783u /* RPC_X_BAD_STUB_DATA */,
              "H90-AV-05: unmapped msg->Buffer raised=%d code=%lu (want 1783)", raised, (unsigned long)code);
    }

    /* 3c. Misaligned msg->Buffer -> clean RPC_S_INTERNAL_ERROR (1766) */
    {
        BYTE raw[16] = { 0 };
        RPC_MSG_ msg;
        memset(&msg, 0, sizeof(msg));
        msg.Buffer = (void *)(((uintptr_t)raw & ~(uintptr_t)7) + 1);
        msg.BufferLength = 4;
        msg.DataRepresentation = 0x10;
        msg.RpcInterfaceInformation = &srv_if;
        DWORD code = 0;
        int raised = run_guarded(call_ndr_srv2_thunk, &msg, &code);
        CHECK(raised && code == 1766u /* RPC_S_INTERNAL_ERROR */,
              "H90-AV-05: misaligned msg->Buffer raised=%d code=%lu (want 1766)", raised, (unsigned long)code);
    }

    /* 3d. Concurrent TOCTOU race flipping msg->Buffer and msg->BufferLength */
    {
        RPC_MSG_ msg;
        memset(&msg, 0, sizeof(msg));
        msg.Buffer = &wire_in;
        msg.BufferLength = 4;
        msg.DataRepresentation = 0x10;
        msg.RpcInterfaceInformation = &srv_if;
        NdrRaceCtx rc = { &msg, &wire_in, g_noaccess, 0 };
        HANDLE th = CreateThread(NULL, 0, ndr_toctou_thread, &rc, 0, NULL);
        CHECK(th != NULL, "H90-AV-05: CreateThread");
        if (th) {
            int ok_cnt = 0, bad_cnt = 0, unexpected = 0;
            for (int i = 0; i < 400; i++) {
                DWORD code = 0;
                int raised = run_guarded(call_ndr_srv2_thunk, &msg, &code);
                if (!raised) ok_cnt++;
                else if (code == 1783u || code == 1766u) bad_cnt++;
                else unexpected++;
            }
            InterlockedExchange(&rc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(unexpected == 0 && (ok_cnt + bad_cnt) == 400,
                  "H90-AV-05: TOCTOU race ok=%d bad=%d unexpected=%d", ok_cnt, bad_cnt, unexpected);
        }
    }
}

/* ============================================================================
 * 4. H90-AV-06: MFValidateMediaTypeSize probed reads on all 6 format types
 * ============================================================================ */
static const GUID kFMT_WaveFormatEx  = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kFMT_VideoInfo     = { 0x05589f80, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kFMT_VideoInfo2    = { 0xf72a76a0, 0xeb0a, 0x11d0, { 0xac, 0xe4, 0x00, 0x00, 0xc0, 0xcc, 0x16, 0xba } };
static const GUID kFMT_MPEGVideo     = { 0x05589f82, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kFMT_MPEG2Video    = { 0xe06d80e3, 0xdb46, 0x11cf, { 0xb4, 0xd1, 0x00, 0x80, 0x5f, 0x6c, 0xbb, 0xea } };
static const GUID kFMT_MFVideoFormat = { 0xaed4ab2d, 0x7326, 0x43cb, { 0x94, 0x64, 0xc8, 0x79, 0xca, 0xb9, 0xc4, 0x3d } };

static void test_h90_av06_mfformat(void)
{
    HMODULE hMf = LoadLibraryA("mfplat.dll");
    CHECK(hMf != NULL, "H90-AV-06: load mfplat.dll");
    if (!hMf) return;
    typedef HRESULT (WINAPI *val_sz_t)(GUID, BYTE *, UINT32);
    val_sz_t pVal = (val_sz_t)(void *)GetProcAddress(hMf, "MFValidateMediaTypeSize");
    CHECK(pVal != NULL, "H90-AV-06: MFValidateMediaTypeSize export");
    if (!pVal) return;

    const GUID fmts[6] = {
        kFMT_WaveFormatEx, kFMT_VideoInfo, kFMT_VideoInfo2,
        kFMT_MPEGVideo, kFMT_MPEG2Video, kFMT_MFVideoFormat
    };
    BYTE *wrap_ptr = (BYTE *)(uintptr_t)(~(uintptr_t)0 - 7u);
    for (int i = 0; i < 6; i++) {
        XMM_BEGIN();
        HRESULT hr1 = pVal(fmts[i], (BYTE *)g_noaccess, 512);
        XMM_END("H90-AV-06: MFValidateMediaTypeSize noaccess");
        CHECK(hr1 == E_POINTER, "H90-AV-06: fmt[%d] noaccess hr=0x%08lx (want E_POINTER)", i, (unsigned long)hr1);

        HRESULT hr2 = pVal(fmts[i], wrap_ptr, 512);
        CHECK(hr2 == E_POINTER, "H90-AV-06: fmt[%d] wrap_ptr hr=0x%08lx (want E_POINTER)", i, (unsigned long)hr2);
    }

    /* Split page: first 16 bytes readable (non-PCM tag=3), byte 16 on NOACCESS page -> E_POINTER */
    BYTE *split = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (split) {
        DWORD oldp = 0;
        VirtualProtect(split + 4096, 4096, PAGE_NOACCESS, &oldp);
        BYTE *wfx_edge = split + 4096 - 16;
        memset(wfx_edge, 0, 16);
        *(WORD *)wfx_edge = 3; /* IEEE_FLOAT -> reads cbSize at offset 16 */
        HRESULT hr = pVal(kFMT_WaveFormatEx, wfx_edge, 18);
        CHECK(hr == E_POINTER, "H90-AV-06: split-page WaveFormatEx hr=0x%08lx (want E_POINTER)", (unsigned long)hr);

        /* Valid 16-byte PCM right at page end succeeds */
        *(WORD *)wfx_edge = 1; /* WAVE_FORMAT_PCM */
        hr = pVal(kFMT_WaveFormatEx, wfx_edge, 16);
        CHECK(hr == S_OK, "H90-AV-06: valid PCM at page end hr=0x%08lx (want S_OK)", (unsigned long)hr);
        VirtualFree(split, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 5. H90-AV-12: perflib PerfAddCounters / PerfDeleteCounters fault-safe copies
 * ============================================================================ */
typedef struct {
    GUID  CounterSetGuid;
    ULONG Status;
    ULONG Size;
    ULONG CounterId;
    ULONG InstanceId;
    ULONG Index;
    ULONG Reserved;
} PERF_COUNTER_ID_;

typedef struct {
    void *page;
    volatile LONG stop;
} ProtRaceCtx;

static DWORD WINAPI prot_flip_thread(void *arg)
{
    ProtRaceCtx *ctx = (ProtRaceCtx *)arg;
    unsigned flip = 0;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        DWORD np = (++flip & 1u) ? PAGE_READONLY : PAGE_READWRITE;
        VirtualProtect(ctx->page, 4096, np, &oldp);
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h90_av12_perflib(void)
{
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hAdv != NULL, "H90-AV-12: load advapi32.dll");
    if (!hAdv) return;
    typedef ULONG (WINAPI *open_q_t)(LPCWSTR, HANDLE *);
    typedef ULONG (WINAPI *close_q_t)(HANDLE);
    typedef ULONG (WINAPI *add_del_t)(HANDLE, PERF_COUNTER_ID_ *, DWORD);
    typedef ULONG (WINAPI *start_prov_t)(const GUID *, void *, HANDLE *);
    typedef ULONG (WINAPI *stop_prov_t)(HANDLE);
    typedef ULONG (WINAPI *set_cs_t)(HANDLE, void *, ULONG);
    open_q_t     pOpen  = (open_q_t)(void *)GetProcAddress(hAdv, "PerfOpenQueryHandle");
    close_q_t    pClose = (close_q_t)(void *)GetProcAddress(hAdv, "PerfCloseQueryHandle");
    add_del_t    pAdd   = (add_del_t)(void *)GetProcAddress(hAdv, "PerfAddCounters");
    add_del_t    pDel   = (add_del_t)(void *)GetProcAddress(hAdv, "PerfDeleteCounters");
    start_prov_t pStart = (start_prov_t)(void *)GetProcAddress(hAdv, "PerfStartProvider");
    stop_prov_t  pStop  = (stop_prov_t)(void *)GetProcAddress(hAdv, "PerfStopProvider");
    set_cs_t     pSetCs = (set_cs_t)(void *)GetProcAddress(hAdv, "PerfSetCounterSetInfo");
    CHECK(pOpen && pClose && pAdd && pDel && pStart && pStop && pSetCs, "H90-AV-12: Perflib exports");
    if (!pOpen || !pClose || !pAdd || !pDel || !pStart || !pStop || !pSetCs) return;

    /* Register a real counterset so PerfAddCounters / PerfDeleteCounters actually mutate q->items */
    static const GUID kProvGuid = { 0x90a11201, 0x1440, 0x4b90, { 0x90, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } };
    static const GUID kSetGuid  = { 0x90a11202, 0x1440, 0x4b90, { 0x90, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 } };
    typedef struct {
        GUID  CounterSetGuid, ProviderGuid;
        ULONG NumCounters, InstanceType;
    } PERF_CS_INFO_;
    typedef struct {
        ULONG CounterId, Type;
        ULONGLONG Attrib;
        ULONG Size, DetailLevel;
        LONG  Scale;
        ULONG Offset;
    } PERF_C_INFO_;
    struct {
        PERF_CS_INFO_ cs;
        PERF_C_INFO_  c0;
    } tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.cs.CounterSetGuid = kSetGuid;
    tmpl.cs.ProviderGuid = kProvGuid;
    tmpl.cs.NumCounters = 1;
    tmpl.cs.InstanceType = 0; /* single instance */
    tmpl.c0.CounterId = 1;
    tmpl.c0.Type = 0x00010000u; /* PERF_COUNTER_RAWCOUNT */
    tmpl.c0.Attrib = 1;
    tmpl.c0.Size = 4;
    tmpl.c0.DetailLevel = 100;
    HANDLE hProv = NULL;
    CHECK(pStart(&kProvGuid, NULL, &hProv) == ERROR_SUCCESS && hProv != NULL, "H90-AV-12: PerfStartProvider");
    if (hProv) CHECK(pSetCs(hProv, &tmpl, sizeof(tmpl)) == ERROR_SUCCESS, "H90-AV-12: PerfSetCounterSetInfo");

    HANDLE hq = NULL;
    ULONG st = pOpen(NULL, &hq);
    CHECK(st == ERROR_SUCCESS && hq != NULL, "H90-AV-12: PerfOpenQueryHandle st=%lu", (unsigned long)st);
    if (st != ERROR_SUCCESS || !hq) { if (hProv) pStop(hProv); return; }

    /* Bad/RO pointers */
    CHECK(pAdd(hq, (PERF_COUNTER_ID_ *)g_noaccess, sizeof(PERF_COUNTER_ID_)) == ERROR_INVALID_PARAMETER,
          "H90-AV-12: PerfAddCounters noaccess");
    CHECK(pAdd(hq, (PERF_COUNTER_ID_ *)g_ro_page, sizeof(PERF_COUNTER_ID_)) == ERROR_INVALID_PARAMETER,
          "H90-AV-12: PerfAddCounters ro_page");
    CHECK(pDel(hq, (PERF_COUNTER_ID_ *)g_noaccess, sizeof(PERF_COUNTER_ID_)) == ERROR_INVALID_PARAMETER,
          "H90-AV-12: PerfDeleteCounters noaccess");
    CHECK(pDel(hq, (PERF_COUNTER_ID_ *)g_ro_page, sizeof(PERF_COUNTER_ID_)) == ERROR_INVALID_PARAMETER,
          "H90-AV-12: PerfDeleteCounters ro_page");

    /* Normal call + XMM6-15 + concurrent VirtualProtect race with live counterset mutation & rollback */
    PERF_COUNTER_ID_ *buf = (PERF_COUNTER_ID_ *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "H90-AV-12: VirtualAlloc");
    if (buf) {
        memset(buf, 0, sizeof(*buf));
        buf->CounterSetGuid = kSetGuid;
        buf->Size = sizeof(*buf);
        buf->CounterId = 1;
        {
            XMM_BEGIN();
            st = pAdd(hq, buf, sizeof(*buf));
            XMM_END("H90-AV-12: PerfAddCounters");
        }
        CHECK(st == ERROR_SUCCESS && buf->Status == ERROR_SUCCESS,
              "H90-AV-12: PerfAddCounters valid st=%lu entry=%lu", (unsigned long)st, (unsigned long)buf->Status);

        {
            XMM_BEGIN();
            st = pDel(hq, buf, sizeof(*buf));
            XMM_END("H90-AV-12: PerfDeleteCounters");
        }
        CHECK(st == ERROR_SUCCESS && buf->Status == ERROR_SUCCESS,
              "H90-AV-12: PerfDeleteCounters valid st=%lu entry=%lu", (unsigned long)st, (unsigned long)buf->Status);

        ProtRaceCtx ctx = { buf, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &ctx, 0, NULL);
        if (th) {
            int unexpected = 0;
            for (int i = 0; i < 600; i++) {
                ULONG r1 = pAdd(hq, buf, sizeof(*buf));
                ULONG r2 = pDel(hq, buf, sizeof(*buf));
                if (r1 != ERROR_SUCCESS && r1 != ERROR_INVALID_PARAMETER && r1 != ERROR_NOACCESS) unexpected++;
                if (r2 != ERROR_SUCCESS && r2 != ERROR_INVALID_PARAMETER && r2 != ERROR_NOACCESS) unexpected++;
            }
            InterlockedExchange(&ctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(unexpected == 0, "H90-AV-12: concurrent VirtualProtect race unexpected=%d", unexpected);

            /* Verify query stays clean & consistent after race: clean delete then clean add/delete */
            DWORD oldp = 0;
            VirtualProtect(buf, 4096, PAGE_READWRITE, &oldp);
            pDel(hq, buf, sizeof(*buf));
            CHECK(pAdd(hq, buf, sizeof(*buf)) == ERROR_SUCCESS && buf->Status == ERROR_SUCCESS,
                  "H90-AV-12: post-race clean add status=%lu", (unsigned long)buf->Status);
            CHECK(pDel(hq, buf, sizeof(*buf)) == ERROR_SUCCESS && buf->Status == ERROR_SUCCESS,
                  "H90-AV-12: post-race clean del status=%lu", (unsigned long)buf->Status);
        }
        VirtualFree(buf, 0, MEM_RELEASE);
    }
    pClose(hq);
    if (hProv) pStop(hProv);
}

/* ============================================================================
 * 6. H90-AV-13: BluetoothAuthenticateDevice{,Ex} & siblings tt_peek_u32
 * ============================================================================ */
typedef struct {
    DWORD dwSize;
    DWORD pad0;
    uint64_t Address;
    ULONG ulClassofDevice;
    BOOL  fConnected;
    BOOL  fRemembered;
    BOOL  fAuthenticated;
    SYSTEMTIME stLastSeen;
    SYSTEMTIME stLastUsed;
    WCHAR szName[248];
} BTH_DEV_INFO_;

static DWORD WINAPI bth_noaccess_flip_thread(void *arg)
{
    ProtRaceCtx *ctx = (ProtRaceCtx *)arg;
    unsigned flip = 0;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        DWORD np = (++flip & 1u) ? PAGE_NOACCESS : PAGE_READWRITE;
        VirtualProtect(ctx->page, 4096, np, &oldp);
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h90_av13_bluetooth(void)
{
    HMODULE hBth = LoadLibraryA("bthprops.cpl");
    CHECK(hBth != NULL, "H90-AV-13: load bthprops.cpl");
    if (!hBth) return;
    typedef DWORD (WINAPI *auth_t)(HWND, HANDLE, BTH_DEV_INFO_ *, WCHAR *, ULONG);
    typedef DWORD (WINAPI *auth_ex_t)(HWND, HANDLE, BTH_DEV_INFO_ *, void *, DWORD);
    typedef DWORD (WINAPI *upd_t)(const BTH_DEV_INFO_ *);
    typedef DWORD (WINAPI *send_resp_t)(HANDLE, const BTH_DEV_INFO_ *, WCHAR *);
    typedef BOOL  (WINAPI *disp_t)(HWND, BTH_DEV_INFO_ *);
    auth_t      pAuth     = (auth_t)(void *)GetProcAddress(hBth, "BluetoothAuthenticateDevice");
    auth_ex_t   pAuthEx   = (auth_ex_t)(void *)GetProcAddress(hBth, "BluetoothAuthenticateDeviceEx");
    upd_t       pUpd      = (upd_t)(void *)GetProcAddress(hBth, "BluetoothUpdateDeviceRecord");
    send_resp_t pSendResp = (send_resp_t)(void *)GetProcAddress(hBth, "BluetoothSendAuthenticationResponse");
    disp_t      pDisp     = (disp_t)(void *)GetProcAddress(hBth, "BluetoothDisplayDeviceProperties");
    CHECK(pAuth && pAuthEx && pUpd && pSendResp && pDisp, "H90-AV-13: bthprops exports");
    if (!pAuth || !pAuthEx || !pUpd || !pSendResp || !pDisp) return;

    BTH_DEV_INFO_ *di = (BTH_DEV_INFO_ *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(di != NULL, "H90-AV-13: VirtualAlloc");
    if (!di) return;
    memset(di, 0, sizeof(*di));
    di->dwSize = sizeof(*di);

    XMM_BEGIN();
    DWORD r1 = pAuth(NULL, NULL, di, NULL, 0);
    DWORD r2 = pAuthEx(NULL, NULL, di, NULL, 0);
    XMM_END("H90-AV-13: BluetoothAuthenticateDevice{,Ex}");
    CHECK(r1 == ERROR_CANCELLED && r2 == ERROR_CANCELLED,
          "H90-AV-13: valid dwSize r1=%lu r2=%lu (want ERROR_CANCELLED=%lu)",
          (unsigned long)r1, (unsigned long)r2, (unsigned long)ERROR_CANCELLED);
    CHECK(pUpd(di) == ERROR_NOT_FOUND, "H90-AV-13: UpdateDeviceRecord valid");
    CHECK(pSendResp(NULL, di, NULL) == ERROR_NOT_FOUND, "H90-AV-13: SendAuthResponse valid");
    CHECK(!pDisp(NULL, di) && GetLastError() == ERROR_CANCELLED, "H90-AV-13: DisplayDeviceProperties valid");

    /* Invalid dwSize / NULL / noaccess */
    di->dwSize = 4;
    CHECK(pAuth(NULL, NULL, di, NULL, 0) == ERROR_INVALID_PARAMETER, "H90-AV-13: bad dwSize Auth");
    CHECK(pAuthEx(NULL, NULL, di, NULL, 0) == ERROR_INVALID_PARAMETER, "H90-AV-13: bad dwSize AuthEx");
    CHECK(pAuth(NULL, NULL, (BTH_DEV_INFO_ *)g_noaccess, NULL, 0) == ERROR_INVALID_PARAMETER, "H90-AV-13: noaccess Auth");
    CHECK(pAuthEx(NULL, NULL, (BTH_DEV_INFO_ *)g_noaccess, NULL, 0) == ERROR_INVALID_PARAMETER, "H90-AV-13: noaccess AuthEx");
    CHECK(pAuth(NULL, NULL, NULL, NULL, 0) == ERROR_INVALID_PARAMETER, "H90-AV-13: NULL Auth");

    /* Concurrent PAGE_NOACCESS TOCTOU race */
    di->dwSize = sizeof(*di);
    ProtRaceCtx ctx = { di, 0 };
    HANDLE th = CreateThread(NULL, 0, bth_noaccess_flip_thread, &ctx, 0, NULL);
    if (th) {
        int unexpected = 0;
        for (int i = 0; i < 400; i++) {
            DWORD a = pAuth(NULL, NULL, di, NULL, 0);
            DWORD b = pAuthEx(NULL, NULL, di, NULL, 0);
            if (a != ERROR_CANCELLED && a != ERROR_INVALID_PARAMETER) unexpected++;
            if (b != ERROR_CANCELLED && b != ERROR_INVALID_PARAMETER) unexpected++;
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(unexpected == 0, "H90-AV-13: concurrent NOACCESS TOCTOU unexpected=%d", unexpected);
    }
    VirtualFree(di, 0, MEM_RELEASE);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h90_veh);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_ro_page) {
        DWORD oldp = 0;
        memset(g_ro_page, 0x5A, 4096);
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }
    CHECK(g_noaccess && g_ro_page, "setup guard pages");

    test_h90_av02_wic();
    test_h90_av03_xaudio2_fx();
    test_h90_av05_ndr();
    test_h90_av06_mfformat();
    test_h90_av12_perflib();
    test_h90_av13_bluetooth();

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H90_P0_AV1_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    printf("TEST_H90_P0_AV1_1440 FAILED (%ld/%ld)\n", (long)g_fails, (long)g_checks);
    return 1;
}
