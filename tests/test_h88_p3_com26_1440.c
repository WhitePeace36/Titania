/* Regression test for Bug Hunt 88 P3 COM26 (H84-AV-12 Part 26 + H87-PRF-06):
 * Fault-safe COM/export out-parameter clears & publishes, multi-out non-clobber,
 * zero refcount/PROPVARIANT/CoTaskMem leaks, guest input probing, happy-path
 * WIC decode/encode/metadata round-trips, and x64 XMM6-15 preservation across:
 *   1. src/wic.cpp
 *   2. src/wic_codecs.cpp
 *   3. src/wic_meta.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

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
    __asm__ __volatile__ (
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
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
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static uint8_t *g_ro_page;
static uint8_t *g_na_page;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro_page, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* Explicit DDS COM definitions so we do not depend on mingw SDK version */
typedef struct {
    UINT Width, Height, Depth, MipLevels, ArraySize;
    DWORD DxgiFormat;
    DWORD Dimension;
    DWORD AlphaMode;
} T_WICDdsParameters;

typedef struct {
    DWORD DxgiFormat;
    UINT BytesPerBlock, BlockWidth, BlockHeight;
} T_WICDdsFormatInfo;

typedef struct T_IWICDdsDecoder T_IWICDdsDecoder;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IWICDdsDecoder *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_IWICDdsDecoder *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_IWICDdsDecoder *);
    HRESULT (STDMETHODCALLTYPE *GetParameters)(T_IWICDdsDecoder *, T_WICDdsParameters *);
    HRESULT (STDMETHODCALLTYPE *GetFrame)(T_IWICDdsDecoder *, UINT, UINT, UINT, IWICBitmapFrameDecode **);
} T_IWICDdsDecoderVtbl;
struct T_IWICDdsDecoder { const T_IWICDdsDecoderVtbl *lpVtbl; };

typedef struct T_IWICDdsFrameDecode T_IWICDdsFrameDecode;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IWICDdsFrameDecode *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_IWICDdsFrameDecode *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_IWICDdsFrameDecode *);
    HRESULT (STDMETHODCALLTYPE *GetSizeInBlocks)(T_IWICDdsFrameDecode *, UINT *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetFormatInfo)(T_IWICDdsFrameDecode *, T_WICDdsFormatInfo *);
    HRESULT (STDMETHODCALLTYPE *CopyBlocks)(T_IWICDdsFrameDecode *, const WICRect *, UINT, UINT, BYTE *);
} T_IWICDdsFrameDecodeVtbl;
struct T_IWICDdsFrameDecode { const T_IWICDdsFrameDecodeVtbl *lpVtbl; };

typedef struct T_IWICDdsEncoder T_IWICDdsEncoder;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_IWICDdsEncoder *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(T_IWICDdsEncoder *);
    ULONG   (STDMETHODCALLTYPE *Release)(T_IWICDdsEncoder *);
    HRESULT (STDMETHODCALLTYPE *SetParameters)(T_IWICDdsEncoder *, T_WICDdsParameters *);
    HRESULT (STDMETHODCALLTYPE *GetParameters)(T_IWICDdsEncoder *, T_WICDdsParameters *);
    HRESULT (STDMETHODCALLTYPE *CreateNewFrame)(T_IWICDdsEncoder *, IWICBitmapFrameEncode **, UINT *, UINT *, UINT *);
} T_IWICDdsEncoderVtbl;
struct T_IWICDdsEncoder { const T_IWICDdsEncoderVtbl *lpVtbl; };

static const GUID kIID_IWICDdsDecoder      = { 0x409cd537, 0x8532, 0x40cb, { 0x97, 0x74, 0xe2, 0xfe, 0xb2, 0xdf, 0x4e, 0x9c } };
static const GUID kIID_IWICDdsFrameDecode  = { 0x3d4c0c61, 0x18a4, 0x41e4, { 0xbd, 0x80, 0x48, 0x1a, 0x4f, 0xc9, 0xf4, 0x64 } };
static const GUID kIID_IWICDdsEncoder      = { 0x5cacdb4c, 0x407e, 0x41b3, { 0xb9, 0x36, 0xd0, 0xf0, 0x10, 0xcd, 0x67, 0x32 } };
static const GUID kGUID_ContainerFormatDds = { 0x9967cb95, 0x2e85, 0x4ac8, { 0x8c, 0xa2, 0x83, 0xd7, 0xcc, 0xd4, 0x25, 0xc9 } };
static const GUID kGUID_MetadataFormatChunktEXt = { 0x568d8936, 0xc0a9, 0x4923, { 0x90, 0x5d, 0xdf, 0x2b, 0x38, 0x23, 0x8f, 0xbc } };
static const GUID kCLSID_WICPngTextMetadataReader = { 0x4b59afcc, 0xb8c3, 0x408a, { 0xb6, 0x70, 0x89, 0xe5, 0xfa, 0xb6, 0xfd, 0xa7 } };
static const GUID kCLSID_WICPngTextMetadataWriter = { 0xb5ebafb9, 0x253e, 0x4a72, { 0xa7, 0x44, 0x07, 0x62, 0xd2, 0x68, 0x56, 0x83 } };

/* ================================================================== 1. wic.cpp */
static void test_wic_core(IWICImagingFactory *fac)
{
    HRESULT hr;

    /* 1a. IWICStream memory RO/NA fault safety */
    IWICStream *stm = NULL;
    hr = IWICImagingFactory_CreateStream(fac, &stm);
    CHECK(hr == S_OK && stm, "CreateStream hr=%#lx", (unsigned long)hr);
    if (stm) {
        hr = IWICStream_InitializeFromMemory(stm, g_ro_page, 64);
        CHECK(hr == S_OK, "Stream::InitFromMemory(RO) hr=%#lx", (unsigned long)hr);
        BYTE tmp[16] = { 1, 2, 3, 4 };
        ULONG done = 0xdeadbeef;
        hr = IWICStream_Write(stm, tmp, 4, &done);
        CHECK(hr == E_INVALIDARG && done == 0xdeadbeef, "Stream::Write(RO mem) hr=%#lx done=%#lx", (unsigned long)hr, (unsigned long)done);
        ULONG got = 0;
        hr = IWICStream_Read(stm, tmp, 4, &got);
        CHECK(hr == S_OK && got == 4 && memcmp(tmp, g_ro_ref, 4) == 0, "Stream::Read(RO mem) hr=%#lx", (unsigned long)hr);
        hr = IWICStream_Read(stm, g_ro_page, 4, &got);
        CHECK(hr == E_INVALIDARG, "Stream::Read(RO dst) hr=%#lx", (unsigned long)hr);
        IWICStream_Release(stm);
    }

    stm = NULL;
    hr = IWICImagingFactory_CreateStream(fac, &stm);
    if (hr == S_OK && stm) {
        hr = IWICStream_InitializeFromMemory(stm, g_na_page, 64);
        CHECK(hr == S_OK, "Stream::InitFromMemory(NA) hr=%#lx", (unsigned long)hr);
        BYTE tmp[16];
        ULONG got = 0x1234;
        hr = IWICStream_Read(stm, tmp, 4, &got);
        CHECK(hr == E_INVALIDARG && got == 0x1234, "Stream::Read(NA mem) hr=%#lx", (unsigned long)hr);
        IWICStream_Release(stm);
    }

    /* 1b. Bitmap, Palette, Converter, Scaler, Clipper, FlipRotator, ColorContext */
    IWICBitmap *bmp = NULL;
    BYTE pixels[4 * 4 * 4];
    for (int i = 0; i < (int)sizeof(pixels); i++) pixels[i] = (BYTE)(i * 7 + 13);
    hr = IWICImagingFactory_CreateBitmapFromMemory(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, 16, sizeof(pixels), pixels, &bmp);
    CHECK(hr == S_OK && bmp, "CreateBitmapFromMemory hr=%#lx", (unsigned long)hr);
    if (!bmp) return;
    IWICBitmap_SetResolution(bmp, 96.0, 72.0);

    /* Palette: HasAlpha (SysvScopedLock) + bad out-ptr */
    IWICPalette *pal = NULL;
    hr = IWICImagingFactory_CreatePalette(fac, &pal);
    CHECK(hr == S_OK && pal, "CreatePalette hr=%#lx", (unsigned long)hr);
    if (pal) {
        WICColor cols[2] = { 0xff112233u, 0x80445566u };
        CHECK(IWICPalette_InitializeCustom(pal, cols, 2) == S_OK, "Palette::InitCustom");
        BOOL alpha = FALSE;
        XMM_BEGIN();
        hr = IWICPalette_HasAlpha(pal, &alpha);
        XMM_CHECK("Palette::HasAlpha");
        CHECK(hr == S_OK && alpha == TRUE, "Palette::HasAlpha ok");
        CHECK(IWICPalette_HasAlpha(pal, (BOOL *)g_ro_page) == E_INVALIDARG, "Palette::HasAlpha(RO)");
        CHECK(IWICPalette_HasAlpha(pal, (BOOL *)g_na_page) == E_INVALIDARG, "Palette::HasAlpha(NA)");
        IWICPalette_Release(pal);
    }

    /* Converter: GetSize / GetResolution multi-out non-clobber & XMM */
    IWICFormatConverter *conv = NULL;
    hr = IWICImagingFactory_CreateFormatConverter(fac, &conv);
    CHECK(hr == S_OK && conv, "CreateFormatConverter hr=%#lx", (unsigned long)hr);
    if (conv) {
        hr = IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)bmp, &GUID_WICPixelFormat24bppBGR,
                                            WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
        CHECK(hr == S_OK, "Converter::Init hr=%#lx", (unsigned long)hr);
        UINT w = 0x5555, h = 0x6666;
        XMM_BEGIN();
        hr = IWICFormatConverter_GetSize(conv, &w, (UINT *)g_ro_page);
        XMM_CHECK("Converter::GetSize(RO)");
        CHECK(hr == E_INVALIDARG && w == 0x5555, "Converter::GetSize multi-out non-clobber w=%#x", w);
        double dx = 123.5, dy = 456.5;
        hr = IWICFormatConverter_GetResolution(conv, &dx, (double *)g_ro_page);
        CHECK(hr == E_INVALIDARG && dx == 123.5, "Converter::GetResolution multi-out non-clobber");
        CHECK(IWICFormatConverter_GetSize(conv, &w, &h) == S_OK && w == 4 && h == 4, "Converter::GetSize ok");
        CHECK(IWICFormatConverter_GetResolution(conv, &dx, &dy) == S_OK && dx == 96.0 && dy == 72.0, "Converter::GetResolution ok");
        IWICFormatConverter_Release(conv);
    }

    /* Scaler: GetResolution multi-out non-clobber */
    IWICBitmapScaler *scaler = NULL;
    hr = IWICImagingFactory_CreateBitmapScaler(fac, &scaler);
    if (hr == S_OK && scaler) {
        CHECK(IWICBitmapScaler_Initialize(scaler, (IWICBitmapSource *)bmp, 2, 2, WICBitmapInterpolationModeNearestNeighbor) == S_OK, "Scaler::Init");
        double dx = 77.0;
        CHECK(IWICBitmapScaler_GetResolution(scaler, &dx, (double *)g_ro_page) == E_INVALIDARG && dx == 77.0,
              "Scaler::GetResolution multi-out non-clobber");
        IWICBitmapScaler_Release(scaler);
    }

    /* Clipper: Initialize (SysvScopedLock) + GetPixelFormat/GetResolution fault-safety */
    IWICBitmapClipper *clip = NULL;
    hr = IWICImagingFactory_CreateBitmapClipper(fac, &clip);
    if (hr == S_OK && clip) {
        WICRect rc = { 1, 1, 2, 2 };
        XMM_BEGIN();
        hr = IWICBitmapClipper_Initialize(clip, (IWICBitmapSource *)bmp, &rc);
        XMM_CHECK("Clipper::Initialize");
        CHECK(hr == S_OK, "Clipper::Init hr=%#lx", (unsigned long)hr);
        CHECK(IWICBitmapClipper_GetPixelFormat(clip, (GUID *)g_ro_page) == E_INVALIDARG, "Clipper::GetPixelFormat(RO)");
        double dx = 88.0;
        CHECK(IWICBitmapClipper_GetResolution(clip, &dx, (double *)g_ro_page) == E_INVALIDARG && dx == 88.0,
              "Clipper::GetResolution multi-out non-clobber");
        GUID pf = { 0 };
        CHECK(IWICBitmapClipper_GetPixelFormat(clip, &pf) == S_OK && IsEqualGUID(&pf, &GUID_WICPixelFormat32bppBGRA), "Clipper::GetPixelFormat ok");
        IWICBitmapClipper_Release(clip);
    }

    /* FlipRotator: GetSize/GetPixelFormat/GetResolution multi-out non-clobber */
    IWICBitmapFlipRotator *fr = NULL;
    hr = IWICImagingFactory_CreateBitmapFlipRotator(fac, &fr);
    if (hr == S_OK && fr) {
        CHECK(IWICBitmapFlipRotator_Initialize(fr, (IWICBitmapSource *)bmp, WICBitmapTransformRotate90) == S_OK, "FlipRotator::Init");
        UINT w = 0xaaaa;
        CHECK(IWICBitmapFlipRotator_GetSize(fr, &w, (UINT *)g_ro_page) == E_INVALIDARG && w == 0xaaaa,
              "FlipRotator::GetSize multi-out non-clobber");
        CHECK(IWICBitmapFlipRotator_GetPixelFormat(fr, (GUID *)g_ro_page) == E_INVALIDARG, "FlipRotator::GetPixelFormat(RO)");
        double dx = 99.0;
        CHECK(IWICBitmapFlipRotator_GetResolution(fr, &dx, (double *)g_ro_page) == E_INVALIDARG && dx == 99.0,
              "FlipRotator::GetResolution multi-out non-clobber");
        IWICBitmapFlipRotator_Release(fr);
    }

    /* ColorContext::GetProfileBytes multi-out non-clobber */
    IWICColorContext *cc = NULL;
    hr = IWICImagingFactory_CreateColorContext(fac, &cc);
    if (hr == S_OK && cc) {
        BYTE prof[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        CHECK(IWICColorContext_InitializeFromMemory(cc, prof, sizeof(prof)) == S_OK, "ColorContext::Init");
        UINT act = 0x4242;
        XMM_BEGIN();
        hr = IWICColorContext_GetProfileBytes(cc, sizeof(prof), g_ro_page, &act);
        XMM_CHECK("ColorContext::GetProfileBytes(RO)");
        CHECK(hr == E_INVALIDARG && act == 0x4242, "ColorContext::GetProfileBytes multi-out non-clobber act=%#x", act);
        BYTE out_prof[16] = { 0 };
        CHECK(IWICColorContext_GetProfileBytes(cc, sizeof(out_prof), out_prof, &act) == S_OK && act == 16 &&
              memcmp(out_prof, prof, 16) == 0, "ColorContext::GetProfileBytes ok");
        IWICColorContext_Release(cc);
    }

    /* wic_copy_string Win11 parity (H31-GFX-10): writes *actual=len, faults cleanly on RO/NA out or actual */
    IWICComponentInfo *ci = NULL;
    hr = IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICPngDecoder, &ci);
    if (hr == S_OK && ci) {
        UINT expected_len = 0;
        CHECK(IWICComponentInfo_GetFriendlyName(ci, 0, NULL, &expected_len) == S_OK && expected_len > 1,
              "wic_copy_string size query len=%u", expected_len);
        UINT act = 0;
        hr = IWICComponentInfo_GetFriendlyName(ci, 64, (WCHAR *)g_ro_page, &act);
        CHECK(hr == E_INVALIDARG && act == expected_len, "wic_copy_string RO out hr=%#lx act=%u", (unsigned long)hr, act);
        act = 0;
        hr = IWICComponentInfo_GetFriendlyName(ci, 64, NULL, &act);
        CHECK(hr == E_INVALIDARG && act == expected_len, "wic_copy_string (cch!=0,out=NULL) act=%u", act);
        CHECK(IWICComponentInfo_GetFriendlyName(ci, 0, NULL, (UINT *)g_ro_page) == E_INVALIDARG,
              "wic_copy_string RO actual");
        IWICComponentInfo_Release(ci);
    }

    /* Factory bad vendor pointer probe */
    IWICBitmapDecoder *bad_dec = (IWICBitmapDecoder *)(uintptr_t)0xdead;
    CHECK(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatPng, (const GUID *)g_na_page, &bad_dec) == E_INVALIDARG &&
          bad_dec == NULL, "CreateDecoder(NA vendor)");
    IWICBitmapEncoder *bad_enc = (IWICBitmapEncoder *)(uintptr_t)0xdead;
    CHECK(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, (const GUID *)g_na_page, &bad_enc) == E_INVALIDARG &&
          bad_enc == NULL, "CreateEncoder(NA vendor)");

    /* Metadata exports bad pointers (resolved dynamically for MinGW header compatibility) */
    HMODULE hwic = LoadLibraryA("windowscodecs.dll");
    CHECK(hwic != NULL, "LoadLibraryA(windowscodecs.dll)");
    if (hwic) {
        typedef HRESULT (WINAPI *PFN_GetMetaSize)(REFGUID, IWICMetadataWriter *, ULARGE_INTEGER *);
        typedef HRESULT (WINAPI *PFN_MatchMeta)(REFGUID, const GUID *, IStream *, GUID *);
        typedef HRESULT (WINAPI *PFN_SerMeta)(REFGUID, IWICMetadataWriter *, DWORD, IStream *);
        typedef HRESULT (WINAPI *PFN_CreateFac)(UINT, IWICImagingFactory **);
        PFN_GetMetaSize pGetSize = (PFN_GetMetaSize)(void *)GetProcAddress(hwic, "WICGetMetadataContentSize");
        PFN_MatchMeta pMatch = (PFN_MatchMeta)(void *)GetProcAddress(hwic, "WICMatchMetadataContent");
        PFN_SerMeta pSer = (PFN_SerMeta)(void *)GetProcAddress(hwic, "WICSerializeMetadataContent");
        PFN_CreateFac pFac = (PFN_CreateFac)(void *)GetProcAddress(hwic, "WICCreateImagingFactory_Proxy");
        if (pGetSize) {
            CHECK(pGetSize((const GUID *)g_na_page, NULL, (ULARGE_INTEGER *)g_ro_page) == E_INVALIDARG,
                  "WICGetMetadataContentSize(NA/RO)");
        }
        if (pMatch) {
            CHECK(pMatch((const GUID *)g_na_page, NULL, NULL, (GUID *)g_ro_page) == E_INVALIDARG,
                  "WICMatchMetadataContent(NA/RO)");
        }
        if (pSer) {
            CHECK(pSer((const GUID *)g_na_page, NULL, 0, NULL) == E_INVALIDARG,
                  "WICSerializeMetadataContent(NA)");
        }
        if (pFac) {
            CHECK(pFac(WINCODEC_SDK_VERSION, (IWICImagingFactory **)g_ro_page) == E_INVALIDARG,
                  "WICCreateImagingFactory_Proxy(RO)");
            CHECK(pFac(WINCODEC_SDK_VERSION, (IWICImagingFactory **)g_na_page) == E_INVALIDARG,
                  "WICCreateImagingFactory_Proxy(NA)");
        }
    }

    IWICBitmap_Release(bmp);
    check_ro_untouched("test_wic_core");
}

/* ================================================================== 2. wic_codecs.cpp */
static void test_wic_codecs(IWICImagingFactory *fac)
{
    HRESULT hr;

    /* 2a. PNG encode + PropertyBag2 + FrameEncode + BlockWriter + PNG decode round-trip */
    IStream *mem_stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &mem_stm);
    CHECK(hr == S_OK && mem_stm, "CreateStreamOnHGlobal hr=%#lx", (unsigned long)hr);
    if (!mem_stm) return;

    IWICBitmapEncoder *enc = NULL;
    hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc);
    CHECK(hr == S_OK && enc, "CreateEncoder(PNG) hr=%#lx", (unsigned long)hr);
    if (!enc) { IStream_Release(mem_stm); return; }

    /* Encoder unprobed out-ptrs before/after init */
    CHECK(IWICBitmapEncoder_GetContainerFormat(enc, NULL) == E_INVALIDARG, "Encoder::GetContainerFormat(NULL)");
    CHECK(IWICBitmapEncoder_GetContainerFormat(enc, (GUID *)g_ro_page) == E_INVALIDARG, "Encoder::GetContainerFormat(RO)");
    CHECK(IWICBitmapEncoder_GetContainerFormat(enc, (GUID *)g_na_page) == E_INVALIDARG, "Encoder::GetContainerFormat(NA)");
    CHECK(IWICBitmapEncoder_GetMetadataQueryWriter(enc, (IWICMetadataQueryWriter **)g_ro_page) == E_INVALIDARG,
          "Encoder::GetMetadataQueryWriter(RO)");
    CHECK(IWICBitmapEncoder_QueryInterface(enc, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "Encoder::QI(RO)");
    void *qi_out = (void *)1;
    CHECK(IWICBitmapEncoder_QueryInterface(enc, (REFIID)g_na_page, &qi_out) == E_POINTER && qi_out == NULL, "Encoder::QI(NA iid)");

    CHECK(IWICBitmapEncoder_Initialize(enc, mem_stm, WICBitmapEncoderNoCache) == S_OK, "Encoder::Initialize");

    /* Encoder::CreateNewFrame multi-out non-clobber & zero refcount leak */
    ULONG enc_rc0 = com_refcount((IUnknown *)enc);
    IWICBitmapFrameEncode *fe_sentinel = (IWICBitmapFrameEncode *)(uintptr_t)0x1234;
    hr = IWICBitmapEncoder_CreateNewFrame(enc, &fe_sentinel, (IPropertyBag2 **)g_ro_page);
    CHECK(hr == E_INVALIDARG && fe_sentinel == (IWICBitmapFrameEncode *)(uintptr_t)0x1234,
          "CreateNewFrame(valid out, RO opts) non-clobber hr=%#lx", (unsigned long)hr);
    IPropertyBag2 *bag_sentinel = (IPropertyBag2 *)(uintptr_t)0x5678;
    hr = IWICBitmapEncoder_CreateNewFrame(enc, (IWICBitmapFrameEncode **)g_ro_page, &bag_sentinel);
    CHECK(hr == E_INVALIDARG && bag_sentinel == (IPropertyBag2 *)(uintptr_t)0x5678,
          "CreateNewFrame(RO out, valid opts) non-clobber hr=%#lx", (unsigned long)hr);
    CHECK(com_refcount((IUnknown *)enc) == enc_rc0, "Encoder refcount unchanged after failed CreateNewFrame");

    /* Real CreateNewFrame with PropertyBag2 */
    IWICBitmapFrameEncode *fe = NULL;
    IPropertyBag2 *bag = NULL;
    hr = IWICBitmapEncoder_CreateNewFrame(enc, &fe, &bag);
    CHECK(hr == S_OK && fe && bag, "CreateNewFrame(PNG) hr=%#lx", (unsigned long)hr);

    if (bag) {
        /* PropBag::CountProperties & GetPropertyInfo fault safety */
        CHECK(IPropertyBag2_CountProperties(bag, NULL) == E_INVALIDARG, "PropBag::CountProperties(NULL)");
        CHECK(IPropertyBag2_CountProperties(bag, (ULONG *)g_ro_page) == E_INVALIDARG, "PropBag::CountProperties(RO)");
        CHECK(IPropertyBag2_CountProperties(bag, (ULONG *)g_na_page) == E_INVALIDARG, "PropBag::CountProperties(NA)");
        ULONG nprops = 0;
        XMM_BEGIN();
        hr = IPropertyBag2_CountProperties(bag, &nprops);
        XMM_CHECK("PropBag::CountProperties");
        CHECK(hr == S_OK && nprops == 2, "PropBag::CountProperties ok n=%lu", (unsigned long)nprops);

        ULONG got_sent = 0x9999;
        CHECK(IPropertyBag2_GetPropertyInfo(bag, 0, 1, (PROPBAG2 *)g_ro_page, &got_sent) == E_INVALIDARG && got_sent == 0x9999,
              "PropBag::GetPropertyInfo(RO pp) non-clobber");
        PROPBAG2 pb_info[2];
        memset(pb_info, 0xaa, sizeof(pb_info));
        CHECK(IPropertyBag2_GetPropertyInfo(bag, 0, 1, pb_info, (ULONG *)g_ro_page) == E_INVALIDARG,
              "PropBag::GetPropertyInfo(RO got)");
        CHECK(IPropertyBag2_GetPropertyInfo(bag, 0, 2, pb_info, &got_sent) == S_OK && got_sent == 2 &&
              pb_info[0].pstrName != NULL && pb_info[1].pstrName != NULL, "PropBag::GetPropertyInfo ok");

        /* PropBag::Read: bad RO errs must not clobber vals; Win11 mid-loop E_FAIL populates [0] and leaves [1] untouched */
        PROPBAG2 req[2];
        memset(req, 0, sizeof(req));
        req[0].pstrName = pb_info[0].pstrName;
        req[1].pstrName = (LPOLESTR)L"NoSuchPropertyXYZ";
        VARIANT vals[2];
        memset(vals, 0, sizeof(vals));
        vals[0].vt = VT_I4;
        vals[0].lVal = 0x13579;
        vals[1].vt = VT_NULL;
        CHECK(IPropertyBag2_Read(bag, 2, req, NULL, vals, (HRESULT *)g_ro_page) == E_INVALIDARG &&
              vals[0].vt == VT_I4 && vals[0].lVal == 0x13579,
              "PropBag::Read(RO errs) non-clobber");
        HRESULT errs[2] = { (HRESULT)-1, (HRESULT)-1 };
        CHECK(IPropertyBag2_Read(bag, 2, req, NULL, vals, errs) == E_FAIL &&
              errs[0] == S_OK && errs[1] == (HRESULT)-1 && vals[1].vt == VT_NULL,
              "PropBag::Read Win11 mid-loop E_FAIL parity");
        VariantClear(&vals[0]);
        CHECK(IPropertyBag2_Read(bag, 1, req, NULL, (VARIANT *)g_ro_page, errs) == E_INVALIDARG, "PropBag::Read(RO vals)");
        CHECK(IPropertyBag2_Write(bag, 1, (PROPBAG2 *)g_na_page, vals) == E_INVALIDARG, "PropBag::Write(NA pp)");

        CoTaskMemFree(pb_info[0].pstrName);
        CoTaskMemFree(pb_info[1].pstrName);
    }

    if (fe) {
        CHECK(IWICBitmapFrameEncode_Initialize(fe, bag) == S_OK, "FrameEncode::Init");
        CHECK(IWICBitmapFrameEncode_SetSize(fe, 4, 4) == S_OK, "FrameEncode::SetSize");
        CHECK(IWICBitmapFrameEncode_SetPixelFormat(fe, (GUID *)g_ro_page) == E_INVALIDARG, "FrameEncode::SetPixelFormat(RO)");
        CHECK(IWICBitmapFrameEncode_SetPixelFormat(fe, (GUID *)g_na_page) == E_INVALIDARG, "FrameEncode::SetPixelFormat(NA)");
        GUID pf = GUID_WICPixelFormat32bppBGRA;
        CHECK(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf) == S_OK, "FrameEncode::SetPixelFormat ok");

        /* FrameEncode::GetMetadataQueryWriter bad out-ptr */
        CHECK(IWICBitmapFrameEncode_GetMetadataQueryWriter(fe, (IWICMetadataQueryWriter **)g_ro_page) == E_INVALIDARG,
              "FrameEncode::GetMetadataQueryWriter(RO)");
        CHECK(IWICBitmapFrameEncode_GetMetadataQueryWriter(fe, (IWICMetadataQueryWriter **)g_na_page) == E_INVALIDARG,
              "FrameEncode::GetMetadataQueryWriter(NA)");
        IWICMetadataQueryWriter *mqw = NULL;
        hr = IWICBitmapFrameEncode_GetMetadataQueryWriter(fe, &mqw);
        CHECK(hr == S_OK && mqw, "FrameEncode::GetMetadataQueryWriter ok");
        if (mqw) {
            PROPVARIANT pv;
            memset(&pv, 0, sizeof(pv));
            pv.vt = VT_LPSTR;
            pv.pszVal = (LPSTR)"hello_com26";
            CHECK(IWICMetadataQueryWriter_SetMetadataByName(mqw, L"/tEXt/{str=Title}", &pv) == S_OK, "Set tEXt meta");
            IWICMetadataQueryWriter_Release(mqw);
        }

        /* FrameEncodeBlockWriter fault-safety */
        IWICMetadataBlockWriter *bw = NULL;
        CHECK(IWICBitmapFrameEncode_QueryInterface(fe, &IID_IWICMetadataBlockWriter, (void **)g_ro_page) == E_POINTER,
              "FrameEncode::QI(BlockWriter, RO)");
        hr = IWICBitmapFrameEncode_QueryInterface(fe, &IID_IWICMetadataBlockWriter, (void **)&bw);
        CHECK(hr == S_OK && bw, "FrameEncode::QI(BlockWriter) ok");
        if (bw) {
            CHECK(IWICMetadataBlockWriter_GetContainerFormat(bw, (GUID *)g_ro_page) == E_INVALIDARG, "BlockWriter::GetContainerFormat(RO)");
            CHECK(IWICMetadataBlockWriter_GetCount(bw, (UINT *)g_ro_page) == E_INVALIDARG, "BlockWriter::GetCount(RO)");
            CHECK(IWICMetadataBlockWriter_GetReaderByIndex(bw, 0, (IWICMetadataReader **)g_ro_page) == E_INVALIDARG, "BlockWriter::GetReaderByIndex(RO)");
            CHECK(IWICMetadataBlockWriter_GetWriterByIndex(bw, 0, (IWICMetadataWriter **)g_ro_page) == E_INVALIDARG, "BlockWriter::GetWriterByIndex(RO)");
            CHECK(IWICMetadataBlockWriter_GetEnumerator(bw, (IEnumUnknown **)g_ro_page) == E_INVALIDARG, "BlockWriter::GetEnumerator(RO)");
            IWICMetadataBlockWriter_Release(bw);
        }

        BYTE px[4 * 4 * 4];
        for (int i = 0; i < (int)sizeof(px); i++) px[i] = (BYTE)((i * 11 + 5) & 0xff);
        CHECK(IWICBitmapFrameEncode_WritePixels(fe, 4, 16, sizeof(px), px) == S_OK, "FrameEncode::WritePixels");
        CHECK(IWICBitmapFrameEncode_Commit(fe) == S_OK, "FrameEncode::Commit");
        IWICBitmapFrameEncode_Release(fe);
    }
    if (bag) IPropertyBag2_Release(bag);
    CHECK(IWICBitmapEncoder_Commit(enc) == S_OK, "Encoder::Commit");
    IWICBitmapEncoder_Release(enc);

    /* Rewind PNG stream and decode */
    LARGE_INTEGER z = { { 0, 0 } };
    IStream_Seek(mem_stm, z, STREAM_SEEK_SET, NULL);

    IWICBitmapDecoder *dec = NULL;
    hr = IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatPng, NULL, &dec);
    CHECK(hr == S_OK && dec, "CreateDecoder(PNG) hr=%#lx", (unsigned long)hr);
    if (dec) {
        /* QueryCapability with RO caps MUST NOT mutate decoder into initialized state */
        CHECK(IWICBitmapDecoder_QueryCapability(dec, mem_stm, (DWORD *)g_ro_page) == E_INVALIDARG,
              "Decoder::QueryCapability(RO caps)");
        IStream_Seek(mem_stm, z, STREAM_SEEK_SET, NULL);
        hr = IWICBitmapDecoder_Initialize(dec, mem_stm, WICDecodeMetadataCacheOnLoad);
        CHECK(hr == S_OK, "Decoder::Initialize after failed QueryCapability hr=%#lx", (unsigned long)hr);

        CHECK(IWICBitmapDecoder_GetContainerFormat(dec, (GUID *)g_ro_page) == E_INVALIDARG, "Decoder::GetContainerFormat(RO)");
        CHECK(IWICBitmapDecoder_GetPreview(dec, (IWICBitmapSource **)g_ro_page) == E_INVALIDARG, "Decoder::GetPreview(RO)");
        CHECK(IWICBitmapDecoder_GetFrameCount(dec, (UINT *)g_ro_page) == E_INVALIDARG, "Decoder::GetFrameCount(RO)");
        CHECK(IWICBitmapDecoder_GetFrame(dec, 0, (IWICBitmapFrameDecode **)g_ro_page) == E_INVALIDARG, "Decoder::GetFrame(RO)");

        UINT fc = 0;
        CHECK(IWICBitmapDecoder_GetFrameCount(dec, &fc) == S_OK && fc == 1, "Decoder::GetFrameCount ok");

        IWICBitmapFrameDecode *frame = NULL;
        hr = IWICBitmapDecoder_GetFrame(dec, 0, &frame);
        CHECK(hr == S_OK && frame, "Decoder::GetFrame ok");
        if (frame) {
            UINT w = 0x1111, h = 0x2222;
            XMM_BEGIN();
            hr = IWICBitmapFrameDecode_GetSize(frame, &w, (UINT *)g_ro_page);
            XMM_CHECK("Frame::GetSize(RO)");
            CHECK(hr == E_INVALIDARG && w == 0x1111, "Frame::GetSize multi-out non-clobber w=%#x", w);
            CHECK(IWICBitmapFrameDecode_GetSize(frame, &w, &h) == S_OK && w == 4 && h == 4, "Frame::GetSize ok");

            CHECK(IWICBitmapFrameDecode_GetPixelFormat(frame, (GUID *)g_ro_page) == E_INVALIDARG, "Frame::GetPixelFormat(RO)");
            CHECK(IWICBitmapFrameDecode_GetPixelFormat(frame, (GUID *)g_na_page) == E_INVALIDARG, "Frame::GetPixelFormat(NA)");

            double dx = 33.0, dy = 44.0;
            CHECK(IWICBitmapFrameDecode_GetResolution(frame, &dx, (double *)g_ro_page) == E_INVALIDARG && dx == 33.0,
                  "Frame::GetResolution multi-out non-clobber");
            CHECK(IWICBitmapFrameDecode_GetResolution(frame, &dx, &dy) == S_OK && dx > 0 && dy > 0, "Frame::GetResolution ok");

            /* Frame::CopyPixels with NA rc (was unprobed!) */
            BYTE out_px[64] = { 0 };
            CHECK(IWICBitmapFrameDecode_CopyPixels(frame, (const WICRect *)g_na_page, 16, sizeof(out_px), out_px) == E_INVALIDARG,
                  "Frame::CopyPixels(NA rc)");
            CHECK(IWICBitmapFrameDecode_CopyPixels(frame, NULL, 16, sizeof(out_px), g_ro_page) == E_INVALIDARG,
                  "Frame::CopyPixels(RO dst)");
            CHECK(IWICBitmapFrameDecode_CopyPixels(frame, NULL, 16, sizeof(out_px), out_px) == S_OK &&
                  out_px[0] == 5 && out_px[1] == 16, "Frame::CopyPixels round-trip ok");

            /* Verify embedded tEXt metadata round-trip */
            IWICMetadataQueryReader *qr = NULL;
            hr = IWICBitmapFrameDecode_GetMetadataQueryReader(frame, &qr);
            CHECK(hr == S_OK && qr, "Frame::GetMetadataQueryReader hr=%#lx", (unsigned long)hr);
            if (qr) {
                PROPVARIANT pv;
                memset(&pv, 0, sizeof(pv));
                hr = IWICMetadataQueryReader_GetMetadataByName(qr, L"/tEXt/{str=Title}", &pv);
                CHECK(hr == S_OK && pv.vt == VT_LPSTR && pv.pszVal && strcmp(pv.pszVal, "hello_com26") == 0,
                      "PNG tEXt round-trip hr=%#lx", (unsigned long)hr);
                PropVariantClear(&pv);
                IWICMetadataQueryReader_Release(qr);
            }

            IWICBitmapFrameDecode_Release(frame);
        }
        IWICBitmapDecoder_Release(dec);
    }
    IStream_Release(mem_stm);

    /* 2b. DDS encoder/decoder tear-offs fault-safety */
    IStream *dds_stm = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &dds_stm) == S_OK && dds_stm) {
        IWICBitmapEncoder *denc = NULL;
        if (IWICImagingFactory_CreateEncoder(fac, &kGUID_ContainerFormatDds, NULL, &denc) == S_OK && denc) {
            T_IWICDdsEncoder *ddse = NULL;
            CHECK(IWICBitmapEncoder_QueryInterface(denc, &kIID_IWICDdsEncoder, (void **)g_ro_page) == E_POINTER,
                  "Encoder::QI(DdsEncoder, RO)");
            if (IWICBitmapEncoder_QueryInterface(denc, &kIID_IWICDdsEncoder, (void **)&ddse) == S_OK && ddse) {
                CHECK(IWICBitmapEncoder_Initialize(denc, dds_stm, WICBitmapEncoderNoCache) == S_OK, "DdsEncoder::Init");
                CHECK(ddse->lpVtbl->SetParameters(ddse, (T_WICDdsParameters *)g_na_page) == E_INVALIDARG, "DdsEncoder::SetParameters(NA)");
                CHECK(ddse->lpVtbl->GetParameters(ddse, (T_WICDdsParameters *)g_ro_page) == E_INVALIDARG, "DdsEncoder::GetParameters(RO)");

                T_WICDdsParameters dp = { 4, 4, 1, 1, 1, 77 /* BC3 */, 1 /* 2D */, 0 };
                CHECK(ddse->lpVtbl->SetParameters(ddse, &dp) == S_OK, "DdsEncoder::SetParameters ok");

                UINT a_sent = 0xaaaa;
                IWICBitmapFrameEncode *dfe_sent = (IWICBitmapFrameEncode *)(uintptr_t)0xbeef;
                CHECK(ddse->lpVtbl->CreateNewFrame(ddse, &dfe_sent, &a_sent, (UINT *)g_ro_page, NULL) == E_INVALIDARG &&
                      a_sent == 0xaaaa && dfe_sent == (IWICBitmapFrameEncode *)(uintptr_t)0xbeef,
                      "DdsEncoder::CreateNewFrame multi-out non-clobber");

                IWICBitmapFrameEncode *dfe = NULL;
                UINT ai = 99, mi = 99, si = 99;
                if (ddse->lpVtbl->CreateNewFrame(ddse, &dfe, &ai, &mi, &si) == S_OK && dfe) {
                    CHECK(ai == 0 && mi == 0 && si == 0, "DdsEncoder::CreateNewFrame indices");
                    CHECK(IWICBitmapFrameEncode_Initialize(dfe, NULL) == S_OK, "DdsFrameEncode::Init");
                    CHECK(IWICBitmapFrameEncode_SetSize(dfe, 4, 4) == S_OK, "DdsFrameEncode::SetSize");
                    GUID dpf = GUID_WICPixelFormat32bppBGRA;
                    CHECK(IWICBitmapFrameEncode_SetPixelFormat(dfe, &dpf) == S_OK, "DdsFrameEncode::SetPixelFormat");
                    BYTE dpx[64];
                    memset(dpx, 0x80, sizeof(dpx));
                    CHECK(IWICBitmapFrameEncode_WritePixels(dfe, 4, 16, sizeof(dpx), dpx) == S_OK, "DdsFrameEncode::WritePixels");
                    CHECK(IWICBitmapFrameEncode_Commit(dfe) == S_OK, "DdsFrameEncode::Commit");
                    IWICBitmapFrameEncode_Release(dfe);
                }
                CHECK(IWICBitmapEncoder_Commit(denc) == S_OK, "DdsEncoder::Commit");
                ddse->lpVtbl->Release(ddse);
            }
            IWICBitmapEncoder_Release(denc);

            IStream_Seek(dds_stm, z, STREAM_SEEK_SET, NULL);
            IWICBitmapDecoder *ddec = NULL;
            if (IWICImagingFactory_CreateDecoder(fac, &kGUID_ContainerFormatDds, NULL, &ddec) == S_OK && ddec) {
                CHECK(IWICBitmapDecoder_Initialize(ddec, dds_stm, WICDecodeMetadataCacheOnLoad) == S_OK, "DdsDecoder::Init");
                T_IWICDdsDecoder *ddsd = NULL;
                CHECK(IWICBitmapDecoder_QueryInterface(ddec, &kIID_IWICDdsDecoder, (void **)g_ro_page) == E_POINTER,
                      "Decoder::QI(DdsDecoder, RO)");
                if (IWICBitmapDecoder_QueryInterface(ddec, &kIID_IWICDdsDecoder, (void **)&ddsd) == S_OK && ddsd) {
                    CHECK(ddsd->lpVtbl->GetParameters(ddsd, (T_WICDdsParameters *)g_ro_page) == E_INVALIDARG,
                          "DdsDecoder::GetParameters(RO)");
                    CHECK(ddsd->lpVtbl->GetFrame(ddsd, 0, 0, 0, (IWICBitmapFrameDecode **)g_ro_page) == E_INVALIDARG,
                          "DdsDecoder::GetFrame(RO)");
                    IWICBitmapFrameDecode *dfr = NULL;
                    if (ddsd->lpVtbl->GetFrame(ddsd, 0, 0, 0, &dfr) == S_OK && dfr) {
                        T_IWICDdsFrameDecode *ddsf = NULL;
                        CHECK(IWICBitmapFrameDecode_QueryInterface(dfr, &kIID_IWICDdsFrameDecode, (void **)g_ro_page) == E_POINTER,
                              "Frame::QI(DdsFrame, RO)");
                        if (IWICBitmapFrameDecode_QueryInterface(dfr, &kIID_IWICDdsFrameDecode, (void **)&ddsf) == S_OK && ddsf) {
                            UINT bw = 0x3333, bh = 0x4444;
                            CHECK(ddsf->lpVtbl->GetSizeInBlocks(ddsf, &bw, (UINT *)g_ro_page) == E_INVALIDARG && bw == 0x3333,
                                  "DdsFrame::GetSizeInBlocks multi-out non-clobber");
                            CHECK(ddsf->lpVtbl->GetSizeInBlocks(ddsf, &bw, &bh) == S_OK && bw == 1 && bh == 1,
                                  "DdsFrame::GetSizeInBlocks ok");
                            CHECK(ddsf->lpVtbl->GetFormatInfo(ddsf, (T_WICDdsFormatInfo *)g_ro_page) == E_INVALIDARG,
                                  "DdsFrame::GetFormatInfo(RO)");
                            T_WICDdsFormatInfo fi = { 0 };
                            CHECK(ddsf->lpVtbl->GetFormatInfo(ddsf, &fi) == S_OK && fi.BytesPerBlock == 16,
                                  "DdsFrame::GetFormatInfo ok");
                            ddsf->lpVtbl->Release(ddsf);
                        }
                        IWICBitmapFrameDecode_Release(dfr);
                    }
                    ddsd->lpVtbl->Release(ddsd);
                }
                IWICBitmapDecoder_Release(ddec);
            }
        }
        IStream_Release(dds_stm);
    }

    /* 2c. Component infos: DecoderInfo, EncoderInfo, PixelFormatInfo2, ConverterInfo */
    IWICComponentInfo *ci = NULL;
    if (IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICPngDecoder, &ci) == S_OK && ci) {
        IWICBitmapDecoderInfo *di = NULL;
        if (IWICComponentInfo_QueryInterface(ci, &IID_IWICBitmapDecoderInfo, (void **)&di) == S_OK && di) {
            CHECK(IWICBitmapDecoderInfo_CreateInstance(di, (IWICBitmapDecoder **)g_ro_page) == E_INVALIDARG,
                  "DecoderInfo::CreateInstance(RO)");
            UINT cnt = 0x1111, act = 0x2222;
            CHECK(IWICBitmapDecoderInfo_GetPatterns(di, 512, (WICBitmapPattern *)g_ro_page, &cnt, &act) == E_INVALIDARG &&
                  cnt == 0x1111 && act == 0x2222, "DecoderInfo::GetPatterns multi-out non-clobber");
            IWICBitmapDecoderInfo_Release(di);
        }
        IWICComponentInfo_Release(ci);
    }
    ci = NULL;
    if (IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICPngEncoder, &ci) == S_OK && ci) {
        IWICBitmapEncoderInfo *ei = NULL;
        if (IWICComponentInfo_QueryInterface(ci, &IID_IWICBitmapEncoderInfo, (void **)&ei) == S_OK && ei) {
            CHECK(IWICBitmapEncoderInfo_CreateInstance(ei, (IWICBitmapEncoder **)g_ro_page) == E_INVALIDARG,
                  "EncoderInfo::CreateInstance(RO)");
            IWICBitmapEncoderInfo_Release(ei);
        }
        IWICComponentInfo_Release(ci);
    }
    ci = NULL;
    if (IWICImagingFactory_CreateComponentInfo(fac, &GUID_WICPixelFormat32bppBGRA, &ci) == S_OK && ci) {
        IWICPixelFormatInfo *pfi = NULL;
        if (IWICComponentInfo_QueryInterface(ci, &IID_IWICPixelFormatInfo, (void **)&pfi) == S_OK && pfi) {
            UINT act = 0x3333;
            CHECK(IWICPixelFormatInfo_GetChannelMask(pfi, 0, 16, g_ro_page, &act) == E_INVALIDARG && act == 0x3333,
                  "PixelFormatInfo::GetChannelMask multi-out non-clobber");
            IWICPixelFormatInfo_Release(pfi);
        }
        IWICComponentInfo_Release(ci);
    }
    ci = NULL;
    if (IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICDefaultFormatConverter, &ci) == S_OK && ci) {
        IWICFormatConverterInfo *fci = NULL;
        if (IWICComponentInfo_QueryInterface(ci, &IID_IWICFormatConverterInfo, (void **)&fci) == S_OK && fci) {
            UINT act = 0x4444;
            CHECK(IWICFormatConverterInfo_GetPixelFormats(fci, 4, (GUID *)g_ro_page, &act) == E_INVALIDARG && act == 0x4444,
                  "ConverterInfo::GetPixelFormats(RO) non-clobber");
            IWICFormatConverterInfo_Release(fci);
        }
        IWICComponentInfo_Release(ci);
    }

    check_ro_untouched("test_wic_codecs");
}

/* ================================================================== 3. wic_meta.cpp */
static void test_wic_meta(IWICImagingFactory *fac)
{
    HRESULT hr;
    IWICComponentFactory *cfac = NULL;
    hr = IWICImagingFactory_QueryInterface(fac, &IID_IWICComponentFactory, (void **)&cfac);
    CHECK(hr == S_OK && cfac, "QI IWICComponentFactory hr=%#lx", (unsigned long)hr);
    if (!cfac) return;

    /* 3a. MetadataReader bad vendor upfront probe (with s==NULL and with stream) */
    IWICMetadataReader *bad_mr = (IWICMetadataReader *)(uintptr_t)0xdead;
    CHECK(IWICComponentFactory_CreateMetadataReader(cfac, &kGUID_MetadataFormatChunktEXt, (const GUID *)g_na_page, 0, NULL, &bad_mr) == E_INVALIDARG &&
          bad_mr == (IWICMetadataReader *)(uintptr_t)0xdead, "CreateMetadataReader(NA vendor, s=NULL)");
    IStream *vstm = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &vstm) == S_OK && vstm) {
        static const BYTE text_chunk[] = { 0,0,0,7, 't','E','X','t', 'k','e','y',0,'v','a','l', 0,0,0,0 };
        ULONG wr = 0;
        IStream_Write(vstm, text_chunk, sizeof(text_chunk), &wr);
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(vstm, z, STREAM_SEEK_SET, NULL);
        CHECK(IWICComponentFactory_CreateMetadataReaderFromContainer(cfac, &GUID_ContainerFormatPng, (const GUID *)g_na_page, 0, vstm, &bad_mr) == E_INVALIDARG,
              "CreateMetadataReaderFromContainer(NA vendor)");
        ULARGE_INTEGER cur_pos = { { 99, 0 } };
        IStream_Seek(vstm, z, STREAM_SEEK_CUR, &cur_pos);
        CHECK(cur_pos.QuadPart == 0, "CreateMetadataReaderFromContainer(NA vendor) preserves seek pos=%llu",
              (unsigned long long)cur_pos.QuadPart);
        IStream_Release(vstm);
    }

    /* 3a. MetadataWriter + PersistStream + StreamProvider + EnumItems */
    IWICMetadataWriter *mw = NULL;
    hr = IWICComponentFactory_CreateMetadataWriter(cfac, &kGUID_MetadataFormatChunktEXt, NULL, 0, &mw);
    CHECK(hr == S_OK && mw, "CreateMetadataWriter(tEXt) hr=%#lx", (unsigned long)hr);
    if (mw) {
        CHECK(IWICMetadataWriter_GetMetadataFormat(mw, (GUID *)g_ro_page) == E_INVALIDARG, "MetaWriter::GetMetadataFormat(RO)");
        CHECK(IWICMetadataWriter_GetCount(mw, (UINT *)g_ro_page) == E_INVALIDARG, "MetaWriter::GetCount(RO)");
        CHECK(IWICMetadataWriter_GetEnumerator(mw, (IWICEnumMetadataItem **)g_ro_page) == E_INVALIDARG, "MetaWriter::GetEnumerator(RO)");

        /* Set a valid entry */
        PROPVARIANT id, val;
        memset(&id, 0, sizeof(id));
        memset(&val, 0, sizeof(val));
        id.vt = VT_LPSTR;  id.pszVal = (LPSTR)"Author";
        val.vt = VT_LPSTR; val.pszVal = (LPSTR)"Timon";
        CHECK(IWICMetadataWriter_SetValue(mw, NULL, &id, &val) == S_OK, "MetaWriter::SetValue ok");

        /* Craft PROPVARIANT with unreadable inner string/GUID pointers -> must NOT crash */
        PROPVARIANT bad_wstr, bad_astr, bad_guid, out_pv;
        memset(&bad_wstr, 0, sizeof(bad_wstr));
        memset(&bad_astr, 0, sizeof(bad_astr));
        memset(&bad_guid, 0, sizeof(bad_guid));
        memset(&out_pv, 0, sizeof(out_pv));
        bad_wstr.vt = VT_LPWSTR; bad_wstr.pwszVal = (LPWSTR)g_na_page;
        bad_astr.vt = VT_LPSTR;  bad_astr.pszVal  = (LPSTR)g_na_page;
        bad_guid.vt = VT_CLSID;  bad_guid.puuid   = (CLSID *)g_na_page;
        CHECK(IWICMetadataWriter_GetValue(mw, NULL, &bad_wstr, &out_pv) == WINCODEC_ERR_PROPERTYNOTFOUND,
              "MetaWriter::GetValue(NA VT_LPWSTR)");
        CHECK(IWICMetadataWriter_GetValue(mw, NULL, &bad_astr, &out_pv) == WINCODEC_ERR_PROPERTYNOTFOUND,
              "MetaWriter::GetValue(NA VT_LPSTR)");
        CHECK(IWICMetadataWriter_GetValue(mw, NULL, &bad_guid, &out_pv) == E_INVALIDARG,
              "MetaWriter::GetValue(NA VT_CLSID)");
        CHECK(IWICMetadataWriter_RemoveValue(mw, NULL, &bad_wstr) == WINCODEC_ERR_PROPERTYNOTFOUND,
              "MetaWriter::RemoveValue(NA VT_LPWSTR)");

        /* PersistStream & StreamProvider (SysvScopedLock sites!) */
        IWICPersistStream *ps = NULL;
        if (IWICMetadataWriter_QueryInterface(mw, &IID_IWICPersistStream, (void **)&ps) == S_OK && ps) {
            CHECK(IWICPersistStream_GetClassID(ps, (CLSID *)g_ro_page) == E_INVALIDARG, "PersistStream::GetClassID(RO)");
            CHECK(IWICPersistStream_GetSizeMax(ps, (ULARGE_INTEGER *)g_ro_page) == E_INVALIDARG, "PersistStream::GetSizeMax(RO)");
            XMM_BEGIN();
            hr = IWICPersistStream_IsDirty(ps);
            XMM_CHECK("PersistStream::IsDirty");
            CHECK(hr == S_OK, "PersistStream::IsDirty ok");
            IWICPersistStream_Release(ps);
        }
        IWICStreamProvider *sp = NULL;
        if (IWICMetadataWriter_QueryInterface(mw, &IID_IWICStreamProvider, (void **)&sp) == S_OK && sp) {
            CHECK(IWICStreamProvider_GetPersistOptions(sp, (DWORD *)g_ro_page) == E_INVALIDARG, "StreamProv::GetPersistOptions(RO)");
            CHECK(IWICStreamProvider_GetPreferredVendorGUID(sp, (GUID *)g_ro_page) == E_INVALIDARG, "StreamProv::GetPreferredVendorGUID(RO)");
            DWORD opts = 0x55;
            GUID vg = { 0 };
            XMM_BEGIN();
            CHECK(IWICStreamProvider_GetPersistOptions(sp, &opts) == S_OK, "StreamProv::GetPersistOptions ok");
            CHECK(IWICStreamProvider_GetPreferredVendorGUID(sp, &vg) == S_OK, "StreamProv::GetPreferredVendorGUID ok");
            XMM_CHECK("StreamProv getters");
            IWICStreamProvider_Release(sp);
        }

        /* EnumItems (Skip/Reset SysvScopedLock + Clone/Next fault safety) */
        IWICEnumMetadataItem *en = NULL;
        if (IWICMetadataWriter_GetEnumerator(mw, &en) == S_OK && en) {
            CHECK(IWICEnumMetadataItem_Clone(en, (IWICEnumMetadataItem **)g_ro_page) == E_INVALIDARG, "EnumItems::Clone(RO)");
            XMM_BEGIN();
            CHECK(IWICEnumMetadataItem_Skip(en, 1) == S_OK, "EnumItems::Skip");
            CHECK(IWICEnumMetadataItem_Reset(en) == S_OK, "EnumItems::Reset");
            XMM_CHECK("EnumItems::Skip/Reset");
            PROPVARIANT gi, gv;
            memset(&gi, 0, sizeof(gi));
            memset(&gv, 0, sizeof(gv));
            ULONG fetched = 0;
            CHECK(IWICEnumMetadataItem_Next(en, 1, NULL, &gi, &gv, &fetched) == S_OK && fetched == 1 &&
                  gv.vt == VT_LPSTR && gv.pszVal && strcmp(gv.pszVal, "Timon") == 0, "EnumItems::Next ok");
            PropVariantClear(&gi);
            PropVariantClear(&gv);
            IWICEnumMetadataItem_Release(en);
        }

        UINT cnt = 0;
        XMM_BEGIN();
        hr = IWICMetadataWriter_GetCount(mw, &cnt);
        XMM_CHECK("MetaWriter::GetCount");
        CHECK(hr == S_OK && cnt == 1, "MetaWriter::GetCount ok");

        IWICMetadataWriter_Release(mw);
    }

    /* 3b. QueryWriter & EnumStrings fault-safety */
    IWICMetadataQueryWriter *qw = NULL;
    hr = IWICImagingFactory_CreateQueryWriter(fac, &kGUID_MetadataFormatChunktEXt, NULL, &qw);
    CHECK(hr == S_OK && qw, "CreateQueryWriter hr=%#lx", (unsigned long)hr);
    if (qw) {
        CHECK(IWICMetadataQueryWriter_GetContainerFormat(qw, (GUID *)g_ro_page) == E_INVALIDARG, "QueryWriter::GetContainerFormat(RO)");
        UINT act = 0x8888;
        CHECK(IWICMetadataQueryWriter_GetLocation(qw, 32, (WCHAR *)g_ro_page, &act) == E_INVALIDARG && act == 0x8888,
              "QueryWriter::GetLocation(RO) non-clobber");
        CHECK(IWICMetadataQueryWriter_GetEnumerator(qw, (IEnumString **)g_ro_page) == E_INVALIDARG, "QueryWriter::GetEnumerator(RO)");

        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_LPSTR; pv.pszVal = (LPSTR)"val1";
        CHECK(IWICMetadataQueryWriter_SetMetadataByName(qw, L"/{str=Key1}", &pv) == S_OK, "QW::SetMetadataByName");

        IEnumString *es = NULL;
        if (IWICMetadataQueryWriter_GetEnumerator(qw, &es) == S_OK && es) {
            CHECK(IEnumString_Next(es, 1, (LPOLESTR *)g_ro_page, NULL) == E_INVALIDARG, "EnumStrings::Next(RO out)");
            LPOLESTR s_out[2] = { (LPOLESTR)(uintptr_t)0x1111, NULL };
            CHECK(IEnumString_Next(es, 1, s_out, (ULONG *)g_ro_page) == E_INVALIDARG && s_out[0] == (LPOLESTR)(uintptr_t)0x1111,
                  "EnumStrings::Next(RO fetched) non-clobber");
            CHECK(IEnumString_Clone(es, (IEnumString **)g_ro_page) == E_INVALIDARG, "EnumStrings::Clone(RO)");
            ULONG fetched = 0;
            CHECK(IEnumString_Next(es, 1, s_out, &fetched) == S_OK && fetched == 1 && s_out[0] != NULL, "EnumStrings::Next ok");
            CoTaskMemFree(s_out[0]);
            IEnumString_Release(es);
        }
        IWICMetadataQueryWriter_Release(qw);
    }

    /* 3c. MetadataReaderInfo & MetadataWriterInfo fault-safety & multi-out non-clobber */
    IWICComponentInfo *ci = NULL;
    if (IWICImagingFactory_CreateComponentInfo(fac, &kCLSID_WICPngTextMetadataReader, &ci) == S_OK && ci) {
        IWICMetadataReaderInfo *mri = NULL;
        if (IWICComponentInfo_QueryInterface(ci, &IID_IWICMetadataReaderInfo, (void **)&mri) == S_OK && mri) {
            CHECK(IWICMetadataReaderInfo_GetComponentType(mri, (WICComponentType *)g_ro_page) == E_INVALIDARG, "MetaReaderInfo::GetComponentType(RO)");
            CHECK(IWICMetadataReaderInfo_GetMetadataFormat(mri, (GUID *)g_ro_page) == E_INVALIDARG, "MetaReaderInfo::GetMetadataFormat(RO)");
            CHECK(IWICMetadataReaderInfo_CreateInstance(mri, (IWICMetadataReader **)g_ro_page) == E_INVALIDARG, "MetaReaderInfo::CreateInstance(RO)");
            UINT cnt = 0x5555, act = 0x6666;
            CHECK(IWICMetadataReaderInfo_GetPatterns(mri, &GUID_ContainerFormatPng, 256, (WICMetadataPattern *)g_ro_page, &cnt, &act) == E_INVALIDARG &&
                  cnt == 0x5555 && act == 0x6666, "MetaReaderInfo::GetPatterns multi-out non-clobber");
            BYTE pat_buf[256];
            CHECK(IWICMetadataReaderInfo_GetPatterns(mri, &GUID_ContainerFormatPng, sizeof(pat_buf), (WICMetadataPattern *)pat_buf, &cnt, &act) == S_OK &&
                  cnt == 1 && act > sizeof(WICMetadataPattern), "MetaReaderInfo::GetPatterns ok");
            IWICMetadataReaderInfo_Release(mri);
        }
        IWICComponentInfo_Release(ci);
    }
    ci = NULL;
    if (IWICImagingFactory_CreateComponentInfo(fac, &kCLSID_WICPngTextMetadataWriter, &ci) == S_OK && ci) {
        IWICMetadataWriterInfo *mwi = NULL;
        if (IWICComponentInfo_QueryInterface(ci, &IID_IWICMetadataWriterInfo, (void **)&mwi) == S_OK && mwi) {
            CHECK(IWICMetadataWriterInfo_CreateInstance(mwi, (IWICMetadataWriter **)g_ro_page) == E_INVALIDARG, "MetaWriterInfo::CreateInstance(RO)");
            UINT act = 0x7777;
            CHECK(IWICMetadataWriterInfo_GetHeader(mwi, &GUID_ContainerFormatPng, 256, (WICMetadataHeader *)g_ro_page, &act) == E_INVALIDARG &&
                  act == 0x7777, "MetaWriterInfo::GetHeader multi-out non-clobber");
            BYTE hdr_buf[128];
            CHECK(IWICMetadataWriterInfo_GetHeader(mwi, &GUID_ContainerFormatPng, sizeof(hdr_buf), (WICMetadataHeader *)hdr_buf, &act) == S_OK &&
                  act == sizeof(WICMetadataHeader) + 8, "MetaWriterInfo::GetHeader ok");
            IWICMetadataWriterInfo_Release(mwi);
        }
        IWICComponentInfo_Release(ci);
    }

    IWICComponentFactory_Release(cfac);
    check_ro_untouched("test_wic_meta");
}

int main(void)
{
    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc pages");
    if (!g_ro_page || !g_na_page) return 1;
    for (int i = 0; i < 4096; i++) g_ro_page[i] = (uint8_t)((i * 37 + 19) & 0xff);
    memcpy(g_ro_ref, g_ro_page, 4096);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac, "CoCreateInstance(WICImagingFactory) hr=%#lx", (unsigned long)hr);
    if (fac) {
        test_wic_core(fac);
        test_wic_codecs(fac);
        test_wic_meta(fac);
        IWICImagingFactory_Release(fac);
    }

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H88_P3_COM26_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H88_P3_COM26_1440 OK\n");
    return 0;
}
