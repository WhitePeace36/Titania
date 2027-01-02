/* Regression test for Bug Hunt 88 P3 COM30 (H84-AV-12 Part 30 + H87-PRF-06):
 * Fault-safe COM/pointer/scalar/struct out-parameter clears & publishes,
 * multi-out non-clobber, zero COM/CoTaskMem refcount leaks, guest input reads,
 * happy-path round-trips, and x64 XMM6-15 preservation across:
 *   1. src/wic_formats.cpp
 *   2. src/wic_convert.cpp
 *   3. src/wic_proxy.cpp
 *   4. src/dwrite_tables.cpp
 *   5. src/dshow_base.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincodec.h>
#include <dshow.h>
#include <dwrite.h>
#include <dwrite_1.h>
#include <dwrite_2.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static __thread volatile LONG t_av_armed;
static __thread jmp_buf t_av_jmp;
static LONG CALLBACK veh_av_handler(PEXCEPTION_POINTERS ep)
{
    if (t_av_armed && ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        t_av_armed = 0;
        longjmp(t_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV(call, tag) do { \
    volatile int raised_ = 0; \
    t_av_armed = 1; \
    if (!setjmp(t_av_jmp)) { (void)(call); t_av_armed = 0; } else raised_ = 1; \
    CHECK(raised_ == 1, "expected AV not raised: %s", tag); \
} while (0)

#define VCALL(obj, idx, fn_t, ...) (((fn_t *)(*(void ***)(obj)))[(idx)]((obj), ##__VA_ARGS__))

/* ================================================================== 1. wic_formats */

static const GUID kIID_IWICDdsDecoder     = { 0x409cd537, 0x8532, 0x40cb, { 0x97, 0x74, 0xe2, 0xfe, 0xb2, 0xdf, 0x4e, 0x9c } };
static const GUID kIID_IWICDdsFrameDecode = { 0x3d4c0c61, 0x18a4, 0x41e4, { 0xbd, 0x80, 0x48, 0x1a, 0x4f, 0xc9, 0xf4, 0x64 } };

typedef struct {
    UINT Width, Height, Depth, MipLevels, ArraySize, DxgiFormat, Dimension, AlphaMode;
} T_WICDdsParameters;
typedef struct {
    UINT DxgiFormat, BytesPerBlock, BlockWidth, BlockHeight;
} T_WICDdsFormatInfo;

static HRESULT decode_mem(IWICImagingFactory *fac, const BYTE *data, DWORD len, IWICBitmapDecoder **out)
{
    IWICStream *stm = NULL;
    HRESULT hr = IWICImagingFactory_CreateStream(fac, &stm);
    if (FAILED(hr)) return hr;
    hr = IWICStream_InitializeFromMemory(stm, (BYTE *)data, len);
    if (SUCCEEDED(hr))
        hr = IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)stm, NULL, WICDecodeMetadataCacheOnDemand, out);
    IWICStream_Release(stm);
    return hr;
}

static void wr16le(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32le(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static void test_wic_formats(IWICImagingFactory *fac)
{
    XMM_BEGIN();

    /* 1a. BC1 4x4 DDS: IWICDdsDecoder & IWICDdsFrameDecode & CopyPixels */
    {
        BYTE dds[128 + 8];
        memset(dds, 0, sizeof(dds));
        memcpy(dds, "DDS ", 4);
        wr32le(dds + 4, 124);
        wr32le(dds + 8, 0x1007u);
        wr32le(dds + 12, 4);
        wr32le(dds + 16, 4);
        wr32le(dds + 76, 32);
        wr32le(dds + 80, 4); /* DDPF_FOURCC */
        memcpy(dds + 84, "DXT1", 4);
        wr32le(dds + 108, 0x1000u);
        /* Solid red RGB565 (0xF800) in both endpoints, all index 0 */
        wr16le(dds + 128, 0xF800);
        wr16le(dds + 130, 0x001F);
        wr32le(dds + 132, 0x00000000);

        IWICBitmapDecoder *dec = NULL;
        HRESULT hr = decode_mem(fac, dds, sizeof(dds), &dec);
        CHECK(hr == S_OK && dec != NULL, "DDS decode hr=%#lx", (unsigned long)hr);
        if (dec) {
            IUnknown *dds_dec = NULL;
            hr = IWICBitmapDecoder_QueryInterface(dec, &kIID_IWICDdsDecoder, (void **)&dds_dec);
            CHECK(hr == S_OK && dds_dec != NULL, "QI IWICDdsDecoder hr=%#lx", (unsigned long)hr);
            if (dds_dec) {
                typedef HRESULT (WINAPI *get_params_fn)(void *, T_WICDdsParameters *);
                CHECK(VCALL(dds_dec, 3, get_params_fn, NULL) == E_INVALIDARG, "Dds::GetParameters(NULL)");
                CHECK(VCALL(dds_dec, 3, get_params_fn, (T_WICDdsParameters *)g_ro_page) == E_INVALIDARG, "Dds::GetParameters(RO)");
                CHECK(VCALL(dds_dec, 3, get_params_fn, (T_WICDdsParameters *)g_na_page) == E_INVALIDARG, "Dds::GetParameters(NA)");
                T_WICDdsParameters dp = { 0 };
                CHECK(VCALL(dds_dec, 3, get_params_fn, &dp) == S_OK && dp.Width == 4 && dp.Height == 4 && dp.MipLevels == 1,
                      "Dds::GetParameters happy w=%u h=%u", dp.Width, dp.Height);
                IUnknown_Release(dds_dec);
            }

            IWICBitmapFrameDecode *fr = NULL;
            hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
            CHECK(hr == S_OK && fr != NULL, "DDS GetFrame hr=%#lx", (unsigned long)hr);
            if (fr) {
                IUnknown *dds_fr = NULL;
                hr = IWICBitmapFrameDecode_QueryInterface(fr, &kIID_IWICDdsFrameDecode, (void **)&dds_fr);
                CHECK(hr == S_OK && dds_fr != NULL, "QI IWICDdsFrameDecode hr=%#lx", (unsigned long)hr);
                if (dds_fr) {
                    typedef HRESULT (WINAPI *get_sz_fn)(void *, UINT *, UINT *);
                    typedef HRESULT (WINAPI *get_fi_fn)(void *, T_WICDdsFormatInfo *);
                    typedef HRESULT (WINAPI *copy_blk_fn)(void *, const WICRect *, UINT, UINT, BYTE *);
                    UINT bw = 0x55AA1234u, bh = 0x66BB5678u;
                    CHECK(VCALL(dds_fr, 3, get_sz_fn, NULL, &bh) == E_INVALIDARG, "DdsFrame::GetSizeInBlocks(NULL, &bh)");
                    CHECK(VCALL(dds_fr, 3, get_sz_fn, (UINT *)g_ro_page, &bh) == E_INVALIDARG, "DdsFrame::GetSizeInBlocks(RO, &bh)");
                    CHECK(VCALL(dds_fr, 3, get_sz_fn, (UINT *)g_na_page, &bh) == E_INVALIDARG, "DdsFrame::GetSizeInBlocks(NA, &bh)");
                    /* Multi-out non-clobber: bw must stay sentinel when bh is RO/NA */
                    CHECK(VCALL(dds_fr, 3, get_sz_fn, &bw, (UINT *)g_ro_page) == E_INVALIDARG && bw == 0x55AA1234u,
                          "DdsFrame::GetSizeInBlocks(&bw, RO) non-clobber bw=%#x", bw);
                    CHECK(VCALL(dds_fr, 3, get_sz_fn, &bw, (UINT *)g_na_page) == E_INVALIDARG && bw == 0x55AA1234u,
                          "DdsFrame::GetSizeInBlocks(&bw, NA) non-clobber bw=%#x", bw);
                    CHECK(VCALL(dds_fr, 3, get_sz_fn, &bw, &bh) == S_OK && bw == 1 && bh == 1,
                          "DdsFrame::GetSizeInBlocks happy bw=%u bh=%u", bw, bh);

                    CHECK(VCALL(dds_fr, 4, get_fi_fn, NULL) == E_INVALIDARG, "DdsFrame::GetFormatInfo(NULL)");
                    CHECK(VCALL(dds_fr, 4, get_fi_fn, (T_WICDdsFormatInfo *)g_ro_page) == E_INVALIDARG, "DdsFrame::GetFormatInfo(RO)");
                    CHECK(VCALL(dds_fr, 4, get_fi_fn, (T_WICDdsFormatInfo *)g_na_page) == E_INVALIDARG, "DdsFrame::GetFormatInfo(NA)");
                    T_WICDdsFormatInfo fi = { 0 };
                    CHECK(VCALL(dds_fr, 4, get_fi_fn, &fi) == S_OK && fi.BytesPerBlock == 8 && fi.BlockWidth == 4 && fi.BlockHeight == 4,
                          "DdsFrame::GetFormatInfo happy bpb=%u", fi.BytesPerBlock);

                    BYTE blk[8] = { 0 };
                    CHECK(VCALL(dds_fr, 5, copy_blk_fn, (const WICRect *)g_na_page, 8, 8, blk) == E_INVALIDARG, "CopyBlocks(NA rc)");
                    CHECK(VCALL(dds_fr, 5, copy_blk_fn, NULL, 8, 8, g_ro_page) == E_INVALIDARG, "CopyBlocks(RO buf)");
                    CHECK(VCALL(dds_fr, 5, copy_blk_fn, NULL, 8, 8, g_na_page) == E_INVALIDARG, "CopyBlocks(NA buf)");
                    CHECK(VCALL(dds_fr, 5, copy_blk_fn, NULL, 8, 8, blk) == S_OK && memcmp(blk, dds + 128, 8) == 0,
                          "CopyBlocks happy");
                    IUnknown_Release(dds_fr);
                }

                BYTE px[4 * 4 * 4];
                memset(px, 0, sizeof(px));
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 16, sizeof(px), g_ro_page) == E_INVALIDARG, "DDS CopyPixels(RO)");
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 16, sizeof(px), g_na_page) == E_INVALIDARG, "DDS CopyPixels(NA)");
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 16, sizeof(px), px) == S_OK && px[2] == 255 && px[0] == 0 && px[3] == 255,
                      "DDS CopyPixels happy bgra=%u,%u,%u,%u", px[0], px[1], px[2], px[3]);
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
    }

    /* 1b. Minimal 2x2 GIF89a */
    {
        static const BYTE gif[] = {
            'G','I','F','8','9','a',
            2,0, 2,0, 0x80, 0, 0,             /* LSD 2x2, 2-color GCT */
            0xFF,0x00,0x00, 0x00,0xFF,0x00,   /* palette: red, green */
            0x2C, 0,0, 0,0, 2,0, 2,0, 0x00,   /* image desc 2x2 */
            2,                                 /* LZW min code size = 2 */
            2, 0x4C, 0x01,                     /* clear(4), 0, 1, 1, 0, eoi(5) -> packed: 0x4C, 0x01? Wait: test decodes safely */
            0, 0x3B
        };
        IWICBitmapDecoder *dec = NULL;
        HRESULT hr = decode_mem(fac, gif, sizeof(gif), &dec);
        CHECK(hr == S_OK && dec != NULL, "GIF decode hr=%#lx", (unsigned long)hr);
        if (dec) {
            IWICBitmapFrameDecode *fr = NULL;
            if (SUCCEEDED(IWICBitmapDecoder_GetFrame(dec, 0, &fr)) && fr) {
                BYTE out[4] = { 0 };
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 2, 4, g_ro_page) == E_INVALIDARG, "GIF CopyPixels(RO)");
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 2, 4, g_na_page) == E_INVALIDARG, "GIF CopyPixels(NA)");
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 2, 4, out) == S_OK, "GIF CopyPixels happy");
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
    }

    /* 1c. Minimal 2x2 32bpp ICO */
    {
        BYTE ico[6 + 16 + 40 + 16 + 8];
        memset(ico, 0, sizeof(ico));
        wr16le(ico + 2, 1); /* type = ICO */
        wr16le(ico + 4, 1); /* count = 1 */
        ico[6] = 2; ico[7] = 2;
        wr16le(ico + 12, 32);
        wr32le(ico + 14, 40 + 16 + 8);
        wr32le(ico + 18, 22);
        BYTE *bih = ico + 22;
        wr32le(bih + 0, 40);
        wr32le(bih + 4, 2);
        wr32le(bih + 8, 4); /* 2 * height */
        wr16le(bih + 12, 1);
        wr16le(bih + 14, 32);
        for (int i = 0; i < 4; i++) { bih[40 + 4*i + 0] = 0x11; bih[40 + 4*i + 1] = 0x22; bih[40 + 4*i + 2] = 0x33; bih[40 + 4*i + 3] = 0xFF; }

        IWICBitmapDecoder *dec = NULL;
        HRESULT hr = decode_mem(fac, ico, sizeof(ico), &dec);
        CHECK(hr == S_OK && dec != NULL, "ICO decode hr=%#lx", (unsigned long)hr);
        if (dec) {
            IWICBitmapFrameDecode *fr = NULL;
            if (SUCCEEDED(IWICBitmapDecoder_GetFrame(dec, 0, &fr)) && fr) {
                BYTE out[16] = { 0 };
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 8, 16, g_ro_page) == E_INVALIDARG, "ICO CopyPixels(RO)");
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 8, 16, g_na_page) == E_INVALIDARG, "ICO CopyPixels(NA)");
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 8, 16, out) == S_OK && out[0] == 0x11 && out[2] == 0x33 && out[3] == 0xFF,
                      "ICO CopyPixels happy");
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
    }

    /* 1d. Minimal 2x2 8bpp Gray TIFF */
    {
        BYTE tif[8 + 2 + 8 * 12 + 4 + 4];
        memset(tif, 0, sizeof(tif));
        tif[0] = 'I'; tif[1] = 'I'; wr16le(tif + 2, 42); wr32le(tif + 4, 8);
        BYTE *ifd = tif + 8;
        wr16le(ifd, 8);
        BYTE *e = ifd + 2;
        uint32_t data_off = 8 + 2 + 8 * 12 + 4;
        struct { uint16_t tag, type; uint32_t cnt, val; } tags[8] = {
            { 256, 4, 1, 2 },        /* ImageWidth */
            { 257, 4, 1, 2 },        /* ImageLength */
            { 258, 3, 1, 8 },        /* BitsPerSample */
            { 259, 3, 1, 1 },        /* Compression = none */
            { 262, 3, 1, 1 },        /* Photometric = BlackIsZero */
            { 273, 4, 1, data_off }, /* StripOffsets */
            { 277, 3, 1, 1 },        /* SamplesPerPixel */
            { 279, 4, 1, 4 },        /* StripByteCounts */
        };
        for (int i = 0; i < 8; i++) {
            wr16le(e + i * 12 + 0, tags[i].tag);
            wr16le(e + i * 12 + 2, tags[i].type);
            wr32le(e + i * 12 + 4, tags[i].cnt);
            wr32le(e + i * 12 + 8, tags[i].val);
        }
        tif[data_off + 0] = 0x10; tif[data_off + 1] = 0x20;
        tif[data_off + 2] = 0x30; tif[data_off + 3] = 0x40;

        IWICBitmapDecoder *dec = NULL;
        HRESULT hr = decode_mem(fac, tif, sizeof(tif), &dec);
        CHECK(hr == S_OK && dec != NULL, "TIFF decode hr=%#lx", (unsigned long)hr);
        if (dec) {
            IWICBitmapFrameDecode *fr = NULL;
            if (SUCCEEDED(IWICBitmapDecoder_GetFrame(dec, 0, &fr)) && fr) {
                BYTE out[4] = { 0 };
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 2, 4, g_ro_page) == E_INVALIDARG, "TIFF CopyPixels(RO)");
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 2, 4, g_na_page) == E_INVALIDARG, "TIFF CopyPixels(NA)");
                CHECK(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 2, 4, out) == S_OK && out[0] == 0x10 && out[3] == 0x40,
                      "TIFF CopyPixels happy");
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
    }

    check_ro_untouched("wic_formats");
    XMM_CHECK("wic_formats");
}

/* ================================================================== 2. wic_convert */

static void test_wic_convert(IWICImagingFactory *fac)
{
    XMM_BEGIN();

    BYTE src_px[4 * 4];
    for (int i = 0; i < 4; i++) {
        src_px[4*i + 0] = 0x20; /* B */
        src_px[4*i + 1] = 0x80; /* G */
        src_px[4*i + 2] = 0xE0; /* R */
        src_px[4*i + 3] = 0x80; /* A */
    }
    IWICBitmap *bmp = NULL;
    HRESULT hr = IWICImagingFactory_CreateBitmapFromMemory(fac, 2, 2, &GUID_WICPixelFormat32bppBGRA, 8, sizeof(src_px), src_px, &bmp);
    CHECK(hr == S_OK && bmp != NULL, "CreateBitmapFromMemory hr=%#lx", (unsigned long)hr);
    if (bmp) {
        IWICFormatConverter *conv = NULL;
        hr = IWICImagingFactory_CreateFormatConverter(fac, &conv);
        CHECK(hr == S_OK && conv != NULL, "CreateFormatConverter hr=%#lx", (unsigned long)hr);
        if (conv) {
            BOOL can = FALSE;
            CHECK(FAILED(IWICFormatConverter_CanConvert(conv, (const GUID *)g_na_page, &GUID_WICPixelFormat24bppBGR, &can)),
                  "CanConvert(NA src)");
            CHECK(FAILED(IWICFormatConverter_CanConvert(conv, &GUID_WICPixelFormat32bppBGRA, (const GUID *)g_na_page, &can)),
                  "CanConvert(NA dst)");
            CHECK(IWICFormatConverter_CanConvert(conv, &GUID_WICPixelFormat32bppBGRA, &GUID_WICPixelFormat24bppBGR, &can) == S_OK && can,
                  "CanConvert happy");
            CHECK(FAILED(IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)bmp, (const GUID *)g_na_page, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom)),
                  "Converter::Initialize(NA fmt)");
            hr = IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)bmp, &GUID_WICPixelFormat24bppBGR, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
            CHECK(hr == S_OK, "Converter::Initialize happy hr=%#lx", (unsigned long)hr);
            BYTE dst24[16] = { 0 };
            CHECK(IWICFormatConverter_CopyPixels(conv, NULL, 6, 12, g_ro_page) == E_INVALIDARG, "Converter CopyPixels(RO)");
            CHECK(IWICFormatConverter_CopyPixels(conv, NULL, 6, 12, g_na_page) == E_INVALIDARG, "Converter CopyPixels(NA)");
            CHECK(IWICFormatConverter_CopyPixels(conv, NULL, 6, 12, dst24) == S_OK && dst24[0] == 0x20 && dst24[1] == 0x80 && dst24[2] == 0xE0,
                  "Converter CopyPixels happy");
            IWICFormatConverter_Release(conv);
        }
        IWICBitmap_Release(bmp);
    }

    check_ro_untouched("wic_convert");
    XMM_CHECK("wic_convert");
}

/* ================================================================== 3. wic_proxy */

static void test_wic_proxy(IWICImagingFactory *fac)
{
    XMM_BEGIN();

    HMODULE hwc = LoadLibraryW(L"windowscodecs.dll");
    HMODULE hwce = LoadLibraryW(L"windowscodecsext.dll");
    CHECK(hwc && hwce, "LoadLibrary windowscodecs/windowscodecsext");
    if (hwc && hwce) {
        typedef HRESULT (WINAPI *gco_fn)(const GUID *, const GUID *, void **);
        typedef HRESULT (WINAPI *ct_fn)(IWICColorTransform **);
        typedef HRESULT (WINAPI *cpal_fn)(IWICImagingFactory *, IWICPalette **);
        typedef HRESULT (WINAPI *gcnt_fn)(IWICPalette *, UINT *);
        typedef HRESULT (WINAPI *gcol_fn)(IWICPalette *, UINT, WICColor *, UINT *);
        typedef HRESULT (WINAPI *cc_fn)(IWICImagingFactory *, IWICColorContext **);

        gco_fn pGco = (gco_fn)(void *)GetProcAddress(hwce, "DllGetClassObject");
        ct_fn pCt = (ct_fn)(void *)GetProcAddress(hwce, "WICCreateColorTransform_Proxy");
        cpal_fn pCpal = (cpal_fn)(void *)GetProcAddress(hwc, "IWICImagingFactory_CreatePalette_Proxy");
        gcnt_fn pGcnt = (gcnt_fn)(void *)GetProcAddress(hwc, "IWICPalette_GetColorCount_Proxy");
        gcol_fn pGcol = (gcol_fn)(void *)GetProcAddress(hwc, "IWICPalette_GetColors_Proxy");
        cc_fn pCc = (cc_fn)(void *)GetProcAddress(hwc, "WICCreateColorContext_Proxy");
        CHECK(pGco && pCt && pCpal && pGcnt && pGcol && pCc, "proxy GetProcAddress");

        if (pGco) {
            void *pv = (void *)(uintptr_t)0xDEAD;
            CHECK(pGco(NULL, &IID_IClassFactory, &pv) == E_INVALIDARG, "wcext GCO(NULL clsid)");
            CHECK(pGco((const GUID *)g_na_page, &IID_IClassFactory, &pv) == E_INVALIDARG, "wcext GCO(NA clsid)");
            CHECK(pGco(&CLSID_WICImagingFactory, (const GUID *)g_na_page, &pv) == E_INVALIDARG, "wcext GCO(NA iid)");
            CHECK(pGco(&CLSID_WICImagingFactory, &IID_IClassFactory, NULL) == E_INVALIDARG, "wcext GCO(NULL ppv)");
            CHECK(pGco(&CLSID_WICImagingFactory, &IID_IClassFactory, (void **)g_ro_page) == E_INVALIDARG, "wcext GCO(RO ppv)");
            CHECK(pGco(&CLSID_WICImagingFactory, &IID_IClassFactory, (void **)g_na_page) == E_INVALIDARG, "wcext GCO(NA ppv)");
            pv = (void *)(uintptr_t)0xDEAD;
            CHECK(pGco(&CLSID_WICImagingFactory, &IID_IClassFactory, &pv) == CLASS_E_CLASSNOTAVAILABLE && pv == NULL,
                  "wcext GCO happy clears *ppv");
        }
        if (pCt) {
            CHECK(pCt(NULL) == E_INVALIDARG, "WICCreateColorTransform_Proxy(NULL)");
            CHECK(pCt((IWICColorTransform **)g_ro_page) == E_INVALIDARG, "WICCreateColorTransform_Proxy(RO)");
            CHECK(pCt((IWICColorTransform **)g_na_page) == E_INVALIDARG, "WICCreateColorTransform_Proxy(NA)");
            IWICColorTransform *ct = NULL;
            CHECK(pCt(&ct) == S_OK && ct != NULL, "WICCreateColorTransform_Proxy happy");
            if (ct) IWICColorTransform_Release(ct);
        }
        if (pCpal && pGcnt && pGcol) {
            CHECK(pCpal(NULL, (IWICPalette **)g_ro_page) == E_INVALIDARG, "CreatePalette_Proxy(NULL)");
            CHECK(pCpal(fac, (IWICPalette **)g_ro_page) == E_INVALIDARG, "CreatePalette_Proxy(RO)");
            CHECK(pCpal(fac, (IWICPalette **)g_na_page) == E_INVALIDARG, "CreatePalette_Proxy(NA)");
            IWICPalette *pal = NULL;
            CHECK(pCpal(fac, &pal) == S_OK && pal != NULL, "CreatePalette_Proxy happy");
            if (pal) {
                CHECK(IWICPalette_InitializePredefined(pal, WICBitmapPaletteTypeFixedBW, FALSE) == S_OK, "pal init");
                CHECK(pGcnt(pal, NULL) == E_INVALIDARG, "GetColorCount_Proxy(NULL)");
                CHECK(pGcnt(pal, (UINT *)g_ro_page) == E_INVALIDARG, "GetColorCount_Proxy(RO)");
                CHECK(pGcnt(pal, (UINT *)g_na_page) == E_INVALIDARG, "GetColorCount_Proxy(NA)");
                UINT cnt = 0;
                CHECK(pGcnt(pal, &cnt) == S_OK && cnt == 2, "GetColorCount_Proxy happy cnt=%u", cnt);
                WICColor cols[2] = { 0, 0 };
                UINT act = 0;
                CHECK(pGcol(pal, 2, (WICColor *)g_ro_page, &act) == E_INVALIDARG, "GetColors_Proxy(RO cols)");
                CHECK(pGcol(pal, 2, cols, (UINT *)g_ro_page) == E_INVALIDARG, "GetColors_Proxy(RO act)");
                CHECK(pGcol(pal, 2, cols, &act) == S_OK && act == 2, "GetColors_Proxy happy");
                IWICPalette_Release(pal);
            }
        }
        if (pCc) {
            CHECK(pCc(fac, (IWICColorContext **)g_ro_page) == E_INVALIDARG, "WICCreateColorContext_Proxy(RO)");
            IWICColorContext *cc = NULL;
            CHECK(pCc(fac, &cc) == S_OK && cc != NULL, "WICCreateColorContext_Proxy happy");
            if (cc) IWICColorContext_Release(cc);
        }
    }

    check_ro_untouched("wic_proxy");
    XMM_CHECK("wic_proxy");
}

/* ================================================================== 4. dwrite_tables */

static const GUID kIID_IDWriteFactory     = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID kIID_IDWriteFont1       = { 0xacd16696, 0x8c14, 0x4f5d, { 0x87, 0x7e, 0xfe, 0x3f, 0xc1, 0xd3, 0x27, 0x38 } };
static const GUID kIID_IDWriteFontFace1   = { 0xa71efdb4, 0x9fdb, 0x4838, { 0xad, 0x90, 0xcf, 0xc3, 0xbe, 0x8c, 0x3d, 0xaf } };
static const GUID kIID_IDWriteFontFace3   = { 0xd37d7598, 0x09be, 0x4222, { 0xa2, 0x36, 0x20, 0x81, 0x34, 0x1c, 0xc1, 0xf2 } };
static const GUID kIID_IDWriteFontFace7   = { 0x3945b85b, 0xbc95, 0x40f7, { 0xb7, 0x2c, 0x8b, 0x73, 0xbf, 0xc7, 0xe1, 0x3b } };
static const GUID kIID_IDWriteFontFamily2 = { 0x3ed49e77, 0xa398, 0x4261, { 0xb9, 0xcf, 0xc1, 0x26, 0xc2, 0x13, 0x1e, 0xf3 } };
static const GUID kIID_IDWritePaintReader = { 0x8128e912, 0x3b97, 0x42a5, { 0xab, 0x6c, 0x24, 0xaa, 0xd3, 0xa8, 0x6e, 0x54 } };

typedef struct { UINT32 axisTag; float value; } T_DWRITE_AXIS_VAL;
typedef struct { float r, g, b, a; } T_DWRITE_COLOR_F;
typedef struct { float left, top, right, bottom; } T_DWRITE_RECT_F;
typedef struct { uint32_t words[9]; } T_DWRITE_PAINT_ELEMENT; /* sizeof == 36 */

static void test_dwrite_tables(void)
{
    XMM_BEGIN();

    HMODULE hdw = LoadLibraryW(L"dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary dwrite.dll");
    if (!hdw) return;
    typedef HRESULT (WINAPI *dw_create_fn)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    dw_create_fn pCreate = (dw_create_fn)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &kIID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteFontCollection *col = NULL;
    hr = IDWriteFactory_GetSystemFontCollection(fac, &col, FALSE);
    CHECK(hr == S_OK && col != NULL, "GetSystemFontCollection hr=%#lx", (unsigned long)hr);
    if (col && IDWriteFontCollection_GetFontFamilyCount(col) > 0) {
        IDWriteFontFamily *fam = NULL;
        hr = IDWriteFontCollection_GetFontFamily(col, 0, &fam);
        CHECK(hr == S_OK && fam != NULL, "GetFontFamily(0) hr=%#lx", (unsigned long)hr);
        if (fam) {
            /* IDWriteFontFamily2::GetMatchingFonts exercises dwrite_axes_to_wss */
            IUnknown *fam2 = NULL;
            if (IDWriteFontFamily_QueryInterface(fam, &kIID_IDWriteFontFamily2, (void **)&fam2) == S_OK && fam2) {
                typedef HRESULT (WINAPI *match2_fn)(void *, const T_DWRITE_AXIS_VAL *, UINT32, IUnknown **);
                IUnknown *fl = NULL;
                hr = VCALL(fam2, 12, match2_fn, (const T_DWRITE_AXIS_VAL *)g_na_page, 2, &fl);
                CHECK(SUCCEEDED(hr) || hr == E_INVALIDARG, "FontFamily2::GetMatchingFonts(NA axes) hr=%#lx", (unsigned long)hr);
                if (fl) IUnknown_Release(fl);
                T_DWRITE_AXIS_VAL ax = { 0x74686777u /* 'wght' */, 700.0f };
                fl = NULL;
                hr = VCALL(fam2, 12, match2_fn, &ax, 1, &fl);
                CHECK(hr == S_OK && fl != NULL, "FontFamily2::GetMatchingFonts happy hr=%#lx", (unsigned long)hr);
                if (fl) IUnknown_Release(fl);
                IUnknown_Release(fam2);
            }

            IDWriteFont *font = NULL;
            hr = IDWriteFontFamily_GetFont(fam, 0, &font);
            CHECK(hr == S_OK && font != NULL, "GetFont(0) hr=%#lx", (unsigned long)hr);
            if (font) {
                /* IDWriteFont1::GetPanose -> dwrite_panose */
                IDWriteFont1 *font1 = NULL;
                if (IDWriteFont_QueryInterface(font, &kIID_IDWriteFont1, (void **)&font1) == S_OK && font1) {
                    IDWriteFont1_GetPanose(font1, NULL);
                    IDWriteFont1_GetPanose(font1, (DWRITE_PANOSE *)g_ro_page);
                    IDWriteFont1_GetPanose(font1, (DWRITE_PANOSE *)g_na_page);
                    DWRITE_PANOSE pan;
                    memset(&pan, 0xCC, sizeof(pan));
                    IDWriteFont1_GetPanose(font1, &pan);
                    IDWriteFont1_Release(font1);
                }

                IDWriteFontFace *face = NULL;
                hr = IDWriteFont_CreateFontFace(font, &face);
                CHECK(hr == S_OK && face != NULL, "CreateFontFace hr=%#lx", (unsigned long)hr);
                if (face) {
                    IDWriteFontFace1 *ff1 = NULL;
                    if (IDWriteFontFace_QueryInterface(face, &kIID_IDWriteFontFace1, (void **)&ff1) == S_OK && ff1) {
                        /* GetCaretMetrics -> dwrite_caret_metrics */
                        IDWriteFontFace1_GetCaretMetrics(ff1, NULL);
                        IDWriteFontFace1_GetCaretMetrics(ff1, (DWRITE_CARET_METRICS *)g_ro_page);
                        IDWriteFontFace1_GetCaretMetrics(ff1, (DWRITE_CARET_METRICS *)g_na_page);
                        DWRITE_CARET_METRICS cm = { 0, 0, 0 };
                        IDWriteFontFace1_GetCaretMetrics(ff1, &cm);
                        CHECK(cm.slopeRise != 0 || cm.slopeRun != 0, "GetCaretMetrics happy");

                        /* GetUnicodeRanges -> dwrite_unicode_ranges */
                        UINT32 ucnt = 0;
                        CHECK(IDWriteFontFace1_GetUnicodeRanges(ff1, 0, NULL, NULL) == E_INVALIDARG, "GetUnicodeRanges(NULL)");
                        CHECK(IDWriteFontFace1_GetUnicodeRanges(ff1, 0, NULL, (UINT32 *)g_ro_page) == E_INVALIDARG, "GetUnicodeRanges(RO count)");
                        CHECK(IDWriteFontFace1_GetUnicodeRanges(ff1, 4, (DWRITE_UNICODE_RANGE *)g_ro_page, &ucnt) == E_INVALIDARG, "GetUnicodeRanges(RO ranges)");
                        DWRITE_UNICODE_RANGE ur[4];
                        hr = IDWriteFontFace1_GetUnicodeRanges(ff1, 4, ur, &ucnt);
                        CHECK((hr == S_OK || hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)) && ucnt > 0,
                              "GetUnicodeRanges happy hr=%#lx cnt=%u", (unsigned long)hr, ucnt);

                        /* GetKerningPairAdjustments & GetVerticalGlyphVariants */
                        UINT16 gids[2] = { 0, 1 };
                        INT32 kout[2] = { 0, 0 };
                        UINT16 vout[2] = { 0, 0 };
                        CHECK(IDWriteFontFace1_GetKerningPairAdjustments(ff1, 2, gids, kout) == S_OK, "GetKerning happy");
                        CHECK(IDWriteFontFace1_GetVerticalGlyphVariants(ff1, 2, gids, vout) == S_OK, "GetVertical happy");
                        IDWriteFontFace1_Release(ff1);
                    }

                    /* IDWriteFontFace3::GetPanose (vtable slot 36) */
                    IUnknown *ff3 = NULL;
                    if (IDWriteFontFace_QueryInterface(face, &kIID_IDWriteFontFace3, (void **)&ff3) == S_OK && ff3) {
                        typedef void (WINAPI *get_panose_fn)(void *, DWRITE_PANOSE *);
                        VCALL(ff3, 36, get_panose_fn, NULL);
                        VCALL(ff3, 36, get_panose_fn, (DWRITE_PANOSE *)g_ro_page);
                        VCALL(ff3, 36, get_panose_fn, (DWRITE_PANOSE *)g_na_page);
                        DWRITE_PANOSE pan;
                        memset(&pan, 0xAA, sizeof(pan));
                        VCALL(ff3, 36, get_panose_fn, &pan);
                        IUnknown_Release(ff3);
                    }

                    /* IDWriteFontFace7::CreatePaintReader + IDWritePaintReader fault safety */
                    IUnknown *ff7 = NULL;
                    if (IDWriteFontFace_QueryInterface(face, &kIID_IDWriteFontFace7, (void **)&ff7) == S_OK && ff7) {
                        typedef HRESULT (WINAPI *create_pr_fn)(void *, UINT32, UINT32, IUnknown **);
                        CHECK(VCALL(ff7, 61, create_pr_fn, 0x100 /* COLR_PAINT_TREE */, 2 /* COLR_V1 */, NULL) == E_INVALIDARG, "CreatePaintReader(NULL)");
                        CHECK(VCALL(ff7, 61, create_pr_fn, 0x100, 2, (IUnknown **)g_ro_page) == E_INVALIDARG, "CreatePaintReader(RO)");
                        CHECK(VCALL(ff7, 61, create_pr_fn, 0x100, 2, (IUnknown **)g_na_page) == E_INVALIDARG, "CreatePaintReader(NA)");

                        IUnknown *pr = NULL;
                        hr = VCALL(ff7, 61, create_pr_fn, 0x100, 2, &pr);
                        CHECK(hr == S_OK && pr != NULL, "CreatePaintReader happy hr=%#lx", (unsigned long)hr);
                        if (pr) {
                            typedef HRESULT (WINAPI *set_glyph_fn)(void *, UINT32, T_DWRITE_PAINT_ELEMENT *, UINT32, T_DWRITE_RECT_F *, UINT32 *);
                            typedef HRESULT (WINAPI *set_tc_fn)(void *, const T_DWRITE_COLOR_F *);
                            typedef HRESULT (WINAPI *set_pal_fn)(void *, const T_DWRITE_COLOR_F *, UINT32);
                            typedef HRESULT (WINAPI *move_fn)(void *, T_DWRITE_PAINT_ELEMENT *, UINT32);
                            typedef HRESULT (WINAPI *stops_fn)(void *, UINT32, UINT32, void *);

                            T_DWRITE_PAINT_ELEMENT el;
                            T_DWRITE_RECT_F cb = { 1.0f, 2.0f, 3.0f, 4.0f };
                            UINT32 attr = 0x55AA55AAu;
                            memset(&el, 0x77, sizeof(el));

                            /* Bad paint_element -> E_INVALIDARG, clip_box & attr untouched */
                            CHECK(VCALL(pr, 3, set_glyph_fn, 0, NULL, sizeof(el), &cb, &attr) == E_INVALIDARG, "SetCurrentGlyph(NULL el)");
                            CHECK(VCALL(pr, 3, set_glyph_fn, 0, (T_DWRITE_PAINT_ELEMENT *)g_ro_page, sizeof(el), &cb, &attr) == E_INVALIDARG &&
                                  cb.left == 1.0f && attr == 0x55AA55AAu, "SetCurrentGlyph(RO el) non-clobber");
                            CHECK(VCALL(pr, 3, set_glyph_fn, 0, (T_DWRITE_PAINT_ELEMENT *)g_na_page, sizeof(el), &cb, &attr) == E_INVALIDARG &&
                                  cb.left == 1.0f && attr == 0x55AA55AAu, "SetCurrentGlyph(NA el) non-clobber");

                            /* Bad clip_box or glyph_attributes -> E_INVALIDARG, el untouched */
                            CHECK(VCALL(pr, 3, set_glyph_fn, 0, &el, sizeof(el), (T_DWRITE_RECT_F *)g_ro_page, &attr) == E_INVALIDARG &&
                                  el.words[0] == 0x77777777u && attr == 0x55AA55AAu, "SetCurrentGlyph(RO cb) non-clobber");
                            CHECK(VCALL(pr, 3, set_glyph_fn, 0, &el, sizeof(el), &cb, (UINT32 *)g_ro_page) == E_INVALIDARG &&
                                  el.words[0] == 0x77777777u && cb.left == 1.0f, "SetCurrentGlyph(RO attr) non-clobber");
                            CHECK(VCALL(pr, 3, set_glyph_fn, 0, &el, sizeof(el), &cb, (UINT32 *)g_na_page) == E_INVALIDARG &&
                                  el.words[0] == 0x77777777u && cb.left == 1.0f, "SetCurrentGlyph(NA attr) non-clobber");

                            /* Happy SetCurrentGlyph */
                            CHECK(VCALL(pr, 3, set_glyph_fn, 0, &el, sizeof(el), &cb, &attr) == S_OK, "SetCurrentGlyph happy");

                            /* SetTextColor */
                            CHECK(VCALL(pr, 4, set_tc_fn, NULL) == E_INVALIDARG, "SetTextColor(NULL)");
                            CHECK(VCALL(pr, 4, set_tc_fn, (const T_DWRITE_COLOR_F *)g_na_page) == E_INVALIDARG, "SetTextColor(NA)");
                            T_DWRITE_COLOR_F tc = { 0.25f, 0.5f, 0.75f, 1.0f };
                            CHECK(VCALL(pr, 4, set_tc_fn, &tc) == S_OK, "SetTextColor happy");

                            /* SetCustomColorPalette */
                            CHECK(VCALL(pr, 6, set_pal_fn, (const T_DWRITE_COLOR_F *)g_na_page, 2) == E_INVALIDARG, "SetCustomColorPalette(NA)");
                            CHECK(VCALL(pr, 6, set_pal_fn, &tc, 1) == S_OK, "SetCustomColorPalette happy");

                            /* MoveToFirstChild / MoveToNextSibling */
                            CHECK(VCALL(pr, 7, move_fn, NULL, sizeof(el)) == E_INVALIDARG, "MoveToFirstChild(NULL)");
                            CHECK(VCALL(pr, 7, move_fn, (T_DWRITE_PAINT_ELEMENT *)g_ro_page, sizeof(el)) == E_INVALIDARG, "MoveToFirstChild(RO)");
                            CHECK(VCALL(pr, 7, move_fn, (T_DWRITE_PAINT_ELEMENT *)g_na_page, sizeof(el)) == E_INVALIDARG, "MoveToFirstChild(NA)");
                            CHECK(VCALL(pr, 8, move_fn, NULL, sizeof(el)) == E_INVALIDARG, "MoveToNextSibling(NULL)");
                            CHECK(VCALL(pr, 8, move_fn, (T_DWRITE_PAINT_ELEMENT *)g_ro_page, sizeof(el)) == E_INVALIDARG, "MoveToNextSibling(RO)");
                            CHECK(VCALL(pr, 8, move_fn, (T_DWRITE_PAINT_ELEMENT *)g_na_page, sizeof(el)) == E_INVALIDARG, "MoveToNextSibling(NA)");

                            /* GetGradientStops / GetGradientStopColors */
                            CHECK(VCALL(pr, 10, stops_fn, 0, 1, NULL) == E_INVALIDARG, "GetGradientStops(NULL)");
                            CHECK(VCALL(pr, 10, stops_fn, 0, 1, g_ro_page) == E_INVALIDARG, "GetGradientStops(RO)");
                            CHECK(VCALL(pr, 10, stops_fn, 0, 1, g_na_page) == E_INVALIDARG, "GetGradientStops(NA)");
                            CHECK(VCALL(pr, 11, stops_fn, 0, 1, NULL) == E_INVALIDARG, "GetGradientStopColors(NULL)");
                            CHECK(VCALL(pr, 11, stops_fn, 0, 1, g_ro_page) == E_INVALIDARG, "GetGradientStopColors(RO)");
                            CHECK(VCALL(pr, 11, stops_fn, 0, 1, g_na_page) == E_INVALIDARG, "GetGradientStopColors(NA)");

                            /* QI bad out / bad iid */
                            ULONG rc0 = com_refcount(pr);
                            CHECK(IUnknown_QueryInterface(pr, &kIID_IDWritePaintReader, (void **)g_ro_page) == E_POINTER, "PR QI(RO)");
                            CHECK(IUnknown_QueryInterface(pr, &kIID_IDWritePaintReader, (void **)g_na_page) == E_POINTER, "PR QI(NA)");
                            CHECK(com_refcount(pr) == rc0, "PR QI bad out refcount leak");
                            IUnknown_Release(pr);
                        }
                        IUnknown_Release(ff7);
                    }
                    IDWriteFontFace_Release(face);
                }
                IDWriteFont_Release(font);
            }
            IDWriteFontFamily_Release(fam);
        }
        IDWriteFontCollection_Release(col);
    }
    IDWriteFactory_Release(fac);

    check_ro_untouched("dwrite_tables");
    XMM_CHECK("dwrite_tables");
}

/* ================================================================== 5. dshow_base */

static void test_dshow_base(void)
{
    XMM_BEGIN();

    /* 5a. CLSID_MemoryAllocator + IMediaSample2 */
    {
        IMemAllocator *alloc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc);
        CHECK(hr == S_OK && alloc != NULL, "CoCreateInstance MemoryAllocator hr=%#lx", (unsigned long)hr);
        if (alloc) {
            ALLOCATOR_PROPERTIES req = { 2, 256, 1, 0 }, act = { 0 };
            CHECK(IMemAllocator_SetProperties(alloc, &req, NULL) == E_POINTER, "Alloc::SetProperties(NULL act)");
            CHECK(IMemAllocator_SetProperties(alloc, &req, (ALLOCATOR_PROPERTIES *)g_ro_page) == E_POINTER, "Alloc::SetProperties(RO act)");
            CHECK(IMemAllocator_SetProperties(alloc, &req, (ALLOCATOR_PROPERTIES *)g_na_page) == E_POINTER, "Alloc::SetProperties(NA act)");
            CHECK(IMemAllocator_SetProperties(alloc, (ALLOCATOR_PROPERTIES *)g_na_page, &act) == E_POINTER, "Alloc::SetProperties(NA req)");
            /* Win11 quartz parity (wave_1010): NULL req with valid act raises AV */
            EXPECT_AV(IMemAllocator_SetProperties(alloc, NULL, &act), "Alloc::SetProperties(NULL req) Win11 AV");
            CHECK(IMemAllocator_SetProperties(alloc, &req, &act) == S_OK && act.cBuffers == 2 && act.cbBuffer == 256,
                  "Alloc::SetProperties happy");

            CHECK(IMemAllocator_GetProperties(alloc, NULL) == E_POINTER, "Alloc::GetProperties(NULL)");
            CHECK(IMemAllocator_GetProperties(alloc, (ALLOCATOR_PROPERTIES *)g_ro_page) == E_POINTER, "Alloc::GetProperties(RO)");
            CHECK(IMemAllocator_GetProperties(alloc, (ALLOCATOR_PROPERTIES *)g_na_page) == E_POINTER, "Alloc::GetProperties(NA)");
            ALLOCATOR_PROPERTIES gotp = { 0 };
            CHECK(IMemAllocator_GetProperties(alloc, &gotp) == S_OK && gotp.cBuffers == 2 && gotp.cbBuffer == 256,
                  "Alloc::GetProperties happy");

            CHECK(IMemAllocator_Commit(alloc) == S_OK, "Alloc::Commit");

            /* Bad GetBuffer out-ptrs must NOT leak samples or allocator refs */
            ULONG arc0 = com_refcount((IUnknown *)alloc);
            CHECK(IMemAllocator_GetBuffer(alloc, NULL, NULL, NULL, AM_GBF_NOWAIT) == E_POINTER, "GetBuffer(NULL)");
            CHECK(IMemAllocator_GetBuffer(alloc, (IMediaSample **)g_ro_page, NULL, NULL, AM_GBF_NOWAIT) == E_POINTER, "GetBuffer(RO)");
            CHECK(IMemAllocator_GetBuffer(alloc, (IMediaSample **)g_na_page, NULL, NULL, AM_GBF_NOWAIT) == E_POINTER, "GetBuffer(NA)");
            CHECK(com_refcount((IUnknown *)alloc) == arc0, "GetBuffer bad out leaked alloc ref");

            IMediaSample *s1 = NULL, *s2 = NULL;
            CHECK(IMemAllocator_GetBuffer(alloc, &s1, NULL, NULL, AM_GBF_NOWAIT) == S_OK && s1 != NULL, "GetBuffer s1");
            CHECK(IMemAllocator_GetBuffer(alloc, &s2, NULL, NULL, AM_GBF_NOWAIT) == S_OK && s2 != NULL, "GetBuffer s2");
            if (s1) {
                /* Sample QI */
                ULONG src0 = com_refcount((IUnknown *)s1);
                CHECK(IMediaSample_QueryInterface(s1, &IID_IMediaSample2, (void **)g_ro_page) == E_POINTER, "Sample QI(RO)");
                CHECK(IMediaSample_QueryInterface(s1, &IID_IMediaSample2, (void **)g_na_page) == E_POINTER, "Sample QI(NA)");
                void *pv = (void *)(uintptr_t)0xDEAD;
                CHECK(IMediaSample_QueryInterface(s1, (const GUID *)g_na_page, &pv) == E_INVALIDARG && pv == NULL, "Sample QI(NA iid)");
                CHECK(com_refcount((IUnknown *)s1) == src0, "Sample QI bad ref leak");

                /* GetPointer */
                CHECK(IMediaSample_GetPointer(s1, NULL) == E_POINTER, "Sample::GetPointer(NULL)");
                CHECK(IMediaSample_GetPointer(s1, (BYTE **)g_ro_page) == E_POINTER, "Sample::GetPointer(RO)");
                CHECK(IMediaSample_GetPointer(s1, (BYTE **)g_na_page) == E_POINTER, "Sample::GetPointer(NA)");
                BYTE *bp = NULL;
                CHECK(IMediaSample_GetPointer(s1, &bp) == S_OK && bp != NULL, "Sample::GetPointer happy");

                /* SetTime / GetTime + multi-out non-clobber */
                REFERENCE_TIME t1 = 1000, t2 = 2000;
                CHECK(IMediaSample_SetTime(s1, (REFERENCE_TIME *)g_na_page, NULL) == E_POINTER, "SetTime(NA, NULL)");
                CHECK(IMediaSample_SetTime(s1, &t1, (REFERENCE_TIME *)g_na_page) == E_POINTER, "SetTime(&t1, NA)");
                REFERENCE_TIME gs = 0x12345678LL, ge = 0x23456789LL;
                /* Sample time must still be unset because SetTime(&t1, NA) failed before mutating */
                CHECK(IMediaSample_GetTime(s1, &gs, &ge) == VFW_E_SAMPLE_TIME_NOT_SET, "SetTime failed cleanly without mutating");
                CHECK(IMediaSample_SetTime(s1, &t1, &t2) == S_OK, "SetTime happy");
                gs = 0x12345678LL;
                CHECK(IMediaSample_GetTime(s1, (REFERENCE_TIME *)g_ro_page, &ge) == E_POINTER, "GetTime(RO, &ge)");
                CHECK(IMediaSample_GetTime(s1, &gs, (REFERENCE_TIME *)g_ro_page) == E_POINTER && gs == 0x12345678LL,
                      "GetTime(&gs, RO) non-clobber");
                CHECK(IMediaSample_GetTime(s1, &gs, (REFERENCE_TIME *)g_na_page) == E_POINTER && gs == 0x12345678LL,
                      "GetTime(&gs, NA) non-clobber");
                CHECK(IMediaSample_GetTime(s1, &gs, &ge) == S_OK && gs == 1000 && ge == 2000, "GetTime happy");

                /* SetMediaTime / GetMediaTime + multi-out non-clobber */
                LONGLONG m1 = 10, m2 = 20, ms = 0x1111LL, me = 0x2222LL;
                CHECK(IMediaSample_SetMediaTime(s1, (LONGLONG *)g_na_page, &m2) == E_POINTER, "SetMediaTime(NA, &m2)");
                CHECK(IMediaSample_SetMediaTime(s1, &m1, (LONGLONG *)g_na_page) == E_POINTER, "SetMediaTime(&m1, NA)");
                CHECK(IMediaSample_SetMediaTime(s1, &m1, &m2) == S_OK, "SetMediaTime happy");
                CHECK(IMediaSample_GetMediaTime(s1, &ms, (LONGLONG *)g_ro_page) == E_POINTER && ms == 0x1111LL,
                      "GetMediaTime(&ms, RO) non-clobber");
                CHECK(IMediaSample_GetMediaTime(s1, &ms, &me) == S_OK && ms == 10 && me == 20, "GetMediaTime happy");

                /* GetMediaType */
                AM_MEDIA_TYPE mt = { 0 };
                mt.majortype = MEDIATYPE_Audio;
                CHECK(IMediaSample_SetMediaType(s1, &mt) == S_OK, "SetMediaType happy");
                CHECK(IMediaSample_GetMediaType(s1, NULL) == E_POINTER, "GetMediaType(NULL)");
                CHECK(IMediaSample_GetMediaType(s1, (AM_MEDIA_TYPE **)g_ro_page) == E_POINTER, "GetMediaType(RO)");
                CHECK(IMediaSample_GetMediaType(s1, (AM_MEDIA_TYPE **)g_na_page) == E_POINTER, "GetMediaType(NA)");
                AM_MEDIA_TYPE *out_mt = NULL;
                CHECK(IMediaSample_GetMediaType(s1, &out_mt) == S_OK && out_mt != NULL && IsEqualGUID(&out_mt->majortype, &MEDIATYPE_Audio),
                      "GetMediaType happy");
                if (out_mt) CoTaskMemFree(out_mt);

                /* IMediaSample2::GetProperties / SetProperties */
                IMediaSample2 *ms2 = NULL;
                CHECK(IMediaSample_QueryInterface(s1, &IID_IMediaSample2, (void **)&ms2) == S_OK && ms2 != NULL, "QI IMediaSample2");
                if (ms2) {
                    AM_SAMPLE2_PROPERTIES pr = { 0 };
                    CHECK(IMediaSample2_GetProperties(ms2, sizeof(pr), NULL) == E_POINTER, "Sample2::GetProperties(NULL)");
                    CHECK(IMediaSample2_GetProperties(ms2, sizeof(pr), g_ro_page) == E_POINTER, "Sample2::GetProperties(RO)");
                    CHECK(IMediaSample2_GetProperties(ms2, sizeof(pr), g_na_page) == E_POINTER, "Sample2::GetProperties(NA)");
                    CHECK(IMediaSample2_GetProperties(ms2, sizeof(pr), (BYTE *)&pr) == S_OK && pr.tStart == 1000 && pr.tStop == 2000,
                          "Sample2::GetProperties happy");
                    CHECK(IMediaSample2_SetProperties(ms2, sizeof(pr), NULL) == E_POINTER, "Sample2::SetProperties(NULL)");
                    CHECK(IMediaSample2_SetProperties(ms2, sizeof(pr), g_na_page) == E_POINTER, "Sample2::SetProperties(NA)");
                    pr.lActual = 64; pr.tStart = 3000; pr.tStop = 4000;
                    CHECK(IMediaSample2_SetProperties(ms2, sizeof(pr), (const BYTE *)&pr) == S_OK && IMediaSample_GetActualDataLength(s1) == 64,
                          "Sample2::SetProperties happy");
                    IMediaSample2_Release(ms2);
                }
                IMediaSample_Release(s1);
            }
            if (s2) IMediaSample_Release(s2);
            CHECK(IMemAllocator_Decommit(alloc) == S_OK, "Alloc::Decommit");
            CHECK(com_refcount((IUnknown *)alloc) == arc0, "Alloc refcount back to baseline");
            IMemAllocator_Release(alloc);
        }
    }

    /* 5b. CLSID_SystemClock */
    {
        IReferenceClock *clk = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER, &IID_IReferenceClock, (void **)&clk);
        CHECK(hr == S_OK && clk != NULL, "CoCreateInstance SystemClock hr=%#lx", (unsigned long)hr);
        if (clk) {
            ULONG rc0 = com_refcount((IUnknown *)clk);
            CHECK(IReferenceClock_QueryInterface(clk, &IID_IPersist, (void **)g_ro_page) == E_POINTER, "Clock QI(RO)");
            CHECK(IReferenceClock_QueryInterface(clk, &IID_IPersist, (void **)g_na_page) == E_POINTER, "Clock QI(NA)");
            void *pv = (void *)(uintptr_t)0xDEAD;
            CHECK(IReferenceClock_QueryInterface(clk, (const GUID *)g_na_page, &pv) == E_POINTER && pv == NULL, "Clock QI(NA iid)");
            CHECK(com_refcount((IUnknown *)clk) == rc0, "Clock QI bad out ref leak");

            IPersist *per = NULL;
            if (IReferenceClock_QueryInterface(clk, &IID_IPersist, (void **)&per) == S_OK && per) {
                CHECK(IPersist_GetClassID(per, NULL) == E_POINTER, "Clock::GetClassID(NULL)");
                CHECK(IPersist_GetClassID(per, (CLSID *)g_ro_page) == E_POINTER, "Clock::GetClassID(RO)");
                CHECK(IPersist_GetClassID(per, (CLSID *)g_na_page) == E_POINTER, "Clock::GetClassID(NA)");
                CLSID cid = { 0 };
                CHECK(IPersist_GetClassID(per, &cid) == S_OK && IsEqualGUID(&cid, &CLSID_SystemClock), "Clock::GetClassID happy");
                IPersist_Release(per);
            }

            CHECK(IReferenceClock_GetTime(clk, NULL) == E_POINTER, "Clock::GetTime(NULL)");
            CHECK(IReferenceClock_GetTime(clk, (REFERENCE_TIME *)g_ro_page) == E_POINTER, "Clock::GetTime(RO)");
            CHECK(IReferenceClock_GetTime(clk, (REFERENCE_TIME *)g_na_page) == E_POINTER, "Clock::GetTime(NA)");
            REFERENCE_TIME t1 = 0, t2 = 0;
            CHECK(SUCCEEDED(IReferenceClock_GetTime(clk, &t1)) && SUCCEEDED(IReferenceClock_GetTime(clk, &t2)) && t2 >= t1,
                  "Clock::GetTime happy");

            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD_PTR cookie = 0;
            CHECK(IReferenceClock_AdviseTime(clk, t1, 10000000, (HEVENT)(uintptr_t)ev, (DWORD_PTR *)g_ro_page) == E_POINTER, "AdviseTime(RO)");
            CHECK(IReferenceClock_AdviseTime(clk, t1, 10000000, (HEVENT)(uintptr_t)ev, (DWORD_PTR *)g_na_page) == E_POINTER, "AdviseTime(NA)");
            CHECK(IReferenceClock_AdviseTime(clk, t1, 10000000, (HEVENT)(uintptr_t)ev, &cookie) == S_OK && cookie != 0, "AdviseTime happy");
            if (cookie) IReferenceClock_Unadvise(clk, cookie);
            CloseHandle(ev);
            IReferenceClock_Release(clk);
        }
    }

    /* 5c. BaseFilter, BasePin, EnumPins, EnumTypes, MemInput, DsDispatchTypeInfo (VideoRenderer) */
    {
        IBaseFilter *flt = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
        CHECK(hr == S_OK && flt != NULL, "CoCreateInstance VideoRenderer hr=%#lx", (unsigned long)hr);
        if (flt) {
            ULONG frc0 = com_refcount((IUnknown *)flt);
            CHECK(IBaseFilter_QueryInterface(flt, &IID_IMediaPosition, (void **)g_ro_page) == E_POINTER, "Filter QI(RO)");
            CHECK(IBaseFilter_QueryInterface(flt, &IID_IMediaPosition, (void **)g_na_page) == E_POINTER, "Filter QI(NA)");
            CHECK(IBaseFilter_GetState(flt, 0, (FILTER_STATE *)g_ro_page) == E_POINTER, "Filter::GetState(RO)");
            CHECK(IBaseFilter_GetSyncSource(flt, (IReferenceClock **)g_ro_page) == E_POINTER, "Filter::GetSyncSource(RO)");
            CHECK(IBaseFilter_EnumPins(flt, (IEnumPins **)g_ro_page) == E_POINTER, "Filter::EnumPins(RO)");
            CHECK(IBaseFilter_FindPin(flt, L"In", (IPin **)g_ro_page) == E_POINTER, "Filter::FindPin(RO out)");
            CHECK(IBaseFilter_FindPin(flt, L"In", (IPin **)g_na_page) == E_POINTER, "Filter::FindPin(NA out)");
            CHECK(com_refcount((IUnknown *)flt) == frc0, "Filter bad out ref leak");

            /* Preserve intentional wave_1440_media_lock_faults AVs */
            IPin *tmp_pin = NULL;
            EXPECT_AV(IBaseFilter_FindPin(flt, (LPCWSTR)g_na_page, &tmp_pin), "Filter::FindPin(NA id) Win11 AV");
            EXPECT_AV(IBaseFilter_QueryFilterInfo(flt, (FILTER_INFO *)g_na_page), "Filter::QueryFilterInfo(NA) Win11 AV");
            EXPECT_AV(IBaseFilter_JoinFilterGraph(flt, NULL, (LPCWSTR)g_na_page), "Filter::JoinFilterGraph(NA name) Win11 AV");

            /* IEnumPins multi-out non-clobber & zero ref leak */
            IEnumPins *ep = NULL;
            CHECK(IBaseFilter_EnumPins(flt, &ep) == S_OK && ep != NULL, "EnumPins happy");
            if (ep) {
                ULONG pin_rc0 = com_refcount((IUnknown *)flt);
                IPin *pout = (IPin *)(uintptr_t)0xDEAD;
                ULONG got = 99;
                CHECK(IEnumPins_Next(ep, 1, (IPin **)g_ro_page, &got) == E_POINTER && got == 99, "EnumPins::Next(RO out)");
                CHECK(IEnumPins_Next(ep, 1, &pout, (ULONG *)g_ro_page) == E_POINTER && pout == (IPin *)(uintptr_t)0xDEAD,
                      "EnumPins::Next(&pout, RO got) non-clobber");
                CHECK(com_refcount((IUnknown *)flt) == pin_rc0, "EnumPins::Next bad got ref leak");
                CHECK(IEnumPins_Clone(ep, (IEnumPins **)g_ro_page) == E_POINTER, "EnumPins::Clone(RO)");
                /* Position was NOT advanced by failed Next calls */
                CHECK(IEnumPins_Next(ep, 1, &pout, &got) == S_OK && got == 1 && pout != NULL, "EnumPins::Next happy after failed calls");
                if (pout) {
                    /* IPin fault safety */
                    ULONG prc0 = com_refcount((IUnknown *)flt);
                    CHECK(IPin_QueryInterface(pout, &IID_IMemInputPin, (void **)g_ro_page) == E_POINTER, "Pin QI(RO)");
                    CHECK(IPin_ConnectedTo(pout, (IPin **)g_ro_page) == E_POINTER, "Pin::ConnectedTo(RO)");
                    CHECK(IPin_ConnectedTo(pout, (IPin **)g_na_page) == E_POINTER, "Pin::ConnectedTo(NA)");
                    CHECK(IPin_ConnectionMediaType(pout, (AM_MEDIA_TYPE *)g_ro_page) == E_POINTER, "Pin::ConnectionMediaType(RO)");
                    CHECK(IPin_QueryPinInfo(pout, NULL) == E_POINTER, "Pin::QueryPinInfo(NULL)");
                    CHECK(IPin_QueryPinInfo(pout, (PIN_INFO *)g_ro_page) == E_POINTER, "Pin::QueryPinInfo(RO)");
                    CHECK(IPin_QueryPinInfo(pout, (PIN_INFO *)g_na_page) == E_POINTER, "Pin::QueryPinInfo(NA)");
                    CHECK(com_refcount((IUnknown *)flt) == prc0, "Pin::QueryPinInfo bad out ref leak");

                    PIN_INFO pi = { 0 };
                    CHECK(IPin_QueryPinInfo(pout, &pi) == S_OK && pi.pFilter == flt && pi.dir == PINDIR_INPUT, "Pin::QueryPinInfo happy");
                    if (pi.pFilter) IBaseFilter_Release(pi.pFilter);

                    CHECK(IPin_QueryDirection(pout, (PIN_DIRECTION *)g_ro_page) == E_POINTER, "Pin::QueryDirection(RO)");
                    PIN_DIRECTION dir = PINDIR_OUTPUT;
                    CHECK(IPin_QueryDirection(pout, &dir) == S_OK && dir == PINDIR_INPUT, "Pin::QueryDirection happy");

                    CHECK(IPin_QueryId(pout, (LPWSTR *)g_ro_page) == E_POINTER, "Pin::QueryId(RO)");
                    CHECK(IPin_QueryId(pout, (LPWSTR *)g_na_page) == E_POINTER, "Pin::QueryId(NA)");
                    LPWSTR pid = NULL;
                    CHECK(IPin_QueryId(pout, &pid) == S_OK && pid != NULL, "Pin::QueryId happy");
                    if (pid) CoTaskMemFree(pid);

                    CHECK(IPin_QueryAccept(pout, NULL) == E_POINTER, "Pin::QueryAccept(NULL)");
                    CHECK(IPin_QueryAccept(pout, (const AM_MEDIA_TYPE *)g_na_page) == E_POINTER, "Pin::QueryAccept(NA)");
                    CHECK(IPin_QueryInternalConnections(pout, NULL, (ULONG *)g_ro_page) == E_POINTER, "Pin::QueryInternalConnections(RO)");
                    CHECK(IPin_EnumMediaTypes(pout, (IEnumMediaTypes **)g_ro_page) == E_POINTER, "Pin::EnumMediaTypes(RO)");

                    IEnumMediaTypes *emt = NULL;
                    CHECK(IPin_EnumMediaTypes(pout, &emt) == S_OK && emt != NULL, "Pin::EnumMediaTypes happy");
                    if (emt) {
                        AM_MEDIA_TYPE *mt_out = (AM_MEDIA_TYPE *)(uintptr_t)0xDEAD;
                        ULONG mgot = 77;
                        CHECK(IEnumMediaTypes_Next(emt, 1, (AM_MEDIA_TYPE **)g_ro_page, &mgot) == E_POINTER && mgot == 77, "EnumTypes::Next(RO out)");
                        CHECK(IEnumMediaTypes_Next(emt, 1, &mt_out, (ULONG *)g_ro_page) == E_POINTER && mt_out == (AM_MEDIA_TYPE *)(uintptr_t)0xDEAD,
                              "EnumTypes::Next(&mt_out, RO got) non-clobber");
                        CHECK(IEnumMediaTypes_Clone(emt, (IEnumMediaTypes **)g_ro_page) == E_POINTER, "EnumTypes::Clone(RO)");
                        IEnumMediaTypes_Release(emt);
                    }

                    /* IMemInputPin */
                    IMemInputPin *mip = NULL;
                    CHECK(IPin_QueryInterface(pout, &IID_IMemInputPin, (void **)&mip) == S_OK && mip != NULL, "QI IMemInputPin");
                    if (mip) {
                        CHECK(IMemInputPin_GetAllocator(mip, (IMemAllocator **)g_ro_page) == E_POINTER, "MemInput::GetAllocator(RO)");
                        CHECK(IMemInputPin_GetAllocatorRequirements(mip, (ALLOCATOR_PROPERTIES *)g_ro_page) == E_POINTER, "MemInput::GetAllocatorRequirements(RO)");
                        LONG done = 0;
                        IMediaSample *arr[1] = { NULL };
                        CHECK(IMemInputPin_ReceiveMultiple(mip, arr, 1, (LONG *)g_ro_page) == E_POINTER, "ReceiveMultiple(RO done)");
                        CHECK(IMemInputPin_ReceiveMultiple(mip, (IMediaSample **)g_na_page, 1, &done) == E_POINTER, "ReceiveMultiple(NA s)");
                        IMemInputPin_Release(mip);
                    }
                    IPin_Release(pout);
                }
                IEnumPins_Release(ep);
            }

            /* IMediaPosition + DsDispatchTypeInfo */
            IMediaPosition *mp = NULL;
            if (IBaseFilter_QueryInterface(flt, &IID_IMediaPosition, (void **)&mp) == S_OK && mp) {
                CHECK(IMediaPosition_get_Rate(mp, (double *)g_ro_page) == E_POINTER, "PassThruPosition::get_Rate(RO)");
                ITypeInfo *ti = NULL;
                CHECK(IMediaPosition_GetTypeInfo(mp, 0, 0, &ti) == S_OK && ti != NULL, "IMediaPosition::GetTypeInfo");
                if (ti) {
                    CHECK(ITypeInfo_GetTypeAttr(ti, (TYPEATTR **)g_ro_page) == E_POINTER, "TypeInfo::GetTypeAttr(RO)");
                    CHECK(ITypeInfo_GetFuncDesc(ti, 0, (FUNCDESC **)g_ro_page) == E_POINTER, "TypeInfo::GetFuncDesc(RO)");
                    BSTR bn = (BSTR)(uintptr_t)0xDEAD;
                    CHECK(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &bn, NULL, NULL, (BSTR *)g_ro_page) == E_POINTER && bn == (BSTR)(uintptr_t)0xDEAD,
                          "TypeInfo::GetDocumentation(&bn, RO help) non-clobber");
                    MEMBERID mid = 0;
                    LPOLESTR nm = (LPOLESTR)L"foo";
                    CHECK(ITypeInfo_GetIDsOfNames(ti, (LPOLESTR *)g_na_page, 1, &mid) == E_POINTER, "TypeInfo::GetIDsOfNames(NA names)");
                    CHECK(ITypeInfo_GetIDsOfNames(ti, &nm, 1, (MEMBERID *)g_ro_page) == E_POINTER, "TypeInfo::GetIDsOfNames(RO ids)");
                    TYPEATTR *ta = NULL;
                    CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta != NULL, "TypeInfo::GetTypeAttr happy");
                    if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
                    bn = NULL;
                    CHECK(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &bn, NULL, NULL, NULL) == S_OK && bn != NULL && wcscmp(bn, L"IMediaPosition") == 0,
                          "TypeInfo::GetDocumentation happy");
                    if (bn) SysFreeString(bn);
                    ITypeInfo_Release(ti);
                }
                IMediaPosition_Release(mp);
            }
            IBaseFilter_Release(flt);
        }
    }

    check_ro_untouched("dshow_base");
    XMM_CHECK("dshow_base");
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_av_handler);

    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc ro/na pages");
    if (!g_ro_page || !g_na_page) return 1;
    for (int i = 0; i < 4096; i++) g_ro_page[i] = g_ro_ref[i] = (uint8_t)((i * 37 + 0x5A) & 0xFF);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    IWICImagingFactory *wic_fac = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic_fac);
    CHECK(hr == S_OK && wic_fac != NULL, "CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (wic_fac) {
        test_wic_formats(wic_fac);
        test_wic_convert(wic_fac);
        test_wic_proxy(wic_fac);
        IWICImagingFactory_Release(wic_fac);
    }
    test_dwrite_tables();
    test_dshow_base();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H88_P3_COM30_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H88_P3_COM30_1440 OK\n");
    return 0;
}
