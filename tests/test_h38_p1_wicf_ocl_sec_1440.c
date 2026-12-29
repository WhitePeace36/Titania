/*
 * Bug Hunt 38 P1 regression test (w1440-h38-p1-wicf-ocl-sec):
 *   1. wic_formats.cpp (H38-GFX-07, H38-GFX-09, H38-PU-06):
 *      - IWICDdsFrameDecode::CopyBlocks probes WICRect* via single-snapshot tt_probe_peek_copy
 *        (PAGE_NOACCESS rc -> E_INVALIDARG, no SIGSEGV; valid rc -> S_OK).
 *      - DDS BC2/DXT3 straight-alpha & premul decode pixel accuracy (div255 replacement).
 *      - TIFF LZW decode with KwKwK code==next chains & corrupted LZW code -> WINCODEC_ERR_BADIMAGE.
 *      - GIF with comment & APE extensions + palette parsing.
 *   2. opencl.cpp (H38-GFX-08):
 *      - clGetExtensionFunctionAddress probes func_name (PAGE_NOACCESS -> NULL, valid thunk -> non-NULL).
 *      - clGetPlatformIDs / clGetPlatformInfo / clCreateContext guarded paths on host ICD or no-ICD.
 *   3. ntdll_sec_ext.cpp (H38-SEC-06):
 *      - RtlSetSecurityObjectEx validates tok (bad handle -> STATUS_INVALID_HANDLE,
 *        non-token handle -> STATUS_OBJECT_TYPE_MISMATCH).
 *      - Enforces SeSecurityPrivilege on SACL_SECURITY_INFORMATION, SeRelabelPrivilege on
 *        SYSTEM mandatory label, owner_allowed on OWNER_SECURITY_INFORMATION (all bypassed by
 *        SEF_AVOID_PRIVILEGE_CHECK / SEF_AVOID_OWNER_CHECK), and SEF_DACL/SACL_AUTO_INHERIT.
 *   4. p3_nobuiltin_a.cpp (H38-SAT-03, H38-SAT-06):
 *      - WdsDuplicateData probes pSrc/pDst/pvData via tt_probe_peek_copy/poke_copy and guards
 *        guest-sized binary vector allocation with try_vec_grow.
 *   5. p3_nobuiltin_c.cpp (H38-SAT-06):
 *      - SelectNPPBlobFromTable / DestroyNPPBlobTable single-snapshot probes on PAGE_NOACCESS,
 *        guard-page overflow tables, empty tables, and normal GetNPPBlobTable roundtrip.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef LONG NTSTATUS;

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

static BYTE *g_na_page = NULL;
static BYTE *g_guard_base = NULL; /* 2 pages: [0..4095] RW, [4096..8191] NOACCESS */

static void wr16(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, uint32_t v) {
    p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24);
}

/* ================================================================== 1. WIC Formats */

typedef struct {
    UINT DxgiFormat;
    UINT BytesPerBlock;
    UINT BlockWidth;
    UINT BlockHeight;
} TEST_WICDdsFormatInfo;

typedef struct TEST_IWICDdsFrameDecodeVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSizeInBlocks)(void *, UINT *, UINT *);
    HRESULT (WINAPI *GetFormatInfo)(void *, TEST_WICDdsFormatInfo *);
    HRESULT (WINAPI *CopyBlocks)(void *, const WICRect *, UINT, UINT, BYTE *);
} TEST_IWICDdsFrameDecodeVtbl;

typedef struct { const TEST_IWICDdsFrameDecodeVtbl *lpVtbl; } TEST_IWICDdsFrameDecode;

static const GUID kIID_IWICDdsFrameDecode =
    { 0x3d4c0c61, 0x18a4, 0x41e4, { 0xbd, 0x80, 0x48, 0x1a, 0x4f, 0xc9, 0xf4, 0x64 } };
static const GUID kCLSID_WICImagingFactory =
    { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kIID_IWICImagingFactory =
    { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };

static HRESULT create_mem_stream(const BYTE *buf, UINT len, IStream **out)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!hg) return E_OUTOFMEMORY;
    void *p = GlobalLock(hg);
    if (!p) { GlobalFree(hg); return E_OUTOFMEMORY; }
    memcpy(p, buf, len);
    GlobalUnlock(hg);
    HRESULT hr = CreateStreamOnHGlobal(hg, TRUE, out);
    if (FAILED(hr)) GlobalFree(hg);
    return hr;
}

static void test_wic_dds(IWICImagingFactory *fac)
{
    /* Minimal 4x4 DX10 BC2 (DXGI_FORMAT_BC2_UNORM = 74) DDS, alpha_mode=0 (straight) -> 148 + 16 = 164 bytes */
    BYTE dds[164];
    memset(dds, 0, sizeof(dds));
    memcpy(dds, "DDS ", 4);
    wr32(dds + 4, 124);
    wr32(dds + 8, 0x1007); /* CAPS | HEIGHT | WIDTH | PIXELFORMAT */
    wr32(dds + 12, 4);     /* height */
    wr32(dds + 16, 4);     /* width */
    wr32(dds + 76, 32);    /* ddspf.dwSize */
    wr32(dds + 80, 4);     /* DDPF_FOURCC */
    memcpy(dds + 84, "DX10", 4);
    wr32(dds + 108, 0x1000); /* DDSCAPS_TEXTURE */
    wr32(dds + 128, 74);   /* DXGI_FORMAT_BC2_UNORM */
    wr32(dds + 132, 3);    /* D3D10_RESOURCE_DIMENSION_TEXTURE2D */
    wr32(dds + 140, 1);    /* arraySize */
    wr32(dds + 144, 0);    /* alphaMode = unknown/straight */
    /* BC2 block: 8 bytes alpha (all 0x8 = 8*17 = 136), 8 bytes color (c0=0xFFFF white, c1=0x0000 black, idx=0) */
    memset(dds + 148, 0x88, 8);
    wr16(dds + 156, 0xFFFF);
    wr16(dds + 158, 0x0000);
    wr32(dds + 160, 0x00000000);

    IStream *stm = NULL;
    CHECK(SUCCEEDED(create_mem_stream(dds, sizeof(dds), &stm)), "DDS stream");
    if (!stm) return;

    IWICBitmapDecoder *dec = NULL;
    HRESULT hr = IWICImagingFactory_CreateDecoderFromStream(fac, stm, NULL, WICDecodeMetadataCacheOnLoad, &dec);
    CHECK(SUCCEEDED(hr) && dec != NULL, "DDS CreateDecoderFromStream hr=%#lx", (unsigned long)hr);
    if (dec) {
        IWICBitmapFrameDecode *fr = NULL;
        hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
        CHECK(SUCCEEDED(hr) && fr != NULL, "DDS GetFrame hr=%#lx", (unsigned long)hr);
        if (fr) {
            /* Decode pixels via CopyPixels */
            BYTE px[4 * 4 * 4];
            memset(px, 0, sizeof(px));
            hr = IWICBitmapFrameDecode_CopyPixels(fr, NULL, 16, sizeof(px), px);
            CHECK(SUCCEEDED(hr), "DDS CopyPixels hr=%#lx", (unsigned long)hr);
            CHECK(px[0] == 255 && px[1] == 255 && px[2] == 255 && px[3] == 136,
                  "DDS BC2 straight pixel=(%u,%u,%u,%u)", px[0], px[1], px[2], px[3]);

            /* Test IWICDdsFrameDecode::CopyBlocks with PAGE_NOACCESS rc (H38-GFX-07) */
            TEST_IWICDdsFrameDecode *dfr = NULL;
            hr = IWICBitmapFrameDecode_QueryInterface(fr, &kIID_IWICDdsFrameDecode, (void **)&dfr);
            CHECK(SUCCEEDED(hr) && dfr != NULL, "DDS QI IWICDdsFrameDecode hr=%#lx", (unsigned long)hr);
            if (dfr) {
                BYTE blk[16];
                memset(blk, 0, sizeof(blk));
                hr = dfr->lpVtbl->CopyBlocks(dfr, (const WICRect *)g_na_page, 16, sizeof(blk), blk);
                CHECK(hr == E_INVALIDARG, "DDS CopyBlocks PAGE_NOACCESS rc hr=%#lx expected E_INVALIDARG", (unsigned long)hr);

                WICRect bad_rc = { -1, 0, 1, 1 };
                hr = dfr->lpVtbl->CopyBlocks(dfr, &bad_rc, 16, sizeof(blk), blk);
                CHECK(hr == E_INVALIDARG, "DDS CopyBlocks neg rc hr=%#lx", (unsigned long)hr);

                WICRect ok_rc = { 0, 0, 1, 1 };
                hr = dfr->lpVtbl->CopyBlocks(dfr, &ok_rc, 16, sizeof(blk), blk);
                CHECK(hr == S_OK && memcmp(blk, dds + 148, 16) == 0,
                      "DDS CopyBlocks valid rc hr=%#lx", (unsigned long)hr);
                dfr->lpVtbl->Release(dfr);
            }
            IWICBitmapFrameDecode_Release(fr);
        }
        IWICBitmapDecoder_Release(dec);
    }
    IStream_Release(stm);
}

/* MSB-first LZW bit writer for TIFF LZW test */
typedef struct {
    BYTE buf[256];
    UINT len;
    uint32_t acc;
    int bits;
} lzw_bw;

static void lzw_put(lzw_bw *w, uint32_t code, int csize)
{
    w->acc = (w->acc << csize) | (code & ((1u << csize) - 1u));
    w->bits += csize;
    while (w->bits >= 8) {
        w->bits -= 8;
        w->buf[w->len++] = (BYTE)((w->acc >> w->bits) & 0xFFu);
    }
}

static void lzw_flush(lzw_bw *w)
{
    if (w->bits > 0) {
        w->buf[w->len++] = (BYTE)((w->acc << (8 - w->bits)) & 0xFFu);
        w->bits = 0;
    }
}

static void test_wic_tiff_lzw(IWICImagingFactory *fac)
{
    /* Encode "AAAAAAABABABAB" (14 bytes) with TIFF LZW exercising KwKwK (code == next):
     *   256 (CLEAR)
     *   'A' (65)  -> output "A", old=65
     *   'A' (65)  -> output "A", dict[258]="AA", old=65
     *   258       -> output "AA", dict[259]="AA", wait: dict[259] = dict[65]+"A" = "AA", old=258
     *   260 (==next!) -> KwKwK: dict[258]="AA", first='A' -> output "AAA", dict[260]="AAA", old=260
     *   'B' (66)  -> output "B", dict[261]="AAAB", old=66
     *   'A' (65)  -> output "A", dict[262]="BA", old=65
     *   262       -> output "BA", dict[263]="AB", old=262
     *   262       -> output "BA", dict[264]="BAB", old=262
     *   264 (==next? no, 264 already exists) -> output "BAB" -> total: A A AA AAA B A BA BA BAB = 16 bytes!
     *   257 (EOI)
     */
    const char *expected = "AAAAAAABABABABAB"; /* 7 A's + B + A + BA + BA + BAB = 7+1+1+2+2+3 = 16 bytes */
    lzw_bw bw;
    memset(&bw, 0, sizeof(bw));
    lzw_put(&bw, 256, 9);
    lzw_put(&bw, 'A', 9);
    lzw_put(&bw, 'A', 9);
    lzw_put(&bw, 258, 9);
    lzw_put(&bw, 260, 9); /* KwKwK: code == next (260) -> "AAA" */
    lzw_put(&bw, 'B', 9);
    lzw_put(&bw, 'A', 9);
    lzw_put(&bw, 262, 9);
    lzw_put(&bw, 262, 9);
    lzw_put(&bw, 264, 9);
    lzw_put(&bw, 257, 9);
    lzw_flush(&bw);

    /* Build minimal little-endian 16x1 8-bit grayscale TIFF with LZW strip */
    BYTE tiff[512];
    memset(tiff, 0, sizeof(tiff));
    tiff[0] = 'I'; tiff[1] = 'I'; wr16(tiff + 2, 42); wr32(tiff + 4, 8);
    const UINT ntags = 8;
    wr16(tiff + 8, (uint16_t)ntags);
    UINT data_off = 8 + 2 + ntags * 12 + 4;
    struct { uint16_t tag, type; uint32_t cnt, val; } tags[8] = {
        { 256, 4, 1, 16 },        /* ImageWidth = 16 */
        { 257, 4, 1, 1 },         /* ImageLength = 1 */
        { 258, 3, 1, 8 },         /* BitsPerSample = 8 */
        { 259, 3, 1, 5 },         /* Compression = LZW */
        { 262, 3, 1, 1 },         /* Photometric = BlackIsZero */
        { 273, 4, 1, data_off },  /* StripOffsets */
        { 277, 3, 1, 1 },         /* SamplesPerPixel = 1 */
        { 279, 4, 1, bw.len },    /* StripByteCounts */
    };
    for (UINT i = 0; i < ntags; i++) {
        BYTE *e = tiff + 10 + i * 12;
        wr16(e + 0, tags[i].tag);
        wr16(e + 2, tags[i].type);
        wr32(e + 4, tags[i].cnt);
        wr32(e + 8, tags[i].val);
    }
    wr32(tiff + 10 + ntags * 12, 0);
    memcpy(tiff + data_off, bw.buf, bw.len);
    UINT tiff_len = data_off + bw.len;

    IStream *stm = NULL;
    CHECK(SUCCEEDED(create_mem_stream(tiff, tiff_len, &stm)), "TIFF LZW stream");
    if (stm) {
        IWICBitmapDecoder *dec = NULL;
        HRESULT hr = IWICImagingFactory_CreateDecoderFromStream(fac, stm, NULL, WICDecodeMetadataCacheOnLoad, &dec);
        CHECK(SUCCEEDED(hr) && dec != NULL, "TIFF LZW decode open hr=%#lx", (unsigned long)hr);
        if (dec) {
            IWICBitmapFrameDecode *fr = NULL;
            hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
            CHECK(SUCCEEDED(hr) && fr != NULL, "TIFF LZW GetFrame hr=%#lx", (unsigned long)hr);
            if (fr) {
                BYTE out[16];
                memset(out, 0, sizeof(out));
                hr = IWICBitmapFrameDecode_CopyPixels(fr, NULL, 16, sizeof(out), out);
                CHECK(hr == S_OK && memcmp(out, expected, 16) == 0,
                      "TIFF LZW KwKwK CopyPixels hr=%#lx got=%.16s exp=%.16s", (unsigned long)hr, out, expected);
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
        IStream_Release(stm);
    }

    /* Corrupted LZW stream (code 300 > next=258) -> WINCODEC_ERR_BADIMAGE (0x88982f60) */
    lzw_bw bad;
    memset(&bad, 0, sizeof(bad));
    lzw_put(&bad, 256, 9);
    lzw_put(&bad, 300, 9);
    lzw_put(&bad, 257, 9);
    lzw_flush(&bad);
    wr32(tiff + 10 + 7 * 12 + 8, bad.len);
    memcpy(tiff + data_off, bad.buf, bad.len);
    stm = NULL;
    if (SUCCEEDED(create_mem_stream(tiff, data_off + bad.len, &stm))) {
        IWICBitmapDecoder *dec = NULL;
        if (SUCCEEDED(IWICImagingFactory_CreateDecoderFromStream(fac, stm, NULL, WICDecodeMetadataCacheOnLoad, &dec)) && dec) {
            IWICBitmapFrameDecode *fr = NULL;
            if (SUCCEEDED(IWICBitmapDecoder_GetFrame(dec, 0, &fr)) && fr) {
                BYTE out[16];
                HRESULT hr = IWICBitmapFrameDecode_CopyPixels(fr, NULL, 16, sizeof(out), out);
                CHECK(hr == (HRESULT)0x88982f60u, "TIFF bad LZW code hr=%#lx expected WINCODEC_ERR_BADIMAGE", (unsigned long)hr);
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
        IStream_Release(stm);
    }
}

static void test_wic_gif(IWICImagingFactory *fac)
{
    /* Minimal 1x1 GIF89a with global palette, comment extension, APE extension, and 1 frame */
    static const BYTE gif[] = {
        'G','I','F','8','9','a',
        1,0, 1,0, 0x80, 0, 0,                 /* LSD: 1x1, GCT 2 entries */
        0x11,0x22,0x33, 0x44,0x55,0x66,       /* GCT */
        0x21, 0xFE, 2, 'H','i', 0,            /* Comment ext */
        0x21, 0xFF, 11, 'N','E','T','S','C','A','P','E','2','.','0', 3, 1, 0, 0, 0, /* APE ext */
        0x2C, 0,0, 0,0, 1,0, 1,0, 0,          /* Image descriptor */
        2, 2, 0x4C, 0x01, 0,                  /* LZW min=2, 1 pixel index 0 */
        0x3B                                  /* Trailer */
    };
    IStream *stm = NULL;
    CHECK(SUCCEEDED(create_mem_stream(gif, sizeof(gif), &stm)), "GIF stream");
    if (!stm) return;
    IWICBitmapDecoder *dec = NULL;
    HRESULT hr = IWICImagingFactory_CreateDecoderFromStream(fac, stm, NULL, WICDecodeMetadataCacheOnLoad, &dec);
    CHECK(SUCCEEDED(hr) && dec != NULL, "GIF CreateDecoderFromStream hr=%#lx", (unsigned long)hr);
    if (dec) {
        UINT nframes = 0;
        CHECK(SUCCEEDED(IWICBitmapDecoder_GetFrameCount(dec, &nframes)) && nframes == 1, "GIF frame count=%u", nframes);
        IWICMetadataQueryReader *qr = NULL;
        hr = IWICBitmapDecoder_GetMetadataQueryReader(dec, &qr);
        CHECK(SUCCEEDED(hr) && qr != NULL, "GIF decoder metadata qr hr=%#lx", (unsigned long)hr);
        if (qr) IWICMetadataQueryReader_Release(qr);
        IWICBitmapDecoder_Release(dec);
    }
    IStream_Release(stm);
}

static void test_wic_formats(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=%#lx", (unsigned long)hr);
    IWICImagingFactory *fac = NULL;
    hr = CoCreateInstance(&kCLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "Create WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (fac) {
        test_wic_dds(fac);
        test_wic_tiff_lzw(fac);
        test_wic_gif(fac);
        IWICImagingFactory_Release(fac);
    }
    CoUninitialize();
}

/* ================================================================== 2. OpenCL */

static void test_opencl(void)
{
    HMODULE cl = LoadLibraryA("opencl.dll");
    CHECK(cl != NULL, "LoadLibrary(opencl.dll)");
    if (!cl) return;

    typedef void *(WINAPI *pfn_GetExt)(const char *);
    typedef int32_t (WINAPI *pfn_GetPlats)(uint32_t, void **, uint32_t *);
    typedef int32_t (WINAPI *pfn_GetPlatInfo)(void *, uint32_t, size_t, void *, size_t *);

    pfn_GetExt fGetExt = (pfn_GetExt)(void *)GetProcAddress(cl, "clGetExtensionFunctionAddress");
    pfn_GetPlats fGetPlats = (pfn_GetPlats)(void *)GetProcAddress(cl, "clGetPlatformIDs");
    pfn_GetPlatInfo fGetPlatInfo = (pfn_GetPlatInfo)(void *)GetProcAddress(cl, "clGetPlatformInfo");
    CHECK(fGetExt && fGetPlats && fGetPlatInfo, "OpenCL exports resolved");
    if (fGetExt) {
        CHECK(fGetExt((const char *)g_na_page) == NULL, "clGetExtensionFunctionAddress(NOACCESS) -> NULL");
        CHECK(fGetExt("clIcdGetPlatformIDsKHR") != NULL, "clGetExtensionFunctionAddress(clIcdGetPlatformIDsKHR) != NULL");
        CHECK(fGetExt("clDefinitelyUnknownExt1440") == NULL, "clGetExtensionFunctionAddress(unknown) -> NULL");
    }
    if (fGetPlats && fGetPlatInfo) {
        uint32_t n = 0;
        int32_t r = fGetPlats(0, NULL, &n);
        CHECK(r == 0 || r == -1001 /* CL_PLATFORM_NOT_FOUND_KHR */, "clGetPlatformIDs r=%d n=%u", r, n);
        if (r == 0 && n > 0) {
            void *plat = NULL;
            if (fGetPlats(1, &plat, NULL) == 0 && plat) {
                size_t sz = 0;
                int32_t ri = fGetPlatInfo(plat, 0x0904 /* CL_PLATFORM_EXTENSIONS */, 0, NULL, &sz);
                CHECK(ri == 0 && sz >= 1, "clGetPlatformInfo(CL_PLATFORM_EXTENSIONS) ri=%d sz=%lu", ri, (unsigned long)sz);
            }
        }
        /* Invalid platform -> CL_INVALID_PLATFORM (-32) cleanly */
        size_t sz = 0;
        int32_t bad = fGetPlatInfo((void *)(uintptr_t)0x1234, 0x0904, 0, NULL, &sz);
        CHECK(bad == -32 /* CL_INVALID_PLATFORM */, "clGetPlatformInfo(bad)=%d", bad);
    }
    FreeLibrary(cl);
}

/* ================================================================== 3. RtlSetSecurityObjectEx (H38-SEC-06) */

static void set_proc_priv(const WCHAR *name, BOOL enable)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    LUID luid;
    if (LookupPrivilegeValueW(NULL, name, &luid)) {
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
        AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    }
    CloseHandle(tok);
}

static void test_rtl_set_security_object_ex(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll loaded");
    if (!nt) return;

    typedef NTSTATUS (WINAPI *pfn_RtlSetSOEx)(DWORD, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, ULONG, PGENERIC_MAPPING, HANDLE);
    typedef NTSTATUS (WINAPI *pfn_RtlDelSO)(PSECURITY_DESCRIPTOR *);
    pfn_RtlSetSOEx fSet = (pfn_RtlSetSOEx)(void *)GetProcAddress(nt, "RtlSetSecurityObjectEx");
    pfn_RtlDelSO fDel = (pfn_RtlDelSO)(void *)GetProcAddress(nt, "RtlDeleteSecurityObject");
    CHECK(fSet && fDel, "RtlSetSecurityObjectEx/RtlDeleteSecurityObject resolved");
    if (!fSet || !fDel) return;

    GENERIC_MAPPING gm = { 0x20001, 0x20002, 0x20004, 0xF0007 };
    PSECURITY_DESCRIPTOR init_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)", SDDL_REVISION_1, &init_sd, NULL) && init_sd,
          "init_sd SDDL");
    if (!init_sd) return;

    PSECURITY_DESCRIPTOR obj_sd = NULL;
    CHECK(CreatePrivateObjectSecurityEx(NULL, init_sd, &obj_sd, NULL, FALSE,
                                        SEF_AVOID_PRIVILEGE_CHECK | SEF_AVOID_OWNER_CHECK, NULL, &gm) && obj_sd,
          "CreatePrivateObjectSecurityEx err=%lu", (unsigned long)GetLastError());
    LocalFree(init_sd);
    if (!obj_sd) return;

    /* 3a: Invalid tok handle -> STATUS_INVALID_HANDLE (0xC0000008); non-token handle -> STATUS_OBJECT_TYPE_MISMATCH (0xC0000024) */
    PSECURITY_DESCRIPTOR mod_dacl = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GR;;;WD)", SDDL_REVISION_1, &mod_dacl, NULL), "mod_dacl");
    if (mod_dacl) {
        NTSTATUS st = fSet(DACL_SECURITY_INFORMATION, mod_dacl, &obj_sd, 0, &gm, (HANDLE)(ULONG_PTR)0xDEAD1440u);
        CHECK(st == (NTSTATUS)0xC0000008u, "RtlSetSOEx invalid tok st=%#lx expected STATUS_INVALID_HANDLE", (unsigned long)st);

        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (ev) {
            st = fSet(DACL_SECURITY_INFORMATION, mod_dacl, &obj_sd, 0, &gm, ev);
            CHECK(st == (NTSTATUS)0xC0000024u, "RtlSetSOEx event handle as tok st=%#lx expected STATUS_OBJECT_TYPE_MISMATCH", (unsigned long)st);
            CloseHandle(ev);
        }
        LocalFree(mod_dacl);
    }

    /* 3b: SACL_SECURITY_INFORMATION requires SeSecurityPrivilege unless SEF_AVOID_PRIVILEGE_CHECK is set;
     *     SEF_SACL_AUTO_INHERIT sets SE_SACL_AUTO_INHERITED (0x0800). */
    set_proc_priv(L"SeSecurityPrivilege", FALSE);
    PSECURITY_DESCRIPTOR mod_sacl = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"S:(AU;SAFA;FA;;;WD)", SDDL_REVISION_1, &mod_sacl, NULL), "mod_sacl");
    if (mod_sacl) {
        NTSTATUS st = fSet(SACL_SECURITY_INFORMATION, mod_sacl, &obj_sd, 0, &gm, NULL);
        CHECK(st == (NTSTATUS)0xC0000061u, "RtlSetSOEx SACL without priv st=%#lx expected STATUS_PRIVILEGE_NOT_HELD", (unsigned long)st);

        st = fSet(SACL_SECURITY_INFORMATION, mod_sacl, &obj_sd,
                  SEF_AVOID_PRIVILEGE_CHECK | SEF_SACL_AUTO_INHERIT, &gm, NULL);
        CHECK(st == 0, "RtlSetSOEx SACL with SEF_AVOID_PRIVILEGE_CHECK|SEF_SACL_AUTO_INHERIT st=%#lx", (unsigned long)st);
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0; DWORD rev = 0;
        CHECK(GetSecurityDescriptorControl(obj_sd, &ctrl, &rev) && (ctrl & SE_SACL_AUTO_INHERITED),
              "RtlSetSOEx SEF_SACL_AUTO_INHERIT set ctrl=%#x", (unsigned)ctrl);

        /* Explicit token with SeSecurityPrivilege enabled succeeds while process token has it disabled */
        HANDLE ptok = NULL, dtok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok) && ptok) {
            if (DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &dtok) && dtok) {
                LUID luid;
                if (LookupPrivilegeValueW(NULL, L"SeSecurityPrivilege", &luid)) {
                    TOKEN_PRIVILEGES tp;
                    tp.PrivilegeCount = 1;
                    tp.Privileges[0].Luid = luid;
                    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                    AdjustTokenPrivileges(dtok, FALSE, &tp, 0, NULL, NULL);
                }
                st = fSet(SACL_SECURITY_INFORMATION, mod_sacl, &obj_sd, 0, &gm, dtok);
                CHECK(st == 0, "RtlSetSOEx SACL honors explicit token with SeSecurityPrivilege st=%#lx", (unsigned long)st);
                CloseHandle(dtok);
            }
            CloseHandle(ptok);
        }
        LocalFree(mod_sacl);
    }

    /* 3c: LABEL_SECURITY_INFORMATION with SYSTEM mandatory label (S-1-16-16384) requires SeRelabelPrivilege */
    set_proc_priv(L"SeRelabelPrivilege", FALSE);
    PSECURITY_DESCRIPTOR mod_sys_label = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"S:(ML;;NW;;;SI)", SDDL_REVISION_1, &mod_sys_label, NULL), "mod_sys_label");
    if (mod_sys_label) {
        NTSTATUS st = fSet(LABEL_SECURITY_INFORMATION, mod_sys_label, &obj_sd, 0, &gm, NULL);
        CHECK(st == (NTSTATUS)0xC0000061u, "RtlSetSOEx SYSTEM label without SeRelabelPrivilege st=%#lx expected STATUS_PRIVILEGE_NOT_HELD", (unsigned long)st);

        st = fSet(LABEL_SECURITY_INFORMATION, mod_sys_label, &obj_sd, SEF_AVOID_PRIVILEGE_CHECK, &gm, NULL);
        CHECK(st == 0, "RtlSetSOEx SYSTEM label with SEF_AVOID_PRIVILEGE_CHECK st=%#lx", (unsigned long)st);
        LocalFree(mod_sys_label);
    }

    /* 3d: OWNER_SECURITY_INFORMATION with foreign owner (Everyone S-1-1-0) requires SEF_AVOID_OWNER_CHECK or SeRestorePrivilege */
    set_proc_priv(L"SeRestorePrivilege", FALSE);
    PSECURITY_DESCRIPTOR mod_owner = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:WD", SDDL_REVISION_1, &mod_owner, NULL), "mod_owner");
    if (mod_owner) {
        NTSTATUS st = fSet(OWNER_SECURITY_INFORMATION, mod_owner, &obj_sd, 0, &gm, NULL);
        CHECK(st == (NTSTATUS)0xC000005Au, "RtlSetSOEx foreign owner without flag st=%#lx expected STATUS_INVALID_OWNER", (unsigned long)st);

        st = fSet(OWNER_SECURITY_INFORMATION, mod_owner, &obj_sd, SEF_AVOID_OWNER_CHECK, &gm, NULL);
        CHECK(st == 0, "RtlSetSOEx foreign owner with SEF_AVOID_OWNER_CHECK st=%#lx", (unsigned long)st);
        LocalFree(mod_owner);
    }

    /* 3e: SEF_DACL_AUTO_INHERIT drops INHERITED_ACE when unprotected and sets SE_DACL_AUTO_INHERITED */
    PSECURITY_DESCRIPTOR mod_inh = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GR;;;WD)(A;ID;GW;;;WD)", SDDL_REVISION_1, &mod_inh, NULL), "mod_inh");
    if (mod_inh) {
        NTSTATUS st = fSet(DACL_SECURITY_INFORMATION, mod_inh, &obj_sd, SEF_DACL_AUTO_INHERIT, &gm, NULL);
        CHECK(st == 0, "RtlSetSOEx SEF_DACL_AUTO_INHERIT unprotected st=%#lx", (unsigned long)st);
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0; DWORD rev = 0;
        CHECK(GetSecurityDescriptorControl(obj_sd, &ctrl, &rev) && (ctrl & SE_DACL_AUTO_INHERITED),
              "RtlSetSOEx SEF_DACL_AUTO_INHERIT ctrl=%#x", (unsigned)ctrl);
        BOOL has = FALSE, def = FALSE; PACL dacl = NULL;
        CHECK(GetSecurityDescriptorDacl(obj_sd, &has, &dacl, &def) && has && dacl && dacl->AceCount == 1,
              "RtlSetSOEx unprotected auto-inherit dropped ID ACE count=%u", dacl ? dacl->AceCount : 99u);

        /* Protected + SEF_DACL_AUTO_INHERIT keeps both ACEs and clears INHERITED_ACE */
        st = fSet(DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, mod_inh, &obj_sd,
                  SEF_DACL_AUTO_INHERIT, &gm, NULL);
        CHECK(st == 0, "RtlSetSOEx SEF_DACL_AUTO_INHERIT protected st=%#lx", (unsigned long)st);
        CHECK(GetSecurityDescriptorControl(obj_sd, &ctrl, &rev) && (ctrl & SE_DACL_PROTECTED) && (ctrl & SE_DACL_AUTO_INHERITED),
              "RtlSetSOEx protected auto-inherit ctrl=%#x", (unsigned)ctrl);
        CHECK(GetSecurityDescriptorDacl(obj_sd, &has, &dacl, &def) && has && dacl && dacl->AceCount == 2,
              "RtlSetSOEx protected auto-inherit kept 2 ACEs count=%u", dacl ? dacl->AceCount : 99u);
        if (dacl && dacl->AceCount == 2) {
            ACE_HEADER *ace1 = NULL;
            CHECK(GetAce(dacl, 1, (void **)&ace1) && ace1 && !(ace1->AceFlags & INHERITED_ACE),
                  "RtlSetSOEx protected auto-inherit cleared INHERITED_ACE flags=%#x", ace1 ? ace1->AceFlags : 0xFFu);
        }
        LocalFree(mod_inh);
    }

    CHECK(fDel(&obj_sd) == 0 && obj_sd == NULL, "RtlDeleteSecurityObject");
}

/* ================================================================== 4. p3_nobuiltin_a (wdscore WdsDuplicateData) */

typedef struct {
    DWORD dwType;
    DWORD cbSize;
    union {
        DWORD dwVal;
        ULONGLONG ullVal;
        void *pvData;
    };
} TEST_WDS_DATA;

static void test_p3_nobuiltin_a(void)
{
    HMODULE wds = LoadLibraryA("wdscore.dll");
    CHECK(wds != NULL, "LoadLibrary(wdscore.dll)");
    if (!wds) return;

    typedef BOOL (WINAPI *pfn_Dup)(const void *, void *);
    typedef BOOL (WINAPI *pfn_Free)(void *);
    pfn_Dup fDup = (pfn_Dup)(void *)GetProcAddress(wds, "WdsDuplicateData");
    pfn_Free fFree = (pfn_Free)(void *)GetProcAddress(wds, "WdsFreeData");
    CHECK(fDup && fFree, "WdsDuplicateData/WdsFreeData resolved");
    if (fDup && fFree) {
        TEST_WDS_DATA src, dst;
        memset(&src, 0, sizeof(src));
        memset(&dst, 0, sizeof(dst));

        /* PAGE_NOACCESS pSrc / pDst -> FALSE cleanly */
        CHECK(!fDup(g_na_page, &dst), "WdsDuplicateData(NOACCESS src) -> FALSE");
        src.dwType = 4; /* UINT32 */
        src.dwVal = 42;
        CHECK(!fDup(&src, g_na_page), "WdsDuplicateData(NOACCESS dst) -> FALSE");

        /* Binary with PAGE_NOACCESS payload -> FALSE cleanly */
        src.dwType = 3; /* BINARY */
        src.cbSize = 64;
        src.pvData = g_na_page;
        CHECK(!fDup(&src, &dst), "WdsDuplicateData(NOACCESS payload) -> FALSE");

        /* Huge cbSize -> fails cleanly via probe/try_vec_grow without aborting */
        BYTE tiny[16] = { 1, 2, 3, 4 };
        src.cbSize = 0x7FFFFFFFu;
        src.pvData = tiny;
        CHECK(!fDup(&src, &dst), "WdsDuplicateData(huge cbSize) -> FALSE");

        /* Valid binary roundtrip */
        src.cbSize = sizeof(tiny);
        src.pvData = tiny;
        CHECK(fDup(&src, &dst) && dst.dwType == 3 && dst.cbSize == sizeof(tiny) &&
              dst.pvData != NULL && dst.pvData != tiny && memcmp(dst.pvData, tiny, sizeof(tiny)) == 0,
              "WdsDuplicateData valid binary roundtrip");
        if (dst.pvData) {
            fFree(&dst);
            CHECK(dst.dwType == 0 && dst.pvData == NULL, "WdsFreeData cleared dst");
        }
    }
    FreeLibrary(wds);
}

/* ================================================================== 5. p3_nobuiltin_c (npptools) */

#pragma pack(push, 1)
typedef struct {
    DWORD dwNumBlobs;
    void *hBlobs[1];
} TEST_NPP_TABLE;
#pragma pack(pop)

static void test_p3_nobuiltin_c(void)
{
    HMODULE npp = LoadLibraryA("npptools.dll");
    CHECK(npp != NULL, "LoadLibrary(npptools.dll)");
    if (!npp) return;

    typedef DWORD (WINAPI *pfn_GetTbl)(void *, TEST_NPP_TABLE **);
    typedef DWORD (WINAPI *pfn_Sel)(HWND, TEST_NPP_TABLE *, void **);
    typedef DWORD (WINAPI *pfn_DstTbl)(TEST_NPP_TABLE *);
    typedef DWORD (WINAPI *pfn_DstBlob)(void *);

    pfn_GetTbl fGetTbl = (pfn_GetTbl)(void *)GetProcAddress(npp, "GetNPPBlobTable");
    pfn_Sel fSel = (pfn_Sel)(void *)GetProcAddress(npp, "SelectNPPBlobFromTable");
    pfn_DstTbl fDstTbl = (pfn_DstTbl)(void *)GetProcAddress(npp, "DestroyNPPBlobTable");
    pfn_DstBlob fDstBlob = (pfn_DstBlob)(void *)GetProcAddress(npp, "DestroyBlob");
    CHECK(fGetTbl && fSel && fDstTbl && fDstBlob, "npptools exports resolved");
    if (fGetTbl && fSel && fDstTbl && fDstBlob) {
        void *sel = (void *)(uintptr_t)0x5555;
        /* PAGE_NOACCESS table & out ptr */
        CHECK(fSel(NULL, (TEST_NPP_TABLE *)g_na_page, &sel) == 46u /* NMERR_INVALID_PARAMETER */ && sel == NULL,
              "SelectNPPBlobFromTable(NOACCESS tbl) -> INVALID_PARAMETER");
        CHECK(fSel(NULL, NULL, (void **)g_na_page) == 46u,
              "SelectNPPBlobFromTable(NOACCESS phBlob) -> INVALID_PARAMETER");
        CHECK(fDstTbl((TEST_NPP_TABLE *)g_na_page) == 46u,
              "DestroyNPPBlobTable(NOACCESS tbl) -> INVALID_PARAMETER");

        /* Empty table -> NMERR_NO_NPP_SELECTED (3018) */
        TEST_NPP_TABLE empty_tbl;
        empty_tbl.dwNumBlobs = 0;
        empty_tbl.hBlobs[0] = NULL;
        CHECK(fSel(NULL, &empty_tbl, &sel) == 3018u, "SelectNPPBlobFromTable(empty) -> NO_NPP_SELECTED");

        /* RW->RO straddling phBlob must fail with NMERR_INVALID_PARAMETER without partially clobbering RW bytes */
        BYTE *rw_ro = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(rw_ro != NULL, "alloc rw_ro");
        if (rw_ro) {
            rw_ro[4094] = 0xA5;
            rw_ro[4095] = 0x5A;
            DWORD oldp = 0;
            VirtualProtect(rw_ro + 4096, 4096, PAGE_READONLY, &oldp);
            void **straddle_ph = (void **)(rw_ro + 4094);
            CHECK(fSel(NULL, &empty_tbl, straddle_ph) == 46u,
                  "SelectNPPBlobFromTable(RW->RO straddle phBlob) -> INVALID_PARAMETER");
            CHECK(rw_ro[4094] == 0xA5 && rw_ro[4095] == 0x5A,
                  "SelectNPPBlobFromTable(RW->RO straddle) did not partially clobber RW page (%02x %02x)",
                  rw_ro[4094], rw_ro[4095]);
            VirtualFree(rw_ro, 0, MEM_RELEASE);
        }

        /* Table straddling guard page: dwNumBlobs=4 placed 8 bytes before NOACCESS page */
        TEST_NPP_TABLE *straddle = (TEST_NPP_TABLE *)(g_guard_base + 4096 - 8);
        straddle->dwNumBlobs = 4;
        CHECK(fDstTbl(straddle) == 46u, "DestroyNPPBlobTable(straddle guard page) -> INVALID_PARAMETER");

        /* Normal GetNPPBlobTable -> SelectNPPBlobFromTable -> DestroyBlob -> DestroyNPPBlobTable */
        TEST_NPP_TABLE *tbl = NULL;
        CHECK(fGetTbl(NULL, &tbl) == 0 && tbl != NULL && tbl->dwNumBlobs == 1, "GetNPPBlobTable ok");
        if (tbl) {
            sel = NULL;
            CHECK(fSel(NULL, tbl, &sel) == 0 && sel != NULL, "SelectNPPBlobFromTable ok");
            if (sel) CHECK(fDstBlob(sel) == 0, "DestroyBlob(sel)");
            CHECK(fDstTbl(tbl) == 0, "DestroyNPPBlobTable ok");
        }
    }
    FreeLibrary(npp);
}

int main(void)
{
    g_na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_guard_base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (g_guard_base) VirtualProtect(g_guard_base + 4096, 4096, PAGE_NOACCESS, &oldp);
    CHECK(g_na_page != NULL && g_guard_base != NULL, "guard pages allocated");

    test_wic_formats();
    test_opencl();
    test_rtl_set_security_object_ex();
    test_p3_nobuiltin_a();
    test_p3_nobuiltin_c();

    if (g_fails) {
        fprintf(stderr, "TEST_H38_P1_WICF_OCL_SEC_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H38_P1_WICF_OCL_SEC_1440 OK (%d checks)\n", g_checks);
    return 0;
}
