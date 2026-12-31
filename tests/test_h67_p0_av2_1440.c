/*
 * Focused dual-arch regression tests for Hunt 67 P0 H67-AV-02 + H67-AV-01/03 slice:
 *   1. FindFirstStreamW / FindNextStreamW fault safety & cursor/object rollback
 *   2. DirectWrite IDWriteFactory5/6, IDWriteFontFace5/7, IDWriteFontFamily::GetMatchingFonts,
 *      WOFF snapshot before zlib uncompress
 *   3. D2D1 Mesh::Open & PathGeometry::Open state/ref rollback (can re-open cleanly after fault!)
 *   4. WASAPI AudioClient::GetService poke + Release rollback
 *   5. D2D1 Effect (GetEffectProperties, GetSubProperties, EffectContext Create*Transform /
 *      CreateResourceTexture / FindResourceTexture / FindVertexBuffer, custom_effect_bounds post-callback poke)
 *      & D2D1 rt_qi
 *   6. Media Foundation EmptyPresentationDescriptor & AggCom::agg_qi
 *   7. ComBase MatchingRestrictedError, DeactivationCookie & CatalogHelperImpl QueryInterface
 *   8. DirectPlayVoice Create3DSoundBuffer post-callback poke + guest COM Release rollback
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
#include <d2d1effectauthor.h>
typedef struct ID2D1Image ID2D1Image;
#include <dwrite_3.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <mfapi.h>
#include <mfidl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static void init_bad_pages(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc bad pages");
}

typedef struct {
    void *page;
    volatile LONG stop;
} FlipArg;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        DWORD prot = (iter++ & 1) ? PAGE_READWRITE : PAGE_NOACCESS;
        VirtualProtect(fa->page, 4096, prot, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* ================================================================== 1. FindFirstStreamW / FindNextStreamW */

typedef struct {
    LARGE_INTEGER StreamSize;
    WCHAR cStreamName[MAX_PATH + 36];
} FIND_STREAM_DATA_;

static void test_find_streams(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef HANDLE (WINAPI *pfn_ffs)(LPCWSTR, int, void *, DWORD);
    typedef BOOL   (WINAPI *pfn_fns)(HANDLE, void *);
    pfn_ffs fn_ffs = (pfn_ffs)(void *)GetProcAddress(k32, "FindFirstStreamW");
    pfn_fns fn_fns = (pfn_fns)(void *)GetProcAddress(k32, "FindNextStreamW");
    CHECK(fn_ffs != NULL && fn_fns != NULL, "FindFirstStreamW/FindNextStreamW exports");
    if (!fn_ffs || !fn_fns) return;

    WCHAR tmpdir[MAX_PATH], base[MAX_PATH], ads[MAX_PATH + 32];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    if (!n) return;
    swprintf(base, MAX_PATH, L"%sh67_av2_stream_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    swprintf(ads, MAX_PATH + 32, L"%s:alt", base);

    HANDLE hf = CreateFileW(base, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW base");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, "hello", 5, &wr, NULL);
    CloseHandle(hf);

    HANDLE ha = CreateFileW(ads, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(ha != INVALID_HANDLE_VALUE, "CreateFileW ADS");
    if (ha != INVALID_HANDLE_VALUE) {
        WriteFile(ha, "world!", 6, &wr, NULL);
        CloseHandle(ha);
    }

    SetLastError(0);
    HANDLE h = fn_ffs(base, 0, g_ro_page, 0);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "FindFirstStreamW(RO): h=%p err=%lu", h, (unsigned long)GetLastError());

    SetLastError(0);
    h = fn_ffs(base, 0, g_na_page, 0);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS,
          "FindFirstStreamW(NA): h=%p err=%lu", h, (unsigned long)GetLastError());

    FIND_STREAM_DATA_ sd;
    memset(&sd, 0, sizeof(sd));
    h = fn_ffs(base, 0, &sd, 0);
    CHECK(h != INVALID_HANDLE_VALUE, "FindFirstStreamW(valid) err=%lu", (unsigned long)GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        CHECK(wcscmp(sd.cStreamName, L"::$DATA") == 0 && sd.StreamSize.QuadPart == 5,
              "first stream mismatch");

        /* Fault on FindNextStreamW MUST NOT advance cursor */
        SetLastError(0);
        BOOL ok = fn_fns(h, g_ro_page);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "FindNextStreamW(RO): ok=%d err=%lu", ok, (unsigned long)GetLastError());

        SetLastError(0);
        ok = fn_fns(h, g_na_page);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "FindNextStreamW(NA): ok=%d err=%lu", ok, (unsigned long)GetLastError());

        memset(&sd, 0, sizeof(sd));
        ok = fn_fns(h, &sd);
        CHECK(ok && wcscmp(sd.cStreamName, L":alt:$DATA") == 0 && sd.StreamSize.QuadPart == 6,
              "FindNextStreamW after fault must still yield :alt:$DATA (ok=%d err=%lu)",
              ok, (unsigned long)GetLastError());

        SetLastError(0);
        ok = fn_fns(h, &sd);
        CHECK(!ok && GetLastError() == ERROR_HANDLE_EOF,
              "FindNextStreamW EOF: ok=%d err=%lu", ok, (unsigned long)GetLastError());

        FindClose(h);
    }

    DeleteFileW(ads);
    DeleteFileW(base);
}

/* ================================================================== 2. DirectWrite */

static const GUID G_IID_IDWriteFactory5 = { 0x958db99a, 0xbe2a, 0x4f09, { 0xaf, 0x7d, 0x65, 0x18, 0x98, 0x03, 0xd1, 0xd3 } };
static const GUID G_IID_IDWriteFactory6 = { 0xf3744d80, 0x21f7, 0x42eb, { 0xb3, 0x5d, 0x99, 0x5b, 0xc7, 0x2f, 0xc2, 0x23 } };
static const GUID G_IID_IDWriteFontFace5 = { 0x98eff3a5, 0xb667, 0x479a, { 0xb1, 0x45, 0xe2, 0xfa, 0x5b, 0x9f, 0xdc, 0x29 } };
static const GUID G_IID_IDWriteFontFace7 = { 0x3945b85b, 0xbc95, 0x40f7, { 0xb7, 0x2c, 0x8b, 0x73, 0xbf, 0xc7, 0xe1, 0x3b } };

static void wr_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr_be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

static void test_dwrite(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibraryA(dwrite.dll)");
    if (!dw) return;
    typedef HRESULT (WINAPI *pfn_dwcf)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    pfn_dwcf fn_dwcf = (pfn_dwcf)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(fn_dwcf != NULL, "DWriteCreateFactory");
    if (!fn_dwcf) return;

    IDWriteFactory6 *fac6 = NULL;
    HRESULT hr = fn_dwcf(DWRITE_FACTORY_TYPE_SHARED, &G_IID_IDWriteFactory6, (IUnknown **)&fac6);
    CHECK(hr == S_OK && fac6 != NULL, "DWriteCreateFactory(IDWriteFactory6): 0x%08lX", (unsigned long)hr);
    if (!fac6) return;

    IDWriteFactory5 *fac5 = NULL;
    hr = IDWriteFactory6_QueryInterface(fac6, &G_IID_IDWriteFactory5, (void **)&fac5);
    CHECK(hr == S_OK && fac5 != NULL, "QI IDWriteFactory5: 0x%08lX", (unsigned long)hr);

    if (fac5) {
        /* CreateInMemoryFontFileLoader */
        hr = IDWriteFactory5_CreateInMemoryFontFileLoader(fac5, (IDWriteInMemoryFontFileLoader **)g_ro_page);
        CHECK(hr == E_INVALIDARG, "CreateInMemoryFontFileLoader(RO): 0x%08lX", (unsigned long)hr);
        hr = IDWriteFactory5_CreateInMemoryFontFileLoader(fac5, (IDWriteInMemoryFontFileLoader **)g_na_page);
        CHECK(hr == E_INVALIDARG, "CreateInMemoryFontFileLoader(NA): 0x%08lX", (unsigned long)hr);
        IDWriteInMemoryFontFileLoader *mem_ldr = NULL;
        hr = IDWriteFactory5_CreateInMemoryFontFileLoader(fac5, &mem_ldr);
        CHECK(hr == S_OK && mem_ldr != NULL, "CreateInMemoryFontFileLoader(valid): 0x%08lX", (unsigned long)hr);
        if (mem_ldr) IDWriteInMemoryFontFileLoader_Release(mem_ldr);

        /* CreateHttpFontFileLoader */
        hr = IDWriteFactory5_CreateHttpFontFileLoader(fac5, L"https://example.test/", NULL, (IDWriteRemoteFontFileLoader **)g_ro_page);
        CHECK(hr == E_INVALIDARG, "CreateHttpFontFileLoader(RO): 0x%08lX", (unsigned long)hr);
        hr = IDWriteFactory5_CreateHttpFontFileLoader(fac5, L"https://example.test/", NULL, (IDWriteRemoteFontFileLoader **)g_na_page);
        CHECK(hr == E_INVALIDARG, "CreateHttpFontFileLoader(NA): 0x%08lX", (unsigned long)hr);
        IDWriteRemoteFontFileLoader *http_ldr = NULL;
        hr = IDWriteFactory5_CreateHttpFontFileLoader(fac5, L"https://example.test/", L"X-Test: 1", &http_ldr);
        CHECK(hr == S_OK && http_ldr != NULL, "CreateHttpFontFileLoader(valid): 0x%08lX", (unsigned long)hr);
        if (http_ldr) IDWriteRemoteFontFileLoader_Release(http_ldr);

        /* UnpackFontFile: minimal valid uncompressed WOFF (44 hdr + 20 dir + 16 payload = 80B) */
        uint8_t *woff = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(woff != NULL, "VirtualAlloc woff");
        if (woff) {
            memset(woff, 0, 80);
            memcpy(woff, "wOFF", 4);
            wr_be32(woff + 4, 0x00010000u);  /* flavor */
            wr_be32(woff + 8, 80u);          /* length */
            wr_be16(woff + 12, 1u);          /* numTables */
            wr_be32(woff + 16, 44u);         /* totalSfntSize */
            /* table 0 */
            memcpy(woff + 44, "head", 4);
            wr_be32(woff + 48, 64u);         /* offset */
            wr_be32(woff + 52, 16u);         /* compLength == origLength */
            wr_be32(woff + 56, 16u);         /* origLength */
            wr_be32(woff + 60, 0u);          /* origChecksum */

            hr = IDWriteFactory5_UnpackFontFile(fac5, DWRITE_CONTAINER_TYPE_WOFF, woff, 80, (IDWriteFontFileStream **)g_ro_page);
            CHECK(hr == E_INVALIDARG, "UnpackFontFile(RO out): 0x%08lX", (unsigned long)hr);
            hr = IDWriteFactory5_UnpackFontFile(fac5, DWRITE_CONTAINER_TYPE_WOFF, woff, 80, (IDWriteFontFileStream **)g_na_page);
            CHECK(hr == E_INVALIDARG, "UnpackFontFile(NA out): 0x%08lX", (unsigned long)hr);

            IDWriteFontFileStream *stm = NULL;
            hr = IDWriteFactory5_UnpackFontFile(fac5, DWRITE_CONTAINER_TYPE_WOFF, g_na_page, 80, &stm);
            CHECK(hr == E_INVALIDARG && stm == NULL, "UnpackFontFile(NA input): 0x%08lX", (unsigned long)hr);

            hr = IDWriteFactory5_UnpackFontFile(fac5, DWRITE_CONTAINER_TYPE_WOFF, woff, 80, &stm);
            CHECK(hr == S_OK && stm != NULL, "UnpackFontFile(valid): 0x%08lX", (unsigned long)hr);
            if (stm) IDWriteFontFileStream_Release(stm);

            /* Concurrent VirtualProtect flip on WOFF input buffer */
            FlipArg fa = { woff, 0 };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 200; i++) {
                IDWriteFontFileStream *s2 = NULL;
                HRESULT uhr = IDWriteFactory5_UnpackFontFile(fac5, DWRITE_CONTAINER_TYPE_WOFF, woff, 80, &s2);
                if (SUCCEEDED(uhr) && s2) IDWriteFontFileStream_Release(s2);
            }
            InterlockedExchange(&fa.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            VirtualFree(woff, 0, MEM_RELEASE);
        }
        IDWriteFactory5_Release(fac5);
    }

    /* FontFamily::GetMatchingFonts + FontFace5::GetFontResource + FontFace7::CreatePaintReader + Factory6::CreateFontResource */
    IDWriteFontCollection *coll = NULL;
    hr = IDWriteFactory_GetSystemFontCollection((IDWriteFactory *)fac6, &coll, FALSE);
    CHECK(hr == S_OK && coll != NULL, "GetSystemFontCollection: 0x%08lX", (unsigned long)hr);
    if (coll && IDWriteFontCollection_GetFontFamilyCount(coll) > 0) {
        IDWriteFontFamily *fam = NULL;
        hr = IDWriteFontCollection_GetFontFamily(coll, 0, &fam);
        CHECK(hr == S_OK && fam != NULL, "GetFontFamily(0): 0x%08lX", (unsigned long)hr);
        if (fam) {
            hr = IDWriteFontFamily_GetMatchingFonts(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, (IDWriteFontList **)g_ro_page);
            CHECK(hr == E_INVALIDARG, "GetMatchingFonts(RO): 0x%08lX", (unsigned long)hr);
            hr = IDWriteFontFamily_GetMatchingFonts(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, (IDWriteFontList **)g_na_page);
            CHECK(hr == E_INVALIDARG, "GetMatchingFonts(NA): 0x%08lX", (unsigned long)hr);

            IDWriteFontList *fl = NULL;
            hr = IDWriteFontFamily_GetMatchingFonts(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &fl);
            CHECK(hr == S_OK && fl != NULL, "GetMatchingFonts(valid): 0x%08lX", (unsigned long)hr);
            if (fl) {
                IDWriteFontList2 *fl2 = NULL;
                if (SUCCEEDED(IDWriteFontList_QueryInterface(fl, &IID_IDWriteFontList2, (void **)&fl2)) && fl2) {
                    hr = IDWriteFontList2_GetFontFaceReference(fl2, 0, (IDWriteFontFaceReference **)g_ro_page);
                    CHECK(hr == E_INVALIDARG, "FontList::GetFontFaceReference(RO): 0x%08lX", (unsigned long)hr);
                    IDWriteFontFaceReference *fref = NULL;
                    hr = IDWriteFontList2_GetFontFaceReference(fl2, 0, &fref);
                    CHECK(hr == S_OK && fref != NULL, "FontList::GetFontFaceReference(valid): 0x%08lX", (unsigned long)hr);
                    if (fref) IDWriteFontFaceReference_Release(fref);

                    hr = IDWriteFontList2_GetFontSet(fl2, (IDWriteFontSet1 **)g_ro_page);
                    CHECK(hr == E_INVALIDARG, "FontList::GetFontSet(RO): 0x%08lX", (unsigned long)hr);
                    IDWriteFontSet1 *fset = NULL;
                    hr = IDWriteFontList2_GetFontSet(fl2, &fset);
                    CHECK(hr == S_OK && fset != NULL, "FontList::GetFontSet(valid): 0x%08lX", (unsigned long)hr);
                    if (fset) IDWriteFontSet1_Release(fset);
                    IDWriteFontList2_Release(fl2);
                }
                IDWriteFontList_Release(fl);
            }

            IDWriteFont *font = NULL;
            hr = IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font);
            if (SUCCEEDED(hr) && font) {
                IDWriteFontFace *face = NULL;
                hr = IDWriteFont_CreateFontFace(font, &face);
                if (SUCCEEDED(hr) && face) {
                    IDWriteFontFace5 *face5 = NULL;
                    if (SUCCEEDED(IDWriteFontFace_QueryInterface(face, &G_IID_IDWriteFontFace5, (void **)&face5)) && face5) {
                        hr = IDWriteFontFace5_GetFontResource(face5, (IDWriteFontResource **)g_ro_page);
                        CHECK(hr == E_INVALIDARG, "FontFace5::GetFontResource(RO): 0x%08lX", (unsigned long)hr);
                        hr = IDWriteFontFace5_GetFontResource(face5, (IDWriteFontResource **)g_na_page);
                        CHECK(hr == E_INVALIDARG, "FontFace5::GetFontResource(NA): 0x%08lX", (unsigned long)hr);
                        IDWriteFontResource *fres = NULL;
                        hr = IDWriteFontFace5_GetFontResource(face5, &fres);
                        CHECK(hr == S_OK && fres != NULL, "FontFace5::GetFontResource(valid): 0x%08lX", (unsigned long)hr);
                        if (fres) IDWriteFontResource_Release(fres);
                        IDWriteFontFace5_Release(face5);
                    }
                    IDWriteFontFace7 *face7 = NULL;
                    if (SUCCEEDED(IDWriteFontFace_QueryInterface(face, &G_IID_IDWriteFontFace7, (void **)&face7)) && face7) {
                        hr = IDWriteFontFace7_CreatePaintReader(face7, DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE, DWRITE_PAINT_FEATURE_LEVEL_COLR_V1, (IDWritePaintReader **)g_ro_page);
                        CHECK(hr == E_INVALIDARG, "FontFace7::CreatePaintReader(RO): 0x%08lX", (unsigned long)hr);
                        hr = IDWriteFontFace7_CreatePaintReader(face7, DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE, DWRITE_PAINT_FEATURE_LEVEL_COLR_V1, (IDWritePaintReader **)g_na_page);
                        CHECK(hr == E_INVALIDARG, "FontFace7::CreatePaintReader(NA): 0x%08lX", (unsigned long)hr);
                        IDWritePaintReader *pr = NULL;
                        hr = IDWriteFontFace7_CreatePaintReader(face7, DWRITE_GLYPH_IMAGE_FORMATS_COLR_PAINT_TREE, DWRITE_PAINT_FEATURE_LEVEL_COLR_V1, &pr);
                        CHECK(hr == S_OK && pr != NULL, "FontFace7::CreatePaintReader(valid): 0x%08lX", (unsigned long)hr);
                        if (pr) IDWritePaintReader_Release(pr);
                        IDWriteFontFace7_Release(face7);
                    }
                    UINT32 nfiles = 1;
                    IDWriteFontFile *ff = NULL;
                    if (SUCCEEDED(IDWriteFontFace_GetFiles(face, &nfiles, &ff)) && ff) {
                        hr = IDWriteFactory6_CreateFontResource(fac6, ff, 0, (IDWriteFontResource **)g_ro_page);
                        CHECK(hr == E_INVALIDARG, "Factory6::CreateFontResource(RO): 0x%08lX", (unsigned long)hr);
                        IDWriteFontResource *fres = NULL;
                        hr = IDWriteFactory6_CreateFontResource(fac6, ff, 0, &fres);
                        CHECK(hr == S_OK && fres != NULL, "Factory6::CreateFontResource(valid): 0x%08lX", (unsigned long)hr);
                        if (fres) IDWriteFontResource_Release(fres);
                        IDWriteFontFile_Release(ff);
                    }
                    IDWriteFontFace_Release(face);
                }
                IDWriteFont_Release(font);
            }
            IDWriteFontFamily_Release(fam);
        }
        IDWriteFontCollection_Release(coll);
    }
    IDWriteFactory6_Release(fac6);
}

/* ================================================================== 3 & 5. D2D1 Mesh, PathGeometry, rt_qi, Effect */

static const GUID G_IID_ID2D1Factory1 = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID G_IID_ID2D1DeviceContext = { 0xe8f7fe7a, 0x191c, 0x466d, { 0xad, 0x95, 0x97, 0x56, 0x78, 0xbd, 0xa9, 0x98 } };
static const GUID G_IID_ID2D1RenderTarget = { 0x2cd90694, 0x12e2, 0x11dc, { 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9 } };
static const GUID G_IID_ID2D1TransformNode = { 0xb2efe1e7, 0x729f, 0x4102, { 0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66 } };
static const GUID G_IID_ID2D1Transform = { 0xef1a287d, 0x342a, 0x4f76, { 0x8f, 0xdb, 0xda, 0x0d, 0x6e, 0xa9, 0xf9, 0x2b } };
static const GUID G_IID_ID2D1EffectImpl = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
static const GUID G_CLSID_H67CustomFx = { 0x67a21440, 0x1234, 0x4567, { 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };
static const GUID G_CLSID_D2D1GaussianBlur = { 0x1feb6d69, 0x2fe6, 0x4ac9, { 0x8c, 0x58, 0x1d, 0x7f, 0x93, 0xe7, 0xa6, 0xa5 } };

typedef struct EffCtx_ EffCtx_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(EffCtx_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(EffCtx_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(EffCtx_ *);
    void    (STDMETHODCALLTYPE *GetDpi)(EffCtx_ *, float *, float *);
    HRESULT (STDMETHODCALLTYPE *CreateEffect)(EffCtx_ *, REFCLSID, void **);
    HRESULT (STDMETHODCALLTYPE *GetMaximumSupportedFeatureLevel)(EffCtx_ *, const UINT32 *, UINT32, UINT32 *);
    HRESULT (STDMETHODCALLTYPE *CreateTransformNodeFromEffect)(EffCtx_ *, void *, void **);
    HRESULT (STDMETHODCALLTYPE *CreateBlendTransform)(EffCtx_ *, UINT32, const D2D1_BLEND_DESCRIPTION *, void **);
    HRESULT (STDMETHODCALLTYPE *CreateBorderTransform)(EffCtx_ *, D2D1_EXTEND_MODE, D2D1_EXTEND_MODE, void **);
    HRESULT (STDMETHODCALLTYPE *CreateOffsetTransform)(EffCtx_ *, D2D1_POINT_2L, void **);
    HRESULT (STDMETHODCALLTYPE *CreateBoundsAdjustmentTransform)(EffCtx_ *, const D2D1_RECT_L *, void **);
    HRESULT (STDMETHODCALLTYPE *LoadPixelShader)(EffCtx_ *, REFGUID, const BYTE *, UINT32);
    HRESULT (STDMETHODCALLTYPE *LoadVertexShader)(EffCtx_ *, REFGUID, const BYTE *, UINT32);
    HRESULT (STDMETHODCALLTYPE *LoadComputeShader)(EffCtx_ *, REFGUID, const BYTE *, UINT32);
    BOOL    (STDMETHODCALLTYPE *IsShaderLoaded)(EffCtx_ *, REFGUID);
    HRESULT (STDMETHODCALLTYPE *CreateResourceTexture)(EffCtx_ *, const GUID *, const D2D1_RESOURCE_TEXTURE_PROPERTIES *, const BYTE *, const UINT32 *, UINT32, void **);
    HRESULT (STDMETHODCALLTYPE *FindResourceTexture)(EffCtx_ *, const GUID *, void **);
    HRESULT (STDMETHODCALLTYPE *CreateVertexBuffer)(EffCtx_ *, const D2D1_VERTEX_BUFFER_PROPERTIES *, const GUID *, const void *, void **);
    HRESULT (STDMETHODCALLTYPE *FindVertexBuffer)(EffCtx_ *, const GUID *, void **);
} EffCtxVtbl_;
struct EffCtx_ { EffCtxVtbl_ *lpVtbl; };

typedef struct TrGraph_ TrGraph_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(TrGraph_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(TrGraph_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(TrGraph_ *);
    UINT32  (STDMETHODCALLTYPE *GetInputCount)(TrGraph_ *);
    HRESULT (STDMETHODCALLTYPE *SetSingleTransformNode)(TrGraph_ *, void *);
} TrGraphVtbl_;
struct TrGraph_ { TrGraphVtbl_ *lpVtbl; };

typedef struct Props_ Props_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(Props_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(Props_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(Props_ *);
    UINT32  (STDMETHODCALLTYPE *GetPropertyCount)(Props_ *);
    HRESULT (STDMETHODCALLTYPE *GetPropertyName)(Props_ *, UINT32, WCHAR *, UINT32);
    UINT32  (STDMETHODCALLTYPE *GetPropertyNameLength)(Props_ *, UINT32);
    UINT32  (STDMETHODCALLTYPE *GetType)(Props_ *, UINT32);
    UINT32  (STDMETHODCALLTYPE *GetPropertyIndex)(Props_ *, const WCHAR *);
    HRESULT (STDMETHODCALLTYPE *SetValueByName)(Props_ *, const WCHAR *, UINT32, const BYTE *, UINT32);
    HRESULT (STDMETHODCALLTYPE *SetValue)(Props_ *, UINT32, UINT32, const BYTE *, UINT32);
    HRESULT (STDMETHODCALLTYPE *GetValueByName)(Props_ *, const WCHAR *, UINT32, BYTE *, UINT32);
    HRESULT (STDMETHODCALLTYPE *GetValue)(Props_ *, UINT32, UINT32, BYTE *, UINT32);
    UINT32  (STDMETHODCALLTYPE *GetValueSize)(Props_ *, UINT32);
    HRESULT (STDMETHODCALLTYPE *GetSubProperties)(Props_ *, UINT32, Props_ **);
} PropsVtbl_;
struct Props_ { PropsVtbl_ *lpVtbl; };

static EffCtx_ *g_captured_ectx = NULL;
static void *g_flip_bounds_target = NULL;

/* Custom ID2D1Transform that can flip g_flip_bounds_target to PAGE_READONLY during MapInputRectsToOutputRect */
typedef struct {
    const void *lpVtbl;
    LONG refs;
} CustomTransform;

static HRESULT STDMETHODCALLTYPE ct_qi(CustomTransform *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &G_IID_ID2D1TransformNode) || IsEqualIID(iid, &G_IID_ID2D1Transform)) {
        InterlockedIncrement(&t->refs);
        *out = t;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ct_addref(CustomTransform *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG STDMETHODCALLTYPE ct_release(CustomTransform *t)
{
    ULONG r = (ULONG)InterlockedDecrement(&t->refs);
    if (!r) free(t);
    return r;
}
static UINT32 STDMETHODCALLTYPE ct_get_input_count(CustomTransform *t) { (void)t; return 0; }
static HRESULT STDMETHODCALLTYPE ct_map_out_to_in(CustomTransform *t, const D2D1_RECT_L *o, D2D1_RECT_L *in, UINT32 n)
{ (void)t; (void)o; (void)in; (void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE ct_map_in_to_out(CustomTransform *t, const D2D1_RECT_L *in, const D2D1_RECT_L *op,
                                                  UINT32 n, D2D1_RECT_L *out_r, D2D1_RECT_L *out_op)
{
    (void)t; (void)in; (void)op; (void)n;
    out_r->left = 10; out_r->top = 20; out_r->right = 110; out_r->bottom = 220;
    out_op->left = 0; out_op->top = 0; out_op->right = 0; out_op->bottom = 0;
    if (g_flip_bounds_target) {
        DWORD oldp = 0;
        VirtualProtect(g_flip_bounds_target, 4096, PAGE_READONLY, &oldp);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ct_map_invalid(CustomTransform *t, UINT32 idx, D2D1_RECT_L in, D2D1_RECT_L *out)
{ (void)t; (void)idx; *out = in; return S_OK; }

static const void *const g_ct_vtbl[] = {
    (const void *)ct_qi, (const void *)ct_addref, (const void *)ct_release,
    (const void *)ct_get_input_count,
    (const void *)ct_map_out_to_in, (const void *)ct_map_in_to_out, (const void *)ct_map_invalid
};

typedef struct {
    const void *lpVtbl;
    LONG refs;
} CustomEffectImpl;

static HRESULT STDMETHODCALLTYPE ce_qi(CustomEffectImpl *e, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &G_IID_ID2D1EffectImpl)) {
        InterlockedIncrement(&e->refs);
        *out = e;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ce_addref(CustomEffectImpl *e) { return (ULONG)InterlockedIncrement(&e->refs); }
static ULONG STDMETHODCALLTYPE ce_release(CustomEffectImpl *e)
{
    ULONG r = (ULONG)InterlockedDecrement(&e->refs);
    if (!r) free(e);
    return r;
}
static HRESULT STDMETHODCALLTYPE ce_init(CustomEffectImpl *e, EffCtx_ *ctx, TrGraph_ *graph)
{
    (void)e;
    if (ctx) {
        if (g_captured_ectx) IUnknown_Release((IUnknown *)g_captured_ectx);
        IUnknown_AddRef((IUnknown *)ctx);
        g_captured_ectx = ctx;
    }
    CustomTransform *ct = (CustomTransform *)calloc(1, sizeof(*ct));
    if (!ct) return E_OUTOFMEMORY;
    ct->lpVtbl = g_ct_vtbl;
    ct->refs = 1;
    HRESULT hr = graph->lpVtbl->SetSingleTransformNode(graph, ct);
    ct_release(ct);
    return hr;
}
static HRESULT STDMETHODCALLTYPE ce_prep(CustomEffectImpl *e, D2D1_CHANGE_TYPE ch) { (void)e; (void)ch; return S_OK; }
static HRESULT STDMETHODCALLTYPE ce_setgraph(CustomEffectImpl *e, TrGraph_ *g) { (void)e; (void)g; return S_OK; }

static const void *const g_ce_vtbl[] = {
    (const void *)ce_qi, (const void *)ce_addref, (const void *)ce_release,
    (const void *)ce_init, (const void *)ce_prep, (const void *)ce_setgraph
};

static HRESULT CALLBACK create_custom_fx(IUnknown **out)
{
    CustomEffectImpl *e = (CustomEffectImpl *)calloc(1, sizeof(*e));
    if (!e) return E_OUTOFMEMORY;
    e->lpVtbl = g_ce_vtbl;
    e->refs = 1;
    *out = (IUnknown *)e;
    return S_OK;
}

static const GUID G_IID_ID3D11Device = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };

/* Minimal headless mock ID3D11Device so ID2D1Factory1::CreateDevice + CreateDeviceContext run without DXVK */
typedef struct { const void *lpVtbl; } DummyD3dObj_;
static HRESULT STDMETHODCALLTYPE dd_qi(DummyD3dObj_ *o, REFIID iid, void **out)
{
    (void)o; (void)iid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dd_ref(DummyD3dObj_ *o) { (void)o; return 1; }
static const void *const g_dd_vtbl[] = { (const void *)dd_qi, (const void *)dd_ref, (const void *)dd_ref };
static DummyD3dObj_ g_dd_obj = { g_dd_vtbl };

typedef struct { const void *lpVtbl; } MockD3dDev_;
static HRESULT STDMETHODCALLTYPE md_qi(MockD3dDev_ *m, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &G_IID_ID3D11Device)) { *out = m; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE md_ref(MockD3dDev_ *m) { (void)m; return 1; }
static HRESULT STDMETHODCALLTYPE md_create3(void *m, const void *a, const void *b, void **out) { (void)m; (void)a; (void)b; *out = &g_dd_obj; return S_OK; }
static HRESULT STDMETHODCALLTYPE md_create4(void *m, const void *a, SIZE_T b, void *c, void **out) { (void)m; (void)a; (void)b; (void)c; *out = &g_dd_obj; return S_OK; }
static HRESULT STDMETHODCALLTYPE md_create2(void *m, const void *a, void **out) { (void)m; (void)a; *out = &g_dd_obj; return S_OK; }
static void    STDMETHODCALLTYPE md_immctx(void *m, void **out) { (void)m; *out = &g_dd_obj; }
static HRESULT STDMETHODCALLTYPE md_stub(void *m) { (void)m; return E_NOTIMPL; }

static const void *const g_md_vtbl[44] = {
    [0] = (const void *)md_qi,
    [1] = (const void *)md_ref,
    [2] = (const void *)md_ref,
    [3] = (const void *)md_create3,  /* CreateBuffer */
    [4] = (const void *)md_stub,
    [5] = (const void *)md_create3,  /* CreateTexture2D */
    [6] = (const void *)md_stub,
    [7] = (const void *)md_create3,  /* CreateShaderResourceView */
    [8] = (const void *)md_stub, [9] = (const void *)md_stub, [10] = (const void *)md_stub, [11] = (const void *)md_stub,
    [12] = (const void *)md_create4, /* CreateVertexShader */
    [13] = (const void *)md_stub, [14] = (const void *)md_stub,
    [15] = (const void *)md_create4, /* CreatePixelShader */
    [16] = (const void *)md_stub, [17] = (const void *)md_stub, [18] = (const void *)md_stub, [19] = (const void *)md_stub,
    [20] = (const void *)md_create2, /* CreateBlendState */
    [21] = (const void *)md_stub,
    [22] = (const void *)md_create2, /* CreateRasterizerState */
    [23] = (const void *)md_stub, [24] = (const void *)md_stub, [25] = (const void *)md_stub, [26] = (const void *)md_stub,
    [27] = (const void *)md_stub, [28] = (const void *)md_stub, [29] = (const void *)md_stub, [30] = (const void *)md_stub,
    [31] = (const void *)md_stub, [32] = (const void *)md_stub, [33] = (const void *)md_stub, [34] = (const void *)md_stub,
    [35] = (const void *)md_stub, [36] = (const void *)md_stub, [37] = (const void *)md_stub, [38] = (const void *)md_stub,
    [39] = (const void *)md_stub,
    [40] = (const void *)md_immctx,  /* GetImmediateContext */
    [41] = (const void *)md_stub, [42] = (const void *)md_stub, [43] = (const void *)md_stub
};
static MockD3dDev_ g_mock_d3d = { g_md_vtbl };

static void test_d2d1(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibraryA(d2d1.dll)");
    if (!d2d) return;
    typedef HRESULT (WINAPI *pfn_d2dcf)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    pfn_d2dcf fn_d2dcf = (pfn_d2dcf)(void *)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(fn_d2dcf != NULL, "D2D1CreateFactory");
    if (!fn_d2dcf) return;

    ID2D1Factory1 *fac1 = NULL;
    HRESULT hr = fn_d2dcf(D2D1_FACTORY_TYPE_SINGLE_THREADED, &G_IID_ID2D1Factory1, NULL, (void **)&fac1);
    CHECK(hr == S_OK && fac1 != NULL, "D2D1CreateFactory: 0x%08lX", (unsigned long)hr);
    if (!fac1) return;

    /* 3a. PathGeometry::Open state rollback */
    ID2D1PathGeometry *pg = NULL;
    hr = ID2D1Factory_CreatePathGeometry((ID2D1Factory *)fac1, &pg);
    CHECK(hr == S_OK && pg != NULL, "CreatePathGeometry: 0x%08lX", (unsigned long)hr);
    if (pg) {
        hr = ID2D1PathGeometry_Open(pg, (ID2D1GeometrySink **)g_ro_page);
        CHECK(hr == E_POINTER, "PathGeometry::Open(RO): 0x%08lX", (unsigned long)hr);
        hr = ID2D1PathGeometry_Open(pg, (ID2D1GeometrySink **)g_na_page);
        CHECK(hr == E_POINTER, "PathGeometry::Open(NA): 0x%08lX", (unsigned long)hr);

        /* Must still be cleanly openable! */
        ID2D1GeometrySink *gs = NULL;
        hr = ID2D1PathGeometry_Open(pg, &gs);
        CHECK(hr == S_OK && gs != NULL, "PathGeometry::Open after fault must succeed: 0x%08lX", (unsigned long)hr);
        if (gs) {
            CHECK(ID2D1GeometrySink_Close(gs) == S_OK, "GeometrySink::Close");
            ID2D1GeometrySink_Release(gs);
        }
        ID2D1PathGeometry_Release(pg);
    }

    /* Concurrent flip test for PathGeometry::Open rollback */
    {
        void *flip_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FlipArg fa = { flip_pg, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 120; i++) {
            ID2D1PathGeometry *pg2 = NULL;
            if (SUCCEEDED(ID2D1Factory_CreatePathGeometry((ID2D1Factory *)fac1, &pg2)) && pg2) {
                HRESULT ohr = ID2D1PathGeometry_Open(pg2, (ID2D1GeometrySink **)flip_pg);
                if (SUCCEEDED(ohr)) {
                    DWORD oldp = 0;
                    VirtualProtect(flip_pg, 4096, PAGE_READWRITE, &oldp);
                }
                ID2D1PathGeometry_Release(pg2);
            }
        }
        InterlockedExchange(&fa.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualFree(flip_pg, 0, MEM_RELEASE);
    }

    /* Create headless D2D1 Device + DeviceContext using mock ID3D11Device (no DXVK needed!) */
    ID2D1Device *d2d_dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac1, (IDXGIDevice *)&g_mock_d3d, &d2d_dev);
    CHECK(hr == S_OK && d2d_dev != NULL, "CreateDevice(mock): 0x%08lX", (unsigned long)hr);
    if (d2d_dev) {
        ID2D1DeviceContext *dc = NULL;
        hr = ID2D1Device_CreateDeviceContext(d2d_dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
        CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext: 0x%08lX", (unsigned long)hr);
        if (dc) {
            /* rt_qi fault safety (d2d1_target.cpp:5027) */
            hr = IUnknown_QueryInterface((IUnknown *)dc, &G_IID_ID2D1RenderTarget, (void **)g_ro_page);
            CHECK(hr == E_POINTER, "rt_qi(RO): 0x%08lX", (unsigned long)hr);
            hr = IUnknown_QueryInterface((IUnknown *)dc, &G_IID_ID2D1RenderTarget, (void **)g_na_page);
            CHECK(hr == E_POINTER, "rt_qi(NA): 0x%08lX", (unsigned long)hr);
            ID2D1RenderTarget *rt = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)dc, &G_IID_ID2D1RenderTarget, (void **)&rt);
            CHECK(hr == S_OK && rt != NULL, "rt_qi(valid): 0x%08lX", (unsigned long)hr);
            if (rt) {
                /* 3b. Mesh::Open state rollback */
                ID2D1Mesh *mesh = NULL;
                hr = ID2D1RenderTarget_CreateMesh(rt, &mesh);
                CHECK(hr == S_OK && mesh != NULL, "CreateMesh: 0x%08lX", (unsigned long)hr);
                if (mesh) {
                    hr = ID2D1Mesh_Open(mesh, (ID2D1TessellationSink **)g_ro_page);
                    CHECK(hr == E_POINTER, "Mesh::Open(RO): 0x%08lX", (unsigned long)hr);
                    hr = ID2D1Mesh_Open(mesh, (ID2D1TessellationSink **)g_na_page);
                    CHECK(hr == E_POINTER, "Mesh::Open(NA): 0x%08lX", (unsigned long)hr);

                    /* Must still be cleanly openable! */
                    ID2D1TessellationSink *ts = NULL;
                    hr = ID2D1Mesh_Open(mesh, &ts);
                    CHECK(hr == S_OK && ts != NULL, "Mesh::Open after fault must succeed: 0x%08lX", (unsigned long)hr);
                    if (ts) {
                        D2D1_TRIANGLE tri = { {0,0}, {10,0}, {0,10} };
                        ID2D1TessellationSink_AddTriangles(ts, &tri, 1);
                        CHECK(ID2D1TessellationSink_Close(ts) == S_OK, "TessellationSink::Close");
                        ID2D1TessellationSink_Release(ts);
                    }
                    ID2D1Mesh_Release(mesh);
                }
                ID2D1RenderTarget_Release(rt);
            }

            /* 5. d2d1_effect: GetEffectProperties + GetSubProperties + EffectContext + custom_effect_bounds */
            hr = ID2D1Factory1_GetEffectProperties(fac1, &G_CLSID_D2D1GaussianBlur, (ID2D1Properties **)g_ro_page);
            CHECK(hr == E_POINTER, "GetEffectProperties(RO): 0x%08lX", (unsigned long)hr);
            Props_ *ep = NULL;
            hr = ID2D1Factory1_GetEffectProperties(fac1, (const GUID *)g_na_page, (ID2D1Properties **)&ep);
            CHECK(hr == E_INVALIDARG && ep == NULL, "GetEffectProperties(NA clsid): 0x%08lX", (unsigned long)hr);
            hr = ID2D1Factory1_GetEffectProperties(fac1, &G_CLSID_D2D1GaussianBlur, (ID2D1Properties **)&ep);
            CHECK(hr == S_OK && ep != NULL, "GetEffectProperties(valid): 0x%08lX", (unsigned long)hr);
            if (ep) {
                hr = ep->lpVtbl->GetSubProperties(ep, 0, (Props_ **)g_ro_page);
                CHECK(hr == E_POINTER, "GetSubProperties(RO): 0x%08lX", (unsigned long)hr);
                Props_ *sp = NULL;
                hr = ep->lpVtbl->GetSubProperties(ep, 0, &sp);
                CHECK(hr == S_OK && sp != NULL, "GetSubProperties(valid): 0x%08lX", (unsigned long)hr);
                if (sp) IUnknown_Release((IUnknown *)sp);
                IUnknown_Release((IUnknown *)ep);
            }

            static const WCHAR k_xml[] =
                L"<?xml version='1.0'?>"
                L"<Effect>"
                L"<Property name='DisplayName' type='string' value='H67Test'/>"
                L"<Property name='Author' type='string' value='Titania'/>"
                L"<Property name='Category' type='string' value='Test'/>"
                L"<Property name='Description' type='string' value='H67'/>"
                L"<Inputs/>"
                L"</Effect>";
            hr = ID2D1Factory1_RegisterEffectFromString(fac1, &G_CLSID_H67CustomFx, k_xml, NULL, 0, create_custom_fx);
            CHECK(hr == S_OK, "RegisterEffectFromString: 0x%08lX", (unsigned long)hr);

            ID2D1Effect *fx = NULL;
            hr = ID2D1DeviceContext_CreateEffect(dc, &G_CLSID_H67CustomFx, &fx);
            CHECK(hr == S_OK && fx != NULL, "CreateEffect(custom): 0x%08lX", (unsigned long)hr);
            if (fx) {
                CHECK(g_captured_ectx != NULL, "custom effect Initialize captured EffectContext");
                if (g_captured_ectx) {
                    EffCtx_ *ec = g_captured_ectx;
                    /* CreateTransformNodeFromEffect */
                    hr = ec->lpVtbl->CreateTransformNodeFromEffect(ec, fx, (void **)g_ro_page);
                    CHECK(hr == E_POINTER, "CreateTransformNodeFromEffect(RO): 0x%08lX", (unsigned long)hr);
                    void *tn = NULL;
                    hr = ec->lpVtbl->CreateTransformNodeFromEffect(ec, fx, &tn);
                    CHECK(hr == S_OK && tn != NULL, "CreateTransformNodeFromEffect(valid): 0x%08lX", (unsigned long)hr);
                    if (tn) IUnknown_Release((IUnknown *)tn);

                    /* CreateBlendTransform */
                    D2D1_BLEND_DESCRIPTION bd;
                    memset(&bd, 0, sizeof(bd));
                    bd.sourceBlend = D2D1_BLEND_ONE;
                    bd.destinationBlend = D2D1_BLEND_ZERO;
                    bd.blendOperation = D2D1_BLEND_OPERATION_ADD;
                    bd.sourceBlendAlpha = D2D1_BLEND_ONE;
                    bd.destinationBlendAlpha = D2D1_BLEND_ZERO;
                    bd.blendOperationAlpha = D2D1_BLEND_OPERATION_ADD;
                    hr = ec->lpVtbl->CreateBlendTransform(ec, 1, &bd, (void **)g_ro_page);
                    CHECK(hr == E_INVALIDARG, "CreateBlendTransform(RO out): 0x%08lX", (unsigned long)hr);
                    void *bt = NULL;
                    hr = ec->lpVtbl->CreateBlendTransform(ec, 1, (const D2D1_BLEND_DESCRIPTION *)g_na_page, &bt);
                    CHECK(hr == E_INVALIDARG && bt == NULL, "CreateBlendTransform(NA desc): 0x%08lX", (unsigned long)hr);
                    hr = ec->lpVtbl->CreateBlendTransform(ec, 1, &bd, &bt);
                    CHECK(hr == S_OK && bt != NULL, "CreateBlendTransform(valid): 0x%08lX", (unsigned long)hr);
                    if (bt) IUnknown_Release((IUnknown *)bt);

                    /* CreateBorderTransform */
                    hr = ec->lpVtbl->CreateBorderTransform(ec, D2D1_EXTEND_MODE_CLAMP, D2D1_EXTEND_MODE_CLAMP, (void **)g_ro_page);
                    CHECK(hr == E_INVALIDARG, "CreateBorderTransform(RO): 0x%08lX", (unsigned long)hr);
                    void *brt = NULL;
                    hr = ec->lpVtbl->CreateBorderTransform(ec, D2D1_EXTEND_MODE_CLAMP, D2D1_EXTEND_MODE_CLAMP, &brt);
                    CHECK(hr == S_OK && brt != NULL, "CreateBorderTransform(valid): 0x%08lX", (unsigned long)hr);
                    if (brt) IUnknown_Release((IUnknown *)brt);

                    /* CreateOffsetTransform */
                    D2D1_POINT_2L pt = { 3, 4 };
                    hr = ec->lpVtbl->CreateOffsetTransform(ec, pt, (void **)g_ro_page);
                    CHECK(hr == E_INVALIDARG, "CreateOffsetTransform(RO): 0x%08lX", (unsigned long)hr);
                    void *ot = NULL;
                    hr = ec->lpVtbl->CreateOffsetTransform(ec, pt, &ot);
                    CHECK(hr == S_OK && ot != NULL, "CreateOffsetTransform(valid): 0x%08lX", (unsigned long)hr);
                    if (ot) IUnknown_Release((IUnknown *)ot);

                    /* CreateBoundsAdjustmentTransform */
                    D2D1_RECT_L brc = { 0, 0, 16, 16 };
                    hr = ec->lpVtbl->CreateBoundsAdjustmentTransform(ec, &brc, (void **)g_ro_page);
                    CHECK(hr == E_INVALIDARG, "CreateBoundsAdjustmentTransform(RO out): 0x%08lX", (unsigned long)hr);
                    void *bat = NULL;
                    hr = ec->lpVtbl->CreateBoundsAdjustmentTransform(ec, (const D2D1_RECT_L *)g_na_page, &bat);
                    CHECK(hr == E_INVALIDARG && bat == NULL, "CreateBoundsAdjustmentTransform(NA rc): 0x%08lX", (unsigned long)hr);
                    hr = ec->lpVtbl->CreateBoundsAdjustmentTransform(ec, &brc, &bat);
                    CHECK(hr == S_OK && bat != NULL, "CreateBoundsAdjustmentTransform(valid): 0x%08lX", (unsigned long)hr);
                    if (bat) IUnknown_Release((IUnknown *)bat);

                    /* CreateResourceTexture + FindResourceTexture */
                    static const GUID G_TEX_ID = { 0x67aa0001, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
                    UINT32 exts[1] = { 4 };
                    D2D1_EXTEND_MODE ems[1] = { D2D1_EXTEND_MODE_CLAMP };
                    D2D1_RESOURCE_TEXTURE_PROPERTIES tex_props;
                    tex_props.extents = exts;
                    tex_props.dimensions = 1;
                    tex_props.bufferPrecision = D2D1_BUFFER_PRECISION_8BPC_UNORM;
                    tex_props.channelDepth = D2D1_CHANNEL_DEPTH_4;
                    tex_props.filter = D2D1_FILTER_MIN_MAG_MIP_POINT;
                    tex_props.extendModes = ems;

                    hr = ec->lpVtbl->CreateResourceTexture(ec, &G_TEX_ID, &tex_props, NULL, NULL, 0, (void **)g_ro_page);
                    CHECK(hr == E_POINTER, "CreateResourceTexture(RO out): 0x%08lX", (unsigned long)hr);
                    void *rtex = NULL;
                    hr = ec->lpVtbl->FindResourceTexture(ec, &G_TEX_ID, &rtex);
                    CHECK(hr == (HRESULT)0x80070490 && rtex == NULL, "FindResourceTexture after failed CreateResourceTexture: 0x%08lX", (unsigned long)hr);

                    hr = ec->lpVtbl->CreateResourceTexture(ec, &G_TEX_ID, &tex_props, NULL, NULL, 0, &rtex);
                    CHECK(hr == S_OK && rtex != NULL, "CreateResourceTexture(valid): 0x%08lX", (unsigned long)hr);
                    hr = ec->lpVtbl->FindResourceTexture(ec, &G_TEX_ID, (void **)g_ro_page);
                    CHECK(hr == E_POINTER, "FindResourceTexture(RO out): 0x%08lX", (unsigned long)hr);
                    void *rtex2 = NULL;
                    hr = ec->lpVtbl->FindResourceTexture(ec, &G_TEX_ID, &rtex2);
                    CHECK(hr == S_OK && rtex2 == rtex, "FindResourceTexture(valid): 0x%08lX", (unsigned long)hr);
                    if (rtex2) IUnknown_Release((IUnknown *)rtex2);
                    if (rtex) IUnknown_Release((IUnknown *)rtex);

                    /* FindVertexBuffer */
                    static const GUID G_VB_ID = { 0x67bb0002, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
                    D2D1_VERTEX_BUFFER_PROPERTIES vbp = { 1, D2D1_VERTEX_USAGE_STATIC, NULL, 64 };
                    void *vb = NULL;
                    hr = ec->lpVtbl->CreateVertexBuffer(ec, &vbp, &G_VB_ID, NULL, &vb);
                    CHECK(hr == S_OK && vb != NULL, "CreateVertexBuffer(valid): 0x%08lX", (unsigned long)hr);
                    hr = ec->lpVtbl->FindVertexBuffer(ec, &G_VB_ID, (void **)g_ro_page);
                    CHECK(hr == E_INVALIDARG, "FindVertexBuffer(RO out): 0x%08lX", (unsigned long)hr);
                    void *vb2 = NULL;
                    hr = ec->lpVtbl->FindVertexBuffer(ec, &G_VB_ID, &vb2);
                    CHECK(hr == S_OK && vb2 == vb, "FindVertexBuffer(valid): 0x%08lX", (unsigned long)hr);
                    if (vb2) IUnknown_Release((IUnknown *)vb2);
                    if (vb) IUnknown_Release((IUnknown *)vb);
                }

                /* H67-AV-03: custom_effect_bounds post-callback fault test (deterministic!) */
                D2D1_RECT_F *bounds_pg = (D2D1_RECT_F *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(bounds_pg != NULL, "VirtualAlloc bounds_pg");
                if (bounds_pg) {
                    g_flip_bounds_target = bounds_pg;
                    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)fx, bounds_pg);
                    g_flip_bounds_target = NULL;
                    CHECK(hr == E_INVALIDARG, "custom_effect_bounds post-callback RO fault: 0x%08lX", (unsigned long)hr);

                    DWORD oldp = 0;
                    VirtualProtect(bounds_pg, 4096, PAGE_READWRITE, &oldp);
                    hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)fx, bounds_pg);
                    CHECK(hr == S_OK && bounds_pg->left == 10.0f && bounds_pg->right == 110.0f,
                          "custom_effect_bounds valid: 0x%08lX (%.1f..%.1f)", (unsigned long)hr, bounds_pg->left, bounds_pg->right);
                    VirtualFree(bounds_pg, 0, MEM_RELEASE);
                }
                IUnknown_Release((IUnknown *)fx);
            }
            if (g_captured_ectx) { IUnknown_Release((IUnknown *)g_captured_ectx); g_captured_ectx = NULL; }
            IUnknown_Release((IUnknown *)dc);
        }
        IUnknown_Release((IUnknown *)d2d_dev);
    }
    ID2D1Factory1_Release(fac1);
}

/* ================================================================== 4. WASAPI AudioClient::GetService */

static const GUID G_CLSID_MMDeviceEnumerator = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e } };
static const GUID G_IID_IMMDeviceEnumerator = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6 } };
static const GUID G_IID_IAudioClient = { 0x1cb9ad4c, 0xdbfa, 0x4c32, { 0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2 } };
static const GUID G_IID_IAudioRenderClient = { 0xf294acfc, 0x3146, 0x4483, { 0xa7, 0xbf, 0xad, 0xdc, 0xa7, 0xc2, 0x60, 0xe2 } };
static const GUID G_IID_IAudioClock = { 0xcd63314f, 0x3fba, 0x4a1b, { 0x81, 0x2c, 0xef, 0x96, 0x35, 0x87, 0x28, 0xe7 } };
static const GUID G_IID_ISimpleAudioVolume = { 0x87ce5498, 0x68d6, 0x44e5, { 0x92, 0x15, 0x6d, 0xa4, 0x7e, 0xf8, 0x83, 0xd8 } };
static const GUID G_IID_IAudioClockAdjustment = { 0xf6e4c0a0, 0x46d9, 0x4fb8, { 0xbe, 0x21, 0x57, 0xa3, 0xef, 0x2b, 0x62, 0x6c } };
static const GUID G_IID_IAudioSessionControl = { 0xf4b1a599, 0x7266, 0x4319, { 0xa8, 0xca, 0xe7, 0x0a, 0xcb, 0x11, 0xe8, 0xcd } };

typedef HRESULT (WINAPI *pfn_CoCreateInstance)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
typedef void    (WINAPI *pfn_CoTaskMemFree)(void *);
static pfn_CoCreateInstance g_CoCreateInstance = NULL;
static pfn_CoTaskMemFree g_CoTaskMemFree = NULL;

static void test_audio_getservice(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = g_CoCreateInstance(&G_CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &G_IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator): 0x%08lX", (unsigned long)hr);
    if (!en) return;

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    if (SUCCEEDED(hr) && dev) {
        IAudioClient *ac = NULL;
        hr = IMMDevice_Activate(dev, &G_IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        CHECK(hr == S_OK && ac != NULL, "IMMDevice::Activate(IAudioClient): 0x%08lX", (unsigned long)hr);
        if (ac) {
            WAVEFORMATEX *wf = NULL;
            hr = IAudioClient_GetMixFormat(ac, &wf);
            CHECK(hr == S_OK && wf != NULL, "GetMixFormat: 0x%08lX", (unsigned long)hr);
            if (wf) {
                hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_RATEADJUST, 1000000, 0, wf, NULL);
                CHECK(hr == S_OK, "IAudioClient::Initialize: 0x%08lX", (unsigned long)hr);
                g_CoTaskMemFree(wf);

                const GUID *svcs[] = {
                    &G_IID_IAudioRenderClient, &G_IID_IAudioClock, &G_IID_ISimpleAudioVolume,
                    &G_IID_IAudioClockAdjustment, &G_IID_IAudioSessionControl
                };
                for (size_t i = 0; i < sizeof(svcs) / sizeof(svcs[0]); i++) {
                    hr = IAudioClient_GetService(ac, svcs[i], (void **)g_ro_page);
                    CHECK(hr == E_POINTER, "GetService[%zu](RO): 0x%08lX", i, (unsigned long)hr);
                    hr = IAudioClient_GetService(ac, svcs[i], (void **)g_na_page);
                    CHECK(hr == E_POINTER, "GetService[%zu](NA): 0x%08lX", i, (unsigned long)hr);
                    IUnknown *u = NULL;
                    hr = IAudioClient_GetService(ac, svcs[i], (void **)&u);
                    CHECK(hr == S_OK && u != NULL, "GetService[%zu](valid): 0x%08lX", i, (unsigned long)hr);
                    if (u) IUnknown_Release(u);
                }
                void *tmp = NULL;
                hr = IAudioClient_GetService(ac, (const GUID *)g_na_page, &tmp);
                CHECK(hr == E_POINTER && tmp == NULL, "GetService(NA iid): 0x%08lX", (unsigned long)hr);
            }
            IAudioClient_Release(ac);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
}

/* ================================================================== 6. MF EmptyPresentationDescriptor & AggCom::agg_qi */

static const GUID G_IID_IMFMediaSource = { 0x279a808d, 0xaec7, 0x40c8, { 0x9c, 0x6b, 0xa6, 0xb4, 0x92, 0xc7, 0x8a, 0x66 } };
static const GUID G_IID_IMFTopologyNodeAttributeEditor = { 0x676aa6dd, 0x238a, 0x410a, { 0xbb, 0x99, 0x56, 0x6b, 0x01, 0x79, 0x16, 0x00 } };

typedef struct SeqSrc_ SeqSrc_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(SeqSrc_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(SeqSrc_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(SeqSrc_ *);
    HRESULT (STDMETHODCALLTYPE *AppendTopology)(SeqSrc_ *, IMFTopology *, DWORD, DWORD *);
} SeqSrcVtbl_;
struct SeqSrc_ { SeqSrcVtbl_ *lpVtbl; };

static void test_mf(void)
{
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmfplat != NULL && hmf != NULL, "LoadLibraryA(mfplat/mf)");
    if (!hmfplat || !hmf) return;

    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
    typedef HRESULT (WINAPI *pfn_MFCreateTopology)(IMFTopology **);
    typedef HRESULT (WINAPI *pfn_MFCreateSequencerSource)(IUnknown *, SeqSrc_ **);

    pfn_MFStartup fn_start = (pfn_MFStartup)(void *)GetProcAddress(hmfplat, "MFStartup");
    pfn_MFShutdown fn_shut = (pfn_MFShutdown)(void *)GetProcAddress(hmfplat, "MFShutdown");
    pfn_MFCreateTopology fn_topo = (pfn_MFCreateTopology)(void *)GetProcAddress(hmf, "MFCreateTopology");
    pfn_MFCreateSequencerSource fn_seq = (pfn_MFCreateSequencerSource)(void *)GetProcAddress(hmf, "MFCreateSequencerSource");
    if (!fn_start || !fn_topo || !fn_seq) return;

    fn_start(MF_VERSION, MFSTARTUP_FULL);

    /* EmptyPresentationDescriptor via SequencerSource */
    SeqSrc_ *seq = NULL;
    HRESULT hr = fn_seq(NULL, &seq);
    CHECK(hr == S_OK && seq != NULL, "MFCreateSequencerSource: 0x%08lX", (unsigned long)hr);
    if (seq) {
        IMFTopology *topo = NULL;
        DWORD seg_id = 0;
        if (SUCCEEDED(fn_topo(&topo)) && topo) {
            /* Also exercise AggCom::agg_qi via IMFTopologyNodeAttributeEditor on IMFTopology if exposed,
             * or on MFCreateMediaSession */
            IUnknown *ed = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)topo, &G_IID_IMFTopologyNodeAttributeEditor, (void **)&ed)) && ed) {
                hr = IUnknown_QueryInterface(ed, &G_IID_IMFTopologyNodeAttributeEditor, (void **)g_ro_page);
                CHECK(hr == E_POINTER, "agg_qi(RO): 0x%08lX", (unsigned long)hr);
                hr = IUnknown_QueryInterface(ed, &G_IID_IMFTopologyNodeAttributeEditor, (void **)g_na_page);
                CHECK(hr == E_POINTER, "agg_qi(NA): 0x%08lX", (unsigned long)hr);
                IUnknown *ed2 = NULL;
                hr = IUnknown_QueryInterface(ed, (const GUID *)g_na_page, (void **)&ed2);
                CHECK(hr == E_INVALIDARG && ed2 == NULL, "agg_qi(NA iid): 0x%08lX", (unsigned long)hr);
                hr = IUnknown_QueryInterface(ed, &G_IID_IMFTopologyNodeAttributeEditor, (void **)&ed2);
                CHECK(hr == S_OK && ed2 != NULL, "agg_qi(valid): 0x%08lX", (unsigned long)hr);
                if (ed2) IUnknown_Release(ed2);
                IUnknown_Release(ed);
            }

            hr = seq->lpVtbl->AppendTopology(seq, topo, 0, &seg_id);
            CHECK(hr == S_OK, "AppendTopology: 0x%08lX", (unsigned long)hr);
            IMFTopology_Release(topo);
        }

        IMFMediaSource *ms = NULL;
        hr = seq->lpVtbl->QueryInterface(seq, &G_IID_IMFMediaSource, (void **)&ms);
        CHECK(hr == S_OK && ms != NULL, "SequencerSource QI IMFMediaSource: 0x%08lX", (unsigned long)hr);
        if (ms) {
            IMFPresentationDescriptor *epd = NULL;
            hr = IMFMediaSource_CreatePresentationDescriptor(ms, &epd);
            CHECK(hr == S_OK && epd != NULL, "CreatePresentationDescriptor(Empty): 0x%08lX", (unsigned long)hr);
            if (epd) {
                hr = IMFPresentationDescriptor_GetStreamDescriptorCount(epd, (DWORD *)g_ro_page);
                CHECK(hr == E_POINTER, "EmptyPD::GetStreamDescriptorCount(RO): 0x%08lX", (unsigned long)hr);
                DWORD cnt = 99;
                hr = IMFPresentationDescriptor_GetStreamDescriptorCount(epd, &cnt);
                CHECK(hr == S_OK && cnt == 0, "EmptyPD::GetStreamDescriptorCount(valid): 0x%08lX cnt=%lu", (unsigned long)hr, (unsigned long)cnt);

                BOOL sel = TRUE;
                IMFStreamDescriptor *sd = NULL;
                hr = IMFPresentationDescriptor_GetStreamDescriptorByIndex(epd, 0, (BOOL *)g_ro_page, &sd);
                CHECK(hr == E_POINTER, "EmptyPD::GetStreamDescriptorByIndex(RO sel): 0x%08lX", (unsigned long)hr);
                hr = IMFPresentationDescriptor_GetStreamDescriptorByIndex(epd, 0, &sel, (IMFStreamDescriptor **)g_ro_page);
                CHECK(hr == E_POINTER, "EmptyPD::GetStreamDescriptorByIndex(RO out): 0x%08lX", (unsigned long)hr);
                hr = IMFPresentationDescriptor_GetStreamDescriptorByIndex(epd, 0, &sel, &sd);
                CHECK(hr == E_INVALIDARG && !sel && !sd, "EmptyPD::GetStreamDescriptorByIndex(valid): 0x%08lX", (unsigned long)hr);

                hr = IMFPresentationDescriptor_Clone(epd, (IMFPresentationDescriptor **)g_ro_page);
                CHECK(hr == E_POINTER, "EmptyPD::Clone(RO): 0x%08lX", (unsigned long)hr);
                hr = IMFPresentationDescriptor_Clone(epd, (IMFPresentationDescriptor **)g_na_page);
                CHECK(hr == E_POINTER, "EmptyPD::Clone(NA): 0x%08lX", (unsigned long)hr);
                IMFPresentationDescriptor *cl = NULL;
                hr = IMFPresentationDescriptor_Clone(epd, &cl);
                CHECK(hr == S_OK && cl != NULL, "EmptyPD::Clone(valid): 0x%08lX", (unsigned long)hr);
                if (cl) IMFPresentationDescriptor_Release(cl);

                IMFPresentationDescriptor_Release(epd);
            }
            IMFMediaSource_Release(ms);
        }
        seq->lpVtbl->Release(seq);
    }
    if (fn_shut) fn_shut();
}

/* ================================================================== 7. ComBase QueryInterface rollback */

static const GUID G_IID_IRestrictedErrorInfo = { 0x82BA7092, 0x4C88, 0x427D, { 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E } };
static const GUID G_IID_IErrorInfo           = { 0x1CF2B120, 0x547D, 0x101B, { 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19 } };
static const GUID G_IID_IComCatalog          = { 0x000001E0, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_IID_IComCatalogSCM       = { 0x000001FD, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void test_combase(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibraryA(combase.dll)");
    if (!cb) return;

    typedef HRESULT (WINAPI *pfn_RoGetMatching)(HRESULT, IUnknown **);
    typedef HRESULT (WINAPI *pfn_GetCatalog)(REFIID, void **);
    typedef HRESULT (WINAPI *pfn_CoDeact)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *pfn_CoReact)(IUnknown *, IUnknown *);

    pfn_RoGetMatching fn_ro = (pfn_RoGetMatching)(void *)GetProcAddress(cb, "RoGetMatchingRestrictedErrorInfo");
    pfn_GetCatalog fn_cat = (pfn_GetCatalog)(void *)GetProcAddress(cb, "GetCatalogHelper");
    pfn_CoDeact fn_deact = (pfn_CoDeact)(void *)GetProcAddress(cb, "CoDeactivateObject");
    pfn_CoReact fn_react = (pfn_CoReact)(void *)GetProcAddress(cb, "CoReactivateObject");

    if (fn_ro) {
        IUnknown *rei = NULL;
        HRESULT hr = fn_ro(E_ACCESSDENIED, &rei);
        CHECK(hr == S_OK && rei != NULL, "RoGetMatchingRestrictedErrorInfo: 0x%08lX", (unsigned long)hr);
        if (rei) {
            CHECK(IUnknown_QueryInterface(rei, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "MRE::QI(IUnknown, RO)");
            CHECK(IUnknown_QueryInterface(rei, &G_IID_IErrorInfo, (void **)g_na_page) == E_POINTER, "MRE::QI(IErrorInfo, NA)");
            CHECK(IUnknown_QueryInterface(rei, &G_IID_IRestrictedErrorInfo, (void **)g_ro_page) == E_POINTER, "MRE::QI(IREI, RO)");
            IUnknown *tmp = NULL;
            CHECK(IUnknown_QueryInterface(rei, (const GUID *)g_na_page, (void **)&tmp) == E_INVALIDARG && tmp == NULL, "MRE::QI(NA iid)");
            CHECK(IUnknown_QueryInterface(rei, &G_IID_IErrorInfo, (void **)&tmp) == S_OK && tmp != NULL, "MRE::QI(IErrorInfo, valid)");
            if (tmp) IUnknown_Release(tmp);
            IUnknown_Release(rei);
        }
    }

    if (fn_cat) {
        IUnknown *cat = NULL;
        HRESULT hr = fn_cat(&G_IID_IComCatalog, (void **)&cat);
        CHECK(hr == S_OK && cat != NULL, "GetCatalogHelper: 0x%08lX", (unsigned long)hr);
        if (cat) {
            CHECK(IUnknown_QueryInterface(cat, &G_IID_IComCatalog, (void **)g_ro_page) == E_POINTER, "Catalog::QI(IComCatalog, RO)");
            CHECK(IUnknown_QueryInterface(cat, &G_IID_IComCatalogSCM, (void **)g_na_page) == E_POINTER, "Catalog::QI(IComCatalogSCM, NA)");
            IUnknown *scm = NULL;
            CHECK(IUnknown_QueryInterface(cat, &G_IID_IComCatalogSCM, (void **)&scm) == S_OK && scm != NULL, "Catalog::QI(IComCatalogSCM, valid)");
            if (scm) IUnknown_Release(scm);

            if (fn_deact) {
                IUnknown *cookie = NULL;
                hr = fn_deact(cat, &cookie);
                CHECK(hr == S_OK && cookie != NULL, "CoDeactivateObject: 0x%08lX", (unsigned long)hr);
                if (cookie) {
                    CHECK(IUnknown_QueryInterface(cookie, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "DeactCookie::QI(RO)");
                    CHECK(IUnknown_QueryInterface(cookie, &IID_IUnknown, (void **)g_na_page) == E_POINTER, "DeactCookie::QI(NA)");
                    IUnknown *u = NULL;
                    CHECK(IUnknown_QueryInterface(cookie, &IID_IUnknown, (void **)&u) == S_OK && u != NULL, "DeactCookie::QI(valid)");
                    if (u) IUnknown_Release(u);
                    if (fn_react) fn_react(cat, cookie);
                    IUnknown_Release(cookie);
                }
            }
            IUnknown_Release(cat);
        }
    }
}

/* ================================================================== 8. DirectPlayVoice Create3DSoundBuffer */

static const GUID G_CLSID_DirectPlayVoiceClient = { 0xb9f3eb85, 0xb781, 0x4ac1, { 0x8d, 0x90, 0x93, 0xa0, 0x5e, 0xe3, 0x7d, 0x7d } };
static const GUID G_IID_IDirectPlayVoiceClient  = { 0x1dfdc8ea, 0xbcf7, 0x41d6, { 0xb2, 0x95, 0xab, 0x64, 0xb3, 0xb2, 0x33, 0x06 } };
static const GUID G_IID_IDirectSound3DBuffer    = { 0x279AFA86, 0x4981, 0x11CE, { 0xA5, 0x21, 0x00, 0x20, 0xAF, 0x0B, 0xE5, 0x60 } };

typedef struct DpvCli_ DpvCli_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(DpvCli_ *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(DpvCli_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(DpvCli_ *);
    HRESULT (STDMETHODCALLTYPE *Initialize)(DpvCli_ *, IUnknown *, void *, void *, DWORD *, DWORD);
    void *pad[9];
    HRESULT (STDMETHODCALLTYPE *Create3DSoundBuffer)(DpvCli_ *, DWORD, void *, DWORD, DWORD, void **);
} DpvCliVtbl_;
struct DpvCli_ { DpvCliVtbl_ *lpVtbl; };

static HRESULT WINAPI dummy_dpv_cb(void *ctx, DWORD type, void *msg) { (void)ctx; (void)type; (void)msg; return S_OK; }

static volatile LONG g_b3d_refs = 0;
static void *g_dp_flip_pp = NULL;

typedef struct { const void *lpVtbl; } MockCom_;
static HRESULT STDMETHODCALLTYPE mock_b3d_qi(MockCom_ *m, REFIID iid, void **out) { (void)m; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   STDMETHODCALLTYPE mock_b3d_addref(MockCom_ *m) { (void)m; return (ULONG)InterlockedIncrement(&g_b3d_refs); }
static ULONG   STDMETHODCALLTYPE mock_b3d_release(MockCom_ *m) { (void)m; return (ULONG)InterlockedDecrement(&g_b3d_refs); }
static const void *const g_mock_b3d_vtbl[] = { (const void *)mock_b3d_qi, (const void *)mock_b3d_addref, (const void *)mock_b3d_release };
static MockCom_ g_mock_b3d = { g_mock_b3d_vtbl };

static HRESULT STDMETHODCALLTYPE mock_src_qi(MockCom_ *m, REFIID iid, void **out)
{
    (void)m;
    if (IsEqualIID(iid, &G_IID_IDirectSound3DBuffer)) {
        InterlockedIncrement(&g_b3d_refs);
        *out = &g_mock_b3d;
        if (g_dp_flip_pp) {
            DWORD oldp = 0;
            VirtualProtect(g_dp_flip_pp, 4096, PAGE_READONLY, &oldp);
        }
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mock_src_ref(MockCom_ *m) { (void)m; return 1; }
static const void *const g_mock_src_vtbl[] = { (const void *)mock_src_qi, (const void *)mock_src_ref, (const void *)mock_src_ref };
static MockCom_ g_mock_src = { g_mock_src_vtbl };

static void test_dplay(void)
{
    DpvCli_ *cli = NULL;
    HRESULT hr = g_CoCreateInstance(&G_CLSID_DirectPlayVoiceClient, NULL, CLSCTX_INPROC_SERVER, &G_IID_IDirectPlayVoiceClient, (void **)&cli);
    CHECK(hr == S_OK && cli != NULL, "CoCreateInstance(DirectPlayVoiceClient): 0x%08lX", (unsigned long)hr);
    if (!cli) return;

    hr = cli->lpVtbl->Initialize(cli, (IUnknown *)cli, (void *)dummy_dpv_cb, NULL, NULL, 0);
    CHECK(hr == S_OK, "IDirectPlayVoiceClient::Initialize: 0x%08lX", (unsigned long)hr);

    void **pp_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pp_page != NULL, "VirtualAlloc dp pp_page");
    if (pp_page) {
        g_b3d_refs = 0;
        g_dp_flip_pp = pp_page;
        hr = cli->lpVtbl->Create3DSoundBuffer(cli, 1, &g_mock_src, 0, 0, pp_page);
        g_dp_flip_pp = NULL;
        CHECK(hr == E_POINTER, "Create3DSoundBuffer post-callback RO fault: 0x%08lX", (unsigned long)hr);
        CHECK(g_b3d_refs == 0, "Create3DSoundBuffer leaked guest COM ref on fault (refs=%ld)", (long)g_b3d_refs);

        DWORD oldp = 0;
        VirtualProtect(pp_page, 4096, PAGE_READWRITE, &oldp);
        hr = cli->lpVtbl->Create3DSoundBuffer(cli, 1, &g_mock_src, 0, 0, pp_page);
        CHECK(hr == S_OK && *pp_page == &g_mock_b3d && g_b3d_refs == 1,
              "Create3DSoundBuffer valid: hr=0x%08lX ptr=%p refs=%ld", (unsigned long)hr, *pp_page, (long)g_b3d_refs);
        if (*pp_page) IUnknown_Release((IUnknown *)*pp_page);
        CHECK(g_b3d_refs == 0, "Create3DSoundBuffer final release refs=%ld", (long)g_b3d_refs);
        VirtualFree(pp_page, 0, MEM_RELEASE);
    }
    cli->lpVtbl->Release(cli);
}

int main(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibraryA(ole32.dll)");
    typedef HRESULT (WINAPI *pfn_CoInit)(void *, DWORD);
    typedef void    (WINAPI *pfn_CoUninit)(void);
    pfn_CoInit fn_init = ole ? (pfn_CoInit)(void *)GetProcAddress(ole, "CoInitializeEx") : NULL;
    pfn_CoUninit fn_uninit = ole ? (pfn_CoUninit)(void *)GetProcAddress(ole, "CoUninitialize") : NULL;
    g_CoCreateInstance = ole ? (pfn_CoCreateInstance)(void *)GetProcAddress(ole, "CoCreateInstance") : NULL;
    g_CoTaskMemFree = ole ? (pfn_CoTaskMemFree)(void *)GetProcAddress(ole, "CoTaskMemFree") : NULL;
    CHECK(fn_init && fn_uninit && g_CoCreateInstance && g_CoTaskMemFree, "ole32 exports");

    if (fn_init) fn_init(NULL, COINIT_MULTITHREADED);
    init_bad_pages();

    test_find_streams();
    test_dwrite();
    test_d2d1();
    test_audio_getservice();
    test_mf();
    test_combase();
    test_dplay();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);
    if (fn_uninit) fn_uninit();

    if (g_fails) {
        fprintf(stderr, "TEST_H67_P0_AV2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H67_P0_AV2_1440 OK\n");
    return 0;
}
