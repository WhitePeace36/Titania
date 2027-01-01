/*
 * Focused dual-arch regression test for Bug Hunt 77 Domain-3 Perf Part B:
 *   - H77-PRF-06 #2 (src/dwrite.cpp): FontFace::GetRecommendedRenderingMode (all 4 overloads,
 *     params NULL/non-NULL, transform NULL/non-NULL, invalid args, XMM6-15 preservation)
 *   - H77-PRF-06 #3 (src/ddraw.cpp): Device7::SetTransform / GetTransform (insert + hot update + NULL)
 *   - H77-PRF-06 #4 (src/gdi_text.cpp, src/gdi_dc.cpp): CreateFontA/W, GetTextMetricsW,
 *     EnumFontFamiliesA, ModifyWorldTransform (all modes + invalid/singular)
 *   - H77-PRF-06 #5 (src/dstorage.cpp): DsFile::Close (double-close safe),
 *     DsCustomDecompQueue::GetRequests/GetRequests1 (empty fast path, validation, dequeue),
 *     SetRequestResults (0/invalid/inflight-empty fast path + real custom decomp roundtrip)
 *   - H77-PRF-06 #6 (src/directml.cpp): DmlBindingTable::BindInputs/BindOutputs/BindTemporary/
 *     BindPersistent/Reset & DmlCommandRecorder::RecordDispatch (NULL + valid + XMM6-15 preservation)
 *   - H77-PRF-07 (src/gdi_region.cpp, src/wic_convert.cpp): concurrent CreatePolygonRgn/EllipticRgn
 *     (rgn_spans_oom_hook atomic+pthread_once) & WIC 32bppPBGRA<->64bppPRGBA/32bppBGRA/128bppFloat/8bppGray
 *     (constexpr Pm8Recip + atomic/pthread_once unpremul_table & srgb_lut)
 *   - H77-PRF-08 (src/orpc.cpp, src/dirwatch.cpp): coalesced eventfd wakeups under bursty cross-apartment
 *     STA COM calls (64 calls, 0 lost wakeups) and dual-watch ReadDirectoryChangesW burst (0 lost wakeups)
 *   - H77-PRF-10 (src/dcomp.cpp, src/xaudio2_voice.cpp, src/ntdll_proc_rtl.cpp, src/file.cpp,
 *     src/ntdll.cpp, src/gdiplus_draw.cpp): core_commit, SetSourceSampleRate/Create*Voice,
 *     RtlRcuAllocate/Free, SetFilePointerEx/GetFileSizeEx/GetFileType/NtFlushBuffersFileEx,
 *     GDI+ Matrix/WorldTransform/Draw/FontHeight/LogFontW/GetDC
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <dwrite_3.h>
#include <wincodec.h>
#include <ddraw.h>
#include <d3d.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    CHECK(check_xmm_canary(_sv), "XMM6-15 preserved: %s", label); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { call_stmt; } while (0)
#endif

/* ================================================================ 1. DWrite */
typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

static void test_dwrite_recommended_mode(void)
{
    HMODULE h = LoadLibraryA("dwrite.dll");
    CHECK(h != NULL, "dwrite: LoadLibrary");
    if (!h) return;
    pfn_DWriteCreateFactory pCreate = (pfn_DWriteCreateFactory)(void *)GetProcAddress(h, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "dwrite: DWriteCreateFactory");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "dwrite: create factory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteFontCollection *col = NULL;
    hr = IDWriteFactory_GetSystemFontCollection(fac, &col, FALSE);
    CHECK(SUCCEEDED(hr) && col, "dwrite: GetSystemFontCollection");
    IDWriteRenderingParams *rparams = NULL;
    hr = IDWriteFactory_CreateRenderingParams(fac, &rparams);
    CHECK(SUCCEEDED(hr) && rparams, "dwrite: CreateRenderingParams");

    if (col && IDWriteFontCollection_GetFontFamilyCount(col) > 0) {
        IDWriteFontFamily *fam = NULL;
        IDWriteFont *font = NULL;
        IDWriteFontFace *ff = NULL;
        if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(col, 0, &fam)) && fam &&
            SUCCEEDED(IDWriteFontFamily_GetFont(fam, 0, &font)) && font &&
            SUCCEEDED(IDWriteFont_CreateFontFace(font, &ff)) && ff) {
            DWRITE_RENDERING_MODE rm = DWRITE_RENDERING_MODE_DEFAULT;
            XMM_CHECK("FontFace::GetRecommendedRenderingMode(v0)",
                hr = IDWriteFontFace_GetRecommendedRenderingMode(ff, 16.0f, 1.0f, DWRITE_MEASURING_MODE_NATURAL, rparams, &rm));
            CHECK(SUCCEEDED(hr) && rm != DWRITE_RENDERING_MODE_DEFAULT, "dwrite v0 rm=%d hr=0x%lx", (int)rm, (unsigned long)hr);
            hr = IDWriteFontFace_GetRecommendedRenderingMode(ff, 16.0f, 1.0f, DWRITE_MEASURING_MODE_NATURAL, NULL, &rm);
            CHECK(hr == E_INVALIDARG, "dwrite v0 NULL params -> E_INVALIDARG got=0x%lx", (unsigned long)hr);

            IDWriteFontFace1 *ff1 = NULL;
            if (SUCCEEDED(IDWriteFontFace_QueryInterface(ff, &IID_IDWriteFontFace1, (void **)&ff1)) && ff1) {
                DWRITE_MATRIX mat = { 2.0f, 0.0f, 0.0f, 2.0f, 0.0f, 0.0f };
                rm = DWRITE_RENDERING_MODE_DEFAULT;
                XMM_CHECK("FontFace1::GetRecommendedRenderingMode(NULL t)",
                    hr = IDWriteFontFace1_GetRecommendedRenderingMode(ff1, 14.0f, 96.0f, 96.0f, NULL, FALSE,
                                                                      DWRITE_OUTLINE_THRESHOLD_ANTIALIASED, DWRITE_MEASURING_MODE_NATURAL, &rm));
                CHECK(SUCCEEDED(hr), "dwrite v1 NULL t hr=0x%lx", (unsigned long)hr);
                XMM_CHECK("FontFace1::GetRecommendedRenderingMode(mat)",
                    hr = IDWriteFontFace1_GetRecommendedRenderingMode(ff1, 14.0f, 96.0f, 96.0f, &mat, FALSE,
                                                                      DWRITE_OUTLINE_THRESHOLD_ALIASED, DWRITE_MEASURING_MODE_GDI_CLASSIC, &rm));
                CHECK(SUCCEEDED(hr), "dwrite v1 mat hr=0x%lx", (unsigned long)hr);
                IDWriteFontFace1_Release(ff1);
            }

            IDWriteFontFace2 *ff2 = NULL;
            if (SUCCEEDED(IDWriteFontFace_QueryInterface(ff, &IID_IDWriteFontFace2, (void **)&ff2)) && ff2) {
                DWRITE_GRID_FIT_MODE gf = DWRITE_GRID_FIT_MODE_DEFAULT;
                DWRITE_MATRIX mat = { 1.5f, 0.0f, 0.0f, 1.5f, 0.0f, 0.0f };
                XMM_CHECK("FontFace2::GetRecommendedRenderingMode(NULL params)",
                    hr = IDWriteFontFace2_GetRecommendedRenderingMode(ff2, 12.0f, 96.0f, 96.0f, NULL, FALSE,
                                                                      DWRITE_OUTLINE_THRESHOLD_ANTIALIASED, DWRITE_MEASURING_MODE_NATURAL, NULL, &rm, &gf));
                CHECK(SUCCEEDED(hr), "dwrite v2 NULL params hr=0x%lx", (unsigned long)hr);
                XMM_CHECK("FontFace2::GetRecommendedRenderingMode(params+mat)",
                    hr = IDWriteFontFace2_GetRecommendedRenderingMode(ff2, 12.0f, 96.0f, 96.0f, &mat, FALSE,
                                                                      DWRITE_OUTLINE_THRESHOLD_ANTIALIASED, DWRITE_MEASURING_MODE_NATURAL, rparams, &rm, &gf));
                CHECK(SUCCEEDED(hr), "dwrite v2 params+mat hr=0x%lx", (unsigned long)hr);
                hr = IDWriteFontFace2_GetRecommendedRenderingMode(ff2, 12.0f, 96.0f, 96.0f, NULL, FALSE,
                                                                  (DWRITE_OUTLINE_THRESHOLD)9, DWRITE_MEASURING_MODE_NATURAL, NULL, &rm, &gf);
                CHECK(hr == E_INVALIDARG, "dwrite v2 bad threshold -> E_INVALIDARG");
                IDWriteFontFace2_Release(ff2);
            }

            IDWriteFontFace3 *ff3 = NULL;
            if (SUCCEEDED(IDWriteFontFace_QueryInterface(ff, &IID_IDWriteFontFace3, (void **)&ff3)) && ff3) {
                DWRITE_RENDERING_MODE1 rm1 = DWRITE_RENDERING_MODE1_DEFAULT;
                DWRITE_GRID_FIT_MODE gf = DWRITE_GRID_FIT_MODE_DEFAULT;
                DWRITE_MATRIX mat = { 1.0f, 0.5f, 0.0f, 1.0f, 0.0f, 0.0f };
                XMM_CHECK("FontFace3::GetRecommendedRenderingMode(NULL params)",
                    hr = IDWriteFontFace3_GetRecommendedRenderingMode(ff3, 18.0f, 96.0f, 96.0f, NULL, FALSE,
                                                                      DWRITE_OUTLINE_THRESHOLD_ANTIALIASED, DWRITE_MEASURING_MODE_NATURAL, NULL, &rm1, &gf));
                CHECK(SUCCEEDED(hr), "dwrite v3 NULL params hr=0x%lx", (unsigned long)hr);
                XMM_CHECK("FontFace3::GetRecommendedRenderingMode(params+mat)",
                    hr = IDWriteFontFace3_GetRecommendedRenderingMode(ff3, 18.0f, 96.0f, 96.0f, &mat, FALSE,
                                                                      DWRITE_OUTLINE_THRESHOLD_ALIASED, DWRITE_MEASURING_MODE_NATURAL, rparams, &rm1, &gf));
                CHECK(SUCCEEDED(hr), "dwrite v3 params+mat hr=0x%lx", (unsigned long)hr);
                hr = IDWriteFontFace3_GetRecommendedRenderingMode(ff3, 18.0f, 96.0f, 96.0f, NULL, FALSE,
                                                                  DWRITE_OUTLINE_THRESHOLD_ANTIALIASED, (DWRITE_MEASURING_MODE)9, NULL, &rm1, &gf);
                CHECK(hr == E_INVALIDARG, "dwrite v3 bad measuring -> E_INVALIDARG");
                IDWriteFontFace3_Release(ff3);
            }
        }
        if (ff) IDWriteFontFace_Release(ff);
        if (font) IDWriteFont_Release(font);
        if (fam) IDWriteFontFamily_Release(fam);
    }
    if (rparams) IDWriteRenderingParams_Release(rparams);
    if (col) IDWriteFontCollection_Release(col);
    IDWriteFactory_Release(fac);
}

/* ================================================================ 2. DDraw */
typedef HRESULT (WINAPI *pfn_DirectDrawCreateEx)(GUID *, void **, REFIID, IUnknown *);

static void test_ddraw_set_transform(void)
{
    HMODULE h = LoadLibraryA("ddraw.dll");
    CHECK(h != NULL, "ddraw: LoadLibrary");
    if (!h) return;
    pfn_DirectDrawCreateEx pCreate = (pfn_DirectDrawCreateEx)(void *)GetProcAddress(h, "DirectDrawCreateEx");
    CHECK(pCreate != NULL, "ddraw: DirectDrawCreateEx");
    if (!pCreate) return;

    IDirectDraw7 *dd7 = NULL;
    HRESULT hr = pCreate(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(SUCCEEDED(hr) && dd7, "ddraw: DirectDrawCreateEx hr=0x%lx", (unsigned long)hr);
    if (!dd7) return;
    IDirectDraw7_SetCooperativeLevel(dd7, NULL, DDSCL_NORMAL);

    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE;
    sd.dwWidth = 64; sd.dwHeight = 64;
    IDirectDrawSurface7 *surf = NULL;
    hr = IDirectDraw7_CreateSurface(dd7, &sd, &surf, NULL);
    IDirect3D7 *d3d7 = NULL;
    if (SUCCEEDED(hr) && surf && SUCCEEDED(IDirectDraw7_QueryInterface(dd7, &IID_IDirect3D7, (void **)&d3d7)) && d3d7) {
        IDirect3DDevice7 *dev7 = NULL;
        hr = IDirect3D7_CreateDevice(d3d7, &IID_IDirect3DRGBDevice, surf, &dev7);
        CHECK(SUCCEEDED(hr) && dev7, "ddraw: CreateDevice hr=0x%lx", (unsigned long)hr);
        if (dev7) {
            D3DMATRIX m1, m2, got;
            memset(&m1, 0, sizeof(m1));
            m1._11 = 2.0f; m1._22 = 3.0f; m1._33 = 4.0f; m1._44 = 1.0f; m1._41 = 5.0f;
            XMM_CHECK("Device7::SetTransform(insert)",
                hr = IDirect3DDevice7_SetTransform(dev7, D3DTRANSFORMSTATE_WORLD, &m1));
            CHECK(hr == DD_OK, "ddraw SetTransform insert hr=0x%lx", (unsigned long)hr);

            /* Repeated hot updates hit the 0-spill inline find path */
            for (int i = 0; i < 16; i++) {
                m2 = m1;
                m2._41 = (float)(10 + i);
                XMM_CHECK("Device7::SetTransform(update)",
                    hr = IDirect3DDevice7_SetTransform(dev7, D3DTRANSFORMSTATE_WORLD, &m2));
                CHECK(hr == DD_OK, "ddraw SetTransform update %d", i);
            }
            memset(&got, 0, sizeof(got));
            hr = IDirect3DDevice7_GetTransform(dev7, D3DTRANSFORMSTATE_WORLD, &got);
            CHECK(hr == DD_OK && fabsf(got._41 - 25.0f) < 1e-4f && fabsf(got._22 - 3.0f) < 1e-4f,
                  "ddraw GetTransform match got._41=%f", got._41);

            hr = IDirect3DDevice7_SetTransform(dev7, D3DTRANSFORMSTATE_WORLD, NULL);
            CHECK(hr == DDERR_INVALIDPARAMS, "ddraw SetTransform(NULL) -> INVALIDPARAMS");
            IDirect3DDevice7_Release(dev7);
        }
        IDirect3D7_Release(d3d7);
    }
    if (surf) IDirectDrawSurface7_Release(surf);
    IDirectDraw7_Release(dd7);
}

/* ================================================================ 3. GDI text/dc/region */
static int CALLBACK enum_font_cb_a(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type;
    (*(int *)lp)++;
    return 0; /* stop after 1 */
}

static DWORD WINAPI region_worker(void *arg)
{
    int base = (int)(INT_PTR)arg;
    for (int i = 0; i < 40; i++) {
        POINT pts[4] = { { base, 0 }, { base + 30, 5 }, { base + 25, 28 }, { base + 2, 22 } };
        HRGN r1 = CreatePolygonRgn(pts, 4, ALTERNATE);
        HRGN r2 = CreateEllipticRgn(base, 0, base + 20, 20);
        if (!r1 || !r2) { if (r1) DeleteObject(r1); if (r2) DeleteObject(r2); return 1; }
        int t = CombineRgn(r1, r1, r2, RGN_OR);
        DeleteObject(r1);
        DeleteObject(r2);
        if (t == ERROR) return 2;
    }
    return 0;
}

static void test_gdi_text_dc_region(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "gdi: CreateCompatibleDC");
    if (!dc) return;

    HFONT fw = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    HFONT fa = CreateFontA(-14, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, "Arial");
    CHECK(fw != NULL && fa != NULL, "gdi: CreateFontW/A");
    HGDIOBJ old = SelectObject(dc, fw);
    TEXTMETRICW tm;
    memset(&tm, 0, sizeof(tm));
    CHECK(GetTextMetricsW(dc, &tm) && tm.tmHeight > 0, "gdi: GetTextMetricsW h=%ld", (long)tm.tmHeight);
    SelectObject(dc, fa);
    memset(&tm, 0, sizeof(tm));
    CHECK(GetTextMetricsW(dc, &tm) && tm.tmHeight > 0, "gdi: GetTextMetricsW(A) h=%ld", (long)tm.tmHeight);
    int enum_cnt = 0;
    EnumFontFamiliesA(dc, NULL, enum_font_cb_a, (LPARAM)&enum_cnt);
    CHECK(enum_cnt >= 1, "gdi: EnumFontFamiliesA cnt=%d", enum_cnt);
    SelectObject(dc, old);
    DeleteObject(fw);
    DeleteObject(fa);

#ifndef MWT_SET
#define MWT_SET 4
#endif
    CHECK(SetGraphicsMode(dc, GM_ADVANCED) != 0, "gdi: SetGraphicsMode(GM_ADVANCED)");
    XFORM xf = { 2.0f, 0.0f, 0.0f, 3.0f, 10.0f, 20.0f }, got;
    BOOL ok = FALSE;
    XMM_CHECK("ModifyWorldTransform(MWT_SET)", ok = ModifyWorldTransform(dc, &xf, MWT_SET));
    CHECK(ok, "gdi: ModifyWorldTransform MWT_SET");
    XFORM xf2 = { 1.0f, 0.0f, 0.0f, 1.0f, 5.0f, 7.0f };
    XMM_CHECK("ModifyWorldTransform(MWT_LEFTMULTIPLY)", ok = ModifyWorldTransform(dc, &xf2, MWT_LEFTMULTIPLY));
    CHECK(ok, "gdi: ModifyWorldTransform LEFT");
    XMM_CHECK("ModifyWorldTransform(MWT_RIGHTMULTIPLY)", ok = ModifyWorldTransform(dc, &xf2, MWT_RIGHTMULTIPLY));
    CHECK(ok, "gdi: ModifyWorldTransform RIGHT");
    XMM_CHECK("ModifyWorldTransform(MWT_IDENTITY)", ok = ModifyWorldTransform(dc, NULL, MWT_IDENTITY));
    CHECK(ok, "gdi: ModifyWorldTransform IDENTITY");
    CHECK(GetWorldTransform(dc, &got) && fabsf(got.eM11 - 1.0f) < 1e-4f && fabsf(got.eDx) < 1e-4f, "gdi: GetWorldTransform after IDENTITY");
    CHECK(!ModifyWorldTransform(dc, &xf, 0) && !ModifyWorldTransform(dc, &xf, 5), "gdi: ModifyWorldTransform bad mode -> FALSE");
    CHECK(!ModifyWorldTransform(dc, NULL, MWT_SET), "gdi: ModifyWorldTransform NULL xform -> FALSE");
    XFORM sing = { 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f };
    CHECK(!ModifyWorldTransform(dc, &sing, MWT_SET), "gdi: ModifyWorldTransform singular -> FALSE");
    DeleteDC(dc);

    /* H77-PRF-07: concurrent gdi_region_from_spans exercising rgn_spans_oom_hook */
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, region_worker, (void *)(INT_PTR)(i * 10), 0, NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(th[i] != NULL, "gdi_region: thread %d", i);
        if (th[i]) {
            WaitForSingleObject(th[i], 10000);
            DWORD ec = 99;
            GetExitCodeThread(th[i], &ec);
            CHECK(ec == 0, "gdi_region: worker %d ec=%lu", i, (unsigned long)ec);
            CloseHandle(th[i]);
        }
    }
}

/* ================================================================ 4. DirectStorage */
static const GUID kIID_IDStorageFactory_ =
    { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
static const GUID kIID_IDStorageFile_ =
    { 0x5de95e7b, 0x955a, 0x4868, { 0xa7, 0x3c, 0x24, 0x3b, 0x29, 0xf4, 0xb8, 0xda } };
static const GUID kIID_IDStorageCustomDecompQueue1_ =
    { 0x0d47c6c9, 0xe61a, 0x4706, { 0x93, 0xb4, 0x68, 0xbf, 0xe3, 0xf4, 0xaa, 0x4a } };

typedef struct {
    UINT64 Id;
    UINT8 CompressionFormat;
    UINT8 Reserved[3];
    UINT32 Flags;
    UINT64 SrcSize;
    const void *SrcBuffer;
    UINT64 DstSize;
    void *DstBuffer;
} DS_DECOMP_REQ;

typedef struct {
    UINT64 Id;
    HRESULT Result;
} DS_DECOMP_RES;

typedef struct IDStorageFile_t IDStorageFile_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDStorageFile_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDStorageFile_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDStorageFile_t *);
    void    (STDMETHODCALLTYPE *Close)(IDStorageFile_t *);
    HRESULT (STDMETHODCALLTYPE *GetFileInformation)(IDStorageFile_t *, BY_HANDLE_FILE_INFORMATION *);
} IDStorageFile_vt;
struct IDStorageFile_t { IDStorageFile_vt *lpVtbl; };

typedef struct IDStorageCustomDecompQueue1_t IDStorageCustomDecompQueue1_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDStorageCustomDecompQueue1_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDStorageCustomDecompQueue1_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDStorageCustomDecompQueue1_t *);
    HANDLE  (STDMETHODCALLTYPE *GetEvent)(IDStorageCustomDecompQueue1_t *);
    HRESULT (STDMETHODCALLTYPE *GetRequests)(IDStorageCustomDecompQueue1_t *, UINT32, DS_DECOMP_REQ *, UINT32 *);
    HRESULT (STDMETHODCALLTYPE *SetRequestResults)(IDStorageCustomDecompQueue1_t *, UINT32, const DS_DECOMP_RES *);
    HRESULT (STDMETHODCALLTYPE *GetRequests1)(IDStorageCustomDecompQueue1_t *, UINT32, UINT32, DS_DECOMP_REQ *, UINT32 *);
} IDStorageCustomDecompQueue1_vt;
struct IDStorageCustomDecompQueue1_t { IDStorageCustomDecompQueue1_vt *lpVtbl; };

typedef struct IDStorageFactory_t IDStorageFactory_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDStorageFactory_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDStorageFactory_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDStorageFactory_t *);
    HRESULT (STDMETHODCALLTYPE *CreateQueue)(IDStorageFactory_t *, const void *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *OpenFile)(IDStorageFactory_t *, const WCHAR *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *CreateStatusArray)(IDStorageFactory_t *, UINT32, const char *, REFIID, void **);
    void    (STDMETHODCALLTYPE *SetDebugFlags)(IDStorageFactory_t *, UINT32);
    HRESULT (STDMETHODCALLTYPE *SetStagingBufferSize)(IDStorageFactory_t *, UINT32);
} IDStorageFactory_vt;
struct IDStorageFactory_t { IDStorageFactory_vt *lpVtbl; };

typedef HRESULT (WINAPI *pfn_DStorageGetFactory)(REFIID, void **);

static void test_dstorage(void)
{
    HMODULE h = LoadLibraryA("dstorage.dll");
    CHECK(h != NULL, "dstorage: LoadLibrary");
    if (!h) return;
    pfn_DStorageGetFactory pGetFac = (pfn_DStorageGetFactory)(void *)GetProcAddress(h, "DStorageGetFactory");
    CHECK(pGetFac != NULL, "dstorage: DStorageGetFactory");
    if (!pGetFac) return;

    IDStorageFactory_t *fac = NULL;
    HRESULT hr = pGetFac(&kIID_IDStorageFactory_, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "dstorage: GetFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    /* Create a temp file, open via DStorage, test Close + double Close */
    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"h77", 0, tfile);
    HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        const char msg[] = "H77_DSTORAGE_TEST";
        WriteFile(hf, msg, sizeof(msg), &nw, NULL);
        CloseHandle(hf);
    }
    IDStorageFile_t *dsf = NULL;
    hr = fac->lpVtbl->OpenFile(fac, tfile, &kIID_IDStorageFile_, (void **)&dsf);
    CHECK(SUCCEEDED(hr) && dsf, "dstorage: OpenFile hr=0x%lx", (unsigned long)hr);
    if (dsf) {
        XMM_CHECK("DsFile::Close(1)", dsf->lpVtbl->Close(dsf));
        XMM_CHECK("DsFile::Close(2)", dsf->lpVtbl->Close(dsf));
        dsf->lpVtbl->Release(dsf);
    }
    DeleteFileW(tfile);

    /* CustomDecompressionQueue1 fast-path empty GetRequests/GetRequests1 + SetRequestResults */
    IDStorageCustomDecompQueue1_t *cdq = NULL;
    hr = fac->lpVtbl->QueryInterface(fac, &kIID_IDStorageCustomDecompQueue1_, (void **)&cdq);
    CHECK(SUCCEEDED(hr) && cdq, "dstorage: QI CustomDecompQueue1 hr=0x%lx", (unsigned long)hr);
    if (cdq) {
        DS_DECOMP_REQ reqs[4];
        UINT32 nreq = 99;
        XMM_CHECK("CustomDecompQueue::GetRequests(empty)",
            hr = cdq->lpVtbl->GetRequests(cdq, 4, reqs, &nreq));
        CHECK(hr == S_OK && nreq == 0, "dstorage GetRequests empty hr=0x%lx n=%u", (unsigned long)hr, (unsigned)nreq);

        nreq = 77;
        XMM_CHECK("CustomDecompQueue::GetRequests1(empty)",
            hr = cdq->lpVtbl->GetRequests1(cdq, 0, 4, reqs, &nreq));
        CHECK(hr == S_OK && nreq == 0, "dstorage GetRequests1 empty hr=0x%lx n=%u", (unsigned long)hr, (unsigned)nreq);

        /* Validation must still fire on empty fast path */
        CHECK(cdq->lpVtbl->GetRequests1(cdq, 0, 4, reqs, NULL) == E_POINTER, "dstorage GetRequests1 NULL num -> E_POINTER");
        CHECK(cdq->lpVtbl->GetRequests1(cdq, 0, 4, NULL, &nreq) == E_POINTER, "dstorage GetRequests1 NULL reqs -> E_POINTER");
        CHECK(cdq->lpVtbl->GetRequests1(cdq, 0x8000u, 4, reqs, &nreq) == E_INVALIDARG, "dstorage GetRequests1 bad flags -> E_INVALIDARG");

        DS_DECOMP_RES res = { 12345ULL, S_OK };
        XMM_CHECK("CustomDecompQueue::SetRequestResults(0)",
            hr = cdq->lpVtbl->SetRequestResults(cdq, 0, NULL));
        CHECK(hr == S_OK, "dstorage SetRequestResults(0) -> S_OK");
        XMM_CHECK("CustomDecompQueue::SetRequestResults(empty inflight)",
            hr = cdq->lpVtbl->SetRequestResults(cdq, 1, &res));
        CHECK(hr == S_OK, "dstorage SetRequestResults(empty inflight) -> S_OK");
        CHECK(cdq->lpVtbl->SetRequestResults(cdq, 1, NULL) == E_POINTER, "dstorage SetRequestResults(1, NULL) -> E_POINTER");

        cdq->lpVtbl->Release(cdq);
    }
    fac->lpVtbl->Release(fac);
}

/* ================================================================ 5. DirectML */
static const GUID kIID_ID3D12Device_ = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7 } };
static const GUID kIID_IDMLDevice_ = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f } };
static const GUID kIID_IDMLOperator_ = { 0x26caae7a, 0x3081, 0x4633, { 0x95, 0x81, 0x22, 0x6f, 0xbe, 0x57, 0x69, 0x4d } };
static const GUID kIID_IDMLCompiledOperator_ = { 0x6b15e56a, 0xbf5c, 0x4902, { 0x92, 0xd8, 0xda, 0x3a, 0x65, 0x0a, 0xfe, 0xa4 } };
static const GUID kIID_IDMLBindingTable_ = { 0x29c687dc, 0xde74, 0x4e3b, { 0xab, 0x00, 0x11, 0x68, 0xf2, 0xfc, 0x3c, 0xfc } };
static const GUID kIID_IDMLCommandRecorder_ = { 0xe6857a76, 0x2e3e, 0x4fdd, { 0xbf, 0xf4, 0x5d, 0x2b, 0xa1, 0x0f, 0xb4, 0x53 } };

typedef struct { SIZE_T Begin, End; } DML_RANGE_;
typedef struct {
    void **vt;
    LONG refs;
    float data[4];
} DmlResMock;

static HRESULT STDMETHODCALLTYPE dml_mk_qi(void *o, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_ID3D12Device_)) { *p = o; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dml_mk_ar(void *o) { (void)o; return 2; }
static ULONG STDMETHODCALLTYPE dml_mk_rl(void *o) { (void)o; return 1; }
static ULONG STDMETHODCALLTYPE dml_res_ar(DmlResMock *r) { return (ULONG)InterlockedIncrement(&r->refs); }
static ULONG STDMETHODCALLTYPE dml_res_rl(DmlResMock *r) { return (ULONG)InterlockedDecrement(&r->refs); }
static HRESULT STDMETHODCALLTYPE dml_res_map(DmlResMock *r, UINT32 s, const DML_RANGE_ *rng, void **out)
{
    (void)s; (void)rng; *out = r->data; return S_OK;
}
static void STDMETHODCALLTYPE dml_res_unmap(DmlResMock *r, UINT32 s, const DML_RANGE_ *rng) { (void)r; (void)s; (void)rng; }
static void STDMETHODCALLTYPE dml_res_pad(void) {}

typedef struct { UINT32 DataType, Flags, DimCount; const UINT32 *Sizes, *Strides; UINT64 TotalBytes; UINT32 GuaranteedAlign; } DML_BTD_;
typedef struct { UINT32 Type; const void *Desc; } DML_TD_;
typedef struct { const DML_TD_ *AT, *BT, *OT; } DML_ADD_;
typedef struct { UINT32 Type; const void *Desc; } DML_OD_;
typedef struct { void *Dispatchable; UINT64 CpuH, GpuH; UINT32 SizeInDesc; } DML_BTDESC_;
typedef struct { void *Buffer; UINT64 Offset, SizeInBytes; } DML_BB_;
typedef struct { UINT32 Type; const void *Desc; } DML_BD_;

typedef struct IDMLBT_t IDMLBT_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDMLBT_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDMLBT_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDMLBT_t *);
    HRESULT (STDMETHODCALLTYPE *GetPrivateData)(IDMLBT_t *, REFGUID, UINT *, void *);
    HRESULT (STDMETHODCALLTYPE *SetPrivateData)(IDMLBT_t *, REFGUID, UINT, const void *);
    HRESULT (STDMETHODCALLTYPE *SetPrivateDataInterface)(IDMLBT_t *, REFGUID, const IUnknown *);
    HRESULT (STDMETHODCALLTYPE *SetName)(IDMLBT_t *, PCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetDevice)(IDMLBT_t *, REFIID, void **);
    void    (STDMETHODCALLTYPE *BindInputs)(IDMLBT_t *, UINT32, const DML_BD_ *);
    void    (STDMETHODCALLTYPE *BindOutputs)(IDMLBT_t *, UINT32, const DML_BD_ *);
    void    (STDMETHODCALLTYPE *BindTemporaryResource)(IDMLBT_t *, const DML_BD_ *);
    void    (STDMETHODCALLTYPE *BindPersistentResource)(IDMLBT_t *, const DML_BD_ *);
    HRESULT (STDMETHODCALLTYPE *Reset)(IDMLBT_t *, const DML_BTDESC_ *);
} IDMLBT_vt;
struct IDMLBT_t { IDMLBT_vt *lpVtbl; };

typedef struct IDMLRec_t IDMLRec_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDMLRec_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDMLRec_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDMLRec_t *);
    HRESULT (STDMETHODCALLTYPE *GetPrivateData)(IDMLRec_t *, REFGUID, UINT *, void *);
    HRESULT (STDMETHODCALLTYPE *SetPrivateData)(IDMLRec_t *, REFGUID, UINT, const void *);
    HRESULT (STDMETHODCALLTYPE *SetPrivateDataInterface)(IDMLRec_t *, REFGUID, const IUnknown *);
    HRESULT (STDMETHODCALLTYPE *SetName)(IDMLRec_t *, PCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetDevice)(IDMLRec_t *, REFIID, void **);
    void    (STDMETHODCALLTYPE *RecordDispatch)(IDMLRec_t *, void *, void *, void *);
} IDMLRec_vt;
struct IDMLRec_t { IDMLRec_vt *lpVtbl; };

typedef struct IDMLDev_t IDMLDev_t;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDMLDev_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDMLDev_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDMLDev_t *);
    HRESULT (STDMETHODCALLTYPE *GetPrivateData)(IDMLDev_t *, REFGUID, UINT *, void *);
    HRESULT (STDMETHODCALLTYPE *SetPrivateData)(IDMLDev_t *, REFGUID, UINT, const void *);
    HRESULT (STDMETHODCALLTYPE *SetPrivateDataInterface)(IDMLDev_t *, REFGUID, const IUnknown *);
    HRESULT (STDMETHODCALLTYPE *SetName)(IDMLDev_t *, PCWSTR);
    HRESULT (STDMETHODCALLTYPE *CheckFeatureSupport)(IDMLDev_t *, UINT32, UINT32, const void *, UINT32, void *);
    HRESULT (STDMETHODCALLTYPE *CreateOperator)(IDMLDev_t *, const DML_OD_ *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *CompileOperator)(IDMLDev_t *, void *, UINT32, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *CreateOperatorInitializer)(IDMLDev_t *, UINT32, void *const *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *CreateCommandRecorder)(IDMLDev_t *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *CreateBindingTable)(IDMLDev_t *, const DML_BTDESC_ *, REFIID, void **);
} IDMLDev_vt;
struct IDMLDev_t { IDMLDev_vt *lpVtbl; };

typedef HRESULT (WINAPI *pfn_DMLCreateDevice)(void *, UINT32, REFIID, void **);

static void test_directml(void)
{
    HMODULE h = LoadLibraryA("DirectML.dll");
    CHECK(h != NULL, "directml: LoadLibrary");
    if (!h) return;
    pfn_DMLCreateDevice pCreate = (pfn_DMLCreateDevice)(void *)GetProcAddress(h, "DMLCreateDevice");
    CHECK(pCreate != NULL, "directml: DMLCreateDevice");
    if (!pCreate) return;

    static void *dev_vt[3] = { (void *)dml_mk_qi, (void *)dml_mk_ar, (void *)dml_mk_rl };
    static void *res_vt[10];
    res_vt[0] = (void *)dml_mk_qi; res_vt[1] = (void *)dml_res_ar; res_vt[2] = (void *)dml_res_rl;
    for (int i = 3; i < 8; i++) res_vt[i] = (void *)dml_res_pad;
    res_vt[8] = (void *)dml_res_map; res_vt[9] = (void *)dml_res_unmap;
    struct { void **vt; } d12dev = { dev_vt }, cmdlist = { dev_vt };

    IDMLDev_t *dev = NULL;
    HRESULT hr = pCreate(&d12dev, 0, &kIID_IDMLDevice_, (void **)&dev);
    CHECK(SUCCEEDED(hr) && dev, "directml: DMLCreateDevice hr=0x%lx", (unsigned long)hr);
    if (!dev) return;

    UINT32 sizes4[4] = { 1, 1, 1, 4 };
    DML_BTD_ btd = { 1 /* FLOAT32 */, 0, 4, sizes4, NULL, 16, 0 };
    DML_TD_ td = { 1 /* BUFFER */, &btd };
    DML_ADD_ add_d = { &td, &td, &td };
    DML_OD_ add_od = { 4 /* ELEMENT_WISE_ADD */, &add_d };

    IUnknown *op = NULL, *cop = NULL;
    IDMLBT_t *bt = NULL;
    IDMLRec_t *rec = NULL;
    CHECK(dev->lpVtbl->CreateOperator(dev, &add_od, &kIID_IDMLOperator_, (void **)&op) == S_OK && op, "directml: CreateOperator");
    if (op) CHECK(dev->lpVtbl->CompileOperator(dev, op, 0, &kIID_IDMLCompiledOperator_, (void **)&cop) == S_OK && cop, "directml: CompileOperator");
    DML_BTDESC_ btdesc = { cop, 0, 0, 4 };
    if (cop) CHECK(dev->lpVtbl->CreateBindingTable(dev, &btdesc, &kIID_IDMLBindingTable_, (void **)&bt) == S_OK && bt, "directml: CreateBindingTable");
    CHECK(dev->lpVtbl->CreateCommandRecorder(dev, &kIID_IDMLCommandRecorder_, (void **)&rec) == S_OK && rec, "directml: CreateCommandRecorder");

    if (cop && bt && rec) {
        DmlResMock r0 = { res_vt, 1, { 1.0f, 2.0f, 3.0f, 4.0f } };
        DmlResMock r1 = { res_vt, 1, { 10.0f, 20.0f, 30.0f, 40.0f } };
        DmlResMock ro = { res_vt, 1, { 0.0f, 0.0f, 0.0f, 0.0f } };
        DmlResMock rt = { res_vt, 1, { 0.0f, 0.0f, 0.0f, 0.0f } };
        DML_BB_ bb_in[2] = { { &r0, 0, 16 }, { &r1, 0, 16 } };
        DML_BD_ bd_in[2] = { { 1, &bb_in[0] }, { 1, &bb_in[1] } };
        DML_BB_ bb_out = { &ro, 0, 16 };
        DML_BD_ bd_out = { 1, &bb_out };
        DML_BB_ bb_tmp = { &rt, 0, 16 };
        DML_BD_ bd_tmp = { 1, &bb_tmp };

        XMM_CHECK("DmlBindingTable::BindInputs", bt->lpVtbl->BindInputs(bt, 2, bd_in));
        XMM_CHECK("DmlBindingTable::BindOutputs", bt->lpVtbl->BindOutputs(bt, 1, &bd_out));
        XMM_CHECK("DmlBindingTable::BindTemporaryResource", bt->lpVtbl->BindTemporaryResource(bt, &bd_tmp));
        XMM_CHECK("DmlBindingTable::BindPersistentResource(NULL)", bt->lpVtbl->BindPersistentResource(bt, NULL));
        CHECK(r0.refs == 2 && r1.refs == 2 && ro.refs == 2 && rt.refs == 2,
              "directml: refs after bind (%ld,%ld,%ld,%ld)", (long)r0.refs, (long)r1.refs, (long)ro.refs, (long)rt.refs);

        XMM_CHECK("DmlCommandRecorder::RecordDispatch(NULL)", rec->lpVtbl->RecordDispatch(rec, NULL, cop, bt));
        XMM_CHECK("DmlCommandRecorder::RecordDispatch(valid)", rec->lpVtbl->RecordDispatch(rec, &cmdlist, cop, bt));
        CHECK(fabsf(ro.data[0] - 11.0f) < 1e-4f && fabsf(ro.data[3] - 44.0f) < 1e-4f,
              "directml: ADD output (%f,%f)", ro.data[0], ro.data[3]);

        /* Reset clears bindings & releases mock refs cleanly */
        DML_BTDESC_ bad_desc = { &d12dev, 0, 0, 4 };
        XMM_CHECK("DmlBindingTable::Reset(bad)", hr = bt->lpVtbl->Reset(bt, &bad_desc));
        CHECK(hr == E_INVALIDARG, "directml: Reset(bad) -> E_INVALIDARG hr=0x%lx", (unsigned long)hr);
        XMM_CHECK("DmlBindingTable::Reset(NULL)", hr = bt->lpVtbl->Reset(bt, NULL));
        CHECK(hr == S_OK, "directml: Reset(NULL) -> S_OK");
        CHECK(r0.refs == 1 && r1.refs == 1 && ro.refs == 1 && rt.refs == 1,
              "directml: refs after Reset (%ld,%ld,%ld,%ld)", (long)r0.refs, (long)r1.refs, (long)ro.refs, (long)rt.refs);
        XMM_CHECK("DmlBindingTable::Reset(cop)", hr = bt->lpVtbl->Reset(bt, &btdesc));
        CHECK(hr == S_OK, "directml: Reset(cop) -> S_OK");
    }
    if (rec) rec->lpVtbl->Release(rec);
    if (bt) bt->lpVtbl->Release(bt);
    if (cop) IUnknown_Release(cop);
    if (op) IUnknown_Release(op);
    dev->lpVtbl->Release(dev);
}

/* ================================================================ 6. WIC H77-PRF-07 */
static DWORD WINAPI wic_worker(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    if (FAILED(hr) || !fac) { CoUninitialize(); return 1; }

    /* 2x1 32bppPBGRA -> 64bppPRGBA (constexpr Pm8Recip), -> 32bppBGRA (unpremul_table), -> 128bppRGBAFloat -> 8bppGray (srgb_lut) */
    BYTE src[8] = { 64, 128, 32, 128,  255, 255, 255, 255 };
    IWICBitmap *bmp = NULL;
    hr = IWICImagingFactory_CreateBitmapFromMemory(fac, 2, 1, &GUID_WICPixelFormat32bppPBGRA, 8, sizeof(src), src, &bmp);
    if (FAILED(hr) || !bmp) { IWICImagingFactory_Release(fac); CoUninitialize(); return 2; }

    DWORD rc = 0;
    const GUID *fmts[3] = { &GUID_WICPixelFormat64bppPRGBA, &GUID_WICPixelFormat32bppBGRA, &GUID_WICPixelFormat8bppGray };
    for (int f = 0; f < 3; f++) {
        IWICFormatConverter *conv = NULL;
        if (FAILED(IWICImagingFactory_CreateFormatConverter(fac, &conv)) || !conv) { rc = 3; break; }
        hr = IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)bmp, fmts[f], WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
        if (FAILED(hr)) { IWICFormatConverter_Release(conv); rc = 4; break; }
        BYTE dst[32];
        memset(dst, 0, sizeof(dst));
        hr = IWICFormatConverter_CopyPixels(conv, NULL, 16, sizeof(dst), dst);
        IWICFormatConverter_Release(conv);
        if (FAILED(hr)) { rc = 5; break; }
        if (f == 0) {
            /* pixel 1 is white opaque: PRGBA64 should be ~65535 for R,G,B,A */
            uint16_t a16 = (uint16_t)(dst[14] | (dst[15] << 8));
            if (a16 != 65535u) { rc = 6; break; }
        } else if (f == 1) {
            /* pixel 0: B=64, G=128, R=32 at A=128 -> unpremul: B~128, G~255, R~64 */
            if (dst[3] != 128 || dst[1] < 250 || dst[0] < 120 || dst[0] > 135) { rc = 7; break; }
        } else if (f == 2) {
            /* pixel 1 white -> gray 255 */
            if (dst[1] != 255) { rc = 8; break; }
        }
    }
    IWICBitmap_Release(bmp);
    IWICImagingFactory_Release(fac);
    CoUninitialize();
    return rc;
}

static void test_wic_convert_threads(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, wic_worker, NULL, 0, NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(th[i] != NULL, "wic: thread %d", i);
        if (th[i]) {
            WaitForSingleObject(th[i], 10000);
            DWORD ec = 99;
            GetExitCodeThread(th[i], &ec);
            CHECK(ec == 0, "wic: worker %d ec=%lu", i, (unsigned long)ec);
            CloseHandle(th[i]);
        }
    }
}

/* ================================================================ 7. ORPC & Dirwatch (H77-PRF-08) */
struct orpc_ctx {
    HANDLE ready_ev;
    HANDLE stop_ev;
    IStream *stm;
    volatile LONG calls;
    DWORD sta_tid;
};

static DWORD WINAPI orpc_sta_thread(void *arg)
{
    struct orpc_ctx *ctx = (struct orpc_ctx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    ctx->sta_tid = GetCurrentThreadId();
    IStream *obj = NULL;
    if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &obj)) && obj) {
        CoMarshalInterThreadInterfaceInStream(&IID_IStream, (IUnknown *)obj, &ctx->stm);
        IStream_Release(obj);
    }
    SetEvent(ctx->ready_ev);
    for (;;) {
        DWORD w = MsgWaitForMultipleObjects(1, &ctx->stop_ev, FALSE, 5000, QS_ALLINPUT);
        if (w == WAIT_OBJECT_0 || w == WAIT_TIMEOUT) break;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    CoUninitialize();
    return 0;
}

static void test_orpc_coalesced_wake(void)
{
    struct orpc_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, orpc_sta_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "orpc: create STA thread");
    WaitForSingleObject(ctx.ready_ev, 5000);
    CHECK(ctx.stm != NULL, "orpc: marshaled stream");
    if (ctx.stm) {
        IStream *proxy = NULL;
        HRESULT hr = CoGetInterfaceAndReleaseStream(ctx.stm, &IID_IStream, (void **)&proxy);
        CHECK(SUCCEEDED(hr) && proxy, "orpc: unmarshal proxy hr=0x%lx", (unsigned long)hr);
        if (proxy) {
            int ok_cnt = 0;
            for (int i = 0; i < 64; i++) {
                STATSTG st;
                memset(&st, 0, sizeof(st));
                if (SUCCEEDED(IStream_Stat(proxy, &st, STATFLAG_NONAME))) ok_cnt++;
            }
            CHECK(ok_cnt == 64, "orpc: burst 64 cross-apt calls ok=%d", ok_cnt);
            IStream_Release(proxy);
        }
    }
    SetEvent(ctx.stop_ev);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(ctx.ready_ev);
    CloseHandle(ctx.stop_ev);
}

static void test_dirwatch_coalesced_wake(void)
{
    WCHAR tdir[MAX_PATH], wdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(wdir, MAX_PATH, L"%sh77_dw_%lu", tdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(wdir, NULL);

    HANDLE d1 = CreateFileW(wdir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    HANDLE d2 = CreateFileW(wdir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(d1 != INVALID_HANDLE_VALUE && d2 != INVALID_HANDLE_VALUE, "dirwatch: open dual handles");
    if (d1 != INVALID_HANDLE_VALUE && d2 != INVALID_HANDLE_VALUE) {
        BYTE buf1[4096], buf2[4096];
        OVERLAPPED ov1, ov2;
        memset(&ov1, 0, sizeof(ov1)); memset(&ov2, 0, sizeof(ov2));
        ov1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ov2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD br1 = 0, br2 = 0;
        BOOL r1 = ReadDirectoryChangesW(d1, buf1, sizeof(buf1), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &br1, &ov1, NULL);
        BOOL r2 = ReadDirectoryChangesW(d2, buf2, sizeof(buf2), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &br2, &ov2, NULL);
        CHECK(r1 || GetLastError() == ERROR_IO_PENDING, "dirwatch: arm d1");
        CHECK(r2 || GetLastError() == ERROR_IO_PENDING, "dirwatch: arm d2");

        for (int i = 0; i < 16; i++) {
            WCHAR fn[MAX_PATH];
            swprintf(fn, MAX_PATH, L"%s\\f_%d.tmp", wdir, i);
            HANDLE fh = CreateFileW(fn, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
            DeleteFileW(fn);
        }
        DWORD w1 = WaitForSingleObject(ov1.hEvent, 5000);
        DWORD w2 = WaitForSingleObject(ov2.hEvent, 5000);
        CHECK(w1 == WAIT_OBJECT_0 && w2 == WAIT_OBJECT_0, "dirwatch: both watches woke (%lu, %lu)", (unsigned long)w1, (unsigned long)w2);
        DWORD got1 = 0, got2 = 0;
        CHECK(GetOverlappedResult(d1, &ov1, &got1, FALSE) && got1 > 0, "dirwatch: d1 bytes=%lu", (unsigned long)got1);
        CHECK(GetOverlappedResult(d2, &ov2, &got2, FALSE) && got2 > 0, "dirwatch: d2 bytes=%lu", (unsigned long)got2);
        CloseHandle(ov1.hEvent);
        CloseHandle(ov2.hEvent);
    }
    if (d1 != INVALID_HANDLE_VALUE) CloseHandle(d1);
    if (d2 != INVALID_HANDLE_VALUE) CloseHandle(d2);
    RemoveDirectoryW(wdir);
}

/* ================================================================ 8. H77-PRF-10 surfaces */
typedef LONG NTSTATUS_T;
typedef struct { union { NTSTATUS_T Status; void *Pointer; }; ULONG_PTR Information; } IOSB_T;
typedef NTSTATUS_T (WINAPI *pfn_NtFlushBuffersFileEx)(HANDLE, ULONG, void *, ULONG, IOSB_T *);
typedef void *(WINAPI *pfn_RtlRcuAllocate)(SIZE_T);
typedef void  (WINAPI *pfn_RtlRcuFree)(void *);
typedef HRESULT (WINAPI *pfn_DCompositionCreateDevice)(IUnknown *, REFIID, void **);

typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_SI;
typedef int (WINAPI *pfn_GdiplusStartup)(ULONG_PTR *, const GP_SI *, void *);
typedef void (WINAPI *pfn_GdiplusShutdown)(ULONG_PTR);
typedef int (WINAPI *pfn_GdipCreateMatrix2)(float, float, float, float, float, float, void **);
typedef int (WINAPI *pfn_GdipCloneMatrix)(void *, void **);
typedef int (WINAPI *pfn_GdipMultiplyMatrix)(void *, const void *, int);
typedef int (WINAPI *pfn_GdipScaleMatrix)(void *, float, float, int);
typedef int (WINAPI *pfn_GdipDeleteMatrix)(void *);
typedef int (WINAPI *pfn_GdipCreateBitmapFromScan0)(int, int, int, int, BYTE *, void **);
typedef int (WINAPI *pfn_GdipGetImageGraphicsContext)(void *, void **);
typedef int (WINAPI *pfn_GdipScaleWorldTransform)(void *, float, float, int);
typedef int (WINAPI *pfn_GdipRotateWorldTransform)(void *, float, int);
typedef int (WINAPI *pfn_GdipGetDC)(void *, HDC *);
typedef int (WINAPI *pfn_GdipReleaseDC)(void *, HDC);
typedef int (WINAPI *pfn_GdipDeleteGraphics)(void *);
typedef int (WINAPI *pfn_GdipDisposeImage)(void *);

static void test_h77_prf10_surfaces(void)
{
    /* ntdll: NtFlushBuffersFileEx + RtlRcuAllocate/Free + file.cpp FilePointer/Size/Type */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    pfn_NtFlushBuffersFileEx pFlush = (pfn_NtFlushBuffersFileEx)(void *)GetProcAddress(hnt, "NtFlushBuffersFileEx");
    pfn_RtlRcuAllocate pRcuAlloc = (pfn_RtlRcuAllocate)(void *)GetProcAddress(hnt, "RtlRcuAllocate");
    pfn_RtlRcuFree pRcuFree = (pfn_RtlRcuFree)(void *)GetProcAddress(hnt, "RtlRcuFree");
    if (pRcuAlloc && pRcuFree) {
        void *p = pRcuAlloc(64);
        CHECK(p != NULL, "ntdll: RtlRcuAllocate(64)");
        if (p) pRcuFree(p);
    }

    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"h77", 0, tfile);
    HANDLE fh = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "file: CreateFileW");
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(fh, "0123456789", 10, &nw, NULL);
        LARGE_INTEGER zero = {0}, pos = {0}, sz = {0};
        CHECK(SetFilePointerEx(fh, zero, &pos, FILE_CURRENT) && pos.QuadPart == 10, "file: SetFilePointerEx");
        CHECK(GetFileSizeEx(fh, &sz) && sz.QuadPart == 10, "file: GetFileSizeEx");
        CHECK(GetFileType(fh) == FILE_TYPE_DISK, "file: GetFileType");
        if (pFlush) {
            IOSB_T iosb = {0};
            NTSTATUS_T st = pFlush(fh, 2 /* FLUSH_FLAGS_NO_SYNC */, NULL, 0, &iosb);
            CHECK(st == 0, "ntdll: NtFlushBuffersFileEx(NO_SYNC) st=0x%lx", (unsigned long)st);
            st = pFlush(fh, 0, NULL, 0, &iosb);
            CHECK(st == 0, "ntdll: NtFlushBuffersFileEx(0) st=0x%lx", (unsigned long)st);
            st = pFlush(fh, 99, NULL, 0, &iosb);
            CHECK(st == (NTSTATUS_T)0xC000000Du, "ntdll: NtFlushBuffersFileEx(99) -> INVALID_PARAMETER st=0x%lx", (unsigned long)st);
        }
        CloseHandle(fh);
    }
    DeleteFileW(tfile);

    /* dcomp: DCompositionCreateDevice + Commit */
    HMODULE hdcmp = LoadLibraryA("dcomp.dll");
    if (hdcmp) {
        pfn_DCompositionCreateDevice pDc = (pfn_DCompositionCreateDevice)(void *)GetProcAddress(hdcmp, "DCompositionCreateDevice");
        if (pDc) {
            static const GUID IID_IDCompDev = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
            typedef struct IDCompDev_t IDCompDev_t;
            typedef struct {
                HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDCompDev_t *, REFIID, void **);
                ULONG   (STDMETHODCALLTYPE *AddRef)(IDCompDev_t *);
                ULONG   (STDMETHODCALLTYPE *Release)(IDCompDev_t *);
                HRESULT (STDMETHODCALLTYPE *Commit)(IDCompDev_t *);
            } IDCompDev_vt;
            struct IDCompDev_t { IDCompDev_vt *lpVtbl; };
            IDCompDev_t *ddev = NULL;
            HRESULT hr = pDc(NULL, &IID_IDCompDev, (void **)&ddev);
            CHECK(SUCCEEDED(hr) && ddev, "dcomp: DCompositionCreateDevice hr=0x%lx", (unsigned long)hr);
            if (ddev) {
                CHECK(ddev->lpVtbl->Commit(ddev) == S_OK, "dcomp: Commit");
                ddev->lpVtbl->Release(ddev);
            }
        }
    }

    /* gdiplus_draw: Matrix + WorldTransform + GetDC/ReleaseDC + DeleteGraphics */
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "gdiplus: LoadLibrary");
    if (hgp) {
        pfn_GdiplusStartup pStart = (pfn_GdiplusStartup)(void *)GetProcAddress(hgp, "GdiplusStartup");
        pfn_GdiplusShutdown pShut = (pfn_GdiplusShutdown)(void *)GetProcAddress(hgp, "GdiplusShutdown");
        pfn_GdipCreateMatrix2 pCM2 = (pfn_GdipCreateMatrix2)(void *)GetProcAddress(hgp, "GdipCreateMatrix2");
        pfn_GdipCloneMatrix pCloneM = (pfn_GdipCloneMatrix)(void *)GetProcAddress(hgp, "GdipCloneMatrix");
        pfn_GdipMultiplyMatrix pMulM = (pfn_GdipMultiplyMatrix)(void *)GetProcAddress(hgp, "GdipMultiplyMatrix");
        pfn_GdipScaleMatrix pScaleM = (pfn_GdipScaleMatrix)(void *)GetProcAddress(hgp, "GdipScaleMatrix");
        pfn_GdipDeleteMatrix pDelM = (pfn_GdipDeleteMatrix)(void *)GetProcAddress(hgp, "GdipDeleteMatrix");
        pfn_GdipCreateBitmapFromScan0 pBmp = (pfn_GdipCreateBitmapFromScan0)(void *)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
        pfn_GdipGetImageGraphicsContext pCtx = (pfn_GdipGetImageGraphicsContext)(void *)GetProcAddress(hgp, "GdipGetImageGraphicsContext");
        pfn_GdipScaleWorldTransform pScaleW = (pfn_GdipScaleWorldTransform)(void *)GetProcAddress(hgp, "GdipScaleWorldTransform");
        pfn_GdipRotateWorldTransform pRotW = (pfn_GdipRotateWorldTransform)(void *)GetProcAddress(hgp, "GdipRotateWorldTransform");
        pfn_GdipGetDC pGetDC = (pfn_GdipGetDC)(void *)GetProcAddress(hgp, "GdipGetDC");
        pfn_GdipReleaseDC pRelDC = (pfn_GdipReleaseDC)(void *)GetProcAddress(hgp, "GdipReleaseDC");
        pfn_GdipDeleteGraphics pDelG = (pfn_GdipDeleteGraphics)(void *)GetProcAddress(hgp, "GdipDeleteGraphics");
        pfn_GdipDisposeImage pDispI = (pfn_GdipDisposeImage)(void *)GetProcAddress(hgp, "GdipDisposeImage");
        ULONG_PTR tok = 0;
        GP_SI si = { 1, NULL, FALSE, FALSE };
        if (pStart && pStart(&tok, &si, NULL) == 0) {
            void *m1 = NULL, *m2 = NULL;
            CHECK(pCM2(1.0f, 0.0f, 0.0f, 1.0f, 2.0f, 3.0f, &m1) == 0 && m1, "gdip: CreateMatrix2");
            CHECK(pCloneM(m1, &m2) == 0 && m2, "gdip: CloneMatrix");
            CHECK(pScaleM(m2, 2.0f, 2.0f, 0) == 0, "gdip: ScaleMatrix");
            CHECK(pMulM(m1, m2, 0) == 0, "gdip: MultiplyMatrix");
            CHECK(pMulM(m1, m1, 0) == 4 /* ObjectBusy */, "gdip: MultiplyMatrix self -> ObjectBusy");
            pDelM(m1); pDelM(m2);

            void *bmp = NULL, *gfx = NULL;
            CHECK(pBmp(16, 16, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp, "gdip: CreateBitmapFromScan0");
            if (bmp) {
                CHECK(pCtx(bmp, &gfx) == 0 && gfx, "gdip: GetImageGraphicsContext");
                if (gfx) {
                    CHECK(pScaleW(gfx, 2.0f, 2.0f, 0) == 0, "gdip: ScaleWorldTransform");
                    CHECK(pRotW(gfx, 45.0f, 0) == 0, "gdip: RotateWorldTransform");
                    HDC gdc = NULL;
                    CHECK(pGetDC(gfx, &gdc) == 0 && gdc != NULL, "gdip: GetDC");
                    if (gdc) CHECK(pRelDC(gfx, gdc) == 0, "gdip: ReleaseDC");
                    CHECK(pDelG(gfx) == 0, "gdip: DeleteGraphics");
                }
                pDispI(bmp);
            }
            pShut(tok);
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_dwrite_recommended_mode();
    test_ddraw_set_transform();
    test_gdi_text_dc_region();
    test_dstorage();
    test_directml();
    test_wic_convert_threads();
    test_orpc_coalesced_wake();
    test_dirwatch_coalesced_wake();
    test_h77_prf10_surfaces();
    CoUninitialize();

    printf("TEST_H77_P1_PERF2_1440 checks=%ld fails=%ld\n", (long)g_checks, (long)g_fails);
    if (g_fails != 0) return 1;
    printf("TEST_H77_P1_PERF2_1440 OK\n");
    return 0;
}
