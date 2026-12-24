/*
 * Regression tests for Hunt-7 batch H7-B8-D2D-GDI-VULKAN-XEMBED:
 *   - d2d:    H7P-4 (d2d1_target.cpp glyph_run / glyph_run_atlas: probe guest arrays, chunked no-OOM)
 *   - gdi:    H7P-7 (GdiAlphaBlend Y-up/RTL), H7P-8 (GdiTransparentBlt Y-up/scale/RTL),
 *             LPF-4 (CreateDIBSection / CreateCompatibleBitmap off gdi_lock),
 *             LPF-11 (MaskBlt / GdiGradientFill off gdi_lock)
 *   - vk:     DLS-7 (vulkan.cpp drain_nonblock: SuspendThread/TerminateThread while waiting on r->reading)
 *   - xembed: H7P-10 (xembed.cpp got_buf: require F_SEAL_SHRINK and bounds check before mmap)
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <psapi.h>
#include <initguid.h>
#include <d2d1.h>
#include <dwrite.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

/* =========================================================================
 * Subtest 1: H7P-4 (d2d1_target.cpp glyph_run / glyph_run_atlas)
 * ========================================================================= */
static IDWriteFontFace *get_any_font_face(IDWriteFactory **out_dw)
{
    IDWriteFactory *dw = NULL;
    IDWriteFontCollection *coll = NULL;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&dw)) || !dw)
        return NULL;
    if (SUCCEEDED(IDWriteFactory_GetSystemFontCollection(dw, &coll, FALSE)) && coll) {
        UINT32 idx = 0;
        BOOL exists = FALSE;
        IDWriteFontCollection_FindFamilyName(coll, L"Arial", &idx, &exists);
        if (!exists) idx = 0;
        if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, idx, &fam)) && fam) {
            if (SUCCEEDED(IDWriteFontFamily_GetFirstMatchingFont(
                    fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font)) && font) {
                IDWriteFont_CreateFontFace(font, &face);
                IDWriteFont_Release(font);
            }
            IDWriteFontFamily_Release(fam);
        }
        IDWriteFontCollection_Release(coll);
    }
    *out_dw = dw;
    return face;
}

static void test_d2d_h7p4(void)
{
    ID2D1Factory *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory failed: 0x%lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteFactory *dw = NULL;
    IDWriteFontFace *face = get_any_font_face(&dw);
    CHECK(face != NULL, "get_any_font_face failed");
    if (!face) {
        if (dw) IDWriteFactory_Release(dw);
        ID2D1Factory_Release(fac);
        return;
    }

    D2D1_RENDER_TARGET_PROPERTIES props = {
        D2D1_RENDER_TARGET_TYPE_DEFAULT,
        { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE },
        96.0f, 96.0f, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_FEATURE_LEVEL_DEFAULT
    };
    ID2D1DCRenderTarget *dcrt = NULL;
    hr = ID2D1Factory_CreateDCRenderTarget(fac, &props, &dcrt);
    CHECK(hr == S_OK && dcrt != NULL, "CreateDCRenderTarget failed: 0x%lx", (unsigned long)hr);
    if (!dcrt) {
        IDWriteFontFace_Release(face);
        IDWriteFactory_Release(dw);
        ID2D1Factory_Release(fac);
        return;
    }

    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = -64;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    DWORD *bits = NULL;
    HDC mdc = CreateCompatibleDC(NULL);
    HBITMAP dib = CreateDIBSection(mdc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(mdc && dib && bits, "CreateDIBSection for DCRT failed");
    HGDIOBJ old = SelectObject(mdc, dib);
    RECT rc = { 0, 0, 64, 64 };
    hr = ID2D1DCRenderTarget_BindDC(dcrt, mdc, &rc);
    CHECK(hr == S_OK, "BindDC failed: 0x%lx", (unsigned long)hr);

    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dcrt;
    D2D1_COLOR_F white_c = { 1.0f, 1.0f, 1.0f, 1.0f };
    D2D1_COLOR_F black_c = { 0.0f, 0.0f, 0.0f, 1.0f };
    ID2D1SolidColorBrush *white = NULL;
    hr = ID2D1RenderTarget_CreateSolidColorBrush(rt, &white_c, NULL, &white);
    CHECK(hr == S_OK && white != NULL, "CreateSolidColorBrush failed: 0x%lx", (unsigned long)hr);

    UINT32 cp = 'H';
    UINT16 glyph = 0;
    IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &glyph);
    CHECK(glyph != 0, "GetGlyphIndices('H') returned 0");

    /* 1. Unprobed glyphIndices / glyphAdvances / glyphOffsets / run pointer must fail with E_INVALIDARG, never crash */
    BYTE *guard_mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard_mem != NULL, "VirtualAlloc guard_mem failed");
    if (guard_mem && white) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(guard_mem + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS failed");
        UINT16 *short_idx = (UINT16 *)(guard_mem + 4096 - 16 * sizeof(UINT16));
        for (int i = 0; i < 16; i++) short_idx[i] = glyph;
        D2D1_POINT_2F org = { 4.0f, 40.0f };

        /* 1a. Truncated glyphIndices with glyphAdvances == NULL */
        DWRITE_GLYPH_RUN bad_idx = { face, 16.0f, 100000, short_idx, NULL, NULL, FALSE, 0 };
        ID2D1RenderTarget_BeginDraw(rt);
        ID2D1RenderTarget_Clear(rt, &black_c);
        ID2D1RenderTarget_DrawGlyphRun(rt, org, &bad_idx, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
        hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "truncated glyphIndices expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        /* 1b. Truncated glyphAdvances */
        UINT16 valid_idx[64];
        for (int i = 0; i < 64; i++) valid_idx[i] = glyph;
        FLOAT *short_adv = (FLOAT *)(guard_mem + 4096 - 4 * sizeof(FLOAT));
        for (int i = 0; i < 4; i++) short_adv[i] = 10.0f;
        DWRITE_GLYPH_RUN bad_adv = { face, 16.0f, 64, valid_idx, short_adv, NULL, FALSE, 0 };
        ID2D1RenderTarget_BeginDraw(rt);
        ID2D1RenderTarget_DrawGlyphRun(rt, org, &bad_adv, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
        hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "truncated glyphAdvances expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        /* 1c. Truncated glyphOffsets */
        DWRITE_GLYPH_OFFSET *short_off = (DWRITE_GLYPH_OFFSET *)(guard_mem + 4096 - 4 * sizeof(DWRITE_GLYPH_OFFSET));
        memset(short_off, 0, 4 * sizeof(DWRITE_GLYPH_OFFSET));
        DWRITE_GLYPH_RUN bad_off = { face, 16.0f, 64, valid_idx, NULL, short_off, FALSE, 0 };
        ID2D1RenderTarget_BeginDraw(rt);
        ID2D1RenderTarget_DrawGlyphRun(rt, org, &bad_off, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
        hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "truncated glyphOffsets expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        /* 1d. Unreadable DWRITE_GLYPH_RUN struct pointer */
        ID2D1RenderTarget_BeginDraw(rt);
        ID2D1RenderTarget_DrawGlyphRun(rt, org, (const DWRITE_GLYPH_RUN *)(guard_mem + 4096), (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
        hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "unreadable run ptr expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        VirtualFree(guard_mem, 0, MEM_RELEASE);
    }

    /* 2. Huge glyphCount = (1 << 24) with glyphAdvances == NULL must NOT allocate 512 MiB or OOM-abort */
    if (white) {
        const UINT32 huge_n = (1u << 24);
        UINT16 *huge_idx = (UINT16 *)VirtualAlloc(NULL, (size_t)huge_n * sizeof(UINT16), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(huge_idx != NULL, "VirtualAlloc 32 MiB glyphIndices failed");
        if (huge_idx) {
            huge_idx[0] = glyph;
            huge_idx[huge_n - 1] = glyph;
            DWRITE_GLYPH_RUN huge_run = { face, 16.0f, huge_n, huge_idx, NULL, NULL, FALSE, 0 };
            D2D1_RECT_F empty_clip = { 10.0f, 10.0f, 10.0f, 10.0f };
            D2D1_POINT_2F org = { 4.0f, 40.0f };

            PROCESS_MEMORY_COUNTERS_EX pmc0, pmc1;
            memset(&pmc0, 0, sizeof pmc0); pmc0.cb = sizeof pmc0;
            memset(&pmc1, 0, sizeof pmc1); pmc1.cb = sizeof pmc1;
            GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pmc0, sizeof pmc0);
            ULONGLONG t0 = GetTickCount64();

            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_PushAxisAlignedClip(rt, &empty_clip, D2D1_ANTIALIAS_MODE_ALIASED);
            ID2D1RenderTarget_DrawGlyphRun(rt, org, &huge_run, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
            ID2D1RenderTarget_PopAxisAlignedClip(rt);
            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);

            ULONGLONG dt = GetTickCount64() - t0;
            GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pmc1, sizeof pmc1);
            SIZE_T delta_commit = pmc1.PrivateUsage > pmc0.PrivateUsage ? (pmc1.PrivateUsage - pmc0.PrivateUsage) : 0;
            CHECK(hr == S_OK, "huge empty-clip DrawGlyphRun failed: 0x%lx", (unsigned long)hr);
            CHECK(dt < 2000, "huge empty-clip DrawGlyphRun too slow (%llu ms; expected <2000 ms)", (unsigned long long)dt);
            CHECK(delta_commit < (128u << 20), "huge DrawGlyphRun spiked private commit by %zu MiB", delta_commit >> 20);
            VirtualFree(huge_idx, 0, MEM_RELEASE);
        }

        /* 3. Multi-chunk visible draw (> CHUNK=256) with glyphAdvances == NULL AND with offsets/advances */
        const UINT32 vis_n = 1024;
        UINT16 *vis_idx = (UINT16 *)calloc(vis_n, sizeof(UINT16));
        FLOAT *vis_adv = (FLOAT *)calloc(vis_n, sizeof(FLOAT));
        DWRITE_GLYPH_OFFSET *vis_off = (DWRITE_GLYPH_OFFSET *)calloc(vis_n, sizeof(DWRITE_GLYPH_OFFSET));
        CHECK(vis_idx && vis_adv && vis_off, "calloc vis arrays failed");
        if (vis_idx && vis_adv && vis_off) {
            for (UINT32 i = 0; i < vis_n; i++) {
                vis_idx[i] = glyph;
                vis_adv[i] = 0.0f;
                vis_off[i].advanceOffset = (i == 700) ? 16.0f : 0.0f;
                vis_off[i].ascenderOffset = 0.0f;
            }
            /* 3a: glyphAdvances == NULL (exercises chunked GetDesignGlyphMetrics) */
            DWRITE_GLYPH_RUN run_no_adv = { face, 24.0f, vis_n, vis_idx, NULL, NULL, FALSE, 0 };
            D2D1_POINT_2F org = { 4.0f, 40.0f };
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_Clear(rt, &black_c);
            ID2D1RenderTarget_DrawGlyphRun(rt, org, &run_no_adv, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            CHECK(hr == S_OK, "chunked DrawGlyphRun(adv=NULL) failed: 0x%lx", (unsigned long)hr);
            int lit_no_adv = 0;
            for (int i = 0; i < 64 * 64; i++) if ((bits[i] & 0xFFFFFFu) != 0) lit_no_adv++;
            CHECK(lit_no_adv > 20, "chunked DrawGlyphRun(adv=NULL) rendered too few pixels (%d)", lit_no_adv);

            /* 3b: explicit advances + offsets across chunk boundary (glyph 700 offset +16px right) */
            DWRITE_GLYPH_RUN run_off = { face, 24.0f, vis_n, vis_idx, vis_adv, vis_off, FALSE, 0 };
            ID2D1RenderTarget_BeginDraw(rt);
            ID2D1RenderTarget_Clear(rt, &black_c);
            ID2D1RenderTarget_DrawGlyphRun(rt, org, &run_off, (ID2D1Brush *)white, DWRITE_MEASURING_MODE_NATURAL);
            hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
            CHECK(hr == S_OK, "chunked DrawGlyphRun(adv+off) failed: 0x%lx", (unsigned long)hr);
            int lit_right = 0;
            for (int y = 0; y < 64; y++)
                for (int x = 22; x < 48; x++)
                    if ((bits[y * 64 + x] & 0xFFFFFFu) != 0) lit_right++;
            CHECK(lit_right > 10, "chunked DrawGlyphRun offset glyph 700 missing pixels (%d)", lit_right);
        }
        free(vis_idx); free(vis_adv); free(vis_off);
        ID2D1SolidColorBrush_Release(white);
    }

    SelectObject(mdc, old);
    DeleteObject(dib);
    DeleteDC(mdc);
    ID2D1DCRenderTarget_Release(dcrt);
    IDWriteFontFace_Release(face);
    IDWriteFactory_Release(dw);
    ID2D1Factory_Release(fac);
}

/* =========================================================================
 * Subtest 2: H7P-7, H7P-8, LPF-4, LPF-11 (GDI & gdi_blit)
 * ========================================================================= */
static HBITMAP make_dib32(HDC dc, int w, int h, DWORD **out_bits)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h; /* top-down */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    return CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)out_bits, NULL, 0);
}

static void test_h7p7_alphablend_yup_rtl(void)
{
    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    DWORD *sb = NULL, *db = NULL;
    HBITMAP sbmp = make_dib32(sdc, 16, 16, &sb);
    HBITMAP dbmp = make_dib32(ddc, 16, 16, &db);
    CHECK(sdc && ddc && sbmp && dbmp && sb && db, "H7P-7 setup failed");
    if (!sb || !db) return;
    HGDIOBJ so = SelectObject(sdc, sbmp);
    HGDIOBJ do_ = SelectObject(ddc, dbmp);

    /* Quadrant colors in BGRA:
     * TL (x<8, y<8): Red   0xFFFF0000
     * TR (x>=8,y<8): Green 0xFF00FF00
     * BL (x<8, y>=8):Blue  0xFF0000FF
     * BR (x>=8,y>=8):Yel   0xFFFFFF00 */
    for (int y = 0; y < 16; y++) {
        for (int x = 0; x < 16; x++) {
            DWORD c;
            if (y < 8) c = (x < 8) ? 0xFFFF0000u : 0xFF00FF00u;
            else       c = (x < 8) ? 0xFF0000FFu : 0xFFFFFF00u;
            sb[y * 16 + x] = c;
        }
    }

    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, 0 };

    /* 1. Y-up MM_ANISOTROPIC: viewport ext (1, -1), viewport org (0, 16) */
    SetMapMode(sdc, MM_ANISOTROPIC);
    SetWindowExtEx(sdc, 1, 1, NULL);
    SetViewportExtEx(sdc, 1, -1, NULL);
    SetViewportOrgEx(sdc, 0, 16, NULL);

    /* Full 16x16 from logical (0,0,16,16) -> device y [0,16) */
    memset(db, 0, 16 * 16 * 4);
    SetLastError(0);
    BOOL ok = AlphaBlend(ddc, 0, 0, 16, 16, sdc, 0, 0, 16, 16, bf);
    CHECK(ok, "AlphaBlend Y-up full failed (gle=%lu)", (unsigned long)GetLastError());
    CHECK((db[2 * 16 + 2] & 0xFFFFFFu) == 0xFF0000u && (db[12 * 16 + 2] & 0xFFFFFFu) == 0x0000FFu,
          "AlphaBlend Y-up full pixels wrong: TL=0x%08lx BL=0x%08lx", (unsigned long)db[2 * 16 + 2], (unsigned long)db[12 * 16 + 2]);

    /* Sub-rect logical (0,0,8,8) in Y-up -> device [0,8) x [8,16) = Blue */
    memset(db, 0, 16 * 16 * 4);
    ok = AlphaBlend(ddc, 0, 0, 8, 8, sdc, 0, 0, 8, 8, bf);
    CHECK(ok, "AlphaBlend Y-up bottom-left subrect failed (gle=%lu)", (unsigned long)GetLastError());
    CHECK((db[2 * 16 + 2] & 0xFFFFFFu) == 0x0000FFu,
          "AlphaBlend Y-up BL subrect expected Blue, got 0x%08lx", (unsigned long)db[2 * 16 + 2]);

    /* Sub-rect logical (0,8,8,8) in Y-up -> device [0,8) x [0,8) = Red */
    memset(db, 0, 16 * 16 * 4);
    ok = AlphaBlend(ddc, 0, 0, 8, 8, sdc, 0, 8, 8, 8, bf);
    CHECK(ok, "AlphaBlend Y-up top-left subrect failed (gle=%lu)", (unsigned long)GetLastError());
    CHECK((db[2 * 16 + 2] & 0xFFFFFFu) == 0xFF0000u,
          "AlphaBlend Y-up TL subrect expected Red, got 0x%08lx", (unsigned long)db[2 * 16 + 2]);

    /* Out-of-bounds Y-up logical (0,16,8,8) -> device y [-8,0) must fail ERROR_INVALID_PARAMETER */
    SetLastError(0);
    ok = AlphaBlend(ddc, 0, 0, 8, 8, sdc, 0, 16, 8, 8, bf);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "AlphaBlend Y-up out-of-bounds expected FALSE/INVALID_PARAM, got %d/%lu", ok, (unsigned long)GetLastError());

    /* Negative logical extents must still fail ERROR_INVALID_PARAMETER */
    SetLastError(0);
    ok = AlphaBlend(ddc, 0, 0, 8, 8, sdc, 0, 0, 8, -8, bf);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "AlphaBlend negative sh expected FALSE/INVALID_PARAM, got %d/%lu", ok, (unsigned long)GetLastError());

    /* 2. Standard Y-up MM_LOMETRIC with viewport org (0, 16) */
    SetMapMode(sdc, MM_LOMETRIC);
    SetViewportOrgEx(sdc, 0, 16, NULL);
    memset(db, 0, 16 * 16 * 4);
    SetLastError(0);
    ok = AlphaBlend(ddc, 0, 0, 8, 8, sdc, 0, 0, 10, 10, bf);
    CHECK(ok, "AlphaBlend MM_LOMETRIC failed (gle=%lu)", (unsigned long)GetLastError());
    CHECK((db[4 * 16 + 4] & 0xFFFFFFu) == 0x0000FFu,
          "AlphaBlend MM_LOMETRIC expected Blue, got 0x%08lx", (unsigned long)db[4 * 16 + 4]);

    /* 3. LAYOUT_RTL source DC */
    SetMapMode(sdc, MM_TEXT);
    SetViewportOrgEx(sdc, 0, 0, NULL);
    SetLayout(sdc, LAYOUT_RTL);
    memset(db, 0, 16 * 16 * 4);
    SetLastError(0);
    ok = AlphaBlend(ddc, 0, 0, 16, 16, sdc, 0, 0, 16, 16, bf);
    CHECK(ok, "AlphaBlend LAYOUT_RTL full failed (gle=%lu)", (unsigned long)GetLastError());
    CHECK((db[2 * 16 + 2] & 0xFFFFFFu) == 0xFF0000u && (db[2 * 16 + 12] & 0xFFFFFFu) == 0x00FF00u,
          "AlphaBlend LAYOUT_RTL full pixels wrong: L=0x%08lx R=0x%08lx", (unsigned long)db[2 * 16 + 2], (unsigned long)db[2 * 16 + 12]);

    /* RTL logical x [0,8) maps to device x [8,16) (top-right = Green) */
    memset(db, 0, 16 * 16 * 4);
    ok = AlphaBlend(ddc, 0, 0, 8, 8, sdc, 0, 0, 8, 8, bf);
    CHECK(ok, "AlphaBlend LAYOUT_RTL subrect failed (gle=%lu)", (unsigned long)GetLastError());
    CHECK((db[2 * 16 + 2] & 0xFFFFFFu) == 0x00FF00u,
          "AlphaBlend LAYOUT_RTL subrect [0,8) expected Green, got 0x%08lx", (unsigned long)db[2 * 16 + 2]);

    SelectObject(sdc, so); DeleteObject(sbmp); DeleteDC(sdc);
    SelectObject(ddc, do_); DeleteObject(dbmp); DeleteDC(ddc);
}

static void test_h7p8_transparentblt_yup_scale_rtl(void)
{
    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    DWORD *sb = NULL, *db = NULL;
    HBITMAP sbmp = make_dib32(sdc, 16, 16, &sb);
    HBITMAP dbmp = make_dib32(ddc, 16, 16, &db);
    CHECK(sdc && ddc && sbmp && dbmp && sb && db, "H7P-8 setup failed");
    if (!sb || !db) return;
    HGDIOBJ so = SelectObject(sdc, sbmp);
    HGDIOBJ do_ = SelectObject(ddc, dbmp);

    /* Top half (y 0..7): Magenta key 0x00FF00FF; Bottom half (y 8..15): left Red, right Green */
    for (int y = 0; y < 16; y++) {
        for (int x = 0; x < 16; x++) {
            if (y < 8) sb[y * 16 + x] = 0x00FF00FFu;
            else sb[y * 16 + x] = (x < 8) ? 0x00FF0000u : 0x0000FF00u;
        }
    }

    /* 1. Y-up MM_ANISOTROPIC: logical (0,0,8,8) -> device [0,8) x [8,16) = Red */
    SetMapMode(sdc, MM_ANISOTROPIC);
    SetWindowExtEx(sdc, 1, 1, NULL);
    SetViewportExtEx(sdc, 1, -1, NULL);
    SetViewportOrgEx(sdc, 0, 16, NULL);
    for (int i = 0; i < 16 * 16; i++) db[i] = 0x00112233u;
    BOOL ok = TransparentBlt(ddc, 0, 0, 8, 8, sdc, 0, 0, 8, 8, RGB(255, 0, 255));
    CHECK(ok, "TransparentBlt Y-up failed");
    CHECK((db[2 * 16 + 2] & 0xFFFFFFu) == 0xFF0000u,
          "TransparentBlt Y-up expected Red, got 0x%08lx", (unsigned long)db[2 * 16 + 2]);

    /* 2. Scaled MM_ANISOTROPIC (2x): logical 8x8 -> full device 16x16 (top magenta=transparent, bottom red/green) */
    SetMapMode(sdc, MM_ANISOTROPIC);
    SetWindowExtEx(sdc, 1, 1, NULL);
    SetViewportExtEx(sdc, 2, 2, NULL);
    SetViewportOrgEx(sdc, 0, 0, NULL);
    for (int i = 0; i < 16 * 16; i++) db[i] = 0x00112233u;
    ok = TransparentBlt(ddc, 0, 0, 16, 16, sdc, 0, 0, 8, 8, RGB(255, 0, 255));
    CHECK(ok, "TransparentBlt 2x scaled failed");
    CHECK((db[2 * 16 + 2] & 0xFFFFFFu) == 0x112233u,
          "TransparentBlt 2x top half should stay transparent (0x112233), got 0x%08lx", (unsigned long)db[2 * 16 + 2]);
    CHECK((db[12 * 16 + 2] & 0xFFFFFFu) == 0xFF0000u && (db[12 * 16 + 12] & 0xFFFFFFu) == 0x00FF00u,
          "TransparentBlt 2x bottom half expected Red/Green, got 0x%08lx / 0x%08lx",
          (unsigned long)db[12 * 16 + 2], (unsigned long)db[12 * 16 + 12]);

    /* 3. LAYOUT_RTL: logical (0,8,8,8) -> device x [8,16), y [8,16) = Green */
    SetMapMode(sdc, MM_TEXT);
    SetViewportOrgEx(sdc, 0, 0, NULL);
    SetLayout(sdc, LAYOUT_RTL);
    for (int i = 0; i < 16 * 16; i++) db[i] = 0x00112233u;
    ok = TransparentBlt(ddc, 0, 0, 8, 8, sdc, 0, 8, 8, 8, RGB(255, 0, 255));
    CHECK(ok, "TransparentBlt LAYOUT_RTL failed");
    CHECK((db[2 * 16 + 2] & 0xFFFFFFu) == 0x00FF00u,
          "TransparentBlt LAYOUT_RTL expected Green, got 0x%08lx", (unsigned long)db[2 * 16 + 2]);

    SelectObject(sdc, so); DeleteObject(sbmp); DeleteDC(sdc);
    SelectObject(ddc, do_); DeleteObject(dbmp); DeleteDC(ddc);
}

typedef struct {
    volatile LONG stop;
    volatile LONG ops;
    volatile LONG fails;
} gdi_worker_t;

static DWORD WINAPI lpf4_alloc_worker(LPVOID arg)
{
    gdi_worker_t *w = (gdi_worker_t *)arg;
    HDC dc = CreateCompatibleDC(NULL);
    DWORD *base_bits = NULL;
    HBITMAP base_dib = make_dib32(dc, 16, 16, &base_bits);
    HGDIOBJ old = SelectObject(dc, base_dib);

    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 1024;
    bi.bmiHeader.biHeight = -1024; /* 4 MiB */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 1024 * 1024 * 4 + 65536, NULL);
    int iter = 0;
    while (!InterlockedCompareExchange(&w->stop, 0, 0) && iter < 24) {
        void *bits = NULL;
        HBITMAP b1 = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, (iter & 1) ? sec : NULL, (iter & 1) ? 4 : 0);
        if (!b1 || !bits) InterlockedIncrement(&w->fails);
        else { ((DWORD *)bits)[0] = 0x12345678u; DeleteObject(b1); }

        HBITMAP b2 = CreateCompatibleBitmap(dc, 1024, 1024);
        if (!b2) InterlockedIncrement(&w->fails);
        else DeleteObject(b2);

        InterlockedIncrement(&w->ops);
        iter++;
    }
    if (sec) CloseHandle(sec);
    SelectObject(dc, old);
    DeleteObject(base_dib);
    DeleteDC(dc);
    return 0;
}

static void test_lpf4_dib_compat_bitmap(void)
{
    /* Edge cases: section mapping offsets, read-only mapping, SEC_RESERVE, DIB_PAL_COLORS, CreateCompatibleBitmap from DIB/mono */
    HDC mdc = CreateCompatibleDC(NULL);
    CHECK(mdc != NULL, "CreateCompatibleDC failed");

    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 32;
    bi.bmiHeader.biHeight = -32;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    /* Valid section with non-64K aligned offset (multiple of 4) */
    HANDLE sec_rw = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 128 * 1024, NULL);
    void *bits = NULL;
    HBITMAP h_sec = CreateDIBSection(mdc, &bi, DIB_RGB_COLORS, &bits, sec_rw, 65540);
    CHECK(h_sec != NULL && bits != NULL, "CreateDIBSection(sec_rw, 65540) failed: gle=%lu", (unsigned long)GetLastError());
    if (h_sec) {
        ((DWORD *)bits)[0] = 0xAABBCCDDu;
        DeleteObject(h_sec);
    }

    /* Unaligned offset (not multiple of 4) -> ERROR_INVALID_PARAMETER */
    SetLastError(0);
    HBITMAP h_bad_off = CreateDIBSection(mdc, &bi, DIB_RGB_COLORS, &bits, sec_rw, 2);
    CHECK(!h_bad_off && GetLastError() == ERROR_INVALID_PARAMETER, "CreateDIBSection(off=2) expected INVALID_PARAM");
    CloseHandle(sec_rw);

    /* Read-only mapping -> ERROR_INVALID_PARAMETER */
    HANDLE sec_ro = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READONLY, 0, 65536, NULL);
    SetLastError(0);
    HBITMAP h_ro = CreateDIBSection(mdc, &bi, DIB_RGB_COLORS, &bits, sec_ro, 0);
    CHECK(!h_ro && GetLastError() == ERROR_INVALID_PARAMETER, "CreateDIBSection(sec_ro) expected INVALID_PARAM, gle=%lu", (unsigned long)GetLastError());
    CloseHandle(sec_ro);

    /* SEC_RESERVE uncommitted mapping -> ERROR_INVALID_PARAMETER */
    HANDLE sec_res = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 65536, NULL);
    SetLastError(0);
    HBITMAP h_res = CreateDIBSection(mdc, &bi, DIB_RGB_COLORS, &bits, sec_res, 0);
    CHECK(!h_res && GetLastError() == ERROR_INVALID_PARAMETER, "CreateDIBSection(SEC_RESERVE) expected INVALID_PARAM, gle=%lu", (unsigned long)GetLastError());
    CloseHandle(sec_res);

    /* DIB_PAL_COLORS with valid vs invalid DC */
    struct { BITMAPINFOHEADER h; WORD idx[4]; } pbi;
    memset(&pbi, 0, sizeof pbi);
    pbi.h.biSize = sizeof(BITMAPINFOHEADER);
    pbi.h.biWidth = 8; pbi.h.biHeight = 8; pbi.h.biPlanes = 1; pbi.h.biBitCount = 8; pbi.h.biClrUsed = 4;
    pbi.idx[0] = 0; pbi.idx[1] = 1; pbi.idx[2] = 2; pbi.idx[3] = 3;
    SetLastError(0);
    CHECK(!CreateDIBSection(NULL, (BITMAPINFO *)&pbi, DIB_PAL_COLORS, &bits, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateDIBSection(DIB_PAL_COLORS, NULL dc) expected INVALID_PARAM");
    HBITMAP h_pal = CreateDIBSection(mdc, (BITMAPINFO *)&pbi, DIB_PAL_COLORS, &bits, NULL, 0);
    CHECK(h_pal != NULL && bits != NULL, "CreateDIBSection(DIB_PAL_COLORS, mdc) failed");

    /* CreateCompatibleBitmap from 8bpp DIB DC produces 8bpp DIB section; from default mono DC produces 1bpp DDB */
    HBITMAP h_mono = CreateCompatibleBitmap(mdc, 16, 16);
    BITMAP bm_info;
    CHECK(h_mono && GetObjectW(h_mono, sizeof bm_info, &bm_info) == sizeof bm_info && bm_info.bmBitsPixel == 1,
          "CreateCompatibleBitmap on mono DC expected 1bpp");
    if (h_mono) DeleteObject(h_mono);

    if (h_pal) {
        HGDIOBJ old = SelectObject(mdc, h_pal);
        HBITMAP h_compat_dib = CreateCompatibleBitmap(mdc, 16, 16);
        DIBSECTION ds;
        CHECK(h_compat_dib && GetObjectW(h_compat_dib, sizeof ds, &ds) == sizeof ds && ds.dsBm.bmBitsPixel == 8 && ds.dsBm.bmBits != NULL,
              "CreateCompatibleBitmap on 8bpp DIB DC expected 8bpp DIB");
        if (h_compat_dib) DeleteObject(h_compat_dib);
        SelectObject(mdc, old);
        DeleteObject(h_pal);
    }

    /* Concurrent heavy DIB/CompatibleBitmap creation alongside parallel GDI reader/blitter */
    gdi_worker_t w = { 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, lpf4_alloc_worker, &w, 0, NULL);
    CHECK(th != NULL, "CreateThread lpf4_alloc_worker failed");
    DWORD *b1 = NULL, *b2 = NULL;
    HDC d1 = CreateCompatibleDC(NULL), d2 = CreateCompatibleDC(NULL);
    HBITMAP hb1 = make_dib32(d1, 32, 32, &b1), hb2 = make_dib32(d2, 32, 32, &b2);
    HGDIOBJ o1 = SelectObject(d1, hb1), o2 = SelectObject(d2, hb2);
    b1[0] = 0x00123456u;
    int blts = 0;
    while (WaitForSingleObject(th, 0) == WAIT_TIMEOUT && blts < 50000) {
        BitBlt(d2, 0, 0, 32, 32, d1, 0, 0, SRCCOPY);
        blts++;
    }
    InterlockedExchange(&w.stop, 1);
    CHECK(WaitForSingleObject(th, 4000) == WAIT_OBJECT_0, "lpf4_alloc_worker timed out");
    CloseHandle(th);
    CHECK(w.fails == 0 && w.ops > 0 && blts > 0 && b2[0] == 0x00123456u,
          "LPF-4 concurrent check failed: fails=%ld ops=%ld blts=%d px=0x%08lx",
          w.fails, w.ops, blts, (unsigned long)b2[0]);

    SelectObject(d1, o1); DeleteObject(hb1); DeleteDC(d1);
    SelectObject(d2, o2); DeleteObject(hb2); DeleteDC(d2);
    DeleteDC(mdc);
}

typedef struct {
    HDC ddc, sdc;
    HBITMAP mask;
    volatile LONG stop;
    volatile LONG ops;
    volatile LONG fails;
} lpf11_worker_t;

static DWORD WINAPI lpf11_heavy_worker(LPVOID arg)
{
    lpf11_worker_t *w = (lpf11_worker_t *)arg;
    TRIVERTEX tv[2] = {
        { 0, 0, 0xFF00, 0x0000, 0x0000, 0xFF00 },
        { 512, 512, 0x0000, 0x0000, 0xFF00, 0xFF00 },
    };
    GRADIENT_RECT gr = { 0, 1 };
    for (int i = 0; i < 6 && !InterlockedCompareExchange(&w->stop, 0, 0); i++) {
        if (!MaskBlt(w->ddc, 0, 0, 512, 512, w->sdc, 0, 0, w->mask, 0, 0, MAKEROP4(SRCCOPY, PATCOPY)))
            InterlockedIncrement(&w->fails);
        if (!GdiGradientFill(w->ddc, tv, 2, &gr, 1, GRADIENT_FILL_RECT_H))
            InterlockedIncrement(&w->fails);
        InterlockedIncrement(&w->ops);
    }
    return 0;
}

static void test_lpf11_maskblt_gradientfill(void)
{
    /* 1. MaskBlt pixel accuracy on 32bpp DIB + non-argb 24bpp DIB + offset (mx, my) */
    HDC sdc = CreateCompatibleDC(NULL), ddc = CreateCompatibleDC(NULL);
    DWORD *sb = NULL, *db = NULL;
    HBITMAP sbmp = make_dib32(sdc, 16, 16, &sb);
    HBITMAP dbmp = make_dib32(ddc, 16, 16, &db);
    HGDIOBJ so = SelectObject(sdc, sbmp), do_ = SelectObject(ddc, dbmp);
    for (int i = 0; i < 16 * 16; i++) { sb[i] = 0x00FF0000u; db[i] = 0x0000FF00u; } /* src=Red, dst=Green */
    HBRUSH blue_br = CreateSolidBrush(RGB(0, 0, 255));
    HGDIOBJ obr = SelectObject(ddc, blue_br);

    /* 1bpp mask: 16x16, left 8 cols = 1 (0xFF -> fg=SRCCOPY=Red), right 8 cols = 0 (0x00 -> bg=PATCOPY=Blue) */
    BYTE mbits[16 * 2];
    for (int y = 0; y < 16; y++) { mbits[y * 2] = 0xFF; mbits[y * 2 + 1] = 0x00; }
    HBITMAP mask = CreateBitmap(16, 16, 1, 1, mbits);
    CHECK(mask != NULL, "CreateBitmap 1bpp mask failed");

    BOOL ok = MaskBlt(ddc, 0, 0, 16, 16, sdc, 0, 0, mask, 0, 0, MAKEROP4(SRCCOPY, PATCOPY));
    CHECK(ok, "MaskBlt 32bpp failed");
    CHECK((db[4 * 16 + 2] & 0xFFFFFFu) == 0xFF0000u && (db[4 * 16 + 10] & 0xFFFFFFu) == 0x0000FFu,
          "MaskBlt 32bpp pixels wrong: L=0x%08lx R=0x%08lx", (unsigned long)db[4 * 16 + 2], (unsigned long)db[4 * 16 + 10]);

    /* Non-argb 24bpp DIB destination for both MaskBlt and GdiGradientFill */
    BITMAPINFO bi24;
    memset(&bi24, 0, sizeof bi24);
    bi24.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi24.bmiHeader.biWidth = 16; bi24.bmiHeader.biHeight = -16;
    bi24.bmiHeader.biPlanes = 1; bi24.bmiHeader.biBitCount = 24; bi24.bmiHeader.biCompression = BI_RGB;
    BYTE *b24 = NULL;
    HDC d24 = CreateCompatibleDC(NULL);
    HBITMAP hb24 = CreateDIBSection(d24, &bi24, DIB_RGB_COLORS, (void **)&b24, NULL, 0);
    HGDIOBJ o24 = SelectObject(d24, hb24);
    HGDIOBJ o24b = SelectObject(d24, blue_br);
    ok = MaskBlt(d24, 0, 0, 16, 16, sdc, 0, 0, mask, 0, 0, MAKEROP4(SRCCOPY, PATCOPY));
    CHECK(ok, "MaskBlt 24bpp failed");
    /* 24bpp BGR: col 2 = Red (0,0,FF), col 10 = Blue (FF,0,0) */
    CHECK(b24[2 * 3 + 0] == 0 && b24[2 * 3 + 2] == 0xFF && b24[10 * 3 + 0] == 0xFF && b24[10 * 3 + 2] == 0,
          "MaskBlt 24bpp pixels wrong");

    /* 2. GdiGradientFill: horizontal rect, vertical rect, triangle, transformed DC (MM_ANISOTROPIC + world) */
    TRIVERTEX rtv[2] = {
        { 0, 0, 0xFF00, 0x0000, 0x0000, 0xFF00 },
        { 16, 16, 0x0000, 0xFF00, 0x0000, 0xFF00 },
    };
    GRADIENT_RECT gr = { 0, 1 };
    memset(db, 0, 16 * 16 * 4);
    ok = GdiGradientFill(ddc, rtv, 2, &gr, 1, GRADIENT_FILL_RECT_H);
    CHECK(ok, "GdiGradientFill RECT_H 32bpp failed");
    CHECK((db[0] & 0xFFFFFFu) == 0xFF0000u && ((db[15] >> 8) & 0xFFu) > 0xD0u && ((db[15] >> 16) & 0xFFu) < 0x20u,
          "GdiGradientFill RECT_H endpoints wrong: [0]=0x%08lx [15]=0x%08lx", (unsigned long)db[0], (unsigned long)db[15]);

    /* 24bpp GdiGradientFill vertical */
    ok = GdiGradientFill(d24, rtv, 2, &gr, 1, GRADIENT_FILL_RECT_V);
    CHECK(ok, "GdiGradientFill RECT_V 24bpp failed");
    CHECK(b24[0 * 48 + 2] == 0xFF && b24[15 * 48 + 1] > 0xD0, "GdiGradientFill RECT_V 24bpp wrong");

    /* Triangle with Y-up MM_ANISOTROPIC transform */
    SetMapMode(ddc, MM_ANISOTROPIC);
    SetWindowExtEx(ddc, 1, 1, NULL);
    SetViewportExtEx(ddc, 1, -1, NULL);
    SetViewportOrgEx(ddc, 0, 16, NULL);
    TRIVERTEX ttv[3] = {
        { 0, 0, 0x0000, 0x0000, 0xFF00, 0xFF00 },
        { 16, 0, 0x0000, 0x0000, 0xFF00, 0xFF00 },
        { 8, 16, 0x0000, 0x0000, 0xFF00, 0xFF00 },
    };
    GRADIENT_TRIANGLE gt = { 0, 1, 2 };
    memset(db, 0, 16 * 16 * 4);
    ok = GdiGradientFill(ddc, ttv, 3, &gt, 1, GRADIENT_FILL_TRIANGLE);
    CHECK(ok, "GdiGradientFill TRIANGLE Y-up failed");
    CHECK((db[12 * 16 + 8] & 0xFFFFFFu) == 0x0000FFu && (db[1 * 16 + 1] & 0xFFFFFFu) == 0x000000u,
          "GdiGradientFill TRIANGLE Y-up pixels wrong: in=0x%08lx out=0x%08lx",
          (unsigned long)db[12 * 16 + 8], (unsigned long)db[1 * 16 + 1]);

    /* 3. Concurrent heavy 512x512 MaskBlt + GradientFill alongside another thread's GDI ops */
    HDC hs = CreateCompatibleDC(NULL), hd = CreateCompatibleDC(NULL);
    DWORD *hsb = NULL, *hdb = NULL;
    HBITMAP hsbmp = make_dib32(hs, 512, 512, &hsb), hdbmp = make_dib32(hd, 512, 512, &hdb);
    HGDIOBJ hso = SelectObject(hs, hsbmp), hdo = SelectObject(hd, hdbmp);
    BYTE *hmbits = (BYTE *)calloc(512, 64);
    memset(hmbits, 0xAA, 512 * 64);
    HBITMAP hmask = CreateBitmap(512, 512, 1, 1, hmbits);
    free(hmbits);

    lpf11_worker_t w = { hd, hs, hmask, 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, lpf11_heavy_worker, &w, 0, NULL);
    CHECK(th != NULL, "CreateThread lpf11_heavy_worker failed");
    int parallel_ops = 0;
    while (WaitForSingleObject(th, 0) == WAIT_TIMEOUT && parallel_ops < 50000) {
        HBITMAP tb = CreateCompatibleBitmap(sdc, 16, 16);
        if (tb) DeleteObject(tb);
        parallel_ops++;
    }
    InterlockedExchange(&w.stop, 1);
    CHECK(WaitForSingleObject(th, 4000) == WAIT_OBJECT_0, "lpf11_heavy_worker timed out");
    CloseHandle(th);
    CHECK(w.fails == 0 && w.ops > 0, "LPF-11 concurrent worker fails=%ld ops=%ld", w.fails, w.ops);

    SelectObject(hs, hso); DeleteObject(hsbmp); DeleteDC(hs);
    SelectObject(hd, hdo); DeleteObject(hdbmp); DeleteDC(hd);
    DeleteObject(hmask);
    SelectObject(d24, o24b); SelectObject(d24, o24); DeleteObject(hb24); DeleteDC(d24);
    SelectObject(ddc, obr); DeleteObject(blue_br);
    DeleteObject(mask);
    SelectObject(sdc, so); DeleteObject(sbmp); DeleteDC(sdc);
    SelectObject(ddc, do_); DeleteObject(dbmp); DeleteDC(ddc);
}

/* =========================================================================
 * Subtest 3: DLS-7 (vulkan.cpp drain_nonblock suspend/terminate safety)
 * ========================================================================= */
typedef int (WINAPI *xp_test_fn)(HWND, int);

typedef struct {
    xp_test_fn xp;
    int res;
} vk_wait_ctx_t;

static DWORD WINAPI vk_acquire_worker(LPVOID arg)
{
    vk_wait_ctx_t *c = (vk_wait_ctx_t *)arg;
    c->res = c->xp((HWND)(uintptr_t)1, 8);
    return 0;
}

static void test_vk_dls7(void)
{
    HMODULE u32 = LoadLibraryW(L"user32.dll");
    xp_test_fn xp = u32 ? (xp_test_fn)(void *)GetProcAddress(u32, "TitaniaXpTest") : NULL;
    CHECK(xp != NULL, "TitaniaXpTest not exported (need TITANIA_TEST_HOOKS=1)");
    if (!xp) return;

    CHECK(xp((HWND)(uintptr_t)0, 8) == 0, "TitaniaXpTest(0, 8) create rswap failed");
    /* Set s->reading = true (case 5) so acquiring thread parks in drain_nonblock pthread_cond_wait */
    int rc5 = xp((HWND)(uintptr_t)5, 8);
    CHECK(rc5 == 0, "TitaniaXpTest(5, 8) set reading failed (%d)", rc5);
    if (rc5 != 0) {
        xp((HWND)(uintptr_t)3, 8);
        return;
    }

    vk_wait_ctx_t ctx1 = { xp, -999 };
    HANDLE th1 = CreateThread(NULL, 0, vk_acquire_worker, &ctx1, 0, NULL);
    CHECK(th1 != NULL, "CreateThread vk_acquire_worker failed");
    if (th1) {
        /* Wait until th1 has entered vkAcquireNextImageKHR (users >= 1) and parked in drain_nonblock */
        for (int i = 0; i < 100 && (xp((HWND)(uintptr_t)4, 8) & 0xFF) < 1; i++) Sleep(5);
        Sleep(25);
        CHECK((xp((HWND)(uintptr_t)4, 8) & 0xFF) >= 1, "worker did not enter vkAcquireNextImageKHR");

        /* Before DLS-7 fix, SuspendThread deadlocks forever because vk_nosuspend was held across pthread_cond_wait */
        ULONGLONG t0 = GetTickCount64();
        DWORD sc = SuspendThread(th1);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(sc == 0 && dt < 500, "SuspendThread while waiting in drain_nonblock failed/stalled: sc=%lu dt=%llu ms",
              (unsigned long)sc, (unsigned long long)dt);

        /* Release reading + send XP_RELEASE, then resume worker: it must acquire image 0 cleanly */
        CHECK(xp((HWND)(uintptr_t)6, 8) == 0, "TitaniaXpTest(6, 8) clear reading failed");
        CHECK(xp((HWND)(uintptr_t)2, 8) == 0, "TitaniaXpTest(2, 8) XP_RELEASE failed");
        DWORD rc = ResumeThread(th1);
        CHECK(rc == 1, "ResumeThread expected 1, got %lu", (unsigned long)rc);
        CHECK(WaitForSingleObject(th1, 3000) == WAIT_OBJECT_0, "vk_acquire_worker did not finish after resume");
        CHECK(ctx1.res == 0, "vk_acquire_worker expected image 0, got %d", ctx1.res);
        CloseHandle(th1);
    }

    /* Second check: TerminateThread on a waiter parked in drain_nonblock must not leave r->mu/r->reading wedged */
    CHECK(xp((HWND)(uintptr_t)5, 8) == 0, "TitaniaXpTest(5, 8) set reading #2 failed");
    vk_wait_ctx_t ctx2 = { xp, -999 };
    HANDLE th2 = CreateThread(NULL, 0, vk_acquire_worker, &ctx2, 0, NULL);
    CHECK(th2 != NULL, "CreateThread vk_acquire_worker #2 failed");
    if (th2) {
        for (int i = 0; i < 100 && (xp((HWND)(uintptr_t)4, 8) & 0xFF) < 1; i++) Sleep(5);
        Sleep(25);
        CHECK(TerminateThread(th2, 0x42), "TerminateThread on drain_nonblock waiter failed");
        CHECK(WaitForSingleObject(th2, 2000) == WAIT_OBJECT_0, "terminated waiter did not exit");
        CloseHandle(th2);
    }
    CHECK(xp((HWND)(uintptr_t)6, 8) == 0, "TitaniaXpTest(6, 8) clear reading #2 failed");

    /* A subsequent waiter must still acquire cleanly */
    CHECK(xp((HWND)(uintptr_t)2, 8) == 0, "TitaniaXpTest(2, 8) XP_RELEASE #2 failed");
    int res3 = xp((HWND)(uintptr_t)1, 8);
    CHECK(res3 == 0, "post-terminate acquire expected image 0, got %d", res3);

    CHECK(xp((HWND)(uintptr_t)3, 8) == 0, "TitaniaXpTest(3, 8) destroy rswap failed");
}

/* =========================================================================
 * Subtest 4: H7P-10 (xembed.cpp got_buf F_SEAL_SHRINK & bounds validation)
 * ========================================================================= */
typedef int64_t (WINAPI *xembed_test_fn)(HWND, int, int, uint64_t *);

static void test_xembed_h7p10(void)
{
    HMODULE u32 = LoadLibraryW(L"user32.dll");
    xembed_test_fn xt = u32 ? (xembed_test_fn)(void *)GetProcAddress(u32, "TitaniaXembedTest") : NULL;
    CHECK(xt != NULL, "TitaniaXembedTest not exported (need TITANIA_TEST_HOOKS=1)");
    if (!xt) return;

    uint64_t out[4] = { 0, 0, 0, 0 };
    int64_t mask = xt(NULL, -2, 13, out);
    CHECK(mask == 0x3F, "xembed got_buf seal/bounds test expected bitmask 0x3F, got 0x%llx", (unsigned long long)mask);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "all";
    if (!strcmp(mode, "d2d") || !strcmp(mode, "all")) test_d2d_h7p4();
    if (!strcmp(mode, "gdi") || !strcmp(mode, "all")) {
        test_h7p7_alphablend_yup_rtl();
        test_h7p8_transparentblt_yup_scale_rtl();
        test_lpf4_dib_compat_bitmap();
        test_lpf11_maskblt_gradientfill();
    }
    if (!strcmp(mode, "vk") || !strcmp(mode, "all")) test_vk_dls7();
    if (!strcmp(mode, "xembed") || !strcmp(mode, "all")) test_xembed_h7p10();

    if (g_fails != 0) {
        fprintf(stderr, "H7_GFX_D2D %s FAILED (%d/%d)\n", mode, g_fails, g_checks);
        return 1;
    }
    printf("H7_GFX_D2D %s OK (%d checks)\n", mode, g_checks);
    return 0;
}
