/* Regression tests for Bug Hunt 20 Slice 2 Display/Wayland/Vulkan/AMD/GDI P2 fixes (H20-S2-12..25). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
    } \
} while (0)

typedef HBITMAP (WINAPI *pCreateScaledCompatibleBitmap_t)(HDC, int, int, UINT);
typedef HBITMAP (WINAPI *pCreateDPIScaledDIBSection_t)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD, UINT);
typedef UINT    (WINAPI *pGetBitmapDpiScaleValue_t)(HBITMAP);
typedef HBITMAP (WINAPI *pCreateBitmapFromDxSurface_t)(HDC, UINT, UINT, DWORD, HANDLE);
typedef BOOL    (WINAPI *pGdiAddGlsRecord_t)(HDC, DWORD, const BYTE *, const RECT *);

/* H20-S2-23: DPI-scaled bitmap/DIB & DX-surface bitmap dimensions > 32768 (up to GDI's 0x7FFFFFF / core 65535). */
static void test_gdi_dpi_large_dims(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    CHECK(gdi != NULL, "GetModuleHandleA(gdi32.dll)");
    if (!gdi) return;

    pCreateScaledCompatibleBitmap_t fnScaled =
        (pCreateScaledCompatibleBitmap_t)GetProcAddress(gdi, "CreateScaledCompatibleBitmap");
    pCreateDPIScaledDIBSection_t fnDpiDib =
        (pCreateDPIScaledDIBSection_t)GetProcAddress(gdi, "CreateDPIScaledDIBSection");
    pGetBitmapDpiScaleValue_t fnGetDpi =
        (pGetBitmapDpiScaleValue_t)GetProcAddress(gdi, "GetBitmapDpiScaleValue");
    pCreateBitmapFromDxSurface_t fnDxBm =
        (pCreateBitmapFromDxSurface_t)GetProcAddress(gdi, "CreateBitmapFromDxSurface");
    CHECK(fnScaled && fnDpiDib && fnGetDpi && fnDxBm, "gdi32 DPI/DX exports present");
    if (!fnScaled || !fnDpiDib || !fnGetDpi || !fnDxBm) return;

    HDC memdc = CreateCompatibleDC(NULL);
    CHECK(memdc != NULL, "CreateCompatibleDC");
    if (!memdc) return;

    /* 1. CreateScaledCompatibleBitmap: 20000 * 2 = 40000 (> 32768) */
    HBITMAP hbm = fnScaled(memdc, 20000, 2, 2);
    CHECK(hbm != NULL, "CreateScaledCompatibleBitmap 20000x2 @2x (>32768)");
    if (hbm) {
        BITMAP bm;
        memset(&bm, 0, sizeof bm);
        CHECK(GetObjectW(hbm, sizeof bm, &bm) == (int)sizeof bm && bm.bmWidth == 40000 && bm.bmHeight == 4,
              "CreateScaledCompatibleBitmap dims 40000x4 (got %ldx%ld)", (long)bm.bmWidth, (long)bm.bmHeight);
        CHECK(fnGetDpi(hbm) == 2u, "GetBitmapDpiScaleValue == 2");
        DeleteObject(hbm);
    }

    /* Tall strip: 2 * 2 x 20000 * 2 = 4 x 40000 */
    HBITMAP hbm_tall = fnScaled(memdc, 2, 20000, 2);
    CHECK(hbm_tall != NULL, "CreateScaledCompatibleBitmap 2x20000 @2x (>32768)");
    if (hbm_tall) {
        BITMAP bm;
        memset(&bm, 0, sizeof bm);
        CHECK(GetObjectW(hbm_tall, sizeof bm, &bm) == (int)sizeof bm && bm.bmWidth == 4 && bm.bmHeight == 40000,
              "CreateScaledCompatibleBitmap tall dims 4x40000");
        DeleteObject(hbm_tall);
    }

    /* Exceeding GDI's 0x7FFFFFF limit must still fail with ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(fnScaled(memdc, 0x4000001, 1, 2) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateScaledCompatibleBitmap >0x7FFFFFF rejected");

    /* 2. CreateDPIScaledDIBSection (BITMAPINFOHEADER): 20000 * 2 = 40000 (> 32768) */
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 20000;
    bmi.bmiHeader.biHeight = -2;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP dib = fnDpiDib(memdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0, 2);
    CHECK(dib != NULL && bits != NULL, "CreateDPIScaledDIBSection 20000x-2 @2x (>32768)");
    if (dib) {
        BITMAP bm;
        memset(&bm, 0, sizeof bm);
        CHECK(GetObjectW(dib, sizeof bm, &bm) == (int)sizeof bm && bm.bmWidth == 40000 && bm.bmHeight == 4,
              "CreateDPIScaledDIBSection dims 40000x4 (got %ldx%ld)", (long)bm.bmWidth, (long)bm.bmHeight);
        CHECK(fnGetDpi(dib) == 2u, "CreateDPIScaledDIBSection scale == 2");
        DeleteObject(dib);
    }

    /* 3. CreateDPIScaledDIBSection (BITMAPCOREHEADER): 40000 <= 65535 allowed, 80000 > 65535 rejected */
    BITMAPCOREHEADER core;
    memset(&core, 0, sizeof core);
    core.bcSize = sizeof(BITMAPCOREHEADER);
    core.bcWidth = 20000;
    core.bcHeight = 2;
    core.bcPlanes = 1;
    core.bcBitCount = 24;
    bits = NULL;
    HBITMAP dib_core = fnDpiDib(memdc, (const BITMAPINFO *)&core, DIB_RGB_COLORS, &bits, NULL, 0, 2);
    CHECK(dib_core != NULL && bits != NULL, "CreateDPIScaledDIBSection core 20000x2 @2x (40000 <= 65535)");
    if (dib_core) {
        BITMAP bm;
        memset(&bm, 0, sizeof bm);
        CHECK(GetObjectW(dib_core, sizeof bm, &bm) == (int)sizeof bm && bm.bmWidth == 40000 && bm.bmHeight == 4,
              "CreateDPIScaledDIBSection core dims 40000x4");
        DeleteObject(dib_core);
    }
    core.bcWidth = 40000; /* 40000 * 2 = 80000 > 65535 (WORD wire limit) */
    SetLastError(0);
    CHECK(fnDpiDib(memdc, (const BITMAPINFO *)&core, DIB_RGB_COLORS, &bits, NULL, 0, 2) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateDPIScaledDIBSection core >65535 rejected");

    /* 4. CreateBitmapFromDxSurface: 40000x2 (> 32768) allowed, > 0x7FFFFFF rejected */
    HBITMAP dxbm = fnDxBm(memdc, 40000u, 2u, 87u, NULL);
    CHECK(dxbm != NULL, "CreateBitmapFromDxSurface 40000x2 (>32768)");
    if (dxbm) {
        BITMAP bm;
        memset(&bm, 0, sizeof bm);
        CHECK(GetObjectW(dxbm, sizeof bm, &bm) == (int)sizeof bm && bm.bmWidth == 40000 && bm.bmHeight == 2,
              "CreateBitmapFromDxSurface dims 40000x2");
        DeleteObject(dxbm);
    }
    SetLastError(0);
    CHECK(fnDxBm(memdc, 0x8000000u, 1u, 87u, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateBitmapFromDxSurface >0x7FFFFFF rejected");

    DeleteDC(memdc);
}

/* H20-S2-24: CreatePolyPolygonRgn beyond artificial MAX_POLY_RGN_VERTS (1 << 22 = 4,194,304). */
static void test_gdi_poly_rgn_uncapped(void)
{
    const int nverts = (1 << 22) + 4; /* 4,194,308 > old 4,194,304 cap */
    POINT *pts = (POINT *)VirtualAlloc(NULL, (size_t)nverts * sizeof(POINT), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pts != NULL, "VirtualAlloc %d POINTs", nverts);
    if (!pts) return;

    /* Top edge has nverts-2 collinear horizontal vertices at y=0 (skipped in rasterize_poly),
     * then bottom-right (100,10) and bottom-left (0,10), forming rectangle [0,0,100,10]. */
    pts[0].x = 0; pts[0].y = 0;
    for (int i = 1; i < nverts - 2; i++) {
        pts[i].x = 100;
        pts[i].y = 0;
    }
    pts[nverts - 2].x = 100; pts[nverts - 2].y = 10;
    pts[nverts - 1].x = 0;   pts[nverts - 1].y = 10;

    INT counts[1] = { nverts };
    HRGN rgn = CreatePolyPolygonRgn(pts, counts, 1, ALTERNATE);
    CHECK(rgn != NULL, "CreatePolyPolygonRgn with %d vertices (> 2^22) succeeds", nverts);
    if (rgn) {
        RECT box;
        memset(&box, 0, sizeof box);
        int rtype = GetRgnBox(rgn, &box);
        CHECK(rtype == SIMPLEREGION && box.left == 0 && box.top == 0 && box.right == 100 && box.bottom == 10,
              "CreatePolyPolygonRgn box {0,0,100,10} (got type=%d {%ld,%ld,%ld,%ld})",
              rtype, (long)box.left, (long)box.top, (long)box.right, (long)box.bottom);
        DeleteObject(rgn);
    }

    /* Validation checks still enforced */
    INT bad_cnt[2] = { 3, -1 };
    SetLastError(0);
    CHECK(CreatePolyPolygonRgn(pts, bad_cnt, 2, ALTERNATE) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreatePolyPolygonRgn negative count rejected");
    INT tiny_cnt[1] = { 1 };
    SetLastError(0);
    CHECK(CreatePolyPolygonRgn(pts, tiny_cnt, 1, ALTERNATE) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreatePolyPolygonRgn total<2 rejected");
    SetLastError(0);
    CHECK(CreatePolyPolygonRgn(pts, counts, 0, ALTERNATE) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreatePolyPolygonRgn n==0 rejected");

    VirtualFree(pts, 0, MEM_RELEASE);
}

/* H20-S2-25: GdiAddGlsRecord multi-chunk (> 2048 B) payload + small-stack thread safety. */
typedef struct {
    pGdiAddGlsRecord_t fn;
    BOOL ok_large;
    BOOL ok_zero;
    BOOL ok_noacc;
} gls_thread_ctx;

static DWORD WINAPI gls_small_stack_worker(LPVOID arg)
{
    gls_thread_ctx *ctx = (gls_thread_ctx *)arg;
    HDC hdc = CreateCompatibleDC(NULL);
    if (!hdc) return 1;

    /* 9000 bytes exercises 5 iterations of the 2048-byte copy loop (4 full + 808 B tail) */
    BYTE *payload = (BYTE *)HeapAlloc(GetProcessHeap(), 0, 9000);
    if (payload) {
        for (int i = 0; i < 9000; i++) payload[i] = (BYTE)(i & 0xFF);
        RECT rc = { 10, 20, 110, 220 };
        ctx->ok_large = ctx->fn(hdc, 9000, payload, &rc);
        HeapFree(GetProcessHeap(), 0, payload);
    }
    ctx->ok_zero = ctx->fn(hdc, 0, NULL, NULL);

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (noacc) {
        SetLastError(0);
        ctx->ok_noacc = (ctx->fn(hdc, 64, (const BYTE *)noacc, NULL) == FALSE);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
    DeleteDC(hdc);
    return 0;
}

static void test_gdi_gls_record_small_stack(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    pGdiAddGlsRecord_t fn = gdi ? (pGdiAddGlsRecord_t)GetProcAddress(gdi, "GdiAddGlsRecord") : NULL;
    CHECK(fn != NULL, "GdiAddGlsRecord export present");
    if (!fn) return;

    gls_thread_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.fn = fn;
    HANDLE th = CreateThread(NULL, 8192, gls_small_stack_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread small-stack GLS worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "GLS small-stack worker completed");
        CloseHandle(th);
        CHECK(ctx.ok_large == TRUE, "GdiAddGlsRecord 9000B payload succeeded");
        CHECK(ctx.ok_zero == TRUE, "GdiAddGlsRecord cb=0 succeeded");
        CHECK(ctx.ok_noacc == TRUE, "GdiAddGlsRecord PAGE_NOACCESS rejected");
    }
}

/* H20-S2-12/13/14/15: DisplayConfig HDR/WCG override + adapter/vblank smoke on tight stack. */
static void test_display_and_vblank_smoke(void)
{
    UINT32 np = 0, nm = 0;
    LONG rc = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm);
    CHECK(rc == ERROR_SUCCESS && np >= 1 && nm >= 2,
          "GetDisplayConfigBufferSizes rc=%ld np=%u nm=%u", (long)rc, np, nm);
    if (rc == ERROR_SUCCESS && np >= 1 && nm >= 2) {
        DISPLAYCONFIG_PATH_INFO *pi = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof(*pi));
        DISPLAYCONFIG_MODE_INFO *mi = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof(*mi));
        if (pi && mi) {
            rc = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL);
            CHECK(rc == ERROR_SUCCESS && np >= 1, "QueryDisplayConfig rc=%ld", (long)rc);
            if (rc == ERROR_SUCCESS && np >= 1) {
                DISPLAYCONFIG_GET_ADVANCED_COLOR_INFO ci;
                memset(&ci, 0, sizeof ci);
                ci.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_ADVANCED_COLOR_INFO;
                ci.header.size = sizeof ci;
                ci.header.adapterId = pi[0].targetInfo.adapterId;
                ci.header.id = pi[0].targetInfo.id;
                rc = DisplayConfigGetDeviceInfo(&ci.header);
                CHECK(rc == ERROR_SUCCESS && ci.bitsPerColorChannel >= 8,
                      "DisplayConfigGetDeviceInfo(GET_ADVANCED_COLOR_INFO) rc=%ld bpc=%u",
                      (long)rc, ci.bitsPerColorChannel);

                /* Toggle advanced color state and restore (exercises dynamic hdr_mode_override) */
                DISPLAYCONFIG_SET_ADVANCED_COLOR_STATE st;
                memset(&st, 0, sizeof st);
                st.header.type = DISPLAYCONFIG_DEVICE_INFO_SET_ADVANCED_COLOR_STATE;
                st.header.size = sizeof st;
                st.header.adapterId = pi[0].targetInfo.adapterId;
                st.header.id = pi[0].targetInfo.id;
                st.enableAdvancedColor = 0;
                LONG set_rc = DisplayConfigSetDeviceInfo(&st.header);
                CHECK(set_rc == ERROR_SUCCESS || set_rc == ERROR_NOT_SUPPORTED || set_rc == ERROR_GEN_FAILURE,
                      "DisplayConfigSetDeviceInfo(SET_ADVANCED_COLOR_STATE) rc=%ld", (long)set_rc);
            }
        }
        free(pi);
        free(mi);
    }

    /* Smoke DwmGetCompositionTimingInfo (exercises vblank dynamic slot pool) */
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    if (dwm) {
        typedef HRESULT (WINAPI *pDwmGetCompTiming_t)(HWND, void *);
        pDwmGetCompTiming_t fn = (pDwmGetCompTiming_t)GetProcAddress(dwm, "DwmGetCompositionTimingInfo");
        if (fn) {
            uint8_t ti[292];
            memset(ti, 0, sizeof ti);
            DWORD cb = 292;
            memcpy(ti, &cb, sizeof cb);
            HRESULT hr = fn(NULL, ti);
            CHECK(SUCCEEDED(hr), "DwmGetCompositionTimingInfo hr=0x%08lx", (unsigned long)hr);
        }
        FreeLibrary(dwm);
    }
}

/* H20-S2-21: ADL dynamic display enumeration smoke (when AMD GPU / atiadlxx is present). */
typedef void *(WINAPI *adl_malloc_cb_t)(int);
static void *WINAPI test_adl_malloc(int sz) { return malloc((size_t)(sz > 0 ? sz : 1)); }

static void test_amd_adl_smoke(void)
{
    HMODULE adl = LoadLibraryA("atiadlxx.dll");
    if (!adl) return; /* absent on non-AMD or sandboxed headless runs */
    typedef int (__cdecl *pAdl2Create_t)(adl_malloc_cb_t, int, void **);
    typedef int (__cdecl *pAdl2NumAdapters_t)(void *, int *);
    typedef int (__cdecl *pAdl2Destroy_t)(void *);
    pAdl2Create_t fnCreate = (pAdl2Create_t)GetProcAddress(adl, "ADL2_Main_Control_Create");
    pAdl2NumAdapters_t fnNum = (pAdl2NumAdapters_t)GetProcAddress(adl, "ADL2_Adapter_NumberOfAdapters_Get");
    pAdl2Destroy_t fnDestroy = (pAdl2Destroy_t)GetProcAddress(adl, "ADL2_Main_Control_Destroy");
    if (fnCreate && fnNum && fnDestroy) {
        void *ctx = NULL;
        int r = fnCreate(test_adl_malloc, 1, &ctx);
        CHECK(r == 0 && ctx != NULL, "ADL2_Main_Control_Create rc=%d", r);
        if (r == 0 && ctx) {
            int n = -1;
            CHECK(fnNum(ctx, &n) == 0 && n >= 0, "ADL2_Adapter_NumberOfAdapters_Get n=%d", n);
            CHECK(fnDestroy(ctx) == 0, "ADL2_Main_Control_Destroy");
        }
    }
    FreeLibrary(adl);
}

/* H20-S2-26: gdi_text.cpp small-stack thread safety (sfnt_to_guest 2 KiB chunking, text_out, add_faces .fot). */
typedef struct {
    BOOL ok_sfnt;
    BOOL ok_text;
    BOOL ok_fot;
} gdi_text_stack_ctx;

static DWORD WINAPI gdi_text_small_stack_worker(LPVOID arg)
{
    gdi_text_stack_ctx *ctx = (gdi_text_stack_ctx *)arg;
    HDC hdc = CreateCompatibleDC(NULL);
    if (!hdc) return 1;
    HBITMAP bm = CreateCompatibleBitmap(hdc, 128, 32);
    HGDIOBJ old_bm = bm ? SelectObject(hdc, bm) : NULL;
    HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, OUT_TT_ONLY_PRECIS, CLIP_DEFAULT_PRECIS,
                           DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Arial");
    HGDIOBJ old_f = hf ? SelectObject(hdc, hf) : NULL;

    /* Exercise sfnt_to_guest across multiple 2048-byte chunks (> 4096 B) and verify byte match vs partial read */
    DWORD total = GetFontData(hdc, 0, 0, NULL, 0);
    if (total != GDI_ERROR && total > 5000) {
        DWORD sz = 5000;
        BYTE *a = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sz);
        BYTE *b = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sz);
        if (a && b) {
            DWORD r1 = GetFontData(hdc, 0, 0, a, sz);
            DWORD r2 = GetFontData(hdc, 0, 0, b, 1500);
            DWORD r3 = GetFontData(hdc, 0, 1500, b + 1500, sz - 1500);
            ctx->ok_sfnt = (r1 == sz && r2 == 1500 && r3 == sz - 1500 && memcmp(a, b, sz) == 0);
        }
        if (a) HeapFree(GetProcessHeap(), 0, a);
        if (b) HeapFree(GetProcessHeap(), 0, b);
    }

    /* Exercise text_out with explicit dx array on tight stack */
    static const WCHAR msg[] = L"H20-S2-26 tight stack text";
    INT dx[32];
    for (int i = 0; i < 32; i++) dx[i] = 8;
    ctx->ok_text = ExtTextOutW(hdc, 2, 2, 0, NULL, msg, (UINT)(sizeof(msg) / sizeof(msg[0]) - 1), dx);

    /* Exercise add_faces .fot header path (heap-allocated target buffer) */
    WCHAR tmp_dir[MAX_PATH], fot_path[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"fot", 0, fot_path)) {
        HANDLE f = CreateFileW(fot_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            BYTE hdr[64];
            memset(hdr, 0, sizeof hdr);
            hdr[0] = 'M'; hdr[1] = 'Z'; hdr[4] = 'F'; hdr[5] = 'O'; hdr[6] = 'T'; hdr[7] = 0;
            const char tgt[] = "C:\\__no_such_h20_s2_26_font__.ttf";
            DWORD wr = 0;
            WriteFile(f, hdr, sizeof hdr, &wr, NULL);
            WriteFile(f, tgt, sizeof tgt, &wr, NULL);
            CloseHandle(f);
            ctx->ok_fot = (AddFontResourceExW(fot_path, FR_PRIVATE, NULL) == 0);
        }
        DeleteFileW(fot_path);
    }

    if (old_f) SelectObject(hdc, old_f);
    if (hf) DeleteObject(hf);
    if (old_bm) SelectObject(hdc, old_bm);
    if (bm) DeleteObject(bm);
    DeleteDC(hdc);
    return 0;
}

static void test_gdi_text_small_stack(void)
{
    gdi_text_stack_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    HANDLE th = CreateThread(NULL, 8192, gdi_text_small_stack_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread small-stack gdi_text worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "gdi_text small-stack worker completed");
        CloseHandle(th);
        CHECK(ctx.ok_sfnt == TRUE, "GetFontData 5000B multi-chunk match on small stack");
        CHECK(ctx.ok_text == TRUE, "ExtTextOutW on small stack succeeded");
        CHECK(ctx.ok_fot == TRUE, "AddFontResourceExW .fot path on small stack completed");
    }
}

int main(void)
{
    test_gdi_dpi_large_dims();
    test_gdi_poly_rgn_uncapped();
    test_gdi_gls_record_small_stack();
    test_gdi_text_small_stack();
    test_display_and_vblank_smoke();
    test_amd_adl_smoke();
    if (g_fail) {
        fprintf(stderr, "TEST_H20_S2_WL_DISP_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H20_S2_WL_DISP_1440 OK (%d checks)\n", g_pass);
    return 0;
}
