/*
 * Hunt-12 Wave 2D regression tests (H12G-4, H12G-14, H12G-15, H12G-20, H12G-21, H12G-22, H12G-25):
 *   1. H12G-4  (src/win32u_ext.cpp): NtUserInitializeClientPfnArrays off-lock copy (concurrent
 *              VirtualProtect PAGE_NOACCESS toggle must not fault inside w32_state_lock).
 *   2. H12G-14 (src/gdi_ddi_local_ext.cpp): EngMultiByteToWideChar byte count & -1 on failure,
 *              EngWideCharToMultiByte src_bytes == -1 & -1 on failure, EngMultiByteToUnicodeN /
 *              EngUnicodeToMultiByteN ULONG > INT_MAX handling & truncation.
 *   3. H12G-15 (src/win32u_ext.cpp): NtGdiPolyPolyDraw host counts[] snapshot (concurrent
 *              counts[] mutation race vs guard page) + bounded/fallible allocs in
 *              NtGdiAddFontResourceW / NtGdiRemoveFontResourceW / NtGdiCreateDIBBrush.
 *   4. H12G-20 (src/d2d1_effect_render.cpp): effect_snapshot (new (std::nothrow)) & EffectPool
 *              64-bit byte accounting / draw round-trip.
 *   5. H12G-21 (src/win32u_ext.cpp): NtUserGetClassInfoEx populates *menu_name (string, int ID,
 *              NULL) for both Unicode and ANSI queries.
 *   6. H12G-22 (src/gdi_ddi_local_ext.cpp): eng_alloc_handle collision-free across >65,536
 *              allocations (pinned EngCreateDeviceSurface & EngCreatePalette survive wraparound).
 *   7. H12G-25 (src/gdiplus_region.cpp): pthread_once initialization of rgn_api() under
 *              concurrent GdipGetRegionHRgn / GdipCreateRegionHrgn startup race.
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
typedef struct ID2D1Image ID2D1Image;
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
static int g_pass = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} W32_US;

static W32_US make_us(WCHAR *s)
{
    W32_US u;
    size_t n = wcslen(s);
    u.Length = (USHORT)(n * sizeof(WCHAR));
    u.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u.Buffer = s;
    return u;
}

/* ---- H12G-4: NtUserInitializeClientPfnArrays off-lock copy ---- */
typedef struct {
    void *page;
    volatile LONG stop;
} PfnToggleCtx;

static DWORD WINAPI pfn_toggle_thread(void *arg)
{
    PfnToggleCtx *ctx = (PfnToggleCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    }
    return 0;
}

static void test_h12g4_client_pfn(HMODULE w32)
{
    typedef LONG (WINAPI *init_pfn_t)(const uint64_t *, const uint64_t *, const uint64_t *, HINSTANCE);
    init_pfn_t pInit = (init_pfn_t)(void *)GetProcAddress(w32, "NtUserInitializeClientPfnArrays");
    CHECK(pInit != NULL, "NtUserInitializeClientPfnArrays missing");
    if (!pInit) return;

    uint64_t a[17], w[17], wk[11];
    memset(a, 0x11, sizeof a);
    memset(w, 0x22, sizeof w);
    memset(wk, 0x33, sizeof wk);
    CHECK(pInit(a, w, wk, GetModuleHandleW(NULL)) == 0, "valid NtUserInitializeClientPfnArrays failed");
    CHECK(pInit(NULL, NULL, NULL, NULL) == 0, "NULL NtUserInitializeClientPfnArrays failed");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(page != NULL, "VirtualAlloc failed");
    if (!page) return;
    CHECK((DWORD)pInit((const uint64_t *)page, NULL, NULL, NULL) == 0xC0000005u,
          "NOACCESS client_procsA should return STATUS_ACCESS_VIOLATION");

    DWORD oldp = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
    memset(page, 0x55, 512);

    PfnToggleCtx ctx = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, pfn_toggle_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    int ok_cnt = 0, av_cnt = 0, bad_cnt = 0;
    for (int i = 0; i < 3000; i++) {
        DWORD st = (DWORD)pInit((const uint64_t *)page,
                                (const uint64_t *)((BYTE *)page + 136),
                                (const uint64_t *)((BYTE *)page + 272),
                                GetModuleHandleW(NULL));
        if (st == 0) ok_cnt++;
        else if (st == 0xC0000005u) av_cnt++;
        else bad_cnt++;
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    VirtualFree(page, 0, MEM_RELEASE);
    CHECK(bad_cnt == 0 && (ok_cnt + av_cnt) == 3000,
          "H12G-4 race: ok=%d av=%d bad=%d", ok_cnt, av_cnt, bad_cnt);
}

/* ---- H12G-14: Eng* string conversion DDIs ---- */
static void test_h12g14_eng_str(HMODULE gdi)
{
    typedef INT (WINAPI *mb2wc_t)(UINT, WCHAR *, INT, const char *, INT);
    typedef INT (WINAPI *wc2mb_t)(UINT, const WCHAR *, INT, char *, INT);
    typedef void (WINAPI *mb2un_t)(WCHAR *, ULONG, ULONG *, const char *, ULONG);
    typedef void (WINAPI *un2mb_t)(char *, ULONG, ULONG *, const WCHAR *, ULONG);

    mb2wc_t pMb2Wc = (mb2wc_t)(void *)GetProcAddress(gdi, "EngMultiByteToWideChar");
    wc2mb_t pWc2Mb = (wc2mb_t)(void *)GetProcAddress(gdi, "EngWideCharToMultiByte");
    mb2un_t pMb2Un = (mb2un_t)(void *)GetProcAddress(gdi, "EngMultiByteToUnicodeN");
    un2mb_t pUn2Mb = (un2mb_t)(void *)GetProcAddress(gdi, "EngUnicodeToMultiByteN");
    CHECK(pMb2Wc && pWc2Mb && pMb2Un && pUn2Mb, "Eng* string exports missing");
    if (!pMb2Wc || !pWc2Mb || !pMb2Un || !pUn2Mb) return;

    /* EngMultiByteToWideChar: returns BYTE count, -1 on failure */
    WCHAR wbuf[32];
    memset(wbuf, 0xCC, sizeof wbuf);
    INT n = pMb2Wc(CP_ACP, wbuf, (INT)sizeof wbuf, "hello", 5);
    CHECK(n == 10 && memcmp(wbuf, L"hello", 10) == 0,
          "EngMultiByteToWideChar('hello', 5) got %d (want 10 bytes)", n);

    n = pMb2Wc(CP_ACP, NULL, 0, "hello", 5);
    CHECK(n == 10, "EngMultiByteToWideChar size query ('hello', 5) got %d (want 10)", n);

    n = pMb2Wc(CP_ACP, NULL, 0, "hello", -1);
    CHECK(n == 12, "EngMultiByteToWideChar size query ('hello', -1) got %d (want 12)", n);

    memset(wbuf, 0xCC, sizeof wbuf);
    n = pMb2Wc(CP_ACP, wbuf, (INT)sizeof wbuf, "hello", -1);
    CHECK(n == 12 && wcscmp(wbuf, L"hello") == 0,
          "EngMultiByteToWideChar('hello', -1) got %d (want 12)", n);

    CHECK(pMb2Wc(0x12345678u, wbuf, (INT)sizeof wbuf, "hello", 5) == -1,
          "EngMultiByteToWideChar invalid CP must return -1");
    CHECK(pMb2Wc(CP_ACP, wbuf, 1, "hello", 5) == -1,
          "EngMultiByteToWideChar 1-byte dst must return -1 (not size query)");
    CHECK(pMb2Wc(CP_ACP, wbuf, -1, "hello", 5) == -1,
          "EngMultiByteToWideChar negative dst_bytes must return -1");
    CHECK(pMb2Wc(CP_ACP, NULL, 10, "hello", 5) == -1,
          "EngMultiByteToWideChar NULL dst with dst_bytes>0 must return -1");
    CHECK(pMb2Wc(CP_ACP, wbuf, (INT)sizeof wbuf, NULL, 5) == -1,
          "EngMultiByteToWideChar NULL src must return -1");
    CHECK(pMb2Wc(CP_ACP, wbuf, (INT)sizeof wbuf, "hello", -2) == -1,
          "EngMultiByteToWideChar src_bytes=-2 must return -1");

    /* EngWideCharToMultiByte: handles src_bytes == -1, returns -1 on failure */
    char abuf[32];
    memset(abuf, 0xCC, sizeof abuf);
    n = pWc2Mb(CP_ACP, L"hello", -1, abuf, (INT)sizeof abuf);
    CHECK(n == 6 && strcmp(abuf, "hello") == 0,
          "EngWideCharToMultiByte(L'hello', -1) got %d (want 6)", n);

    n = pWc2Mb(CP_ACP, L"hello", -1, NULL, 0);
    CHECK(n == 6, "EngWideCharToMultiByte size query (-1) got %d (want 6)", n);

    memset(abuf, 0xCC, sizeof abuf);
    n = pWc2Mb(CP_ACP, L"hello", 10, abuf, (INT)sizeof abuf);
    CHECK(n == 5 && memcmp(abuf, "hello", 5) == 0,
          "EngWideCharToMultiByte(L'hello', 10) got %d (want 5)", n);

    CHECK(pWc2Mb(0x12345678u, L"hello", 10, abuf, (INT)sizeof abuf) == -1,
          "EngWideCharToMultiByte invalid CP must return -1");
    CHECK(pWc2Mb(CP_ACP, L"hello", -2, abuf, (INT)sizeof abuf) == -1,
          "EngWideCharToMultiByte src_bytes=-2 must return -1");
    CHECK(pWc2Mb(CP_ACP, L"hello", 10, abuf, -1) == -1,
          "EngWideCharToMultiByte dst_bytes=-1 must return -1");
    CHECK(pWc2Mb(CP_ACP, NULL, 10, abuf, (INT)sizeof abuf) == -1,
          "EngWideCharToMultiByte NULL src must return -1");

    /* EngMultiByteToUnicodeN / EngUnicodeToMultiByteN: ULONG > INT_MAX safety + truncation */
    ULONG out_b = 0xDEADBEEFu;
    memset(wbuf, 0, sizeof wbuf);
    pMb2Un(wbuf, (ULONG)sizeof wbuf, &out_b, "hello", 0xFFFFFFFFu);
    CHECK(out_b == 0, "EngMultiByteToUnicodeN(src_bytes=0xFFFFFFFF) must not treat as -1 (got %lu)", out_b);

    out_b = 0;
    memset(wbuf, 0, sizeof wbuf);
    pMb2Un(wbuf, 6, &out_b, "hello", 5);
    CHECK(out_b == 6 && memcmp(wbuf, L"hel", 6) == 0,
          "EngMultiByteToUnicodeN truncation got %lu", out_b);

    out_b = 0xDEADBEEFu;
    memset(abuf, 0, sizeof abuf);
    pUn2Mb(abuf, (ULONG)sizeof abuf, &out_b, L"hello", 0xFFFFFFFFu);
    CHECK(out_b == 0, "EngUnicodeToMultiByteN(src_bytes=0xFFFFFFFF) must fail safely (got %lu)", out_b);

    out_b = 0;
    memset(abuf, 0, sizeof abuf);
    pUn2Mb(abuf, 0xFFFFFFFFu, &out_b, L"hello", 10);
    CHECK(out_b == 5 && memcmp(abuf, "hello", 5) == 0,
          "EngUnicodeToMultiByteN(max_bytes=0xFFFFFFFF) got %lu", out_b);
}

/* ---- H12G-15: NtGdiPolyPolyDraw counts[] TOCTOU + bounded font/DIB allocs ---- */
typedef struct {
    volatile ULONG *counts;
    volatile LONG stop;
} PolyRaceCtx;

static DWORD WINAPI poly_counts_racer(void *arg)
{
    PolyRaceCtx *ctx = (PolyRaceCtx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ctx->counts[0] = 3;
        ctx->counts[0] = 0x00100000u;
    }
    return 0;
}

static void test_h12g15_polypoly_and_allocs(HMODULE w32)
{
    typedef ULONG (WINAPI *ppd_t)(HDC, const POINT *, const ULONG *, DWORD, UINT);
    typedef INT (WINAPI *afr_t)(const WCHAR *, ULONG, ULONG, DWORD, DWORD, void *);
    typedef BOOL (WINAPI *rfr_t)(const WCHAR *, ULONG, ULONG, DWORD, DWORD, void *);
    typedef HBRUSH (WINAPI *cdb_t)(const void *, UINT, UINT, BOOL, BOOL, const void *);
    typedef BOOL (WINAPI *icm_t)(HDC, HBRUSH, void *, void *, ULONG *, UINT *, BOOL *, UINT);

    ppd_t pPoly = (ppd_t)(void *)GetProcAddress(w32, "NtGdiPolyPolyDraw");
    afr_t pAddF = (afr_t)(void *)GetProcAddress(w32, "NtGdiAddFontResourceW");
    rfr_t pRemF = (rfr_t)(void *)GetProcAddress(w32, "NtGdiRemoveFontResourceW");
    cdb_t pDibB = (cdb_t)(void *)GetProcAddress(w32, "NtGdiCreateDIBBrush");
    icm_t pIcmB = (icm_t)(void *)GetProcAddress(w32, "NtGdiIcmBrushInfo");
    CHECK(pPoly && pAddF && pRemF && pDibB && pIcmB, "H12G-15 exports missing");
    if (!pPoly || !pAddF || !pRemF || !pDibB || !pIcmB) return;

    /* Put 3 POINTs right before a PAGE_NOACCESS guard page */
    BYTE *pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pair != NULL, "VirtualAlloc pair failed");
    if (pair) {
        DWORD oldp = 0;
        VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &oldp);
        POINT *pts = (POINT *)(pair + 4096 - 3 * sizeof(POINT));
        pts[0].x = 0; pts[0].y = 0;
        pts[1].x = 10; pts[1].y = 0;
        pts[2].x = 5; pts[2].y = 10;
        volatile ULONG counts[1] = { 3 };

        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bmp = CreateCompatibleBitmap(dc, 32, 32);
        HGDIOBJ oldb = SelectObject(dc, bmp);

        /* Verify baseline valid calls work */
        ULONG c_ok[1] = { 3 };
        CHECK(pPoly(dc, pts, c_ok, 1, 1) != 0, "NtGdiPolyPolyDraw(PolyPolygon) baseline failed");
        CHECK(pPoly(dc, pts, c_ok, 1, 2) != 0, "NtGdiPolyPolyDraw(PolyPolyline) baseline failed");
        HRGN rgn = (HRGN)(uintptr_t)pPoly((HDC)(uintptr_t)ALTERNATE, pts, c_ok, 1, 6);
        CHECK(rgn != NULL, "NtGdiPolyPolyDraw(PolyPolygonRgn) baseline failed");
        if (rgn) DeleteObject(rgn);

        /* Concurrent counts[] mutation race against guard page */
        PolyRaceCtx rctx = { counts, 0 };
        HANDLE th = CreateThread(NULL, 0, poly_counts_racer, &rctx, 0, NULL);
        for (int i = 0; i < 1500; i++) {
            pPoly(dc, pts, (const ULONG *)counts, 1, 1);
            pPoly(dc, pts, (const ULONG *)counts, 1, 2);
            HRGN r2 = (HRGN)(uintptr_t)pPoly((HDC)(uintptr_t)ALTERNATE, pts, (const ULONG *)counts, 1, 6);
            if (r2) DeleteObject(r2);
        }
        InterlockedExchange(&rctx.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(1, "NtGdiPolyPolyDraw counts[] TOCTOU race survived cleanly");

        SelectObject(dc, oldb);
        DeleteObject(bmp);
        DeleteDC(dc);
        VirtualFree(pair, 0, MEM_RELEASE);
    }

    /* Oversized font path (> 64K WCHARs) must be rejected cleanly with ERROR_INVALID_PARAMETER */
    WCHAR *big_path = (WCHAR *)VirtualAlloc(NULL, 256 * 1024, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_path != NULL, "VirtualAlloc big_path failed");
    if (big_path) {
        big_path[0] = L'Z'; big_path[1] = L':'; big_path[2] = L'\\';
        SetLastError(0);
        CHECK(pAddF(big_path, 0x20000u, 1, 0, 0, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "NtGdiAddFontResourceW oversized size must fail with ERROR_INVALID_PARAMETER (err=%lu)", GetLastError());
        SetLastError(0);
        CHECK(pRemF(big_path, 0x20000u, 1, 0, 0, NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
              "NtGdiRemoveFontResourceW oversized size must fail with ERROR_INVALID_PARAMETER (err=%lu)", GetLastError());
        VirtualFree(big_path, 0, MEM_RELEASE);
    }

    /* NtGdiCreateDIBBrush: oversized (> 64 MiB) rejected cleanly; normal round-trip still works */
    struct { BITMAPINFOHEADER hdr; DWORD px[4]; } dib;
    memset(&dib, 0, sizeof dib);
    dib.hdr.biSize = sizeof(BITMAPINFOHEADER);
    dib.hdr.biWidth = 2;
    dib.hdr.biHeight = 2;
    dib.hdr.biPlanes = 1;
    dib.hdr.biBitCount = 32;
    dib.hdr.biCompression = BI_RGB;
    dib.px[0] = 0x11223344u;
    dib.px[3] = 0x55667788u;

    SetLastError(0);
    HBRUSH bad_br = pDibB(&dib, DIB_RGB_COLORS, (64u << 20) + 16u, FALSE, FALSE, NULL);
    CHECK(bad_br == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "NtGdiCreateDIBBrush unmapped >64MiB tail must fail with ERROR_INVALID_PARAMETER (br=%p err=%lu)",
          (void *)bad_br, GetLastError());

    /* Review regression: truncated packed DIBs must never over-read snap.fixed (stack) or snap.heap */
    {
        /* (a) 40-byte BITMAPINFOHEADER (16x16x32bpp, needs 1064 bytes) right before PAGE_NOACCESS with size=40 */
        BYTE *dpair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(dpair != NULL, "VirtualAlloc dpair failed");
        if (dpair) {
            DWORD oldp = 0;
            VirtualProtect(dpair + 4096, 4096, PAGE_NOACCESS, &oldp);
            BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)(dpair + 4096 - sizeof(BITMAPINFOHEADER));
            memset(bh, 0, sizeof(*bh));
            bh->biSize = sizeof(BITMAPINFOHEADER);
            bh->biWidth = 16;
            bh->biHeight = 16;
            bh->biPlanes = 1;
            bh->biBitCount = 32;
            bh->biCompression = BI_RGB;
            SetLastError(0);
            HBRUSH b1 = pDibB(bh, DIB_RGB_COLORS, sizeof(BITMAPINFOHEADER), FALSE, FALSE, NULL);
            CHECK(b1 == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "NtGdiCreateDIBBrush truncated 40B header before guard page must fail (br=%p err=%lu)",
                  (void *)b1, GetLastError());
            if (b1) DeleteObject(b1);

            /* (b) size=12 with biSize=40 */
            SetLastError(0);
            HBRUSH b2 = pDibB(bh, DIB_RGB_COLORS, 12u, FALSE, FALSE, NULL);
            CHECK(b2 == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "NtGdiCreateDIBBrush size=12 with biSize=40 must fail (br=%p err=%lu)",
                  (void *)b2, GetLastError());
            if (b2) DeleteObject(b2);
            VirtualFree(dpair, 0, MEM_RELEASE);
        }

        /* (c) size=4097 heap-backed truncated DIB (32x32x32bpp, needs 4136 bytes) */
        BYTE *hbuf = (BYTE *)VirtualAlloc(NULL, 12288, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(hbuf != NULL, "VirtualAlloc hbuf failed");
        if (hbuf) {
            DWORD oldp = 0;
            VirtualProtect(hbuf + 8192, 4096, PAGE_NOACCESS, &oldp);
            BYTE *start = hbuf + 8192 - 4097;
            memset(start, 0, 4097);
            BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)start;
            bh->biSize = sizeof(BITMAPINFOHEADER);
            bh->biWidth = 32;
            bh->biHeight = 32;
            bh->biPlanes = 1;
            bh->biBitCount = 32;
            bh->biCompression = BI_RGB;
            SetLastError(0);
            HBRUSH b3 = pDibB(start, DIB_RGB_COLORS, 4097u, FALSE, FALSE, NULL);
            CHECK(b3 == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "NtGdiCreateDIBBrush size=4097 heap-backed truncated DIB must fail (br=%p err=%lu)",
                  (void *)b3, GetLastError());
            if (b3) DeleteObject(b3);
            VirtualFree(hbuf, 0, MEM_RELEASE);
        }
    }

    HBRUSH ok_br = pDibB(&dib, DIB_RGB_COLORS, (UINT)sizeof dib, FALSE, FALSE, NULL);
    CHECK(ok_br != NULL, "NtGdiCreateDIBBrush normal failed");
    if (ok_br) {
        HDC dc = CreateCompatibleDC(NULL);
        BITMAPINFOHEADER qh;
        DWORD qpx[4] = { 0 };
        ULONG qsz = sizeof qpx;
        UINT qus = 99;
        memset(&qh, 0, sizeof qh);
        CHECK(pIcmB(dc, ok_br, &qh, qpx, &qsz, &qus, NULL, 0) &&
              qh.biWidth == 2 && qsz == sizeof qpx && qpx[0] == 0x11223344u && qpx[3] == 0x55667788u,
              "NtGdiIcmBrushInfo round-trip failed");
        DeleteObject(ok_br);
        DeleteDC(dc);
    }
}

/* ---- H12G-20: d2d1_effect_render effect_snapshot + EffectPool ---- */
static void test_h12g20_d2d1_effect(void)
{
    HMODULE hD3d = LoadLibraryA("d3d11.dll");
    HMODULE hD2d = LoadLibraryA("d2d1.dll");
    if (!hD3d || !hD2d) return;

    PFN_D3D11_CREATE_DEVICE pD3dCreate = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(hD3d, "D3D11CreateDevice");
    typedef HRESULT (WINAPI *d2d_fac_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d2d_fac_t pD2dFac = (d2d_fac_t)(void *)GetProcAddress(hD2d, "D2D1CreateFactory");
    if (!pD3dCreate || !pD2dFac) return;

    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dctx = NULL;
    D3D_FEATURE_LEVEL fl;
    if (FAILED(pD3dCreate(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                          NULL, 0, D3D11_SDK_VERSION, &d3d, &fl, &d3dctx))) {
        return; /* headless / no GPU */
    }

    ID2D1Factory1 *fac = NULL;
    IDXGIDevice *dxgi = NULL;
    ID2D1Device *dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    ID3D11Texture2D *tex = NULL;
    IDXGISurface *surf = NULL;
    ID2D1Bitmap1 *tgt = NULL;
    ID2D1Effect *flood = NULL;
    ID2D1CommandList *cl = NULL;

    HRESULT hr = pD2dFac(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "D2D1CreateFactory failed %#lx", hr);
    if (fac && SUCCEEDED(ID3D11Device_QueryInterface(d3d, &IID_IDXGIDevice, (void **)&dxgi))) {
        hr = ID2D1Factory1_CreateDevice(fac, dxgi, &dev);
        CHECK(SUCCEEDED(hr) && dev, "CreateDevice failed %#lx", hr);
        if (dev) {
            hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
            CHECK(SUCCEEDED(hr) && dc, "CreateDeviceContext failed %#lx", hr);
        }
        if (dc) {
            D3D11_TEXTURE2D_DESC td = { 64, 64, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 },
                D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0, 0 };
            if (SUCCEEDED(ID3D11Device_CreateTexture2D(d3d, &td, NULL, &tex)) &&
                SUCCEEDED(ID3D11Texture2D_QueryInterface(tex, &IID_IDXGISurface, (void **)&surf))) {
                D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED },
                    96, 96, D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
                if (SUCCEEDED(ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, surf, &bp, &tgt))) {
                    hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D1Flood, &flood);
                    CHECK(SUCCEEDED(hr) && flood, "CreateEffect(Flood) failed %#lx", hr);
                    hr = ID2D1DeviceContext_CreateCommandList(dc, &cl);
                    CHECK(SUCCEEDED(hr) && cl, "CreateCommandList failed %#lx", hr);
                    if (flood && cl) {
                        /* Recording flood into CommandList exercises effect_snapshot (new (std::nothrow) Effect) */
                        typedef void (WINAPI *fx_get_out_t)(void *, ID2D1Image **);
                        typedef HRESULT (WINAPI *cl_close_t)(void *);
                        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl);
                        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                        ID2D1Image *img = NULL;
                        ((fx_get_out_t)(*(void ***)flood)[18])(flood, &img);
                        if (img) {
                            D2D1_POINT_2F pt = { 0, 0 };
                            D2D1_RECT_F rc = { 0, 0, 64, 64 };
                            ID2D1DeviceContext_DrawImage(dc, img, &pt, &rc,
                                D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                            IUnknown_Release((IUnknown *)img);
                        }
                        CHECK(SUCCEEDED(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL)), "CommandList EndDraw failed");
                        CHECK(SUCCEEDED(((cl_close_t)(*(void ***)cl)[5])(cl)), "CommandList Close failed");

                        /* Replaying onto target exercises EffectPool::take/give/end_frame */
                        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);
                        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                        D2D1_POINT_2F pt = { 0, 0 };
                        ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)cl, &pt, NULL,
                            D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                        CHECK(SUCCEEDED(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL)), "Target EndDraw failed");
                    }
                }
            }
        }
    }

    if (cl) IUnknown_Release((IUnknown *)cl);
    if (flood) IUnknown_Release((IUnknown *)flood);
    if (tgt) IUnknown_Release((IUnknown *)tgt);
    if (surf) IUnknown_Release((IUnknown *)surf);
    if (tex) IUnknown_Release((IUnknown *)tex);
    if (dc) IUnknown_Release((IUnknown *)dc);
    if (dev) IUnknown_Release((IUnknown *)dev);
    if (dxgi) IUnknown_Release((IUnknown *)dxgi);
    if (fac) IUnknown_Release((IUnknown *)fac);
    if (d3dctx) IUnknown_Release((IUnknown *)d3dctx);
    if (d3d) IUnknown_Release((IUnknown *)d3d);
}

/* ---- H12G-21: NtUserGetClassInfoEx populates *menu_name ---- */
static void test_h12g21_get_class_info_menu(HMODULE w32)
{
    typedef WORD (WINAPI *gci_t)(HINSTANCE, W32_US *, WNDCLASSEXW *, void **, BOOL);
    gci_t pGetClsInfo = (gci_t)(void *)GetProcAddress(w32, "NtUserGetClassInfoEx");
    CHECK(pGetClsInfo != NULL, "NtUserGetClassInfoEx missing");
    if (!pGetClsInfo) return;

    HINSTANCE hinst = GetModuleHandleW(NULL);
    WCHAR cls_str[] = L"H12G21MenuStrCls";
    WCHAR cls_id[]  = L"H12G21MenuIdCls";
    WCHAR cls_nul[] = L"H12G21MenuNullCls";

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = hinst;
    wc.lpszClassName = cls_str;
    wc.lpszMenuName = L"H12G21_TEST_MENU";
    ATOM a1 = RegisterClassExW(&wc);
    CHECK(a1 != 0, "RegisterClassExW(str menu) failed");

    wc.lpszClassName = cls_id;
    wc.lpszMenuName = MAKEINTRESOURCEW(4242);
    ATOM a2 = RegisterClassExW(&wc);
    CHECK(a2 != 0, "RegisterClassExW(id menu) failed");

    wc.lpszClassName = cls_nul;
    wc.lpszMenuName = NULL;
    ATOM a3 = RegisterClassExW(&wc);
    CHECK(a3 != 0, "RegisterClassExW(null menu) failed");

    W32_US us1 = make_us(cls_str), us2 = make_us(cls_id), us3 = make_us(cls_nul);
    WNDCLASSEXW out;
    void *mptr = (void *)(uintptr_t)0xBADF00Du;

    /* String menu name: Unicode */
    memset(&out, 0, sizeof out); out.cbSize = sizeof out; out.lpszClassName = cls_str;
    CHECK(pGetClsInfo(hinst, &us1, &out, &mptr, FALSE) == a1, "NtUserGetClassInfoEx W str atom");
    CHECK(mptr != NULL && (uintptr_t)mptr > 0xFFFFu && wcscmp((const WCHAR *)mptr, L"H12G21_TEST_MENU") == 0,
          "H12G-21 W str *menu_name=%p (want 'H12G21_TEST_MENU')", mptr);
    CHECK(out.lpszMenuName == (const WCHAR *)mptr && out.lpszClassName == cls_str,
          "H12G-21 W str wc.lpszMenuName/lpszClassName mismatch");

    /* String menu name: ANSI */
    mptr = (void *)(uintptr_t)0xBADF00Du;
    memset(&out, 0, sizeof out); out.cbSize = sizeof out; out.lpszClassName = cls_str;
    CHECK(pGetClsInfo(hinst, &us1, &out, &mptr, TRUE) == a1, "NtUserGetClassInfoEx A str atom");
    CHECK(mptr != NULL && (uintptr_t)mptr > 0xFFFFu && strcmp((const char *)mptr, "H12G21_TEST_MENU") == 0,
          "H12G-21 A str *menu_name=%p (want 'H12G21_TEST_MENU')", mptr);

    /* Integer resource ID menu name: Unicode & ANSI */
    mptr = NULL;
    memset(&out, 0, sizeof out); out.cbSize = sizeof out;
    CHECK(pGetClsInfo(hinst, &us2, &out, &mptr, FALSE) == a2, "NtUserGetClassInfoEx W id atom");
    CHECK(mptr == (void *)(uintptr_t)4242u, "H12G-21 W id *menu_name=%p (want 4242)", mptr);

    mptr = NULL;
    memset(&out, 0, sizeof out); out.cbSize = sizeof out;
    CHECK(pGetClsInfo(hinst, &us2, &out, &mptr, TRUE) == a2, "NtUserGetClassInfoEx A id atom");
    CHECK(mptr == (void *)(uintptr_t)4242u, "H12G-21 A id *menu_name=%p (want 4242)", mptr);

    /* NULL menu name: Unicode & ANSI */
    mptr = (void *)(uintptr_t)0xBADF00Du;
    memset(&out, 0, sizeof out); out.cbSize = sizeof out;
    CHECK(pGetClsInfo(hinst, &us3, &out, &mptr, FALSE) == a3 && mptr == NULL,
          "H12G-21 W null *menu_name=%p (want NULL)", mptr);

    mptr = (void *)(uintptr_t)0xBADF00Du;
    memset(&out, 0, sizeof out); out.cbSize = sizeof out;
    CHECK(pGetClsInfo(hinst, &us3, &out, &mptr, TRUE) == a3 && mptr == NULL,
          "H12G-21 A null *menu_name=%p (want NULL)", mptr);

    UnregisterClassW(cls_str, hinst);
    UnregisterClassW(cls_id, hinst);
    UnregisterClassW(cls_nul, hinst);
}

/* ---- H12G-22: eng_alloc_handle collision-free across >65536 allocations ---- */
static void test_h12g22_eng_handle_wrap(HMODULE gdi)
{
    typedef HANDLE (WINAPI *cds_t)(void *, SIZE, ULONG);
    typedef void *(WINAPI *ls_t)(HANDLE);
    typedef BOOL (WINAPI *ds_t)(HANDLE);
    typedef HANDLE (WINAPI *cp_t)(ULONG, ULONG, const ULONG *, ULONG, ULONG, ULONG);
    typedef BOOL (WINAPI *dp_t)(HANDLE);

    cds_t pCreateDevSurf = (cds_t)(void *)GetProcAddress(gdi, "EngCreateDeviceSurface");
    ls_t  pLockSurf      = (ls_t)(void *)GetProcAddress(gdi, "EngLockSurface");
    ds_t  pDelSurf       = (ds_t)(void *)GetProcAddress(gdi, "EngDeleteSurface");
    cp_t  pCreatePal     = (cp_t)(void *)GetProcAddress(gdi, "EngCreatePalette");
    dp_t  pDelPal        = (dp_t)(void *)GetProcAddress(gdi, "EngDeletePalette");
    CHECK(pCreateDevSurf && pLockSurf && pDelSurf && pCreatePal && pDelPal, "Eng surface/palette exports missing");
    if (!pCreateDevSurf || !pLockSurf || !pDelSurf || !pCreatePal || !pDelPal) return;

    SIZE sz = { 4, 4 };
    void *sentinel_dh = (void *)(uintptr_t)0x12345670u;
    HANDLE h0 = pCreateDevSurf(sentinel_dh, sz, 6);
    HANDLE p0 = pCreatePal(1, 0, NULL, 0, 0, 0);
    CHECK(h0 != NULL && p0 != NULL && h0 != p0, "initial EngCreate* failed");
    if (!h0 || !p0) return;

    int collisions = 0;
    for (int i = 0; i < 65600; i++) {
        HANDLE h = pCreateDevSurf((void *)(uintptr_t)(i + 1), sz, 6);
        if (!h || h == h0 || h == p0) {
            collisions++;
            if (h && h != h0 && h != p0) pDelSurf(h);
            break;
        }
        pDelSurf(h);
    }
    CHECK(collisions == 0, "H12G-22 handle collision after 65600 allocations (collisions=%d)", collisions);

    /* Verify pinned surface & palette survived untouched */
    struct { void *dhsurf; HANDLE hsurf; } *pso = (void *)pLockSurf(h0);
    CHECK(pso != NULL && pso->dhsurf == sentinel_dh && pso->hsurf == h0,
          "H12G-22 pinned EngCreateDeviceSurface corrupted/lost (pso=%p)", (void *)pso);
    CHECK(pDelSurf(h0) == TRUE, "H12G-22 EngDeleteSurface(h0) failed");
    CHECK(pDelPal(p0) == TRUE, "H12G-22 EngDeletePalette(p0) failed");
}

/* ---- H12G-25: gdiplus_region.cpp rgn_api() concurrent init ---- */
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GpStartupIn;

typedef struct {
    HMODULE gp;
    HANDLE go_ev;
    volatile LONG ok_count;
} GpRgnRaceCtx;

static DWORD WINAPI gp_rgn_worker(void *arg)
{
    GpRgnRaceCtx *ctx = (GpRgnRaceCtx *)arg;
    typedef int (WINAPI *cr_t)(void **);
    typedef int (WINAPI *ur_t)(void *, const RECT *);
    typedef int (WINAPI *gh_t)(void *, void *, HRGN *);
    typedef int (WINAPI *ch_t)(HRGN, void **);
    typedef int (WINAPI *dr_t)(void *);

    cr_t pCreateRgn     = (cr_t)(void *)GetProcAddress(ctx->gp, "GdipCreateRegion");
    ur_t pCombineRectI  = (ur_t)(void *)GetProcAddress(ctx->gp, "GdipCombineRegionRectI");
    gh_t pGetHrgn       = (gh_t)(void *)GetProcAddress(ctx->gp, "GdipGetRegionHRgn");
    ch_t pCreateRgnHrgn = (ch_t)(void *)GetProcAddress(ctx->gp, "GdipCreateRegionHrgn");
    dr_t pDelRgn        = (dr_t)(void *)GetProcAddress(ctx->gp, "GdipDeleteRegion");
    if (!pCreateRgn || !pCombineRectI || !pGetHrgn || !pCreateRgnHrgn || !pDelRgn) return 1;

    /* Note: GdipCombineRegionRectI takes (GpRegion*, const GpRect*, CombineMode) */
    typedef int (WINAPI *cr_rect_t)(void *, const void *, int);
    cr_rect_t pCombine = (cr_rect_t)(void *)pCombineRectI;

    WaitForSingleObject(ctx->go_ev, 5000);

    int all_ok = 1;
    for (int i = 0; i < 64; i++) {
        void *rgn = NULL, *rgn2 = NULL;
        HRGN hrgn = NULL;
        int rc[4] = { 10, 20, 30, 40 }; /* x, y, w, h */
        if (pCreateRgn(&rgn) != 0 || !rgn) { all_ok = 0; break; }
        if (pCombine(rgn, rc, 0 /* CombineModeReplace */) != 0) { pDelRgn(rgn); all_ok = 0; break; }
        if (pGetHrgn(rgn, NULL, &hrgn) != 0 || !hrgn) { pDelRgn(rgn); all_ok = 0; break; }
        RECT box = { 0, 0, 0, 0 };
        GetRgnBox(hrgn, &box);
        if (box.left != 10 || box.top != 20 || box.right != 40 || box.bottom != 60) all_ok = 0;
        if (pCreateRgnHrgn(hrgn, &rgn2) != 0 || !rgn2) all_ok = 0;
        if (rgn2) pDelRgn(rgn2);
        DeleteObject(hrgn);
        pDelRgn(rgn);
    }
    if (all_ok) InterlockedIncrement(&ctx->ok_count);
    return 0;
}

static void test_h12g25_gdiplus_rgn_init(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibraryA(gdiplus.dll) failed");
    if (!gp) return;

    typedef int (WINAPI *startup_t)(ULONG_PTR *, const GpStartupIn *, void *);
    typedef void (WINAPI *shutdown_t)(ULONG_PTR);
    startup_t pStart = (startup_t)(void *)GetProcAddress(gp, "GdiplusStartup");
    shutdown_t pStop = (shutdown_t)(void *)GetProcAddress(gp, "GdiplusShutdown");
    CHECK(pStart && pStop, "GdiplusStartup/Shutdown missing");
    if (!pStart || !pStop) return;

    ULONG_PTR token = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&token, &in, NULL) == 0, "GdiplusStartup failed");

    GpRgnRaceCtx ctx = { gp, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE th[4] = { 0 };
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, gp_rgn_worker, &ctx, 0, NULL);
    SetEvent(ctx.go_ev);
    WaitForMultipleObjects(4, th, TRUE, 5000);
    for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
    CloseHandle(ctx.go_ev);
    CHECK(ctx.ok_count == 4, "H12G-25 concurrent rgn_api init: ok_count=%ld (want 4)", ctx.ok_count);

    pStop(token);
}

int main(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(w32 != NULL && gdi != NULL, "failed to load win32u.dll / gdi32.dll");
    if (!w32 || !gdi) return 1;

    test_h12g25_gdiplus_rgn_init();
    test_h12g14_eng_str(gdi);
    test_h12g15_polypoly_and_allocs(w32);
    test_h12g20_d2d1_effect();
    test_h12g21_get_class_info_menu(w32);
    test_h12g22_eng_handle_wrap(gdi);
    test_h12g4_client_pfn(w32);

    if (g_fail) {
        fprintf(stderr, "TEST_H12_W2D_W32U_GDI_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H12_W2D_W32U_GDI_1440 OK (%d checks)\n", g_pass);
    return 0;
}
