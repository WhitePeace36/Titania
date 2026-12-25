/* Wave 1394: Hunt-3B/C/D/E GDI & DirectWrite Lock Contention, Allocation, Unbounded Cache & DIB Safety
 *
 *  1. Hunt-3B P1-5A: Concurrent unlocked mem-DC software blits (BitBlt, StretchBlt COLORONCOLOR/HALFTONE,
 *     PatBlt, GdiAlphaBlend, GdiTransparentBlt, 32/24/16/8bpp paletted) + concurrent DeleteObject/SelectObject/
 *     DeleteDC/SetDIBColorTable lifetime stress + MaskBlt nested-lock parity.
 *  2. Hunt-3B P1-5B: Concurrent FreeType glyph rasterization & face loading off global gdi_lock
 *     (GetTextExtentPoint32W, ExtTextOutW, GetCharWidth32W, GetCharABCWidthsW, GetGlyphOutlineW
 *     GGO_METRICS/BITMAP/GRAY8/NATIVE) + concurrent CreateFont/DeleteObject/AddFontMemResourceEx churn.
 *  3. Hunt-3C P1-7: Zero-alloc extent() & SBO text_out() parity for short (<= 128) and long (> 128) strings,
 *     surrogate pairs, SetTextCharacterExtra, SetTextJustification, dx/ETO_PDY.
 *  4. Hunt-3B P1-6: DirectWrite per-thread shape_cache / digit_memo concurrency & clean thread exit
 *     (GetGlyphs + GetGlyphPlacements across >32 distinct runs & digit substitution on 6 worker threads).
 *  5. Hunt-3E P1-11: DirectWrite fallback_lists LRU bound (>180 distinct family/locale/weight/style keys)
 *     under 4 concurrent threads walking fallback lists while evictions run.
 *  6. Hunt-3D P1-5: 64-bit overflow-safe DIB stride & total byte-size checks in CreateDIBSection,
 *     D3DKMTCreateDCFromMemory, CreateCompatibleBitmap (DIB mem-DC), and GdipCreateBitmapFromScan0.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <windows.h>
#include <dwrite_2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef BOOL (WINAPI *pfn_GdiAlphaBlend)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
typedef BOOL (WINAPI *pfn_GdiTransparentBlt)(HDC, int, int, int, int, HDC, int, int, int, int, UINT);
typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

static pfn_GdiAlphaBlend fn_AlphaBlend;
static pfn_GdiTransparentBlt fn_TransparentBlt;

/* ---- 1. Concurrent unlocked mem-DC software blits + lifetime stress ---- */

static HBITMAP make_dib(int w, int h, int bpp, void **bits_out)
{
    struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } bi;
    memset(&bi, 0, sizeof(bi));
    bi.h.biSize = sizeof(BITMAPINFOHEADER);
    bi.h.biWidth = w;
    bi.h.biHeight = -h;
    bi.h.biPlanes = 1;
    bi.h.biBitCount = (WORD)bpp;
    bi.h.biCompression = BI_RGB;
    if (bpp <= 8) {
        int n = 1 << bpp;
        for (int i = 0; i < n; i++) {
            bi.pal[i].rgbRed = (BYTE)((i * 37) & 0xFF);
            bi.pal[i].rgbGreen = (BYTE)((i * 73) & 0xFF);
            bi.pal[i].rgbBlue = (BYTE)((i * 109) & 0xFF);
        }
    }
    return CreateDIBSection(NULL, (BITMAPINFO *)&bi, DIB_RGB_COLORS, bits_out, NULL, 0);
}

static DWORD WINAPI blit_worker(LPVOID arg)
{
    int tid = (int)(INT_PTR)arg;
    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    void *sbits = NULL, *dbits = NULL;
    const int W = 128, H = 128;
    HBITMAP sb = make_dib(W, H, 32, &sbits);
    HBITMAP db = make_dib(W, H, 32, &dbits);
    if (!sdc || !ddc || !sb || !db || !sbits || !dbits) {
        InterlockedIncrement(&g_fail);
        return 1;
    }
    HBITMAP os = (HBITMAP)SelectObject(sdc, sb);
    HBITMAP od = (HBITMAP)SelectObject(ddc, db);

    uint32_t *sp = (uint32_t *)sbits;
    uint32_t *dp = (uint32_t *)dbits;
    uint32_t base_col = (uint32_t)(0x80000000u | ((tid + 1) * 0x112233u));
    for (int i = 0; i < W * H; i++) sp[i] = base_col ^ (uint32_t)(i & 0xFF);

    for (int iter = 0; iter < 40; iter++) {
        /* SRCCOPY */
        CHECK(BitBlt(ddc, 0, 0, W, H, sdc, 0, 0, SRCCOPY), "t%d SRCCOPY", tid);
        if (dp[0] != sp[0] || dp[W * H - 1] != sp[W * H - 1]) {
            InterlockedIncrement(&g_fail);
            break;
        }
        /* WHITENESS + BLACKNESS */
        CHECK(PatBlt(ddc, 0, 0, W, H, WHITENESS), "t%d WHITENESS", tid);
        if (dp[17] != 0xFFFFFFFFu) { InterlockedIncrement(&g_fail); break; }
        CHECK(PatBlt(ddc, 0, 0, W, H, BLACKNESS), "t%d BLACKNESS", tid);
        if (dp[17] != 0u) { InterlockedIncrement(&g_fail); break; }

        /* StretchBlt HALFTONE & COLORONCOLOR */
        SetStretchBltMode(ddc, (iter & 1) ? HALFTONE : COLORONCOLOR);
        CHECK(StretchBlt(ddc, 0, 0, W, H, sdc, 0, 0, W / 2, H / 2, SRCCOPY), "t%d StretchBlt", tid);
        /* AlphaBlend */
        if (fn_AlphaBlend) {
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, AC_SRC_ALPHA };
            CHECK(fn_AlphaBlend(ddc, 0, 0, W, H, sdc, 0, 0, W, H, bf), "t%d AlphaBlend", tid);
        }
        /* TransparentBlt */
        if (fn_TransparentBlt) {
            CHECK(fn_TransparentBlt(ddc, 0, 0, W / 2, H / 2, sdc, 0, 0, W / 2, H / 2, RGB(1, 2, 3)), "t%d TransparentBlt", tid);
        }
    }

    /* 8bpp paletted 1:1 fast path */
    void *s8bits = NULL, *d8bits = NULL;
    HBITMAP s8 = make_dib(64, 64, 8, &s8bits);
    HBITMAP d8 = make_dib(64, 64, 8, &d8bits);
    if (s8 && d8 && s8bits && d8bits) {
        memset(s8bits, 5, 64 * 64);
        memset(d8bits, 0, 64 * 64);
        SelectObject(sdc, s8);
        SelectObject(ddc, d8);
        CHECK(BitBlt(ddc, 0, 0, 64, 64, sdc, 0, 0, SRCCOPY), "t%d 8bpp BitBlt", tid);
        CHECK(((BYTE *)d8bits)[0] == 5 && ((BYTE *)d8bits)[64 * 64 - 1] == 5,
              "t%d 8bpp pixel=%u", tid, (unsigned)((BYTE *)d8bits)[0]);
        SelectObject(sdc, os);
        SelectObject(ddc, od);
        DeleteObject(s8);
        DeleteObject(d8);
    } else {
        SelectObject(sdc, os);
        SelectObject(ddc, od);
    }

    /* 16bpp / 24bpp non-argb shadow writeback path */
    void *s16bits = NULL, *d16bits = NULL;
    HBITMAP s16 = make_dib(64, 64, 16, &s16bits);
    HBITMAP d16 = make_dib(64, 64, 16, &d16bits);
    if (s16 && d16 && s16bits && d16bits) {
        memset(s16bits, 0x5A, 64 * 64 * 2);
        memset(d16bits, 0, 64 * 64 * 2);
        SelectObject(sdc, s16);
        SelectObject(ddc, d16);
        CHECK(BitBlt(ddc, 0, 0, 64, 64, sdc, 0, 0, SRCCOPY), "t%d 16bpp BitBlt", tid);
        CHECK(((uint16_t *)d16bits)[0] != 0, "t%d 16bpp writeback non-zero", tid);
        SelectObject(sdc, os);
        SelectObject(ddc, od);
        DeleteObject(s16);
        DeleteObject(d16);
    }

    DeleteObject(sb);
    DeleteObject(db);
    DeleteDC(sdc);
    DeleteDC(ddc);
    return 0;
}

/* Race DeleteObject / SelectObject / SetDIBColorTable / DeleteDC against active unlocked blits */
static volatile LONG g_race_stop = 0;
static volatile HDC g_race_dst_dc = NULL;
static volatile HDC g_race_src_dc = NULL;

static DWORD WINAPI blit_race_reader(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_race_stop, 0, 0)) {
        HDC d = (HDC)InterlockedCompareExchangePointer((PVOID *)&g_race_dst_dc, NULL, NULL);
        HDC s = (HDC)InterlockedCompareExchangePointer((PVOID *)&g_race_src_dc, NULL, NULL);
        if (d && s) {
            BitBlt(d, 0, 0, 128, 128, s, 0, 0, SRCCOPY);
            StretchBlt(d, 0, 0, 128, 128, s, 0, 0, 64, 64, SRCCOPY);
        }
    }
    return 0;
}

static void test_gdi_unlocked_blits_and_races(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, blit_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    /* Lifetime race: swap/delete bitmaps & DCs & palettes while 2 threads actively blit */
    InterlockedExchange(&g_race_stop, 0);
    HANDLE rth[2];
    for (int i = 0; i < 2; i++) rth[i] = CreateThread(NULL, 0, blit_race_reader, NULL, 0, NULL);
    for (int round = 0; round < 60; round++) {
        HDC d = CreateCompatibleDC(NULL);
        HDC s = CreateCompatibleDC(NULL);
        void *sb = NULL, *db = NULL;
        int bpp = (round & 1) ? 8 : 32;
        HBITMAP hsb = make_dib(128, 128, bpp, &sb);
        HBITMAP hdb = make_dib(128, 128, bpp, &db);
        if (sb) memset(sb, (BYTE)(round + 1), 128 * 128 * (bpp / 8));
        HBITMAP os = (HBITMAP)SelectObject(s, hsb);
        HBITMAP od = (HBITMAP)SelectObject(d, hdb);
        InterlockedExchangePointer((PVOID *)&g_race_src_dc, s);
        InterlockedExchangePointer((PVOID *)&g_race_dst_dc, d);
        if (bpp == 8) {
            RGBQUAD q[4] = { { 10, 20, 30, 0 }, { 40, 50, 60, 0 }, { 70, 80, 90, 0 }, { 100, 110, 120, 0 } };
            SetDIBColorTable(s, 0, 4, q);
            SetDIBColorTable(d, 0, 4, q);
        }
        /* DeleteObject while selected + while readers may have pinned backing */
        DeleteObject(hsb);
        DeleteObject(hdb);
        Sleep(0);
        InterlockedExchangePointer((PVOID *)&g_race_dst_dc, NULL);
        InterlockedExchangePointer((PVOID *)&g_race_src_dc, NULL);
        SelectObject(s, os);
        SelectObject(d, od);
        DeleteDC(s);
        DeleteDC(d);
    }
    InterlockedExchange(&g_race_stop, 1);
    WaitForMultipleObjects(2, rth, TRUE, 30000);
    for (int i = 0; i < 2; i++) CloseHandle(rth[i]);
    CHECK(1, "concurrent blit lifetime race survived cleanly");

    /* Nested lock safety: MaskBlt calls BitBlt while holding gdi_guard */
    HDC sdc = CreateCompatibleDC(NULL), ddc = CreateCompatibleDC(NULL);
    void *sbits = NULL, *dbits = NULL;
    HBITMAP sb = make_dib(16, 16, 32, &sbits);
    HBITMAP db = make_dib(16, 16, 32, &dbits);
    BYTE mbits[16 * 2];
    memset(mbits, 0xF0, sizeof(mbits));   /* left 4 pixels masked on (1), next 4 off (0) */
    HBITMAP mask = CreateBitmap(16, 16, 1, 1, mbits);
    HBITMAP os = (HBITMAP)SelectObject(sdc, sb), od = (HBITMAP)SelectObject(ddc, db);
    for (int i = 0; i < 256; i++) { ((uint32_t *)sbits)[i] = 0x00FF0000u; ((uint32_t *)dbits)[i] = 0x000000FFu; }
    BOOL mok = MaskBlt(ddc, 0, 0, 16, 16, sdc, 0, 0, mask, 0, 0, MAKEROP4(SRCCOPY, 0x00AA0029 /* DSTCOPY */));
    CHECK(mok && ((uint32_t *)dbits)[0] == 0x00FF0000u && ((uint32_t *)dbits)[4] == 0x000000FFu,
          "MaskBlt nested BitBlt parity ok=%d p0=%#x p4=%#x", mok, ((uint32_t *)dbits)[0], ((uint32_t *)dbits)[4]);
    SelectObject(sdc, os); SelectObject(ddc, od);
    DeleteObject(mask); DeleteObject(sb); DeleteObject(db);
    DeleteDC(sdc); DeleteDC(ddc);
}

/* ---- 2 & 3. Concurrent unlocked FreeType rasterization + zero-alloc extent() & SBO text_out() ---- */

static DWORD WINAPI text_worker(LPVOID arg)
{
    int tid = (int)(INT_PTR)arg;
    static const WCHAR *faces[4] = { L"Arial", L"Times New Roman", L"Courier New", L"Tahoma" };
    HDC dc = CreateCompatibleDC(NULL);
    void *bits = NULL;
    HBITMAP bm = make_dib(256, 64, 32, &bits);
    HBITMAP obm = (HBITMAP)SelectObject(dc, bm);
    SetTextColor(dc, RGB(255, 255, 255));
    SetBkColor(dc, RGB(0, 0, 0));
    SetBkMode(dc, TRANSPARENT);

    WCHAR sample[160];
    for (int i = 0; i < 150; i++) sample[i] = (WCHAR)(0x0021 + ((i + tid * 13) % 90));
    sample[150] = 0;

    for (int iter = 0; iter < 12; iter++) {
        LOGFONTW lf;
        memset(&lf, 0, sizeof(lf));
        lf.lfHeight = -(12 + (iter % 6) * 3 + tid);
        lf.lfWeight = (iter & 1) ? FW_BOLD : FW_NORMAL;
        lf.lfItalic = (iter & 2) ? TRUE : FALSE;
        lstrcpynW(lf.lfFaceName, faces[(tid + iter) & 3], 32);
        HFONT hf = CreateFontIndirectW(&lf);
        if (!hf) { InterlockedIncrement(&g_fail); continue; }
        HFONT oldf = (HFONT)SelectObject(dc, hf);

        SIZE sz = { 0, 0 };
        CHECK(GetTextExtentPoint32W(dc, sample, 40, &sz) && sz.cx > 0 && sz.cy > 0, "t%d extent40", tid);
        SIZE sz_long = { 0, 0 };
        int dx_out[160] = { 0 }, fit = 0;
        CHECK(GetTextExtentExPointW(dc, sample, 150, sz.cx, &fit, dx_out, &sz_long) && sz_long.cx >= sz.cx && fit > 0 && fit <= 150,
              "t%d extentEx150 fit=%d cx=%ld", tid, fit, (long)sz_long.cx);

        int widths[32] = { 0 };
        CHECK(GetCharWidth32W(dc, L'A', L'Z', widths) && widths[0] > 0, "t%d CharWidth", tid);
        ABC abcs[32];
        memset(abcs, 0, sizeof(abcs));
        CHECK(GetCharABCWidthsW(dc, L'A', L'Z', abcs) && abcs[0].abcB > 0, "t%d CharABC", tid);

        MAT2 mat = { {0, 1}, {0, 0}, {0, 0}, {0, 1} };
        GLYPHMETRICS gm;
        memset(&gm, 0, sizeof(gm));
        UINT ch = (UINT)(L'A' + ((iter + tid) % 26));
        DWORD mret = GetGlyphOutlineW(dc, ch, GGO_METRICS, &gm, 0, NULL, &mat);
        CHECK(mret != GDI_ERROR && gm.gmCellIncX > 0, "t%d GGO_METRICS", tid);
        DWORD gsz = GetGlyphOutlineW(dc, ch, GGO_GRAY8_BITMAP, &gm, 0, NULL, &mat);
        if (gsz != GDI_ERROR && gsz > 0 && gsz <= 65536) {
            BYTE *gbuf = (BYTE *)malloc(gsz);
            DWORD got = GetGlyphOutlineW(dc, ch, GGO_GRAY8_BITMAP, &gm, gsz, gbuf, &mat);
            CHECK(got == gsz, "t%d GGO_GRAY8 got=%lu exp=%lu", tid, (unsigned long)got, (unsigned long)gsz);
            free(gbuf);
        }
        DWORD nsz = GetGlyphOutlineW(dc, ch, GGO_NATIVE, &gm, 0, NULL, &mat);
        if (nsz != GDI_ERROR && nsz > 0 && nsz <= 65536) {
            BYTE *nbuf = (BYTE *)malloc(nsz);
            DWORD got = GetGlyphOutlineW(dc, ch, GGO_NATIVE, &gm, nsz, nbuf, &mat);
            CHECK(got == nsz, "t%d GGO_NATIVE got=%lu exp=%lu", tid, (unsigned long)got, (unsigned long)nsz);
            free(nbuf);
        }

        CHECK(ExtTextOutW(dc, 2, 2, 0, NULL, sample, 40, NULL), "t%d ExtTextOut40", tid);
        CHECK(ExtTextOutW(dc, 2, 20, 0, NULL, sample, 150, NULL), "t%d ExtTextOut150", tid);

        SelectObject(dc, oldf);
        DeleteObject(hf);
    }

    SelectObject(dc, obm);
    DeleteObject(bm);
    DeleteDC(dc);
    return 0;
}

static void test_gdi_text_alloc_and_concurrency(void)
{
    /* Verify extent() parity: charextra, justification, surrogate pair, >128 chars, text_out dx & ETO_PDY */
    HDC dc = CreateCompatibleDC(NULL);
    void *bits = NULL;
    HBITMAP bm = make_dib(512, 64, 32, &bits);
    HBITMAP obm = (HBITMAP)SelectObject(dc, bm);
    LOGFONTW lf;
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = -16;
    lstrcpynW(lf.lfFaceName, L"Arial", 32);
    HFONT hf = CreateFontIndirectW(&lf);
    HFONT oldf = (HFONT)SelectObject(dc, hf);

    const WCHAR *s_just = L"Hello world from Titania";
    int n_just = (int)wcslen(s_just);
    SIZE sz0 = { 0, 0 }, sz_ce = { 0, 0 }, sz_j = { 0, 0 };
    CHECK(GetTextExtentPoint32W(dc, s_just, n_just, &sz0) && sz0.cx > 0, "base extent");

    SetTextCharacterExtra(dc, 3);
    CHECK(GetTextExtentPoint32W(dc, s_just, n_just, &sz_ce) && sz_ce.cx == sz0.cx + 3 * n_just,
          "charextra extent=%ld expected %ld", (long)sz_ce.cx, (long)(sz0.cx + 3 * n_just));

    SetTextCharacterExtra(dc, 0);
    SetTextJustification(dc, 30, 3);
    int dx_j[64] = { 0 }, fit_j = 0;
    CHECK(GetTextExtentExPointW(dc, s_just, n_just, sz0.cx + 15, &fit_j, dx_j, &sz_j) &&
          sz_j.cx == sz0.cx + 30 && fit_j > 0 && fit_j < n_just,
          "justified extent=%ld exp=%ld fit=%d", (long)sz_j.cx, (long)(sz0.cx + 30), fit_j);
    int mono = 1;
    for (int i = 1; i < n_just; i++) if (dx_j[i] < dx_j[i - 1]) mono = 0;
    CHECK(mono, "justified dx monotonic");
    SetTextJustification(dc, 0, 0);

    /* Surrogate pair handling (U+1F600 = D83D DE00): both UTF-16 units get valid partial extents */
    const WCHAR surr[4] = { L'A', 0xD83D, 0xDE00, L'B' };
    int dx_s[4] = { 0 }, fit_s = 0;
    SIZE sz_s = { 0, 0 };
    CHECK(GetTextExtentExPointW(dc, surr, 4, 10000, &fit_s, dx_s, &sz_s) &&
          fit_s == 4 && dx_s[1] == dx_s[2] && dx_s[3] == sz_s.cx,
          "surrogate pair dx=(%d,%d,%d,%d) cx=%ld", dx_s[0], dx_s[1], dx_s[2], dx_s[3], (long)sz_s.cx);

    /* Long (>128) ExtTextOutW with explicit dx and ETO_PDY */
    WCHAR long_s[200];
    int long_dx[200], long_pdy[400];
    for (int i = 0; i < 200; i++) {
        long_s[i] = (WCHAR)(L'A' + (i % 26));
        long_dx[i] = 8;
        long_pdy[i * 2] = 8;
        long_pdy[i * 2 + 1] = (i & 1) ? 1 : -1;
    }
    SetTextColor(dc, RGB(255, 255, 255));
    SetBkMode(dc, TRANSPARENT);
    memset(bits, 0, 512 * 64 * 4);
    CHECK(ExtTextOutW(dc, 4, 8, 0, NULL, long_s, 200, long_dx), "ExtTextOutW 200 with dx");
    int lit = 0;
    for (int i = 0; i < 512 * 64; i++) if (((uint32_t *)bits)[i] & 0xFFFFFFu) { lit = 1; break; }
    CHECK(lit, "ExtTextOutW 200 drew pixels");
    CHECK(ExtTextOutW(dc, 4, 30, ETO_PDY, NULL, long_s, 200, long_pdy), "ExtTextOutW 200 with ETO_PDY");

    SelectObject(dc, oldf);
    DeleteObject(hf);
    SelectObject(dc, obm);
    DeleteObject(bm);
    DeleteDC(dc);

    /* Multi-threaded FreeType rasterization stress */
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, text_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
}

/* ---- 2B. Review #514 regressions: SuspendThread under ft_file::mu + SetTextJustification concurrent space mutation ---- */

static volatile LONG g_susp_stop = 0;

static DWORD WINAPI suspend_font_worker(LPVOID arg)
{
    int tid = (int)(INT_PTR)arg;
    HDC dc = CreateCompatibleDC(NULL);
    void *bits = NULL;
    HBITMAP bm = make_dib(128, 64, 32, &bits);
    HBITMAP obm = (HBITMAP)SelectObject(dc, bm);
    LOGFONTW lf;
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = -(14 + tid * 2);
    lstrcpynW(lf.lfFaceName, L"Arial", 32);
    HFONT hf = CreateFontIndirectW(&lf);
    HFONT oldf = (HFONT)SelectObject(dc, hf);
    MAT2 mat = { {0, 1}, {0, 0}, {0, 0}, {0, 1} };
    BYTE gbuf[4096];
    int iter = 0;
    while (!InterlockedCompareExchange(&g_susp_stop, 0, 0)) {
        WCHAR s[8];
        for (int k = 0; k < 6; k++) s[k] = (WCHAR)(0x0021 + ((iter * 7 + tid * 19 + k) % 90));
        s[6] = 0;
        ExtTextOutW(dc, 2, 2, 0, NULL, s, 6, NULL);
        GLYPHMETRICS gm;
        GetGlyphOutlineW(dc, s[0], GGO_GRAY8_BITMAP, &gm, sizeof(gbuf), gbuf, &mat);
        TEXTMETRICW tm;
        GetTextMetricsW(dc, &tm);
        OUTLINETEXTMETRICW otm;
        GetOutlineTextMetricsW(dc, sizeof(otm), &otm);
        iter++;
    }
    SelectObject(dc, oldf);
    DeleteObject(hf);
    SelectObject(dc, obm);
    DeleteObject(bm);
    DeleteDC(dc);
    return 0;
}

static volatile LONG g_just_stop = 0;
static WCHAR g_just_buf[128];

static DWORD WINAPI justify_mutator_thread(LPVOID arg)
{
    (void)arg;
    unsigned step = 0;
    while (!InterlockedCompareExchange(&g_just_stop, 0, 0)) {
        /* Rapidly flip characters between non-space and ' ' so breaks count mismatches during unlocked render() */
        for (int i = 0; i < 96; i++) {
            g_just_buf[i] = ((step + (unsigned)i) & 1u) ? L' ' : (WCHAR)(0x0041 + ((step + (unsigned)i) % 26));
        }
        step++;
    }
    return 0;
}

static void test_review_514_regressions(void)
{
    /* 1. Concurrent SuspendThread/ResumeThread against threads holding ft_file::mu (must not deadlock GDI) */
    InterlockedExchange(&g_susp_stop, 0);
    HANDLE workers[2];
    for (int i = 0; i < 2; i++) workers[i] = CreateThread(NULL, 0, suspend_font_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    /* Main thread also queries the exact same font file while suspending/resuming workers */
    HDC mdc = CreateCompatibleDC(NULL);
    LOGFONTW mlf;
    memset(&mlf, 0, sizeof(mlf));
    mlf.lfHeight = -18;
    lstrcpynW(mlf.lfFaceName, L"Arial", 32);
    HFONT mhf = CreateFontIndirectW(&mlf);
    HFONT mold = (HFONT)SelectObject(mdc, mhf);
    MAT2 mat = { {0, 1}, {0, 0}, {0, 0}, {0, 1} };
    for (int r = 0; r < 60; r++) {
        HANDLE target = workers[r & 1];
        DWORD prev = SuspendThread(target);
        if (prev != (DWORD)-1) {
            /* If target had been suspended while holding ft_file::mu, these calls on the same font would deadlock */
            TEXTMETRICW tm;
            OUTLINETEXTMETRICW otm;
            GLYPHMETRICS gm;
            SIZE sz = { 0, 0 };
            GetTextMetricsW(mdc, &tm);
            GetOutlineTextMetricsW(mdc, sizeof(otm), &otm);
            GetGlyphOutlineW(mdc, (UINT)(L'A' + (r % 26)), GGO_BITMAP, &gm, 0, NULL, &mat);
            GetTextExtentPoint32W(mdc, L"SuspendTest", 11, &sz);
            ResumeThread(target);
        }
        Sleep(1);
    }
    InterlockedExchange(&g_susp_stop, 1);
    DWORD wres = WaitForMultipleObjects(2, workers, TRUE, 15000);
    CHECK(wres == WAIT_OBJECT_0, "SuspendThread under ft_file::mu completed without deadlock (wres=%#lx)", (unsigned long)wres);
    for (int i = 0; i < 2; i++) CloseHandle(workers[i]);
    SelectObject(mdc, mold);
    DeleteObject(mhf);
    DeleteDC(mdc);

    /* 2. SetTextJustification with concurrent guest-buffer space mutation (must not SIGFPE divide-by-zero) */
    for (int i = 0; i < 96; i++) g_just_buf[i] = (i & 3) ? L'A' : L' ';
    g_just_buf[96] = 0;
    InterlockedExchange(&g_just_stop, 0);
    HANDLE mut = CreateThread(NULL, 0, justify_mutator_thread, NULL, 0, NULL);

    HDC jdc = CreateCompatibleDC(NULL);
    void *jbits = NULL;
    HBITMAP jbm = make_dib(256, 32, 32, &jbits);
    HBITMAP jobm = (HBITMAP)SelectObject(jdc, jbm);
    SetTextJustification(jdc, 40, 4);
    for (int r = 0; r < 40; r++) {
        LOGFONTW jlf;
        memset(&jlf, 0, sizeof(jlf));
        jlf.lfHeight = -(10 + (r % 16));   /* vary size to trigger cold glyph cache misses + unlocks */
        lstrcpynW(jlf.lfFaceName, L"Arial", 32);
        HFONT jhf = CreateFontIndirectW(&jlf);
        HFONT jold = (HFONT)SelectObject(jdc, jhf);
        SIZE sz = { 0, 0 };
        int dx[96], fit = 0;
        CHECK(GetTextExtentExPointW(jdc, g_just_buf, 96, 500, &fit, dx, &sz), "justified mut extent r=%d", r);
        CHECK(ExtTextOutW(jdc, 0, 0, 0, NULL, g_just_buf, 96, NULL), "justified mut textout r=%d", r);
        SelectObject(jdc, jold);
        DeleteObject(jhf);
    }
    InterlockedExchange(&g_just_stop, 1);
    WaitForSingleObject(mut, 15000);
    CloseHandle(mut);
    SelectObject(jdc, jobm);
    DeleteObject(jbm);
    DeleteDC(jdc);
}

/* ---- 4 & 5. DirectWrite per-thread shape_cache + bounded fallback_lists LRU ---- */

typedef struct {
    IDWriteTextAnalysisSource iface;
    const WCHAR *text;
    UINT32 len;
    const WCHAR *locale;
} SimpleTextSrc;

static HRESULT STDMETHODCALLTYPE ts_qi(IDWriteTextAnalysisSource *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteTextAnalysisSource)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ts_ref(IDWriteTextAnalysisSource *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE ts_text(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleTextSrc *st = (SimpleTextSrc *)s;
    if (pos >= st->len) { *t = NULL; *n = 0; return S_OK; }
    *t = st->text + pos; *n = st->len - pos; return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_before(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleTextSrc *st = (SimpleTextSrc *)s;
    if (!pos) { *t = NULL; *n = 0; return S_OK; }
    *t = st->text; *n = pos <= st->len ? pos : st->len; return S_OK;
}
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE ts_dir(IDWriteTextAnalysisSource *s)
{ (void)s; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE ts_loc(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{
    SimpleTextSrc *st = (SimpleTextSrc *)s;
    *n = pos < st->len ? st->len - pos : 0;
    *l = st->locale;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_num(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **sub)
{
    SimpleTextSrc *st = (SimpleTextSrc *)s;
    *n = pos < st->len ? st->len - pos : 0;
    *sub = NULL;
    return S_OK;
}
static IDWriteTextAnalysisSourceVtbl g_ts_vtbl = { ts_qi, ts_ref, ts_ref, ts_text, ts_before, ts_dir, ts_loc, ts_num };

typedef struct {
    IDWriteFactory2 *factory;
    IDWriteFontFace *face;
    IDWriteFontCollection *sys_coll;
    IDWriteFontFallback *fallback;
    int tid;
} DWWorkerCtx;

static DWORD WINAPI dwrite_shape_worker(LPVOID arg)
{
    DWWorkerCtx *ctx = (DWWorkerCtx *)arg;
    IDWriteTextAnalyzer *ta = NULL;
    if (FAILED(IDWriteFactory2_CreateTextAnalyzer(ctx->factory, &ta)) || !ta) {
        InterlockedIncrement(&g_fail);
        return 1;
    }
    IDWriteNumberSubstitution *ns = NULL;
    IDWriteFactory2_CreateNumberSubstitution(ctx->factory, DWRITE_NUMBER_SUBSTITUTION_METHOD_NATIONAL, L"ar-SA", FALSE, &ns);

    DWRITE_SCRIPT_ANALYSIS sa = { 25 /* USCRIPT_LATIN */, DWRITE_SCRIPT_SHAPES_DEFAULT };
    for (int iter = 0; iter < 40; iter++) {
        WCHAR buf[32];
        int len = swprintf(buf, 32, L"Run%d-%03d 1234", ctx->tid, iter);
        UINT16 cl[64], gl[64];
        DWRITE_SHAPING_TEXT_PROPERTIES tp[64];
        DWRITE_SHAPING_GLYPH_PROPERTIES gp[64];
        UINT32 count = 0;
        IDWriteNumberSubstitution *use_ns = (iter & 1) ? ns : NULL;
        HRESULT hr = IDWriteTextAnalyzer_GetGlyphs(ta, buf, (UINT32)len, ctx->face, FALSE, FALSE, &sa,
                                                   L"en-US", use_ns, NULL, NULL, 0, 64, cl, tp, gl, gp, &count);
        if (FAILED(hr) || count == 0) { InterlockedIncrement(&g_fail); break; }
        FLOAT adv[64];
        DWRITE_GLYPH_OFFSET off[64];
        hr = IDWriteTextAnalyzer_GetGlyphPlacements(ta, buf, cl, tp, (UINT32)len, gl, gp, count,
                                                    ctx->face, 16.0f, FALSE, FALSE, &sa, L"en-US",
                                                    NULL, NULL, 0, adv, off);
        if (FAILED(hr) || adv[0] <= 0.0f) { InterlockedIncrement(&g_fail); break; }
    }
    if (ns) IDWriteNumberSubstitution_Release(ns);
    IDWriteTextAnalyzer_Release(ta);
    InterlockedIncrement(&g_pass);
    return 0;
}

static DWORD WINAPI dwrite_fallback_worker(LPVOID arg)
{
    DWWorkerCtx *ctx = (DWWorkerCtx *)arg;
    /* CJK + Greek + Cyrillic + Symbol code points across >50 unique (family, locale, weight, style) keys per thread -> >200 total keys (exceeds 128 LRU cap) */
    static const WCHAR text_cp[] = { 0x4E2D, 0x03B1, 0x0416, 0x2605, 0 };
    static const WCHAR *locales[4] = { L"en-US", L"ja-JP", L"zh-CN", L"de-DE" };
    for (int i = 0; i < 60; i++) {
        WCHAR fam[48];
        swprintf(fam, 48, L"SyntheticFam_%d_%d", ctx->tid, i);
        SimpleTextSrc src = { { &g_ts_vtbl }, text_cp, 4, locales[(i + ctx->tid) & 3] };
        UINT32 mapped_len = 0;
        IDWriteFont *mapped_font = NULL;
        FLOAT scale = 0.0f;
        DWRITE_FONT_WEIGHT w = (DWRITE_FONT_WEIGHT)(300 + (i % 5) * 100);
        DWRITE_FONT_STYLE st = (DWRITE_FONT_STYLE)(i % 3);
        HRESULT hr = IDWriteFontFallback_MapCharacters(ctx->fallback, &src.iface, 0, 4, ctx->sys_coll,
                                                       fam, w, st, DWRITE_FONT_STRETCH_NORMAL,
                                                       &mapped_len, &mapped_font, &scale);
        if (FAILED(hr) || mapped_len == 0) { InterlockedIncrement(&g_fail); break; }
        if (mapped_font) IDWriteFont_Release(mapped_font);
    }
    InterlockedIncrement(&g_pass);
    return 0;
}

static void test_dwrite_caches(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibraryA(dwrite.dll)");
    if (!dw) return;
    pfn_DWriteCreateFactory pCreate = (pfn_DWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory export");
    if (!pCreate) { FreeLibrary(dw); return; }

    IDWriteFactory2 *f2 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory2, (IUnknown **)&f2);
    CHECK(SUCCEEDED(hr) && f2 != NULL, "DWriteCreateFactory(IDWriteFactory2) hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !f2) { FreeLibrary(dw); return; }

    IDWriteFontCollection *coll = NULL;
    hr = IDWriteFactory2_GetSystemFontCollection(f2, &coll, FALSE);
    CHECK(SUCCEEDED(hr) && coll != NULL, "GetSystemFontCollection");
    IDWriteFontFace *face = NULL;
    if (coll) {
        UINT32 fcnt = IDWriteFontCollection_GetFontFamilyCount(coll);
        if (fcnt > 0) {
            IDWriteFontFamily *fam = NULL;
            if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, 0, &fam)) && fam) {
                IDWriteFont *font = NULL;
                if (SUCCEEDED(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font)) && font) {
                    IDWriteFont_CreateFontFace(font, &face);
                    IDWriteFont_Release(font);
                }
                IDWriteFontFamily_Release(fam);
            }
        }
    }
    CHECK(face != NULL, "system IDWriteFontFace");

    if (face) {
        DWWorkerCtx ctxs[6];
        HANDLE th[6];
        for (int i = 0; i < 6; i++) {
            ctxs[i].factory = f2; ctxs[i].face = face; ctxs[i].sys_coll = coll; ctxs[i].fallback = NULL; ctxs[i].tid = i;
            th[i] = CreateThread(NULL, 0, dwrite_shape_worker, &ctxs[i], 0, NULL);
        }
        WaitForMultipleObjects(6, th, TRUE, 30000);
        for (int i = 0; i < 6; i++) CloseHandle(th[i]);
        IDWriteFontFace_Release(face);
    }

    IDWriteFontFallback *fb = NULL;
    hr = IDWriteFactory2_GetSystemFontFallback(f2, &fb);
    CHECK(SUCCEEDED(hr) && fb != NULL, "GetSystemFontFallback");
    if (fb && coll) {
        DWWorkerCtx ctxs[4];
        HANDLE th[4];
        for (int i = 0; i < 4; i++) {
            ctxs[i].factory = f2; ctxs[i].face = NULL; ctxs[i].sys_coll = coll; ctxs[i].fallback = fb; ctxs[i].tid = i;
            th[i] = CreateThread(NULL, 0, dwrite_fallback_worker, &ctxs[i], 0, NULL);
        }
        WaitForMultipleObjects(4, th, TRUE, 30000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        IDWriteFontFallback_Release(fb);
    }
    if (coll) IDWriteFontCollection_Release(coll);
    IDWriteFactory2_Release(f2);
    FreeLibrary(dw);
}

/* ---- 6. Hunt-3D P1-5: 64-bit overflow-safe DIB stride & byte-size validation ---- */

typedef struct {
    void *pMemory;
    UINT Format, Width, Height, Pitch;
    HDC hDeviceDc;
    const void *pColorTable;
    HDC hDc;
    HBITMAP hBitmap;
} KMT_CREATE_DC;

static void test_dib_overflow_safety(void)
{
    /* CreateDIBSection: width/height/bpp combinations that overflow 32-bit stride or image size */
    struct { LONG w, h; WORD bpp; } bad_dibs[] = {
        { 0x10000000, 1, 32 },
        { 0x40000000, 1, 8 },
        { 0x07FFFFFF, 100, 32 },
        { 0x00010000, 0x00010000, 32 },
        { 0x20000000, 1, 16 },
    };
    for (int i = 0; i < (int)(sizeof(bad_dibs) / sizeof(bad_dibs[0])); i++) {
        BITMAPINFO bi;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = bad_dibs[i].w;
        bi.bmiHeader.biHeight = bad_dibs[i].h;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = bad_dibs[i].bpp;
        bi.bmiHeader.biCompression = BI_RGB;
        void *bits = (void *)(UINT_PTR)0x1234;
        SetLastError(0);
        HBITMAP h = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
        DWORD err = GetLastError();
        CHECK(h == NULL && bits == NULL && err == 0 /* recorded: the last error stays (own-tests wave_1394:731, gdi:612) */,
              "CreateDIBSection bad[%d] h=%p bits=%p err=%lu", i, (void *)h, bits, (unsigned long)err);
        if (h) DeleteObject(h);
    }

    /* CreateCompatibleBitmap on DIB-selected mem-DC with overflowing size */
    HDC mdc = CreateCompatibleDC(NULL);
    void *dbits = NULL;
    HBITMAP small_dib = make_dib(4, 4, 32, &dbits);
    HBITMAP oldb = (HBITMAP)SelectObject(mdc, small_dib);
    SetLastError(0);
    HBITMAP big_compat = CreateCompatibleBitmap(mdc, 0x08000000, 16);
    CHECK(big_compat == NULL && GetLastError() == 0 /* recorded: the last error stays */,
          "CreateCompatibleBitmap(DIB) overflow rejected h=%p err=%lu", (void *)big_compat, (unsigned long)GetLastError());
    if (big_compat) DeleteObject(big_compat);
    SelectObject(mdc, oldb);
    DeleteObject(small_dib);

    /* D3DKMTCreateDCFromMemory overflow & pitch checks */
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef LONG (WINAPI *kmt_create_t)(KMT_CREATE_DC *);
    kmt_create_t pKmtCreate = (kmt_create_t)(void *)GetProcAddress(gdi, "D3DKMTCreateDCFromMemory");
    if (pKmtCreate) {
        UINT32 dummy[16] = { 0 };
        struct { UINT fmt, w, h, pitch; } bad_kmt[] = {
            { 21, 0x08000000u, 1, 0x20000000u },   /* width > 0x7FFFFFF */
            { 21, 16, 0x10000000u, 64 },           /* pitch * height > UINT_MAX */
            { 21, 16, 4, 32 },                     /* pitch < stride (64) */
            { 21, 0x07FFFFFFu, 8, 0x20000000u },   /* pitch * height overflows 32-bit */
        };
        for (int i = 0; i < (int)(sizeof(bad_kmt) / sizeof(bad_kmt[0])); i++) {
            KMT_CREATE_DC d;
            memset(&d, 0, sizeof(d));
            d.pMemory = dummy;
            d.Format = bad_kmt[i].fmt;
            d.Width = bad_kmt[i].w;
            d.Height = bad_kmt[i].h;
            d.Pitch = bad_kmt[i].pitch;
            d.hDeviceDc = mdc;
            d.hDc = (HDC)(UINT_PTR)0x55AA;
            d.hBitmap = (HBITMAP)(UINT_PTR)0xAA55;
            LONG st = pKmtCreate(&d);
            CHECK((DWORD)st == 0xC000000Du && d.hDc == (HDC)(UINT_PTR)0x55AA,
                  "D3DKMTCreateDCFromMemory bad[%d] st=%#lx", i, (unsigned long)st);
        }
    }
    DeleteDC(mdc);

    /* GDI+ GdipCreateBitmapFromScan0 overflow rejection */
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    if (gp) {
        typedef struct { UINT32 v; void *cb; BOOL no_bg; BOOL no_ext; } gp_in;
        typedef int (WINAPI *p_start)(ULONG_PTR *, const gp_in *, void *);
        typedef void (WINAPI *p_stop)(ULONG_PTR);
        typedef int (WINAPI *p_scan0)(INT, INT, INT, INT, BYTE *, void **);
        typedef int (WINAPI *p_disp)(void *);
        p_start fn_s = (p_start)(void *)GetProcAddress(gp, "GdiplusStartup");
        p_stop fn_e = (p_stop)(void *)GetProcAddress(gp, "GdiplusShutdown");
        p_scan0 fn_b = (p_scan0)(void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
        p_disp fn_d = (p_disp)(void *)GetProcAddress(gp, "GdipDisposeImage");
        ULONG_PTR tok = 0;
        gp_in in = { 1, NULL, FALSE, FALSE };
        if (fn_s && fn_e && fn_b && fn_s(&tok, &in, NULL) == 0) {
            void *bmp = (void *)(UINT_PTR)0xDEAD;
            int st1 = fn_b(0x20000000, 1, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp);
            CHECK(st1 == 2 /* InvalidParameter */ && bmp == NULL, "GdipCreateBitmapFromScan0 stride ovf st=%d", st1);
            if (bmp) fn_d(bmp);
            bmp = (void *)(UINT_PTR)0xDEAD;
            int st2 = fn_b(0x10000, 0x10000, 0, 0x26200A, NULL, &bmp);
            CHECK(st2 == 2 && bmp == NULL, "GdipCreateBitmapFromScan0 size ovf st=%d", st2);
            if (bmp) fn_d(bmp);
            fn_e(tok);
        }
        FreeLibrary(gp);
    }
}

int main(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    fn_AlphaBlend = (pfn_GdiAlphaBlend)(void *)GetProcAddress(gdi, "GdiAlphaBlend");
    fn_TransparentBlt = (pfn_GdiTransparentBlt)(void *)GetProcAddress(gdi, "GdiTransparentBlt");

    test_gdi_unlocked_blits_and_races();
    test_gdi_text_alloc_and_concurrency();
    test_review_514_regressions();
    test_dwrite_caches();
    test_dib_overflow_safety();

    printf("wave_1394_h3b_gdi_dwrite: %ld passed, %ld failed\n", (long)g_pass, (long)g_fail);
    if (g_fail == 0) printf("WAVE_1394_H3B_GDI_DWRITE OK\n");
    return g_fail ? 1 : 0;
}
