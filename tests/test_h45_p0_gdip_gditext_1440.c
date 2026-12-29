/*
 * Bug Hunt 45 P0/P1 regression test (H45-GGU-01, H45-GGU-08, H45-GGU-02, H45-GGU-04):
 *   1. H45-GGU-01 (src/gdi_text.cpp):
 *      - Long-string (>300 chars) & >64-range ANSI/Float GDI exports on both x86_64 and non-LAA i386:
 *        GetTextExtentPoint32A, GetTextExtentExPointA, DrawTextA, DrawTextExA,
 *        GetCharacterPlacementA/W, GetCharABCWidthsA, GetCharABCWidthsFloatW/A,
 *        GetCharWidth32A, GetCharWidthFloatW/A, GetGlyphIndicesA, ExtTextOutA,
 *        GetOutlineTextMetricsA, GdiGetCharDimensions.
 *   2. H45-GGU-08 (src/gdi_text.cpp):
 *      - PAGE_NOACCESS / bad pointers on CreateFontIndirectW/A/ExW/ExA, CreateFontW/A,
 *        EnumFontFamiliesW/A, EnumFontsW/A, EnumFontFamiliesExW/A, PolyTextOutA/W
 *        return failure cleanly with zero host SIGSEGV.
 *   3. H45-GGU-02 (src/gdiplus_draw.cpp):
 *      - GdipAddPathString (gp_obj_valid + long string), rotated GdipDrawString (actually renders
 *        non-zero pixels through registered path + family), rotated GdipDrawDriverString
 *        (GetGlyphOutlineW staging on non-LAA i386 + pixel output), and GdipMeasureString
 *        with NoWrap + >300 chars.
 *   4. H45-GGU-04 (src/gdiplus_image.cpp):
 *      - In-memory GIF89a (GCE + NETSCAPE2.0 + comment + GCT -> named_value / small_int / pv_to_prop)
 *        and in-memory TIFF with nested EXIF sub-IFD (ifd_props / gp_read_props / GpUnwindBox /
 *        GuardedMetaReaders / pv_to_prop) load cleanly and expose expected property items on both
 *        x86_64 and non-LAA i386, plus bad-pointer safety on GdipSetPropertyItem.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

static int CALLBACK dummy_enum_w(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type;
    if (lp) (*(int *)lp)++;
    return 0;
}
static int CALLBACK dummy_enum_a(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type;
    if (lp) (*(int *)lp)++;
    return 0;
}

/* ===================================================================== H45-GGU-01 & H45-GGU-08 */
static void test_gdi_text(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 512, 128);
    CHECK(dc && bm, "GDI DC/bitmap setup");
    if (!dc || !bm) return;
    HGDIOBJ old_bm = SelectObject(dc, bm);
    HFONT hf = CreateFontA(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                           ANSI_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                           ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_SWISS, "Arial");
    CHECK(hf != NULL, "CreateFontA Arial");
    HGDIOBJ old_f = hf ? SelectObject(dc, hf) : NULL;

    /* 400-char ANSI & UTF-16 strings (> 256 guest_array stack threshold -> >2 GiB glibc heap on non-LAA i386) */
    enum { LONG_N = 400 };
    char long_a[LONG_N + 16];
    WCHAR long_w[LONG_N + 16];
    for (int i = 0; i < LONG_N; i++) {
        char c = (i % 13 == 12) ? ' ' : (char)('A' + (i % 26));
        long_a[i] = c;
        long_w[i] = (WCHAR)(unsigned char)c;
    }
    long_a[LONG_N] = '\0';
    long_w[LONG_N] = 0;

    /* 1. GetTextExtentPoint32A (>300 chars + empty) */
    SIZE sz_a = { 0, 0 }, sz_w = { 0, 0 };
    CHECK(GetTextExtentPoint32A(dc, long_a, LONG_N, &sz_a) && sz_a.cx > 1000 && sz_a.cy > 0,
          "GetTextExtentPoint32A(400) cx=%ld cy=%ld", (long)sz_a.cx, (long)sz_a.cy);
    CHECK(GetTextExtentPoint32W(dc, long_w, LONG_N, &sz_w) && sz_a.cx == sz_w.cx && sz_a.cy == sz_w.cy,
          "GetTextExtentPoint32A vs W mismatch a=(%ld,%ld) w=(%ld,%ld)",
          (long)sz_a.cx, (long)sz_a.cy, (long)sz_w.cx, (long)sz_w.cy);
    SIZE sz0 = { 99, 99 };
    CHECK(GetTextExtentPoint32A(dc, "", 0, &sz0) && sz0.cx == 0,
          "GetTextExtentPoint32A(0) cx=%ld", (long)sz0.cx);

    /* 2. GetTextExtentExPointA (>300 chars with fit & dx) */
    int fit_a = 0;
    int dx_a[LONG_N];
    memset(dx_a, 0, sizeof(dx_a));
    SIZE sz_ex = { 0, 0 };
    CHECK(GetTextExtentExPointA(dc, long_a, LONG_N, sz_a.cx / 2, &fit_a, dx_a, &sz_ex) &&
          sz_ex.cx == sz_a.cx && fit_a > 50 && fit_a < LONG_N && dx_a[LONG_N - 1] == sz_a.cx &&
          dx_a[0] > 0 && dx_a[LONG_N - 1] > dx_a[0],
          "GetTextExtentExPointA(400) cx=%ld fit=%d dx0=%d dxLast=%d",
          (long)sz_ex.cx, fit_a, dx_a[0], dx_a[LONG_N - 1]);
    int fit0 = 77;
    CHECK(GetTextExtentExPointA(dc, "", 0, 100, &fit0, NULL, &sz0) && fit0 == 0 && sz0.cx == 0,
          "GetTextExtentExPointA(0) fit=%d cx=%ld", fit0, (long)sz0.cx);

    /* 3. DrawTextA & DrawTextExA (>300 chars: DT_CALCRECT, DT_WORDBREAK, real draw, DT_MODIFYSTRING) */
    RECT rc = { 0, 0, 200, 0 };
    int h_dt = DrawTextA(dc, long_a, LONG_N, &rc, DT_CALCRECT | DT_WORDBREAK);
    CHECK(h_dt > 32 && rc.bottom > rc.top && rc.right > rc.left,
          "DrawTextA(400, CALCRECT|WORDBREAK) h=%d rc=(%ld,%ld,%ld,%ld)",
          h_dt, (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom);
    RECT rc_draw = { 0, 0, 400, 120 };
    CHECK(DrawTextA(dc, long_a, LONG_N, &rc_draw, DT_WORDBREAK) > 0, "DrawTextA(400, draw)");

    DRAWTEXTPARAMS dtp;
    memset(&dtp, 0, sizeof(dtp));
    dtp.cbSize = sizeof(dtp);
    dtp.iTabLength = 4;
    RECT rc_ex = { 0, 0, 200, 0 };
    int h_dtex = DrawTextExA(dc, long_a, LONG_N, &rc_ex, DT_CALCRECT | DT_WORDBREAK | DT_EXPANDTABS, &dtp);
    CHECK(h_dtex > 32 && dtp.uiLengthDrawn == (UINT)LONG_N,
          "DrawTextExA(400) h=%d drawn=%u", h_dtex, dtp.uiLengthDrawn);

    char mod_a[LONG_N + 16];
    memcpy(mod_a, long_a, LONG_N + 1);
    RECT rc_ell = { 0, 0, 80, 32 };
    int h_ell = DrawTextExA(dc, mod_a, -1, &rc_ell, DT_SINGLELINE | DT_END_ELLIPSIS | DT_MODIFYSTRING, NULL);
    CHECK(h_ell > 0 && strstr(mod_a, "...") != NULL, "DrawTextExA(400, END_ELLIPSIS|MODIFYSTRING) h=%d", h_ell);

    /* 4. GetCharacterPlacementA & GetCharacterPlacementW (>300 chars) */
    char gcp_out_a[LONG_N + 4];
    WCHAR gcp_out_w[LONG_N + 4];
    UINT gcp_ord[LONG_N];
    int gcp_dx[LONG_N], gcp_caret[LONG_N];
    WCHAR gcp_gly[LONG_N];
    GCP_RESULTSA gcpa;
    memset(&gcpa, 0, sizeof(gcpa));
    memset(gcp_out_a, 0, sizeof(gcp_out_a));
    gcpa.lStructSize = sizeof(gcpa);
    gcpa.lpOutString = gcp_out_a;
    gcpa.lpOrder = gcp_ord;
    gcpa.lpDx = gcp_dx;
    gcpa.lpCaretPos = gcp_caret;
    gcpa.lpGlyphs = gcp_gly;
    gcpa.nGlyphs = LONG_N;
    DWORD gcp_ra = GetCharacterPlacementA(dc, long_a, LONG_N, 0, &gcpa, 0);
    CHECK(gcp_ra != 0 && LOWORD(gcp_ra) == (WORD)sz_a.cx && gcpa.nGlyphs == (UINT)LONG_N &&
          memcmp(gcp_out_a, long_a, LONG_N) == 0 && gcp_dx[0] > 0 && gcp_caret[1] == gcp_dx[0],
          "GetCharacterPlacementA(400) ret=0x%lx nGlyphs=%u", (unsigned long)gcp_ra, gcpa.nGlyphs);

    GCP_RESULTSW gcpw;
    memset(&gcpw, 0, sizeof(gcpw));
    memset(gcp_out_w, 0, sizeof(gcp_out_w));
    gcpw.lStructSize = sizeof(gcpw);
    gcpw.lpOutString = gcp_out_w;
    gcpw.lpOrder = gcp_ord;
    gcpw.lpDx = gcp_dx;
    gcpw.lpCaretPos = gcp_caret;
    gcpw.lpGlyphs = gcp_gly;
    gcpw.nGlyphs = LONG_N;
    DWORD gcp_rw = GetCharacterPlacementW(dc, long_w, LONG_N, 0, &gcpw, 0);
    CHECK(gcp_rw != 0 && LOWORD(gcp_rw) == (WORD)sz_w.cx && gcpw.nGlyphs == (UINT)LONG_N &&
          memcmp(gcp_out_w, long_w, LONG_N * sizeof(WCHAR)) == 0,
          "GetCharacterPlacementW(400) ret=0x%lx nGlyphs=%u", (unsigned long)gcp_rw, gcpw.nGlyphs);

    /* 5. GetCharABCWidthsA / FloatW / FloatA (>32 chars: 0..255 = 256 chars) */
    ABC abc_a[256];
    memset(abc_a, 0, sizeof(abc_a));
    CHECK(GetCharABCWidthsA(dc, 0, 255, abc_a) && abc_a['A'].abcB > 0 && abc_a['W'].abcB > 0,
          "GetCharABCWidthsA(0..255) A.B=%u W.B=%u", abc_a['A'].abcB, abc_a['W'].abcB);

    ABCFLOAT abcf_w[256], abcf_a[256];
    memset(abcf_w, 0, sizeof(abcf_w));
    memset(abcf_a, 0, sizeof(abcf_a));
    CHECK(GetCharABCWidthsFloatW(dc, 0, 255, abcf_w) && abcf_w['A'].abcfB > 0.f,
          "GetCharABCWidthsFloatW(0..255) A.B=%.1f", abcf_w['A'].abcfB);
    CHECK(GetCharABCWidthsFloatA(dc, 0, 255, abcf_a) && abcf_a['A'].abcfB > 0.f &&
          abcf_a['A'].abcfB == abcf_w['A'].abcfB,
          "GetCharABCWidthsFloatA(0..255) A.B=%.1f", abcf_a['A'].abcfB);

    /* 6. GetCharWidth32A / FloatW / FloatA (>64 chars: 0..255 = 256 chars) */
    int cw_a[256];
    memset(cw_a, 0, sizeof(cw_a));
    CHECK(GetCharWidth32A(dc, 0, 255, cw_a) && cw_a['A'] > 0 && cw_a['W'] >= cw_a['I'],
          "GetCharWidth32A(0..255) A=%d W=%d", cw_a['A'], cw_a['W']);

    float cwf_w[256], cwf_a[256];
    memset(cwf_w, 0, sizeof(cwf_w));
    memset(cwf_a, 0, sizeof(cwf_a));
    CHECK(GetCharWidthFloatW(dc, 0, 255, cwf_w) && cwf_w['A'] > 0.f,
          "GetCharWidthFloatW(0..255) A=%.3f", cwf_w['A']);
    CHECK(GetCharWidthFloatA(dc, 0, 255, cwf_a) && cwf_a['A'] > 0.f && cwf_a['A'] == cwf_w['A'],
          "GetCharWidthFloatA(0..255) A=%.3f", cwf_a['A']);

    /* 7. GetGlyphIndicesA (>300 chars) */
    WORD gi_a[LONG_N];
    memset(gi_a, 0, sizeof(gi_a));
    DWORD gi_r = GetGlyphIndicesA(dc, long_a, LONG_N, gi_a, 0);
    CHECK(gi_r == (DWORD)LONG_N && gi_a[0] != 0 && gi_a[LONG_N - 1] != 0,
          "GetGlyphIndicesA(400) ret=%lu gi0=%u giLast=%u", (unsigned long)gi_r, gi_a[0], gi_a[LONG_N - 1]);

    /* 8. Siblings: ExtTextOutA (>300 chars), GetOutlineTextMetricsA, GdiGetCharDimensions */
    CHECK(ExtTextOutA(dc, 0, 0, 0, NULL, long_a, LONG_N, NULL), "ExtTextOutA(400)");
    UINT otm_sz = GetOutlineTextMetricsA(dc, 0, NULL);
    CHECK(otm_sz >= sizeof(OUTLINETEXTMETRICA), "GetOutlineTextMetricsA size=%u", otm_sz);
    if (otm_sz >= sizeof(OUTLINETEXTMETRICA)) {
        BYTE *otm_buf = (BYTE *)calloc(1, otm_sz);
        if (otm_buf) {
            UINT got = GetOutlineTextMetricsA(dc, otm_sz, (LPOUTLINETEXTMETRICA)otm_buf);
            CHECK(got == otm_sz && ((OUTLINETEXTMETRICA *)otm_buf)->otmSize == otm_sz,
                  "GetOutlineTextMetricsA fill got=%u want=%u", got, otm_sz);
            free(otm_buf);
        }
    }
    typedef LONG (WINAPI *GdiGetCharDimensions_fn)(HDC, LPTEXTMETRICW, LONG *);
    GdiGetCharDimensions_fn pGdiGetCharDimensions =
        (GdiGetCharDimensions_fn)(void *)GetProcAddress(GetModuleHandleA("gdi32.dll"), "GdiGetCharDimensions");
    if (pGdiGetCharDimensions) {
        TEXTMETRICW tmw;
        LONG ch_h = 0;
        LONG avg = pGdiGetCharDimensions(dc, &tmw, &ch_h);
        CHECK(avg > 0 && ch_h > 0, "GdiGetCharDimensions avg=%ld h=%ld", (long)avg, (long)ch_h);
    }

    /* 9. H45-GGU-08: PAGE_NOACCESS / bad pointers on CreateFontIndirect*, CreateFont*, EnumFont*, PolyTextOut* */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard pages");
    if (pages) {
        BYTE *bad = pages + 0x1000;
        DWORD oldp = 0;
        CHECK(VirtualProtect(bad, 0x1000, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");

        CHECK(CreateFontIndirectW((const LOGFONTW *)bad) == NULL, "CreateFontIndirectW(NOACCESS)");
        CHECK(CreateFontIndirectA((const LOGFONTA *)bad) == NULL, "CreateFontIndirectA(NOACCESS)");
        CHECK(CreateFontIndirectExW((const ENUMLOGFONTEXDVW *)bad) == NULL, "CreateFontIndirectExW(NOACCESS)");
        CHECK(CreateFontIndirectExA((const ENUMLOGFONTEXDVA *)bad) == NULL, "CreateFontIndirectExA(NOACCESS)");
        /* Straddling header valid + tail NOACCESS */
        CHECK(CreateFontIndirectExW((const ENUMLOGFONTEXDVW *)(bad - sizeof(LOGFONTW))) == NULL,
              "CreateFontIndirectExW(straddle)");
        CHECK(CreateFontIndirectExA((const ENUMLOGFONTEXDVA *)(bad - sizeof(LOGFONTA))) == NULL,
              "CreateFontIndirectExA(straddle)");
        CHECK(CreateFontW(-12, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, (LPCWSTR)bad) == NULL,
              "CreateFontW(NOACCESS face)");
        CHECK(CreateFontA(-12, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, (LPCSTR)bad) == NULL,
              "CreateFontA(NOACCESS face)");

        int calls = 0;
        CHECK(EnumFontFamiliesW(dc, (LPCWSTR)bad, (FONTENUMPROCW)dummy_enum_w, (LPARAM)&calls) == 0,
              "EnumFontFamiliesW(NOACCESS)");
        CHECK(EnumFontFamiliesA(dc, (LPCSTR)bad, (FONTENUMPROCA)dummy_enum_a, (LPARAM)&calls) == 0,
              "EnumFontFamiliesA(NOACCESS)");
        CHECK(EnumFontsW(dc, (LPCWSTR)bad, (FONTENUMPROCW)dummy_enum_w, (LPARAM)&calls) == 0,
              "EnumFontsW(NOACCESS)");
        CHECK(EnumFontsA(dc, (LPCSTR)bad, (FONTENUMPROCA)dummy_enum_a, (LPARAM)&calls) == 0,
              "EnumFontsA(NOACCESS)");
        CHECK(EnumFontFamiliesExW(dc, (LPLOGFONTW)bad, (FONTENUMPROCW)dummy_enum_w, (LPARAM)&calls, 0) == 0,
              "EnumFontFamiliesExW(NOACCESS)");
        CHECK(EnumFontFamiliesExA(dc, (LPLOGFONTA)bad, (FONTENUMPROCA)dummy_enum_a, (LPARAM)&calls, 0) == 0,
              "EnumFontFamiliesExA(NOACCESS)");
        CHECK(calls == 0, "enum callback should not run on NOACCESS (calls=%d)", calls);

        CHECK(!PolyTextOutA(dc, (const POLYTEXTA *)bad, 1), "PolyTextOutA(NOACCESS)");
        CHECK(!PolyTextOutW(dc, (const POLYTEXTW *)bad, 1), "PolyTextOutW(NOACCESS)");
        CHECK(!PolyTextOutA(dc, (const POLYTEXTA *)(bad - 8), 1), "PolyTextOutA(straddle)");
        POLYTEXTA pt_ok;
        memset(&pt_ok, 0, sizeof(pt_ok));
        pt_ok.x = 2; pt_ok.y = 2; pt_ok.n = LONG_N; pt_ok.lpstr = long_a;
        CHECK(PolyTextOutA(dc, &pt_ok, 1), "PolyTextOutA(valid 400 chars)");

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    if (old_f) SelectObject(dc, old_f);
    if (hf) DeleteObject(hf);
    SelectObject(dc, old_bm);
    DeleteObject(bm);
    DeleteDC(dc);
}

/* ===================================================================== H45-GGU-02 & H45-GGU-04 */
typedef struct GdiplusStartupInput_ {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GdiplusStartupInput_;
typedef struct GpRectF_ { float X, Y, Width, Height; } GpRectF_;
typedef struct GpPointF_ { float X, Y; } GpPointF_;
typedef struct GpPropItem_ { UINT id; ULONG length; WORD type; void *value; } GpPropItem_;

typedef int (WINAPI *GdiplusStartup_fn)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
typedef void (WINAPI *GdiplusShutdown_fn)(ULONG_PTR);
typedef int (WINAPI *GdipCreateBitmapFromScan0_fn)(INT, INT, INT, INT, BYTE *, void **);
typedef int (WINAPI *GdipCreateBitmapFromStream_fn)(IStream *, void **);
typedef int (WINAPI *GdipDisposeImage_fn)(void *);
typedef int (WINAPI *GdipGetImageGraphicsContext_fn)(void *, void **);
typedef int (WINAPI *GdipDeleteGraphics_fn)(void *);
typedef int (WINAPI *GdipGraphicsClear_fn)(void *, DWORD);
typedef int (WINAPI *GdipRotateWorldTransform_fn)(void *, float, INT);
typedef int (WINAPI *GdipTranslateWorldTransform_fn)(void *, float, float, INT);
typedef int (WINAPI *GdipResetWorldTransform_fn)(void *);
typedef int (WINAPI *GdipCreateSolidFill_fn)(DWORD, void **);
typedef int (WINAPI *GdipDeleteBrush_fn)(void *);
typedef int (WINAPI *GdipNewInstalledFontCollection_fn)(void **);
typedef int (WINAPI *GdipGetFontCollectionFamilyList_fn)(void *, INT, void **, INT *);
typedef int (WINAPI *GdipCreateFont_fn)(const void *, float, INT, INT, void **);
typedef int (WINAPI *GdipDeleteFont_fn)(void *);
typedef int (WINAPI *GdipCreateStringFormat_fn)(INT, WORD, void **);
typedef int (WINAPI *GdipDeleteStringFormat_fn)(void *);
typedef int (WINAPI *GdipCreatePath_fn)(INT, void **);
typedef int (WINAPI *GdipDeletePath_fn)(void *);
typedef int (WINAPI *GdipGetPointCount_fn)(void *, INT *);
typedef int (WINAPI *GdipAddPathString_fn)(void *, const WCHAR *, INT, const void *, INT, float, const GpRectF_ *, const void *);
typedef int (WINAPI *GdipDrawString_fn)(void *, const WCHAR *, INT, const void *, const GpRectF_ *, const void *, const void *);
typedef int (WINAPI *GdipDrawDriverString_fn)(void *, const WORD *, INT, const void *, const void *, const GpPointF_ *, INT, const void *);
typedef int (WINAPI *GdipMeasureString_fn)(void *, const WCHAR *, INT, const void *, const GpRectF_ *, const void *, GpRectF_ *, INT *, INT *);
typedef int (WINAPI *GdipBitmapGetPixel_fn)(void *, INT, INT, DWORD *);
typedef int (WINAPI *GdipGetPropertyCount_fn)(void *, UINT *);
typedef int (WINAPI *GdipGetPropertyItemSize_fn)(void *, UINT, UINT *);
typedef int (WINAPI *GdipGetPropertyItem_fn)(void *, UINT, UINT, GpPropItem_ *);
typedef int (WINAPI *GdipSetPropertyItem_fn)(void *, const GpPropItem_ *);
typedef int (WINAPI *GdipRemovePropertyItem_fn)(void *, UINT);

static int count_nonwhite_pixels(GdipBitmapGetPixel_fn getpx, void *bmp, int w, int h)
{
    int cnt = 0;
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            DWORD px = 0xFFFFFFFFu;
            if (getpx(bmp, x, y, &px) == 0 && (px & 0x00FFFFFFu) != 0x00FFFFFFu) cnt++;
        }
    }
    return cnt;
}

static IStream *stream_from_bytes(const BYTE *data, size_t len)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!hg) return NULL;
    void *p = GlobalLock(hg);
    if (!p) { GlobalFree(hg); return NULL; }
    memcpy(p, data, len);
    GlobalUnlock(hg);
    IStream *stm = NULL;
    if (CreateStreamOnHGlobal(hg, TRUE, &stm) != S_OK) {
        GlobalFree(hg);
        return NULL;
    }
    return stm;
}

static void put_u16_le(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put_u32_le(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

/* Minimal valid 1x1 GIF89a with GCT, NETSCAPE2.0 loop=3, Comment "hello-gif", GCE delay=10 + transparent=0 */
static const BYTE kTestGif[] = {
    'G','I','F','8','9','a',
    1,0, 1,0, 0x80, 0, 0,             /* 1x1, GCT flag=1, 2 entries, bg=0 */
    0x11,0x22,0x33, 0xFF,0xFF,0xFF,   /* 2 RGB palette entries */
    /* NETSCAPE2.0 Application Extension (loop count = 3) */
    0x21, 0xFF, 0x0B,
    'N','E','T','S','C','A','P','E','2','.','0',
    0x03, 0x01, 0x03, 0x00, 0x00,
    /* Comment Extension: "hello-gif" */
    0x21, 0xFE, 0x09,
    'h','e','l','l','o','-','g','i','f',
    0x00,
    /* Graphic Control Extension: transparent=1, delay=10, trans_idx=0 */
    0x21, 0xF9, 0x04, 0x01, 0x0A, 0x00, 0x00, 0x00,
    /* Image Descriptor + 1x1 LZW data */
    0x2C, 0,0, 0,0, 1,0, 1,0, 0x00,
    0x02, 0x02, 0x44, 0x01, 0x00,
    0x3B
};

/* Build minimal valid 1x1 24bpp RGB little-endian TIFF with IFD0 ImageDescription + nested EXIF sub-IFD */
static size_t build_test_tiff(BYTE *b, size_t cap)
{
    if (cap < 512) return 0;
    memset(b, 0, 512);
    /* Header: 'II', 42, IFD0 @ 8 */
    b[0] = 'I'; b[1] = 'I'; put_u16_le(b + 2, 42); put_u32_le(b + 4, 8);
    /* IFD0 @ 8: 10 entries -> size 2 + 10*12 + 4 = 126 bytes (ends @ 134) */
    const uint32_t off_bps = 140;     /* 3 x SHORT (6B) */
    const uint32_t off_px  = 152;     /* 3B RGB pixel */
    const uint32_t off_desc = 160;    /* "hello-tiff\0" (11B) */
    const uint32_t off_exif = 180;    /* EXIF sub-IFD */
    const uint32_t off_rat  = 240;    /* ExposureTime RATIONAL (8B) */

    put_u16_le(b + 8, 10);
    BYTE *e = b + 10;
    /* Helper: tag, type, count, val_or_off */
    #define TENT(tag, typ, cnt, val) do { \
        put_u16_le(e, (tag)); put_u16_le(e + 2, (typ)); \
        put_u32_le(e + 4, (cnt)); put_u32_le(e + 8, (val)); e += 12; \
    } while (0)
    TENT(256, 4, 1, 1);          /* ImageWidth = 1 */
    TENT(257, 4, 1, 1);          /* ImageLength = 1 */
    TENT(258, 3, 3, off_bps);    /* BitsPerSample = 8,8,8 */
    TENT(259, 3, 1, 1);          /* Compression = None */
    TENT(262, 3, 1, 2);          /* Photometric = RGB */
    TENT(270, 2, 11, off_desc);  /* ImageDescription = "hello-tiff" */
    TENT(273, 4, 1, off_px);     /* StripOffsets */
    TENT(277, 3, 1, 3);          /* SamplesPerPixel = 3 */
    TENT(279, 4, 1, 3);          /* StripByteCounts = 3 */
    TENT(0x8769, 4, 1, off_exif);/* ExifIFDPointer */
    put_u32_le(e, 0);            /* next IFD = 0 */

    put_u16_le(b + off_bps + 0, 8);
    put_u16_le(b + off_bps + 2, 8);
    put_u16_le(b + off_bps + 4, 8);
    b[off_px] = 0x40; b[off_px + 1] = 0x80; b[off_px + 2] = 0xC0;
    memcpy(b + off_desc, "hello-tiff", 11);

    /* EXIF sub-IFD @ 180: 2 entries */
    put_u16_le(b + off_exif, 2);
    e = b + off_exif + 2;
    TENT(0x829A, 5, 1, off_rat);              /* ExposureTime = 1/125 */
    TENT(0x9000, 7, 4, 0x30323230u);          /* ExifVersion = "0220" inline */
    put_u32_le(e, 0);
    #undef TENT

    put_u32_le(b + off_rat, 1);
    put_u32_le(b + off_rat + 4, 125);
    return 260;
}

static void test_gdiplus(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibraryA(gdiplus.dll)");
    if (!gp) return;

    #define GP_SYM(name) name##_fn p##name = (name##_fn)(void *)GetProcAddress(gp, #name); CHECK(p##name != NULL, "GetProcAddress(" #name ")")
    GP_SYM(GdiplusStartup);
    GP_SYM(GdiplusShutdown);
    GP_SYM(GdipCreateBitmapFromScan0);
    GP_SYM(GdipCreateBitmapFromStream);
    GP_SYM(GdipDisposeImage);
    GP_SYM(GdipGetImageGraphicsContext);
    GP_SYM(GdipDeleteGraphics);
    GP_SYM(GdipGraphicsClear);
    GP_SYM(GdipRotateWorldTransform);
    GP_SYM(GdipTranslateWorldTransform);
    GP_SYM(GdipResetWorldTransform);
    GP_SYM(GdipCreateSolidFill);
    GP_SYM(GdipDeleteBrush);
    GP_SYM(GdipNewInstalledFontCollection);
    GP_SYM(GdipGetFontCollectionFamilyList);
    GP_SYM(GdipCreateFont);
    GP_SYM(GdipDeleteFont);
    GP_SYM(GdipCreateStringFormat);
    GP_SYM(GdipDeleteStringFormat);
    GP_SYM(GdipCreatePath);
    GP_SYM(GdipDeletePath);
    GP_SYM(GdipGetPointCount);
    GP_SYM(GdipAddPathString);
    GP_SYM(GdipDrawString);
    GP_SYM(GdipDrawDriverString);
    GP_SYM(GdipMeasureString);
    GP_SYM(GdipBitmapGetPixel);
    GP_SYM(GdipGetPropertyCount);
    GP_SYM(GdipGetPropertyItemSize);
    GP_SYM(GdipGetPropertyItem);
    GP_SYM(GdipSetPropertyItem);
    GP_SYM(GdipRemovePropertyItem);
    #undef GP_SYM

    ULONG_PTR tok = 0;
    GdiplusStartupInput_ si = { 1, NULL, FALSE, FALSE };
    int st = pGdiplusStartup(&tok, &si, NULL);
    CHECK(st == 0, "GdiplusStartup st=%d", st);
    if (st != 0) return;

    void *bmp = NULL, *gfx = NULL, *brush = NULL, *ifc = NULL, *fam = NULL, *font = NULL, *fmt = NULL;
    CHECK(pGdipCreateBitmapFromScan0(256, 256, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp, "create bitmap");
    CHECK(pGdipGetImageGraphicsContext(bmp, &gfx) == 0 && gfx, "create gfx");
    CHECK(pGdipCreateSolidFill(0xFF000000u, &brush) == 0 && brush, "create brush");
    CHECK(pGdipNewInstalledFontCollection(&ifc) == 0 && ifc, "installed font coll");
    INT found = 0;
    CHECK(pGdipGetFontCollectionFamilyList(ifc, 1, &fam, &found) == 0 && found == 1 && fam, "family list");
    CHECK(pGdipCreateFont(fam, 28.f, 0, 2 /* UnitPixel */, &font) == 0 && font, "create font");
    CHECK(pGdipCreateStringFormat(0x1000 /* NoWrap */, 0, &fmt) == 0 && fmt, "create fmt");

    if (bmp && gfx && brush && fam && font && fmt) {
        /* 3a. GdipAddPathString gp_obj_valid + long string */
        void *path = NULL;
        CHECK(pGdipCreatePath(0, &path) == 0 && path, "GdipCreatePath");
        if (path) {
            int fake[8] = { 0 };
            GpRectF_ pr = { 0.f, 0.f, 0.f, 0.f };
            CHECK(pGdipAddPathString(fake, L"Hello", 5, fam, 0, 28.f, &pr, NULL) == 2 /* InvalidParameter */,
                  "GdipAddPathString rejects invalid path");
            CHECK(pGdipAddPathString(path, L"Hello", 5, fake, 0, 28.f, &pr, NULL) == 2,
                  "GdipAddPathString rejects invalid family");
            CHECK(pGdipAddPathString(path, L"Hello@W&g", 9, fam, 0, 28.f, &pr, NULL) == 0,
                  "GdipAddPathString valid");
            INT pts = 0;
            CHECK(pGdipGetPointCount(path, &pts) == 0 && pts > 20, "GdipAddPathString pts=%d", pts);
            pGdipDeletePath(path);
        }

        /* 3b. Rotated GdipDrawString (must succeed & render pixels via registered path + family!) */
        pGdipGraphicsClear(gfx, 0xFFFFFFFFu);
        pGdipResetWorldTransform(gfx);
        pGdipTranslateWorldTransform(gfx, 40.f, 40.f, 0);
        pGdipRotateWorldTransform(gfx, 30.f, 0);
        GpRectF_ dr = { 0.f, 0.f, 200.f, 100.f };
        st = pGdipDrawString(gfx, L"Rotated@W&g", 11, font, &dr, NULL, brush);
        CHECK(st == 0, "rotated GdipDrawString st=%d", st);
        int rot_px = count_nonwhite_pixels(pGdipBitmapGetPixel, bmp, 256, 256);
        CHECK(rot_px > 40, "rotated GdipDrawString rendered pixels=%d", rot_px);

        /* 3c. Rotated GdipDrawDriverString (exercises append_glyph_outline GetGlyphOutlineW staging!) */
        pGdipGraphicsClear(gfx, 0xFFFFFFFFu);
        const WCHAR drv_s[] = L"Driver@W&g0123456789";
        GpPointF_ drv_pos = { 10.f, 60.f };
        st = pGdipDrawDriverString(gfx, (const WORD *)drv_s, 20, font, brush, &drv_pos,
                                   1 /* CmapLookup */ | 4 /* RealizedAdvance */, NULL);
        CHECK(st == 0, "rotated GdipDrawDriverString st=%d", st);
        int drv_px = count_nonwhite_pixels(pGdipBitmapGetPixel, bmp, 256, 256);
        CHECK(drv_px > 40, "rotated GdipDrawDriverString rendered pixels=%d", drv_px);

        /* 3d. GdipMeasureString NoWrap > 300 chars (exercises GuestStage<int, 256> in gdiplus_draw.cpp!) */
        pGdipResetWorldTransform(gfx);
        WCHAR long_w[401];
        for (int i = 0; i < 400; i++) long_w[i] = (WCHAR)(L'A' + (i % 26));
        long_w[400] = 0;
        GpRectF_ lay = { 0.f, 0.f, 5000.f, 100.f };
        GpRectF_ bnd = { 0, 0, 0, 0 };
        INT fitted = 0, lines = 0;
        st = pGdipMeasureString(gfx, long_w, 400, font, &lay, fmt, &bnd, &fitted, &lines);
        CHECK(st == 0 && bnd.Width > 500.f && fitted > 100 && lines >= 1,
              "GdipMeasureString(400, NoWrap) st=%d w=%.1f fit=%d lines=%d", st, bnd.Width, fitted, lines);
    }

    /* 4a. H45-GGU-04: GIF89a metadata properties (named_value <2GiB staging, small_int, gif_props, pv_to_prop) */
    {
        IStream *stm = stream_from_bytes(kTestGif, sizeof(kTestGif));
        CHECK(stm != NULL, "GIF stream");
        if (stm) {
            void *gimg = NULL;
            st = pGdipCreateBitmapFromStream(stm, &gimg);
            CHECK(st == 0 && gimg != NULL, "GdipCreateBitmapFromStream(GIF) st=%d", st);
            if (gimg) {
                UINT pcnt = 0;
                CHECK(pGdipGetPropertyCount(gimg, &pcnt) == 0 && pcnt >= 4, "GIF prop count=%u", pcnt);

                UINT sz = 0;
                /* PropertyTagLoopCount = 0x5101 -> SHORT 3 */
                CHECK(pGdipGetPropertyItemSize(gimg, 0x5101, &sz) == 0 && sz >= sizeof(GpPropItem_) + 2,
                      "GIF LoopCount size=%u", sz);
                if (sz >= sizeof(GpPropItem_) + 2) {
                    BYTE *ib = (BYTE *)calloc(1, sz);
                    GpPropItem_ *pi = (GpPropItem_ *)ib;
                    CHECK(pGdipGetPropertyItem(gimg, 0x5101, sz, pi) == 0 &&
                          pi->length == 2 && *(SHORT *)pi->value == 3,
                          "GIF LoopCount value=%d", pi->value ? *(SHORT *)pi->value : -1);
                    free(ib);
                }

                /* PropertyTagFrameDelay = 0x5100 -> LONG 10 */
                sz = 0;
                CHECK(pGdipGetPropertyItemSize(gimg, 0x5100, &sz) == 0 && sz >= sizeof(GpPropItem_) + 4,
                      "GIF FrameDelay size=%u", sz);
                if (sz >= sizeof(GpPropItem_) + 4) {
                    BYTE *ib = (BYTE *)calloc(1, sz);
                    GpPropItem_ *pi = (GpPropItem_ *)ib;
                    CHECK(pGdipGetPropertyItem(gimg, 0x5100, sz, pi) == 0 &&
                          pi->length == 4 && *(LONG *)pi->value == 10,
                          "GIF FrameDelay value=%ld", pi->value ? (long)*(LONG *)pi->value : -1L);
                    free(ib);
                }

                /* PropertyTagExifUserComment = 0x9286 -> "hello-gif" */
                sz = 0;
                CHECK(pGdipGetPropertyItemSize(gimg, 0x9286, &sz) == 0 && sz >= sizeof(GpPropItem_) + 10,
                      "GIF Comment size=%u", sz);
                if (sz >= sizeof(GpPropItem_) + 10) {
                    BYTE *ib = (BYTE *)calloc(1, sz);
                    GpPropItem_ *pi = (GpPropItem_ *)ib;
                    CHECK(pGdipGetPropertyItem(gimg, 0x9286, sz, pi) == 0 &&
                          pi->value && strcmp((const char *)pi->value, "hello-gif") == 0,
                          "GIF Comment value='%s'", pi->value ? (const char *)pi->value : "(null)");
                    free(ib);
                }

                pGdipDisposeImage(gimg);
            }
            stm->lpVtbl->Release(stm);
        }
    }

    /* 4b. H45-GGU-04: TIFF with nested EXIF sub-IFD (ifd_props, gp_read_props, GpUnwindBox, GuardedMetaReaders) */
    {
        BYTE tiff_buf[512];
        size_t tiff_len = build_test_tiff(tiff_buf, sizeof(tiff_buf));
        IStream *stm = stream_from_bytes(tiff_buf, tiff_len);
        CHECK(stm != NULL, "TIFF stream");
        if (stm) {
            void *timg = NULL;
            st = pGdipCreateBitmapFromStream(stm, &timg);
            CHECK(st == 0 && timg != NULL, "GdipCreateBitmapFromStream(TIFF) st=%d", st);
            if (timg) {
                UINT pcnt = 0;
                CHECK(pGdipGetPropertyCount(timg, &pcnt) == 0 && pcnt >= 2, "TIFF prop count=%u", pcnt);

                /* IFD0 ImageDescription = 0x010e -> "hello-tiff" */
                UINT sz = 0;
                CHECK(pGdipGetPropertyItemSize(timg, 0x010e, &sz) == 0 && sz >= sizeof(GpPropItem_) + 11,
                      "TIFF ImageDescription size=%u", sz);
                if (sz >= sizeof(GpPropItem_) + 11) {
                    BYTE *ib = (BYTE *)calloc(1, sz);
                    GpPropItem_ *pi = (GpPropItem_ *)ib;
                    CHECK(pGdipGetPropertyItem(timg, 0x010e, sz, pi) == 0 &&
                          pi->value && strcmp((const char *)pi->value, "hello-tiff") == 0,
                          "TIFF ImageDescription value='%s'", pi->value ? (const char *)pi->value : "(null)");
                    free(ib);
                }

                /* Flattened EXIF sub-IFD tag 0x9000 (ExifVersion = "0220") */
                sz = 0;
                CHECK(pGdipGetPropertyItemSize(timg, 0x9000, &sz) == 0 && sz >= sizeof(GpPropItem_) + 4,
                      "TIFF EXIF 0x9000 size=%u", sz);
                if (sz >= sizeof(GpPropItem_) + 4) {
                    BYTE *ib = (BYTE *)calloc(1, sz);
                    GpPropItem_ *pi = (GpPropItem_ *)ib;
                    CHECK(pGdipGetPropertyItem(timg, 0x9000, sz, pi) == 0 &&
                          pi->length == 4 && memcmp(pi->value, "0220", 4) == 0,
                          "TIFF EXIF 0x9000 mismatch len=%lu", (unsigned long)pi->length);
                    free(ib);
                }

                /* Bad pointer safety on GdipSetPropertyItem */
                BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
                if (pg) {
                    CHECK(pGdipSetPropertyItem(timg, (const GpPropItem_ *)pg) == 2 /* InvalidParameter */,
                          "GdipSetPropertyItem(NOACCESS)");
                    GpPropItem_ bad_val = { 0x1234, 16, 1, pg };
                    CHECK(pGdipSetPropertyItem(timg, &bad_val) == 2 /* InvalidParameter */,
                          "GdipSetPropertyItem(NOACCESS value)");
                    VirtualFree(pg, 0, MEM_RELEASE);
                }

                /* Valid GdipSetPropertyItem + GdipRemovePropertyItem round-trip */
                const char custom[] = "custom-tag";
                GpPropItem_ set_it = { 0x7777, (ULONG)sizeof(custom), 2 /* ASCII */, (void *)custom };
                CHECK(pGdipSetPropertyItem(timg, &set_it) == 0, "GdipSetPropertyItem valid");
                CHECK(pGdipRemovePropertyItem(timg, 0x7777) == 0, "GdipRemovePropertyItem valid");

                pGdipDisposeImage(timg);
            }
            stm->lpVtbl->Release(stm);
        }
    }

    if (fmt) pGdipDeleteStringFormat(fmt);
    if (font) pGdipDeleteFont(font);
    if (brush) pGdipDeleteBrush(brush);
    if (gfx) pGdipDeleteGraphics(gfx);
    if (bmp) pGdipDisposeImage(bmp);
    pGdiplusShutdown(tok);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_gdi_text();
    test_gdiplus();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H45_P0_GDIP_GDITEXT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H45_P0_GDIP_GDITEXT_1440 OK\n");
    return 0;
}
