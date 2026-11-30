/* gdi32 fonts: matching and the process-wide face cache, metrics, kerning, charsets, font resources,
 * enumeration. `gdifont.exe bench` times the font paths programs hit per frame (CreateFont + SelectObject
 * + GetTextMetrics/GetTextExtent, text output). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static HDC dib_dc(int w, int h, DWORD **bits)
{
    BITMAPINFO bi = { 0 };
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    void *p = NULL;
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &p, NULL, 0);
    HDC dc = CreateCompatibleDC(NULL);
    SelectObject(dc, bm);
    if (bits) *bits = (DWORD *)p;
    return dc;
}
static HFONT font(int h, int weight, BOOL italic, const WCHAR *face)
{
    return CreateFontW(h, 0, 0, 0, weight, italic, 0, 0, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, face);
}

static void otm_family(HDC dc, WCHAR *out, int n)
{
    char buf[1024]; OUTLINETEXTMETRICW *o = (OUTLINETEXTMETRICW *)buf;
    out[0] = 0;
    if (GetOutlineTextMetricsW(dc, sizeof buf, o)) lstrcpynW(out, (const WCHAR *)(buf + (UINT_PTR)o->otmpFamilyName), n);
}
static BOOL same_tm(const TEXTMETRICW *a, const TEXTMETRICW *b) { return !memcmp(a, b, sizeof *a); }

/* The face cache: fonts created again and again resolve to the same face as the first time, every
 * LOGFONT field that changes the realized face (height, width, weight, slant, quality, face name) still
 * does, and fonts outlive the request cache's eviction. */
static void test_face_cache(void)
{
    HDC dc = dib_dc(64, 64, NULL);
    HFONT f0 = font(-20, FW_NORMAL, FALSE, L"Arial"), old = SelectObject(dc, f0);
    TEXTMETRICW tm0; SIZE sz0; WCHAR fam0[64], fam[64];
    CHECK(GetTextMetricsW(dc, &tm0) && GetTextExtentPoint32W(dc, L"Hello", 5, &sz0));
    otm_family(dc, fam0, 64);
    CHECK(fam0[0] != 0);
    SelectObject(dc, old);
    for (int i = 0; i < 200; i++) {   /* a program recreating its font every frame */
        HFONT f = font(-20, FW_NORMAL, FALSE, L"Arial"); SelectObject(dc, f);
        TEXTMETRICW tm; SIZE sz;
        if (!GetTextMetricsW(dc, &tm) || !same_tm(&tm, &tm0) || !GetTextExtentPoint32W(dc, L"Hello", 5, &sz) || sz.cx != sz0.cx) { CHECK(!"recreated font differs"); i = 200; }
        SelectObject(dc, old); DeleteObject(f);
    }
    /* face names compare case-insensitively */
    { HFONT f = font(-20, FW_NORMAL, FALSE, L"ARIAL"); SelectObject(dc, f); TEXTMETRICW tm;
      CHECK(GetTextMetricsW(dc, &tm) && same_tm(&tm, &tm0)); otm_family(dc, fam, 64); CHECK(!lstrcmpW(fam, fam0));
      SelectObject(dc, old); DeleteObject(f); }
    /* height, weight and slant still pick their own sizes and faces */
    { HFONT f = font(-30, FW_NORMAL, FALSE, L"Arial"); SelectObject(dc, f); TEXTMETRICW tm;
      CHECK(GetTextMetricsW(dc, &tm) && tm.tmHeight > tm0.tmHeight); SelectObject(dc, old); DeleteObject(f); }
    { HFONT f = font(-20, FW_BOLD, FALSE, L"Arial"); SelectObject(dc, f); TEXTMETRICW tm; SIZE sz;
      CHECK(GetTextMetricsW(dc, &tm) && tm.tmWeight == FW_BOLD && GetTextExtentPoint32W(dc, L"Hello", 5, &sz) && sz.cx > sz0.cx);
      SelectObject(dc, old); DeleteObject(f); }
    { HFONT f = font(-20, FW_NORMAL, TRUE, L"Arial"); SelectObject(dc, f); TEXTMETRICW tm;
      CHECK(GetTextMetricsW(dc, &tm) && tm.tmItalic); SelectObject(dc, old); DeleteObject(f); }
    /* lfWidth scales the face: a cached unscaled face must not be reused for it, nor the other way round */
    { HFONT f = CreateFontW(-20, tm0.tmAveCharWidth * 2, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial");
      SelectObject(dc, f); SIZE sz; TEXTMETRICW tm;
      CHECK(GetTextExtentPoint32W(dc, L"Hello", 5, &sz) && sz.cx > sz0.cx * 3 / 2);
      CHECK(GetTextMetricsW(dc, &tm) && abs(tm.tmAveCharWidth - tm0.tmAveCharWidth * 2) <= 1 && tm.tmHeight == tm0.tmHeight);
      SelectObject(dc, old); DeleteObject(f);
      HFONT g = font(-20, FW_NORMAL, FALSE, L"Arial"); SelectObject(dc, g);
      CHECK(GetTextExtentPoint32W(dc, L"Hello", 5, &sz) && sz.cx == sz0.cx);
      SelectObject(dc, old); DeleteObject(g); }
    /* more distinct requests than the cache keeps: f0 (realized first, still alive) keeps its face */
    HFONT many[300];
    for (int i = 0; i < 300; i++) { many[i] = font(-(8 + i), FW_NORMAL, FALSE, L"Arial"); SelectObject(dc, many[i]); TEXTMETRICW tm; GetTextMetricsW(dc, &tm); SelectObject(dc, old); }
    for (int i = 0; i < 300; i++) DeleteObject(many[i]);
    SelectObject(dc, f0);
    { TEXTMETRICW tm; SIZE sz; CHECK(GetTextMetricsW(dc, &tm) && same_tm(&tm, &tm0) && GetTextExtentPoint32W(dc, L"Hello", 5, &sz) && sz.cx == sz0.cx); }
    SelectObject(dc, old); DeleteObject(f0);
    { HFONT f = font(-20, FW_NORMAL, FALSE, L"Arial"); SelectObject(dc, f); TEXTMETRICW tm;
      CHECK(GetTextMetricsW(dc, &tm) && same_tm(&tm, &tm0)); otm_family(dc, fam, 64); CHECK(!lstrcmpW(fam, fam0));
      SelectObject(dc, old); DeleteObject(f); }
    DeleteDC(dc);
}

/* NONANTIALIASED_QUALITY renders 1-bit glyphs, the default quality gray ones: the quality is part of the
 * cached face (an antialiased face realized first must not be handed to a monochrome font) */
static int gray_pixels(int quality)
{
    DWORD *px; HDC dc = dib_dc(64, 64, &px);
    for (int i = 0; i < 64 * 64; i++) px[i] = 0xFFFFFF;
    HFONT f = CreateFontW(-28, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, quality, 0, L"Arial"), old = SelectObject(dc, f);
    SetBkMode(dc, TRANSPARENT); SetTextColor(dc, 0);
    TextOutW(dc, 4, 4, L"Wg@", 3);
    GdiFlush();
    int gray = 0, black = 0;
    for (int i = 0; i < 64 * 64; i++) { DWORD c = px[i] & 0xFFFFFF; if (!c) black++; else if (c != 0xFFFFFF) gray++; }
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
    return black ? gray : -1;
}
static void test_quality(void)
{
    CHECK(gray_pixels(ANTIALIASED_QUALITY) > 0);
    CHECK(gray_pixels(NONANTIALIASED_QUALITY) == 0);
    CHECK(gray_pixels(ANTIALIASED_QUALITY) > 0);
}

/* fonts realized, measured and dropped on several threads at once share the caches */
static TEXTMETRICW thread_tm[3]; static SIZE thread_sz[3];
static DWORD WINAPI font_thread(void *p)
{
    int bad = 0;
    HDC dc = dib_dc(32, 32, NULL);
    for (int i = 0; i < 400; i++) {
        int k = i % 3;
        HFONT f = font(-12 - 4 * k, k == 1 ? FW_BOLD : FW_NORMAL, FALSE, k == 2 ? L"Courier New" : L"Arial"), old = SelectObject(dc, f);
        TEXTMETRICW tm; SIZE sz;
        if (!GetTextMetricsW(dc, &tm) || !same_tm(&tm, &thread_tm[k]) || !GetTextExtentPoint32W(dc, L"Thread", 6, &sz) || sz.cx != thread_sz[k].cx) bad++;
        SelectObject(dc, old); DeleteObject(f);
    }
    DeleteDC(dc);
    *(int *)p = bad;
    return 0;
}
static void test_threads(void)
{
    HDC dc = dib_dc(32, 32, NULL);
    for (int k = 0; k < 3; k++) {
        HFONT f = font(-12 - 4 * k, k == 1 ? FW_BOLD : FW_NORMAL, FALSE, k == 2 ? L"Courier New" : L"Arial"), old = SelectObject(dc, f);
        CHECK(GetTextMetricsW(dc, &thread_tm[k]) && GetTextExtentPoint32W(dc, L"Thread", 6, &thread_sz[k]));
        SelectObject(dc, old); DeleteObject(f);
    }
    DeleteDC(dc);
    int bad[4]; HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, font_thread, &bad[i], 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) { CHECK(bad[i] == 0); CloseHandle(th[i]); }
}

/* characters the face lacks come from a fallback face, also on fonts realized later at the same size */
static void test_fallback(void)
{
    HDC dc = dib_dc(32, 32, NULL);
    SIZE a, b;
    HFONT f = font(-16, FW_NORMAL, FALSE, L"Arial"), old = SelectObject(dc, f);
    CHECK(GetTextExtentPoint32W(dc, L"\x4e00\x0416", 2, &a) && a.cx > 0);
    SelectObject(dc, old); DeleteObject(f);
    f = font(-16, FW_NORMAL, FALSE, L"Arial"); SelectObject(dc, f);
    CHECK(GetTextExtentPoint32W(dc, L"\x4e00\x0416", 2, &b) && b.cx == a.cx);
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
}

/* GetGlyphOutline(GGO_METRICS) answers from the face's box cache: the same as an outline query, hinted
 * and unhinted kept apart; failures (no metrics buffer, no DC) */
static void test_glyph_metrics(void)
{
    HDC dc = dib_dc(32, 32, NULL);
    HFONT f = font(-24, FW_NORMAL, FALSE, L"Arial"), old = SelectObject(dc, f);
    MAT2 m = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };
    GLYPHMETRICS a, b, c;
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_METRICS, &a, 0, NULL, &m) != GDI_ERROR);
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_METRICS, &b, 0, NULL, &m) != GDI_ERROR && !memcmp(&a, &b, sizeof a));
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_NATIVE, &c, 0, NULL, &m) != GDI_ERROR && c.gmCellIncX == a.gmCellIncX && c.gmBlackBoxY == a.gmBlackBoxY);
    int w; CHECK(GetCharWidth32W(dc, 'A', 'A', &w) && w == a.gmCellIncX);
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_METRICS | GGO_UNHINTED, &c, 0, NULL, &m) != GDI_ERROR && c.gmCellIncX > 0);
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_METRICS, &b, 0, NULL, &m) != GDI_ERROR && !memcmp(&a, &b, sizeof a));
    CHECK(GetGlyphOutlineW(dc, 'A', GGO_METRICS, NULL, 0, NULL, &m) == GDI_ERROR);
    CHECK(GetGlyphOutlineW((HDC)(UINT_PTR)0x1234, 'A', GGO_METRICS, &b, 0, NULL, &m) == GDI_ERROR);
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
}

/* ------------------------------------------------------------------ benchmark */

static double now_ns(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return (double)c.QuadPart * 1e9 / f.QuadPart; }
static int cmp_d(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }
typedef void (*bench_fn)(HDC dc, int i);
static void bench(const char *name, HDC dc, bench_fn fn, int n)
{
    double r[7];
    fn(dc, 0);   /* warm up */
    for (int k = 0; k < 7; k++) {
        double t = now_ns();
        for (int i = 0; i < n; i++) fn(dc, i);
        r[k] = (now_ns() - t) / n;
    }
    qsort(r, 7, sizeof r[0], cmp_d);
    printf("%-58s median %9.0f ns  min %9.0f  max %9.0f\n", name, r[3], r[0], r[6]);
}
static void b_create_metrics(HDC dc, int i)
{
    (void)i;
    HFONT f = font(-13, FW_NORMAL, FALSE, L"Tahoma"), old = SelectObject(dc, f);
    TEXTMETRICW tm; GetTextMetricsW(dc, &tm);
    SelectObject(dc, old); DeleteObject(f);
}
static void b_create_extent(HDC dc, int i)
{
    HFONT f = font(-(10 + i % 8), (i & 8) ? FW_BOLD : FW_NORMAL, FALSE, (i & 16) ? L"Arial" : L"Tahoma"), old = SelectObject(dc, f);
    TEXTMETRICW tm; GetTextMetricsW(dc, &tm);
    SIZE sz; GetTextExtentPoint32W(dc, L"Login name:", 11, &sz);
    SelectObject(dc, old); DeleteObject(f);
}
static void b_extent(HDC dc, int i) { (void)i; SIZE sz; GetTextExtentPoint32W(dc, L"The quick brown fox jumps", 25, &sz); }
static void b_metrics(HDC dc, int i) { (void)i; TEXTMETRICW tm; GetTextMetricsW(dc, &tm); }
static void b_charwidth(HDC dc, int i) { (void)i; int w[95]; GetCharWidth32W(dc, 32, 126, w); }
static void b_abc(HDC dc, int i) { (void)i; ABC a[95]; GetCharABCWidthsW(dc, 32, 126, a); }
static void b_textout(HDC dc, int i) { (void)i; ExtTextOutW(dc, 2, 2, 0, NULL, L"The quick brown fox jumps", 25, NULL); }
static void b_drawtext(HDC dc, int i) { (void)i; RECT r = { 0, 0, 120, 0 }; DrawTextW(dc, L"The quick brown fox jumps over the lazy dog", -1, &r, DT_CALCRECT | DT_WORDBREAK); }
static void b_face(HDC dc, int i) { (void)i; WCHAR f[64]; GetTextFaceW(dc, 64, f); }
static void b_outline(HDC dc, int i) { GLYPHMETRICS gm; MAT2 m = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } }; GetGlyphOutlineW(dc, 'A' + i % 26, GGO_METRICS, &gm, 0, NULL, &m); }
static int CALLBACK count_cb(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM l) { (void)lf; (void)tm; (void)type; (*(int *)l)++; return 1; }
static void b_enum(HDC dc, int i) { (void)i; LOGFONTW lf = { 0 }; lf.lfCharSet = DEFAULT_CHARSET; lstrcpyW(lf.lfFaceName, L"Arial"); int n = 0; EnumFontFamiliesExW(dc, &lf, (FONTENUMPROCW)count_cb, (LPARAM)&n, 0); }

static int run_bench(void)
{
    HDC dc = dib_dc(256, 64, NULL);
    bench("CreateFont+Select+GetTextMetrics+Delete (same LOGFONT)", dc, b_create_metrics, 2000);
    bench("CreateFont+Select+Metrics+Extent+Delete (32 LOGFONTs)", dc, b_create_extent, 2000);
    HFONT f = font(-13, FW_NORMAL, FALSE, L"Tahoma"); SelectObject(dc, f);
    bench("GetTextMetricsW", dc, b_metrics, 20000);
    bench("GetTextExtentPoint32W (25 chars)", dc, b_extent, 20000);
    bench("GetCharWidth32W (95 chars)", dc, b_charwidth, 5000);
    bench("GetCharABCWidthsW (95 chars)", dc, b_abc, 5000);
    bench("ExtTextOutW (25 chars)", dc, b_textout, 5000);
    bench("DrawTextW DT_CALCRECT|DT_WORDBREAK (43 chars)", dc, b_drawtext, 2000);
    bench("GetTextFaceW", dc, b_face, 20000);
    bench("GetGlyphOutlineW GGO_METRICS", dc, b_outline, 20000);
    bench("EnumFontFamiliesExW (Arial)", dc, b_enum, 200);
    printf("GDIFONT BENCH OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "bench")) return run_bench();
    test_face_cache();
    test_quality();
    test_threads();
    test_fallback();
    test_glyph_metrics();
    printf(fails ? "GDIFONT FAILED (%d)\n" : "GDIFONT OK\n", fails);
    return fails != 0;
}
