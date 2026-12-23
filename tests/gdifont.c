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

/* GetGlyphOutline applies MAT2 to the box, the advance and the outline (bug: ignored; Skia passes size and
 * rotation in it); GGO_BEZIER turns quadratics into the same curve (bug: both controls were the quadratic's) */
static void test_glyph_transform(void)
{
    HDC dc = dib_dc(32, 32, NULL);
    HFONT f = font(-24, FW_NORMAL, FALSE, L"Arial"), old = SelectObject(dc, f);
    MAT2 id = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } }, x2 = { { 0, 2 }, { 0, 0 }, { 0, 0 }, { 0, 2 } };
    MAT2 rot = { { 0, 0 }, { 0, 1 }, { 0, -1 }, { 0, 0 } };   /* 90 degrees counter-clockwise */
    GLYPHMETRICS u, s, r;
    CHECK(GetGlyphOutlineW(dc, 'H', GGO_METRICS | GGO_UNHINTED, &u, 0, NULL, &id) != GDI_ERROR && u.gmCellIncY == 0);
    CHECK(GetGlyphOutlineW(dc, 'H', GGO_METRICS, &s, 0, NULL, &x2) != GDI_ERROR);
    CHECK(abs(s.gmCellIncX - 2 * u.gmCellIncX) <= 1 && s.gmCellIncY == 0);
    CHECK(abs((int)s.gmBlackBoxX - 2 * (int)u.gmBlackBoxX) <= 2 && abs((int)s.gmBlackBoxY - 2 * (int)u.gmBlackBoxY) <= 2);
    CHECK(GetGlyphOutlineW(dc, 'H', GGO_METRICS, &r, 0, NULL, &rot) != GDI_ERROR);
    CHECK(r.gmCellIncX == 0 && abs(r.gmCellIncY + u.gmCellIncX) <= 1);   /* the pen moves up: negative device y */
    CHECK(abs((int)r.gmBlackBoxX - (int)u.gmBlackBoxY) <= 1 && abs((int)r.gmBlackBoxY - (int)u.gmBlackBoxX) <= 1);
    /* the identity box is untouched by the transformed queries (the box cache keeps only untransformed ones) */
    GLYPHMETRICS a, b;
    CHECK(GetGlyphOutlineW(dc, 'H', GGO_METRICS, &a, 0, NULL, &id) != GDI_ERROR);
    CHECK(GetGlyphOutlineW(dc, 'H', GGO_METRICS, &s, 0, NULL, &x2) != GDI_ERROR);
    CHECK(GetGlyphOutlineW(dc, 'H', GGO_METRICS, &b, 0, NULL, &id) != GDI_ERROR && !memcmp(&a, &b, sizeof a));
    /* outlines and bitmaps follow the matrix too: their boxes agree with GGO_METRICS */
    static BYTE buf[65536];
    DWORD n = GetGlyphOutlineW(dc, 'O', GGO_NATIVE, &s, sizeof buf, buf, &x2);
    CHECK(n != GDI_ERROR && n > 0);
    CHECK(GetGlyphOutlineW(dc, 'O', GGO_METRICS, &a, 0, NULL, &x2) != GDI_ERROR && !memcmp(&a, &s, sizeof a));
    CHECK(GetGlyphOutlineW(dc, 'O', GGO_GRAY8_BITMAP, &b, 0, NULL, &x2) != GDI_ERROR && abs((int)b.gmBlackBoxX - (int)a.gmBlackBoxX) <= 1);
    CHECK(GetGlyphOutlineW(dc, 'O', GGO_METRICS, &a, 0, NULL, NULL) == GDI_ERROR);   /* no matrix */
    /* GGO_BEZIER: every cubic from a quadratic has two distinct controls */
    n = GetGlyphOutlineW(dc, 'O', GGO_BEZIER, &s, sizeof buf, buf, &id);
    CHECK(n != GDI_ERROR && n > 0);
    int cubics = 0, dup = 0;
    for (DWORD at = 0; n != GDI_ERROR && at + sizeof(TTPOLYGONHEADER) <= n; ) {
        const TTPOLYGONHEADER *h = (const TTPOLYGONHEADER *)(buf + at);
        DWORD end = at + h->cb, c = at + sizeof *h;
        if (h->cb < sizeof *h || end > n) { CHECK(0); break; }
        while (c + 4 <= end) {
            const TTPOLYCURVE *pc = (const TTPOLYCURVE *)(buf + c);
            if (pc->wType == TT_PRIM_CSPLINE)
                for (int i = 0; i + 2 < pc->cpfx; i += 3, cubics++) dup += !memcmp(&pc->apfx[i], &pc->apfx[i + 1], sizeof(POINTFX));
            c += 4 + sizeof(POINTFX) * pc->cpfx;
        }
        at = end;
    }
    CHECK(cubics > 0 && dup == 0);
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
}

/* ------------------------------------------------------------------ font resources */

static WORD be16(const BYTE *p) { return (WORD)(p[0] << 8 | p[1]); }
static DWORD be32(const BYTE *p) { return (DWORD)p[0] << 24 | (DWORD)p[1] << 16 | (DWORD)p[2] << 8 | p[3]; }
/* The file of an installed face (GetFontData(0)) with its family, full and typographic family names
 * replaced by same-length names no installed font has: "ZqtfcZqtfc..." */
static BYTE *renamed_font(int weight, DWORD *size, WCHAR *family)
{
    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = font(-12, weight, FALSE, L"Arial"), old = SelectObject(dc, f);
    DWORD len = GetFontData(dc, 0, 0, NULL, 0);
    BYTE *b = len != GDI_ERROR ? malloc(len) : NULL;
    if (b && GetFontData(dc, 0, 0, b, len) != len) { free(b); b = NULL; }
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
    if (!b || !memcmp(b, "ttcf", 4)) { free(b); return NULL; }   /* a collection: not handled here */
    BYTE *name = NULL;
    for (int i = 0; i < be16(b + 4); i++) if (!memcmp(b + 12 + 16 * i, "name", 4)) name = b + be32(b + 12 + 16 * i + 8);
    if (!name) { free(b); return NULL; }
    static const char pat[] = "Zqtfc";
    int count = be16(name + 2), fam_len = 0, typo_len = 0;
    BYTE *str = name + be16(name + 4);
    for (int j = 0; j < count; j++) {
        BYTE *r = name + 6 + 12 * j;
        int plat = be16(r), id = be16(r + 6), l = be16(r + 8);
        BYTE *s = str + be16(r + 10);
        if (id != 1 && id != 4 && id != 16) continue;
        if (plat == 1) for (int k = 0; k < l; k++) s[k] = pat[k % 5];
        else for (int k = 0; k < l / 2; k++) { s[2 * k] = 0; s[2 * k + 1] = pat[k % 5]; }
        if (plat == 3 && id == 1) fam_len = l / 2;
        if (plat == 3 && id == 16) typo_len = l / 2;
    }
    int n = typo_len ? typo_len : fam_len;
    if (!n || n > 31) { free(b); return NULL; }
    for (int k = 0; k < n; k++) family[k] = pat[k % 5];
    family[n] = 0;
    *size = len;
    return b;
}
static int CALLBACK count_family_cb(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM l) { (void)lf; (void)tm; (void)type; (*(int *)l)++; return 1; }
static int enum_count(const WCHAR *face)
{
    HDC dc = CreateCompatibleDC(NULL);
    LOGFONTW lf = { 0 }; lf.lfCharSet = DEFAULT_CHARSET; lstrcpynW(lf.lfFaceName, face, LF_FACESIZE);
    int n = 0;
    EnumFontFamiliesExW(dc, &lf, (FONTENUMPROCW)count_family_cb, (LPARAM)&n, 0);
    DeleteDC(dc);
    return n;
}
/* the family and style name of the face a font is realized with */
static void realized(const WCHAR *face, int weight, WCHAR *family, WCHAR *style)
{
    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = font(-16, weight, FALSE, face), old = SelectObject(dc, f);
    char buf[1024]; OUTLINETEXTMETRICW *o = (OUTLINETEXTMETRICW *)buf;
    family[0] = style[0] = 0;
    if (GetOutlineTextMetricsW(dc, sizeof buf, o)) {
        lstrcpynW(family, (const WCHAR *)(buf + (UINT_PTR)o->otmpFamilyName), 64);
        lstrcpynW(style, (const WCHAR *)(buf + (UINT_PTR)o->otmpStyleName), 64);
    }
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
}
static void test_mem_resources(void)
{
    WCHAR fam[32], fam_b[32], got[64], style[64];
    DWORD size, size_b, n;
    BYTE *data = renamed_font(FW_NORMAL, &size, fam), *bold = renamed_font(FW_BOLD, &size_b, fam_b);
    if (!data || !bold || lstrcmpW(fam, fam_b)) { printf("SKIP memory fonts: no renameable regular/bold TrueType pair for Arial\n"); free(data); free(bold); return; }
    /* failures: no data, no size, no count (bug: a NULL count was accepted), no font */
    SetLastError(0xdeadbeef); CHECK(!AddFontMemResourceEx(NULL, 0, NULL, &n) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!AddFontMemResourceEx(data, 0, NULL, &n) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!AddFontMemResourceEx(data, size, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    BYTE junk[256]; memset(junk, 0x5A, sizeof junk);
    n = 77; CHECK(!AddFontMemResourceEx(junk, sizeof junk, NULL, &n) && n == 77);
    /* not there yet: the request is realized (and cached) with another face */
    realized(fam, FW_NORMAL, got, style);
    CHECK(got[0] && lstrcmpW(got, fam));
    HDC dc = CreateCompatibleDC(NULL);
    HFONT before = font(-16, FW_NORMAL, FALSE, fam), old = SelectObject(dc, before);
    TEXTMETRICW tm_before; CHECK(GetTextMetricsW(dc, &tm_before));
    SelectObject(dc, old);
    n = 0;
    HANDLE h = AddFontMemResourceEx(data, size, NULL, &n);
    CHECK(h != NULL && n == 1);
    n = 0;
    HANDLE hb = AddFontMemResourceEx(bold, size_b, NULL, &n);
    CHECK(hb != NULL && hb != h && n == 1);
    free(data); free(bold);   /* GDI keeps its own copy */
    /* the same request now finds the added face (the cached match was dropped), bold the bold one
     * (bug: the first face of a family the program added was used for every weight) */
    realized(fam, FW_NORMAL, got, style);
    CHECK(!lstrcmpW(got, fam) && lstrcmpW(style, L"Bold"));
    realized(fam, FW_BOLD, got, style);
    CHECK(!lstrcmpW(got, fam) && !lstrcmpW(style, L"Bold"));
    { HFONT f = font(-16, FW_NORMAL, FALSE, fam); SelectObject(dc, f); WCHAR face[64];
      CHECK(GetTextFaceW(dc, 64, face) && !lstrcmpW(face, fam));
      SIZE sz; CHECK(GetTextExtentPoint32W(dc, L"Memory", 6, &sz) && sz.cx > 0);
      SelectObject(dc, old); DeleteObject(f); }
    /* memory fonts are private and never enumerated (bug: they were) */
    CHECK(enum_count(fam) == 0);
    /* RemoveFontMemResourceEx: once per handle; unknown handles fail */
    CHECK(RemoveFontMemResourceEx(h));
    CHECK(!RemoveFontMemResourceEx(h));
    CHECK(!RemoveFontMemResourceEx(NULL));
    CHECK(!RemoveFontMemResourceEx((HANDLE)(UINT_PTR)0x1234));
    realized(fam, FW_NORMAL, got, style);
    CHECK(!lstrcmpW(got, fam) && !lstrcmpW(style, L"Bold"));   /* only the bold face is left */
    CHECK(RemoveFontMemResourceEx(hb));
    realized(fam, FW_NORMAL, got, style);
    CHECK(got[0] && lstrcmpW(got, fam));
    /* a font realized before stays usable */
    SelectObject(dc, before);
    TEXTMETRICW tm; CHECK(GetTextMetricsW(dc, &tm) && same_tm(&tm, &tm_before));
    SelectObject(dc, old); DeleteObject(before); DeleteDC(dc);
}
/* A Windows cmap subtable at the end of 4 GB is no subtable: the metrics are those of a font without one
 * (bug: on i386 the check of its bounds wrapped round and the process ended) */
static void test_cmap_offsets(void)
{
    TEXTMETRICW tm[4]; WCHAR fam[32], got[64], style[64];
    memset(tm, 0, sizeof tm);
    for (DWORD i = 0; i < 4; i++) {
        DWORD size, n = 0, off = 0xFFFFFFFC + i;
        BYTE *data = renamed_font(FW_NORMAL, &size, fam), *cmap = NULL;
        if (!data) { printf("SKIP cmap offsets: no renameable TrueType face for Arial\n"); return; }
        for (int j = 0; j < be16(data + 4); j++) if (!memcmp(data + 12 + 16 * j, "cmap", 4)) cmap = data + be32(data + 12 + 16 * j + 8);
        for (int j = 0; j < be16(cmap + 2); j++) {
            BYTE *r = cmap + 4 + 8 * j;
            if (be16(r) != 3) continue;
            r[4] = r[5] = r[6] = 0xFF; r[7] = (BYTE)off; n++;
        }
        CHECK(n > 0);
        HANDLE h = AddFontMemResourceEx(data, size, NULL, &n);
        CHECK(h != NULL && n == 1);
        realized(fam, FW_NORMAL, got, style);
        CHECK(!lstrcmpW(got, fam));
        HDC dc = CreateCompatibleDC(NULL);
        HFONT f = font(-16, FW_NORMAL, FALSE, fam), old = SelectObject(dc, f);
        CHECK(GetTextMetricsW(dc, &tm[i]) && tm[i].tmHeight > 0 && same_tm(&tm[i], &tm[0]));
        SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
        CHECK(RemoveFontMemResourceEx(h));
        free(data);
    }
}
static void test_file_resources(void)
{
    WCHAR fam[32], got[64], style[64], path[MAX_PATH], tmp[MAX_PATH], fonts_copy[MAX_PATH];
    DWORD size, w;
    BYTE *data = renamed_font(FW_NORMAL, &size, fam);
    if (!data) { printf("SKIP font files: no renameable TrueType face for Arial\n"); return; }
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(path, L"%sttfc_test.ttf", tmp);
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, data, size, &w, NULL) && w == size);
    CloseHandle(f);
    free(data);
    /* failures */
    SetLastError(0xdeadbeef); CHECK(AddFontResourceExW(NULL, FR_PRIVATE, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(AddFontResourceExW(L"C:\\no\\such\\font.ttf", FR_PRIVATE, 0) == 0);
    { WCHAR self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH); CHECK(AddFontResourceExW(self, FR_PRIVATE, 0) == 0); }
    CHECK(!RemoveFontResourceExW(path, FR_PRIVATE, 0));   /* never added (bug: every remove succeeded) */
    CHECK(!RemoveFontResourceExW(L"C:\\no\\such\\font.ttf", 0, 0));
    /* FR_PRIVATE: realized and enumerated; the remove must say FR_PRIVATE too */
    CHECK(AddFontResourceExW(path, FR_PRIVATE, 0) == 1);
    realized(fam, FW_NORMAL, got, style);
    CHECK(!lstrcmpW(got, fam));
    CHECK(enum_count(fam) > 0);
    CHECK(!RemoveFontResourceExW(path, 0, 0));
    CHECK(RemoveFontResourceExW(path, FR_PRIVATE, 0));
    CHECK(!RemoveFontResourceExW(path, FR_PRIVATE, 0));
    realized(fam, FW_NORMAL, got, style);
    CHECK(lstrcmpW(got, fam));
    CHECK(enum_count(fam) == 0);
    /* added twice, removed twice */
    CHECK(AddFontResourceExW(path, 0, 0) == 1 && AddFontResourceW(path) == 1);
    CHECK(RemoveFontResourceW(path));
    realized(fam, FW_NORMAL, got, style);
    CHECK(!lstrcmpW(got, fam));
    CHECK(RemoveFontResourceExW(path, 0, 0));
    CHECK(!RemoveFontResourceW(path));
    /* FR_NOT_ENUM: realized, not enumerated */
    CHECK(AddFontResourceExW(path, FR_PRIVATE | FR_NOT_ENUM, 0) == 1);
    realized(fam, FW_NORMAL, got, style);
    CHECK(!lstrcmpW(got, fam));
    CHECK(enum_count(fam) == 0);
    CHECK(RemoveFontResourceExW(path, FR_PRIVATE | FR_NOT_ENUM, 0));
    /* a bare file name is looked up in the Fonts folder; the A variants */
    GetWindowsDirectoryW(fonts_copy, MAX_PATH);
    lstrcatW(fonts_copy, L"\\Fonts\\ttfc_test.ttf");
    CHECK(CopyFileW(path, fonts_copy, FALSE));
    CHECK(AddFontResourceA("ttfc_test.ttf") == 1);
    realized(fam, FW_NORMAL, got, style);
    CHECK(!lstrcmpW(got, fam));
    CHECK(RemoveFontResourceA("ttfc_test.ttf"));
    CHECK(!RemoveFontResourceExA("ttfc_test.ttf", 0, 0));
    DeleteFileW(fonts_copy);
    DeleteFileW(path);
}

/* ------------------------------------------------------------------ enumeration */

struct enum_log { int n, stop_after; ENUMLOGFONTEXW elf[256]; NEWTEXTMETRICEXW ntm[256]; DWORD type[256]; };
static int CALLBACK log_cb(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM l)
{
    struct enum_log *e = (struct enum_log *)l;
    if (e->n < 256) { e->elf[e->n] = *(const ENUMLOGFONTEXW *)lf; e->ntm[e->n] = *(const NEWTEXTMETRICEXW *)tm; e->type[e->n] = type; }
    e->n++;
    return !e->stop_after || e->n < e->stop_after;
}
static int enum_ex(HDC dc, const WCHAR *face, BYTE charset, struct enum_log *e, int *ret)
{
    LOGFONTW lf = { 0 }; lf.lfCharSet = charset; if (face) lstrcpynW(lf.lfFaceName, face, LF_FACESIZE);
    e->n = 0;
    *ret = EnumFontFamiliesExW(dc, &lf, (FONTENUMPROCW)log_cb, (LPARAM)e, 0);
    return e->n;
}
static struct enum_log elog;
static int CALLBACK a_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM l) { (void)tm; (void)type; if (!strcmp(lf->lfFaceName, "Arial")) (*(int *)l)++; return 1; }
static void test_enum(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    int ret;
    /* a core Windows family: every style, once per charset, real metrics at the 32 ppem cell */
    int all = enum_ex(dc, L"Arial", DEFAULT_CHARSET, &elog, &ret);
    CHECK(ret == 1 && all > 0);
    int bold = -1, regular = -1, cyr = 0;
    for (int i = 0; i < all && i < 256; i++) {
        ENUMLOGFONTEXW *e = &elog.elf[i]; NEWTEXTMETRICW *t = &elog.ntm[i].ntmTm;
        CHECK(!lstrcmpW(e->elfLogFont.lfFaceName, L"Arial") && (elog.type[i] & TRUETYPE_FONTTYPE));
        CHECK(t->tmHeight > 20 && t->tmHeight < 60 && t->tmAscent + t->tmDescent == t->tmHeight && e->elfLogFont.lfHeight == t->tmHeight);
        CHECK(t->ntmSizeEM >= 256 && t->ntmCellHeight >= t->ntmSizeEM && t->ntmAvgWidth > 0 && t->tmAveCharWidth > 0);
        CHECK(e->elfLogFont.lfCharSet == t->tmCharSet && e->elfScript[0]);
        CHECK((t->tmPitchAndFamily & 0xF0) == FF_SWISS && (t->tmPitchAndFamily & TMPF_TRUETYPE));
        if (t->tmWeight >= FW_BOLD && !t->tmItalic && (t->ntmFlags & NTM_BOLD)) bold = i;
        if (regular < 0 && t->tmWeight < FW_BOLD && !t->tmItalic && (t->ntmFlags & NTM_REGULAR)) regular = i;
        if (t->tmCharSet == RUSSIAN_CHARSET) { cyr++; CHECK(!lstrcmpW(e->elfScript, L"Cyrillic")); }
    }
    CHECK(regular >= 0 && bold >= 0);
    CHECK(regular >= 0 && !lstrcmpW(elog.elf[regular].elfScript, L"Western") && elog.elf[regular].elfLogFont.lfCharSet == ANSI_CHARSET);
    /* one charset: only those entries */
    int ansi = enum_ex(dc, L"Arial", ANSI_CHARSET, &elog, &ret);
    CHECK(ansi > 0 && ansi < all);
    for (int i = 0; i < ansi && i < 256; i++) CHECK(elog.elf[i].elfLogFont.lfCharSet == ANSI_CHARSET);
    if (cyr) CHECK(enum_ex(dc, L"Arial", RUSSIAN_CHARSET, &elog, &ret) == cyr);
    /* an installed family under its own name: all styles of it */
    WCHAR fam[64], style[64]; realized(L"Arial", FW_NORMAL, fam, style);
    int inst = enum_ex(dc, fam, DEFAULT_CHARSET, &elog, &ret);
    CHECK(inst > 0);
    WCHAR full[64] = { 0 };
    for (int i = 0; i < inst && i < 256; i++) {
        CHECK(!lstrcmpW(elog.elf[i].elfLogFont.lfFaceName, fam));
        if (elog.ntm[i].ntmTm.tmWeight >= FW_BOLD && !elog.ntm[i].ntmTm.tmItalic) lstrcpyW(full, elog.elf[i].elfFullName);
    }
    /* a face's full name selects that face only */
    if (full[0]) {
        int n = enum_ex(dc, full, DEFAULT_CHARSET, &elog, &ret);
        CHECK(n > 0);
        for (int i = 0; i < n && i < 256; i++) CHECK(elog.ntm[i].ntmTm.tmWeight >= FW_BOLD && !lstrcmpW(elog.elf[i].elfFullName, full));
    }
    /* no face name: one style per family; EnumFontFamilies: one entry per family */
    int every = enum_ex(dc, NULL, DEFAULT_CHARSET, &elog, &ret);
    CHECK(every > 0);
    elog.n = 0; CHECK(EnumFontFamiliesW(dc, NULL, (FONTENUMPROCW)log_cb, (LPARAM)&elog) == 1);
    CHECK(elog.n > 0 && elog.n <= every);
    for (int i = 1; i < elog.n && i < 256; i++) CHECK(lstrcmpiW(elog.elf[i].elfLogFont.lfFaceName, elog.elf[i - 1].elfLogFont.lfFaceName));
    elog.n = 0; CHECK(EnumFontFamiliesW(dc, L"Arial", (FONTENUMPROCW)log_cb, (LPARAM)&elog) == 1 && elog.n > 0 && elog.n < all);
    elog.n = 0; CHECK(EnumFontFamiliesW(dc, L"", (FONTENUMPROCW)log_cb, (LPARAM)&elog) == 1 && elog.n == 0);
    /* the callback stops it and its result is returned */
    elog.stop_after = 1; CHECK(enum_ex(dc, L"Arial", DEFAULT_CHARSET, &elog, &ret) == 1 && ret == 0); elog.stop_after = 0;
    /* no such family; no DC (bug: enumerated anyway) */
    CHECK(enum_ex(dc, L"No Such Font Family Qx", DEFAULT_CHARSET, &elog, &ret) == 0 && ret == 1);
    CHECK(enum_ex((HDC)(UINT_PTR)0x1234, L"Arial", DEFAULT_CHARSET, &elog, &ret) == 0 && ret == 0);
    /* ANSI */
    { LOGFONTA lf = { 0 }; lf.lfCharSet = ANSI_CHARSET; strcpy(lf.lfFaceName, "Arial"); int n = 0;
      CHECK(EnumFontFamiliesExA(dc, &lf, (FONTENUMPROCA)a_cb, (LPARAM)&n, 0) == 1 && n == ansi);
      n = 0; CHECK(EnumFontsA(dc, "Arial", (FONTENUMPROCA)a_cb, (LPARAM)&n) == 1 && n > 0); }
    DeleteDC(dc);
}

/* 4Classic's check that its font exists: GetTextFaceA of the selected font, then EnumFontFamiliesA with that
 * name; the callback accepts the font only when elfFullName equals the name. Bug: the regular face of an
 * installed family reported its name ID 4 ("Noto Sans Regular"), the game found no font and drew no text
 * at all. Windows' regular faces report the family name ("Arial"). */
struct fullname_ctx { const char *want; int calls, matched; };
static int CALLBACK fullname_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM l)
{
    struct fullname_ctx *c = (struct fullname_ctx *)l;
    const ENUMLOGFONTA *e = (const ENUMLOGFONTA *)lf;
    (void)tm; (void)type;
    c->calls++;
    if (!lstrcmpiA((const char *)e->elfFullName, c->want)) { c->matched = 1; return 0; }
    return 1;
}
static void test_enum_fullname(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    static const WCHAR *const faces[] = { L"2002L" /* not installed: realized with a fallback */, L"Arial", L"Courier New", L"Times New Roman", L"Tahoma" };
    for (int i = 0; i < 5; i++) {
        HFONT f = font(-12, FW_NORMAL, FALSE, faces[i]), old = SelectObject(dc, f);
        char name[64] = "";
        CHECK(GetTextFaceA(dc, sizeof name, name) > 0);
        struct fullname_ctx c = { name, 0, 0 };
        CHECK(EnumFontFamiliesA(dc, name, (FONTENUMPROCA)fullname_cb, (LPARAM)&c) == 0);
        if (!c.matched) printf("  face %ls -> \"%s\": no enumerated face with that full name (%d entries)\n", faces[i], name, c.calls);
        CHECK(c.calls > 0 && c.matched);
        SelectObject(dc, old); DeleteObject(f);
    }
    /* the realized family of Arial under its own (installed) name: its regular face's full name is the family */
    WCHAR fam[64], style[64]; realized(L"Arial", FW_NORMAL, fam, style);
    int n = enum_ex(dc, fam, ANSI_CHARSET, &elog, &(int){0});
    int regular = 0;
    for (int i = 0; i < n && i < 256; i++)
        if (!lstrcmpiW(elog.elf[i].elfStyle, L"Regular")) { regular++; CHECK(!lstrcmpW(elog.elf[i].elfFullName, fam)); }
    CHECK(regular == 1);
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ text pixels */

/* ExtTextOut/TextOut/DrawText (W and A) put glyph pixels into a DIB section, inside the text's extent;
 * every quality, after the font was realized and measured before, and with a font recreated per call */
static int ink(const DWORD *px, int w, int x0, int y0, int x1, int y1, DWORD bg)
{
    int n = 0;
    for (int y = y0; y < y1; y++) for (int x = x0; x < x1; x++) if ((px[y * w + x] & 0xFFFFFF) != bg) n++;
    return n;
}
static void test_text_pixels(void)
{
    static const int qualities[] = { DEFAULT_QUALITY, ANTIALIASED_QUALITY, NONANTIALIASED_QUALITY, CLEARTYPE_QUALITY };
    static const WCHAR *const faces[] = { L"Arial", L"2002L", L"MS Sans Serif", L"Courier New" };
    DWORD *px; HDC dc = dib_dc(256, 64, &px);
    for (int fi = 0; fi < 4; fi++)
        for (int q = 0; q < 4; q++)
            for (int pass = 0; pass < 2; pass++) {   /* pass 1: the faces are cached */
                for (int i = 0; i < 256 * 64; i++) px[i] = 0xFFFFFF;
                HFONT f = CreateFontW(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, qualities[q], 0, faces[fi]), old = SelectObject(dc, f);
                SetBkMode(dc, TRANSPARENT); SetTextColor(dc, 0);
                SIZE sz; CHECK(GetTextExtentPoint32W(dc, L"Login", 5, &sz) && sz.cx > 10 && sz.cy > 8);
                CHECK(ExtTextOutW(dc, 4, 4, 0, NULL, L"Login", 5, NULL));
                CHECK(TextOutA(dc, 4, 24, "Password:", 9));
                RECT r = { 120, 4, 250, 60 };
                CHECK(DrawTextA(dc, "Set up account", -1, &r, DT_SINGLELINE | DT_CENTER));
                GdiFlush();
                int a = ink(px, 256, 4, 4, 4 + sz.cx, 4 + sz.cy, 0xFFFFFF), b = ink(px, 256, 4, 24, 110, 44, 0xFFFFFF), c = ink(px, 256, 120, 4, 250, 30, 0xFFFFFF);
                if (a < 20 || b < 20 || c < 20) printf("  %ls quality %d pass %d: ink %d %d %d\n", faces[fi], qualities[q], pass, a, b, c);
                CHECK(a >= 20 && b >= 20 && c >= 20);
                CHECK(ink(px, 256, 4 + sz.cx + 2, 4, 118, 22, 0xFFFFFF) == 0);   /* nothing right of the extent */
                SelectObject(dc, old); DeleteObject(f);
            }
    DeleteDC(dc);
}

/* GetGlyphOutline bitmaps (games upload them as font textures): the size query and the data call agree,
 * the buffer has set bits within the format's levels, also after GGO_METRICS answered from the cache;
 * too small a buffer fails */
static void test_glyph_bitmaps(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = font(-16, FW_NORMAL, FALSE, L"Arial"), old = SelectObject(dc, f);
    MAT2 m = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };
    static const UINT fmts[] = { GGO_BITMAP, GGO_GRAY2_BITMAP, GGO_GRAY4_BITMAP, GGO_GRAY8_BITMAP };
    static const int maxv[] = { 255, 4, 16, 64 };
    static BYTE buf[8192];
    for (int k = 0; k < 4; k++)
        for (UINT ch = 'A'; ch <= 'Z'; ch += 5) {
            GLYPHMETRICS gm0, gm, gm2;
            CHECK(GetGlyphOutlineW(dc, ch, GGO_METRICS, &gm0, 0, NULL, &m) != GDI_ERROR);   /* fills the box cache */
            DWORD need = GetGlyphOutlineW(dc, ch, fmts[k], &gm, 0, NULL, &m);
            CHECK(need != GDI_ERROR && need > 0 && need < sizeof buf);
            if (need == GDI_ERROR || need >= sizeof buf) continue;
            memset(buf, 0xEE, sizeof buf);
            CHECK(GetGlyphOutlineW(dc, ch, fmts[k], &gm2, need, buf, &m) == need);
            CHECK(gm2.gmBlackBoxX == gm.gmBlackBoxX && gm2.gmBlackBoxY == gm.gmBlackBoxY && gm.gmBlackBoxX > 0 && gm.gmBlackBoxY > 4);
            CHECK(gm.gmCellIncX == gm0.gmCellIncX);
            int set = 0, bad = 0;
            for (DWORD i = 0; i < need; i++) { if (buf[i]) set++; if (k && buf[i] > maxv[k]) bad++; }
            CHECK(set > 3 && !bad);
            CHECK(buf[need] == 0xEE);   /* nothing written past the size */
            CHECK(GetGlyphOutlineW(dc, ch, fmts[k], &gm2, need - 1, buf, &m) == GDI_ERROR);
        }
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
}

/* a space has no ink at any quality: GGO bitmaps with a buffer fail and leave the GLYPHMETRICS alone, the size
 * query gives 0 and a 1x1 box at the origin (1-bit rendering used to give it a 1x1 bitmap), and its ABC widths
 * do not depend on the quality */
static void test_blank_glyph(void)
{
    static const int qualities[] = { ANTIALIASED_QUALITY, NONANTIALIASED_QUALITY };
    static const UINT fmts[] = { GGO_BITMAP, GGO_GRAY2_BITMAP, GGO_GRAY4_BITMAP, GGO_GRAY8_BITMAP };
    MAT2 m = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };
    ABC abc[2];
    for (int q = 0; q < 2; q++) {
        HDC dc = CreateCompatibleDC(NULL);
        HFONT f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, ANSI_CHARSET, 0, 0, qualities[q], 0, L"Arial");
        HGDIOBJ old = SelectObject(dc, f);
        GLYPHMETRICS gm0, gm, ab;
        CHECK(GetGlyphOutlineW(dc, ' ', GGO_METRICS, &gm0, 0, NULL, &m) != GDI_ERROR && gm0.gmCellIncX > 0);
        for (int k = 0; k < 4; k++) {
            DWORD dummy = 0xEEEEEEEE;
            memset(&gm, 0xAB, sizeof gm); memset(&ab, 0xAB, sizeof ab);
            CHECK(GetGlyphOutlineW(dc, ' ', fmts[k], &gm, sizeof dummy, &dummy, &m) == GDI_ERROR);
            CHECK(!memcmp(&gm, &ab, sizeof gm) && dummy == 0xEEEEEEEE);
            CHECK(GetGlyphOutlineW(dc, ' ', fmts[k], &gm, 0, NULL, &m) == 0);
            CHECK(gm.gmBlackBoxX == 1 && gm.gmBlackBoxY == 1 && gm.gmptGlyphOrigin.x == 0 && gm.gmptGlyphOrigin.y == 0);
            CHECK(gm.gmCellIncX == gm0.gmCellIncX);
        }
        CHECK(GetCharABCWidthsW(dc, ' ', ' ', &abc[q]));
        SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
    }
    CHECK(abc[0].abcA == abc[1].abcA && abc[0].abcB == abc[1].abcB && abc[0].abcC == abc[1].abcC);
}

/* ------------------------------------------------------------------ kerning, charsets */

static int find_pair(const KERNINGPAIR *p, int n, WCHAR a, WCHAR b) { for (int i = 0; i < n; i++) if (p[i].wFirst == a && p[i].wSecond == b) return i; return -1; }
/* GetKerningPairs from the 'kern' table (bug: a stub that returned 0 pairs), GetFontLanguageInfo's
 * GCP_USEKERNING; Liberation Sans has a kern table */
static void test_kerning(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = font(-20, FW_NORMAL, FALSE, L"Liberation Sans"), old = SelectObject(dc, f);
    WCHAR fam[64]; otm_family(dc, fam, 64);
    if (lstrcmpW(fam, L"Liberation Sans")) { printf("SKIP kerning: Liberation Sans is not installed\n"); SelectObject(dc, old); DeleteObject(f); DeleteDC(dc); return; }
    static KERNINGPAIR kp[8192], kp2[8192];
    DWORD total = GetKerningPairsW(dc, 0, NULL);
    CHECK(total > 10 && total < 8192);
    SetLastError(0xdeadbeef); CHECK(GetKerningPairsW(dc, 0, kp) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GetKerningPairsW(dc, 100000, NULL) == total);
    CHECK(GetKerningPairsW(dc, total / 2, kp) == total / 2);
    CHECK(GetKerningPairsW(dc, total, kp) == total);
    int av = find_pair(kp, (int)total, 'A', 'V');
    CHECK(av >= 0 && kp[av].iKernAmount < 0 && kp[av].iKernAmount > -20);
    CHECK(GetFontLanguageInfo(dc) & GCP_USEKERNING);
    DWORD ta = GetKerningPairsA(dc, 0, NULL);
    CHECK(ta > 0 && ta <= total && GetKerningPairsA(dc, ta, (KERNINGPAIR *)kp2) == ta);
    /* a bigger font, bigger amounts */
    HFONT big = font(-80, FW_NORMAL, FALSE, L"Liberation Sans"); SelectObject(dc, big);
    CHECK(GetKerningPairsW(dc, 8192, kp2) == total);
    int av2 = find_pair(kp2, (int)total, 'A', 'V');
    CHECK(av >= 0 && av2 >= 0 && kp2[av2].iKernAmount < kp[av].iKernAmount * 3);
    SelectObject(dc, old); DeleteObject(big); DeleteObject(f);
    CHECK(GetKerningPairsW((HDC)(UINT_PTR)0x1234, 0, NULL) == 0);
    CHECK(GetFontLanguageInfo((HDC)(UINT_PTR)0x1234) == GCP_ERROR);
    DeleteDC(dc);
}
/* the realized charset: the requested one when the face has it, ANSI for DEFAULT_CHARSET; the font
 * signature from the OS/2 table (bug: always ANSI_CHARSET and an empty signature) */
static void test_charset(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = font(-16, FW_NORMAL, FALSE, L"Arial"), old = SelectObject(dc, f);
    FONTSIGNATURE fs; TEXTMETRICW tm;
    CHECK(GetTextCharsetInfo(dc, &fs, 0) == ANSI_CHARSET && (fs.fsCsb[0] & 1) && fs.fsUsb[0]);
    CHECK(GetTextCharset(dc) == ANSI_CHARSET && GetTextMetricsW(dc, &tm) && tm.tmCharSet == ANSI_CHARSET);
    SelectObject(dc, old); DeleteObject(f);
    if (fs.fsCsb[0] & 4) {   /* Cyrillic */
        f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, RUSSIAN_CHARSET, 0, 0, 0, 0, L"Arial"); SelectObject(dc, f);
        CHECK(GetTextCharsetInfo(dc, NULL, 0) == RUSSIAN_CHARSET && GetTextMetricsW(dc, &tm) && tm.tmCharSet == RUSSIAN_CHARSET);
        SelectObject(dc, old); DeleteObject(f);
    }
    if (!(fs.fsCsb[0] & (1u << 17))) {   /* no Japanese: a SHIFTJIS request realizes a charset the face has */
        f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, SHIFTJIS_CHARSET, 0, 0, 0, 0, L"Arial"); SelectObject(dc, f);
        int cs = GetTextCharset(dc);
        CHECK(cs != SHIFTJIS_CHARSET && cs != DEFAULT_CHARSET);
        SelectObject(dc, old); DeleteObject(f);
    }
    memset(&fs, 0x55, sizeof fs);
    CHECK(GetTextCharsetInfo((HDC)(UINT_PTR)0x1234, &fs, 0) == DEFAULT_CHARSET && !fs.fsCsb[0] && !fs.fsUsb[0]);
    DeleteDC(dc);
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

/* Font substitution: FontSubstitutes apply before matching, Windows core fonts realize as their
 * metric-compatible families (Liberation, Carlito, Caladea, Selawik) when installed, FontLink\SystemLink
 * picks the fallback for characters the face lacks. */
struct realized { WCHAR family[64], textface[64]; TEXTMETRICW tm; INT widths[95]; };
static void realize_face(const WCHAR *face, BYTE charset, BYTE pitch, struct realized *r)
{
    HDC dc = dib_dc(16, 16, NULL);
    HFONT f = CreateFontW(-20, 0, 0, 0, FW_NORMAL, 0, 0, 0, charset, 0, 0, ANTIALIASED_QUALITY, pitch, face), old = SelectObject(dc, f);
    memset(r, 0, sizeof *r);
    otm_family(dc, r->family, 64);
    GetTextFaceW(dc, 64, r->textface);
    GetTextMetricsW(dc, &r->tm);
    GetCharWidth32W(dc, 32, 126, r->widths);
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
}
static BOOL same_metrics(const struct realized *a, const struct realized *b)
{
    return a->tm.tmHeight == b->tm.tmHeight && a->tm.tmAscent == b->tm.tmAscent && a->tm.tmDescent == b->tm.tmDescent &&
           a->tm.tmAveCharWidth == b->tm.tmAveCharWidth && a->tm.tmMaxCharWidth == b->tm.tmMaxCharWidth &&
           !memcmp(a->widths, b->widths, sizeof a->widths);
}
#define SUBST_KEY "Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes"
#define LINK_KEY "Software\\Microsoft\\Windows NT\\CurrentVersion\\FontLink\\SystemLink"
/* before any font is realized: Windows reads these at boot, Titania when fonts are first matched */
static void subst_setup(void)
{
    HKEY k;
    if (!RegCreateKeyExA(HKEY_LOCAL_MACHINE, SUBST_KEY, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) {
        RegSetValueExA(k, "Titania Test Face", 0, REG_SZ, (const BYTE *)"Courier New", 12);
        RegSetValueExA(k, "Titania Charset Face,204", 0, REG_SZ, (const BYTE *)"Times New Roman,204", 20);
        /* misuse: wrong type, a non-numeric charset, a cycle, an empty target, no terminator */
        DWORD d = 5; RegSetValueExA(k, "Titania Dword Face", 0, REG_DWORD, (const BYTE *)&d, 4);
        RegSetValueExA(k, "Titania Bad Charset,abc", 0, REG_SZ, (const BYTE *)"Courier New", 12);
        RegSetValueExA(k, "Titania Loop A", 0, REG_SZ, (const BYTE *)"Titania Loop B", 15);
        RegSetValueExA(k, "Titania Loop B", 0, REG_SZ, (const BYTE *)"Titania Loop A", 15);
        RegSetValueExA(k, "Titania Empty", 0, REG_SZ, (const BYTE *)"", 1);
        RegSetValueExA(k, "Titania Unterminated", 0, REG_SZ, (const BYTE *)"Courier New", 11);
        RegCloseKey(k);
    }
    if (!RegCreateKeyExA(HKEY_LOCAL_MACHINE, LINK_KEY, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) {
        static const char link[] = "JUSTAFILE.TTF\0\0MISSING.TTF,No Such Face\0DejaVuSansMono.ttf,DejaVu Sans Mono\0";
        RegSetValueExA(k, "Arial", 0, REG_MULTI_SZ, (const BYTE *)link, sizeof link);
        RegCloseKey(k);
    }
}
static void subst_cleanup(void)
{
    HKEY k;
    if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, SUBST_KEY, 0, KEY_ALL_ACCESS, &k)) {
        RegDeleteValueA(k, "Titania Test Face"); RegDeleteValueA(k, "Titania Charset Face,204");
        RegDeleteValueA(k, "Titania Dword Face"); RegDeleteValueA(k, "Titania Bad Charset,abc"); RegDeleteValueA(k, "Titania Loop A");
        RegDeleteValueA(k, "Titania Loop B"); RegDeleteValueA(k, "Titania Empty"); RegDeleteValueA(k, "Titania Unterminated");
        RegCloseKey(k);
    }
    if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, LINK_KEY, 0, KEY_ALL_ACCESS, &k)) { RegDeleteValueA(k, "Arial"); RegCloseKey(k); }
}

/* the text really reaches the bitmap: ink pixels of TextOut with a face, and the leftmost and
 * rightmost inked columns (glyphs laid out at the face's advances) */
static int face_ink(const WCHAR *face, BYTE charset, const WCHAR *text, int *left, int *right)
{
    DWORD *px; HDC dc = dib_dc(200, 40, &px);
    for (int i = 0; i < 200 * 40; i++) px[i] = 0xFFFFFF;
    HFONT f = CreateFontW(-20, 0, 0, 0, FW_NORMAL, 0, 0, 0, charset, 0, 0, ANTIALIASED_QUALITY, 0, face), old = SelectObject(dc, f);
    SetBkMode(dc, TRANSPARENT); SetTextColor(dc, 0);
    TextOutW(dc, 2, 4, text, lstrlenW(text));
    GdiFlush();
    int n = 0, l = 200, r = -1;
    for (int y = 0; y < 40; y++)
        for (int x = 0; x < 200; x++)
            if ((px[y * 200 + x] & 0xFFFFFF) != 0xFFFFFF) { n++; if (x < l) l = x; if (x > r) r = x; }
    SIZE sz = { 0 }; GetTextExtentPoint32W(dc, text, lstrlenW(text), &sz);
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
    if (left) *left = l;
    if (right) *right = r;
    return n && r - l <= sz.cx + 4 ? n : -n;   /* negative: ink outside the measured extent */
}
static void test_substitutes(void)
{
    /* the prefix has Windows' default substitutes */
    { HKEY k; char v[64]; DWORD n = sizeof v, type = 0;
      CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, SUBST_KEY, 0, KEY_READ, &k));
      CHECK(!RegQueryValueExA(k, "MS Shell Dlg 2", NULL, &type, (BYTE *)v, &n) && type == REG_SZ && !strcmp(v, "Tahoma"));
      n = sizeof v; CHECK(!RegQueryValueExA(k, "MS Shell Dlg", NULL, &type, (BYTE *)v, &n) && !strcmp(v, "Microsoft Sans Serif"));
      n = sizeof v; CHECK(!RegQueryValueExA(k, "Helvetica", NULL, &type, (BYTE *)v, &n) && !strcmp(v, "Arial"));
      n = sizeof v; CHECK(RegQueryValueExA(k, "Arial", NULL, &type, (BYTE *)v, &n) == ERROR_FILE_NOT_FOUND);
      RegCloseKey(k); }

    static const struct { const WCHAR *win, *metric; } core[] = {
        { L"Arial", L"Liberation Sans" }, { L"Arial", L"Arimo" },
        { L"Times New Roman", L"Liberation Serif" }, { L"Times New Roman", L"Tinos" },
        { L"Courier New", L"Liberation Mono" }, { L"Courier New", L"Cousine" },
        { L"Calibri", L"Carlito" }, { L"Cambria", L"Caladea" }, { L"Segoe UI", L"Selawik" },
    };
    /* bug: Arial, Times New Roman, Courier New, Calibri went to fontconfig's generic sans/serif/monospace
     * (Adwaita/Noto/DejaVu) although their metric-compatible families were installed */
    int checked = 0;
    for (size_t i = 0; i < sizeof core / sizeof *core; i++) {
        if (!enum_count(core[i].metric)) continue;
        if (i && !lstrcmpW(core[i].win, core[i - 1].win) && enum_count(core[i - 1].metric)) continue;   /* the first one wins */
        struct realized w, m;
        realize_face(core[i].win, DEFAULT_CHARSET, 0, &w);
        realize_face(core[i].metric, DEFAULT_CHARSET, 0, &m);
        if (lstrcmpW(w.family, core[i].win)) printf("%ls realized as %ls, want %ls\n", core[i].win, w.family, core[i].win);
        CHECK(!lstrcmpW(w.family, core[i].win));
        CHECK(same_metrics(&w, &m));
        CHECK(!lstrcmpW(w.textface, core[i].win));   /* GetTextFace keeps the core font's name */
        checked++;
    }
    if (!checked) printf("note: no metric-compatible core font families installed\n");

    BOOL lib_sans = enum_count(L"Liberation Sans") > 0, lib_serif = enum_count(L"Liberation Serif") > 0, lib_mono = enum_count(L"Liberation Mono") > 0;
    struct realized r, arial, tnr, cnew;
    realize_face(L"Arial", DEFAULT_CHARSET, 0, &arial);
    realize_face(L"Times New Roman", DEFAULT_CHARSET, 0, &tnr);
    realize_face(L"Courier New", DEFAULT_CHARSET, 0, &cnew);
    /* FontSubstitutes: Helvetica -> Arial; GetTextFace reports the requested name, as Windows does */
    realize_face(L"Helvetica", DEFAULT_CHARSET, 0, &r);
    CHECK(!lstrcmpW(r.family, arial.family) && same_metrics(&r, &arial));
    CHECK(!lstrcmpW(r.textface, L"Helvetica"));
    realize_face(L"Times", DEFAULT_CHARSET, 0, &r);
    CHECK(!lstrcmpW(r.family, tnr.family) && same_metrics(&r, &tnr));
    /* MS Shell Dlg -> Microsoft Sans Serif (Arial's metrics); MS Shell Dlg 2 -> Tahoma */
    realize_face(L"MS Shell Dlg", DEFAULT_CHARSET, 0, &r);
    CHECK(!lstrcmpW(r.textface, L"MS Shell Dlg"));
    if (lib_sans) CHECK(!lstrcmpW(r.family, L"Microsoft Sans Serif"));
    realize_face(L"MS Shell Dlg 2", DEFAULT_CHARSET, 0, &r);
    CHECK(!lstrcmpW(r.textface, L"MS Shell Dlg 2"));
    { struct realized t; realize_face(L"Tahoma", DEFAULT_CHARSET, 0, &t); CHECK(!lstrcmpW(r.family, t.family) && same_metrics(&r, &t)); }
    /* a substitute added to the registry (read before the first match) */
    realize_face(L"Titania Test Face", DEFAULT_CHARSET, 0, &r);
    CHECK(!lstrcmpW(r.family, cnew.family) && same_metrics(&r, &cnew));
    CHECK(!lstrcmpW(r.textface, L"Titania Test Face"));
    if (lib_mono) CHECK(!lstrcmpW(r.family, L"Courier New"));
    /* "Face,charset" entries apply to that charset only (Arial CYR,204 -> Arial,204) */
    realize_face(L"Titania Charset Face", RUSSIAN_CHARSET, 0, &r);
    CHECK(!lstrcmpW(r.family, tnr.family) && same_metrics(&r, &tnr));
    realize_face(L"Titania Charset Face", ANSI_CHARSET, FF_MODERN, &r);   /* no entry for ANSI: an unknown face */
    CHECK(lstrcmpW(r.family, tnr.family));
    realize_face(L"Arial CYR", RUSSIAN_CHARSET, 0, &r);
    CHECK(!lstrcmpW(r.family, arial.family) && same_metrics(&r, &arial));
    /* an unknown face falls back by its pitch and family: FF_ROMAN serif, FF_MODERN monospace */
    realize_face(L"No Such Face Here", DEFAULT_CHARSET, FIXED_PITCH | FF_MODERN, &r);
    /* bug: Noto Sans Mono (isFixedPitch 0, PANOSE monospaced) reported variable pitch */
    if (r.tm.tmPitchAndFamily & TMPF_FIXED_PITCH) printf("fixed-pitch fallback %ls: tmPitchAndFamily %#x\n", r.family, r.tm.tmPitchAndFamily);
    CHECK(!(r.tm.tmPitchAndFamily & TMPF_FIXED_PITCH));   /* the bit set means variable pitch */
    CHECK(r.widths['i' - 32] == r.widths['W' - 32]);


    /* misuse in the registry: ignored entries leave an unknown face, a cycle is followed one step
     * (as Windows), an unterminated string still names its face */
    realize_face(L"Titania Dword Face", DEFAULT_CHARSET, 0, &r);
    CHECK(lstrcmpW(r.family, cnew.family) && lstrcmpW(r.textface, L"Titania Dword Face"));   /* not a substitute: an unknown face */
    realize_face(L"Titania Bad Charset", DEFAULT_CHARSET, 0, &r);
    CHECK(lstrcmpW(r.family, cnew.family));
    realize_face(L"Titania Loop A", DEFAULT_CHARSET, 0, &r);
    CHECK(!lstrcmpW(r.textface, L"Titania Loop A") && r.tm.tmHeight > 0);
    realize_face(L"Titania Empty", DEFAULT_CHARSET, 0, &r);
    CHECK(r.tm.tmHeight > 0 && lstrcmpW(r.textface, L"Titania Empty"));
    realize_face(L"Titania Unterminated", DEFAULT_CHARSET, 0, &r);
    CHECK(!lstrcmpW(r.family, cnew.family) && same_metrics(&r, &cnew));
    /* every substituted, metric-mapped, unknown and linked face draws its glyphs */
    static const struct { const WCHAR *face; BYTE cs; } drawn[] = {
        { L"Arial", DEFAULT_CHARSET }, { L"Helvetica", DEFAULT_CHARSET }, { L"Times New Roman", DEFAULT_CHARSET },
        { L"Courier New", DEFAULT_CHARSET }, { L"Calibri", DEFAULT_CHARSET }, { L"Cambria", DEFAULT_CHARSET },
        { L"Segoe UI", DEFAULT_CHARSET }, { L"Tahoma", DEFAULT_CHARSET }, { L"MS Shell Dlg", DEFAULT_CHARSET },
        { L"MS Shell Dlg 2", DEFAULT_CHARSET }, { L"Titania Test Face", DEFAULT_CHARSET },
        { L"Titania Charset Face", RUSSIAN_CHARSET }, { L"Arial CYR", RUSSIAN_CHARSET }, { L"No Such Face Here", DEFAULT_CHARSET },
        { L"", DEFAULT_CHARSET }, { L"Titania Loop A", DEFAULT_CHARSET }, { L"Titania Empty", DEFAULT_CHARSET },
    };
    for (size_t i = 0; i < sizeof drawn / sizeof *drawn; i++) {
        int n = face_ink(drawn[i].face, drawn[i].cs, L"Hamburgefonts", NULL, NULL);
        if (n < 200) printf("'%ls' drew %d ink pixels\n", drawn[i].face, n);
        CHECK(n >= 200);
    }
    /* same widths draw the same width: Helvetica covers what Arial covers */
    { int l1, r1, l2, r2; face_ink(L"Arial", DEFAULT_CHARSET, L"Hamburgefonts", &l1, &r1); face_ink(L"Helvetica", DEFAULT_CHARSET, L"Hamburgefonts", &l2, &r2);
      CHECK(l1 == l2 && r1 == r2); }
    /* a character only a linked face has is drawn, not left blank */
    { int n = face_ink(L"Arial", DEFAULT_CHARSET, L"\x2600\x2600", NULL, NULL); CHECK(n >= 20); }
    /* FontLink\SystemLink: Arial's linked faces serve characters it lacks (U+2600), in order; a missing
     * face is skipped. Without the link fontconfig's choice (DejaVu Sans) would answer. */
    if (lib_sans && enum_count(L"DejaVu Sans Mono")) {
        HDC dc = dib_dc(16, 16, NULL);
        HFONT f = CreateFontW(-20, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial"), old = SelectObject(dc, f);
        INT sun = 0, mono_sun = 0, mono_m = 0;
        CHECK(GetCharWidth32W(dc, 0x2600, 0x2600, &sun));
        SelectObject(dc, old); DeleteObject(f);
        f = CreateFontW(-20, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"DejaVu Sans Mono"); SelectObject(dc, f);
        CHECK(GetCharWidth32W(dc, 0x2600, 0x2600, &mono_sun) && GetCharWidth32W(dc, 'M', 'M', &mono_m));
        SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
        if (sun != mono_sun) printf("U+2600 in Arial: %d, in DejaVu Sans Mono: %d\n", sun, mono_sun);
        CHECK(sun == mono_sun && mono_sun == mono_m);
    }
}

/* sizes above 65535 ppem are ignored (the font gets 1 ppem), as Wine's font.c test_max_height shows
 * for Windows. A garbage lfHeight (an uninitialised OUTLINETEXTMETRIC) rendered glyphs gigabytes
 * large and the process was killed for running out of memory. */
static void test_huge_sizes(void)
{
    HDC dc = dib_dc(64, 64, NULL);
    TEXTMETRICW one, big, tm;
    HGDIOBJ old = SelectObject(dc, font(-1, 400, FALSE, L"Arial"));
    CHECK(GetTextMetricsW(dc, &one) && one.tmHeight > 0 && one.tmHeight <= 3);
    DeleteObject(SelectObject(dc, font(-16383, 400, FALSE, L"Arial")));
    CHECK(GetTextMetricsW(dc, &big) && big.tmHeight > 16383 && big.tmAveCharWidth > one.tmAveCharWidth);
    static const LONG bad[] = { -65536, -123456, 123456, -455119606, 2144675796, (LONG)0x80000000 };
    for (int i = 0; i < (int)(sizeof bad / sizeof bad[0]); i++) {
        DeleteObject(SelectObject(dc, font(bad[i], 400, FALSE, L"Arial")));
        CHECK(GetTextMetricsW(dc, &tm) && tm.tmHeight == one.tmHeight && tm.tmAveCharWidth == one.tmAveCharWidth);
        CHECK(TextOutW(dc, 0, 0, L"Test", 4));   /* nothing huge to render */
    }
    /* the largest size: metrics, no gigabyte glyph bitmaps (a 32-bit process ran out of address space) */
    DeleteObject(SelectObject(dc, font(-65000, 400, FALSE, L"Arial")));
    SIZE big_sz;
    CHECK(GetTextExtentPoint32W(dc, L"MW", 2, &big_sz) && big_sz.cx > 65000 && big_sz.cy > 65000 && TextOutW(dc, 0, 0, L"MW", 2));
    /* a huge lfWidth is ignored too */
    DeleteObject(SelectObject(dc, CreateFontW(-12, 2000000000, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial")));
    TEXTMETRICW n12; HGDIOBJ f12 = font(-12, 400, FALSE, L"Arial");
    CHECK(GetTextMetricsW(dc, &tm) && TextOutW(dc, 0, 0, L"Test", 4));
    DeleteObject(SelectObject(dc, f12));
    CHECK(GetTextMetricsW(dc, &n12) && tm.tmAveCharWidth == n12.tmAveCharWidth && tm.tmHeight == n12.tmHeight);
    DeleteObject(SelectObject(dc, old));
    DeleteDC(dc);
}

/* TEXTMETRIC's character range from the cmap and OS/2 tables (it was 1E..FFFC, break 20 for every
 * font), and the ANSI entry points that were missing (GetOutlineTextMetricsA, GetCharacterPlacementA,
 * GetCharWidthFloatA, GetCharABCWidthsFloatA, TranslateCharsetInfo, GdiGetCharDimensions) */
static void test_metrics_ansi(void)
{
    HDC dc = dib_dc(64, 64, NULL);
    HGDIOBJ old = SelectObject(dc, font(-20, 400, FALSE, L"Arial"));
    TEXTMETRICW tw; TEXTMETRICA ta;
    CHECK(GetTextMetricsW(dc, &tw) && GetTextMetricsA(dc, &ta));
    /* Liberation Sans / Arial: OS/2 first char 0x20 -> break 0x20, default 0x1F, ANSI first 0x1E */
    CHECK(tw.tmBreakChar == 0x20 && tw.tmDefaultChar == 0x1F && tw.tmFirstChar <= 0x20 && tw.tmLastChar >= 0xFB02 && tw.tmLastChar <= 0xFFFE);
    CHECK(ta.tmBreakChar == 0x20 && ta.tmDefaultChar == 0x1F && ta.tmFirstChar == 0x1E && ta.tmLastChar >= 0xFB);
    /* GetOutlineTextMetricsA: the W numbers, TEXTMETRICA, ANSI names after the structure */
    UINT need = GetOutlineTextMetricsA(dc, 0, NULL);
    CHECK(need > sizeof(OUTLINETEXTMETRICA));
    OUTLINETEXTMETRICA *oa = calloc(1, need);
    OUTLINETEXTMETRICW ow; ow.otmSize = sizeof ow;
    CHECK(GetOutlineTextMetricsA(dc, need, oa) == need && GetOutlineTextMetricsW(dc, sizeof ow, &ow));
    CHECK(oa->otmSize == need && oa->otmEMSquare == ow.otmEMSquare && oa->otmAscent == ow.otmAscent && oa->otmsUnderscorePosition == ow.otmsUnderscorePosition);
    CHECK(oa->otmTextMetrics.tmHeight == tw.tmHeight && oa->otmTextMetrics.tmBreakChar == 0x20 && oa->otmTextMetrics.tmFirstChar == 0x1E);
    CHECK((UINT_PTR)oa->otmpFamilyName == sizeof(OUTLINETEXTMETRICA) && (UINT_PTR)oa->otmpFullName < need);
    const char *fam = (const char *)oa + (UINT_PTR)oa->otmpFamilyName;
    CHECK(strlen(fam) > 2 && strlen(fam) < 40);
    CHECK(GetOutlineTextMetricsA(dc, sizeof(OUTLINETEXTMETRICA) - 1, oa) == sizeof(OUTLINETEXTMETRICA) - 1);   /* partial fill */
    free(oa);
    /* GetCharacterPlacementA: the W results for an ANSI string */
    char outs[8] = { 0 }; int dx[8] = { 0 };
    GCP_RESULTSA r = { sizeof r }; r.lpOutString = outs; r.lpDx = dx; r.nGlyphs = 8;
    DWORD ext = GetCharacterPlacementA(dc, "Hello", 5, 0, &r, 0);
    SIZE sz; GetTextExtentPoint32A(dc, "Hello", 5, &sz);
    CHECK(LOWORD(ext) == sz.cx && HIWORD(ext) == sz.cy && !strcmp(outs, "Hello") && r.nGlyphs == 5 && dx[0] > 0);
    CHECK(GetCharacterPlacementA(dc, "Hi", -1, 0, &r, 0) == 0);
    /* float widths of ANSI codes: the W ones below 0x80 */
    float fa[3], fw[3]; ABCFLOAT aa[2], aw[2];
    CHECK(GetCharWidthFloatA(dc, 'a', 'c', fa) && GetCharWidthFloatW(dc, 'a', 'c', fw) && fa[0] == fw[0] && fa[2] == fw[2] && fa[0] > 0);
    CHECK(!GetCharWidthFloatA(dc, 'c', 'a', fa) && !GetCharWidthFloatA(dc, 'a', 'c', NULL));
    CHECK(GetCharABCWidthsFloatA(dc, 'A', 'B', aa) && GetCharABCWidthsFloatW(dc, 'A', 'B', aw) && aa[1].abcfB == aw[1].abcfB);
    /* GdiGetCharDimensions: the alphabet's average width */
    LONG (WINAPI *pGdiGetCharDimensions)(HDC, TEXTMETRICW *, LONG *) = (void *)GetProcAddress(GetModuleHandleA("gdi32"), "GdiGetCharDimensions");
    CHECK(pGdiGetCharDimensions != NULL);
    if (pGdiGetCharDimensions) {
        LONG hgt = 0; TEXTMETRICW t2;
        GetTextExtentPoint32W(dc, L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", 52, &sz);
        CHECK(pGdiGetCharDimensions(dc, &t2, &hgt) == (sz.cx / 26 + 1) / 2 && hgt == sz.cy && t2.tmHeight == tw.tmHeight);
        CHECK(pGdiGetCharDimensions(NULL, NULL, NULL) == 0);
    }
    /* TranslateCharsetInfo: charset, code page and font signature */
    CHARSETINFO ci;
    CHECK(TranslateCharsetInfo((DWORD *)(UINT_PTR)SHIFTJIS_CHARSET, &ci, TCI_SRCCHARSET) && ci.ciACP == 932 && ci.fs.fsCsb[0] == FS_JISJAPAN);
    CHECK(TranslateCharsetInfo((DWORD *)(UINT_PTR)1251, &ci, TCI_SRCCODEPAGE) && ci.ciCharset == RUSSIAN_CHARSET);
    DWORD sig = FS_GREEK | FS_TURKISH;
    CHECK(TranslateCharsetInfo(&sig, &ci, TCI_SRCFONTSIG) && ci.ciCharset == GREEK_CHARSET && ci.ciACP == 1253);
    CHECK(!TranslateCharsetInfo((DWORD *)(UINT_PTR)1, &ci, TCI_SRCCHARSET) && !TranslateCharsetInfo((DWORD *)(UINT_PTR)12345, &ci, TCI_SRCCODEPAGE));
    sig = 1u << 10;   /* a reserved bit */
    CHECK(!TranslateCharsetInfo(&sig, &ci, TCI_SRCFONTSIG) && !TranslateCharsetInfo(NULL, &ci, TCI_SRCFONTSIG) && !TranslateCharsetInfo(&sig, &ci, 77));
    DeleteObject(SelectObject(dc, old));
    DeleteDC(dc);
}

/* rev-821: a word cut by DT_WORDBREAK | DT_EDITCONTROL keeps a prefix '&' with the character it underlines (bug: "aaaa&" | "bbbb",
 * the underline lost); drawn as the explicit lines "aaaa" | "&bbbb", not as "aaaa" | "bbbb" */
static void draw_lines(DWORD **bits, const WCHAR *s, UINT fmt, int w)
{
    HDC dc = dib_dc(128, 64, bits);
    HGDIOBJ old = SelectObject(dc, font(-16, 400, FALSE, L"Arial"));
    PatBlt(dc, 0, 0, 128, 64, WHITENESS);
    RECT r = { 0, 0, w, 64 };
    DrawTextW(dc, s, -1, &r, fmt);
    GdiFlush();
    DeleteObject(SelectObject(dc, old));
    DeleteDC(dc);   /* (the DIB stays: its bits are compared) */
}
static void test_drawtext_cut_prefix(void)
{
    HDC dc = dib_dc(8, 8, NULL);
    HGDIOBJ old = SelectObject(dc, font(-16, 400, FALSE, L"Arial"));
    SIZE a, b; TEXTMETRICW tm;
    GetTextExtentPoint32W(dc, L"aaaa", 4, &a); GetTextExtentPoint32W(dc, L"bbbb", 4, &b); GetTextMetricsW(dc, &tm);
    RECT r = { 0, 0, a.cx, 0 };
    /* Windows splits an overlong word mid-word under DT_WORDBREAK only when DT_EDITCONTROL is also set */
    CHECK(DrawTextW(dc, L"aaaa&bbbb", -1, &r, DT_CALCRECT | DT_WORDBREAK | DT_EDITCONTROL) == 2 * tm.tmHeight);
    CHECK(r.bottom == 2 * tm.tmHeight && r.right == (a.cx > b.cx ? a.cx : b.cx));
    DeleteObject(SelectObject(dc, old));
    DeleteDC(dc);
    DWORD *cut, *want, *plain;
    draw_lines(&cut, L"aaaa&bbbb", DT_WORDBREAK | DT_EDITCONTROL, a.cx);
    draw_lines(&want, L"aaaa\r\n&bbbb", 0, a.cx);
    draw_lines(&plain, L"aaaa\r\nbbbb", 0, a.cx);
    CHECK(cut && want && plain && memcmp(want, plain, 128 * 64 * 4));   /* the underline shows */
    CHECK(cut && want && !memcmp(cut, want, 128 * 64 * 4));
}

/* DrawText DT_WORDBREAK / DT_END_ELLIPSIS on a long paragraph: the greedy word wrap, and fast (bug: every candidate
 * line was measured again, cubic in the text: seconds to minutes for a few thousand words) */
static void test_drawtext_long(void)
{
    HDC dc = dib_dc(64, 64, NULL);
    HGDIOBJ old = SelectObject(dc, font(-12, 400, FALSE, L"Arial"));
    static const WCHAR *words[] = { L"a", L"bb", L"ccc", L"dddd", L"eeeeeeeeee", L"ff" };
    enum { N = 6000 };
    static WCHAR text[N * 12];
    int len = 0;
    for (int i = 0; i < N; i++) {
        if (i) text[len++] = L' ';
        for (const WCHAR *w = words[i % 6]; *w; w++) text[len++] = *w;
    }
    text[len] = 0;
    const int maxw = 150;
    /* the expected line count, word by word */
    static WCHAR line[N * 12];
    int lines = 1, ll = 0;
    for (int i = 0; i < N; i++) {
        const WCHAR *w = words[i % 6];
        int wl = lstrlenW(w), cl = ll;
        if (cl) line[cl++] = L' ';
        memcpy(line + cl, w, wl * sizeof(WCHAR)); cl += wl;
        SIZE sz;
        GetTextExtentPoint32W(dc, line, cl, &sz);
        if (ll && sz.cx > maxw) { lines++; memcpy(line, w, wl * sizeof(WCHAR)); ll = wl; }
        else ll = cl;
    }
    TEXTMETRICW tm; GetTextMetricsW(dc, &tm);
    RECT r = { 0, 0, maxw, 0 };
    ULONGLONG t0 = GetTickCount64();
    int h = DrawTextW(dc, text, len, &r, DT_CALCRECT | DT_WORDBREAK);
    ULONGLONG ms = GetTickCount64() - t0;
    CHECK(h == lines * tm.tmHeight && r.bottom == h && r.right <= maxw && r.right > maxw / 2);
    CHECK(ms < 3000);
    if (ms >= 3000) printf("DrawText DT_WORDBREAK of %d chars took %llu ms\n", len, (unsigned long long)ms);
    /* the ellipsis: what fits beside "..." in one measurement */
    WCHAR one[512]; SIZE full, cut;
    memcpy(one, text, 400 * sizeof(WCHAR)); one[400] = 0;
    RECT e = { 0, 0, maxw, 0 };
    t0 = GetTickCount64();
    CHECK(DrawTextExW(dc, one, -1, &e, DT_CALCRECT | DT_SINGLELINE | DT_END_ELLIPSIS | DT_MODIFYSTRING, NULL) == tm.tmHeight);
    CHECK(GetTickCount64() - t0 < 1000);
    int ol = lstrlenW(one);
    CHECK(ol > 3 && ol < 400 && !memcmp(one + ol - 3, L"...", 6) && !memcmp(one, text, (ol - 3) * sizeof(WCHAR)));
    GetTextExtentPoint32W(dc, one, ol, &cut);
    GetTextExtentPoint32W(dc, text, ol - 2, &full);   /* one character more would not have fit */
    SIZE dots; GetTextExtentPoint32W(dc, L"...", 3, &dots);
    CHECK(cut.cx <= maxw && full.cx + dots.cx > maxw);
    DeleteObject(SelectObject(dc, old));
    DeleteDC(dc);
}

/* TextOut and shapes on a 24 bpp bitmap draw what they should and touch nothing far away (the reach rectangle);
 * fast, since only that part is converted (bug: the whole bitmap was, both ways, on every call) */
static void test_lowbpp_reach(void)
{
    BITMAPINFO bi = { 0 };
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 2048; bi.bmiHeader.biHeight = -2048;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 24; bi.bmiHeader.biCompression = BI_RGB;
    BYTE *p = NULL;
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&p, NULL, 0);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ obm = SelectObject(dc, bm), of = SelectObject(dc, font(-16, 400, FALSE, L"Arial"));
    CHECK(p != NULL);
    if (!p) return;
    const int stride = 2048 * 3;
    memset(p, 0xFF, (size_t)stride * 2048);
    SetBkMode(dc, TRANSPARENT); SetTextColor(dc, RGB(0, 0, 0));
    ULONGLONG t0 = GetTickCount64();
    for (int i = 0; i < 200; i++) TextOutW(dc, 100, 100, L"Wg", 2);
    for (int i = 0; i < 200; i++) { Rectangle(dc, 300, 300, 320, 320); DrawFocusRect(dc, &(RECT){ 400, 400, 420, 420 }); }
    ULONGLONG ms = GetTickCount64() - t0;
    CHECK(ms < 3000);
    int dark = 0;
    for (int y = 100; y < 130; y++) for (int x = 100; x < 140; x++) dark += p[(size_t)y * stride + x * 3] < 0x80;
    CHECK(dark > 10);   /* the text is there */
    CHECK(p[(size_t)300 * stride + 300 * 3] == 0 && p[(size_t)310 * stride + 310 * 3] == 0xFF);   /* the frame, the white fill */
    CHECK(p[(size_t)2000 * stride + 2000 * 3] == 0xFF && p[(size_t)99 * stride + 1000 * 3] == 0xFF);   /* far away: untouched */
    DeleteObject(SelectObject(dc, of)); SelectObject(dc, obm); DeleteObject(bm); DeleteDC(dc);
}

/* Windows GetTextFaceW always includes the terminating NUL in its returned count (Chromium/CoherentUI
 * FontCacheWin does String(face, len - 1) and crashes on NULL fallback when len omits NUL), whereas
 * GetTextFaceA excludes NUL when out != NULL and includes NUL when out == NULL. */
static void test_textface_counts(void)
{
    HDC dc = dib_dc(16, 16, NULL);
    HFONT f = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Tahoma");
    HFONT old = SelectObject(dc, f);
    WCHAR bw[32];
    CHECK(GetTextFaceW(dc, 0, NULL) == 7);
    CHECK(GetTextFaceW(dc, 32, bw) == 7 && !lstrcmpW(bw, L"Tahoma"));
    bw[0] = L'x';
    CHECK(GetTextFaceW(dc, 0, bw) == 0 && bw[0] == L'x');
    CHECK(GetTextFaceW(dc, -1, bw) == 0 && bw[0] == L'x');
    CHECK(GetTextFaceW(dc, (int)0x80000000, bw) == 0 && bw[0] == L'x');
    CHECK(GetTextFaceW(dc, 1, bw) == 1 && bw[0] == 0);
    bw[0] = L'x'; bw[1] = L'y';
    CHECK(GetTextFaceW(dc, 2, bw) == 2 && bw[0] == L'T' && bw[1] == 0);
    char ba[32];
    CHECK(GetTextFaceA(dc, 0, NULL) == 7);
    CHECK(GetTextFaceA(dc, 32, ba) == 6 && !strcmp(ba, "Tahoma"));
    ba[0] = 'x';
    CHECK(GetTextFaceA(dc, 0, ba) == 0 && ba[0] == 'x');
    CHECK(GetTextFaceA(dc, -1, ba) == 0 && ba[0] == 'x');
    CHECK(GetTextFaceA(dc, (int)0x80000000, ba) == 0 && ba[0] == 'x');
    CHECK(GetTextFaceA(dc, 1, ba) == 0 && ba[0] == 0);
    ba[0] = 'x'; ba[1] = 'y';
    CHECK(GetTextFaceA(dc, 2, ba) == 1 && ba[0] == 'T' && ba[1] == 0);
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "bench")) return run_bench();
    subst_setup();
    test_face_cache();
    test_quality();
    test_threads();
    test_fallback();
    test_glyph_metrics();
    test_glyph_transform();
    test_mem_resources();
    test_cmap_offsets();
    test_file_resources();
    test_enum();
    test_kerning();
    test_charset();
    test_enum_fullname();
    test_text_pixels();
    test_glyph_bitmaps();
    test_blank_glyph();
    test_huge_sizes();
    test_metrics_ansi();
    test_drawtext_long();
    test_drawtext_cut_prefix();
    test_lowbpp_reach();
    test_substitutes();
    test_textface_counts();
    subst_cleanup();
    printf(fails ? "GDIFONT FAILED (%d)\n" : "GDIFONT OK\n", fails);
    return fails != 0;
}
