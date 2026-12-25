/* Wave 1440: the GDI+ installed font list (names from fontconfig, one immutable lock-free array) and GDI text next to
 * other threads (shared GDI lock). The fast paths must answer exactly what EnumFontFamiliesEx and the exclusive text
 * path do, while fonts are deleted, added and removed around them. */
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <gdiplus.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { if (InterlockedIncrement(&fails) <= 40) printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
#define THREADS 8
#define W 320
#define H 64

/* ------------------------------------------------------------------ helpers */
typedef struct { HDC dc; HBITMAP bmp; HGDIOBJ old; DWORD *px; } Dib;
static Dib dib_new(int bpp, BOOL top_down)
{
    Dib d = { 0 };
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), W, top_down ? -H : H, 1, (WORD)bpp, BI_RGB } };
    d.dc = CreateCompatibleDC(NULL);
    d.bmp = CreateDIBSection(d.dc, &bi, DIB_RGB_COLORS, (void **)&d.px, NULL, 0);
    d.old = SelectObject(d.dc, d.bmp);
    SetTextColor(d.dc, RGB(255, 200, 90)); SetBkColor(d.dc, RGB(10, 60, 120));
    return d;
}
static void dib_free(Dib *d) { SelectObject(d->dc, d->old); CHECK(DeleteObject(d->bmp)); CHECK(DeleteDC(d->dc)); }
static HFONT new_font(int height, const WCHAR *face)
{
    return CreateFontW(height, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, face);
}
static WORD be16(const BYTE *p) { return (WORD)(p[0] << 8 | p[1]); }
static DWORD be32(const BYTE *p) { return (DWORD)be16(p) << 16 | be16(p + 2); }
/* Arial's file with its family and full names replaced by a name no installed font has */
static BYTE *renamed_arial(DWORD *size, WCHAR family[32])
{
    static const char pat[] = "Zqgpf";
    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = new_font(-12, L"Arial"), old = SelectObject(dc, f);
    DWORD len = GetFontData(dc, 0, 0, NULL, 0);
    BYTE *b = len != GDI_ERROR ? malloc(len) : NULL, *name = NULL;
    if (b && GetFontData(dc, 0, 0, b, len) != len) { free(b); b = NULL; }
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
    if (!b || !memcmp(b, "ttcf", 4)) { free(b); return NULL; }
    for (int i = 0; i < be16(b + 4); i++) if (!memcmp(b + 12 + 16 * i, "name", 4)) name = b + be32(b + 12 + 16 * i + 8);
    int n = 0;
    for (int j = 0; name && j < be16(name + 2); j++) {
        BYTE *r = name + 6 + 12 * j, *s = name + be16(name + 4) + be16(r + 10);
        int plat = be16(r), id = be16(r + 6), l = be16(r + 8);
        if (id != 1 && id != 4 && id != 16) continue;
        if (plat == 1) for (int k = 0; k < l; k++) s[k] = pat[k % 5];
        else for (int k = 0; k < l / 2; k++) { s[2 * k] = 0; s[2 * k + 1] = pat[k % 5]; }
        if (plat == 3 && id == 1) n = l / 2;
    }
    if (!n || n > 31) { free(b); return NULL; }
    for (int k = 0; k < n; k++) family[k] = pat[k % 5];
    family[n] = 0;
    *size = len;
    return b;
}
static void wr16(BYTE *p, int v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void wr32(BYTE *p, DWORD v) { wr16(p, (int)(v >> 16)); wr16(p + 2, (int)(v & 0xFFFF)); }
/* a font file with a name table of its own (family "Foo Family", style "Medium", full name "Arial") in place of f's */
static BYTE *arial_by_full_name(const BYTE *f, DWORD *size)
{
    static const struct { int id; const char *s; } names[] = { { 1, "Foo Family" }, { 2, "Medium" }, { 4, "Arial" }, { 6, "Foo-Medium" } };
    DWORD at = (*size + 3) & ~3u, used = 0;
    BYTE *b = calloc(1, at + 256), *t = b + at, *str = t + 6 + 12 * 4;
    memcpy(b, f, *size);
    wr16(t + 2, 4); wr16(t + 4, 6 + 12 * 4);
    for (int i = 0; i < 4; i++) {
        BYTE *r = t + 6 + 12 * i;
        int l = (int)strlen(names[i].s);
        wr16(r, 3); wr16(r + 2, 1); wr16(r + 4, 0x409); wr16(r + 6, names[i].id); wr16(r + 8, 2 * l); wr16(r + 10, (int)used);
        for (int k = 0; k < l; k++) str[used + 2 * k + 1] = (BYTE)names[i].s[k];
        used += 2 * l;
    }
    for (int i = 0; i < be16(b + 4); i++) if (!memcmp(b + 12 + 16 * i, "name", 4)) { wr32(b + 12 + 16 * i + 8, at); wr32(b + 12 + 16 * i + 12, 6 + 12 * 4 + used); }
    *size = at + 256;
    return b;
}
static void temp_font(WCHAR path[MAX_PATH], const WCHAR *stem, const BYTE *data, DWORD size)
{
    WCHAR dir[MAX_PATH];
    DWORD got = 0;
    GetTempPathW(MAX_PATH, dir);
    swprintf(path, MAX_PATH, L"%ls%ls_%lu.ttf", dir, stem, (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, data, size, &got, NULL) && got == size);
    CloseHandle(h);
}
static void run_threads(LPTHREAD_START_ROUTINE fn)
{
    HANDLE th[THREADS];
    for (int i = 0; i < THREADS; i++) CHECK((th[i] = CreateThread(NULL, 0, fn, (void *)(INT_PTR)i, 0, NULL)) != NULL);
    CHECK(WaitForMultipleObjects(THREADS, th, TRUE, 60000) == WAIT_OBJECT_0);
    for (int i = 0; i < THREADS; i++) CloseHandle(th[i]);
}

/* ------------------------------------------------------------------ GDI+ */
static WCHAR font_path[MAX_PATH], uniq[32];     /* the renamed Arial, "" when there is none */
static WCHAR (*oracle)[32];                     /* what GDI enumerates, sorted */
static int n_oracle;
static GpFontCollection *inst;
static GpFontFamily **ref_list;
static INT n_ref;

static int ascii_cmp(const WCHAR *a, const WCHAR *b)
{
#define LOW(c) ((c) >= 'A' && (c) <= 'Z' ? (c) + 32 : (c))
    while (*a && LOW(*a) == LOW(*b)) { a++; b++; }
    return (int)LOW(*a) - (int)LOW(*b);
}
static int cmp_name(const void *a, const void *b) { return ascii_cmp(a, b); }
static int CALLBACK oracle_cb(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM l)
{
    (void)tm; (void)l;
    if (!(type & TRUETYPE_FONTTYPE) || lf->lfFaceName[0] == '@' || !lf->lfFaceName[0]) return 1;
    for (int i = 0; i < n_oracle; i++) if (!ascii_cmp(oracle[i], lf->lfFaceName)) return 1;
    if (n_oracle < 8192) lstrcpynW(oracle[n_oracle++], lf->lfFaceName, 32);
    return 1;
}
static void test_installed(void)
{
    INT found = -1;
    CHECK(GdipNewInstalledFontCollection(&inst) == Ok && inst);
    CHECK(GdipGetFontCollectionFamilyCount(inst, &n_ref) == Ok && n_ref > 0);
    ref_list = calloc((size_t)n_ref + 8, sizeof *ref_list);
    CHECK(GdipGetFontCollectionFamilyList(inst, n_ref + 8, ref_list, &found) == Ok && found == n_ref && !ref_list[n_ref]);

    /* the same names as GDI's own enumeration, which opens every family's file */
    static const WCHAR *const core[] = {
        L"Arial", L"Courier New", L"Times New Roman", L"Tahoma", L"Microsoft Sans Serif", L"Segoe UI", L"Verdana", L"Georgia",
        L"Trebuchet MS", L"Comic Sans MS", L"Impact", L"Lucida Console", L"Palatino Linotype", L"Symbol", L"Marlett", L"Wingdings" };
    oracle = calloc(8192, sizeof *oracle);
    HDC dc = CreateCompatibleDC(NULL);
    for (int i = -1; i < (int)(sizeof core / sizeof *core); i++) {
        LOGFONTW lf = { 0 };
        lf.lfCharSet = DEFAULT_CHARSET;
        if (i >= 0) lstrcpyW(lf.lfFaceName, core[i]);
        EnumFontFamiliesExW(dc, &lf, (FONTENUMPROCW)oracle_cb, 0, 0);
    }
    DeleteDC(dc);
    qsort(oracle, (size_t)n_oracle, sizeof *oracle, cmp_name);
    CHECK(n_oracle == n_ref);
    for (int i = 0; i < n_ref && i < n_oracle; i++) {
        WCHAR name[32] = { 0 };
        CHECK(GdipGetFamilyName(ref_list[i], name, 0) == Ok && !lstrcmpW(name, oracle[i]));
    }
    /* partial lists; more deletes than hand-outs change nothing */
    GpFontFamily *few[3] = { 0 };
    CHECK(GdipGetFontCollectionFamilyList(inst, 2, few, &found) == Ok && found == 2 && few[0] == ref_list[0] && few[1] == ref_list[1] && !few[2]);
    CHECK(GdipGetFontCollectionFamilyList(inst, 0, few, &found) == Ok && found == 0);
    CHECK(GdipGetFontCollectionFamilyList(inst, -1, few, &found) == InvalidParameter);
    for (int i = 0; i < 5; i++) CHECK(GdipDeleteFontFamily(ref_list[0]) == Ok);
    WCHAR name[32] = { 0 };
    CHECK(GdipGetFamilyName(ref_list[0], name, 0) == Ok && !lstrcmpW(name, oracle[0]));
    CHECK(GdipDeleteFontFamily(NULL) == InvalidParameter);
    CHECK(GdipDeleteFontFamily((GpFontFamily *)name) == InvalidParameter);
    CHECK(GdipDeleteFontFamily((GpFontFamily *)(ref_list[0] + 0x1000000)) == InvalidParameter);

    /* by name, whatever the case: the listed object with its own spelling */
    static const WCHAR *const spelled[] = { L"Arial", L"ARIAL", L"aRiAl" };
    GpFontFamily *arial = NULL, *f;
    for (int i = 0; i < n_ref; i++) if (!lstrcmpW(oracle[i], L"Arial")) arial = ref_list[i];
    CHECK(arial != NULL);
    for (int i = 0; i < 3; i++) {
        f = NULL;
        CHECK(GdipCreateFontFamilyFromName(spelled[i], NULL, &f) == Ok && f == arial);
        CHECK(GdipGetFamilyName(f, name, 0) == Ok && !lstrcmpW(name, L"Arial"));
        CHECK(GdipDeleteFontFamily(f) == Ok);
        f = NULL;
        CHECK(GdipCreateFontFamilyFromName(spelled[i], inst, &f) == Ok && f == arial);
        CHECK(GdipDeleteFontFamily(f) == Ok);
    }
    f = (GpFontFamily *)1;
    CHECK(GdipCreateFontFamilyFromName(L"No Such Family 1440", NULL, &f) == FontFamilyNotFound && !f);
}
/* one private collection's whole life */
static void private_life(void)
{
    GpFontCollection *priv = NULL;
    GpFontFamily *f = NULL, *g = NULL;
    INT n = -1;
    WCHAR name[32] = { 0 }, upper[32];
    CHECK(GdipNewPrivateFontCollection(&priv) == Ok && priv);
    CHECK(GdipGetFontCollectionFamilyCount(priv, &n) == Ok && n == 0);
    CHECK(GdipPrivateAddFontFile(priv, font_path) == Ok);
    CHECK(GdipPrivateAddFontFile(priv, font_path) == Ok);   /* the same family again: still one */
    CHECK(GdipGetFontCollectionFamilyCount(priv, &n) == Ok && n == 1);
    CHECK(GdipGetFontCollectionFamilyList(priv, 4, &f, &n) == Ok && n == 1 && f);
    CHECK(GdipGetFamilyName(f, name, 0) == Ok && !lstrcmpW(name, uniq));
    lstrcpyW(upper, uniq); CharUpperW(upper);
    CHECK(GdipCreateFontFamilyFromName(upper, priv, &g) == Ok && g == f);
    CHECK(GdipDeleteFontFamily(g) == Ok);
    CHECK(GdipCreateFontFamilyFromName(L"Arial", priv, &g) == FontFamilyNotFound && !g);
    CHECK(GdipDeletePrivateFontCollection(&priv) == Ok && !priv);
    name[0] = 0;
    CHECK(GdipGetFamilyName(f, name, 0) == Ok && !lstrcmpW(name, uniq));   /* the last reference outlives the collection */
    CHECK(GdipDeleteFontFamily(f) == Ok);
}
static DWORD WINAPI gdiplus_thread(void *p)
{
    int tid = (int)(INT_PTR)p;
    if (tid == 0) { for (int i = 0; i < 12 && uniq[0]; i++) private_life(); return 0; }
    GpFontFamily **l = calloc((size_t)n_ref, sizeof *l);
    for (int it = 0; it < 60; it++) {
        GpFontCollection *c = NULL;
        INT n = 0, found = 0;
        CHECK(GdipNewInstalledFontCollection(&c) == Ok && c == inst);
        CHECK(GdipGetFontCollectionFamilyCount(c, &n) == Ok && n == n_ref);
        CHECK(GdipGetFontCollectionFamilyList(c, n, l, &found) == Ok && found == n && !memcmp(l, ref_list, (size_t)n * sizeof *l));
        int bad = 0;
        for (int i = 0; i < found; i++) {
            WCHAR name[32];
            bad += GdipGetFamilyName(l[i], name, 0) != Ok || lstrcmpW(name, oracle[i]) || GdipDeleteFontFamily(l[i]) != Ok;
        }
        CHECK(!bad);
    }
    free(l);
    return 0;
}

/* ------------------------------------------------------------------ GDI text */
static const WCHAR *const texts[] = {
    L"Loading shaders 42%", L"AVAWATA Tofu fi \x00C4\x00D6\x00DF jgpq", L"\x65E5\x672C \x0416\x0436 \xD83D\xDE00!", L"x" };
#define N_TEXT 4

static void test_extents(void)
{
    static const int heights[] = { -11, -18, 28, -48 };
    HDC dc = CreateCompatibleDC(NULL);
    for (int h = 0; h < 4; h++) {
        HFONT f = new_font(heights[h], L"Arial"), old = SelectObject(dc, f);
        TEXTMETRICW tm, tm2;
        CHECK(GetTextMetricsW(dc, &tm) && GetTextMetricsW(dc, &tm2) && !memcmp(&tm, &tm2, sizeof tm));
        CHECK(heights[h] > 0 ? tm.tmHeight == heights[h] : tm.tmHeight - tm.tmInternalLeading == -heights[h]);
        for (int t = 0; t < N_TEXT; t++) {
            int n = lstrlenW(texts[t]), sum = 0, dx[64], fit = -1;
            SIZE a, b, c;
            CHECK(GetTextExtentPoint32W(dc, texts[t], n, &a) && GetTextExtentPoint32W(dc, texts[t], n, &b) && a.cx == b.cx && a.cy == b.cy);
            CHECK(a.cx > 0 && a.cy == tm.tmHeight);
            CHECK(GetTextExtentExPointW(dc, texts[t], n, a.cx, &fit, dx, &c) && fit == n && dx[n - 1] == a.cx && c.cx == a.cx);
            CHECK(GetTextExtentExPointW(dc, texts[t], n, a.cx - 1, &fit, NULL, &c) && fit < n && c.cx == a.cx);
            if (t == 2) continue;   /* GetCharWidth32 has no surrogates */
            for (int i = 0; i < n; i++) { INT w = 0; CHECK(GetCharWidth32W(dc, texts[t][i], texts[t][i], &w)); sum += w; CHECK(dx[i] == sum); }
            CHECK(SetTextCharacterExtra(dc, 3) == 0 && GetTextExtentPoint32W(dc, texts[t], n, &b) && b.cx == a.cx + 3 * n && SetTextCharacterExtra(dc, 0) == 3);
        }
        /* a string too long for the shared path measures as its parts do */
        WCHAR longs[600];
        for (int i = 0; i < 600; i++) longs[i] = (WCHAR)(L"The quick brown fox "[i % 20]);
        SIZE whole, part;
        CHECK(GetTextExtentPoint32W(dc, longs, 600, &whole) && GetTextExtentPoint32W(dc, longs, 200, &part) && whole.cx == 3 * part.cx && whole.cy == part.cy);
        CHECK(GetTextExtentPoint32W(dc, longs, 256, &whole) && GetTextExtentPoint32W(dc, longs + 240, 17, &part));
        SIZE w257; CHECK(GetTextExtentPoint32W(dc, longs, 257, &w257) && GetTextExtentPoint32W(dc, longs, 240, &whole) && w257.cx == whole.cx + part.cx);
        /* justification: 7 units over the two spaces of a string */
        SIZE j; CHECK(SetTextJustification(dc, 7, 2) && GetTextExtentPoint32W(dc, L"a b c", 5, &j) && SetTextJustification(dc, 0, 0));
        CHECK(GetTextExtentPoint32W(dc, L"a b c", 5, &whole) && j.cx == whole.cx + 7);
        CHECK(GetTextExtentPoint32W(dc, L"", 0, &whole) && whole.cx == 0);
        SelectObject(dc, old); CHECK(DeleteObject(f));
    }
    SIZE s = { 5, 5 };
    CHECK(!GetTextExtentPoint32W((HDC)(ULONG_PTR)0x12345678, (const WCHAR *)(ULONG_PTR)8, 3, &s));   /* a bad DC: the string is not read */
    CHECK(DeleteDC(dc));
}

/* One draw. TA_UPDATECP takes the position from the DC and the exclusive path: the reference for the shared one. */
typedef struct { UINT opts, align; int bk; BOOL dx; int text; } Case;
static const Case cases[] = {
    { 0, 0, OPAQUE, 0, 0 }, { 0, 0, TRANSPARENT, 0, 1 }, { ETO_OPAQUE, 0, TRANSPARENT, 0, 2 }, { ETO_CLIPPED, 0, OPAQUE, 0, 1 },
    { ETO_OPAQUE | ETO_CLIPPED, TA_BASELINE, TRANSPARENT, 0, 1 }, { 0, TA_BOTTOM, TRANSPARENT, 1, 0 },
    { ETO_PDY, 0, TRANSPARENT, 1, 1 }, { ETO_GLYPH_INDEX, 0, TRANSPARENT, 0, 1 }, { ETO_GLYPH_INDEX | ETO_PDY, 0, OPAQUE, 1, 0 },
    { ETO_OPAQUE, 0, OPAQUE, 0, 3 },
};
#define N_CASE ((int)(sizeof cases / sizeof *cases))
static void draw_case(HDC dc, const Case *c, BOOL exclusive)
{
    const WCHAR *s = texts[c->text];
    int n = lstrlenW(s), dx[128];
    WORD gi[64];
    RECT rc = { 20, 8, 110, 30 };
    for (int i = 0; i < n; i++) {
        if (c->opts & ETO_PDY) { dx[2 * i] = 9 + i % 3; dx[2 * i + 1] = (i % 5) - 2; }
        else dx[i] = 8 + i % 4;
    }
    if (c->opts & ETO_GLYPH_INDEX) { CHECK(GetGlyphIndicesW(dc, s, n, gi, 0) == (DWORD)n); s = (const WCHAR *)gi; }
    CHECK(PatBlt(dc, 0, 0, W, H, BLACKNESS));
    SetBkMode(dc, c->bk);
    SetTextAlign(dc, c->align | (exclusive ? TA_UPDATECP : 0));
    MoveToEx(dc, 12, 26, NULL);
    CHECK(ExtTextOutW(dc, exclusive ? 0 : 12, exclusive ? 0 : 26, c->opts, &rc, s, (UINT)n, c->dx ? dx : NULL));
    SetTextAlign(dc, 0);
    CHECK(GdiFlush());
}
static int lit(const DWORD *px) { int n = 0; for (int i = 0; i < W * H; i++) n += (px[i] & 0xFFFFFF) != 0; return n; }
static void test_pixels(void)
{
    static DWORD want[W * H];
    for (int form = 0; form < 2; form++) {
        Dib d = dib_new(32, form == 0);
        HFONT f = new_font(-18, L"Arial"), old = SelectObject(d.dc, f);
        for (int i = 0; i < N_CASE; i++) {
            draw_case(d.dc, &cases[i], TRUE);
            memcpy(want, d.px, sizeof want);
            CHECK(lit(want) > 0);
            for (int k = 0; k < 2; k++) { draw_case(d.dc, &cases[i], FALSE); CHECK(!memcmp(want, d.px, sizeof want)); }
        }
        /* DrawText is an ExtTextOut at the place it computes */
        RECT r = { 0, 0, 300, H }, calc = { 0, 0, 0, 0 };
        SIZE sz;
        SetBkMode(d.dc, TRANSPARENT);
        CHECK(GetTextExtentPoint32W(d.dc, texts[0], 19, &sz));
        CHECK(DrawTextW(d.dc, texts[0], -1, &calc, DT_CALCRECT | DT_SINGLELINE) == sz.cy && calc.right == sz.cx && calc.bottom == sz.cy);
        CHECK(PatBlt(d.dc, 0, 0, W, H, BLACKNESS) && ExtTextOutW(d.dc, (300 - sz.cx) / 2, (H - sz.cy) / 2, 0, NULL, texts[0], 19, NULL) && GdiFlush());
        memcpy(want, d.px, sizeof want);
        CHECK(lit(want) > 0);
        CHECK(PatBlt(d.dc, 0, 0, W, H, BLACKNESS) && DrawTextW(d.dc, texts[0], 19, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE) > 0 && GdiFlush());
        CHECK(!memcmp(want, d.px, sizeof want));
        /* a clip region bounds the shared path too */
        HRGN rgn = CreateRectRgn(100, 20, 140, 30);
        CHECK(PatBlt(d.dc, 0, 0, W, H, BLACKNESS));
        SelectClipRgn(d.dc, rgn);
        CHECK(DrawTextW(d.dc, texts[0], 19, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE) > 0 && GdiFlush());
        SelectClipRgn(d.dc, NULL); DeleteObject(rgn);
        for (int y = 0, bad = 0; y < H; y++) for (int x = 0; x < W; x++) {
            int at = (form == 0 ? y : H - 1 - y) * W + x;
            if ((d.px[at] & 0xFFFFFF) != (x >= 100 && x < 140 && y >= 20 && y < 30 ? want[at] & 0xFFFFFF : 0) && !bad++) CHECK(!"clip region");
        }
        /* bounds accumulate */
        RECT b = { 0 };
        SetBoundsRect(d.dc, NULL, DCB_ENABLE | DCB_RESET);
        CHECK(ExtTextOutW(d.dc, 50, 10, ETO_OPAQUE, &(RECT){ 40, 5, 200, 50 }, texts[3], 1, NULL));
        CHECK(GetBoundsRect(d.dc, &b, 0) == DCB_SET && b.left == 40 && b.top == 5 && b.right == 200 && b.bottom == 50);
        SelectObject(d.dc, old); CHECK(DeleteObject(f));
        dib_free(&d);
    }
}

/* The bits of a live DIB section cannot lose read or write access (bug: they could, and a fault under the GDI lock ended the
 * process). Windows 10.0.26100: sweep131_win26100_x64.tsv and _x86.tsv, rows q1440.dibprot.*: VirtualProtect=0, the pages
 * stay rw, every call draws. The errors, the other protections and that nothing frees the bits: sweep137_win26100_x64.tsv and
 * _x86.tsv, rows q1440.protect.*, q1440.unmap.dib.*, q1440.deleted.dib.*. Not in the rows and inferred: VirtualAlloc, PAGE_EXECUTE,
 * the bits of CreateCompatibleBitmap. */
#define DW 1024     /* a page per row */
#define DH 8
static void dib_calls(HDC dc, HDC other, HFONT f)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), DW, -DH, 1, 32, BI_RGB } };
    static DWORD got[DW * DH];
    RECT all = { 0, 0, DW, DH };
    HGDIOBJ old = SelectObject(dc, f);
#define CALL(want, err, call) do { SetLastError(1234); LONG r_ = (LONG)(call); DWORD e_ = GetLastError(); CHECK(r_ == (LONG)(want) && e_ == (err)); } while (0)
    CALL(1, 0, ExtTextOutW(dc, 4, -4, 0, NULL, texts[1], 19, NULL));
    CALL(1, 0, ExtTextOutW(dc, 4, -4, ETO_OPAQUE, &all, texts[1], 19, NULL));
    CALL(0xFFFFFF, 1234, SetPixel(dc, 900, 4, 0xFFFFFF));
    CALL(0xFFFFFF, 1234, GetPixel(dc, 900, 4));
    CALL(1, 1234, BitBlt(other, 0, 0, DW, DH, dc, 0, 0, SRCCOPY));
    CALL(1, 1234, FillRect(dc, &(RECT){ 500, 0, 600, DH }, (HBRUSH)GetStockObject(WHITE_BRUSH)));
    CALL(1, 1234, BitBlt(dc, 600, 0, 200, DH, other, 0, 0, SRCCOPY));
    SelectObject(dc, old);
    HBITMAP one = CreateBitmap(1, 1, 1, 32, NULL);
    HBITMAP bmp = SelectObject(dc, one);
    CALL(DH, 1234, GetDIBits(other, bmp, 0, DH, got, &bi, DIB_RGB_COLORS));
    SelectObject(dc, bmp); CHECK(DeleteObject(one));
}
typedef LONG (NTAPI *protect_t)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
static BOOL is_rw(const void *p) { MEMORY_BASIC_INFORMATION m; return VirtualQuery(p, &m, sizeof m) && m.State == MEM_COMMIT && m.Protect == PAGE_READWRITE; }
static const struct { DWORD prot; LONG priv, mapped; } prots[] = {   /* the status on private bits and on bits in a mapping */
    { PAGE_READONLY, 0xC0000045, 0xC0000045 }, { PAGE_NOACCESS, 0xC0000045, 0xC0000045 }, { PAGE_READWRITE | PAGE_GUARD, 0xC0000045, 0xC0000045 },
    { PAGE_EXECUTE, 0xC0000045, 0xC0000045 }, { PAGE_EXECUTE_READ, 0xC0000045, 0xC0000045 }, { PAGE_EXECUTE_READWRITE, 0, 0xC000004E },
    { PAGE_WRITECOPY, 0xC00000F2, 0 }, { PAGE_READWRITE | PAGE_NOCACHE, 0, 0xC00000F2 }, { PAGE_READWRITE, 0, 0 },
};
/* one protection asked for in the three ways: the answer, the old value (PAGE_NOACCESS with a refusal) and what the page has then */
static void ask(HANDLE self, void *at, SIZE_T n, DWORD prot, LONG st)
{
    protect_t nt_protect = (protect_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtProtectVirtualMemory");
    DWORD o, then = st ? PAGE_READWRITE : prot & 0xFF;   /* PAGE_NOCACHE is not read back */
    MEMORY_BASIC_INFORMATION m;
    for (int way = 0; way < 3; way++) {
        void *nt_at = at;
        SIZE_T nt_n = n;
        LONG r = 0;
        BOOL ok = TRUE;
        o = 0xDEADBEEF; SetLastError(0);
        if (way == 2) r = nt_protect(GetCurrentProcess(), &nt_at, &nt_n, prot, &o);
        else ok = way ? VirtualProtectEx(self, at, n, prot, &o) : VirtualProtect(at, n, prot, &o);
        DWORD e = GetLastError();
        CHECK(VirtualQuery(at, &m, sizeof m));
        BOOL good = way == 2 ? r == st : ok == !st && e == (st ? ERROR_INVALID_PARAMETER : 0);
        good = good && o == (st ? PAGE_NOACCESS : PAGE_READWRITE) && m.State == MEM_COMMIT && m.Protect == then;
        if (!good) { InterlockedIncrement(&fails); printf("FAIL line %d: protection %lx, way %d: %d/%lu status %lx old %lx now %lx, Windows status %lx\n", __LINE__, prot, way, ok, e, r, o, m.Protect, st); }
        if (m.Protect != PAGE_READWRITE) CHECK(VirtualProtect(at, n, PAGE_READWRITE, &o) && o == then);
    }
}
static void test_protected(void)
{
    static DWORD want[DW * DH];
    const SIZE_T bytes = sizeof want;
    LONG (NTAPI *nt_unmap)(HANDLE, void *) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtUnmapViewOfSection");
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), DW, -DH, 1, 32, BI_RGB } };
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    DWORD o, *px;
    void *unused;
    GetTempPathW(MAX_PATH, dir); CHECK(GetTempFileNameW(dir, L"dib", 0, path));
    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    HANDLE self = OpenProcess(PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    HDC ref = CreateCompatibleDC(NULL), other = CreateCompatibleDC(NULL);
    HBITMAP refb = CreateDIBSection(ref, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0), otherb = CreateDIBSection(ref, &bi, DIB_RGB_COLORS, &unused, NULL, 0);
    HGDIOBJ refo = SelectObject(ref, refb), othero = SelectObject(other, otherb);
    HFONT f = new_font(-18, L"Arial");
    CHECK(nt_unmap && file != INVALID_HANDLE_VALUE && self && refb && otherb);
    dib_calls(ref, other, f);       /* the answer with nothing refused */
    memcpy(want, px, bytes);
    int lit = 0;
    for (int i = 0; i < DW * DH; i++) lit += want[i] != 0;
    CHECK(lit > 0);
    for (int kind = 0; kind < 4; kind++) {   /* private, in a page file and in a file mapping, private of CreateCompatibleBitmap */
        HANDLE map = kind == 1 || kind == 2 ? CreateFileMappingW(kind == 1 ? INVALID_HANDLE_VALUE : file, NULL, PAGE_READWRITE, 0, (DWORD)bytes, NULL) : NULL;
        BYTE *view = map ? MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, bytes) : NULL;   /* the program's own */
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bmp = kind < 3 ? CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, map, 0) : CreateCompatibleBitmap(ref, DW, DH);
        DIBSECTION ds;
        CHECK(bmp && !map == !view && GetObjectW(bmp, sizeof ds, &ds) == sizeof ds);
        if (kind == 3) px = ds.dsBm.bmBits;
        HGDIOBJ old = SelectObject(dc, bmp);
        for (int p = 0; p < (int)(sizeof prots / sizeof prots[0]); p++) for (int part = 0; part < 3; part++) {   /* all of it, one row, from inside a row to the next one */
            BYTE *at = (BYTE *)px + (part == 1 ? 4 * 4096 : part == 2 ? 3 * 4096 + 100 : 0);
            SIZE_T n = part ? 4096 : bytes;
            ask(self, at, n, prots[p].prot, map ? prots[p].mapped : prots[p].priv);
            if (!map && prots[p].prot == PAGE_READONLY) CHECK(!VirtualAlloc(at, n, MEM_COMMIT, PAGE_READONLY));
            for (int y = 0; y < DH; y++) CHECK(is_rw(px + y * DW));
        }
        for (int k = 0; k < 2; k++) {   /* no protection at all, two at once: the old value is kept, WoW64 writes 0 */
            o = 0xDEADBEEF; SetLastError(0);
            CHECK(!VirtualProtect(px, bytes, k ? PAGE_READWRITE | PAGE_READONLY : 0, &o) && GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(o == (sizeof(void *) == 8 ? 0xDEADBEEF : 0) && is_rw(px));
        }
        /* nothing frees them */
        SetLastError(0); CHECK(!VirtualFree(px, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0); CHECK(!VirtualFree(px, bytes, MEM_DECOMMIT) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0); CHECK(!VirtualFree(px, 4096, MEM_DECOMMIT) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0); CHECK(!UnmapViewOfFile(px) && GetLastError() == (map ? ERROR_INVALID_PARAMETER : ERROR_INVALID_ADDRESS));
        CHECK(nt_unmap(GetCurrentProcess(), px) == (LONG)(map ? 0xC0000045 : 0xC0000019));
        CHECK(!VirtualAlloc(px, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        for (int y = 0; y < DH; y++) CHECK(is_rw(px + y * DW));
        CHECK(VirtualProtect(px, bytes, PAGE_READWRITE, &o) && o == PAGE_READWRITE && is_rw(px));
        memset(px, 0, bytes);
        dib_calls(dc, other, f);
        CHECK(!memcmp(px, want, bytes));
        if (view) {   /* that is not GDI's */
            ask(self, view, bytes, PAGE_EXECUTE_READ, 0xC000004E);
            ask(self, view, bytes, PAGE_READWRITE | PAGE_NOCACHE, 0xC00000F2);
            ask(self, view, bytes, PAGE_WRITECOPY, 0);
            CHECK(VirtualProtect(view, bytes, PAGE_READONLY, &o) && o == PAGE_READWRITE && !is_rw(view));
        }
        CHECK(DeleteObject(bmp));   /* still selected: the bits stay as they are */
        ask(self, px, bytes, PAGE_READWRITE, 0);
        ask(self, px, bytes, PAGE_READONLY, 0xC0000045);
        SetLastError(0); CHECK(!VirtualFree(px, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER);
        SelectObject(dc, old);
        MEMORY_BASIC_INFORMATION m;
        DeleteObject(bmp);
        CHECK(VirtualQuery(px, &m, sizeof m) && m.State == MEM_FREE);
        CHECK(DeleteDC(dc));
        if (view) CHECK(VirtualProtect(view, bytes, PAGE_NOACCESS, &o) && UnmapViewOfFile(view) && CloseHandle(map));
        BYTE *again = VirtualAlloc(px, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);   /* other memory in the same place */
        if (again) ask(self, again, bytes, PAGE_WRITECOPY, 0xC00000F2);
        if (again) CHECK(VirtualProtect(again, bytes, PAGE_READONLY, &o) && !is_rw(again) && VirtualFree(again, 0, MEM_RELEASE));
    }
    /* q1440.dibprot.readonly_mapping.*: 0, error 87 */
    HANDLE ro = CreateFileMappingW(file, NULL, PAGE_READONLY, 0, 0, NULL);
    px = (DWORD *)&bi;
    SetLastError(0);
    CHECK(ro && !CreateDIBSection(ref, &bi, DIB_RGB_COLORS, (void **)&px, ro, 0) && GetLastError() == ERROR_INVALID_PARAMETER && !px);
    SelectObject(ref, refo); SelectObject(other, othero);
    CHECK(CloseHandle(ro) && CloseHandle(file) && CloseHandle(self) && DeleteObject(f) && DeleteObject(refb) && DeleteObject(otherb) && DeleteDC(ref) && DeleteDC(other));
}

/* Pointers the program may not touch (bug: a fault under the GDI lock ended the process), answered as Windows 10.0.26100 does:
 * sweep112_win26100_x64.tsv and _x86.tsv, rows q1440.gdiptr.[truetype.]<call>.<argument>.<kind> and
 * q1440.text.GetTextExtentPointI.*. AV: the access violation comes back to the caller. KEPT: the last error is untouched. */
#define SEED 0x5A5A
enum { AV = -2, KEPT = SEED };
static jmp_buf bad_jb;
static volatile LONG bad_armed;
static LONG CALLBACK bad_veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || InterlockedExchange(&bad_armed, 0) != (LONG)GetCurrentThreadId()) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(bad_jb, 1);
}
#define ANSWER(want_ret, want_err, call) do { \
        volatile LONG r_ = AV; volatile DWORD e_ = 0; \
        if (!setjmp(bad_jb)) { bad_armed = (LONG)GetCurrentThreadId(); SetLastError(SEED); r_ = (LONG)(call); e_ = GetLastError(); } \
        bad_armed = 0; \
        if (r_ != (want_ret) || (r_ != AV && e_ != (want_err))) { InterlockedIncrement(&fails); \
            printf("FAIL line %d: %s: %s, %d of %d characters, kind %d: %ld/%ld, Windows %ld/%ld\n", __LINE__, #call, tt ? "Arial" : "default font", count, n, k, (long)r_, (long)e_, (long)(want_ret), (long)(want_err)); } \
    } while (0)
static void test_bad_pointers(void)
{
    static WCHAR s[600];
    static INT dx[600], sp[600];
    enum { NUL, NOACCESS_, TAIL, READONLY_ };
    BYTE *pages = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), *na = pages + 0x1000;
    BYTE *ro = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD o;
    void *veh = AddVectoredExceptionHandler(1, bad_veh);
    CHECK(pages && ro && veh);
    CHECK(VirtualProtect(na, 0x2000, PAGE_NOACCESS, &o) && VirtualProtect(ro, 0x3000, PAGE_READONLY, &o));
    for (int i = 0; i < 600; i++) { s[i] = L'a'; sp[i] = 5; }
    for (int tt = 0; tt < 2; tt++) for (int count = 16; count <= 600; count += 584) {   /* one the shared path takes and a longer one */
        Dib d = dib_new(32, TRUE);
        HDC dc = d.dc;
        HFONT f = CreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, OUT_TT_ONLY_PRECIS, 0, 0, 0, L"Arial");
        HGDIOBJ old = tt ? SelectObject(dc, f) : NULL;
        SIZE sz, want = { 0 };
        INT fit;
        int n = count, k = -1;
        BOOL user_mode = tt && sizeof(void *) == 8;   /* 64-bit Windows measures a TrueType font without a system call */
        for (int round = 0; round < 2; round++) for (k = NUL; k <= READONLY_; k++) {
#define P(half) (k == NUL ? NULL : k == NOACCESS_ ? (void *)na : k == TAIL ? (void *)(na - (half)) : (void *)ro)
            int unreadable = k == NOACCESS_ || k == TAIL;
            memset(pages, 0, 0x1000);
            /* strings */
            ANSWER(k == NUL ? 0 : unreadable ? AV : 1, k == NUL ? ERROR_INVALID_PARAMETER : 0, TextOutW(dc, 1, 1, P(8), n));
            ANSWER(k == NUL ? 0 : unreadable ? AV : 1, k == NUL ? ERROR_INVALID_PARAMETER : 0, TextOutA(dc, 1, 1, P(8), n));
            ANSWER(k == NUL ? 0 : unreadable ? AV : 1, k == NUL ? KEPT : 0, ExtTextOutW(dc, 1, 1, 0, NULL, P(8), n, NULL));
            ANSWER(k == READONLY_ ? 1 : AV, user_mode ? KEPT : 0, GetTextExtentPoint32W(dc, P(8), n, &sz));
            ANSWER(k == READONLY_ ? 1 : AV, user_mode ? KEPT : 0, GetTextExtentPointW(dc, P(8), n, &sz));
            sz.cx = -1; fit = -1;
            ANSWER(unreadable ? AV : 1, k == NUL ? KEPT : 0, GetTextExtentExPointW(dc, P(8), n, 100, &fit, dx, &sz));
            CHECK(unreadable ? sz.cx == -1 && fit == -1 : sz.cx != -1 && fit != -1);   /* size_set, fit_set */
            /* spacing (a spacing array that ends early is an access violation that kills the process there) and rectangle */
            ANSWER(k == NOACCESS_ ? 0 : k == TAIL ? AV : 1, 0, ExtTextOutW(dc, 1, 1, 0, NULL, s, n, P(4)));
            ANSWER(!unreadable, 0, ExtTextOutW(dc, 1, 1, ETO_OPAQUE | ETO_CLIPPED, P(8), s, n, NULL));
            /* outputs */
            if (user_mode) ANSWER(k == TAIL ? 1 : AV, KEPT, GetTextExtentPoint32W(dc, s, n, P(8)));
            else ANSWER(k == TAIL, k == NUL ? KEPT : 0, GetTextExtentPoint32W(dc, s, n, P(8)));
            sz.cx = -1; fit = -1;
            ANSWER(k == NUL || k == TAIL, 0, GetTextExtentExPointW(dc, s, n, 100, P(4), dx, &sz));
            CHECK(sz.cx != -1);
            sz.cx = -1;
            ANSWER(k == NUL, 0, GetTextExtentExPointW(dc, s, n, 100, &fit, P(4), &sz));
            CHECK(sz.cx != -1 && fit != -1);
            fit = -1;
            ANSWER(k == TAIL, k == NUL ? KEPT : 0, GetTextExtentExPointW(dc, s, n, 100, &fit, dx, P(8)));
            CHECK((fit != -1) == (k == TAIL));
            ANSWER(0, KEPT, GetFontUnicodeRanges(dc, k == NUL ? ro : P(8)));
            if (k != NUL) ANSWER(0, KEPT, GetKerningPairsW(dc, 500, P(8)));
            for (int glyphs = 4; glyphs <= n; glyphs += n - 4) {   /* recorded with the default font and 4 */
                ANSWER(k == READONLY_, KEPT, GetTextExtentPointI(dc, P(4), glyphs, &sz));
                if (k != TAIL && k != READONLY_) ANSWER(0, KEPT, GetTextExtentPointI(dc, (WORD *)s, glyphs, P(8)));
            }
            ANSWER(0, KEPT, GetTextExtentPointI(dc, (WORD *)s, -1, &sz));
            /* GDI goes on */
            CHECK(ExtTextOutW(dc, 1, 1, 0, NULL, s, n, sp) && GetTextExtentPoint32W(dc, s, n, &sz) && sz.cx > 0);
            CHECK(!want.cx || (sz.cx == want.cx && sz.cy == want.cy));
            want = sz;
        }
        if (tt) SelectObject(dc, old);
        CHECK(DeleteObject(f));
        dib_free(&d);
    }
    RemoveVectoredExceptionHandler(veh);
    CHECK(VirtualFree(pages, 0, MEM_RELEASE) && VirtualFree(ro, 0, MEM_RELEASE));
}

/* Memory of the program's own as a bitmap's pixels (D3DKMTCreateDCFromMemory), protected in part. Not recorded on Windows:
 * text that stays off those pages is drawn (bug: a whole em around it had to be writable), text that reaches them is not. */
typedef struct { void *mem; UINT format, w, h, pitch; HDC device, pad; HDC dc; HANDLE bmp; } KmtDc;   /* pad: pColorTable */
static KmtDc kmt_new(void *mem, int w, int h, int bpp)
{
    LONG (WINAPI *create)(KmtDc *) = (void *)GetProcAddress(GetModuleHandleW(L"gdi32.dll"), "D3DKMTCreateDCFromMemory");
    HDC screen = CreateCompatibleDC(NULL);
    KmtDc k = { mem, bpp == 24 ? 20 : 22, (UINT)w, (UINT)h, (UINT)(w * bpp / 8), screen, NULL, NULL, NULL };
    CHECK(create && create(&k) == 0 && k.dc && DeleteDC(screen));
    return k;
}
static void kmt_free(KmtDc *k)
{
    struct { HDC dc; HANDLE bmp; } d = { k->dc, k->bmp };
    LONG (WINAPI *destroy)(void *) = (void *)GetProcAddress(GetModuleHandleW(L"gdi32.dll"), "D3DKMTDestroyDCFromMemory");
    CHECK(destroy && destroy(&d) == 0);
}
#define PW 1024
#define PH 64
static BOOL draw_part(HDC dc, int k)
{
    BOOL ok = TRUE;
    SetBkMode(dc, k & 1 ? OPAQUE : TRANSPARENT);
    switch (k / 2) {
    case 0: ok = ExtTextOutW(dc, 4, 20, 0, NULL, texts[1], 19, NULL); break;
    case 1: ok = ExtTextOutW(dc, 4, 20, ETO_OPAQUE, &(RECT){ 0, 17, 300, 47 }, texts[1], 19, NULL); break;
    case 2:   /* the glyphs reach the protected rows, the clip rectangle keeps them off */
        for (int y = 6; y < 50; y += 36) ok = ExtTextOutW(dc, 4, y, ETO_CLIPPED, &(RECT){ 0, 16, 300, 48 }, texts[1], 19, NULL) && ok;
        break;
    case 3: {   /* and so does a clip region, for an opaque rectangle too */
        HRGN g = CreateRectRgn(0, 16, 300, 48);
        SelectClipRgn(dc, g); DeleteObject(g);
        for (int y = 6; y < 50; y += 36) ok = ExtTextOutW(dc, 4, y, ETO_OPAQUE, &(RECT){ 0, y - 6, 200, y + 14 }, texts[1], 19, NULL) && ok;
        SelectClipRgn(dc, NULL);
        break; }
    }
    return ok;
}
static void test_partly_protected(void)
{
    static const DWORD prots[] = { PAGE_READONLY, PAGE_NOACCESS };
    for (int form = 0; form < 4; form++) {   /* 32 and 24 bpp; each also with an underlined font */
        int bpp = form & 1 ? 24 : 32, pitch = PW * bpp / 8;
        size_t bytes = (size_t)pitch * PH;
        BYTE *px = VirtualAlloc(NULL, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), *want = malloc(bytes);
        DWORD o;
        KmtDc m = kmt_new(px, PW, PH, bpp);
        HDC dc = m.dc;
        HFONT f = CreateFontW(-18, 0, 0, 0, FW_NORMAL, FALSE, form >= 2, FALSE, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial");
        HGDIOBJ oldf = SelectObject(dc, f);
        SetTextColor(dc, RGB(255, 200, 90)); SetBkColor(dc, RGB(10, 60, 120));
        for (int k = 0; k < 8; k++) {
            memset(px, 0, bytes);
            CHECK(draw_part(dc, k));
            memcpy(want, px, bytes);
            int lit = 0;
            for (size_t i = 0; i < bytes; i++) lit += want[i] != 0;
            CHECK(lit > 0);
            for (int p = 0; p < 2; p++) {
                memset(px, 0, bytes);
                CHECK(VirtualProtect(px, (size_t)pitch * 16, prots[p], &o));
                BOOL ok = draw_part(dc, k);
                CHECK(VirtualProtect(px, (size_t)pitch * 16, PAGE_READWRITE, &o));
                CHECK(ok && !memcmp(px, want, bytes));
                /* reaching the protected rows */
                memset(px, 0, bytes);
                CHECK(VirtualProtect(px, (size_t)pitch * 16, prots[p], &o));
                ok = ExtTextOutW(dc, 4, 6, 0, NULL, texts[1], 19, NULL);
                CHECK(VirtualProtect(px, (size_t)pitch * 16, PAGE_READWRITE, &o));
                lit = 0;
                for (size_t i = 0; i < bytes; i++) lit += px[i] != 0;
                CHECK(!ok && !lit);
            }
        }
        SelectObject(dc, oldf);
        CHECK(DeleteObject(f)); kmt_free(&m); CHECK(VirtualFree(px, 0, MEM_RELEASE));
        free(want);
    }
    /* rows of two pages with the right one protected: text on the left one */
    DWORD *px = VirtualAlloc(NULL, 2 * PW * PH * 4, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), o;
    KmtDc m = kmt_new(px, 2 * PW, PH, 32);
    HDC dc = m.dc;
    HFONT f = new_font(-18, L"Arial"), oldf = SelectObject(dc, f);
    SetTextColor(dc, RGB(255, 255, 255));
    for (int y = 0; y < PH; y++) CHECK(VirtualProtect(px + (2 * y + 1) * PW, 4096, PAGE_READONLY, &o));
    int lit = 0;
    CHECK(TextOutW(dc, 4, 20, texts[1], 19));
    for (int i = 0; i < 2 * PW * PH; i++) lit += (px[i] & 0xFFFFFF) != 0;
    CHECK(lit > 0 && !TextOutW(dc, PW - 20, 20, texts[1], 19));
    for (int i = 0; i < 2 * PW * PH; i++) lit -= (px[i] & 0xFFFFFF) != 0;
    CHECK(!lit);
    for (int y = 0; y < PH; y++) CHECK(VirtualProtect(px + (2 * y + 1) * PW, 4096, PAGE_READWRITE, &o));
    SelectObject(dc, oldf);
    CHECK(DeleteObject(f)); kmt_free(&m); CHECK(VirtualFree(px, 0, MEM_RELEASE));
}
/* Spacings whose sum leaves 32 bits (bug: what the call checks and converts was summed in 64 bits and the glyphs' places in
 * 32: one landed beside it, on a protected page under the GDI lock, or was lost at some depths only). Where Windows puts
 * that glyph is not recorded: the same picture at every depth, and GDI goes on. */
static void test_wrapped_spacing(void)
{
    enum { SW = 2 * PW, SH = 256 };
    static DWORD pic[3][SW * SH];
    HFONT f = new_font(-100, L"Arial");
    for (int pdy = 0; pdy < 2; pdy++) {
        int x = SW - 20, lit = 0, dx[3] = { 0x7FFFFFFF, (int)(0x80000001u - (UINT)x), 10 }, dxy[6] = { dx[0], 0, dx[1], -1, dx[2], 0 };
        for (int k = 0; k < 3; k++) {   /* a 32 and a 24 bpp DIB, and the program's memory with each row's left page protected */
            BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), SW, -SH, 1, k == 1 ? 24 : 32, BI_RGB } };
            BYTE *px = k == 2 ? VirtualAlloc(NULL, SW * SH * 4, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) : NULL;
            KmtDc m = { 0 };
            if (k == 2) m = kmt_new(px, SW, SH, 32);
            HDC dc = k == 2 ? m.dc : CreateCompatibleDC(NULL);
            HBITMAP bmp = k == 2 ? NULL : CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
            HGDIOBJ oldb = bmp ? SelectObject(dc, bmp) : NULL, oldf = SelectObject(dc, f);
            DWORD o;
            SetTextColor(dc, RGB(255, 255, 255)); SetBkMode(dc, TRANSPARENT);
            for (int y = 0; k == 2 && y < SH; y++) CHECK(VirtualProtect(px + y * SW * 4, 4096, PAGE_READONLY, &o));
            CHECK(ExtTextOutW(dc, x, 0, pdy ? ETO_PDY : 0, NULL, L"..M", 3, pdy ? dxy : dx));
            for (int y = 0; k == 2 && y < SH; y++) CHECK(VirtualProtect(px + y * SW * 4, 4096, PAGE_READWRITE, &o) && o == PAGE_READONLY);
            for (int i = 0; i < SW * SH; i++) { memset(&pic[k][i], 0, 4); memcpy(&pic[k][i], px + i * (k == 1 ? 3 : 4), 3); lit += pic[k][i] != 0; }
            CHECK(!memcmp(pic[k], pic[0], sizeof pic[0]));
            memset(px, 0, SW * SH * 3);
            CHECK(TextOutW(dc, 0, 0, L"M", 1) && GetPixel(dc, 15, 50) != 0);
            SelectObject(dc, oldf);
            if (k == 2) { kmt_free(&m); CHECK(VirtualFree(px, 0, MEM_RELEASE)); }
            else { SelectObject(dc, oldb); CHECK(DeleteObject(bmp) && DeleteDC(dc)); }
        }
        CHECK(lit > 0);   /* the first dot */
    }
    CHECK(DeleteObject(f));
}
/* GetCharacterPlacement's count of places (bug: with 0 the A form's buffer held one character and all of them were written;
 * the W form took a count from 2^31 on as negative and placed nothing) */
static void test_placement_count(void)
{
    static WCHAR w[4000], out[4000];
    static char a[4000];
    Dib d = dib_new(32, TRUE);
    for (int i = 0; i < 4000; i++) { w[i] = L'a'; a[i] = 'a'; }
    GCP_RESULTSW rw = { sizeof rw };
    rw.lpOutString = out; rw.nGlyphs = 0xFFFFFFFF;
    CHECK(GetCharacterPlacementW(d.dc, w, 4000, 0, &rw, 0) && rw.nGlyphs == 4000 && !memcmp(out, w, sizeof w));
    for (int i = 0; i < 20; i++) {
        char small[16];
        memset(small, 0x5A, sizeof small);
        GCP_RESULTSA ra = { sizeof ra };
        ra.lpOutString = small;
        ra.nMaxFit = 77;
        SetLastError(0);
        /* Win11 26100 (sweep312): GetCharacterPlacementA with nGlyphs 0 returns 0, GLE 87, nothing written */
        CHECK(!GetCharacterPlacementA(d.dc, a, 4000, 0, &ra, 0) && GetLastError() == ERROR_INVALID_PARAMETER &&
              ra.nGlyphs == 0 && ra.nMaxFit == 77 && small[0] == 0x5A && small[15] == 0x5A);
    }
    dib_free(&d);
}
/* A glyph reaching more than an em from the pen (bug: a bitmap that is not 32 bpp lost what lay beyond): the same picture */
static void test_far_glyphs(void)
{
    static BYTE rgb[2][H][W][3];
    for (int k = 0; k < 2; k++) {
        Dib d = dib_new(k ? 24 : 32, TRUE);
        HFONT f = CreateFontW(-18, 60, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial");
        HGDIOBJ old = SelectObject(d.dc, f);
        int dx[2] = { 30, 0 }, far_px = 0;
        SetBkMode(d.dc, TRANSPARENT);
        CHECK(ExtTextOutW(d.dc, 12, 20, 0, NULL, L"IW", 2, dx) && GdiFlush());
        for (int y = 0; y < H; y++) for (int x = 0; x < W; x++) {
            memcpy(rgb[k][y][x], (BYTE *)d.px + (y * W + x) * (k ? 3 : 4), 3);
            if (x > 12 + 30 + 18 + 1) far_px += (rgb[k][y][x][0] | rgb[k][y][x][1] | rgb[k][y][x][2]) != 0;
        }
        CHECK(far_px > 0);
        SelectObject(d.dc, old); CHECK(DeleteObject(f));
        dib_free(&d);
    }
    CHECK(!memcmp(rgb[0], rgb[1], sizeof rgb[0]));
}

/* What SetBoundsRect collects is the text's cells at any depth, for transparent text and blanks too (bug: only the glyphs'
 * boxes, and a blank counted as the whole bitmap). sweep112_win26100_x64.tsv and _x86.tsv, rows
 * q1440.text.GetBoundsRect.{16,24,32}.{default_font,truetype}.{transparent,opaque}.{empty,space,A,A_space,Wave}:
 * empty 1 0,0,0,0; default font 10,20 to 10+extent; Arial a pixel wider on both sides, and an A up to two (8..23 for an
 * extent of 11; its glyph there is wider than the cell, ours need not be). */
static void test_text_bounds(void)
{
    static const WCHAR *const what[] = { L"", L" ", L"A", L"A ", L"Wave" };
    for (int bpp = 16; bpp <= 32; bpp += 8) for (int tt = 0; tt < 2; tt++) for (int mode = TRANSPARENT; mode <= OPAQUE; mode++) for (int t = 0; t < 5; t++) {
        Dib d = dib_new(bpp, TRUE);
        HFONT f = CreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, OUT_TT_ONLY_PRECIS, 0, 0, 0, L"Arial");
        HGDIOBJ old = tt ? SelectObject(d.dc, f) : NULL;
        RECT b = { -7, -7, -7, -7 };
        SIZE sz;
        int n = lstrlenW(what[t]);
        SetBkMode(d.dc, mode);
        SetBoundsRect(d.dc, NULL, DCB_ENABLE | DCB_RESET);
        CHECK(TextOutW(d.dc, 10, 20, what[t], n) == 1 && GetTextExtentPoint32W(d.dc, what[t], n, &sz));
        CHECK(GetBoundsRect(d.dc, NULL, 0) == 0);
        SetLastError(SEED);
        CHECK(GetBoundsRect(d.dc, &b, 0) == (t ? DCB_SET : DCB_RESET) && GetLastError() == SEED);
        if (!t) CHECK(!b.left && !b.top && !b.right && !b.bottom);
        else {
            CHECK(b.top == 20 && b.bottom == 20 + sz.cy);
            CHECK(b.left == 10 - tt || (tt && what[t][0] == L'A' && b.left == 8));
            CHECK(b.right == 10 + sz.cx + tt || (tt && t == 2 && b.right == 10 + sz.cx + 2));
        }
        if (tt) SelectObject(d.dc, old);
        CHECK(DeleteObject(f));
        dib_free(&d);
    }
    for (int line = 0; line < 3; line++) for (int t = 0; t < 3; t++) {   /* underlined and struck out: the same at every depth */
        static const WCHAR *const text[] = { L"a.x", L" ", L"" };
        RECT b[3];
        for (int k = 0; k < 3; k++) {
            Dib d = dib_new(32 - 8 * k, TRUE);
            HFONT f = CreateFontW(-18, 0, 0, 0, FW_NORMAL, FALSE, line == 1, line == 2, DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial");
            HGDIOBJ old = SelectObject(d.dc, f);
            SetBkMode(d.dc, TRANSPARENT);
            SetBoundsRect(d.dc, NULL, DCB_ENABLE | DCB_RESET);
            CHECK(ExtTextOutW(d.dc, 40, 20, 0, NULL, text[t], (UINT)lstrlenW(text[t]), NULL));
            memset(&b[k], 0, sizeof b[k]);
            CHECK(GetBoundsRect(d.dc, &b[k], 0) == (t < 2 ? DCB_SET : DCB_RESET) && !memcmp(&b[k], &b[0], sizeof b[k]));
            CHECK(b[k].right - b[k].left < 60 && b[k].bottom - b[k].top < 40);
            SelectObject(d.dc, old); CHECK(DeleteObject(f));
            dib_free(&d);
        }
    }
}

/* The program's string and spacing go away while the call rasterizes glyphs it had not cached, which gives the GDI lock
 * back (bug: they were read again after it, and the fault ended the process). The call works on its copy. */
typedef struct { WCHAR *s; HANDLE begun; DWORD delay; } Unmap;
static DWORD WINAPI unmap_thread(void *p)
{
    Unmap *u = p;
    WaitForSingleObject(u->begun, INFINITE);
    Sleep(u->delay);
    CHECK(VirtualFree(u->s, 8192, MEM_DECOMMIT));   /* still reserved: nothing else can move in and hide the fault */
    return 0;
}
static void test_unmapped_text(void)
{
    static WCHAR s[600];
    static int dx[600];
    for (int i = 0; i < 600; i++) { int c = i % 188; s[i] = (WCHAR)(c < 94 ? 0x21 + c : 0xA1 + c - 94); dx[i] = i % 7; }
    Dib d = dib_new(32, TRUE);
    for (int k = 0; k < 4; k++) {   /* extents and drawing, of a string the stack holds and of a longer one */
        int n = k & 1 ? 600 : 188;
        HFONT f = new_font(-400 - 8 * k, L"Arial"), old = SelectObject(d.dc, f);   /* sizes nothing has cached */
        Unmap u = { VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), CreateEventW(NULL, FALSE, FALSE, NULL), 12 };
        int *udx = (int *)(u.s + 2048);
        SIZE got = { 0 }, want = { 0 };
        BOOL ok;
        memcpy(u.s, s, sizeof s); memcpy(udx, dx, sizeof dx);
        HANDLE th = CreateThread(NULL, 0, unmap_thread, &u, 0, NULL);
        SetEvent(u.begun);
        if (k < 2) ok = GetTextExtentPoint32W(d.dc, u.s, n, &got);
        else ok = ExtTextOutW(d.dc, 0, 0, 0, NULL, u.s, (UINT)n, udx);
        CHECK(WaitForSingleObject(th, 60000) == WAIT_OBJECT_0);
        CloseHandle(th); CloseHandle(u.begun);
        CHECK(VirtualFree(u.s, 0, MEM_RELEASE));
        CHECK(GetTextExtentPoint32W(d.dc, s, n, &want) && want.cx > 0);
        if (k < 2 && ok) CHECK(got.cx == want.cx && got.cy == want.cy);   /* !ok: gone before the call read it */
        SelectObject(d.dc, old); CHECK(DeleteObject(f));
    }
    dib_free(&d);
}

/* While one thread keeps the GDI lock (a very long string), the others' calls sleep (bug: they spun until it was done) */
static volatile LONG wait_stop, wait_ops[6];
static ULONGLONG cycles(HANDLE th) { ULONG64 c = 0; CHECK(QueryThreadCycleTime(th, &c)); return c; }
static DWORD WINAPI waiting_thread(void *p)
{
    int k = (int)(INT_PTR)p;
    Dib d = dib_new(32, TRUE), e = dib_new(32, TRUE);
    HFONT f = new_font(-18, L"Arial"), old = SelectObject(d.dc, f);
    SIZE sz;
    while (!wait_stop) {
        switch (k) {
        case 0: CHECK(GetTextExtentPoint32W(d.dc, texts[0], 19, &sz) && sz.cx > 0); break;
        case 1: CHECK(ExtTextOutW(d.dc, 4, 4, 0, NULL, texts[0], 19, NULL)); break;
        case 2: CHECK(BitBlt(d.dc, 0, 0, W, H, e.dc, 0, 0, SRCCOPY)); break;
        case 3: { HDC dc = CreateCompatibleDC(NULL); CHECK(dc != NULL); CHECK(DeleteDC(dc)); break; }
        case 4: CHECK(SelectObject(e.dc, e.old) == e.bmp && SelectObject(e.dc, e.bmp) == e.old); break;
        case 5: { TEXTMETRICW tm; CHECK(GetTextMetricsW(d.dc, &tm) && tm.tmHeight > 0); break; }
        }
        InterlockedIncrement(&wait_ops[k]);
        Sleep(1);
    }
    SelectObject(d.dc, old); CHECK(DeleteObject(f));
    dib_free(&d); dib_free(&e);
    return 0;
}
static void test_waiting_cpu(void)
{
    enum { LEN = 16 * 1024 * 1024 };
    WCHAR *s = VirtualAlloc(NULL, LEN * sizeof *s, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = new_font(-18, L"Arial"), old = SelectObject(dc, f);
    HANDLE th[6];
    SIZE sz;
    CHECK(s != NULL);
    for (int i = 0; i < LEN; i++) s[i] = (WCHAR)('a' + i % 26);
    /* as long a string as takes about 400 ms */
    int n = 1024 * 1024;
    ULONGLONG t0 = GetTickCount64();
    CHECK(GetTextExtentPoint32W(dc, s, n, &sz));
    ULONGLONG ms = GetTickCount64() - t0;
    n = (int)min((ULONGLONG)LEN, (ULONGLONG)n * 400 / (ms ? ms : 1));
    for (int i = 0; i < 6; i++) CHECK((th[i] = CreateThread(NULL, 0, waiting_thread, (void *)(INT_PTR)i, 0, NULL)) != NULL);
    for (int i = 0; i < 6; i++) while (wait_ops[i] < 3) Sleep(1);
    /* cycles, not GetThreadTimes' ticks: on a busy machine a thread that spins with a yield gets little of the CPU */
    ULONGLONG cpu = 0, held = 0, tsc = 0;
    for (int i = 0; i < 6; i++) cpu -= cycles(th[i]);
    for (int k = 0; k < 8 && held < 300; k++) {   /* one call, or a few on a fast machine */
        t0 = GetTickCount64(); tsc -= __builtin_ia32_rdtsc();
        CHECK(GetTextExtentPoint32W(dc, s, n, &sz));
        held += GetTickCount64() - t0; tsc += __builtin_ia32_rdtsc();
    }
    for (int i = 0; i < 6; i++) cpu += cycles(th[i]);
    wait_stop = 1;
    CHECK(WaitForMultipleObjects(6, th, TRUE, 60000) == WAIT_OBJECT_0);
    for (int i = 0; i < 6; i++) CloseHandle(th[i]);
    printf("GDI lock held %lu ms, six waiting threads used %.2f%% of a CPU\n", (unsigned long)held, 100.0 * (double)cpu / (double)tsc);
    CHECK(held >= 100 && cpu < tsc / 20);
    SelectObject(dc, old); CHECK(DeleteObject(f)); CHECK(DeleteDC(dc)); CHECK(VirtualFree(s, 0, MEM_RELEASE));
}

/* The other way round: a call that needs the lock for itself sleeps until the calls on the shared lock have ended (bug: it
 * yielded in a loop). Its CPU time, and on a busy machine its context switches, stay small. */
#define BIG 1000
static volatile LONG long_stop, long_draws;
static DWORD WINAPI long_draw_thread(void *p)   /* many large glyphs on one spot: a long time for one call */
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), BIG, -BIG, 1, 32, BI_RGB } };
    static const int dx[256];
    WCHAR s[256];
    void *px;
    (void)p;
    for (int i = 0; i < 256; i++) s[i] = L'M';
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &px, NULL, 0);
    HFONT f = new_font(-BIG, L"Arial");
    HGDIOBJ oldb = SelectObject(dc, bmp), oldf = SelectObject(dc, f);
    SetBkMode(dc, TRANSPARENT);
    while (!long_stop) { CHECK(ExtTextOutW(dc, 0, 0, 0, NULL, s, 256, dx)); InterlockedIncrement(&long_draws); }
    SelectObject(dc, oldf); SelectObject(dc, oldb);
    CHECK(DeleteObject(f)); CHECK(DeleteObject(bmp)); CHECK(DeleteDC(dc));
    return 0;
}
static DWORD WINAPI long_blit_thread(void *p)   /* a copy of 128 MB, of a section to itself */
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 8192, -4096, 1, 32, BI_RGB } };
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8192u * 4096 * 4, NULL);
    HDC dc[2]; HBITMAP bmp[2]; HGDIOBJ old[2]; void *px;
    (void)p;
    for (int i = 0; i < 2; i++) {
        dc[i] = CreateCompatibleDC(NULL);
        CHECK((bmp[i] = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &px, sec, 0)) != NULL);
        old[i] = SelectObject(dc[i], bmp[i]);
    }
    while (!long_stop) { CHECK(BitBlt(dc[0], 0, 0, 8192, 4096, dc[1], 0, 0, SRCCOPY)); InterlockedIncrement(&long_draws); }
    for (int i = 0; i < 2; i++) { SelectObject(dc[i], old[i]); CHECK(DeleteObject(bmp[i])); CHECK(DeleteDC(dc[i])); }
    CHECK(CloseHandle(sec));
    return 0;
}
static long switches(void)   /* of this thread: voluntary and not */
{
    char b[4096];
    DWORD n = 0;
    HANDLE h = CreateFileW(L"Z:\\proc\\thread-self\\status", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && ReadFile(h, b, sizeof b - 1, &n, NULL));
    CloseHandle(h);
    b[n] = 0;
    const char *v = strstr(b, "\nvoluntary_ctxt_switches:"), *i = strstr(b, "\nnonvoluntary_ctxt_switches:");
    CHECK(v && i);
    return v && i ? atol(v + 26) + atol(i + 29) : 0;
}
static void test_waiting_for_readers(LPTHREAD_START_ROUTINE reader)
{
    long_stop = long_draws = 0;
    Dib d = dib_new(32, TRUE);
    HANDLE th = CreateThread(NULL, 0, reader, NULL, 0, NULL);
    CHECK(th != NULL);
    while (long_draws < 2) Sleep(1);
    ULONGLONG tsc = 0, cpu = 0;
    long sw = 0, ops = 0;
    for (ULONGLONG t0 = GetTickCount64(); ops < 4 || GetTickCount64() - t0 < 300; ops++) {
        Sleep(1);   /* into the middle of a call */
        long s0 = switches();
        ULONGLONG c0 = cycles(GetCurrentThread()), t = __builtin_ia32_rdtsc();
        CHECK(SetPixel(d.dc, 1, 1, RGB(1, 2, 3)) == RGB(1, 2, 3));
        tsc += __builtin_ia32_rdtsc() - t; cpu += cycles(GetCurrentThread()) - c0; sw += switches() - s0;
    }
    long_stop = 1;
    CHECK(WaitForSingleObject(th, 60000) == WAIT_OBJECT_0);
    CloseHandle(th);
    printf("%ld calls waited for %ld long %s with %.2f%% of a CPU, %ld context switches\n", ops, (long)long_draws, reader == long_blit_thread ? "blits" : "draws", 100.0 * (double)cpu / (double)tsc, sw);
    CHECK(cpu < tsc / 20 && sw < 8 * ops);
    dib_free(&d);
}

/* Two threads paint, one with 2 us between its calls and one without, another makes a call per ms (bug: the lock was taken again before the
 * woken thread ran, over and over: hundreds of fills went first). Counted in fills, not in time: a busy machine slows both.
 * What one wake-up costs on this machine at this moment, in fills, is measured beside it, with an event a painter sets. */
static volatile LONG paint_stop, fills, wake_me;
static HANDLE wake_ev;
static DWORD WINAPI painter_thread(void *p)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 400, -300, 1, 32, BI_RGB } };
    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f);
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &(void *){ NULL }, NULL, 0);
    HGDIOBJ old = SelectObject(dc, bmp);
    HBRUSH br = CreateSolidBrush(RGB(9, 8, 7));
    while (!paint_stop) {
        CHECK(FillRect(dc, &(RECT){ 0, 0, 400, 300 }, br));
        InterlockedIncrement(&fills);
        if (wake_me && InterlockedExchange(&wake_me, 0)) SetEvent(wake_ev);
        QueryPerformanceCounter(&a);
        do QueryPerformanceCounter(&b); while (!p && b.QuadPart - a.QuadPart < f.QuadPart / 500000);
    }
    SelectObject(dc, old); CHECK(DeleteObject(bmp)); CHECK(DeleteObject(br)); CHECK(DeleteDC(dc));
    return 0;
}
static int cmp_long(const void *a, const void *b) { return *(const LONG *)a < *(const LONG *)b ? -1 : *(const LONG *)a > *(const LONG *)b; }
static void test_overtaking(int op)   /* 0 BitBlt and 1 text: the shared lock, 2 SetPixel: the exclusive one */
{
    enum { CALLS = 200 };
    static const char *const what[] = { "BitBlt", "ExtTextOut", "SetPixel" };
    LONG over[CALLS], wake[CALLS];
    Dib d = dib_new(32, TRUE), e = dib_new(32, TRUE);
    HFONT f = new_font(-18, L"Arial"), old = SelectObject(d.dc, f);
    double ms[2];
    LARGE_INTEGER fr, a, b;
    HANDLE th[2];
    QueryPerformanceFrequency(&fr);
    CHECK((wake_ev = CreateEventW(NULL, FALSE, FALSE, NULL)) != NULL);
    for (int painted = 0; painted < 2; painted++) {
        if (painted) {
            paint_stop = fills = 0;
            for (int i = 0; i < 2; i++) CHECK((th[i] = CreateThread(NULL, 0, painter_thread, (void *)(INT_PTR)i, 0, NULL)) != NULL);
            while (fills < 10) Sleep(1);
        }
        LONGLONG in_calls = 0;
        for (int i = 0; i < CALLS; i++) {
            Sleep(1);
            LONG n = fills;
            if (painted) { wake_me = 1; CHECK(WaitForSingleObject(wake_ev, 60000) == WAIT_OBJECT_0); wake[i] = fills - n; Sleep(1); n = fills; }
            QueryPerformanceCounter(&a);
            if (op == 0) CHECK(BitBlt(d.dc, 0, 0, W, H, e.dc, 0, 0, SRCCOPY));
            if (op == 1) CHECK(ExtTextOutW(d.dc, 4, 4, 0, NULL, texts[0], 19, NULL));
            if (op == 2) CHECK(SetPixel(d.dc, 1, 1, RGB(1, 2, 3)) == RGB(1, 2, 3));
            QueryPerformanceCounter(&b);
            over[i] = fills - n;
            in_calls += b.QuadPart - a.QuadPart;
        }
        ms[painted] = 1e3 * (double)in_calls / (double)fr.QuadPart / CALLS;
    }
    paint_stop = 1;
    CHECK(WaitForMultipleObjects(2, th, TRUE, 60000) == WAIT_OBJECT_0);
    CloseHandle(th[0]); CloseHandle(th[1]); CloseHandle(wake_ev);
    qsort(over, CALLS, sizeof *over, cmp_long); qsort(wake, CALLS, sizeof *wake, cmp_long);
    LONG sum = 0, wakes = 0;   /* not a percentile: the calls that had to sleep can be a tenth of them or a third, by the machine's mood */
    for (int i = 0; i < CALLS; i++) { sum += over[i]; wakes += wake[i]; }
    printf("%s next to two painters: %.3f ms a call (%.3f alone), fills that went first: %ld, p50 %ld p90 %ld max %ld, for a wake-up %ld, p50 %ld p90 %ld max %ld\n",
           what[op], ms[1], ms[0], sum, over[CALLS / 2], over[CALLS * 9 / 10], over[CALLS - 1], wakes, wake[CALLS / 2], wake[CALLS * 9 / 10], wake[CALLS - 1]);
    CHECK(sum < 2 * wakes + 10 * CALLS);
    CHECK(over[CALLS / 2] < 2 * wake[CALLS / 2] + 10);
    SelectObject(d.dc, old); CHECK(DeleteObject(f));
    dib_free(&d); dib_free(&e);
}

/* Threads that the painter overtook are let in first: one that is suspended or terminated on the way must not keep the
 * painter waiting for it */
static DWORD WINAPI overtaken_thread(void *p)
{
    Dib d = dib_new(32, TRUE), e = dib_new(32, TRUE);
    for (;;) {
        if ((INT_PTR)p & 1) SetPixel(d.dc, 1, 1, RGB(1, 2, 3));
        else BitBlt(d.dc, 0, 0, W, H, e.dc, 0, 0, SRCCOPY);
    }
    return 0;
}
static void painter_goes_on(void)
{
    LONG n = fills;
    ULONGLONG t0 = GetTickCount64();
    while (fills - n < 3 && GetTickCount64() - t0 < 20000) Sleep(0);
    CHECK(fills - n >= 3);
}
static void test_overtaken_stopped(void)
{
    HANDLE th[4], pt;
    paint_stop = fills = 0;
    CHECK((pt = CreateThread(NULL, 0, painter_thread, NULL, 0, NULL)) != NULL);
    for (int i = 0; i < 4; i++) CHECK((th[i] = CreateThread(NULL, 0, overtaken_thread, (void *)(INT_PTR)i, 0, NULL)) != NULL);
    painter_goes_on();
    for (int i = 0; i < 200 && !fails; i++) {
        CHECK(SuspendThread(th[i % 4]) == 0);
        painter_goes_on();
        CHECK(ResumeThread(th[i % 4]) == 1);
    }
    for (int i = 0; i < 4; i++) {
        CHECK(TerminateThread(th[i], 7));
        painter_goes_on();
        CHECK(WaitForSingleObject(th[i], 60000) == WAIT_OBJECT_0); CloseHandle(th[i]);
    }
    paint_stop = 1;
    CHECK(WaitForSingleObject(pt, 60000) == WAIT_OBJECT_0); CloseHandle(pt);
}

/* ------------------------------------------------------------------ text next to font deletion and resources */
static HANDLE shared_font;      /* swapped and deleted under the drawing threads */
static volatile LONG stop, drawn;
static DWORD WINAPI text_thread(void *p)
{
    int tid = (int)(INT_PTR)p;
    static DWORD wants[THREADS][N_CASE][W * H];
    Dib d = dib_new(32, tid & 1);
    HFONT own = new_font(-18, L"Arial");
    HGDIOBJ old = SelectObject(d.dc, own);
    SIZE want_sz[N_TEXT], sz;
    for (int i = 0; i < N_CASE; i++) { draw_case(d.dc, &cases[i], TRUE); memcpy(wants[tid][i], d.px, W * H * 4); }
    for (int t = 0; t < N_TEXT; t++) CHECK(GetTextExtentPoint32W(d.dc, texts[t], lstrlenW(texts[t]), &want_sz[t]));
    for (int it = 0; it < 250; it++) {
        const Case *c = &cases[(it + tid) % N_CASE];
        HGDIOBJ prev = NULL;
        HFONT mine = NULL;
        if (it % 3 == 0) prev = SelectObject(d.dc, InterlockedCompareExchangePointer(&shared_font, NULL, NULL));   /* NULL: already deleted */
        else if (it % 3 == 1) {   /* a font realized and gone within one iteration, at sizes that miss the caches */
            mine = new_font(-12 - it % 29, L"Arial");
            prev = SelectObject(d.dc, mine);
            CHECK(prev && GetTextExtentPoint32W(d.dc, texts[1], lstrlenW(texts[1]), &sz) && sz.cx > 0);
            CHECK(SelectObject(d.dc, prev) == mine && DeleteObject(mine));
            prev = NULL;
        }
        draw_case(d.dc, c, FALSE);
        CHECK(!memcmp(wants[tid][(it + tid) % N_CASE], d.px, W * H * 4));
        CHECK(GetTextExtentPoint32W(d.dc, texts[c->text], lstrlenW(texts[c->text]), &sz) && sz.cx == want_sz[c->text].cx && sz.cy == want_sz[c->text].cy);
        if (prev) SelectObject(d.dc, prev);
        InterlockedIncrement(&drawn);
    }
    SelectObject(d.dc, old); CHECK(DeleteObject(own));
    dib_free(&d);
    return 0;
}
static int CALLBACK count_cb(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM l) { (void)lf; (void)tm; (void)type; ++*(int *)l; return 1; }
static int enum_count(const WCHAR *face)
{
    HDC dc = CreateCompatibleDC(NULL);
    LOGFONTW lf = { 0 };
    int n = 0;
    lf.lfCharSet = DEFAULT_CHARSET; lstrcpynW(lf.lfFaceName, face, 32);
    EnumFontFamiliesExW(dc, &lf, (FONTENUMPROCW)count_cb, (LPARAM)&n, 0);
    DeleteDC(dc);
    return n;
}
/* added: enumerated, realized, known to GDI+ by name but not in its installed list (made once); removed: gone */
static void resource_life(void)
{
    WCHAR face[32] = { 0 };
    SIZE a, u;
    GpFontFamily *f = NULL, *g = NULL;
    INT n = 0;
    CHECK(enum_count(uniq) == 0);
    CHECK(AddFontResourceExW(font_path, FR_PRIVATE, 0) == 1);
    CHECK(enum_count(uniq) > 0);
    HDC dc = CreateCompatibleDC(NULL);
    HFONT fa = new_font(-18, L"Arial"), fu = new_font(-18, uniq), old = SelectObject(dc, fa);
    CHECK(GetTextExtentPoint32W(dc, texts[0], 19, &a) && SelectObject(dc, fu) == fa && GetTextExtentPoint32W(dc, texts[0], 19, &u) && a.cx == u.cx);
    CHECK(GetTextFaceW(dc, 32, face) > 0 && !lstrcmpW(face, uniq));
    CHECK(GdipCreateFontFamilyFromName(uniq, NULL, &f) == Ok && GdipCreateFontFamilyFromName(uniq, inst, &g) == Ok && f && f == g);
    CHECK(GdipGetFamilyName(f, face, 0) == Ok && !lstrcmpW(face, uniq));
    CHECK(GdipDeleteFontFamily(f) == Ok && GdipDeleteFontFamily(g) == Ok);
    CHECK(GdipGetFontCollectionFamilyCount(inst, &n) == Ok && n == n_ref);
    CHECK(RemoveFontResourceExW(font_path, FR_PRIVATE, 0));
    CHECK(enum_count(uniq) == 0);
    CHECK(GetTextExtentPoint32W(dc, texts[0], 19, &u) && a.cx == u.cx);   /* a realized font keeps its face */
    SelectObject(dc, old); CHECK(DeleteObject(fa)); CHECK(DeleteObject(fu)); CHECK(DeleteDC(dc));
}
static DWORD WINAPI churn_thread(void *p)
{
    (void)p;
    for (int i = 0; !stop; i++) {
        HGDIOBJ old = InterlockedExchangePointer(&shared_font, new_font(-18, L"Arial"));
        CHECK(DeleteObject(old));   /* also while selected in a drawing DC */
        if (uniq[0] && i % 16 == 0) resource_life();
        Sleep(1);
    }
    return 0;
}

/* DCs and their bitmaps deleted, replaced and reselected by two threads under six that draw and measure on them */
#define VICTIMS 6
static HANDLE vic_dc[VICTIMS], vic_bmp[VICTIMS];
static HFONT vic_font;
static volatile LONG vic_stop, vic_text, vic_changes;
static HBITMAP vic_dib(int bpp)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 200, -40, 1, (WORD)bpp, BI_RGB } };
    void *p;
    return CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &p, NULL, 0);
}
static DWORD WINAPI victim_thread(void *p)
{
    unsigned r = (unsigned)(INT_PTR)p * 7919 + 1;
    while (!vic_stop) {
        r = r * 1103515245 + 12345;
        int i = (int)((r >> 16) % VICTIMS);
        if ((INT_PTR)p < 6) {   /* any of these may fail: the DC can be gone */
            HDC dc = vic_dc[i];
            SIZE sz;
            TEXTMETRICW tm;
            ExtTextOutW(dc, 3, 3, r >> 20 & ETO_OPAQUE, &(RECT){ 0, 0, 90, 30 }, texts[0], 19, NULL);
            GetTextExtentPoint32W(dc, texts[1], 19, &sz);
            GetTextMetricsW(dc, &tm);
            InterlockedIncrement(&vic_text);
            continue;
        }
        switch (r >> 24 & 3) {
        case 0: {   /* the DC, then its bitmap */
            HDC dc = CreateCompatibleDC(NULL);
            HBITMAP b = vic_dib(32);
            SelectObject(dc, vic_font); SelectObject(dc, b);
            DeleteDC(InterlockedExchangePointer(&vic_dc[i], dc));
            DeleteObject(InterlockedExchangePointer(&vic_bmp[i], b));
            break; }
        case 1: {   /* another bitmap, and the old one deleted */
            HBITMAP b = vic_dib(r >> 8 & 1 ? 32 : 24);
            HGDIOBJ was = SelectObject(vic_dc[i], b);
            if (was) { DeleteObject(InterlockedExchangePointer(&vic_bmp[i], b)); DeleteObject(was); } else DeleteObject(b);
            break; }
        case 2: DeleteObject(vic_bmp[i]); break;   /* while it is selected */
        case 3: {
            HFONT f = new_font(-10 - (int)((r >> 10) % 20), L"Arial");
            SelectObject(vic_dc[i], f); DeleteObject(f); SelectObject(vic_dc[i], vic_font);
            break; }
        }
        InterlockedIncrement(&vic_changes);
    }
    return 0;
}
static DWORD WINAPI victim_timer(void *p) { (void)p; Sleep(500); vic_stop = 1; return 0; }
static void test_dc_deletion(void)
{
    Dib d = dib_new(32, TRUE);
    static DWORD want[W * H];
    vic_font = new_font(-16, L"Arial");
    HGDIOBJ old = SelectObject(d.dc, vic_font);
    draw_case(d.dc, &cases[2], FALSE); memcpy(want, d.px, sizeof want);
    for (int i = 0; i < VICTIMS; i++) {
        vic_dc[i] = CreateCompatibleDC(NULL); vic_bmp[i] = vic_dib(32);
        CHECK(SelectObject(vic_dc[i], vic_font) && SelectObject(vic_dc[i], vic_bmp[i]));
    }
    HANDLE timer = CreateThread(NULL, 0, victim_timer, NULL, 0, NULL);
    run_threads(victim_thread);
    CHECK(WaitForSingleObject(timer, 60000) == WAIT_OBJECT_0); CloseHandle(timer);
    CHECK(vic_text > 100 && vic_changes > 100);
    for (int i = 0; i < VICTIMS; i++) { DeleteDC(vic_dc[i]); DeleteObject(vic_bmp[i]); }
    draw_case(d.dc, &cases[2], FALSE);   /* GDI and the font are as before */
    CHECK(!memcmp(want, d.px, sizeof want));
    SelectObject(d.dc, old); CHECK(DeleteObject(vic_font));
    dib_free(&d);
}

/* In a process of its own, as the list is made once: a face whose full name is "Arial" does not hide the family Arial
 * (bug: GDI+ lost it when no installed family had that name) */
static int arial_by_full_name_child(void)
{
    WCHAR family[32], path[MAX_PATH];
    DWORD size = 0;
    BYTE *data = renamed_arial(&size, family), *mine = data ? arial_by_full_name(data, &size) : NULL;
    ULONG_PTR tok = 0;
    GdiplusStartupInput in = { 1, NULL, FALSE, FALSE };
    if (!mine) return 2;
    temp_font(path, L"foofam", mine, size);
    CHECK(AddFontResourceExW(path, FR_PRIVATE, 0) == 1);
    CHECK(enum_count(L"Foo Family") > 0 && enum_count(L"Arial") > 0);
    CHECK(GdiplusStartup(&tok, &in, NULL) == Ok);
    test_installed();
    int foo = 0;
    for (int i = 0; i < n_oracle; i++) foo += !lstrcmpW(oracle[i], L"Foo Family");
    CHECK(foo == 1);
    GdiplusShutdown(tok);
    CHECK(RemoveFontResourceExW(path, FR_PRIVATE, 0) && DeleteFileW(path));
    return fails != 0;
}
static void test_arial_by_full_name(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" arial-by-full-name", exe);
    CHECK(CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "arial-by-full-name")) return arial_by_full_name_child();
    GdiplusStartupInput in = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok = 0;
    CHECK(GdiplusStartup(&tok, &in, NULL) == Ok);
    test_installed();   /* first: the list is made by the process's first enumeration */

    DWORD size = 0;
    BYTE *data = renamed_arial(&size, uniq);
    if (data) {
        temp_font(font_path, L"zqgpf", data, size);
        free(data);
        private_life();
        resource_life();
        test_arial_by_full_name();
    } else { uniq[0] = 0; printf("SKIP private fonts: Arial's file cannot be renamed\n"); }
    run_threads(gdiplus_thread);

    test_extents();
    test_pixels();
    test_protected();
    test_partly_protected();
    test_wrapped_spacing();
    test_placement_count();
    test_far_glyphs();
    test_text_bounds();
    test_bad_pointers();
    test_unmapped_text();
    test_waiting_cpu();
    test_waiting_for_readers(long_draw_thread);
    test_waiting_for_readers(long_blit_thread);
    for (int op = 0; op < 3; op++) test_overtaking(op);
    test_overtaken_stopped();
    shared_font = new_font(-18, L"Arial");
    HANDLE churn = CreateThread(NULL, 0, churn_thread, NULL, 0, NULL);
    run_threads(text_thread);
    stop = 1;
    CHECK(WaitForSingleObject(churn, 60000) == WAIT_OBJECT_0);
    CloseHandle(churn);
    CHECK(DeleteObject(shared_font) && drawn == THREADS * 250);
    test_dc_deletion();

    if (font_path[0]) DeleteFileW(font_path);
    GdiplusShutdown(tok);
    printf("families=%d renamed=%d\n", n_ref, uniq[0] != 0);
    if (fails) printf("TEST_OPT_GDIPLUS_FONT_TEXT_1440 FAILED (%ld)\n", (long)fails);
    else printf("TEST_OPT_GDIPLUS_FONT_TEXT_1440 OK\n");
    return fails != 0;
}
