/* usp10.dll (Uniscribe, src/usp10.cpp): itemization and bidi levels, shaping (HarfBuzz or the
 * cmap fallback), placement, drawing, carets and hit testing, justification, breaks, digit
 * substitution, OpenType tag queries, SCRIPT_CACHE lifetime and the ScriptString* layer.
 * Expected values follow Windows (Wine's usp10 tests, which run against Windows, as the reference).
 * Runs headless on a memory DC. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>
#include <usp10.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKHR(e, v) do { HRESULT h_ = (e); if (h_ != (HRESULT)(v)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (long)h_, (long)(v)); fails++; } } while (0)

static HDC dc;
static HFONT latin_font, uni_font;   /* uni_font: a font with Arabic and Hebrew (DejaVu Sans) */
static BOOL have_uni;

static HFONT make_font(const char *face, int height)
{
    LOGFONTA lf;
    memset(&lf, 0, sizeof lf);
    lf.lfHeight = height;
    lf.lfCharSet = DEFAULT_CHARSET;
    strcpy(lf.lfFaceName, face);
    return CreateFontIndirectA(&lf);
}

static void test_properties(void)
{
    const SCRIPT_PROPERTIES **props = NULL;
    int n = 0;
    CHECKHR(ScriptGetProperties(NULL, NULL), E_INVALIDARG);
    CHECKHR(ScriptGetProperties(NULL, &n), S_OK);
    CHECK(n > 70);
    CHECKHR(ScriptGetProperties(&props, NULL), S_OK);
    CHECK(props && props[0] && props[n - 1]);
    {
        SCRIPT_ITEM items[4]; int cnt = 0;
        static const WCHAR thai[] = { 0xe2a }, latn[] = { 'a' }, arab[] = { 0x627 };
        CHECKHR(ScriptItemize(latn, 1, 4, NULL, NULL, items, &cnt), S_OK);
        CHECK(!props[items[0].a.eScript]->fComplex && !props[items[0].a.eScript]->fNumeric);
        CHECKHR(ScriptItemize(arab, 1, 4, NULL, NULL, items, &cnt), S_OK);
        CHECK(props[items[0].a.eScript]->fComplex && props[items[0].a.eScript]->langid == LANG_ARABIC);
        CHECKHR(ScriptItemize(thai, 1, 4, NULL, NULL, items, &cnt), S_OK);
        CHECK(props[items[0].a.eScript]->fNeedsCaretInfo && props[items[0].a.eScript]->fNeedsWordBreaking);
    }
}

static void test_is_complex(void)
{
    static const WCHAR abc[] = { 'a', 'b', 'c', 0 }, heb[] = { 'a', 0x5d0, 0 }, dig[] = { '1', 0 }, lre[] = { 0x202a, '1', 0x202c, 0 };
    CHECKHR(ScriptIsComplex(NULL, 0, 0), E_INVALIDARG);
    CHECKHR(ScriptIsComplex(NULL, 1, SIC_COMPLEX), E_INVALIDARG);
    CHECKHR(ScriptIsComplex(abc, -1, SIC_COMPLEX), E_INVALIDARG);
    CHECKHR(ScriptIsComplex(abc, 0, SIC_COMPLEX), S_FALSE);
    CHECKHR(ScriptIsComplex(abc, 3, SIC_COMPLEX), S_FALSE);
    CHECKHR(ScriptIsComplex(heb, 2, SIC_COMPLEX), S_OK);
    CHECKHR(ScriptIsComplex(heb, 2, 0), S_FALSE);
    CHECKHR(ScriptIsComplex(dig, 1, SIC_ASCIIDIGIT), S_OK);
    CHECKHR(ScriptIsComplex(dig, 1, SIC_COMPLEX), S_FALSE);
    CHECKHR(ScriptIsComplex(lre, 3, SIC_COMPLEX), S_OK);
    CHECKHR(ScriptIsComplex(lre, 3, SIC_NEUTRAL), S_FALSE);
}

static void test_itemize(void)
{
    static const WCHAR test[] = { 't', 'e', 's', 't' };
    static const WCHAR mixed[] = { 'a', 'b', ' ', 0x5e9, 0x5dc, 0x5d5, ' ', 'c', 'd' };
    static const WCHAR newlines[] = { 't', 'e', 'x', 't', '\r', '\n', 't', 'e', 'x', 't' };
    static const WCHAR pair[] = { 'a', 0xd801, 0xdc00, 'b' };
    static const WCHAR digits[] = { 0x627, ' ', '1', '2' };
    SCRIPT_ITEM items[16];
    OPENTYPE_TAG tags[16];
    SCRIPT_CONTROL ctl;
    SCRIPT_STATE st;
    int n = -1;

    CHECKHR(ScriptItemize(NULL, 4, 16, NULL, NULL, items, &n), E_INVALIDARG);
    CHECKHR(ScriptItemize(test, 0, 16, NULL, NULL, items, &n), E_INVALIDARG);
    CHECKHR(ScriptItemize(test, -1, 16, NULL, NULL, items, &n), E_INVALIDARG);
    CHECKHR(ScriptItemize(test, 4, 1, NULL, NULL, items, &n), E_INVALIDARG);    /* room for the end item */
    CHECKHR(ScriptItemize(test, 4, 16, NULL, NULL, NULL, &n), E_INVALIDARG);
    /* too few items for the text: E_OUTOFMEMORY */
    CHECKHR(ScriptItemize(newlines, 10, 3, NULL, NULL, items, &n), E_OUTOFMEMORY);
    /* pcItems is optional */
    CHECKHR(ScriptItemize(test, 4, 16, NULL, NULL, items, NULL), S_OK);

    n = 0;
    memset(tags, 0xff, sizeof tags);
    CHECKHR(ScriptItemizeOpenType(test, 4, 16, NULL, NULL, items, tags, &n), S_OK);
    CHECK(n == 1 && items[0].iCharPos == 0 && items[1].iCharPos == 4);
    CHECK(!items[0].a.fRTL && !items[0].a.s.uBidiLevel && items[0].a.eScript != SCRIPT_UNDEFINED);
    CHECK(tags[0] == 0x6e74616c /* latn */);

    /* Latin, Hebrew, Latin: spaces stay with the item before them, Hebrew is RTL at level 1 */
    n = 0;
    CHECKHR(ScriptItemizeOpenType(mixed, 9, 16, NULL, NULL, items, tags, &n), S_OK);
    CHECK(n == 3);
    CHECK(items[1].iCharPos == 3 && items[1].a.fRTL && items[1].a.s.uBidiLevel == 1 && tags[1] == 0x72626568 /* hebr */);
    CHECK(items[2].iCharPos == 7 && !items[2].a.fRTL && items[3].iCharPos == 9);
    /* the same with bidi: an RTL paragraph puts the Latin runs at level 2 */
    memset(&ctl, 0, sizeof ctl); memset(&st, 0, sizeof st);
    st.uBidiLevel = 1;
    n = 0;
    CHECKHR(ScriptItemize(mixed, 9, 16, &ctl, &st, items, &n), S_OK);
    CHECK(n == 3 && items[0].a.s.uBidiLevel == 2 && items[1].a.s.uBidiLevel == 1 && items[2].a.s.uBidiLevel == 2);
    /* fOverrideDirection: everything at the base level */
    st.uBidiLevel = 0; st.fOverrideDirection = 1;
    n = 0;
    CHECKHR(ScriptItemize(mixed, 9, 16, &ctl, &st, items, &n), S_OK);
    CHECK(n == 3 && !items[1].a.fRTL && items[1].a.s.uBidiLevel == 0 && items[1].a.s.fOverrideDirection);

    /* each control character is an item of its own */
    n = 0;
    CHECKHR(ScriptItemize(newlines, 10, 16, NULL, NULL, items, &n), S_OK);
    CHECK(n == 4 && items[1].iCharPos == 4 && items[2].iCharPos == 5 && items[3].iCharPos == 6);
    /* a surrogate pair is not split */
    n = 0;
    CHECKHR(ScriptItemize(pair, 4, 16, NULL, NULL, items, &n), S_OK);
    CHECK(n >= 1);
    for (int i = 0; i <= n; i++) CHECK(items[i].iCharPos != 2);
    /* digits after Arabic: an RTL-laid-out number at level 2 */
    memset(&st, 0, sizeof st);
    n = 0;
    CHECKHR(ScriptItemize(digits, 4, 16, &ctl, &st, items, &n), S_OK);
    CHECK(n == 2 && items[0].a.fRTL && items[1].iCharPos == 2 && items[1].a.s.uBidiLevel == 2 && items[1].a.fLayoutRTL);
    /* Arabic numbers in otherwise LTR text keep level 2 (ICU's LTR shortcut regression) */
    {
        static const WCHAR an[] = { 0x6f1, 0x6f2, 0x66c, 0x6f3 };
        n = 0;
        CHECKHR(ScriptItemize(an, 4, 16, &ctl, &st, items, &n), S_OK);
        CHECK(n == 3 && items[1].iCharPos == 2 && items[1].a.s.uBidiLevel == 2 && items[1].a.fLayoutRTL && !items[0].a.fLayoutRTL);
    }
}

static void test_layout(void)
{
    static const BYTE levels[10] = { 0, 0, 1, 1, 2, 2, 1, 1, 0, 0 };
    static const int v2l_want[10] = { 0, 1, 7, 6, 4, 5, 3, 2, 8, 9 };
    int v2l[10], l2v[10], i;
    CHECKHR(ScriptLayout(10, NULL, v2l, l2v), E_INVALIDARG);
    CHECKHR(ScriptLayout(10, levels, NULL, NULL), E_INVALIDARG);
    CHECKHR(ScriptLayout(10, levels, v2l, l2v), S_OK);
    for (i = 0; i < 10; i++) { CHECK(v2l[i] == v2l_want[i]); CHECK(l2v[v2l[i]] == i); }
    CHECKHR(ScriptLayout(10, levels, NULL, l2v), S_OK);
    CHECKHR(ScriptLayout(0, levels, v2l, l2v), E_INVALIDARG);
    CHECKHR(ScriptLayout(-1, levels, v2l, l2v), S_OK);
}

static void test_cache(void)
{
    SCRIPT_CACHE sc = NULL, sc2 = NULL;
    LONG h = 0, h2 = 0;
    TEXTMETRICW tm;
    SCRIPT_FONTPROPERTIES fp;
    ABC abc;
    WORD space, g;
    HFONT big, old;

    SelectObject(dc, latin_font);
    GetTextMetricsW(dc, &tm);
    CHECKHR(ScriptFreeCache(NULL), E_INVALIDARG);
    CHECKHR(ScriptFreeCache(&sc), S_OK);   /* NULL cache: nothing to free */
    CHECKHR(ScriptCacheGetHeight(NULL, NULL, &h), E_INVALIDARG);
    CHECKHR(ScriptCacheGetHeight(dc, &sc, NULL), E_INVALIDARG);
    CHECKHR(ScriptCacheGetHeight(NULL, &sc, &h), E_PENDING);
    CHECK(!sc);
    CHECKHR(ScriptCacheGetHeight(dc, &sc, &h), S_OK);
    CHECK(sc && h == tm.tmHeight);
    /* the same font shares the cache; a NULL DC uses what is cached */
    CHECKHR(ScriptCacheGetHeight(dc, &sc2, &h2), S_OK);
    CHECK(sc2 == sc && h2 == h);
    CHECKHR(ScriptFreeCache(&sc2), S_OK);
    CHECK(!sc2);
    CHECKHR(ScriptCacheGetHeight(NULL, &sc, &h2), S_OK);   /* still referenced by sc */
    CHECK(h2 == h);
    /* another font: another cache; a cache keeps its font's data whatever the DC selects */
    big = make_font("Liberation Sans", -40);
    old = SelectObject(dc, big);
    CHECKHR(ScriptCacheGetHeight(dc, &sc2, &h2), S_OK);
    CHECK(sc2 != sc && h2 > h);
    CHECKHR(ScriptCacheGetHeight(dc, &sc, &h2), S_OK);
    CHECK(h2 == h);
    ScriptFreeCache(&sc2);
    SelectObject(dc, old);
    DeleteObject(big);

    /* font properties */
    CHECKHR(ScriptGetFontProperties(dc, NULL, &fp), E_INVALIDARG);
    CHECKHR(ScriptGetFontProperties(dc, &sc, NULL), E_INVALIDARG);
    fp.cBytes = sizeof fp - 1;
    CHECKHR(ScriptGetFontProperties(dc, &sc, &fp), E_INVALIDARG);
    fp.cBytes = sizeof fp;
    CHECKHR(ScriptGetFontProperties(NULL, &sc, &fp), S_OK);
    GetGlyphIndicesW(dc, L" ", 1, &space, 0);
    CHECK(fp.wgBlank == space && fp.wgDefault == 0);

    /* glyph ABC widths */
    GetGlyphIndicesW(dc, L"W", 1, &g, 0);
    CHECKHR(ScriptGetGlyphABCWidth(dc, NULL, g, &abc), E_INVALIDARG);
    CHECKHR(ScriptGetGlyphABCWidth(dc, &sc, g, NULL), E_INVALIDARG);
    CHECKHR(ScriptGetGlyphABCWidth(NULL, &sc, g, &abc), E_PENDING);   /* not cached yet */
    CHECKHR(ScriptGetGlyphABCWidth(dc, &sc, g, &abc), S_OK);
    {
        ABC want;
        GetCharABCWidthsI(dc, 0, 1, &g, &want);
        CHECK(!memcmp(&abc, &want, sizeof abc));
    }
    CHECKHR(ScriptGetGlyphABCWidth(NULL, &sc, g, &abc), S_OK);   /* cached now */
    ScriptFreeCache(&sc);
    CHECK(!sc);
}

static void test_cmap(void)
{
    static const WCHAR text[] = { 'a', '(', ']', 0xffff };
    SCRIPT_CACHE sc = NULL;
    WORD out[4], gi[4], mir[2];
    SelectObject(dc, latin_font);
    CHECKHR(ScriptGetCMap(NULL, NULL, NULL, 0, 0, NULL), E_INVALIDARG);
    CHECKHR(ScriptGetCMap(dc, NULL, text, 3, 0, out), E_INVALIDARG);
    CHECKHR(ScriptGetCMap(dc, &sc, NULL, 3, 0, out), E_INVALIDARG);
    CHECKHR(ScriptGetCMap(NULL, &sc, text, 3, 0, out), E_PENDING);
    CHECK(!sc);
    CHECKHR(ScriptGetCMap(dc, &sc, text, 3, 0, out), S_OK);
    GetGlyphIndicesW(dc, text, 3, gi, 0);
    CHECK(out[0] == gi[0] && out[1] == gi[1] && out[2] == gi[2]);
    /* a character the font lacks: S_FALSE and glyph 0 */
    CHECKHR(ScriptGetCMap(dc, &sc, text, 4, 0, out), S_FALSE);
    CHECK(out[3] == 0);
    /* SGCM_RTL mirrors */
    GetGlyphIndicesW(dc, L")[", 2, mir, 0);
    CHECKHR(ScriptGetCMap(NULL, &sc, text + 1, 2, SGCM_RTL, out), S_OK);
    CHECK(out[0] == mir[0] && out[1] == mir[1]);
    ScriptFreeCache(&sc);
}

static void test_shape_place(void)
{
    static const WCHAR wine[] = { 'w', 'i', 'n', 'e' };
    static const WCHAR zwj[] = { 'A', 0x200d, 'A' };
    static const WCHAR ctrl[] = { 'A', 0x202b, 'A' };
    SCRIPT_CACHE sc = NULL, sc2 = NULL;
    SCRIPT_ITEM items[4];
    WORD glyphs[8], glyphs2[8], lc[8], gi[4];
    SCRIPT_VISATTR va[8];
    GOFFSET off[8];
    int adv[8], n = 0, i;
    ABC abc;

    SelectObject(dc, latin_font);
    ScriptItemize(wine, 4, 4, NULL, NULL, items, NULL);
    /* arguments */
    CHECKHR(ScriptShape(dc, &sc, wine, 4, 8, &items[0].a, glyphs, lc, NULL, &n), E_INVALIDARG);
    CHECKHR(ScriptShape(dc, &sc, wine, 4, 8, &items[0].a, glyphs, lc, va, NULL), E_INVALIDARG);
    CHECKHR(ScriptShape(dc, &sc, wine, 4, 8, NULL, glyphs, lc, va, &n), E_INVALIDARG);
    CHECKHR(ScriptShape(dc, &sc, wine, 0, 8, &items[0].a, glyphs, lc, va, &n), E_INVALIDARG);
    CHECKHR(ScriptShape(NULL, &sc, wine, 4, 8, &items[0].a, glyphs, lc, va, &n), E_PENDING);
    CHECKHR(ScriptShape(NULL, &sc, wine, 4, 8, &items[0].a, glyphs, NULL, va, &n), E_PENDING);
    CHECKHR(ScriptShape(dc, &sc, wine, 4, 8, &items[0].a, glyphs, NULL, va, &n), E_FAIL);   /* Windows 7+ */
    CHECKHR(ScriptShape(dc, &sc, wine, 4, 3, &items[0].a, glyphs, lc, va, &n), E_OUTOFMEMORY);
    CHECKHR(ScriptShape(dc, &sc, wine, 4, 8, &items[0].a, glyphs, lc, va, &n), S_OK);
    GetGlyphIndicesW(dc, wine, 4, gi, 0);
    CHECK(n == 4);
    for (i = 0; i < 4; i++) {
        CHECK(glyphs[i] == gi[i] && lc[i] == i);
        CHECK(va[i].uJustification == SCRIPT_JUSTIFY_CHARACTER && va[i].fClusterStart && !va[i].fDiacritic && !va[i].fZeroWidth);
    }
    CHECKHR(ScriptShape(dc, &sc2, wine, 4, 8, &items[0].a, glyphs2, lc, va, &n), S_OK);
    CHECK(sc2 == sc);
    ScriptFreeCache(&sc2);
    /* the cached font shapes without a DC */
    CHECKHR(ScriptShape(NULL, &sc, wine, 4, 8, &items[0].a, glyphs2, lc, va, &n), S_OK);
    CHECK(n == 4 && !memcmp(glyphs, glyphs2, 8));
    /* RTL: visual order, pwLogClust counts down */
    items[0].a.fRTL = 1;
    CHECKHR(ScriptShape(dc, &sc, wine, 4, 8, &items[0].a, glyphs2, lc, va, &n), S_OK);
    CHECK(n == 4);
    for (i = 0; i < 4; i++) CHECK(glyphs2[i] == glyphs[3 - i] && lc[i] == 3 - i);
    /* fLogicalOrder keeps the logical order */
    items[0].a.fLogicalOrder = 1;
    CHECKHR(ScriptShape(dc, &sc, wine, 4, 8, &items[0].a, glyphs2, lc, va, &n), S_OK);
    CHECK(glyphs2[0] == glyphs[0] && lc[3] == 3);
    items[0].a.fRTL = 0; items[0].a.fLogicalOrder = 0;

    /* placement */
    CHECKHR(ScriptPlace(dc, &sc, glyphs, 4, NULL, &items[0].a, adv, off, NULL), E_INVALIDARG);
    CHECKHR(ScriptPlace(dc, &sc, glyphs, 4, va, &items[0].a, adv, NULL, NULL), E_INVALIDARG);
    CHECKHR(ScriptPlace(dc, &sc, glyphs, 4, va, &items[0].a, NULL, off, NULL), E_INVALIDARG);
    CHECKHR(ScriptPlace(dc, &sc, NULL, 4, va, &items[0].a, adv, off, NULL), E_INVALIDARG);
    CHECKHR(ScriptPlace(NULL, &sc, glyphs, 4, va, &items[0].a, adv, off, NULL), E_PENDING);   /* widths not cached yet */
    CHECKHR(ScriptShape(dc, &sc, wine, 4, 8, &items[0].a, glyphs, lc, va, &n), S_OK);
    CHECKHR(ScriptPlace(dc, &sc, glyphs, 4, va, &items[0].a, adv, off, &abc), S_OK);
    {
        int total = 0;
        for (i = 0; i < 4; i++) {
            ABC a;
            GetCharABCWidthsI(dc, 0, 1, &glyphs[i], &a);
            CHECK(adv[i] == a.abcA + (int)a.abcB + a.abcC || off[i].du);   /* GPOS kerning may adjust */
            CHECK(off[i].dv == 0);
            total += adv[i];
        }
        CHECK(abc.abcA + (int)abc.abcB + abc.abcC == total);
    }
    CHECKHR(ScriptPlace(NULL, &sc, glyphs, 4, va, &items[0].a, adv, off, NULL), S_OK);
    va[0].fZeroWidth = 1;
    CHECKHR(ScriptPlace(NULL, &sc, glyphs, 4, va, &items[0].a, adv, off, NULL), S_OK);
    CHECK(adv[0] == 0);
    CHECKHR(ScriptPlace(NULL, &sc, glyphs, 0, va, &items[0].a, adv, off, &abc), S_OK);
    CHECK(abc.abcA == 0 && abc.abcB == 0 && abc.abcC == 0);

    /* ZWJ inside a text item: a zero-width blank */
    CHECKHR(ScriptItemize(zwj, 3, 4, NULL, NULL, items, &n), S_OK);
    CHECK(n == 1);
    CHECKHR(ScriptShape(dc, &sc, zwj, 3, 8, &items[0].a, glyphs, lc, va, &n), S_OK);
    GetGlyphIndicesW(dc, L" ", 1, gi, 0);
    CHECK(n == 3 && glyphs[1] == gi[0] && va[1].fZeroWidth);
    items[0].a.fNoGlyphIndex = 1;
    CHECKHR(ScriptShape(dc, &sc, zwj, 3, 8, &items[0].a, glyphs, lc, va, &n), S_OK);
    CHECK(n == 3 && glyphs[0] == 'A' && glyphs[1] == ' ' && va[1].fZeroWidth);
    CHECKHR(ScriptPlace(dc, &sc, glyphs, 3, va, &items[0].a, adv, off, NULL), S_OK);
    CHECK(adv[0] > 0 && adv[1] == 0);
    /* a bidi control is an item of its own and shaped as a zero-width blank */
    CHECKHR(ScriptItemize(ctrl, 3, 4, NULL, NULL, items, &n), S_OK);
    CHECK(n == 3);
    CHECKHR(ScriptShape(dc, &sc, ctrl, 3, 8, &items[1].a, glyphs, lc, va, &n), S_OK);
    CHECK(n == 3 && glyphs[1] == gi[0] && va[1].fZeroWidth);
    ScriptFreeCache(&sc);
}

static void test_complex(void)
{
    static const WCHAR salam[] = { 0x633, 0x644, 0x627, 0x645 };   /* Arabic: joining forms and lam-alef */
    static const WCHAR shalom[] = { 0x5e9, 0x5dc, 0x5d5, 0x5dd };
    static const WCHAR deva[] = { 0x915, 0x94d, 0x937 };
    SCRIPT_CACHE sc = NULL;
    SCRIPT_ITEM items[4];
    WORD glyphs[16], lc[8], cmap[8];
    SCRIPT_VISATTR va[16];
    GOFFSET off[16];
    int adv[16], n = 0, i;
    WORD probe = 0;

    /* a Latin-only font has no Arabic: USP_E_SCRIPT_NOT_IN_FONT, the caller falls back */
    SelectObject(dc, latin_font);
    GetGlyphIndicesW(dc, salam, 1, &probe, 0);
    ScriptItemize(salam, 4, 4, NULL, NULL, items, NULL);
    if (!probe) CHECKHR(ScriptShape(dc, &sc, salam, 4, 16, &items[0].a, glyphs, lc, va, &n), USP_E_SCRIPT_NOT_IN_FONT);
    ScriptFreeCache(&sc);
    if (!have_uni) { printf("no DejaVu Sans: complex script shaping skipped\n"); return; }
    SelectObject(dc, uni_font);

    /* Arabic: RTL, contextual forms differ from the isolated (cmap) glyphs */
    CHECKHR(ScriptShape(dc, &sc, salam, 4, 16, &items[0].a, glyphs, lc, va, &n), S_OK);
    CHECK(items[0].a.fRTL);
    CHECK(n >= 3 && n <= 4);
    ScriptGetCMap(dc, &sc, salam, 4, 0, cmap);
    CHECK(glyphs[n - 1] != cmap[0]);   /* initial seen, rightmost glyph */
    CHECK(lc[0] == n - 1 && lc[3] == 0);
    for (i = 1; i < 4; i++) CHECK(lc[i] <= lc[i - 1]);
    CHECKHR(ScriptPlace(dc, &sc, glyphs, n, va, &items[0].a, adv, off, NULL), S_OK);
    for (i = 0; i < n; i++) CHECK(adv[i] > 0);
    ScriptFreeCache(&sc);

    /* Hebrew: one glyph per letter, reversed */
    CHECKHR(ScriptItemize(shalom, 4, 4, NULL, NULL, items, &n), S_OK);
    CHECKHR(ScriptShape(dc, &sc, shalom, 4, 16, &items[0].a, glyphs, lc, va, &n), S_OK);
    ScriptGetCMap(dc, &sc, shalom, 4, 0, cmap);
    CHECK(n == 4 && glyphs[0] == cmap[3] && glyphs[3] == cmap[0] && lc[0] == 3);
    ScriptFreeCache(&sc);

    /* Devanagari conjunct: fewer glyphs than characters or a missing script */
    CHECKHR(ScriptItemize(deva, 3, 4, NULL, NULL, items, &n), S_OK);
    {
        HRESULT hr = ScriptShape(dc, &sc, deva, 3, 16, &items[0].a, glyphs, lc, va, &n);
        CHECK(hr == S_OK || hr == USP_E_SCRIPT_NOT_IN_FONT);
        if (hr == S_OK) CHECK(lc[0] == 0 && n >= 1);
    }
    ScriptFreeCache(&sc);
}

static void test_opentype(void)
{
    static const WCHAR text[] = { 'f', 'f', 'i', 'x' };
    SCRIPT_CACHE sc = NULL;
    SCRIPT_ITEM items[4];
    OPENTYPE_TAG tags[64], stags[4];
    SCRIPT_CHARPROP cp[8];
    SCRIPT_GLYPHPROP gp[8];
    WORD glyphs[8], lc[8], alts[8];
    GOFFSET off[8];
    int adv[8], n = 0, cnt = 0, base = 0;
    OPENTYPE_FEATURE_RECORD noliga = { 0x6167696c /* liga */, 0 };
    TEXTRANGE_PROPERTIES range = { &noliga, 1 }, *ranges[1] = { &range };
    int range_len[1] = { 4 };

    SelectObject(dc, have_uni ? uni_font : latin_font);
    /* argument errors come before the cache */
    CHECKHR(ScriptGetFontScriptTags(dc, &sc, NULL, 0, tags, &cnt), E_INVALIDARG);
    CHECKHR(ScriptGetFontScriptTags(dc, &sc, NULL, 4, NULL, &cnt), E_INVALIDARG);
    CHECKHR(ScriptGetFontScriptTags(dc, &sc, NULL, 4, tags, NULL), E_INVALIDARG);
    CHECK(!sc);
    CHECKHR(ScriptGetFontScriptTags(NULL, &sc, NULL, 4, tags, &cnt), E_PENDING);
    CHECKHR(ScriptGetFontScriptTags(dc, &sc, NULL, 64, tags, &cnt), S_OK);
    CHECK(sc);
    if (have_uni) {
        int i, latn = 0;
        for (i = 0; i < cnt; i++) if (tags[i] == 0x6e74616c) latn = 1;
        CHECK(latn && cnt > 1);
        CHECKHR(ScriptGetFontScriptTags(dc, &sc, NULL, 1, tags, &cnt), E_OUTOFMEMORY);
        CHECK(cnt == 0);
    }
    ScriptItemize(text, 4, 4, NULL, NULL, items, NULL);
    if (have_uni) {
        CHECKHR(ScriptGetFontScriptTags(dc, &sc, &items[0].a, 4, stags, &cnt), S_OK);
        CHECK(cnt == 1 && stags[0] == 0x6e74616c);
    }
    {
        static const WCHAR phags[] = { 0xa84f };
        SCRIPT_ITEM pi[2];
        ScriptItemize(phags, 1, 2, NULL, NULL, pi, NULL);
        CHECKHR(ScriptGetFontScriptTags(dc, &sc, &pi[0].a, 4, stags, &cnt), USP_E_SCRIPT_NOT_IN_FONT);
        CHECKHR(ScriptGetFontLanguageTags(dc, &sc, &pi[0].a, 0x6e74616c, 4, stags, &cnt), E_INVALIDARG);   /* psa and a tag */
    }
    CHECKHR(ScriptGetFontLanguageTags(dc, &sc, NULL, 0x74727364 /* dsrt */, 4, stags, &cnt), S_OK);
    CHECK(cnt == 0);
    CHECKHR(ScriptGetFontLanguageTags(dc, &sc, NULL, 0x6e74616c, 64, tags, &cnt), S_OK);
    CHECKHR(ScriptGetFontFeatureTags(dc, &sc, NULL, 0x6e74616c, 0, 64, tags, &cnt), S_OK);
    if (have_uni) CHECK(cnt > 0);
    CHECKHR(ScriptGetFontFeatureTags(dc, &sc, NULL, 0x74727364, 0, 4, stags, &cnt), S_OK);
    CHECK(cnt == 0);

    /* ScriptShapeOpenType / ScriptPlaceOpenType */
    CHECKHR(ScriptShapeOpenType(dc, &sc, &items[0].a, 0x6e74616c, 0, NULL, NULL, 0, text, 4, 8, lc, cp, glyphs, gp, NULL), E_INVALIDARG);
    CHECKHR(ScriptShapeOpenType(dc, &sc, &items[0].a, 0x6e74616c, 0, NULL, NULL, 0, text, 4, 8, lc, NULL, glyphs, gp, &n), E_INVALIDARG);
    CHECKHR(ScriptShapeOpenType(dc, &sc, &items[0].a, 0x6e74616c, 0, NULL, NULL, 0, text, 4, 8, NULL, cp, glyphs, gp, &n), E_FAIL);
    CHECKHR(ScriptShapeOpenType(dc, &sc, &items[0].a, 0x6e74616c, 0, NULL, NULL, 0, text, 4, 8, lc, cp, glyphs, gp, &n), S_OK);
    base = n;
    CHECK(n >= 2 && n <= 4 && lc[0] == 0 && cp[0].fCanGlyphAlone == 0);
    CHECKHR(ScriptPlaceOpenType(dc, &sc, &items[0].a, 0x6e74616c, 0, NULL, NULL, 0, text, lc, cp, 4, glyphs, gp, n, adv, off, NULL), S_OK);
    CHECK(adv[0] > 0);
    CHECKHR(ScriptPlaceOpenType(dc, &sc, &items[0].a, 0x6e74616c, 0, NULL, NULL, 0, text, lc, cp, 4, glyphs, NULL, n, adv, off, NULL), E_INVALIDARG);
    /* liga off for the whole text: one glyph per character */
    CHECKHR(ScriptShapeOpenType(dc, &sc, &items[0].a, 0x6e74616c, 0, range_len, ranges, 1, text, 4, 8, lc, cp, glyphs, gp, &n), S_OK);
    CHECK(n >= base);
    CHECKHR(ScriptShapeOpenType(dc, &sc, &items[0].a, 0x6e74616c, 0, NULL, ranges, 1, text, 4, 8, lc, cp, glyphs, gp, &n), E_INVALIDARG);

    /* alternates: the glyph itself first */
    CHECKHR(ScriptGetFontAlternateGlyphs(dc, &sc, NULL, 0x6e74616c, 0, 0x746c6173 /* salt */, glyphs[0], 0, alts, &cnt), E_INVALIDARG);
    CHECKHR(ScriptGetFontAlternateGlyphs(dc, &sc, NULL, 0x6e74616c, 0, 0x746c6173, glyphs[0], 8, alts, &cnt), S_OK);
    CHECK(cnt >= 1 && alts[0] == glyphs[0]);
    {
        WORD out = 0;
        CHECKHR(ScriptSubstituteSingleGlyph(dc, &sc, NULL, 0x6e74616c, 0, 0x746c6173, 0, glyphs[0], &out), S_OK);
        CHECK(out == glyphs[0]);
        CHECKHR(ScriptSubstituteSingleGlyph(dc, &sc, NULL, 0x6e74616c, 0, 0x746c6173, 0, glyphs[0], NULL), E_INVALIDARG);
    }
    ScriptFreeCache(&sc);
}

static void test_textout(void)
{
    static const WCHAR text[] = { 'H', 'H', 'H', 'H' };
    SCRIPT_CACHE sc = NULL;
    SCRIPT_ITEM items[2];
    WORD glyphs[8], lc[8];
    SCRIPT_VISATTR va[8];
    GOFFSET off[8];
    int adv[8], n = 0, x, y, dark = 0;
    BITMAPINFO bi;
    void *bits;
    HBITMAP bmp, oldbmp;
    RECT rc = { 0, 0, 100, 40 };

    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 100; bi.bmiHeader.biHeight = -40;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    oldbmp = SelectObject(dc, bmp);
    SelectObject(dc, latin_font);
    FillRect(dc, &rc, GetStockObject(WHITE_BRUSH));
    SetTextColor(dc, 0); SetBkMode(dc, TRANSPARENT);

    ScriptItemize(text, 4, 2, NULL, NULL, items, NULL);
    CHECKHR(ScriptTextOut(NULL, NULL, 0, 0, 0, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, NULL), E_INVALIDARG);
    CHECKHR(ScriptTextOut(NULL, &sc, 0, 0, 0, NULL, &items[0].a, NULL, 0, glyphs, 4, adv, NULL, off), E_INVALIDARG);
    CHECKHR(ScriptShape(dc, &sc, text, 4, 8, &items[0].a, glyphs, lc, va, &n), S_OK);
    CHECKHR(ScriptPlace(dc, &sc, glyphs, n, va, &items[0].a, adv, off, NULL), S_OK);
    CHECKHR(ScriptTextOut(dc, &sc, 5, 5, 0, NULL, &items[0].a, NULL, 0, glyphs, n, NULL, NULL, off), E_INVALIDARG);
    CHECKHR(ScriptTextOut(dc, &sc, 5, 5, 0, NULL, &items[0].a, NULL, 0, glyphs, n, adv, NULL, off), S_OK);
    GdiFlush();
    for (y = 0; y < 40; y++) for (x = 0; x < 100; x++) if ((((DWORD *)bits)[y * 100 + x] & 0xff) < 0x80) dark++;
    CHECK(dark > 20);
    /* GOFFSET moves glyphs; an opaque rectangle is filled once */
    off[1].dv = 3;
    CHECKHR(ScriptTextOut(dc, &sc, 5, 20, ETO_OPAQUE, &rc, &items[0].a, NULL, 0, glyphs, n, adv, NULL, off), S_OK);
    ScriptFreeCache(&sc);
    /* ScriptTextOut makes the cache when there is none */
    CHECKHR(ScriptTextOut(dc, &sc, 5, 5, 0, NULL, &items[0].a, NULL, 0, glyphs, n, adv, NULL, NULL), S_OK);
    CHECK(sc != NULL);
    ScriptFreeCache(&sc);
    SelectObject(dc, oldbmp);
    DeleteObject(bmp);
}

/* Windows-observed values (Wine's usp10 tests) */
static void test_xtox(void)
{
    WORD lc[10] = { 0, 0, 0, 1, 1, 2, 2, 3, 3, 3 }, lc_rtl[10] = { 3, 3, 3, 2, 2, 1, 1, 0, 0, 0 };
    WORD lc3[17] = { 0, 1, 1, 1, 1, 4, 5, 6, 6, 8, 8, 8, 8, 11, 11, 13, 13 };
    int adv[10] = { 201, 190, 210, 180, 170, 204, 189, 195, 212, 203 };
    int adv3[15] = { 6, 6, 0, 0, 10, 5, 10, 0, 12, 0, 0, 9, 0, 10, 0 };
    static const int offsets[11] = { 0, 67, 134, 201, 296, 391, 496, 601, 1052, 1503, 1954 };
    static const int offsets_rtl[11] = { 781, 721, 661, 601, 496, 391, 296, 201, 134, 67, 0 };
    SCRIPT_VISATTR va[15];
    SCRIPT_ANALYSIS sa;
    SCRIPT_ITEM items[2];
    int i, x, cp, tr;
    static const WCHAR thai[] = { 0xe2a };

    memset(&sa, 0, sizeof sa); memset(va, 0, sizeof va);
    CHECKHR(ScriptCPtoX(0, FALSE, 10, 10, NULL, va, adv, &sa, &x), E_INVALIDARG);
    CHECKHR(ScriptCPtoX(0, FALSE, 10, 10, lc, va, adv, &sa, NULL), E_INVALIDARG);
    CHECKHR(ScriptXtoCP(0, 10, 10, lc, va, NULL, &sa, &cp, &tr), E_INVALIDARG);
    CHECKHR(ScriptXtoCP(0, 10, 10, lc, va, adv, &sa, NULL, &tr), E_INVALIDARG);
    for (i = 0; i <= 10; i++) { CHECKHR(ScriptCPtoX(i, FALSE, 10, 10, lc, va, adv, &sa, &x), S_OK); CHECK(x == offsets[i]); }
    for (i = 0; i < 10; i++) { CHECKHR(ScriptCPtoX(i, TRUE, 10, 10, lc, va, adv, &sa, &x), S_OK); CHECK(x == offsets[i + 1]); }
    for (i = 0; i < 10; i++) {
        CHECKHR(ScriptXtoCP(offsets[i] + 1, 10, 10, lc, va, adv, &sa, &cp, &tr), S_OK);
        CHECK(cp == i && tr == 0);
        CHECKHR(ScriptXtoCP(offsets[i + 1] - 1, 10, 10, lc, va, adv, &sa, &cp, &tr), S_OK);
        CHECK(cp == i && tr == 1);
    }
    CHECKHR(ScriptXtoCP(-1, 10, 10, lc, va, adv, &sa, &cp, &tr), S_OK);
    CHECK(cp == -1 && tr == 1);
    CHECKHR(ScriptXtoCP(5000, 10, 10, lc, va, adv, &sa, &cp, &tr), S_OK);
    CHECK(cp == 10 && tr == 0);
    sa.fRTL = 1;
    for (i = 0; i <= 10; i++) { CHECKHR(ScriptCPtoX(i, FALSE, 10, 10, lc_rtl, va, adv, &sa, &x), S_OK); CHECK(x == offsets_rtl[i]); }
    for (i = 0; i < 10; i++) {
        CHECKHR(ScriptXtoCP(offsets_rtl[i] - 1, 10, 10, lc_rtl, va, adv, &sa, &cp, &tr), S_OK);
        CHECK(cp == i && tr == 0);
        CHECKHR(ScriptXtoCP(offsets_rtl[i + 1] + 1, 10, 10, lc_rtl, va, adv, &sa, &cp, &tr), S_OK);
        CHECK(cp == i && tr == 1);
    }
    CHECKHR(ScriptXtoCP(1954, 10, 10, lc_rtl, va, adv, &sa, &cp, &tr), S_OK);
    CHECK(cp == -1 && tr == 1);
    /* Thai needs caret information: carets stop at cluster edges, trailing counts the cluster */
    ScriptItemize(thai, 1, 2, NULL, NULL, items, NULL);
    sa = items[0].a;
    CHECKHR(ScriptXtoCP(7, 17, 15, lc3, va, adv3, &sa, &cp, &tr), S_OK);
    CHECK(cp == 1 && tr == 0);
    CHECKHR(ScriptXtoCP(11, 17, 15, lc3, va, adv3, &sa, &cp, &tr), S_OK);
    CHECK(cp == 1 && tr == 4);
}

static void test_widths_justify(void)
{
    static const int adv[3] = { 6, 9, 12 };
    WORD map[3] = { 0, 2, 2 }, map1[3] = { 0, 1, 2 };
    SCRIPT_VISATTR va[3];
    SCRIPT_ANALYSIS sa;
    int w[3], j[3], dx[3] = { 10, 10, 10 };
    ABC abc;

    memset(&sa, 0, sizeof sa); memset(va, 0, sizeof va);
    va[0].fClusterStart = va[2].fClusterStart = 1;
    CHECKHR(ScriptGetLogicalWidths(&sa, 3, 3, adv, map, va, NULL), E_INVALIDARG);
    CHECKHR(ScriptGetLogicalWidths(&sa, 3, 3, adv, map, va, w), S_OK);
    CHECK(w[0] == 15 && w[1] == 6 && w[2] == 6);
    va[1].fClusterStart = 1;
    CHECKHR(ScriptGetLogicalWidths(&sa, 3, 3, adv, map1, va, w), S_OK);
    CHECK(w[0] == 6 && w[1] == 9 && w[2] == 12);

    CHECKHR(ScriptApplyLogicalWidth(NULL, 3, 3, map1, va, adv, &sa, &abc, j), E_INVALIDARG);
    CHECKHR(ScriptApplyLogicalWidth(dx, 3, 3, map1, va, adv, &sa, &abc, j), S_OK);
    CHECK(j[0] == 10 && j[1] == 10 && j[2] == 10 && abc.abcA + (int)abc.abcB + abc.abcC == 30);

    CHECKHR(ScriptJustify(NULL, adv, 3, 40, 1, j), E_INVALIDARG);
    CHECKHR(ScriptJustify(va, adv, 0, 40, 1, j), E_INVALIDARG);
    va[1].uJustification = SCRIPT_JUSTIFY_BLANK;
    CHECKHR(ScriptJustify(va, adv, 3, 40, 1, j), S_OK);
    CHECK(j[0] == 6 && j[1] == 22 && j[2] == 12);   /* all of it on the blank */
    CHECKHR(ScriptJustify(va, adv, 3, 27, 1, j), S_OK);
    CHECK(j[0] == 6 && j[1] == 9 && j[2] == 12);
}

static void test_break(void)
{
    static const WCHAR hello[] = { 'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd' };
    static const WCHAR pair[] = { 'a', 0xd83d, 0xde00, 'b' };
    static const WCHAR crlf[] = { ' ', '\r', '\n' };
    SCRIPT_ITEM items[4];
    SCRIPT_LOGATTR la[16];
    int i;

    ScriptItemize(hello, 11, 4, NULL, NULL, items, NULL);
    CHECKHR(ScriptBreak(hello, 0, &items[0].a, la), E_FAIL);
    CHECKHR(ScriptBreak(hello, -1, &items[0].a, la), E_INVALIDARG);
    CHECKHR(ScriptBreak(hello, 11, &items[0].a, NULL), E_INVALIDARG);
    CHECKHR(ScriptBreak(hello, 11, &items[0].a, la), S_OK);
    for (i = 0; i < 11; i++) {
        CHECK(la[i].fCharStop);
        CHECK(la[i].fWhiteSpace == (i == 5));
        CHECK(la[i].fSoftBreak == (i == 6));
        CHECK(la[i].fWordStop == (i == 6));
        CHECK(!la[i].fInvalid && !la[i].fReserved);
    }
    CHECKHR(ScriptBreak(pair, 4, &items[0].a, la), S_OK);
    CHECK(la[1].fCharStop && !la[2].fCharStop && la[3].fCharStop);
    ScriptItemize(crlf, 3, 4, NULL, NULL, items, NULL);
    CHECKHR(ScriptBreak(crlf, 1, &items[0].a, la), S_OK);
    CHECK(!la[0].fSoftBreak && la[0].fWhiteSpace && la[0].fCharStop && !la[0].fWordStop);
    CHECKHR(ScriptBreak(crlf + 1, 1, &items[1].a, la), S_OK);
    CHECK(!la[0].fSoftBreak && !la[0].fWhiteSpace && la[0].fCharStop && !la[0].fWordStop);
}

static void test_digits(void)
{
    static const WCHAR text[] = { 0x627, ' ', '1', '2' };
    SCRIPT_DIGITSUBSTITUTE sds;
    SCRIPT_CONTROL ctl;
    SCRIPT_STATE st;
    SCRIPT_ITEM items[4];
    int n = 0;

    CHECKHR(ScriptRecordDigitSubstitution(LOCALE_USER_DEFAULT, NULL), E_INVALIDARG);
    CHECKHR(ScriptRecordDigitSubstitution(MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT), &sds), S_OK);
    CHECK(sds.NationalDigitLanguage == LANG_ENGLISH && sds.DigitSubstitute == SCRIPT_DIGITSUBSTITUTE_NONE && !sds.dwReserved);
    CHECKHR(ScriptApplyDigitSubstitution(&sds, NULL, &st), E_INVALIDARG);
    CHECKHR(ScriptApplyDigitSubstitution(&sds, &ctl, NULL), E_INVALIDARG);
    memset(&ctl, 0, sizeof ctl); memset(&st, 0, sizeof st);
    CHECKHR(ScriptApplyDigitSubstitution(&sds, &ctl, &st), S_OK);
    CHECK(!st.fDigitSubstitute && !ctl.fContextDigits);
    sds.DigitSubstitute = 7;
    CHECKHR(ScriptApplyDigitSubstitution(&sds, &ctl, &st), E_INVALIDARG);
    /* national Arabic digits: the European digits become an Arabic number item, shaped as U+0661.. */
    sds.NationalDigitLanguage = sds.TraditionalDigitLanguage = LANG_ARABIC;
    sds.DigitSubstitute = SCRIPT_DIGITSUBSTITUTE_NATIONAL;
    CHECKHR(ScriptApplyDigitSubstitution(&sds, &ctl, &st), S_OK);
    CHECK(st.fDigitSubstitute && !ctl.fContextDigits && ctl.uDefaultLanguage == LANG_ARABIC);
    CHECKHR(ScriptItemize(text, 4, 4, &ctl, &st, items, &n), S_OK);
    CHECK(n == 2 && items[1].iCharPos == 2);
    if (have_uni && n == 2) {
        SCRIPT_CACHE sc = NULL;
        WORD glyphs[4], lc[4], want[2];
        SCRIPT_VISATTR va[4];
        int ng = 0;
        SelectObject(dc, uni_font);
        CHECKHR(ScriptShape(dc, &sc, text + 2, 2, 4, &items[1].a, glyphs, lc, va, &ng), S_OK);
        GetGlyphIndicesW(dc, L"\x0662\x0661", 2, want, 0);   /* RTL layout: visual order */
        if (want[0] && want[1]) CHECK(ng == 2 && ((glyphs[0] == want[1] && glyphs[1] == want[0]) || (glyphs[0] == want[0] && glyphs[1] == want[1])));
        ScriptFreeCache(&sc);
    }
}

static void test_string(void)
{
    static const WCHAR text[] = { 'T', 'e', 's', 't', '1', ' ', 'a', '2', 'b', '3' };
    static const WCHAR mixed[] = { 0x05e9, 'i', 0x05dc, 'n', 0x05d5, 'e', 0x05dd, '.' };
    static const WCHAR tabs[] = { 'a', '\t', 'b' };
    SCRIPT_STRING_ANALYSIS ssa = NULL;
    const SIZE *size;
    const int *outc;
    UINT order[16];
    int dx[16], x, lead, trail, cp, tr, i, sum;
    TEXTMETRICW tm;

    SelectObject(dc, latin_font);
    GetTextMetricsW(dc, &tm);
    CHECKHR(ScriptStringAnalyse(NULL, text, 10, 40, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &ssa), E_PENDING);
    CHECKHR(ScriptStringAnalyse(dc, text, 0, 40, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &ssa), E_INVALIDARG);
    CHECKHR(ScriptStringAnalyse(dc, NULL, 10, 40, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &ssa), E_INVALIDARG);
    CHECKHR(ScriptStringAnalyse(dc, text, 10, 40, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, NULL), E_INVALIDARG);
    CHECKHR(ScriptStringAnalyse(dc, text, 10, 40, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &ssa), S_OK);
    CHECK(ssa != NULL);
    size = ScriptString_pSize(ssa);
    outc = ScriptString_pcOutChars(ssa);
    CHECK(size && size->cy == tm.tmHeight && size->cx > 0);
    CHECK(outc && *outc == 10);
    CHECK(ScriptString_pSize(NULL) == NULL && ScriptString_pcOutChars(NULL) == NULL);
    CHECK(ScriptString_pLogAttr(ssa) == NULL);   /* no SSA_BREAK */
    CHECKHR(ScriptStringGetOrder(ssa, order), S_OK);
    for (i = 0; i < 10; i++) CHECK(order[i] == (UINT)i);
    CHECKHR(ScriptStringGetLogicalWidths(ssa, dx), S_OK);
    for (i = 0, sum = 0; i < 10; i++) sum += dx[i];
    CHECK(sum == size->cx);
    CHECKHR(ScriptStringCPtoX(ssa, 0, FALSE, &x), S_OK);
    CHECK(x == 0);
    CHECKHR(ScriptStringCPtoX(ssa, 9, TRUE, &x), S_OK);
    CHECK(x == size->cx);
    CHECKHR(ScriptStringXtoCP(ssa, -1, &cp, &tr), S_OK);
    CHECK(cp == -1 && tr == 1);
    CHECKHR(ScriptStringXtoCP(ssa, size->cx + 5, &cp, &tr), S_OK);
    CHECK(cp == 10 && tr == 0);
    CHECKHR(ScriptStringValidate(ssa), S_OK);
    CHECKHR(ScriptStringOut(ssa, 0, 0, 0, NULL, 2, 5, FALSE), S_OK);
    CHECKHR(ScriptStringCPtoX(ssa, 11, FALSE, &x), E_INVALIDARG);
    CHECKHR(ScriptStringCPtoX(NULL, 0, FALSE, &x), E_INVALIDARG);
    CHECKHR(ScriptStringFree(&ssa), S_OK);
    CHECK(ssa == NULL);
    CHECKHR(ScriptStringFree(&ssa), E_INVALIDARG);
    CHECKHR(ScriptStringFree(NULL), E_INVALIDARG);

    /* mixed directions: CPtoX and XtoCP agree for every character */
    if (have_uni) SelectObject(dc, uni_font);
    CHECKHR(ScriptStringAnalyse(dc, mixed, 8, 40, -1, SSA_GLYPHS, 100, NULL, NULL, NULL, NULL, NULL, &ssa), S_OK);
    for (i = 0; i < 8; i++) {
        BOOL rtl = i < 7 && !(i & 1);
        CHECKHR(ScriptStringCPtoX(ssa, i, FALSE, &lead), S_OK);
        CHECKHR(ScriptStringCPtoX(ssa, i, TRUE, &trail), S_OK);
        CHECK(rtl ? lead > trail : lead < trail);
        CHECKHR(ScriptStringXtoCP(ssa, rtl ? lead - 1 : lead + 1, &cp, &tr), S_OK);
        CHECK(cp == i && !tr);
        CHECKHR(ScriptStringXtoCP(ssa, rtl ? trail + 1 : trail - 1, &cp, &tr), S_OK);
        CHECK(cp == i && tr);
    }
    ScriptStringFree(&ssa);
    SelectObject(dc, latin_font);

    /* SSA_BREAK, SSA_PASSWORD, SSA_CLIP, SSA_TAB */
    CHECKHR(ScriptStringAnalyse(dc, text, 10, 40, -1, SSA_GLYPHS | SSA_BREAK | SSA_PASSWORD, 0, NULL, NULL, NULL, NULL, NULL, &ssa), S_OK);
    CHECK(ScriptString_pLogAttr(ssa) != NULL && ScriptString_pLogAttr(ssa)[5].fCharStop);
    {
        SCRIPT_STRING_ANALYSIS stars = NULL;
        const SIZE *s1 = ScriptString_pSize(ssa);
        static const WCHAR star[] = { 'T', 'T', 'T', 'T', 'T', 'T', 'T', 'T', 'T', 'T' };   /* pString[0], cString times */
        ScriptStringAnalyse(dc, star, 10, 40, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &stars);
        CHECK(stars && s1->cx == ScriptString_pSize(stars)->cx);
        ScriptStringFree(&stars);
    }
    ScriptStringFree(&ssa);
    CHECKHR(ScriptStringAnalyse(dc, text, 10, 40, -1, SSA_GLYPHS | SSA_CLIP, 3 * tm.tmAveCharWidth, NULL, NULL, NULL, NULL, NULL, &ssa), S_OK);
    outc = ScriptString_pcOutChars(ssa);
    CHECK(*outc > 0 && *outc < 10 && ScriptString_pSize(ssa)->cx <= 3 * tm.tmAveCharWidth);
    ScriptStringFree(&ssa);
    {
        int stops[1] = { 80 };
        SCRIPT_TABDEF td = { 1, 0, stops, 0 };
        CHECKHR(ScriptStringAnalyse(dc, tabs, 3, 20, -1, SSA_GLYPHS | SSA_TAB, 0, NULL, NULL, NULL, &td, NULL, &ssa), S_OK);
        CHECKHR(ScriptStringCPtoX(ssa, 2, FALSE, &x), S_OK);
        CHECK(x == 80);
        ScriptStringFree(&ssa);
    }
    /* ANSI input */
    CHECKHR(ScriptStringAnalyse(dc, "Test", 4, 20, 0, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &ssa), S_OK);
    CHECK(*ScriptString_pcOutChars(ssa) == 4);
    ScriptStringFree(&ssa);
}

/* several threads shaping and placing with one shared cache */
static SCRIPT_CACHE shared_sc;
static volatile LONG thread_fails;
static DWORD WINAPI shaper(void *arg)
{
    static const WCHAR text[] = { 'p', 'a', 'r', 'a', 'l', 'l', 'e', 'l' };
    SCRIPT_ITEM items[2];
    WORD glyphs[16], lc[8];
    SCRIPT_VISATTR va[16];
    GOFFSET off[16];
    int adv[16], n, i, first = -1;
    ScriptItemize(text, 8, 2, NULL, NULL, items, NULL);
    for (i = 0; i < 300; i++) {
        int w = 0, k;
        if (ScriptShape(NULL, &shared_sc, text, 8, 16, &items[0].a, glyphs, lc, va, &n) != S_OK || n != 8) { InterlockedIncrement(&thread_fails); break; }
        if (ScriptPlace(NULL, &shared_sc, glyphs, n, va, &items[0].a, adv, off, NULL) != S_OK) { InterlockedIncrement(&thread_fails); break; }
        for (k = 0; k < n; k++) w += adv[k];
        if (first < 0) first = w; else if (w != first) { InterlockedIncrement(&thread_fails); break; }
    }
    return 0;
}
static void test_threads(void)
{
    static const WCHAR text[] = { 'p', 'a', 'r', 'a', 'l', 'l', 'e', 'l' };
    SCRIPT_ITEM items[2];
    WORD glyphs[16], lc[8];
    SCRIPT_VISATTR va[16];
    GOFFSET off[16];
    int adv[16], n, i;
    HANDLE th[4];
    SelectObject(dc, latin_font);
    ScriptItemize(text, 8, 2, NULL, NULL, items, NULL);
    CHECKHR(ScriptShape(dc, &shared_sc, text, 8, 16, &items[0].a, glyphs, lc, va, &n), S_OK);
    CHECKHR(ScriptPlace(dc, &shared_sc, glyphs, n, va, &items[0].a, adv, off, NULL), S_OK);
    for (i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, shaper, NULL, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(thread_fails == 0);
    ScriptFreeCache(&shared_sc);
}

/* ---- review fixes (topic 97 r2) */
static int shape_place_all(HFONT font, const WCHAR *s, int n, WORD *glyphs, int *ng_out, WORD *lc, BOOL inhibit)
{
    SCRIPT_ITEM items[16];
    SCRIPT_CACHE sc = NULL;
    int ni = 0, total = 0, ng_all = 0, i;
    SelectObject(dc, font);
    if (ScriptItemize(s, n, 15, NULL, NULL, items, &ni) != S_OK) return -1;
    for (i = 0; i < ni; i++) {
        int len = items[i + 1].iCharPos - items[i].iCharPos, ng = 0, k, adv[64];
        SCRIPT_VISATTR va[64];
        GOFFSET off[64];
        items[i].a.s.fInhibitLigate = inhibit;
        if (ScriptShape(dc, &sc, s + items[i].iCharPos, len, 64, &items[i].a, glyphs + ng_all, lc + items[i].iCharPos, va, &ng) != S_OK) return -1;
        if (ScriptPlace(dc, &sc, glyphs + ng_all, ng, va, &items[i].a, adv, off, NULL) != S_OK) return -1;
        for (k = 0; k < ng; k++) total += adv[k];
        ng_all += ng;
    }
    ScriptFreeCache(&sc);
    *ng_out = ng_all;
    return total;
}

/* bug: Latin text got HarfBuzz's kerning and contextual alternates (and the fallback shaper no
 * ligatures), so Uniscribe widths differed from GDI's and x86 from x86-64 */
static void test_plain_scripts(void)
{
    static const WCHAR text[] = L"AVATAR Tofu office fi";
    WORD glyphs[64], lc[64], fb03 = 0;
    int ng = 0, w;
    SIZE sz;
    SelectObject(dc, latin_font);
    GetTextExtentPoint32W(dc, text, 21, &sz);
    w = shape_place_all(latin_font, text, 21, glyphs, &ng, lc, FALSE);
    CHECK(ng == 21);   /* Liberation Sans has no standard ligatures */
    CHECK(w == sz.cx);
    if (w != sz.cx) printf("  width %d, GetTextExtentPoint32W %ld\n", w, sz.cx);
    /* standard ligatures (Windows applies 'liga' to Latin: Wine's test, Calibri "ttfffi" -> 2
     * glyphs), with and without HarfBuzz */
    if (have_uni) {
        SelectObject(dc, uni_font);
        GetGlyphIndicesW(dc, L"\xfb03", 1, &fb03, GGI_MARK_NONEXISTING_GLYPHS);
        if (fb03 != 0xffff && fb03) {
            w = shape_place_all(uni_font, L"office", 6, glyphs, &ng, lc, FALSE);
            CHECK(ng == 4 && glyphs[1] == fb03);
            CHECK(lc[0] == 0 && lc[1] == 1 && lc[2] == 1 && lc[3] == 1 && lc[4] == 2 && lc[5] == 3);
            /* fInhibitLigate: one glyph per character */
            w = shape_place_all(uni_font, L"office", 6, glyphs, &ng, lc, TRUE);
            CHECK(ng == 6 && glyphs[1] != fb03);
        } else printf("SKIP ligatures: DejaVu Sans without U+FB03\n");
    }
}

/* bug: ScriptPlace found the GPOS data of a run only among the last 8 shaped runs (shape a
 * paragraph, then place it: the first runs lost their mark offsets) */
static void test_place_many_runs(void)
{
    static const WCHAR bases[] = { 0x0628, 0x062a, 0x062b, 0x0646, 0x064a, 0x0633, 0x0634, 0x0635, 0x0636, 0x0637, 0x0638, 0x0639 };
    WORD glyphs[12][8], lc[8];
    SCRIPT_VISATTR va[12][8];
    int ng[12], i, k, nonzero = 0;
    SCRIPT_ITEM items[4];
    SCRIPT_CACHE sc = NULL;
    if (!have_uni) { printf("SKIP place-many: no Arabic font\n"); return; }
    SelectObject(dc, uni_font);
    for (i = 0; i < 12; i++) {
        WCHAR s[3] = { bases[i], 0x064e, bases[i] };   /* letter, fatha, letter */
        int ni;
        ScriptItemize(s, 3, 3, NULL, NULL, items, &ni);
        CHECKHR(ScriptShape(dc, &sc, s, 3, 8, &items[0].a, glyphs[i], lc, va[i], &ng[i]), S_OK);
    }
    for (i = 0; i < 12; i++) {
        WCHAR s[3] = { bases[i], 0x064e, bases[i] };
        int adv[8], adv2[8], ni;
        GOFFSET off[8], off2[8];
        SCRIPT_CACHE sc2 = NULL;
        WORD g2[8], lc2[8];
        SCRIPT_VISATTR va2[8];
        int ng2 = 0;
        ScriptItemize(s, 3, 3, NULL, NULL, items, &ni);
        CHECKHR(ScriptPlace(dc, &sc, glyphs[i], ng[i], va[i], &items[0].a, adv, off, NULL), S_OK);
        /* reference: shaped and placed right away */
        CHECKHR(ScriptShape(dc, &sc2, s, 3, 8, &items[0].a, g2, lc2, va2, &ng2), S_OK);
        CHECKHR(ScriptPlace(dc, &sc2, g2, ng2, va2, &items[0].a, adv2, off2, NULL), S_OK);
        CHECK(ng2 == ng[i]);
        for (k = 0; k < ng[i] && k < ng2; k++) {
            CHECK(adv[k] == adv2[k] && off[k].du == off2[k].du && off[k].dv == off2[k].dv);
            if (off2[k].du || off2[k].dv) nonzero++;
        }
        ScriptFreeCache(&sc2);
    }
    if (!nonzero) printf("NOTE place-many: no GPOS offsets in this font/shaper\n");
    ScriptFreeCache(&sc);
}

/* bug: the last ScriptFreeCache destroyed the cache, so ScriptStringAnalyse+Free (and any
 * stack-local SCRIPT_CACHE) rebuilt all font data on every call */
static void test_cache_reuse(void)
{
    SCRIPT_CACHE sc = NULL, again = NULL;
    SCRIPT_STRING_ANALYSIS ssa;
    LONG h;
    LARGE_INTEGER f, t0, t1;
    int i;
    double us;
    SelectObject(dc, latin_font);
    CHECKHR(ScriptCacheGetHeight(dc, &sc, &h), S_OK);
    void *first = sc;
    CHECKHR(ScriptFreeCache(&sc), S_OK);
    CHECK(sc == NULL);
    CHECKHR(ScriptCacheGetHeight(dc, &again, &h), S_OK);
    CHECK(again == first);   /* the idle cache is used again */
    {
        /* ...but behaves like a new one: widths not asked for with a DC since are E_PENDING without one */
        WORD g = 0;
        ABC abc;
        GetGlyphIndicesW(dc, L"W", 1, &g, 0);
        CHECKHR(ScriptGetGlyphABCWidth(dc, &again, g, &abc), S_OK);
        ScriptFreeCache(&again);
        CHECKHR(ScriptCacheGetHeight(dc, &again, &h), S_OK);
        CHECK(again == first);
        CHECKHR(ScriptGetGlyphABCWidth(NULL, &again, g, &abc), E_PENDING);
        CHECKHR(ScriptGetGlyphABCWidth(dc, &again, g, &abc), S_OK);
        CHECKHR(ScriptGetGlyphABCWidth(NULL, &again, g, &abc), S_OK);
    }
    ScriptFreeCache(&again);
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    for (i = 0; i < 200; i++) {
        ssa = NULL;
        CHECKHR(ScriptStringAnalyse(dc, L"Hello World", 11, 32, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &ssa), S_OK);
        ScriptStringFree(&ssa);
    }
    QueryPerformanceCounter(&t1);
    us = (double)(t1.QuadPart - t0.QuadPart) * 1e6 / f.QuadPart / 200;
    CHECK(us < 60);   /* was > 120 us per call with the font data rebuilt each time */
    if (us >= 60) printf("  ScriptStringAnalyse+Free %.1f us\n", us);
}

/* bug: ScriptStringOut redrew the whole item once per selected character (2000 characters:
 * a second per paint); the selection is one clipped draw per item */
static void test_string_selection(void)
{
    static WCHAR line[2000];
    SCRIPT_STRING_ANALYSIS ssa = NULL;
    BITMAPINFO bi;
    void *bits;
    HBITMAP bmp, oldbmp;
    RECT rc = { 0, 0, 200, 40 };
    int i, x2, x5, inside = 0, outside = 0, y;
    DWORD hl = GetSysColor(COLOR_HIGHLIGHT), want = ((hl & 0xff) << 16) | (hl & 0xff00) | ((hl >> 16) & 0xff);
    LARGE_INTEGER f, t0, t1;

    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 200; bi.bmiHeader.biHeight = -40;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    oldbmp = SelectObject(dc, bmp);
    SelectObject(dc, latin_font);
    FillRect(dc, &rc, GetStockObject(WHITE_BRUSH));
    SetBkMode(dc, TRANSPARENT); SetTextColor(dc, 0);
    CHECKHR(ScriptStringAnalyse(dc, L"abcdefgh", 8, 16, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &ssa), S_OK);
    ScriptStringCPtoX(ssa, 2, FALSE, &x2);
    ScriptStringCPtoX(ssa, 5, FALSE, &x5);
    CHECKHR(ScriptStringOut(ssa, 0, 0, 0, NULL, 2, 5, FALSE), S_OK);
    GdiFlush();
    /* highlight background exactly over characters 2..4 */
    for (y = 0; y < 16; y++) for (i = 0; i < 100; i++) {
        BOOL is_hl = (((DWORD *)bits)[y * 200 + i] & 0xffffff) == want;
        if (i >= x2 + 1 && i < x5 - 1 && y == 1) inside += is_hl;
        if ((i < x2 - 1 || i > x5) && is_hl) outside++;
    }
    CHECK(inside == x5 - x2 - 2);
    CHECK(outside == 0);
    ScriptStringFree(&ssa);
    /* select-all of a long line costs about one draw */
    for (i = 0; i < 2000; i++) line[i] = 'a' + i % 26;
    CHECKHR(ScriptStringAnalyse(dc, line, 2000, 3100, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &ssa), S_OK);
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    CHECKHR(ScriptStringOut(ssa, 0, 0, 0, NULL, 0, 2000, FALSE), S_OK);
    QueryPerformanceCounter(&t1);
    CHECK((t1.QuadPart - t0.QuadPart) * 1000 / f.QuadPart < 100);   /* was ~1 s */
    ScriptStringFree(&ssa);
    SelectObject(dc, oldbmp);
    DeleteObject(bmp);
}

/* bug: SSA_PASSWORD read cString characters of a one-character pString and drew '*' instead of it */
static void test_password(void)
{
    SYSTEM_INFO si;
    BYTE *page;
    DWORD oldp;
    WCHAR *pw;
    char *pwa;
    SCRIPT_STRING_ANALYSIS ssa = NULL, ref = NULL;
    GetSystemInfo(&si);
    page = VirtualAlloc(NULL, si.dwPageSize * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    VirtualProtect(page + si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &oldp);
    pw = (WCHAR *)(page + si.dwPageSize) - 1;   /* the last WCHAR before a guard page */
    *pw = 'W';
    SelectObject(dc, latin_font);
    CHECKHR(ScriptStringAnalyse(dc, L"WWWWWW", 6, 16, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &ref), S_OK);
    CHECKHR(ScriptStringAnalyse(dc, pw, 6, 16, -1, SSA_GLYPHS | SSA_PASSWORD, 0, NULL, NULL, NULL, NULL, NULL, &ssa), S_OK);
    CHECK(ssa && ref && ScriptString_pSize(ssa)->cx == ScriptString_pSize(ref)->cx);
    ScriptStringFree(&ssa);
    pwa = (char *)(page + si.dwPageSize) - 1;
    *pwa = 'W';
    CHECKHR(ScriptStringAnalyse(dc, pwa, 6, 16, 0, SSA_GLYPHS | SSA_PASSWORD, 0, NULL, NULL, NULL, NULL, NULL, &ssa), S_OK);
    CHECK(ssa && ScriptString_pSize(ssa)->cx == ScriptString_pSize(ref)->cx);
    ScriptStringFree(&ssa);
    ScriptStringFree(&ref);
    VirtualFree(page, 0, MEM_RELEASE);
}

static int ink_box(const DWORD *bits, int w, int h, int x0, int x1, int *left, int *right, int *top)
{
    int x, y, n = 0;
    *left = 1 << 20; *right = -1; *top = 1 << 20;
    for (y = 0; y < h; y++) for (x = x0; x < x1; x++)
        if ((bits[y * w + x] & 0xff) < 0x80) { n++; if (x < *left) *left = x; if (x > *right) *right = x; if (y < *top) *top = y; }
    return n;
}

/* bug: ScriptTextOut drew RTL runs in logical order unreversed and, with GOFFSETs, one
 * ExtTextOut per glyph at the pen (wrong with TA_RIGHT/TA_CENTER/TA_UPDATECP) */
static void test_textout_order_align(void)
{
    static const WCHAR hh[] = { 'H', 'H', 'H', 'H' };
    BITMAPINFO bi;
    void *bits;
    HBITMAP bmp, oldbmp;
    RECT rc = { 0, 0, 200, 40 };
    SCRIPT_CACHE sc = NULL;
    SCRIPT_ITEM items[4];
    WORD glyphs[8], lc[8];
    SCRIPT_VISATTR va[8];
    GOFFSET off[8];
    int adv[8], n = 0, i, total = 0, l0, r0, t0, l1, r1, t1;
    POINT cp;

    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 200; bi.bmiHeader.biHeight = -40;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    oldbmp = SelectObject(dc, bmp);
    SelectObject(dc, latin_font);
    SetBkMode(dc, TRANSPARENT); SetTextColor(dc, 0);
    ScriptItemize(hh, 4, 3, NULL, NULL, items, NULL);
    CHECKHR(ScriptShape(dc, &sc, hh, 4, 8, &items[0].a, glyphs, lc, va, &n), S_OK);
    CHECKHR(ScriptPlace(dc, &sc, glyphs, n, va, &items[0].a, adv, off, NULL), S_OK);
    for (i = 0; i < n; i++) total += adv[i];
    /* GOFFSET.dv moves a glyph up */
    FillRect(dc, &rc, GetStockObject(WHITE_BRUSH));
    off[1].dv = 3;
    CHECKHR(ScriptTextOut(dc, &sc, 10, 10, 0, NULL, &items[0].a, NULL, 0, glyphs, n, adv, NULL, off), S_OK);
    GdiFlush();
    ink_box(bits, 200, 40, 10, 10 + adv[0], &l0, &r0, &t0);
    ink_box(bits, 200, 40, 10 + adv[0], 10 + adv[0] + adv[1], &l1, &r1, &t1);
    CHECK(t1 == t0 - 3);
    /* TA_RIGHT: the run ends at x, offsets or not */
    FillRect(dc, &rc, GetStockObject(WHITE_BRUSH));
    SetTextAlign(dc, TA_RIGHT | TA_TOP);
    CHECKHR(ScriptTextOut(dc, &sc, 150, 10, 0, NULL, &items[0].a, NULL, 0, glyphs, n, adv, NULL, off), S_OK);
    GdiFlush();
    ink_box(bits, 200, 40, 0, 200, &l0, &r0, &t0);
    CHECK(r0 < 150 && l0 >= 150 - total);
    /* TA_UPDATECP: one run, the current position moves by the run's width */
    SetTextAlign(dc, TA_UPDATECP | TA_TOP | TA_LEFT);
    MoveToEx(dc, 20, 10, NULL);
    CHECKHR(ScriptTextOut(dc, &sc, 0, 0, 0, NULL, &items[0].a, NULL, 0, glyphs, n, adv, NULL, off), S_OK);
    GetCurrentPositionEx(dc, &cp);
    CHECK(cp.x == 20 + total && cp.y == 10);
    SetTextAlign(dc, TA_TOP | TA_LEFT);
    ScriptFreeCache(&sc);

    /* an RTL run in logical order looks like the same run in visual order */
    if (have_uni) {
        static const WCHAR heb[] = { 0x05d0, 0x05d1, 0x05d2, 0x05d3 };
        DWORD *copy = malloc(200 * 40 * 4);
        int ni, diff = 0, ink, k;
        SelectObject(dc, uni_font);
        SCRIPT_CONTROL ctl = { 0 }; SCRIPT_STATE st = { 0 };
        ScriptItemize(heb, 4, 3, &ctl, &st, items, &ni);
        CHECK(items[0].a.fRTL);
        CHECKHR(ScriptShape(dc, &sc, heb, 4, 8, &items[0].a, glyphs, lc, va, &n), S_OK);
        CHECKHR(ScriptPlace(dc, &sc, glyphs, n, va, &items[0].a, adv, off, NULL), S_OK);
        FillRect(dc, &rc, GetStockObject(WHITE_BRUSH));
        CHECKHR(ScriptTextOut(dc, &sc, 10, 10, 0, NULL, &items[0].a, NULL, 0, glyphs, n, adv, NULL, off), S_OK);
        GdiFlush();
        memcpy(copy, bits, 200 * 40 * 4);
        items[0].a.fLogicalOrder = 1;
        CHECKHR(ScriptShape(dc, &sc, heb, 4, 8, &items[0].a, glyphs, lc, va, &n), S_OK);
        CHECKHR(ScriptPlace(dc, &sc, glyphs, n, va, &items[0].a, adv, off, NULL), S_OK);
        FillRect(dc, &rc, GetStockObject(WHITE_BRUSH));
        CHECKHR(ScriptTextOut(dc, &sc, 10, 10, 0, NULL, &items[0].a, NULL, 0, glyphs, n, adv, NULL, off), S_OK);
        GdiFlush();
        for (k = 0; k < 200 * 40; k++) if (copy[k] != ((DWORD *)bits)[k]) diff++;
        ink = ink_box(bits, 200, 40, 0, 200, &l0, &r0, &t0);
        CHECK(ink > 20 && diff == 0);
        free(copy);
        ScriptFreeCache(&sc);
    }
    SelectObject(dc, oldbmp);
    DeleteObject(bmp);
}

/* bug: itemizing runs of joiners was quadratic (32000 x U+200D: 0.5 s); runs of more than
 * 65536 glyphs wrapped the WORD cluster map silently */
static void test_long_runs(void)
{
    int n = 70000, i, cnt = 0, ng = 12345;
    WCHAR *s = malloc(n * sizeof(WCHAR));
    SCRIPT_ITEM *items = malloc((n + 2) * sizeof(SCRIPT_ITEM));
    WORD *glyphs = malloc((n + 16) * sizeof(WORD)), *lc = malloc(n * sizeof(WORD));
    SCRIPT_VISATTR *va = malloc((n + 16) * sizeof(SCRIPT_VISATTR));
    SCRIPT_CACHE sc = NULL;
    SCRIPT_STRING_ANALYSIS ssa = NULL;
    LARGE_INTEGER f, t0, t1;
    SCRIPT_CONTROL ctl = { 0 };
    SCRIPT_STATE st = { 0 };

    for (i = 0; i < 32000; i++) s[i] = 0x200d;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    CHECKHR(ScriptItemize(s, 32000, n + 1, NULL, NULL, items, &cnt), S_OK);
    CHECKHR(ScriptItemize(s, 32000, n + 1, &ctl, &st, items, &cnt), S_OK);
    ctl.fMergeNeutralItems = 1; st.uBidiLevel = 1;
    for (i = 0; i < 32000; i++) s[i] = i & 1 ? ' ' : 0x200d;
    CHECKHR(ScriptItemize(s, 32000, n + 1, &ctl, &st, items, &cnt), S_OK);
    QueryPerformanceCounter(&t1);
    CHECK((t1.QuadPart - t0.QuadPart) * 1000 / f.QuadPart < 150);
    /* 70000 glyphs: E_OUTOFMEMORY, outputs untouched */
    for (i = 0; i < n; i++) s[i] = 'a' + i % 26;
    SelectObject(dc, latin_font);
    ScriptItemize(s, 10, 3, NULL, NULL, items, &cnt);
    lc[0] = 0x5555;
    CHECKHR(ScriptShape(dc, &sc, s, n, n + 16, &items[0].a, glyphs, lc, va, &ng), E_OUTOFMEMORY);
    CHECK(ng == 12345 && lc[0] == 0x5555);
    CHECKHR(ScriptShape(dc, &sc, s, 65536, n + 16, &items[0].a, glyphs, lc, va, &ng), S_OK);
    CHECK(ng == 65536 && lc[65535] == 65535);
    CHECKHR(ScriptStringAnalyse(dc, s, n, n + 16, -1, SSA_GLYPHS, 0, NULL, NULL, NULL, NULL, NULL, &ssa), E_OUTOFMEMORY);
    CHECK(ssa == NULL);
    ScriptFreeCache(&sc);
    free(s); free(items); free(glyphs); free(lc); free(va);
}

/* bug: one leading combining mark made every character of the text strong and even-levelled
 * (the loop tested sc[0] instead of each character) */
static void test_leading_mark(void)
{
    static const WCHAR text[] = { 0x0301, 0x05d0, 0x05d1, 0x05d2 };
    SCRIPT_ITEM items[8];
    SCRIPT_CONTROL ctl = { 0 };
    SCRIPT_STATE st = { 0 };
    int n = 0;
    CHECKHR(ScriptItemize(text, 4, 7, &ctl, &st, items, &n), S_OK);
    CHECK(n >= 1 && items[n - 1].a.fRTL && items[n - 1].a.s.uBidiLevel == 1 && items[n - 1].iCharPos <= 1);
}

/* a font whose cmap lists a subtable far outside the table (offset near 2^32: wrapped the
 * bounds check with a 32-bit size_t); the bad record is skipped */
static unsigned be16p(const BYTE *p) { return p[0] << 8 | p[1]; }
static DWORD be32p(const BYTE *p) { return (DWORD)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void test_hostile_cmap(void)
{
    HDC mdc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(mdc, latin_font);
    DWORD len = GetFontData(mdc, 0, 0, NULL, 0), count = 0;
    BYTE *b = len != GDI_ERROR ? malloc(len) : NULL, *cmap = NULL, *name = NULL;
    int i, patched = 0;
    SelectObject(mdc, old);
    if (!b || GetFontData(mdc, 0, 0, b, len) != len || !memcmp(b, "ttcf", 4)) { printf("SKIP hostile cmap\n"); free(b); DeleteDC(mdc); return; }
    for (i = 0; i < (int)be16p(b + 4); i++) {
        if (!memcmp(b + 12 + 16 * i, "cmap", 4)) cmap = b + be32p(b + 12 + 16 * i + 8);
        if (!memcmp(b + 12 + 16 * i, "name", 4)) name = b + be32p(b + 12 + 16 * i + 8);
    }
    if (cmap && name) {
        /* the font gets its own family name ("Zqtfc..."); one non-Windows record -> (3,10) at 0xFFFFFFF0 */
        int nrec = be16p(name + 2);
        BYTE *str = name + be16p(name + 4);
        for (i = 0; i < nrec; i++) {
            BYTE *r = name + 6 + 12 * i, *s;
            int id = be16p(r + 6), l = be16p(r + 8), k;
            if (id != 1 && id != 4 && id != 16) continue;
            s = str + be16p(r + 10);
            if (be16p(r) == 1) for (k = 0; k < l; k++) s[k] = "Zqtfc"[k % 5];
            else for (k = 0; k < l / 2; k++) { s[2 * k] = 0; s[2 * k + 1] = "Zqtfc"[k % 5]; }
        }
        for (i = 0; i < (int)be16p(cmap + 2); i++) {
            BYTE *r = cmap + 4 + 8 * i;
            if (be16p(r) == 3 && (be16p(r + 2) == 1 || be16p(r + 2) == 10)) continue;
            r[0] = 0; r[1] = 3; r[2] = 0; r[3] = 10; r[4] = r[5] = r[6] = 0xff; r[7] = 0xf0;
            patched = 1;
            break;
        }
    }
    if (patched) {
        HANDLE h = AddFontMemResourceEx(b, len, NULL, &count);
        LOGFONTA lf;
        memset(&lf, 0, sizeof lf);
        lf.lfHeight = -16; lf.lfCharSet = DEFAULT_CHARSET;
        strcpy(lf.lfFaceName, "Zqtfc");
        HFONT f = h ? CreateFontIndirectA(&lf) : NULL;
        if (f) {
            /* the family name may be longer: match any realized Zqtfc... face */
            WCHAR face[64];
            SCRIPT_CACHE sc = NULL;
            WORD g[3] = { 0 }, want[3] = { 0 };
            SelectObject(mdc, f);
            GetTextFaceW(mdc, 64, face);
            if (face[0] == 'Z') {
                GetGlyphIndicesW(mdc, L"AbZ", 3, want, 0);
                CHECKHR(ScriptGetCMap(mdc, &sc, L"AbZ", 3, 0, g), S_OK);
                CHECK(g[0] == want[0] && g[1] == want[1] && g[2] == want[2] && want[0]);
                ScriptFreeCache(&sc);
            } else printf("SKIP hostile cmap: memory font not selected (%ls)\n", face);
            SelectObject(mdc, old);
            DeleteObject(f);
        }
        if (h) RemoveFontMemResourceEx(h);
    } else printf("SKIP hostile cmap: no record to patch\n");
    free(b);
    DeleteDC(mdc);
}

/* ScriptBreak's per-thread ICU iterators are freed at thread exit (they leaked before) */
static DWORD WINAPI breaker(void *arg)
{
    SCRIPT_ITEM items[2];
    SCRIPT_LOGATTR la[11];
    ScriptItemize(L"Hello world", 11, 2, NULL, NULL, items, NULL);
    return ScriptBreak(L"Hello world", 11, &items[0].a, la) == S_OK && la[6].fSoftBreak ? 0 : 1;
}
static void test_break_threads(void)
{
    int i, bad = 0;
    for (i = 0; i < 64; i++) {
        DWORD code = 1;
        HANDLE t = CreateThread(NULL, 0, breaker, NULL, 0, NULL);
        WaitForSingleObject(t, 10000);
        GetExitCodeThread(t, &code);
        CloseHandle(t);
        bad += code != 0;
    }
    CHECK(bad == 0);
}

int main(void)
{
    WORD g = 0;
    dc = CreateCompatibleDC(NULL);
    latin_font = make_font("Liberation Sans", -16);
    uni_font = make_font("DejaVu Sans", -16);
    SelectObject(dc, uni_font);
    GetGlyphIndicesW(dc, L"\x05d0", 1, &g, 0);
    have_uni = g != 0;
    if (have_uni) { GetGlyphIndicesW(dc, L"\x0627", 1, &g, 0); have_uni = g != 0; }

    test_properties();
    test_is_complex();
    test_itemize();
    test_layout();
    test_cache();
    test_cmap();
    test_shape_place();
    test_complex();
    test_opentype();
    test_textout();
    test_xtox();
    test_widths_justify();
    test_break();
    test_digits();
    test_string();
    test_threads();
    test_plain_scripts();
    test_place_many_runs();
    test_cache_reuse();
    test_string_selection();
    test_password();
    test_textout_order_align();
    test_long_runs();
    test_leading_mark();
    test_hostile_cmap();
    test_break_threads();

    DeleteDC(dc);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("USP10 OK\n");
    return 0;
}
