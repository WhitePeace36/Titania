/* usp10.dll (Uniscribe, src/usp10.cpp): itemization and bidi levels, shaping (HarfBuzz or the
 * cmap fallback), placement, drawing, carets and hit testing, justification, breaks, digit
 * substitution, OpenType tag queries, SCRIPT_CACHE lifetime and the ScriptString* layer.
 * Expected values follow Windows (Wine's usp10 tests, which run against Windows, as the reference).
 * Runs headless on a memory DC. */
#include <stdio.h>
#include <string.h>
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
    CHECKHR(ScriptLayout(0, levels, v2l, l2v), S_OK);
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
        CHECK(la[i].fWordStop == (i == 0 || i == 6));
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
        static const WCHAR star[] = { '*', '*', '*', '*', '*', '*', '*', '*', '*', '*' };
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

    DeleteDC(dc);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("USP10 OK\n");
    return 0;
}
