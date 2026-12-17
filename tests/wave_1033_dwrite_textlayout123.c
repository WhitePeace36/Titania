/* Wave 1033: IDWriteTextLayout1/2/3 and IDWriteTextFormat2 (the last DirectWrite roadmap gap).
 *   - QI: a layout answers IDWriteTextLayout1-3 on its own pointer, IDWriteTextFormat1/2 on a second one;
 *     a format answers IDWriteTextFormat2.
 *   - pair kerning and character spacing are per-range formatting (ranges to ~0u as the other attributes,
 *     a range that overflows is E_INVALIDARG); pair kerning splits itemization (a mark no longer joins a
 *     base on the other side of the edge: Windows' clusters for "ae\x300d" go from 3 to 4); character spacing
 *     widens every cluster by leading + trailing (ApplyCharacterSpacing), up to the minimum advance, and the
 *     metrics and hit testing follow; a negative or non-finite minimum advance is E_INVALIDARG.
 *   - IDWriteTextLayout2: DWRITE_TEXT_METRICS1 (heightIncludingTrailingWhitespace: the height horizontally,
 *     trailing whitespace included for vertical text), IDWriteTextFormat1's state shared with the format vtable,
 *     font fallback AddRef'd and released.
 *   - IDWriteTextLayout3: InvalidateLayout, DWRITE_LINE_SPACING (leadingBefore in [0, 1], any line gap usage is
 *     kept, the three-value setter keeps leadingBefore and the gap usage), DWRITE_LINE_METRICS1 (leading above
 *     the ascent and below the descent; E_NOT_SUFFICIENT_BUFFER with the line count).
 * The Windows-observed expectations are those of Wine's dwrite layout tests (run on Windows); the leading
 * values follow Titania's model of the line box. Uses the SDK headers, so every call checks the vtable order. */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <dwrite_3.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define LAY(l) ((IDWriteTextLayout *)(l))   /* the IDWriteTextLayout overloads (C names the newest) */
#define CLOSE(a, b) (fabsf((a) - (b)) < 0.01f)

static IDWriteFactory2 *f;

/* the SDK's C macro for this slot expands its own vtable member name: call the slot itself */
static HRESULT metrics1(IDWriteTextLayout3 *l, DWRITE_TEXT_METRICS1 *m) { return (l->lpVtbl->IDWriteTextLayout2_GetMetrics)(l, m); }

static IDWriteTextFormat *format(void)
{
    IDWriteTextFormat *fmt = NULL;
    IDWriteFactory2_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 20.0f,
                                     L"en-us", &fmt);
    return fmt;
}
static IDWriteTextLayout3 *layout(IDWriteTextFormat *fmt, const WCHAR *s)
{
    IDWriteTextLayout *l = NULL; IDWriteTextLayout3 *l3 = NULL;
    if (IDWriteFactory2_CreateTextLayout(f, s, (UINT32)wcslen(s), fmt, 1000.0f, 1000.0f, &l) != S_OK || !l) return NULL;
    IDWriteTextLayout_SetWordWrapping(l, DWRITE_WORD_WRAPPING_NO_WRAP);
    IDWriteTextLayout_QueryInterface(l, &IID_IDWriteTextLayout3, (void **)&l3);
    IDWriteTextLayout_Release(l);
    return l3;
}
static UINT32 clusters(IDWriteTextLayout3 *l, DWRITE_CLUSTER_METRICS *m, UINT32 max)
{
    UINT32 n = 0;
    return IDWriteTextLayout3_GetClusterMetrics(l, m, max, &n) == S_OK ? n : 0;
}

static void test_qi(void)
{
    IDWriteTextFormat *fmt = format();
    IDWriteTextFormat2 *ff2 = NULL;
    IDWriteTextLayout *l = NULL; IDWriteTextLayout1 *l1 = NULL; IDWriteTextLayout2 *l2 = NULL; IDWriteTextLayout3 *l3 = NULL;
    IDWriteTextFormat1 *lf1 = NULL; IDWriteTextFormat2 *lf2 = NULL;
    CHECK(fmt != NULL);
    if (!fmt) return;
    CHECK(IDWriteTextFormat_QueryInterface(fmt, &IID_IDWriteTextFormat2, (void **)&ff2) == S_OK && ff2);
    CHECK(IDWriteFactory2_CreateTextLayout(f, L"a", 1, fmt, 100, 100, &l) == S_OK && l);
    if (l) {
        CHECK(IDWriteTextLayout_QueryInterface(l, &IID_IDWriteTextLayout1, (void **)&l1) == S_OK && (void *)l1 == (void *)l);
        CHECK(IDWriteTextLayout_QueryInterface(l, &IID_IDWriteTextLayout2, (void **)&l2) == S_OK && (void *)l2 == (void *)l);
        CHECK(IDWriteTextLayout_QueryInterface(l, &IID_IDWriteTextLayout3, (void **)&l3) == S_OK && (void *)l3 == (void *)l);
        CHECK(IDWriteTextLayout_QueryInterface(l, &IID_IDWriteTextFormat1, (void **)&lf1) == S_OK && lf1 && (void *)lf1 != (void *)l);
        CHECK(IDWriteTextLayout_QueryInterface(l, &IID_IDWriteTextFormat2, (void **)&lf2) == S_OK && lf2 && (void *)lf2 != (void *)l);
        if (lf1) { IDWriteTextLayout3 *back = NULL;   /* back from the format vtable */
            CHECK(IDWriteTextFormat1_QueryInterface(lf1, &IID_IDWriteTextLayout3, (void **)&back) == S_OK && (void *)back == (void *)l);
            if (back) IDWriteTextLayout3_Release(back);
        }
        if (l1) IDWriteTextLayout1_Release(l1);
        if (l2) IDWriteTextLayout2_Release(l2);
        if (l3) IDWriteTextLayout3_Release(l3);
        if (lf1) IDWriteTextFormat1_Release(lf1);
        if (lf2) IDWriteTextFormat2_Release(lf2);
        IDWriteTextLayout_Release(l);
    }
    if (ff2) IDWriteTextFormat2_Release(ff2);
    IDWriteTextFormat_Release(fmt);
}

static void test_pair_kerning(IDWriteTextFormat *fmt)
{
    IDWriteTextLayout3 *l = layout(fmt, L"abcdefgh");
    DWRITE_TEXT_RANGE r = { 7, 7 }; BOOL k = TRUE;
    CHECK(l != NULL);
    if (!l) return;
    CHECK(IDWriteTextLayout3_GetPairKerning(l, 0, &k, &r) == S_OK && !k && r.startPosition == 0 && r.length == ~0u);
    CHECK(IDWriteTextLayout3_GetPairKerning(l, 0, &k, NULL) == S_OK);
    CHECK(IDWriteTextLayout3_GetPairKerning(l, 0, NULL, &r) == E_INVALIDARG);   /* crashes on Windows */
    DWRITE_TEXT_RANGE set = { 2, 3 };
    CHECK(IDWriteTextLayout3_SetPairKerning(l, 5 /* any nonzero */, set) == S_OK);
    CHECK(IDWriteTextLayout3_GetPairKerning(l, 0, &k, &r) == S_OK && !k && r.startPosition == 0 && r.length == 2);
    CHECK(IDWriteTextLayout3_GetPairKerning(l, 3, &k, &r) == S_OK && k == TRUE && r.startPosition == 2 && r.length == 3);
    CHECK(IDWriteTextLayout3_GetPairKerning(l, 5, &k, &r) == S_OK && !k && r.startPosition == 5 && r.length == ~0u - 5);
    /* an empty range changes nothing; one past ~0u fails */
    set.startPosition = 0; set.length = 0;
    CHECK(IDWriteTextLayout3_SetPairKerning(l, TRUE, set) == S_OK);
    CHECK(IDWriteTextLayout3_GetPairKerning(l, 0, &k, &r) == S_OK && !k && r.length == 2);
    set.startPosition = 10; set.length = ~0u - 9;
    CHECK(IDWriteTextLayout3_SetPairKerning(l, TRUE, set) == E_INVALIDARG);
    set.length = ~0u - 10;
    CHECK(IDWriteTextLayout3_SetPairKerning(l, TRUE, set) == S_OK);
    CHECK(IDWriteTextLayout3_GetPairKerning(l, 10, &k, &r) == S_OK && k && r.startPosition == 10 && r.length == ~0u - 10);
    set.startPosition = 0; set.length = ~0u;
    CHECK(IDWriteTextLayout3_SetPairKerning(l, FALSE, set) == S_OK);
    CHECK(IDWriteTextLayout3_GetPairKerning(l, 3, &k, &r) == S_OK && !k && r.startPosition == 0 && r.length == ~0u);
    DWRITE_TEXT_METRICS tm;
    CHECK(IDWriteTextLayout_GetMetrics(LAY(l), &tm) == S_OK && tm.lineCount == 1 && tm.width > 0);
    IDWriteTextLayout3_Release(l);

    /* the kerning flag takes part in itemization: a combining mark split from its base is a cluster of its own */
    static const WCHAR mark[] = { 'a', 'e', 0x300, 'd', 0 };
    DWRITE_CLUSTER_METRICS cm[4];
    l = layout(fmt, mark);
    CHECK(l != NULL);
    if (!l) return;
    CHECK(clusters(l, cm, 4) == 3 && cm[1].length == 2);
    set.startPosition = 0; set.length = 2;
    CHECK(IDWriteTextLayout3_SetPairKerning(l, TRUE, set) == S_OK);
    CHECK(clusters(l, cm, 4) == 4 && cm[0].length == 1 && cm[1].length == 1 && cm[2].length == 1 && cm[3].length == 1);
    IDWriteTextLayout3_Release(l);
}

static void test_character_spacing(IDWriteTextFormat *fmt)
{
    IDWriteTextLayout3 *l = layout(fmt, L"abcd");
    DWRITE_CLUSTER_METRICS c0[4], c1[4];
    DWRITE_TEXT_METRICS m0, m1;
    DWRITE_HIT_TEST_METRICS ht;
    DWRITE_TEXT_RANGE r = { 9, 9 }, all = { 0, 4 };
    FLOAT lead = 2, trail = 2, mina = 2, x0, x1, y;
    UINT32 i;
    CHECK(l != NULL);
    if (!l) return;
    CHECK(IDWriteTextLayout3_GetCharacterSpacing(l, 500, &lead, &trail, &mina, &r) == S_OK && lead == 0 && trail == 0 && mina == 0
          && r.startPosition == 0 && r.length == ~0u);
    CHECK(IDWriteTextLayout3_GetCharacterSpacing(l, 0, &lead, &trail, &mina, NULL) == S_OK);
    CHECK(IDWriteTextLayout3_GetCharacterSpacing(l, 0, NULL, &trail, &mina, &r) == E_INVALIDARG);
    CHECK(IDWriteTextLayout3_GetCharacterSpacing(l, 0, &lead, NULL, &mina, &r) == E_INVALIDARG);
    CHECK(IDWriteTextLayout3_GetCharacterSpacing(l, 0, &lead, &trail, NULL, &r) == E_INVALIDARG);
    CHECK(clusters(l, c0, 4) == 4);
    CHECK(IDWriteTextLayout_GetMetrics(LAY(l), &m0) == S_OK);
    CHECK(IDWriteTextLayout3_HitTestTextPosition(l, 2, FALSE, &x0, &y, &ht) == S_OK);

    /* every cluster grows by leading + trailing; the layout, metrics and hit testing with it */
    CHECK(IDWriteTextLayout3_SetCharacterSpacing(l, 10, 15, 0, all) == S_OK);
    CHECK(clusters(l, c1, 4) == 4);
    for (i = 0; i < 4; i++) CHECK(CLOSE(c1[i].width, c0[i].width + 25) && c1[i].length == 1);
    CHECK(IDWriteTextLayout_GetMetrics(LAY(l), &m1) == S_OK && CLOSE(m1.width, m0.width + 100) && CLOSE(m1.widthIncludingTrailingWhitespace, m0.widthIncludingTrailingWhitespace + 100));
    CHECK(IDWriteTextLayout3_HitTestTextPosition(l, 2, FALSE, &x1, &y, &ht) == S_OK && CLOSE(x1, x0 + 50) && CLOSE(ht.width, c0[2].width + 25));
    CHECK(IDWriteTextLayout3_GetCharacterSpacing(l, 1, &lead, &trail, &mina, &r) == S_OK && lead == 10 && trail == 15 && mina == 0
          && r.startPosition == 0 && r.length == 4);
    CHECK(IDWriteTextLayout3_GetCharacterSpacing(l, 4, &lead, &trail, &mina, &r) == S_OK && lead == 0 && r.startPosition == 4 && r.length == ~0u - 4);

    /* the minimum advance on one cluster splits the range */
    DWRITE_TEXT_RANGE one = { 1, 1 };
    CHECK(IDWriteTextLayout3_SetCharacterSpacing(l, 0, 0, 100, one) == S_OK);
    CHECK(clusters(l, c1, 4) == 4 && CLOSE(c1[1].width, 100) && CLOSE(c1[0].width, c0[0].width + 25));
    CHECK(IDWriteTextLayout3_GetCharacterSpacing(l, 1, &lead, &trail, &mina, &r) == S_OK && lead == 0 && mina == 100 && r.startPosition == 1 && r.length == 1);
    CHECK(IDWriteTextLayout3_GetCharacterSpacing(l, 2, &lead, &trail, &mina, &r) == S_OK && lead == 10 && r.startPosition == 2 && r.length == 2);

    /* negative spacing tightens */
    CHECK(IDWriteTextLayout3_SetCharacterSpacing(l, -1, -1, 0, all) == S_OK);
    CHECK(clusters(l, c1, 4) == 4);
    for (i = 0; i < 4; i++) CHECK(CLOSE(c1[i].width, c0[i].width - 2));

    /* invalid values change nothing */
    const FLOAT nan = (FLOAT)NAN, inf = (FLOAT)INFINITY;
    CHECK(IDWriteTextLayout3_SetCharacterSpacing(l, 0, 0, -10, all) == E_INVALIDARG);
    CHECK(IDWriteTextLayout3_SetCharacterSpacing(l, 0, 0, nan, all) == E_INVALIDARG);
    CHECK(IDWriteTextLayout3_SetCharacterSpacing(l, 0, 0, inf, all) == E_INVALIDARG);
    CHECK(IDWriteTextLayout3_SetCharacterSpacing(l, nan, 0, 0, all) == E_INVALIDARG);
    CHECK(IDWriteTextLayout3_SetCharacterSpacing(l, 0, -inf, 0, all) == E_INVALIDARG);
    DWRITE_TEXT_RANGE over = { 1, ~0u };
    CHECK(IDWriteTextLayout3_SetCharacterSpacing(l, 1, 1, 0, over) == E_INVALIDARG);
    DWRITE_TEXT_RANGE empty = { 0, 0 };
    CHECK(IDWriteTextLayout3_SetCharacterSpacing(l, 50, 50, 0, empty) == S_OK);
    CHECK(IDWriteTextLayout3_GetCharacterSpacing(l, 0, &lead, &trail, &mina, &r) == S_OK && lead == -1 && trail == -1 && mina == 0 && r.length == 4);

    /* back to the defaults: the shaped widths again */
    CHECK(IDWriteTextLayout3_SetCharacterSpacing(l, 0, 0, 0, all) == S_OK);
    CHECK(clusters(l, c1, 4) == 4);
    for (i = 0; i < 4; i++) CHECK(CLOSE(c1[i].width, c0[i].width));
    CHECK(IDWriteTextLayout3_GetCharacterSpacing(l, 0, &lead, &trail, &mina, &r) == S_OK && r.startPosition == 0 && r.length == ~0u);
    IDWriteTextLayout3_Release(l);
}

static void test_layout2(IDWriteTextFormat *fmt)
{
    IDWriteTextLayout3 *l = layout(fmt, L"ab  ");
    DWRITE_TEXT_METRICS m;
    DWRITE_TEXT_METRICS1 m1;
    IDWriteTextFormat1 *f1 = NULL;
    CHECK(l != NULL);
    if (!l) return;
    CHECK(metrics1(l, (DWRITE_TEXT_METRICS1 *)NULL) == E_INVALIDARG);
    memset(&m1, 0xcc, sizeof m1);
    CHECK(IDWriteTextLayout_GetMetrics(LAY(l), &m) == S_OK && metrics1(l, &m1) == S_OK);
    CHECK(!memcmp(&m, &m1, sizeof m) && m1.heightIncludingTrailingWhitespace == m.height && m.widthIncludingTrailingWhitespace > m.width);

    /* IDWriteTextFormat1's state, one for both vtables */
    CHECK(IDWriteTextLayout3_QueryInterface(l, &IID_IDWriteTextFormat1, (void **)&f1) == S_OK && f1);
    CHECK(IDWriteTextLayout3_GetVerticalGlyphOrientation(l) == DWRITE_VERTICAL_GLYPH_ORIENTATION_DEFAULT);
    CHECK(IDWriteTextLayout3_SetVerticalGlyphOrientation(l, DWRITE_VERTICAL_GLYPH_ORIENTATION_STACKED) == S_OK);
    CHECK(IDWriteTextLayout3_SetVerticalGlyphOrientation(l, DWRITE_VERTICAL_GLYPH_ORIENTATION_STACKED + 1) == E_INVALIDARG);
    CHECK(IDWriteTextLayout3_GetVerticalGlyphOrientation(l) == DWRITE_VERTICAL_GLYPH_ORIENTATION_STACKED);
    if (f1) CHECK(IDWriteTextFormat1_GetVerticalGlyphOrientation(f1) == DWRITE_VERTICAL_GLYPH_ORIENTATION_STACKED);
    CHECK(IDWriteTextLayout3_GetLastLineWrapping(l) == TRUE);
    CHECK(IDWriteTextLayout3_SetLastLineWrapping(l, FALSE) == S_OK && IDWriteTextLayout3_GetLastLineWrapping(l) == FALSE);
    if (f1) CHECK(IDWriteTextFormat1_GetLastLineWrapping(f1) == FALSE);
    CHECK(IDWriteTextLayout3_GetOpticalAlignment(l) == DWRITE_OPTICAL_ALIGNMENT_NONE);
    CHECK(IDWriteTextLayout3_SetOpticalAlignment(l, DWRITE_OPTICAL_ALIGNMENT_NO_SIDE_BEARINGS) == S_OK);
    CHECK(IDWriteTextLayout3_SetOpticalAlignment(l, DWRITE_OPTICAL_ALIGNMENT_NO_SIDE_BEARINGS + 1) == E_INVALIDARG);
    CHECK(IDWriteTextLayout3_GetOpticalAlignment(l) == DWRITE_OPTICAL_ALIGNMENT_NO_SIDE_BEARINGS);
    CHECK(metrics1(l, &m1) == S_OK && m1.lineCount == 1);

    /* font fallback: AddRef'd when set and returned, released when replaced */
    IDWriteFontFallbackBuilder *b = NULL; IDWriteFontFallback *fb = NULL, *got = (IDWriteFontFallback *)1;
    CHECK(IDWriteTextLayout3_GetFontFallback(l, NULL) == E_INVALIDARG);
    CHECK(IDWriteTextLayout3_GetFontFallback(l, &got) == S_OK && got == NULL);
    CHECK(IDWriteFactory2_CreateFontFallbackBuilder(f, &b) == S_OK && b);
    if (b && IDWriteFontFallbackBuilder_CreateFontFallback(b, &fb) == S_OK && fb) {
        ULONG before = IDWriteFontFallback_AddRef(fb) - 1; IDWriteFontFallback_Release(fb);
        CHECK(IDWriteTextLayout3_SetFontFallback(l, fb) == S_OK);
        CHECK(IDWriteFontFallback_AddRef(fb) - 1 == before + 1); IDWriteFontFallback_Release(fb);
        CHECK(IDWriteTextLayout3_GetFontFallback(l, &got) == S_OK && got == fb);
        if (got) IDWriteFontFallback_Release(got);
        if (f1) { got = NULL; CHECK(IDWriteTextFormat1_GetFontFallback(f1, &got) == S_OK && got == fb); if (got) IDWriteFontFallback_Release(got); }
        CHECK(metrics1(l, &m1) == S_OK);
        CHECK(IDWriteTextLayout3_SetFontFallback(l, NULL) == S_OK);
        CHECK(IDWriteFontFallback_AddRef(fb) - 1 == before); IDWriteFontFallback_Release(fb);
        CHECK(IDWriteTextLayout3_GetFontFallback(l, &got) == S_OK && got == NULL);
        IDWriteFontFallback_Release(fb);
    } else CHECK(0);
    if (b) IDWriteFontFallbackBuilder_Release(b);
    if (f1) IDWriteTextFormat1_Release(f1);
    IDWriteTextLayout3_Release(l);

    /* vertical text: trailing whitespace runs down the page */
    l = layout(fmt, L"ab  ");
    if (!l) { CHECK(0); return; }
    CHECK(IDWriteTextLayout3_SetReadingDirection(l, DWRITE_READING_DIRECTION_TOP_TO_BOTTOM) == S_OK);
    CHECK(IDWriteTextLayout3_SetFlowDirection(l, DWRITE_FLOW_DIRECTION_RIGHT_TO_LEFT) == S_OK);
    CHECK(metrics1(l, &m1) == S_OK && m1.heightIncludingTrailingWhitespace > m1.height + 1);
    IDWriteTextLayout3_Release(l);
}

static void test_layout3(IDWriteTextFormat *fmt)
{
    IDWriteTextLayout3 *l = layout(fmt, L"a\nb");
    DWRITE_LINE_SPACING ls;
    DWRITE_LINE_METRICS lm[2];
    DWRITE_LINE_METRICS1 m1[2], d[2];
    DWRITE_TEXT_METRICS tm0, tm1;
    UINT32 n = 0;
    DWRITE_LINE_SPACING_METHOD method; FLOAT h, base;
    CHECK(l != NULL);
    if (!l) return;
    CHECK(IDWriteTextLayout_GetMetrics(LAY(l), &tm0) == S_OK);
    CHECK(IDWriteTextLayout3_InvalidateLayout(l) == S_OK);
    CHECK(IDWriteTextLayout_GetMetrics(LAY(l), &tm1) == S_OK && !memcmp(&tm0, &tm1, sizeof tm0));

    /* DWRITE_LINE_METRICS1: size query, short buffer, full fill */
    CHECK(IDWriteTextLayout3_GetLineMetrics(l, (DWRITE_LINE_METRICS1 *)NULL, 0, NULL) == E_INVALIDARG);
    CHECK(IDWriteTextLayout3_GetLineMetrics(l, (DWRITE_LINE_METRICS1 *)NULL, 0, &n) == E_NOT_SUFFICIENT_BUFFER && n == 2);
    n = 0;
    CHECK(IDWriteTextLayout3_GetLineMetrics(l, m1, 1, &n) == E_NOT_SUFFICIENT_BUFFER && n == 2);
    CHECK(IDWriteTextLayout_GetLineMetrics(LAY(l), lm, 2, &n) == S_OK && n == 2);
    CHECK(IDWriteTextLayout3_GetLineMetrics(l, d, 2, &n) == S_OK && n == 2);
    CHECK(!memcmp(&d[0], &lm[0], sizeof lm[0]) && !memcmp(&d[1], &lm[1], sizeof lm[1]));
    CHECK(d[0].length == 2 && d[0].newlineLength == 1 && d[1].length == 1 && d[0].leadingBefore >= 0 && CLOSE(d[0].leadingAfter, 0));
    const FLOAT h0 = d[0].height, b0 = d[0].baseline, lb0 = d[0].leadingBefore;

    /* DWRITE_LINE_SPACING */
    CHECK(IDWriteTextLayout3_GetLineSpacing(l, (DWRITE_LINE_SPACING *)NULL) == E_INVALIDARG);
    memset(&ls, 0xcc, sizeof ls);
    CHECK(IDWriteTextLayout3_GetLineSpacing(l, &ls) == S_OK && ls.method == DWRITE_LINE_SPACING_METHOD_DEFAULT && ls.height == 0 && ls.baseline == 0
          && ls.leadingBefore == 0 && ls.fontLineGapUsage == DWRITE_FONT_LINE_GAP_USAGE_DEFAULT);
    CHECK(IDWriteTextLayout3_SetLineSpacing(l, (const DWRITE_LINE_SPACING *)NULL) == E_INVALIDARG);
    DWRITE_LINE_SPACING bad = { DWRITE_LINE_SPACING_METHOD_PROPORTIONAL, 2, 1, -1, 0 };
    CHECK(IDWriteTextLayout3_SetLineSpacing(l, &bad) == E_INVALIDARG);
    bad.leadingBefore = 1.1f; CHECK(IDWriteTextLayout3_SetLineSpacing(l, &bad) == E_INVALIDARG);
    bad.leadingBefore = (FLOAT)NAN; CHECK(IDWriteTextLayout3_SetLineSpacing(l, &bad) == E_INVALIDARG);
    bad.leadingBefore = 0; bad.height = -1; CHECK(IDWriteTextLayout3_SetLineSpacing(l, &bad) == E_INVALIDARG);
    bad.height = (FLOAT)NAN; CHECK(IDWriteTextLayout3_SetLineSpacing(l, &bad) == E_INVALIDARG);
    bad.height = 2; bad.baseline = (FLOAT)NAN; CHECK(IDWriteTextLayout3_SetLineSpacing(l, &bad) == E_INVALIDARG);
    bad.baseline = 1; bad.method = DWRITE_LINE_SPACING_METHOD_PROPORTIONAL + 1; CHECK(IDWriteTextLayout3_SetLineSpacing(l, &bad) == E_INVALIDARG);
    CHECK(IDWriteTextLayout3_GetLineSpacing(l, &ls) == S_OK && ls.method == DWRITE_LINE_SPACING_METHOD_DEFAULT && ls.height == 0);

    /* proportional: the added leading goes below the line, above it, or shared */
    DWRITE_LINE_SPACING prop = { DWRITE_LINE_SPACING_METHOD_PROPORTIONAL, 2, 1, 0, DWRITE_FONT_LINE_GAP_USAGE_DEFAULT };
    CHECK(IDWriteTextLayout3_SetLineSpacing(l, &prop) == S_OK);
    CHECK(IDWriteTextLayout3_GetLineMetrics(l, m1, 2, &n) == S_OK && CLOSE(m1[0].height, 2 * h0) && CLOSE(m1[0].baseline, b0)
          && CLOSE(m1[0].leadingBefore, lb0) && CLOSE(m1[0].leadingAfter, h0));
    prop.leadingBefore = 1;
    CHECK(IDWriteTextLayout3_SetLineSpacing(l, &prop) == S_OK);
    CHECK(IDWriteTextLayout3_GetLineMetrics(l, m1, 2, &n) == S_OK && CLOSE(m1[0].height, 2 * h0) && CLOSE(m1[0].baseline, b0 + h0)
          && CLOSE(m1[0].leadingBefore, lb0 + h0) && CLOSE(m1[0].leadingAfter, 0));
    prop.leadingBefore = 0.5f;
    CHECK(IDWriteTextLayout3_SetLineSpacing(l, &prop) == S_OK);
    CHECK(IDWriteTextLayout3_GetLineMetrics(l, m1, 2, &n) == S_OK && CLOSE(m1[0].leadingBefore, lb0 + h0 / 2) && CLOSE(m1[0].leadingAfter, h0 / 2));
    CHECK(IDWriteTextLayout_GetMetrics(LAY(l), &tm1) == S_OK && CLOSE(tm1.height, 4 * h0));

    /* the three-value setter keeps leadingBefore and the gap usage; any gap usage is kept as given */
    prop.fontLineGapUsage = DWRITE_FONT_LINE_GAP_USAGE_ENABLED + 1;
    CHECK(IDWriteTextLayout3_SetLineSpacing(l, &prop) == S_OK);
    CHECK(IDWriteTextLayout_SetLineSpacing(LAY(l), DWRITE_LINE_SPACING_METHOD_UNIFORM, 30, 20) == S_OK);
    CHECK(IDWriteTextLayout_GetLineSpacing(LAY(l), &method, &h, &base) == S_OK && method == DWRITE_LINE_SPACING_METHOD_UNIFORM && h == 30 && base == 20);
    CHECK(IDWriteTextLayout3_GetLineSpacing(l, &ls) == S_OK && ls.method == DWRITE_LINE_SPACING_METHOD_UNIFORM && ls.height == 30 && ls.baseline == 20
          && ls.leadingBefore == 0.5f && ls.fontLineGapUsage == DWRITE_FONT_LINE_GAP_USAGE_ENABLED + 1);
    CHECK(IDWriteTextLayout3_GetLineMetrics(l, m1, 2, &n) == S_OK && m1[0].height == 30 && m1[0].baseline == 20
          && CLOSE(m1[0].leadingBefore + m1[0].leadingAfter, 30 - (h0 - lb0)));

    /* the font's line gap left out */
    DWRITE_LINE_SPACING nogap = { DWRITE_LINE_SPACING_METHOD_DEFAULT, 0, 0, 0, DWRITE_FONT_LINE_GAP_USAGE_DISABLED };
    CHECK(IDWriteTextLayout3_SetLineSpacing(l, &nogap) == S_OK);
    CHECK(IDWriteTextLayout3_GetLineMetrics(l, m1, 2, &n) == S_OK && CLOSE(m1[0].height, h0 - lb0) && CLOSE(m1[0].leadingBefore, 0));
    IDWriteTextLayout3_Release(l);

    /* a format's DWRITE_LINE_SPACING goes to its layouts */
    IDWriteTextFormat2 *f2 = NULL;
    CHECK(IDWriteTextFormat_QueryInterface(fmt, &IID_IDWriteTextFormat2, (void **)&f2) == S_OK && f2);
    if (!f2) return;
    DWRITE_LINE_SPACING fs = { DWRITE_LINE_SPACING_METHOD_PROPORTIONAL, 1.5f, 1, 0.25f, DWRITE_FONT_LINE_GAP_USAGE_ENABLED };
    CHECK(IDWriteTextFormat2_SetLineSpacing(f2, &fs) == S_OK);
    l = layout(fmt, L"x");
    CHECK(l != NULL);
    if (l) {
        CHECK(IDWriteTextLayout3_GetLineSpacing(l, &ls) == S_OK && ls.method == fs.method && ls.height == fs.height && ls.leadingBefore == 0.25f
              && ls.fontLineGapUsage == DWRITE_FONT_LINE_GAP_USAGE_ENABLED);
        IDWriteTextLayout3_Release(l);
    }
    DWRITE_LINE_SPACING def = { 0 };
    CHECK(IDWriteTextFormat2_SetLineSpacing(f2, &def) == S_OK);
    IDWriteTextFormat2_Release(f2);
}

int main(void)
{
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory2, (IUnknown **)&f) == S_OK && f);
    if (!f) return 1;
    IDWriteTextFormat *fmt = format();
    CHECK(fmt != NULL);
    if (fmt) {
        test_qi();
        test_pair_kerning(fmt);
        test_character_spacing(fmt);
        test_layout2(fmt);
        test_layout3(fmt);
        IDWriteTextFormat_Release(fmt);
    }
    IDWriteFactory2_Release(f);
    if (fails) { printf("WAVE_1033 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1033 OK\n");
    return 0;
}
