/* Wave 1440: DirectWrite takes every count, size, position and pointer of the program once.
 *
 * The program's objects (font face, inline object, trimming sign, font file, font face reference, text format, drawing
 * effect, font collection) and its other threads may change a structure, an array or the layout itself between two reads.
 * The call then goes on with what it read first: right results, nothing outside its blocks, no freed memory.
 *
 * Inferred for Windows (the old runtime ended the process or gave random results in each of them): the results are those
 * of the first read. A change before the first read or between two calls counts for the next call.
 *
 * No argument: every case. "NAME": one of them. */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <dwrite_3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c) && ++g_fail <= 20) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
static const DWRITE_TEXT_RANGE g_all = { 0, 1000 };
static IDWriteFactory3 *g_f;
static IDWriteFactory *g_f0;
static IDWriteFontFace *g_face;
static IDWriteTextFormat *g_fmt;

/* the program replaces methods of one object: it gets a copy of its vtable */
static void *own_vtable(void *obj)
{
    void **vt = malloc(128 * sizeof *vt);
    memcpy(vt, *(void ***)obj, 128 * sizeof *vt);
    return *(void ***)obj = vt;
}
static HRESULT STDMETHODCALLTYPE any_qi(IUnknown *o, REFIID r, void **out) { (void)r; *out = o; return S_OK; }
static HRESULT STDMETHODCALLTYPE no_qi(IUnknown *o, REFIID r, void **out) { (void)o; (void)r; *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE any_ref(IUnknown *o) { (void)o; return 1; }

static IDWriteFontFace *arial_font(DWRITE_FONT_WEIGHT weight)
{
    IDWriteFontCollection *c = NULL; IDWriteFontFamily *fam = NULL; IDWriteFont *font = NULL; IDWriteFontFace *face = NULL;
    UINT32 i = 0; BOOL ex = FALSE;
    CHECK(!IDWriteFactory_GetSystemFontCollection(g_f0, &c, FALSE) && !IDWriteFontCollection_FindFamilyName(c, L"Arial", &i, &ex), "Arial");
    CHECK(!IDWriteFontCollection_GetFontFamily(c, ex ? i : 0, &fam) && !IDWriteFontFamily_GetFirstMatchingFont(fam, weight, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font) && !IDWriteFont_CreateFontFace(font, &face), "face");
    IDWriteFont_Release(font); IDWriteFontFamily_Release(fam); IDWriteFontCollection_Release(c);
    return face;
}
static IDWriteFontFace *arial(void) { return arial_font(DWRITE_FONT_WEIGHT_NORMAL); }
static IDWriteTextLayout *layout(const WCHAR *text, FLOAT w)
{
    IDWriteTextLayout *l = NULL;
    CHECK(!IDWriteFactory_CreateTextLayout(g_f0, text, lstrlenW(text), g_fmt, w, 200, &l), "layout");
    return l;
}
static FLOAT text_width(IDWriteTextLayout *l) { DWRITE_TEXT_METRICS m = { 0 }; HRESULT hr = IDWriteTextLayout_GetMetrics(l, &m); CHECK(!hr, "%#lx", hr); return m.width; }

/* ---- another thread flips a value for a fifth of a second */
static struct { volatile LONG on; volatile ULONG_PTR *p; int size; ULONG_PTR a, b; } g_flip;
static DWORD WINAPI flip_thread(void *arg)
{
    (void)arg;
    for (int i = 0; g_flip.on; i++) {
        ULONG_PTR v = i & 1 ? g_flip.a : g_flip.b;
        if (g_flip.size == 2) *(volatile WORD *)g_flip.p = (WORD)v;
        else if (g_flip.size == 4) *(volatile DWORD *)g_flip.p = (DWORD)v;
        else *g_flip.p = v;
        for (int k = 0; k < (i * 7 & 63); k++) YieldProcessor();
    }
    return 0;
}
static HANDLE flip(void *p, int size, ULONG_PTR a, ULONG_PTR b)
{
    g_flip.p = p; g_flip.size = size; g_flip.a = a; g_flip.b = b; g_flip.on = 1;
    return CreateThread(NULL, 0, flip_thread, NULL, 0, NULL);
}
static void flip_end(HANDLE t) { g_flip.on = 0; WaitForSingleObject(t, INFINITE); CloseHandle(t); }
#define RACE(p, size, a, b) for (struct { HANDLE t; ULONGLONG end; } r_ = { flip(p, size, a, b), GetTickCount64() + 200 }; r_.t; ) \
    for (int more_ = 1; more_ || (flip_end(r_.t), r_.t = NULL); more_ = GetTickCount64() < r_.end)

/* ---- glyph runs: a method of the font face changes the count */
static DWRITE_GLYPH_RUN g_run;
static UINT32 g_count;
static HRESULT (STDMETHODCALLTYPE *g_advances)(IDWriteFontFace1 *, UINT32, const UINT16 *, INT32 *, BOOL);
static HRESULT (STDMETHODCALLTYPE *g_metrics)(IDWriteFontFace1 *, const UINT16 *, UINT32, DWRITE_GLYPH_METRICS *, BOOL);
static HRESULT STDMETHODCALLTYPE my_advances(IDWriteFontFace1 *f, UINT32 n, const UINT16 *g, INT32 *a, BOOL side)
{
    HRESULT hr = g_advances(f, n, g, a, side);
    if (g_count) g_run.glyphCount = g_count;
    return hr;
}
static HRESULT STDMETHODCALLTYPE my_metrics(IDWriteFontFace1 *f, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL side)
{
    HRESULT hr = g_metrics(f, g, n, m, side);
    if (g_count) g_run.glyphCount = g_count;
    return hr;
}
static void case_origins(void)
{
    enum { N = 64 };
    UINT16 g[N]; FLOAT adv[N]; UINT32 cp = 'W'; IDWriteFontFace *face = arial();
    IDWriteFactory4 *f4 = NULL; IDWriteFontFace1 *f1 = NULL;
    CHECK(!IDWriteFactory3_QueryInterface(g_f, &IID_IDWriteFactory4, (void **)&f4) && !IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace1, (void **)&f1), "interfaces");
    IDWriteFontFace_GetGlyphIndices(face, &cp, 1, g);
    for (int i = 0; i < N; i++) { g[i] = g[0]; adv[i] = 5; }
    IDWriteFontFace1Vtbl *vt = own_vtable(f1);
    g_advances = vt->GetDesignGlyphAdvances; vt->GetDesignGlyphAdvances = my_advances;
    g_metrics = vt->GetDesignGlyphMetrics; vt->GetDesignGlyphMetrics = my_metrics;
    for (int k = 0; k < 8; k++) {   /* right to left (the metrics too), with advances of its own, more or fewer glyphs */
        D2D1_POINT_2F at = { 100, 50 }, want[N], got[N];
        DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)f1, 20, 3, g, k & 2 ? adv : NULL, NULL, FALSE, k & 1 };
        memset(want, 0x55, sizeof want); memset(got, 0x55, sizeof got);
        g_run = run; g_count = 0;
        CHECK(!IDWriteFactory4_ComputeGlyphOrigins(f4, &g_run, DWRITE_MEASURING_MODE_NATURAL, at, NULL, want) && want[2].x != want[0].x, "origins %d", k);
        g_count = k & 4 ? 1 : N;
        CHECK(!IDWriteFactory4_ComputeGlyphOrigins(f4, &g_run, DWRITE_MEASURING_MODE_NATURAL, at, NULL, got), "origins %d", k);
        CHECK(!memcmp(got, want, sizeof got), "%d: the first count was 3, now %u; origins %g %g %g | %g", k, g_run.glyphCount, got[0].x, got[1].x, got[2].x, got[3].x);
    }
    g_count = 0;
    IDWriteFontFace1_Release(f1); IDWriteFontFace_Release(face); IDWriteFactory4_Release(f4);
}
/* the count changes while CreateGlyphRunAnalysis asks our own face */
static void case_analysis(void)
{
    enum { N = 8 };
    static UINT16 g[N]; UINT32 cp = ' ';
    IDWriteFontFace_GetGlyphIndices(g_face, &cp, 1, g);
    for (int i = 1; i < N; i++) g[i] = g[0];
    DWRITE_GLYPH_RUN run = { g_face, 20, 1, g, NULL, NULL, FALSE, 0 };
    RACE(&run.glyphCount, 4, 1, N) {
        IDWriteGlyphRunAnalysis *a = NULL; RECT r;
        HRESULT hr = IDWriteFactory_CreateGlyphRunAnalysis(g_f0, &run, 1, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0, 0, &a);
        CHECK(!hr && a, "%#lx", hr);
        if (!a) continue;
        CHECK(!IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(a, DWRITE_TEXTURE_CLEARTYPE_3x1, &r) && IsRectEmpty(&r), "blanks have no ink");
        IDWriteGlyphRunAnalysis_Release(a);
    }
}

/* ---- an inline object and a trimming sign that change the layout and ask it again */
static IDWriteTextLayout *g_lay;
static int g_change;   /* 1: at the next call */
static void change_layout(void)
{
    if (!g_change) return;
    g_change = 0;
    for (UINT32 i = 0; i < 40; i++) { DWRITE_TEXT_RANGE r = { i, 1 }; CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 20.0f + i, r), "size"); }
    CHECK(!IDWriteTextLayout_SetMaxWidth(g_lay, 90), "width");
    text_width(g_lay);
}
static HRESULT STDMETHODCALLTYPE io_draw(IDWriteInlineObject *o, void *c, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL s, BOOL t, IUnknown *e) { (void)o; (void)c; (void)r; (void)x; (void)y; (void)s; (void)t; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE io_metrics(IDWriteInlineObject *o, DWRITE_INLINE_OBJECT_METRICS *m) { (void)o; change_layout(); memset(m, 0, sizeof *m); m->width = m->height = m->baseline = 10; return S_OK; }
static HRESULT STDMETHODCALLTYPE io_over(IDWriteInlineObject *o, DWRITE_OVERHANG_METRICS *m) { (void)o; change_layout(); m->left = 1; m->top = 2; m->right = 3; m->bottom = 4; return S_OK; }
static HRESULT STDMETHODCALLTYPE io_brk(IDWriteInlineObject *o, DWRITE_BREAK_CONDITION *a, DWRITE_BREAK_CONDITION *b) { (void)o; *a = *b = DWRITE_BREAK_CONDITION_NEUTRAL; return S_OK; }
static IDWriteInlineObjectVtbl io_vtbl = { (void *)any_qi, (void *)any_ref, (void *)any_ref, io_draw, io_metrics, io_over, io_brk };
static IDWriteInlineObject g_io = { &io_vtbl };

static void case_overhang(void)
{
    DWRITE_OVERHANG_METRICS want, got, next, changed;
    g_lay = layout(L"one two three four five six seven", 60);
    for (UINT32 i = 0; i < 33; i += 4) { DWRITE_TEXT_RANGE r = { i, 1 }; CHECK(!IDWriteTextLayout_SetInlineObject(g_lay, &g_io, r), "inline"); }
    CHECK(!IDWriteTextLayout_GetOverhangMetrics(g_lay, &want), "overhang");
    g_change = 1;
    CHECK(!IDWriteTextLayout_GetOverhangMetrics(g_lay, &got) && !g_change, "overhang");
    CHECK(!memcmp(&want, &got, sizeof got), "%g %g %g %g, not %g %g %g %g", got.left, got.top, got.right, got.bottom, want.left, want.top, want.right, want.bottom);
    /* the change counts for the next call */
    CHECK(!IDWriteTextLayout_GetOverhangMetrics(g_lay, &next) && next.right != want.right, "%g", next.right);
    CHECK(!IDWriteTextLayout_SetMaxWidth(g_lay, 90) && !IDWriteTextLayout_GetOverhangMetrics(g_lay, &changed) && !memcmp(&next, &changed, sizeof next), "%g %g", next.right, changed.right);
    IDWriteTextLayout_Release(g_lay);
}
static void case_sign(void)
{
    DWRITE_TRIMMING tr = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
    const WCHAR *text = L"Wrapping is off in this long line";
    for (int k = 0; k < 2; k++) {   /* a hidden character; a point on the sign */
        FLOAT x = 0, y = 0, x2 = 0, y2 = 0; BOOL t = 0, in = 0, t2 = 0, in2 = 0; DWRITE_HIT_TEST_METRICS want, got, next, changed;
        g_lay = layout(text, 100);
        CHECK(!IDWriteTextLayout_SetWordWrapping(g_lay, DWRITE_WORD_WRAPPING_NO_WRAP) && !IDWriteTextLayout_SetTrimming(g_lay, &tr, &g_io), "trimming");
#define HIT(x, y, t, in, m) (k ? IDWriteTextLayout_HitTestPoint(g_lay, 95, 5, t, in, m) : IDWriteTextLayout_HitTestTextPosition(g_lay, 30, FALSE, x, y, m))
        CHECK(!HIT(&x, &y, &t, &in, &want) && want.isTrimmed && want.width == 10, "%d: the sign: %d %g", k, want.isTrimmed, want.width);
        g_change = 1;
        CHECK(!HIT(&x2, &y2, &t2, &in2, &got) && !g_change, "%d", k);
        CHECK(!memcmp(&want, &got, sizeof got) && x == x2 && y == y2 && t == t2 && in == in2, "%d: at %u %g..%g, not %u %g..%g", k,
              got.textPosition, got.left, got.width, want.textPosition, want.left, want.width);
        CHECK(!HIT(&x, &y, &t, &in, &next) && next.height > want.height, "%d: %g", k, next.height);
        CHECK(!IDWriteTextLayout_SetMaxWidth(g_lay, 90) && !HIT(&x, &y, &t, &in, &changed) && !memcmp(&next, &changed, sizeof next), "%d", k);
        IDWriteTextLayout_Release(g_lay);
    }
}

/* ---- the last Release of a drawing effect changes the layout: SetDrawingEffect is at work on its ranges */
static LONG g_refs;
static ULONG STDMETHODCALLTYPE fx_addref(IUnknown *o) { (void)o; return ++g_refs; }
static ULONG STDMETHODCALLTYPE fx_release(IUnknown *o)
{
    (void)o;
    if (--g_refs) return g_refs;
    CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 12, g_all), "size");   /* all ranges are the same now */
    return 0;
}
static IUnknownVtbl fx_vtbl = { any_qi, fx_addref, fx_release };
static IUnknown g_fx = { &fx_vtbl };
static void case_release(void)
{
    const WCHAR *text = L"abcdefghijklmnopqrst";
    g_lay = layout(text, 1000);
    FLOAT plain = text_width(g_lay), size = 0; DWRITE_TEXT_RANGE r = { 0, 0 };
    for (UINT32 i = 0; i < 20; i++) { r.startPosition = i; r.length = 1; CHECK(!IDWriteTextLayout_SetFontSize(g_lay, 20.0f + i, r), "size"); }
    r.startPosition = 7; g_refs = 1;
    CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, &g_fx, r), "effect");
    IUnknown_Release(&g_fx);
    CHECK(g_refs == 1, "%ld", g_refs);
    CHECK(!IDWriteTextLayout_SetDrawingEffect(g_lay, NULL, g_all) && !g_refs, "%ld", g_refs);
    CHECK(!IDWriteTextLayout_GetFontSize(g_lay, 7, &size, &r) && size == 12 && !r.startPosition && r.length >= 1000, "%g, %u for %u", size, r.startPosition, r.length);
    CHECK(text_width(g_lay) == plain, "%g %g", text_width(g_lay), plain);
    IDWriteTextLayout_Release(g_lay);
}

/* ---- the format's fallback is ours; the program's collection in it takes it away from the layout */
static IDWriteFontCollection *g_sys;
static HRESULT STDMETHODCALLTYPE co_family(IDWriteFontCollection *c, UINT32 i, IDWriteFontFamily **f) { (void)c; return IDWriteFontCollection_GetFontFamily(g_sys, i, f); }
static UINT32 STDMETHODCALLTYPE co_count(IDWriteFontCollection *c) { (void)c; return IDWriteFontCollection_GetFontFamilyCount(g_sys); }
static HRESULT STDMETHODCALLTYPE co_find(IDWriteFontCollection *c, const WCHAR *n, UINT32 *i, BOOL *ex)
{
    (void)c;
    if (g_change) {
        IDWriteTextLayout2 *l2 = NULL;
        g_change = 0;
        CHECK(!IDWriteTextLayout_QueryInterface(g_lay, &IID_IDWriteTextLayout2, (void **)&l2) && !IDWriteTextLayout2_SetFontFallback(l2, NULL), "SetFontFallback");
        IDWriteTextLayout2_Release(l2);
    }
    return IDWriteFontCollection_FindFamilyName(g_sys, n, i, ex);
}
static HRESULT STDMETHODCALLTYPE co_font(IDWriteFontCollection *c, IDWriteFontFace *f, IDWriteFont **o) { (void)c; return IDWriteFontCollection_GetFontFromFontFace(g_sys, f, o); }
static IDWriteFontCollectionVtbl co_vtbl = { (void *)no_qi, (void *)any_ref, (void *)any_ref, co_count, co_family, co_find, co_font };
static IDWriteFontCollection g_co = { &co_vtbl };
static void case_fallback(void)
{
    IDWriteFactory2 *f2 = NULL; const WCHAR *families[] = { L"No such family 1440", L"Arial" };
    static const DWRITE_UNICODE_RANGE all = { 0, 0x10FFFF };
    FLOAT want = 0;
    CHECK(!IDWriteFactory3_QueryInterface(g_f, &IID_IDWriteFactory2, (void **)&f2) && !IDWriteFactory_GetSystemFontCollection(g_f0, &g_sys, FALSE), "factory");
    for (int k = 0; k < 2; k++) {
        IDWriteFontFallbackBuilder *b = NULL; IDWriteFontFallback *fb = NULL; IDWriteTextLayout2 *l2 = NULL;
        CHECK(!IDWriteFactory2_CreateFontFallbackBuilder(f2, &b), "builder");
        for (int i = 0; i < 20; i++) CHECK(!IDWriteFontFallbackBuilder_AddMapping(b, &all, 1, families, 2, &g_co, NULL, NULL, 2), "mapping");
        CHECK(!IDWriteFontFallbackBuilder_CreateFontFallback(b, &fb), "fallback");
        IDWriteFontFallbackBuilder_Release(b);
        g_lay = layout(L"a\x65e5\x672c z", 1000);   /* CJK is not in Arial */
        CHECK(!IDWriteTextLayout_QueryInterface(g_lay, &IID_IDWriteTextLayout2, (void **)&l2) && !IDWriteTextLayout2_SetFontFallback(l2, fb), "fallback");
        IDWriteFontFallback_Release(fb); IDWriteTextLayout2_Release(l2);
        g_change = k;
        FLOAT w = text_width(g_lay);
        if (!k) want = w;
        CHECK(w == want && !g_change, "%g, not %g", w, want);
        IDWriteTextLayout_Release(g_lay);
    }
    IDWriteFontCollection_Release(g_sys); IDWriteFactory2_Release(f2);
}

/* ---- a format of the program: the name does not end where its length says */
static HRESULT STDMETHODCALLTYPE fm_name(IDWriteTextFormat *f, WCHAR *n, UINT32 size) { (void)f; for (UINT32 i = 0; i < size; i++) n[i] = 'A' + i % 26; return S_OK; }
static UINT32 STDMETHODCALLTYPE fm_five(IDWriteTextFormat *f) { (void)f; return 5; }
static UINT32 STDMETHODCALLTYPE fm_huge(IDWriteTextFormat *f) { (void)f; return 0x7FFFFFF0; }
static HRESULT STDMETHODCALLTYPE fm_none(IDWriteTextFormat *f, WCHAR *n, UINT32 size) { (void)f; (void)n; (void)size; return S_OK; }
static void case_format(void)
{
    IDWriteTextFormat *t = NULL; IDWriteTextLayout *l = NULL; UINT32 n = 0; WCHAR name[16];
    CHECK(!IDWriteFactory_CreateTextFormat(g_f0, L"Arial", NULL, 400, 0, 5, 12, L"en-us", &t), "format");
    IDWriteTextFormatVtbl *vt = own_vtable(t), was = *vt;
    vt->GetFontFamilyNameLength = fm_five; vt->GetFontFamilyName = fm_name; vt->GetLocaleNameLength = fm_five; vt->GetLocaleName = fm_name;
    CHECK(!IDWriteFactory_CreateTextLayout(g_f0, L"abc", 3, t, 100, 100, &l), "layout");
    if (l) {
        CHECK(!IDWriteTextLayout_GetFontFamilyNameLength(l, 0, &n, NULL) && n == 5, "%u", n);
        CHECK(!IDWriteTextLayout_GetFontFamilyName(l, 0, name, 16, NULL) && !lstrcmpW(name, L"ABCDE"), "%ls", name);
        CHECK(!IDWriteTextLayout_GetLocaleNameLength(l, 0, &n, NULL) && n == 5, "%u", n);
        IDWriteTextLayout_Release(l);
    }
    *vt = was;
    IDWriteTextFormat_Release(t);
}
static void case_length(void)   /* no memory for such a name: an error, not the end of the process */
{
    for (int k = 0; k < 2; k++) {
        IDWriteTextFormat *t = NULL; IDWriteTextLayout *l = NULL;
        CHECK(!IDWriteFactory_CreateTextFormat(g_f0, L"Arial", NULL, 400, 0, 5, 12, L"en-us", &t), "format");
        IDWriteTextFormatVtbl *vt = own_vtable(t), was = *vt;
        if (k) { vt->GetLocaleNameLength = fm_huge; vt->GetLocaleName = fm_none; }
        else { vt->GetFontFamilyNameLength = fm_huge; vt->GetFontFamilyName = fm_none; }
        HRESULT hr = IDWriteFactory_CreateTextLayout(g_f0, L"abc", 3, t, 100, 100, &l);
        CHECK(FAILED(hr) && !l, "%#lx", hr);
        *vt = was;
        IDWriteTextFormat_Release(t);
    }
}

static void case_locale(void)   /* 84 characters at most, whatever another thread does to the text */
{
    WCHAR name[101]; IDWriteTextLayout *l = layout(L"abc", 100); UINT32 n = 0;
    for (int i = 0; i < 100; i++) name[i] = 'a';
    name[100] = 0;
    RACE(&name[80], 2, 'a', 0) {
        HRESULT hr = IDWriteTextLayout_SetLocaleName(l, name, g_all);
        CHECK((!hr || hr == E_INVALIDARG) && !IDWriteTextLayout_GetLocaleNameLength(l, 0, &n, NULL) && n < 85, "%#lx, %u", hr, n);
    }
    IDWriteTextLayout_Release(l);
}

/* ---- the cluster map: changed by the font face, and by another thread */
static UINT16 g_map[4];
static HRESULT STDMETHODCALLTYPE ka_glyph(IDWriteFontFace1 *f, const UINT32 *cp, UINT32 n, UINT16 *g) { (void)f; (void)cp; while (n--) g[n] = 9; return S_OK; }
static HRESULT STDMETHODCALLTYPE ka_metrics(IDWriteFontFace1 *f, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL side)
{
    (void)f; (void)g; (void)side;
    while (n--) { memset(&m[n], 0, sizeof *m); m[n].advanceWidth = 100; }
    g_map[1] = g_map[2] = g_map[3] = 0xFFF0;
    return S_OK;
}
static IDWriteTextAnalyzer1 *analyzer(void)
{
    IDWriteTextAnalyzer *a = NULL; IDWriteTextAnalyzer1 *a1 = NULL;
    CHECK(!IDWriteFactory_CreateTextAnalyzer(g_f0, &a) && !IDWriteTextAnalyzer_QueryInterface(a, &IID_IDWriteTextAnalyzer1, (void **)&a1), "analyzer");
    IDWriteTextAnalyzer_Release(a);
    return a1;
}
static void case_justified(void)
{
    IDWriteTextAnalyzer1 *a = analyzer(); IDWriteFontFace *face = arial(); IDWriteFontFace1 *f1 = NULL;
    DWRITE_SCRIPT_ANALYSIS sa = { 0 }; DWRITE_SCRIPT_PROPERTIES sp = { 0 };
    for (sa.script = 0; sa.script < 300 && (IDWriteTextAnalyzer1_GetScriptProperties(a, sa, &sp) || sp.justificationCharacter != 0x0640); sa.script++) {}
    CHECK(sa.script < 300, "no script with a tatweel");
    CHECK(!IDWriteFontFace_QueryInterface(face, &IID_IDWriteFontFace1, (void **)&f1), "face");
    IDWriteFontFace1Vtbl *vt = own_vtable(f1);
    vt->GetGlyphIndices = (void *)ka_glyph; vt->GetDesignGlyphMetrics = (void *)ka_metrics;
    UINT16 g[4] = { 20, 21, 22, 23 }, out_map[4], out_g[8]; FLOAT adv[4] = { 5, 5, 5, 5 }, just[4] = { 5, 5, 5, 5 }, out_adv[8];
    DWRITE_GLYPH_OFFSET off[4] = { { 0 } }, out_off[8]; DWRITE_SHAPING_GLYPH_PROPERTIES gp[4]; UINT32 n = 0;
    memset(gp, 0, sizeof gp);
    for (int i = 0; i < 4; i++) { g_map[i] = (UINT16)i; gp[i].isClusterStart = 1; }
    HRESULT hr = IDWriteTextAnalyzer1_GetJustifiedGlyphs(a, (IDWriteFontFace *)f1, 10, sa, 4, 4, 8, g_map, g, adv, just, off, gp, &n, out_map, out_g, out_adv, out_off);
    CHECK(!hr && n == 4 && g_map[1] == 0xFFF0, "%#lx %u", hr, n);
    for (int i = 0; i < 4; i++) CHECK(out_map[i] == i && out_g[i] == g[i], "%d: %u, glyph %u", i, out_map[i], out_g[i]);
    IDWriteFontFace1_Release(f1); IDWriteFontFace_Release(face); IDWriteTextAnalyzer1_Release(a);
}
static void case_spacing(void)
{
    enum { N = 60000 };
    IDWriteTextAnalyzer1 *a = analyzer();
    FLOAT *adv = calloc(N + 8, sizeof *adv), *out = calloc(N + 8, sizeof *out); DWRITE_GLYPH_OFFSET *off = calloc(N + 8, sizeof *off), *oo = calloc(N + 8, sizeof *oo);
    DWRITE_SHAPING_GLYPH_PROPERTIES *gp = calloc(N + 8, sizeof *gp);
    int bad = 0; HRESULT odd = S_OK; UINT16 map[4] = { 0, 1, 2, 3 };
    RACE(&map[2], 2, 2, N) {
        HRESULT hr = IDWriteTextAnalyzer1_ApplyCharacterSpacing(a, 1, 1, 0, 4, 4, map, adv, off, gp, out, oo);
        if (hr != S_OK && hr != E_INVALIDARG) odd = hr;
        for (int i = 4; i < N; i += 997) bad += out[i] != 0;
        bad += out[4] != 0 || out[N - 1] != 0;
    }
    CHECK(!odd && !bad, "%#lx, %d writes behind the glyphs", odd, bad);
    free(adv); free(out); free(off); free(oo); free(gp);
    IDWriteTextAnalyzer1_Release(a);
}

/* ---- a WOFF file whose table directory changes */
static void be32(BYTE *p, UINT32 v) { p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v; }
static UINT32 rd32(const BYTE *p) { return (UINT32)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void case_woff(void)
{
    enum { TABLES = 60, BIG = 0x4000, DATA = 44 + 20 * TABLES, SIZE = DATA + BIG };
    static BYTE f[SIZE]; IDWriteFactory5 *f5 = NULL; int bad = 0; HRESULT odd = S_OK;
    CHECK(!IDWriteFactory3_QueryInterface(g_f, &IID_IDWriteFactory5, (void **)&f5), "factory");
    memcpy(f, "wOFF", 4); be32(f + 4, 0x10000); be32(f + 8, SIZE); f[13] = TABLES; be32(f + 16, SIZE);
    for (int i = 0; i < TABLES; i++) { BYTE *e = f + 44 + 20 * i; be32(e, 0x61616161 + i); be32(e + 4, DATA); be32(e + 8, 16); be32(e + 12, 16); }
    /* the last table: 16 bytes as they are, or a compressed length above the full one (refused), or BIG bytes */
    BYTE *last = f + 44 + 20 * (TABLES - 1);
    be32(last + 8, 16);
    ULONG_PTR small, big; BYTE v[4];
    be32(v, 16); small = *(DWORD *)v; be32(v, BIG); big = *(DWORD *)v;
    RACE(last + 12, 4, small, big) {
        IDWriteFontFileStream *s = NULL;
        *(volatile DWORD *)(last + 8) = (DWORD)(GetTickCount64() & 1 ? small : big);
        HRESULT hr = IDWriteFactory5_UnpackFontFile(f5, DWRITE_CONTAINER_TYPE_WOFF, f, SIZE, &s);
        if (hr && hr != DWRITE_E_FILEFORMAT) odd = hr;
        if (!s) continue;
        /* the file is as large as its directory says */
        UINT64 n = 0, sum = 12 + 16 * TABLES; const void *p = NULL; void *ctx = NULL;
        IDWriteFontFileStream_GetFileSize(s, &n);
        if (IDWriteFontFileStream_ReadFileFragment(s, &p, 0, n, &ctx)) bad++;
        else { for (int i = 0; i < TABLES; i++) sum += rd32((const BYTE *)p + 12 + 16 * i + 12); bad += sum != n; IDWriteFontFileStream_ReleaseFileFragment(s, ctx); }
        IDWriteFontFileStream_Release(s);
    }
    CHECK(!odd && !bad, "%#lx, %d files with a directory for another size", odd, bad);
    IDWriteFactory5_Release(f5);
}

/* ---- font sets: indices and property ids */
static IDWriteFontSet1 *system_set(void)
{
    IDWriteFontSet *s = NULL; IDWriteFontSet1 *s1 = NULL;
    CHECK(!IDWriteFactory3_GetSystemFontSet(g_f, &s) && !IDWriteFontSet_QueryInterface(s, &IID_IDWriteFontSet1, (void **)&s1), "font set");
    IDWriteFontSet_Release(s);
    return s1;
}
static void case_indices(void)
{
    IDWriteFontSet1 *s = system_set(); UINT32 idx[2] = { 0, 0 };
    RACE(&idx[1], 4, 0, 0x00FFFFFF) {
        IDWriteFontSet1 *r = NULL; HRESULT hr = IDWriteFontSet1_GetFilteredFonts__(s, idx, 2, &r);
        CHECK(hr == (r ? S_OK : E_INVALIDARG) && (!r || IDWriteFontSet1_GetFontCount(r) == 2), "%#lx", hr);
        if (r) IDWriteFontSet1_Release(r);
    }
    IDWriteFontSet1_Release(s);
}
static void case_match(void)
{
    IDWriteFontSet1 *s = system_set(); DWRITE_FONT_PROPERTY p = { DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME, L"No such family 1440", L"" };
    RACE(&p.propertyId, 4, p.propertyId, 0x00FFFFFF) {
        IDWriteFontSet *r = NULL; UINT32 n = 0;
        HRESULT hr = IDWriteFontSet_GetMatchingFonts((IDWriteFontSet *)s, &p, 1, &r);
        CHECK(hr == (r ? S_OK : E_INVALIDARG) && (!r || !IDWriteFontSet_GetFontCount(r)), "%#lx, %u fonts", hr, r ? IDWriteFontSet_GetFontCount(r) : 0);
        if (r) IDWriteFontSet_Release(r);
        hr = IDWriteFontSet1_GetPropertyOccurrenceCount(s, &p, &n);
        CHECK((!hr || hr == E_INVALIDARG) && !n, "%#lx, %u fonts", hr, n);
    }
    IDWriteFontSet1_Release(s);
}
static DWRITE_FONT_PROPERTY g_prop[2];
static HRESULT STDMETHODCALLTYPE fr_face(IDWriteFontFaceReference *r, IDWriteFontFace3 **f) { (void)r; *f = NULL; return E_FAIL; }
static UINT32 STDMETHODCALLTYPE fr_zero(IDWriteFontFaceReference *r) { (void)r; return 0; }
static HRESULT STDMETHODCALLTYPE fr_file(IDWriteFontFaceReference *r, IDWriteFontFile **f) { (void)r; *f = NULL; g_prop[0].propertyId = g_prop[1].propertyId = 0x4000; return E_FAIL; }
static IDWriteFontFaceReferenceVtbl fr_vtbl = { .QueryInterface = (void *)no_qi, .AddRef = (void *)any_ref, .Release = (void *)any_ref,
    .CreateFontFace = fr_face, .GetFontFaceIndex = fr_zero, .GetSimulations = (void *)fr_zero, .GetFontFile = fr_file };
static IDWriteFontFaceReference g_fr = { &fr_vtbl };
static ULONG (STDMETHODCALLTYPE *g_file_addref)(IDWriteFontFile *);
static ULONG STDMETHODCALLTYPE file_addref(IDWriteFontFile *f) { g_prop[0].propertyId = g_prop[1].propertyId = 0x4000; return g_file_addref(f); }
static void case_builder(void)
{
    static const DWRITE_FONT_PROPERTY props[2] = { { DWRITE_FONT_PROPERTY_ID_WEIGHT_STRETCH_STYLE_FAMILY_NAME, L"Mine", L"en-us" }, { DWRITE_FONT_PROPERTY_ID_WEIGHT, L"700", L"" } };
    IDWriteFactory6 *f6 = NULL; IDWriteFontSetBuilder2 *b = NULL; IDWriteFontSet *s = NULL; UINT32 n = 0; UINT32 one = 1;
    IDWriteFontFile *file = NULL; IDWriteFontFace *face = arial();
    CHECK(!IDWriteFactory3_QueryInterface(g_f, &IID_IDWriteFactory6, (void **)&f6) && !IDWriteFactory6_CreateFontSetBuilder(f6, &b), "builder");
    CHECK(!IDWriteFontFace_GetFiles(face, &one, &file), "file");
    memcpy(g_prop, props, sizeof props);
    HRESULT hr = IDWriteFontSetBuilder2_AddFontFaceReference_(b, &g_fr, g_prop, 2);
    CHECK(!hr && g_prop[0].propertyId == 0x4000, "%#lx", hr);
    IDWriteFontFileVtbl *vt = own_vtable(file);
    g_file_addref = vt->AddRef; vt->AddRef = file_addref;
    memcpy(g_prop, props, sizeof props);
    hr = IDWriteFontSetBuilder2_AddFont(b, file, 0, DWRITE_FONT_SIMULATIONS_NONE, NULL, 0, NULL, 0, g_prop, 2);
    CHECK(!hr && g_prop[0].propertyId == 0x4000, "%#lx", hr);
    vt->AddRef = g_file_addref;
    CHECK(!IDWriteFontSetBuilder2_CreateFontSet(b, &s) && IDWriteFontSet_GetFontCount(s) == 2, "set");
    for (int i = 0; s && i < 2; i++) CHECK(!IDWriteFontSet_GetPropertyOccurrenceCount(s, &props[i], &n) && n == 2, "property %d: %u fonts", i, n);
    if (s) IDWriteFontSet_Release(s);
    IDWriteFontSetBuilder2_Release(b); IDWriteFactory6_Release(f6); IDWriteFontFile_Release(file); IDWriteFontFace_Release(face);
}

/* ---- the list of files: the face's glyphs and the file it names belong together */
static INT32 i_width(IDWriteFontFace *face)
{
    UINT32 cp = 'i'; UINT16 g = 0; DWRITE_GLYPH_METRICS m = { 0 };
    CHECK(!IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &g) && !IDWriteFontFace_GetDesignGlyphMetrics(face, &g, 1, &m, FALSE), "width");
    return m.advanceWidth;
}
static void case_file(void)
{
    IDWriteFontFile *f[2] = { NULL }, *list[1]; INT32 w[2]; UINT32 one = 1, idx = 0; DWRITE_FONT_FACE_TYPE type = DWRITE_FONT_FACE_TYPE_UNKNOWN; int bad = 0;
    IDWriteFontFace_Release(g_face);   /* no face of these files is left, so that each call makes one */
    for (int i = 0; i < 2; i++) {
        IDWriteFontFace *face = arial_font(i ? DWRITE_FONT_WEIGHT_BOLD : DWRITE_FONT_WEIGHT_NORMAL);
        type = IDWriteFontFace_GetType(face); idx = IDWriteFontFace_GetIndex(face); w[i] = i_width(face);
        CHECK(!IDWriteFontFace_GetFiles(face, &one, &f[i]), "file");
        IDWriteFontFace_Release(face);
    }
    CHECK(w[0] != w[1], "Arial and Arial Bold have an i of %d", w[0]);
    list[0] = f[0];
    RACE(list, sizeof(void *), (ULONG_PTR)f[0], (ULONG_PTR)f[1]) {
        IDWriteFontFace *face = NULL; IDWriteFontFile *of = NULL;
        HRESULT hr = IDWriteFactory_CreateFontFace(g_f0, type, 1, list, idx, DWRITE_FONT_SIMULATIONS_NONE, &face);
        CHECK(!hr && !IDWriteFontFace_GetFiles(face, &one, &of), "%#lx", hr);
        if (of) { bad += i_width(face) != w[of == f[1]]; IDWriteFontFile_Release(of); }
        if (face) IDWriteFontFace_Release(face);
    }
    CHECK(!bad, "%d faces with the glyphs of another file", bad);
    IDWriteFontFile_Release(f[0]); IDWriteFontFile_Release(f[1]);
    g_face = arial();
}
/* ---- a file name that changes: a key that names no file opens none */
static void case_path(void)
{
    WCHAR path[MAX_PATH]; IDWriteFontFile *file = NULL; IDWriteFontFileLoader *l = NULL; IDWriteLocalFontFileLoader *ll = NULL; const void *key = NULL;
    UINT32 one = 1, size = 0, n = 0; FILETIME t = { 0 }; int bad = 0;
    CHECK(!IDWriteFontFace_GetFiles(g_face, &one, &file) && !IDWriteFontFile_GetLoader(file, &l) && !IDWriteFontFileLoader_QueryInterface(l, &IID_IDWriteLocalFontFileLoader, (void **)&ll), "loader");
    CHECK(!IDWriteFontFile_GetReferenceKey(file, &key, &size) && !IDWriteLocalFontFileLoader_GetFilePathLengthFromKey(ll, key, size, &n) &&
          !IDWriteLocalFontFileLoader_GetFilePathFromKey(ll, key, size, path, MAX_PATH) && !IDWriteLocalFontFileLoader_GetLastWriteTimeFromKey(ll, key, size, &t), "path");
    RACE(&path[n - 1], 2, path[n - 1], '~') {
        IDWriteFontFile *f = NULL; WCHAR got[MAX_PATH] = L""; BOOL sup = FALSE; DWRITE_FONT_FILE_TYPE ft; DWRITE_FONT_FACE_TYPE fc; UINT32 faces;
        CHECK(!IDWriteFactory_CreateFontFileReference(g_f0, path, &t, &f), "reference");
        if (!f) continue;
        CHECK(!IDWriteFontFile_GetReferenceKey(f, &key, &size) && !IDWriteLocalFontFileLoader_GetFilePathFromKey(ll, key, size, got, MAX_PATH), "key");
        if (got[n - 1] == '~' && !IDWriteFontFile_Analyze(f, &sup, &ft, &fc, &faces) && sup) bad++;
        IDWriteFontFile_Release(f);
    }
    CHECK(!bad, "%d files whose key names no file", bad);
    IDWriteLocalFontFileLoader_Release(ll); IDWriteFontFileLoader_Release(l); IDWriteFontFile_Release(file);
}

/* ---- a key of the local loader without its end */
static void case_key(void)
{
    IDWriteFontFile *file = NULL; UINT32 one = 1, size = 0, n = 0; IDWriteFontFileLoader *l = NULL; IDWriteLocalFontFileLoader *ll = NULL; const void *key = NULL;
    WCHAR path[MAX_PATH], got[MAX_PATH]; DWORD old;
    CHECK(!IDWriteFontFace_GetFiles(g_face, &one, &file) && !IDWriteFontFile_GetLoader(file, &l) && !IDWriteFontFileLoader_QueryInterface(l, &IID_IDWriteLocalFontFileLoader, (void **)&ll), "loader");
    CHECK(!IDWriteFontFile_GetReferenceKey(file, &key, &size) && !IDWriteLocalFontFileLoader_GetFilePathLengthFromKey(ll, key, size, &n) && n && n < MAX_PATH &&
          !IDWriteLocalFontFileLoader_GetFilePathFromKey(ll, key, size, path, MAX_PATH) && lstrlenW(path) == (int)n, "path of %u", n);
    /* the key ends with the path's last character, and so does the page */
    BYTE *p = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); UINT32 cut = 8 + 2 * n, m = 0;
    VirtualProtect(p + 0x1000, 0x1000, PAGE_NOACCESS, &old);
    memcpy(p + 0x1000 - cut, key, cut);
    CHECK(!IDWriteLocalFontFileLoader_GetFilePathLengthFromKey(ll, p + 0x1000 - cut, cut, &m) && m == n, "%u, not %u", m, n);
    CHECK(!IDWriteLocalFontFileLoader_GetFilePathFromKey(ll, p + 0x1000 - cut, cut, got, MAX_PATH) && !lstrcmpW(got, path), "%ls", got);
    VirtualFree(p, 0, MEM_RELEASE);
    IDWriteLocalFontFileLoader_Release(ll); IDWriteFontFileLoader_Release(l); IDWriteFontFile_Release(file);
}

static const struct { const char *name; void (*run)(void); } g_cases[] = {
    { "origins", case_origins }, { "analysis", case_analysis }, { "overhang", case_overhang }, { "sign", case_sign }, { "release", case_release },
    { "fallback", case_fallback }, { "format", case_format }, { "length", case_length }, { "locale", case_locale }, { "justified", case_justified }, { "spacing", case_spacing },
    { "woff", case_woff }, { "indices", case_indices }, { "match", case_match }, { "builder", case_builder }, { "file", case_file }, { "path", case_path }, { "key", case_key },
};
int main(int argc, char **argv)
{
    int n = 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    CHECK(!DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&g_f) && !IDWriteFactory3_QueryInterface(g_f, &IID_IDWriteFactory, (void **)&g_f0), "factory");
    CHECK(!IDWriteFactory_CreateTextFormat(g_f0, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12, L"en-us", &g_fmt), "format");
    g_face = arial();
    for (size_t i = 0; i < sizeof g_cases / sizeof *g_cases; i++) {
        int before = g_fail;
        if (argc > 1 && strcmp(argv[1], g_cases[i].name)) continue;
        g_cases[i].run();
        n++;
        if (g_fail != before || argc > 1) printf("%s: %s\n", g_cases[i].name, g_fail == before ? "ok" : "FAILED");
    }
    CHECK(n, "no such case");
    printf(g_fail ? "TEST_DWRITE_READS_1440 FAIL (%d)\n" : "TEST_DWRITE_READS_1440 OK\n", g_fail);
    return g_fail != 0;
}
