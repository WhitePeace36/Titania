/* DirectWrite: system collection (fontconfig), names, matching, faces, metrics, tables, file
 * loaders (local and custom), outlines, rasterization, GDI interop, text analysis (scripts, bidi,
 * line breaks, number substitution, shaping, placements), typography, text formats and layouts.
 * Uses the SDK headers. */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <windows.h>
#include <d2d1.h>
#include <dwrite.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static const IID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const IID IID_IDWriteFactory4_ = { 0x4b0b5bd3, 0x0797, 0x4549, { 0x8a, 0xc5, 0xfe, 0x91, 0x5c, 0xc5, 0x38, 0x56 } };
static const IID IID_IDWriteLocalFontFileLoader_ = { 0xb2d9f3ec, 0xc9fe, 0x4a11, { 0xa2, 0xec, 0xd8, 0x62, 0x08, 0xf7, 0xc0, 0xa2 } };
static const IID IID_IDWriteFontFileLoader_ = { 0x727cad4e, 0xd6af, 0x4c9e, { 0x8a, 0x08, 0xd6, 0x95, 0xb1, 0x1c, 0xaa, 0x49 } };
static const IID IID_IDWriteFontFileStream_ = { 0x6d4865fe, 0x0ab8, 0x4d91, { 0x8f, 0x62, 0x5d, 0xd6, 0xbe, 0x34, 0xa3, 0xe0 } };
static const IID IID_IUnknown_ = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* ---- a geometry sink that counts what it gets ---- */
static int figures, lines, beziers, closes;
static HRESULT STDMETHODCALLTYPE sink_qi(IUnknown *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE sink_ref(IUnknown *s) { (void)s; return 1; }
static void STDMETHODCALLTYPE sink_fill(ID2D1SimplifiedGeometrySink *s, D2D1_FILL_MODE m) { (void)s; (void)m; }
static void STDMETHODCALLTYPE sink_flags(ID2D1SimplifiedGeometrySink *s, D2D1_PATH_SEGMENT f) { (void)s; (void)f; }
static void STDMETHODCALLTYPE sink_begin(ID2D1SimplifiedGeometrySink *s, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN b) { (void)s; (void)p; (void)b; figures++; }
static void STDMETHODCALLTYPE sink_lines(ID2D1SimplifiedGeometrySink *s, const D2D1_POINT_2F *p, UINT n) { (void)s; (void)p; lines += (int)n; }
static void STDMETHODCALLTYPE sink_beziers(ID2D1SimplifiedGeometrySink *s, const D2D1_BEZIER_SEGMENT *b, UINT n) { (void)s; (void)b; beziers += (int)n; }
static void STDMETHODCALLTYPE sink_end(ID2D1SimplifiedGeometrySink *s, D2D1_FIGURE_END e) { (void)s; if (e == D2D1_FIGURE_END_CLOSED) closes++; }
static HRESULT STDMETHODCALLTYPE sink_close(ID2D1SimplifiedGeometrySink *s) { (void)s; return S_OK; }
static ID2D1SimplifiedGeometrySinkVtbl sink_vtbl = { sink_qi, sink_ref, sink_ref, sink_fill, sink_flags, sink_begin, sink_lines, sink_beziers, sink_end, sink_close };
static ID2D1SimplifiedGeometrySink sink = { &sink_vtbl };

/* ---- a custom font file loader serving one font from memory ---- */
static BYTE *font_bytes; static UINT64 font_size;
static HRESULT STDMETHODCALLTYPE st_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown_) || IsEqualIID(r, &IID_IDWriteFontFileStream_)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE st_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE st_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{ (void)s; if (off + n > font_size) return E_FAIL; *p = font_bytes + off; *ctx = NULL; return S_OK; }
static void STDMETHODCALLTYPE st_release(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE st_size(IDWriteFontFileStream *s, UINT64 *n) { (void)s; *n = font_size; return S_OK; }
static HRESULT STDMETHODCALLTYPE st_time(IDWriteFontFileStream *s, UINT64 *t) { (void)s; *t = 0; return S_OK; }
static IDWriteFontFileStreamVtbl st_vtbl = { st_qi, st_ref, st_ref, st_read, st_release, st_size, st_time };
static IDWriteFontFileStream stream = { &st_vtbl };
static HRESULT STDMETHODCALLTYPE ld_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown_) || IsEqualIID(r, &IID_IDWriteFontFileLoader_)) { *o = l; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ld_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE ld_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s) { (void)l; (void)k; (void)n; *s = &stream; return S_OK; }
static IDWriteFontFileLoaderVtbl ld_vtbl = { ld_qi, ld_ref, ld_ref, ld_create };
static IDWriteFontFileLoader loader = { &ld_vtbl };

static void name_of(IDWriteLocalizedStrings *s, WCHAR *out, UINT32 cap)
{
    UINT32 i = 0; BOOL ex = FALSE; out[0] = 0;
    if (FAILED(IDWriteLocalizedStrings_FindLocaleName(s, L"en-us", &i, &ex)) || !ex) i = 0;
    IDWriteLocalizedStrings_GetString(s, i, out, cap);
}

/* ---- text analysis: a source over one string and a sink recording what it is told ---- */
static const IID IID_IDWriteTextAnalyzer_ = { 0xb7e6163e, 0x7f46, 0x43b4, { 0x84, 0xb3, 0xe4, 0xe6, 0x24, 0x9c, 0x36, 0x5d } };
static const IID IID_IDWriteTextFormat_ = { 0x9c906818, 0x31d7, 0x4fd3, { 0xa1, 0x51, 0x7c, 0x5e, 0x22, 0x5d, 0xb5, 0x5a } };
static const WCHAR *src_text; static UINT32 src_len; static DWRITE_READING_DIRECTION src_dir; static const WCHAR *src_locale = L"en-us";
static IDWriteNumberSubstitution *src_subst;
static HRESULT STDMETHODCALLTYPE src_qi(IDWriteTextAnalysisSource *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE src_ref(IDWriteTextAnalysisSource *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE src_at(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{ (void)s; if (pos >= src_len) { *t = NULL; *n = 0; } else { *t = src_text + pos; *n = src_len - pos; } return S_OK; }
static HRESULT STDMETHODCALLTYPE src_before(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{ (void)s; if (!pos || pos > src_len) { *t = NULL; *n = 0; } else { *t = src_text; *n = pos; } return S_OK; }
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE src_dirf(IDWriteTextAnalysisSource *s) { (void)s; return src_dir; }
static HRESULT STDMETHODCALLTYPE src_loc(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, const WCHAR **l) { (void)s; *n = src_len - pos; *l = src_locale; return S_OK; }
static HRESULT STDMETHODCALLTYPE src_num(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **ns)
{ (void)s; *n = src_len > pos ? src_len - pos : 0; *ns = src_subst; if (src_subst) IDWriteNumberSubstitution_AddRef(src_subst); return S_OK; }
static IDWriteTextAnalysisSourceVtbl src_vtbl = { src_qi, src_ref, src_ref, src_at, src_before, src_dirf, src_loc, src_num };
static IDWriteTextAnalysisSource source = { &src_vtbl };
static void set_text(const WCHAR *t) { src_text = t; src_len = (UINT32)wcslen(t); }

#define MAXR 64
static struct { UINT32 pos, len; DWRITE_SCRIPT_ANALYSIS sa; } sruns[MAXR]; static int nsruns;
static struct { UINT32 pos, len; UINT8 expl, res; } bruns[MAXR]; static int nbruns;
static DWRITE_LINE_BREAKPOINT bps[64]; static UINT32 bp_pos, bp_len; static int bp_calls;
static int nsubst_calls; static UINT32 subst_pos, subst_len; static IDWriteNumberSubstitution *subst_seen;
static HRESULT sink_result = S_OK;
static HRESULT STDMETHODCALLTYPE snk_qi(IDWriteTextAnalysisSink *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE snk_ref(IDWriteTextAnalysisSink *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE snk_script(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, const DWRITE_SCRIPT_ANALYSIS *sa)
{ (void)s; if (nsruns < MAXR) { sruns[nsruns].pos = pos; sruns[nsruns].len = len; sruns[nsruns].sa = *sa; } nsruns++; return sink_result; }
static HRESULT STDMETHODCALLTYPE snk_breaks(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, const DWRITE_LINE_BREAKPOINT *b)
{ (void)s; bp_pos = pos; bp_len = len; bp_calls++; memcpy(bps, b, (len < 64 ? len : 64) * sizeof *b); return S_OK; }
static HRESULT STDMETHODCALLTYPE snk_bidi(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, UINT8 e, UINT8 r)
{ (void)s; if (nbruns < MAXR) { bruns[nbruns].pos = pos; bruns[nbruns].len = len; bruns[nbruns].expl = e; bruns[nbruns].res = r; } nbruns++; return S_OK; }
static HRESULT STDMETHODCALLTYPE snk_subst(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, IDWriteNumberSubstitution *ns)
{ (void)s; nsubst_calls++; subst_pos = pos; subst_len = len; subst_seen = ns; return S_OK; }
static IDWriteTextAnalysisSinkVtbl snk_vtbl = { snk_qi, snk_ref, snk_ref, snk_script, snk_breaks, snk_bidi, snk_subst };
static IDWriteTextAnalysisSink asink = { &snk_vtbl };

/* the face of a family's regular font, NULL when the family is not installed */
static IDWriteFontFace *face_of(IDWriteFontCollection *coll, const WCHAR *family)
{
    UINT32 i = 0; BOOL ex = FALSE; IDWriteFontFamily *fam = NULL; IDWriteFont *font = NULL; IDWriteFontFace *face = NULL;
    if (IDWriteFontCollection_FindFamilyName(coll, family, &i, &ex) || !ex) return NULL;
    if (!IDWriteFontCollection_GetFontFamily(coll, i, &fam)) {
        if (!IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font)) {
            IDWriteFont_CreateFontFace(font, &face);
            IDWriteFont_Release(font);
        }
        IDWriteFontFamily_Release(fam);
    }
    if (!face) printf("note: no %ls, its checks are skipped\n", family);
    return face;
}
static UINT16 cmap(IDWriteFontFace *face, UINT32 cp) { UINT16 g = 0; IDWriteFontFace_GetGlyphIndices(face, &cp, 1, &g); return g; }

/* GetGlyphs into static buffers */
static UINT16 g_clusters[64], g_glyphs[64]; static DWRITE_SHAPING_TEXT_PROPERTIES g_tprops[64]; static DWRITE_SHAPING_GLYPH_PROPERTIES g_gprops[64];
static UINT32 g_count; static FLOAT g_adv[64]; static DWRITE_GLYPH_OFFSET g_off[64];
static HRESULT shape(IDWriteTextAnalyzer *a, const WCHAR *t, IDWriteFontFace *face, BOOL rtl, UINT16 script, IDWriteNumberSubstitution *ns)
{
    DWRITE_SCRIPT_ANALYSIS sa = { script, DWRITE_SCRIPT_SHAPES_DEFAULT };
    g_count = 0;
    return IDWriteTextAnalyzer_GetGlyphs(a, t, (UINT32)wcslen(t), face, FALSE, rtl, &sa, NULL, ns, NULL, NULL, 0, 64, g_clusters, g_tprops, g_glyphs, g_gprops, &g_count);
}
/* the script AnalyzeScript gives a text */
static UINT16 script_of(IDWriteTextAnalyzer *a, const WCHAR *t)
{
    set_text(t); nsruns = 0;
    IDWriteTextAnalyzer_AnalyzeScript(a, &source, 0, src_len, &asink);
    return nsruns ? sruns[0].sa.script : 0;
}

/* ---- review 139 follow-ups (topic 174): the analyzer */
/* GetGlyphs + GetGlyphPlacements of one text (Latin script), the advances out */
static UINT16 r174_latn;
static HRESULT shape_place(IDWriteTextAnalyzer *a, const WCHAR *t, IDWriteFontFace *face, IDWriteNumberSubstitution *ns, FLOAT *adv, UINT32 *count)
{
    UINT32 len = (UINT32)wcslen(t), n = 0; UINT16 cl[32], gl[48]; DWRITE_SHAPING_TEXT_PROPERTIES tp[32]; DWRITE_SHAPING_GLYPH_PROPERTIES gp[48];
    DWRITE_GLYPH_OFFSET off[48]; DWRITE_SCRIPT_ANALYSIS sa = { r174_latn, DWRITE_SCRIPT_SHAPES_DEFAULT };
    HRESULT hr = IDWriteTextAnalyzer_GetGlyphs(a, t, len, face, FALSE, FALSE, &sa, NULL, ns, NULL, NULL, 0, 48, cl, tp, gl, gp, &n);
    if (hr) return hr;
    *count = n;
    return IDWriteTextAnalyzer_GetGlyphPlacements(a, t, cl, tp, len, gl, gp, n, face, 20.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, adv, off);
}
static IDWriteTextAnalyzer *mt_an; static IDWriteFontFace *mt_face; static FLOAT mt_ref[4][48]; static UINT32 mt_n[4]; static LONG mt_bad;
static const WCHAR *mt_text[4] = { L"AVAVA To Wa", L"Yo! LT AV", L"Kerning: AWAY", L"Tea Ty VA" };
static DWORD WINAPI mt_shaper(void *p)
{
    int k = (int)(INT_PTR)p;
    for (int i = 0; i < 300; i++) {
        FLOAT adv[48]; UINT32 n = 0;
        if (shape_place(mt_an, mt_text[(k + i) & 3], mt_face, NULL, adv, &n) || n != mt_n[(k + i) & 3] || memcmp(adv, mt_ref[(k + i) & 3], n * sizeof *adv))
            InterlockedIncrement(&mt_bad);
    }
    return 0;
}
static void test_analyzer_review174(IDWriteFactory *f, IDWriteTextAnalyzer *a, IDWriteFontFace *latin, BOOL no_hb)
{
    r174_latn = script_of(a, L"abc");
    /* L2: AnalyzeBidi applies UAX #9 rule L1 where it does not depend on line breaks: whitespace before
     * a segment separator (tab) takes the paragraph level (as Wine's analyzer); the layout applies it
     * at the ends of its lines itself */
    set_text(L"\x05d0 \t\x05d1"); src_dir = DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; nbruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(a, &source, 0, src_len, &asink) == S_OK);
    CHECK(nbruns == 3 && bruns[0].len == 1 && bruns[0].res == 1 && bruns[1].pos == 1 && bruns[1].len == 2 && bruns[1].res == 0 && bruns[2].res == 1);

#ifndef _WIN64
    /* L1: a text copy that cannot be allocated is E_OUTOFMEMORY (it was abort(): -fno-exceptions) */
    {
        static const WCHAR small[] = L"abc"; DWRITE_SCRIPT_ANALYSIS sa = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT }; UINT32 n = 7;
        CHECK(IDWriteTextAnalyzer_GetGlyphs(a, small, 0x7ffffff0, latin, FALSE, FALSE, &sa, NULL, NULL, NULL, NULL, 0, 64, g_clusters, g_tprops, g_glyphs, g_gprops, &n) == E_OUTOFMEMORY && n == 7);
    }
#endif

    /* L4: GetGlyphPlacements after GetGlyphs substituted digits keeps the GPOS positions when the shape
     * cache no longer has the run (it reshaped the text without the substitution: other glyphs, so
     * design advances and no kerning) */
    if (!no_hb) {
        IDWriteNumberSubstitution *ns = NULL;
        CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NATIONAL, L"ar-EG", FALSE, &ns) == S_OK && ns);
        static const WCHAR t[] = L"AV12";
        UINT32 len = 4, n = 0; UINT16 cl[8], gl[16]; DWRITE_SHAPING_TEXT_PROPERTIES tp[8]; DWRITE_SHAPING_GLYPH_PROPERTIES gp[16]; DWRITE_GLYPH_OFFSET off[16];
        FLOAT hit[16], miss[16]; DWRITE_SCRIPT_ANALYSIS sa = { r174_latn, DWRITE_SCRIPT_SHAPES_DEFAULT };
        CHECK(IDWriteTextAnalyzer_GetGlyphs(a, t, len, latin, FALSE, FALSE, &sa, NULL, ns, NULL, NULL, 0, 16, cl, tp, gl, gp, &n) == S_OK && n == 4);
        CHECK(gl[2] != cmap(latin, '1'));   /* substituted */
        CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(a, t, cl, tp, len, gl, gp, n, latin, 20.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, hit, off) == S_OK);
        for (int i = 0; i < 12; i++) {   /* other runs push it out of the cache */
            WCHAR o[4] = { L'a' + i, L'b', L'c', 0 }; FLOAT x[8]; UINT32 m;
            CHECK(shape_place(a, o, latin, NULL, x, &m) == S_OK);
        }
        CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(a, t, cl, tp, len, gl, gp, n, latin, 20.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, miss, off) == S_OK);
        for (UINT32 i = 0; i < n; i++) CHECK(miss[i] == hit[i]);
        DWRITE_GLYPH_METRICS gm; DWRITE_FONT_METRICS fm; IDWriteFontFace_GetMetrics(latin, &fm);
        IDWriteFontFace_GetDesignGlyphMetrics(latin, gl, 1, &gm, FALSE);
        if (hit[0] == gm.advanceWidth * 20.0f / fm.designUnitsPerEm) printf("note: the font does not kern AV, the L4 check is weak\n");
        /* review M1: the same text shaped again without substitution (plain digits) forgets the digits:
         * after eviction its placements are the plain run's GPOS ones, not design advances */
        CHECK(IDWriteTextAnalyzer_GetGlyphs(a, t, len, latin, FALSE, FALSE, &sa, NULL, NULL, NULL, NULL, 0, 16, cl, tp, gl, gp, &n) == S_OK && n == 4);
        CHECK(gl[2] == cmap(latin, '1'));   /* plain */
        CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(a, t, cl, tp, len, gl, gp, n, latin, 20.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, hit, off) == S_OK);
        for (int i = 0; i < 12; i++) {
            WCHAR o[4] = { L'k' + i, L'b', L'c', 0 }; FLOAT x[8]; UINT32 m;
            CHECK(shape_place(a, o, latin, NULL, x, &m) == S_OK);
        }
        CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(a, t, cl, tp, len, gl, gp, n, latin, 20.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, miss, off) == S_OK);
        for (UINT32 i = 0; i < n; i++) CHECK(miss[i] == hit[i]);
        if (ns) IDWriteNumberSubstitution_Release(ns);
    }

    /* item 2: the shape cache hands out references; GetGlyphs/GetGlyphPlacements from 4 threads at once
     * give each text the placements it gets alone */
    mt_an = a; mt_face = latin; mt_bad = 0;
    for (int k = 0; k < 4; k++) CHECK(shape_place(a, mt_text[k], latin, NULL, mt_ref[k], &mt_n[k]) == S_OK);
    HANDLE th[4];
    for (int k = 0; k < 4; k++) th[k] = CreateThread(NULL, 0, mt_shaper, (void *)(INT_PTR)k, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 60000) == WAIT_OBJECT_0);
    for (int k = 0; k < 4; k++) CloseHandle(th[k]);
    CHECK(mt_bad == 0);
}

/* ---- Audit 1.7 & 2.4 regressions: foreign COM QI guards, re-entrant outline sink, repeated HasCharacter ---- */
static HRESULT STDMETHODCALLTYPE foreign_qi(IUnknown *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown_)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE foreign_ref(IUnknown *s) { (void)s; return 1; }
static IUnknownVtbl foreign_vtbl = { foreign_qi, foreign_ref, foreign_ref };
static IUnknown foreign_obj = { &foreign_vtbl };

static HRESULT STDMETHODCALLTYPE foreign_ff_qi(IDWriteFontFile *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown_)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE foreign_ff_ref(IDWriteFontFile *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE foreign_ff_key(IDWriteFontFile *s, const void **k, UINT32 *n) { (void)s; *k = NULL; *n = 0; return E_FAIL; }
static HRESULT STDMETHODCALLTYPE foreign_ff_loader(IDWriteFontFile *s, IDWriteFontFileLoader **l) { (void)s; *l = NULL; return E_FAIL; }
static HRESULT STDMETHODCALLTYPE foreign_ff_analyze(IDWriteFontFile *s, BOOL *sup, DWRITE_FONT_FILE_TYPE *ft, DWRITE_FONT_FACE_TYPE *fct, UINT32 *nf)
{ (void)s; *sup = FALSE; *ft = 0; *fct = 0; *nf = 0; return E_FAIL; }
static IDWriteFontFileVtbl foreign_ff_vtbl = { foreign_ff_qi, foreign_ff_ref, foreign_ff_ref, foreign_ff_key, foreign_ff_loader, foreign_ff_analyze };
static IDWriteFontFile foreign_ff = { &foreign_ff_vtbl };

/* Wildcard-QI COM mock: returns S_OK + *o = s for EVERY IID (tests vtable identity verification
 * in addition to private-IID QueryInterface so buggy/adversarial COM wrappers cannot cause UB). */
static HRESULT STDMETHODCALLTYPE wildcard_qi(IUnknown *s, REFIID r, void **o)
{ (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE wildcard_ref(IUnknown *s) { (void)s; return 1; }
static IUnknownVtbl wildcard_vtbl = { wildcard_qi, wildcard_ref, wildcard_ref };
static IUnknown wildcard_obj = { &wildcard_vtbl };

/* Custom app-implemented IDWriteFontFile backed by our custom memory loader (wildcard QI too!) */
static HRESULT STDMETHODCALLTYPE custom_ff_qi(IDWriteFontFile *s, REFIID r, void **o)
{ (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE custom_ff_ref(IDWriteFontFile *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE custom_ff_key(IDWriteFontFile *s, const void **k, UINT32 *n)
{ (void)s; static const char kbuf[2] = "w"; *k = kbuf; *n = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE custom_ff_loader(IDWriteFontFile *s, IDWriteFontFileLoader **l)
{ (void)s; *l = &loader; return S_OK; }
static HRESULT STDMETHODCALLTYPE custom_ff_analyze(IDWriteFontFile *s, BOOL *sup, DWRITE_FONT_FILE_TYPE *ft, DWRITE_FONT_FACE_TYPE *fct, UINT32 *nf)
{ (void)s; *sup = TRUE; *ft = DWRITE_FONT_FILE_TYPE_TRUETYPE; *fct = DWRITE_FONT_FACE_TYPE_TRUETYPE; *nf = 1; return S_OK; }
static IDWriteFontFileVtbl custom_ff_vtbl = { custom_ff_qi, custom_ff_ref, custom_ff_ref, custom_ff_key, custom_ff_loader, custom_ff_analyze };
static IDWriteFontFile custom_ff = { &custom_ff_vtbl };

/* M1 regression: re-entrant IDWriteFontFileLoader whose AddRef/Release call back into Factory
 * to register/unregister a sentinel loader (would self-deadlock if Factory::lock were held). */
static IDWriteFactory *reent_ld_factory;
static int reent_ld_addref_ok, reent_ld_release_ok;
static HRESULT STDMETHODCALLTYPE sent_ld_qi(IDWriteFontFileLoader *s, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown_)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE sent_ld_ref(IDWriteFontFileLoader *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE sent_ld_stream(IDWriteFontFileLoader *s, const void *k, UINT32 sz, IDWriteFontFileStream **out)
{ (void)s; (void)k; (void)sz; *out = NULL; return E_FAIL; }
static IDWriteFontFileLoaderVtbl sent_ld_vtbl = { sent_ld_qi, sent_ld_ref, sent_ld_ref, sent_ld_stream };
static IDWriteFontFileLoader sent_ld = { &sent_ld_vtbl };

static ULONG STDMETHODCALLTYPE reent_ld_addref(IDWriteFontFileLoader *s)
{
    (void)s;
    if (reent_ld_factory) {
        if (IDWriteFactory_RegisterFontFileLoader(reent_ld_factory, &sent_ld) == S_OK &&
            IDWriteFactory_UnregisterFontFileLoader(reent_ld_factory, &sent_ld) == S_OK)
            reent_ld_addref_ok++;
    }
    return 2;
}
static ULONG STDMETHODCALLTYPE reent_ld_release(IDWriteFontFileLoader *s)
{
    (void)s;
    if (reent_ld_factory) {
        if (IDWriteFactory_RegisterFontFileLoader(reent_ld_factory, &sent_ld) == S_OK &&
            IDWriteFactory_UnregisterFontFileLoader(reent_ld_factory, &sent_ld) == S_OK)
            reent_ld_release_ok++;
    }
    return 1;
}
static IDWriteFontFileLoaderVtbl reent_ld_vtbl = { sent_ld_qi, reent_ld_addref, reent_ld_release, sent_ld_stream };
static IDWriteFontFileLoader reent_ld = { &reent_ld_vtbl };

/* No-op geometry sink safe for concurrent multi-thread GetGlyphRunOutline stress */
static void STDMETHODCALLTYPE mt_sink_fill(ID2D1SimplifiedGeometrySink *s, D2D1_FILL_MODE m) { (void)s; (void)m; }
static void STDMETHODCALLTYPE mt_sink_flags(ID2D1SimplifiedGeometrySink *s, D2D1_PATH_SEGMENT f) { (void)s; (void)f; }
static void STDMETHODCALLTYPE mt_sink_begin(ID2D1SimplifiedGeometrySink *s, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN b) { (void)s; (void)p; (void)b; }
static void STDMETHODCALLTYPE mt_sink_lines(ID2D1SimplifiedGeometrySink *s, const D2D1_POINT_2F *p, UINT32 n) { (void)s; (void)p; (void)n; }
static void STDMETHODCALLTYPE mt_sink_beziers(ID2D1SimplifiedGeometrySink *s, const D2D1_BEZIER_SEGMENT *b, UINT32 n) { (void)s; (void)b; (void)n; }
static void STDMETHODCALLTYPE mt_sink_end(ID2D1SimplifiedGeometrySink *s, D2D1_FIGURE_END e) { (void)s; (void)e; }
static HRESULT STDMETHODCALLTYPE mt_sink_close(ID2D1SimplifiedGeometrySink *s) { (void)s; return S_OK; }
static ID2D1SimplifiedGeometrySinkVtbl mt_sink_vtbl = { sink_qi, sink_ref, sink_ref, mt_sink_fill, mt_sink_flags, mt_sink_begin, mt_sink_lines, mt_sink_beziers, mt_sink_end, mt_sink_close };
static ID2D1SimplifiedGeometrySink mt_sink = { &mt_sink_vtbl };

typedef struct {
    IDWriteFactory *f;
    IDWriteFontCollection *coll;
    IDWriteFont *font;
    IDWriteFontFace *face;
    IDWriteTextFormat *fmt;
    UINT16 g0;
    int tid;
    LONG fails;
} dw_mt_ctx;

static DWORD WINAPI dw_mt_worker(void *arg)
{
    dw_mt_ctx *c = (dw_mt_ctx *)arg;
    UINT32 fcnt = IDWriteFontCollection_GetFontFamilyCount(c->coll);
    for (int iter = 0; iter < 80; iter++) {
        /* 1. Shared font/face concurrent FreeType queries */
        BOOL has = FALSE;
        if (IDWriteFont_HasCharacter(c->font, (UINT32)('A' + ((iter + c->tid) % 26)), &has) != S_OK || !has)
            InterlockedIncrement(&c->fails);
        DWRITE_FONT_METRICS fm; memset(&fm, 0, sizeof fm);
        IDWriteFontFace_GetMetrics(c->face, &fm);
        if (fm.designUnitsPerEm == 0) InterlockedIncrement(&c->fails);
        UINT32 cps[4] = { 'A', 'g', 'M', '0' };
        UINT16 gl[4] = { 0 };
        if (IDWriteFontFace_GetGlyphIndices(c->face, cps, 4, gl) != S_OK || !gl[0])
            InterlockedIncrement(&c->fails);
        DWRITE_GLYPH_METRICS gm[4];
        if (IDWriteFontFace_GetDesignGlyphMetrics(c->face, gl, 4, gm, FALSE) != S_OK || gm[0].advanceWidth == 0)
            InterlockedIncrement(&c->fails);
        FLOAT adv[1] = { 16.0f };
        if (IDWriteFontFace_GetGlyphRunOutline(c->face, 24.0f, &c->g0, adv, NULL, 1, FALSE, FALSE, &mt_sink) != S_OK)
            InterlockedIncrement(&c->fails);
        const void *tbl = NULL; UINT32 tsz = 0; void *tctx = NULL; BOOL tex = FALSE;
        if (IDWriteFontFace_TryGetFontTable(c->face, DWRITE_MAKE_OPENTYPE_TAG('h','e','a','d'), &tbl, &tsz, &tctx, &tex) != S_OK)
            InterlockedIncrement(&c->fails);
        if (tex) IDWriteFontFace_ReleaseFontTable(c->face, tctx);
        DWRITE_GLYPH_RUN run = { c->face, 18.0f + (FLOAT)(c->tid * 2), 1, &c->g0, adv, NULL, FALSE, 0 };
        IDWriteGlyphRunAnalysis *ga = NULL;
        if (IDWriteFactory_CreateGlyphRunAnalysis(c->f, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0, 20, &ga) == S_OK && ga) {
            RECT r;
            if (IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ga, DWRITE_TEXTURE_CLEARTYPE_3x1, &r) != S_OK)
                InterlockedIncrement(&c->fails);
            IDWriteGlyphRunAnalysis_Release(ga);
        } else {
            InterlockedIncrement(&c->fails);
        }
        /* 2. Distinct face lookup across collection (exercises face_cache_lock + per-face FT_Library) */
        if (fcnt > 0) {
            UINT32 idx = (UINT32)((iter * 7 + c->tid * 13) % (fcnt < 32 ? fcnt : 32));
            IDWriteFontFamily *ff = NULL;
            if (IDWriteFontCollection_GetFontFamily(c->coll, idx, &ff) == S_OK && ff) {
                IDWriteFont *fn = NULL;
                if (IDWriteFontFamily_GetFont(ff, 0, &fn) == S_OK && fn) {
                    DWRITE_FONT_METRICS m2; memset(&m2, 0, sizeof m2);
                    IDWriteFont_GetMetrics(fn, &m2);
                    if (m2.designUnitsPerEm == 0) InterlockedIncrement(&c->fails);
                    IDWriteFont_Release(fn);
                }
                IDWriteFontFamily_Release(ff);
            }
        }
        /* 3. Concurrent SetLineSpacing / GetLineSpacing (atomic tuple check under LayoutLock) */
        if (c->fmt) {
            if (c->tid & 1) {
                FLOAT sp = (iter & 1) ? 20.0f : 32.0f;
                FLOAT bl = (iter & 1) ? 16.0f : 26.0f;
                IDWriteTextFormat_SetLineSpacing(c->fmt, DWRITE_LINE_SPACING_METHOD_UNIFORM, sp, bl);
            } else {
                DWRITE_LINE_SPACING_METHOD meth = 0; FLOAT sp = 0, bl = 0;
                if (IDWriteTextFormat_GetLineSpacing(c->fmt, &meth, &sp, &bl) == S_OK && meth == DWRITE_LINE_SPACING_METHOD_UNIFORM) {
                    if (!((sp == 20.0f && bl == 16.0f) || (sp == 32.0f && bl == 26.0f)))
                        InterlockedIncrement(&c->fails);
                }
            }
        }
    }
    return 0;
}

static IDWriteFontFace *reent_face;
static int reent_calls, reent_ok;
static void STDMETHODCALLTYPE reent_begin(ID2D1SimplifiedGeometrySink *s, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN b)
{
    (void)s; (void)p; (void)b;
    if (reent_calls == 0 && reent_face) {
        DWRITE_FONT_METRICS fm; memset(&fm, 0, sizeof fm);
        IDWriteFontFace_GetMetrics(reent_face, &fm);
        UINT32 cp = 'A'; UINT16 gi = 0;
        HRESULT hr = IDWriteFontFace_GetGlyphIndices(reent_face, &cp, 1, &gi);
        if (hr == S_OK && gi != 0 && fm.designUnitsPerEm >= 256) reent_ok = 1;
    }
    reent_calls++;
}
static ID2D1SimplifiedGeometrySinkVtbl reent_sink_vtbl = { sink_qi, sink_ref, sink_ref, sink_fill, sink_flags, reent_begin, sink_lines, sink_beziers, sink_end, sink_close };
static ID2D1SimplifiedGeometrySink reent_sink = { &reent_sink_vtbl };

static void test_audit_dwrite(IDWriteFactory *f, IDWriteFontCollection *coll, IDWriteGdiInterop *gdi,
                              IDWriteFont *font, IDWriteFontFace *face, UINT16 g0)
{
    /* 1. Foreign COM objects rejected cleanly via private QI (no wild C++ cast / UB) */
    IDWriteFont *out_font = (IDWriteFont *)(uintptr_t)0xdeadbeef;
    CHECK(IDWriteFontCollection_GetFontFromFontFace(coll, (IDWriteFontFace *)&foreign_obj, &out_font) == DWRITE_E_NOFONT && out_font == NULL);
    FLOAT adv = 16.0f;
    DWRITE_GLYPH_RUN bad_run = { (IDWriteFontFace *)&foreign_obj, 16.0f, 1, &g0, &adv, NULL, FALSE, 0 };
    IDWriteGlyphRunAnalysis *ga = (IDWriteGlyphRunAnalysis *)(uintptr_t)0xdeadbeef;
    CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f, &bad_run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0, 0, &ga) == E_INVALIDARG);
    LOGFONTW lf; memset(&lf, 0, sizeof lf); BOOL is_sys = TRUE;
    CHECK(IDWriteGdiInterop_ConvertFontToLOGFONT(gdi, (IDWriteFont *)&foreign_obj, &lf, &is_sys) == E_INVALIDARG);
    IDWriteFontFile *bad_ff = &foreign_ff;
    IDWriteFontFace *out_face = NULL;
    CHECK(FAILED(IDWriteFactory_CreateFontFace(f, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &bad_ff, 0, DWRITE_FONT_SIMULATIONS_NONE, &out_face)) && out_face == NULL);

    /* 2. Re-entrant geometry sink inside GetGlyphRunOutline must not self-deadlock on face/FT lock */
    reent_face = face; reent_calls = 0; reent_ok = 0;
    CHECK(IDWriteFontFace_GetGlyphRunOutline(face, 32.0f, &g0, &adv, NULL, 1, FALSE, FALSE, &reent_sink) == S_OK);
    CHECK(reent_calls >= 1 && reent_ok == 1);
    reent_face = NULL;

    /* 3. Repeated HasCharacter queries (exercises cached FT face LRU) */
    BOOL has_a = FALSE, has_nul = TRUE;
    CHECK(IDWriteFont_HasCharacter(font, 'A', &has_a) == S_OK && has_a);
    for (int i = 0; i < 500; i++) {
        BOOL h = FALSE;
        CHECK(IDWriteFont_HasCharacter(font, (UINT32)('A' + (i % 26)), &h) == S_OK && h);
    }
    CHECK(IDWriteFont_HasCharacter(font, 0x10FFFF, &has_nul) == S_OK && !has_nul);

    /* 4. Topic 403: Wildcard-QI COM wrappers rejected without type-confusion / memory corruption,
     *    and valid custom IDWriteFontFile with wildcard QI still loads cleanly via COM stream fallback. */
    out_font = (IDWriteFont *)(uintptr_t)0xdeadbeef;
    CHECK(IDWriteFontCollection_GetFontFromFontFace(coll, (IDWriteFontFace *)&wildcard_obj, &out_font) == DWRITE_E_NOFONT && out_font == NULL);
    DWRITE_GLYPH_RUN wild_run = { (IDWriteFontFace *)&wildcard_obj, 16.0f, 1, &g0, &adv, NULL, FALSE, 0 };
    ga = (IDWriteGlyphRunAnalysis *)(uintptr_t)0xdeadbeef;
    CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f, &wild_run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0, 0, &ga) == E_INVALIDARG);
    memset(&lf, 0, sizeof lf); is_sys = TRUE;
    CHECK(IDWriteGdiInterop_ConvertFontToLOGFONT(gdi, (IDWriteFont *)&wildcard_obj, &lf, &is_sys) == E_INVALIDARG);
    CHECK(IDWriteGdiInterop_ConvertFontFaceToLOGFONT(gdi, (IDWriteFontFace *)&wildcard_obj, &lf) == DWRITE_E_NOFONT);
    {
        IDWriteTextAnalyzer *ta = NULL;
        if (IDWriteFactory_CreateTextAnalyzer(f, &ta) == S_OK && ta) {
            DWRITE_SCRIPT_ANALYSIS sa = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT };
            UINT16 cl[8], gl[16]; DWRITE_SHAPING_TEXT_PROPERTIES tp[8]; DWRITE_SHAPING_GLYPH_PROPERTIES gp[16]; UINT32 gn = 0;
            CHECK(IDWriteTextAnalyzer_GetGlyphs(ta, L"123", 3, face, FALSE, FALSE, &sa, L"en-US",
                  (IDWriteNumberSubstitution *)&wildcard_obj, NULL, NULL, 0, 16, cl, tp, gl, gp, &gn) == S_OK && gn == 3);
            IDWriteTextAnalyzer_Release(ta);
        }
    }
    if (font_bytes) {
        IDWriteFontFile *cff = &custom_ff;
        IDWriteFontFace *cface = NULL;
        CHECK(IDWriteFactory_CreateFontFace(f, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &cff, 0, DWRITE_FONT_SIMULATIONS_NONE, &cface) == S_OK && cface != NULL);
        if (cface) {
            UINT32 cpA = 'A'; UINT16 cg = 0;
            CHECK(IDWriteFontFace_GetGlyphIndices(cface, &cpA, 1, &cg) == S_OK && cg == g0);
            IDWriteFontFace_Release(cface);
        }
        /* Negative/huge faceIndex must be rejected rather than triggering FT_New_Face query mode */
        cface = NULL;
        CHECK(IDWriteFactory_CreateFontFace(f, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &cff, 0x80000000u, DWRITE_FONT_SIMULATIONS_NONE, &cface) == E_INVALIDARG && cface == NULL);
    }
    /* Zero / negative / +Inf / sub-1/128px emSize & ppd in CreateGlyphRunAnalysis (L3) */
    {
        DWRITE_GLYPH_RUN neg_run = { face, -4.0f, 1, &g0, &adv, NULL, FALSE, 0 };
        ga = NULL;
        CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f, &neg_run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0, 0, &ga) == E_INVALIDARG && !ga);
        DWRITE_GLYPH_RUN pos_run = { face, 16.0f, 1, &g0, &adv, NULL, FALSE, 0 };
        CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f, &pos_run, 1.0f / 0.0f, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0, 0, &ga) == E_INVALIDARG && !ga);
        DWRITE_GLYPH_RUN zero_run = { face, 0.0f, 1, &g0, &adv, NULL, FALSE, 0 };
        CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f, &zero_run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0, 0, &ga) == S_OK && ga != NULL);
        if (ga) {
            RECT r; CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ga, DWRITE_TEXTURE_CLEARTYPE_3x1, &r) == S_OK && r.left == r.right && r.top == r.bottom);
            IDWriteGlyphRunAnalysis_Release(ga);
        }
        DWRITE_GLYPH_RUN tiny_run = { face, 0.001f, 1, &g0, &adv, NULL, FALSE, 0 };
        ga = NULL;
        CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f, &tiny_run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0, 0, &ga) == S_OK && ga != NULL);
        if (ga) {
            RECT r; CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ga, DWRITE_TEXTURE_CLEARTYPE_3x1, &r) == S_OK && r.left == r.right && r.top == r.bottom);
            IDWriteGlyphRunAnalysis_Release(ga);
        }
    }

    /* M1: Re-entrant AddRef/Release inside RegisterFontFileLoader/UnregisterFontFileLoader must not deadlock */
    {
        reent_ld_factory = f; reent_ld_addref_ok = 0; reent_ld_release_ok = 0;
        CHECK(IDWriteFactory_RegisterFontFileLoader(f, &reent_ld) == S_OK);
        CHECK(IDWriteFactory_RegisterFontFileLoader(f, &reent_ld) == DWRITE_E_ALREADYREGISTERED);
        CHECK(IDWriteFactory_UnregisterFontFileLoader(f, &reent_ld) == S_OK);
        CHECK(reent_ld_addref_ok == 2 && reent_ld_release_ok == 2);
        reent_ld_factory = NULL;
    }

    /* 5. Topic 403: Multi-thread concurrent FreeType face/glyph/rasterization & format lock stress */
    {
        IDWriteTextFormat *mt_fmt = NULL;
        CHECK(IDWriteFactory_CreateTextFormat(f, L"Arial", coll, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-US", &mt_fmt) == S_OK && mt_fmt);
        if (mt_fmt) IDWriteTextFormat_SetLineSpacing(mt_fmt, DWRITE_LINE_SPACING_METHOD_UNIFORM, 20.0f, 16.0f);
        dw_mt_ctx ctx[4];
        HANDLE th[4];
        for (int k = 0; k < 4; k++) {
            ctx[k].f = f; ctx[k].coll = coll; ctx[k].font = font; ctx[k].face = face;
            ctx[k].fmt = mt_fmt; ctx[k].g0 = g0; ctx[k].tid = k; ctx[k].fails = 0;
            th[k] = CreateThread(NULL, 0, dw_mt_worker, &ctx[k], 0, NULL);
            CHECK(th[k] != NULL);
        }
        CHECK(WaitForMultipleObjects(4, th, TRUE, 60000) == WAIT_OBJECT_0);
        for (int k = 0; k < 4; k++) {
            CloseHandle(th[k]);
            CHECK(ctx[k].fails == 0);
        }
        if (mt_fmt) IDWriteTextFormat_Release(mt_fmt);
    }
}

static void test_text_analysis(IDWriteFactory *f, IDWriteFontCollection *coll, IDWriteFontFace *latin)
{
    /* the runner says whether this architecture has HarfBuzz (TITANIA_TEST_HARFBUZZ=1) */
    char env[8] = "";
    GetEnvironmentVariableA("TITANIA_TEST_HARFBUZZ", env, sizeof env);
    BOOL no_hb = strcmp(env, "1") || GetEnvironmentVariableA("TITANIA_DWRITE_NO_HARFBUZZ", NULL, 0) > 0;
    IDWriteTextAnalyzer *a = NULL;
    CHECK(IDWriteFactory_CreateTextAnalyzer(f, &a) == S_OK && a);
    if (!a) return;
    IUnknown *unk = NULL;
    CHECK(IDWriteTextAnalyzer_QueryInterface(a, &IID_IDWriteTextAnalyzer_, (void **)&unk) == S_OK && unk == (IUnknown *)a);
    if (unk) IUnknown_Release(unk);
    CHECK(IDWriteTextAnalyzer_QueryInterface(a, &IID_IDWriteFactory_, (void **)&unk) == E_NOINTERFACE && !unk);
    CHECK(IDWriteFactory_CreateTextAnalyzer(f, NULL) == E_INVALIDARG);

    /* ---- AnalyzeScript */
    set_text(L"abc 123 \x05e9\x05dc\x05d5\x05dd def"); nsruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &source, 0, src_len, &asink) == S_OK);
    CHECK(nsruns == 3);
    CHECK(sruns[0].pos == 0 && sruns[0].len == 8 && sruns[1].pos == 8 && sruns[1].len == 5 && sruns[2].pos == 13 && sruns[2].len == 3);
    CHECK(sruns[0].sa.script == sruns[2].sa.script && sruns[0].sa.script != sruns[1].sa.script && sruns[0].sa.shapes == DWRITE_SCRIPT_SHAPES_DEFAULT);
    UINT16 latn = sruns[0].sa.script, hebr = sruns[1].sa.script;
    /* a sub-range: positions are the source's */
    nsruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &source, 9, 2, &asink) == S_OK && nsruns == 1 && sruns[0].pos == 9 && sruns[0].len == 2 && sruns[0].sa.script == hebr);
    /* leading digits and spaces take the first real script */
    CHECK(script_of(a, L"123 abc") == latn && nsruns == 1 && sruns[0].len == 7);
    /* controls are no-visual runs of their own */
    set_text(L"a\r\nb"); nsruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &source, 0, src_len, &asink) == S_OK && nsruns == 3);
    CHECK(sruns[1].pos == 1 && sruns[1].len == 2 && sruns[1].sa.shapes == DWRITE_SCRIPT_SHAPES_NO_VISUAL && sruns[0].sa.shapes == DWRITE_SCRIPT_SHAPES_DEFAULT && sruns[2].sa.script == latn);
    /* Win11 10.0.26100 DirectWrite (analyzer.c:1000-1009): closing bracket stays with the preceding script run */
    set_text(L"ab (\x05d0\x05d1) c"); nsruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &source, 0, src_len, &asink) == S_OK && nsruns == 3);
    CHECK(sruns[1].pos == 4 && sruns[1].len == 4 && sruns[2].pos == 8 && sruns[2].sa.script == latn);
    /* surrogate pairs (emoji: Common) stay in the run, whole */
    set_text(L"a\xd83d\xde00" L"b"); nsruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &source, 0, src_len, &asink) == S_OK && nsruns == 1 && sruns[0].len == 4);
    /* Devanagari with a danda (Common, Devanagari script extension) and Han/Arabic differ */
    UINT16 deva = script_of(a, L"\x0928\x092e\x0938\x094d\x0924\x0947\x0964");
    CHECK(nsruns == 1 && sruns[0].len == 7 && deva != latn && deva != hebr);
    UINT16 arab = script_of(a, L"\x0633\x0644\x0627\x0645");
    CHECK(arab != latn && arab != hebr && arab != deva);
    /* errors: no text is fine, missing source or sink is not; a failing sink stops the analysis */
    nsruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &source, 0, 0, &asink) == S_OK && nsruns == 0);
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, NULL, 0, 3, &asink) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &source, 0, 3, NULL) == E_INVALIDARG);
    set_text(L"abc \x05d0 def"); nsruns = 0; sink_result = E_ABORT;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &source, 0, src_len, &asink) == E_ABORT && nsruns == 1);
    sink_result = S_OK;
    /* past the end of the source's text: only what it has */
    set_text(L"abc"); nsruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &source, 0, 100, &asink) == S_OK && nsruns == 1 && sruns[0].len == 3);

    /* ---- AnalyzeBidi */
    set_text(L"abc \x05e9\x05dc\x05d5\x05dd"); src_dir = DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; nbruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(a, &source, 0, src_len, &asink) == S_OK);
    CHECK(nbruns == 2 && bruns[0].pos == 0 && bruns[0].len == 4 && bruns[0].res == 0 && bruns[0].expl == 0);
    CHECK(bruns[1].pos == 4 && bruns[1].len == 4 && bruns[1].res == 1 && bruns[1].expl == 0);
    /* RTL paragraph: Latin at level 2, explicit level 1 */
    set_text(L"abc"); src_dir = DWRITE_READING_DIRECTION_RIGHT_TO_LEFT; nbruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(a, &source, 0, src_len, &asink) == S_OK && nbruns == 1 && bruns[0].expl == 1 && bruns[0].res == 2);
    /* digits in an RTL paragraph: level 2 */
    set_text(L"\x05d0 12"); nbruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(a, &source, 0, src_len, &asink) == S_OK && nbruns == 2 && bruns[1].pos == 2 && bruns[1].res == 2);
    /* an RLE embedding raises the explicit level (L inside it resolves to 2) */
    set_text(L"a\x202b" L"b\x202c" L"c"); src_dir = DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; nbruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(a, &source, 0, src_len, &asink) == S_OK);
    { int ok = 0; for (int i = 0; i < nbruns && i < MAXR; i++) if (bruns[i].pos <= 2 && bruns[i].pos + bruns[i].len > 2) ok = bruns[i].expl == 1 && bruns[i].res == 2; CHECK(ok); }
    /* Win11 10.0.26100 DirectWrite AnalyzeBidi (analyzer.c:2740-2753) uses UBA 5.2 without UBA 6.3 FSI/LRI/RLI isolates */
    set_text(L"a\x2068\x05d0" L"b\x2069" L"c"); nbruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(a, &source, 0, src_len, &asink) == S_OK);
    { int ok = 0; for (int i = 0; i < nbruns && i < MAXR; i++) if (bruns[i].pos <= 3 && bruns[i].pos + bruns[i].len > 3) ok = bruns[i].expl == 0 && bruns[i].res == 0; CHECK(ok); }
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(a, NULL, 0, 1, &asink) == E_INVALIDARG);
    nbruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(a, &source, 0, 0, &asink) == S_OK && nbruns == 0);

    /* ---- AnalyzeLineBreakpoints */
    set_text(L"ab cd"); bp_calls = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(a, &source, 0, src_len, &asink) == S_OK && bp_calls == 1 && bp_len == 5 && bp_pos == 0);
    /* review 139 M2: the first character's condition before is MAY_NOT_BREAK on Windows (was NEUTRAL) */
    CHECK(bps[0].breakConditionBefore == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK && bps[0].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK);
    CHECK(bps[2].isWhitespace && !bps[1].isWhitespace && bps[2].breakConditionAfter == DWRITE_BREAK_CONDITION_CAN_BREAK && bps[3].breakConditionBefore == DWRITE_BREAK_CONDITION_CAN_BREAK);
    CHECK(bps[1].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK && bps[4].breakConditionAfter == DWRITE_BREAK_CONDITION_CAN_BREAK);
    set_text(L"a\r\nb");
    CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(a, &source, 0, src_len, &asink) == S_OK);
    CHECK(bps[1].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK && bps[2].breakConditionAfter == DWRITE_BREAK_CONDITION_MUST_BREAK && bps[3].breakConditionBefore == DWRITE_BREAK_CONDITION_MUST_BREAK);
    /* CJK: a break opportunity between ideographs, none before the closing punctuation */
    set_text(L"\x65e5\x672c\x8a9e\x3002");
    CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(a, &source, 0, src_len, &asink) == S_OK);
    CHECK(bps[0].breakConditionAfter == DWRITE_BREAK_CONDITION_CAN_BREAK && bps[1].breakConditionAfter == DWRITE_BREAK_CONDITION_CAN_BREAK && bps[2].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK);
    /* never inside a surrogate pair; a soft hyphen allows a break after it */
    set_text(L"\xd83d\xde00\xd83d\xde00 x\x00ady");
    CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(a, &source, 0, src_len, &asink) == S_OK);
    CHECK(bps[0].breakConditionAfter == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK && bps[1].breakConditionBefore == DWRITE_BREAK_CONDITION_MAY_NOT_BREAK);
    CHECK(bps[6].isSoftHyphen && bps[6].breakConditionAfter == DWRITE_BREAK_CONDITION_CAN_BREAK && !bps[5].isSoftHyphen);
    bp_calls = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(a, &source, 0, 0, &asink) == S_OK && bp_calls == 0);
    CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(a, &source, 0, 1, NULL) == E_INVALIDARG);

    /* ---- number substitution */
    IDWriteNumberSubstitution *ns = NULL, *ns2 = NULL;
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, L"en-us", FALSE, &ns) == S_OK && ns);
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, L"dummy", FALSE, &ns2) == S_OK && ns2);
    if (ns2) IDWriteNumberSubstitution_Release(ns2);
    /* Win11 26100 rejects non-BCP-47 locales like "dummy" for non-NONE methods, accepts valid BCP-47 unknown tags */
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"dummy", FALSE, &ns2) == E_INVALIDARG && !ns2);
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"xx-XX", FALSE, &ns2) == S_OK && ns2);
    if (ns2) { IDWriteNumberSubstitution_Release(ns2); ns2 = NULL; }
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_TRADITIONAL + 1, L"en-us", FALSE, &ns2) == E_INVALIDARG);
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, NULL, FALSE, &ns2) == E_INVALIDARG);
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, NULL, FALSE, &ns2) == S_OK && ns2);
    if (ns2) { IDWriteNumberSubstitution_Release(ns2); ns2 = NULL; }
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, L"en-us", FALSE, NULL) == E_INVALIDARG);
    /* AnalyzeNumberSubstitution reports only digit runs the substitution changes (Win11 26100): none with METHOD_NONE */
    set_text(L"abc 123"); src_subst = ns; nsubst_calls = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(a, &source, 2, 3, &asink) == S_OK && nsubst_calls == 0);
    IDWriteNumberSubstitution *nat = NULL;
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NATIONAL, L"ar-eg", FALSE, &nat) == S_OK && nat);
    src_subst = nat; nsubst_calls = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(a, &source, 0, src_len, &asink) == S_OK && nsubst_calls == 1 && subst_pos == 4 && subst_len == 3 && subst_seen == nat);
    if (nat) IDWriteNumberSubstitution_Release(nat);
    src_subst = NULL; nsubst_calls = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(a, &source, 0, src_len, &asink) == S_OK && nsubst_calls == 0);
    if (ns) IDWriteNumberSubstitution_Release(ns);

    /* ---- typography */
    IDWriteTypography *ty = NULL; DWRITE_FONT_FEATURE ff = { DWRITE_FONT_FEATURE_TAG_KERNING, 0 }, got = { 0, 7 };
    CHECK(IDWriteFactory_CreateTypography(f, &ty) == S_OK && ty);
    if (ty) {
        CHECK(IDWriteTypography_GetFontFeatureCount(ty) == 0);
        CHECK(IDWriteTypography_GetFontFeature(ty, 0, &got) == E_INVALIDARG);
        CHECK(IDWriteTypography_AddFontFeature(ty, ff) == S_OK);
        ff.nameTag = DWRITE_FONT_FEATURE_TAG_STANDARD_LIGATURES; ff.parameter = 1;
        CHECK(IDWriteTypography_AddFontFeature(ty, ff) == S_OK && IDWriteTypography_GetFontFeatureCount(ty) == 2);
        CHECK(IDWriteTypography_GetFontFeature(ty, 1, &got) == S_OK && got.nameTag == DWRITE_FONT_FEATURE_TAG_STANDARD_LIGATURES && got.parameter == 1);
        CHECK(IDWriteTypography_GetFontFeature(ty, 0, &got) == S_OK && got.nameTag == DWRITE_FONT_FEATURE_TAG_KERNING && got.parameter == 0);
        CHECK(IDWriteTypography_GetFontFeature(ty, 2, &got) == E_INVALIDARG);
        IDWriteTypography_Release(ty);
    }

    /* ---- GetGlyphs */
    DWRITE_SCRIPT_ANALYSIS sa = { latn, DWRITE_SCRIPT_SHAPES_DEFAULT };
    CHECK(shape(a, L"Hello", latin, FALSE, latn, NULL) == S_OK && g_count == 5);
    for (UINT32 i = 0; i < 5 && g_count == 5; i++) {
        CHECK(g_clusters[i] == i && g_gprops[i].isClusterStart && !g_gprops[i].isDiacritic && !g_gprops[i].isZeroWidthSpace);
        CHECK(g_glyphs[i] == cmap(latin, L"Hello"[i]));
    }
    CHECK(g_tprops[4].canBreakShapingAfter);
    /* a too-small glyph buffer */
    UINT32 cnt = 77;
    CHECK(IDWriteTextAnalyzer_GetGlyphs(a, L"Hello", 5, latin, FALSE, FALSE, &sa, NULL, NULL, NULL, NULL, 0, 2, g_clusters, g_tprops, g_glyphs, g_gprops, &cnt) == E_NOT_SUFFICIENT_BUFFER);
    CHECK(IDWriteTextAnalyzer_GetGlyphs(a, L"Hello", 5, NULL, FALSE, FALSE, &sa, NULL, NULL, NULL, NULL, 0, 64, g_clusters, g_tprops, g_glyphs, g_gprops, &cnt) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer_GetGlyphs(a, L"Hello", 5, latin, FALSE, FALSE, &sa, NULL, NULL, NULL, NULL, 0, 64, g_clusters, g_tprops, g_glyphs, g_gprops, NULL) == E_INVALIDARG);
    CHECK(IDWriteTextAnalyzer_GetGlyphs(a, L"Hello", 5, latin, FALSE, FALSE, &sa, NULL, NULL, NULL, NULL, 1, 64, g_clusters, g_tprops, g_glyphs, g_gprops, &cnt) == E_INVALIDARG);   /* ranges without features */
    /* RTL runs mirror brackets; glyphs stay in logical order */
    CHECK(shape(a, L"(a", latin, TRUE, latn, NULL) == S_OK && g_count == 2 && g_glyphs[0] == cmap(latin, ')') && g_glyphs[1] == cmap(latin, 'a'));
    /* a combining mark joins its base's cluster */
    CHECK(shape(a, L"e\x0301x", latin, FALSE, latn, NULL) == S_OK && g_clusters[1] == g_clusters[0] && g_clusters[2] != g_clusters[0]);
    CHECK(g_count >= 2 && g_gprops[g_clusters[2]].isClusterStart);
    if (g_count == 3) CHECK(!g_gprops[1].isClusterStart);   /* not composed: the mark is no cluster start */
    /* surrogate pairs: one glyph for both code units */
    CHECK(shape(a, L"a\xd83d\xde00" L"b", latin, FALSE, latn, NULL) == S_OK && g_count == 3 && g_clusters[1] == 1 && g_clusters[2] == 1 && g_clusters[3] == 2);
    /* zero-width characters */
    CHECK(shape(a, L"a\x200b" L"b", latin, FALSE, latn, NULL) == S_OK && g_count == 3 && g_gprops[1].isZeroWidthSpace && !g_gprops[0].isZeroWidthSpace);
    /* no-visual runs */
    sa.shapes = DWRITE_SCRIPT_SHAPES_NO_VISUAL;
    CHECK(IDWriteTextAnalyzer_GetGlyphs(a, L"\r\n", 2, latin, FALSE, FALSE, &sa, NULL, NULL, NULL, NULL, 0, 64, g_clusters, g_tprops, g_glyphs, g_gprops, &cnt) == S_OK);
    CHECK(cnt == 2 && g_gprops[0].isZeroWidthSpace && g_gprops[1].isZeroWidthSpace);
    sa.shapes = DWRITE_SCRIPT_SHAPES_DEFAULT;

    /* ---- GetGlyphPlacements: design advances without kerning, zero for zero-width glyphs */
    {
        DWRITE_FONT_METRICS fm; IDWriteFontFace_GetMetrics(latin, &fm);
        DWRITE_FONT_FEATURE nokern[2] = { { DWRITE_FONT_FEATURE_TAG_KERNING, 0 }, { DWRITE_FONT_FEATURE_TAG_STANDARD_LIGATURES, 0 } };
        DWRITE_TYPOGRAPHIC_FEATURES tf = { nokern, 2 }; const DWRITE_TYPOGRAPHIC_FEATURES *tfp = &tf; UINT32 tlen = 5;
        CHECK(IDWriteTextAnalyzer_GetGlyphs(a, L"AVAVA", 5, latin, FALSE, FALSE, &sa, NULL, NULL, &tfp, &tlen, 1, 64, g_clusters, g_tprops, g_glyphs, g_gprops, &cnt) == S_OK && cnt == 5);
        CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(a, L"AVAVA", g_clusters, g_tprops, 5, g_glyphs, g_gprops, cnt, latin, 20.0f, FALSE, FALSE, &sa, NULL, &tfp, &tlen, 1, g_adv, g_off) == S_OK);
        DWRITE_GLYPH_METRICS gm[5];
        IDWriteFontFace_GetDesignGlyphMetrics(latin, g_glyphs, 5, gm, FALSE);
        for (int i = 0; i < 5; i++) CHECK(fabsf(g_adv[i] - gm[i].advanceWidth * 20.0f / fm.designUnitsPerEm) < 0.001f && g_off[i].advanceOffset == 0 && g_off[i].ascenderOffset == 0);
        /* the GDI-compatible placements are whole pixels (ppd 1.5: multiples of 1/1.5) */
        CHECK(IDWriteTextAnalyzer_GetGdiCompatibleGlyphPlacements(a, L"AVAVA", g_clusters, g_tprops, 5, g_glyphs, g_gprops, cnt, latin, 13.0f, 1.5f, NULL, FALSE,
              FALSE, FALSE, &sa, NULL, &tfp, &tlen, 1, g_adv, g_off) == S_OK);
        for (int i = 0; i < 5; i++) { float px = g_adv[i] * 1.5f; CHECK(fabsf(px - floorf(px + 0.5f)) < 0.001f && px > 0); }
        CHECK(IDWriteTextAnalyzer_GetGdiCompatibleGlyphPlacements(a, L"AVAVA", g_clusters, g_tprops, 5, g_glyphs, g_gprops, cnt, latin, 13.0f, 1.0f, NULL, TRUE,
              FALSE, FALSE, &sa, NULL, &tfp, &tlen, 1, g_adv, g_off) == S_OK);
        for (int i = 0; i < 5; i++) CHECK(g_adv[i] == floorf(g_adv[i]));
        CHECK(shape(a, L"a\x200b" L"b", latin, FALSE, latn, NULL) == S_OK);
        CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(a, L"a\x200b" L"b", g_clusters, g_tprops, 3, g_glyphs, g_gprops, g_count, latin, 20.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, g_adv, g_off) == S_OK);
        CHECK(g_adv[0] > 0 && g_adv[1] == 0 && g_adv[2] > 0);
        CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(a, L"ab", g_clusters, g_tprops, 2, g_glyphs, g_gprops, 2, latin, 20.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, NULL, g_off) == E_INVALIDARG);
        /* kerning: on by default (when the font kerns AV), never wider than without it */
        if (!no_hb) {
            FLOAT plain[5]; memcpy(plain, g_adv, sizeof plain);
            CHECK(IDWriteTextAnalyzer_GetGlyphs(a, L"AVAVA", 5, latin, FALSE, FALSE, &sa, NULL, NULL, NULL, NULL, 0, 64, g_clusters, g_tprops, g_glyphs, g_gprops, &cnt) == S_OK && cnt == 5);
            CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(a, L"AVAVA", g_clusters, g_tprops, 5, g_glyphs, g_gprops, cnt, latin, 20.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, g_adv, g_off) == S_OK);
            FLOAT sum = 0, ref = 0; for (int i = 0; i < 5; i++) { sum += g_adv[i]; ref += gm[i].advanceWidth * 20.0f / fm.designUnitsPerEm; }
            CHECK(sum <= ref + 0.001f);
            (void)plain;
        }
    }

    /* ---- complex scripts (HarfBuzz; the fallback keeps clusters but not the forms) */
    IDWriteFontFace *ar = face_of(coll, L"Noto Sans Arabic");
    if (ar) {
        /* Arabic: joining forms differ from the isolated cmap glyphs; lam-alef may ligate */
        CHECK(shape(a, L"\x0633\x0644\x0627\x0645", ar, TRUE, arab, NULL) == S_OK && g_count >= 3 && g_count <= 4);
        CHECK(g_clusters[0] == 0 && g_clusters[1] >= g_clusters[0] && g_clusters[2] >= g_clusters[1] && g_clusters[3] >= g_clusters[2]);
        if (!no_hb) CHECK(g_glyphs[0] != cmap(ar, 0x0633));   /* seen in its initial form */
        UINT32 n = g_count;
        CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(a, L"\x0633\x0644\x0627\x0645", g_clusters, g_tprops, 4, g_glyphs, g_gprops, n, ar, 20.0f, FALSE, TRUE, &sa, NULL, NULL, NULL, 0, g_adv, g_off) == S_OK);
        for (UINT32 i = 0; i < n; i++) CHECK(g_adv[i] > 0);
        /* national digits for ar-EG */
        IDWriteNumberSubstitution *nat = NULL;
        CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NATIONAL, L"ar-EG", FALSE, &nat) == S_OK && nat);
        CHECK(shape(a, L"12", ar, FALSE, arab, nat) == S_OK && g_count == 2 && g_glyphs[0] == cmap(ar, 0x0661) && g_glyphs[1] == cmap(ar, 0x0662));
        /* contextual: only inside runs of the digits' script */
        IDWriteNumberSubstitution *ctx = NULL;
        CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"ar-EG", FALSE, &ctx) == S_OK && ctx);
        CHECK(shape(a, L"1", ar, FALSE, latn, ctx) == S_OK && g_count == 1 && g_glyphs[0] == cmap(ar, '1'));
        CHECK(shape(a, L"1", ar, TRUE, arab, ctx) == S_OK && g_count == 1 && g_glyphs[0] == cmap(ar, 0x0661));
        IDWriteNumberSubstitution *none = NULL;
        CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, L"ar-EG", FALSE, &none) == S_OK);
        CHECK(shape(a, L"1", ar, TRUE, arab, none) == S_OK && g_glyphs[0] == cmap(ar, '1'));
        if (nat) IDWriteNumberSubstitution_Release(nat);
        if (ctx) IDWriteNumberSubstitution_Release(ctx);
        if (none) IDWriteNumberSubstitution_Release(none);
        IDWriteFontFace_Release(ar);
    }
    IDWriteFontFace *hi = face_of(coll, L"Noto Sans Devanagari");
    if (hi) {
        /* Hindi: ksha + i-matra is one cluster (the matra is drawn first) */
        CHECK(shape(a, L"\x0915\x094d\x0937\x093f", hi, FALSE, deva, NULL) == S_OK && g_count >= 2);
        CHECK(g_clusters[0] == 0 && g_clusters[1] == 0 && g_clusters[2] == 0 && g_clusters[3] == 0 && g_gprops[0].isClusterStart);
        for (UINT32 i = 1; i < g_count; i++) CHECK(!g_gprops[i].isClusterStart);
        CHECK(g_tprops[3].canBreakShapingAfter && !g_tprops[0].canBreakShapingAfter);
        if (!no_hb) CHECK(g_glyphs[0] != cmap(hi, 0x0915));   /* reordered/conjunct, not the plain ka */
        IDWriteFontFace_Release(hi);
    }
    IDWriteFontFace *emoji = face_of(coll, L"Noto Color Emoji");
    if (emoji) {
        /* a ZWJ family sequence is one cluster */
        static const WCHAR fam[] = L"\xd83d\xdc68\x200d\xd83d\xdc69\x200d\xd83d\xdc67";
        CHECK(shape(a, fam, emoji, FALSE, script_of(a, L"\xd83d\xdc68"), NULL) == S_OK && g_count >= 1);
        for (int i = 0; i < 8; i++) CHECK(g_clusters[i] == 0);
        if (!no_hb) CHECK(g_count == 1);
        IDWriteFontFace_Release(emoji);
    }
    test_analyzer_review174(f, a, latin, no_hb);
    IDWriteTextAnalyzer_Release(a);
}

/* ---- text formats and layouts: a renderer recording what it is asked to draw ---- */
#define MAXD 32
static struct { FLOAT x, y; UINT32 n, level, pos, len; UINT16 g0; IDWriteFontFace *face; DWRITE_MEASURING_MODE mode; FLOAT adv0; } druns[MAXD]; static int ndruns;
static struct { FLOAT x, y, w; } dul[MAXD]; static int nul, nst;
static struct { FLOAT x, y; IDWriteInlineObject *o; } dobj[MAXD]; static int nobj;
static BOOL snap_off = TRUE;
static HRESULT STDMETHODCALLTYPE r_qi(IDWriteTextRenderer *r, REFIID i, void **o) { (void)i; *o = r; return S_OK; }
static ULONG STDMETHODCALLTYPE r_ref(IDWriteTextRenderer *r) { (void)r; return 1; }
static HRESULT STDMETHODCALLTYPE r_snap(IDWriteTextRenderer *r, void *c, BOOL *d) { (void)r; (void)c; *d = snap_off; return S_OK; }
static HRESULT STDMETHODCALLTYPE r_xform(IDWriteTextRenderer *r, void *c, DWRITE_MATRIX *m) { (void)r; (void)c; DWRITE_MATRIX i = { 1, 0, 0, 1, 0, 0 }; *m = i; return S_OK; }
static HRESULT STDMETHODCALLTYPE r_ppd(IDWriteTextRenderer *r, void *c, FLOAT *p) { (void)r; (void)c; *p = 1.0f; return S_OK; }
static HRESULT STDMETHODCALLTYPE r_glyphs(IDWriteTextRenderer *r, void *c, FLOAT x, FLOAT y, DWRITE_MEASURING_MODE mode, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *d, IUnknown *e)
{
    (void)r; (void)c; (void)e;
    if (ndruns < MAXD) { druns[ndruns].x = x; druns[ndruns].y = y; druns[ndruns].n = run->glyphCount; druns[ndruns].level = run->bidiLevel; druns[ndruns].pos = d->textPosition;
        druns[ndruns].len = d->stringLength; druns[ndruns].g0 = run->glyphIndices[0]; druns[ndruns].face = run->fontFace; druns[ndruns].mode = mode; druns[ndruns].adv0 = run->glyphAdvances[0]; }
    ndruns++; return S_OK;
}
static HRESULT STDMETHODCALLTYPE r_ul(IDWriteTextRenderer *r, void *c, FLOAT x, FLOAT y, const DWRITE_UNDERLINE *u, IUnknown *e)
{ (void)r; (void)c; (void)e; if (nul < MAXD) { dul[nul].x = x; dul[nul].y = y; dul[nul].w = u->width; } nul++; return S_OK; }
static HRESULT STDMETHODCALLTYPE r_st(IDWriteTextRenderer *r, void *c, FLOAT x, FLOAT y, const DWRITE_STRIKETHROUGH *s, IUnknown *e) { (void)r; (void)c; (void)x; (void)y; (void)s; (void)e; nst++; return S_OK; }
static HRESULT STDMETHODCALLTYPE r_obj(IDWriteTextRenderer *r, void *c, FLOAT x, FLOAT y, IDWriteInlineObject *o, BOOL sw, BOOL rtl, IUnknown *e)
{ (void)r; (void)c; (void)sw; (void)rtl; (void)e; if (nobj < MAXD) { dobj[nobj].x = x; dobj[nobj].y = y; dobj[nobj].o = o; } nobj++; return S_OK; }
static IDWriteTextRendererVtbl r_vtbl = { r_qi, r_ref, r_ref, r_snap, r_xform, r_ppd, r_glyphs, r_ul, r_st, r_obj };
static IDWriteTextRenderer renderer = { &r_vtbl };
static void draw(IDWriteTextLayout *l, FLOAT x, FLOAT y) { ndruns = nul = nst = nobj = 0; CHECK(IDWriteTextLayout_Draw(l, NULL, &renderer, x, y) == S_OK); }

/* an inline object 30 wide, 10 high */
static HRESULT STDMETHODCALLTYPE io_qi(IDWriteInlineObject *o, REFIID r, void **out) { (void)r; *out = o; return S_OK; }
static ULONG STDMETHODCALLTYPE io_ref(IDWriteInlineObject *o) { (void)o; return 1; }
static HRESULT STDMETHODCALLTYPE io_draw(IDWriteInlineObject *o, void *c, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL s, BOOL rtl, IUnknown *e) { (void)o; (void)c; (void)r; (void)x; (void)y; (void)s; (void)rtl; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE io_metrics(IDWriteInlineObject *o, DWRITE_INLINE_OBJECT_METRICS *m) { (void)o; m->width = 30; m->height = 10; m->baseline = 8; m->supportsSideways = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE io_over(IDWriteInlineObject *o, DWRITE_OVERHANG_METRICS *m) { (void)o; memset(m, 0, sizeof *m); return S_OK; }
static HRESULT STDMETHODCALLTYPE io_breaks(IDWriteInlineObject *o, DWRITE_BREAK_CONDITION *b, DWRITE_BREAK_CONDITION *a) { (void)o; *b = *a = DWRITE_BREAK_CONDITION_NEUTRAL; return S_OK; }
static IDWriteInlineObjectVtbl io_vtbl = { io_qi, io_ref, io_ref, io_draw, io_metrics, io_over, io_breaks };
static IDWriteInlineObject inline_obj = { &io_vtbl };

static IDWriteTextLayout *layout(IDWriteFactory *f, IDWriteTextFormat *fmt, const WCHAR *t, FLOAT w, FLOAT h)
{
    IDWriteTextLayout *l = NULL;
    CHECK(IDWriteFactory_CreateTextLayout(f, t, (UINT32)wcslen(t), fmt, w, h, &l) == S_OK && l);
    return l;
}
static DWRITE_TEXT_METRICS tmetrics(IDWriteTextLayout *l) { DWRITE_TEXT_METRICS m; memset(&m, 0, sizeof m); CHECK(IDWriteTextLayout_GetMetrics(l, &m) == S_OK); return m; }
static DWRITE_LINE_METRICS lm[16]; static UINT32 nlm;
static void lines_of(IDWriteTextLayout *l) { nlm = 0; CHECK(IDWriteTextLayout_GetLineMetrics(l, lm, 16, &nlm) == S_OK); }
static DWRITE_CLUSTER_METRICS cm[64]; static UINT32 ncm;
static void clusters_of(IDWriteTextLayout *l) { ncm = 0; CHECK(IDWriteTextLayout_GetClusterMetrics(l, cm, 64, &ncm) == S_OK); }
#define CLOSE(a, b) (fabsf((a) - (b)) < 0.01f)

/* the sum of the cluster lengths and whether a cluster starts on a trailing surrogate (all clusters) */
static UINT32 cluster_total(IDWriteTextLayout *l, const WCHAR *t, BOOL *split_pair, UINT32 *max_len, UINT32 *min_len)
{
    UINT32 n = 0, sum = 0;
    IDWriteTextLayout_GetClusterMetrics(l, NULL, 0, &n);
    DWRITE_CLUSTER_METRICS *c = HeapAlloc(GetProcessHeap(), 0, (n ? n : 1) * sizeof *c);
    CHECK(IDWriteTextLayout_GetClusterMetrics(l, c, n, &n) == S_OK);
    *split_pair = FALSE; *max_len = 0; *min_len = ~0u;
    for (UINT32 i = 0; i < n; i++) {
        if (t[sum] >= 0xdc00 && t[sum] < 0xe000) *split_pair = TRUE;
        if (c[i].length > *max_len) *max_len = c[i].length;
        if (c[i].length < *min_len) *min_len = c[i].length;
        sum += c[i].length;
    }
    HeapFree(GetProcessHeap(), 0, c);
    return sum;
}
static WCHAR *repeat(const WCHAR *unit, UINT32 times)
{
    UINT32 u = (UINT32)wcslen(unit);
    WCHAR *t = HeapAlloc(GetProcessHeap(), 0, (u * times + 1) * sizeof(WCHAR));
    for (UINT32 i = 0; i < times; i++) memcpy(t + i * u, unit, u * sizeof(WCHAR));
    t[u * times] = 0;
    return t;
}

/* regressions from review 139 */
static void test_layout_review139(IDWriteFactory *f, IDWriteTextFormat *fmt)
{
    IDWriteTextLayout *l; DWRITE_TEXT_METRICS tm; DWRITE_TEXT_RANGE got; FLOAT fs; DWRITE_FONT_WEIGHT w;
    BOOL split; UINT32 maxl, minl;
    LARGE_INTEGER fr, t0, t1; QueryPerformanceFrequency(&fr);

    /* H1: font fallback for 20k mixed CJK/Latin characters took seconds (FcFontSort per character);
     * now one sorted list per request, searched per character. Generous bound. */
    {
        WCHAR *t = HeapAlloc(GetProcessHeap(), 0, 20001 * sizeof(WCHAR)); UINT32 n = 0;
        for (UINT32 i = 0; i < 10000; i++) { t[n++] = (WCHAR)(0x4e00 + (i * 7) % 20000); t[n++] = (i % 3) ? L' ' : L','; }
        t[n] = 0;
        l = NULL;
        CHECK(IDWriteFactory_CreateTextLayout(f, t, n, fmt, 800, 10000, &l) == S_OK && l);
        QueryPerformanceCounter(&t0);
        if (l) CHECK(IDWriteTextLayout_GetMetrics(l, &tm) == S_OK && tm.lineCount > 100);
        QueryPerformanceCounter(&t1);
        double ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / fr.QuadPart;
        if (ms > 2000) printf("FAIL: 20k CJK/Latin characters took %.0f ms (font fallback)\n", ms), fails++;
        /* M5: a new width redoes only the lines, not analysis and shaping */
        QueryPerformanceCounter(&t0);
        if (l) CHECK(IDWriteTextLayout_SetMaxWidth(l, 600) == S_OK && IDWriteTextLayout_GetMetrics(l, &tm) == S_OK && tm.lineCount > 100 && tm.layoutWidth == 600);
        QueryPerformanceCounter(&t1);
        ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / fr.QuadPart;
        if (ms > 50) printf("FAIL: SetMaxWidth relayout of 20k characters took %.1f ms\n", ms), fails++;
        if (l) IDWriteTextLayout_Release(l);
        HeapFree(GetProcessHeap(), 0, t);
    }
    /* H1: CJK runs separated by Latin text share one fallback face (they used to get a new one each) */
    l = layout(f, fmt, L"\x65e5" L"a\x672c", 1000, 100);
    if (l) {
        draw(l, 0, 0);
        if (ndruns == 3 && druns[0].face != druns[1].face) CHECK(druns[0].face == druns[2].face);   /* 1 run: no CJK font installed */
        else CHECK(ndruns == 1);
        IDWriteTextLayout_Release(l);
    }

    /* H2: one run of 70k characters failed (GetGlyphs' 16-bit cluster map): runs are shaped in pieces */
    {
        WCHAR *t = repeat(L"aaaaaaa ", 70000 / 8);
        l = layout(f, fmt, t, 800, 10000);
        if (l) {
            CHECK(IDWriteTextLayout_GetMetrics(l, &tm) == S_OK && tm.lineCount > 100);
            CHECK(cluster_total(l, t, &split, &maxl, &minl) == 70000 && maxl == 1);
            draw(l, 0, 0);
            CHECK(ndruns > 100);
            IDWriteTextLayout_Release(l);
        }
        HeapFree(GetProcessHeap(), 0, t);
        /* no break opportunity at all: split between graphemes, never inside one */
        t = repeat(L"e\x0301", 35000);
        l = layout(f, fmt, t, 800, 10000);
        if (l) {
            CHECK(IDWriteTextLayout_GetMetrics(l, &tm) == S_OK && tm.lineCount > 1);
            CHECK(cluster_total(l, t, &split, &maxl, &minl) == 70000 && maxl == 2 && minl == 2);
            IDWriteTextLayout_Release(l);
        }
        HeapFree(GetProcessHeap(), 0, t);
        t = repeat(L"a\xd800\xdc00", 23334);   /* LINEAR B (AL): no break opportunity, pairs throughout */
        l = layout(f, fmt, t, 800, 10000);
        if (l) {
            CHECK(IDWriteTextLayout_GetMetrics(l, &tm) == S_OK && tm.lineCount > 1);
            CHECK(cluster_total(l, t, &split, &maxl, &minl) == 70002 && !split);
            IDWriteTextLayout_Release(l);
        }
        HeapFree(GetProcessHeap(), 0, t);
    }

    /* M1: a range that splits a surrogate pair laid out its trailing half twice (cluster lengths 5 for 4) */
    l = layout(f, fmt, L"x\xd83d\xde00y", 1000, 100);
    if (l) {
        DWRITE_TEXT_RANGE mid = { 2, 2 };
        CHECK(IDWriteTextLayout_SetFontSize(l, 20.0f, mid) == S_OK);
        CHECK(cluster_total(l, L"x\xd83d\xde00y", &split, &maxl, &minl) == 4);
        lines_of(l);
        CHECK(nlm == 1 && lm[0].length == 4);
        IDWriteTextLayout_Release(l);
    }

    /* M3: ranges run to ~0u; past the end the format's value, or what was set there */
    l = layout(f, fmt, L"abcd", 100, 100);
    if (l) {
        DWRITE_TEXT_RANGE r04 = { 0, 4 }, past = { 10, 5 };
        CHECK(IDWriteTextLayout_GetFontSize(l, 0, &fs, &got) == S_OK && fs == 16.0f && got.startPosition == 0 && got.length == ~0u);
        CHECK(IDWriteTextLayout_GetFontSize(l, 20, &fs, &got) == S_OK && fs == 16.0f && got.startPosition == 0 && got.length == ~0u);
        CHECK(IDWriteTextLayout_SetFontSize(l, 15.0f, r04) == S_OK);
        CHECK(IDWriteTextLayout_GetFontSize(l, 1, &fs, &got) == S_OK && fs == 15.0f && got.startPosition == 0 && got.length == 4);
        CHECK(IDWriteTextLayout_GetFontSize(l, 20, &fs, &got) == S_OK && fs == 16.0f && got.startPosition == 4 && got.length == ~0u - 4);   /* was 15 */
        CHECK(IDWriteTextLayout_SetFontWeight(l, DWRITE_FONT_WEIGHT_BOLD, past) == S_OK);   /* was dropped */
        CHECK(IDWriteTextLayout_GetFontWeight(l, 12, &w, &got) == S_OK && w == DWRITE_FONT_WEIGHT_BOLD && got.startPosition == 10 && got.length == 5);
        /* Windows DirectWrite returns the unified formatting run (split at pos 4 by SetFontSize above; verified Win11 26100). */
        CHECK(IDWriteTextLayout_GetFontWeight(l, 2, &w, &got) == S_OK && w == DWRITE_FONT_WEIGHT_NORMAL && got.startPosition == 0 && got.length == 4);
        CHECK(IDWriteTextLayout_GetFontWeight(l, 15, &w, &got) == S_OK && w == DWRITE_FONT_WEIGHT_NORMAL && got.startPosition == 15 && got.length == ~0u - 15);
        CHECK(IDWriteTextLayout_GetFontWeight(l, 0, NULL, &got) == E_INVALIDARG);
        lines_of(l);
        CHECK(nlm == 1 && lm[0].length == 4);
        IDWriteTextLayout_Release(l);
    }

    /* M5: relayout without re-analysis restores the widths that justification changed */
    l = layout(f, fmt, L"aa bb cc dd ee", 1000, 100);
    if (l) {
        clusters_of(l);
        FLOAT space = cm[2].width, word = cm[0].width * 2;
        CHECK(IDWriteTextLayout_SetTextAlignment(l, DWRITE_TEXT_ALIGNMENT_JUSTIFIED) == S_OK && IDWriteTextLayout_SetMaxWidth(l, word * 3 + space * 2 + 8) == S_OK);
        clusters_of(l); lines_of(l);
        CHECK(nlm == 2 && cm[2].width > space + 1);   /* stretched */
        CHECK(IDWriteTextLayout_SetMaxWidth(l, 1000) == S_OK);
        clusters_of(l); lines_of(l);
        CHECK(nlm == 1 && CLOSE(cm[2].width, space));   /* the last line is not justified: natural again */
        CHECK(IDWriteTextLayout_SetWordWrapping(l, DWRITE_WORD_WRAPPING_NO_WRAP) == S_OK && IDWriteTextLayout_SetMaxWidth(l, word + space + 2) == S_OK);
        lines_of(l);
        CHECK(nlm == 1);
        CHECK(IDWriteTextLayout_SetWordWrapping(l, DWRITE_WORD_WRAPPING_WRAP) == S_OK);
        lines_of(l);
        CHECK(nlm == 5);
        IDWriteTextLayout_Release(l);
    }
}

/* ---- review 139 L5 (topic 174): a layout used from the renderer and from other threads */
static IDWriteTextLayout *re_layout; static int re_calls; static FLOAT re_size[16]; static UINT32 re_lines;
/* the first glyph run changes the layout being drawn and re-analyses it */
static HRESULT STDMETHODCALLTYPE re_glyphs(IDWriteTextRenderer *r, void *c, FLOAT x, FLOAT y, DWRITE_MEASURING_MODE mode, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *d, IUnknown *e)
{
    (void)r; (void)c; (void)x; (void)y; (void)mode; (void)d; (void)e;
    if (re_calls < 16) re_size[re_calls] = run->fontEmSize;
    if (!re_calls++) {
        DWRITE_TEXT_RANGE all = { 0, ~0u }; DWRITE_TEXT_METRICS m;
        CHECK(IDWriteTextLayout_SetFontSize(re_layout, 40.0f, all) == S_OK);
        CHECK(IDWriteTextLayout_SetMaxWidth(re_layout, 1000.0f) == S_OK);
        CHECK(IDWriteTextLayout_GetMetrics(re_layout, &m) == S_OK);
        re_lines = m.lineCount;
    }
    return S_OK;
}
static IDWriteTextRendererVtbl re_vtbl = { r_qi, r_ref, r_ref, r_snap, r_xform, r_ppd, re_glyphs, r_ul, r_st, r_obj };
static IDWriteTextRenderer re_renderer = { &re_vtbl };
/* an inline object whose GetMetrics asks the layout that measures it for its metrics (once) */
static HRESULT re_inner = S_OK; static int re_asks;
static HRESULT STDMETHODCALLTYPE re_io_metrics(IDWriteInlineObject *o, DWRITE_INLINE_OBJECT_METRICS *m)
{
    if (!re_asks++) { DWRITE_TEXT_METRICS tm; re_inner = IDWriteTextLayout_GetMetrics(re_layout, &tm); }
    return io_metrics(o, m);
}
static IDWriteInlineObjectVtbl re_io_vtbl = { io_qi, io_ref, io_ref, io_draw, re_io_metrics, io_over, io_breaks };
static IDWriteInlineObject re_inline = { &re_io_vtbl };
/* threads: one draws, one changes the layout, one reads metrics and hit tests */
static volatile LONG st_stop, st_draws, st_glyphs, st_changes, st_reads, st_errors;
static IDWriteFactory *st_factory; static IDWriteTextFormat *st_fmt;
static HRESULT STDMETHODCALLTYPE st_glyphrun(IDWriteTextRenderer *r, void *c, FLOAT x, FLOAT y, DWRITE_MEASURING_MODE mode, const DWRITE_GLYPH_RUN *run, const DWRITE_GLYPH_RUN_DESCRIPTION *d, IUnknown *e)
{
    (void)r; (void)c; (void)x; (void)y; (void)mode; (void)e;
    UINT32 sum = 0;   /* touch everything the run points to */
    for (UINT32 i = 0; i < run->glyphCount; i++) sum += run->glyphIndices[i] + (UINT32)run->glyphAdvances[i];
    for (UINT32 i = 0; i < d->stringLength; i++) sum += d->string[i] + d->clusterMap[i];
    if (!run->glyphCount || !(run->fontEmSize == 12.0f || run->fontEmSize == 18.0f)) InterlockedIncrement(&st_errors);
    InterlockedExchangeAdd(&st_glyphs, (LONG)(sum & 1) + 1);
    return S_OK;
}
static IDWriteTextRendererVtbl st174_vtbl = { r_qi, r_ref, r_ref, r_snap, r_xform, r_ppd, st_glyphrun, r_ul, r_st, r_obj };
static IDWriteTextRenderer st174_renderer = { &st174_vtbl };
static DWORD WINAPI st_drawer(void *p)
{
    IDWriteTextLayout *l = p;
    while (!st_stop) { if (IDWriteTextLayout_Draw(l, NULL, &st174_renderer, 0, 0) != S_OK) InterlockedIncrement(&st_errors); InterlockedIncrement(&st_draws); }
    return 0;
}
static DWORD WINAPI st_changer(void *p)
{
    IDWriteTextLayout *l = p; DWRITE_TEXT_RANGE all = { 0, ~0u }, some = { 3, 20 }; DWRITE_TEXT_METRICS m;
    for (UINT32 i = 0; !st_stop; i++) {
        HRESULT hr = IDWriteTextLayout_SetFontSize(l, i & 1 ? 18.0f : 12.0f, all);
        hr |= IDWriteTextLayout_SetMaxWidth(l, i & 2 ? 120.0f : 400.0f);
        hr |= IDWriteTextLayout_SetUnderline(l, i & 4 ? TRUE : FALSE, some);
        hr |= IDWriteTextLayout_SetTextAlignment(l, i & 8 ? DWRITE_TEXT_ALIGNMENT_CENTER : DWRITE_TEXT_ALIGNMENT_LEADING);
        if (i & 1) hr |= IDWriteTextLayout_GetMetrics(l, &m);
        if (!(i & 15)) {   /* a new layout with this one as its format */
            IDWriteTextLayout *n = NULL;
            hr |= IDWriteFactory_CreateTextLayout(st_factory, L"new layout", 10, (IDWriteTextFormat *)l, 100, 100, &n);
            if (n) { hr |= IDWriteTextLayout_GetMetrics(n, &m); IDWriteTextLayout_Release(n); }
        }
        if (hr) InterlockedIncrement(&st_errors);
        InterlockedIncrement(&st_changes);
    }
    return 0;
}
static DWORD WINAPI st_reader(void *p)
{
    IDWriteTextLayout *l = p; DWRITE_TEXT_METRICS m; DWRITE_LINE_METRICS lmx[64]; DWRITE_HIT_TEST_METRICS h; UINT32 n; BOOL tr, in; FLOAT x, y;
    DWRITE_CLUSTER_METRICS *c = HeapAlloc(GetProcessHeap(), 0, 512 * sizeof *c);
    while (!st_stop) {
        HRESULT hr = IDWriteTextLayout_GetMetrics(l, &m);
        hr |= IDWriteTextLayout_GetLineMetrics(l, lmx, 64, &n);
        hr |= IDWriteTextLayout_GetClusterMetrics(l, c, 512, &n);
        hr |= IDWriteTextLayout_HitTestPoint(l, 50, 20, &tr, &in, &h);
        hr |= IDWriteTextLayout_HitTestTextPosition(l, 30, FALSE, &x, &y, &h);
        FLOAT fs = 0; hr |= IDWriteTextLayout_GetFontSize(l, 5, &fs, NULL);
        if (hr || !(fs == 12.0f || fs == 18.0f)) InterlockedIncrement(&st_errors);
        InterlockedIncrement(&st_reads);
    }
    HeapFree(GetProcessHeap(), 0, c);
    return 0;
}
static void test_layout_review174(IDWriteFactory *f, IDWriteTextFormat *fmt)
{
    IDWriteTextLayout *l; DWRITE_TEXT_METRICS m;

    /* a renderer that changes the layout during Draw: the Draw goes on with what it started (no use
     * after free of the lines and runs it walks), the next Draw has the change */
    l = re_layout = layout(f, fmt, L"one two three four five six", 40, 1000);
    m = tmetrics(l);
    CHECK(m.lineCount >= 4);
    UINT32 before = m.lineCount;
    re_calls = 0; re_lines = 0;
    CHECK(IDWriteTextLayout_Draw(l, NULL, &re_renderer, 0, 0) == S_OK);
    CHECK(re_calls == (int)before && re_lines == 1);
    for (int i = 0; i < re_calls && i < 16; i++) CHECK(re_size[i] == 16.0f);
    re_calls = 0;
    CHECK(IDWriteTextLayout_Draw(l, NULL, &re_renderer, 0, 0) == S_OK);
    CHECK(re_calls == 1 && re_size[0] == 40.0f);
    IDWriteTextLayout_Release(l);

    /* an inline object asking the layout while the layout measures it: the inner call must not
     * re-enter the analysis (Titania fails it with ERROR_INVALID_STATE; Windows is unverified, so
     * success is accepted too); the outer call succeeds with the right metrics */
    l = re_layout = layout(f, fmt, L"ab cd ef", 400, 100);
    DWRITE_TEXT_RANGE r1 = { 3, 2 };
    CHECK(IDWriteTextLayout_SetInlineObject(l, &re_inline, r1) == S_OK);
    re_asks = 0; re_inner = S_OK;
    m = tmetrics(l);
    CHECK(re_asks >= 1 && (re_inner == S_OK || re_inner == HRESULT_FROM_WIN32(ERROR_INVALID_STATE)) && m.lineCount == 1 && m.width > 30);
    m = tmetrics(l);   /* and the layout is fine afterwards */
    CHECK(m.lineCount == 1);
    IDWriteTextLayout_Release(l);

    /* one layout drawn, changed and measured by three threads at once (1.5 s) */
    WCHAR *t = repeat(L"Lorem ipsum dolor sit amet, consectetur. ", 12);
    CHECK(IDWriteFactory_CreateTextLayout(f, t, (UINT32)wcslen(t), fmt, 400, 1000, &l) == S_OK && l);
    DWRITE_TEXT_RANGE all = { 0, ~0u };
    CHECK(IDWriteTextLayout_SetFontSize(l, 12.0f, all) == S_OK);
    st_factory = f; st_fmt = fmt; st_stop = st_draws = st_glyphs = st_changes = st_reads = st_errors = 0;
    HANDLE th[3];
    th[0] = CreateThread(NULL, 0, st_drawer, l, 0, NULL);
    th[1] = CreateThread(NULL, 0, st_changer, l, 0, NULL);
    th[2] = CreateThread(NULL, 0, st_reader, l, 0, NULL);
    Sleep(1500);
    st_stop = 1;
    CHECK(WaitForMultipleObjects(3, th, TRUE, 30000) == WAIT_OBJECT_0);
    for (int i = 0; i < 3; i++) CloseHandle(th[i]);
    CHECK(st_errors == 0 && st_draws > 10 && st_glyphs > 10 && st_changes > 10 && st_reads > 10);
    if (st_errors) printf("note: %ld errors in %ld draws, %ld changes, %ld reads\n", st_errors, st_draws, st_changes, st_reads);
    IDWriteTextLayout_Release(l);
    HeapFree(GetProcessHeap(), 0, t);

#ifndef _WIN64
    /* L1: a text that cannot be copied is E_OUTOFMEMORY (it was abort(): -fno-exceptions) */
    l = (IDWriteTextLayout *)(INT_PTR)1;
    CHECK(IDWriteFactory_CreateTextLayout(f, L"abc", 0x7ffffff0, fmt, 100, 100, &l) == E_OUTOFMEMORY && !l);
#endif
}

static void test_text_layout(IDWriteFactory *f)
{
    /* ---- CreateTextFormat */
    IDWriteTextFormat *fmt = NULL, *bad = (IDWriteTextFormat *)(INT_PTR)1;
    CHECK(IDWriteFactory_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", &fmt) == S_OK && fmt);
    if (!fmt) return;
    CHECK(IDWriteFactory_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 0.0f, L"en-us", &bad) == E_INVALIDARG && !bad);
    CHECK(IDWriteFactory_CreateTextFormat(f, NULL, NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", &bad) == E_INVALIDARG);
    CHECK(IDWriteFactory_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, NULL, &bad) == E_INVALIDARG);
    CHECK(IDWriteFactory_CreateTextFormat(f, L"Arial", NULL, 0, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", &bad) == E_INVALIDARG);
    CHECK(IDWriteFactory_CreateTextFormat(f, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_UNDEFINED, 16.0f, L"en-us", &bad) == E_INVALIDARG);
    WCHAR name[64]; IDWriteFontCollection *fc = NULL;
    CHECK(IDWriteTextFormat_GetFontFamilyNameLength(fmt) == 5 && IDWriteTextFormat_GetFontFamilyName(fmt, name, 64) == S_OK && !wcscmp(name, L"Arial"));
    CHECK(IDWriteTextFormat_GetFontFamilyName(fmt, name, 5) == E_NOT_SUFFICIENT_BUFFER);
    CHECK(IDWriteTextFormat_GetLocaleName(fmt, name, 64) == S_OK && !wcscmp(name, L"en-us"));
    CHECK(IDWriteTextFormat_GetFontSize(fmt) == 16.0f && IDWriteTextFormat_GetFontWeight(fmt) == DWRITE_FONT_WEIGHT_NORMAL && IDWriteTextFormat_GetFontStretch(fmt) == DWRITE_FONT_STRETCH_NORMAL);
    CHECK(IDWriteTextFormat_GetFontCollection(fmt, &fc) == S_OK && fc);   /* NULL: the system collection */
    if (fc) IDWriteFontCollection_Release(fc);
    CHECK(IDWriteTextFormat_GetTextAlignment(fmt) == DWRITE_TEXT_ALIGNMENT_LEADING && IDWriteTextFormat_GetParagraphAlignment(fmt) == DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
    CHECK(IDWriteTextFormat_GetWordWrapping(fmt) == DWRITE_WORD_WRAPPING_WRAP && IDWriteTextFormat_GetReadingDirection(fmt) == DWRITE_READING_DIRECTION_LEFT_TO_RIGHT);
    CHECK(IDWriteTextFormat_GetFlowDirection(fmt) == DWRITE_FLOW_DIRECTION_TOP_TO_BOTTOM && IDWriteTextFormat_GetIncrementalTabStop(fmt) == 64.0f);
    DWRITE_TRIMMING trim = { 5, 1, 1 }; IDWriteInlineObject *sign = (IDWriteInlineObject *)(INT_PTR)1;
    CHECK(IDWriteTextFormat_GetTrimming(fmt, &trim, &sign) == S_OK && trim.granularity == DWRITE_TRIMMING_GRANULARITY_NONE && !sign);
    DWRITE_LINE_SPACING_METHOD lsm = 7; FLOAT sp = 1, bl = 1;
    CHECK(IDWriteTextFormat_GetLineSpacing(fmt, &lsm, &sp, &bl) == S_OK && lsm == DWRITE_LINE_SPACING_METHOD_DEFAULT && sp == 0 && bl == 0);
    CHECK(IDWriteTextFormat_SetTextAlignment(fmt, 4) == E_INVALIDARG && IDWriteTextFormat_GetTextAlignment(fmt) == DWRITE_TEXT_ALIGNMENT_LEADING);
    CHECK(IDWriteTextFormat_SetIncrementalTabStop(fmt, 0) == E_INVALIDARG);
    CHECK(IDWriteTextFormat_SetLineSpacing(fmt, DWRITE_LINE_SPACING_METHOD_UNIFORM, -1, 0) == E_INVALIDARG);
    trim.granularity = 3;
    CHECK(IDWriteTextFormat_SetTrimming(fmt, &trim, NULL) == E_INVALIDARG && IDWriteTextFormat_SetTrimming(fmt, NULL, NULL) == E_INVALIDARG);

    /* ---- the ellipsis sign */
    CHECK(IDWriteFactory_CreateEllipsisTrimmingSign(f, fmt, &sign) == S_OK && sign);
    DWRITE_INLINE_OBJECT_METRICS im = { 0 };
    CHECK(sign && IDWriteInlineObject_GetMetrics(sign, &im) == S_OK && im.width > 2 && im.width < 32 && im.height == 0 && im.baseline == 0);
    IDWriteInlineObject *sign2 = (IDWriteInlineObject *)(INT_PTR)1;
    CHECK(IDWriteFactory_CreateEllipsisTrimmingSign(f, NULL, &sign2) == E_INVALIDARG && !sign2);

    /* ---- a single line */
    IDWriteTextLayout *l = layout(f, fmt, L"Hello world", 1000, 100);
    if (!l) { IDWriteTextFormat_Release(fmt); return; }
    clusters_of(l); lines_of(l);
    DWRITE_TEXT_METRICS tm = tmetrics(l);
    CHECK(ncm == 11 && nlm == 1 && tm.lineCount == 1 && lm[0].length == 11 && lm[0].trailingWhitespaceLength == 0 && lm[0].newlineLength == 0 && !lm[0].isTrimmed);
    FLOAT hello = 0, world = 0, all = 0;
    for (UINT32 i = 0; i < ncm; i++) { all += cm[i].width; if (i < 5) hello += cm[i].width; if (i > 5) world += cm[i].width; CHECK(cm[i].length == 1); }
    CHECK(cm[5].isWhitespace && cm[5].canWrapLineAfter && !cm[4].canWrapLineAfter && !cm[4].isWhitespace && !cm[0].isRightToLeft);
    CHECK(CLOSE(tm.width, all) && CLOSE(tm.widthIncludingTrailingWhitespace, all) && tm.left == 0 && tm.top == 0 && tm.layoutWidth == 1000 && tm.layoutHeight == 100);
    CHECK(lm[0].height > 16 && lm[0].height < 32 && lm[0].baseline > 10 && lm[0].baseline < lm[0].height && CLOSE(tm.height, lm[0].height));
    FLOAT minw = 0;
    CHECK(IDWriteTextLayout_DetermineMinWidth(l, &minw) == S_OK && CLOSE(minw, hello > world ? hello : world));
    UINT32 n = 0;
    CHECK(IDWriteTextLayout_GetLineMetrics(l, lm, 0, &n) == E_NOT_SUFFICIENT_BUFFER && n == 1);
    CHECK(IDWriteTextLayout_GetClusterMetrics(l, cm, 3, &n) == E_NOT_SUFFICIENT_BUFFER && n == 11);
    CHECK(IDWriteTextLayout_GetMetrics(l, NULL) == E_INVALIDARG);
    /* drawing: one glyph run on the baseline */
    draw(l, 10, 20);
    CHECK(ndruns == 1 && druns[0].n == 11 && CLOSE(druns[0].x, 10) && CLOSE(druns[0].y, 20 + lm[0].baseline) && druns[0].pos == 0 && druns[0].len == 11 && druns[0].level == 0);
    CHECK(druns[0].mode == DWRITE_MEASURING_MODE_NATURAL && nul == 0 && nobj == 0);
    CHECK(IDWriteTextLayout_Draw(l, NULL, NULL, 0, 0) == E_INVALIDARG);
    /* hit testing */
    FLOAT hx = -1, hy = -1; DWRITE_HIT_TEST_METRICS ht; BOOL trailing = 2, inside = 2;
    CHECK(IDWriteTextLayout_HitTestTextPosition(l, 0, FALSE, &hx, &hy, &ht) == S_OK && hx == 0 && hy == 0 && ht.textPosition == 0 && ht.length == 1 && CLOSE(ht.width, cm[0].width) && ht.isText);
    CHECK(IDWriteTextLayout_HitTestTextPosition(l, 0, TRUE, &hx, &hy, &ht) == S_OK && CLOSE(hx, cm[0].width));
    CHECK(IDWriteTextLayout_HitTestTextPosition(l, 6, FALSE, &hx, &hy, &ht) == S_OK && CLOSE(hx, hello + cm[5].width) && ht.textPosition == 6);
    CHECK(IDWriteTextLayout_HitTestTextPosition(l, 11, FALSE, &hx, &hy, &ht) == S_OK && CLOSE(hx, all));   /* the end */
    CHECK(IDWriteTextLayout_HitTestTextPosition(l, 0, FALSE, NULL, &hy, &ht) == E_INVALIDARG);
    CHECK(IDWriteTextLayout_HitTestPoint(l, cm[0].width * 0.25f, 5, &trailing, &inside, &ht) == S_OK && ht.textPosition == 0 && !trailing && inside);
    CHECK(IDWriteTextLayout_HitTestPoint(l, cm[0].width * 0.75f, 5, &trailing, &inside, &ht) == S_OK && ht.textPosition == 0 && trailing && inside);
    CHECK(IDWriteTextLayout_HitTestPoint(l, all + 50, 5, &trailing, &inside, &ht) == S_OK && ht.textPosition == 10 && trailing && !inside);
    CHECK(IDWriteTextLayout_HitTestPoint(l, -5, 500, &trailing, &inside, &ht) == S_OK && ht.textPosition == 0 && !trailing && !inside);
    DWRITE_HIT_TEST_METRICS hr[4];
    CHECK(IDWriteTextLayout_HitTestTextRange(l, 0, 5, 100, 200, hr, 4, &n) == S_OK && n == 1 && hr[0].textPosition == 0 && hr[0].length == 5 && CLOSE(hr[0].width, hello) && CLOSE(hr[0].left, 100) && CLOSE(hr[0].top, 200));
    CHECK(IDWriteTextLayout_HitTestTextRange(l, 0, 5, 0, 0, hr, 0, &n) == E_NOT_SUFFICIENT_BUFFER && n == 1);
    /* ranges: formatting set on part of the text */
    DWRITE_TEXT_RANGE r2 = { 2, 3 }, got = { 0, 0 };
    DWRITE_FONT_WEIGHT w = 0;
    CHECK(IDWriteTextLayout_SetFontWeight(l, DWRITE_FONT_WEIGHT_BOLD, r2) == S_OK);
    CHECK(IDWriteTextLayout_GetFontWeight(l, 3, &w, &got) == S_OK && w == DWRITE_FONT_WEIGHT_BOLD && got.startPosition == 2 && got.length == 3);
    CHECK(IDWriteTextLayout_GetFontWeight(l, 0, &w, &got) == S_OK && w == DWRITE_FONT_WEIGHT_NORMAL && got.startPosition == 0 && got.length == 2);
    CHECK(IDWriteTextLayout_GetFontWeight(l, 6, &w, &got) == S_OK && w == DWRITE_FONT_WEIGHT_NORMAL && got.startPosition == 5 && got.length == ~0u - 5);   /* to ~0u */
    CHECK(IDWriteTextLayout_SetFontWeight(l, 0, r2) == E_INVALIDARG && IDWriteTextLayout_SetFontSize(l, 0, r2) == E_INVALIDARG && IDWriteTextLayout_SetFontFamilyName(l, NULL, r2) == E_INVALIDARG);
    DWRITE_TEXT_RANGE huge = { 8, 0xfffffff0 };   /* past the end: kept as set */
    CHECK(IDWriteTextLayout_SetFontSize(l, 20.0f, huge) == S_OK);
    FLOAT fs = 0;
    CHECK(IDWriteTextLayout_GetFontSize(l, 10, &fs, &got) == S_OK && fs == 20.0f && got.startPosition == 8 && got.length == 0xfffffff0);
    CHECK(IDWriteTextLayout_SetFontSize(l, 16.0f, huge) == S_OK && IDWriteTextLayout_GetFontSize(l, 6, &fs, &got) == S_OK && fs == 16.0f && got.startPosition == 5 && got.length == ~0u - 5);   /* merged back past bold r2 */
    CHECK(IDWriteTextLayout_SetFontFamilyName(l, L"Courier New", r2) == S_OK && IDWriteTextLayout_GetFontFamilyName(l, 2, name, 64, &got) == S_OK && !wcscmp(name, L"Courier New"));
    CHECK(IDWriteTextLayout_GetFontFamilyName(l, 0, name, 64, NULL) == S_OK && !wcscmp(name, L"Arial"));
    draw(l, 0, 0);
    CHECK(ndruns == 3 && druns[1].pos == 2 && druns[1].len == 3);   /* a run per formatting */
    /* underline */
    CHECK(IDWriteTextLayout_SetUnderline(l, TRUE, r2) == S_OK);
    draw(l, 0, 0);
    CHECK(nul == 1 && dul[0].w > 0);
    IDWriteTextLayout_Release(l);

    /* ---- wrapping */
    l = layout(f, fmt, L"Hello world", hello + cm[5].width + 2, 100);
    lines_of(l); tm = tmetrics(l);
    CHECK(nlm == 2 && lm[0].length == 6 && lm[0].trailingWhitespaceLength == 1 && lm[1].length == 5 && tm.lineCount == 2);
    CHECK(CLOSE(tm.width, hello > world ? hello : world) && CLOSE(tm.height, lm[0].height + lm[1].height));
    CHECK(IDWriteTextLayout_HitTestTextPosition(l, 6, FALSE, &hx, &hy, &ht) == S_OK && hx == 0 && CLOSE(hy, lm[0].height));
    draw(l, 0, 0);
    CHECK(ndruns == 2 && CLOSE(druns[1].y - druns[0].y, lm[0].height));
    /* no wrapping */
    CHECK(IDWriteTextLayout_SetWordWrapping(l, DWRITE_WORD_WRAPPING_NO_WRAP) == S_OK);
    lines_of(l); CHECK(nlm == 1);
    CHECK(IDWriteTextLayout_SetWordWrapping(l, 9) == E_INVALIDARG);
    IDWriteTextLayout_Release(l);
    /* a word wider than the box: broken inside (WRAP), kept whole (WHOLE_WORD) */
    l = layout(f, fmt, L"Helloworld", hello * 0.7f, 100);
    lines_of(l); CHECK(nlm >= 2);
    CHECK(IDWriteTextLayout_SetWordWrapping(l, DWRITE_WORD_WRAPPING_WHOLE_WORD) == S_OK);
    lines_of(l); CHECK(nlm == 1);
    CHECK(IDWriteTextLayout_SetWordWrapping(l, DWRITE_WORD_WRAPPING_CHARACTER) == S_OK);
    lines_of(l); CHECK(nlm >= 2);
    IDWriteTextLayout_Release(l);
    /* newlines: mandatory breaks, a final empty line, CR LF as one cluster */
    l = layout(f, fmt, L"a\r\nb\n", 1000, 100);
    lines_of(l);
    CHECK(nlm == 3 && lm[0].length == 3 && lm[0].newlineLength == 2 && lm[0].trailingWhitespaceLength == 2 && lm[1].length == 2 && lm[1].newlineLength == 1 && lm[2].length == 0 && lm[2].height > 0);
    clusters_of(l); CHECK(ncm == 5 && !cm[1].isNewline && cm[1].length == 1 && cm[1].width == 0 && cm[2].isNewline && cm[2].length == 1 && cm[2].width == 0);
    IDWriteTextLayout_Release(l);
    /* no text: one line of the format's height */
    l = layout(f, fmt, L"", 1000, 100);
    lines_of(l); tm = tmetrics(l);
    CHECK(nlm == 1 && lm[0].length == 0 && lm[0].height > 0 && tm.width == 0);
    clusters_of(l); CHECK(ncm == 0);
    CHECK(IDWriteTextLayout_HitTestTextPosition(l, 0, FALSE, &hx, &hy, &ht) == S_OK && hx == 0 && ht.length == 0);
    IDWriteTextLayout_Release(l);
    CHECK(IDWriteFactory_CreateTextLayout(f, L"x", 1, NULL, 10, 10, &l) == E_INVALIDARG);
    CHECK(IDWriteFactory_CreateTextLayout(f, NULL, 1, fmt, 10, 10, &l) == E_INVALIDARG);
    CHECK(IDWriteFactory_CreateTextLayout(f, L"x", 1, fmt, -1, 10, &l) == E_INVALIDARG);

    /* ---- alignment */
    l = layout(f, fmt, L"Hello", 300, 100);
    CHECK(IDWriteTextLayout_SetTextAlignment(l, DWRITE_TEXT_ALIGNMENT_CENTER) == S_OK);
    tm = tmetrics(l); CHECK(CLOSE(tm.left, (300 - hello) / 2));
    CHECK(IDWriteTextLayout_SetTextAlignment(l, DWRITE_TEXT_ALIGNMENT_TRAILING) == S_OK);
    tm = tmetrics(l); CHECK(CLOSE(tm.left, 300 - hello));
    draw(l, 0, 0); CHECK(ndruns == 1 && CLOSE(druns[0].x, 300 - hello));
    CHECK(IDWriteTextLayout_SetTextAlignment(l, DWRITE_TEXT_ALIGNMENT_LEADING) == S_OK && IDWriteTextLayout_SetReadingDirection(l, DWRITE_READING_DIRECTION_RIGHT_TO_LEFT) == S_OK);
    tm = tmetrics(l); CHECK(CLOSE(tm.left, 300 - hello));   /* leading is the right in RTL paragraphs */
    CHECK(IDWriteTextLayout_SetReadingDirection(l, DWRITE_READING_DIRECTION_LEFT_TO_RIGHT) == S_OK && IDWriteTextLayout_SetParagraphAlignment(l, DWRITE_PARAGRAPH_ALIGNMENT_CENTER) == S_OK);
    tm = tmetrics(l); CHECK(CLOSE(tm.top, (100 - tm.height) / 2));
    CHECK(IDWriteTextLayout_SetParagraphAlignment(l, DWRITE_PARAGRAPH_ALIGNMENT_FAR) == S_OK);
    tm = tmetrics(l); CHECK(CLOSE(tm.top, 100 - tm.height));
    CHECK(IDWriteTextLayout_SetParagraphAlignment(l, DWRITE_PARAGRAPH_ALIGNMENT_NEAR) == S_OK);
    /* uniform line spacing */
    CHECK(IDWriteTextLayout_SetLineSpacing(l, DWRITE_LINE_SPACING_METHOD_UNIFORM, 30, 20) == S_OK);
    lines_of(l); CHECK(nlm == 1 && lm[0].height == 30 && lm[0].baseline == 20);
    CHECK(IDWriteTextLayout_SetMaxWidth(l, -1) == E_INVALIDARG && IDWriteTextLayout_GetMaxWidth(l) == 300);
    IDWriteTextLayout_Release(l);
    /* justified: the first line fills the box */
    l = layout(f, fmt, L"aa bb cc dd", 0, 100);
    clusters_of(l);
    { FLOAT w2 = cm[0].width * 4 + cm[2].width * 2 + 4; CHECK(IDWriteTextLayout_SetMaxWidth(l, w2 + 10) == S_OK && IDWriteTextLayout_SetTextAlignment(l, DWRITE_TEXT_ALIGNMENT_JUSTIFIED) == S_OK);
      lines_of(l); CHECK(nlm >= 2);
      CHECK(IDWriteTextLayout_HitTestTextPosition(l, lm[0].length - lm[0].trailingWhitespaceLength - 1, TRUE, &hx, &hy, &ht) == S_OK && CLOSE(hx, w2 + 10)); }
    IDWriteTextLayout_Release(l);
    /* tabs: to the incremental tab stop */
    l = layout(f, fmt, L"a\tb", 1000, 100);
    CHECK(IDWriteTextLayout_HitTestTextPosition(l, 2, FALSE, &hx, &hy, &ht) == S_OK && CLOSE(hx, 64));
    IDWriteTextLayout_Release(l);

    /* ---- bidi: an RTL run inside LTR text is drawn right to left */
    l = layout(f, fmt, L"ab \x05e9\x05dc\x05d5\x05dd", 1000, 100);
    clusters_of(l);
    CHECK(ncm == 7 && cm[3].isRightToLeft && !cm[0].isRightToLeft);
    FLOAT x3, x4;
    CHECK(IDWriteTextLayout_HitTestTextPosition(l, 3, FALSE, &x3, &hy, &ht) == S_OK && IDWriteTextLayout_HitTestTextPosition(l, 4, FALSE, &x4, &hy, &ht) == S_OK && x3 > x4 && ht.bidiLevel == 1);
    draw(l, 0, 0);
    CHECK(ndruns == 2 && druns[1].level == 1 && druns[1].pos == 3 && druns[1].x > druns[0].x);
    CHECK(IDWriteTextLayout_HitTestTextRange(l, 1, 4, 0, 0, hr, 4, &n) == S_OK && n == 2);   /* two pieces: "b " and one Hebrew letter */
    IDWriteTextLayout_Release(l);

    /* ---- font fallback: CJK text in a Latin font */
    l = layout(f, fmt, L"a\x65e5\x672c", 1000, 100);
    draw(l, 0, 0);
    CHECK(ndruns == 2 && druns[1].g0 != 0 && druns[1].face != druns[0].face);
    IDWriteTextLayout_Release(l);

    /* ---- trimming: a line too wide for the box ends in the sign */
    l = layout(f, fmt, L"Hello world, this is long", 60, 100);
    trim.granularity = DWRITE_TRIMMING_GRANULARITY_CHARACTER; trim.delimiter = 0; trim.delimiterCount = 0;
    CHECK(IDWriteTextLayout_SetWordWrapping(l, DWRITE_WORD_WRAPPING_NO_WRAP) == S_OK && IDWriteTextLayout_SetTrimming(l, &trim, sign) == S_OK);
    lines_of(l); tm = tmetrics(l);
    CHECK(nlm == 1 && lm[0].isTrimmed && tm.width <= 60.01f && tm.width > 30);
    draw(l, 0, 0);
    CHECK(nobj == 1 && dobj[0].o == sign && ndruns == 1 && druns[0].n < 25 && dobj[0].x + im.width <= 60.01f);
    CHECK(IDWriteTextLayout_HitTestTextPosition(l, 20, FALSE, &hx, &hy, &ht) == S_OK && ht.isTrimmed);
    /* lines past the height: the last line that fits is trimmed, the rest hidden */
    CHECK(IDWriteTextLayout_SetWordWrapping(l, DWRITE_WORD_WRAPPING_WRAP) == S_OK && IDWriteTextLayout_SetMaxHeight(l, lm[0].height * 1.5f) == S_OK);
    lines_of(l);
    CHECK(nlm >= 3 && lm[0].isTrimmed && !lm[1].isTrimmed);
    draw(l, 0, 0);
    CHECK(nobj == 1 && ndruns == 1);
    IDWriteTextLayout_Release(l);

    /* ---- inline objects */
    l = layout(f, fmt, L"aXb", 1000, 100);
    DWRITE_TEXT_RANGE r1 = { 1, 1 }; IDWriteInlineObject *io = NULL;
    CHECK(IDWriteTextLayout_SetInlineObject(l, &inline_obj, r1) == S_OK && IDWriteTextLayout_GetInlineObject(l, 1, &io, &got) == S_OK && io == &inline_obj && got.startPosition == 1 && got.length == 1);
    clusters_of(l);
    CHECK(ncm == 3 && cm[1].width == 30);
    draw(l, 0, 0);
    CHECK(nobj == 1 && dobj[0].o == &inline_obj && CLOSE(dobj[0].x, cm[0].width) && ndruns == 2);
    CHECK(IDWriteTextLayout_HitTestTextPosition(l, 1, FALSE, &hx, &hy, &ht) == S_OK && !ht.isText && CLOSE(ht.width, 30));
    IDWriteTextLayout_Release(l);

    /* ---- GDI-compatible layout: whole-pixel advances */
    IDWriteTextLayout *gl = NULL;
    CHECK(IDWriteFactory_CreateGdiCompatibleTextLayout(f, L"Hello world", 11, fmt, 1000, 100, 1.0f, NULL, FALSE, &gl) == S_OK && gl);
    if (gl) {
        clusters_of(gl);
        for (UINT32 i = 0; i < ncm; i++) CHECK(cm[i].width == floorf(cm[i].width));
        draw(gl, 0, 0);
        CHECK(ndruns == 1 && druns[0].mode == DWRITE_MEASURING_MODE_GDI_CLASSIC);
        IDWriteTextLayout_Release(gl);
    }
    DWRITE_MATRIX singular = { 0, 0, 0, 0, 0, 0 };
    gl = NULL;
    CHECK(IDWriteFactory_CreateGdiCompatibleTextLayout(f, L"x", 1, fmt, 10, 10, 1.0f, &singular, FALSE, &gl) == S_OK && gl);
    if (gl) { IDWriteTextLayout_Release(gl); gl = NULL; }

    /* a layout is a format too */
    l = layout(f, fmt, L"x", 10, 10);
    IDWriteTextFormat *asfmt = NULL;
    CHECK(IDWriteTextLayout_QueryInterface(l, &IID_IDWriteTextFormat_, (void **)&asfmt) == S_OK && asfmt);
    if (asfmt) { CHECK(IDWriteTextFormat_GetFontSize(asfmt) == 16.0f); IDWriteTextFormat_Release(asfmt); }
    IDWriteTextLayout_Release(l);
    test_layout_review139(f, fmt);
    test_layout_review174(f, fmt);
    if (sign) IDWriteInlineObject_Release(sign);
    IDWriteTextFormat_Release(fmt);
}

int main(void)
{
    IDWriteFactory *f = NULL;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_, (IUnknown **)&f) == S_OK && f);
    if (!f) { printf("DWRITE FAIL\n"); return 1; }
    IUnknown *f2 = NULL;
    CHECK(IDWriteFactory_QueryInterface(f, &IID_IDWriteFactory4_, (void **)&f2) == S_OK && f2);
    if (f2) IUnknown_Release(f2);
    static const GUID bogus_iid = { 0xdeadbeef, 0, 0, { 0 } };
    CHECK(IDWriteFactory_QueryInterface(f, &bogus_iid, (void **)&f2) == E_NOINTERFACE && !f2);

    /* the system collection */
    IDWriteFontCollection *coll = NULL;
    CHECK(IDWriteFactory_GetSystemFontCollection(f, &coll, FALSE) == S_OK && coll);
    UINT32 nfam = IDWriteFontCollection_GetFontFamilyCount(coll);
    CHECK(nfam > 0);
    UINT32 idx = 0; BOOL exists = FALSE;
    CHECK(IDWriteFontCollection_FindFamilyName(coll, L"Segoe UI", &idx, &exists) == S_OK && exists);   /* an alias of the best match */
    CHECK(IDWriteFontCollection_FindFamilyName(coll, L"No Such Family Titania", &idx, &exists) == S_OK && !exists && idx == UINT_MAX);
    CHECK(IDWriteFontCollection_FindFamilyName(coll, L"segoe ui", &idx, &exists) == S_OK && exists);   /* case-insensitive */
    IDWriteFontFamily *fam = NULL;
    CHECK(IDWriteFontCollection_GetFontFamily(coll, idx, &fam) == S_OK && fam);
    IDWriteLocalizedStrings *names = NULL; WCHAR buf[256];
    CHECK(IDWriteFontFamily_GetFamilyNames(fam, &names) == S_OK && names);
    name_of(names, buf, 256);
    CHECK(!wcscmp(buf, L"Segoe UI"));
    IDWriteLocalizedStrings_Release(names);
    CHECK(IDWriteFontFamily_GetFontCount(fam) > 0);

    IDWriteFont *bold = NULL;
    CHECK(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &bold) == S_OK && bold);
    if (bold) {
        CHECK(IDWriteFont_GetWeight(bold) >= 600);   /* a bold face, or regular with bold simulation */
        IDWriteFont_Release(bold);
    }
    IDWriteFont *font = NULL;
    CHECK(IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font) == S_OK && font);
    BOOL has = FALSE;
    CHECK(IDWriteFont_HasCharacter(font, 'A', &has) == S_OK && has);
    IDWriteLocalizedStrings *full = NULL;
    CHECK(IDWriteFont_GetInformationalStrings(font, DWRITE_INFORMATIONAL_STRING_FULL_NAME, &full, &has) == S_OK && has && full);
    if (full) IDWriteLocalizedStrings_Release(full);

    /* the face */
    IDWriteFontFace *face = NULL;
    CHECK(IDWriteFont_CreateFontFace(font, &face) == S_OK && face);
    DWRITE_FONT_METRICS fm; IDWriteFontFace_GetMetrics(face, &fm);
    CHECK(fm.designUnitsPerEm >= 256 && fm.ascent > 0 && fm.descent > 0 && fm.capHeight > 0);
    UINT32 cps[2] = { 'A', 'B' }; UINT16 gl[2] = { 0, 0 };
    CHECK(IDWriteFontFace_GetGlyphIndices(face, cps, 2, gl) == S_OK && gl[0] && gl[1] && gl[0] != gl[1]);
    DWRITE_GLYPH_METRICS gm[2];
    CHECK(IDWriteFontFace_GetDesignGlyphMetrics(face, gl, 2, gm, FALSE) == S_OK && gm[0].advanceWidth > 0 && gm[0].advanceWidth < fm.designUnitsPerEm * 2u);
    const void *tbl = NULL; UINT32 tsz = 0; void *tctx = NULL;
    CHECK(IDWriteFontFace_TryGetFontTable(face, DWRITE_MAKE_OPENTYPE_TAG('h', 'e', 'a', 'd'), &tbl, &tsz, &tctx, &has) == S_OK && has && tsz >= 54);
    if (has) {
        const BYTE *h = tbl;   /* the head table's magic number, big-endian at offset 12 */
        CHECK(h[12] == 0x5F && h[13] == 0x0F && h[14] == 0x3C && h[15] == 0xF5);
        IDWriteFontFace_ReleaseFontTable(face, tctx);
    }
    CHECK(IDWriteFontFace_TryGetFontTable(face, DWRITE_MAKE_OPENTYPE_TAG('z', 'z', 'z', 'z'), &tbl, &tsz, &tctx, &has) == S_OK && !has);

    /* outlines: 'A' and 'B' are closed figures made of lines and curves */
    FLOAT adv[2] = { 20, 20 };
    CHECK(IDWriteFontFace_GetGlyphRunOutline(face, 32, gl, adv, NULL, 2, FALSE, FALSE, &sink) == S_OK);
    CHECK(figures >= 2 && closes == figures && lines + beziers > 4);

    /* the file behind it, through the local loader, and back */
    UINT32 nfiles = 1; IDWriteFontFile *file = NULL;
    CHECK(IDWriteFontFace_GetFiles(face, &nfiles, &file) == S_OK && nfiles == 1 && file);
    IDWriteFontFileLoader *ld = NULL; IDWriteLocalFontFileLoader *local = NULL;
    const void *key = NULL; UINT32 ksz = 0; WCHAR path[MAX_PATH] = L"";
    CHECK(IDWriteFontFile_GetLoader(file, &ld) == S_OK && ld);
    CHECK(IDWriteFontFileLoader_QueryInterface(ld, &IID_IDWriteLocalFontFileLoader_, (void **)&local) == S_OK && local);
    CHECK(IDWriteFontFile_GetReferenceKey(file, &key, &ksz) == S_OK && ksz > 8);
    CHECK(IDWriteLocalFontFileLoader_GetFilePathFromKey(local, key, ksz, path, MAX_PATH) == S_OK && path[1] == ':');
    HANDLE fh = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);   /* the Windows path opens */
    if (fh != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz; GetFileSizeEx(fh, &sz); font_size = (UINT64)sz.QuadPart;
        font_bytes = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)font_size);
        DWORD got = 0; ReadFile(fh, font_bytes, (DWORD)font_size, &got, NULL);
        CloseHandle(fh);
    }
    IDWriteFontFile *again = NULL; BOOL ok = FALSE; DWRITE_FONT_FILE_TYPE ft; DWRITE_FONT_FACE_TYPE fct; UINT32 faces = 0;
    CHECK(IDWriteFactory_CreateFontFileReference(f, path, NULL, &again) == S_OK && again);
    CHECK(IDWriteFontFile_Analyze(again, &ok, &ft, &fct, &faces) == S_OK && ok && faces >= 1);
    IDWriteFontFace *face2 = NULL; UINT16 g2 = 0;
    UINT32 face_index = IDWriteFontFace_GetIndex(face);
    CHECK(IDWriteFactory_CreateFontFace(f, fct, 1, &again, face_index, DWRITE_FONT_SIMULATIONS_NONE, &face2) == S_OK && face2);
    if (face2) { IDWriteFontFace_GetGlyphIndices(face2, cps, 1, &g2); CHECK(g2 == gl[0]); }
    IDWriteFont *back = NULL;
    CHECK(face2 && IDWriteFontCollection_GetFontFromFontFace(coll, face2, &back) == S_OK && back);
    if (back) IDWriteFont_Release(back);

    /* a custom loader serving the same font from memory */
    CHECK(IDWriteFactory_RegisterFontFileLoader(f, &loader) == S_OK);
    CHECK(IDWriteFactory_RegisterFontFileLoader(f, &loader) == DWRITE_E_ALREADYREGISTERED);
    IDWriteFontFile *mem = NULL; IDWriteFontFace *face3 = NULL; UINT16 g3 = 0;
    CHECK(font_bytes && IDWriteFactory_CreateCustomFontFileReference(f, "k", 1, &loader, &mem) == S_OK && mem);
    CHECK(mem && IDWriteFactory_CreateFontFace(f, fct, 1, &mem, face_index, DWRITE_FONT_SIMULATIONS_NONE, &face3) == S_OK && face3);
    if (face3) { IDWriteFontFace_GetGlyphIndices(face3, cps, 1, &g3); CHECK(g3 == gl[0]); IDWriteFontFace_Release(face3); }
    if (mem) IDWriteFontFile_Release(mem);
    CHECK(IDWriteFactory_UnregisterFontFileLoader(f, &loader) == S_OK);

    /* rasterization: grayscale (3x1 texture) and aliased (1x1) */
    DWRITE_GLYPH_RUN run = { face, 32.0f, 1, gl, adv, NULL, FALSE, 0 };
    IDWriteGlyphRunAnalysis *ga = NULL; RECT r;
    CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 10, 40, &ga) == S_OK && ga);
    if (ga) {
        CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ga, DWRITE_TEXTURE_CLEARTYPE_3x1, &r) == S_OK && r.right > r.left && r.bottom > r.top);
        CHECK(r.left >= 8 && r.bottom <= 42 && r.top >= 10);   /* near the origin, above the baseline */
        UINT32 n = (UINT32)(r.right - r.left) * (r.bottom - r.top) * 3, lit = 0;
        BYTE *alpha = HeapAlloc(GetProcessHeap(), 0, n);
        CHECK(IDWriteGlyphRunAnalysis_CreateAlphaTexture(ga, DWRITE_TEXTURE_CLEARTYPE_3x1, &r, alpha, n) == S_OK);
        for (UINT32 i = 0; i < n; i++) if (alpha[i]) lit++;
        CHECK(lit > n / 20);
        CHECK(IDWriteGlyphRunAnalysis_CreateAlphaTexture(ga, DWRITE_TEXTURE_CLEARTYPE_3x1, &r, alpha, 4) == E_NOT_SUFFICIENT_BUFFER);
        RECT none; CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ga, DWRITE_TEXTURE_ALIASED_1x1, &none) == S_OK && none.right == none.left);
        HeapFree(GetProcessHeap(), 0, alpha);
        IDWriteGlyphRunAnalysis_Release(ga);
    }
    CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f, &run, 1.0f, NULL, DWRITE_RENDERING_MODE_ALIASED, DWRITE_MEASURING_MODE_NATURAL, 0, 32, &ga) == S_OK && ga);
    if (ga) { CHECK(IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ga, DWRITE_TEXTURE_ALIASED_1x1, &r) == S_OK && r.right > r.left); IDWriteGlyphRunAnalysis_Release(ga); }

    /* GDI interop */
    IDWriteGdiInterop *gdi = NULL; IDWriteFont *lf_font = NULL;
    CHECK(IDWriteFactory_GetGdiInterop(f, &gdi) == S_OK && gdi);
    LOGFONTW lf = { 0 }; lf.lfWeight = FW_NORMAL; wcscpy(lf.lfFaceName, L"Arial");
    CHECK(IDWriteGdiInterop_CreateFontFromLOGFONT(gdi, &lf, &lf_font) == S_OK && lf_font);
    LOGFONTW out = { 0 }; BOOL sys = FALSE;
    CHECK(lf_font && IDWriteGdiInterop_ConvertFontToLOGFONT(gdi, lf_font, &out, &sys) == S_OK && !wcscmp(out.lfFaceName, L"Arial") && sys);
    wcscpy(lf.lfFaceName, L"No Such Family Titania");
    IDWriteFont *none_font = NULL;
    CHECK(IDWriteGdiInterop_CreateFontFromLOGFONT(gdi, &lf, &none_font) == DWRITE_E_NOFONT && !none_font);

    test_audit_dwrite(f, coll, gdi, font, face, gl[0]);
    /* Perf-B2: O(1) LRU eviction/re-hit across >64 faces, direct Font::GetMetrics/IsSymbolFont,
     * O(1) FindFamilyName (real + Windows alias) and GetFontFromFontFace. */
    {
        DWRITE_FONT_METRICS font_m, face_m;
        memset(&font_m, 0, sizeof font_m);
        memset(&face_m, 0, sizeof face_m);
        IDWriteFont_GetMetrics(font, &font_m);
        IDWriteFontFace_GetMetrics(face, &face_m);
        CHECK(memcmp(&font_m, &face_m, sizeof font_m) == 0);
        CHECK(IDWriteFont_IsSymbolFont(font) == IDWriteFontFace_IsSymbolFont(face));

        /* Case-insensitive family_map lookup for real + alias families */
        UINT32 fi1 = 0, fi2 = 0; BOOL ex1 = FALSE, ex2 = FALSE;
        CHECK(IDWriteFontCollection_FindFamilyName(coll, L"arial", &fi1, &ex1) == S_OK && ex1);
        CHECK(IDWriteFontCollection_FindFamilyName(coll, L"ARIAL", &fi2, &ex2) == S_OK && ex2 && fi1 == fi2);
        CHECK(IDWriteFontCollection_FindFamilyName(coll, L"segoe ui", &fi1, &ex1) == S_OK && ex1);

        /* Sweep across up to 80 distinct fonts twice to exercise LRU fill, eviction, and re-open */
        UINT32 fcnt = IDWriteFontCollection_GetFontFamilyCount(coll);
        UINT32 checked = 0;
        for (int pass = 0; pass < 2; pass++) {
            checked = 0;
            for (UINT32 i = 0; i < fcnt && checked < 80; i++) {
                IDWriteFontFamily *ff = NULL;
                if (IDWriteFontCollection_GetFontFamily(coll, i, &ff) != S_OK || !ff) continue;
                IDWriteFont *fn = NULL;
                if (IDWriteFontFamily_GetFont(ff, 0, &fn) == S_OK && fn) {
                    BOOL ex = FALSE;
                    DWRITE_FONT_METRICS m;
                    CHECK(IDWriteFont_HasCharacter(fn, 'A', &ex) == S_OK);
                    IDWriteFont_GetMetrics(fn, &m);
                    CHECK(m.designUnitsPerEm > 0);
                    (void)IDWriteFont_IsSymbolFont(fn);
                    IDWriteFont_Release(fn);
                    checked++;
                }
                IDWriteFontFamily_Release(ff);
            }
        }
        CHECK(checked > 0);
    }
    test_text_analysis(f, coll, face);
    test_text_layout(f);

    if (lf_font) IDWriteFont_Release(lf_font);
    IDWriteGdiInterop_Release(gdi);
    if (face2) IDWriteFontFace_Release(face2);
    IDWriteFontFile_Release(again); IDWriteLocalFontFileLoader_Release(local); IDWriteFontFileLoader_Release(ld); IDWriteFontFile_Release(file);
    IDWriteFontFace_Release(face); IDWriteFont_Release(font); IDWriteFontFamily_Release(fam); IDWriteFontCollection_Release(coll);
    IDWriteFactory_Release(f);
    if (!fails) printf("DWRITE OK\n");
    return fails;
}
