/* DirectWrite: system collection (fontconfig), names, matching, faces, metrics, tables, file
 * loaders (local and custom), outlines, rasterization, GDI interop, text analysis (scripts, bidi,
 * line breaks, number substitution, shaping, placements), typography. Uses the SDK headers. */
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
static const IID IID_IDWriteFactory2_ = { 0x0439fc60, 0xca44, 0x4994, { 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec } };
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

static void test_text_analysis(IDWriteFactory *f, IDWriteFontCollection *coll, IDWriteFontFace *latin)
{
    char env[8];
    BOOL no_hb = GetEnvironmentVariableA("TITANIA_DWRITE_NO_HARFBUZZ", env, sizeof env) > 0;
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
    /* a closing bracket belongs to the run of its opening bracket */
    set_text(L"ab (\x05d0\x05d1) c"); nsruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeScript(a, &source, 0, src_len, &asink) == S_OK && nsruns == 3);
    CHECK(sruns[1].pos == 4 && sruns[1].len == 2 && sruns[2].pos == 6 && sruns[2].sa.script == latn);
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
    /* an FSI isolate takes the direction of its first strong character */
    set_text(L"a\x2068\x05d0" L"b\x2069" L"c"); nbruns = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeBidi(a, &source, 0, src_len, &asink) == S_OK);
    { int ok = 0; for (int i = 0; i < nbruns && i < MAXR; i++) if (bruns[i].pos <= 3 && bruns[i].pos + bruns[i].len > 3) ok = bruns[i].expl == 1 && bruns[i].res == 2; CHECK(ok); }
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
    ns2 = (IDWriteNumberSubstitution *)(INT_PTR)1;
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"dummy", FALSE, &ns2) == E_INVALIDARG && !ns2);
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_TRADITIONAL + 1, L"en-us", FALSE, &ns2) == E_INVALIDARG);
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, NULL, FALSE, &ns2) == E_INVALIDARG);
    CHECK(IDWriteFactory_CreateNumberSubstitution(f, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, L"en-us", FALSE, NULL) == E_INVALIDARG);
    /* AnalyzeNumberSubstitution reports the source's ranges */
    set_text(L"abc 123"); src_subst = ns; nsubst_calls = 0;
    CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(a, &source, 2, 3, &asink) == S_OK && nsubst_calls == 1 && subst_pos == 2 && subst_len == 3 && subst_seen == ns);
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
    IDWriteTextAnalyzer_Release(a);
}

int main(void)
{
    IDWriteFactory *f = NULL;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_, (IUnknown **)&f) == S_OK && f);
    if (!f) { printf("DWRITE FAIL\n"); return 1; }
    IUnknown *f2 = NULL;
    CHECK(IDWriteFactory_QueryInterface(f, &IID_IDWriteFactory2_, (void **)&f2) == E_NOINTERFACE && !f2);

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

    test_text_analysis(f, coll, face);

    if (lf_font) IDWriteFont_Release(lf_font);
    IDWriteGdiInterop_Release(gdi);
    if (face2) IDWriteFontFace_Release(face2);
    IDWriteFontFile_Release(again); IDWriteLocalFontFileLoader_Release(local); IDWriteFontFileLoader_Release(ld); IDWriteFontFile_Release(file);
    IDWriteFontFace_Release(face); IDWriteFont_Release(font); IDWriteFontFamily_Release(fam); IDWriteFontCollection_Release(coll);
    IDWriteFactory_Release(f);
    if (!fails) printf("DWRITE OK\n");
    return fails;
}
