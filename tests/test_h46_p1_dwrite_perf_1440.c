/*
 * Regression test for Hunt 46 P1 DirectWrite hot-path performance fixes:
 *  - H46-PRF-02 (src/dwrite_fallback.cpp): batched GetGlyphIndices + native fast path +
 *    reusable <2 GiB guest scratch buffer + SEH unwind + custom guest face parity.
 *  - H46-PRF-03 (src/dwrite_layout.cpp): batched primary/MRU glyph resolution + native
 *    fast path + <2 GiB custom guest face buffer + fallback + hit-testing + SEH unwind.
 *  - H46-PRF-04 (src/dwrite_text.cpp): cached per-thread ICU UBRK_LINE break iterators +
 *    <=256 stack SBO + >256 <2 GiB guest staging + precomputed NumberSubst::zero.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <dwrite_3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static void check_guest_ptr(const void *p, const char *what)
{
    CHECK(p != NULL, "%s is NULL", what);
#if !defined(_WIN64)
    CHECK((uintptr_t)p < 0x80000000u, "%s ptr=%p >= 2 GiB on non-LAA i386", what, p);
#endif
}

/* ---- VEH + setjmp/longjmp for SEH unwind verification (x64 + i386 MinGW) ---- */
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed && ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0xE0004601u) {
        g_veh_armed = 0;
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ============================================================================
 * Custom guest IDWriteFontCollection / Family / Font / FontFace
 * ============================================================================ */
typedef struct {
    IDWriteFontFace iface;
    LONG refs;
    int mode; /* 0=ASCII only, 1=ASCII + U+200B, 2=fail on batch (n>1), 3=raise SEH on GetGlyphIndices */
    int gi_calls;
    int max_batch;
    int bad_ptr;
} CustomFace;

static HRESULT STDMETHODCALLTYPE cf_qi(IDWriteFontFace *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFace)) {
        InterlockedIncrement(&((CustomFace *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cf_ar(IDWriteFontFace *s) { return (ULONG)InterlockedIncrement(&((CustomFace *)s)->refs); }
static ULONG STDMETHODCALLTYPE cf_rl(IDWriteFontFace *s) { return (ULONG)InterlockedDecrement(&((CustomFace *)s)->refs); }
static DWRITE_FONT_FACE_TYPE STDMETHODCALLTYPE cf_type(IDWriteFontFace *s) { (void)s; return DWRITE_FONT_FACE_TYPE_TRUETYPE; }
static HRESULT STDMETHODCALLTYPE cf_files(IDWriteFontFace *s, UINT32 *n, IDWriteFontFile **f) { (void)s; if (n) *n = 0; (void)f; return S_OK; }
static UINT32 STDMETHODCALLTYPE cf_idx(IDWriteFontFace *s) { (void)s; return 0; }
static DWRITE_FONT_SIMULATIONS STDMETHODCALLTYPE cf_sims(IDWriteFontFace *s) { (void)s; return DWRITE_FONT_SIMULATIONS_NONE; }
static BOOL STDMETHODCALLTYPE cf_sym(IDWriteFontFace *s) { (void)s; return FALSE; }
static void STDMETHODCALLTYPE cf_metrics(IDWriteFontFace *s, DWRITE_FONT_METRICS *m)
{
    (void)s;
    memset(m, 0, sizeof *m);
    m->designUnitsPerEm = 1000;
    m->ascent = 800;
    m->descent = 200;
    m->capHeight = 700;
    m->xHeight = 500;
    m->underlinePosition = -100;
    m->underlineThickness = 50;
    m->strikethroughPosition = 300;
    m->strikethroughThickness = 50;
}
static UINT16 STDMETHODCALLTYPE cf_gcnt(IDWriteFontFace *s) { (void)s; return 256; }
static HRESULT STDMETHODCALLTYPE cf_dgmetrics(IDWriteFontFace *s, UINT16 const *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL sw)
{
    (void)s; (void)g; (void)sw;
    for (UINT32 i = 0; i < n; i++) {
        memset(&m[i], 0, sizeof m[i]);
        m[i].advanceWidth = 500;
        m[i].advanceHeight = 1000;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cf_gidx(IDWriteFontFace *s, UINT32 const *cps, UINT32 n, UINT16 *g)
{
    CustomFace *f = (CustomFace *)s;
    f->gi_calls++;
    if ((int)n > f->max_batch) f->max_batch = (int)n;
#if !defined(_WIN64)
    if (n && ((uintptr_t)cps >= 0x80000000u || (uintptr_t)g >= 0x80000000u)) f->bad_ptr++;
#endif
    if (f->mode == 3) {
        RaiseException(0xE0004601u, 0, 0, NULL);
    }
    if (f->mode == 2 && n > 1 && f->gi_calls == 1) return E_FAIL;
    for (UINT32 i = 0; i < n; i++) {
        UINT32 cp = cps[i];
        if (cp >= 0x20 && cp <= 0x7E) g[i] = (UINT16)(cp - 0x1F);
        else if (f->mode == 1 && cp == 0x200B) g[i] = 200;
        else g[i] = 0;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cf_gettbl(IDWriteFontFace *s, UINT32 tag, const void **data, UINT32 *size, void **ctx, BOOL *exists)
{ (void)s; (void)tag; *data = NULL; *size = 0; *ctx = NULL; *exists = FALSE; return S_OK; }
static void STDMETHODCALLTYPE cf_reltbl(IDWriteFontFace *s, void *ctx) { (void)s; (void)ctx; }
static HRESULT STDMETHODCALLTYPE cf_outline(IDWriteFontFace *s, FLOAT em, const UINT16 *g, const FLOAT *a, const DWRITE_GLYPH_OFFSET *o, UINT32 n, BOOL sw, BOOL rtl, IDWriteGeometrySink *sk)
{ (void)s; (void)em; (void)g; (void)a; (void)o; (void)n; (void)sw; (void)rtl; (void)sk; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cf_rmode(IDWriteFontFace *s, FLOAT em, FLOAT ppd, DWRITE_MEASURING_MODE mm, IDWriteRenderingParams *rp, DWRITE_RENDERING_MODE *rm)
{ (void)s; (void)em; (void)ppd; (void)mm; (void)rp; *rm = DWRITE_RENDERING_MODE_NATURAL; return S_OK; }
static HRESULT STDMETHODCALLTYPE cf_gdimet(IDWriteFontFace *s, FLOAT em, FLOAT ppd, const DWRITE_MATRIX *t, DWRITE_FONT_METRICS *m)
{ (void)em; (void)ppd; (void)t; cf_metrics(s, m); return S_OK; }
static HRESULT STDMETHODCALLTYPE cf_gdigm(IDWriteFontFace *s, FLOAT em, FLOAT ppd, const DWRITE_MATRIX *t, BOOL nat, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL sw)
{ (void)em; (void)ppd; (void)t; (void)nat; return cf_dgmetrics(s, g, n, m, sw); }

static IDWriteFontFaceVtbl g_cf_vtbl = {
    cf_qi, cf_ar, cf_rl, cf_type, cf_files, cf_idx, cf_sims, cf_sym,
    cf_metrics, cf_gcnt, cf_dgmetrics, cf_gidx, cf_gettbl, cf_reltbl,
    cf_outline, cf_rmode, cf_gdimet, cf_gdigm
};

typedef struct { IDWriteFont iface; LONG refs; CustomFace *face; } CustomFont;
typedef struct { IDWriteFontFamily iface; LONG refs; CustomFont *font; } CustomFamily;
typedef struct { IDWriteFontCollection iface; LONG refs; CustomFamily *fam; } CustomColl;

static HRESULT STDMETHODCALLTYPE cfont_qi(IDWriteFont *i, REFIID r, void **o) { (void)i; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE cfont_ar(IDWriteFont *i) { return (ULONG)InterlockedIncrement(&((CustomFont *)i)->refs); }
static ULONG STDMETHODCALLTYPE cfont_rl(IDWriteFont *i) { return (ULONG)InterlockedDecrement(&((CustomFont *)i)->refs); }
static HRESULT STDMETHODCALLTYPE cfont_gff(IDWriteFont *i, IDWriteFontFamily **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static DWRITE_FONT_WEIGHT STDMETHODCALLTYPE cfont_gw(IDWriteFont *i) { (void)i; return DWRITE_FONT_WEIGHT_NORMAL; }
static DWRITE_FONT_STRETCH STDMETHODCALLTYPE cfont_gst(IDWriteFont *i) { (void)i; return DWRITE_FONT_STRETCH_NORMAL; }
static DWRITE_FONT_STYLE STDMETHODCALLTYPE cfont_gsl(IDWriteFont *i) { (void)i; return DWRITE_FONT_STYLE_NORMAL; }
static BOOL STDMETHODCALLTYPE cfont_sym(IDWriteFont *i) { (void)i; return FALSE; }
static HRESULT STDMETHODCALLTYPE cfont_fn(IDWriteFont *i, IDWriteLocalizedStrings **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cfont_is(IDWriteFont *i, DWRITE_INFORMATIONAL_STRING_ID id, IDWriteLocalizedStrings **o, BOOL *e) { (void)i; (void)id; *o = NULL; *e = FALSE; return E_NOTIMPL; }
static DWRITE_FONT_SIMULATIONS STDMETHODCALLTYPE cfont_sim(IDWriteFont *i) { (void)i; return DWRITE_FONT_SIMULATIONS_NONE; }
static void STDMETHODCALLTYPE cfont_met(IDWriteFont *i, DWRITE_FONT_METRICS *m) { cf_metrics(&((CustomFont *)i)->face->iface, m); }
static HRESULT STDMETHODCALLTYPE cfont_hc(IDWriteFont *i, UINT32 cp, BOOL *e)
{
    CustomFont *f = (CustomFont *)i;
    *e = (cp >= 0x20 && cp <= 0x7E) || (f->face->mode == 1 && cp == 0x200B);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cfont_cff(IDWriteFont *i, IDWriteFontFace **o)
{
    CustomFont *self = (CustomFont *)i;
    InterlockedIncrement(&self->face->refs);
    *o = &self->face->iface;
    return S_OK;
}
static IDWriteFontVtbl g_cfont_vtbl = {
    cfont_qi, cfont_ar, cfont_rl, cfont_gff, cfont_gw, cfont_gst, cfont_gsl,
    cfont_sym, cfont_fn, cfont_is, cfont_sim, cfont_met, cfont_hc, cfont_cff
};

static HRESULT STDMETHODCALLTYPE cfam_qi(IDWriteFontFamily *i, REFIID r, void **o) { (void)i; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE cfam_ar(IDWriteFontFamily *i) { return (ULONG)InterlockedIncrement(&((CustomFamily *)i)->refs); }
static ULONG STDMETHODCALLTYPE cfam_rl(IDWriteFontFamily *i) { return (ULONG)InterlockedDecrement(&((CustomFamily *)i)->refs); }
static HRESULT STDMETHODCALLTYPE cfam_gc(IDWriteFontFamily *i, IDWriteFontCollection **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static UINT32 STDMETHODCALLTYPE cfam_gfc(IDWriteFontFamily *i) { (void)i; return 1; }
static HRESULT STDMETHODCALLTYPE cfam_gf(IDWriteFontFamily *i, UINT32 idx, IDWriteFont **o) { (void)i; (void)idx; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cfam_gfn(IDWriteFontFamily *i, IDWriteLocalizedStrings **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cfam_gfmf(IDWriteFontFamily *i, DWRITE_FONT_WEIGHT w, DWRITE_FONT_STRETCH st, DWRITE_FONT_STYLE sl, IDWriteFont **o)
{
    CustomFamily *self = (CustomFamily *)i;
    (void)w; (void)st; (void)sl;
    InterlockedIncrement(&self->font->refs);
    *o = &self->font->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cfam_gmf(IDWriteFontFamily *i, DWRITE_FONT_WEIGHT w, DWRITE_FONT_STRETCH st, DWRITE_FONT_STYLE sl, IDWriteFontList **o) { (void)i; (void)w; (void)st; (void)sl; *o = NULL; return E_NOTIMPL; }
static IDWriteFontFamilyVtbl g_cfam_vtbl = {
    cfam_qi, cfam_ar, cfam_rl, cfam_gc, cfam_gfc, cfam_gf, cfam_gfn, cfam_gfmf, cfam_gmf
};

static HRESULT STDMETHODCALLTYPE ccoll_qi(IDWriteFontCollection *i, REFIID r, void **o) { (void)i; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ccoll_ar(IDWriteFontCollection *i) { return (ULONG)InterlockedIncrement(&((CustomColl *)i)->refs); }
static ULONG STDMETHODCALLTYPE ccoll_rl(IDWriteFontCollection *i) { return (ULONG)InterlockedDecrement(&((CustomColl *)i)->refs); }
static UINT32 STDMETHODCALLTYPE ccoll_gffc(IDWriteFontCollection *i) { (void)i; return 1; }
static HRESULT STDMETHODCALLTYPE ccoll_gff(IDWriteFontCollection *i, UINT32 idx, IDWriteFontFamily **o)
{
    CustomColl *self = (CustomColl *)i;
    (void)idx;
    InterlockedIncrement(&self->fam->refs);
    *o = &self->fam->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ccoll_ffn(IDWriteFontCollection *i, const WCHAR *n, UINT32 *idx, BOOL *ex)
{
    (void)i;
    if (n && wcscmp(n, L"CustomTestFont") == 0) { *idx = 0; *ex = TRUE; }
    else { *idx = 0; *ex = FALSE; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ccoll_gfff(IDWriteFontCollection *i, IDWriteFontFace *f, IDWriteFont **o) { (void)i; (void)f; *o = NULL; return E_NOTIMPL; }
static IDWriteFontCollectionVtbl g_ccoll_vtbl = {
    ccoll_qi, ccoll_ar, ccoll_rl, ccoll_gffc, ccoll_gff, ccoll_ffn, ccoll_gfff
};

/* ============================================================================
 * TextAnalysisSource & TextAnalysisSink
 * ============================================================================ */
typedef struct {
    IDWriteTextAnalysisSource iface;
    LONG refs;
    const WCHAR *text;
    UINT32 len;
    const WCHAR *locale;
    IDWriteNumberSubstitution *subst;
} SimpleSource;

static HRESULT STDMETHODCALLTYPE ss_qi(IDWriteTextAnalysisSource *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE ss_ar(IDWriteTextAnalysisSource *s) { return (ULONG)InterlockedIncrement(&((SimpleSource *)s)->refs); }
static ULONG STDMETHODCALLTYPE ss_rl(IDWriteTextAnalysisSource *s) { return (ULONG)InterlockedDecrement(&((SimpleSource *)s)->refs); }
static HRESULT STDMETHODCALLTYPE ss_at(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleSource *self = (SimpleSource *)s;
    if (pos >= self->len) { *t = NULL; *n = 0; }
    else { *t = self->text + pos; *n = self->len - pos; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ss_before(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    SimpleSource *self = (SimpleSource *)s;
    if (!pos || pos > self->len) { *t = NULL; *n = 0; }
    else { *t = self->text; *n = pos; }
    return S_OK;
}
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE ss_dir(IDWriteTextAnalysisSource *s) { (void)s; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE ss_loc(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{
    SimpleSource *self = (SimpleSource *)s;
    *n = pos < self->len ? self->len - pos : 0;
    *l = self->locale;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ss_num(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **ns)
{
    SimpleSource *self = (SimpleSource *)s;
    *n = pos < self->len ? self->len - pos : 0;
    *ns = self->subst;
    if (self->subst) IUnknown_AddRef((IUnknown *)self->subst);
    return S_OK;
}
static IDWriteTextAnalysisSourceVtbl g_ss_vtbl = { ss_qi, ss_ar, ss_rl, ss_at, ss_before, ss_dir, ss_loc, ss_num };

typedef struct {
    IDWriteTextAnalysisSink iface;
    LONG refs;
    DWRITE_LINE_BREAKPOINT *bp_out;
    UINT32 bp_cap;
    UINT32 bp_pos;
    UINT32 bp_len;
    int bp_calls;
    int num_calls;
    UINT32 num_pos[16];
    UINT32 num_len[16];
} SimpleSink;

static HRESULT STDMETHODCALLTYPE sk_qi(IDWriteTextAnalysisSink *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE sk_ar(IDWriteTextAnalysisSink *s) { return (ULONG)InterlockedIncrement(&((SimpleSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE sk_rl(IDWriteTextAnalysisSink *s) { return (ULONG)InterlockedDecrement(&((SimpleSink *)s)->refs); }
static HRESULT STDMETHODCALLTYPE sk_script(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, const DWRITE_SCRIPT_ANALYSIS *sa) { (void)s; (void)p; (void)l; (void)sa; return S_OK; }
static HRESULT STDMETHODCALLTYPE sk_bp(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, const DWRITE_LINE_BREAKPOINT *bp)
{
    SimpleSink *self = (SimpleSink *)s;
    self->bp_calls++;
    if (l) check_guest_ptr(bp, "SetLineBreakpoints bp");
    self->bp_pos = p;
    self->bp_len = l;
    if (self->bp_out && l <= self->bp_cap) memcpy(self->bp_out, bp, l * sizeof(*bp));
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sk_bidi(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, UINT8 e, UINT8 r) { (void)s; (void)p; (void)l; (void)e; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE sk_num(IDWriteTextAnalysisSink *s, UINT32 p, UINT32 l, IDWriteNumberSubstitution *ns)
{
    SimpleSink *self = (SimpleSink *)s;
    (void)ns;
    if (self->num_calls < 16) {
        self->num_pos[self->num_calls] = p;
        self->num_len[self->num_calls] = l;
    }
    self->num_calls++;
    return S_OK;
}
static IDWriteTextAnalysisSinkVtbl g_sk_vtbl = { sk_qi, sk_ar, sk_rl, sk_script, sk_bp, sk_bidi, sk_num };

/* ============================================================================
 * 1. H46-PRF-02: FontFallback::MapCharacters
 * ============================================================================ */
static void test_h46_prf_02_fallback(IDWriteFactory2 *fac2)
{
    IDWriteFontFallback *sys = NULL;
    HRESULT hr = IDWriteFactory2_GetSystemFontFallback(fac2, &sys);
    CHECK(SUCCEEDED(hr) && sys, "GetSystemFontFallback hr=%#lx", (unsigned long)hr);
    if (!sys) return;

    /* 1A: Long native run (1000 ASCII + CJK boundary) */
    WCHAR buf[1100];
    for (int i = 0; i < 1000; i++) buf[i] = (WCHAR)('A' + (i % 26));
    buf[1000] = 0x3058; /* Hiragana ji */
    buf[1001] = 0x3059;
    buf[1002] = 'Z';
    buf[1003] = 0;

    SimpleSource src = { { &g_ss_vtbl }, 1, buf, 1003, L"en-US", NULL };
    UINT32 mlen = 0; IDWriteFont *mfont = NULL; FLOAT scale = 0;
    hr = IDWriteFontFallback_MapCharacters(sys, &src.iface, 0, 1003, NULL, L"Arial", 400, 0, 5, &mlen, &mfont, &scale);
    CHECK(hr == S_OK && mlen == 1000 && mfont != NULL && scale == 1.0f,
          "native long MapCharacters hr=%#lx len=%u font=%p", (unsigned long)hr, mlen, (void *)mfont);
    if (mfont) { IDWriteFont_Release(mfont); mfont = NULL; }

    /* Verify CJK slice right after 1000 ASCII */
    hr = IDWriteFontFallback_MapCharacters(sys, &src.iface, 1000, 3, NULL, L"Arial", 400, 0, 5, &mlen, &mfont, &scale);
    CHECK(hr == S_OK && mlen == 2, "native CJK slice hr=%#lx len=%u", (unsigned long)hr, mlen);
    if (mfont) { IDWriteFont_Release(mfont); mfont = NULL; }

    /* 1B: Custom guest face: batched GetGlyphIndices + <2 GiB pointers + exact split */
    CustomFace cf = { { &g_cf_vtbl }, 1, 0, 0, 0, 0 };
    CustomFont cfont = { { &g_cfont_vtbl }, 1, &cf };
    CustomFamily cfam = { { &g_cfam_vtbl }, 1, &cfont };
    CustomColl ccoll = { { &g_ccoll_vtbl }, 1, &cfam };

    hr = IDWriteFontFallback_MapCharacters(sys, &src.iface, 0, 1003, &ccoll.iface, L"CustomTestFont", 400, 0, 5, &mlen, &mfont, &scale);
    CHECK(hr == S_OK && mlen == 1000 && mfont == &cfont.iface && scale == 1.0f,
          "custom batched MapCharacters hr=%#lx len=%u font=%p", (unsigned long)hr, mlen, (void *)mfont);
    CHECK(cf.bad_ptr == 0, "custom face received >=2GiB pointer (%d times)", cf.bad_ptr);
    CHECK(cf.max_batch >= 64 && cf.gi_calls <= 16,
          "custom face should batch GetGlyphIndices (calls=%d max_batch=%d)", cf.gi_calls, cf.max_batch);
    if (mfont) { IDWriteFont_Release(mfont); mfont = NULL; }
    CHECK(cf.refs == 1 && cfont.refs == 1 && cfam.refs == 1,
          "custom face refs after MapCharacters=(%ld,%ld,%ld)", (long)cf.refs, (long)cfont.refs, (long)cfam.refs);

    /* 1C: Quirky custom guest face that rejects n > 1 batches must still map accurately via fallback */
    cf.mode = 2; cf.gi_calls = 0; cf.max_batch = 0;
    WCHAR short_mix[] = { 'H', 'e', 'l', 'l', 'o', 0x3058, 0 };
    src.text = short_mix; src.len = 6;
    hr = IDWriteFontFallback_MapCharacters(sys, &src.iface, 0, 6, &ccoll.iface, L"CustomTestFont", 400, 0, 5, &mlen, &mfont, &scale);
    CHECK(hr == S_OK && mlen == 5 && mfont == &cfont.iface,
          "quirky custom face hr=%#lx len=%u font=%p", (unsigned long)hr, mlen, (void *)mfont);
    if (mfont) { IDWriteFont_Release(mfont); mfont = NULL; }

    /* 1D: Leading default-ignorable U+200B with custom guest face (without and with glyph) */
    WCHAR ign_str[] = { 0x200B, 'A', 'B', 0 };
    src.text = ign_str; src.len = 3;
    cf.mode = 0; cf.bad_ptr = 0;
    hr = IDWriteFontFallback_MapCharacters(sys, &src.iface, 0, 3, &ccoll.iface, L"CustomTestFont", 400, 0, 5, &mlen, &mfont, &scale);
    CHECK(hr == S_OK && mlen == 1 && mfont == NULL && cf.bad_ptr == 0,
          "ignorable missing hr=%#lx len=%u font=%p", (unsigned long)hr, mlen, (void *)mfont);
    if (mfont) { IDWriteFont_Release(mfont); mfont = NULL; }

    cf.mode = 1; cf.bad_ptr = 0;
    hr = IDWriteFontFallback_MapCharacters(sys, &src.iface, 0, 3, &ccoll.iface, L"CustomTestFont", 400, 0, 5, &mlen, &mfont, &scale);
    CHECK(hr == S_OK && mlen == 3 && mfont == &cfont.iface && cf.bad_ptr == 0,
          "ignorable present hr=%#lx len=%u font=%p", (unsigned long)hr, mlen, (void *)mfont);
    if (mfont) { IDWriteFont_Release(mfont); mfont = NULL; }

    /* 1E: SEH exception inside custom guest GetGlyphIndices must unwind cleanly without leaking refs */
    cf.mode = 3;
    src.text = buf; src.len = 20;
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        IDWriteFontFallback_MapCharacters(sys, &src.iface, 0, 20, &ccoll.iface, L"CustomTestFont", 400, 0, 5, &mlen, &mfont, &scale);
        g_veh_armed = 0;
        CHECK(0, "MapCharacters SEH did not trigger");
    }
    CHECK(g_veh_code == 0xE0004601u, "MapCharacters SEH code=%#lx", (unsigned long)g_veh_code);
    CHECK(cf.refs == 1 && cfont.refs == 1 && cfam.refs == 1,
          "MapCharacters SEH unwind refs=(%ld,%ld,%ld)", (long)cf.refs, (long)cfont.refs, (long)cfam.refs);

    IDWriteFontFallback_Release(sys);
}

/* ============================================================================
 * 2. H46-PRF-03: TextLayout glyph batching, MRU fallback, hit-testing, SEH
 * ============================================================================ */
static void test_h46_prf_03_layout(IDWriteFactory *fac)
{
    /* 2A: Native long multi-script paragraph (Latin + CJK + Cyrillic + combining marks + surrogates) */
    IDWriteTextFormat *fmt = NULL;
    HRESULT hr = IDWriteFactory_CreateTextFormat(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-US", &fmt);
    CHECK(SUCCEEDED(hr) && fmt, "CreateTextFormat hr=%#lx", (unsigned long)hr);
    if (!fmt) return;

    WCHAR para[1200];
    UINT32 plen = 0;
    for (int i = 0; i < 400; i++) para[plen++] = (i % 10 == 9) ? L' ' : (WCHAR)('a' + (i % 26));
    for (int i = 0; i < 300; i++) para[plen++] = (WCHAR)(0x4E00 + (i % 50)); /* CJK */
    for (int i = 0; i < 200; i++) para[plen++] = (WCHAR)(0x0410 + (i % 32)); /* Cyrillic */
    para[plen++] = 'e'; para[plen++] = 0x0301; /* combining mark */
    para[plen++] = 0xD83D; para[plen++] = 0xDE00; /* surrogate pair */
    for (int i = 0; i < 100; i++) para[plen++] = (WCHAR)('A' + (i % 26));
    para[plen] = 0;

    IDWriteTextLayout *layout = NULL;
    hr = IDWriteFactory_CreateTextLayout(fac, para, plen, fmt, 400.0f, 2000.0f, &layout);
    CHECK(SUCCEEDED(hr) && layout, "CreateTextLayout native hr=%#lx", (unsigned long)hr);
    if (layout) {
        DWRITE_TEXT_METRICS tm = {};
        hr = IDWriteTextLayout_GetMetrics(layout, &tm);
        CHECK(hr == S_OK && tm.width > 50.0f && tm.height > 20.0f && tm.lineCount >= 2,
              "native layout metrics hr=%#lx w=%.1f h=%.1f lines=%u", (unsigned long)hr, tm.width, tm.height, tm.lineCount);

        UINT32 cc = 0;
        hr = IDWriteTextLayout_GetClusterMetrics(layout, NULL, 0, &cc);
        CHECK(hr == E_NOT_SUFFICIENT_BUFFER && cc > 900 && cc <= plen,
              "native cluster count hr=%#lx cc=%u plen=%u", (unsigned long)hr, cc, plen);

        /* Hit-testing round trip across Latin, CJK, and tail */
        FLOAT hx = 0, hy = 0;
        DWRITE_HIT_TEST_METRICS htm = {};
        hr = IDWriteTextLayout_HitTestTextPosition(layout, 450, FALSE, &hx, &hy, &htm);
        CHECK(hr == S_OK && htm.textPosition == 450 && htm.length >= 1,
              "HitTestTextPosition(450) hr=%#lx pos=%u", (unsigned long)hr, htm.textPosition);

        BOOL trailing = FALSE, inside = FALSE;
        DWRITE_HIT_TEST_METRICS htp = {};
        hr = IDWriteTextLayout_HitTestPoint(layout, hx + htm.width * 0.25f, hy + htm.height * 0.5f, &trailing, &inside, &htp);
        CHECK(hr == S_OK && inside && htp.textPosition == 450,
              "HitTestPoint roundtrip hr=%#lx inside=%d pos=%u", (unsigned long)hr, inside, htp.textPosition);

        IDWriteTextLayout_Release(layout);
    }
    IDWriteTextFormat_Release(fmt);

    /* 2B: Custom guest collection with batched primary + consecutive CJK fallback run */
    CustomFace cf = { { &g_cf_vtbl }, 1, 0, 0, 0, 0 };
    CustomFont cfont = { { &g_cfont_vtbl }, 1, &cf };
    CustomFamily cfam = { { &g_cfam_vtbl }, 1, &cfont };
    CustomColl ccoll = { { &g_ccoll_vtbl }, 1, &cfam };

    IDWriteTextFormat *cfmt = NULL;
    hr = IDWriteFactory_CreateTextFormat(fac, L"CustomTestFont", &ccoll.iface, 400, 0, 5, 16.0f, L"en-US", &cfmt);
    CHECK(SUCCEEDED(hr) && cfmt, "CreateTextFormat custom hr=%#lx", (unsigned long)hr);
    if (cfmt) {
        WCHAR ctxt[900];
        UINT32 clen = 0;
        for (int i = 0; i < 600; i++) ctxt[clen++] = (WCHAR)('A' + (i % 26));
        for (int i = 0; i < 200; i++) ctxt[clen++] = (WCHAR)(0x4E00 + (i % 20));
        ctxt[clen] = 0;

        IDWriteTextLayout *clayout = NULL;
        hr = IDWriteFactory_CreateTextLayout(fac, ctxt, clen, cfmt, 600.0f, 2000.0f, &clayout);
        CHECK(SUCCEEDED(hr) && clayout, "CreateTextLayout custom hr=%#lx", (unsigned long)hr);
        if (clayout) {
            DWRITE_TEXT_METRICS tm = {};
            hr = IDWriteTextLayout_GetMetrics(clayout, &tm);
            CHECK(hr == S_OK && tm.width > 50.0f && tm.lineCount >= 1,
                  "custom layout metrics hr=%#lx w=%.1f lines=%u", (unsigned long)hr, tm.width, tm.lineCount);
            CHECK(cf.bad_ptr == 0, "custom layout face got >=2GiB ptr (%d times)", cf.bad_ptr);
            CHECK(cf.max_batch >= 64 && cf.gi_calls <= 16,
                  "custom layout primary should batch (calls=%d max_batch=%d)", cf.gi_calls, cf.max_batch);
            IDWriteTextLayout_Release(clayout);
        }

        /* 2C: Quirky custom face rejecting its first n>1 batch falls back to per-char and lays out cleanly */
        cf.mode = 2; cf.gi_calls = 0; cf.max_batch = 0;
        hr = IDWriteFactory_CreateTextLayout(fac, L"Hello World", 11, cfmt, 400.0f, 400.0f, &clayout);
        CHECK(SUCCEEDED(hr) && clayout, "CreateTextLayout quirky hr=%#lx", (unsigned long)hr);
        if (clayout) {
            DWRITE_TEXT_METRICS tm = {};
            hr = IDWriteTextLayout_GetMetrics(clayout, &tm);
            CHECK(hr == S_OK && tm.width > 10.0f && cf.gi_calls >= 12,
                  "quirky layout metrics hr=%#lx w=%.1f gi_calls=%d", (unsigned long)hr, tm.width, cf.gi_calls);
            IDWriteTextLayout_Release(clayout);
        }
        CHECK(cf.refs == 1 && cfont.refs == 1 && cfam.refs == 1 && ccoll.refs == 2,
              "custom layout refs before SEH=(%ld,%ld,%ld,%ld)",
              (long)cf.refs, (long)cfont.refs, (long)cfam.refs, (long)ccoll.refs);

        /* 2D: SEH inside custom face GetGlyphIndices during GetMetrics unwinds AnalyzeWork cleanly */
        cf.mode = 3;
        hr = IDWriteFactory_CreateTextLayout(fac, L"SEH test text", 13, cfmt, 400.0f, 400.0f, &clayout);
        CHECK(SUCCEEDED(hr) && clayout, "CreateTextLayout SEH hr=%#lx", (unsigned long)hr);
        if (clayout) {
            DWRITE_TEXT_METRICS tm = {};
            g_veh_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                IDWriteTextLayout_GetMetrics(clayout, &tm);
                g_veh_armed = 0;
                CHECK(0, "TextLayout GetMetrics SEH did not trigger");
            }
            CHECK(g_veh_code == 0xE0004601u, "TextLayout SEH code=%#lx", (unsigned long)g_veh_code);
            IDWriteTextLayout_Release(clayout);
        }

        IDWriteTextFormat_Release(cfmt);
    }
    CHECK(cf.refs == 1 && cfont.refs == 1 && cfam.refs == 1,
          "custom layout refs after SEH unwind=(%ld,%ld,%ld)",
          (long)cf.refs, (long)cfont.refs, (long)cfam.refs);
}

/* ============================================================================
 * 3 & 4. H46-PRF-04: AnalyzeLineBreakpoints (TLS cache + SBO + threads) & NumberSubst
 * ============================================================================ */
typedef struct {
    IDWriteTextAnalyzer *ta;
    IDWriteNumberSubstitution *ns_ar_nat;
    IDWriteNumberSubstitution *ns_ar_ctx;
    int tid;
    int errors;
} WorkerArgs;

static DWORD WINAPI lb_worker(LPVOID arg)
{
    WorkerArgs *wa = (WorkerArgs *)arg;
    static const WCHAR *const locs[] = { L"en-US", L"ja-JP", L"de-DE", L"zh-CN", L"", L"th-TH" };
    WCHAR long_s[400];
    for (int i = 0; i < 399; i++) long_s[i] = (i % 8 == 7) ? L' ' : (WCHAR)('a' + (i % 26));
    long_s[399] = 0;
    const WCHAR *short_s = L"Hello\x00ADworld a\x300C" L"test\nnext";
    UINT32 short_n = (UINT32)wcslen(short_s);
    DWRITE_LINE_BREAKPOINT bp_ref_s[64], bp_cur[400];

    for (int iter = 0; iter < 120; iter++) {
        const WCHAR *loc = locs[(iter + wa->tid) % 6];
        /* Short SBO path */
        SimpleSource s1 = { { &g_ss_vtbl }, 1, short_s, short_n, loc, NULL };
        SimpleSink k1 = { { &g_sk_vtbl }, 1, bp_cur, 400, 0, 0, 0, 0 };
        HRESULT hr = IDWriteTextAnalyzer_AnalyzeLineBreakpoints(wa->ta, &s1.iface, 0, short_n, &k1.iface);
        if (FAILED(hr) || k1.bp_calls != 1 || k1.bp_len != short_n) { wa->errors++; break; }
        /* Soft hyphen at index 5, LB30 'a'+U+300C at index 12-13, hard newline at 18 */
        if (!bp_cur[5].isSoftHyphen ||
            bp_cur[12].breakConditionAfter != DWRITE_BREAK_CONDITION_MAY_NOT_BREAK ||
            bp_cur[18].breakConditionAfter != DWRITE_BREAK_CONDITION_MUST_BREAK) {
            wa->errors++;
            break;
        }
        if (iter == 0 && wcscmp(loc, L"en-US") == 0) memcpy(bp_ref_s, bp_cur, short_n * sizeof(bp_cur[0]));

        /* Long (>256) path */
        SimpleSource s2 = { { &g_ss_vtbl }, 1, long_s, 399, loc, NULL };
        SimpleSink k2 = { { &g_sk_vtbl }, 1, bp_cur, 400, 0, 0, 0, 0 };
        hr = IDWriteTextAnalyzer_AnalyzeLineBreakpoints(wa->ta, &s2.iface, 0, 399, &k2.iface);
        if (FAILED(hr) || k2.bp_calls != 1 || k2.bp_len != 399 ||
            !bp_cur[7].isWhitespace || bp_cur[7].breakConditionAfter != DWRITE_BREAK_CONDITION_CAN_BREAK) {
            wa->errors++;
            break;
        }

        /* Concurrent NumberSubst check on shared immutable IDWriteNumberSubstitution */
        const WCHAR *ar_txt = L"\x0627" L"123 abc 456";
        UINT32 ar_n = (UINT32)wcslen(ar_txt);
        SimpleSource s3 = { { &g_ss_vtbl }, 1, ar_txt, ar_n, L"ar-SA", wa->ns_ar_nat };
        SimpleSink k3 = { { &g_sk_vtbl }, 1, NULL, 0, 0, 0, 0, 0 };
        hr = IDWriteTextAnalyzer_AnalyzeNumberSubstitution(wa->ta, &s3.iface, 0, ar_n, &k3.iface);
        if (FAILED(hr) || k3.num_calls != 2 || k3.num_pos[0] != 1 || k3.num_len[0] != 3 ||
            k3.num_pos[1] != 9 || k3.num_len[1] != 3) {
            wa->errors++;
            break;
        }

        SimpleSource s4 = { { &g_ss_vtbl }, 1, ar_txt, ar_n, L"ar-SA", wa->ns_ar_ctx };
        SimpleSink k4 = { { &g_sk_vtbl }, 1, NULL, 0, 0, 0, 0, 0 };
        hr = IDWriteTextAnalyzer_AnalyzeNumberSubstitution(wa->ta, &s4.iface, 0, ar_n, &k4.iface);
        if (FAILED(hr) || k4.num_calls != 1 || k4.num_pos[0] != 1 || k4.num_len[0] != 3) {
            wa->errors++;
            break;
        }
    }
    return 0;
}

static void test_h46_prf_04_text(IDWriteFactory *fac)
{
    IDWriteTextAnalyzer *ta = NULL;
    HRESULT hr = IDWriteFactory_CreateTextAnalyzer(fac, &ta);
    CHECK(SUCCEEDED(hr) && ta, "CreateTextAnalyzer hr=%#lx", (unsigned long)hr);
    if (!ta) return;

    /* 3A: Exact parity across repeated cached calls & multiple locales (including >4 eviction) */
    static const WCHAR *const locs[] = { L"en-US", L"ja-JP", L"de-DE", L"zh-CN", L"fr-FR", L"" };
    const WCHAR *sample = L"Alpha\x00AD" L"beta gamma\x00A0delta\nline2 a\x300C" L"z";
    UINT32 slen = (UINT32)wcslen(sample);
    DWRITE_LINE_BREAKPOINT ref_bp[6][64];
    for (int i = 0; i < 6; i++) {
        SimpleSource s = { { &g_ss_vtbl }, 1, sample, slen, locs[i], NULL };
        SimpleSink k = { { &g_sk_vtbl }, 1, ref_bp[i], 64, 0, 0, 0, 0 };
        hr = IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta, &s.iface, 0, slen, &k.iface);
        CHECK(hr == S_OK && k.bp_calls == 1 && k.bp_len == slen,
              "AnalyzeLineBreakpoints cold loc[%d] hr=%#lx", i, (unsigned long)hr);
    }
    /* Repeat 3 rounds: every round must match cold result byte-for-byte */
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 6; i++) {
            DWRITE_LINE_BREAKPOINT cur[64];
            SimpleSource s = { { &g_ss_vtbl }, 1, sample, slen, locs[i], NULL };
            SimpleSink k = { { &g_sk_vtbl }, 1, cur, 64, 0, 0, 0, 0 };
            hr = IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta, &s.iface, 0, slen, &k.iface);
            CHECK(hr == S_OK && memcmp(cur, ref_bp[i], slen * sizeof(cur[0])) == 0,
                  "AnalyzeLineBreakpoints cached round=%d loc[%d] mismatch", round, i);
        }
    }

    /* 3B: Subrange edges (pos > 0 and trailing text => NEUTRAL) in both SBO and >256 paths */
    DWRITE_LINE_BREAKPOINT sub_bp[16];
    SimpleSource sub_s = { { &g_ss_vtbl }, 1, sample, slen, L"en-US", NULL };
    SimpleSink sub_k = { { &g_sk_vtbl }, 1, sub_bp, 16, 0, 0, 0, 0 };
    hr = IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta, &sub_s.iface, 3, 8, &sub_k.iface);
    CHECK(hr == S_OK && sub_k.bp_len == 8 &&
          sub_bp[0].breakConditionBefore == DWRITE_BREAK_CONDITION_NEUTRAL &&
          sub_bp[7].breakConditionAfter == DWRITE_BREAK_CONDITION_NEUTRAL,
          "AnalyzeLineBreakpoints subrange edge neutral");

    /* 3C: Long string (>256) with <2 GiB guest buffer check */
    WCHAR big[600];
    for (int i = 0; i < 599; i++) big[i] = (i % 11 == 10) ? L' ' : (WCHAR)('a' + (i % 26));
    big[599] = 0;
    DWRITE_LINE_BREAKPOINT big_bp[600];
    SimpleSource big_s = { { &g_ss_vtbl }, 1, big, 599, L"en-US", NULL };
    SimpleSink big_k = { { &g_sk_vtbl }, 1, big_bp, 600, 0, 0, 0, 0 };
    hr = IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta, &big_s.iface, 0, 599, &big_k.iface);
    CHECK(hr == S_OK && big_k.bp_len == 599 && big_bp[10].isWhitespace &&
          big_bp[10].breakConditionAfter == DWRITE_BREAK_CONDITION_CAN_BREAK,
          "AnalyzeLineBreakpoints >256 hr=%#lx", (unsigned long)hr);

    /* 4: NumberSubst precomputed zero across methods & locales */
    IDWriteNumberSubstitution *ns_none = NULL, *ns_en = NULL, *ns_ar_nat = NULL, *ns_ar_ctx = NULL, *ns_ar_trad = NULL;
    CHECK(IDWriteFactory_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, NULL, FALSE, &ns_none) == S_OK, "NS NONE");
    CHECK(IDWriteFactory_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_NATIONAL, L"en-US", FALSE, &ns_en) == S_OK, "NS en-US");
    CHECK(IDWriteFactory_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_NATIONAL, L"ar-SA", FALSE, &ns_ar_nat) == S_OK, "NS ar-SA NAT");
    CHECK(IDWriteFactory_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_CONTEXTUAL, L"ar-SA", FALSE, &ns_ar_ctx) == S_OK, "NS ar-SA CTX");
    CHECK(IDWriteFactory_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_TRADITIONAL, L"ar-SA", FALSE, &ns_ar_trad) == S_OK, "NS ar-SA TRAD");

    const WCHAR *ar_mix = L"\x0627" L"123 abc 456";
    UINT32 ar_len = (UINT32)wcslen(ar_mix);
    {
        SimpleSource s = { { &g_ss_vtbl }, 1, ar_mix, ar_len, L"ar-SA", ns_none };
        SimpleSink k = { { &g_sk_vtbl }, 1, NULL, 0, 0, 0, 0, 0 };
        CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(ta, &s.iface, 0, ar_len, &k.iface) == S_OK && k.num_calls == 0,
              "NS NONE calls=%d", k.num_calls);
    }
    {
        SimpleSource s = { { &g_ss_vtbl }, 1, ar_mix, ar_len, L"en-US", ns_en };
        SimpleSink k = { { &g_sk_vtbl }, 1, NULL, 0, 0, 0, 0, 0 };
        CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(ta, &s.iface, 0, ar_len, &k.iface) == S_OK && k.num_calls == 0,
              "NS en-US calls=%d", k.num_calls);
    }
    {
        SimpleSource s = { { &g_ss_vtbl }, 1, ar_mix, ar_len, L"ar-SA", ns_ar_trad };
        SimpleSink k = { { &g_sk_vtbl }, 1, NULL, 0, 0, 0, 0, 0 };
        CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(ta, &s.iface, 0, ar_len, &k.iface) == S_OK && k.num_calls == 2,
              "NS ar-SA TRAD calls=%d", k.num_calls);
    }

    /* 3D: Multi-threaded concurrent AnalyzeLineBreakpoints + NumberSubst + clean thread exit */
    WorkerArgs wa[4];
    HANDLE th[4] = {};
    for (int i = 0; i < 4; i++) {
        wa[i].ta = ta;
        wa[i].ns_ar_nat = ns_ar_nat;
        wa[i].ns_ar_ctx = ns_ar_ctx;
        wa[i].tid = i;
        wa[i].errors = 0;
        th[i] = CreateThread(NULL, 0, lb_worker, &wa[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread[%d]", i);
    }
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) {
        if (th[i]) CloseHandle(th[i]);
        CHECK(wa[i].errors == 0, "worker[%d] errors=%d", i, wa[i].errors);
    }

    if (ns_none) IUnknown_Release((IUnknown *)ns_none);
    if (ns_en) IUnknown_Release((IUnknown *)ns_en);
    if (ns_ar_nat) IUnknown_Release((IUnknown *)ns_ar_nat);
    if (ns_ar_ctx) IUnknown_Release((IUnknown *)ns_ar_ctx);
    if (ns_ar_trad) IUnknown_Release((IUnknown *)ns_ar_trad);
    IDWriteTextAnalyzer_Release(ta);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    IDWriteFactory *fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (fac) {
        IDWriteFactory2 *fac2 = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)fac, &IID_IDWriteFactory2, (void **)&fac2);
        CHECK(SUCCEEDED(hr) && fac2, "QI IDWriteFactory2 hr=%#lx", (unsigned long)hr);
        if (fac2) {
            test_h46_prf_02_fallback(fac2);
            IDWriteFactory2_Release(fac2);
        }
        test_h46_prf_03_layout(fac);
        test_h46_prf_04_text(fac);
        IDWriteFactory_Release(fac);
    }
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_failures) {
        fprintf(stderr, "TEST_H46_P1_DWRITE_PERF_1440 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("TEST_H46_P1_DWRITE_PERF_1440 OK\n");
    return 0;
}
