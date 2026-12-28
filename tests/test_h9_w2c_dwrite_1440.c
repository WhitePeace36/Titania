/* Hunt-9 Wave 2 Batch 2C: DirectWrite OOM/probe/lock/perf/math regression test
 * Covers: H9G-4, H9G-5, H9G-9, H9G-18, H9G-19. */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <setjmp.h>
#include <windows.h>
#include <d2d1.h>
#include <dwrite_3.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define BAD_PTR ((void *)(ULONG_PTR)0xdeadbeef)

static jmp_buf g_av_jmp;
static volatile int g_av_armed;
static volatile DWORD g_av_code;
static LONG CALLBACK h9_veh_av(PEXCEPTION_POINTERS ep)
{
    if (g_av_armed && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        g_av_armed = 0;
        longjmp(g_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- controllable IDWriteTextAnalysisSource & Sink for H9G-5 ---- */
typedef struct {
    IDWriteTextAnalysisSource iface;
    int mode; /* 0 = normal text, 1 = infinite chunk, 2 = bad pointer, 3 = wraparound near UINT32_MAX */
    const WCHAR *text;
    UINT32 len;
    UINT32 calls;
    UINT32 saw_zero_after_high;
} TestSource;

static WCHAR g_chunk64k[65536];

static HRESULT STDMETHODCALLTYPE ts_qi(IDWriteTextAnalysisSource *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteTextAnalysisSource)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ts_ref(IDWriteTextAnalysisSource *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE ts_at(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{
    TestSource *m = (TestSource *)s;
    m->calls++;
    if (m->mode == 1) {
        *t = g_chunk64k;
        *n = 65536;
        return S_OK;
    }
    if (m->mode == 2) {
        *t = (const WCHAR *)BAD_PTR;
        *n = 16;
        return S_OK;
    }
    if (m->mode == 3) {
        if (pos == 0xFFFFFFF0u) {
            *t = L"0123456789ABCDEF";
            *n = 16;
            return S_OK;
        }
        if (pos < 0x1000u) m->saw_zero_after_high = 1;
        *t = NULL;
        *n = 0;
        return S_OK;
    }
    if (pos >= m->len) { *t = NULL; *n = 0; }
    else { *t = m->text + pos; *n = m->len - pos; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ts_before(IDWriteTextAnalysisSource *s, UINT32 pos, const WCHAR **t, UINT32 *n)
{ (void)s; (void)pos; *t = NULL; *n = 0; return S_OK; }
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE ts_dir(IDWriteTextAnalysisSource *s)
{ (void)s; return DWRITE_READING_DIRECTION_LEFT_TO_RIGHT; }
static HRESULT STDMETHODCALLTYPE ts_loc(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, const WCHAR **l)
{ (void)s; (void)pos; *n = 1; *l = L"en-us"; return S_OK; }
static HRESULT STDMETHODCALLTYPE ts_num(IDWriteTextAnalysisSource *s, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **sub)
{ (void)s; (void)pos; *n = 1; *sub = NULL; return S_OK; }
static IDWriteTextAnalysisSourceVtbl ts_vtbl = { ts_qi, ts_ref, ts_ref, ts_at, ts_before, ts_dir, ts_loc, ts_num };

typedef struct {
    IDWriteTextAnalysisSink iface;
    UINT32 script_len;
    UINT32 bidi_calls;
    UINT32 bp_calls;
} TestSink;

static HRESULT STDMETHODCALLTYPE tk_qi(IDWriteTextAnalysisSink *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteTextAnalysisSink)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tk_ref(IDWriteTextAnalysisSink *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE tk_script(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, const DWRITE_SCRIPT_ANALYSIS *sa)
{ (void)pos; (void)sa; ((TestSink *)s)->script_len += len; return S_OK; }
static HRESULT STDMETHODCALLTYPE tk_bp(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, const DWRITE_LINE_BREAKPOINT *bp)
{ (void)pos; (void)len; (void)bp; ((TestSink *)s)->bp_calls++; return S_OK; }
static HRESULT STDMETHODCALLTYPE tk_bidi(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, UINT8 e, UINT8 r)
{ (void)pos; (void)len; (void)e; (void)r; ((TestSink *)s)->bidi_calls++; return S_OK; }
static HRESULT STDMETHODCALLTYPE tk_num(IDWriteTextAnalysisSink *s, UINT32 pos, UINT32 len, IDWriteNumberSubstitution *sub)
{ (void)s; (void)pos; (void)len; (void)sub; return S_OK; }
static IDWriteTextAnalysisSinkVtbl tk_vtbl = { tk_qi, tk_ref, tk_ref, tk_script, tk_bp, tk_bidi, tk_num };

/* ---- minimal IDWriteFontDownloadListener for H9G-9 FontDownloadQueue::AddListener ---- */
static HRESULT STDMETHODCALLTYPE dl_qi(IDWriteFontDownloadListener *l, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontDownloadListener)) { *o = l; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dl_ref(IDWriteFontDownloadListener *l) { (void)l; return 1; }
static void STDMETHODCALLTYPE dl_done(IDWriteFontDownloadListener *l, IDWriteFontDownloadQueue *q, IUnknown *ctx, HRESULT hr)
{ (void)l; (void)q; (void)ctx; (void)hr; }
static IDWriteFontDownloadListenerVtbl dl_vtbl = { dl_qi, dl_ref, dl_ref, dl_done };

static void wr_be16(BYTE *p, UINT16 v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void wr_be32(BYTE *p, UINT32 v) { p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v; }

static UINT32 build_test_woff(BYTE *buf, UINT32 cap)
{
    const UINT32 total_woff = 44 + 20 + 8;
    if (cap < total_woff) return 0;
    memset(buf, 0, total_woff);
    memcpy(buf, "wOFF", 4);
    wr_be32(buf + 4, 0x00010000u);
    wr_be32(buf + 8, total_woff);
    wr_be16(buf + 12, 1);
    wr_be32(buf + 16, 12 + 16 + 8);
    wr_be16(buf + 20, 1);
    memcpy(buf + 44, "head", 4);
    wr_be32(buf + 48, 64);
    wr_be32(buf + 52, 8);
    wr_be32(buf + 56, 8);
    wr_be32(buf + 60, 0x12345678u);
    memcpy(buf + 64, "ABCDEFGH", 8);
    return total_woff;
}

int main(void)
{
    for (int i = 0; i < 65536; i++) g_chunk64k[i] = L'A';

    IDWriteFactory *f0 = NULL;
    CHECK(DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory, (IUnknown **)&f0) == S_OK && f0);
    if (!f0) return 1;

    IDWriteFactory1 *f1 = NULL;
    IDWriteFactory2 *f2 = NULL;
    IDWriteFactory3 *f3 = NULL;
    IDWriteFactory4 *f4 = NULL;
    IDWriteFactory5 *f5 = NULL;
    IDWriteFactory6 *f6 = NULL;
    IDWriteFactory7 *f7 = NULL;
    CHECK(IDWriteFactory_QueryInterface(f0, &IID_IDWriteFactory1, (void **)&f1) == S_OK && f1);
    CHECK(IDWriteFactory_QueryInterface(f0, &IID_IDWriteFactory2, (void **)&f2) == S_OK && f2);
    CHECK(IDWriteFactory_QueryInterface(f0, &IID_IDWriteFactory3, (void **)&f3) == S_OK && f3);
    CHECK(IDWriteFactory_QueryInterface(f0, &IID_IDWriteFactory4, (void **)&f4) == S_OK && f4);
    CHECK(IDWriteFactory_QueryInterface(f0, &IID_IDWriteFactory5, (void **)&f5) == S_OK && f5);
    CHECK(IDWriteFactory_QueryInterface(f0, &IID_IDWriteFactory6, (void **)&f6) == S_OK && f6);
    CHECK(IDWriteFactory_QueryInterface(f0, &IID_IDWriteFactory7, (void **)&f7) == S_OK && f7);

    /* Acquire a real system font face with visible Latin glyphs ('M', 'a', U+0301) */
    IDWriteFontCollection *coll = NULL;
    CHECK(IDWriteFactory_GetSystemFontCollection(f0, &coll, FALSE) == S_OK && coll);
    UINT32 fam_cnt = coll ? IDWriteFontCollection_GetFontFamilyCount(coll) : 0;
    CHECK(fam_cnt > 0);
    IDWriteFontFace *face = NULL;
    UINT16 gM = 0, ga = 0;
    for (UINT32 i = 0; i < fam_cnt && !face; i++) {
        IDWriteFontFamily *fam = NULL;
        if (IDWriteFontCollection_GetFontFamily(coll, i, &fam) != S_OK || !fam) continue;
        IDWriteFont *font = NULL;
        if (IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_REGULAR, DWRITE_FONT_STRETCH_NORMAL,
                DWRITE_FONT_STYLE_NORMAL, &font) == S_OK && font) {
            IDWriteFontFace *cand = NULL;
            if (IDWriteFont_CreateFontFace(font, &cand) == S_OK && cand) {
                UINT32 cps[2] = { 'M', 'a' };
                UINT16 gids[2] = { 0, 0 };
                if (IDWriteFontFace_GetGlyphIndices(cand, cps, 2, gids) == S_OK && gids[0] && gids[1]) {
                    face = cand; gM = gids[0]; ga = gids[1];
                } else {
                    IDWriteFontFace_Release(cand);
                }
            }
            IDWriteFont_Release(font);
        }
        IDWriteFontFamily_Release(fam);
    }
    CHECK(face != NULL && gM != 0 && ga != 0);
    if (!face) return 1;

    IDWriteTextAnalyzer *ta0 = NULL;
    IDWriteTextAnalyzer2 *ta2 = NULL;
    CHECK(IDWriteFactory_CreateTextAnalyzer(f0, &ta0) == S_OK && ta0);
    CHECK(IDWriteTextAnalyzer_QueryInterface(ta0, &IID_IDWriteTextAnalyzer2, (void **)&ta2) == S_OK && ta2);

    /* ================================================================
     * 1. H9G-19: Sideways glyph Y-origin units in ComputeGlyphOrigins
     * ================================================================ */
    {
        DWRITE_FONT_METRICS fm;
        memset(&fm, 0, sizeof fm);
        IDWriteFontFace_GetMetrics(face, &fm);
        CHECK(fm.designUnitsPerEm > 0);

        DWRITE_GLYPH_METRICS gm;
        memset(&gm, 0, sizeof gm);
        CHECK(IDWriteFontFace_GetDesignGlyphMetrics(face, &gM, 1, &gm, TRUE) == S_OK);
        CHECK(gm.advanceWidth > 0);

        FLOAT ems[2] = { 16.0f, 32.0f };
        FLOAT y_off[2] = { 0.0f, 0.0f };
        for (int k = 0; k < 2; k++) {
            FLOAT adv = ems[k];
            DWRITE_GLYPH_RUN run = { face, ems[k], 1, &gM, &adv, NULL, TRUE, 0 };
            D2D1_POINT_2F origin = { 10.0f, 20.0f }, pts[1] = { { 0, 0 } };
            CHECK(IDWriteFactory4_ComputeGlyphOrigins(f4, &run, DWRITE_MEASURING_MODE_NATURAL, origin, NULL, pts) == S_OK);
            FLOAT want_x = 10.0f + ems[k] * (FLOAT)gm.verticalOriginY / (FLOAT)fm.designUnitsPerEm;
            FLOAT want_y = 20.0f + ems[k] * (FLOAT)gm.advanceWidth / (2.0f * (FLOAT)fm.designUnitsPerEm);
            CHECK(fabsf(pts[0].x - want_x) < 1e-3f);
            CHECK(fabsf(pts[0].y - want_y) < 1e-3f);
            y_off[k] = pts[0].y - 20.0f;
        }
        /* Doubling emSize must double the sideways Y-origin offset (old bug halved it!) */
        CHECK(y_off[1] > y_off[0] * 1.9f && y_off[1] < y_off[0] * 2.1f);
    }

    /* ================================================================
     * 2. H9G-18: O(N) cluster scan in TextAnalyzer::GetGlyphs
     * ================================================================ */
    {
        /* 1 base 'a' + 55000 combining marks U+0301 -> 1 huge cluster */
        const UINT32 N = 55001;
        WCHAR *str = (WCHAR *)malloc((N + 1) * sizeof(WCHAR));
        UINT16 *clusters = (UINT16 *)malloc(N * sizeof(UINT16));
        DWRITE_SHAPING_TEXT_PROPERTIES *tprops = (DWRITE_SHAPING_TEXT_PROPERTIES *)malloc(N * sizeof(*tprops));
        const UINT32 MAXG = 60000;
        UINT16 *glyphs = (UINT16 *)malloc(MAXG * sizeof(UINT16));
        DWRITE_SHAPING_GLYPH_PROPERTIES *gprops = (DWRITE_SHAPING_GLYPH_PROPERTIES *)malloc(MAXG * sizeof(*gprops));
        CHECK(str && clusters && tprops && glyphs && gprops);
        if (str && clusters && tprops && glyphs && gprops) {
            str[0] = L'a';
            for (UINT32 i = 1; i < N; i++) str[i] = 0x0301;
            str[N] = 0;
            DWRITE_SCRIPT_ANALYSIS sa = { 25 /* Latin */, DWRITE_SCRIPT_SHAPES_DEFAULT };
            UINT32 gn = 0;
            LARGE_INTEGER freq, t0, t1;
            QueryPerformanceFrequency(&freq);
            QueryPerformanceCounter(&t0);
            HRESULT hr = IDWriteTextAnalyzer_GetGlyphs(ta0, str, N, face, FALSE, FALSE, &sa, L"en-us",
                NULL, NULL, NULL, 0, MAXG, clusters, tprops, glyphs, gprops, &gn);
            QueryPerformanceCounter(&t1);
            double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
            CHECK(hr == S_OK && gn >= 1 && gn <= MAXG);
            if (hr == S_OK && gn >= 1) {
                CHECK(gprops[0].isClusterStart == 1);
                CHECK(clusters[0] == 0);
            }
            /* O(N) finishes in <50 ms; O(N^2) on 55001 glyphs does ~1.5B iterations */
            CHECK(ms < 250.0);
        }
        free(str); free(clusters); free(tprops); free(glyphs); free(gprops);
    }

    /* ================================================================
     * 3. H9G-9: ScopedLock guest out-pointer writes must not deadlock or fault
     * ================================================================ */
    {
        void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro_page != NULL);
        if (ro_page) {
            const UINT32 tag_head = DWRITE_MAKE_OPENTYPE_TAG('h', 'e', 'a', 'd');
            const void *td = NULL; UINT32 tsz = 0; void *tctx = NULL; BOOL tex = FALSE;

            /* TryGetFontTable with read-only out pointers must return E_INVALIDARG and NOT leak data->lock */
            CHECK(IDWriteFontFace_TryGetFontTable(face, tag_head, (const void **)ro_page, &tsz, &tctx, &tex) == E_INVALIDARG);
            CHECK(IDWriteFontFace_TryGetFontTable(face, tag_head, &td, (UINT32 *)ro_page, &tctx, &tex) == E_INVALIDARG);
            CHECK(IDWriteFontFace_TryGetFontTable(face, tag_head, &td, &tsz, (void **)ro_page, &tex) == E_INVALIDARG);
            CHECK(IDWriteFontFace_TryGetFontTable(face, tag_head, &td, &tsz, &tctx, (BOOL *)ro_page) == E_INVALIDARG);
            /* Verify face->data->lock is NOT leaked: subsequent valid call succeeds */
            CHECK(IDWriteFontFace_TryGetFontTable(face, tag_head, &td, &tsz, &tctx, &tex) == S_OK && tex && td && tsz >= 54);
            if (tex) IDWriteFontFace_ReleaseFontTable(face, tctx);

            /* Factory::GetSystemFontCollection (IDWriteFactory & IDWriteFactory6) with RO out-pointer */
            CHECK(IDWriteFactory_GetSystemFontCollection(f0, (IDWriteFontCollection **)ro_page, FALSE) == E_INVALIDARG);
            IDWriteFontCollection *c_ok = NULL;
            CHECK(IDWriteFactory_GetSystemFontCollection(f0, &c_ok, FALSE) == S_OK && c_ok);
            if (c_ok) IDWriteFontCollection_Release(c_ok);

            CHECK(IDWriteFactory6_GetSystemFontCollection(f6, FALSE, DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC,
                (IDWriteFontCollection2 **)ro_page) == E_INVALIDARG);
            IDWriteFontCollection2 *c2_ok = NULL;
            CHECK(IDWriteFactory6_GetSystemFontCollection(f6, FALSE, DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC, &c2_ok) == S_OK && c2_ok);
            if (c2_ok) IDWriteFontCollection2_Release(c2_ok);

            CHECK(IDWriteFactory7_GetSystemFontCollection(f7, FALSE, DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC,
                (IDWriteFontCollection3 **)ro_page) == E_INVALIDARG);
            IDWriteFontCollection3 *c3_ok = NULL;
            CHECK(IDWriteFactory7_GetSystemFontCollection(f7, FALSE, DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC, &c3_ok) == S_OK && c3_ok);
            if (c3_ok) IDWriteFontCollection3_Release(c3_ok);

            /* FontDownloadQueue::AddListener with RO token must return E_INVALIDARG and NOT leak lock */
            IDWriteFontDownloadQueue *dq = NULL;
            CHECK(IDWriteFactory3_GetFontDownloadQueue(f3, &dq) == S_OK && dq);
            if (dq) {
                IDWriteFontDownloadListener dl = { &dl_vtbl };
                CHECK(IDWriteFontDownloadQueue_AddListener(dq, &dl, (UINT32 *)ro_page) == E_INVALIDARG);
                UINT32 tok = 0;
                CHECK(IDWriteFontDownloadQueue_AddListener(dq, &dl, &tok) == S_OK && tok != 0);
                if (tok) CHECK(IDWriteFontDownloadQueue_RemoveListener(dq, tok) == S_OK);
                IDWriteFontDownloadQueue_Release(dq);
            }

            /* Factory::get_cached_system_fontset via GetSystemFontSet (3/6/7) with RO out-pointer */
            CHECK(IDWriteFactory3_GetSystemFontSet(f3, (IDWriteFontSet **)ro_page) == E_INVALIDARG);
            CHECK(IDWriteFactory6_GetSystemFontSet(f6, FALSE, (IDWriteFontSet1 **)ro_page) == E_INVALIDARG);
            CHECK(IDWriteFactory7_GetSystemFontSet(f7, FALSE, (IDWriteFontSet2 **)ro_page) == E_INVALIDARG);
            IDWriteFontSet2 *fs2_ok = NULL;
            CHECK(IDWriteFactory7_GetSystemFontSet(f7, FALSE, &fs2_ok) == S_OK && fs2_ok);
            if (fs2_ok) IDWriteFontSet2_Release(fs2_ok);

            /* Siblings: GetGdiInterop & GetEudcFontCollection with RO out-pointer */
            CHECK(IDWriteFactory_GetGdiInterop(f0, (IDWriteGdiInterop **)ro_page) == E_INVALIDARG);
            IDWriteGdiInterop *gi_ok = NULL;
            CHECK(IDWriteFactory_GetGdiInterop(f0, &gi_ok) == S_OK && gi_ok);
            if (gi_ok) IDWriteGdiInterop_Release(gi_ok);

            CHECK(IDWriteFactory1_GetEudcFontCollection(f1, (IDWriteFontCollection **)ro_page, FALSE) == E_INVALIDARG);
            IDWriteFontCollection *ec_ok = NULL;
            CHECK(IDWriteFactory1_GetEudcFontCollection(f1, &ec_ok, FALSE) == S_OK && ec_ok);
            if (ec_ok) IDWriteFontCollection_Release(ec_ok);

            VirtualFree(ro_page, 0, MEM_RELEASE);
        }
    }

    /* ================================================================
     * 4. H9G-4: Huge glyph counts, chunking, bitmap pixel budget & WOFF
     * ================================================================ */
    {
        DWRITE_SCRIPT_ANALYSIS sa = { 25, DWRITE_SCRIPT_SHAPES_DEFAULT };
        UINT16 g1 = gM;
        DWRITE_SHAPING_GLYPH_PROPERTIES gp1 = { 0 };
        FLOAT adv1 = 0.0f;
        DWRITE_GLYPH_OFFSET off1 = { 0, 0 };
        UINT16 cl1 = 0;
        DWRITE_SHAPING_TEXT_PROPERTIES tp1 = { 0 };

        /* Huge glyph_count = 1<<24 (old DWRITE_MAX_GLYPHS) must return E_OUTOFMEMORY cleanly */
        CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(ta0, L"M", &cl1, &tp1, 1, &g1, &gp1, (1u << 24),
            face, 16.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, &adv1, &off1) == E_OUTOFMEMORY);
        CHECK(IDWriteTextAnalyzer_GetGdiCompatibleGlyphPlacements(ta0, L"M", &cl1, &tp1, 1, &g1, &gp1, (1u << 24),
            face, 16.0f, 1.0f, NULL, FALSE, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, &adv1, &off1) == E_OUTOFMEMORY);

        /* Bad/unprobed guest arrays in GetGlyphPlacements must return E_INVALIDARG */
        CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(ta0, L"M", &cl1, &tp1, 1, (const UINT16 *)BAD_PTR, &gp1, 4,
            face, 16.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, &adv1, &off1) == E_INVALIDARG);
        CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(ta0, L"M", &cl1, &tp1, 1, &g1, &gp1, 4,
            face, 16.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, (FLOAT *)BAD_PTR, &off1) == E_INVALIDARG);

        /* Multi-chunk (>256) GetGlyphPlacements & ComputeGlyphOrigins must succeed accurately */
        {
            const UINT32 M = 300;
            UINT16 gs[300];
            DWRITE_SHAPING_GLYPH_PROPERTIES gps[300];
            FLOAT advs[300];
            DWRITE_GLYPH_OFFSET offs[300];
            D2D1_POINT_2F pts[300];
            memset(gps, 0, sizeof gps);
            for (UINT32 i = 0; i < M; i++) gs[i] = gM;
            CHECK(IDWriteTextAnalyzer_GetGlyphPlacements(ta0, L"M", &cl1, &tp1, 1, gs, gps, M,
                face, 20.0f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, advs, offs) == S_OK);
            CHECK(advs[0] > 0.0f && fabsf(advs[299] - advs[0]) < 1e-4f);

            DWRITE_GLYPH_RUN run300 = { face, 20.0f, M, gs, advs, NULL, TRUE, 0 };
            D2D1_POINT_2F org = { 5.0f, 7.0f };
            CHECK(IDWriteFactory4_ComputeGlyphOrigins(f4, &run300, DWRITE_MEASURING_MODE_NATURAL, org, NULL, pts) == S_OK);
            CHECK(fabsf(pts[299].y - pts[0].y) < 1e-3f);
            CHECK(fabsf((pts[299].x - pts[0].x) - 299.0f * advs[0]) < 1e-2f);
        }

        /* ComputeGlyphOrigins huge glyphCount = 1<<24 -> E_OUTOFMEMORY; bad origins -> E_INVALIDARG */
        {
            DWRITE_GLYPH_RUN big_run = { face, 16.0f, (1u << 24), &g1, NULL, NULL, TRUE, 0 };
            D2D1_POINT_2F org = { 0, 0 }, pt = { 0, 0 };
            CHECK(IDWriteFactory4_ComputeGlyphOrigins(f4, &big_run, DWRITE_MEASURING_MODE_NATURAL, org, NULL, &pt) == E_OUTOFMEMORY);

            DWRITE_GLYPH_RUN bad_run = { face, 16.0f, 4, (const UINT16 *)BAD_PTR, NULL, NULL, FALSE, 0 };
            CHECK(IDWriteFactory4_ComputeGlyphOrigins(f4, &bad_run, DWRITE_MEASURING_MODE_NATURAL, org, NULL, &pt) == E_INVALIDARG);
            DWRITE_GLYPH_RUN ok_run = { face, 16.0f, 1, &g1, NULL, NULL, FALSE, 0 };
            CHECK(IDWriteFactory4_ComputeGlyphOrigins(f4, &ok_run, DWRITE_MEASURING_MODE_NATURAL, org, NULL, (D2D1_POINT_2F *)BAD_PTR) == E_INVALIDARG);
        }

        /* CheckTypographicFeature: artificial DWRITE_MAX_GLYPHS cap removed in 5105828f8;
         * unreadable/overflowing glyph arrays -> E_INVALIDARG; >256 -> S_OK */
        {
            UINT8 ap1 = 0;
            CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(ta2, face, sa, L"en-us",
                DWRITE_FONT_FEATURE_TAG_KERNING, (1u << 24), &g1, &ap1) == E_INVALIDARG);
            CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(ta2, face, sa, L"en-us",
                DWRITE_FONT_FEATURE_TAG_KERNING, 0x80000001u, &g1, &ap1) == E_INVALIDARG);
            CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(ta2, face, sa, L"en-us",
                DWRITE_FONT_FEATURE_TAG_KERNING, 4, (const UINT16 *)BAD_PTR, &ap1) == E_INVALIDARG);
            CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(ta2, face, sa, L"en-us",
                DWRITE_FONT_FEATURE_TAG_KERNING, 4, &g1, (UINT8 *)BAD_PTR) == E_INVALIDARG);
            UINT16 g300[300];
            UINT8 ap300[300];
            for (int i = 0; i < 300; i++) g300[i] = gM;
            CHECK(IDWriteTextAnalyzer2_CheckTypographicFeature(ta2, face, sa, L"en-us",
                DWRITE_FONT_FEATURE_TAG_KERNING, 300, g300, ap300) == S_OK);
        }

        /* build_analysis: artificial 64 MiB MAX_ANALYSIS_BYTES cap removed in f92468e37;
         * large >64 MiB run succeeds cleanly (no SIGABRT, lock released) */
        {
            const UINT32 BIG_N = 80;
            UINT16 gs[80];
            FLOAT advs[80];
            for (UINT32 i = 0; i < BIG_N; i++) { gs[i] = gM; advs[i] = 10.0f; }
            /* At 2048px, each 'M' glyph bitmap is ~1.5-2.5 MiB -> 80 glyphs exceed old 64 MiB cap */
            DWRITE_GLYPH_RUN huge_bmp = { face, 2048.0f, BIG_N, gs, advs, NULL, FALSE, 0 };
            IDWriteGlyphRunAnalysis *ga = (IDWriteGlyphRunAnalysis *)BAD_PTR;
            HRESULT hr = IDWriteFactory_CreateGlyphRunAnalysis(f0, &huge_bmp, 1.0f, NULL,
                DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, &ga);
            CHECK(hr == S_OK && ga != NULL && ga != (IDWriteGlyphRunAnalysis *)BAD_PTR);
            if (hr == S_OK && ga) IDWriteGlyphRunAnalysis_Release(ga);
            /* Verify face->data->lock was released cleanly and normal rendering still works */
            DWRITE_GLYPH_RUN small_run = { face, 24.0f, 1, &gM, advs, NULL, FALSE, 0 };
            ga = NULL;
            CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f0, &small_run, 1.0f, NULL,
                DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, &ga) == S_OK && ga);
            if (ga) IDWriteGlyphRunAnalysis_Release(ga);

            /* Win11 / wave_992 parity: bad glyphIndices/glyphAdvances/glyphOffsets (both <=256 stack and >256 heap)
             * must fault cleanly off-lock with EXCEPTION_ACCESS_VIOLATION and leave face live. */
            void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            PVOID vh = AddVectoredExceptionHandler(1, h9_veh_av);
            CHECK(noacc != NULL && vh != NULL);
            if (noacc && vh) {
                UINT16 g300[300];
                FLOAT a300[300];
                for (int i = 0; i < 300; i++) { g300[i] = gM; a300[i] = 10.0f; }
                DWRITE_GLYPH_RUN bad_runs[4] = {
                    { face, 16.0f, 1,   (const UINT16 *)noacc, a300, NULL, FALSE, 0 },
                    { face, 16.0f, 300, (const UINT16 *)noacc, a300, NULL, FALSE, 0 },
                    { face, 16.0f, 1,   g300, (const FLOAT *)noacc, NULL, FALSE, 0 },
                    { face, 16.0f, 1,   g300, a300, (const DWRITE_GLYPH_OFFSET *)noacc, FALSE, 0 },
                };
                for (int ci = 0; ci < 4; ci++) {
                    g_av_code = 0;
                    if (setjmp(g_av_jmp) == 0) {
                        g_av_armed = 1;
                        IDWriteGlyphRunAnalysis *an = NULL;
                        IDWriteFactory_CreateGlyphRunAnalysis(f0, &bad_runs[ci], 1.0f, NULL,
                            DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, &an);
                        g_av_armed = 0;
                        if (an) IDWriteGlyphRunAnalysis_Release(an);
                    }
                    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION);
                }
                ga = NULL;
                CHECK(IDWriteFactory_CreateGlyphRunAnalysis(f0, &small_run, 1.0f, NULL,
                    DWRITE_RENDERING_MODE_NATURAL, DWRITE_MEASURING_MODE_NATURAL, 0.0f, 0.0f, &ga) == S_OK && ga);
                if (ga) IDWriteGlyphRunAnalysis_Release(ga);
            }
            if (vh) RemoveVectoredExceptionHandler(vh);
            if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
        }

        /* UnpackFontFile valid WOFF 1.0 still works with fallible buffer */
        {
            BYTE woff[128];
            UINT32 woff_sz = build_test_woff(woff, sizeof woff);
            IDWriteFontFileStream *stm = NULL;
            CHECK(IDWriteFactory5_UnpackFontFile(f5, DWRITE_CONTAINER_TYPE_WOFF, woff, woff_sz, &stm) == S_OK && stm);
            if (stm) {
                UINT64 fsz = 0;
                CHECK(IDWriteFontFileStream_GetFileSize(stm, &fsz) == S_OK && fsz == 36);
                const void *frag = NULL; void *fctx = NULL;
                CHECK(IDWriteFontFileStream_ReadFileFragment(stm, &frag, 28, 8, &fctx) == S_OK && frag && memcmp(frag, "ABCDEFGH", 8) == 0);
                if (frag) IDWriteFontFileStream_ReleaseFileFragment(stm, fctx);
                IDWriteFontFileStream_Release(stm);
            }
        }
    }

    /* ================================================================
     * 5. H9G-5: dwrite_fetch_text, feature_args_ok/hb_shape_run, AddMapping
     * ================================================================ */
    {
        /* 5a. dwrite_fetch_text: infinite source, wraparound, unprobed pointer, normal short-of-len */
        TestSink sink = { { &tk_vtbl }, 0, 0, 0 };

        TestSource inf_src = { { &ts_vtbl }, 1, NULL, 0, 0, 0 };
        CHECK(IDWriteTextAnalyzer_AnalyzeScript(ta0, &inf_src.iface, 0, 0xFFFFFFFFu, &sink.iface) == E_OUTOFMEMORY);
        CHECK(IDWriteTextAnalyzer_AnalyzeBidi(ta0, &inf_src.iface, 0, 0xFFFFFFFFu, &sink.iface) == E_OUTOFMEMORY);
        CHECK(IDWriteTextAnalyzer_AnalyzeLineBreakpoints(ta0, &inf_src.iface, 0, 0xFFFFFFFFu, &sink.iface) == E_OUTOFMEMORY);
        CHECK(IDWriteTextAnalyzer_AnalyzeNumberSubstitution(ta0, &inf_src.iface, 0, 0xFFFFFFFFu, &sink.iface) == E_OUTOFMEMORY);

        TestSource bad_src = { { &ts_vtbl }, 2, NULL, 0, 0, 0 };
        CHECK(IDWriteTextAnalyzer_AnalyzeScript(ta0, &bad_src.iface, 0, 16, &sink.iface) == E_INVALIDARG);

        TestSource wrap_src = { { &ts_vtbl }, 3, NULL, 0, 0, 0 };
        sink.script_len = 0;
        CHECK(IDWriteTextAnalyzer_AnalyzeScript(ta0, &wrap_src.iface, 0xFFFFFFF0u, 64, &sink.iface) == S_OK);
        CHECK(wrap_src.saw_zero_after_high == 0 && sink.script_len == 16);

        TestSource short_src = { { &ts_vtbl }, 0, L"abc", 3, 0, 0 };
        sink.script_len = 0;
        CHECK(IDWriteTextAnalyzer_AnalyzeScript(ta0, &short_src.iface, 0, 100, &sink.iface) == S_OK && sink.script_len == 3);

        /* 5b. feature_args_ok / hb_shape_run: huge ranges/featureCount & unprobed feature pointers */
        DWRITE_SCRIPT_ANALYSIS sa = { 25, DWRITE_SCRIPT_SHAPES_DEFAULT };
        UINT16 cl[8], gl[16];
        DWRITE_SHAPING_TEXT_PROPERTIES tp[8];
        DWRITE_SHAPING_GLYPH_PROPERTIES gp[16];
        UINT32 gn = 0;
        DWRITE_FONT_FEATURE ff1 = { DWRITE_FONT_FEATURE_TAG_KERNING, 1 };
        DWRITE_TYPOGRAPHIC_FEATURES tf_ok = { &ff1, 1 };
        const DWRITE_TYPOGRAPHIC_FEATURES *tf_ptr = &tf_ok;
        UINT32 flen = 3;

        /* Artificial feature-range/count caps removed in f92468e37; short/unreadable arrays fail probe with E_INVALIDARG */
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta0, L"abc", 3, face, FALSE, FALSE, &sa, L"en-us",
            NULL, &tf_ptr, &flen, 0x100000u, 16, cl, tp, gl, gp, &gn) == E_INVALIDARG);
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta0, L"abc", 3, face, FALSE, FALSE, &sa, L"en-us",
            NULL, (const DWRITE_TYPOGRAPHIC_FEATURES **)BAD_PTR, &flen, 1, 16, cl, tp, gl, gp, &gn) == E_INVALIDARG);
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta0, L"abc", 3, face, FALSE, FALSE, &sa, L"en-us",
            NULL, &tf_ptr, (const UINT32 *)BAD_PTR, 1, 16, cl, tp, gl, gp, &gn) == E_INVALIDARG);

        const DWRITE_TYPOGRAPHIC_FEATURES *bad_elem = (const DWRITE_TYPOGRAPHIC_FEATURES *)BAD_PTR;
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta0, L"abc", 3, face, FALSE, FALSE, &sa, L"en-us",
            NULL, &bad_elem, &flen, 1, 16, cl, tp, gl, gp, &gn) == E_INVALIDARG);

        DWRITE_TYPOGRAPHIC_FEATURES tf_huge = { &ff1, 0x100000u };
        const DWRITE_TYPOGRAPHIC_FEATURES *tf_huge_p = &tf_huge;
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta0, L"abc", 3, face, FALSE, FALSE, &sa, L"en-us",
            NULL, &tf_huge_p, &flen, 1, 16, cl, tp, gl, gp, &gn) == E_INVALIDARG);

        DWRITE_TYPOGRAPHIC_FEATURES tf_bad_arr = { (DWRITE_FONT_FEATURE *)BAD_PTR, 1 };
        const DWRITE_TYPOGRAPHIC_FEATURES *tf_bad_arr_p = &tf_bad_arr;
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta0, L"abc", 3, face, FALSE, FALSE, &sa, L"en-us",
            NULL, &tf_bad_arr_p, &flen, 1, 16, cl, tp, gl, gp, &gn) == E_INVALIDARG);

        /* Valid feature still succeeds */
        CHECK(IDWriteTextAnalyzer_GetGlyphs(ta0, L"abc", 3, face, FALSE, FALSE, &sa, L"en-us",
            NULL, &tf_ptr, &flen, 1, 16, cl, tp, gl, gp, &gn) == S_OK && gn == 3);

        /* 5c. FallbackBuilder::AddMapping: huge family_count & unprobed arrays/strings */
        IDWriteFontFallbackBuilder *fb = NULL;
        CHECK(IDWriteFactory2_CreateFontFallbackBuilder(f2, &fb) == S_OK && fb);
        if (fb) {
            DWRITE_UNICODE_RANGE rng = { 0x0020, 0x007E };
            const WCHAR *fam_ok = L"Arial";
            const WCHAR *fam_bad = (const WCHAR *)BAD_PTR;
            /* Artificial MAX_FAMILIES cap removed in f92468e37 -> unreadable family array returns E_INVALIDARG;
             * Unicode codepoint ceiling (MAX_RANGES = 0x110000) still returns E_OUTOFMEMORY */
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 1, &fam_ok, 0x100000u, NULL, NULL, NULL, 1.0f) == E_INVALIDARG);
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 0x110001u, &fam_ok, 1, NULL, NULL, NULL, 1.0f) == E_OUTOFMEMORY);
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, (const DWRITE_UNICODE_RANGE *)BAD_PTR, 1, &fam_ok, 1, NULL, NULL, NULL, 1.0f) == E_INVALIDARG);
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 1, (const WCHAR **)BAD_PTR, 1, NULL, NULL, NULL, 1.0f) == E_INVALIDARG);
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 1, &fam_bad, 1, NULL, NULL, NULL, 1.0f) == E_INVALIDARG);
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 1, &fam_ok, 1, NULL, (const WCHAR *)BAD_PTR, NULL, 1.0f) == E_INVALIDARG);
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 1, &fam_ok, 1, NULL, NULL, (const WCHAR *)BAD_PTR, 1.0f) == E_INVALIDARG);
            CHECK(IDWriteFontFallbackBuilder_AddMapping(fb, &rng, 1, &fam_ok, 1, NULL, L"en-us", NULL, 1.0f) == S_OK);
            IDWriteFontFallback *built = NULL;
            CHECK(IDWriteFontFallbackBuilder_CreateFontFallback(fb, &built) == S_OK && built);
            if (built) IDWriteFontFallback_Release(built);
            IDWriteFontFallbackBuilder_Release(fb);
        }
    }

    IDWriteTextAnalyzer2_Release(ta2);
    IDWriteTextAnalyzer_Release(ta0);
    IDWriteFontFace_Release(face);
    IDWriteFontCollection_Release(coll);
    IDWriteFactory7_Release(f7);
    IDWriteFactory6_Release(f6);
    IDWriteFactory5_Release(f5);
    IDWriteFactory4_Release(f4);
    IDWriteFactory3_Release(f3);
    IDWriteFactory2_Release(f2);
    IDWriteFactory1_Release(f1);
    IDWriteFactory_Release(f0);

    if (fails) { printf("TEST_H9_W2C_DWRITE_1440 FAILED (%d)\n", fails); return 1; }
    printf("TEST_H9_W2C_DWRITE_1440 OK\n");
    return 0;
}
