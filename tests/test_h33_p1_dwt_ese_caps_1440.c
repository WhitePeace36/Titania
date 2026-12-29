/*
 * Regression test for Bug Hunt 33 P1/P2 Wave 6:
 *   1. H33-PERF-05  (src/dwrite_text.cpp): TLS hb_buffer/UBiDi/GlyphsState/PlaceState reuse,
 *      ASCII/LTR AnalyzeBidi fast path, re-entrancy & multi-thread exit cleanup.
 *   2. H33-CONT-09 + H33-SC-06 (src/esent.cpp): concurrent read-only cursors + off-g_ese_lock
 *      serialize_database() across instances + g_db_io_map cleanup on detach/term/failed attach.
 *   3. H33-SC-06    (src/wldap32.cpp): bounded ldap_err2stringW cache keyed by static literal.
 *   4. H33-CONT-12  (src/winsqlite3.cpp): sharded rwlock + atomic fast-skip for SQLite callbacks.
 *   5. H33-SC-09    (src/msdmo.cpp, src/mssign32.cpp, src/msls31.cpp, src/ansi_compat.cpp)
 *      + H33-UNIFY-05 (src/ansi_compat.cpp): uncapped sizes/counts + fd_io.h write path.
 */
#define COBJMACROS
#include <windows.h>
#include <dwrite.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ================================================================== 1. DWrite (H33-PERF-05) */

typedef struct {
    IDWriteTextAnalysisSourceVtbl *lpVtbl;
    const WCHAR *text;
    UINT32 len;
    DWRITE_READING_DIRECTION dir;
} TestTextSrc;

typedef struct {
    IDWriteTextAnalysisSinkVtbl *lpVtbl;
    IDWriteTextAnalyzer *reenter_an;
    int reentered;
    int count;
    UINT32 pos[32], len[32];
    UINT8 expl[32], res[32];
} TestTextSink;

static HRESULT STDMETHODCALLTYPE src_qi(IDWriteTextAnalysisSource *me, REFIID riid, void **out)
{
    (void)riid;
    *out = me;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE src_addref(IDWriteTextAnalysisSource *me) { (void)me; return 1; }
static ULONG STDMETHODCALLTYPE src_release(IDWriteTextAnalysisSource *me) { (void)me; return 1; }
static HRESULT STDMETHODCALLTYPE src_get_text(IDWriteTextAnalysisSource *me, UINT32 pos, const WCHAR **p, UINT32 *n)
{
    TestTextSrc *s = (TestTextSrc *)me;
    if (pos >= s->len) { *p = NULL; *n = 0; return S_OK; }
    *p = s->text + pos;
    *n = s->len - pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_get_text_before(IDWriteTextAnalysisSource *me, UINT32 pos, const WCHAR **p, UINT32 *n)
{
    TestTextSrc *s = (TestTextSrc *)me;
    if (pos == 0 || pos > s->len) { *p = NULL; *n = 0; return S_OK; }
    *p = s->text;
    *n = pos;
    return S_OK;
}
static DWRITE_READING_DIRECTION STDMETHODCALLTYPE src_get_dir(IDWriteTextAnalysisSource *me)
{
    return ((TestTextSrc *)me)->dir;
}
static HRESULT STDMETHODCALLTYPE src_get_locale(IDWriteTextAnalysisSource *me, UINT32 pos, UINT32 *n, const WCHAR **loc)
{
    TestTextSrc *s = (TestTextSrc *)me;
    *n = pos < s->len ? s->len - pos : 0;
    *loc = L"en-US";
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_get_numsub(IDWriteTextAnalysisSource *me, UINT32 pos, UINT32 *n, IDWriteNumberSubstitution **sub)
{
    TestTextSrc *s = (TestTextSrc *)me;
    *n = pos < s->len ? s->len - pos : 0;
    *sub = NULL;
    return S_OK;
}

static IDWriteTextAnalysisSourceVtbl g_src_vtbl = {
    src_qi, src_addref, src_release,
    src_get_text, src_get_text_before, src_get_dir, src_get_locale, src_get_numsub
};

static HRESULT STDMETHODCALLTYPE sink_qi(IDWriteTextAnalysisSink *me, REFIID riid, void **out)
{
    (void)riid;
    *out = me;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE sink_addref(IDWriteTextAnalysisSink *me) { (void)me; return 1; }
static ULONG STDMETHODCALLTYPE sink_release(IDWriteTextAnalysisSink *me) { (void)me; return 1; }
static HRESULT STDMETHODCALLTYPE sink_set_script(IDWriteTextAnalysisSink *me, UINT32 pos, UINT32 len, const DWRITE_SCRIPT_ANALYSIS *sa)
{
    (void)me; (void)pos; (void)len; (void)sa;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sink_set_lb(IDWriteTextAnalysisSink *me, UINT32 pos, UINT32 len, const DWRITE_LINE_BREAKPOINT *bp)
{
    (void)me; (void)pos; (void)len; (void)bp;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sink_set_bidi(IDWriteTextAnalysisSink *me, UINT32 pos, UINT32 len, UINT8 expl, UINT8 res)
{
    TestTextSink *sk = (TestTextSink *)me;
    if (sk->count < 32) {
        sk->pos[sk->count] = pos;
        sk->len[sk->count] = len;
        sk->expl[sk->count] = expl;
        sk->res[sk->count] = res;
    }
    sk->count++;
    if (sk->reenter_an && !sk->reentered) {
        sk->reentered = 1;
        TestTextSrc inner_src = { &g_src_vtbl, L"\x05D0\x05D1 abc", 6, DWRITE_READING_DIRECTION_LEFT_TO_RIGHT };
        TestTextSink inner_sink;
        memset(&inner_sink, 0, sizeof(inner_sink));
        inner_sink.lpVtbl = sk->lpVtbl;
        HRESULT hr = IDWriteTextAnalyzer_AnalyzeBidi(sk->reenter_an, (IDWriteTextAnalysisSource *)&inner_src,
                                                     0, inner_src.len, (IDWriteTextAnalysisSink *)&inner_sink);
        if (FAILED(hr) || inner_sink.count < 2 || inner_sink.res[0] != 1)
            InterlockedIncrement(&g_fails);
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sink_set_numsub(IDWriteTextAnalysisSink *me, UINT32 pos, UINT32 len, IDWriteNumberSubstitution *sub)
{
    (void)me; (void)pos; (void)len; (void)sub;
    return S_OK;
}

static IDWriteTextAnalysisSinkVtbl g_sink_vtbl = {
    sink_qi, sink_addref, sink_release,
    sink_set_script, sink_set_lb, sink_set_bidi, sink_set_numsub
};

typedef struct {
    IDWriteTextAnalyzer *an;
    IDWriteFontFace *face;
    int tid;
} DwriteWorkerCtx;

static DWORD WINAPI dwrite_worker(void *arg)
{
    DwriteWorkerCtx *ctx = (DwriteWorkerCtx *)arg;
    static const WCHAR *runs[4] = {
        L"Hello DirectWrite 12345",
        L"AVAVA Kerning WA To",
        L"Mixed \x05D0\x05D1\x05D2 text 42",
        L"Repeated TLS buffer reuse check"
    };
    WCHAR long_ltr[400];
    WCHAR long_rtl[400];
    for (int i = 0; i < 399; i++) {
        long_ltr[i] = (WCHAR)('A' + (i % 26));
        long_rtl[i] = (i & 1) ? (WCHAR)0x05D0 : (WCHAR)('a' + (i % 26));
    }
    long_ltr[399] = 0;
    long_rtl[399] = 0;

    for (int iter = 0; iter < 60; iter++) {
        /* 1. Pure ASCII/LTR fast path (<= 256) */
        TestTextSrc src = { &g_src_vtbl, runs[0], (UINT32)wcslen(runs[0]), DWRITE_READING_DIRECTION_LEFT_TO_RIGHT };
        TestTextSink sk;
        memset(&sk, 0, sizeof(sk));
        sk.lpVtbl = &g_sink_vtbl;
        HRESULT hr = IDWriteTextAnalyzer_AnalyzeBidi(ctx->an, (IDWriteTextAnalysisSource *)&src, 0, src.len, (IDWriteTextAnalysisSink *)&sk);
        CHECK(hr == S_OK && sk.count == 1 && sk.pos[0] == 0 && sk.len[0] == src.len && sk.expl[0] == 0 && sk.res[0] == 0,
              "DWrite AnalyzeBidi pure ASCII LTR fast path");

        /* 2. RTL paragraph direction on ASCII text (must NOT take LTR fast path: Latin resolves to 2) */
        src.dir = DWRITE_READING_DIRECTION_RIGHT_TO_LEFT;
        memset(&sk, 0, sizeof(sk));
        sk.lpVtbl = &g_sink_vtbl;
        hr = IDWriteTextAnalyzer_AnalyzeBidi(ctx->an, (IDWriteTextAnalysisSource *)&src, 0, src.len, (IDWriteTextAnalysisSink *)&sk);
        CHECK(hr == S_OK && sk.count >= 1 && sk.expl[0] == 1 && sk.res[0] == 2,
              "DWrite AnalyzeBidi RTL paragraph on Latin");

        /* 3. Mixed Hebrew + re-entrancy on first iteration */
        src.text = runs[2];
        src.len = (UINT32)wcslen(runs[2]);
        src.dir = DWRITE_READING_DIRECTION_LEFT_TO_RIGHT;
        memset(&sk, 0, sizeof(sk));
        sk.lpVtbl = &g_sink_vtbl;
        if (iter == 0) sk.reenter_an = ctx->an;
        hr = IDWriteTextAnalyzer_AnalyzeBidi(ctx->an, (IDWriteTextAnalysisSource *)&src, 0, src.len, (IDWriteTextAnalysisSink *)&sk);
        CHECK(hr == S_OK && sk.count >= 3 && sk.res[0] == 0 && sk.res[1] == 1 && sk.res[2] == 0,
              "DWrite AnalyzeBidi mixed Hebrew + re-entrancy");

        /* 4. Long (>256) LTR & mixed RTL */
        if ((iter & 7) == 0) {
            src.text = long_ltr; src.len = 399; src.dir = DWRITE_READING_DIRECTION_LEFT_TO_RIGHT;
            memset(&sk, 0, sizeof(sk)); sk.lpVtbl = &g_sink_vtbl;
            hr = IDWriteTextAnalyzer_AnalyzeBidi(ctx->an, (IDWriteTextAnalysisSource *)&src, 0, src.len, (IDWriteTextAnalysisSink *)&sk);
            CHECK(hr == S_OK && sk.count == 1 && sk.len[0] == 399 && sk.res[0] == 0, "DWrite AnalyzeBidi >256 LTR");

            src.text = long_rtl; src.len = 399; src.dir = DWRITE_READING_DIRECTION_LEFT_TO_RIGHT;
            memset(&sk, 0, sizeof(sk)); sk.lpVtbl = &g_sink_vtbl;
            hr = IDWriteTextAnalyzer_AnalyzeBidi(ctx->an, (IDWriteTextAnalysisSource *)&src, 0, src.len, (IDWriteTextAnalysisSink *)&sk);
            CHECK(hr == S_OK && sk.count >= 2, "DWrite AnalyzeBidi >256 mixed RTL");
        }

        /* 5. GetGlyphs + GetGlyphPlacements + GetGdiCompatibleGlyphPlacements */
        if (ctx->face) {
            const WCHAR *txt = runs[(ctx->tid + iter) & 3];
            UINT32 tlen = (UINT32)wcslen(txt);
            UINT16 clusters[64], glyphs[96];
            DWRITE_SHAPING_TEXT_PROPERTIES tprops[64];
            DWRITE_SHAPING_GLYPH_PROPERTIES gprops[96];
            FLOAT adv[96], gdi_adv[96];
            DWRITE_GLYPH_OFFSET off[96], gdi_off[96];
            DWRITE_SCRIPT_ANALYSIS sa = { 25 /* USCRIPT_LATIN */, DWRITE_SCRIPT_SHAPES_DEFAULT };
            UINT32 gcnt = 0;
            hr = IDWriteTextAnalyzer_GetGlyphs(ctx->an, txt, tlen, ctx->face, FALSE, FALSE, &sa, L"en-US", NULL,
                                               NULL, NULL, 0, 96, clusters, tprops, glyphs, gprops, &gcnt);
            CHECK(hr == S_OK && gcnt > 0 && gcnt <= 96, "DWrite GetGlyphs TLS reuse");
            if (hr == S_OK && gcnt > 0) {
                hr = IDWriteTextAnalyzer_GetGlyphPlacements(ctx->an, txt, clusters, tprops, tlen, glyphs, gprops, gcnt,
                                                            ctx->face, 16.0f, FALSE, FALSE, &sa, L"en-US", NULL, NULL, 0, adv, off);
                CHECK(hr == S_OK, "DWrite GetGlyphPlacements TLS reuse");
                hr = IDWriteTextAnalyzer_GetGdiCompatibleGlyphPlacements(ctx->an, txt, clusters, tprops, tlen, glyphs, gprops, gcnt,
                                                                         ctx->face, 16.0f, 1.0f, NULL, FALSE, FALSE, FALSE, &sa,
                                                                         L"en-US", NULL, NULL, 0, gdi_adv, gdi_off);
                CHECK(hr == S_OK, "DWrite GetGdiCompatibleGlyphPlacements TLS reuse");
            }
        }
    }
    return 0;
}

static void test_dwrite(void)
{
    typedef HRESULT (WINAPI *pDWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    HMODULE h = LoadLibraryA("dwrite.dll");
    CHECK(h != NULL, "LoadLibrary(dwrite.dll)");
    if (!h) return;
    pDWriteCreateFactory fn = (pDWriteCreateFactory)(void *)GetProcAddress(h, "DWriteCreateFactory");
    CHECK(fn != NULL, "GetProcAddress(DWriteCreateFactory)");
    if (!fn) return;

    static const GUID iid_factory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
    IDWriteFactory *fac = NULL;
    HRESULT hr = fn(DWRITE_FACTORY_TYPE_SHARED, &iid_factory, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory");
    if (!fac) return;

    IDWriteTextAnalyzer *an = NULL;
    hr = IDWriteFactory_CreateTextAnalyzer(fac, &an);
    CHECK(hr == S_OK && an != NULL, "CreateTextAnalyzer");

    IDWriteFontFace *face = NULL;
    IDWriteFontCollection *fc = NULL;
    if (SUCCEEDED(IDWriteFactory_GetSystemFontCollection(fac, &fc, FALSE)) && fc) {
        UINT32 fam_cnt = IDWriteFontCollection_GetFontFamilyCount(fc);
        if (fam_cnt > 0) {
            IDWriteFontFamily *fam = NULL;
            if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(fc, 0, &fam)) && fam) {
                IDWriteFont *font = NULL;
                if (SUCCEEDED(IDWriteFontFamily_GetFont(fam, 0, &font)) && font) {
                    IDWriteFont_CreateFontFace(font, &face);
                    IDWriteFont_Release(font);
                }
                IDWriteFontFamily_Release(fam);
            }
        }
        IDWriteFontCollection_Release(fc);
    }

    if (an) {
        HANDLE th[4];
        DwriteWorkerCtx ctx[4];
        for (int i = 0; i < 4; i++) {
            ctx[i].an = an;
            ctx[i].face = face;
            ctx[i].tid = i;
            th[i] = CreateThread(NULL, 0, dwrite_worker, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread dwrite_worker");
        }
        WaitForMultipleObjects(4, th, TRUE, 30000);
        for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
        IDWriteTextAnalyzer_Release(an);
    }
    if (face) IDWriteFontFace_Release(face);
    IDWriteFactory_Release(fac);
}

/* ================================================================== 2. ESENT (H33-CONT-09 + H33-SC-06) */

typedef ULONG_PTR JET_INSTANCE_;
typedef ULONG_PTR JET_SESID_;
typedef ULONG_PTR JET_TABLEID_;
typedef ULONG JET_DBID_;
typedef ULONG JET_COLUMNID_;
typedef LONG JET_ERR_;

typedef struct {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    WORD wCountry;
    WORD langid;
    WORD cp;
    WORD wCollate;
    ULONG cbMax;
    ULONG grbit;
} JET_COLUMNDEF_T;

typedef struct {
    ULONG cbStruct;
    ULONG centriesLT;
    ULONG centriesInRange;
    ULONG centriesTotal;
} JET_RECPOS_T;

typedef struct {
    JET_ERR_ (WINAPI *JetCreateInstanceW)(JET_INSTANCE_ *, const WCHAR *);
    JET_ERR_ (WINAPI *JetInit)(JET_INSTANCE_ *);
    JET_ERR_ (WINAPI *JetTerm)(JET_INSTANCE_);
    JET_ERR_ (WINAPI *JetBeginSessionW)(JET_INSTANCE_, JET_SESID_ *, const WCHAR *, const WCHAR *);
    JET_ERR_ (WINAPI *JetEndSession)(JET_SESID_, ULONG);
    JET_ERR_ (WINAPI *JetCreateDatabaseW)(JET_SESID_, const WCHAR *, const WCHAR *, JET_DBID_ *, ULONG);
    JET_ERR_ (WINAPI *JetAttachDatabaseW)(JET_SESID_, const WCHAR *, ULONG);
    JET_ERR_ (WINAPI *JetDetachDatabaseW)(JET_SESID_, const WCHAR *);
    JET_ERR_ (WINAPI *JetOpenDatabaseW)(JET_SESID_, const WCHAR *, const WCHAR *, JET_DBID_ *, ULONG);
    JET_ERR_ (WINAPI *JetCloseDatabase)(JET_SESID_, JET_DBID_, ULONG);
    JET_ERR_ (WINAPI *JetCreateTableW)(JET_SESID_, JET_DBID_, const WCHAR *, ULONG, ULONG, JET_TABLEID_ *);
    JET_ERR_ (WINAPI *JetOpenTableW)(JET_SESID_, JET_DBID_, const WCHAR *, const void *, ULONG, ULONG, JET_TABLEID_ *);
    JET_ERR_ (WINAPI *JetCloseTable)(JET_SESID_, JET_TABLEID_);
    JET_ERR_ (WINAPI *JetAddColumnW)(JET_SESID_, JET_TABLEID_, const WCHAR *, const JET_COLUMNDEF_T *, const void *, ULONG, JET_COLUMNID_ *);
    JET_ERR_ (WINAPI *JetCreateIndexW)(JET_SESID_, JET_TABLEID_, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG);
    JET_ERR_ (WINAPI *JetBeginTransaction)(JET_SESID_);
    JET_ERR_ (WINAPI *JetCommitTransaction)(JET_SESID_, ULONG);
    JET_ERR_ (WINAPI *JetPrepareUpdate)(JET_SESID_, JET_TABLEID_, ULONG);
    JET_ERR_ (WINAPI *JetSetColumn)(JET_SESID_, JET_TABLEID_, JET_COLUMNID_, const void *, ULONG, ULONG, void *);
    JET_ERR_ (WINAPI *JetUpdate)(JET_SESID_, JET_TABLEID_, void *, ULONG, ULONG *);
    JET_ERR_ (WINAPI *JetMove)(JET_SESID_, JET_TABLEID_, LONG, ULONG);
    JET_ERR_ (WINAPI *JetRetrieveColumn)(JET_SESID_, JET_TABLEID_, JET_COLUMNID_, void *, ULONG, ULONG *, ULONG, void *);
    JET_ERR_ (WINAPI *JetMakeKey)(JET_SESID_, JET_TABLEID_, const void *, ULONG, ULONG);
    JET_ERR_ (WINAPI *JetSeek)(JET_SESID_, JET_TABLEID_, ULONG);
    JET_ERR_ (WINAPI *JetGetBookmark)(JET_SESID_, JET_TABLEID_, void *, ULONG, ULONG *);
    JET_ERR_ (WINAPI *JetGetRecordPosition)(JET_SESID_, JET_TABLEID_, JET_RECPOS_T *, ULONG);
    JET_ERR_ (WINAPI *JetIndexRecordCount)(JET_SESID_, JET_TABLEID_, ULONG *, ULONG);
} EseApi;

static EseApi g_ese;
static volatile LONG g_ese_stop = 0;

typedef struct {
    JET_INSTANCE_ inst;
    const WCHAR *db_path;
    JET_COLUMNID_ col_id;
    JET_COLUMNID_ col_val;
    int tid;
} EseReaderCtx;

static DWORD WINAPI ese_reader_thread(void *arg)
{
    EseReaderCtx *rc = (EseReaderCtx *)arg;
    JET_SESID_ ses = 0;
    JET_DBID_ db = 0;
    JET_TABLEID_ tbl = 0;
    if (g_ese.JetBeginSessionW(rc->inst, &ses, NULL, NULL) != 0) { InterlockedIncrement(&g_fails); return 0; }
    if (g_ese.JetOpenDatabaseW(ses, rc->db_path, NULL, &db, 0) != 0) { InterlockedIncrement(&g_fails); g_ese.JetEndSession(ses, 0); return 0; }
    if (g_ese.JetOpenTableW(ses, db, L"items", NULL, 0, 0, &tbl) != 0) { InterlockedIncrement(&g_fails); g_ese.JetCloseDatabase(ses, db, 0); g_ese.JetEndSession(ses, 0); return 0; }

    for (int round = 0; round < 30; round++) {
        LONG err = g_ese.JetMove(ses, tbl, (LONG)0x80000000u /* JET_MoveFirst */, 0);
        CHECK(err == 0, "ESENT concurrent reader JetMove(First)");
        int seen = 0;
        while (err == 0) {
            DWORD id = 0, val = 0, act = 0;
            CHECK(g_ese.JetRetrieveColumn(ses, tbl, rc->col_id, &id, sizeof(id), &act, 0, NULL) == 0 && act == 4,
                  "ESENT concurrent reader JetRetrieveColumn(id)");
            CHECK(g_ese.JetRetrieveColumn(ses, tbl, rc->col_val, &val, sizeof(val), &act, 0, NULL) == 0 && act == 4 && val == id * 10u,
                  "ESENT concurrent reader JetRetrieveColumn(val)");
            if (seen == 0) {
                BYTE bm[32]; ULONG bma = 0;
                JET_RECPOS_T rp = { sizeof(rp), 0, 0, 0 };
                ULONG cnt = 0;
                CHECK(g_ese.JetGetBookmark(ses, tbl, bm, sizeof(bm), &bma) == 0 && bma > 0, "ESENT reader JetGetBookmark");
                CHECK(g_ese.JetGetRecordPosition(ses, tbl, &rp, sizeof(rp)) == 0 && rp.centriesTotal >= 50, "ESENT reader JetGetRecordPosition");
                CHECK(g_ese.JetIndexRecordCount(ses, tbl, &cnt, 0) == 0 && cnt >= 50, "ESENT reader JetIndexRecordCount");
            }
            seen++;
            err = g_ese.JetMove(ses, tbl, 1, 0);
        }
        CHECK(seen >= 50, "ESENT concurrent reader scanned >=50 rows");
        DWORD key = (DWORD)((round + rc->tid * 7) % 50 + 1);
        CHECK(g_ese.JetMakeKey(ses, tbl, &key, sizeof(key), 1 /* JET_bitNewKey */) == 0, "ESENT reader JetMakeKey");
        CHECK(g_ese.JetSeek(ses, tbl, 1 /* JET_bitSeekEQ */) == 0, "ESENT reader JetSeek");
    }

    g_ese.JetCloseTable(ses, tbl);
    g_ese.JetCloseDatabase(ses, db, 0);
    g_ese.JetEndSession(ses, 0);
    return 0;
}

typedef struct {
    JET_INSTANCE_ inst;
    const WCHAR *db_path;
    JET_COLUMNID_ col_id;
    JET_COLUMNID_ col_val;
} EseWriterCtx;

static DWORD WINAPI ese_writer_thread(void *arg)
{
    EseWriterCtx *wc = (EseWriterCtx *)arg;
    JET_SESID_ ses = 0;
    JET_DBID_ db = 0;
    JET_TABLEID_ tbl = 0;
    if (g_ese.JetBeginSessionW(wc->inst, &ses, NULL, NULL) != 0) { InterlockedIncrement(&g_fails); return 0; }
    if (g_ese.JetOpenDatabaseW(ses, wc->db_path, NULL, &db, 0) != 0) { InterlockedIncrement(&g_fails); g_ese.JetEndSession(ses, 0); return 0; }
    if (g_ese.JetOpenTableW(ses, db, L"items", NULL, 0, 0, &tbl) != 0) { InterlockedIncrement(&g_fails); g_ese.JetCloseDatabase(ses, db, 0); g_ese.JetEndSession(ses, 0); return 0; }

    for (DWORD i = 51; i <= 75; i++) {
        CHECK(g_ese.JetBeginTransaction(ses) == 0, "ESENT writer JetBeginTransaction");
        CHECK(g_ese.JetPrepareUpdate(ses, tbl, 0 /* JET_prepInsert */) == 0, "ESENT writer JetPrepareUpdate");
        DWORD val = i * 10u;
        CHECK(g_ese.JetSetColumn(ses, tbl, wc->col_id, &i, sizeof(i), 0, NULL) == 0, "ESENT writer JetSetColumn id");
        CHECK(g_ese.JetSetColumn(ses, tbl, wc->col_val, &val, sizeof(val), 0, NULL) == 0, "ESENT writer JetSetColumn val");
        CHECK(g_ese.JetUpdate(ses, tbl, NULL, 0, NULL) == 0, "ESENT writer JetUpdate");
        CHECK(g_ese.JetCommitTransaction(ses, 0) == 0, "ESENT writer JetCommitTransaction");
    }

    g_ese.JetCloseTable(ses, tbl);
    g_ese.JetCloseDatabase(ses, db, 0);
    g_ese.JetEndSession(ses, 0);
    return 0;
}

static void test_esent(void)
{
    HMODULE h = LoadLibraryA("esent.dll");
    CHECK(h != NULL, "LoadLibrary(esent.dll)");
    if (!h) return;
#define LESE(x) g_ese.x = (void *)GetProcAddress(h, #x); CHECK(g_ese.x != NULL, "GetProcAddress(" #x ")")
    LESE(JetCreateInstanceW); LESE(JetInit); LESE(JetTerm);
    LESE(JetBeginSessionW); LESE(JetEndSession);
    LESE(JetCreateDatabaseW); LESE(JetAttachDatabaseW); LESE(JetDetachDatabaseW);
    LESE(JetOpenDatabaseW); LESE(JetCloseDatabase);
    LESE(JetCreateTableW); LESE(JetOpenTableW); LESE(JetCloseTable);
    LESE(JetAddColumnW); LESE(JetCreateIndexW);
    LESE(JetBeginTransaction); LESE(JetCommitTransaction);
    LESE(JetPrepareUpdate); LESE(JetSetColumn); LESE(JetUpdate);
    LESE(JetMove); LESE(JetRetrieveColumn);
    LESE(JetMakeKey); LESE(JetSeek);
    LESE(JetGetBookmark); LESE(JetGetRecordPosition); LESE(JetIndexRecordCount);
#undef LESE
    if (g_fails) return;

    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    WCHAR db1[MAX_PATH], db2[MAX_PATH];
    swprintf(db1, MAX_PATH, L"%s\\h33_ese_db1_%lu.edb", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(db2, MAX_PATH, L"%s\\h33_ese_db2_%lu.edb", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(db1);
    DeleteFileW(db2);

    JET_INSTANCE_ i1 = 0, i2 = 0;
    CHECK(g_ese.JetCreateInstanceW(&i1, L"h33_i1") == 0 && g_ese.JetInit(&i1) == 0, "ESENT init inst1");
    CHECK(g_ese.JetCreateInstanceW(&i2, L"h33_i2") == 0 && g_ese.JetInit(&i2) == 0, "ESENT init inst2");

    JET_SESID_ s1 = 0, s2 = 0;
    JET_DBID_ d1 = 0, d2 = 0;
    JET_TABLEID_ t1 = 0, t2 = 0;
    JET_COLUMNID_ c1_id = 0, c1_val = 0, c2_id = 0, c2_val = 0;
    JET_COLUMNDEF_T cd = { sizeof(cd), 0, 4 /* JET_coltypLong */, 0, 0, 0, 0, 4, 0 };
    static const WCHAR pk_key[] = L"+id\0";

    CHECK(g_ese.JetBeginSessionW(i1, &s1, NULL, NULL) == 0, "ESENT s1");
    CHECK(g_ese.JetCreateDatabaseW(s1, db1, NULL, &d1, 0x200 /* Overwrite */) == 0, "ESENT create db1");
    CHECK(g_ese.JetCreateTableW(s1, d1, L"items", 16, 100, &t1) == 0, "ESENT create tbl1");
    CHECK(g_ese.JetAddColumnW(s1, t1, L"id", &cd, NULL, 0, &c1_id) == 0, "ESENT add col id1");
    CHECK(g_ese.JetAddColumnW(s1, t1, L"val", &cd, NULL, 0, &c1_val) == 0, "ESENT add col val1");
    CHECK(g_ese.JetCreateIndexW(s1, t1, L"pk", 1 /* Primary */, pk_key, sizeof(pk_key), 100) == 0, "ESENT create idx1");
    CHECK(g_ese.JetBeginTransaction(s1) == 0, "ESENT seed tx1");
    for (DWORD k = 1; k <= 50; k++) {
        DWORD v = k * 10u;
        g_ese.JetPrepareUpdate(s1, t1, 0);
        g_ese.JetSetColumn(s1, t1, c1_id, &k, 4, 0, NULL);
        g_ese.JetSetColumn(s1, t1, c1_val, &v, 4, 0, NULL);
        g_ese.JetUpdate(s1, t1, NULL, 0, NULL);
    }
    CHECK(g_ese.JetCommitTransaction(s1, 0) == 0, "ESENT commit seed1");
    g_ese.JetCloseTable(s1, t1);
    g_ese.JetCloseDatabase(s1, d1, 0);
    g_ese.JetEndSession(s1, 0);

    CHECK(g_ese.JetBeginSessionW(i2, &s2, NULL, NULL) == 0, "ESENT s2");
    CHECK(g_ese.JetCreateDatabaseW(s2, db2, NULL, &d2, 0x200) == 0, "ESENT create db2");
    CHECK(g_ese.JetCreateTableW(s2, d2, L"items", 16, 100, &t2) == 0, "ESENT create tbl2");
    CHECK(g_ese.JetAddColumnW(s2, t2, L"id", &cd, NULL, 0, &c2_id) == 0, "ESENT add col id2");
    CHECK(g_ese.JetAddColumnW(s2, t2, L"val", &cd, NULL, 0, &c2_val) == 0, "ESENT add col val2");
    g_ese.JetCloseTable(s2, t2);
    g_ese.JetCloseDatabase(s2, d2, 0);
    g_ese.JetEndSession(s2, 0);

    /* Concurrent readers on inst1 + concurrent writers on inst1 and inst2 */
    HANDLE th[6];
    EseReaderCtx rctx[4];
    EseWriterCtx wctx1 = { i1, db1, c1_id, c1_val };
    EseWriterCtx wctx2 = { i2, db2, c2_id, c2_val };
    for (int i = 0; i < 4; i++) {
        rctx[i].inst = i1; rctx[i].db_path = db1;
        rctx[i].col_id = c1_id; rctx[i].col_val = c1_val; rctx[i].tid = i;
        th[i] = CreateThread(NULL, 0, ese_reader_thread, &rctx[i], 0, NULL);
    }
    th[4] = CreateThread(NULL, 0, ese_writer_thread, &wctx1, 0, NULL);
    th[5] = CreateThread(NULL, 0, ese_writer_thread, &wctx2, 0, NULL);
    WaitForMultipleObjects(6, th, TRUE, 30000);
    for (int i = 0; i < 6; i++) if (th[i]) CloseHandle(th[i]);

    CHECK(g_ese.JetTerm(i1) == 0, "ESENT JetTerm(i1)");
    CHECK(g_ese.JetTerm(i2) == 0, "ESENT JetTerm(i2)");
    DeleteFileW(db1);
    DeleteFileW(db2);

    /* Churn distinct DB paths through create/detach/reattach/term to exercise g_db_io_map pruning */
    JET_INSTANCE_ i3 = 0;
    CHECK(g_ese.JetCreateInstanceW(&i3, L"h33_i3") == 0 && g_ese.JetInit(&i3) == 0, "ESENT init inst3");
    JET_SESID_ s3 = 0;
    CHECK(g_ese.JetBeginSessionW(i3, &s3, NULL, NULL) == 0, "ESENT s3");
    for (int k = 0; k < 20; k++) {
        WCHAR p[MAX_PATH];
        JET_DBID_ d = 0;
        swprintf(p, MAX_PATH, L"%s\\h33_ese_churn_%lu_%d.edb", tmp_dir, (unsigned long)GetCurrentProcessId(), k);
        DeleteFileW(p);
        CHECK(g_ese.JetCreateDatabaseW(s3, p, NULL, &d, 0x200) == 0, "ESENT churn create");
        CHECK(g_ese.JetCloseDatabase(s3, d, 0) == 0, "ESENT churn close");
        CHECK(g_ese.JetDetachDatabaseW(s3, p) == 0, "ESENT churn detach");
        CHECK(g_ese.JetAttachDatabaseW(s3, p, 0) == 0, "ESENT churn reattach");
        CHECK(g_ese.JetDetachDatabaseW(s3, p) == 0, "ESENT churn detach2");
        DeleteFileW(p);
    }
    /* Failed attach on nonexistent path should prune too */
    WCHAR missing[MAX_PATH];
    swprintf(missing, MAX_PATH, L"%s\\h33_ese_nonexistent_%lu.edb", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(g_ese.JetAttachDatabaseW(s3, missing, 0) < 0, "ESENT missing attach fails cleanly");
    g_ese.JetEndSession(s3, 0);
    CHECK(g_ese.JetTerm(i3) == 0, "ESENT JetTerm(i3)");
    (void)g_ese_stop;
}

/* ================================================================== 3. wldap32 (H33-SC-06) */

static void test_wldap32(void)
{
    typedef char *(__cdecl *pErrA)(ULONG);
    typedef WCHAR *(__cdecl *pErrW)(ULONG);
    HMODULE h = LoadLibraryA("wldap32.dll");
    CHECK(h != NULL, "LoadLibrary(wldap32.dll)");
    if (!h) return;
    pErrA fA = (pErrA)(void *)GetProcAddress(h, "ldap_err2stringA");
    pErrW fW = (pErrW)(void *)GetProcAddress(h, "ldap_err2stringW");
    CHECK(fA != NULL && fW != NULL, "GetProcAddress(ldap_err2stringA/W)");
    if (!fA || !fW) return;

    WCHAR *ok1 = fW(0);
    WCHAR *ok2 = fW(0);
    CHECK(ok1 != NULL && ok1 == ok2 && wcscmp(ok1, L"Success") == 0, "ldap_err2stringW(0) stable");

    WCHAR *unk0 = fW(0x10000u);
    CHECK(unk0 != NULL && wcscmp(unk0, L"Unknown Error") == 0, "ldap_err2stringW(unknown) text");
    int same_ptr = 1;
    for (ULONG i = 1; i <= 2000; i++) {
        WCHAR *u = fW(0x10000u + i);
        if (u != unk0) { same_ptr = 0; break; }
    }
    CHECK(same_ptr, "ldap_err2stringW reuses single static-keyed entry across 2000 unknown codes");
}

/* ================================================================== 4. winsqlite3 (H33-CONT-12) */

typedef void sqlite3_t;
typedef struct {
    int (WINAPI *open)(const char *, sqlite3_t **);
    int (WINAPI *close)(sqlite3_t *);
    int (WINAPI *close_v2)(sqlite3_t *);
    int (WINAPI *exec)(sqlite3_t *, const char *, void *, void *, char **);
    void (WINAPI *free)(void *);
    void *(WINAPI *update_hook)(sqlite3_t *, void (WINAPI *)(void *, int, const char *, const char *, int64_t), void *);
    void *(WINAPI *commit_hook)(sqlite3_t *, int (WINAPI *)(void *), void *);
    int (WINAPI *trace_v2)(sqlite3_t *, unsigned, int (WINAPI *)(unsigned, void *, void *, void *), void *);
    void (WINAPI *progress_handler)(sqlite3_t *, int, int (WINAPI *)(void *), void *);
} SqApi;

static SqApi g_sq;

typedef struct {
    int tid;
    LONG updates;
    LONG commits;
    LONG traces;
    LONG progresses;
} SqWorkerCtx;

static void WINAPI sq_on_update(void *arg, int op, const char *db, const char *tbl, int64_t rowid)
{
    SqWorkerCtx *c = (SqWorkerCtx *)arg;
    (void)op; (void)db; (void)tbl; (void)rowid;
    c->updates++;
}
static int WINAPI sq_on_commit(void *arg)
{
    SqWorkerCtx *c = (SqWorkerCtx *)arg;
    c->commits++;
    return 0;
}
static int WINAPI sq_on_trace(unsigned mask, void *arg, void *p, void *x)
{
    SqWorkerCtx *c = (SqWorkerCtx *)arg;
    (void)mask; (void)p; (void)x;
    c->traces++;
    return 0;
}
static int WINAPI sq_on_progress(void *arg)
{
    SqWorkerCtx *c = (SqWorkerCtx *)arg;
    c->progresses++;
    return 0;
}

static DWORD WINAPI sq_worker(void *arg)
{
    SqWorkerCtx *c = (SqWorkerCtx *)arg;
    sqlite3_t *db = NULL;
    CHECK(g_sq.open(":memory:", &db) == 0 && db != NULL, "sqlite3_open(:memory:)");
    if (!db) return 0;
    g_sq.update_hook(db, sq_on_update, c);
    g_sq.commit_hook(db, sq_on_commit, c);
    g_sq.trace_v2(db, 1 /* SQLITE_TRACE_STMT */, sq_on_trace, c);
    g_sq.progress_handler(db, 10, sq_on_progress, c);

    CHECK(g_sq.exec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);", NULL, NULL, NULL) == 0, "sqlite create table");
    for (int i = 0; i < 100; i++) {
        char sql[64];
        snprintf(sql, sizeof(sql), "INSERT INTO t VALUES(%d, 'row');", i + 1);
        CHECK(g_sq.exec(db, sql, NULL, NULL, NULL) == 0, "sqlite insert");
    }
    CHECK(c->updates == 100, "sqlite update_hook fired 100 times");
    CHECK(c->commits >= 100, "sqlite commit_hook fired >=100 times");
    CHECK(c->traces >= 100, "sqlite trace_v2 fired >=100 times");
    CHECK(c->progresses > 0, "sqlite progress_handler fired");
    if (c->tid & 1) CHECK(g_sq.close_v2(db) == 0, "sqlite3_close_v2");
    else CHECK(g_sq.close(db) == 0, "sqlite3_close");
    return 0;
}

static void test_winsqlite3(void)
{
    HMODULE h = LoadLibraryA("winsqlite3.dll");
    CHECK(h != NULL, "LoadLibrary(winsqlite3.dll)");
    if (!h) return;
    g_sq.open = (void *)GetProcAddress(h, "sqlite3_open");
    g_sq.close = (void *)GetProcAddress(h, "sqlite3_close");
    g_sq.close_v2 = (void *)GetProcAddress(h, "sqlite3_close_v2");
    g_sq.exec = (void *)GetProcAddress(h, "sqlite3_exec");
    g_sq.free = (void *)GetProcAddress(h, "sqlite3_free");
    g_sq.update_hook = (void *)GetProcAddress(h, "sqlite3_update_hook");
    g_sq.commit_hook = (void *)GetProcAddress(h, "sqlite3_commit_hook");
    g_sq.trace_v2 = (void *)GetProcAddress(h, "sqlite3_trace_v2");
    g_sq.progress_handler = (void *)GetProcAddress(h, "sqlite3_progress_handler");
    CHECK(g_sq.open && g_sq.close && g_sq.close_v2 && g_sq.exec && g_sq.update_hook &&
          g_sq.commit_hook && g_sq.trace_v2 && g_sq.progress_handler, "winsqlite3 exports");
    if (!g_sq.open || !g_sq.close || !g_sq.close_v2 || !g_sq.exec) return;

    /* Fast-skip path: open & close with 0 hooks registered */
    sqlite3_t *plain = NULL;
    CHECK(g_sq.open(":memory:", &plain) == 0 && plain != NULL, "sqlite3_open plain");
    if (plain) CHECK(g_sq.close_v2(plain) == 0, "sqlite3_close_v2 plain fast-skip");

    HANDLE th[4];
    SqWorkerCtx ctx[4];
    memset(ctx, 0, sizeof(ctx));
    for (int i = 0; i < 4; i++) {
        ctx[i].tid = i;
        th[i] = CreateThread(NULL, 0, sq_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread sq_worker");
    }
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
}

/* ================================================================== 5. msdmo (H33-SC-09) */

static void test_msdmo(void)
{
    typedef HRESULT (WINAPI *pDMORegister)(LPCWSTR, const GUID *, const GUID *, DWORD, DWORD, const void *, DWORD, const void *);
    typedef HRESULT (WINAPI *pDMOUnregister)(const GUID *, const GUID *);
    typedef HRESULT (WINAPI *pDMOGetName)(const GUID *, WCHAR *);
    HMODULE h = LoadLibraryA("msdmo.dll");
    CHECK(h != NULL, "LoadLibrary(msdmo.dll)");
    if (!h) return;
    pDMORegister fReg = (pDMORegister)(void *)GetProcAddress(h, "DMORegister");
    pDMOUnregister fUnreg = (pDMOUnregister)(void *)GetProcAddress(h, "DMOUnregister");
    pDMOGetName fGetName = (pDMOGetName)(void *)GetProcAddress(h, "DMOGetName");
    CHECK(fReg && fUnreg && fGetName, "msdmo exports");
    if (!fReg || !fUnreg || !fGetName) return;

    static const GUID clsid = { 0x14403301, 0x1234, 0x5678, { 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44 } };
    static const GUID cat   = { 0x14403302, 0x1234, 0x5678, { 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x55 } };
    const size_t nchars = 70000; /* > old MAX_NAME_CHARS (65536) */
    WCHAR *long_name = (WCHAR *)malloc((nchars + 1) * sizeof(WCHAR));
    CHECK(long_name != NULL, "alloc long DMO name");
    if (!long_name) return;
    for (size_t i = 0; i < nchars; i++) long_name[i] = (WCHAR)('A' + (i % 26));
    long_name[nchars] = 0;

    HRESULT hr = fReg(long_name, &clsid, &cat, 0, 0, NULL, 0, NULL);
    CHECK(hr == S_OK, "DMORegister accepts >65536-char name");
    WCHAR got[80];
    memset(got, 0, sizeof(got));
    hr = fGetName(&clsid, got);
    CHECK(hr == S_OK && got[0] == L'A' && got[1] == L'B' && got[2] == L'C', "DMOGetName after uncapped DMORegister");
    CHECK(fUnreg(&clsid, &cat) == S_OK, "DMOUnregister cleanup");
    free(long_name);
}

/* ================================================================== 6. mssign32 (H33-SC-09) */

static void test_mssign32(void)
{
    typedef BOOL (WINAPI *pPvkLoadMem)(HCRYPTPROV, BYTE *, DWORD, HWND, const WCHAR *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *pAddTsEx)(DWORD, void *, BYTE *, DWORD, void *, void **);
    HMODULE h = LoadLibraryA("mssign32.dll");
    CHECK(h != NULL, "LoadLibrary(mssign32.dll)");
    if (!h) return;
    pPvkLoadMem fLoad = (pPvkLoadMem)(void *)GetProcAddress(h, "PvkPrivateKeyLoadFromMemory");
    pAddTsEx fAddTs = (pAddTsEx)(void *)GetProcAddress(h, "SignerAddTimeStampResponseEx");
    CHECK(fLoad && fAddTs, "mssign32 exports");
    if (!fLoad || !fAddTs) return;

    HCRYPTPROV prov = 0;
    CHECK(CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "CryptAcquireContextW");
    if (prov) {
        /* 2.5 MiB buffer (> old MAX_PVK_BYTES_ 2 MiB) with cbsalt = 2048 (> old MAX_PVK_SALT_ 1024) */
        const DWORD sz = 2621440u;
        BYTE *buf = (BYTE *)calloc(1, sz);
        CHECK(buf != NULL, "alloc 2.5 MiB PVK buffer");
        if (buf) {
            DWORD magic = 0xB0B5F11Eu, reserved = 0, keyspec = 2, enctype = 0, cbsalt = 2048u, cbpvk = 32u;
            memcpy(buf + 0, &magic, 4);
            memcpy(buf + 4, &reserved, 4);
            memcpy(buf + 8, &keyspec, 4);
            memcpy(buf + 12, &enctype, 4);
            memcpy(buf + 16, &cbsalt, 4);
            memcpy(buf + 20, &cbpvk, 4);
            buf[24u + cbsalt] = 0xFFu; /* invalid blob type -> NTE_BAD_DATA (0x80090005), NOT ERROR_INVALID_PARAMETER / ERROR_INVALID_DATA */
            SetLastError(0);
            BOOL ok = fLoad(prov, buf, sz, NULL, NULL, 0, NULL);
            DWORD le = GetLastError();
            CHECK(!ok && le == (DWORD)NTE_BAD_DATA, "PvkPrivateKeyLoadFromMemory parses >2MiB buffer and >1024 salt");

            /* SignerAddTimeStampResponseEx with >2MiB dummy buffer -> reaches ASN.1 decode (not E_INVALIDARG) */
            struct { DWORD cbSize; DWORD *pdwIndex; DWORD dwSubjectChoice; void *pInfo; } subj = { 0, NULL, 1, NULL };
            subj.cbSize = sizeof(subj);
            buf[0] = 0xFF;
            HRESULT hr = fAddTs(0, &subj, buf, sz, NULL, NULL);
            CHECK(hr != E_INVALIDARG, "SignerAddTimeStampResponseEx accepts >2MiB buffer past size check");
            free(buf);
        }
        CryptReleaseContext(prov, 0);
    }
}

/* ================================================================== 7. msls31 (H33-SC-09) */

static void test_msls31(void)
{
    typedef LONG (WINAPI *pLsCreateContext)(const void *, void **);
    typedef LONG (WINAPI *pLsDestroyContext)(void *);
    typedef LONG (WINAPI *pLsCreateSubline)(void *, LONG, LONG, DWORD, BOOL);
    typedef LONG (WINAPI *pLsFinishCurrentSubline)(void *, void **);
    typedef LONG (WINAPI *pLsDestroySubline)(void *);
    typedef LONG (WINAPI *pLsFetchAppend)(void *, DWORD, const void *, DWORD, BOOL *, DWORD *, void **, void **, void *);
    typedef LONG (WINAPI *pLsdnSubmitSublines)(void *, void *, DWORD, void *const *, BOOL, BOOL, BOOL, BOOL, BOOL);

    HMODULE h = LoadLibraryA("msls31.dll");
    CHECK(h != NULL, "LoadLibrary(msls31.dll)");
    if (!h) return;
    pLsCreateContext fCreateCtx = (pLsCreateContext)(void *)GetProcAddress(h, "LsCreateContext");
    pLsDestroyContext fDestroyCtx = (pLsDestroyContext)(void *)GetProcAddress(h, "LsDestroyContext");
    pLsCreateSubline fCreateSub = (pLsCreateSubline)(void *)GetProcAddress(h, "LsCreateSubline");
    pLsFinishCurrentSubline fFinishSub = (pLsFinishCurrentSubline)(void *)GetProcAddress(h, "LsFinishCurrentSubline");
    pLsDestroySubline fDestroySub = (pLsDestroySubline)(void *)GetProcAddress(h, "LsDestroySubline");
    pLsFetchAppend fFetchAppend = (pLsFetchAppend)(void *)GetProcAddress(h, "LsFetchAppendToCurrentSubline");
    pLsdnSubmitSublines fSubmit = (pLsdnSubmitSublines)(void *)GetProcAddress(h, "LsdnSubmitSublines");
    CHECK(fCreateCtx && fDestroyCtx && fCreateSub && fFinishSub && fDestroySub && fFetchAppend && fSubmit, "msls31 exports");
    if (!fCreateCtx || !fSubmit) return;

    BYTE fake_ci[128];
    memset(fake_ci, 0, sizeof(fake_ci));
    void *ctx = NULL;
    CHECK(fCreateCtx(fake_ci, &ctx) == 0 && ctx != NULL, "LsCreateContext");
    if (!ctx) return;

    CHECK(fCreateSub(ctx, 0, 1000, 0, TRUE) == 0, "LsCreateSubline outer");
    BOOL succ = FALSE;
    DWORD fmtr = 0;
    void *dn = NULL, *dn_last = NULL;
    BYTE objdim[32];
    memset(objdim, 0, sizeof(objdim));
    CHECK(fFetchAppend(ctx, 1, NULL, 0, &succ, &fmtr, &dn, &dn_last, objdim) == 0 && dn != NULL, "LsFetchAppendToCurrentSubline");

    CHECK(fCreateSub(ctx, 0, 500, 0, TRUE) == 0, "LsCreateSubline child");
    void *child = NULL;
    CHECK(fFinishSub(ctx, &child) == 0 && child != NULL, "LsFinishCurrentSubline child");

    const DWORD nsub = 5000u; /* > old 4096u cap */
    void **arr = (void **)malloc(nsub * sizeof(void *));
    CHECK(arr != NULL, "alloc 5000 subline ptrs");
    if (arr && dn && child) {
        for (DWORD i = 0; i < nsub; i++) arr[i] = child;
        LONG rc = fSubmit(ctx, dn, nsub, arr, TRUE, FALSE, TRUE, FALSE, FALSE);
        CHECK(rc == 0, "LsdnSubmitSublines accepts >4096 sublines");
    }
    free(arr);

    void *outer = NULL;
    CHECK(fFinishSub(ctx, &outer) == 0 && outer != NULL, "LsFinishCurrentSubline outer");
    if (child) CHECK(fDestroySub(child) == 0, "LsDestroySubline child");
    if (outer) CHECK(fDestroySub(outer) == 0, "LsDestroySubline outer");
    CHECK(fDestroyCtx(ctx) == 0, "LsDestroyContext");
}

/* ================================================================== 8. ansi_compat (H33-SC-09 + H33-UNIFY-05) */

static void test_ansi_compat(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 8, 8);
    HGDIOBJ old = SelectObject(dc, bm);
    CHECK(dc != NULL && bm != NULL, "CreateCompatibleDC/Bitmap for GrayString");
    if (dc && bm) {
        const size_t n = 0x100100u; /* > old 0x100000u cap */
        char *astr = (char *)malloc(n + 1);
        WCHAR *wstr = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
        CHECK(astr != NULL && wstr != NULL, "alloc >1MiB GrayString buffers");
        if (astr && wstr) {
            memset(astr, 'A', n);
            astr[n] = 0;
            for (size_t i = 0; i < n; i++) wstr[i] = L'A';
            wstr[n] = 0;
            CHECK(GrayStringA(dc, NULL, NULL, (LPARAM)astr, 0, 0, 0, 8, 8) == TRUE,
                  "GrayStringA accepts >0x100000 NUL-terminated string");
            CHECK(GrayStringW(dc, NULL, NULL, (LPARAM)wstr, 0, 0, 0, 8, 8) == TRUE,
                  "GrayStringW accepts >0x100000 NUL-terminated string");
        }
        free(astr);
        free(wstr);
    }
    if (dc && old) SelectObject(dc, old);
    if (bm) DeleteObject(bm);
    if (dc) DeleteDC(dc);

    /* Exercise SHAddToRecentDocs (ansi_compat.cpp tt_write_all_fd path) */
    typedef void (WINAPI *pSHAddToRecentDocs)(UINT, const void *);
    HMODULE sh = LoadLibraryA("shell32.dll");
    if (sh) {
        pSHAddToRecentDocs fAdd = (pSHAddToRecentDocs)(void *)GetProcAddress(sh, "SHAddToRecentDocs");
        CHECK(fAdd != NULL, "GetProcAddress(SHAddToRecentDocs)");
        if (fAdd) {
            WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp_dir);
            swprintf(path, MAX_PATH, L"%s\\h33_recent_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
            HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                DWORD bw = 0;
                WriteFile(fh, "ok", 2, &bw, NULL);
                CloseHandle(fh);
            }
            fAdd(3 /* SHARD_PATHW */, path);
            DeleteFileW(path);
        }
    }
}

int main(void)
{
    test_dwrite();
    test_esent();
    test_wldap32();
    test_winsqlite3();
    test_msdmo();
    test_mssign32();
    test_msls31();
    test_ansi_compat();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H33_P1_DWT_ESE_CAPS_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H33_P1_DWT_ESE_CAPS_1440 OK\n");
    return 0;
}
