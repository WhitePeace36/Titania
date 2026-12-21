/* Wave 1421 (Hunt-5) regression tests:
 *  1. USP10: ScriptGetGlyphABCWidth / ScriptPlace / ScriptGetCMap 2-gen cache eviction (hits never zeroed!)
 *  2. ESENT: bulk non-monotonic indexed insert/replace/delete + tombstone reuse + rollback + JetSetCurrentIndex4W safety
 *  3. Profile INI: multi-threaded concurrent reads/writes across multiple files + cache flush + external edit reload
 *  4. RichEdit: RTF overlong UTF-8 / surrogate / >U+10FFFF rejection + 300+ unique CHARFORMAT styles (cf_index hash)
 *  5. D2D1 / DWrite / XWindow: ST & MT factory transform/tag/alignment hot paths, concurrent LayoutLock, rapid HWND churn
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <windows.h>
#include <initguid.h>
#include <d2d1.h>
#include <dwrite.h>
#include <usp10.h>
#include <richedit.h>

static int g_fails;
static int g_checks;
static WCHAR g_dir[MAX_PATH];

#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

/* ================================================================== 1. USP10 cache eviction */
static void test_usp10_cache_eviction(void)
{
    HMODULE u = LoadLibraryA("usp10.dll");
    CHECK(u != NULL, "usp10.dll");
    if (!u) return;

    typedef HRESULT (WINAPI *fn_cmap_t)(HDC, SCRIPT_CACHE *, const WCHAR *, int, DWORD, WORD *);
    typedef HRESULT (WINAPI *fn_abc_t)(HDC, SCRIPT_CACHE *, WORD, ABC *);
    typedef HRESULT (WINAPI *fn_place_t)(HDC, SCRIPT_CACHE *, const WORD *, int, const SCRIPT_VISATTR *,
                                         SCRIPT_ANALYSIS *, int *, GOFFSET *, ABC *);
    typedef HRESULT (WINAPI *fn_free_t)(SCRIPT_CACHE *);

    fn_cmap_t pGetCMap = (fn_cmap_t)GetProcAddress(u, "ScriptGetCMap");
    fn_abc_t pGetABC = (fn_abc_t)GetProcAddress(u, "ScriptGetGlyphABCWidth");
    fn_place_t pPlace = (fn_place_t)GetProcAddress(u, "ScriptPlace");
    fn_free_t pFree = (fn_free_t)GetProcAddress(u, "ScriptFreeCache");
    CHECK(pGetCMap && pGetABC && pPlace && pFree, "usp10 exports");
    if (!pGetCMap || !pGetABC || !pPlace || !pFree) return;

    HDC dc = CreateCompatibleDC(NULL);
    HFONT hf = CreateFontW(-20, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                           DEFAULT_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Arial");
    HGDIOBJ oldf = SelectObject(dc, hf);
    SCRIPT_CACHE sc = NULL;

    WCHAR sample[4] = { L'A', L'B', L'M', L'W' };
    WORD glyphs[4] = { 0, 0, 0, 0 };
    HRESULT hr = pGetCMap(dc, &sc, sample, 4, 0, glyphs);
    CHECK(hr == S_OK && glyphs[0] != 0, "ScriptGetCMap hr=%#lx g0=%u", (unsigned long)hr, glyphs[0]);

    ABC ref_a = { 0, 0, 0 };
    hr = pGetABC(dc, &sc, glyphs[0], &ref_a);
    int ref_a_adv = ref_a.abcA + (int)ref_a.abcB + ref_a.abcC;
    CHECK(hr == S_OK && ref_a_adv > 0, "initial ScriptGetGlyphABCWidth hr=%#lx adv=%d", (unsigned long)hr, ref_a_adv);

    /* Fill generation 1 (16384 glyphs) so glyphs[0] rotates into abc_old,
     * then fill generation 2 up to exact threshold (16384 entries in abc) so the next miss swaps abc->abc_old
     * and evicts glyphs[0] right in the middle of a multi-glyph glyph_abcs() call! */
    for (UINT g = 0; g < 16384; g++) {
        ABC tmp;
        pGetABC(dc, &sc, (WORD)g, &tmp);
    }
    for (UINT g = 20000; g < 20000 + 16384; g++) {
        ABC tmp;
        pGetABC(dc, &sc, (WORD)g, &tmp);
    }

    /* Call ScriptPlace with [glyphs[0] (hit in abc_old, evicted during swap!), 40000 (miss -> triggers swap!)] */
    WORD batch[2] = { glyphs[0], 40000 };
    SCRIPT_VISATTR va[2];
    memset(va, 0, sizeof(va));
    SCRIPT_ANALYSIS sa;
    memset(&sa, 0, sizeof(sa));
    int adv[2] = { -1, -1 };
    GOFFSET goff[2] = { {0, 0}, {0, 0} };
    ABC total = { 0, 0, 0 };
    hr = pPlace(dc, &sc, batch, 2, va, &sa, adv, goff, &total);
    CHECK(hr == S_OK, "ScriptPlace across abc eviction hr=%#lx", (unsigned long)hr);
    CHECK(adv[0] == ref_a_adv, "hit glyph advance zeroed/corrupted on eviction: got=%d want=%d", adv[0], ref_a_adv);

    /* Subsequent lookup of glyphs[0] must still return ref_a (not a default-constructed zero entry!) */
    ABC after = { 0, 0, 0 };
    hr = pGetABC(dc, &sc, glyphs[0], &after);
    CHECK(hr == S_OK && after.abcA == ref_a.abcA && after.abcB == ref_a.abcB && after.abcC == ref_a.abcC,
          "post-eviction ScriptGetGlyphABCWidth corrupted: (%d,%u,%d) vs (%d,%u,%d)",
          after.abcA, after.abcB, after.abcC, ref_a.abcA, ref_a.abcB, ref_a.abcC);

    /* Verify ScriptGetCMap consistency across many lookups */
    WCHAR many[256];
    WORD gmany[256];
    for (int i = 0; i < 256; i++) many[i] = (WCHAR)(L' ' + (i % 95));
    hr = pGetCMap(dc, &sc, many, 256, 0, gmany);
    CHECK(SUCCEEDED(hr) && gmany['A' - ' '] == glyphs[0], "ScriptGetCMap bulk match");

    /* Unsorted + duplicate missing glyphs in a single ScriptPlace batch (fresh cache) */
    ABC ref_w = { 0, 0, 0 };
    hr = pGetABC(dc, &sc, glyphs[3], &ref_w);
    int ref_w_adv = ref_w.abcA + (int)ref_w.abcB + ref_w.abcC;
    CHECK(hr == S_OK && ref_w_adv > 0, "ref_w_adv=%d", ref_w_adv);
    pFree(&sc);

    SCRIPT_CACHE sc2 = NULL;
    WORD dup_batch[3] = { glyphs[3], glyphs[0], glyphs[3] };
    SCRIPT_VISATTR va3[3];
    memset(va3, 0, sizeof(va3));
    int adv3[3] = { -1, -1, -1 };
    GOFFSET goff3[3] = { {0, 0}, {0, 0}, {0, 0} };
    ABC tot3 = { 0, 0, 0 };
    hr = pPlace(dc, &sc2, dup_batch, 3, va3, &sa, adv3, goff3, &tot3);
    CHECK(hr == S_OK && adv3[0] == ref_w_adv && adv3[1] == ref_a_adv && adv3[2] == ref_w_adv,
          "unsorted/dup miss ScriptPlace got (%d,%d,%d) want (%d,%d,%d)",
          adv3[0], adv3[1], adv3[2], ref_w_adv, ref_a_adv, ref_w_adv);
    pFree(&sc2);
    SelectObject(dc, oldf);
    DeleteObject(hf);
    DeleteDC(dc);
}

/* ================================================================== 2. ESENT scale, tombstones & TOCTOU */
typedef struct {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    WORD  wCountry;
    WORD  langid;
    WORD  cp;
    WORD  wCollate;
    ULONG cbMax;
    ULONG grbit;
} TEST_JET_COLUMNDEF;

typedef struct {
    ULONG cbStruct;
    ULONG centriesLT;
    ULONG centriesInRange;
    ULONG centriesTotal;
} TEST_JET_RECPOS;

static void test_esent_scale_tombstones(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    CHECK(m != NULL, "esent.dll");
    if (!m) return;

    typedef LONG (WINAPI *fn_create_inst_t)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *fn_init_t)(ULONG_PTR *);
    typedef LONG (WINAPI *fn_term_t)(ULONG_PTR);
    typedef LONG (WINAPI *fn_begin_ses_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *fn_end_ses_t)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_create_db_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *fn_attach_db_t)(ULONG_PTR, const WCHAR *, ULONG);
    typedef LONG (WINAPI *fn_open_db_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *fn_close_db_t)(ULONG_PTR, ULONG, ULONG);
    typedef LONG (WINAPI *fn_detach_db_t)(ULONG_PTR, const WCHAR *);
    typedef LONG (WINAPI *fn_create_tbl_t)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *fn_open_tbl_t)(ULONG_PTR, ULONG, const WCHAR *, const void *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *fn_close_tbl_t)(ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *fn_add_col_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, const TEST_JET_COLUMNDEF *, const void *, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_create_idx_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG);
    typedef LONG (WINAPI *fn_set_idx4_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, void *, ULONG, ULONG);
    typedef LONG (WINAPI *fn_prep_t)(ULONG_PTR, ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_set_col_t)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
    typedef LONG (WINAPI *fn_upd_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_del_t)(ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *fn_move_t)(ULONG_PTR, ULONG_PTR, LONG, ULONG);
    typedef LONG (WINAPI *fn_ret_col_t)(ULONG_PTR, ULONG_PTR, ULONG, void *, ULONG, ULONG *, ULONG, void *);
    typedef LONG (WINAPI *fn_make_key_t)(ULONG_PTR, ULONG_PTR, const void *, ULONG, ULONG);
    typedef LONG (WINAPI *fn_seek_t)(ULONG_PTR, ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_get_bm_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_goto_bm_t)(ULONG_PTR, ULONG_PTR, void *, ULONG);
    typedef LONG (WINAPI *fn_get_pos_t)(ULONG_PTR, ULONG_PTR, TEST_JET_RECPOS *, ULONG);
    typedef LONG (WINAPI *fn_goto_pos_t)(ULONG_PTR, ULONG_PTR, TEST_JET_RECPOS *);
    typedef LONG (WINAPI *fn_idx_cnt_t)(ULONG_PTR, ULONG_PTR, ULONG *, ULONG);
    typedef LONG (WINAPI *fn_begin_tx_t)(ULONG_PTR);
    typedef LONG (WINAPI *fn_rollback_t)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_commit_t)(ULONG_PTR, ULONG);

#define JP(t, n) t f_##n = (t)GetProcAddress(m, #n); CHECK(f_##n != NULL, #n); if (!f_##n) return
    JP(fn_create_inst_t, JetCreateInstanceW); JP(fn_init_t, JetInit); JP(fn_term_t, JetTerm);
    JP(fn_begin_ses_t, JetBeginSessionW); JP(fn_end_ses_t, JetEndSession);
    JP(fn_create_db_t, JetCreateDatabaseW); JP(fn_attach_db_t, JetAttachDatabaseW);
    JP(fn_open_db_t, JetOpenDatabaseW); JP(fn_close_db_t, JetCloseDatabase); JP(fn_detach_db_t, JetDetachDatabaseW);
    JP(fn_create_tbl_t, JetCreateTableW); JP(fn_open_tbl_t, JetOpenTableW); JP(fn_close_tbl_t, JetCloseTable);
    JP(fn_add_col_t, JetAddColumnW); JP(fn_create_idx_t, JetCreateIndexW); JP(fn_set_idx4_t, JetSetCurrentIndex4W);
    JP(fn_prep_t, JetPrepareUpdate); JP(fn_set_col_t, JetSetColumn); JP(fn_upd_t, JetUpdate);
    JP(fn_del_t, JetDelete); JP(fn_move_t, JetMove); JP(fn_ret_col_t, JetRetrieveColumn);
    JP(fn_make_key_t, JetMakeKey); JP(fn_seek_t, JetSeek);
    JP(fn_get_bm_t, JetGetBookmark); JP(fn_goto_bm_t, JetGotoBookmark);
    JP(fn_get_pos_t, JetGetRecordPosition); JP(fn_goto_pos_t, JetGotoPosition);
    JP(fn_idx_cnt_t, JetIndexRecordCount);
    JP(fn_begin_tx_t, JetBeginTransaction); JP(fn_rollback_t, JetRollback); JP(fn_commit_t, JetCommitTransaction);
#undef JP

    WCHAR dbpath[MAX_PATH];
    wsprintfW(dbpath, L"%s\\h5_scale.edb", g_dir);
    DeleteFileW(dbpath);

    ULONG_PTR inst = 0, ses = 0, tbl = 0, tbl2 = 0;
    ULONG dbid = 0;
    CHECK(f_JetCreateInstanceW(&inst, L"h5_esent") == 0 && f_JetInit(&inst) == 0, "JetInit");
    CHECK(f_JetBeginSessionW(inst, &ses, NULL, NULL) == 0, "JetBeginSession");
    CHECK(f_JetCreateDatabaseW(ses, dbpath, NULL, &dbid, 0) == 0, "JetCreateDatabase");
    CHECK(f_JetCreateTableW(ses, dbid, L"Items", 1, 80, &tbl) == 0, "JetCreateTable");

    ULONG col_k = 0, col_v = 0;
    TEST_JET_COLUMNDEF cd = { sizeof(cd), 0, 4 /* JET_coltypLong */, 0, 0, 0, 0, 4, 0 };
    CHECK(f_JetAddColumnW(ses, tbl, L"K", &cd, NULL, 0, &col_k) == 0, "JetAddColumn K");
    CHECK(f_JetAddColumnW(ses, tbl, L"V", &cd, NULL, 0, &col_v) == 0, "JetAddColumn V");
    const WCHAR keydef[] = L"+K\0";
    CHECK(f_JetCreateIndexW(ses, tbl, L"idx_k", 0, keydef, sizeof(keydef), 80) == 0, "JetCreateIndex");

    /* Bulk non-monotonic insert of 400 rows inside a transaction */
    const int N = 400;
    CHECK(f_JetBeginTransaction(ses) == 0, "JetBeginTransaction");
    for (int i = 0; i < N; i++) {
        LONG k = (i * 263 + 17) % N; /* gcd(263, 400) == 1 -> permutation of 0..399 */
        LONG v = k * 10 + 3;
        CHECK(f_JetPrepareUpdate(ses, tbl, 0 /* JET_prepInsert */) == 0, "prep insert %d", i);
        CHECK(f_JetSetColumn(ses, tbl, col_k, &k, sizeof(k), 0, NULL) == 0, "set K");
        CHECK(f_JetSetColumn(ses, tbl, col_v, &v, sizeof(v), 0, NULL) == 0, "set V");
        CHECK(f_JetUpdate(ses, tbl, NULL, 0, NULL) == 0, "update insert %d", i);
    }
    CHECK(f_JetCommitTransaction(ses, 0) == 0, "JetCommitTransaction");

    /* JetSetCurrentIndex4W bad-pointer & unknown-index safety */
    CHECK(f_JetSetCurrentIndex4W(ses, tbl, (const WCHAR *)(uintptr_t)0x1000, NULL, 0, 1) == -1003 /* JET_errInvalidParameter */,
          "JetSetCurrentIndex4W bad ptr");
    CHECK(f_JetSetCurrentIndex4W(ses, tbl, L"no_such_index", NULL, 0, 1) == -1404 /* JET_errIndexNotFound */,
          "JetSetCurrentIndex4W missing");
    CHECK(f_JetSetCurrentIndex4W(ses, tbl, L"idx_k", NULL, 0, 1) == 0, "JetSetCurrentIndex4W idx_k");

    /* Verify strict ascending order 0..N-1 */
    CHECK(f_JetMove(ses, tbl, (LONG)0x80000000u /* JET_MoveFirst */, 0) == 0, "MoveFirst");
    int count = 0;
    for (;;) {
        LONG k = -1, v = -1;
        ULONG act = 0;
        CHECK(f_JetRetrieveColumn(ses, tbl, col_k, &k, sizeof(k), &act, 0, NULL) == 0, "ret K");
        CHECK(f_JetRetrieveColumn(ses, tbl, col_v, &v, sizeof(v), &act, 0, NULL) == 0, "ret V");
        CHECK(k == count && v == count * 10 + 3, "order mismatch at %d: k=%ld v=%ld", count, k, v);
        count++;
        if (f_JetMove(ses, tbl, 1, 0) != 0) break;
    }
    CHECK(count == N, "scanned %d rows want %d", count, N);

    /* Open second cursor parked on key=200 to verify tombstone delete does NOT shift other cursors */
    CHECK(f_JetOpenTableW(ses, dbid, L"Items", NULL, 0, 0, &tbl2) == 0, "open tbl2");
    CHECK(f_JetSetCurrentIndex4W(ses, tbl2, L"idx_k", NULL, 0, 1) == 0, "tbl2 set idx_k");
    LONG k200 = 200;
    CHECK(f_JetMakeKey(ses, tbl2, &k200, sizeof(k200), 1 /* JET_bitNewKey */) == 0 &&
          f_JetSeek(ses, tbl2, 1 /* JET_bitSeekEQ */) == 0, "tbl2 seek 200");

    /* Delete all 200 odd keys (creating 200 tombstones) */
    CHECK(f_JetBeginTransaction(ses) == 0, "tx delete");
    for (LONG k = 1; k < N; k += 2) {
        CHECK(f_JetMakeKey(ses, tbl, &k, sizeof(k), 1) == 0 && f_JetSeek(ses, tbl, 1) == 0, "seek odd %ld", k);
        CHECK(f_JetDelete(ses, tbl) == 0, "delete odd %ld", k);
    }
    CHECK(f_JetCommitTransaction(ses, 0) == 0, "commit delete");

    /* Second cursor MUST still read key=200 */
    {
        LONG k = -1; ULONG act = 0;
        CHECK(f_JetRetrieveColumn(ses, tbl2, col_k, &k, sizeof(k), &act, 0, NULL) == 0 && k == 200,
              "tbl2 cursor shifted after tombstone deletes: k=%ld", k);
    }

    /* Verify record position / goto position skip tombstones cleanly */
    {
        TEST_JET_RECPOS rp = { sizeof(rp), 0, 0, 0 };
        CHECK(f_JetGetRecordPosition(ses, tbl2, &rp, sizeof(rp)) == 0, "GetRecordPosition");
        CHECK(rp.centriesTotal == 200 && rp.centriesLT == 100,
              "GetRecordPosition total=%lu lt=%lu (want 200, 100)", rp.centriesTotal, rp.centriesLT);
        rp.centriesLT = 50; rp.centriesTotal = 200;
        CHECK(f_JetGotoPosition(ses, tbl, &rp) == 0, "GotoPosition");
        LONG k = -1; ULONG act = 0;
        CHECK(f_JetRetrieveColumn(ses, tbl, col_k, &k, sizeof(k), &act, 0, NULL) == 0 && k == 100,
              "GotoPosition landed on k=%ld want 100", k);
    }

    /* Insert 200 new rows (keys 1000..1199, reusing tombstone slots) + replace key=100 -> 5000 */
    BYTE bm_5000[64];
    ULONG bm_len = 0;
    CHECK(f_JetBeginTransaction(ses) == 0, "tx reuse");
    for (int i = 0; i < 200; i++) {
        LONG k = 1000 + ((i * 131) % 200);
        LONG v = k * 10 + 7;
        CHECK(f_JetPrepareUpdate(ses, tbl, 0) == 0 &&
              f_JetSetColumn(ses, tbl, col_k, &k, sizeof(k), 0, NULL) == 0 &&
              f_JetSetColumn(ses, tbl, col_v, &v, sizeof(v), 0, NULL) == 0 &&
              f_JetUpdate(ses, tbl, NULL, 0, NULL) == 0, "reuse insert %d", i);
    }
    LONG k100 = 100, k5000 = 5000, v5000 = 50009;
    CHECK(f_JetMakeKey(ses, tbl, &k100, sizeof(k100), 1) == 0 && f_JetSeek(ses, tbl, 1) == 0, "seek 100");
    CHECK(f_JetPrepareUpdate(ses, tbl, 2 /* JET_prepReplace */) == 0 &&
          f_JetSetColumn(ses, tbl, col_k, &k5000, sizeof(k5000), 0, NULL) == 0 &&
          f_JetSetColumn(ses, tbl, col_v, &v5000, sizeof(v5000), 0, NULL) == 0 &&
          f_JetUpdate(ses, tbl, bm_5000, sizeof(bm_5000), &bm_len) == 0, "replace 100->5000");
    CHECK(f_JetCommitTransaction(ses, 0) == 0, "commit reuse");

    /* Verify GotoBookmark finds 5000 and IndexRecordCount == 400 */
    CHECK(f_JetGotoBookmark(ses, tbl, bm_5000, bm_len) == 0, "GotoBookmark 5000");
    {
        LONG k = -1, v = -1; ULONG act = 0;
        CHECK(f_JetRetrieveColumn(ses, tbl, col_k, &k, sizeof(k), &act, 0, NULL) == 0 && k == 5000 &&
              f_JetRetrieveColumn(ses, tbl, col_v, &v, sizeof(v), &act, 0, NULL) == 0 && v == 50009,
              "bookmark row k=%ld v=%ld", k, v);
    }
    CHECK(f_JetMove(ses, tbl, (LONG)0x80000000u, 0) == 0, "MoveFirst after reuse");
    ULONG idx_cnt = 0;
    CHECK(f_JetIndexRecordCount(ses, tbl, &idx_cnt, 0) == 0 && idx_cnt == 400, "IndexRecordCount=%lu want 400", idx_cnt);

    /* Test transaction rollback of delete + tombstone-reusing insert */
    CHECK(f_JetBeginTransaction(ses) == 0, "tx rollback");
    CHECK(f_JetMakeKey(ses, tbl, &k5000, sizeof(k5000), 1) == 0 && f_JetSeek(ses, tbl, 1) == 0, "seek 5000 for del");
    CHECK(f_JetDelete(ses, tbl) == 0, "del 5000 in tx");
    LONG k9999 = 9999, v9999 = 1;
    CHECK(f_JetPrepareUpdate(ses, tbl, 0) == 0 &&
          f_JetSetColumn(ses, tbl, col_k, &k9999, sizeof(k9999), 0, NULL) == 0 &&
          f_JetSetColumn(ses, tbl, col_v, &v9999, sizeof(v9999), 0, NULL) == 0 &&
          f_JetUpdate(ses, tbl, NULL, 0, NULL) == 0, "insert 9999 into freed slot in tx");
    CHECK(f_JetRollback(ses, 0) == 0, "JetRollback");
    CHECK(f_JetMakeKey(ses, tbl, &k5000, sizeof(k5000), 1) == 0 && f_JetSeek(ses, tbl, 1) == 0, "5000 restored after rollback");
    CHECK(f_JetMakeKey(ses, tbl, &k9999, sizeof(k9999), 1) == 0 && f_JetSeek(ses, tbl, 1) != 0, "9999 gone after rollback");

    /* Switch to default sequential order (NULL index) and check count */
    CHECK(f_JetSetCurrentIndex4W(ses, tbl, NULL, NULL, 0, 1) == 0, "SetCurrentIndex NULL");
    CHECK(f_JetIndexRecordCount(ses, tbl, &idx_cnt, 0) == 0 && idx_cnt == 400, "default order count=%lu want 400", idx_cnt);

    f_JetCloseTable(ses, tbl2);
    f_JetCloseTable(ses, tbl);
    f_JetCloseDatabase(ses, dbid, 0);
    f_JetDetachDatabaseW(ses, dbpath);
    f_JetEndSession(ses, 0);
    f_JetTerm(inst);
    DeleteFileW(dbpath);

    /* 2-session cross-session rollback invariant test:
     *  (A) ROW_INSERT + other session delete of tail slot + rollback + subsequent inserts
     *  (B) ROW_REPLACE + other session delete + rollback + subsequent insert + detach/reattach persistence */
    WCHAR xdb[MAX_PATH];
    wsprintfW(xdb, L"%s\\h5_xses.edb", g_dir);
    DeleteFileW(xdb);
    ULONG_PTR xinst = 0, s1 = 0, s2 = 0, t1 = 0, t2 = 0;
    ULONG d1 = 0, d2 = 0;
    CHECK(f_JetCreateInstanceW(&xinst, L"h5_xses") == 0 && f_JetInit(&xinst) == 0, "xses JetInit");
    CHECK(f_JetBeginSessionW(xinst, &s1, NULL, NULL) == 0 && f_JetBeginSessionW(xinst, &s2, NULL, NULL) == 0, "xses sessions");
    CHECK(f_JetCreateDatabaseW(s1, xdb, NULL, &d1, 0) == 0, "xses create db");
    CHECK(f_JetCreateTableW(s1, d1, L"T", 1, 80, &t1) == 0, "xses create table");
    ULONG xck = 0, xcv = 0;
    CHECK(f_JetAddColumnW(s1, t1, L"K", &cd, NULL, 0, &xck) == 0 &&
          f_JetAddColumnW(s1, t1, L"V", &cd, NULL, 0, &xcv) == 0, "xses cols");
    CHECK(f_JetCreateIndexW(s1, t1, L"idx_k", 0, keydef, sizeof(keydef), 80) == 0, "xses idx");
    CHECK(f_JetSetCurrentIndex4W(s1, t1, L"idx_k", NULL, 0, 1) == 0, "xses set idx t1");
    CHECK(f_JetOpenDatabaseW(s2, xdb, NULL, &d2, 0) == 0 &&
          f_JetOpenTableW(s2, d2, L"T", NULL, 0, 0, &t2) == 0 &&
          f_JetSetCurrentIndex4W(s2, t2, L"idx_k", NULL, 0, 1) == 0, "xses open t2");

    /* (A) s1 inserts tail row K=10 in tx; s2 deletes K=10; s1 rolls back; s1 inserts K=20, K=30 */
    CHECK(f_JetBeginTransaction(s1) == 0, "xses A tx");
    {
        LONG k = 10, v = 10;
        CHECK(f_JetPrepareUpdate(s1, t1, 0) == 0 && f_JetSetColumn(s1, t1, xck, &k, 4, 0, NULL) == 0 &&
              f_JetSetColumn(s1, t1, xcv, &v, 4, 0, NULL) == 0 && f_JetUpdate(s1, t1, NULL, 0, NULL) == 0, "xses A ins 10");
        CHECK(f_JetMakeKey(s2, t2, &k, 4, 1) == 0 && f_JetSeek(s2, t2, 1) == 0 && f_JetDelete(s2, t2) == 0, "xses A s2 del 10");
    }
    CHECK(f_JetRollback(s1, 0) == 0, "xses A rollback");
    for (LONG kv = 20; kv <= 30; kv += 10) {
        CHECK(f_JetPrepareUpdate(s1, t1, 0) == 0 && f_JetSetColumn(s1, t1, xck, &kv, 4, 0, NULL) == 0 &&
              f_JetSetColumn(s1, t1, xcv, &kv, 4, 0, NULL) == 0 && f_JetUpdate(s1, t1, NULL, 0, NULL) == 0, "xses A ins %ld", kv);
    }
    ULONG xcnt = 0;
    CHECK(f_JetMove(s1, t1, (LONG)0x80000000u, 0) == 0 && f_JetIndexRecordCount(s1, t1, &xcnt, 0) == 0 && xcnt == 2,
          "xses A count=%lu want 2", xcnt);

    /* (B) s1 replaces K=20 (V: 20->200) in tx; s2 deletes K=20; s1 rolls back; s1 inserts K=40 (must not clobber K=20!) */
    CHECK(f_JetBeginTransaction(s1) == 0, "xses B tx");
    {
        LONG k20 = 20, v200 = 200;
        CHECK(f_JetMakeKey(s1, t1, &k20, 4, 1) == 0 && f_JetSeek(s1, t1, 1) == 0 &&
              f_JetPrepareUpdate(s1, t1, 2) == 0 && f_JetSetColumn(s1, t1, xcv, &v200, 4, 0, NULL) == 0 &&
              f_JetUpdate(s1, t1, NULL, 0, NULL) == 0, "xses B s1 replace 20");
        CHECK(f_JetMakeKey(s2, t2, &k20, 4, 1) == 0 && f_JetSeek(s2, t2, 1) == 0 && f_JetDelete(s2, t2) == 0, "xses B s2 del 20");
    }
    CHECK(f_JetRollback(s1, 0) == 0, "xses B rollback");
    {
        LONG k40 = 40, v40 = 40;
        CHECK(f_JetPrepareUpdate(s1, t1, 0) == 0 && f_JetSetColumn(s1, t1, xck, &k40, 4, 0, NULL) == 0 &&
              f_JetSetColumn(s1, t1, xcv, &v40, 4, 0, NULL) == 0 && f_JetUpdate(s1, t1, NULL, 0, NULL) == 0, "xses B ins 40");
    }
    CHECK(f_JetMove(s1, t1, (LONG)0x80000000u, 0) == 0 && f_JetIndexRecordCount(s1, t1, &xcnt, 0) == 0 && xcnt == 3,
          "xses B count=%lu want 3", xcnt);
    {
        LONG k20 = 20, v = -1; ULONG act = 0;
        CHECK(f_JetMakeKey(s1, t1, &k20, 4, 1) == 0 && f_JetSeek(s1, t1, 1) == 0 &&
              f_JetRetrieveColumn(s1, t1, xcv, &v, 4, &act, 0, NULL) == 0 && v == 20,
              "xses B restored K=20 clobbered: v=%ld want 20", v);
    }

    /* Detach & reattach to verify serialized live_row_count() matches actual rows on disk */
    f_JetCloseTable(s2, t2); f_JetCloseDatabase(s2, d2, 0);
    f_JetCloseTable(s1, t1); f_JetCloseDatabase(s1, d1, 0);
    CHECK(f_JetDetachDatabaseW(s1, xdb) == 0, "xses detach");
    CHECK(f_JetAttachDatabaseW(s1, xdb, 0) == 0 && f_JetOpenDatabaseW(s1, xdb, NULL, &d1, 0) == 0 &&
          f_JetOpenTableW(s1, d1, L"T", NULL, 0, 0, &t1) == 0, "xses reattach");
    xcnt = 0;
    CHECK(f_JetMove(s1, t1, (LONG)0x80000000u, 0) == 0 && f_JetIndexRecordCount(s1, t1, &xcnt, 0) == 0 && xcnt == 3,
          "xses persisted count=%lu want 3", xcnt);
    f_JetCloseTable(s1, t1); f_JetCloseDatabase(s1, d1, 0); f_JetDetachDatabaseW(s1, xdb);
    f_JetEndSession(s2, 0); f_JetEndSession(s1, 0); f_JetTerm(xinst);
    DeleteFileW(xdb);
}

/* ================================================================== 3. Profile INI concurrency + flush + reload */
typedef struct {
    int tid;
    WCHAR own_ini[MAX_PATH];
    WCHAR shared_ini[MAX_PATH];
    volatile LONG *errs;
} ProfileWork;

static DWORD WINAPI profile_worker(LPVOID arg)
{
    ProfileWork *w = (ProfileWork *)arg;
    WCHAR key[32], val[64], out[64];
    for (int i = 0; i < 60; i++) {
        wsprintfW(key, L"k%d", i % 10);
        wsprintfW(val, L"t%d_v%d", w->tid, i);
        if (!WritePrivateProfileStringW(L"Own", key, val, w->own_ini)) {
            InterlockedIncrement(w->errs);
            continue;
        }
        out[0] = 0;
        GetPrivateProfileStringW(L"Own", key, L"DEF", out, 64, w->own_ini);
        if (wcscmp(out, val) != 0) InterlockedIncrement(w->errs);

        /* Also concurrently read/write distinct keys in a shared INI file */
        wsprintfW(key, L"th%d", w->tid);
        if (!WritePrivateProfileStringW(L"Shared", key, val, w->shared_ini)) {
            InterlockedIncrement(w->errs);
            continue;
        }
        out[0] = 0;
        GetPrivateProfileStringW(L"Shared", key, L"DEF", out, 64, w->shared_ini);
        if (wcscmp(out, val) != 0) InterlockedIncrement(w->errs);
    }
    return 0;
}

typedef struct {
    WCHAR hot_ini[MAX_PATH];
    WCHAR dir[MAX_PATH];
    int role; /* 0,1 = hot writer, 2 = flusher, 3 = >64-file LRU churn */
    volatile LONG *stop;
    volatile LONG *errs;
} ProfileFlushWork;

static DWORD WINAPI profile_flush_worker(LPVOID arg)
{
    ProfileFlushWork *w = (ProfileFlushWork *)arg;
    WCHAR key[32], val[64], out[64], p[MAX_PATH];
    if (w->role == 0 || w->role == 1) {
        wsprintfW(key, L"w%d", w->role);
        for (int i = 0; i < 80; i++) {
            wsprintfW(val, L"w%d_%d", w->role, i);
            if (!WritePrivateProfileStringW(L"Hot", key, val, w->hot_ini)) {
                InterlockedIncrement(w->errs);
                continue;
            }
            out[0] = 0;
            GetPrivateProfileStringW(L"Hot", key, L"DEF", out, 64, w->hot_ini);
            if (wcscmp(out, val) != 0) InterlockedIncrement(w->errs);
        }
    } else if (w->role == 2) {
        while (!InterlockedCompareExchange(w->stop, 0, 0)) {
            WritePrivateProfileStringW(NULL, NULL, NULL, w->hot_ini);
            WritePrivateProfileStringW(NULL, NULL, NULL, NULL);
        }
    } else {
        int iter = 0;
        while (!InterlockedCompareExchange(w->stop, 0, 0) || iter < 80) {
            int idx = iter % 80;
            wsprintfW(p, L"%s\\h5_lru_%d.ini", w->dir, idx);
            wsprintfW(val, L"v%d", iter);
            if (!WritePrivateProfileStringW(L"L", L"K", val, p)) InterlockedIncrement(w->errs);
            out[0] = 0;
            GetPrivateProfileStringW(L"L", L"K", L"DEF", out, 64, p);
            if (wcscmp(out, val) != 0) InterlockedIncrement(w->errs);
            iter++;
            if (iter >= 160 && InterlockedCompareExchange(w->stop, 0, 0)) break;
        }
    }
    return 0;
}

static void test_profile_mt_and_flush(void)
{
    WCHAR shared_ini[MAX_PATH];
    wsprintfW(shared_ini, L"%s\\h5_shared.ini", g_dir);
    DeleteFileW(shared_ini);

    volatile LONG errs = 0;
    ProfileWork work[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        work[i].tid = i;
        wsprintfW(work[i].own_ini, L"%s\\h5_own_%d.ini", g_dir, i);
        wcscpy(work[i].shared_ini, shared_ini);
        work[i].errs = &errs;
        DeleteFileW(work[i].own_ini);
        th[i] = CreateThread(NULL, 0, profile_worker, &work[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread profile %d", i);
    }
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(errs == 0, "profile concurrent worker errors=%ld", errs);

    /* External modification + cache flush reload test */
    WCHAR ext_ini[MAX_PATH];
    wsprintfW(ext_ini, L"%s\\h5_ext.ini", g_dir);
    DeleteFileW(ext_ini);
    CHECK(WritePrivateProfileStringW(L"App", L"Key", L"val1", ext_ini), "write initial ext_ini");
    WCHAR buf[64] = { 0 };
    GetPrivateProfileStringW(L"App", L"Key", L"DEF", buf, 64, ext_ini);
    CHECK(wcscmp(buf, L"val1") == 0, "cached read got %ls", buf);

    /* Externally overwrite with same length content and flush cache explicitly */
    HANDLE hf = CreateFileW(ext_ini, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open ext_ini for external edit");
    if (hf != INVALID_HANDLE_VALUE) {
        const char content[] = "[App]\r\nKey=val2\r\n";
        DWORD wr = 0;
        WriteFile(hf, content, (DWORD)(sizeof(content) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    BOOL fl = WritePrivateProfileStringW(NULL, NULL, NULL, ext_ini);
    CHECK(!fl, "unmapped cache flush returns FALSE on Win11");
    buf[0] = 0;
    GetPrivateProfileStringW(L"App", L"Key", L"DEF", buf, 64, ext_ini);
    CHECK(wcscmp(buf, L"val2") == 0, "after flush read got %ls want val2", buf);

    /* External edit with different length reloads automatically even without explicit flush */
    hf = CreateFileW(ext_ini, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                     NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        const char content2[] = "[App]\r\nKey=external_longer_value\r\n";
        DWORD wr = 0;
        WriteFile(hf, content2, (DWORD)(sizeof(content2) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    buf[0] = 0;
    GetPrivateProfileStringW(L"App", L"Key", L"DEF", buf, 64, ext_ini);
    CHECK(wcscmp(buf, L"external_longer_value") == 0, "auto reload got %ls", buf);

    DeleteFileW(ext_ini);
    DeleteFileW(shared_ini);
    for (int i = 0; i < 4; i++) DeleteFileW(work[i].own_ini);

    /* Concurrent hot-file writers + targeted/global flushes + >64-file LRU eviction churn:
     * verifies per-file io_mu serialization is never split by flush or LRU eviction */
    WCHAR hot_ini[MAX_PATH];
    wsprintfW(hot_ini, L"%s\\h5_flush_hot.ini", g_dir);
    DeleteFileW(hot_ini);
    volatile LONG fstop = 0, ferrs = 0;
    ProfileFlushWork fw[4];
    HANDLE fth[4];
    for (int i = 0; i < 4; i++) {
        wcscpy(fw[i].hot_ini, hot_ini);
        wcscpy(fw[i].dir, g_dir);
        fw[i].role = i;
        fw[i].stop = &fstop;
        fw[i].errs = &ferrs;
        fth[i] = CreateThread(NULL, 0, profile_flush_worker, &fw[i], 0, NULL);
        CHECK(fth[i] != NULL, "CreateThread profile_flush %d", i);
    }
    WaitForMultipleObjects(2, fth, TRUE, 30000);
    InterlockedExchange(&fstop, 1);
    WaitForMultipleObjects(2, fth + 2, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(fth[i]);
    CHECK(ferrs == 0, "profile concurrent flush+LRU errors=%ld", ferrs);

    buf[0] = 0;
    GetPrivateProfileStringW(L"Hot", L"w0", L"DEF", buf, 64, hot_ini);
    CHECK(wcscmp(buf, L"w0_79") == 0, "hot_ini w0 lost write: got %ls", buf);
    buf[0] = 0;
    GetPrivateProfileStringW(L"Hot", L"w1", L"DEF", buf, 64, hot_ini);
    CHECK(wcscmp(buf, L"w1_79") == 0, "hot_ini w1 lost write: got %ls", buf);

    DeleteFileW(hot_ini);
    for (int i = 0; i < 80; i++) {
        WCHAR p[MAX_PATH];
        wsprintfW(p, L"%s\\h5_lru_%d.ini", g_dir, i);
        DeleteFileW(p);
    }
}

/* ================================================================== 4. RichEdit UTF-8 validation & cf_index */
typedef struct {
    const char *p;
    size_t len;
    size_t pos;
} RtfStream;

static DWORD CALLBACK rtf_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    RtfStream *s = (RtfStream *)cookie;
    size_t rem = s->len - s->pos;
    size_t take = (size_t)cb < rem ? (size_t)cb : rem;
    if (take) memcpy(buf, s->p + s->pos, take);
    s->pos += take;
    *pcb = (LONG)take;
    return 0;
}

static void stream_in_rtf(HWND h, const char *rtf, size_t len)
{
    RtfStream s = { rtf, len, 0 };
    EDITSTREAM es = { (DWORD_PTR)&s, 0, rtf_cb };
    SendMessageW(h, EM_STREAMIN, SF_RTF, (LPARAM)&es);
}

static void test_richedit_utf8_and_cf_index(void)
{
    HMODULE re = LoadLibraryA("riched20.dll");
    CHECK(re != NULL, "riched20.dll");
    if (!re) return;

    HWND h = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP | ES_MULTILINE,
                             0, 0, 300, 200, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "CreateWindowExW RichEdit20W");
    if (!h) return;

    /* Valid UTF-8 in \ansicpg65001: 'é' = C3 A9 */
    const char *rtf_ok = "{\\rtf1\\ansi\\ansicpg65001 A\\'c3\\'a9Z}";
    stream_in_rtf(h, rtf_ok, strlen(rtf_ok));
    WCHAR txt[64] = { 0 };
    GetWindowTextW(h, txt, 64);
    CHECK(txt[0] == L'A' && txt[1] == 0x00E9 && txt[2] == L'Z',
          "valid UTF-8 RTF decoded: %04x %04x %04x", txt[0], txt[1], txt[2]);

    /* Overlong 3-byte (E0 80 AF -> would falsely decode to '/' if utf8_valid accepted it) */
    const char *rtf_overlong = "{\\rtf1\\ansi\\ansicpg65001 [\\'e0\\'80\\'af]}";
    stream_in_rtf(h, rtf_overlong, strlen(rtf_overlong));
    memset(txt, 0, sizeof(txt));
    GetWindowTextW(h, txt, 64);
    CHECK(wcscmp(txt, L"[/]") != 0, "overlong 3-byte UTF-8 was erroneously accepted as '/'");

    /* UTF-16 surrogate in UTF-8 (ED A0 80 -> U+D800) must be rejected by utf8_valid */
    const char *rtf_surr = "{\\rtf1\\ansi\\ansicpg65001 [\\'ed\\'a0\\'80]}";
    stream_in_rtf(h, rtf_surr, strlen(rtf_surr));
    memset(txt, 0, sizeof(txt));
    GetWindowTextW(h, txt, 64);
    int has_surrogate = 0;
    for (int i = 0; txt[i]; i++) if (txt[i] >= 0xD800 && txt[i] <= 0xDFFF) has_surrogate = 1;
    CHECK(!has_surrogate, "UTF-8 surrogate ED A0 80 leaked raw surrogate into doc");

    /* > U+10FFFF (F4 90 80 80) must be rejected by utf8_valid */
    const char *rtf_hi = "{\\rtf1\\ansi\\ansicpg65001 [\\'f4\\'90\\'80\\'80]}";
    stream_in_rtf(h, rtf_hi, strlen(rtf_hi));
    memset(txt, 0, sizeof(txt));
    GetWindowTextW(h, txt, 64);
    CHECK(wcslen(txt) > 3, "invalid >U+10FFFF sequence should not decode as single valid char (len=%zu)", wcslen(txt));

    /* 300 distinct CHARFORMAT styles + repeated reuse (tests cf_map hash index & lookup parity) */
    char *big = (char *)malloc(65536);
    CHECK(big != NULL, "malloc big rtf");
    if (big) {
        size_t pos = 0;
        pos += (size_t)sprintf(big + pos, "{\\rtf1\\ansi{\\colortbl;");
        for (int i = 1; i <= 250; i++)
            pos += (size_t)sprintf(big + pos, "\\red%d\\green%d\\blue%d;", i, (i * 3) & 255, (i * 7) & 255);
        pos += (size_t)sprintf(big + pos, "}");
        for (int i = 0; i < 300; i++) {
            int ci = (i % 250) + 1;
            int fs = 16 + (i / 50) * 4;
            pos += (size_t)sprintf(big + pos, "\\cf%d\\fs%d X", ci, fs);
        }
        /* Repeat style 0 (cf1, fs16) to exercise hash hit */
        pos += (size_t)sprintf(big + pos, "\\cf1\\fs16 Y}");
        stream_in_rtf(h, big, pos);

        LRESULT tlen = SendMessageW(h, WM_GETTEXTLENGTH, 0, 0);
        CHECK(tlen == 301, "300-style RTF len=%ld want 301", (long)tlen);

        CHARFORMAT2W cf0, cf_mid, cf_last;
        memset(&cf0, 0, sizeof(cf0)); cf0.cbSize = sizeof(cf0);
        memset(&cf_mid, 0, sizeof(cf_mid)); cf_mid.cbSize = sizeof(cf_mid);
        memset(&cf_last, 0, sizeof(cf_last)); cf_last.cbSize = sizeof(cf_last);
        SendMessageW(h, EM_SETSEL, 0, 1);
        SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf0);
        SendMessageW(h, EM_SETSEL, 125, 126);
        SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf_mid);
        SendMessageW(h, EM_SETSEL, 300, 301);
        SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf_last);
        CHECK(cf0.crTextColor == RGB(1, 3, 7) && cf0.yHeight == 160,
              "cf0 color=%#lx h=%ld", (unsigned long)cf0.crTextColor, cf0.yHeight);
        CHECK(cf_mid.crTextColor == RGB(126, (126 * 3) & 255, (126 * 7) & 255) && cf_mid.yHeight == 240,
              "cf_mid color=%#lx h=%ld", (unsigned long)cf_mid.crTextColor, cf_mid.yHeight);
        CHECK(cf_last.crTextColor == cf0.crTextColor && cf_last.yHeight == cf0.yHeight,
              "cf_last hash-hit mismatch: color=%#lx h=%ld", (unsigned long)cf_last.crTextColor, cf_last.yHeight);
        free(big);
    }
    DestroyWindow(h);
}

/* ================================================================== 5. D2D1, DWrite & XWindow */
typedef struct {
    IDWriteTextFormat *fmt;
    IDWriteFactory *dw;
    int tid;
    volatile LONG *errs;
} DWriteWork;

static DWORD WINAPI dwrite_worker(LPVOID arg)
{
    DWriteWork *w = (DWriteWork *)arg;
    for (int i = 0; i < 400; i++) {
        DWRITE_TEXT_ALIGNMENT a = (DWRITE_TEXT_ALIGNMENT)((w->tid + i) & 3);
        if (FAILED(IDWriteTextFormat_SetTextAlignment(w->fmt, a))) InterlockedIncrement(w->errs);
        DWRITE_TEXT_ALIGNMENT got = IDWriteTextFormat_GetTextAlignment(w->fmt);
        if (got < 0 || got > 3) InterlockedIncrement(w->errs);
    }
    /* Exercise rwlock-protected system collection / font face cache concurrently */
    IDWriteFontCollection *coll = NULL;
    if (SUCCEEDED(IDWriteFactory_GetSystemFontCollection(w->dw, &coll, FALSE)) && coll) {
        UINT32 cnt = IDWriteFontCollection_GetFontFamilyCount(coll);
        if (cnt > 0) {
            IDWriteFontFamily *fam = NULL;
            if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, 0, &fam)) && fam) {
                IDWriteFont *font = NULL;
                if (SUCCEEDED(IDWriteFontFamily_GetFont(fam, 0, &font)) && font) {
                    for (int k = 0; k < 20; k++) {
                        IDWriteFontFace *face = NULL;
                        if (SUCCEEDED(IDWriteFont_CreateFontFace(font, &face)) && face)
                            IDWriteFontFace_Release(face);
                        else InterlockedIncrement(w->errs);
                    }
                    IDWriteFont_Release(font);
                }
                IDWriteFontFamily_Release(fam);
            }
        }
        IDWriteFontCollection_Release(coll);
    } else {
        InterlockedIncrement(w->errs);
    }
    return 0;
}

static void test_d2d1_dwrite_xwindow(void)
{
    /* D2D1 ST and MT factory state calls */
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "d2d1.dll");
    typedef HRESULT (WINAPI *fn_d2d_create_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    fn_d2d_create_t pD2D1CreateFactory = hd2d ? (fn_d2d_create_t)GetProcAddress(hd2d, "D2D1CreateFactory") : NULL;
    CHECK(pD2D1CreateFactory != NULL, "D2D1CreateFactory export");
    ID2D1Factory *f_st = NULL, *f_mt = NULL;
    HRESULT hr = pD2D1CreateFactory ? pD2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&f_st) : E_FAIL;
    CHECK(hr == S_OK && f_st != NULL, "D2D1 ST factory hr=%#lx", (unsigned long)hr);
    hr = pD2D1CreateFactory ? pD2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory, NULL, (void **)&f_mt) : E_FAIL;
    CHECK(hr == S_OK && f_mt != NULL, "D2D1 MT factory hr=%#lx", (unsigned long)hr);

    ID2D1Factory *facs[2] = { f_st, f_mt };
    for (int fi = 0; fi < 2; fi++) {
        if (!facs[fi]) continue;
        D2D1_RENDER_TARGET_PROPERTIES rtp;
        memset(&rtp, 0, sizeof(rtp));
        rtp.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
        rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        ID2D1DCRenderTarget *dcrt = NULL;
        hr = ID2D1Factory_CreateDCRenderTarget(facs[fi], &rtp, &dcrt);
        if (SUCCEEDED(hr) && dcrt) {
            ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dcrt;
            D2D1_MATRIX_3X2_F m_in = { 2.0f, 0.5f, -0.5f, 3.0f, 10.0f, 20.0f };
            D2D1_MATRIX_3X2_F m_out;
            for (int i = 0; i < 1000; i++) {
                m_in._31 = (FLOAT)i;
                ID2D1RenderTarget_SetTransform(rt, &m_in);
                memset(&m_out, 0, sizeof(m_out));
                ID2D1RenderTarget_GetTransform(rt, &m_out);
            }
            CHECK(m_out._11 == 2.0f && m_out._22 == 3.0f && m_out._31 == 999.0f && m_out._32 == 20.0f,
                  "D2D1 fac[%d] GetTransform mismatch", fi);
            D2D1_TAG t1 = 0, t2 = 0;
            ID2D1RenderTarget_SetTags(rt, 0x11223344ULL, 0x55667788ULL);
            ID2D1RenderTarget_GetTags(rt, &t1, &t2);
            CHECK(t1 == 0x11223344ULL && t2 == 0x55667788ULL, "D2D1 fac[%d] tags", fi);
            ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
            CHECK(ID2D1RenderTarget_GetAntialiasMode(rt) == D2D1_ANTIALIAS_MODE_ALIASED, "D2D1 fac[%d] AA", fi);
            ID2D1DCRenderTarget_Release(dcrt);
        }
        ID2D1Factory_Release(facs[fi]);
    }

    /* DirectWrite ST + MT LayoutLock & rwlock caches */
    static const IID kIID_DWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
    IDWriteFactory *dw = NULL;
    hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &kIID_DWriteFactory, (IUnknown **)&dw);
    CHECK(hr == S_OK && dw != NULL, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (dw) {
        IDWriteTextFormat *fmt = NULL;
        hr = IDWriteFactory_CreateTextFormat(dw, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                             DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                             14.0f, L"en-us", &fmt);
        CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat hr=%#lx", (unsigned long)hr);
        if (fmt) {
            for (int i = 0; i < 1000; i++) {
                CHECK(IDWriteTextFormat_SetTextAlignment(fmt, (DWRITE_TEXT_ALIGNMENT)(i & 3)) == S_OK, "SetTextAlignment");
                CHECK(IDWriteTextFormat_GetTextAlignment(fmt) == (DWRITE_TEXT_ALIGNMENT)(i & 3), "GetTextAlignment");
            }
            /* Multi-threaded contention on LayoutLock + font face cache rwlock */
            volatile LONG dw_errs = 0;
            DWriteWork dw_work[4];
            HANDLE th[4];
            for (int i = 0; i < 4; i++) {
                dw_work[i].fmt = fmt;
                dw_work[i].dw = dw;
                dw_work[i].tid = i;
                dw_work[i].errs = &dw_errs;
                th[i] = CreateThread(NULL, 0, dwrite_worker, &dw_work[i], 0, NULL);
            }
            WaitForMultipleObjects(4, th, TRUE, 30000);
            for (int i = 0; i < 4; i++) CloseHandle(th[i]);
            CHECK(dw_errs == 0, "DWrite MT worker errors=%ld", dw_errs);

            /* TextLayout fast getters/setters */
            IDWriteTextLayout *lay = NULL;
            hr = IDWriteFactory_CreateTextLayout(dw, L"Hello World", 11, fmt, 200.0f, 100.0f, &lay);
            CHECK(hr == S_OK && lay != NULL, "CreateTextLayout hr=%#lx", (unsigned long)hr);
            if (lay) {
                CHECK(IDWriteTextLayout_SetMaxWidth(lay, 321.5f) == S_OK, "SetMaxWidth");
                CHECK(IDWriteTextLayout_GetMaxWidth(lay) == 321.5f, "GetMaxWidth");
                CHECK(IDWriteTextLayout_SetMaxHeight(lay, 123.5f) == S_OK, "SetMaxHeight");
                CHECK(IDWriteTextLayout_GetMaxHeight(lay) == 123.5f, "GetMaxHeight");
                IDWriteTextLayout_Release(lay);
            }
            IDWriteTextFormat_Release(fmt);
        }
        IDWriteFactory_Release(dw);
    }

    /* XWindow rapid create/destroy reuse & batch allocation */
    HWND prev = NULL;
    for (int i = 0; i < 300; i++) {
        HWND w = CreateWindowExW(0, L"STATIC", L"x", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(w != NULL && IsWindow(w), "rapid create %d", i);
        CHECK(w != prev, "reused slot must bump generation (got same HWND %p)", w);
        prev = w;
        CHECK(DestroyWindow(w) && !IsWindow(w), "rapid destroy %d", i);
    }
    HWND batch[200];
    for (int i = 0; i < 200; i++) {
        batch[i] = CreateWindowExW(0, L"STATIC", L"b", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(batch[i] != NULL && IsWindow(batch[i]), "batch create %d", i);
    }
    /* Free middle slots and allocate again (exercises free_hint + alloc_hint rover without rescan) */
    for (int i = 50; i < 100; i++) {
        CHECK(DestroyWindow(batch[i]), "batch destroy mid %d", i);
        batch[i] = NULL;
    }
    for (int i = 50; i < 100; i++) {
        batch[i] = CreateWindowExW(0, L"STATIC", L"r", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(batch[i] != NULL && IsWindow(batch[i]), "batch recreate mid %d", i);
    }
    for (int i = 0; i < 200; i++) {
        if (batch[i]) CHECK(DestroyWindow(batch[i]), "batch cleanup %d", i);
    }
}

int main(void)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(g_dir, L"%sh5_w1421_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_dir, NULL);

    test_usp10_cache_eviction();
    test_esent_scale_tombstones();
    test_profile_mt_and_flush();
    test_richedit_utf8_and_cf_index();
    test_d2d1_dwrite_xwindow();

    RemoveDirectoryW(g_dir);
    printf("test_hunt5_perf_scale: %d checks, %d failures\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_HUNT5_PERF_SCALE OK\n");
    return g_fails ? 1 : 0;
}
