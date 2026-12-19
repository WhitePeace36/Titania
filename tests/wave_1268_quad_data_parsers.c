/* Wave 1268: Dual-arch regression tests for 6 whole-codebase O(N^2) / O(N^2 log N)
 * data/parser sibling fixes:
 *   1. src/esent.cpp: cached index order + row_index->pos + binary-search JetSeek
 *   2. src/msxml.cpp: Document::dom_gen + live NodeList/AttrMap cursor cache
 *   3. src/winrt_classes_ext.cpp: JsonObjectImpl O(1) hash index preserving order
 *   4. src/p2_web_script_classes.cpp: ScriptDispatchObj & DictionaryObj O(1) indexes
 *   5. src/httpapi.cpp: HttpConn rx_pos cursor + bounded ';' / ':' scan in chunked decode
 *   6. src/prntvpt.cpp: bounded tag-local ':' scan in find_close_tag / has_print_ticket_root
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <http.h>
#include <ole2.h>
#include <oleauto.h>
#include <initguid.h>
#include <msxml6.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static DWORD elapsed_ms(DWORD t0) { return GetTickCount() - t0; }

/* ============================================================================
 * 1. ESENT: 5,000 rows, JetMove(Next) full scan, JetSeek(EQ/GE/LE/LT/GT),
 *    update/delete/rollback cache invalidation & re-scan
 * ============================================================================ */
typedef struct {
    ULONG cbStruct, columnid, coltyp;
    USHORT wCountry, langid, cp, wCollate;
    ULONG cbMax, grbit;
} JCOLDEF;

typedef LONG (WINAPI *jet_create_inst_t)(ULONG_PTR *, const WCHAR *);
typedef LONG (WINAPI *jet_init_t)(ULONG_PTR *);
typedef LONG (WINAPI *jet_term_t)(ULONG_PTR);
typedef LONG (WINAPI *jet_begin_ses_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *jet_end_ses_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *jet_create_db_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *jet_close_db_t)(ULONG_PTR, ULONG, ULONG);
typedef LONG (WINAPI *jet_create_tbl_t)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *jet_add_col_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, const JCOLDEF *, const void *, ULONG, ULONG *);
typedef LONG (WINAPI *jet_create_idx_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG);
typedef LONG (WINAPI *jet_set_idx_t)(ULONG_PTR, ULONG_PTR, const WCHAR *);
typedef LONG (WINAPI *jet_close_tbl_t)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *jet_tx_t)(ULONG_PTR);
typedef LONG (WINAPI *jet_commit_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *jet_rollback_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *jet_prep_t)(ULONG_PTR, ULONG_PTR, ULONG);
typedef LONG (WINAPI *jet_set_col_t)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
typedef LONG (WINAPI *jet_update_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
typedef LONG (WINAPI *jet_delete_t)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *jet_move_t)(ULONG_PTR, ULONG_PTR, LONG, ULONG);
typedef LONG (WINAPI *jet_ret_col_t)(ULONG_PTR, ULONG_PTR, ULONG, void *, ULONG, ULONG *, ULONG, void *);
typedef LONG (WINAPI *jet_make_key_t)(ULONG_PTR, ULONG_PTR, const void *, ULONG, ULONG);
typedef LONG (WINAPI *jet_seek_t)(ULONG_PTR, ULONG_PTR, ULONG);
typedef LONG (WINAPI *jet_idx_cnt_t)(ULONG_PTR, ULONG_PTR, ULONG *, ULONG);

static void test_esent(void)
{
    DWORD t0 = GetTickCount();
    HMODULE m = LoadLibraryA("esent.dll");
    CHECK(m != NULL);
    if (!m) return;

#define EP(t, n) t f_##n = (t)GetProcAddress(m, #n); CHECK(f_##n != NULL)
    EP(jet_create_inst_t, JetCreateInstanceW);
    EP(jet_init_t, JetInit);
    EP(jet_term_t, JetTerm);
    EP(jet_begin_ses_t, JetBeginSessionW);
    EP(jet_end_ses_t, JetEndSession);
    EP(jet_create_db_t, JetCreateDatabaseW);
    EP(jet_close_db_t, JetCloseDatabase);
    EP(jet_create_tbl_t, JetCreateTableW);
    EP(jet_add_col_t, JetAddColumnW);
    EP(jet_create_idx_t, JetCreateIndexW);
    EP(jet_set_idx_t, JetSetCurrentIndexW);
    EP(jet_close_tbl_t, JetCloseTable);
    EP(jet_tx_t, JetBeginTransaction);
    EP(jet_commit_t, JetCommitTransaction);
    EP(jet_rollback_t, JetRollback);
    EP(jet_prep_t, JetPrepareUpdate);
    EP(jet_set_col_t, JetSetColumn);
    EP(jet_update_t, JetUpdate);
    EP(jet_delete_t, JetDelete);
    EP(jet_move_t, JetMove);
    EP(jet_ret_col_t, JetRetrieveColumn);
    EP(jet_make_key_t, JetMakeKey);
    EP(jet_seek_t, JetSeek);
    EP(jet_idx_cnt_t, JetIndexRecordCount);
#undef EP
    if (fails) return;

    WCHAR tmp[MAX_PATH], db[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(db, L"%stt_w1268_esent_%lu.edb", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(db);

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0, c_key = 0, c_val = 0;
    CHECK(f_JetCreateInstanceW(&inst, L"w1268_inst") == 0);
    CHECK(f_JetInit(&inst) == 0);
    CHECK(f_JetBeginSessionW(inst, &ses, NULL, NULL) == 0);
    CHECK(f_JetCreateDatabaseW(ses, db, NULL, &dbid, 0) == 0);
    if (fails) { f_JetEndSession(ses, 0); f_JetTerm(inst); return; }
    CHECK(f_JetCreateTableW(ses, dbid, L"Items", 1, 80, &tbl) == 0);

    JCOLDEF cd = { sizeof cd, 0, 4 /* JET_coltypLong */, 0, 0, 0, 0, 0, 0 };
    CHECK(f_JetAddColumnW(ses, tbl, L"K", &cd, NULL, 0, &c_key) == 0);
    CHECK(f_JetAddColumnW(ses, tbl, L"V", &cd, NULL, 0, &c_val) == 0);

    const WCHAR pk_spec[] = L"+K\0";
    const WCHAR desc_spec[] = L"-K\0";
    CHECK(f_JetCreateIndexW(ses, tbl, L"PK", 0x00000002 /* JET_bitIndexPrimary */,
                            pk_spec, sizeof(pk_spec), 80) == 0);
    CHECK(f_JetCreateIndexW(ses, tbl, L"ByKDesc", 0, desc_spec, sizeof(desc_spec), 80) == 0);

    /* Insert 5,000 rows with even keys 0, 2, 4, ..., 9998 in scrambled order inside a tx */
    const int N = 5000;
    CHECK(f_JetBeginTransaction(ses) == 0);
    for (int i = 0; i < N; i++) {
        LONG k = ((i * 7919) % N) * 2;
        LONG v = k * 3 + 1;
        CHECK(f_JetPrepareUpdate(ses, tbl, 0 /* JET_prepInsert */) == 0);
        CHECK(f_JetSetColumn(ses, tbl, c_key, &k, sizeof k, 0, NULL) == 0);
        CHECK(f_JetSetColumn(ses, tbl, c_val, &v, sizeof v, 0, NULL) == 0);
        CHECK(f_JetUpdate(ses, tbl, NULL, 0, NULL) == 0);
    }
    CHECK(f_JetCommitTransaction(ses, 0) == 0);

    /* Full scan via JetMove(Next) on ascending PK */
    CHECK(f_JetSetCurrentIndexW(ses, tbl, L"PK") == 0);
    CHECK(f_JetMove(ses, tbl, (LONG)0x80000000u /* JET_MoveFirst */, 0) == 0);
    int scanned = 0;
    LONG prev_k = -1;
    for (;;) {
        LONG k = -1, v = -1;
        ULONG act = 0;
        CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &k, sizeof k, &act, 0, NULL) == 0 && act == 4);
        CHECK(f_JetRetrieveColumn(ses, tbl, c_val, &v, sizeof v, &act, 0, NULL) == 0 && act == 4);
        if (k != scanned * 2 || v != k * 3 + 1 || k <= prev_k) {
            CHECK(k == scanned * 2);
            break;
        }
        prev_k = k;
        scanned++;
        LONG mr = f_JetMove(ses, tbl, 1 /* JET_MoveNext */, 0);
        if (mr != 0) {
            CHECK(mr == -1603 /* JET_errNoCurrentRecord */);
            break;
        }
    }
    CHECK(scanned == N);

    /* JetIndexRecordCount from first record */
    CHECK(f_JetMove(ses, tbl, (LONG)0x80000000u, 0) == 0);
    ULONG rec_cnt = 0;
    CHECK(f_JetIndexRecordCount(ses, tbl, &rec_cnt, 0) == 0 && rec_cnt == (ULONG)N);

    /* JetSeek: EQ, GE, GT, LE, LT on hits and gaps (odd numbers are absent) */
    for (int i = 0; i < 500; i++) {
        LONG hit = (i * 9) * 2; /* 0..8982, even */
        LONG got = -1;
        ULONG act = 0;
        CHECK(f_JetMakeKey(ses, tbl, &hit, sizeof hit, 1 /* JET_bitNewKey */) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x01 /* JET_bitSeekEQ */) == 0);
        CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &got, sizeof got, &act, 0, NULL) == 0 && got == hit);

        LONG miss = hit + 1; /* odd, strictly between hit and hit+2 */
        CHECK(f_JetMakeKey(ses, tbl, &miss, sizeof miss, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x01 /* EQ */) == -1601 /* JET_errRecordNotFound */);

        CHECK(f_JetMakeKey(ses, tbl, &miss, sizeof miss, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x08 /* GE */) == 1039 /* JET_wrnSeekNotEqual */);
        CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &got, sizeof got, &act, 0, NULL) == 0 && got == hit + 2);

        CHECK(f_JetMakeKey(ses, tbl, &hit, sizeof hit, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x10 /* GT */) == 0);
        CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &got, sizeof got, &act, 0, NULL) == 0 && got == hit + 2);

        CHECK(f_JetMakeKey(ses, tbl, &miss, sizeof miss, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x04 /* LE */) == 1039 /* JET_wrnSeekNotEqual */);
        CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &got, sizeof got, &act, 0, NULL) == 0 && got == hit);

        if (hit > 0) {
            CHECK(f_JetMakeKey(ses, tbl, &hit, sizeof hit, 1) == 0);
            CHECK(f_JetSeek(ses, tbl, 0x02 /* LT */) == 0);
            CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &got, sizeof got, &act, 0, NULL) == 0 && got == hit - 2);
        }
    }

    /* Descending index seek check */
    CHECK(f_JetSetCurrentIndexW(ses, tbl, L"ByKDesc") == 0);
    {
        LONG k_mid = 1001, got = -1;
        ULONG act = 0;
        /* In descending order, keys go 9998, 9996, ..., 1002, 1000, ...: GE(1001) finds 1000 */
        CHECK(f_JetMakeKey(ses, tbl, &k_mid, sizeof k_mid, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x08 /* GE */) == 1039);
        CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &got, sizeof got, &act, 0, NULL) == 0 && got == 1000);
        /* LE(1001) in descending order finds 1002 */
        CHECK(f_JetMakeKey(ses, tbl, &k_mid, sizeof k_mid, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x04 /* LE */) == 1039);
        CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &got, sizeof got, &act, 0, NULL) == 0 && got == 1002);
    }

    /* Update + Delete cache invalidation + Rollback cache invalidation */
    CHECK(f_JetSetCurrentIndexW(ses, tbl, L"PK") == 0);
    CHECK(f_JetBeginTransaction(ses) == 0);
    {
        LONG k = 100, new_k = 100001, got = -1;
        ULONG act = 0;
        CHECK(f_JetMakeKey(ses, tbl, &k, sizeof k, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x01) == 0);
        CHECK(f_JetPrepareUpdate(ses, tbl, 2 /* JET_prepReplace */) == 0);
        CHECK(f_JetSetColumn(ses, tbl, c_key, &new_k, sizeof new_k, 0, NULL) == 0);
        CHECK(f_JetUpdate(ses, tbl, NULL, 0, NULL) == 0);

        /* Old key gone, new key at end of index */
        CHECK(f_JetMakeKey(ses, tbl, &k, sizeof k, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x01) == -1601);
        CHECK(f_JetMakeKey(ses, tbl, &new_k, sizeof new_k, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x01) == 0);
        CHECK(f_JetMove(ses, tbl, 0x7fffffff /* JET_MoveLast */, 0) == 0);
        CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &got, sizeof got, &act, 0, NULL) == 0 && got == new_k);

        /* Delete row 200 and verify JetMove(Next) lands on 202 */
        LONG kdel = 200;
        CHECK(f_JetMakeKey(ses, tbl, &kdel, sizeof kdel, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x01) == 0);
        CHECK(f_JetDelete(ses, tbl) == 0);
        CHECK(f_JetMove(ses, tbl, 1, 0) == 0);
        CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &got, sizeof got, &act, 0, NULL) == 0 && got == 202);
    }
    /* Rollback restores both 100 and 200 and removes 100001 */
    CHECK(f_JetRollback(ses, 0) == 0);
    {
        LONG k100 = 100, k200 = 200, knew = 100001, got = -1;
        ULONG act = 0;
        CHECK(f_JetMakeKey(ses, tbl, &k100, sizeof k100, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x01) == 0);
        CHECK(f_JetRetrieveColumn(ses, tbl, c_key, &got, sizeof got, &act, 0, NULL) == 0 && got == 100);
        CHECK(f_JetMakeKey(ses, tbl, &k200, sizeof k200, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x01) == 0);
        CHECK(f_JetMakeKey(ses, tbl, &knew, sizeof knew, 1) == 0);
        CHECK(f_JetSeek(ses, tbl, 0x01) == -1601);
    }

    CHECK(f_JetCloseTable(ses, tbl) == 0);
    CHECK(f_JetCloseDatabase(ses, dbid, 0) == 0);
    CHECK(f_JetEndSession(ses, 0) == 0);
    CHECK(f_JetTerm(inst) == 0);
    DeleteFileW(db);
    printf("esent: %lums\n", (unsigned long)elapsed_ms(t0));
}

/* ============================================================================
 * 2. MSXML DOM: 15,000 children via nextNode(), get_item(i), IEnumVARIANT::Next(),
 *    reverse walk, live insert/remove mid-iteration, plus AttrMap iteration
 * ============================================================================ */
static void test_msxml(void)
{
    DWORD t0 = GetTickCount();
    static const GUID clsid_doc60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
    IXMLDOMDocument2 *doc = NULL;
    CHECK(CoCreateInstance(&clsid_doc60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc);
    if (!doc) return;
    IXMLDOMDocument2_put_async(doc, VARIANT_FALSE);

    const int N = 15000;
    size_t cap = (size_t)N * 16 + 64;
    WCHAR *xml = (WCHAR *)malloc(cap * sizeof(WCHAR));
    CHECK(xml != NULL);
    if (!xml) { IXMLDOMDocument2_Release(doc); return; }
    WCHAR *p = xml;
    wcscpy(p, L"<r>"); p += 3;
    for (int i = 0; i < N; i++) {
        p += swprintf(p, 24, L"<e>%d</e>", i);
    }
    wcscpy(p, L"</r>");

    BSTR bxml = SysAllocString(xml);
    free(xml);
    VARIANT_BOOL ok = VARIANT_FALSE;
    CHECK(IXMLDOMDocument2_loadXML(doc, bxml, &ok) == S_OK && ok == VARIANT_TRUE);
    SysFreeString(bxml);

    IXMLDOMElement *root = NULL;
    CHECK(IXMLDOMDocument2_get_documentElement(doc, &root) == S_OK && root);
    IXMLDOMNodeList *list = NULL;
    CHECK(IXMLDOMElement_get_childNodes(root, &list) == S_OK && list);

    LONG len = 0;
    CHECK(IXMLDOMNodeList_get_length(list, &len) == S_OK && len == N);

    /* Forward nextNode() across all 15,000 nodes */
    int cnt = 0;
    IXMLDOMNode *node = NULL;
    while (IXMLDOMNodeList_nextNode(list, &node) == S_OK && node) {
        if (cnt == 0 || cnt == N - 1) {
            BSTR txt = NULL;
            CHECK(IXMLDOMNode_get_text(node, &txt) == S_OK && txt);
            WCHAR exp[16]; swprintf(exp, 16, L"%d", cnt);
            CHECK(txt && wcscmp(txt, exp) == 0);
            SysFreeString(txt);
        }
        IXMLDOMNode_Release(node);
        node = NULL;
        cnt++;
    }
    CHECK(cnt == N);

    /* Forward get_item(i) across all 15,000 nodes + reverse step */
    for (int i = 0; i < N; i++) {
        IXMLDOMNode *n = NULL;
        if (IXMLDOMNodeList_get_item(list, i, &n) != S_OK || !n) {
            CHECK(0);
            break;
        }
        IXMLDOMNode_Release(n);
    }
    for (int i = N - 1; i >= N - 500; i--) {
        IXMLDOMNode *n = NULL;
        CHECK(IXMLDOMNodeList_get_item(list, i, &n) == S_OK && n);
        if (i == N - 500 && n) {
            BSTR txt = NULL;
            CHECK(IXMLDOMNode_get_text(n, &txt) == S_OK && txt);
            WCHAR exp[16]; swprintf(exp, 16, L"%d", i);
            CHECK(txt && wcscmp(txt, exp) == 0);
            SysFreeString(txt);
        }
        if (n) IXMLDOMNode_Release(n);
    }

    /* IEnumVARIANT::Next() across all 15,000 nodes */
    IUnknown *eunk = NULL;
    IEnumVARIANT *ev = NULL;
    CHECK(IXMLDOMNodeList__newEnum(list, &eunk) == S_OK && eunk);
    if (eunk) {
        CHECK(IUnknown_QueryInterface(eunk, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev);
        IUnknown_Release(eunk);
    }
    if (ev) {
        int ecnt = 0;
        VARIANT batch[64];
        ULONG got = 0;
        for (;;) {
            HRESULT hr = IEnumVARIANT_Next(ev, 64, batch, &got);
            for (ULONG j = 0; j < got; j++) VariantClear(&batch[j]);
            ecnt += (int)got;
            if (hr != S_OK || got == 0) break;
        }
        CHECK(ecnt == N);
        IEnumVARIANT_Release(ev);
    }

    /* Live mid-iteration insert & remove must invalidate cache immediately */
    CHECK(IXMLDOMNodeList_reset(list) == S_OK);
    IXMLDOMNode *n0 = NULL, *n1 = NULL, *n2 = NULL;
    CHECK(IXMLDOMNodeList_nextNode(list, &n0) == S_OK && n0); /* 0, live_next -> 1 */
    CHECK(IXMLDOMNodeList_get_item(list, 1, &n1) == S_OK && n1); /* cache at idx=1 */
    /* Insert a new element before n1 */
    IXMLDOMElement *ins = NULL;
    BSTR tag_x = SysAllocString(L"x");
    CHECK(IXMLDOMDocument2_createElement(doc, tag_x, &ins) == S_OK && ins);
    SysFreeString(tag_x);
    VARIANT vref; VariantInit(&vref); vref.vt = VT_UNKNOWN; vref.punkVal = (IUnknown *)n1;
    IXMLDOMNode *inserted = NULL;
    CHECK(IXMLDOMElement_insertBefore(root, (IXMLDOMNode *)ins, vref, &inserted) == S_OK && inserted);
    /* Length must reflect N+1 and item(1) must be "x", not stale cached n1! */
    CHECK(IXMLDOMNodeList_get_length(list, &len) == S_OK && len == N + 1);
    IXMLDOMNode *chk1 = NULL;
    CHECK(IXMLDOMNodeList_get_item(list, 1, &chk1) == S_OK && chk1);
    if (chk1) {
        BSTR nm = NULL;
        CHECK(IXMLDOMNode_get_nodeName(chk1, &nm) == S_OK && nm && wcscmp(nm, L"x") == 0);
        SysFreeString(nm);
        IXMLDOMNode_Release(chk1);
    }
    /* Remove n1 (which live_next pointed to!) -> live nextNode() must notice unlink and return S_FALSE */
    IXMLDOMNode *rem = NULL;
    CHECK(IXMLDOMElement_removeChild(root, n1, &rem) == S_OK && rem);
    CHECK(IXMLDOMNodeList_get_length(list, &len) == S_OK && len == N);
    CHECK(IXMLDOMNodeList_nextNode(list, &n2) == S_FALSE && n2 == NULL);
    if (rem) IXMLDOMNode_Release(rem);
    if (inserted) IXMLDOMNode_Release(inserted);
    if (ins) IXMLDOMElement_Release(ins);
    if (n1) IXMLDOMNode_Release(n1);
    if (n0) IXMLDOMNode_Release(n0);

    /* AttrMap: 500 attributes sequential get_item + removeNamedItem invalidation */
    for (int i = 0; i < 500; i++) {
        WCHAR an[16]; swprintf(an, 16, L"a%d", i);
        BSTR ba = SysAllocString(an);
        VARIANT vv; VariantInit(&vv); vv.vt = VT_I4; vv.lVal = i;
        CHECK(IXMLDOMElement_setAttribute(root, ba, vv) == S_OK);
        SysFreeString(ba);
    }
    IXMLDOMNamedNodeMap *amap = NULL;
    CHECK(IXMLDOMElement_get_attributes(root, &amap) == S_OK && amap);
    if (amap) {
        LONG alen = 0;
        CHECK(IXMLDOMNamedNodeMap_get_length(amap, &alen) == S_OK && alen == 500);
        for (int i = 0; i < 500; i++) {
            IXMLDOMNode *an = NULL;
            if (IXMLDOMNamedNodeMap_get_item(amap, i, &an) != S_OK || !an) { CHECK(0); break; }
            IXMLDOMNode_Release(an);
        }
        BSTR ba0 = SysAllocString(L"a0");
        IXMLDOMNode *ra = NULL;
        CHECK(IXMLDOMNamedNodeMap_removeNamedItem(amap, ba0, &ra) == S_OK && ra);
        SysFreeString(ba0);
        if (ra) IXMLDOMNode_Release(ra);
        CHECK(IXMLDOMNamedNodeMap_get_length(amap, &alen) == S_OK && alen == 499);
        IXMLDOMNode *first_a = NULL;
        CHECK(IXMLDOMNamedNodeMap_get_item(amap, 0, &first_a) == S_OK && first_a);
        if (first_a) {
            BSTR nm = NULL;
            CHECK(IXMLDOMNode_get_nodeName(first_a, &nm) == S_OK && nm && wcscmp(nm, L"a1") == 0);
            SysFreeString(nm);
            IXMLDOMNode_Release(first_a);
        }
        IXMLDOMNamedNodeMap_Release(amap);
    }

    IXMLDOMNodeList_Release(list);
    IXMLDOMElement_Release(root);
    IXMLDOMDocument2_Release(doc);
    printf("msxml: %lums\n", (unsigned long)elapsed_ms(t0));
}

/* ============================================================================
 * 3. WinRT Windows.Data.Json: 15,000-key JSON parse + lookup + replace +
 *    Stringify order preservation
 * ============================================================================ */
typedef void *HSTRING_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspVtbl_;

typedef struct IJsonVal_ IJsonVal_;
typedef struct IJsonObj_ IJsonObj_;

typedef struct {
    IInspVtbl_ base;
    HRESULT (WINAPI *get_ValueType)(void *, int32_t *);
    HRESULT (WINAPI *Stringify)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetString)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetNumber)(void *, double *);
    HRESULT (WINAPI *GetBoolean)(void *, uint8_t *);
    HRESULT (WINAPI *GetArray)(void *, void **);
    HRESULT (WINAPI *GetObject)(void *, IJsonObj_ **);
} IJsonValVtbl_;
struct IJsonVal_ { const IJsonValVtbl_ *v; };

typedef struct {
    IInspVtbl_ base;
    HRESULT (WINAPI *GetNamedValue)(void *, HSTRING_, IJsonVal_ **);
    HRESULT (WINAPI *SetNamedValue)(void *, HSTRING_, IJsonVal_ *);
    HRESULT (WINAPI *GetNamedObject)(void *, HSTRING_, IJsonObj_ **);
    HRESULT (WINAPI *GetNamedArray)(void *, HSTRING_, void **);
    HRESULT (WINAPI *GetNamedString)(void *, HSTRING_, HSTRING_ *);
    HRESULT (WINAPI *GetNamedNumber)(void *, HSTRING_, double *);
    HRESULT (WINAPI *GetNamedBoolean)(void *, HSTRING_, uint8_t *);
} IJsonObjVtbl_;
struct IJsonObj_ { const IJsonObjVtbl_ *v; };

typedef struct {
    IInspVtbl_ base;
    HRESULT (WINAPI *Parse)(void *, HSTRING_, IJsonVal_ **);
    HRESULT (WINAPI *TryParse)(void *, HSTRING_, IJsonVal_ **, uint8_t *);
    HRESULT (WINAPI *CreateBooleanValue)(void *, uint8_t, IJsonVal_ **);
    HRESULT (WINAPI *CreateNumberValue)(void *, double, IJsonVal_ **);
    HRESULT (WINAPI *CreateStringValue)(void *, HSTRING_, IJsonVal_ **);
} IJsonValStaticsVtbl_;
typedef struct { const IJsonValStaticsVtbl_ *v; } IJsonValStatics_;

typedef HRESULT (WINAPI *ro_init_t)(int);
typedef HRESULT (WINAPI *ro_get_af_t)(HSTRING_, REFIID, void **);
typedef HRESULT (WINAPI *w_create_str_t)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *w_del_str_t)(HSTRING_);
typedef const WCHAR *(WINAPI *w_raw_buf_t)(HSTRING_, UINT32 *);

static void test_winrt_json(void)
{
    DWORD t0 = GetTickCount();
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL);
    if (!combase) return;
    ro_init_t pRoInit = (ro_init_t)GetProcAddress(combase, "RoInitialize");
    ro_get_af_t pRoAF = (ro_get_af_t)GetProcAddress(combase, "RoGetActivationFactory");
    w_create_str_t pWCS = (w_create_str_t)GetProcAddress(combase, "WindowsCreateString");
    w_del_str_t pWDS = (w_del_str_t)GetProcAddress(combase, "WindowsDeleteString");
    w_raw_buf_t pWRB = (w_raw_buf_t)GetProcAddress(combase, "WindowsGetStringRawBuffer");
    CHECK(pRoInit && pRoAF && pWCS && pWDS && pWRB);
    if (!pRoAF || !pWCS || !pWDS || !pWRB) return;

    pRoInit(1 /* RO_INIT_MULTITHREADED */);
    static const GUID kIID_IJsonValueStatics = { 0x5F6B544A, 0x2F53, 0x48E1, { 0x91,0xA3,0xF7,0x8B,0x50,0xA6,0x34,0x5C } };
    static const GUID kIID_IJsonValue        = { 0xA3219ECB, 0xF0B3, 0x4DCD, { 0xBE,0xEE,0x19,0xD4,0x8C,0xD3,0xED,0x1E } };

    HSTRING_ cls = NULL;
    pWCS(L"Windows.Data.Json.JsonValue", 27, &cls);
    IJsonValStatics_ *jvs = NULL;
    CHECK(pRoAF(cls, &kIID_IJsonValueStatics, (void **)&jvs) == S_OK && jvs);
    pWDS(cls);
    if (!jvs) return;

    /* Build a 15,000-key JSON object string */
    const int N = 15000;
    size_t cap = (size_t)N * 24 + 64;
    WCHAR *js = (WCHAR *)malloc(cap * sizeof(WCHAR));
    CHECK(js != NULL);
    if (!js) { jvs->v->base.Release(jvs); return; }
    WCHAR *p = js;
    *p++ = L'{';
    for (int i = 0; i < N; i++) {
        if (i > 0) *p++ = L',';
        p += swprintf(p, 32, L"\"k%d\":%d", i, i * 2);
    }
    *p++ = L'}';
    *p = 0;

    HSTRING_ hjs = NULL;
    CHECK(pWCS(js, (UINT32)(p - js), &hjs) == S_OK);
    free(js);

    IJsonVal_ *root_val = NULL;
    CHECK(jvs->v->Parse(jvs, hjs, &root_val) == S_OK && root_val);
    pWDS(hjs);
    if (root_val) {
        IJsonObj_ *obj = NULL;
        CHECK(root_val->v->GetObject(root_val, &obj) == S_OK && obj);
        if (obj) {
            /* Lookup many keys across the full range */
            for (int i = 0; i < N; i += 17) {
                WCHAR kb[16];
                int klen = swprintf(kb, 16, L"k%d", i);
                HSTRING_ hk = NULL;
                pWCS(kb, (UINT32)klen, &hk);
                double got = -1.0;
                CHECK(obj->v->GetNamedNumber(obj, hk, &got) == S_OK && got == (double)(i * 2));
                pWDS(hk);
            }
            /* Replace an early key & verify value updated AND insertion order preserved in Stringify */
            HSTRING_ hk0 = NULL, hk_end = NULL;
            pWCS(L"k0", 2, &hk0);
            pWCS(L"k_new", 5, &hk_end);
            IJsonVal_ *v999 = NULL, *v777 = NULL;
            CHECK(jvs->v->CreateNumberValue(jvs, 999.0, &v999) == S_OK);
            CHECK(jvs->v->CreateNumberValue(jvs, 777.0, &v777) == S_OK);
            CHECK(obj->v->SetNamedValue(obj, hk0, v999) == S_OK);
            CHECK(obj->v->SetNamedValue(obj, hk_end, v777) == S_OK);
            double got0 = 0.0, got_new = 0.0;
            CHECK(obj->v->GetNamedNumber(obj, hk0, &got0) == S_OK && got0 == 999.0);
            CHECK(obj->v->GetNamedNumber(obj, hk_end, &got_new) == S_OK && got_new == 777.0);

            IJsonVal_ *obj_as_val = NULL;
            CHECK(obj->v->base.QueryInterface(obj, &kIID_IJsonValue, (void **)&obj_as_val) == S_OK && obj_as_val);
            if (obj_as_val) {
                HSTRING_ out_s = NULL;
                CHECK(obj_as_val->v->Stringify(obj_as_val, &out_s) == S_OK && out_s);
                if (out_s) {
                    UINT32 olen = 0;
                    const WCHAR *raw = pWRB(out_s, &olen);
                    /* k0 must still be first (order preserved!) and k_new last */
                    CHECK(raw && olen > 20 && wcsncmp(raw, L"{\"k0\":999,\"k1\":2,", 17) == 0);
                    CHECK(raw && olen > 14 && wcscmp(raw + olen - 12, L"\"k_new\":777}") == 0);
                    pWDS(out_s);
                }
                obj_as_val->v->base.Release(obj_as_val);
            }
            if (v999) v999->v->base.Release(v999);
            if (v777) v777->v->base.Release(v777);
            pWDS(hk0); pWDS(hk_end);
            obj->v->base.Release(obj);
        }
        root_val->v->base.Release(root_val);
    }
    jvs->v->base.Release(jvs);
    printf("winrt_json: %lums\n", (unsigned long)elapsed_ms(t0));
}

/* ============================================================================
 * 4. Scripting.Dictionary (10,000 keys add/lookup/rename/remove/CompareMode)
 *    & JScript ScriptDispatchObj (10,000 properties via IDispatchEx)
 * ============================================================================ */
typedef struct IDictionary_c IDictionary_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDictionary_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDictionary_c *);
    ULONG   (WINAPI *Release)(IDictionary_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDictionary_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDictionary_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IDictionary_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDictionary_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *putref_Item)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *put_Item)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Item)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Add)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Count)(IDictionary_c *, LONG *);
    HRESULT (WINAPI *Exists)(IDictionary_c *, VARIANT *, VARIANT_BOOL *);
    HRESULT (WINAPI *Items)(IDictionary_c *, VARIANT *);
    HRESULT (WINAPI *put_Key)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Keys)(IDictionary_c *, VARIANT *);
    HRESULT (WINAPI *Remove)(IDictionary_c *, VARIANT *);
    HRESULT (WINAPI *RemoveAll)(IDictionary_c *);
    HRESULT (WINAPI *put_CompareMode)(IDictionary_c *, LONG);
    HRESULT (WINAPI *get_CompareMode)(IDictionary_c *, LONG *);
    HRESULT (WINAPI *_NewEnum)(IDictionary_c *, IUnknown **);
    HRESULT (WINAPI *get_HashVal)(IDictionary_c *, VARIANT *, VARIANT *);
} IDictionaryVtbl_c;
struct IDictionary_c { const IDictionaryVtbl_c *lpVtbl; };

typedef struct IActiveScript_c IActiveScript_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScript_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScript_c *);
    ULONG   (WINAPI *Release)(IActiveScript_c *);
    HRESULT (WINAPI *SetScriptSite)(IActiveScript_c *, void *);
    HRESULT (WINAPI *GetScriptSite)(IActiveScript_c *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(IActiveScript_c *, LONG);
    HRESULT (WINAPI *GetScriptState)(IActiveScript_c *, LONG *);
    HRESULT (WINAPI *Close)(IActiveScript_c *);
    HRESULT (WINAPI *AddNamedItem)(IActiveScript_c *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(IActiveScript_c *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(IActiveScript_c *, LPCOLESTR, IDispatch **);
} IActiveScriptVtbl_c;
struct IActiveScript_c { const IActiveScriptVtbl_c *lpVtbl; };

typedef struct IActiveScriptParse_c IActiveScriptParse_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptParse_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptParse_c *);
    ULONG   (WINAPI *Release)(IActiveScriptParse_c *);
    HRESULT (WINAPI *InitNew)(IActiveScriptParse_c *);
    HRESULT (WINAPI *AddScriptlet)(IActiveScriptParse_c *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(IActiveScriptParse_c *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParseVtbl_c;
struct IActiveScriptParse_c { const IActiveScriptParseVtbl_c *lpVtbl; };

typedef struct IDispatchEx_c IDispatchEx_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDispatchEx_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispatchEx_c *);
    ULONG   (WINAPI *Release)(IDispatchEx_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDispatchEx_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDispatchEx_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IDispatchEx_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDispatchEx_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDispID)(IDispatchEx_c *, BSTR, DWORD, DISPID *);
    HRESULT (WINAPI *InvokeEx)(IDispatchEx_c *, DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, void *);
    HRESULT (WINAPI *DeleteMemberByName)(IDispatchEx_c *, BSTR, DWORD);
    HRESULT (WINAPI *DeleteMemberByDispID)(IDispatchEx_c *, DISPID);
    HRESULT (WINAPI *GetMemberProperties)(IDispatchEx_c *, DISPID, DWORD, DWORD *);
    HRESULT (WINAPI *GetMemberName)(IDispatchEx_c *, DISPID, BSTR *);
    HRESULT (WINAPI *GetNextDispID)(IDispatchEx_c *, DWORD, DISPID, DISPID *);
    HRESULT (WINAPI *GetNameSpaceParent)(IDispatchEx_c *, IUnknown **);
} IDispatchExVtbl_c;
struct IDispatchEx_c { const IDispatchExVtbl_c *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLCID)(void *, LCID *);
    HRESULT (WINAPI *GetItemInfo)(void *, LPCOLESTR, DWORD, IUnknown **, void **);
    HRESULT (WINAPI *GetDocVersionString)(void *, BSTR *);
    HRESULT (WINAPI *OnScriptTerminate)(void *, const VARIANT *, const EXCEPINFO *);
    HRESULT (WINAPI *OnStateChange)(void *, LONG);
    HRESULT (WINAPI *OnScriptError)(void *, void *);
    HRESULT (WINAPI *OnEnterScript)(void *);
    HRESULT (WINAPI *OnLeaveScript)(void *);
} DummySiteVtbl;

static HRESULT WINAPI ds_qi(void *s, REFIID iid, void **out) { (void)iid; *out = s; return S_OK; }
static ULONG WINAPI ds_ar(void *s) { (void)s; return 1; }
static HRESULT WINAPI ds_lcid(void *s, LCID *p) { (void)s; *p = 0x0409; return S_OK; }
static HRESULT WINAPI ds_item(void *s, LPCOLESTR n, DWORD m, IUnknown **u, void **t) { (void)s; (void)n; (void)m; (void)u; (void)t; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI ds_ver(void *s, BSTR *b) { (void)s; *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ds_term(void *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI ds_st(void *s, LONG st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI ds_err(void *s, void *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI ds_void(void *s) { (void)s; return S_OK; }
static const DummySiteVtbl g_dummy_site_vtbl = { ds_qi, ds_ar, ds_ar, ds_lcid, ds_item, ds_ver, ds_term, ds_st, ds_err, ds_void, ds_void };
typedef struct { const DummySiteVtbl *lpVtbl; } DummySite;

static void test_dictionary_and_script(void)
{
    DWORD t0 = GetTickCount();
    static const GUID clsid_dict = { 0xEE09B103, 0x97E0, 0x11CF, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } };
    static const GUID iid_dict   = { 0x42C642C1, 0x97E1, 0x11CF, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } };
    static const GUID clsid_js   = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
    static const GUID clsid_vbs  = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
    static const GUID iid_as     = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
    static const GUID iid_dispex = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93, 0x37, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9 } };
#ifdef _WIN64
    static const GUID iid_asp    = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
    static const GUID iid_asp    = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

    /* Part A: Scripting.Dictionary 10,000 keys (BinaryCompare + TextCompare + rename + remove) */
    IDictionary_c *d = NULL;
    CHECK(CoCreateInstance(&clsid_dict, NULL, CLSCTX_INPROC_SERVER, &iid_dict, (void **)&d) == S_OK && d);
    if (d) {
        const int N = 10000;
        for (int i = 0; i < N; i++) {
            WCHAR kb[24]; swprintf(kb, 24, L"Key_%d", i);
            VARIANT vk, vv;
            VariantInit(&vk); vk.vt = VT_BSTR; vk.bstrVal = SysAllocString(kb);
            VariantInit(&vv); vv.vt = VT_I4; vv.lVal = i;
            CHECK(d->lpVtbl->Add(d, &vk, &vv) == S_OK);
            VariantClear(&vk);
        }
        LONG cnt = 0;
        CHECK(d->lpVtbl->get_Count(d, &cnt) == S_OK && cnt == N);

        /* Duplicate check + BinaryCompare case sensitivity */
        {
            VARIANT vk_lo, vk_hi, vv;
            VariantInit(&vk_lo); vk_lo.vt = VT_BSTR; vk_lo.bstrVal = SysAllocString(L"key_5");
            VariantInit(&vk_hi); vk_hi.vt = VT_BSTR; vk_hi.bstrVal = SysAllocString(L"Key_5");
            VariantInit(&vv); vv.vt = VT_I4; vv.lVal = 999;
            VARIANT_BOOL ex = VARIANT_TRUE;
            CHECK(d->lpVtbl->Exists(d, &vk_lo, &ex) == S_OK && ex == VARIANT_FALSE);
            CHECK(d->lpVtbl->Exists(d, &vk_hi, &ex) == S_OK && ex == VARIANT_TRUE);
            CHECK(d->lpVtbl->Add(d, &vk_hi, &vv) == (HRESULT)0x800A01C9); /* duplicate */
            VariantClear(&vk_lo); VariantClear(&vk_hi);
        }

        /* Rename Key_0 -> Key_Renamed, remove 5,000 even keys, verify count & order */
        {
            VARIANT kold, knew;
            VariantInit(&kold); kold.vt = VT_BSTR; kold.bstrVal = SysAllocString(L"Key_0");
            VariantInit(&knew); knew.vt = VT_BSTR; knew.bstrVal = SysAllocString(L"Key_Renamed");
            CHECK(d->lpVtbl->put_Key(d, &kold, &knew) == S_OK);
            VARIANT out; VariantInit(&out);
            CHECK(d->lpVtbl->get_Item(d, &knew, &out) == S_OK && out.vt == VT_I4 && out.lVal == 0);
            VariantClear(&out);
            VariantClear(&kold); VariantClear(&knew);
        }
        for (int i = 2; i < N; i += 2) {
            WCHAR kb[24]; swprintf(kb, 24, L"Key_%d", i);
            VARIANT vk; VariantInit(&vk); vk.vt = VT_BSTR; vk.bstrVal = SysAllocString(kb);
            CHECK(d->lpVtbl->Remove(d, &vk) == S_OK);
            VariantClear(&vk);
        }
        CHECK(d->lpVtbl->get_Count(d, &cnt) == S_OK && cnt == N / 2 + 1);
        /* Verify Keys() preserved insertion order: [0]="Key_Renamed", [1]="Key_1", [2]="Key_3" */
        {
            VARIANT keys_v; VariantInit(&keys_v);
            CHECK(d->lpVtbl->Keys(d, &keys_v) == S_OK && keys_v.vt == (VT_ARRAY | VT_VARIANT));
            if (keys_v.vt == (VT_ARRAY | VT_VARIANT) && keys_v.parray) {
                VARIANT *elems = NULL;
                CHECK(SafeArrayAccessData(keys_v.parray, (void **)&elems) == S_OK && elems);
                if (elems) {
                    CHECK(elems[0].vt == VT_BSTR && wcscmp(elems[0].bstrVal, L"Key_Renamed") == 0);
                    CHECK(elems[1].vt == VT_BSTR && wcscmp(elems[1].bstrVal, L"Key_1") == 0);
                    CHECK(elems[2].vt == VT_BSTR && wcscmp(elems[2].bstrVal, L"Key_3") == 0);
                    SafeArrayUnaccessData(keys_v.parray);
                }
            }
            VariantClear(&keys_v);
        }

        /* RemoveAll + switch to TextCompare (1) + verify case-insensitive lookup & -0.0 == +0.0 */
        CHECK(d->lpVtbl->RemoveAll(d) == S_OK);
        CHECK(d->lpVtbl->put_CompareMode(d, 1) == S_OK);
        {
            VARIANT k1, k2, v1, out;
            VariantInit(&k1); k1.vt = VT_BSTR; k1.bstrVal = SysAllocString(L"Alpha");
            VariantInit(&k2); k2.vt = VT_BSTR; k2.bstrVal = SysAllocString(L"ALPHA");
            VariantInit(&v1); v1.vt = VT_I4; v1.lVal = 42;
            CHECK(d->lpVtbl->Add(d, &k1, &v1) == S_OK);
            VariantInit(&out);
            CHECK(d->lpVtbl->get_Item(d, &k2, &out) == S_OK && out.vt == VT_I4 && out.lVal == 42);
            VariantClear(&out); VariantClear(&k1); VariantClear(&k2);

            VARIANT kz1, kz2;
            VariantInit(&kz1); kz1.vt = VT_R8; kz1.dblVal = 0.0;
            VariantInit(&kz2); kz2.vt = VT_R8; kz2.dblVal = -0.0;
            CHECK(d->lpVtbl->Add(d, &kz1, &v1) == S_OK);
            VARIANT_BOOL ex = VARIANT_FALSE;
            CHECK(d->lpVtbl->Exists(d, &kz2, &ex) == S_OK && ex == VARIANT_TRUE);
        }
        d->lpVtbl->Release(d);
    }

    /* Part B: JScript ScriptDispatchObj: 10,000 properties via IDispatchEx */
    DummySite site = { &g_dummy_site_vtbl };
    IActiveScript_c *as = NULL;
    CHECK(CoCreateInstance(&clsid_js, NULL, CLSCTX_INPROC_SERVER, &iid_as, (void **)&as) == S_OK && as);
    if (as) {
        CHECK(as->lpVtbl->SetScriptSite(as, &site) == S_OK);
        IActiveScriptParse_c *asp = NULL;
        CHECK(as->lpVtbl->QueryInterface(as, &iid_asp, (void **)&asp) == S_OK && asp);
        if (asp) {
            CHECK(asp->lpVtbl->InitNew(asp) == S_OK);
            CHECK(as->lpVtbl->SetScriptState(as, 1 /* SCRIPTSTATE_STARTED */) == S_OK);
            IDispatch *gdisp = NULL;
            CHECK(as->lpVtbl->GetScriptDispatch(as, NULL, &gdisp) == S_OK && gdisp);
            if (gdisp) {
                IDispatchEx_c *dex = NULL;
                CHECK(IDispatch_QueryInterface(gdisp, &iid_dispex, (void **)&dex) == S_OK && dex);
                if (dex) {
                    const int N = 10000;
                    DISPID *ids = (DISPID *)malloc((size_t)N * sizeof(DISPID));
                    CHECK(ids != NULL);
                    if (ids) {
                        for (int i = 0; i < N; i++) {
                            WCHAR nb[24]; swprintf(nb, 24, L"p_%d", i);
                            BSTR bn = SysAllocString(nb);
                            DISPID id = -1;
                            CHECK(dex->lpVtbl->GetDispID(dex, bn, 2 /* fdexNameEnsure */, &id) == S_OK && id > 0);
                            ids[i] = id;
                            SysFreeString(bn);
                            VARIANT val; VariantInit(&val); val.vt = VT_I4; val.lVal = i + 100;
                            DISPID put_id = DISPID_PROPERTYPUT;
                            DISPPARAMS dp = { &val, &put_id, 1, 1 };
                            CHECK(dex->lpVtbl->InvokeEx(dex, id, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL) == S_OK);
                        }
                        /* Read back via GetDispID + InvokeEx */
                        for (int i = 0; i < N; i += 19) {
                            WCHAR nb[24]; swprintf(nb, 24, L"p_%d", i);
                            BSTR bn = SysAllocString(nb);
                            DISPID id = -1;
                            CHECK(dex->lpVtbl->GetDispID(dex, bn, 0, &id) == S_OK && id == ids[i]);
                            SysFreeString(bn);
                            VARIANT res; VariantInit(&res);
                            DISPPARAMS dp = { NULL, NULL, 0, 0 };
                            CHECK(dex->lpVtbl->InvokeEx(dex, id, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL) == S_OK);
                            CHECK(res.vt == VT_I4 && res.lVal == i + 100);
                            VariantClear(&res);
                        }
                        /* Delete p_0 by name, p_1 by dispid, verify gone and GetNextDispID enumerates fast */
                        BSTR bp0 = SysAllocString(L"p_0");
                        CHECK(dex->lpVtbl->DeleteMemberByName(dex, bp0, 0) == S_OK);
                        DISPID chk = 0;
                        CHECK(dex->lpVtbl->GetDispID(dex, bp0, 0, &chk) == DISP_E_UNKNOWNNAME);
                        SysFreeString(bp0);
                        CHECK(dex->lpVtbl->DeleteMemberByDispID(dex, ids[1]) == S_OK);
                        DWORD props_f = 0;
                        CHECK(dex->lpVtbl->GetMemberProperties(dex, ids[1], 0, &props_f) == DISP_E_MEMBERNOTFOUND);

                        int enum_cnt = 0;
                        DISPID cur = -1;
                        while (dex->lpVtbl->GetNextDispID(dex, 0, cur, &cur) == S_OK) enum_cnt++;
                        CHECK(enum_cnt >= N - 2);
                        free(ids);
                    }
                    dex->lpVtbl->Release(dex);
                }
                IDispatch_Release(gdisp);
            }
            asp->lpVtbl->Release(asp);
        }
        as->lpVtbl->Close(as);
        as->lpVtbl->Release(as);
    }

    /* Part C: VBScript ScriptDispatchObj case-insensitive O(1) lookup */
    IActiveScript_c *vbs = NULL;
    CHECK(CoCreateInstance(&clsid_vbs, NULL, CLSCTX_INPROC_SERVER, &iid_as, (void **)&vbs) == S_OK && vbs);
    if (vbs) {
        CHECK(vbs->lpVtbl->SetScriptSite(vbs, &site) == S_OK);
        IActiveScriptParse_c *asp = NULL;
        CHECK(vbs->lpVtbl->QueryInterface(vbs, &iid_asp, (void **)&asp) == S_OK && asp);
        if (asp) {
            CHECK(asp->lpVtbl->InitNew(asp) == S_OK);
            CHECK(vbs->lpVtbl->SetScriptState(vbs, 1) == S_OK);
            IDispatch *gdisp = NULL;
            CHECK(vbs->lpVtbl->GetScriptDispatch(vbs, NULL, &gdisp) == S_OK && gdisp);
            if (gdisp) {
                IDispatchEx_c *dex = NULL;
                CHECK(IDispatch_QueryInterface(gdisp, &iid_dispex, (void **)&dex) == S_OK && dex);
                if (dex) {
                    BSTR bn1 = SysAllocString(L"MyVar_1");
                    BSTR bn2 = SysAllocString(L"myvar_1");
                    DISPID id1 = -1, id2 = -1;
                    CHECK(dex->lpVtbl->GetDispID(dex, bn1, 2, &id1) == S_OK && id1 > 0);
                    CHECK(dex->lpVtbl->GetDispID(dex, bn2, 0, &id2) == S_OK && id2 == id1);
                    CHECK(dex->lpVtbl->DeleteMemberByName(dex, bn2, 0) == S_OK);
                    CHECK(dex->lpVtbl->GetDispID(dex, bn1, 0, &id2) == DISP_E_UNKNOWNNAME);
                    SysFreeString(bn1); SysFreeString(bn2);
                    dex->lpVtbl->Release(dex);
                }
                IDispatch_Release(gdisp);
            }
            asp->lpVtbl->Release(asp);
        }
        vbs->lpVtbl->Close(vbs);
        vbs->lpVtbl->Release(vbs);
    }
    printf("dict_script: %lums\n", (unsigned long)elapsed_ms(t0));
}

/* ============================================================================
 * 5. httpapi chunked decode: burst of 2,000 small chunks (with and without ;ext)
 *    + trailer header through HttpReceiveRequestEntityBody
 * ============================================================================ */
typedef struct {
    unsigned short port;
    char *wire;
    size_t wire_len;
} HttpClientArgs;

static DWORD WINAPI http_client_thread(void *arg)
{
    HttpClientArgs *a = (HttpClientArgs *)arg;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(a->port);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        size_t off = 0;
        while (off < a->wire_len) {
            int chunk = (a->wire_len - off > 16384) ? 16384 : (int)(a->wire_len - off);
            int n = send(s, a->wire + off, chunk, 0);
            if (n <= 0) break;
            off += (size_t)n;
        }
        shutdown(s, SD_SEND);
        char resp[512];
        while (recv(s, resp, sizeof resp, 0) > 0) {}
    }
    closesocket(s);
    return 0;
}

static unsigned short pick_free_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    unsigned short port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        int slen = sizeof sa;
        if (getsockname(s, (struct sockaddr *)&sa, &slen) == 0)
            port = ntohs(sa.sin_port);
    }
    closesocket(s);
    return port;
}

static void test_httpapi_chunked(void)
{
    DWORD t0 = GetTickCount();
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    HTTPAPI_VERSION ver = HTTPAPI_VERSION_1;
    CHECK(HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR);
    HANDLE q = NULL;
    CHECK(HttpCreateHttpHandle(&q, 0) == NO_ERROR && q);
    if (!q) { HttpTerminate(HTTP_INITIALIZE_SERVER, NULL); WSACleanup(); return; }

    WCHAR url[128];
    unsigned short port = 0;
    for (int tries = 0; tries < 32; tries++) {
        port = pick_free_port();
        if (!port) continue;
        swprintf(url, 128, L"http://127.0.0.1:%u/w1268/", (unsigned)port);
        if (HttpAddUrl(q, url, NULL) == NO_ERROR) break;
        port = 0;
    }
    CHECK(port != 0);
    if (!port) { CloseHandle(q); HttpTerminate(HTTP_INITIALIZE_SERVER, NULL); WSACleanup(); return; }

    /* Build chunked request with 2,000 small chunks (alternating plain and ;ext=v) */
    const int NCHUNKS = 2000;
    const int CHUNK_SZ = 8;
    const size_t EXPECT_LEN = (size_t)NCHUNKS * CHUNK_SZ;
    char *expected = (char *)malloc(EXPECT_LEN);
    char *wire = (char *)malloc((size_t)NCHUNKS * 48 + 512);
    CHECK(expected && wire);
    if (expected && wire) {
        size_t wlen = (size_t)sprintf(wire,
            "POST /w1268/test HTTP/1.1\r\n"
            "Host: 127.0.0.1:%u\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\n", (unsigned)port);
        for (int i = 0; i < NCHUNKS; i++) {
            char data[8];
            for (int j = 0; j < CHUNK_SZ; j++)
                data[j] = (char)('a' + ((i + j) % 26));
            memcpy(expected + (size_t)i * CHUNK_SZ, data, CHUNK_SZ);
            if (i & 1)
                wlen += (size_t)sprintf(wire + wlen, "8;ext=%d\r\n", i);
            else
                wlen += (size_t)sprintf(wire + wlen, "8\r\n");
            memcpy(wire + wlen, data, CHUNK_SZ);
            wlen += CHUNK_SZ;
            memcpy(wire + wlen, "\r\n", 2);
            wlen += 2;
        }
        wlen += (size_t)sprintf(wire + wlen, "0\r\nX-Trailer: ok\r\n\r\n");

        HttpClientArgs args = { port, wire, wlen };
        HANDLE th = CreateThread(NULL, 0, http_client_thread, &args, 0, NULL);
        CHECK(th != NULL);

        BYTE rbuf[8192];
        ULONG got = 0;
        ULONG rc = HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &got, NULL);
        CHECK(rc == NO_ERROR);
        if (rc == NO_ERROR) {
            PHTTP_REQUEST req = (PHTTP_REQUEST)rbuf;
            char *recv_body = (char *)malloc(EXPECT_LEN + 64);
            size_t total = 0;
            for (;;) {
                ULONG nb = 0;
                ULONG br = HttpReceiveRequestEntityBody(q, req->RequestId, 0,
                    recv_body + total, (ULONG)(EXPECT_LEN + 64 - total), &nb, NULL);
                if (br == NO_ERROR) {
                    total += nb;
                } else if (br == ERROR_HANDLE_EOF) {
                    break;
                } else {
                    printf("FAIL line %d: HttpReceiveRequestEntityBody err %lu\n", __LINE__, (unsigned long)br);
                    fails++;
                    break;
                }
            }
            CHECK(total == EXPECT_LEN);
            CHECK(total == EXPECT_LEN && memcmp(recv_body, expected, EXPECT_LEN) == 0);
            free(recv_body);

            HTTP_RESPONSE resp;
            memset(&resp, 0, sizeof resp);
            resp.StatusCode = 200;
            resp.pReason = "OK";
            resp.ReasonLength = 2;
            ULONG sent = 0;
            CHECK(HttpSendHttpResponse(q, req->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL) == NO_ERROR);
        }
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    }
    free(wire);
    free(expected);
    HttpRemoveUrl(q, url);
    CloseHandle(q);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
    WSACleanup();
    printf("httpapi: %lums\n", (unsigned long)elapsed_ms(t0));
}

/* ============================================================================
 * 6. prntvpt: PrintTicket validation with large unprefixed XML (~10,000 tags)
 * ============================================================================ */
static void test_prntvpt(void)
{
    DWORD t0 = GetTickCount();
    HMODULE hm = LoadLibraryA("prntvpt.dll");
    CHECK(hm != NULL);
    if (!hm) return;
    typedef HRESULT (WINAPI *open_t)(LPCWSTR, DWORD, HANDLE *);
    typedef HRESULT (WINAPI *close_t)(HANDLE);
    typedef HRESULT (WINAPI *rel_t)(PVOID);
    typedef HRESULT (WINAPI *pt2dm_t)(HANDLE, IStream *, DWORD, DWORD, ULONG *, DEVMODEW **, BSTR *);

    open_t pOpen = (open_t)GetProcAddress(hm, "PTOpenProvider");
    close_t pClose = (close_t)GetProcAddress(hm, "PTCloseProvider");
    rel_t pRel = (rel_t)GetProcAddress(hm, "PTReleaseMemory");
    pt2dm_t pPT2DM = (pt2dm_t)GetProcAddress(hm, "PTConvertPrintTicketToDevMode");
    CHECK(pOpen && pClose && pRel && pPT2DM);
    if (!pOpen || !pClose || !pRel || !pPT2DM) return;

    HANDLE hpt = NULL;
    CHECK(pOpen(L"Microsoft Print to PDF", 1, &hpt) == S_OK && hpt);
    if (!hpt) return;

    /* 10,000 unprefixed elements before <PrintTicket> and inside <Feature> (no ':' anywhere!) */
    const int NTAGS = 10000;
    size_t cap = (size_t)NTAGS * 16 + 512;
    char *xml = (char *)malloc(cap);
    CHECK(xml != NULL);
    if (xml) {
        /* Case A: large valid PrintTicket with 10,000 unprefixed inner closing tags before </Feature> */
        char *p = xml;
        p += sprintf(p, "<PrintTicket><Feature name=\"PageMediaSize\"><Option name=\"ISOA3\"/>");
        for (int i = 0; i < NTAGS; i++) {
            memcpy(p, "<pad></pad>", 11);
            p += 11;
        }
        p += sprintf(p, "</Feature></PrintTicket>");

        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm);
        if (stm) {
            ULONG wr = 0;
            CHECK(IStream_Write(stm, xml, (ULONG)(p - xml), &wr) == S_OK);
            LARGE_INTEGER z = { 0 };
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            ULONG cb_dm = 0;
            DEVMODEW *dm = NULL;
            BSTR err = NULL;
            CHECK(pPT2DM(hpt, stm, 0, 2, &cb_dm, &dm, &err) == S_OK);
            CHECK(dm && cb_dm == sizeof(DEVMODEW) && dm->dmPaperSize == DMPAPER_A3);
            if (dm) pRel(dm);
            if (err) SysFreeString(err);
            IStream_Release(stm);
        }

        /* Case B: 10,000 unprefixed opening tags without PrintTicket -> rejected quickly */
        p = xml;
        for (int i = 0; i < NTAGS; i++) {
            memcpy(p, "<tag></tag>", 11);
            p += 11;
        }
        *p = 0;
        stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm);
        if (stm) {
            ULONG wr = 0;
            CHECK(IStream_Write(stm, xml, (ULONG)(p - xml), &wr) == S_OK);
            LARGE_INTEGER z = { 0 };
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            ULONG cb_dm = 0;
            DEVMODEW *dm = NULL;
            BSTR err = NULL;
            CHECK(pPT2DM(hpt, stm, 0, 2, &cb_dm, &dm, &err) == (HRESULT)0x80040003);
            if (dm) pRel(dm);
            if (err) SysFreeString(err);
            IStream_Release(stm);
        }
        free(xml);
    }

    CHECK(pClose(hpt) == S_OK);
    printf("prntvpt: %lums\n", (unsigned long)elapsed_ms(t0));
}

int main(void)
{
    DWORD t_all = GetTickCount();
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    test_esent();
    test_msxml();
    test_winrt_json();
    test_dictionary_and_script();
    test_httpapi_chunked();
    test_prntvpt();
    CoUninitialize();

    DWORD total_ms = elapsed_ms(t_all);
    printf("total: %lums\n", (unsigned long)total_ms);
    CHECK(total_ms < 5000);
    if (fails) {
        printf("WAVE_1268 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1268 OK\n");
    return 0;
}
