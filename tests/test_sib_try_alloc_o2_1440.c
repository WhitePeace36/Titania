/* Regression tests for whole-codebase try_alloc.h O(N^2)/max_size/_M_create hardening + S137-OPEN-2b. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, msg) do { \
    if (!(c)) { printf("FAIL line %d: %s (%s) le=%lu\n", __LINE__, msg, #c, (unsigned long)GetLastError()); fails++; } \
} while (0)

static double now_ms(void)
{
    LARGE_INTEGER f, t;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return (double)t.QuadPart * 1000.0 / (double)f.QuadPart;
}

/* 1. shell32_fs expand_env_w_unbounded via DoEnvironmentSubstW (> 0x7FFF output) */
static void test_shell32_expand_o2(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "load shell32");
    if (!sh) return;
    typedef DWORD (WINAPI *do_env_subst_w_t)(WCHAR *, UINT);
    do_env_subst_w_t fn = (do_env_subst_w_t)GetProcAddress(sh, "DoEnvironmentSubstW");
    CHECK(fn != NULL, "GetProcAddress DoEnvironmentSubstW");
    if (!fn) return;

    /* 1a. Multi-var expansion (> 32767 chars) */
    WCHAR val1[41];
    for (int i = 0; i < 40; i++) val1[i] = (WCHAR)(L'A' + (i % 26));
    val1[40] = 0;
    CHECK(SetEnvironmentVariableW(L"TT_V1440", val1), "set TT_V1440");

    /* 1b. Large var + 40,000 trailing literal chars -> triggers single-char try_str_reserve past src.size() */
    const size_t BIG_LEN = 32768;
    WCHAR *big = (WCHAR *)malloc((BIG_LEN + 1) * sizeof(WCHAR));
    CHECK(big != NULL, "alloc big");
    if (!big) return;
    for (size_t i = 0; i < BIG_LEN; i++) big[i] = L'Z';
    big[BIG_LEN] = 0;
    CHECK(SetEnvironmentVariableW(L"TT_BIG1440", big), "set TT_BIG1440");

    /* Multi-var input: 1200 * "%TT_V1440%." (13200 chars -> 49200 chars) */
    const size_t N_VARS = 1200;
    const size_t CAP1 = 64000;
    WCHAR *buf1 = (WCHAR *)malloc(CAP1 * sizeof(WCHAR));
    CHECK(buf1 != NULL, "alloc buf1");
    if (buf1) {
        size_t pos = 0;
        for (size_t i = 0; i < N_VARS; i++) {
            memcpy(buf1 + pos, L"%TT_V1440%.", 11 * sizeof(WCHAR));
            pos += 11;
        }
        buf1[pos] = 0;
        double t0 = now_ms();
        DWORD r1 = fn(buf1, (UINT)CAP1);
        double dt1 = now_ms() - t0;
        CHECK(HIWORD(r1) == 1, "DoEnvironmentSubstW multi-var ok");
        CHECK(wcslen(buf1) == N_VARS * 41, "DoEnvironmentSubstW multi-var len");
        CHECK(buf1[0] == L'A' && buf1[40] == L'.' && buf1[N_VARS * 41 - 1] == L'.', "multi-var content");
        CHECK(dt1 < 150.0, "DoEnvironmentSubstW multi-var linear time");
        if (dt1 >= 150.0) printf("  multi-var dt=%.1f ms\n", dt1);
        free(buf1);
    }

    /* Literal tail input: "%TT_BIG1440%" + 60000 'x' (60012 chars -> 92768 chars) */
    const size_t TAIL_N = 60000;
    const size_t CAP2 = 100000;
    WCHAR *buf2 = (WCHAR *)malloc(CAP2 * sizeof(WCHAR));
    CHECK(buf2 != NULL, "alloc buf2");
    if (buf2) {
        memcpy(buf2, L"%TT_BIG1440%", 12 * sizeof(WCHAR));
        for (size_t i = 0; i < TAIL_N; i++) buf2[12 + i] = L'x';
        buf2[12 + TAIL_N] = 0;
        double t0 = now_ms();
        DWORD r2 = fn(buf2, (UINT)CAP2);
        double dt2 = now_ms() - t0;
        CHECK(HIWORD(r2) == 1, "DoEnvironmentSubstW tail ok");
        CHECK(wcslen(buf2) == BIG_LEN + TAIL_N, "DoEnvironmentSubstW tail len");
        CHECK(buf2[0] == L'Z' && buf2[BIG_LEN - 1] == L'Z' && buf2[BIG_LEN] == L'x' && buf2[BIG_LEN + TAIL_N - 1] == L'x',
              "tail content");
        CHECK(dt2 < 150.0, "DoEnvironmentSubstW tail linear time");
        if (dt2 >= 150.0) printf("  tail dt=%.1f ms\n", dt2);
        free(buf2);
    }

    SetEnvironmentVariableW(L"TT_V1440", NULL);
    SetEnvironmentVariableW(L"TT_BIG1440", NULL);
    free(big);
}

/* 2. esent repeated JET_bitSetAppendLV + copy-on-write safety */
typedef struct {
    ULONG cbStruct, columnid, coltyp;
    USHORT wCountry, langid, cp, wCollate;
    ULONG cbMax, grbit;
} JCOLDEF_;

static void test_esent_append_lv_o2(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    CHECK(m != NULL, "load esent");
    if (!m) return;
    typedef LONG (WINAPI *ci_t)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *in_t)(ULONG_PTR *);
    typedef LONG (WINAPI *tm_t)(ULONG_PTR);
    typedef LONG (WINAPI *bs_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *es_t)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *cd_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *cl_t)(ULONG_PTR, ULONG, ULONG);
    typedef LONG (WINAPI *ct_t)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *ac_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, const JCOLDEF_ *, const void *, ULONG, ULONG *);
    typedef LONG (WINAPI *xt_t)(ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *tx_t)(ULONG_PTR);
    typedef LONG (WINAPI *cm_t)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *rb_t)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *pu_t)(ULONG_PTR, ULONG_PTR, ULONG);
    typedef LONG (WINAPI *sc_t)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
    typedef LONG (WINAPI *up_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *mv_t)(ULONG_PTR, ULONG_PTR, LONG, ULONG);
    typedef LONG (WINAPI *rc_t)(ULONG_PTR, ULONG_PTR, ULONG, void *, ULONG, ULONG *, ULONG, void *);
#define GP(t, n) t f_##n = (t)GetProcAddress(m, #n); CHECK(f_##n != NULL, "GP " #n)
    GP(ci_t, JetCreateInstanceW); GP(in_t, JetInit); GP(tm_t, JetTerm);
    GP(bs_t, JetBeginSessionW); GP(es_t, JetEndSession); GP(cd_t, JetCreateDatabaseW);
    GP(cl_t, JetCloseDatabase); GP(ct_t, JetCreateTableW); GP(ac_t, JetAddColumnW);
    GP(xt_t, JetCloseTable); GP(tx_t, JetBeginTransaction); GP(cm_t, JetCommitTransaction);
    GP(rb_t, JetRollback); GP(pu_t, JetPrepareUpdate); GP(sc_t, JetSetColumn);
    GP(up_t, JetUpdate); GP(mv_t, JetMove); GP(rc_t, JetRetrieveColumn);
#undef GP
    if (fails) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], db[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%stt_o2_ese_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL), "mkdir esent");
    wsprintfW(db, L"%s\\lv.edb", dir);

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0, c_lv = 0;
    CHECK(f_JetCreateInstanceW(&inst, L"tt_o2_ese") == 0, "JetCreateInstanceW");
    CHECK(f_JetInit(&inst) == 0, "JetInit");
    CHECK(f_JetBeginSessionW(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW");
    CHECK(f_JetCreateDatabaseW(ses, db, NULL, &dbid, 0) == 0, "JetCreateDatabaseW");
    CHECK(f_JetCreateTableW(ses, dbid, L"LVT", 1, 80, &tbl) == 0, "JetCreateTableW");
    JCOLDEF_ cd = { sizeof cd, 0, 11 /* LongBinary */, 0, 0, 0, 0, 0, 0 };
    CHECK(f_JetAddColumnW(ses, tbl, L"Blob", &cd, NULL, 0, &c_lv) == 0, "JetAddColumnW");

    CHECK(f_JetBeginTransaction(ses) == 0, "JetBeginTransaction");
    CHECK(f_JetPrepareUpdate(ses, tbl, 0 /* JET_prepInsert */) == 0, "JetPrepareUpdate insert");

    const size_t CHUNKS = 3000;
    const size_t CHUNK_SZ = 1024;
    const size_t TOTAL = CHUNKS * CHUNK_SZ;
    BYTE chunk[1024];
    double t0 = now_ms();
    for (size_t i = 0; i < CHUNKS; i++) {
        memset(chunk, (int)((i * 31u + 7u) & 0xFFu), CHUNK_SZ);
        LONG err = f_JetSetColumn(ses, tbl, c_lv, chunk, (ULONG)CHUNK_SZ, 1 /* JET_bitSetAppendLV */, NULL);
        if (err != 0) { CHECK(err == 0, "JetSetColumn append LV"); break; }
    }
    double dt = now_ms() - t0;
    CHECK(dt < 200.0, "esent JET_bitSetAppendLV linear time");
    if (dt >= 200.0) printf("  esent append dt=%.1f ms\n", dt);

    CHECK(f_JetUpdate(ses, tbl, NULL, 0, NULL) == 0, "JetUpdate");
    CHECK(f_JetCommitTransaction(ses, 0) == 0, "JetCommitTransaction");

    /* Verify data & copy-on-write safety when replacing then cancelling on committed row */
    CHECK(f_JetMove(ses, tbl, -2147483647 - 1 /* JET_MoveFirst */, 0) == 0, "JetMove first");
    BYTE *got = (BYTE *)malloc(TOTAL + 64);
    CHECK(got != NULL, "alloc lv read");
    if (got) {
        ULONG actual = 0;
        CHECK(f_JetRetrieveColumn(ses, tbl, c_lv, got, (ULONG)(TOTAL + 64), &actual, 0, NULL) == 0, "JetRetrieveColumn");
        CHECK(actual == TOTAL, "LV size match");
        CHECK(got[0] == (BYTE)7 && got[CHUNK_SZ] == (BYTE)38 && got[TOTAL - 1] == (BYTE)(((CHUNKS - 1) * 31u + 7u) & 0xFFu),
              "LV content match");

        /* Start replace + append LV + cancel + rollback -> committed row must stay untouched */
        CHECK(f_JetBeginTransaction(ses) == 0, "tx2");
        CHECK(f_JetPrepareUpdate(ses, tbl, 2 /* JET_prepReplace */) == 0, "prepReplace");
        BYTE extra[64];
        memset(extra, 0xEE, sizeof extra);
        CHECK(f_JetSetColumn(ses, tbl, c_lv, extra, sizeof extra, 1 /* JET_bitSetAppendLV */, NULL) == 0, "append on replace");
        CHECK(f_JetPrepareUpdate(ses, tbl, 3 /* JET_prepCancel */) == 0, "prepCancel");
        CHECK(f_JetRollback(ses, 0) == 0, "rollback");

        actual = 0;
        CHECK(f_JetRetrieveColumn(ses, tbl, c_lv, got, (ULONG)(TOTAL + 64), &actual, 0, NULL) == 0, "retrieve after cancel");
        CHECK(actual == TOTAL, "committed row size preserved (COW)");
        free(got);
    }

    f_JetCloseTable(ses, tbl);
    f_JetCloseDatabase(ses, dbid, 0);
    f_JetEndSession(ses, 0);
    f_JetTerm(inst);
    DeleteFileW(db);
    RemoveDirectoryW(dir);
}

/* 3. mapi32 repeated SetProps growth */
typedef struct { ULONG cb; BYTE *lpb; } SBinary_;
typedef struct {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    union {
        LONG l;
        ULONGLONG u64;
        SBinary_ bin;
    } Value;
} SPropValue_;
typedef struct { ULONG cValues; ULONG aulPropTag[1]; } SPropTagArray_;

typedef struct IPropDataVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLastError)(void *, HRESULT, ULONG, void **);
    HRESULT (WINAPI *SaveChanges)(void *, ULONG);
    HRESULT (WINAPI *GetProps)(void *, SPropTagArray_ *, ULONG, ULONG *, SPropValue_ **);
    HRESULT (WINAPI *GetPropList)(void *, ULONG, SPropTagArray_ **);
    HRESULT (WINAPI *OpenProperty)(void *, ULONG, const GUID *, ULONG, ULONG, void **);
    HRESULT (WINAPI *SetProps)(void *, ULONG, SPropValue_ *, void **);
} IPropDataVtbl_;

typedef struct { IPropDataVtbl_ *lpVtbl; } IPropData_;

static void test_mapi32_setprops_growth(void)
{
    HMODULE m = LoadLibraryA("mapi32.dll");
    CHECK(m != NULL, "load mapi32");
    if (!m) return;
    typedef LONG (WINAPI *create_iprop_t)(const GUID *, void *, void *, void *, void *, void **);
    typedef ULONG (WINAPI *free_buf_t)(void *);
    create_iprop_t fn_create = (create_iprop_t)GetProcAddress(m, "CreateIProp@24");
    if (!fn_create) fn_create = (create_iprop_t)GetProcAddress(m, "CreateIProp");
    free_buf_t fn_free = (free_buf_t)GetProcAddress(m, "MAPIFreeBuffer");
    CHECK(fn_create != NULL && fn_free != NULL, "mapi32 exports");
    if (!fn_create || !fn_free) return;

    IPropData_ *ip = NULL;
    CHECK(fn_create(NULL, NULL, NULL, NULL, NULL, (void **)&ip) == S_OK && ip != NULL, "CreateIProp");
    if (!ip) return;

    const ULONG N = 1024;
    for (ULONG i = 0; i < N; i++) {
        SPropValue_ pv;
        memset(&pv, 0, sizeof pv);
        pv.ulPropTag = ((0x3000u + i) << 16) | 3u /* PT_LONG */;
        pv.Value.l = (LONG)(i * 7u + 1u);
        HRESULT hr = ip->lpVtbl->SetProps(ip, 1, &pv, NULL);
        if (hr != S_OK) { CHECK(hr == S_OK, "SetProps"); break; }
    }
    SPropTagArray_ *list = NULL;
    CHECK(ip->lpVtbl->GetPropList(ip, 0, &list) == S_OK && list != NULL, "GetPropList");
    if (list) {
        CHECK(list->cValues == N, "GetPropList count == 1024");
        fn_free(list);
    }
    struct { ULONG cValues; ULONG tags[2]; } q = { 2, { (0x3000u << 16) | 3u, ((0x3000u + N - 1) << 16) | 3u } };
    ULONG got_n = 0;
    SPropValue_ *got_v = NULL;
    CHECK(ip->lpVtbl->GetProps(ip, (SPropTagArray_ *)&q, 0, &got_n, &got_v) == S_OK && got_n == 2 && got_v != NULL, "GetProps");
    if (got_v) {
        CHECK(got_v[0].Value.l == 1 && got_v[1].Value.l == (LONG)((N - 1) * 7u + 1u), "GetProps values");
        fn_free(got_v);
    }
    ip->lpVtbl->Release(ip);
}

/* 4. kernel32_nls_cal_ext repeated HeapCreateTagsW growth */
static void test_heap_create_tags_growth(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    typedef DWORD (WINAPI *hct_t)(HANDLE, DWORD, const WCHAR *, const WCHAR *);
    hct_t fn = kb ? (hct_t)GetProcAddress(kb, "HeapCreateTagsW") : NULL;
    if (!fn) fn = (hct_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "HeapCreateTagsW");
    CHECK(fn != NULL, "GetProcAddress HeapCreateTagsW");
    if (!fn) return;
    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "HeapCreate");
    if (!h) return;
    const WCHAR tag[] = { L'T', 0, 0 };
    for (DWORD i = 1; i <= 200; i++) {
        DWORD r = fn(h, 0, L"P", tag);
        if (r != (i << 18)) {
            CHECK(r == (i << 18), "HeapCreateTagsW tag index");
            break;
        }
    }
    HeapDestroy(h);
}

/* 5. vcruntime __unDName large symbol (dem_append + parse_arglist backref run) */
static void * __cdecl test_dem_alloc(size_t n) { return malloc(n); }
static void __cdecl test_dem_free(void *p) { free(p); }

static void test_vcruntime_undname(void)
{
    HMODULE m = LoadLibraryA("msvcrt.dll");
    CHECK(m != NULL, "load msvcrt");
    if (!m) return;
    typedef char * (__cdecl *undname_t)(char *, const char *, int, void *(__cdecl *)(size_t), void (__cdecl *)(void *), unsigned);
    undname_t fn = (undname_t)GetProcAddress(m, "__unDName");
    CHECK(fn != NULL, "GetProcAddress __unDName");
    if (!fn) return;

    char mangled[512];
    const char *pfx = "?big_fn_1440@@YAXVVeryLongTypeNameForDemanglerStressTest_0123456789ABCDEF@@";
    size_t plen = strlen(pfx);
    memcpy(mangled, pfx, plen);
    for (size_t i = 0; i < 200; i++) mangled[plen + i] = '0';
    mangled[plen + 200] = '@';
    mangled[plen + 201] = 'Z';
    mangled[plen + 202] = '\0';

    char *out = fn(NULL, mangled, 0, test_dem_alloc, test_dem_free, 0);
    CHECK(out != NULL, "__unDName large backref symbol");
    if (out) {
        size_t olen = strlen(out);
        CHECK(olen > 12000, "__unDName output len > 12000");
        CHECK(strstr(out, "big_fn_1440(") != NULL, "__unDName contains fn name");
        free(out);
    }
}

/* 6. loadperf BackupPerfRegistryToFileW / RestorePerfRegistryFromFileW (get_u16str) */
static void test_loadperf_backup_restore(void)
{
    HMODULE m = LoadLibraryA("loadperf.dll");
    CHECK(m != NULL, "load loadperf");
    if (!m) return;
    typedef DWORD (WINAPI *bkp_t)(const WCHAR *, const WCHAR *);
    typedef DWORD (WINAPI *rst_t)(const WCHAR *, const WCHAR *);
    bkp_t fn_bkp = (bkp_t)GetProcAddress(m, "BackupPerfRegistryToFileW");
    rst_t fn_rst = (rst_t)GetProcAddress(m, "RestorePerfRegistryFromFileW");
    CHECK(fn_bkp != NULL && fn_rst != NULL, "loadperf exports");
    if (!fn_bkp || !fn_rst) return;

    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(path, L"%stt_lp_1440_%lu.dat", tmp, (unsigned long)GetCurrentProcessId());
    const WCHAR *comment = L"LoadPerf_Comment_Past_SSO_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_1440";
    CHECK(fn_bkp(path, comment) == ERROR_SUCCESS, "BackupPerfRegistryToFileW");
    CHECK(fn_rst(path, NULL) == ERROR_SUCCESS, "RestorePerfRegistryFromFileW");
    DeleteFileW(path);
}

/* 7. S137-OPEN-2b: RemoveDirectoryW / RemoveDirectory2W on FILE_ATTRIBUTE_READONLY directory */
static void test_remove_readonly_dir(void)
{
    WCHAR tmp[MAX_PATH], d_ro[MAX_PATH], lnk[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(d_ro, L"%stt_ro_dir_%lu", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(lnk, L"%stt_ro_lnk_%lu", tmp, (unsigned long)GetCurrentProcessId());

    RemoveDirectoryW(lnk);
    SetFileAttributesW(d_ro, FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(d_ro);

    CHECK(CreateDirectoryW(d_ro, NULL), "CreateDirectoryW d_ro");
    CHECK(SetFileAttributesW(d_ro, FILE_ATTRIBUTE_READONLY), "SetFileAttributesW READONLY on dir");
    DWORD attr = GetFileAttributesW(d_ro);
    CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY) != 0, "dir has READONLY attr");

    SetLastError(0x1234);
    BOOL rm1 = RemoveDirectoryW(d_ro);
    DWORD le1 = GetLastError();
    CHECK(!rm1 && le1 == ERROR_ACCESS_DENIED, "RemoveDirectoryW on READONLY dir -> ERROR_ACCESS_DENIED");

    /* Also test RemoveDirectory2W if exported */
    typedef BOOL (WINAPI *rm2_t)(const WCHAR *, DWORD);
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    rm2_t fn_rm2 = kb ? (rm2_t)GetProcAddress(kb, "RemoveDirectory2W") : NULL;
    if (!fn_rm2) fn_rm2 = (rm2_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "RemoveDirectory2W");
    if (fn_rm2 && GetFileAttributesW(d_ro) != INVALID_FILE_ATTRIBUTES) {
        SetLastError(0x1234);
        BOOL rm2 = fn_rm2(d_ro, 0);
        DWORD le2 = GetLastError();
        CHECK(!rm2 && le2 == ERROR_ACCESS_DENIED, "RemoveDirectory2W on READONLY dir -> ERROR_ACCESS_DENIED");
    }

    /* Symlink to a READONLY directory must still be removable without deleting target */
    typedef BOOLEAN (WINAPI *csym_t)(const WCHAR *, const WCHAR *, DWORD);
    csym_t fn_sym = (csym_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateSymbolicLinkW");
    if (fn_sym && GetFileAttributesW(d_ro) != INVALID_FILE_ATTRIBUTES && fn_sym(lnk, d_ro, 1 /* SYMBOLIC_LINK_FLAG_DIRECTORY */)) {
        CHECK(RemoveDirectoryW(lnk), "RemoveDirectoryW on symlink to READONLY dir succeeds");
        CHECK(GetFileAttributesW(d_ro) != INVALID_FILE_ATTRIBUTES, "target READONLY dir survives symlink removal");
    }

    /* Clearing READONLY allows RemoveDirectoryW to succeed */
    if (GetFileAttributesW(d_ro) != INVALID_FILE_ATTRIBUTES) {
        CHECK(SetFileAttributesW(d_ro, FILE_ATTRIBUTE_NORMAL), "clear READONLY on dir");
        CHECK(RemoveDirectoryW(d_ro), "RemoveDirectoryW succeeds after clearing READONLY");
        CHECK(GetFileAttributesW(d_ro) == INVALID_FILE_ATTRIBUTES, "dir removed");
    }
}

int main(void)
{
    test_shell32_expand_o2();
    test_esent_append_lv_o2();
    test_mapi32_setprops_growth();
    test_heap_create_tags_growth();
    test_vcruntime_undname();
    test_loadperf_backup_restore();
    test_remove_readonly_dir();
    if (fails) {
        printf("TEST_SIB_TRY_ALLOC_O2_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_SIB_TRY_ALLOC_O2_1440 OK\n");
    return 0;
}
