/* Hunt-10 Wave 1D regression test:
 * - H10S-1 (src/profile.cpp): cap st.st_size in load_read/lock_and_read (no OOM terminate, no >4 GiB truncation)
 * - H10S-2 (src/esent.cpp): multi-session JetRollback next_rowid & COL_ADD/COL_RENAME/COL_DEFAULT corruption
 * - H10S-7 (src/esent.cpp): off-lock guest reads/writes in ESENT getters/setters
 * - H10S-3 (src/setupapi_inf.cpp): CatalogFile path traversal + in_drive_c dangling-symlink bypass
 * - H10S-5 (src/ole32_storage.cpp): make_root OOM NULL deref / fake S_OK + unprobed priority->Stat pwcsName
 */
#define COBJMACROS
#define CONST_VTABLE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <ole2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT h_ = (e); if (h_ != (HRESULT)(want)) { \
    printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #e, (unsigned long)h_, (unsigned long)(want)); fails++; } } while (0)

/* ================================================================== H10S-1: profile.cpp */

static int make_sparse_ini(const WCHAR *path, unsigned long long size_bytes)
{
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    const char hdr[] = "[S]\r\nK=1\r\n";
    DWORD wr = 0;
    int ok = WriteFile(h, hdr, (DWORD)(sizeof(hdr) - 1), &wr, NULL) && wr == sizeof(hdr) - 1;
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)size_bytes;
    ok = ok && SetFilePointerEx(h, li, NULL, FILE_BEGIN) && SetEndOfFile(h);
    CloseHandle(h);
    return ok;
}

static unsigned long long get_file_size64(const WCHAR *path)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER li = {0};
    GetFileSizeEx(h, &li);
    CloseHandle(h);
    return (unsigned long long)li.QuadPart;
}

static void test_h10s1_profile(const WCHAR *dir)
{
    WCHAR psmall[MAX_PATH], p70[MAX_PATH];
    wsprintfW(psmall, L"%s\\small.ini", dir);
    wsprintfW(p70, L"%s\\big70m.ini", dir);

    /* Sanity: normal small INI still works */
    CHECK(WritePrivateProfileStringW(L"S", L"K", L"okval", psmall));
    WCHAR buf[64] = {0};
    DWORD n = GetPrivateProfileStringW(L"S", L"K", L"DEF", buf, 64, psmall);
    CHECK(n == 5 && wcscmp(buf, L"okval") == 0);

    /* 70 MiB sparse INI (artificial 64 MiB cap removed in b50c67e5d / 78f3d0be2): reads & writes cleanly */
    const unsigned long long sz70 = 70ULL * 1024ULL * 1024ULL;
    CHECK(make_sparse_ini(p70, sz70));
    buf[0] = 0;
    n = GetPrivateProfileStringW(L"S", L"K", L"DEF", buf, 64, p70);
    CHECK(n == 1 && wcscmp(buf, L"1") == 0);
    CHECK(WritePrivateProfileStringW(L"S", L"K", L"2", p70));
    buf[0] = 0;
    n = GetPrivateProfileStringW(L"S", L"K", L"DEF", buf, 64, p70);
    CHECK(n == 1 && wcscmp(buf, L"2") == 0);

#ifndef _WIN64
    /* >4 GiB sparse INI (4 GiB + 64 KiB > 32-bit SIZE_MAX): must NOT crash, wrap to 64 KiB, or truncate on write */
    WCHAR p4g[MAX_PATH];
    wsprintfW(p4g, L"%s\\big4g.ini", dir);
    const unsigned long long sz4g = (1ULL << 32) + 65536ULL;
    CHECK(make_sparse_ini(p4g, sz4g));
    buf[0] = 0;
    n = GetPrivateProfileStringW(L"S", L"K", L"DEF", buf, 64, p4g);
    CHECK(n == 3 && wcscmp(buf, L"DEF") == 0);
    SetLastError(0);
    BOOL wok = WritePrivateProfileStringW(L"S", L"K", L"2", p4g);
    DWORD werr = GetLastError();
    CHECK(!wok);
    CHECK(werr == ERROR_NOT_ENOUGH_MEMORY);
    CHECK(get_file_size64(p4g) == sz4g);
    DeleteFileW(p4g);
#else
    (void)get_file_size64;
#endif

    DeleteFileW(psmall);
    DeleteFileW(p70);
}

/* ================================================================== H10S-2 + H10S-7: esent.cpp */

typedef struct {
    ULONG cbStruct, columnid, coltyp;
    USHORT wCountry, langid, cp, wCollate;
    ULONG cbMax, grbit;
} JCOLDEF;

typedef struct {
    ULONG cbStruct, centriesLT, centriesInRange, centriesTotal;
} JRECPOS;

typedef LONG (WINAPI *j_create_inst_t)(ULONG_PTR *, const WCHAR *);
typedef LONG (WINAPI *j_init_t)(ULONG_PTR *);
typedef LONG (WINAPI *j_term_t)(ULONG_PTR);
typedef LONG (WINAPI *j_begin_ses_t)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
typedef LONG (WINAPI *j_end_ses_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *j_create_db_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *j_open_db_t)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
typedef LONG (WINAPI *j_close_db_t)(ULONG_PTR, ULONG, ULONG);
typedef LONG (WINAPI *j_create_tbl_t)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *j_open_tbl_t)(ULONG_PTR, ULONG, const WCHAR *, const void *, ULONG, ULONG, ULONG_PTR *);
typedef LONG (WINAPI *j_close_tbl_t)(ULONG_PTR, ULONG_PTR);
typedef LONG (WINAPI *j_add_col_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, const JCOLDEF *, const void *, ULONG, ULONG *);
typedef LONG (WINAPI *j_rename_col_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, const WCHAR *, ULONG);
typedef LONG (WINAPI *j_set_def_t)(ULONG_PTR, ULONG, const WCHAR *, const WCHAR *, const void *, ULONG, ULONG);
typedef LONG (WINAPI *j_col_info_t)(ULONG_PTR, ULONG_PTR, const WCHAR *, void *, ULONG, ULONG);
typedef LONG (WINAPI *j_tx_t)(ULONG_PTR);
typedef LONG (WINAPI *j_commit_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *j_rollback_t)(ULONG_PTR, ULONG);
typedef LONG (WINAPI *j_prep_t)(ULONG_PTR, ULONG_PTR, ULONG);
typedef LONG (WINAPI *j_set_col_t)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
typedef LONG (WINAPI *j_update_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
typedef LONG (WINAPI *j_goto_bm_t)(ULONG_PTR, ULONG_PTR, void *, ULONG);
typedef LONG (WINAPI *j_ret_col_t)(ULONG_PTR, ULONG_PTR, ULONG, void *, ULONG, ULONG *, ULONG, void *);
typedef LONG (WINAPI *j_ses_info_t)(ULONG_PTR, void *, ULONG, ULONG);
typedef LONG (WINAPI *j_db_info_w_t)(ULONG_PTR, ULONG, void *, ULONG, ULONG);
typedef LONG (WINAPI *j_db_info_a_t)(ULONG_PTR, ULONG, void *, ULONG, ULONG);
typedef LONG (WINAPI *j_tbl_info_w_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG);
typedef LONG (WINAPI *j_tbl_info_a_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG);
typedef LONG (WINAPI *j_cur_idx_w_t)(ULONG_PTR, ULONG_PTR, WCHAR *, ULONG);
typedef LONG (WINAPI *j_cur_idx_a_t)(ULONG_PTR, ULONG_PTR, char *, ULONG);
typedef LONG (WINAPI *j_make_key_t)(ULONG_PTR, ULONG_PTR, const void *, ULONG, ULONG);
typedef LONG (WINAPI *j_ret_key_t)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *, ULONG);
typedef LONG (WINAPI *j_rec_pos_t)(ULONG_PTR, ULONG_PTR, JRECPOS *, ULONG);

static void test_h10s2_esent(const WCHAR *dir)
{
    HMODULE m = LoadLibraryA("esent.dll");
    CHECK(m != NULL);
    if (!m) return;
#define JP(t, n) t f_##n = (t)(void *)GetProcAddress(m, #n); CHECK(f_##n != NULL)
    JP(j_create_inst_t, JetCreateInstanceW);
    JP(j_init_t, JetInit);
    JP(j_term_t, JetTerm);
    JP(j_begin_ses_t, JetBeginSessionW);
    JP(j_end_ses_t, JetEndSession);
    JP(j_create_db_t, JetCreateDatabaseW);
    JP(j_open_db_t, JetOpenDatabaseW);
    JP(j_close_db_t, JetCloseDatabase);
    JP(j_create_tbl_t, JetCreateTableW);
    JP(j_open_tbl_t, JetOpenTableW);
    JP(j_close_tbl_t, JetCloseTable);
    JP(j_add_col_t, JetAddColumnW);
    JP(j_rename_col_t, JetRenameColumnW);
    JP(j_set_def_t, JetSetColumnDefaultValueW);
    JP(j_col_info_t, JetGetTableColumnInfoW);
    JP(j_tx_t, JetBeginTransaction);
    JP(j_commit_t, JetCommitTransaction);
    JP(j_rollback_t, JetRollback);
    JP(j_prep_t, JetPrepareUpdate);
    JP(j_set_col_t, JetSetColumn);
    JP(j_update_t, JetUpdate);
    JP(j_goto_bm_t, JetGotoBookmark);
    JP(j_ret_col_t, JetRetrieveColumn);
    JP(j_ses_info_t, JetGetSessionInfo);
    JP(j_db_info_w_t, JetGetDatabaseInfoW);
    JP(j_db_info_a_t, JetGetDatabaseInfoA);
    JP(j_tbl_info_w_t, JetGetTableInfoW);
    JP(j_tbl_info_a_t, JetGetTableInfoA);
    JP(j_cur_idx_w_t, JetGetCurrentIndexW);
    JP(j_cur_idx_a_t, JetGetCurrentIndexA);
    JP(j_make_key_t, JetMakeKey);
    JP(j_ret_key_t, JetRetrieveKey);
    JP(j_rec_pos_t, JetGetRecordPosition);
#undef JP
    if (fails) return;

    WCHAR db[MAX_PATH];
    wsprintfW(db, L"%s\\h10s2.edb", dir);
    DeleteFileW(db);

    ULONG_PTR inst = 0, sesA = 0, sesB = 0, tblA = 0, tblB = 0;
    ULONG dbA = 0, dbB = 0, c_val = 0;
    CHECK(f_JetCreateInstanceW(&inst, L"h10s2_inst") == 0);
    CHECK(f_JetInit(&inst) == 0);
    CHECK(f_JetBeginSessionW(inst, &sesA, NULL, NULL) == 0);
    CHECK(f_JetBeginSessionW(inst, &sesB, NULL, NULL) == 0);
    CHECK(f_JetCreateDatabaseW(sesA, db, NULL, &dbA, 0) == 0);
    CHECK(f_JetOpenDatabaseW(sesB, db, NULL, &dbB, 0) == 0);
    CHECK(f_JetCreateTableW(sesA, dbA, L"T", 1, 80, &tblA) == 0);
    JCOLDEF cd = { sizeof(cd), 0, 4 /* JET_coltypLong */, 0, 0, 0, 0, 4, 0 };
    CHECK(f_JetAddColumnW(sesA, tblA, L"Val", &cd, NULL, 0, &c_val) == 0);
    CHECK(f_JetOpenTableW(sesB, dbB, L"T", NULL, 0, 0, &tblB) == 0);

    /* Case 2A: Multi-session ROW_INSERT rollback must NOT rewind next_rowid past sesB's committed row */
    BYTE bmB[32] = {0}, bmC[32] = {0}, bmD[32] = {0};
    ULONG bmB_len = 0, bmC_len = 0, bmD_len = 0;
    LONG v100 = 100, v200 = 200, v300 = 300, v400 = 400;

    CHECK(f_JetBeginTransaction(sesA) == 0);
    CHECK(f_JetPrepareUpdate(sesA, tblA, 0 /* JET_prepInsert */) == 0);
    CHECK(f_JetSetColumn(sesA, tblA, c_val, &v100, sizeof(v100), 0, NULL) == 0);
    CHECK(f_JetUpdate(sesA, tblA, NULL, 0, NULL) == 0);

    CHECK(f_JetBeginTransaction(sesB) == 0);
    CHECK(f_JetPrepareUpdate(sesB, tblB, 0) == 0);
    CHECK(f_JetSetColumn(sesB, tblB, c_val, &v200, sizeof(v200), 0, NULL) == 0);
    CHECK(f_JetUpdate(sesB, tblB, bmB, sizeof(bmB), &bmB_len) == 0);
    CHECK(bmB_len > 0);
    CHECK(f_JetCommitTransaction(sesB, 0) == 0);

    CHECK(f_JetRollback(sesA, 0) == 0);

    /* Insert two more rows on sesB; neither may collide with bmB */
    CHECK(f_JetPrepareUpdate(sesB, tblB, 0) == 0);
    CHECK(f_JetSetColumn(sesB, tblB, c_val, &v300, sizeof(v300), 0, NULL) == 0);
    CHECK(f_JetUpdate(sesB, tblB, bmC, sizeof(bmC), &bmC_len) == 0);

    CHECK(f_JetPrepareUpdate(sesB, tblB, 0) == 0);
    CHECK(f_JetSetColumn(sesB, tblB, c_val, &v400, sizeof(v400), 0, NULL) == 0);
    CHECK(f_JetUpdate(sesB, tblB, bmD, sizeof(bmD), &bmD_len) == 0);

    CHECK(!(bmB_len == bmC_len && memcmp(bmB, bmC, bmB_len) == 0));
    CHECK(!(bmB_len == bmD_len && memcmp(bmB, bmD, bmB_len) == 0));
    CHECK(!(bmC_len == bmD_len && memcmp(bmC, bmD, bmC_len) == 0));

    LONG got = 0; ULONG act = 0;
    CHECK(f_JetGotoBookmark(sesB, tblB, bmB, bmB_len) == 0);
    CHECK(f_JetRetrieveColumn(sesB, tblB, c_val, &got, sizeof(got), &act, 0, NULL) == 0 && got == 200);
    CHECK(f_JetGotoBookmark(sesB, tblB, bmC, bmC_len) == 0);
    CHECK(f_JetRetrieveColumn(sesB, tblB, c_val, &got, sizeof(got), &act, 0, NULL) == 0 && got == 300);
    CHECK(f_JetGotoBookmark(sesB, tblB, bmD, bmD_len) == 0);
    CHECK(f_JetRetrieveColumn(sesB, tblB, c_val, &got, sizeof(got), &act, 0, NULL) == 0 && got == 400);

    /* Case 2B: Multi-session COL_ADD rollback must erase sesA's column by columnid, NOT pop sesB's committed column */
    ULONG cidA = 0, cidB = 0;
    CHECK(f_JetBeginTransaction(sesA) == 0);
    CHECK(f_JetAddColumnW(sesA, tblA, L"ColA", &cd, NULL, 0, &cidA) == 0);

    CHECK(f_JetBeginTransaction(sesB) == 0);
    CHECK(f_JetAddColumnW(sesB, tblB, L"ColB", &cd, NULL, 0, &cidB) == 0);
    CHECK(f_JetCommitTransaction(sesB, 0) == 0);

    CHECK(f_JetRollback(sesA, 0) == 0);

    JCOLDEF out_cd = {0};
    CHECK(f_JetGetTableColumnInfoW(sesB, tblB, L"ColB", &out_cd, sizeof(out_cd), 0 /* JET_ColInfo */) == 0);
    CHECK(out_cd.columnid == cidB);
    CHECK(f_JetGetTableColumnInfoW(sesB, tblB, L"ColA", &out_cd, sizeof(out_cd), 0) == -1507 /* JET_errColumnNotFound */);

    /* Case 2C: COL_RENAME & COL_DEFAULT rollback must survive index shifts from another session's COL_ADD rollback */
    ULONG cidTmp = 0, cidKeep = 0;
    CHECK(f_JetBeginTransaction(sesA) == 0);
    CHECK(f_JetAddColumnW(sesA, tblA, L"TmpCol", &cd, NULL, 0, &cidTmp) == 0);

    CHECK(f_JetBeginTransaction(sesB) == 0);
    CHECK(f_JetAddColumnW(sesB, tblB, L"KeepCol", &cd, NULL, 0, &cidKeep) == 0);
    CHECK(f_JetCommitTransaction(sesB, 0) == 0);

    LONG def1 = 77;
    CHECK(f_JetBeginTransaction(sesB) == 0);
    CHECK(f_JetRenameColumnW(sesB, tblB, L"KeepCol", L"RenamedCol", 0) == 0);
    CHECK(f_JetSetColumnDefaultValueW(sesB, dbB, L"T", L"RenamedCol", &def1, sizeof(def1), 0) == 0);

    CHECK(f_JetRollback(sesA, 0) == 0); /* removes TmpCol, shifting RenamedCol index */
    CHECK(f_JetRollback(sesB, 0) == 0); /* must restore RenamedCol -> KeepCol and clear default by columnid */

    CHECK(f_JetGetTableColumnInfoW(sesB, tblB, L"KeepCol", &out_cd, sizeof(out_cd), 0) == 0);
    CHECK(out_cd.columnid == cidKeep);
    CHECK(f_JetGetTableColumnInfoW(sesB, tblB, L"RenamedCol", &out_cd, sizeof(out_cd), 0) == -1507);

    /* Case 2D: Sanity checks on H10S-7 off-lock getters */
    ULONG tx_lvl = 99;
    CHECK(f_JetGetSessionInfo(sesB, &tx_lvl, sizeof(tx_lvl), 0) == 0 && tx_lvl == 0);
    WCHAR wbuf[MAX_PATH] = {0};
    char abuf[MAX_PATH] = {0};
    CHECK(f_JetGetDatabaseInfoW(sesB, dbB, wbuf, sizeof(wbuf), 0) == 0 && wbuf[0] != 0);
    CHECK(f_JetGetDatabaseInfoA(sesB, dbB, abuf, sizeof(abuf), 0) == 0 && abuf[0] != 0);
    CHECK(f_JetGetTableInfoW(sesB, tblB, wbuf, sizeof(wbuf), 1) == 0 && wcscmp(wbuf, L"T") == 0);
    CHECK(f_JetGetTableInfoA(sesB, tblB, abuf, sizeof(abuf), 1) == 0 && strcmp(abuf, "T") == 0);
    CHECK(f_JetGetCurrentIndexW(sesB, tblB, wbuf, sizeof(wbuf)) == 0);
    CHECK(f_JetGetCurrentIndexA(sesB, tblB, abuf, sizeof(abuf)) == 0);
    CHECK(f_JetMakeKey(sesB, tblB, &v200, sizeof(v200), 1 /* JET_bitNewKey */) == 0);
    BYTE kbuf[16] = {0}; ULONG kact = 0;
    CHECK(f_JetRetrieveKey(sesB, tblB, kbuf, sizeof(kbuf), &kact, 0) == 0 && kact == sizeof(v200));
    JRECPOS rp = {0};
    CHECK(f_JetGetRecordPosition(sesB, tblB, &rp, sizeof(rp)) == 0 && rp.centriesTotal == 3);

    f_JetCloseTable(sesA, tblA);
    f_JetCloseTable(sesB, tblB);
    f_JetCloseDatabase(sesA, dbA, 0);
    f_JetCloseDatabase(sesB, dbB, 0);
    f_JetEndSession(sesA, 0);
    f_JetEndSession(sesB, 0);
    f_JetTerm(inst);
    DeleteFileW(db);
}

/* ================================================================== H10S-3: setupapi_inf.cpp */

typedef struct {
    const WCHAR *Target;
    const WCHAR *Source;
    UINT Win32Error;
    DWORD Flags;
} FILEPATHS_W_;

typedef UINT (CALLBACK *psp_cb_w_t)(void *, UINT, UINT_PTR, UINT_PTR);
typedef LONG (WINAPI *ds_add_w_t)(const WCHAR *, void *, void *, WORD, WCHAR *, DWORD *);
typedef BOOL (WINAPI *copy_oem_w_t)(const WCHAR *, const WCHAR *, DWORD, DWORD, WCHAR *, DWORD, DWORD *, WCHAR **);
typedef HANDLE (WINAPI *open_fq_t)(void);
typedef BOOL (WINAPI *close_fq_t)(HANDLE);
typedef BOOL (WINAPI *q_copy_w_t)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, DWORD);
typedef BOOL (WINAPI *q_ren_w_t)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
typedef BOOL (WINAPI *commit_fq_w_t)(HWND, HANDLE, psp_cb_w_t, void *);

#define SPFILENOTIFY_COPYERROR_   0x0000000Du
#define SPFILENOTIFY_RENAMEERROR_ 0x0000000Au
#define FILEOP_DOIT_  1u
#define FILEOP_SKIP_  2u

static DWORD g_fq_err = 0;
static UINT CALLBACK fq_err_cb(void *ctx, UINT msg, UINT_PTR p1, UINT_PTR p2)
{
    (void)ctx; (void)p2;
    if (msg == SPFILENOTIFY_COPYERROR_ || msg == SPFILENOTIFY_RENAMEERROR_) {
        const FILEPATHS_W_ *fp = (const FILEPATHS_W_ *)p1;
        g_fq_err = fp ? fp->Win32Error : 0xFFFFFFFFu;
        return FILEOP_SKIP_;
    }
    return FILEOP_DOIT_;
}

static void write_text_w(const WCHAR *path, const char *txt)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(h, txt, (DWORD)strlen(txt), &wr, NULL);
        CloseHandle(h);
    }
}

static void test_h10s3_setupapi(const WCHAR *dir)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL);
    if (!sa) return;
#define SP(t, n) t f_##n = (t)(void *)GetProcAddress(sa, #n); CHECK(f_##n != NULL)
    SP(ds_add_w_t, DriverStoreAddDriverPackageW);
    SP(copy_oem_w_t, SetupCopyOEMInfW);
    SP(open_fq_t, SetupOpenFileQueue);
    SP(close_fq_t, SetupCloseFileQueue);
    SP(q_copy_w_t, SetupQueueCopyW);
    SP(q_ren_w_t, SetupQueueRenameW);
    SP(commit_fq_w_t, SetupCommitFileQueueW);
#undef SP
    if (fails) return;

    /* Case 3A: CatalogFile path traversal must be refused in DriverStoreAddDriverPackageW & SetupCopyOEMInfW */
    WCHAR sub[MAX_PATH], secret[MAX_PATH], evil_inf[MAX_PATH], evil_col[MAX_PATH], good_inf[MAX_PATH], good_cat[MAX_PATH];
    wsprintfW(sub, L"%s\\s3sub", dir);
    CreateDirectoryW(sub, NULL);
    wsprintfW(secret, L"%s\\secret_h10s3.txt", dir);
    wsprintfW(evil_inf, L"%s\\evil_h10s3_%lu.inf", sub, GetCurrentProcessId());
    wsprintfW(evil_col, L"%s\\evilcol_h10s3_%lu.inf", sub, GetCurrentProcessId());
    wsprintfW(good_inf, L"%s\\good_h10s3_%lu.inf", sub, GetCurrentProcessId());
    wsprintfW(good_cat, L"%s\\good_h10s3.cat", sub);

    write_text_w(secret, "SECRET_H10S3_CONTENT");
    write_text_w(evil_inf, "[Version]\r\nSignature=\"$Windows NT$\"\r\nCatalogFile=..\\secret_h10s3.txt\r\n");
    write_text_w(evil_col, "[Version]\r\nSignature=\"$Windows NT$\"\r\nCatalogFile=Z:\\etc\\passwd\r\n");
    write_text_w(good_cat, "VALID_CAT_BYTES");
    write_text_w(good_inf, "[Version]\r\nSignature=\"$Windows NT$\"\r\nCatalogFile=good_h10s3.cat\r\n");

    WORD arch = (sizeof(void *) == 8) ? 9 : 0;
    WCHAR ret_path[MAX_PATH] = {0};
    DWORD ret_len = MAX_PATH;
    LONG hr = f_DriverStoreAddDriverPackageW(evil_inf, NULL, NULL, arch, ret_path, &ret_len);
    CHECK(hr == (LONG)0x8007007B /* HRESULT_FROM_WIN32(ERROR_INVALID_NAME) */);

    WCHAR oem_dst[MAX_PATH] = {0};
    SetLastError(0);
    BOOL cok = f_SetupCopyOEMInfW(evil_inf, NULL, 0 /* SPOST_NONE */, 0, oem_dst, MAX_PATH, NULL, NULL);
    CHECK(!cok && GetLastError() == 0xE000022Fu);

    ret_len = MAX_PATH;
    hr = f_DriverStoreAddDriverPackageW(evil_col, NULL, NULL, arch, ret_path, &ret_len);
    CHECK(hr == (LONG)0x8007007B);
    SetLastError(0);
    cok = f_SetupCopyOEMInfW(evil_col, NULL, 0, 0, oem_dst, MAX_PATH, NULL, NULL);
    CHECK(!cok && GetLastError() == 0xE000022Fu);

    /* Legitimate sibling CatalogFile still stages cleanly */
    ret_len = MAX_PATH;
    hr = f_DriverStoreAddDriverPackageW(good_inf, NULL, NULL, arch, ret_path, &ret_len);
    CHECK(hr == 0 && ret_path[0] != 0);

    /* Case 3B: in_drive_c dangling-symlink bypass */
    WCHAR link_path[MAX_PATH], target_out[MAX_PATH], src_file[MAX_PATH];
    wsprintfW(link_path, L"%s\\dangling_link_%lu", dir, GetCurrentProcessId());
    wsprintfW(target_out, L"Z:\\tmp\\h10s3_nonexistent_outside_%lu", GetCurrentProcessId());
    wsprintfW(src_file, L"%s\\src_h10s3.txt", dir);
    write_text_w(src_file, "payload");
    RemoveDirectoryW(link_path);
    BOOL sl_ok = CreateSymbolicLinkW(link_path, target_out, 0x1 /* DIRECTORY */ | 0x2 /* ALLOW_UNPRIVILEGED_CREATE */);
    CHECK(sl_ok);
    if (sl_ok) {
        HANDLE q = f_SetupOpenFileQueue();
        CHECK(q != INVALID_HANDLE_VALUE);
        g_fq_err = 0;
        CHECK(f_SetupQueueCopyW(q, dir, NULL, L"src_h10s3.txt", NULL, NULL, link_path, L"victim.txt", 0));
        f_SetupCommitFileQueueW(NULL, q, fq_err_cb, NULL);
        f_SetupCloseFileQueue(q);
        CHECK(g_fq_err == ERROR_ACCESS_DENIED);

        q = f_SetupOpenFileQueue();
        CHECK(q != INVALID_HANDLE_VALUE);
        g_fq_err = 0;
        CHECK(f_SetupQueueRenameW(q, dir, L"src_h10s3.txt", link_path, L"victim2.txt"));
        f_SetupCommitFileQueueW(NULL, q, fq_err_cb, NULL);
        f_SetupCloseFileQueue(q);
        CHECK(g_fq_err == ERROR_ACCESS_DENIED);

        RemoveDirectoryW(link_path);
    }

    DeleteFileW(src_file);
    DeleteFileW(good_inf);
    DeleteFileW(good_cat);
    DeleteFileW(evil_col);
    DeleteFileW(evil_inf);
    DeleteFileW(secret);
    RemoveDirectoryW(sub);
}

/* ================================================================== H10S-5: ole32_storage.cpp */

typedef struct {
    IStorage iface;
    LONG refs;
    WCHAR *stat_name;
    int releases;
} BadStatStorage;

static HRESULT WINAPI bs_QI(IStorage *iface, REFIID riid, void **ppv)
{
    (void)riid;
    *ppv = iface;
    IStorage_AddRef(iface);
    return S_OK;
}
static ULONG WINAPI bs_AddRef(IStorage *iface)
{
    BadStatStorage *s = (BadStatStorage *)iface;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI bs_Release(IStorage *iface)
{
    BadStatStorage *s = (BadStatStorage *)iface;
    s->releases++;
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT WINAPI bs_Stat(IStorage *iface, STATSTG *st, DWORD flags)
{
    (void)flags;
    BadStatStorage *s = (BadStatStorage *)iface;
    memset(st, 0, sizeof(*st));
    st->pwcsName = s->stat_name;
    return S_OK;
}
static HRESULT WINAPI bs_Stub0(IStorage *iface) { (void)iface; return E_NOTIMPL; }
static HRESULT WINAPI bs_Stub1(IStorage *iface, void *a) { (void)iface; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI bs_Stub2(IStorage *iface, void *a, void *b) { (void)iface; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI bs_Stub3(IStorage *iface, void *a, void *b, void *c) { (void)iface; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI bs_Stub4(IStorage *iface, void *a, void *b, void *c, void *d) { (void)iface; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI bs_Stub5(IStorage *iface, void *a, void *b, void *c, void *d, void *e) { (void)iface; (void)a; (void)b; (void)c; (void)d; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI bs_Stub6(IStorage *iface, void *a, void *b, void *c, void *d, void *e, void *f) { (void)iface; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return E_NOTIMPL; }

static const IStorageVtbl g_bs_vtbl = {
    bs_QI,
    bs_AddRef,
    bs_Release,
    (void *)bs_Stub5, /* CreateStream */
    (void *)bs_Stub5, /* OpenStream */
    (void *)bs_Stub5, /* CreateStorage */
    (void *)bs_Stub6, /* OpenStorage */
    (void *)bs_Stub4, /* CopyTo */
    (void *)bs_Stub4, /* MoveElementTo */
    (void *)bs_Stub1, /* Commit */
    (void *)bs_Stub0, /* Revert */
    (void *)bs_Stub4, /* EnumElements */
    (void *)bs_Stub1, /* DestroyElement */
    (void *)bs_Stub2, /* RenameElement */
    (void *)bs_Stub4, /* SetElementTimes */
    (void *)bs_Stub1, /* SetClass */
    (void *)bs_Stub2, /* SetStateBits */
    bs_Stat,
};

static int run_h10s5_oom_child(const WCHAR *existing_stg)
{
    WCHAR tmp[MAX_PATH], new_stg[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(new_stg, L"%sh10s5_oom_%lu.stg", tmp, GetCurrentProcessId());
    DeleteFileW(new_stg);

    IStorage *stg = (IStorage *)(uintptr_t)0x1234;
    CHECK_HR(StgCreateDocfile(new_stg, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg), STG_E_INSUFFICIENTMEMORY);
    CHECK(stg == NULL);
    DeleteFileW(new_stg);

    void *p = (void *)(uintptr_t)0x1234;
    CHECK_HR(StgCreateStorageEx(new_stg, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0 /* STGFMT_STORAGE */, 0, NULL, NULL, &IID_IStorage, &p), STG_E_INSUFFICIENTMEMORY);
    CHECK(p == NULL);
    DeleteFileW(new_stg);

    /* Open existing docfile without and with snbExclude */
    stg = (IStorage *)(uintptr_t)0x1234;
    CHECK_HR(StgOpenStorage(existing_stg, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), STG_E_INSUFFICIENTMEMORY);
    CHECK(stg == NULL);

    WCHAR *excl[2] = { (WCHAR *)L"s1", NULL };
    stg = (IStorage *)(uintptr_t)0x1234;
    CHECK_HR(StgOpenStorage(existing_stg, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, excl, 0, &stg), STG_E_INSUFFICIENTMEMORY);
    CHECK(stg == NULL);

    p = (void *)(uintptr_t)0x1234;
    CHECK_HR(StgOpenStorageEx(existing_stg, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, 0, NULL, NULL, &IID_IStorage, &p), STG_E_INSUFFICIENTMEMORY);
    CHECK(p == NULL);

    /* ILockBytes create & open */
    ILockBytes *lb = NULL;
    CHECK_HR(CreateILockBytesOnHGlobal(NULL, TRUE, &lb), S_OK);
    if (lb) {
        stg = (IStorage *)(uintptr_t)0x1234;
        CHECK_HR(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg), STG_E_INSUFFICIENTMEMORY);
        CHECK(stg == NULL);

        stg = (IStorage *)(uintptr_t)0x1234;
        CHECK_HR(StgOpenStorageOnILockBytes(lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), STG_E_INSUFFICIENTMEMORY);
        CHECK(stg == NULL);
        ILockBytes_Release(lb);
    }
    return fails;
}

static void test_h10s5_ole32_storage(const WCHAR *dir)
{
    /* Case 5A: StgOpenStorage with unmapped st.pwcsName returned from priority->Stat */
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(unmapped != NULL);
    VirtualFree(unmapped, 0, MEM_RELEASE);

    BadStatStorage bs;
    bs.iface.lpVtbl = &g_bs_vtbl;
    bs.refs = 1;
    bs.stat_name = (WCHAR *)unmapped;
    bs.releases = 0;

    IStorage *out = (IStorage *)(uintptr_t)0x1234;
    CHECK_HR(StgOpenStorage(NULL, &bs.iface, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &out), STG_E_INVALIDPOINTER);
    CHECK(out == NULL);
    CHECK(bs.releases == 1);

    /* Case 5B: Create a valid docfile, then toggle TT_TEST_STG_MAKE_ROOT_OOM=1 to test all make_root callers */
    WCHAR existing[MAX_PATH];
    wsprintfW(existing, L"%s\\h10s5_exist.stg", dir);
    DeleteFileW(existing);
    IStorage *s = NULL;
    CHECK_HR(StgCreateDocfile(existing, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s), S_OK);
    if (s) {
        IStream *st = NULL;
        CHECK_HR(IStorage_CreateStream(s, L"s1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &st), S_OK);
        if (st) IStream_Release(st);
        IStorage_Release(s);
    }

    SetEnvironmentVariableA("TT_TEST_STG_MAKE_ROOT_OOM", "1");
    run_h10s5_oom_child(existing);
    SetEnvironmentVariableA("TT_TEST_STG_MAKE_ROOT_OOM", NULL);
    DeleteFileW(existing);
}

int main(void)
{

    WCHAR tmp[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%sh10_w1d_stor_%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL));

    test_h10s1_profile(dir);
    test_h10s2_esent(dir);
    test_h10s3_setupapi(dir);
    test_h10s5_ole32_storage(dir);

    RemoveDirectoryW(dir);
    if (fails) {
        printf("TEST_H10_W1D_STORAGE_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H10_W1D_STORAGE_1440 OK\n");
    return 0;
}
