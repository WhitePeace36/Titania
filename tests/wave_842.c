/* Wave 842: MSI Wine conformance regression tests (DB/SQL, formatting, SourceList,
 * packages/costing/actions, product/component queries, summary info, UI handlers). */
#define _WIN32_WINNT 0x0A00
#define _WIN32_MSI 500
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <msi.h>
#include <msiquery.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKR(e, v) do { UINT r_ = (UINT)(e); if (r_ != (UINT)(v)) { printf("FAIL line %d: %s = %u, expected %u\n", __LINE__, #e, r_, (UINT)(v)); fails++; } } while (0)

static char tmpdir[MAX_PATH];

static UINT run_sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0;
    UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (r) return r;
    r = MsiViewExecute(v, 0);
    MsiViewClose(v);
    MsiCloseHandle(v);
    return r;
}

static void mkpath(char *out, const char *name)
{
    snprintf(out, MAX_PATH, "%s\\%s", tmpdir, name);
}

static void write_file_str(const char *path, const char *data)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, data, (DWORD)strlen(data), &w, NULL);
        CloseHandle(h);
    }
}

/* 1. DB / SQL conformance fixes */
static void test_db_sql(void)
{
    char db1[MAX_PATH], db2[MAX_PATH], mst[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
    MSIHANDLE hdb = 0, hdb2 = 0, hv = 0, hr = 0, hr2 = 0, hsi = 0;
    char buf[256];
    DWORD sz;
    UINT r;

    /* Uncommitted MSIDBOPEN_CREATE file is unlinked on close (Windows db.c:146-155) */
    mkpath(db1, "uncommitted.msi");
    DeleteFileA(db1);
    CHECKR(MsiOpenDatabaseA(db1, MSIDBOPEN_CREATE, &hdb), ERROR_SUCCESS);
    CHECK(GetFileAttributesA(db1) != INVALID_FILE_ATTRIBUTES);
    CHECKR(MsiCloseHandle(hdb), ERROR_SUCCESS);
    CHECK(GetFileAttributesA(db1) == INVALID_FILE_ATTRIBUTES);

    /* Create database and test SQL fixes */
    mkpath(db1, "w842_db1.msi");
    DeleteFileA(db1);
    CHECKR(MsiOpenDatabaseA(db1, MSIDBOPEN_CREATEDIRECT, &hdb), ERROR_SUCCESS);
    CHECKR(MsiDatabaseCommit(hdb), ERROR_SUCCESS);
    MsiCloseHandle(hdb);

    /* Same-file MsiOpenDatabase(path, path) must fail ERROR_OPEN_FAILED without corrupting file */
    CHECKR(MsiOpenDatabaseA(db1, db1, &hdb), ERROR_OPEN_FAILED);
    CHECK(GetFileAttributesA(db1) != INVALID_FILE_ATTRIBUTES);

    CHECKR(MsiOpenDatabaseA(db1, MSIDBOPEN_DIRECT, &hdb), ERROR_SUCCESS);

    /* Duplicate PK column name in CREATE TABLE rejected */
    CHECKR(run_sql(hdb, "CREATE TABLE `DupPK` (`A` INT NOT NULL, `B` CHAR(16) PRIMARY KEY `A`, `A`)"), ERROR_BAD_QUERY_SYNTAX);

    /* CR outside backticks is rejected as syntax error */
    CHECKR(run_sql(hdb, "CREATE TABLE `Bad`\r (`A` CHAR(16) NOT NULL PRIMARY KEY `A`)"), ERROR_BAD_QUERY_SYNTAX);
    CHECKR(run_sql(hdb, "CREATE TABLE `Bad` (`A` CHAR(16\r) NOT NULL PRIMARY KEY `A`)"), ERROR_BAD_QUERY_SYNTAX);

    /* PK column reorder: PK column moved into slot 0 */
    CHECKR(run_sql(hdb, "CREATE TABLE `T1` (`Val` CHAR(32), `Id` INT NOT NULL PRIMARY KEY `Id`)"), ERROR_SUCCESS);
    CHECKR(MsiDatabaseOpenViewA(hdb, "SELECT * FROM `T1`", &hv), ERROR_SUCCESS);
    CHECKR(MsiViewGetColumnInfo(hv, MSICOLINFO_NAMES, &hr), ERROR_SUCCESS);
    sz = sizeof(buf); CHECKR(MsiRecordGetStringA(hr, 1, buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "Id") == 0);
    sz = sizeof(buf); CHECKR(MsiRecordGetStringA(hr, 2, buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "Val") == 0);
    MsiCloseHandle(hr); MsiCloseHandle(hv);

    /* TEMPORARY PK column in persistent table rejected */
    CHECKR(run_sql(hdb, "CREATE TABLE `BadTmp` (`A` CHAR(16) NOT NULL TEMPORARY, `B` INT PRIMARY KEY `A`)"), ERROR_FUNCTION_FAILED);

    /* Unheld all-temp table immediately dropped; held temp table visible in _Tables until FREE */
    CHECKR(run_sql(hdb, "CREATE TABLE `TmpDrop` (`A` INT TEMPORARY PRIMARY KEY `A`)"), ERROR_SUCCESS);
    CHECK(MsiDatabaseIsTablePersistentA(hdb, "TmpDrop") == MSICONDITION_NONE);
    CHECKR(run_sql(hdb, "CREATE TABLE `TmpHeld` (`A` INT TEMPORARY PRIMARY KEY `A`) HOLD"), ERROR_SUCCESS);
    CHECK(MsiDatabaseIsTablePersistentA(hdb, "TmpHeld") == MSICONDITION_FALSE);
    CHECKR(run_sql(hdb, "ALTER TABLE `TmpHeld` FREE"), ERROR_SUCCESS);
    CHECK(MsiDatabaseIsTablePersistentA(hdb, "TmpHeld") == MSICONDITION_NONE);

    /* Duplicate column in ALTER TABLE rejected at prepare */
    CHECKR(MsiDatabaseOpenViewA(hdb, "ALTER TABLE `T1` ADD `Val` CHAR(16)", &hv), ERROR_BAD_QUERY_SYNTAX);

    /* String comparison with < or > and LHS string literal rejected */
    CHECKR(MsiDatabaseOpenViewA(hdb, "SELECT * FROM `T1` WHERE `Val` < 'b'", &hv), ERROR_BAD_QUERY_SYNTAX);
    CHECKR(MsiDatabaseOpenViewA(hdb, "SELECT * FROM `T1` WHERE 'a' = 'b'", &hv), ERROR_BAD_QUERY_SYNTAX);

    /* MsiViewFetch on non-SELECT returns ERROR_FUNCTION_FAILED; MsiViewGetColumnInfo on CREATE succeeds */
    CHECKR(MsiDatabaseOpenViewA(hdb, "CREATE TABLE `T2` (`K` INT NOT NULL, `V` CHAR(32) PRIMARY KEY `K`)", &hv), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(hv, 0), ERROR_SUCCESS);
    CHECKR(MsiViewGetColumnInfo(hv, MSICOLINFO_NAMES, &hr), ERROR_SUCCESS);
    MsiCloseHandle(hr);
    CHECKR(MsiViewFetch(hv, &hr), ERROR_FUNCTION_FAILED);
    MsiViewClose(hv); MsiCloseHandle(hv);

    /* MsiViewFetch wraparound (no aliasing of pass-1 mutations) & MsiViewGetError MOREDATA retry */
    CHECKR(run_sql(hdb, "INSERT INTO `T1` (`Id`, `Val`) VALUES (1, 'one')"), ERROR_SUCCESS);
    CHECKR(MsiDatabaseOpenViewA(hdb, "SELECT `Id`, `Val` FROM `T1`", &hv), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(hv, 0), ERROR_SUCCESS);
    CHECKR(MsiViewFetch(hv, &hr), ERROR_SUCCESS);
    MsiRecordSetStringA(hr, 2, "mutated");
    CHECKR(MsiViewFetch(hv, &hr2), ERROR_NO_MORE_ITEMS);
    CHECKR(MsiViewFetch(hv, &hr2), ERROR_SUCCESS); /* wrapped around */
    sz = sizeof(buf); CHECKR(MsiRecordGetStringA(hr2, 2, buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "one") == 0);
    /* Validate duplicate PK -> MOREDATA returns required size & consumes error (Windows db.c:9345-9375);
     * the validations need a _Validation table (Win11 26100: ERROR_FUNCTION_FAILED without one) */
    CHECKR(MsiViewModify(hv, MSIMODIFY_VALIDATE_NEW, hr2), ERROR_FUNCTION_FAILED);
    CHECKR(run_sql(hdb, "CREATE TABLE `_Validation` (`Table` CHAR(32) NOT NULL, `Column` CHAR(32) NOT NULL, "
                        "`Nullable` CHAR(4) NOT NULL PRIMARY KEY `Table`, `Column`)"), ERROR_SUCCESS);
    CHECKR(MsiViewModify(hv, MSIMODIFY_VALIDATE_NEW, hr2), ERROR_INVALID_DATA);
    sz = 1;
    CHECK(MsiViewGetErrorA(hv, buf, &sz) == MSIDBERROR_MOREDATA);
    CHECK(sz == 2);
    sz = sizeof(buf);
    CHECK(MsiViewGetErrorA(hv, buf, &sz) == MSIDBERROR_NOERROR);
    CHECKR(MsiViewModify(hv, MSIMODIFY_VALIDATE_NEW, hr2), ERROR_INVALID_DATA);
    sz = sizeof(buf);
    CHECK(MsiViewGetErrorA(hv, buf, &sz) == MSIDBERROR_DUPLICATEKEY);
    CHECK(strcmp(buf, "Id") == 0);
    MsiCloseHandle(hr); MsiCloseHandle(hr2);
    MsiViewClose(hv); MsiCloseHandle(hv);

    CHECKR(MsiDatabaseOpenViewA(hdb, "SELECT `Id` FROM `T1`", &hv), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(hv, 0), ERROR_SUCCESS);
    hr = MsiCreateRecord(1);
    MsiRecordSetInteger(hr, 1, 1);
    CHECKR(MsiViewModify(hv, MSIMODIFY_ASSIGN, hr), ERROR_SUCCESS);
    MsiCloseHandle(hr); MsiViewClose(hv); MsiCloseHandle(hv);

    CHECKR(MsiDatabaseOpenViewA(hdb, "SELECT `Val` FROM `T1` WHERE `Id` = 1", &hv), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(hv, 0), ERROR_SUCCESS);
    CHECKR(MsiViewFetch(hv, &hr), ERROR_SUCCESS);
    CHECK(MsiRecordIsNull(hr, 1));
    MsiCloseHandle(hr); MsiViewClose(hv); MsiCloseHandle(hv);

    /* Joined-view MsiViewModify(UPDATE/REFRESH) */
    CHECKR(run_sql(hdb, "INSERT INTO `T2` (`K`, `V`) VALUES (1, 'old')"), ERROR_SUCCESS);
    CHECKR(MsiDatabaseOpenViewA(hdb, "SELECT `T1`.`Id`, `T2`.`V` FROM `T1`, `T2` WHERE `T1`.`Id` = `T2`.`K`", &hv), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(hv, 0), ERROR_SUCCESS);
    CHECKR(MsiViewFetch(hv, &hr), ERROR_SUCCESS);
    MsiRecordSetStringA(hr, 2, "new");
    CHECKR(MsiViewModify(hv, MSIMODIFY_UPDATE, hr), ERROR_SUCCESS);
    MsiRecordSetStringA(hr, 2, "junk");
    CHECKR(MsiViewModify(hv, MSIMODIFY_REFRESH, hr), ERROR_SUCCESS);
    sz = sizeof(buf); CHECKR(MsiRecordGetStringA(hr, 2, buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "new") == 0);
    MsiCloseHandle(hr); MsiViewClose(hv); MsiCloseHandle(hv);

    /* UPDATE _Streams */
    mkpath(f1, "s1.txt"); mkpath(f2, "s2.txt");
    write_file_str(f1, "first");
    write_file_str(f2, "second");
    hr = MsiCreateRecord(1);
    CHECKR(MsiRecordSetStreamA(hr, 1, f1), ERROR_SUCCESS);
    CHECKR(MsiDatabaseOpenViewA(hdb, "INSERT INTO `_Streams` (`Name`, `Data`) VALUES ('st1', ?)", &hv), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(hv, hr), ERROR_SUCCESS);
    MsiViewClose(hv); MsiCloseHandle(hv); MsiCloseHandle(hr);
    hr = MsiCreateRecord(1);
    CHECKR(MsiRecordSetStreamA(hr, 1, f2), ERROR_SUCCESS);
    CHECKR(MsiDatabaseOpenViewA(hdb, "UPDATE `_Streams` SET `Data` = ? WHERE `Name` = 'st1'", &hv), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(hv, hr), ERROR_SUCCESS);
    MsiViewClose(hv); MsiCloseHandle(hv); MsiCloseHandle(hr);
    CHECKR(MsiDatabaseOpenViewA(hdb, "SELECT `Data` FROM `_Streams` WHERE `Name` = 'st1'", &hv), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(hv, 0), ERROR_SUCCESS);
    CHECKR(MsiViewFetch(hv, &hr), ERROR_SUCCESS);
    memset(buf, 0, sizeof(buf)); sz = sizeof(buf);
    CHECKR(MsiRecordReadStream(hr, 1, buf, &sz), ERROR_SUCCESS);
    CHECK(sz == 6 && memcmp(buf, "second", 6) == 0);
    MsiCloseHandle(hr); MsiViewClose(hv); MsiCloseHandle(hv);
    DeleteFileA(f1); DeleteFileA(f2);

    /* MsiSummaryInfoSetProperty on read-only suminfo (updates==0) returns ERROR_FUNCTION_FAILED even for pid==0 */
    CHECKR(MsiGetSummaryInformationA(hdb, NULL, 0, &hsi), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoSetPropertyA(hsi, 0, VT_EMPTY, 0, NULL, ""), ERROR_FUNCTION_FAILED);
    MsiCloseHandle(hsi);

    /* MsiDatabaseMerge schema mismatch & differing column count + _TransformView */
    mkpath(db2, "w842_db2.msi");
    mkpath(mst, "w842.mst");
    DeleteFileA(db2); DeleteFileA(mst);
    CHECKR(MsiOpenDatabaseA(db2, MSIDBOPEN_CREATEDIRECT, &hdb2), ERROR_SUCCESS);
    CHECKR(run_sql(hdb2, "CREATE TABLE `T2` (`K` INT NOT NULL, `V` CHAR(32) PRIMARY KEY `K`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb2, "INSERT INTO `T2` (`K`, `V`) VALUES (1, 'changed')"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb2, "INSERT INTO `T2` (`K`, `V`) VALUES (2, 'added')"), ERROR_SUCCESS);
    CHECKR(MsiDatabaseGenerateTransformA(hdb2, hdb, mst, 0, 0), ERROR_SUCCESS);
    CHECKR(MsiDatabaseApplyTransformA(hdb, mst, MSITRANSFORM_ERROR_VIEWTRANSFORM), ERROR_SUCCESS);
    CHECK(MsiDatabaseIsTablePersistentA(hdb, "_TransformView") == MSICONDITION_FALSE);
    CHECKR(MsiDatabaseOpenViewA(hdb, "SELECT `Table`, `Column` FROM `_TransformView`", &hv), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(hv, 0), ERROR_SUCCESS);
    CHECKR(MsiViewFetch(hv, &hr2), ERROR_SUCCESS);
    MsiCloseHandle(hr2); MsiViewClose(hv); MsiCloseHandle(hv);

    /* Merge atomic schema pre-check: earlier new table NOT created when a later table has schema mismatch */
    CHECKR(run_sql(hdb2, "CREATE TABLE `NewOnly` (`N` INT NOT NULL PRIMARY KEY `N`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb2, "CREATE TABLE `T1` (`Id` CHAR(16) NOT NULL, `Val` INT PRIMARY KEY `Id`)"), ERROR_SUCCESS);
    CHECKR(MsiDatabaseMergeA(hdb, hdb2, "MergeErr"), ERROR_DATATYPE_MISMATCH);
    CHECK(MsiDatabaseIsTablePersistentA(hdb, "MergeErr") == MSICONDITION_NONE);
    CHECK(MsiDatabaseIsTablePersistentA(hdb, "NewOnly") == MSICONDITION_NONE);

    MsiCloseHandle(hdb2);
    MsiCloseHandle(hdb);
    DeleteFileA(db1); DeleteFileA(db2); DeleteFileA(mst);
}

/* 2. MsiFormatRecord two-pass + {{...}} + MsiProcessMessage */
static void test_format_and_message(void)
{
    MSIHANDLE hr = MsiCreateRecord(3), hpkg = 0;
    char buf[128];
    DWORD sz;

    /* MsiOpenPackage("") + MsiFormatRecord two-pass ([1], {{...}}, [\x], {group}) + MsiProcessMessage */
    CHECKR(MsiOpenPackageA("", &hpkg), ERROR_SUCCESS);
    MsiRecordSetStringA(hr, 0, "A [1] {{drop}} [\\x]");
    MsiRecordSetStringA(hr, 1, "B");
    sz = sizeof(buf);
    CHECKR(MsiFormatRecordA(0, hr, buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "A B  [\\x]") == 0);
    sz = sizeof(buf);
    CHECKR(MsiFormatRecordA(hpkg, hr, buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "A B  x") == 0);

    /* {group with missing [2]} removed; {group with present [1]} kept */
    MsiRecordSetStringA(hr, 0, "{keep [1]}{drop [2]}");
    sz = sizeof(buf);
    CHECKR(MsiFormatRecordA(0, hr, buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "keep B") == 0);

    /* Mixed {[1] [PROP]} group: empty [1] drops group even when [PROP] is set */
    CHECKR(MsiSetPropertyA(hpkg, "MYPROP", "VAL"), ERROR_SUCCESS);
    MsiRecordSetStringA(hr, 0, "pre{[2] [MYPROP]}post");
    sz = sizeof(buf);
    CHECKR(MsiFormatRecordA(hpkg, hr, buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "prepost") == 0);

    /* MsiProcessMessage rejecting INITIALIZE/TERMINATE */
    CHECK(MsiProcessMessage(hpkg, INSTALLMESSAGE_INITIALIZE, hr) == -1);
    CHECK(MsiProcessMessage(hpkg, INSTALLMESSAGE_TERMINATE, hr) == -1);
    CHECK(MsiProcessMessage(hpkg, INSTALLMESSAGE_INFO, hr) == 0);

    /* MsiGetProductProperty with empty property name */
    sz = sizeof(buf); strcpy(buf, "junk");
    CHECKR(MsiGetProductPropertyA(hpkg, "", buf, &sz), ERROR_SUCCESS);
    CHECK(buf[0] == 0 && sz == 0);

    MsiCloseHandle(hpkg);
    MsiCloseHandle(hr);
}

/* 3. MsiSourceList* parity */
static void test_sourcelist(void)
{
    static const char prod[] = "{A1B2C3D4-E5F6-4789-ABCD-0123456789EF}";
    static const char prod_sq[] = "4D3C2B1A6F5E9874BADC1032547698FE";
    char keypath[256], buf[128], prompt[128];
    DWORD sz, psz, disk_id;
    HKEY hk = NULL;

    snprintf(keypath, sizeof(keypath), "Software\\Microsoft\\Installer\\Products\\%s", prod_sq);
    RegDeleteTreeA(HKEY_CURRENT_USER, keypath);
    CHECKR(RegCreateKeyExA(HKEY_CURRENT_USER, keypath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL), ERROR_SUCCESS);
    RegCloseKey(hk);

    /* Invalid MSICODE_* high bits rejected */
    sz = sizeof(buf);
    CHECKR(MsiSourceListGetInfoA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED, 0x80000000u,
                                 "PackageName", buf, &sz), ERROR_INVALID_PARAMETER);
    CHECKR(MsiSourceListGetInfoA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED, 0xC0000000u,
                                 "PackageName", buf, &sz), ERROR_INVALID_PARAMETER);

    /* Missing SourceList key -> ERROR_BAD_CONFIGURATION */
    sz = sizeof(buf);
    CHECKR(MsiSourceListGetInfoA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED, MSICODE_PRODUCT,
                                 "PackageName", buf, &sz), ERROR_BAD_CONFIGURATION);

    /* Create SourceList subkey, then add sources with slash normalization + gap-stop enumeration */
    {
        char slkey[300];
        snprintf(slkey, sizeof(slkey), "%s\\SourceList", keypath);
        CHECKR(RegCreateKeyExA(HKEY_CURRENT_USER, slkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL), ERROR_SUCCESS);
        RegCloseKey(hk);
    }
    CHECKR(MsiSourceListAddSourceExA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                     MSICODE_PRODUCT | MSISOURCETYPE_NETWORK, "C:\\w842\\one", 1), ERROR_SUCCESS);
    CHECKR(MsiSourceListAddSourceExA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                     MSICODE_PRODUCT | MSISOURCETYPE_NETWORK, "C:\\w842\\two", 2), ERROR_SUCCESS);
    CHECKR(MsiSourceListAddSourceExA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                     MSICODE_PRODUCT | MSISOURCETYPE_URL, "http://example.com/w842", 1), ERROR_SUCCESS);
    sz = 3; strcpy(buf, "ZZ");
    CHECKR(MsiSourceListEnumSourcesA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                     MSICODE_PRODUCT | MSISOURCETYPE_NETWORK, 0, buf, &sz), ERROR_MORE_DATA);
    CHECK(strcmp(buf, "ZZ") == 0); /* buffer untouched on ERROR_MORE_DATA */

    sz = sizeof(buf);
    CHECKR(MsiSourceListEnumSourcesA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                     MSICODE_PRODUCT | MSISOURCETYPE_NETWORK, 0, buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "C:\\w842\\one\\") == 0);
    /* ERROR_MORE_DATA at idx > 0 must permit retrying at idx == 1 */
    sz = 3; strcpy(buf, "YY");
    CHECKR(MsiSourceListEnumSourcesA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                     MSICODE_PRODUCT | MSISOURCETYPE_NETWORK, 1, buf, &sz), ERROR_MORE_DATA);
    CHECK(strcmp(buf, "YY") == 0);
    sz = sizeof(buf);
    CHECKR(MsiSourceListEnumSourcesA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                     MSICODE_PRODUCT | MSISOURCETYPE_NETWORK, 1, buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "C:\\w842\\two\\") == 0);
    sz = sizeof(buf);
    CHECKR(MsiSourceListEnumSourcesA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                     MSICODE_PRODUCT | MSISOURCETYPE_NETWORK, 2, buf, &sz), ERROR_NO_MORE_ITEMS);
    sz = sizeof(buf);
    CHECKR(MsiSourceListEnumSourcesA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                     MSICODE_PRODUCT | MSISOURCETYPE_URL, 0, buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "http://example.com/w842/") == 0);

    /* Media disks: signed negative DiskId + ERROR_MORE_DATA retry at idx > 0 */
    CHECKR(MsiSourceListAddMediaDiskA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                      MSICODE_PRODUCT, (DWORD)-5, "NegVol", "NegPrompt"), ERROR_SUCCESS);
    CHECKR(MsiSourceListAddMediaDiskA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                      MSICODE_PRODUCT, 1, "Vol1", "Prompt1"), ERROR_SUCCESS);
    disk_id = 0; sz = sizeof(buf); psz = sizeof(prompt);
    CHECKR(MsiSourceListEnumMediaDisksA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                        MSICODE_PRODUCT, 0, &disk_id, buf, &sz, prompt, &psz), ERROR_SUCCESS);
    CHECK((int)disk_id == -5 && strcmp(buf, "NegVol") == 0 && strcmp(prompt, "NegPrompt") == 0);
    sz = 2; psz = sizeof(prompt);
    CHECKR(MsiSourceListEnumMediaDisksA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                        MSICODE_PRODUCT, 1, &disk_id, buf, &sz, prompt, &psz), ERROR_MORE_DATA);
    disk_id = 0; sz = sizeof(buf); psz = sizeof(prompt);
    CHECKR(MsiSourceListEnumMediaDisksA(prod, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                        MSICODE_PRODUCT, 1, &disk_id, buf, &sz, prompt, &psz), ERROR_SUCCESS);
    CHECK(disk_id == 1 && strcmp(buf, "Vol1") == 0 && strcmp(prompt, "Prompt1") == 0);

    RegDeleteTreeA(HKEY_CURRENT_USER, keypath);
}

/* 4. Package costing, MsiEnumComponentCosts, MsiGetFeatureCost, CostInitialize vs CostFinalize, ExternalUI */
static int WINAPI dummy_ui_a(LPVOID ctx, UINT msg, LPCSTR text) { (void)ctx; (void)msg; (void)text; return 0; }
static int WINAPI dummy_ui_w(LPVOID ctx, UINT msg, LPCWSTR text) { (void)ctx; (void)msg; (void)text; return 0; }

static void test_package_costing_and_ui(void)
{
    char dbp[MAX_PATH], pkgname[64], drive[16], buf[MAX_PATH];
    MSIHANDLE hdb = 0, hpkg = 0;
    DWORD sz;
    INT cost = 0, temp = 0;
    INSTALLUI_HANDLERA prev_a;
    INSTALLUI_HANDLERW prev_w;

    /* Separate ANSI/Wide external UI handler tracking */
    prev_a = MsiSetExternalUIA(dummy_ui_a, INSTALLLOGMODE_INFO, NULL);
    CHECK(prev_a == NULL);
    prev_w = MsiSetExternalUIW(dummy_ui_w, INSTALLLOGMODE_INFO, NULL);
    CHECK(prev_w == NULL);
    prev_a = MsiSetExternalUIA(NULL, 0, NULL);
    CHECK(prev_a == NULL); /* previous was wide, not ANSI; this also cleared the active handler */
    prev_w = MsiSetExternalUIW(NULL, 0, NULL);
    CHECK(prev_w == NULL);

    /* MsiGetComponentPathEx zeroes *len on INSTALLSTATE_UNKNOWN */
    {
        typedef INSTALLSTATE (WINAPI *gcp_ex_t)(LPCSTR, LPCSTR, LPCSTR, MSIINSTALLCONTEXT, LPSTR, LPDWORD);
        gcp_ex_t pMsiGetComponentPathExA = (gcp_ex_t)GetProcAddress(GetModuleHandleA("msi.dll"), "MsiGetComponentPathExA");
        CHECK(pMsiGetComponentPathExA != NULL);
        if (pMsiGetComponentPathExA) {
            sz = 99;
            CHECK(pMsiGetComponentPathExA("{11111111-2222-3333-4444-555555555555}",
                                          "{66666666-7777-8888-9999-AAAAAAAAAAAA}",
                                          NULL, MSIINSTALLCONTEXT_MACHINE, buf, &sz) == INSTALLSTATE_UNKNOWN);
            CHECK(sz == 0);
        }
    }

    mkpath(dbp, "w842_cost.msi");
    DeleteFileA(dbp);
    CHECKR(MsiOpenDatabaseA(dbp, MSIDBOPEN_CREATEDIRECT, &hdb), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('APPDIR', 'TARGETDIR', 'w842app')"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('C1', '{B1B2B3B4-C1C2-4D1D-8E1E-010203040506}', 'APPDIR', 0, 'f1')"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('f1', 'C1', 'a.bin', 5000, 8192, 1)"), ERROR_SUCCESS);
    CHECKR(MsiDatabaseCommit(hdb), ERROR_SUCCESS);

    snprintf(pkgname, sizeof(pkgname), "#%lu", (unsigned long)hdb);
    CHECKR(MsiOpenPackageA(pkgname, &hpkg), 1620 /* ERROR_INSTALL_PACKAGE_INVALID: no package code and page count (Windows 11 26100) */);
    MSIHANDLE si = 0;
    CHECKR(MsiGetSummaryInformationA(hdb, NULL, 3, &si), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoSetPropertyA(si, 7 /* PID_TEMPLATE */, VT_LPSTR, 0, NULL, ";1033"), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoSetPropertyA(si, 9 /* PID_REVNUMBER */, VT_LPSTR, 0, NULL, "{B1B2B3B4-C1C2-4D1D-8E1E-0102030405FF}"), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoSetPropertyA(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoPersist(si), ERROR_SUCCESS);
    MsiCloseHandle(si);
    CHECKR(MsiDatabaseCommit(hdb), ERROR_SUCCESS);
    CHECKR(MsiOpenPackageA(pkgname, &hpkg), ERROR_SUCCESS);

    /* Before CostInitialize -> ERROR_INVALID_HANDLE_STATE */
    sz = sizeof(drive);
    CHECKR(MsiEnumComponentCostsA(hpkg, "C1", 0, INSTALLSTATE_LOCAL, drive, &sz, &cost, &temp), ERROR_INVALID_HANDLE_STATE);

    /* CostInitialize does NOT publish directory props or SourceDir yet */
    CHECKR(MsiDoActionA(hpkg, "CostInitialize"), ERROR_SUCCESS);
    sz = sizeof(buf);
    CHECKR(MsiGetPropertyA(hpkg, "APPDIR", buf, &sz), ERROR_SUCCESS);
    CHECK(buf[0] == 0);
    sz = sizeof(buf);
    CHECKR(MsiGetPropertyA(hpkg, "SourceDir", buf, &sz), ERROR_SUCCESS);
    CHECK(buf[0] == 0);

    /* After CostInitialize, before CostFinalize -> ERROR_FUNCTION_NOT_CALLED */
    sz = sizeof(drive);
    CHECKR(MsiEnumComponentCostsA(hpkg, "C1", 0, INSTALLSTATE_LOCAL, drive, &sz, &cost, &temp), ERROR_FUNCTION_NOT_CALLED);

    /* Setting APPDIR between CostInitialize and CostFinalize is preserved by CostFinalize */
    CHECKR(MsiSetPropertyA(hpkg, "APPDIR", "C:\\w842_custom\\"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(hpkg, "CostFinalize"), ERROR_SUCCESS);
    sz = sizeof(buf);
    CHECKR(MsiGetPropertyA(hpkg, "APPDIR", buf, &sz), ERROR_SUCCESS);
    CHECK(_stricmp(buf, "C:\\w842_custom\\") == 0);

    /* After CostFinalize, before InstallValidate -> ERROR_FUNCTION_NOT_CALLED */
    sz = sizeof(drive);
    CHECKR(MsiEnumComponentCostsA(hpkg, "C1", 0, INSTALLSTATE_LOCAL, drive, &sz, &cost, &temp), ERROR_FUNCTION_NOT_CALLED);

    /* After InstallValidate -> exact sector cost: ceil(5000/4096)*8 = 16 sectors */
    CHECKR(MsiDoActionA(hpkg, "InstallValidate"), ERROR_SUCCESS);
    sz = sizeof(drive);
    CHECKR(MsiEnumComponentCostsA(hpkg, "NoSuch", 0, INSTALLSTATE_LOCAL, drive, &sz, &cost, &temp), ERROR_UNKNOWN_COMPONENT);
    sz = sizeof(drive); cost = -1; temp = -1;
    CHECKR(MsiEnumComponentCostsA(hpkg, "C1", 0, INSTALLSTATE_LOCAL, drive, &sz, &cost, &temp), ERROR_SUCCESS);
    CHECK(sz == 2 && cost == 16 && temp == 0);
    cost = -1;
    CHECKR(MsiGetFeatureCostA(hpkg, "F1", MSICOSTTREE_SELFONLY, INSTALLSTATE_LOCAL, &cost), ERROR_SUCCESS);
    CHECK(cost == 16);
    cost = -1;
    CHECKR(MsiGetFeatureCostA(hpkg, "F1", MSICOSTTREE_SELFONLY, INSTALLSTATE_ABSENT, &cost), ERROR_SUCCESS);
    CHECK(cost == 0);
    CHECKR(MsiGetFeatureCostA(hpkg, "F1", MSICOSTTREE_SELFONLY, (INSTALLSTATE)99, &cost), ERROR_INVALID_PARAMETER);

    MsiCloseHandle(hpkg);
    MsiCloseHandle(hdb);
    DeleteFileA(dbp);
}

/* 5. MoveFiles + PID_TEMPLATE platform rejection */
static void test_movefiles_and_template(void)
{
    char dbp[MAX_PATH], srcf[MAX_PATH], dstf[MAX_PATH], cmd[MAX_PATH * 2];
    MSIHANDLE hdb = 0, hsi = 0;

    mkpath(dbp, "w842_badarch.msi");
    DeleteFileA(dbp);
    CHECKR(MsiOpenDatabaseA(dbp, MSIDBOPEN_CREATEDIRECT, &hdb), ERROR_SUCCESS);
    CHECKR(MsiGetSummaryInformationA(hdb, NULL, 4, &hsi), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoSetPropertyA(hsi, 7 /* PID_TEMPLATE */, VT_LPSTR, 0, NULL, "BogusArch;1033"), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoPersist(hsi), ERROR_SUCCESS);
    MsiCloseHandle(hsi);
    CHECKR(MsiDatabaseCommit(hdb), ERROR_SUCCESS);
    MsiCloseHandle(hdb);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    CHECKR(MsiInstallProductA(dbp, NULL), ERROR_INSTALL_PLATFORM_UNSUPPORTED);
    DeleteFileA(dbp);

    /* MoveFiles copy/move action */
    mkpath(dbp, "w842_move.msi");
    mkpath(srcf, "mf_src.txt");
    mkpath(dstf, "mf_dst.txt");
    DeleteFileA(dbp); DeleteFileA(dstf);
    write_file_str(srcf, "movedata");

    CHECKR(MsiOpenDatabaseA(dbp, MSIDBOPEN_CREATEDIRECT, &hdb), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `Component` (`Component`, `Directory_`, `Attributes`) VALUES ('C1', 'TARGETDIR', 0)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "CREATE TABLE `MoveFile` (`FileKey` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `SourceName` CHAR(255), `DestName` CHAR(255), `SourceFolder` CHAR(72), `DestFolder` CHAR(72) NOT NULL, `Options` SHORT NOT NULL PRIMARY KEY `FileKey`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `MoveFile` (`FileKey`, `Component_`, `SourceName`, `DestName`, `SourceFolder`, `DestFolder`, `Options`) VALUES ('m1', 'C1', 'mf_src.txt', 'mf_dst.txt', 'MFSRC', 'MFDST', 1)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('MoveFiles', 3800)"), ERROR_SUCCESS);
    CHECKR(run_sql(hdb, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)"), ERROR_SUCCESS);
    CHECKR(MsiDatabaseCommit(hdb), ERROR_SUCCESS);
    MsiCloseHandle(hdb);

    snprintf(cmd, sizeof(cmd), "MFSRC=\"%s\" MFDST=\"%s\"", tmpdir, tmpdir);
    CHECKR(MsiInstallProductA(dbp, cmd), ERROR_SUCCESS);
    CHECK(GetFileAttributesA(dstf) != INVALID_FILE_ATTRIBUTES);
    CHECK(GetFileAttributesA(srcf) == INVALID_FILE_ATTRIBUTES);

    DeleteFileA(dstf); DeleteFileA(srcf); DeleteFileA(dbp);
}

int main(void)
{
    char base[MAX_PATH];
    GetTempPathA(sizeof(base), base);
    snprintf(tmpdir, sizeof(tmpdir), "%sw842_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(tmpdir, NULL);

    test_db_sql();
    test_format_and_message();
    test_sourcelist();
    test_package_costing_and_ui();
    test_movefiles_and_template();

    RemoveDirectoryA(tmpdir);
    if (fails) {
        printf("WAVE_842 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_842 OK\n");
    return 0;
}
