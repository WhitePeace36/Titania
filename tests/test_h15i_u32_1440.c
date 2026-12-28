/*
 * Regression test for Hunt-15 P4C User32-Ext & MSI-API/DB/Product fixes:
 *   H15I-5  (msi_api.cpp / msi_db.cpp): SumInfoObj / Database::suminfo snapshot isolation & race
 *   H15I-15 (msi_product.cpp): unregister_product rollback-safe icon/transform cache removal
 *   H15I-16 (msi_db.cpp): MsiViewModify rejects persistent INSERT/ASSIGN/REPLACE/MERGE/UPDATE/DELETE on READONLY DB
 *   H15I-24 (msi_product.cpp): MsiSourceListEnumMediaDisksW/A validates vol && !vol_len
 *   H15I-7  (user32_shell_legacy_ext.cpp): EnumDisplayDeviceModesW/A non-LAA i386 GuestScratch staging
 *   H15I-9  (user32_ui_ext.cpp): DlgDirList*W/A & DlgDirListComboBox*W/A guest lpPathSpec probing & length cap
 *   H15I-12 (user32_misc.cpp): EnumWindowStations/EnumDesktops cb validation + touch hit-testing/popup probes
 *   H15I-13 (user32_pointer.cpp): Pointer/touch/feedback/gesture guest pointer probing
 *   H15I-20 (user32_rim_inject_ext.cpp / user32_input.cpp): ShowSystemCursor independent of ShowCursor count
 *   H15I-25 (user32_ext.cpp / user32_pointer.cpp): TranslateAcceleratorA ACP->UTF-16 conversion
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- MSI dynamic types ---- */
typedef ULONG MSIHANDLE_;
#define MSIDBOPEN_READONLY_  ((LPCSTR)(ULONG_PTR)0)
#define MSIDBOPEN_TRANSACT_  ((LPCSTR)(ULONG_PTR)1)
#define MSIDBOPEN_CREATE_    ((LPCSTR)(ULONG_PTR)3)
#define MSIMODIFY_INSERT_           1
#define MSIMODIFY_UPDATE_           2
#define MSIMODIFY_ASSIGN_           3
#define MSIMODIFY_REPLACE_          4
#define MSIMODIFY_MERGE_            5
#define MSIMODIFY_DELETE_           6
#define MSIMODIFY_INSERT_TEMPORARY_ 7
#define VT_LPSTR_                   30
#define VT_I4_                      3
#define MSIINSTALLCONTEXT_MACHINE_  4

typedef UINT (WINAPI *pMsiOpenDatabaseA)(LPCSTR, LPCSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *pMsiDatabaseCommit)(MSIHANDLE_);
typedef UINT (WINAPI *pMsiCloseHandle)(MSIHANDLE_);
typedef UINT (WINAPI *pMsiDatabaseOpenViewA)(MSIHANDLE_, LPCSTR, MSIHANDLE_ *);
typedef UINT (WINAPI *pMsiViewExecute)(MSIHANDLE_, MSIHANDLE_);
typedef UINT (WINAPI *pMsiViewFetch)(MSIHANDLE_, MSIHANDLE_ *);
typedef UINT (WINAPI *pMsiViewModify)(MSIHANDLE_, int, MSIHANDLE_);
typedef UINT (WINAPI *pMsiViewClose)(MSIHANDLE_);
typedef MSIHANDLE_ (WINAPI *pMsiCreateRecord)(UINT);
typedef UINT (WINAPI *pMsiRecordSetStringA)(MSIHANDLE_, UINT, LPCSTR);
typedef UINT (WINAPI *pMsiRecordSetInteger)(MSIHANDLE_, UINT, int);
typedef UINT (WINAPI *pMsiRecordSetStreamA)(MSIHANDLE_, UINT, LPCSTR);
typedef UINT (WINAPI *pMsiGetSummaryInformationW)(MSIHANDLE_, LPCWSTR, UINT, MSIHANDLE_ *);
typedef UINT (WINAPI *pMsiSummaryInfoGetPropertyCount)(MSIHANDLE_, UINT *);
typedef UINT (WINAPI *pMsiSummaryInfoGetPropertyW)(MSIHANDLE_, UINT, UINT *, int *, FILETIME *, LPWSTR, DWORD *);
typedef UINT (WINAPI *pMsiSummaryInfoSetPropertyW)(MSIHANDLE_, UINT, UINT, int, FILETIME *, LPCWSTR);
typedef UINT (WINAPI *pMsiSummaryInfoPersist)(MSIHANDLE_);
typedef UINT (WINAPI *pMsiDatabaseImportA)(MSIHANDLE_, LPCSTR, LPCSTR);
typedef UINT (WINAPI *pMsiInstallProductA)(LPCSTR, LPCSTR);
typedef UINT (WINAPI *pMsiSetInternalUI)(DWORD, HWND *);
typedef UINT (WINAPI *pMsiSourceListEnumMediaDisksW)(LPCWSTR, LPCWSTR, int, DWORD, DWORD, DWORD *, LPWSTR, DWORD *, LPWSTR, DWORD *);
typedef UINT (WINAPI *pMsiSourceListEnumMediaDisksA)(LPCSTR, LPCSTR, int, DWORD, DWORD, DWORD *, LPSTR, DWORD *, LPSTR, DWORD *);

static struct {
    pMsiOpenDatabaseA OpenDatabaseA;
    pMsiDatabaseCommit DatabaseCommit;
    pMsiCloseHandle CloseHandle;
    pMsiDatabaseOpenViewA OpenViewA;
    pMsiViewExecute ViewExecute;
    pMsiViewFetch ViewFetch;
    pMsiViewModify ViewModify;
    pMsiViewClose ViewClose;
    pMsiCreateRecord CreateRecord;
    pMsiRecordSetStringA RecSetStrA;
    pMsiRecordSetInteger RecSetInt;
    pMsiRecordSetStreamA RecSetStreamA;
    pMsiGetSummaryInformationW GetSumInfoW;
    pMsiSummaryInfoGetPropertyCount SumGetCount;
    pMsiSummaryInfoGetPropertyW SumGetPropW;
    pMsiSummaryInfoSetPropertyW SumSetPropW;
    pMsiSummaryInfoPersist SumPersist;
    pMsiDatabaseImportA DatabaseImportA;
    pMsiInstallProductA InstallProductA;
    pMsiSetInternalUI SetInternalUI;
    pMsiSourceListEnumMediaDisksW EnumDisksW;
    pMsiSourceListEnumMediaDisksA EnumDisksA;
} M;

static UINT msi_sql(MSIHANDLE_ db, const char *q)
{
    MSIHANDLE_ v = 0;
    UINT r = M.OpenViewA(db, q, &v);
    if (r) return r;
    r = M.ViewExecute(v, 0);
    M.ViewClose(v);
    M.CloseHandle(v);
    return r;
}

/* ---- H15I-5: SumInfoObj / Database::suminfo snapshot isolation & race ---- */
typedef struct {
    MSIHANDLE_ hWrite;
    volatile LONG stop;
    volatile LONG errors;
} suminfo_writer_arg;

static DWORD WINAPI suminfo_writer_thread(LPVOID p)
{
    suminfo_writer_arg *a = (suminfo_writer_arg *)p;
    for (int i = 0; i < 120 && !InterlockedCompareExchange(&a->stop, 0, 0); i++) {
        WCHAR buf[32];
        wsprintfW(buf, L"Title-%d", i);
        if (M.SumSetPropW(a->hWrite, 2, VT_LPSTR_, 0, NULL, buf) != ERROR_SUCCESS ||
            M.SumPersist(a->hWrite) != ERROR_SUCCESS) {
            InterlockedIncrement(&a->errors);
        }
    }
    return 0;
}

static void test_h15i_5_and_16(const char *tmp_dir)
{
    char db_path[MAX_PATH], st_path[MAX_PATH];
    snprintf(db_path, sizeof db_path, "%s\\h15i_sum_ro.msi", tmp_dir);
    snprintf(st_path, sizeof st_path, "%s\\h15i_blob.bin", tmp_dir);
    DeleteFileA(db_path);

    HANDLE hf = CreateFileA(st_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create stream tmp");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "BLOB", 4, &wr, NULL);
        CloseHandle(hf);
    }

    MSIHANDLE_ db = 0;
    CHECK(M.OpenDatabaseA(db_path, MSIDBOPEN_CREATE_, &db) == ERROR_SUCCESS && db, "create test db");
    CHECK(msi_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL PRIMARY KEY `Property`)") == 0, "create Property");
    CHECK(msi_sql(db, "CREATE TABLE `T2` (`K` CHAR(72) NOT NULL, `V` CHAR(72) NOT NULL PRIMARY KEY `K`)") == 0, "create T2");
    CHECK(msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('K1', 'V1')") == 0, "insert Property");
    CHECK(msi_sql(db, "INSERT INTO `T2` (`K`, `V`) VALUES ('K1', 'J1')") == 0, "insert T2");

    /* Insert a stream into _Streams for H15I-16 _Streams DELETE test */
    {
        MSIHANDLE_ vs = 0, rs = M.CreateRecord(2);
        CHECK(M.OpenViewA(db, "SELECT `Name`, `Data` FROM `_Streams`", &vs) == 0, "open _Streams");
        M.ViewExecute(vs, 0);
        M.RecSetStrA(rs, 1, "MyBlob");
        M.RecSetStreamA(rs, 2, st_path);
        CHECK(M.ViewModify(vs, MSIMODIFY_INSERT_, rs) == 0, "insert _Streams");
        M.CloseHandle(rs);
        M.ViewClose(vs);
        M.CloseHandle(vs);
    }

    MSIHANDLE_ hWrite = 0, hRead = 0, hRead2 = 0;
    CHECK(M.GetSumInfoW(db, NULL, 4, &hWrite) == ERROR_SUCCESS && hWrite, "H15I-5 open write suminfo");
    CHECK(M.SumSetPropW(hWrite, 2, VT_LPSTR_, 0, NULL, L"InitTitle") == ERROR_SUCCESS, "H15I-5 set initial title");
    CHECK(M.SumPersist(hWrite) == ERROR_SUCCESS, "H15I-5 persist initial title");
    M.CloseHandle(hWrite); hWrite = 0;

    /* Open read-only suminfo snapshot BEFORE updating & persisting a fresh write handle (Win11 seals handle after Persist) */
    CHECK(M.GetSumInfoW(db, NULL, 0, &hRead) == ERROR_SUCCESS && hRead, "H15I-5 open read suminfo");
    CHECK(M.GetSumInfoW(db, NULL, 4, &hWrite) == ERROR_SUCCESS && hWrite, "H15I-5 open second write suminfo");
    CHECK(M.SumSetPropW(hWrite, 2, VT_LPSTR_, 0, NULL, L"UpdatedTitle") == ERROR_SUCCESS, "H15I-5 set updated title");
    CHECK(M.SumPersist(hWrite) == ERROR_SUCCESS, "H15I-5 persist updated title");

    /* Snapshot isolation: hRead MUST still see "InitTitle", while fresh hRead2 sees "UpdatedTitle" */
    WCHAR val[64] = { 0 };
    DWORD vlen = 64;
    UINT dt = 0;
    CHECK(M.SumGetPropW(hRead, 2, &dt, NULL, NULL, val, &vlen) == ERROR_SUCCESS && wcscmp(val, L"InitTitle") == 0,
          "H15I-5 read-only SumInfoObj must not alias live db->suminfo (got '%ls')", val);

    CHECK(M.GetSumInfoW(db, NULL, 0, &hRead2) == ERROR_SUCCESS && hRead2, "H15I-5 open fresh read suminfo");
    vlen = 64; val[0] = 0;
    CHECK(M.SumGetPropW(hRead2, 2, &dt, NULL, NULL, val, &vlen) == ERROR_SUCCESS && wcscmp(val, L"UpdatedTitle") == 0,
          "H15I-5 fresh read SumInfoObj sees persisted title (got '%ls')", val);

    /* R1 regression: MsiDatabaseImportA(_SummaryInformation.idt) mutates db->suminfo->props in place;
     * open read-only hRead2 must remain isolated with "UpdatedTitle" while a fresh handle sees "ImportedTitle". */
    {
        char idt_path[MAX_PATH];
        snprintf(idt_path, sizeof idt_path, "%s\\_SummaryInformation.idt", tmp_dir);
        HANDLE hi = CreateFileA(idt_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hi != INVALID_HANDLE_VALUE, "H15I-5 create _SummaryInformation.idt");
        if (hi != INVALID_HANDLE_VALUE) {
            static const char idt[] = "PropertyId\tValue\r\ni2\tl255\r\n_SummaryInformation\tPropertyId\r\n2\tImportedTitle\r\n";
            DWORD wr = 0;
            WriteFile(hi, idt, (DWORD)(sizeof idt - 1), &wr, NULL);
            CloseHandle(hi);
        }
        CHECK(M.DatabaseImportA(db, tmp_dir, "_SummaryInformation.idt") == ERROR_SUCCESS,
              "H15I-5 MsiDatabaseImportA _SummaryInformation.idt");
        vlen = 64; val[0] = 0;
        CHECK(M.SumGetPropW(hRead2, 2, &dt, NULL, NULL, val, &vlen) == ERROR_SUCCESS && wcscmp(val, L"UpdatedTitle") == 0,
              "H15I-5 read-only SumInfoObj isolated from MsiDatabaseImportA (got '%ls')", val);
        MSIHANDLE_ hRead3 = 0;
        CHECK(M.GetSumInfoW(db, NULL, 0, &hRead3) == ERROR_SUCCESS && hRead3, "H15I-5 open post-import read suminfo");
        vlen = 64; val[0] = 0;
        CHECK(M.SumGetPropW(hRead3, 2, &dt, NULL, NULL, val, &vlen) == ERROR_SUCCESS && wcscmp(val, L"ImportedTitle") == 0,
              "H15I-5 post-import read SumInfoObj sees ImportedTitle (got '%ls')", val);
        M.CloseHandle(hRead3);
        DeleteFileA(idt_path);
    }
    M.CloseHandle(hRead2);

    /* Concurrent reader on hRead vs writer persisting hWrite */
    suminfo_writer_arg warg = { hWrite, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, suminfo_writer_thread, &warg, 0, NULL);
    CHECK(th != NULL, "H15I-5 start writer thread");
    for (int i = 0; i < 200; i++) {
        UINT cnt = 0;
        vlen = 64;
        CHECK(M.SumGetCount(hRead, &cnt) == ERROR_SUCCESS && cnt == 1, "H15I-5 concurrent count=%u", cnt);
        CHECK(M.SumGetPropW(hRead, 2, &dt, NULL, NULL, val, &vlen) == ERROR_SUCCESS && wcscmp(val, L"InitTitle") == 0,
              "H15I-5 concurrent read corrupted");
    }
    InterlockedExchange(&warg.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(warg.errors == 0, "H15I-5 writer thread errors=%ld", (long)warg.errors);

    M.CloseHandle(hRead);
    M.CloseHandle(hWrite);
    CHECK(M.DatabaseCommit(db) == ERROR_SUCCESS, "commit db");
    M.CloseHandle(db);

    /* ---- H15I-16: view_modify on MSIDBOPEN_READONLY ---- */
    MSIHANDLE_ ro = 0;
    CHECK(M.OpenDatabaseA(db_path, MSIDBOPEN_READONLY_, &ro) == ERROR_SUCCESS && ro, "H15I-16 open readonly");
    {
        MSIHANDLE_ v = 0, r = 0;
        CHECK(M.OpenViewA(ro, "SELECT `Property`, `Value` FROM `Property`", &v) == 0, "H15I-16 open view");
        CHECK(M.ViewExecute(v, 0) == 0, "H15I-16 exec");
        CHECK(M.ViewFetch(v, &r) == 0 && r, "H15I-16 fetch");

        M.RecSetStrA(r, 2, "Mutated");
        CHECK(M.ViewModify(v, MSIMODIFY_UPDATE_, r) == ERROR_FUNCTION_FAILED,
              "H15I-16 UPDATE on readonly DB must fail with ERROR_FUNCTION_FAILED");
        CHECK(M.ViewModify(v, MSIMODIFY_REPLACE_, r) == ERROR_FUNCTION_FAILED,
              "H15I-16 REPLACE on readonly DB must fail with ERROR_FUNCTION_FAILED");
        CHECK(M.ViewModify(v, MSIMODIFY_DELETE_, r) == ERROR_FUNCTION_FAILED,
              "H15I-16 DELETE on readonly DB must fail with ERROR_FUNCTION_FAILED");

        MSIHANDLE_ rnew = M.CreateRecord(2);
        M.RecSetStrA(rnew, 1, "K2");
        M.RecSetStrA(rnew, 2, "V2");
        CHECK(M.ViewModify(v, MSIMODIFY_INSERT_, rnew) == ERROR_FUNCTION_FAILED,
              "H15I-16 INSERT on readonly DB must fail");
        CHECK(M.ViewModify(v, MSIMODIFY_ASSIGN_, rnew) == ERROR_FUNCTION_FAILED,
              "H15I-16 ASSIGN on readonly DB must fail");
        CHECK(M.ViewModify(v, MSIMODIFY_MERGE_, rnew) == ERROR_FUNCTION_FAILED,
              "H15I-16 MERGE on readonly DB must fail");

        /* Temporary row insertion + update + delete MUST remain permitted on readonly DB */
        CHECK(M.ViewModify(v, MSIMODIFY_INSERT_TEMPORARY_, rnew) == ERROR_SUCCESS,
              "H15I-16 INSERT_TEMPORARY on readonly DB must succeed");
        M.RecSetStrA(rnew, 2, "V2_upd");
        CHECK(M.ViewModify(v, MSIMODIFY_UPDATE_, rnew) == ERROR_SUCCESS,
              "H15I-16 UPDATE of temporary row on readonly DB must succeed");
        CHECK(M.ViewModify(v, MSIMODIFY_DELETE_, rnew) == ERROR_SUCCESS,
              "H15I-16 DELETE of temporary row on readonly DB must succeed");

        M.CloseHandle(rnew);
        M.CloseHandle(r);
        M.ViewClose(v);
        M.CloseHandle(v);
    }
    /* Joined view UPDATE on readonly DB */
    {
        MSIHANDLE_ vj = 0, rj = 0;
        CHECK(M.OpenViewA(ro, "SELECT `Property`.`Property`, `Property`.`Value`, `T2`.`V` FROM `Property`, `T2` WHERE `Property`.`Property` = `T2`.`K`", &vj) == 0,
              "H15I-16 open join view");
        CHECK(M.ViewExecute(vj, 0) == 0 && M.ViewFetch(vj, &rj) == 0 && rj, "H15I-16 fetch join");
        M.RecSetStrA(rj, 2, "MutJoin");
        CHECK(M.ViewModify(vj, MSIMODIFY_UPDATE_, rj) == ERROR_FUNCTION_FAILED,
              "H15I-16 joined UPDATE on readonly DB must fail");
        M.CloseHandle(rj);
        M.ViewClose(vj);
        M.CloseHandle(vj);
    }
    /* _Streams DELETE on readonly DB */
    {
        MSIHANDLE_ vs = 0, rs = 0;
        CHECK(M.OpenViewA(ro, "SELECT `Name` FROM `_Streams` WHERE `Name` = 'MyBlob'", &vs) == 0, "H15I-16 open _Streams");
        CHECK(M.ViewExecute(vs, 0) == 0 && M.ViewFetch(vs, &rs) == 0 && rs, "H15I-16 fetch _Streams");
        CHECK(M.ViewModify(vs, MSIMODIFY_DELETE_, rs) == ERROR_FUNCTION_FAILED,
              "H15I-16 _Streams DELETE on readonly DB must fail");
        M.CloseHandle(rs);
        M.ViewClose(vs);
        M.CloseHandle(vs);
    }
    M.CloseHandle(ro);
    DeleteFileA(db_path);
    DeleteFileA(st_path);
}

/* ---- H15I-15 & H15I-24: unregister_product rollback & MsiSourceListEnumMediaDisks ---- */
static void test_h15i_15_and_24(const char *tmp_dir)
{
    static const char *PC_A = "{A1B2C3D4-E5F6-4708-91A2-B3C4D5E6F708}";
    static const WCHAR *PC_W = L"{A1B2C3D4-E5F6-4708-91A2-B3C4D5E6F708}";
    static const char *PKG_CODE = "{B2C3D4E5-F6A7-4819-A2B3-C4D5E6F70819}";
    char pkg[MAX_PATH], self_exe[MAX_PATH], sqlbuf[1024];
    snprintf(pkg, sizeof pkg, "%s\\h15i_rb.msi", tmp_dir);
    GetModuleFileNameA(NULL, self_exe, sizeof self_exe);
    DeleteFileA(pkg);

    MSIHANDLE_ db = 0;
    CHECK(M.OpenDatabaseA(pkg, MSIDBOPEN_CREATE_, &db) == 0 && db, "H15I-15 create pkg");
    CHECK(msi_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL PRIMARY KEY `Property`)") == 0, "Property");
    CHECK(msi_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)") == 0, "Directory");
    CHECK(msi_sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)") == 0, "Feature");
    CHECK(msi_sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)") == 0, "Component");
    CHECK(msi_sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)") == 0, "FeatureComponents");
    CHECK(msi_sql(db, "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)") == 0, "Media");
    CHECK(msi_sql(db, "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)") == 0, "CustomAction");
    CHECK(msi_sql(db, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)") == 0, "InstallExecuteSequence");

    snprintf(sqlbuf, sizeof sqlbuf, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%s')", PC_A);
    CHECK(msi_sql(db, sqlbuf) == 0, "ProductCode");
    CHECK(msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H15I Test')") == 0, "ProductName");
    CHECK(msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')") == 0, "ProductVersion");
    CHECK(msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')") == 0, "Manufacturer");
    CHECK(msi_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')") == 0, "ALLUSERS");
    snprintf(sqlbuf, sizeof sqlbuf, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('SELFEXE', '%s')", self_exe);
    CHECK(msi_sql(db, sqlbuf) == 0, "SELFEXE");

    CHECK(msi_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', NULL, 'SourceDir')") == 0, "TARGETDIR");
    CHECK(msi_sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Display`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 1, 0)") == 0, "Feature Main");
    CHECK(msi_sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('C1', '{C3D4E5F6-A7B8-4920-B3C4-D5E6F708192A}', 'TARGETDIR', 0)") == 0, "Comp C1");
    CHECK(msi_sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'C1')") == 0, "FC");
    CHECK(msi_sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `DiskPrompt`, `VolumeLabel`) VALUES (1, 0, 'DiskPrompt1', 'VOL1')") == 0, "Media 1");
    /* Deferred EXE action (50 | 0x400 = 1074) after RegisterProduct (6100), before InstallFinalize (6600) */
    CHECK(msi_sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('FailLate', 1074, 'SELFEXE', 'fail_ca')") == 0, "CA FailLate");
    CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)") == 0, "seq CostInitialize");
    CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)") == 0, "seq CostFinalize");
    CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallValidate', 1400)") == 0, "seq InstallValidate");
    CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)") == 0, "seq InstallInitialize");
    CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('ProcessComponents', 1600)") == 0, "seq ProcessComponents");
    CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RegisterProduct', 6100)") == 0, "seq RegisterProduct");
    CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishFeatures', 6300)") == 0, "seq PublishFeatures");
    CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishProduct', 6400)") == 0, "seq PublishProduct");
    CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('FailLate', 'FAILLATE=1', 6500)") == 0, "seq FailLate");
    CHECK(msi_sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)") == 0, "seq InstallFinalize");

    MSIHANDLE_ si = 0;
    CHECK(M.GetSumInfoW(db, NULL, 6, &si) == 0 && si, "H15I-15 suminfo");
    M.SumSetPropW(si, 7, VT_LPSTR_, 0, NULL, L"Intel;1033");
    WCHAR pkg_code_w[64];
    MultiByteToWideChar(CP_ACP, 0, PKG_CODE, -1, pkg_code_w, 64);
    M.SumSetPropW(si, 9, VT_LPSTR_, 0, NULL, pkg_code_w);
    M.SumSetPropW(si, 14, VT_I4_, 200, NULL, NULL);
    M.SumSetPropW(si, 15, VT_I4_, 0, NULL, NULL);
    CHECK(M.SumPersist(si) == 0, "H15I-15 suminfo persist");
    M.CloseHandle(si);
    CHECK(M.DatabaseCommit(db) == 0, "H15I-15 commit");
    M.CloseHandle(db);

    M.SetInternalUI(2 /* INSTALLUILEVEL_NONE */, NULL);
    CHECK(M.InstallProductA(pkg, "ALLUSERS=1") == ERROR_SUCCESS, "H15I-15 install product");

    /* ---- H15I-24: MsiSourceListEnumMediaDisksW/A vol && !vol_len ---- */
    {
        DWORD did = 0;
        WCHAR vw[32] = { 0 };
        char va[32] = { 0 };
        UINT rw = M.EnumDisksW(PC_W, NULL, MSIINSTALLCONTEXT_MACHINE_, 0, 0, &did, vw, NULL, NULL, NULL);
        UINT ra = M.EnumDisksA(PC_A, NULL, MSIINSTALLCONTEXT_MACHINE_, 0, 0, &did, va, NULL, NULL, NULL);
        CHECK(rw == ERROR_INVALID_PARAMETER, "H15I-24 EnumMediaDisksW(vol!=NULL, vol_len==NULL) got %u", rw);
        CHECK(ra == ERROR_INVALID_PARAMETER, "H15I-24 EnumMediaDisksA(vol!=NULL, vol_len==NULL) got %u", ra);
        /* Valid call still succeeds */
        DWORD vlen = 32, plen = 32;
        WCHAR pw[32] = { 0 };
        CHECK(M.EnumDisksW(PC_W, NULL, MSIINSTALLCONTEXT_MACHINE_, 0, 0, &did, vw, &vlen, pw, &plen) == ERROR_SUCCESS &&
              did == 1 && wcscmp(vw, L"VOL1") == 0,
              "H15I-24 valid EnumMediaDisksW failed");
    }

    /* Plant cached icon/transform under C:\windows\Installer\<PC>\ */
    char cache_dir[MAX_PATH], cache_file[MAX_PATH];
    snprintf(cache_dir, sizeof cache_dir, "C:\\windows\\Installer\\%s", PC_A);
    snprintf(cache_file, sizeof cache_file, "%s\\cached.ico", cache_dir);
    CreateDirectoryA("C:\\windows\\Installer", NULL);
    CreateDirectoryA(cache_dir, NULL);
    HANDLE hi = CreateFileA(cache_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hi != INVALID_HANDLE_VALUE, "H15I-15 create cached.ico");
    if (hi != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hi, "ICO-DATA", 8, &wr, NULL);
        CloseHandle(hi);
    }

    /* Failed uninstall -> rollback MUST restore cached.ico! */
    UINT ru = M.InstallProductA(pkg, "REMOVE=ALL FAILLATE=1");
    CHECK(ru == ERROR_INSTALL_FAILURE, "H15I-15 failed uninstall returned %u (expected 1603)", ru);
    DWORD attr = GetFileAttributesA(cache_file);
    CHECK(attr != INVALID_FILE_ATTRIBUTES, "H15I-15 rollback must restore cached.ico after UnregisterProduct");
    if (attr != INVALID_FILE_ATTRIBUTES) {
        char buf[16] = { 0 };
        DWORD rd = 0;
        HANDLE hr = CreateFileA(cache_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hr != INVALID_HANDLE_VALUE) { ReadFile(hr, buf, sizeof buf - 1, &rd, NULL); CloseHandle(hr); }
        CHECK(rd == 8 && memcmp(buf, "ICO-DATA", 8) == 0, "H15I-15 restored cached.ico content mismatch");
    }

    /* Clean uninstall removes cached.ico */
    CHECK(M.InstallProductA(pkg, "REMOVE=ALL") == ERROR_SUCCESS, "H15I-15 clean uninstall");
    CHECK(GetFileAttributesA(cache_file) == INVALID_FILE_ATTRIBUTES, "H15I-15 clean uninstall removes cached.ico");
    DeleteFileA(pkg);
}

/* ---- H15I-7: EnumDisplayDeviceModesW/A on non-LAA i386 ---- */
static void test_h15i_7(HMODULE u32, void *noacc)
{
    typedef BOOL (WINAPI *pEddmW)(LPCWSTR, DWORD, DEVMODEW *);
    typedef BOOL (WINAPI *pEddmA)(LPCSTR, DWORD, DEVMODEA *);
    pEddmW fnW = (pEddmW)(void *)GetProcAddress(u32, "EnumDisplayDeviceModesW");
    pEddmA fnA = (pEddmA)(void *)GetProcAddress(u32, "EnumDisplayDeviceModesA");
    CHECK(fnW && fnA, "H15I-7 load EnumDisplayDeviceModesW/A");
    if (!fnW || !fnA) return;

    DEVMODEW dmw;
    memset(&dmw, 0, sizeof dmw);
    SetLastError(0);
    BOOL okW = fnW(NULL, 0, &dmw);
    CHECK(okW && dmw.dmPelsWidth > 0 && dmw.dmPelsHeight > 0,
          "H15I-7 EnumDisplayDeviceModesW(NULL,0) ok=%d err=%lu w=%lu h=%lu",
          okW, GetLastError(), dmw.dmPelsWidth, dmw.dmPelsHeight);

    DEVMODEA dma;
    memset(&dma, 0, sizeof dma);
    SetLastError(0);
    BOOL okA = fnA(NULL, 0, &dma);
    CHECK(okA && dma.dmPelsWidth > 0 && dma.dmPelsHeight > 0,
          "H15I-7 EnumDisplayDeviceModesA(NULL,0) ok=%d err=%lu w=%lu h=%lu",
          okA, GetLastError(), dma.dmPelsWidth, dma.dmPelsHeight);

    /* With explicit device name */
    DEVMODEW dmw2;
    memset(&dmw2, 0, sizeof dmw2);
    CHECK(fnW(L"\\\\.\\DISPLAY1", 0, &dmw2) && dmw2.dmPelsWidth > 0, "H15I-7 EnumDisplayDeviceModesW DISPLAY1");
    DEVMODEA dma2;
    memset(&dma2, 0, sizeof dma2);
    CHECK(fnA("\\\\.\\DISPLAY1", 0, &dma2) && dma2.dmPelsWidth > 0, "H15I-7 EnumDisplayDeviceModesA DISPLAY1");

    SetLastError(0);
    CHECK(!fnW(NULL, 0, (DEVMODEW *)noacc) && GetLastError() == ERROR_NOACCESS, "H15I-7 W PAGE_NOACCESS");
    SetLastError(0);
    CHECK(!fnA(NULL, 0, (DEVMODEA *)noacc) && GetLastError() == ERROR_NOACCESS, "H15I-7 A PAGE_NOACCESS");
}

/* ---- H15I-20: ShowSystemCursor independent of ShowCursor count ---- */
static void test_h15i_20(HMODULE u32)
{
    typedef BOOL (WINAPI *pShowSysCursor)(BOOL);
    pShowSysCursor fnSSC = (pShowSysCursor)(void *)GetProcAddress(u32, "ShowSystemCursor");
    CHECK(fnSSC != NULL, "H15I-20 load ShowSystemCursor");
    if (!fnSSC) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15ICurCls";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H15ICurCls", L"c", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H15I-20 hwnd");
    SetActiveWindow(hwnd);

    CURSORINFO ci;
    memset(&ci, 0, sizeof ci);
    ci.cbSize = sizeof ci;
    CHECK(GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING), "H15I-20 initial cursor visible");

    CHECK(fnSSC(FALSE), "H15I-20 ShowSystemCursor(FALSE)");
    ci.cbSize = sizeof ci;
    CHECK(GetCursorInfo(&ci) && !(ci.flags & CURSOR_SHOWING),
          "H15I-20 ShowSystemCursor(FALSE) hides cursor (flags=%#lx)", ci.flags);

    /* ShowCursor(+1)/(-1) while system cursor is hidden MUST NOT erase system-hidden state */
    ShowCursor(TRUE);
    ShowCursor(FALSE);
    ci.cbSize = sizeof ci;
    CHECK(GetCursorInfo(&ci) && !(ci.flags & CURSOR_SHOWING),
          "H15I-20 cursor remains hidden after ShowCursor toggle while ShowSystemCursor(FALSE) (flags=%#lx)", ci.flags);

    /* App hides cursor via ShowCursor(FALSE), then ShowSystemCursor(TRUE) MUST NOT inflate count to visible */
    int sc = ShowCursor(FALSE);
    CHECK(sc == -1, "H15I-20 ShowCursor(FALSE) returned %d (expected -1)", sc);
    CHECK(fnSSC(TRUE), "H15I-20 ShowSystemCursor(TRUE)");
    ci.cbSize = sizeof ci;
    CHECK(GetCursorInfo(&ci) && !(ci.flags & CURSOR_SHOWING),
          "H15I-20 cursor stays hidden when app ShowCursor count is -1 after ShowSystemCursor(TRUE) (flags=%#lx)", ci.flags);

    int sc2 = ShowCursor(TRUE);
    CHECK(sc2 == 0, "H15I-20 ShowCursor(TRUE) restored count=%d (expected 0)", sc2);
    ci.cbSize = sizeof ci;
    CHECK(GetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING),
          "H15I-20 cursor visible again after ShowCursor(TRUE) (flags=%#lx)", ci.flags);
    DestroyWindow(hwnd);
}

/* ---- H15I-25: TranslateAcceleratorA ACP->UTF-16 ---- */
static WORD g_accel_cmd = 0;
static LRESULT CALLBACK accel_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_COMMAND) {
        g_accel_cmd = LOWORD(w);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_h15i_25(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = accel_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15IAccelCls";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H15IAccelCls", L"t", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H15I-25 CreateWindow");
    if (!hwnd) return;

    /* 0x80 in CP1252 maps to U+20AC (Euro sign); also register ' ' (0x20) to verify non-DBCS wParam > 0xFF
     * (e.g. 0x20AC -> {0x20, 0xAC} returning 2 UTF-16 chars) does not falsely fire the space accelerator. */
    ACCEL accs[2];
    accs[0].fVirt = 0;
    accs[0].key = 0x20;
    accs[0].cmd = 1002;
    accs[1].fVirt = 0;
    accs[1].key = 0x20AC;
    accs[1].cmd = 1001;
    HACCEL hacc = CreateAcceleratorTableW(accs, 2);
    CHECK(hacc != NULL, "H15I-25 CreateAcceleratorTableW");

    if (GetACP() == 1252) {
        MSG msg;
        memset(&msg, 0, sizeof msg);
        msg.hwnd = hwnd;
        msg.message = WM_CHAR;
        msg.wParam = 0x80;
        g_accel_cmd = 0;
        int ra = TranslateAcceleratorA(hwnd, hacc, &msg);
        CHECK(ra == 1 && g_accel_cmd == 1001,
              "H15I-25 TranslateAcceleratorA(WM_CHAR 0x80 -> U+20AC) ra=%d cmd=%u", ra, g_accel_cmd);

        g_accel_cmd = 0;
        int rw_bad = TranslateAcceleratorW(hwnd, hacc, &msg);
        CHECK(rw_bad == 0 && g_accel_cmd == 0,
              "H15I-25 TranslateAcceleratorW must not match raw 0x0080 to U+20AC");

        msg.wParam = 0x20AC;
        g_accel_cmd = 0;
        int ra_wide = TranslateAcceleratorA(hwnd, hacc, &msg);
        CHECK(ra_wide == 0 && g_accel_cmd == 0,
              "H15I-25 TranslateAcceleratorA(WM_CHAR 0x20AC on CP1252) must not match space or euro (ra=%d cmd=%u)",
              ra_wide, g_accel_cmd);

        g_accel_cmd = 0;
        int rw_ok = TranslateAcceleratorW(hwnd, hacc, &msg);
        CHECK(rw_ok == 1 && g_accel_cmd == 1001,
              "H15I-25 TranslateAcceleratorW(U+20AC) rw=%d cmd=%u", rw_ok, g_accel_cmd);
    }

    DestroyAcceleratorTable(hacc);
    DestroyWindow(hwnd);
}

/* ---- H15I-9: DlgDirList* probing & length cap ---- */
static void test_h15i_9(void *noacc, void *ro_page)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15IDlgCls";
    RegisterClassW(&wc);
    HWND dlg = CreateWindowExW(0, L"H15IDlgCls", L"d", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD, 0, 0, 40, 40, dlg, (HMENU)(ULONG_PTR)101, wc.hInstance, NULL);
    HWND cb = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWN, 0, 40, 40, 40, dlg, (HMENU)(ULONG_PTR)102, wc.hInstance, NULL);
    CHECK(dlg && lb && cb, "H15I-9 create dialog controls");
    if (!dlg) return;

    char cwd_saved[MAX_PATH];
    GetCurrentDirectoryA(sizeof cwd_saved, cwd_saved);

    /* Unmapped lpPathSpec must fail with ERROR_NOACCESS, not crash */
    SetLastError(0);
    CHECK(DlgDirListW(dlg, (LPWSTR)noacc, 101, 0, 0) == 0 && GetLastError() == ERROR_NOACCESS, "H15I-9 DlgDirListW noacc");
    SetLastError(0);
    CHECK(DlgDirListA(dlg, (LPSTR)noacc, 101, 0, 0) == 0 && GetLastError() == ERROR_NOACCESS, "H15I-9 DlgDirListA noacc");
    SetLastError(0);
    CHECK(DlgDirListComboBoxW(dlg, (LPWSTR)noacc, 102, 0, 0) == 0 && GetLastError() == ERROR_NOACCESS, "H15I-9 DlgDirListComboBoxW noacc");
    SetLastError(0);
    CHECK(DlgDirListComboBoxA(dlg, (LPSTR)noacc, 102, 0, 0) == 0 && GetLastError() == ERROR_NOACCESS, "H15I-9 DlgDirListComboBoxA noacc");

    /* Read-only lpPathSpec must not crash */
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
    wcscpy((WCHAR *)ro_page, L"*");
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    CHECK(DlgDirListW(dlg, (LPWSTR)ro_page, 101, 0, 0) != 0, "H15I-9 DlgDirListW read-only '*'");

    /* Valid writable shortening */
    WCHAR wspec[32] = L"C:\\*";
    CHECK(DlgDirListW(dlg, wspec, 101, 0, 0) != 0 && wcscmp(wspec, L"*") == 0, "H15I-9 DlgDirListW valid");
    char aspec[32] = "C:\\*";
    CHECK(DlgDirListComboBoxA(dlg, aspec, 102, 0, 0) != 0 && strcmp(aspec, "*") == 0, "H15I-9 DlgDirListComboBoxA valid");

    SetCurrentDirectoryA(cwd_saved);
    DestroyWindow(dlg);
}

/* ---- H15I-12: user32_misc callbacks + touch hit-testing + popup probing ---- */
typedef struct {
    UINT32 pointerId;
    POINT point;
    RECT boundingBox;
    RECT nonOccludedBoundingBox;
    UINT32 orientation;
} TEST_THT_INPUT;

typedef struct {
    UINT16 score;
    POINT adjustedPoint;
} TEST_THT_EVAL;

static BOOL CALLBACK ok_enum_w(LPWSTR name, LPARAM lp)
{
    (void)name;
    (*(int *)lp)++;
    return TRUE;
}
static BOOL CALLBACK ok_enum_a(LPSTR name, LPARAM lp)
{
    (void)name;
    (*(int *)lp)++;
    return TRUE;
}

static void test_h15i_12(HMODULE u32, void *noacc, void *ro_page)
{
    /* Bad callback pointers in EnumWindowStations / EnumDesktops must not jump/SIGSEGV */
    SetLastError(0);
    CHECK(!EnumWindowStationsW((WINSTAENUMPROCW)noacc, 0), "H15I-12 EnumWindowStationsW bad cb");
    CHECK(!EnumWindowStationsA((WINSTAENUMPROCA)noacc, 0), "H15I-12 EnumWindowStationsA bad cb");
    CHECK(!EnumDesktopsW(NULL, (DESKTOPENUMPROCW)noacc, 0), "H15I-12 EnumDesktopsW bad cb");
    CHECK(!EnumDesktopsA(NULL, (DESKTOPENUMPROCA)noacc, 0), "H15I-12 EnumDesktopsA bad cb");

    /* Valid enumeration still works */
    int cnt = 0;
    CHECK(EnumWindowStationsW(ok_enum_w, (LPARAM)&cnt) && cnt > 0, "H15I-12 EnumWindowStationsW valid");
    cnt = 0;
    CHECK(EnumWindowStationsA(ok_enum_a, (LPARAM)&cnt) && cnt > 0, "H15I-12 EnumWindowStationsA valid");
    cnt = 0;
    CHECK(EnumDesktopsW(NULL, ok_enum_w, (LPARAM)&cnt) && cnt > 0, "H15I-12 EnumDesktopsW valid");
    cnt = 0;
    CHECK(EnumDesktopsA(NULL, ok_enum_a, (LPARAM)&cnt) && cnt > 0, "H15I-12 EnumDesktopsA valid");

    typedef BOOL (WINAPI *pEvalRect)(const RECT *, const TEST_THT_INPUT *, TEST_THT_EVAL *);
    typedef BOOL (WINAPI *pEvalPoly)(UINT32, const POINT *, const TEST_THT_INPUT *, TEST_THT_EVAL *);
    typedef BOOL (WINAPI *pCalcPopup)(const POINT *, const SIZE *, UINT, const RECT *, RECT *);
    typedef LRESULT (WINAPI *pPackEval)(const TEST_THT_INPUT *, const TEST_THT_EVAL *);
    pEvalRect fnER = (pEvalRect)(void *)GetProcAddress(u32, "EvaluateProximityToRect");
    pEvalPoly fnEP = (pEvalPoly)(void *)GetProcAddress(u32, "EvaluateProximityToPolygon");
    pCalcPopup fnCP = (pCalcPopup)(void *)GetProcAddress(u32, "CalculatePopupWindowPosition");
    pPackEval fnPE = (pPackEval)(void *)GetProcAddress(u32, "PackTouchHitTestingProximityEvaluation");
    CHECK(fnER && fnEP && fnCP && fnPE, "H15I-12 load touch/popup fns");
    if (!fnER || !fnEP || !fnCP || !fnPE) return;

    RECT rc = { 10, 10, 50, 50 };
    TEST_THT_INPUT inp;
    memset(&inp, 0, sizeof inp);
    inp.point.x = 20; inp.point.y = 20;
    inp.boundingBox.left = 15; inp.boundingBox.top = 15; inp.boundingBox.right = 25; inp.boundingBox.bottom = 25;
    TEST_THT_EVAL ev;
    memset(&ev, 0, sizeof ev);
    POINT poly[3] = { { 10, 10 }, { 50, 10 }, { 30, 50 } };
    POINT pt = { 100, 100 };
    SIZE sz = { 50, 50 };
    RECT out_rc;

    SetLastError(0);
    CHECK(!fnER((const RECT *)noacc, &inp, &ev) && GetLastError() == ERROR_NOACCESS, "H15I-12 EvalRect noacc rc");
    SetLastError(0);
    CHECK(!fnER(&rc, (const TEST_THT_INPUT *)noacc, &ev) && GetLastError() == ERROR_NOACCESS, "H15I-12 EvalRect noacc inp");
    SetLastError(0);
    CHECK(!fnER(&rc, &inp, (TEST_THT_EVAL *)ro_page) && GetLastError() == ERROR_NOACCESS, "H15I-12 EvalRect ro out");
    CHECK(fnER(&rc, &inp, &ev) && ev.score == 0, "H15I-12 EvalRect valid");

    SetLastError(0);
    CHECK(!fnEP(3, (const POINT *)noacc, &inp, &ev) && GetLastError() == ERROR_NOACCESS, "H15I-12 EvalPoly noacc poly");
    SetLastError(0);
    CHECK(!fnEP(100000u, poly, &inp, &ev) && GetLastError() == ERROR_NOACCESS, "H15I-12 EvalPoly short stack poly");
    SetLastError(0);
    CHECK(!fnEP(0x40000000u, poly, &inp, &ev) && GetLastError() == ERROR_NOACCESS, "H15I-12 EvalPoly overflow n");
    SetLastError(0);
    CHECK(!fnEP(0, poly, &inp, &ev) && GetLastError() == ERROR_INVALID_PARAMETER, "H15I-12 EvalPoly zero n");
    SetLastError(0);
    CHECK(!fnEP(3, poly, &inp, (TEST_THT_EVAL *)ro_page) && GetLastError() == ERROR_NOACCESS, "H15I-12 EvalPoly ro out");
    CHECK(fnEP(3, poly, &inp, &ev) && ev.score == 0, "H15I-12 EvalPoly valid");

    SetLastError(0);
    CHECK(!fnCP((const POINT *)noacc, &sz, 0, NULL, &out_rc) && GetLastError() == ERROR_NOACCESS, "H15I-12 CalcPopup noacc pt");
    SetLastError(0);
    CHECK(!fnCP(&pt, &sz, 0, (const RECT *)noacc, &out_rc) && GetLastError() == ERROR_NOACCESS, "H15I-12 CalcPopup noacc excl");
    SetLastError(0);
    CHECK(!fnCP(&pt, &sz, 0, NULL, (RECT *)ro_page) && GetLastError() == ERROR_NOACCESS, "H15I-12 CalcPopup ro out");
    CHECK(fnCP(&pt, &sz, 0, NULL, &out_rc), "H15I-12 CalcPopup valid");

    SetLastError(0);
    CHECK(fnPE((const TEST_THT_INPUT *)noacc, &ev) == 0 && GetLastError() == ERROR_NOACCESS, "H15I-12 PackEval noacc inp");
    SetLastError(0);
    CHECK(fnPE(&inp, (const TEST_THT_EVAL *)noacc) == 0 && GetLastError() == ERROR_NOACCESS, "H15I-12 PackEval noacc ev");
}

/* ---- H15I-13: user32_pointer guest pointer probing ---- */
typedef struct {
    DWORD pointerType;
    UINT32 pointerId;
    UINT32 frameId;
    UINT32 pointerFlags;
    HANDLE sourceDevice;
    HWND hwndTarget;
    POINT ptPixelLocation;
    POINT ptHimetricLocation;
    POINT ptPixelLocationRaw;
    POINT ptHimetricLocationRaw;
    DWORD dwTime;
    UINT32 historyCount;
    int32_t InputData;
    DWORD dwKeyStates;
    __attribute__((aligned(8))) uint64_t PerformanceCount;
    DWORD ButtonChangeType;
} TEST_PINFO;

typedef struct {
    TEST_PINFO pointerInfo;
    UINT32 touchFlags;
    UINT32 touchMask;
    RECT rcContact;
    RECT rcContactRaw;
    UINT32 orientation;
    UINT32 pressure;
} TEST_PTOUCH;

typedef struct {
    DWORD type;
    union {
        TEST_PTOUCH touchInfo;
        BYTE pad[144];
    };
} TEST_PTYPE;

typedef struct {
    int32_t logicalMin, logicalMax, physicalMin, physicalMax;
    UINT32 unit, unitExponent;
    USHORT usagePageId, usageId;
} TEST_PDEV_PROP;

typedef struct {
    DWORD dwID, dwWant, dwBlock;
} TEST_GC;

static void test_h15i_13(HMODULE u32, void *noacc, void *ro_page)
{
    typedef HANDLE (WINAPI *pCreateSynth)(DWORD, ULONG, DWORD);
    typedef HANDLE (WINAPI *pCreateSynth2)(const void *);
    typedef BOOL (WINAPI *pInjectSynth)(HANDLE, const void *, UINT32);
    typedef void (WINAPI *pDestroySynth)(HANDLE);
    typedef BOOL (WINAPI *pInitTouchInj)(UINT32, DWORD);
    typedef BOOL (WINAPI *pInjectTouch)(UINT32, const void *);
    typedef BOOL (WINAPI *pGetPtrDev)(HANDLE, void *);
    typedef BOOL (WINAPI *pGetPtrDevCur)(HANDLE, UINT32 *, void *);
    typedef BOOL (WINAPI *pGetPtrCurId)(UINT32, UINT32 *);
    typedef BOOL (WINAPI *pGetPtrXform)(UINT32, UINT32, void *);
    typedef BOOL (WINAPI *pGetRawPtr)(UINT32, UINT32, UINT32, const void *, LONG *);
    typedef BOOL (WINAPI *pRegTouch)(HWND, ULONG);
    typedef BOOL (WINAPI *pIsTouch)(HWND, ULONG *);
    typedef BOOL (WINAPI *pGetTouchInfo)(HANDLE, UINT, void *, int);
    typedef BOOL (WINAPI *pCloseTouch)(HANDLE);
    typedef BOOL (WINAPI *pSetFb)(HWND, UINT32, DWORD, UINT32, const void *);
    typedef BOOL (WINAPI *pGetFb)(HWND, UINT32, DWORD, UINT32 *, void *);
    typedef BOOL (WINAPI *pSetGC)(HWND, DWORD, UINT, const void *, UINT);
    typedef BOOL (WINAPI *pGetGC)(HWND, DWORD, DWORD, UINT *, void *, UINT);

    pCreateSynth fnCS = (pCreateSynth)(void *)GetProcAddress(u32, "CreateSyntheticPointerDevice");
    pCreateSynth2 fnCS2 = (pCreateSynth2)(void *)GetProcAddress(u32, "CreateSyntheticPointerDevice2");
    pInjectSynth fnIS = (pInjectSynth)(void *)GetProcAddress(u32, "InjectSyntheticPointerInput");
    pDestroySynth fnDS = (pDestroySynth)(void *)GetProcAddress(u32, "DestroySyntheticPointerDevice");
    pInitTouchInj fnITI = (pInitTouchInj)(void *)GetProcAddress(u32, "InitializeTouchInjection");
    pInjectTouch fnIT = (pInjectTouch)(void *)GetProcAddress(u32, "InjectTouchInput");
    pGetPtrDev fnGPD = (pGetPtrDev)(void *)GetProcAddress(u32, "GetPointerDevice");
    pGetPtrDevCur fnGPDC = (pGetPtrDevCur)(void *)GetProcAddress(u32, "GetPointerDeviceCursors");
    pGetPtrCurId fnGPCI = (pGetPtrCurId)(void *)GetProcAddress(u32, "GetPointerCursorId");
    pGetPtrXform fnGPXF = (pGetPtrXform)(void *)GetProcAddress(u32, "GetPointerInputTransform");
    pGetRawPtr fnGRPD = (pGetRawPtr)(void *)GetProcAddress(u32, "GetRawPointerDeviceData");
    pRegTouch fnRTW = (pRegTouch)(void *)GetProcAddress(u32, "RegisterTouchWindow");
    pIsTouch fnITW = (pIsTouch)(void *)GetProcAddress(u32, "IsTouchWindow");
    pGetTouchInfo fnGTI = (pGetTouchInfo)(void *)GetProcAddress(u32, "GetTouchInputInfo");
    pCloseTouch fnCTI = (pCloseTouch)(void *)GetProcAddress(u32, "CloseTouchInputHandle");
    pSetFb fnSFB = (pSetFb)(void *)GetProcAddress(u32, "SetWindowFeedbackSetting");
    pGetFb fnGFB = (pGetFb)(void *)GetProcAddress(u32, "GetWindowFeedbackSetting");
    pSetGC fnSGC = (pSetGC)(void *)GetProcAddress(u32, "SetGestureConfig");
    pGetGC fnGGC = (pGetGC)(void *)GetProcAddress(u32, "GetGestureConfig");
    CHECK(fnCS && fnCS2 && fnIS && fnDS && fnITI && fnIT && fnGPD && fnGPDC && fnGPCI && fnGPXF && fnGRPD &&
          fnRTW && fnITW && fnGTI && fnCTI && fnSFB && fnGFB && fnSGC && fnGGC, "H15I-13 load pointer fns");
    if (!fnCS) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15IPtrCls";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H15IPtrCls", L"p", WS_POPUP | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H15I-13 hwnd");
    if (!hwnd) return;
    CHECK(fnRTW(hwnd, 0), "H15I-13 RegisterTouchWindow");

    HANDLE hDev = fnCS(2 /* PT_TOUCH */, 4, 3 /* POINTER_FEEDBACK_NONE */);
    CHECK(hDev != NULL, "H15I-13 CreateSyntheticPointerDevice");
    TEST_PTYPE pt;
    memset(&pt, 0, sizeof pt);
    pt.type = 2;
    pt.touchInfo.pointerInfo.pointerType = 2;
    pt.touchInfo.pointerInfo.pointerId = 1;
    pt.touchInfo.pointerInfo.pointerFlags = 0x00010006u; /* DOWN | INRANGE | INCONTACT */
    pt.touchInfo.pointerInfo.ptPixelLocation.x = 50;
    pt.touchInfo.pointerInfo.ptPixelLocation.y = 50;
    CHECK(fnIS(hDev, &pt, 1), "H15I-13 InjectSyntheticPointerInput");

    /* Grab WM_TOUCH HTOUCHINPUT and pointerId from queue */
    UINT32 pid = 0;
    HANDLE hTouch = NULL;
    MSG msg;
    for (int it = 0; it < 64 && PeekMessageW(&msg, hwnd, 0x0240, 0x024F, PM_REMOVE); it++) {
        if (msg.message == 0x0246 /* WM_POINTERDOWN */) pid = LOWORD(msg.wParam);
        else if (msg.message == 0x0240 /* WM_TOUCH */) hTouch = (HANDLE)msg.lParam;
    }
    CHECK(pid != 0, "H15I-13 captured pointerId=%u", pid);

    /* Probe checks on every single fixed pointer/touch/feedback/gesture API */
    SetLastError(0);
    CHECK(!fnGPD(hDev, ro_page) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetPointerDevice ro");
    SetLastError(0);
    CHECK(!fnGPDC(hDev, (UINT32 *)noacc, NULL) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetPointerDeviceCursors noacc cnt");
    UINT32 ccnt = 4;
    SetLastError(0);
    CHECK(!fnGPDC(hDev, &ccnt, ro_page) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetPointerDeviceCursors ro out");

    if (pid) {
        SetLastError(0);
        CHECK(!fnGPCI(pid, (UINT32 *)ro_page) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetPointerCursorId ro");
        SetLastError(0);
        CHECK(!fnGPXF(pid, 1, ro_page) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetPointerInputTransform ro");
        TEST_PDEV_PROP prop;
        memset(&prop, 0, sizeof prop);
        prop.usagePageId = 0x01; prop.usageId = 0x30;
        LONG vals[4];
        SetLastError(0);
        CHECK(!fnGRPD(pid, 1, 1, noacc, vals) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetRawPointerDeviceData noacc props");
        SetLastError(0);
        CHECK(!fnGRPD(pid, 1, 1, &prop, (LONG *)ro_page) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetRawPointerDeviceData ro vals");
    }

    CHECK(fnITI(4, 3 /* TOUCH_FEEDBACK_NONE */), "H15I-13 InitializeTouchInjection");
    SetLastError(0);
    CHECK(!fnIT(1, noacc) && GetLastError() == ERROR_NOACCESS, "H15I-13 InjectTouchInput noacc");
    SetLastError(0);
    CHECK(fnCS2(noacc) == NULL && GetLastError() == ERROR_NOACCESS, "H15I-13 CreateSyntheticPointerDevice2 noacc");
    SetLastError(0);
    CHECK(!fnIS(hDev, noacc, 1) && GetLastError() == ERROR_NOACCESS, "H15I-13 InjectSyntheticPointerInput noacc");
    SetLastError(0);
    CHECK(!fnITW(hwnd, (ULONG *)ro_page) && GetLastError() == ERROR_NOACCESS, "H15I-13 IsTouchWindow ro");

    if (hTouch) {
        int ti_sz = (int)(sizeof(void *) == 8 ? 48 : 40);
        SetLastError(0);
        CHECK(!fnGTI(hTouch, 1, ro_page, ti_sz) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetTouchInputInfo ro");
        fnCTI(hTouch);
    }

    SetLastError(0);
    CHECK(!fnSFB(hwnd, 1, 0, sizeof(BOOL), noacc) && GetLastError() == ERROR_NOACCESS, "H15I-13 SetWindowFeedbackSetting noacc");
    BOOL fb_on = TRUE;
    CHECK(fnSFB(hwnd, 1, 0, sizeof(BOOL), &fb_on), "H15I-13 SetWindowFeedbackSetting valid");
    UINT32 fbsz = sizeof(BOOL);
    SetLastError(0);
    CHECK(!fnGFB(hwnd, 1, 0, (UINT32 *)noacc, &fb_on) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetWindowFeedbackSetting noacc sz");
    SetLastError(0);
    CHECK(!fnGFB(hwnd, 1, 0, &fbsz, ro_page) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetWindowFeedbackSetting ro out");

    SetLastError(0);
    CHECK(!fnSGC(hwnd, 0, 1, noacc, sizeof(TEST_GC)) && GetLastError() == ERROR_NOACCESS, "H15I-13 SetGestureConfig noacc");
    TEST_GC gc = { 0, 1, 0 };
    UINT gcnt = 1;
    SetLastError(0);
    CHECK(!fnGGC(hwnd, 0, 0, (UINT *)noacc, &gc, sizeof(TEST_GC)) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetGestureConfig noacc cnt");
    SetLastError(0);
    CHECK(!fnGGC(hwnd, 0, 0, &gcnt, ro_page, sizeof(TEST_GC)) && GetLastError() == ERROR_NOACCESS, "H15I-13 GetGestureConfig ro out");

    fnDS(hDev);
    DestroyWindow(hwnd);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "fail_ca") == 0)
        return 1;

    HMODULE msi = LoadLibraryA("msi.dll");
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(msi && u32, "load msi.dll & user32.dll");
    if (!msi || !u32) return 1;

#define LMSI(field, sym) M.field = (void *)GetProcAddress(msi, #sym); CHECK(M.field != NULL, "load msi!" #sym)
    LMSI(OpenDatabaseA, MsiOpenDatabaseA);
    LMSI(DatabaseCommit, MsiDatabaseCommit);
    LMSI(CloseHandle, MsiCloseHandle);
    LMSI(OpenViewA, MsiDatabaseOpenViewA);
    LMSI(ViewExecute, MsiViewExecute);
    LMSI(ViewFetch, MsiViewFetch);
    LMSI(ViewModify, MsiViewModify);
    LMSI(ViewClose, MsiViewClose);
    LMSI(CreateRecord, MsiCreateRecord);
    LMSI(RecSetStrA, MsiRecordSetStringA);
    LMSI(RecSetInt, MsiRecordSetInteger);
    LMSI(RecSetStreamA, MsiRecordSetStreamA);
    LMSI(GetSumInfoW, MsiGetSummaryInformationW);
    LMSI(SumGetCount, MsiSummaryInfoGetPropertyCount);
    LMSI(SumGetPropW, MsiSummaryInfoGetPropertyW);
    LMSI(SumSetPropW, MsiSummaryInfoSetPropertyW);
    LMSI(SumPersist, MsiSummaryInfoPersist);
    LMSI(DatabaseImportA, MsiDatabaseImportA);
    LMSI(InstallProductA, MsiInstallProductA);
    LMSI(SetInternalUI, MsiSetInternalUI);
    LMSI(EnumDisksW, MsiSourceListEnumMediaDisksW);
    LMSI(EnumDisksA, MsiSourceListEnumMediaDisksA);
#undef LMSI

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc && ro_page, "alloc noacc & ro pages");

    char tmp_dir[MAX_PATH];
    GetTempPathA(sizeof tmp_dir, tmp_dir);

    /* Run non-crashing behavioral checks first, then probe-crash checks */
    test_h15i_5_and_16(tmp_dir);
    test_h15i_15_and_24(tmp_dir);
    test_h15i_7(u32, noacc);
    test_h15i_20(u32);
    test_h15i_25();
    test_h15i_9(noacc, ro_page);
    test_h15i_12(u32, noacc, ro_page);
    test_h15i_13(u32, noacc, ro_page);

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H15I_U32_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15I_U32_1440 OK\n");
    return 0;
}
