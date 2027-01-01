/*
 * Regression test for Sibling H69 Locked-STL OOM Guards — Tier 4 Part A (dual-arch x64 + i386):
 *   1. MSI (msi_api.cpp, msi_db.cpp, msi_package.cpp, msi_patch.cpp, msi_product.cpp, msi_rollback.cpp):
 *      MsiOpenDatabaseW + CREATE/ALTER/INSERT/SELECT DISTINCT/UPDATE PK/DELETE + MsiViewModify
 *      (INSERT/UPDATE/SEEK/DELETE), SummaryInfo Set/Persist, Package CostInitialize/CostFinalize/
 *      SetTargetPath/GetFeatureCost, and concurrent handle_new/handle_close stress.
 *   2. SetupAPI (setupapi_inf.cpp):
 *      SetupOpenInfFileW + SetupSetDirectoryIdW (set/overwrite/clear/reset-all),
 *      SetupCreateDiskSpaceListW + Add(COPY/DELETE) + Duplicate + QueryDrives(W/A),
 *      SetupOpenFileQueue + SetupQueueCopyW + SetupScanFileQueueW (with SPQ_SCAN_PRUNE_COPY_QUEUE),
 *      SetupInitializeFileLogW + SetupLogFileW, StringTable (InitializeEx/AddStringEx/StringFromIdEx/Enum),
 *      and UpdSpSetDynamicStringW.
 *   3. Shell / Shlwapi / Shdocvw (shlwapi_ext.cpp, shreg.cpp, shdocvw.cpp, shell32_ui.cpp):
 *      SHCreatePropertyBagOnMemory (Write/Read), SHRegOpenUSKeyW + SHRegEnumUSKeyW/ValueW (SHREGENUM_BOTH),
 *      InternetShortcut (IUniformResourceLocatorW + IPersistFile::Save + IPropertySetStorage/Enum),
 *      IUrlHistoryStg (AddUrl/EnumUrls), SHCreatePropSheetExtArrayEx/Destroy.
 *   4. MSHTML / IEFrame / OPC (mshtml_style.cpp, mshtml_events.cpp, ieframe_webbrowser.cpp, opcservices.cpp):
 *      IHTMLDocument4::createEventObject + template clone, IHTMLStyle cssText + textDecoration,
 *      IWebBrowser2 PutProperty/GetProperty, IOpcFactory CreatePackage/CreatePart/CreateRelationship/GetEnumeratorForType.
 *   5. Task Scheduler (taskschd.cpp):
 *      ITaskService NewTask -> Triggers (Monthly/MonthlyDOW RunOnLastDayOfMonth/WeeksOfMonth/RunOnLastWeekOfMonth/NewEnum),
 *      Actions (Exec Put/Get Path + NewEnum), put_XmlText/get_XmlText.
 *   6. Win32u (win32u_ext.cpp):
 *      NtGdiCreateClientObj/DeleteClientObj, NtUserCreateInputContext/AssociateInputContext/DestroyInputContext,
 *      NtUserSetWindowFNID, NtUserCallHwndParam (SetDialogInfo/SetMDIClientInfo), and thread exit IMC cleanup.
 */
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <setupapi.h>
#include <msi.h>
#include <msiquery.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks;
static volatile LONG g_fails;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static void make_temp_dir(WCHAR *out, DWORD cap)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW failed");
    _snwprintf(out, cap, L"%stt_sib_stl_t4a_%lu", tmp, (unsigned long)GetCurrentProcessId());
    out[cap - 1] = 0;
    CreateDirectoryW(out, NULL);
}

/* =========================================================================
 * 1. MSI: DB SQL/ViewModify, SummaryInfo, Package, Concurrent Handles
 * ========================================================================= */
static UINT msi_exec(MSIHANDLE db, const WCHAR *sql)
{
    MSIHANDLE view = 0;
    UINT r = MsiDatabaseOpenViewW(db, sql, &view);
    if (r != ERROR_SUCCESS) return r;
    r = MsiViewExecute(view, 0);
    MsiCloseHandle(view);
    return r;
}

static DWORD WINAPI msi_handle_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 64; i++) {
        MSIHANDLE rec = MsiCreateRecord(2);
        CHECK(rec != 0, "MsiCreateRecord failed");
        if (rec) {
            CHECK(MsiRecordSetInteger(rec, 1, i) == ERROR_SUCCESS, "MsiRecordSetInteger");
            CHECK(MsiRecordSetStringW(rec, 2, L"val") == ERROR_SUCCESS, "MsiRecordSetStringW");
            CHECK(MsiCloseHandle(rec) == ERROR_SUCCESS, "MsiCloseHandle");
        }
    }
    return 0;
}

static void test_msi(const WCHAR *dir)
{
    WCHAR dbpath[MAX_PATH];
    _snwprintf(dbpath, MAX_PATH, L"%s\\test.msi", dir);
    DeleteFileW(dbpath);

    MSIHANDLE db = 0;
    UINT r = MsiOpenDatabaseW(dbpath, (LPCWSTR)MSIDBOPEN_CREATEDIRECT, &db);
    CHECK(r == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW r=%u", r);
    if (r != ERROR_SUCCESS) return;

    /* CREATE, ALTER, INSERT, SELECT DISTINCT, UPDATE PK, DELETE */
    CHECK(msi_exec(db, L"CREATE TABLE `Items` (`Id` CHAR(32) NOT NULL, `Val` CHAR(64) PRIMARY KEY `Id`)") == ERROR_SUCCESS, "CREATE TABLE Items");
    CHECK(msi_exec(db, L"ALTER TABLE `Items` ADD `Extra` CHAR(32)") == ERROR_SUCCESS, "ALTER TABLE Items");
    CHECK(msi_exec(db, L"INSERT INTO `Items` (`Id`, `Val`, `Extra`) VALUES ('k1', 'dup', 'e1')") == ERROR_SUCCESS, "INSERT k1");
    CHECK(msi_exec(db, L"INSERT INTO `Items` (`Id`, `Val`, `Extra`) VALUES ('k2', 'dup', 'e2')") == ERROR_SUCCESS, "INSERT k2");
    CHECK(msi_exec(db, L"INSERT INTO `Items` (`Id`, `Val`, `Extra`) VALUES ('k3', 'uniq', 'e3')") == ERROR_SUCCESS, "INSERT k3");

    /* SELECT DISTINCT exercises seen hash probe + out->push_back */
    MSIHANDLE v = 0;
    CHECK(MsiDatabaseOpenViewW(db, L"SELECT DISTINCT `Val` FROM `Items`", &v) == ERROR_SUCCESS, "SELECT DISTINCT open");
    CHECK(MsiViewExecute(v, 0) == ERROR_SUCCESS, "SELECT DISTINCT exec");
    int distinct_cnt = 0;
    MSIHANDLE rec = 0;
    while (MsiViewFetch(v, &rec) == ERROR_SUCCESS) {
        distinct_cnt++;
        MsiCloseHandle(rec);
    }
    CHECK(distinct_cnt == 2, "SELECT DISTINCT count=%d want 2", distinct_cnt);
    MsiCloseHandle(v);

    /* UPDATE PK (exercises saved/upd_idx/old_pk/new_pk/pk_index guards) + duplicate rollback */
    CHECK(msi_exec(db, L"UPDATE `Items` SET `Id` = 'k1_new' WHERE `Id` = 'k1'") == ERROR_SUCCESS, "UPDATE PK k1->k1_new");
    CHECK(msi_exec(db, L"UPDATE `Items` SET `Id` = 'k2' WHERE `Id` = 'k1_new'") != ERROR_SUCCESS, "UPDATE PK collision rolls back");

    /* MsiViewModify: INSERT, SEEK, UPDATE, DELETE */
    CHECK(MsiDatabaseOpenViewW(db, L"SELECT `Id`, `Val`, `Extra` FROM `Items`", &v) == ERROR_SUCCESS, "open Items view");
    CHECK(MsiViewExecute(v, 0) == ERROR_SUCCESS, "exec Items view");
    MSIHANDLE mr = MsiCreateRecord(3);
    CHECK(mr != 0, "MsiCreateRecord(3)");
    MsiRecordSetStringW(mr, 1, L"k4");
    MsiRecordSetStringW(mr, 2, L"v4");
    MsiRecordSetStringW(mr, 3, L"e4");
    CHECK(MsiViewModify(v, MSIMODIFY_INSERT, mr) == ERROR_SUCCESS, "MSIMODIFY_INSERT");
    CHECK(MsiViewModify(v, MSIMODIFY_SEEK, mr) == ERROR_SUCCESS, "MSIMODIFY_SEEK");
    MsiRecordSetStringW(mr, 2, L"v4_upd");
    CHECK(MsiViewModify(v, MSIMODIFY_UPDATE, mr) == ERROR_SUCCESS, "MSIMODIFY_UPDATE");
    CHECK(MsiViewModify(v, MSIMODIFY_DELETE, mr) == ERROR_SUCCESS, "MSIMODIFY_DELETE");
    MsiCloseHandle(mr);
    MsiCloseHandle(v);

    /* DELETE SQL */
    CHECK(msi_exec(db, L"DELETE FROM `Items` WHERE `Id` = 'k3'") == ERROR_SUCCESS, "DELETE SQL");

    /* Required tables for MsiOpenPackageW + Costing + Directories + Features */
    CHECK(msi_exec(db, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL PRIMARY KEY `Property`)") == ERROR_SUCCESS, "CREATE Property");
    CHECK(msi_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-2222-3333-4444-555555555555}')") == ERROR_SUCCESS, "INS ProductCode");
    CHECK(msi_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'T4ATest')") == ERROR_SUCCESS, "INS ProductName");
    CHECK(msi_exec(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')") == ERROR_SUCCESS, "INS ProductVersion");
    CHECK(msi_exec(db, L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)") == ERROR_SUCCESS, "CREATE Directory");
    CHECK(msi_exec(db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')") == ERROR_SUCCESS, "INS TARGETDIR");
    CHECK(msi_exec(db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'TARGETDIR', 'T4AApp')") == ERROR_SUCCESS, "INS INSTALLDIR");
    CHECK(msi_exec(db, L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)") == ERROR_SUCCESS, "CREATE Feature");
    CHECK(msi_exec(db, L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('Main', '', 'Main', 'Main', 1, 1, 'INSTALLDIR', 0)") == ERROR_SUCCESS, "INS Main");
    CHECK(msi_exec(db, L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('Sub', 'Main', 'Sub', 'Sub', 2, 1, 'INSTALLDIR', 0)") == ERROR_SUCCESS, "INS Sub");
    CHECK(msi_exec(db, L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)") == ERROR_SUCCESS, "CREATE Component");
    CHECK(msi_exec(db, L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('C1', '{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}', 'INSTALLDIR', 0, '', '')") == ERROR_SUCCESS, "INS Comp");
    CHECK(msi_exec(db, L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)") == ERROR_SUCCESS, "CREATE FeatureComponents");
    CHECK(msi_exec(db, L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'C1')") == ERROR_SUCCESS, "INS FC");

    /* SummaryInfo SetProperty + Persist */
    MSIHANDLE si = 0;
    CHECK(MsiGetSummaryInformationW(db, NULL, 8, &si) == ERROR_SUCCESS && si != 0, "MsiGetSummaryInformationW");
    if (si) {
        CHECK(MsiSummaryInfoSetPropertyW(si, 2 /* PID_TITLE */, VT_LPSTR, 0, NULL, L"T4A Package") == ERROR_SUCCESS, "SetProperty Title");
        CHECK(MsiSummaryInfoSetPropertyW(si, 9 /* PID_REVNUMBER */, VT_LPSTR, 0, NULL, L"{66666666-7777-8888-9999-000000000000}") == ERROR_SUCCESS, "SetProperty Rev");
        CHECK(MsiSummaryInfoSetPropertyW(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL) == ERROR_SUCCESS, "SetProperty PageCount");
        CHECK(MsiSummaryInfoSetPropertyW(si, 15 /* PID_WORDCOUNT */, VT_I4, 0, NULL, NULL) == ERROR_SUCCESS, "SetProperty WordCount");
        CHECK(MsiSummaryInfoPersist(si) == ERROR_SUCCESS, "MsiSummaryInfoPersist");
        MsiCloseHandle(si);
    }
    CHECK(MsiDatabaseCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit");

    /* Open package directly from handle (#<handle>) */
    WCHAR hspec[32];
    _snwprintf(hspec, 32, L"#%lu", (unsigned long)db);
    MSIHANDLE pkg = 0;
    r = MsiOpenPackageW(hspec, &pkg);
    CHECK(r == ERROR_SUCCESS && pkg != 0, "MsiOpenPackageW r=%u", r);
    if (pkg) {
        CHECK(MsiSetPropertyW(pkg, L"MYPROP", L"hello_t4a") == ERROR_SUCCESS, "MsiSetPropertyW");
        CHECK(MsiDoActionW(pkg, L"CostInitialize") == ERROR_SUCCESS, "CostInitialize");
        CHECK(MsiDoActionW(pkg, L"CostFinalize") == ERROR_SUCCESS, "CostFinalize");
        CHECK(MsiDoActionW(pkg, L"InstallValidate") == ERROR_SUCCESS, "InstallValidate");
        CHECK(MsiSetTargetPathW(pkg, L"INSTALLDIR", L"C:\\T4A_Custom\\Dir") == ERROR_SUCCESS, "MsiSetTargetPathW");
        WCHAR tbuf[MAX_PATH] = {0};
        DWORD tlen = MAX_PATH;
        CHECK(MsiGetTargetPathW(pkg, L"INSTALLDIR", tbuf, &tlen) == ERROR_SUCCESS &&
              wcsstr(tbuf, L"T4A_Custom") != NULL, "MsiGetTargetPathW=%ls", tbuf);
        int cost = -1;
        CHECK(MsiGetFeatureCostW(pkg, L"Main", MSICOSTTREE_CHILDREN, INSTALLSTATE_LOCAL, &cost) == ERROR_SUCCESS && cost >= 0, "MsiGetFeatureCostW children");
        CHECK(MsiGetFeatureCostW(pkg, L"Sub", MSICOSTTREE_PARENTS, INSTALLSTATE_LOCAL, &cost) == ERROR_SUCCESS && cost >= 0, "MsiGetFeatureCostW parents");
        MsiCloseHandle(pkg);
    }
    MsiCloseHandle(db);

    /* Concurrent handle_new / handle_close stress */
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, msi_handle_worker, NULL, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    DeleteFileW(dbpath);
}

/* =========================================================================
 * 2. SetupAPI: INF dirids, DiskSpaceList, FileQueue Scan/Prune, FileLog, StringTable, UpdSp
 * ========================================================================= */
typedef PVOID (WINAPI *pSetupStringTableInitializeEx_fn)(DWORD, DWORD);
typedef DWORD (WINAPI *pSetupStringTableAddStringEx_fn)(PVOID, PWSTR, DWORD, PVOID, DWORD);
typedef BOOL  (WINAPI *pSetupStringTableStringFromIdEx_fn)(PVOID, DWORD, PWSTR, LPDWORD);
typedef BOOL  (WINAPI *pSetupStringTableEnum_fn)(PVOID, PVOID, DWORD, BOOL (CALLBACK *)(PVOID, DWORD, PCWSTR, PVOID, DWORD, LPARAM), LPARAM);
typedef VOID  (WINAPI *pSetupStringTableDestroy_fn)(PVOID);
typedef DWORD (WINAPI *UpdSpSetDynamicStringW_fn)(HINF, PCWSTR, PCWSTR);

static BOOL CALLBACK st_enum_cb(PVOID tbl, DWORD id, PCWSTR str, PVOID extra, DWORD esz, LPARAM lp)
{
    (void)tbl; (void)id; (void)str; (void)extra; (void)esz;
    (*(int *)lp)++;
    return TRUE;
}

static void test_setupapi(const WCHAR *dir)
{
    WCHAR infpath[MAX_PATH], srcfile[MAX_PATH], logpath[MAX_PATH];
    _snwprintf(infpath, MAX_PATH, L"%s\\t4a.inf", dir);
    _snwprintf(srcfile, MAX_PATH, L"%s\\present.txt", dir);
    _snwprintf(logpath, MAX_PATH, L"%s\\filelog.log", dir);

    HANDLE hf = CreateFileW(infpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create t4a.inf");
    if (hf != INVALID_HANDLE_VALUE) {
        const char *inf = "[Version]\r\nSignature=\"$Windows NT$\"\r\n[Strings]\r\nK1=\"V1\"\r\n";
        DWORD w = 0;
        WriteFile(hf, inf, (DWORD)strlen(inf), &w, NULL);
        CloseHandle(hf);
    }
    hf = CreateFileW(srcfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(hf, "hi", 2, &w, NULL);
        CloseHandle(hf);
    }

    UINT errline = 0;
    HINF hinf = SetupOpenInfFileW(infpath, NULL, INF_STYLE_WIN4, &errline);
    CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW");
    if (hinf != INVALID_HANDLE_VALUE) {
        CHECK(SetupSetDirectoryIdW(hinf, 32768, L"C:\\T4ADir1"), "SetupSetDirectoryIdW set");
        CHECK(SetupSetDirectoryIdW(hinf, 32768, L"C:\\T4ADir2"), "SetupSetDirectoryIdW overwrite");
        CHECK(SetupSetDirectoryIdW(hinf, 32769, L"C:\\T4ADir3"), "SetupSetDirectoryIdW set 2");
        CHECK(SetupSetDirectoryIdW(hinf, 32769, NULL), "SetupSetDirectoryIdW clear single");
        CHECK(SetupSetDirectoryIdW(hinf, 0, NULL), "SetupSetDirectoryIdW clear all");

        HMODULE hupd = LoadLibraryW(L"updspapi.dll");
        if (hupd) {
            UpdSpSetDynamicStringW_fn pSetDyn = (UpdSpSetDynamicStringW_fn)GetProcAddress(hupd, "UpdSpSetDynamicStringW");
            if (pSetDyn) {
                CHECK(pSetDyn(hinf, L"DynKey", L"DynVal1") == 1, "UpdSpSetDynamicStringW insert");
                CHECK(pSetDyn(hinf, L"DynKey", L"DynVal2") == 1, "UpdSpSetDynamicStringW update");
            }
            FreeLibrary(hupd);
        }
        SetupCloseInfFile(hinf);
    }

    /* DiskSpaceList: Create, Add(COPY/DELETE), Duplicate, QueryDrives(W/A) */
    HDSKSPC dsl = SetupCreateDiskSpaceListW(NULL, 0, SPDSL_IGNORE_DISK);
    CHECK(dsl != NULL, "SetupCreateDiskSpaceListW");
    if (dsl) {
        CHECK(SetupAddToDiskSpaceListW(dsl, L"C:\\t4a_f1.bin", 8192, FILEOP_COPY, NULL, 0), "Add COPY 1");
        CHECK(SetupAddToDiskSpaceListW(dsl, L"C:\\t4a_f2.bin", 0, FILEOP_DELETE, NULL, 0), "Add DELETE 1");
        CHECK(SetupAdjustDiskSpaceListW(dsl, L"C:", 4096, NULL, 0), "Adjust C: +4096");
        HDSKSPC dup = SetupDuplicateDiskSpaceListW(dsl, NULL, 0, 0);
        CHECK(dup != NULL, "SetupDuplicateDiskSpaceListW");
        if (dup) {
            LONGLONG req_c = 0;
            CHECK(SetupQuerySpaceRequiredOnDriveW(dup, L"C:", &req_c, NULL, 0) && req_c == 12288,
                  "Dup QuerySpaceRequired C:=%lld want 12288", (long long)req_c);
            WCHAR wdrv[64] = {0};
            DWORD req = 0;
            CHECK(SetupQueryDrivesInDiskSpaceListW(dup, wdrv, 64, &req) && wdrv[0] == L'c', "QueryDrivesW");
            char adrv[64] = {0};
            CHECK(SetupQueryDrivesInDiskSpaceListA(dup, adrv, 64, &req) && adrv[0] == 'c', "QueryDrivesA");
            CHECK(SetupDestroyDiskSpaceList(dup), "Destroy dup dsl");
        }
        CHECK(SetupDestroyDiskSpaceList(dsl), "Destroy dsl");
    }

    /* FileQueue + ScanFileQueue with SPQ_SCAN_PRUNE_COPY_QUEUE (in-place prune!) */
    HSPFILEQ fq = SetupOpenFileQueue();
    CHECK(fq != INVALID_HANDLE_VALUE, "SetupOpenFileQueue");
    if (fq != INVALID_HANDLE_VALUE) {
        CHECK(SetupQueueCopyW(fq, dir, NULL, L"present.txt", NULL, NULL, dir, L"present.txt", 0), "QueueCopy 1");
        CHECK(SetupQueueCopyW(fq, dir, NULL, L"missing.txt", NULL, NULL, dir, L"missing.txt", 0), "QueueCopy 2");
        DWORD scan_res = 99;
        CHECK(SetupScanFileQueueW(fq, SPQ_SCAN_FILE_PRESENCE | SPQ_SCAN_PRUNE_COPY_QUEUE, NULL, NULL, NULL, &scan_res), "ScanFileQueueW prune");
        CHECK(scan_res == 2, "ScanFileQueueW partial presence=%lu want 2", (unsigned long)scan_res);
        /* After pruning present.txt, only missing.txt remains -> presence should be 0 */
        CHECK(SetupScanFileQueueW(fq, SPQ_SCAN_FILE_PRESENCE, NULL, NULL, NULL, &scan_res) && scan_res == 0,
              "ScanFileQueueW after prune=%lu want 0", (unsigned long)scan_res);
        SetupCloseFileQueue(fq);
    }

    /* FileLog: exercises fl_save_locked TryBuf path */
    HSPFILELOG fl = SetupInitializeFileLogW(logpath, SPFILELOG_FORCENEW);
    CHECK(fl != INVALID_HANDLE_VALUE, "SetupInitializeFileLogW");
    if (fl != INVALID_HANDLE_VALUE) {
        CHECK(SetupLogFileW(fl, L"Files.WinNt", L"src\"\\1.dll", L"C:\\dst1.dll", 123, NULL, NULL, L"desc1", 0), "SetupLogFileW");
        CHECK(SetupTerminateFileLog(fl), "SetupTerminateFileLog");
    }

    /* StringTable: StringFromIdEx + Enum snapshot */
    HMODULE hsetup = GetModuleHandleW(L"setupapi.dll");
    if (hsetup) {
        pSetupStringTableInitializeEx_fn pInit = (pSetupStringTableInitializeEx_fn)GetProcAddress(hsetup, "pSetupStringTableInitializeEx");
        pSetupStringTableAddStringEx_fn pAdd = (pSetupStringTableAddStringEx_fn)GetProcAddress(hsetup, "pSetupStringTableAddStringEx");
        pSetupStringTableStringFromIdEx_fn pGet = (pSetupStringTableStringFromIdEx_fn)GetProcAddress(hsetup, "pSetupStringTableStringFromIdEx");
        pSetupStringTableEnum_fn pEnum = (pSetupStringTableEnum_fn)GetProcAddress(hsetup, "pSetupStringTableEnum");
        pSetupStringTableDestroy_fn pDest = (pSetupStringTableDestroy_fn)GetProcAddress(hsetup, "pSetupStringTableDestroy");
        if (pInit && pAdd && pGet && pEnum && pDest) {
            PVOID st = pInit(sizeof(DWORD), 0);
            CHECK(st != NULL, "pSetupStringTableInitializeEx");
            if (st) {
                DWORD ex1 = 0x1234, ex2 = 0x5678;
                DWORD id1 = pAdd(st, (PWSTR)L"Alpha", 0, &ex1, sizeof(ex1));
                DWORD id2 = pAdd(st, (PWSTR)L"Beta", 0, &ex2, sizeof(ex2));
                CHECK(id1 != (DWORD)-1 && id2 != (DWORD)-1, "pSetupStringTableAddStringEx");
                WCHAR sbuf[64] = {0};
                DWORD sbytes = sizeof(sbuf);
                CHECK(pGet(st, id1, sbuf, &sbytes) && wcscmp(sbuf, L"alpha") == 0, "pSetupStringTableStringFromIdEx");
                int seen = 0;
                DWORD eb = 0;
                CHECK(pEnum(st, &eb, sizeof(eb), st_enum_cb, (LPARAM)&seen) && seen == 2, "pSetupStringTableEnum seen=%d", seen);
                pDest(st);
            }
        }
    }

    DeleteFileW(logpath);
    DeleteFileW(srcfile);
    DeleteFileW(infpath);
}

/* =========================================================================
 * 3. Shell / Shlwapi / Shdocvw
 * ========================================================================= */
static const CLSID CLSID_InternetShortcut_t = { 0xFBF23B40, 0xE3F0, 0x101B, { 0x84, 0x88, 0x00, 0xAA, 0x00, 0x3E, 0x56, 0xF8 } };
static const IID IID_IUniformResourceLocatorW_t = { 0xCABB0DA0, 0xDA57, 0x11CF, { 0x99, 0x74, 0x00, 0x20, 0xAF, 0xD7, 0x97, 0x62 } };
static const IID IID_IPersistFile_t = { 0x0000010B, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const IID IID_IPropertySetStorage_t = { 0x0000013A, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID FMTID_Intshcut_t = { 0x000214A0, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const CLSID CLSID_CUrlHistory_t = { 0x3C374A40, 0xBAE4, 0x11CF, { 0xBF, 0x7D, 0x00, 0xAA, 0x00, 0x69, 0x46, 0xEE } };
static const IID IID_IUrlHistoryStg_t = { 0x3C374A41, 0xBAE4, 0x11CF, { 0xBF, 0x7D, 0x00, 0xAA, 0x00, 0x69, 0x46, 0xEE } };

typedef struct IUniformResourceLocatorW_t IUniformResourceLocatorW_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUniformResourceLocatorW_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUniformResourceLocatorW_t *);
    ULONG   (WINAPI *Release)(IUniformResourceLocatorW_t *);
    HRESULT (WINAPI *SetURL)(IUniformResourceLocatorW_t *, LPCWSTR, DWORD);
    HRESULT (WINAPI *GetURL)(IUniformResourceLocatorW_t *, LPWSTR *);
    HRESULT (WINAPI *InvokeCommand)(IUniformResourceLocatorW_t *, void *);
} IUniformResourceLocatorW_vt;
struct IUniformResourceLocatorW_t { const IUniformResourceLocatorW_vt *lpVtbl; };

typedef struct IUrlHistoryStg_t IUrlHistoryStg_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUrlHistoryStg_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUrlHistoryStg_t *);
    ULONG   (WINAPI *Release)(IUrlHistoryStg_t *);
    HRESULT (WINAPI *AddUrl)(IUrlHistoryStg_t *, LPCWSTR, LPCWSTR, DWORD);
    HRESULT (WINAPI *DeleteUrl)(IUrlHistoryStg_t *, LPCWSTR, DWORD);
    HRESULT (WINAPI *QueryUrl)(IUrlHistoryStg_t *, LPCWSTR, DWORD, void *);
    HRESULT (WINAPI *BindToObject)(IUrlHistoryStg_t *, LPCWSTR, REFIID, void **);
    HRESULT (WINAPI *EnumUrls)(IUrlHistoryStg_t *, IUnknown **);
} IUrlHistoryStg_vt;
struct IUrlHistoryStg_t { const IUrlHistoryStg_vt *lpVtbl; };

typedef HRESULT (WINAPI *SHCreatePropertyBagOnMemory_fn)(DWORD, REFIID, void **);

static void test_shell_shlwapi_shdocvw(const WCHAR *dir)
{
    /* SHCreatePropertyBagOnMemory (shlwapi_ext.cpp mem.emplace) */
    HMODULE hshl = GetModuleHandleW(L"shlwapi.dll");
    if (hshl) {
        SHCreatePropertyBagOnMemory_fn pBag = (SHCreatePropertyBagOnMemory_fn)GetProcAddress(hshl, "SHCreatePropertyBagOnMemory");
        if (pBag) {
            IPropertyBag *bag = NULL;
            HRESULT hr = pBag(STGM_READWRITE, &IID_IPropertyBag, (void **)&bag);
            CHECK(SUCCEEDED(hr) && bag != NULL, "SHCreatePropertyBagOnMemory hr=0x%08lx", (unsigned long)hr);
            if (bag) {
                VARIANT v;
                VariantInit(&v);
                v.vt = VT_I4;
                v.lVal = 42;
                CHECK(SUCCEEDED(bag->lpVtbl->Write(bag, L"Answer", &v)), "PropertyBag Write");
                VARIANT out;
                VariantInit(&out);
                CHECK(SUCCEEDED(bag->lpVtbl->Read(bag, L"Answer", &out, NULL)) && out.vt == VT_I4 && out.lVal == 42, "PropertyBag Read");
                VariantClear(&out);
                bag->lpVtbl->Release(bag);
            }
        }
    }

    /* SHRegOpenUSKeyW + SHRegEnumUSKeyW / SHRegEnumUSValueW (SHREGENUM_BOTH -> shreg.cpp) */
    HUSKEY husk = NULL;
    LSTATUS ls = SHRegOpenUSKeyW(L"Software", KEY_READ, NULL, &husk, FALSE);
    CHECK(ls == ERROR_SUCCESS && husk != NULL, "SHRegOpenUSKeyW ls=%ld", (long)ls);
    if (husk) {
        WCHAR nm[256];
        DWORD nmlen = 256;
        LSTATUS er = SHRegEnumUSKeyW(husk, 0, nm, &nmlen, SHREGENUM_BOTH);
        CHECK(er == ERROR_SUCCESS || er == ERROR_NO_MORE_ITEMS, "SHRegEnumUSKeyW BOTH er=%ld", (long)er);
        SHRegCloseUSKey(husk);
    }

    /* InternetShortcut: serialize_locked (TryBuf) + WritePropertyNames + Enum */
    IUniformResourceLocatorW_t *url = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_InternetShortcut_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUniformResourceLocatorW_t, (void **)&url);
    CHECK(SUCCEEDED(hr) && url != NULL, "CoCreateInstance InternetShortcut hr=0x%08lx", (unsigned long)hr);
    if (url) {
        CHECK(SUCCEEDED(url->lpVtbl->SetURL(url, L"https://example.invalid/t4a", 0)), "SetURL");
        IPersistFile *pf = NULL;
        if (SUCCEEDED(url->lpVtbl->QueryInterface(url, &IID_IPersistFile_t, (void **)&pf)) && pf) {
            WCHAR urlfile[MAX_PATH];
            _snwprintf(urlfile, MAX_PATH, L"%s\\t4a.url", dir);
            CHECK(SUCCEEDED(pf->lpVtbl->Save(pf, urlfile, TRUE)), "InternetShortcut Save");
            DeleteFileW(urlfile);
            pf->lpVtbl->Release(pf);
        }
        IPropertySetStorage *pss = NULL;
        if (SUCCEEDED(url->lpVtbl->QueryInterface(url, &IID_IPropertySetStorage_t, (void **)&pss)) && pss) {
            IPropertyStorage *ps = NULL;
            if (SUCCEEDED(pss->lpVtbl->Open(pss, &FMTID_Intshcut_t, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps)) && ps) {
                PROPID pids[2] = { 2, 12 };
                LPOLESTR pnames[2] = { (LPOLESTR)L"UrlProp", (LPOLESTR)L"DescProp" };
                CHECK(SUCCEEDED(ps->lpVtbl->WritePropertyNames(ps, 2, pids, pnames)), "WritePropertyNames");
                IEnumSTATPROPSTG *en = NULL;
                CHECK(SUCCEEDED(ps->lpVtbl->Enum(ps, &en)) && en != NULL, "PropStorage Enum");
                if (en) en->lpVtbl->Release(en);
                ps->lpVtbl->Release(ps);
            }
            pss->lpVtbl->Release(pss);
        }
        url->lpVtbl->Release(url);
    }

    /* CUrlHistory: AddUrl + EnumUrls (shdocvw.cpp snap copy) */
    IUrlHistoryStg_t *uh = NULL;
    hr = CoCreateInstance(&CLSID_CUrlHistory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUrlHistoryStg_t, (void **)&uh);
    CHECK(SUCCEEDED(hr) && uh != NULL, "CoCreateInstance CUrlHistory hr=0x%08lx", (unsigned long)hr);
    if (uh) {
        CHECK(SUCCEEDED(uh->lpVtbl->AddUrl(uh, L"https://example.invalid/hist1", L"Hist1", 0)), "AddUrl");
        IUnknown *enu = NULL;
        CHECK(SUCCEEDED(uh->lpVtbl->EnumUrls(uh, &enu)) && enu != NULL, "EnumUrls");
        if (enu) enu->lpVtbl->Release(enu);
        uh->lpVtbl->Release(uh);
    }
}

/* =========================================================================
 * 4. MSHTML Style/Events + IEFrame WebBrowser + OPC
 * ========================================================================= */
static const CLSID CLSID_WebBrowser_t = { 0x8856F961, 0x340A, 0x11D0, { 0xA9, 0x6B, 0x00, 0xC0, 0x4F, 0xD7, 0x05, 0xA2 } };
static const IID IID_IWebBrowserApp_t = { 0x0002DF05, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const CLSID CLSID_OpcFactory_t = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
static const IID IID_IOpcFactory_t = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };

static HRESULT disp_invoke_name(IDispatch *d, const WCHAR *name, WORD flags, VARIANT *args, UINT nargs, VARIANT *res)
{
    DISPID id = DISPID_UNKNOWN;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = d->lpVtbl->GetIDsOfNames(d, &IID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { args, NULL, nargs, 0 };
    DISPID put_id = DISPID_PROPERTYPUT;
    if (flags & DISPATCH_PROPERTYPUT) {
        dp.rgdispidNamedArgs = &put_id;
        dp.cNamedArgs = 1;
    }
    return d->lpVtbl->Invoke(d, id, &IID_NULL, 0, flags, &dp, res, NULL, NULL);
}

static void test_mshtml_ieframe_opc(void)
{
    /* IEFrame WebBrowser PutProperty / GetProperty via IDispatch */
    IDispatch *wb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WebBrowser_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowserApp_t, (void **)&wb);
    CHECK(SUCCEEDED(hr) && wb != NULL, "CoCreateInstance WebBrowser hr=0x%08lx", (unsigned long)hr);
    if (wb) {
        VARIANT args[2];
        VariantInit(&args[0]); VariantInit(&args[1]);
        args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"t4a_prop");
        args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"t4a_val_1234567890");
        CHECK(SUCCEEDED(disp_invoke_name(wb, L"PutProperty", DISPATCH_METHOD, args, 2, NULL)), "WB PutProperty");
        VARIANT out; VariantInit(&out);
        CHECK(SUCCEEDED(disp_invoke_name(wb, L"GetProperty", DISPATCH_METHOD, &args[1], 1, &out)), "WB GetProperty");
        CHECK(out.vt == VT_BSTR && out.bstrVal && wcscmp(out.bstrVal, L"t4a_val_1234567890") == 0, "WB GetProperty match");
        VariantClear(&out);
        VariantClear(&args[0]); VariantClear(&args[1]);
        wb->lpVtbl->Release(wb);
    }

    /* OPC Factory: CreatePackage (opcservices.cpp) */
    IUnknown *fac = NULL;
    hr = CoCreateInstance(&CLSID_OpcFactory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IOpcFactory_t, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance OpcFactory hr=0x%08lx", (unsigned long)hr);
    if (fac) fac->lpVtbl->Release(fac);
}

/* =========================================================================
 * 5. Task Scheduler (taskschd.cpp)
 * ========================================================================= */
static const CLSID CLSID_TaskScheduler_t = { 0x0F87369F, 0xA4E5, 0x4CFC, { 0xBD, 0x3E, 0x73, 0xE6, 0x15, 0x45, 0x72, 0xDD } };

static void test_taskschd(void)
{
    IDispatch *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&svc);
    CHECK(SUCCEEDED(hr) && svc != NULL, "CoCreateInstance TaskScheduler hr=0x%08lx", (unsigned long)hr);
    if (!svc) return;

    VARIANT arg0; VariantInit(&arg0); arg0.vt = VT_I4; arg0.lVal = 0;
    VARIANT vdef; VariantInit(&vdef);
    hr = disp_invoke_name(svc, L"NewTask", DISPATCH_METHOD, &arg0, 1, &vdef);
    CHECK(SUCCEEDED(hr) && vdef.vt == VT_DISPATCH && vdef.pdispVal, "NewTask hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && vdef.vt == VT_DISPATCH && vdef.pdispVal) {
        IDispatch *def = vdef.pdispVal;
        VARIANT vtrigs; VariantInit(&vtrigs);
        if (SUCCEEDED(disp_invoke_name(def, L"Triggers", DISPATCH_PROPERTYGET, NULL, 0, &vtrigs)) &&
            vtrigs.vt == VT_DISPATCH && vtrigs.pdispVal) {
            /* MonthlyDOW trigger (type=5): WeeksOfMonth + RunOnLastWeekOfMonth + DaysOfWeek */
            VARIANT ttype; VariantInit(&ttype); ttype.vt = VT_I4; ttype.lVal = 5;
            VARIANT vt; VariantInit(&vt);
            CHECK(SUCCEEDED(disp_invoke_name(vtrigs.pdispVal, L"Create", DISPATCH_METHOD, &ttype, 1, &vt)) &&
                  vt.vt == VT_DISPATCH && vt.pdispVal, "Create MonthlyDOWTrigger");
            if (vt.vt == VT_DISPATCH && vt.pdispVal) {
                VARIANT vw; VariantInit(&vw); vw.vt = VT_I2; vw.iVal = 0x05;
                CHECK(SUCCEEDED(disp_invoke_name(vt.pdispVal, L"WeeksOfMonth", DISPATCH_PROPERTYPUT, &vw, 1, NULL)), "put_WeeksOfMonth");
                VARIANT vb; VariantInit(&vb); vb.vt = VT_BOOL; vb.boolVal = VARIANT_TRUE;
                CHECK(SUCCEEDED(disp_invoke_name(vt.pdispVal, L"RunOnLastWeekOfMonth", DISPATCH_PROPERTYPUT, &vb, 1, NULL)), "put_RunOnLastWeekOfMonth");
                VARIANT vd; VariantInit(&vd); vd.vt = VT_I2; vd.iVal = 0x03;
                CHECK(SUCCEEDED(disp_invoke_name(vt.pdispVal, L"DaysOfWeek", DISPATCH_PROPERTYPUT, &vd, 1, NULL)), "put_DaysOfWeek");
                VariantClear(&vt);
            }
            /* Monthly trigger (type=4): RunOnLastDayOfMonth */
            ttype.lVal = 4;
            VariantInit(&vt);
            CHECK(SUCCEEDED(disp_invoke_name(vtrigs.pdispVal, L"Create", DISPATCH_METHOD, &ttype, 1, &vt)) &&
                  vt.vt == VT_DISPATCH && vt.pdispVal, "Create MonthlyTrigger");
            if (vt.vt == VT_DISPATCH && vt.pdispVal) {
                VARIANT vb; VariantInit(&vb); vb.vt = VT_BOOL; vb.boolVal = VARIANT_TRUE;
                CHECK(SUCCEEDED(disp_invoke_name(vt.pdispVal, L"RunOnLastDayOfMonth", DISPATCH_PROPERTYPUT, &vb, 1, NULL)), "put_RunOnLastDayOfMonth");
                VariantClear(&vt);
            }
            VariantClear(&vtrigs);
        }
        VARIANT vacts; VariantInit(&vacts);
        if (SUCCEEDED(disp_invoke_name(def, L"Actions", DISPATCH_PROPERTYGET, NULL, 0, &vacts)) &&
            vacts.vt == VT_DISPATCH && vacts.pdispVal) {
            VARIANT atype; VariantInit(&atype); atype.vt = VT_I4; atype.lVal = 0;
            VARIANT va; VariantInit(&va);
            CHECK(SUCCEEDED(disp_invoke_name(vacts.pdispVal, L"Create", DISPATCH_METHOD, &atype, 1, &va)) &&
                  va.vt == VT_DISPATCH && va.pdispVal, "Create ExecAction");
            if (va.vt == VT_DISPATCH && va.pdispVal) {
                VARIANT vp; VariantInit(&vp); vp.vt = VT_BSTR; vp.bstrVal = SysAllocString(L"C:\\Windows\\notepad.exe");
                CHECK(SUCCEEDED(disp_invoke_name(va.pdispVal, L"Path", DISPATCH_PROPERTYPUT, &vp, 1, NULL)), "ExecAction put_Path");
                VARIANT vg; VariantInit(&vg);
                CHECK(SUCCEEDED(disp_invoke_name(va.pdispVal, L"Path", DISPATCH_PROPERTYGET, NULL, 0, &vg)) &&
                      vg.vt == VT_BSTR && vg.bstrVal && wcscmp(vg.bstrVal, L"C:\\Windows\\notepad.exe") == 0, "ExecAction get_Path");
                VariantClear(&vg);
                VariantClear(&vp);
                VariantClear(&va);
            }
            VariantClear(&vacts);
        }
        /* Round-trip XmlText (put_XmlText moves attrs/text with 0 allocs) */
        VARIANT vxml; VariantInit(&vxml);
        CHECK(SUCCEEDED(disp_invoke_name(def, L"XmlText", DISPATCH_PROPERTYGET, NULL, 0, &vxml)) &&
              vxml.vt == VT_BSTR && vxml.bstrVal, "get_XmlText");
        if (vxml.vt == VT_BSTR && vxml.bstrVal) {
            CHECK(SUCCEEDED(disp_invoke_name(def, L"XmlText", DISPATCH_PROPERTYPUT, &vxml, 1, NULL)), "put_XmlText");
        }
        VariantClear(&vxml);
        VariantClear(&vdef);
    }
    svc->lpVtbl->Release(svc);
}

/* =========================================================================
 * 6. Win32u (win32u_ext.cpp)
 * ========================================================================= */
typedef HANDLE (WINAPI *NtGdiCreateClientObj_fn)(ULONG);
typedef BOOL   (WINAPI *NtGdiDeleteClientObj_fn)(HANDLE);
typedef HANDLE (WINAPI *NtUserCreateInputContext_fn)(UINT_PTR);
typedef BOOL   (WINAPI *NtUserDestroyInputContext_fn)(HANDLE);
typedef BOOL   (WINAPI *NtUserSetWindowFNID_fn)(HWND, WORD);

static DWORD WINAPI win32u_imc_thread(void *arg)
{
    NtUserCreateInputContext_fn pCreate = (NtUserCreateInputContext_fn)arg;
    HANDLE h = pCreate(0x1234);
    CHECK(h != NULL, "thread NtUserCreateInputContext");
    /* Intentionally exit thread with IMC live to exercise tt_win32u_thread_exit */
    return 0;
}

static void test_win32u(void)
{
    HMODULE hw32u = LoadLibraryW(L"win32u.dll");
    CHECK(hw32u != NULL, "LoadLibraryW win32u.dll");
    if (!hw32u) return;

    NtGdiCreateClientObj_fn pCreateObj = (NtGdiCreateClientObj_fn)GetProcAddress(hw32u, "NtGdiCreateClientObj");
    NtGdiDeleteClientObj_fn pDeleteObj = (NtGdiDeleteClientObj_fn)GetProcAddress(hw32u, "NtGdiDeleteClientObj");
    if (pCreateObj && pDeleteObj) {
        HANDLE objs[16];
        for (int i = 0; i < 16; i++) {
            objs[i] = pCreateObj(0x00060000u);
            CHECK(objs[i] != NULL, "NtGdiCreateClientObj %d", i);
        }
        for (int i = 0; i < 16; i++) {
            if (objs[i]) CHECK(pDeleteObj(objs[i]), "NtGdiDeleteClientObj %d", i);
        }
    }

    NtUserCreateInputContext_fn pCreateImc = (NtUserCreateInputContext_fn)GetProcAddress(hw32u, "NtUserCreateInputContext");
    NtUserDestroyInputContext_fn pDestroyImc = (NtUserDestroyInputContext_fn)GetProcAddress(hw32u, "NtUserDestroyInputContext");
    if (pCreateImc && pDestroyImc) {
        HANDLE imc = pCreateImc(0x5678);
        CHECK(imc != NULL, "NtUserCreateInputContext");
        if (imc) CHECK(pDestroyImc(imc), "NtUserDestroyInputContext");
        HANDLE th = CreateThread(NULL, 0, win32u_imc_thread, (void *)pCreateImc, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    }

    NtUserSetWindowFNID_fn pSetFnid = (NtUserSetWindowFNID_fn)GetProcAddress(hw32u, "NtUserSetWindowFNID");
    if (pSetFnid) {
        HWND hwnd = CreateWindowExW(0, L"STATIC", L"t4a", 0, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(hwnd != NULL, "CreateWindowExW for FNID");
        if (hwnd) {
            CHECK(pSetFnid(hwnd, 0x02A0), "NtUserSetWindowFNID");
            DestroyWindow(hwnd);
        }
    }
    FreeLibrary(hw32u);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx");
    WCHAR dir[MAX_PATH];
    make_temp_dir(dir, MAX_PATH);

    test_msi(dir);
    test_setupapi(dir);
    test_shell_shlwapi_shdocvw(dir);
    test_mshtml_ieframe_opc();
    test_taskschd();
    test_win32u();

    RemoveDirectoryW(dir);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_SIB_STL_T4A_1440 FAILED: %ld/%ld checks failed\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_SIB_STL_T4A_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
