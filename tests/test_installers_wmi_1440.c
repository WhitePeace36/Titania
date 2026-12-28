/*
 * Wave 1440: B33-INSTALLERS-MSI-SETUP-WMI + H7 regression tests (9 P2 bugs):
 *   msi           DL-4 (cabinet secondary target in-use check),
 *                 IND-1 (killed MSI undoes registry, services, and shortcuts),
 *                 H7S-6 (long >1024-char %TEMP% in MSI TempFolder, binary_to_temp, inetcomm HrSaveAttachToFile)
 *   setup_wmi_ver SW-1 (SetupAPI AddReg/DelReg error propagation + unknown root -> 1010),
 *                 SWR-8 (SetupVerifyInfFile locates oemN.cat in catroot\{F750E6C3-...}),
 *                 SWR-4 (StdRegProv Set*Value / DeleteValue / CheckAccess + WOW64),
 *                 SW-9 (SWbemServices.ExecMethod & SWbemObject.ExecMethod_ + IDispatch),
 *                 IV-6 (VerInstallFileW unversioned-over-versioned, VIF_DIFFTYPE, VIF_DIFFLANG, held+mismatch, szCurDir),
 *                 TMR-6 / UNF-7 (wevtapi ISO-8601 & WMI CIM_DATETIME > 2038 on i386, LocalDateTime)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <setupapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <wbemcli.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " #c " ", __LINE__); printf("" __VA_ARGS__); printf("\n"); g_fail++; } } while (0)
#define GLE ((unsigned long)GetLastError())
#define GONEA(p) (GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES)

#ifndef KEY_WOW64_32KEY
#define KEY_WOW64_32KEY 0x200
#define KEY_WOW64_64KEY 0x100
#endif

static void put_bytes(const char *path, const void *data, DWORD n)
{
    DWORD w = 0;
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, data, n, &w, NULL) && w == n, "%s err=%lu", path, GLE);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}
static void put_text(const char *path, const char *s) { put_bytes(path, s, (DWORD)strlen(s)); }
static int read_text(const char *path, char *buf, DWORD cap)
{
    DWORD n = 0;
    HANDLE h = CreateFileA(path, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    BOOL ok = ReadFile(h, buf, cap - 1, &n, NULL);
    CloseHandle(h);
    if (!ok) return -1;
    buf[n] = 0;
    return (int)n;
}
static void sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0;
    UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (!r) { r = MsiViewExecute(v, 0); MsiViewClose(v); MsiCloseHandle(v); }
    CHECK(!r, "sql '%s' rc=%u", q, r);
}

/* Write a minimal valid uncompressed MS-CAB containing 1 file `member` with `payload` */
static void write_uncompressed_cab(const char *path, const char *member, const char *payload)
{
    uint8_t buf[512];
    memset(buf, 0, sizeof buf);
    uint32_t mlen = (uint32_t)strlen(member) + 1;
    uint32_t plen = (uint32_t)strlen(payload);
    uint32_t coffFiles = 36 + 8;             /* CFHEADER(36) + CFFOLDER(8) */
    uint32_t coffCabStart = coffFiles + 16 + mlen; /* + CFFILE(16+mlen) */
    uint32_t cbCabinet = coffCabStart + 8 + plen;  /* + CFDATA(8+plen) */
    memcpy(buf + 0, "MSCF", 4);
    memcpy(buf + 8, &cbCabinet, 4);
    memcpy(buf + 16, &coffFiles, 4);
    buf[24] = 3; buf[25] = 1;                /* versionMinor=3, versionMajor=1 */
    uint16_t cFolders = 1, cFiles = 1;
    memcpy(buf + 26, &cFolders, 2);
    memcpy(buf + 28, &cFiles, 2);
    /* CFFOLDER at 36 */
    memcpy(buf + 36, &coffCabStart, 4);
    uint16_t cCFData = 1, typeCompress = 0;  /* tcompTYPE_NONE */
    memcpy(buf + 40, &cCFData, 2);
    memcpy(buf + 42, &typeCompress, 2);
    /* CFFILE at 44 */
    memcpy(buf + coffFiles + 0, &plen, 4);   /* cbFile */
    memcpy(buf + coffFiles + 16, member, mlen);
    /* CFDATA at coffCabStart */
    uint16_t cbData = (uint16_t)plen, cbUncomp = (uint16_t)plen;
    memcpy(buf + coffCabStart + 4, &cbData, 2);
    memcpy(buf + coffCabStart + 6, &cbUncomp, 2);
    memcpy(buf + coffCabStart + 8, payload, plen);
    put_bytes(path, buf, cbCabinet);
}

/* ============================================================================
 * 1. DL-4: secondary targets of a single cabinet file must respect in-use check
 * ============================================================================ */
static void test_dl4(void)
{
    const char *D = "C:\\w1440dl4";
    CreateDirectoryA(D, NULL);
    CreateDirectoryA("C:\\w1440dl4\\d1", NULL);
    CreateDirectoryA("C:\\w1440dl4\\d2", NULL);
    put_text("C:\\w1440dl4\\d1\\a.dat", "old_one");
    put_text("C:\\w1440dl4\\d2\\b.dat", "old_two");
    write_uncompressed_cab("C:\\w1440dl4\\shared.cab", "shared_key", "NEW_CAB_PAYLOAD");

    MSIHANDLE db = 0;
    CHECK(!MsiOpenDatabaseA("C:\\w1440dl4\\dl4.msi", MSIDBOPEN_CREATEDIRECT, &db));
    static const char *const qs[] = {
        "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
        "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
        "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('DIR1', 'TARGETDIR', 'd1')",
        "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('DIR2', 'TARGETDIR', 'd2')",
        "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
        "INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)",
        "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
        "INSERT INTO `Component` (`Component`, `Directory_`, `Attributes`) VALUES ('C1', 'DIR1', 0)",
        "INSERT INTO `Component` (`Component`, `Directory_`, `Attributes`) VALUES ('C2', 'DIR2', 0)",
        "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
        "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')",
        "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C2')",
        "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` LONG NOT NULL PRIMARY KEY `File`)",
        /* Two File rows with case-variant keys mapping to the same cabinet member */
        "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('shared_key', 'C1', 'a.dat', 15, 16384, 1)",
        "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('SHARED_KEY', 'C2', 'b.dat', 15, 16384, 2)",
        "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` LONG NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)",
        "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 2, 'shared.cab')",
        "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 900)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFiles', 4000)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)"
    };
    for (size_t i = 0; i < ARRAYSIZE(qs); i++) sql(db, qs[i]);
    CHECK(!MsiDatabaseCommit(db));
    MsiCloseHandle(db);

    /* Hold the SECOND target open so it is in use while the first target is free */
    HANDLE h2 = CreateFileA("C:\\w1440dl4\\d2\\b.dat", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h2 != INVALID_HANDLE_VALUE, "open b.dat err=%lu", GLE);

    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    UINT rc = MsiInstallProductA("C:\\w1440dl4\\dl4.msi", "TARGETDIR=\"C:\\w1440dl4\" REINSTALLMODE=amus");
    CHECK(rc == ERROR_SUCCESS_REBOOT_REQUIRED, "DL-4 rc=%u (want 3010)", rc);

    char b1[64] = "", b2[64] = "", bs[64] = "";
    CHECK(read_text("C:\\w1440dl4\\d1\\a.dat", b1, sizeof b1) > 0 && !strcmp(b1, "NEW_CAB_PAYLOAD"), "d1/a.dat='%s'", b1);
    CHECK(read_text("C:\\w1440dl4\\d2\\b.dat", b2, sizeof b2) > 0 && !strcmp(b2, "old_two"), "DL-4 d2/b.dat overwritten: '%s'", b2);
    CHECK(read_text("C:\\w1440dl4\\d2\\b.dat.tt-new", bs, sizeof bs) > 0 && !strcmp(bs, "NEW_CAB_PAYLOAD"), "DL-4 staged='%s'", bs);
    CloseHandle(h2);
}

/* ============================================================================
 * 2. IND-1: killed MSI installation undoes registry, services, and shortcuts
 * ============================================================================ */
static INT CALLBACK ind1_stop_cb(LPVOID ctx, UINT type, LPCSTR msg)
{
    (void)ctx;
    if ((type & 0xFF000000) == INSTALLMESSAGE_ACTIONSTART && msg && strstr(msg, ": PauseHere.")) {
        HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, "w1440_ind1_ready");
        if (ev) { SetEvent(ev); CloseHandle(ev); }
        Sleep(INFINITE);
    }
    return 0;
}

static void test_ind1(void)
{
    const char *SRC = "C:\\w1440ind1_src";
    const char *D = "C:\\w1440ind1";
    CreateDirectoryA(SRC, NULL);
    CreateDirectoryA(D, NULL);
    put_text("C:\\w1440ind1_src\\svc.exe", "dummy");
    put_text("C:\\w1440ind1\\Keep.lnk", "ORIG_SHORTCUT_BYTES");

    /* Seed pre-existing registry state */
    HKEY k = NULL;
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\W1440Ind1");
    CHECK(!RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\W1440Ind1\\Keep", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL));
    CHECK(!RegSetValueExA(k, "OldVal", 0, REG_SZ, (const BYTE *)"orig_val", 9));
    CHECK(!RegSetValueExA(k, "DelMe", 0, REG_SZ, (const BYTE *)"keep_me", 8));
    RegCloseKey(k);

    /* Ensure service does not exist */
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManager err=%lu", GLE);
    if (scm) {
        SC_HANDLE old = OpenServiceA(scm, "W1440Ind1Svc", SERVICE_ALL_ACCESS);
        if (old) { DeleteService(old); CloseServiceHandle(old); }
    }

    /* Package that writes registry, removes a reg value, creates a service, creates & overwrites shortcuts, then pauses before RegisterProduct */
    MSIHANDLE db = 0;
    CHECK(!MsiOpenDatabaseA("C:\\w1440ind1_src\\ind1.msi", MSIDBOPEN_CREATEDIRECT, &db));
    static const char *const qs[] = {
        "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
        "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
        "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
        "INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)",
        "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
        "INSERT INTO `Component` (`Component`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('C1', 'TARGETDIR', 0, 'fsvc')",
        "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
        "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')",
        "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` LONG NOT NULL PRIMARY KEY `File`)",
        "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('fsvc', 'C1', 'svc.exe', 5, 1)",
        "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` LONG NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)",
        "INSERT INTO `Media` (`DiskId`, `LastSequence`) VALUES (1, 1)",
        "CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL, `Name` CHAR(255), `Value` LONGCHAR, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)",
        "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r1', 1, 'Software\\W1440Ind1\\NewSub', 'NewVal', 'added', 'C1')",
        "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r2', 1, 'Software\\W1440Ind1\\Keep', 'OldVal', 'overwritten', 'C1')",
        "CREATE TABLE `RemoveRegistry` (`RemoveRegistry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL, `Name` CHAR(255), `Component_` CHAR(72) NOT NULL PRIMARY KEY `RemoveRegistry`)",
        "INSERT INTO `RemoveRegistry` (`RemoveRegistry`, `Root`, `Key`, `Name`, `Component_`) VALUES ('rr1', 1, 'Software\\W1440Ind1\\Keep', 'DelMe', 'C1')",
        "CREATE TABLE `ServiceInstall` (`ServiceInstall` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL, `DisplayName` CHAR(255), `ServiceType` LONG NOT NULL, `StartType` LONG NOT NULL, `ErrorControl` LONG NOT NULL, `LoadOrderGroup` CHAR(255), `Dependencies` CHAR(255), `StartName` CHAR(255), `Password` CHAR(255), `Arguments` CHAR(255), `Component_` CHAR(72) NOT NULL, `Description` CHAR(255) PRIMARY KEY `ServiceInstall`)",
        "INSERT INTO `ServiceInstall` (`ServiceInstall`, `Name`, `DisplayName`, `ServiceType`, `StartType`, `ErrorControl`, `Component_`) VALUES ('s1', 'W1440Ind1Svc', 'Ind1 Svc', 16, 3, 1, 'C1')",
        "CREATE TABLE `Shortcut` (`Shortcut` CHAR(72) NOT NULL, `Directory_` CHAR(72) NOT NULL, `Name` CHAR(128) NOT NULL, `Component_` CHAR(72) NOT NULL, `Target` CHAR(72) NOT NULL, `Arguments` CHAR(255), `Description` CHAR(255), `Hotkey` SHORT, `Icon_` CHAR(72), `IconIndex` SHORT, `ShowCmd` SHORT, `WkDir` CHAR(72) PRIMARY KEY `Shortcut`)",
        "INSERT INTO `Shortcut` (`Shortcut`, `Directory_`, `Name`, `Component_`, `Target`) VALUES ('sc1', 'TARGETDIR', 'NewApp', 'C1', '[#fsvc]')",
        "INSERT INTO `Shortcut` (`Shortcut`, `Directory_`, `Name`, `Component_`, `Target`) VALUES ('sc2', 'TARGETDIR', 'Keep', 'C1', '[#fsvc]')",
        "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
        "INSERT INTO `CustomAction` (`Action`, `Type`, `Target`) VALUES ('PauseHere', 19, 'paused')",
        "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 900)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RemoveRegistryValues', 2600)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFiles', 4000)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CreateShortcuts', 4500)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('WriteRegistryValues', 5000)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallServices', 5800)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallExecute', 6000)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PauseHere', 6050)",
        "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)"
    };
    for (size_t i = 0; i < ARRAYSIZE(qs); i++) sql(db, qs[i]);
    CHECK(!MsiDatabaseCommit(db));
    MsiCloseHandle(db);

    /* Minimal second package to trigger rb_sweep() */
    MSIHANDLE db2 = 0;
    CHECK(!MsiOpenDatabaseA("C:\\w1440ind1\\noop.msi", MSIDBOPEN_CREATEDIRECT, &db2));
    sql(db2, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");
    sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)");
    sql(db2, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)");
    CHECK(!MsiDatabaseCommit(db2));
    MsiCloseHandle(db2);

    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, "w1440_ind1_ready");
    char me[MAX_PATH], cmd[2 * MAX_PATH];
    GetModuleFileNameA(NULL, me, sizeof me);
    snprintf(cmd, sizeof cmd, "\"%s\" ind1_child", me);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn ind1_child err=%lu", GLE);
    HANDLE wait_h[2] = { ev, pi.hProcess };
    CHECK(WaitForMultipleObjects(2, wait_h, FALSE, 15000) == WAIT_OBJECT_0, "ind1_child did not pause");

    /* Kill mid-install before InstallFinalize */
    CHECK(TerminateProcess(pi.hProcess, 9) && WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(ev);

    /* Confirm side effects happened before kill */
    char vbuf[64] = ""; DWORD vsz = sizeof vbuf;
    CHECK(!RegGetValueA(HKEY_CURRENT_USER, "Software\\W1440Ind1\\NewSub", "NewVal", RRF_RT_REG_SZ, NULL, vbuf, &vsz) && !strcmp(vbuf, "added"), "pre-sweep NewVal='%s'", vbuf);
    SC_HANDLE svc_pre = scm ? OpenServiceA(scm, "W1440Ind1Svc", SERVICE_QUERY_CONFIG) : NULL;
    CHECK(svc_pre != NULL, "pre-sweep service missing");
    if (svc_pre) CloseServiceHandle(svc_pre);
    CHECK(!GONEA("C:\\w1440ind1\\NewApp.lnk"), "pre-sweep NewApp.lnk missing");

    /* Next install sweeps the dead install and must undo registry, service, and shortcuts */
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    CHECK(!MsiInstallProductA("C:\\w1440ind1\\noop.msi", ""));

    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\W1440Ind1\\NewSub", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "IND-1 NewSub not undone");
    if (k) { RegCloseKey(k); k = NULL; }
    vsz = sizeof vbuf; vbuf[0] = 0;
    CHECK(!RegGetValueA(HKEY_CURRENT_USER, "Software\\W1440Ind1\\Keep", "OldVal", RRF_RT_REG_SZ, NULL, vbuf, &vsz) && !strcmp(vbuf, "orig_val"), "IND-1 OldVal='%s'", vbuf);
    vsz = sizeof vbuf; vbuf[0] = 0;
    CHECK(!RegGetValueA(HKEY_CURRENT_USER, "Software\\W1440Ind1\\Keep", "DelMe", RRF_RT_REG_SZ, NULL, vbuf, &vsz) && !strcmp(vbuf, "keep_me"), "IND-1 DelMe='%s'", vbuf);

    SC_HANDLE svc_post = scm ? OpenServiceA(scm, "W1440Ind1Svc", SERVICE_QUERY_CONFIG) : NULL;
    CHECK(svc_post == NULL && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST, "IND-1 service still exists (err=%lu)", GLE);
    if (svc_post) { DeleteService(svc_post); CloseServiceHandle(svc_post); }
    if (scm) CloseServiceHandle(scm);

    CHECK(GONEA("C:\\w1440ind1\\NewApp.lnk"), "IND-1 NewApp.lnk not undone");
    char lnkbuf[64] = "";
    CHECK(read_text("C:\\w1440ind1\\Keep.lnk", lnkbuf, sizeof lnkbuf) > 0 && !strcmp(lnkbuf, "ORIG_SHORTCUT_BYTES"), "IND-1 Keep.lnk='%s'", lnkbuf);

    /* IND-1 review #4 & #6: nested RemoveExistingProducts must NOT suppress outer meta-undo,
     * and MU_SC_PUT must recreate deleted parent dir of a removed shortcut */
    {
        MSIHANDLE dbo = 0;
        CHECK(!MsiOpenDatabaseA("C:\\w1440ind1_src\\old.msi", MSIDBOPEN_CREATEDIRECT, &dbo));
        static const char *const q_old[] = {
            "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-1440-4000-8000-000000000001}')",
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('UpgradeCode', '{11111111-1440-4000-8000-000000000099}')",
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'W1440Old')",
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'W1440')",
            "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
            "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
            "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('SCDIR', 'TARGETDIR', 'w1440sc')",
            "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
            "INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)",
            "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
            "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('C1', '{11111111-1440-4000-8000-000000000011}', 'TARGETDIR', 0)",
            "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
            "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')",
            "CREATE TABLE `Shortcut` (`Shortcut` CHAR(72) NOT NULL, `Directory_` CHAR(72) NOT NULL, `Name` CHAR(128) NOT NULL, `Component_` CHAR(72) NOT NULL, `Target` CHAR(72) NOT NULL, `Arguments` CHAR(255), `Description` CHAR(255), `Hotkey` SHORT, `Icon_` CHAR(72), `IconIndex` SHORT, `ShowCmd` SHORT, `WkDir` CHAR(72) PRIMARY KEY `Shortcut`)",
            "INSERT INTO `Shortcut` (`Shortcut`, `Directory_`, `Name`, `Component_`, `Target`) VALUES ('scold', 'SCDIR', 'Gone', 'C1', 'C:\\w1440ind1_src\\svc.exe')",
            "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 900)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('ProcessComponents', 1600)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RemoveShortcuts', 3200)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CreateShortcuts', 4500)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RegisterProduct', 6100)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishFeatures', 6300)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishProduct', 6400)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)"
        };
        for (size_t i = 0; i < ARRAYSIZE(q_old); i++) sql(dbo, q_old[i]);
        CHECK(!MsiDatabaseCommit(dbo));
        MsiCloseHandle(dbo);

        CHECK(!MsiInstallProductA("C:\\w1440ind1_src\\old.msi", ""));
        put_text("C:\\w1440sc\\Gone.lnk", "OLD_SUBDIR_LNK");

        MSIHANDLE dbu = 0;
        CHECK(!MsiOpenDatabaseA("C:\\w1440ind1_src\\upg.msi", MSIDBOPEN_CREATEDIRECT, &dbu));
        static const char *const q_upg[] = {
            "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-1440-4000-8000-000000000002}')",
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('UpgradeCode', '{11111111-1440-4000-8000-000000000099}')",
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'W1440New')",
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '2.0.0')",
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'W1440')",
            "CREATE TABLE `Upgrade` (`UpgradeCode` CHAR(38) NOT NULL, `VersionMin` CHAR(20), `VersionMax` CHAR(20), `Language` CHAR(255), `Attributes` LONG NOT NULL, `Remove` CHAR(255), `ActionProperty` CHAR(72) NOT NULL PRIMARY KEY `UpgradeCode`, `VersionMin`, `VersionMax`, `Language`, `Attributes`)",
            "INSERT INTO `Upgrade` (`UpgradeCode`, `VersionMin`, `VersionMax`, `Attributes`, `ActionProperty`) VALUES ('{11111111-1440-4000-8000-000000000099}', '0.0.1', '2.0.0', 0, 'OLDPROD')",
            "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
            "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
            "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
            "INSERT INTO `Feature` (`Feature`, `Level`, `Attributes`) VALUES ('F1', 1, 0)",
            "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
            "INSERT INTO `Component` (`Component`, `Directory_`, `Attributes`) VALUES ('C1', 'TARGETDIR', 0)",
            "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
            "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F1', 'C1')",
            "CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL, `Name` CHAR(255), `Value` LONGCHAR, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)",
            "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('ru', 1, 'Software\\W1440Ind1\\AfterRep', 'v', 'outer_val', 'C1')",
            "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
            "INSERT INTO `CustomAction` (`Action`, `Type`, `Target`) VALUES ('PauseHere', 19, 'paused')",
            "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FindRelatedProducts', 400)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 900)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RemoveExistingProducts', 1525)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('WriteRegistryValues', 5000)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallExecute', 6000)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PauseHere', 6050)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RegisterProduct', 6100)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishFeatures', 6300)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishProduct', 6400)",
            "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)"
        };
        for (size_t i = 0; i < ARRAYSIZE(q_upg); i++) sql(dbu, q_upg[i]);
        CHECK(!MsiDatabaseCommit(dbu));
        MsiCloseHandle(dbu);

        HANDLE ev2 = CreateEventA(NULL, FALSE, FALSE, "w1440_ind1_ready");
        snprintf(cmd, sizeof cmd, "\"%s\" ind1_rep_child", me);
        memset(&si, 0, sizeof si); si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn ind1_rep_child err=%lu", GLE);
        HANDLE wh2[2] = { ev2, pi.hProcess };
        CHECK(WaitForMultipleObjects(2, wh2, FALSE, 15000) == WAIT_OBJECT_0, "ind1_rep_child did not pause");
        CHECK(TerminateProcess(pi.hProcess, 9) && WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ev2);

        /* Confirm nested RemoveExistingProducts removed w1440sc+Gone.lnk and outer wrote AfterRep */
        CHECK(GONEA("C:\\w1440sc\\Gone.lnk") && GONEA("C:\\w1440sc"), "pre-sweep w1440sc/Gone.lnk still present");
        vsz = sizeof vbuf; vbuf[0] = 0;
        CHECK(!RegGetValueA(HKEY_CURRENT_USER, "Software\\W1440Ind1\\AfterRep", "v", RRF_RT_REG_SZ, NULL, vbuf, &vsz) && !strcmp(vbuf, "outer_val"), "pre-sweep AfterRep='%s'", vbuf);

        /* Next install sweeps and must undo outer AfterRep AND recreate w1440sc\Gone.lnk */
        CHECK(!MsiInstallProductA("C:\\w1440ind1\\noop.msi", ""));
        CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\W1440Ind1\\AfterRep", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "IND-1 nested RemoveExistingProducts suppressed outer meta-undo");
        if (k) { RegCloseKey(k); k = NULL; }
        lnkbuf[0] = 0;
        CHECK(read_text("C:\\w1440sc\\Gone.lnk", lnkbuf, sizeof lnkbuf) > 0 && !strcmp(lnkbuf, "OLD_SUBDIR_LNK"), "IND-1 MU_SC_PUT missing parent dir='%s'", lnkbuf);
        /* Clean up old.msi registration */
        MsiInstallProductA("C:\\w1440ind1_src\\old.msi", "REMOVE=ALL");
    }

    /* IND-1 review #2 & #3: corrupt meta-undo (OOM tree amplification, truncated nact, non-double-NUL deps/privs) */
    {
        CreateDirectoryA("C:\\Config.Msi", NULL);
        CreateDirectoryA("C:\\Config.Msi\\ttCORR01", NULL);
        uint8_t mu[8192];
        size_t p = 0;
        /* Frame 1: MU_REG_TREE (tag 4) with 400 nested levels each claiming ns=65536 */
        size_t f1 = p;
        uint32_t m_mund = 0x444E554Du, m_endr = 0x52444E45u;
        memcpy(mu + p, &m_mund, 4); p += 8; mu[p++] = 4; /* MU_REG_TREE */
        uint32_t root = 0x80000001u, z = 0, big = 65536u;
        memcpy(mu + p, &root, 4); p += 4;
        memcpy(mu + p, &z, 4); p += 4;
        memcpy(mu + p, &z, 4); p += 4;
        memcpy(mu + p, &z, 4); p += 4; /* key="" */
        for (int d = 0; d < 400; d++) {
            mu[p++] = 0; /* link */
            memcpy(mu + p, &z, 4); p += 4;   /* nv=0 */
            memcpy(mu + p, &big, 4); p += 4; /* ns=65536 */
            memcpy(mu + p, &z, 4); p += 4;   /* subkey name="" */
        }
        uint32_t pl1 = (uint32_t)(p - (f1 + 9));
        memcpy(mu + f1 + 4, &pl1, 4);
        memcpy(mu + p, &m_endr, 4); p += 4;

        /* Frame 2: MU_SVC_CFG (tag 7) with non-NUL-terminated deps & privs */
        size_t f2 = p;
        memcpy(mu + p, &m_mund, 4); p += 8; mu[p++] = 7; /* MU_SVC_CFG */
        const WCHAR *svcn = L"W1440CorrSvc", *svcc = L"C:\\dummy.exe", *svcd = L"NoNullDep", *svcp = L"NoNullPriv";
        uint32_t l_n = (uint32_t)(wcslen(svcn) * 2), l_c = (uint32_t)(wcslen(svcc) * 2);
        uint32_t l_d = (uint32_t)(wcslen(svcd) * 2), l_p = (uint32_t)(wcslen(svcp) * 2);
        uint32_t ty = 16, st = 3, ec = 1;
        memcpy(mu + p, &l_n, 4); p += 4; memcpy(mu + p, svcn, l_n); p += l_n;
        memcpy(mu + p, &ty, 4); p += 4; memcpy(mu + p, &st, 4); p += 4; memcpy(mu + p, &ec, 4); p += 4;
        memcpy(mu + p, &l_c, 4); p += 4; memcpy(mu + p, svcc, l_c); p += l_c;
        memcpy(mu + p, &z, 4); p += 4; /* group */
        memcpy(mu + p, &l_d, 4); p += 4; memcpy(mu + p, svcd, l_d); p += l_d; /* deps without trailing NUL */
        memcpy(mu + p, &z, 4); p += 4; /* user */
        memcpy(mu + p, &z, 4); p += 4; /* display */
        memcpy(mu + p, &z, 4); p += 4; /* desc */
        mu[p++] = (uint8_t)(1u << 6);  /* mask: privs */
        for (int i = 0; i < 8; i++) { memcpy(mu + p, &z, 4); p += 4; }
        memcpy(mu + p, &z, 4); p += 4; /* reset */
        memcpy(mu + p, &z, 4); p += 4; /* reboot */
        memcpy(mu + p, &z, 4); p += 4; /* command */
        memcpy(mu + p, &z, 4); p += 4; /* nact=0 */
        memcpy(mu + p, &l_p, 4); p += 4; memcpy(mu + p, svcp, l_p); p += l_p; /* privs without trailing NUL */
        memcpy(mu + p, &z, 4); p += 4; /* sd */
        uint32_t pl2 = (uint32_t)(p - (f2 + 9));
        memcpy(mu + f2 + 4, &pl2, 4);
        memcpy(mu + p, &m_endr, 4); p += 4;

        put_bytes("C:\\Config.Msi\\ttCORR01\\meta-undo", mu, (DWORD)p);
        CHECK(!MsiInstallProductA("C:\\w1440ind1\\noop.msi", ""));
        CHECK(GONEA("C:\\Config.Msi\\ttCORR01"), "IND-1 corrupt ttCORR01 not swept");
        SC_HANDLE scm2 = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
        if (scm2) {
            SC_HANDLE cs = OpenServiceA(scm2, "W1440CorrSvc", SERVICE_ALL_ACCESS);
            if (cs) { DeleteService(cs); CloseServiceHandle(cs); }
            CloseServiceHandle(scm2);
        }
    }

    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\W1440Ind1");
}

/* ============================================================================
 * 3. H7S-6: >1024-char %TEMP% in MSI TempFolder, binary_to_temp, inetcomm
 * ============================================================================ */
typedef struct MockTreeVtbl_ {
    void *fn[20];
} MockTreeVtbl_;
typedef struct MockTree_ {
    const MockTreeVtbl_ *lpVtbl;
} MockTree_;
static HRESULT WINAPI mock_stub(void) { return E_NOTIMPL; }

static void test_h7s6(void)
{
    /* Build a ~1065-char temp directory under C:\w1440t */
    WCHAR long_dir[1400];
    wcscpy(long_dir, L"C:\\w1440t");
    CreateDirectoryW(long_dir, NULL);
    for (int i = 0; i < 22; i++) {
        WCHAR seg[64];
        swprintf(seg, 64, L"\\seg%02d_abcdefghijklmnopqrstuvwxyz_0123456789_pad", i);
        wcscat(long_dir, seg);
        CHECK(CreateDirectoryW(long_dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "mkdir seg %d err=%lu", i, GLE);
    }
    size_t dlen = wcslen(long_dir);
    CHECK(dlen > 1030, "long_dir len=%u", (unsigned)dlen);

    WCHAR saved_temp[1400] = L"", saved_tmp[1400] = L"";
    DWORD has_temp = GetEnvironmentVariableW(L"TEMP", saved_temp, ARRAYSIZE(saved_temp));
    DWORD has_tmp = GetEnvironmentVariableW(L"TMP", saved_tmp, ARRAYSIZE(saved_tmp));
    CHECK(SetEnvironmentVariableW(L"TEMP", long_dir) && SetEnvironmentVariableW(L"TMP", long_dir));

    /* Check GetTempPathW actually returns > 1030 chars */
    WCHAR probe[1400] = L"";
    DWORD pn = GetTempPathW(ARRAYSIZE(probe), probe);
    CHECK(pn > 1030 && pn < ARRAYSIZE(probe), "GetTempPathW len=%lu", (unsigned long)pn);

    /* (a) p4_tail_w4: inetcomm!HrSaveAttachToFile must write into long %TEMP%, not CWD */
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    CHECK(hic != NULL, "load inetcomm err=%lu", GLE);
    if (hic) {
        typedef HRESULT (WINAPI *save_attach_t)(void *, HANDLE, LPWSTR *);
        save_attach_t pSave = (save_attach_t)(void *)GetProcAddress(hic, "HrSaveAttachToFile");
        CHECK(pSave != NULL);
        if (pSave) {
            MockTreeVtbl_ vt;
            for (int i = 0; i < 20; i++) vt.fn[i] = (void *)mock_stub;
            MockTree_ tree = { &vt };
            DeleteFileW(L"attachment.dat");
            LPWSTR out_path = NULL;
            HRESULT hr = pSave(&tree, NULL, &out_path);
            CHECK(hr == S_OK && out_path != NULL, "HrSaveAttachToFile hr=0x%08lx", (unsigned long)hr);
            if (out_path) {
                CHECK(wcsncmp(out_path, long_dir, dlen) == 0 && out_path[dlen] == L'\\',
                      "H7S-6 HrSaveAttachToFile wrong path len=%u prefix_ok=%d",
                      (unsigned)wcslen(out_path), wcsncmp(out_path, long_dir, dlen) == 0);
                CHECK(GetFileAttributesW(out_path) != INVALID_FILE_ATTRIBUTES, "H7S-6 saved file missing");
                DeleteFileW(out_path);
                CoTaskMemFree(out_path);
            }
            CHECK(GetFileAttributesW(L"attachment.dat") == INVALID_FILE_ATTRIBUTES, "H7S-6 leaked attachment.dat into CWD");
        }
        FreeLibrary(hic);
    }

    /* (b) msi_package: TempFolder property & binary_to_temp (VBScript Binary CA) with >1024-char %TEMP% */
    CreateDirectoryA("C:\\w1440h7s6", NULL);
    put_text("C:\\w1440h7s6\\ca.vbs", "Session.Property(\"H7S6_RAN\") = \"YES\"\r\n");
    MSIHANDLE db = 0;
    CHECK(!MsiOpenDatabaseA("C:\\w1440h7s6\\t.msi", MSIDBOPEN_CREATEDIRECT, &db));
    sql(db, "CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)");
    {
        MSIHANDLE v = 0, r = MsiCreateRecord(2);
        CHECK(!MsiRecordSetStringA(r, 1, "TestVbs") && !MsiRecordSetStreamA(r, 2, "C:\\w1440h7s6\\ca.vbs"));
        CHECK(!MsiDatabaseOpenViewA(db, "INSERT INTO `Binary` (`Name`, `Data`) VALUES (?, ?)", &v));
        CHECK(!MsiViewExecute(v, r));
        MsiViewClose(v); MsiCloseHandle(v); MsiCloseHandle(r);
    }
    sql(db, "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)");
    /* Type 6 = VBScript stored in Binary table */
    sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('RunVbs', 6, 'TestVbs', '')");
    {
        MSIHANDLE si = 0;
        CHECK(!MsiGetSummaryInformationA(db, NULL, 4, &si) && si);
        if (si) {
            MsiSummaryInfoSetPropertyA(si, 9 /* PID_REVNUMBER */, VT_LPSTR, 0, NULL, "{14400706-0000-4000-8000-000000000706}");
            MsiSummaryInfoSetPropertyA(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL);
            CHECK(!MsiSummaryInfoPersist(si));
            MsiCloseHandle(si);
        }
    }
    CHECK(!MsiDatabaseCommit(db));
    MsiCloseHandle(db);

    MSIHANDLE hpkg = 0;
    CHECK(!MsiOpenPackageW(L"C:\\w1440h7s6\\t.msi", &hpkg));
    if (hpkg) {
        WCHAR tf[1400] = L""; DWORD tfl = ARRAYSIZE(tf);
        CHECK(!MsiGetPropertyW(hpkg, L"TempFolder", tf, &tfl));
        CHECK(tfl == dlen + 1 && wcsncmp(tf, long_dir, dlen) == 0 && tf[dlen] == L'\\',
              "H7S-6 TempFolder len=%lu want=%u", (unsigned long)tfl, (unsigned)(dlen + 1));

        /* Also exercise binary_to_temp via Type 6 Binary VBScript CA */
        UINT car = MsiDoActionW(hpkg, L"RunVbs");
        WCHAR ran[32] = L""; DWORD ranl = ARRAYSIZE(ran);
        MsiGetPropertyW(hpkg, L"H7S6_RAN", ran, &ranl);
        CHECK(car == ERROR_SUCCESS && !wcscmp(ran, L"YES"), "H7S-6 binary_to_temp CA rc=%u ran='%ls'", car, ran);
        MsiCloseHandle(hpkg);
    }

    SetEnvironmentVariableW(L"TEMP", has_temp ? saved_temp : NULL);
    SetEnvironmentVariableW(L"TMP", has_tmp ? saved_tmp : NULL);
}

/* ============================================================================
 * 4. SW-1 & SWR-8: SetupAPI AddReg/DelReg errors + SetupVerifyInfFile catroot
 * ============================================================================ */
static BOOL run_inf_sec(const char *path, const char *inf_text, UINT flags)
{
    put_text(path, inf_text);
    UINT line = 0;
    HINF h = SetupOpenInfFileA(path, NULL, INF_STYLE_WIN4, &line);
    if (h == INVALID_HANDLE_VALUE) { printf("FAIL open %s err=%lu line=%u\n", path, GLE, line); g_fail++; return FALSE; }
    BOOL ok = SetupInstallFromInfSectionA(NULL, h, "I", flags, NULL, NULL, 0, NULL, NULL, NULL, NULL);
    DWORD e = GetLastError();
    SetupCloseInfFile(h);
    SetLastError(e);
    return ok;
}

static void set_key_sddl(HKEY root, const char *sub, const char *sddl)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    HKEY k = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, 1, &sd, NULL), "sddl err=%lu", GLE);
    CHECK(!RegOpenKeyExA(root, sub, 0, WRITE_DAC, &k), "open WRITE_DAC err=%lu", GLE);
    if (k && sd) CHECK(!RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd));
    if (k) RegCloseKey(k);
    if (sd) LocalFree(sd);
}

static void test_sw1_swr8(void)
{
    CreateDirectoryA("C:\\w1440sw", NULL);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\W1440SW1");

    /* SW-1a: AddReg unknown root -> FALSE, ERROR_BADKEY (1010), next line must NOT run */
    BOOL ok = run_inf_sec("C:\\w1440sw\\badroot.inf",
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n[I]\r\nAddReg=A\r\n"
        "[A]\r\nHKXX,Software\\W1440SW1\\Bad,v,,1\r\nHKCU,Software\\W1440SW1\\After,v,,ran\r\n",
        SPINST_REGISTRY);
    CHECK(!ok && GetLastError() == ERROR_BADKEY, "SW-1 unknown root ok=%d err=%lu", ok, GLE);
    HKEY k = NULL;
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\W1440SW1\\After", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND,
          "SW-1 line after unknown root ran");
    if (k) { RegCloseKey(k); k = NULL; }

    /* SW-1b: AddReg missing root -> FALSE, ERROR_BADKEY (1010) */
    ok = run_inf_sec("C:\\w1440sw\\noroot.inf",
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n[I]\r\nAddReg=A\r\n"
        "[A]\r\n,Software\\W1440SW1\\NoRoot,v,,1\r\n",
        SPINST_REGISTRY);
    CHECK(!ok && GetLastError() == ERROR_BADKEY, "SW-1 missing root ok=%d err=%lu", ok, GLE);

    /* SW-1c: AddReg RegSetValueExW access denied -> FALSE, ERROR_ACCESS_DENIED (5) */
    CHECK(!RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\W1440SW1\\RO", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL));
    RegCloseKey(k); k = NULL;
    set_key_sddl(HKEY_CURRENT_USER, "Software\\W1440SW1\\RO", "D:(D;;0x2;;;WD)(A;;KA;;;WD)");
    ok = run_inf_sec("C:\\w1440sw\\denywrite.inf",
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n[I]\r\nAddReg=A\r\n"
        "[A]\r\nHKCU,Software\\W1440SW1\\RO,v,,blocked\r\n",
        SPINST_REGISTRY);
    CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED, "SW-1 denied AddReg ok=%d err=%lu", ok, GLE);

    /* SW-1d: DelReg access denied on key delete -> FALSE, ERROR_ACCESS_DENIED (5) */
    set_key_sddl(HKEY_CURRENT_USER, "Software\\W1440SW1\\RO", "D:(D;;0x10000;;;WD)(A;;KA;;;WD)");
    ok = run_inf_sec("C:\\w1440sw\\denydel.inf",
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n[I]\r\nDelReg=D\r\n"
        "[D]\r\nHKCU,Software\\W1440SW1\\RO\r\n",
        SPINST_REGISTRY);
    CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED, "SW-1 denied DelReg ok=%d err=%lu", ok, GLE);
    set_key_sddl(HKEY_CURRENT_USER, "Software\\W1440SW1\\RO", "D:(A;;KA;;;WD)");
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\W1440SW1");

    /* SW-1e: DelReg missing key MUST stay TRUE; DelReg unknown root -> FALSE, 1010 */
    ok = run_inf_sec("C:\\w1440sw\\delmiss.inf",
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n[I]\r\nDelReg=D\r\n"
        "[D]\r\nHKCU,Software\\W1440SW1\\DoesNotExist\r\n",
        SPINST_REGISTRY);
    CHECK(ok, "SW-1 DelReg missing key must stay TRUE (err=%lu)", GLE);
    ok = run_inf_sec("C:\\w1440sw\\delbad.inf",
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n[I]\r\nDelReg=D\r\n"
        "[D]\r\nHKXX,Software\\W1440SW1\\Bad\r\n",
        SPINST_REGISTRY);
    CHECK(!ok && GetLastError() == ERROR_BADKEY, "SW-1 DelReg unknown root ok=%d err=%lu", ok, GLE);

    /* SWR-8: SetupVerifyInfFile finds catalog in catroot\{F750E6C3-...} for oemN.inf */
    put_text("C:\\w1440sw\\miss_cat.inf", "[Version]\r\nSignature=\"$Windows NT$\"\r\nCatalogFile=no_such.cat\r\n");
    SP_INF_SIGNER_INFO_W si = { sizeof si };
    CHECK(!SetupVerifyInfFileW(L"C:\\w1440sw\\miss_cat.inf", NULL, &si), "SWR-8 missing catalog must fail");

    const char *cat_lines[2] = { "CatalogFile=swr8a.cat", "CatalogFile.NTamd64=swr8b.cat" };
    const char *cat_files[2] = { "C:\\w1440sw\\swr8a.cat", "C:\\w1440sw\\swr8b.cat" };
    const char *inf_files[2] = { "C:\\w1440sw\\swr8a.inf", "C:\\w1440sw\\swr8b.inf" };
    for (int i = 0; i < 2; i++) {
        put_text(cat_files[i], "cat-content");
        char txt[256];
        snprintf(txt, sizeof txt, "[Version]\r\nSignature=\"$Windows NT$\"\r\n%s\r\n; id=%d\r\n", cat_lines[i], i);
        put_text(inf_files[i], txt);
        WCHAR inf_w[MAX_PATH], oem[MAX_PATH] = L"";
        MultiByteToWideChar(CP_ACP, 0, inf_files[i], -1, inf_w, MAX_PATH);
        CHECK(SetupCopyOEMInfW(inf_w, NULL, SPOST_NONE, 0, oem, MAX_PATH, NULL, NULL), "CopyOEMInf %d err=%lu", i, GLE);
        memset(&si, 0, sizeof si); si.cbSize = sizeof si;
        CHECK(SetupVerifyInfFileW(oem, NULL, &si), "SWR-8 verify oem %d (%ls) err=%lu", i, oem, GLE);
        CHECK(wcsstr(si.CatalogFile, L"catroot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\") != NULL,
              "SWR-8 signer.CatalogFile='%ls'", si.CatalogFile);
        /* Remove catalog from catroot -> SetupVerifyInfFile on oemN.inf MUST now fail */
        CHECK(DeleteFileW(si.CatalogFile), "delete catroot cat '%ls' err=%lu", si.CatalogFile, GLE);
        CHECK(!SetupVerifyInfFileW(oem, NULL, &si), "SWR-8 verify after deleting catroot cat must fail");
    }
}

/* ============================================================================
 * 5. SWR-4 & SW-9: StdRegProv write/delete/check + SWbemServices/Object ExecMethod
 * ============================================================================ */
static const CLSID CLSID_SWbemLocator_ = { 0x76a64158, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const CLSID CLSID_SWbemNamedValueSet_ = { 0x9aed384e, 0xce8b, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const IID IID_ISWbemLocator_ = { 0x76a6415b, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const IID IID_ISWbemServices_ = { 0x76a6415c, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const IID IID_ISWbemObject_ = { 0x76a6415a, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const IID IID_ISWbemNamedValueSet_ = { 0xcf2376ea, 0xce8c, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };

typedef struct ISWbemLocator_ ISWbemLocator_;
typedef struct ISWbemServices_ ISWbemServices_;
typedef struct ISWbemObject_ ISWbemObject_;
typedef struct ISWbemNamedValueSet_ ISWbemNamedValueSet_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISWbemLocator_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ISWbemLocator_ *);
    ULONG (WINAPI *Release)(ISWbemLocator_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISWbemLocator_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISWbemLocator_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISWbemLocator_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISWbemLocator_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *ConnectServer)(ISWbemLocator_ *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, ISWbemServices_ **);
} ISWbemLocatorVtbl_;
struct ISWbemLocator_ { const ISWbemLocatorVtbl_ *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISWbemServices_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ISWbemServices_ *);
    ULONG (WINAPI *Release)(ISWbemServices_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISWbemServices_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISWbemServices_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISWbemServices_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISWbemServices_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Get)(ISWbemServices_ *, BSTR, LONG, IDispatch *, ISWbemObject_ **);
    void *pad[15]; /* GetAsync..ExecNotificationQueryAsync */
    HRESULT (WINAPI *ExecMethod)(ISWbemServices_ *, BSTR, BSTR, IDispatch *, LONG, IDispatch *, ISWbemObject_ **);
} ISWbemServicesVtbl_;
struct ISWbemServices_ { const ISWbemServicesVtbl_ *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISWbemObject_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ISWbemObject_ *);
    ULONG (WINAPI *Release)(ISWbemObject_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISWbemObject_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISWbemObject_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISWbemObject_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISWbemObject_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    void *pad[12]; /* Put_..ReferencesAsync_ */
    HRESULT (WINAPI *ExecMethod_)(ISWbemObject_ *, BSTR, IDispatch *, LONG, IDispatch *, ISWbemObject_ **);
    void *pad2[3]; /* ExecMethodAsync_, Clone_, GetObjectText_ */
    HRESULT (WINAPI *SpawnDerivedClass_)(ISWbemObject_ *, LONG, ISWbemObject_ **);
    HRESULT (WINAPI *SpawnInstance_)(ISWbemObject_ *, LONG, ISWbemObject_ **);
    void *pad3[3]; /* CompareTo_, get_Qualifiers_, get_Properties_ */
    HRESULT (WINAPI *get_Methods_)(ISWbemObject_ *, IDispatch **);
} ISWbemObjectVtbl_;
struct ISWbemObject_ { const ISWbemObjectVtbl_ *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISWbemNamedValueSet_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ISWbemNamedValueSet_ *);
    ULONG (WINAPI *Release)(ISWbemNamedValueSet_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISWbemNamedValueSet_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISWbemNamedValueSet_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISWbemNamedValueSet_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISWbemNamedValueSet_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    void *pad[3]; /* get__NewEnum, Item, get_Count */
    HRESULT (WINAPI *Add)(ISWbemNamedValueSet_ *, BSTR, VARIANT *, LONG, IDispatch **);
} ISWbemNamedValueSetVtbl_;
struct ISWbemNamedValueSet_ { const ISWbemNamedValueSetVtbl_ *vt; };

static const GUID kNullGuid = { 0 };

static HRESULT disp_get_prop(IDispatch *d, const WCHAR *name, VARIANT *out)
{
    DISPID id = 0; LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &kNullGuid, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { NULL, NULL, 0, 0 };
    VariantInit(out);
    return IDispatch_Invoke(d, id, &kNullGuid, 0, DISPATCH_PROPERTYGET, &dp, out, NULL, NULL);
}
static HRESULT disp_put_prop(IDispatch *d, const WCHAR *name, VARIANT *val)
{
    DISPID id = 0, pid = DISPID_PROPERTYPUT; LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &kNullGuid, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { val, &pid, 1, 1 };
    return IDispatch_Invoke(d, id, &kNullGuid, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
}

static IWbemServices *connect_wmi(const WCHAR *ns)
{
    IWbemLocator *loc = NULL; IWbemServices *svc = NULL;
    BSTR bns = SysAllocString(ns);
    CHECK(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc) == S_OK);
    if (loc) {
        CHECK(IWbemLocator_ConnectServer(loc, bns, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK);
        IWbemLocator_Release(loc);
    }
    SysFreeString(bns);
    return svc;
}

static void put_u32(IWbemClassObject *o, const WCHAR *n, DWORD val) { VARIANT v; V_VT(&v) = VT_I4; V_I4(&v) = (LONG)val; IWbemClassObject_Put(o, n, 0, &v, 0); }
static void put_str(IWbemClassObject *o, const WCHAR *n, const WCHAR *s) { VARIANT v; V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(s); IWbemClassObject_Put(o, n, 0, &v, 0); VariantClear(&v); }

static DWORD exec_stdreg(IWbemServices *svc, IWbemClassObject *cls_obj, const WCHAR *meth,
                         DWORD hdef, const WCHAR *sub, const WCHAR *vname,
                         const WCHAR *val_param, VARIANT *val, DWORD req_access,
                         IWbemContext *ctx, VARIANT_BOOL *granted_out)
{
    IWbemClassObject *in_sig = NULL, *args = NULL, *res = NULL;
    CHECK(IWbemClassObject_GetMethod(cls_obj, meth, 0, &in_sig, NULL) == S_OK && in_sig, "GetMethod(%ls) failed", meth);
    if (!in_sig) return 0xDEAD;
    CHECK(IWbemClassObject_SpawnInstance(in_sig, 0, &args) == S_OK && args);
    put_u32(args, L"hDefKey", hdef);
    put_str(args, L"sSubKeyName", sub);
    if (vname) put_str(args, L"sValueName", vname);
    if (val_param && val) CHECK(IWbemClassObject_Put(args, val_param, 0, val, 0) == S_OK, "Put(%ls) failed", val_param);
    if (req_access) put_u32(args, L"uRequired", req_access);
    BSTR bcls = SysAllocString(L"StdRegProv"), bmeth = SysAllocString(meth);
    HRESULT hr = IWbemServices_ExecMethod(svc, bcls, bmeth, 0, ctx, args, &res, NULL);
    CHECK(hr == S_OK && res != NULL, "ExecMethod(%ls) hr=0x%08lx", meth, (unsigned long)hr);
    DWORD rc = 0xDEAD;
    if (res) {
        VARIANT rv; VariantInit(&rv);
        if (IWbemClassObject_Get(res, L"ReturnValue", 0, &rv, NULL, NULL) == S_OK) rc = (DWORD)V_I4(&rv);
        VariantClear(&rv);
        if (granted_out) {
            VARIANT gv; VariantInit(&gv);
            CHECK(IWbemClassObject_Get(res, L"bGranted", 0, &gv, NULL, NULL) == S_OK && V_VT(&gv) == VT_BOOL, "bGranted vt=%d", V_VT(&gv));
            *granted_out = V_BOOL(&gv);
            VariantClear(&gv);
        }
        IWbemClassObject_Release(res);
    }
    SysFreeString(bcls); SysFreeString(bmeth);
    IWbemClassObject_Release(args); IWbemClassObject_Release(in_sig);
    return rc;
}

static void test_wmi_reg_disp(void)
{
    const WCHAR *SUB = L"Software\\W1440StdReg";
    RegDeleteTreeW(HKEY_CURRENT_USER, SUB);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"Software\\W1440StdRegView", KEY_WOW64_32KEY, 0);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"Software\\W1440StdRegView", KEY_WOW64_64KEY, 0);

    IWbemServices *svc = connect_wmi(L"root\\default");
    IWbemClassObject *cls = NULL;
    BSTR bcls = SysAllocString(L"StdRegProv");
    CHECK(IWbemServices_GetObject(svc, bcls, 0, NULL, &cls, NULL) == S_OK && cls);
    SysFreeString(bcls);

    /* CreateKey */
    CHECK(exec_stdreg(svc, cls, L"CreateKey", 0x80000001u, SUB, NULL, NULL, NULL, 0, NULL, NULL) == 0);

    /* SetStringValue */
    VARIANT v;
    V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"hello_wmi");
    CHECK(exec_stdreg(svc, cls, L"SetStringValue", 0x80000001u, SUB, L"s1", L"sValue", &v, 0, NULL, NULL) == 0);
    VariantClear(&v);
    WCHAR wbuf[64] = L""; DWORD wcb = sizeof wbuf, rtype = 0;
    CHECK(!RegGetValueW(HKEY_CURRENT_USER, SUB, L"s1", RRF_RT_REG_SZ, &rtype, wbuf, &wcb) && !wcscmp(wbuf, L"hello_wmi"), "SetStringValue='%ls'", wbuf);

    /* SetExpandedStringValue */
    V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"%WINDIR%\\test");
    CHECK(exec_stdreg(svc, cls, L"SetExpandedStringValue", 0x80000001u, SUB, L"es1", L"sValue", &v, 0, NULL, NULL) == 0);
    VariantClear(&v);
    wcb = sizeof wbuf;
    CHECK(!RegGetValueW(HKEY_CURRENT_USER, SUB, L"es1", RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, &rtype, wbuf, &wcb) && rtype == REG_EXPAND_SZ && !wcscmp(wbuf, L"%WINDIR%\\test"));

    /* SetDWORDValue */
    V_VT(&v) = VT_I4; V_I4(&v) = 0x12345678;
    CHECK(exec_stdreg(svc, cls, L"SetDWORDValue", 0x80000001u, SUB, L"dw1", L"uValue", &v, 0, NULL, NULL) == 0);
    DWORD dw = 0; wcb = sizeof dw;
    CHECK(!RegGetValueW(HKEY_CURRENT_USER, SUB, L"dw1", RRF_RT_REG_DWORD, NULL, &dw, &wcb) && dw == 0x12345678u);

    /* SetQWORDValue (CIM_UINT64 passed as VT_BSTR in WMI) */
    V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"12345678901234");
    CHECK(exec_stdreg(svc, cls, L"SetQWORDValue", 0x80000001u, SUB, L"qw1", L"uValue", &v, 0, NULL, NULL) == 0);
    VariantClear(&v);
    ULONGLONG qw = 0; wcb = sizeof qw;
    CHECK(!RegGetValueW(HKEY_CURRENT_USER, SUB, L"qw1", RRF_RT_REG_QWORD, NULL, &qw, &wcb) && qw == 12345678901234ULL);

    /* SetBinaryValue */
    SAFEARRAYBOUND sb = { 4, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_UI1, 1, &sb);
    BYTE *pbytes = NULL;
    SafeArrayAccessData(sa, (void **)&pbytes);
    pbytes[0] = 0xDE; pbytes[1] = 0xAD; pbytes[2] = 0xBE; pbytes[3] = 0xEF;
    SafeArrayUnaccessData(sa);
    V_VT(&v) = VT_ARRAY | VT_UI1; V_ARRAY(&v) = sa;
    CHECK(exec_stdreg(svc, cls, L"SetBinaryValue", 0x80000001u, SUB, L"bin1", L"uValue", &v, 0, NULL, NULL) == 0);
    VariantClear(&v);
    BYTE bchk[8] = { 0 }; wcb = sizeof bchk;
    CHECK(!RegGetValueW(HKEY_CURRENT_USER, SUB, L"bin1", RRF_RT_REG_BINARY, NULL, bchk, &wcb) && wcb == 4 && bchk[0] == 0xDE && bchk[3] == 0xEF);

    /* SetMultiStringValue */
    SAFEARRAYBOUND sb2 = { 2, 0 };
    SAFEARRAY *sa2 = SafeArrayCreate(VT_BSTR, 1, &sb2);
    LONG ix = 0; BSTR b0 = SysAllocString(L"alpha"), b1 = SysAllocString(L"beta");
    SafeArrayPutElement(sa2, &ix, b0); ix = 1; SafeArrayPutElement(sa2, &ix, b1);
    SysFreeString(b0); SysFreeString(b1);
    V_VT(&v) = VT_ARRAY | VT_BSTR; V_ARRAY(&v) = sa2;
    CHECK(exec_stdreg(svc, cls, L"SetMultiStringValue", 0x80000001u, SUB, L"ms1", L"sValue", &v, 0, NULL, NULL) == 0);
    VariantClear(&v);
    WCHAR mbuf[64] = { 0 }; wcb = sizeof mbuf;
    CHECK(!RegGetValueW(HKEY_CURRENT_USER, SUB, L"ms1", RRF_RT_REG_MULTI_SZ, NULL, mbuf, &wcb) && !wcscmp(mbuf, L"alpha") && !wcscmp(mbuf + 6, L"beta"));

    /* CheckAccess: granted vs denied vs missing */
    VARIANT_BOOL granted = VARIANT_FALSE;
    CHECK(exec_stdreg(svc, cls, L"CheckAccess", 0x80000001u, SUB, NULL, NULL, NULL, KEY_QUERY_VALUE, NULL, &granted) == 0 && granted == VARIANT_TRUE);
    set_key_sddl(HKEY_CURRENT_USER, "Software\\W1440StdReg", "D:(D;;0x2;;;WD)(A;;KA;;;WD)");
    granted = VARIANT_TRUE;
    CHECK(exec_stdreg(svc, cls, L"CheckAccess", 0x80000001u, SUB, NULL, NULL, NULL, KEY_SET_VALUE, NULL, &granted) == 0 && granted == VARIANT_FALSE,
          "CheckAccess denied granted=%d", granted);
    set_key_sddl(HKEY_CURRENT_USER, "Software\\W1440StdReg", "D:(A;;KA;;;WD)");
    granted = VARIANT_TRUE;
    CHECK(exec_stdreg(svc, cls, L"CheckAccess", 0x80000001u, L"Software\\W1440StdReg_Missing", NULL, NULL, NULL, KEY_QUERY_VALUE, NULL, &granted) == ERROR_FILE_NOT_FOUND && granted == VARIANT_FALSE);

    /* DeleteValue */
    CHECK(exec_stdreg(svc, cls, L"DeleteValue", 0x80000001u, SUB, L"s1", NULL, NULL, 0, NULL, NULL) == 0);
    wcb = sizeof wbuf;
    CHECK(RegGetValueW(HKEY_CURRENT_USER, SUB, L"s1", RRF_RT_REG_SZ, NULL, wbuf, &wcb) == ERROR_FILE_NOT_FOUND);

    /* Review #1: prop_from_variant SAFEARRAY vartype/elemsize mismatch must fail cleanly with WBEM_E_TYPE_MISMATCH */
    {
        IWbemClassObject *in_bin = NULL, *arg_bin = NULL, *in_ms = NULL, *arg_ms = NULL;
        CHECK(IWbemClassObject_GetMethod(cls, L"SetBinaryValue", 0, &in_bin, NULL) == S_OK && in_bin);
        CHECK(IWbemClassObject_GetMethod(cls, L"SetMultiStringValue", 0, &in_ms, NULL) == S_OK && in_ms);
        if (in_bin && IWbemClassObject_SpawnInstance(in_bin, 0, &arg_bin) == S_OK) {
            SAFEARRAYBOUND sb1 = { 1, 0 };
            SAFEARRAY *sa_var = SafeArrayCreate(VT_VARIANT, 1, &sb1);
            LONG z = 0; VARIANT el; V_VT(&el) = VT_I4; V_I4(&el) = 42;
            SafeArrayPutElement(sa_var, &z, &el);
            VARIANT bad; V_VT(&bad) = VT_ARRAY | VT_UI1; V_ARRAY(&bad) = sa_var;
            HRESULT hr = IWbemClassObject_Put(arg_bin, L"uValue", 0, &bad, 0);
            CHECK(hr == (HRESULT)WBEM_E_TYPE_MISMATCH, "mismatched VT_VARIANT/VT_UI1 hr=0x%08lx", (unsigned long)hr);
            /* Valid VT_ARRAY | VT_VARIANT still succeeds */
            V_VT(&bad) = VT_ARRAY | VT_VARIANT;
            CHECK(IWbemClassObject_Put(arg_bin, L"uValue", 0, &bad, 0) == S_OK, "valid VT_ARRAY|VT_VARIANT failed");
            SafeArrayDestroy(sa_var);
            IWbemClassObject_Release(arg_bin);
        }
        if (in_ms && IWbemClassObject_SpawnInstance(in_ms, 0, &arg_ms) == S_OK) {
            SAFEARRAYBOUND sb1 = { 1, 0 };
            SAFEARRAY *sa_u8 = SafeArrayCreate(VT_UI8, 1, &sb1);
            VARIANT bad; V_VT(&bad) = VT_ARRAY | VT_BSTR; V_ARRAY(&bad) = sa_u8;
            HRESULT hr = IWbemClassObject_Put(arg_ms, L"sValue", 0, &bad, 0);
            CHECK(hr == (HRESULT)WBEM_E_TYPE_MISMATCH, "mismatched VT_UI8/VT_BSTR hr=0x%08lx", (unsigned long)hr);
            SafeArrayDestroy(sa_u8);
            IWbemClassObject_Release(arg_ms);
        }
        if (in_bin) IWbemClassObject_Release(in_bin);
        if (in_ms) IWbemClassObject_Release(in_ms);
    }

    IWbemClassObject_Release(cls);
    IWbemServices_Release(svc);

    /* SW-9: SWbemServices.ExecMethod & SWbemObject.ExecMethod_ (vtable + IDispatch) with SWbemNamedValueSet context */
    ISWbemLocator_ *sloc = NULL; ISWbemServices_ *ssvc = NULL; ISWbemObject_ *sobj = NULL;
    CHECK(CoCreateInstance(&CLSID_SWbemLocator_, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemLocator_, (void **)&sloc) == S_OK && sloc);
    if (sloc) {
        BSTR bns = SysAllocString(L"root\\default");
        CHECK(sloc->vt->ConnectServer(sloc, NULL, bns, NULL, NULL, NULL, NULL, 0, NULL, &ssvc) == S_OK && ssvc);
        SysFreeString(bns);
    }
    if (ssvc) {
        /* Build SWbemNamedValueSet with __ProviderArchitecture = 32 */
        ISWbemNamedValueSet_ *nvs = NULL;
        CHECK(CoCreateInstance(&CLSID_SWbemNamedValueSet_, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemNamedValueSet_, (void **)&nvs) == S_OK && nvs);
        if (nvs) {
            BSTR bpa = SysAllocString(L"__ProviderArchitecture");
            VARIANT va; V_VT(&va) = VT_I4; V_I4(&va) = 32;
            IDispatch *nv_out = NULL;
            CHECK(nvs->vt->Add(nvs, bpa, &va, 0, &nv_out) == S_OK);
            if (nv_out) IDispatch_Release(nv_out);
            SysFreeString(bpa);
        }
        BSTR bsp = SysAllocString(L"StdRegProv");
        CHECK(ssvc->vt->Get(ssvc, bsp, 0, NULL, &sobj) == S_OK && sobj);
        if (sobj) {
            /* Prepare inParams via Methods_.Item("SetStringValue").InParameters.SpawnInstance_() */
            IDispatch *mset = NULL;
            CHECK(sobj->vt->get_Methods_(sobj, &mset) == S_OK && mset);
            /* Create key in 32-bit view via SWbemServices.ExecMethod */
            HKEY hk32 = NULL;
            CHECK(!RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"Software\\W1440StdRegView", 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_32KEY, NULL, &hk32, NULL));
            RegCloseKey(hk32);
            /* Helper: get InParameters spawned instance for method name */
            auto_method:;
            (void)0;
            if (mset) {
                DISPID id_item = 0; LPOLESTR nm_item = L"Item";
                CHECK(IDispatch_GetIDsOfNames(mset, &kNullGuid, &nm_item, 1, 0, &id_item) == S_OK);
                VARIANT arg; V_VT(&arg) = VT_BSTR; V_BSTR(&arg) = SysAllocString(L"SetStringValue");
                DISPPARAMS dp = { &arg, NULL, 1, 0 };
                VARIANT vm; VariantInit(&vm);
                CHECK(IDispatch_Invoke(mset, id_item, &kNullGuid, 0, DISPATCH_METHOD, &dp, &vm, NULL, NULL) == S_OK && V_VT(&vm) == VT_DISPATCH && V_DISPATCH(&vm));
                VariantClear(&arg);
                if (V_VT(&vm) == VT_DISPATCH && V_DISPATCH(&vm)) {
                    VARIANT vinp;
                    CHECK(disp_get_prop(V_DISPATCH(&vm), L"InParameters", &vinp) == S_OK && V_VT(&vinp) == VT_DISPATCH && V_DISPATCH(&vinp));
                    ISWbemObject_ *in_sig = NULL, *in_inst = NULL;
                    if (V_VT(&vinp) == VT_DISPATCH && V_DISPATCH(&vinp)) {
                        IDispatch_QueryInterface(V_DISPATCH(&vinp), &IID_ISWbemObject_, (void **)&in_sig);
                        if (in_sig) {
                            CHECK(in_sig->vt->SpawnInstance_(in_sig, 0, &in_inst) == S_OK && in_inst);
                            in_sig->vt->Release(in_sig);
                        }
                    }
                    VariantClear(&vinp);
                    if (in_inst) {
                        VARIANT pv;
                        V_VT(&pv) = VT_I4; V_I4(&pv) = (LONG)0x80000002u; disp_put_prop((IDispatch *)in_inst, L"hDefKey", &pv);
                        V_VT(&pv) = VT_BSTR; V_BSTR(&pv) = SysAllocString(L"Software\\W1440StdRegView"); disp_put_prop((IDispatch *)in_inst, L"sSubKeyName", &pv); VariantClear(&pv);
                        V_VT(&pv) = VT_BSTR; V_BSTR(&pv) = SysAllocString(L"disp_val"); disp_put_prop((IDispatch *)in_inst, L"sValueName", &pv); VariantClear(&pv);
                        V_VT(&pv) = VT_BSTR; V_BSTR(&pv) = SysAllocString(L"from_swbem_32"); disp_put_prop((IDispatch *)in_inst, L"sValue", &pv); VariantClear(&pv);

                        /* 1) Direct vtable SWbemServices::ExecMethod */
                        BSTR bm_set = SysAllocString(L"SetStringValue");
                        ISWbemObject_ *out1 = NULL;
                        HRESULT hr = ssvc->vt->ExecMethod(ssvc, bsp, bm_set, (IDispatch *)in_inst, 0, (IDispatch *)nvs, &out1);
                        CHECK(hr == S_OK && out1 != NULL, "SW-9 SWbemServices::ExecMethod hr=0x%08lx", (unsigned long)hr);
                        if (out1) {
                            VARIANT rv;
                            CHECK(disp_get_prop((IDispatch *)out1, L"ReturnValue", &rv) == S_OK && V_I4(&rv) == 0);
                            VariantClear(&rv);
                            out1->vt->Release(out1);
                        }
                        SysFreeString(bm_set);
                        in_inst->vt->Release(in_inst);
                    }
                    VariantClear(&vm);
                }

                /* 2) SWbemObject::ExecMethod_ (vtable + IDispatch) reading back the 32-bit value */
                V_VT(&arg) = VT_BSTR; V_BSTR(&arg) = SysAllocString(L"GetStringValue");
                VariantInit(&vm);
                CHECK(IDispatch_Invoke(mset, id_item, &kNullGuid, 0, DISPATCH_METHOD, &dp, &vm, NULL, NULL) == S_OK && V_VT(&vm) == VT_DISPATCH && V_DISPATCH(&vm));
                VariantClear(&arg);
                if (V_VT(&vm) == VT_DISPATCH && V_DISPATCH(&vm)) {
                    VARIANT vinp;
                    CHECK(disp_get_prop(V_DISPATCH(&vm), L"InParameters", &vinp) == S_OK && V_VT(&vinp) == VT_DISPATCH && V_DISPATCH(&vinp));
                    ISWbemObject_ *in_sig = NULL, *in_inst = NULL;
                    if (V_VT(&vinp) == VT_DISPATCH && V_DISPATCH(&vinp)) {
                        IDispatch_QueryInterface(V_DISPATCH(&vinp), &IID_ISWbemObject_, (void **)&in_sig);
                        if (in_sig) {
                            CHECK(in_sig->vt->SpawnInstance_(in_sig, 0, &in_inst) == S_OK && in_inst);
                            in_sig->vt->Release(in_sig);
                        }
                    }
                    VariantClear(&vinp);
                    if (in_inst) {
                        VARIANT pv;
                        V_VT(&pv) = VT_I4; V_I4(&pv) = (LONG)0x80000002u; disp_put_prop((IDispatch *)in_inst, L"hDefKey", &pv);
                        V_VT(&pv) = VT_BSTR; V_BSTR(&pv) = SysAllocString(L"Software\\W1440StdRegView"); disp_put_prop((IDispatch *)in_inst, L"sSubKeyName", &pv); VariantClear(&pv);
                        V_VT(&pv) = VT_BSTR; V_BSTR(&pv) = SysAllocString(L"disp_val"); disp_put_prop((IDispatch *)in_inst, L"sValueName", &pv); VariantClear(&pv);

                        BSTR bm_get = SysAllocString(L"GetStringValue");
                        ISWbemObject_ *out2 = NULL;
                        HRESULT hr = sobj->vt->ExecMethod_(sobj, bm_get, (IDispatch *)in_inst, 0, (IDispatch *)nvs, &out2);
                        CHECK(hr == S_OK && out2 != NULL, "SW-9 SWbemObject::ExecMethod_ hr=0x%08lx", (unsigned long)hr);
                        if (out2) {
                            VARIANT rv, sv;
                            CHECK(disp_get_prop((IDispatch *)out2, L"ReturnValue", &rv) == S_OK && V_I4(&rv) == 0);
                            CHECK(disp_get_prop((IDispatch *)out2, L"sValue", &sv) == S_OK && V_VT(&sv) == VT_BSTR && !wcscmp(V_BSTR(&sv), L"from_swbem_32"),
                                  "SW-9 sValue='%ls'", V_VT(&sv) == VT_BSTR ? V_BSTR(&sv) : L"(null)");
                            VariantClear(&rv); VariantClear(&sv);
                            out2->vt->Release(out2);
                        }

                        /* 3) IDispatch::Invoke on SWbemObject.ExecMethod_ */
                        DISPID id_em = 0; LPOLESTR nm_em = L"ExecMethod_";
                        CHECK(sobj->vt->GetIDsOfNames(sobj, &kNullGuid, &nm_em, 1, 0, &id_em) == S_OK);
                        VARIANT args_rev[4]; /* reverse order: nvs, flags, inParams, methodName */
                        V_VT(&args_rev[0]) = VT_DISPATCH; V_DISPATCH(&args_rev[0]) = (IDispatch *)nvs;
                        V_VT(&args_rev[1]) = VT_I4; V_I4(&args_rev[1]) = 0;
                        V_VT(&args_rev[2]) = VT_DISPATCH; V_DISPATCH(&args_rev[2]) = (IDispatch *)in_inst;
                        V_VT(&args_rev[3]) = VT_BSTR; V_BSTR(&args_rev[3]) = bm_get;
                        DISPPARAMS dpe = { args_rev, NULL, 4, 0 };
                        VARIANT vres; VariantInit(&vres);
                        hr = sobj->vt->Invoke(sobj, id_em, &kNullGuid, 0, DISPATCH_METHOD, &dpe, &vres, NULL, NULL);
                        CHECK(hr == S_OK && V_VT(&vres) == VT_DISPATCH && V_DISPATCH(&vres), "SW-9 Invoke(ExecMethod_) hr=0x%08lx", (unsigned long)hr);
                        if (V_VT(&vres) == VT_DISPATCH && V_DISPATCH(&vres)) {
                            VARIANT sv;
                            CHECK(disp_get_prop(V_DISPATCH(&vres), L"sValue", &sv) == S_OK && V_VT(&sv) == VT_BSTR && !wcscmp(V_BSTR(&sv), L"from_swbem_32"));
                            VariantClear(&sv);
                        }
                        VariantClear(&vres);
                        SysFreeString(bm_get);
                        in_inst->vt->Release(in_inst);
                    }
                    VariantClear(&vm);
                }
                IDispatch_Release(mset);
            }
            sobj->vt->Release(sobj);
        }
        SysFreeString(bsp);
        if (nvs) nvs->vt->Release(nvs);
        ssvc->vt->Release(ssvc);
    }
    if (sloc) sloc->vt->Release(sloc);

    RegDeleteTreeW(HKEY_CURRENT_USER, SUB);
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"Software\\W1440StdRegView", KEY_WOW64_32KEY, 0);
}

/* ============================================================================
 * 6. IV-6: VerInstallFileW version/type/lang mismatch, held+mismatch, szCurDir
 * ============================================================================ */
static BOOL make_ver_pe(const WCHAR *p, WORD major, DWORD ftype, WORD lang)
{
    WCHAR self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!CopyFileW(self, p, FALSE)) return FALSE;
    HANDLE u = BeginUpdateResourceW(p, TRUE);
    if (!u) return FALSE;
    if (major == 0) return EndUpdateResourceW(u, FALSE); /* stripped: no RT_VERSION */
    /* VS_VERSION_INFO (92 bytes header+VS_FIXEDFILEINFO) + VarFileInfo (68 bytes) = 160 bytes */
    WORD v[80];
    memset(v, 0, sizeof v);
    v[0] = sizeof v; v[1] = 52; v[2] = 0;
    memcpy(v + 3, L"VS_VERSION_INFO", 32);
    DWORD *f = (DWORD *)(v + 20);
    f[0] = 0xFEEF04BD; f[1] = 0x10000;
    f[2] = (DWORD)major << 16; f[3] = 0;
    f[4] = (DWORD)major << 16; f[5] = 0;
    f[8] = 0x00040004u; /* VOS_NT_WINDOWS32 */
    f[9] = ftype;       /* VFT_DLL (2) or VFT_APP (1) */
    f[10] = 0;
    /* Child VarFileInfo at WORD offset 46 (byte offset 92; header 6 + key 24 + pad 2 = 32 bytes) */
    WORD *vfi = v + 46;
    vfi[0] = 68; vfi[1] = 0; vfi[2] = 1;
    memcpy(vfi + 3, L"VarFileInfo", 24);
    /* Child Translation at WORD offset 62 (byte offset 124; header 6 + key 24 + pad 2 + value 4 = 36 bytes) */
    WORD *tr = v + 62;
    tr[0] = 36; tr[1] = 4; tr[2] = 0;
    memcpy(tr + 3, L"Translation", 24);
    tr[16] = lang; tr[17] = 0x04B0; /* Unicode codepage */
    return UpdateResourceW(u, (LPCWSTR)RT_VERSION, MAKEINTRESOURCEW(1), 0, v, sizeof v) && EndUpdateResourceW(u, FALSE);
}

static void test_iv6(void)
{
    WCHAR D[] = L"C:\\w1440iv6", CUR[] = L"C:\\w1440iv6\\cur";
    CreateDirectoryW(D, NULL);
    CreateDirectoryW(CUR, NULL);
    WCHAR src_nover[MAX_PATH], src_app[MAX_PATH], src_de[MAX_PATH], src_v3[MAX_PATH], dst[MAX_PATH], curf[MAX_PATH], tmp[MAX_PATH];
    swprintf(src_nover, MAX_PATH, L"%ls\\nover.dll", D);
    swprintf(src_app,   MAX_PATH, L"%ls\\app.dll", D);
    swprintf(src_de,    MAX_PATH, L"%ls\\de.dll", D);
    swprintf(src_v3,    MAX_PATH, L"%ls\\v3.dll", D);
    swprintf(dst,       MAX_PATH, L"%ls\\dst.dll", D);
    swprintf(curf,      MAX_PATH, L"%ls\\dst.dll", CUR);

    CHECK(make_ver_pe(src_nover, 0, 0, 0));
    CHECK(make_ver_pe(src_app, 3, VFT_APP, 0x0409));
    CHECK(make_ver_pe(src_de,  3, VFT_DLL, 0x0407));
    CHECK(make_ver_pe(src_v3,  3, VFT_DLL, 0x0409));

    WCHAR f_nover[] = L"nover.dll", f_app[] = L"app.dll", f_de[] = L"de.dll", f_v3[] = L"v3.dll", f_dst[] = L"dst.dll";
    /* (a) Unversioned src over versioned dst with flags=0 and VIFF_DONTDELETEOLD -> 7 (TEMPFILE|MISMATCH|SRCOLD) */
    for (int f = 0; f < 2; f++) {
        CHECK(make_ver_pe(dst, 2, VFT_DLL, 0x0409));
        UINT len = MAX_PATH; tmp[0] = 0;
        DWORD r = VerInstallFileW(f ? VIFF_DONTDELETEOLD : 0, f_nover, f_dst, D, D, D, tmp, &len);
        CHECK(r == (VIF_TEMPFILE | VIF_MISMATCH | VIF_SRCOLD), "IV-6 unversioned f=%d r=0x%lx", f, (unsigned long)r);
        if (tmp[0]) { WCHAR tp[MAX_PATH]; swprintf(tp, MAX_PATH, L"%ls\\%ls", D, tmp); DeleteFileW(tp); }
        DeleteFileW(dst);
    }

    /* (b) Different dwFileType (VFT_APP over VFT_DLL) -> VIF_TEMPFILE | VIF_MISMATCH | VIF_DIFFTYPE (0x23) */
    CHECK(make_ver_pe(dst, 2, VFT_DLL, 0x0409));
    UINT len = MAX_PATH; tmp[0] = 0;
    DWORD r = VerInstallFileW(0, f_app, f_dst, D, D, D, tmp, &len);
    CHECK(r == (VIF_TEMPFILE | VIF_MISMATCH | VIF_DIFFTYPE), "IV-6 difftype r=0x%lx", (unsigned long)r);
    if (tmp[0]) { WCHAR tp[MAX_PATH]; swprintf(tp, MAX_PATH, L"%ls\\%ls", D, tmp); DeleteFileW(tp); }

    /* (c) Held dst + different dwFileType -> adds VIF_FILEINUSE (0xA3) */
    HANDLE hh = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hh != INVALID_HANDLE_VALUE);
    len = MAX_PATH; tmp[0] = 0;
    r = VerInstallFileW(0, f_app, f_dst, D, D, D, tmp, &len);
    CloseHandle(hh);
    CHECK(r == (VIF_TEMPFILE | VIF_MISMATCH | VIF_DIFFTYPE | VIF_FILEINUSE), "IV-6 held+difftype r=0x%lx", (unsigned long)r);
    if (tmp[0]) { WCHAR tp[MAX_PATH]; swprintf(tp, MAX_PATH, L"%ls\\%ls", D, tmp); DeleteFileW(tp); }

    /* (d) Different language (0x0407 over 0x0409) -> VIF_TEMPFILE | VIF_MISMATCH | VIF_DIFFLANG (0x0B) */
    len = MAX_PATH; tmp[0] = 0;
    r = VerInstallFileW(0, f_de, f_dst, D, D, D, tmp, &len);
    CHECK(r == (VIF_TEMPFILE | VIF_MISMATCH | VIF_DIFFLANG), "IV-6 difflang r=0x%lx", (unsigned long)r);
    if (tmp[0]) { WCHAR tp[MAX_PATH]; swprintf(tp, MAX_PATH, L"%ls\\%ls", D, tmp); DeleteFileW(tp); }

    /* (e) szCurDir != szDestDir: VIFF_DONTDELETEOLD keeps old copy in szCurDir; flags=0 deletes it */
    CHECK(CopyFileW(dst, curf, FALSE));
    len = MAX_PATH; tmp[0] = 0;
    r = VerInstallFileW(VIFF_DONTDELETEOLD, f_v3, f_dst, D, D, CUR, tmp, &len);
    CHECK(r == 0 && GetFileAttributesW(curf) != INVALID_FILE_ATTRIBUTES, "IV-6 DONTDELETEOLD r=0x%lx", (unsigned long)r);
    CHECK(make_ver_pe(dst, 2, VFT_DLL, 0x0409));
    len = MAX_PATH; tmp[0] = 0;
    r = VerInstallFileW(0, f_v3, f_dst, D, D, CUR, tmp, &len);
    CHECK(r == 0 && GetFileAttributesW(curf) == INVALID_FILE_ATTRIBUTES, "IV-6 delete szCurDir r=0x%lx", (unsigned long)r);

    DeleteFileW(dst); DeleteFileW(src_nover); DeleteFileW(src_app); DeleteFileW(src_de); DeleteFileW(src_v3);
}

/* ============================================================================
 * 7. TMR-6 & UNF-7: wevtapi ISO-8601 + WMI InstallDate (>2038) & LocalDateTime
 * ============================================================================ */
static void test_y2038(const char *pfx)
{
    /* (a) wevtapi: write an event via ReportEventW, patch TimeGenerated to 0x90000000 (2046-07-23T01:58:24.0000000Z), query via EvtQuery */
    HANDLE hsrc = RegisterEventSourceW(NULL, L"W1440Y2038");
    CHECK(hsrc != NULL, "RegisterEventSourceW err=%lu", GLE);
    if (hsrc) {
        CHECK(ReportEventW(hsrc, EVENTLOG_INFORMATION_TYPE, 0, 42, NULL, 0, 0, NULL, NULL), "ReportEventW err=%lu", GLE);
        DeregisterEventSource(hsrc);
    }
    CHECK(pfx && pfx[0], "prefix arg missing");
    if (pfx && pfx[0]) {
        char evt_path[MAX_PATH + 64];
        snprintf(evt_path, sizeof evt_path, "Z:%s\\eventlog\\Application.evt", pfx);
        for (char *q = evt_path; *q; q++) if (*q == '/') *q = '\\';
        HANDLE hf = CreateFileA(evt_path, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open %s err=%lu", evt_path, GLE);
        if (hf != INVALID_HANDLE_VALUE) {
            uint32_t ts = 0x90000000u; /* 2415919104 = 2046-07-23 00:38:24 UTC */
            DWORD wr = 0;
            SetFilePointer(hf, 48 + 12, NULL, FILE_BEGIN);
            CHECK(WriteFile(hf, &ts, 4, &wr, NULL) && wr == 4);
            CloseHandle(hf);
        }
    }

    HMODULE hw = LoadLibraryA("wevtapi.dll");
    CHECK(hw != NULL, "load wevtapi err=%lu", GLE);
    if (hw) {
        typedef HANDLE (WINAPI *eq_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
        typedef BOOL (WINAPI *en_t)(HANDLE, DWORD, HANDLE *, DWORD, DWORD, DWORD *);
        typedef BOOL (WINAPI *er_t)(HANDLE, HANDLE, DWORD, DWORD, void *, DWORD *, DWORD *);
        typedef BOOL (WINAPI *ec_t)(HANDLE);
        eq_t pQ = (eq_t)(void *)GetProcAddress(hw, "EvtQuery");
        en_t pN = (en_t)(void *)GetProcAddress(hw, "EvtNext");
        er_t pR = (er_t)(void *)GetProcAddress(hw, "EvtRender");
        ec_t pC = (ec_t)(void *)GetProcAddress(hw, "EvtClose");
        HANDLE hq = pQ ? pQ(NULL, L"Application", NULL, 1 /* EvtQueryChannelPath */) : NULL;
        CHECK(hq != NULL, "EvtQuery err=%lu", GLE);
        if (hq) {
            HANDLE hev = NULL; DWORD got = 0;
            CHECK(pN(hq, 1, &hev, 5000, 0, &got) && got == 1 && hev, "EvtNext err=%lu", GLE);
            if (hev) {
                WCHAR xml[2048] = L""; DWORD used = 0, pcnt = 0;
                CHECK(pR(NULL, hev, 1 /* EvtRenderEventXml */, sizeof xml, xml, &used, &pcnt), "EvtRender err=%lu", GLE);
                CHECK(wcsstr(xml, L"SystemTime='2046-07-23T00:38:24.0000000Z'") != NULL,
                      "TMR-6 wevtapi XML='%ls'", xml);
                pC(hev);
            }
            pC(hq);
        }
        FreeLibrary(hw);
    }

    /* (b) WMI Win32_OperatingSystem.InstallDate (>2038), LocalDateTime, CurrentTimeZone & Win32_LocalTime with SetTimeZoneInformation */
    HKEY hk = NULL;
    DWORD orig_id = 0, had_id = 0, sz = sizeof orig_id;
    CHECK(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &hk));
    if (hk) {
        had_id = !RegQueryValueExW(hk, L"InstallDate", NULL, NULL, (BYTE *)&orig_id, &sz);
        DWORD y2046 = 0x90000000u;
        CHECK(!RegSetValueExW(hk, L"InstallDate", 0, REG_DWORD, (const BYTE *)&y2046, 4));
    }

    TIME_ZONE_INFORMATION orig_tzi = { 0 }, custom_tzi = { 0 };
    DWORD had_tzi = GetTimeZoneInformation(&orig_tzi);
    custom_tzi.Bias = 330; /* UTC-05:30 -> -330 minutes east */
    wcscpy(custom_tzi.StandardName, L"W1440TestZone");
    CHECK(SetTimeZoneInformation(&custom_tzi), "SetTimeZoneInformation err=%lu", GLE);

    IWbemServices *svc = connect_wmi(L"root\\cimv2");
    if (svc) {
        IEnumWbemClassObject *en = NULL;
        BSTR bwql = SysAllocString(L"WQL"), bq = SysAllocString(L"SELECT InstallDate, LocalDateTime, CurrentTimeZone FROM Win32_OperatingSystem");
        CHECK(IWbemServices_ExecQuery(svc, bwql, bq, WBEM_FLAG_FORWARD_ONLY, NULL, &en) == S_OK && en);
        if (en) {
            IWbemClassObject *obj = NULL; ULONG got = 0;
            CHECK(IEnumWbemClassObject_Next(en, 5000, 1, &obj, &got) == S_OK && got == 1 && obj);
            if (obj) {
                VARIANT v; VariantInit(&v);
                CHECK(IWbemClassObject_Get(obj, L"InstallDate", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR);
                CHECK(V_VT(&v) == VT_BSTR && !wcscmp(V_BSTR(&v), L"20460723003824.000000+000"),
                      "TMR-6 WMI InstallDate='%ls'", V_VT(&v) == VT_BSTR ? V_BSTR(&v) : L"(null)");
                VariantClear(&v);
                CHECK(IWbemClassObject_Get(obj, L"LocalDateTime", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_BSTR && wcslen(V_BSTR(&v)) == 25,
                      "UNF-7 LocalDateTime='%ls'", V_VT(&v) == VT_BSTR ? V_BSTR(&v) : L"(null)");
                if (V_VT(&v) == VT_BSTR && wcslen(V_BSTR(&v)) == 25) {
                    CHECK(!wcscmp(V_BSTR(&v) + 21, L"-330"), "UNF-7 LocalDateTime suffix='%ls' want -330", V_BSTR(&v) + 21);
                }
                VariantClear(&v);
                CHECK(IWbemClassObject_Get(obj, L"CurrentTimeZone", 0, &v, NULL, NULL) == S_OK && V_I2(&v) == -330,
                      "UNF-7 CurrentTimeZone=%d want -330", (int)V_I2(&v));
                VariantClear(&v);
                IWbemClassObject_Release(obj);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(bq);

        /* Review #5: Win32_LocalTime must reflect SetTimeZoneInformation override too */
        SYSTEMTIME utc = { 0 };
        GetSystemTime(&utc);
        int want_min = (utc.wHour * 60 + utc.wMinute + 1440 - 330) % 1440;
        en = NULL;
        bq = SysAllocString(L"SELECT Hour, Minute, DayOfWeek FROM Win32_LocalTime");
        CHECK(IWbemServices_ExecQuery(svc, bwql, bq, WBEM_FLAG_FORWARD_ONLY, NULL, &en) == S_OK && en);
        if (en) {
            IWbemClassObject *obj = NULL; ULONG got = 0;
            CHECK(IEnumWbemClassObject_Next(en, 5000, 1, &obj, &got) == S_OK && got == 1 && obj);
            if (obj) {
                VARIANT vh, vm, vdw; VariantInit(&vh); VariantInit(&vm); VariantInit(&vdw);
                CHECK(IWbemClassObject_Get(obj, L"Hour", 0, &vh, NULL, NULL) == S_OK);
                CHECK(IWbemClassObject_Get(obj, L"Minute", 0, &vm, NULL, NULL) == S_OK);
                CHECK(IWbemClassObject_Get(obj, L"DayOfWeek", 0, &vdw, NULL, NULL) == S_OK && V_I4(&vdw) >= 0 && V_I4(&vdw) <= 6);
                int got_min = (int)V_I4(&vh) * 60 + (int)V_I4(&vm);
                int diff = (got_min - want_min + 1440) % 1440;
                if (diff > 720) diff = 1440 - diff;
                CHECK(diff <= 1, "UNF-7 Win32_LocalTime %02ld:%02ld vs want %02d:%02d",
                      (long)V_I4(&vh), (long)V_I4(&vm), want_min / 60, want_min % 60);
                VariantClear(&vh); VariantClear(&vm); VariantClear(&vdw);
                IWbemClassObject_Release(obj);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(bwql); SysFreeString(bq);
        IWbemServices_Release(svc);
    }

    if (had_tzi != TIME_ZONE_ID_INVALID) SetTimeZoneInformation(&orig_tzi);

    if (hk) {
        if (had_id) RegSetValueExW(hk, L"InstallDate", 0, REG_DWORD, (const BYTE *)&orig_id, 4);
        else RegDeleteValueW(hk, L"InstallDate");
        RegCloseKey(hk);
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *part = argc > 1 ? argv[1] : "all";
    if (!strcmp(part, "ind1_child")) {
        MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
        MsiSetExternalUIA(ind1_stop_cb, INSTALLLOGMODE_ACTIONSTART, NULL);
        MsiInstallProductA("C:\\w1440ind1_src\\ind1.msi", "TARGETDIR=\"C:\\w1440ind1\" REINSTALLMODE=amus");
        return 3;
    }
    if (!strcmp(part, "ind1_rep_child")) {
        MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
        MsiSetExternalUIA(ind1_stop_cb, INSTALLLOGMODE_ACTIONSTART, NULL);
        MsiInstallProductA("C:\\w1440ind1_src\\upg.msi", "TARGETDIR=\"C:\\w1440ind1\"");
        return 3;
    }
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (!strcmp(part, "msi") || !strcmp(part, "all")) {
        test_dl4();
        test_ind1();
        test_h7s6();
    }
    if (!strcmp(part, "setup_wmi_ver") || !strcmp(part, "all")) {
        test_sw1_swr8();
        test_wmi_reg_disp();
        test_iv6();
        test_y2038(argc > 2 ? argv[2] : NULL);
    }
    CoUninitialize();
    if (!g_fail) printf("TEST_INSTALLERS_WMI_1440 %s OK\n", part);
    return g_fail != 0;
}
