/* Wave 1304: Win11 26100 MSI conformance regression tests.
 * Covers:
 *   1. _StringPool commit layout (bootstrap slots, temporary-row holes, empty-DB trim)
 *   2. Package open validation (#<hdb> summary props, missing file, "" memory-only #_FolderCache),
 *      system properties, lazy SourceDir, MsiSetProperty(""), MsiGetProductProperty DB-only,
 *      MsiGetFeatureInfo (FAVORLOCAL, *len=0, ""), MsiSetTargetPath trimming, compressed SOURCEDIR,
 *      unknown MsiDoAction -> ERROR_FUNCTION_NOT_CALLED
 *   3. Pre-CostFinalize INSTALLSTATE_ADVERTISED + $Component + unknown &/!/$/? conditions +
 *      empty ComponentId INSTALLSTATE_UNKNOWN behavior
 *   4. WriteRegistryValues/RemoveRegistryValues (REG_MULTI_SZ merge/replace/empty/partial-remove, +),
 *      WriteEnvironmentStrings/RemoveEnvironmentStrings (*, [~] adjacency, semicolons, -),
 *      RegisterProduct/PublishFeatures (Base85 Darwin descriptor)/PublishProduct/EstimatedSize/AllPatches,
 *      RegisterClassInfo/RegisterProgIdInfo (no ProgId_Default guard)/RegisterExtensionInfo/RegisterMIMEInfo/
 *      PublishComponents, and lowercase squashed ProductCode preservation
 *   5. MsiGetProductInfo (buf untouched on ERROR_MORE_DATA), MsiGetProductInfoExA (buf && !len, *2 size),
 *      MsiQueryFeatureState("") -> INSTALLSTATE_UNKNOWN + GLE 0, MsiOpenProduct empty InstallProperties
 */
#define _WIN32_WINNT 0x0A00
#define _WIN32_MSI 500
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <msi.h>
#include <msiquery.h>

static int fails = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s\n", __LINE__, #c); \
        fails++; \
    } \
} while (0)

#define CHECKR(e, v) do { \
    UINT r_ = (UINT)(e); \
    if (r_ != (UINT)(v)) { \
        printf("FAIL line %d: %s = %u, expected %u\n", __LINE__, #e, r_, (UINT)(v)); \
        fails++; \
    } \
} while (0)

static char g_dir[MAX_PATH];

static void exec_sql(MSIHANDLE db, const char *sql)
{
    MSIHANDLE v = 0;
    CHECKR(MsiDatabaseOpenViewA(db, sql, &v), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(v, 0), ERROR_SUCCESS);
    MsiCloseHandle(v);
}

static void set_min_suminfo(MSIHANDLE db, const char *rev, int page, int wordcount)
{
    MSIHANDLE si = 0;
    CHECKR(MsiGetSummaryInformationA(db, NULL, 10, &si), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_TITLE, VT_LPSTR, 0, NULL, "Wave1304"), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_SUBJECT, VT_LPSTR, 0, NULL, "Wave1304"), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_AUTHOR, VT_LPSTR, 0, NULL, "Titania"), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_TEMPLATE, VT_LPSTR, 0, NULL, ";1033"), ERROR_SUCCESS);
    if (rev)
        CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_REVNUMBER, VT_LPSTR, 0, NULL, rev), ERROR_SUCCESS);
    if (page >= 0)
        CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_PAGECOUNT, VT_I4, page, NULL, NULL), ERROR_SUCCESS);
    if (wordcount >= 0)
        CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_WORDCOUNT, VT_I4, wordcount, NULL, NULL), ERROR_SUCCESS);
    CHECKR(MsiSummaryInfoPersist(si), ERROR_SUCCESS);
    MsiCloseHandle(si);
}

static char msi_mime2ch(unsigned v)
{
    if (v < 10) return (char)('0' + v);
    if (v < 36) return (char)('A' + v - 10);
    if (v < 62) return (char)('a' + v - 36);
    if (v == 62) return '.';
    return '_';
}

static void decode_msi_name(const WCHAR *in, char *out, size_t cap)
{
    size_t k = 0;
    for (const WCHAR *p = in; *p && k + 2 < cap; p++) {
        WCHAR ch = *p;
        if (ch == 0x4840) continue;
        if (ch >= 0x4800 && ch < 0x4840) {
            out[k++] = msi_mime2ch((unsigned)(ch - 0x4800));
        } else if (ch >= 0x3800 && ch < 0x4800) {
            unsigned v = (unsigned)(ch - 0x3800);
            out[k++] = msi_mime2ch(v & 0x3F);
            out[k++] = msi_mime2ch((v >> 6) & 0x3F);
        } else if (ch < 0x80) {
            out[k++] = (char)ch;
        }
    }
    out[k] = '\0';
}

/* Read _StringPool raw bytes from an MSI compound file via IStorage. */
static DWORD read_stringpool_bytes(const char *path, BYTE *buf, DWORD cap)
{
    WCHAR wpath[MAX_PATH];
    IStorage *stg = NULL;
    IStream *stm = NULL;
    STATSTG st;
    ULONG got = 0;
    MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, MAX_PATH);
    if (FAILED(StgOpenStorage(wpath, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg)))
        return 0;
    IEnumSTATSTG *en = NULL;
    if (SUCCEEDED(IStorage_EnumElements(stg, 0, NULL, 0, &en))) {
        while (IEnumSTATSTG_Next(en, 1, &st, NULL) == S_OK) {
            char dec[128] = "";
            if (st.type == STGTY_STREAM && st.pwcsName && st.pwcsName[0] == 0x4840) {
                decode_msi_name(st.pwcsName, dec, sizeof(dec));
                if (strcmp(dec, "_StringPool") == 0 &&
                    SUCCEEDED(IStorage_OpenStream(stg, st.pwcsName, NULL,
                                                  STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm))) {
                    DWORD to_read = (DWORD)st.cbSize.QuadPart;
                    if (to_read > cap) to_read = cap;
                    IStream_Read(stm, buf, to_read, &got);
                    IStream_Release(stm);
                }
            }
            CoTaskMemFree(st.pwcsName);
            if (got) break;
        }
        IEnumSTATSTG_Release(en);
    }
    IStorage_Release(stg);
    return got;
}

static void test_stringpool_commit(void)
{
    char p1[MAX_PATH], p2[MAX_PATH];
    MSIHANDLE db = 0, view = 0, rec = 0;
    BYTE pool[256];
    DWORD n;

    snprintf(p1, sizeof(p1), "%s\\sp_empty.msi", g_dir);
    DeleteFileA(p1);
    CHECKR(MsiOpenDatabaseA(p1, MSIDBOPEN_CREATE, &db), ERROR_SUCCESS);
    CHECKR(MsiDatabaseCommit(db), ERROR_SUCCESS);
    MsiCloseHandle(db);

    n = read_stringpool_bytes(p1, pool, sizeof(pool));
    CHECK(n == 4);

    snprintf(p2, sizeof(p2), "%s\\sp_temp.msi", g_dir);
    DeleteFileA(p2);
    CHECKR(MsiOpenDatabaseA(p2, MSIDBOPEN_CREATE, &db), ERROR_SUCCESS);
    exec_sql(db, "CREATE TABLE `T` (`K` CHAR(32) NOT NULL, `V` CHAR(32) PRIMARY KEY `K`)");
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT * FROM `T`", &view), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(view, 0), ERROR_SUCCESS);

    rec = MsiCreateRecord(2);
    MsiRecordSetStringA(rec, 1, "k1");
    MsiRecordSetStringA(rec, 2, "persist1");
    CHECKR(MsiViewModify(view, MSIMODIFY_INSERT, rec), ERROR_SUCCESS);
    MsiCloseHandle(rec);

    rec = MsiCreateRecord(2);
    MsiRecordSetStringA(rec, 1, "k2");
    MsiRecordSetStringA(rec, 2, "temp_val");
    CHECKR(MsiViewModify(view, MSIMODIFY_INSERT_TEMPORARY, rec), ERROR_SUCCESS);
    MsiCloseHandle(rec);

    rec = MsiCreateRecord(2);
    MsiRecordSetStringA(rec, 1, "k3");
    MsiRecordSetStringA(rec, 2, "after_temp");
    CHECKR(MsiViewModify(view, MSIMODIFY_INSERT, rec), ERROR_SUCCESS);
    MsiCloseHandle(rec);

    MsiCloseHandle(view);
    CHECKR(MsiDatabaseCommit(db), ERROR_SUCCESS);
    MsiCloseHandle(db);

    /* Reopen and verify only row k1 persisted (stop persisting at first temporary row). */
    CHECKR(MsiOpenDatabaseA(p2, MSIDBOPEN_READONLY, &db), ERROR_SUCCESS);
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT `K` FROM `T`", &view), ERROR_SUCCESS);
    CHECKR(MsiViewExecute(view, 0), ERROR_SUCCESS);
    CHECKR(MsiViewFetch(view, &rec), ERROR_SUCCESS);
    {
        char buf[32] = "";
        DWORD sz = sizeof(buf);
        CHECKR(MsiRecordGetStringA(rec, 1, buf, &sz), ERROR_SUCCESS);
        CHECK(strcmp(buf, "k1") == 0);
    }
    MsiCloseHandle(rec);
    CHECKR(MsiViewFetch(view, &rec), ERROR_NO_MORE_ITEMS);
    MsiCloseHandle(view);
    MsiCloseHandle(db);

    /* Verify _StringPool kept bootstrap slots 1..4 (at least 5 entries => >= 20 bytes)
     * and zeroed unreferenced slots rather than compacting them away. */
    n = read_stringpool_bytes(p2, pool, sizeof(pool));
    CHECK(n >= 24);
    if (n >= 20) {
        /* Slot 1..4 are bootstrap zero-ref slots in a fresh DB with user tables. */
        const WORD *w = (const WORD *)pool;
        /* Header: codepage + 0 (2 WORDs); slot 1 at w[2], w[3]. */
        CHECK(w[2] == 0 && w[3] == 0);
    }
}

static void test_package_open_and_props(void)
{
    char p[MAX_PATH], handle_str[32], buf[512];
    MSIHANDLE db = 0, pkg = 0, view = 0;
    DWORD sz, attrs;

    /* Nonexistent file -> ERROR_FILE_NOT_FOUND */
    snprintf(p, sizeof(p), "%s\\does_not_exist_1304.msi", g_dir);
    CHECKR(MsiOpenPackageA(p, &pkg), ERROR_FILE_NOT_FOUND);

    /* Empty string -> memory-only package with #_FolderCache, no _Streams, commit succeeds */
    CHECKR(MsiOpenPackageA("", &pkg), ERROR_SUCCESS);
    db = MsiGetActiveDatabase(pkg);
    CHECK(db != 0);
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT * FROM `#_FolderCache`", &view), ERROR_SUCCESS);
    MsiCloseHandle(view);
    CHECK(MsiDatabaseOpenViewA(db, "SELECT * FROM `_Streams`", &view) != ERROR_SUCCESS);
    CHECKR(MsiDatabaseCommit(db), ERROR_SUCCESS);
    MsiCloseHandle(db);
    MsiCloseHandle(pkg);

    /* #<hdb> missing PID_REVNUMBER / PID_PAGECOUNT -> ERROR_INSTALL_PACKAGE_INVALID */
    snprintf(p, sizeof(p), "%s\\pkg_props.msi", g_dir);
    DeleteFileA(p);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db), ERROR_SUCCESS);
    exec_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL PRIMARY KEY `Property`)");
    exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{13040001-0000-4000-8000-000000001304}')");
    exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Wave1304Pkg')");
    exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    exec_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    exec_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    exec_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('SUBDIR', 'TARGETDIR', 'sub')");
    exec_sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
    exec_sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('MainFeat', 'MainTitle', 'MainDesc', 1, 1, 'TARGETDIR', 0)");
    exec_sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
    exec_sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('C1', '{13040002-0000-4000-8000-000000001304}', 'SUBDIR', 0)");
    exec_sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('CNoGuid', '', 'SUBDIR', 0)");
    exec_sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
    exec_sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('MainFeat', 'C1')");
    exec_sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('MainFeat', 'CNoGuid')");

    /* Missing PID_REVNUMBER -> invalid */
    set_min_suminfo(db, NULL, 200, 2);
    snprintf(handle_str, sizeof(handle_str), "#%u", (unsigned)db);
    CHECKR(MsiOpenPackageA(handle_str, &pkg), ERROR_INSTALL_PACKAGE_INVALID);

    /* Set PID_REVNUMBER + PID_PAGECOUNT + compressed PID_WORDCOUNT=2 */
    set_min_suminfo(db, "{13040099-0000-4000-8000-000000001304}", 200, 2);
    CHECKR(MsiDatabaseCommit(db), ERROR_SUCCESS);
    CHECKR(MsiOpenPackageA(handle_str, &pkg), ERROR_SUCCESS);

    /* System properties populated & SourceDir NOT pre-populated at open */
    sz = sizeof(buf); buf[0] = 0;
    CHECKR(MsiGetPropertyA(pkg, "VersionNT", buf, &sz), ERROR_SUCCESS);
    CHECK(atoi(buf) >= 600);
    sz = sizeof(buf); buf[0] = 0;
    CHECKR(MsiGetPropertyA(pkg, "WindowsBuild", buf, &sz), ERROR_SUCCESS);
    CHECK(atoi(buf) >= 9200);
    sz = sizeof(buf); buf[0] = 0;
    CHECKR(MsiGetPropertyA(pkg, "ScreenX", buf, &sz), ERROR_SUCCESS);
    CHECK(atoi(buf) > 0);
    sz = sizeof(buf); buf[0] = 0;
    CHECKR(MsiGetPropertyA(pkg, "DATABASE", buf, &sz), ERROR_SUCCESS);
    CHECK(strstr(buf, "pkg_props.msi") != NULL);
    sz = sizeof(buf); buf[0] = 0;
    CHECKR(MsiGetPropertyA(pkg, "SourceDir", buf, &sz), ERROR_SUCCESS);
    CHECK(buf[0] == '\0');
    sz = sizeof(buf); buf[0] = 0;
    CHECKR(MsiGetPropertyA(pkg, "SOURCEDIR", buf, &sz), ERROR_SUCCESS);
    CHECK(buf[0] == '\0');

    /* MsiSetProperty("") */
    CHECKR(MsiSetPropertyA(pkg, "", NULL), ERROR_SUCCESS);
    CHECKR(MsiSetPropertyA(pkg, "", ""), ERROR_SUCCESS);
    CHECKR(MsiSetPropertyA(pkg, "", "nonempty"), ERROR_FUNCTION_FAILED);

    /* MsiGetProductProperty reads DB Property table, not runtime override */
    CHECKR(MsiSetPropertyA(pkg, "ProductName", "OverriddenRuntime"), ERROR_SUCCESS);
    sz = sizeof(buf); buf[0] = 0;
    CHECKR(MsiGetProductPropertyA(pkg, "ProductName", buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "Wave1304Pkg") == 0);

    /* MsiDoAction unknown action -> ERROR_FUNCTION_NOT_CALLED */
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    CHECKR(MsiDoActionA(pkg, "NoSuchAction1304"), ERROR_FUNCTION_NOT_CALLED);

    /* Pre-CostFinalize: verify UNC MsiSetTargetPath preserves leading \\ & trims component spaces */
    CHECKR(MsiDoActionA(pkg, "CostInitialize"), ERROR_SUCCESS);
    CHECKR(MsiSetTargetPathA(pkg, "SUBDIR", "\\\\srv1304\\share1304\\  sub1304  "), ERROR_SUCCESS);
    sz = sizeof(buf); buf[0] = 0;
    CHECKR(MsiGetPropertyA(pkg, "SUBDIR", buf, &sz), ERROR_SUCCESS);
    CHECK(_stricmp(buf, "\\\\srv1304\\share1304\\sub1304\\") == 0);
    CHECKR(MsiSetTargetPathA(pkg, "SUBDIR", g_dir), ERROR_SUCCESS);

    /* Pre-CostFinalize MsiSetFeatureState(ADVERTISED) + CostFinalize + $C1 condition */
    CHECKR(MsiSetFeatureStateA(pkg, "MainFeat", INSTALLSTATE_ADVERTISED), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "CostFinalize"), ERROR_SUCCESS);
    {
        INSTALLSTATE inst = INSTALLSTATE_UNKNOWN, act = INSTALLSTATE_UNKNOWN;
        CHECKR(MsiGetFeatureStateA(pkg, "MainFeat", &inst, &act), ERROR_SUCCESS);
        CHECK(act == INSTALLSTATE_ADVERTISED);
        CHECKR(MsiGetComponentStateA(pkg, "C1", &inst, &act), ERROR_SUCCESS);
        CHECK(act == INSTALLSTATE_ADVERTISED);
        CHECK(MsiEvaluateConditionA(pkg, "$C1=1") == MSICONDITION_TRUE);

        /* Unknown &/!/$/? evaluate to empty string, not -1 */
        CHECK(MsiEvaluateConditionA(pkg, "&NoSuchFeat=\"\"") == MSICONDITION_TRUE);
        CHECK(MsiEvaluateConditionA(pkg, "&NoSuchFeat=-1") == MSICONDITION_FALSE);
        CHECK(MsiEvaluateConditionA(pkg, "!NoSuchFeat=\"\"") == MSICONDITION_TRUE);
        CHECK(MsiEvaluateConditionA(pkg, "$NoSuchComp=\"\"") == MSICONDITION_TRUE);
        CHECK(MsiEvaluateConditionA(pkg, "?NoSuchComp=\"\"") == MSICONDITION_TRUE);

        /* Empty ComponentId stays INSTALLSTATE_UNKNOWN on INSTALLSTATE_ABSENT */
        CHECKR(MsiGetComponentStateA(pkg, "CNoGuid", &inst, &act), ERROR_SUCCESS);
        CHECK(inst == INSTALLSTATE_UNKNOWN);
        CHECKR(MsiSetComponentStateA(pkg, "CNoGuid", INSTALLSTATE_ABSENT), ERROR_SUCCESS);
        CHECKR(MsiGetComponentStateA(pkg, "CNoGuid", &inst, &act), ERROR_SUCCESS);
        CHECK(act == INSTALLSTATE_UNKNOWN);
    }

    /* MsiGetFeatureInfo: empty -> E_UNKNOWN_FEATURE, *len=0 -> ERROR_MORE_DATA, FAVORLOCAL=1 */
    attrs = 0; sz = 0;
    CHECKR(MsiGetFeatureInfoA(pkg, "", &attrs, buf, &sz, NULL, NULL), ERROR_UNKNOWN_FEATURE);
    sz = 0;
    CHECKR(MsiGetFeatureInfoA(pkg, "MainFeat", &attrs, buf, &sz, NULL, NULL), ERROR_MORE_DATA);
    CHECK(attrs == INSTALLFEATUREATTRIBUTE_FAVORLOCAL);
    CHECK(sz == strlen("MainTitle"));
    sz = sizeof(buf);
    CHECKR(MsiGetFeatureInfoA(pkg, "MainFeat", &attrs, buf, &sz, NULL, NULL), ERROR_SUCCESS);
    CHECK(strcmp(buf, "MainTitle") == 0);

    /* MsiSetTargetPath trims spaces in path components */
    {
        char dirty[MAX_PATH], expect[MAX_PATH];
        snprintf(dirty, sizeof(dirty), "%s\\  trim_dir  ", g_dir);
        snprintf(expect, sizeof(expect), "%s\\trim_dir\\", g_dir);
        CHECKR(MsiSetTargetPathA(pkg, "SUBDIR", dirty), ERROR_SUCCESS);
        sz = sizeof(buf);
        CHECKR(MsiGetTargetPathA(pkg, "SUBDIR", buf, &sz), ERROR_SUCCESS);
        CHECK(_stricmp(buf, expect) == 0);
    }

    /* Compressed package MsiGetSourcePath collapses SUBDIR to SourceDir and supports SOURCEDIR */
    CHECKR(MsiDoActionA(pkg, "ResolveSource"), ERROR_SUCCESS);
    {
        char s_root[MAX_PATH] = "", s_sub[MAX_PATH] = "", s_alias[MAX_PATH] = "";
        sz = sizeof(s_root);
        CHECKR(MsiGetSourcePathA(pkg, "TARGETDIR", s_root, &sz), ERROR_SUCCESS);
        sz = sizeof(s_sub);
        CHECKR(MsiGetSourcePathA(pkg, "SUBDIR", s_sub, &sz), ERROR_SUCCESS);
        sz = sizeof(s_alias);
        CHECKR(MsiGetSourcePathA(pkg, "SOURCEDIR", s_alias, &sz), ERROR_SUCCESS);
        CHECK(_stricmp(s_root, s_sub) == 0);
        CHECK(_stricmp(s_root, s_alias) == 0);
    }

    MsiCloseHandle(pkg);
    MsiCloseHandle(db);
}

static void reg_del_tree(HKEY root, const char *sub)
{
    RegDeleteTreeA(root, sub);
}

static void test_actions_and_product_info(void)
{
    /* Use a lowercase ProductCode to verify squashed-GUID case preservation! */
    const char *pc_lower = "{1304abcd-1234-4567-89ab-cdef01234567}";
    const char *pc_sq_lower = "dcba40314321765498bafeed32107654"; /* wait: verify exact squash below */
    const char *ug = "{1304eeee-1111-4222-8333-444455556666}";
    /* Known Win11 Base85 test vector: {DF2CBABC-3BCC-47E5-A998-448D1C0C895B} -> "VGtfp^p+,?82@JU1j_KE" */
    const char *comp_guid = "{DF2CBABC-3BCC-47E5-A998-448D1C0C895B}";
    const char *clsid_guid = "{1304c15d-1111-4222-8333-444455556666}";
    const char *clsid_noprog = "{1304c15e-1111-4222-8333-444455556666}";
    const char *qual_guid = "{13049999-1111-4222-8333-444455556666}";
    char msi_path[MAX_PATH], handle_str[32];
    MSIHANDLE db = 0, pkg = 0;
    HKEY hk = NULL;
    DWORD type = 0, sz = 0, dw = 0;
    char buf[512];
    (void)pc_sq_lower;

    /* Clean any stale test keys */
    reg_del_tree(HKEY_CURRENT_USER, "Software\\Wave1304Test");
    reg_del_tree(HKEY_CLASSES_ROOT, "CLSID\\{1304c15d-1111-4222-8333-444455556666}");
    reg_del_tree(HKEY_CLASSES_ROOT, "CLSID\\{1304c15e-1111-4222-8333-444455556666}");
    reg_del_tree(HKEY_CLASSES_ROOT, "Wave1304.ProgId");
    reg_del_tree(HKEY_CLASSES_ROOT, "Wave1304.NoProg");
    reg_del_tree(HKEY_CLASSES_ROOT, ".w1304");
    reg_del_tree(HKEY_CLASSES_ROOT, "MIME\\Database\\Content Type\\application/x-wave1304");
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Environment", 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        RegDeleteValueA(hk, "W1304_NOSEMI");
        RegDeleteValueA(hk, "W1304_SEMI");
        RegCloseKey(hk);
    }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        RegDeleteValueA(hk, "W1304_STAR");
        RegCloseKey(hk);
    }

    snprintf(msi_path, sizeof(msi_path), "%s\\actions_1304.msi", g_dir);
    DeleteFileA(msi_path);
    CHECKR(MsiOpenDatabaseA(msi_path, MSIDBOPEN_CREATE, &db), ERROR_SUCCESS);

    exec_sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL PRIMARY KEY `Property`)");
    exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{1304abcd-1234-4567-89ab-cdef01234567}')");
    exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('UpgradeCode', '{1304eeee-1111-4222-8333-444455556666}')");
    exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Wave1304Actions')");
    exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.2.3')");
    exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'TitaniaTest')");
    exec_sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    exec_sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    exec_sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    exec_sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
    exec_sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('FMain', 'Main', 1, 1, 'TARGETDIR', 0)");
    exec_sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
    exec_sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CMain', '{DF2CBABC-3BCC-47E5-A998-448D1C0C895B}', 'TARGETDIR', 0, 'F1')");
    exec_sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
    exec_sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('FMain', 'CMain')");
    exec_sql(db, "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)");
    exec_sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('F1', 'CMain', 'app1304.exe', 4096, 1)");
    exec_sql(db, "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)");
    exec_sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `DiskPrompt`, `VolumeLabel`) VALUES (1, 1, 'Disk1', 'VOL1304')");

    /* Registry table: multi-sz replace, prepend merge, empty multi-sz, and '+' key */
    exec_sql(db, "CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL, `Name` CHAR(255), `Value` CHAR(0), `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)");
    exec_sql(db, "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('R1', 1, 'Software\\Wave1304Test', 'MultiMerge', 'head[~]', 'CMain')");
    exec_sql(db, "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('R2', 1, 'Software\\Wave1304Test', 'MultiEmpty', '[~]', 'CMain')");
    exec_sql(db, "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('R3', 1, 'Software\\Wave1304Test\\KeepPlus', '+', '', 'CMain')");

    /* Environment table: *default, [~] without ';', and ;;2;;[~] semicolon preservation */
    exec_sql(db, "CREATE TABLE `Environment` (`Environment` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL, `Value` CHAR(255), `Component_` CHAR(72) NOT NULL PRIMARY KEY `Environment`)");
    exec_sql(db, "INSERT INTO `Environment` (`Environment`, `Name`, `Value`, `Component_`) VALUES ('E1', '*W1304_STAR', 'starval', 'CMain')");
    exec_sql(db, "INSERT INTO `Environment` (`Environment`, `Name`, `Value`, `Component_`) VALUES ('E2', 'W1304_NOSEMI', '[~]ignored', 'CMain')");
    exec_sql(db, "INSERT INTO `Environment` (`Environment`, `Name`, `Value`, `Component_`) VALUES ('E3', 'W1304_SEMI', ';;2;;[~]', 'CMain')");

    /* Class / ProgId / Extension / MIME / PublishComponent */
    exec_sql(db, "CREATE TABLE `Class` (`CLSID` CHAR(38) NOT NULL, `Context` CHAR(32) NOT NULL, `Component_` CHAR(72) NOT NULL, `ProgId_Default` CHAR(255), `Description` CHAR(255), `AppId_` CHAR(38), `FileTypeMask` CHAR(255), `Icon_` CHAR(72), `IconIndex` SHORT, `DefInprocHandler` CHAR(32), `Argument` CHAR(255), `Feature_` CHAR(38) NOT NULL, `Attributes` SHORT PRIMARY KEY `CLSID`, `Context`, `Component_`)");
    exec_sql(db, "INSERT INTO `Class` (`CLSID`, `Context`, `Component_`, `ProgId_Default`, `Description`, `Feature_`) VALUES ('{1304c15d-1111-4222-8333-444455556666}', 'LocalServer32', 'CMain', 'Wave1304.ProgId', 'Wave1304 Class', 'FMain')");
    exec_sql(db, "INSERT INTO `Class` (`CLSID`, `Context`, `Component_`, `ProgId_Default`, `Description`, `Feature_`) VALUES ('{1304c15e-1111-4222-8333-444455556666}', 'LocalServer32', 'CMain', '', 'No ProgId Class', 'FMain')");
    exec_sql(db, "CREATE TABLE `ProgId` (`ProgId` CHAR(255) NOT NULL, `ProgId_Parent` CHAR(255), `Class_` CHAR(38), `Description` CHAR(255), `Icon_` CHAR(72), `IconIndex` SHORT PRIMARY KEY `ProgId`)");
    exec_sql(db, "INSERT INTO `ProgId` (`ProgId`, `Class_`, `Description`) VALUES ('Wave1304.ProgId', '{1304c15d-1111-4222-8333-444455556666}', 'Wave1304 ProgId')");
    exec_sql(db, "INSERT INTO `ProgId` (`ProgId`, `Class_`, `Description`) VALUES ('Wave1304.NoProg', '{1304c15e-1111-4222-8333-444455556666}', 'Should Not Register')");
    exec_sql(db, "CREATE TABLE `Extension` (`Extension` CHAR(255) NOT NULL, `Component_` CHAR(72) NOT NULL, `ProgId_` CHAR(255), `MIME_` CHAR(64), `Feature_` CHAR(38) NOT NULL PRIMARY KEY `Extension`, `Component_`)");
    exec_sql(db, "INSERT INTO `Extension` (`Extension`, `Component_`, `ProgId_`, `MIME_`, `Feature_`) VALUES ('w1304', 'CMain', 'Wave1304.ProgId', 'application/x-wave1304', 'FMain')");
    exec_sql(db, "CREATE TABLE `MIME` (`ContentType` CHAR(64) NOT NULL, `Extension_` CHAR(255) NOT NULL, `CLSID` CHAR(38) PRIMARY KEY `ContentType`)");
    exec_sql(db, "INSERT INTO `MIME` (`ContentType`, `Extension_`, `CLSID`) VALUES ('application/x-wave1304', 'w1304', '{1304c15d-1111-4222-8333-444455556666}')");
    exec_sql(db, "CREATE TABLE `PublishComponent` (`ComponentId` CHAR(38) NOT NULL, `Qualifier` CHAR(255) NOT NULL, `Component_` CHAR(72) NOT NULL, `AppData` CHAR(255), `Feature_` CHAR(38) NOT NULL PRIMARY KEY `ComponentId`, `Qualifier`, `Component_`)");
    exec_sql(db, "INSERT INTO `PublishComponent` (`ComponentId`, `Qualifier`, `Component_`, `AppData`, `Feature_`) VALUES ('{13049999-1111-4222-8333-444455556666}', 'q1304', 'CMain', 'appdata1304', 'FMain')");

    set_min_suminfo(db, "{13040088-0000-4000-8000-000000001304}", 200, 0);
    CHECKR(MsiDatabaseCommit(db), ERROR_SUCCESS);

    /* Seed existing MultiMerge value and W1304_SEMI before WriteRegistryValues/WriteEnvironmentStrings */
    CHECKR(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Wave1304Test", 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL), ERROR_SUCCESS);
    {
        const char existing[] = "tail\0";
        CHECKR(RegSetValueExA(hk, "MultiMerge", 0, REG_MULTI_SZ, (const BYTE *)existing, sizeof(existing)), ERROR_SUCCESS);
    }
    RegCloseKey(hk);
    CHECKR(RegCreateKeyExA(HKEY_CURRENT_USER, "Environment", 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL), ERROR_SUCCESS);
    CHECKR(RegSetValueExA(hk, "W1304_SEMI", 0, REG_SZ, (const BYTE *)"orig", 5), ERROR_SUCCESS);
    CHECKR(RegSetValueExA(hk, "W1304_NOSEMI", 0, REG_SZ, (const BYTE *)"keep", 5), ERROR_SUCCESS);
    RegCloseKey(hk);

    snprintf(handle_str, sizeof(handle_str), "#%u", (unsigned)db);
    CHECKR(MsiOpenPackageA(handle_str, &pkg), ERROR_SUCCESS);
    CHECKR(MsiSetPropertyA(pkg, "TARGETDIR", g_dir), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "CostInitialize"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "CostFinalize"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "ProcessComponents"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "WriteRegistryValues"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "WriteEnvironmentStrings"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "RegisterClassInfo"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "RegisterProgIdInfo"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "RegisterExtensionInfo"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "RegisterMIMEInfo"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "PublishComponents"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "RegisterProduct"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "PublishFeatures"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "PublishProduct"), ERROR_SUCCESS);

    /* Verify Registry MultiMerge -> "head\0tail\0\0" and MultiEmpty -> L"\0" (2 bytes in UTF-16) */
    CHECKR(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Wave1304Test", 0, KEY_QUERY_VALUE, &hk), ERROR_SUCCESS);
    sz = sizeof(buf); memset(buf, 0xCC, sizeof(buf));
    CHECKR(RegQueryValueExA(hk, "MultiMerge", NULL, &type, (BYTE *)buf, &sz), ERROR_SUCCESS);
    CHECK(type == REG_MULTI_SZ);
    CHECK(sz == 11 && memcmp(buf, "head\0tail\0", 11) == 0);
    {
        WCHAR wbuf[16];
        sz = sizeof(wbuf); memset(wbuf, 0xCC, sizeof(wbuf));
        CHECKR(RegQueryValueExW(hk, L"MultiEmpty", NULL, &type, (BYTE *)wbuf, &sz), ERROR_SUCCESS);
        CHECK(type == REG_MULTI_SZ && sz == 2 && wbuf[0] == 0);
    }
    RegCloseKey(hk);

    /* Verify Environment: *W1304_STAR set in HKLM system env, W1304_NOSEMI unchanged, W1304_SEMI -> ";;2;;orig" */
    CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", 0, KEY_QUERY_VALUE, &hk), ERROR_SUCCESS);
    sz = sizeof(buf);
    CHECKR(RegQueryValueExA(hk, "W1304_STAR", NULL, &type, (BYTE *)buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "starval") == 0);
    RegCloseKey(hk);
    CHECKR(RegOpenKeyExA(HKEY_CURRENT_USER, "Environment", 0, KEY_QUERY_VALUE, &hk), ERROR_SUCCESS);
    sz = sizeof(buf);
    CHECKR(RegQueryValueExA(hk, "W1304_NOSEMI", NULL, &type, (BYTE *)buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, "keep") == 0);
    sz = sizeof(buf);
    CHECKR(RegQueryValueExA(hk, "W1304_SEMI", NULL, &type, (BYTE *)buf, &sz), ERROR_SUCCESS);
    CHECK(strcmp(buf, ";;2;;orig") == 0);
    RegCloseKey(hk);

    /* Verify Class/ProgId/Extension/MIME registration & ProgId_Default guard
     * (CMain has Attributes=0 -> 32-bit component -> WOW64 32-bit CLSID view on x86_64). */
    CHECKR(RegOpenKeyExA(HKEY_CLASSES_ROOT, "CLSID\\{1304c15d-1111-4222-8333-444455556666}", 0, KEY_READ | KEY_WOW64_32KEY, &hk), ERROR_SUCCESS);
    RegCloseKey(hk);
    CHECKR(RegOpenKeyExA(HKEY_CLASSES_ROOT, "Wave1304.ProgId", 0, KEY_READ, &hk), ERROR_SUCCESS);
    RegCloseKey(hk);
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "Wave1304.NoProg", 0, KEY_READ, &hk) != ERROR_SUCCESS);
    CHECKR(RegOpenKeyExA(HKEY_CLASSES_ROOT, ".w1304", 0, KEY_READ, &hk), ERROR_SUCCESS);
    RegCloseKey(hk);
    CHECKR(RegOpenKeyExA(HKEY_CLASSES_ROOT, "MIME\\Database\\Content Type\\application/x-wave1304", 0, KEY_READ, &hk), ERROR_SUCCESS);
    RegCloseKey(hk);

    /* Verify PublishFeatures Base85 encoding and EstimatedSize / AllPatches */
    {
        /* Locate UserData\<SID>\Products\<sq_lower> by enumerating UserData */
        HKEY hUD = NULL;
        CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData", 0, KEY_READ | KEY_WOW64_64KEY, &hUD), ERROR_SUCCESS);
        int found_feat = 0, found_est = 0, found_allp = 0;
        for (DWORD i = 0; ; i++) {
            char sid[128];
            DWORD slen = sizeof(sid);
            if (RegEnumKeyExA(hUD, i, sid, &slen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            char ppath[512];
            /* Squash of {1304abcd-1234-4567-89ab-cdef01234567} preserving lowercase:
             * 1304abcd -> dcba4031, 1234 -> 4321, 4567 -> 7654, 89ab -> 98ba, cdef01234567 -> dcfeb1032547?
             * Wait: pair swap of cdef01234567 is dc fe 10 32 54 76 -> "dcba40314321765498badcfe10325476" */
            const char *sq_exact = "dcba40314321765498badcfe10325476";
            snprintf(ppath, sizeof(ppath), "%s\\Products\\%s\\Features", sid, sq_exact);
            if (RegOpenKeyExA(hUD, ppath, 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
                sz = sizeof(buf); buf[0] = 0;
                if (RegQueryValueExA(hk, "FMain", NULL, &type, (BYTE *)buf, &sz) == ERROR_SUCCESS) {
                    if (strstr(buf, "VGtfp^p+,?82@JU1j_KE") != NULL) found_feat = 1;
                }
                RegCloseKey(hk);
            }
            snprintf(ppath, sizeof(ppath), "%s\\Products\\%s\\InstallProperties", sid, sq_exact);
            if (RegOpenKeyExA(hUD, ppath, 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
                sz = sizeof(dw); dw = 0;
                if (RegQueryValueExA(hk, "EstimatedSize", NULL, &type, (BYTE *)&dw, &sz) == ERROR_SUCCESS &&
                    type == REG_DWORD && dw > 0)
                    found_est = 1;
                RegCloseKey(hk);
            }
            snprintf(ppath, sizeof(ppath), "%s\\Products\\%s\\Patches", sid, sq_exact);
            if (RegOpenKeyExA(hUD, ppath, 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
                sz = sizeof(buf);
                if (RegQueryValueExA(hk, "AllPatches", NULL, &type, (BYTE *)buf, &sz) == ERROR_SUCCESS &&
                    type == REG_SZ && buf[0] == '\0')
                    found_allp = 1;
                RegCloseKey(hk);
            }
        }
        RegCloseKey(hUD);
        CHECK(found_feat);
        CHECK(found_est);
        CHECK(found_allp);
    }

    /* Verify MsiEnumRelatedProductsA preserves lowercase case of ProductCode */
    {
        char got_pc[64] = "";
        CHECKR(MsiEnumRelatedProductsA(ug, 0, 0, got_pc), ERROR_SUCCESS);
        CHECK(strcmp(got_pc, pc_lower) == 0);
    }

    /* Verify MsiGetProductInfoA leaves buf untouched on ERROR_MORE_DATA */
    {
        char sentinel[16];
        strcpy(sentinel, "UNCHANGED");
        sz = 4;
        CHECKR(MsiGetProductInfoA(pc_lower, INSTALLPROPERTY_PRODUCTNAME, sentinel, &sz), ERROR_MORE_DATA);
        CHECK(strcmp(sentinel, "UNCHANGED") == 0);
        CHECK(sz == strlen("Wave1304Actions"));
        /* Unwritable/bad len pointer returns ERROR_INVALID_PARAMETER without crashing */
        CHECKR(MsiGetProductInfoA(pc_lower, INSTALLPROPERTY_PRODUCTNAME, sentinel, (DWORD *)(uintptr_t)0x1000), ERROR_INVALID_PARAMETER);
        CHECKR(MsiGetProductInfoW(L"{1304abcd-1234-4567-89ab-cdef01234567}", L"ProductName", NULL, (DWORD *)(uintptr_t)0x1000), ERROR_INVALID_PARAMETER);
    }

    /* Verify MsiGetProductInfoExA: buf && !len, bad len ptr, bad string ptr, !buf -> *len = size * 2 */
    {
        char tmp[64];
        CHECKR(MsiGetProductInfoExA(pc_lower, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                    INSTALLPROPERTY_PRODUCTNAME, tmp, NULL), ERROR_INVALID_PARAMETER);
        CHECKR(MsiGetProductInfoExA(pc_lower, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                    INSTALLPROPERTY_PRODUCTNAME, NULL, (DWORD *)(uintptr_t)0x1000), ERROR_INVALID_PARAMETER);
        CHECKR(MsiGetProductInfoExA((const char *)(uintptr_t)0x1000, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                    INSTALLPROPERTY_PRODUCTNAME, tmp, &sz), ERROR_INVALID_PARAMETER);
        sz = 0;
        CHECKR(MsiGetProductInfoExA(pc_lower, NULL, MSIINSTALLCONTEXT_USERUNMANAGED,
                                    INSTALLPROPERTY_PRODUCTNAME, NULL, &sz), ERROR_SUCCESS);
        CHECK(sz == strlen("Wave1304Actions") * 2);
    }

    /* Verify MsiQueryFeatureStateA(pc, "") -> INSTALLSTATE_UNKNOWN + GLE == 0 */
    SetLastError(0xdeadbeef);
    CHECK(MsiQueryFeatureStateA(pc_lower, "") == INSTALLSTATE_UNKNOWN);
    CHECK(GetLastError() == ERROR_SUCCESS);

    /* Reopen package for uninstall so CostFinalize observes CMain installed -> REMOVE=ALL */
    MsiCloseHandle(pkg);
    pkg = 0;
    CHECKR(MsiOpenPackageA(handle_str, &pkg), ERROR_SUCCESS);
    CHECKR(MsiSetPropertyA(pkg, "TARGETDIR", g_dir), ERROR_SUCCESS);
    CHECKR(MsiSetPropertyA(pkg, "REMOVE", "ALL"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "CostInitialize"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "CostFinalize"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "RemoveRegistryValues"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "RemoveEnvironmentStrings"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "UnregisterMIMEInfo"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "UnregisterExtensionInfo"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "UnregisterProgIdInfo"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "UnregisterClassInfo"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "UnpublishComponents"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "UnpublishFeatures"), ERROR_SUCCESS);
    CHECKR(MsiDoActionA(pkg, "UnpublishProduct"), ERROR_SUCCESS);

    /* Partial REG_MULTI_SZ removal removed "head" and left "tail\0\0" */
    CHECKR(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Wave1304Test", 0, KEY_QUERY_VALUE, &hk), ERROR_SUCCESS);
    sz = sizeof(buf);
    CHECKR(RegQueryValueExA(hk, "MultiMerge", NULL, &type, (BYTE *)buf, &sz), ERROR_SUCCESS);
    CHECK(type == REG_MULTI_SZ && sz == 6 && memcmp(buf, "tail\0", 6) == 0);
    RegCloseKey(hk);
    /* '+' key preserved */
    CHECKR(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Wave1304Test\\KeepPlus", 0, KEY_READ, &hk), ERROR_SUCCESS);
    RegCloseKey(hk);
    /* *W1304_STAR deleted on uninstall */
    CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", 0, KEY_QUERY_VALUE, &hk), ERROR_SUCCESS);
    sz = sizeof(buf);
    CHECK(RegQueryValueExA(hk, "W1304_STAR", NULL, &type, (BYTE *)buf, &sz) == ERROR_FILE_NOT_FOUND);
    RegCloseKey(hk);
    /* Class/ProgId/Extension/MIME cleaned up */
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "Wave1304.ProgId", 0, KEY_READ, &hk) != ERROR_SUCCESS);
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, ".w1304", 0, KEY_READ, &hk) != ERROR_SUCCESS);
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "MIME\\Database\\Content Type\\application/x-wave1304", 0, KEY_READ, &hk) != ERROR_SUCCESS);

    /* MsiOpenProductA on empty InstallProperties key returns ERROR_UNKNOWN_PRODUCT */
    {
        const char *ghost_pc = "{13049998-0000-4000-8000-000000001304}";
        const char *ghost_key = "Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\89994031000000040008000000004031\\InstallProperties";
        MSIHANDLE hp = 0;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, ghost_key, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            RegCloseKey(hk);
            CHECKR(MsiOpenProductA(ghost_pc, &hp), ERROR_UNKNOWN_PRODUCT);
            reg_del_tree(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\89994031000000040008000000004031");
        }
    }

    MsiCloseHandle(pkg);
    MsiCloseHandle(db);

    /* Final cleanup */
    reg_del_tree(HKEY_CURRENT_USER, "Software\\Wave1304Test");
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Environment", 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        RegDeleteValueA(hk, "W1304_STAR");
        RegDeleteValueA(hk, "W1304_NOSEMI");
        RegDeleteValueA(hk, "W1304_SEMI");
        RegCloseKey(hk);
    }
    (void)comp_guid; (void)clsid_guid; (void)clsid_noprog; (void)qual_guid;
}

int main(void)
{
    char tmp[MAX_PATH];
    CoInitialize(NULL);
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(g_dir, sizeof(g_dir), "%swave_1304_msi_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(g_dir, NULL);

    test_stringpool_commit();
    test_package_open_and_props();
    test_actions_and_product_info();

    CoUninitialize();
    if (fails) {
        printf("WAVE_1304_MSI_CONFORMANCE FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1304_MSI_CONFORMANCE OK\n");
    return 0;
}
