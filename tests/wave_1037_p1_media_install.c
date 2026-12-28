/* Wave 1037: P1 media / P2 install exports that reported a fixed result, now real.
 *  msi:    MsiGetProductCodeFromPackageCodeA/W (registered PackageCode lookup), MsiSourceListForceResolutionExA/W
 *          (LastUsedSource goes), MsiSourceListClearMediaDiskA/W (one SourceList\Media disk goes),
 *          MsiInstallMissingFileA/W (File -> Component -> Feature of the cached package), MsiNotifySidChangeA/W
 *          (UserData\<SID> moves), MsiVerifyDiskSpace (costing state, per-volume free space);
 *  mfplat: MFCreateStreamOnMFByteStream(Ex) (an IStream over an IMFByteStream), MFHasLocallyRegistered{ByteStream,
 *          Scheme}Handlers, MFIsLocallyRegistered{MimeType,SchemeHandler}, MFClearLocalMFTs;
 *  sfc:    SfcIsFileProtected, SfcGetNextProtectedFile (the system folder's Windows files).
 * Every export is looked up by name; on i386 each is also called through a stdcall-balance probe. */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objidl.h>
#include <shlwapi.h>
#include <msi.h>
#include <msiquery.h>
#include <mfobjects.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "abi32.h"

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static void *gp(const char *dll, const char *name)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? (void *)GetProcAddress(m, name) : NULL;
}

#ifdef __i386__
#define BALANCED(fn, ...) do { \
    unsigned a_[] = { 0, ##__VA_ARGS__ }; \
    CHECK(abi32_esp_drift((const void *)(fn), a_ + 1, (int)(sizeof a_ / sizeof a_[0]) - 1, 0, NULL) == 0, "i386 stack balance: " #fn); \
} while (0)
#else
#define BALANCED(fn, ...) do { (void)(fn); } while (0)
#endif

/* ------------------------------------------------------------------ msi */
#define PRODUCT  L"{5E1D6C2A-7B3F-4A10-9C8D-1037A0000001}"
#define PRODUCTA "{5E1D6C2A-7B3F-4A10-9C8D-1037A0000001}"
#define PACKAGE  L"{5E1D6C2A-7B3F-4A10-9C8D-1037A0000002}"
#define PACKAGEA "{5E1D6C2A-7B3F-4A10-9C8D-1037A0000002}"
#define UNKNOWN  L"{5E1D6C2A-7B3F-4A10-9C8D-1037A00000FF}"
#define REGV64 KEY_WOW64_64KEY

/* the packed form the installer keeps in the registry */
static void squash(const WCHAR *g, WCHAR out[33])
{
    static const int order[32] = { 8, 7, 6, 5, 4, 3, 2, 1, 13, 12, 11, 10, 18, 17, 16, 15,
                                   21, 20, 23, 22, 26, 25, 28, 27, 30, 29, 32, 31, 34, 33, 36, 35 };
    for (int i = 0; i < 32; i++) out[i] = g[order[i]];
    out[32] = 0;
}

static WCHAR g_prod_key[200], g_props_key[260];

static BOOL set_str(const WCHAR *key, const WCHAR *name, const WCHAR *v)
{
    HKEY k;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, NULL, 0, KEY_ALL_ACCESS | REGV64, NULL, &k, NULL)) return FALSE;
    LONG e = v ? RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)v, (DWORD)(wcslen(v) + 1) * 2) : 0;
    RegCloseKey(k);
    return !e;
}
static BOOL has_value(const WCHAR *key, const WCHAR *name)
{
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ | REGV64, &k)) return FALSE;
    LONG e = RegQueryValueExW(k, name, NULL, NULL, NULL, NULL);
    RegCloseKey(k);
    return !e;
}
static BOOL has_key(const WCHAR *key)
{
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ | REGV64, &k)) return FALSE;
    RegCloseKey(k);
    return TRUE;
}
static void del_tree(const WCHAR *key)
{
    HKEY k;
    WCHAR parent[300];
    wcscpy(parent, key);
    WCHAR *s = wcsrchr(parent, L'\\');
    if (!s) return;
    *s = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, parent, 0, KEY_ALL_ACCESS | REGV64, &k)) return;
    RegDeleteTreeW(k, s + 1);
    RegCloseKey(k);
}

/* a product registered per machine: Classes\Installer\Products\<packed> (PackageCode) and its InstallProperties */
static void register_fake_product(const WCHAR *local_package)
{
    WCHAR sq[33], sqp[33];
    squash(PRODUCT, sq);
    squash(PACKAGE, sqp);
    swprintf(g_prod_key, 200, L"Software\\Classes\\Installer\\Products\\%ls", sq);
    swprintf(g_props_key, 260, L"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\%ls\\InstallProperties", sq);
    CHECK(set_str(g_prod_key, L"PackageCode", sqp), "register product");
    CHECK(set_str(g_props_key, L"LocalPackage", local_package), "register InstallProperties");
}
static void unregister_fake_product(void)
{
    WCHAR k[260];
    del_tree(g_prod_key);
    wcscpy(k, g_props_key);
    *wcsrchr(k, L'\\') = 0;   /* ...\Products\<packed> */
    del_tree(k);
}

static UINT sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v = 0;
    UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (!r) r = MsiViewExecute(v, 0);
    if (v) MsiCloseHandle(v);
    CHECK(!r, "sql %s -> %u", q, r);
    return r;
}

/* a package of the product: File f1 (short|long name) in component C1 of feature F, f2 in C2 no feature has */
static void write_package(const char *path, int costable)
{
    MSIHANDLE db = 0;
    DeleteFileA(path);
    CHECK(MsiOpenDatabaseA(path, MSIDBOPEN_CREATE, &db) == 0, "create package");
    if (!db) return;
    sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
    sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
    sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
    sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
    sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
    sql(db, "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` LONG NOT NULL PRIMARY KEY `File`)");
    sql(db, "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` LONG NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '" PRODUCTA "')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania wave 1037')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'TARGETDIR', 'TT1037')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('C1', '{5E1D6C2A-7B3F-4A10-9C8D-1037A0000011}', 'INSTALLDIR', 0, 'f1')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('C2', '{5E1D6C2A-7B3F-4A10-9C8D-1037A0000012}', 'INSTALLDIR', 0, 'f2')");
    sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('F', 'F', 1, 0)");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F', 'C1')");
    if (costable) sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F', 'C2')");
    sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f1', 'C1', 'LONGNA~1.TXT|longname.txt', 5000, 1)");
    sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f2', 'C2', 'orphan.txt', 10, 2)");
    sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`) VALUES (1, 2)");
    {
        MSIHANDLE si = 0;
        CHECK(MsiGetSummaryInformationA(db, NULL, 4, &si) == 0 && si != 0, "suminfo");
        if (si) {
            MsiSummaryInfoSetPropertyA(si, 9 /* PID_REVNUMBER */, VT_LPSTR, 0, NULL, PACKAGEA);
            MsiSummaryInfoSetPropertyA(si, 14 /* PID_PAGECOUNT */, VT_I4, 200, NULL, NULL);
            CHECK(MsiSummaryInfoPersist(si) == 0, "persist suminfo");
            MsiCloseHandle(si);
        }
    }
    CHECK(MsiDatabaseCommit(db) == 0, "commit package");
    MsiCloseHandle(db);
}

typedef UINT (WINAPI *pc_from_pkg_w)(const WCHAR *, WCHAR *);
typedef UINT (WINAPI *pc_from_pkg_a)(const char *, char *);
static void test_product_from_package(void)
{
    pc_from_pkg_w fw = (pc_from_pkg_w)gp("msi.dll", "MsiGetProductCodeFromPackageCodeW");
    pc_from_pkg_a fa = (pc_from_pkg_a)gp("msi.dll", "MsiGetProductCodeFromPackageCodeA");
    CHECK(fw && fa, "MsiGetProductCodeFromPackageCode exported");
    if (!fw || !fa) return;
    WCHAR w[39];
    char a[39];
    CHECK(fw(NULL, w) == ERROR_INVALID_PARAMETER, "W NULL package code");
    CHECK(fw(PACKAGE, NULL) == ERROR_INVALID_PARAMETER, "W NULL buffer");
    CHECK(fw(L"not-a-guid", w) == ERROR_INVALID_PARAMETER, "W malformed GUID");
    CHECK(fa("{bad}", a) == ERROR_INVALID_PARAMETER, "A malformed GUID");
    w[0] = L'x';
    CHECK(fw(UNKNOWN, w) == 1605 && !w[0], "W unknown package -> ERROR_UNKNOWN_PRODUCT, empty buffer");
    memset(w, 0, sizeof w);
    CHECK(fw(PACKAGE, w) == ERROR_SUCCESS && !_wcsicmp(w, PRODUCT), "W registered package -> product %ls", w);
    memset(a, 0, sizeof a);
    CHECK(fa(PACKAGEA, a) == ERROR_SUCCESS && !_stricmp(a, PRODUCTA), "A registered package -> product %s", a);
    BALANCED(fw, 0, 0);
    BALANCED(fa, 0, 0);
}

typedef UINT (WINAPI *force_w)(const WCHAR *, const WCHAR *, DWORD, DWORD);
typedef UINT (WINAPI *force_a)(const char *, const char *, DWORD, DWORD);
typedef UINT (WINAPI *clear_disk_w)(const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD);
typedef UINT (WINAPI *clear_disk_a)(const char *, const char *, DWORD, DWORD, DWORD);
static void test_source_list(void)
{
    force_w frw = (force_w)gp("msi.dll", "MsiSourceListForceResolutionExW");
    force_a fra = (force_a)gp("msi.dll", "MsiSourceListForceResolutionExA");
    clear_disk_w cdw = (clear_disk_w)gp("msi.dll", "MsiSourceListClearMediaDiskW");
    clear_disk_a cda = (clear_disk_a)gp("msi.dll", "MsiSourceListClearMediaDiskA");
    CHECK(frw && fra && cdw && cda, "source list exports");
    if (!frw || !fra || !cdw || !cda) return;
    WCHAR sl[260], media[280];
    swprintf(sl, 260, L"%ls\\SourceList", g_prod_key);
    swprintf(media, 280, L"%ls\\Media", sl);

    /* misuse */
    CHECK(frw(NULL, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT) == ERROR_INVALID_PARAMETER, "W NULL code");
    CHECK(frw(L"{nope}", NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT) == ERROR_INVALID_PARAMETER, "W malformed code");
    CHECK(frw(PRODUCT, NULL, 3, MSICODE_PRODUCT) == ERROR_INVALID_PARAMETER, "W bad context");
    CHECK(frw(PRODUCT, L"S-1-5-18", MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT) == ERROR_INVALID_PARAMETER, "W machine context with a SID");
    CHECK(frw(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT | MSISOURCETYPE_NETWORK) == ERROR_INVALID_PARAMETER, "W option bits");
    CHECK(cdw(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, MSISOURCETYPE_MEDIA, 1) == ERROR_INVALID_PARAMETER, "ClearMediaDisk option bits");
    CHECK(frw(UNKNOWN, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT) == 1605, "W unknown product");
    CHECK(cdw(UNKNOWN, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT, 1) == 1605, "ClearMediaDisk unknown product");
    CHECK(frw(UNKNOWN, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PATCH) == 1647 /* ERROR_UNKNOWN_PATCH */, "W unknown patch");
    del_tree(sl);
    CHECK(frw(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT) == 1610, "W no SourceList -> ERROR_BAD_CONFIGURATION");

    /* ForceResolutionEx: LastUsedSource goes, the rest stays */
    CHECK(set_str(sl, L"LastUsedSource", L"n;1;C:\\tt1037src\\") && set_str(sl, L"PackageName", L"tt.msi"), "SourceList");
    CHECK(frw(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT) == ERROR_SUCCESS, "W ForceResolutionEx");
    CHECK(!has_value(sl, L"LastUsedSource") && has_value(sl, L"PackageName"), "LastUsedSource removed, PackageName kept");
    CHECK(frw(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT) == ERROR_SUCCESS, "W again (nothing to remove)");
    CHECK(set_str(sl, L"LastUsedSource", L"n;1;C:\\tt1037src\\"), "LastUsedSource again");
    CHECK(fra(PRODUCTA, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT) == ERROR_SUCCESS && !has_value(sl, L"LastUsedSource"), "A ForceResolutionEx");
    CHECK(fra(NULL, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT) == ERROR_INVALID_PARAMETER, "A NULL code");

    /* ClearMediaDisk: one disk goes */
    CHECK(set_str(media, L"1", L"VOL1;Disk 1") && set_str(media, L"2", L"VOL2;Disk 2"), "media disks");
    CHECK(cdw(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT, 1) == ERROR_SUCCESS, "W ClearMediaDisk 1");
    CHECK(!has_value(media, L"1") && has_value(media, L"2"), "disk 1 gone, disk 2 kept");
    CHECK(cdw(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT, 7) == ERROR_SUCCESS, "W a disk not registered");
    CHECK(cda(PRODUCTA, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT, 2) == ERROR_SUCCESS && !has_value(media, L"2"), "A ClearMediaDisk 2");
    CHECK(cda(NULL, NULL, MSIINSTALLCONTEXT_MACHINE, MSICODE_PRODUCT, 2) == ERROR_INVALID_PARAMETER, "A NULL code");

    BALANCED(frw, 0, 0, MSIINSTALLCONTEXT_MACHINE, 0);
    BALANCED(fra, 0, 0, MSIINSTALLCONTEXT_MACHINE, 0);
    BALANCED(cdw, 0, 0, MSIINSTALLCONTEXT_MACHINE, 0, 1);
    BALANCED(cda, 0, 0, MSIINSTALLCONTEXT_MACHINE, 0, 1);
}

typedef UINT (WINAPI *missing_w)(const WCHAR *, const WCHAR *);
typedef UINT (WINAPI *missing_a)(const char *, const char *);
static void test_install_missing_file(void)
{
    missing_w mw = (missing_w)gp("msi.dll", "MsiInstallMissingFileW");
    missing_a ma = (missing_a)gp("msi.dll", "MsiInstallMissingFileA");
    CHECK(mw && ma, "MsiInstallMissingFile exported");
    if (!mw || !ma) return;
    CHECK(mw(NULL, L"a.txt") == ERROR_INVALID_PARAMETER, "W NULL product");
    CHECK(mw(PRODUCT, NULL) == ERROR_INVALID_PARAMETER, "W NULL file");
    CHECK(mw(PRODUCT, L"") == ERROR_INVALID_PARAMETER, "W empty file");
    CHECK(mw(L"{bad}", L"a.txt") == ERROR_INVALID_PARAMETER, "W malformed product");
    CHECK(mw(UNKNOWN, L"a.txt") == 1605, "W unknown product");
    /* the package's File table is read: a name it lacks, and one no feature installs */
    CHECK(mw(PRODUCT, L"nothere.txt") == ERROR_FILE_NOT_FOUND, "W file not in the package");
    CHECK(ma(PRODUCTA, "nothere.txt") == ERROR_FILE_NOT_FOUND, "A file not in the package");
    CHECK(mw(PRODUCT, L"ORPHAN.TXT") == 1610, "W file of a component no feature has -> ERROR_BAD_CONFIGURATION");
    CHECK(ma(PRODUCTA, "C:\\somewhere\\orphan.txt") == 1610, "A a path: its name is looked up");
    CHECK(ma(NULL, "a.txt") == ERROR_INVALID_PARAMETER, "A NULL product");
    BALANCED(mw, 0, 0);
    BALANCED(ma, 0, 0);
}

typedef UINT (WINAPI *sidchg_w)(const WCHAR *, const WCHAR *);
typedef UINT (WINAPI *sidchg_a)(const char *, const char *);
static void test_notify_sid_change(void)
{
    sidchg_w nw = (sidchg_w)gp("msi.dll", "MsiNotifySidChangeW");
    sidchg_a na = (sidchg_a)gp("msi.dll", "MsiNotifySidChangeA");
    CHECK(nw && na, "MsiNotifySidChange exported");
    if (!nw || !na) return;
    static const WCHAR ud[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\";
    WCHAR oldk[200], newk[200];
    swprintf(oldk, 200, L"%lsS-1-5-21-1037-2-3-1001\\Products\\TT1037", ud);
    swprintf(newk, 200, L"%lsS-1-5-21-1037-2-3-1002\\Products\\TT1037", ud);
    WCHAR olds[200], news[200];
    swprintf(olds, 200, L"%lsS-1-5-21-1037-2-3-1001", ud);
    swprintf(news, 200, L"%lsS-1-5-21-1037-2-3-1002", ud);
    del_tree(olds);
    del_tree(news);
    CHECK(nw(NULL, L"S-1-5-21-1037-2-3-1002") == ERROR_INVALID_PARAMETER, "W NULL old SID");
    CHECK(nw(L"S-1-5-21-1037-2-3-1001", NULL) == ERROR_INVALID_PARAMETER, "W NULL new SID");
    CHECK(nw(L"not a sid", L"S-1-5-21-1037-2-3-1002") == ERROR_INVALID_PARAMETER, "W malformed SID");
    CHECK(na("S-1-5-21-1037-2-3-1001", "") == ERROR_INVALID_PARAMETER, "A empty SID");
    CHECK(nw(L"S-1-5-21-1037-2-3-1001", L"S-1-5-21-1037-2-3-1001") == ERROR_SUCCESS, "W same SID");
    CHECK(nw(L"S-1-5-21-1037-2-3-1001", L"S-1-5-21-1037-2-3-1002") == ERROR_SUCCESS, "W SID without installer data");
    CHECK(set_str(oldk, L"Marker", L"1"), "old SID data");
    CHECK(nw(L"S-1-5-21-1037-2-3-1001", L"S-1-5-21-1037-2-3-1002") == ERROR_SUCCESS, "W moves the data");
    CHECK(!has_key(olds) && has_value(newk, L"Marker"), "UserData moved to the new SID");
    CHECK(na("S-1-5-21-1037-2-3-1002", "S-1-5-21-1037-2-3-1001") == ERROR_SUCCESS, "A moves it back");
    CHECK(!has_key(news) && has_value(oldk, L"Marker"), "UserData back at the old SID");
    del_tree(olds);
    BALANCED(nw, 0, 0);
    BALANCED(na, 0, 0);
}

typedef UINT (WINAPI *verify_t)(MSIHANDLE);
static void test_verify_disk_space(const char *pkg_path)
{
    verify_t vd = (verify_t)gp("msi.dll", "MsiVerifyDiskSpace");
    CHECK(vd != NULL, "MsiVerifyDiskSpace exported");
    if (!vd) return;
    CHECK(vd(0) == ERROR_INVALID_HANDLE, "NULL handle");
    MSIHANDLE rec = MsiCreateRecord(1);
    CHECK(vd(rec) == ERROR_INVALID_HANDLE, "a record is no package");
    MsiCloseHandle(rec);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    MSIHANDLE h = 0;
    CHECK(MsiOpenPackageA(pkg_path, &h) == 0 && h, "open package");
    if (!h) return;
    CHECK(vd(h) == 1609 /* ERROR_INVALID_HANDLE_STATE */, "before CostInitialize");
    CHECK(MsiDoActionA(h, "CostInitialize") == 0, "CostInitialize");
    CHECK(MsiDoActionA(h, "FileCost") == 0, "FileCost");
    CHECK(MsiDoActionA(h, "CostFinalize") == 0, "CostFinalize");
    CHECK(vd(h) == ERROR_SUCCESS, "a few KB fit");
    BALANCED(vd, h);
    MsiCloseHandle(h);
    CHECK(vd(h) == ERROR_INVALID_HANDLE, "closed handle");
}

static void test_msi(void)
{
    char tmp[MAX_PATH], miss_pkg[MAX_PATH + 32], cost_pkg[MAX_PATH + 32];
    WCHAR wpkg[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(miss_pkg, sizeof miss_pkg, "%stt1037_missing.msi", tmp);
    snprintf(cost_pkg, sizeof cost_pkg, "%stt1037_cost.msi", tmp);
    write_package(miss_pkg, 0);
    write_package(cost_pkg, 1);
    MultiByteToWideChar(CP_ACP, 0, miss_pkg, -1, wpkg, MAX_PATH);
    register_fake_product(wpkg);
    test_product_from_package();
    test_source_list();
    test_install_missing_file();
    unregister_fake_product();
    test_notify_sid_change();
    test_verify_disk_space(cost_pkg);
    DeleteFileA(miss_pkg);
    DeleteFileA(cost_pkg);
}

/* ------------------------------------------------------------------ mfplat */
typedef HRESULT (WINAPI *mfstartup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *tempfile_t)(DWORD, DWORD, DWORD, IMFByteStream **);
typedef HRESULT (WINAPI *son_t)(IMFByteStream *, IStream **);
typedef HRESULT (WINAPI *son_ex_t)(IMFByteStream *, const GUID *, void **);
typedef HRESULT (WINAPI *has_t)(BOOL *);
typedef HRESULT (WINAPI *isreg_t)(const WCHAR *, BOOL *);
typedef HRESULT (WINAPI *act_t)(IMFActivate **);
typedef HRESULT (WINAPI *reg_scheme_t)(const WCHAR *, IMFActivate *);
typedef HRESULT (WINAPI *reg_bs_t)(const WCHAR *, const WCHAR *, IMFActivate *);
typedef HRESULT (WINAPI *clear_t)(void);
typedef HRESULT (WINAPI *mft_reg_clsid_t)(const GUID *, const GUID *, const WCHAR *, UINT32, UINT32, const void *, UINT32, const void *);
typedef HRESULT (WINAPI *mft_unreg_clsid_t)(GUID);

static const GUID IID_IMFByteStream_ = { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d } };
static const GUID IID_IStream_ = { 0x0000000c, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_ISequentialStream_ = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const GUID IID_IUnknown_ = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID MFT_CATEGORY_VIDEO_EFFECT_ = { 0x12e17c21, 0x532c, 0x4a6e, { 0x8a, 0x1c, 0x40, 0x82, 0x5a, 0x73, 0x63, 0x97 } };
#define STG_E_INVALIDFUNCTION_ ((HRESULT)0x80030001)

static void test_stream_on_bytestream(void)
{
    tempfile_t mk = (tempfile_t)gp("mfplat.dll", "MFCreateTempFile");
    son_t son = (son_t)gp("mfplat.dll", "MFCreateStreamOnMFByteStream");
    son_ex_t sonx = (son_ex_t)gp("mfplat.dll", "MFCreateStreamOnMFByteStreamEx");
    CHECK(mk && son && sonx, "MFCreateStreamOnMFByteStream(Ex) exported");
    if (!mk || !son || !sonx) return;
    IMFByteStream *bs = NULL;
    CHECK(mk(3 /* MF_ACCESSMODE_READWRITE */, 4 /* MF_OPENMODE_DELETE_IF_EXIST */, 0, &bs) == S_OK && bs, "temp byte stream");
    if (!bs) return;
    IStream *s = (IStream *)(ULONG_PTR)1;
    CHECK(son(NULL, &s) == E_POINTER && !s, "NULL byte stream -> E_POINTER, out cleared");
    CHECK(son(bs, NULL) == E_POINTER, "NULL out");
    CHECK(son(bs, &s) == S_OK && s, "stream on byte stream");
    if (!s) { IMFByteStream_Release(bs); return; }

    ULONG n = 0;
    CHECK(IStream_Write(s, "hello world", 11, &n) == S_OK && n == 11, "Write %lu", n);
    QWORD bpos = 0;
    CHECK(IMFByteStream_GetCurrentPosition(bs, &bpos) == S_OK && bpos == 11, "the byte stream's position moved");
    LARGE_INTEGER mv;
    ULARGE_INTEGER np;
    mv.QuadPart = 0;
    CHECK(IStream_Seek(s, mv, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 0, "Seek SET 0");
    char buf[16] = { 0 };
    CHECK(IStream_Read(s, buf, 5, &n) == S_OK && n == 5 && !memcmp(buf, "hello", 5), "Read 5");
    CHECK(IStream_Read(s, buf, sizeof buf, &n) == S_OK && n == 6 && !memcmp(buf, " world", 6), "short read at the end is S_OK");
    mv.QuadPart = -2;
    CHECK(IStream_Seek(s, mv, STREAM_SEEK_CUR, &np) == S_OK && np.QuadPart == 9, "Seek CUR -2");
    mv.QuadPart = -100;
    CHECK(IStream_Seek(s, mv, STREAM_SEEK_CUR, &np) == E_INVALIDARG, "Seek before the start");
    mv.QuadPart = 0;
    CHECK(IStream_Seek(s, mv, 3, &np) == E_INVALIDARG, "Seek bad origin");
    CHECK(IStream_Seek(s, mv, STREAM_SEEK_END, &np) == S_OK && np.QuadPart == 11, "Seek END");
    IMFByteStream_SetCurrentPosition(bs, ~(QWORD)0 - 1);
    mv.QuadPart = 2;
    CHECK(IStream_Seek(s, mv, STREAM_SEEK_CUR, &np) == E_INVALIDARG, "Seek CUR past 2^64");
    IMFByteStream_SetCurrentPosition(bs, 11);
    CHECK(IStream_Read(s, (void *)(ULONG_PTR)1, 4, &n) == STG_E_INVALIDPOINTER, "Read into a bad buffer");
    CHECK(IStream_Write(s, (const void *)(ULONG_PTR)1, 4, &n) == STG_E_INVALIDPOINTER, "Write from a bad buffer");
    STATSTG st;
    memset(&st, 0x55, sizeof st);
    CHECK(IStream_Stat(s, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 11 && st.type == STGTY_STREAM && !st.pwcsName
          && st.grfMode == STGM_READWRITE, "Stat");
    CHECK(IStream_Stat(s, NULL, STATFLAG_NONAME) == STG_E_INVALIDPOINTER, "Stat NULL");
    ULARGE_INTEGER sz;
    sz.QuadPart = 4;
    CHECK(IStream_SetSize(s, sz) == S_OK && IStream_Stat(s, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 4, "SetSize 4");
    CHECK(IStream_Commit(s, STGC_DEFAULT) == STG_E_INVALIDFUNCTION_, "Commit");
    CHECK(IStream_Revert(s) == STG_E_INVALIDFUNCTION_, "Revert");
    ULARGE_INTEGER off, len;
    off.QuadPart = 0; len.QuadPart = 1;
    CHECK(IStream_LockRegion(s, off, len, LOCK_WRITE) == STG_E_INVALIDFUNCTION_, "LockRegion");
    CHECK(IStream_UnlockRegion(s, off, len, LOCK_WRITE) == STG_E_INVALIDFUNCTION_, "UnlockRegion");
    IStream *c = NULL;
    CHECK(IStream_Clone(s, &c) == S_OK && c, "Clone");
    if (c) IStream_Release(c);
    /* CopyTo a memory stream */
    IStream *mem = SHCreateMemStream(NULL, 0);
    CHECK(mem != NULL, "memory stream");
    if (mem) {
        ULARGE_INTEGER cb, rd, wr;
        mv.QuadPart = 0;
        IStream_Seek(s, mv, STREAM_SEEK_SET, NULL);
        cb.QuadPart = 100;
        CHECK(IStream_CopyTo(s, mem, cb, &rd, &wr) == S_OK && rd.QuadPart == 4 && wr.QuadPart == 4, "CopyTo copies what is there");
        IStream_Seek(mem, mv, STREAM_SEEK_SET, NULL);
        memset(buf, 0, sizeof buf);
        CHECK(IStream_Read(mem, buf, sizeof buf, &n) == S_OK && n == 4 && !memcmp(buf, "hell", 4), "copied bytes");
        CHECK(IStream_CopyTo(s, NULL, cb, &rd, &wr) == STG_E_INVALIDPOINTER, "CopyTo NULL");
        CHECK(IStream_CopyTo(s, (IStream *)(ULONG_PTR)1, cb, &rd, &wr) == STG_E_INVALIDPOINTER, "CopyTo a bad stream");
        IStream_Release(mem);
    }
    void *q = NULL;
    CHECK(IStream_QueryInterface(s, &IID_ISequentialStream_, &q) == S_OK && q, "QI ISequentialStream");
    if (q) IUnknown_Release((IUnknown *)q);
    q = (void *)1;
    CHECK(IStream_QueryInterface(s, &IID_IMFByteStream_, &q) == E_NOINTERFACE && !q, "QI IMFByteStream");
    IStream_Release(s);

    /* Ex */
    q = (void *)1;
    CHECK(sonx(bs, &IID_IUnknown_, &q) == S_OK && q, "Ex IUnknown");
    if (q) IUnknown_Release((IUnknown *)q);
    q = (void *)1;
    CHECK(sonx(bs, &IID_IStream_, &q) == S_OK && q, "Ex IStream");
    if (q) IUnknown_Release((IUnknown *)q);
    q = (void *)1;
    CHECK(sonx(bs, &IID_IMFByteStream_, &q) == E_INVALIDARG && !q, "Ex unsupported IID");
    q = (void *)1;
    CHECK(sonx(NULL, &IID_IStream_, &q) == E_POINTER && !q, "Ex NULL byte stream");
    CHECK(sonx(bs, NULL, &q) == E_POINTER, "Ex NULL IID");
    CHECK(sonx(bs, &IID_IStream_, NULL) == E_POINTER, "Ex NULL out");
    BALANCED(son, 0, 0);
    BALANCED(sonx, 0, 0, 0);
    IMFByteStream_Release(bs);
}

static void test_local_handlers(void)
{
    has_t has_bs = (has_t)gp("mfplat.dll", "MFHasLocallyRegisteredByteStreamHandlers");
    has_t has_sc = (has_t)gp("mfplat.dll", "MFHasLocallyRegisteredSchemeHandlers");
    isreg_t is_mime = (isreg_t)gp("mfplat.dll", "MFIsLocallyRegisteredMimeType");
    isreg_t is_sc = (isreg_t)gp("mfplat.dll", "MFIsLocallyRegisteredSchemeHandler");
    act_t mkact = (act_t)gp("mfplat.dll", "MFCreateTransformActivate");
    reg_scheme_t reg_sc = (reg_scheme_t)gp("mfplat.dll", "MFRegisterLocalSchemeHandler");
    reg_bs_t reg_bs = (reg_bs_t)gp("mfplat.dll", "MFRegisterLocalByteStreamHandler");
    CHECK(has_bs && has_sc && is_mime && is_sc && mkact && reg_sc && reg_bs, "local handler exports");
    if (!has_bs || !has_sc || !is_mime || !is_sc || !mkact || !reg_sc || !reg_bs) return;
    BOOL b = TRUE;
    CHECK(has_bs(NULL) == E_POINTER && has_sc(NULL) == E_POINTER, "Has* NULL");
    CHECK(has_bs(&b) == S_OK && !b, "no byte stream handlers yet");
    b = TRUE;
    CHECK(has_sc(&b) == S_OK && !b, "no scheme handlers yet");
    b = TRUE;
    CHECK(is_sc(NULL, &b) == E_POINTER && !b, "IsLocallyRegisteredSchemeHandler NULL scheme");
    CHECK(is_sc(L"x:", NULL) == E_POINTER, "IsLocallyRegisteredSchemeHandler NULL out");
    b = TRUE;
    CHECK(is_mime(NULL, &b) == E_POINTER && !b, "IsLocallyRegisteredMimeType NULL type");
    CHECK(is_mime(L"video/mp4", NULL) == E_POINTER, "IsLocallyRegisteredMimeType NULL out");
    IMFActivate *act = NULL;
    CHECK(mkact(&act) == S_OK && act, "an activate");
    if (!act) return;
    CHECK(reg_sc(L"ttwave1037:", act) == S_OK, "register a scheme handler");
    CHECK(has_sc(&b) == S_OK && b, "a scheme handler now");
    CHECK(is_sc(L"TTWAVE1037:", &b) == S_OK && b, "scheme, any case, with the colon");
    CHECK(is_sc(L"ttwave1037", &b) == S_OK && b, "scheme without the colon");
    CHECK(is_sc(L"ttwave", &b) == S_OK && !b, "another scheme");
    CHECK(has_bs(&b) == S_OK && !b, "still no byte stream handler");
    CHECK(reg_bs(L".tt1037", L"video/x-tt1037", act) == S_OK, "register a byte stream handler");
    CHECK(has_bs(&b) == S_OK && b, "a byte stream handler now");
    CHECK(is_mime(L"VIDEO/X-TT1037", &b) == S_OK && b, "its MIME type, any case");
    CHECK(is_mime(L"video/x-tt", &b) == S_OK && !b, "another MIME type");
    CHECK(reg_bs(L".tt1037b", NULL, act) == S_OK, "register an extension-only byte stream handler");
    b = TRUE;
    CHECK(is_mime(L"", &b) == S_OK && !b, "an empty MIME type names no handler");
    b = TRUE;
    CHECK(is_sc(L":", &b) == S_OK && !b, "an empty scheme names no handler");
    IMFActivate_Release(act);
    BALANCED(has_bs, 0);
    BALANCED(has_sc, 0);
    BALANCED(is_mime, 0, 0);
    BALANCED(is_sc, 0, 0);
}

static void test_clear_local_mfts(void)
{
    clear_t clr = (clear_t)gp("mfplat.dll", "MFClearLocalMFTs");
    mft_reg_clsid_t reg = (mft_reg_clsid_t)gp("mfplat.dll", "MFTRegisterLocalByCLSID");
    mft_unreg_clsid_t unreg = (mft_unreg_clsid_t)gp("mfplat.dll", "MFTUnregisterLocalByCLSID");
    CHECK(clr && reg && unreg, "MFClearLocalMFTs exported");
    if (!clr || !reg || !unreg) return;
    static const GUID clsid = { 0x5e1d6c2a, 0x7b3f, 0x4a10, { 0x9c, 0x8d, 0x10, 0x37, 0xa0, 0, 0, 0x21 } };
    CHECK(reg(&clsid, &MFT_CATEGORY_VIDEO_EFFECT_, L"tt1037", 0, 0, NULL, 0, NULL) == S_OK, "register a local MFT");
    CHECK(unreg(clsid) == S_OK, "it is there");
    CHECK(reg(&clsid, &MFT_CATEGORY_VIDEO_EFFECT_, L"tt1037", 0, 0, NULL, 0, NULL) == S_OK, "register it again");
    CHECK(clr() == S_OK, "MFClearLocalMFTs");
    CHECK(unreg(clsid) == (HRESULT)0x80070490, "cleared: HRESULT_FROM_WIN32(ERROR_NOT_FOUND)");
    CHECK(clr() == S_OK, "nothing to clear");
    BALANCED(clr);
}

static void test_mf(void)
{
    mfstartup_t start = (mfstartup_t)gp("mfplat.dll", "MFStartup");
    CHECK(start && start(0x00020070 /* MF_VERSION */, 0) == S_OK, "MFStartup");
    test_stream_on_bytestream();
    test_local_handlers();
    test_clear_local_mfts();
}

/* ------------------------------------------------------------------ sfc */
typedef struct { WCHAR FileName[MAX_PATH]; DWORD FileNumber; } PROTECTED_FILE_DATA_;
typedef BOOL (WINAPI *sfc_isprot_t)(HANDLE, const WCHAR *);
typedef BOOL (WINAPI *sfc_next_t)(HANDLE, PROTECTED_FILE_DATA_ *);
static void test_sfc(void)
{
    sfc_isprot_t isprot = (sfc_isprot_t)gp("sfc.dll", "SfcIsFileProtected");
    sfc_next_t next = (sfc_next_t)gp("sfc.dll", "SfcGetNextProtectedFile");
    CHECK(isprot && next, "sfc exports");
    if (!isprot || !next) return;
    WCHAR sys[MAX_PATH], k32[MAX_PATH + 16], tmpf[MAX_PATH], tmpd[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    swprintf(k32, MAX_PATH + 16, L"%ls\\kernel32.dll", sys);
    CHECK(isprot(NULL, k32), "%ls is protected", k32);
    WCHAR k32x[MAX_PATH + 20];
    swprintf(k32x, MAX_PATH + 20, L"\\\\?\\%ls", k32);
    CHECK(isprot(NULL, k32x), "%ls (extended-length) is protected", k32x);
    SetLastError(0xdeadbeef);
    CHECK(!isprot(NULL, L"C:\\windows\\system32\\tt1037-no-such.dll") && GetLastError() == ERROR_FILE_NOT_FOUND, "a missing system file");
    GetTempPathW(MAX_PATH, tmpd);
    GetTempFileNameW(tmpd, L"tt", 0, tmpf);
    SetLastError(0xdeadbeef);
    CHECK(!isprot(NULL, tmpf) && GetLastError() == ERROR_FILE_NOT_FOUND, "a temp file is not protected");
    DeleteFileW(tmpf);
    SetLastError(0xdeadbeef);
    CHECK(!isprot(NULL, NULL) && GetLastError() == ERROR_BAD_ARGUMENTS, "NULL name");

    /* Win11 26100 (Vista+ WRP): SfcGetNextProtectedFile always fails with ERROR_NO_MORE_FILES */
    SetLastError(0xdeadbeef);
    CHECK(!next(NULL, NULL) && GetLastError() == ERROR_NO_MORE_FILES, "SfcGetNextProtectedFile NULL");
    PROTECTED_FILE_DATA_ d;
    memset(&d, 0, sizeof d);
    SetLastError(0xdeadbeef);
    CHECK(!next(NULL, &d) && GetLastError() == ERROR_NO_MORE_FILES && d.FileNumber == 0,
          "SfcGetNextProtectedFile(0) -> ERROR_NO_MORE_FILES");
    d.FileNumber = 0xFFFFFFF0u;
    SetLastError(0xdeadbeef);
    CHECK(!next(NULL, &d) && GetLastError() == ERROR_NO_MORE_FILES, "an index past the end");
    BALANCED(isprot, 0, (DWORD)(ULONG_PTR)k32);
    BALANCED(next, 0, 0);
}

int main(void)
{
    test_msi();
    test_mf();
    test_sfc();
    if (g_fail) {
        printf("WAVE_1037 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1037 OK\n");
    return 0;
}
