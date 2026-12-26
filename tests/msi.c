/* Windows Installer (msi.dll, msiexec.exe) and cabinet.dll FDI. The packages are written with the
 * database API itself (CREATE TABLE / INSERT / _Streams / summary information / commit), with
 * cabinets from tests/make_cab.py, then queried, opened as packages and installed, repaired,
 * upgraded and removed: files (MSZIP across blocks and folders, stored external cabinets),
 * registry, shortcuts, conditions, custom actions (immediate and deferred), launch conditions,
 * AppSearch, product registration and the product query API, msiexec's command line.
 *   msi.exe                    the tests
 *   msi.exe write PATH         write the query test database to PATH (cross-checked with msiinfo)
 *   msi.exe wixl PATH          query, install and remove a package built by wixl (msitools)
 *   msi.exe services G D B     service actions of tests/msi_svc.wxs packages (a service, a driver, a failing one)
 *   msi.exe names              registry keys that would name another key (a prefix of its own: tests/own_prefix.h)
 *   msi.exe sandbox            msiexec started from a sandbox has no more rights than the sandbox
 *   msi.exe camarker PATH      (deferred custom action) write PATH
 *   msi.exe caserver PATH      DLL custom actions of both architectures (tests/msi_ca.c, tests/msi_ca.wxs):
 *                              the other architecture's run in a custom action server */
#define _WIN32_WINNT 0x0A00
#define _WIN32_MSI 500
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <winsock2.h>
#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <fdi.h>
#include <fci.h>
#include <restartmanager.h>
#include <shlobj.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <sddl.h>
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include "own_prefix.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKR(e, v) do { UINT r_ = (UINT)(e); if (r_ != (UINT)(v)) { printf("FAIL line %d: %s = %u, expected %u\n", __LINE__, #e, r_, (UINT)(v)); fails++; } } while (0)

static char dir[MAX_PATH], selfexe[MAX_PATH], testdir[MAX_PATH];

#define PRODUCT  "{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F405161}"
#define PRODUCT2 "{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F405162}"
#define UPGRADE  "{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F40AAAA}"
#define COMP_MAIN "{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9001}"

static void path(char *out, const char *name) { snprintf(out, MAX_PATH, "%s\\%s", testdir, name); }

static UINT sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v;
    UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (r) { printf("  query failed (%u): %s\n", r, q); return r; }
    r = MsiViewExecute(v, 0);
    if (r) printf("  execute failed (%u): %s\n", r, q);
    MsiViewClose(v);
    MsiCloseHandle(v);
    return r;
}
static UINT sqlf(MSIHANDLE db, const char *fmt, ...)
{
    char q[2048];
    va_list a;
    va_start(a, fmt);
    vsnprintf(q, sizeof q, fmt, a);
    va_end(a);
    return sql(db, q);
}
static BOOL file_text(const char *p, char *buf, int n)
{
    FILE *f = fopen(p, "rb");
    if (!f) return FALSE;
    int got = (int)fread(buf, 1, n - 1, f);
    buf[got < 0 ? 0 : got] = 0;
    fclose(f);
    return TRUE;
}
static long file_size(const char *p) { struct _stat st; return _stat(p, &st) ? -1 : (long)st.st_size; }
static BOOL exists(const char *p) { return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; }
static void put_text(const char *p, const char *text)
{
    FILE *f = fopen(p, "wb");
    if (f) { fputs(text, f); fclose(f); }
}
/* every directory of the path up to (not including) its last component, as mkdir -p */
static void make_parents(const char *p)
{
    char b[MAX_PATH];
    snprintf(b, sizeof b, "%s", p);
    for (char *s = b + 3; (s = strchr(s, '\\')); *s++ = '\\') { *s = 0; CreateDirectoryA(b, NULL); }
}
static BOOL reg_str(HKEY root, const char *key, const char *name, char *out, DWORD n)
{
    return RegGetValueA(root, key, name, RRF_RT_ANY, NULL, out, &n) == ERROR_SUCCESS;
}
/* in one WOW64 registry view: the test package's components are 32-bit (no msidbComponentAttributes64bit),
 * so their Registry rows land in the 32-bit view even from an x64 package; the x64 package's Uninstall key
 * is in the 64-bit view (as Windows Installer does) */
static BOOL reg_str32(HKEY root, const char *key, const char *name, char *out, DWORD n)
{
    return RegGetValueA(root, key, name, RRF_RT_ANY | RRF_SUBKEY_WOW6432KEY, NULL, out, &n) == ERROR_SUCCESS;
}
static BOOL reg_str64(HKEY root, const char *key, const char *name, char *out, DWORD n)
{
    return RegGetValueA(root, key, name, RRF_RT_ANY | RRF_SUBKEY_WOW6464KEY, NULL, out, &n) == ERROR_SUCCESS;
}
static void reg_delete_tree32(const char *key)
{
    HKEY k;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0, KEY_ALL_ACCESS | KEY_WOW64_32KEY, &k)) return;
    RegDeleteTreeA(k, NULL);
    RegCloseKey(k);
    RegDeleteKeyExA(HKEY_LOCAL_MACHINE, key, KEY_WOW64_32KEY, 0);
}
static void copy_fixture(const char *name)
{
    char from[MAX_PATH], to[MAX_PATH];
    snprintf(from, MAX_PATH, "%s\\%s", dir, name);
    path(to, name);
    CopyFileA(from, to, FALSE);
}
static UINT stream_insert(MSIHANDLE db, const char *name, const char *file)
{
    MSIHANDLE rec = MsiCreateRecord(2), v;
    MsiRecordSetStringA(rec, 1, name);
    UINT r = MsiRecordSetStreamA(rec, 2, file);
    if (!r) r = MsiDatabaseOpenViewA(db, "INSERT INTO `_Streams` (`Name`, `Data`) VALUES (?, ?)", &v);
    if (!r) { r = MsiViewExecute(v, rec); MsiViewClose(v); MsiCloseHandle(v); }
    MsiCloseHandle(rec);
    return r;
}
static void set_suminfo(MSIHANDLE db, const char *tmpl, const char *pkgcode, int words)
{
    MSIHANDLE si;
    CHECKR(MsiGetSummaryInformationA(db, NULL, 10, &si), 0);
    CHECKR(MsiSummaryInfoSetPropertyA(si, 1 /* PID_CODEPAGE */, VT_I2, 1252, NULL, NULL), 0);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_TITLE, VT_LPSTR, 0, NULL, "Installation Database"), 0);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_TEMPLATE, VT_LPSTR, 0, NULL, tmpl), 0);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_REVNUMBER, VT_LPSTR, 0, NULL, pkgcode), 0);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_PAGECOUNT, VT_I4, 200, NULL, NULL), 0);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_WORDCOUNT, VT_I4, words, NULL, NULL), 0);
    CHECKR(MsiSummaryInfoPersist(si), 0);
    MsiCloseHandle(si);
}

/* ------------------------------------------------------------------ records */

static void test_records(void)
{
    char buf[64];
    WCHAR wbuf[64];
    DWORD n;
    MSIHANDLE r = MsiCreateRecord(3);
    CHECK(r != 0);
    CHECKR(MsiRecordGetFieldCount(r), 3);
    CHECKR(MsiRecordGetFieldCount(0xDEAD), (UINT)-1);
    CHECK(MsiRecordIsNull(r, 1));
    CHECK(MsiRecordIsNull(r, 7));                 /* out of range: null */
    CHECKR(MsiRecordSetInteger(r, 1, 42), 0);
    CHECKR(MsiRecordSetInteger(r, 4, 1), ERROR_INVALID_PARAMETER);
    CHECKR(MsiRecordSetInteger(0xDEAD, 1, 1), ERROR_INVALID_HANDLE);
    CHECK(MsiRecordGetInteger(r, 1) == 42);
    CHECK(MsiRecordGetInteger(r, 2) == MSI_NULL_INTEGER);
    CHECK(MsiRecordGetInteger(r, 9) == MSI_NULL_INTEGER);
    CHECKR(MsiRecordDataSize(r, 1), sizeof(int));
    n = sizeof buf;
    CHECKR(MsiRecordGetStringA(r, 1, buf, &n), 0);   /* integers read as decimal */
    CHECK(!strcmp(buf, "42") && n == 2);
    CHECKR(MsiRecordSetStringA(r, 2, "hello"), 0);
    CHECKR(MsiRecordSetStringA(r, 5, "x"), ERROR_INVALID_PARAMETER);
    CHECKR(MsiRecordDataSize(r, 2), 5);
    n = 3;
    CHECKR(MsiRecordGetStringA(r, 2, buf, &n), ERROR_MORE_DATA);
    CHECK(n == 5 && !strcmp(buf, "he"));
    n = 0;
    CHECKR(MsiRecordGetStringW(r, 2, NULL, &n), 0);
    CHECK(n == 5);
    n = 64;
    CHECKR(MsiRecordGetStringW(r, 2, wbuf, &n), 0);
    CHECK(!wcscmp(wbuf, L"hello"));
    CHECKR(MsiRecordSetStringA(r, 3, "123"), 0);
    CHECK(MsiRecordGetInteger(r, 3) == 123);     /* numeric strings convert */
    CHECK(MsiRecordGetInteger(r, 2) == MSI_NULL_INTEGER);
    CHECKR(MsiRecordSetStringA(r, 3, ""), 0);
    CHECK(MsiRecordIsNull(r, 3));                 /* "" is null */
    /* MsiFormatRecord without a package ([\[] is literal without a package handle on Windows) */
    MsiRecordSetStringA(r, 0, "a [1] b [2] c [3]{ x[3]x}{ y[1]y}[\\[]");
    n = sizeof buf;
    CHECKR(MsiFormatRecordA(0, r, buf, &n), 0);
    CHECK(!strcmp(buf, "a 42 b hello c  y42y[\\[]"));
    MsiRecordSetStringA(r, 0, NULL);
    n = sizeof buf;
    CHECKR(MsiFormatRecordA(0, r, buf, &n), 0);   /* no template: "1: v 2: v " */
    CHECK(!strcmp(buf, "1: 42 2: hello 3:  "));   /* every field, as Windows (and Wine) do */
    CHECKR(MsiFormatRecordA(0, 0xDEAD, buf, &n), ERROR_INVALID_HANDLE);
    CHECKR(MsiRecordClearData(r), 0);
    CHECK(MsiRecordIsNull(r, 1) && MsiRecordIsNull(r, 2));
    CHECKR(MsiRecordClearData(0xDEAD), ERROR_INVALID_HANDLE);
    /* streams */
    char big[MAX_PATH];
    snprintf(big, MAX_PATH, "%s\\msi_big.bin", dir);
    CHECKR(MsiRecordSetStreamA(r, 1, big), 0);
    CHECKR(MsiRecordDataSize(r, 1), 100000);
    n = 0;
    CHECKR(MsiRecordGetStringA(r, 1, buf, &n), 1804);   /* ERROR_INVALID_DATATYPE */
    n = 10;
    CHECKR(MsiRecordReadStream(r, 1, buf, &n), 0);
    CHECK(n == 10 && !memcmp(buf, "line 00000", 10));
    n = 6;
    CHECKR(MsiRecordReadStream(r, 1, buf, &n), 0);       /* continues where it stopped */
    CHECK(n == 6 && !memcmp(buf, "0 of t", 6));
    CHECKR(MsiRecordSetStreamA(r, 1, NULL), 0);          /* rewind */
    n = 4;
    CHECKR(MsiRecordReadStream(r, 1, buf, &n), 0);
    CHECK(!memcmp(buf, "line", 4));
    CHECKR(MsiRecordReadStream(r, 1, buf, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiRecordSetStreamA(r, 2, "C:\\does\\not\\exist.bin"), ERROR_FILE_NOT_FOUND);
    CHECKR(MsiCloseHandle(r), 0);
    CHECKR(MsiCloseHandle(r), ERROR_INVALID_HANDLE);
    CHECKR(MsiCloseHandle(0), 0);
}

/* ------------------------------------------------------------------ databases and SQL */

static MSIHANDLE write_query_db(const char *p)
{
    MSIHANDLE db;
    DeleteFileA(p);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db), 0);
    CHECKR(sql(db, "CREATE TABLE `Fruit` (`Name` CHAR(32) NOT NULL, `Color` CHAR(32), `Count` SHORT, `Weight` LONG PRIMARY KEY `Name`)"), 0);
    CHECKR(sql(db, "CREATE TABLE `Color` (`Color` CHAR(32) NOT NULL, `Hex` CHAR(8) PRIMARY KEY `Color`)"), 0);
    CHECKR(sql(db, "CREATE TABLE `Blob` (`Key` CHAR(16) NOT NULL, `Data` OBJECT PRIMARY KEY `Key`)"), 0);
    CHECKR(sql(db, "INSERT INTO `Fruit` (`Name`, `Color`, `Count`, `Weight`) VALUES ('apple', 'red', 3, 150000)"), 0);
    CHECKR(sql(db, "INSERT INTO `Fruit` (`Name`, `Color`, `Count`, `Weight`) VALUES ('banana', 'yellow', 12, -5)"), 0);
    CHECKR(sql(db, "INSERT INTO `Fruit` (`Name`, `Color`, `Count`) VALUES ('cherry', 'red', 40)"), 0);
    CHECKR(sql(db, "INSERT INTO `Fruit` (`Name`, `Count`) VALUES ('date', 7)"), 0);
    CHECKR(sql(db, "INSERT INTO `Color` (`Color`, `Hex`) VALUES ('red', 'FF0000')"), 0);
    CHECKR(sql(db, "INSERT INTO `Color` (`Color`, `Hex`) VALUES ('yellow', 'FFFF00')"), 0);
    /* duplicate primary key */
    CHECKR(sql(db, "INSERT INTO `Fruit` (`Name`, `Count`) VALUES ('apple', 1)"), ERROR_FUNCTION_FAILED);
    /* a binary column through a parameter record */
    MSIHANDLE rec = MsiCreateRecord(2), v;
    char big[MAX_PATH];
    snprintf(big, MAX_PATH, "%s\\msi_big.bin", dir);
    MsiRecordSetStringA(rec, 1, "big");
    MsiRecordSetStreamA(rec, 2, big);
    CHECKR(MsiDatabaseOpenViewA(db, "INSERT INTO `Blob` (`Key`, `Data`) VALUES (?, ?)", &v), 0);
    CHECKR(MsiViewExecute(v, rec), 0);
    MsiViewClose(v); MsiCloseHandle(v); MsiCloseHandle(rec);
    CHECKR(stream_insert(db, "rawstream", big), 0);
    set_suminfo(db, "Intel;1033", "{11111111-2222-3333-4444-555555555555}", 2);
    CHECKR(MsiDatabaseCommit(db), 0);
    return db;
}

static int fetch_all(MSIHANDLE db, const char *q, char *out, size_t n)
{
    MSIHANDLE v, r;
    int rows = 0;
    out[0] = 0;
    if (MsiDatabaseOpenViewA(db, q, &v)) return -1;
    if (MsiViewExecute(v, 0)) { MsiCloseHandle(v); return -2; }
    while (!MsiViewFetch(v, &r)) {
        UINT c = MsiRecordGetFieldCount(r);
        for (UINT i = 1; i <= c; i++) {
            char b[256]; DWORD l = sizeof b;
            if (MsiRecordIsNull(r, i)) strcpy(b, "~");
            else if (MsiRecordGetStringA(r, i, b, &l)) strcpy(b, "<stream>");
            strncat(out, b, n - strlen(out) - 1);
            strncat(out, i < c ? "," : ";", n - strlen(out) - 1);
        }
        MsiCloseHandle(r);
        rows++;
    }
    MsiViewClose(v);
    MsiCloseHandle(v);
    return rows;
}

static void test_database(void)
{
    char p[MAX_PATH], out[1024], buf[256];
    DWORD n;
    MSIHANDLE db, v, r, si;
    path(p, "query.msi");
    MsiCloseHandle(write_query_db(p));
    /* errors */
    CHECKR(MsiOpenDatabaseA("C:\\no\\such\\file.msi", MSIDBOPEN_READONLY, &db), ERROR_OPEN_FAILED);
    CHECKR(MsiOpenDatabaseA(p, (LPCSTR)7, &db), ERROR_INVALID_PARAMETER);
    CHECKR(MsiOpenDatabaseA(NULL, MSIDBOPEN_READONLY, &db), ERROR_INVALID_PARAMETER);
    char notmsi[MAX_PATH];
    snprintf(notmsi, MAX_PATH, "%s\\msi_big.bin", dir);
    CHECKR(MsiOpenDatabaseA(notmsi, MSIDBOPEN_READONLY, &db), ERROR_INSTALL_PACKAGE_INVALID);
    CHECKR(MsiVerifyPackageA(p), 0);
    CHECKR(MsiVerifyPackageA(notmsi), ERROR_INSTALL_PACKAGE_INVALID);

    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_READONLY, &db), 0);
    CHECK(MsiGetDatabaseState(db) == MSIDBSTATE_READ);
    CHECK(MsiGetDatabaseState(0xDEAD) == MSIDBSTATE_ERROR);
    CHECKR(fetch_all(db, "SELECT `Name`, `Color`, `Count`, `Weight` FROM `Fruit`", out, sizeof out), 4);
    CHECK(!strcmp(out, "apple,red,3,150000;banana,yellow,12,-5;cherry,red,40,~;date,~,7,~;"));
    CHECKR(fetch_all(db, "SELECT * FROM Fruit WHERE Color = 'red' AND Count > 10", out, sizeof out), 1);
    CHECK(!strcmp(out, "cherry,red,40,~;"));
    CHECKR(fetch_all(db, "SELECT `Name` FROM `Fruit` WHERE `Color` IS NULL OR `Count` < 4 ORDER BY `Count`", out, sizeof out), 2);
    CHECK(!strcmp(out, "apple;date;"));
    CHECKR(fetch_all(db, "SELECT `Name` FROM `Fruit` WHERE `Color` IS NOT NULL ORDER BY `Count`", out, sizeof out), 3);
    CHECK(!strcmp(out, "apple;banana;cherry;"));
    CHECKR(fetch_all(db, "SELECT DISTINCT `Color` FROM `Fruit` WHERE `Color` <> 'yellow'", out, sizeof out), 2);
    CHECK(!strcmp(out, "red;~;"));   /* NULL <> 'yellow' holds */
    /* a join, with an index on the inner table */
    CHECKR(fetch_all(db, "SELECT `Fruit`.`Name`, `Color`.`Hex` FROM `Fruit`, `Color` WHERE `Fruit`.`Color` = `Color`.`Color` ORDER BY `Fruit`.`Name`", out, sizeof out), 3);
    CHECK(!strcmp(out, "apple,FF0000;banana,FFFF00;cherry,FF0000;"));
    /* parameters */
    r = MsiCreateRecord(1);
    MsiRecordSetStringA(r, 1, "banana");
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT `Count` FROM `Fruit` WHERE `Name` = ?", &v), 0);
    CHECKR(MsiViewFetch(v, &si), ERROR_FUNCTION_FAILED);   /* not executed */
    CHECKR(MsiViewExecute(v, r), 0);
    MSIHANDLE row;
    CHECKR(MsiViewFetch(v, &row), 0);
    CHECK(MsiRecordGetInteger(row, 1) == 12);
    MsiCloseHandle(row);
    CHECKR(MsiViewFetch(v, &row), ERROR_NO_MORE_ITEMS);
    CHECKR(MsiViewExecute(v, 0xDEAD), ERROR_INVALID_HANDLE);
    /* column info */
    MSIHANDLE ci;
    CHECKR(MsiViewGetColumnInfo(v, MSICOLINFO_NAMES, &ci), 0);
    n = sizeof buf; MsiRecordGetStringA(ci, 1, buf, &n);
    CHECK(!strcmp(buf, "Count"));
    MsiCloseHandle(ci);
    CHECKR(MsiViewGetColumnInfo(v, MSICOLINFO_TYPES, &ci), 0);
    n = sizeof buf; MsiRecordGetStringA(ci, 1, buf, &n);
    CHECK(!strcmp(buf, "I2"));
    MsiCloseHandle(ci);
    CHECKR(MsiViewGetColumnInfo(v, 7, &ci), ERROR_INVALID_PARAMETER);
    n = sizeof buf;
    CHECK(MsiViewGetErrorA(v, buf, &n) == MSIDBERROR_NOERROR);
    CHECK(MsiViewGetErrorA(v, buf, NULL) == MSIDBERROR_INVALIDARG);
    MsiViewClose(v); MsiCloseHandle(v); MsiCloseHandle(r);
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT `Count` FROM `Fruit`", &v), 0);
    CHECKR(MsiViewGetColumnInfo(v, MSICOLINFO_TYPES, &ci), 0);
    MsiCloseHandle(ci); MsiCloseHandle(v);
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT `Name`, `Color`, `Weight` FROM `Fruit`", &v), 0);
    CHECKR(MsiViewGetColumnInfo(v, MSICOLINFO_TYPES, &ci), 0);
    char types[64] = "";
    for (int i = 1; i <= 3; i++) { n = sizeof buf; MsiRecordGetStringA(ci, i, buf, &n); strcat(types, buf); strcat(types, " "); }
    CHECK(!strcmp(types, "s32 S32 I4 "));
    MsiCloseHandle(ci); MsiCloseHandle(v);
    /* syntax and missing objects */
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT FROM", &v), ERROR_BAD_QUERY_SYNTAX);
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT * FROM `Nope`", &v), ERROR_BAD_QUERY_SYNTAX);
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT `Nope` FROM `Fruit`", &v), ERROR_BAD_QUERY_SYNTAX);
    CHECKR(MsiDatabaseOpenViewA(0xDEAD, "SELECT * FROM `Fruit`", &v), ERROR_INVALID_HANDLE);
    /* primary keys, persistence */
    CHECKR(MsiDatabaseGetPrimaryKeysA(db, "Fruit", &r), 0);
    CHECKR(MsiRecordGetFieldCount(r), 1);
    n = sizeof buf; MsiRecordGetStringA(r, 0, buf, &n); CHECK(!strcmp(buf, "Fruit"));
    n = sizeof buf; MsiRecordGetStringA(r, 1, buf, &n); CHECK(!strcmp(buf, "Name"));
    MsiCloseHandle(r);
    CHECKR(MsiDatabaseGetPrimaryKeysA(db, "Nope", &r), ERROR_INVALID_TABLE);
    CHECK(MsiDatabaseIsTablePersistentA(db, "Fruit") == MSICONDITION_TRUE);
    CHECK(MsiDatabaseIsTablePersistentA(db, "Nope") == MSICONDITION_NONE);
    CHECK(MsiDatabaseIsTablePersistentA(0xDEAD, "Fruit") == MSICONDITION_ERROR);
    /* a temporary table and temporary rows in a read-only database */
    CHECKR(sql(db, "CREATE TABLE `Temp` (`K` CHAR(8) NOT NULL TEMPORARY, `V` SHORT TEMPORARY PRIMARY KEY `K`) HOLD"), 0);
    CHECK(MsiDatabaseIsTablePersistentA(db, "Temp") == MSICONDITION_FALSE);
    CHECKR(sql(db, "INSERT INTO `Fruit` (`Name`, `Count`) VALUES ('elder', 1) TEMPORARY"), 0);
    CHECKR(fetch_all(db, "SELECT `Name` FROM `Fruit` WHERE `Name` = 'elder'", out, sizeof out), 1);
    /* binary columns and _Streams */
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT `Data` FROM `Blob` WHERE `Key` = 'big'", &v), 0);
    MsiViewExecute(v, 0);
    CHECKR(MsiViewFetch(v, &r), 0);
    CHECKR(MsiRecordDataSize(r, 1), 100000);
    n = 4; MsiRecordReadStream(r, 1, buf, &n);
    CHECK(n == 4 && !memcmp(buf, "line", 4));
    MsiCloseHandle(r); MsiViewClose(v); MsiCloseHandle(v);
    CHECKR(fetch_all(db, "SELECT `Name` FROM `_Streams` WHERE `Name` = 'rawstream'", out, sizeof out), 1);
    CHECKR(fetch_all(db, "SELECT `Name` FROM `_Tables` WHERE `Name` = 'Color'", out, sizeof out), 1);
    CHECKR(fetch_all(db, "SELECT `Name`, `Number` FROM `_Columns` WHERE `Table` = 'Fruit' AND `Number` = 4", out, sizeof out), 1);
    CHECK(!strcmp(out, "Weight,4;"));
    /* summary information */
    UINT count = 0, type; INT iv; FILETIME ft;
    CHECKR(MsiGetSummaryInformationA(db, NULL, 0, &si), 0);
    CHECKR(MsiSummaryInfoGetPropertyCount(si, &count), 0);
    CHECK(count == 6);
    n = sizeof buf;
    CHECKR(MsiSummaryInfoGetPropertyA(si, PIDSI_TEMPLATE, &type, &iv, &ft, buf, &n), 0);
    CHECK(type == VT_LPSTR && !strcmp(buf, "Intel;1033") && n == 10);
    CHECKR(MsiSummaryInfoGetPropertyA(si, PIDSI_WORDCOUNT, &type, &iv, &ft, buf, &n), 0);
    CHECK(type == VT_I4 && iv == 2);
    CHECKR(MsiSummaryInfoGetPropertyA(si, PIDSI_AUTHOR, &type, &iv, &ft, buf, &n), 0);
    CHECK(type == VT_EMPTY);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_AUTHOR, VT_LPSTR, 0, NULL, "x"), ERROR_FUNCTION_FAILED);   /* no updates allowed */
    CHECKR(MsiSummaryInfoGetPropertyCount(0xDEAD, &count), ERROR_INVALID_HANDLE);
    MsiCloseHandle(si);
    CHECKR(MsiGetSummaryInformationA(db, NULL, 5, &si), 0);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_PAGECOUNT, VT_LPSTR, 0, NULL, "x"), ERROR_DATATYPE_MISMATCH);
    CHECKR(MsiSummaryInfoSetPropertyA(si, 99, VT_I4, 1, NULL, NULL), ERROR_UNKNOWN_PROPERTY);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_AUTHOR, VT_LPSTR, 0, NULL, "Me"), 0);
    CHECKR(MsiSummaryInfoPersist(si), ERROR_FUNCTION_FAILED);   /* read-only database */
    MsiCloseHandle(si);
    CHECKR(MsiCloseHandle(db), 0);
    /* summary information by path, written back */
    CHECKR(MsiGetSummaryInformationA(0, p, 5, &si), 0);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_AUTHOR, VT_LPSTR, 0, NULL, "Titania"), 0);
    CHECKR(MsiSummaryInfoPersist(si), 0);
    MsiCloseHandle(si);
    CHECKR(MsiGetSummaryInformationA(0, p, 0, &si), 0);
    n = sizeof buf;
    CHECKR(MsiSummaryInfoGetPropertyA(si, PIDSI_AUTHOR, &type, &iv, &ft, buf, &n), 0);
    CHECK(type == VT_LPSTR && !strcmp(buf, "Titania"));
    MsiCloseHandle(si);
    CHECKR(MsiGetSummaryInformationA(0, "C:\\no\\such.msi", 0, &si), ERROR_OPEN_FAILED);
    /* modify through a transacted handle, commit, reopen */
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_TRANSACT, &db), 0);
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT `Name`, `Count` FROM `Fruit` WHERE `Name` = 'date'", &v), 0);
    MsiViewExecute(v, 0);
    CHECKR(MsiViewFetch(v, &r), 0);
    MsiRecordSetInteger(r, 2, 99);
    CHECKR(MsiViewModify(v, MSIMODIFY_UPDATE, r), 0);
    MsiRecordSetStringA(r, 1, "fig");
    CHECKR(MsiViewModify(v, MSIMODIFY_INSERT, r), 0);
    CHECKR(MsiViewModify(v, MSIMODIFY_INSERT, r), ERROR_FUNCTION_FAILED);   /* exists now */
    MsiRecordSetInteger(r, 2, 5);
    CHECKR(MsiViewModify(v, MSIMODIFY_ASSIGN, r), 0);
    CHECKR(MsiViewModify(v, 42, r), ERROR_INVALID_DATA);
    MsiCloseHandle(r);
    r = MsiCreateRecord(2);
    CHECKR(MsiViewModify(v, MSIMODIFY_UPDATE, r), ERROR_FUNCTION_FAILED);   /* not a fetched record */
    MsiRecordSetStringA(r, 1, "banana");
    CHECKR(MsiViewModify(v, MSIMODIFY_DELETE, r), 0);
    MsiCloseHandle(r);
    MsiViewClose(v); MsiCloseHandle(v);
    CHECKR(sql(db, "UPDATE `Fruit` SET `Weight` = 7 WHERE `Name` = 'cherry'"), 0);
    CHECKR(sql(db, "DELETE FROM `Fruit` WHERE `Name` = 'apple'"), 0);
    CHECK(MsiGetDatabaseState(db) == MSIDBSTATE_WRITE);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_READONLY, &db), 0);
    CHECKR(fetch_all(db, "SELECT `Name`, `Count`, `Weight` FROM `Fruit` ORDER BY `Name`", out, sizeof out), 3);
    CHECK(!strcmp(out, "cherry,40,7;date,99,~;fig,5,~;"));
    CHECKR(fetch_all(db, "SELECT `Key` FROM `Blob`", out, sizeof out), 1);
    MsiCloseHandle(db);
    CHECKR(MsiDatabaseCommit(0xDEAD), ERROR_INVALID_HANDLE);
}

/* ------------------------------------------------------------------ packages */

/* ------------------------------------------------------------------ the compound file under the database (review 154) */

static UINT stream_from_bytes(MSIHANDLE db, const char *name, const void *d, DWORD n)
{
    char f[MAX_PATH];
    path(f, "stream.tmp");
    FILE *fp = fopen(f, "wb");
    if (!fp) return ERROR_OPEN_FAILED;
    fwrite(d, 1, n, fp);
    fclose(fp);
    return stream_insert(db, name, f);
}
static int stream_equals(MSIHANDLE db, const char *name, const BYTE *d, DWORD n)
{
    MSIHANDLE v, r;
    char q[256];
    int ok = 0;
    snprintf(q, sizeof q, "SELECT `Data` FROM `_Streams` WHERE `Name` = '%s'", name);
    if (MsiDatabaseOpenViewA(db, q, &v)) return 0;
    if (!MsiViewExecute(v, 0) && !MsiViewFetch(v, &r)) {
        BYTE *b = malloc(n + 16);
        DWORD got = n + 16;
        ok = !MsiRecordReadStream(r, 1, (char *)b, &got) && got == n && !memcmp(b, d, n);
        free(b);
        MsiCloseHandle(r);
    }
    MsiViewClose(v); MsiCloseHandle(v);
    return ok;
}
static void fill_bytes(BYTE *b, DWORD n, unsigned seed) { for (DWORD i = 0; i < n; i++) b[i] = (BYTE)(seed * 131 + i * 7 + (i >> 12)); }
static BYTE *load(const char *p, DWORD *n)
{
    FILE *f = fopen(p, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); *n = (DWORD)ftell(f); fseek(f, 0, SEEK_SET);
    BYTE *b = malloc(*n);
    if (fread(b, 1, *n, f) != *n) { free(b); b = NULL; }
    fclose(f);
    return b;
}
static void save(const char *p, const BYTE *b, DWORD n) { FILE *f = fopen(p, "wb"); if (f) { fwrite(b, 1, n, f); fclose(f); } }
static DWORD rd32le(const BYTE *p) { return p[0] | p[1] << 8 | p[2] << 16 | (DWORD)p[3] << 24; }
/* the byte offsets of the directory entries (small files: the header's FAT sectors) */
static int dir_entries(const BYTE *b, DWORD n, DWORD *offs, int cap)
{
    DWORD shift = b[0x1E] | b[0x1F] << 8, ss = 1u << shift, per = ss / 4, nfat = rd32le(b + 0x2C), s = rd32le(b + 0x30);
    int k = 0;
    for (int guard = 0; s < 0xFFFFFFFA && guard < 10000; guard++) {
        for (DWORD e = 0; e < ss / 128 && k < cap; e++) offs[k++] = ((s + 1) << shift) + e * 128;
        DWORD fi = s / per;
        if (fi >= nfat || fi >= 109) break;
        DWORD fs = rd32le(b + 0x4C + fi * 4);
        if (((fs + 1) << shift) + ss > n) break;
        s = rd32le(b + ((fs + 1) << shift) + (s % per) * 4);
    }
    return k;
}

static void test_compound_file(void)
{
    char p[MAX_PATH], p4[MAX_PATH], q[MAX_PATH], out[1024], want[1024];
    MSIHANDLE db;
    static BYTE big[8u << 20], grow[6000];
    /* an MSI over 7 MB: more than the header's 109 FAT sectors (DIFAT), written and read back */
    path(p, "big.msi");
    DeleteFileA(p);
    fill_bytes(big, sizeof big, 1);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db), 0);
    CHECKR(sql(db, "CREATE TABLE `T` (`K` CHAR(16) NOT NULL PRIMARY KEY `K`)"), 0);
    CHECKR(stream_from_bytes(db, "big", big, sizeof big), 0);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    CHECK(file_size(p) > (long)sizeof big);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_TRANSACT, &db), 0);
    CHECK(stream_equals(db, "big", big, sizeof big));
    CHECKR(sql(db, "INSERT INTO `T` (`K`) VALUES ('one')"), 0);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_READONLY, &db), 0);
    CHECK(stream_equals(db, "big", big, sizeof big));
    CHECKR(fetch_all(db, "SELECT `K` FROM `T`", out, sizeof out), 1);
    MsiCloseHandle(db);

    /* a stream and _StringData growing across the 4096-byte cutoff between commits (mini stream to FAT) */
    path(p, "grow.msi");
    DeleteFileA(p);
    fill_bytes(grow, sizeof grow, 2);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db), 0);
    CHECKR(sql(db, "CREATE TABLE `S` (`K` CHAR(64) NOT NULL PRIMARY KEY `K`)"), 0);
    CHECKR(stream_from_bytes(db, "grow", grow, 3000), 0);
    CHECKR(MsiDatabaseCommit(db), 0);
    CHECK(stream_equals(db, "grow", grow, 3000));
    { char o2[256]; CHECKR(fetch_all(db, "SELECT `Name` FROM `_Streams` WHERE `Name` = 'grow'", o2, sizeof o2), 1); }
    CHECKR(sql(db, "DELETE FROM `_Streams` WHERE `Name` = 'grow'"), 0);
    /* DELETE on the virtual _Streams table (it was used after the query rebuilt it: nothing deleted on i386) */
    { char o2[256]; CHECKR(fetch_all(db, "SELECT `Name` FROM `_Streams` WHERE `Name` = 'grow'", o2, sizeof o2), 0); }
    CHECKR(stream_from_bytes(db, "grow", grow, sizeof grow), 0);
    for (int i = 0; i < 300; i++) CHECKR(sqlf(db, "INSERT INTO `S` (`K`) VALUES ('a string number %04d, unique')", i), 0);
    /* review 154 L3: an encoded stream name of 31 characters fits, one of 32 does not (no truncated name) */
    char n62[64], n63[64];
    memset(n62, 'n', 62); n62[62] = 0;
    memset(n63, 'm', 63); n63[63] = 0;
    CHECKR(stream_from_bytes(db, n62, grow, 10), 0);
    CHECKR(MsiDatabaseCommit(db), 0);
    UINT r63 = stream_from_bytes(db, n63, grow, 10);
    UINT c63 = r63 ? 0 : MsiDatabaseCommit(db);
    CHECK(r63 || c63);
    MsiCloseHandle(db);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_READONLY, &db), 0);
    CHECK(stream_equals(db, "grow", grow, sizeof grow));
    CHECK(stream_equals(db, n62, grow, 10));
    CHECKR(fetch_all(db, "SELECT `K` FROM `S` WHERE `K` = 'a string number 0299, unique'", out, sizeof out), 1);
    MsiCloseHandle(db);

    /* a version 4 (4096-byte sector) database: read, changed, committed, read again */
    path(q, "query.msi");
    path(p4, "query4.msi");
    IStorage *src = NULL, *dst = NULL;
    WCHAR wq[MAX_PATH], w4[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, q, -1, wq, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, p4, -1, w4, MAX_PATH);
    STGOPTIONS o = { 1, 0, 4096 };
    CHECK(StgOpenStorage(wq, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &src) == S_OK);
    CHECK(StgCreateStorageEx(w4, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, STGFMT_DOCFILE, 0, &o, NULL, &IID_IStorage, (void **)&dst) == S_OK);
    if (src && dst) CHECK(IStorage_CopyTo(src, 0, NULL, NULL, dst) == S_OK);
    if (dst) IStorage_Release(dst);
    if (src) IStorage_Release(src);
    DWORD n = 0;
    BYTE *b = load(p4, &n);
    CHECK(b && n > 4096 && b[0x1A] == 4 && b[0x1E] == 12);
    CHECKR(MsiOpenDatabaseA(q, MSIDBOPEN_READONLY, &db), 0);
    int nrows = fetch_all(db, "SELECT `Name`, `Color`, `Count`, `Weight` FROM `Fruit`", want, sizeof want);
    CHECK(nrows >= 3);   /* (test_database changed it) */
    MsiCloseHandle(db);
    CHECKR(MsiOpenDatabaseA(p4, MSIDBOPEN_TRANSACT, &db), 0);
    CHECKR(fetch_all(db, "SELECT `Name`, `Color`, `Count`, `Weight` FROM `Fruit`", out, sizeof out), nrows);
    CHECK(!strcmp(out, want));
    CHECKR(sql(db, "INSERT INTO `Fruit` (`Name`, `Count`) VALUES ('elderberry', 9)"), 0);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    CHECKR(MsiOpenDatabaseA(p4, MSIDBOPEN_READONLY, &db), 0);
    CHECKR(fetch_all(db, "SELECT `Name` FROM `Fruit` WHERE `Name` = 'elderberry'", out, sizeof out), 1);
    MsiCloseHandle(db);

    /* review 154 H1: hostile version 4 stream sizes near 2^64 (the sector count wrapped: an abort) */
    if (b) {
        DWORD offs[4096];
        int ne = dir_entries(b, n, offs, 4096), patched = 0;
        char bad[MAX_PATH];
        path(bad, "bad4.msi");
        for (int i = 1; i < ne && !patched; i++) {
            BYTE *e = b + offs[i];
            if (offs[i] + 128 > n || e[66] != 2) continue;
            static const DWORD hi[] = { 0xFFFFFFFF, 0x80000000, 1 };
            for (int k = 0; k < 3; k++) {
                BYTE keep[8];
                memcpy(keep, e + 120, 8);
                e[120] = 0xF0; e[121] = e[122] = e[123] = 0xFF;
                e[124] = (BYTE)hi[k]; e[125] = (BYTE)(hi[k] >> 8); e[126] = (BYTE)(hi[k] >> 16); e[127] = (BYTE)(hi[k] >> 24);
                save(bad, b, n);
                UINT r = MsiOpenDatabaseA(bad, MSIDBOPEN_READONLY, &db);
                if (!r) { fetch_all(db, "SELECT * FROM `Fruit`", out, sizeof out); MsiCloseHandle(db); }
                CHECK(r != 0);   /* a damaged package */
                memcpy(e + 120, keep, 8);
            }
            patched = 1;
        }
        CHECK(patched);
        free(b);
    }

    /* review 154 L2: names as other writers store them: an odd length, a length past the terminator */
    b = load(q, &n);
    if (b) {
        DWORD offs[4096];
        int ne = dir_entries(b, n, offs, 4096), changed = 0;
        char quirk[MAX_PATH];
        path(quirk, "quirk.msi");
        for (int v = 0; v < 2; v++) {
            BYTE *c = malloc(n);
            memcpy(c, b, n);
            for (int i = 1; i < ne; i++) {
                BYTE *e = c + offs[i];
                if (offs[i] + 128 > n || (e[66] != 1 && e[66] != 2)) continue;
                WORD len = e[64] | e[65] << 8;
                if (len < 4 || len > 62) continue;
                if (!v) len++;
                else { for (int j = len; j < 64; j++) e[j] = 'x'; len = 64; }
                e[64] = (BYTE)len; e[65] = (BYTE)(len >> 8);
                changed++;
            }
            save(quirk, c, n);
            free(c);
            CHECKR(MsiOpenDatabaseA(quirk, MSIDBOPEN_READONLY, &db), 0);
            CHECKR(fetch_all(db, "SELECT `Name`, `Color`, `Count`, `Weight` FROM `Fruit`", out, sizeof out), nrows);
            CHECK(!strcmp(out, want));
            MsiCloseHandle(db);
        }
        CHECK(changed > 4);
        free(b);
    }
}

static void create_schema(MSIHANDLE db)
{
    sql(db, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)");
    sql(db, "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)");
    sql(db, "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
    sql(db, "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
    sql(db, "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
    sql(db, "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` LONG NOT NULL PRIMARY KEY `File`)");
    sql(db, "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` LONG NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)");
    sql(db, "CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Value` LONGCHAR LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)");
    sql(db, "CREATE TABLE `Shortcut` (`Shortcut` CHAR(72) NOT NULL, `Directory_` CHAR(72) NOT NULL, `Name` CHAR(128) NOT NULL LOCALIZABLE, `Component_` CHAR(72) NOT NULL, `Target` CHAR(72) NOT NULL, `Arguments` CHAR(255), `Description` CHAR(255) LOCALIZABLE, `Hotkey` SHORT, `Icon_` CHAR(72), `IconIndex` SHORT, `ShowCmd` SHORT, `WkDir` CHAR(72) PRIMARY KEY `Shortcut`)");
    sql(db, "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)");
    sql(db, "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");
    sql(db, "CREATE TABLE `LaunchCondition` (`Condition` CHAR(255) NOT NULL, `Description` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Condition`)");
    sql(db, "CREATE TABLE `AppSearch` (`Property` CHAR(72) NOT NULL, `Signature_` CHAR(72) NOT NULL PRIMARY KEY `Property`, `Signature_`)");
    sql(db, "CREATE TABLE `RegLocator` (`Signature_` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL, `Name` CHAR(255), `Type` SHORT PRIMARY KEY `Signature_`)");
    sql(db, "CREATE TABLE `Upgrade` (`UpgradeCode` CHAR(38) NOT NULL, `VersionMin` CHAR(20), `VersionMax` CHAR(20), `Language` CHAR(255), `Attributes` LONG NOT NULL, `Remove` CHAR(255), `ActionProperty` CHAR(72) NOT NULL PRIMARY KEY `UpgradeCode`, `VersionMin`, `VersionMax`, `Language`, `Attributes`)");
}

static const char *const sequence[][3] = {
    { "FindRelatedProducts", "", "25" }, { "AppSearch", "", "50" }, { "LaunchConditions", "", "100" },
    { "CostInitialize", "", "800" }, { "FileCost", "", "900" }, { "CostFinalize", "", "1000" }, { "SetByCA", "", "1010" },
    { "FailIfAsked", "FAILME", "1020" }, { "InstallValidate", "", "1400" }, { "InstallInitialize", "", "1500" },
    { "RemoveExistingProducts", "", "1501" }, { "ProcessComponents", "", "1600" }, { "RemoveRegistryValues", "", "2600" },
    { "RemoveShortcuts", "", "3200" }, { "RemoveFiles", "", "3500" }, { "InstallFiles", "", "4000" }, { "CreateShortcuts", "", "4500" },
    { "WriteRegistryValues", "", "5000" }, { "SetMarkerData", "", "5500" }, { "WriteMarker", "NOT REMOVE", "5600" }, { "ProbeCA", "PROBECA", "5700" },
    { "RegisterUser", "", "6000" }, { "RegisterProduct", "", "6100" }, { "PublishFeatures", "", "6300" },
    { "PublishProduct", "", "6400" }, { "RollbackMarker", "", "1550" }, { "CommitMarker", "COMMITCA", "1560" }, { "FailLate", "FAILLATE", "6500" },
    { "InstallFinalize", "", "6600" }, { NULL } };

/* the test application package; v2 is a major upgrade with other text and no external cabinet */
static void write_package(const char *p, int v2)
{
    MSIHANDLE db;
    char cab[MAX_PATH];
    DeleteFileA(p);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db), 0);
    create_schema(db);
    sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%s')", v2 ? PRODUCT2 : PRODUCT);
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania MSI Test')");
    sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '%s')", v2 ? "2.0.0" : "1.0.0");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('UpgradeCode', '" UPGRADE "')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('MYPROP', 'default')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ARPSYSTEMCOMPONENT', '1')");
    sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('SELFEXE', '%s')", selfexe);
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('ProgramFilesFolder', 'TARGETDIR', '.')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'ProgramFilesFolder', 'TTMSI|Titania MSI Test')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('SUBDIR', 'INSTALLDIR', 'sub')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('ProgramMenuFolder', 'TARGETDIR', '.')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('MENUDIR', 'ProgramMenuFolder', 'TTMSI|Titania MSI Test')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CMain', '" COMP_MAIN "', 'INSTALLDIR', 0, 'f_big')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CSub', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9002}', 'SUBDIR', 0, 'f_small')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CReg', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9003}', 'INSTALLDIR', 4, 'r_main')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CReg64', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9007}', 'INSTALLDIR', 260, 'r_64')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('CShort', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9004}', 'MENUDIR', 0)");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('CCond', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9005}', 'INSTALLDIR', 0, 'MYPROP=\"never\"', 'f_dup')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CExtra', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9006}', 'INSTALLDIR', 0, 'f_empty')");
    sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
    sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Extra', 'Extra', 1000, 0)");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CMain')");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CSub')");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CReg')");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CReg64')");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CShort')");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CCond')");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Extra', 'CExtra')");
    if (!v2) {
        sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_big', 'CMain', 'big.dat', 100000, 1)");
        sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_empty', 'CExtra', 'empty.txt', 0, 2)");
        sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_text', 'CMain', 'README.TXT|readme.txt', 23, 3)");
        sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_dup', 'CCond', 'dup.txt', 12, 4)");
        sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_small', 'CSub', 'small.txt', 33, 5)");
        sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_ext', 'CMain', 'ext.txt', 33, 6)");
        sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 5, '#msi_mszip.cab')");
        sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`, `VolumeLabel`, `DiskPrompt`) VALUES (2, 6, 'msi_store.cab', 'TTDISK2', 'Titania disk 2')");
        snprintf(cab, MAX_PATH, "%s\\msi_mszip.cab", dir);
        CHECKR(stream_insert(db, "msi_mszip.cab", cab), 0);
    } else {
        sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_text', 'CMain', 'README.TXT|readme.txt', 34, 1)");
        sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 1, '#msi_v2.cab')");
        snprintf(cab, MAX_PATH, "%s\\msi_v2.cab", dir);
        CHECKR(stream_insert(db, "msi_v2.cab", cab), 0);
        sql(db, "INSERT INTO `Upgrade` (`UpgradeCode`, `VersionMin`, `VersionMax`, `Attributes`, `ActionProperty`) VALUES ('" UPGRADE "', '1.0.0', '2.0.0', 256, 'OLDPRODUCTS')");
    }
    sql(db, "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r_main', 2, 'Software\\TitaniaMsiTest', 'Version', '[ProductVersion]', 'CReg')");
    sql(db, "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r_dword', 2, 'Software\\TitaniaMsiTest', 'Count', '#42', 'CReg')");
    sql(db, "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r_dir', -1, 'Software\\TitaniaMsiTest', 'InstallDir', '[INSTALLDIR]', 'CReg')");
    sql(db, "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r_prop', 2, 'Software\\TitaniaMsiTest', 'Prop', '[MYPROP]/[SETBYCA]/[FOUNDVAL]', 'CReg')");
    sql(db, "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r_file', 2, 'Software\\TitaniaMsiTest', 'BigFile', '[#f_big]', 'CReg')");
    /* a 64-bit component (msidbComponentAttributes64bit): its rows go to the 64-bit registry view */
    sql(db, "INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r_64', 2, 'Software\\TitaniaMsiTest', 'Bits', '64', 'CReg64')");
    sql(db, "INSERT INTO `Shortcut` (`Shortcut`, `Directory_`, `Name`, `Component_`, `Target`, `Arguments`, `Description`, `WkDir`) VALUES ('s1', 'MENUDIR', 'TTREAD|Read me', 'CShort', '[#f_text]', '/x', 'The readme', 'INSTALLDIR')");
    sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('SetByCA', 51, 'SETBYCA', 'ca-[MYPROP]')");
    sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('FailIfAsked', 19, '', 'Failure requested: [MYPROP]')");
    sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('SetMarkerData', 51, 'WriteMarker', '[INSTALLDIR]marker.txt')");
    sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('WriteMarker', 1074, 'SELFEXE', 'camarker \"[TempFolder]msimarker.txt\"')");
    /* test_wow64_install: an EXE custom action whose path is a property (50), its result ignored (0x40) */
    sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('ProbeCA', 114, 'PROBEEXE', 'camarker \"[PROBEOUT]\"')");
    /* test_rollback: a deferred EXE action that fails (FAILLATE) after everything else, and a rollback action (0x100) */
    sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('FailLate', 1074, 'SELFEXE', 'cafail')");
    sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('RollbackMarker', 1330, 'SELFEXE', 'camarker \"[TempFolder]msirollback.txt\"')");
    /* test_disable_rollback: a commit action (0x200) */
    sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('CommitMarker', 1586, 'SELFEXE', 'camarker \"[TempFolder]msicommit.txt\"')");
    for (int i = 0; sequence[i][0]; i++)
        sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('%s', '%s', %s)", sequence[i][0], sequence[i][1], sequence[i][2]);
    /* test_nested_sequence: the sequence run inside the installation */
    sql(db, "CREATE TABLE `NestedSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");
    sql(db, "INSERT INTO `NestedSequence` (`Action`, `Condition`, `Sequence`) VALUES ('SetByCA', '', 1)");
    sql(db, "INSERT INTO `NestedSequence` (`Action`, `Condition`, `Sequence`) VALUES ('FailIfAsked', 'NESTFAIL', 2)");
    /* test_ui_install_rollback: a UI sequence whose first action's handler runs the installation */
    sql(db, "CREATE TABLE `UiSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");
    sql(db, "INSERT INTO `UiSequence` (`Action`, `Condition`, `Sequence`) VALUES ('SetByCA', '', 1)");
    sql(db, "INSERT INTO `UiSequence` (`Action`, `Condition`, `Sequence`) VALUES ('ValidateProductID', '', 2)");
    sql(db, "INSERT INTO `LaunchCondition` (`Condition`, `Description`) VALUES ('VersionNT >= 501', 'Windows XP or newer')");
    sql(db, "INSERT INTO `LaunchCondition` (`Condition`, `Description`) VALUES ('NOT BLOCKME', 'Blocked by BLOCKME=[BLOCKME]')");
    sql(db, "INSERT INTO `AppSearch` (`Property`, `Signature_`) VALUES ('FOUNDVAL', 'sig1')");
    sql(db, "INSERT INTO `RegLocator` (`Signature_`, `Root`, `Key`, `Name`, `Type`) VALUES ('sig1', 2, 'Software\\TitaniaMsiTestPre', 'Val', 2)");
    set_suminfo(db, "x64;1033", v2 ? "{9A000000-0000-0000-0000-000000000002}" : "{9A000000-0000-0000-0000-000000000001}", 2);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
}

/* audit2 6.7: AppSearch's DrLocator searches every subdirectory: dot names (".hidden", as ".minecraft"), links to
 * directories (a Steam library link), and a link loop neither hangs nor repeats (bug: only d_type DT_DIR entries
 * without a leading '.' were searched; DT_UNKNOWN file systems were not searched at all) */
static void rm_tree_n(const char *d, int depth)
{
    char p[MAX_PATH]; WIN32_FIND_DATAA fd;
    if (depth > 6) return;   /* (never through a link loop) */
    snprintf(p, sizeof p, "%s\\*", d);
    HANDLE h = FindFirstFileA(p, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
            snprintf(p, sizeof p, "%s\\%s", d, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { if (!RemoveDirectoryA(p)) DeleteFileA(p); }   /* the link, not its target */
            else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rm_tree_n(p, depth + 1);
            else DeleteFileA(p);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryA(d);
}
static void rm_tree(const char *d) { rm_tree_n(d, 0); }
static void rm_links(const char *root)
{
    char p[MAX_PATH];
    for (int i = -1; i < 3; i++) {
        if (i < 0) snprintf(p, sizeof p, "%s\\lnk", root); else snprintf(p, sizeof p, "%s\\loop%d", root, i);
        if (!RemoveDirectoryA(p)) DeleteFileA(p);
    }
}
static void test_drlocator(void)
{
    char root[MAX_PATH], other[MAX_PATH], p[MAX_PATH], pkg[MAX_PATH], buf[MAX_PATH];
    path(root, "drl root");
    path(other, "drl other");
    rm_links(root); rm_tree(root); rm_tree(other);
    CreateDirectoryA(root, NULL); CreateDirectoryA(other, NULL);
    snprintf(p, sizeof p, "%s\\.hidden", root); CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "%s\\.hidden\\sub", root); CreateDirectoryA(p, NULL);
    snprintf(p, sizeof p, "%s\\.hidden\\sub\\target.txt", root);
    FILE *f = fopen(p, "wb"); if (f) { fputs("t", f); fclose(f); }
    snprintf(p, sizeof p, "%s\\linked.txt", other);
    f = fopen(p, "wb"); if (f) { fputs("l", f); fclose(f); }
    int links = 1;
    snprintf(p, sizeof p, "%s\\lnk", root);
    links &= CreateSymbolicLinkA(p, other, SYMBOLIC_LINK_FLAG_DIRECTORY) != 0;
    for (int i = 0; i < 3; i++) {   /* three links back up: without the visited set, 3^depth directories */
        snprintf(p, sizeof p, "%s\\loop%d", root, i);
        links &= CreateSymbolicLinkA(p, root, SYMBOLIC_LINK_FLAG_DIRECTORY) != 0;
    }
    if (!links) printf("  NOTE: no symbolic links (%lu): the link cases are not tested\n", GetLastError());

    MSIHANDLE db;
    path(pkg, "drl.msi");
    DeleteFileA(pkg);
    CHECKR(MsiOpenDatabaseA(pkg, MSIDBOPEN_CREATE, &db), 0);
    create_schema(db);
    sql(db, "CREATE TABLE `Signature` (`Signature` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `MinVersion` CHAR(20), `MaxVersion` CHAR(20), `MinSize` LONG, `MaxSize` LONG, `MinDate` LONG, `MaxDate` LONG, `Languages` CHAR(255) PRIMARY KEY `Signature`)");
    sql(db, "CREATE TABLE `DrLocator` (`Signature_` CHAR(72) NOT NULL, `Parent` CHAR(72), `Path` CHAR(255), `Depth` SHORT PRIMARY KEY `Signature_`, `Parent`, `Path`)");
    sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%s')", "{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F4051D1}");
    sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('DRLROOT', '%s')", root);
    static const char *const rows[][4] = {   /* property, signature, file, depth */
        { "FOUNDHIDDEN", "sigH", "target.txt", "2" },
        { "SHALLOW", "sigS", "target.txt", "1" },        /* one level too few */
        { "FOUNDLINKED", "sigL", "linked.txt", "1" },
        { "NOTHERE", "sigN", "nothere.txt", "30" },      /* through the loops: ends, finds nothing */
    };
    for (int i = 0; i < 4; i++) {
        sqlf(db, "INSERT INTO `AppSearch` (`Property`, `Signature_`) VALUES ('%s', '%s')", rows[i][0], rows[i][1]);
        sqlf(db, "INSERT INTO `Signature` (`Signature`, `FileName`) VALUES ('%s', '%s')", rows[i][1], rows[i][2]);
        sqlf(db, "INSERT INTO `DrLocator` (`Signature_`, `Path`, `Depth`) VALUES ('%s', '[DRLROOT]', %s)", rows[i][1], rows[i][3]);
    }
    set_suminfo(db, "x64;1033", "{9A000000-0000-0000-0000-0000000000D1}", 2);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);

    MSIHANDLE h = 0;
    CHECKR(MsiOpenPackageA(pkg, &h), 0);
    if (h) {
        DWORD t0 = GetTickCount();
        CHECKR(MsiDoActionA(h, "AppSearch"), 0);
        DWORD took = GetTickCount() - t0;
        CHECK(took < 10000);
        DWORD n = sizeof buf; buf[0] = 0;
        CHECKR(MsiGetPropertyA(h, "FOUNDHIDDEN", buf, &n), 0);
        snprintf(p, sizeof p, "%s\\.hidden\\sub\\target.txt", root);
        if (_stricmp(buf, p)) printf("  FOUNDHIDDEN = '%s'\n", buf);
        CHECK(!_stricmp(buf, p));
        n = sizeof buf; buf[0] = 1;
        CHECKR(MsiGetPropertyA(h, "SHALLOW", buf, &n), 0);
        CHECK(!buf[0] && !n);
        n = sizeof buf; buf[0] = 1;
        CHECKR(MsiGetPropertyA(h, "NOTHERE", buf, &n), 0);
        CHECK(!buf[0] && !n);
        if (links) {
            n = sizeof buf; buf[0] = 0;
            CHECKR(MsiGetPropertyA(h, "FOUNDLINKED", buf, &n), 0);
            snprintf(p, sizeof p, "%s\\lnk\\linked.txt", root);
            if (_stricmp(buf, p)) printf("  FOUNDLINKED = '%s'\n", buf);
            CHECK(!_stricmp(buf, p));
        }
        MsiCloseHandle(h);
    }
    DeleteFileA(pkg);
    rm_links(root); rm_tree(root); rm_tree(other);
}

/* review 237 L5: a directory first reached through a deep path is searched again when a shallower path (a link)
 * reaches it later, with the levels that path has left (bug: it was skipped as visited and the file below it, in reach
 * only through the link, was not found). Two roots with the chain and the link in both readdir orders. */
static void test_drlocator_depth(void)
{
    char root[2][MAX_PATH], p[MAX_PATH], q[MAX_PATH], pkg[MAX_PATH], buf[MAX_PATH], want[2][MAX_PATH];
    int links = 1;
    for (int r = 0; r < 2; r++) {
        const char *chain = r ? "b" : "a", *lnk = r ? "a" : "b";   /* swapped names: hash-ordered directories */
        path(root[r], r ? "drd root1" : "drd root0");
        rm_tree(root[r]);
        CreateDirectoryA(root[r], NULL);
        if (r) {   /* creation order swapped too: creation-ordered directories */
            snprintf(p, sizeof p, "%s\\%s", root[r], lnk);
            snprintf(q, sizeof q, "%s\\%s\\s\\X", root[r], chain);
            links &= CreateSymbolicLinkA(p, q, SYMBOLIC_LINK_FLAG_DIRECTORY) != 0;   /* (dangling until X exists) */
        }
        const char *dirs[] = { "", "\\s", "\\s\\X", "\\s\\X\\C", "\\s\\X\\C\\G", "\\s\\X\\C\\G\\H" };
        for (int i = 0; i < 6; i++) { snprintf(p, sizeof p, "%s\\%s%s", root[r], chain, dirs[i]); CreateDirectoryA(p, NULL); }
        snprintf(p, sizeof p, "%s\\%s\\s\\X\\C\\G\\H\\deep.txt", root[r], chain);
        FILE *f = fopen(p, "wb"); if (f) { fputs("d", f); fclose(f); }
        if (!r) {
            snprintf(p, sizeof p, "%s\\%s", root[r], lnk);
            snprintf(q, sizeof q, "%s\\%s\\s\\X", root[r], chain);
            links &= CreateSymbolicLinkA(p, q, SYMBOLIC_LINK_FLAG_DIRECTORY) != 0;
        }
        snprintf(want[r], MAX_PATH, "%s\\%s\\C\\G\\H\\deep.txt", root[r], lnk);
    }
    if (!links) { printf("  NOTE: no symbolic links (%lu): DrLocator revisits not tested\n", GetLastError()); goto out; }
    for (int r = 0; r < 2; r++) {
        MSIHANDLE db, h = 0;
        path(pkg, "drd.msi");
        DeleteFileA(pkg);
        CHECKR(MsiOpenDatabaseA(pkg, MSIDBOPEN_CREATE, &db), 0);
        create_schema(db);
        sql(db, "CREATE TABLE `Signature` (`Signature` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `MinVersion` CHAR(20), `MaxVersion` CHAR(20), `MinSize` LONG, `MaxSize` LONG, `MinDate` LONG, `MaxDate` LONG, `Languages` CHAR(255) PRIMARY KEY `Signature`)");
        sql(db, "CREATE TABLE `DrLocator` (`Signature_` CHAR(72) NOT NULL, `Parent` CHAR(72), `Path` CHAR(255), `Depth` SHORT PRIMARY KEY `Signature_`, `Parent`, `Path`)");
        sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%s')", "{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F4051D2}");
        sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('DRDROOT', '%s')", root[r]);
        /* depth 5: through the link H is 4 levels down (found); through the chain 6 (C is entered with 1 level left) */
        sql(db, "INSERT INTO `AppSearch` (`Property`, `Signature_`) VALUES ('FOUNDDEEP', 'sigD')");
        sql(db, "INSERT INTO `Signature` (`Signature`, `FileName`) VALUES ('sigD', 'deep.txt')");
        sql(db, "INSERT INTO `DrLocator` (`Signature_`, `Path`, `Depth`) VALUES ('sigD', '[DRDROOT]', 5)");
        /* depth 3: in reach through neither path */
        sql(db, "INSERT INTO `AppSearch` (`Property`, `Signature_`) VALUES ('TOOSHALLOW', 'sigT')");
        sql(db, "INSERT INTO `Signature` (`Signature`, `FileName`) VALUES ('sigT', 'deep.txt')");
        sql(db, "INSERT INTO `DrLocator` (`Signature_`, `Path`, `Depth`) VALUES ('sigT', '[DRDROOT]', 3)");
        set_suminfo(db, "x64;1033", "{9A000000-0000-0000-0000-0000000000D2}", 2);
        CHECKR(MsiDatabaseCommit(db), 0);
        MsiCloseHandle(db);
        CHECKR(MsiOpenPackageA(pkg, &h), 0);
        if (h) {
            CHECKR(MsiDoActionA(h, "AppSearch"), 0);
            DWORD n = sizeof buf; buf[0] = 0;
            CHECKR(MsiGetPropertyA(h, "FOUNDDEEP", buf, &n), 0);
            if (_stricmp(buf, want[r])) printf("  root %d: FOUNDDEEP = '%s', not '%s'\n", r, buf, want[r]);
            CHECK(!_stricmp(buf, want[r]));
            n = sizeof buf; buf[0] = 1;
            CHECKR(MsiGetPropertyA(h, "TOOSHALLOW", buf, &n), 0);
            CHECK(!buf[0] && !n);
            MsiCloseHandle(h);
        }
        DeleteFileA(pkg);
    }
out:
    for (int r = 0; r < 2; r++) rm_tree(root[r]);
}

static void test_package(const char *pkg)
{
    MSIHANDLE h;
    char buf[512];
    DWORD n;
    INSTALLSTATE inst, act;
    CHECKR(MsiOpenPackageA("C:\\no\\such.msi", &h), ERROR_FILE_NOT_FOUND);
    CHECKR(MsiOpenPackageA(pkg, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiOpenPackageA(pkg, &h), 0);
    n = sizeof buf;
    CHECKR(MsiGetPropertyA(h, "ProductCode", buf, &n), 0);
    CHECK(!strcmp(buf, PRODUCT));
    n = sizeof buf;
    CHECKR(MsiGetPropertyA(h, "NoSuchProperty", buf, &n), 0);
    CHECK(!buf[0] && n == 0);
    n = sizeof buf;
    CHECKR(MsiGetPropertyA(h, "VersionNT", buf, &n), 0);
    CHECK(atoi(buf) >= 600);
    n = sizeof buf;
    CHECKR(MsiGetPropertyA(h, "ProgramFiles64Folder", buf, &n), 0);
    CHECK(!_stricmp(buf, "C:\\Program Files\\"));
    CHECKR(MsiDoActionA(h, "ResolveSource"), 0);
    n = sizeof buf;
    CHECKR(MsiGetPropertyA(h, "SourceDir", buf, &n), 0);
    CHECK(n > 0 && buf[n - 1] == '\\');
    CHECKR(MsiGetPropertyA(0xDEAD, "ProductCode", buf, &n), ERROR_INVALID_HANDLE);
    CHECKR(MsiSetPropertyA(h, "MYPROP", "changed"), 0);
    CHECKR(MsiSetPropertyA(h, NULL, "x"), ERROR_INVALID_PARAMETER);
    n = 3;
    CHECKR(MsiGetPropertyA(h, "MYPROP", buf, &n), ERROR_MORE_DATA);
    CHECK(n == 7);
    /* conditions */
    CHECK(MsiEvaluateConditionA(h, "MYPROP = \"changed\"") == MSICONDITION_TRUE);
    CHECK(MsiEvaluateConditionA(h, "MYPROP ~= \"CHANGED\"") == MSICONDITION_TRUE);
    CHECK(MsiEvaluateConditionA(h, "MYPROP = \"CHANGED\"") == MSICONDITION_FALSE);
    CHECK(MsiEvaluateConditionA(h, "MYPROP >< \"ang\"") == MSICONDITION_TRUE);
    CHECK(MsiEvaluateConditionA(h, "MYPROP << \"cha\" AND MYPROP >> \"ged\"") == MSICONDITION_TRUE);
    CHECK(MsiEvaluateConditionA(h, "VersionNT >= 501 AND NOT Unset") == MSICONDITION_TRUE);
    CHECK(MsiEvaluateConditionA(h, "Unset OR (1 AND 0)") == MSICONDITION_FALSE);
    {
        char vnt_cond[64], vnt_val[32];
        DWORD vnt_n = sizeof vnt_val;
        CHECKR(MsiGetPropertyA(h, "VersionNT", vnt_val, &vnt_n), 0);
        snprintf(vnt_cond, sizeof vnt_cond, "VersionNT = \"%s\"", vnt_val);
        CHECK(MsiEvaluateConditionA(h, vnt_cond) == MSICONDITION_TRUE);   /* symbol vs literal: numbers convert */
    }
    CHECK(MsiEvaluateConditionA(h, "MYPROP < 5") == MSICONDITION_FALSE);           /* non-number vs integer */
    CHECK(MsiEvaluateConditionA(h, "MYPROP <> 5") == MSICONDITION_TRUE);
    CHECK(MsiEvaluateConditionA(h, "1 XOR 1") == MSICONDITION_FALSE);
    CHECK(MsiEvaluateConditionA(h, "0 IMP 0") == MSICONDITION_TRUE);
    CHECK(MsiEvaluateConditionA(h, "1 EQV 0") == MSICONDITION_FALSE);
    CHECK(MsiEvaluateConditionA(h, "%PATH") == MSICONDITION_TRUE);
    CHECK(MsiEvaluateConditionA(h, "") == MSICONDITION_NONE);
    CHECK(MsiEvaluateConditionA(h, "   ") == MSICONDITION_NONE);
    CHECK(MsiEvaluateConditionA(h, "MYPROP = ") == MSICONDITION_ERROR);
    CHECK(MsiEvaluateConditionA(h, "(1") == MSICONDITION_ERROR);
    CHECK(MsiEvaluateConditionA(0xDEAD, "1") == MSICONDITION_ERROR);
    /* formatting with properties */
    MSIHANDLE r = MsiCreateRecord(1);
    MsiRecordSetStringA(r, 0, "[MYPROP]-[1]-{[Unset] gone}{[MYPROP] kept}-[[NAMEPROP]]-[~]x");
    MsiRecordSetStringA(r, 1, "one");
    MsiSetPropertyA(h, "NAMEPROP", "MYPROP");
    char fb[128];
    n = sizeof fb;
    CHECKR(MsiFormatRecordA(h, r, fb, &n), 0);
    CHECK(!strcmp(fb, "changed-one-changed kept-changed-"));   /* [~] is a NUL */
    CHECK(n == 35 && fb[33] == 0 && fb[34] == 'x');
    CHECKR(MsiFormatRecordA(0xDEAD, r, fb, &n), ERROR_INVALID_HANDLE);
    MsiCloseHandle(r);
    /* directories after costing, feature and component states */
    CHECKR(MsiDoActionA(h, "CostInitialize"), 0);
    CHECKR(MsiDoActionA(h, "CostFinalize"), 0);
    n = sizeof buf;
    CHECKR(MsiGetTargetPathA(h, "SUBDIR", buf, &n), 0);
    CHECK(!_stricmp(buf, "C:\\Program Files (x86)\\Titania MSI Test\\sub\\"));
    CHECKR(MsiGetTargetPathA(h, "NOSUCHDIR", buf, &n), ERROR_DIRECTORY);
    CHECKR(MsiSetTargetPathA(h, "INSTALLDIR", "C:\\Other Place"), 0);
    n = sizeof buf;
    CHECKR(MsiGetTargetPathA(h, "SUBDIR", buf, &n), 0);
    CHECK(!_stricmp(buf, "C:\\Other Place\\sub\\"));
    CHECKR(MsiSetTargetPathA(h, "NOSUCHDIR", "C:\\x"), ERROR_DIRECTORY);
    CHECKR(MsiGetFeatureStateA(h, "Main", &inst, &act), 0);
    CHECK(inst == INSTALLSTATE_ABSENT && act == INSTALLSTATE_LOCAL);
    CHECKR(MsiGetFeatureStateA(h, "Extra", &inst, &act), 0);
    CHECK(act == INSTALLSTATE_UNKNOWN);   /* level 1000 > INSTALLLEVEL */
    CHECKR(MsiGetComponentStateA(h, "CCond", &inst, &act), 0);
    CHECK(act == INSTALLSTATE_UNKNOWN);   /* its condition is false */
    CHECKR(MsiGetComponentStateA(h, "CMain", &inst, &act), 0);
    CHECK(act == INSTALLSTATE_LOCAL);
    CHECKR(MsiGetFeatureStateA(h, "Nope", &inst, &act), ERROR_UNKNOWN_FEATURE);
    CHECKR(MsiGetComponentStateA(h, "Nope", &inst, &act), ERROR_UNKNOWN_COMPONENT);
    CHECKR(MsiSetFeatureStateA(h, "Extra", INSTALLSTATE_LOCAL), 0);
    CHECKR(MsiGetComponentStateA(h, "CExtra", &inst, &act), 0);
    CHECK(act == INSTALLSTATE_LOCAL);
    CHECKR(MsiSetFeatureStateA(h, "Nope", INSTALLSTATE_LOCAL), ERROR_UNKNOWN_FEATURE);
    CHECK(MsiEvaluateConditionA(h, "&Extra = 3 AND ?CMain = 2 AND $CMain = 3") == MSICONDITION_TRUE);
    CHECK(MsiGetMode(h, MSIRUNMODE_MAINTENANCE) == FALSE);
    CHECK(MsiGetLanguage(h) == 1033);
    /* the package's database */
    MSIHANDLE db = MsiGetActiveDatabase(h);
    CHECK(db != 0);
    char out[256];
    CHECKR(fetch_all(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'Manufacturer'", out, sizeof out), 1);
    CHECK(!strcmp(out, "Titania;"));
    MsiCloseHandle(db);
    CHECK(MsiGetActiveDatabase(0xDEAD) == 0);
    MsiCloseHandle(h);
}

static int ui_messages, ui_actions;
static INT CALLBACK ui_handler(LPVOID ctx, UINT type, LPCSTR msg)
{
    ui_messages++;
    if ((type & 0xFF000000) == INSTALLMESSAGE_ACTIONSTART) ui_actions++;
    return 0;
}
static int rec_messages;
static INT CALLBACK rec_handler(LPVOID ctx, UINT type, MSIHANDLE rec)
{
    rec_messages++;
    return 0;
}

static void cleanup_product(const char *code)
{
    if (MsiQueryProductStateA(code) == INSTALLSTATE_DEFAULT) MsiConfigureProductA(code, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT);
}

/* the builtin msiexec runs elevated whoever starts it: its custom actions (an EXE action here) install
 * services and check for administrator rights as under the Installer service (bug, review 103 F5: with the
 * filtered token by default, msiexec started by a filtered program ran filtered) */
static void test_msiexec_elevated(const char *pkg)
{
    char cmd[MAX_PATH * 2], f[MAX_PATH + 8], buf[64];
    STARTUPINFOA sinfo = { sizeof sinfo };
    PROCESS_INFORMATION pi;
    DWORD ec = 99;
    GetTempPathA(MAX_PATH, f);
    strcat(f, "msimarker.txt.elev");
    DeleteFileA(f);
    snprintf(cmd, sizeof cmd, "msiexec /i \"%s\" /qn", pkg);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &sinfo, &pi));
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &ec); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(ec == 0);
    CHECK(file_text(f, buf, sizeof buf) && !strcmp(buf, "elevated"));
    DeleteFileA(f);
    f[strlen(f) - 5] = 0; DeleteFileA(f);
    snprintf(cmd, sizeof cmd, "msiexec /x \"%s\" /qn", pkg);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &sinfo, &pi));
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &ec); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(ec == 0);
}
/* MsiInstallProduct runs in the caller's process: a filtered program's per-user install writes the registry as
 * that program, so its HKLM rows fail (Windows: error 1406, the install ends with 1603) and its HKCU rows work
 * (bug, review 168 R1: the rows were written as the system's own, any HKLM key from the program's own .msi) */
static BOOL hklm_test_key(REGSAM view)
{
    HKEY k;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", 0, KEY_READ | view, &k)) return FALSE;
    RegCloseKey(k);
    return TRUE;
}
static void test_inproc_per_user(const char *pkg)
{
    char user[MAX_PATH], buf[MAX_PATH], cl[MAX_PATH + 64];
    MSIHANDLE db;
    HKEY k;
    DWORD n = sizeof buf;
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    CHECK(!IsUserAnAdmin());
    CHECK(!hklm_test_key(KEY_WOW64_64KEY) && !hklm_test_key(KEY_WOW64_32KEY));
    /* files under the test directory: there is no rollback, the failed install leaves them */
    path(buf, "peruser");
    snprintf(cl, sizeof cl, "ALLUSERS=\"\" INSTALLDIR=\"%s\"", buf);
    CHECKR(MsiInstallProductA(pkg, cl), 1603);
    CHECK(!hklm_test_key(KEY_WOW64_64KEY) && !hklm_test_key(KEY_WOW64_32KEY));
    cleanup_product(PRODUCT);
    /* the same package with its rows under Root -1: HKCU for a per-user install */
    path(user, "user.msi");
    CHECK(CopyFileA(pkg, user, FALSE));
    CHECKR(MsiOpenDatabaseA(user, MSIDBOPEN_TRANSACT, &db), 0);
    CHECKR(sql(db, "UPDATE `Registry` SET `Root` = -1"), 0);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    CHECKR(MsiInstallProductA(user, cl), 0);
    CHECK(!hklm_test_key(KEY_WOW64_64KEY) && !hklm_test_key(KEY_WOW64_32KEY));
    CHECKR(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaMsiTest", 0, KEY_READ, &k), 0);
    CHECKR(RegQueryValueExA(k, "Count", NULL, NULL, (BYTE *)buf, &n), 0);
    RegCloseKey(k);
    /* removed in the context it was installed in, though the package says ALLUSERS=1 */
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaMsiTest", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);
    DeleteFileA(user);
}
static void test_install(const char *pkg, const char *pkg2)
{
    char inst[MAX_PATH] = "C:\\Program Files (x86)\\Titania MSI Test", f[MAX_PATH], buf[512], cmd[1024];
    char menu[MAX_PATH];
    DWORD n;
    cleanup_product(PRODUCT); cleanup_product(PRODUCT2);
    reg_delete_tree32("Software\\TitaniaMsiTest");
    {   /* where the RegLocator (no msidbLocatorType64bit) looks: the 32-bit view */
        HKEY k;
        CHECK(!RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTestPre", 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_32KEY, NULL, &k, NULL));
        RegSetValueExA(k, "Val", 0, REG_SZ, (const BYTE *)"found", 6);
        RegCloseKey(k);
    }
    SHGetFolderPathA(NULL, 0x17 /* CSIDL_COMMON_PROGRAMS */, NULL, 0, menu);
    strcat(menu, "\\Titania MSI Test\\Read me.lnk");

    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    CHECK(MsiQueryProductStateA("not a guid") == INSTALLSTATE_INVALIDARG);
    CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_VERSIONSTRING, buf, &n), ERROR_UNKNOWN_PRODUCT);
    CHECKR(MsiGetProductInfoA("bad", INSTALLPROPERTY_VERSIONSTRING, buf, &n), ERROR_INVALID_PARAMETER);
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), ERROR_UNKNOWN_PRODUCT);
    CHECKR(MsiInstallProductA(NULL, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiInstallProductA("C:\\no\\such.msi", NULL), ERROR_INSTALL_PACKAGE_OPEN_FAILED);

    INSTALLUILEVEL old = MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    CHECK(MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL) == INSTALLUILEVEL_NONE);
    CHECK(MsiSetInternalUI(77, NULL) == INSTALLUILEVEL_NOCHANGE);
    (void)old;
    char log[MAX_PATH];
    path(log, "install.log");
    CHECKR(MsiEnableLogA(INSTALLLOGMODE_VERBOSE, log, 0), 0);

    /* a launch condition stops it; a type 19 custom action fails it */
    CHECKR(MsiInstallProductA(pkg, "BLOCKME=1"), ERROR_INSTALL_FAILURE);
    CHECKR(MsiInstallProductA(pkg, "FAILME=1"), ERROR_INSTALL_FAILURE);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    CHECK(!exists(inst));

    MsiSetExternalUIA(ui_handler, INSTALLLOGMODE_ACTIONSTART | INSTALLLOGMODE_ERROR, NULL);
    INSTALLUI_HANDLER_RECORD prev = (INSTALLUI_HANDLER_RECORD)1;
    CHECKR(MsiSetExternalUIRecord(rec_handler, INSTALLLOGMODE_ACTIONSTART, NULL, &prev), 0);
    CHECK(prev == NULL);
    CHECKR(MsiInstallProductA(pkg, "MYPROP=\"from cmdline\""), 0);
    MsiSetExternalUIA(NULL, 0, NULL);
    MsiSetExternalUIRecord(NULL, 0, NULL, NULL);
    CHECK(ui_actions > 10 && rec_messages > 10);
    /* files: MSZIP across blocks and folders, the empty file only with its feature, the external stored cabinet */
    snprintf(f, MAX_PATH, "%s\\big.dat", inst);
    long sz = file_size(f);
    if (sz != 100000) printf("  big.dat: %ld bytes\n", sz);
    CHECK(sz == 100000);
    char big[MAX_PATH], a[256], b[256];
    snprintf(big, MAX_PATH, "%s\\msi_big.bin", dir);
    {
        FILE *x = fopen(f, "rb"), *y = fopen(big, "rb");
        int same = x && y;
        while (same) { size_t na = fread(a, 1, sizeof a, x), nb = fread(b, 1, sizeof b, y); if (na != nb || memcmp(a, b, na)) same = 0; if (!na) break; }
        if (x) fclose(x);
        if (y) fclose(y);
        CHECK(same);
    }
    snprintf(f, MAX_PATH, "%s\\readme.txt", inst);
    CHECK(file_text(f, buf, sizeof buf) && !strcmp(buf, "Titania MSI test file\r\n"));
    snprintf(f, MAX_PATH, "%s\\sub\\small.txt", inst);
    CHECK(file_text(f, buf, sizeof buf) && !strcmp(buf, "small file in the second folder\r\n"));
    snprintf(f, MAX_PATH, "%s\\ext.txt", inst);
    CHECK(file_text(f, buf, sizeof buf) && !strcmp(buf, "from an external stored cabinet\r\n"));
    snprintf(f, MAX_PATH, "%s\\dup.txt", inst);
    CHECK(!exists(f));     /* component condition false */
    snprintf(f, MAX_PATH, "%s\\empty.txt", inst);
    CHECK(!exists(f));     /* feature level above INSTALLLEVEL */
    /* the deferred EXE custom action ran (its command line formatted when it was scheduled) */
    GetTempPathA(MAX_PATH, f);
    strcat(f, "msimarker.txt");
    CHECK(file_text(f, buf, sizeof buf) && !strcmp(buf, "marker"));
    DeleteFileA(f);
    /* registry */
    CHECK(reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Version", buf, sizeof buf) && !strcmp(buf, "1.0.0"));
    /* each component's rows in its view (bug: one view for all, the 64-bit one from the 64-bit runtime) */
    CHECK(reg_str64(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Bits", buf, sizeof buf) && !strcmp(buf, "64"));
    CHECK(!reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Bits", buf, sizeof buf));
    CHECK(!reg_str64(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Version", buf, sizeof buf));
    DWORD dw = 0; n = 4;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Count", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6432KEY, NULL, &dw, &n) && dw == 42);
    CHECK(reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "InstallDir", buf, sizeof buf) && !_stricmp(buf, "C:\\Program Files (x86)\\Titania MSI Test\\"));
    CHECK(reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Prop", buf, sizeof buf) && !strcmp(buf, "from cmdline/ca-from cmdline/found"));
    CHECK(reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "BigFile", buf, sizeof buf) && !_stricmp(buf, "C:\\Program Files (x86)\\Titania MSI Test\\big.dat"));
    /* the shortcut, through CLSID_ShellLink */
    CHECK(exists(menu));
    /* product registration */
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    n = sizeof buf;
    CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_VERSIONSTRING, buf, &n), 0);
    CHECK(!strcmp(buf, "1.0.0"));
    n = sizeof buf;
    CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_PRODUCTNAME, buf, &n), 0);
    CHECK(!strcmp(buf, "Titania MSI Test"));
    n = sizeof buf;
    CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_PACKAGECODE, buf, &n), 0);
    CHECK(!strcmp(buf, "{9A000000-0000-0000-0000-000000000001}"));
    n = sizeof buf;
    CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_LOCALPACKAGE, buf, &n), 0);
    CHECK(exists(buf));
    n = sizeof buf;
    CHECKR(MsiGetProductInfoA(PRODUCT, "NoSuchAttribute", buf, &n), ERROR_UNKNOWN_PROPERTY);
    n = 2;
    CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_VERSIONSTRING, buf, &n), ERROR_MORE_DATA);
    CHECK(n == 5);
    n = sizeof buf;
    CHECKR(MsiGetProductInfoExA(PRODUCT, NULL, MSIINSTALLCONTEXT_MACHINE, INSTALLPROPERTY_VERSIONSTRING, buf, &n), 0);
    CHECKR(MsiGetProductInfoExA(PRODUCT, NULL, MSIINSTALLCONTEXT_USERUNMANAGED, INSTALLPROPERTY_VERSIONSTRING, buf, &n), ERROR_UNKNOWN_PRODUCT);
    CHECK(reg_str64(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" PRODUCT, "DisplayName", buf, sizeof buf) && !strcmp(buf, "Titania MSI Test"));
    CHECK(reg_str64(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" PRODUCT, "UninstallString", buf, sizeof buf) && !strcmp(buf, "MsiExec.exe /X" PRODUCT));
    char code[39];
    int found = 0;
    for (DWORD i = 0; !MsiEnumProductsA(i, code); i++) if (!strcmp(code, PRODUCT)) found++;
    CHECK(found == 1);
    CHECKR(MsiEnumProductsA(0, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(MsiEnumRelatedProductsA(UPGRADE, 0, 0, code), 0);
    CHECK(!strcmp(code, PRODUCT));
    CHECKR(MsiEnumRelatedProductsA(UPGRADE, 0, 1, code), ERROR_NO_MORE_ITEMS);
    CHECKR(MsiEnumRelatedProductsA("bad", 0, 0, code), ERROR_INVALID_PARAMETER);
    n = sizeof buf;
    CHECK(MsiGetComponentPathA(PRODUCT, COMP_MAIN, buf, &n) == INSTALLSTATE_LOCAL);
    CHECK(!_stricmp(buf, "C:\\Program Files (x86)\\Titania MSI Test\\big.dat"));
    n = sizeof buf;
    CHECK(MsiLocateComponentA(COMP_MAIN, buf, &n) == INSTALLSTATE_LOCAL);
    n = sizeof buf;
    CHECK(MsiGetComponentPathA(PRODUCT, "{00000000-0000-0000-0000-000000000000}", buf, &n) == INSTALLSTATE_UNKNOWN);
    CHECK(MsiGetComponentPathA(PRODUCT, "bad", buf, &n) == INSTALLSTATE_INVALIDARG);
    CHECKR(MsiGetProductCodeA(COMP_MAIN, code), 0);
    CHECK(!strcmp(code, PRODUCT));
    CHECK(MsiQueryFeatureStateA(PRODUCT, "Main") == INSTALLSTATE_LOCAL);
    CHECK(MsiQueryFeatureStateA(PRODUCT, "Extra") == INSTALLSTATE_ABSENT);
    /* running it again: maintenance, nothing changes */
    snprintf(f, MAX_PATH, "%s\\readme.txt", inst);
    DeleteFileA(f);
    CHECKR(MsiInstallProductA(pkg, NULL), 0);
    CHECK(!exists(f));
    /* repair puts the missing file back */
    CHECKR(MsiReinstallProductA(PRODUCT, REINSTALLMODE_FILEMISSING | REINSTALLMODE_FILEOLDERVERSION | REINSTALLMODE_MACHINEDATA), 0);
    CHECK(exists(f));
    /* adding a feature in maintenance */
    CHECKR(MsiConfigureProductExA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_DEFAULT, "ADDLOCAL=Extra"), 0);
    snprintf(f, MAX_PATH, "%s\\empty.txt", inst);
    CHECK(exists(f) && file_size(f) == 0);
    CHECK(MsiQueryFeatureStateA(PRODUCT, "Extra") == INSTALLSTATE_LOCAL);
    /* another package with the same ProductCode needs REINSTALL */
    char other[MAX_PATH];
    path(other, "other.msi");
    CopyFileA(pkg, other, FALSE);
    MSIHANDLE si;
    CHECKR(MsiGetSummaryInformationA(0, other, 1, &si), 0);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_REVNUMBER, VT_LPSTR, 0, NULL, "{9A000000-0000-0000-0000-0000000000FF}"), 0);
    CHECKR(MsiSummaryInfoPersist(si), 0);
    MsiCloseHandle(si);
    CHECKR(MsiInstallProductA(other, NULL), ERROR_PRODUCT_VERSION);

    /* a major upgrade removes version 1 */
    CHECKR(MsiInstallProductA(pkg2, NULL), 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    CHECK(MsiQueryProductStateA(PRODUCT2) == INSTALLSTATE_DEFAULT);
    snprintf(f, MAX_PATH, "%s\\readme.txt", inst);
    CHECK(file_text(f, buf, sizeof buf) && !strcmp(buf, "Titania MSI test file, version 2\r\n"));
    snprintf(f, MAX_PATH, "%s\\big.dat", inst);
    CHECK(!exists(f));
    CHECK(reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Version", buf, sizeof buf) && !strcmp(buf, "2.0.0"));
    CHECKR(MsiEnumRelatedProductsA(UPGRADE, 0, 0, code), 0);
    CHECK(!strcmp(code, PRODUCT2));

    /* msiexec: remove version 2 by product code, install version 1 with properties, remove it by package */
    STARTUPINFOA sinfo = { sizeof sinfo };
    PROCESS_INFORMATION pi;
    DWORD ec = 99;
    snprintf(cmd, sizeof cmd, "msiexec.exe /x " PRODUCT2 " /qn");
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &sinfo, &pi));
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &ec); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(ec == 0);
    CHECK(MsiQueryProductStateA(PRODUCT2) == INSTALLSTATE_UNKNOWN);
    CHECK(!exists(inst));                                    /* empty folders go */
    CHECK(!reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Version", buf, sizeof buf));
    CHECK(!reg_str64(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Bits", buf, sizeof buf));   /* removed in its view */
    snprintf(cmd, sizeof cmd, "msiexec /i \"%s\" /qn /norestart MYPROP=\"via msiexec\" /l*v \"%s\"", pkg, log);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &sinfo, &pi));
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &ec); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(ec == 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    CHECK(reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Prop", buf, sizeof buf) && !strcmp(buf, "via msiexec/ca-via msiexec/found"));
    CHECK(file_size(log) > 0);
    snprintf(cmd, sizeof cmd, "msiexec /x \"%s\" /qn", pkg);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &sinfo, &pi));
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &ec); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(ec == 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    CHECK(!exists(menu));
    CHECK(!exists(inst));
    /* errors from msiexec */
    snprintf(cmd, sizeof cmd, "msiexec /x " PRODUCT " /qn");   /* not installed */
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &sinfo, &pi));
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &ec); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(ec == ERROR_UNKNOWN_PRODUCT);
    snprintf(cmd, sizeof cmd, "msiexec /bogus");
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &sinfo, &pi));
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &ec); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(ec == ERROR_INVALID_COMMAND_LINE);
    /* ShellExecute on a package runs msiexec /i with the parameters */
    SHELLEXECUTEINFOA se = { sizeof se };
    se.fMask = SEE_MASK_NOCLOSEPROCESS; se.lpFile = pkg; se.lpParameters = "/qn MYPROP=shell"; se.nShow = SW_SHOWNORMAL;
    CHECK(ShellExecuteExA(&se) && se.hProcess);
    if (se.hProcess) { WaitForSingleObject(se.hProcess, 60000); GetExitCodeProcess(se.hProcess, &ec); CloseHandle(se.hProcess); }
    CHECK(ec == 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    CHECK(reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Prop", buf, sizeof buf) && !strncmp(buf, "shell/", 6));
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    /* uninstall through the API */
    CHECKR(MsiInstallProductA(pkg, NULL), 0);
    /* bug: a prefix migrated to the WOW64 views has a stale copy of the Uninstall key in the other view;
     * uninstall removed only the one in the package's view. A ProductCode's key belongs to that product. */
    for (int i = 0; i < 2; i++) {
        HKEY k;
        CHECK(!RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" PRODUCT, 0, NULL, 0,
                               KEY_ALL_ACCESS | (i ? KEY_WOW64_64KEY : KEY_WOW64_32KEY), NULL, &k, NULL));
        RegSetValueExA(k, "TitaniaStale", 0, REG_SZ, (const BYTE *)"x", 2);
        RegCloseKey(k);
    }
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    CHECK(!exists(inst));
    CHECK(!reg_str64(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" PRODUCT, "TitaniaStale", buf, sizeof buf));
    CHECK(!reg_str32(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" PRODUCT, "TitaniaStale", buf, sizeof buf));
    MsiEnableLogA(0, NULL, 0);
    reg_delete_tree32("Software\\TitaniaMsiTestPre");
}

static void test_files(void)
{
    char buf[64], lang[16], big[MAX_PATH];
    DWORD n = sizeof buf, ln = sizeof lang;
    CHECKR(MsiGetFileVersionA("C:\\windows\\system32\\kernel32.dll", buf, &n, lang, &ln), 0);
    CHECK(n > 0 && strchr(buf, '.'));
    snprintf(big, MAX_PATH, "%s\\msi_big.bin", dir);
    n = sizeof buf;
    CHECKR(MsiGetFileVersionA(big, buf, &n, NULL, NULL), ERROR_FILE_INVALID);
    CHECKR(MsiGetFileVersionA("C:\\no\\such.dll", buf, &n, NULL, NULL), ERROR_FILE_NOT_FOUND);
    /* a version resource whose root value is shorter than the fixed info read from it (4 bytes): no version */
    static const WORD shortver[] = { 44, 4, 0, 'V','S','_','V','E','R','S','I','O','N','_','I','N','F','O',0, 0, 0x04BD, 0xFEEF };
    char sv[MAX_PATH];
    path(sv, "shortver.dll");
    CHECK(CopyFileA(selfexe, sv, FALSE));
    HANDLE up = BeginUpdateResourceA(sv, TRUE);
    CHECK(up && UpdateResourceA(up, (LPCSTR)RT_VERSION, MAKEINTRESOURCEA(1), 0x0409, (void *)shortver, sizeof shortver));
    CHECK(up && EndUpdateResourceA(up, FALSE));
    n = sizeof buf;
    CHECK(GetFileVersionInfoSizeA(sv, NULL) > 0);   /* the resource is found; only its root value is too short */
    CHECKR(MsiGetFileVersionA(sv, buf, &n, NULL, NULL), ERROR_FILE_INVALID);
    DeleteFileA(sv);
    MSIFILEHASHINFO h = { sizeof h };
    char t[MAX_PATH];
    path(t, "hash.txt");
    FILE *f = fopen(t, "wb"); fputs("abc", f); fclose(f);
    CHECKR(MsiGetFileHashA(t, 0, &h), 0);
    CHECK(h.dwData[0] == 0x98500190 && h.dwData[1] == 0xb04fd23c && h.dwData[2] == 0x7d3f96d6 && h.dwData[3] == 0x727fe128);   /* MD5("abc") */
    h.dwFileHashInfoSize = 3;
    CHECKR(MsiGetFileHashA(t, 0, &h), ERROR_INVALID_PARAMETER);
}

/* Bug: cabinet members that share their data (one folder offset: the .NET Framework 4.8's netfx_Full.mzz has
 * three entries for each file it installs in three places) arrive interleaved, and the installer kept one buffer
 * that was reset whenever the member changed: each such file was installed with only its last block
 * (mscorlib.dll: 30256 of 5436976 bytes). Both files must be whole, and the member after them too. */
static void test_shared_cab(void)
{
    MSIHANDLE db;
    char pkg[MAX_PATH], big[MAX_PATH];
    static char want[70000], got[70001];
    const char *code = "{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9F01}";
    FILE *f;
    copy_fixture("msi_shared.cab");
    path(pkg, "shared.msi");
    snprintf(big, MAX_PATH, "%s\\msi_big.bin", dir);
    CHECK((f = fopen(big, "rb")) && fread(want, 1, sizeof want, f) == sizeof want);
    if (f) fclose(f);
    DeleteFileA(pkg);
    CHECKR(MsiOpenDatabaseA(pkg, MSIDBOPEN_CREATE, &db), 0);
    create_schema(db);
    sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%s')", code);
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania MSI Shared Cabinet')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('ProgramFilesFolder', 'TARGETDIR', '.')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'ProgramFilesFolder', 'TTMSISH|Titania MSI Shared')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('SUBDIR', 'INSTALLDIR', 'gac')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CA', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9F02}', 'INSTALLDIR', 0, 'f_sa')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CB', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9F03}', 'SUBDIR', 0, 'f_sb')");
    sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CA')");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CB')");
    sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_sa', 'CA', 'shared.bin', 70000, 1)");
    sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_sb', 'CB', 'shared.bin', 70000, 2)");
    sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_sc', 'CA', 'after.txt', 23, 3)");
    sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 3, 'msi_shared.cab')");
    for (int i = 0; sequence[i][0]; i++)
        if (!strcmp(sequence[i][0], "CostInitialize") || !strcmp(sequence[i][0], "FileCost") || !strcmp(sequence[i][0], "CostFinalize") ||
            !strcmp(sequence[i][0], "InstallValidate") || !strcmp(sequence[i][0], "InstallInitialize") || !strcmp(sequence[i][0], "ProcessComponents") ||
            !strcmp(sequence[i][0], "RemoveFiles") || !strcmp(sequence[i][0], "InstallFiles") || !strcmp(sequence[i][0], "RegisterProduct") ||
            !strcmp(sequence[i][0], "PublishFeatures") || !strcmp(sequence[i][0], "PublishProduct") || !strcmp(sequence[i][0], "InstallFinalize"))
            sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('%s', '%s', %s)", sequence[i][0], sequence[i][1], sequence[i][2]);
    set_suminfo(db, "x64;1033", "{9A000000-0000-0000-0000-0000000000F1}", 2);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    CHECKR(MsiInstallProductA(pkg, NULL), 0);
    static const char *const out[] = { "C:\\Program Files\\Titania MSI Shared\\shared.bin", "C:\\Program Files\\Titania MSI Shared\\gac\\shared.bin" };
    for (int i = 0; i < 2; i++) {
        size_t n = 0;
        f = fopen(out[i], "rb");
        if (!f) { char alt[MAX_PATH]; snprintf(alt, sizeof alt, "C:\\Program Files (x86)%s", out[i] + strlen("C:\\Program Files")); f = fopen(alt, "rb"); }
        if (f) { n = fread(got, 1, sizeof got, f); fclose(f); }
        if (n != sizeof want) printf("  %s: %zu bytes\n", out[i], n);
        CHECK(n == sizeof want && !memcmp(got, want, sizeof want));
    }
    CHECK(exists("C:\\Program Files\\Titania MSI Shared\\after.txt") || exists("C:\\Program Files (x86)\\Titania MSI Shared\\after.txt"));
    CHECKR(MsiConfigureProductA(code, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(!exists("C:\\Program Files\\Titania MSI Shared\\shared.bin") && !exists("C:\\Program Files (x86)\\Titania MSI Shared\\shared.bin"));
}

/* Bug: .NET assemblies (MsiAssembly Attributes 0) were left in the component's directory; Windows Installer puts
 * them into the global assembly cache, where programs bind to them (the XNA Framework 4.0's assemblies). Runtime 4
 * assemblies go to Microsoft.NET\assembly\GAC_<arch>, runtime 2 ones to assembly\GAC_<arch>; versions as the
 * cache writes them; the removal takes them out again. */
static void test_net_assemblies(void)
{
    MSIHANDLE db;
    char pkg[MAX_PATH];
    const char *code = "{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9E01}";
    copy_fixture("msi_net.cab");
    path(pkg, "netasm.msi");
    DeleteFileA(pkg);
    CHECKR(MsiOpenDatabaseA(pkg, MSIDBOPEN_CREATE, &db), 0);
    create_schema(db);
    sql(db, "CREATE TABLE `MsiAssembly` (`Component_` CHAR(72) NOT NULL, `Feature_` CHAR(38) NOT NULL, `File_Manifest` CHAR(72), `File_Application` CHAR(72), `Attributes` SHORT PRIMARY KEY `Component_`)");
    sql(db, "CREATE TABLE `MsiAssemblyName` (`Component_` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL, `Value` CHAR(255) NOT NULL PRIMARY KEY `Component_`, `Name`)");
    sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%s')", code);
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania MSI .NET Assemblies')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('ProgramFilesFolder', 'TARGETDIR', '.')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'ProgramFilesFolder', 'TTMSINET|Titania MSI Net')");
    static const char *const comps[][6] = {   /* component, file, file name, name, version, processorArchitecture */
        { "CNet4", "f_net4", "TtNet4.dll", "TtNet4", "1.2.03.0", "MSIL" },
        { "CNet2", "f_net2", "TtNet2.dll", "TtNet2", "2.0.0.0", "" },
        { "CNet32", "f_net32", "TtNet32.dll", "TtNet32", "4.0.0.00000", "x86" } };
    for (int i = 0; i < 3; i++) {
        sqlf(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('%s', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9E1%d}', 'INSTALLDIR', 0, '%s')", comps[i][0], i, comps[i][1]);
        sqlf(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', '%s')", comps[i][0]);
        sqlf(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('%s', '%s', 'x%d.dll|%s', 1536, %d)", comps[i][1], comps[i][0], i, comps[i][2], i + 1);
        sqlf(db, "INSERT INTO `MsiAssembly` (`Component_`, `Feature_`, `File_Manifest`, `Attributes`) VALUES ('%s', 'Main', '%s', 0)", comps[i][0], comps[i][1]);
        sqlf(db, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('%s', 'name', '%s')", comps[i][0], comps[i][3]);
        sqlf(db, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('%s', 'version', '%s')", comps[i][0], comps[i][4]);
        sqlf(db, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('%s', 'culture', 'neutral')", comps[i][0]);
        sqlf(db, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('%s', 'publicKeyToken', '842CF8BE1DE50553')", comps[i][0]);
        if (comps[i][5][0]) sqlf(db, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('%s', 'processorArchitecture', '%s')", comps[i][0], comps[i][5]);
    }
    sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
    sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 3, 'msi_net.cab')");
    for (int i = 0; sequence[i][0]; i++)
        if (strcmp(sequence[i][0], "SetByCA") && strcmp(sequence[i][0], "FailIfAsked") && strcmp(sequence[i][0], "SetMarkerData") && strcmp(sequence[i][0], "WriteMarker") &&
            strcmp(sequence[i][0], "ProbeCA"))
            sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('%s', '%s', %s)", sequence[i][0], sequence[i][1], sequence[i][2]);
    sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('MsiUnpublishAssemblies', '', 3400)");
    sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('MsiPublishAssemblies', '', 4100)");
    set_suminfo(db, "x64;1033", "{9A000000-0000-0000-0000-0000000000E1}", 2);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    static const char *const gac[] = {
        "C:\\windows\\Microsoft.NET\\assembly\\GAC_MSIL\\TtNet4\\v4.0_1.2.3.0__842cf8be1de50553\\TtNet4.dll",
        "C:\\windows\\assembly\\GAC_MSIL\\TtNet2\\2.0.0.0__842cf8be1de50553\\TtNet2.dll",
        "C:\\windows\\Microsoft.NET\\assembly\\GAC_32\\TtNet32\\v4.0_4.0.0.0__842cf8be1de50553\\TtNet32.dll" };
    /* Bug (review 75 F10): a file of the same assembly identity in the cache was replaced whatever its file version.
     * As the cache does: a file with a higher version stays (here a copy of system32's mscoree.dll, 10.0, against the
     * package's unversioned one), one with an equal (no) version is replaced */
    char sysdir[MAX_PATH], held[MAX_PATH];
    GetSystemDirectoryA(sysdir, MAX_PATH);
    snprintf(held, sizeof held, "%s\\mscoree.dll", sysdir);
    /* Bug (topic 109): only the assembly's own two directories were created; in a prefix no earlier run had
     * installed into (a fresh test prefix: every full check) the cache roots Microsoft.NET\assembly\GAC_MSIL and
     * assembly\GAC_MSIL did not exist yet, so the copy failed and the check below with it. All parents now. */
    make_parents(gac[0]);
    CHECK(CopyFileA(held, gac[0], FALSE));
    make_parents(gac[1]);
    HANDLE old = CreateFileA(gac[1], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w;
    if (old != INVALID_HANDLE_VALUE) { WriteFile(old, "old unversioned", 15, &w, NULL); CloseHandle(old); }
    CHECKR(MsiInstallProductA(pkg, NULL), 0);
    DWORD vh = 0;
    CHECK(GetFileVersionInfoSizeA(gac[0], &vh) > 0);   /* the higher version stayed */
    HANDLE nf = CreateFileA(gac[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(nf != INVALID_HANDLE_VALUE && GetFileSize(nf, NULL) != 15);   /* the equal one was replaced */
    if (nf != INVALID_HANDLE_VALUE) CloseHandle(nf);
    for (int i = 0; i < 3; i++) {
        if (!exists(gac[i])) printf("  missing %s\n", gac[i]);
        CHECK(exists(gac[i]));
    }
    CHECK(!exists("C:\\Program Files\\Titania MSI Net\\TtNet4.dll") && !exists("C:\\Program Files (x86)\\Titania MSI Net\\TtNet4.dll"));
    CHECKR(MsiConfigureProductA(code, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    for (int i = 0; i < 3; i++) CHECK(!exists(gac[i]));
    CHECK(!exists("C:\\windows\\Microsoft.NET\\assembly\\GAC_MSIL\\TtNet4"));
}

/* ------------------------------------------------------------------ cabinet.dll FDI */

static char fdi_out[64][32];
static int fdi_files, fdi_closed;
static long fdi_sizes[64];
static void *DIAMONDAPI fdi_alloc(ULONG n) { return HeapAlloc(GetProcessHeap(), 0, n); }
static void DIAMONDAPI fdi_free(void *p) { HeapFree(GetProcessHeap(), 0, p); }
/* handle 2000: the program's cabinet in memory (bootstrappers read the one embedded in their executable), which
 * counts reads at or past its end */
static BYTE *memcab; static LONG memcab_size, memcab_pos; static int memcab_reads, memcab_bad;
static INT_PTR DIAMONDAPI fdi_open(char *name, int flags, int mode) { if (strstr(name, "memcab")) { memcab_pos = 0; return 2000; } return _open(name, _O_BINARY | _O_RDONLY); }
static UINT DIAMONDAPI fdi_read(INT_PTR h, void *b, UINT n)
{
    if (h != 2000) return (UINT)_read((int)h, b, n);
    memcab_reads++;
    if (memcab_pos >= memcab_size) { memcab_bad++; return 0; }
    UINT k = n < (UINT)(memcab_size - memcab_pos) ? n : (UINT)(memcab_size - memcab_pos);
    memcpy(b, memcab + memcab_pos, k); memcab_pos += k;
    return k;
}
static unsigned fdi_sums[64];   /* FNV-1a of what each file got */
static unsigned fnv(unsigned h, const void *b, UINT n) { const unsigned char *p = b; while (n--) { h ^= *p++; h *= 16777619u; } return h; }
static int fdi_fail_write, fdi_abort_closed;
static UINT DIAMONDAPI fdi_write(INT_PTR h, void *b, UINT n)
{
    if (fdi_fail_write && h >= 1000 && h != 2000) return (UINT)-1;
    if (h >= 1000) { fdi_sizes[h - 1000] += n; fdi_sums[h - 1000] = fnv(fdi_sums[h - 1000], b, n); return n; }
    return (UINT)_write((int)h, b, n);
}
static int DIAMONDAPI fdi_close(INT_PTR h)
{
    if (h >= 1000 && h != 2000) { fdi_abort_closed++; return 0; }
    return h >= 1000 ? 0 : _close((int)h);
}
static LONG DIAMONDAPI fdi_seek(INT_PTR h, LONG d, int t)
{
    if (h != 2000) return _lseek((int)h, d, t);
    LONG p = (t == SEEK_SET ? 0 : t == SEEK_CUR ? memcab_pos : memcab_size) + d;
    if (p < 0) return -1;
    return memcab_pos = p;
}
static INT_PTR DIAMONDAPI fdi_notify(FDINOTIFICATIONTYPE t, PFDINOTIFICATION n)
{
    if (t == fdintCOPY_FILE) {
        int i = fdi_files++;
        snprintf(fdi_out[i], 32, "%s", n->psz1);
        fdi_sizes[i] = 0;
        if (!strcmp(n->psz1, "f_dup")) return 0;   /* skipped */
        return 1000 + i;
    }
    if (t == fdintCLOSE_FILE_INFO) { fdi_closed++; return TRUE; }
    return 0;
}
static void test_fdi(void)
{
    ERF erf = { 0 };
    HFDI h = FDICreate(fdi_alloc, fdi_free, fdi_open, fdi_read, fdi_write, fdi_close, fdi_seek, cpuUNKNOWN, &erf);
    CHECK(h != NULL);
    char cab[MAX_PATH], big[MAX_PATH], pathbuf[MAX_PATH];
    snprintf(cab, MAX_PATH, "%s\\msi_mszip.cab", dir);
    FDICABINETINFO ci;
    int fd = _open(cab, _O_BINARY | _O_RDONLY);
    CHECK(FDIIsCabinet(h, fd, &ci));
    CHECK(ci.cFiles == 5 && ci.cFolders == 2 && ci.setID == 0x1234 && !ci.hasnext);
    _close(fd);
    snprintf(big, MAX_PATH, "%s\\msi_big.bin", dir);
    fd = _open(big, _O_BINARY | _O_RDONLY);
    CHECK(!FDIIsCabinet(h, fd, &ci));
    _close(fd);
    snprintf(pathbuf, MAX_PATH, "%s\\", dir);
    CHECK(FDICopy(h, "msi_mszip.cab", pathbuf, 0, fdi_notify, NULL, NULL));
    CHECK(fdi_files == 5 && fdi_closed == 4);
    CHECK(!strcmp(fdi_out[0], "f_big") && fdi_sizes[0] == 100000);
    CHECK(!strcmp(fdi_out[4], "f_small") && fdi_sizes[4] == 33);
    CHECK(!FDICopy(h, "no_such.cab", pathbuf, 0, fdi_notify, NULL, NULL));
    CHECK(erf.fError && erf.erfOper == FDIERROR_CABINET_NOT_FOUND);
    /* an LZX folder (bug: "not supported"; the cabinets of the VC++ 2005-2010 redistributables are LZX): verbatim,
     * aligned-offset and uncompressed blocks over four frames, with E8 translation; byte for byte the original */
    fdi_files = fdi_closed = 0; memset(fdi_sizes, 0, sizeof fdi_sizes);
    for (int i = 0; i < 64; i++) fdi_sums[i] = 2166136261u;
    memset(&erf, 0, sizeof erf);
    CHECK(FDICopy(h, "msi_lzx.cab", pathbuf, 0, fdi_notify, NULL, NULL));
    CHECK(fdi_files == 2 && !strcmp(fdi_out[0], "f_lzx_big") && fdi_sizes[0] == 100000 && !strcmp(fdi_out[1], "f_lzx_small") && fdi_sizes[1] == 30);
    {
        char ref[MAX_PATH]; snprintf(ref, MAX_PATH, "%s\\msi_lzx.bin", dir);
        static char buf[100000];
        int rf = _open(ref, _O_BINARY | _O_RDONLY);
        int got = rf >= 0 ? _read(rf, buf, sizeof buf) : -1;
        if (rf >= 0) _close(rf);
        CHECK(got == 100000 && fnv(2166136261u, buf, 100000) == fdi_sums[0]);
        CHECK(fnv(2166136261u, "small file after the big one\r\n", 30) == fdi_sums[1]);
    }
    /* its last data block cut short: an error, not invented data */
    memset(&erf, 0, sizeof erf);
    CHECK(!FDICopy(h, "msi_lzx_bad.cab", pathbuf, 0, fdi_notify, NULL, NULL));
    CHECK(erf.fError && erf.erfOper == FDIERROR_CORRUPT_CABINET);
    /* the program's cabinet in memory: whole, cut inside a data block, cut inside the header, 1 byte, empty: no read
     * at its end (bug: after a short read, one more read at the end of the program's data) */
    {
        static BYTE cabbuf[1 << 18];
        int cf = _open(cab, _O_BINARY | _O_RDONLY);
        int n = cf >= 0 ? _read(cf, cabbuf, sizeof cabbuf) : -1;
        if (cf >= 0) _close(cf);
        CHECK(n > 100 && n < (int)sizeof cabbuf);
        memcab = cabbuf;
        const LONG cuts[] = { n, n - 7, 20, 1, 0 };
        for (int k = 0; k < 5 && n > 100; k++) {
            memcab_size = cuts[k]; memcab_reads = memcab_bad = 0;
            fdi_files = fdi_closed = 0;
            memcab_pos = 0;
            BOOL is = FDIIsCabinet(h, 2000, &ci);
            CHECK(is == (k < 2));
            memset(&erf, 0, sizeof erf);
            BOOL ok = FDICopy(h, "memcab", pathbuf, 0, fdi_notify, NULL, NULL);
            CHECK(ok == !k);
            if (!k) CHECK(fdi_files == 5);
            if (memcab_bad) printf("memcab cut %ld: %d of %d reads at the end\n", (long)cuts[k], memcab_bad, memcab_reads);
            CHECK(memcab_bad == (cuts[k] ? 0 : 2));   /* empty: the header read finds the end (Windows reads it there too) */
        }
    }
    /* regression: LZX odd-length uncompressed block ending at exact 32 KiB frame boundary must not
     * consume byte 0 of the following frame */
    {
        static BYTE lzx_cab[36 + 8 + 24 + 8 + 32802 + 8 + 32];
        static BYTE expected[32768 + 16];
        memset(lzx_cab, 0, sizeof lzx_cab);
        expected[0] = 'A';
        for (int i = 0; i < 32767; i++) expected[1 + i] = (BYTE)((i * 7 + 3) & 0xFF);
        memcpy(expected + 32768, "FRAME2_BOUNDARY!", 16);
        DWORD total_sz = (DWORD)sizeof lzx_cab;
        /* CFHEADER */
        memcpy(lzx_cab, "MSCF", 4);
        memcpy(lzx_cab + 8, &total_sz, 4);
        DWORD coff_files = 36 + 8; memcpy(lzx_cab + 16, &coff_files, 4);
        lzx_cab[24] = 3; lzx_cab[25] = 1; /* version 1.3 */
        *(WORD *)(lzx_cab + 26) = 1; /* cFolders */
        *(WORD *)(lzx_cab + 28) = 1; /* cFiles */
        *(WORD *)(lzx_cab + 32) = 1; /* setID */
        /* CFFOLDER at 36 */
        DWORD coff_data = 36 + 8 + 24; memcpy(lzx_cab + 36, &coff_data, 4);
        *(WORD *)(lzx_cab + 40) = 2;      /* cCFData */
        *(WORD *)(lzx_cab + 42) = 0x0F03; /* LZX window 15 (32 KiB) */
        /* CFFILE at 44 (16 + 8 bytes) */
        DWORD cb_file = 32768 + 16; memcpy(lzx_cab + 44, &cb_file, 4);
        memcpy(lzx_cab + 60, "lzx_odd", 8);
        /* CFDATA 1 at 68: 32802 compressed -> 32768 uncompressed */
        BYTE *d1 = lzx_cab + 68;
        *(WORD *)(d1 + 4) = 32802;
        *(WORD *)(d1 + 6) = 32768;
        BYTE *p = d1 + 8;
        /* Frame 1, block 1: intel=0, type=3, size=1 (w0=0x3000, w1=0x0010), R0=R1=R2=1, 1 byte, 1 pad */
        p[0] = 0x00; p[1] = 0x30; p[2] = 0x10; p[3] = 0x00; p += 4;
        DWORD ones[3] = { 1, 1, 1 };
        memcpy(p, ones, 12); p += 12;
        *p++ = expected[0];
        *p++ = 0; /* odd-length pad */
        /* Frame 1, block 2: type=3, size=32767 (w0=0x600F, w1=0xFFE0), R0=R1=R2=1, 32767 bytes, 1 pad */
        p[0] = 0x0F; p[1] = 0x60; p[2] = 0xE0; p[3] = 0xFF; p += 4;
        memcpy(p, ones, 12); p += 12;
        memcpy(p, expected + 1, 32767); p += 32767;
        *p++ = 0; /* odd-length pad at frame end */
        /* CFDATA 2: 32 compressed -> 16 uncompressed */
        BYTE *d2 = p;
        *(WORD *)(d2 + 4) = 32;
        *(WORD *)(d2 + 6) = 16;
        p = d2 + 8;
        /* Frame 2, block 3: type=3, size=16 (w0=0x6000, w1=0x0200), R0=R1=R2=1, 16 bytes */
        p[0] = 0x00; p[1] = 0x60; p[2] = 0x00; p[3] = 0x02; p += 4;
        memcpy(p, ones, 12); p += 12;
        memcpy(p, expected + 32768, 16);

        memcab = lzx_cab; memcab_size = (LONG)sizeof lzx_cab; memcab_pos = 0;
        fdi_files = fdi_closed = 0; fdi_sizes[0] = 0; fdi_sums[0] = 2166136261u;
        memset(&erf, 0, sizeof erf);
        CHECK(FDICopy(h, "memcab", pathbuf, 0, fdi_notify, NULL, NULL));
        CHECK(fdi_files == 1 && fdi_closed == 1 && fdi_sizes[0] == 32784 &&
              fdi_sums[0] == fnv(2166136261u, expected, sizeof expected));

        /* regression: early abort during FDICopy must close open target file handles */
        memcab_pos = 0; fdi_files = fdi_closed = fdi_abort_closed = 0;
        fdi_fail_write = 1;
        memset(&erf, 0, sizeof erf);
        CHECK(!FDICopy(h, "memcab", pathbuf, 0, fdi_notify, NULL, NULL));
        fdi_fail_write = 0;
        CHECK(fdi_abort_closed == 1);
    }
    CHECK(FDIDestroy(h));
}

/* ------------------------------------------------------------------ cabinet.dll FCI & Extract */

struct fci_test_ctx {
    int placed_count;
    int status_file_calls;
    int status_folder_calls;
    int status_cab_calls;
};

static void *DIAMONDAPI fci_t_alloc(ULONG cb) { return HeapAlloc(GetProcessHeap(), 0, cb); }
static void DIAMONDAPI fci_t_free(void *mem) { HeapFree(GetProcessHeap(), 0, mem); }
static INT_PTR DIAMONDAPI fci_t_open(char *file, int oflag, int pmode, int *err, void *pv)
{
    (void)pv;
    int fd = _open(file, oflag, pmode);
    if (fd == -1 && err) *err = errno;
    return (INT_PTR)fd;
}
static UINT DIAMONDAPI fci_t_read(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{
    (void)pv;
    int r = _read((int)hf, mem, cb);
    if (r == -1 && err) *err = errno;
    return (UINT)r;
}
static UINT DIAMONDAPI fci_t_write(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{
    (void)pv;
    int r = _write((int)hf, mem, cb);
    if (r == -1 && err) *err = errno;
    return (UINT)r;
}
static int DIAMONDAPI fci_t_close(INT_PTR hf, int *err, void *pv)
{
    (void)pv;
    int r = _close((int)hf);
    if (r == -1 && err) *err = errno;
    return r;
}
static LONG DIAMONDAPI fci_t_seek(INT_PTR hf, LONG dist, int seektype, int *err, void *pv)
{
    (void)pv;
    LONG r = _lseek((int)hf, dist, seektype);
    if (r == -1 && err) *err = errno;
    return r;
}
static int DIAMONDAPI fci_t_delete(char *file, int *err, void *pv)
{
    (void)pv;
    int r = remove(file);
    if (r == -1 && err) *err = errno;
    return r;
}
static BOOL DIAMONDAPI fci_t_get_temp(char *name, int cb, void *pv)
{
    (void)pv;
    static int seq = 0;
    snprintf(name, (size_t)cb, "%s\\fci_tmp_%d.tmp", testdir, ++seq);
    return TRUE;
}
static int DIAMONDAPI fci_t_file_placed(PCCAB pccab, char *file, LONG cbFile, BOOL fCont, void *pv)
{
    (void)pccab; (void)file; (void)cbFile; (void)fCont;
    struct fci_test_ctx *c = (struct fci_test_ctx *)pv;
    if (c) c->placed_count++;
    return 0;
}
static BOOL DIAMONDAPI fci_t_get_next_cab(PCCAB pccab, ULONG cbPrev, void *pv)
{
    (void)cbPrev; (void)pv;
    snprintf(pccab->szCab, sizeof(pccab->szCab), "fci_next_%d.cab", pccab->iCab);
    return TRUE;
}
static LONG DIAMONDAPI fci_t_status(UINT typeStatus, ULONG cb1, ULONG cb2, void *pv)
{
    (void)cb1; (void)cb2;
    struct fci_test_ctx *c = (struct fci_test_ctx *)pv;
    if (c) {
        if (typeStatus == statusFile) c->status_file_calls++;
        else if (typeStatus == statusFolder) c->status_folder_calls++;
        else if (typeStatus == statusCabinet) c->status_cab_calls++;
    }
    return 0;
}
static INT_PTR DIAMONDAPI fci_t_open_info(char *name, USHORT *pdate, USHORT *ptime, USHORT *pattribs, int *err, void *pv)
{
    (void)pv;
    *pdate = 0x5B7D;
    *ptime = 0x6000;
    *pattribs = 0x20;
    int fd = _open(name, _O_BINARY | _O_RDONLY, 0);
    if (fd == -1 && err) *err = errno;
    return (INT_PTR)fd;
}

typedef struct tt_cab_flist {
    LPSTR FileName;
    struct tt_cab_flist *next;
    BOOL DoExtract;
} tt_cab_flist_t;
typedef struct tt_cab_session {
    INT FileSize;
    ERF Error;
    tt_cab_flist_t *FileList;
    INT FileCount;
    INT Operation;
    CHAR Destination[MAX_PATH];
    CHAR CurrentFile[MAX_PATH];
    CHAR Reserved[MAX_PATH];
    tt_cab_flist_t *FilterList;
} tt_cab_session_t;

static void test_fci(void)
{
    HMODULE hcab = GetModuleHandleA("cabinet.dll");
    CHECK(hcab != NULL);
    typedef LPCSTR (WINAPI *pGetDllVersion)(void);
    typedef HRESULT (WINAPI *pExtract)(tt_cab_session_t *, LPCSTR);
    typedef void (WINAPI *pDeleteExtractedFiles)(tt_cab_session_t *);
    pGetDllVersion fn_ver = (pGetDllVersion)GetProcAddress(hcab, "GetDllVersion");
    pExtract fn_extract = (pExtract)GetProcAddress(hcab, "Extract");
    pDeleteExtractedFiles fn_del = (pDeleteExtractedFiles)GetProcAddress(hcab, "DeleteExtractedFiles");
    CHECK(fn_ver != NULL && fn_extract != NULL && fn_del != NULL);
    if (fn_ver) {
        LPCSTR vs = fn_ver();
        CHECK(vs != NULL && vs[0] >= '0' && vs[0] <= '9');
    }

    CHECK(sizeof(CCAB) == 804);

    /* Error cases */
    ERF erf = { 0 };
    CHECK(FCICreate(&erf, fci_t_file_placed, fci_t_alloc, fci_t_free, fci_t_open, fci_t_read, fci_t_write,
                    fci_t_close, fci_t_seek, fci_t_delete, fci_t_get_temp, NULL, NULL) == NULL);
    CHECK(erf.fError);
    CHECK(!FCIDestroy(NULL));

    /* Prepare 5 test source files exercising NONE multi-block, MSZIP multi-block sliding dictionary,
     * multiple files per folder, 0-byte file, and explicit FCIFlushFolder */
    static BYTE plain_data[40000];
    static BYTE mszip_big[95000];
    for (size_t i = 0; i < sizeof(plain_data); i++)
        plain_data[i] = (BYTE)((i * 37 + 11) & 0xFF);
    {
        unsigned x = 54321;
        size_t pos = 0;
        while (pos < sizeof(mszip_big)) {
            char line[80];
            x = (x * 1103515245u + 12345u) & 0x7FFFFFFFu;
            int n = snprintf(line, sizeof(line), "FCI-MSZIP-record-%06u-payload-%04u-repeat-window\r\n",
                             (unsigned)pos, x % 1000u);
            size_t copy = sizeof(mszip_big) - pos < (size_t)n ? sizeof(mszip_big) - pos : (size_t)n;
            memcpy(mszip_big + pos, line, copy);
            pos += copy;
        }
    }
    const char *small_txt = "hello from FCI MSZIP second file in same folder\r\n";
    const char *folder2_txt = "after explicit FCIFlushFolder\r\n";

    char p_plain[MAX_PATH], p_big[MAX_PATH], p_small[MAX_PATH], p_empty[MAX_PATH], p_f2[MAX_PATH];
    path(p_plain, "fci_plain.bin");
    path(p_big, "fci_mszip_big.bin");
    path(p_small, "fci_mszip_small.txt");
    path(p_empty, "fci_empty.bin");
    path(p_f2, "fci_folder2.txt");

    FILE *fp;
    fp = fopen(p_plain, "wb"); CHECK(fp != NULL); if (fp) { fwrite(plain_data, 1, sizeof(plain_data), fp); fclose(fp); }
    fp = fopen(p_big, "wb");   CHECK(fp != NULL); if (fp) { fwrite(mszip_big, 1, sizeof(mszip_big), fp); fclose(fp); }
    fp = fopen(p_small, "wb"); CHECK(fp != NULL); if (fp) { fwrite(small_txt, 1, strlen(small_txt), fp); fclose(fp); }
    fp = fopen(p_empty, "wb"); CHECK(fp != NULL); if (fp) { fclose(fp); }
    fp = fopen(p_f2, "wb");    CHECK(fp != NULL); if (fp) { fwrite(folder2_txt, 1, strlen(folder2_txt), fp); fclose(fp); }

    CCAB ccab;
    memset(&ccab, 0, sizeof(ccab));
    ccab.cb = CB_MAX_DISK;
    ccab.cbFolderThresh = 0x7FFFFFFF;
    ccab.iCab = 1;
    ccab.iDisk = 1;
    ccab.setID = 0x4242;
    snprintf(ccab.szDisk, sizeof(ccab.szDisk), "DISK1");
    snprintf(ccab.szCab, sizeof(ccab.szCab), "fci_roundtrip.cab");
    snprintf(ccab.szCabPath, sizeof(ccab.szCabPath), "%s\\", testdir);

    struct fci_test_ctx ctx = { 0, 0, 0, 0 };
    memset(&erf, 0, sizeof(erf));
    HFCI hfci = FCICreate(&erf, fci_t_file_placed, fci_t_alloc, fci_t_free, fci_t_open, fci_t_read, fci_t_write,
                          fci_t_close, fci_t_seek, fci_t_delete, fci_t_get_temp, &ccab, &ctx);
    CHECK(hfci != NULL && !erf.fError);

    /* Unsupported compression type must fail with FCIERR_BAD_COMPR_TYPE */
    CHECK(!FCIAddFile(hfci, p_plain, "bad.bin", FALSE, fci_t_get_next_cab, fci_t_status, fci_t_open_info, tcompTYPE_QUANTUM));
    CHECK(erf.fError && erf.erfOper == FCIERR_BAD_COMPR_TYPE);
    memset(&erf, 0, sizeof(erf));

    /* Folder 0: NONE (40000 bytes -> 2 blocks) */
    CHECK(FCIAddFile(hfci, p_plain, "plain.bin", FALSE, fci_t_get_next_cab, fci_t_status, fci_t_open_info, tcompTYPE_NONE));
    /* Folder 1: MSZIP (95000 + small + 0-byte -> 3 blocks with sliding dictionary) */
    CHECK(FCIAddFile(hfci, p_big, "mszip_big.bin", FALSE, fci_t_get_next_cab, fci_t_status, fci_t_open_info, tcompTYPE_MSZIP));
    CHECK(FCIAddFile(hfci, p_small, "mszip_small.txt", FALSE, fci_t_get_next_cab, fci_t_status, fci_t_open_info, tcompTYPE_MSZIP));
    CHECK(FCIAddFile(hfci, p_empty, "empty.bin", FALSE, fci_t_get_next_cab, fci_t_status, fci_t_open_info, tcompTYPE_MSZIP));
    CHECK(FCIFlushFolder(hfci, fci_t_get_next_cab, fci_t_status));
    /* Folder 2: MSZIP after explicit flush */
    CHECK(FCIAddFile(hfci, p_f2, "folder2.txt", TRUE, fci_t_get_next_cab, fci_t_status, fci_t_open_info, tcompTYPE_MSZIP));
    CHECK(FCIFlushCabinet(hfci, FALSE, fci_t_get_next_cab, fci_t_status));
    CHECK(FCIDestroy(hfci));

    CHECK(ctx.placed_count == 5);
    CHECK(ctx.status_file_calls >= 6);
    CHECK(ctx.status_folder_calls == 3);
    CHECK(ctx.status_cab_calls == 1);

    /* Round-trip verify with FDICreate / FDIIsCabinet / FDICopy */
    ERF ferf = { 0 };
    HFDI hfdi = FDICreate(fdi_alloc, fdi_free, fdi_open, fdi_read, fdi_write, fdi_close, fdi_seek, cpuUNKNOWN, &ferf);
    CHECK(hfdi != NULL);
    char cab_full[MAX_PATH], cab_dir[MAX_PATH];
    path(cab_full, "fci_roundtrip.cab");
    snprintf(cab_dir, sizeof(cab_dir), "%s\\", testdir);
    FDICABINETINFO ci;
    int fd = _open(cab_full, _O_BINARY | _O_RDONLY);
    CHECK(fd >= 0);
    CHECK(FDIIsCabinet(hfdi, fd, &ci));
    CHECK(ci.cFiles == 5 && ci.cFolders == 3 && ci.setID == 0x4242 && ci.iCabinet == 0 /* Win11: 0-based in the header */ && !ci.hasnext && !ci.hasprev);
    _close(fd);

    fdi_files = fdi_closed = 0;
    memset(fdi_sizes, 0, sizeof(fdi_sizes));
    for (int i = 0; i < 64; i++) fdi_sums[i] = 2166136261u;
    CHECK(FDICopy(hfdi, "fci_roundtrip.cab", cab_dir, 0, fdi_notify, NULL, NULL));
    CHECK(fdi_files == 5 && fdi_closed == 5);
    CHECK(!strcmp(fdi_out[0], "plain.bin") && fdi_sizes[0] == (long)sizeof(plain_data) &&
          fdi_sums[0] == fnv(2166136261u, plain_data, sizeof(plain_data)));
    CHECK(!strcmp(fdi_out[1], "mszip_big.bin") && fdi_sizes[1] == (long)sizeof(mszip_big) &&
          fdi_sums[1] == fnv(2166136261u, mszip_big, sizeof(mszip_big)));
    CHECK(!strcmp(fdi_out[2], "mszip_small.txt") && fdi_sizes[2] == (long)strlen(small_txt) &&
          fdi_sums[2] == fnv(2166136261u, small_txt, (UINT)strlen(small_txt)));
    CHECK(!strcmp(fdi_out[3], "empty.bin") && fdi_sizes[3] == 0);
    CHECK(!strcmp(fdi_out[4], "folder2.txt") && fdi_sizes[4] == (long)strlen(folder2_txt) &&
          fdi_sums[4] == fnv(2166136261u, folder2_txt, (UINT)strlen(folder2_txt)));
    CHECK(FDIDestroy(hfdi));

    /* Verify cabinet!Extract + cabinet!DeleteExtractedFiles on the FCI-created cabinet */
    if (fn_extract && fn_del) {
        char ext_dir[MAX_PATH], ext_file[MAX_PATH], ext_plain[MAX_PATH];
        path(ext_dir, "fci_ext");
        CreateDirectoryA(ext_dir, NULL);
        snprintf(ext_file, sizeof(ext_file), "%s\\folder2.txt", ext_dir);
        snprintf(ext_plain, sizeof(ext_plain), "%s\\plain.bin", ext_dir);

        /* 1. EXTRACT_FILLFILELIST only: must NOT extract files and DeleteExtractedFiles must NOT
         * unlink pre-existing files on disk (H1 regression) */
        {
            FILE *sf = fopen(ext_file, "wb");
            CHECK(sf != NULL);
            if (sf) { fwrite("KEEP_SENTINEL", 1, 13, sf); fclose(sf); }
            tt_cab_session_t sess;
            memset(&sess, 0, sizeof(sess));
            sess.Error.fError = TRUE; /* stale error must be cleared by Extract */
            sess.Operation = 1; /* EXTRACT_FILLFILELIST only */
            snprintf(sess.Destination, sizeof(sess.Destination), "%s", ext_dir);
            CHECK(fn_extract(&sess, cab_full) == S_OK);
            CHECK(!sess.Error.fError);
            CHECK(sess.FileCount == 5 && sess.FileList != NULL && sess.FileSize > 0);
            for (tt_cab_flist_t *n = sess.FileList; n; n = n->next)
                CHECK(n->DoExtract == TRUE);
            CHECK(GetFileAttributesA(ext_plain) == INVALID_FILE_ATTRIBUTES);
            fn_del(&sess);
            CHECK(sess.FileList == NULL && sess.FileCount == 0);
            /* Sentinel must still exist untouched! */
            char sbuf[32] = { 0 };
            sf = fopen(ext_file, "rb");
            CHECK(sf != NULL);
            if (sf) {
                size_t nr = fread(sbuf, 1, sizeof(sbuf) - 1, sf);
                fclose(sf);
                CHECK(nr == 13 && !strcmp(sbuf, "KEEP_SENTINEL"));
            }
            DeleteFileA(ext_file);
        }

        /* 2. Two-pass Extract: FILLFILELIST -> clear DoExtract=FALSE on plain.bin -> EXTRACTFILES */
        {
            tt_cab_session_t sess;
            memset(&sess, 0, sizeof(sess));
            sess.Operation = 1; /* EXTRACT_FILLFILELIST */
            snprintf(sess.Destination, sizeof(sess.Destination), "%s", ext_dir);
            CHECK(fn_extract(&sess, cab_full) == S_OK);
            CHECK(sess.FileCount == 5);
            for (tt_cab_flist_t *n = sess.FileList; n; n = n->next) {
                if (!strcmp(n->FileName, "plain.bin")) n->DoExtract = FALSE;
            }
            sess.Operation = 2; /* EXTRACT_EXTRACTFILES */
            CHECK(fn_extract(&sess, cab_full) == S_OK);
            /* plain.bin was skipped; folder2.txt was extracted with DoExtract flipped to FALSE */
            CHECK(GetFileAttributesA(ext_plain) == INVALID_FILE_ATTRIBUTES);
            CHECK(strstr(sess.CurrentFile, ext_dir) != NULL);
            char buf[128] = { 0 };
            FILE *ef = fopen(ext_file, "rb");
            CHECK(ef != NULL);
            if (ef) {
                size_t nr = fread(buf, 1, sizeof(buf) - 1, ef);
                fclose(ef);
                CHECK(nr == strlen(folder2_txt) && !strcmp(buf, folder2_txt));
            }
            fn_del(&sess);
            CHECK(sess.FileList == NULL && sess.FileCount == 0);
            CHECK(GetFileAttributesA(ext_file) == INVALID_FILE_ATTRIBUTES);
        }

        /* 3. FilterList INCLUSION semantics: FILLFILELIST (no EXTRACTFILES) + FilterList={"folder2.txt"}
         * extracts ONLY folder2.txt while filling all 5 entries in FileList (H1 regression) */
        {
            tt_cab_flist_t flt = { "folder2.txt", NULL, FALSE };
            tt_cab_session_t sess;
            memset(&sess, 0, sizeof(sess));
            sess.Operation = 1; /* EXTRACT_FILLFILELIST only */
            sess.FilterList = &flt;
            snprintf(sess.Destination, sizeof(sess.Destination), "%s", ext_dir);
            CHECK(fn_extract(&sess, cab_full) == S_OK);
            CHECK(sess.FileCount == 5 && sess.FileList != NULL);
            CHECK(GetFileAttributesA(ext_file) != INVALID_FILE_ATTRIBUTES);
            CHECK(GetFileAttributesA(ext_plain) == INVALID_FILE_ATTRIBUTES);
            for (tt_cab_flist_t *n = sess.FileList; n; n = n->next) {
                if (!strcmp(n->FileName, "folder2.txt")) CHECK(n->DoExtract == FALSE);
                else CHECK(n->DoExtract == TRUE);
            }
            fn_del(&sess);
            CHECK(sess.FileList == NULL && sess.FileCount == 0);
            CHECK(GetFileAttributesA(ext_file) == INVALID_FILE_ATTRIBUTES);
        }

        /* 4. Combined FILLFILELIST | EXTRACTFILES */
        {
            tt_cab_session_t sess;
            memset(&sess, 0, sizeof(sess));
            sess.Operation = 3; /* EXTRACT_FILLFILELIST | EXTRACT_EXTRACTFILES */
            snprintf(sess.Destination, sizeof(sess.Destination), "%s", ext_dir);
            CHECK(fn_extract(&sess, cab_full) == S_OK);
            CHECK(sess.FileCount == 5 && sess.FileList != NULL);
            CHECK(GetFileAttributesA(ext_file) != INVALID_FILE_ATTRIBUTES);
            CHECK(GetFileAttributesA(ext_plain) != INVALID_FILE_ATTRIBUTES);
            fn_del(&sess);
            CHECK(sess.FileList == NULL && sess.FileCount == 0);
            CHECK(GetFileAttributesA(ext_file) == INVALID_FILE_ATTRIBUTES);
            CHECK(GetFileAttributesA(ext_plain) == INVALID_FILE_ATTRIBUTES);
        }
    }
}

/* ------------------------------------------------------------------ rstrtmgr.dll */

typedef DWORD (WINAPI *pRmStartSession)(DWORD *, DWORD, WCHAR *);
typedef DWORD (WINAPI *pRmJoinSession)(DWORD *, const WCHAR *);
typedef DWORD (WINAPI *pRmEndSession)(DWORD);
typedef DWORD (WINAPI *pRmRegisterResources)(DWORD, UINT, LPCWSTR *, UINT, RM_UNIQUE_PROCESS *, UINT, LPCWSTR *);
typedef DWORD (WINAPI *pRmGetList)(DWORD, UINT *, UINT *, RM_PROCESS_INFO *, LPDWORD);
typedef DWORD (WINAPI *pRmShutdown)(DWORD, ULONG, RM_WRITE_STATUS_CALLBACK);
typedef DWORD (WINAPI *pRmRestart)(DWORD, DWORD, RM_WRITE_STATUS_CALLBACK);
typedef DWORD (WINAPI *pRmCancelCurrentTask)(DWORD);
typedef DWORD (WINAPI *pRmAddFilter)(DWORD, LPCWSTR, RM_UNIQUE_PROCESS *, LPCWSTR, RM_FILTER_ACTION);
typedef DWORD (WINAPI *pRmRemoveFilter)(DWORD, LPCWSTR, RM_UNIQUE_PROCESS *, LPCWSTR);
typedef DWORD (WINAPI *pRmGetFilterList)(DWORD, PBYTE, DWORD, LPDWORD);
typedef DWORD (WINAPI *pRmReserveHeap)(DWORD *);

static int rm_cb_calls;
static UINT rm_cb_last;
static DWORD rm_cancel_handle;
static pRmCancelCurrentTask rm_cancel_fn;

static void rm_status_cb(UINT pct)
{
    rm_cb_calls++;
    rm_cb_last = pct;
}

static void rm_cancel_cb(UINT pct)
{
    (void)pct;
    if (rm_cancel_fn) rm_cancel_fn(rm_cancel_handle);
}

static void test_rstrtmgr(void)
{
    CHECK(sizeof(RM_UNIQUE_PROCESS) == 12);
    CHECK(sizeof(RM_PROCESS_INFO) == 668);
    CHECK(sizeof(RM_FILTER_INFO) == (sizeof(void *) == 8 ? 32 : 24));

    HMODULE hrm = LoadLibraryA("rstrtmgr.dll");
    CHECK(hrm != NULL);
    if (!hrm) return;

    pRmStartSession      fn_start   = (pRmStartSession)GetProcAddress(hrm, "RmStartSession");
    pRmJoinSession       fn_join    = (pRmJoinSession)GetProcAddress(hrm, "RmJoinSession");
    pRmEndSession        fn_end     = (pRmEndSession)GetProcAddress(hrm, "RmEndSession");
    pRmRegisterResources fn_reg     = (pRmRegisterResources)GetProcAddress(hrm, "RmRegisterResources");
    pRmGetList           fn_list    = (pRmGetList)GetProcAddress(hrm, "RmGetList");
    pRmShutdown          fn_shut    = (pRmShutdown)GetProcAddress(hrm, "RmShutdown");
    pRmRestart           fn_rest    = (pRmRestart)GetProcAddress(hrm, "RmRestart");
    pRmCancelCurrentTask fn_cancel  = (pRmCancelCurrentTask)GetProcAddress(hrm, "RmCancelCurrentTask");
    pRmAddFilter         fn_addf    = (pRmAddFilter)GetProcAddress(hrm, "RmAddFilter");
    pRmRemoveFilter      fn_remf    = (pRmRemoveFilter)GetProcAddress(hrm, "RmRemoveFilter");
    pRmGetFilterList     fn_getf    = (pRmGetFilterList)GetProcAddress(hrm, "RmGetFilterList");
    pRmReserveHeap       fn_resheap = (pRmReserveHeap)GetProcAddress(hrm, "RmReserveHeap");

    CHECK(fn_start && fn_join && fn_end && fn_reg && fn_list && fn_shut &&
          fn_rest && fn_cancel && fn_addf && fn_remf && fn_getf && fn_resheap);

    WCHAR key[CCH_RM_SESSION_KEY + 1] = { 0 };
    DWORD h1 = 0, h2 = 0, hbad = 0;

    /* Invalid parameter checks */
    CHECK(fn_start(NULL, 0, key) != ERROR_SUCCESS);
    CHECK(fn_start(&h1, 1, key) == ERROR_SUCCESS && fn_end(h1) == ERROR_SUCCESS);
    h1 = 0;
    CHECK(fn_end(0xDEAD1234u) == ERROR_INVALID_HANDLE);
    CHECK(fn_resheap(NULL) == ERROR_SUCCESS);
    {
        DWORD rsz = 65536;
        CHECK(fn_resheap(&rsz) == ERROR_SUCCESS);
        rsz = 512u * 1024u * 1024u;
        CHECK(fn_resheap(&rsz) == ERROR_SUCCESS);
        rsz = 0;
        CHECK(fn_resheap(&rsz) == ERROR_SUCCESS);
    }

    /* Start + Join session */
    CHECKR(fn_start(&h1, 0, key), ERROR_SUCCESS);
    CHECK(h1 != 0 && wcslen(key) == CCH_RM_SESSION_KEY);
    for (int i = 0; i < CCH_RM_SESSION_KEY; i++) {
        WCHAR c = key[i];
        CHECK((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'));
    }
    CHECKR(fn_join(&h2, key), ERROR_SUCCESS);
    CHECK(h2 != 0 && h2 != h1);
    CHECK(fn_join(&hbad, L"00000000000000000000000000000000") == ERROR_INVALID_HANDLE);

    /* Hold a real file open and verify RmGetList finds our PID via Linux /proc/<pid>/fd */
    char lock_a[MAX_PATH];
    WCHAR lock_w[MAX_PATH];
    path(lock_a, "rm_locked_file.dat");
    MultiByteToWideChar(CP_UTF8, 0, lock_a, -1, lock_w, MAX_PATH);
    HANDLE hfile = CreateFileW(lock_w, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hfile != INVALID_HANDLE_VALUE);
    DWORD wr = 0;
    WriteFile(hfile, "locked!", 7, &wr, NULL);

    LPCWSTR files_arr[1] = { lock_w };
    CHECKR(fn_reg(h2, 1, files_arr, 0, NULL, 0, NULL), ERROR_SUCCESS);

    UINT needed = 0, count = 0;
    DWORD reasons = 0;
    CHECKR(fn_list(h1, &needed, &count, NULL, &reasons), ERROR_MORE_DATA);
    CHECK(needed >= 1 && count == 0);
    CHECK((reasons & RmRebootReasonDetectedSelf) != 0);

    RM_PROCESS_INFO *infos = (RM_PROCESS_INFO *)calloc(needed, sizeof(RM_PROCESS_INFO));
    CHECK(infos != NULL);
    count = needed;
    CHECKR(fn_list(h1, &needed, &count, infos, &reasons), ERROR_SUCCESS);
    CHECK(count >= 1);
    BOOL found_self = FALSE;
    DWORD my_pid = GetCurrentProcessId();
    for (UINT i = 0; i < count; i++) {
        if (infos[i].Process.dwProcessId == my_pid) {
            found_self = TRUE;
            CHECK(infos[i].Process.ProcessStartTime.dwLowDateTime != 0 ||
                  infos[i].Process.ProcessStartTime.dwHighDateTime != 0);
            CHECK(infos[i].strAppName[0] != 0);
            CHECK((infos[i].AppStatus & RmStatusRunning) != 0);
        }
    }
    CHECK(found_self);
    free(infos);

    /* Close file -> no longer reported */
    CloseHandle(hfile);
    needed = 99; count = 0; reasons = 99;
    CHECKR(fn_list(h1, &needed, &count, NULL, &reasons), ERROR_SUCCESS);
    CHECK(needed == 0 && count == 0 && reasons == RmRebootReasonNone);

    /* Explicit RM_UNIQUE_PROCESS registration + Filters */
    FILETIME ct = { 0 }, et = { 0 }, kt = { 0 }, ut = { 0 };
    CHECK(GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt, &ut));
    RM_UNIQUE_PROCESS up = { my_pid, ct };
    CHECKR(fn_reg(h1, 0, NULL, 1, &up, 0, NULL), ERROR_SUCCESS);

    /* Add filters (process RmNoShutdown + service RmNoRestart) */
    CHECK(fn_addf(h1, NULL, NULL, NULL, RmNoShutdown) != ERROR_SUCCESS);
    CHECKR(fn_addf(h1, NULL, &up, NULL, RmNoShutdown), ERROR_SUCCESS);
    CHECKR(fn_addf(h1, NULL, NULL, L"TestRmSvc", RmNoRestart), ERROR_SUCCESS);

    DWORD fneeded = 0;
    CHECKR(fn_getf(h1, NULL, 0, &fneeded), ERROR_MORE_DATA);
    CHECK(fneeded >= 2 * sizeof(RM_FILTER_INFO));
    BYTE *fbuf = (BYTE *)calloc(1, fneeded);
    CHECK(fbuf != NULL);
    CHECKR(fn_getf(h1, fbuf, fneeded, &fneeded), ERROR_SUCCESS);
    int fcount = 0, got_proc_flt = 0, got_svc_flt = 0;
    BYTE *cur = fbuf;
    for (;;) {
        RM_FILTER_INFO *fi = (RM_FILTER_INFO *)cur;
        fcount++;
        if (fi->FilterTrigger == RmFilterTriggerProcess && fi->FilterAction == RmNoShutdown &&
            fi->Process.dwProcessId == my_pid)
            got_proc_flt = 1;
        if (fi->FilterTrigger == RmFilterTriggerService && fi->FilterAction == RmNoRestart &&
            fi->strServiceShortName && wcscmp(fi->strServiceShortName, L"TestRmSvc") == 0)
            got_svc_flt = 1;
        if (fi->cbNextOffset == 0) break;
        cur += fi->cbNextOffset;
    }
    CHECK(fcount == 2 && got_proc_flt && got_svc_flt);
    free(fbuf);

    /* RmGetList must reflect RmStatusShutdownMasked from the process filter */
    RM_PROCESS_INFO single[4];
    needed = 0; count = 4; reasons = 0;
    CHECKR(fn_list(h1, &needed, &count, single, &reasons), ERROR_SUCCESS);
    CHECK(count >= 1 && single[0].Process.dwProcessId == my_pid);
    CHECK((single[0].AppStatus & RmStatusShutdownMasked) != 0);

    /* Remove service filter and verify filter list shrinks to 1 */
    CHECKR(fn_remf(h1, NULL, NULL, L"TestRmSvc"), ERROR_SUCCESS);
    DWORD fneeded2 = 0;
    CHECKR(fn_getf(h1, NULL, 0, &fneeded2), ERROR_MORE_DATA);
    CHECK(fneeded2 > 0 && fneeded2 < fneeded);

    /* RmShutdown + RmRestart progress callback (cdecl!) and RmCancelCurrentTask inside callback */
    rm_cb_calls = 0; rm_cb_last = 999;
    CHECKR(fn_shut(h1, 0, rm_status_cb), ERROR_SUCCESS);
    CHECK(rm_cb_calls >= 2 && rm_cb_last == 100);

    rm_cancel_handle = h1;
    rm_cancel_fn = fn_cancel;
    CHECKR(fn_shut(h1, 0, rm_cancel_cb), ERROR_CANCELLED);

    rm_cb_calls = 0; rm_cb_last = 999;
    CHECKR(fn_rest(h1, 0, rm_status_cb), ERROR_SUCCESS);
    CHECK(rm_cb_calls >= 2 && rm_cb_last == 100);

    /* Refcounted RmEndSession: closing secondary keeps primary alive; closing primary ends session & evicts secondary */
    CHECKR(fn_end(h2), ERROR_SUCCESS);
    CHECKR(fn_end(h2), ERROR_INVALID_HANDLE);
    needed = 0; count = 4; reasons = 0;
    CHECKR(fn_list(h1, &needed, &count, single, &reasons), ERROR_SUCCESS);
    DWORD h2b = 0;
    CHECKR(fn_join(&h2b, key), ERROR_SUCCESS);
    CHECKR(fn_end(h1), ERROR_SUCCESS);
    CHECKR(fn_end(h1), ERROR_INVALID_HANDLE);
    CHECKR(fn_end(h2b), ERROR_INVALID_HANDLE);
    CHECK(fn_join(&hbad, key) == ERROR_INVALID_HANDLE);

    /* RmShutdown stopped-status tracking on a real Titania child holding a locked file (M4 regression) */
    {
        char cl_a[MAX_PATH], cr_a[MAX_PATH], cmd[MAX_PATH * 3 + 32];
        WCHAR cl_w[MAX_PATH];
        path(cl_a, "rm_child_lock.dat");
        path(cr_a, "rm_child_ready.dat");
        DeleteFileA(cl_a);
        DeleteFileA(cr_a);
        MultiByteToWideChar(CP_UTF8, 0, cl_a, -1, cl_w, MAX_PATH);
        snprintf(cmd, sizeof(cmd), "\"%s\" rmchild \"%s\" \"%s\"", selfexe, cl_a, cr_a);

        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        if (pi.hProcess) {
            int ready = 0;
            for (int tries = 0; tries < 200; tries++) {
                if (GetFileAttributesA(cr_a) != INVALID_FILE_ATTRIBUTES) { ready = 1; break; }
                Sleep(25);
            }
            CHECK(ready);

            DWORD hs = 0;
            WCHAR skey[CCH_RM_SESSION_KEY + 1] = { 0 };
            CHECKR(fn_start(&hs, 0, skey), ERROR_SUCCESS);
            LPCWSTR cfiles[1] = { cl_w };
            CHECKR(fn_reg(hs, 1, cfiles, 0, NULL, 0, NULL), ERROR_SUCCESS);

            RM_PROCESS_INFO capps[8];
            UINT cneed = 0, ccnt = 8;
            DWORD creasons = 0;
            CHECKR(fn_list(hs, &cneed, &ccnt, capps, &creasons), ERROR_SUCCESS);
            BOOL saw_running = FALSE;
            for (UINT i = 0; i < ccnt; i++) {
                if (capps[i].Process.dwProcessId == pi.dwProcessId) {
                    saw_running = TRUE;
                    CHECK((capps[i].AppStatus & RmStatusRunning) != 0);
                }
            }
            CHECK(saw_running);

            rm_cb_calls = 0; rm_cb_last = 999;
            CHECKR(fn_shut(hs, RmForceShutdown, rm_status_cb), ERROR_SUCCESS);
            CHECK(rm_cb_last == 100);
            CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);

            /* After RmShutdown + child exit, RmGetList must still report the child with RmStatusStopped */
            cneed = 0; ccnt = 8; creasons = 0;
            CHECKR(fn_list(hs, &cneed, &ccnt, capps, &creasons), ERROR_SUCCESS);
            BOOL saw_stopped = FALSE;
            for (UINT i = 0; i < ccnt; i++) {
                if (capps[i].Process.dwProcessId == pi.dwProcessId) {
                    saw_stopped = TRUE;
                    CHECK((capps[i].AppStatus & RmStatusStopped) != 0);
                    CHECK((capps[i].AppStatus & RmStatusRunning) == 0);
                    CHECK(capps[i].strAppName[0] != 0);
                }
            }
            CHECK(saw_stopped);
            CHECKR(fn_end(hs), ERROR_SUCCESS);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        DeleteFileA(cl_a);
        DeleteFileA(cr_a);
    }

    FreeLibrary(hrm);
}

/* ------------------------------------------------------------------ side-by-side assemblies */

#define PRODUCT_ASM "{9A000000-0000-0000-0000-0000000000A1}"
static void write_asm_package(const char *p, int evil)
{
    MSIHANDLE db;
    char cab[MAX_PATH];
    DeleteFileA(p);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db), 0);
    create_schema(db);
    sql(db, "CREATE TABLE `MsiAssembly` (`Component_` CHAR(72) NOT NULL, `Feature_` CHAR(38) NOT NULL, `File_Manifest` CHAR(72), `File_Application` CHAR(72), `Attributes` SHORT PRIMARY KEY `Component_`)");
    sql(db, "CREATE TABLE `MsiAssemblyName` (`Component_` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL, `Value` CHAR(255) NOT NULL PRIMARY KEY `Component_`, `Name`)");
    static const char *const props[][2] = { { "ProductCode", PRODUCT_ASM }, { "ProductName", "Titania MSI Assembly Test" }, { "ProductVersion", "1.0.0" },
        { "Manufacturer", "Titania" }, { "ProductLanguage", "1033" }, { "ALLUSERS", "1" }, { "ARPSYSTEMCOMPONENT", "1" } };
    for (unsigned i = 0; i < sizeof props / sizeof props[0]; i++) sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('%s', '%s')", props[i][0], props[i][1]);
    static const char *const dirs[][3] = { { "TARGETDIR", "", "SourceDir" }, { "ProgramFilesFolder", "TARGETDIR", "." }, { "ASMDIR", "ProgramFilesFolder", "TTASM" },
        { "WindowsFolder", "TARGETDIR", "." }, { "WINSXS", "WindowsFolder", "winsxs" },
        { "UPDIR", "WINSXS", "x86_titania.msi.uplevel_0123456789abcdef_2.0.0.0_none_1122334455667788" },
        { "POLDIR", "WINSXS", "x86_policy.2.0.titania.msi.uplevel_0123456789abcdef_2.0.0.0_none_8877665544332211" } };
    for (unsigned i = 0; i < sizeof dirs / sizeof dirs[0]; i++)
        sqlf(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('%s', '%s', '%s')", dirs[i][0], dirs[i][1], dirs[i][2]);
    static const char *const comps[][2] = { { "CAsm", "ASMDIR" }, { "CUp", "UPDIR" }, { "CPol", "POLDIR" }, { "CNet", "ASMDIR" }, { "CPriv", "ASMDIR" }, { "CNoName", "ASMDIR" } };
    sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
    for (unsigned i = 0; i < sizeof comps / sizeof comps[0]; i++) {
        sqlf(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('%s', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8AA0%02u}', '%s', 0)", comps[i][0], i, comps[i][1]);
        sqlf(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', '%s')", comps[i][0]);
    }
    static const char *const files[][3] = { { "a_dll", "CAsm", "ttasm.dll" }, { "a_man", "CAsm", "ttasm.manifest" }, { "u_dll", "CUp", "ttup.dll" }, { "u_man", "CUp", "ttup.manifest" },
        { "p_pol", "CPol", "2.0.0.0.policy" }, { "n_dll", "CNet", "ttnet.dll" }, { "pr_dll", "CPriv", "ttpriv.dll" }, { "pr_man", "CPriv", "ttpriv.manifest" }, { "x_dll", "CNoName", "ttnoname.dll" } };
    for (unsigned i = 0; i < sizeof files / sizeof files[0]; i++)
        sqlf(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('%s', '%s', '%s', 100, %u)", files[i][0], files[i][1], files[i][2], i + 1);
    sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 9, '#msi_asm.cab')");
    snprintf(cab, MAX_PATH, "%s\\msi_asm.cab", dir);
    CHECKR(stream_insert(db, "msi_asm.cab", cab), 0);
    /* global Win32 assemblies: one in an ordinary directory, one already in a WinSxS-named directory, a policy; then
     * what is not published: a .NET assembly (Attributes 0), a private one (File_Application), one without names */
    sql(db, "INSERT INTO `MsiAssembly` (`Component_`, `Feature_`, `File_Manifest`, `Attributes`) VALUES ('CAsm', 'Main', 'a_man', 1)");
    sql(db, "INSERT INTO `MsiAssembly` (`Component_`, `Feature_`, `File_Manifest`, `Attributes`) VALUES ('CUp', 'Main', 'u_man', 1)");
    sql(db, "INSERT INTO `MsiAssembly` (`Component_`, `Feature_`, `File_Manifest`, `Attributes`) VALUES ('CPol', 'Main', 'p_pol', 1)");
    sql(db, "INSERT INTO `MsiAssembly` (`Component_`, `Feature_`, `Attributes`) VALUES ('CNet', 'Main', 0)");
    sql(db, "INSERT INTO `MsiAssembly` (`Component_`, `Feature_`, `File_Manifest`, `File_Application`, `Attributes`) VALUES ('CPriv', 'Main', 'pr_man', 'pr_dll', 1)");
    sql(db, "INSERT INTO `MsiAssembly` (`Component_`, `Feature_`, `File_Manifest`, `Attributes`) VALUES ('CNoName', 'Main', 'x_dll', 1)");
    static const char *const names[][3] = {
        { "CAsm", "name", "Titania.Msi.Assembly" }, { "CAsm", "version", "1.2.3.4" }, { "CAsm", "type", "win32" }, { "CAsm", "processorArchitecture", "x86" },
        { "CAsm", "publicKeyToken", "0123456789ABCDEF" },
        { "CUp", "name", "Titania.Msi.Uplevel" }, { "CUp", "version", "2.0.0.0" }, { "CUp", "type", "win32" }, { "CUp", "processorArchitecture", "x86" }, { "CUp", "publicKeyToken", "0123456789abcdef" },
        { "CPol", "name", "policy.2.0.Titania.Msi.Uplevel" }, { "CPol", "version", "2.0.0.0" }, { "CPol", "type", "win32-policy" }, { "CPol", "processorArchitecture", "x86" },
        { "CPol", "publicKeyToken", "0123456789abcdef" },
        { "CNet", "name", "Titania.Msi.Net" }, { "CNet", "version", "1.0.0.0" },
        { "CPriv", "name", "Titania.Msi.Private" }, { "CPriv", "version", "1.0.0.0" }, { "CPriv", "type", "win32" }, { "CPriv", "processorArchitecture", "x86" } };
    for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++)
        sqlf(db, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('%s', '%s', '%s')", names[i][0], names[i][1], names[i][2]);
    if (evil) {   /* review 73b L3: a name that climbs out of WinSxS: C:\windows\winsxs\x86_x\..\..\..\ttevil_... is C:\windows\ttevil_... */
        static const char *const ev[][2] = { { "name", "x\\..\\..\\..\\TTEVIL" }, { "version", "1.0.0.0" }, { "type", "win32" }, { "processorArchitecture", "x86" } };
        for (unsigned i = 0; i < sizeof ev / sizeof ev[0]; i++)
            sqlf(db, "INSERT INTO `MsiAssemblyName` (`Component_`, `Name`, `Value`) VALUES ('CNoName', '%s', '%s')", ev[i][0], ev[i][1]);
    }
    for (int i = 0; sequence[i][0]; i++)
        if (strcmp(sequence[i][0], "SetByCA") && strcmp(sequence[i][0], "FailIfAsked") && strcmp(sequence[i][0], "SetMarkerData") && strcmp(sequence[i][0], "WriteMarker"))
            sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('%s', '%s', %s)", sequence[i][0], sequence[i][1], sequence[i][2]);
    sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('MsiUnpublishAssemblies', '', 3400)");
    sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('MsiPublishAssemblies', '', 4100)");
    set_suminfo(db, "x64;1033", "{9A000000-0000-0000-0000-0000000000A2}", 2);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
}
/* the one entry of dir that matches pattern; its name into out */
static int find_one(const char *dirp, const char *pattern, char *out)
{
    char pat[MAX_PATH]; snprintf(pat, MAX_PATH, "%s\\%s", dirp, pattern);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do { if (!n++ && out) strcpy(out, fd.cFileName); } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}
/* MsiPublishAssemblies / MsiUnpublishAssemblies (bug: no-ops, so the VC++ 2005/2008 runtimes' assemblies had no
 * manifest in WinSxS\Manifests and nothing could bind to them). The package's cabinet is LZX. */
static void test_assemblies(void)
{
    char pkg[MAX_PATH], win[MAX_PATH], sxs[MAX_PATH], man[MAX_PATH], pf[MAX_PATH], p[MAX_PATH], name[MAX_PATH], text[512];
    path(pkg, "msi_asm.msi");
    write_asm_package(pkg, 0);
    GetWindowsDirectoryA(win, MAX_PATH);
    snprintf(sxs, MAX_PATH, "%s\\winsxs", win); snprintf(man, MAX_PATH, "%s\\Manifests", sxs);
    ExpandEnvironmentStringsA("%ProgramFiles(x86)%\\TTASM", pf, MAX_PATH);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    CHECKR(MsiInstallProductA(pkg, ""), 0);
    /* an assembly from an ordinary directory: its files moved into WinSxS\<key>, the manifest into Manifests\<key>.manifest;
     * the key is lowercase with the token as given and a 16-digit hash */
    CHECK(find_one(sxs, "x86_titania.msi.assembly_0123456789abcdef_1.2.3.4_none_*", name) == 1 && strlen(name) == strlen("x86_titania.msi.assembly_0123456789abcdef_1.2.3.4_none_") + 16);
    snprintf(p, MAX_PATH, "%s\\%s\\ttasm.dll", sxs, name); CHECK(exists(p));
    snprintf(p, MAX_PATH, "%s\\%s.manifest", man, name); CHECK(file_text(p, text, sizeof text) && strstr(text, "name=\"Titania.Msi.Assembly\""));
    snprintf(p, MAX_PATH, "%s\\ttasm.dll", pf); CHECK(!exists(p));   /* not left in the component's directory */
    /* one whose directory the package already names as WinSxS does: in place, under that name */
    snprintf(p, MAX_PATH, "%s\\x86_titania.msi.uplevel_0123456789abcdef_2.0.0.0_none_1122334455667788\\ttup.dll", sxs); CHECK(exists(p));
    snprintf(p, MAX_PATH, "%s\\x86_titania.msi.uplevel_0123456789abcdef_2.0.0.0_none_1122334455667788.manifest", man);
    CHECK(file_text(p, text, sizeof text) && strstr(text, "name=\"Titania.Msi.Uplevel\""));
    CHECK(find_one(sxs, "x86_titania.msi.uplevel_*", NULL) == 1);
    /* a publisher policy is an assembly whose manifest is the .policy file */
    snprintf(p, MAX_PATH, "%s\\x86_policy.2.0.titania.msi.uplevel_0123456789abcdef_2.0.0.0_none_8877665544332211.manifest", man);
    CHECK(file_text(p, text, sizeof text) && strstr(text, "win32-policy"));
    /* not global Win32 assemblies: installed as ordinary files, nothing in Manifests */
    snprintf(p, MAX_PATH, "%s\\ttnet.dll", pf); CHECK(exists(p));
    snprintf(p, MAX_PATH, "%s\\ttpriv.dll", pf); CHECK(exists(p));
    snprintf(p, MAX_PATH, "%s\\ttnoname.dll", pf); CHECK(exists(p));
    CHECK(!find_one(man, "*titania.msi.net*", NULL) && !find_one(man, "*titania.msi.private*", NULL) && !find_one(sxs, "*titania.msi.net*", NULL));
    /* installing again (the same version is there): still published, nothing duplicated */
    CHECKR(MsiInstallProductA(pkg, ""), 0);
    CHECK(find_one(sxs, "x86_titania.msi.assembly_*", NULL) == 1 && find_one(man, "x86_titania.msi.assembly_*", NULL) == 1);
    /* removal: manifests and moved files go, the in-place files with RemoveFiles */
    CHECKR(MsiInstallProductA(pkg, "REMOVE=ALL"), 0);
    CHECK(!find_one(man, "*titania.msi.*", NULL));
    CHECK(!find_one(sxs, "x86_titania.msi.assembly_*", NULL));
    snprintf(p, MAX_PATH, "%s\\x86_titania.msi.uplevel_0123456789abcdef_2.0.0.0_none_1122334455667788\\ttup.dll", sxs); CHECK(!exists(p));
    snprintf(p, MAX_PATH, "%s\\ttnet.dll", pf); CHECK(!exists(p));
    /* review 73b L3: identity values with path separators are not published (nor unpublished: deletes) anywhere */
    write_asm_package(pkg, 1);
    CHECKR(MsiInstallProductA(pkg, ""), 0);
    char drive[4]; snprintf(drive, sizeof drive, "%.2s", win);   /* its files' directory climbs one more: C:\ttevil_... */
    CHECK(!find_one(win, "ttevil*", NULL) && !find_one(drive, "ttevil*", NULL) && !find_one(man, "*ttevil*", NULL) && !find_one(sxs, "*ttevil*", NULL));
    snprintf(p, MAX_PATH, "%s\\ttnoname.dll", pf); CHECK(exists(p));   /* an ordinary file, as without names */
    CHECKR(MsiInstallProductA(pkg, "REMOVE=ALL"), 0);
    CHECK(!find_one(win, "ttevil*", NULL));
    DeleteFileA(pkg);
}

/* ------------------------------------------------------------------ main */

/* Bug: msi.dll in a 32-bit process (WiX Burn installs its packages in process) had its file operations redirected
 * by WOW64, so the x64 VC++ 2012/2013 runtimes' system32 files landed in SysWOW64. Windows Installer works in its
 * 64-bit service: a path under system32 is the real system32. */
static void test_wow64_install(const char *pkg)
{
    BOOL wow = FALSE;
    IsWow64Process(GetCurrentProcess(), &wow);
    if (!wow) return;
    cleanup_product(PRODUCT);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    CHECKR(MsiInstallProductA(pkg, "INSTALLDIR=C:\\windows\\system32\\TitaniaMsiWow\\"), 0);
    CHECK(exists("C:\\windows\\Sysnative\\TitaniaMsiWow\\readme.txt") && !exists("C:\\windows\\SysWOW64\\TitaniaMsiWow\\readme.txt"));
    /* removal with the same directory (Titania does not yet take directories from the registered key paths) */
    CHECKR(MsiInstallProductA(pkg, "REMOVE=ALL INSTALLDIR=C:\\windows\\system32\\TitaniaMsiWow\\"), 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN && !exists("C:\\windows\\Sysnative\\TitaniaMsiWow\\readme.txt"));

    /* Bug: custom actions forced redirection on. A caller that turned it off before MsiInstallProduct keeps it off
     * in its custom actions: C:\windows\system32\tt_ca_probe.exe (only in the real system32) is found then, and
     * not with redirection on. */
    {
        char out1[MAX_PATH], out2[MAX_PATH], cmd[1024];
        void *old = NULL;
        path(out1, "probe_off.txt"); path(out2, "probe_on.txt");
        DeleteFileA(out1); DeleteFileA(out2);
        CHECK(CopyFileA(selfexe, "C:\\windows\\Sysnative\\tt_ca_probe.exe", FALSE));
        DeleteFileA("C:\\windows\\SysWOW64\\tt_ca_probe.exe");
        snprintf(cmd, sizeof cmd, "PROBECA=1 PROBEEXE=C:\\windows\\system32\\tt_ca_probe.exe PROBEOUT=%s", out1);
        CHECK(Wow64DisableWow64FsRedirection(&old));
        CHECKR(MsiInstallProductA(pkg, cmd), 0);
        CHECK(Wow64RevertWow64FsRedirection(old));
        CHECK(exists(out1));
        CHECKR(MsiInstallProductA(pkg, "REMOVE=ALL"), 0);
        snprintf(cmd, sizeof cmd, "PROBECA=1 PROBEEXE=C:\\windows\\system32\\tt_ca_probe.exe PROBEOUT=%s", out2);
        CHECKR(MsiInstallProductA(pkg, cmd), 0);
        CHECK(!exists(out2));   /* redirected: SysWOW64 has no tt_ca_probe.exe, the ignored action fails */
        CHECKR(MsiInstallProductA(pkg, "REMOVE=ALL"), 0);
        DeleteFileA("C:\\windows\\Sysnative\\tt_ca_probe.exe");
    }

    /* Bug: a 32-bit process handing a package with 64-bit custom-action DLLs to the 64-bit msiexec started
     * C:\windows\system32\msiexec.exe with redirection on: the 32-bit SysWOW64 msiexec again. The child's
     * verbose log names its image. The fake DLL only needs its PE header: its action never runs. */
    {
        char pkg64[MAX_PATH], dll[MAX_PATH], log[MAX_PATH];
        static char text[1 << 16];
        static BYTE pe[0x200];
        MSIHANDLE db, v, rec;
        FILE *f;
        path(pkg64, "app_x64ca.msi"); path(dll, "x64ca.dll"); path(log, "x64ca.log");
        CHECK(CopyFileA(pkg, pkg64, FALSE));
        memset(pe, 0, sizeof pe);
        pe[0] = 'M'; pe[1] = 'Z'; pe[0x3C] = 0x40; memcpy(pe + 0x40, "PE\0\0", 4); pe[0x44] = 0x64; pe[0x45] = 0x86;
        f = fopen(dll, "wb"); if (f) { fwrite(pe, 1, sizeof pe, f); fclose(f); }
        CHECKR(MsiOpenDatabaseA(pkg64, MSIDBOPEN_TRANSACT, &db), 0);
        sql(db, "CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)");
        sql(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('X64CA', 1, 'X64DLL', 'Entry')");
        sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('X64CA', '0', 5800)");
        CHECKR(MsiDatabaseOpenViewA(db, "INSERT INTO `Binary` (`Name`, `Data`) VALUES ('X64DLL', ?)", &v), 0);
        rec = MsiCreateRecord(1);
        CHECKR(MsiRecordSetStreamA(rec, 1, dll), 0);
        CHECKR(MsiViewExecute(v, rec), 0);
        MsiCloseHandle(rec); MsiViewClose(v); MsiCloseHandle(v);
        CHECKR(MsiDatabaseCommit(db), 0);
        MsiCloseHandle(db);
        DeleteFileA(log);
        CHECKR(MsiEnableLogA(INSTALLLOGMODE_VERBOSE, log, 0), 0);
        UINT r = MsiInstallProductA(pkg64, "");
        MsiEnableLogA(0, NULL, 0);
        CHECK(file_text(log, text, sizeof text));   /* the child's /l*v log (it starts the file anew) */
        CHECK(!strstr(text, "Calling process: C:\\windows\\SysWOW64\\msiexec.exe"));
        if (!r) CHECK(strstr(text, "Calling process: C:\\windows\\system32\\msiexec.exe") != NULL);
        else printf("  (the 64-bit runtime is not there: the 64-bit msiexec could not run, error %u)\n", r);
        cleanup_product(PRODUCT);
        DeleteFileA(pkg64); DeleteFileA(dll);
    }
}

/* the cached package of each product (C:\windows\Installer) and maintenance when it is gone.
 * Bug (topic 122): the cache name came from the time, the pid and an address; two products installed by one
 * process within a second (Burn's VC++ runtime: Minimum and Additional) got the same name and CopyFile
 * overwrote the first one's package. Removing the second deleted the first's maintenance package, and its
 * removal failed with 1619 (the VC++ runtime's Minimum package stayed installed, files and all).
 * Bug: a run that failed before a package was open (msiexec /x of a product whose package is gone, of an
 * unknown product) wrote nothing to the /l*v log. */
#define PRODUCT_CA "{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F4051A1}"
#define PRODUCT_CB "{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F4051A2}"
static void make_variant(const char *src, const char *dst, const char *product, const char *upgrade, const char *pkgcode)
{
    MSIHANDLE db, si;
    CHECK(CopyFileA(src, dst, FALSE));
    CHECKR(MsiOpenDatabaseA(dst, MSIDBOPEN_TRANSACT, &db), 0);
    CHECKR(sqlf(db, "UPDATE `Property` SET `Value` = '%s' WHERE `Property` = 'ProductCode'", product), 0);
    CHECKR(sqlf(db, "UPDATE `Property` SET `Value` = '%s' WHERE `Property` = 'UpgradeCode'", upgrade), 0);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    CHECKR(MsiGetSummaryInformationA(0, dst, 1, &si), 0);
    CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_REVNUMBER, VT_LPSTR, 0, NULL, pkgcode), 0);
    CHECKR(MsiSummaryInfoPersist(si), 0);
    MsiCloseHandle(si);
}
static BOOL package_is(const char *pkgpath, const char *product)
{
    MSIHANDLE db;
    char out[256];
    if (MsiOpenDatabaseA(pkgpath, MSIDBOPEN_READONLY, &db)) return FALSE;
    int n = fetch_all(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'ProductCode'", out, sizeof out);
    MsiCloseHandle(db);
    return n == 1 && !strncmp(out, product, 38);
}
static DWORD run_wait(const char *cmdline)
{
    char cmd[MAX_PATH * 3];
    STARTUPINFOA sinfo = { sizeof sinfo };
    PROCESS_INFORMATION pi;
    DWORD ec = 99;
    snprintf(cmd, sizeof cmd, "%s", cmdline);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &sinfo, &pi)) return 98;
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &ec); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return ec;
}
/* point a per-machine product's LocalPackage somewhere else (as a prefix from before unique cache names left it) */
static void set_local_package(const char *code, const char *value)
{
    static const int order[32] = { 8, 7, 6, 5, 4, 3, 2, 1, 13, 12, 11, 10, 18, 17, 16, 15, 21, 20, 23, 22, 26, 25, 28, 27, 30, 29, 32, 31, 34, 33, 36, 35 };
    char key[200], sq[33];
    for (int i = 0; i < 32; i++) sq[i] = code[order[i]];
    sq[32] = 0;
    snprintf(key, sizeof key, "Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\%s\\InstallProperties", sq);
    HKEY k;
    CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k), 0);
    CHECKR(RegSetValueExA(k, "LocalPackage", 0, REG_SZ, (const BYTE *)value, (DWORD)strlen(value) + 1), 0);
    RegCloseKey(k);
}
/* review 122 F1/F2: a cached package two products share (a prefix from before unique names) is the one product's
 * whose package it holds: a repair or removal of the other one by its package path neither overwrites nor deletes it */
static void test_shared_cache_legacy(const char *pa, const char *pb)
{
    char la[MAX_PATH], lb[MAX_PATH];
    DWORD n;
    CHECKR(MsiInstallProductA(pa, NULL), 0);
    CHECKR(MsiInstallProductA(pb, NULL), 0);
    n = sizeof lb; CHECKR(MsiGetProductInfoA(PRODUCT_CB, INSTALLPROPERTY_LOCALPACKAGE, lb, &n), 0);
    n = sizeof la; CHECKR(MsiGetProductInfoA(PRODUCT_CA, INSTALLPROPERTY_LOCALPACKAGE, la, &n), 0);
    DeleteFileA(la);
    set_local_package(PRODUCT_CA, lb);                    /* A's cache entry is B's package */
    /* F1: a repair of A from its source caches A's package anew; B's stays */
    CHECKR(MsiInstallProductA(pa, "REINSTALL=ALL REINSTALLMODE=omus"), 0);
    CHECK(exists(lb) && package_is(lb, PRODUCT_CB));
    n = sizeof la; CHECKR(MsiGetProductInfoA(PRODUCT_CA, INSTALLPROPERTY_LOCALPACKAGE, la, &n), 0);
    CHECK(_stricmp(la, lb) != 0 && package_is(la, PRODUCT_CA));
    /* F2: removing A by its package path leaves B's package */
    DeleteFileA(la);
    set_local_package(PRODUCT_CA, lb);
    CHECKR(MsiInstallProductA(pa, "REMOVE=ALL"), 0);
    CHECK(MsiQueryProductStateA(PRODUCT_CA) == INSTALLSTATE_UNKNOWN);
    CHECK(exists(lb) && package_is(lb, PRODUCT_CB));
    CHECKR(MsiConfigureProductA(PRODUCT_CB, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(!exists(lb));
}
/* review 122 F3: a major upgrade whose old product has neither cached package nor source fails (the old product
 * stayed registered next to the new one), unless the Upgrade row has msidbUpgradeAttributesIgnoreRemoveFailure */
static void test_upgrade_missing_package(const char *pkg, const char *pkg2)
{
    char away[MAX_PATH], ign[MAX_PATH], l1[MAX_PATH];
    DWORD n;
    MSIHANDLE db;
    path(away, "app.away"); path(ign, "app2_ignore.msi");
    CHECK(CopyFileA(pkg2, ign, FALSE));
    CHECKR(MsiOpenDatabaseA(ign, MSIDBOPEN_TRANSACT, &db), 0);
    CHECKR(sql(db, "UPDATE `Upgrade` SET `Attributes` = 260"), 0);   /* VersionMaxInclusive | IgnoreRemoveFailure */
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    for (int ignore = 0; ignore < 2; ignore++) {
        CHECKR(MsiInstallProductA(pkg, NULL), 0);
        n = sizeof l1; CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_LOCALPACKAGE, l1, &n), 0);
        CHECK(DeleteFileA(l1));
        CHECK(MoveFileA(pkg, away));
        UINT r = MsiInstallProductA(ignore ? ign : pkg2, NULL);
        CHECK(MoveFileA(away, pkg));
        if (!ignore) {
            CHECKR(r, ERROR_INSTALL_FAILURE);   /* review 122 F7: the action's own 1612 was the result */
            CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
            CHECK(MsiQueryProductStateA(PRODUCT2) == INSTALLSTATE_UNKNOWN);
        } else {
            CHECKR(r, 0);
            CHECK(MsiQueryProductStateA(PRODUCT2) == INSTALLSTATE_DEFAULT);
        }
        cleanup_product(PRODUCT2); cleanup_product(PRODUCT);
        CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
        /* nothing of either product stays (a leftover folder failed test_install's first checks in the next run) */
        CHECK(!exists("C:\\Program Files (x86)\\Titania MSI Test"));
    }
    DeleteFileA(ign);
}
/* ------------------------------------------------------------------ rollback */

#define INSTDIR "C:\\Program Files (x86)\\Titania MSI Test"
static void squash(const char *code, char *sq)
{
    static const int order[32] = { 8, 7, 6, 5, 4, 3, 2, 1, 13, 12, 11, 10, 18, 17, 16, 15, 21, 20, 23, 22, 26, 25, 28, 27, 30, 29, 32, 31, 34, 33, 36, 35 };
    for (int i = 0; i < 32; i++) sq[i] = code[order[i]];
    sq[32] = 0;
}
static BOOL component_registered(const char *product, const char *comp)
{
    char buf[MAX_PATH];
    DWORD n = sizeof buf;
    INSTALLSTATE st = MsiGetComponentPathA(product, comp, buf, &n);
    return st != INSTALLSTATE_UNKNOWN && st != INSTALLSTATE_ABSENT;
}
/* nothing of a failed first install of PRODUCT is left */
static void check_nothing_installed(int line)
{
    char buf[256], menu[MAX_PATH];
    int f0 = fails;
    SHGetFolderPathA(NULL, 0x17 /* CSIDL_COMMON_PROGRAMS */, NULL, 0, menu);
    strcat(menu, "\\Titania MSI Test");
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    CHECK(!exists(INSTDIR));
    CHECK(!exists(menu));
    CHECK(!reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Version", buf, sizeof buf));
    CHECK(!reg_str64(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Bits", buf, sizeof buf));
    CHECK(!reg_str64(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" PRODUCT, "DisplayName", buf, sizeof buf));
    CHECK(!component_registered(PRODUCT, COMP_MAIN));
    CHECK(!exists("C:\\Config.Msi"));
    if (fails != f0) printf("  (checked from line %d)\n", line);
}
static int cancel_seen, cancel_at;
static const char *cancel_action;
static INT CALLBACK cancel_handler(LPVOID ctx, UINT type, LPCSTR msg)
{
    if ((type & 0xFF000000) == INSTALLMESSAGE_ACTIONSTART && msg && strstr(msg, cancel_action) && ++cancel_seen == cancel_at) return IDCANCEL;
    return 0;
}

/* the "Rollback" ActionStart (bug, review 182 F11: none was sent) */
static int rollback_starts;
static INT CALLBACK rollback_handler(LPVOID ctx, UINT type, LPCSTR msg)
{
    if ((type & 0xFF000000) == INSTALLMESSAGE_ACTIONSTART && msg && strstr(msg, ": Rollback. Rolling back action:")) rollback_starts++;
    return 0;
}
/* a removal on a thread with a small stack, as a bootstrapper's */
static const char *small_stack_args;
static DWORD WINAPI small_stack_install(void *pkg) { return MsiInstallProductA((const char *)pkg, small_stack_args); }

/* a failed or cancelled installation undoes what it did, as Windows' rollback script: files, folders, registry
 * rows, component and product registrations, shortcuts, the cached package; rollback custom actions run, and only
 * then (bug: no rollback, a failing last action left everything installed but unregistered) */
static void test_rollback(const char *pkg, const char *pkg2)
{
    char marker[MAX_PATH], f[MAX_PATH], local[MAX_PATH], buf[64];
    DWORD n;
    GetTempPathA(MAX_PATH, marker);
    strcat(marker, "msirollback.txt");
    cleanup_product(PRODUCT); cleanup_product(PRODUCT2);
    DeleteFileA(marker);

    /* backup folders of installations that died (the old pid-based name, a mkdtemp one) go when the next one starts
     * (bug, review 182 F2: they stayed forever, and a repeated pid reused the folder) */
    CreateDirectoryA("C:\\Config.Msi", NULL);
    CreateDirectoryA("C:\\Config.Msi\\tt4242-0", NULL);
    put_text("C:\\Config.Msi\\tt4242-0\\0.rbf", "orphan");
    CreateDirectoryA("C:\\Config.Msi\\ttAb12Cd", NULL);
    put_text("C:\\Config.Msi\\ttAb12Cd\\3.rbf", "orphan");

    /* a fresh install whose last action fails: 1603, nothing stays, the rollback action ran */
    rollback_starts = 0;
    MsiSetExternalUIA(rollback_handler, INSTALLLOGMODE_ACTIONSTART, NULL);
    CHECKR(MsiInstallProductA(pkg, "FAILLATE=1"), ERROR_INSTALL_FAILURE);
    CHECK(rollback_starts == 1);
    CHECKR(MsiInstallProductA(pkg, "FAILLATE=1 FAILME=1"), ERROR_INSTALL_FAILURE);   /* before the script: nothing to roll back */
    CHECK(rollback_starts == 1);
    MsiSetExternalUIA(NULL, 0, NULL);
    CHECK(!exists("C:\\Config.Msi\\tt4242-0") && !exists("C:\\Config.Msi\\ttAb12Cd"));
    /* what was in them can be the only copy, and nothing tells its place: it is kept (FCL-10). Nothing else stays */
    CHECK(file_text("C:\\Config.Msi\\tt4242-0-0.rbf", buf, sizeof buf) && !strcmp(buf, "orphan") && DeleteFileA("C:\\Config.Msi\\tt4242-0-0.rbf"));
    CHECK(file_text("C:\\Config.Msi\\ttAb12Cd-3.rbf", buf, sizeof buf) && !strcmp(buf, "orphan") && DeleteFileA("C:\\Config.Msi\\ttAb12Cd-3.rbf"));
    CHECK(RemoveDirectoryA("C:\\Config.Msi"));
    check_nothing_installed(__LINE__);
    CHECK(exists(marker));
    DeleteFileA(marker);

    /* cancelled from the UI while the script runs (its second CreateShortcuts start): 1602, nothing stays */
    cancel_seen = 0; cancel_at = 2; cancel_action = "CreateShortcuts.";
    MsiSetExternalUIA(cancel_handler, INSTALLLOGMODE_ACTIONSTART, NULL);
    CHECKR(MsiInstallProductA(pkg, NULL), ERROR_INSTALL_USEREXIT);
    MsiSetExternalUIA(NULL, 0, NULL);
    CHECK(cancel_seen == 2);
    check_nothing_installed(__LINE__);
    CHECK(exists(marker));
    DeleteFileA(marker);

    /* a successful install runs no rollback action */
    rollback_starts = 0;
    MsiSetExternalUIA(rollback_handler, INSTALLLOGMODE_ACTIONSTART, NULL);
    CHECKR(MsiInstallProductA(pkg, NULL), 0);
    MsiSetExternalUIA(NULL, 0, NULL);
    CHECK(rollback_starts == 0);
    CHECK(!exists(marker));
    CHECK(!exists("C:\\Config.Msi"));
    n = sizeof local; CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_LOCALPACKAGE, local, &n), 0);
    snprintf(f, sizeof f, "%s\\readme.txt", INSTDIR);
    long size = file_size(f);
    CHECK(size == 23);

    /* a failed repair over every file (REINSTALLMODE a) and a failed removal leave the product as it was: the file
     * changed since, which the repair overwrote, is back as it was */
    put_text(f, "changed since");
    size = file_size(f);
    /* the cached package the repair replaced comes back with its time and attributes (bug, review 182 F9: the restored
     * copy had the time of the backup) */
    SYSTEMTIME st2001 = { 2001, 5, 0, 17, 12, 30, 0, 0 };
    FILETIME old_time, t1;
    CHECK(SystemTimeToFileTime(&st2001, &old_time));
    HANDLE hf = CreateFileA(local, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE && SetFileTime(hf, NULL, NULL, &old_time));
    CloseHandle(hf);
    CHECK(SetFileAttributesA(local, FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED));
    DWORD attrs = GetFileAttributesA(local);
    CHECKR(MsiInstallProductA(pkg, "REINSTALL=ALL REINSTALLMODE=amus FAILLATE=1"), ERROR_INSTALL_FAILURE);
    CHECK(file_text(f, buf, sizeof buf) && !strcmp(buf, "changed since"));
    hf = CreateFileA(local, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE && GetFileTime(hf, NULL, NULL, &t1));
    CloseHandle(hf);
    CHECK(t1.dwLowDateTime == old_time.dwLowDateTime && t1.dwHighDateTime == old_time.dwHighDateTime);
    CHECK(GetFileAttributesA(local) == attrs);
    SetFileAttributesA(local, FILE_ATTRIBUTE_NORMAL);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    /* ... on a thread with a small stack, a deep key tree the removal deletes (the product's Uninstall key) comes back
     * (bug, review 182 F10: 32 KB of stack per level of the tree overflowed it) */
    char deep[1024];
    HKEY k;
    snprintf(deep, sizeof deep, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" PRODUCT);
    for (int i = 0; i < 60; i++) strcat(deep, "\\d");
    CHECKR(RegCreateKeyExA(HKEY_LOCAL_MACHINE, deep, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &k, NULL), 0);
    CHECKR(RegSetValueExA(k, "Deep", 0, REG_SZ, (const BYTE *)"bottom", 7), 0);
    RegCloseKey(k);
    small_stack_args = "REMOVE=ALL FAILLATE=1";
    HANDLE th = CreateThread(NULL, 512 * 1024, small_stack_install, (void *)pkg, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    DWORD code = 0;
    CHECK(th && WaitForSingleObject(th, 120000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code));
    CloseHandle(th);
    CHECKR(code, ERROR_INSTALL_FAILURE);
    buf[0] = 0;
    CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, deep, 0, KEY_READ | KEY_WOW64_64KEY, &k), 0);
    n = sizeof buf; RegQueryValueExA(k, "Deep", NULL, NULL, (BYTE *)buf, &n);
    RegCloseKey(k);
    CHECK(!strcmp(buf, "bottom"));
    CHECK(file_size(f) == size);
    snprintf(buf, sizeof buf, "%s\\sub\\small.txt", INSTDIR);
    CHECK(exists(buf));
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    CHECK(component_registered(PRODUCT, COMP_MAIN));
    CHECK(reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Version", buf, sizeof buf) && !strcmp(buf, "1.0.0"));
    CHECK(reg_str64(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" PRODUCT, "DisplayName", buf, sizeof buf));
    CHECK(exists(local));   /* the cached package the removal deleted is back */
    CHECK(!exists("C:\\Config.Msi"));
    DeleteFileA(marker);

    /* a major upgrade that fails after RemoveExistingProducts removed the old product: the old product is back */
    CHECKR(MsiInstallProductA(pkg2, "FAILLATE=1"), ERROR_INSTALL_FAILURE);
    CHECK(MsiQueryProductStateA(PRODUCT2) == INSTALLSTATE_UNKNOWN);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    CHECK(file_size(f) == size);
    snprintf(buf, sizeof buf, "%s\\big.dat", INSTDIR);
    CHECK(exists(buf));
    CHECK(component_registered(PRODUCT, COMP_MAIN));
    CHECK(exists(local));
    CHECK(!exists("C:\\Config.Msi"));
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    check_nothing_installed(__LINE__);
    DeleteFileA(marker);
}

/* a sequence run inside the installation (MsiSequence, MsiDoAction "INSTALL": here from the UI handler while the
 * script runs) neither commits nor rolls back the outer one, a failure only returns (bug, review 182 F3: it committed
 * the outer journal, or undid what the outer installation had done so far, which then went on) */
static MSIHANDLE nest_pkg;
static int nest_seen;
static UINT nest_result;
static INT CALLBACK nest_handler(LPVOID ctx, UINT type, LPCSTR msg)
{
    if ((type & 0xFF000000) == INSTALLMESSAGE_ACTIONSTART && msg && strstr(msg, "CreateShortcuts.") && ++nest_seen == 2)
        nest_result = MsiSequenceA(nest_pkg, "NestedSequence", 0);
    return 0;
}
static void test_nested_sequence(const char *pkg)
{
    char f[MAX_PATH], marker[MAX_PATH];
    GetTempPathA(MAX_PATH, marker);
    strcat(marker, "msirollback.txt");
    cleanup_product(PRODUCT);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    MsiSetExternalUIA(nest_handler, INSTALLLOGMODE_ACTIONSTART, NULL);
    /* the inner sequence succeeds, the outer installation fails later: all of it is undone */
    CHECKR(MsiOpenPackageA(pkg, &nest_pkg), 0);
    MsiSetPropertyA(nest_pkg, "FAILLATE", "1");
    nest_seen = 0; nest_result = 0xdead;
    CHECKR(MsiDoActionA(nest_pkg, "INSTALL"), ERROR_INSTALL_FAILURE);
    MsiCloseHandle(nest_pkg);
    CHECK(nest_seen == 2 && nest_result == 0);
    check_nothing_installed(__LINE__);
    /* the inner sequence fails: its error comes back, the outer installation goes on and stands */
    CHECKR(MsiOpenPackageA(pkg, &nest_pkg), 0);
    MsiSetPropertyA(nest_pkg, "NESTFAIL", "1");
    nest_seen = 0; nest_result = 0xdead;
    CHECKR(MsiDoActionA(nest_pkg, "INSTALL"), 0);
    MsiCloseHandle(nest_pkg);
    CHECK(nest_seen == 2 && nest_result == ERROR_INSTALL_FAILURE);
    snprintf(f, sizeof f, "%s\\readme.txt", INSTDIR);
    CHECK(exists(f));
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    MsiSetExternalUIA(NULL, 0, NULL);
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    check_nothing_installed(__LINE__);
    DeleteFileA(marker);
}

/* an INSTALL that a UI sequence runs (here from the handler of its first action) is rolled back when the execute
 * script ends, before the UI sequence goes on (to its failure dialog) (bug, review 182 F3: at the end of the UI
 * sequence) */
static int ui_busy, ui_checked, ui_file_left;
static UINT ui_result;
static INT CALLBACK uiexec_handler(LPVOID ctx, UINT type, LPCSTR msg)
{
    if ((type & 0xFF000000) != INSTALLMESSAGE_ACTIONSTART || !msg) return 0;
    if (strstr(msg, "SetByCA.") && !ui_busy) { ui_busy = 1; ui_result = MsiDoActionA(nest_pkg, "INSTALL"); }
    else if (strstr(msg, "ValidateProductID.")) { ui_checked++; ui_file_left = exists(INSTDIR "\\readme.txt"); }
    return 0;
}
static void test_ui_install_rollback(const char *pkg)
{
    char marker[MAX_PATH];
    GetTempPathA(MAX_PATH, marker);
    strcat(marker, "msirollback.txt");
    cleanup_product(PRODUCT);
    DeleteFileA(marker);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    MsiSetExternalUIA(uiexec_handler, INSTALLLOGMODE_ACTIONSTART, NULL);
    CHECKR(MsiOpenPackageA(pkg, &nest_pkg), 0);
    MsiSetPropertyA(nest_pkg, "FAILLATE", "1");
    ui_busy = ui_checked = 0; ui_file_left = -1; ui_result = 0xdead;
    CHECKR(MsiSequenceA(nest_pkg, "UiSequence", 0), 0);
    MsiCloseHandle(nest_pkg);
    MsiSetExternalUIA(NULL, 0, NULL);
    CHECKR(ui_result, ERROR_INSTALL_FAILURE);
    CHECK(ui_checked == 1 && ui_file_left == 0);   /* undone already */
    CHECK(exists(marker));
    check_nothing_installed(__LINE__);
    DeleteFileA(marker);
}

/* DisableRollback: rollback (and rollback and commit actions) stop from the action's place in the script on (bug,
 * review 182 F4: from when the sequence reached it, so for the whole script); the DISABLEROLLBACK property and the
 * DisableRollback system policy disable it for the whole installation (bug: not read) */
static void set_policy(HKEY root, const char *name, DWORD v, int set)
{
    HKEY k;
    CHECKR(RegCreateKeyExA(root, "Software\\Policies\\Microsoft\\Windows\\Installer", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL), 0);
    if (set) CHECKR(RegSetValueExA(k, name, 0, REG_DWORD, (const BYTE *)&v, 4), 0);
    else RegDeleteValueA(k, name);
    RegCloseKey(k);
}
static void test_disable_rollback(const char *pkg)
{
    char marker[MAX_PATH], commit[MAX_PATH], f[MAX_PATH], pkgd[MAX_PATH];
    GetTempPathA(MAX_PATH, marker); strcpy(commit, marker);
    strcat(marker, "msirollback.txt"); strcat(commit, "msicommit.txt");
    snprintf(f, sizeof f, "%s\\readme.txt", INSTDIR);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    cleanup_product(PRODUCT);
    DeleteFileA(marker); DeleteFileA(commit);
    /* a commit action runs after a successful script, unless rollback is disabled */
    CHECKR(MsiInstallProductA(pkg, "COMMITCA=1"), 0);
    CHECK(exists(commit));
    cleanup_product(PRODUCT);
    DeleteFileA(commit);
    CHECKR(MsiInstallProductA(pkg, "COMMITCA=1 DISABLEROLLBACK=1"), 0);
    CHECK(!exists(commit));
    cleanup_product(PRODUCT);
    /* the property: a failure leaves everything as far as it got, no rollback action runs */
    CHECKR(MsiInstallProductA(pkg, "FAILLATE=1 DISABLEROLLBACK=1"), ERROR_INSTALL_FAILURE);
    CHECK(exists(f));
    CHECK(!exists(marker));
    cleanup_product(PRODUCT);
    /* the machine and the user policy */
    for (int i = 0; i < 2; i++) {
        HKEY root = i ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
        set_policy(root, "DisableRollback", 1, 1);
        CHECKR(MsiInstallProductA(pkg, "FAILLATE=1"), ERROR_INSTALL_FAILURE);
        set_policy(root, "DisableRollback", 0, 0);
        CHECK(exists(f));
        CHECK(!exists(marker));
        cleanup_product(PRODUCT);
    }
    /* the user's 0 does not hide the machine's 1 (review 189 L2) */
    set_policy(HKEY_LOCAL_MACHINE, "DisableRollback", 1, 1);
    set_policy(HKEY_CURRENT_USER, "DisableRollback", 0, 1);
    CHECKR(MsiInstallProductA(pkg, "FAILLATE=1"), ERROR_INSTALL_FAILURE);
    set_policy(HKEY_LOCAL_MACHINE, "DisableRollback", 0, 0);
    set_policy(HKEY_CURRENT_USER, "DisableRollback", 0, 0);
    CHECK(exists(f));
    CHECK(!exists(marker));
    cleanup_product(PRODUCT);
    /* the action after the files and registry rows, before RegisterProduct: those are undone and the rollback action
     * scheduled before it runs; the registration after it stays */
    path(pkgd, "app_disrb.msi");
    CHECK(CopyFileA(pkg, pkgd, FALSE));
    MSIHANDLE db;
    CHECKR(MsiOpenDatabaseA(pkgd, MSIDBOPEN_TRANSACT, &db), 0);
    sql(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('DisableRollback', '', 6050)");
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    CHECKR(MsiInstallProductA(pkgd, "FAILLATE=1"), ERROR_INSTALL_FAILURE);
    CHECK(!exists(f));
    CHECK(exists(marker));
    CHECK(MsiQueryProductStateA(PRODUCT) != INSTALLSTATE_UNKNOWN);
    cleanup_product(PRODUCT);
    DeleteFileA(marker); DeleteFileA(pkgd);
}

/* a function of msi_ca.c as a custom action of a package */
static void add_dll_action(MSIHANDLE db, const char *fn, int type, int at)
{
    char dll[MAX_PATH];
    MSIHANDLE v, rec;
    snprintf(dll, sizeof dll, "%s\\%s", dir, sizeof(void *) == 8 ? "msi_ca64.dll" : "msi_ca32.dll");
    sql(db, "CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)");
    sqlf(db, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('DllAction', %d, 'CADLL', '%s')", type, fn);
    sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('DllAction', '', %d)", at);
    CHECKR(MsiDatabaseOpenViewA(db, "INSERT INTO `Binary` (`Name`, `Data`) VALUES ('CADLL', ?)", &v), 0);
    rec = MsiCreateRecord(1);
    CHECKR(MsiRecordSetStreamA(rec, 1, dll), 0);
    CHECKR(MsiViewExecute(v, rec), 0);
    MsiCloseHandle(rec); MsiViewClose(v); MsiCloseHandle(v);
}

/* the exit code of a program started with a token (NULL: the own one) */
static DWORD run_as(HANDLE token, char *cmd)
{
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 0;
    if (!(token ? CreateProcessAsUserA(token, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) : CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))) return GetLastError();
    if (WaitForSingleObject(pi.hProcess, 20000)) TerminateProcess(pi.hProcess, 0);
    else GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
/* a program with a LUA_TOKEN token sandboxes itself further and starts the builtin msiexec with a package of its own: the package's
 * code must not write HKLM (row NTS-1: msiexec took the marks of the sandbox away). Kinds: an app container, a restricting SID,
 * Administrators disabled together with LUA_TOKEN (NTS-2: here the caller makes that token) */
static int sandbox_program(int kind, const char *pkg)
{
    char cmd[MAX_PATH * 2];
    BYTE sid[SECURITY_MAX_SID_SIZE], sid2[SECURITY_MAX_SID_SIZE];
    DWORD n = sizeof sid, n2 = sizeof sid2;
    HANDLE tok, box = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok)) return 1;
    snprintf(cmd, sizeof cmd, "msiexec /i \"%s\" /qn", pkg);
    if (kind == 0) {
        LONG (WINAPI *lowbox)(HANDLE *, HANDLE, ACCESS_MASK, void *, void *, ULONG, void *, ULONG, HANDLE *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtCreateLowBoxToken");
        PSID ac;
        if (!ConvertStringSidToSidA("S-1-15-2-1440-2-3-4-5-6-7", &ac)) return 2;
        LONG st = lowbox(&box, tok, TOKEN_ALL_ACCESS, NULL, ac, 0, NULL, 0, NULL);
        LocalFree(ac);
        if (st) return 3;
    } else if (kind == 1) {
        LONG (WINAPI *filter)(HANDLE, ULONG, void *, void *, void *, HANDLE *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtFilterToken");
        struct { DWORD count; SID_AND_ATTRIBUTES a[2]; } r = { 2, { { sid, 0 }, { sid2, 0 } } };
        if (!CreateWellKnownSid(WinWorldSid, NULL, sid, &n) || !CreateWellKnownSid(WinBuiltinUsersSid, NULL, sid2, &n2)) return 2;
        if (filter(tok, 4 /* LUA_TOKEN */, NULL, NULL, &r, &box)) return 3;
    }
    return (int)run_as(box, cmd);
}
static int test_sandbox(void)
{
    static const char *const name[] = { "app container", "restricting SID", "Administrators disabled" };
    char pkg[MAX_PATH], cmd[MAX_PATH * 2];
    BYTE sid[SECURITY_MAX_SID_SIZE];
    SID_AND_ATTRIBUTES adm = { sid, 0 };
    DWORD n = sizeof sid, code;
    MSIHANDLE db;
    HANDLE tok, lua;
    GetTempPathA(MAX_PATH, testdir);
    strcat(testdir, "msitest");
    CreateDirectoryA(testdir, NULL);
    copy_fixture("msi_store.cab");
    path(pkg, "sandbox.msi");
    write_package(pkg, 0);
    CHECKR(MsiOpenDatabaseA(pkg, MSIDBOPEN_TRANSACT, &db), 0);
    add_dll_action(db, "CaKey", 1, 10);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    snprintf(cmd, sizeof cmd, "msiexec /i \"%s\" /qn", pkg);
    CHECKR(run_as(NULL, cmd), 0x144000);   /* the action runs and an administrator may */
    CHECKR(RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiSandbox"), 0);
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok));
    CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sid, &n));
    for (int kind = 0; kind < 3; kind++) {
        CHECK(CreateRestrictedToken(tok, 4 /* LUA_TOKEN */, kind == 2, &adm, 0, NULL, 0, NULL, &lua));
        snprintf(cmd, sizeof cmd, "\"%s\" sandboxed %d \"%s\"", selfexe, kind, pkg);
        code = run_as(lua, cmd);
        CloseHandle(lua);
        if (code != 0x144000 + ERROR_ACCESS_DENIED) { printf("FAIL %s: msiexec said %lx\n", name[kind], code); fails++; }
        CHECKR(RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiSandbox"), ERROR_FILE_NOT_FOUND);
    }
    CloseHandle(tok);
    DeleteFileA(pkg);
    puts(fails ? "MSI SANDBOX FAILED" : "MSI SANDBOX OK");
    return fails != 0;
}

/* a custom action that suspends the installation (1604): nothing is rolled back, it stays as far as it got (bug,
 * review 182 F5: it was rolled back) */
static void test_suspend(const char *pkg)
{
    char marker[MAX_PATH], f[MAX_PATH], pkgs[MAX_PATH];
    GetTempPathA(MAX_PATH, marker);
    strcat(marker, "msirollback.txt");
    snprintf(f, sizeof f, "%s\\readme.txt", INSTDIR);
    path(pkgs, "app_suspend.msi");
    CHECK(CopyFileA(pkg, pkgs, FALSE));
    MSIHANDLE db;
    CHECKR(MsiOpenDatabaseA(pkgs, MSIDBOPEN_TRANSACT, &db), 0);
    add_dll_action(db, "CaSuspend", 1025, 6450);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    cleanup_product(PRODUCT);
    DeleteFileA(marker);
    CHECKR(MsiInstallProductA(pkgs, NULL), ERROR_INSTALL_SUSPEND);
    CHECK(exists(f));
    CHECK(MsiQueryProductStateA(PRODUCT) != INSTALLSTATE_UNKNOWN);
    CHECK(!exists(marker));
    CHECK(!exists("C:\\Config.Msi"));
    cleanup_product(PRODUCT);
    DeleteFileA(pkgs);
}

/* run filtered (msiexecuac): a per-user major upgrade that removed a per-machine product and then fails brings the
 * old product's HKLM rows and registration back, written with the rights they were removed with (bug, review 182
 * F6: the outer per-user run replayed them unelevated, the restores failed silently) */
static void test_rollback_contexts(const char *pkg, const char *pkg2)
{
    char buf[MAX_PATH], cl[MAX_PATH + 64];
    cleanup_product(PRODUCT); cleanup_product(PRODUCT2);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    CHECKR(MsiInstallProductA(pkg, NULL), 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    path(buf, "peruser");
    snprintf(cl, sizeof cl, "ALLUSERS=\"\" INSTALLDIR=\"%s\"", buf);
    CHECKR(MsiInstallProductA(pkg2, cl), ERROR_INSTALL_FAILURE);   /* its own HKLM rows fail (1406), after RemoveExistingProducts */
    CHECK(MsiQueryProductStateA(PRODUCT2) == INSTALLSTATE_UNKNOWN);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    CHECK(component_registered(PRODUCT, COMP_MAIN));
    CHECK(reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaMsiTest", "Version", buf, sizeof buf) && !strcmp(buf, "1.0.0"));
    CHECK(reg_str64(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" PRODUCT, "DisplayName", buf, sizeof buf));
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    check_nothing_installed(__LINE__);
}

/* ------------------------------------------------------------------ media and sources */

static char disk_cab[MAX_PATH], disk_away[MAX_PATH];
static int disk_prompts, disk_answer;
static INT CALLBACK disk_handler(LPVOID ctx, UINT type, LPCSTR msg)
{
    if ((type & 0xFF000000) == INSTALLMESSAGE_ERROR && msg && strstr(msg, "Please insert the disk: Titania disk 2")) {
        disk_prompts++;
        CHECK((type & 0xF) == MB_RETRYCANCEL);
        if (disk_answer == IDRETRY) CHECK(MoveFileA(disk_away, disk_cab));
        return disk_answer;
    }
    return 0;
}
/* an external cabinet that is not in the source folder (a disk of a multi-disk set): Windows asks for the disk
 * (error 1302, retry/cancel); retry looks again, cancel ends with 1602, no answer with 1603 (bug: failed at once) */
static void test_disk_prompt(const char *pkg)
{
    path(disk_cab, "msi_store.cab"); path(disk_away, "msi_store.away");
    CHECK(MoveFileA(disk_cab, disk_away));
    CHECKR(MsiInstallProductA(pkg, NULL), ERROR_INSTALL_FAILURE);   /* silent, no handler */
    check_nothing_installed(__LINE__);
    disk_prompts = 0; disk_answer = IDCANCEL;
    MsiSetExternalUIA(disk_handler, INSTALLLOGMODE_ERROR, NULL);
    CHECKR(MsiInstallProductA(pkg, NULL), ERROR_INSTALL_USEREXIT);
    CHECK(disk_prompts == 1);
    check_nothing_installed(__LINE__);
    disk_prompts = 0; disk_answer = IDRETRY;
    CHECKR(MsiInstallProductA(pkg, NULL), 0);
    MsiSetExternalUIA(NULL, 0, NULL);
    CHECK(disk_prompts == 1);
    char f[MAX_PATH];
    snprintf(f, sizeof f, "%s\\ext.txt", INSTDIR);
    CHECK(file_size(f) == 33);
    if (!exists(disk_cab)) MoveFileA(disk_away, disk_cab);
    cleanup_product(PRODUCT);
}

static SOCKET http_listen;
static char http_file[MAX_PATH], http_path[128];
static DWORD WINAPI http_server(void *arg)
{
    SOCKET c = accept(http_listen, NULL, NULL);
    if (c == INVALID_SOCKET) return 1;
    char req[2048];
    int got = 0, r;
    while (got < (int)sizeof req - 1 && (r = recv(c, req + got, sizeof req - 1 - got, 0)) > 0) { got += r; req[got] = 0; if (strstr(req, "\r\n\r\n")) break; }
    req[got] = 0;
    sscanf(req, "GET %127s", http_path);
    DWORD n = 0;
    BYTE *b = load(http_file, &n);
    char hdr[128];
    snprintf(hdr, sizeof hdr, "HTTP/1.1 200 OK\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n", (unsigned long)n);
    send(c, hdr, (int)strlen(hdr), 0);
    for (DWORD o = 0; o < n;) { int w = send(c, (const char *)b + o, n - o > 65536 ? 65536 : (int)(n - o), 0); if (w <= 0) break; o += w; }
    free(b);
    shutdown(c, SD_SEND);
    closesocket(c);
    return 0;
}
/* the source list without the network folder the install came from: LastUsedSource and Net gone, the cached
 * package deleted */
static void sources_reset(char *sl)
{
    char sq[33], local[MAX_PATH];
    DWORD n = sizeof local;
    CHECKR(MsiGetProductInfoA(PRODUCT, INSTALLPROPERTY_LOCALPACKAGE, local, &n), 0);
    CHECK(DeleteFileA(local));
    squash(PRODUCT, sq);
    snprintf(sl, MAX_PATH, "Software\\Classes\\Installer\\Products\\%s\\SourceList", sq);
    HKEY k;
    CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, sl, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k), 0);
    CHECKR(RegDeleteValueA(k, "LastUsedSource"), 0);
    CHECKR(RegDeleteTreeA(k, "Net"), 0);
    RegCloseKey(k);
}
static void set_source(const char *sl, const char *kind, DWORD type, const char *v)
{
    char key[MAX_PATH];
    HKEY k;
    snprintf(key, sizeof key, "%s\\%s", sl, kind);
    CHECKR(RegCreateKeyExA(HKEY_LOCAL_MACHINE, key, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &k, NULL), 0);
    CHECKR(RegSetValueExA(k, "1", 0, type, (const BYTE *)v, (DWORD)strlen(v) + 1), 0);
    RegCloseKey(k);
}
static int count_temp_msi(void)
{
    char pat[MAX_PATH];
    WIN32_FIND_DATAA fd;
    int n = 0;
    GetTempPathA(MAX_PATH, pat);
    strcat(pat, "msi*.tmp");
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do n++; while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}
/* review 122 F7: maintenance finds the package through every kind of registered source: Net entries are
 * REG_EXPAND_SZ (written so, expanded when read), URL sources are downloaded (file: URLs are paths), an
 * unreachable source is ERROR_INSTALL_SOURCE_ABSENT */
static void test_sources(const char *pkg)
{
    char sl[MAX_PATH], sq[33], key[MAX_PATH], v[MAX_PATH * 2];
    DWORD type = 0, n;
    HKEY k;
    cleanup_product(PRODUCT);
    /* Net\1 as Windows writes it */
    CHECKR(MsiInstallProductA(pkg, NULL), 0);
    squash(PRODUCT, sq);
    snprintf(key, sizeof key, "Software\\Classes\\Installer\\Products\\%s\\SourceList\\Net", sq);
    CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0, KEY_READ | KEY_WOW64_64KEY, &k), 0);
    n = sizeof v; CHECKR(RegQueryValueExA(k, "1", NULL, &type, (BYTE *)v, &n), 0);
    RegCloseKey(k);
    CHECK(type == REG_EXPAND_SZ);
    /* a Net entry with an environment variable */
    sources_reset(sl);
    SetEnvironmentVariableA("TTMSISRC", testdir);
    set_source(sl, "Net", REG_EXPAND_SZ, "%TTMSISRC%\\");
    /* the search order is the SearchOrder system policy's ("u": URLs only, the unreachable one), not a value in the
     * product's SourceList (bug, review 182 F7: that one was read, the policy not) */
    set_source(sl, "URL", REG_EXPAND_SZ, "http://127.0.0.1:1/");
    CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, sl, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k), 0);
    CHECKR(RegSetValueExA(k, "SearchOrder", 0, REG_SZ, (const BYTE *)"u", 2), 0);
    RegCloseKey(k);
    CHECKR(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Policies\\Microsoft\\Windows\\Installer", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL), 0);
    CHECKR(RegSetValueExA(k, "SearchOrder", 0, REG_SZ, (const BYTE *)"u", 2), 0);
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), ERROR_INSTALL_SOURCE_ABSENT);
    RegDeleteValueA(k, "SearchOrder");
    RegCloseKey(k);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    /* an unreachable URL (nothing listens on port 1): 1612 */
    CHECKR(MsiInstallProductA(pkg, NULL), 0);
    sources_reset(sl);
    set_source(sl, "URL", REG_EXPAND_SZ, "http://127.0.0.1:1/");
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), ERROR_INSTALL_SOURCE_ABSENT);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    /* a file: URL */
    snprintf(v, sizeof v, "file:///%s/", testdir);
    for (char *c = v; *c; c++) if (*c == '\\') *c = '/';
    set_source(sl, "URL", REG_EXPAND_SZ, v);
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    /* an http URL (a server on the loopback interface) */
    CHECKR(MsiInstallProductA(pkg, NULL), 0);
    sources_reset(sl);
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    http_listen = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { 0 };
    int al = sizeof a;
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(http_listen, (struct sockaddr *)&a, sizeof a) && !listen(http_listen, 1) && !getsockname(http_listen, (struct sockaddr *)&a, &al));
    strcpy(http_file, pkg);
    http_path[0] = 0;
    /* a downloaded package that cannot be cached (C:\windows\Installer is a file) is not used from its temporary
     * file, which would stay (bug, review 182 F8): no other source, 1612, no temporary file left */
    HANDLE t = CreateThread(NULL, 0, http_server, NULL, 0, NULL);
    snprintf(v, sizeof v, "http://127.0.0.1:%u/pkgs", ntohs(a.sin_port));
    set_source(sl, "URL", REG_SZ, v);
    int temps = count_temp_msi();
    CHECK(MoveFileA("C:\\windows\\Installer", "C:\\windows\\Installer.away"));
    put_text("C:\\windows\\Installer", "not a folder");
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), ERROR_INSTALL_SOURCE_ABSENT);
    CHECK(DeleteFileA("C:\\windows\\Installer"));
    CHECK(MoveFileA("C:\\windows\\Installer.away", "C:\\windows\\Installer"));
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(count_temp_msi() == temps);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_DEFAULT);
    http_path[0] = 0;
    t = CreateThread(NULL, 0, http_server, NULL, 0, NULL);
    CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    closesocket(http_listen);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(!strcmp(http_path, "/pkgs/app.msi"));
    SetEnvironmentVariableA("TTMSISRC", NULL);
}
static void test_cached_packages(const char *pkg)
{
    char pa[MAX_PATH], pb[MAX_PATH], away[MAX_PATH], la[MAX_PATH], lb[MAX_PATH], log[MAX_PATH], cmd[MAX_PATH * 3];
    static char text[1 << 16];
    DWORD n;
    path(pa, "cache_a.msi"); path(pb, "cache_b.msi"); path(away, "cache_b.away"); path(log, "cache.log");
    make_variant(pkg, pa, PRODUCT_CA, "{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F40BBB1}", "{9A000000-0000-0000-0000-0000000000C1}");
    make_variant(pkg, pb, PRODUCT_CB, "{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F40BBB2}", "{9A000000-0000-0000-0000-0000000000C2}");
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    /* one process, one after the other, as Burn does */
    CHECKR(MsiInstallProductA(pa, NULL), 0);
    CHECKR(MsiInstallProductA(pb, NULL), 0);
    n = sizeof la; CHECKR(MsiGetProductInfoA(PRODUCT_CA, INSTALLPROPERTY_LOCALPACKAGE, la, &n), 0);
    n = sizeof lb; CHECKR(MsiGetProductInfoA(PRODUCT_CB, INSTALLPROPERTY_LOCALPACKAGE, lb, &n), 0);
    CHECK(_stricmp(la, lb) != 0);                         /* each product its own cached package */
    CHECK(!_strnicmp(la, "C:\\windows\\Installer\\", 21) && !_strnicmp(lb, "C:\\windows\\Installer\\", 21));
    CHECK(package_is(la, PRODUCT_CA));
    CHECK(package_is(lb, PRODUCT_CB));
    /* removing B leaves A's package; A's removal from its product code then works */
    CHECKR(MsiConfigureProductA(PRODUCT_CB, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(!exists(lb));
    CHECK(exists(la) && package_is(la, PRODUCT_CA));
    CHECKR(MsiConfigureProductA(PRODUCT_CA, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(MsiQueryProductStateA(PRODUCT_CA) == INSTALLSTATE_UNKNOWN);
    CHECK(!exists(la));

    /* the cached package is gone (or another product's): Windows takes the registered source and caches it again */
    CHECKR(MsiInstallProductA(pb, NULL), 0);
    n = sizeof lb; CHECKR(MsiGetProductInfoA(PRODUCT_CB, INSTALLPROPERTY_LOCALPACKAGE, lb, &n), 0);
    CHECK(DeleteFileA(lb));
    CHECKR(MsiReinstallProductA(PRODUCT_CB, REINSTALLMODE_FILEMISSING | REINSTALLMODE_MACHINEDATA), 0);
    n = sizeof la; CHECKR(MsiGetProductInfoA(PRODUCT_CB, INSTALLPROPERTY_LOCALPACKAGE, la, &n), 0);
    CHECK(exists(la) && package_is(la, PRODUCT_CB));
    CHECK(CopyFileA(pa, la, FALSE));                      /* a cached package of another product: not used */
    CHECKR(MsiReinstallProductA(PRODUCT_CB, REINSTALLMODE_FILEMISSING | REINSTALLMODE_MACHINEDATA), 0);
    n = sizeof lb; CHECKR(MsiGetProductInfoA(PRODUCT_CB, INSTALLPROPERTY_LOCALPACKAGE, lb, &n), 0);
    CHECK(package_is(lb, PRODUCT_CB));
    CHECK(exists(la) && package_is(la, PRODUCT_CA));      /* the stray file is left alone */
    DeleteFileA(la);
    /* and neither cache nor source: ERROR_INSTALL_SOURCE_ABSENT, in the log too */
    CHECK(DeleteFileA(lb));
    CHECK(MoveFileA(pb, away));
    DeleteFileA(log);
    CHECKR(MsiEnableLogA(INSTALLLOGMODE_VERBOSE, log, 0), 0);
    CHECKR(MsiConfigureProductA(PRODUCT_CB, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), ERROR_INSTALL_SOURCE_ABSENT);
    CHECKR(MsiReinstallProductA(PRODUCT_CB, REINSTALLMODE_FILEMISSING), ERROR_INSTALL_SOURCE_ABSENT);
    MsiEnableLogA(0, NULL, 0);
    CHECK(MsiQueryProductStateA(PRODUCT_CB) == INSTALLSTATE_DEFAULT);
    CHECK(file_text(log, text, sizeof text));
    CHECK(strstr(text, "=== Verbose logging started:") != NULL);
    CHECK(strstr(text, "Error 1612.") != NULL);
    CHECK(strstr(text, "MainEngineThread is returning 1612") != NULL);
    CHECK(strstr(text, "=== Verbose logging stopped:") != NULL);
    snprintf(cmd, sizeof cmd, "msiexec /x " PRODUCT_CB " /qn /l*v \"%s\"", log);
    CHECK(run_wait(cmd) == ERROR_INSTALL_SOURCE_ABSENT);
    CHECK(file_text(log, text, sizeof text) && strstr(text, "MainEngineThread is returning 1612") != NULL);
    /* Migrate10CachedPackages caches the full package: the cached one, else a source, else the alternative package
     * when it is the product's (not in mingw's msi.h) */
    {
        typedef UINT (WINAPI *mig_a_t)(LPCSTR, LPCSTR, LPCSTR, DWORD);
        typedef UINT (WINAPI *mig_w_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
        HMODULE hm = GetModuleHandleA("msi.dll");
        mig_a_t pMigA = (mig_a_t)GetProcAddress(hm, "Migrate10CachedPackagesA");
        mig_w_t pMigW = (mig_w_t)GetProcAddress(hm, "Migrate10CachedPackagesW");
        CHECK(pMigA && pMigW);
        if (pMigA && pMigW) {
            CHECKR(pMigA(NULL, NULL, NULL, 0), ERROR_INVALID_PARAMETER);
            CHECKR(pMigW(NULL, NULL, NULL, 0), ERROR_INVALID_PARAMETER);
            CHECKR(pMigA("", NULL, NULL, 0), ERROR_INVALID_PARAMETER);
            CHECKR(pMigA("8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F4051A2", NULL, NULL, 0), ERROR_INVALID_PARAMETER);
            CHECKR(pMigW(L"{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F4051A2", NULL, NULL, 0), ERROR_INVALID_PARAMETER);
            CHECKR(pMigA(PRODUCT_CB, NULL, (LPCSTR)(UINT_PTR)0x40, 0), ERROR_INVALID_PARAMETER);
            CHECKR(pMigA(PRODUCT_CA, NULL, NULL, 0), ERROR_UNKNOWN_PRODUCT);     /* removed above */
            CHECKR(pMigW(L"{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F4051A1}", NULL, NULL, 1), ERROR_UNKNOWN_PRODUCT);
            CHECKR(pMigA(PRODUCT_CB, NULL, NULL, 0), ERROR_INSTALL_SOURCE_ABSENT);
            CHECKR(pMigA(PRODUCT_CB, NULL, pa, 0), ERROR_INSTALL_SOURCE_ABSENT); /* another product's package */
            CHECKR(pMigA(PRODUCT_CB, NULL, "C:\\no\\such.msi", 0), ERROR_INSTALL_SOURCE_ABSENT);
            CHECKR(pMigA(PRODUCT_CB, NULL, away, 1 /* migQuiet */), 0);
            n = sizeof lb; CHECKR(MsiGetProductInfoA(PRODUCT_CB, INSTALLPROPERTY_LOCALPACKAGE, lb, &n), 0);
            CHECK(!_strnicmp(lb, "C:\\windows\\Installer\\", 21) && package_is(lb, PRODUCT_CB) && exists(away));
            CHECKR(pMigW(L"{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F4051A2}", NULL, NULL, 0), 0);   /* cached now */
            n = sizeof la; CHECKR(MsiGetProductInfoA(PRODUCT_CB, INSTALLPROPERTY_LOCALPACKAGE, la, &n), 0);
            CHECK(!_stricmp(la, lb));
        }
    }
    /* the source is back: msiexec /x by product code removes it, logged from start to end */
    CHECK(MoveFileA(away, pb));
    snprintf(cmd, sizeof cmd, "msiexec /x " PRODUCT_CB " /qn /norestart /l*v \"%s\"", log);
    CHECK(run_wait(cmd) == 0);
    CHECK(MsiQueryProductStateA(PRODUCT_CB) == INSTALLSTATE_UNKNOWN);
    CHECK(file_text(log, text, sizeof text));
    CHECK(strstr(text, "=== Verbose logging started:") == text);
    CHECK(strstr(text, "UnregisterProduct: " PRODUCT_CB " removed") != NULL);
    CHECK(strstr(text, "MainEngineThread is returning 0") != NULL);
    /* Bug: msiexec /x of a product that is not installed wrote no log at all */
    CHECK(DeleteFileA(log));
    CHECK(run_wait(cmd) == ERROR_UNKNOWN_PRODUCT);
    CHECK(file_text(log, text, sizeof text));
    CHECK(strstr(text, "Error 1605.") != NULL && strstr(text, "MainEngineThread is returning 1605") != NULL);
    /* /l+ appends */
    snprintf(cmd, sizeof cmd, "msiexec /x " PRODUCT_CB " /qn /l+*v \"%s\"", log);
    CHECK(run_wait(cmd) == ERROR_UNKNOWN_PRODUCT);
    CHECK(file_text(log, text, sizeof text));
    { char *a = strstr(text, "Error 1605."); CHECK(a && strstr(a + 1, "Error 1605.") != NULL); }
    /* a log that cannot be created: msiexec ends with ERROR_INSTALL_LOG_FAILURE (1622) */
    CHECK(run_wait("msiexec /x " PRODUCT_CB " /qn /l*v \"C:\\no\\such\\dir\\x.log\"") == 1622);
    cleanup_product(PRODUCT_CA); cleanup_product(PRODUCT_CB);
    test_shared_cache_legacy(pa, pb);
    cleanup_product(PRODUCT_CA); cleanup_product(PRODUCT_CB);
    DeleteFileA(pa); DeleteFileA(pb); DeleteFileA(log);
}

/* the custom action server: DLL actions of the other architecture (x86 in a 64-bit process, x64 in a
 * 32-bit one) run in a server process of theirs and reach this session over MSI calls */
static void caprop(MSIHANDLE h, const char *name, char *buf, DWORD size)
{
    DWORD n = size;
    buf[0] = 0;
    if (MsiGetPropertyA(h, name, buf, &n)) buf[0] = 0;
}
static void test_caserver(const char *msi)
{
    MSIHANDLE h = 0;
    char buf[600], code[64] = "{6E4F2B31-8C5D-4A22-9D3B-7F8091A2B3C4}";
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    CHECKR(MsiOpenPackageA(msi, &h), 0);
    if (!h) return;
    CHECKR(MsiDoActionA(h, "CostInitialize"), 0);
    CHECKR(MsiDoActionA(h, "CostFinalize"), 0);
    /* both architectures: one runs here, the other in the server; the same checks pass in both */
    for (int bits = 32; bits <= 64; bits += 32) {
        char act[32], prop[32];
        snprintf(act, sizeof act, "Probe%d", bits);
        CHECKR(MsiDoActionA(h, act), 0);
        snprintf(prop, sizeof prop, "CARESULT%d", bits);
        caprop(h, prop, buf, sizeof buf);
        if (strcmp(buf, "ok")) printf("  %s: %s\n", prop, buf);
        CHECK(!strcmp(buf, "ok"));
        caprop(h, "CABITS", buf, sizeof buf);   /* it really ran in a process of that architecture */
        CHECK(atoi(buf) == bits);
        caprop(h, "CASET", buf, sizeof buf);    /* MsiSetProperty in the server reached this session */
        CHECK(!strcmp(buf, "set-by-ca"));
        MsiSetPropertyA(h, "CASET", "");
        /* the temporary row the action inserted is in this session's database */
        MSIHANDLE db = MsiGetActiveDatabase(h), v = 0, r = 0;
        char q[128];
        snprintf(q, sizeof q, "SELECT `Value` FROM `Property` WHERE `Property` = 'CATEMP%d'", bits);
        CHECKR(MsiDatabaseOpenViewA(db, q, &v), 0);
        CHECKR(MsiViewExecute(v, 0), 0);
        CHECKR(MsiViewFetch(v, &r), 0);
        DWORD n = sizeof buf;
        buf[0] = 0;
        if (r) MsiRecordGetStringA(r, 1, buf, &n);
        CHECK(!strcmp(buf, "temporary"));
        MsiCloseHandle(r); MsiCloseHandle(v); MsiCloseHandle(db);
        /* the action's own result codes */
        snprintf(act, sizeof act, "Fail%d", bits);
        CHECKR(MsiDoActionA(h, act), ERROR_INSTALL_FAILURE);
        snprintf(act, sizeof act, "Skip%d", bits);
        CHECKR(MsiDoActionA(h, act), ERROR_NO_MORE_ITEMS);
        snprintf(act, sizeof act, "NoExport%d", bits);
        CHECKR(MsiDoActionA(h, act), ERROR_INSTALL_FAILURE);
        /* a nested action from the action (a type 51 action, run by the installer) */
        MsiSetPropertyA(h, "NESTED", "");
        snprintf(act, sizeof act, "Nested%d", bits);
        CHECKR(MsiDoActionA(h, act), 0);
        caprop(h, "CANESTEDRESULT", buf, sizeof buf);
        CHECK(!strcmp(buf, "0"));
        caprop(h, "NESTED", buf, sizeof buf);
        CHECK(!strcmp(buf, "nested-hello"));
    }
    /* a crash in the server process fails the action; this process and the session go on */
    CHECKR(MsiDoActionA(h, sizeof(void *) == 8 ? "Crash32" : "Crash64"), ERROR_INSTALL_FAILURE);
    if (sizeof(void *) == 8) CHECKR(MsiDoActionA(h, "CrashIgnored32"), 0);
    /* Bug (review 75 F5): a child the crashing action started with inherited handles kept the server's pipe
     * open, and the installer waited for the child (here 30 s) instead of seeing the server's end */
    snprintf(buf, sizeof buf, "\"%s\"", selfexe);
    MsiSetPropertyA(h, "CASLEEPER", buf);
    MsiSetPropertyA(h, "CACHILDPID", "");
    DWORD t0 = GetTickCount();
    CHECKR(MsiDoActionA(h, sizeof(void *) == 8 ? "SpawnCrash32" : "SpawnCrash64"), ERROR_INSTALL_FAILURE);
    DWORD took = GetTickCount() - t0;
    if (took >= 10000) printf("  the crashed server's action took %lu ms\n", (unsigned long)took);
    CHECK(took < 10000);
    caprop(h, "CACHILDPID", buf, sizeof buf);
    CHECK(atoi(buf) != 0);
    if (atoi(buf)) {
        HANDLE child = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, (DWORD)atoi(buf));
        CHECK(child != NULL);
        if (child) {
            CHECK(WaitForSingleObject(child, 0) == WAIT_TIMEOUT);   /* the child lives on, as on Windows */
            TerminateProcess(child, 1);
            WaitForSingleObject(child, 5000);
            CloseHandle(child);
        }
    }
    caprop(h, "CAINPUT", buf, sizeof buf);
    CHECK(!strcmp(buf, "hello"));
    CHECKR(MsiCloseHandle(h), 0);

    /* the whole install: immediate results in the registry, deferred actions of both architectures */
    char t[MAX_PATH], f32[MAX_PATH], f64[MAX_PATH];
    GetTempPathA(MAX_PATH, t);
    snprintf(f32, sizeof f32, "%smsica_def32.txt", t);
    snprintf(f64, sizeof f64, "%smsica_def64.txt", t);
    DeleteFileA(f32); DeleteFileA(f64);
    CHECKR(MsiInstallProductA(msi, NULL), 0);
    /* a 32-bit package's component: its registry values are in the 32-bit view */
    CHECK(reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaCaTest", "Result32", buf, sizeof buf) && !strcmp(buf, "ok"));
    CHECK(reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaCaTest", "Result64", buf, sizeof buf) && !strcmp(buf, "ok"));
    CHECK(file_text(f32, buf, sizeof buf) && !strcmp(buf, "deferred32 scheduled 1"));
    CHECK(file_text(f64, buf, sizeof buf) && !strcmp(buf, "deferred64 scheduled 1"));
    CHECKR(MsiConfigureProductA(code, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(MsiQueryProductStateA(code) == INSTALLSTATE_UNKNOWN);
    DeleteFileA(f32); DeleteFileA(f64);
}

/* msi.exe services GOOD DRIVER BAD: tests/msi_svc.wxs. InstallServices + StartServices of a working service; a kernel
 * driver is installed but not started (Titania runs no drivers; review 133 F2: the install must not fail on it); a
 * program that fails to start as a service fails the install, and the service it created is deleted again. */
static DWORD svc_state(const char *name, DWORD *type)
{
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS), s = scm ? OpenServiceA(scm, name, SERVICE_ALL_ACCESS) : NULL;
    DWORD err = s ? 0 : GetLastError(), state = 0;
    SERVICE_STATUS st;
    if (s && QueryServiceStatus(s, &st)) { state = st.dwCurrentState; if (type) *type = st.dwServiceType; }
    if (s) {
        BYTE buf[4096]; DWORD need;
        QUERY_SERVICE_CONFIGA *c = (QUERY_SERVICE_CONFIGA *)buf;
        if (type && QueryServiceConfigA(s, c, sizeof buf, &need)) *type = c->dwServiceType;
        CloseServiceHandle(s);
    }
    if (scm) CloseServiceHandle(scm);
    return s ? state : 0x80000000u | err;
}
/* processes of that image, after waiting up to 5 s for them to end */
static int svc_procs(const char *image)
{
    int n = 0;
    for (int t = 0; t < 50; t++) {
        n = 0;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        PROCESSENTRY32 pe = { sizeof pe };
        if (snap != INVALID_HANDLE_VALUE && Process32First(snap, &pe))
            do n += !lstrcmpiA(pe.szExeFile, image); while (Process32Next(snap, &pe));
        if (snap != INVALID_HANDLE_VALUE) CloseHandle(snap);
        if (!n) break;
        Sleep(100);
    }
    return n;
}
static void svc_cleanup(const char *name)
{
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS), s = scm ? OpenServiceA(scm, name, SERVICE_ALL_ACCESS) : NULL;
    SERVICE_STATUS st;
    if (s) { ControlService(s, SERVICE_CONTROL_STOP, &st); DeleteService(s); CloseServiceHandle(s); }
    if (scm) CloseServiceHandle(scm);
}
static void test_msi_services(const char *good, const char *driver, const char *bad)
{
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    DWORD type = 0;
    svc_cleanup("TitaniaMsiSvcgood"); svc_cleanup("TitaniaMsiSvcdriver"); svc_cleanup("TitaniaMsiSvcbad");
    /* what an interrupted earlier run left registered */
    for (int i = 1; i <= 3; i++) {
        char code[64];
        snprintf(code, sizeof code, "{6A2B3C4D-5E6F-4071-8293-A4B5C6D7000%d}", i);
        if (MsiQueryProductStateA(code) != INSTALLSTATE_UNKNOWN) MsiConfigureProductA(code, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT);
    }
    /* a working service: installed with its arguments, started (Wait), stopped and deleted on removal */
    CHECKR(MsiInstallProductA(good, NULL), 0);
    CHECK(svc_state("TitaniaMsiSvcgood", &type) == SERVICE_RUNNING && type == SERVICE_WIN32_OWN_PROCESS);
    CHECKR(MsiConfigureProductA("{6A2B3C4D-5E6F-4071-8293-A4B5C6D70001}", INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(svc_state("TitaniaMsiSvcgood", NULL) == (0x80000000u | ERROR_SERVICE_DOES_NOT_EXIST));
    /* review 133: an action failing after InstallExecute (outside the script) removes the services the install made */
    char late[MAX_PATH];
    path(late, "svc_late.msi");
    CHECK(CopyFileA(good, late, FALSE));
    MSIHANDLE db, v, rec;
    int fin = 0;
    CHECKR(MsiOpenDatabaseA(late, MSIDBOPEN_TRANSACT, &db), 0);
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT `Sequence` FROM `InstallExecuteSequence` WHERE `Action` = 'InstallFinalize'", &v), 0);
    CHECKR(MsiViewExecute(v, 0), 0);
    if (MsiViewFetch(v, &rec) == ERROR_SUCCESS) { fin = MsiRecordGetInteger(rec, 1); MsiCloseHandle(rec); }
    MsiCloseHandle(v);
    CHECK(fin > 5960);
    if (MsiDatabaseIsTablePersistentA(db, "CustomAction") != MSICONDITION_TRUE) {
        CHECKR(MsiDatabaseOpenViewA(db, "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), "
                                        "`Target` CHAR(255) PRIMARY KEY `Action`)", &v), 0);
        CHECKR(MsiViewExecute(v, 0), 0); MsiCloseHandle(v);
    }
    static const char *const add[] = { "INSERT INTO `CustomAction` (`Action`, `Type`, `Target`) VALUES ('LateFail', 19, 'a late failure')", NULL };
    for (int i = 0; add[i]; i++) { CHECKR(MsiDatabaseOpenViewA(db, add[i], &v), 0); CHECKR(MsiViewExecute(v, 0), 0); MsiCloseHandle(v); }
    char q[256];
    snprintf(q, sizeof q, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallExecute', %d)", 5940);
    CHECKR(MsiDatabaseOpenViewA(db, q, &v), 0); CHECKR(MsiViewExecute(v, 0), 0); MsiCloseHandle(v);
    snprintf(q, sizeof q, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('LateFail', %d)", 5950);   /* after StartServices, before the registration */
    CHECKR(MsiDatabaseOpenViewA(db, q, &v), 0); CHECKR(MsiViewExecute(v, 0), 0); MsiCloseHandle(v);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    /* rollback puts back a service the installation reconfigured, stopped or deleted, and stops one it started (bug,
     * review 182 F1: only services it created were undone): a failed repair and a failed removal */
    char rbpkg[MAX_PATH];
    path(rbpkg, "svc_rb.msi");
    CHECK(CopyFileA(late, rbpkg, FALSE));
    CHECKR(MsiOpenDatabaseA(rbpkg, MSIDBOPEN_TRANSACT, &db), 0);
    CHECKR(MsiDatabaseOpenViewA(db, "UPDATE `InstallExecuteSequence` SET `Condition` = 'FAILNOW' WHERE `Action` = 'LateFail'", &v), 0);
    CHECKR(MsiViewExecute(v, 0), 0); MsiCloseHandle(v);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    CHECKR(MsiInstallProductA(rbpkg, NULL), 0);
    CHECK(svc_state("TitaniaMsiSvcgood", NULL) == SERVICE_RUNNING);
    char raw[1024] = "";   /* its command line with a %variable% (SVQ-3) */
    {
        SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS), s = scm ? OpenServiceA(scm, "TitaniaMsiSvcgood", SERVICE_ALL_ACCESS) : NULL;
        SERVICE_DESCRIPTIONA d = { (char *)"set by the test" };
        BYTE buf[4096]; DWORD need;
        const char *was = s && QueryServiceConfigA(s, (QUERY_SERVICE_CONFIGA *)buf, sizeof buf, &need) ? ((QUERY_SERVICE_CONFIGA *)buf)->lpBinaryPathName : "", *drive = strstr(was, "C:\\");
        CHECK(drive);
        if (drive) snprintf(raw, sizeof raw, "%.*s%%SystemRoot%%\\..%s", (int)(drive - was), was, drive + 2);
        CHECK(s && ChangeServiceConfigA(s, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, raw, NULL, NULL, NULL, NULL, NULL, NULL));
        CHECK(s && ChangeServiceConfigA(s, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, "changed by the test"));
        CHECK(s && ChangeServiceConfig2A(s, SERVICE_CONFIG_DESCRIPTION, &d));
        if (s) CloseServiceHandle(s);
        if (scm) CloseServiceHandle(scm);
    }
    CHECKR(MsiInstallProductA(rbpkg, "REINSTALL=ALL REINSTALLMODE=amus FAILNOW=1"), ERROR_INSTALL_FAILURE);
    CHECK(svc_state("TitaniaMsiSvcgood", NULL) == SERVICE_RUNNING);
    {
        SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS), s = scm ? OpenServiceA(scm, "TitaniaMsiSvcgood", SERVICE_ALL_ACCESS) : NULL;
        BYTE buf[4096]; DWORD need;
        QUERY_SERVICE_CONFIGA *c = (QUERY_SERVICE_CONFIGA *)buf;
        CHECK(s && QueryServiceConfigA(s, c, sizeof buf, &need) && !strcmp(c->lpDisplayName, "changed by the test") && c->dwStartType == SERVICE_AUTO_START);
        CHECK(s && QueryServiceConfig2A(s, SERVICE_CONFIG_DESCRIPTION, buf, sizeof buf, &need) &&
              ((SERVICE_DESCRIPTIONA *)buf)->lpDescription && !strcmp(((SERVICE_DESCRIPTIONA *)buf)->lpDescription, "set by the test"));
        /* the text as it was, not the expanded one that QueryServiceConfig gives */
        char path_now[1024] = ""; DWORD kind = 0, cb = sizeof path_now;
        LONG err = RegGetValueA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\TitaniaMsiSvcgood", "ImagePath", RRF_RT_ANY | RRF_NOEXPAND, &kind, path_now, &cb);
        if (err || kind != REG_EXPAND_SZ || strcmp(path_now, raw)) printf("ImagePath: error %ld, type %lu, %s, not %s\n", err, kind, path_now, raw);
        CHECK(!err && kind == REG_EXPAND_SZ && !strcmp(path_now, raw));
        if (s) CloseServiceHandle(s);
        if (scm) CloseServiceHandle(scm);
    }
    /* ... with its key (a Parameters value), its ChangeServiceConfig2 settings and its DACL (review 189 M1: a deleted
     * service came back without them) */
    BYTE sd0[1024]; DWORD sd0n = 0;
    {
        SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS), s = scm ? OpenServiceA(scm, "TitaniaMsiSvcgood", SERVICE_ALL_ACCESS) : NULL;
        SERVICE_DELAYED_AUTO_START_INFO da = { TRUE };
        SERVICE_FAILURE_ACTIONS_FLAG ff = { TRUE };
        SERVICE_SID_INFO si = { SERVICE_SID_TYPE_UNRESTRICTED };
        SERVICE_PRESHUTDOWN_INFO ps = { 12345 };
        SERVICE_REQUIRED_PRIVILEGES_INFOA rp = { (char *)"SeChangeNotifyPrivilege\0SeImpersonatePrivilege\0" };
        PSECURITY_DESCRIPTOR sd = NULL;
        CHECK(RegSetKeyValueA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\TitaniaMsiSvcgood\\Parameters", "Setting", REG_SZ, "kept", 5) == 0);
        CHECK(s && ChangeServiceConfig2A(s, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &da) && ChangeServiceConfig2A(s, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &ff) &&
              ChangeServiceConfig2A(s, SERVICE_CONFIG_SERVICE_SID_INFO, &si) && ChangeServiceConfig2A(s, SERVICE_CONFIG_PRESHUTDOWN_INFO, &ps) &&
              ChangeServiceConfig2A(s, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &rp));
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;0xF01FF;;;SY)(A;;0xF01FF;;;BA)(A;;0x14;;;WD)", SDDL_REVISION_1, &sd, NULL));
        CHECK(s && sd && SetServiceObjectSecurity(s, DACL_SECURITY_INFORMATION, sd));
        CHECK(s && QueryServiceObjectSecurity(s, DACL_SECURITY_INFORMATION, sd0, sizeof sd0, &sd0n));
        if (sd) LocalFree(sd);
        if (s) CloseServiceHandle(s);
        if (scm) CloseServiceHandle(scm);
    }
    CHECKR(MsiInstallProductA(rbpkg, "REMOVE=ALL FAILNOW=1"), ERROR_INSTALL_FAILURE);
    CHECK(MsiQueryProductStateA("{6A2B3C4D-5E6F-4071-8293-A4B5C6D70001}") == INSTALLSTATE_DEFAULT);
    CHECK(svc_state("TitaniaMsiSvcgood", &type) == SERVICE_RUNNING && type == SERVICE_WIN32_OWN_PROCESS);
    {
        SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS), s = scm ? OpenServiceA(scm, "TitaniaMsiSvcgood", SERVICE_ALL_ACCESS) : NULL;
        char val[16] = ""; DWORD n = sizeof val, need;
        BYTE buf[1024];
        CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\TitaniaMsiSvcgood\\Parameters", "Setting", RRF_RT_REG_SZ, NULL, val, &n) == 0 &&
              !strcmp(val, "kept"));
        CHECK(s && QueryServiceConfig2A(s, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, buf, sizeof buf, &need) && ((SERVICE_DELAYED_AUTO_START_INFO *)buf)->fDelayedAutostart);
        CHECK(s && QueryServiceConfig2A(s, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, buf, sizeof buf, &need) && ((SERVICE_FAILURE_ACTIONS_FLAG *)buf)->fFailureActionsOnNonCrashFailures);
        CHECK(s && QueryServiceConfig2A(s, SERVICE_CONFIG_SERVICE_SID_INFO, buf, sizeof buf, &need) && ((SERVICE_SID_INFO *)buf)->dwServiceSidType == SERVICE_SID_TYPE_UNRESTRICTED);
        CHECK(s && QueryServiceConfig2A(s, SERVICE_CONFIG_PRESHUTDOWN_INFO, buf, sizeof buf, &need) && ((SERVICE_PRESHUTDOWN_INFO *)buf)->dwPreshutdownTimeout == 12345);
        CHECK(s && QueryServiceConfig2A(s, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, buf, sizeof buf, &need) &&
              ((SERVICE_REQUIRED_PRIVILEGES_INFOA *)buf)->pmszRequiredPrivileges &&
              !memcmp(((SERVICE_REQUIRED_PRIVILEGES_INFOA *)buf)->pmszRequiredPrivileges, "SeChangeNotifyPrivilege\0SeImpersonatePrivilege\0", 48));
        CHECK(s && QueryServiceObjectSecurity(s, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && need == sd0n && !memcmp(buf, sd0, sd0n));
        if (s) CloseServiceHandle(s);
        if (scm) CloseServiceHandle(scm);
    }
    CHECKR(MsiConfigureProductA("{6A2B3C4D-5E6F-4071-8293-A4B5C6D70001}", INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(svc_state("TitaniaMsiSvcgood", NULL) == (0x80000000u | ERROR_SERVICE_DOES_NOT_EXIST));
    CHECK(svc_procs("svcgood.exe") == 0);
    DeleteFileA(rbpkg);
    CHECKR(MsiInstallProductA(late, NULL), ERROR_INSTALL_FAILURE);
    CHECK(MsiQueryProductStateA("{6A2B3C4D-5E6F-4071-8293-A4B5C6D70001}") == INSTALLSTATE_UNKNOWN);
    CHECK(svc_state("TitaniaMsiSvcgood", NULL) == (0x80000000u | ERROR_SERVICE_DOES_NOT_EXIST));
    /* bug: the service started right after the uninstall stopped it found its control channel still taken by the
     * old process (gone one poll later) and could never be stopped: its process stayed */
    CHECK(svc_procs("svcgood.exe") == 0);
    svc_cleanup("TitaniaMsiSvcgood");
    /* a kernel driver (wixl writes no driver type: ServiceType 1 here) */
    CHECKR(MsiOpenDatabaseA(driver, MSIDBOPEN_TRANSACT, &db), 0);
    CHECKR(MsiDatabaseOpenViewA(db, "UPDATE `ServiceInstall` SET `ServiceType` = 1", &v), 0);
    CHECKR(MsiViewExecute(v, 0), 0);
    MsiCloseHandle(v);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    CHECKR(MsiInstallProductA(driver, NULL), 0);
    CHECK(svc_state("TitaniaMsiSvcdriver", &type) == SERVICE_STOPPED && type == SERVICE_KERNEL_DRIVER);
    CHECKR(MsiConfigureProductA("{6A2B3C4D-5E6F-4071-8293-A4B5C6D70002}", INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
    CHECK(svc_state("TitaniaMsiSvcdriver", NULL) == (0x80000000u | ERROR_SERVICE_DOES_NOT_EXIST));
    /* a service that does not start: the install fails and leaves no service behind */
    CHECKR(MsiInstallProductA(bad, NULL), ERROR_INSTALL_FAILURE);
    CHECK(MsiQueryProductStateA("{6A2B3C4D-5E6F-4071-8293-A4B5C6D70003}") == INSTALLSTATE_UNKNOWN);
    CHECK(svc_state("TitaniaMsiSvcbad", NULL) == (0x80000000u | ERROR_SERVICE_DOES_NOT_EXIST));
    svc_cleanup("TitaniaMsiSvcbad");
}

/* regression: RemoveEnvironmentStrings must not unconditionally delete PATH/env vars;
 * path traversal in File.FileName must be rejected; MsiViewGetError must report real DB error */
static void test_env_and_traversal(void)
{
    /* 1. a failed INSERT leaves MsiViewGetErrorA with nothing to report */
    {
        char dbp[MAX_PATH]; path(dbp, "err_audit.msi"); DeleteFileA(dbp);
        MSIHANDLE db = 0, v = 0, rec = 0;
        CHECKR(MsiOpenDatabaseA(dbp, MSIDBOPEN_CREATE, &db), 0);
        sql(db, "CREATE TABLE `DupT` (`KeyCol` CHAR(32) NOT NULL PRIMARY KEY `KeyCol`)");
        sql(db, "INSERT INTO `DupT` (`KeyCol`) VALUES ('alpha')");
        CHECKR(MsiDatabaseOpenViewA(db, "SELECT `KeyCol` FROM `DupT`", &v), 0);
        CHECKR(MsiViewExecute(v, 0), 0);
        rec = MsiCreateRecord(1);
        MsiRecordSetStringA(rec, 1, "alpha");
        CHECK(MsiViewModify(v, MSIMODIFY_INSERT, rec) != 0);
        char col[64] = { 0 }; DWORD cch = sizeof col;
        CHECK(MsiViewGetErrorA(v, col, &cch) == MSIDBERROR_NOERROR && !col[0]);   /* only validations report (Win11 26100) */
        MsiCloseHandle(rec);
        MsiCloseHandle(v);
        MsiCloseHandle(db);
    }

    /* 2. RemoveEnvironmentStrings preserves existing PATH/entries */
    {
        static const char *code = "{9A000000-0000-0000-0000-0000000000E1}";
        HKEY envk = NULL;
        CHECKR(RegCreateKeyExA(HKEY_CURRENT_USER, "Environment", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &envk, NULL), 0);
        const char *base = "C:\\Existing";
        RegSetValueExA(envk, "TT_MSI_PATH", 0, REG_SZ, (const BYTE *)base, (DWORD)strlen(base) + 1);
        RegSetValueExA(envk, "TT_MSI_PATH2", 0, REG_SZ, (const BYTE *)base, (DWORD)strlen(base) + 1);
        RegSetValueExA(envk, "TT_MSI_DEL", 0, REG_SZ, (const BYTE *)"pre", 4);
        RegSetValueExA(envk, "TT_MSI_KEEP", 0, REG_SZ, (const BYTE *)"pre", 4);
        RegSetValueExA(envk, "TT_MSI_MULTI", 0, REG_SZ, (const BYTE *)"C:\\Existing;C:\\A", 17);

        char msi[MAX_PATH]; path(msi, "env_audit.msi"); DeleteFileA(msi);
        MSIHANDLE db = 0;
        CHECKR(MsiOpenDatabaseA(msi, MSIDBOPEN_CREATE, &db), 0);
        create_schema(db);
        sql(db, "CREATE TABLE `Environment` (`Environment` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL, `Value` CHAR(255), `Component_` CHAR(72) NOT NULL PRIMARY KEY `Environment`)");
        sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%s')", code);
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania Env Audit')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ARPSYSTEMCOMPONENT', '1')");
        sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
        sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('CEnv', '{9A000000-0000-0000-0000-0000000000E2}', 'TARGETDIR', 0)");
        sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
        sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CEnv')");
        sql(db, "INSERT INTO `Environment` (`Environment`, `Name`, `Value`, `Component_`) VALUES ('E1', '=TT_MSI_PATH', '[~];C:\\AppNoMinus', 'CEnv')");
        sql(db, "INSERT INTO `Environment` (`Environment`, `Name`, `Value`, `Component_`) VALUES ('E2', '=-TT_MSI_PATH2', '[~];C:\\AppWithMinus', 'CEnv')");
        sql(db, "INSERT INTO `Environment` (`Environment`, `Name`, `Value`, `Component_`) VALUES ('E3', '=-TT_MSI_DEL', 'newdel', 'CEnv')");
        sql(db, "INSERT INTO `Environment` (`Environment`, `Name`, `Value`, `Component_`) VALUES ('E4', '=TT_MSI_KEEP', 'newkeep', 'CEnv')");
        sql(db, "INSERT INTO `Environment` (`Environment`, `Name`, `Value`, `Component_`) VALUES ('E5', '=-TT_MSI_MULTI', '[~];C:\\A;C:\\B', 'CEnv')");
        static const char *const seq[][2] = {
            { "CostInitialize", "800" }, { "FileCost", "900" }, { "CostFinalize", "1000" },
            { "InstallValidate", "1400" }, { "InstallInitialize", "1500" }, { "ProcessComponents", "1600" },
            { "RemoveEnvironmentStrings", "3300" }, { "WriteEnvironmentStrings", "5200" },
            { "RegisterUser", "6000" }, { "RegisterProduct", "6100" }, { "PublishFeatures", "6300" },
            { "PublishProduct", "6400" }, { "InstallFinalize", "6600" } };
        for (unsigned i = 0; i < sizeof seq / sizeof seq[0]; i++)
            sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('%s', %s)", seq[i][0], seq[i][1]);
        CHECKR(MsiDatabaseCommit(db), 0);
        MsiCloseHandle(db);

        CHECKR(MsiInstallProductA(msi, ""), 0);
        char val[256]; DWORD sz, ty;
        sz = sizeof val; CHECKR(RegQueryValueExA(envk, "TT_MSI_PATH", NULL, &ty, (BYTE *)val, &sz), 0);
        CHECK(!strcmp(val, "C:\\Existing;C:\\AppNoMinus"));
        sz = sizeof val; CHECKR(RegQueryValueExA(envk, "TT_MSI_PATH2", NULL, &ty, (BYTE *)val, &sz), 0);
        CHECK(!strcmp(val, "C:\\Existing;C:\\AppWithMinus"));
        sz = sizeof val; CHECKR(RegQueryValueExA(envk, "TT_MSI_DEL", NULL, &ty, (BYTE *)val, &sz), 0);
        CHECK(!strcmp(val, "newdel"));
        sz = sizeof val; CHECKR(RegQueryValueExA(envk, "TT_MSI_KEEP", NULL, &ty, (BYTE *)val, &sz), 0);
        CHECK(!strcmp(val, "newkeep"));
        /* Low #11: multi-entry [~];C:\A;C:\B must skip already-present C:\A and append only C:\B */
        sz = sizeof val; CHECKR(RegQueryValueExA(envk, "TT_MSI_MULTI", NULL, &ty, (BYTE *)val, &sz), 0);
        CHECK(!strcmp(val, "C:\\Existing;C:\\A;C:\\B"));

        CHECKR(MsiConfigureProductA(code, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
        /* TT_MSI_PATH (no '-'): must NOT be deleted on uninstall */
        sz = sizeof val; CHECKR(RegQueryValueExA(envk, "TT_MSI_PATH", NULL, &ty, (BYTE *)val, &sz), 0);
        CHECK(strstr(val, "C:\\Existing") != NULL);
        /* TT_MSI_PATH2 ('-' with [~]): only package entry stripped, existing preserved */
        sz = sizeof val; CHECKR(RegQueryValueExA(envk, "TT_MSI_PATH2", NULL, &ty, (BYTE *)val, &sz), 0);
        CHECK(!strcmp(val, "C:\\Existing"));
        /* TT_MSI_DEL ('-' without [~]): deleted */
        sz = sizeof val; CHECK(RegQueryValueExA(envk, "TT_MSI_DEL", NULL, &ty, (BYTE *)val, &sz) == ERROR_FILE_NOT_FOUND);
        /* TT_MSI_KEEP (no '-', no [~]): preserved */
        sz = sizeof val; CHECKR(RegQueryValueExA(envk, "TT_MSI_KEEP", NULL, &ty, (BYTE *)val, &sz), 0);
        CHECK(!strcmp(val, "newkeep"));
        sz = sizeof val; CHECKR(RegQueryValueExA(envk, "TT_MSI_MULTI", NULL, &ty, (BYTE *)val, &sz), 0);
        CHECK(!strcmp(val, "C:\\Existing"));

        RegDeleteValueA(envk, "TT_MSI_PATH");
        RegDeleteValueA(envk, "TT_MSI_PATH2");
        RegDeleteValueA(envk, "TT_MSI_DEL");
        RegDeleteValueA(envk, "TT_MSI_KEEP");
        RegDeleteValueA(envk, "TT_MSI_MULTI");
        RegCloseKey(envk);
    }

    /* 3. Path traversal in File.FileName and dangling symlink under drive_c must be rejected during install */
    {
        char msi[MAX_PATH]; path(msi, "trav_audit.msi"); DeleteFileA(msi);
        DeleteFileA("C:\\tt_msi_escape.txt");
        DeleteFileA("C:\\Program Files\\tt_msi_escape.txt");
        MSIHANDLE db = 0;
        CHECKR(MsiOpenDatabaseA(msi, MSIDBOPEN_CREATE, &db), 0);
        create_schema(db);
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{9A000000-0000-0000-0000-0000000000E9}')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania Trav Audit')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ARPSYSTEMCOMPONENT', '1')");
        sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
        sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('ProgramFilesFolder', 'TARGETDIR', '.')");
        sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTDIR', 'ProgramFilesFolder', 'TTTRAV')");
        sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CTrav', '{9A000000-0000-0000-0000-0000000000EA}', 'INSTDIR', 0, 'f_small')");
        sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
        sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CTrav')");
        sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('f_small', 'CTrav', '..\\..\\tt_msi_escape.txt', 33, 0, 1)");
        sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 10, 'msi_store.cab')");
        static const char *const seq[][2] = {
            { "CostInitialize", "800" }, { "FileCost", "900" }, { "CostFinalize", "1000" },
            { "InstallValidate", "1400" }, { "InstallInitialize", "1500" }, { "ProcessComponents", "1600" },
            { "InstallFiles", "4000" }, { "InstallFinalize", "6600" } };
        for (unsigned i = 0; i < sizeof seq / sizeof seq[0]; i++)
            sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('%s', %s)", seq[i][0], seq[i][1]);
        CHECKR(MsiDatabaseCommit(db), 0);
        MsiCloseHandle(db);

        CHECK(MsiInstallProductA(msi, "") != 0);
        CHECK(!exists("C:\\tt_msi_escape.txt") && !exists("C:\\Program Files\\tt_msi_escape.txt"));

        /* Medium #5: dangling symlink inside drive_c pointing outside drive_c must be rejected */
        DeleteFileA("C:\\TTDLINK");
        RemoveDirectoryA("C:\\TTDLINK");
        DeleteFileA("Z:\\tmp\\tt_msi_dangling_out");
        RemoveDirectoryA("Z:\\tmp\\tt_msi_dangling_out");
        CHECK(CreateSymbolicLinkA("C:\\TTDLINK", "Z:\\tmp\\tt_msi_dangling_out", SYMBOLIC_LINK_FLAG_DIRECTORY));
        {
            char dmsi[MAX_PATH]; path(dmsi, "dlink_audit.msi"); DeleteFileA(dmsi);
            CHECKR(MsiOpenDatabaseA(dmsi, MSIDBOPEN_CREATE, &db), 0);
            create_schema(db);
            sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{9A000000-0000-0000-0000-0000000000EB}')");
            sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania DLink Audit')");
            sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
            sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
            sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
            sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ARPSYSTEMCOMPONENT', '1')");
            sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
            sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('DLDIR', 'TARGETDIR', 'TTDLINK')");
            sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CDLink', '{9A000000-0000-0000-0000-0000000000EC}', 'DLDIR', 0, 'f_small')");
            sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
            sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CDLink')");
            sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('f_small', 'CDLink', 'escaped.txt', 33, 0, 1)");
            sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 10, 'msi_store.cab')");
            for (unsigned i = 0; i < sizeof seq / sizeof seq[0]; i++)
                sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('%s', %s)", seq[i][0], seq[i][1]);
            CHECKR(MsiDatabaseCommit(db), 0);
            MsiCloseHandle(db);

            CHECK(MsiInstallProductA(dmsi, "") != 0);
            CHECK(!exists("Z:\\tmp\\tt_msi_dangling_out\\escaped.txt"));
            DeleteFileA("C:\\TTDLINK");
            RemoveDirectoryA("C:\\TTDLINK");
        }
    }
}

/* Part 5 Perf #3 & #4: MSI primary-key hash index consistency, O(N) DISTINCT/DELETE, and linear RemoveFiles wildcard */
static void test_pk_index_and_wildcard(void)
{
    char dbp[MAX_PATH]; path(dbp, "bulk_pk.msi"); DeleteFileA(dbp);
    MSIHANDLE db = 0, view = 0, rec = 0;
    CHECKR(MsiOpenDatabaseA(dbp, MSIDBOPEN_CREATE, &db), 0);
    sql(db, "CREATE TABLE `Bulk` (`Id` CHAR(32) NOT NULL, `Grp` SHORT NOT NULL, `Val` CHAR(32) PRIMARY KEY `Id`)");
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT `Id`, `Grp`, `Val` FROM `Bulk`", &view), 0);
    CHECKR(MsiViewExecute(view, 0), 0);
    rec = MsiCreateRecord(3);
    for (int i = 0; i < 600; i++) {
        char id[32], val[32];
        snprintf(id, sizeof id, "K_%04d", i);
        snprintf(val, sizeof val, "V_%02d", i % 15);
        MsiRecordSetStringA(rec, 1, id);
        MsiRecordSetInteger(rec, 2, i & 1);
        MsiRecordSetStringA(rec, 3, val);
        CHECKR(MsiViewModify(view, MSIMODIFY_INSERT, rec), 0);
    }
    /* Duplicate primary key must fail */
    MsiRecordSetStringA(rec, 1, "K_0123");
    MsiRecordSetInteger(rec, 2, 0);
    MsiRecordSetStringA(rec, 3, "DUP");
    CHECK(MsiViewModify(view, MSIMODIFY_INSERT, rec) != 0);
    /* SEEK via PK index */
    MsiRecordSetStringA(rec, 1, "K_0456");
    CHECKR(MsiViewModify(view, MSIMODIFY_SEEK, rec), 0);
    char vb[32]; DWORD vn = sizeof vb;
    CHECKR(MsiRecordGetStringA(rec, 3, vb, &vn), 0);
    CHECK(!strcmp(vb, "V_06"));
    MsiCloseHandle(rec);
    MsiCloseHandle(view);

    /* SELECT DISTINCT must deduplicate 600 rows into 15 values */
    char out[4096];
    CHECK(fetch_all(db, "SELECT DISTINCT `Val` FROM `Bulk`", out, sizeof out) == 15);

    /* UPDATE primary key invalidates/updates index cleanly */
    sql(db, "UPDATE `Bulk` SET `Val` = 'UPDATED' WHERE `Id` = 'K_0001'");
    CHECK(fetch_all(db, "SELECT `Val` FROM `Bulk` WHERE `Id` = 'K_0001'", out, sizeof out) == 1 && !strcmp(out, "UPDATED;"));

    /* Bulk DELETE removes 300 rows and updates PK index so deleted keys can be re-inserted */
    sql(db, "DELETE FROM `Bulk` WHERE `Grp` = 1");
    CHECK(fetch_all(db, "SELECT `Id` FROM `Bulk`", out, sizeof out) == 300);
    sql(db, "INSERT INTO `Bulk` (`Id`, `Grp`, `Val`) VALUES ('K_0001', 1, 'REINSERTED')");
    CHECK(fetch_all(db, "SELECT `Val` FROM `Bulk` WHERE `Id` = 'K_0001'", out, sizeof out) == 1 && !strcmp(out, "REINSERTED;"));
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);

    /* Adversarial wildcard in RemoveFile (*a*a*...*b against many 'a's) must finish in milliseconds */
    char wdir[MAX_PATH], keepf[MAX_PATH], killf[MAX_PATH], wmsi[MAX_PATH];
    strcpy(wdir, "C:\\TTWILD_342");
    CreateDirectoryA(wdir, NULL);
    snprintf(keepf, sizeof keepf, "%s\\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.txt", wdir);
    snprintf(killf, sizeof killf, "%s\\aaaaaaaaaaaaaaaaab", wdir);
    FILE *fp = fopen(keepf, "wb"); if (fp) { fputs("keep", fp); fclose(fp); }
    fp = fopen(killf, "wb"); if (fp) { fputs("kill", fp); fclose(fp); }
    path(wmsi, "wild_perf.msi"); DeleteFileA(wmsi);
    CHECKR(MsiOpenDatabaseA(wmsi, MSIDBOPEN_CREATE, &db), 0);
    create_schema(db);
    sql(db, "CREATE TABLE `RemoveFile` (`FileKey` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255), `DirProperty` CHAR(72) NOT NULL, `InstallMode` SHORT NOT NULL PRIMARY KEY `FileKey`)");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{9A000000-0000-0000-0000-000000000342}')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania Wild Perf')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ARPSYSTEMCOMPONENT', '1')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('WDIR', 'TARGETDIR', 'TTWILD_342')");
    sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('CW', '{9A000000-0000-0000-0000-000000000343}', 'WDIR', 0)");
    sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
    sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CW')");
    sql(db, "INSERT INTO `RemoveFile` (`FileKey`, `Component_`, `FileName`, `DirProperty`, `InstallMode`) VALUES ('RF1', 'CW', '*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b', 'WDIR', 1)");
    static const char *const wseq[][2] = {
        { "CostInitialize", "800" }, { "FileCost", "900" }, { "CostFinalize", "1000" },
        { "InstallValidate", "1400" }, { "InstallInitialize", "1500" }, { "ProcessComponents", "1600" },
        { "RemoveFiles", "3500" }, { "InstallFinalize", "6600" } };
    for (unsigned i = 0; i < sizeof wseq / sizeof wseq[0]; i++)
        sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('%s', %s)", wseq[i][0], wseq[i][1]);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);

    DWORD t0 = GetTickCount();
    CHECKR(MsiInstallProductA(wmsi, ""), 0);
    CHECK(GetTickCount() - t0 < 5000);
    CHECK(!exists(killf));
    CHECK(exists(keepf));
    DeleteFileA(keepf);
    RemoveDirectoryA(wdir);
}

/* an open package's log lines are in the file as they happen (programs and custom actions read it while the
 * package is open), and MsiEnableLog again (truncating the file or making a new one at the path) is followed */
static void test_package_log_live(const char *pkg)
{
    char log[MAX_PATH], buf[16384];
    path(log, "live.log"); DeleteFileA(log);
    CHECKR(MsiEnableLogA(INSTALLLOGMODE_VERBOSE, log, 0), 0);
    MSIHANDLE h;
    CHECKR(MsiOpenPackageA(pkg, &h), 0);
    CHECKR(MsiDoActionA(h, "AppSearch"), 0);
    CHECK(file_text(log, buf, sizeof buf) && strstr(buf, "Action start: AppSearch."));
    CHECKR(MsiEnableLogA(INSTALLLOGMODE_VERBOSE, log, 0), 0);   /* the same path, not appending: truncated */
    CHECKR(MsiDoActionA(h, "CostInitialize"), 0);
    CHECK(file_text(log, buf, sizeof buf) && strstr(buf, "Action start: CostInitialize.") && !strstr(buf, "AppSearch"));
    DeleteFileA(log);
    CHECKR(MsiEnableLogA(INSTALLLOGMODE_VERBOSE, log, 0), 0);   /* a new file at the path: the package writes there */
    CHECKR(MsiDoActionA(h, "FileCost"), 0);
    CHECK(file_text(log, buf, sizeof buf) && strstr(buf, "Action start: FileCost.") && !strstr(buf, "CostInitialize"));
    MsiCloseHandle(h);
    MsiEnableLogA(0, NULL, 0);
    DeleteFileA(log);
}

/* an UPDATE that would give two rows one primary key fails and leaves the table as it was (the key index
 * holds one row per key: the other row would have become invisible to lookups) */
static void test_update_duplicate_key(void)
{
    char dbp[MAX_PATH], out[256];
    path(dbp, "dupkey.msi"); DeleteFileA(dbp);
    MSIHANDLE db = 0;
    CHECKR(MsiOpenDatabaseA(dbp, MSIDBOPEN_CREATE, &db), 0);
    CHECKR(sql(db, "CREATE TABLE `Dup` (`K` CHAR(8) NOT NULL, `V` SHORT PRIMARY KEY `K`)"), 0);
    CHECKR(sql(db, "INSERT INTO `Dup` (`K`, `V`) VALUES ('a', 1)"), 0);
    CHECKR(sql(db, "INSERT INTO `Dup` (`K`, `V`) VALUES ('b', 2)"), 0);
    CHECKR(sql(db, "INSERT INTO `Dup` (`K`, `V`) VALUES ('c', 3)"), 0);
    CHECKR(sql(db, "UPDATE `Dup` SET `K` = 'a' WHERE `K` = 'b'"), ERROR_FUNCTION_FAILED);
    CHECKR(sql(db, "UPDATE `Dup` SET `K` = 'z', `V` = 9 WHERE `V` > 1"), ERROR_FUNCTION_FAILED);   /* two rows to one key */
    CHECK(fetch_all(db, "SELECT `K`, `V` FROM `Dup` WHERE `K` = 'a'", out, sizeof out) == 1 && !strcmp(out, "a,1;"));
    CHECK(fetch_all(db, "SELECT `K`, `V` FROM `Dup` WHERE `K` = 'b'", out, sizeof out) == 1 && !strcmp(out, "b,2;"));
    CHECK(fetch_all(db, "SELECT `K`, `V` FROM `Dup` WHERE `K` = 'c'", out, sizeof out) == 1 && !strcmp(out, "c,3;"));
    CHECK(fetch_all(db, "SELECT `K` FROM `Dup` WHERE `K` = 'z'", out, sizeof out) == 0);
    CHECK(fetch_all(db, "SELECT `K` FROM `Dup`", out, sizeof out) == 3);
    /* a non-key column still updates */
    CHECKR(sql(db, "UPDATE `Dup` SET `V` = 7 WHERE `K` = 'b'"), 0);
    CHECK(fetch_all(db, "SELECT `V` FROM `Dup` WHERE `K` = 'b'", out, sizeof out) == 1 && !strcmp(out, "7;"));
    MsiCloseHandle(db);
    DeleteFileA(dbp);
}

static void test_parser_and_cab_safety(void)
{
    /* H11: MSI SQL recursion depth cap (nested parens & NOT) + deep flat AND/OR chains */
    {
        char dbp[MAX_PATH];
        path(dbp, "sql_depth.msi");
        DeleteFileA(dbp);
        MSIHANDLE db = 0;
        CHECKR(MsiOpenDatabaseA(dbp, MSIDBOPEN_CREATE, &db), 0);
        sql(db, "CREATE TABLE `T` (`K` SHORT NOT NULL, `V` CHAR(32) PRIMARY KEY `K`)");
        sql(db, "INSERT INTO `T` (`K`, `V`) VALUES (1, 'one')");
        sql(db, "INSERT INTO `T` (`K`, `V`) VALUES (2, 'two')");

        /* 100 nested parentheses -> succeeds without arbitrary depth cap */
        char qbuf[8192];
        size_t pos = (size_t)snprintf(qbuf, sizeof qbuf, "SELECT `V` FROM `T` WHERE ");
        for (int i = 0; i < 100; i++) qbuf[pos++] = '(';
        pos += (size_t)snprintf(qbuf + pos, sizeof qbuf - pos, "`K` = 1");
        for (int i = 0; i < 100; i++) qbuf[pos++] = ')';
        qbuf[pos] = 0;
        MSIHANDLE v = 0;
        CHECKR(MsiDatabaseOpenViewA(db, qbuf, &v), 0);
        if (v) {
            CHECKR(MsiViewExecute(v, 0), 0);
            MSIHANDLE rec = 0;
            CHECKR(MsiViewFetch(v, &rec), 0);
            char val[32] = { 0 }; DWORD vl = sizeof val;
            CHECKR(MsiRecordGetStringA(rec, 1, val, &vl), 0);
            CHECK(!strcmp(val, "one"));
            MsiCloseHandle(rec);
            MsiCloseHandle(v);
        }

        /* 100 nested NOTs (even count) -> succeeds without arbitrary depth cap */
        pos = (size_t)snprintf(qbuf, sizeof qbuf, "SELECT `V` FROM `T` WHERE ");
        for (int i = 0; i < 100; i++) pos += (size_t)snprintf(qbuf + pos, sizeof qbuf - pos, "NOT ");
        snprintf(qbuf + pos, sizeof qbuf - pos, "`K` = 1");
        v = 0;
        CHECKR(MsiDatabaseOpenViewA(db, qbuf, &v), 0);
        if (v) {
            CHECKR(MsiViewExecute(v, 0), 0);
            MSIHANDLE rec = 0;
            CHECKR(MsiViewFetch(v, &rec), 0);
            char val[32] = { 0 }; DWORD vl = sizeof val;
            CHECKR(MsiRecordGetStringA(rec, 1, val, &vl), 0);
            CHECK(!strcmp(val, "one"));
            MsiCloseHandle(rec);
            MsiCloseHandle(v);
        }

        /* 500-term flat OR chain -> iterative resolve_expr / eval / ~Expr succeed cleanly */
        char *bigq = (char *)malloc(16384);
        CHECK(bigq != NULL);
        if (bigq) {
            pos = (size_t)snprintf(bigq, 16384, "SELECT `V` FROM `T` WHERE ");
            for (int i = 0; i < 500; i++) pos += (size_t)snprintf(bigq + pos, 16384 - pos, "`K` = 999 OR ");
            snprintf(bigq + pos, 16384 - pos, "`K` = 2");
            v = 0;
            CHECKR(MsiDatabaseOpenViewA(db, bigq, &v), 0);
            if (v) {
                CHECKR(MsiViewExecute(v, 0), 0);
                MSIHANDLE rec = 0;
                CHECKR(MsiViewFetch(v, &rec), 0);
                char val[32] = { 0 }; DWORD vl = sizeof val;
                CHECKR(MsiRecordGetStringA(rec, 1, val, &vl), 0);
                CHECK(!strcmp(val, "two"));
                MsiCloseHandle(rec);
                MsiCloseHandle(v);
            }
            free(bigq);
        }
        MsiCloseHandle(db);
        DeleteFileA(dbp);
    }

    /* H10: crafted CAB claiming CFFILE.cbFile = 0xFFFFFFFF (4 GiB) must fail cleanly without OOM abort */
    {
        char cabp[MAX_PATH], pkgp[MAX_PATH];
        path(cabp, "bomb4g.cab");
        path(pkgp, "bomb4g.msi");
        /* Minimal CAB header (36) + 1 CFFOLDER (8) + 1 CFFILE (16 + "f_bomb\0" = 23) + 1 CFDATA (8 + 4 bytes) = 79 bytes */
        BYTE cab[79];
        memset(cab, 0, sizeof cab);
        memcpy(cab, "MSCF", 4);
        *(DWORD *)(cab + 8) = sizeof cab;   /* cbCabinet */
        *(DWORD *)(cab + 16) = 36 + 8;      /* coffFiles */
        cab[24] = 3; cab[25] = 1;           /* version 1.3 */
        *(WORD *)(cab + 26) = 1;            /* cFolders */
        *(WORD *)(cab + 28) = 1;            /* cFiles */
        /* CFFOLDER at 36 */
        *(DWORD *)(cab + 36) = 36 + 8 + 23; /* coffCabStart = 67 */
        *(WORD *)(cab + 40) = 1;            /* cCFData */
        *(WORD *)(cab + 42) = 0;            /* typeCompress = NONE */
        /* CFFILE at 44: cbFile = 0xFFFFFFFF (4 GiB zip-bomb claim!) */
        *(DWORD *)(cab + 44) = 0xFFFFFFFFu;
        *(DWORD *)(cab + 48) = 0;           /* uoffFolderStart */
        *(WORD *)(cab + 52) = 0;            /* iFolder */
        memcpy(cab + 60, "f_bomb", 7);
        /* CFDATA at 67: 4 bytes payload, truncated relative to 4 GiB cbFile */
        *(WORD *)(cab + 71) = 4;            /* cbData */
        *(WORD *)(cab + 73) = 4;            /* cbUncomp */
        memcpy(cab + 75, "ABCD", 4);
        FILE *f = fopen(cabp, "wb");
        CHECK(f != NULL);
        if (f) { fwrite(cab, 1, sizeof cab, f); fclose(f); }

        DeleteFileA(pkgp);
        MSIHANDLE db = 0;
        CHECKR(MsiOpenDatabaseA(pkgp, MSIDBOPEN_CREATE, &db), 0);
        create_schema(db);
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9F99}')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania MSI Bomb Test')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')");
        sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
        sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('ProgramFilesFolder', 'TARGETDIR', '.')");
        sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'ProgramFilesFolder', 'TTBOMB|Titania MSI Bomb')");
        sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CB', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9F98}', 'INSTALLDIR', 0, 'f_bomb')");
        sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
        sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CB')");
        sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_bomb', 'CB', 'bomb.bin', 4, 1)");
        sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 1, 'bomb4g.cab')");
        for (int i = 0; sequence[i][0]; i++)
            if (!strcmp(sequence[i][0], "CostInitialize") || !strcmp(sequence[i][0], "FileCost") || !strcmp(sequence[i][0], "CostFinalize") ||
                !strcmp(sequence[i][0], "InstallValidate") || !strcmp(sequence[i][0], "InstallInitialize") || !strcmp(sequence[i][0], "ProcessComponents") ||
                !strcmp(sequence[i][0], "InstallFiles") || !strcmp(sequence[i][0], "InstallFinalize"))
                sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('%s', '%s', %s)", sequence[i][0], sequence[i][1], sequence[i][2]);
        set_suminfo(db, "x64;1033", "{9A000000-0000-0000-0000-0000000000F9}", 2);
        CHECKR(MsiDatabaseCommit(db), 0);
        MsiCloseHandle(db);
        MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
        UINT rc = MsiInstallProductA(pkgp, NULL);
        CHECK(rc != 0);
        CHECK(!exists("C:\\Program Files\\Titania MSI Bomb\\bomb.bin") && !exists("C:\\Program Files (x86)\\Titania MSI Bomb\\bomb.bin"));
        DeleteFileA(pkgp);
        DeleteFileA(cabp);
    }

    /* H1 (361-review): pre-existing .tt-msi.<idx> symlink must be unlinked, never followed to overwrite target */
    {
        char cabp[MAX_PATH], pkgp[MAX_PATH], sent[MAX_PATH], lnkp[MAX_PATH], outp[MAX_PATH];
        const char *code = "{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9F77}";
        path(cabp, "symtest.cab");
        path(pkgp, "symtest.msi");
        snprintf(sent, sizeof sent, "C:\\Windows\\Temp\\tt_msi_sym_sentinel_%lu.txt", (unsigned long)GetCurrentProcessId());
        FILE *sf = fopen(sent, "wb");
        CHECK(sf != NULL);
        if (sf) { fwrite("KEEP_ME_SAFE", 1, 12, sf); fclose(sf); }

        /* Valid 1-file NONE-compressed CAB containing "CABDATA" (7 bytes) for key "f_sym" */
        BYTE cab[81];
        memset(cab, 0, sizeof cab);
        memcpy(cab, "MSCF", 4);
        *(DWORD *)(cab + 8) = sizeof cab;   /* cbCabinet = 81 */
        *(DWORD *)(cab + 16) = 36 + 8;      /* coffFiles = 44 */
        cab[24] = 3; cab[25] = 1;
        *(WORD *)(cab + 26) = 1;            /* cFolders */
        *(WORD *)(cab + 28) = 1;            /* cFiles */
        /* CFFOLDER at 36: CFFILE is 16 + 6 ("f_sym\0") = 22 -> coffCabStart = 66 */
        *(DWORD *)(cab + 36) = 66;
        *(WORD *)(cab + 40) = 1;
        *(WORD *)(cab + 42) = 0;            /* NONE */
        /* CFFILE at 44 */
        *(DWORD *)(cab + 44) = 7;           /* cbFile */
        *(DWORD *)(cab + 48) = 0;
        *(WORD *)(cab + 52) = 0;
        memcpy(cab + 60, "f_sym", 6);
        /* CFDATA at 66: 8 header + 7 payload = 15 (total 81) */
        *(WORD *)(cab + 70) = 7;            /* cbData */
        *(WORD *)(cab + 72) = 7;            /* cbUncomp */
        memcpy(cab + 74, "CABDATA", 7);
        FILE *cf = fopen(cabp, "wb");
        CHECK(cf != NULL);
        if (cf) { fwrite(cab, 1, sizeof cab, cf); fclose(cf); }

        /* Plant pre-existing .tt-msi.0 symlinks in both Program Files variants pointing at sentinel */
        const char *pfs[2] = { "C:\\Program Files\\Titania MSI Sym", "C:\\Program Files (x86)\\Titania MSI Sym" };
        for (int i = 0; i < 2; i++) {
            CreateDirectoryA(pfs[i], NULL);
            snprintf(lnkp, sizeof lnkp, "%s\\out.bin.tt-msi.0", pfs[i]);
            DeleteFileA(lnkp);
            CreateSymbolicLinkA(lnkp, sent, 0x2 /* SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE */);
        }

        DeleteFileA(pkgp);
        MSIHANDLE db = 0;
        CHECKR(MsiOpenDatabaseA(pkgp, MSIDBOPEN_CREATE, &db), 0);
        create_schema(db);
        sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%s')", code);
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'Titania MSI Sym Test')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
        sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')");
        sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
        sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('ProgramFilesFolder', 'TARGETDIR', '.')");
        sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'ProgramFilesFolder', 'TTSYM|Titania MSI Sym')");
        sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('CS', '{0B7C3D40-9A6E-4C1B-8E2F-5D6C7B8A9F76}', 'INSTALLDIR', 0, 'f_sym')");
        sql(db, "INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 0)");
        sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CS')");
        sql(db, "INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Sequence`) VALUES ('f_sym', 'CS', 'out.bin', 7, 1)");
        sql(db, "INSERT INTO `Media` (`DiskId`, `LastSequence`, `Cabinet`) VALUES (1, 1, 'symtest.cab')");
        for (int i = 0; sequence[i][0]; i++)
            if (!strcmp(sequence[i][0], "CostInitialize") || !strcmp(sequence[i][0], "FileCost") || !strcmp(sequence[i][0], "CostFinalize") ||
                !strcmp(sequence[i][0], "InstallValidate") || !strcmp(sequence[i][0], "InstallInitialize") || !strcmp(sequence[i][0], "ProcessComponents") ||
                !strcmp(sequence[i][0], "RemoveFiles") || !strcmp(sequence[i][0], "InstallFiles") || !strcmp(sequence[i][0], "RegisterProduct") ||
                !strcmp(sequence[i][0], "PublishFeatures") || !strcmp(sequence[i][0], "PublishProduct") || !strcmp(sequence[i][0], "InstallFinalize"))
                sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('%s', '%s', %s)", sequence[i][0], sequence[i][1], sequence[i][2]);
        set_suminfo(db, "x64;1033", "{9A000000-0000-0000-0000-0000000000F7}", 2);
        CHECKR(MsiDatabaseCommit(db), 0);
        MsiCloseHandle(db);
        MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
        CHECKR(MsiInstallProductA(pkgp, NULL), 0);

        /* Verify installed file has CABDATA and sentinel was NOT touched via symlink */
        char buf[32] = { 0 };
        size_t rn = 0;
        snprintf(outp, sizeof outp, "%s\\out.bin", pfs[0]);
        FILE *of = fopen(outp, "rb");
        if (!of) { snprintf(outp, sizeof outp, "%s\\out.bin", pfs[1]); of = fopen(outp, "rb"); }
        if (of) { rn = fread(buf, 1, sizeof buf, of); fclose(of); }
        CHECK(rn == 7 && !memcmp(buf, "CABDATA", 7));
        memset(buf, 0, sizeof buf); rn = 0;
        sf = fopen(sent, "rb");
        if (sf) { rn = fread(buf, 1, sizeof buf, sf); fclose(sf); }
        CHECK(rn == 12 && !memcmp(buf, "KEEP_ME_SAFE", 12));

        CHECKR(MsiConfigureProductA(code, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
        for (int i = 0; i < 2; i++) {
            snprintf(lnkp, sizeof lnkp, "%s\\out.bin.tt-msi.0", pfs[i]);
            DeleteFileA(lnkp);
            RemoveDirectoryA(pfs[i]);
        }
        DeleteFileA(sent);
        DeleteFileA(pkgp);
        DeleteFileA(cabp);
    }
}

/* nesting a program or a crafted package controls formats or fails cleanly, never overflows the stack: [[[..]]] in a
 * formatted string, ((( and NOT NOT in a condition, a long Directory parent chain */
static void test_deep_nesting(const char *pkg)
{
    enum { N = 5000, DIRS = 4000 };
    WCHAR *s = malloc((2 * N + 2) * sizeof(WCHAR)), *out = malloc((2 * N + 2) * sizeof(WCHAR));
    char p[MAX_PATH], want[MAX_PATH], got[MAX_PATH], id[16], parent[16];
    MSIHANDLE h = 0, db = 0;
    CHECK(s && out);
    if (!s || !out) goto out;
    CHECKR(MsiOpenPackageA(pkg, &h), 0);
    if (h) {
        for (int i = 0; i < N; i++) { s[i] = '['; s[N + 1 + i] = ']'; }
        s[N] = 'x'; s[2 * N + 1] = 0;
        MSIHANDLE r = MsiCreateRecord(1);
        CHECKR(MsiRecordSetStringW(r, 0, s), 0);
        DWORD n = 2 * N + 2;
        CHECKR(MsiFormatRecordW(h, r, out, &n), 0);
        MsiCloseHandle(r);
        int k = 0;
        for (int i = 0; i < 2000; i++) s[k++] = '(';
        s[k++] = '1';
        for (int i = 0; i < 2000; i++) s[k++] = ')';
        s[k] = 0;
        CHECK(MsiEvaluateConditionW(h, s) == MSICONDITION_ERROR);
        k = 0;
        for (int i = 0; i < 2000; i++) { memcpy(s + k, L"NOT ", 4 * sizeof(WCHAR)); k += 4; }
        s[k++] = '1'; s[k] = 0;
        CHECK(MsiEvaluateConditionW(h, s) == MSICONDITION_ERROR);
        /* shallow nesting still evaluates */
        k = 0;
        for (int i = 0; i < 20; i++) s[k++] = '(';
        memcpy(s + k, L"NOT NOT 1", 10 * sizeof(WCHAR)); k += 9;
        for (int i = 0; i < 20; i++) s[k++] = ')';
        s[k] = 0;
        CHECK(MsiEvaluateConditionW(h, s) == MSICONDITION_TRUE);
        CHECK(MsiEvaluateConditionW(h, L"NOT (NOT (NOT 1))") == MSICONDITION_FALSE);
        MsiCloseHandle(h);
    }
    /* D0000 <- D0001 <- ... <- D3999 <- TARGETDIR: the first row resolved has the whole chain above it */
    path(p, "deepdir.msi");
    DeleteFileA(p);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db), 0);
    create_schema(db);
    sql(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F4051D3}')");
    sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
    for (int i = 0; i < DIRS; i++) {
        snprintf(id, sizeof id, "D%04d", i);
        if (i + 1 < DIRS) snprintf(parent, sizeof parent, "D%04d", i + 1); else strcpy(parent, "TARGETDIR");
        CHECKR(sqlf(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('%s', '%s', '.')", id, parent), 0);
    }
    set_suminfo(db, "Intel;1033", "{9A000000-0000-0000-0000-0000000000D3}", 2);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    h = 0;
    CHECKR(MsiOpenPackageA(p, &h), 0);
    if (h) {
        CHECKR(MsiDoActionA(h, "CostInitialize"), 0);
        CHECKR(MsiDoActionA(h, "CostFinalize"), 0);
        DWORD n = sizeof want;
        CHECKR(MsiGetTargetPathA(h, "TARGETDIR", want, &n), 0);
        n = sizeof got;
        CHECKR(MsiGetTargetPathA(h, "D0000", got, &n), 0);
        CHECK(!_stricmp(got, want));   /* '.' everywhere: every row is TARGETDIR */
        MsiCloseHandle(h);
    }
    DeleteFileA(p);
out:
    free(s);
    free(out);
}

/* replaces every from (same length) in a file; returns how many */
static int patch_file(const char *p, const char *from, const char *to)
{
    DWORD n = 0, k = (DWORD)strlen(from);
    int hits = 0;
    BYTE *b = load(p, &n);
    if (!b) return -1;
    for (DWORD i = 0; i + k <= n; i++) if (!memcmp(b + i, from, k)) { memcpy(b + i, to, k); hits++; }
    save(p, b, n);
    free(b);
    return hits;
}
static int count_rows(MSIHANDLE db, const char *q) { char out[4096]; return fetch_all(db, q, out, sizeof out); }

/* Deep Audit #19 (msi_db.cpp): virtual tables are rebuilt on each lookup, freeing the last build */
static void test_virtual_table_safety(void)
{
    char p[MAX_PATH], mst[MAX_PATH], base[MAX_PATH];
    MSIHANDLE db = 0, v1 = 0, v2 = 0, v3 = 0, r1 = 0, r2 = 0, r3 = 0;
    path(p, "vt_self.msi");
    DeleteFileA(p);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db), 0);
    CHECKR(sql(db, "CREATE TABLE `One` (`A` SHORT NOT NULL PRIMARY KEY `A`)"), 0);
    CHECKR(sql(db, "CREATE TABLE `Two` (`A` SHORT NOT NULL, `B` SHORT NOT NULL PRIMARY KEY `A`, `B`)"), 0);
    CHECKR(sql(db, "INSERT INTO `One` (`A`) VALUES (1)"), 0);
    CHECKR(sql(db, "INSERT INTO `Two` (`A`, `B`) VALUES (1, 2)"), 0);
    CHECKR(sql(db, "INSERT INTO `Two` (`A`, `B`) VALUES (3, 4)"), 0);
    /* a virtual table named twice in FROM: the second lookup freed the first (use after free) */
    CHECKR(count_rows(db, "SELECT * FROM `_Tables`, `_Tables`"), 4);
    CHECKR(count_rows(db, "SELECT * FROM `_Columns`, `_Columns`"), 9);
    CHECKR(count_rows(db, "SELECT `_Tables`.`Name` FROM `_Tables`, `_Columns` WHERE `_Tables`.`Name` = `_Columns`.`Table`"), 3);

    /* MSIMODIFY_DELETE with a record another table's view fetched: fails, nothing deleted (it read past the row) */
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT * FROM `One`", &v1), 0);
    CHECKR(MsiViewExecute(v1, 0), 0);
    CHECKR(MsiViewFetch(v1, &r1), 0);
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT * FROM `_Tables`", &v3), 0);
    CHECKR(MsiViewExecute(v3, 0), 0);
    CHECKR(MsiViewFetch(v3, &r3), 0);
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT * FROM `Two`", &v2), 0);
    CHECKR(MsiViewExecute(v2, 0), 0);
    CHECKR(MsiViewModify(v2, MSIMODIFY_DELETE, r1), ERROR_FUNCTION_FAILED);
    CHECKR(MsiViewModify(v2, MSIMODIFY_DELETE, r3), ERROR_FUNCTION_FAILED);
    CHECKR(MsiViewModify(v2, MSIMODIFY_UPDATE, r1), ERROR_FUNCTION_FAILED);
    CHECKR(MsiViewModify(v2, MSIMODIFY_UPDATE, r3), ERROR_FUNCTION_FAILED);
    /* _Tables' own record: a throwaway rebuild, so success depended on the heap reusing its address */
    CHECKR(MsiViewModify(v3, MSIMODIFY_DELETE, r3), ERROR_FUNCTION_FAILED);
    CHECKR(MsiViewModify(v3, MSIMODIFY_UPDATE, r3), ERROR_FUNCTION_FAILED);
    CHECKR(count_rows(db, "SELECT * FROM `_Tables`"), 2);
    CHECKR(count_rows(db, "SELECT * FROM `Two`"), 2);
    CHECKR(count_rows(db, "SELECT * FROM `One`"), 1);
    /* its own record still deletes */
    CHECKR(MsiViewFetch(v2, &r2), 0);
    CHECKR(MsiViewModify(v2, MSIMODIFY_DELETE, r2), 0);
    CHECKR(count_rows(db, "SELECT * FROM `Two`"), 1);
    MsiCloseHandle(r1); MsiCloseHandle(r2); MsiCloseHandle(r3);
    MsiViewClose(v1); MsiViewClose(v2); MsiViewClose(v3);
    MsiCloseHandle(v1); MsiCloseHandle(v2); MsiCloseHandle(v3);
    /* MSIMODIFY_DELETE on _Streams deletes the stream (it removed the row of a throwaway rebuild and said success) */
    CHECKR(stream_from_bytes(db, "vt_s1", "abc", 3), 0);
    CHECKR(MsiDatabaseOpenViewA(db, "SELECT `Name`, `Data` FROM `_Streams` WHERE `Name` = 'vt_s1'", &v1), 0);
    CHECKR(MsiViewExecute(v1, 0), 0);
    CHECKR(MsiViewFetch(v1, &r1), 0);
    CHECKR(MsiViewModify(v1, MSIMODIFY_DELETE, r1), 0);
    CHECKR(count_rows(db, "SELECT `Name` FROM `_Streams` WHERE `Name` = 'vt_s1'"), 0);
    CHECKR(MsiViewModify(v1, MSIMODIFY_DELETE, r1), ERROR_FUNCTION_FAILED);   /* gone */
    MsiCloseHandle(r1);
    MsiViewClose(v1); MsiCloseHandle(v1);

    /* ORDER BY on _Columns: the table was rebuilt for every comparison and field (seconds for ~1200 columns) */
    for (int t = 0; t < 150; t++)
        CHECKR(sqlf(db, "CREATE TABLE `T%03d` (`C0` SHORT NOT NULL, `C1` SHORT, `C2` SHORT, `C3` SHORT, `C4` SHORT, "
                        "`C5` SHORT, `C6` SHORT, `C7` SHORT PRIMARY KEY `C0`)", t), 0);
    DWORD t0 = GetTickCount();
    CHECKR(count_rows(db, "SELECT `Table`, `Number`, `Name`, `Type` FROM `_Columns` ORDER BY `Name`, `Table`"), 1203);
    DWORD dt = GetTickCount() - t0;
    if (dt >= 1500) printf("  _Columns ORDER BY took %lu ms\n", (unsigned long)dt);
    CHECK(dt < 1500);
    MsiCloseHandle(db);

    /* a crafted package whose _Tables lists _Columns, _Tables and _Streams: building _Columns recursed into
     * itself without end, and a join rebuilt (freed) the _Tables it held. Written with stand-in names, then
     * the string pool is patched (it holds the names as plain bytes). */
    path(p, "vt_craft.msi");
    DeleteFileA(p);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db), 0);
    CHECKR(sql(db, "CREATE TABLE `Ok` (`A` SHORT NOT NULL PRIMARY KEY `A`)"), 0);
    CHECKR(sql(db, "CREATE TABLE `_Calumns` (`A` SHORT NOT NULL PRIMARY KEY `A`)"), 0);
    CHECKR(sql(db, "CREATE TABLE `_Tablez` (`A` SHORT NOT NULL PRIMARY KEY `A`)"), 0);
    CHECKR(sql(db, "CREATE TABLE `_Streamz` (`A` SHORT NOT NULL PRIMARY KEY `A`)"), 0);
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    CHECKR(patch_file(p, "_Calumns", "_Columns"), 1);
    CHECKR(patch_file(p, "_Tablez", "_Tables"), 1);
    CHECKR(patch_file(p, "_Streamz", "_Streams"), 1);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_READONLY, &db), 0);
    CHECKR(count_rows(db, "SELECT * FROM `_Columns`"), 1);
    CHECKR(count_rows(db, "SELECT * FROM `_Tables`"), 1);
    CHECKR(count_rows(db, "SELECT * FROM `_Tables`, `_Columns`"), 1);
    CHECK(count_rows(db, "SELECT * FROM `_Streams`, `_Columns`") >= 0);   /* only the summary stream, if any */
    MsiCloseHandle(db);

    /* the same through a transform that adds a table named _Columns */
    path(base, "vt_base.msi");
    path(p, "vt_mod.msi");
    path(mst, "vt_craft.mst");
    MSIHANDLE hb = 0, hm = 0;
    DeleteFileA(base); DeleteFileA(p); DeleteFileA(mst);
    CHECKR(MsiOpenDatabaseA(base, MSIDBOPEN_CREATE, &hb), 0);
    CHECKR(sql(hb, "CREATE TABLE `Ok` (`A` SHORT NOT NULL PRIMARY KEY `A`)"), 0);
    CHECKR(MsiDatabaseCommit(hb), 0);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &hm), 0);
    CHECKR(sql(hm, "CREATE TABLE `Ok` (`A` SHORT NOT NULL PRIMARY KEY `A`)"), 0);
    CHECKR(sql(hm, "CREATE TABLE `_Calumns` (`A` SHORT NOT NULL PRIMARY KEY `A`)"), 0);
    CHECKR(MsiDatabaseCommit(hm), 0);
    CHECKR(MsiDatabaseGenerateTransformA(hm, hb, mst, 0, 0), 0);
    MsiCloseHandle(hm);
    CHECKR(patch_file(mst, "_Calumns", "_Columns"), 1);
    CHECKR(MsiDatabaseApplyTransformA(hb, mst, 0x3F /* every error condition suppressed */), 0);
    CHECKR(count_rows(hb, "SELECT * FROM `_Columns`"), 1);
    CHECKR(count_rows(hb, "SELECT * FROM `_Tables`, `_Columns`"), 1);
    MsiCloseHandle(hb);

    /* a crafted _Tables listing _Property twice, a package on the handle, then commit: the second build of the
     * virtual _Property freed the first while commit still read it (use after free), and the package's live
     * properties were written as a persistent table */
    path(p, "vt_prop.msi");
    DeleteFileA(p);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_CREATE, &db), 0);
    CHECKR(sql(db, "CREATE TABLE `Ok` (`A` SHORT NOT NULL PRIMARY KEY `A`)"), 0);
    CHECKR(sql(db, "CREATE TABLE `_Propertz` (`A` SHORT NOT NULL PRIMARY KEY `A`)"), 0);
    CHECKR(sql(db, "CREATE TABLE `_Propertx` (`A` SHORT NOT NULL PRIMARY KEY `A`)"), 0);
    {
        MSIHANDLE si = 0;
        CHECKR(MsiGetSummaryInformationA(db, NULL, 4, &si), 0);
        CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_REVNUMBER, VT_LPSTR, 0, NULL, "{00000000-0000-4000-8000-000000004403}"), 0);
        CHECKR(MsiSummaryInfoSetPropertyA(si, PIDSI_PAGECOUNT, VT_I4, 200, NULL, NULL), 0);
        CHECKR(MsiSummaryInfoPersist(si), 0);
        MsiCloseHandle(si);
    }
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);
    CHECKR(patch_file(p, "_Propertz", "_Property"), 1);
    CHECKR(patch_file(p, "_Propertx", "_Property"), 1);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_TRANSACT, &db), 0);
    char hs[32];
    MSIHANDLE pk = 0;
    snprintf(hs, sizeof hs, "#%lu", (unsigned long)db);
    CHECKR(MsiOpenPackageA(hs, &pk), ERROR_INSTALL_PACKAGE_INVALID);
    MsiCloseHandle(db);
    CHECKR(MsiOpenDatabaseA(p, MSIDBOPEN_READONLY, &db), 0);
    CHECKR(count_rows(db, "SELECT * FROM `Ok`"), 0);
    MsiCloseHandle(db);
    DeleteFileA(p);
}

static void test_sql_pk_and_join_fastpaths(void)
{
    MSIHANDLE db = 0, view = 0, rec = 0, prm = 0;
    char dbp[MAX_PATH], out[256];
    path(dbp, "sql_pk_fast.msi");
    DeleteFileA(dbp);
    CHECKR(MsiOpenDatabaseA(dbp, MSIDBOPEN_CREATE, &db), 0);
    sql(db, "CREATE TABLE `Items` (`Id` INT NOT NULL, `Tag` CHAR(32), `Val` CHAR(32) PRIMARY KEY `Id`)");
    sql(db, "CREATE TABLE `Comp` (`K1` CHAR(16) NOT NULL, `K2` INT NOT NULL, `Note` CHAR(32) PRIMARY KEY `K1`, `K2`)");
    sql(db, "CREATE TABLE `Extra` (`Id` INT NOT NULL, `Info` CHAR(32) PRIMARY KEY `Id`)");

    CHECKR(MsiDatabaseOpenViewA(db, "INSERT INTO `Items` (`Id`, `Tag`, `Val`) VALUES (?, ?, ?)", &view), 0);
    for (int i = 1; i <= 500; i++) {
        char tag[32], val[32];
        snprintf(tag, sizeof tag, "t%d", i % 10);
        snprintf(val, sizeof val, "v%d", i);
        prm = MsiCreateRecord(3);
        MsiRecordSetInteger(prm, 1, i);
        if (i % 50 != 0) MsiRecordSetStringA(prm, 2, tag);
        MsiRecordSetStringA(prm, 3, val);
        CHECKR(MsiViewExecute(view, prm), 0);
        MsiCloseHandle(prm);
    }
    MsiCloseHandle(view);

    sql(db, "INSERT INTO `Comp` (`K1`, `K2`, `Note`) VALUES ('alpha', 10, 'n1')");
    sql(db, "INSERT INTO `Comp` (`K1`, `K2`, `Note`) VALUES ('alpha', 20, 'n2')");
    sql(db, "INSERT INTO `Comp` (`K1`, `K2`, `Note`) VALUES ('beta', 10, 'n3')");
    sql(db, "INSERT INTO `Extra` (`Id`, `Info`) VALUES (100, 'e100')");
    sql(db, "INSERT INTO `Extra` (`Id`, `Info`) VALUES (250, 'e250')");

    /* Single-column PK point lookup (exact, string-coerced int, non-int string -> 0 rows) */
    CHECK(fetch_all(db, "SELECT `Val` FROM `Items` WHERE `Id` = 321", out, sizeof out) == 1 && !strcmp(out, "v321;"));
    CHECK(fetch_all(db, "SELECT `Val` FROM `Items` WHERE `Id` = '321'", out, sizeof out) == 1 && !strcmp(out, "v321;"));
    CHECK(fetch_all(db, "SELECT `Val` FROM `Items` WHERE `Id` = 'notanint'", out, sizeof out) == 0);

    /* Composite PK lookup with reversed WHERE column order + conflicting duplicate PK conjunct */
    CHECK(fetch_all(db, "SELECT `Note` FROM `Comp` WHERE `K2` = 20 AND `K1` = 'alpha'", out, sizeof out) == 1 && !strcmp(out, "n2;"));
    CHECK(fetch_all(db, "SELECT `Note` FROM `Comp` WHERE `K1` = 'alpha' AND `K2` = 10 AND `K1` = 'beta'", out, sizeof out) == 0);

    /* Depth-0 non-PK equality scan (exact order, including NULL param matching NULL rows) */
    CHECK(fetch_all(db, "SELECT `Id` FROM `Items` WHERE `Tag` = 't7'", out, sizeof out) == 50);
    {
        CHECKR(MsiDatabaseOpenViewA(db, "SELECT `Id` FROM `Items` WHERE `Tag` = ?", &view), 0);
        prm = MsiCreateRecord(1);
        CHECKR(MsiViewExecute(view, prm), 0);
        int nulls = 0;
        while (MsiViewFetch(view, &rec) == 0) { nulls++; MsiCloseHandle(rec); }
        CHECK(nulls == 10);   /* i = 50, 100, ..., 500 */
        MsiCloseHandle(prm);
        MsiCloseHandle(view);
    }

    /* Two-table join hitting O(1) PK lookup at depth 1 */
    CHECK(fetch_all(db, "SELECT `Items`.`Val`, `Extra`.`Info` FROM `Extra`, `Items` WHERE `Items`.`Id` = `Extra`.`Id` ORDER BY `Extra`.`Id`", out, sizeof out) == 2 &&
          !strcmp(out, "v100,e100;v250,e250;"));

    /* PK UPDATE + DELETE + Commit/Reopen string-pool dedup consistency */
    sql(db, "UPDATE `Items` SET `Val` = 'updated250' WHERE `Id` = 250");
    sql(db, "DELETE FROM `Items` WHERE `Id` = 100");
    CHECKR(MsiDatabaseCommit(db), 0);
    MsiCloseHandle(db);

    CHECKR(MsiOpenDatabaseA(dbp, MSIDBOPEN_READONLY, &db), 0);
    CHECK(fetch_all(db, "SELECT `Val` FROM `Items` WHERE `Id` = 250", out, sizeof out) == 1 && !strcmp(out, "updated250;"));
    CHECK(fetch_all(db, "SELECT `Val` FROM `Items` WHERE `Id` = 100", out, sizeof out) == 0);
    MsiCloseHandle(db);
    DeleteFileA(dbp);
}

/* ------------------------------------------------------------------ Topic 420: loadperf.dll, newdev.dll, and expanded msi.dll */

static void encode_base85_guid_str(const GUID *g, char out[21])
{
    static const char enc85[] =
        "!$%&'()*+,-.0123456789=?@ABCDEFGHIJKLMNO"
        "PQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwx"
        "yz{}~";
    unsigned int w[4];
    memcpy(w, g, 16);
    char *p = out;
    for (int i = 0; i < 4; i++) {
        unsigned int x = w[i];
        for (int j = 0; j < 5; j++) {
            *p++ = enc85[x % 85];
            x /= 85;
        }
    }
    *p = '\0';
}

static void write_darwin_lnk(const char *lnk_path, const char *darwin_desc)
{
    /* Minimal valid [MS-SHLLINK] file with optional EXP_DARWIN_LINK (0xA0000006) extra data block */
    static const BYTE clsid_lnk[16] = { 0x01,0x14,0x02,0x00,0x00,0x00,0x00,0x00,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 };
    BYTE hdr[0x4C];
    memset(hdr, 0, sizeof hdr);
    *(DWORD *)(hdr + 0) = 0x4C;
    memcpy(hdr + 4, clsid_lnk, 16);
    *(DWORD *)(hdr + 20) = darwin_desc ? 0x1000u : 0u; /* LNK_HAS_DARWIN */

    FILE *f = fopen(lnk_path, "wb");
    CHECK(f != NULL);
    if (!f) return;
    fwrite(hdr, 1, sizeof hdr, f);
    if (darwin_desc) {
        BYTE blk[0x314];
        memset(blk, 0, sizeof blk);
        *(DWORD *)(blk + 0) = 0x314;
        *(DWORD *)(blk + 4) = 0xA0000006u; /* EXP_DARWIN_ID_SIG */
        size_t n = strlen(darwin_desc);
        if (n > 259) n = 259;
        memcpy(blk + 8, darwin_desc, n);
        WCHAR *w = (WCHAR *)(blk + 268);
        for (size_t i = 0; i < n; i++) w[i] = (WCHAR)(unsigned char)darwin_desc[i];
        fwrite(blk, 1, sizeof blk, f);
    }
    DWORD term = 0;
    fwrite(&term, 1, 4, f);
    fclose(f);
}

static void test_loadperf(void)
{
    HMODULE h = LoadLibraryA("loadperf.dll");
    CHECK(h != NULL);
    if (!h) return;

    typedef DWORD (WINAPI *lp_load_a_t)(LPCSTR, BOOL);
    typedef DWORD (WINAPI *lp_load_w_t)(LPCWSTR, BOOL);
    typedef DWORD (WINAPI *lp_inst_a_t)(LPCSTR, LPCSTR, ULONG_PTR);
    typedef DWORD (WINAPI *lp_inst_w_t)(LPCWSTR, LPCWSTR, ULONG_PTR);
    typedef DWORD (WINAPI *lp_bak_w_t)(LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *lp_res_w_t)(LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *lp_trust_a_t)(LPCSTR, LPCSTR);
    typedef DWORD (WINAPI *lp_trust_w_t)(LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *lp_upd_a_t)(LPCSTR, LPCSTR, LPSTR, ULONG_PTR);
    typedef DWORD (WINAPI *lp_upd_w_t)(LPCWSTR, LPCWSTR, LPWSTR, ULONG_PTR);
    typedef DWORD (WINAPI *lp_mof_a_t)(LPCSTR, LPCSTR, ULONG_PTR);
    typedef DWORD (WINAPI *lp_mof_w_t)(LPCWSTR, LPCWSTR, ULONG_PTR);

    lp_load_a_t  pLoadA   = (lp_load_a_t)GetProcAddress(h, "LoadPerfCounterTextStringsA");
    lp_load_w_t  pLoadW   = (lp_load_w_t)GetProcAddress(h, "LoadPerfCounterTextStringsW");
    lp_load_a_t  pUnloadA = (lp_load_a_t)GetProcAddress(h, "UnloadPerfCounterTextStringsA");
    lp_load_w_t  pUnloadW = (lp_load_w_t)GetProcAddress(h, "UnloadPerfCounterTextStringsW");
    lp_inst_a_t  pInstA   = (lp_inst_a_t)GetProcAddress(h, "InstallPerfDllA");
    lp_inst_w_t  pInstW   = (lp_inst_w_t)GetProcAddress(h, "InstallPerfDllW");
    lp_bak_w_t   pBakW    = (lp_bak_w_t)GetProcAddress(h, "BackupPerfRegistryToFileW");
    lp_res_w_t   pResW    = (lp_res_w_t)GetProcAddress(h, "RestorePerfRegistryFromFileW");
    lp_trust_a_t pTrustA  = (lp_trust_a_t)GetProcAddress(h, "SetServiceAsTrustedA");
    lp_trust_w_t pTrustW  = (lp_trust_w_t)GetProcAddress(h, "SetServiceAsTrustedW");
    lp_upd_a_t   pUpdA    = (lp_upd_a_t)GetProcAddress(h, "UpdatePerfNameFilesA");
    lp_upd_w_t   pUpdW    = (lp_upd_w_t)GetProcAddress(h, "UpdatePerfNameFilesW");
    lp_mof_a_t   pMofA    = (lp_mof_a_t)GetProcAddress(h, "LoadMofFromInstalledServiceA");
    lp_mof_w_t   pMofW    = (lp_mof_w_t)GetProcAddress(h, "LoadMofFromInstalledServiceW");

    CHECK(pLoadA && pLoadW && pUnloadA && pUnloadW && pInstA && pInstW && pBakW && pResW &&
          pTrustA && pTrustW && pUpdA && pUpdW && pMofA && pMofW);
    if (!(pLoadA && pLoadW && pUnloadA && pUnloadW && pInstA && pInstW && pBakW && pResW &&
          pTrustA && pTrustW && pUpdA && pUpdW && pMofA && pMofW)) {
        FreeLibrary(h);
        return;
    }

    /* Invalid / NULL parameters */
    CHECKR(pLoadW(NULL, TRUE), ERROR_INVALID_PARAMETER);
    CHECKR(pLoadA("", TRUE), ERROR_INVALID_PARAMETER);
    CHECKR(pUnloadW(NULL, TRUE), ERROR_INVALID_PARAMETER);
    CHECKR(pInstW(NULL, NULL, 0), ERROR_INVALID_PARAMETER);
    CHECKR(pBakW(NULL, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(pResW(NULL, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(pTrustW(NULL, NULL), ERROR_INVALID_PARAMETER);
    CHECKR(pUpdW(NULL, NULL, NULL, 0), ERROR_INVALID_PARAMETER);
    CHECKR(pMofW(NULL, NULL, 0), ERROR_INVALID_PARAMETER);

    /* Write symbol header + INI counter file */
    char sym_p[MAX_PATH], ini_p[MAX_PATH], bak_p[MAX_PATH], ctr_p[MAX_PATH], hlp_p[MAX_PATH], mof_p[MAX_PATH];
    path(sym_p, "lp_syms.h");
    path(ini_p, "lp_counters.ini");
    path(bak_p, "lp_backup.dat");
    path(ctr_p, "lp_perfc.dat");
    path(hlp_p, "lp_perfh.dat");
    path(mof_p, "lp_test.mof");

    put_text(sym_p, "#define TT_OBJ 0\r\n#define TT_OPS 2\r\n");
    put_text(ini_p,
        "[info]\r\n"
        "drivername=TitaniaPerfSvc420\r\n"
        "symbolfile=lp_syms.h\r\n"
        "[languages]\r\n"
        "009=English\r\n"
        "[text]\r\n"
        "TT_OBJ_009_NAME=Titania Test Object\r\n"
        "TT_OBJ_009_HELP=Help for Titania Test Object\r\n"
        "TT_OPS_009_NAME=Titania Ops/sec\r\n"
        "TT_OPS_009_HELP=Operations per second\r\n");
    put_text(ctr_p, "2\r\nSystem\r\n4\r\nMemory\r\n");
    put_text(hlp_p, "3\r\nSystem help\r\n5\r\nMemory help\r\n");
    put_text(mof_p, "class TitaniaPerf420 {};\r\n");

    /* Load via LoadPerfCounterTextStringsA with lodctr argv[0] prefix */
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "lodctr \"%s\"", ini_p);
    CHECKR(pLoadA(cmd, TRUE), ERROR_SUCCESS);

    /* Reloading same service must return ERROR_ALREADY_EXISTS */
    CHECKR(pLoadA(cmd, TRUE), ERROR_ALREADY_EXISTS);

    /* Verify service Performance keys were written */
    HKEY hk = NULL;
    DWORD first_c = 0, last_c = 0, sz = sizeof(DWORD);
    CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\TitaniaPerfSvc420\\Performance",
                         0, KEY_READ | KEY_WOW64_64KEY, &hk), ERROR_SUCCESS);
    if (hk) {
        sz = sizeof(DWORD);
        CHECKR(RegQueryValueExA(hk, "First Counter", NULL, NULL, (BYTE *)&first_c, &sz), ERROR_SUCCESS);
        sz = sizeof(DWORD);
        CHECKR(RegQueryValueExA(hk, "Last Counter", NULL, NULL, (BYTE *)&last_c, &sz), ERROR_SUCCESS);
        CHECK(first_c > 0 && last_c == first_c + 2);
        RegCloseKey(hk);
    }

    /* Verify Perflib\009 Counter REG_MULTI_SZ contains our counter text */
    CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Perflib\\009",
                         0, KEY_READ | KEY_WOW64_64KEY, &hk), ERROR_SUCCESS);
    if (hk) {
        DWORD msz = 0;
        CHECKR(RegQueryValueExA(hk, "Counter", NULL, NULL, NULL, &msz), ERROR_SUCCESS);
        CHECK(msz > 16);
        char *mbuf = (char *)calloc(1, msz + 4);
        CHECKR(RegQueryValueExA(hk, "Counter", NULL, NULL, (BYTE *)mbuf, &msz), ERROR_SUCCESS);
        int found = 0;
        for (const char *p = mbuf; *p; p += strlen(p) + 1) {
            if (!strcmp(p, "Titania Ops/sec")) { found = 1; break; }
        }
        CHECK(found == 1);
        free(mbuf);
        RegCloseKey(hk);
    }

    /* Backup Perflib registry atomically */
    WCHAR bak_w[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, bak_p, -1, bak_w, MAX_PATH);
    CHECKR(pBakW(bak_w, L"Topic 420 backup"), ERROR_SUCCESS);
    CHECK(exists(bak_p));

    /* SetServiceAsTrusted + LoadMofFromInstalledService */
    CHECKR(pTrustA(NULL, "TitaniaPerfSvc420"), ERROR_SUCCESS);
    CHECKR(pTrustW(NULL, L"NonExistentSvc420"), ERROR_FILE_NOT_FOUND);
    CHECKR(pMofA("TitaniaPerfSvc420", mof_p, 0), ERROR_SUCCESS);
    CHECKR(pMofA("TitaniaPerfSvc420", "C:\\no_such_file_420.mof", 0), ERROR_FILE_NOT_FOUND);

    /* Unload counters */
    CHECKR(pUnloadA("unlodctr TitaniaPerfSvc420", TRUE), ERROR_SUCCESS);
    CHECKR(pUnloadW(L"unlodctr TitaniaPerfSvc420", TRUE), ERROR_FILE_NOT_FOUND);

    /* Restore Perflib from backup and verify counter string returns */
    CHECKR(pResW(bak_w, L"009"), ERROR_SUCCESS);
    CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Perflib\\009",
                         0, KEY_READ | KEY_WOW64_64KEY, &hk), ERROR_SUCCESS);
    if (hk) {
        DWORD msz = 0;
        CHECKR(RegQueryValueExA(hk, "Counter", NULL, NULL, NULL, &msz), ERROR_SUCCESS);
        char *mbuf = (char *)calloc(1, msz + 4);
        CHECKR(RegQueryValueExA(hk, "Counter", NULL, NULL, (BYTE *)mbuf, &msz), ERROR_SUCCESS);
        int found = 0;
        for (const char *p = mbuf; *p; p += strlen(p) + 1) {
            if (!strcmp(p, "Titania Test Object")) { found = 1; break; }
        }
        CHECK(found == 1);
        free(mbuf);
        RegCloseKey(hk);
    }

    /* Corrupt backup file -> ERROR_BAD_FORMAT */
    char bad_bak[MAX_PATH];
    path(bad_bak, "lp_bad.dat");
    put_text(bad_bak, "NOT_A_VALID_BACKUP");
    WCHAR bad_bak_w[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, bad_bak, -1, bad_bak_w, MAX_PATH);
    CHECKR(pResW(bad_bak_w, NULL), ERROR_BAD_FORMAT);

    /* InstallPerfDllA dry parse (LOADPERF_FLAGS_CREATE_MOF_ONLY=4) + real install + /Q switch + unload */
    CHECKR(pInstA(NULL, ini_p, 4), ERROR_SUCCESS);
    char qcmd[MAX_PATH + 32];
    snprintf(qcmd, sizeof qcmd, "lodctr /Q \"%s\"", ini_p);
    CHECKR(pLoadA(qcmd, TRUE), ERROR_SUCCESS);
    CHECKR(pUnloadW(L"unlodctr TitaniaPerfSvc420", TRUE), ERROR_SUCCESS);

    /* Round 2 regression (H2/M1): reject symbolfile path traversal and registry-key injection */
    {
        char trav_ini[MAX_PATH], bad_drv_ini[MAX_PATH], bad_lang_ini[MAX_PATH];
        path(trav_ini, "lp_trav.ini");
        path(bad_drv_ini, "lp_baddrv.ini");
        path(bad_lang_ini, "lp_badlang.ini");
        put_text(trav_ini,
            "[info]\r\ndrivername=TravSvc420\r\nsymbolfile=..\\..\\..\\..\\etc\\passwd\r\n"
            "[languages]\r\n009=English\r\n[text]\r\nOBJ_009_NAME=X\r\n");
        put_text(bad_drv_ini,
            "[info]\r\ndrivername=Bad\\InjectedKey\r\n[languages]\r\n009=English\r\n[text]\r\nOBJ_009_NAME=X\r\n");
        put_text(bad_lang_ini,
            "[info]\r\ndrivername=GoodSvc420\r\n[languages]\r\n009\\Evil=Bad\r\n[text]\r\nOBJ_009_NAME=X\r\n");
        CHECKR(pInstA(NULL, trav_ini, 0), ERROR_BAD_FORMAT);
        CHECKR(pInstA(NULL, bad_drv_ini, 0), ERROR_BAD_FORMAT);
        CHECKR(pInstA(NULL, bad_lang_ini, 0), ERROR_BAD_FORMAT);
        CHECKR(pTrustW(NULL, L"Bad\\Svc"), ERROR_INVALID_PARAMETER);
        CHECKR(pUnloadW(L"unlodctr Bad\\Svc", TRUE), ERROR_INVALID_PARAMETER);
    }

    /* UpdatePerfNameFilesA: both files, optional NULL hlp_path (M1), and missing file */
    char lang_buf[16] = "009";
    CHECKR(pUpdA(ctr_p, hlp_p, lang_buf, 0), ERROR_SUCCESS);
    CHECKR(pUpdA(ctr_p, NULL, lang_buf, 0), ERROR_SUCCESS);
    CHECKR(pUpdA("C:\\missing_ctr_420.dat", hlp_p, lang_buf, 0), ERROR_FILE_NOT_FOUND);

    /* lodctr made the service's key; it must not outlive the test (bug: "presentation leak", which reads Services
     * for runtime names, failed on it when it ran after this test on the same prefix) */
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\TitaniaPerfSvc420");
    CHECKR(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\TitaniaPerfSvc420", 0, KEY_READ, &hk), ERROR_FILE_NOT_FOUND);
    FreeLibrary(h);
}

static void test_newdev(void)
{
    HMODULE h = LoadLibraryA("newdev.dll");
    CHECK(h != NULL);
    if (!h) return;

    typedef BOOL (WINAPI *di_inst_drv_a_t)(HWND, LPCSTR, DWORD, PBOOL);
    typedef BOOL (WINAPI *di_inst_drv_w_t)(HWND, LPCWSTR, DWORD, PBOOL);
    typedef BOOL (WINAPI *upd_pnp_a_t)(HWND, LPCSTR, LPCSTR, DWORD, PBOOL);
    typedef BOOL (WINAPI *upd_pnp_w_t)(HWND, LPCWSTR, LPCWSTR, DWORD, PBOOL);
    typedef BOOL (WINAPI *inst_new_t)(HWND, const GUID *, PDWORD);
    typedef BOOL (WINAPI *inst_sel_t)(HWND, HANDLE, LPCWSTR, BOOL, PDWORD);
    typedef BOOL (WINAPI *di_inst_dev_t)(HWND, HANDLE, void *, void *, DWORD, PBOOL);
    typedef BOOL (WINAPI *di_rb_t)(HANDLE, void *, HWND, DWORD, PBOOL);
    typedef BOOL (WINAPI *di_show_t)(HWND, HANDLE, void *, DWORD, PBOOL);
    typedef BOOL (WINAPI *di_uninst_dev_t)(HWND, HANDLE, void *, DWORD, PBOOL);

    di_inst_drv_a_t pDiInstA   = (di_inst_drv_a_t)GetProcAddress(h, "DiInstallDriverA");
    di_inst_drv_w_t pDiInstW   = (di_inst_drv_w_t)GetProcAddress(h, "DiInstallDriverW");
    di_inst_drv_a_t pDiUninstA = (di_inst_drv_a_t)GetProcAddress(h, "DiUninstallDriverA");
    di_inst_drv_w_t pDiUninstW = (di_inst_drv_w_t)GetProcAddress(h, "DiUninstallDriverW");
    upd_pnp_a_t     pUpdPnpA   = (upd_pnp_a_t)GetProcAddress(h, "UpdateDriverForPlugAndPlayDevicesA");
    upd_pnp_w_t     pUpdPnpW   = (upd_pnp_w_t)GetProcAddress(h, "UpdateDriverForPlugAndPlayDevicesW");
    inst_new_t      pInstNew   = (inst_new_t)GetProcAddress(h, "InstallNewDevice");
    inst_sel_t      pInstSel   = (inst_sel_t)GetProcAddress(h, "InstallSelectedDriver");
    di_inst_dev_t   pDiInstDev = (di_inst_dev_t)GetProcAddress(h, "DiInstallDevice");
    di_rb_t         pDiRb      = (di_rb_t)GetProcAddress(h, "DiRollbackDriver");
    di_show_t       pDiShow    = (di_show_t)GetProcAddress(h, "DiShowUpdateDevice");
    di_uninst_dev_t pDiUnDev   = (di_uninst_dev_t)GetProcAddress(h, "DiUninstallDevice");

    CHECK(pDiInstA && pDiInstW && pDiUninstA && pDiUninstW && pUpdPnpA && pUpdPnpW &&
          pInstNew && pInstSel && pDiInstDev && pDiRb && pDiShow && pDiUnDev);
    if (!(pDiInstA && pDiInstW && pDiUninstA && pDiUninstW && pUpdPnpA && pUpdPnpW &&
          pInstNew && pInstSel && pDiInstDev && pDiRb && pDiShow && pDiUnDev)) {
        FreeLibrary(h);
        return;
    }

    char inf_p[MAX_PATH];
    path(inf_p, "nd_test.inf");
    put_text(inf_p,
        "[Version]\r\n"
        "Signature=\"$Windows NT$\"\r\n"
        "Class=System\r\n"
        "ClassGuid={4D36E97D-E325-11CE-BFC1-08002BE10318}\r\n"
        "Provider=%Mfg%\r\n"
        "[Strings]\r\n"
        "Mfg=\"Titania\"\r\n");
    WCHAR inf_w[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, inf_p, -1, inf_w, MAX_PATH);

    BOOL reboot = TRUE;
    /* Empty path -> ERROR_INVALID_PARAMETER; optional NULL path searches driver store -> ERROR_NO_SUCH_DEVINST (L2) */
    CHECK(!pDiInstA(NULL, "", 0, &reboot));
    CHECKR(GetLastError(), ERROR_INVALID_PARAMETER);
    CHECK(reboot == FALSE);
    reboot = TRUE;
    CHECK(!pDiInstA(NULL, NULL, 0, &reboot));
    CHECKR(GetLastError(), 0xE000020Bu /* ERROR_NO_SUCH_DEVINST */);
    CHECK(reboot == FALSE);

    CHECK(!pDiInstW(NULL, L"C:\\does_not_exist_420.inf", 0, &reboot));
    CHECKR(GetLastError(), ERROR_FILE_NOT_FOUND);

    CHECK(!pDiInstW(NULL, inf_w, 0x8000u, &reboot));
    CHECKR(GetLastError(), ERROR_INVALID_FLAGS);

    reboot = TRUE;
    CHECK(!pDiInstW(NULL, inf_w, 0x02 /* DIIRFLAG_FORCE_INF */, &reboot));
    CHECKR(GetLastError(), 0xE000020Bu /* ERROR_NO_SUCH_DEVINST */);
    CHECK(reboot == FALSE);

    CHECK(!pDiUninstA(NULL, inf_p, 0, &reboot));
    CHECKR(GetLastError(), 0xE000020Bu);

    /* Win11 26100 (sweep104 fuzz.s104_p3_shell_msi.000 x86): WOW64 fails immediately with ERROR_IN_WOW64 (0xE0000235) */
    CHECK(!pUpdPnpA(NULL, "PCI\\VEN_1234&DEV_5678", inf_p, 0x04 /* INSTALLFLAG_NONINTERACTIVE */, &reboot));
#ifdef _WIN64
    CHECKR(GetLastError(), 0xE000020Bu);
#else
    CHECKR(GetLastError(), 0xE0000235u);
#endif
    CHECK(!pUpdPnpW(NULL, NULL, inf_w, 0, &reboot));
#ifdef _WIN64
    CHECKR(GetLastError(), ERROR_INVALID_PARAMETER);
#else
    CHECKR(GetLastError(), 0xE0000235u);
#endif

    /* SP_DEVINFO_DATA (32 bytes on x64, 28 bytes on i386) */
    struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } devinfo;
    memset(&devinfo, 0, sizeof devinfo);
    devinfo.cbSize = sizeof devinfo;

    DWORD dw_reboot = 99;
    CHECK(!pInstNew(NULL, NULL, &dw_reboot));
    CHECKR(GetLastError(), 0xE000020Bu);
    CHECK(dw_reboot == 0);

    CHECK(!pInstSel(NULL, INVALID_HANDLE_VALUE, NULL, FALSE, &dw_reboot));
    CHECKR(GetLastError(), ERROR_INVALID_HANDLE);
    CHECK(!pInstSel(NULL, (HANDLE)0x1234, NULL, FALSE, &dw_reboot));
    CHECKR(GetLastError(), 0xE000020Bu);

    /* Bad cbSize vs valid cbSize */
    devinfo.cbSize = 4;
    CHECK(!pDiInstDev(NULL, (HANDLE)0x1234, &devinfo, NULL, 0, &reboot));
    CHECKR(GetLastError(), ERROR_INVALID_USER_BUFFER);

    devinfo.cbSize = sizeof devinfo;
    CHECK(!pDiInstDev(NULL, (HANDLE)0x1234, &devinfo, NULL, 1 /* DIIDFLAG_SHOWSEARCHUI */, &reboot));
    CHECKR(GetLastError(), 0xE000020Bu);
    /* DIIDFLAG_INSTALLCOPYINFDRIVERS (0x8) accepted (L1) */
    CHECK(!pDiInstDev(NULL, (HANDLE)0x1234, &devinfo, NULL, 8, &reboot));
    CHECKR(GetLastError(), 0xE000020Bu);

    CHECK(!pDiRb((HANDLE)0x1234, &devinfo, NULL, 1 /* ROLLBACK_FLAG_NO_UI */, &reboot));
    CHECKR(GetLastError(), ERROR_NO_MORE_ITEMS);

    CHECK(!pDiShow(NULL, (HANDLE)0x1234, &devinfo, 0, &reboot));
    CHECKR(GetLastError(), 0xE000020Bu);

    CHECK(!pDiUnDev(NULL, (HANDLE)0x1234, &devinfo, 0, &reboot));
    CHECKR(GetLastError(), 0xE000020Bu);

    FreeLibrary(h);
}

static void test_msi_p2_3_apis(const char *pkg)
{
    HMODULE hmsi = GetModuleHandleA("msi.dll");
    if (!hmsi) hmsi = LoadLibraryA("msi.dll");
    CHECK(hmsi != NULL);
    if (!hmsi) return;

    /* 1. IDT Export / Import round-trip (strings with tab/CRLF, NULLs, ints, binary stream) */
    char db1_p[MAX_PATH], db2_p[MAX_PATH], idt_dir[MAX_PATH], bin_src[MAX_PATH];
    path(db1_p, "idt_src.msi");
    path(db2_p, "idt_dst.msi");
    path(idt_dir, "idt_out");
    path(bin_src, "idt_blob.bin");
    CreateDirectoryA(idt_dir, NULL);
    put_text(bin_src, "BIN\x01\x02PAYLOAD!");

    MSIHANDLE db1 = 0, db2 = 0;
    CHECKR(MsiOpenDatabaseA(db1_p, MSIDBOPEN_CREATE, &db1), 0);
    CHECKR(sql(db1, "CREATE TABLE `Items` (`Id` CHAR(64) NOT NULL, `Note` CHAR(255), `Count` LONG PRIMARY KEY `Id`)"), 0);
    CHECKR(sql(db1, "INSERT INTO `Items` (`Id`, `Note`, `Count`) VALUES ('a', 'plain', 42)"), 0);
    {
        MSIHANDLE v = 0, rec = MsiCreateRecord(3);
        MsiRecordSetStringA(rec, 1, "b");
        MsiRecordSetStringA(rec, 2, "tab\there\r\nline2");
        /* field 3 stays NULL */
        CHECKR(MsiDatabaseOpenViewA(db1, "INSERT INTO `Items` (`Id`, `Note`, `Count`) VALUES (?, ?, ?)", &v), 0);
        CHECKR(MsiViewExecute(v, rec), 0);
        MsiViewClose(v); MsiCloseHandle(v); MsiCloseHandle(rec);
    }
    CHECKR(sql(db1, "CREATE TABLE `BinTab` (`Name` CHAR(64) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)"), 0);
    {
        MSIHANDLE v = 0, rec = MsiCreateRecord(2);
        MsiRecordSetStringA(rec, 1, "k1");
        CHECKR(MsiRecordSetStreamA(rec, 2, bin_src), 0);
        CHECKR(MsiDatabaseOpenViewA(db1, "INSERT INTO `BinTab` (`Name`, `Data`) VALUES (?, ?)", &v), 0);
        CHECKR(MsiViewExecute(v, rec), 0);
        MsiViewClose(v); MsiCloseHandle(v); MsiCloseHandle(rec);
    }
    CHECKR(MsiDatabaseCommit(db1), 0);

    WCHAR idt_dir_w[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, idt_dir, -1, idt_dir_w, MAX_PATH);
    CHECKR(MsiDatabaseExportW(db1, L"Items", idt_dir_w, L"Items.idt"), 0);
    CHECKR(MsiDatabaseExportA(db1, "BinTab", idt_dir, "BinTab.idt"), 0);

    CHECKR(MsiOpenDatabaseA(db2_p, MSIDBOPEN_CREATE, &db2), 0);
    CHECKR(MsiDatabaseImportW(db2, idt_dir_w, L"Items.idt"), 0);
    CHECKR(MsiDatabaseImportA(db2, idt_dir, "BinTab.idt"), 0);
    {
        MSIHANDLE v = 0, r = 0;
        char sbuf[128]; DWORD sl = sizeof sbuf;
        CHECKR(MsiDatabaseOpenViewA(db2, "SELECT `Note`, `Count` FROM `Items` WHERE `Id` = 'b'", &v), 0);
        CHECKR(MsiViewExecute(v, 0), 0);
        CHECKR(MsiViewFetch(v, &r), 0);
        CHECKR(MsiRecordGetStringA(r, 1, sbuf, &sl), 0);
        CHECK(!strcmp(sbuf, "tab\there\r\nline2"));
        CHECK(MsiRecordIsNull(r, 2));
        MsiCloseHandle(r); MsiViewClose(v); MsiCloseHandle(v);

        /* Verify binary stream round-tripped */
        CHECKR(MsiDatabaseOpenViewA(db2, "SELECT `Data` FROM `BinTab` WHERE `Name` = 'k1'", &v), 0);
        CHECKR(MsiViewExecute(v, 0), 0);
        CHECKR(MsiViewFetch(v, &r), 0);
        char bbuf[32] = {}; DWORD bl = sizeof bbuf;
        CHECKR(MsiRecordReadStream(r, 1, bbuf, &bl), 0);
        CHECK(bl == 13 && !memcmp(bbuf, "BIN\x01\x02PAYLOAD!", 13));
        MsiCloseHandle(r); MsiViewClose(v); MsiCloseHandle(v);
    }

    /* Round 2 regression (H1): s0/S0 LONGCHAR (Property.Value) IDT export+import round-trip */
    {
        CHECKR(sql(db1, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)"), 0);
        CHECKR(sql(db1, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Greeting', 'Hello from LONGCHAR s0')"), 0);
        CHECKR(sql(db1, "CREATE TABLE `Notes` (`Id` CHAR(32) NOT NULL, `Body` LONGCHAR PRIMARY KEY `Id`)"), 0);
        CHECKR(sql(db1, "INSERT INTO `Notes` (`Id`, `Body`) VALUES ('n1', 'Nullable LONGCHAR S0')"), 0);
        CHECKR(MsiDatabaseExportW(db1, L"Property", idt_dir_w, L"Property.idt"), 0);
        CHECKR(MsiDatabaseExportW(db1, L"Notes", idt_dir_w, L"Notes.idt"), 0);
        CHECKR(MsiDatabaseImportW(db2, idt_dir_w, L"Property.idt"), 0);
        CHECKR(MsiDatabaseImportW(db2, idt_dir_w, L"Notes.idt"), 0);
        char out[128] = {};
        CHECK(fetch_all(db2, "SELECT `Value` FROM `Property` WHERE `Property` = 'Greeting'", out, sizeof out) == 1);
        CHECK(strstr(out, "Hello from LONGCHAR s0") != NULL);
        CHECK(fetch_all(db2, "SELECT `Body` FROM `Notes` WHERE `Id` = 'n1'", out, sizeof out) == 1);
        CHECK(strstr(out, "Nullable LONGCHAR S0") != NULL);
    }

    /* Round 2 regression (C1/L4): IDT path-traversal, virtual-table, duplicate-col & duplicate-PK rejection */
    {
        CHECKR(MsiDatabaseExportW(db1, L"Items", idt_dir_w, L"..\\escape.idt"), ERROR_FUNCTION_FAILED);
        CHECKR(MsiDatabaseImportW(db2, idt_dir_w, L"..\\escape.idt"), ERROR_FUNCTION_FAILED);

        char bad_idt[MAX_PATH];
        snprintf(bad_idt, sizeof bad_idt, "%s\\bad_tname.idt", idt_dir);
        put_text(bad_idt, "K\ts32\r\n..\\Evil\tK\r\na\r\n");
        CHECKR(MsiDatabaseImportA(db2, idt_dir, "bad_tname.idt"), ERROR_FUNCTION_FAILED);

        snprintf(bad_idt, sizeof bad_idt, "%s\\bad_virt.idt", idt_dir);
        put_text(bad_idt, "Name\r\ns64\r\n_Tables\tName\r\nFoo\r\n");
        CHECKR(MsiDatabaseImportA(db2, idt_dir, "bad_virt.idt"), ERROR_FUNCTION_FAILED);

        snprintf(bad_idt, sizeof bad_idt, "%s\\bad_bin.idt", idt_dir);
        put_text(bad_idt, "Name\tData\r\ns64\tv0\r\nBinEvil\tName\r\nk1\t..\\..\\..\\..\\etc\\passwd\r\n");
        CHECKR(MsiDatabaseImportA(db2, idt_dir, "bad_bin.idt"), ERROR_FUNCTION_FAILED);

        snprintf(bad_idt, sizeof bad_idt, "%s\\dup_col.idt", idt_dir);
        put_text(bad_idt, "K\tK\r\ns32\ts32\r\nDupCol\tK\r\na\tb\r\n");
        CHECKR(MsiDatabaseImportA(db2, idt_dir, "dup_col.idt"), ERROR_FUNCTION_FAILED);

        snprintf(bad_idt, sizeof bad_idt, "%s\\dup_pk.idt", idt_dir);
        put_text(bad_idt, "K\tV\r\ns32\ts32\r\nDupPk\tK\r\na\t1\r\na\t2\r\n");
        CHECKR(MsiDatabaseImportA(db2, idt_dir, "dup_pk.idt"), ERROR_FUNCTION_FAILED);
    }

    /* 2. MsiDatabaseMergeW (clean merge + conflict table) */
    char db_m_p[MAX_PATH];
    path(db_m_p, "merge_src.msi");
    MSIHANDLE dbm = 0;
    CHECKR(MsiOpenDatabaseA(db_m_p, MSIDBOPEN_CREATE, &dbm), 0);
    CHECKR(sql(dbm, "CREATE TABLE `Extra` (`K` CHAR(32) NOT NULL, `V` CHAR(64) PRIMARY KEY `K`)"), 0);
    CHECKR(sql(dbm, "INSERT INTO `Extra` (`K`, `V`) VALUES ('x', 'y')"), 0);
    CHECKR(MsiDatabaseMergeW(db2, dbm, L"_MergeErrors"), 0);
    {
        char out[64];
        CHECK(fetch_all(db2, "SELECT `V` FROM `Extra` WHERE `K` = 'x'", out, sizeof out) == 1);
        CHECK(strstr(out, "y") != NULL);
    }
    /* Introduce a conflicting row in Items */
    CHECKR(sql(dbm, "CREATE TABLE `Items` (`Id` CHAR(64) NOT NULL, `Note` CHAR(255), `Count` LONG PRIMARY KEY `Id`)"), 0);
    CHECKR(sql(dbm, "INSERT INTO `Items` (`Id`, `Note`, `Count`) VALUES ('a', 'CONFLICT', 99)"), 0);
    CHECKR(MsiDatabaseMergeW(db2, dbm, L"_MergeErrors"), ERROR_FUNCTION_FAILED);
    {
        MSIHANDLE v = 0, r = 0;
        CHECKR(MsiDatabaseOpenViewA(db2, "SELECT `Table`, `NumRowMergeConflicts` FROM `_MergeErrors`", &v), 0);
        CHECKR(MsiViewExecute(v, 0), 0);
        CHECKR(MsiViewFetch(v, &r), 0);
        char tbuf[64]; DWORD tl = sizeof tbuf;
        CHECKR(MsiRecordGetStringA(r, 1, tbuf, &tl), 0);
        CHECK(!strcmp(tbuf, "Items"));
        CHECK(MsiRecordGetInteger(r, 2) == 1);
        MsiCloseHandle(r); MsiViewClose(v); MsiCloseHandle(v);
    }
    MsiCloseHandle(dbm);

    /* 3. MsiDatabaseGenerateTransformW + MsiCreateTransformSummaryInfoW + ApplyTransform */
    char base_p[MAX_PATH], mod_p[MAX_PATH], mst_p[MAX_PATH];
    path(base_p, "xf_base.msi");
    path(mod_p, "xf_mod.msi");
    path(mst_p, "xf_diff.mst");
    MSIHANDLE hbase = 0, hmod = 0;
    CHECKR(MsiOpenDatabaseA(base_p, MSIDBOPEN_CREATE, &hbase), 0);
    CHECKR(sql(hbase, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)"), 0);
    CHECKR(sql(hbase, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-2222-3333-4444-555555555555}')"), 0);
    CHECKR(sql(hbase, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')"), 0);
    CHECKR(sql(hbase, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Keep', 'old')"), 0);
    CHECKR(sql(hbase, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('DropMe', 'bye')"), 0);
    CHECKR(MsiDatabaseCommit(hbase), 0);

    /* Identical DB -> ERROR_NO_DATA (232) */
    CHECKR(MsiDatabaseGenerateTransformA(hbase, hbase, NULL, 0, 0), ERROR_NO_DATA);

    CHECKR(MsiOpenDatabaseA(mod_p, MSIDBOPEN_CREATE, &hmod), 0);
    CHECKR(sql(hmod, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)"), 0);
    CHECKR(sql(hmod, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-2222-3333-4444-555555555555}')"), 0);
    CHECKR(sql(hmod, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.1')"), 0);
    CHECKR(sql(hmod, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Keep', 'new')"), 0);
    CHECKR(sql(hmod, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('Added', 'hello')"), 0);
    CHECKR(MsiDatabaseCommit(hmod), 0);

    WCHAR mst_w[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, mst_p, -1, mst_w, MAX_PATH);
    CHECKR(MsiDatabaseGenerateTransformW(hmod, hbase, mst_w, 0, 0), 0);
    CHECKR(MsiCreateTransformSummaryInfoW(hmod, hbase, mst_w, 0, 2 /* MSITRANSFORM_VALIDATE_PRODUCT */), 0);
    CHECKR(MsiDatabaseApplyTransformW(hbase, mst_w, 0), 0);
    {
        char out[128];
        CHECK(fetch_all(hbase, "SELECT `Value` FROM `Property` WHERE `Property` = 'Keep'", out, sizeof out) == 1);
        CHECK(strstr(out, "new") != NULL);
        CHECK(fetch_all(hbase, "SELECT `Value` FROM `Property` WHERE `Property` = 'Added'", out, sizeof out) == 1);
        CHECK(strstr(out, "hello") != NULL);
        CHECK(fetch_all(hbase, "SELECT `Value` FROM `Property` WHERE `Property` = 'DropMe'", out, sizeof out) == 0);
    }
    MsiCloseHandle(hbase);
    MsiCloseHandle(hmod);

    /* 4. MsiEnableUIPreview + MsiPreviewDialogW/A + MsiPreviewBillboardW/A */
    CHECKR(sql(db1, "CREATE TABLE `Dialog` (`Dialog` CHAR(72) NOT NULL PRIMARY KEY `Dialog`)"), 0);
    CHECKR(sql(db1, "INSERT INTO `Dialog` (`Dialog`) VALUES ('WelcomeDlg')"), 0);
    CHECKR(sql(db1, "CREATE TABLE `Billboard` (`Billboard` CHAR(72) NOT NULL PRIMARY KEY `Billboard`)"), 0);
    CHECKR(sql(db1, "INSERT INTO `Billboard` (`Billboard`) VALUES ('PromoBB')"), 0);
    {
        MSIHANDLE hp = 0;
        CHECKR(MsiEnableUIPreview(db1, &hp), 0);
        CHECK(hp != 0);
        CHECKR(MsiPreviewDialogW(hp, L"MissingDlg"), ERROR_FUNCTION_FAILED);
        CHECKR(MsiPreviewDialogW(hp, L"WelcomeDlg"), 0);
        CHECKR(MsiPreviewBillboardW(hp, L"CtrlBB", L"PromoBB"), 0);
        CHECKR(MsiPreviewBillboardA(hp, "CtrlBB", NULL), 0);
        CHECKR(MsiPreviewDialogA(hp, NULL), 0);
        CHECKR(MsiCloseHandle(hp), 0);
    }
    MsiCloseHandle(db1);
    MsiCloseHandle(db2);

    /* 5. MsiGetShortcutTargetW/A with real Darwin .lnk blocks */
    {
        GUID gp = { 0x12345678, 0x9ABC, 0x4DEF, { 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };
        GUID gc = { 0xAABBCCDD, 0x1122, 0x4334, { 0x95, 0x56, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC } };
        char b85p[21], b85c[21], desc1[128], desc2[128];
        encode_base85_guid_str(&gp, b85p);
        encode_base85_guid_str(&gc, b85c);
        snprintf(desc1, sizeof desc1, "%sMainFeature>%s", b85p, b85c);
        snprintf(desc2, sizeof desc2, "%sAltFeat<", b85p);

        char lnk1[MAX_PATH], lnk2[MAX_PATH], lnk3[MAX_PATH];
        path(lnk1, "darwin1.lnk");
        path(lnk2, "darwin2.lnk");
        path(lnk3, "plain.lnk");
        write_darwin_lnk(lnk1, desc1);
        write_darwin_lnk(lnk2, desc2);
        write_darwin_lnk(lnk3, NULL);

        WCHAR lnk1_w[MAX_PATH], p_w[39] = {}, f_w[39] = {}, c_w[39] = {};
        MultiByteToWideChar(CP_ACP, 0, lnk1, -1, lnk1_w, MAX_PATH);
        CHECKR(MsiGetShortcutTargetW(lnk1_w, p_w, f_w, c_w), 0);
        CHECK(!wcscmp(p_w, L"{12345678-9ABC-4DEF-8011-223344556677}"));
        CHECK(!wcscmp(f_w, L"MainFeature"));
        CHECK(!wcscmp(c_w, L"{AABBCCDD-1122-4334-9556-778899AABBCC}"));

        char p_a[39] = {}, f_a[39] = {}, c_a[39] = {};
        CHECKR(MsiGetShortcutTargetA(lnk2, p_a, f_a, c_a), 0);
        CHECK(!strcmp(p_a, "{12345678-9ABC-4DEF-8011-223344556677}"));
        CHECK(!strcmp(f_a, "AltFeat"));
        CHECK(c_a[0] == '\0');

        CHECKR(MsiGetShortcutTargetA(lnk3, p_a, f_a, c_a), ERROR_FUNCTION_FAILED);
    }

    /* 6. MsiBeginTransactionW/A, MsiJoinTransaction, MsiEndTransaction */
    {
        typedef UINT (WINAPI *beg_w_t)(LPCWSTR, DWORD, MSIHANDLE *, HANDLE *);
        typedef UINT (WINAPI *join_t)(MSIHANDLE, DWORD, HANDLE *);
        typedef UINT (WINAPI *end_t)(DWORD);
        beg_w_t pBegW = (beg_w_t)GetProcAddress(hmsi, "MsiBeginTransactionW");
        join_t  pJoin = (join_t)GetProcAddress(hmsi, "MsiJoinTransaction");
        end_t   pEnd  = (end_t)GetProcAddress(hmsi, "MsiEndTransaction");
        CHECK(pBegW && pJoin && pEnd);
        if (pBegW && pJoin && pEnd) {
            MSIHANDLE htx = 0, htx2 = 0;
            HANDLE ev1 = NULL, ev2 = NULL;
            CHECKR(pBegW(L"Tx420", 0, &htx, &ev1), 0);
            CHECK(htx != 0 && ev1 != NULL);
            CHECK(WaitForSingleObject(ev1, 0) == WAIT_TIMEOUT);
            /* Concurrent transaction fails with ERROR_INSTALL_ALREADY_RUNNING (1618) */
            CHECKR(pBegW(L"TxDup", 0, &htx2, &ev2), ERROR_INSTALL_ALREADY_RUNNING);
            /* Join signals old event and returns new event */
            CHECKR(pJoin(htx, 0, &ev2), 0);
            CHECK(ev2 != NULL);
            CHECK(WaitForSingleObject(ev1, 0) == WAIT_OBJECT_0);
            CHECKR(pEnd(1 /* MSITRANSACTIONSTATE_COMMIT */), 0);
            CHECKR(pEnd(1), ERROR_INVALID_HANDLE_STATE);
            CloseHandle(ev1);
            CloseHandle(ev2);
            MsiCloseHandle(htx);

            /* Round 2 regression (H4): closing caller's owner event before MsiJoinTransaction stays safe */
            htx = 0; ev1 = NULL; ev2 = NULL;
            CHECKR(pBegW(L"Tx420Closed", 0, &htx, &ev1), 0);
            CHECK(htx != 0 && ev1 != NULL);
            CloseHandle(ev1);
            CHECKR(pJoin(htx, 0, &ev2), 0);
            CHECK(ev2 != NULL);
            CHECKR(pEnd(1), 0);
            CloseHandle(ev2);
            MsiCloseHandle(htx);
        }
    }

    /* 7. MsiGetFileSignatureInformationW/A (H3: MSI_INVALID_HASH_IS_FATAL & failure *pp_cert == NULL) */
    {
        typedef HRESULT (WINAPI *sig_w_t)(LPCWSTR, DWORD, const void **, LPBYTE, LPDWORD);
        typedef HRESULT (WINAPI *sig_a_t)(LPCSTR, DWORD, const void **, LPBYTE, LPDWORD);
        sig_w_t pSigW = (sig_w_t)GetProcAddress(hmsi, "MsiGetFileSignatureInformationW");
        sig_a_t pSigA = (sig_a_t)GetProcAddress(hmsi, "MsiGetFileSignatureInformationA");
        CHECK(pSigW && pSigA);
        if (pSigW && pSigA) {
            const void *cert = (const void *)1;
            CHECK(pSigW(NULL, 0, &cert, NULL, NULL) == (HRESULT)0x80070057u);
            CHECK(pSigW(L"C:\\no_such_signed_420.msi", 0, &cert, NULL, NULL) == (HRESULT)0x80092003u);
            CHECK(cert == NULL);
            cert = (const void *)1;
            HRESULT hr = pSigA(pkg, 0, &cert, NULL, NULL);
            CHECK(hr == (HRESULT)0x800B0100u /* TRUST_E_NOSIGNATURE */);
            CHECK(cert == NULL);
            cert = (const void *)1;
            hr = pSigA(pkg, 1 /* MSI_INVALID_HASH_IS_FATAL */, &cert, NULL, NULL);
            CHECK(hr == (HRESULT)0x800B0100u);
            CHECK(cert == NULL);
            CHECK(pSigA(pkg, 2 /* invalid flag */, &cert, NULL, NULL) == (HRESULT)0x80070057u);
        }
    }

    /* 8. Package & Product A/W parity, Ex enumerations, feature info/usage/valid-states, advertise */
    {
        MSIHANDLE hpkg = 0;
        CHECKR(MsiOpenPackageA(pkg, &hpkg), 0);
        char pval[128] = {}; DWORD plen = sizeof pval;
        CHECKR(MsiGetProductPropertyA(hpkg, "ProductCode", pval, &plen), 0);
        CHECK(!strcmp(pval, PRODUCT));

        DWORD fattrs = 0, fstates = 0;
        char ftitle[64] = {}, fhelp[64] = {};
        DWORD ftl = sizeof ftitle, fhl = sizeof fhelp;
        CHECKR(MsiGetFeatureInfoA(hpkg, "Main", &fattrs, ftitle, &ftl, fhelp, &fhl), 0);
        CHECKR(MsiGetFeatureValidStatesA(hpkg, "Main", &fstates), 0);
        CHECK((fstates & (1u << INSTALLSTATE_LOCAL)) != 0);

        int fcost = -1;
        CHECKR(MsiGetFeatureCostA(hpkg, "Main", MSICOSTTREE_SELFONLY, INSTALLSTATE_LOCAL, &fcost), 0);
        CHECK(fcost >= 0);

        char drv[16] = {}; DWORD drvl = sizeof drv; int c1 = -1, c2 = -1;
        CHECKR(MsiDoActionA(hpkg, "CostInitialize"), 0);
        CHECKR(MsiDoActionA(hpkg, "CostFinalize"), 0);
        CHECKR(MsiDoActionA(hpkg, "InstallValidate"), 0);
        CHECKR(MsiEnumComponentCostsA(hpkg, NULL, 0, INSTALLSTATE_LOCAL, drv, &drvl, &c1, &c2), 0);
        CHECK(!strcmp(drv, "C:"));
        MsiCloseHandle(hpkg);

        /* Install product so registration/enum/usage/user-info APIs see live product
         * (Win11 uppercases command-line properties, so ProductID must be in the Property table) */
        char pkg_uid[MAX_PATH];
        path(pkg_uid, "test_uid.msi");
        CHECK(CopyFileA(pkg, pkg_uid, FALSE));
        {
            MSIHANDLE udb = 0;
            CHECKR(MsiOpenDatabaseA(pkg_uid, MSIDBOPEN_TRANSACT, &udb), 0);
            CHECKR(sql(udb, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductID', '12345')"), 0);
            CHECKR(MsiDatabaseCommit(udb), 0);
            MsiCloseHandle(udb);
        }
        MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
        CHECKR(MsiInstallProductA(pkg_uid, "USERNAME=Alice COMPANYNAME=TitaniaCorp"), 0);
        DeleteFileA(pkg_uid);

        char cbuf[39] = {};
        int found_comp = 0;
        for (DWORD i = 0; MsiEnumComponentsA(i, cbuf) == ERROR_SUCCESS; i++) {
            if (!strcmp(cbuf, COMP_MAIN)) { found_comp = 1; break; }
        }
        CHECK(found_comp == 1);

        typedef UINT (WINAPI *enum_comp_ex_a_t)(LPCSTR, DWORD, DWORD, LPSTR, MSIINSTALLCONTEXT *, LPSTR, LPDWORD);
        typedef UINT (WINAPI *enum_cli_ex_a_t)(LPCSTR, LPCSTR, DWORD, DWORD, LPSTR, MSIINSTALLCONTEXT *, LPSTR, LPDWORD);
        typedef INSTALLSTATE (WINAPI *get_cpath_ex_a_t)(LPCSTR, LPCSTR, LPCSTR, MSIINSTALLCONTEXT, LPSTR, LPDWORD);
        enum_comp_ex_a_t pEnumCompExA = (enum_comp_ex_a_t)GetProcAddress(hmsi, "MsiEnumComponentsExA");
        enum_cli_ex_a_t  pEnumCliExA  = (enum_cli_ex_a_t)GetProcAddress(hmsi, "MsiEnumClientsExA");
        get_cpath_ex_a_t pGetCPathExA = (get_cpath_ex_a_t)GetProcAddress(hmsi, "MsiGetComponentPathExA");
        CHECK(pEnumCompExA && pEnumCliExA && pGetCPathExA);

        int found_ex = 0;
        if (pEnumCompExA) {
            for (DWORD i = 0;; i++) {
                MSIINSTALLCONTEXT ctx = 0;
                char sidb[128] = {}; DWORD sidl = sizeof sidb;
                UINT r = pEnumCompExA(NULL, MSIINSTALLCONTEXT_ALL, i, cbuf, &ctx, sidb, &sidl);
                if (r == ERROR_NO_MORE_ITEMS) break;
                CHECKR(r, 0);
                if (!strcmp(cbuf, COMP_MAIN)) { found_ex = 1; break; }
            }
        }
        CHECK(found_ex == 1);

        char clbuf[39] = {};
        CHECKR(MsiEnumClientsA(COMP_MAIN, 0, clbuf), 0);
        CHECK(!strcmp(clbuf, PRODUCT));

        MSIINSTALLCONTEXT cctx = 0;
        if (pEnumCliExA) {
            CHECKR(pEnumCliExA(COMP_MAIN, NULL, MSIINSTALLCONTEXT_ALL, 0, clbuf, &cctx, NULL, NULL), 0);
            CHECK(!strcmp(clbuf, PRODUCT));
        }

        char featbuf[39] = {}, parbuf[39] = {};
        CHECKR(MsiEnumFeaturesA(PRODUCT, 0, featbuf, parbuf), 0);
        CHECK(featbuf[0] != '\0');

        char cpath[MAX_PATH] = {}; DWORD cplen = sizeof cpath;
        if (pGetCPathExA) {
            CHECK(pGetCPathExA(PRODUCT, COMP_MAIN, NULL, MSIINSTALLCONTEXT_ALL, cpath, &cplen) == INSTALLSTATE_LOCAL);
            CHECK(cpath[0] != '\0');
            /* Round 2 (M2): buf != NULL && len == NULL -> INSTALLSTATE_INVALIDARG */
            CHECK(pGetCPathExA(PRODUCT, COMP_MAIN, NULL, MSIINSTALLCONTEXT_ALL, cpath, NULL) == INSTALLSTATE_INVALIDARG);
        }
        if (pEnumCompExA) {
            char sid_only[32] = {};
            CHECKR(pEnumCompExA(NULL, MSIINSTALLCONTEXT_ALL, 0, cbuf, NULL, sid_only, NULL), ERROR_INVALID_PARAMETER);
        }
        if (pEnumCliExA) {
            char sid_only[32] = {};
            CHECKR(pEnumCliExA(COMP_MAIN, NULL, MSIINSTALLCONTEXT_ALL, 0, clbuf, NULL, sid_only, NULL), ERROR_INVALID_PARAMETER);
        }

        /* Feature usage tracking via MsiUseFeature + MsiGetFeatureUsage */
        CHECK(MsiUseFeatureA(PRODUCT, "Main") == INSTALLSTATE_LOCAL);
        DWORD ucnt = 0; WORD udate = 0;
        CHECKR(MsiGetFeatureUsageA(PRODUCT, "Main", &ucnt, &udate), 0);
        CHECK(ucnt >= 1 && udate != 0);

        BOOL elev = FALSE;
        CHECKR(MsiIsProductElevatedA(PRODUCT, &elev), 0);

        char ubuf[64] = {}, obuf[64] = {}, sbuf2[64] = {};
        DWORD ul = sizeof ubuf, ol = sizeof obuf, sl2 = sizeof sbuf2;
        CHECK(MsiGetUserInfoA(PRODUCT, ubuf, &ul, obuf, &ol, sbuf2, &sl2) == USERINFOSTATE_PRESENT);
        CHECK(!strcmp(ubuf, "Alice") && !strcmp(obuf, "TitaniaCorp"));
        CHECK(MsiGetUserInfoA(NULL, ubuf, &ul, NULL, NULL, NULL, NULL) == USERINFOSTATE_INVALIDARG);
        /* Windows short-circuits MsiGetUserInfoA on first MOREDATA buffer, leaving later len untouched */
        {
            char tiny1[2] = {}, tiny2[2] = {};
            DWORD l1 = sizeof tiny1, l2 = sizeof tiny2;
            CHECK(MsiGetUserInfoA(PRODUCT, tiny1, &l1, tiny2, &l2, NULL, NULL) == USERINFOSTATE_MOREDATA);
            CHECK(l1 == strlen("Alice") && l2 == sizeof tiny2);
        }
        CHECKR(MsiCollectUserInfoA(PRODUCT), 0);

        /* Provisioning / qualifiers / patch file list negative/positive checks */
        DWORD qlen = 64; char qbuf[64] = {};
        CHECKR(MsiEnumComponentQualifiersA(COMP_MAIN, 0, qbuf, &qlen, NULL, NULL), ERROR_UNKNOWN_COMPONENT);
        CHECKR(MsiInstallMissingComponentA(PRODUCT, COMP_MAIN, INSTALLSTATE_LOCAL), 0);
        char apath[MAX_PATH] = {}; DWORD aplen = sizeof apath;
        CHECKR(MsiProvideAssemblyA("NoSuchAsm,Version=1.0.0.0", NULL, 0, 0, apath, &aplen), ERROR_INDEX_ABSENT);
        typedef UINT (WINAPI *get_pfl_a_t)(LPCSTR, LPCSTR, LPDWORD, MSIHANDLE **);
        get_pfl_a_t pGetPflA = (get_pfl_a_t)GetProcAddress(hmsi, "MsiGetPatchFileListA");
        CHECK(pGetPflA != NULL);
        DWORD nfiles = 0; MSIHANDLE *frecs = NULL;
        if (pGetPflA) CHECKR(pGetPflA(PRODUCT, "C:\\no_such_patch_420.msp", &nfiles, &frecs), ERROR_PATCH_PACKAGE_OPEN_FAILED);

        /* Uninstall product, then test MsiAdvertiseProductEx / MsiAdvertiseScript */
        CHECKR(MsiConfigureProductA(PRODUCT, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
        CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);

        char adv_scr[MAX_PATH];
        path(adv_scr, "adv420.aas");
        CHECKR(MsiAdvertiseProductExA(pkg, adv_scr, NULL, 1033, 0, 0), 0);
        CHECK(exists(adv_scr));
        CHECKR(MsiAdvertiseScriptA(adv_scr, 0, NULL, FALSE), 0);
        CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_ADVERTISED);
        CHECKR(MsiAdvertiseScriptA(adv_scr, 0, NULL, TRUE), 0);
        CHECK(MsiQueryProductStateA(PRODUCT) == INSTALLSTATE_UNKNOWN);
    }
}

/* (Registry rows also write: a NUL does not lead to the value of another key)
 * a RemoveRegistry row with Name "-", and a Registry row with Name "-" on removal, whose key formats to the key above, to one beside
 * it or to nothing delete nothing, and the user's own hive is not emptied (bug: Key `[NOPROP]` emptied HKEY_CURRENT_USER and the installation succeeded) */
static BOOL whole(HKEY root, const char *key)
{
    char b[16]; DWORD n = sizeof b, m = sizeof b;   /* (in both views) */
    return !RegGetValueA(root, key, "V", RRF_RT_REG_SZ | 0x00010000, NULL, b, &n) && !strcmp(b, "whole") && !RegGetValueA(root, key, "V", RRF_RT_REG_SZ | 0x00020000, NULL, b, &m) && !strcmp(b, "whole");
}
static int test_key_names(void)
{
    enum { VALUE = 2 };   /* (gone: only V of the key, the key and its subkey stay) */
    static const struct { int root; const char *key, *name; BOOL gone; } in[] = {
        { 1, "[NOPROP]", "-" }, { 2, "[NOPROP]", "-" }, { 1, "Software\\[NOPROP]", "-" }, { 2, "Software\\[NOPROP]", "-" }, { 1, "Software\\TitaniaGone[~]zz", "-", TRUE }, { 1, "Software\\[~]zz", "-" }, { 1, "[~]zz", "-" },
        { 1, "Software\\TitaniaOther[NOPROP]", "-" }, { 1, "Software\\TitaniaOther\\[NOPROP]", "-" }, { 1, "Software\\[NOPROP]\\TitaniaOther", "-" }, { 1, "Software\\[NOPROP]\\", "-" }, { 1, "\\", "-" },
        { 3, "[UserSID]", "-" }, { 1, "Software\\TitaniaOther[[GOOD]]", "-" }, { 1, "Software\\[NOPROP]TitaniaOther", "-" }, { 1, "Software\\TitaniaOther[NOPROP]\\sub", "-" },
        { 1, "Software\\TitaniaGone[~]zz", "V", VALUE }, { 1, "Software\\TitaniaOther", "V[~]zz" },
        { 1, "Software\\Titania[GOOD]", "-", TRUE }, { 1, "Software\\TitaniaGone\\", "-", TRUE }, { 1, "Software\\[GOOD2]\\sub", "-", TRUE },
        { 1, "Software\\[GOOD2]\\", "-", TRUE }, { 1, "Software\\TitaniaGone{\\[NOPROP]}", "-", TRUE },
        { 1, "[ENDS]", "-", TRUE }, { 1, "[ENDS]\\sub", "-", TRUE }, { 1, "Software[SLASH]", "-" }, { 1, "Software\\{[NOPROP]}", "-" },
        { 1, "Software[\\\\]TitaniaGone", "-", TRUE }, { 1, "Software\\TitaniaGone[\\\\]", "-", TRUE }, { 1, "Software[SLASH]TitaniaGone", "-", TRUE }, { 1, "Software\\[OTH[NOPROP]]", "-" },
        /* a key that comes to nothing, to the user's hive or to Software itself, however it is written */
        { 1, "Software\\[\\\\]", "-" }, { 1, "Software[\\\\]", "-" }, { 1, "Software\\{[\\\\]}", "-" }, { 1, "Software{\\[NOPROP]}", "-" }, { 1, "Software", "-" }, { 1, "SOFTWARE\\", "-" }, { 1, "\\Software", "-" },
        { 1, "Software\\[SLASH]", "-" }, { 1, "[SLASH]Software", "-" }, { 1, "[SOFT]", "-" }, { 1, "[\\S]oftware", "-" }, { 1, "{\\[NOPROP]}Software", "-" }, { 1, "Software{{x}}", "-" }, { 1, "Software[~]\\zz", "-" },
        { 1, "[\\\\]", "-" }, { 1, "[SLASH]", "-" }, { 1, "{[NOPROP]}", "-" }, { 1, "{}", "-" }, { 1, "{{x}}", "-" }, { 1, "[NOPROP]", "*" }, { 1, "Software[\\\\]", "*" }, { 2, "Software[\\\\]", "-" }, { 2, "Software", "-" },
        { 3, "[UserSID]\\", "-" }, { 3, "[UserSID]\\Software", "-" }, { 3, "[UserSID]\\Software[\\\\]", "-" }, { 3, "[UserSID][~]zz", "-" }, { 3, "[UserSID]\\[NOPROP]", "-" },
        /* every other complete name, to the NUL if there is one */
        { 1, "Software\\[GOOD2][SLASH]", "-", TRUE }, { 1, "Software\\TitaniaGone[SLASH]", "-", TRUE }, { 1, "Software\\TitaniaGone\\[~]zz", "-", TRUE }, { 1, "SOFTWARE\\titaniagone", "-", TRUE }, { 1, "Software\\{[GOOD2]}", "-", TRUE },
        { 1, "Software\\{{x}}TitaniaGone", "-", TRUE }, { 1, "[\\S]oftware\\TitaniaGone", "-", TRUE }, { 1, "[SOFT]TitaniaGone", "-", TRUE }, { 3, "[UserSID]\\Software\\TitaniaGone", "-", TRUE },
        { 1, "Software\\TitaniaGone\\", "V", VALUE }, { 1, "Software\\TitaniaGone[SLASH]", "V", VALUE } };
    char pkg[MAX_PATH]; need_own_prefix();
    GetTempPathA(MAX_PATH - 16, testdir); path(pkg, "names.msi"); MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    for (int c = 0; c < (int)(sizeof in / sizeof *in); c++) for (int removal = 0; removal < 2; removal++) {
        MSIHANDLE db, si; HKEY k;
        for (int i = 0; i < 8; i++) {
            char sub[60]; snprintf(sub, sizeof sub, "Software\\Titania%s\\sub", i & 1 ? "Gone" : "Other");
            for (int up = 0; up < 2; up++) { CHECK(!RegCreateKeyExA(i & 2 ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS | (i & 4 ? KEY_WOW64_64KEY : KEY_WOW64_32KEY), NULL, &k, NULL) && !RegSetValueExA(k, "V", 0, REG_SZ, (const BYTE *)"whole", 6)); RegCloseKey(k); *strrchr(sub, '\\') = 0; }
        }
        DeleteFileA(pkg); CHECKR(MsiOpenDatabaseA(pkg, MSIDBOPEN_CREATE, &db), 0); create_schema(db);
        static const char *const props[] = { "'ProductCode', '" PRODUCT "'", "'ProductName', 'Titania names'", "'ProductVersion', '1.0.0'", "'Manufacturer', 'Titania'", "'ProductLanguage', '1033'", "'GOOD', 'Gone'", "'GOOD2', 'TitaniaGone'", "'ENDS', 'Software\\TitaniaGone\\'", "'SLASH', '\\'", "'OTH', 'TitaniaOther'", "'SOFT', 'Software\\'" };
        for (int i = 0; i < (int)(sizeof props / sizeof *props); i++) sqlf(db, "INSERT INTO `Property` (`Property`, `Value`) VALUES (%s)", props[i]);
        sql(db, "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
        sql(db, "INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('C', '" COMP_MAIN "', 'TARGETDIR', 0)");
        sql(db, "INSERT INTO `Feature` (`Feature`, `Display`, `Level`, `Attributes`) VALUES ('F', 1, 1, 0)");
        sql(db, "INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F', 'C')");
        sql(db, "CREATE TABLE `RemoveRegistry` (`RemoveRegistry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `RemoveRegistry`)");
        sqlf(db, "INSERT INTO `%s` (`%s`, `Root`, `Key`, `Name`, `Component_`) VALUES ('r', %d, '%s', '%s', 'C')", removal ? "Registry" : "RemoveRegistry", removal ? "Registry" : "RemoveRegistry", in[c].root, in[c].key, in[c].name);
        for (int i = 0; sequence[i][0]; i++) if (strstr("CostInitialize FileCost CostFinalize InstallValidate InstallInitialize ProcessComponents RemoveRegistryValues WriteRegistryValues RegisterProduct PublishFeatures PublishProduct InstallFinalize", sequence[i][0]))
            sqlf(db, "INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('%s', %s)", sequence[i][0], sequence[i][2]);
        CHECKR(MsiGetSummaryInformationA(db, NULL, 5, &si), 0); MsiSummaryInfoSetPropertyA(si, 7, VT_LPSTR, 0, NULL, "Intel;1033"); MsiSummaryInfoSetPropertyA(si, 9, VT_LPSTR, 0, NULL, "{8E5B0C4A-1F2D-4E3B-9A7C-1D2E3F40BBBB}");
        MsiSummaryInfoSetPropertyA(si, 14, VT_I4, 200, NULL, NULL); MsiSummaryInfoSetPropertyA(si, 15, VT_I4, 2, NULL, NULL); MsiSummaryInfoPersist(si); MsiCloseHandle(si); CHECKR(MsiDatabaseCommit(db), 0); MsiCloseHandle(db);
        CHECKR(MsiInstallProductA(pkg, NULL), 0);
        if (in[c].gone == VALUE) CHECK(!whole(HKEY_CURRENT_USER, "Software\\TitaniaGone"));   /* deleted already, or written */
        CHECKR(MsiInstallProductA(pkg, "REMOVE=ALL"), 0);
        const BOOL user = whole(HKEY_CURRENT_USER, "Software\\TitaniaOther") && whole(HKEY_CURRENT_USER, "Software\\TitaniaOther\\sub"), machine = whole(HKEY_LOCAL_MACHINE, "Software\\TitaniaOther") && whole(HKEY_LOCAL_MACHINE, "Software\\TitaniaOther\\sub") && whole(HKEY_LOCAL_MACHINE, "Software\\TitaniaGone") && whole(HKEY_LOCAL_MACHINE, "Software\\TitaniaGone\\sub"),
            there = whole(HKEY_CURRENT_USER, "Software\\TitaniaGone\\sub"), above = whole(HKEY_CURRENT_USER, "Software\\TitaniaGone");
        const char *last = strrchr(in[c].key, '\\');   /* a key that ends in \sub: the key above it stays */
        if (!user || !machine || there == (in[c].gone == TRUE) || above == (in[c].gone && !(last && !strcmp(last, "\\sub")))) { printf("FAIL %s, root %d, Key %s, Name %s: HKCU %s, HKLM %s, TitaniaGone %s, its sub %s\n", removal ? "Registry" : "RemoveRegistry", in[c].root, in[c].key, in[c].name, user ? "whole" : "LOST", machine ? "whole" : "LOST", above ? "there" : "gone", there ? "there" : "gone"); fails++; }
    }
    DeleteFileA(pkg);
    if (!fails) puts("MSI NAMES OK");
    return fails != 0;
}

int main(int argc, char **argv)
{
    GetModuleFileNameA(NULL, selfexe, MAX_PATH);
    strcpy(dir, selfexe);
    *strrchr(dir, '\\') = 0;
    if (argc > 1 && !strcmp(argv[1], "names")) return test_key_names();
    if (argc > 1 && !strcmp(argv[1], "cafail")) return 1;   /* test_rollback's failing deferred action */
    if (argc > 1 && !strcmp(argv[1], "casleep")) { Sleep(30000); return 0; }   /* the long-lived child of CaSpawnCrash */
    if (argc > 3 && !strcmp(argv[1], "rmchild")) {
        HANDLE hf = CreateFileA(argv[2], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf == INVALID_HANDLE_VALUE) return 2;
        DWORD w = 0;
        WriteFile(hf, "rmlock", 6, &w, NULL);
        FILE *rf = fopen(argv[3], "wb");
        if (rf) { fputs("ready", rf); fclose(rf); }
        Sleep(15000);
        CloseHandle(hf);
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "camarker")) {
        FILE *f = fopen(argv[2], "wb");
        if (!f) return 1;
        fputs("marker", f);
        fclose(f);
        char elev[MAX_PATH + 8];   /* PATH.elev: whether the action ran elevated */
        snprintf(elev, sizeof elev, "%s.elev", argv[2]);
        if ((f = fopen(elev, "wb"))) { fputs(IsUserAnAdmin() ? "elevated" : "filtered", f); fclose(f); }
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "sandbox")) return test_sandbox();
    if (argc > 3 && !strcmp(argv[1], "sandboxed")) return sandbox_program(atoi(argv[2]), argv[3]);
    if (argc > 1 && !strcmp(argv[1], "msiexecuac")) {   /* run with TITANIA_UAC=1 (tests/run_tests.sh) */
        char pkg[MAX_PATH];
        GetTempPathA(MAX_PATH, testdir);
        strcat(testdir, "msitest");
        CreateDirectoryA(testdir, NULL);
        copy_fixture("msi_store.cab");
        char pkg2[MAX_PATH];
        path(pkg, "app.msi");
        path(pkg2, "app2.msi");
        write_package(pkg, 0);
        write_package(pkg2, 1);
        test_msiexec_elevated(pkg);
        test_inproc_per_user(pkg);
        test_rollback_contexts(pkg, pkg2);
        printf(fails ? "MSI MSIEXEC UAC FAILED (%d)\n" : "MSI MSIEXEC UAC OK\n", fails);
        return fails != 0;
    }
    GetTempPathA(MAX_PATH, testdir);
    strcat(testdir, "msitest");
    CreateDirectoryA(testdir, NULL);
    if (argc > 2 && !strcmp(argv[1], "write")) {
        MsiCloseHandle(write_query_db(argv[2]));
        return fails;
    }
    if (argc > 2 && !strcmp(argv[1], "wixl")) {
        /* a package from another writer: query it, install it, remove it */
        MSIHANDLE db;
        char out[2048], code[64];
        DWORD n = sizeof code;
        CHECKR(MsiOpenDatabaseA(argv[2], MSIDBOPEN_READONLY, &db), 0);
        CHECK(fetch_all(db, "SELECT `File`, `FileName` FROM `File`", out, sizeof out) > 0);
        CHECK(fetch_all(db, "SELECT `Value` FROM `Property` WHERE `Property` = 'ProductCode'", out, sizeof out) == 1);
        snprintf(code, sizeof code, "%.38s", out);
        MsiCloseHandle(db);
        MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
        CHECKR(MsiInstallProductA(argv[2], NULL), 0);
        CHECK(MsiQueryProductStateA(code) == INSTALLSTATE_DEFAULT);
        CHECK(exists("C:\\Program Files\\TitaniaWixl\\hello.txt") || exists("C:\\Program Files (x86)\\TitaniaWixl\\hello.txt"));
        char buf[64];
        CHECK(reg_str(HKEY_CURRENT_USER, "Software\\TitaniaWixl", "Greeting", buf, sizeof buf) || reg_str32(HKEY_LOCAL_MACHINE, "Software\\TitaniaWixl", "Greeting", buf, sizeof buf) ||
              reg_str64(HKEY_LOCAL_MACHINE, "Software\\TitaniaWixl", "Greeting", buf, sizeof buf));
        CHECKR(MsiConfigureProductA(code, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT), 0);
        CHECK(MsiQueryProductStateA(code) == INSTALLSTATE_UNKNOWN);
        CHECK(!exists("C:\\Program Files\\TitaniaWixl\\hello.txt") && !exists("C:\\Program Files (x86)\\TitaniaWixl\\hello.txt"));
        printf(fails ? "MSI WIXL FAILED (%d)\n" : "MSI WIXL OK\n", fails);
        return fails != 0;
    }
    if (argc > 4 && !strcmp(argv[1], "services")) {
        test_msi_services(argv[2], argv[3], argv[4]);
        printf(fails ? "MSI SERVICES FAILED (%d)\n" : "MSI SERVICES OK\n", fails);
        return fails != 0;
    }
    if (argc > 2 && !strcmp(argv[1], "caserver")) {
        test_caserver(argv[2]);
        printf(fails ? "MSI CASERVER FAILED (%d)\n" : "MSI CASERVER OK\n", fails);
        return fails != 0;
    }
    char pkg[MAX_PATH], pkg2[MAX_PATH];
    test_records();
    test_database();
    test_compound_file();
    copy_fixture("msi_store.cab");
    path(pkg, "app.msi");
    path(pkg2, "app2.msi");
    write_package(pkg, 0);
    write_package(pkg2, 1);
    test_package(pkg);
    test_drlocator();
    test_drlocator_depth();
    test_install(pkg, pkg2);
    test_cached_packages(pkg);
    test_upgrade_missing_package(pkg, pkg2);
    test_rollback(pkg, pkg2);
    test_nested_sequence(pkg);
    test_ui_install_rollback(pkg);
    test_disable_rollback(pkg);
    test_suspend(pkg);
    test_disk_prompt(pkg);
    test_sources(pkg);
    test_wow64_install(pkg);
    test_files();
    test_shared_cab();
    test_net_assemblies();
    test_fdi();
    test_fci();
    test_rstrtmgr();
    test_assemblies();
    test_env_and_traversal();
    test_pk_index_and_wildcard();
    test_package_log_live(pkg);
    test_update_duplicate_key();
    test_parser_and_cab_safety();
    test_deep_nesting(pkg);
    test_sql_pk_and_join_fastpaths();
    test_virtual_table_safety();
    test_loadperf();
    test_newdev();
    test_msi_p2_3_apis(pkg);
    CHECKR(MsiCloseAllHandles(), 0);
    printf(fails ? "MSI FAILED (%d)\n" : "MSI OK\n", fails);
    return fails != 0;
}
