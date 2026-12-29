/* shlwapi Path*, Str*, SH*, color and stream functions; user32 wsprintf. Expected values follow
 * Microsoft's documentation examples and Wine's shlwapi tests. */
#define COBJMACROS
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <windows.h>
#include <shlwapi.h>
#include <ocidl.h>
#include <docobj.h>
#include <olectl.h>
#include <shlobj.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define WEQ(a, b) (!wcscmp((a), (b)))
/* a check that needs a fix from another topic: reported, not counted as a failure */
#define TODO(c, why) do { if (!(c)) printf("TODO line %d (%s): %s\n", __LINE__, why, #c); } while (0)

/* SHReg*US*: one handle for a path below HKCU and HKLM (all missing before: imports returned 0) */
static void test_us_keys(void)
{
    const WCHAR *path = L"Software\\TitaniaUS";
    HUSKEY h = NULL, h2 = NULL; DWORD v, n, t; WCHAR name[64]; char an[64];
    RegDeleteTreeW(HKEY_CURRENT_USER, path); RegDeleteKeyW(HKEY_CURRENT_USER, path);
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, path); RegDeleteKeyW(HKEY_LOCAL_MACHINE, path);
    CHECK(SHRegOpenUSKeyW(path, KEY_READ, NULL, &h, FALSE) == ERROR_FILE_NOT_FOUND && h == NULL);
    /* create below HKCU only; write to HKCU and HKLM */
    CHECK(SHRegCreateUSKeyW(path, KEY_ALL_ACCESS, NULL, &h, SHREGSET_FORCE_HKCU) == ERROR_SUCCESS && h);
    CHECK(SHRegCreateUSKeyW(path, KEY_ALL_ACCESS, NULL, NULL, SHREGSET_FORCE_HKCU) == ERROR_INVALID_PARAMETER);
    v = 1; CHECK(SHRegWriteUSValueW(h, L"Both", REG_DWORD, &v, 4, SHREGSET_FORCE_HKCU) == 0);
    v = 2; CHECK(SHRegWriteUSValueW(h, L"Both", REG_DWORD, &v, 4, SHREGSET_FORCE_HKLM) == 0);   /* creates the HKLM key */
    v = 3; CHECK(SHRegWriteUSValueW(h, L"MachineOnly", REG_DWORD, &v, 4, SHREGSET_FORCE_HKLM) == 0);
    v = 9; CHECK(SHRegWriteUSValueW(h, L"Both", REG_DWORD, &v, 4, SHREGSET_HKCU) == 0);   /* not forced: kept */
    CHECK(SHRegWriteUSValueW(h, L"Both", REG_DWORD, &v, 4, 0) == 0);   /* no flag: nothing written (Windows 11, shlwapi:35) */
    CHECK(SHRegCloseUSKey(h) == 0);
    CHECK(SHRegCloseUSKey(NULL) == ERROR_INVALID_PARAMETER);
    /* reads prefer HKCU unless told otherwise; then HKLM; then the default */
    CHECK(SHRegOpenUSKeyW(path, KEY_READ, NULL, &h, FALSE) == 0);
    n = 4; CHECK(SHRegQueryUSValueW(h, L"Both", &t, &v, &n, FALSE, NULL, 0) == 0 && v == 1 && t == REG_DWORD);
    n = 4; CHECK(SHRegQueryUSValueW(h, L"Both", &t, &v, &n, TRUE, NULL, 0) == 0 && v == 2);
    n = 4; CHECK(SHRegQueryUSValueW(h, L"MachineOnly", &t, &v, &n, FALSE, NULL, 0) == 0 && v == 3);
    DWORD def = 77; n = 4;
    CHECK(SHRegQueryUSValueW(h, L"Missing", &t, &v, &n, FALSE, &def, 4) == 0 && v == 77);
    n = 4; CHECK(SHRegQueryUSValueW(h, L"Missing", &t, &v, &n, FALSE, NULL, 0) == ERROR_FILE_NOT_FOUND);
    n = 4; CHECK(SHRegGetUSValueA("Software\\TitaniaUS", "Both", &t, &v, &n, FALSE, NULL, 0) == 0 && v == 1);
    /* enumeration: the user's side by default, the union for SHREGENUM_BOTH */
    n = 64; CHECK(SHRegEnumUSValueW(h, 0, name, &n, &t, NULL, NULL, SHREGENUM_DEFAULT) == 0 && !wcscmp(name, L"Both"));
    n = 64; CHECK(SHRegEnumUSValueW(h, 1, name, &n, &t, NULL, NULL, SHREGENUM_HKCU) == ERROR_NO_MORE_ITEMS);
    n = 64; CHECK(SHRegEnumUSValueW(h, 1, name, &n, &t, NULL, NULL, SHREGENUM_HKLM) == 0 && !wcscmp(name, L"MachineOnly"));
    DWORD d = 0, dl = 4;
    n = 64; CHECK(SHRegEnumUSValueW(h, 1, name, &n, &t, &d, &dl, SHREGENUM_BOTH) == 0 && !wcscmp(name, L"MachineOnly") && d == 3);
    n = 64; CHECK(SHRegEnumUSValueW(h, 2, name, &n, &t, NULL, NULL, SHREGENUM_BOTH) == ERROR_NO_MORE_ITEMS);
    n = 64; CHECK(SHRegEnumUSValueA(h, 0, an, &n, &t, NULL, NULL, SHREGENUM_DEFAULT) == 0 && !strcmp(an, "Both") && n == 4);
    DWORD subs = 9, vals = 0, maxv = 0;
    CHECK(SHRegQueryInfoUSKeyW(h, &subs, NULL, &vals, &maxv, SHREGENUM_BOTH) == 0 && subs == 0 && vals == 2 && maxv == 11);
    CHECK(SHRegQueryInfoUSKeyW(h, &subs, NULL, &vals, NULL, SHREGENUM_HKCU) == 0 && vals == 1);
    SHRegCloseUSKey(h);
    /* subkeys, relative keys, deleting empty keys */
    CHECK(SHRegCreateUSKeyW(path, KEY_ALL_ACCESS, NULL, &h, SHREGSET_FORCE_HKCU | SHREGSET_FORCE_HKLM) == 0);
    CHECK(SHRegCreateUSKeyW(L"Child", KEY_ALL_ACCESS, h, &h2, SHREGSET_FORCE_HKLM) == 0);
    v = 5; CHECK(SHRegWriteUSValueW(h2, L"InChild", REG_DWORD, &v, 4, SHREGSET_FORCE_HKLM) == 0);
    SHRegCloseUSKey(h2);
    n = 64; CHECK(SHRegEnumUSKeyW(h, 0, name, &n, SHREGENUM_HKLM) == 0 && !wcscmp(name, L"Child"));
    n = 64; CHECK(SHRegEnumUSKeyW(h, 0, name, &n, SHREGENUM_BOTH) == 0 && !wcscmp(name, L"Child"));
    n = 64; CHECK(SHRegEnumUSKeyA(h, 0, an, &n, SHREGENUM_HKCU) == ERROR_NO_MORE_ITEMS);
    CHECK(SHRegDeleteEmptyUSKeyW(h, L"Child", SHREGDEL_HKLM) == ERROR_KEY_HAS_CHILDREN);
    CHECK(SHRegOpenUSKeyW(L"Child", KEY_ALL_ACCESS, h, &h2, FALSE) == 0);
    CHECK(SHRegDeleteUSValueW(h2, L"InChild", SHREGDEL_HKLM) == 0);
    CHECK(SHRegDeleteUSValueW(h2, L"InChild", SHREGDEL_HKLM) == ERROR_FILE_NOT_FOUND);
    SHRegCloseUSKey(h2);
    CHECK(SHRegDeleteEmptyUSKeyW(h, L"Child", SHREGDEL_HKLM) == 0);
    CHECK(SHRegDeleteUSValueW(h, L"Both", SHREGDEL_BOTH) == 0);
    n = 4; CHECK(SHRegQueryUSValueW(h, L"Both", &t, &v, &n, FALSE, NULL, 0) == ERROR_FILE_NOT_FOUND);
    SHRegCloseUSKey(h);
    /* SHRegSetUSValue / SHRegGetBoolUSValue */
    CHECK(SHRegSetUSValueA("Software\\TitaniaUS", "Flag", REG_SZ, "yes", 4, SHREGSET_FORCE_HKCU) == 0);
    CHECK(SHRegGetBoolUSValueW(path, L"Flag", FALSE, FALSE) == TRUE);
    CHECK(SHRegSetUSValueW(path, L"Flag", REG_SZ, L"false", 12, SHREGSET_FORCE_HKCU) == 0 && SHRegGetBoolUSValueA("Software\\TitaniaUS", "Flag", FALSE, TRUE) == FALSE);
    v = 7; SHRegSetUSValueW(path, L"Num", REG_DWORD, &v, 4, SHREGSET_FORCE_HKCU);
    CHECK(SHRegGetBoolUSValueW(path, L"Num", FALSE, FALSE) == TRUE && SHRegGetBoolUSValueW(path, L"Absent", FALSE, TRUE) == TRUE);
    /* SHRegGetPath / SHRegSetPath, SHRegGetIntW, SHRegGetValueA, SHRegDuplicateHKey */
    HKEY k; RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_ALL_ACCESS, &k);
    WCHAR p[MAX_PATH];
    CHECK(SHRegSetPathW(HKEY_CURRENT_USER, path, L"Dir", L"C:\\Titania", 0) == 0 && SHRegGetPathW(HKEY_CURRENT_USER, path, L"Dir", p, 0) == 0 && !wcscmp(p, L"C:\\Titania"));
    SetEnvironmentVariableW(L"TITANIA_SHREG", L"X");
    RegSetValueExW(k, L"ExpDir", 0, REG_EXPAND_SZ, (const BYTE *)L"%TITANIA_SHREG%\\y", sizeof L"%TITANIA_SHREG%\\y");
    CHECK(SHRegGetPathW(HKEY_CURRENT_USER, path, L"ExpDir", p, 0) == 0 && !wcscmp(p, L"X\\y"));
    CHECK(SHRegGetPathW(HKEY_CURRENT_USER, path, L"Nope", p, 0) == ERROR_FILE_NOT_FOUND);
    RegSetValueExW(k, L"IntStr", 0, REG_SZ, (const BYTE *)L"42", 6);
    int (WINAPI *pSHRegGetIntW)(HKEY, const WCHAR *, int) = (void *)GetProcAddress(GetModuleHandleA("shlwapi.dll"), (LPCSTR)280);
    CHECK(pSHRegGetIntW && pSHRegGetIntW(k, L"IntStr", 5) == 42 && pSHRegGetIntW(k, L"Nope", 5) == 5 && pSHRegGetIntW(k, L"Flag", 5) == 5);
    char ab[16]; DWORD al = sizeof ab;
    CHECK(SHRegGetValueA(HKEY_CURRENT_USER, "Software\\TitaniaUS", "Flag", SRRF_RT_REG_SZ, &t, ab, &al) == 0 && !strcmp(ab, "false"));
    HKEY dupk = SHRegDuplicateHKey(k);
    CHECK(dupk && dupk != k && RegQueryValueExW(dupk, L"IntStr", NULL, NULL, NULL, &n) == 0);
    RegCloseKey(dupk); RegCloseKey(k);
    /* SHRegGetCLSIDKey: Explorer\CLSID\{...} below HKCU or HKLM */
    static const GUID g = { 0x12345678, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    LONG (WINAPI *pGetClsidKeyW)(const GUID *, const WCHAR *, BOOL, BOOL, REGSAM, HKEY *) = (void *)GetProcAddress(GetModuleHandleA("shlwapi.dll"), (LPCSTR)344);
    CHECK(pGetClsidKeyW && pGetClsidKeyW(&g, L"Sub", TRUE, FALSE, KEY_READ, &k) == ERROR_FILE_NOT_FOUND);
    CHECK(pGetClsidKeyW && pGetClsidKeyW(&g, L"Sub", TRUE, TRUE, KEY_ALL_ACCESS, &k) == 0);
    RegCloseKey(k);
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CLSID\\{12345678-1234-5678-0102-030405060708}\\Sub", 0, KEY_READ, &k) == 0);
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CLSID\\{12345678-1234-5678-0102-030405060708}");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CLSID\\{12345678-1234-5678-0102-030405060708}");
    RegDeleteTreeW(HKEY_CURRENT_USER, path); RegDeleteKeyW(HKEY_CURRENT_USER, path);
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, path); RegDeleteKeyW(HKEY_LOCAL_MACHINE, path);
}

/* Path* A and W: pure string functions (success, failure, NULL and too-long misuse; the last error
 * stays untouched), then the file-system ones. Expected values: Microsoft's docs and Wine's tests. */
#define ORD(name, n, ...) __typeof__(__VA_ARGS__) name = (__typeof__(__VA_ARGS__))GetProcAddress(shl, (LPCSTR)(n)); CHECK(name != NULL); if (!name) return
#ifndef SHKEY_Root_HKCU
enum { SHKEY_Root_HKCU = 1, SHKEY_Root_HKLM = 2, SHKEY_Key_Explorer = 0 };
#endif
#ifndef URL_E_INVALID_SYNTAX
#define URL_E_INVALID_SYNTAX ((HRESULT)0x80041001)
#endif
#define AEQ(a, b) (!strcmp((a), (b)))
static void test_path_strings(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    BOOL (WINAPI *pValidA)(char, DWORD) = (void *)GetProcAddress(shl, (LPCSTR)455);
    BOOL (WINAPI *pValidW)(WCHAR, DWORD) = (void *)GetProcAddress(shl, (LPCSTR)456);
    char *(WINAPI *pSkipSlashes)(const char *) = (void *)GetProcAddress(shl, (LPCSTR)170);
    char a[MAX_PATH], longa[MAX_PATH * 2]; WCHAR w[MAX_PATH]; const char *pa;
    CHECK(pValidA && pValidW && pSkipSlashes);
    if (!pValidA || !pValidW || !pSkipSlashes) return;
    memset(longa, 'a', sizeof longa - 1); longa[sizeof longa - 1] = 0;

    /* PathFindFileName / PathFindExtension / PathFindNextComponent */
    CHECK(AEQ(PathFindFileNameA("c:\\dir\\file.txt"), "file.txt") && AEQ(PathFindFileNameA("c:\\dir\\"), "dir\\"));
    CHECK(AEQ(PathFindFileNameA("c:file"), "file") && AEQ(PathFindFileNameA("a/b"), "b") && PathFindFileNameA(NULL) == NULL);
    CHECK(WEQ(PathFindFileNameW(L"\\\\srv\\share"), L"share") && PathFindFileNameW(NULL) == NULL);
    pa = "c:\\a.b\\c d.e f"; CHECK(PathFindExtensionA(pa) == pa + strlen(pa));   /* a space ends the extension */
    CHECK(AEQ(PathFindExtensionA("x.tar.gz"), ".gz") && AEQ(PathFindExtensionA("dir.x\\file"), "") && PathFindExtensionA(NULL) == NULL);
    CHECK(WEQ(PathFindExtensionW(L"a.b/c"), L".b/c"));   /* only '\' separates */
    CHECK(AEQ(PathFindNextComponentA("c:\\a\\b"), "a\\b") && AEQ(PathFindNextComponentA("\\\\srv\\x"), "srv\\x"));
    pa = "last"; CHECK(PathFindNextComponentA(pa) == pa + 4 && PathFindNextComponentA("") == NULL && PathFindNextComponentW(NULL) == NULL);

    /* PathGetArgs / PathRemoveArgs */
    CHECK(AEQ(PathGetArgsA("\"c:\\a b\\x.exe\" -q -r"), "-q -r") && AEQ(PathGetArgsA("x.exe"), "") && PathGetArgsA(NULL) == NULL);
    strcpy(a, "x.exe -a b"); PathRemoveArgsA(a); CHECK(AEQ(a, "x.exe"));
    strcpy(a, "x.exe "); PathRemoveArgsA(a); CHECK(AEQ(a, "x.exe"));
    wcscpy(w, L"\"a b\" c"); PathRemoveArgsW(w); CHECK(WEQ(w, L"\"a b\""));
    PathRemoveArgsW(NULL);

    /* PathIsRoot / PathIsRelative / PathIsUNC* */
    CHECK(PathIsRootA("c:\\") && PathIsRootA("\\") && PathIsRootA("\\\\srv") && PathIsRootA("\\\\srv\\share"));
    CHECK(!PathIsRootA("c:") && !PathIsRootA("c:\\x") && !PathIsRootA("\\\\srv\\share\\") && !PathIsRootA("") && !PathIsRootW(NULL));
    CHECK(PathIsRelativeA("a\\b") && PathIsRelativeA("") && PathIsRelativeA(NULL) && !PathIsRelativeA("\\a") && !PathIsRelativeW(L"c:a"));
    CHECK(PathIsUNCA("\\\\srv") && !PathIsUNCA("\\\\?\\c:\\") && !PathIsUNCW(L"c:\\") && !PathIsUNCW(NULL));
    CHECK(PathIsUNCServerA("\\\\srv") && PathIsUNCServerA("\\\\") && !PathIsUNCServerA("\\\\srv\\") && !PathIsUNCServerW(L"c:\\") && !PathIsUNCServerW(NULL));
    CHECK(PathIsUNCServerShareA("\\\\srv\\sh") && !PathIsUNCServerShareA("\\\\srv") && !PathIsUNCServerShareA("\\\\srv\\sh\\x"));
    CHECK(PathIsUNCServerShareW(L"\\\\s\\") && !PathIsUNCServerShareW(NULL));

    /* PathRemoveFileSpec / PathStripToRoot / PathSkipRoot */
    strcpy(a, "c:\\dir\\"); CHECK(PathRemoveFileSpecA(a) && AEQ(a, "c:\\dir"));
    strcpy(a, "c:file"); CHECK(PathRemoveFileSpecA(a) && AEQ(a, "c:"));
    strcpy(a, "\\file"); CHECK(PathRemoveFileSpecA(a) && AEQ(a, "\\"));
    strcpy(a, "\\\\srv\\share"); CHECK(PathRemoveFileSpecA(a) && AEQ(a, "\\\\srv"));
    strcpy(a, "file"); CHECK(PathRemoveFileSpecA(a) && AEQ(a, ""));
    a[0] = 0; CHECK(!PathRemoveFileSpecA(a) && !PathRemoveFileSpecW(NULL));
    strcpy(a, "c:\\/\\/"); CHECK(PathStripToRootA(a) && AEQ(a, "c:\\"));
    strcpy(a, "rel\\dir"); CHECK(!PathStripToRootA(a) && AEQ(a, ""));
    wcscpy(w, L"\\\\srv\\sh\\a\\b"); CHECK(PathStripToRootW(w) && WEQ(w, L"\\\\srv\\sh") && !PathStripToRootW(NULL));
    pa = "c:\\dir"; CHECK(PathSkipRootA(pa) == pa + 3 && PathSkipRootA("dir") == NULL && PathSkipRootA("") == NULL);
    pa = "\\\\s\\sh\\x"; CHECK(PathSkipRootA(pa) == pa + 7 && PathSkipRootA("\\\\s") == NULL && PathSkipRootW(NULL) == NULL);
    pa = "\\\\s\\sh"; CHECK(PathSkipRootA(pa) == pa + 6);   /* the share alone: its end (Windows 11, shlwapi:170) */

    /* PathAddBackslash / PathRemoveBackslash */
    strcpy(a, "dir"); CHECK(PathAddBackslashA(a) == a + 4 && AEQ(a, "dir\\"));
    CHECK(PathAddBackslashA(a) == a + 4 && AEQ(a, "dir\\"));   /* already there */
    a[0] = 0; CHECK(PathAddBackslashA(a) == a && !a[0]);
    memset(a, 'x', MAX_PATH - 1); a[MAX_PATH - 1] = 0; CHECK(PathAddBackslashA(a) == NULL && strlen(a) == MAX_PATH - 1);
    CHECK(PathAddBackslashA(longa) == NULL && PathAddBackslashW(NULL) == NULL);
    strcpy(a, "c:\\dir\\"); CHECK(PathRemoveBackslashA(a) == a + 6 && AEQ(a, "c:\\dir"));
    strcpy(a, "c:\\"); CHECK(PathRemoveBackslashA(a) == a + 2 && AEQ(a, "c:\\"));   /* a root keeps it */
    a[0] = 0; CHECK(PathRemoveBackslashA(a) == a && PathRemoveBackslashW(NULL) == NULL);

    /* extensions */
    strcpy(a, "file"); CHECK(PathAddExtensionA(a, NULL) && AEQ(a, "file.exe"));
    CHECK(!PathAddExtensionA(a, ".txt") && AEQ(a, "file.exe"));      /* has one */
    strcpy(a, "file"); CHECK(PathAddExtensionA(a, "") && AEQ(a, "file")); /* Win11 26100 (sweep121_win26100_{x64,x86}.tsv): only NULL adds ".exe" */
    wcscpy(w, L"f"); CHECK(PathAddExtensionW(w, L".txt") && WEQ(w, L"f.txt") && !PathAddExtensionW(NULL, L".x"));
    memset(a, 'x', MAX_PATH - 3); a[MAX_PATH - 3] = 0; CHECK(!PathAddExtensionA(a, ".ab") && strlen(a) == MAX_PATH - 3);
    strcpy(a, "f.txt"); CHECK(PathRenameExtensionA(a, ".doc") && AEQ(a, "f.doc"));
    strcpy(a, "f"); CHECK(PathRenameExtensionA(a, ".doc") && AEQ(a, "f.doc") && !PathRenameExtensionA(a, NULL) && !PathRenameExtensionW(NULL, L".x"));
    memset(a, 'x', MAX_PATH - 3); a[MAX_PATH - 3] = 0; CHECK(!PathRenameExtensionA(a, ".ab"));
    strcpy(a, "a.b.c"); PathRemoveExtensionA(a); CHECK(AEQ(a, "a.b")); PathRemoveExtensionW(NULL);

    /* PathStripPath / quotes / blanks */
    strcpy(a, "c:\\dir\\f.txt"); PathStripPathA(a); CHECK(AEQ(a, "f.txt"));
    strcpy(a, "c:\\dir\\"); PathStripPathA(a); CHECK(AEQ(a, "dir\\")); PathStripPathW(NULL);
    strcpy(a, "\"q\""); PathUnquoteSpacesA(a); CHECK(AEQ(a, "q"));
    strcpy(a, "\""); PathUnquoteSpacesA(a); CHECK(AEQ(a, ""));
    strcpy(a, "\"q"); PathUnquoteSpacesA(a); CHECK(AEQ(a, "\"q")); PathUnquoteSpacesW(NULL);
    strcpy(a, "a b"); CHECK(PathQuoteSpacesA(a) && AEQ(a, "\"a b\""));
    strcpy(a, "ab"); CHECK(!PathQuoteSpacesA(a) && AEQ(a, "ab") && !PathQuoteSpacesW(NULL));
    memset(a, 'x', MAX_PATH - 2); a[5] = ' '; a[MAX_PATH - 2] = 0; CHECK(!PathQuoteSpacesA(a) && a[0] == 'x');
    strcpy(a, "  a b  "); PathRemoveBlanksA(a); CHECK(AEQ(a, "a b"));
    wcscpy(w, L"   "); PathRemoveBlanksW(w); CHECK(WEQ(w, L"")); PathRemoveBlanksA(NULL);

    /* PathIsFileSpec / PathIsLFNFileSpec */
    CHECK(PathIsFileSpecA("f.txt") && !PathIsFileSpecA("c:f") && !PathIsFileSpecA("a\\b") && PathIsFileSpecA("a/b") && !PathIsFileSpecW(NULL));
    CHECK(!PathIsLFNFileSpecA("FILENAME.TXT") && PathIsLFNFileSpecA("FILENAME9.TXT") && PathIsLFNFileSpecA("a.text"));
    CHECK(PathIsLFNFileSpecA("a b") && PathIsLFNFileSpecA("a.b.c") && !PathIsLFNFileSpecW(L"") && !PathIsLFNFileSpecW(NULL));

    /* PathGetDriveNumber / PathBuildRoot */
    CHECK(PathGetDriveNumberA("z:x") == 25 && PathGetDriveNumberA("1:") == -1 && PathGetDriveNumberA(NULL) == -1);
    CHECK(PathGetDriveNumberA("\\\\?\\c:\\") == -1 && PathGetDriveNumberW(L"\\\\?\\c:\\") == 2);
    strcpy(a, "zz"); CHECK(PathBuildRootA(a, 1) == a && AEQ(a, "B:\\"));
    strcpy(a, "zz"); CHECK(PathBuildRootA(a, 26) == a && AEQ(a, "") && (strcpy(a, "zz"), PathBuildRootA(a, -1) == a && AEQ(a, "")) && PathBuildRootW(NULL, 0) == NULL);

    /* PathCommonPrefix / PathIsPrefix / PathIsSameRoot */
    strcpy(a, "zz");
    CHECK(PathCommonPrefixA(NULL, "c:\\", a) == 0 && AEQ(a, "zz"));    /* a NULL path leaves the output alone */
    CHECK(PathCommonPrefixA("x", "c:\\", a) == 0 && AEQ(a, ""));
    CHECK(PathCommonPrefixA("c:\\a\\b", "C:\\A\\c", a) == 4 && AEQ(a, "c:\\a"));
    CHECK(PathCommonPrefixA("c:\\x", "c:\\y", a) == 3 && AEQ(a, "c:\\"));
    CHECK(PathCommonPrefixA("one\\.two", "one\\.three", NULL) == 3);
    CHECK(PathCommonPrefixA("\\\\s\\a", "c:\\s", a) == 0 && PathCommonPrefixW(L"\\\\s\\a\\x", L"\\\\s\\a\\y", w) == 5 && WEQ(w, L"\\\\s\\a"));
    /* any common prefix of length 2 is reported as 3, not only "C:" (Windows; Wine's "Feature/Bug compatible") */
    strcpy(a, "zz"); CHECK(PathCommonPrefixA("ab\\x", "ab\\y", a) == 3 && AEQ(a, "ab\\"));
    CHECK(PathCommonPrefixW(L"ab", L"AB", w) == 3 && WEQ(w, L"ab") && PathCommonPrefixA("a\\x", "a\\y", a) == 1 && AEQ(a, "a"));
    CHECK(!PathIsPrefixA("ab", "ab\\c") && PathIsPrefixA("abc", "abc\\d"));   /* follows from the quirk, as in Wine */
    CHECK(PathIsPrefixA("c:\\a", "c:\\a\\b") && !PathIsPrefixA("c:\\a\\b", "c:\\a") && !PathIsPrefixA("c:\\ab", "c:\\a\\b") && !PathIsPrefixW(NULL, L"c:\\"));
    CHECK(PathIsSameRootA("c:\\a", "C:\\b") && !PathIsSameRootA("c:\\a", "d:\\a") && !PathIsSameRootA("a", "a"));
    CHECK(PathIsSameRootW(L"\\\\s\\sh\\a", L"\\\\s\\sh\\b") && !PathIsSameRootW(L"\\\\s\\sh\\a", L"\\\\s\\x\\b") && !PathIsSameRootW(NULL, L"c:\\"));

    /* PathCanonicalize: only '\' separates; "." and ".." components; misuse */
    CHECK(PathCanonicalizeA(a, "c:\\one\\.\\..\\two\\three\\..") && AEQ(a, "c:\\two"));
    CHECK(PathCanonicalizeA(a, "c:\\one/.\\..\\two/three\\..\\four/.five") && AEQ(a, "c:\\four/.five"));
    CHECK(PathCanonicalizeA(a, "c:\\..\\..") && AEQ(a, "c:\\") && PathCanonicalizeA(a, "c:") && AEQ(a, "c:\\"));
    CHECK(PathCanonicalizeA(a, "") && AEQ(a, "\\") && PathCanonicalizeA(a, "a\\b\\") && AEQ(a, "a\\b\\"));
    CHECK(PathCanonicalizeA(a, "..\\x") && AEQ(a, "x") && PathCanonicalizeA(a, "a\\\\b") && AEQ(a, "a\\\\b"));
    CHECK(PathCanonicalizeA(a, "\\\\srv\\share\\..\\..\\x") && AEQ(a, "\\\\x"));   /* Win11 26100: UNC root is "\\" */
    SetLastError(0xdeadbeef); strcpy(a, "keep");
    CHECK(!PathCanonicalizeA(a, NULL) && GetLastError() == ERROR_INVALID_PARAMETER && !a[0]);   /* Vista+: emptied */
    SetLastError(0xdeadbeef); CHECK(!PathCanonicalizeW(NULL, L"c:\\") && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!PathCanonicalizeA(a, longa) && !a[0] && GetLastError() == 0xdeadbeef);
    CHECK(PathCanonicalizeW(w, L"c:\\a\\.\\b\\..") && WEQ(w, L"c:\\a"));
    /* as PathCchCanonicalize (Windows 10.0.26100): a removed first component roots a relative path, one trailing
     * dot goes, and so does a \\?\ prefix */
    CHECK(PathCanonicalizeW(w, L"b\\..\\c") && WEQ(w, L"\\c") && PathCanonicalizeW(w, L"a\\b\\..\\c") && WEQ(w, L"a\\c"));
    CHECK(PathCanonicalizeW(w, L"C:\\a\\b.") && WEQ(w, L"C:\\a\\b") && PathCanonicalizeW(w, L"C:\\a\\..") && WEQ(w, L"C:\\"));
    CHECK(PathCanonicalizeW(w, L"\\\\?\\C:\\a\\..\\b") && WEQ(w, L"C:\\b"));
    CHECK(PathCanonicalizeW(w, L"\\\\?\\UNC\\s\\h\\..\\x") && WEQ(w, L"\\\\s\\x"));

    /* PathCombine / PathAppend */
    SetLastError(0xdeadbeef);
    CHECK(PathCombineA(a, "c:\\", "\\one\\two\\") == a && AEQ(a, "c:\\one\\two\\"));
    CHECK(PathCombineA(a, "c:\\/\\/", "\\x") == a && AEQ(a, "c:\\x"));
    CHECK(PathCombineA(a, "c:\\", "one/two\\") == a && AEQ(a, "c:\\one/two\\"));
    CHECK(PathCombineA(a, "../../one/two/", "*") == a && AEQ(a, "../../one/two/\\*"));
    CHECK(PathCombineA(a, "c:\\dir", NULL) == a && AEQ(a, "c:\\dir") && PathCombineA(a, NULL, "f") == a && AEQ(a, "f"));
    CHECK(PathCombineA(a, "c:\\dir", "\\\\srv\\x") == a && AEQ(a, "\\\\srv\\x"));
    strcpy(a, "keep"); CHECK(PathCombineA(a, "rel\\dir", "\\x") == NULL && AEQ(a, ""));   /* no root to go below */
    strcpy(a, "keep"); CHECK(PathCombineA(a, NULL, NULL) == NULL && AEQ(a, ""));
    strcpy(a, "keep"); CHECK(PathCombineA(a, "c:\\", longa) == NULL && AEQ(a, ""));
    CHECK(PathCombineA(NULL, "c:\\", "x") == NULL && GetLastError() == 0xdeadbeef);
    wcscpy(w, L"c:\\a"); CHECK(PathCombineW(w, w, L"..\\b") == w && WEQ(w, L"c:\\b"));    /* output aliases the input */
    strcpy(a, "c:\\one"); CHECK(PathAppendA(a, "\\two") && AEQ(a, "c:\\one\\two"));        /* a leading '\' is skipped */
    strcpy(a, "c:\\one"); CHECK(PathAppendA(a, "\\\\srv\\x") && AEQ(a, "\\\\srv\\x"));       /* a UNC path replaces */
    CHECK(!PathAppendA(longa, "x") && !longa[0] && !PathAppendA(NULL, "x") && !PathAppendW(w, NULL));
    memset(longa, 'a', sizeof longa - 1);
    strcpy(a, "c:\\one"); CHECK(!PathAppendA(a, longa) && !a[0]);
    memset(a, 'b', 140); a[140] = 0; CHECK(!PathAppendA(a, a) && !a[0]);    /* 140 + 1 + 140 >= MAX_PATH */

    /* PathMakePretty */
    strcpy(a, "C:\\DIR\\FILE.TXT"); CHECK(PathMakePrettyA(a) && AEQ(a, "C:\\dir\\file.txt"));
    strcpy(a, "C:\\Dir"); CHECK(!PathMakePrettyA(a) && AEQ(a, "C:\\Dir"));
    a[0] = 0; CHECK(PathMakePrettyA(a) && !PathMakePrettyW(NULL));
    wcscpy(w, L"\x00c4\x00d6"); CHECK(PathMakePrettyW(w) && w[0] == 0xc4 && w[1] == 0xf6);

    /* PathRelativePathTo */
    CHECK(PathRelativePathToA(a, "c:\\a\\b\\c", FILE_ATTRIBUTE_DIRECTORY, "c:\\a\\d\\e", FILE_ATTRIBUTE_DIRECTORY) && AEQ(a, "..\\..\\d\\e"));
    CHECK(PathRelativePathToA(a, "c:\\a\\f.txt", 0, "c:\\a\\g.txt", 0) && AEQ(a, ".\\g.txt"));
    /* a common prefix of 2 counts 3: "ab" as 'from' must not be read past its end */
    CHECK(PathRelativePathToA(a, "ab", FILE_ATTRIBUTE_DIRECTORY, "ab\\c", FILE_ATTRIBUTE_DIRECTORY) && AEQ(a, ".\\c"));
    CHECK(PathRelativePathToA(a, "ab\\x", FILE_ATTRIBUTE_DIRECTORY, "ab\\y", FILE_ATTRIBUTE_DIRECTORY) && AEQ(a, "..\\y"));
    CHECK(PathRelativePathToA(a, "c:\\a", FILE_ATTRIBUTE_DIRECTORY, "c:\\a", FILE_ATTRIBUTE_DIRECTORY) && AEQ(a, "."));
    strcpy(a, "keep"); CHECK(!PathRelativePathToA(a, "c:\\a", FILE_ATTRIBUTE_DIRECTORY, "d:\\a", 0) && AEQ(a, ""));
    wcscpy(w, L"keep"); CHECK(!PathRelativePathToA(NULL, "c:\\", 0, "c:\\", 0) && !PathRelativePathToW(w, NULL, 0, L"c:\\", 0) && WEQ(w, L"keep"));

    /* PathMatchSpec(Ex): against the whole path */
    pa = "c:\\foo\\bar\\filename.ext";
    CHECK(PathMatchSpecA(pa, "*.ext") && PathMatchSpecA(pa, "  *.ext") && !PathMatchSpecA(pa, "*.ext ") && !PathMatchSpecA(pa, ".ext"));
    /* bug: a space inside a mask failed the match; Windows drops one unmatched space (Wine's path.c) */
    CHECK(PathMatchSpecA(pa, "* .ext") && PathMatchSpecA(pa, "*. ext") && !PathMatchSpecA(pa, "* . ext") && PathMatchSpecW(L"a b.txt", L"a b.txt"));
    CHECK(PathMatchSpecExA("ab", "a b", PMSF_NORMAL | PMSF_DONT_STRIP_SPACES) == S_FALSE && PathMatchSpecExA("ab", "a b", PMSF_NORMAL) == S_OK);
    CHECK(PathMatchSpecA("ab", "a b") && !PathMatchSpecA("ab", "a  b") && !PathMatchSpecA("ab", "ab ") && PathMatchSpecA("x.c", "*.h; * .c"));
    CHECK(PathMatchSpecW(L"a.txt", L"") && PathMatchSpecExW(L"a.txt", L"", PMSF_NORMAL) == S_FALSE);   /* empty spec matches in PathMatchSpec, S_FALSE in PathMatchSpecEx (Win11 26100) */
    CHECK(PathMatchSpecA(pa, "*.e?t") && !PathMatchSpecA(pa, "filename.ext") && PathMatchSpecA(pa, "*bar\\filename.ext"));
    CHECK(PathMatchSpecA(pa, " foo; *.ext") && PathMatchSpecA("noext", "*.*") && PathMatchSpecW(L"A.TXT", L"*.txt") && !PathMatchSpecA(NULL, "*"));
    CHECK(PathMatchSpecExA("a.c", "*.h;*.c", PMSF_NORMAL) == S_FALSE && PathMatchSpecExA("a.c", "*.h;*.c", PMSF_MULTIPLE) == S_OK);
    CHECK(PathMatchSpecExW(L"a.c", L" *.c", PMSF_MULTIPLE | PMSF_DONT_STRIP_SPACES) == S_FALSE && PathMatchSpecExW(L"a.c", L" *.c", PMSF_NORMAL) == S_OK);
    CHECK(PathMatchSpecExW(NULL, L"*", 0) == E_INVALIDARG && PathMatchSpecExA("a", NULL, 0) == E_INVALIDARG);

    /* PathUndecorate */
    wcscpy(w, L"c:\\t\\a[123].txt"); PathUndecorateW(w); CHECK(WEQ(w, L"c:\\t\\a.txt"));
    wcscpy(w, L"a[]"); PathUndecorateW(w); CHECK(WEQ(w, L"a"));
    wcscpy(w, L"[1]"); PathUndecorateW(w); CHECK(WEQ(w, L"[1]"));
    wcscpy(w, L"a[1x]"); PathUndecorateW(w); CHECK(WEQ(w, L"a[1x]"));
    strcpy(a, "a.txt[1]"); PathUndecorateA(a); CHECK(AEQ(a, "a.txt[1]")); PathUndecorateA(NULL);

    /* PathFindSuffixArray / PathParseIconLocation */
    {
        const char *sa[] = { ".exe", ".TXT" }; const WCHAR *sw[] = { L"bar", NULL, L"foo.bar" };
        /* case counts: Windows 11 26100 (own-tests/classified.tsv shlwapi.c:311) 'PathFindSuffixArrayA("x.txt", sa, 2) == sa[1]: 0, test wants 9492078' */
        CHECK(PathFindSuffixArrayA("x.txt", sa, 2) == NULL && PathFindSuffixArrayA("x.TXT", sa, 2) == sa[1] && PathFindSuffixArrayA("x.doc", sa, 2) == NULL && PathFindSuffixArrayA("x.exe", sa, 0) == NULL);
        CHECK(PathFindSuffixArrayW(L"foo.bar", sw, 3) == sw[0] && PathFindSuffixArrayW(NULL, sw, 3) == NULL && PathFindSuffixArrayW(L"x", NULL, 1) == NULL);
    }
    strcpy(a, "c:\\x.dll,-12"); CHECK(PathParseIconLocationA(a) == -12 && AEQ(a, "c:\\x.dll"));
    wcscpy(w, L"\" c:\\a,b\\x.dll \",3"); CHECK(PathParseIconLocationW(w) == 3 && WEQ(w, L"c:\\a,b\\x.dll"));
    wcscpy(w, L"c:\\x.dll"); CHECK(PathParseIconLocationW(w) == 0 && WEQ(w, L"c:\\x.dll") && PathParseIconLocationW(NULL) == 0);

    /* PathIsValidChar / PathGetCharType */
    CHECK(pValidA('a', 0x01) && !pValidA('|', ~0u) && !pValidA('/', ~0u) && pValidA((char)0xe4, ~0u));
    CHECK(pValidW('*', 0x02) && !pValidW('*', 0x80) && pValidW(0x4e00, ~0u) && !pValidW(0x4e00, 0));
    CHECK(PathGetCharTypeA('a') == (GCT_LFNCHAR | GCT_SHORTCHAR) && PathGetCharTypeA('*') == GCT_WILD && PathGetCharTypeA('\\') == GCT_SEPARATOR);
    CHECK(PathGetCharTypeW('|') == GCT_INVALID && PathGetCharTypeW(' ') == GCT_LFNCHAR && PathGetCharTypeW(0x4e00) == (GCT_LFNCHAR | GCT_SHORTCHAR));

    /* PathCompactPathEx: at most max-1 characters */
    CHECK(PathCompactPathExA(a, "c:\\dir\\sub\\file.txt", 15, 0) && AEQ(a, "c:...\\file.txt"));
    CHECK(PathCompactPathExA(a, "c:\\x.txt", 9, 0) && AEQ(a, "c:\\x.txt"));
    CHECK(PathCompactPathExA(a, "c:\\dir\\longfilename.txt", 8, 0) && AEQ(a, "...\\...") && strlen(a) == 7);
    CHECK(!PathCompactPathExA(a, "c:\\x", 0, 0) && !PathCompactPathExA(NULL, "c:\\x", 9, 0) && PathCompactPathExW(w, L"c:\\x", 9, 1));
    CHECK(PathCompactPathExW(w, L"abcdef", 3, 0) && WEQ(w, L".."));
    CHECK(AEQ(pSkipSlashes("//host/x"), "host/x") && AEQ(pSkipSlashes("/x"), "/x") && pSkipSlashes(NULL) == NULL);
}

static void test_path_files(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    BOOL (WINAPI *pDefExtA)(char *, DWORD) = (void *)GetProcAddress(shl, (LPCSTR)3);
    BOOL (WINAPI *pDefExtW)(WCHAR *, DWORD) = (void *)GetProcAddress(shl, (LPCSTR)4);
    BOOL (WINAPI *pFindExA)(char *, const char **, DWORD) = (void *)GetProcAddress(shl, (LPCSTR)5);
    BOOL (WINAPI *pFindExW)(WCHAR *, const WCHAR **, DWORD) = (void *)GetProcAddress(shl, (LPCSTR)6);
    BOOL (WINAPI *pExistsAttrA)(const char *, DWORD *) = (void *)GetProcAddress(shl, (LPCSTR)445);
    BOOL (WINAPI *pExistsAttrW)(const WCHAR *, DWORD *) = (void *)GetProcAddress(shl, (LPCSTR)446);
    char a[MAX_PATH], cwd[MAX_PATH]; WCHAR w[MAX_PATH], wcwd[MAX_PATH]; DWORD attr;
    CHECK(pDefExtA && pDefExtW && pFindExA && pFindExW && pExistsAttrA && pExistsAttrW);
    if (!pDefExtA || !pDefExtW || !pFindExA || !pFindExW || !pExistsAttrA || !pExistsAttrW) return;
    GetCurrentDirectoryA(MAX_PATH, cwd); GetCurrentDirectoryW(MAX_PATH, wcwd);
    RemoveDirectoryA("pth_dir\\sub"); DeleteFileA("pth_dir\\f.txt"); RemoveDirectoryA("pth_dir");
    CHECK(CreateDirectoryA("pth_dir", NULL));
    HANDLE h = CreateFileA("pth_f.bat", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(h);

    /* PathFileExists / PathIsDirectory: the last error is GetFileAttributes' */
    SetLastError(0xdeadbeef);
    CHECK(PathFileExistsA("pth_f.bat") && PathFileExistsW(L"pth_dir") && GetLastError() == 0xdeadbeef);
    CHECK(!PathFileExistsA("pth_missing") && GetLastError() == ERROR_FILE_NOT_FOUND && !PathFileExistsW(NULL) && !PathFileExistsA(NULL));
    CHECK(PathIsDirectoryA("pth_dir") == FILE_ATTRIBUTE_DIRECTORY && !PathIsDirectoryW(L"pth_f.bat") && !PathIsDirectoryW(L"pth_missing"));
    CHECK(!PathIsDirectoryA("\\\\server") && !PathIsDirectoryA(NULL));

    /* PathIsDirectoryEmpty */
    CHECK(PathIsDirectoryEmptyA("pth_dir") && PathIsDirectoryEmptyW(L"pth_dir\\"));
    h = CreateFileA("pth_dir\\f.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(h);
    CHECK(!PathIsDirectoryEmptyA("pth_dir") && !PathIsDirectoryEmptyA("pth_missing") && !PathIsDirectoryEmptyW(NULL));

    /* PathFileExistsAndAttributes (#445/#446) */
    attr = 0; CHECK(pExistsAttrA("pth_dir", &attr) && (attr & FILE_ATTRIBUTE_DIRECTORY));
    attr = 0; CHECK(!pExistsAttrW(L"pth_missing", &attr) && attr == INVALID_FILE_ATTRIBUTES);
    attr = 0; CHECK(!pExistsAttrW(NULL, &attr) && attr == INVALID_FILE_ATTRIBUTES && pExistsAttrA("pth_f.bat", NULL));

    /* PathFileExistsDefExt (#3/#4): 8 = .bat; a match is appended */
    strcpy(a, "pth_f"); CHECK(pDefExtA(a, 8) && AEQ(a, "pth_f.bat"));
    strcpy(a, "pth_f"); CHECK(!pDefExtA(a, 4 | 2) && AEQ(a, "pth_f") && !pDefExtA(a, 0));
    strcpy(a, "pth_f.bat"); CHECK(pDefExtA(a, 8) && AEQ(a, "pth_f.bat"));       /* has an extension: as is */
    wcscpy(w, L"pth_f"); CHECK(pDefExtW(w, 0x3f) && WEQ(w, L"pth_f.bat") && !pDefExtW(NULL, 8));
    wcscpy(w, L"\\\\srv\\share"); CHECK(!pDefExtW(w, 0));

    /* PathFindOnPath(Ex): other directories first; only file names */
    {
        const char *dirs[] = { "c:\\nowhere", cwd, NULL }; const WCHAR *wdirs[] = { wcwd, NULL };
        strcpy(a, "pth_f.bat"); CHECK(PathFindOnPathA(a, dirs) && !strncmp(a, cwd, strlen(cwd)) && AEQ(a + strlen(cwd), "\\pth_f.bat"));
        strcpy(a, "pth_f"); CHECK(!PathFindOnPathA(a, dirs) && AEQ(a, "pth_f"));
        strcpy(a, "pth_f"); CHECK(pFindExA(a, dirs, 8) && AEQ(a + strlen(cwd), "\\pth_f.bat"));
        wcscpy(w, L"pth_f.bat"); CHECK(PathFindOnPathW(w, wdirs) && !wcsncmp(w, wcwd, wcslen(wcwd)));
        wcscpy(w, L"x\\pth_f.bat"); CHECK(!pFindExW(w, wdirs, 0) && WEQ(w, L"x\\pth_f.bat") && !PathFindOnPathW(NULL, wdirs));
        wcscpy(w, L"pth_not_anywhere.zzz"); CHECK(!PathFindOnPathW(w, NULL));
    }

    /* PathSearchAndQualify: SearchPath, else the full path (root-relative names take the current drive) */
    CHECK(PathSearchAndQualifyA("pth_nofile", a, MAX_PATH) && !strncmp(a, cwd, strlen(cwd)) && AEQ(a + strlen(cwd), "\\pth_nofile"));
    CHECK(PathSearchAndQualifyW(L"\\pth_x", w, MAX_PATH) && w[0] == wcwd[0] && WEQ(w + 1, L":\\pth_x"));
    CHECK(!PathSearchAndQualifyA("pth_nofile", a, 3));

    /* PathIsSystemFolder / PathMakeSystemFolder / PathUnmakeSystemFolder */
    CHECK(!PathIsSystemFolderA("pth_dir", 0));
    CHECK(PathMakeSystemFolderA("pth_dir") && PathIsSystemFolderW(L"pth_dir", 0));
    CHECK(PathUnmakeSystemFolderW(L"pth_dir") && !PathIsSystemFolderA("pth_dir", 0));
    CHECK(PathIsSystemFolderW(NULL, FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY) && !PathIsSystemFolderW(L"", FILE_ATTRIBUTE_SYSTEM));
    CHECK(!PathMakeSystemFolderA("pth_f.bat") && !PathMakeSystemFolderA("pth_missing") && !PathMakeSystemFolderW(NULL) && !PathUnmakeSystemFolderA(""));

    /* PathIsNetworkPath */
    CHECK(PathIsNetworkPathA("\\\\srv\\x") && !PathIsNetworkPathW(L"c:\\") && !PathIsNetworkPathW(L"rel") && !PathIsNetworkPathA(NULL));

    /* PathIsContentType: HKCR\.ext "Content Type" */
    {
        HKEY k;
        CHECK(!RegCreateKeyExA(HKEY_CLASSES_ROOT, ".pthct", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL));
        RegSetValueExA(k, "Content Type", 0, REG_SZ, (const BYTE *)"text/x-pth", 11); RegCloseKey(k);
        CHECK(PathIsContentTypeA("c:\\a.pthct", "TEXT/x-pth") && !PathIsContentTypeA("a.pthct", "text/plain"));
        CHECK(PathIsContentTypeW(L"a.PTHCT", L"text/x-pth") && !PathIsContentTypeW(L"noext", L"text/x-pth") && !PathIsContentTypeW(NULL, L"x"));
        CHECK(!PathIsContentTypeA("a.nosuchext", "text/x-pth") && !PathIsContentTypeA("a.pthct", NULL));
        RegDeleteKeyA(HKEY_CLASSES_ROOT, ".pthct");
    }

    /* PathUnExpandEnvStrings: the longest matching variable; untouched output on failure */
    {
        char sys[MAX_PATH], drv[8], exp[MAX_PATH]; WCHAR wsys[MAX_PATH];
        GetSystemDirectoryA(sys, MAX_PATH); GetSystemDirectoryW(wsys, MAX_PATH);
        SetLastError(0xdeadbeef);
        CHECK(PathUnExpandEnvStringsA(sys, a, MAX_PATH) && !strncmp(a, "%SystemRoot%\\", 13));
        sprintf(drv, "%c:%c:", sys[0], sys[0]); sprintf(exp, "%%SystemDrive%%%c:", sys[0]);
        CHECK(PathUnExpandEnvStringsA(drv, a, MAX_PATH) && AEQ(a, exp));     /* a plain prefix */
        strcpy(a, "xx"); CHECK(!PathUnExpandEnvStringsA(sys, a, 13) && AEQ(a, "xx"));
        CHECK(!PathUnExpandEnvStringsA("somepath", a, MAX_PATH) && AEQ(a, "xx") && GetLastError() == 0xdeadbeef);
        CHECK(PathUnExpandEnvStringsW(wsys, w, MAX_PATH) && !wcsncmp(w, L"%SystemRoot%\\", 13));
        CHECK(!PathUnExpandEnvStringsW(NULL, w, MAX_PATH) && !PathUnExpandEnvStringsW(wsys, NULL, MAX_PATH));
    }

    /* PathCompactPath / PathSetDlgItemPath: fit into pixels */
    {
        HDC dc = CreateCompatibleDC(NULL); SIZE sz, full;
        strcpy(a, "c:\\some directory\\another one\\file.txt");
        GetTextExtentPoint32A(dc, a, (int)strlen(a), &full);
        CHECK(PathCompactPathA(dc, a, full.cx + 10) && AEQ(a, "c:\\some directory\\another one\\file.txt"));
        CHECK(PathCompactPathA(dc, a, full.cx / 2));
        GetTextExtentPoint32A(dc, a, (int)strlen(a), &sz);
        CHECK(sz.cx <= full.cx / 2 && strstr(a, "...\\file.txt") && !strncmp(a, "c:\\", 3));
        wcscpy(w, L"c:\\dir\\averyveryverylongfilename.txt");
        CHECK(PathCompactPathW(dc, w, 30) && wcsstr(w, L"...") && !wcschr(w, '\\'));
        GetTextExtentPoint32W(dc, w, (int)wcslen(w), &sz); CHECK(sz.cx <= 30);
        CHECK(!PathCompactPathW(dc, NULL, 100));
        DeleteDC(dc);

        HWND dlg = CreateWindowExA(0, "STATIC", "", WS_POPUP, 0, 0, 300, 100, NULL, NULL, NULL, NULL);
        HWND item = CreateWindowExA(0, "STATIC", "old", WS_CHILD, 0, 0, 60, 20, dlg, (HMENU)7, NULL, NULL);
        CHECK(dlg && item);
        PathSetDlgItemPathA(dlg, 7, "c:\\some directory\\another one\\file.txt");
        GetWindowTextA(item, a, MAX_PATH); CHECK(strstr(a, "...") != NULL);
        PathSetDlgItemPathW(dlg, 7, L"c:\\x");
        GetWindowTextW(item, w, MAX_PATH); CHECK(WEQ(w, L"c:\\x"));
        PathSetDlgItemPathW(dlg, 7, NULL);
        GetWindowTextW(item, w, MAX_PATH); CHECK(WEQ(w, L""));
        PathSetDlgItemPathW(dlg, 8, L"c:\\x");    /* no such item: nothing happens */
        DestroyWindow(dlg);
    }

    DeleteFileA("pth_dir\\f.txt"); RemoveDirectoryA("pth_dir"); DeleteFileA("pth_f.bat");
}

/* Str*: comparisons, searches, copies, numbers, STRRET and the SH* string helpers (A and W) */
static void test_str_family(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    ORD(pA2U, 215, int (WINAPI *)(const char *, WCHAR *, int));
    ORD(pA2UCP, 216, int (WINAPI *)(UINT, const char *, WCHAR *, int));
    ORD(pU2A, 217, int (WINAPI *)(const WCHAR *, char *, int));
    ORD(pU2ACP, 218, int (WINAPI *)(UINT, const WCHAR *, char *, int));
    ORD(pA2A, 345, DWORD (WINAPI *)(const char *, char *, int));
    ORD(pU2U, 346, DWORD (WINAPI *)(const WCHAR *, WCHAR *, int));
    ORD(pStripA, 203, char (WINAPI *)(char *));
    ORD(pStripW, 225, WCHAR (WINAPI *)(WCHAR *));
    ORD(pGuidFromA, 269, BOOL (WINAPI *)(const char *, GUID *));
    ORD(pGuidFromW, 270, BOOL (WINAPI *)(const WCHAR *, GUID *));
    ORD(pGuidToA, 23, int (WINAPI *)(const GUID *, char *, int));
    ORD(pGuidToW, 24, int (WINAPI *)(const GUID *, WCHAR *, int));
    ORD(pRoundA, 364, BOOL (WINAPI *)(const char *, char *, int));
    ORD(pRoundW, 365, BOOL (WINAPI *)(const WCHAR *, char *, int));
    ORD(pFmtA, 353, int (WINAPI *)(const FILETIME *, DWORD *, char *, UINT));
    ORD(pFmtW, 354, int (WINAPI *)(const FILETIME *, DWORD *, WCHAR *, UINT));
    ORD(pSpaceW, 29, BOOL (WINAPI *)(WCHAR)); ORD(pBlankW, 30, BOOL (WINAPI *)(WCHAR)); ORD(pPunctW, 31, BOOL (WINAPI *)(WCHAR));
    ORD(pCntrlW, 32, BOOL (WINAPI *)(WCHAR)); ORD(pDigitW, 33, BOOL (WINAPI *)(WCHAR)); ORD(pXDigitW, 34, BOOL (WINAPI *)(WCHAR));
    ORD(pCpyNXA, 399, char *(WINAPI *)(char *, const char *, int));
    ORD(pCpyNXW, 400, WCHAR *(WINAPI *)(WCHAR *, const WCHAR *, int));
    ORD(pWvsprintfWrapW, 150, int (WINAPI *)(WCHAR *, const WCHAR *, va_list));
    BOOL (WINAPI *pIntlA)(BOOL, const char *, const char *, int) = (void *)GetProcAddress(shl, "IntlStrEqWorkerA");
    BOOL (WINAPI *pSpaceA)(char) = (void *)GetProcAddress(shl, "IsCharSpaceA");
    CHECK(pIntlA && pSpaceA);
    char a[64]; WCHAR w[64]; const char *s = "Hello World"; const WCHAR *sw = L"Hello World"; LONGLONG ll; int iv;

    /* comparisons: locale (StrCmp/StrCmpI/StrCmpN/StrCmpNI) and code-unit ("C") variants */
    CHECK(StrCmpW(L"abc", L"abd") < 0 && StrCmpW(L"b", L"a") > 0 && StrCmpW(L"x", L"x") == 0);
    CHECK(StrCmpIA("HELLO", "hello") == 0 && StrCmpIW(L"\x00c4x", L"\x00e4X") == 0 && StrCmpIA("a", "b") < 0);
    CHECK(StrCmpNA("abcX", "abcY", 3) == 0 && StrCmpNA("abcX", "abcY", 4) < 0 && StrCmpNW(L"ab", L"abc", 5) < 0 && StrCmpNW(L"a", L"b", 0) == 0);
    CHECK(StrCmpNIA("ABCx", "abcY", 3) == 0 && StrCmpNIW(L"ABCx", L"abcY", 4) < 0 && StrCmpNIW(L"q", L"r", -1) < 0);
    CHECK(StrCmpCA("a", "B") > 0 && StrCmpCW(L"B", L"a") < 0 && StrCmpCA("same", "same") == 0);    /* 'a' (0x61) > 'B' */
    CHECK(StrCmpICA("abc", "ABC") == 0 && StrCmpICW(L"_", L"a") == -2 /* lower case, the difference (Windows 11, shlwapi:492) */ && StrCmpNCA("abX", "abY", 2) == 0 && StrCmpNCW(L"abX", L"abY", 3) < 0);
    CHECK(StrCmpNICA("ABx", "aby", 2) == 0 && StrCmpNICW(L"ABx", L"aby", 3) < 0 && StrCmpNICA("a", "b", 0) == 0);
    CHECK(StrCmpW(NULL, L"a") == -2 && StrCmpW(L"a", NULL) == -2 && StrCmpCW(NULL, NULL) == 0);
    CHECK(StrIsIntlEqualA(FALSE, "ABCD", "abcx", 3) && !StrIsIntlEqualA(TRUE, "ABCD", "abcx", 3) && StrIsIntlEqualW(TRUE, L"ab", L"ab", -1));
    CHECK(!StrIsIntlEqualW(TRUE, NULL, L"a", 1) && pIntlA && pIntlA(FALSE, "Xy", "xY", 2));
    CHECK(!ChrCmpIA('a', 'A') && ChrCmpIA('a', 'b') && !ChrCmpIW(0xe4, 0xc4) && ChrCmpIW('x', 'y'));

    /* searches */
    CHECK(StrChrA(s, 'o') == s + 4 && StrChrA(s, 'z') == NULL && StrChrA(s, 0) == NULL && StrChrA(NULL, 'a') == NULL);
    /* bug: the WORD's high byte counted; outside a DBCS lead byte only the low byte does, so a
     * sign-extended char ((char)0xE9 -> 0xFFE9) matches and 0x16f is 'o' */
    {
        char hi[] = "caf\xe9 \xe9t";
        WORD sx = (WORD)(char)0xe9;
        CHECK(sx == 0xffe9 && StrChrA(hi, sx) == hi + 3 && StrChrIA(hi, sx) == hi + 3 && StrRChrA(hi, NULL, sx) == hi + 5 && StrRChrIA(hi, NULL, sx) == hi + 5);
        CHECK(StrChrA(s, 0x16f) == s + 4 && StrChrA(s, 0x100) == NULL && StrRChrA(s, NULL, 0x26f) == s + 7 && StrChrIA(s, 0x157) == s + 6);
        CHECK(!ChrCmpIA(0xffe9, 0xe9) && !ChrCmpIA(0x141, 'a') && ChrCmpIA(0x142, 'a') && ChrCmpIA(0x100, 'a'));
    }
    CHECK(StrChrIA(s, 'W') == s + 6 && StrChrIA(s, 'w') == s + 6 && StrChrIW(sw, 'L') == sw + 2 && StrChrW(sw, 'W') == sw + 6);
    CHECK(StrChrNW(sw, 'W', 6) == NULL && StrChrNW(sw, 'W', 7) == sw + 6 && StrChrNW(NULL, 'a', 9) == NULL);
    CHECK(StrRChrA(s, NULL, 'o') == s + 7 && StrRChrA(s, s + 7, 'o') == s + 4 && StrRChrA(s, NULL, 'z') == NULL && StrRChrA(NULL, NULL, 'a') == NULL);
    CHECK(StrRChrIA(s, NULL, 'L') == s + 9 && StrRChrIW(sw, NULL, 'h') == sw && StrRChrW(sw, sw + 3, 'l') == sw + 2);
    CHECK(StrStrA(s, "World") == s + 6 && StrStrA(s, "world") == NULL && StrStrA(s, "") == NULL && StrStrA(NULL, "a") == NULL && StrStrA(s, NULL) == NULL);
    CHECK(StrStrIA(s, "WORLD") == s + 6 && StrStrIW(sw, L"o w") == sw + 4 && StrStrW(sw, L"") == NULL && StrStrW(L"", L"") == NULL);
    CHECK(StrStrNW(sw, L"World", 6) == NULL && StrStrNW(sw, L"World", 7) == sw + 6 && StrStrNW(sw, L"World", 0) == NULL);   /* starts below the count */
    CHECK(StrStrNIW(sw, L"wORLD", 7) == sw + 6 && StrStrNIW(sw, L"cafe", 99) == NULL && StrStrNIW(NULL, L"a", 9) == NULL);
    {
        const char *t = "ABABABAB";
        CHECK(StrRStrIA(t, t + 3, "ab") == t + 2 && StrRStrIA(t, t + 2, "ab") == t && StrRStrIA(t, t, "ab") == NULL && StrRStrIA(t, NULL, "ab") == t + 6);
        CHECK(StrRStrIW(L"x", NULL, L"") == NULL && StrRStrIA(NULL, NULL, "a") == NULL);
    }
    CHECK(StrSpnA("aabbc", "ab") == 4 && StrSpnW(L"xyz", L"") == 0 && StrSpnA(NULL, "a") == 0);
    CHECK(StrCSpnA("abc;d", ";") == 3 && StrCSpnW(L"abc", L";") == 3 && StrCSpnIA("abcD", "d") == 3 && StrCSpnIW(L"ABCd", L"D") == 3 && StrCSpnIA(NULL, "a") == 0);
    CHECK(StrPBrkA(s, "dW") == s + 6 && StrPBrkW(sw, L"z") == NULL && StrPBrkA(NULL, "a") == NULL && StrPBrkW(sw, NULL) == NULL);

    /* copies and concatenation */
    memset(a, 'x', sizeof a); CHECK(StrCpyNA(a, s, 6) == a && !strcmp(a, "Hello") && a[6] == 'x');
    memset(w, 0xbf, sizeof w); CHECK(StrCpyNW(w, (const WCHAR *)1, 5) == w && w[0] == 0 && w[1] == 0xbfbf);   /* a bad pointer copies nothing */
    memset(w, 0xbf, sizeof w); CHECK(StrCpyNW(w, sw, 0) == w && w[0] == 0xbfbf && StrCpyNW(w, NULL, 3) == w && !w[0] && StrCpyNW(NULL, sw, 3) == NULL);
    CHECK(pCpyNXA(a, "abc", 10) == a + 3 && !strcmp(a, "abc") && pCpyNXA(a, "abcdef", 3) == a + 2 && !strcmp(a, "ab"));
    CHECK(pCpyNXW(w, L"xy", 9) == w + 2 && pCpyNXW(w, L"xy", 0) == w);
    CHECK(StrCpyW(w, L"abc") == w && WEQ(w, L"abc") && StrCatW(w, L"de") == w && WEQ(w, L"abcde") && StrCatW(w, NULL) == w);
    strcpy(a, "abc"); CHECK(StrCatBuffA(a, "defgh", 6) == a && !strcmp(a, "abcde"));
    CHECK(StrCatBuffA(a, "x", 3) == a && !strcmp(a, "abcde") && StrCatBuffW(NULL, L"x", 9) == NULL);
    strcpy(a, "ab"); CHECK(StrNCatA(a, "cdef", 3) == a && !strcmp(a, "abcd"));
    wcscpy(w, L"ab"); CHECK(StrNCatW(w, L"cd", 0) == w && WEQ(w, L"ab") && StrNCatW(NULL, L"x", 3) == NULL);
    memset(w, 0x11, sizeof w);
    CHECK(StrCatChainW(w, 32, 0, L"DeAd") == 4 && WEQ(w, L"DeAd") && StrCatChainW(w, 32, -1, L"BeEf") == 8 && WEQ(w, L"DeAdBeEf"));
    CHECK(StrCatChainW(w, 4, 1, L"BeEf") == 3 && WEQ(w, L"DBe") && StrCatChainW(w, 4, 4, L"x") == 3 && StrCatChainW(w, 4, 9, L"x") == 9);
    CHECK(StrCatChainW(NULL, 0, 0, L"x") == 0 && StrCatChainW(w, 0, 0, L"x") == 0 && w[0] == 'D');
    {
        CHECK(StrDupA(NULL) == NULL && StrDupW(NULL) == NULL);
        WCHAR *dw = StrDupW(L"dup"); CHECK(dw && WEQ(dw, L"dup") && LocalSize(dw) >= 8); LocalFree(dw);
    }
    strcpy(a, "--a-b--"); CHECK(StrTrimA(a, "-") && !strcmp(a, "a-b") && !StrTrimA(a, "-") && !StrTrimA(a, "") && !StrTrimA(NULL, "-"));
    strcpy(a, "xxx"); CHECK(StrTrimA(a, "x") && !a[0]);

    /* numbers */
    CHECK(StrToIntA("-55x") == -55 && StrToIntA("+5") == 0 && StrToIntA(" 5") == 0 && StrToIntW(L"0x10") == 0 && StrToIntA(NULL) == 0);
    CHECK(StrToIntExA(" \t\n+12", 0, &iv) && iv == 12 && StrToIntExW(L"-0x1f", STIF_SUPPORT_HEX, &iv) && iv == 0x1f);
    CHECK(StrToIntExA("0x1f", 0, &iv) && iv == 0);
    iv = 7; CHECK(!StrToIntExA("\v4", 0, &iv) && !StrToIntExA("- 5", 0, &iv) && !StrToIntExA("x", 0, &iv) && iv == 0 && !StrToIntExA("1", 0, NULL));
    CHECK(StrToInt64ExA("4294967319", 0, &ll) && ll == 0x100000017LL && StrToIntExA("4294967319", 0, &iv) && iv == 23);
    /* bug: "0x" without a hex digit was read as the number 0 (Win11 26100 zeroes output on failure) */
    iv = 7; CHECK(!StrToIntExA("0x", STIF_SUPPORT_HEX, &iv) && !StrToIntExW(L"0xg1", STIF_SUPPORT_HEX, &iv) && !StrToIntExA(" -0X", STIF_SUPPORT_HEX, &iv) && iv == 0);
    ll = 7; CHECK(!StrToInt64ExW(L"0x", STIF_SUPPORT_HEX, &ll) && ll == 0 && StrToInt64ExA("0x", 0, &ll) && ll == 0 && StrToIntExA("0x0", STIF_SUPPORT_HEX, &iv) && iv == 0);
    CHECK(StrToInt64ExW(L"0x2bdc546291f4b1", STIF_SUPPORT_HEX, &ll) && ll == 0x2bdc546291f4b1LL && !StrToInt64ExW(NULL, 0, &ll));

    /* StrFromTimeInterval: significant digits over hours, minutes, seconds */
    CHECK(StrFromTimeIntervalA(a, sizeof a, 150999850, 3) == 13 && !strcmp(a, " 41 hr 50 min"));
    CHECK(StrFromTimeIntervalW(w, 64, 3999997, 7) == 18 && WEQ(w, L" 1 hr 6 min 40 sec"));
    CHECK(StrFromTimeIntervalA(a, sizeof a, 1, 1) == 6 && !strcmp(a, " 0 sec") && StrFromTimeIntervalA(a, sizeof a, 149999851, 7) && !strcmp(a, " 41 hr 40 min 0 sec"));
    CHECK(StrFromTimeIntervalA(a, 5, 1000000, 2) == 4 && !strcmp(a, " 16 ") && StrFromTimeIntervalA(NULL, 9, 1, 1) == 0 && StrFromTimeIntervalW(w, 0, 1, 1) == 18 && WEQ(w, L" 1 hr 6 min 40 sec") && StrFromTimeIntervalA(a, 0, 1, 1) == 4 && !strcmp(a, " 16 "));
    w[0] = 0; CHECK(StrFromTimeIntervalW(w, 0, 1, 1) == 0);

    /* STRRET */
    {
        STRRET sr; char *ra; WCHAR *rw; BSTR b; BYTE pidl[16] = { 0 };
        sr.uType = STRRET_WSTR; sr.pOleStr = StrDupW(L"0123456789abc");   /* LocalAlloc'd: tests use CoTaskMem below */
        LocalFree(sr.pOleStr);
        sr.pOleStr = CoTaskMemAlloc(28); wcscpy(sr.pOleStr, L"0123456789abc");
        memset(w, 0xbf, sizeof w);
        CHECK(StrRetToBufW(&sr, NULL, w, 10) == E_NOT_SUFFICIENT_BUFFER && !w[0] && !w[9] && w[10] == 0xbfbf);    /* and frees the string */
        sr.uType = STRRET_CSTR; strcpy(sr.cStr, "0123456789abc");
        CHECK(StrRetToBufW(&sr, NULL, w, 10) == S_OK && WEQ(w, L"012345678"));
        CHECK(StrRetToBufA(&sr, NULL, a, 10) == E_NOT_SUFFICIENT_BUFFER && !strcmp(a, "012345678"));
        CHECK(StrRetToBufA(&sr, NULL, a, sizeof a) == S_OK && !strcmp(a, "0123456789abc"));
        sr.uType = STRRET_WSTR; sr.pOleStr = NULL;
        CHECK(StrRetToBufW(&sr, NULL, w, 10) == E_FAIL && !w[0]);
        sr.uType = STRRET_OFFSET; sr.uOffset = 4; strcpy((char *)pidl + 4, "off");
        CHECK(StrRetToStrA(&sr, (LPCITEMIDLIST)pidl, &ra) == S_OK && !strcmp(ra, "off")); CoTaskMemFree(ra);
        CHECK(StrRetToStrW(&sr, NULL, &rw) == E_FAIL && rw == NULL);
        sr.uType = STRRET_WSTR; sr.pOleStr = CoTaskMemAlloc(8); wcscpy(sr.pOleStr, L"abc");
        CHECK(StrRetToStrW(&sr, NULL, &rw) == S_OK && WEQ(rw, L"abc")); CoTaskMemFree(rw);
        sr.uType = STRRET_CSTR; strcpy(sr.cStr, "bstr");
        CHECK(StrRetToBSTR(&sr, NULL, &b) == S_OK && WEQ(b, L"bstr") && SysStringLen(b) == 4); SysFreeString(b);
        sr.uType = 99; CHECK(StrRetToBSTR(&sr, NULL, &b) == E_FAIL && b == NULL && StrRetToStrA(NULL, NULL, &ra) == E_INVALIDARG);
    }

    /* SHAnsiToAnsi / SHUnicodeToUnicode / SHAnsiToUnicode / SHUnicodeToAnsi */
    memset(a, '\n', 8); CHECK(pA2A("hello", a, 8) == 6 && !memcmp(a, "hello\0\n\n", 8) && pA2A("hello", a, 3) == 0 && !strcmp(a, "he") && pA2A("x", NULL, 3) == 0);
    CHECK(pU2U(L"hi", w, 8) == 3 && WEQ(w, L"hi") && pU2U(L"hi", w, 0) == 0);
    CHECK(pA2U("h\xe4y", w, 8) == 4 && WEQ(w, L"h\x00e4y") && pA2U("abcdef", w, 4) == 4 && WEQ(w, L"abc"));   /* the ANSI page: 1252 */
    CHECK(pA2U(NULL, w, 4) == 1 && !w[0] && pA2UCP(CP_UTF8, "\xe2\x82\xac", w, 4) == 2 && w[0] == 0x20ac);
    CHECK(pU2A(L"h\x00e4y", a, 8) == 4 && !strcmp(a, "h\xe4y") && pU2A(L"\x00e4\x00e4\x00e4", a, 3) == 3 && !strcmp(a, "\xe4\xe4"));
    CHECK(pU2ACP(CP_UTF8, L"\x00e4\x00e4", a, 4) == 3 && !strcmp(a, "\xc3\xa4"));   /* cut between characters */
    CHECK(pU2ACP(CP_UTF8, L"\xd83d\xde00", a, 5) == 5 && pU2ACP(CP_UTF8, L"\xd83d\xde00", a, 4) == 1 && !a[0] /* bug: the failed conversion left a partial byte */ && pU2A(L"x", NULL, 3) == 0);

    /* SHStripMneumonic, DoesStringRoundTrip, GUIDs */
    strcpy(a, "&File"); CHECK(pStripA(a) == 'F' && !strcmp(a, "File"));
    strcpy(a, "Save && E&xit"); CHECK(pStripA(a) == 'x' && !strcmp(a, "Save && Exit"));
    wcscpy(w, L"Open(&O)"); CHECK(pStripW(w) == 'O' && WEQ(w, L"Open"));
    wcscpy(w, L"plain"); CHECK(pStripW(w) == L'p' && WEQ(w, L"plain") && pStripW(NULL) == 0);
    CHECK(pRoundW(L"h\x00e4", a, sizeof a) && !strcmp(a, "h\xe4") && !pRoundW(L"h\x0440", a, sizeof a) && !pRoundW(NULL, a, 4));   /* 1252 has no Cyrillic */
    CHECK(pRoundA("abc", a, sizeof a) && !strcmp(a, "abc") && !pRoundA("abcdef", a, 3));
    {
        static const GUID g = { 0x01020304, 0x0506, 0x0708, { 9, 10, 11, 12, 13, 14, 15, 10 } }; GUID r;
        memset(a, ':', sizeof a);
        CHECK(pGuidToA(&g, a, 38) == 0 && a[0] == ':' && pGuidToA(&g, a, 39) == 39 && !strcmp(a, "{01020304-0506-0708-090A-0B0C0D0E0F0A}"));
        CHECK(pGuidFromA(a, &r) && IsEqualGUID(&g, &r));
        CHECK(pGuidToW(&g, w, 64) == 39 && pGuidFromW(w, &r) && IsEqualGUID(&g, &r));
        a[37] = 'X'; CHECK(!pGuidFromA(a, &r));
        CHECK(!pGuidFromA("{01020304-0506-0708-090A-0B0C0D0E0F0A}x", &r) && !pGuidFromA("01020304-0506-0708-090A-0B0C0D0E0F0A", &r) && !pGuidFromW(NULL, &r));
    }

    /* IsChar* */
    CHECK(pSpaceA && pSpaceA(' ') && !pSpaceA('x') && pSpaceW(0x3000) && pBlankW('\t') && !pBlankW('a') && pPunctW('!') && !pPunctW('a'));
    CHECK(pCntrlW(1) && !pCntrlW('a') && pDigitW('7') && !pDigitW('a') && pXDigitW('F') && !pXDigitW('g'));

    /* SHFormatDateTime: date and/or time as GetDateFormat/GetTimeFormat */
    {
        SYSTEMTIME st = { 2024, 3, 0, 5, 14, 7, 9, 0 }, lst; FILETIME ft, lft; char d[64], t[64], e[128]; DWORD f;
        SystemTimeToFileTime(&st, &lft); LocalFileTimeToFileTime(&lft, &ft); FileTimeToSystemTime(&lft, &lst);
        GetDateFormatA(LOCALE_USER_DEFAULT, DATE_SHORTDATE, &lst, NULL, d, 64);
        GetTimeFormatA(LOCALE_USER_DEFAULT, TIME_NOSECONDS, &lst, NULL, t, 64);
        sprintf(e, "%s %s", d, t);
        SetLastError(0xdeadbeef);
        CHECK(pFmtA(&ft, NULL, a, sizeof a) == (int)strlen(e) + 1 && !strcmp(a, e) && GetLastError() == 0xdeadbeef);
        f = FDTF_SHORTDATE; CHECK(pFmtA(&ft, &f, a, sizeof a) == (int)strlen(d) + 1 && !strcmp(a, d));
        GetTimeFormatA(LOCALE_USER_DEFAULT, 0, &lst, NULL, t, 64);
        f = FDTF_LONGTIME | FDTF_SHORTTIME; CHECK(pFmtW(&ft, &f, w, 64) > 0 && pFmtA(&ft, &f, a, sizeof a) && !strcmp(a, t));
        strcpy(a, "a"); CHECK(pFmtA(&ft, NULL, a, 0) == 0 && a[0] == 'a' && pFmtA(&ft, NULL, NULL, 9) == 0);
    }

    /* wvsprintfWrapW (#150) is wvsprintfW */
    CHECK(pWvsprintfWrapW == (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "wvsprintfW"));

    /* StrFormatByteSize64A / StrFormatKBSize: negative sizes, the unit switch below 1000 */
    CHECK(!strcmp(StrFormatByteSize64A(-1023, a, sizeof a), "-1023 bytes") && !strcmp(StrFormatKBSizeA(-1023, a, sizeof a), "0 KB"));
    CHECK(!strcmp(StrFormatByteSize64A(1046862, a, sizeof a), "0.99 MB") && !strcmp(StrFormatByteSize64A(1022286, a, sizeof a), "998 KB"));
}

/* SH* registry helpers: expansion rules, deletion, copies, enumeration, shell keys, MIME database */
static void test_reg_helpers(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    ORD(pShellKey, 491, HKEY (WINAPI *)(DWORD, const WCHAR *, BOOL));
    ORD(pSKGet, 516, HRESULT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD *, void *, DWORD *));
    ORD(pSKSet, 517, HRESULT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, const void *, DWORD));
    ORD(pSKDel, 518, HRESULT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *));
    ORD(pSKAlloc, 519, HRESULT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD *, void **, DWORD *));
    ORD(pGoodBootA, 205, LONG (WINAPI *)(HKEY, const char *, const char *, DWORD *, void *, DWORD *));
    ORD(pMimeKeyA, 328, BOOL (WINAPI *)(const char *, char *, DWORD));
    ORD(pMimeKeyW, 329, BOOL (WINAPI *)(const WCHAR *, WCHAR *, DWORD));
    ORD(pRegMimeA, 320, BOOL (WINAPI *)(const char *, const char *));
    ORD(pUnregMimeW, 323, BOOL (WINAPI *)(const WCHAR *));
    ORD(pRegExtW, 325, BOOL (WINAPI *)(const WCHAR *, const WCHAR *));
    ORD(pUnregExtA, 326, BOOL (WINAPI *)(const char *));
    ORD(pMimeExtA, 330, BOOL (WINAPI *)(const char *, char *, int));
    ORD(pMimeExtW, 331, BOOL (WINAPI *)(const WCHAR *, WCHAR *, int));
    LONG (WINAPI *pOrphanW)(HKEY, const WCHAR *) = (void *)GetProcAddress(shl, "SHDeleteOrphanKeyW");
    LONG (WINAPI *pEmptyA)(HKEY, const char *) = (void *)GetProcAddress(shl, "SHDeleteEmptyKeyA");
    CHECK(pOrphanW && pEmptyA);
    if (!pOrphanW || !pEmptyA) return;
    const char *base = "Software\\TitaniaSHReg";
    HKEY k, k2; DWORD t, n, v, subs, vals, maxs, maxv; char a[128]; WCHAR w[128];
    SHDeleteKeyA(HKEY_CURRENT_USER, base);
    SetEnvironmentVariableA("TT_SHREG_LONG", "ImARatherLongButIndeedNeededString");
    CHECK(!RegCreateKeyA(HKEY_CURRENT_USER, base, &k));
    RegSetValueExA(k, "Exp", 0, REG_EXPAND_SZ, (const BYTE *)"%TT_SHREG_LONG%\\sub", 20);
    RegSetValueExA(k, "Sz", 0, REG_SZ, (const BYTE *)"%TT_SHREG_LONG%", 16);

    /* SHQueryValueEx: expanded as REG_SZ; the size is the larger of stored and expanded */
    t = 0; n = 0; CHECK(SHQueryValueExA(k, "Exp", NULL, &t, NULL, &n) == 0 && t == REG_SZ && n == 39);
    n = sizeof a; CHECK(SHQueryValueExA(k, "Exp", NULL, &t, a, &n) == 0 && !strcmp(a, "ImARatherLongButIndeedNeededString\\sub") && n == 39);
    strcpy(a, "untouched"); n = 6; CHECK(SHQueryValueExA(k, "Exp", NULL, &t, a, &n) == ERROR_MORE_DATA && !strcmp(a, "untouched") && n == 39);
    strcpy(a, "untouched"); n = 25; CHECK(SHQueryValueExA(k, "Exp", NULL, &t, a, &n) == ERROR_MORE_DATA && !a[0] && n == 39);   /* stored fits, expanded not */
    n = sizeof w; CHECK(SHQueryValueExW(k, L"Exp", NULL, &t, w, &n) == 0 && t == REG_SZ && n == 78 && WEQ(w, L"ImARatherLongButIndeedNeededString\\sub"));
    n = sizeof a; CHECK(SHQueryValueExA(k, "Sz", NULL, &t, a, &n) == 0 && !strcmp(a, "%TT_SHREG_LONG%") && t == REG_SZ);   /* REG_SZ is not expanded */
    CHECK(SHQueryValueExA(k, "Missing", NULL, &t, a, &n) == ERROR_FILE_NOT_FOUND && SHQueryValueExW(k, L"Sz", NULL, &t, w, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(SHQueryValueExA(k, "Exp", NULL, NULL, NULL, NULL) == 0);

    /* SHGetValue / SHSetValue / SHDeleteValue */
    n = sizeof a; CHECK(SHGetValueA(HKEY_CURRENT_USER, base, "Exp", &t, a, &n) == 0 && t == REG_SZ && a[0] == 'I');
    n = sizeof a; CHECK(pGoodBootA(HKEY_CURRENT_USER, base, "Sz", &t, a, &n) == 0 && !strcmp(a, "%TT_SHREG_LONG%"));
    CHECK(SHGetValueA(HKEY_CURRENT_USER, "Software\\TitaniaNoSuchKey", "x", &t, a, &n) == ERROR_FILE_NOT_FOUND);
    CHECK(SHSetValueA(HKEY_CURRENT_USER, "Software\\TitaniaSHReg\\New\\Deep", "s", REG_SZ, "ansi", 5) == 0);
    n = sizeof w; CHECK(SHGetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaSHReg\\New\\Deep", L"s", &t, w, &n) == 0 && WEQ(w, L"ansi") && n == 10);
    v = 7; CHECK(SHSetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaSHReg", L"d", REG_DWORD, &v, 4) == 0);
    CHECK(SHDeleteValueA(HKEY_CURRENT_USER, base, "d") == 0 && SHDeleteValueA(HKEY_CURRENT_USER, base, "d") == ERROR_FILE_NOT_FOUND);
    CHECK(SHDeleteValueW(HKEY_CURRENT_USER, L"Software\\TitaniaNoSuchKey", L"d") == ERROR_FILE_NOT_FOUND);

    /* SHRegGetValue: SRRF_RT_REG_EXPAND_SZ needs SRRF_NOEXPAND */
    n = sizeof a; CHECK(SHRegGetValueA(HKEY_CURRENT_USER, base, "Exp", SRRF_RT_REG_EXPAND_SZ, &t, a, &n) == ERROR_INVALID_PARAMETER);
    n = sizeof a; CHECK(SHRegGetValueA(HKEY_CURRENT_USER, base, "Sz", SRRF_RT_REG_EXPAND_SZ, &t, a, &n) == ERROR_INVALID_PARAMETER);
    n = sizeof a; CHECK(SHRegGetValueA(HKEY_CURRENT_USER, base, "Exp", SRRF_RT_REG_SZ, &t, a, &n) == 0 && t == REG_SZ && a[0] == 'I');
    n = sizeof a; CHECK(SHRegGetValueA(HKEY_CURRENT_USER, base, "Exp", SRRF_RT_REG_DWORD, &t, a, &n) == ERROR_UNSUPPORTED_TYPE);
    n = sizeof w; CHECK(SHRegGetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaSHReg", L"Exp", SRRF_RT_REG_EXPAND_SZ | SRRF_NOEXPAND, &t, w, &n) == 0 && t == REG_EXPAND_SZ && w[0] == '%');

    /* SHEnumKeyEx / SHEnumValue / SHQueryInfoKey */
    n = sizeof a; CHECK(SHEnumKeyExA(k, 0, a, &n) == 0 && !strcmp(a, "New") && n == 3);
    n = 2; CHECK(SHEnumKeyExA(k, 0, a, &n) == ERROR_MORE_DATA && n == 2);   /* bug: *len was set to the size needed */
    n = 3; CHECK(SHEnumKeyExA(k, 0, a, &n) == ERROR_MORE_DATA && n == 3 && SHEnumKeyExA(k, 0, NULL, &n) == ERROR_INVALID_PARAMETER);
    n = 64; CHECK(SHEnumKeyExW(k, 1, w, &n) == ERROR_NO_MORE_ITEMS);
    {
        char nm[32], d[64]; DWORD nl = 32, dl = 64;
        CHECK(SHEnumValueA(k, 0, nm, &nl, &t, d, &dl) == 0 && (!strcmp(nm, "Exp") || !strcmp(nm, "Sz")) && dl == strlen(d) + 1);
        nl = 32; CHECK(SHEnumValueA(k, 5, nm, &nl, &t, d, &dl) == ERROR_NO_MORE_ITEMS);
        nl = 32; CHECK(SHEnumValueW(k, 0, w, &nl, NULL, NULL, NULL) == 0 && nl == 3);
    }
    CHECK(SHQueryInfoKeyA(k, &subs, &maxs, &vals, &maxv) == 0 && subs == 1 && maxs == 3 && vals == 2 && maxv == 3);
    CHECK(SHQueryInfoKeyW((HKEY)(ULONG_PTR)0xdead, &subs, &maxs, &vals, &maxv) == ERROR_INVALID_HANDLE);

    /* SHCopyKey: values and subkeys, recursively */
    CHECK(!RegCreateKeyA(HKEY_CURRENT_USER, "Software\\TitaniaSHReg\\Copy", &k2));
    CHECK(SHCopyKeyA(HKEY_CURRENT_USER, "Software\\TitaniaSHReg\\New", k2, 0) == 0);
    n = sizeof a; CHECK(SHGetValueA(k2, "Deep", "s", &t, a, &n) == 0 && !strcmp(a, "ansi"));
    CHECK(SHCopyKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaNoSuchKey", k2, 0) == ERROR_FILE_NOT_FOUND && SHCopyKeyA(k, NULL, NULL, 0) == ERROR_INVALID_PARAMETER);
    RegCloseKey(k2);

    /* SHDeleteEmptyKey / SHDeleteOrphanKey / SHDeleteKey */
    CHECK(!RegCreateKeyA(k, "Empty", &k2)); RegCloseKey(k2);
    CHECK(pEmptyA(k, "New") == ERROR_DIR_NOT_EMPTY && pEmptyA(k, "Empty") == 0 && pEmptyA(k, "Empty") == ERROR_FILE_NOT_FOUND);
    CHECK(!RegCreateKeyA(k, "Orphan", &k2)); RegSetValueExA(k2, "named", 0, REG_SZ, (const BYTE *)"x", 2);
    CHECK(pOrphanW(k, L"Orphan") == 0);                 /* named values do not keep it */
    CHECK(!RegCreateKeyA(k, "Orphan", &k2)); RegSetValueExA(k2, NULL, 0, REG_SZ, (const BYTE *)"x", 2); RegCloseKey(k2);
    CHECK(pOrphanW(k, L"Orphan") == ERROR_KEY_HAS_CHILDREN);   /* a default value does */
    CHECK(SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaSHReg\\New") == 0 && RegOpenKeyA(k, "New", &k2) == ERROR_FILE_NOT_FOUND);
    CHECK(SHDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaSHReg\\New") == ERROR_FILE_NOT_FOUND);

    /* SHGetShellKey / SK*Value (#491, #516-#519) */
    {
        HKEY sk = pShellKey(SHKEY_Root_HKCU | SHKEY_Key_Explorer, L"TitaniaSK", TRUE); DWORD *p = NULL;
        CHECK(sk != NULL); RegCloseKey(sk);
        CHECK(pShellKey(SHKEY_Root_HKLM, L"TitaniaNoSuch", FALSE) == NULL && pShellKey(0, NULL, FALSE) == NULL);
        n = 4; CHECK(pSKGet(SHKEY_Root_HKCU, L"TitaniaSK", L"v", NULL, &v, &n) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
        v = 1234; CHECK(pSKSet(SHKEY_Root_HKCU, L"TitaniaSK", L"v", REG_DWORD, &v, 4) == S_OK);
        n = 1; CHECK(pSKGet(SHKEY_Root_HKCU, L"TitaniaSK", L"v", NULL, NULL, &n) == S_OK && n == 4);
        v = 0; n = 4; CHECK(pSKGet(SHKEY_Root_HKCU, L"TitaniaSK", L"v", &t, &v, &n) == S_OK && v == 1234 && t == REG_DWORD);
        CHECK(pSKAlloc(SHKEY_Root_HKCU, L"TitaniaSK", L"v", NULL, (void **)&p, &n) == S_OK && p && *p == 1234 && n == 4); LocalFree(p);
        CHECK(pSKDel(SHKEY_Root_HKCU, L"TitaniaSK", L"v") == S_OK && pSKDel(SHKEY_Root_HKCU, L"TitaniaSK", L"v") == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
        CHECK(pSKAlloc(SHKEY_Root_HKCU, L"TitaniaSK", L"v", NULL, (void **)&p, &n) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && p == NULL);
        SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TitaniaSK");
    }

    /* MIME database (#320-#331) */
    CHECK(pMimeKeyA("text/x-tt", a, sizeof a) && !strcmp(a, "MIME\\Database\\Content Type\\text/x-tt"));
    strcpy(a, "x"); CHECK(!pMimeKeyA("text/x-tt", a, 10) && !a[0] && !pMimeKeyW(NULL, w, 64));
    CHECK(pMimeKeyW(L"a/b", w, 64) && WEQ(w, L"MIME\\Database\\Content Type\\a/b"));
    CHECK(pRegMimeA(".ttmime", "text/x-tt") && PathIsContentTypeA("f.ttmime", "text/x-tt"));
    CHECK(pUnregMimeW(L".ttmime") && !PathIsContentTypeA("f.ttmime", "text/x-tt") && !pRegMimeA(NULL, "x"));
    CHECK(pRegExtW(L"ttm", L"text/x-tt") && pMimeExtA("text/x-tt", a, sizeof a) && !strcmp(a, ".ttm"));   /* the '.' is added */
    CHECK(pRegExtW(L".ttm", L"text/x-tt") && pMimeExtW(L"text/x-tt", w, 64) && WEQ(w, L".ttm") && !pMimeExtW(L"text/x-tt", w, 4));
    CHECK(pUnregExtA("text/x-tt") && !pMimeExtA("text/x-tt", a, sizeof a) && !a[0] && !pMimeExtA(NULL, a, 9));
    SHDeleteKeyA(HKEY_CLASSES_ROOT, "MIME\\Database\\Content Type\\text/x-tt");

    RegCloseKey(k);
    SHDeleteKeyA(HKEY_CURRENT_USER, base);
}

/* ParseURL, UrlIs, UrlGetPart, UrlApplyScheme, UrlGetLocation, UrlCompare, UrlCreateFromPath,
 * PathCreateFromUrl(Alloc), PathIsURL */
static void test_url_family(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    HRESULT (WINAPI *pFromUrlAlloc)(const WCHAR *, WCHAR **, DWORD) = (void *)GetProcAddress(shl, "PathCreateFromUrlAlloc");
    CHECK(pFromUrlAlloc != NULL);
    char a[256]; WCHAR w[256]; DWORD n; const char *u;

    /* ParseURL: two or more scheme characters before ':' */
    {
        PARSEDURLA pa; PARSEDURLW pw;
        memset(&pa, 0xd0, sizeof pa); pa.cbSize = sizeof pa; u = "HTTP://host/x";
        CHECK(ParseURLA(u, &pa) == S_OK && pa.pszProtocol == u && pa.cchProtocol == 4 && pa.pszSuffix == u + 5 && pa.cchSuffix == 8 && pa.nScheme == URL_SCHEME_HTTP);
        pa.cbSize = sizeof pa; CHECK(ParseURLA("a+-.://x", &pa) == S_OK && pa.nScheme == URL_SCHEME_UNKNOWN && pa.cchProtocol == 4);
        memset(&pa, 0xd0, sizeof pa); pa.cbSize = sizeof pa;
        CHECK(ParseURLA("c:\\x", &pa) == URL_E_INVALID_SYNTAX && pa.pszProtocol == NULL && pa.nScheme == 0xd0d0d0d0);
        pa.cbSize = sizeof pa; CHECK(ParseURLA(" http://x", &pa) == URL_E_INVALID_SYNTAX && ParseURLA("xx$://x", &pa) == URL_E_INVALID_SYNTAX);
        pa.cbSize = 4; CHECK(ParseURLA("http://x", &pa) == E_INVALIDARG && ParseURLA(NULL, &pa) == E_INVALIDARG);
        pw.cbSize = sizeof pw; CHECK(ParseURLW(L"mailto:a@b", &pw) == S_OK && pw.nScheme == URL_SCHEME_MAILTO && WEQ(pw.pszSuffix, L"a@b"));
        pw.cbSize = sizeof pw; CHECK(ParseURLW(L"file:x", &pw) == S_OK && pw.nScheme == URL_SCHEME_FILE && ParseURLW(L"x", NULL) == E_INVALIDARG);
    }

    /* PathIsURL / UrlIs */
    CHECK(PathIsURLA("bogusscheme:") && PathIsURLW(L"http:partial") && !PathIsURLA("www.winehq.org") && !PathIsURLA("") && !PathIsURLA(NULL));
    CHECK(UrlIsA("about:blank", URLIS_OPAQUE) && !UrlIsA("http://x", URLIS_OPAQUE) && UrlIsW(L"mailto://x/y", URLIS_OPAQUE) && !UrlIsW(L"news:", URLIS_OPAQUE));
    CHECK(UrlIsA("File:partial", URLIS_FILEURL) && !UrlIsA("http://x", URLIS_FILEURL) && UrlIsA("http://x/", URLIS_DIRECTORY) && UrlIsA("http://x", URLIS_DIRECTORY) /* Windows 11, shlwapi:787 */);
    CHECK(!UrlIsA("http://x/y", URLIS_DIRECTORY) && !UrlIsA("http:x", URLIS_DIRECTORY));
    CHECK(UrlIsA("http://x?q", URLIS_HASQUERY) && !UrlIsW(L"http://x", URLIS_HASQUERY) && UrlIsA("http://x", URLIS_URL) && !UrlIsA("x", URLIS_URL));
    CHECK(UrlIsA("javascript:x", URLIS_NOHISTORY) && !UrlIsA("http://x", URLIS_NOHISTORY) && !UrlIsA("www.x.org", URLIS_APPLIABLE) && !UrlIsW(NULL, URLIS_URL));
    CHECK(UrlIsOpaqueA("vbscript:x") && !UrlIsOpaqueW(L"ftp://x") && UrlIsNoHistoryW(L"about:blank") && !UrlIsNoHistoryA(NULL));

    /* UrlGetPart */
    u = "http://foo:bar@localhost:21/internal.php?query=x&return=y";
    n = sizeof a; CHECK(UrlGetPartA(u, a, &n, URL_PART_USERNAME, 0) == S_OK && !strcmp(a, "foo") && n == 3);
    n = sizeof a; CHECK(UrlGetPartA(u, a, &n, URL_PART_PASSWORD, URL_PARTFLAG_KEEPSCHEME) == S_OK && !strcmp(a, "http:bar"));
    n = sizeof a; CHECK(UrlGetPartA(u, a, &n, URL_PART_PORT, 0) == S_OK && !strcmp(a, "21"));
    n = sizeof a; CHECK(UrlGetPartA(u, a, &n, URL_PART_QUERY, URL_PARTFLAG_KEEPSCHEME) == S_OK && !strcmp(a, "query=x&return=y"));
    n = 1; strcpy(a, "x"); CHECK(UrlGetPartA(u, a, &n, URL_PART_HOSTNAME, 0) == E_POINTER && n == 10 && !strcmp(a, "x"));
    n = sizeof a; CHECK(UrlGetPartA("sChEmE-.+:", a, &n, URL_PART_SCHEME, 0) == S_OK && !strcmp(a, "scheme-.+"));
    n = 1; strcpy(a, "x"); CHECK(UrlGetPartA("hi", a, &n, URL_PART_SCHEME, 0) == S_FALSE && n == 0 && !a[0]);    /* empty: S_FALSE (A) */
    n = 1; wcscpy(w, L"x"); CHECK(UrlGetPartW(L"hi", w, &n, URL_PART_SCHEME, 0) == S_OK && n == 0 && !w[0]);    /* ... S_OK (W) */
    n = sizeof a; strcpy(a, "x"); CHECK(UrlGetPartA("hi", a, &n, URL_PART_HOSTNAME, 0) == E_FAIL && n == sizeof a && !strcmp(a, "x"));
    n = sizeof a; CHECK(UrlGetPartA("http://localhost/", a, &n, URL_PART_USERNAME, 0) == E_INVALIDARG && UrlGetPartA("http://localhost/", a, &n, URL_PART_PORT, 0) == E_INVALIDARG);
    n = sizeof a; CHECK(UrlGetPartA("http://user@host@q", a, &n, URL_PART_HOSTNAME, 0) == S_OK && !strcmp(a, "host@q"));
    n = sizeof a; CHECK(UrlGetPartA("http:/\\localhost/x", a, &n, URL_PART_HOSTNAME, 0) == S_OK && !strcmp(a, "localhost"));
    n = sizeof a; CHECK(UrlGetPartA("http:localhost/x", a, &n, URL_PART_HOSTNAME, 0) == E_FAIL && UrlGetPartA("about://h/", a, &n, URL_PART_HOSTNAME, 0) == E_FAIL);
    n = sizeof a; CHECK(UrlGetPartA("file://foo:bar@localhost:21/f?q=x", a, &n, URL_PART_HOSTNAME, URL_PARTFLAG_KEEPSCHEME) == S_OK && !strcmp(a, "foo:bar@localhost:21"));
    n = sizeof a; CHECK(UrlGetPartA("file://foo:bar@h/f", a, &n, URL_PART_USERNAME, 0) == E_FAIL && UrlGetPartA("file://c:\\x", a, &n, URL_PART_HOSTNAME, 0) == S_FALSE);
    n = sizeof a; CHECK(UrlGetPartA("http:///index.html", a, &n, URL_PART_HOSTNAME, URL_PARTFLAG_KEEPSCHEME) == S_OK && !strcmp(a, "http:"));
    n = sizeof a; CHECK(UrlGetPartA("http://host#a?b", a, &n, URL_PART_QUERY, 0) == S_FALSE);
    n = 0; strcpy(a, "x"); CHECK(UrlGetPartA("hi", a, &n, URL_PART_SCHEME, 0) == E_INVALIDARG && !strcmp(a, "x") && n == 0);
    n = sizeof a; CHECK(UrlGetPartA(NULL, a, &n, URL_PART_SCHEME, 0) == E_INVALIDARG && UrlGetPartA(u, NULL, &n, URL_PART_SCHEME, 0) == E_INVALIDARG);
    n = sizeof a; CHECK(UrlGetPartA(u, a, &n, 99, 0) == E_UNEXPECTED && UrlGetPartW(L"x:", w, NULL, URL_PART_SCHEME, 0) == E_INVALIDARG);

    /* UrlApplyScheme */
    n = sizeof a; CHECK(UrlApplySchemeA("www.winehq.org", a, &n, URL_APPLY_GUESSSCHEME) == S_OK && !strcmp(a, "http://www.winehq.org") && n == 21);
    n = sizeof a; CHECK(UrlApplySchemeA("ftp.winehq.org", a, &n, URL_APPLY_GUESSSCHEME) == S_OK && !strcmp(a, "ftp://ftp.winehq.org"));
    n = sizeof a; strcpy(a, "untouched"); CHECK(UrlApplySchemeA("winehq.org", a, &n, URL_APPLY_GUESSSCHEME) == S_FALSE && !strcmp(a, "untouched") && n == sizeof a);
    n = sizeof a; CHECK(UrlApplySchemeA("winehq.org", a, &n, URL_APPLY_DEFAULT) == S_OK && !strcmp(a, "http://winehq.org"));
    n = sizeof a; CHECK(UrlApplySchemeA("http://x", a, &n, URL_APPLY_DEFAULT) == S_FALSE);
    n = sizeof a; CHECK(UrlApplySchemeA("http://x", a, &n, URL_APPLY_DEFAULT | URL_APPLY_FORCEAPPLY) == S_OK && !strcmp(a, "http://http://x"));
    n = sizeof a; CHECK(UrlApplySchemeA("u:\\windows", a, &n, URL_APPLY_GUESSFILE) == S_OK && !strcmp(a, "file:///u:/windows"));
    n = sizeof w; CHECK(UrlApplySchemeW(L"\\\\server\\share", w, &n, URL_APPLY_GUESSFILE) == S_OK && WEQ(w, L"file://server/share"));
    n = sizeof a; CHECK(UrlApplySchemeA("aa:\\windows", a, &n, URL_APPLY_GUESSFILE) == S_FALSE && UrlApplySchemeA("", a, &n, URL_APPLY_DEFAULT) == S_OK && !strcmp(a, "http://"));
    n = 5; strcpy(a, "untouched"); CHECK(UrlApplySchemeA("www.x.org", a, &n, URL_APPLY_GUESSSCHEME) == E_POINTER && n == 17 && !strcmp(a, "untouched"));
    n = sizeof a; CHECK(UrlApplySchemeA(NULL, a, &n, 1) == E_INVALIDARG && UrlApplySchemeA("x", NULL, &n, 1) == E_INVALIDARG && UrlApplySchemeW(L"x", w, NULL, 1) == E_INVALIDARG);

    /* UrlGetLocation / UrlCompare */
    u = "http://x/y#frag"; CHECK(UrlGetLocationA(u) == u + 10 && UrlGetLocationA("file:///c:/x#y") == NULL && UrlGetLocationA("x#y") == NULL && UrlGetLocationW(L"http://x") == NULL);
    CHECK(UrlCompareA("http://x/", "http://x", TRUE) == 0 && UrlCompareA("http://x/", "http://x", FALSE) > 0 && UrlCompareW(L"http://A", L"http://a", FALSE) < 0);

    /* UrlCreateFromPath */
    n = sizeof a; CHECK(UrlCreateFromPathA("c:\\foo/b a%r", a, &n, 0) == S_OK && !strcmp(a, "file:///c:/foo/b%20a%25r") && n == strlen(a));
    n = sizeof a; CHECK(UrlCreateFromPathA("foo\\bar", a, &n, 0) == S_OK && !strcmp(a, "file:foo/bar"));
    n = sizeof a; CHECK(UrlCreateFromPathA("\\foo\\bar", a, &n, 0) == S_OK && !strcmp(a, "file:///foo/bar"));
    n = sizeof w; CHECK(UrlCreateFromPathW(L"\\\\srv\\share\\f", w, &n, 0) == S_OK && WEQ(w, L"file://srv/share/f"));
    n = sizeof a; CHECK(UrlCreateFromPathA("xx:c:\\foo", a, &n, 0) == S_FALSE && !strcmp(a, "xx:c:\\foo"));
    n = 4; CHECK(UrlCreateFromPathA("c:\\x", a, &n, 0) == E_POINTER && n == 13 && UrlCreateFromPathA(NULL, a, &n, 0) == E_INVALIDARG);

    /* PathCreateFromUrl: slashes after "file:" decide; escapes decoded except after 2 or 4 before a drive */
    {
        static const struct { const char *url, *path; } t[] = {
            { "file:c|/foo/bar", "c:\\foo\\bar" }, { "file:cx|/foo/bar", "cx|\\foo\\bar" }, { "file:/foo%20ba%2fr", "\\foo ba/r" },
            { "file://c:/foo%20ba%2fr", "c:\\foo%20ba%2fr" }, { "file://c|/d|/x", "c:\\d|\\x" }, { "file://localhost/c:/foo/bar", "c:\\foo\\bar" },
            { "file://host/c:/foo", "\\\\hostc:\\foo" }, { "file://host/foo/bar", "\\\\host\\foo\\bar" }, { "file://c%3a/x/../y", "\\\\c:\\x\\..\\y" },
            { "file:///c:/foo%20ba%2fr", "c:\\foo ba/r" }, { "file:///localhost/c:/x", "\\localhost\\c:\\x" }, { "file:////foo%20x", "\\\\foo%20x" },
            { "file://///c:/foo%20x", "\\\\c:\\foo x" }, { "File:///c:/x", "c:\\x" }, { "file:%5C%5Chost%5Cc:/x", "\\\\host\\c:\\x" },
        };
        for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
            n = sizeof a; HRESULT hr = PathCreateFromUrlA(t[i].url, a, &n, 0);
            if (hr != S_OK || strcmp(a, t[i].path) || n != strlen(a)) { printf("PathCreateFromUrlA(%s) %lx '%s'\n", t[i].url, hr, a); fails++; }
        }
        n = 2; CHECK(PathCreateFromUrlW(L"file:///c:/x", w, &n, 0) == E_POINTER && n == 5);
        n = 0xdeca; CHECK(PathCreateFromUrlA("file://foo", NULL, &n, 0) == E_INVALIDARG && n == 0xdeca);
        n = sizeof a; CHECK(PathCreateFromUrlA("http://foo/bar", a, &n, 0) == E_INVALIDARG && PathCreateFromUrlA("c:\\foo", a, &n, 0) == E_INVALIDARG);
        WCHAR *p = NULL;
        CHECK(pFromUrlAlloc && pFromUrlAlloc(L"file:///c:/a%20b", &p, 0) == S_OK && WEQ(p, L"c:\\a b") && LocalSize(p) >= 14); LocalFree(p);
        p = (WCHAR *)1; CHECK(pFromUrlAlloc && pFromUrlAlloc(L"http://x", &p, 0) == E_INVALIDARG && p == NULL && pFromUrlAlloc(L"file:x", NULL, 0) == E_INVALIDARG);
    }
}

/* file streams (SHCreateStreamOnFile*), IStream_* helpers, IUnknown_* helpers, connection points */
typedef struct Mock {
    IObjectWithSite ows; IServiceProvider sp; IOleWindow ow; IPersist ps; IOleCommandTarget ct; IPropertyBag pb;
    IConnectionPointContainer cpc; IConnectionPoint cp; IEnumConnections en; IDispatch disp;
    LONG ref; DWORD ifaces; IUnknown *site; IUnknown *sink; int calls, last_id, last_args, en_pos, diid_qis; VARTYPE bag_vt;
    const IID *cp_iid;   /* what the connection point's GetConnectionInterface reports (NULL: E_NOTIMPL) */
} Mock;
enum { M_OWS = 1, M_SP = 2, M_OW = 4, M_PS = 8, M_CT = 16, M_PB = 32, M_CPC = 64, M_DISP = 128, M_DIID = 256 };
/* a dispinterface the mock sinks may implement (its IDispatch answers it) */
static const IID DIID_mock = { 0x7a5c0de1, 0x1234, 0x4321, { 1, 2, 3, 4, 5, 6, 7, 8 } };
#define MOCK(p, f) ((Mock *)((char *)(p) - offsetof(Mock, f)))
static HRESULT mock_qi(Mock *m, REFIID iid, void **out)
{
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown)) *out = &m->ows;
    else if (IsEqualIID(iid, &IID_IObjectWithSite) && (m->ifaces & M_OWS)) *out = &m->ows;
    else if (IsEqualIID(iid, &IID_IServiceProvider) && (m->ifaces & M_SP)) *out = &m->sp;
    else if (IsEqualIID(iid, &IID_IOleWindow) && (m->ifaces & M_OW)) *out = &m->ow;
    else if (IsEqualIID(iid, &IID_IPersist) && (m->ifaces & M_PS)) *out = &m->ps;
    else if (IsEqualIID(iid, &IID_IOleCommandTarget) && (m->ifaces & M_CT)) *out = &m->ct;
    else if (IsEqualIID(iid, &IID_IPropertyBag) && (m->ifaces & M_PB)) *out = &m->pb;
    else if (IsEqualIID(iid, &IID_IConnectionPointContainer) && (m->ifaces & M_CPC)) *out = &m->cpc;
    else if (IsEqualIID(iid, &IID_IDispatch) && (m->ifaces & M_DISP)) *out = &m->disp;
    else if (IsEqualIID(iid, &DIID_mock) && (m->ifaces & M_DIID)) { *out = &m->disp; m->diid_qis++; }
    if (!*out) return E_NOINTERFACE;
    m->ref++;
    return S_OK;
}
#define MOCK_IUNK(pfx, field) \
    static HRESULT WINAPI pfx##_qi(void *p, REFIID iid, void **out) { return mock_qi(MOCK(p, field), iid, out); } \
    static ULONG WINAPI pfx##_addref(void *p) { return ++MOCK(p, field)->ref; } \
    static ULONG WINAPI pfx##_release(void *p) { return --MOCK(p, field)->ref; }
MOCK_IUNK(ows, ows) MOCK_IUNK(sp, sp) MOCK_IUNK(ow, ow) MOCK_IUNK(ps, ps) MOCK_IUNK(ct, ct) MOCK_IUNK(pb, pb) MOCK_IUNK(cpc, cpc)
MOCK_IUNK(cp, cp) MOCK_IUNK(disp, disp)
static HRESULT WINAPI ows_SetSite(IObjectWithSite *p, IUnknown *s) { Mock *m = MOCK(p, ows); m->site = s; m->calls++; return S_OK; }
static HRESULT WINAPI ows_GetSite(IObjectWithSite *p, REFIID iid, void **out) { Mock *m = MOCK(p, ows); m->calls++; if (!m->site) { *out = NULL; return E_FAIL; } return IUnknown_QueryInterface(m->site, iid, out); }
static IObjectWithSiteVtbl ows_vtbl = { (void *)ows_qi, (void *)ows_addref, (void *)ows_release, ows_SetSite, ows_GetSite };
static HRESULT WINAPI sp_QueryService(IServiceProvider *p, REFGUID sid, REFIID iid, void **out)
{
    Mock *m = MOCK(p, sp); m->calls++;
    if (!IsEqualGUID(sid, &IID_IOleCommandTarget)) { *out = NULL; return E_NOINTERFACE; }
    return mock_qi(m, iid, out);
}
static IServiceProviderVtbl sp_vtbl = { (void *)sp_qi, (void *)sp_addref, (void *)sp_release, sp_QueryService };
static HRESULT WINAPI ow_GetWindow(IOleWindow *p, HWND *h) { MOCK(p, ow)->calls++; *h = (HWND)0x1234; return S_OK; }
static HRESULT WINAPI ow_CSH(IOleWindow *p, BOOL b) { (void)p; (void)b; return E_NOTIMPL; }
static IOleWindowVtbl ow_vtbl = { (void *)ow_qi, (void *)ow_addref, (void *)ow_release, ow_GetWindow, ow_CSH };
static const GUID mock_clsid = { 0x12345678, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
static HRESULT WINAPI ps_GetClassID(IPersist *p, CLSID *c) { MOCK(p, ps)->calls++; *c = mock_clsid; return 0x8fff2222; }
static IPersistVtbl ps_vtbl = { (void *)ps_qi, (void *)ps_addref, (void *)ps_release, ps_GetClassID };
static HRESULT WINAPI ct_QueryStatus(IOleCommandTarget *p, const GUID *g, ULONG n, OLECMD *c, OLECMDTEXT *t) { (void)g; (void)c; (void)t; Mock *m = MOCK(p, ct); m->calls++; m->last_args = (int)n; return S_OK; }
static HRESULT WINAPI ct_Exec(IOleCommandTarget *p, const GUID *g, DWORD id, DWORD opt, VARIANT *in, VARIANT *out) { (void)g; (void)opt; (void)in; (void)out; Mock *m = MOCK(p, ct); m->calls++; m->last_id = (int)id; return 0x7ff0; }
static IOleCommandTargetVtbl ct_vtbl = { (void *)ct_qi, (void *)ct_addref, (void *)ct_release, ct_QueryStatus, ct_Exec };
static HRESULT WINAPI pb_Read(IPropertyBag *p, LPCOLESTR name, VARIANT *v, IErrorLog *log)
{
    (void)log; Mock *m = MOCK(p, pb); m->calls++;
    if (wcscmp(name, L"val")) return E_FAIL;
    V_VT(v) = m->bag_vt; V_I4(v) = 0x55;
    return S_OK;
}
static HRESULT WINAPI pb_Write(IPropertyBag *p, LPCOLESTR n, VARIANT *v) { (void)p; (void)n; (void)v; return E_NOTIMPL; }
static IPropertyBagVtbl pb_vtbl = { (void *)pb_qi, (void *)pb_addref, (void *)pb_release, pb_Read, pb_Write };
static HRESULT WINAPI cpc_Enum(IConnectionPointContainer *p, IEnumConnectionPoints **e) { (void)p; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cpc_Find(IConnectionPointContainer *p, REFIID iid, IConnectionPoint **out)
{
    Mock *m = MOCK(p, cpc); (void)iid;
    *out = &m->cp; m->ref++;
    return S_OK;
}
static IConnectionPointContainerVtbl cpc_vtbl = { (void *)cpc_qi, (void *)cpc_addref, (void *)cpc_release, cpc_Enum, cpc_Find };
static HRESULT WINAPI cp_GetIface(IConnectionPoint *p, IID *iid) { Mock *m = MOCK(p, cp); if (!m->cp_iid) return E_NOTIMPL; *iid = *m->cp_iid; return S_OK; }
static HRESULT WINAPI cp_GetCPC(IConnectionPoint *p, IConnectionPointContainer **c) { (void)p; *c = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cp_Advise(IConnectionPoint *p, IUnknown *s, DWORD *cookie) { Mock *m = MOCK(p, cp); m->sink = s; IUnknown_AddRef(s); *cookie = 42; return S_OK; }
static HRESULT WINAPI cp_Unadvise(IConnectionPoint *p, DWORD cookie) { Mock *m = MOCK(p, cp); if (cookie != 42 || !m->sink) return CONNECT_E_NOCONNECTION; IUnknown_Release(m->sink); m->sink = NULL; return S_OK; }
static HRESULT WINAPI en_qi(IEnumConnections *p, REFIID iid, void **out) { (void)p; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI en_addref(IEnumConnections *p) { return ++MOCK(p, en)->ref; }
static ULONG WINAPI en_release(IEnumConnections *p) { return --MOCK(p, en)->ref; }
static HRESULT WINAPI en_Next(IEnumConnections *p, ULONG n, CONNECTDATA *cd, ULONG *got)
{
    Mock *m = MOCK(p, en); (void)n;
    if (m->en_pos++ || !m->sink) { *got = 0; return S_FALSE; }
    cd->pUnk = m->sink; IUnknown_AddRef(m->sink); cd->dwCookie = 42; *got = 1;
    return S_OK;
}
static HRESULT WINAPI en_Skip(IEnumConnections *p, ULONG n) { (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI en_Reset(IEnumConnections *p) { MOCK(p, en)->en_pos = 0; return S_OK; }
static HRESULT WINAPI en_Clone(IEnumConnections *p, IEnumConnections **c) { (void)p; *c = NULL; return E_NOTIMPL; }
static IEnumConnectionsVtbl en_vtbl = { en_qi, en_addref, en_release, en_Next, en_Skip, en_Reset, en_Clone };
static HRESULT WINAPI cp_Enum(IConnectionPoint *p, IEnumConnections **e) { Mock *m = MOCK(p, cp); m->en_pos = 0; *e = &m->en; m->ref++; return S_OK; }
static IConnectionPointVtbl cp_vtbl = { (void *)cp_qi, (void *)cp_addref, (void *)cp_release, cp_GetIface, cp_GetCPC, cp_Advise, cp_Unadvise, cp_Enum };
static HRESULT WINAPI disp_count(IDispatch *p, UINT *n) { (void)p; *n = 0; return S_OK; }
static HRESULT WINAPI disp_ti(IDispatch *p, UINT i, LCID l, ITypeInfo **t) { (void)p; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI disp_ids(IDispatch *p, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)p; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI disp_invoke(IDispatch *p, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *e, UINT *a)
{
    (void)r; (void)l; (void)res; (void)e; (void)a; Mock *m = MOCK(p, disp);
    m->calls++; m->last_id = id; m->last_args = dp ? (int)dp->cArgs : -1;
    return f == DISPATCH_METHOD ? S_OK : E_FAIL;
}
static IDispatchVtbl disp_vtbl = { (void *)disp_qi, (void *)disp_addref, (void *)disp_release, disp_count, disp_ti, disp_ids, disp_invoke };
static void mock_init(Mock *m, DWORD ifaces)
{
    memset(m, 0, sizeof *m);
    m->ows.lpVtbl = &ows_vtbl; m->sp.lpVtbl = &sp_vtbl; m->ow.lpVtbl = &ow_vtbl; m->ps.lpVtbl = &ps_vtbl; m->ct.lpVtbl = &ct_vtbl;
    m->pb.lpVtbl = &pb_vtbl; m->cpc.lpVtbl = &cpc_vtbl; m->cp.lpVtbl = &cp_vtbl; m->en.lpVtbl = &en_vtbl; m->disp.lpVtbl = &disp_vtbl;
    m->ref = 1; m->ifaces = ifaces; m->bag_vt = VT_I4;
}

/* an IStream without Stat (E_NOTIMPL) over a memory stream, counting reads and seeks */
typedef struct NoStat { IStream iface; IStream *inner; int reads, seeks, fail_read; } NoStat;
#define NS(p) ((NoStat *)(p))
static HRESULT WINAPI ns_qi(IStream *p, REFIID iid, void **out) { (void)iid; *out = p; return S_OK; }
static ULONG WINAPI ns_addref(IStream *p) { (void)p; return 2; }
static ULONG WINAPI ns_release(IStream *p) { (void)p; return 1; }
static HRESULT WINAPI ns_read(IStream *p, void *b, ULONG n, ULONG *got) { NS(p)->reads++; if (NS(p)->fail_read) return E_FAIL; return IStream_Read(NS(p)->inner, b, n, got); }
static HRESULT WINAPI ns_write(IStream *p, const void *b, ULONG n, ULONG *put) { return IStream_Write(NS(p)->inner, b, n, put); }
static HRESULT WINAPI ns_seek(IStream *p, LARGE_INTEGER o, DWORD w, ULARGE_INTEGER *np) { NS(p)->seeks++; return IStream_Seek(NS(p)->inner, o, w, np); }
static HRESULT WINAPI ns_setsize(IStream *p, ULARGE_INTEGER n) { (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ns_copyto(IStream *p, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)p; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ns_commit(IStream *p, DWORD f) { (void)p; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ns_revert(IStream *p) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI ns_lock(IStream *p, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)p; (void)o; (void)n; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ns_stat(IStream *p, STATSTG *st, DWORD f) { (void)p; (void)st; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ns_clone(IStream *p, IStream **c) { (void)p; *c = NULL; return E_NOTIMPL; }
static IStreamVtbl ns_vtbl = { ns_qi, ns_addref, ns_release, ns_read, ns_write, ns_seek, ns_setsize, ns_copyto, ns_commit, ns_revert, ns_lock, ns_lock, ns_stat, ns_clone };
static void nostat_init(NoStat *ns, const char *data, UINT n)
{
    memset(ns, 0, sizeof *ns);
    ns->iface.lpVtbl = &ns_vtbl;
    ns->inner = SHCreateMemStream((const BYTE *)data, n);
}

/* UrlEscape/UrlCanonicalize/UrlCombine/UrlHash/HashData/UrlFixupW (canonicalize, combine and the
 * hashes were missing: imports returned 0). Expected values: Wine's url.c tables (Windows-verified). */
static void check_canon(int line, const char *url, DWORD flags, const char *expect)
{
    char a[512]; WCHAR w[512], uw[512], ew[512]; DWORD n = sizeof a; HRESULT hr;
    hr = UrlCanonicalizeA(url, a, &n, flags);
    if (hr != S_OK || strcmp(a, expect) || n != strlen(expect)) { printf("FAIL line %d: UrlCanonicalizeA(\"%s\", %#lx) = %#lx \"%s\", want \"%s\"\n", line, url, flags, hr, a, expect); fails++; }
    MultiByteToWideChar(CP_ACP, 0, url, -1, uw, 512); MultiByteToWideChar(CP_ACP, 0, expect, -1, ew, 512);
    n = 512; hr = UrlCanonicalizeW(uw, w, &n, flags);
    if (hr != S_OK || wcscmp(w, ew) || n != wcslen(ew)) { printf("FAIL line %d: UrlCanonicalizeW(\"%s\", %#lx) = %#lx\n", line, url, flags, hr); fails++; }
}
#define CANON(u, f, e) check_canon(__LINE__, u, f, e)
static void check_combine(int line, const char *base, const char *rel, DWORD flags, const char *expect)
{
    char a[512]; WCHAR w[512], bw[512], rw[512], ew[512]; DWORD n = sizeof a; HRESULT hr;
    hr = UrlCombineA(base, rel, a, &n, flags);
    if (hr != S_OK || strcmp(a, expect) || n != strlen(expect)) { printf("FAIL line %d: UrlCombineA(\"%s\", \"%s\", %#lx) = %#lx \"%s\", want \"%s\"\n", line, base, rel, flags, hr, a, expect); fails++; }
    MultiByteToWideChar(CP_ACP, 0, base, -1, bw, 512); MultiByteToWideChar(CP_ACP, 0, rel, -1, rw, 512); MultiByteToWideChar(CP_ACP, 0, expect, -1, ew, 512);
    n = 512; hr = UrlCombineW(bw, rw, w, &n, flags);
    if (hr != S_OK || wcscmp(w, ew) || n != wcslen(ew)) { printf("FAIL line %d: UrlCombineW(\"%s\", \"%s\", %#lx) = %#lx\n", line, base, rel, flags, hr); fails++; }
}
#define COMBINE(b, r, f, e) check_combine(__LINE__, b, r, f, e)
static void check_escape(int line, const char *url, DWORD flags, const char *expect)
{
    char a[512]; WCHAR w[512], uw[512], ew[512]; DWORD n = sizeof a; HRESULT hr;
    hr = UrlEscapeA(url, a, &n, flags);
    if (hr != S_OK || strcmp(a, expect) || n != strlen(expect)) { printf("FAIL line %d: UrlEscapeA(\"%s\", %#lx) = %#lx \"%s\", want \"%s\"\n", line, url, flags, hr, a, expect); fails++; }
    MultiByteToWideChar(CP_ACP, 0, url, -1, uw, 512); MultiByteToWideChar(CP_ACP, 0, expect, -1, ew, 512);
    n = 512; hr = UrlEscapeW(uw, w, &n, flags);
    if (hr != S_OK || wcscmp(w, ew) || n != wcslen(ew)) { printf("FAIL line %d: UrlEscapeW(\"%s\", %#lx) = %#lx\n", line, url, flags, hr); fails++; }
}
#define ESCAPE(u, f, e) check_escape(__LINE__, u, f, e)

static void test_url_canon(void)
{
    char a[512]; WCHAR w[512]; DWORD n; HRESULT hr;
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    HRESULT (WINAPI *pUrlFixupW)(const WCHAR *, WCHAR *, DWORD) = (void *)GetProcAddress(shl, "UrlFixupW");
    CHECK(pUrlFixupW != NULL);

    /* UrlEscape: per-scheme rules for '/', '?', '#', '\' and the slashes after "file:" */
    ESCAPE("http://www.winehq.org/tests1\n", 0, "http://www.winehq.org/tests1%0A");
    ESCAPE("http://www.winehq.org/tests3\r", URL_ESCAPE_SPACES_ONLY | URL_ESCAPE_UNSAFE, "http://www.winehq.org/tests3\r");
    ESCAPE("file://////foo/bar\\baz", 0, "file://foo/bar/baz");
    ESCAPE("file:///foo/bar\\baz", 0, "file:///foo/bar/baz");
    ESCAPE("file://loCalHost/foo/bar\\baz", 0, "file:///foo/bar/baz");
    ESCAPE("file:/foo/bar\\baz", 0, "file:///foo/bar/baz");
    ESCAPE("file:foo/bar\\baz", 0, "file:foo/bar/baz");
    ESCAPE("file:///f oo/b?a r\\baz", 0, "file:///f%20oo/b?a r\\baz");
    ESCAPE("file:///foo/b#a r\\baz", 0, "file:///foo/b%23a%20r/baz");
    ESCAPE("file:///f o^&`{}|][\"<>\\%o/b#a r\\baz", 0, "file:///f%20o%5E%26%60%7B%7D%7C%5D%5B%22%3C%3E/%o/b%23a%20r/baz");
    ESCAPE("file:///f o%o/b?a r\\b%az", URL_ESCAPE_PERCENT, "file:///f%20o%25o/b?a r\\b%az");
    ESCAPE("file:/foo/bar\\baz", URL_ESCAPE_SEGMENT_ONLY, "file:%2Ffoo%2Fbar%5Cbaz");
    ESCAPE("foo/b%ar\\ba?z\\", URL_ESCAPE_PERCENT | URL_ESCAPE_SEGMENT_ONLY, "foo%2Fb%25ar%5Cba%3Fz%5C");
    ESCAPE("/foo/bar\\ba#z\\", 0, "/foo/bar%5Cba#z\\");
    ESCAPE("/foo/%5C", URL_ESCAPE_PERCENT, "/foo/%255C");
    ESCAPE("http:foo/bar\\ba?z\\", 0, "http:foo%2Fbar%2Fba?z\\");
    ESCAPE("http:\\\\foo/bar\\baz", 0, "http://foo/bar/baz");
    ESCAPE("http:/fo ?o/b ar\\baz", 0, "http:/fo%20?o/b ar\\baz");
    ESCAPE("foo:foo/bar\\baz", 0, "foo:foo%2Fbar%5Cbaz");
    ESCAPE("foo:/foo/bar\\ba?\\z", 0, "foo:/foo/bar%5Cba?\\z");
    ESCAPE("mailto:fo/o@b\\%a?\\r.b#\\az", URL_ESCAPE_PERCENT, "mailto:fo%2Fo@b%5C%25a%3F%5Cr.b%23%5Caz");
    ESCAPE("ftp:fo/o@bar.baz/foo/bar", 0, "ftp:fo%2Fo@bar.baz%2Ffoo%2Fbar");
    ESCAPE("ftp://fo/o@bar.baz/fo#o\\bar", 0, "ftp://fo/o@bar.baz/fo#o\\bar");
    ESCAPE("ftp\x1f\1end/", 0, "ftp%1F%01end/");
    /* W: U+0080..U+00FF are escaped as one byte, higher characters are left alone (before: UTF-8 bytes) */
    n = 512; CHECK(UrlEscapeW(L"ftp\x1f\xff\xfa\x2122q/", w, &n, 0) == S_OK && WEQ(w, L"ftp%1F%FF%FA\x2122q/") && n == 15);
    /* URL_ESCAPE_AS_UTF8 (W only): UTF-8 bytes, U+FFFD for lone surrogates */
    n = 512; CHECK(UrlEscapeW(L"Ma\xdf \xd841\xdf0e", w, &n, URL_ESCAPE_AS_UTF8) == S_OK && WEQ(w, L"Ma%C3%9F%20%F0%A0%9C%8E"));
    n = 512; CHECK(UrlEscapeW(L"\xd85eQ\xdc00", w, &n, URL_ESCAPE_AS_UTF8) == S_OK && WEQ(w, L"%EF%BF%BDQ%EF%BF%BD"));
    n = 512; CHECK(UrlEscapeW(L"&/?#", w, &n, URL_ESCAPE_AS_UTF8) == S_OK && WEQ(w, L"%26/?#"));
    /* A: through the ANSI code page, 0x80 is U+20AC and stays (Windows 11, shlwapi:1066) */
    n = sizeof a; CHECK(UrlEscapeA("/\xc3\xa4 \x80", a, &n, 0) == S_OK && !strcmp(a, "/%C3%A4%20\x80") && n == 11);
    /* errors: NULL/zero-sized buffers; too small gives the size with the NUL and leaves the buffer alone */
    n = 0; CHECK(UrlEscapeA("/a b", a, &n, URL_ESCAPE_SPACES_ONLY) == E_INVALIDARG && n == 0);
    n = 1; CHECK(UrlEscapeA("/a b", NULL, &n, URL_ESCAPE_SPACES_ONLY) == E_INVALIDARG && n == 1);
    CHECK(UrlEscapeA("/a b", a, NULL, 0) == E_INVALIDARG && UrlEscapeW(NULL, w, &n, 0) == E_INVALIDARG);
    n = 1; a[0] = 127; CHECK(UrlEscapeA("/a b", a, &n, URL_ESCAPE_SPACES_ONLY) == E_POINTER && n == 7 && a[0] == 127);
    n = 1; a[0] = 127; CHECK(UrlEscapeA("/a b", a, &n, URL_ESCAPE_AS_UTF8) == E_NOTIMPL && n == 1 && a[0] == 127);
    n = 1; w[0] = 0; CHECK(UrlEscapeW(L"/test", w, &n, URL_ESCAPE_SPACES_ONLY) == E_POINTER && n == 6);
    /* in place (same buffer) */
    wcscpy(w, L"foo bar"); n = 10; CHECK(UrlEscapeW(w, w, &n, URL_ESCAPE_SPACES_ONLY) == S_OK && n == 9 && WEQ(w, L"foo%20bar"));

    /* UrlUnescapeW URL_UNESCAPE_AS_UTF8: a truncated sequence is one U+FFFD, a stray continuation one each */
    wcscpy(w, L"%E4%AD%E6%96%87/%G4%B8%AD/%F0%9F%8D%B7"); n = 512;
    { WCHAR o[64]; CHECK(UrlUnescapeW(w, o, &n, URL_UNESCAPE_AS_UTF8) == S_OK && WEQ(o, L"\xfffd\x6587/%G4\xfffd\xfffd/\xd83c\xdf77") && n == 11); }
    n = 3; { WCHAR o[64]; CHECK(UrlUnescapeW(w, o, &n, URL_UNESCAPE_AS_UTF8) == E_POINTER && n == 12); }

    /* UrlCanonicalize: unknown schemes */
    CANON("//", 0, "///");
    CANON("//a", 0, "//a/");
    CANON("//./a", 0, "//./a");
    CANON("//a/..", 0, "//a/../");   /* ".." never undoes the host */
    CANON("//a/b/../../../c", 0, "//a/../../c");
    CANON("wine://a/b/../c", 0, "wine://a/c");
    CANON("wine://a/../..", 0, "wine://a/../../");
    CANON("wine://a/./b", URL_DONT_SIMPLIFY, "wine://a/./b");
    CANON("wine:a/./b/../c", 0, "wine:a/./b/../c");
    /* http-like: lower-case host, backslashes become slashes, ".." stops at the root */
    CANON("hTtP://A/b/../../C", 0, "http://a/C");
    CANON("http://www.winehq.org/tests/../tests/", 0, "http://www.winehq.org/tests/");
    CANON("http://www.winehq.org/a/./b/c/..#x?y", 0, "http://www.winehq.org/a/b/#x?y");
    CANON("fTP://A/B\\./C", 0, "ftp://a/B\\C");
    CANON("http://www.winehq.org/tests\\../#example", 0, "http://www.winehq.org/#example");
    CANON("http://www.winehq.org/test a", URL_ESCAPE_UNSAFE, "http://www.winehq.org/test%20a");
    CANON("http://www.winehq.org/test%20a", URL_UNESCAPE, "http://www.winehq.org/test a");
    CANON("http://www.winehq.org/test a?b c", URL_ESCAPE_SPACES_ONLY | URL_DONT_ESCAPE_EXTRA_INFO, "http://www.winehq.org/test%20a?b c");
    CANON("http://www.winehq.org/test a?b c", URL_ESCAPE_UNSAFE | URL_DONT_ESCAPE_EXTRA_INFO, "http://www.winehq.org/test%20a?b c");
    /* opaque schemes are left alone after the scheme */
    CANON("aBoUT://A/B/./", 0, "about://A/B/./");
    CANON("mailto:a/../b", 0, "mailto:a/../b");
    /* mk: "@progid/" is the root */
    CANON("mk:@MSITStore:dir/test.chm::/file.html/../..", 0, "mk:@MSITStore:dir/");
    CANON("mK://..", 0, "mk:/");
    /* file: DOS paths, UNC paths, the path-style flags */
    CANON("c:\\dir\\a b.txt", 0, "file:///c:/dir/a%20b.txt");
    CANON("\\\\host\\share\\a%b", 0, "file://host/share/a%25b");
    CANON("file:///c:/dir/./a/../b.txt", 0, "file:///c:/dir/b.txt");
    CANON("file:///c:/dir/a%20b.txt", URL_FILE_USE_PATHURL, "file://c:\\dir\\a b.txt");
    CANON("file://localhost/c:/a/b", URL_FILE_USE_PATHURL, "file://c:\\a\\b");
    CANON("file://host/share/x", URL_FILE_USE_PATHURL, "file://\\\\host\\share\\x");
    CANON("file:///c:/a/b.htm#frag/x", 0, "file:///c:/a/b.htm#frag/x");
    CANON("file:///c:/a#b/../c", 0, "file:///c:/c");
    /* whitespace: tabs and line breaks anywhere, C0 and spaces at both ends */
    CANON(" \t\n\rwi\t\n\rne\t\n\r:\t\n\r/\t\n\r/\t\n\r./../a/.\t\n\r./ \t\n\r", 0, "wine://./../");
    CANON(" wine ://./..", 0, "wine :/");
    CANON("\x7f/\a/\v/\x01/\x1f/\x80", 0, "\x7f/\a/\v/\x01/\x1f/\x80");   /* A: bytes kept exactly */
    CANON("/uri-res/N2R?urn:sha1:B3K", URL_DONT_ESCAPE_EXTRA_INFO | URL_WININET_COMPATIBILITY, "/uri-res/N2R?urn:sha1:B3K");
    /* errors and sizes */
    n = 512; CHECK(UrlCanonicalizeA(NULL, a, &n, 0) == E_INVALIDARG && n == 512);
    CHECK(UrlCanonicalizeA("http://x/", NULL, &n, 0) == E_INVALIDARG && UrlCanonicalizeW(L"http://x/", w, NULL, 0) == E_INVALIDARG);
    n = 0; CHECK(UrlCanonicalizeW(L"http://x/", w, &n, 0) == E_INVALIDARG && n == 0);
    n = 9; strcpy(a, "####"); CHECK(UrlCanonicalizeA("http://x/", a, &n, URL_ESCAPE_UNSAFE) == E_POINTER && n == 10 && !strcmp(a, "####"));
    n = 10; CHECK(UrlCanonicalizeA("http://x/", a, &n, URL_ESCAPE_UNSAFE) == S_OK && n == 9 && !strcmp(a, "http://x/"));
    n = 512; a[0] = 'x'; CHECK(UrlCanonicalizeA("", a, &n, 0) == S_OK && !a[0]);
    n = 512; CHECK(UrlCanonicalizeW(L"f\xe8ve://./..", w, &n, 0) == S_OK && WEQ(w, L"f\xe8ve:/") && n == 6);   /* ASCII-only schemes */

    /* review L1: a long path-style file URL stays linear (bug: a full '#' search per separator,
     * 480 ms for 40 KB); a '#' after ".htm" still switches the remaining separators to '/' */
    {
        static char big[40016]; static char bigout[40100]; DWORD t0, ms; int i;
        strcpy(big, "file:///c:/");
        for (i = 11; i < 40000; i += 2) { big[i] = 'a'; big[i + 1] = '/'; }
        big[40000] = 0;
        n = sizeof bigout; t0 = GetTickCount();
        CHECK(UrlCanonicalizeA(big, bigout, &n, URL_FILE_USE_PATHURL) == S_OK);
        ms = GetTickCount() - t0;
        CHECK(ms < 100 && !strncmp(bigout, "file://c:\\a\\a\\a", 15) && n > 39000);
    }
    CANON("file:///c:/a/b.htm#x/y/z", URL_WININET_COMPATIBILITY, "file://c:\\a\\b.htm#x/y/z");
    CANON("file://a/#c/../d/e", URL_FILE_USE_PATHURL, "file://\\\\a\\d\\e");   /* a '#' removed by ".." no longer counts */

    /* UrlCombine */
    COMBINE("http://www.winehq.org/tests/", "../tests3", 0, "http://www.winehq.org/tests3");
    COMBINE("http://www.winehq.org/tests", "../tests2", 0, "http://www.winehq.org/tests2");
    COMBINE("https://sub.host.net/", "../next.html", 0, "https://sub.host.net/next.html");
    COMBINE("https://sub.host.net/", "../next.html", URL_DONT_SIMPLIFY, "https://sub.host.net/../next.html");
    COMBINE("http://www.winehq.org/tests/../tests/", "/tests6/..", 0, "http://www.winehq.org/");
    COMBINE("http://www.winehq.org/tests/?query=x&return=y", "tests8", 0, "http://www.winehq.org/tests/tests8");
    COMBINE("http://www.winehq.org/tests/../tests/", "/tests10/..", URL_DONT_SIMPLIFY, "http://www.winehq.org/tests10/..");
    COMBINE("http://www.winehq.org/test13#aaa", "#bbb", 0, "http://www.winehq.org/test13#bbb");
    COMBINE("file:///C:\\dir\\file.txt#hash\\hash", "test.txt", 0, "file:///C:/dir/file.txt#hash/test.txt");
    COMBINE("file:///C:\\dir\\file.html#hash\\hash", "test.html", 0, "file:///C:/dir/test.html");
    COMBINE("C:\\winehq\\winehq.txt", "C:\\Test\\test.txt", 0, "file:///C:/Test/test.txt");
    COMBINE("xxx:@MSITStore:file.chm/file.html", "dir/file", 0, "xxx:dir/file");
    COMBINE("mk:@MSITStore:file.chm::/file.html", "/dir/file", 0, "mk:@MSITStore:file.chm::/dir/file");
    COMBINE("mk:@MSITStore:file.chm::/file.html", "mk:@MSITStore:file.chm::/dir/file", 0, "mk:@MSITStore:file.chm::/dir/file");
    COMBINE("mk:@MSITStore:dir/test.chm::dir/dir2/index.html", "../image.jpg", 0, "mk:@MSITStore:dir/test.chm::dir/image.jpg");
    COMBINE("Foo:/today/", "fOo:calendar", 0, "foo:/today/calendar");
    COMBINE("c:\\test\\", "\\\\share\\file.txt", 0, "file://share/file.txt");
    COMBINE("outbind://xxxxxxxxx", "http://wine4/dir", URL_PLUGGABLE_PROTOCOL, "http://wine4/dir");
    COMBINE("ftp://xxxxxxxxx/", "xXx:wine19/dir", URL_PLUGGABLE_PROTOCOL, "xxx:wine19/dir");
    COMBINE("file:///c:/dir/file.txt", "index.html?test=c:/abc", URL_ESCAPE_SPACES_ONLY | URL_DONT_ESCAPE_EXTRA_INFO, "file:///c:/dir/index.html?test=c:/abc");
    /* Scheme-less root-relative & protocol-relative bases (Pack 39 fuzz.shl) */
    COMBINE("/abs/path?a=b%20c", "../rel/page.html", 0, "/rel/page.html");
    COMBINE("/abs/path?a=b%20c", "?x=1", 0, "/abs/path?x=1");
    COMBINE("/abs/path?a=b%20c", "#sec", 0, "/abs/path?a=b%20c#sec");
    COMBINE("/dir/a\\b", "../page.html", 0, "/page.html");
    COMBINE("//server/dir/file", "/other.html", 0, "//server/other.html");
    COMBINE("//server/dir/file", "page.html", 0, "//server/dir/page.html");
    CHECK(UrlCombineA("http://base/", "relative", NULL, NULL, 0) == E_INVALIDARG && UrlCombineW(NULL, L"x", w, &n, 0) == E_INVALIDARG);
    n = 0; CHECK(UrlCombineA("http://base/", "relative", NULL, &n, 0) == E_POINTER && n == 21);
    n = 20; strcpy(a, "x"); CHECK(UrlCombineA("http://base/", "relative", a, &n, 0) == E_POINTER && n == 21 && !strcmp(a, "x"));
    n = 21; CHECK(UrlCombineA("http://base/", "relative", a, &n, 0) == S_OK && n == 20 && !strcmp(a, "http://base/relative"));
    n = 20; wcscpy(w, L"x"); CHECK(UrlCombineW(L"http://base/", L"relative", w, &n, 0) == E_POINTER && n == 21 && WEQ(w, L"x"));
    /* review M1: a zero-length buffer is never written (bug: bumped to 1, S_OK and a NUL stored), and a
     * NULL buffer with a count is E_POINTER with the size (bug: S_OK, nothing written) */
    n = 0; w[0] = 'q'; CHECK(UrlCombineW(L"nobase", L"", w, &n, 0) == E_POINTER && n == 1 && w[0] == 'q');
    n = 0; a[0] = 'q'; CHECK(UrlCombineA("nobase", "", a, &n, 0) == E_POINTER && n == 1 && a[0] == 'q');
    n = 64; CHECK(UrlCombineW(L"http://a/b", L"c", NULL, &n, 0) == E_POINTER && n == 11);
    n = 64; CHECK(UrlCombineA("http://a/b", "c", NULL, &n, 0) == E_POINTER && n == 11);

    /* HashData: Pearson hash with Windows' table */
    {
        BYTE in[16] = { 0x51, 0x33, 0x4F, 0xA7, 0x45, 0x15, 0xF0, 0x52, 0x90, 0x2B, 0xE7, 0xF5, 0xFD, 0xE1, 0xA6, 0xA7 }, out[32];
        static const BYTE e2[] = { 0x54, 0x9C, 0x92, 0x55, 0xCD, 0x82, 0xFF, 0xA1, 0x8E, 0x0F, 0xCF, 0x93, 0x14, 0xAA, 0xE3, 0x2D,
                                   0x47, 0xFC, 0x80, 0xB8, 0xD0, 0x49, 0xE6, 0x13, 0x2A, 0x30, 0x51, 0x8D, 0xF9, 0x4B, 0x07, 0xA6 };
        static const BYTE e3[] = { 0x2B, 0xDC, 0x9A, 0x1B, 0xF0, 0x5A, 0xF9, 0xC6, 0xBE, 0x94, 0x6D, 0xF3, 0x33, 0xC1, 0x36, 0x07 };
        CHECK(HashData(in, 16, out, 16) == S_OK && !memcmp(out, e2, 16));
        CHECK(HashData(in, 16, out, 32) == S_OK && !memcmp(out, e2, 32));
        CHECK(HashData(in, 8, out, 16) == S_OK && !memcmp(out, e3, 16));
        CHECK(HashData(NULL, 0, NULL, 0) == E_INVALIDARG && HashData(in, 0, NULL, 0) == E_INVALIDARG && HashData(NULL, 0, out, 0) == E_INVALIDARG);
        memset(out, 0xff, sizeof out);
        CHECK(HashData(in, 0, out, 0) == S_OK && out[0] == 0xff && HashData((BYTE *)0xdeadbeef, 0, (BYTE *)0xdeadbeef, 0) == S_OK);
        CHECK(HashData(in, 0, out, 2) == S_OK && out[0] == 0 && out[1] == 1);   /* no input: the indices */
    }
    /* UrlHash: A and W agree */
    {
        DWORD h1 = 0, h2 = 1;
        CHECK(UrlHashA("http://www.winehq.org/tests?date=10/10/1923", (BYTE *)&h1, 4) == S_OK);
        CHECK(UrlHashW(L"http://www.winehq.org/tests?date=10/10/1923", (BYTE *)&h2, 4) == S_OK && h1 == h2 && h1);
        CHECK(UrlHashA(NULL, (BYTE *)&h1, 4) == E_INVALIDARG && UrlHashW(L"x", NULL, 4) == E_INVALIDARG);
    }
    /* UrlFixupW: misspelt schemes */
    n = 0;
    CHECK(pUrlFixupW(L"htttp://x/", w, 64) == S_OK && WEQ(w, L"http://x/"));
    CHECK(pUrlFixupW(L"htps://x/", w, 64) == S_OK && WEQ(w, L"https://x/"));
    CHECK(pUrlFixupW(L"http://x/", w, 64) == S_OK && WEQ(w, L"http://x/"));
    CHECK(pUrlFixupW(L"zzz://x/", w, 64) == S_FALSE && WEQ(w, L"zzz://x/"));
    CHECK(pUrlFixupW(NULL, w, 64) == E_INVALIDARG && pUrlFixupW(L"http://x/", w, 5) == E_POINTER);
}

/* SHOpenRegStream2/SHOpenRegStream (missing before: imports returned 0) and shell32 #85 */
static void test_reg_streams(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll"), sh32 = LoadLibraryA("shell32.dll");
    IStream *(WINAPI *pOpen2W)(HKEY, const WCHAR *, const WCHAR *, DWORD) = (void *)GetProcAddress(shl, "SHOpenRegStream2W");
    IStream *(WINAPI *pOpen2A)(HKEY, const char *, const char *, DWORD) = (void *)GetProcAddress(shl, "SHOpenRegStream2A");
    IStream *(WINAPI *pOpenW)(HKEY, const WCHAR *, const WCHAR *, DWORD) = (void *)GetProcAddress(shl, "SHOpenRegStreamW");
    IStream *(WINAPI *pOpenA)(HKEY, const char *, const char *, DWORD) = (void *)GetProcAddress(shl, "SHOpenRegStreamA");
    IStream *(WINAPI *pOpenRegStream)(HKEY, const char *, const char *, DWORD) = (void *)GetProcAddress(sh32, (const char *)85);
    const WCHAR *key = L"Software\\TitaniaRegStream";
    IStream *st, *st2; char buf[16]; ULONG got; DWORD t, n; BYTE data[16]; STATSTG ss; LARGE_INTEGER zero = { 0 }; ULARGE_INTEGER pos;
    CHECK(pOpen2W && pOpen2A && pOpenW && pOpenA && pOpenRegStream);
    if (!pOpen2W || !pOpen2A || !pOpenW || !pOpenA || !pOpenRegStream) return;
    RegDeleteTreeW(HKEY_CURRENT_USER, key); RegDeleteKeyW(HKEY_CURRENT_USER, key);

    /* read-only on a missing key: NULL (2) or the dummy stream (SHOpenRegStream), which never goes away */
    CHECK(pOpen2W(HKEY_CURRENT_USER, key, L"V", STGM_READ) == NULL);
    st = pOpenW(HKEY_CURRENT_USER, key, L"V", STGM_READ);
    CHECK(st != NULL && pOpenA(HKEY_CURRENT_USER, "Software\\TitaniaRegStream", "V", STGM_READ) == st);
    if (st) {
        got = 5; CHECK(IStream_Read(st, buf, 4, &got) == E_NOTIMPL && got == 0);
        CHECK(IStream_AddRef(st) == 2 && IStream_Release(st) == 1 && IStream_Release(st) == 1);
    }
    CHECK(RegOpenKeyW(HKEY_CURRENT_USER, key, (HKEY *)&st2) == ERROR_FILE_NOT_FOUND);   /* read mode does not create the key */

    /* write: the key is created, the bytes become a REG_BINARY value at the final Release */
    st = pOpen2W(HKEY_CURRENT_USER, key, L"V", STGM_WRITE);
    CHECK(st != NULL);
    if (!st) return;
    CHECK(IStream_Write(st, "abcd", 4, &got) == S_OK && got == 4);
    n = sizeof data; CHECK(RegGetValueW(HKEY_CURRENT_USER, key, L"V", RRF_RT_ANY, &t, data, &n) == ERROR_FILE_NOT_FOUND);   /* not yet */
    IStream_AddRef(st);
    CHECK(IStream_Release(st) == 1);
    n = sizeof data; CHECK(RegGetValueW(HKEY_CURRENT_USER, key, L"V", RRF_RT_ANY, &t, data, &n) == ERROR_FILE_NOT_FOUND);   /* still referenced */
    CHECK(IStream_Release(st) == 0);
    n = sizeof data; CHECK(RegGetValueW(HKEY_CURRENT_USER, key, L"V", RRF_RT_ANY, &t, data, &n) == 0 && t == REG_BINARY && n == 4 && !memcmp(data, "abcd", 4));

    /* read: the value's bytes; the stream is a memory stream (seek, stat), writes do not go back */
    st = pOpen2A(HKEY_CURRENT_USER, "Software\\TitaniaRegStream", "V", STGM_READ);
    CHECK(st != NULL);
    if (st) {
        memset(buf, 0, sizeof buf);
        CHECK(IStream_Read(st, buf, 8, &got) == S_OK && got == 4 && !memcmp(buf, "abcd", 4));
        CHECK(IStream_Read(st, buf, 8, &got) == S_FALSE && got == 0);
        CHECK(IStream_Stat(st, &ss, STATFLAG_NONAME) == S_OK && ss.cbSize.QuadPart == 4 && ss.type == STGTY_STREAM);
        CHECK(IStream_Seek(st, zero, STREAM_SEEK_SET, &pos) == S_OK && pos.QuadPart == 0);
        CHECK(IStream_Write(st, "zz", 2, &got) == S_OK);
        CHECK(IStream_Release(st) == 0);
    }
    n = sizeof data; CHECK(RegGetValueW(HKEY_CURRENT_USER, key, L"V", RRF_RT_ANY, &t, data, &n) == 0 && n == 4 && !memcmp(data, "abcd", 4));

    /* read-write: starts with the value, appends, writes back; a write-only stream starts empty */
    st = pOpenRegStream(HKEY_CURRENT_USER, "Software\\TitaniaRegStream", "V", STGM_READWRITE);
    CHECK(st != NULL);
    if (st) {
        LARGE_INTEGER end = { 0 };
        CHECK(IStream_Seek(st, end, STREAM_SEEK_END, &pos) == S_OK && pos.QuadPart == 4);
        CHECK(IStream_Write(st, "ef", 2, &got) == S_OK && IStream_Release(st) == 0);
    }
    n = sizeof data; CHECK(RegGetValueW(HKEY_CURRENT_USER, key, L"V", RRF_RT_ANY, &t, data, &n) == 0 && n == 6 && !memcmp(data, "abcdef", 6));
    st = pOpen2W(HKEY_CURRENT_USER, key, L"V", STGM_WRITE);
    CHECK(st != NULL);
    if (st) { CHECK(IStream_Stat(st, &ss, STATFLAG_NONAME) == S_OK && ss.cbSize.QuadPart == 0); CHECK(IStream_Release(st) == 0); }
    /* an empty stream deletes the value */
    n = sizeof data; CHECK(RegGetValueW(HKEY_CURRENT_USER, key, L"V", RRF_RT_ANY, &t, data, &n) == ERROR_FILE_NOT_FOUND);
    /* NULL value name: the default value */
    st = pOpenW(HKEY_CURRENT_USER, key, NULL, STGM_READWRITE);
    CHECK(st != NULL && IStream_Write(st, "q", 1, &got) == S_OK && IStream_Release(st) == 0);
    n = sizeof data; CHECK(RegGetValueW(HKEY_CURRENT_USER, key, NULL, RRF_RT_ANY, &t, data, &n) == 0 && n == 1 && data[0] == 'q');
    /* a bad root key */
    CHECK(pOpen2W((HKEY)(ULONG_PTR)0xdead, L"x", L"V", STGM_READWRITE) == NULL);
    RegDeleteTreeW(HKEY_CURRENT_USER, key); RegDeleteKeyW(HKEY_CURRENT_USER, key);
}

/* data block lists, shlwapi ordinals 17-22 (missing before: GetProcAddress by ordinal failed) */
typedef struct { DWORD cbSize, dwSignature; } DBH_;
static void test_data_blocks(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    HRESULT (WINAPI *pWriteList)(IStream *, DBH_ *) = (void *)GetProcAddress(shl, (const char *)17);
    HRESULT (WINAPI *pReadList)(IStream *, DBH_ **) = (void *)GetProcAddress(shl, (const char *)18);
    void (WINAPI *pFreeList)(DBH_ *) = (void *)GetProcAddress(shl, (const char *)19);
    BOOL (WINAPI *pAdd)(DBH_ **, const DBH_ *) = (void *)GetProcAddress(shl, (const char *)20);
    BOOL (WINAPI *pRemove)(DBH_ **, DWORD) = (void *)GetProcAddress(shl, (const char *)21);
    DBH_ *(WINAPI *pFind)(DBH_ *, DWORD) = (void *)GetProcAddress(shl, (const char *)22);
    BYTE buf[64]; DBH_ *it = (DBH_ *)buf, *list = NULL, *f; IStream *st; ULONG got; LARGE_INTEGER zero = { 0 }; DWORD d;
    CHECK(pWriteList && pReadList && pFreeList && pAdd && pRemove && pFind);
    if (!pWriteList || !pReadList || !pFreeList || !pAdd || !pRemove || !pFind) return;
    /* an aligned item is stored as is; an odd-sized one inside a container (signature ~0) */
    for (int i = 0; i < 64; i++) buf[i] = (BYTE)i;
    it->cbSize = 16; it->dwSignature = 7;
    CHECK(pAdd(&list, it) && list && list->cbSize == 16 && list->dwSignature == 7);
    it->cbSize = 13; it->dwSignature = 9;
    CHECK(pAdd(&list, it));
    f = pFind(list, 9);
    CHECK(f && f->cbSize == 13 && f->dwSignature == 9 && f[-1].dwSignature == ~0u && f[-1].cbSize == 24 && ((BYTE *)f)[12] == 12);
    f = pFind(list, 7);
    CHECK(f == list && *(DWORD *)((BYTE *)list + 16 + 24) == 0 && LocalSize(list) >= 44);   /* terminated */
    CHECK(pFind(list, 8) == NULL && pFind(NULL, 7) == NULL);
    /* bad items: too small, the container signature, NULL */
    it->cbSize = 7; CHECK(!pAdd(&list, it) && pFind(list, 9)->cbSize == 13);
    it->cbSize = 44; it->dwSignature = ~0u; CHECK(!pAdd(&list, it));
    CHECK(!pAdd(NULL, it) && !pAdd(&list, NULL));
    it->cbSize = 0xfffffff0; it->dwSignature = 3; CHECK(!pAdd(&list, it));   /* size math must not wrap */
    /* write: each item without its container, then a zero DWORD; read it back */
    st = SHCreateMemStream(NULL, 0);
    CHECK(pWriteList(st, list) == S_OK);
    ULARGE_INTEGER sz; CHECK(IStream_Size(st, &sz) == S_OK && sz.QuadPart == 16 + 13 + 4);
    IStream_Reset(st);
    {
        DBH_ *l2 = NULL;
        CHECK(pReadList(st, &l2) == S_OK && l2 && pFind(l2, 7) && pFind(l2, 9) && pFind(l2, 9)->cbSize == 13 && ((BYTE *)pFind(l2, 9))[12] == 12);
        /* reading again into a list frees it first; at the end of the stream the result is empty and
         * the stream's short-read result (S_FALSE for a memory stream) comes back */
        CHECK(pReadList(st, &l2) == S_FALSE && l2 == NULL);
    }
    /* an item over 64 KB ends the list; the stream is put back before its size */
    IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
    d = 0x10000; IStream_Write(st, &d, 4, &got);
    IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
    {
        DBH_ *l2 = NULL; ULARGE_INTEGER pos;
        CHECK(pReadList(st, &l2) == S_OK && l2 == NULL);
        CHECK(IStream_Seek(st, zero, STREAM_SEEK_CUR, &pos) == S_OK && pos.QuadPart == 0);
    }
    IStream_Release(st);
    /* review M3: reading is linear in the item count (bug: quadratic, 80k items took about 4 s);
     * a ~0 signature is dropped as SHAddDataBlock drops it */
    {
        DWORD items = 80000, i, t0, ms; DBH_ *l2 = NULL, *p; BYTE rec[12]; ULONG cnt = 0;
        st = SHCreateMemStream(NULL, 0);
        for (i = 0; i < items; i++) { DWORD sz = (i % 3) ? 8 : 9, sig = i == 5 ? ~0u : i + 1; memcpy(rec, &sz, 4); memcpy(rec + 4, &sig, 4); rec[8] = (BYTE)i; IStream_Write(st, rec, sz, &got); }
        d = 0; IStream_Write(st, &d, 4, &got);
        IStream_Seek(st, zero, STREAM_SEEK_SET, NULL);
        t0 = GetTickCount();
        CHECK(pReadList(st, &l2) == S_OK && l2);
        ms = GetTickCount() - t0;
        CHECK(ms < 500);
        if (l2) {
            for (p = l2; p->cbSize; p = (DBH_ *)((BYTE *)p + p->cbSize)) cnt++;
            CHECK(cnt == items - 1 && pFind(l2, 6) == NULL && pFind(l2, 7) && pFind(l2, 1)->cbSize == 9 && ((BYTE *)pFind(l2, 1))[8] == 0);
            CHECK(LocalSize(l2) >= (SIZE_T)((BYTE *)p - (BYTE *)l2) + 4);
            pFreeList(l2);
        }
        IStream_Release(st);
    }
    CHECK(pWriteList(NULL, list) == E_INVALIDARG && pReadList(NULL, &list) == E_INVALIDARG);
    /* remove: the first match; removing the last item frees the list */
    CHECK(pRemove(&list, 7) && pFind(list, 7) == NULL && pFind(list, 9) && !pRemove(&list, 7));
    CHECK(pRemove(&list, 9) && list == NULL && !pRemove(&list, 9) && !pRemove(NULL, 9));
    pFreeList(NULL);
    it->cbSize = 8; it->dwSignature = 1; pAdd(&list, it);
    pFreeList(list);
}

/* Assoc*: AssocCreate/IQueryAssociations, AssocQueryString(ByKey), AssocQueryKey, AssocIsDangerous,
 * AssocGetPerceivedType (before: AssocQueryString always said "no association", the rest missing) */
static void set_sz(HKEY root, const char *key, const char *name, const char *val)
{
    HKEY k; RegCreateKeyExA(root, key, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    RegSetValueExA(k, name, 0, REG_SZ, (const BYTE *)val, (DWORD)strlen(val) + 1); RegCloseKey(k);
}
static void test_assoc(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    HRESULT (WINAPI *pAssocCreate)(CLSID, REFIID, void **) = (void *)GetProcAddress(shl, "AssocCreate");
    HRESULT (WINAPI *pByKeyW)(ASSOCF, ASSOCSTR, HKEY, const WCHAR *, WCHAR *, DWORD *) = (void *)GetProcAddress(shl, "AssocQueryStringByKeyW");
    BOOL (WINAPI *pIsDangerous)(const WCHAR *) = (void *)GetProcAddress(shl, "AssocIsDangerous");
    HRESULT (WINAPI *pPerceived)(const WCHAR *, PERCEIVED *, INT *, WCHAR **) = (void *)GetProcAddress(shl, "AssocGetPerceivedType");
    static const GUID clsid_qa = { 0xa07034fd, 0x6caa, 0x4954, { 0xac, 0x3f, 0x97, 0xa2, 0x72, 0x16, 0xf9, 0x8a } };
    static const GUID iid_qa = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe, 0xe6, 0x00, 0x00, 0xf8, 0x05, 0xca, 0x57 } };
    const HRESULT NO_ASSOC = HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION), NOT_FOUND = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    char self[MAX_PATH], cmd[MAX_PATH + 16], a[MAX_PATH]; WCHAR selfw[MAX_PATH], w[MAX_PATH]; DWORD n, d; HKEY k; HRESULT hr;
    CHECK(pAssocCreate && pByKeyW && pIsDangerous && pPerceived);
    if (!pAssocCreate || !pByKeyW || !pIsDangerous || !pPerceived) return;
    GetModuleFileNameA(NULL, self, MAX_PATH); GetModuleFileNameW(NULL, selfw, MAX_PATH);
    SHDeleteKeyA(HKEY_CLASSES_ROOT, ".ttassoc"); SHDeleteKeyA(HKEY_CLASSES_ROOT, "TitaniaAssoc.File"); SHDeleteKeyA(HKEY_CLASSES_ROOT, "Applications\\ttapp.exe");
    set_sz(HKEY_CLASSES_ROOT, ".ttassoc", NULL, "TitaniaAssoc.File");
    set_sz(HKEY_CLASSES_ROOT, ".ttassoc", "Content Type", "text/x-titania");
    set_sz(HKEY_CLASSES_ROOT, ".ttassoc", "PerceivedType", "text");
    set_sz(HKEY_CLASSES_ROOT, "TitaniaAssoc.File", NULL, "Titania Test Document");
    set_sz(HKEY_CLASSES_ROOT, "TitaniaAssoc.File\\DefaultIcon", NULL, "ttapp.dll,3");
    set_sz(HKEY_CLASSES_ROOT, "TitaniaAssoc.File\\shell", NULL, "nothere, edit,open");
    sprintf(cmd, "\"%s\" \"%%1\"", self);
    set_sz(HKEY_CLASSES_ROOT, "TitaniaAssoc.File\\shell\\open\\command", NULL, cmd);
    set_sz(HKEY_CLASSES_ROOT, "TitaniaAssoc.File\\shell\\edit\\command", NULL, "editor.exe /e %1");
    set_sz(HKEY_CLASSES_ROOT, "TitaniaAssoc.File\\shell\\edit\\ddeexec", NULL, "[open(\"%1\")]");
    set_sz(HKEY_CLASSES_ROOT, "Applications\\ttapp.exe", "FriendlyAppName", "Titania App");
    set_sz(HKEY_CLASSES_ROOT, "Applications\\ttapp.exe\\shell\\open\\command", NULL, "ttapp.exe %1");
    RegCreateKeyA(HKEY_CLASSES_ROOT, "TitaniaAssoc.File", &k); d = 0x20000; RegSetValueExA(k, "EditFlags", 0, REG_DWORD, (BYTE *)&d, 4); RegCloseKey(k);

    /* the default verb: the first existing entry of shell's list ("nothere" is skipped) */
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_COMMAND, L".ttassoc", NULL, w, &n) == S_OK && WEQ(w, L"editor.exe /e %1") && n == 17);
    n = MAX_PATH; CHECK(AssocQueryStringA(0, ASSOCSTR_COMMAND, ".ttassoc", "open", a, &n) == S_OK && !strcmp(a, cmd) && n == strlen(cmd) + 1);
    /* the executable: the quoted path when it exists; missing exe -> CO_E_APPNOTFOUND (Win11 26100, sweep120_win26100_{x64,x86}.tsv) */
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".ttassoc", L"open", w, &n) == S_OK && !lstrcmpiW(w, selfw) && n == wcslen(selfw) + 1);
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".ttassoc", L"edit", w, &n) == CO_E_APPNOTFOUND);
    n = MAX_PATH; CHECK(AssocQueryStringW(ASSOCF_VERIFY, ASSOCSTR_EXECUTABLE, L".ttassoc", L"edit", w, &n) == CO_E_APPNOTFOUND);
    /* sizes: no buffer -> S_FALSE and the size with the NUL; too small -> E_POINTER (truncated, or nothing with NOTRUNCATE) */
    n = 0; CHECK(AssocQueryStringW(0, ASSOCSTR_FRIENDLYDOCNAME, L".ttassoc", NULL, NULL, &n) == S_FALSE && n == 22);
    n = 8; wcscpy(w, L"zzzzzzzzzz"); CHECK(AssocQueryStringW(0, ASSOCSTR_FRIENDLYDOCNAME, L".ttassoc", NULL, w, &n) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && n == 22 && WEQ(w, L"Titania"));
    n = 8; wcscpy(w, L"zz"); CHECK(AssocQueryStringW(ASSOCF_NOTRUNCATE, ASSOCSTR_FRIENDLYDOCNAME, L".ttassoc", NULL, w, &n) == E_POINTER && n == 22 && !w[0]);
    n = 22; CHECK(AssocQueryStringW(0, ASSOCSTR_FRIENDLYDOCNAME, L".ttassoc", NULL, w, &n) == S_OK && WEQ(w, L"Titania Test Document") && n == 22);
    n = 4; CHECK(AssocQueryStringA(ASSOCF_NOTRUNCATE, ASSOCSTR_FRIENDLYDOCNAME, ".ttassoc", NULL, a, &n) == E_POINTER && n == 22);
    /* the other strings */
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_FRIENDLYAPPNAME, L".ttassoc", L"open", w, &n) == S_OK && !lstrcmpiW(w, L"shlwapi"));   /* no version info: the file name */
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_DDECOMMAND, L".ttassoc", L"edit", w, &n) == S_OK && WEQ(w, L"[open(\"%1\")]"));
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_DDETOPIC, L".ttassoc", L"edit", w, &n) == S_OK && WEQ(w, L"System"));
    /* Win11 26100: DDEAPPLICATION resolves executable; missing editor.exe -> CO_E_APPNOTFOUND (sweep120_win26100_{x64,x86}.tsv) */
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_DDEAPPLICATION, L".ttassoc", L"edit", w, &n) == CO_E_APPNOTFOUND);
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_DDECOMMAND, L".ttassoc", L"open", w, &n) == NOT_FOUND);
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_CONTENTTYPE, L".ttassoc", NULL, w, &n) == S_OK && WEQ(w, L"text/x-titania"));
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_DEFAULTICON, L".ttassoc", NULL, w, &n) == S_OK && WEQ(w, L"ttapp.dll,3"));
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_PROGID, L".ttassoc", NULL, w, &n) == S_OK && WEQ(w, L"TitaniaAssoc.File"));
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_FRIENDLYDOCNAME, L"TitaniaAssoc.File", NULL, w, &n) == S_OK && WEQ(w, L"Titania Test Document"));
    /* review L2: a value with an embedded NUL ends there (bug: the length counted the hidden rest) */
    {
        HKEY hk; static const WCHAR v[] = L"prog.exe\0hidden";
        RegCreateKeyW(HKEY_CLASSES_ROOT, L"TitaniaAssoc.File\\shell\\nul\\command", &hk);
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)v, sizeof v); RegCloseKey(hk);
        n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_COMMAND, L".ttassoc", L"nul", w, &n) == S_OK && WEQ(w, L"prog.exe") && n == 9);
        n = MAX_PATH; CHECK(AssocQueryStringA(0, ASSOCSTR_COMMAND, ".ttassoc", "nul", a, &n) == S_OK && !strcmp(a, "prog.exe") && n == 9);
    }
    /* review L3: a CLSID is looked up at HKCR\CLSID\{guid} and its ProgID subkey */
    set_sz(HKEY_CLASSES_ROOT, "CLSID\\{8a6f0c1e-1d2b-4c3d-9e4f-5a6b7c8d9e0f}\\ProgID", NULL, "TitaniaAssoc.File");
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_FRIENDLYDOCNAME, L"{8a6f0c1e-1d2b-4c3d-9e4f-5a6b7c8d9e0f}", NULL, w, &n) == S_OK && WEQ(w, L"Titania Test Document"));
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_PROGID, L"{8a6f0c1e-1d2b-4c3d-9e4f-5a6b7c8d9e0f}", NULL, w, &n) == S_OK && WEQ(w, L"TitaniaAssoc.File"));
    SHDeleteKeyA(HKEY_CLASSES_ROOT, "CLSID\\{8a6f0c1e-1d2b-4c3d-9e4f-5a6b7c8d9e0f}");
    /* by application name */
    n = MAX_PATH; CHECK(AssocQueryStringW(ASSOCF_INIT_BYEXENAME, ASSOCSTR_FRIENDLYAPPNAME, L"C:\\x\\ttapp.exe", NULL, w, &n) == S_OK && WEQ(w, L"Titania App"));
    n = MAX_PATH; CHECK(AssocQueryStringW(ASSOCF_INIT_BYEXENAME, ASSOCSTR_COMMAND, L"ttapp.exe", NULL, w, &n) == S_OK && WEQ(w, L"ttapp.exe %1"));
    /* errors: unknown types and verbs, bad parameters (len untouched) */
    n = 0xdeadbeef; CHECK(AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L"nonexistent-tt", L"open", NULL, &n) == NO_ASSOC && n == 0xdeadbeef);
    /* an unregistered extension is Unknown's (Windows 8+: OpenWith.exe), its name "EXT File"; no ProgID */
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".nonexistent-tt", L"open", w, &n) == S_OK && !lstrcmpiW(w, L"C:\\windows\\system32\\OpenWith.exe"));
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_FRIENDLYDOCNAME, L".nonexistent-tt", NULL, w, &n) == S_OK && WEQ(w, L"NONEXISTENT-TT File") && n == 20);
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_PROGID, L".nonexistent-tt", NULL, w, &n) == NO_ASSOC);
    /* programs: exefile, run as themselves */
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".exe", NULL, w, &n) == S_OK && WEQ(w, L"%1"));
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_FRIENDLYDOCNAME, L".exe", NULL, w, &n) == S_OK && WEQ(w, L"Application"));
    n = 0; CHECK(AssocQueryStringW(0, ASSOCSTR_PROGID, L".exe", NULL, NULL, &n) == S_FALSE && n == 8);
    n = 0xdeadbeef; CHECK(AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".ttassoc", L"invalid", NULL, &n) == NO_ASSOC && n == 0xdeadbeef);
    n = 0xdeadbeef; CHECK(AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, NULL, L"open", NULL, &n) == E_INVALIDARG && n == 0xdeadbeef);
    n = MAX_PATH; CHECK(AssocQueryStringW(0, ASSOCSTR_FRIENDLYDOCNAME, L"", NULL, w, &n) == E_INVALIDARG);   /* empty assoc rejected (Win11 26100) */
    /* Win11 26100: AssocQueryString{W,A} with NULL pcchOut returns E_INVALIDARG (sweep120_win26100_{x64,x86}.tsv) */
    CHECK(AssocQueryStringW(0, ASSOCSTR_EXECUTABLE, L".ttassoc", L"open", NULL, NULL) == E_INVALIDARG);
    n = MAX_PATH; CHECK(AssocQueryStringW(0, (ASSOCSTR)0, L".ttassoc", NULL, w, &n) == E_INVALIDARG && AssocQueryStringW(0, (ASSOCSTR)99, L".ttassoc", NULL, w, &n) == E_INVALIDARG);
    n = MAX_PATH; CHECK(AssocQueryStringA(0, ASSOCSTR_COMMAND, NULL, NULL, a, &n) == E_INVALIDARG && AssocQueryStringA(0, ASSOCSTR_COMMAND, ".x", NULL, a, NULL) == E_INVALIDARG);
    /* by key */
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaAssoc.File", 0, KEY_READ, &k) == 0);
    n = MAX_PATH; CHECK(pByKeyW(0, ASSOCSTR_FRIENDLYDOCNAME, k, NULL, w, &n) == S_OK && WEQ(w, L"Titania Test Document"));
    n = MAX_PATH; CHECK(pByKeyW(0, ASSOCSTR_COMMAND, NULL, NULL, w, &n) == E_INVALIDARG);
    RegCloseKey(k);
    /* AssocQueryKey: a new handle the caller closes */
    k = (HKEY)1; CHECK(AssocQueryKeyW(0, ASSOCKEY_CLASS, L".ttassoc", NULL, &k) == S_OK && k && k != (HKEY)1);
    if (k && k != (HKEY)1) {
        n = sizeof w; CHECK(RegQueryValueExW(k, NULL, NULL, NULL, (BYTE *)w, &n) == 0 && WEQ(w, L"Titania Test Document"));
        RegCloseKey(k);
    }
    k = (HKEY)1; CHECK(AssocQueryKeyA(0, ASSOCKEY_APP, ".ttassoc", "open", &k) == NO_ASSOC && k == NULL);   /* no Applications\shlwapi.exe */
    CHECK(AssocQueryKeyW(0, ASSOCKEY_CLASS, L".ttassoc", NULL, NULL) == E_INVALIDARG);
    /* AssocCreate and the object */
    {
        IQueryAssociations *q = (IQueryAssociations *)1;
        CHECK(pAssocCreate(clsid_qa, &iid_qa, NULL) == E_INVALIDARG);
        CHECK(pAssocCreate(IID_NULL, &iid_qa, (void **)&q) == CLASS_E_CLASSNOTAVAILABLE && q == NULL);
        CHECK(pAssocCreate(clsid_qa, &IID_NULL, (void **)&q) == E_NOINTERFACE && q == NULL);
        CHECK(pAssocCreate(clsid_qa, &iid_qa, (void **)&q) == S_OK && q);
        if (q) {
            BYTE data[8]; DWORD ef = 0;
            CHECK(q->lpVtbl->Init(q, 0, NULL, NULL, NULL) == E_INVALIDARG);
            /* Win11 26100: GetString before Init dereferences NULL (verified in Sweep 80 sh_assoc) */
            CHECK(q->lpVtbl->Init(q, 0, L"nonexistent-tt", NULL, NULL) == S_OK);   /* unknown ProgID: fails only when asked */
            n = MAX_PATH; CHECK(q->lpVtbl->GetString(q, 0, ASSOCSTR_COMMAND, NULL, w, &n) == NO_ASSOC);
            /* an unknown extension falls back to HKCR\Unknown (Windows 10.0.26100: OpenWith.exe) */
            CHECK(q->lpVtbl->Init(q, 0, L".nonexistent-tt", NULL, NULL) == S_OK);
            n = MAX_PATH; CHECK(q->lpVtbl->GetString(q, 0, ASSOCSTR_COMMAND, NULL, w, &n) == S_OK && wcsstr(w, L"OpenWith.exe"));
            CHECK(q->lpVtbl->Init(q, ASSOCF_INIT_DEFAULTTOSTAR, L".nonexistent-tt", NULL, NULL) == S_OK);
            CHECK(q->lpVtbl->Init(q, 0, L".ttassoc", NULL, NULL) == S_OK);
            n = 4; CHECK(q->lpVtbl->GetData(q, 0, ASSOCDATA_EDITFLAGS, NULL, &ef, &n) == S_OK && ef == 0x20000 && n == 4);
            n = 0; CHECK(q->lpVtbl->GetData(q, 0, ASSOCDATA_EDITFLAGS, NULL, NULL, &n) == S_FALSE && n == 4);
            n = 2; CHECK(q->lpVtbl->GetData(q, 0, ASSOCDATA_EDITFLAGS, NULL, data, &n) == E_POINTER && n == 4);
            n = sizeof data; CHECK(q->lpVtbl->GetData(q, 0, ASSOCDATA_VALUE, L"Content Type", data, &n) == E_POINTER && n == 30);
            n = MAX_PATH; CHECK(q->lpVtbl->GetString(q, 0, ASSOCSTR_FRIENDLYDOCNAME, NULL, w, &n) == S_OK && WEQ(w, L"Titania Test Document"));
            CHECK(q->lpVtbl->Release(q) == 0);
        }
    }
    /* AssocIsDangerous: the high-risk extensions, or FTA_AlwaysUnsafe in EditFlags */
    CHECK(pIsDangerous(L".exe") && pIsDangerous(L"C:\\dir\\b.JS") && pIsDangerous(L".ttassoc"));
    CHECK(!pIsDangerous(L".txt") && !pIsDangerous(L"readme") && !pIsDangerous(NULL) && pIsDangerous(L""));
    /* AssocGetPerceivedType: built-in types, then PerceivedType in the registry */
    {
        PERCEIVED t; INT f; WCHAR *name;
        name = (WCHAR *)1; CHECK(pPerceived(L".PNG", &t, &f, &name) == S_OK && t == PERCEIVED_TYPE_IMAGE && f == (PERCEIVEDFLAG_HARDCODED | PERCEIVEDFLAG_NATIVESUPPORT | PERCEIVEDFLAG_GDIPLUS) && name && WEQ(name, L"image"));
        if (name != (WCHAR *)1) CoTaskMemFree(name);
        name = (WCHAR *)1; CHECK(pPerceived(L".ttassoc", &t, &f, &name) == S_OK && t == PERCEIVED_TYPE_TEXT && f == (PERCEIVEDFLAG_SOFTCODED | PERCEIVEDFLAG_NATIVESUPPORT) && name && WEQ(name, L"text"));
        if (name != (WCHAR *)1) CoTaskMemFree(name);
        CHECK(pPerceived(L".txt", &t, &f, NULL) == S_OK && t == PERCEIVED_TYPE_TEXT && f == (PERCEIVEDFLAG_SOFTCODED | PERCEIVEDFLAG_NATIVESUPPORT));   /* seeded like Windows */
        CHECK(pPerceived(L".mp4", &t, &f, NULL) == S_OK && t == PERCEIVED_TYPE_VIDEO && f == PERCEIVEDFLAG_SOFTCODED);
        name = (WCHAR *)1; CHECK(pPerceived(L".lnk", &t, &f, &name) == E_FAIL && t == PERCEIVED_TYPE_UNSPECIFIED && f == PERCEIVEDFLAG_HARDCODED && name == NULL);
        name = (WCHAR *)1; CHECK(pPerceived(L".nonexistent-tt", &t, &f, &name) == NOT_FOUND && t == PERCEIVED_TYPE_UNSPECIFIED && f == 0 && name == NULL);
        CHECK(pPerceived(NULL, &t, &f, NULL) == E_INVALIDARG && pPerceived(L".png", NULL, &f, NULL) == E_INVALIDARG);
    }
    /* SHStrDup: a NULL string clears the output (bug: it was left as it was, which AssocGetPerceivedType's
     * callers then freed) */
    {
        WCHAR *p = (WCHAR *)1;
        CHECK(SHStrDupA(NULL, &p) == E_INVALIDARG && p == NULL);
        p = (WCHAR *)1; CHECK(SHStrDupW(NULL, &p) == E_INVALIDARG && p == NULL);
        CHECK(SHStrDupA("x", NULL) == E_INVALIDARG);
    }
    /* per-user associations (HKCU\Software\Classes) through HKCR's merged view (review K2.6: HKCR was HKLM's alone):
     * a type only the user registered, and a user verb next to the machine's verbs of the same ProgID */
    SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\.ttuassoc"); SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\TitaniaUAssoc.File");
    set_sz(HKEY_CURRENT_USER, "Software\\Classes\\.ttuassoc", NULL, "TitaniaUAssoc.File");
    set_sz(HKEY_CURRENT_USER, "Software\\Classes\\TitaniaUAssoc.File\\shell\\open\\command", NULL, "user.exe %1");
    n = MAX_PATH; CHECK(AssocQueryStringA(0, ASSOCSTR_COMMAND, ".ttuassoc", "open", a, &n) == S_OK && !strcmp(a, "user.exe %1"));
    n = MAX_PATH; CHECK(AssocQueryStringA(0, ASSOCSTR_PROGID, ".ttuassoc", NULL, a, &n) == S_OK && !strcmp(a, "TitaniaUAssoc.File"));
    n = MAX_PATH; CHECK(AssocQueryStringA(0, ASSOCSTR_COMMAND, ".ttuassoc", "print", a, &n) == NO_ASSOC);   /* a verb neither half has (Win11 26100 S141-RP-09) */
    set_sz(HKEY_CURRENT_USER, "Software\\Classes\\TitaniaAssoc.File\\shell\\edit\\command", NULL, "useredit.exe %1");
    n = MAX_PATH; CHECK(AssocQueryStringA(0, ASSOCSTR_COMMAND, ".ttassoc", "edit", a, &n) == S_OK && !strcmp(a, "useredit.exe %1"));
    n = MAX_PATH; CHECK(AssocQueryStringA(0, ASSOCSTR_COMMAND, ".ttassoc", "open", a, &n) == S_OK && !strcmp(a, cmd));   /* the machine's */
    SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\.ttuassoc"); SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\TitaniaUAssoc.File");
    SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\TitaniaAssoc.File");
    SHDeleteKeyA(HKEY_CLASSES_ROOT, ".ttassoc"); SHDeleteKeyA(HKEY_CLASSES_ROOT, "TitaniaAssoc.File"); SHDeleteKeyA(HKEY_CLASSES_ROOT, "Applications\\ttapp.exe");
}

/* window, menu, message box, policy and ini helpers (all missing before: imports returned 0 or
 * GetProcAddress failed) */
static LRESULT WINAPI worker_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return m == WM_USER + 7 ? 0x1234 : DefWindowProcW(h, m, w, l); }
typedef struct { DWORD policy; const WCHAR *app, *key; } POLICYDATA_T;
static void test_ui_helpers(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    ORD(pSearchMapInt, 198, int (WINAPI *)(const int *, const int *, int, int));
    ORD(pWorkerA, 257, HWND (WINAPI *)(WNDPROC, HWND, DWORD, DWORD, HMENU, LONG_PTR));
    ORD(pWorkerW, 278, HWND (WINAPI *)(WNDPROC, HWND, DWORD, DWORD, HMENU, LONG_PTR));
    ORD(pSetParent, 167, HWND (WINAPI *)(HWND, HWND));
    ORD(pIsChildOrSelf, 204, BOOL (WINAPI *)(HWND, HWND));
    ORD(pRegClassA, 183, DWORD (WINAPI *)(WNDCLASSA *));
    ORD(pUnregA, 238, void (WINAPI *)(HINSTANCE, const char **, int));
    ORD(pMenuFromID, 192, HMENU (WINAPI *)(HMENU, UINT));
    ORD(pMenuIndex, 179, DWORD (WINAPI *)(HMENU, UINT));
    ORD(pRemoveSub, 180, DWORD (WINAPI *)(HMENU));
    ORD(pEnableItem, 181, UINT (WINAPI *)(HMENU, UINT, BOOL));
    ORD(pCheckItem, 182, DWORD (WINAPI *)(HMENU, UINT, BOOL));
    ORD(pIniGet, 294, DWORD (WINAPI *)(const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *));
    ORD(pIniSet, 295, BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *));
    ORD(pCompat, 476, DWORD (WINAPI *)(IUnknown *, const CLSID *));
    ORD(pGetRestriction, 271, DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *));
    ORD(pRestrictionLookup, 266, DWORD (WINAPI *)(DWORD, const WCHAR *, const POLICYDATA_T *, DWORD *, ULONG_PTR, ULONG_PTR));
    ORD(pUIVersion, 542, DWORD (WINAPI *)(void));
    ORD(pWhichPlatform, 276, UINT (WINAPI *)(void));
    BOOL (WINAPI *pLowMem)(DWORD) = (void *)GetProcAddress(shl, "SHIsLowMemoryMachine"); CHECK(pLowMem != NULL); if (!pLowMem) return;
    int keys[4] = { 99, 98, 99, 0 }, vals[4] = { 101, 102, 103, 0 };
    char cls[32]; HWND w, top, child; WNDCLASSA wc; HMENU m, sub; WCHAR out[64];

    /* SHSearchMapInt: the first matching key */
    CHECK(pSearchMapInt(keys, vals, 3, 99) == 101 && pSearchMapInt(keys, vals, 3, 98) == 102);
    CHECK(pSearchMapInt(keys, vals, 1, 98) == -1 && pSearchMapInt(keys, vals, 0, 99) == -1 && pSearchMapInt(NULL, vals, 3, 99) == -1);

    /* SHCreateWorkerWindow: shlwapi's WorkerA/WorkerW class, the extra LONG_PTR, the window procedure */
    w = pWorkerA(NULL, NULL, 0, 0, 0, 0xdeadbeef);
    CHECK(w && GetClassNameA(w, cls, sizeof cls) && !strcmp(cls, "WorkerA") && GetWindowLongPtrA(w, 0) == 0xdeadbeef);
    memset(&wc, 0, sizeof wc);
    CHECK(GetClassInfoA(shl, "WorkerA", &wc) && wc.cbWndExtra == sizeof(LONG_PTR) && wc.style == 0 && !wc.lpszMenuName);
    DestroyWindow(w);
    w = pWorkerW(worker_proc, NULL, WS_EX_TOOLWINDOW, 0, 0, 5);
    CHECK(w && GetClassNameA(w, cls, sizeof cls) && !strcmp(cls, "WorkerW") && GetWindowLongPtrW(w, 0) == 5 && IsWindowUnicode(w));
    CHECK(SendMessageW(w, WM_USER + 7, 0, 0) == 0x1234 && (GetWindowLongW(w, GWL_EXSTYLE) & WS_EX_TOOLWINDOW));
    DestroyWindow(w);

    /* SHSetParentHwnd (Windows' results, Wine's ordinal.c) */
    top = CreateWindowA("Button", "", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    child = CreateWindowA("Button", "", WS_CHILD, 0, 0, 10, 10, top, NULL, NULL, NULL);
    CHECK(pSetParent(NULL, NULL) == NULL);
    CHECK(pSetParent(top, NULL) == NULL && !(GetWindowLongA(top, GWL_STYLE) & (WS_POPUP | WS_CHILD)));   /* no parent before or after: untouched */
    CHECK(pSetParent(child, NULL) == NULL && (GetWindowLongA(child, GWL_STYLE) & (WS_POPUP | WS_CHILD)) == WS_POPUP && GetParent(child) == NULL);
    SetWindowLongA(child, GWL_STYLE, GetWindowLongA(child, GWL_STYLE) & ~(WS_POPUP | WS_CHILD));
    CHECK(pSetParent(child, top) == NULL && (GetWindowLongA(child, GWL_STYLE) & (WS_POPUP | WS_CHILD)) == WS_CHILD && GetParent(child) == top);
    CHECK(pSetParent(child, top) == top);   /* already a child of it: the old parent */
    SetWindowLongA(child, GWL_STYLE, GetWindowLongA(child, GWL_STYLE) | WS_POPUP);   /* a popup's "parent" is its owner (none) */
    CHECK(pSetParent(child, top) == NULL && (GetWindowLongA(child, GWL_STYLE) & (WS_POPUP | WS_CHILD)) == WS_CHILD);
    /* SHIsChildOrSelf: FALSE for itself and its descendants */
    CHECK(!pIsChildOrSelf(top, top) && !pIsChildOrSelf(top, child) && pIsChildOrSelf(child, top) && pIsChildOrSelf(NULL, top));
    DestroyWindow(child); DestroyWindow(top);

    /* SHRegisterClass: TRUE when the class is already there; SHUnregisterClasses */
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcA; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "TitaniaShlClass";
    CHECK(pRegClassA(&wc) > 1 && pRegClassA(&wc) == TRUE);
    { const char *names[] = { "TitaniaShlClass", "NoSuchClass" }; pUnregA(wc.hInstance, names, 2); }
    CHECK(!GetClassInfoA(wc.hInstance, "TitaniaShlClass", &wc));

    /* menus */
    m = CreateMenu(); sub = CreatePopupMenu();
    AppendMenuA(sub, MF_STRING, 11, "inner");
    AppendMenuA(m, MF_STRING, 100, "a");
    AppendMenuA(m, MF_POPUP, (UINT_PTR)sub, "sub");
    AppendMenuA(m, MF_STRING, 101, "b");
    CHECK(pMenuIndex(m, 101) == 2 && pMenuIndex(m, 555) == (DWORD)-1);
    CHECK(pMenuFromID(m, 100) == NULL && pMenuFromID(m, 999) == NULL);
    CHECK(pEnableItem(m, 100, FALSE) == MF_ENABLED && (GetMenuState(m, 100, MF_BYCOMMAND) & MF_GRAYED) && pEnableItem(m, 100, TRUE) == MF_GRAYED);
    CHECK(pCheckItem(m, 101, TRUE) == MF_UNCHECKED && (GetMenuState(m, 101, MF_BYCOMMAND) & MF_CHECKED));
    CHECK(pRemoveSub(m) == (DWORD)-1 && GetMenuItemCount(m) == 2 && IsMenu(sub));   /* removed, not destroyed */
    DestroyMenu(sub); DestroyMenu(m);

    /* SHGetIniStringW / SHSetIniStringW */
    {
        WCHAR ini[MAX_PATH]; GetFullPathNameW(L"shl_test.ini", MAX_PATH, ini, NULL); DeleteFileW(ini);
        CHECK(pIniSet(L"App", L"AKey", L"1", ini) && pIniSet(L"App", L"Another", L"asdf", ini));
        CHECK(pIniGet(L"App", L"Another", out, 64, ini) == 4 && WEQ(out, L"asdf"));
        CHECK(pIniGet(L"App", NULL, out, 64, ini) == 4 && WEQ(out, L"AKey"));   /* the first key name */
        out[0] = 'x'; CHECK(pIniGet(L"App", L"Junk", out, 64, ini) == 0 && !out[0]);
        CHECK(pIniGet(L"App", L"AKey", out, 0, ini) == 0);
        CHECK(pIniSet(L"App", L"AKey", NULL, ini) && pIniGet(L"App", L"AKey", out, 64, ini) == 0);
        DeleteFileW(ini);
    }

    /* SHGetObjectCompatFlags: value names under ShellCompatibility\Objects\{clsid} */
    {
        static const CLSID c = { 0x12345678, 0x1234, 0x1234, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        const char *k = "Software\\Microsoft\\Windows\\CurrentVersion\\ShellCompatibility\\Objects\\{12345678-1234-1234-0102-030405060708}";
        HKEY hk; DWORD z = 0;
        CHECK(pCompat(NULL, NULL) == 0 && pCompat(NULL, &c) == 0);
        if (!RegCreateKeyA(HKEY_LOCAL_MACHINE, k, &hk)) {
            RegSetValueExA(hk, "NO_WEBVIEW", 0, REG_DWORD, (BYTE *)&z, 4); RegSetValueExA(hk, "PINDLL", 0, REG_DWORD, (BYTE *)&z, 4);
            RegSetValueExA(hk, "SOMETHING_ELSE", 0, REG_DWORD, (BYTE *)&z, 4); RegCloseKey(hk);
            CHECK(pCompat(NULL, &c) == (0x2 | 0x8));
            RegDeleteKeyA(HKEY_LOCAL_MACHINE, k);
        }
    }

    /* SHGetRestriction / SHRestrictionLookup (cached per entry; ~0 means not read yet) */
    {
        const char *pk = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\TitaniaTest";
        HKEY hk; DWORD v = 7, cache[2] = { ~0u, ~0u };
        POLICYDATA_T table[] = { { 0x40000001, L"TitaniaTest", L"NoThing" }, { 0, NULL, NULL } };
        CHECK(pGetRestriction(NULL, L"TitaniaTest", L"NoThing") == 0);
        RegCreateKeyA(HKEY_CURRENT_USER, pk, &hk); RegSetValueExA(hk, "NoThing", 0, REG_DWORD, (BYTE *)&v, 4); RegCloseKey(hk);
        CHECK(pGetRestriction(NULL, L"TitaniaTest", L"NoThing") == 7);
        CHECK(pRestrictionLookup(0x40000001, NULL, table, cache, 0, 0) == 7 && cache[0] == 7);
        cache[0] = 3; CHECK(pRestrictionLookup(0x40000001, NULL, table, cache, 0, 0) == 3);   /* cached */
        CHECK(pRestrictionLookup(0x40000002, NULL, table, cache, 0, 0) == 0 && pRestrictionLookup(1, NULL, NULL, cache, 0, 0) == 0);
        RegDeleteKeyA(HKEY_CURRENT_USER, pk);
    }

    CHECK(pUIVersion() == 6 && pWhichPlatform() == 2 && !pLowMem(0) && !pLowMem(1));
}

static void test_streams_and_com(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    ORD(pRead, 184, HRESULT (WINAPI *)(IStream *, void *, ULONG));
    ORD(pWrite, 212, HRESULT (WINAPI *)(IStream *, const void *, ULONG));
    ORD(pReset, 213, HRESULT (WINAPI *)(IStream *));
    ORD(pSize, 214, HRESULT (WINAPI *)(IStream *, ULARGE_INTEGER *));
    ORD(pIsEmpty, 166, BOOL (WINAPI *)(IStream *));
    ORD(pAtomicRelease, 169, void (WINAPI *)(IUnknown **));
    ORD(pSet, 199, void (WINAPI *)(IUnknown **, IUnknown *));
    ORD(pGetWindow, 172, HRESULT (WINAPI *)(IUnknown *, HWND *));
    ORD(pSetSite, 174, HRESULT (WINAPI *)(IUnknown *, IUnknown *));
    ORD(pQS, 176, HRESULT (WINAPI *)(IUnknown *, REFGUID, REFIID, void **));
    ORD(pGetClassID, 175, HRESULT (WINAPI *)(IUnknown *, CLSID *));
    ORD(pExec, 164, HRESULT (WINAPI *)(IUnknown *, REFGUID, DWORD, DWORD, VARIANT *, VARIANT *));
    ORD(pQueryStatus, 163, HRESULT (WINAPI *)(IUnknown *, REFGUID, ULONG, OLECMD *, OLECMDTEXT *));
    ORD(pQSExec, 484, HRESULT (WINAPI *)(IUnknown *, REFIID, const GUID *, DWORD, DWORD, VARIANT *, VARIANT *));
    ORD(pSameObject, 171, BOOL (WINAPI *)(IUnknown *, IUnknown *));
    ORD(pWeakQI, 267, HRESULT (WINAPI *)(IUnknown *, IUnknown *, REFIID, void **));
    ORD(pWeakRelease, 268, void (WINAPI *)(IUnknown *, IUnknown **));
    ORD(pConnect, 168, HRESULT (WINAPI *)(IUnknown *, REFIID, BOOL, IUnknown *, DWORD *, IConnectionPoint **));
    ORD(pSimpleInvoke, 284, HRESULT (WINAPI *)(IConnectionPoint *, DISPID, DISPPARAMS *));
    ORD(pInvokeWithCancel, 283, HRESULT (WINAPI *)(IConnectionPoint *, DISPID, DISPPARAMS *, BOOL *, void **));
    ORD(pPack, 282, HRESULT (WINAPIV *)(DISPPARAMS *, VARIANTARG *, UINT, ...));
    ORD(pBagReadLONG, 496, HRESULT (WINAPI *)(IPropertyBag *, LPCWSTR, LONG *));
    ORD(pGetSite, 256, HRESULT (WINAPI *)(IUnknown *, REFIID, void **));
    ORD(pCPInvoke, 286, HRESULT (WINAPIV *)(IUnknown *, REFIID, DISPID, VARIANTARG *, DWORD, ...));
    ORD(pProffer, 514, HRESULT (WINAPI *)(IUnknown *, REFGUID, IServiceProvider *, DWORD *));
    IStream *st = NULL, *st2; char buf[16]; ULONG n; ULARGE_INTEGER sz; STATSTG ss; LARGE_INTEGER zero = { 0 };

    /* SHCreateStreamOnFile(Ex): Windows' dispositions, sharing and method results */
    DeleteFileA("shl_fs.bin");
    CHECK(SHCreateStreamOnFileEx(L"shl_fs.bin", STGM_READWRITE, 0, FALSE, NULL, &st) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !st);
    CHECK(SHCreateStreamOnFileEx(L"shl_fs.bin", STGM_READWRITE | STGM_SHARE_DENY_WRITE, 0, TRUE, NULL, &st) == S_OK && st);
    CHECK(SHCreateStreamOnFileEx(L"shl_fs.bin", STGM_READWRITE, 0, TRUE, NULL, &st2) == HRESULT_FROM_WIN32(ERROR_FILE_EXISTS) && !st2);
    CHECK(SHCreateStreamOnFileW(L"shl_fs.bin", STGM_READWRITE, &st2) == HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION) && !st2);   /* deny-write held */
    CHECK(pWrite(st, "abcdef", 6) == S_OK && pSize(st, &sz) == S_OK && sz.QuadPart == 6);
    CHECK(pReset(st) == S_OK && pRead(st, buf, 4) == S_OK && !memcmp(buf, "abcd", 4) && pRead(st, buf, 4) == E_FAIL);   /* short read: E_FAIL */
    CHECK(IStream_Seek(st, zero, 20, NULL) == E_INVALIDARG && IStream_Revert(st) == E_NOTIMPL && IStream_Stat(st, NULL, 0) == STG_E_INVALIDPOINTER);
    st2 = (IStream *)1; CHECK(IStream_Clone(st, &st2) == E_NOTIMPL && st2 == NULL);
    CHECK(IStream_Stat(st, &ss, STATFLAG_DEFAULT) == S_OK && ss.cbSize.QuadPart == 6 && ss.type == STGTY_STREAM && ss.pwcsName && wcsstr(ss.pwcsName, L"shl_fs.bin")); CoTaskMemFree(ss.pwcsName);
    { ULARGE_INTEGER s4; s4.QuadPart = 4; CHECK(IStream_SetSize(st, s4) == S_OK && pSize(st, &sz) == S_OK && sz.QuadPart == 4); }
    CHECK(!pIsEmpty(st) && IStream_Release(st) == 0);
    CHECK(SHCreateStreamOnFileA("shl_fs.bin", STGM_READ, &st) == S_OK);
    n = 0xdeadbeef; CHECK(st->lpVtbl->Write(st, "x", 1, &n) == STG_E_ACCESSDENIED && n == 0xdeadbeef);   /* read-only */
    CHECK(st->lpVtbl->Read(st, buf, 16, &n) == S_FALSE && n == 4 && IStream_Release(st) == 0);
    CHECK(SHCreateStreamOnFileW(L"shl_fs.bin", STGM_WRITE, &st) == S_OK && st->lpVtbl->Read(st, buf, 2, &n) == S_OK && n == 2);   /* reads work too */
    IStream_Release(st);
    CHECK(SHCreateStreamOnFileW(L"shl_fs.bin", STGM_READ | STGM_TRANSACTED, &st) == E_INVALIDARG && st == NULL);
    CHECK(SHCreateStreamOnFileEx(L"shl_fs.bin", STGM_READ | STGM_TRANSACTED, 0, FALSE, NULL, &st) == S_OK); IStream_Release(st);
    CHECK(SHCreateStreamOnFileW(L"shl_fs.bin", STGM_READ, NULL) == E_INVALIDARG && SHCreateStreamOnFileW(NULL, STGM_READ, &st) == E_INVALIDARG);
    CHECK(SHCreateStreamOnFileEx(L"shl_fs.bin", STGM_CREATE | STGM_WRITE, 0, FALSE, NULL, &st) == S_OK && pIsEmpty(st));   /* truncated */
    IStream_Release(st);
    DeleteFileA("shl_fs.bin");

    /* STGM_DELETEONRELEASE: SHCreateStreamOnFile rejects it; SHCreateStreamOnFileEx accepts it and keeps
     * it in grfMode but the file stays after the final Release (Windows, Wine's istream.c; bug: it
     * was deleted, so the next "create, release, DeleteFile" failed with ERROR_FILE_NOT_FOUND) */
    st = (IStream *)1;
    CHECK(SHCreateStreamOnFileW(L"shl_del.bin", STGM_CREATE | STGM_READWRITE | STGM_DELETEONRELEASE, &st) == E_INVALIDARG && st == NULL);
    CHECK(GetFileAttributesA("shl_del.bin") == INVALID_FILE_ATTRIBUTES);
    CHECK(SHCreateStreamOnFileEx(L"shl_del.bin", STGM_CREATE | STGM_READWRITE | STGM_DELETEONRELEASE, 0, FALSE, NULL, &st) == S_OK && st);
    CHECK(pWrite(st, "data", 4) == S_OK && GetFileAttributesA("shl_del.bin") != INVALID_FILE_ATTRIBUTES);
    CHECK(IStream_Stat(st, &ss, STATFLAG_NONAME) == S_OK && (ss.grfMode & STGM_DELETEONRELEASE) && ss.cbSize.QuadPart == 4);
    CHECK(IStream_Release(st) == 0 && GetFileAttributesA("shl_del.bin") != INVALID_FILE_ATTRIBUTES && DeleteFileA("shl_del.bin"));
    /* SHCreateStreamOnFileA(NULL): the path is not found (NT; bug: E_INVALIDARG, the Windows 98 result) */
    st = (IStream *)1;
    CHECK(SHCreateStreamOnFileA(NULL, STGM_READ, &st) == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) && st == NULL);

    /* LockRegion / UnlockRegion: byte-range locks on the file through LockFileEx (bug: the lock type was
     * ignored); LOCK_WRITE is shared, LOCK_EXCLUSIVE / LOCK_ONLYONCE exclusive; conflicts are STG_E_LOCKVIOLATION */
    {
        ULARGE_INTEGER o0, o4, n0, n4; o0.QuadPart = 0; o4.QuadPart = 4; n0.QuadPart = 0; n4.QuadPart = 4;
        CHECK(SHCreateStreamOnFileEx(L"shl_lock.bin", STGM_CREATE | STGM_READWRITE | STGM_SHARE_DENY_NONE, 0, FALSE, NULL, &st) == S_OK);
        CHECK(SHCreateStreamOnFileEx(L"shl_lock.bin", STGM_READWRITE | STGM_SHARE_DENY_NONE, 0, FALSE, NULL, &st2) == S_OK);
        CHECK(pWrite(st, "01234567", 8) == S_OK);
        CHECK(IStream_LockRegion(st, o0, n4, LOCK_EXCLUSIVE) == S_OK);
        CHECK(IStream_LockRegion(st2, o0, n4, LOCK_EXCLUSIVE) == STG_E_LOCKVIOLATION && IStream_LockRegion(st2, o0, n4, LOCK_WRITE) == STG_E_LOCKVIOLATION);
        CHECK(IStream_LockRegion(st2, o4, n4, LOCK_ONLYONCE) == S_OK && IStream_LockRegion(st, o4, n4, LOCK_WRITE) == STG_E_LOCKVIOLATION);
        CHECK(IStream_UnlockRegion(st2, o0, n4, LOCK_EXCLUSIVE) == STG_E_LOCKVIOLATION);   /* not st2's lock */
        CHECK(IStream_UnlockRegion(st, o0, n4, LOCK_EXCLUSIVE) == S_OK && IStream_UnlockRegion(st, o0, n4, LOCK_EXCLUSIVE) == STG_E_LOCKVIOLATION);
        CHECK(IStream_UnlockRegion(st2, o4, n4, LOCK_ONLYONCE) == S_OK);
        /* LOCK_WRITE: shared, both may hold it; an exclusive lock then conflicts */
        CHECK(IStream_LockRegion(st, o0, n4, LOCK_WRITE) == S_OK && IStream_LockRegion(st2, o0, n4, LOCK_WRITE) == S_OK);
        CHECK(IStream_LockRegion(st2, o0, n4, LOCK_EXCLUSIVE) == STG_E_LOCKVIOLATION);
        CHECK(IStream_UnlockRegion(st, o0, n4, LOCK_WRITE) == S_OK && IStream_UnlockRegion(st2, o0, n4, LOCK_WRITE) == S_OK);
        /* zero-length ranges (Wine's istream.c): lock and unlock work, a second unlock is STG_E_LOCKVIOLATION */
        CHECK(IStream_LockRegion(st, o0, n0, 0) == S_OK && IStream_UnlockRegion(st, o0, n0, 0) == S_OK);
        CHECK(IStream_UnlockRegion(st, o0, n0, 0) == STG_E_LOCKVIOLATION);
        IStream_Release(st2); IStream_Release(st);
        DeleteFileA("shl_lock.bin");
    }
    st = SHCreateMemStream((const BYTE *)"xyz", 3);
    CHECK(st && pSize(st, &sz) == S_OK && sz.QuadPart == 3 && !pIsEmpty(st) && pRead(st, buf, 3) == S_OK && !memcmp(buf, "xyz", 3));
    IStream_Release(st);
    st = SHCreateMemStream(NULL, 0); CHECK(st && pIsEmpty(st) && !pIsEmpty(NULL)); IStream_Release(st);
    /* SHCreateMemStream positions are 32-bit: an offset of 4G-2 from 5 lands at 3 (a 32-bit program's
     * "-(size_t)2"; bug: the stream seeked 4 GB ahead and the read came back empty); HGLOBAL streams keep 64 bits */
    {
        LARGE_INTEGER o; ULARGE_INTEGER np; ULONG got;
        st = SHCreateMemStream((const BYTE *)"abcdefg", 7);
        o.QuadPart = 5; IStream_Seek(st, o, STREAM_SEEK_SET, NULL);
        o.QuadPart = 0xfffffffeLL; CHECK(IStream_Seek(st, o, STREAM_SEEK_CUR, &np) == S_OK && np.QuadPart == 3);
        CHECK(IStream_Read(st, buf, 2, &got) == S_OK && got == 2 && !memcmp(buf, "de", 2));
        o.QuadPart = 0x100000002LL; CHECK(IStream_Seek(st, o, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 2);
        IStream_Release(st);
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK);
        o.QuadPart = 0x100000002LL; CHECK(IStream_Seek(st, o, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 2);
        IStream_Release(st);
    }
    /* SHIsEmptyStream on a stream without Stat: reads a DWORD and then rewinds to 0 (bug: it stepped
     * back one byte from where it was; Wine's clist.c) */
    {
        NoStat ns; ULARGE_INTEGER pos; LARGE_INTEGER off;
        nostat_init(&ns, "0123456789", 10);
        off.QuadPart = 5; IStream_Seek(ns.inner, off, STREAM_SEEK_SET, NULL);
        CHECK(!pIsEmpty(&ns.iface) && ns.reads == 1 && ns.seeks == 1);
        off.QuadPart = 0; CHECK(IStream_Seek(ns.inner, off, STREAM_SEEK_CUR, &pos) == S_OK && pos.QuadPart == 0);
        off.QuadPart = 7; IStream_Seek(ns.inner, off, STREAM_SEEK_SET, NULL);
        ns.reads = ns.seeks = 0;
        CHECK(pIsEmpty(&ns.iface) && ns.reads == 1 && ns.seeks == 0);   /* 3 bytes left: no DWORD, no seek */
        off.QuadPart = 0; CHECK(IStream_Seek(ns.inner, off, STREAM_SEEK_CUR, &pos) == S_OK && pos.QuadPart == 10);
        ns.fail_read = 1; ns.reads = 0; off.QuadPart = 0; IStream_Seek(ns.inner, off, STREAM_SEEK_SET, NULL);
        CHECK(pIsEmpty(&ns.iface) && ns.reads == 1 && ns.seeks == 0);   /* a failing Read: empty */
        IStream_Release(ns.inner);
    }

    /* IUnknown_AtomicRelease / IUnknown_Set / SHIsSameObject / SHWeakQueryInterface */
    {
        Mock a, b; IUnknown *p, *q;
        mock_init(&a, M_OWS | M_SP | M_OW | M_PS | M_CT | M_PB); mock_init(&b, 0);
        p = (IUnknown *)&a.ows; a.ref = 2; pAtomicRelease(&p); CHECK(p == NULL && a.ref == 1);
        pAtomicRelease(&p); pAtomicRelease(NULL);
        q = NULL; pSet(&q, (IUnknown *)&a.ows); CHECK(q == (IUnknown *)&a.ows && a.ref == 2);
        pSet(&q, (IUnknown *)&b.ows); CHECK(q == (IUnknown *)&b.ows && a.ref == 1 && b.ref == 2);
        pSet(&q, NULL); CHECK(q == NULL && b.ref == 1);
        CHECK(pSameObject((IUnknown *)&a.ow, (IUnknown *)&a.ps) && !pSameObject((IUnknown *)&a.ows, (IUnknown *)&b.ows) && !pSameObject(NULL, (IUnknown *)&a.ows));
        CHECK(a.ref == 1);

        /* sites, services, windows, class ids, command targets */
        CHECK(pSetSite((IUnknown *)&a.ows, (IUnknown *)&b.ows) == S_OK && a.site == (IUnknown *)&b.ows);
        CHECK(pGetSite((IUnknown *)&a.ows, &IID_IUnknown, (void **)&p) == S_OK && p == (IUnknown *)&b.ows); IUnknown_Release(p);
        p = (IUnknown *)1; CHECK(pGetSite((IUnknown *)&b.ows, &IID_IUnknown, (void **)&p) == E_NOINTERFACE && p == NULL);
        CHECK(pSetSite(NULL, NULL) == E_FAIL && pGetSite(NULL, &IID_IUnknown, (void **)&p) == E_INVALIDARG);
        p = (IUnknown *)1; CHECK(pQS((IUnknown *)&a.ows, &IID_IOleCommandTarget, &IID_IOleCommandTarget, (void **)&p) == S_OK && p == (IUnknown *)&a.ct); IUnknown_Release(p);
        p = (IUnknown *)1; CHECK(pQS((IUnknown *)&b.ows, &IID_IOleCommandTarget, &IID_IUnknown, (void **)&p) == E_NOINTERFACE && p == NULL);
        CHECK(pQS(NULL, &IID_IUnknown, &IID_IUnknown, (void **)&p) == E_FAIL && p == NULL);
        CHECK(pQSExec((IUnknown *)&a.ows, &IID_IOleCommandTarget, NULL, 7, 0, NULL, NULL) == 0x7ff0 && a.last_id == 7);
        { HWND h = (HWND)1; CHECK(pGetWindow((IUnknown *)&a.ows, &h) == S_OK && h == (HWND)0x1234 && pGetWindow((IUnknown *)&b.ows, &h) == E_FAIL && h == NULL); }
        { CLSID c; CHECK(pGetClassID((IUnknown *)&a.ows, &c) == 0x8fff2222 && IsEqualGUID(&c, &mock_clsid));
          memset(&c, 1, sizeof c); CHECK(pGetClassID(NULL, &c) == E_FAIL && IsEqualGUID(&c, &GUID_NULL) && pGetClassID((IUnknown *)&b.ows, &c) == E_FAIL); }
        CHECK(pExec((IUnknown *)&a.ows, NULL, 9, 0, NULL, NULL) == 0x7ff0 && a.last_id == 9 && pExec((IUnknown *)&b.ows, NULL, 9, 0, NULL, NULL) == E_NOINTERFACE);
        CHECK(pQueryStatus((IUnknown *)&a.ows, NULL, 3, NULL, NULL) == S_OK && a.last_args == 3 && pQueryStatus(NULL, NULL, 1, NULL, NULL) == E_FAIL);
        CHECK(a.ref == 1 && b.ref == 1);   /* every interface queried was released */

        /* SHWeakQueryInterface: the outer object gives up the reference the inner QI took */
        a.ref = 2; p = NULL;
        CHECK(pWeakQI((IUnknown *)&a.ows, (IUnknown *)&a.ows, &IID_IOleWindow, (void **)&p) == S_OK && p == (IUnknown *)&a.ow && a.ref == 2);
        pWeakRelease((IUnknown *)&a.ows, &p); CHECK(p == NULL && a.ref == 2);
        p = (IUnknown *)1; CHECK(pWeakQI((IUnknown *)&a.ows, (IUnknown *)&b.ows, &IID_IOleWindow, (void **)&p) == E_NOINTERFACE && p == NULL);
        CHECK(pWeakQI(NULL, (IUnknown *)&a.ows, &IID_IUnknown, (void **)&p) == E_INVALIDARG);

        /* SHPropertyBag_ReadLONG */
        { LONG v = 0xfeedface;
          CHECK(pBagReadLONG(&a.pb, L"val", &v) == S_OK && v == 0x55);
          /* another type is coerced to VT_I4 (SHPropertyBag_ReadType); one VariantChangeType rejects stays DISP_E_BADVARTYPE */
          a.bag_vt = VT_I2; v = 0xfeedface; CHECK(pBagReadLONG(&a.pb, L"val", &v) == S_OK && v == 0x55);
          a.bag_vt = VT_BLOB | VT_BYREF; v = 0xfeedface; CHECK(pBagReadLONG(&a.pb, L"val", &v) == DISP_E_BADVARTYPE && v == (LONG)0xfeedface);
          CHECK(pBagReadLONG(NULL, L"val", &v) == E_INVALIDARG && pBagReadLONG(&a.pb, NULL, &v) == E_INVALIDARG && pBagReadLONG(&a.pb, L"val", NULL) == E_INVALIDARG);
          CHECK(pBagReadLONG(&a.pb, L"other", &v) == E_FAIL); }
    }

    /* connection points: connect, invoke the sinks with packed parameters, disconnect */
    {
        Mock c, s; DWORD cookie = 0; IConnectionPoint *cp = NULL; DISPPARAMS dp; VARIANTARG vars[2];
        mock_init(&c, M_CPC); mock_init(&s, M_DISP);
        CHECK(pConnect((IUnknown *)&s.disp, &IID_NULL, TRUE, (IUnknown *)&c.ows, &cookie, &cp) == S_OK && cookie == 42 && cp == &c.cp && c.sink);
        CHECK(pSimpleInvoke(cp, 0xa0, NULL) == S_OK && s.calls == 1 && s.last_id == 0xa0 && s.last_args == 0);
        CHECK(pPack(&dp, vars, 2, VT_I4, 0xdeadbeef, VT_BSTR, (BSTR)0xdeadcafe) == S_OK && dp.cArgs == 2 && dp.rgvarg == vars && !dp.cNamedArgs);
        CHECK(V_VT(&vars[1]) == VT_I4 && V_I4(&vars[1]) == (LONG)0xdeadbeef && V_VT(&vars[0]) == VT_BSTR && V_BSTR(&vars[0]) == (BSTR)0xdeadcafe);   /* reversed */
        CHECK(pSimpleInvoke(cp, 0xa1, &dp) == S_OK && s.calls == 2 && s.last_args == 2);
        /* IConnectionPoint_InvokeWithCancel (#283, missing before): like SimpleInvoke, none once *cancel is TRUE */
        { BOOL cancel = FALSE;
          CHECK(pInvokeWithCancel(cp, 0xa2, &dp, &cancel, NULL) == S_OK && s.calls == 3 && s.last_id == 0xa2 && s.last_args == 2);
          cancel = TRUE; CHECK(pInvokeWithCancel(cp, 0xa3, NULL, &cancel, NULL) == S_OK && s.calls == 3);
          CHECK(pInvokeWithCancel(cp, 0xa4, NULL, NULL, NULL) == S_OK && s.calls == 4 && s.last_args == 0);
          CHECK(pInvokeWithCancel(NULL, 1, NULL, NULL, NULL) == E_INVALIDARG);
          s.calls = 2; }
        CHECK(pPack(&dp, NULL, 0) == S_OK && dp.cArgs == 0 && dp.rgvarg == NULL);
        CHECK(pPack(&dp, vars, 1, VT_EMPTY, 10) == S_OK && V_VT(&vars[0]) == VT_I4 && V_I4(&vars[0]) == 10);   /* VT_EMPTY packs as VT_I4 */
        IConnectionPoint_Release(cp);
        CHECK(pConnect(NULL, &IID_NULL, FALSE, (IUnknown *)&c.ows, &cookie, NULL) == S_OK && cookie == 0 && !c.sink);
        CHECK(pConnect((IUnknown *)&s.disp, &IID_NULL, TRUE, NULL, &cookie, &cp) == E_FAIL && cp == NULL);
        CHECK(pConnect((IUnknown *)&s.disp, &IID_NULL, TRUE, (IUnknown *)&s.disp, &cookie, &cp) == E_NOINTERFACE);
        CHECK(pSimpleInvoke(NULL, 1, NULL) == E_INVALIDARG);
        CHECK(c.ref == 1 && s.ref == 1);
    }
    /* bug: sinks were only asked for IDispatch; Windows asks for the connection point's own
     * interface (GetConnectionInterface) first, then IDispatch */
    {
        Mock c, s; DWORD cookie = 0; IConnectionPoint *cp = NULL;
        mock_init(&c, M_CPC); mock_init(&s, M_DIID); c.cp_iid = &DIID_mock;
        CHECK(pConnect((IUnknown *)&s.disp, &DIID_mock, TRUE, (IUnknown *)&c.ows, &cookie, &cp) == S_OK);
        CHECK(pSimpleInvoke(cp, 0xb0, NULL) == S_OK && s.calls == 1 && s.last_id == 0xb0 && s.diid_qis == 1);   /* only the dispinterface */
        CHECK(pCPInvoke((IUnknown *)&c.ows, &DIID_mock, 0xb1, NULL, 0) == S_OK && s.calls == 2 && s.last_id == 0xb1 && s.diid_qis == 2);
        s.ifaces = M_DIID | M_DISP;
        CHECK(pSimpleInvoke(cp, 0xb2, NULL) == S_OK && s.calls == 3 && s.diid_qis == 3);   /* the IID wins over IDispatch */
        c.cp_iid = NULL;   /* no interface to ask for: IDispatch only */
        CHECK(pSimpleInvoke(cp, 0xb3, NULL) == S_OK && s.calls == 4 && s.diid_qis == 3);
        s.ifaces = M_DIID;
        CHECK(pSimpleInvoke(cp, 0xb4, NULL) == S_OK && s.calls == 4);   /* neither: the sink is skipped */
        CHECK(pCPInvoke(NULL, &DIID_mock, 1, NULL, 0) == E_NOINTERFACE);
        IConnectionPoint_Release(cp);
        CHECK(pConnect(NULL, &DIID_mock, FALSE, (IUnknown *)&c.ows, &cookie, NULL) == S_OK);
        CHECK(c.ref == 1 && s.ref == 1);
    }
    /* IUnknown_ProfferService: no object is E_FAIL whatever else is passed (Wine's ordinal.c; it was E_INVALIDARG) */
    {
        Mock b; DWORD cookie = 5; mock_init(&b, 0);
        CHECK(pProffer(NULL, &IID_NULL, NULL, NULL) == E_FAIL && pProffer(NULL, &IID_NULL, NULL, &cookie) == E_FAIL && cookie == 5);
        CHECK(pProffer((IUnknown *)&b.ows, &IID_NULL, NULL, &cookie) == E_NOINTERFACE && cookie == 5 && b.ref == 1);
    }
}

/* the ...Wrap aliases, shared memory, counters, threads, FDSA and the small system helpers */
static LONG thread_order;
static DWORD WINAPI sync_cb(void *p) { InterlockedCompareExchange(&thread_order, 1, 0); *(int *)p += 1; return 0; }
static DWORD WINAPI thread_proc(void *p) { Sleep(20); InterlockedCompareExchange(&thread_order, 2, 1); *(int *)p += 10; return 0; }
static DWORD WINAPI work_item(void *p) { SetEvent((HANDLE)p); return 0; }
/* CTF_COINIT / CTF_THREAD_REF / CTF_PROCESS_REF: what the callback and the procedure see */
static HRESULT (WINAPI *pGetThreadRef)(IUnknown **);
static struct { HRESULT cb_co, proc_co, proc_tref; LONG *tcount, *pcount; LONG t_in, p_in; HANDLE done; } ct;
static DWORD WINAPI coinit_cb(void *p)
{
    (void)p;
    ct.cb_co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);   /* S_FALSE: already in an STA */
    if (SUCCEEDED(ct.cb_co)) CoUninitialize();
    return 0;
}
static DWORD WINAPI coinit_proc(void *p)
{
    (void)p;
    IUnknown *u = (IUnknown *)1;
    ct.proc_co = CoInitializeEx(NULL, COINIT_MULTITHREADED);     /* RPC_E_CHANGED_MODE in the STA */
    if (SUCCEEDED(ct.proc_co)) CoUninitialize();
    ct.proc_tref = pGetThreadRef(&u);                             /* thread references are per thread */
    if (SUCCEEDED(ct.proc_tref)) IUnknown_Release(u);
    ct.t_in = ct.tcount ? *ct.tcount : -1;
    ct.p_in = ct.pcount ? *ct.pcount : -1;
    SetEvent(ct.done);
    return 0;
}
static void test_misc_helpers(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll"), k32 = GetModuleHandleA("kernel32.dll"), u32 = GetModuleHandleA("user32.dll");
    ORD(pAlloc, 7, HANDLE (WINAPI *)(const void *, DWORD, DWORD));
    ORD(pLock, 8, void *(WINAPI *)(HANDLE, DWORD));
    ORD(pUnlock, 9, BOOL (WINAPI *)(void *));
    ORD(pFree, 10, BOOL (WINAPI *)(HANDLE, DWORD));
    ORD(pMap, 11, HANDLE (WINAPI *)(HANDLE, DWORD, DWORD, DWORD, DWORD));
    ORD(pCmpXchg, 342, void *(WINAPI *)(void **, void *, void *));
    ORD(pCounterNamed, 423, HANDLE (WINAPI *)(const WCHAR *, DWORD));
    ORD(pCounterGet, 223, LONG (WINAPI *)(HANDLE));
    ORD(pCounterInc, 224, LONG (WINAPI *)(HANDLE));
    ORD(pCounterDec, 424, LONG (WINAPI *)(HANDLE));
    ORD(pCreateThread, 16, BOOL (WINAPI *)(LPTHREAD_START_ROUTINE, void *, DWORD, LPTHREAD_START_ROUTINE));
    ORD(pQueueWork, 260, BOOL (WINAPI *)(LPTHREAD_START_ROUTINE, void *, LONG, DWORD_PTR, DWORD_PTR *, const char *, DWORD));
    ORD(pSysWinDir, 444, UINT (WINAPI *)(WCHAR *, UINT));
    ORD(pExpandA, 459, DWORD (WINAPI *)(const char *, char *, DWORD));
    ORD(pExpandUserW, 464, DWORD (WINAPI *)(HANDLE, const WCHAR *, WCHAR *, DWORD));
    ORD(pAcceptA, 14, HRESULT (WINAPI *)(char *, DWORD *));
    ORD(pFdsaInit, 208, BOOL (WINAPI *)(DWORD, DWORD, void *, void *, DWORD));
    ORD(pFdsaDestroy, 209, BOOL (WINAPI *)(void *));
    ORD(pFdsaInsert, 210, DWORD (WINAPI *)(void *, DWORD, const void *));
    ORD(pFdsaDelete, 211, BOOL (WINAPI *)(void *, DWORD));
    ORD(pSetBits, 165, LONG (WINAPI *)(HWND, int, DWORD, DWORD));
    ORD(pCreateFileWrapW, 52, HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, SECURITY_ATTRIBUTES *, DWORD, DWORD, HANDLE));
    ORD(pCharUpperWrapW, 43, WCHAR *(WINAPI *)(WCHAR *));
    ORD(pDeleteMenuWrap, 425, BOOL (WINAPI *)(HMENU, UINT, UINT));
    ORD(pLongPathWrapA, 458, DWORD (WINAPI *)(const char *, char *, DWORD));
    BOOL (WINAPI *pESC)(void) = (void *)GetProcAddress(shl, "IsInternetESCEnabled");
    CHECK(pESC != NULL); if (!pESC) return;
    DWORD pid = GetCurrentProcessId(); char a[MAX_PATH]; WCHAR w[MAX_PATH]; DWORD n;

    /* ...Wrap exports are the plain functions */
    CHECK((void *)pCreateFileWrapW == (void *)GetProcAddress(k32, "CreateFileW") && (void *)pCharUpperWrapW == (void *)GetProcAddress(u32, "CharUpperW"));
    CHECK(GetProcAddress(shl, (LPCSTR)83) == GetProcAddress(k32, "GetModuleHandleW") && !GetProcAddress(shl, "GetModuleHandleWrapW") && GetProcAddress(shl, (LPCSTR)125) == GetProcAddress(GetModuleHandleA("advapi32.dll"), "RegOpenKeyExW"));
    CHECK(GetProcAddress(shl, "NoSuchFunctionWrapW") == NULL && GetProcAddress(shl, "Wrap") == NULL);
    wcscpy(w, L"wrap"); CHECK(pCharUpperWrapW(w) == w && WEQ(w, L"WRAP"));
    {
        HANDLE f = pCreateFileWrapW(L"shl_wrap.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE); CloseHandle(f);
        CHECK(pLongPathWrapA("shl_wrap.txt", a, MAX_PATH) == 12 && DeleteFileA("shl_wrap.txt"));
        HMENU m = CreatePopupMenu(); AppendMenuA(m, MF_STRING, 5, "x");
        CHECK(pDeleteMenuWrap(m, 5, MF_BYCOMMAND) && GetMenuItemCount(m) == 0 && !pDeleteMenuWrap(m, 5, MF_BYCOMMAND)); DestroyMenu(m);
    }

    /* SHAllocShared / SHLockShared / SHUnlockShared / SHFreeShared / SHMapHandle */
    {
        DWORD v = 0x12345678, *p;
        HANDLE h = pAlloc(&v, 4, pid), h2;
        CHECK(h != NULL && (p = pLock(h, pid)) && *p == 0x12345678);
        *p = 0x12345679; CHECK(pUnlock(p));
        CHECK((p = pLock(h, pid)) && *p == 0x12345679 && pUnlock(p) && !pUnlock(NULL));
        SetLastError(0xdeadbeef); CHECK(pMap(NULL, pid, pid, 0, 0) == NULL && GetLastError() == 0xdeadbeef);
        h2 = pMap(h, pid, pid, 0, DUPLICATE_SAME_ACCESS);
        CHECK(h2 && h2 != h && (p = pLock(h2, pid)) && *p == 0x12345679 && pUnlock(p) && pFree(h2, pid));
        CHECK(pFree(h, pid) && pFree(NULL, pid) && pLock(NULL, pid) == NULL);
        h = pAlloc(NULL, 10, pid); CHECK(h && (p = pLock(h, pid)) != NULL && pUnlock(p) && pFree(h, pid));
    }

    /* review regressions */
    {
        IStream *fs = NULL; HGLOBAL hg = (HGLOBAL)1; char a2[MAX_PATH]; HKEY k; DWORD t, n2;
        /* bug: GetHGlobalFromStream took any stream for a memory stream */
        CHECK(SHCreateStreamOnFileEx(L"shl_rev.bin", STGM_CREATE | STGM_READWRITE, 0, FALSE, NULL, &fs) == S_OK);
        CHECK(GetHGlobalFromStream(fs, &hg) == E_INVALIDARG);
        IStream_Release(fs);
        /* SHCreateMemStream is not an HGLOBAL stream either */
        fs = SHCreateMemStream((const BYTE *)"m", 1); hg = (HGLOBAL)1;
        CHECK(fs && GetHGlobalFromStream(fs, &hg) == E_INVALIDARG && GetHGlobalFromStream(fs, NULL) == E_INVALIDARG); IStream_Release(fs);

        /* bug: undefined mode bits were accepted */
        CHECK(SHCreateStreamOnFileEx(L"shl_rev.bin", 3, 0, FALSE, NULL, &fs) == E_INVALIDARG && SHCreateStreamOnFileEx(L"shl_rev.bin", 0x70, 0, FALSE, NULL, &fs) == E_INVALIDARG);
        CHECK(SHCreateStreamOnFileEx(L"shl_rev.bin", 0x2000, 0, FALSE, NULL, &fs) == E_INVALIDARG);
        DeleteFileA("shl_rev.bin");
        /* bug: "C:" as the target read past its NUL (the prefix counts "C:\") */
        strcpy(a2, "keep"); CHECK(PathRelativePathToA(a2, "C:\\x", FILE_ATTRIBUTE_DIRECTORY, "C:", FILE_ATTRIBUTE_DIRECTORY) && !strcmp(a2, ".."));
        /* PathQuoteSpaces needs room for the quotes and a NUL below MAX_PATH */
        memset(a2, 'x', 257); a2[3] = ' '; a2[257] = 0; CHECK(!PathQuoteSpacesA(a2) && a2[0] == 'x');
        /* bug: SHSetValueA stored REG_MULTI_SZ as ANSI bytes */
        CHECK(SHSetValueA(HKEY_CURRENT_USER, "Software\\TitaniaRev", "m", REG_MULTI_SZ, "ab\0cd\0", 7) == 0);
        { WCHAR mw[16]; n2 = sizeof mw; CHECK(SHGetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaRev", L"m", &t, mw, &n2) == 0 && t == REG_MULTI_SZ && !memcmp(mw, L"ab\0cd\0", 14)); }
        SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaRev");
        /* bug: SHGetShellKey's subkeys were one off (SHKEY_Subkey_ResourceName 0x1000 was missing) */
        {
            HKEY (WINAPI *pShellKey)(DWORD, const WCHAR *, BOOL) = (void *)GetProcAddress(shl, (LPCSTR)491);
            HKEY sk = pShellKey ? pShellKey(1 | 0x2000, L"TitaniaRevSK", TRUE) : NULL;   /* SHKEY_Subkey_Handlers */
            CHECK(sk != NULL); if (sk) RegCloseKey(sk);
            CHECK(!RegOpenKeyA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Handlers\\TitaniaRevSK", &k)); RegCloseKey(k);
            SHDeleteKeyA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Handlers\\TitaniaRevSK");
        }
    }

    /* SHInterlockedCompareExchange */
    {
        void *x = (void *)1;
        CHECK(pCmpXchg(&x, (void *)2, (void *)1) == (void *)1 && x == (void *)2 && pCmpXchg(&x, (void *)3, (void *)1) == (void *)2 && x == (void *)2);
    }

    /* global counters */
    {
        HANDLE c = pCounterNamed(L"TitaniaShlCounter", 5), c2;
        CHECK(c && pCounterGet(c) == 5 && pCounterInc(c) == 6 && pCounterGet(c) == 6 && pCounterDec(c) == 5);
        c2 = pCounterNamed(L"TitaniaShlCounter", 0); CHECK(c2 && pCounterGet(c2) == 5);   /* the same named counter */
        CloseHandle(c2); CloseHandle(c);
        c = pCounterNamed(NULL, 0); CHECK(c && pCounterGet(c) == 0 && pCounterDec(c) == 0); CloseHandle(c);
    }

    /* SHCreateThread: the sync callback runs before it returns */
    {
        int v = 0; thread_order = 0;
        CHECK(pCreateThread(thread_proc, &v, 0, sync_cb) && v >= 1 && thread_order >= 1);
        for (int i = 0; i < 200 && v != 11; i++) Sleep(5);
        CHECK(v == 11 && thread_order == 2);
        /* bug: CTF_COINIT, CTF_THREAD_REF and CTF_PROCESS_REF were ignored */
        HRESULT (WINAPI *pCreateRef)(LONG *, IUnknown **) = (void *)GetProcAddress(shl, "SHCreateThreadRef");
        HRESULT (WINAPI *pSetRef)(IUnknown *) = (void *)GetProcAddress(shl, "SHSetThreadRef");
        HRESULT (WINAPI *pReleaseRef)(void) = (void *)GetProcAddress(shl, "SHReleaseThreadRef");
        HMODULE shc = LoadLibraryA("shcore.dll");
        void (WINAPI *pSetProc)(IUnknown *) = shc ? (void *)GetProcAddress(shc, "SetProcessReference") : NULL;
        HRESULT (WINAPI *pGetProc)(IUnknown **) = shc ? (void *)GetProcAddress(shc, "GetProcessReference") : NULL;
        pGetThreadRef = (void *)GetProcAddress(shl, "SHGetThreadRef");
        CHECK(pCreateRef && pSetRef && pReleaseRef && pGetThreadRef && pSetProc && pGetProc);
        CHECK(GetProcAddress(shc, "SHCreateThreadRef") == (FARPROC)pCreateRef && GetProcAddress(shl, "_SHGetInstanceExplorer") == (FARPROC)pGetProc);
        CHECK(GetProcAddress(GetModuleHandleA("shell32.dll") ? GetModuleHandleA("shell32.dll") : LoadLibraryA("shell32.dll"), "SHGetInstanceExplorer") == (FARPROC)pGetProc);
        /* the same for every function whose code is in shcore (bug: each DLL gave an address of its own) */
        static const char *const fwd[] = {
            "SHCreateStreamOnFileA", "SHCreateStreamOnFileW", "SHCreateStreamOnFileEx", "SHCreateMemStream", "SHOpenRegStreamA", "SHOpenRegStreamW",
            "SHOpenRegStream2A", "SHOpenRegStream2W", "SHUnicodeToUnicode", "SHAnsiToAnsi", "SHCopyKeyA", "SHCopyKeyW", "SHDeleteKeyA", "SHDeleteKeyW",
            "SHEnumKeyExA", "SHEnumKeyExW", "SHEnumValueA", "SHEnumValueW", "IStream_Read", "IStream_Write", "IStream_Reset", "IStream_Size",
            "IUnknown_AtomicRelease", "IUnknown_GetSite", "IUnknown_QueryService", "IUnknown_Set", "IUnknown_SetSite", "SHCreateThread",
            "SHCreateThreadRef", "SHGetThreadRef", "SHSetThreadRef", "SHReleaseThreadRef", "IsOS", "SHDeleteEmptyKeyA", "SHDeleteEmptyKeyW", "SHRegGetIntW" };
        for (size_t i = 0; i < sizeof fwd / sizeof *fwd; i++) {
            FARPROC a = GetProcAddress(shl, fwd[i]), b = GetProcAddress(shc, fwd[i]);
            if (!a || a != b) { printf("FAIL %s: shlwapi %p, shcore %p\n", fwd[i], (void *)a, (void *)b); fails++; }
        }
        static const char *const fwd32[] = { "CommandLineToArgvW", "GetCurrentProcessExplicitAppUserModelID", "SetCurrentProcessExplicitAppUserModelID" };
        for (size_t i = 0; i < sizeof fwd32 / sizeof *fwd32; i++) {
            FARPROC a = GetProcAddress(GetModuleHandleA("shell32.dll"), fwd32[i]), b = GetProcAddress(shc, fwd32[i]);
            if (!a || a != b) { printf("FAIL %s: shell32 %p, shcore %p\n", fwd32[i], (void *)a, (void *)b); fails++; }
        }
        if (pCreateRef && pSetRef && pReleaseRef && pGetThreadRef && pSetProc && pGetProc) {
            LONG tc = 0xdead, pc = 0xdead; IUnknown *tobj = NULL, *pobj = NULL, *u;
            /* SHCreateThreadRef / SHGetThreadRef / SHSetThreadRef / SHReleaseThreadRef (Wine's thread.c) */
            CHECK(pSetRef(NULL) == S_OK);
            u = (IUnknown *)1; CHECK(pGetThreadRef(&u) == E_NOINTERFACE && u == NULL);
            CHECK(pCreateRef(&tc, &tobj) == S_OK && tobj && tc == 1);
            u = (IUnknown *)1; CHECK(pGetThreadRef(&u) == E_NOINTERFACE && u == NULL);   /* not set by creating it */
            CHECK(pSetRef(tobj) == S_OK && tc == 1);                                      /* no AddRef */
            CHECK(pGetThreadRef(&u) == S_OK && u == tobj && tc == 2 && IUnknown_Release(u) == 1);
            CHECK(IUnknown_QueryInterface(tobj, &IID_IUnknown, (void **)&u) == S_OK && u == tobj && tc == 2 && IUnknown_Release(u) == 1);
            u = (IUnknown *)1; CHECK(IUnknown_QueryInterface(tobj, &IID_IDispatch, (void **)&u) == E_NOINTERFACE && u == NULL);
            pc = 7; u = (IUnknown *)1;
            CHECK(pCreateRef(NULL, &u) == E_INVALIDARG && pCreateRef(&pc, NULL) == E_INVALIDARG && pc == 7);
            CHECK(pCreateRef(&pc, &pobj) == S_OK && pc == 1);
            pSetProc(NULL); u = (IUnknown *)1; CHECK(pGetProc(&u) == E_FAIL && u == NULL);
            pSetProc(pobj); CHECK(pc == 1 && pGetProc(&u) == S_OK && u == pobj && pc == 2 && IUnknown_Release(u) == 1);

            /* the new thread: STA from CTF_COINIT for the callback and the procedure; the references
             * held while the procedure runs and released when it returns */
            ct.done = CreateEventA(NULL, TRUE, FALSE, NULL); ct.tcount = &tc; ct.pcount = &pc;
            CHECK(pCreateThread(coinit_proc, NULL, CTF_COINIT | CTF_THREAD_REF | CTF_PROCESS_REF, coinit_cb));
            CHECK(WaitForSingleObject(ct.done, 5000) == WAIT_OBJECT_0);
            CHECK(ct.cb_co == S_FALSE && ct.proc_co == RPC_E_CHANGED_MODE && ct.proc_tref == E_NOINTERFACE && ct.t_in == 2 && ct.p_in == 2);
            for (int i = 0; i < 200 && (tc != 1 || pc != 1); i++) Sleep(5);
            CHECK(tc == 1 && pc == 1);
            /* without the flags: no COM, no references */
            ResetEvent(ct.done);
            CHECK(pCreateThread(coinit_proc, NULL, 0, coinit_cb) && WaitForSingleObject(ct.done, 5000) == WAIT_OBJECT_0);
            CHECK(ct.cb_co == S_OK && ct.proc_co == S_OK && ct.t_in == 1 && ct.p_in == 1);
            /* CTF_THREAD_REF without a thread reference set: nothing to hold */
            pSetRef(NULL); ResetEvent(ct.done);
            CHECK(pCreateThread(coinit_proc, NULL, CTF_THREAD_REF, NULL) && WaitForSingleObject(ct.done, 5000) == WAIT_OBJECT_0 && ct.t_in == 1);
            CloseHandle(ct.done);
            /* SHReleaseThreadRef: releases and clears this thread's reference */
            pSetRef(tobj); IUnknown_AddRef(tobj);
            CHECK(tc == 2 && pReleaseRef() == S_OK && tc == 1 && pGetThreadRef(&u) == E_NOINTERFACE && pReleaseRef() == S_FALSE && tc == 1);
            pSetProc(NULL);
            CHECK(IUnknown_Release(tobj) == 0 && tc == 0 && IUnknown_Release(pobj) == 0 && pc == 0);
        }
        HANDLE e = CreateEventA(NULL, TRUE, FALSE, NULL); DWORD_PTR id = 7;
        CHECK(pQueueWork(work_item, e, 0, 0, &id, NULL, 0) && id == 0 && WaitForSingleObject(e, 5000) == WAIT_OBJECT_0);
        CloseHandle(e);
    }

    /* Windows directory, environment, accept languages, ESC */
    {
        WCHAR ref[MAX_PATH]; GetSystemWindowsDirectoryW(ref, MAX_PATH);
        CHECK(pSysWinDir(w, MAX_PATH) == wcslen(ref) && WEQ(w, ref));
        SetEnvironmentVariableA("TT_SHL_X", "val");
        CHECK(pExpandA("a%TT_SHL_X%b", a, MAX_PATH) == 6 && !strcmp(a, "avalb"));
        CHECK(pExpandUserW(NULL, L"%TT_SHL_X%", w, MAX_PATH) == 4 && WEQ(w, L"val"));
        SetLastError(0xdeadbeef); CHECK(pExpandUserW((HANDLE)0x44, L"%TT_SHL_X%", w, MAX_PATH) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
        {
            /* GetAcceptLanguages as Windows 8 and later (Wine's ordinal.c) */
            ORD(pAcceptW, 15, HRESULT (WINAPI *)(WCHAR *, DWORD *));
            const char *ie = "Software\\Microsoft\\Internet Explorer\\International";
            HKEY k; char orig[256]; DWORD on = sizeof orig, ot = 0;
            RegCreateKeyA(HKEY_CURRENT_USER, ie, &k);
            LONG had = RegQueryValueExA(k, "AcceptLanguage", NULL, &ot, (BYTE *)orig, &on);
            RegSetValueExA(k, "AcceptLanguage", 0, REG_SZ, (const BYTE *)"de-DE,en", 9);
            n = MAX_PATH; CHECK(pAcceptA(a, &n) == S_OK && n == 8 && !strcmp(a, "de-DE,en"));
            n = MAX_PATH; CHECK(pAcceptW(w, &n) == S_OK && n == 8 && WEQ(w, L"de-DE,en"));
            /* bug: a NULL buffer was E_INVALIDARG; it asks for the size, with the NUL */
            n = 3; CHECK(pAcceptA(NULL, &n) == S_OK && n == 9);
            n = 0; CHECK(pAcceptW(NULL, &n) == S_OK && n == 9);
            n = 8; CHECK(pAcceptA(a, &n) == HRESULT_FROM_WIN32(ERROR_MORE_DATA) && n == 8);   /* the registry value: the length stays */
            n = 0; CHECK(pAcceptA(a, &n) == E_INVALIDARG && pAcceptA(a, NULL) == E_INVALIDARG && pAcceptW(NULL, NULL) == E_INVALIDARG);
            RegDeleteValueA(k, "AcceptLanguage");
            n = MAX_PATH; CHECK(pAcceptA(a, &n) == S_OK && n == strlen(a) && n > 0);   /* the locale name */
            DWORD need = n;
            n = 1; CHECK(pAcceptA(NULL, &n) == S_OK && n == need + 1);
            /* bug: too small for the locale name was ERROR_MORE_DATA; Windows 8+ say ERROR_CANNOT_COPY with 0 */
            n = 1; CHECK(pAcceptA(a, &n) == HRESULT_FROM_WIN32(ERROR_CANNOT_COPY) && n == 0);
            n = need; CHECK(pAcceptW(w, &n) == HRESULT_FROM_WIN32(ERROR_CANNOT_COPY) && n == 0);
            if (!had) RegSetValueExA(k, "AcceptLanguage", 0, ot, (const BYTE *)orig, on);
            RegCloseKey(k);
        }
        CHECK(!pESC());
    }

    /* FDSA: grows into its own buffer, Destroy then reports it */
    {
        struct { DWORD num_items; void *mem; DWORD blocks_alloced; BYTE inc, block_size, flags; } info;
        char mem[20];
        CHECK(pFdsaInit(5, 0, &info, mem, 4) && info.inc == 1 && info.blocks_alloced == 4 && info.mem == mem && !info.flags);
        CHECK(pFdsaInsert(&info, 99, "bbbbb") == 0 && pFdsaInsert(&info, 0, "aaaaa") == 0 && pFdsaInsert(&info, 2, "ccccc") == 2 && pFdsaInsert(&info, 9, "ddddd") == 3);
        CHECK(info.mem == mem && pFdsaInsert(&info, 1, "xxxxx") == 1 && info.mem != mem && info.flags == 1 && info.blocks_alloced == 5);
        CHECK(!memcmp(info.mem, "aaaaaxxxxxbbbbbcccccddddd", 25) && pFdsaDelete(&info, 1) && !memcmp(info.mem, "aaaaabbbbbcccccddddd", 20));
        CHECK(!pFdsaDelete(&info, 4) && info.num_items == 4 && !pFdsaDestroy(&info));
        CHECK(pFdsaInit(5, 2, &info, mem, 4) && pFdsaDestroy(&info));
    }

    /* SHSetWindowBits */
    {
        HWND h = CreateWindowExA(0, "STATIC", "", WS_POPUP | WS_BORDER, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        LONG old = GetWindowLongA(h, GWL_STYLE);
        CHECK(pSetBits(h, GWL_STYLE, WS_BORDER | WS_TABSTOP, WS_TABSTOP) == old);
        CHECK((GetWindowLongA(h, GWL_STYLE) & (WS_BORDER | WS_TABSTOP)) == WS_TABSTOP && (GetWindowLongA(h, GWL_STYLE) & WS_POPUP));
        CHECK(pSetBits(NULL, GWL_STYLE, 1, 1) == 0);
        DestroyWindow(h);
    }
}

/* ole32 streams on HGLOBALs (CreateStreamOnHGlobal): the bytes live in the HGLOBAL, which the
 * stream locks for every access and grows with GlobalReAlloc (Wine's ole32/tests/hglobalstream.c) */
static void test_hglobal_streams(void)
{
    IStream *fs = NULL, *cl = NULL; HGLOBAL h, h2 = NULL; char *p, r[64]; STATSTG st2; ULARGE_INTEGER nsz; LARGE_INTEGER o; ULONG got; void *noise[8]; int i;

    /* bug: CreateStreamOnHGlobal(h, FALSE) kept its bytes elsewhere: the caller's handle never saw the
     * writes, and GetHGlobalFromStream handed out a second block the stream freed on Release */
    h = GlobalAlloc(GMEM_MOVEABLE, 4);
    p = GlobalLock(h); memcpy(p, "abcd", 4); GlobalUnlock(h);
    CHECK(CreateStreamOnHGlobal(h, FALSE, &fs) == S_OK);
    CHECK(IStream_Stat(fs, &st2, STATFLAG_NONAME) == S_OK && st2.cbSize.QuadPart == 4);   /* the size is GlobalSize */
    o.QuadPart = 0; CHECK(IStream_Seek(fs, o, STREAM_SEEK_END, NULL) == S_OK && IStream_Write(fs, "ef", 2, NULL) == S_OK);
    CHECK(GetHGlobalFromStream(fs, &h2) == S_OK && h2 == h && GlobalSize(h) == 6 && (p = GlobalLock(h)) != NULL && !memcmp(p, "abcdef", 6));
    p[0] = 'A'; GlobalUnlock(h);   /* and the stream reads the handle */
    CHECK((GlobalFlags(h) & GMEM_LOCKCOUNT) == 0);   /* the stream holds no lock between calls */
    /* bug: a short read was S_FALSE; an HGLOBAL stream returns S_OK (SHCreateMemStream's S_FALSE) */
    got = 0; o.QuadPart = 0; IStream_Seek(fs, o, STREAM_SEEK_SET, NULL);
    CHECK(IStream_Read(fs, r, 8, &got) == S_OK && got == 6 && !memcmp(r, "Abcdef", 6));
    got = 77; CHECK(IStream_Read(fs, r, 8, &got) == S_OK && got == 0);   /* at the end */
    /* a zero-length write past the end writes nothing but grows the stream to the position (Win11 26100) */
    o.QuadPart = 100; IStream_Seek(fs, o, STREAM_SEEK_SET, NULL); got = 77;
    CHECK(IStream_Write(fs, "", 0, &got) == S_OK && got == 0 && GlobalSize(h) == 100);
    /* bug: growing far moved the block and with it the handle (the caller's dangled). A GMEM_MOVEABLE
     * handle keeps its value; the data stays and GlobalSize follows */
    nsz.QuadPart = 0x80000; CHECK(IStream_SetSize(fs, nsz) == S_OK);
    CHECK(GetHGlobalFromStream(fs, &h2) == S_OK && h2 == h && GlobalSize(h) == 0x80000 && (p = GlobalLock(h)) != NULL && !memcmp(p, "Abcdef", 6) && !p[0x7ffff]);
    /* the caller's lock does not stop the stream from growing (GlobalReAlloc with GMEM_MOVEABLE) */
    nsz.QuadPart = 0x100000; CHECK(IStream_SetSize(fs, nsz) == S_OK && GlobalSize(h) == 0x100000);
    GlobalUnlock(h);
    nsz.QuadPart = 2; CHECK(IStream_SetSize(fs, nsz) == S_OK && GetHGlobalFromStream(fs, &h2) == S_OK && h2 == h && GlobalSize(h) == 2);
    /* a clone shares the HGLOBAL and has its own position */
    CHECK(IStream_Clone(fs, &cl) == S_OK && GetHGlobalFromStream(cl, &h2) == S_OK && h2 == h);
    o.QuadPart = 2; IStream_Seek(cl, o, STREAM_SEEK_SET, NULL);
    CHECK(IStream_Write(cl, "cd", 2, &got) == S_OK && got == 2 && GlobalSize(h) == 4);
    o.QuadPart = 0; IStream_Seek(fs, o, STREAM_SEEK_SET, NULL);
    CHECK(IStream_Read(fs, r, 4, &got) == S_OK && got == 4 && !memcmp(r, "Abcd", 4));
    CHECK(IStream_Release(fs) == 0 && GlobalSize(h) == 4);   /* the clone keeps it alive */
    CHECK(IStream_Release(cl) == 0);
    CHECK(GlobalSize(h) == 4 && (p = GlobalLock(h)) != NULL && !memcmp(p, "Abcd", 4));   /* fDeleteOnRelease FALSE: still the caller's */
    GlobalUnlock(h); CHECK(GlobalFree(h) == NULL);

    /* bug: 8 x 100 bytes with other allocations in between moved the block; GlobalSize(h) on the
     * caller's handle then crashed */
    h = GlobalAlloc(GMEM_MOVEABLE, 0);
    CHECK(CreateStreamOnHGlobal(h, FALSE, &fs) == S_OK);
    memset(r, 'A', sizeof r);
    for (i = 0; i < 8; i++) {
        CHECK(IStream_Write(fs, r, 50, NULL) == S_OK && IStream_Write(fs, r, 50, NULL) == S_OK);
        noise[i] = HeapAlloc(GetProcessHeap(), 0, 100 * (i + 1));
    }
    CHECK(GetHGlobalFromStream(fs, &h2) == S_OK && h2 == h && IStream_Release(fs) == 0);
    CHECK(GlobalSize(h) == 800 && (p = GlobalLock(h)) != NULL && p[0] == 'A' && p[799] == 'A');
    GlobalUnlock(h); CHECK(GlobalFree(h) == NULL);
    for (i = 0; i < 8; i++) HeapFree(GetProcessHeap(), 0, noise[i]);

    /* bug: a stream on an HGLOBAL its owner freed read, and reallocated, whatever lived there next.
     * Windows (Wine's test_freed_hglobal): reads return nothing, growing fails */
    h = GlobalAlloc(GMEM_DDESHARE | GMEM_NODISCARD | GMEM_MOVEABLE, 7);
    p = GlobalLock(h); memcpy(p, "Robert", 7); GlobalUnlock(h);
    CHECK(CreateStreamOnHGlobal(h, FALSE, &fs) == S_OK);
    got = 0; CHECK(IStream_Read(fs, r, 32, &got) == S_OK && got == 7 && !strcmp(r, "Robert"));
    CHECK(GlobalFree(h) == NULL);
    p = HeapAlloc(GetProcessHeap(), 0, 7); memset(p, 'Z', 7);   /* what the freed block may be reused for */
    o.QuadPart = 0; IStream_Seek(fs, o, STREAM_SEEK_SET, NULL);
    memset(r, 0, sizeof r); got = 77;
    CHECK(IStream_Read(fs, r, 32, &got) == S_OK && got == 0 && r[0] == 0);
    nsz.QuadPart = 32; CHECK(IStream_SetSize(fs, nsz) == E_OUTOFMEMORY);
    got = 77; CHECK(IStream_Write(fs, "0123456789abcdef0123456789abcdef", 32, &got) == E_OUTOFMEMORY && got == 0);
    CHECK(!memcmp(p, "ZZZZZZZ", 7) && HeapSize(GetProcessHeap(), 0, p) == 7);
    CHECK(IStream_Release(fs) == 0);
    HeapFree(GetProcessHeap(), 0, p);

    /* fDeleteOnRelease TRUE frees the caller's handle with the stream */
    h = GlobalAlloc(GMEM_MOVEABLE, 16);
    CHECK(CreateStreamOnHGlobal(h, TRUE, &fs) == S_OK && IStream_Release(fs) == 0);
    SetLastError(0xdeadbeef); CHECK(GlobalSize(h) == 0 && GetLastError() == ERROR_INVALID_HANDLE);

    /* a GMEM_FIXED block works, too; its handle is the pointer, which changes when the block has to move (as on Windows) */
    h = GlobalAlloc(GMEM_FIXED, 4); memcpy(h, "wxyz", 4);
    CHECK(CreateStreamOnHGlobal(h, TRUE, &fs) == S_OK);
    nsz.QuadPart = 0x100000; CHECK(IStream_SetSize(fs, nsz) == S_OK);
    CHECK(GetHGlobalFromStream(fs, &h2) == S_OK && h2 && GlobalSize(h2) == 0x100000 && !memcmp(GlobalLock(h2), "wxyz", 4) && !((char *)h2)[0xfffff]);
    CHECK(IStream_Release(fs) == 0);

    /* NULL: a new zero-sized moveable HGLOBAL the stream owns */
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &fs) == S_OK && GetHGlobalFromStream(fs, &h) == S_OK && h && GlobalSize(h) == 0);
    CHECK(((UINT_PTR)h & (2 * sizeof(void *) - 1)) == sizeof(void *));
    /* bug: the handle fetched before the writes went stale when the stream grew */
    for (i = 0; i < 8; i++) { CHECK(IStream_Write(fs, r, 64, NULL) == S_OK); noise[i] = HeapAlloc(GetProcessHeap(), 0, 3000 * (i + 1)); }
    CHECK(IStream_Write(fs, "xyz", 3, NULL) == S_OK && GetHGlobalFromStream(fs, &h2) == S_OK && h2 == h && GlobalSize(h) == 515);
    p = GlobalLock(h); CHECK(p && !memcmp(p + 512, "xyz", 3)); GlobalUnlock(h);
    for (i = 0; i < 8; i++) HeapFree(GetProcessHeap(), 0, noise[i]);
    /* HGLOBAL streams use 32-bit LowPart for SetSize and Seek (Windows/Wine hglobalstream parity) */
    nsz.QuadPart = ((ULONGLONG)1 << 62) | 515; CHECK(IStream_SetSize(fs, nsz) == S_OK && GlobalSize(h) == 515);
    o.QuadPart = (LONGLONG)1 << 61; CHECK(IStream_Seek(fs, o, STREAM_SEEK_SET, NULL) == S_OK);
    got = 77; CHECK(IStream_Read(fs, r, 1, &got) == S_OK && got == 1 && GlobalSize(h) == 515);
    CHECK(IStream_Release(fs) == 0 && CreateStreamOnHGlobal(NULL, TRUE, NULL) == E_INVALIDARG);
    SetLastError(0xdeadbeef); CHECK(GlobalSize(h) == 0 && GetLastError() == ERROR_INVALID_HANDLE);   /* freed with the stream */

    /* bug: SHCreateMemStream's buffer aborted the process when it could not grow */
    fs = SHCreateMemStream((const BYTE *)"hello", 5);
    nsz.QuadPart = (ULONGLONG)1 << 62; CHECK(fs && IStream_SetSize(fs, nsz) == E_OUTOFMEMORY);
    { ULARGE_INTEGER np; o.QuadPart = (LONGLONG)1 << 61; CHECK(IStream_Seek(fs, o, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 0); }   /* 32-bit positions */
    CHECK(IStream_Read(fs, r, 8, &got) == S_OK && got == 5 && !memcmp(r, "hello", 5));   /* unchanged; partial read before EOF: S_OK */
    CHECK(IStream_Read(fs, r, 8, &got) == S_FALSE && got == 0);                          /* at EOF: S_FALSE */
    CHECK(IStream_Stat(fs, &st2, STATFLAG_NONAME) == S_OK && st2.cbSize.QuadPart == 5);
    /* growing in steps keeps the contents and zeroes the gap */
    o.QuadPart = 100000; IStream_Seek(fs, o, STREAM_SEEK_SET, NULL);
    CHECK(IStream_Write(fs, "end", 3, &got) == S_OK && got == 3);
    o.QuadPart = 0; IStream_Seek(fs, o, STREAM_SEEK_SET, NULL);
    CHECK(IStream_Read(fs, r, 8, &got) == S_OK && got == 8 && !memcmp(r, "hello\0\0\0", 8));
    o.QuadPart = 100000; IStream_Seek(fs, o, STREAM_SEEK_SET, NULL);
    CHECK(IStream_Read(fs, r, 3, &got) == S_OK && got == 3 && !memcmp(r, "end", 3));
    CHECK(IStream_Release(fs) == 0);
}

/* "msgbox": ShellMessageBoxA/W with string and number inserts; Titania's MessageBox logs
 * "MessageBox [caption]: text", which tests/run_tests.sh checks (review M2: the A version read its
 * char* inserts as WCHAR strings) */
static int msgbox_mode(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    int (WINAPIV *pA)(HINSTANCE, HWND, const char *, const char *, UINT, ...) = (void *)GetProcAddress(shl, "ShellMessageBoxA");
    int (WINAPIV *pW)(HINSTANCE, HWND, const WCHAR *, const WCHAR *, UINT, ...) = (void *)GetProcAddress(shl, "ShellMessageBoxW");
    if (!pA || !pW) { printf("no ShellMessageBox\n"); return 1; }
    pA(NULL, NULL, "ansi %1 n=%2!d!", "CapA", MB_OK, "abcdef", 42);
    pW(NULL, NULL, L"wide %1 n=%2!d!", L"CapW", MB_OK, L"uvwxyz", 7);
    printf("MSGBOX DONE\n");
    return 0;
}

/* SHMessageBoxCheck: the box with its "do not show" check box, driven from a second thread (bug: no check
 * box and the value was never written, so a box could not be turned off; Yes/No came back as given). */
#define MBC_KEY "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\LowRegistry\\DontShowMeThisDialogAgain"
#define MBC_OLDKEY "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\DontShowMeThisDialogAgain"
static struct {
    const WCHAR *caption;
    BOOL tick, close;          /* tick the check box; close with WM_CLOSE instead of a button */
    int button;                /* the button to press */
    BOOL seen, has_ok, has_cancel, has_yes, has_no, text_ok;
    const WCHAR *text;
    DWORD tid;                 /* the thread that shows the box */
    volatile LONG done;        /* the call returned: the driver stops looking */
    volatile LONG gave_up;     /* the box was not found: the driver closed the thread's windows instead */
} mbc;
static HWND mbc_checkbox;
static BOOL CALLBACK mbc_child(HWND c, LPARAM lp)
{
    WCHAR cls[32], t[256];
    GetClassNameW(c, cls, 32);
    if (!lstrcmpiW(cls, L"Button") && (GetWindowLongW(c, GWL_STYLE) & 0xF) == BS_AUTOCHECKBOX) mbc_checkbox = c;
    if (!lstrcmpiW(cls, L"Static") && GetWindowTextW(c, t, 256) && mbc.text && !wcscmp(t, mbc.text)) mbc.text_ok = TRUE;
    return TRUE;
}
static BOOL CALLBACK mbc_close_all(HWND w, LPARAM lp)
{
    PostMessageW(w, WM_CLOSE, 0, 0);
    InterlockedExchange(&mbc.gave_up, TRUE);
    return TRUE;
}
static DWORD WINAPI mbc_driver(void *p)
{
    HWND d = NULL;
    /* the box once it is on screen: DialogBox shows it after WM_INITDIALOG, with all its controls. (Bug in this test:
     * FindWindow finds the dialog while DialogBox is still creating it, before its controls exist; the check box was
     * not ticked, nothing was stored, and the next call, expected to show no box, blocked for good.) */
    for (int i = 0; i < 1000 && !mbc.done; i++) {
        if ((d = FindWindowW(NULL, mbc.caption)) && IsWindowVisible(d)) break;
        d = NULL;
        Sleep(10);
    }
    if (!d) {   /* not there: every window the call shows is closed, so the test fails (gave_up) instead of hanging */
        while (!mbc.done) { EnumThreadWindows(mbc.tid, mbc_close_all, 0); Sleep(50); }
        return 0;
    }
    mbc.seen = TRUE;
    mbc_checkbox = NULL;
    EnumChildWindows(d, mbc_child, 0);
    mbc.has_ok = GetDlgItem(d, IDOK) != NULL; mbc.has_cancel = GetDlgItem(d, IDCANCEL) != NULL;
    mbc.has_yes = GetDlgItem(d, IDYES) != NULL; mbc.has_no = GetDlgItem(d, IDNO) != NULL;
    if (mbc.tick && mbc_checkbox) SendMessageW(mbc_checkbox, BM_SETCHECK, BST_CHECKED, 0);
    if (mbc.close) PostMessageW(d, WM_CLOSE, 0, 0);
    else PostMessageW(d, WM_COMMAND, MAKEWPARAM(mbc.button, BN_CLICKED), (LPARAM)GetDlgItem(d, mbc.button));
    return 0;
}
/* runs the box with the driver; the driver's thread is joined */
static int mbc_run(int (WINAPI *f)(HWND, const WCHAR *, const WCHAR *, UINT, int, const WCHAR *), const WCHAR *text, const WCHAR *caption,
                   UINT type, int def, const WCHAR *id)
{
    mbc.seen = mbc.has_ok = mbc.has_cancel = mbc.has_yes = mbc.has_no = mbc.text_ok = FALSE;
    mbc.text = text;
    mbc.tid = GetCurrentThreadId(); mbc.done = FALSE; mbc.gave_up = FALSE;
    if (!mbc.caption) mbc.caption = caption;
    HANDLE t = CreateThread(NULL, 0, mbc_driver, NULL, 0, NULL);
    CHECK(t != NULL);
    int r = f(NULL, text, caption, type, def, id);
    InterlockedExchange(&mbc.done, TRUE);
    if (t) { CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0); CloseHandle(t); }
    CHECK(!mbc.gave_up);   /* a box the driver could not find (wrong caption, never shown) */
    return r;
}
static BOOL mbc_stored(const char *name, char *v, DWORD n)
{
    DWORD type = 0;
    return RegGetValueA(HKEY_CURRENT_USER, MBC_KEY, name, RRF_RT_ANY, &type, v, &n) == ERROR_SUCCESS && type == REG_SZ;
}
static void test_msgbox_check_dialog(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    int (WINAPI *pW)(HWND, const WCHAR *, const WCHAR *, UINT, int, const WCHAR *) = (void *)GetProcAddress(shl, "SHMessageBoxCheckW");
    int (WINAPI *pA)(HWND, const char *, const char *, UINT, int, const char *) = (void *)GetProcAddress(shl, "SHMessageBoxCheckA");
    CHECK(pW && pA);
    if (!pW || !pA) return;
    char v[64];
    RegDeleteKeyValueA(HKEY_CURRENT_USER, MBC_KEY, "TitaniaMbc1"); RegDeleteKeyValueA(HKEY_CURRENT_USER, MBC_KEY, "TitaniaMbc2");
    /* MB_YESNO, ticked, Yes: IDYES (not IDOK), "NO" stored; from then on iDefault and no box */
    mbc.caption = NULL; mbc.tick = TRUE; mbc.close = FALSE; mbc.button = IDYES;
    CHECK(mbc_run(pW, L"Exit without saving?", L"TT mbc 1", MB_YESNO | MB_ICONQUESTION, IDNO, L"TitaniaMbc1") == IDYES);
    CHECK(mbc.seen && mbc.has_yes && mbc.has_no && !mbc.has_ok && !mbc.has_cancel && mbc.text_ok && mbc_checkbox);
    CHECK(mbc_stored("TitaniaMbc1", v, sizeof v) && !strcmp(v, "NO"));
    mbc.caption = NULL;
    CHECK(mbc_run(pW, L"Exit without saving?", L"TT mbc 1", MB_YESNO, IDNO, L"TitaniaMbc1") == IDNO && !mbc.seen);   /* not "remember the answer" */
    /* MB_OKCANCEL, not ticked, Cancel: IDCANCEL, nothing stored, shown again */
    mbc.caption = NULL; mbc.tick = FALSE; mbc.button = IDCANCEL;
    CHECK(mbc_run(pW, L"Second", L"TT mbc 2", MB_OKCANCEL, IDOK, L"TitaniaMbc2") == IDCANCEL);
    CHECK(mbc.seen && mbc.has_ok && mbc.has_cancel && !mbc.has_yes && !mbc_stored("TitaniaMbc2", v, sizeof v));
    mbc.caption = NULL; mbc.button = IDOK;
    CHECK(mbc_run(pW, L"Second", L"TT mbc 2", MB_OKCANCEL, IDCANCEL, L"TitaniaMbc2") == IDOK && mbc.seen);
    /* MB_OK: one button; the close box gives IDCANCEL even without a Cancel button; no caption: "Error!" */
    mbc.caption = L"Error!"; mbc.close = TRUE; mbc.tick = FALSE;
    CHECK(mbc_run(pW, L"Third", NULL, MB_OK, IDOK, L"TitaniaMbc2") == IDCANCEL);
    CHECK(mbc.seen && mbc.has_ok && !mbc.has_cancel && !mbc.has_yes && !mbc_stored("TitaniaMbc2", v, sizeof v));
    /* the narrow entry point: ticked, No */
    mbc.caption = L"TT mbc A"; mbc.close = FALSE; mbc.tick = TRUE; mbc.button = IDNO;
    CHECK(mbc_run((void *)pA, (const WCHAR *)"Narrow", (const WCHAR *)"TT mbc A", MB_YESNO, IDYES, (const WCHAR *)"TitaniaMbc2") == IDNO);
    CHECK(mbc_stored("TitaniaMbc2", v, sizeof v) && !strcmp(v, "NO"));
    CHECK(mbc_run((void *)pA, (const WCHAR *)"Narrow", (const WCHAR *)"TT mbc A", MB_YESNO, IDYES, (const WCHAR *)"TitaniaMbc2") == IDYES && !mbc.seen);
    RegDeleteKeyValueA(HKEY_CURRENT_USER, MBC_KEY, "TitaniaMbc1"); RegDeleteKeyValueA(HKEY_CURRENT_USER, MBC_KEY, "TitaniaMbc2");
    /* the values that suppress it: "no"/"false"/"0" strings or a DWORD 0, also under the pre-Vista key;
     * "yes" or a DWORD 1 do not */
    HKEY hk; DWORD d0 = 0, d1 = 1;
    RegCreateKeyA(HKEY_CURRENT_USER, MBC_OLDKEY, &hk);
    RegSetValueExA(hk, "TitaniaOld", 0, REG_SZ, (const BYTE *)"no", 3);
    RegSetValueExA(hk, "TitaniaDw", 0, REG_DWORD, (const BYTE *)&d0, 4);
    RegSetValueExA(hk, "TitaniaFalse", 0, REG_SZ, (const BYTE *)"False", 6);
    RegSetValueExA(hk, "TitaniaYes", 0, REG_SZ, (const BYTE *)"yes", 4);
    RegSetValueExA(hk, "TitaniaDw1", 0, REG_DWORD, (const BYTE *)&d1, 4);
    RegCloseKey(hk);
    mbc.caption = L"TT mbc old";
    CHECK(mbc_run(pW, L"t", L"TT mbc old", MB_OKCANCEL, 77, L"TitaniaOld") == 77 && !mbc.seen);
    CHECK(mbc_run(pW, L"t", L"TT mbc old", MB_OKCANCEL, 78, L"TitaniaDw") == 78 && !mbc.seen);
    CHECK(mbc_run(pW, L"t", L"TT mbc old", MB_OKCANCEL, 79, L"TitaniaFalse") == 79 && !mbc.seen);
    mbc.caption = NULL; mbc.close = FALSE; mbc.tick = FALSE; mbc.button = IDOK;
    CHECK(mbc_run(pW, L"t", L"TT mbc yes", MB_OKCANCEL, 80, L"TitaniaYes") == IDOK && mbc.seen);
    mbc.caption = NULL;
    CHECK(mbc_run(pW, L"t", L"TT mbc dw1", MB_OKCANCEL, 81, L"TitaniaDw1") == IDOK && mbc.seen);
    /* no id: the box, nothing stored anywhere */
    mbc.caption = NULL; mbc.tick = TRUE;
    CHECK(mbc_run(pW, L"t", L"TT mbc noid", MB_OK, 82, NULL) == IDOK && mbc.seen);
    CHECK(!mbc_stored("", v, sizeof v));
    RegDeleteKeyA(HKEY_CURRENT_USER, MBC_OLDKEY);
}

/* the same policy as MessageBox (review F1: the check-box dialog blocked forever without a compositor
 * while MessageBox answered itself): TITANIA_MSGBOX=auto (the runner) or no compositor -> MessageBox's
 * automatic answer, nothing recorded; the dialog itself in a child with TITANIA_MSGBOX=dialog */
static void test_msgbox_check(void)
{
    HMODULE shl = GetModuleHandleA("shlwapi.dll");
    int (WINAPI *pW)(HWND, const WCHAR *, const WCHAR *, UINT, int, const WCHAR *) = (void *)GetProcAddress(shl, "SHMessageBoxCheckW");
    int (WINAPI *pA)(HWND, const char *, const char *, UINT, int, const char *) = (void *)GetProcAddress(shl, "SHMessageBoxCheckA");
    char v[64], knob[16] = "", exe2[MAX_PATH];
    CHECK(pW && pA);
    if (!pW || !pA) return;
    if (!GetEnvironmentVariableA("TITANIA_MSGBOX", knob, sizeof knob)) knob[0] = 0;
    if (!strcmp(knob, "auto")) {
        RegDeleteKeyValueA(HKEY_CURRENT_USER, MBC_KEY, "TitaniaMbcAuto");
        CHECK(pW(NULL, L"auto", L"TT mbc auto", MB_YESNO, IDNO, L"TitaniaMbcAuto") == IDYES);
        CHECK(pW(NULL, L"auto", NULL, MB_OKCANCEL, IDCANCEL, L"TitaniaMbcAuto") == IDOK);
        CHECK(pA(NULL, "auto", "TT mbc auto", MB_OK, 55, "TitaniaMbcAuto") == IDOK);
        /* one policy, one answer: SHMessageBoxCheck answers as MessageBox does (topic 80: retry/cancel boxes
         * answer IDCANCEL so a retry loop ends, cancel/try/continue IDCONTINUE) */
        CHECK(pW(NULL, L"auto", L"TT mbc auto", MB_RETRYCANCEL, 57, L"TitaniaMbcAuto") == IDCANCEL);
        CHECK(MessageBoxW(NULL, L"auto", L"TT mbc auto", MB_RETRYCANCEL) == IDCANCEL);
        CHECK(pW(NULL, L"auto", L"TT mbc auto", MB_CANCELTRYCONTINUE, 58, L"TitaniaMbcAuto") == IDCONTINUE);
        CHECK(MessageBoxW(NULL, L"auto", L"TT mbc auto", MB_CANCELTRYCONTINUE) == IDCONTINUE);
        CHECK(pW(NULL, L"auto", L"TT mbc auto", MB_ABORTRETRYIGNORE, 59, L"TitaniaMbcAuto") == IDIGNORE);
        CHECK(!mbc_stored("TitaniaMbcAuto", v, sizeof v));
        /* MAKEINTRESOURCE text and caption are string resources, not pointers (review F11: it faulted) */
        CHECK(pW(NULL, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(2), MB_OK, 56, L"TitaniaMbcAuto") == IDOK);
        CHECK(pA(NULL, MAKEINTRESOURCEA(1), MAKEINTRESOURCEA(2), MB_OK, 56, "TitaniaMbcAuto") == IDOK);
    } else printf("  NOTE: TITANIA_MSGBOX is not auto, automatic answers not tested\n");
    /* the dialog: a child with TITANIA_MSGBOX=dialog */
    SetEnvironmentVariableA("TITANIA_MSGBOX", "dialog");
    char cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exe2, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" msgbox-dialog", exe2);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 1;
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0);
        GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    CHECK(code == 0);
    if (knob[0]) SetEnvironmentVariableA("TITANIA_MSGBOX", knob); else SetEnvironmentVariableA("TITANIA_MSGBOX", NULL);
}

static DWORD WINAPI memstream_clone_worker(void *arg)
{
    IStream *c = (IStream *)arg;
    BYTE buf[512];
    memset(buf, 0x5A, sizeof buf);
    for (int i = 0; i < 64; i++) {
        LARGE_INTEGER pos; pos.QuadPart = (LONGLONG)i * 256;
        IStream_Seek(c, pos, STREAM_SEEK_SET, NULL);
        ULONG put = 0, got = 0;
        IStream_Write(c, buf, sizeof buf, &put);
        IStream_Seek(c, pos, STREAM_SEEK_SET, NULL);
        BYTE r[64];
        IStream_Read(c, r, sizeof r, &got);
    }
    IStream_Release(c);
    return 0;
}

static void test_wave_b1_regressions(void)
{
    /* 1. SHREGENUM_BOTH large overlapping HKCU+HKLM enumeration, deduplication, and write invalidation */
    {
        const WCHAR *path = L"Software\\TitaniaUSLarge";
        RegDeleteTreeW(HKEY_CURRENT_USER, path); RegDeleteKeyW(HKEY_CURRENT_USER, path);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, path); RegDeleteKeyW(HKEY_LOCAL_MACHINE, path);
        HUSKEY h = NULL;
        CHECK(SHRegCreateUSKeyW(path, KEY_ALL_ACCESS, NULL, &h, SHREGSET_FORCE_HKCU | SHREGSET_FORCE_HKLM) == 0 && h);
        if (h) {
            WCHAR vn[64];
            for (DWORD i = 0; i < 120; i++) {
                swprintf(vn, 64, L"Val_%03lu", i);
                DWORD v = i + 1000;
                CHECK(SHRegWriteUSValueW(h, vn, REG_DWORD, &v, 4, SHREGSET_FORCE_HKCU) == 0);
            }
            for (DWORD i = 60; i < 180; i++) {
                /* mix case on overlapping [60..119] to verify case-insensitive dedup */
                swprintf(vn, 64, i < 120 ? L"val_%03lu" : L"Val_%03lu", i);
                DWORD v = i + 2000;
                CHECK(SHRegWriteUSValueW(h, vn, REG_DWORD, &v, 4, SHREGSET_FORCE_HKLM) == 0);
            }
            DWORD t0 = GetTickCount();
            DWORD subs = 99, vals = 0, maxv = 0;
            CHECK(SHRegQueryInfoUSKeyW(h, &subs, NULL, &vals, &maxv, SHREGENUM_BOTH) == 0 && subs == 0 && vals == 180 && maxv == 7);
            DWORD count = 0;
            for (;;) {
                DWORD n = 64, t = 0, d = 0, dl = 4;
                LONG r = SHRegEnumUSValueW(h, count, vn, &n, &t, &d, &dl, SHREGENUM_BOTH);
                if (r == ERROR_NO_MORE_ITEMS) break;
                CHECK(r == 0 && t == REG_DWORD);
                /* HKCU values (0..119) must come first with 1000+i, HKLM unique (120..179) with 2000+i */
                if (count < 120) CHECK(d >= 1000 && d < 1120);
                else CHECK(d >= 2120 && d < 2180);
                count++;
            }
            CHECK(count == 180);
            CHECK(GetTickCount() - t0 < 5000);
            /* Write invalidation: adding a new value must be visible on next enum from 0 */
            DWORD extra = 9999;
            CHECK(SHRegWriteUSValueW(h, L"ZExtra", REG_DWORD, &extra, 4, SHREGSET_FORCE_HKLM) == 0);
            CHECK(SHRegQueryInfoUSKeyW(h, NULL, NULL, &vals, NULL, SHREGENUM_BOTH) == 0 && vals == 181);
            /* SHRegCreateUSKeyW with relative HUSKEY must invalidate parent's SHREGENUM_BOTH subkey cache mid-enum */
            HUSKEY subA = NULL, subB = NULL;
            CHECK(SHRegCreateUSKeyW(L"SubA", KEY_ALL_ACCESS, h, &subA, SHREGSET_FORCE_HKCU) == 0 && subA);
            if (subA) SHRegCloseUSKey(subA);
            DWORD kn = 64;
            CHECK(SHRegEnumUSKeyW(h, 0, vn, &kn, SHREGENUM_BOTH) == 0 && WEQ(vn, L"SubA"));
            CHECK(SHRegCreateUSKeyW(L"SubB", KEY_ALL_ACCESS, h, &subB, SHREGSET_FORCE_HKCU) == 0 && subB);
            if (subB) SHRegCloseUSKey(subB);
            kn = 64;
            CHECK(SHRegEnumUSKeyW(h, 1, vn, &kn, SHREGENUM_BOTH) == 0);
            kn = 64;
            CHECK(SHRegEnumUSKeyW(h, 2, vn, &kn, SHREGENUM_BOTH) == ERROR_NO_MORE_ITEMS);
            SHRegCloseUSKey(h);
        }
        RegDeleteTreeW(HKEY_CURRENT_USER, path); RegDeleteKeyW(HKEY_CURRENT_USER, path);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, path); RegDeleteKeyW(HKEY_LOCAL_MACHINE, path);
    }

    /* 2. wvsprintfW/A and wsprintfW/A NULL buffer/format guards */
    {
        CHECK(wsprintfW(NULL, L"%d", 1) == 0);
        CHECK(wsprintfA(NULL, "%d", 1) == 0);
        WCHAR wb[16] = L"ok";
        char ab[16] = "ok";
        CHECK(wsprintfW(wb, NULL) == 0);
        CHECK(wsprintfA(ab, NULL) == 0);
    }

    /* 3. Cloned SHCreateMemStream concurrent writes/reads (shared membuf mutex vs realloc UAF) */
    {
        IStream *root = SHCreateMemStream((const BYTE *)"init", 4);
        CHECK(root != NULL);
        if (root) {
            HANDLE th[4] = { 0 };
            for (int i = 0; i < 4; i++) {
                IStream *cl = NULL;
                CHECK(IStream_Clone(root, &cl) == S_OK && cl != NULL);
                if (cl) th[i] = CreateThread(NULL, 0, memstream_clone_worker, cl, 0, NULL);
            }
            for (int i = 0; i < 4; i++) if (th[i]) { CHECK(WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0); CloseHandle(th[i]); }
            STATSTG st;
            CHECK(IStream_Stat(root, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart >= 63 * 256 + 512);
            IStream_Release(root);
        }
    }

    /* 4. Adversarial PathMatchSpec linear-time completion and skip-space semantics */
    {
        DWORD t0 = GetTickCount();
        CHECK(!PathMatchSpecW(L"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", L"*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b"));
        CHECK(!PathMatchSpecA("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b"));
        CHECK(GetTickCount() - t0 < 2000);
        CHECK(PathMatchSpecW(L"x.ext", L"* .ext"));
        CHECK(PathMatchSpecW(L"x.ext", L"*. ext"));
        CHECK(!PathMatchSpecW(L"x.ext", L"* . ext"));
        CHECK(!PathMatchSpecW(L"x.ext", L"*.ext "));
        CHECK(PathMatchSpecW(L"aa ac", L"*a * c"));
        CHECK(PathMatchSpecW(L"a", L"a**"));
        CHECK(!PathMatchSpecW(L"a", L"a *"));
    }
}

int main(int argc, char **argv)
{
    WCHAR buf[MAX_PATH];
    if (argc > 1 && !strcmp(argv[1], "msgbox")) return msgbox_mode();
    if (argc > 1 && !strcmp(argv[1], "msgbox-dialog")) { test_msgbox_check_dialog(); return fails; }

    /* PathCombine / PathAppend / PathCanonicalize */
    CHECK(PathCombineW(buf, L"C:\\dir", L"file.txt") && WEQ(buf, L"C:\\dir\\file.txt"));
    CHECK(PathCombineW(buf, L"C:\\dir\\sub", L"..\\x") && WEQ(buf, L"C:\\dir\\x"));
    CHECK(PathCombineW(buf, L"C:\\dir", L"D:\\abs") && WEQ(buf, L"D:\\abs"));
    CHECK(PathCombineW(buf, L"C:\\dir\\sub", L"\\root") && WEQ(buf, L"C:\\root"));
    wcscpy(buf, L"C:\\a"); CHECK(PathAppendW(buf, L"b\\c") && WEQ(buf, L"C:\\a\\b\\c"));
    CHECK(PathCanonicalizeW(buf, L"C:\\a\\.\\b\\..\\c") && WEQ(buf, L"C:\\a\\c"));
    CHECK(PathCanonicalizeW(buf, L"C:\\..") && WEQ(buf, L"C:\\"));

    /* components */
    CHECK(WEQ(PathFindFileNameW(L"C:\\dir\\file.txt"), L"file.txt"));
    CHECK(WEQ(PathFindExtensionW(L"C:\\dir\\file.tar.gz"), L".gz"));
    CHECK(WEQ(PathFindExtensionW(L"C:\\dir.x\\file"), L""));
    wcscpy(buf, L"C:\\dir\\file.txt"); CHECK(PathRemoveFileSpecW(buf) && WEQ(buf, L"C:\\dir"));
    wcscpy(buf, L"C:\\file.txt"); CHECK(PathRemoveFileSpecW(buf) && WEQ(buf, L"C:\\"));
    wcscpy(buf, L"C:\\"); CHECK(!PathRemoveFileSpecW(buf) && WEQ(buf, L"C:\\"));
    wcscpy(buf, L"C:\\dir\\file.txt"); PathStripPathW(buf); CHECK(WEQ(buf, L"file.txt"));
    wcscpy(buf, L"C:\\dir\\file.txt"); PathRemoveExtensionW(buf); CHECK(WEQ(buf, L"C:\\dir\\file"));
    wcscpy(buf, L"C:\\dir\\file.txt"); CHECK(PathRenameExtensionW(buf, L".doc") && WEQ(buf, L"C:\\dir\\file.doc"));
    wcscpy(buf, L"C:\\dir"); CHECK(PathAddBackslashW(buf) && WEQ(buf, L"C:\\dir\\"));
    PathRemoveBackslashW(buf); CHECK(WEQ(buf, L"C:\\dir"));
    wcscpy(buf, L"C:\\"); PathRemoveBackslashW(buf); CHECK(WEQ(buf, L"C:\\"));
    wcscpy(buf, L"C:\\dir\\file"); CHECK(PathStripToRootW(buf) && WEQ(buf, L"C:\\"));

    /* predicates */
    CHECK(PathIsRelativeW(L"dir\\file") && !PathIsRelativeW(L"C:\\x") && !PathIsRelativeW(L"\\x"));
    CHECK(PathIsRootW(L"C:\\") && PathIsRootW(L"\\") && PathIsRootW(L"\\\\server\\share") && !PathIsRootW(L"C:\\dir"));
    CHECK(PathIsUNCW(L"\\\\server\\share") && !PathIsUNCW(L"C:\\x"));
    CHECK(PathIsURLW(L"http://example.com/") && !PathIsURLW(L"C:\\x"));
    CHECK(PathGetDriveNumberW(L"d:\\x") == 3 && PathGetDriveNumberW(L"x") == -1);
    CHECK(PathIsSameRootW(L"C:\\a", L"c:\\b") && !PathIsSameRootW(L"C:\\a", L"D:\\a"));
    CHECK(PathMatchSpecW(L"file.TXT", L"*.txt") && PathMatchSpecW(L"a.c", L"*.h;*.c") && !PathMatchSpecW(L"a.cpp", L"*.c"));
    CHECK(PathCommonPrefixW(L"C:\\win\\desktop\\temp.txt", L"c:\\win\\tray\\sample.txt", buf) == 6 && WEQ(buf, L"C:\\win"));
    CHECK(PathRelativePathToW(buf, L"C:\\a\\b", FILE_ATTRIBUTE_DIRECTORY, L"C:\\a\\c\\f.txt", 0) && WEQ(buf, L"..\\c\\f.txt"));
    CHECK(WEQ(PathGetArgsW(L"\"C:\\Program Files\\x.exe\" -a -b"), L"-a -b"));
    wcscpy(buf, L"C:\\Program Files"); CHECK(PathQuoteSpacesW(buf) && WEQ(buf, L"\"C:\\Program Files\""));
    PathUnquoteSpacesW(buf); CHECK(WEQ(buf, L"C:\\Program Files"));

    /* file system */
    GetModuleFileNameW(NULL, buf, MAX_PATH);
    CHECK(PathFileExistsW(buf) && !PathIsDirectoryW(buf));
    PathRemoveFileSpecW(buf);
    CHECK(PathIsDirectoryW(buf) && !PathFileExistsW(L"C:\\definitely\\not\\here.txt"));

    /* Str* */
    CHECK(StrCmpIW(L"Hello", L"hELLO") == 0 && StrCmpW(L"a", L"b") < 0 && StrCmpNIW(L"abcX", L"ABCY", 3) == 0);
    CHECK(WEQ(StrStrIW(L"Hello World", L"WORLD"), L"World"));
    const WCHAR *hay = L"abcABCabc";
    CHECK(StrRStrIW(hay, NULL, L"ABC") == hay + 6);
    CHECK(WEQ(StrChrW(L"a,b", L','), L",b") && WEQ(StrRChrW(L"a,b,c", NULL, L','), L",c"));
    CHECK(StrToIntW(L"-42x") == -42 && StrToIntW(L"  -42x") == 0);   /* no leading blanks (Windows) */
    int v; CHECK(StrToIntExW(L"0x1F", STIF_SUPPORT_HEX, &v) && v == 31);
    CHECK(StrCmpLogicalW(L"file2", L"file10") < 0 && StrCmpLogicalW(L"File10", L"file10") == 0);
    /* a missing string is CompareString's error (0, less 2); numbers of any length; equal numbers: leading zeros */
    CHECK(StrCmpLogicalW(NULL, L"a") == -2 && StrCmpLogicalW(L"a", NULL) == -2 && StrCmpLogicalW(NULL, NULL) == -2);
    /* ("a separator behind every 19 digits"; more leading zeros first, before what follows; full-width digits behind; "$" before "@") */
    CHECK(StrCmpLogicalW(L"10000000000000000001", L"1000000000000000010") < 0 && StrCmpLogicalW(L"10000000000000000000", L"10000000000000000001") < 0);
    CHECK(StrCmpLogicalW(L"001", L"1") < 0 && StrCmpLogicalW(L"02a", L"2") < 0 && StrCmpLogicalW(L"2", L"02a") > 0 && StrCmpLogicalW(L"a01", L"a2") < 0 && StrCmpLogicalW(L"b01", L"a1") > 0);
    CHECK(StrCmpLogicalW(L"123", L"\xff11\xff12\xff13") < 0 && StrCmpLogicalW(L"\xff11\xff12\xff13", L"124") < 0 && StrCmpLogicalW(L"$", L"@") < 0 && StrCmpLogicalW(L"@", L"|") < 0 && StrCmpLogicalW(L"|", L"001") < 0);
    CHECK(StrCmpIW(L"uFF0D", L"") > 0 && StrCmpIW(L"_", L"A") < 0 && ChrCmpIW(L'_', L'A') == -1);
    {   /* the bounded ones stop at n: nothing behind it is read */
        DWORD old; char *pg = VirtualAlloc(NULL, 8192, MEM_COMMIT, PAGE_READWRITE);
        VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &old);
        memcpy(pg + 4092, "abcd", 4); CHECK(StrCmpNA(pg + 4092, "abcdef", 4) == 0 && StrCmpNIA(pg + 4092, "ABCx", 4) < 0);
        memcpy(pg + 4092, L"ab", 4); CHECK(StrCmpNW((WCHAR *)(pg + 4092), L"abc", 2) == 0 && StrIsIntlEqualW(TRUE, (WCHAR *)(pg + 4092), L"abc", 2));
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    CHECK(StrCmpLogicalW(L"@", L"001") < 0 && StrCmpLogicalW(L"a", L"1") > 0);
    /* the bounded comparisons set ERROR_INVALID_PARAMETER for a missing string (not StrCmpNA) */
    SetLastError(0xdeadbeef); CHECK(StrCmpNIA(NULL, NULL, 0) == -2 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(StrCmpNW(NULL, L"a", 1) == -2 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(StrCmpNIW(L"a", NULL, 1) == -2 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(StrCmpNA(NULL, NULL, 0) == 0 && GetLastError() == 0xdeadbeef);
    SetLastError(0xdeadbeef); CHECK(!StrIsIntlEqualA(FALSE, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!StrIsIntlEqualW(TRUE, NULL, L"a", 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(ChrCmpIA('a', 'z') == -1 && ChrCmpIA('Z', 'a') == 1 && ChrCmpIW(L'a', L'z') == -1 && ChrCmpIW(L'z', L'A') == 1);
    WCHAR *d = StrDupW(L"dup"); CHECK(d && WEQ(d, L"dup")); LocalFree(d);
    wcscpy(buf, L"  trim  "); CHECK(StrTrimW(buf, L" ") && WEQ(buf, L"trim"));
    CHECK(StrFormatByteSizeW(532, buf, MAX_PATH) && WEQ(buf, L"532 bytes"));
    CHECK(StrFormatByteSizeW(1340, buf, MAX_PATH) && WEQ(buf, L"1.30 KB"));
    CHECK(StrFormatByteSizeW(2400016, buf, MAX_PATH) && WEQ(buf, L"2.28 MB"));
    /* bug: 1178 bytes (1.150390625 KB) printed as "1.14 KB" (double truncation) */
    CHECK(StrFormatByteSizeW(1178, buf, MAX_PATH) && WEQ(buf, L"1.15 KB"));
    CHECK(StrFormatByteSizeW(1023, buf, MAX_PATH) && WEQ(buf, L"1023 bytes") && StrFormatByteSizeW(1024, buf, MAX_PATH) && WEQ(buf, L"1.00 KB"));
    CHECK(StrFormatByteSizeW(1000000, buf, MAX_PATH) && WEQ(buf, L"976 KB") && StrFormatByteSizeW(10485760, buf, MAX_PATH) && WEQ(buf, L"10.0 MB"));
    CHECK(StrFormatByteSizeW(0x7FFFFFFFFFFFFFFFLL, buf, MAX_PATH) && WEQ(buf, L"7.99 EB"));
    CHECK(StrFormatByteSizeW(1340, buf, 4) && WEQ(buf, L"1.3"));               /* truncated to the buffer */
    /* StrFormatByteSizeEx: truncate or round to the shown digits; E_INVALIDARG for bad flags or buffers */
    CHECK(StrFormatByteSizeEx(2047, SFBS_FLAGS_TRUNCATE_UNDISPLAYED_DECIMAL_DIGITS, buf, MAX_PATH) == S_OK && WEQ(buf, L"1.99 KB"));
    CHECK(StrFormatByteSizeEx(2047, SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT, buf, MAX_PATH) == S_OK && WEQ(buf, L"2.00 KB"));
    CHECK(StrFormatByteSizeEx(10234, SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT, buf, MAX_PATH) == S_OK && WEQ(buf, L"9.99 KB"));    /* 9.994 */
    CHECK(StrFormatByteSizeEx(10235, SFBS_FLAGS_ROUND_TO_NEAREST_DISPLAYED_DIGIT, buf, MAX_PATH) == S_OK && WEQ(buf, L"10.0 KB"));
    CHECK(StrFormatByteSizeEx(5, 3, buf, MAX_PATH) == E_INVALIDARG && StrFormatByteSizeEx(5, 1, NULL, 10) == E_INVALIDARG);
    CHECK(StrFormatByteSizeEx(1340, 1, buf, 4) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    /* StrFormatKBSize: whole KB rounded up, thousands separator; NULL when it does not fit */
    CHECK(StrFormatKBSizeW(1, buf, MAX_PATH) == buf && WEQ(buf, L"1 KB") && StrFormatKBSizeW(1263955968, buf, MAX_PATH) && WEQ(buf, L"1,234,332 KB"));
    CHECK(StrFormatKBSizeW(1263955968, buf, 5) == buf && WEQ(buf, L"1,23"));
    /* the ANSI forms; StrFormatByteSizeA takes a DWORD (bug: it was the 64-bit form) */
    char ab[32];
    CHECK(StrFormatByteSizeA(1340, ab, sizeof ab) == ab && !strcmp(ab, "1.30 KB"));
    CHECK(StrFormatByteSize64A(5368709120LL, ab, sizeof ab) == ab && !strcmp(ab, "5.00 GB"));
    CHECK(wnsprintfW(buf, 8, L"%d-%s", 12345, L"abcdef") == -1 && wcslen(buf) == 7);
    CHECK(wsprintfW(buf, L"%d:%04x:%s", 7, 0xab, L"w") == 8 && WEQ(buf, L"7:00ab:w"));
    char abuf[64]; CHECK(wsprintfA(abuf, "%s=%u", "n", 5u) == 3 && !strcmp(abuf, "n=5"));

    /* registry helpers */
    DWORD val = 77, type = 0, size = sizeof val, out = 0;
    CHECK(SHSetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaShlwapi", L"N", REG_DWORD, &val, sizeof val) == ERROR_SUCCESS);
    CHECK(SHGetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaShlwapi", L"N", &type, &out, &size) == ERROR_SUCCESS && type == REG_DWORD && out == 77);
    /* SHQueryValueEx: REG_EXPAND_SZ expanded to REG_SZ (MicrosoftEdgeUpdate.exe delay-loads it) */
    {
        HKEY k; WCHAR wv[260]; char av[260]; DWORD n;
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaShlwapi", 0, KEY_ALL_ACCESS, &k) == ERROR_SUCCESS);
        const WCHAR ex[] = L"%SystemRoot%\\x";
        RegSetValueExW(k, L"E", 0, REG_EXPAND_SZ, (const BYTE *)ex, sizeof ex);
        n = sizeof wv;
        CHECK(SHQueryValueExW(k, L"E", NULL, &type, wv, &n) == ERROR_SUCCESS && type == REG_SZ && WEQ(wv, L"C:\\windows\\x") && n == sizeof ex);
        n = 0;   /* size query: the larger of the stored and the expanded size (Windows; Wine's shreg tests) */
        CHECK(SHQueryValueExW(k, L"E", NULL, &type, NULL, &n) == ERROR_SUCCESS && n == sizeof ex);
        n = 4;
        CHECK(SHQueryValueExW(k, L"E", NULL, &type, wv, &n) == ERROR_MORE_DATA && n == sizeof ex);
        n = sizeof out;
        CHECK(SHQueryValueExW(k, L"N", NULL, &type, &out, &n) == ERROR_SUCCESS && type == REG_DWORD && out == 77 && n == 4);
        n = sizeof av;
        CHECK(SHQueryValueExA(k, "E", NULL, &type, av, &n) == ERROR_SUCCESS && type == REG_SZ && !strcmp(av, "C:\\windows\\x") && n == 15);
        n = sizeof wv;
        CHECK(SHQueryValueExW(k, L"Missing", NULL, &type, wv, &n) == ERROR_FILE_NOT_FOUND);
        RegCloseKey(k);
    }
    CHECK(SHDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaShlwapi") == ERROR_SUCCESS);
    CHECK(SHGetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaShlwapi", L"N", &type, &out, &size) == ERROR_FILE_NOT_FOUND);

    /* colors: round trip through HLS */
    WORD h, l, s;
    ColorRGBToHLS(RGB(255, 0, 0), &h, &l, &s);
    CHECK(h == 0 && l == 120 && s == 240);
    CHECK(ColorHLSToRGB(0, 120, 240) == RGB(255, 0, 0) && ColorHLSToRGB(80, 120, 240) == RGB(0, 255, 0));
    CHECK(ColorHLSToRGB(0, 240, 0) == RGB(255, 255, 255));

    /* streams */
    IStream *st = SHCreateMemStream((const BYTE *)"hello", 5);
    char rb[8] = { 0 }; ULONG got = 0; LARGE_INTEGER zero = { 0 }; ULARGE_INTEGER pos;
    CHECK(st && st->lpVtbl->Read(st, rb, 8, &got) == S_OK && got == 5 && !memcmp(rb, "hello", 5));
    CHECK(st->lpVtbl->Read(st, rb, 8, &got) == S_FALSE && got == 0);
    CHECK(st->lpVtbl->Seek(st, zero, STREAM_SEEK_END, &pos) == S_OK && pos.QuadPart == 5);
    st->lpVtbl->Write(st, "!", 1, NULL);
    STATSTG ss; CHECK(st->lpVtbl->Stat(st, &ss, STATFLAG_NONAME) == S_OK && ss.cbSize.QuadPart == 6);
    st->lpVtbl->Release(st);
    IStream *fs = NULL;
    CHECK(SHCreateStreamOnFileW(L"shlwapi_stream.bin", STGM_CREATE | STGM_READWRITE, &fs) == S_OK && fs);
    if (fs) {
        CHECK(fs->lpVtbl->Write(fs, "data", 4, &got) == S_OK && got == 4);
        fs->lpVtbl->Seek(fs, zero, STREAM_SEEK_SET, NULL);
        memset(rb, 0, sizeof rb);
        CHECK(fs->lpVtbl->Read(fs, rb, 4, &got) == S_OK && !memcmp(rb, "data", 4));
        fs->lpVtbl->Release(fs);
    }
    CHECK(DeleteFileW(L"shlwapi_stream.bin"));
    CHECK(SHCreateStreamOnFileW(L"missing_dir\\x.bin", STGM_READ, &fs) == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) ||
          SHCreateStreamOnFileW(L"missing_dir\\x.bin", STGM_READ, &fs) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));

    /* UrlUnescapeA/W: MicrosoftEdgeUpdate.exe (WebView2 bootstrapper) delay-loads UrlUnescapeA and died
     * with 0xC06D007F while it was missing */
    {
        char a[64]; DWORD n = sizeof a;
        CHECK(UrlUnescapeA((char *)"a%20b%2fc%zz%4", a, &n, 0) == S_OK && !strcmp(a, "a b/c%zz%4") && n == 10);
        n = sizeof a;
        CHECK(UrlUnescapeA((char *)"x%41?y%42#z%43", a, &n, URL_DONT_UNESCAPE_EXTRA_INFO) == S_OK && !strcmp(a, "xA?y%42#z%43") && n == 12);
        n = 3;   /* too small: E_POINTER and the size with the NUL */
        CHECK(UrlUnescapeA((char *)"ab%41cd", a, &n, 0) == E_POINTER && n == 6);
        n = 6;
        CHECK(UrlUnescapeA((char *)"ab%41cd", a, &n, 0) == S_OK && !strcmp(a, "abAcd") && n == 5);
        char in[] = "p%3Fq%25r";
        CHECK(UrlUnescapeA(in, NULL, NULL, URL_UNESCAPE_INPLACE) == S_OK && !strcmp(in, "p?q%r"));
        CHECK(UrlUnescapeA(NULL, a, &n, 0) == E_INVALIDARG);
        CHECK(UrlUnescapeA((char *)"x", NULL, &n, 0) == E_INVALIDARG);
        CHECK(UrlUnescapeA((char *)"x", a, NULL, 0) == E_INVALIDARG);

        WCHAR w[64]; n = 64;
        CHECK(UrlUnescapeW((WCHAR *)L"%e4%C3%A4", w, &n, 0) == S_OK && w[0] == 0xE4 && w[1] == 0xC3 && w[2] == 0xA4 && !w[3] && n == 3);
        n = 64;   /* URL_UNESCAPE_AS_UTF8 (0x40000): runs of escapes are UTF-8, a lone byte >= 0x80 is U+FFFD */
        CHECK(UrlUnescapeW((WCHAR *)L"%C3%A4%F0%9F%98%80%e4x", w, &n, 0x40000) == S_OK &&
              w[0] == 0xE4 && w[1] == 0xD83D && w[2] == 0xDE00 && w[3] == 0xFFFD && w[4] == 'x' && !w[5] && n == 5);
        n = 1;
        CHECK(UrlUnescapeW((WCHAR *)L"abc", w, &n, 0) == E_POINTER && n == 4);
        WCHAR iw[] = L"%41%42";
        CHECK(UrlUnescapeW(iw, NULL, NULL, URL_UNESCAPE_INPLACE) == S_OK && WEQ(iw, L"AB"));
        CHECK(UrlUnescapeW(NULL, w, &n, 0) == E_INVALIDARG);
    }

    test_us_keys();
    test_path_strings();
    test_path_files();
    test_str_family();
    test_reg_helpers();
    test_url_family();
    test_url_canon();
    test_reg_streams();
    test_data_blocks();
    test_assoc();
    test_ui_helpers();
    test_msgbox_check();
    test_streams_and_com();
    test_misc_helpers();
    test_hglobal_streams();
    test_wave_b1_regressions();
    /* Perf-B3: SHRegEnumUSKeyA/ValueA stack fast path + >256-char heap fallback + name-only fast path,
     * plus adversarial PathMatchSpec with space-skipping + multi-star ReDoS pattern */
    {
        const char *sub = "Software\\TitaniaShregAnsiPerf";
        SHDeleteKeyA(HKEY_CURRENT_USER, sub);
        HUSKEY hk = NULL;
        CHECK(SHRegCreateUSKeyA(sub, KEY_ALL_ACCESS, NULL, &hk, SHREGSET_HKCU) == ERROR_SUCCESS && hk);
        if (hk) {
            HUSKEY sk = NULL;
            CHECK(SHRegCreateUSKeyA("ShortSub", KEY_ALL_ACCESS, hk, &sk, SHREGSET_HKCU) == ERROR_SUCCESS && sk);
            if (sk) SHRegCloseUSKey(sk);
            char longv[320];
            memset(longv, 'v', 300); longv[300] = 0;
            CHECK(SHRegWriteUSValueA(hk, "short_val", REG_SZ, "abc", 4, SHREGSET_FORCE_HKCU) == ERROR_SUCCESS);
            CHECK(SHRegWriteUSValueA(hk, longv, REG_SZ, "long_data", 10, SHREGSET_FORCE_HKCU) == ERROR_SUCCESS);

            char kbuf[64]; DWORD kl = sizeof kbuf;
            CHECK(SHRegEnumUSKeyA(hk, 0, kbuf, &kl, SHREGENUM_BOTH) == ERROR_SUCCESS && !strcmp(kbuf, "ShortSub") && kl == 8);
            kl = sizeof kbuf;
            CHECK(SHRegEnumUSKeyA(hk, 1, kbuf, &kl, SHREGENUM_BOTH) == ERROR_NO_MORE_ITEMS);

            int seen_short = 0, seen_long = 0;
            for (DWORD idx = 0; ; idx++) {
                char vname[400]; DWORD vnl = sizeof vname, vt = 0;
                /* Name-only fast path (data == NULL && dlen == NULL) */
                LONG r = SHRegEnumUSValueA(hk, idx, vname, &vnl, &vt, NULL, NULL, SHREGENUM_BOTH);
                if (r == ERROR_NO_MORE_ITEMS) break;
                CHECK(r == ERROR_SUCCESS && vt == REG_SZ);
                char vdata[32] = { 0 }; DWORD vdl = sizeof vdata; vnl = sizeof vname;
                CHECK(SHRegEnumUSValueA(hk, idx, vname, &vnl, &vt, vdata, &vdl, SHREGENUM_BOTH) == ERROR_SUCCESS);
                if (!strcmp(vname, "short_val")) { seen_short++; CHECK(!strcmp(vdata, "abc") && vdl == 4); }
                else if (!strcmp(vname, longv)) { seen_long++; CHECK(!strcmp(vdata, "long_data") && vdl == 10); }
            }
            CHECK(seen_short == 1 && seen_long == 1);
            SHRegCloseUSKey(hk);
        }
        SHDeleteKeyA(HKEY_CURRENT_USER, sub);

        /* Adversarial PathMatchSpec with space + many '*' wildcards must complete in linear/polynomial time */
        CHECK(!PathMatchSpecA("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "* a*a*a*a*a*a*a*a*a*a*a*a*b"));
        CHECK(PathMatchSpecA("x.ext", "* .ext") && PathMatchSpecA("x.ext", "*. ext") && !PathMatchSpecA("x.ext", "* . ext"));
    }
    if (!fails) printf("SHLWAPI OK\n");
    return fails;
}
