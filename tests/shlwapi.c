/* shlwapi Path*, Str*, SH*, color and stream functions; user32 wsprintf. Expected values follow
 * Microsoft's documentation examples and Wine's shlwapi tests. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <shlwapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define WEQ(a, b) (!wcscmp((a), (b)))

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
    CHECK(SHRegWriteUSValueW(h, L"Both", REG_DWORD, &v, 4, 0) == ERROR_INVALID_PARAMETER);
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
    LONG (WINAPI *pGetClsidKeyW)(const GUID *, const WCHAR *, BOOL, BOOL, HKEY *) = (void *)GetProcAddress(GetModuleHandleA("shlwapi.dll"), (LPCSTR)344);
    CHECK(pGetClsidKeyW && pGetClsidKeyW(&g, L"Sub", TRUE, FALSE, &k) == ERROR_FILE_NOT_FOUND);
    CHECK(pGetClsidKeyW && pGetClsidKeyW(&g, L"Sub", TRUE, TRUE, &k) == 0);
    RegCloseKey(k);
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CLSID\\{12345678-1234-5678-0102-030405060708}\\Sub", 0, KEY_READ, &k) == 0);
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CLSID\\{12345678-1234-5678-0102-030405060708}");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CLSID\\{12345678-1234-5678-0102-030405060708}");
    RegDeleteTreeW(HKEY_CURRENT_USER, path); RegDeleteKeyW(HKEY_CURRENT_USER, path);
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, path); RegDeleteKeyW(HKEY_LOCAL_MACHINE, path);
}

int main(void)
{
    WCHAR buf[MAX_PATH];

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
    CHECK(StrToIntW(L"  -42x") == -42);
    int v; CHECK(StrToIntExW(L"0x1F", STIF_SUPPORT_HEX, &v) && v == 31);
    CHECK(StrCmpLogicalW(L"file2", L"file10") < 0 && StrCmpLogicalW(L"File10", L"file10") == 0);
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
    CHECK(StrFormatKBSizeW(1263955968, buf, 5) == NULL);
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
        CHECK(SHQueryValueExW(k, L"E", NULL, &type, wv, &n) == ERROR_SUCCESS && type == REG_SZ && WEQ(wv, L"C:\\windows\\x") && n == sizeof(L"C:\\windows\\x"));
        n = 0;   /* size query: the expanded size */
        CHECK(SHQueryValueExW(k, L"E", NULL, &type, NULL, &n) == ERROR_SUCCESS && n == sizeof(L"C:\\windows\\x"));
        n = 4;
        CHECK(SHQueryValueExW(k, L"E", NULL, &type, wv, &n) == ERROR_MORE_DATA && n == sizeof(L"C:\\windows\\x"));
        n = sizeof out;
        CHECK(SHQueryValueExW(k, L"N", NULL, &type, &out, &n) == ERROR_SUCCESS && type == REG_DWORD && out == 77 && n == 4);
        n = sizeof av;
        CHECK(SHQueryValueExA(k, "E", NULL, &type, av, &n) == ERROR_SUCCESS && type == REG_SZ && !strcmp(av, "C:\\windows\\x") && n == 13);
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
    CHECK(st && st->lpVtbl->Read(st, rb, 8, &got) == S_FALSE && got == 5 && !memcmp(rb, "hello", 5));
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
    if (!fails) printf("SHLWAPI OK\n");
    return fails;
}
