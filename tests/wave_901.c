/* Wave 901: shlwapi Win11 10.0.26100 Wine conformance & Matrix parity regression test */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

static void *gp(HMODULE m, const char *name) { return (void *)GetProcAddress(m, name); }

int main(void)
{
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "load shlwapi.dll");
    if (!shl) return 1;

    /* 1. Matrix OK->EXC crash kills (unmapped pointer 0x40) */
    {
        void (WINAPI *pSetDlgA)(HWND, int, LPCSTR) = gp(shl, "PathSetDlgItemPathA");
        BOOL (WINAPI *pCmpA)(HDC, LPSTR, UINT) = gp(shl, "PathCompactPathA");
        BOOL (WINAPI *pCmpW)(HDC, LPWSTR, UINT) = gp(shl, "PathCompactPathW");
        int  (WINAPI *pUrlCmpA)(LPCSTR, LPCSTR, BOOL) = gp(shl, "UrlCompareA");

        SetLastError(0);
        pSetDlgA((HWND)(ULONG_PTR)16, 16, (LPCSTR)(ULONG_PTR)0x40);
        CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "PathSetDlgItemPathA(bad hwnd, 0x40) gle=%lu", (unsigned long)GetLastError());

        CHECK(pCmpA((HDC)(ULONG_PTR)16, (LPSTR)(ULONG_PTR)0x40, 16) == TRUE,
              "PathCompactPathA(16, 0x40, 16) == TRUE");
        CHECK(pCmpW((HDC)(ULONG_PTR)16, (LPWSTR)(ULONG_PTR)0x40, 16) == TRUE,
              "PathCompactPathW(16, 0x40, 16) == TRUE");

        SetLastError(0);
        CHECK(pUrlCmpA((LPCSTR)(ULONG_PTR)0x40, (LPCSTR)(ULONG_PTR)0x40, 16) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "UrlCompareA(0x40, 0x40, 16) -> 0, gle=%lu", (unsigned long)GetLastError());
    }

    /* 2. PathCompactPathA/W zero_all, empty string, and invalid HDC */
    {
        char abuf[64];
        WCHAR wbuf[64];
        CHECK(PathCompactPathA(NULL, NULL, 0) == TRUE, "PathCompactPathA(NULL, NULL, 0) == TRUE");
        CHECK(PathCompactPathW(NULL, NULL, 0) == TRUE, "PathCompactPathW(NULL, NULL, 0) == TRUE");

        abuf[0] = 0;
        CHECK(PathCompactPathA((HDC)(ULONG_PTR)0xFFF4, abuf, 0) == TRUE, "PathCompactPathA(bad dc, empty) == TRUE");
        wbuf[0] = 0;
        CHECK(PathCompactPathW((HDC)(ULONG_PTR)0xFFF4, wbuf, 0) == TRUE, "PathCompactPathW(bad dc, empty) == TRUE");

        strcpy(abuf, "Z:\\__tt_no_such_path__");
        SetLastError(0);
        CHECK(PathCompactPathA((HDC)(ULONG_PTR)1, abuf, 1) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
              "PathCompactPathA(invalid dc, non-empty) == FALSE, gle=%lu", (unsigned long)GetLastError());

        wcscpy(wbuf, L"Z:\\__tt_no_such_path__");
        SetLastError(0);
        CHECK(PathCompactPathW((HDC)(ULONG_PTR)1, wbuf, 1) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
              "PathCompactPathW(invalid dc, non-empty) == FALSE, gle=%lu", (unsigned long)GetLastError());
    }

    /* 3. PathCompactPathExA/W ignores reserved dwFlags; PathSearchAndQualifyW tiny buffer */
    {
        char abuf[64];
        WCHAR wbuf[64];
        CHECK(PathCompactPathExA(abuf, "c:\\dir\\sub\\file.txt", 15, 1) == TRUE,
              "PathCompactPathExA ignores reserved flags");
        CHECK(PathCompactPathExW(wbuf, L"c:\\dir\\sub\\file.txt", 15, 3) == TRUE,
              "PathCompactPathExW ignores reserved flags");
        CHECK(PathSearchAndQualifyW(L"Z:\\__tt_no_such_path__", wbuf, 1) == FALSE,
              "PathSearchAndQualifyW tiny_buf -> FALSE");
    }

    /* 4. UrlCreateFromPathW reserved flags & UrlFixupW S_FALSE on unknown scheme */
    {
        WCHAR wbuf[64];
        DWORD n = 64;
        CHECK(UrlCreateFromPathW(L"C:\\foo\\bar", wbuf, &n, 3) == S_OK,
              "UrlCreateFromPathW ignores reserved flags");

        HRESULT (WINAPI *pFixup)(LPCWSTR, LPWSTR, DWORD) = gp(shl, "UrlFixupW");
        CHECK(pFixup != NULL, "UrlFixupW export");
        if (pFixup) {
            CHECK(pFixup(L"", wbuf, 0) == S_FALSE, "UrlFixupW(empty, out, 0) == S_FALSE");
            CHECK(pFixup(L"Z:\\__tt_no_such_path__", wbuf, 1) == S_FALSE, "UrlFixupW(non-url, out, 1) == S_FALSE");
            CHECK(pFixup(L"http://x/", wbuf, 5) == E_POINTER, "UrlFixupW(http, small) == E_POINTER");
        }
    }

    /* 5. StrDup(NULL) -> NULL */
    {
        CHECK(StrDupA(NULL) == NULL, "StrDupA(NULL) == NULL");
        CHECK(StrDupW(NULL) == NULL, "StrDupW(NULL) == NULL");
    }

    /* 6. SHStripMneumonicA/W: first char when no '&', clean 32-bit EAX on x86 */
    {
        DWORD (WINAPI *pStripA32)(LPSTR) = gp(shl, "SHStripMneumonicA");
        DWORD (WINAPI *pStripW32)(LPWSTR) = gp(shl, "SHStripMneumonicW");
        char abuf[64];
        WCHAR wbuf[64];
        strcpy(abuf, "");
        CHECK(pStripA32(abuf) == 0u, "SHStripMneumonicA(empty) == 0 (clean 32-bit EAX)");
        strcpy(abuf, "Z:\\__tt_no_such_path__");
        CHECK(pStripA32(abuf) == (DWORD)'Z', "SHStripMneumonicA(no '&') == 'Z'");
        wcscpy(wbuf, L"");
        CHECK(pStripW32(wbuf) == 0u, "SHStripMneumonicW(empty) == 0");
        wcscpy(wbuf, L"Z:\\__tt_no_such_path__");
        CHECK(pStripW32(wbuf) == (DWORD)L'Z', "SHStripMneumonicW(no '&') == L'Z'");
    }

    /* 7. StrStrNW / StrStrNIW cchMax < len(find) */
    {
        const WCHAR *s = L"Z:\\__tt_no_such_path__";
        const WCHAR *db = L"DeAdBeEf";
        CHECK(StrStrNW(s, s, 1) == NULL, "StrStrNW(s, s, 1) == NULL");
        CHECK(StrStrNIW(s, s, 1) == NULL, "StrStrNIW(s, s, 1) == NULL");
        CHECK(StrStrNW(db, L"BeEf", 5) == db + 4, "StrStrNW(DeAdBeEf, BeEf, 5) == +4");
        CHECK(StrStrNIW(db, L"beef", 5) == db + 4, "StrStrNIW(DeAdBeEf, beef, 5) == +4");
    }

    /* 8. SHFormatDateTimeA/W with *flags == 0 -> 0 */
    {
        int (WINAPI *pFmtA)(const FILETIME *, DWORD *, LPSTR, UINT) = gp(shl, "SHFormatDateTimeA");
        int (WINAPI *pFmtW)(const FILETIME *, DWORD *, LPWSTR, UINT) = gp(shl, "SHFormatDateTimeW");
        FILETIME ft = { 0, 0 };
        DWORD fl = 0;
        char abuf[32];
        WCHAR wbuf[32];
        CHECK(pFmtA(&ft, &fl, abuf, 32) == 0, "SHFormatDateTimeA(flags=0) == 0");
        CHECK(pFmtW(&ft, &fl, wbuf, 32) == 0, "SHFormatDateTimeW(flags=0) == 0");
    }

    /* 9. IUnknown_SetSite(NULL, NULL) -> E_FAIL */
    {
        HRESULT (WINAPI *pSetSite)(IUnknown *, IUnknown *) = gp(shl, "IUnknown_SetSite");
        CHECK(pSetSite && pSetSite(NULL, NULL) == E_FAIL, "IUnknown_SetSite(NULL, NULL) == E_FAIL");
    }

    /* 10. SHCopyKey(NULL, ...) -> ERROR_INVALID_PARAMETER; SHRegGetValue bad_flags -> ERROR_INVALID_HANDLE */
    {
        CHECK(SHCopyKeyA(NULL, NULL, NULL, 0) == ERROR_INVALID_PARAMETER, "SHCopyKeyA(NULL) -> 87");
        CHECK(SHCopyKeyW(NULL, NULL, NULL, 0) == ERROR_INVALID_PARAMETER, "SHCopyKeyW(NULL) -> 87");
        CHECK(SHRegGetValueA((HKEY)(ULONG_PTR)0x7F55AA55, "", "", 0x7F55AA55u, NULL, NULL, NULL) == ERROR_INVALID_HANDLE,
              "SHRegGetValueA(bad_handle, bad_flags) -> ERROR_INVALID_HANDLE");
        CHECK(SHRegGetValueW((HKEY)(ULONG_PTR)0x7F55AA55, L"", L"", 0x7F55AA55u, NULL, NULL, NULL) == ERROR_INVALID_HANDLE,
              "SHRegGetValueW(bad_handle, bad_flags) -> ERROR_INVALID_HANDLE");
    }

    /* 11. SHCreateStreamOnFileEx ignores non-NULL pstmTemplate */
    {
        IStream *stm = (IStream *)(ULONG_PTR)1;
        char dummy[32] = { 0 };
        HRESULT hr = SHCreateStreamOnFileEx(L"C:\\__no_such_w901_dir__\\x.bin", STGM_READ, 0, FALSE, (IStream *)dummy, &stm);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) && stm == NULL,
              "SHCreateStreamOnFileEx non-NULL tmpl -> 0x%08lx", (unsigned long)hr);
    }

    /* 12. AssocIsDangerous(NULL) == FALSE, AssocIsDangerous(L"") == TRUE */
    {
        BOOL (WINAPI *pDang)(LPCWSTR) = gp(shl, "AssocIsDangerous");
        CHECK(pDang != NULL, "AssocIsDangerous export");
        if (pDang) {
            CHECK(pDang(NULL) == FALSE, "AssocIsDangerous(NULL) == FALSE");
            CHECK(pDang(L"") == TRUE, "AssocIsDangerous(empty) == TRUE");
            CHECK(pDang(L"Z:\\__tt_no_such_path__") == FALSE, "AssocIsDangerous(no ext) == FALSE");
        }
    }

    /* 13. StrFormatByteSize* / StrFormatKBSizeW cap==0 & small cap; ColorAdjustLuma/HLSToRGB; SHLoadIndirectString */
    {
        char abuf[16];
        WCHAR wbuf[16];
        CHECK(StrFormatByteSizeA(1024, abuf, 0) == abuf, "StrFormatByteSizeA(cap=0) == buf");
        CHECK(StrFormatByteSize64A(1024, abuf, 0) == abuf, "StrFormatByteSize64A(cap=0) == buf");
        CHECK(StrFormatByteSizeW(1024, wbuf, 0) == wbuf, "StrFormatByteSizeW(cap=0) == buf");
        CHECK(StrFormatKBSizeW(1024, wbuf, 0) == wbuf, "StrFormatKBSizeW(cap=0) == buf");
        CHECK(StrFormatKBSizeW(1263955968, wbuf, 5) == wbuf && wcscmp(wbuf, L"1,23") == 0,
              "StrFormatKBSizeW(small cap) truncates and returns buf");

        CHECK(ColorAdjustLuma(0x0000FFF4u, 0, FALSE) == 0x0000FFF4u,
              "ColorAdjustLuma(n=0) exact identity");
        CHECK((ColorHLSToRGB(0xAA55, 0xAA55, 0xAA55) & 0xFF000000u) == 0u,
              "ColorHLSToRGB masks channels to 8-bit");

        HRESULT (WINAPI *pLoadInd)(LPCWSTR, LPWSTR, UINT, void **) = gp(shl, "SHLoadIndirectString");
        CHECK(pLoadInd && pLoadInd(L"", wbuf, 0, NULL) == S_OK,
              "SHLoadIndirectString(empty, buf, 0) == S_OK");
    }

    FreeLibrary(shl);
    if (g_fail == 0) {
        printf("WAVE_901 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("WAVE_901 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
