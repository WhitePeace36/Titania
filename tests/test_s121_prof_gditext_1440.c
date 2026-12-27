/*
 * test_s121_prof_gditext_1440.c: Regression test for Sweep-121 Win11 26100 parity:
 *   - S121-OPEN-1  (S121-LC-13, src/profile.cpp): trim leading/trailing whitespace on lpAppName/lpKeyName
 *     across Get/WritePrivateProfile{String,Section,Int,Struct}{W,A} while preserving [unclosed & [] syntax.
 *   - S121-OPEN-17 (S121-LC-12, src/profile.cpp): strip only trailing ASCII space (' ') from lpDefault,
 *     preserving leading spaces and trailing tabs ('\t').
 *   - S121-OPEN-40 (S121-LC-14, src/profile.cpp): WritePrivateProfile{String,Section}{W,A}(NULL, NULL, ...)
 *     cache flush returns FALSE with LastError == ERROR_FILE_NOT_FOUND (2).
 *   - S121-OPEN-28 (S121-LU-22, src/gdi_text.cpp): DrawText{W,ExW,A,ExA} reject count < -1 (returning 0,
 *     leaving RECT and LastError untouched) while preserving n == -1, n == 0, and n > 0.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: " fmt " (err=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define SENTINEL_ERR 0x12345678u

static void write_raw_file(const WCHAR *path, const char *data, size_t len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW(%ls)", path);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(h, data, (DWORD)len, &wr, NULL) && wr == (DWORD)len, "WriteFile");
        CloseHandle(h);
    }
}

static void test_ini_parity(void)
{
    WCHAR dir[MAX_PATH], pathW[MAX_PATH];
    char pathA[MAX_PATH];
    DWORD dlen = GetTempPathW(MAX_PATH, dir);
    CHECK(dlen > 0 && dlen < MAX_PATH - 40, "GetTempPathW");
    swprintf(pathW, MAX_PATH, L"%ls\\s121_prof_%lu.ini", dir, (unsigned long)GetCurrentProcessId());
    WideCharToMultiByte(CP_ACP, 0, pathW, -1, pathA, MAX_PATH, NULL, NULL);
    DeleteFileW(pathW);

    /* S121-OPEN-17 (S121-LC-12): quote stripping + lpDefault trailing ' ' vs '\t' */
    {
        static const char ini1[] =
            "[S]\r\n"
            "k1 = \"  hi  \"\r\n"
            "k2 = '  lo  '\r\n"
            "k3 = \"mix'\r\n"
            "k4 = \"\"dbl\"\"\r\n";
        write_raw_file(pathW, ini1, sizeof(ini1) - 1);

        WCHAR wb[64];
        char ab[64];
        DWORD n;

        n = GetPrivateProfileStringW(L"S", L"k1", L"X", wb, 64, pathW);
        CHECK(n == 6 && wcscmp(wb, L"  hi  ") == 0, "k1 got n=%lu '%ls'", (unsigned long)n, wb);
        n = GetPrivateProfileStringW(L"S", L"k2", L"X", wb, 64, pathW);
        CHECK(n == 6 && wcscmp(wb, L"  lo  ") == 0, "k2 got n=%lu '%ls'", (unsigned long)n, wb);
        n = GetPrivateProfileStringW(L"S", L"k3", L"X", wb, 64, pathW);
        CHECK(n == 5 && wcscmp(wb, L"\"mix'") == 0, "k3 got n=%lu '%ls'", (unsigned long)n, wb);
        n = GetPrivateProfileStringW(L"S", L"k4", L"X", wb, 64, pathW);
        CHECK(n == 5 && wcscmp(wb, L"\"dbl\"") == 0, "k4 got n=%lu '%ls'", (unsigned long)n, wb);

        /* Trailing spaces stripped, leading spaces kept */
        n = GetPrivateProfileStringW(L"S", L"missing", L"  def   ", wb, 64, pathW);
        CHECK(n == 5 && wcscmp(wb, L"  def") == 0, "def_sp W got n=%lu '%ls'", (unsigned long)n, wb);
        n = GetPrivateProfileStringA("S", "missing", "  def   ", ab, 64, pathA);
        CHECK(n == 5 && strcmp(ab, "  def") == 0, "def_sp A got n=%lu '%s'", (unsigned long)n, ab);

        /* Trailing tabs MUST be preserved */
        n = GetPrivateProfileStringW(L"S", L"missing", L"def\t\t", wb, 64, pathW);
        CHECK(n == 5 && wcscmp(wb, L"def\t\t") == 0, "def_tab W got n=%lu '%ls'", (unsigned long)n, wb);
        n = GetPrivateProfileStringA("S", "missing", "def\t\t", ab, 64, pathA);
        CHECK(n == 5 && strcmp(ab, "def\t\t") == 0, "def_tab A got n=%lu '%s'", (unsigned long)n, ab);

        /* Mixed tab + trailing spaces: strip spaces only, stop at tab */
        n = GetPrivateProfileStringW(L"S", L"missing", L"def\t  ", wb, 64, pathW);
        CHECK(n == 4 && wcscmp(wb, L"def\t") == 0, "def_tab_sp W got n=%lu '%ls'", (unsigned long)n, wb);
        n = GetPrivateProfileStringA("S", "missing", "def\t  ", ab, 64, pathA);
        CHECK(n == 4 && strcmp(ab, "def\t") == 0, "def_tab_sp A got n=%lu '%s'", (unsigned long)n, ab);

        /* Missing section + NULL key also returns lpDefault with trailing tabs intact */
        n = GetPrivateProfileStringW(L"NoSec", NULL, L"tab\t ", wb, 64, pathW);
        CHECK(n == 4 && wcscmp(wb, L"tab\t") == 0, "missing sec def_tab W got n=%lu '%ls'", (unsigned long)n, wb);
    }

    /* S121-OPEN-1 (S121-LC-13): sloppy syntax ([], [unclosed, inline ;) + padded lpAppName/lpKeyName */
    {
        static const char ini2[] =
            "[]\r\n"
            "e=1\r\n"
            "[unclosed\r\n"
            "u=2\r\n"
            "[S] trailing\r\n"
            ";c=3\r\n"
            "k = val ; not_comment\r\n"
            "last=99";
        write_raw_file(pathW, ini2, sizeof(ini2) - 1);
        WritePrivateProfileStringW(NULL, NULL, NULL, pathW);

        WCHAR wb[128];
        char ab[128];
        DWORD n;

        n = GetPrivateProfileStringW(L"", L"e", L"D", wb, 128, pathW);
        CHECK(n == 1 && wcscmp(wb, L"1") == 0, "empty_sec got '%ls'", wb);
        n = GetPrivateProfileStringW(L"   ", L" e ", L"D", wb, 128, pathW);
        CHECK(n == 1 && wcscmp(wb, L"1") == 0, "whitespace_empty_sec got '%ls'", wb);
        n = GetPrivateProfileStringW(L"unclosed", L"u", L"D", wb, 128, pathW);
        CHECK(n == 1 && wcscmp(wb, L"2") == 0, "unclosed got '%ls'", wb);
        n = GetPrivateProfileStringW(L"S", L"k", L"D", wb, 128, pathW);
        CHECK(wcscmp(wb, L"val ; not_comment") == 0, "inline_semi got '%ls'", wb);
        n = GetPrivateProfileStringW(L"S", L";c", L"D", wb, 128, pathW);
        CHECK(wcscmp(wb, L"D") == 0, "cmt got '%ls'", wb);
        n = GetPrivateProfileStringW(L"S", L"last", L"D", wb, 128, pathW);
        CHECK(wcscmp(wb, L"99") == 0, "no_eof_nl got '%ls'", wb);

        /* Padded query args: W & A, spaces & tabs, string/int/key-enum/section */
        n = GetPrivateProfileStringW(L"  S  ", L"  last  ", L"D", wb, 128, pathW);
        CHECK(n == 2 && wcscmp(wb, L"99") == 0, "pad_args W got n=%lu '%ls'", (unsigned long)n, wb);
        n = GetPrivateProfileStringA("  S  ", "  last  ", "D", ab, 128, pathA);
        CHECK(n == 2 && strcmp(ab, "99") == 0, "pad_args A got n=%lu '%s'", (unsigned long)n, ab);
        n = GetPrivateProfileStringW(L"\tS\t", L"\tlast\t", L"D", wb, 128, pathW);
        CHECK(n == 2 && wcscmp(wb, L"99") == 0, "pad_args tab W got n=%lu '%ls'", (unsigned long)n, wb);
        CHECK(GetPrivateProfileIntW(L"  S  ", L"  last  ", 0, pathW) == 99, "pad_args IntW");
        CHECK(GetPrivateProfileIntA("  S  ", "  last  ", 0, pathA) == 99, "pad_args IntA");

        memset(wb, 0, sizeof wb);
        n = GetPrivateProfileStringW(L"  S  ", NULL, L"D", wb, 128, pathW);
        CHECK(n > 0 && wcscmp(wb, L"k") == 0, "pad_args key enum got n=%lu first='%ls'", (unsigned long)n, wb);
        memset(wb, 0, sizeof wb);
        n = GetPrivateProfileSectionW(L"  S  ", wb, 128, pathW);
        CHECK(n > 0 && wcsstr(wb, L"k=") != NULL, "pad_args GetPrivateProfileSectionW got n=%lu '%ls'", (unsigned long)n, wb);

        /* Padded write updates existing key in place (no duplicate section/key) */
        CHECK(WritePrivateProfileStringW(L"  S  ", L"  last  ", L"123", pathW), "pad WriteStringW update");
        n = GetPrivateProfileStringW(L"S", L"last", L"D", wb, 128, pathW);
        CHECK(n == 3 && wcscmp(wb, L"123") == 0, "pad write readback got '%ls'", wb);

        /* Padded struct write & readback */
        DWORD st_in = 0x11223344u, st_out = 0;
        CHECK(WritePrivateProfileStructW(L"  S  ", L"  st  ", &st_in, sizeof st_in, pathW), "pad WriteStructW");
        CHECK(GetPrivateProfileStructW(L"S", L"st", &st_out, sizeof st_out, pathW) && st_out == st_in,
              "pad ReadStructW out=%#lx", (unsigned long)st_out);
        st_out = 0;
        CHECK(GetPrivateProfileStructW(L"  S  ", L"  st  ", &st_out, sizeof st_out, pathW) && st_out == st_in,
              "pad ReadStructW padded out=%#lx", (unsigned long)st_out);

        /* Padded delete key & delete section */
        CHECK(WritePrivateProfileStringW(L"  S  ", L"  last  ", NULL, pathW), "pad delete key");
        n = GetPrivateProfileStringW(L"S", L"last", L"GONE", wb, 128, pathW);
        CHECK(wcscmp(wb, L"GONE") == 0, "pad delete key verify got '%ls'", wb);
        CHECK(WritePrivateProfileSectionW(L"  S  ", L"x=7\0", pathW), "pad WriteSectionW");
        n = GetPrivateProfileStringW(L"S", L"x", L"D", wb, 128, pathW);
        CHECK(wcscmp(wb, L"7") == 0, "pad WriteSectionW verify got '%ls'", wb);
        CHECK(WritePrivateProfileStringW(L"  S  ", NULL, NULL, pathW), "pad delete section");
        n = GetPrivateProfileStringW(L"S", L"x", L"GONE", wb, 128, pathW);
        CHECK(wcscmp(wb, L"GONE") == 0, "pad delete section verify got '%ls'", wb);
    }

    /* S121-OPEN-40 (S121-LC-14): cache flush sets LastError = ERROR_FILE_NOT_FOUND (2) */
    {
        SetLastError(SENTINEL_ERR);
        BOOL fl = WritePrivateProfileStringW(NULL, NULL, NULL, pathW);
        DWORD e = GetLastError();
        CHECK(!fl && e == ERROR_FILE_NOT_FOUND, "flush StringW fl=%d err=%lu want=0/2", (int)fl, (unsigned long)e);

        SetLastError(SENTINEL_ERR);
        fl = WritePrivateProfileStringA(NULL, NULL, NULL, pathA);
        e = GetLastError();
        CHECK(!fl && e == ERROR_FILE_NOT_FOUND, "flush StringA fl=%d err=%lu want=0/2", (int)fl, (unsigned long)e);

        SetLastError(SENTINEL_ERR);
        fl = WritePrivateProfileSectionW(NULL, NULL, pathW);
        e = GetLastError();
        CHECK(!fl && e == ERROR_FILE_NOT_FOUND, "flush SectionW fl=%d err=%lu want=0/2", (int)fl, (unsigned long)e);

        SetLastError(SENTINEL_ERR);
        fl = WritePrivateProfileSectionA(NULL, NULL, pathA);
        e = GetLastError();
        CHECK(!fl && e == ERROR_FILE_NOT_FOUND, "flush SectionA fl=%d err=%lu want=0/2", (int)fl, (unsigned long)e);
    }

    DeleteFileW(pathW);
}

static void test_drawtext_neg_count(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 64, 32);
    HGDIOBJ old = SelectObject(dc, bm);
    CHECK(dc && bm, "GDI setup");

    /* S121-OPEN-28 (S121-LU-22): n < -1 returns 0 and leaves RECT & LastError untouched */
    const int neg_counts[] = { -2, -5, -100, INT_MIN };
    for (size_t i = 0; i < sizeof(neg_counts) / sizeof(neg_counts[0]); i++) {
        int c = neg_counts[i];
        RECT r = { 11, 22, 33, 44 };
        SetLastError(SENTINEL_ERR);
        int h = DrawTextW(dc, L"Hi", c, &r, DT_CALCRECT);
        CHECK(h == 0 && r.left == 11 && r.top == 22 && r.right == 33 && r.bottom == 44 && GetLastError() == SENTINEL_ERR,
              "DrawTextW(c=%d) h=%d rc=%ld,%ld,%ld,%ld", c, h, r.left, r.top, r.right, r.bottom);

        SetLastError(SENTINEL_ERR);
        h = DrawTextExW(dc, (LPWSTR)L"Hi", c, &r, DT_CALCRECT, NULL);
        CHECK(h == 0 && r.left == 11 && r.top == 22 && r.right == 33 && r.bottom == 44 && GetLastError() == SENTINEL_ERR,
              "DrawTextExW(c=%d) h=%d", c, h);

        SetLastError(SENTINEL_ERR);
        h = DrawTextA(dc, "Hi", c, &r, DT_CALCRECT);
        CHECK(h == 0 && r.left == 11 && r.top == 22 && r.right == 33 && r.bottom == 44 && GetLastError() == SENTINEL_ERR,
              "DrawTextA(c=%d) h=%d", c, h);

        SetLastError(SENTINEL_ERR);
        h = DrawTextExA(dc, (LPSTR)"Hi", c, &r, DT_CALCRECT, NULL);
        CHECK(h == 0 && r.left == 11 && r.top == 22 && r.right == 33 && r.bottom == 44 && GetLastError() == SENTINEL_ERR,
              "DrawTextExA(c=%d) h=%d", c, h);

        SetLastError(SENTINEL_ERR);
        h = DrawTextA(dc, NULL, c, &r, 0);
        CHECK(h == 0 && GetLastError() == SENTINEL_ERR, "DrawTextA(NULL, c=%d) h=%d", c, h);
    }

    /* Preserved behaviors: NULL, empty, n==0, n==-1, n>0, DrawTextA(NULL, -1) == 1 */
    {
        RECT r = { 10, 10, 50, 50 };
        CHECK(DrawTextW(dc, NULL, -1, &r, DT_CALCRECT) == 0, "DrawTextW(NULL, -1)");
        CHECK(DrawTextW(dc, NULL, 0, &r, DT_CALCRECT) == 0, "DrawTextW(NULL, 0)");

        r.left = 10; r.top = 10; r.right = 50; r.bottom = 50;
        int he = DrawTextW(dc, L"", -1, &r, DT_CALCRECT);
        CHECK(he > 0 && r.right == r.left && r.bottom == r.top,
              "DrawTextW(empty, -1) h=%d w=%ld h=%ld", he, r.right - r.left, r.bottom - r.top);

        r.left = 10; r.top = 10; r.right = 50; r.bottom = 50;
        int hz = DrawTextW(dc, L"Hello", 0, &r, DT_CALCRECT);
        CHECK(hz > 0 && r.right == 50 && r.bottom == 50, "DrawTextW(Hello, 0) h=%d", hz);

        r.left = 0; r.top = 0; r.right = 0; r.bottom = 0;
        int h1 = DrawTextW(dc, L"Hi", -1, &r, DT_CALCRECT);
        CHECK(h1 > 0 && r.right > 0 && r.bottom == h1, "DrawTextW(Hi, -1) h=%d w=%ld", h1, r.right);

        r.left = 0; r.top = 0; r.right = 0; r.bottom = 0;
        int ha1 = DrawTextA(dc, "Hi", -1, &r, DT_CALCRECT);
        CHECK(ha1 > 0 && r.right > 0 && r.bottom == ha1, "DrawTextA(Hi, -1) h=%d w=%ld", ha1, r.right);

        r.left = 10; r.top = 10; r.right = 50; r.bottom = 50;
        CHECK(DrawTextA(dc, NULL, -1, &r, 0) == 1, "DrawTextA(NULL, -1) == 1");

        /* DT_MODIFYSTRING with n == -1 still works */
        WCHAR mod[32] = L"VeryLongTextForEllipsis";
        RECT mr = { 0, 0, 20, 40 };
        int hm = DrawTextExW(dc, mod, -1, &mr, DT_SINGLELINE | DT_END_ELLIPSIS | DT_MODIFYSTRING, NULL);
        CHECK(hm > 0 && wcsstr(mod, L"...") != NULL, "DT_MODIFYSTRING n=-1 mod='%ls'", mod);
    }

    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_ini_parity();
    test_drawtext_neg_count();
    if (g_fails) {
        printf("TEST_S121_PROF_GDITEXT_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_S121_PROF_GDITEXT_1440 OK\n");
    return 0;
}
