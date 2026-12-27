/*
 * test_s134_w1_1440.c - Sweep 134 Wave 1 Win11 26100 dual-arch parity regression test
 *
 * Covers S134-OPEN-3..7 (verified against real Win11 26100 sweep134_win26100_{x64,x86}.tsv
 * and own-tests/classified.tsv):
 *   1. S134-OPEN-3 (src/updown.cpp): UDM_SETACCEL(0, ...) returns FALSE and keeps existing table.
 *   2. S134-OPEN-4 (src/shlwapi_path.cpp): PathMatchSpec(Ex)W/A trailing '?' matches EOF
 *      (while a*? and a?* remain FALSE/S_FALSE), and PathMatchSpecExW/A ignores unknown high
 *      flag bits (0x00100000) while keeping low-word mode validation (0x80 -> S_FALSE).
 *   3. S134-OPEN-5 (src/shlwapi_reg.cpp): SHDeleteEmptyKeyW/A returns ERROR_DIR_NOT_EMPTY (145)
 *      when key has subkeys or values.
 *   4. S134-OPEN-6 (src/shlwapi_path.cpp): PathCompactPathExW/A keeps "...\<file[0..max-8]>..."
 *      for cchMax >= 8 and truncates "...\..." for cchMax 1..7 when file > src.
 *   5. S134-OPEN-7 (src/gdi_region.cpp): IntersectClipRect emptying a 1-rect or unset clip
 *      returns COMPLEXREGION (3), while already-empty / complex clips and ExcludeClipRect
 *      return NULLREGION (1).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>

static int g_fails;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#ifndef PMSF_NORMAL
#define PMSF_NORMAL 0x00000000u
#endif
#ifndef PMSF_MULTIPLE
#define PMSF_MULTIPLE 0x00000001u
#endif
#ifndef PMSF_DONT_STRIP_SPACES
#define PMSF_DONT_STRIP_SPACES 0x00010000u
#endif

static void test_updown_setaccel(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_UPDOWN_CLASS };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S134W1UpDownHost";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"S134W1UpDownHost", L"", WS_OVERLAPPEDWINDOW,
                               0, 0, 200, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "CreateWindow parent");
    if (!par) return;

    HWND ud = CreateWindowExW(0, UPDOWN_CLASSW, L"", WS_CHILD | WS_VISIBLE,
                              0, 0, 24, 30, par, (HMENU)1, wc.hInstance, NULL);
    CHECK(ud != NULL, "CreateWindow updown");
    if (ud) {
        UDACCEL set2[2] = { { 0, 3 }, { 2, 15 } };
        UDACCEL got[4];
        memset(got, 0, sizeof(got));

        LRESULT n_def = SendMessageW(ud, UDM_GETACCEL, 4, (LPARAM)got);
        CHECK(n_def == 3, "default accel count=%ld (want 3)", (long)n_def);

        /* S134-OPEN-3: cAccels == 0 returns FALSE and preserves existing table */
        LRESULT r0_ptr = SendMessageW(ud, UDM_SETACCEL, 0, (LPARAM)set2);
        CHECK(r0_ptr == FALSE, "UDM_SETACCEL(0, ptr)=%ld (want 0)", (long)r0_ptr);
        LRESULT r0_null = SendMessageW(ud, UDM_SETACCEL, 0, 0);
        CHECK(r0_null == FALSE, "UDM_SETACCEL(0, NULL)=%ld (want 0)", (long)r0_null);
        CHECK(SendMessageW(ud, UDM_GETACCEL, 4, (LPARAM)got) == n_def, "accel count preserved after 0");

        /* Valid set succeeds, NULL pointer with count > 0 fails and keeps set2 */
        CHECK(SendMessageW(ud, UDM_SETACCEL, 2, (LPARAM)set2) == TRUE, "UDM_SETACCEL(2, set2)");
        CHECK(SendMessageW(ud, UDM_SETACCEL, 2, 0) == FALSE, "UDM_SETACCEL(2, NULL)");
        CHECK(SendMessageW(ud, UDM_SETACCEL, 0, (LPARAM)set2) == FALSE, "UDM_SETACCEL(0, set2) after set");

        memset(got, 0, sizeof(got));
        LRESULT n_after = SendMessageW(ud, UDM_GETACCEL, 4, (LPARAM)got);
        CHECK(n_after == 2 && got[0].nInc == 3 && got[1].nInc == 15,
              "accel preserved n=%ld inc=%lu,%lu", (long)n_after,
              (unsigned long)got[0].nInc, (unsigned long)got[1].nInc);

        DestroyWindow(ud);
    }
    DestroyWindow(par);
    UnregisterClassW(L"S134W1UpDownHost", wc.hInstance);
}

static void test_path_match_spec(void)
{
    HMODULE sh = LoadLibraryW(L"shlwapi.dll");
    CHECK(sh != NULL, "LoadLibrary shlwapi");
    if (!sh) return;

    typedef HRESULT (WINAPI *fn_exw)(LPCWSTR, LPCWSTR, DWORD);
    typedef HRESULT (WINAPI *fn_exa)(LPCSTR, LPCSTR, DWORD);
    fn_exw pExW = (fn_exw)(void *)GetProcAddress(sh, "PathMatchSpecExW");
    fn_exa pExA = (fn_exa)(void *)GetProcAddress(sh, "PathMatchSpecExA");
    CHECK(pExW && pExA, "PathMatchSpecEx exports");
    if (!pExW || !pExA) return;

    /* Trailing pure '?' matches end-of-string (DOS wildcard parity on Win11 26100), not mixed *? / ?* */
    CHECK(PathMatchSpecW(L"ab", L"ab?") == TRUE, "W ab vs ab?");
    CHECK(PathMatchSpecW(L"a", L"a?") == TRUE, "W a vs a?");
    CHECK(PathMatchSpecW(L"a", L"a??") == TRUE, "W a vs a??");
    CHECK(PathMatchSpecW(L"ab", L"a??") == TRUE, "W ab vs a??");
    CHECK(PathMatchSpecW(L"", L"?") == TRUE, "W empty vs ?");
    CHECK(PathMatchSpecW(L"", L"??") == TRUE, "W empty vs ??");
    CHECK(PathMatchSpecW(L"ab", L"a?") == TRUE, "W ab vs a?");
    CHECK(PathMatchSpecW(L"abc", L"a?") == FALSE, "W abc vs a?");
    CHECK(PathMatchSpecW(L"a", L"a*?") == FALSE, "W a vs a*?");
    CHECK(PathMatchSpecW(L"ab", L"a*?") == TRUE, "W ab vs a*?");
    CHECK(PathMatchSpecW(L"a", L"a?*") == FALSE, "W a vs a?*");
    CHECK(PathMatchSpecW(L"a", L"*?") == TRUE, "W a vs *?");
    CHECK(PathMatchSpecW(L"a", L"?b") == FALSE, "W a vs ?b");

    CHECK(PathMatchSpecA("ab", "ab?") == TRUE, "A ab vs ab?");
    CHECK(PathMatchSpecA("a", "a?") == TRUE, "A a vs a?");
    CHECK(PathMatchSpecA("a", "a??") == TRUE, "A a vs a??");
    CHECK(PathMatchSpecA("", "?") == TRUE, "A empty vs ?");
    CHECK(PathMatchSpecA("a", "a*?") == FALSE, "A a vs a*?");
    CHECK(PathMatchSpecA("a", "a?*") == FALSE, "A a vs a?*");

    CHECK(pExW(L"a", L"a?", PMSF_NORMAL) == S_OK, "ExW a vs a? NORMAL");
    CHECK(pExW(L"a", L"a?", PMSF_MULTIPLE) == S_OK, "ExW a vs a? MULTIPLE");
    CHECK(pExW(L"ab", L"a??", PMSF_NORMAL) == S_OK, "ExW ab vs a?? NORMAL");
    CHECK(pExW(L"a", L"a*?", PMSF_NORMAL) == S_FALSE, "ExW a vs a*? NORMAL");
    CHECK(pExW(L"a", L"a?*", PMSF_NORMAL) == S_FALSE, "ExW a vs a?* NORMAL");
    CHECK(pExA("a", "a?", PMSF_NORMAL) == S_OK, "ExA a vs a? NORMAL");
    CHECK(pExA("a", "a?", PMSF_MULTIPLE) == S_OK, "ExA a vs a? MULTIPLE");

    /* Unknown flag bits ignored (S135-RP-03); real PMSF_DONT_STRIP_SPACES & PMSF_MULTIPLE honored */
    CHECK(pExW(L"foo.log", L"*.txt; *.log", PMSF_MULTIPLE | 0x00100000u) == S_OK,
          "ExW unknown bit 0x00100000 ignored");
    CHECK(pExW(L"foo.log", L"*.txt; *.log", PMSF_MULTIPLE | 0x80000000u) == S_OK,
          "ExW unknown bit 0x80000000 ignored");
    CHECK(pExA("foo.log", "*.txt; *.log", PMSF_MULTIPLE | 0x00100000u) == S_OK,
          "ExA unknown bit 0x00100000 ignored");
    CHECK(pExW(L"foo.log", L"*.txt; *.log", PMSF_MULTIPLE | PMSF_DONT_STRIP_SPACES) == S_FALSE,
          "ExW PMSF_DONT_STRIP_SPACES honored");
    CHECK(pExW(L" foo.log", L"*.txt; *.log", PMSF_MULTIPLE | PMSF_DONT_STRIP_SPACES) == S_OK,
          "ExW leading space matches with PMSF_DONT_STRIP_SPACES");
    CHECK(pExW(L"foo.log", L"*.txt; *.log", 0x00000002u) == S_FALSE,
          "ExW bit 0 unset disables PMSF_MULTIPLE");
    CHECK(pExW(L"foo.log", L"*.log", PMSF_NORMAL | 0x00100000u) == S_OK,
          "ExW normal + high flag");
}

static void test_sh_delete_empty_key(void)
{
    const WCHAR *baseW  = L"Software\\TitaniaS134W1Test";
    const WCHAR *childW = L"Software\\TitaniaS134W1Test\\Child";
    const WCHAR *emptyW = L"Software\\TitaniaS134W1Test\\Empty";
    const char  *baseA  = "Software\\TitaniaS134W1Test";
    const char  *childA = "Software\\TitaniaS134W1Test\\Child";
    const char  *emptyA = "Software\\TitaniaS134W1Test\\Empty";

    SHDeleteKeyW(HKEY_CURRENT_USER, baseW);

    DWORD r = SHSetValueW(HKEY_CURRENT_USER, childW, L"v", REG_SZ, L"hello", 12);
    CHECK(r == ERROR_SUCCESS, "SHSetValueW=%lu", (unsigned long)r);

    /* Key with subkeys -> ERROR_DIR_NOT_EMPTY (145) */
    r = SHDeleteEmptyKeyW(HKEY_CURRENT_USER, baseW);
    CHECK(r == ERROR_DIR_NOT_EMPTY, "SHDeleteEmptyKeyW(subkeys)=%lu (want 145)", (unsigned long)r);
    r = SHDeleteEmptyKeyA(HKEY_CURRENT_USER, baseA);
    CHECK(r == ERROR_DIR_NOT_EMPTY, "SHDeleteEmptyKeyA(subkeys)=%lu (want 145)", (unsigned long)r);

    /* Key with values (no subkeys) -> ERROR_DIR_NOT_EMPTY (145) */
    r = SHDeleteEmptyKeyW(HKEY_CURRENT_USER, childW);
    CHECK(r == ERROR_DIR_NOT_EMPTY, "SHDeleteEmptyKeyW(values)=%lu (want 145)", (unsigned long)r);
    r = SHDeleteEmptyKeyA(HKEY_CURRENT_USER, childA);
    CHECK(r == ERROR_DIR_NOT_EMPTY, "SHDeleteEmptyKeyA(values)=%lu (want 145)", (unsigned long)r);

    /* Truly empty key -> ERROR_SUCCESS, then ERROR_FILE_NOT_FOUND */
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, emptyW, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS,
          "create empty key");
    if (hk) RegCloseKey(hk);
    CHECK(SHDeleteEmptyKeyW(HKEY_CURRENT_USER, emptyW) == ERROR_SUCCESS, "SHDeleteEmptyKeyW(empty)");
    CHECK(SHDeleteEmptyKeyW(HKEY_CURRENT_USER, emptyW) == ERROR_FILE_NOT_FOUND, "SHDeleteEmptyKeyW(missing)");

    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, emptyA, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS,
          "create empty key A");
    if (hk) RegCloseKey(hk);
    CHECK(SHDeleteEmptyKeyA(HKEY_CURRENT_USER, emptyA) == ERROR_SUCCESS, "SHDeleteEmptyKeyA(empty)");
    CHECK(SHDeleteEmptyKeyA(HKEY_CURRENT_USER, emptyA) == ERROR_FILE_NOT_FOUND, "SHDeleteEmptyKeyA(missing)");

    CHECK(SHDeleteKeyW(HKEY_CURRENT_USER, baseW) == ERROR_SUCCESS, "cleanup SHDeleteKeyW");
}

static void test_path_compact_path_ex(void)
{
    WCHAR w[64];
    char a[64];
    const WCHAR *longW = L"C:\\alpha\\beta\\gamma\\file.txt";
    const WCHAR *shortDirW = L"C:\\a\\b\\f.txt";

    /* Full Win11 26100 cchMax ladder when file > src */
    static const struct { UINT max; const WCHAR *want; } casesW[] = {
        { 1,  L"" },
        { 2,  L"." },
        { 3,  L".." },
        { 4,  L"..." },
        { 5,  L"...\\" },
        { 6,  L"...\\." },
        { 7,  L"...\\.." },
        { 8,  L"...\\..." },
        { 9,  L"...\\f..." },
        { 10, L"...\\f.txt" },
        { 11, L"C...\\f.txt" },
    };
    for (size_t i = 0; i < sizeof(casesW) / sizeof(casesW[0]); i++) {
        memset(w, 0x55, sizeof(w));
        BOOL ok = PathCompactPathExW(w, shortDirW, casesW[i].max, 0);
        CHECK(ok == TRUE && wcscmp(w, casesW[i].want) == 0,
              "CompactW max=%u got='%ls' want='%ls'", casesW[i].max, w, casesW[i].want);
    }

    CHECK(PathCompactPathExW(w, longW, 16, 0) && wcscmp(w, L"C:\\...\\file.txt") == 0, "CompactW 16 got '%ls'", w);
    CHECK(PathCompactPathExW(w, longW, 8, 0)  && wcscmp(w, L"...\\...") == 0, "CompactW 8 got '%ls'", w);
    CHECK(PathCompactPathExW(w, longW, 10, 0) && wcscmp(w, L"...\\fi...") == 0, "CompactW 10 got '%ls'", w);

    /* ANSI parity */
    CHECK(PathCompactPathExA(a, "c:\\dir\\longfilename.txt", 8, 0) && strcmp(a, "...\\...") == 0 && strlen(a) == 7,
          "CompactA 8 got '%s'", a);
    CHECK(PathCompactPathExA(a, "c:\\dir\\longfilename.txt", 9, 0) && strcmp(a, "...\\l...") == 0,
          "CompactA 9 got '%s'", a);
    CHECK(PathCompactPathExA(a, "c:\\dir\\longfilename.txt", 5, 0) && strcmp(a, "...\\") == 0,
          "CompactA 5 got '%s'", a);
    CHECK(PathCompactPathExA(a, "c:\\dir\\longfilename.txt", 4, 0) && strcmp(a, "...") == 0,
          "CompactA 4 got '%s'", a);

    /* No directory prefix (file == src) */
    CHECK(PathCompactPathExW(w, L"abcdef", 3, 0) && wcscmp(w, L"..") == 0, "CompactW nodir 3 got '%ls'", w);
    CHECK(PathCompactPathExW(w, L"abcdef", 5, 0) && wcscmp(w, L"a...") == 0, "CompactW nodir 5 got '%ls'", w);
    CHECK(!PathCompactPathExW(w, longW, 0, 0), "CompactW max=0");

    /* S135-OPEN-11: PathCanonicalizeW/A leading ".." does not root relative path */
    CHECK(PathCanonicalizeW(w, L"..\\a") && wcscmp(w, L"a") == 0, "CanonW ..\\a got '%ls'", w);
    CHECK(PathCanonicalizeW(w, L"..\\..\\a") && wcscmp(w, L"a") == 0, "CanonW ..\\..\\a got '%ls'", w);
    CHECK(PathCanonicalizeW(w, L"a\\..\\b") && wcscmp(w, L"\\b") == 0, "CanonW a\\..\\b got '%ls'", w);
    CHECK(PathCanonicalizeW(w, L"..") && wcscmp(w, L"\\") == 0, "CanonW .. got '%ls'", w);
    CHECK(PathCanonicalizeA(a, "..\\x") && strcmp(a, "x") == 0, "CanonA ..\\x got '%s'", a);
    CHECK(PathCanonicalizeA(a, "a\\..\\b") && strcmp(a, "\\b") == 0, "CanonA a\\..\\b got '%s'", a);
}

static void test_gdi_intersect_clip_rect(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 100, 100);
    HGDIOBJ old = SelectObject(dc, bm);
    RECT box;

    /* 1. Emptying a 1-rect clip below its bottom -> COMPLEXREGION (3), GetClipBox -> NULLREGION (1) */
    HRGN r1 = CreateRectRgn(10, 10, 50, 50);
    CHECK(SelectClipRgn(dc, r1) == SIMPLEREGION, "SelectClipRgn r1");
    int ic = IntersectClipRect(dc, 60, 60, 80, 80);
    CHECK(ic == COMPLEXREGION, "IntersectClipRect below bottom=%d (want 3)", ic);
    CHECK(GetClipBox(dc, &box) == NULLREGION, "GetClipBox after below-bottom empty");

    /* 2. IntersectClipRect on an ALREADY-EMPTY clip -> NULLREGION (1) */
    ic = IntersectClipRect(dc, 10, 10, 20, 20);
    CHECK(ic == NULLREGION, "IntersectClipRect on already-empty=%d (want 1)", ic);

    /* 3. Emptying a 1-rect clip above its bottom (disjoint horizontally) -> COMPLEXREGION (3) */
    CHECK(SelectClipRgn(dc, r1) == SIMPLEREGION, "SelectClipRgn r1 again");
    ic = IntersectClipRect(dc, 60, 10, 80, 20);
    CHECK(ic == COMPLEXREGION, "IntersectClipRect right of clip=%d (want 3)", ic);

    /* 4. Zero-height and zero-width IntersectClipRect on unset clip -> COMPLEXREGION (3) */
    SelectClipRgn(dc, NULL);
    ic = IntersectClipRect(dc, 0, 5, 10, 5);
    CHECK(ic == COMPLEXREGION, "IntersectClipRect zero height=%d (want 3)", ic);
    CHECK(GetClipBox(dc, &box) == NULLREGION, "GetClipBox after zero height");

    SelectClipRgn(dc, NULL);
    ic = IntersectClipRect(dc, 5, 0, 5, 10);
    CHECK(ic == COMPLEXREGION, "IntersectClipRect zero width=%d (want 3)", ic);
    CHECK(GetClipBox(dc, &box) == NULLREGION, "GetClipBox after zero width");

    /* 5. Emptying a 2-rect COMPLEX clip -> NULLREGION (1) */
    HRGN c1 = CreateRectRgn(0, 0, 10, 10);
    HRGN c2 = CreateRectRgn(20, 20, 30, 30);
    HRGN cx = CreateRectRgn(0, 0, 0, 0);
    CHECK(CombineRgn(cx, c1, c2, RGN_OR) == COMPLEXREGION, "CombineRgn complex");
    CHECK(SelectClipRgn(dc, cx) == COMPLEXREGION, "SelectClipRgn complex");
    ic = IntersectClipRect(dc, 50, 50, 60, 60);
    CHECK(ic == NULLREGION, "IntersectClipRect emptying complex clip=%d (want 1)", ic);

    /* 6. ExcludeClipRect emptying a 1-rect clip -> NULLREGION (1) */
    CHECK(SelectClipRgn(dc, r1) == SIMPLEREGION, "SelectClipRgn r1 for exclude");
    int ec = ExcludeClipRect(dc, 0, 0, 100, 100);
    CHECK(ec == NULLREGION, "ExcludeClipRect emptying 1-rect=%d (want 1)", ec);

    DeleteObject(r1);
    DeleteObject(c1);
    DeleteObject(c2);
    DeleteObject(cx);
    SelectObject(dc, old);
    DeleteObject(bm);
    DeleteDC(dc);
}

int main(void)
{
    test_updown_setaccel();
    test_path_match_spec();
    test_sh_delete_empty_key();
    test_path_compact_path_ex();
    test_gdi_intersect_clip_rect();
    if (g_fails) {
        fprintf(stderr, "TEST_S134_W1_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    puts("TEST_S134_W1_1440 OK");
    return 0;
}
