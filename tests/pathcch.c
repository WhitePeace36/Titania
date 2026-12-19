/* PathCch* (api-ms-win-core-path-l1-1-0), as used by VKD3D-Proton's d3d12.dll to find
 * d3d12core.dll. Expected values follow the documented Windows behaviour. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <pathcch.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define EQ(buf, lit) (wcscmp((buf), (lit)) == 0)

static void canon(const WCHAR *in, const WCHAR *want)
{
    WCHAR out[MAX_PATH];
    HRESULT hr = PathCchCanonicalize(out, MAX_PATH, in);
    if (hr != S_OK || !EQ(out, want)) { printf("FAIL canonicalize(%ls) = %#lx '%ls', want '%ls'\n", in, hr, out, want); fails++; }
}
static void comb(const WCHAR *a, const WCHAR *b, const WCHAR *want)
{
    WCHAR out[MAX_PATH];
    HRESULT hr = PathCchCombine(out, MAX_PATH, a, b);
    if (hr != S_OK || !EQ(out, want)) { printf("FAIL combine(%ls, %ls) = %#lx '%ls', want '%ls'\n", a ? a : L"(null)", b ? b : L"(null)", hr, out, want); fails++; }
}
static void rmspec(const WCHAR *in, const WCHAR *want, HRESULT want_hr)
{
    WCHAR buf[MAX_PATH]; wcscpy(buf, in);
    HRESULT hr = PathCchRemoveFileSpec(buf, MAX_PATH);
    if (hr != want_hr || !EQ(buf, want)) { printf("FAIL removefilespec(%ls) = %#lx '%ls', want %#lx '%ls'\n", in, hr, buf, want_hr, want); fails++; }
}

int main(void)
{
    /* canonicalize: the PathCanonicalize documentation examples, plus roots */
    canon(L"A:\\name_1\\.\\name_2\\..\\name_3", L"A:\\name_1\\name_3");
    canon(L"A:\\name_1\\..\\name_2\\.\\name_3", L"A:\\name_2\\name_3");
    canon(L"A:\\name_1\\name_2\\.\\name_3\\..\\name_4", L"A:\\name_1\\name_2\\name_4");
    canon(L"A:\\name_1\\.\\name_2\\.\\name_3\\..\\name_4\\..", L"A:\\name_1\\name_2");
    canon(L"C:\\..", L"C:\\");
    canon(L"C:\\a\\b\\..\\", L"C:\\a\\");
    canon(L"C:\\a.", L"C:\\a");
    canon(L"\\\\?\\C:\\a\\..\\b", L"C:\\b");
    canon(L"\\\\server\\share\\a\\..\\b", L"\\\\server\\share\\b");
    canon(L"", L"\\");
    WCHAR out[MAX_PATH];
    CHECK(PathCchCanonicalizeEx(out, MAX_PATH, L"C:/a/./b", PATHCCH_CANONICALIZE_SLASHES) == S_OK && EQ(out, L"C:\\a\\b"));
    CHECK(PathCchCanonicalizeEx(out, MAX_PATH, L"C:\\a", PATHCCH_ENSURE_TRAILING_SLASH) == S_OK && EQ(out, L"C:\\a\\"));
    CHECK(PathCchCanonicalize(out, 4, L"C:\\abc") == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(PathCchCanonicalize(NULL, MAX_PATH, L"C:\\") == E_INVALIDARG);

    /* combine: the PathCombine documentation examples, absolute and root-relative second parts */
    comb(L"C:", L"One\\Two\\Three", L"C:\\One\\Two\\Three");
    comb(L"C:\\One", L"..\\Two", L"C:\\Two");
    comb(L"C:\\One\\Two", L"\\Three", L"C:\\Three");
    comb(L"C:\\One", L"D:\\Two", L"D:\\Two");
    comb(L"C:\\One", L"\\\\server\\share\\x", L"\\\\server\\share\\x");
    comb(L"C:\\One", NULL, L"C:\\One");
    comb(NULL, L"C:\\Two", L"C:\\Two");
    comb(L"a\\b", L"c", L"a\\b\\c");
    CHECK(PathCchCombine(out, MAX_PATH, NULL, NULL) == E_INVALIDARG);
    WCHAR buf[MAX_PATH];
    /* what d3d12.dll does: directory of its own module + "d3d12core.dll" */
    WCHAR self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH);
    wcscpy(buf, self);
    CHECK(PathCchRemoveFileSpec(buf, MAX_PATH) == S_OK);
    CHECK(PathCchCombineEx(out, MAX_PATH, buf, L"d3d12core.dll", PATHCCH_ALLOW_LONG_PATHS) == S_OK);
    CHECK(wcslen(out) == wcslen(buf) + 1 + 13 && !wcscmp(out + wcslen(buf), L"\\d3d12core.dll"));

    /* remove file spec */
    rmspec(L"C:\\a\\b", L"C:\\a", S_OK);
    rmspec(L"C:\\a", L"C:\\", S_OK);
    rmspec(L"C:\\", L"C:\\", S_FALSE);
    rmspec(L"C:\\a\\b\\", L"C:\\a\\b", S_OK);
    rmspec(L"a\\b", L"a", S_OK);
    rmspec(L"a", L"", S_OK);
    rmspec(L"\\\\server\\share\\a", L"\\\\server\\share", S_OK);
    rmspec(L"\\\\server\\share", L"\\\\server\\share", S_FALSE);

    /* append, backslashes */
    wcscpy(buf, L"C:\\a"); CHECK(PathCchAppend(buf, MAX_PATH, L"\\b") == S_OK && EQ(buf, L"C:\\a\\b"));
    wcscpy(buf, L"C:\\a"); CHECK(PathCchAddBackslash(buf, MAX_PATH) == S_OK && EQ(buf, L"C:\\a\\"));
    CHECK(PathCchAddBackslash(buf, MAX_PATH) == S_FALSE && EQ(buf, L"C:\\a\\"));
    wcscpy(buf, L"C:\\a"); CHECK(PathCchAddBackslash(buf, 5) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    WCHAR *end; size_t rem;
    wcscpy(buf, L"C:\\a\\"); CHECK(PathCchRemoveBackslashEx(buf, MAX_PATH, &end, &rem) == S_OK && EQ(buf, L"C:\\a") && end == buf + 4 && rem == MAX_PATH - 4);
    wcscpy(buf, L"C:\\"); CHECK(PathCchRemoveBackslash(buf, MAX_PATH) == S_FALSE && EQ(buf, L"C:\\"));

    /* extensions */
    const WCHAR *ext;
    CHECK(PathCchFindExtension(L"C:\\dir.x\\file.tar.gz", MAX_PATH, &ext) == S_OK && EQ(ext, L".gz"));
    CHECK(PathCchFindExtension(L"C:\\dir.x\\file", MAX_PATH, &ext) == S_OK && *ext == 0);
    wcscpy(buf, L"C:\\f.txt"); CHECK(PathCchRenameExtension(buf, MAX_PATH, L"log") == S_OK && EQ(buf, L"C:\\f.log"));
    CHECK(PathCchAddExtension(buf, MAX_PATH, L".x") == S_FALSE);
    CHECK(PathCchRemoveExtension(buf, MAX_PATH) == S_OK && EQ(buf, L"C:\\f"));
    CHECK(PathCchRemoveExtension(buf, MAX_PATH) == S_FALSE);
    CHECK(PathCchAddExtension(buf, MAX_PATH, L".dll") == S_OK && EQ(buf, L"C:\\f.dll"));
    CHECK(PathCchAddExtension(buf, MAX_PATH, L"a b") == E_INVALIDARG);

    /* roots */
    CHECK(PathCchIsRoot(L"C:\\")); CHECK(!PathCchIsRoot(L"C:")); CHECK(!PathCchIsRoot(L"C:\\a")); CHECK(PathCchIsRoot(L"\\"));
    CHECK(PathCchIsRoot(L"\\\\server\\share")); CHECK(!PathCchIsRoot(L"\\\\server\\share\\")); CHECK(PathCchIsRoot(L"\\\\?\\C:\\"));
    const WCHAR *re;
    CHECK(PathCchSkipRoot(L"C:\\a\\b", &re) == S_OK && EQ(re, L"a\\b"));
    CHECK(PathCchSkipRoot(L"\\\\server\\share\\a", &re) == S_OK && EQ(re, L"a"));
    CHECK(PathCchSkipRoot(L"\\\\?\\UNC\\server\\share\\a", &re) == S_OK && EQ(re, L"a"));
    CHECK(PathCchSkipRoot(L"a\\b", &re) == E_INVALIDARG);
    wcscpy(buf, L"C:\\a\\b"); CHECK(PathCchStripToRoot(buf, MAX_PATH) == S_OK && EQ(buf, L"C:\\"));
    wcscpy(buf, L"\\\\a\\b\\c"); CHECK(PathCchStripToRoot(buf, MAX_PATH) == S_OK && EQ(buf, L"\\\\a\\b"));
    wcscpy(buf, L"\\\\?\\UNC\\srv\\x"); CHECK(PathCchStripPrefix(buf, MAX_PATH) == S_OK && EQ(buf, L"\\\\srv\\x"));
    wcscpy(buf, L"\\\\?\\C:\\x"); CHECK(PathCchStripPrefix(buf, MAX_PATH) == S_OK && EQ(buf, L"C:\\x"));
    CHECK(PathCchStripPrefix(buf, MAX_PATH) == S_FALSE);
    const WCHAR *srv;
    CHECK(PathIsUNCEx(L"\\\\srv\\share", &srv) && EQ(srv, L"srv\\share"));
    CHECK(!PathIsUNCEx(L"C:\\x", &srv) && srv == NULL);

    /* PathAlloc* return LocalAlloc memory */
    WCHAR *p = NULL;
    CHECK(PathAllocCombine(L"C:\\a", L"..\\b", 0, &p) == S_OK && p && EQ(p, L"C:\\b"));
    LocalFree(p);
    CHECK(PathAllocCanonicalize(L"C:\\a\\.\\c", 0, &p) == S_OK && p && EQ(p, L"C:\\a\\c"));
    LocalFree(p);

    /* regression (#21): PathCchFindExtension & PathCchStripToRoot must not read past cch on unterminated buffers */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL);
        if (pages) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp));
            WCHAR *edge = (WCHAR *)(pages + 4096 - 8 * sizeof(WCHAR));
            memcpy(edge, L"C:\\a.txt", 8 * sizeof(WCHAR));   /* no NUL within cch=8; next WCHAR is unmapped */
            ext = (const WCHAR *)1;
            CHECK(PathCchFindExtension(edge, 8, &ext) == E_INVALIDARG && ext == NULL);
            /* Win11 26100: PathCchStripToRoot only requires room for the root + NUL (does not scan past root or cch) */
            CHECK(PathCchStripToRoot(edge, 8) == S_OK && EQ(edge, L"C:\\"));
            CHECK(PathCchStripToRoot(edge, 0) == E_INVALIDARG);
            memcpy(edge, L"\\\\srv\\sh", 8 * sizeof(WCHAR));
            CHECK(PathCchStripToRoot(edge, 8) == E_INVALIDARG);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    if (!fails) printf("PATHCCH OK\n");
    return fails;
}
