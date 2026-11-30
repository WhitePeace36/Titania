/* C runtime conformance: values Windows produces (Microsoft's documentation and Wine's conformance
 * tests in dlls/msvcrt/tests and dlls/ucrtbase/tests, which run on Windows), grouped per function.
 * The UCRT entry points come through the mingw headers; msvcrt.dll's own exports (its legacy printf,
 * its 32-bit time functions on x86) through GetProcAddress. Bugs found by the review are named next
 * to their checks. */
#include <direct.h>
#include <errno.h>
#include <mbctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static HMODULE msvcrt(void) { HMODULE m = GetModuleHandleA("msvcrt.dll"); return m ? m : LoadLibraryA("msvcrt.dll"); }
static void *crt(const char *n)
{
    void *p = (void *)GetProcAddress(msvcrt(), n);
    if (!p) { printf("FAIL missing msvcrt!%s\n", n); fails++; }
    return p;
}

/* ---- builtin export tables: each DLL's own table wins over its group host's ---- */
static void test_exports(void)
{
#ifdef _WIN64
    /* both DLLs export codecvt<char16_t, char>::id, each its own object: which one msvcp140_codecvt_ids
     * returned depended on the order the export tables registered in (titania --check-exports) */
    static const char id16[] = "?id@?$codecvt@_SDU_Mbstatet@@@std@@2V0locale@2@A";
    HMODULE p = LoadLibraryA("msvcp140.dll"), ids = LoadLibraryA("msvcp140_codecvt_ids.dll");
    CHECK(p && ids);
    if (p && ids) {
        void *a = (void *)GetProcAddress(p, id16), *b = (void *)GetProcAddress(ids, id16);
        CHECK(a && b && a != b);
        CHECK(GetProcAddress(ids, "?id@?$codecvt@_S_QU_Mbstatet@@@std@@2V0locale@2@A") != NULL);
    }
#endif
    SetLastError(0xdeadbeef);
    CHECK(!GetProcAddress(msvcrt(), "no_such_crt_function") && GetLastError() == ERROR_PROC_NOT_FOUND);
}

/* ---- time ---- */
static void test_time(void)
{
    /* bug: msvcrt.cpp and msvcrt_extra.cpp both exported these; the winner (link order) neither set
     * errno nor rejected negative times */
    struct tm tm; __time64_t neg = -1, t0 = 0;
    errno = 0;
    CHECK(_difftime64(-1, 0) == 0 && errno == EINVAL);
    CHECK(_difftime64(10, 4) == 6.0);
    errno = 0;
    memset(&tm, 0, sizeof tm);
    CHECK(_localtime64_s(&tm, &neg) == EINVAL && errno == EINVAL && tm.tm_year == -1 && tm.tm_mday == -1);
    errno = 0;
    CHECK(_localtime64_s(&tm, NULL) == EINVAL && errno == EINVAL);
    CHECK(_localtime64_s(NULL, &t0) == EINVAL);
    CHECK(_localtime64_s(&tm, &t0) == 0 && (tm.tm_year == 70 || tm.tm_year == 69));
}

/* ---- paths and the environment: _makepath(_s), _searchenv(_s), _fullpath ---- */
static void test_paths(void)
{
    char b[MAX_PATH], tmp[MAX_PATH], dir[MAX_PATH], file[MAX_PATH], env[2 * MAX_PATH];
    WCHAR w[MAX_PATH];
    /* bug: _makepath and _wmakepath were missing (unimplemented imports, nothing written) */
    memset(b, 'X', sizeof b);
    _makepath(b, "c", "\\dir", "name", "txt"); CHECK(!strcmp(b, "c:\\dir\\name.txt"));
    _makepath(b, NULL, "d/", "f", ".e"); CHECK(!strcmp(b, "d/f.e"));
    _makepath(b, "", "", "", ""); CHECK(!b[0]);
    strcpy(b, "foo"); _makepath(b, NULL, b, "file", NULL); CHECK(!strcmp(b, "foo\\file"));   /* a part may be the buffer */
    _wmakepath(w, L"x", L"y", L"z", L"w"); CHECK(!wcscmp(w, L"x:y\\z.w"));
    /* _makepath_s: what does not fit leaves the parts that did, behind an emptied first character */
    errno = 0; memset(b, 'X', sizeof b);
    CHECK(_makepath_s(b, 7, "c:", "d\\", "file", "ext") == ERANGE && errno == ERANGE && !memcmp(b, "\0:d\\fiXX", 8));
    memset(b, 'X', sizeof b);
    CHECK(_makepath_s(b, 6, "c:", "dir", "f", "ext") == ERANGE && !memcmp(b, "\0:dirXX", 7));
    CHECK(_makepath_s(b, 13, "c:", "d\\", "file", "ext") == 0 && !strcmp(b, "c:d\\file.ext"));
    errno = 0;
    CHECK(_makepath_s(NULL, 0, NULL, NULL, NULL, NULL) == EINVAL && errno == EINVAL);
    CHECK(_wmakepath_s(w, 3, L"c", L"d", NULL, NULL) == ERANGE && !w[0]);

    /* bug: _searchenv, _searchenv_s, _wsearchenv and _wsearchenv_s were missing */
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dir, sizeof dir, "%scrtconf_se", tmp); CreateDirectoryA(dir, NULL);
    snprintf(file, sizeof file, "%s\\found.dat", dir); fclose(fopen(file, "wb"));
    snprintf(env, sizeof env, "CRTCONF_PATH=;%s\\nothere;\"%s\";", tmp, dir); _putenv(env);
    memset(b, 'x', sizeof b);
    _searchenv("found.dat", "CRTCONF_PATH", b); CHECK(!_stricmp(b, file));
    memset(b, 'x', sizeof b); errno = 0;
    _searchenv("missing.dat", "CRTCONF_PATH", b); CHECK(!b[0] && errno == ENOENT);
    memset(b, 'x', sizeof b);
    CHECK(_searchenv_s("missing.dat", "CRTCONF_PATH", b, sizeof b) == ENOENT && !b[0]);
    CHECK(_searchenv_s("found.dat", "CRTCONF_PATH", b, 5) == ERANGE);
    CHECK(_searchenv_s("found.dat", "CRTCONF_NO_SUCH_VAR", b, sizeof b) == ENOENT && !b[0]);
    errno = 0;
    CHECK(_searchenv_s(NULL, "CRTCONF_PATH", b, sizeof b) == EINVAL && errno == EINVAL);
    CHECK(_wsearchenv_s(L"found.dat", L"CRTCONF_PATH", w, MAX_PATH) == 0);
    WideCharToMultiByte(CP_ACP, 0, w, -1, b, sizeof b, NULL, NULL); CHECK(!_stricmp(b, file));
    _wsearchenv(L"missing.dat", L"CRTCONF_PATH", w); CHECK(!w[0]);
    SetCurrentDirectoryA(dir);                       /* the current directory comes first, as a full path */
    CHECK(_searchenv_s("found.dat", "CRTCONF_NO_SUCH_VAR", b, sizeof b) == 0 && !_stricmp(b, file));
    SetCurrentDirectoryA(tmp);
    DeleteFileA(file); RemoveDirectoryA(dir); _putenv("CRTCONF_PATH=");

    /* bug: _fullpath with a buffer too small filled it anyway and returned it */
    errno = 0;
    CHECK(_fullpath(b, "..\\some\\file", 4) == NULL && errno == ERANGE);
    CHECK(_fullpath(b, "x.txt", sizeof b) == b && b[1] == ':' && strstr(b, "x.txt"));
    char *m = _fullpath(NULL, "y.txt", 0); CHECK(m && strstr(m, "y.txt")); free(m);
}

/* ---- small CRT state: _getmbcp/_setmbcp, _get_heap_handle, _wstrdate/_wstrtime ---- */
static void test_misc(void)
{
    /* bug: all of these were missing (unimplemented imports returning 0) */
    int cp = _getmbcp();
    CHECK(_setmbcp(1252) == 0 && _getmbcp() == 1252);
    CHECK(_setmbcp(_MB_CP_ANSI) == 0 && _getmbcp() == (int)GetACP());
    errno = 0;
    CHECK(_setmbcp(12345) == -1 && errno == EINVAL && _getmbcp() == (int)GetACP());
    CHECK(_setmbcp(cp) == 0 && _getmbcp() == cp);
    CHECK(_get_heap_handle() == (intptr_t)GetProcessHeap());
    WCHAR d[9], t[9], small[4];
    CHECK(_wstrdate(d) == d && wcslen(d) == 8 && d[2] == '/' && d[5] == '/');
    CHECK(_wstrtime(t) == t && wcslen(t) == 8 && t[2] == ':' && t[5] == ':');
    CHECK(_wstrdate_s(d, 9) == 0 && wcslen(d) == 8);
    errno = 0;
    CHECK(_wstrtime_s(small, 4) == ERANGE && errno == ERANGE && !small[0]);
    CHECK(_wstrdate_s(NULL, 9) == EINVAL);
}

int main(void)
{
    test_paths();
    test_misc();
    test_exports();
    test_time();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("CRTCONF OK\n");
    return 0;
}
