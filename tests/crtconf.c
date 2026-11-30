/* C runtime conformance: values Windows produces (Microsoft's documentation and Wine's conformance
 * tests in dlls/msvcrt/tests and dlls/ucrtbase/tests, which run on Windows), grouped per function.
 * The UCRT entry points come through the mingw headers; msvcrt.dll's own exports (its legacy printf,
 * its 32-bit time functions on x86) through GetProcAddress. Bugs found by the review are named next
 * to their checks. */
#include <errno.h>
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

int main(void)
{
    test_exports();
    test_time();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("CRTCONF OK\n");
    return 0;
}
