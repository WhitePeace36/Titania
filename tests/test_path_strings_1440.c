/* Paths, URLs and formatted text as ANSI strings (Wave 1440).
 *   932    code page 932: the second byte of a character can be 5C ('\'), 5B, 5D or a letter; it is none of them
 *   1252   code page 1252: letters above 7F ignore case like a-z
 *   format wsprintf and wnsprintf with the formats they translate before they format */
#include <windows.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
static const char *hex(const char *s) { static char b[4][400]; static int i; char *r = b[i = (i + 1) & 3], *p = r; for (; *s && p < r + 390; s++) p += sprintf(p, (unsigned char)*s < 0x80 ? "%c" : "<%02X>", (unsigned char)*s); *p = 0; return r; }
#define IS(got, want) CHECK(!strcmp(got, want), "\"%s\", want \"%s\"", hex(got), hex(want))

#define HYO "\x95\x5C"   /* ends in '\' */
#define JI  "\x8E\xA6"
#define ZE  "\x83\x5B"   /* ends in '[' */
#define A_  "\x83\x41"   /* ends in 'A' */
#define DI  "\x83\x61"   /* ends in 'a': another character than A_ */

static void cp932(void)
{
    char o[MAX_PATH]; DWORD n; const char *suf[1];
    CHECK(PathCombineA(o, "C:\\" HYO, "x.txt") != NULL, "fails"); IS(o, "C:\\" HYO "\\x.txt");
    CHECK(PathCombineA(o, "C:\\" HYO "\\", "\\x.txt") != NULL, "fails"); IS(o, "C:\\x.txt");
    CHECK(PathCombineA(o, "\\\\srv\\" HYO JI "\\dir", "\\x.txt") != NULL, "fails"); IS(o, "\\\\srv\\" HYO JI "\\x.txt");
    strcpy(o, "C:\\" JI HYO); CHECK(PathAppendA(o, "save\\1.dat"), "fails"); IS(o, "C:\\" JI HYO "\\save\\1.dat");
    strcpy(o, "C:\\" HYO "\\"); CHECK(PathAppendA(o, "\\" HYO), "fails"); IS(o, "C:\\" HYO "\\" HYO);
    n = sizeof o; CHECK(UrlCreateFromPathA("C:\\" HYO " " JI "\\x", o, &n, 0) == S_OK, "fails"); IS(o, "file:///C:/" HYO "%20" JI "/x"); CHECK(n == strlen(o), "%lu", n);
    n = 14; CHECK(UrlCreateFromPathA("C:\\" HYO JI, o, &n, 0) == E_POINTER && n == 16, "%lu", n);
    n = sizeof o; CHECK(PathCreateFromUrlA("file:///C:/" HYO "/" JI, o, &n, 0) == S_OK, "fails"); IS(o, "C:\\" HYO "\\" JI);

    CHECK(PathIsRootA("\\\\srv\\" HYO JI), "a share"); CHECK(PathIsRootA("\\\\" HYO JI), "a server"); CHECK(!PathIsRootA("\\\\srv\\" HYO "\\x"), "a folder");
    strcpy(o, "\\\\" HYO "s\\" HYO JI "\\dir"); CHECK(PathStripToRootA(o), "fails"); IS(o, "\\\\" HYO "s\\" HYO JI);
    strcpy(o, "C:\\" HYO "\\x"); CHECK(PathStripToRootA(o), "fails"); IS(o, "C:\\");
    CHECK(PathCommonPrefixA("C:\\" HYO "a", "C:\\" HYO "b", o) == 3, "not C:\\"); IS(o, "C:\\");
    CHECK(PathCommonPrefixA("C:\\" HYO "\\a", "c:\\" HYO "\\b", o) == 5, "not the folder"); IS(o, "C:\\" HYO);
    CHECK(!PathIsPrefixA("C:\\" A_, "C:\\" DI "\\x"), "two different characters"); CHECK(PathIsPrefixA("C:\\" HYO, "C:\\" HYO "\\x"), "the folder");
    CHECK(PathRelativePathToA(o, "C:\\" HYO "a", FILE_ATTRIBUTE_DIRECTORY, "C:\\" HYO "b", FILE_ATTRIBUTE_DIRECTORY), "fails"); IS(o, "..\\" HYO "b");
    CHECK(PathMatchSpecA(HYO ".txt", "?.TXT"), "'?' is one character"); CHECK(!PathMatchSpecA(A_ ".txt", DI ".txt"), "two different characters");
    CHECK(!PathMatchSpecA(JI A_, "*A"), "half a character"); CHECK(PathMatchSpecA("C:\\" HYO JI ".dat", "*.sav;*" JI ".DAT"), "the second one");
    CHECK(PathMatchSpecExA(A_ "x", DI "?;" A_ "?", PMSF_MULTIPLE) == S_OK, "the second one"); CHECK(PathMatchSpecExA(A_ "x", "??x", PMSF_NORMAL) == S_FALSE, "one character"); CHECK(PathMatchSpecExA(A_, "??", PMSF_NORMAL) == S_OK, "trailing ? matches EOF");
    suf[0] = "A.txt"; CHECK(!PathFindSuffixArrayA(A_ ".txt", suf, 1), "half a character"); CHECK(PathFindSuffixArrayA(JI "A.txt", suf, 1) == suf[0], "the suffix");
    strcpy(o, ZE "1].txt"); PathUndecorateA(o); IS(o, ZE "1].txt"); strcpy(o, ZE "[1].txt"); PathUndecorateA(o); IS(o, ZE ".txt");

    strcpy(o, "C:\\" HYO); PathAddBackslashA(o); IS(o, "C:\\" HYO "\\"); PathRemoveBackslashA(o); PathRemoveBackslashA(o); IS(o, "C:\\" HYO);
    CHECK(PathRemoveFileSpecA(o), "fails"); IS(o, "C:\\"); strcpy(o, "C:\\a " HYO); PathQuoteSpacesA(o); IS(o, "\"C:\\a " HYO "\"");
    IS(PathFindFileNameA("C:\\" HYO "x"), HYO "x"); IS(PathFindExtensionA("a.b" HYO "c"), ".b" HYO "c");
    CHECK(PathCanonicalizeA(o, "C:\\" HYO "\\..\\" JI HYO "\\."), "fails"); IS(o, "C:\\" JI HYO);
}

static void cp1252(void)
{
    char o[MAX_PATH]; const char *suf[2] = { ".x", ".\xE4" };
    CHECK(PathMatchSpecA("C:\\\xC4.TXT", "*\xE4.txt"), "case"); CHECK(!PathMatchSpecA("\xC4", "\xE0"), "another letter"); CHECK(PathMatchSpecExA("\xD6", "x;\xF6", PMSF_MULTIPLE) == S_OK, "case");
    CHECK(PathIsPrefixA("C:\\\xC4", "c:\\\xE4\\x"), "case"); CHECK(PathCommonPrefixA("C:\\\xC4\\a", "C:\\\xE4\\b", o) == 4, "case"); IS(o, "C:\\\xC4");
    CHECK(PathIsSameRootA("\\\\\xC4\\s\\x", "\\\\\xE4\\s\\y"), "case"); CHECK(!PathFindSuffixArrayA("a.\xC4", suf, 2) && PathFindSuffixArrayA("a.\xE4", suf, 2) == suf[1], "here case counts");
    CHECK(PathRelativePathToA(o, "C:\\\xC4\\a", FILE_ATTRIBUTE_DIRECTORY, "C:\\\xE4\\b", FILE_ATTRIBUTE_DIRECTORY), "fails"); IS(o, "..\\b");
    strcpy(o, "C:\\\xC4" "B"); CHECK(PathMakePrettyA(o), "fails"); IS(o, "C:\\\xE4" "b");
    CHECK(StrCmpICA("\xC4", "\xE4") != 0 && !StrCmpICA("A", "a"), "StrCmpIC knows the case of a-z only");
}

static void format(void)
{
    char a[1100], x[1200]; WCHAR w[1100]; int n;
#define A(want, ...) do { n = wsprintfA(a, __VA_ARGS__); IS(a, want); CHECK(n == (int)strlen(a), "%d", n); n = wnsprintfA(a, 1100, __VA_ARGS__); IS(a, want); CHECK(n == (int)strlen(a), "%d", n); } while (0)
#define W(want, ...) do { n = wsprintfW(w, __VA_ARGS__); CHECK(!wcscmp(w, want), "\"%ls\"", w); CHECK(n == (int)wcslen(w), "%d", n); n = wnsprintfW(w, 1100, __VA_ARGS__); CHECK(!wcscmp(w, want), "\"%ls\"", w); CHECK(n == (int)wcslen(w), "%d", n); } while (0)
    A("-7 hello 0000beef", "%d %s %08x", -7, "hello", 0xbeef);
    A("all hello|world  5% 12345678901", "all %lls|%lls %2d%% %lld", "hello", "world", 5, 12345678901LL);
    A("ab wide 3", "%.2lls %llls %d", "abc", L"wide", 3); A("ll", "ll"); A("1 ll x", "%lld ll %s", 1LL, "x"); A("   ab|", "%*lls|", 5, "ab");
    A("1 2 3 4 5 6 7 8 9 10 a b", "%d %d %d %d %d %d %d %d %d %d %s %s", 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, "a", "b");
    W(L"q hello 0000beef", L"%C %s %08x", 'q', L"hello", 0xbeef); W(L"100% a|  b|c 12345678901 z", L"100%% %C|%*C|%hc %lld %s", 'a', 3, 'b', 'c', 12345678901LL, L"z");
    W(L"x 1.50 narrow y", L"%C %.*S%s y", 'x', 5, "1.50 narrow", L"narrow"); W(L"C", L"%C", 'C');
    memset(x, 'y', sizeof x); x[1199] = 0; n = wsprintfA(a, "%lls", x); CHECK(n == 1024 && strlen(a) == 1024, "%d", n); n = wsprintfW(w, L"%C%S", 'x', x); CHECK(n == 1024 && wcslen(w) == 1024, "%d", n);
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    if (!strcmp(part, "932") || !strcmp(part, "1252")) CHECK(GetACP() == (UINT)atoi(part), "the code page is %u", GetACP());
    if (!strcmp(part, "932")) cp932(); else if (!strcmp(part, "1252")) cp1252(); else if (!strcmp(part, "format")) format(); else fails++;
    printf(fails ? "%d FAILED\n" : "TEST_PATH_STRINGS_1440 OK\n", fails);
    return fails != 0;
}
