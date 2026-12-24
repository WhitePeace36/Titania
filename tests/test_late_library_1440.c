/* STV-1: a call that needs a host library (ICU) for the first time when the program has used up all descriptors. It ended the program
 * with 127. tests/late_library_1440.sh compares the answers with those of a program that has some left.
 * test_late_library_1440.exe free|full CALL */
#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef int (WINAPI *normalize_t)(int, const WCHAR *, int, WCHAR *, int);

static void show(const char *what, int r, const WCHAR *s)
{
    printf("%s %d %lu", what, r, r ? 0ul : GetLastError());
    for (; s && *s; s++) printf(" %04x", *s);
    puts(" END");
}

int main(int argc, char **argv)
{
    if (argc < 3) return 1;
    const char *c = argv[2];
    normalize_t normalize = (normalize_t)(void *)GetProcAddress(LoadLibraryA("normaliz.dll"), "NormalizeString");
    if (!strcmp(argv[1], "full")) {
        int n = 0;
        while (n < 1000 && CreateFileA(argv[0], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL) != INVALID_HANDLE_VALUE) n++;
        if (n < 100 || n == 1000 || GetLastError() != ERROR_TOO_MANY_OPEN_FILES) { printf("FAIL: %d files opened, error %lu\n", n, GetLastError()); return 1; }
    }
    WCHAR b[128] = { 0 };
    int r = 0;
    if (!strcmp(c, "GetLocaleInfoEx")) { r = GetLocaleInfoEx(L"fr-FR", LOCALE_SNATIVELANGNAME, b, 128); show(c, r, b); }
    else if (!strcmp(c, "LocaleNameToLCID")) show(c, (int)LocaleNameToLCID(L"sl-SI", 0), NULL);
    else if (!strcmp(c, "NormalizeString")) { r = normalize(1 /* NormalizationC */, L"A\x030A\x0301o\x0308", -1, b, 128); show(c, r, b); }
    else if (!strcmp(c, "CharUpperW")) { lstrcpyW(b, L"\x00e4\x0436\x01c6\x0101"); r = CharUpperW(b) == b; show(c, r, b); }
    else if (!strcmp(c, "GetStringTypeW")) { WORD t[4] = { 0 }; r = GetStringTypeW(CT_CTYPE1, L"\x00e4\x0436\x3042\x0661", 4, t); for (int i = 0; i < 4; i++) b[i] = t[i]; show(c, r, b); }
    else if (!strcmp(c, "CompareStringOrdinal")) show(c, CompareStringOrdinal(L"\x0436\x00e4", -1, L"\x0416\x00c4", -1, TRUE), NULL);
    else if (!strcmp(c, "CompareStringEx")) show(c, CompareStringEx(L"de-DE", NORM_IGNORECASE, L"\x00e4pfel", -1, L"Zebra", -1, NULL, NULL, 0), NULL);
    else if (!strcmp(c, "GetDateFormatEx")) { SYSTEMTIME s = { 2026, 12, 4, 24 }; r = GetDateFormatEx(L"fr-FR", 0, &s, L"dddd d MMMM yyyy", b, 128, NULL); show(c, r, b); }
    else if (!strcmp(c, "lstrcmpiW")) show(c, lstrcmpiW(L"\x00e4pfel", L"\x00c4PFEL") == 0 && lstrcmpiW(L"\x00e4pfel", L"Zebra") < 0, NULL);
    else return 1;
    return 0;
}
