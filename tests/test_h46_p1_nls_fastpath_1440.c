#define UNICODE
#define _UNICODE
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #cond, (unsigned long)GetLastError()); g_fail++; } } while (0)

typedef int (WINAPI *fn_StrCmpLogicalW)(LPCWSTR, LPCWSTR);

static void test_h46_nls_01_queries(const WCHAR *bad_w, const WCHAR *straddle_w, void *ro_page)
{
    WCHAR wb[128];
    char ab[128];
    DWORD num = 0;

    /* Named & neutral locales: repeated calls exercise specific_loc cache & TT_NOSP fast paths */
    const WCHAR *named[] = { L"en-US", L"de-DE", L"fr-FR", L"ja-JP" };
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 4; i++) {
            int n = GetLocaleInfoEx(named[i], LOCALE_SNAME, wb, 128);
            CHECK(n > 1 && _wcsicmp(wb, named[i]) == 0);
            num = 0;
            CHECK(GetLocaleInfoEx(named[i], LOCALE_IDEFAULTANSICODEPAGE | LOCALE_RETURN_NUMBER, (LPWSTR)&num, 2) == 2 && num != 0);
            CHECK(IsValidLocaleName(named[i]) == TRUE);
        }
    }

    /* Neutral locales: en -> en-US, de -> de-DE, fr -> fr-FR, ar -> ar-SA, sr -> sr-Latn-RS, zh-Hant -> zh-HK */
    struct { const WCHAR *neu; const WCHAR *spec; LCID lcid; LCID neu_lcid; } neutrals[] = {
        { L"en",      L"en-US",      0x0409, 0x0009 },
        { L"de",      L"de-DE",      0x0407, 0x0007 },
        { L"fr",      L"fr-FR",      0x040C, 0x000C },
        { L"ar",      L"ar-SA",      0x0401, 0x0001 },
        { L"sr",      L"sr-Latn-RS", 0x241A, 0x7C1A },
        { L"zh-Hant", L"zh-HK",      0x0C04, 0x7C04 },
    };
    for (int round = 0; round < 4; round++) {
        for (size_t i = 0; i < sizeof(neutrals) / sizeof(neutrals[0]); i++) {
            CHECK(LocaleNameToLCID(neutrals[i].neu, 0) == neutrals[i].lcid);
            CHECK(LocaleNameToLCID(neutrals[i].neu, LOCALE_ALLOW_NEUTRAL_NAMES) == neutrals[i].neu_lcid);
            CHECK(LCIDToLocaleName(neutrals[i].neu_lcid, wb, 128, 0) > 1 && _wcsicmp(wb, neutrals[i].spec) == 0);
            CHECK(LCIDToLocaleName(neutrals[i].neu_lcid, wb, 128, LOCALE_ALLOW_NEUTRAL_NAMES) > 1 && _wcsicmp(wb, neutrals[i].neu) == 0);
            CHECK(ResolveLocaleName(neutrals[i].neu, wb, 128) > 1 && _wcsicmp(wb, neutrals[i].spec) == 0);
            CHECK(GetLocaleInfoW(neutrals[i].neu_lcid, LOCALE_SNAME, wb, 128) > 1 && _wcsicmp(wb, neutrals[i].spec) == 0);
            CHECK(GetLocaleInfoEx(neutrals[i].neu, LOCALE_ILANGUAGE | LOCALE_RETURN_NUMBER, (LPWSTR)&num, 2) == 2 && num == neutrals[i].lcid);
        }
    }

    /* GetLocaleInfoA fast path (ASCII + RETURN_NUMBER) and non-ASCII SBO path (fr-FR U+202F -> 0xA0) */
    for (int round = 0; round < 4; round++) {
        int n = GetLocaleInfoA(0x0409, LOCALE_SNAME, ab, sizeof(ab));
        CHECK(n == 6 && strcmp(ab, "en-US") == 0);
        num = 0;
        CHECK(GetLocaleInfoA(0x0409, LOCALE_IDEFAULTANSICODEPAGE | LOCALE_RETURN_NUMBER, (LPSTR)&num, 4) == 4 && num == 1252);
        n = GetLocaleInfoA(0x040C, LOCALE_STHOUSAND | LOCALE_NOUSEROVERRIDE, ab, sizeof(ab));
        CHECK(n == 2 && (unsigned char)ab[0] == 0xA0 && ab[1] == 0);
        /* Short buffer returns ERROR_INSUFFICIENT_BUFFER */
        SetLastError(0);
        CHECK(GetLocaleInfoA(0x0409, LOCALE_SNAME, ab, 3) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0);
        CHECK(GetLocaleInfoA(0x0409, LOCALE_SSHORTTIME, ab, sizeof(ab)) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    }

    /* Transient BCP-47, underscore, !x-sys-default-locale, ResolveLocaleName quirks */
    for (int round = 0; round < 4; round++) {
        CHECK(IsValidLocaleName(L"en-ZZ") == TRUE);
        CHECK(IsValidLocaleName(L"") == TRUE);
        CHECK(IsValidLocaleName(L"!x-sys-default-locale") == FALSE);
        CHECK(IsValidLocaleName(L"de_DE") == TRUE);
        CHECK(IsValidLocaleName(L"zz-INVALID-999") == FALSE);
        CHECK(LocaleNameToLCID(L"en-ZZ", 0) == LOCALE_CUSTOM_UNSPECIFIED);
        /* Transient locale cached in TLS must NOT leak into ResolveLocaleName / tt_nls_from_name */
        CHECK(ResolveLocaleName(L"en-ZZ", wb, 128) == 6 && wcscmp(wb, L"en-US") == 0);
        CHECK(LocaleNameToLCID(L"zz-ZZ", 0) == LOCALE_CUSTOM_UNSPECIFIED);
        CHECK(ResolveLocaleName(L"zz-ZZ", wb, 128) == 1 && wb[0] == 0);
        CHECK(ResolveLocaleName(L"de-DE_phoneb", wb, 128) == 6 && wcscmp(wb, L"de-DE") == 0);
        CHECK(ResolveLocaleName(L"en-US", NULL, 85) == 6);
    }

    /* Invalid LCID with LOCALE_SSHORTTIME/genitive must still return ERROR_INVALID_PARAMETER (LCID checked before flags) */
    SetLastError(0);
    CHECK(GetLocaleInfoA(0xDEADBEEF, LOCALE_SSHORTTIME, ab, sizeof(ab)) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetLocaleInfoA(0xDEADBEEF, LOCALE_SMONTHNAME1 | LOCALE_RETURN_GENITIVE_NAMES, ab, sizeof(ab)) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);

    /* Faulting pointers */
    SetLastError(0);
    CHECK(GetLocaleInfoEx(bad_w, LOCALE_SNAME, wb, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetLocaleInfoEx(straddle_w, LOCALE_SNAME, wb, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetLocaleInfoEx(L"en-US", LOCALE_SNAME, (LPWSTR)ro_page, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetLocaleInfoW(0x0409, LOCALE_SNAME, (LPWSTR)ro_page, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetLocaleInfoA(0x0409, LOCALE_SNAME, (LPSTR)ro_page, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(LocaleNameToLCID(bad_w, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(LocaleNameToLCID(straddle_w, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(IsValidLocaleName(bad_w) == FALSE);
    CHECK(IsValidLocaleName(straddle_w) == FALSE);
    SetLastError(0);
    CHECK(ResolveLocaleName(bad_w, wb, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(LCIDToLocaleName(0x0409, (LPWSTR)ro_page, 128, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
}

static void test_h46_nls_02_find_nls(const WCHAR *bad_w, void *ro_page)
{
    int found = -1;
    const WCHAR *locs[] = { L"en-US", L"de-DE", L"ja-JP" };
    for (int r = 0; r < 4; r++) {
        for (int i = 0; i < 3; i++) {
            found = -1;
            CHECK(FindNLSStringEx(locs[i], FIND_STARTSWITH, L"Hello_World.png", -1, L"Hello_", -1, &found, NULL, NULL, 0) == 0 && found == 6);
            found = -1;
            CHECK(FindNLSStringEx(locs[i], FIND_STARTSWITH | NORM_IGNORECASE, L"Hello_World.png", -1, L"hello_", -1, &found, NULL, NULL, 0) == 0 && found == 6);
            found = -1;
            CHECK(FindNLSStringEx(locs[i], FIND_ENDSWITH | NORM_IGNORECASE, L"Hello_World.png", -1, L".PNG", -1, &found, NULL, NULL, 0) == 11 && found == 4);
            found = -1;
            CHECK(FindNLSStringEx(locs[i], FIND_FROMSTART, L"ab_cd_ab_ef", -1, L"ab", -1, &found, NULL, NULL, 0) == 0 && found == 2);
            found = -1;
            CHECK(FindNLSStringEx(locs[i], FIND_FROMEND, L"ab_cd_ab_ef", -1, L"ab", -1, &found, NULL, NULL, 0) == 6 && found == 2);
            found = -1;
            CHECK(FindNLSStringEx(locs[i], FIND_FROMSTART | NORM_IGNORECASE, L"Path/To/Asset", -1, L"to/asset", -1, &found, NULL, NULL, 0) == 5 && found == 8);
            /* Not found clears LastError to 0 */
            SetLastError(ERROR_INVALID_PARAMETER);
            CHECK(FindNLSStringEx(locs[i], FIND_FROMSTART, L"abcdef", -1, L"xyz", -1, &found, NULL, NULL, 0) == -1 && GetLastError() == 0);
        }
        /* FindNLSString (LCID form) */
        found = -1;
        CHECK(FindNLSString(0x0409, FIND_FROMEND | NORM_IGNORECASE, L"FooBarFoo", -1, L"foo", -1, &found) == 6 && found == 3);
    }

    /* Hyphen/apostrophe are significant in FindNLSString unless NORM_IGNORESYMBOLS */
    CHECK(FindNLSStringEx(L"en-US", FIND_FROMSTART, L"co-op", -1, L"coop", -1, &found, NULL, NULL, 0) == -1);
    found = -1;
    CHECK(FindNLSStringEx(L"en-US", FIND_FROMSTART | NORM_IGNORESYMBOLS, L"co-op", -1, L"coop", -1, &found, NULL, NULL, 0) == 0 && found == 5);
    /* Empty pattern matches empty prefix/suffix */
    found = 99;
    CHECK(FindNLSStringEx(L"en-US", FIND_STARTSWITH, L"abc", -1, L"", -1, &found, NULL, NULL, 0) == 0 && found == 0);
    found = 99;
    CHECK(FindNLSStringEx(L"en-US", FIND_ENDSWITH, L"abc", -1, L"", -1, &found, NULL, NULL, 0) == 3 && found == 0);

    /* Non-ASCII Unicode repeated calls (exercises per-thread cached UStringSearch) */
    for (int r = 0; r < 6; r++) {
        found = -1;
        CHECK(FindNLSStringEx(L"de-DE", FIND_FROMSTART | NORM_IGNORECASE, L"Das \x00DC" L"ber-Haus", -1, L"\x00FC" L"ber", -1, &found, NULL, NULL, 0) == 4 && found == 4);
        found = -1;
        CHECK(FindNLSStringEx(L"de-DE", FIND_ENDSWITH | NORM_IGNORECASE, L"Stra\x00DF" L"e", -1, L"SSE", -1, &found, NULL, NULL, 0) == 4 && found == 2);
    }

    /* Faulting pointers */
    SetLastError(0);
    CHECK(FindNLSStringEx(bad_w, FIND_FROMSTART, L"abc", -1, L"a", -1, &found, NULL, NULL, 0) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(FindNLSStringEx(L"en-US", FIND_FROMSTART, bad_w, -1, L"a", -1, &found, NULL, NULL, 0) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(FindNLSStringEx(L"en-US", FIND_FROMSTART, L"abc", -1, bad_w, -1, &found, NULL, NULL, 0) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(FindNLSStringEx(L"en-US", FIND_FROMSTART, L"abc", -1, L"a", -1, (int *)ro_page, NULL, NULL, 0) == -1 && GetLastError() == ERROR_INVALID_PARAMETER);
}

static DWORD WINAPI lcmap_stress_worker(LPVOID arg)
{
    int tid = (int)(intptr_t)arg;
    WCHAR out[64];
    for (int i = 0; i < 120; i++) {
        const WCHAR *loc = ((i + tid) & 1) ? L"en-US" : L"de-DE";
        int r = LCMapStringEx(loc, LCMAP_TITLECASE, L"hello WORLD hELLO", -1, out, 64, NULL, NULL, 0);
        if (r != 18 || wcscmp(out, L"Hello WORLD Hello") != 0) return 1;
        r = LCMapStringEx(loc, LCMAP_FULLWIDTH, L"ABC", -1, out, 64, NULL, NULL, 0);
        if (r != 4 || out[0] != 0xFF21 || out[1] != 0xFF22 || out[2] != 0xFF23) return 2;
        r = LCMapStringEx(loc, LCMAP_HALFWIDTH, L"\xFF21\xFF22\xFF23", -1, out, 64, NULL, NULL, 0);
        if (r != 4 || wcscmp(out, L"ABC") != 0) return 3;
        r = LCMapStringEx(loc, LCMAP_HALFWIDTH, L"plainASCII", -1, out, 64, NULL, NULL, 0);
        if (r != 11 || wcscmp(out, L"plainASCII") != 0) return 4;
        int f = -1;
        if (FindNLSStringEx(loc, FIND_FROMSTART | NORM_IGNORECASE, L"Das \x00DC" L"ber", -1, L"\x00FC" L"ber", -1, &f, NULL, NULL, 0) != 4 || f != 4) return 5;
    }
    return 0;
}

static void test_h46_nls_03_lcmap(void *ro_page)
{
    WCHAR out[64];
    char aout[64];
    BYTE k1[128], k2[128];

    /* LCMAP_TITLECASE repeated + locale switch */
    for (int r = 0; r < 6; r++) {
        CHECK(LCMapStringEx(L"en-US", LCMAP_TITLECASE, L"hello WORLD hELLO", -1, out, 64, NULL, NULL, 0) == 18);
        CHECK(wcscmp(out, L"Hello WORLD Hello") == 0);
        CHECK(LCMapStringEx(L"de-DE", LCMAP_TITLECASE, L"\x00E4pfel UND birnen", -1, out, 64, NULL, NULL, 0) == 17);
        CHECK(out[0] == 0x00C4 && wcscmp(out + 1, L"pfel UND Birnen") == 0);
    }

    /* Non-Turkic LCMAP_LINGUISTIC_CASING BMP fast path (final sigma U+03C2 -> U+03A3 vs non-linguistic unchanged) */
    WCHAR fsigma[2] = { 0x03C2, 0 };
    for (int r = 0; r < 4; r++) {
        CHECK(LCMapStringEx(L"en-US", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, fsigma, 1, out, 64, NULL, NULL, 0) == 1 && out[0] == 0x03A3);
        CHECK(LCMapStringEx(L"en-US", LCMAP_UPPERCASE, fsigma, 1, out, 64, NULL, NULL, 0) == 1 && out[0] == 0x03C2);
        CHECK(LCMapStringEx(L"tr-TR", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, L"i", 1, out, 64, NULL, NULL, 0) == 1 && out[0] == 0x0130);
        CHECK(LCMapStringEx(L"tr-TR", LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING, L"I", 1, out, 64, NULL, NULL, 0) == 1 && out[0] == 0x0131);
    }

    /* LCMapStringA with explicit non-user LCIDs on ASCII & non-ASCII, plus read-only output probe */
    LCID lcids[] = { 0x0407, 0x040C, 0x0411, 0x0409 };
    for (int i = 0; i < 4; i++) {
        CHECK(LCMapStringA(lcids[i], LCMAP_UPPERCASE, "hello_123", -1, aout, sizeof(aout)) == 10 && strcmp(aout, "HELLO_123") == 0);
        CHECK(LCMapStringA(lcids[i], LCMAP_LOWERCASE, "HELLO_123", -1, aout, sizeof(aout)) == 10 && strcmp(aout, "hello_123") == 0);
    }
    SetLastError(0);
    CHECK(LCMapStringA(0x0407, LCMAP_UPPERCASE, "\xE4", -1, (LPSTR)ro_page, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);

    /* LCMAP_SORTKEY | NORM_IGNORECASE matches lowercase sortkey */
    int n1 = LCMapStringEx(L"en-US", LCMAP_SORTKEY | NORM_IGNORECASE, L"HelloWorld123", -1, (LPWSTR)k1, sizeof(k1), NULL, NULL, 0);
    int n2 = LCMapStringEx(L"en-US", LCMAP_SORTKEY, L"helloworld123", -1, (LPWSTR)k2, sizeof(k2), NULL, NULL, 0);
    CHECK(n1 > 0 && n1 == n2 && memcmp(k1, k2, (size_t)n1) == 0);

    /* Multithreaded stress on transliterate + LCMAP_TITLECASE + FindNLSStringEx */
    HANDLE thr[4];
    for (int i = 0; i < 4; i++) thr[i] = CreateThread(NULL, 0, lcmap_stress_worker, (LPVOID)(intptr_t)i, 0, NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(thr[i] != NULL);
        if (thr[i]) {
            CHECK(WaitForSingleObject(thr[i], 15000) == WAIT_OBJECT_0);
            DWORD code = 99;
            CHECK(GetExitCodeThread(thr[i], &code) && code == 0);
            CloseHandle(thr[i]);
        }
    }
}

static void test_h46_nls_04_compare(const WCHAR *bad_w)
{
    /* Word-sort vs SORT_STRINGSORT exact Win11 parity on '-' and '\'' */
    CHECK(CompareStringEx(L"en-US", 0, L"co-op", -1, L"coop", -1, NULL, NULL, 0) == CSTR_GREATER_THAN);
    CHECK(CompareStringEx(L"en-US", SORT_STRINGSORT, L"co-op", -1, L"coop", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
    CHECK(CompareStringEx(L"en-US", 0, L"can't", -1, L"cant", -1, NULL, NULL, 0) == CSTR_GREATER_THAN);
    CHECK(CompareStringEx(L"en-US", SORT_STRINGSORT, L"can't", -1, L"cant", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
    CHECK(CompareStringEx(L"en-US", 0, L"a-b", -1, L"ac", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
    CHECK(CompareStringEx(L"en-US", 0, L"a-z", -1, L"ab", -1, NULL, NULL, 0) == CSTR_GREATER_THAN);
    CHECK(CompareStringEx(L"en-US", 0, L"a-", -1, L"a", -1, NULL, NULL, 0) == CSTR_GREATER_THAN);
    CHECK(CompareStringEx(L"en-US", NORM_IGNORESYMBOLS, L"a_b-c", -1, L"abc", -1, NULL, NULL, 0) == CSTR_EQUAL);

    /* Exact Windows punctuation order in SORT_STRINGSORT and word-sort */
    const WCHAR *ordered[] = { L"\t", L"\n", L"'", L"-", L" ", L"!", L"$", L"/", L":", L"@", L"\\", L"_", L"~", L"+", L"<", L"=", L">", L"0", L"9", L"a", L"A", L"z", L"Z" };
    for (size_t i = 0; i + 1 < sizeof(ordered) / sizeof(ordered[0]); i++) {
        CHECK(CompareStringEx(L"en-US", SORT_STRINGSORT, ordered[i], -1, ordered[i + 1], -1, NULL, NULL, 0) == CSTR_LESS_THAN);
        CHECK(CompareStringEx(L"de-DE", SORT_STRINGSORT, ordered[i], -1, ordered[i + 1], -1, NULL, NULL, 0) == CSTR_LESS_THAN);
        CHECK(CompareStringEx(L"ja-JP", SORT_STRINGSORT, ordered[i], -1, ordered[i + 1], -1, NULL, NULL, 0) == CSTR_LESS_THAN);
    }

    /* Non-English standard-ASCII locales on paths/identifiers */
    const WCHAR *std_locs[] = { L"de-DE", L"fr-FR", L"es-ES", L"ru-RU", L"ja-JP", L"tr-TR" };
    for (size_t i = 0; i < sizeof(std_locs) / sizeof(std_locs[0]); i++) {
        CHECK(CompareStringEx(std_locs[i], 0, L"assets/foo_bar.png", -1, L"assets/foo_baz.png", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
        CHECK(CompareStringEx(std_locs[i], NORM_IGNORECASE, L"A_B/C.txt", -1, L"a_b/c.TXT", -1, NULL, NULL, 0) == CSTR_EQUAL);
        CHECK(CompareStringEx(std_locs[i], 0, L"a_b", -1, L"a+b", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
    }

    /* Tailored locales MUST NOT lose their tailoring */
    CHECK(CompareStringEx(L"cs-CZ", 0, L"ch", -1, L"cz", -1, NULL, NULL, 0) == CSTR_GREATER_THAN);
    CHECK(CompareStringEx(L"da-DK", 0, L"A", -1, L"a", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
    CHECK(CompareStringEx(L"lt-LT", 0, L"y", -1, L"j", -1, NULL, NULL, 0) == CSTR_LESS_THAN);

    /* CompareStringA with explicit non-user LCIDs */
    CHECK(CompareStringA(0x0407, 0, "assets/a_1.bin", -1, "assets/a_2.bin", -1) == CSTR_LESS_THAN);
    CHECK(CompareStringA(0x0407, 0, "co-op", -1, "coop", -1) == CSTR_GREATER_THAN);
    CHECK(CompareStringA(0x0407, SORT_STRINGSORT, "co-op", -1, "coop", -1) == CSTR_LESS_THAN);
    CHECK(CompareStringA(0x040C, NORM_IGNORECASE, "Hello_World", -1, "hello_world", -1) == CSTR_EQUAL);

    /* SORT_DIGITSASNUMBERS & StrCmpLogicalW */
    CHECK(CompareStringEx(L"en-US", SORT_DIGITSASNUMBERS, L"item2", -1, L"item10", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
    CHECK(CompareStringEx(L"en-US", SORT_DIGITSASNUMBERS, L"02", -1, L"2", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
    CHECK(CompareStringEx(L"en-US", SORT_DIGITSASNUMBERS, L"001a", -1, L"1a", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
    CHECK(CompareStringEx(L"en-US", SORT_DIGITSASNUMBERS, L"001A", -1, L"1a", -1, NULL, NULL, 0) == CSTR_GREATER_THAN);
    CHECK(CompareStringEx(L"en-US", SORT_DIGITSASNUMBERS | NORM_IGNORECASE, L"001A", -1, L"1a", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
    CHECK(CompareStringEx(L"en-US", SORT_DIGITSASNUMBERS, L"Alpha_b", -1, L"Alpha_c", -1, NULL, NULL, 0) == CSTR_LESS_THAN);

    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL);
    if (shl) {
        fn_StrCmpLogicalW pLogical = (fn_StrCmpLogicalW)GetProcAddress(shl, "StrCmpLogicalW");
        CHECK(pLogical != NULL);
        if (pLogical) {
            CHECK(pLogical(L"file2.txt", L"file10.txt") < 0);
            CHECK(pLogical(L"file_a.txt", L"file_b.txt") < 0);
            CHECK(pLogical(L"02a", L"2") < 0);
            CHECK(pLogical(L"02b", L"2a") < 0);
            CHECK(pLogical(L"ITEM10", L"item10") == 0);
        }
        FreeLibrary(shl);
    }

    /* Faulting pointers */
    SetLastError(0);
    CHECK(CompareStringEx(L"en-US", 0, bad_w, -1, L"a", -1, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
}

static void test_h46_nls_05_stringtype_and_ischar(const char *bad_a, const WCHAR *bad_w, void *ro_page)
{
    /* Verify GetStringTypeExA / GetStringTypeA match GetStringTypeW bit-for-bit across all 128 ASCII chars for CT_CTYPE1/2/3 */
    char ascii_a[128];
    WCHAR ascii_w[128];
    for (int i = 0; i < 128; i++) { ascii_a[i] = (char)i; ascii_w[i] = (WCHAR)i; }
    DWORD types[3] = { CT_CTYPE1, CT_CTYPE2, CT_CTYPE3 };
    for (int t = 0; t < 3; t++) {
        WORD oa[128], ow[128];
        memset(oa, 0xAA, sizeof(oa));
        memset(ow, 0x55, sizeof(ow));
        CHECK(GetStringTypeExA(0x0409, types[t], ascii_a, 128, oa));
        CHECK(GetStringTypeW(types[t], ascii_w, 128, ow));
        CHECK(memcmp(oa, ow, sizeof(oa)) == 0);
    }
    /* NUL-terminated ASCII GetStringTypeA */
    WORD oa1[16], ow1[16];
    CHECK(GetStringTypeA(0x0409, CT_CTYPE1, "Az09_^` ", -1, oa1));
    CHECK(GetStringTypeW(CT_CTYPE1, L"Az09_^` ", -1, ow1));
    CHECK(memcmp(oa1, ow1, 9 * sizeof(WORD)) == 0);
    CHECK(GetStringTypeExA(0x0409, CT_CTYPE3, "^`A0 ", -1, oa1));
    CHECK((oa1[0] & C3_DIACRITIC) != 0 && (oa1[1] & C3_DIACRITIC) != 0 && (oa1[2] & C3_ALPHA) != 0);

    /* Non-ASCII BMP GetStringTypeW + user32 IsChar*W (repeated calls hit lazy ctype1_tab cache) */
    const WCHAR nonascii[] = { 0x00C4, 0x00E4, 0x03A3, 0x03C2, 0x00DF, 0xFF21, 0x3042, 0x00B2, 0x20AC, 0xD83D, 0xDE00, 0 };
    WORD ct1_first[12], ct1_second[12];
    CHECK(GetStringTypeW(CT_CTYPE1, nonascii, 11, ct1_first));
    CHECK(GetStringTypeW(CT_CTYPE1, nonascii, 11, ct1_second));
    CHECK(memcmp(ct1_first, ct1_second, 11 * sizeof(WORD)) == 0);
    CHECK((ct1_first[0] & (C1_UPPER | C1_ALPHA)) == (C1_UPPER | C1_ALPHA));
    CHECK((ct1_first[1] & (C1_LOWER | C1_ALPHA)) == (C1_LOWER | C1_ALPHA));
    CHECK((ct1_first[7] & C1_DIGIT) != 0);
    CHECK(ct1_first[9] == 0 && ct1_first[10] == 0);   /* surrogates -> 0 in CT_CTYPE1 */

    for (int r = 0; r < 3; r++) {
        CHECK(IsCharAlphaW(L'A') && IsCharAlphaW(0x00C4) && IsCharAlphaW(0x03A3) && !IsCharAlphaW(L'5') && !IsCharAlphaW(0x20AC));
        CHECK(IsCharAlphaNumericW(L'5') && IsCharAlphaNumericW(0x00E4) && IsCharAlphaNumericW(0x00B2) && !IsCharAlphaNumericW(0x20AC));
        CHECK(IsCharUpperW(L'Z') && IsCharUpperW(0x00C4) && !IsCharUpperW(0x00E4));
        CHECK(IsCharLowerW(L'z') && IsCharLowerW(0x00E4) && !IsCharLowerW(0x00C4));
    }

    /* Faulting pointers */
    SetLastError(0);
    CHECK(!GetStringTypeExA(0x0409, CT_CTYPE1, bad_a, 4, oa1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!GetStringTypeExA(0x0409, CT_CTYPE1, "abc", 3, (LPWORD)ro_page) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!GetStringTypeW(CT_CTYPE1, bad_w, 4, ow1) && GetLastError() == ERROR_INVALID_PARAMETER);
}

static void test_h46_nls_06_formats_and_calendar(const WCHAR *bad_w, void *ro_page)
{
    WCHAR wb[128];
    char ab[128];
    SYSTEMTIME st = { 2026, 12, 2, 29, 14, 5, 9, 0 };

    /* GetDateFormatEx/W/A & GetTimeFormatEx/W/A */
    for (int r = 0; r < 4; r++) {
        CHECK(GetDateFormatEx(L"en-US", 0, &st, L"yyyy-MM-dd", wb, 128, NULL) == 11 && wcscmp(wb, L"2026-12-29") == 0);
        CHECK(GetDateFormatA(0x0409, 0, &st, "yyyy-MM-dd", ab, sizeof(ab)) == 11 && strcmp(ab, "2026-12-29") == 0);
        CHECK(GetDateFormatW(0x0409, DATE_SHORTDATE | LOCALE_NOUSEROVERRIDE, &st, NULL, wb, 128) > 1);
        CHECK(GetTimeFormatEx(L"en-US", 0, &st, L"HH:mm:ss", wb, 128) == 9 && wcscmp(wb, L"14:05:09") == 0);
        CHECK(GetTimeFormatA(0x0409, 0, &st, "HH:mm:ss", ab, sizeof(ab)) == 9 && strcmp(ab, "14:05:09") == 0);
        CHECK(GetTimeFormatW(0x0409, LOCALE_NOUSEROVERRIDE, &st, NULL, wb, 128) > 1);
    }
    SetLastError(0);
    CHECK(GetDateFormatEx(bad_w, 0, &st, L"yyyy", wb, 128, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetDateFormatEx(L"en-US", 0, (const SYSTEMTIME *)bad_w, L"yyyy", wb, 128, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetTimeFormatEx(L"en-US", 0, (const SYSTEMTIME *)bad_w, L"HH:mm", wb, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* Read-only output buffer in GetDateFormatA / GetTimeFormatA (ASCII & non-ASCII paths) */
    SetLastError(0);
    CHECK(GetDateFormatA(0x0409, 0, &st, "yyyy-MM-dd", (LPSTR)ro_page, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetDateFormatA(0x0407, DATE_LONGDATE, &st, NULL, (LPSTR)ro_page, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetTimeFormatA(0x0409, 0, &st, "HH:mm:ss", (LPSTR)ro_page, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);

    /* GetCalendarInfoEx/W/A repeated calls hit cached cal_name / era_str / era_abbrev / cal_en_us */
    WCHAR first_cal[128], first_era[128];
    DWORD val = 0;
    CHECK(GetCalendarInfoEx(L"de-DE", CAL_GREGORIAN, NULL, CAL_SCALNAME, first_cal, 128, NULL) > 1);
    CHECK(GetCalendarInfoEx(L"de-DE", CAL_GREGORIAN, NULL, CAL_SERASTRING, first_era, 128, NULL) > 1);
    for (int r = 0; r < 6; r++) {
        CHECK(GetCalendarInfoEx(L"de-DE", CAL_GREGORIAN, NULL, CAL_SCALNAME, wb, 128, NULL) > 1 && wcscmp(wb, first_cal) == 0);
        CHECK(GetCalendarInfoEx(L"de-DE", CAL_GREGORIAN, NULL, CAL_SERASTRING, wb, 128, NULL) > 1 && wcscmp(wb, first_era) == 0);
        CHECK(GetCalendarInfoEx(L"en-US", CAL_GREGORIAN_US, NULL, CAL_SCALNAME, wb, 128, NULL) > 1 && wcscmp(wb, L"Gregorian Calendar") == 0);
        CHECK(GetCalendarInfoA(0x0409, CAL_GREGORIAN, CAL_SERASTRING, ab, sizeof(ab), NULL) == 5 && strcmp(ab, "A.D.") == 0);
        val = 0;
        CHECK(GetCalendarInfoEx(L"en-US", CAL_GREGORIAN, NULL, CAL_ITWODIGITYEARMAX | CAL_RETURN_NUMBER, NULL, 0, &val) == 2 && val == 2049);
    }
    SetLastError(0);
    CHECK(GetCalendarInfoEx(bad_w, CAL_GREGORIAN, NULL, CAL_SCALNAME, wb, 128, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetCalendarInfoEx(L"en-US", CAL_GREGORIAN, NULL, CAL_SCALNAME, (LPWSTR)ro_page, 128, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);

    /* GetNumberFormatEx & GetCurrencyFormatEx with explicit fmt */
    NUMBERFMTW nfmt = { 2, 1, 3, (LPWSTR)L".", (LPWSTR)L",", 1 };
    CHECK(GetNumberFormatEx(L"en-US", 0, L"-1234567.89", &nfmt, wb, 128) > 1 && wcscmp(wb, L"-1,234,567.89") == 0);
    CURRENCYFMTW cfmt = { 2, 1, 3, (LPWSTR)L".", (LPWSTR)L",", 1, 0, (LPWSTR)L"$" };
    CHECK(GetCurrencyFormatEx(L"en-US", 0, L"1234.5", &cfmt, wb, 128) > 1 && wcscmp(wb, L"$1,234.50") == 0);
    CHECK(GetCurrencyFormatEx(L"en-US", 0, L"-1234.5", &cfmt, wb, 128) > 1 && wcscmp(wb, L"-$1,234.50") == 0);
    SetLastError(0);
    CHECK(GetNumberFormatEx(L"en-US", 0, L"123", (const NUMBERFMTW *)bad_w, wb, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(GetCurrencyFormatEx(L"en-US", 0, L"123", (const CURRENCYFMTW *)bad_w, wb, 128) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
}

int main(void)
{
    char *pages = (char *)VirtualAlloc(NULL, 12288, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL);
    if (!pages) return 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp));
    CHECK(VirtualProtect(pages + 8192, 4096, PAGE_READONLY, &oldp));

    const WCHAR *bad_w = (const WCHAR *)(pages + 4096);
    const char *bad_a = (const char *)(pages + 4096);
    void *ro_page = (void *)(pages + 8192);

    /* Straddle "en-" right before PAGE_NOACCESS */
    WCHAR *straddle_w = (WCHAR *)(pages + 4096 - 6);
    straddle_w[0] = L'e'; straddle_w[1] = L'n'; straddle_w[2] = L'-';

    test_h46_nls_01_queries(bad_w, straddle_w, ro_page);
    test_h46_nls_02_find_nls(bad_w, ro_page);
    test_h46_nls_03_lcmap(ro_page);
    test_h46_nls_04_compare(bad_w);
    test_h46_nls_05_stringtype_and_ischar(bad_a, bad_w, ro_page);
    test_h46_nls_06_formats_and_calendar(bad_w, ro_page);

    VirtualFree(pages, 0, MEM_RELEASE);
    if (g_fail) {
        printf("TEST_H46_P1_NLS_FASTPATH_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P1_NLS_FASTPATH_1440 OK\n");
    return 0;
}
