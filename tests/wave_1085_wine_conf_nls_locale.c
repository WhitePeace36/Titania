/* wave_1085_wine_conf_nls_locale: Wine conformance burn-down (kernel32:locale), Windows 11 26100 behaviour:
 *   - EnumSystemLocalesA/W flags: 0 = default sorts, LOCALE_ALTERNATE_SORTS alone = only alternates, combinations both;
 *     EnumSystemLocalesEx(LOCALE_ALTERNATE_SORTS) lists "de-DE_phoneb"-style names with flag 4
 *   - LocaleNameToLCID / ConvertDefaultLocale of neutrals ar, sr, zh-Hant; LOCALE_CUSTOM_UNSPECIFIED (0x1000)
 *   - A functions convert with the locale's ANSI code page (CompareStringA pl-PL, GetLocaleInfoA ru-RU)
 *   - GetLocaleInfoA rejects LOCALE_SSHORTTIME and LOCALE_RETURN_GENITIVE_NAMES; EnumTimeFormatsA flags
 *   - IsValidLocaleName("!x-sys-default-locale"), invariant IDEFAULTLANGUAGE/SPOSITIVESIGN, IDEFAULTEBCDICCODEPAGE "037"
 *   - LCMapString NORM_IGNORESYMBOLS drops controls; HALFWIDTH/FULLWIDTH leave arrows and shapes alone
 *   - IdnToAscii with a length counting the terminator; IdnToUnicode 64-character label; IdnToNameprepUnicode labels */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static int n_default, n_alt, n_phoneb;
static BOOL CALLBACK enum_w(LPWSTR s)
{
    DWORD id = wcstoul(s, NULL, 16);
    if (id >> 16) n_alt++; else n_default++;
    if (id == 0x10407) n_phoneb++;
    return TRUE;
}
static BOOL CALLBACK enum_a(LPSTR s)
{
    DWORD id = strtoul(s, NULL, 16);
    if (id >> 16) n_alt++; else n_default++;
    if (id == 0x10407 && strlen(s) == 8) n_phoneb++;
    return TRUE;
}
static int n_ex_alt, n_ex_bad;
static BOOL CALLBACK enum_ex(LPWSTR name, DWORD flags, LPARAM lp)
{
    (void)lp;
    if (flags != LOCALE_ALTERNATE_SORTS || !wcschr(name, L'_')) n_ex_bad++;
    else n_ex_alt++;
    return TRUE;
}
static int stop_calls;
static BOOL CALLBACK enum_stop(LPWSTR s) { (void)s; stop_calls++; return FALSE; }

static void reset(void) { n_default = n_alt = n_phoneb = 0; }

static void test_enum_system_locales(void)
{
    reset();
    ok(EnumSystemLocalesW(enum_w, 0) && n_default > 0 && !n_alt, "flags 0: %d default %d alt", n_default, n_alt);
    reset();
    ok(EnumSystemLocalesW(enum_w, LCID_INSTALLED) && n_default > 0 && !n_alt, "LCID_INSTALLED: %d %d", n_default, n_alt);
    reset();
    ok(EnumSystemLocalesW(enum_w, LOCALE_ALTERNATE_SORTS) && !n_default && n_alt > 0 && n_phoneb == 1,
       "ALTERNATE_SORTS: %d default %d alt %d phoneb", n_default, n_alt, n_phoneb);
    reset();
    ok(EnumSystemLocalesW(enum_w, LOCALE_ALTERNATE_SORTS | LCID_INSTALLED) && n_default > 0 && n_alt > 0, "5: %d %d", n_default, n_alt);
    reset();
    ok(EnumSystemLocalesA(enum_a, LOCALE_ALTERNATE_SORTS | LCID_SUPPORTED) && n_default > 0 && n_alt > 0 && n_phoneb == 1,
       "A 6: %d %d %d", n_default, n_alt, n_phoneb);
    SetLastError(0xdeadbeef);
    ok(!EnumSystemLocalesW(enum_w, 8) && GetLastError() == ERROR_INVALID_FLAGS, "flags 8: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    ok(!EnumSystemLocalesW(enum_w, LCID_INSTALLED | LCID_SUPPORTED) && GetLastError() == ERROR_INVALID_FLAGS, "flags 3: %lu", GetLastError());
    SetLastError(0xdeadbeef);
    ok(!EnumSystemLocalesW(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL proc: %lu", GetLastError());
    stop_calls = 0;
    ok(EnumSystemLocalesW(enum_stop, LOCALE_ALTERNATE_SORTS | LCID_INSTALLED) && stop_calls == 1, "stop: %d calls", stop_calls);
    ok(EnumSystemLocalesEx(enum_ex, LOCALE_ALTERNATE_SORTS, 0, NULL) && n_ex_alt > 0 && !n_ex_bad, "Ex alternates: %d ok %d bad", n_ex_alt, n_ex_bad);
}

static void test_neutral_names(void)
{
    WCHAR name[LOCALE_NAME_MAX_LENGTH];
    ok(LocaleNameToLCID(L"ar", 0) == 0x0401, "ar -> %#lx", LocaleNameToLCID(L"ar", 0));
    ok(LocaleNameToLCID(L"sr", 0) == 0x241a, "sr -> %#lx", LocaleNameToLCID(L"sr", 0));
    ok(LocaleNameToLCID(L"zh-Hant", 0) == 0x0c04, "zh-Hant -> %#lx", LocaleNameToLCID(L"zh-Hant", 0));
    ok(LCIDToLocaleName(0x7c04, name, LOCALE_NAME_MAX_LENGTH, 0) && !wcscmp(name, L"zh-HK"), "0x7c04 name");
    ok(ConvertDefaultLocale(0x7c04) == 0x0c04, "convert zh-Hant %#lx", ConvertDefaultLocale(0x7c04));
    ok(ConvertDefaultLocale(0x7c1a) == 0x241a, "convert sr %#lx", ConvertDefaultLocale(0x7c1a));
    ok(ConvertDefaultLocale(LOCALE_CUSTOM_UNSPECIFIED) == GetUserDefaultLCID(), "convert 0x1000 %#lx", ConvertDefaultLocale(0x1000));
    char a[80];
    ok(GetLocaleInfoA(LOCALE_CUSTOM_UNSPECIFIED, LOCALE_SLANGUAGE, a, sizeof a) > 1, "GetLocaleInfoA(0x1000) %lu", GetLastError());
    ok(!IsValidLocaleName(L"!x-sys-default-locale"), "!x-sys-default-locale valid");
}

static void test_ansi_code_pages(void)
{
    /* pl-PL's ANSI code page is 1252's sibling 1250, where 0xB9 is a with ogonek: a < a-ogonek < b */
    ok(CompareStringA(0x415, 0, "a", 1, "\xb9", 1) == CSTR_LESS_THAN, "pl a vs \\xb9");
    ok(CompareStringA(0x415, 0, "\xb9", 1, "b", 1) == CSTR_LESS_THAN, "pl \\xb9 vs b");
    WCHAR w[80];
    char a[160], want[160];
    ok(GetLocaleInfoW(0x419, LOCALE_SNATIVELANGNAME, w, 80) > 1, "ru W");
    ok(WideCharToMultiByte(1251, 0, w, -1, want, sizeof want, NULL, NULL) > 1, "cp1251");
    ok(GetLocaleInfoA(0x419, LOCALE_SNATIVELANGNAME, a, sizeof a) && !strcmp(a, want), "ru A not in cp1251");
    ok(GetLocaleInfoA(0x419, LOCALE_SNATIVELANGNAME | LOCALE_USE_CP_ACP, a, sizeof a), "ru A USE_CP_ACP");

    memset(a, 'x', sizeof a);
    SetLastError(0xdeadbeef);
    ok(!GetLocaleInfoA(0x419, LOCALE_SMONTHNAME1 | LOCALE_RETURN_GENITIVE_NAMES, a, sizeof a) &&
       GetLastError() == ERROR_INVALID_FLAGS && a[0] == 'x', "A genitive %lu", GetLastError());
    SetLastError(0xdeadbeef);
    ok(!GetLocaleInfoA(0x409, LOCALE_SSHORTTIME, a, sizeof a) && GetLastError() == ERROR_INVALID_FLAGS, "A SSHORTTIME %lu", GetLastError());
    ok(GetLocaleInfoW(0x409, LOCALE_SSHORTTIME, w, 80) > 1, "W SSHORTTIME");
    SetLastError(0xdeadbeef);
    ok(!EnumTimeFormatsA(NULL, 0x409, TIME_NOSECONDS) && GetLastError() == ERROR_INVALID_FLAGS, "EnumTimeFormatsA flags %lu", GetLastError());
}

static void test_values(void)
{
    char a[16];
    DWORD v = 0;
    ok(GetLocaleInfoA(LOCALE_INVARIANT, LOCALE_IDEFAULTLANGUAGE, a, sizeof a) && !strcmp(a, "0409"), "inv IDEFAULTLANGUAGE '%s'", a);
    ok(GetLocaleInfoA(LOCALE_INVARIANT, LOCALE_SPOSITIVESIGN, a, sizeof a) && !strcmp(a, "+"), "inv SPOSITIVESIGN '%s'", a);
    ok(GetLocaleInfoA(LOCALE_INVARIANT, LOCALE_IDEFAULTEBCDICCODEPAGE, a, sizeof a) && !strcmp(a, "037"), "inv EBCDIC '%s'", a);
    ok(GetLocaleInfoA(0x409, LOCALE_IDEFAULTEBCDICCODEPAGE, a, sizeof a) && !strcmp(a, "037"), "en-US EBCDIC '%s'", a);
    ok(GetLocaleInfoW(0x409, LOCALE_IDEFAULTEBCDICCODEPAGE | LOCALE_RETURN_NUMBER, (WCHAR *)&v, 2) == 2 && v == 37, "EBCDIC number %lu", v);
}

static void test_lcmap(void)
{
    static const char sym_a[] = "\tjust! a, test; string 1/*+-.\r\n";
    static const WCHAR sym_w[] = L"\tjust! a, test; string 1/*+-.\r\n";
    char a[64];
    WCHAR w[64];
    int r = LCMapStringA(0x409, NORM_IGNORESYMBOLS, sym_a, -1, a, sizeof a);
    ok(r == 17 && !strcmp(a, "justateststring1"), "A IGNORESYMBOLS %d '%s'", r, a);
    r = LCMapStringW(0x409, NORM_IGNORESYMBOLS, sym_w, -1, w, 64);
    ok(r == 17 && !wcscmp(w, L"justateststring1"), "W IGNORESYMBOLS %d", r);

    static const WCHAR arrows[] = { 0x2190, 0x2191, 0x2192, 0x2193, 0x25a0, 0x25cb, 'A', 0 };
    r = LCMapStringW(0x409, LCMAP_HALFWIDTH, arrows, -1, w, 64);
    ok(r == 8 && !wcscmp(w, arrows), "HALFWIDTH arrows %d %04x", r, w[0]);
    static const WCHAR half[] = { 0xffe9, 0xffea, 0xffeb, 0xffec, 0xffed, 0xffee, 'A', 0 };
    static const WCHAR full[] = { 0xffe9, 0xffea, 0xffeb, 0xffec, 0xffed, 0xffee, 0xff21, 0 };
    r = LCMapStringW(0x409, LCMAP_FULLWIDTH, half, -1, w, 64);
    ok(r == 8 && !wcscmp(w, full), "FULLWIDTH %d %04x %04x", r, w[0], w[6]);
}

static void test_idn(void)
{
    WCHAR out[128], ref[128];
    int r = IdnToAscii(0, L"te\x0105st.te\x017cst", -1, ref, 128);
    ok(r == 26 && !wcscmp(ref, L"xn--test-cta.xn--test-cbb"), "IdnToAscii -1: %d", r);
    r = IdnToAscii(0, L"te\x0105st.te\x017cst", 12, out, 128);
    ok(r == 26 && !memcmp(out, ref, 26 * sizeof(WCHAR)), "IdnToAscii terminator counted: %d", r);
    r = IdnToAscii(0, L"Test", 5, out, 128);
    ok(r == 5 && !wcscmp(out, L"Test"), "IdnToAscii ASCII with terminator: %d", r);
    static const WCHAR dot[] = { 0x0105, '.', 0 };
    r = IdnToAscii(0, dot, 3, out, 128);
    ok(r == 9 && !wcscmp(out, L"xn--2da."), "IdnToAscii trailing dot: %d", r);

    WCHAR a64[66];
    for (int i = 0; i < 64; i++) a64[i] = 'a';
    a64[64] = 0;
    SetLastError(0xdeadbeef);
    ok(!IdnToUnicode(0, a64, 64, out, 128) && GetLastError() == ERROR_INVALID_NAME, "IdnToUnicode 64: %lu", GetLastError());
    ok(IdnToUnicode(0, a64, 63, out, 128) == 63, "IdnToUnicode 63");

    ok(IdnToNameprepUnicode(0, L"test", 5, out, 128) == 5 && !wcscmp(out, L"test"), "nameprep test");
    ok(IdnToNameprepUnicode(0, L"a.", 3, out, 128) == 3, "nameprep a.");
    ok(IdnToNameprepUnicode(IDN_USE_STD3_ASCII_RULES, L"a-a", 3, out, 128) == 3, "nameprep STD3 a-a");
    ok(IdnToNameprepUnicode(0, L" -/[]", 6, out, 128) == 6, "nameprep no STD3");
    ok(IdnToNameprepUnicode(0, a64, 63, out, 128) == 63, "nameprep 63");
    ok(IdnToNameprepUnicode(IDN_USE_STD3_ASCII_RULES, L"m\x00fcnchen.de", 11, out, 128) == 11, "nameprep STD3 non-ASCII");
    WCHAR ideo[82];   /* two 40-unit labels joined by U+3002 */
    for (int i = 0; i < 81; i++) ideo[i] = i == 40 ? 0x3002 : 'a';
    ideo[81] = 0;
    ok(IdnToNameprepUnicode(0, ideo, 81, out, 128) == 81, "nameprep U+3002 labels");
    SetLastError(0xdeadbeef);
    r = IdnToNameprepUnicode(0x10, L"test", 5, out, 128);
    ok(!r && GetLastError() == ERROR_INVALID_FLAGS, "nameprep bad flags: %d %lu", r, GetLastError());
    static const struct { int len; const WCHAR *s; DWORD flags; } bad[] = {
        { 5, L"a..a", 0 }, { 3, L"aa-", IDN_USE_STD3_ASCII_RULES }, { 4, L"t\0e", 0 }, { 1, L"", 0 },
        { 64, NULL, 0 }, { 3, L"a\xe111z", 0 }, { 5, L"X\xff0e.Z", 0 },
        { 4, L"a\x3002\x3002" L"b", 0 },
    };
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
        SetLastError(0xdeadbeef);
        r = IdnToNameprepUnicode(bad[i].flags, bad[i].s ? bad[i].s : a64, bad[i].len, out, 128);
        ok(!r && GetLastError() == ERROR_INVALID_NAME, "nameprep bad %u: %d %lu", i, r, GetLastError());
    }
}

int main(void)
{
    test_enum_system_locales();
    test_neutral_names();
    test_ansi_code_pages();
    test_values();
    test_lcmap();
    test_idn();
    printf("%d checks, %d failures\n", checks, failures);
    if (!failures) printf("WAVE_1085 OK\n");
    return failures != 0;
}
