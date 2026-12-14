/*
 * wave_952.c - Win11 10.0.26100 Sweep Pack 14 NLS/Unicode/Codepage/Collation/Formatting parity tests
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#ifndef WC_ERR_INVALID_CHARS
#define WC_ERR_INVALID_CHARS        0x00000080u
#endif
#ifndef SORT_DIGITSASNUMBERS
#define SORT_DIGITSASNUMBERS        0x00000008u
#endif
#ifndef FIND_STARTSWITH
#define FIND_STARTSWITH             0x00100000u
#endif
#ifndef FIND_ENDSWITH
#define FIND_ENDSWITH               0x00200000u
#endif
#ifndef FIND_FROMSTART
#define FIND_FROMSTART              0x00400000u
#endif
#ifndef FIND_FROMEND
#define FIND_FROMEND                0x00800000u
#endif
#ifndef MAP_EXPAND_LIGATURES
#define MAP_EXPAND_LIGATURES        0x00002000u
#endif
#ifndef LOCALE_NOUSEROVERRIDE
#define LOCALE_NOUSEROVERRIDE       0x80000000u
#endif

static int g_fails = 0;

#define CHK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define GLE_SENT 0x55AA1234u

static int buf_mutated(const void *p, size_t n, unsigned char fill)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) if (b[i] != fill) return 1;
    return 0;
}

typedef int (WINAPI *fn_CompareStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, void *, void *, LPARAM);
typedef int (WINAPI *fn_FindNLSStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, LPINT, void *, void *, LPARAM);
typedef int (WINAPI *fn_LCMapStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, void *, void *, LPARAM);
typedef int (WINAPI *fn_NormalizeString)(int, LPCWSTR, int, LPWSTR, int);
typedef BOOL (WINAPI *fn_IsNormalizedString)(int, LPCWSTR, int);
typedef LONG (WINAPI *fn_RtlIsNormalizedString)(ULONG, LPCWSTR, int, BOOLEAN *);
typedef int (WINAPI *fn_GetDateFormatEx)(LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int, LPCWSTR);
typedef int (WINAPI *fn_GetTimeFormatEx)(LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);
typedef int (WINAPI *fn_GetNumberFormatEx)(LPCWSTR, DWORD, LPCWSTR, const NUMBERFMTW *, LPWSTR, int);
typedef int (WINAPI *fn_GetCurrencyFormatEx)(LPCWSTR, DWORD, LPCWSTR, const CURRENCYFMTW *, LPWSTR, int);
typedef LCID (WINAPI *fn_LocaleNameToLCID)(LPCWSTR, DWORD);
typedef int (WINAPI *fn_LCIDToLocaleName)(LCID, LPWSTR, int, DWORD);

int main(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE normdll = LoadLibraryW(L"normaliz.dll");
    fn_CompareStringEx pCompareStringEx = (fn_CompareStringEx)GetProcAddress(k32, "CompareStringEx");
    fn_FindNLSStringEx pFindNLSStringEx = (fn_FindNLSStringEx)GetProcAddress(k32, "FindNLSStringEx");
    fn_LCMapStringEx pLCMapStringEx = (fn_LCMapStringEx)GetProcAddress(k32, "LCMapStringEx");
    fn_NormalizeString pNormalizeString = (fn_NormalizeString)GetProcAddress(normdll ? normdll : k32, "NormalizeString");
    fn_IsNormalizedString pIsNormalizedString = (fn_IsNormalizedString)GetProcAddress(normdll ? normdll : k32, "IsNormalizedString");
    fn_RtlIsNormalizedString pRtlIsNormalizedString = (fn_RtlIsNormalizedString)GetProcAddress(ntdll, "RtlIsNormalizedString");
    fn_GetDateFormatEx pGetDateFormatEx = (fn_GetDateFormatEx)GetProcAddress(k32, "GetDateFormatEx");
    fn_GetTimeFormatEx pGetTimeFormatEx = (fn_GetTimeFormatEx)GetProcAddress(k32, "GetTimeFormatEx");
    fn_GetNumberFormatEx pGetNumberFormatEx = (fn_GetNumberFormatEx)GetProcAddress(k32, "GetNumberFormatEx");
    fn_GetCurrencyFormatEx pGetCurrencyFormatEx = (fn_GetCurrencyFormatEx)GetProcAddress(k32, "GetCurrencyFormatEx");
    fn_LocaleNameToLCID pLocaleNameToLCID = (fn_LocaleNameToLCID)GetProcAddress(k32, "LocaleNameToLCID");
    fn_LCIDToLocaleName pLCIDToLocaleName = (fn_LCIDToLocaleName)GetProcAddress(k32, "LCIDToLocaleName");

    CHK(pCompareStringEx && pFindNLSStringEx && pLCMapStringEx && pNormalizeString && pIsNormalizedString, "core NLS exports");
    CHK(pGetDateFormatEx && pGetTimeFormatEx && pGetNumberFormatEx && pGetCurrencyFormatEx && pLocaleNameToLCID && pLCIDToLocaleName, "fmt/locale exports");

    /* 1. MultiByteToWideChar / WideCharToMultiByte aliasing, flags, DBCS partial write */
    {
        WCHAR alias[16];
        memcpy(alias, "Hello", 6);
        SetLastError(GLE_SENT);
        CHK(MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)alias, 5, alias, 8) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "mb2wc alias utf8 cap8");
        SetLastError(GLE_SENT);
        CHK(MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)alias, 5, alias, 0) == 5 && GetLastError() == GLE_SENT, "mb2wc alias utf8 cap0");
        SetLastError(GLE_SENT);
        CHK(MultiByteToWideChar(1252, 0, (LPCSTR)alias, 5, alias, 8) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "mb2wc alias cp1252 cap8");

        WCHAR walias[16] = L"Hello";
        SetLastError(GLE_SENT);
        CHK(WideCharToMultiByte(CP_UTF8, 0, walias, 5, (LPSTR)walias, 16, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "wc2mb alias utf8 cap16");
        SetLastError(GLE_SENT);
        CHK(WideCharToMultiByte(CP_UTF8, 0, walias, 5, (LPSTR)walias, 0, NULL, NULL) == 5 && GetLastError() == GLE_SENT, "wc2mb alias utf8 cap0");
        SetLastError(GLE_SENT);
        CHK(WideCharToMultiByte(1252, 0, walias, 5, (LPSTR)walias, 16, NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "wc2mb alias cp1252 cap16");

        char out8[32];
        memset(out8, 0xA5, sizeof(out8));
        SetLastError(GLE_SENT);
        CHK(WideCharToMultiByte(1252, WC_ERR_INVALID_CHARS, L"Hello", 5, out8, 32, NULL, NULL) == 0 &&
            GetLastError() == ERROR_INVALID_FLAGS && !buf_mutated(out8, sizeof(out8), 0xA5), "wc2mb cp1252 WC_ERR_INVALID_CHARS");

        /* DBCS bad 2-byte sequence mutates dst before failing; trailing lead byte does not mutate */
        WCHAR wdst[16];
        static const unsigned char sjis_bad1[] = { 0x82, 0x01 };
        static const unsigned char sjis_bad2[] = { 0x81, 0x7F };
        static const unsigned char gbk_bad[]   = { 0x81, 0x30 };
        static const unsigned char sjis_tr[]   = { 0x82 };
        memset(wdst, 0xA5, sizeof(wdst));
        CHK(MultiByteToWideChar(932, MB_ERR_INVALID_CHARS, (LPCSTR)sjis_bad1, 2, wdst, 16) == 0 &&
            GetLastError() == ERROR_NO_UNICODE_TRANSLATION && buf_mutated(wdst, sizeof(wdst), 0xA5), "cp932 badtrail mut=1");
        memset(wdst, 0xA5, sizeof(wdst));
        CHK(MultiByteToWideChar(932, MB_ERR_INVALID_CHARS, (LPCSTR)sjis_bad2, 2, wdst, 16) == 0 &&
            GetLastError() == ERROR_NO_UNICODE_TRANSLATION && buf_mutated(wdst, sizeof(wdst), 0xA5), "cp932 bad7f mut=1");
        memset(wdst, 0xA5, sizeof(wdst));
        CHK(MultiByteToWideChar(936, MB_ERR_INVALID_CHARS, (LPCSTR)gbk_bad, 2, wdst, 16) == 0 &&
            GetLastError() == ERROR_NO_UNICODE_TRANSLATION && buf_mutated(wdst, sizeof(wdst), 0xA5), "cp936 badtrail mut=1");
        memset(wdst, 0xA5, sizeof(wdst));
        CHK(MultiByteToWideChar(932, MB_ERR_INVALID_CHARS, (LPCSTR)sjis_tr, 1, wdst, 16) == 0 &&
            GetLastError() == ERROR_NO_UNICODE_TRANSLATION && !buf_mutated(wdst, sizeof(wdst), 0xA5), "cp932 trail mut=0");
    }

    /* 2. CompareStringEx: sharp-s, digits leading zeros, ja kana/width, lpReserved/lParam */
    {
        static const WCHAR w_sz[]   = { 0x00DF, 0 };
        static const WCHAR w_hira[] = { 0x3042, 0 };
        static const WCHAR w_kata[] = { 0x30A2, 0 };
        static const WCHAR w_fwA[]  = { 0xFF21, 0 };

        CHK(pCompareStringEx(L"de-DE", 0, w_sz, -1, L"ss", -1, NULL, NULL, 0) == CSTR_EQUAL, "de sz==ss");
        CHK(pCompareStringEx(L"de-DE", NORM_IGNORECASE, w_sz, -1, L"SS", -1, NULL, NULL, 0) == CSTR_EQUAL, "de sz==SS ic");
        CHK(pCompareStringEx(L"en-US", 0, w_sz, -1, L"ss", -1, NULL, NULL, 0) == CSTR_EQUAL, "en sz==ss");
        CHK(pCompareStringEx(L"", 0, w_sz, -1, L"ss", -1, NULL, NULL, 0) == CSTR_EQUAL, "inv sz==ss");
        CHK(pCompareStringEx(L"en-US", SORT_DIGITSASNUMBERS, L"file02", -1, L"file2", -1, NULL, NULL, 0) == CSTR_LESS_THAN, "dig02 < dig2");
        CHK(pCompareStringEx(L"ja-JP", 0, w_hira, -1, w_kata, -1, NULL, NULL, 0) == CSTR_GREATER_THAN, "ja hira > kata");
        CHK(pCompareStringEx(L"ja-JP", NORM_IGNOREKANATYPE, w_hira, -1, w_kata, -1, NULL, NULL, 0) == CSTR_EQUAL, "ja hira == kata ign");
        CHK(pCompareStringEx(L"ja-JP", 0, L"A", -1, w_fwA, -1, NULL, NULL, 0) == CSTR_LESS_THAN, "ja A < fwA");
        CHK(pCompareStringEx(L"ja-JP", NORM_IGNOREWIDTH, L"A", -1, w_fwA, -1, NULL, NULL, 0) == CSTR_EQUAL, "ja A == fwA ign");
        SetLastError(GLE_SENT);
        CHK(pCompareStringEx(L"en-US", 0, L"a", -1, L"a", -1, NULL, (void *)(uintptr_t)1, 0) == CSTR_EQUAL && GetLastError() == GLE_SENT, "cmpex nonnull_res");
        SetLastError(GLE_SENT);
        CHK(pCompareStringEx(L"en-US", 0, L"a", -1, L"a", -1, NULL, NULL, 1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "cmpex nonzero_sh");
    }

    /* 3. FindNLSStringEx: GLE preservation on hit, sharp-s, empty val, non-NULL reserved */
    {
        static const WCHAR w_sz[]     = { 0x00DF, 0 };
        static const WCHAR w_str_sz[] = { 'S','t','r','a', 0x00DF, 'e', 0 };
        int found = -999;

        SetLastError(GLE_SENT);
        CHK(pFindNLSStringEx(L"en-US", FIND_FROMSTART, L"Hello World Hello", -1, L"Hello", -1, &found, NULL, NULL, 0) == 0 &&
            found == 5 && GetLastError() == GLE_SENT, "findnls hit preserves GLE");
        SetLastError(GLE_SENT);
        CHK(pFindNLSStringEx(L"en-US", FIND_FROMSTART, L"Hello World", -1, L"xyz", -1, &found, NULL, NULL, 0) == -1 &&
            GetLastError() == ERROR_SUCCESS, "findnls miss sets GLE=0");
        found = -999;
        SetLastError(GLE_SENT);
        CHK(pFindNLSStringEx(L"de-DE", FIND_FROMSTART, L"Strasse", -1, w_sz, -1, &found, NULL, NULL, 0) == 4 &&
            found == 2 && GetLastError() == GLE_SENT, "findnls sz in ss");
        found = -999;
        SetLastError(GLE_SENT);
        CHK(pFindNLSStringEx(L"de-DE", FIND_FROMSTART, w_str_sz, -1, L"ss", -1, &found, NULL, NULL, 0) == 4 &&
            found == 1 && GetLastError() == GLE_SENT, "findnls ss in sz");
        found = -999;
        SetLastError(GLE_SENT);
        CHK(pFindNLSStringEx(L"en-US", FIND_FROMSTART, L"abc", -1, L"", -1, &found, NULL, NULL, 0) == 0 &&
            found == 0 && GetLastError() == GLE_SENT, "findnls empty val");
        found = -999;
        SetLastError(GLE_SENT);
        CHK(pFindNLSStringEx(L"en-US", FIND_FROMSTART, L"", -1, L"", -1, &found, NULL, NULL, 0) == 0 &&
            found == 0 && GetLastError() == GLE_SENT, "findnls empty both");
        found = -999;
        SetLastError(GLE_SENT);
        CHK(pFindNLSStringEx(L"en-US", FIND_FROMSTART, L"abc", -1, L"a", -1, &found, NULL, (void *)(uintptr_t)1, 0) == 0 &&
            found == 1 && GetLastError() == GLE_SENT, "findnls nonnull_res");
    }

    /* 4. LCMapStringEx: nonzero sortHandle, alias sortkey error, SORTKEY|BYTEREV */
    {
        WCHAR dst[32];
        SetLastError(GLE_SENT);
        CHK(pLCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"Hi", 2, dst, 32, NULL, NULL, 1) == 0 &&
            GetLastError() == ERROR_INVALID_PARAMETER, "lcmap nonzero_sh");
        WCHAR buf[32] = L"hi";
        SetLastError(GLE_SENT);
        CHK(pLCMapStringEx(L"en-US", LCMAP_SORTKEY, buf, 2, buf, 32, NULL, NULL, 0) == 0 &&
            GetLastError() == ERROR_INVALID_PARAMETER, "lcmap alias_sortkey");
        BYTE sk1[64], sk2[64];
        memset(sk1, 0xA5, sizeof(sk1));
        memset(sk2, 0xA5, sizeof(sk2));
        int n1 = pLCMapStringEx(L"en-US", LCMAP_SORTKEY, L"abc", 3, (LPWSTR)sk1, 64, NULL, NULL, 0);
        int n2 = pLCMapStringEx(L"en-US", LCMAP_SORTKEY | LCMAP_BYTEREV, L"abc", 3, (LPWSTR)sk2, 64, NULL, NULL, 0);
        CHK(n1 > 0 && n2 == n1 && sk2[0] == sk1[1] && sk2[1] == sk1[0], "lcmap sortkey_brev");
    }

    /* 5. FoldStringW: MAP_FOLDCZONE (NFKC), cchSrc=-2, partial write on small dst */
    {
        static const WCHAR f_czone[] = { 0xFF21, 0xFF11, 0x2126, 0x00B2, 0 };
        static const WCHAR f_digits[] = { 0x0660, 0x0661, 0x0669, 0x0966, 0xFF15, 0 };
        static const WCHAR f_ligs[] = { 0x00C6, 0x00E6, 0x00DF, 0x0152, 0x0153, 0xFB01, 0 };
        WCHAR dst[32];

        CHK(FoldStringW(MAP_FOLDCZONE, f_czone, 4, dst, 32) == 4 &&
            dst[0] == 0x0041 && dst[1] == 0x0031 && dst[2] == 0x03A9 && dst[3] == 0x0032, "fold czone");
        CHK(FoldStringW(MAP_FOLDDIGITS, f_digits, -2, dst, 32) == 6 && !wcscmp(dst, L"01905"), "fold cchm2");
        memset(dst, 0xA5, sizeof(dst));
        CHK(FoldStringW(MAP_EXPAND_LIGATURES, f_ligs, 6, dst, 3) == 0 &&
            GetLastError() == ERROR_INSUFFICIENT_BUFFER && buf_mutated(dst, sizeof(dst), 0xA5), "fold small_dst mut=1");
    }

    /* 6. GetStringTypeW: CT_CTYPE2/3, cchSrc=-2, aliasing */
    {
        WORD out = 0;
        WCHAR c;
        c = 0x0301; CHK(GetStringTypeW(CT_CTYPE2, &c, 1, &out) && out == 0x000B, "ct2 comb_ac");
        c = '!';    CHK(GetStringTypeW(CT_CTYPE3, &c, 1, &out) && out == 0x0048, "ct3 punct_ex");
        c = ' ';    CHK(GetStringTypeW(CT_CTYPE3, &c, 1, &out) && out == 0x0048, "ct3 space");
        c = 0x00E9; CHK(GetStringTypeW(CT_CTYPE3, &c, 1, &out) && out == 0x8003, "ct3 e_acute");
        c = 0x4E2D; CHK(GetStringTypeW(CT_CTYPE3, &c, 1, &out) && out == 0x8100, "ct3 kanji");
        WCHAR s[4] = { 'A', '1', 0, 0 };
        WORD o[4] = { 0, 0, 0, 0 };
        CHK(GetStringTypeW(CT_CTYPE1, s, -2, o) && o[0] == 0x0381 && o[1] == 0x0284, "strtype cchm2");
        SetLastError(GLE_SENT);
        CHK(!GetStringTypeW(CT_CTYPE1, s, 1, (LPWORD)s) && GetLastError() == ERROR_INVALID_PARAMETER, "strtype alias");
    }

    /* 7. NormalizeString / IsNormalizedString */
    {
        static const WCHAR lone_hi[] = { 0xD800, 0 };
        static const WCHAR hangul[]  = { 0xAC00, 0 };
        static const WCHAR eac[]     = { 0x00E9, 0 };
        static const WCHAR ecomb[]   = { 'e', 0x0301, 0 };
        WCHAR dst[32];

        SetLastError(GLE_SENT);
        CHK(pIsNormalizedString(1, L"Hello", 5) == TRUE && GetLastError() == GLE_SENT, "isnorm ascii GLE");
        SetLastError(GLE_SENT);
        CHK(pIsNormalizedString(1, ecomb, 2) == FALSE && GetLastError() == GLE_SENT, "isnorm false GLE");
        SetLastError(GLE_SENT);
        CHK(pIsNormalizedString(1, L"", -1) == TRUE && GetLastError() == GLE_SENT, "isnorm empty GLE");
        SetLastError(GLE_SENT);
        CHK(pIsNormalizedString(1, lone_hi, 1) == FALSE && GetLastError() == ERROR_NO_UNICODE_TRANSLATION, "isnorm lone_hi");
        if (pRtlIsNormalizedString) {
            BOOLEAN res = TRUE;
            CHK(pRtlIsNormalizedString(1, lone_hi, 1, &res) == (LONG)0xC0000512, "rtlisnorm lone_hi");
        }

        SetLastError(GLE_SENT);
        CHK(pNormalizeString(1, lone_hi, 1, dst, 32) == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION, "norm lone_hi=0");
        SetLastError(GLE_SENT);
        CHK(pNormalizeString(1, L"AB\xD800Z", -1, dst, 32) == -3 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION, "norm lone_hi mid=-3");
        SetLastError(GLE_SENT);
        CHK(pNormalizeString(1, L"Hello", 5, NULL, 8) == 15 && GetLastError() == ERROR_SUCCESS, "norm null_dst_8");
        memset(dst, 0xA5, sizeof(dst));
        CHK(pNormalizeString(2, hangul, 1, dst, 1) == -4 && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
            buf_mutated(dst, sizeof(dst), 0xA5), "norm small_hang_D");
        memset(dst, 0xA5, sizeof(dst));
        CHK(pNormalizeString(2, eac, -1, dst, 2) == -5 && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
            buf_mutated(dst, sizeof(dst), 0xA5), "norm small_eac_Dm1");
    }

    /* 8. Date, Time, Number, Currency formatting & LocaleNameToLCID / LCIDToLocaleName */
    {
        const SYSTEMTIME st_ok   = { 2025, 7, 5, 4, 15, 9, 5, 123 };
        const SYSTEMTIME st_f29  = { 2025, 2, 0, 29, 15, 9, 5, 0 };
        const SYSTEMTIME st_f29l = { 2024, 2, 0, 29, 15, 9, 5, 0 };
        const SYSTEMTIME st_sc60 = { 2025, 7, 5, 4, 15, 9, 60, 0 };
        WCHAR buf[128];

        CHK(pGetDateFormatEx(L"en-US", 0, &st_f29, L"yyyy-MM-dd", buf, 128, NULL) == 0 &&
            GetLastError() == ERROR_INVALID_PARAMETER, "datefmt 2025-02-29 invalid");
        CHK(pGetDateFormatEx(L"en-US", 0, &st_f29l, L"yyyy-MM-dd", buf, 128, NULL) == 11 &&
            !wcscmp(buf, L"2024-02-29"), "datefmt 2024-02-29 valid");
        CHK(pGetDateFormatEx(L"en-US", DATE_SHORTDATE | DATE_LONGDATE, &st_ok, NULL, buf, 128, NULL) == 0 &&
            GetLastError() == ERROR_INVALID_FLAGS, "datefmt short|long");
        CHK(pGetDateFormatEx(L"en-US", 0, &st_ok, L"yyyy-MM-dd", buf, 128, L"gregorian") == 0 &&
            GetLastError() == ERROR_INVALID_PARAMETER, "datefmt nonnull_cal");

        CHK(pGetTimeFormatEx(L"en-US", TIME_FORCE24HOURFORMAT | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, buf, 128) == 12 &&
            !wcscmp(buf, L"15:09:05 PM"), "timefmt f24 keeps PM");
        CHK(pGetTimeFormatEx(L"en-US", TIME_FORCE24HOURFORMAT | TIME_NOSECONDS | LOCALE_NOUSEROVERRIDE, &st_ok, NULL, buf, 128) == 9 &&
            !wcscmp(buf, L"15:09 PM"), "timefmt f24_nosec keeps PM");
        CHK(pGetTimeFormatEx(L"en-US", 0, &st_sc60, L"HH:mm:ss", buf, 128) == 9 &&
            !wcscmp(buf, L"15:09:60"), "timefmt leap second 60");

        CHK(pGetNumberFormatEx(L"en-US", 0, L"", NULL, buf, 128) == 5 && !wcscmp(buf, L"0.00"), "numfmt empty");
        CHK(pGetCurrencyFormatEx(L"en-US", 0, L"", NULL, buf, 128) == 6 && !wcscmp(buf, L"$0.00"), "curfmt empty");

        CHK(pLocaleNameToLCID(L"en-US", 1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "name2lcid bad_fl=87");
        CHK(pLCIDToLocaleName(0x0409, buf, 85, 1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "lcid2name bad_fl=87");
        memset(buf, 0xA5, sizeof(buf));
        CHK(pLCIDToLocaleName(0x0409, buf, 2, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
            buf_mutated(buf, sizeof(buf), 0xA5), "lcid2name small mut=1");
    }

    if (g_fails) {
        printf("WAVE_952 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_952 OK\n");
    return 0;
}
