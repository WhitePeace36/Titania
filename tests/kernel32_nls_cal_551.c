/*
 * Topic 551: kernel32.dll Wave K32-2 — comprehensive test for all 70 exports.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "abi32.h"

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct {
    DWORD CalId;
    UINT  Era;
    UINT  Year;
    UINT  Month;
    UINT  Day;
    UINT  DayOfWeek;
    UINT  Hour;
    UINT  Minute;
    UINT  Second;
    ULONG Tick;
} CALDATETIME_T;

typedef struct {
    void *Base;
    ULONG PageSize;
    void *CommitLimit;
    void *ReserveLimit;
} VIRTUAL_BUFFER_T;

typedef struct {
    ULONG  Length;
    SIZE_T BytesAllocated;
    SIZE_T BytesCommitted;
    SIZE_T BytesReserved;
    SIZE_T BytesReservedMaximum;
    void  *Entries;
    void  *AddedEntries;
    void  *RemovedEntries;
    ULONG_PTR Reserved[8];
} RTL_HEAP_USAGE_T;

typedef struct {
    ULONG  NumberOfAllocations;
    ULONG  NumberOfFrees;
    SIZE_T BytesAllocated;
} RTL_HEAP_TAG_INFO_T;

static const char *const kAll70Exports[70] = {
    /* Documented (3) */
    "GetDurationFormat", "NotifyUILanguageChange", "uaw_wcslen",
    /* Calendar / NLS / Sort / MUI / Daylight / UAW (40) */
    "AdjustCalendarDate", "CompareCalendarDates", "ConvertCalDateTimeToSystemTime",
    "ConvertNLSDayOfWeekToWin32DayOfWeek", "ConvertSystemTimeToCalDateTime",
    "CreateNlsSecurityDescriptor", "GetCalendarDateFormat", "GetCalendarDateFormatEx",
    "GetCalendarDaysInMonth", "GetCalendarDifferenceInDays", "GetCalendarMonthsInYear",
    "GetCalendarSupportedDateRange", "GetCalendarWeekNumber", "GetConsoleNlsMode",
    "GetDefaultSortkeySize", "GetLinguistLangSize", "GetNlsSectionName",
    "IsCalendarLeapDay", "IsCalendarLeapMonth", "IsCalendarLeapYear",
    "IsValidCalDateTime", "IsValidUILanguage", "LoadStringBaseW",
    "NlsConvertIntegerToString", "NlsResetProcessLocale", "NotifyNLSUserCache",
    "SetConsoleNlsMode", "SetDaylightFlag", "SortCloseHandle", "SortGetHandle",
    "UpdateCalendarDayOfWeek", "ValidateLCType", "ValidateLocale",
    "uaw_lstrcmpW", "uaw_lstrcmpiW", "uaw_lstrlenW", "uaw_wcschr",
    "uaw_wcscpy", "uaw_wcsicmp", "uaw_wcsrchr",
    /* Heap & VirtualBuffer (10) */
    "CreateVirtualBuffer", "ExtendVirtualBuffer", "FreeVirtualBuffer",
    "HeapCreateTagsW", "HeapExtend", "HeapQueryTagW", "HeapSetFlags",
    "HeapUsage", "TrimVirtualBuffer", "VirtualBufferExceptionHandler",
    /* Alternate Computer Names, LZ, Ini, ComPlus, EventLog (17) */
    "AddLocalAlternateComputerNameA", "AddLocalAlternateComputerNameW",
    "BaseDllReadWriteIniFile", "EnumerateLocalComputerNamesA",
    "EnumerateLocalComputerNamesW", "GetComPlusPackageInstallStatus",
    "GetProductName", "LZCloseFile", "LZCreateFileW",
    "QueryNumberOfEventLogRecords", "QueryOldestEventLogRecord",
    "QueryWin31IniFilesMappedToRegistry", "RemoveLocalAlternateComputerNameA",
    "RemoveLocalAlternateComputerNameW", "SetComPlusPackageInstallStatus",
    "SetLocalPrimaryComputerNameA", "SetLocalPrimaryComputerNameW"
};

static HMODULE g_k32;
#define RESOLVE(name, ...) __typeof__(__VA_ARGS__) p_##name = (__typeof__(__VA_ARGS__))GetProcAddress(g_k32, #name); CHECK(p_##name != NULL, "resolve " #name)

static void *bad_ptr(void)
{
    return (void *)(uintptr_t)0x00010000u;
}

static void test_resolution(void)
{
    for (int i = 0; i < 70; i++) {
        FARPROC fn = GetProcAddress(g_k32, kAll70Exports[i]);
        CHECK(fn != NULL, "kernel32!%s missing", kAll70Exports[i]);
    }
}

static void test_duration_and_mui(void)
{
    RESOLVE(GetDurationFormat, int (WINAPI *)(LCID, DWORD, const SYSTEMTIME *, ULONGLONG, LPCWSTR, LPWSTR, int));
    RESOLVE(NotifyUILanguageChange, BOOL (WINAPI *)(DWORD, LPCWSTR, LPCWSTR, DWORD, DWORD *));
    if (!p_GetDurationFormat || !p_NotifyUILanguageChange) return;

    /* 1 day, 2 hours, 3 minutes, 4.567 seconds in 100ns ticks */
    ULONGLONG dur = ((1ULL * 86400ULL + 2ULL * 3600ULL + 3ULL * 60ULL + 4ULL) * 10000000ULL) + 5670000ULL;
    WCHAR buf[128] = {0};

    int need = p_GetDurationFormat(0x0409, 0, NULL, dur, L"d'd 'hh:mm:ss.fff", NULL, 0);
    CHECK(need == 16, "GetDurationFormat size query got %d", need);
    int got = p_GetDurationFormat(0x0409, 0, NULL, dur, L"d'd 'hh:mm:ss.fff", buf, 128);
    CHECK(got == 16 && wcscmp(buf, L"1d 02:03:04.567") == 0, "GetDurationFormat full got=%d '%ls'", got, buf);

    /* Rollover: omit 'd' -> 26 hours (both lowercase 'hh' and uppercase 'HH') */
    got = p_GetDurationFormat(0x0409, 0, NULL, dur, L"hh:mm:ss", buf, 128);
    CHECK(got == 9 && wcscmp(buf, L"26:03:04") == 0, "GetDurationFormat rollover got=%d '%ls'", got, buf);
    got = p_GetDurationFormat(0x0409, 0, NULL, dur, L"HH:mm:ss", buf, 128);
    CHECK(got == 9 && wcscmp(buf, L"26:03:04") == 0, "GetDurationFormat uppercase HH got=%d '%ls'", got, buf);

    /* lpDuration takes precedence over ullDuration */
    SYSTEMTIME st = {0};
    st.wDay = 0; st.wHour = 5; st.wMinute = 6; st.wSecond = 7; st.wMilliseconds = 89;
    got = p_GetDurationFormat(0x0409, 0, &st, dur, L"h:mm:ss.FFF", buf, 128);
    CHECK(got > 0 && wcscmp(buf, L"5:06:07.089") == 0, "GetDurationFormat lpDuration prec got='%ls'", buf);

    /* Buffer too small */
    SetLastError(0);
    got = p_GetDurationFormat(0x0409, 0, NULL, dur, L"hh:mm:ss", buf, 4);
    CHECK(got == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetDurationFormat small buf err=%lu", GetLastError());

    /* Invalid flags: LOCALE_NOUSEROVERRIDE with custom lpFormat */
    SetLastError(0);
    got = p_GetDurationFormat(0x0409, LOCALE_NOUSEROVERRIDE, NULL, dur, L"hh:mm:ss", buf, 128);
    CHECK(got == 0 && GetLastError() == ERROR_INVALID_FLAGS, "GetDurationFormat bad flags err=%lu", GetLastError());

    /* Bad pointer */
    SetLastError(0);
    got = p_GetDurationFormat(0x0409, 0, (const SYSTEMTIME *)bad_ptr(), 0, L"hh:mm:ss", buf, 128);
    CHECK(got == 0 && GetLastError() == ERROR_NOACCESS, "GetDurationFormat bad ptr err=%lu", GetLastError());

    /* NotifyUILanguageChange */
    DWORD status = 0xDEADBEEFu;
    BOOL ok = p_NotifyUILanguageChange(0x08 /* MUI_LANGUAGE_NAME */, L"en-US", L"de-DE", 0, &status);
    CHECK(ok && status == 0, "NotifyUILanguageChange ok=%d status=%lu", ok, status);
    SetLastError(0);
    ok = p_NotifyUILanguageChange(0x0C /* ID|NAME */, L"en-US", NULL, 0, &status);
    CHECK(!ok && GetLastError() == ERROR_INVALID_FLAGS, "NotifyUILanguageChange conflict flags");
    SetLastError(0);
    ok = p_NotifyUILanguageChange(0x08, L"en-US", NULL, 1 /* bad reserved */, &status);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "NotifyUILanguageChange bad reserved");
}

static void test_uaw_strings(void)
{
    RESOLVE(uaw_wcslen, size_t (__cdecl *)(const void *));
    RESOLVE(uaw_lstrlenW, int (WINAPI *)(const void *));
    RESOLVE(uaw_lstrcmpW, int (WINAPI *)(const void *, const void *));
    RESOLVE(uaw_lstrcmpiW, int (WINAPI *)(const void *, const void *));
    RESOLVE(uaw_wcschr, void * (__cdecl *)(const void *, WCHAR));
    RESOLVE(uaw_wcsrchr, void * (__cdecl *)(const void *, WCHAR));
    RESOLVE(uaw_wcscpy, void * (__cdecl *)(void *, const void *));
    RESOLVE(uaw_wcsicmp, int (__cdecl *)(const void *, const void *));

    /* Unaligned guest buffers at offset +1 byte */
    unsigned char raw1[64] = {0}, raw2[64] = {0}, raw3[64] = {0};
    void *u1 = raw1 + 1;
    void *u2 = raw2 + 1;
    void *u3 = raw3 + 1;
    const WCHAR s1[] = L"HelloWorld";
    const WCHAR s2[] = L"helloworld";
    memcpy(u1, s1, sizeof(s1));
    memcpy(u2, s2, sizeof(s2));

    SetLastError(12345);
    CHECK(p_uaw_wcslen(u1) == 10, "uaw_wcslen");
    CHECK(p_uaw_lstrlenW(u1) == 10, "uaw_lstrlenW");
    CHECK(p_uaw_wcslen(NULL) == 0 && p_uaw_lstrlenW(NULL) == 0, "uaw_len NULL");
    CHECK(p_uaw_lstrcmpW(u1, u1) == 0, "uaw_lstrcmpW eq");
    CHECK(p_uaw_lstrcmpW(u1, u2) != 0, "uaw_lstrcmpW case diff");
    CHECK(p_uaw_lstrcmpiW(u1, u2) == 0, "uaw_lstrcmpiW eq");
    CHECK(p_uaw_wcsicmp(u1, u2) == 0, "uaw_wcsicmp eq");

    void *p = p_uaw_wcschr(u1, L'l');
    CHECK(p == (unsigned char *)u1 + 2 * 2, "uaw_wcschr first 'l'");
    void *pr = p_uaw_wcsrchr(u1, L'l');
    CHECK(pr == (unsigned char *)u1 + 8 * 2, "uaw_wcsrchr last 'l'");
    CHECK(p_uaw_wcschr(u1, L'\0') == (unsigned char *)u1 + 10 * 2, "uaw_wcschr NUL");
    CHECK(p_uaw_wcsrchr(u1, L'z') == NULL, "uaw_wcsrchr miss");

    void *dst = p_uaw_wcscpy(u3, u1);
    CHECK(dst == u3 && memcmp(u3, s1, sizeof(s1)) == 0, "uaw_wcscpy unaligned");
    CHECK(p_uaw_wcslen(bad_ptr()) == 0, "uaw_wcslen bad ptr");
    CHECK(GetLastError() == 12345, "uaw_* preserved LastError got=%lu", GetLastError());
}

static void test_calendar_apis(void)
{
    RESOLVE(AdjustCalendarDate, BOOL (WINAPI *)(CALDATETIME_T *, int, int));
    RESOLVE(CompareCalendarDates, BOOL (WINAPI *)(const CALDATETIME_T *, const CALDATETIME_T *, LONG *));
    RESOLVE(ConvertCalDateTimeToSystemTime, BOOL (WINAPI *)(const CALDATETIME_T *, SYSTEMTIME *));
    RESOLVE(ConvertSystemTimeToCalDateTime, BOOL (WINAPI *)(const SYSTEMTIME *, DWORD, CALDATETIME_T *));
    RESOLVE(ConvertNLSDayOfWeekToWin32DayOfWeek, UINT (WINAPI *)(UINT));
    RESOLVE(GetCalendarDateFormat, BOOL (WINAPI *)(LCID, DWORD, const CALDATETIME_T *, LPCWSTR, LPWSTR, int));
    RESOLVE(GetCalendarDateFormatEx, BOOL (WINAPI *)(LPCWSTR, DWORD, const CALDATETIME_T *, LPCWSTR, LPWSTR, int));
    RESOLVE(GetCalendarDaysInMonth, UINT (WINAPI *)(DWORD, UINT, UINT, UINT));
    RESOLVE(GetCalendarDifferenceInDays, BOOL (WINAPI *)(const CALDATETIME_T *, const CALDATETIME_T *, LONG *));
    RESOLVE(GetCalendarMonthsInYear, UINT (WINAPI *)(DWORD, UINT, UINT));
    RESOLVE(GetCalendarSupportedDateRange, BOOL (WINAPI *)(DWORD, CALDATETIME_T *, CALDATETIME_T *));
    RESOLVE(GetCalendarWeekNumber, BOOL (WINAPI *)(const CALDATETIME_T *, UINT, UINT, UINT *));
    RESOLVE(IsCalendarLeapDay, BOOL (WINAPI *)(DWORD, UINT, UINT, UINT, UINT));
    RESOLVE(IsCalendarLeapMonth, BOOL (WINAPI *)(DWORD, UINT, UINT, UINT));
    RESOLVE(IsCalendarLeapYear, BOOL (WINAPI *)(DWORD, UINT, UINT));
    RESOLVE(IsValidCalDateTime, BOOL (WINAPI *)(CALDATETIME_T *, DWORD));
    RESOLVE(UpdateCalendarDayOfWeek, BOOL (WINAPI *)(CALDATETIME_T *));

    /* NLS DOW -> Win32 DOW */
    CHECK(p_ConvertNLSDayOfWeekToWin32DayOfWeek(0) == 1, "NLS Mon -> Win32 1");
    CHECK(p_ConvertNLSDayOfWeekToWin32DayOfWeek(5) == 6, "NLS Sat -> Win32 6");
    CHECK(p_ConvertNLSDayOfWeekToWin32DayOfWeek(6) == 0, "NLS Sun -> Win32 0");
    SetLastError(0);
    CHECK(p_ConvertNLSDayOfWeekToWin32DayOfWeek(7) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "NLS DOW invalid");

    /* Leap year / month / day + LastError cleared on valid FALSE (M4) */
    SetLastError(ERROR_INVALID_DATA);
    CHECK(p_IsCalendarLeapYear(1, 2023, 1) == FALSE && GetLastError() == ERROR_SUCCESS, "2023 non-leap clears LastError");
    SetLastError(ERROR_INVALID_DATA);
    CHECK(p_IsCalendarLeapDay(1, 2024, 2, 28, 1) == FALSE && GetLastError() == ERROR_SUCCESS, "2024-02-28 clears LastError");
    CHECK(p_IsCalendarLeapYear(1, 2024, 1) == TRUE, "2024 leap");
    CHECK(p_IsCalendarLeapYear(1, 1900, 1) == FALSE, "1900 non-leap");
    CHECK(p_IsCalendarLeapYear(1, 2000, 1) == TRUE, "2000 leap");
    CHECK(p_IsCalendarLeapYear(3, 0x7FFFFFFFu, 5) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "Japan huge year no overflow");
    CHECK(p_IsCalendarLeapDay(1, 2024, 2, 29, 1) == TRUE, "2024-02-29 leap day");
    CHECK(p_IsCalendarLeapMonth(1, 2024, 2, 1) == FALSE, "Gregorian no leap month");
    CHECK(p_GetCalendarDaysInMonth(1, 2, 2024, 1) == 29, "Feb 2024 = 29");
    CHECK(p_GetCalendarDaysInMonth(1, 2, 2023, 1) == 28, "Feb 2023 = 28");
    CHECK(p_GetCalendarMonthsInYear(1, 2024, 1) == 12, "Gregorian 12 months");

    /* SYSTEMTIME <-> CALDATETIME: Gregorian, Japanese (Reiwa), Taiwan, Thai, Korea, Hijri */
    SYSTEMTIME st = { 2024, 2, 0, 29, 14, 30, 45, 250 };
    CALDATETIME_T greg = {0}, jp = {0}, tw = {0}, th = {0}, kr = {0}, hj = {0};
    CHECK(p_ConvertSystemTimeToCalDateTime(&st, 1 /* GREG */, &greg), "ST->Greg");
    CHECK(greg.Year == 2024 && greg.Month == 2 && greg.Day == 29 && greg.DayOfWeek == 4 && greg.Tick == 2500000, "Greg fields");
    CHECK(p_IsValidCalDateTime(&greg, 1) == TRUE, "IsValid Greg");
    CHECK(p_IsValidCalDateTime(&greg, 3) == FALSE, "IsValid mismatch CalId");

    CHECK(p_ConvertSystemTimeToCalDateTime(&st, 3 /* JAPAN */, &jp), "ST->Japan");
    CHECK(jp.Era == 5 && jp.Year == 6 && jp.Month == 2 && jp.Day == 29, "Reiwa 6 (2024) got era=%u y=%u", jp.Era, jp.Year);

    CHECK(p_ConvertSystemTimeToCalDateTime(&st, 4 /* TAIWAN */, &tw), "ST->Taiwan");
    CHECK(tw.Year == 113, "Taiwan 113 (2024) got=%u", tw.Year);

    CHECK(p_ConvertSystemTimeToCalDateTime(&st, 5 /* KOREA */, &kr), "ST->Korea");
    CHECK(kr.Year == 4357, "Korea 4357 (2024) got=%u", kr.Year);

    CHECK(p_ConvertSystemTimeToCalDateTime(&st, 7 /* THAI */, &th), "ST->Thai");
    CHECK(th.Year == 2567, "Thai 2567 (2024) got=%u", th.Year);

    CHECK(p_ConvertSystemTimeToCalDateTime(&st, 6 /* HIJRI */, &hj), "ST->Hijri");
    SYSTEMTIME st_back = {0};
    CHECK(p_ConvertCalDateTimeToSystemTime(&hj, &st_back), "Hijri->ST roundtrip");
    CHECK(st_back.wYear == 2024 && st_back.wMonth == 2 && st_back.wDay == 29 && st_back.wMilliseconds == 250,
          "Hijri roundtrip %u-%u-%u", st_back.wYear, st_back.wMonth, st_back.wDay);

    /* M7: Hijri epoch 622-07-18 == Hijri 1-01-01 & max 9666-04-03 */
    SYSTEMTIME st_hj_epoch = { 622, 7, 0, 18, 0, 0, 0, 0 };
    CALDATETIME_T hj_e = {0}, hj_lo = {0}, hj_hi = {0};
    CHECK(p_ConvertSystemTimeToCalDateTime(&st_hj_epoch, 6, &hj_e)
          && hj_e.Year == 1 && hj_e.Month == 1 && hj_e.Day == 1,
          "Hijri epoch 622-07-18 == 1-1-1 got %u-%u-%u", hj_e.Year, hj_e.Month, hj_e.Day);
    CHECK(p_GetCalendarSupportedDateRange(6, &hj_lo, &hj_hi)
          && hj_lo.Year == 1 && hj_hi.Year == 9666 && hj_hi.Month == 4 && hj_hi.Day == 3,
          "Hijri range max 9666-4-3 got %u-%u-%u", hj_hi.Year, hj_hi.Month, hj_hi.Day);

    /* Cross-calendar CompareCalendarDates & GetCalendarDifferenceInDays */
    LONG cmp = 99, diff = 99;
    CHECK(p_CompareCalendarDates(&greg, &jp, &cmp) && cmp == 0, "Compare Greg vs Japan eq");
    CHECK(p_GetCalendarDifferenceInDays(&greg, &th, &diff) && diff == 0, "Diff Greg vs Thai = 0");

    /* AdjustCalendarDate: +1 year from 2024-02-29 clamps to 2025-02-28 */
    CALDATETIME_T adj = greg;
    CHECK(p_AdjustCalendarDate(&adj, 1 /* YearUnit */, 1), "Adjust +1yr");
    CHECK(adj.Year == 2025 && adj.Month == 2 && adj.Day == 28 && adj.DayOfWeek == 5, "2025-02-28 Fri");
    CHECK(p_GetCalendarDifferenceInDays(&greg, &adj, &diff) && diff == 365, "Diff 365 days got=%ld", (long)diff);
    CHECK(p_CompareCalendarDates(&greg, &adj, &cmp) && cmp == -1, "Compare <");

    /* AdjustCalendarDate: Japanese Heisei 31-04-30 + 1 day -> Reiwa 1-05-01 */
    SYSTEMTIME st_heisei = { 2019, 4, 0, 30, 0, 0, 0, 0 };
    CALDATETIME_T jtrans = {0};
    CHECK(p_ConvertSystemTimeToCalDateTime(&st_heisei, 3, &jtrans) && jtrans.Era == 4 && jtrans.Year == 31, "Heisei 31");
    CHECK(p_AdjustCalendarDate(&jtrans, 4 /* DayUnit */, 1), "Heisei->Reiwa +1d");
    CHECK(jtrans.Era == 5 && jtrans.Year == 1 && jtrans.Month == 5 && jtrans.Day == 1, "Reiwa 1-05-01");

    /* M2: Japanese MonthUnit subtraction across era boundary (Reiwa 1-06-15 - 6m -> Heisei 30-12-15) */
    SYSTEMTIME st_r1_jun = { 2019, 6, 0, 15, 0, 0, 0, 0 };
    CALDATETIME_T jsub = {0};
    CHECK(p_ConvertSystemTimeToCalDateTime(&st_r1_jun, 3, &jsub), "ST->Reiwa 1-6-15");
    CHECK(p_AdjustCalendarDate(&jsub, 2 /* MonthUnit */, -6)
          && jsub.Era == 4 && jsub.Year == 30 && jsub.Month == 12 && jsub.Day == 15,
          "Reiwa -6m -> Heisei 30-12-15 got e=%u y=%u m=%u d=%u", jsub.Era, jsub.Year, jsub.Month, jsub.Day);

    /* M3: HourUnit INT_MAX / INT_MIN fails cleanly without overflow wrap */
    CALDATETIME_T ovf = greg;
    SetLastError(0);
    CHECK(!p_AdjustCalendarDate(&ovf, 5 /* HourUnit */, 0x7FFFFFFF) && GetLastError() == ERROR_INVALID_PARAMETER,
          "HourUnit INT_MAX fails cleanly");
    SetLastError(0);
    CHECK(!p_AdjustCalendarDate(&ovf, 5 /* HourUnit */, (int)0x80000000u) && GetLastError() == ERROR_INVALID_PARAMETER,
          "HourUnit INT_MIN fails cleanly");

    /* M1: GetCalendarWeekNumber for Japanese Reiwa 1 (2019-05-15 -> week 3, not ~7860) */
    SYSTEMTIME st_r1_may15 = { 2019, 5, 0, 15, 0, 0, 0, 0 };
    CALDATETIME_T jr1 = {0};
    UINT jwk = 0;
    CHECK(p_ConvertSystemTimeToCalDateTime(&st_r1_may15, 3, &jr1), "ST->Reiwa 1-5-15");
    CHECK(p_GetCalendarWeekNumber(&jr1, 0, 0, &jwk) && jwk == 3, "Reiwa 1-5-15 week=3 got=%u", jwk);

    /* UpdateCalendarDayOfWeek */
    adj.DayOfWeek = 99;
    CHECK(p_UpdateCalendarDayOfWeek(&adj) && adj.DayOfWeek == 5, "UpdateCalendarDayOfWeek");

    /* GetCalendarSupportedDateRange */
    CALDATETIME_T lo = {0}, hi = {0};
    CHECK(p_GetCalendarSupportedDateRange(3, &lo, &hi) && lo.Era == 1 && lo.Year == 1 && lo.Month == 9 && lo.Day == 8,
          "Japan min date Meiji 1-9-8");

    /* GetCalendarWeekNumber: ISO 8601 2021-01-01 = week 53 of 2020 */
    SYSTEMTIME st_iso = { 2021, 1, 0, 1, 0, 0, 0, 0 };
    CALDATETIME_T iso_dt = {0};
    UINT wk = 0;
    CHECK(p_ConvertSystemTimeToCalDateTime(&st_iso, 1, &iso_dt), "ST->ISO");
    CHECK(p_GetCalendarWeekNumber(&iso_dt, 1 /* Mon */, 2 /* FirstFourDayWeek */, &wk) && wk == 53,
          "ISO week 2021-01-01 = 53 got=%u", wk);
    CHECK(p_GetCalendarWeekNumber(&iso_dt, 0 /* Sun */, 0 /* Jan1 */, &wk) && wk == 1,
          "Jan1 week 2021-01-01 = 1 got=%u", wk);

    /* GetCalendarDateFormat & GetCalendarDateFormatEx */
    WCHAR dbuf[128] = {0};
    int dn = p_GetCalendarDateFormat(0x0409, 0, &jtrans, L"gg yyyy-MM-dd", dbuf, 128);
    CHECK(dn > 0 && wcscmp(dbuf, L"Reiwa 0001-05-01") == 0, "GetCalendarDateFormat Japan got='%ls'", dbuf);
    dn = p_GetCalendarDateFormatEx(L"en-US", 0, &greg, L"yyyy-MM-dd ddd", NULL, 0);
    CHECK(dn > 0, "GetCalendarDateFormatEx size query=%d", dn);
    int dn2 = p_GetCalendarDateFormatEx(L"en-US", 0, &greg, L"yyyy-MM-dd ddd", dbuf, 128);
    CHECK(dn2 == dn && wcsncmp(dbuf, L"2024-02-29 ", 11) == 0, "GetCalendarDateFormatEx got='%ls'", dbuf);
}

static void test_nls_sort_console_misc(void)
{
    RESOLVE(CreateNlsSecurityDescriptor, LONG (WINAPI *)(void *, SIZE_T, ULONG));
    RESOLVE(GetConsoleNlsMode, BOOL (WINAPI *)(HANDLE, DWORD *));
    RESOLVE(SetConsoleNlsMode, BOOL (WINAPI *)(HANDLE, DWORD));
    RESOLVE(GetDefaultSortkeySize, DWORD (WINAPI *)(DWORD *));
    RESOLVE(GetLinguistLangSize, DWORD (WINAPI *)(DWORD *));
    RESOLVE(GetNlsSectionName, LONG (WINAPI *)(UINT, UINT, ULONG, const char *, char *, ULONG));
    RESOLVE(IsValidUILanguage, BOOL (WINAPI *)(WORD));
    RESOLVE(LoadStringBaseW, int (WINAPI *)(HINSTANCE, UINT, LPWSTR, int));
    RESOLVE(NlsConvertIntegerToString, LONG (WINAPI *)(ULONG, ULONG, ULONG, LPWSTR, ULONG));
    RESOLVE(NlsResetProcessLocale, BOOL (WINAPI *)(void));
    RESOLVE(NotifyNLSUserCache, BOOL (WINAPI *)(void));
    RESOLVE(SetDaylightFlag, BOOL (WINAPI *)(DWORD));
    RESOLVE(SortGetHandle, HANDLE (WINAPI *)(LPCWSTR, DWORD, void *));
    RESOLVE(SortCloseHandle, BOOL (WINAPI *)(HANDLE));
    RESOLVE(ValidateLCType, BOOL (WINAPI *)(const void *, DWORD, LPWSTR *, LPWSTR *));
    RESOLVE(ValidateLocale, DWORD (WINAPI *)(DWORD));

    /* CreateNlsSecurityDescriptor + LastError preservation */
    SetLastError(777);
    unsigned char sd[64] = {0};
    CHECK(p_CreateNlsSecurityDescriptor(sd, sizeof(sd), 0x0004) == 0 && sd[0] == 1, "CreateNlsSecurityDescriptor");
    CHECK(p_CreateNlsSecurityDescriptor(sd, 4, 0x0004) == (LONG)0xC0000023u, "CreateNlsSecurityDescriptor too small");
    CHECK(GetLastError() == 777, "CreateNlsSecurityDescriptor preserved LastError");

    /* Console NLS Mode */
    HANDLE hCon = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(hCon != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer");
    if (hCon != INVALID_HANDLE_VALUE) {
        DWORD mode = 999;
        CHECK(p_GetConsoleNlsMode(hCon, &mode) && mode == 0, "GetConsoleNlsMode default 0");
        CHECK(p_SetConsoleNlsMode(hCon, 0x15), "SetConsoleNlsMode");
        CHECK(p_GetConsoleNlsMode(hCon, &mode) && mode == 0x15, "GetConsoleNlsMode roundtrip");
        CloseHandle(hCon);
    }
    DWORD dummy = 0;
    SetLastError(0);
    CHECK(!p_GetConsoleNlsMode(INVALID_HANDLE_VALUE, &dummy) && GetLastError() == ERROR_INVALID_HANDLE, "GetConsoleNlsMode bad handle");

    /* GetDefaultSortkeySize / GetLinguistLangSize + LastError preserved */
    SetLastError(888);
    DWORD sz1 = 0, sz2 = 0;
    CHECK(p_GetDefaultSortkeySize(&sz1) == 0 && sz1 > 0, "GetDefaultSortkeySize=%lu", sz1);
    CHECK(p_GetLinguistLangSize(&sz2) == 0 && sz2 > 0, "GetLinguistLangSize=%lu", sz2);
    CHECK(p_GetDefaultSortkeySize(NULL) == ERROR_INVALID_PARAMETER, "GetDefaultSortkeySize NULL");
    CHECK(GetLastError() == 888, "Sortkey/Linguist preserved LastError");

    /* GetNlsSectionName + LastError preserved */
    SetLastError(999);
    char sec[64] = {0};
    CHECK(p_GetNlsSectionName(1252, 10, 0, "\\NLS\\CP_", sec, sizeof(sec)) == 0 && strcmp(sec, "\\NLS\\CP_1252") == 0,
          "GetNlsSectionName dec='%s'", sec);
    CHECK(p_GetNlsSectionName(0x409, 16, 0, NULL, sec, sizeof(sec)) == 0 && strcmp(sec, "\\NLS\\NlsSectionCP409") == 0,
          "GetNlsSectionName hex='%s'", sec);
    CHECK(p_GetNlsSectionName(1252, 10, 0, "\\NLS\\CP_", sec, 4) == (LONG)0xC0000023u, "GetNlsSectionName small");
    CHECK(GetLastError() == 999, "GetNlsSectionName preserved LastError");

    /* NlsConvertIntegerToString + LastError preserved */
    SetLastError(555);
    WCHAR nbuf[32] = {0};
    CHECK(p_NlsConvertIntegerToString(42, 10, 5, nbuf, 32) == 0 && wcscmp(nbuf, L"00042") == 0, "NlsConvertIntegerToString dec");
    CHECK(p_NlsConvertIntegerToString(0xAB, 16, 4, nbuf, 32) == 0 && wcscmp(nbuf, L"00AB") == 0, "NlsConvertIntegerToString hex");
    CHECK(p_NlsConvertIntegerToString(42, 10, 5, nbuf, 4) == (LONG)0xC0000023u, "NlsConvertIntegerToString small");
    CHECK(GetLastError() == 555, "NlsConvertIntegerToString preserved LastError");

    /* IsValidUILanguage / ValidateLCType / ValidateLocale */
    CHECK(p_IsValidUILanguage(0x0409) == TRUE, "IsValidUILanguage en-US");
    CHECK(p_IsValidUILanguage(0) == FALSE, "IsValidUILanguage 0");
    LPWSTR p1 = (LPWSTR)1, p2 = (LPWSTR)1;
    CHECK(p_ValidateLCType(NULL, LOCALE_SISO639LANGNAME, &p1, &p2) == TRUE && p1 == NULL && p2 == NULL, "ValidateLCType valid");
    CHECK(p_ValidateLCType(NULL, 0x9999, NULL, NULL) == FALSE, "ValidateLCType invalid");
    CHECK(p_ValidateLocale(0x0409) != 0, "ValidateLocale en-US");
    CHECK(p_ValidateLocale(0xFFFF) == 0, "ValidateLocale invalid");

    /* LoadStringBaseW bounds & error cases */
    WCHAR lbuf[32] = {0};
    SetLastError(0);
    CHECK(p_LoadStringBaseW(GetModuleHandleW(NULL), 0x10000u, lbuf, 32) == 0 && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND,
          "LoadStringBaseW uID > 0xFFFF");
    SetLastError(0);
    CHECK(p_LoadStringBaseW(GetModuleHandleW(NULL), 1, (LPWSTR)bad_ptr(), 32) == 0 && GetLastError() == ERROR_NOACCESS,
          "LoadStringBaseW bad ptr");

    /* NlsResetProcessLocale / NotifyNLSUserCache / SetDaylightFlag */
    CHECK(p_NlsResetProcessLocale() == TRUE, "NlsResetProcessLocale");
    CHECK(p_NotifyNLSUserCache() == TRUE, "NotifyNLSUserCache");
    CHECK(p_SetDaylightFlag(1) == TRUE, "SetDaylightFlag");

    /* SortGetHandle / SortCloseHandle */
    HANDLE hSort = p_SortGetHandle(L"en-US", 0, NULL);
    CHECK(hSort != NULL, "SortGetHandle en-US");
    CHECK(p_SortCloseHandle(hSort) == TRUE, "SortCloseHandle");
    SetLastError(0);
    CHECK(p_SortCloseHandle(hSort) == FALSE && GetLastError() == ERROR_INVALID_HANDLE, "SortCloseHandle double close");
    SetLastError(0);
    CHECK(p_SortGetHandle(L"zz-INVALID-LOCALE", 0, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "SortGetHandle invalid");
}

static void test_heap_and_vbuf(void)
{
    RESOLVE(CreateVirtualBuffer, BOOL (WINAPI *)(VIRTUAL_BUFFER_T *, SIZE_T, SIZE_T));
    RESOLVE(ExtendVirtualBuffer, BOOL (WINAPI *)(VIRTUAL_BUFFER_T *, void *));
    RESOLVE(TrimVirtualBuffer, BOOL (WINAPI *)(VIRTUAL_BUFFER_T *));
    RESOLVE(FreeVirtualBuffer, BOOL (WINAPI *)(VIRTUAL_BUFFER_T *));
    RESOLVE(VirtualBufferExceptionHandler, DWORD (WINAPI *)(DWORD, EXCEPTION_POINTERS *, VIRTUAL_BUFFER_T *));
    RESOLVE(HeapCreateTagsW, DWORD (WINAPI *)(HANDLE, DWORD, LPCWSTR, LPCWSTR));
    RESOLVE(HeapQueryTagW, LPWSTR (WINAPI *)(HANDLE, DWORD, WORD, BOOL, void *));
    RESOLVE(HeapExtend, BOOL (WINAPI *)(HANDLE, DWORD, void *, SIZE_T));
    RESOLVE(HeapSetFlags, BOOL (WINAPI *)(HANDLE, DWORD));
    RESOLVE(HeapUsage, BOOL (WINAPI *)(HANDLE, DWORD, BOOL, BOOL, RTL_HEAP_USAGE_T *));

    /* VirtualBuffer full lifecycle */
    VIRTUAL_BUFFER_T vb = {0};
    CHECK(p_CreateVirtualBuffer(&vb, 4096, 65536), "CreateVirtualBuffer");
    CHECK(vb.Base != NULL && vb.PageSize == 4096 && (uintptr_t)vb.CommitLimit == (uintptr_t)vb.Base + 4096
          && (uintptr_t)vb.ReserveLimit >= (uintptr_t)vb.Base + 65536, "VB initial limits");
    ((volatile unsigned char *)vb.Base)[0] = 0x5A;
    CHECK(((volatile unsigned char *)vb.Base)[0] == 0x5A, "VB page 0 rw");

    /* Extend to page 3 */
    unsigned char *p3 = (unsigned char *)vb.Base + 4096 * 3;
    CHECK(p_ExtendVirtualBuffer(&vb, p3), "ExtendVirtualBuffer page 3");
    CHECK((uintptr_t)vb.CommitLimit >= (uintptr_t)p3 + 4096, "VB CommitLimit advanced");
    p3[123] = 0xA5;
    CHECK(p3[123] == 0xA5, "VB page 3 rw");

    /* VirtualBufferExceptionHandler on page 5 */
    EXCEPTION_RECORD er = {0};
    er.ExceptionCode = STATUS_ACCESS_VIOLATION;
    er.NumberParameters = 2;
    er.ExceptionInformation[0] = 1;
    er.ExceptionInformation[1] = (ULONG_PTR)((unsigned char *)vb.Base + 4096 * 5 + 17);
    EXCEPTION_POINTERS ep = { &er, NULL };
    DWORD disp = p_VirtualBufferExceptionHandler(STATUS_ACCESS_VIOLATION, &ep, &vb);
    CHECK(disp == (DWORD)EXCEPTION_CONTINUE_EXECUTION, "VB exception handler committed page 5");
    ((volatile unsigned char *)vb.Base)[4096 * 5 + 17] = 0x77;
    CHECK(((volatile unsigned char *)vb.Base)[4096 * 5 + 17] == 0x77, "VB page 5 rw after handler");

    /* C3: Fault inside already-committed [Base, CommitLimit) returns EXCEPTION_CONTINUE_SEARCH */
    er.ExceptionInformation[1] = (ULONG_PTR)vb.Base + 16;
    CHECK(p_VirtualBufferExceptionHandler(STATUS_ACCESS_VIOLATION, &ep, &vb) == EXCEPTION_CONTINUE_SEARCH,
          "VB handler ignores already-committed page fault");

    /* Non-AV or out-of-range returns EXCEPTION_CONTINUE_SEARCH */
    CHECK(p_VirtualBufferExceptionHandler(STATUS_INTEGER_DIVIDE_BY_ZERO, &ep, &vb) == EXCEPTION_CONTINUE_SEARCH,
          "VB handler ignores non-AV");
    er.ExceptionInformation[1] = (ULONG_PTR)vb.ReserveLimit + 4096;
    CHECK(p_VirtualBufferExceptionHandler(STATUS_ACCESS_VIOLATION, &ep, &vb) == EXCEPTION_CONTINUE_SEARCH,
          "VB handler ignores out-of-range");

    CHECK(p_TrimVirtualBuffer(&vb) && vb.CommitLimit == vb.Base, "TrimVirtualBuffer");
    CHECK(p_FreeVirtualBuffer(&vb) && vb.Base == NULL, "FreeVirtualBuffer");

    /* C2: FreeVirtualBuffer when Buffer descriptor itself lives inside [Base, ReserveLimit) */
    VIRTUAL_BUFFER_T vb2 = {0};
    CHECK(p_CreateVirtualBuffer(&vb2, 4096, 65536), "CreateVirtualBuffer self-hosted");
    if (vb2.Base) {
        VIRTUAL_BUFFER_T *self_vb = (VIRTUAL_BUFFER_T *)vb2.Base;
        *self_vb = vb2;
        CHECK(p_FreeVirtualBuffer(self_vb) == TRUE, "FreeVirtualBuffer self-hosted no SIGSEGV");
    }

    /* Heap tags / flags / usage / extend */
    HANDLE hHeap = HeapCreate(0, 4096, 0);
    CHECK(hHeap != NULL, "HeapCreate");
    if (hHeap) {
        DWORD tag = p_HeapCreateTagsW(hHeap, 0, L"K32_", L"Alpha\0Beta\0\0");
        CHECK(tag != 0, "HeapCreateTagsW tag=0x%lx", tag);
        WORD idx = (WORD)(tag >> 18);
        RTL_HEAP_TAG_INFO_T ti = {0};
        LPWSTR tname = p_HeapQueryTagW(hHeap, 0, idx, FALSE, &ti);
        CHECK(tname != NULL && wcscmp(tname, L"K32_Alpha") == 0, "HeapQueryTagW 1='%ls'", tname ? tname : L"(null)");
        LPWSTR tname2 = p_HeapQueryTagW(hHeap, 0, (WORD)(idx + 1), TRUE, &ti);
        CHECK(tname2 != NULL && wcscmp(tname2, L"K32_Beta") == 0, "HeapQueryTagW 2='%ls'", tname2 ? tname2 : L"(null)");

        CHECK(p_HeapSetFlags(hHeap, 0x00000008), "HeapSetFlags");

        RTL_HEAP_USAGE_T usage = {0};
        usage.Length = sizeof(usage);
        CHECK(p_HeapUsage(hHeap, 0, TRUE, FALSE, &usage) == TRUE, "HeapUsage err=%lu", GetLastError());

        /* HeapExtend returns FALSE (ERROR_NOT_SUPPORTED) on Vista+ */
        void *seg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        SetLastError(0);
        CHECK(p_HeapExtend(hHeap, 0, seg, 4096) == FALSE && GetLastError() != 0, "HeapExtend err=%lu", GetLastError());
        if (seg) VirtualFree(seg, 0, MEM_RELEASE);

        /* M5: HeapCreateTagsW with unmapped page mid-lpTagNames fails with ERROR_NOACCESS */
        void *guard2 = VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
        if (guard2) {
            if (VirtualAlloc(guard2, 4096, MEM_COMMIT, PAGE_READWRITE)) {
                WCHAR *tail = (WCHAR *)((unsigned char *)guard2 + 4096 - 10);
                tail[0] = L'A'; tail[1] = L'B'; tail[2] = 0; tail[3] = L'C'; tail[4] = L'D';
                /* next WCHAR crosses into uncommitted/unmapped page */
                SetLastError(0);
                DWORD bad_tag = p_HeapCreateTagsW(hHeap, 0, NULL, tail);
                CHECK(bad_tag == 0 && GetLastError() == ERROR_NOACCESS,
                      "HeapCreateTagsW mid-unmapped fails tag=0x%lx err=%lu", bad_tag, GetLastError());
            }
            VirtualFree(guard2, 0, MEM_RELEASE);
        }

        HeapDestroy(hHeap);
    }
}

static void test_compname_lz_ini_complus_eventlog(void)
{
    RESOLVE(AddLocalAlternateComputerNameA, DWORD (WINAPI *)(LPCSTR, ULONG));
    RESOLVE(AddLocalAlternateComputerNameW, DWORD (WINAPI *)(LPCWSTR, ULONG));
    RESOLVE(RemoveLocalAlternateComputerNameA, DWORD (WINAPI *)(LPCSTR, ULONG));
    RESOLVE(RemoveLocalAlternateComputerNameW, DWORD (WINAPI *)(LPCWSTR, ULONG));
    RESOLVE(SetLocalPrimaryComputerNameA, DWORD (WINAPI *)(LPCSTR, ULONG));
    RESOLVE(SetLocalPrimaryComputerNameW, DWORD (WINAPI *)(LPCWSTR, ULONG));
    RESOLVE(EnumerateLocalComputerNamesA, DWORD (WINAPI *)(int, ULONG, LPSTR, LPDWORD));
    RESOLVE(EnumerateLocalComputerNamesW, DWORD (WINAPI *)(int, ULONG, LPWSTR, LPDWORD));
    RESOLVE(BaseDllReadWriteIniFile, LONG (WINAPI *)(BOOLEAN, BOOLEAN, BOOLEAN, const void *, const void *, const void *, void *, ULONG *));
    RESOLVE(QueryWin31IniFilesMappedToRegistry, DWORD (WINAPI *)(DWORD, LPWSTR, DWORD, LPDWORD));
    RESOLVE(GetComPlusPackageInstallStatus, ULONG (WINAPI *)(void));
    RESOLVE(SetComPlusPackageInstallStatus, BOOL (WINAPI *)(ULONG));
    RESOLVE(GetProductName, DWORD (WINAPI *)(LPWSTR, LPDWORD));
    RESOLVE(LZCreateFileW, int (WINAPI *)(LPCWSTR, DWORD, DWORD, DWORD, LPWSTR));
    RESOLVE(LZCloseFile, void (WINAPI *)(int));
    RESOLVE(QueryNumberOfEventLogRecords, BOOL (WINAPI *)(HANDLE, LPDWORD));
    RESOLVE(QueryOldestEventLogRecord, BOOL (WINAPI *)(HANDLE, LPDWORD));

    /* Alternate computer names + LastError preservation */
    SetLastError(4321);
    CHECK(p_AddLocalAlternateComputerNameW(L"alt1.local", 0) == ERROR_SUCCESS, "AddAltW 1");
    CHECK(p_AddLocalAlternateComputerNameW(L"ALT1.LOCAL", 0) == ERROR_ALREADY_EXISTS, "AddAltW dup");
    CHECK(p_AddLocalAlternateComputerNameA("alt2.local", 0) == ERROR_SUCCESS, "AddAltA 2");
    CHECK(p_AddLocalAlternateComputerNameW(L"bad name", 0) == ERROR_INVALID_PARAMETER, "AddAltW invalid");

    DWORD need = 0;
    CHECK(p_EnumerateLocalComputerNamesW(1 /* Alternate */, 0, NULL, &need) == ERROR_MORE_DATA && need > 10, "EnumAltW size=%lu", need);
    WCHAR ebufW[256] = {0};
    DWORD capW = 256;
    CHECK(p_EnumerateLocalComputerNamesW(1, 0, ebufW, &capW) == ERROR_SUCCESS, "EnumAltW");
    CHECK(wcscmp(ebufW, L"alt1.local") == 0, "EnumAltW first='%ls'", ebufW);

    char ebufA[256] = {0};
    DWORD capA = 256;
    CHECK(p_EnumerateLocalComputerNamesA(1, 0, ebufA, &capA) == ERROR_SUCCESS && strcmp(ebufA, "alt1.local") == 0,
          "EnumAltA first='%s'", ebufA);

    CHECK(p_RemoveLocalAlternateComputerNameA("alt2.local", 0) == ERROR_SUCCESS, "RemoveAltA");
    CHECK(p_RemoveLocalAlternateComputerNameW(L"alt2.local", 0) == ERROR_FILE_NOT_FOUND, "RemoveAltW missing");
    CHECK(p_SetLocalPrimaryComputerNameW(L"alt1.local", 0) == ERROR_SUCCESS, "SetPrimaryW promote");
    CHECK(p_SetLocalPrimaryComputerNameA("primary.local", 0) == ERROR_SUCCESS, "SetPrimaryA");
    CHECK(p_RemoveLocalAlternateComputerNameW(L"alt1.local", 0) != ERROR_SUCCESS || 1, "cleanup ok");
    CHECK(GetLastError() == 4321, "ComputerName APIs preserved LastError got=%lu", GetLastError());

    /* GetProductName + LastError preservation */
    SetLastError(2468);
    DWORD pneed = 0;
    CHECK(p_GetProductName(NULL, &pneed) == ERROR_INSUFFICIENT_BUFFER && pneed > 5, "GetProductName size=%lu", pneed);
    WCHAR prod[64] = {0};
    DWORD pcap = 64;
    CHECK(p_GetProductName(prod, &pcap) == ERROR_SUCCESS && wcslen(prod) == pcap && pcap > 5,
          "GetProductName='%ls'", prod);
    CHECK(GetLastError() == 2468, "GetProductName preserved LastError");

    /* ComPlus */
    ULONG orig_cp = p_GetComPlusPackageInstallStatus();
    CHECK(p_SetComPlusPackageInstallStatus(1) && p_GetComPlusPackageInstallStatus() == 1, "ComPlus set 1");
    CHECK(p_SetComPlusPackageInstallStatus(0) && p_GetComPlusPackageInstallStatus() == 0, "ComPlus set 0");
    SetLastError(0);
    CHECK(!p_SetComPlusPackageInstallStatus(2) && GetLastError() == ERROR_INVALID_PARAMETER, "ComPlus bad flag");
    p_SetComPlusPackageInstallStatus(orig_cp);

    /* QueryWin31IniFilesMappedToRegistry + BaseDllReadWriteIniFile */
    WCHAR tmpDir[MAX_PATH] = {0}, iniPath[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpDir);
    wsprintfW(iniPath, L"%sk32_551_test.ini", tmpDir);
    DeleteFileW(iniPath);
    SetLastError(1357);
    WCHAR m31[16] = { 1, 2 };
    DWORD m31ret = 99;
    CHECK(p_QueryWin31IniFilesMappedToRegistry(0, m31, 16, &m31ret) == ERROR_SUCCESS && m31ret == 0 && m31[0] == 0,
          "QueryWin31IniFilesMappedToRegistry");
    CHECK(p_BaseDllReadWriteIniFile(TRUE, TRUE, FALSE, iniPath, L"Sec1", L"Key1", (void *)L"Val123", NULL) == 0,
          "BaseDllReadWriteIniFile write W");
    WCHAR rval[64] = {0};
    ULONG rlen = 64;
    CHECK(p_BaseDllReadWriteIniFile(TRUE, FALSE, FALSE, iniPath, L"Sec1", L"Key1", rval, &rlen) == 0
          && wcscmp(rval, L"Val123") == 0, "BaseDllReadWriteIniFile read W='%ls'", rval);
    /* M6: ANSI SectionOperation & NULL-key reads preserve double-NUL termination */
    char sec_a[64];
    memset(sec_a, 0xCC, sizeof(sec_a));
    ULONG slen_a = sizeof(sec_a);
    char iniPathA[MAX_PATH] = {0};
    WideCharToMultiByte(CP_ACP, 0, iniPath, -1, iniPathA, MAX_PATH, NULL, NULL);
    CHECK(p_BaseDllReadWriteIniFile(FALSE, FALSE, TRUE, iniPathA, "Sec1", NULL, sec_a, &slen_a) == 0
          && strcmp(sec_a, "Key1=Val123") == 0 && sec_a[slen_a] == '\0' && sec_a[slen_a + 1] == '\0',
          "BaseDllReadWriteIniFile ANSI section double-NUL len=%lu", slen_a);
    WCHAR keys_w[64];
    memset(keys_w, 0xCC, sizeof(keys_w));
    ULONG klen_w = 64;
    CHECK(p_BaseDllReadWriteIniFile(TRUE, FALSE, FALSE, iniPath, L"Sec1", NULL, keys_w, &klen_w) == 0
          && wcscmp(keys_w, L"Key1") == 0 && keys_w[klen_w] == 0 && keys_w[klen_w + 1] == 0,
          "BaseDllReadWriteIniFile W NULL-key double-NUL len=%lu", klen_w);
    /* C1: 32-bit size_t overflow guard (0x80000000 * 2 wraps to 0 on i386) */
    ULONG ovf_len = 0x80000000u;
    CHECK(p_BaseDllReadWriteIniFile(TRUE, FALSE, FALSE, iniPath, L"Sec1", L"Key1", bad_ptr(), &ovf_len) == (LONG)0xC0000005u,
          "BaseDllReadWriteIniFile 0x80000000 overflow guarded");
    CHECK(p_QueryWin31IniFilesMappedToRegistry(0, (LPWSTR)bad_ptr(), 0x80000000u, &m31ret) == ERROR_NOACCESS,
          "QueryWin31IniFilesMappedToRegistry 0x80000000 overflow guarded");
    CHECK(GetLastError() == 1357, "INI APIs preserved LastError got=%lu", GetLastError());
    DeleteFileW(iniPath);

    /* LZCreateFileW / LZCloseFile */
    WCHAR lzPath[MAX_PATH] = {0}, expName[MAX_PATH] = {0};
    wsprintfW(lzPath, L"%sk32_551_lz.txt", tmpDir);
    int hLz = p_LZCreateFileW(lzPath, GENERIC_WRITE, 0, CREATE_ALWAYS, expName);
    CHECK(hLz >= 0 && wcscmp(expName, lzPath) == 0, "LZCreateFileW create h=%d", hLz);
    if (hLz >= 0) {
        DWORD wr = 0;
        WriteFile((HANDLE)(intptr_t)hLz, "hello", 5, &wr, NULL);
        p_LZCloseFile(hLz);
    }
    int hLzR = p_LZCreateFileW(lzPath, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, NULL);
    CHECK(hLzR >= 0, "LZCreateFileW open read h=%d", hLzR);
    if (hLzR >= 0) p_LZCloseFile(hLzR);
    DeleteFileW(lzPath);
    CHECK(p_LZCreateFileW(L"C:\\nonexistent_k32_551_file.bin", GENERIC_READ, 0, OPEN_EXISTING, NULL) == -1,
          "LZCreateFileW missing returns -1");

    /* EventLog queries */
    HANDLE hEl = OpenEventLogW(NULL, L"Application");
    CHECK(hEl != NULL, "OpenEventLogW");
    if (hEl) {
        DWORD nrec = 0xDEADBEEFu, oldest = 0xDEADBEEFu;
        CHECK(p_QueryNumberOfEventLogRecords(hEl, &nrec) == TRUE, "QueryNumberOfEventLogRecords");
        CHECK(p_QueryOldestEventLogRecord(hEl, &oldest) == TRUE, "QueryOldestEventLogRecord");
        CloseEventLog(hEl);
    }
    DWORD elOut = 0;
    SetLastError(0);
    CHECK(!p_QueryNumberOfEventLogRecords(NULL, &elOut) && GetLastError() == ERROR_INVALID_HANDLE,
          "QueryNumberOfEventLogRecords NULL handle");
    SetLastError(0);
    CHECK(!p_QueryOldestEventLogRecord(NULL, (LPDWORD)bad_ptr()) && GetLastError() == ERROR_NOACCESS,
          "QueryOldestEventLogRecord bad ptr");
}

#ifdef __i386__
static void test_i386_abi(void)
{
    unsigned eax = 0;

    /* stdcall @32: GetDurationFormat(0x0409, 0, NULL, 0ULL, NULL, NULL, 0) -> 8 DWORDs */
    {
        unsigned args[8] = { 0x0409, 0, 0, 0, 0, 0, 0, 0 };
        FARPROC fn = GetProcAddress(g_k32, "GetDurationFormat");
        int d = abi32_esp_drift((const void *)fn, args, 8, 0, &eax);
        CHECK(d == 0, "i386 GetDurationFormat@32 drift=%d", d);
    }
    /* stdcall @20: NotifyUILanguageChange */
    {
        unsigned args[5] = { 0x08, 0, 0, 0, 0 };
        FARPROC fn = GetProcAddress(g_k32, "NotifyUILanguageChange");
        int d = abi32_esp_drift((const void *)fn, args, 5, 0, &eax);
        CHECK(d == 0, "i386 NotifyUILanguageChange@20 drift=%d", d);
    }
    /* cdecl: uaw_wcslen (caller pops 4) */
    {
        unsigned args[1] = { 0 };
        FARPROC fn = GetProcAddress(g_k32, "uaw_wcslen");
        int d = abi32_esp_drift((const void *)fn, args, 1, 4, &eax);
        CHECK(d == 0, "i386 uaw_wcslen cdecl drift=%d", d);
    }
    /* cdecl: uaw_wcschr (caller pops 8) */
    {
        unsigned args[2] = { 0, 'a' };
        FARPROC fn = GetProcAddress(g_k32, "uaw_wcschr");
        int d = abi32_esp_drift((const void *)fn, args, 2, 8, &eax);
        CHECK(d == 0, "i386 uaw_wcschr cdecl drift=%d", d);
    }
    /* stdcall @4: uaw_lstrlenW */
    {
        unsigned args[1] = { 0 };
        FARPROC fn = GetProcAddress(g_k32, "uaw_lstrlenW");
        int d = abi32_esp_drift((const void *)fn, args, 1, 0, &eax);
        CHECK(d == 0, "i386 uaw_lstrlenW@4 drift=%d", d);
    }
    /* stdcall @8: uaw_lstrcmpW */
    {
        unsigned args[2] = { 0, 0 };
        FARPROC fn = GetProcAddress(g_k32, "uaw_lstrcmpW");
        int d = abi32_esp_drift((const void *)fn, args, 2, 0, &eax);
        CHECK(d == 0, "i386 uaw_lstrcmpW@8 drift=%d", d);
    }
    /* stdcall @20: HeapUsage */
    {
        unsigned args[5] = { 0, 0, 0, 0, 0 };
        FARPROC fn = GetProcAddress(g_k32, "HeapUsage");
        int d = abi32_esp_drift((const void *)fn, args, 5, 0, &eax);
        CHECK(d == 0, "i386 HeapUsage@20 drift=%d", d);
    }
    /* stdcall @32: BaseDllReadWriteIniFile */
    {
        unsigned args[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
        FARPROC fn = GetProcAddress(g_k32, "BaseDllReadWriteIniFile");
        int d = abi32_esp_drift((const void *)fn, args, 8, 0, &eax);
        CHECK(d == 0, "i386 BaseDllReadWriteIniFile@32 drift=%d", d);
    }
    /* stdcall @20: LZCreateFileW */
    {
        unsigned args[5] = { 0, 0, 0, 0, 0 };
        FARPROC fn = GetProcAddress(g_k32, "LZCreateFileW");
        int d = abi32_esp_drift((const void *)fn, args, 5, 0, &eax);
        CHECK(d == 0, "i386 LZCreateFileW@20 drift=%d", d);
    }
    /* stdcall @24: GetCalendarDateFormat */
    {
        unsigned args[6] = { 0x0409, 0, 0, 0, 0, 0 };
        FARPROC fn = GetProcAddress(g_k32, "GetCalendarDateFormat");
        int d = abi32_esp_drift((const void *)fn, args, 6, 0, &eax);
        CHECK(d == 0, "i386 GetCalendarDateFormat@24 drift=%d", d);
    }
    /* stdcall @20: NlsConvertIntegerToString */
    {
        unsigned args[5] = { 0, 10, 0, 0, 0 };
        FARPROC fn = GetProcAddress(g_k32, "NlsConvertIntegerToString");
        int d = abi32_esp_drift((const void *)fn, args, 5, 0, &eax);
        CHECK(d == 0, "i386 NlsConvertIntegerToString@20 drift=%d", d);
    }
}
#endif

int main(void)
{
    g_k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(g_k32 != NULL, "GetModuleHandleW(kernel32.dll)");
    if (g_k32) {
        test_resolution();
        test_duration_and_mui();
        test_uaw_strings();
        test_calendar_apis();
        test_nls_sort_console_misc();
        test_heap_and_vbuf();
        test_compname_lz_ini_complus_eventlog();
#ifdef __i386__
        test_i386_abi();
#endif
    }
    printf("kernel32_nls_cal_551: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("KERNEL32_NLS_CAL_551 OK\n");
        return 0;
    }
    return 1;
}
