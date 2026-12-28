/*
 * Undocumented API Wave U4 (Win11 10.0.26100 oracle parity for utildll.dll):
 *   #14: CalculateDiffTime (@16, ULONG64 (ULONG64, ULONG64), 100ns -> sec)
 *        CalculateElapsedTime (@8, void (const FILETIME *, ELAPSEDTIME *))
 *   #15: FormDecoratedAsyncDeviceName (@12, HRESULT (PWSTR, DWORD, const ASYNC_DEVICE_NAME *))
 *        ParseDecoratedAsyncDeviceName (@8, void (PCWSTR, ASYNC_DEVICE_NAME *))
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "abi32.h"

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct {
    USHORT days;
    USHORT hours;
    USHORT minutes;
    USHORT seconds;
} ELAPSEDTIME_U4;

typedef struct {
    WCHAR DeviceName[129]; /* +0x000 */
    WCHAR ModemName[129];  /* +0x102 */
} ASYNC_DEVICE_U4;

typedef ULONG64 (WINAPI *pCalculateDiffTime)(ULONG64, ULONG64);
typedef void    (WINAPI *pCalculateElapsedTime)(const FILETIME *, ELAPSEDTIME_U4 *);
typedef HRESULT (WINAPI *pFormDecorated)(WCHAR *, DWORD, const ASYNC_DEVICE_U4 *);
typedef void    (WINAPI *pParseDecorated)(const WCHAR *, ASYNC_DEVICE_U4 *);

static void test_calculate_diff_time(pCalculateDiffTime fDiff)
{
    /* Sub-second diffs truncate to 0 */
    CHECK(fDiff(100ULL, 250ULL) == 0ULL, "DiffTime(100,250) == 0");
    CHECK(fDiff(0ULL, 500ULL) == 0ULL, "DiffTime(0,500) == 0");
    CHECK(fDiff(0ULL, 9999999ULL) == 0ULL, "DiffTime(0,9999999) == 0");
    CHECK(fDiff(0ULL, 10000000ULL) == 1ULL, "DiffTime(0,10000000) == 1");
    CHECK(fDiff(123456789ULL, 123456789ULL) == 0ULL, "DiffTime(x,x) == 0");

    /* Exact multi-day 64-bit FILETIME diff */
    ULONG64 t1 = 133000000000000000ULL;
    ULONG64 t2 = t1 + 93784ULL * 10000000ULL;
    CHECK(fDiff(t1, t2) == 93784ULL, "DiffTime(93784s) == %llu", (unsigned long long)fDiff(t1, t2));

    /* Full 64-bit return value (> 32-bit seconds, exercises EDX:EAX on i386) */
    ULONG64 bigSecs = 5000000000ULL; /* > 2^32 */
    ULONG64 t3 = t1 + bigSecs * 10000000ULL;
    ULONG64 gotBig = fDiff(t1, t3);
    CHECK(gotBig == bigSecs, "DiffTime(>32b secs) got=%llu want=%llu",
          (unsigned long long)gotBig, (unsigned long long)bigSecs);

    /* Unsigned underflow wraps mod 2^64 before dividing by 10^7 (Win11 26100 oracle: 0x1ad7f29abca) */
    ULONG64 wrap = fDiff(250ULL, 100ULL);
    CHECK(wrap == 0x1ad7f29abcaULL, "DiffTime(250,100) wrap got=0x%llx want=0x1ad7f29abca",
          (unsigned long long)wrap);

    /* Preserves LastError */
    SetLastError(0x55AA1234u);
    (void)fDiff(t1, t2);
    CHECK(GetLastError() == 0x55AA1234u, "DiffTime preserves GLE");
}

static void test_calculate_elapsed_time(pCalculateElapsedTime fCalcEl)
{
    /* Zero FILETIME clears output to {0,0,0,0} */
    FILETIME ftZero = { 0, 0 };
    ELAPSEDTIME_U4 et = { 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD };
    fCalcEl(&ftZero, &et);
    CHECK(et.days == 0 && et.hours == 0 && et.minutes == 0 && et.seconds == 0,
          "ElapsedTime(0) zeroes out (%u,%u,%u,%u)", et.days, et.hours, et.minutes, et.seconds);

    /* Live UTC FILETIME 1d 2h 3m 4s ago (93784s) */
    FILETIME ftNow = { 0, 0 };
    GetSystemTimeAsFileTime(&ftNow);
    ULONG64 now64 = ((ULONG64)ftNow.dwHighDateTime << 32) | ftNow.dwLowDateTime;
    ULONG64 past1 = now64 - 93784ULL * 10000000ULL;
    FILETIME ftPast1 = { (DWORD)past1, (DWORD)(past1 >> 32) };
    memset(&et, 0xCC, sizeof(et));
    fCalcEl(&ftPast1, &et);
    CHECK(et.days == 1 && et.hours == 2 && et.minutes == 3 && et.seconds >= 3 && et.seconds <= 6,
          "ElapsedTime(93784s ago) got %u+%u:%u:%u", et.days, et.hours, et.minutes, et.seconds);

    /* Live UTC FILETIME 45s ago */
    ULONG64 past2 = now64 - 45ULL * 10000000ULL;
    FILETIME ftPast2 = { (DWORD)past2, (DWORD)(past2 >> 32) };
    memset(&et, 0xCC, sizeof(et));
    fCalcEl(&ftPast2, &et);
    CHECK(et.days == 0 && et.hours == 0 && et.minutes == 0 && et.seconds >= 44 && et.seconds <= 47,
          "ElapsedTime(45s ago) got %u+%u:%u:%u", et.days, et.hours, et.minutes, et.seconds);

    /* Unaligned input and output buffers work cleanly */
    BYTE unaligned[32];
    memset(unaligned, 0xEE, sizeof(unaligned));
    memcpy(unaligned + 1, &ftPast2, sizeof(FILETIME));
    fCalcEl((const FILETIME *)(unaligned + 1), (ELAPSEDTIME_U4 *)(unaligned + 17));
    ELAPSEDTIME_U4 uet = { 0, 0, 0, 0 };
    memcpy(&uet, unaligned + 17, sizeof(uet));
    CHECK(uet.days == 0 && uet.hours == 0 && uet.minutes == 0 && uet.seconds >= 44 && uet.seconds <= 47,
          "ElapsedTime(unaligned) got %u+%u:%u:%u", uet.days, uet.hours, uet.minutes, uet.seconds);

    /* NULL / invalid pointer safety (Titania guardrail: never crash) */
    et.days = 7; et.hours = 8; et.minutes = 9; et.seconds = 10;
    fCalcEl(NULL, &et);
    CHECK(et.days == 0 && et.hours == 0 && et.minutes == 0 && et.seconds == 0,
          "ElapsedTime(NULL, &et) zeroes out safely");
    fCalcEl(&ftZero, NULL);
    fCalcEl(NULL, NULL);
    et.days = 5;
    fCalcEl((const FILETIME *)(uintptr_t)0x1000, &et);
    CHECK(et.days == 0 && et.hours == 0 && et.minutes == 0 && et.seconds == 0,
          "ElapsedTime(bad, &et) zeroes out safely");
}

static void test_form_and_parse_decorated(pFormDecorated fForm, pParseDecorated fParse)
{
    CHECK(offsetof(ASYNC_DEVICE_U4, ModemName) == 0x102, "ASYNC_DEVICE_U4.ModemName offset == 0x102");

    /* Form with both DeviceName and ModemName */
    ASYNC_DEVICE_U4 dev;
    memset(&dev, 0, sizeof(dev));
    wcscpy(dev.DeviceName, L"COM3");
    wcscpy(dev.ModemName, L"HayesModem");

    WCHAR out[256];
    wmemset(out, L'X', 256);
    SetLastError(0x55AA1234u);
    HRESULT hr = fForm(out, 256, &dev);
    CHECK(hr == S_OK && wcscmp(out, L"COM3 - HayesModem") == 0,
          "Form(COM3, HayesModem) hr=0x%lx out='%ls'", (unsigned long)hr, out);
    CHECK(GetLastError() == 0x55AA1234u, "Form preserves GLE");

    /* Form with empty ModemName -> DeviceName only */
    dev.ModemName[0] = 0;
    wmemset(out, L'X', 256);
    hr = fForm(out, 256, &dev);
    CHECK(hr == S_OK && wcscmp(out, L"COM3") == 0,
          "Form(COM3, empty) hr=0x%lx out='%ls'", (unsigned long)hr, out);

    /* Form with empty DeviceName and non-empty ModemName -> " - Modem0" */
    dev.DeviceName[0] = 0;
    wcscpy(dev.ModemName, L"Modem0");
    hr = fForm(out, 256, &dev);
    CHECK(hr == S_OK && wcscmp(out, L" - Modem0") == 0,
          "Form(empty, Modem0) hr=0x%lx out='%ls'", (unsigned long)hr, out);

    /* Form with both empty and cchOut == 1 -> S_OK, "" */
    dev.ModemName[0] = 0;
    out[0] = L'Z'; out[1] = L'Z';
    hr = fForm(out, 1, &dev);
    CHECK(hr == S_OK && out[0] == 0 && out[1] == L'Z', "Form(empty,empty,1) == S_OK");

    /* Truncation (STRSAFE_E_INSUFFICIENT_BUFFER == 0x8007007A) with NUL-terminated prefix */
    wcscpy(dev.DeviceName, L"COM3");
    wcscpy(dev.ModemName, L"HayesModem"); /* "COM3 - HayesModem" = 17 chars, needs 18 */
    wmemset(out, L'Q', 32);
    hr = fForm(out, 18, &dev);
    CHECK(hr == S_OK && wcscmp(out, L"COM3 - HayesModem") == 0, "Form exact fit 18");
    wmemset(out, L'Q', 32);
    hr = fForm(out, 17, &dev);
    CHECK(hr == (HRESULT)0x8007007Au && wcscmp(out, L"COM3 - HayesMode") == 0 && out[17] == L'Q',
          "Form trunc 17 hr=0x%lx out='%ls'", (unsigned long)hr, out);
    wmemset(out, L'Q', 32);
    hr = fForm(out, 8, &dev);
    CHECK(hr == (HRESULT)0x8007007Au && wcscmp(out, L"COM3 - ") == 0 && out[8] == L'Q',
          "Form trunc 8 hr=0x%lx out='%ls'", (unsigned long)hr, out);
    wmemset(out, L'Q', 32);
    hr = fForm(out, 1, &dev);
    CHECK(hr == (HRESULT)0x8007007Au && out[0] == 0 && out[1] == L'Q',
          "Form trunc 1 hr=0x%lx", (unsigned long)hr);

    /* Truncation on ModemName-empty path (StringCchCopyW) */
    dev.ModemName[0] = 0;
    wmemset(out, L'Q', 32);
    hr = fForm(out, 3, &dev);
    CHECK(hr == (HRESULT)0x8007007Au && wcscmp(out, L"CO") == 0 && out[3] == L'Q',
          "Form copy-only trunc 3 hr=0x%lx out='%ls'", (unsigned long)hr, out);

    /* Invalid parameters (STRSAFE_E_INVALID_PARAMETER == 0x80070057), buffer untouched */
    out[0] = L'K'; out[1] = 0;
    CHECK(fForm(out, 0, &dev) == (HRESULT)0x80070057u && out[0] == L'K', "Form(cch=0)");
    CHECK(fForm(out, 0x80000000u, &dev) == (HRESULT)0x80070057u && out[0] == L'K', "Form(cch=0x80000000)");
    CHECK(fForm(out, 0xFFFFFFFFu, &dev) == (HRESULT)0x80070057u && out[0] == L'K', "Form(cch=0xFFFFFFFF)");
    CHECK(fForm(NULL, 64, &dev) == (HRESULT)0x80070057u, "Form(NULL out)");
    CHECK(fForm(out, 64, NULL) == (HRESULT)0x80070057u && out[0] == L'K', "Form(NULL dev)");

    /* Aliasing: pOut == dev.DeviceName */
    wcscpy(dev.DeviceName, L"COM9");
    wcscpy(dev.ModemName, L"Modem9");
    hr = fForm(dev.DeviceName, 129, &dev);
    CHECK(hr == S_OK && wcscmp(dev.DeviceName, L"COM9 - Modem9") == 0,
          "Form(aliased) hr=0x%lx out='%ls'", (unsigned long)hr, dev.DeviceName);

    /* No artificial length cap: long ModemName > 200 chars in extended struct */
    struct { WCHAR DeviceName[129]; WCHAR ModemName[300]; } bigDev;
    memset(&bigDev, 0, sizeof(bigDev));
    wcscpy(bigDev.DeviceName, L"COM1");
    for (int i = 0; i < 240; i++) bigDev.ModemName[i] = L'M';
    bigDev.ModemName[240] = 0;
    WCHAR bigOut[320];
    hr = fForm(bigOut, 320, (const ASYNC_DEVICE_U4 *)&bigDev);
    CHECK(hr == S_OK && wcslen(bigOut) == 4 + 3 + 240 && wcsncmp(bigOut, L"COM1 - MMM", 10) == 0,
          "Form(long ModemName) hr=0x%lx len=%zu", (unsigned long)hr, wcslen(bigOut));

    /* ParseDecoratedAsyncDeviceName round-trip and edge cases (Win11 26100 disassembly exact) */
    ASYNC_DEVICE_U4 parsed;
    memset(&parsed, 0xAA, sizeof(parsed));
    fParse(L"COM3 - HayesModem", &parsed);
    CHECK(wcscmp(parsed.DeviceName, L"COM3") == 0 && wcscmp(parsed.ModemName, L"HayesModem") == 0,
          "Parse('COM3 - HayesModem') -> '%ls' / '%ls'", parsed.DeviceName, parsed.ModemName);

    /* Spaces inside ModemName are preserved verbatim */
    memset(&parsed, 0xAA, sizeof(parsed));
    fParse(L"COM1 - US Robotics 56K Fax", &parsed);
    CHECK(wcscmp(parsed.DeviceName, L"COM1") == 0 && wcscmp(parsed.ModemName, L"US Robotics 56K Fax") == 0,
          "Parse(spaces in modem) -> '%ls' / '%ls'", parsed.DeviceName, parsed.ModemName);

    /* Arbitrary non-space separator token */
    memset(&parsed, 0xAA, sizeof(parsed));
    fParse(L"COM2 --- FastModem", &parsed);
    CHECK(wcscmp(parsed.DeviceName, L"COM2") == 0 && wcscmp(parsed.ModemName, L"FastModem") == 0,
          "Parse('---') -> '%ls' / '%ls'", parsed.DeviceName, parsed.ModemName);

    /* Parenthesized string (matches Win11 probe: DeviceName='Modem0', ModemName='') */
    memset(&parsed, 0xAA, sizeof(parsed));
    fParse(L"Modem0 (COM1)", &parsed);
    CHECK(wcscmp(parsed.DeviceName, L"Modem0") == 0 && parsed.ModemName[0] == 0,
          "Parse('Modem0 (COM1)') -> '%ls' / '%ls'", parsed.DeviceName, parsed.ModemName);

    /* Double space (empty separator token) -> ModemName still extracted */
    memset(&parsed, 0xAA, sizeof(parsed));
    fParse(L"COM1  Modem0", &parsed);
    CHECK(wcscmp(parsed.DeviceName, L"COM1") == 0 && wcscmp(parsed.ModemName, L"Modem0") == 0,
          "Parse('COM1  Modem0') -> '%ls' / '%ls'", parsed.DeviceName, parsed.ModemName);

    /* Leading space -> DeviceName='', ModemName='Modem0' */
    memset(&parsed, 0xAA, sizeof(parsed));
    fParse(L" - Modem0", &parsed);
    CHECK(parsed.DeviceName[0] == 0 && wcscmp(parsed.ModemName, L"Modem0") == 0,
          "Parse(' - Modem0') -> '%ls' / '%ls'", parsed.DeviceName, parsed.ModemName);

    /* No space / trailing space / separator only / empty string -> ModemName NUL-terminated empty */
    const WCHAR *singleCases[] = { L"COM1", L"COM1 ", L"COM1 -", L"COM1 - " };
    for (size_t i = 0; i < sizeof(singleCases) / sizeof(singleCases[0]); i++) {
        memset(&parsed, 0xAA, sizeof(parsed));
        fParse(singleCases[i], &parsed);
        CHECK(wcscmp(parsed.DeviceName, L"COM1") == 0 && parsed.ModemName[0] == 0,
              "Parse('%ls') -> '%ls' / '%ls'", singleCases[i], parsed.DeviceName, parsed.ModemName);
    }
    memset(&parsed, 0xAA, sizeof(parsed));
    fParse(L"", &parsed);
    CHECK(parsed.DeviceName[0] == 0 && parsed.ModemName[0] == 0, "Parse('')");

    /* Overlong DeviceName (>128 chars) clamped safely without clobbering ModemName at +0x102 */
    WCHAR overlong[200];
    for (int i = 0; i < 160; i++) overlong[i] = L'A';
    wcscpy(overlong + 160, L" - SafeModem");
    memset(&parsed, 0xAA, sizeof(parsed));
    fParse(overlong, &parsed);
    CHECK(wcslen(parsed.DeviceName) == 128 && parsed.DeviceName[0] == L'A' && parsed.DeviceName[127] == L'A' &&
          wcscmp(parsed.ModemName, L"SafeModem") == 0,
          "Parse(overlong dev) len=%zu modem='%ls'", wcslen(parsed.DeviceName), parsed.ModemName);

    /* Aliasing: pDecorated == parsed.DeviceName */
    memset(&parsed, 0, sizeof(parsed));
    wcscpy(parsed.DeviceName, L"COM7 - AliasModem");
    fParse(parsed.DeviceName, &parsed);
    CHECK(wcscmp(parsed.DeviceName, L"COM7") == 0 && wcscmp(parsed.ModemName, L"AliasModem") == 0,
          "Parse(aliased) -> '%ls' / '%ls'", parsed.DeviceName, parsed.ModemName);

    /* NULL safety */
    fParse(NULL, &parsed);
    fParse(L"COM1 - M", NULL);
    fParse(NULL, NULL);
}

int main(void)
{
    HMODULE hm = LoadLibraryA("utildll.dll");
    CHECK(hm != NULL, "LoadLibraryA(utildll.dll) gle=%lu", GetLastError());
    if (!hm) return 1;

    pCalculateDiffTime fDiff = (pCalculateDiffTime)(void *)GetProcAddress(hm, "CalculateDiffTime");
    pCalculateElapsedTime fCalcEl = (pCalculateElapsedTime)(void *)GetProcAddress(hm, "CalculateElapsedTime");
    pFormDecorated fForm = (pFormDecorated)(void *)GetProcAddress(hm, "FormDecoratedAsyncDeviceName");
    pParseDecorated fParse = (pParseDecorated)(void *)GetProcAddress(hm, "ParseDecoratedAsyncDeviceName");
    CHECK(fDiff && fCalcEl && fForm && fParse, "utildll exports resolved");
    if (!fDiff || !fCalcEl || !fForm || !fParse) return 1;

#if defined(__i386__)
    {
        FILETIME zft = { 0, 0 };
        ELAPSEDTIME_U4 et = { 1, 2, 3, 4 };
        ASYNC_DEVICE_U4 dev;
        memset(&dev, 0, sizeof(dev));
        wcscpy(dev.DeviceName, L"COM1");
        wcscpy(dev.ModemName, L"M");
        WCHAR buf[16] = { 0 };
        unsigned eax = 0;

        /* CalculateDiffTime: @16 (4 words: two 64-bit args, 10^7 ns -> 1 s) */
        const unsigned a_diff[4] = { 0u, 0u, 10000000u, 0u };
        int d1 = abi32_esp_drift((const void *)fDiff, a_diff, 4, 0, &eax);
        CHECK(d1 == 0 && eax == 1u, "i386 CalculateDiffTime @16 drift=%d eax=%u", d1, eax);

        /* CalculateElapsedTime: @8 (2 words) */
        const unsigned a_el[2] = { (unsigned)(uintptr_t)&zft, (unsigned)(uintptr_t)&et };
        int d2 = abi32_esp_drift((const void *)fCalcEl, a_el, 2, 0, NULL);
        CHECK(d2 == 0 && et.days == 0 && et.seconds == 0, "i386 CalculateElapsedTime @8 drift=%d", d2);

        /* FormDecoratedAsyncDeviceName: @12 (3 words) */
        const unsigned a_form[3] = { (unsigned)(uintptr_t)buf, 16u, (unsigned)(uintptr_t)&dev };
        eax = 0xDEADBEEFu;
        int d3 = abi32_esp_drift((const void *)fForm, a_form, 3, 0, &eax);
        CHECK(d3 == 0 && eax == 0u && wcscmp(buf, L"COM1 - M") == 0,
              "i386 FormDecoratedAsyncDeviceName @12 drift=%d hr=0x%x", d3, eax);

        /* ParseDecoratedAsyncDeviceName: @8 (2 words) */
        memset(&dev, 0xAA, sizeof(dev));
        const unsigned a_parse[2] = { (unsigned)(uintptr_t)L"COM2 - M2", (unsigned)(uintptr_t)&dev };
        int d4 = abi32_esp_drift((const void *)fParse, a_parse, 2, 0, NULL);
        CHECK(d4 == 0 && wcscmp(dev.DeviceName, L"COM2") == 0 && wcscmp(dev.ModemName, L"M2") == 0,
              "i386 ParseDecoratedAsyncDeviceName @8 drift=%d", d4);
    }
#endif

    test_calculate_diff_time(fDiff);
    test_calculate_elapsed_time(fCalcEl);
    test_form_and_parse_decorated(fForm, fParse);

    FreeLibrary(hm);
    printf("test_undoc_u4_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_UNDOC_U4_1440 OK\n");
    return g_fail ? 1 : 0;
}
