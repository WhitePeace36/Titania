/*
 * Pass-2 Wave R20 Win11 10.0.26100 parity regression test:
 *   - #95 utildll!ElapsedTimeString returns 0 (ERROR_SUCCESS), not string length,
 *         while formatting bit-identical strings across days/hours/minutes/seconds & truncation.
 *   - #95 utildll!CachedGetUserFromSid(NULL / invalid / unmapped SID) writes L"(unknown)"
 *         and sets *pcchUserName = 9; valid SID lookup + cache hit preserved.
 *   - #96 shlwapi!StrFormatByteSizeW / StrFormatKBSizeW formatting parity across locale decimals.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdint.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT days;
    USHORT hours;
    USHORT minutes;
    USHORT seconds;
} ELAPSED_T;

typedef USHORT (WINAPI *pElapsedTimeString)(const ELAPSED_T *, BOOL, WCHAR *, USHORT);
typedef BOOL   (WINAPI *pGetUserFromSid)(const void *, WCHAR *, ULONG *);
typedef void   (WINAPI *pCachedGetUserFromSid)(const void *, WCHAR *, ULONG *);

static void test_utildll(void)
{
    HMODULE h = LoadLibraryA("utildll.dll");
    CHECK(h != NULL, "LoadLibraryA(utildll.dll) failed (%lu)", GetLastError());
    if (!h) return;

    pElapsedTimeString fElStr = (pElapsedTimeString)(void *)GetProcAddress(h, "ElapsedTimeString");
    pGetUserFromSid fGetUser = (pGetUserFromSid)(void *)GetProcAddress(h, "GetUserFromSid");
    pCachedGetUserFromSid fCached = (pCachedGetUserFromSid)(void *)GetProcAddress(h, "CachedGetUserFromSid");
    CHECK(fElStr && fGetUser && fCached, "utildll exports missing");
    if (!fElStr || !fGetUser || !fCached) return;

    /* 1. ElapsedTimeString: returns 0 (ERROR_SUCCESS) on Win11 26100, formats identically */
    WCHAR buf[64];
    ELAPSED_T e1 = { 1, 2, 3, 4 };
    memset(buf, 0xCC, sizeof(buf));
    USHORT r = fElStr(&e1, TRUE, buf, 64);
    CHECK(r == 0 && wcscmp(buf, L"1+02:03:04") == 0,
          "ElapsedTimeString(1+02:03:04) r=%u buf='%ls'", (unsigned)r, buf);

    memset(buf, 0xCC, sizeof(buf));
    r = fElStr(&e1, FALSE, buf, 64);
    CHECK(r == 0 && wcscmp(buf, L"1+02:03") == 0,
          "ElapsedTimeString(1+02:03) r=%u buf='%ls'", (unsigned)r, buf);

    ELAPSED_T e2 = { 0, 5, 9, 7 };
    r = fElStr(&e2, TRUE, buf, 64);
    CHECK(r == 0 && wcscmp(buf, L"5:09:07") == 0,
          "ElapsedTimeString(5:09:07) r=%u buf='%ls'", (unsigned)r, buf);

    r = fElStr(&e2, FALSE, buf, 64);
    CHECK(r == 0 && wcscmp(buf, L"5:09") == 0,
          "ElapsedTimeString(5:09) r=%u buf='%ls'", (unsigned)r, buf);

    ELAPSED_T e0 = { 0, 0, 0, 0 };
    r = fElStr(&e0, FALSE, buf, 64);
    CHECK(r == 0 && wcscmp(buf, L"0:00") == 0,
          "ElapsedTimeString(0:00) r=%u buf='%ls'", (unsigned)r, buf);

    ELAPSED_T emax = { 65535, 23, 59, 59 };
    r = fElStr(&emax, TRUE, buf, 64);
    CHECK(r == 0 && wcscmp(buf, L"65535+23:59:59") == 0,
          "ElapsedTimeString(max) r=%u buf='%ls'", (unsigned)r, buf);

    /* Truncation & canary check */
    WCHAR small_buf[8];
    for (int i = 0; i < 8; i++) small_buf[i] = 0x5A5A;
    r = fElStr(&e1, TRUE, small_buf, 5);
    CHECK(r == 0 && wcscmp(small_buf, L"1+02") == 0 && small_buf[5] == 0x5A5A,
          "ElapsedTimeString(trunc) r=%u buf='%ls' guard=0x%04x",
          (unsigned)r, small_buf, (unsigned)small_buf[5]);

    /* Guardrails: NULL / 0-cap / unwritable */
    SetLastError(0);
    r = fElStr(NULL, TRUE, buf, 64);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "ElapsedTimeString(NULL) r=%u gle=%lu", (unsigned)r, GetLastError());
    SetLastError(0);
    r = fElStr(&e1, TRUE, NULL, 64);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "ElapsedTimeString(NULL buf) r=%u gle=%lu", (unsigned)r, GetLastError());
    SetLastError(0);
    r = fElStr(&e1, TRUE, buf, 0);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "ElapsedTimeString(cap=0) r=%u gle=%lu", (unsigned)r, GetLastError());

    /* 2. CachedGetUserFromSid: NULL / invalid / unmapped SID -> L"(unknown)", *pcchUserName = 9 */
    WCHAR ubuf[128];
    ULONG cch = 128;
    memset(ubuf, 0xCC, sizeof(ubuf));
    fCached(NULL, ubuf, &cch);
    CHECK(cch == 9 && wcscmp(ubuf, L"(unknown)") == 0,
          "CachedGetUserFromSid(NULL) cch=%lu buf='%ls'", (unsigned long)cch, ubuf);

    /* Invalid SID revision */
    const BYTE bad_sid[12] = { 0, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
    cch = 128;
    memset(ubuf, 0xCC, sizeof(ubuf));
    fCached(bad_sid, ubuf, &cch);
    CHECK(cch == 9 && wcscmp(ubuf, L"(unknown)") == 0,
          "CachedGetUserFromSid(bad rev) cch=%lu buf='%ls'", (unsigned long)cch, ubuf);

    /* Valid-format unmapped SID: S-1-5-21-999-998-997-99999 */
    const BYTE unmapped_sid[28] = {
        1, 5, 0, 0, 0, 0, 0, 5,
        21, 0, 0, 0,
        0xE7, 0x03, 0, 0,
        0xE6, 0x03, 0, 0,
        0xE5, 0x03, 0, 0,
        0x9F, 0x86, 0x01, 0
    };
    cch = 128;
    memset(ubuf, 0xCC, sizeof(ubuf));
    fCached(unmapped_sid, ubuf, &cch);
    CHECK(cch == 9 && wcscmp(ubuf, L"(unknown)") == 0,
          "CachedGetUserFromSid(unmapped) cch=%lu buf='%ls'", (unsigned long)cch, ubuf);

    /* Insufficient buffer & NULL buffer size query for NULL SID -> need = 10 */
    cch = 5;
    fCached(NULL, ubuf, &cch);
    CHECK(cch == 10, "CachedGetUserFromSid(NULL, small) cch=%lu", (unsigned long)cch);
    cch = 128;
    fCached(NULL, NULL, &cch);
    CHECK(cch == 10, "CachedGetUserFromSid(NULL, NULL buf) cch=%lu", (unsigned long)cch);

    /* Valid SID (S-1-5-18 LocalSystem): matches GetUserFromSid + cache hit */
    const BYTE sys_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
    WCHAR sys_ref[128] = { 0 }, sys_c1[128] = { 0 }, sys_c2[128] = { 0 };
    ULONG ref_cch = 128, c1_cch = 128, c2_cch = 128;
    CHECK(fGetUser(sys_sid, sys_ref, &ref_cch) && ref_cch > 0, "GetUserFromSid(SYSTEM)");
    fCached(sys_sid, sys_c1, &c1_cch);
    fCached(sys_sid, sys_c2, &c2_cch);
    CHECK(c1_cch == ref_cch && wcscmp(sys_c1, sys_ref) == 0,
          "CachedGetUserFromSid(SYSTEM miss) cch=%lu '%ls'", (unsigned long)c1_cch, sys_c1);
    CHECK(c2_cch == ref_cch && wcscmp(sys_c2, sys_ref) == 0,
          "CachedGetUserFromSid(SYSTEM hit) cch=%lu '%ls'", (unsigned long)c2_cch, sys_c2);

    /* Guardrails: NULL pcchUserName, unwritable pUserName */
    fCached(NULL, ubuf, NULL);
    cch = 128;
    fCached(NULL, (WCHAR *)(uintptr_t)0x1000, &cch);
}

static void test_shlwapi_byte_size(void)
{
    WCHAR dec_buf[8] = { 0 };
    WCHAR dec = L'.';
    if (GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, dec_buf, 8) > 1)
        dec = dec_buf[0];

    static const struct {
        LONGLONG n;
        const WCHAR *pre;
        const WCHAR *post;
    } cases[] = {
        { 1536LL,      L"1",  L"50 KB" },
        { 35241984LL,  L"33", L"6 MB"  },
        { 6337536LL,   L"6",  L"04 MB" },
        { 14729216LL,  L"14", L"0 MB"  },
        { 75810816LL,  L"72", L"2 MB"  },
        { 1024LL,      L"1",  L"00 KB" },
        { 1024000LL,   L"0",  L"97 MB" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WCHAR got[64] = { 0 }, exp[64] = { 0 };
        _snwprintf(exp, 64, L"%ls%lc%ls", cases[i].pre, dec, cases[i].post);
        exp[63] = 0;
        CHECK(StrFormatByteSizeW(cases[i].n, got, 64) == got && wcscmp(got, exp) == 0,
              "StrFormatByteSizeW(%lld) got='%ls' exp='%ls'",
              (long long)cases[i].n, got, exp);
    }

    WCHAR kb[64] = { 0 };
    CHECK(StrFormatKBSizeW(20480LL, kb, 64) == kb && wcscmp(kb, L"20 KB") == 0,
          "StrFormatKBSizeW(20480) got='%ls'", kb);
    CHECK(StrFormatByteSizeW(1023LL, kb, 64) == kb && wcscmp(kb, L"1023 bytes") == 0,
          "StrFormatByteSizeW(1023) got='%ls'", kb);
    CHECK(StrFormatByteSizeW(1023999LL, kb, 64) == kb && wcscmp(kb, L"999 KB") == 0,
          "StrFormatByteSizeW(1023999) got='%ls'", kb);
}

int main(void)
{
    test_utildll();
    test_shlwapi_byte_size();
    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_R20_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_FUZZ_R20_1440 OK\n");
    return 0;
}
