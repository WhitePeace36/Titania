/*
 * sweep64_oracle.c - Sweep Pack 64: Kernel32-Console/Path/Locale/Timezone/ComCtl32 Fuzzer #30
 *
 * Stateful multi-step fuzzing of kernel32 NLS/time/path/atom/heap services and comctl32 containers
 * (200 x 5 = 1,000 steps):
 *   1. fuzz.loc_nls    (200 steps): LocaleNameToLCID/LCIDToLocaleName, GetLocaleInfoEx (no user overrides),
 *                                   CompareStringEx/CompareStringOrdinal/FindNLSStringEx, LCMapStringEx casing
 *                                   and sort-key consistency, MultiByteToWideChar/WideCharToMultiByte on
 *                                   UTF-8/1252/932 (CP_ACP only with ASCII) incl. malformed UTF-8
 *   2. fuzz.tz_time    (200 steps): SystemTimeToFileTime/FileTimeToSystemTime (invalid dates), DOS date/time,
 *                                   CompareFileTime, SystemTimeToTzSpecificLocalTime/TzSpecificLocalTimeToSystemTime
 *                                   with fixed TIME_ZONE_INFORMATION (never the host zone), GetDateFormatEx/
 *                                   GetTimeFormatEx for en-US/invariant with LOCALE_NOUSEROVERRIDE
 *   3. fuzz.k32_path   (200 steps): GetFullPathNameW on host-independent inputs, Get{Long,Short}PathNameW round
 *                                   trips, SearchPathW, private environment variables, private-profile INI
 *                                   strings/ints/sections/structs, file attributes, GetTempFileNameW
 *   4. fuzz.comctl_dpa (200 steps): comctl32 DPA (insert/get/set/delete/sort/search/clone), DSA
 *                                   (insert/get/set/delete) and ImageList (create/add/count/copy/remove)
 *   5. fuzz.k32_misc   (200 steps): global/local atoms, FLS slots with callback counter, private heaps
 *                                   (HEAP_ZERO_MEMORY, re-allocation, invalid sizes) and shell32
 *                                   CommandLineToArgvW on 20 quote/backslash cases
 *
 * Static imports: ONLY kernel32.dll + CRT (comctl32/gdi32/shell32 via LoadLibraryA/GetProcAddress). Each step
 * reseeds the RNG from (domain seed, step), so a missing DLL or export only changes that step's row. Only
 * deterministic fields are logged (results, GLE, invariants, content hashes); never pointers, handles, atoms
 * or FLS indexes, paths, host time zone/locale or timestamps. Temp files live under %TEMP%\tt64_dir.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Per-step reseed: a step's draws never depend on which APIs earlier steps found. */
static void reseed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending the
 * pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW uses a
 * first-chance VEH + longjmp. The inner one-pass loop keeps `continue` in step bodies working. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c)) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

typedef void (*VFN)(void);
static VFN gp(HMODULE m, const char *n) { return m ? (VFN)GetProcAddress(m, n) : NULL; }

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    while (n--) { h ^= *b++; h *= 16777619u; }
    return h;
}
static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }
static uint32_t fnv_wn(const WCHAR *s, int n) { return n > 0 ? fnv(s, (size_t)n * sizeof(WCHAR)) : 0; }

static WCHAR g_tmpw[MAX_PATH];

static BOOL put_file(const WCHAR *p, const void *d, DWORD n)
{
    DWORD w = 0;
    BOOL ok;
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(h, d, n, &w, NULL) && w == n;
    CloseHandle(h);
    return ok;
}

static uint32_t file_hash(const WCHAR *p, DWORD *len)
{
    static unsigned char buf[16384];
    DWORD r = 0;
    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    *len = (DWORD)-1;
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(h, buf, sizeof(buf), &r, NULL)) r = 0;
    CloseHandle(h);
    *len = r;
    return fnv(buf, r);
}

/* =========================================================================
 * DOMAIN 1: locales, NLS comparison/mapping and code pages (200 steps)
 * ========================================================================= */
static const WCHAR *const kLoc[8] = { L"en-US", L"de-DE", L"ja-JP", L"zh-CN", L"", L"tr-TR", L"en", L"x-invalid!" };
static const WCHAR *const kCmpA[12] = { L"abc", L"file10", L"stra\u00DFe", L"\x00E9", L"co-op", L"", L"\x0130", L"\x00C4",
                                        L"\xFB01", L"\xFF11\xFF12", L"\x30AB", L"Zebra" };
static const WCHAR *const kCmpB[12] = { L"ABC", L"file9", L"STRASSE", L"e", L"coop", L"a", L"i", L"A", L"fi", L"12",
                                        L"\x304B", L"apple" };
static const WCHAR *const kMapSrc[5] = { L"Istanbul \x0131i \x0130I", L"stra\u00DFe \x01C5", L"Hello \x30AB\x30BF\x30AB\x30CA",
                                         L"\xFF21\xFF22\xFF23\xFF11\xFF12\xFF13", L"\x00C0\x00C9\x00CE\x00F5\x00FC" };
static const struct { const char *s; int n; } kMb[11] = {
    { "hello", 5 }, { "h\xC3\xA9llo \xE2\x82\xAC", 10 }, { "\xC0\xAF", 2 }, { "\xED\xA0\x80", 3 }, { "\xE2\x82", 2 },
    { "\xFF", 1 }, { "\xF0\x9F\x98\x80", 4 }, { "\xF4\x90\x80\x80", 4 }, { "\x82\xA0\x82\xA2", 4 }, { "\x82", 1 },
    { "\x80\x81\x8D", 3 }
};
static const WCHAR *const kWc[7] = { L"hello", L"h\x00E9llo \x20AC", L"\xD800", L"x\xDC00y", L"\xD83D\xDE00", L"\x3042\x3044",
                                     L"\x0101\x00E9" };

static void fuzz_loc_nls(void)
{
    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200], e[16];
        snprintf(k, sizeof(k), "fuzz.loc_nls.%03d", step);
        reseed(0x4C4F434E4C533634ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(10);
        uint32_t a = rng_u32(12);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(8);
        uint32_t d = rng_u32(4);
        WCHAR buf[256];
        long r = 0;
        DWORD gle = 0;
        snprintf(ex, sizeof(ex), "-");
        memset(buf, 0, sizeof(buf));
        SetLastError(0);

        if (op == 0) {
            DWORD fl = d & 1 ? 0x08000000u /* LOCALE_ALLOW_NEUTRAL_NAMES */ : 0;
            LCID id = LocaleNameToLCID(kLoc[b], fl);
            gle = GetLastError();
            int n = id ? LCIDToLocaleName(id, buf, 85, fl) : 0;
            r = (long)id;
            snprintf(val, sizeof(val), "name2lcid:%u:%lX", b, (unsigned long)fl);
            snprintf(ex, sizeof(ex), "back=%d:h=%08X", n, fnv_wn(buf, n));
        } else if (op == 1) {
            static const LCID kId[8] = { 0x409, 0x407, 0x411, 0x804, 0x7F, 0x41F, 0x9999, 0x9 };
            static const int kBs[3] = { 0, 3, 85 };
            DWORD fl = d & 1 ? 0x08000000u : 0;
            int bs = kBs[c % 3];
            r = LCIDToLocaleName(kId[b], bs ? buf : NULL, bs, fl);
            gle = GetLastError();
            snprintf(val, sizeof(val), "lcid2name:%lX:%d:%lX", (unsigned long)kId[b], bs, (unsigned long)fl);
            snprintf(ex, sizeof(ex), "h=%08X", bs && r > 0 ? fnv_wn(buf, (int)r) : 0);
        } else if (op == 2) {
            static const LCTYPE kTy[9] = { 0x59, 0x5A, 0x0B, 0x1004, 0x5C, 0x1001, 0x20001004, 0x67, 0xFFFF };
            static const int kBs[3] = { 0, 2, 64 };
            LCTYPE ty = kTy[a % 9] | LOCALE_NOUSEROVERRIDE;
            int bs = kBs[c % 3];
            r = GetLocaleInfoEx(kLoc[b], ty, bs ? buf : NULL, bs);
            gle = GetLastError();
            snprintf(val, sizeof(val), "info:%u:%lX:%d", b, (unsigned long)kTy[a % 9], bs);
            snprintf(ex, sizeof(ex), "h=%08X", bs && r > 0 ? fnv_wn(buf, (int)r) : 0);
        } else if (op == 3) {
            static const DWORD kFl[8] = { 0, 1, 0x10, 8, 2, 0x20000, 0x10000, 0x80000000u };
            static const uint32_t kL[6] = { 0, 1, 2, 4, 5, 7 };
            uint32_t li = kL[d + (c & 1) * 2];
            r = CompareStringEx(kLoc[li], kFl[c], kCmpA[a], -1, kCmpB[a], -1, NULL, NULL, 0);
            gle = GetLastError();
            snprintf(val, sizeof(val), "cmp:%u:%u:%lX", li, a, (unsigned long)kFl[c]);
        } else if (op == 4) {
            int n1 = d == 3 ? 2 : -1;
            r = CompareStringOrdinal(kCmpA[a], n1, kCmpB[a], -1, (BOOL)(c & 1));
            gle = GetLastError();
            snprintf(val, sizeof(val), "ordinal:%u:%d:%u", a, n1, c & 1);
        } else if (op == 5) {
            static const WCHAR *const kVal[7] = { L"hello", L"WORLD", L"o", L"STRASSE", L"", L"xyz", L"Hello World" };
            static const DWORD kPos[5] = { 0x400000, 0x800000, 0x100000, 0x200000, 0xC00000 };
            static const DWORD kCase[3] = { 0, 1, 0x10 };
            DWORD fl = kPos[a % 5] | kCase[c % 3];
            int found = -7;
            r = FindNLSStringEx(kLoc[d == 3 ? 1 : 0], fl, L"Hello World, hello WORLD stra\u00DFe", -1, kVal[b % 7], -1, &found,
                                NULL, NULL, 0);
            gle = GetLastError();
            snprintf(val, sizeof(val), "find:%u:%u:%lX", d == 3, b % 7, (unsigned long)fl);
            snprintf(ex, sizeof(ex), "found=%d", found);
        } else if (op == 6) {
            static const DWORD kMap[8] = { 0x200, 0x100, 0x1000200, 0x1000100, 0x100000, 0x800000, 0x400000, 0x300 };
            static const uint32_t kL[4] = { 0, 5, 2, 4 };
            int bs = c == 0 ? 0 : 256;
            r = LCMapStringEx(kLoc[kL[d]], kMap[b], kMapSrc[a % 5], -1, bs ? buf : NULL, bs, NULL, NULL, 0);
            gle = GetLastError();
            snprintf(val, sizeof(val), "map:%u:%lX:%u:%d", kL[d], (unsigned long)kMap[b], a % 5, bs);
            snprintf(ex, sizeof(ex), "h=%08X", bs && r > 0 ? fnv_wn(buf, (int)r) : 0);
        } else if (op == 7) {
            static const DWORD kFl[3] = { 0, 1, 0x1000 };
            static unsigned char k1[512], k2[512];
            uint32_t i2 = (a + 1 + c) % 12;
            DWORD fl = kFl[d % 3];
            int n1 = LCMapStringEx(kLoc[b % 3], LCMAP_SORTKEY | fl, kCmpA[a], -1, (LPWSTR)k1, sizeof(k1), NULL, NULL, 0);
            int n2 = LCMapStringEx(kLoc[b % 3], LCMAP_SORTKEY | fl, kCmpB[i2], -1, (LPWSTR)k2, sizeof(k2), NULL, NULL, 0);
            int cm = CompareStringEx(kLoc[b % 3], fl, kCmpA[a], -1, kCmpB[i2], -1, NULL, NULL, 0);
            gle = GetLastError();
            int ks = n1 > 0 && n2 > 0 ? strcmp((const char *)k1, (const char *)k2) : 9;
            ks = ks < 0 ? -1 : ks > 0 ? (ks == 9 ? 9 : 1) : 0;
            r = cm;
            snprintf(val, sizeof(val), "sortkey:%u:%u:%u:%lX", b % 3, a, i2, (unsigned long)fl);
            snprintf(ex, sizeof(ex), "len=%d,%d:key=%d:consistent=%d", n1 > 0, n2 > 0, ks, ks != 9 && ks + 2 == cm);
        } else if (op == 8) {
            static const UINT kCp[4] = { CP_UTF8, 1252, 932, CP_ACP };
            static const DWORD kFl[3] = { 0, MB_ERR_INVALID_CHARS, MB_PRECOMPOSED };
            static const int kBs[3] = { 0, 2, 64 };
            uint32_t si = d == 3 ? 0 : a % 11; /* CP_ACP only with ASCII: the host ANSI code page varies */
            int bs = kBs[b % 3];
            DWORD fl = d == 3 ? 0 : kFl[c % 3]; /* flag rules differ when the ANSI code page is UTF-8 */
            r = MultiByteToWideChar(kCp[d], fl, kMb[si].s, kMb[si].n, bs ? buf : NULL, bs);
            gle = GetLastError();
            snprintf(val, sizeof(val), "mb2wc:%u:%u:%lX:%d", kCp[d], si, (unsigned long)fl, bs);
            snprintf(ex, sizeof(ex), "h=%08X", bs && r > 0 ? fnv_wn(buf, (int)r) : 0);
        } else {
            static const UINT kCp[4] = { CP_UTF8, 1252, 932, CP_ACP };
            static const DWORD kFl[4] = { 0, 0x80 /* WC_ERR_INVALID_CHARS */, 0x400 /* WC_NO_BEST_FIT_CHARS */, 0x200 };
            static const int kBs[3] = { 0, 2, 64 };
            char mb[64];
            BOOL used = 7;
            uint32_t si = d == 3 ? 0 : a % 7;
            int bs = kBs[b % 3];
            int dc = (c & 4) != 0 && d != 3; /* default-char rules differ when the ANSI code page is UTF-8 */
            DWORD fl = d == 3 ? 0 : kFl[c & 3];
            memset(mb, 0, sizeof(mb));
            r = WideCharToMultiByte(kCp[d], fl, kWc[si], -1, bs ? mb : NULL, bs, dc ? "#" : NULL, dc ? &used : NULL);
            gle = GetLastError();
            snprintf(val, sizeof(val), "wc2mb:%u:%u:%lX:%d:%d", kCp[d], si, (unsigned long)fl, bs, dc);
            snprintf(ex, sizeof(ex), "used=%d:h=%08X", (int)used, bs && r > 0 ? fnv(mb, (size_t)r) : 0);
        }
        snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%ld", r);
        }
        emit(k, val, e, ex);
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 2: SYSTEMTIME/FILETIME/DOS time math, explicit time zones, date/time formats (200 steps)
 * ========================================================================= */
static void mk_tz(TIME_ZONE_INFORMATION *tz, LONG bias, LONG dbias, WORD sy, WORD sm, WORD sd, WORD sh, WORD dy, WORD dm,
                  WORD dd, WORD dh)
{
    memset(tz, 0, sizeof(*tz));
    tz->Bias = bias;
    tz->DaylightBias = dbias;
    tz->StandardDate.wYear = sy; tz->StandardDate.wMonth = sm; tz->StandardDate.wDay = sd; tz->StandardDate.wHour = sh;
    tz->DaylightDate.wYear = dy; tz->DaylightDate.wMonth = dm; tz->DaylightDate.wDay = dd; tz->DaylightDate.wHour = dh;
}

static ULONGLONG ft64(const FILETIME *f) { return ((ULONGLONG)f->dwHighDateTime << 32) | f->dwLowDateTime; }

static int st_eq(const SYSTEMTIME *x, const SYSTEMTIME *y)
{
    return x->wYear == y->wYear && x->wMonth == y->wMonth && x->wDay == y->wDay && x->wHour == y->wHour &&
           x->wMinute == y->wMinute && x->wSecond == y->wSecond && x->wMilliseconds == y->wMilliseconds;
}

static void st_str(char *o, size_t n, const SYSTEMTIME *s)
{
    snprintf(o, n, "%u-%u-%u_%u:%u:%u.%u/%u", s->wYear, s->wMonth, s->wDay, s->wHour, s->wMinute, s->wSecond,
             s->wMilliseconds, s->wDayOfWeek);
}

static void fuzz_tz_time(void)
{
    TIME_ZONE_INFORMATION tz[7];
    mk_tz(&tz[0], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);                  /* UTC, no DST */
    mk_tz(&tz[1], -60, -60, 0, 10, 5, 3, 0, 3, 5, 2);             /* CET/CEST */
    mk_tz(&tz[2], 480, -60, 0, 11, 1, 2, 0, 3, 2, 2);             /* PST/PDT */
    mk_tz(&tz[3], -600, -60, 0, 4, 1, 3, 0, 10, 1, 2);            /* AEST/AEDT (southern hemisphere) */
    mk_tz(&tz[4], -330, 0, 0, 0, 0, 0, 0, 0, 0, 0);               /* +05:30, no DST */
    mk_tz(&tz[5], 300, -60, 2024, 11, 3, 2, 2024, 3, 10, 2);      /* absolute-date rules */
    mk_tz(&tz[6], -60, -60, 0, 13, 5, 3, 0, 3, 9, 2);             /* invalid rule months/weeks */

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200], e[16], s1[48], s2[48];
        snprintf(k, sizeof(k), "fuzz.tz_time.%03d", step);
        reseed(0x545A54494D453634ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(8);
        uint32_t a = rng_u32(14);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(8);
        uint32_t r1 = rng_u32(10000), r2 = rng_u32(15), r3 = rng_u32(33), r4 = rng_u32(26);
        uint32_t r5 = rng_u32(62), r6 = rng_u32(62), r7 = rng_u32(1002), r8 = rng_u32(8);
        uint64_t big = rng_next();
        SYSTEMTIME st, st2;
        FILETIME ft, ft2;
        long r = 0;
        DWORD gle = 0;
        snprintf(ex, sizeof(ex), "-");
        memset(&st, 0, sizeof(st));
        memset(&st2, 0, sizeof(st2));
        memset(&ft, 0, sizeof(ft));
        if (c < 5) {
            st.wYear = (WORD)(1601 + r1 % 8399); st.wMonth = (WORD)(1 + r2 % 12); st.wDay = (WORD)(1 + r3 % 28);
            st.wHour = (WORD)(r4 % 24); st.wMinute = (WORD)(r5 % 60); st.wSecond = (WORD)(r6 % 60); st.wMilliseconds = (WORD)(r7 % 1000);
        } else {
            static const WORD kYr[8] = { 1600, 1601, 1980, 2023, 2024, 9999, 30827, 30828 };
            st.wYear = kYr[r1 % 8]; st.wMonth = (WORD)r2; st.wDay = (WORD)r3; st.wHour = (WORD)r4;
            st.wMinute = (WORD)r5; st.wSecond = (WORD)r6; st.wMilliseconds = (WORD)r7;
        }
        st.wDayOfWeek = (WORD)r8;
        SetLastError(0);

        if (op == 0 || op == 1) {
            static const WORD kD[13][3] = { { 2023, 2, 29 }, { 2024, 2, 29 }, { 2023, 13, 1 }, { 2023, 1, 32 }, { 2023, 4, 31 },
                                            { 1600, 12, 31 }, { 1601, 1, 1 }, { 30827, 12, 31 }, { 30828, 9, 14 },
                                            { 2100, 2, 29 }, { 2000, 2, 29 }, { 2023, 0, 10 }, { 2023, 6, 0 } };
            if (op == 1) {
                st.wYear = kD[a % 13][0]; st.wMonth = kD[a % 13][1]; st.wDay = kD[a % 13][2];
                st.wHour = (WORD)(b == 0 ? 24 : 23); st.wMinute = 59; st.wSecond = (WORD)(b == 1 ? 60 : 59); st.wMilliseconds = 999;
            }
            r = SystemTimeToFileTime(&st, &ft);
            gle = GetLastError();
            BOOL bk = r ? FileTimeToSystemTime(&ft, &st2) : FALSE;
            st_str(s1, sizeof(s1), &st);
            snprintf(val, sizeof(val), "st2ft:%s", s1);
            snprintf(ex, sizeof(ex), "ft=%08lX%08lX:back=%d:eq=%d:dow=%u", (unsigned long)ft.dwHighDateTime,
                     (unsigned long)ft.dwLowDateTime, bk, bk && st_eq(&st, &st2), st2.wDayOfWeek);
        } else if (op == 2) {
            static const ULONGLONG kFt[6] = { 0, 1, 0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL,
                                              0x01D9000000000000ULL };
            ULONGLONG v = b < 6 ? kFt[b] : b == 6 ? (big & 0x0FFFFFFFFFFFFFFFULL) : (big | 0x8000000000000000ULL);
            ft.dwLowDateTime = (DWORD)v;
            ft.dwHighDateTime = (DWORD)(v >> 32);
            r = FileTimeToSystemTime(&ft, &st2);
            gle = GetLastError();
            st_str(s2, sizeof(s2), &st2);
            snprintf(val, sizeof(val), "ft2st:%08lX%08lX", (unsigned long)ft.dwHighDateTime, (unsigned long)ft.dwLowDateTime);
            snprintf(ex, sizeof(ex), "st=%s", r ? s2 : "-");
        } else if (op == 3) {
            WORD dd = (WORD)big, dt = (WORD)(big >> 16), d2 = 0xABCD, t2 = 0xABCD;
            if (c < 4) { dd = (WORD)(((r1 % 128) << 9) | ((1 + r2 % 12) << 5) | (1 + r3 % 28)); dt = (WORD)(((r4 % 24) << 11) | ((r5 % 60) << 5) | (r6 % 30)); }
            r = DosDateTimeToFileTime(dd, dt, &ft);
            gle = GetLastError();
            BOOL bk = r ? FileTimeToDosDateTime(&ft, &d2, &t2) : FALSE;
            snprintf(val, sizeof(val), "dos2ft:%04X:%04X", dd, dt);
            snprintf(ex, sizeof(ex), "ft=%08lX%08lX:back=%d:%04X:%04X", (unsigned long)ft.dwHighDateTime, (unsigned long)ft.dwLowDateTime,
                     bk, d2, t2);
        } else if (op == 4) {
            static const ULONGLONG kFt[4] = { 0, 0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL, 0x01D9000000000000ULL };
            ULONGLONG v1 = a < 4 ? kFt[a] : big, v2 = b < 4 ? kFt[b] : b == 4 ? v1 : (big ^ ((uint64_t)r1 << (r2 * 4)));
            ft.dwLowDateTime = (DWORD)v1; ft.dwHighDateTime = (DWORD)(v1 >> 32);
            ft2.dwLowDateTime = (DWORD)v2; ft2.dwHighDateTime = (DWORD)(v2 >> 32);
            r = CompareFileTime(&ft, &ft2);
            gle = GetLastError();
            snprintf(val, sizeof(val), "cmpft:%08lX%08lX:%08lX%08lX", (unsigned long)ft.dwHighDateTime, (unsigned long)ft.dwLowDateTime,
                     (unsigned long)ft2.dwHighDateTime, (unsigned long)ft2.dwLowDateTime);
            snprintf(ex, sizeof(ex), "sign=%d", (r > 0) - (r < 0) == (ft64(&ft) > ft64(&ft2)) - (ft64(&ft) < ft64(&ft2)));
        } else if (op == 5) {
            static const WORD kMo[4] = { 3, 10, 11, 4 };
            SYSTEMTIME bk;
            uint32_t zi = b % 7;
            memset(&bk, 0, sizeof(bk));
            if (c < 6) { st.wYear = (WORD)(1990 + r1 % 50); st.wMonth = kMo[r2 % 4]; st.wDay = (WORD)(1 + r3 % 30); st.wHour = (WORD)(r4 % 24); }
            r = SystemTimeToTzSpecificLocalTime(&tz[zi], &st, &st2);
            gle = GetLastError();
            BOOL inv = r ? TzSpecificLocalTimeToSystemTime(&tz[zi], &st2, &bk) : FALSE;
            st_str(s1, sizeof(s1), &st);
            st_str(s2, sizeof(s2), &st2);
            snprintf(val, sizeof(val), "tz:%u:%s", zi, s1);
            snprintf(ex, sizeof(ex), "local=%s:inv=%d:eq=%d", r ? s2 : "-", inv, inv && st_eq(&st, &bk));
        } else if (op == 6) {
            static const WCHAR *const kFmt[8] = { L"yyyy-MM-dd", L"dddd, MMMM d, yyyy", L"ddd MMM yy", L"'Week' d gg",
                                                  L"MM/dd/yyyy", L"yyyyy", L"''", L"d'd'dd'dd'M" };
            static const DWORD kFl[5] = { 1 /* DATE_SHORTDATE */, 2 /* DATE_LONGDATE */, 8 /* DATE_YEARMONTH */, 0, 0x80 };
            static const WCHAR *const kL[3] = { L"en-US", L"", L"xx-bad!" };
            static const int kBs[3] = { 0, 3, 128 };
            WCHAR buf[128];
            int fmt = a < 8 && a != 3 ? (int)(a % 8) : -1;
            DWORD fl = (fmt < 0 ? kFl[b % 5] : (b == 7 ? 1u : 0u)) | LOCALE_NOUSEROVERRIDE;
            int bs = kBs[r8 % 3];
            const WCHAR *loc = kL[c == 7 ? 2 : c == 6 ? 1 : 0];
            if (a == 3) fmt = 3;
            r = GetDateFormatEx(loc, fl, &st, fmt >= 0 ? kFmt[fmt] : NULL, bs ? buf : NULL, bs, NULL);
            gle = GetLastError();
            st_str(s1, sizeof(s1), &st);
            snprintf(val, sizeof(val), "date:%d:%d:%lX:%d:%s", c == 7 ? 2 : c == 6 ? 1 : 0, fmt, (unsigned long)fl, bs, s1);
            snprintf(ex, sizeof(ex), "h=%08X", bs && r > 0 ? fnv_wn(buf, (int)r) : 0);
        } else {
            static const WCHAR *const kFmt[6] = { L"HH:mm:ss", L"h:mm tt", L"hh 'o''clock' tt", L"H.m.s", L"t", L"HH:mm:ss.fff" };
            static const DWORD kFl[5] = { 0, 2 /* TIME_NOSECONDS */, 1 /* TIME_NOMINUTESORSECONDS */, 8 /* TIME_FORCE24HOURFORMAT */,
                                          4 /* TIME_NOTIMEMARKER */ };
            static const int kBs[3] = { 0, 3, 128 };
            WCHAR buf[128];
            int fmt = a < 6 ? (int)a : -1;
            DWORD fl = (fmt < 0 ? kFl[b % 5] : (b == 7 ? 2u : 0u)) | LOCALE_NOUSEROVERRIDE;
            int bs = kBs[r8 % 3];
            const WCHAR *loc = c == 7 ? L"xx-bad!" : c == 6 ? L"" : L"en-US";
            r = GetTimeFormatEx(loc, fl, &st, fmt >= 0 ? kFmt[fmt] : NULL, bs ? buf : NULL, bs);
            gle = GetLastError();
            st_str(s1, sizeof(s1), &st);
            snprintf(val, sizeof(val), "time:%d:%d:%lX:%d:%s", c == 7 ? 2 : c == 6 ? 1 : 0, fmt, (unsigned long)fl, bs, s1);
            snprintf(ex, sizeof(ex), "h=%08X", bs && r > 0 ? fnv_wn(buf, (int)r) : 0);
        }
        snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%ld", r);
        }
        emit(k, val, e, ex);
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 3: kernel32 paths, environment, private-profile INI, attributes (200 steps)
 * ========================================================================= */
static WCHAR g_dir[MAX_PATH], g_ini[MAX_PATH], g_f[4][MAX_PATH];
static const WCHAR *const kFName[4] = { L"LongFileName_Sweep64.txt", L"a.txt", L"dir with space\\inner file.dat", L"missing_file.txt" };

static int wcieq(const WCHAR *x, const WCHAR *y) { return CompareStringOrdinal(x, -1, y, -1, TRUE) == CSTR_EQUAL; }

static void fuzz_k32_path(void)
{
    WCHAR sub[MAX_PATH];
    wcscpy(g_dir, g_tmpw);
    wcscat(g_dir, L"tt64_dir");
    CreateDirectoryW(g_dir, NULL);
    wcscat(g_dir, L"\\");
    wcscpy(sub, g_dir);
    wcscat(sub, L"dir with space");
    CreateDirectoryW(sub, NULL);
    for (int i = 0; i < 4; i++) { wcscpy(g_f[i], g_dir); wcscat(g_f[i], kFName[i]); }
    for (int i = 0; i < 3; i++) { SetFileAttributesW(g_f[i], FILE_ATTRIBUTE_NORMAL); put_file(g_f[i], "sweep64 file01\r\n", 14 + (DWORD)i); }
    DeleteFileW(g_f[3]);
    wcscpy(g_ini, g_dir);
    wcscat(g_ini, L"tt64.ini");
    DeleteFileW(g_ini);
    SetEnvironmentVariableW(L"TT64_VAR_B", L"beta");
    SetEnvironmentVariableW(L"TT64_VAR_A", NULL);

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200], e[16];
        snprintf(k, sizeof(k), "fuzz.k32_path.%03d", step);
        reseed(0x4B33325041544836ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(9);
        uint32_t a = rng_u32(12);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(8);
        uint32_t d = rng_u32(4);
        WCHAR buf[512];
        long r = 0;
        DWORD gle = 0;
        snprintf(ex, sizeof(ex), "-");
        memset(buf, 0, sizeof(buf));
        SetLastError(0);

        if (op == 0) {
            static const WCHAR *const kIn[12] = { L"C:\\x\\.\\y\\..\\z", L"C:\\a\\b.\\c...", L"\\\\?\\C:\\a\\..\\b",
                                                  L"\\\\server\\share\\a\\..\\b", L"C:\\con", L"C:/fwd//slash/",
                                                  L"\\\\.\\pipe\\..\\x", L"C:\\a\\..\\..\\..\\b", L"C:\\",
                                                  L"C:\\trailing\\space  ", L"nul", L"C:\\dir\\file.txt:stream" };
            static const DWORD kBs[3] = { 0, 5, 260 };
            DWORD bs = kBs[d % 3];
            WCHAR *fp = (WCHAR *)1;
            r = (long)GetFullPathNameW(kIn[a], bs, bs ? buf : NULL, &fp);
            gle = GetLastError();
            snprintf(val, sizeof(val), "full:%u:%lu", a, (unsigned long)bs);
            long fo = -2; /* file-part offset; never a raw pointer */
            if (r > 0 && (DWORD)r < bs) fo = !fp ? -1 : (fp >= buf && fp <= buf + r) ? (long)(fp - buf) : -3;
            snprintf(ex, sizeof(ex), "h=%08X:fp=%ld", r > 0 && (DWORD)r < bs ? fnv_wn(buf, (int)r) : 0, fo);
        } else if (op == 1) {
            WCHAR sb[MAX_PATH], l1[MAX_PATH], l2[MAX_PATH];
            l1[0] = l2[0] = 0;
            uint32_t fi = a % 4;
            DWORD bs = d == 0 ? 3 : MAX_PATH;
            DWORD s = GetShortPathNameW(g_f[fi], sb, bs);
            gle = GetLastError();
            DWORD n1 = s && s < bs ? GetLongPathNameW(sb, l1, MAX_PATH) : 0;
            DWORD n2 = GetLongPathNameW(g_f[fi], l2, c == 0 ? 2 : MAX_PATH);
            DWORD g2 = GetLastError();
            r = s != 0;
            snprintf(val, sizeof(val), "longshort:%u:%lu", fi, (unsigned long)bs);
            snprintf(ex, sizeof(ex), "slen=%d:need=%d:long=%d:eq=%d:l2=%d:g2=%lu", s && s < bs ? s == wcslen(sb) : -1,
                     s >= bs ? s > wcslen(g_f[fi]) / 2 : -1, n1 != 0, n1 && c != 0 && n2 && n2 < MAX_PATH && !wcscmp(l1, l2),
                     c == 0 ? (int)(n2 > 2) : (int)(n2 != 0), (unsigned long)g2);
        } else if (op == 2) {
            static const WCHAR *const kNm[6] = { L"a", L"a.txt", L"LongFileName_Sweep64", L"nope", L"A.TXT", L"dir with space\\inner file.dat" };
            static const WCHAR *const kEx[6] = { L".txt", NULL, L".txt", L".txt", L".dat", NULL };
            WCHAR *fp = NULL, want[MAX_PATH];
            uint32_t ni = a % 6;
            if (b == 7) {
                r = (long)SearchPathW(NULL, L"kernel32.dll", NULL, MAX_PATH, buf, &fp);
                gle = GetLastError();
                snprintf(val, sizeof(val), "search:sys");
                snprintf(ex, sizeof(ex), "found=%d:fp=%d", r > 0, r > 0 && fp && wcieq(fp, L"kernel32.dll"));
            } else {
                DWORD bs = c == 0 ? 4 : MAX_PATH;
                r = (long)SearchPathW(g_dir, kNm[ni], kEx[ni], bs, buf, &fp);
                gle = GetLastError();
                wcscpy(want, g_dir);
                wcscat(want, ni == 0 ? L"a.txt" : ni == 2 ? L"LongFileName_Sweep64.txt" : kNm[ni]);
                snprintf(val, sizeof(val), "search:%u:%lu", ni, (unsigned long)bs);
                snprintf(ex, sizeof(ex), "len=%d:eq=%d:fp=%d", r > 0 && (DWORD)r < bs ? (DWORD)r == wcslen(buf) : (r > 0 ? (DWORD)r > wcslen(g_dir) : -1),
                         r > 0 && (DWORD)r < bs && wcieq(buf, want), r > 0 && (DWORD)r < bs && fp ? (int)(fp - buf) == (int)wcslen(want) - (int)wcslen(wcsrchr(want, L'\\') + 1) : -1);
            }
        } else if (op == 3) {
            static const WCHAR *const kVal[5] = { L"alpha", L"%TT64_VAR_B%", L"", L"x;y=z", NULL };
            static const WCHAR *const kTm[6] = { L"%TT64_VAR_A%\\x", L"%TT64_NOPE%;%%;100%", L"%TT64_VAR_B%%TT64_VAR_A%",
                                                 L"%TT64_VAR_A", L"no vars", L"%%TT64_VAR_B%%" };
            static const DWORD kBs[3] = { 0, 4, 128 };
            WCHAR g[64];
            DWORD bs = kBs[c % 3];
            BOOL sv = d < 2 ? SetEnvironmentVariableW(L"TT64_VAR_A", kVal[b % 5]) : TRUE;
            r = (long)ExpandEnvironmentStringsW(kTm[a % 6], bs ? buf : NULL, bs);
            gle = GetLastError();
            SetLastError(0);
            DWORD gv = GetEnvironmentVariableW(L"TT64_VAR_A", g, d == 3 ? 2 : 64);
            DWORD g2 = GetLastError();
            snprintf(val, sizeof(val), "env:%d:%u:%u:%lu", d < 2, b % 5, a % 6, (unsigned long)bs);
            snprintf(ex, sizeof(ex), "set=%d:h=%08X:get=%lu/%lu:gh=%08X", sv, r > 0 && (DWORD)r <= bs ? fnv_wn(buf, (int)r) : 0,
                     (unsigned long)gv, (unsigned long)g2, gv > 0 && gv < 64 && d != 3 ? fnv_wn(g, (int)gv) : 0);
        } else if (op == 4 || op == 5) {
            static const WCHAR *const kSec[4] = { L"Main", L"main", L"Other Sec", L"Bin" };
            static const WCHAR *const kKey[5] = { L"k1", L"K1", L"key two", L"num", NULL };
            static const WCHAR *const kVal[8] = { L"v1", L"  spaced  ", L"\"quoted\"", L"", L"42", L"  -7", L"0x10", L"12abc" };
            static const DWORD kBs[3] = { 3, 8, 512 };
            const WCHAR *sec = kSec[a % 4], *key = kKey[b % 5];
            BOOL w = TRUE;
            DWORD fl = 0;
            uint32_t fh;
            if (d < 2) w = WritePrivateProfileStringW(sec, key, c == 7 ? NULL : kVal[c], g_ini);
            if (op == 4) {
                DWORD bs = kBs[c % 3];
                r = (long)GetPrivateProfileStringW(d == 3 ? NULL : sec, key, L"def", buf, bs, g_ini);
                gle = GetLastError();
                fh = file_hash(g_ini, &fl);
                snprintf(val, sizeof(val), "inistr:%d:%u:%u:%u:%lu", d < 2, a % 4, b % 5, c, (unsigned long)bs);
                snprintf(ex, sizeof(ex), "w=%d:h=%08X:file=%ld/%08X", w, r >= 0 && (DWORD)r < bs ? fnv_wn(buf, (int)r + 1) : 0,
                         (long)fl, fh);
            } else {
                r = (long)GetPrivateProfileIntW(sec, key ? key : L"k1", (INT)(c * 3) - 5, g_ini);
                gle = GetLastError();
                snprintf(val, sizeof(val), "iniint:%d:%u:%u:%u", d < 2, a % 4, b % 5, c);
                snprintf(ex, sizeof(ex), "w=%d", w);
            }
        } else if (op == 6) {
            static const DWORD kBs[3] = { 0, 4, 512 };
            static const UINT kSz[4] = { 0, 1, 8, 16 };
            unsigned char data[32], out[32];
            UINT n = kSz[a % 4], n2 = b < 4 ? n : b < 6 ? n + 1 : (n ? n - 1 : 0);
            for (int i = 0; i < 32; i++) data[i] = (unsigned char)(i * 37 + c);
            memset(out, 0xEE, sizeof(out));
            if (d == 0) {
                DWORD bs = kBs[c % 3];
                r = (long)GetPrivateProfileSectionNamesW(bs ? buf : NULL, bs, g_ini);
                gle = GetLastError();
                snprintf(val, sizeof(val), "secnames:%lu", (unsigned long)bs);
                snprintf(ex, sizeof(ex), "h=%08X", r > 0 && (DWORD)r < bs ? fnv_wn(buf, (int)r + 1) : 0);
            } else {
                BOOL w = d == 3 ? WritePrivateProfileStringW(L"Bin", L"s", L"0102FF", g_ini)
                                : WritePrivateProfileStructW(L"Bin", L"s", data, n, g_ini);
                SetLastError(0);
                r = GetPrivateProfileStructW(L"Bin", L"s", out, n2, g_ini);
                gle = GetLastError();
                snprintf(val, sizeof(val), "struct:%u:%u:%u", d, n, n2);
                snprintf(ex, sizeof(ex), "w=%d:match=%d:tail=%d", w, r ? !memcmp(out, data, n2 < n ? n2 : n) : -1, out[n2] == 0xEE);
            }
        } else if (op == 7) {
            static const DWORD kAt[8] = { FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_ARCHIVE,
                                          FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN, 0,
                                          FILE_ATTRIBUTE_TEMPORARY, FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_ARCHIVE };
            WIN32_FILE_ATTRIBUTE_DATA fd;
            uint32_t fi = a % 4;
            BOOL s = SetFileAttributesW(g_f[fi], kAt[b]);
            gle = GetLastError();
            DWORD g = GetFileAttributesW(g_f[fi]);
            DWORD g2 = GetLastError();
            memset(&fd, 0, sizeof(fd));
            BOOL x = GetFileAttributesExW(g_f[fi], GetFileExInfoStandard, &fd);
            r = s;
            snprintf(val, sizeof(val), "attr:%u:%lX", fi, (unsigned long)kAt[b]);
            snprintf(ex, sizeof(ex), "get=%lX/%lu:ex=%d:%lX:size=%lu", g == INVALID_FILE_ATTRIBUTES ? 0xFFFFFFFFUL : (unsigned long)(g & 0x1B7),
                     (unsigned long)g2, x, (unsigned long)(fd.dwFileAttributes & 0x1B7), (unsigned long)fd.nFileSizeLow);
        } else {
            static const WCHAR *const kPre[3] = { L"t64", L"", L"toolongprefix" };
            static const UINT kU[5] = { 0x1234, 0xFFFF, 1, 0x12345, 0 };
            WCHAR tn[MAX_PATH];
            UINT u = kU[b % 5];
            r = (long)GetTempFileNameW(c == 7 ? L"Z:\\tt64\\no\\dir" : g_dir, kPre[a % 3], u, tn);
            gle = GetLastError();
            snprintf(val, sizeof(val), "tmpname:%u:%X:%d", a % 3, u, c == 7);
            if (r && u == 0) {
                DWORD at = GetFileAttributesW(tn);
                snprintf(ex, sizeof(ex), "created=%d", at != INVALID_FILE_ATTRIBUTES);
                DeleteFileW(tn);
                r = r != 0;
            } else if (r && c != 7) {
                snprintf(ex, sizeof(ex), "prefix=%d:h=%08X", !wcsncmp(tn, g_dir, wcslen(g_dir)),
                         fnv_wn(tn + wcslen(g_dir), (int)wcslen(tn) - (int)wcslen(g_dir)));
            }
        }
        snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%ld", r);
        }
        emit(k, val, e, ex);
        STEP_END(k)
    }
    for (int i = 0; i < 4; i++) { SetFileAttributesW(g_f[i], FILE_ATTRIBUTE_NORMAL); DeleteFileW(g_f[i]); }
    DeleteFileW(g_ini);
    RemoveDirectoryW(sub);
    g_dir[wcslen(g_dir) - 1] = 0;
    RemoveDirectoryW(g_dir);
    SetEnvironmentVariableW(L"TT64_VAR_A", NULL);
    SetEnvironmentVariableW(L"TT64_VAR_B", NULL);
}

/* =========================================================================
 * DOMAIN 4: comctl32 DPA / DSA / ImageList (200 steps)
 * ========================================================================= */
typedef int (CALLBACK *PFN_DACMP)(void *, void *, LPARAM);
typedef void *(WINAPI *PFN_DpaCreate)(int);
typedef BOOL  (WINAPI *PFN_DpaH)(void *);
typedef void *(WINAPI *PFN_DpaGet)(void *, INT_PTR);
typedef int   (WINAPI *PFN_DpaIns)(void *, int, void *);
typedef BOOL  (WINAPI *PFN_DpaSet)(void *, int, void *);
typedef void *(WINAPI *PFN_DpaDel)(void *, int);
typedef BOOL  (WINAPI *PFN_DpaSort)(void *, PFN_DACMP, LPARAM);
typedef int   (WINAPI *PFN_DpaSearch)(void *, void *, int, PFN_DACMP, LPARAM, UINT);
typedef void *(WINAPI *PFN_DpaClone)(void *, void *);
typedef void *(WINAPI *PFN_DsaCreate)(int, int);
typedef int   (WINAPI *PFN_DsaIns)(void *, int, const void *);
typedef BOOL  (WINAPI *PFN_DsaGet)(void *, int, void *);
typedef BOOL  (WINAPI *PFN_DsaSet)(void *, int, const void *);
typedef BOOL  (WINAPI *PFN_DsaDel)(void *, int);
typedef HANDLE (WINAPI *PFN_IlCreate)(int, int, UINT, int, int);
typedef BOOL  (WINAPI *PFN_IlH)(HANDLE);
typedef int   (WINAPI *PFN_IlCount)(HANDLE);
typedef int   (WINAPI *PFN_IlAdd)(HANDLE, HBITMAP, HBITMAP);
typedef BOOL  (WINAPI *PFN_IlSize)(HANDLE, int *, int *);
typedef BOOL  (WINAPI *PFN_IlCopy)(HANDLE, int, HANDLE, int, UINT);
typedef BOOL  (WINAPI *PFN_IlRemove)(HANDLE, int);
typedef HBITMAP (WINAPI *PFN_CrBmp)(int, int, UINT, UINT, const void *);
typedef BOOL  (WINAPI *PFN_DelObj)(HGDIOBJ);

typedef struct { int a, b, c; } SW_ITEM;

static int CALLBACK dpa_cmp(void *p1, void *p2, LPARAM lp)
{
    INT_PTR x = (INT_PTR)p1, y = (INT_PTR)p2;
    int r = x < y ? -1 : x > y;
    return lp ? -r : r;
}

static PFN_DpaGet dGet;
static PFN_DsaGet sGet;

/* Item counts are read through the API (pointers are never NULL, items never all-zero) instead of
 * peeking at the undocumented DPA/DSA header layout. */
static int dpa_count(void *h, uint32_t *hash)
{
    int n = 0;
    *hash = 2166136261u;
    while (h && n < 64) {
        uint32_t v = (uint32_t)(INT_PTR)dGet(h, n); /* our values fit 32 bits: same hash on x86 and x64 */
        if (!v) break;
        *hash = fnv_acc(*hash, &v, sizeof(v));
        n++;
    }
    return n;
}

static int dsa_count(void *h, uint32_t *hash)
{
    int n = 0;
    SW_ITEM it;
    *hash = 2166136261u;
    while (h && n < 64 && sGet(h, n, &it)) { *hash = fnv_acc(*hash, &it, sizeof(it)); n++; }
    return n;
}

static void fuzz_comctl_dpa(void)
{
    HMODULE m = LoadLibraryA("comctl32.dll");
    HMODULE g = LoadLibraryA("gdi32.dll");
    PFN_DpaCreate dCreate = (PFN_DpaCreate)gp(m, "DPA_Create");
    PFN_DpaH dDestroy = (PFN_DpaH)gp(m, "DPA_Destroy");
    PFN_DpaIns dIns = (PFN_DpaIns)gp(m, "DPA_InsertPtr");
    PFN_DpaSet dSet = (PFN_DpaSet)gp(m, "DPA_SetPtr");
    PFN_DpaDel dDel = (PFN_DpaDel)gp(m, "DPA_DeletePtr");
    PFN_DpaH dDelAll = (PFN_DpaH)gp(m, "DPA_DeleteAllPtrs");
    PFN_DpaSort dSort = (PFN_DpaSort)gp(m, "DPA_Sort");
    PFN_DpaSearch dSearch = (PFN_DpaSearch)gp(m, "DPA_Search");
    PFN_DpaClone dClone = (PFN_DpaClone)gp(m, "DPA_Clone");
    PFN_DsaCreate sCreate = (PFN_DsaCreate)gp(m, "DSA_Create");
    PFN_DpaH sDestroy = (PFN_DpaH)gp(m, "DSA_Destroy");
    PFN_DsaIns sIns = (PFN_DsaIns)gp(m, "DSA_InsertItem");
    PFN_DsaSet sSet = (PFN_DsaSet)gp(m, "DSA_SetItem");
    PFN_DsaDel sDel = (PFN_DsaDel)gp(m, "DSA_DeleteItem");
    PFN_IlCreate iCreate = (PFN_IlCreate)gp(m, "ImageList_Create");
    PFN_IlH iDestroy = (PFN_IlH)gp(m, "ImageList_Destroy");
    PFN_IlCount iCount = (PFN_IlCount)gp(m, "ImageList_GetImageCount");
    PFN_IlAdd iAdd = (PFN_IlAdd)gp(m, "ImageList_Add");
    PFN_IlSize iSize = (PFN_IlSize)gp(m, "ImageList_GetIconSize");
    PFN_IlCopy iCopy = (PFN_IlCopy)gp(m, "ImageList_Copy");
    PFN_IlRemove iRemove = (PFN_IlRemove)gp(m, "ImageList_Remove");
    PFN_CrBmp pBmp = (PFN_CrBmp)gp(g, "CreateBitmap");
    PFN_DelObj pDelObj = (PFN_DelObj)gp(g, "DeleteObject");
    dGet = (PFN_DpaGet)gp(m, "DPA_GetPtr");
    sGet = (PFN_DsaGet)gp(m, "DSA_GetItem");
    int okd = dCreate && dDestroy && dGet && dIns && dSet && dDel && dDelAll && dSort && dSearch && dClone;
    int oks = sCreate && sDestroy && sIns && sGet && sSet && sDel;
    int oki = iCreate && iDestroy && iCount && iAdd && iSize && iCopy && iRemove && pBmp && pDelObj;
    /* State that changes inside a step is static so the MinGW longjmp guard cannot clobber it. */
    static void *dpa, *dsa;
    static HANDLE il;
    dpa = okd ? dCreate(4) : NULL;
    dsa = oks ? sCreate((int)sizeof(SW_ITEM), 4) : NULL;

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200], e[16];
        snprintf(k, sizeof(k), "fuzz.comctl_dpa.%03d", step);
        reseed(0x434F4D44504136ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(13);
        uint32_t a = rng_u32(64);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(8);
        uint32_t v = rng_u32(4096);
        uint32_t w = rng_u32(4096);
        if ((op < 8 && !okd) || (op >= 8 && op < 12 && !oks) || (op == 12 && !oki)) { emit(k, "noapi", "0", "-"); continue; }
        long r = 0;
        uint32_t h0, h1;
        int n0 = 0, n1;
        snprintf(ex, sizeof(ex), "-");
        INT_PTR uv = (INT_PTR)(((v + 1) << 8) | (uint32_t)step); /* unique, non-NULL */
        if (op < 8) {
            if (!dpa) dpa = dCreate(4);
            n0 = dpa_count(dpa, &h0);
        } else if (op < 12) {
            if (!dsa) dsa = sCreate((int)sizeof(SW_ITEM), 4);
            n0 = dsa_count(dsa, &h0);
        }
        int pick = (int)(a % (uint32_t)(n0 + 2)) - (b == 0 ? 2 : 0); /* mostly in [0, n+1], sometimes negative */
        if (c == 7) pick = 0x7FFFFFFF;

        if (op == 0) {
            if (n0 >= 40) { r = (long)(INT_PTR)dDel(dpa, 0) != 0; snprintf(val, sizeof(val), "dpa:trim"); }
            else {
                r = dIns(dpa, pick, (void *)uv);
                snprintf(val, sizeof(val), "dpa:ins:%d:%d", n0, pick);
            }
        } else if (op == 1) {
            INT_PTR p = (INT_PTR)dGet(dpa, pick);
            r = p ? (long)(p >> 8) : 0;
            snprintf(val, sizeof(val), "dpa:get:%d:%d", n0, pick);
        } else if (op == 2) {
            if (pick > n0) pick = n0;
            r = dSet(dpa, pick, (void *)uv);
            snprintf(val, sizeof(val), "dpa:set:%d:%d", n0, pick);
        } else if (op == 3) {
            INT_PTR p = (INT_PTR)dDel(dpa, pick);
            r = p ? (long)(p >> 8) : 0;
            snprintf(val, sizeof(val), "dpa:del:%d:%d", n0, pick);
        } else if (op == 4) {
            r = dSort(dpa, dpa_cmp, (LPARAM)(b & 1));
            snprintf(val, sizeof(val), "dpa:sort:%d:%u", n0, b & 1);
        } else if (op == 5) {
            static const UINT kFl[4] = { 0, 1, 3, 5 };
            INT_PTR key = c < 5 && n0 ? (INT_PTR)dGet(dpa, (INT_PTR)(a % (uint32_t)n0)) : (INT_PTR)(((w + 1) << 8) | 0xFF);
            int start = b < 4 ? 0 : (int)(a % (uint32_t)(n0 + 1));
            BOOL so = TRUE;
            if (kFl[b & 3]) so = dSort(dpa, dpa_cmp, 0);
            r = dSearch(dpa, (void *)key, start, dpa_cmp, 0, kFl[b & 3]);
            snprintf(val, sizeof(val), "dpa:search:%d:%d:%u:%d", n0, start, kFl[b & 3], c < 5 && n0);
            snprintf(ex, sizeof(ex), "sorted=%d:hit=%d", so, r >= 0 && r < n0 ? (INT_PTR)dGet(dpa, r) == key : -1);
        } else if (op == 6) {
            void *dst = c < 4 ? NULL : dCreate(2);
            void *cl;
            if (dst && c > 5) dIns(dst, 0, (void *)(INT_PTR)0x7700);
            cl = dClone(dpa, dst);
            n1 = cl ? dpa_count(cl, &h1) : -1;
            r = cl != NULL;
            snprintf(val, sizeof(val), "dpa:clone:%d:%d", n0, c < 4 ? 0 : c > 5 ? 2 : 1);
            snprintf(ex, sizeof(ex), "into=%d:n=%d:same=%d", cl != NULL && cl == dst, n1, cl ? h1 == h0 : -1);
            if (cl) dDestroy(cl);
            else if (dst) dDestroy(dst);
        } else if (op == 7) {
            if (b == 0) { r = dDelAll(dpa); snprintf(val, sizeof(val), "dpa:delall:%d", n0); }
            else if (b == 1) { r = dDestroy(dpa); dpa = dCreate((int)c); snprintf(val, sizeof(val), "dpa:recreate:%d:%u", n0, c); }
            else { r = n0; snprintf(val, sizeof(val), "dpa:state"); }
        } else if (op < 12) {
            SW_ITEM it = { (int)v + 1, (int)w, (int)(a * 7 + c) }, got = { -1, -1, -1 };
            if (op == 8) {
                if (n0 >= 40) { r = sDel(dsa, 0); snprintf(val, sizeof(val), "dsa:trim"); }
                else { r = sIns(dsa, pick, &it); snprintf(val, sizeof(val), "dsa:ins:%d:%d", n0, pick); }
            } else if (op == 9) {
                r = sGet(dsa, pick, &got);
                snprintf(val, sizeof(val), "dsa:get:%d:%d", n0, pick);
                snprintf(ex, sizeof(ex), "item=%08X", r ? fnv(&got, sizeof(got)) : 0);
            } else if (op == 10) {
                if (pick > n0) pick = n0;
                r = sSet(dsa, pick, &it);
                snprintf(val, sizeof(val), "dsa:set:%d:%d", n0, pick);
            } else {
                r = sDel(dsa, pick);
                snprintf(val, sizeof(val), "dsa:del:%d:%d", n0, pick);
            }
        } else {
            static const UINT kFl[4] = { 0x20 /* ILC_COLOR32 */, 0x4 /* ILC_COLOR4 */, 0x21 /* ILC_COLOR32|ILC_MASK */,
                                         0xFE /* ILC_COLORDDB */ };
            static const int kCx[4] = { 16, 32, 0, 16 };
            uint32_t sub = b % 6;
            int cnt0 = il ? iCount(il) : -1;
            if (!il && sub != 0 && sub != 5) sub = 0;
            if (sub == 0) {
                if (il) iDestroy(il);
                il = iCreate(kCx[c % 4], kCx[c % 4] ? 16 : 0, kFl[a % 4], 2, 2);
                r = il != NULL;
                snprintf(val, sizeof(val), "il:create:%d:%X", kCx[c % 4], kFl[a % 4]);
            } else if (sub == 1 || sub == 2) {
                int cx = 16, cy = 16;
                iSize(il, &cx, &cy);
                int bw = cx * (int)(1 + c % 3) + (a == 0 ? 5 : 0);
                HBITMAP bm = pBmp(bw > 0 ? bw : 1, cy > 0 ? cy : 1, 1, 32, NULL);
                r = iAdd(il, bm, NULL);
                if (bm) pDelObj(bm);
                snprintf(val, sizeof(val), "il:add:%d:%d", cnt0, bw);
                snprintf(ex, sizeof(ex), "bmp=%d:cnt=%d", bm != NULL, iCount(il));
            } else if (sub == 3) {
                int cx = -1, cy = -1;
                BOOL s = iSize(il, &cx, &cy);
                BOOL cp = iCopy(il, (int)(a % 4) - (c == 0), il, (int)(v % 4), c & 1);
                r = cp;
                snprintf(val, sizeof(val), "il:copy:%d:%d:%d:%u", cnt0, (int)(a % 4) - (c == 0), (int)(v % 4), c & 1);
                snprintf(ex, sizeof(ex), "size=%d:%dx%d:cnt=%d", s, cx, cy, iCount(il));
            } else if (sub == 4) {
                int idx = c == 0 ? -1 : c == 1 ? 99 : (int)(a % 4);
                r = iRemove(il, idx);
                snprintf(val, sizeof(val), "il:remove:%d:%d", cnt0, idx);
                snprintf(ex, sizeof(ex), "cnt=%d", iCount(il));
            } else {
                BOOL dn = iDestroy(NULL);
                r = il ? iDestroy(il) : -1;
                il = NULL;
                snprintf(val, sizeof(val), "il:destroy");
                snprintf(ex, sizeof(ex), "null=%d", dn);
            }
        }
        if (op < 8) { n1 = dpa_count(dpa, &h1); snprintf(e, sizeof(e), "%d", n1); if (op != 5 && op != 6) snprintf(ex, sizeof(ex), "h=%08X", h1); }
        else if (op < 12) { n1 = dsa_count(dsa, &h1); snprintf(e, sizeof(e), "%d", n1); if (op != 9) snprintf(ex, sizeof(ex), "h=%08X", h1); }
        else snprintf(e, sizeof(e), "0");
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%ld", r);
        }
        emit(k, val, e, ex);
        STEP_END(k)
    }
    if (dpa) dDestroy(dpa);
    if (dsa) sDestroy(dsa);
    if (il) iDestroy(il);
}

/* =========================================================================
 * DOMAIN 5: atoms, FLS, private heaps, CommandLineToArgvW (200 steps)
 * ========================================================================= */
typedef LPWSTR *(WINAPI *PFN_CmdArgv)(LPCWSTR, int *);

static volatile LONG g_fls_calls;
static volatile LONG_PTR g_fls_sum;
static void WINAPI fls_cb(PVOID p) { g_fls_calls++; g_fls_sum += (LONG_PTR)p; }

static const WCHAR *const kArgv[20] = {
    L"a b c", L"\"a b\" c", L"x a\\\\b", L"x a\\\\\\\"b", L"x \"a\\\\\" b", L"x \"\"", L"x \"\"\"\"", L"x a\"b\"c", L"  leading",
    L"x trailing   ", L"x \"unterminated", L"x a\\\\\\\\\"b c\"", L"x \"\"\"a\"\"\"", L"x\t tab\tsep", L"x \"\" y",
    L"x \"a\"\"b\"", L"C:\\Program Files\\x.exe arg", L"\"C:\\Program Files\\x.exe\" arg", L"x \\\"", L""
};

static WCHAR g_atom_long[260];

static void fuzz_k32_misc(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    PFN_CmdArgv pArgv = (PFN_CmdArgv)gp(sh, "CommandLineToArgvW");
    const WCHAR *names[7] = { L"TT64_Atom_A", L"tt64_atom_a", L"TT64_Atom_B", L"#123", L"#49152", g_atom_long, g_atom_long + 1 };
    static ATOM rec[2][7];
    static int ref[2][7];
    static DWORD fls[4];
    static void *hp_[6];
    static SIZE_T hsz[6];
    static HANDLE heap;
    for (int i = 0; i < 256; i++) g_atom_long[i] = (WCHAR)(L'a' + i % 26); /* [5]: 256 chars, [6]: 255 chars */
    g_atom_long[256] = 0;
    for (int i = 0; i < 4; i++) fls[i] = FLS_OUT_OF_INDEXES;

    for (volatile int step = 0; step < 200; step++) {
        char k[40], val[160], ex[200], e[16];
        snprintf(k, sizeof(k), "fuzz.k32_misc.%03d", step);
        reseed(0x4B33324D49534336ULL, step);
        STEP_TRY
        uint32_t op = rng_u32(12);
        uint32_t a = rng_u32(20);
        uint32_t b = rng_u32(8);
        uint32_t c = rng_u32(8);
        uint32_t d = rng_u32(4);
        long r = 0;
        DWORD gle = 0;
        snprintf(ex, sizeof(ex), "-");
        SetLastError(0);

        if (op < 4) {
            int gl = (op & 1) == 0; /* even ops: global table, odd ops: local table */
            uint32_t s = a % 7, sub = (op >> 1) * 2 + (d & 1);
            ATOM at;
            if (sub == 0) {
                at = gl ? GlobalAddAtomW(names[s]) : AddAtomW(names[s]);
                gle = GetLastError();
                if (at) {
                    int same = ref[gl][s] > 0 ? rec[gl][s] == at : -1; /* a freed global atom value can be reused elsewhere */
                    rec[gl][s] = at;
                    ref[gl][s]++;
                    snprintf(ex, sizeof(ex), "same=%d:ref=%d", same, ref[gl][s]);
                }
                r = at < 0xC000 ? (long)at : -1; /* string atom values are table-order dependent: never logged */
            } else if (sub == 1) {
                at = gl ? GlobalFindAtomW(names[s]) : FindAtomW(names[s]);
                gle = GetLastError();
                r = at < 0xC000 ? (long)at : -1;
                snprintf(ex, sizeof(ex), "rec=%d:found=%d", ref[gl][s] > 0 ? at == rec[gl][s] : -1, at != 0);
            } else if (sub == 2) {
                static const int kBs[3] = { 1, 5, 300 };
                WCHAR buf[300];
                ATOM q = c == 0 ? (ATOM)123 : ref[gl][s] > 0 ? rec[gl][s] : 0;
                int bs = kBs[b % 3];
                memset(buf, 0, sizeof(buf));
                if (!q) { emit(k, "atom:noname", "0", "-"); continue; }
                r = (long)(gl ? GlobalGetAtomNameW(q, buf, bs) : GetAtomNameW(q, buf, bs));
                gle = GetLastError();
                snprintf(ex, sizeof(ex), "h=%08X", r > 0 && r < bs ? fnv_wn(buf, (int)r) : 0);
            } else {
                at = rec[gl][s];
                if (!at || !ref[gl][s]) { emit(k, "atom:nodelete", "0", "-"); continue; }
                at = gl ? GlobalDeleteAtom(at) : DeleteAtom(at);
                gle = GetLastError();
                ref[gl][s]--;
                r = at == 0 ? 0 : 1;
                snprintf(ex, sizeof(ex), "ref=%d", ref[gl][s]);
            }
            snprintf(val, sizeof(val), "atom:%s:%u:%u", gl ? "g" : "l", sub, s);
        } else if (op < 7) {
            uint32_t s = a % 4;
            if (op == 4) {
                if (fls[s] != FLS_OUT_OF_INDEXES) { r = FlsFree(fls[s]); fls[s] = FLS_OUT_OF_INDEXES; }
                LONG c0 = g_fls_calls;
                fls[s] = FlsAlloc(b < 6 ? fls_cb : NULL);
                gle = GetLastError();
                snprintf(val, sizeof(val), "fls:alloc:%u:%d", s, b < 6);
                snprintf(ex, sizeof(ex), "ok=%d:freed=%ld:calls=%ld", fls[s] != FLS_OUT_OF_INDEXES, r, (long)(g_fls_calls - c0));
                r = fls[s] != FLS_OUT_OF_INDEXES;
            } else if (op == 5) {
                PVOID pv = (PVOID)(INT_PTR)(c == 0 ? 0 : 0x1000 * (c + 1) + a);
                if (fls[s] == FLS_OUT_OF_INDEXES) { emit(k, "fls:noslot", "0", "-"); continue; }
                r = FlsSetValue(fls[s], pv);
                gle = GetLastError();
                PVOID g = FlsGetValue(fls[s]);
                snprintf(val, sizeof(val), "fls:set:%u:%u", s, c);
                snprintf(ex, sizeof(ex), "eq=%d", g == pv);
            } else {
                LONG c0 = g_fls_calls;
                LONG_PTR s0 = g_fls_sum;
                DWORD idx = fls[s];
                if (d == 0 || idx == FLS_OUT_OF_INDEXES) {
                    r = FlsFree(d == 1 ? 0xFFFFFFFFu : 4100);
                    gle = GetLastError();
                    snprintf(val, sizeof(val), "fls:freebad:%u", d == 1);
                } else {
                    r = FlsFree(idx);
                    gle = GetLastError();
                    fls[s] = FLS_OUT_OF_INDEXES;
                    SetLastError(0);
                    PVOID g = FlsGetValue(idx);
                    snprintf(val, sizeof(val), "fls:free:%u", s);
                    snprintf(ex, sizeof(ex), "calls=%ld:sum=%lX:after=%d/%lu", (long)(g_fls_calls - c0), (unsigned long)(g_fls_sum - s0),
                             g != NULL, (unsigned long)GetLastError());
                }
            }
        } else if (op < 11) {
            static const SIZE_T kSz[8] = { 0, 1, 15, 16, 4096, 70000, (SIZE_T)-8, (SIZE_T)-0x10000 };
            uint32_t s = a % 6;
            if (!heap || (op == 7 && d == 0)) {
                static const DWORD kOpt[2] = { 0, HEAP_NO_SERIALIZE };
                static const SIZE_T kMax[2] = { 0, 65536 };
                BOOL ds = heap ? HeapDestroy(heap) : -1;
                memset(hp_, 0, sizeof(hp_));
                heap = HeapCreate(kOpt[b & 1], c < 4 ? 0 : 4096, kMax[c & 1]);
                gle = GetLastError();
                r = heap != NULL;
                snprintf(val, sizeof(val), "heap:create:%lX:%d:%lu", (unsigned long)kOpt[b & 1], c < 4 ? 0 : 4096, (unsigned long)kMax[c & 1]);
                snprintf(ex, sizeof(ex), "destroyed=%d", ds);
            } else if (op == 7 || op == 8) {
                DWORD fl = b < 4 ? HEAP_ZERO_MEMORY : 0;
                SIZE_T sz = kSz[c];
                unsigned char *p;
                if (hp_[s]) { HeapFree(heap, 0, hp_[s]); hp_[s] = NULL; }
                p = (unsigned char *)HeapAlloc(heap, fl, sz);
                int zero = -1;
                if (p) {
                    zero = 1;
                    if (fl) for (SIZE_T i = 0; i < sz; i++) if (p[i]) { zero = 0; break; }
                    memset(p, (int)(s * 16 + 1), sz);
                    hp_[s] = p;
                    hsz[s] = sz;
                }
                r = p != NULL;
                snprintf(val, sizeof(val), "heap:alloc:%u:%lX:%lu", s, (unsigned long)fl, (unsigned long)(sz > 0xFFFFFFF ? 0xFFFFFFFFUL : sz));
                snprintf(ex, sizeof(ex), "zero=%d:size=%d", zero, p ? HeapSize(heap, 0, p) == sz : -1);
            } else if (op == 9) {
                static const SIZE_T kNs[6] = { 1, 8, 100, 5000, 80000, (SIZE_T)-8 };
                SIZE_T ns = kNs[c % 6];
                DWORD fl = b < 3 ? HEAP_ZERO_MEMORY : (b < 5 && ns < hsz[s]) ? HEAP_REALLOC_IN_PLACE_ONLY : 0;
                unsigned char *p;
                if (!hp_[s]) { emit(k, "heap:norealloc", "0", "-"); continue; }
                p = (unsigned char *)HeapReAlloc(heap, fl, hp_[s], ns);
                int keep = -1, zero = -1;
                if (p) {
                    SIZE_T m = ns < hsz[s] ? ns : hsz[s];
                    keep = 1;
                    for (SIZE_T i = 0; i < m; i++) if (p[i] != (unsigned char)(s * 16 + 1)) { keep = 0; break; }
                    if (fl == HEAP_ZERO_MEMORY && ns > hsz[s]) { zero = 1; for (SIZE_T i = hsz[s]; i < ns; i++) if (p[i]) { zero = 0; break; } }
                    memset(p, (int)(s * 16 + 1), ns);
                    hp_[s] = p;
                    hsz[s] = ns;
                }
                r = p != NULL;
                snprintf(val, sizeof(val), "heap:realloc:%u:%lX:%lu", s, (unsigned long)fl, (unsigned long)(ns > 0xFFFFFFF ? 0xFFFFFFFFUL : ns));
                snprintf(ex, sizeof(ex), "keep=%d:zero=%d:size=%d", keep, zero, p ? HeapSize(heap, 0, p) == ns : -1);
            } else {
                BOOL v0 = HeapValidate(heap, 0, NULL);
                BOOL v1 = hp_[s] ? HeapValidate(heap, 0, hp_[s]) : -1;
                SetLastError(0);
                SIZE_T cm = HeapCompact(heap, 0);
                DWORD cg = GetLastError();
                BOOL fn = HeapFree(heap, 0, NULL);
                BOOL fs = hp_[s] ? HeapFree(heap, 0, hp_[s]) : -1;
                hp_[s] = NULL;
                gle = GetLastError();
                r = v0;
                snprintf(val, sizeof(val), "heap:misc:%u", s);
                snprintf(ex, sizeof(ex), "v1=%d:compact=%d:freenull=%d:free=%d", v1, cm != 0 || cg == 0, fn, fs);
            }
        } else {
            int argc = -7;
            LPWSTR *av;
            if (!pArgv) { emit(k, "noapi", "0", "-"); continue; }
            if (b == 0) {
                av = pArgv(kArgv[a], NULL);
                gle = GetLastError();
                r = av != NULL;
                if (av) LocalFree(av);
                snprintf(val, sizeof(val), "argv:nullcount:%u", a);
            } else {
                uint32_t hh = 2166136261u;
                av = pArgv(kArgv[a], &argc);
                gle = GetLastError();
                r = argc;
                if (av && a != 19) for (int i = 0; i < argc; i++) hh = fnv_acc(hh, av[i], (wcslen(av[i]) + 1) * sizeof(WCHAR));
                if (av) LocalFree(av);
                snprintf(val, sizeof(val), "argv:%u", a);
                snprintf(ex, sizeof(ex), "ok=%d:h=%08X", av != NULL, a != 19 ? hh : 0); /* "" yields the host exe path */
            }
        }
        snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
        {
            size_t l = strlen(val);
            snprintf(val + l, sizeof(val) - l, "=%ld", r);
        }
        emit(k, val, e, ex);
        STEP_END(k)
    }
    for (int g = 0; g < 2; g++)
        for (int s = 0; s < 7; s++)
            while (ref[g][s]-- > 0 && rec[g][s]) { if (g) GlobalDeleteAtom(rec[g][s]); else DeleteAtom(rec[g][s]); }
    for (int i = 0; i < 4; i++) if (fls[i] != FLS_OUT_OF_INDEXES) FlsFree(fls[i]);
    if (heap) HeapDestroy(heap);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, step_veh);
#endif
    {
        DWORD n = GetTempPathW(MAX_PATH - 64, g_tmpw);
        if (!n || n >= MAX_PATH - 64) wcscpy(g_tmpw, L".\\");
    }
    printf("# sweep64_oracle: 5 stateful kernel32/comctl32 fuzzers x 200 steps = 1000 transitions\n");
    fuzz_loc_nls();
    fuzz_tz_time();
    fuzz_k32_path();
    fuzz_comctl_dpa();
    fuzz_k32_misc();
    fflush(stdout);
    return 0;
}
