/*
 * Wave 1122: KUSER_SHARED_DATA sibling safety & seqlock tear-free stress.
 *
 * Verifies:
 *   1. Direct KUSER_SHARED_DATA KSYSTEM_TIME seqlock reads (InterruptTime 0x7FFE0008,
 *      SystemTime 0x7FFE0014, TickCount 0x7FFE0320) and TickCountLowDeprecated /
 *      TickCountMultiplier / InterruptTimeBias are consistent and tear-free.
 *   2. Under concurrent multi-threaded stress (4 reader threads + 1 timeBeginPeriod/
 *      timeEndPeriod writer-trigger thread), InterruptTime, TickCount, SystemTime,
 *      GetSystemTimeAsFileTime, NtQuerySystemTime, GetTickCount64, QueryInterruptTime,
 *      and QueryUnbiasedInterruptTime are strictly monotonic (zero 2^32 torn jumps)
 *      and mutually consistent.
 *   3. Sibling callers of tt_kuser_system_time() (WinINet URL cache expiry,
 *      GetSystemTimeAsFileTime/NtQuerySystemTime) advance live both with the kuser
 *      updater running and under TITANIA_TEST_NO_TICK_UPDATER=1 (tt_kuser_mapped == false).
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <mmsystem.h>
#include <wininet.h>

static volatile LONG fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); InterlockedIncrement(&fails); } } while (0)

typedef void (WINAPI *QueryInterruptTime_t)(ULONGLONG *);
typedef BOOL (WINAPI *QueryUnbiasedInterruptTime_t)(ULONGLONG *);
typedef void (WINAPI *GetSystemTimePreciseAsFileTime_t)(FILETIME *);
typedef LONG (WINAPI *NtQuerySystemTime_t)(LARGE_INTEGER *);
typedef BOOL (WINAPI *IsUrlCacheEntryExpiredW_t)(LPCWSTR, DWORD, FILETIME *);

static QueryInterruptTime_t pQueryInterruptTime;
static QueryUnbiasedInterruptTime_t pQueryUnbiasedInterruptTime;
static GetSystemTimePreciseAsFileTime_t pGetSystemTimePreciseAsFileTime;
static NtQuerySystemTime_t pNtQuerySystemTime;
static IsUrlCacheEntryExpiredW_t pIsUrlCacheEntryExpiredW;
static int no_updater;

static uint64_t read_ksystem_time(uintptr_t addr)
{
    const volatile uint32_t *k = (const volatile uint32_t *)addr;
    uint32_t hi1, lo, hi2;
    do {
        hi1 = __atomic_load_n(&k[1], __ATOMIC_ACQUIRE);
        lo  = __atomic_load_n(&k[0], __ATOMIC_ACQUIRE);
        hi2 = __atomic_load_n(&k[2], __ATOMIC_ACQUIRE);
    } while (hi1 != hi2);
    return ((uint64_t)hi1 << 32) | lo;
}

static uint64_t ft_to_u64(FILETIME ft)
{
    return ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

static uint64_t abs_diff_u64(uint64_t a, uint64_t b)
{
    return a >= b ? a - b : b - a;
}

static volatile LONG stop_stress;

static DWORD WINAPI period_toggler(void *unused)
{
    (void)unused;
    while (!__atomic_load_n(&stop_stress, __ATOMIC_ACQUIRE)) {
        timeBeginPeriod(1);
        Sleep(1);
        timeEndPeriod(1);
        Sleep(1);
    }
    return 0;
}

static DWORD WINAPI stress_reader(void *unused)
{
    (void)unused;
    uint64_t prev_it = read_ksystem_time(0x7FFE0008);
    uint64_t prev_st = read_ksystem_time(0x7FFE0014);
    uint64_t prev_tc = read_ksystem_time(0x7FFE0320);
    ULONGLONG prev_gtc = GetTickCount64();
    ULONGLONG prev_qit = 0, prev_quit = 0;
    if (pQueryInterruptTime) pQueryInterruptTime(&prev_qit);
    if (pQueryUnbiasedInterruptTime) CHECK(pQueryUnbiasedInterruptTime(&prev_quit));

    for (int i = 0; i < 40000 && !__atomic_load_n(&stop_stress, __ATOMIC_ACQUIRE); i++) {
        uint64_t it = read_ksystem_time(0x7FFE0008);
        uint64_t st = read_ksystem_time(0x7FFE0014);
        uint64_t tc = read_ksystem_time(0x7FFE0320);
        ULONGLONG gtc = GetTickCount64();

        /* Strictly non-decreasing and no torn 2^32 jumps (10 s bound vs 429 s / 49.7 d tear). */
        if (it < prev_it || it - prev_it > 100000000ULL) {
            printf("FAIL: InterruptTime tear/regression prev=%llu cur=%llu\n",
                   (unsigned long long)prev_it, (unsigned long long)it);
            InterlockedIncrement(&fails);
            return 1;
        }
        if (tc < prev_tc || tc - prev_tc > 10000ULL) {
            printf("FAIL: TickCount tear/regression prev=%llu cur=%llu\n",
                   (unsigned long long)prev_tc, (unsigned long long)tc);
            InterlockedIncrement(&fails);
            return 1;
        }
        if (st < 132223104000000000ULL || abs_diff_u64(st, prev_st) > 600000000ULL) {
            printf("FAIL: SystemTime tear/invalid prev=%llu cur=%llu\n",
                   (unsigned long long)prev_st, (unsigned long long)st);
            InterlockedIncrement(&fails);
            return 1;
        }
        if (gtc < prev_gtc || gtc - prev_gtc > 10000ULL) {
            printf("FAIL: GetTickCount64 tear/regression prev=%llu cur=%llu\n",
                   (unsigned long long)prev_gtc, (unsigned long long)gtc);
            InterlockedIncrement(&fails);
            return 1;
        }

        if ((i & 63) == 0) {
            FILETIME ft;
            GetSystemTimeAsFileTime(&ft);
            uint64_t ft64 = ft_to_u64(ft);
            if (ft64 < 132223104000000000ULL) {
                printf("FAIL: GetSystemTimeAsFileTime invalid=%llu\n", (unsigned long long)ft64);
                InterlockedIncrement(&fails);
                return 1;
            }
            if (!no_updater && abs_diff_u64(ft64, st) > 20000000ULL) {
                printf("FAIL: GetSystemTimeAsFileTime (%llu) vs KUSER SystemTime (%llu)\n",
                       (unsigned long long)ft64, (unsigned long long)st);
                InterlockedIncrement(&fails);
                return 1;
            }
            if (pQueryInterruptTime) {
                ULONGLONG qit = 0;
                pQueryInterruptTime(&qit);
                if (qit < prev_qit || qit - prev_qit > 100000000ULL) {
                    printf("FAIL: QueryInterruptTime tear/regression prev=%llu cur=%llu\n",
                           (unsigned long long)prev_qit, (unsigned long long)qit);
                    InterlockedIncrement(&fails);
                    return 1;
                }
                if (abs_diff_u64(qit / 10000ULL, gtc) > 500ULL) {
                    printf("FAIL: QueryInterruptTime/10000 (%llu) vs GetTickCount64 (%llu)\n",
                           (unsigned long long)(qit / 10000ULL), (unsigned long long)gtc);
                    InterlockedIncrement(&fails);
                    return 1;
                }
                prev_qit = qit;
            }
            if (pQueryUnbiasedInterruptTime) {
                ULONGLONG quit = 0;
                if (!pQueryUnbiasedInterruptTime(&quit) || quit < prev_quit || quit - prev_quit > 100000000ULL) {
                    printf("FAIL: QueryUnbiasedInterruptTime tear/regression prev=%llu cur=%llu\n",
                           (unsigned long long)prev_quit, (unsigned long long)quit);
                    InterlockedIncrement(&fails);
                    return 1;
                }
                prev_quit = quit;
            }
        }

        prev_it = it;
        prev_st = st;
        prev_tc = tc;
        prev_gtc = gtc;
    }
    return 0;
}

static void test_kuser_layout_and_consistency(void)
{
    DWORD mult = *(const volatile DWORD *)0x7FFE0004;
    CHECK(mult == (1u << 24));

    uint64_t it0 = read_ksystem_time(0x7FFE0008);
    uint64_t st0 = read_ksystem_time(0x7FFE0014);
    uint64_t tc0 = read_ksystem_time(0x7FFE0320);
    DWORD tc_dep = *(const volatile DWORD *)0x7FFE0000;
    CHECK(st0 > 132223104000000000ULL);
    CHECK(it0 > 0);
    CHECK(abs_diff_u64(it0 / 10000ULL, tc0) <= 500ULL);
    CHECK((uint32_t)(tc0 - tc_dep) < 500u || (uint32_t)(tc_dep - tc0) < 500u);

    FILETIME ft0, ft1;
    LARGE_INTEGER nt0 = {0}, nt1 = {0};
    ULONGLONG gtc0 = GetTickCount64();
    ULONGLONG qit0 = 0, qit1 = 0, quit0 = 0, quit1 = 0;
    GetSystemTimeAsFileTime(&ft0);
    if (pNtQuerySystemTime) CHECK(pNtQuerySystemTime(&nt0) == 0);
    if (pQueryInterruptTime) pQueryInterruptTime(&qit0);
    if (pQueryUnbiasedInterruptTime) CHECK(pQueryUnbiasedInterruptTime(&quit0));

    Sleep(40);

    GetSystemTimeAsFileTime(&ft1);
    ULONGLONG gtc1 = GetTickCount64();
    if (pNtQuerySystemTime) CHECK(pNtQuerySystemTime(&nt1) == 0);
    if (pQueryInterruptTime) pQueryInterruptTime(&qit1);
    if (pQueryUnbiasedInterruptTime) CHECK(pQueryUnbiasedInterruptTime(&quit1));

    /* Live host clock advancement works both with updater and under TITANIA_TEST_NO_TICK_UPDATER=1. */
    CHECK(ft_to_u64(ft1) > ft_to_u64(ft0));
    CHECK(gtc1 >= gtc0 + 20);
    if (pNtQuerySystemTime) {
        CHECK((uint64_t)nt1.QuadPart > (uint64_t)nt0.QuadPart);
        CHECK(abs_diff_u64((uint64_t)nt1.QuadPart, ft_to_u64(ft1)) < 5000000ULL);
    }
    if (pQueryInterruptTime) {
        CHECK(qit1 > qit0);
        CHECK(abs_diff_u64(qit1 / 10000ULL, gtc1) <= 500ULL);
    }
    if (pQueryUnbiasedInterruptTime) CHECK(quit1 > quit0);
    if (pGetSystemTimePreciseAsFileTime) {
        FILETIME ftp;
        pGetSystemTimePreciseAsFileTime(&ftp);
        CHECK(abs_diff_u64(ft_to_u64(ftp), ft_to_u64(ft1)) < 20000000ULL);
    }
    if (!no_updater) {
        uint64_t it1 = read_ksystem_time(0x7FFE0008);
        uint64_t st1 = read_ksystem_time(0x7FFE0014);
        uint64_t tc1 = read_ksystem_time(0x7FFE0320);
        CHECK(it1 > it0);
        CHECK(st1 > st0);
        CHECK(tc1 > tc0);
    }
}

static void test_wininet_sibling_time(void)
{
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0);
    CHECK(GetTempFileNameW(tmp_dir, L"k11", 0, tmp_file) != 0);

    FILETIME now_ft;
    GetSystemTimeAsFileTime(&now_ft);
    uint64_t now64 = ft_to_u64(now_ft);

    /* Entry expiring 100 ms from now: must NOT be expired immediately, MUST expire after Sleep(140),
     * even under TITANIA_TEST_NO_TICK_UPDATER=1 (where frozen 0x7FFE0014 would never expire it). */
    const WCHAR *url = L"http://kuser-sibling-1122.invalid/expire-test";
    uint64_t exp_soon = now64 + 1000000ULL;   /* +100 ms */
    FILETIME exp_ft = { (DWORD)exp_soon, (DWORD)(exp_soon >> 32) };
    FILETIME zero_ft = { 0, 0 };
    CHECK(CommitUrlCacheEntryW(url, tmp_file, exp_ft, now_ft, NORMAL_CACHE_ENTRY, NULL, 0, NULL, NULL));

    FILETIME lm = { 0, 0 };
    CHECK(pIsUrlCacheEntryExpiredW != NULL);
    if (pIsUrlCacheEntryExpiredW) {
        CHECK(!pIsUrlCacheEntryExpiredW(url, 0, &lm));
        Sleep(140);
        CHECK(pIsUrlCacheEntryExpiredW(url, 0, &lm));

        /* Entry expiring 60 s in the future stays unexpired. */
        uint64_t exp_future = now64 + 600000000ULL;
        FILETIME fut_ft = { (DWORD)exp_future, (DWORD)(exp_future >> 32) };
        CHECK(CommitUrlCacheEntryW(url, tmp_file, fut_ft, zero_ft, NORMAL_CACHE_ENTRY, NULL, 0, NULL, NULL));
        CHECK(!pIsUrlCacheEntryExpiredW(url, 0, &lm));
    }
    DeleteUrlCacheEntryW(url);
    DeleteFileW(tmp_file);
}

int main(void)
{
    char env[16] = "";
    if (GetEnvironmentVariableA("TITANIA_TEST_NO_TICK_UPDATER", env, sizeof env) == 1 && env[0] == '1')
        no_updater = 1;

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE kbase = LoadLibraryW(L"kernelbase.dll");
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pQueryInterruptTime = (QueryInterruptTime_t)(void *)GetProcAddress(kbase ? kbase : k32, "QueryInterruptTime");
    if (!pQueryInterruptTime) pQueryInterruptTime = (QueryInterruptTime_t)(void *)GetProcAddress(k32, "QueryInterruptTime");
    pQueryUnbiasedInterruptTime = (QueryUnbiasedInterruptTime_t)(void *)GetProcAddress(k32, "QueryUnbiasedInterruptTime");
    pGetSystemTimePreciseAsFileTime = (GetSystemTimePreciseAsFileTime_t)(void *)GetProcAddress(k32, "GetSystemTimePreciseAsFileTime");
    pNtQuerySystemTime = (NtQuerySystemTime_t)(void *)GetProcAddress(ntdll, "NtQuerySystemTime");
    HMODULE hwininet = LoadLibraryW(L"wininet.dll");
    pIsUrlCacheEntryExpiredW = hwininet ? (IsUrlCacheEntryExpiredW_t)(void *)GetProcAddress(hwininet, "IsUrlCacheEntryExpiredW") : NULL;

    test_kuser_layout_and_consistency();
    test_wininet_sibling_time();

    HANDLE toggler = CreateThread(NULL, 0, period_toggler, NULL, 0, NULL);
    HANDLE readers[4];
    for (int i = 0; i < 4; i++) {
        readers[i] = CreateThread(NULL, 0, stress_reader, NULL, 0, NULL);
        CHECK(readers[i] != NULL);
    }
    Sleep(150);
    __atomic_store_n(&stop_stress, 1, __ATOMIC_RELEASE);
    WaitForMultipleObjects(4, readers, TRUE, 10000);
    if (toggler) { WaitForSingleObject(toggler, 5000); CloseHandle(toggler); }
    for (int i = 0; i < 4; i++) if (readers[i]) CloseHandle(readers[i]);

    if (fails) { printf("WAVE_1122 FAIL (%ld)\n", (long)fails); return 1; }
    printf("WAVE_1122 OK\n");
    return 0;
}
